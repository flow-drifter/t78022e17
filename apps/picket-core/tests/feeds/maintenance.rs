//! A feed provider's own secrets and maintenance tasks (#1041), end to end: a module that renews
//! a refresh token the upstream rotates at each use, on a manual clock, through two providers of
//! one module, edits, a deletion and a restart.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use crate::common;

use common::Core;
use common::feeds::{check_provider, ui, wait_until};
use picket_core::clock::far_away_schedule;
use picket_download::store::{Expect, Schedule, StoreError};
use picket_download::{CheckError, Ctx, DownloadModule, FileCheck, Normalized, ProviderCheck, Req};
use picket_provider_sdk::testkit::{Reply, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// Seeds `refresh` from the administrator's secret its config names, schedules `renew` hourly
/// and `audit` once; `renew` trades the refresh token at the token endpoint for the next one.
/// With `leak` set, a check fails quoting the refresh token it holds.
struct Renewing {
    leak: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl DownloadModule for Renewing {
    fn id(&self) -> &'static str {
        "renewing"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(Value)
    }
    fn location(&self, cfg: &Value) -> String {
        cfg["url"].as_str().unwrap_or_default().to_owned()
    }
    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        Ok(Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }
    async fn check(
        &self,
        ctx: &Ctx,
        cfg: &Value,
        _: Option<&Value>,
        _: &[FileCheck],
        _: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let store = ctx.store();
        let fail = |e: StoreError| CheckError::Failed(e.into());
        let seed = cfg["refresh_token"].as_str().unwrap_or_default();
        match store.put_secret("refresh", seed, Expect::Absent).await {
            Ok(_) | Err(StoreError::Conflict { .. }) => {}
            Err(e) => return Err(fail(e)),
        }
        // The provider's own namespace: the administrator's `seed` is out of reach.
        store
            .put_secret("seed", "hijacked", Expect::Any)
            .await
            .map_err(fail)?;
        let tasks = store.tasks().await.map_err(fail)?;
        if !tasks.iter().any(|t| t.name == "renew") {
            let at = ctx.now + jiff::SignedDuration::from_hours(1);
            store
                .schedule("renew", Schedule::repeating(at, Duration::from_secs(3600)))
                .await
                .map_err(fail)?;
            let audit = ctx.now + jiff::SignedDuration::from_mins(30);
            store
                .schedule("audit", Schedule::once(audit))
                .await
                .map_err(fail)?;
        }
        if self.leak.load(Ordering::SeqCst) {
            let held = store.secret("refresh").await.map_err(fail)?.unwrap();
            return Err(CheckError::Failed(anyhow::anyhow!(
                "the upstream refused refresh token {}",
                held.value
            )));
        }
        Ok(ProviderCheck {
            state: json!({}),
            ..Default::default()
        })
    }
    async fn maintain(&self, ctx: &Ctx, cfg: &Value, task: &str) -> anyhow::Result<()> {
        let store = ctx.store();
        match task {
            "renew" => {
                let old = store
                    .secret("refresh")
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("no token"))?;
                let url = url::Url::parse(cfg["url"].as_str().unwrap_or_default())?;
                let req = Req::post(url, bytes::Bytes::new())
                    .credential("authorization", &format!("Bearer {}", old.value))?;
                let next = ctx.http.send(req).await?.bytes_limited(1024).await?;
                let next = String::from_utf8(next.to_vec())?;
                store
                    .put_secret("refresh", next.trim(), Expect::Version(old.version))
                    .await?;
                Ok(())
            }
            "audit" => Ok(()),
            other => Err(anyhow::anyhow!("no task {other:?}")),
        }
    }
}

fn options(
    srv: &TestServer,
    leak: &Arc<AtomicBool>,
    time: &picket_core::clock::ManualTime,
) -> picket_core::run::StartOptions {
    let mut opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        feed_http: picket_download::testkit::http_options(srv),
        time: Some(time.clone()),
        ..Default::default()
    };
    Arc::make_mut(&mut opts.modules.downloads)
        .register(Arc::new(Renewing { leak: leak.clone() }))
        .unwrap();
    opts
}

/// Stops `c` and starts a core on a copy of its data directory with `opts`.
async fn restarted(c: Core, opts: picket_core::run::StartOptions) -> Core {
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    common::start_core_in(dir, init, opts).await
}

async fn query(c: &Core, sql: &'static str, provider: &str) -> Vec<String> {
    let p = provider.to_owned();
    c.state
        .db
        .read(move |db| {
            let mut st = db.prepare(sql)?;
            let rows = st.query_map([p], |r| r.get::<_, String>(0))?;
            Ok::<_, anyhow::Error>(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .await
        .unwrap()
}

async fn secret_names(c: &Core, provider: &str) -> Vec<String> {
    query(
        c,
        "SELECT name FROM provider_secrets WHERE provider_id = ?1 ORDER BY name",
        provider,
    )
    .await
}

/// Whether every task's last run ended: a run's lease counts a failure until its success is
/// stored, after the secrets it saved.
async fn runs_ended(c: &Core) -> bool {
    c.state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(
                db.query_row(
                    "SELECT count(*) FROM provider_tasks WHERE failures > 0",
                    [],
                    |r| r.get::<_, i64>(0),
                )? == 0,
            )
        })
        .await
        .unwrap()
}

async fn task_names(c: &Core, provider: &str) -> Vec<String> {
    query(
        c,
        "SELECT name FROM provider_tasks WHERE provider_id = ?1 ORDER BY name",
        provider,
    )
    .await
}

/// The provider's checks recorded, and its next check.
async fn checks_and_next(c: &Core, provider: &str) -> (Vec<String>, Vec<String>) {
    (
        query(
            c,
            "SELECT t FROM feed_provider_checks WHERE provider_id = ?1 ORDER BY id",
            provider,
        )
        .await,
        query(
            c,
            "SELECT coalesce(next_check_at, '') FROM feed_provider_state WHERE provider_id = ?1",
            provider,
        )
        .await,
    )
}

fn def(id: &str, url: &str, enabled: bool) -> Value {
    json!({
        "id": id, "name": id, "module": "renewing", "enabled": enabled,
        "config": {"url": url, "refresh_token": "${secret:seed}"},
        "trigger": {"kind": "cron", "cron": far_away_schedule()}
    })
}

async fn create(c: &Core, id: &str, url: &str) {
    let r = ui(c, Method::POST, "/feed-providers")
        .json(&def(id, url, true))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
}

async fn save(c: &Core, id: &str, url: &str, enabled: bool) {
    let r = ui(c, Method::PUT, &format!("/feed-providers/{id}"))
        .json(&def(id, url, enabled))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
}

/// The bearer tokens the token endpoint was sent, in order.
fn bearers(srv: &TestServer) -> Vec<String> {
    srv.seen()
        .iter()
        .map(|s| s.header("authorization").unwrap_or_default().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn provider_secrets_and_maintenance_tasks() {
    let issued = Arc::new(AtomicU32::new(0));
    let n = issued.clone();
    let srv = TestServer::start(&["auth.example"], move |_| {
        Reply::ok(format!(
            "rotated-token-{:04}",
            n.fetch_add(1, Ordering::SeqCst) + 1
        ))
    })
    .await;
    let leak = Arc::new(AtomicBool::new(false));
    let time = picket_core::clock::ManualTime::new();
    let mut c =
        common::start_core_with(Some(json!({"web": {"tls": "off"}})), options(&srv, &leak, &time)).await;
    let r = ui(&c, Method::PUT, "/secrets/seed")
        .json(&json!({"value": "administrator-seed"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());

    // Two providers of one module: their first checks seed the same names apart.
    create(&c, "one", "https://auth.example/one").await;
    create(&c, "two", "https://auth.example/two").await;
    for p in ["one", "two"] {
        wait_until("the first check", || async {
            !checks_and_next(&c, p).await.0.is_empty() && !c.state.feeds.is_checking(p)
        })
        .await;
        assert_eq!(secret_names(&c, p).await, ["refresh", "seed"]);
        assert_eq!(task_names(&c, p).await, ["audit", "renew"]);
    }
    // Sealed at rest, and the administrator's secret is untouched.
    let sealed = c
        .state
        .db
        .read(|db| {
            let mut st = db.prepare("SELECT value_enc FROM provider_secrets")?;
            let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            Ok::<_, anyhow::Error>(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .await
        .unwrap();
    assert!(
        sealed
            .iter()
            .all(|v| !v.windows(8).any(|w| w == b"administ" || w == b"hijacked"))
    );
    let admin = c.state.config.secret_values(vec!["seed".into()]).await.unwrap();
    assert_eq!(admin["seed"], "administrator-seed");

    // Independent schedules: half an hour on, only `audit` ran (it's done); an hour on, each
    // provider renews through the provider's HTTP client, and feed history and scheduling stay
    // as they were.
    let before = checks_and_next(&c, "one").await;
    time.advance(Duration::from_secs(1800));
    wait_until("audit to run", || async {
        task_names(&c, "one").await == ["renew"]
    })
    .await;
    assert!(srv.seen().is_empty());
    time.advance(Duration::from_secs(1800));
    wait_until("both renewals", || async {
        srv.seen().len() == 2 && runs_ended(&c).await
    })
    .await;
    let mut sent = bearers(&srv);
    sent.sort();
    assert_eq!(sent, ["Bearer administrator-seed", "Bearer administrator-seed"]);
    assert_eq!(checks_and_next(&c, "one").await, before);

    // The next renewal sends the token the last one saved: rotations persist.
    time.advance(Duration::from_secs(3600));
    wait_until("the second renewals", || async {
        srv.seen().len() == 4 && runs_ended(&c).await
    })
    .await;
    let second: Vec<String> = bearers(&srv)[2..].to_vec();
    assert!(
        second.iter().all(|b| b.starts_with("Bearer rotated-token-")),
        "{second:?}"
    );
    assert_ne!(second[0], second[1], "each provider rotates its own token");

    // A check that fails quoting the provider's own token records it redacted. (The clock moved
    // past the session's idle timeout.)
    c.session = common::new_session(&c.state);
    leak.store(true, Ordering::SeqCst);
    let recorded = checks_and_next(&c, "one").await.0.len();
    check_provider(&c, "one").await;
    wait_until("the failed check", || async {
        checks_and_next(&c, "one").await.0.len() > recorded
    })
    .await;
    leak.store(false, Ordering::SeqCst);
    let errors = query(
        &c,
        "SELECT coalesce(error, '') FROM feed_provider_checks WHERE provider_id = ?1 ORDER BY id DESC LIMIT 1",
        "one",
    )
    .await;
    assert!(errors[0].contains("${secret:provider:refresh}"), "{errors:?}");
    assert!(!errors[0].contains("rotated-token"), "{errors:?}");

    // A restart keeps the secrets and tasks: the next renewal sends the last token saved.
    let last = issued.load(Ordering::SeqCst);
    let mut c = restarted(c, options(&srv, &leak, &time)).await;
    assert_eq!(task_names(&c, "one").await, ["renew"]);
    srv.clear();
    time.advance(Duration::from_secs(3600));
    wait_until("renewals after the restart", || async {
        srv.seen().len() == 2 && runs_ended(&c).await
    })
    .await;
    let tokens: Vec<u32> = bearers(&srv)
        .iter()
        .map(|b| b.trim_start_matches("Bearer rotated-token-").parse().unwrap())
        .collect();
    assert!(
        tokens.iter().all(|t| *t > last - 2 && *t <= last),
        "{tokens:?} after {last}"
    );

    // Disabling or reconfiguring a provider cancels its tasks and keeps its secrets; deleting it
    // takes both, and only its own.
    c.session = common::new_session(&c.state);
    save(&c, "two", "https://auth.example/two", false).await;
    assert!(task_names(&c, "two").await.is_empty());
    assert_eq!(secret_names(&c, "two").await, ["refresh", "seed"]);
    // The new config's first check schedules afresh: `audit` again beside `renew`.
    save(&c, "one", "https://auth.example/elsewhere", true).await;
    wait_until("the reconfigured provider's check", || async {
        task_names(&c, "one").await == ["audit", "renew"]
    })
    .await;
    let r = ui(&c, Method::DELETE, "/feed-providers/two")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert!(secret_names(&c, "two").await.is_empty());
    assert!(task_names(&c, "two").await.is_empty());
    assert_eq!(secret_names(&c, "one").await, ["refresh", "seed"]);
}
