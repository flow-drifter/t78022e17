//! Feed providers whose module is a plugin: they wait while it isn't there, keep all that is stored of
//! them, and go on when it is back. The plugin here is a runner in this process.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use picket_core::clock::far_away_schedule;
use picket_core::run::StartOptions;
use picket_download::plugin::Declined;
use picket_download::{
    ChangeTime, CheckError, CheckOutcome, ConfigDescription, Ctx, DownloadModule, FileCheck,
    ModuleDescription, Normalized, Plugin, ProviderCheck, Runner,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::common::feeds::{check_provider, config_seen, open_entry_keys, ui, wait_until};
use crate::common::{self, Core};

/// The module the plugin holds: one file, `list.txt`. Its normal form leaves out a setting that has its
/// default, which the schema gives again.
struct Sample;

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default = "home")]
    url: String,
    #[serde(default = "every")]
    part: String,
    #[serde(default)]
    token: Option<String>,
}

fn home() -> String {
    "https://home.example/list".into()
}

fn every() -> String {
    "every".into()
}

#[async_trait::async_trait]
impl DownloadModule for Sample {
    fn id(&self) -> &str {
        "sample"
    }
    fn config_schema(&self) -> schemars::Schema {
        picket_download::schema_of::<Config>()
    }
    fn location(&self, cfg: &Value) -> String {
        cfg["url"].as_str().unwrap_or_default().to_owned()
    }
    fn default_files(&self) -> Vec<(String, Value)> {
        vec![("list.txt".into(), json!({"format": "plain"}))]
    }
    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        let parsed: Config = picket_download::parse_config(cfg)?;
        if !parsed.url.starts_with("https://") {
            return Err("url: an https address".into());
        }
        let mut config = cfg.clone();
        config["url"] = parsed.url.trim_end_matches('/').into();
        if parsed.token.is_some() && parsed.part == every() {
            return Err("part: a token opens one part".into());
        }
        if parsed.part == "two" && parsed.url != home() {
            return Err("part: only the home address has part two".into());
        }
        if parsed.part == every() {
            config.as_object_mut().unwrap().remove("part");
        }
        Ok(Normalized { config, notice: None })
    }
    async fn check(
        &self,
        _: &Ctx,
        _: &Value,
        _: Option<&Value>,
        _: &[FileCheck],
        _: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        Err(CheckError::Missing)
    }
}

/// A build of the plugin whose list blocks `name`.
struct Build {
    name: &'static str,
    described: Mutex<Vec<Value>>,
    checks: AtomicUsize,
    /// A check takes a permit before it ends.
    end: Semaphore,
    /// And so does an answer about a configuration.
    answer: Semaphore,
}

impl Build {
    fn new(name: &'static str) -> Arc<Self> {
        Arc::new(Self {
            name,
            described: Mutex::default(),
            checks: AtomicUsize::new(0),
            end: Semaphore::new(Semaphore::MAX_PERMITS),
            answer: Semaphore::new(Semaphore::MAX_PERMITS),
        })
    }
    fn checks(&self) -> usize {
        self.checks.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl Runner for Build {
    async fn describe(&self, config: &Value) -> Result<ConfigDescription, Declined> {
        self.described.lock().unwrap().push(config.clone());
        self.answer.acquire().await.unwrap().forget();
        ConfigDescription::of(&Sample, config).map_err(Declined::Refused)
    }
    async fn check(
        &self,
        ctx: &Ctx,
        _: &Value,
        _: Option<&Value>,
        feeds: &[FileCheck],
        _: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        self.end.acquire().await.unwrap().forget();
        let mut files = Vec::new();
        for f in feeds {
            let mut w = ctx.stage_sync().map_err(anyhow::Error::from)?;
            w.write(format!("{}\n", self.name).as_bytes())
                .map_err(anyhow::Error::from)?;
            let file = w.finish().map_err(anyhow::Error::from)?;
            files.push((
                f.file.clone(),
                Ok(CheckOutcome::downloaded(
                    file,
                    None,
                    ctx.now,
                    json!({"by": self.name}),
                )),
            ));
        }
        Ok(ProviderCheck {
            state: json!({"seen": self.name}),
            files,
            ..Default::default()
        })
    }
    async fn history(&self, _: &Ctx, _: &Value, _: &str) -> anyhow::Result<Vec<ChangeTime>> {
        Ok(vec![])
    }
    async fn maintain(&self, _: &Ctx, _: &Value, _: &str) -> anyhow::Result<()> {
        anyhow::bail!("no task")
    }
}

async fn start() -> Core {
    common::start_core_with(Some(json!({"web": {"tls": "off"}})), StartOptions::default()).await
}

/// The registry's part of an upload.
async fn put(c: &Core, identity: &str, build: &Arc<Build>) {
    let registry = c.state.feeds.registry();
    let stored = registry.plugin("sample");
    let known: Vec<ConfigDescription> = c
        .state
        .config
        .model()
        .await
        .unwrap()
        .feed_providers
        .values()
        .filter_map(|p| Some(stored.as_ref()?.described(&p.config)?.as_ref().clone()))
        .collect();
    let plugin = Plugin::new(
        identity.into(),
        ModuleDescription::of(&Sample),
        known,
        Ok(build.clone()),
    );
    registry.set_plugin(Arc::new(plugin)).unwrap();
}

/// What an upload does once the program is stored: its row, then the registry.
async fn install(c: &Core, identity: &'static str, build: &Arc<Build>) {
    let description = serde_json::to_string(&ModuleDescription::of(&Sample)).unwrap();
    c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO plugins(module, identity, description_json, version, protocol, file_name, size,
                    uploaded_at, core_release)
                 VALUES ('sample', ?1, ?2, '1.0.0', 1, 'sample', 1, '2026-01-01T00:00:00Z', '1.0.4')
                 ON CONFLICT(module) DO UPDATE SET identity = excluded.identity",
                [identity, &description],
            )?;
            db.execute(
                "UPDATE feed_providers SET plugin_identity = ?1 WHERE module = 'sample'",
                [identity],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    put(c, identity, build).await;
    c.state.config.change(|_| Ok(())).await.unwrap();
    config_seen(c).await;
}

fn def(id: &str, url: &str) -> Value {
    json!({
        "id": id, "name": id, "module": "sample", "enabled": true, "config": {"url": url},
        "trigger": {"kind": "cron", "cron": far_away_schedule()}
    })
}

async fn send(c: &Core, method: Method, path: &str, body: &Value) -> (StatusCode, Value) {
    let r = ui(c, method, path).json(body).send().await.unwrap();
    let status = r.status();
    let text = r.text().await.unwrap();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

async fn get(c: &Core, path: &str) -> Value {
    let (status, body) = send(c, Method::GET, path, &Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    body
}

async fn read(c: &Core, sql: &'static str) -> Vec<Vec<rusqlite::types::Value>> {
    c.state
        .db
        .read(move |db| {
            let mut st = db.prepare(sql)?;
            let columns = st.column_count();
            let rows = st.query_map([], |r| (0..columns).map(|i| r.get(i)).collect())?;
            Ok::<_, anyhow::Error>(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
        .unwrap()
}

/// All that is stored of the module's providers and their feeds, but for the providers' own fields.
async fn stored(c: &Core) -> Vec<Vec<rusqlite::types::Value>> {
    let mut rows = read(
        c,
        "SELECT p.id, p.module, p.config_json, p.intent_json, p.trigger_json, p.files_json, p.exclude_json,
            p.plugin_identity, p.plugin_answer_json, s.state_json, s.listing_json, s.source_gen, s.list_gen,
            s.last_check_at, s.last_ok_at, s.failures
         FROM feed_providers p JOIN feed_provider_state s ON s.provider_id = p.id
         WHERE p.module = 'sample' ORDER BY p.id",
    )
    .await;
    rows.extend(
        read(
            c,
            "SELECT f.id, f.file, f.intent_json, s.last_json, s.source_gen, s.epoch_at, s.last_check_at
             FROM feeds f JOIN feed_state s ON s.feed_id = f.id JOIN feed_providers p ON p.id = f.provider_id
             WHERE p.module = 'sample' ORDER BY f.id",
        )
        .await,
    );
    rows
}

/// The alerts for the plugin: state, how often raised and what it says.
async fn alerts(c: &Core) -> Vec<(String, i64, Value)> {
    let rows = read(
        c,
        "SELECT state, count, details_json FROM alerts WHERE kind = 'plugin_missing' ORDER BY id",
    )
    .await;
    rows.into_iter()
        .map(|mut r| {
            use rusqlite::types::Value::{Integer, Text};
            let (Some(Text(details)), Some(Integer(count)), Some(Text(state))) = (r.pop(), r.pop(), r.pop())
            else {
                panic!("an alert's row");
            };
            (state, count, serde_json::from_str(&details).unwrap())
        })
        .collect()
}

/// Starts a core on a copy of `c`'s data directory, changed offline by `change`: without the plugin's
/// program.
async fn restarted(c: Core, change: impl FnOnce(&std::path::Path)) -> Core {
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    change(dir.path());
    common::start_core_in(dir, init, StartOptions::default()).await
}

fn sql(dir: &std::path::Path, text: &str) {
    rusqlite::Connection::open(dir.join("core.db"))
        .unwrap()
        .execute_batch(text)
        .unwrap();
}

fn feed(c: &Core, provider: &str) -> Option<String> {
    Some(c.state.feeds.provider_feeds(provider).into_iter().next()?.id)
}

/// Waits until the provider's feed blocks `name` alone and nothing of it is under way.
async fn gives(c: &Core, provider: &str, name: &str) {
    let (tld, domain) = (name.rsplit('.').next().unwrap(), name.split('.').next().unwrap());
    let key = format!("dns:{tld}.{domain}");
    wait_until(&format!("{provider} to give {name}"), || async {
        !c.state.feeds.is_checking(provider)
            && feed(c, provider)
                .is_some_and(|id| !c.state.feeds.is_busy(&id) && open_entry_keys(c, &id) == [key.as_str()])
    })
    .await;
}

/// A core with one provider of the plugin, `list`, checked once.
async fn with_provider() -> (Core, Arc<Build>) {
    let c = start().await;
    let build = Build::new("one.example");
    install(&c, "a", &build).await;
    let (status, body) = send(
        &c,
        Method::POST,
        "/feed-providers",
        &def("list", "https://lists.example/a/"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    gives(&c, "list", "one.example").await;
    (c, build)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_provider_waits_for_its_plugin_and_keeps_all_that_is_stored() {
    let (c, _) = with_provider().await;
    let before = stored(&c).await;
    assert_eq!(before.len(), 2);

    let c = restarted(c, |_| ()).await;
    assert_eq!(stored(&c).await, before, "after a start without the plugin");
    gives(&c, "list", "one.example").await;
    let status = get(&c, "/feed-providers/list/status").await;
    assert_eq!(
        status["waiting"],
        "the plugin \"sample\" can't run: the plugin's file isn't there (version 1.0.0, sample)"
    );
    assert_eq!(status["next_check"], Value::Null);
    let modules = get(&c, "/download-modules").await;
    let sample = modules
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "sample")
        .unwrap();
    assert_eq!(
        (&sample["plugin"], sample["waiting"].is_string()),
        (&json!(true), true)
    );
    let http = modules
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "http")
        .unwrap();
    assert_eq!((&http["plugin"], &http["waiting"]), (&json!(false), &Value::Null));
    let raised = alerts(&c).await;
    let [(state, 1, details)] = &raised[..] else {
        panic!("{raised:?}");
    };
    assert_eq!((state.as_str(), &details["module"]), ("open", &json!("sample")));
    assert_eq!(details["providers"], json!([{"id": "list", "name": "list"}]));

    let (status, body) = send(&c, Method::POST, "/feed-providers/list/check", &json!({})).await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (StatusCode::CONFLICT, &json!("module_waiting")),
        "{body}"
    );
    // A change of something else, another restart, and a backup restored offline.
    let (status, body) = send(
        &c,
        Method::POST,
        "/bundles",
        &json!({"id": "other", "name": "Other", "purpose": "block"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(stored(&c).await, before);
    let c = restarted(c, |_| ()).await;
    assert_eq!(stored(&c).await, before);
    assert_eq!(alerts(&c).await, raised, "not raised again");
    let r = ui(&c, Method::GET, "/instance/backup").send().await.unwrap();
    let backup = r.bytes().await.unwrap();
    let c = restarted(c, |dir| {
        let dir = dir.to_str().unwrap();
        let key = picket_api::ids::fingerprint_spki(b"an edge key");
        let o = common::run_bin(&["edges", "add", "--data-dir", dir, "--name", "e", "--key", &key]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let files = tempfile::tempdir().unwrap();
        let file = files.path().join("b.tar.zst");
        std::fs::write(&file, &backup).unwrap();
        let o = common::run_bin(&["recover", "--data-dir", dir, "--archive", file.to_str().unwrap()]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    })
    .await;
    assert_eq!(stored(&c).await, before, "after a restore");

    // The plugin is back: nothing counts as a new source, and its next check goes on from there.
    let build = Build::new("one.example");
    install(&c, "a", &build).await;
    assert_eq!(stored(&c).await, before);
    assert_eq!(build.checks(), 0, "nothing was due");
    wait_until("the alert to end", || async {
        alerts(&c).await[0].0 == "resolved"
    })
    .await;
    check_provider(&c, "list").await;
    wait_until("a check", || async { build.checks() == 1 }).await;
    assert!(
        build.described.lock().unwrap().is_empty(),
        "the answers were stored"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_provider_can_be_renamed_disabled_and_deleted_but_not_reconfigured() {
    let (c, _) = with_provider().await;
    let c = restarted(c, |_| ()).await;
    let before = stored(&c).await;
    let mut body = def("list", "https://lists.example/a");
    body["name"] = "Another name".into();
    let (status, reply) = send(&c, Method::PUT, "/feed-providers/list", &body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["entity"]["name"], "Another name");
    assert_eq!(stored(&c).await, before, "but for its name");

    let mut other = body.clone();
    other["config"]["url"] = "https://lists.example/b".into();
    let (status, reply) = send(&c, Method::PUT, "/feed-providers/list", &other).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{reply}");
    assert!(reply.to_string().contains("isn't there"), "{reply}");
    let (status, _) = send(
        &c,
        Method::POST,
        "/feed-providers",
        &def("other", "https://lists.example/a"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(stored(&c).await, before);

    body["enabled"] = false.into();
    let (status, reply) = send(&c, Method::PUT, "/feed-providers/list", &body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let (status, plugins) = send(&c, Method::GET, "/plugins", &Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{plugins}");
    assert_eq!(
        plugins["items"][0]["providers"],
        json!([{"id": "list", "name": "Another name", "enabled": false}])
    );
    wait_until("the alert to end", || async {
        alerts(&c).await[0].0 == "resolved"
    })
    .await;
    let id = feed(&c, "list").unwrap();
    for path in [format!("/feeds/{id}"), "/feed-providers/list".into()] {
        let (status, reply) = send(&c, Method::DELETE, &path, &Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{path}: {reply}");
    }
    assert!(stored(&c).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_due_while_a_provider_waits_is_done_when_its_plugin_is_back() {
    let (c, _) = with_provider().await;
    let c = restarted(c, |dir| {
        sql(
            dir,
            "UPDATE feed_provider_state SET next_check_at = '2020-01-01T00:00:00Z', due_cause = 'edit', last_check_at = NULL;
             INSERT INTO provider_tasks(provider_id, name, next_at, failures, rev) VALUES ('list', 'renew', '2020-01-01T00:00:00Z', 0, 1);",
        );
    })
    .await;
    picket_core::feeds::upkeep::turn(&c.state).await.unwrap();
    let failures = "SELECT failures FROM provider_tasks";
    assert_eq!(read(&c, failures).await, [[0.into()]]);
    let pdef = c.state.feeds.provider_def("list").unwrap();
    let probe = picket_core::feeds::check::probe_files(&c.state, &pdef, &["list.txt".into()], None).await;
    assert!(probe.unwrap_err().to_string().contains("isn't there"));
    let checks = "SELECT count(*) FROM feed_provider_checks";
    assert_eq!(read(&c, checks).await, [[1.into()]], "the one before the restart");

    let build = Build::new("two.example");
    install(&c, "a", &build).await;
    gives(&c, "list", "two.example").await;
    wait_until("the task to run", || async {
        read(&c, failures).await == [[1.into()]]
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_check_ends_with_the_plugin_it_began_with() {
    let (c, old) = with_provider().await;
    old.end.forget_permits(Semaphore::MAX_PERMITS);
    check_provider(&c, "list").await;
    wait_until("the check to run", || async { old.checks() == 2 }).await;
    let generation = read(&c, "SELECT source_gen, list_gen FROM feed_provider_state").await;
    let new = Build::new("two.example");
    install(&c, "b", &new).await;
    assert!(c.state.feeds.is_checking("list"));
    old.end.add_permits(1);
    wait_until("the check to end", || async {
        !c.state.feeds.is_checking("list")
    })
    .await;
    let state = "SELECT state_json FROM feed_provider_state";
    let by = |name: &str| {
        vec![vec![rusqlite::types::Value::from(format!(
            r#"{{"seen":"{name}"}}"#
        ))]]
    };
    assert_eq!(read(&c, state).await, by("one.example"));
    assert_eq!(new.checks(), 0);
    check_provider(&c, "list").await;
    gives(&c, "list", "two.example").await;
    assert_eq!((old.checks(), new.checks()), (2, 1));
    assert_eq!(read(&c, state).await, by("two.example"));
    let after = read(&c, "SELECT source_gen, list_gen FROM feed_provider_state").await;
    assert_eq!(after, generation, "a new plugin is no edit of the source");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_save_asks_the_plugin_that_is_in_use() {
    let (c, build) = with_provider().await;
    let answer = read(
        &c,
        "SELECT config_json, plugin_identity FROM feed_providers WHERE module = 'sample'",
    )
    .await;
    let config = r#"{"url":"https://lists.example/a"}"#;
    assert_eq!(
        answer,
        [[config.to_owned().into(), "a".to_owned().into()]],
        "its normal form"
    );
    assert_eq!(build.described.lock().unwrap().len(), 1);
    // It runs with that form, and a save that leaves the settings alone asks nothing.
    let running = get(&c, "/feed-providers/list/resolved").await;
    assert_eq!(
        running["effective"]["config"],
        json!({"url": "https://lists.example/a"})
    );
    let mut renamed = def("list", "https://lists.example/a");
    renamed["name"] = "Another name".into();
    let (status, reply) = send(&c, Method::PUT, "/feed-providers/list", &renamed).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(build.described.lock().unwrap().len(), 1);
    // The plugin's own refusal.
    let (status, reply) = send(
        &c,
        Method::PUT,
        "/feed-providers/list",
        &def("list", "ftp://lists.example"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(reply.to_string().contains("url: an https address"), "{reply}");
    // Replaced between the question and the save: the answer isn't the new one's.
    put(&c, "b", &build).await;
    let before = stored(&c).await;
    let (status, reply) = send(
        &c,
        Method::PUT,
        "/feed-providers/list",
        &def("list", "https://lists.example/b"),
    )
    .await;
    assert_eq!(
        (status, &reply["error"]["code"]),
        (StatusCode::CONFLICT, &json!("plugin_changed")),
        "{reply}"
    );
    assert_eq!(stored(&c).await, before);
    install(&c, "b", &build).await;
    let (status, reply) = send(
        &c,
        Method::PUT,
        "/feed-providers/list",
        &def("list", "https://lists.example/b"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
}

/// A plugin that takes its time holds up only the save that waits for it. That save is refused if the
/// configuration changed meanwhile, as it was made from the one before.
#[tokio::test(flavor = "multi_thread")]
async fn other_saves_go_on_while_a_plugin_is_asked() {
    let (c, build) = with_provider().await;
    let before = stored(&c).await;
    build.answer.forget_permits(Semaphore::MAX_PERMITS);
    let edit = def("list", "https://lists.example/b");
    let save = send(&c, Method::PUT, "/feed-providers/list", &edit);
    let meanwhile = async {
        wait_until("the question", || async {
            build.described.lock().unwrap().len() == 2
        })
        .await;
        let other = json!({"id": "other", "name": "Other", "purpose": "block"});
        let (status, body) = send(&c, Method::POST, "/bundles", &other).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        build.answer.add_permits(1);
    };
    let ((status, reply), ()) = tokio::join!(save, meanwhile);
    assert_eq!(
        (status, &reply["error"]["code"]),
        (StatusCode::CONFLICT, &json!("plugin_changed")),
        "{reply}"
    );
    assert_eq!(stored(&c).await, before);
    // The answer is there now.
    let (status, reply) = send(&c, Method::PUT, "/feed-providers/list", &edit).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(build.described.lock().unwrap().len(), 2);
}

/// A refused edit of a provider that sends a credential is refused, not put back in silence.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_that_the_plugin_refuses_is_refused_with_credentials_too() {
    let (c, _) = with_provider().await;
    let mut body = def("list", "https://lists.example/a");
    body["config"]["part"] = "one".into();
    body["config"]["token"] = "${secret:key}".into();
    let (status, reply) = send(&c, Method::PUT, "/feed-providers/list", &body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let before = stored(&c).await;
    body["config"].as_object_mut().unwrap().remove("part");
    let (status, reply) = send(&c, Method::PUT, "/feed-providers/list", &body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{reply}");
    assert!(reply.to_string().contains("a token opens one part"), "{reply}");
    // Without its own address it would send the credential to the default one, which nobody asked for:
    // the plugin refuses the rest of the edit at the address it has.
    let mut away = body.clone();
    away["config"] = json!({"part": "two", "token": "${secret:key}"});
    let (status, reply) = send(&c, Method::PUT, "/feed-providers/list", &away).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{reply}");
    assert!(reply.to_string().contains("only the home address"), "{reply}");
    let config = "SELECT config_json, intent_json FROM feed_providers WHERE module = 'sample'";
    let kept = read(&c, config).await;
    assert_eq!(kept[0][0], before[0][2]);
    assert_eq!(kept[0][1], before[0][3]);
    let c = restarted(c, |_| ()).await;
    let (status, reply) = send(&c, Method::PUT, "/feed-providers/list", &body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{reply}");
    assert_eq!(read(&c, config).await, kept);
}

#[tokio::test(flavor = "multi_thread")]
async fn damaged_answers_make_the_plugin_wait_and_nothing_else() {
    let (c, _) = with_provider().await;
    let config = "SELECT config_json, intent_json FROM feed_providers WHERE module = 'sample'";
    let before = read(&c, config).await;
    let c = restarted(c, |dir| {
        sql(
            dir,
            "UPDATE feed_providers SET plugin_answer_json = '{' WHERE module = 'sample'",
        )
    })
    .await;
    let status = get(&c, "/feed-providers/list/status").await;
    // It has no file either, and that is what somebody can do something about.
    let why = status["waiting"].as_str().unwrap();
    assert!(why.contains("the plugin's file isn't there"), "{why}");
    assert_eq!(read(&c, config).await, before);
    // Not even the setting's default is known now, and what is stored isn't even UTF-8.
    let c = restarted(c, |dir| {
        sql(
            dir,
            "UPDATE plugins SET description_json = CAST(x'80' AS TEXT);
             UPDATE feed_providers SET plugin_answer_json = CAST(x'80' AS TEXT) WHERE module = 'sample'",
        )
    })
    .await;
    let mut body = def("list", "https://lists.example/a");
    body["name"] = "Another name".into();
    let (status, reply) = send(&c, Method::PUT, "/feed-providers/list", &body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(read(&c, config).await, before);
    gives(&c, "list", "one.example").await;
}

/// A name that was never a plugin's is a mistake, and core says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_module_that_was_never_a_plugin_stops_the_start() {
    let (c, _) = with_provider().await;
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    drop(c);
    sql(dir.path(), "DELETE FROM plugins");
    let o = common::run_bin(&["run", "--any-port", "--data-dir", dir.path().to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(78));
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(said.contains("\"sample\" is not a download module"), "{said}");
}
