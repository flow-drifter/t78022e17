//! Slow and large downloads: an edit of a provider ends the check that still downloads its old source, with
//! its slots, files and scratch folder; a source file has the limit its module gives; and a check ends before
//! the disk is full.

use std::sync::Arc;
use std::time::Duration;

use crate::common;

use common::Core;
use common::feeds::{check_provider, checks, config_seen, create_feed, ui, wait_until};
use picket_core::clock::ManualTime;
use picket_download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, Normalized, ProviderCheck, Req,
};
use picket_provider_sdk::testkit::{Reply, ReplyBody, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const HOST: &str = "lists.example";

/// Makes its list from a source file that it downloads, at most `max` bytes of it. With `pause`, the server
/// asked for a cooldown before. One check at a time.
struct Source;

#[async_trait::async_trait]
impl DownloadModule for Source {
    fn id(&self) -> &'static str {
        "source"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(Value)
    }
    fn location(&self, cfg: &Value) -> String {
        cfg["url"].as_str().unwrap_or_default().to_owned()
    }
    fn fixed_file(&self) -> Option<&'static str> {
        Some("response")
    }
    fn default_files(&self) -> Vec<(String, Value)> {
        vec![("response".into(), json!({"format": "plain"}))]
    }
    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        Ok(Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }
    fn pause_scope(&self, cfg: &Value) -> String {
        self.location(cfg)
    }
    fn max_concurrent(&self) -> usize {
        1
    }
    async fn check(
        &self,
        ctx: &Ctx,
        cfg: &Value,
        _: Option<&Value>,
        feeds: &[FileCheck],
        _: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        if cfg["pause"] == true {
            ctx.note_cooldown(ctx.now + jiff::SignedDuration::from_hours(5));
        }
        let scratch = ctx.scratch().await?;
        let db = scratch.path().join("unpacked.db");
        tokio::fs::write(&db, "x").await.map_err(anyhow::Error::from)?;
        let req = Req::get(self.location(cfg).parse().unwrap());
        // Its own requests don't wait for the cooldown, so that the check goes on.
        let resp = ctx.http.send(req).await?;
        let source = ctx.download(resp, cfg["max"].as_u64().unwrap_or(1 << 20)).await?;
        let text = tokio::fs::read(source.path())
            .await
            .map_err(anyhow::Error::from)?;
        let mut list = ctx.stage_file().await?;
        list.write(&text[..text.len().min(100)]).await?;
        let list = CheckOutcome::downloaded(list.finish().await?, None, ctx.now, Value::Null);
        let mut check = ProviderCheck {
            state: Value::Null,
            files: vec![],
            listing: None,
        };
        check
            .files
            .extend(feeds.first().map(|f| (f.file.clone(), Ok(list))));
        Ok(check)
    }
}

/// A server whose `/slow` sends a little and never the rest, and a core that waits for it for a day.
async fn setup(time: &ManualTime) -> (TestServer, Core) {
    let srv = TestServer::start(&[HOST], |s| match s.path.as_str() {
        "/slow" => {
            let mut reply = Reply::ok("");
            reply.body = ReplyBody::Gated {
                chunk: bytes::Bytes::new(),
                release: Default::default(),
            };
            reply
        }
        "/large" => Reply::ok("a.example\n".repeat(200_000)),
        _ => Reply::ok("a.example\n"),
    })
    .await;
    let mut opts = picket_core::run::StartOptions {
        release_dir: "/nonexistent/picket-core/edge".into(),
        feed_http: picket_download::client::HttpOptions {
            idle_timeout: Duration::from_secs(24 * 3600),
            ..picket_download::testkit::http_options(&srv)
        },
        time: Some(time.clone()),
        disk_space: common::test_disk,
        ..Default::default()
    };
    Arc::make_mut(&mut opts.modules.downloads)
        .register(Arc::new(Source))
        .unwrap();
    let settings = json!({"web": {"tls": "off", "session_idle": "12h"}, "feeds": {"max_download_mib": 1}});
    let c = common::start_core_with(Some(settings), opts).await;
    (srv, c)
}

fn feed(id: &str, config: Value) -> Value {
    json!({"id": id, "name": id, "format": "plain", "provider": "source", "provider_config": config})
}

fn url(path: &str) -> String {
    format!("https://{HOST}/{path}")
}

/// Saves the provider with `change` applied.
async fn edit(c: &Core, id: &str, change: impl FnOnce(&mut Value)) {
    let path = format!("/feed-providers/{id}");
    let r = ui(c, Method::GET, &path).send().await.unwrap();
    let stored: Value = r.json().await.unwrap();
    let mut body = json!({});
    for key in [
        "id", "name", "module", "config", "files", "exclude", "trigger", "enabled",
    ] {
        body[key] = stored[key].clone();
    }
    change(&mut body);
    let r = ui(c, Method::PUT, &path).json(&body).send().await.unwrap();
    let status = r.status();
    assert_eq!(status, StatusCode::OK, "{}", r.text().await.unwrap());
}

/// The files of checks in `staging/`.
fn staged(c: &Core) -> usize {
    let entries = std::fs::read_dir(c.dir.path().join("staging")).unwrap();
    entries.count()
}

async fn asked(srv: &TestServer, path: &str, times: usize) {
    wait_until("the request", || async {
        srv.seen().iter().filter(|s| s.path == path).count() >= times
    })
    .await;
}

/// The checks recorded for a provider, and the last one's error.
async fn recorded(c: &Core, id: &str) -> (i64, Option<String>) {
    let id = id.to_owned();
    let read = move |db: &mut rusqlite::Connection| {
        let row = db.query_row(
            "SELECT count(*), (SELECT error FROM feed_provider_checks WHERE provider_id = ?1 ORDER BY id DESC LIMIT 1)
             FROM feed_provider_checks WHERE provider_id = ?1",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok::<_, anyhow::Error>(row)
    };
    c.state.db.write(read).await.unwrap()
}

/// An edit of the source ends the check that downloads the old one, and the new source is checked at once.
/// So does an edit while the check still waits for its slots. Disabling and deleting a provider end its check
/// too. None of them records a check that failed.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_of_a_provider_ends_its_check() {
    let time = ManualTime::new();
    let (srv, c) = setup(&time).await;
    create_feed(&c, feed("first", json!({"url": url("slow")}))).await;
    asked(&srv, "/slow", 1).await;
    wait_until("the scratch folder", || async { staged(&c) == 1 }).await;
    // It waits for the module's only slot.
    create_feed(&c, feed("queued", json!({"url": url("slow")}))).await;
    wait_until("its check", || async { c.state.feeds.is_checking("queued") }).await;

    edit(&c, "queued", |p| p["enabled"] = json!(false)).await;
    wait_until("the queued check to end", || async {
        !c.state.feeds.is_checking("queued")
    })
    .await;
    edit(&c, "queued", |p| p["enabled"] = json!(true)).await;
    wait_until("its next check", || async { c.state.feeds.is_checking("queued") }).await;
    edit(&c, "queued", |p| p["config"] = json!({"url": url("list")})).await;
    // Its old check must be gone before the first one gives its slot away.
    config_seen(&c).await;

    edit(&c, "first", |p| p["config"] = json!({"url": url("other")})).await;
    for id in ["first", "queued"] {
        wait_until("the new source's check", || async {
            checks(&c, id).await == 1 && !c.state.feeds.is_busy(id) && !c.state.feeds.is_checking(id)
        })
        .await;
        assert_eq!(recorded(&c, id).await, (1, None), "{id}");
    }
    assert_eq!(srv.seen().iter().filter(|s| s.path == "/slow").count(), 1);
    assert_eq!(staged(&c), 0);

    // The first check had the slot, so another can download only once that one has ended.
    create_feed(&c, feed("gone", json!({"url": url("slow")}))).await;
    asked(&srv, "/slow", 2).await;
    // Its feed goes first.
    for path in ["/feeds/gone", "/feed-providers/gone"] {
        let r = ui(&c, Method::DELETE, path).send().await.unwrap();
        assert!(r.status().is_success(), "{path}: {}", r.text().await.unwrap());
    }
    wait_until("the deleted provider's check to end", || async {
        staged(&c) == 0
    })
    .await;
    create_feed(&c, feed("off", json!({"url": url("slow")}))).await;
    asked(&srv, "/slow", 3).await;
    edit(&c, "off", |p| p["enabled"] = json!(false)).await;
    wait_until("the disabled provider's check to end", || async {
        staged(&c) == 0 && !c.state.feeds.is_checking("off")
    })
    .await;
    assert_eq!(recorded(&c, "off").await, (0, None));
}

/// "Check now" and an edit of the selection leave a running check alone. A cooldown that the server asked for
/// is stored also when an edit ends the check.
#[tokio::test(flavor = "multi_thread")]
async fn only_an_edit_of_the_source_ends_a_check_and_a_cooldown_outlasts_it() {
    let time = ManualTime::new();
    let (srv, c) = setup(&time).await;
    create_feed(&c, feed("p", json!({"url": url("slow"), "pause": true}))).await;
    asked(&srv, "/slow", 1).await;
    let body = check_provider(&c, "p").await;
    assert_eq!(body["result"], "queued", "{body}");
    edit(&c, "p", |p| p["name"] = json!("Renamed")).await;
    config_seen(&c).await;
    assert!(c.state.feeds.is_checking("p"));
    assert_eq!(staged(&c), 1);

    edit(&c, "p", |p| p["config"] = json!({"url": url("list")})).await;
    wait_until("the new source's check", || async { checks(&c, "p").await == 1 }).await;
    let scopes = |db: &mut rusqlite::Connection| {
        let scope = db.query_row("SELECT scope FROM rate_limit_pauses", [], |r| {
            r.get::<_, String>(0)
        })?;
        Ok::<_, anyhow::Error>(scope)
    };
    assert_eq!(c.state.db.write(scopes).await.unwrap(), url("slow"));
}

/// A source file over its module's limit fails with an error of its own, and raising the setting for lists
/// starts only the checks that failed for that.
#[tokio::test(flavor = "multi_thread")]
async fn a_raised_download_limit_leaves_a_large_source_file_alone() {
    let time = ManualTime::new();
    let (_srv, c) = setup(&time).await;
    // 2 MB: over the setting, and fine as a source.
    create_feed(&c, feed("fine", json!({"url": url("large"), "max": 2 << 20}))).await;
    create_feed(&c, feed("source", json!({"url": url("large"), "max": 1000}))).await;
    let mut list = feed("list", json!({"url": url("large")}));
    list["provider"] = json!("http");
    create_feed(&c, list).await;
    for id in ["fine", "source", "list"] {
        wait_until("the first check", || async {
            checks(&c, id).await == 1 && !c.state.feeds.is_checking(id) && !c.state.feeds.is_busy(id)
        })
        .await;
    }
    assert_eq!(recorded(&c, "fine").await, (1, None));
    let (_, error) = recorded(&c, "source").await;
    assert_eq!(error.unwrap(), "the body is larger than 1000 bytes");
    let (_, error) = recorded(&c, "list").await;
    assert!(error.unwrap().contains("feeds.max_download_mib"));

    for id in ["source", "list"] {
        c.state.feeds.clear_last_check(id);
    }
    let r = ui(&c, Method::PUT, "/settings").json(&json!({"feeds": {"max_download_mib": 2}}));
    let r = r.send().await.unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    wait_until("the list's next check", || async {
        recorded(&c, "list").await == (2, None)
    })
    .await;
    assert!(!c.state.feeds.is_checking("source"));
    assert_eq!(recorded(&c, "source").await.0, 1);
}

/// A check ends before the disk is full, with an error that says so, and leaves nothing behind. A small file
/// needs little more than what stays free.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_ends_before_the_disk_is_full() {
    let time = ManualTime::new();
    let (_srv, c) = setup(&time).await;
    let reserve = picket_core::logs::room::RESERVE;
    common::set_free(c.dir.path(), reserve);
    let list = |id: &str| {
        let mut list = feed(id, json!({"url": url("list")}));
        list["provider"] = json!("http");
        list
    };
    create_feed(&c, list("full")).await;
    let idle = async |id: &str, n: i64| {
        wait_until("the check", || async {
            checks(&c, id).await == n && !c.state.feeds.is_checking(id) && !c.state.feeds.is_busy(id)
        })
        .await;
    };
    idle("full", 1).await;
    let (_, error) = recorded(&c, "full").await;
    let error = error.unwrap();
    assert!(
        error.contains(
            "the data directory's disk has 512 MiB free, and this needs 513 MiB, of which 512 MiB stay free"
        ),
        "{error}"
    );
    assert_eq!(staged(&c), 0);

    common::set_free(c.dir.path(), reserve + (17 << 20));
    check_provider(&c, "full").await;
    idle("full", 2).await;
    assert_eq!(recorded(&c, "full").await, (2, None));
}
