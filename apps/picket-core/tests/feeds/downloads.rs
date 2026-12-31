//! Large downloads: a check ends before the disk is full.

use std::sync::Arc;
use std::time::Duration;

use crate::common;

use common::Core;
use common::feeds::{check_provider, checks, create_feed, wait_until};
use picket_core::clock::ManualTime;
use picket_download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, Normalized, ProviderCheck, Req,
};
use picket_provider_sdk::testkit::{Reply, ReplyBody, TestServer};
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

/// The files of checks in `staging/`.
fn staged(c: &Core) -> usize {
    let entries = std::fs::read_dir(c.dir.path().join("staging")).unwrap();
    entries.count()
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
