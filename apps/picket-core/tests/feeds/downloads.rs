//! Slow and large downloads: an edit of a provider ends the check that still downloads its old source, with
//! its slots, files and scratch folder; a source file has the limit its module gives; and a check ends before
//! the disk is full.

use std::sync::Arc;
use std::time::Duration;

use crate::common;

use common::Core;
use common::feeds::{check_provider, checks, config_seen, create_feed, ui, wait_until};
use jiff::Timestamp;
use picket_core::clock::{ManualTime, far_away_schedule};
use picket_download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, Normalized, ProviderCheck, Req,
};
use picket_provider_sdk::testkit::{Reply, ReplyBody, Seen, TestServer};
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
    /// Else a check whose download goes on for ten seconds of real time gives its place to the next.
    fn keeps_slot_while_downloading(&self) -> bool {
        true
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
            ..Default::default()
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
    let settings = json!({"web": {"tls": "off", "session_idle": "12h"}, "feeds": {"max_download_mib": 1}});
    let c = common::start_core_with(Some(settings), options(&srv, time)).await;
    (srv, c)
}

/// Core with `srv` as the internet, on `time`.
fn options(srv: &TestServer, time: &ManualTime) -> picket_core::run::StartOptions {
    let mut opts = picket_core::run::StartOptions {
        release_dir: "/nonexistent/picket-core/edge".into(),
        feed_http: picket_download::client::HttpOptions {
            idle_timeout: Duration::from_secs(24 * 3600),
            ..picket_download::testkit::http_options(srv)
        },
        time: Some(time.clone()),
        disk_space: common::test_disk,
        ..Default::default()
    };
    Arc::make_mut(&mut opts.modules.downloads)
        .register(Arc::new(Source))
        .unwrap();
    opts
}

fn feed(id: &str, config: Value) -> Value {
    json!({"id": id, "name": id, "format": "plain", "provider": "source", "provider_config": config})
}

fn url(path: &str) -> String {
    format!("https://{HOST}/{path}")
}

/// Saves the provider with `change` made, and waits until its schedule and its checks follow it.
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
    // Core applies it in the background: a clock moved before that still starts what the old schedule wants.
    config_seen(c).await;
}

/// The files of checks in `staging/`.
fn staged(c: &Core) -> usize {
    let entries = std::fs::read_dir(c.dir.path().join("staging")).unwrap();
    entries.count()
}

async fn asked(srv: &TestServer, path: &str, times: usize) {
    wait_until("the request", || async {
        let asked = |s: &&Seen| s.path == path && s.query.is_none();
        srv.seen().iter().filter(asked).count() >= times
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

#[derive(Clone, Copy, PartialEq)]
enum End {
    Killed,
    /// An orderly stop, after which so many checks that an earlier end cut off stay open.
    Stopped(i64),
}
use End::{Killed, Stopped};

/// Starts a core on a copy of `c`'s data directory, as it is now or after an orderly stop.
async fn again(c: Core, srv: &TestServer, time: &ManualTime, end: End) -> Core {
    let dir = tempfile::tempdir().unwrap();
    if end == Killed {
        common::snapshot_dir(c.dir.path(), dir.path());
    }
    c.stop.cancel();
    if let Stopped(waiting) = end {
        let open = "SELECT count(*) FROM feed_provider_state WHERE check_started_at IS NOT NULL";
        wait_until("the stop to be stored", || async {
            let read = move |db: &mut rusqlite::Connection| {
                Ok::<_, anyhow::Error>(db.query_row(open, [], |r| r.get::<_, i64>(0))?)
            };
            c.state.db.write(read).await.unwrap() == waiting
        })
        .await;
        common::snapshot_dir(c.dir.path(), dir.path());
    }
    let init = c.init.clone();
    drop(c);
    common::start_core_in(dir, init, options(srv, time)).await
}

/// A check that core didn't survive waits longer before each further try, as after an error: if it is what ends
/// core, it doesn't do so over and over. That raises no alert, and a check that ends well clears it.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_that_core_did_not_survive_waits_before_it_is_tried_again() {
    let time = ManualTime::new();
    let (srv, mut c) = setup(&time).await;
    create_feed(&c, feed("p", json!({"url": url("slow")}))).await;
    for (tries, minutes) in [(1, 1), (2, 2), (3, 4)] {
        asked(&srv, "/slow", tries).await;
        // As it is stored.
        let began = Timestamp::from_microsecond(c.state.clock.now().as_microsecond()).unwrap();
        c = again(c, &srv, &time, Killed).await;
        let wait = jiff::SignedDuration::from_mins(minutes);
        assert_eq!(c.state.feeds.retry_pending("p"), Some(began + wait));
        if tries == 1 {
            // An orderly stop meanwhile doesn't end the wait, though it forgets the check that runs.
            create_feed(&c, feed("other", json!({"url": url("slow?other")}))).await;
            wait_until("the other check", || async {
                srv.seen().iter().any(|s| s.query.is_some())
            })
            .await;
            c = again(c, &srv, &time, Stopped(1)).await;
            assert_eq!(c.state.feeds.retry_pending("other"), None);
            // It would keep the module's only slot.
            edit(&c, "other", |p| p["enabled"] = json!(false)).await;
            assert_eq!(c.state.feeds.retry_pending("p"), Some(began + wait));
        }
        assert!(!c.state.feeds.is_checking("p"));
        time.advance(Duration::from_secs(60 * minutes.unsigned_abs()));
    }
    asked(&srv, "/slow", 4).await;
    let alert = c.state.alerts.get_by_key("feed_provider_down:p").await;
    assert!(alert.unwrap().is_none());
    edit(&c, "p", |p| p["config"] = json!({"url": url("list")})).await;
    wait_until("the new source's check", || async {
        checks(&c, "p").await == 1 && !c.state.feeds.is_checking("p")
    })
    .await;
    c = again(c, &srv, &time, Killed).await;
    assert_eq!(c.state.feeds.retry_pending("p"), None);
}

/// Only a check that ran its module can be what ended core: one that waited for its slot doesn't wait longer.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_that_waited_for_its_slot_when_core_was_killed_starts_again_at_once() {
    let time = ManualTime::new();
    let (srv, c) = setup(&time).await;
    create_feed(&c, feed("p", json!({"url": url("slow")}))).await;
    asked(&srv, "/slow", 1).await;
    let light = &c.state.scheduler.light;
    // The checks there are then, all in this lane. Its depth before each isn't what to count from: that can
    // include a short job of Core's own, which ends meanwhile. Such a job can end the wait early: then the check
    // may not have asked for its slot yet, and the next start treats it the same.
    for (all, id) in [(2, "second"), (3, "third")] {
        create_feed(&c, feed(id, json!({"url": url("slow")}))).await;
        // The module's only slot is taken.
        let feeds = &c.state.feeds;
        let waits = || async { feeds.is_checking(id) && light.depth() >= all };
        if !common::wait::poll_within(Duration::from_secs(120), waits).await {
            // A check that ends before it asks for its slot is put off by a time that this clock doesn't reach.
            panic!(
                "{id} doesn't wait for the slot: checking {}, depth {}, now {}, due {:?}, retry {:?}, recorded {:?}",
                feeds.is_checking(id),
                light.depth(),
                time.now(),
                feeds.next_due(id),
                feeds.retry_pending(id),
                recorded(&c, id).await,
            );
        }
    }
    let c = again(c, &srv, &time, Killed).await;
    assert!(c.state.feeds.retry_pending("p").is_some());
    for id in ["second", "third"] {
        assert_eq!(c.state.feeds.retry_pending(id), None, "{id}");
    }
    time.advance(Duration::from_secs(60));
    asked(&srv, "/slow", 2).await;
}

/// A check is recorded for its provider first, and for its feeds afterwards. When core ends in between, the check
/// is repeated, whatever the schedule says, and after any end but an orderly stop it waits first.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_whose_feeds_were_not_recorded_is_repeated() {
    for end in [Killed, Stopped(0)] {
        let time = ManualTime::new();
        let (srv, c) = setup(&time).await;
        create_feed(&c, feed("p", json!({"url": url("another")}))).await;
        let checked = async |c: &Core, n: i64| {
            wait_until("the check", || async {
                checks(c, "p").await == n && !c.state.feeds.is_checking("p") && !c.state.feeds.is_busy("p")
            })
            .await;
        };
        checked(&c, 1).await;
        // Its next time is far away.
        edit(&c, "p", |p| {
            p["trigger"] = json!({"kind": "cron", "cron": far_away_schedule()})
        })
        .await;
        // The step for the feed fails, so all is stored as when core ends right before it.
        let refuse =
            "CREATE TRIGGER refuse BEFORE INSERT ON feed_checks BEGIN SELECT RAISE(ABORT, 'no'); END";
        exec(&c, refuse).await;
        c.state.feeds.clear_last_check("p");
        let began = Timestamp::from_microsecond(c.state.clock.now().as_microsecond()).unwrap();
        let r = ui(&c, Method::POST, "/feed-providers/p/check").json(&json!({}));
        assert!(r.send().await.unwrap().status().is_success());
        wait_until("the provider's part", || async {
            recorded(&c, "p").await.0 == 2 && !c.state.feeds.is_checking("p")
        })
        .await;
        exec(&c, "DROP TRIGGER refuse").await;

        let c = again(c, &srv, &time, end).await;
        let wait = (end == Killed).then(|| began + jiff::SignedDuration::from_mins(1));
        assert_eq!(c.state.feeds.retry_pending("p"), wait);
        assert_eq!(checks(&c, "p").await, 1);
        // The wait, and the provider's shortest interval.
        time.advance(Duration::from_secs(600));
        checked(&c, 2).await;
        assert_eq!(recorded(&c, "p").await, (3, None));
        // It is over: another start repeats nothing.
        let c = again(c, &srv, &time, end).await;
        assert_eq!(c.state.feeds.retry_pending("p"), None);
        let next = c.state.feeds.next_due("p").unwrap();
        assert!(next > time.now() + jiff::SignedDuration::from_hours(1), "{next}");
    }
}

/// Recording the feeds can be what ends core, though the provider's part of the check was a success. So each end in
/// a row makes the wait longer, wherever in the check it comes, until a check has ended.
#[tokio::test(flavor = "multi_thread")]
async fn ends_of_core_count_until_a_check_has_recorded_its_feeds() {
    // With one of them all is stored as when core ends right before that part.
    let feeds =
        "CREATE TRIGGER feeds BEFORE INSERT ON feed_checks WHEN (SELECT 1 FROM refuse WHERE part = 'feeds')
                 BEGIN SELECT RAISE(ABORT, 'no'); END";
    let provider = "CREATE TRIGGER provider BEFORE INSERT ON feed_provider_checks
                    WHEN (SELECT 1 FROM refuse WHERE part = 'provider') BEGIN SELECT RAISE(ABORT, 'no'); END";
    let time = ManualTime::new();
    let (srv, mut c) = setup(&time).await;
    create_feed(&c, feed("p", json!({"url": url("another")}))).await;
    wait_until("the first check", || async {
        checks(&c, "p").await == 1 && !c.state.feeds.is_checking("p") && !c.state.feeds.is_busy("p")
    })
    .await;
    // Its next time is far away.
    edit(&c, "p", |p| {
        p["trigger"] = json!({"kind": "cron", "cron": far_away_schedule()})
    })
    .await;
    exec(&c, "CREATE TABLE refuse (part TEXT)").await;
    exec(&c, feeds).await;
    exec(&c, provider).await;

    let mut recorded_before = 1;
    for (refused, end, minutes) in [
        ("feeds", Killed, Some(1)),
        ("feeds", Killed, Some(2)),
        ("provider", Killed, Some(4)),
        ("feeds", Killed, Some(8)),
        // It isn't one more, and those before still count.
        ("feeds", Stopped(0), None),
        ("feeds", Killed, Some(16)),
        // A check that ends.
        ("", Stopped(0), None),
        ("feeds", Killed, Some(1)),
    ] {
        exec(&c, "DELETE FROM refuse").await;
        if refused == "provider" {
            exec(&c, "INSERT INTO refuse VALUES ('provider')").await;
        } else if refused == "feeds" {
            exec(&c, "INSERT INTO refuse VALUES ('feeds')").await;
        }
        // The wait after the end before, and the provider's shortest interval.
        time.advance(Duration::from_secs(20 * 60));
        let began = Timestamp::from_microsecond(c.state.clock.now().as_microsecond()).unwrap();
        // The first one, and the one after a check that ended. The others are repeated by themselves.
        if minutes == Some(1) {
            c.state.feeds.clear_last_check("p");
            let r = ui(&c, Method::POST, "/feed-providers/p/check").json(&json!({}));
            assert!(r.send().await.unwrap().status().is_success());
        }
        recorded_before += i64::from(refused != "provider");
        wait_until("the check", || async {
            let ran = state(&c, "check_started_at").await == refused_since(refused, began)
                && recorded(&c, "p").await == (recorded_before, None);
            ran && !c.state.feeds.is_checking("p") && !c.state.feeds.is_busy("p")
        })
        .await;
        assert_eq!(
            state(&c, "failures").await,
            "0",
            "no failure of the provider's own"
        );
        c = again(c, &srv, &time, end).await;
        let wait = minutes.map(|m| began + jiff::SignedDuration::from_mins(m));
        assert_eq!(c.state.feeds.retry_pending("p"), wait, "{refused:?} {minutes:?}");
    }
    let alert = c.state.alerts.get_by_key("feed_provider_down:p").await;
    assert!(alert.unwrap().is_none());
}

/// The start mark of a check that began at `began` and was `refused` a part; none after one that ended.
fn refused_since(refused: &str, began: Timestamp) -> String {
    if refused.is_empty() {
        return "none".into();
    }
    picket_core::util::ts(&began)
}

/// A column of the state of the provider `p`.
async fn state(c: &Core, column: &'static str) -> String {
    let read = move |db: &mut rusqlite::Connection| {
        let sql = format!(
            "SELECT coalesce(CAST({column} AS TEXT), 'none') FROM feed_provider_state WHERE provider_id = 'p'"
        );
        Ok::<_, anyhow::Error>(db.query_row(&sql, [], |r| r.get(0))?)
    };
    c.state.db.write(read).await.unwrap()
}

async fn exec(c: &Core, sql: &'static str) {
    let run = move |db: &mut rusqlite::Connection| Ok::<_, anyhow::Error>(db.execute_batch(sql)?);
    c.state.db.write(run).await.unwrap();
}

/// A check that an orderly stop cuts off didn't fail: it starts again in core's first minute, however often that
/// happens.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_cut_off_by_an_orderly_stop_starts_again_with_core() {
    let time = ManualTime::new();
    let (srv, mut c) = setup(&time).await;
    create_feed(&c, feed("p", json!({"url": url("slow")}))).await;
    for tries in 1..=3 {
        asked(&srv, "/slow", tries).await;
        c = again(c, &srv, &time, Stopped(0)).await;
        assert_eq!(c.state.feeds.retry_pending("p"), None);
        time.advance(Duration::from_secs(60));
    }
    asked(&srv, "/slow", 4).await;
    // Nothing of it is recorded as a failure, nor counted as one.
    assert_eq!(recorded(&c, "p").await, (0, None));
    let failures = |db: &mut rusqlite::Connection| {
        let row = db.query_row(
            "SELECT failures, failing_since FROM feed_provider_state",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)),
        )?;
        Ok::<_, anyhow::Error>(row)
    };
    assert_eq!(c.state.db.write(failures).await.unwrap(), (0, None));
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
