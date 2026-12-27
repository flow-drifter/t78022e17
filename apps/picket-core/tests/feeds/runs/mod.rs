//! Feed runs end to end, around holds, run order, unfinished runs, retention and deleted feeds
//! (feeds.md §3, §5, §8; storage.md §3–§4; core.md §3, §9; feed-scheduling.md §5–§6;
//! providers.md §2–§3; api.md §7): a running core with download providers pointed at a local
//! HTTPS server.

use crate::common;
use crate::common::FileSave;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::feeds::{check_now, create_feed, ui, update_feed, url, wait_until};
use common::{Core, client};
use picket_core::scheduler::{HeavyJob, Step};
use picket_provider_sdk::testkit::{Reply, Seen, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use futures_util::StreamExt as _;
use jiff::Timestamp;

const HOST: &str = "lists.example";

async fn core_with(srv: Option<&TestServer>, patch: Option<Value>) -> Core {
    core_with_time(srv, patch, None).await
}

async fn core_with_time(
    srv: Option<&TestServer>,
    patch: Option<Value>,
    time: Option<picket_core::clock::ManualTime>,
) -> Core {
    let mut p = json!({"web": {"tls": "off"}});
    if let Some(extra) = patch
        && let (Some(a), Some(b)) = (p.as_object_mut(), extra.as_object())
    {
        for (k, v) in b {
            a.insert(k.clone(), v.clone());
        }
    }
    common::start_core_with(
        Some(p),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time,
            feed_http: srv
                .map(picket_download::testkit::http_options)
                .unwrap_or_default(),
            ..Default::default()
        },
    )
    .await
}

async fn get_json(c: &Core, path: &str) -> Value {
    let r = client()
        .get(url(c, path))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{path}");
    r.json().await.unwrap()
}

async fn delete_feed(c: &Core, id: &str) {
    let r = ui(c, Method::DELETE, &format!("/feeds/{id}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    let v: Value = r.json().await.unwrap();
    assert_eq!(st, StatusCode::OK, "{v}");
    // The tests' one-feed providers go with their feed (a provider can't be deleted while a feed
    // uses it), so the feed can be created again with its id.
    let r = ui(c, Method::DELETE, &format!("/feed-providers/{id}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(
        r.status() == StatusCode::OK || r.status() == StatusCode::NOT_FOUND,
        "{}",
        r.status()
    );
}

async fn q_i64(c: &Core, sql: &str, feed: &str) -> i64 {
    let (sql, f) = (sql.to_string(), feed.to_string());
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&sql, [f], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

async fn exec(c: &Core, sql: &str) {
    let sql = sql.to_string();
    c.state
        .db
        .write(move |db| {
            db.execute_batch(&sql)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

async fn runs(c: &Core, feed: &str) -> i64 {
    q_i64(c, "SELECT count(*) FROM feed_runs WHERE feed_id = ?1", feed).await
}

async fn checks(c: &Core, feed: &str) -> i64 {
    q_i64(
        c,
        "SELECT count(*) FROM feed_checks WHERE feed_id = ?1 AND method <> 'bootstrap'",
        feed,
    )
    .await
}

fn open_keys(c: &Core, feed: &str) -> Vec<String> {
    common::feeds::open_entry_keys(c, feed)
}

/// `id:status:kind:source_run` per run, oldest first.
async fn run_list(c: &Core, feed: &str) -> Vec<(i64, String, String, Option<i64>)> {
    let f = feed.to_string();
    c.state
        .db
        .read(move |db| {
            let mut st = db.prepare(
                "SELECT id, status, coalesce(kind, ''), source_run FROM feed_runs WHERE feed_id = ?1 ORDER BY id",
            )?;
            let v = st
                .query_map([f], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
        .unwrap()
}

async fn newest_run(c: &Core, feed: &str) -> Value {
    let v = get_json(c, &format!("/feeds/{feed}/runs?limit=1")).await;
    v["items"][0].clone()
}

/// Waits until the wall clock is past the newest time a run of `feed` stamped (`downloaded_at`:
/// an import's run time, a download's time, a re-ingest's or an expiry's start; all read the
/// system clock in these cores), so the next run's times differ from it.
async fn clock_past_runs(c: &Core, feed: &str) {
    let newest: String = {
        let f = feed.to_string();
        c.state
            .db
            .read(move |db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT max(downloaded_at) FROM feed_runs WHERE feed_id = ?1",
                    [f],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap()
    };
    wall_clock_past(&newest).await;
}

/// Waits until the system wall clock is past `t`, a stored timestamp.
async fn wall_clock_past(t: &str) {
    let t: Timestamp = t.parse().unwrap();
    common::wait::poll("the wall clock to pass an earlier stamp", || async move {
        Timestamp::now() > t
    })
    .await;
}

/// The bytes each manual upload of `feed` has spooled so far: an upload past its admission (its
/// slot and spool share taken) spools its body into one staged file in `staging/`
/// (`manual::spool_body`), which grows as the body arrives.
fn spooling(c: &Core, feed: &str) -> Vec<u64> {
    let prefix = format!("feed-{feed}-");
    let Ok(dir) = std::fs::read_dir(c.state.data_dir.join("staging")) else {
        return vec![];
    };
    dir.filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with(&prefix) && name.ends_with(".part")
        })
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .collect()
}

/// Replay's rule (storage.md §3): an entry is live at run r when `first_run ≤ r < removed_run`,
/// so no entry may be closed by a run older than the one that added it.
fn assert_replayable(c: &Core, feed: &str) {
    let bad = common::feeds::stored(c, feed)
        .iter()
        .filter(|r| r.removed_run.is_some_and(|x| x < r.first_run))
        .count();
    assert_eq!(
        bad, 0,
        "entries closed by an older run than the one that added them"
    );
}

async fn alert_state(c: &Core, key: &str) -> Option<String> {
    c.state.alerts.get_by_key(key).await.unwrap().map(|a| {
        serde_json::to_value(a.state)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    })
}

/// A server whose list body tests change.
async fn list_server() -> (TestServer, Arc<Mutex<String>>) {
    let body = Arc::new(Mutex::new(String::new()));
    let b = body.clone();
    let srv = TestServer::start(&[HOST], move |_s: &Seen| Reply::ok(b.lock().unwrap().clone())).await;
    (srv, body)
}

fn names(prefix: &str, n: usize) -> String {
    (0..n).map(|i| format!("{prefix}{i}.example\n")).collect()
}

/// A `plain` http feed with a tight change-ratio gate (5 changes on a 50-entry list).
fn feed_def(id: &str, domains_as: &str) -> Value {
    json!({"id": id, "name": "F", "provider": "http", "provider_config": {"url": format!("https://{HOST}/{id}.txt")},
           "format": "plain", "format_options": {"domains_as": domains_as},
           "update_gates": {"max_change_ratio": 0.1, "min_change_allowance": 5, "confirm_after": "1h"}})
}

async fn first_run(c: &Core, feed: &str) {
    wait_until("the first run", || async {
        runs(c, feed).await >= 1 && !c.state.feeds.is_busy(feed)
    })
    .await;
}

/// The feed can be idle between reading the applied file again and judging the held one.
/// The latter updates its row in place, so the run count alone cannot show it finished.
async fn wait_for_held_subdomains(c: &Core, feed: &str) {
    let sql = "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND status = 'held'
                 AND params_json ->> '$.domains_as' = 'subdomains'";
    wait_until("the held download to be read with subdomains", || async {
        q_i64(c, sql, feed).await == 1 && !c.state.feeds.is_busy(feed)
    })
    .await;
}

/// `confirm_after` has passed for the current hold.
async fn age_hold(c: &Core, feed: &str) {
    exec(
        c,
        &format!("UPDATE feed_state SET held_since = '2020-01-01T00:00:00.000000Z' WHERE feed_id = '{feed}'"),
    )
    .await;
}

/// Stores `text` as a blob (as a download would) and returns its BLAKE3.
async fn store_blob(c: &Core, feed: &str, text: &[u8]) -> String {
    let staging = c.state.data_dir.join("staging");
    let mut w = picket_core::modules::download::ctx::stage_sync_in(&staging, feed, 1 << 24).unwrap();
    w.write(text).unwrap();
    let mut f = w.finish().unwrap();
    let b3 = f.blake3().to_string();
    let tmp = f.take_temp_path().unwrap();
    let dst = picket_core::blobs::path(&c.state.data_dir, &b3).unwrap();
    std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
    std::fs::rename(tmp, &dst).unwrap();
    let size = std::fs::metadata(&dst).unwrap().len();
    let b = b3.clone();
    c.state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            picket_core::blobs::register(&tx, &b, "download", size, &picket_core::clock::host_now_ts())?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    b3
}

/// A download's run, as a check of the feed's current source would queue it.
async fn download_job(c: &Core, feed: &str, blob: String) -> picket_core::feeds::ingest::IngestJob {
    let source_gen = source_gen(c, feed).await;
    let guard = picket_core::feeds::JobGuard::new(c.state.clone(), feed);
    picket_core::feeds::ingest::IngestJob::new(
        c.state.clone(),
        feed,
        picket_core::feeds::ingest::Work::Download(picket_core::feeds::ingest::DownloadInput {
            blob,
            version: "v-test".into(),
            updated_at: Timestamp::now(),
            downloaded_at: Timestamp::now(),
            state: json!({}),
            source_gen,
        }),
        guard,
    )
}

/// The feed's current source generation.
async fn source_gen(c: &Core, feed: &str) -> Option<i64> {
    let f = feed.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(picket_core::feeds::store::source_gen(db, &f)?))
        .await
        .unwrap()
}

async fn retention_pass(c: &Core) {
    use picket_core::retention::RetentionHook;
    let hook = picket_core::feeds::retention::FeedRetention::of(&c.state);
    while hook
        .step(&picket_core::retention::RetentionCx::of(&c.state))
        .await
        .unwrap()
        == Step::More
    {}
}

/// A server for the in-flight races: `/<feed>.txt` serves `a` names, slowly (one chunk after
/// `delay`) once `slow` is set, with ETag `"v1"` (fast) or `"v2"` (slow); `/new.txt` serves `c`
/// names at once with ETag `"v3"`. A matching `If-None-Match` gets 304.
async fn race_server(delay: Duration) -> (TestServer, Arc<std::sync::atomic::AtomicBool>) {
    use picket_provider_sdk::testkit::ReplyBody;
    use std::sync::atomic::{AtomicBool, Ordering};
    let slow = Arc::new(AtomicBool::new(false));
    let s = slow.clone();
    let srv = TestServer::start(&[HOST], move |seen: &Seen| {
        let new = seen.path.trim_end_matches('/') == "/new.txt";
        let slow = s.load(Ordering::SeqCst);
        let tag = match (new, slow) {
            (true, _) => "\"v3\"",
            (false, true) => "\"v2\"",
            (false, false) => "\"v1\"",
        };
        if seen.header("if-none-match") == Some(tag) {
            return Reply::status(304).header("etag", tag);
        }
        if new {
            return Reply::ok(names("c", 50)).header("etag", tag);
        }
        if !slow {
            return Reply::ok(names("a", 50)).header("etag", tag);
        }
        Reply {
            status: 200,
            headers: vec![
                ("content-type".into(), "text/plain".into()),
                ("etag".into(), tag.into()),
            ],
            body: ReplyBody::Slow {
                chunk: bytes::Bytes::from(format!("{}{}", names("a", 50), names("b", 1))),
                count: 1,
                delay,
            },
        }
    })
    .await;
    (srv, slow)
}

/// Starts a check of `feed` whose download is slow, and waits until its request is in flight.
async fn start_slow_check(c: &Core, srv: &TestServer, slow: &std::sync::atomic::AtomicBool, feed: &str) {
    srv.clear();
    slow.store(true, std::sync::atomic::Ordering::SeqCst);
    c.state.feeds.clear_last_check(feed);
    let _ = c
        .state
        .feeds
        .trigger_provider(&c.state, feed, picket_core::feeds::Cause::CheckNow);
    wait_until("the in-flight request", || async { !srv.seen().is_empty() }).await;
}

/// What browsing and export show of a feed (#185): the entry list, the JSON export (without its
/// `exported_at`), the file export (without its `exported_at` line) and the export size.
async fn visible(c: &Core, feed: &str) -> (Value, Value, String, Value) {
    let items = get_json(c, &format!("/feeds/{feed}/entries?limit=500")).await["items"].clone();
    let mut export = get_json(c, &format!("/feeds/{feed}/export")).await;
    export["exported_at"] = Value::Null;
    let r = client()
        .get(url(c, &format!("/feeds/{feed}/export?as=file")))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let file = r
        .text()
        .await
        .unwrap()
        .lines()
        .filter(|l| !l.contains("exported_at"))
        .collect::<Vec<_>>()
        .join("\n");
    let size = get_json(c, &format!("/feeds/{feed}/export-size")).await;
    (items, export, file, size)
}

/// The listed entries' rules, in the list's order.
fn raws(items: &Value) -> Vec<String> {
    items
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["raw"].as_str().unwrap().to_string())
        .collect()
}

/// Steps a run to its final transaction: its segment is written, and nothing is published.
async fn step_to_final(job: &mut picket_core::feeds::ingest::IngestJob) {
    for _ in 0..50 {
        if job.applied() {
            return;
        }
        assert_eq!(job.step().await.unwrap(), Step::More);
    }
    panic!("the run never reached its final transaction");
}

/// Saves `text` as manual feed `feed`'s file and waits for the run, its `n`th.
async fn save_and_run(c: &Core, feed: &str, n: i64, text: String) {
    // The feed has no file before its first save.
    let version = match n {
        1 => Value::Null,
        _ => get_json(c, &format!("/feeds/{feed}/file")).await["version"].clone(),
    };
    let r = ui(c, Method::PUT, &format!("/feeds/{feed}/file"))
        .base_version(&version)
        .header("content-type", "text/plain")
        .body(text)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the save's run", || async {
        runs(c, feed).await == n && !c.state.feeds.is_busy(feed)
    })
    .await;
}

mod block_syntax;
mod checks;
mod edits_and_deletions;
mod holds;
mod hostname_policy;
mod rebuilds;
mod replays;
mod rereads;
mod restarts;
mod retention;
mod sizes;
mod unfinished_runs;
