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
use picket_core::modules::download::testkit::{Reply, Seen, TestServer};
use picket_core::scheduler::{HeavyJob, Step};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const HOST: &str = "lists.example";

async fn core_with(srv: Option<&TestServer>, patch: Option<Value>) -> Core {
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
            feed_http: srv.map(|s| s.http_options()).unwrap_or_default(),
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
            picket_core::blobs::register(&tx, &b, "download", size)?;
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
            trigger_cron: false,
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
    while hook.step(&picket_core::retention::RetentionCx::of(&c.state)).await.unwrap() == Step::More {}
}

/// F1, F12: a held run confirmed after a re-ingest is applied under a new, newer id (the
/// waiting row moves there, `source_run` keeps its old id), so the next re-ingest reads the
/// confirmed blob; a re-ingest while a run is held leaves `feed_held` open and the hold's start
/// as it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirmed_held_run_takes_a_new_id_after_a_reingest() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("f", "exact")).await;
    first_run(&c, "f").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "f").await;
    let held = newest_run(&c, "f").await;
    assert_eq!(held["status"], "held");
    let held_id = held["id"].as_i64().unwrap();
    assert_eq!(alert_state(&c, "feed_held:f").await.as_deref(), Some("open"));
    let since_before: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT held_since FROM feed_state WHERE feed_id = 'f'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(since_before.is_some());
    // An edit while held: a re-ingest of the applied blob A. The hold keeps waiting (F12).
    update_feed(&c, "f", feed_def("f", "subdomains")).await;
    wait_until("the re-ingest", || async {
        runs(&c, "f").await >= 3 && !c.state.feeds.is_busy("f")
    })
    .await;
    assert_eq!(
        alert_state(&c, "feed_held:f").await.as_deref(),
        Some("open"),
        "a re-ingest accepts no version"
    );
    let since_after: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT held_since FROM feed_state WHERE feed_id = 'f'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        since_after, since_before,
        "the confirm_after window doesn't restart"
    );
    assert_eq!(get_json(&c, "/feeds/f/status").await["pending_update"]["run"], held_id);
    let reingest_id = run_list(&c, "f").await.last().unwrap().0;
    // confirm_after passed; the source still serves B: confirmed, under a new id.
    age_hold(&c, "f").await;
    check_now(&c, "f").await;
    wait_until("the confirmation", || async { !c.state.feeds.is_busy("f") }).await;
    let list = run_list(&c, "f").await;
    let confirmed = list.last().unwrap().clone();
    assert!(confirmed.0 > reingest_id, "{list:?}");
    assert_eq!(
        (confirmed.1.as_str(), confirmed.2.as_str(), confirmed.3),
        ("accepted", "download", Some(held_id)),
        "{list:?}"
    );
    assert!(
        !list.iter().any(|r| r.0 == held_id),
        "the waiting row moved: {list:?}"
    );
    // The old id still finds it.
    let r = get_json(&c, &format!("/feeds/f/runs/{held_id}")).await;
    assert_eq!(r["run"]["id"], confirmed.0);
    assert_eq!(r["run"]["source_run"], held_id);
    assert_eq!(alert_state(&c, "feed_held:f").await.as_deref(), Some("resolved"));
    assert!(open_keys(&c, "f").iter().all(|k| k.contains("example.b")));
    // The next edit re-ingests the latest applied blob: B, not the pre-hold A.
    update_feed(&c, "f", feed_def("f", "exact")).await;
    wait_until("the second re-ingest", || async {
        run_list(&c, "f").await.last().is_some_and(|r| r.0 > confirmed.0) && !c.state.feeds.is_busy("f")
    })
    .await;
    let keys = open_keys(&c, "f");
    assert!(
        keys.iter().all(|k| k.contains("example.b")),
        "{:?}",
        &keys[..3.min(keys.len())]
    );
    assert_replayable(&c, "f");
    // A revert to A is a change again (judged against B), not "unchanged".
    *body.lock().unwrap() = names("a", 50);
    check_now(&c, "f").await;
    assert_eq!(newest_run(&c, "f").await["status"], "held");
}

/// F1: an expiry sweep while a run is held, then the confirmation: run ids stay in the order
/// the runs changed entries.
#[tokio::test(flavor = "multi_thread")]
async fn an_expiry_sweep_during_a_hold_keeps_run_ids_in_order() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    c.state.clock.pin(true);
    *body.lock().unwrap() = names("a", 50);
    let mut def = feed_def("s", "exact");
    def["modes"] = json!({"dns": {"mode": "aggregate", "expire_after": "1h"}});
    create_feed(&c, def).await;
    first_run(&c, "s").await;
    // a45..a49 go missing: kept (aggregate), marked dropped, then aged past expire_after.
    *body.lock().unwrap() = names("a", 45);
    check_now(&c, "s").await;
    common::feeds::age_dropped(&c, "s", "2020-01-01T00:00:00.000000Z").await;
    // A whole new list: held.
    *body.lock().unwrap() = names("c", 50);
    check_now(&c, "s").await;
    let held = newest_run(&c, "s").await;
    assert_eq!(held["status"], "held");
    let held_id = held["id"].as_i64().unwrap();
    // The hourly sweep closes the expired entries under a new run.
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("the sweep", || async {
        run_list(&c, "s").await.iter().any(|r| r.1 == "entries_expired") && !c.state.feeds.is_busy("s")
    })
    .await;
    let sweep_id = run_list(&c, "s")
        .await
        .iter()
        .find(|r| r.1 == "entries_expired")
        .unwrap()
        .0;
    assert!(sweep_id > held_id);
    assert_eq!(
        alert_state(&c, "feed_held:s").await.as_deref(),
        Some("open"),
        "a sweep accepts no version"
    );
    age_hold(&c, "s").await;
    check_now(&c, "s").await;
    wait_until("the confirmation", || async { !c.state.feeds.is_busy("s") }).await;
    let list = run_list(&c, "s").await;
    let last = list.last().unwrap();
    assert!(last.0 > sweep_id, "{list:?}");
    assert_eq!((last.1.as_str(), last.3), ("accepted", Some(held_id)), "{list:?}");
    assert_replayable(&c, "s");
    let keys = open_keys(&c, "s");
    assert!(
        keys.iter().any(|k| k.contains("example.c")) && !keys.iter().any(|k| k.contains("example.a46")),
        "{keys:?}"
    );
}

/// F4: a confirmation judges the parse-error gate again with the current format; a held
/// adblock download read as `plain` is rejected, and the applied entries stay.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirmation_judges_parse_errors_with_the_current_format() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let rules = |p: &str| {
        (0..50)
            .map(|i| format!("||{p}{i}.example^\n"))
            .collect::<String>()
    };
    *body.lock().unwrap() = rules("a");
    let def = |format: &str| {
        json!({"id": "ab", "name": "AB", "provider": "http", "provider_config": {"url": format!("https://{HOST}/ab.txt")},
               "format": format, "update_gates": {"max_change_ratio": 0.1, "min_change_allowance": 5, "confirm_after": "1h"}})
    };
    create_feed(&c, def("adblock")).await;
    first_run(&c, "ab").await;
    let applied = open_keys(&c, "ab");
    assert_eq!(applied.len(), 50);
    *body.lock().unwrap() = rules("b");
    check_now(&c, "ab").await;
    let held = newest_run(&c, "ab").await;
    assert_eq!(held["status"], "held");
    // The format becomes plain: `||…^` lines are parse errors there.
    update_feed(&c, "ab", def("plain")).await;
    wait_until("the re-ingest", || async {
        runs(&c, "ab").await >= 3 && !c.state.feeds.is_busy("ab")
    })
    .await;
    age_hold(&c, "ab").await;
    check_now(&c, "ab").await;
    wait_until("the confirmation", || async { !c.state.feeds.is_busy("ab") }).await;
    let r = get_json(&c, &format!("/feeds/ab/runs/{}", held["id"])).await;
    assert_eq!(
        (r["run"]["status"].as_str(), r["run"]["gate"].as_str()),
        (Some("rejected"), Some("parse_errors")),
        "{r}"
    );
    assert_eq!(open_keys(&c, "ab"), applied, "nothing applied");
    assert!(get_json(&c, "/feeds/ab/status").await["pending_update"]["status"] != "held");
}

/// A confirmation still counts for the drop gate: a held run that drops 99 % or more (held
/// before the gate existed, with its params already saying the gate is on, so no re-gate judges
/// it first) is rejected when the source keeps serving it, and the applied entries stay.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirmation_is_rejected_by_the_drop_gate() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 200);
    let def = |update_gates: Value| {
        json!({"id": "d", "name": "D", "provider": "http", "provider_config": {"url": format!("https://{HOST}/d.txt")},
               "format": "plain", "update_gates": update_gates})
    };
    let base = json!({"max_change_ratio": 0.1, "min_change_allowance": 5, "confirm_after": "1h"});
    let mut off = base.clone();
    off["reject_drop_ratio"] = Value::Null;
    create_feed(&c, def(off)).await;
    first_run(&c, "d").await;
    let applied = open_keys(&c, "d");
    assert_eq!(applied.len(), 200);
    *body.lock().unwrap() = names("a", 1);
    check_now(&c, "d").await;
    let held = newest_run(&c, "d").await;
    assert_eq!(held["status"], "held", "{held}");
    // As if held before the upgrade: its params carry the default drop gate, as the feed's do.
    exec(
        &c,
        &format!(
            "UPDATE feed_runs SET params_json = json_set(params_json, '$.update_gates.reject_drop_ratio', 0.99) WHERE id = {}",
            held["id"]
        ),
    )
    .await;
    update_feed(&c, "d", def(base)).await;
    wait_until("the edit", || async { !c.state.feeds.is_busy("d") }).await;
    assert_eq!(newest_run(&c, "d").await["status"], "held", "no re-gate");
    age_hold(&c, "d").await;
    check_now(&c, "d").await;
    wait_until("the confirmation", || async { !c.state.feeds.is_busy("d") }).await;
    let r = get_json(&c, &format!("/feeds/d/runs/{}", held["id"])).await;
    assert_eq!(
        (r["run"]["status"].as_str(), r["run"]["gate"].as_str()),
        (Some("rejected"), Some("drop")),
        "{r}"
    );
    assert_eq!(open_keys(&c, "d"), applied, "nothing applied");
    assert!(get_json(&c, "/feeds/d/status").await["pending_update"]["status"] != "held");
    assert_eq!(alert_state(&c, "feed_held:d").await.as_deref(), Some("open"));
}

/// F5: an unchanged result confirms only the held run whose blob the source serves: with A
/// applied (and re-ingested), B held, and the source back to A, B is never applied; it is
/// superseded and `feed_held` resolves.
#[tokio::test(flavor = "multi_thread")]
async fn an_unchanged_check_confirms_only_the_run_the_source_serves() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("u", "exact")).await;
    first_run(&c, "u").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "u").await;
    let held = newest_run(&c, "u").await;
    assert_eq!(held["status"], "held");
    update_feed(&c, "u", feed_def("u", "subdomains")).await;
    wait_until("the re-ingest", || async {
        runs(&c, "u").await >= 3 && !c.state.feeds.is_busy("u")
    })
    .await;
    age_hold(&c, "u").await;
    // The source reverts to A: identical to the re-ingest's blob.
    *body.lock().unwrap() = names("a", 50);
    check_now(&c, "u").await;
    wait_until("the feed", || async { !c.state.feeds.is_busy("u") }).await;
    assert!(
        open_keys(&c, "u").iter().all(|k| k.contains("example.a")),
        "B must not be applied"
    );
    let r = get_json(&c, &format!("/feeds/u/runs/{}", held["id"])).await;
    assert_eq!(
        (r["run"]["status"].as_str(), r["run"]["gate"].as_str()),
        (Some("rejected"), Some("superseded")),
        "{r}"
    );
    assert_eq!(alert_state(&c, "feed_held:u").await.as_deref(), Some("resolved"));
    // Later unchanged checks confirm nothing either.
    check_now(&c, "u").await;
    assert!(open_keys(&c, "u").iter().all(|k| k.contains("example.a")));
    assert!(!run_list(&c, "u").await.iter().any(|r| r.1 == "held"));
}

/// feeds.md §5: the `http` Range rung never confirms a held run.
#[tokio::test(flavor = "multi_thread")]
async fn the_range_rung_never_confirms_a_held_run() {
    let body = Arc::new(Mutex::new(names("a", 50)));
    let b = body.clone();
    let srv = TestServer::start(&[HOST], move |s: &Seen| {
        let text = b.lock().unwrap().clone();
        if s.header("range").is_some() {
            let mut r = Reply::ok(text[..4096.min(text.len())].to_string()).header(
                "content-range",
                &format!("bytes 0-{}/{}", 4095.min(text.len() - 1), text.len()),
            );
            r.status = 206;
            return r;
        }
        Reply::ok(text)
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    create_feed(&c, feed_def("rg", "exact")).await;
    first_run(&c, "rg").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "rg").await;
    let held = newest_run(&c, "rg").await;
    assert_eq!(held["status"], "held");
    age_hold(&c, "rg").await;
    let n = runs(&c, "rg").await;
    check_now(&c, "rg").await;
    let last: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT method FROM feed_checks WHERE feed_id = 'rg' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(last, "range");
    assert_eq!(runs(&c, "rg").await, n);
    assert_eq!(
        newest_run(&c, "rg").await["status"],
        "held",
        "the Range rung confirms nothing"
    );
    assert!(open_keys(&c, "rg").iter().all(|k| k.contains("example.a")));
}

/// F13: an edit whose new parameters an in-flight run read, when that run ends held, still
/// re-ingests the applied blob (the comparison is with the latest applied run's parameters).
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_read_by_a_run_that_ends_held_still_reingests() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("e", "exact")).await;
    first_run(&c, "e").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "e").await;
    assert_eq!(newest_run(&c, "e").await["status"], "held");
    // As if the held run had read the edit while in flight: its parameters are the new ones.
    exec(
        &c,
        "UPDATE feed_runs SET params_json = json_set(params_json, '$.domains_as', 'subdomains') WHERE feed_id = 'e' AND status = 'held'",
    )
    .await;
    let n = runs(&c, "e").await;
    update_feed(&c, "e", feed_def("e", "subdomains")).await;
    wait_until("the re-ingest", || async {
        runs(&c, "e").await > n && !c.state.feeds.is_busy("e")
    })
    .await;
    let list = run_list(&c, "e").await;
    let last = list.last().unwrap();
    assert_eq!(
        (last.1.as_str(), last.2.as_str()),
        ("accepted", "reingest"),
        "{list:?}"
    );
    let p: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT json_extract(params_json, '$.domains_as') FROM feed_runs WHERE feed_id = 'e' AND status = 'accepted' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(p, "subdomains");
}

/// F14: the comparison with a held run (its blob parsed again) and the change counts run in
/// steps of their own, so a P0 delta can run between them.
#[tokio::test(flavor = "multi_thread")]
async fn the_held_comparison_runs_in_bounded_steps() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("st", "exact")).await;
    first_run(&c, "st").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "st").await;
    assert_eq!(newest_run(&c, "st").await["status"], "held");
    // A download within the held run's limit (one more name), driven step by step.
    let text = format!("{}extra.example\n", names("b", 50));
    let blob = store_blob(&c, "st", text.as_bytes()).await;
    let mut job = download_job(&c, "st", blob).await;
    let mut steps = 0;
    loop {
        steps += 1;
        if job.step().await.unwrap() == Step::Done {
            break;
        }
        assert!(steps < 100);
    }
    // Setup, parse, gates, count vs applied, parse held, count vs held, finalize.
    assert!(steps >= 7, "{steps} steps");
    let r = newest_run(&c, "st").await;
    assert_eq!(
        r["status"], "held",
        "within the held run's limit, but confirm_after hasn't passed: {r}"
    );
    drop(job);
}

/// An unreadable comparison cannot confirm a new candidate or strand it behind the old hold.
async fn held_blob_failure_starts_a_fresh_hold(damage: &str) {
    use std::io::Write;

    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("fallback", "exact")).await;
    first_run(&c, "fallback").await;
    let applied_keys = open_keys(&c, "fallback");
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "fallback").await;
    let held = newest_run(&c, "fallback").await;
    assert_eq!(held["status"], "held");
    age_hold(&c, "fallback").await;

    // Valid rules close enough to the candidate to confirm it if their digest is ignored.
    let blob = held["blob"].as_str().unwrap();
    let gz = picket_core::blobs::gz_path(&c.state.data_dir, blob).unwrap();
    let candidate = format!("{}extra.example\n", names("b", 50));
    match damage {
        "plain_digest" => {
            std::fs::remove_file(&gz).unwrap();
            std::fs::write(picket_core::blobs::path(&c.state.data_dir, blob).unwrap(), &candidate).unwrap();
        }
        "gzip_digest" => {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(candidate.as_bytes()).unwrap();
            std::fs::write(&gz, enc.finish().unwrap()).unwrap();
        }
        "invalid_gzip" => std::fs::write(&gz, b"damaged gzip").unwrap(),
        "missing" => std::fs::remove_file(&gz).unwrap(),
        _ => panic!("unknown damage: {damage}"),
    }
    let candidate_blob = blake3::hash(candidate.as_bytes()).to_hex().to_string();
    *body.lock().unwrap() = candidate;
    check_now(&c, "fallback").await;

    let fresh = newest_run(&c, "fallback").await;
    assert_eq!(fresh["status"], "held", "{fresh}");
    assert_eq!(fresh["gate"], "change_ratio");
    assert_eq!(fresh["blob"], candidate_blob);
    assert!(fresh["id"].as_i64().unwrap() > held["id"].as_i64().unwrap());
    assert_eq!(open_keys(&c, "fallback"), applied_keys);
    let old = get_json(&c, &format!("/feeds/fallback/runs/{}", held["id"])).await;
    assert_eq!(old["run"]["status"], "rejected");
    assert_eq!(alert_state(&c, "feed_held:fallback").await.as_deref(), Some("open"));
    let since: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT held_since FROM feed_state WHERE feed_id = 'fallback'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(
        picket_core::util::parse_ts(&since).unwrap()
            > picket_core::util::parse_ts("2020-01-01T00:00:00Z").unwrap()
    );

    // The provider can now confirm the new blob without reading the superseded damaged one.
    check_now(&c, "fallback").await;
    assert_eq!(newest_run(&c, "fallback").await["status"], "held");
    age_hold(&c, "fallback").await;
    check_now(&c, "fallback").await;
    let confirmed = newest_run(&c, "fallback").await;
    assert_eq!(confirmed["status"], "accepted", "{confirmed}");
    assert_eq!(open_keys(&c, "fallback").len(), 51);
    assert_eq!(alert_state(&c, "feed_held:fallback").await.as_deref(), Some("resolved"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_plain_digest_mismatch_starts_a_fresh_hold() {
    held_blob_failure_starts_a_fresh_hold("plain_digest").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_gzip_digest_mismatch_starts_a_fresh_hold() {
    held_blob_failure_starts_a_fresh_hold("gzip_digest").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_held_gzip_starts_a_fresh_hold() {
    held_blob_failure_starts_a_fresh_hold("invalid_gzip").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_held_blob_starts_a_fresh_hold() {
    held_blob_failure_starts_a_fresh_hold("missing").await;
}

/// F3, F2: a run stopped before its final transaction has published nothing, so retention
/// there finds nothing of it; a crash or a dropped job leaves the last finished set, with only
/// the run's registration to forget; and a finished run is never forgotten.
#[tokio::test(flavor = "multi_thread")]
async fn retention_around_an_unfinished_run_and_what_it_leaves() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "u", "name": "U", "provider": "manual", "format": "plain"}),
    )
    .await;
    let r = ui(&c, Method::PUT, "/feeds/u/file")
        .header("content-type", "text/plain").body("a.example\nb.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "u").await == 1 && !c.state.feeds.is_busy("u")
    })
    .await;
    assert_eq!(open_keys(&c, "u").len(), 2);
    // Retention may drop what was closed long ago: make the clock irrelevant.
    common::feeds::age_entries(&c, "u", "2020-01-01T00:00:00.000000Z").await;
    exec(
        &c,
        "UPDATE feed_runs SET downloaded_at = '2020-01-01T00:00:00.000000Z', confirmed_at = NULL",
    )
    .await;
    let before = common::feeds::stored(&c, "u");
    for round in 0..2 {
        let blob = store_blob(&c, "u", b"b.example\nc.example\n").await;
        let mut job = download_job(&c, "u", blob).await;
        // Up to its final transaction: the run's segment, which closes a.example, is written.
        step_to_final(&mut job).await;
        assert_eq!(
            common::feeds::stored(&c, "u"),
            before,
            "round {round}: the open run published nothing"
        );
        retention_pass(&c).await;
        assert_eq!(
            common::feeds::stored(&c, "u"),
            before,
            "round {round}: retention finds nothing of an open run"
        );
        if round == 0 {
            // A crash: the next start forgets the open run.
            std::mem::forget(job);
            picket_core::feeds::store::forget_open_runs(&c.state.db)
                .await
                .unwrap();
        } else {
            // A dropped job: its guard forgets the run.
            drop(job);
            wait_until("the run to be forgotten", || async {
                q_i64(&c, "SELECT count(*) FROM feed_runs_open WHERE feed_id = ?1", "u").await == 0
            })
            .await;
        }
        assert_eq!(
            common::feeds::stored(&c, "u"),
            before,
            "round {round}: the last finished set"
        );
        assert_eq!(runs(&c, "u").await, 1);
    }
    // A finished run is never forgotten, whoever asks (F2): the check is made inside the writer.
    let r = ui(&c, Method::PUT, "/feeds/u/file")
        .base_version(&get_json(&c, "/feeds/u/file").await["version"]).header("content-type", "text/plain").body("b.example\nd.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 2", || async {
        runs(&c, "u").await == 2 && !c.state.feeds.is_busy("u")
    })
    .await;
    let after = open_keys(&c, "u");
    let last = run_list(&c, "u").await.last().unwrap().0;
    assert!(
        !picket_core::feeds::store::forget_run(&c.state.db, last)
            .await
            .unwrap()
    );
    assert_eq!(runs(&c, "u").await, 2);
    assert_eq!(open_keys(&c, "u"), after, "the stored run's changes stay");
}

/// F7: a bundle version that records a run of a feed whose id holds `_` keeps that run.
#[tokio::test(flavor = "multi_thread")]
async fn retention_keeps_recorded_runs_of_feed_ids_with_underscores() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "my_feed", "name": "R", "provider": "manual", "format": "plain"}),
    )
    .await;
    let v1: Value = ui(&c, Method::PUT, "/feeds/my_feed/file")
        .header("content-type", "text/plain").body("a.example\n".to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    wait_until("run 1", || async {
        runs(&c, "my_feed").await == 1 && !c.state.feeds.is_busy("my_feed")
    })
    .await;
    let r = ui(&c, Method::PUT, "/feeds/my_feed/file")
        .base_version(&v1["version"]).header("content-type", "text/plain").body("b.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 2", || async {
        runs(&c, "my_feed").await == 2 && !c.state.feeds.is_busy("my_feed")
    })
    .await;
    let run1 = q_i64(&c, "SELECT min(id) FROM feed_runs WHERE feed_id = ?1", "my_feed").await;
    common::feeds::age_entries(&c, "my_feed", "2020-01-01T00:00:00.000000Z").await;
    exec(
        &c,
        &format!(
            "UPDATE feed_runs SET downloaded_at = '2020-01-01T00:00:00.000000Z', confirmed_at = '2020-01-01T00:00:00.000000Z' WHERE feed_id = 'my_feed';
             INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at)
               VALUES ('b', 'h', '{{}}', '{{\"my_feed\":{run1}}}', 'd', '2020-01-01T00:00:00.000000Z');"
        ),
    )
    .await;
    retention_pass(&c).await;
    assert_eq!(
        runs(&c, "my_feed").await,
        2,
        "run {run1} is recorded by a bundle version"
    );
    // The entries live at run 1 stay too (a.example, closed by run 2).
    let a = common::feeds::stored(&c, "my_feed")
        .iter()
        .filter(|r| r.key == "example.a")
        .count();
    assert_eq!(a, 1);
}

/// F6: entries a recorded run needs stay, and those of another feed that nothing needs go in
/// the same pass.
#[tokio::test(flavor = "multi_thread")]
async fn retention_keeps_what_a_recorded_run_needs_and_drops_the_rest() {
    use picket_core::feeds::testkit;
    use picket_core::store::record::RunRef;
    let c = core_with(None, None).await;
    for id in ["p", "q"] {
        create_feed(
            &c,
            json!({"id": id, "name": id, "provider": "manual", "format": "plain"}),
        )
        .await;
    }
    // 25,000 closed entries of `p` that a bundle version recording run 10 needs (closed by run
    // 11), and one entry of `q` that may go.
    let old = "2020-01-01T00:00:00.000000Z"
        .parse::<Timestamp>()
        .unwrap()
        .as_microsecond();
    let run = |id: u64| RunRef { id, at: old };
    let p: Vec<_> = (1..=25_000u64)
        .map(|i| {
            let mut r = testkit::name(i, &format!("p{i}.example"), run(1));
            r.removed = Some(run(11));
            r
        })
        .collect();
    testkit::put(&c.state, "p", Some(11), p).await.unwrap();
    let mut q = testkit::name(30_000, "q.example", run(1));
    q.removed = Some(run(12));
    testkit::put(&c.state, "q", Some(12), vec![q]).await.unwrap();
    exec(
        &c,
        "INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at)
           VALUES ('b', 'h', '{}', '{\"p\":10}', 'd', '2020-01-01T00:00:00.000000Z');",
    )
    .await;
    retention_pass(&c).await;
    assert_eq!(common::feeds::stored(&c, "q").len(), 0, "q's entry goes");
    assert_eq!(common::feeds::stored(&c, "p").len(), 25_000, "p's entries stay");
}

/// The ids of a feed's runs as the runs endpoint lists them, oldest first.
async fn listed_runs(c: &Core, feed: &str) -> Vec<i64> {
    let v = get_json(c, &format!("/feeds/{feed}/runs?limit=100")).await;
    let mut ids: Vec<i64> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    ids.sort_unstable();
    ids
}

/// #171: an entry's age is the time of the run that closed it, which the entry carries. With
/// runs kept a day and closed entries 30 days, passes two days on drop the row of the run that
/// closed `b.example` and keep the entry (it used to go on the second pass, its age unknown
/// without the run); once 30 days have passed, it goes.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_entry_keeps_its_age_without_its_closing_runs_row() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}, "retention": {"feed_runs": "1d", "feed_entries": "30d"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    create_feed(
        &c,
        json!({"id": "h", "name": "H", "provider": "manual", "format": "plain"}),
    )
    .await;
    let saves = [
        "a.example\nb.example\n",
        "a.example\n",
        "a.example\nc.example\n",
        "a.example\nc.example\nd.example\n",
    ];
    let mut version: Option<String> = None;
    for (n, text) in saves.iter().enumerate() {
        let r = ui(&c, Method::PUT, "/feeds/h/file")
            .base_version(&version)
            .header("content-type", "text/plain")
            .body(text.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: Value = r.json().await.unwrap();
        version = v["version"].as_str().map(String::from);
        wait_until("the save's run", || async {
            runs(&c, "h").await == n as i64 + 1 && !c.state.feeds.is_busy("h")
        })
        .await;
    }
    let ids = listed_runs(&c, "h").await;
    assert_eq!(ids.len(), 4);
    let b = || {
        common::feeds::stored(&c, "h")
            .into_iter()
            .filter(|r| r.key == "example.b")
            .collect::<Vec<_>>()
    };
    let closer = b()[0].removed_run.unwrap() as i64;
    assert_eq!(closer, ids[1], "the second save closed b.example");

    time.step_wall(jiff::SignedDuration::from_hours(48));
    retention_pass(&c).await;
    retention_pass(&c).await;
    assert_eq!(b().len(), 1, "b.example is two days old");
    assert_eq!(
        listed_runs(&c, "h").await,
        vec![ids[3]],
        "the newest run stays; the one that closed b.example is not needed to date it"
    );

    time.step_wall(jiff::SignedDuration::from_hours(24 * 30));
    retention_pass(&c).await;
    assert_eq!(b().len(), 0, "past its 30 days, b.example goes");
    assert_eq!(listed_runs(&c, "h").await, vec![ids[3]]);
    assert_eq!(
        open_keys(&c, "h"),
        vec!["dns:example.a", "dns:example.c", "dns:example.d"]
    );
}

/// #188: a recorded expiry sweep keeps the applied run before it, whose parameters name the
/// format the rows open at the sweep were read in (`logs::replay`). With runs kept a day, two
/// days on the first save stays beside the sweep a build recorded, though a later save is the
/// feed's latest applied run.
#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_sweep_keeps_the_applied_run_before_it() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}, "retention": {"feed_runs": "1d"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    create_feed(
        &c,
        json!({"id": "h", "name": "H", "provider": "manual", "format": "plain"}),
    )
    .await;
    let mut version: Option<String> = None;
    let mut save = async |n: i64, text: &str| {
        let r = ui(&c, Method::PUT, "/feeds/h/file")
            .base_version(&version)
            .header("content-type", "text/plain")
            .body(text.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: Value = r.json().await.unwrap();
        version = v["version"].as_str().map(String::from);
        wait_until("the save's run", || async {
            runs(&c, "h").await == n && !c.state.feeds.is_busy("h")
        })
        .await;
    };
    save(1, "a.example\n").await;
    // A sweep after the first save, and a build that recorded it.
    let sweep = c
        .state
        .db
        .write(|db| {
            let tx = db.transaction()?;
            tx.execute("INSERT INTO feed_run_ids(feed_id, at) VALUES ('h', '2000-01-01T00:00:00Z')", [])?;
            let id = tx.last_insert_rowid();
            tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [id])?;
            tx.execute(
                "INSERT INTO feed_runs(id, feed_id, status, kind, params_json) VALUES (?1, 'h', 'expired', 'expire', '{}')",
                [id],
            )?;
            tx.execute(
                "INSERT INTO bundle_builds(bundle_id, feed_runs_json) VALUES ('swept', json_object('h', ?1))",
                [id],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(id)
        })
        .await
        .unwrap();
    save(3, "a.example\nb.example\n").await;
    let run_ids = async || {
        c.state
            .db
            .read(|db| {
                let mut st = db.prepare("SELECT id FROM feed_runs WHERE feed_id = 'h' ORDER BY id")?;
                Ok::<_, anyhow::Error>(st.query_map([], |r| r.get::<_, i64>(0))?.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
            .unwrap()
    };
    let ids = run_ids().await;
    assert_eq!(ids.len(), 3);
    assert_eq!(ids[1], sweep);
    time.step_wall(jiff::SignedDuration::from_hours(48));
    retention_pass(&c).await;
    assert_eq!(
        run_ids().await,
        ids,
        "the first save stays for the sweep a build recorded; the newest stays"
    );
}

/// F8: `policy_drops` is bounded: resolved rows age out, and a feed keeps at most
/// `MAX_DROPS_PER_FEED` rows.
#[tokio::test(flavor = "multi_thread")]
async fn policy_drops_are_bounded() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "pd", "name": "PD", "provider": "manual", "format": "hosts", "rule_policy": {"redirects": "drop"}}),
    )
    .await;
    let per = picket_core::feeds::ingest::MAX_DROPS_PER_RUN;
    let mut version: Option<String> = None;
    for (n, p) in ["a", "b", "c"].iter().enumerate() {
        let text: String = (0..per).map(|i| format!("192.0.2.1 {p}{i}.example\n")).collect();
        let r = ui(&c, Method::PUT, "/feeds/pd/file")
            .base_version(&version).header("content-type", "text/plain").body(text.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: Value = r.json().await.unwrap();
        version = v["version"].as_str().map(String::from);
        wait_until("the run", || async {
            runs(&c, "pd").await == n as i64 + 1 && !c.state.feeds.is_busy("pd")
        })
        .await;
    }
    let total = q_i64(&c, "SELECT count(*) FROM policy_drops WHERE feed_id = ?1", "pd").await;
    assert_eq!(
        total,
        picket_core::feeds::ingest::MAX_DROPS_PER_FEED,
        "capped per feed"
    );
    let open = q_i64(
        &c,
        "SELECT count(*) FROM policy_drops WHERE feed_id = ?1 AND status = 'open'",
        "pd",
    )
    .await;
    assert_eq!(open, per as i64, "the latest run's rules stay open");
    let oldest = q_i64(
        &c,
        "SELECT count(*) FROM policy_drops WHERE feed_id = ?1 AND raw LIKE '% a%'",
        "pd",
    )
    .await;
    assert_eq!(oldest, 0, "the oldest resolved rows went first");
    // Resolved rows age out with the resolved-warnings window.
    exec(
        &c,
        "UPDATE policy_drops SET resolved_at = '2020-01-01T00:00:00.000000Z' WHERE status = 'resolved'",
    )
    .await;
    retention_pass(&c).await;
    let left = q_i64(&c, "SELECT count(*) FROM policy_drops WHERE feed_id = ?1", "pd").await;
    assert_eq!(left, per as i64);
}

/// F15: a deleted feed's data is retired, so a feed created again with the same id starts
/// clean: its first run skips the change-ratio gate and inherits no aggregate entries; the old
/// runs move to a tombstone id and the old entries stay closed for replay.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_created_again_starts_clean() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    let mut def = feed_def("re", "exact");
    def["modes"] = json!({"dns": {"mode": "aggregate"}});
    create_feed(&c, def.clone()).await;
    first_run(&c, "re").await;
    let old_runs = run_list(&c, "re").await;
    delete_feed(&c, "re").await;
    *body.lock().unwrap() = names("b", 50);
    create_feed(&c, def).await;
    wait_until("the new feed's first run", || async {
        run_list(&c, "re")
            .await
            .iter()
            .any(|r| !old_runs.iter().any(|o| o.0 == r.0))
            && !c.state.feeds.is_busy("re")
    })
    .await;
    let r = newest_run(&c, "re").await;
    assert_eq!(r["status"], "accepted", "a first run: no change-ratio gate ({r})");
    let keys = open_keys(&c, "re");
    assert_eq!(keys.len(), 50);
    assert!(
        keys.iter().all(|k| k.contains("example.b")),
        "nothing inherited: {:?}",
        &keys[..3]
    );
    let list = run_list(&c, "re").await;
    assert!(
        !list.iter().any(|r| old_runs.iter().any(|o| o.0 == r.0)),
        "{list:?}"
    );
    let tomb = q_i64(
        &c,
        "SELECT count(*) FROM feed_runs WHERE feed_id LIKE ?1 || '#%'",
        "re",
    )
    .await;
    assert_eq!(
        tomb,
        old_runs.len() as i64,
        "the old runs moved to a tombstone id"
    );
    let old_closed = common::feeds::stored(&c, "re")
        .iter()
        .filter(|r| r.key.starts_with("example.a") && !r.is_open())
        .count();
    assert_eq!(
        old_closed, 50,
        "the old entries are closed, kept for replay until retention"
    );
    assert_eq!(
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "re").await,
        0
    );
    assert_replayable(&c, "re");
    // Retention: no version records the old runs, so they and the old feed's store go.
    retention_pass(&c).await;
    assert_eq!(
        q_i64(
            &c,
            "SELECT count(*) FROM feed_runs WHERE feed_id LIKE ?1 || '#%'",
            "re"
        )
        .await,
        0
    );
    assert_eq!(
        common::feeds::stored(&c, "re")
            .iter()
            .filter(|r| r.key.starts_with("example.a"))
            .count(),
        0
    );
    assert_eq!(open_keys(&c, "re").len(), 50);
}

/// F11: on a cron schedule, a list's `! Expires:` spaces full downloads from the download it
/// came with; a full download with identical content counts as a download.
#[tokio::test(flavor = "multi_thread")]
async fn cron_feeds_honour_expires_from_the_new_file() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = format!(
        "! Expires: 1 day\n{}",
        (0..10).map(|i| format!("||e{i}.example^\n")).collect::<String>()
    );
    create_feed(
        &c,
        json!({"id": "cr", "name": "CR", "provider": "http", "provider_config": {"url": format!("https://{HOST}/cr.txt")},
               "format": "adblock", "schedule": {"kind": "cron", "cron": "* * * * *", "jitter": "0s"}}),
    )
    .await;
    first_run(&c, "cr").await;
    let next = c.state.feeds.next_due("cr").unwrap();
    assert!(
        next > Timestamp::now() + jiff::SignedDuration::from_hours(23),
        "next check {next}"
    );
    // What a restart recomputes the floor from.
    assert_eq!(
        q_i64(&c, "SELECT expires_s FROM feed_state WHERE feed_id = ?1", "cr").await,
        86_400
    );
    let dl1 = q_i64(
        &c,
        "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND last_download_at IS NOT NULL",
        "cr",
    )
    .await;
    assert_eq!(dl1, 1);
    let at1: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT last_download_at FROM feed_state WHERE feed_id = 'cr'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    // "Check now": a full GET with the same content is unchanged, and a download.
    tokio::time::sleep(Duration::from_millis(20)).await;
    check_now(&c, "cr").await;
    let at2: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT last_download_at FROM feed_state WHERE feed_id = 'cr'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(at2 > at1, "{at1} → {at2}");
    assert!(c.state.feeds.next_due("cr").unwrap() > Timestamp::now() + jiff::SignedDuration::from_hours(23));
}

/// F16: a failure before the provider is called is a recorded failed check that backs off; one
/// that can't be recorded backs off in memory.
#[tokio::test(flavor = "multi_thread")]
async fn failures_before_the_check_are_recorded_and_back_off() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 10);
    let r = ui(&c, Method::PUT, "/secrets/tok")
        .json(&json!({"value": "s3cret"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    create_feed(
        &c,
        json!({"id": "pre", "name": "Pre", "provider": "http", "format": "plain",
               "provider_config": {"url": format!("https://{HOST}/pre.txt"), "headers": {"x-token": "${secret:tok}"}}}),
    )
    .await;
    first_run(&c, "pre").await;
    // The secrets can't be read (a database error): a failed check, recorded.
    exec(&c, "ALTER TABLE secrets RENAME TO secrets_gone").await;
    check_now(&c, "pre").await;
    exec(&c, "ALTER TABLE secrets_gone RENAME TO secrets").await;
    let st = get_json(&c, "/feeds/pre/status").await;
    assert_eq!(st["failures"], 1, "{st}");
    let err: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT error FROM feed_checks WHERE feed_id = 'pre' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(err.is_some_and(|e| !e.contains("s3cret")));
    assert!(st["failing_since"].is_string());
    // Nothing can be recorded (the check history is gone): the backoff grows in memory.
    exec(&c, "ALTER TABLE feed_checks RENAME TO feed_checks_gone").await;
    let mut gaps = vec![];
    for _ in 0..2 {
        c.state.feeds.clear_last_check("pre");
        let t0 = Timestamp::now();
        picket_core::feeds::check::run(c.state.clone(), "pre".into(), picket_core::feeds::Cause::CheckNow)
            .await;
        gaps.push((c.state.feeds.next_due("pre").unwrap() - t0).as_secs());
    }
    exec(&c, "ALTER TABLE feed_checks_gone RENAME TO feed_checks").await;
    assert!(gaps[0] >= 55 && gaps[1] >= 115, "{gaps:?}");
}

/// F9: the warm-start history runs inside the check's light-lane job, and a rate-limited
/// history pauses the provider like a rate-limited check (no `ls-refs` is sent).
#[tokio::test(flavor = "multi_thread")]
async fn a_rate_limited_history_pauses_the_provider() {
    let srv = TestServer::start(
        &["github.com", "api.github.com", "raw.githubusercontent.com"],
        |s: &Seen| {
            if s.host.starts_with("api.github.com") && s.path.contains("/commits") {
                return Reply::status(429).header("retry-after", "600");
            }
            Reply::status(500)
        },
    )
    .await;
    let c = core_with(Some(&srv), None).await;
    // A provider whose stored listing selects list.txt: its feed exists before any check.
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&json!({"id": "gh", "name": "GH", "enabled": false, "module": "github", "config": {"owner": "o", "repo": "r"},
                      "files": [{"match": "list.txt", "feed": {"format": "adblock"}}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    exec(&c, r#"UPDATE feed_provider_state SET listing_json = '{"files": ["list.txt"], "whole": true}' WHERE provider_id = 'gh'"#).await;
    let r = ui(&c, Method::PUT, "/feed-providers/gh")
        .json(
            &json!({"name": "GH", "enabled": true, "module": "github", "config": {"owner": "o", "repo": "r"},
                      "files": [{"match": "list.txt", "feed": {"format": "adblock"}}]}),
        )
        .send()
        .await
        .unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["feeds_added"], json!(["gh-list"]), "{v}");
    wait_until("the first check", || async {
        checks(&c, "gh-list").await >= 1 && !c.state.feeds.is_busy("gh-list")
    })
    .await;
    let until = c.state.feeds.paused_until("github");
    assert!(
        until.is_some_and(|u| u > Timestamp::now() + jiff::SignedDuration::from_mins(5)),
        "{until:?}"
    );
    let err: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT error FROM feed_checks WHERE feed_id = 'gh-list' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(err.contains("rate limited"), "{err}");
    assert!(
        !srv.seen().iter().any(|s| s.path.ends_with("git-upload-pack")),
        "no check request while rate limited"
    );
}

/// Issue #65: an `http` list server's `429` with `Retry-After` pauses every provider on that
/// origin, kept whole past an hour and stored for a restart; neither "Check now" nor a scheduled
/// check sends a request before it ends; a list on another host carries on; and the status shows
/// the pause.
#[tokio::test(flavor = "multi_thread")]
async fn an_http_cooldown_holds_its_origin_and_spares_other_hosts() {
    const OTHER: &str = "other.example";
    let limited = Arc::new(Mutex::new(false));
    let l2 = limited.clone();
    let srv = TestServer::start(&[HOST, OTHER], move |s: &Seen| {
        if s.host.starts_with(HOST) && *l2.lock().unwrap() {
            return Reply::status(429).header("retry-after", "7200");
        }
        Reply::ok(format!("||{}.example^\n", s.path.trim_start_matches('/').replace('.', "-")))
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    for (id, host) in [("lim", HOST), ("sib", HOST), ("oth", OTHER)] {
        create_feed(
            &c,
            json!({"id": id, "name": id, "provider": "http", "provider_config": {"url": format!("https://{host}/{id}.txt")},
                   "format": "adblock"}),
        )
        .await;
        first_run(&c, id).await;
    }
    *limited.lock().unwrap() = true;
    check_now(&c, "lim").await;
    let t0 = Timestamp::now();
    let def = c.state.feeds.provider_def("lim").unwrap();
    let until = c.state.feeds.provider_paused_until(&def).expect("the origin is paused");
    assert!(
        until > t0 + jiff::SignedDuration::from_mins(115) && until <= t0 + jiff::SignedDuration::from_mins(121),
        "the 2 h Retry-After is kept whole: {until}"
    );
    // Stored for a restart, under the origin.
    let stored: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT until FROM rate_limit_pauses WHERE scope = 'http:https://lists.example'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(stored, picket_api::time::format_micros(&until));
    let err: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT error FROM feed_checks WHERE feed_id = 'lim' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(err.contains("rate limited until"), "{err}");

    // "Check now" on the paused provider and on its sibling on the same origin: scheduled at the
    // pause's end, no request.
    srv.clear();
    for id in ["lim", "sib"] {
        let v = common::feeds::check_provider(&c, id).await;
        assert_eq!(v["result"], "scheduled", "{id}: {v}");
        assert_eq!(v["at"], json!(picket_api::time::format_micros(&until)), "{id}: {v}");
        assert_eq!(c.state.feeds.next_due(id), Some(until), "{id}");
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        !srv.seen().iter().any(|s| s.host.starts_with(HOST)),
        "no request to the cooling-down origin: {:?}",
        srv.seen()
    );

    // A list on another host carries on.
    check_now(&c, "oth").await;
    assert!(srv.seen().iter().any(|s| s.host.starts_with(OTHER)));
    assert_eq!(
        q_i64(
            &c,
            "SELECT ok FROM feed_checks WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1",
            "oth"
        )
        .await,
        1
    );
    let other = c.state.feeds.provider_def("oth").unwrap();
    assert_eq!(c.state.feeds.provider_paused_until(&other), None);

    // The status shows the pause on both providers of the origin, not on the other.
    for (id, paused) in [("lim", true), ("sib", true), ("oth", false)] {
        let v = get_json(&c, &format!("/feed-providers/{id}/status")).await;
        assert_eq!(v["paused_until"].is_string(), paused, "{id}: {v}");
        let v = get_json(&c, &format!("/feeds/{id}/status")).await;
        assert_eq!(v["paused_until"].is_string(), paused, "{id}: {v}");
    }
}

/// The planning-budget record shows only on a `dynamic` provider, and a move to another source
/// drops it: it replayed the old source's history.
#[tokio::test(flavor = "multi_thread")]
async fn a_k_choice_shows_only_while_it_still_applies() {
    let srv = TestServer::start(&[HOST], |s: &Seen| {
        Reply::ok(format!("||{}.example^\n", s.path.trim_start_matches('/').replace('.', "-")))
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let cfg = |file: &str| json!({"url": format!("https://{HOST}/{file}")});
    create_feed(
        &c,
        json!({"id": "p", "name": "p", "provider": "http", "provider_config": cfg("a.txt"), "format": "adblock"}),
    )
    .await;
    first_run(&c, "p").await;
    let record = json!({
        "chosen_at": "2026-11-28T00:00:00Z", "window_start": "2026-11-21T00:00:00Z",
        "window_end": "2026-11-28T00:00:00Z", "voting_feeds": ["p"], "budget_per_day": 400.0,
        "choice": {"k": 3.0, "preferred": 2.0, "budget": "slowed",
                   "preferred_checks_per_day": 450.0, "checks_per_day": 380.0},
        "feeds": []
    });
    let store = |c: &Core| {
        let j = record.to_string();
        let db = c.state.db.clone();
        async move {
            db.write(move |db| {
                db.execute("UPDATE feed_provider_state SET k_choice_json = ?1 WHERE provider_id = 'p'", [j])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        }
    };
    store(&c).await;
    let v = get_json(&c, "/feed-providers/p/status").await;
    assert_eq!(v["k_choice"]["choice"]["budget"], "slowed", "{v}");

    // Moved to `cron`: the record is kept but no longer shown.
    let cron = json!({"kind": "cron", "cron": "* * * * *", "jitter": "0s"});
    update_feed(
        &c,
        "p",
        json!({"name": "p", "provider": "http", "provider_config": cfg("a.txt"), "schedule": cron}),
    )
    .await;
    let v = status_once_reloaded(&c, "cron").await;
    assert!(v["k_choice"].is_null(), "{v}");

    // Back to `dynamic` on another URL: a new model epoch, so the old record is gone.
    let dynamic = json!({"kind": "dynamic"});
    update_feed(
        &c,
        "p",
        json!({"name": "p", "provider": "http", "provider_config": cfg("a.txt"), "schedule": dynamic}),
    )
    .await;
    let v = status_once_reloaded(&c, "dynamic").await;
    assert_eq!(v["k_choice"]["choice"]["budget"], "slowed", "same source: {v}");
    update_feed(
        &c,
        "p",
        json!({"name": "p", "provider": "http", "provider_config": cfg("b.txt"), "schedule": dynamic}),
    )
    .await;
    let v = get_json(&c, "/feed-providers/p/status").await;
    assert!(v["k_choice"].is_null(), "another source: {v}");
}

/// Provider `p`'s status once the runtime has reloaded its edited trigger (the status reads the
/// runtime's definition, which an edit reaches a moment after it is saved).
async fn status_once_reloaded(c: &Core, trigger: &str) -> Value {
    wait_until("the edited trigger to reach the runtime", || async {
        get_json(c, "/feed-providers/p/status").await["trigger"] == trigger
    })
    .await;
    get_json(c, "/feed-providers/p/status").await
}

/// F10: a client that stops sending its upload holds neither the feed's save lock nor a
/// blocking thread: another save to the same feed goes through meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_upload_holds_no_lock() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "m", "name": "M", "provider": "manual", "format": "plain"}),
    )
    .await;
    // A body that sends its start and then nothing.
    let stalled = futures_util::stream::iter(vec![Ok::<_, std::io::Error>(bytes::Bytes::from_static(
        b"a.example\n",
    ))])
    .chain(futures_util::stream::pending());
    let req = ui(&c, Method::PUT, "/feeds/m/file")
        .header("content-type", "text/plain")
        .body(reqwest::Body::wrap_stream(stalled))
        .send();
    let stalled_task = tokio::spawn(req);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let r = tokio::time::timeout(
        Duration::from_secs(10),
        ui(&c, Method::PUT, "/feeds/m/file")
            .header("content-type", "text/plain").body("b.example\n".to_string())
            .send(),
    )
    .await
    .expect("the second save isn't blocked by the stalled one")
    .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the run", || async {
        runs(&c, "m").await == 1 && !c.state.feeds.is_busy("m")
    })
    .await;
    assert_eq!(open_keys(&c, "m"), vec!["dns:example.b"]);
    stalled_task.abort();
}

use futures_util::StreamExt as _;
use jiff::Timestamp;

/// A server for the in-flight races: `/<feed>.txt` serves `a` names, slowly (one chunk after
/// `delay`) once `slow` is set, with ETag `"v1"` (fast) or `"v2"` (slow); `/new.txt` serves `c`
/// names at once with ETag `"v3"`. A matching `If-None-Match` gets 304.
async fn race_server(delay: Duration) -> (TestServer, Arc<std::sync::atomic::AtomicBool>) {
    use picket_core::modules::download::testkit::ReplyBody;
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

/// FR1 (feeds.md §5 "skipped on a feed's first run"; storage.md §4): a check in flight when its
/// feed is deleted and created again stores nothing: no run, no `last`, no check state for the
/// new feed, whose first download is its own source's.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_feeds_inflight_check_never_reaches_the_feed_created_again() {
    let (srv, slow) = race_server(Duration::from_secs(8)).await;
    let c = core_with(Some(&srv), None).await;
    let mut def = feed_def("race", "exact");
    def["modes"] = json!({"dns": {"mode": "aggregate"}});
    create_feed(&c, def.clone()).await;
    first_run(&c, "race").await;
    start_slow_check(&c, &srv, &slow, "race").await;
    delete_feed(&c, "race").await;
    def["provider_config"]["url"] = json!(format!("https://{HOST}/new.txt"));
    create_feed(&c, def).await;
    wait_until("the new feed's first run", || async {
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "race").await == 0
            && !open_keys(&c, "race").is_empty()
            && !c.state.feeds.is_busy("race")
    })
    .await;
    let keys = open_keys(&c, "race");
    let list = run_list(&c, "race").await;
    assert_eq!(
        keys,
        names("c", 50)
            .lines()
            .map(|n| {
                let mut l: Vec<&str> = n.split('.').collect();
                l.reverse();
                format!("dns:{}", l.join("."))
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>(),
        "the new feed holds only its own source's names: {list:?}"
    );
    assert_eq!(list.len(), 1, "one run, the new source's first: {list:?}");
    let last = q_i64(
        &c,
        "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND last_json LIKE '%v3%'",
        "race",
    )
    .await;
    assert_eq!(last, 1, "`last` is the new source's");
}

/// FR1: a run whose job was set up for the deleted feed (queued before the deletion, stepped
/// after the purge) ends with nothing in the feed created again.
#[tokio::test(flavor = "multi_thread")]
async fn a_job_from_before_a_deletion_changes_nothing_in_the_feed_created_again() {
    let c = core_with(None, None).await;
    let def = json!({"id": "x", "name": "X", "provider": "manual", "format": "plain", "modes": {"dns": {"mode": "aggregate"}}});
    create_feed(&c, def.clone()).await;
    let r = ui(&c, Method::PUT, "/feeds/x/file")
        .header("content-type", "text/plain").body("a.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "x").await == 1 && !c.state.feeds.is_busy("x")
    })
    .await;
    // The old feed's download, queued before the deletion.
    let blob = store_blob(&c, "x", b"old-source.example\n").await;
    let mut job = download_job(&c, "x", blob).await;
    delete_feed(&c, "x").await;
    create_feed(&c, def).await;
    wait_until("the purge", || async {
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "x").await == 0
            && !c.state.feeds.is_busy("x")
    })
    .await;
    for _ in 0..20 {
        if job.step().await.unwrap() == Step::Done {
            break;
        }
    }
    drop(job);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let keys = open_keys(&c, "x");
    let list = run_list(&c, "x").await;
    assert!(
        !keys.iter().any(|k| k.contains("old-source")),
        "the new feed inherited the deleted feed's download: {keys:?} {list:?}"
    );
    assert!(list.is_empty(), "no run for the new feed: {list:?}");
}

/// FR2 (feeds.md §3 "Editing a feed"): a check in flight when `provider_config` changes stores
/// nothing, so the cleared `last` stays cleared and the new source's check is a first check.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_edit_during_a_check_keeps_last_cleared() {
    let (srv, slow) = race_server(Duration::from_secs(6)).await;
    let c = core_with(Some(&srv), None).await;
    let mut def = feed_def("edit", "exact");
    create_feed(&c, def.clone()).await;
    first_run(&c, "edit").await;
    start_slow_check(&c, &srv, &slow, "edit").await;
    def["provider_config"]["url"] = json!(format!("https://{HOST}/new.txt"));
    update_feed(&c, "edit", def).await;
    wait_until("the new source's first check", || async {
        srv.seen()
            .iter()
            .any(|x| x.path.trim_end_matches('/') == "/new.txt")
            && !c.state.feeds.is_busy("edit")
    })
    .await;
    let seen = srv.seen();
    let first = seen
        .iter()
        .find(|x| x.path.trim_end_matches('/') == "/new.txt")
        .unwrap();
    assert!(
        first.header("if-none-match").is_none(),
        "the old source's validators reached the new one: {:?}",
        first.headers
    );
    // The old source's slow download never became a run.
    assert!(
        !open_keys(&c, "edit")
            .iter()
            .any(|k| k.contains("example.b0")),
        "{:?}",
        run_list(&c, "edit").await
    );
}

/// FR1, FR2: a run set up before a change of its feed: after a source edit the run is stored
/// (the file was the feed's when fetched) but the edit's cleared `last` stays cleared; after a
/// deletion the run fails and nothing of it stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_edit_or_a_deletion_during_a_run() {
    use picket_core::scheduler::{Priority, Submitted};
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    for id in ["ed", "del"] {
        create_feed(&c, feed_def(id, "exact")).await;
        first_run(&c, id).await;
        // Disabled: no check of the runtime's own races the job driven here.
        let mut d = feed_def(id, "exact");
        d["enabled"] = json!(false);
        update_feed(&c, id, d).await;
    }
    // The source edit, between the run's setup and its other steps.
    let blob = store_blob(&c, "ed", format!("{}x.example\n", names("a", 50)).as_bytes()).await;
    let mut job = download_job(&c, "ed", blob).await;
    assert_eq!(job.step().await.unwrap(), Step::More);
    let mut d = feed_def("ed", "exact");
    d["enabled"] = json!(false);
    d["provider_config"]["url"] = json!(format!("https://{HOST}/other.txt"));
    update_feed(&c, "ed", d).await;
    while job.step().await.unwrap() == Step::More {}
    drop(job);
    let list = run_list(&c, "ed").await;
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(list[1].1, "accepted");
    assert!(open_keys(&c, "ed").contains(&"dns:example.x".to_string()));
    let last = q_i64(
        &c,
        "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND last_json IS NULL",
        "ed",
    )
    .await;
    assert_eq!(last, 1, "the edit's cleared `last` stays cleared");
    // The deletion: the purge waits behind a blocked heavy lane, as it waits for a busy feed.
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    assert_eq!(
        c.state
            .scheduler
            .heavy
            .submit_fn("block", "test", Priority::P0, move || async move {
                #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
                let _ = release_rx.await;
                Ok(())
            }),
        Submitted::Queued
    );
    let blob = store_blob(&c, "del", format!("{}y.example\n", names("a", 50)).as_bytes()).await;
    let mut job = download_job(&c, "del", blob).await;
    assert_eq!(job.step().await.unwrap(), Step::More);
    let run = q_i64(&c, "SELECT run_id FROM feed_runs_open WHERE feed_id = ?1", "del").await;
    delete_feed(&c, "del").await;
    let mut failed = false;
    for _ in 0..20 {
        match job.step().await {
            Ok(Step::More) => {}
            Ok(Step::Done) => break,
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    drop(job);
    assert!(failed, "the run of a deleted feed isn't stored");
    let rows = common::feeds::stored(&c, "del")
        .iter()
        .filter(|r| r.first_run as i64 == run)
        .count();
    let stored = q_i64(
        &c,
        &format!("SELECT count(*) FROM feed_runs WHERE id = {run} AND ?1 = ?1"),
        "del",
    )
    .await;
    let open = q_i64(
        &c,
        "SELECT count(*) FROM feed_runs_open WHERE feed_id = ?1",
        "del",
    )
    .await;
    assert_eq!((rows, stored, open), (0, 0, 0), "the run left nothing");
    #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
    let _ = release_tx.send(());
}

/// FR4 (core.md §3; build-and-test.md §6): a parse step reads at most about `STEP_BYTES` of the
/// file, whether its lines are staged or not: a large file of parse errors and `drop`-mode rules
/// is read in many steps, not one.
#[tokio::test(flavor = "multi_thread")]
async fn a_parse_step_is_bounded_by_the_bytes_read() {
    use picket_core::feeds::ingest::STEP_BYTES;
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "big", "name": "Big", "provider": "manual", "format": "plain",
               "modes": {"dns": {"mode": "replace"}, "ip": {"mode": "drop"}}}),
    )
    .await;
    let mut text = String::from("kept.example\n");
    let mut i = 0u64;
    while (text.len() as u64) < 3 * STEP_BYTES + STEP_BYTES / 2 {
        text.push_str(&format!(
            "10.{}.{}.{}\n",
            (i >> 16) & 255,
            (i >> 8) & 255,
            i & 255
        ));
        text.push_str(&format!(
            "not a rule at all, line {i} ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n"
        ));
        i += 1;
    }
    let blob = store_blob(&c, "big", text.as_bytes()).await;
    let mut job = download_job(&c, "big", blob).await;
    let mut steps = 0u64;
    loop {
        steps += 1;
        if job.step().await.unwrap() == Step::Done {
            break;
        }
        assert!(steps < 1000);
    }
    drop(job);
    // Setup, at least 3.5 MiB-worth of parse steps, gates, finalize.
    let parse_steps = text.len() as u64 / STEP_BYTES;
    assert!(steps >= 3 + parse_steps, "{steps} steps for {} bytes", text.len());
    let r = newest_run(&c, "big").await;
    assert!(
        r["status"] == "rejected" || r["status"] == "accepted",
        "the whole file was read and judged: {r}"
    );
}

/// FR5 (feeds.md §5): under a cron trigger, a scheduled check leaves out a feed before its
/// list's `! Expires:` floor (no check recorded for it), while a feed past none is checked;
/// "Check now" is exempt.
#[tokio::test(flavor = "multi_thread")]
async fn a_cron_providers_check_leaves_out_a_feed_before_its_expires_floor() {
    let bodies: Arc<Mutex<std::collections::HashMap<String, String>>> = Arc::default();
    let b = bodies.clone();
    let srv = TestServer::start(&[HOST], move |s: &Seen| {
        Reply::ok(
            b.lock()
                .unwrap()
                .get(s.path.as_str())
                .cloned()
                .unwrap_or_default(),
        )
    })
    .await;
    bodies.lock().unwrap().insert(
        "/cr.txt".into(),
        format!(
            "! Expires: 1 day\n{}",
            (0..10).map(|i| format!("||e{i}.example^\n")).collect::<String>()
        ),
    );
    bodies.lock().unwrap().insert("/dyn.txt".into(), names("d", 10));
    let c = core_with(Some(&srv), None).await;
    // Two cron providers (an http provider is one URL): `p`'s list sets a floor, `d`'s none.
    for (id, file, format) in [("p", "cr.txt", "adblock"), ("d", "dyn.txt", "plain")] {
        let r = ui(&c, Method::POST, "/feed-providers")
            .json(&json!({"id": id, "name": id, "module": "http", "config": {"url": format!("https://{HOST}/{file}")},
                          "trigger": {"kind": "cron", "cron": "* * * * *", "jitter": "0s"},
                          "files": [{"match": "response", "feed": {"format": format}}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
    }
    first_run(&c, "p").await;
    first_run(&c, "d").await;
    wait_until("the providers to be free", || async {
        !c.state.feeds.is_checking("p") && !c.state.feeds.is_checking("d")
    })
    .await;
    let (cr, dy) = (checks(&c, "p").await, checks(&c, "d").await);
    // Scheduled checks: `d` is checked, `p`'s feed waits for its floor.
    bodies.lock().unwrap().insert("/dyn.txt".into(), names("d", 11));
    for id in ["p", "d"] {
        c.state.feeds.clear_last_check(id);
        picket_core::feeds::check::run(c.state.clone(), id.into(), picket_core::feeds::Cause::Trigger).await;
    }
    wait_until("d's run", || async { !c.state.feeds.is_busy("d") }).await;
    assert_eq!(checks(&c, "d").await, dy + 1);
    assert_eq!(
        checks(&c, "p").await,
        cr,
        "the cron feed wasn't checked before its floor"
    );
    // "Check now" is exempt.
    check_now(&c, "p").await;
    assert_eq!(checks(&c, "p").await, cr + 1);
}

/// FR6 (feeds.md §1 "a save is the download"): a manual save whose run can't be queued (the
/// heavy lane is full) runs later, without another save.
#[tokio::test(flavor = "multi_thread")]
async fn a_manual_save_whose_run_cant_be_queued_is_retried() {
    use picket_core::scheduler::{HeavyLane, Priority, Submitted};
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "m", "name": "M", "provider": "manual", "format": "plain"}),
    )
    .await;
    // Block the heavy lane and fill its queue.
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    assert_eq!(
        c.state
            .scheduler
            .heavy
            .submit_fn("block", "test", Priority::P0, move || async move {
                #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
                let _ = entered_tx.send(());
                #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
                let _ = release_rx.await;
                Ok(())
            }),
        Submitted::Queued
    );
    entered_rx.await.unwrap();
    for n in 0..HeavyLane::CAP {
        if c.state
            .scheduler
            .heavy
            .submit_fn("fill", &format!("t{n}"), Priority::P3, || async { Ok(()) })
            == Submitted::Dropped
        {
            break;
        }
    }
    let r = ui(&c, Method::PUT, "/feeds/m/file")
        .header("content-type", "text/plain").body("a.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the retry", || async {
        c.state.feeds.manual_retry("m").is_some() && !c.state.feeds.is_busy("m")
    })
    .await;
    assert_eq!(runs(&c, "m").await, 0);
    // The lane frees up; the retry (moved to now here, a minute in core) runs the saved file.
    #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
    let _ = release_tx.send(());
    wait_until("the queue to drain", || async {
        c.state.scheduler.heavy.depth() == 0
    })
    .await;
    c.state.feeds.retry_manual("m", Timestamp::now());
    wait_until("the saved file's run", || async {
        runs(&c, "m").await == 1 && !c.state.feeds.is_busy("m")
    })
    .await;
    assert_eq!(open_keys(&c, "m"), vec!["dns:example.a"]);
    assert!(c.state.feeds.manual_retry("m").is_none());
}

/// A request body that sends `first` and then nothing.
fn stalled_body(first: Vec<u8>) -> reqwest::Body {
    reqwest::Body::wrap_stream(
        futures_util::stream::iter(vec![Ok::<_, std::io::Error>(bytes::Bytes::from(first))])
            .chain(futures_util::stream::pending()),
    )
}

/// FR7 (README §2 Bounded): at most `MAX_UPLOADS` manual feed uploads run at once, and their
/// spools share a byte budget; past either, `503`.
#[tokio::test(flavor = "multi_thread")]
async fn manual_uploads_are_bounded_in_number_and_spool_bytes() {
    use picket_core::feeds::manual::MAX_UPLOADS;
    let c = core_with(None, Some(json!({"feeds": {"max_download_mib": 1}}))).await;
    create_feed(
        &c,
        json!({"id": "m", "name": "M", "provider": "manual", "format": "plain"}),
    )
    .await;
    let put = |b: reqwest::Body| {
        ui(&c, Method::PUT, "/feeds/m/file")
            .header("content-type", "text/plain")
            .body(b)
            .send()
    };
    let start = b"a.example\n".to_vec();
    let stalled: Vec<_> = (0..MAX_UPLOADS)
        .map(|_| tokio::spawn(put(stalled_body(start.clone()))))
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let r = put(reqwest::Body::from("b.example\n")).await.unwrap();
    assert_eq!(
        r.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        r.text().await.unwrap()
    );
    for t in stalled {
        t.abort();
    }
    // The slots come back with the stalled requests; two big spools then fill most of the shared
    // bytes (2 × one file upload's spool cap of ≈ 1.13 MB at 1 MiB): a third body past what is
    // left is refused.
    let big = |n: usize| {
        let mut b = start.clone();
        b.extend(std::iter::repeat_n(b'x', n));
        b
    };
    wait_until("free upload slots", || async {
        let r = put(reqwest::Body::from("c.example\n")).await.unwrap();
        r.status() != StatusCode::SERVICE_UNAVAILABLE
    })
    .await;
    // That save made the feed's file: the next ones name its version (a stale one is refused
    // before its body is read).
    let base = get_json(&c, "/feeds/m/file").await["version"].clone();
    let put_on = |b: reqwest::Body| {
        ui(&c, Method::PUT, "/feeds/m/file")
            .base_version(&base)
            .header("content-type", "text/plain")
            .body(b)
            .send()
    };
    let spools: Vec<_> = (0..2)
        .map(|_| tokio::spawn(put_on(stalled_body(big(1_040_000)))))
        .collect();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let r = put_on(reqwest::Body::from(big(300_000))).await.unwrap();
    assert_eq!(
        r.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        r.text().await.unwrap()
    );
    for t in spools {
        t.abort();
    }
}

/// FP15 (feed-scheduling.md §4: failed or voided checks never train the model): a check in
/// flight when its feed is deleted and its file added again (a new feed under the same id)
/// stores nothing, and its outcome doesn't train the new feed's model either.
#[tokio::test(flavor = "multi_thread")]
async fn a_voided_check_trains_no_model() {
    let (srv, slow) = race_server(Duration::from_secs(4)).await;
    let c = core_with(Some(&srv), None).await;
    create_feed(&c, feed_def("race", "exact")).await;
    first_run(&c, "race").await;
    start_slow_check(&c, &srv, &slow, "race").await;
    let r = ui(&c, Method::DELETE, "/feeds/race")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    slow.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = ui(&c, Method::POST, "/feed-providers/race/files")
        .json(&json!({"file": "response", "feed": {"format": "plain"}}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    assert_eq!(st, StatusCode::OK, "{}", r.text().await.unwrap());
    wait_until("the new feed's first check", || async {
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "race").await == 0
            && checks(&c, "race").await >= 1
            && !c.state.feeds.is_busy("race")
            && !c.state.feeds.is_checking("race")
    })
    .await;
    let l = c.state.feeds.learner("race").unwrap();
    assert_eq!(
        l.checks.len(),
        1,
        "only the new feed's own check trained it: {:?}",
        l.checks
    );
}

/// FP7 (core.md §3, build-and-test.md §6): a `misp-warninglist` file's metadata passes (its
/// list `type` and `picket_first_seen` map) count toward a parse step's bytes like the rule
/// parser's, so a large document is read in many bounded steps, never one long one.
#[tokio::test(flavor = "multi_thread")]
async fn misp_metadata_passes_are_bounded_by_the_bytes_read() {
    use picket_core::feeds::ingest::STEP_BYTES;
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "mispbig", "name": "MISP big", "provider": "manual", "format": "misp-warninglist"}),
    )
    .await;
    // A short list after a long ignored array, so `type` and the dates come late.
    let mut pad = String::new();
    let mut i = 0u64;
    while (pad.len() as u64) < 4 * STEP_BYTES {
        pad.push_str(&format!("\"padding value {i} ~~~~~~~~~~~~~~~~~~~~~~~~\","));
        i += 1;
    }
    pad.pop();
    let doc = format!(
        "{{\"name\": \"x\", \"padding\": [{pad}], \"type\": \"hostname\", \"list\": [\"a.example\"], \
         \"picket_first_seen\": {{\"a.example\": \"2020-01-01\"}}}}"
    );
    let blob = store_blob(&c, "mispbig", doc.as_bytes()).await;
    let mut job = download_job(&c, "mispbig", blob).await;
    let mut steps = 0u64;
    loop {
        steps += 1;
        if job.step().await.unwrap() == Step::Done {
            break;
        }
        assert!(steps < 1000);
    }
    drop(job);
    // The rule parser reads the document twice (type, then values); the type and date passes
    // twice more: about 4 × 8 MiB in 2 MiB steps.
    let per_pass = doc.len() as u64 / STEP_BYTES;
    assert!(
        steps >= 3 + 3 * per_pass,
        "{steps} steps for 4 passes over {} bytes",
        doc.len()
    );
    let keys = open_keys(&c, "mispbig");
    assert_eq!(keys.len(), 1, "{keys:?}");
}

/// FP9 (feeds.md §3 step 1): "Check now" waits for a busy feed the same way a check does: the
/// check leaves the feed out (no check recorded for it), and once its run is stored another
/// check, for the same cause, covers it.
#[tokio::test(flavor = "multi_thread")]
async fn check_now_waits_for_a_busy_feed() {
    use picket_core::scheduler::Priority;
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("a.example\nb.example\n")).await;
    let c = core_with(Some(&srv), None).await;
    create_feed(&c, feed_def("busy", "exact")).await;
    first_run(&c, "busy").await;
    let gate = Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "block", Priority::P0, move || async move {
            g.notified().await;
            Ok(())
        });
    wait_until("the blocking job", || async {
        c.state.scheduler.heavy.stats().running.as_deref() == Some("test:block")
    })
    .await;
    // Its re-ingest waits behind the blocking job: the feed is busy.
    let mut f: Value = client()
        .get(url(&c, "/feeds/busy"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    f["modes"]["dns"] = json!({"mode": "aggregate"});
    let r = ui(&c, Method::PUT, "/feeds/busy").json(&f).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the feed busy", || async { c.state.feeds.is_busy("busy") }).await;
    let by_check_now = || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_checks fc JOIN feed_provider_checks pc ON pc.id = fc.provider_check_id
             WHERE fc.feed_id = ?1 AND pc.cause = 'check_now'",
            "busy",
        )
        .await
    };
    let provider_checks = || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1 AND cause = 'check_now'",
            "busy",
        )
        .await
    };
    c.state.feeds.clear_last_check("busy");
    let r = ui(&c, Method::POST, "/feed-providers/busy/check")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    wait_until("the check", || async {
        provider_checks().await == 1 && !c.state.feeds.is_checking("busy")
    })
    .await;
    assert_eq!(by_check_now().await, 0, "the busy feed was left out");
    assert_eq!(c.state.feeds.owed("busy"), Some("check_now"));
    gate.notify_one();
    wait_until("the run stored", || async { !c.state.feeds.is_busy("busy") }).await;
    c.state.feeds.clear_last_check("busy");
    wait_until("the check that covers it", || async { by_check_now().await == 1 }).await;
    assert_eq!(provider_checks().await, 2);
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

/// #185: while a run is unfinished (stopped before its final transaction, its additions,
/// closures and date changes written to its own segment), the stored entries, browsing and both
/// exports show the feed's accepted version; the same after a crash and after a cancelled run;
/// the run's own version once it finishes; and the next run's after that.
#[tokio::test(flavor = "multi_thread")]
async fn browsing_and_export_show_the_accepted_version_during_a_run() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "v", "name": "V", "provider": "manual", "format": "plain"}),
    )
    .await;
    let r = ui(&c, Method::PUT, "/feeds/v/file")
        .header("content-type", "text/plain")
        .body("a.example\nb.example\nc.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "v").await == 1 && !c.state.feeds.is_busy("v")
    })
    .await;
    let accepted = visible(&c, "v").await;
    assert_eq!(raws(&accepted.0), ["a.example", "b.example", "c.example"]);
    assert_eq!(accepted.3["entries"], 3);
    // a.example goes, b.example is dated earlier, d.example is new.
    let text = b"! picket-first-seen: 2019-01-01\nb.example\n! picket-first-seen: none\nc.example\nd.example\n";
    for round in 0..3 {
        let blob = store_blob(&c, "v", text).await;
        let mut job = download_job(&c, "v", blob).await;
        step_to_final(&mut job).await;
        let stored = common::feeds::stored(&c, "v");
        let open: Vec<&str> = stored
            .iter()
            .filter(|r| r.is_open())
            .map(|r| r.raw.as_str())
            .collect();
        let redated = stored
            .iter()
            .filter(|r| r.first_seen_at.starts_with("2019-"))
            .count();
        assert_eq!(
            (open, redated),
            (vec!["a.example", "b.example", "c.example"], 0),
            "round {round}: the unfinished run published nothing"
        );
        assert_eq!(
            visible(&c, "v").await,
            accepted,
            "round {round}: the accepted version during the run"
        );
        match round {
            0 => {
                // A crash: the next start forgets the open run.
                std::mem::forget(job);
                picket_core::feeds::store::forget_open_runs(&c.state.db)
                    .await
                    .unwrap();
            }
            1 => {
                // A cancelled job: its guard forgets the run.
                drop(job);
                wait_until("the run to be forgotten", || async {
                    q_i64(&c, "SELECT count(*) FROM feed_runs_open WHERE feed_id = ?1", "v").await == 0
                })
                .await;
            }
            _ => {
                assert_eq!(job.step().await.unwrap(), Step::Done);
                drop(job);
            }
        }
        if round < 2 {
            assert_eq!(
                visible(&c, "v").await,
                accepted,
                "round {round}: after the run is forgotten"
            );
        }
    }
    let (items, export, file, size) = visible(&c, "v").await;
    assert_eq!(raws(&items), ["b.example", "c.example", "d.example"]);
    assert!(items[0]["first_seen_at"].as_str().unwrap().starts_with("2019-01-01"));
    assert_eq!(raws(&export["entries"])[0], "b.example", "the earliest first");
    assert!(file.contains("picket-first-seen: 2019-01-01"), "{file}");
    assert!(!file.contains("a.example"), "{file}");
    assert_eq!(size["entries"], 3);
    // The next run starts from the finished one.
    let blob = store_blob(&c, "v", b"c.example\nd.example\ne.example\n").await;
    let mut job = download_job(&c, "v", blob).await;
    step_to_final(&mut job).await;
    assert_eq!(
        raws(&visible(&c, "v").await.0),
        ["b.example", "c.example", "d.example"]
    );
    assert_eq!(job.step().await.unwrap(), Step::Done);
    drop(job);
    assert_eq!(
        raws(&visible(&c, "v").await.0),
        ["c.example", "d.example", "e.example"]
    );
}

/// #185: an `aggregate` feed's run refreshes last-seen and first-seen times and sets dropped
/// marks; unfinished, it shows none of them: the stored entries, browsing and both exports
/// keep the accepted dates until it finishes, also after a cancelled run.
#[tokio::test(flavor = "multi_thread")]
async fn an_aggregate_feeds_unfinished_run_shows_no_new_dates() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "g", "name": "G", "provider": "manual", "format": "plain",
               "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    let r = ui(&c, Method::PUT, "/feeds/g/file")
        .header("content-type", "text/plain")
        .body("a.example\nb.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "g").await == 1 && !c.state.feeds.is_busy("g")
    })
    .await;
    // Dates well before the next run's, so a refresh shows.
    common::feeds::age_entries(&c, "g", "2020-01-01T00:00:00.000000Z").await;
    let accepted = visible(&c, "g").await;
    assert_eq!(raws(&accepted.0), ["a.example", "b.example"]);
    assert!(accepted.0[0]["dropped_at"].is_null());
    let text = b"! picket-first-seen: 2019-01-01\nb.example\n! picket-first-seen: none\nc.example\n";
    for round in 0..2 {
        let blob = store_blob(&c, "g", text).await;
        let mut job = download_job(&c, "g", blob).await;
        step_to_final(&mut job).await;
        let changed = common::feeds::stored(&c, "g")
            .iter()
            .filter(|r| r.dropped_at.is_some() || r.first_seen_at.starts_with("2019-"))
            .count();
        assert_eq!(changed, 0, "round {round}: the unfinished run published no date");
        assert_eq!(
            visible(&c, "g").await,
            accepted,
            "round {round}: the accepted dates during the run"
        );
        if round == 0 {
            drop(job);
            wait_until("the run to be forgotten", || async {
                q_i64(&c, "SELECT count(*) FROM feed_runs_open WHERE feed_id = ?1", "g").await == 0
            })
            .await;
            assert_eq!(visible(&c, "g").await, accepted, "after the run is forgotten");
        } else {
            assert_eq!(job.step().await.unwrap(), Step::Done);
            drop(job);
        }
    }
    let (items, export, _, size) = visible(&c, "g").await;
    assert_eq!(raws(&items), ["a.example", "b.example", "c.example"]);
    assert!(!items[0]["dropped_at"].is_null(), "a.example is dropped");
    assert!(items[1]["first_seen_at"].as_str().unwrap().starts_with("2019-01-01"));
    assert!(items[1]["last_seen_at"].as_str().unwrap() > "2020-01-02");
    let b = export["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["raw"] == "b.example")
        .unwrap();
    assert_eq!(b["last_seen_at"], items[1]["last_seen_at"]);
    assert_eq!(size["entries"], 3);
}

/// #185: a run that fails because its feed was deleted publishes nothing; the feed created
/// again with the id shows none of the deleted feed's entries while its purge waits, nor the
/// failed run's, and then its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_created_again_shows_nothing_of_a_failed_run_or_a_waiting_purge() {
    use picket_core::scheduler::{Priority, Submitted};
    let c = core_with(None, None).await;
    let def = json!({"id": "w", "name": "W", "provider": "manual", "format": "plain"});
    create_feed(&c, def.clone()).await;
    let r = ui(&c, Method::PUT, "/feeds/w/file")
        .header("content-type", "text/plain")
        .body("a.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "w").await == 1 && !c.state.feeds.is_busy("w")
    })
    .await;
    let blob = store_blob(&c, "w", b"a.example\nb.example\n").await;
    let mut job = download_job(&c, "w", blob).await;
    step_to_final(&mut job).await;
    // The purge waits behind a blocked heavy lane.
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    assert_eq!(
        c.state
            .scheduler
            .heavy
            .submit_fn("block", "test", Priority::P0, move || async move {
                #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
                let _ = release_rx.await;
                Ok(())
            }),
        Submitted::Queued
    );
    delete_feed(&c, "w").await;
    create_feed(&c, def).await;
    assert_eq!(
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "w").await,
        1
    );
    let empty = |v: &(Value, Value, String, Value)| {
        raws(&v.0).is_empty() && raws(&v.1["entries"]).is_empty() && !v.2.contains(".example") && v.3["entries"] == 0
    };
    let during = visible(&c, "w").await;
    assert!(empty(&during), "while the purge waits: {during:?}");
    let mut failed = false;
    for _ in 0..5 {
        match job.step().await {
            Ok(Step::More) => {}
            Ok(Step::Done) => break,
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    drop(job);
    assert!(failed, "the run of a deleted feed fails");
    let after = visible(&c, "w").await;
    assert!(empty(&after), "after the failed run: {after:?}");
    #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
    let _ = release_tx.send(());
    wait_until("the purge", || async {
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "w").await == 0
            && !c.state.feeds.is_busy("w")
    })
    .await;
    let purged = visible(&c, "w").await;
    assert!(empty(&purged), "after the purge: {purged:?}");
    let r = ui(&c, Method::PUT, "/feeds/w/file")
        .header("content-type", "text/plain")
        .body("z.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the new feed's run", || async {
        runs(&c, "w").await == 1 && !c.state.feeds.is_busy("w")
    })
    .await;
    assert_eq!(raws(&visible(&c, "w").await.0), ["z.example"]);
}

/// #185: between a `format` edit and the run that reads the feed in the new format, an export
/// declares the format its entries were read in, so it imports as the same rules; after the run,
/// the new one.
#[tokio::test(flavor = "multi_thread")]
async fn an_export_before_a_format_edits_run_declares_the_format_read() {
    use picket_core::scheduler::{Priority, Submitted};
    let c = core_with(None, None).await;
    let def = json!({"id": "fx", "name": "FX", "provider": "manual", "format": "plain"});
    create_feed(&c, def.clone()).await;
    let r = ui(&c, Method::PUT, "/feeds/fx/file")
        .header("content-type", "text/plain")
        .body("a.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "fx").await == 1 && !c.state.feeds.is_busy("fx")
    })
    .await;
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    assert_eq!(
        c.state
            .scheduler
            .heavy
            .submit_fn("block", "test", Priority::P0, move || async move {
                #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
                let _ = release_rx.await;
                Ok(())
            }),
        Submitted::Queued
    );
    let mut d = def.clone();
    d["format"] = json!("adblock");
    update_feed(&c, "fx", d).await;
    let (_, export, file, _) = visible(&c, "fx").await;
    assert_eq!(export["feed"]["format"], "plain", "{export}");
    assert!(file.contains("format: plain"), "{file}");
    assert_eq!(raws(&export["entries"]), ["a.example"]);
    #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
    let _ = release_tx.send(());
    wait_until("the re-ingest", || async {
        runs(&c, "fx").await == 2 && !c.state.feeds.is_busy("fx")
    })
    .await;
    let (_, export, file, _) = visible(&c, "fx").await;
    assert_eq!(export["feed"]["format"], "adblock", "{export}");
    assert!(file.contains("format: adblock"), "{file}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hostname_policy_replay_and_a_new_download_use_their_own_gates() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = "fresh.com\nxn--n3h.com\n".into();
    let c = core_with(Some(&srv), None).await;
    let mut def = feed_def("policy-gates", "exact");
    def["update_gates"] = json!({"max_parse_error_ratio":1.0,"max_change_ratio":0.0,"min_change_allowance":0});
    create_feed(&c, def.clone()).await;
    first_run(&c, "policy-gates").await;
    def["format_options"]["strict_hostnames"] = json!(true);
    update_feed(&c, "policy-gates", def).await;
    wait_until("the settings replay", || async {
        runs(&c, "policy-gates").await == 2 && !c.state.feeds.is_busy("policy-gates")
    })
    .await;
    let replay = newest_run(&c, "policy-gates").await;
    assert_eq!(replay["kind"], "reingest");
    assert_eq!(replay["status"], "accepted");
    assert_eq!(open_keys(&c, "policy-gates"), ["dns:com.fresh"]);

    *body.lock().unwrap() = "fresh.com\nnext.com\n".into();
    check_now(&c, "policy-gates").await;
    let download = newest_run(&c, "policy-gates").await;
    assert_eq!(download["kind"], "download");
    assert_eq!(download["status"], "held");
    assert_eq!(open_keys(&c, "policy-gates"), ["dns:com.fresh"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_hostname_edit_stays_gated_through_rebuilds_and_downloads() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = "a.com\nb.com\nc.com\nxn--n3h.com\n".into();
    let c = core_with(Some(&srv), None).await;
    let id = "aggregate-gates";
    let mut def = feed_def(id, "exact");
    def["modes"] = json!({"dns":{"mode":"aggregate"}});
    def["update_gates"] = json!({"max_parse_error_ratio":0.0, "max_change_ratio":0.0,
        "min_change_allowance":0, "reject_drop_ratio":0.75, "reject_drop_min_entries":1, "confirm_after":"1h"});
    create_feed(&c, def.clone()).await;
    first_run(&c, id).await;
    let accepted = open_keys(&c, id);
    assert_eq!(accepted.len(), 4);
    def["format_options"]["strict_hostnames"] = json!(true);
    update_feed(&c, id, def).await;
    wait_until("the rejected strict replay", || async {
        newest_run(&c, id).await["gate"] == "parse_errors" && !c.state.feeds.is_busy(id)
    }).await;

    let view = picket_core::feeds::testkit::view(&c.state, id).unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    assert!(c.state.entries.registry().mark_damaged(view.dir, "test rejected policy during recovery"));
    wait_until("the rebuild", || async {
        run_list(&c, id).await.iter().any(|(_, status, kind, _)| status == "accepted" && kind == "rebuild")
    }).await;
    assert_eq!(open_keys(&c, id), accepted);
    wait_until("the gated retry after recovery", || async {
        let run = newest_run(&c, id).await;
        run["kind"] == "reingest" && run["gate"] == "parse_errors" && !c.state.feeds.is_busy(id)
    }).await;

    *body.lock().unwrap() = "a.com\nb.com\nc.com\n".into();
    check_now(&c, id).await;
    assert_eq!(newest_run(&c, id).await["status"], "held");
    age_hold(&c, id).await;
    *body.lock().unwrap() = "a.com\nb.com\n".into();
    check_now(&c, id).await;
    assert_eq!(newest_run(&c, id).await["status"], "held", "the new file also removed a held entry");
    *body.lock().unwrap() = "a.com\n".into();
    check_now(&c, id).await;
    let rejected = newest_run(&c, id).await;
    assert_eq!(rejected["status"], "rejected");
    assert_eq!(rejected["gate"], "drop");
    assert_eq!(open_keys(&c, id), accepted);
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_hostname_policy_reparses_the_applied_feed() {
    let c = core_with(None, None).await;
    let mut def = json!({"id":"host-policy", "name":"Host policy", "provider":"manual", "format":"plain",
        "update_gates": {"max_parse_error_ratio":1.0}});
    create_feed(&c, def.clone()).await;
    let mut text: String = (0..25).map(|i| format!("valid{i}.com\n")).collect();
    text.push_str("xn--n3h.com\nprinter.lan\n");
    save_and_run(&c, "host-policy", 1, text).await;
    let before = newest_run(&c, "host-policy").await;
    assert_eq!(before["parse"]["notices"]["UndelegatedTld"], 1);
    assert!(before["parse"]["root_snapshot"].as_str().unwrap().contains("UTC"));
    assert!(raws(&visible(&c, "host-policy").await.0).contains(&"xn--n3h.com".to_string()));
    def["format_options"] = json!({"strict_hostnames":true});
    update_feed(&c, "host-policy", def).await;
    wait_until("strict hostname re-ingest", || async {
        runs(&c, "host-policy").await == 2 && !c.state.feeds.is_busy("host-policy")
    }).await;
    let after = newest_run(&c, "host-policy").await;
    assert_eq!(after["parse"]["errors"], 1);
    assert_eq!(after["parse"]["error_samples"][0]["reason"], "BadName");
    let (_, export, _, _) = visible(&c, "host-policy").await;
    assert_eq!(export["feed"]["format_options"]["strict_hostnames"], true);
    let entries = raws(&export["entries"]);
    assert!(!entries.contains(&"xn--n3h.com".to_string()));
    assert!(entries.contains(&"printer.lan".to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn reversing_hostname_policy_while_a_run_is_in_flight_reapplies_the_saved_policy() {
    use picket_core::scheduler::{Priority, Submitted};
    let c = core_with(None, None).await;
    let def = json!({"id":"toggle", "name":"Toggle", "provider":"manual", "format":"plain",
        "update_gates":{"max_parse_error_ratio":1.0}});
    create_feed(&c, def.clone()).await;
    let mut text = names("valid", 25);
    text.push_str("xn--n3h.com\n");
    save_and_run(&c, "toggle", 1, text).await;

    // A higher-priority job between ingest steps lets us reverse the setting after the
    // re-ingest has read its parameters and before it can publish any rules.
    let (started, paused) = tokio::sync::oneshot::channel();
    let (resume, resumed) = tokio::sync::oneshot::channel();
    let lane = &c.state.scheduler.heavy;
    let pause = Mutex::new(Some((lane.clone(), started, resumed)));
    lane.observe(Arc::new(move |r| {
        if r.kind == "feed_reingest"
            && r.target == "toggle"
            && r.outcome.is_none()
            && let Some((lane, started, resumed)) = pause.lock().unwrap().take()
        {
            assert_eq!(
                lane.submit_fn("pause", "toggle", Priority::P0, move || async move {
                    started.send(()).unwrap();
                    resumed.await?;
                    Ok(())
                }),
                Submitted::Queued
            );
        }
    }));
    let mut strict = def.clone();
    strict["format_options"] = json!({"strict_hostnames":true});
    update_feed(&c, "toggle", strict).await;
    tokio::time::timeout(Duration::from_secs(60), paused)
        .await
        .expect("the strict run paused after setup")
        .unwrap();
    update_feed(&c, "toggle", def).await;
    let generation = *c.state.config.subscribe().borrow();
    wait_until("the feed edit", || async {
        c.state.feeds.config_seen().get() >= generation
    })
    .await;
    resume.send(()).unwrap();

    wait_until("the compatible policy to be applied again", || async {
        runs(&c, "toggle").await == 3 && !c.state.feeds.is_busy("toggle")
    })
    .await;
    let strict_runs = q_i64(
        &c,
        "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted'
         AND json_extract(params_json, '$.strict_hostnames') = 1",
        "toggle",
    )
    .await;
    assert_eq!(strict_runs, 1);
    assert!(raws(&visible(&c, "toggle").await.0).contains(&"xn--n3h.com".to_owned()));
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

/// #149: a store keeps at most eight deltas. The run that leaves more queues their merge (or
/// the fold, when the deltas have grown to a quarter of the base), without waiting for the
/// hourly retention, and the feed reads the same afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a_feeds_deltas_are_merged_without_waiting_for_retention() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "mg", "name": "MG", "provider": "manual", "format": "plain"}),
    )
    .await;
    // Ten runs, each changing one line: a base and nine deltas.
    for n in 0..10 {
        save_and_run(&c, "mg", n + 1, format!("{}x{n}.example\n", names("k", 200))).await;
    }
    let segments = || picket_core::feeds::testkit::view(&c.state, "mg").unwrap().segs.len();
    wait_until("the merge", || async { segments() <= 2 }).await;
    let open = open_keys(&c, "mg");
    assert_eq!(open.len(), 201);
    assert!(open.contains(&"dns:example.x9".to_string()), "{open:?}");
    assert_eq!(
        common::feeds::closed_entries(&c, "mg"),
        9,
        "the lines that left stay for replay: their runs are inside the window"
    );
    assert_replayable(&c, "mg");
    let listed = get_json(&c, "/feeds/mg/entries?limit=500").await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 201);
    // The next run joins against the merged store.
    save_and_run(&c, "mg", 11, format!("{}x10.example\n", names("k", 200))).await;
    let open = open_keys(&c, "mg");
    assert_eq!(open.len(), 201);
    assert!(open.contains(&"dns:example.x10".to_string()), "{open:?}");
    assert_eq!(common::feeds::closed_entries(&c, "mg"), 10);
}

/// #149: a run that publishes while a fold of its feed is between two steps keeps its delta
/// after the fold's new base: the fold replaces exactly the segments it read.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_publishes_during_a_fold() {
    use picket_core::feeds::{maintain, testkit};
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "fd", "name": "FD", "provider": "manual", "format": "plain"}),
    )
    .await;
    save_and_run(&c, "fd", 1, names("a", 300)).await;
    // Ten lines leave and 150 come: a delta past a quarter of the base, so a fold is due.
    let second = format!("{}{}", names("a", 290), names("b", 150));
    save_and_run(&c, "fd", 2, second.clone()).await;
    let before = testkit::view(&c.state, "fd").unwrap();
    assert_eq!(before.segs.len(), 2);
    // One step of the fold: it has read part of the store and published nothing.
    assert!(maintain::step_with(&picket_core::feeds::maintain::MaintainCx::of(&c.state), 50).await.unwrap());
    assert_eq!(testkit::view(&c.state, "fd").unwrap().segs.len(), 2);
    save_and_run(&c, "fd", 3, format!("{second}late.example\n")).await;
    let during = testkit::view(&c.state, "fd").unwrap();
    assert_eq!(during.segs.len(), 3);
    while maintain::step_with(&picket_core::feeds::maintain::MaintainCx::of(&c.state), 50).await.unwrap() {}
    let after = testkit::view(&c.state, "fd").unwrap();
    assert_eq!(after.segs.len(), 2, "the fold's base, then the run's delta");
    assert!(
        !std::sync::Arc::ptr_eq(&after.segs[0], &before.segs[0]),
        "the fold's base replaced the segments it read"
    );
    assert!(
        std::sync::Arc::ptr_eq(&after.segs[1], &during.segs[2]),
        "the delta published meanwhile stays, as it is"
    );
    assert_eq!(after.head_run, runs_max(&c, "fd").await);
    let open = open_keys(&c, "fd");
    assert_eq!(open.len(), 441);
    assert!(open.contains(&"dns:example.late".to_string()));
    assert_eq!(
        common::feeds::closed_entries(&c, "fd"),
        10,
        "the lines that left stay: their run is inside the window"
    );
    assert_replayable(&c, "fd");
    let listed = get_json(&c, "/feeds/fd/entries?limit=500").await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 441);
    assert_eq!(get_json(&c, "/feeds/fd/export-size").await["entries"], 441);
}

/// The id of the feed's newest run.
async fn runs_max(c: &Core, feed: &str) -> u64 {
    q_i64(c, "SELECT max(id) FROM feed_runs WHERE feed_id = ?1", feed).await as u64
}

/// #149: the scrub finds a store file that no longer matches its hash, and the feed is rebuilt
/// from the blocks that still read and its kept download. Entries the files still gave keep
/// their ids and first-seen times, the lost ones come back as new, the history before the
/// rebuild is gone, and the run and its alert say what was read.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_feed_is_found_by_the_scrub_and_rebuilt() {
    use picket_core::feeds::testkit;
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    create_feed(
        &c,
        json!({"id": "rb", "name": "RB", "provider": "manual", "format": "plain"}),
    )
    .await;
    save_and_run(&c, "rb", 1, names("a", 4000)).await;
    // Ten lines leave and ten come: a base and a delta.
    let second = format!("{}{}", names("a", 3990), names("b", 10));
    save_and_run(&c, "rb", 2, second.clone()).await;
    let before = common::feeds::stored(&c, "rb");
    let view = testkit::view(&c.state, "rb").unwrap();
    assert_eq!(view.segs.len(), 2);
    let dir = view.segs[0].path().parent().unwrap().to_path_buf();
    // The scrub's first pass sees the two files, written whole just now: each is read through
    // a week on, by core's clock.
    retention_pass(&c).await;
    common::feeds::damage_file(view.segs[0].path());
    drop(view);

    // The scrub reads each segment through once a week. By then the first save's run and
    // file are past their windows and go.
    time.step_wall(jiff::SignedDuration::from_hours(24 * 8));
    retention_pass(&c).await;
    wait_until("the rebuild", || async {
        newest_run(&c, "rb").await["kind"] == "rebuild" && !c.state.feeds.is_busy("rb")
    })
    .await;

    let after = common::feeds::stored(&c, "rb");
    assert!(after.iter().all(|r| r.is_open()), "closed history is not kept");
    let mut keys: Vec<&str> = after.iter().map(|r| r.key.as_str()).collect();
    keys.sort_unstable();
    let mut want: Vec<String> = (0..3990)
        .map(|i| format!("example.a{i}"))
        .chain((0..10).map(|i| format!("example.b{i}")))
        .collect();
    want.sort_unstable();
    assert_eq!(keys, want);
    // What the files still gave is what it was; the rest is new.
    let kept: Vec<_> = after
        .iter()
        .filter_map(|r| before.iter().find(|b| b.id == r.id).map(|b| (b, r)))
        .collect();
    assert!(kept.len() > 2000 && kept.len() < 4000, "{} entries read back", kept.len());
    for (b, r) in &kept {
        assert_eq!((&b.key, &b.first_seen_at, b.first_run), (&r.key, &r.first_seen_at, r.first_run));
    }
    let run = newest_run(&c, "rb").await;
    assert_eq!((run["kind"].as_str(), run["status"].as_str()), (Some("rebuild"), Some("accepted")), "{run}");
    let lost = 4000 - kept.len() as u64;
    assert_eq!(run["added"]["dns"], lost, "{run}");
    assert_eq!(run["total"]["dns"], 4000, "{run}");
    let found = &run["parse"]["rebuild"];
    assert_eq!(found["entries_before"], 4000, "{run}");
    assert_eq!(found["entries_read"], kept.len() as u64, "{run}");
    assert_eq!(found["downloads"], 1, "the feed's newest file: {run}");
    assert!(found["records_read"].as_u64().unwrap() < found["records_expected"].as_u64().unwrap(), "{run}");
    let rebuilt = run["id"].as_u64().unwrap();
    for r in after.iter().filter(|r| !before.iter().any(|b| b.id == r.id)) {
        assert_eq!(r.first_run, rebuilt, "{}", r.key);
    }
    assert_eq!(alert_state(&c, "feed_rebuilt:rb").await.as_deref(), Some("open"));

    // The store: one base, readable from the rebuild on; the damaged files are gone.
    let view = testkit::view(&c.state, "rb").unwrap();
    assert_eq!(view.segs.len(), 1);
    assert_eq!((view.head_run, view.floor_run), (rebuilt, rebuilt));
    assert!(!c.state.entries.registry().is_damaged(view.dir));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    drop(view);
    let listed = get_json(&c, "/feeds/rb/entries?limit=500").await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 500);
    assert_eq!(get_json(&c, "/feeds/rb/export-size").await["entries"], 4000);

    // The feed runs on.
    let stored = runs(&c, "rb").await;
    save_and_run(&c, "rb", stored + 1, format!("{second}next.example\n")).await;
    assert_eq!(open_keys(&c, "rb").len(), 4001);
    assert_eq!(testkit::view(&c.state, "rb").unwrap().segs.len(), 2);
    assert_replayable(&c, "rb");
}

/// #149: a run joins its file with every block of the feed's files, so it is the first to meet
/// a damaged one. The store is marked there and then and the feed is rebuilt, without waiting
/// for the scrub to come by. The run that met the damage published nothing; the file it read
/// runs again when the rebuild ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_that_meets_a_damaged_file_starts_the_rebuild() {
    use picket_core::feeds::testkit;
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    create_feed(
        &c,
        json!({"id": "jd", "name": "JD", "provider": "manual", "format": "plain"}),
    )
    .await;
    save_and_run(&c, "jd", 1, names("a", 4000)).await;
    let view = testkit::view(&c.state, "jd").unwrap();
    common::feeds::damage_file(view.segs[0].path());
    drop(view);

    let version = get_json(&c, "/feeds/jd/file").await["version"].clone();
    let r = ui(&c, Method::PUT, "/feeds/jd/file")
        .base_version(&version)
        .header("content-type", "text/plain")
        .body(format!("{}{}", names("a", 3990), names("b", 10)))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // The first save's run, the rebuild, and the second save's run after it.
    wait_until("the save's run after the rebuild", || async {
        runs(&c, "jd").await == 3 && !c.state.feeds.is_busy("jd")
    })
    .await;
    let v = get_json(&c, "/feeds/jd/runs?limit=10").await;
    let mut got: Vec<(u64, &str, &str)> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["id"].as_u64().unwrap(),
                r["kind"].as_str().unwrap(),
                r["status"].as_str().unwrap(),
            )
        })
        .collect();
    got.sort_unstable();
    let got: Vec<(&str, &str)> = got.iter().map(|r| (r.1, r.2)).collect();
    assert_eq!(
        got,
        [("save", "accepted"), ("rebuild", "accepted"), ("save", "accepted")],
        "{v}"
    );
    assert!(c.state.entries.registry().damaged().is_empty());
    let keys = common::feeds::open_entry_keys(&c, "jd");
    assert_eq!(keys.len(), 4000);
    assert!(keys.contains(&"dns:example.b9".to_string()) && !keys.contains(&"dns:example.a3990".to_string()));
}

/// #149: a rebuild reads the feed's newest file again; its source did not list it again. An
/// entry of an aggregating feed that the file holds was last seen at the run that read the file
/// from its source, as before the damage, and not at the rebuild.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_keeps_when_an_aggregated_entry_was_last_seen() {
    use picket_core::feeds::testkit;
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    create_feed(
        &c,
        json!({"id": "ag", "name": "AG", "provider": "manual", "format": "plain",
               "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    save_and_run(&c, "ag", 1, names("a", 4000)).await;
    // Ten names leave the file (they stay, last seen at the first run) and ten come.
    save_and_run(&c, "ag", 2, format!("{}{}", names("a", 3990), names("b", 10))).await;
    let before = common::feeds::stored(&c, "ag");
    let listed = before.iter().find(|r| r.key == "example.b0").unwrap().last_seen_run;
    let view = testkit::view(&c.state, "ag").unwrap();
    common::feeds::damage_file(view.segs[0].path());
    let dir = view.dir;
    drop(view);
    assert!(c.state.entries.registry().mark_damaged(dir, "a test damaged its base"));
    wait_until("the rebuild", || async {
        newest_run(&c, "ag").await["kind"] == "rebuild" && !c.state.feeds.is_busy("ag")
    })
    .await;
    let rebuilt = newest_run(&c, "ag").await["id"].as_u64().unwrap();
    assert!(rebuilt > listed);

    let after = common::feeds::stored(&c, "ag");
    assert_eq!(after.iter().filter(|r| r.is_open()).count(), 4010);
    let mut read_back = 0;
    for r in &after {
        let in_file = !r.key.starts_with("example.a399");
        match before.iter().find(|b| b.id == r.id) {
            Some(b) => {
                read_back += 1;
                assert_eq!((r.last_seen_run, &r.last_seen_at), (b.last_seen_run, &b.last_seen_at), "{}", r.key);
            }
            // Lost with its block and read from the file again: new at the rebuild, and seen
            // when the file was last read from its source.
            None if in_file => {
                assert_eq!((r.first_run, r.last_seen_run), (rebuilt, listed), "{}", r.key);
                assert!(r.first_seen_at <= r.last_seen_at, "{}", r.key);
            }
            None => assert_eq!(r.first_run, rebuilt, "{}", r.key),
        }
    }
    assert!(read_back > 2000 && read_back < 4010, "{read_back} entries read back");
}

/// Replaying an older source listing during a rebuild must not mark aggregate entries added or
/// refreshed by a later import as dropped, whether recovery salvages them or replays their blobs.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_keeps_post_listing_imports_undropped() {
    use picket_core::feeds::testkit;
    let response = Arc::new(Mutex::new(Reply::status(404)));
    let reply = response.clone();
    let srv = TestServer::start(&[HOST], move |_: &Seen| reply.lock().unwrap().clone()).await;
    let c = core_with(Some(&srv), None).await;
    let mut def = json!({
        "id": "ag-imp",
        "name": "AG Import",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/list.txt")},
        "format": "plain",
        "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}},
        "update_gates": {"max_parse_error_ratio": 1.0, "max_change_ratio": 1.0, "reject_drop_ratio": 1.0}
    });
    create_feed(&c, def.clone()).await;

    let download = |text: &'static str, want_runs: i64| {
        let c = &c;
        let response = &response;
        async move {
            *response.lock().unwrap() = Reply::ok(text);
            check_now(c, "ag-imp").await;
            wait_until("the download", || async {
                runs(c, "ag-imp").await == want_runs && !c.state.feeds.is_busy("ag-imp")
            })
            .await;
            *response.lock().unwrap() = Reply::status(404);
        }
    };
    let import = |text: &'static str, want_runs: i64| {
        let c = &c;
        async move {
            let r = ui(c, Method::POST, "/feeds/ag-imp/import?mode=merge")
                .header("content-type", "text/plain")
                .body(text)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            wait_until("the import", || async {
                runs(c, "ag-imp").await == want_runs && !c.state.feeds.is_busy("ag-imp")
            })
            .await;
        }
    };
    let rebuild = |want_runs: i64| {
        let c = &c;
        async move {
            let dir = testkit::view(&c.state, "ag-imp").unwrap().dir;
            assert!(c.state.entries.registry().mark_damaged(dir, "test rebuild"));
            wait_until("the rebuild", || async {
                runs(c, "ag-imp").await == want_runs
                    && newest_run(c, "ag-imp").await["kind"] == "rebuild"
                    && !c.state.feeds.is_busy("ag-imp")
            })
            .await;
        }
    };
    let entry = |name: &str| {
        let key = picket_rules::name::reverse_dotted(name);
        common::feeds::stored(&c, "ag-imp")
            .into_iter()
            .find(|r| r.is_open() && r.key == key)
            .unwrap_or_else(|| panic!("missing open entry {name}"))
    };
    let dropped = |name: &str| entry(name).dropped_at;

    // Run 1: initial listing. Run 2: drops `gone.example` and `refreshed.example`.
    download("keep.example\ngone.example\nrefreshed.example\n", 1).await;
    download("keep.example\n", 2).await;
    assert!(dropped("keep.example").is_none());
    assert!(dropped("gone.example").is_some());
    assert!(dropped("refreshed.example").is_some());

    // Run 3: post-listing import adds `later.example` and refreshes `refreshed.example` and `keep.example`.
    import("keep.example\nlater.example\nrefreshed.example\n", 3).await;
    let import3_id = newest_run(&c, "ag-imp").await["id"].as_u64().unwrap();
    let before_keep = entry("keep.example");
    let before_later = entry("later.example");
    let before_refreshed = entry("refreshed.example");
    assert_eq!(before_keep.last_seen_run, import3_id);
    assert_eq!(before_later.last_seen_run, import3_id);
    assert_eq!(before_refreshed.last_seen_run, import3_id);
    assert!(before_keep.dropped_at.is_none());
    assert!(dropped("gone.example").is_some());
    assert!(before_refreshed.dropped_at.is_none());
    assert!(before_later.dropped_at.is_none());

    // Case A: partial segment loss (base lost, import delta intact).
    let view = testkit::view(&c.state, "ag-imp").unwrap();
    assert!(view.segs.len() >= 2);
    std::fs::remove_file(view.segs[0].path()).unwrap();
    drop(view);
    rebuild(4).await;
    assert!(dropped("keep.example").is_none(), "listed entry stays undropped");
    assert!(dropped("gone.example").is_some(), "un-refreshed entry stays dropped");
    assert!(
        dropped("later.example").is_none(),
        "salvaged post-listing import must not be marked dropped"
    );
    assert!(
        dropped("refreshed.example").is_none(),
        "salvaged refreshed entry must not be marked dropped"
    );
    assert_eq!(
        (entry("keep.example").last_seen_run, entry("keep.example").last_seen_at.as_str()),
        (before_keep.last_seen_run, before_keep.last_seen_at.as_str()),
        "intact post-listing import must keep its last-seen metadata"
    );
    assert_eq!(
        (entry("later.example").last_seen_run, entry("later.example").last_seen_at.as_str()),
        (before_later.last_seen_run, before_later.last_seen_at.as_str())
    );
    assert_eq!(
        (
            entry("refreshed.example").last_seen_run,
            entry("refreshed.example").last_seen_at.as_str()
        ),
        (before_refreshed.last_seen_run, before_refreshed.last_seen_at.as_str())
    );

    // Case B: full segment loss (salvage empty; recovery relies on replayed blobs), followed by a
    // second consecutive rebuild to confirm recovered post-listing entries stay stable.
    let view = testkit::view(&c.state, "ag-imp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild(5).await;
    assert!(dropped("keep.example").is_none());
    assert!(dropped("gone.example").is_some());
    assert!(
        dropped("later.example").is_none(),
        "replayed post-listing import must stay undropped"
    );
    assert!(
        dropped("refreshed.example").is_none(),
        "post-listing import must clear dropped on replay"
    );
    for (name, before) in [
        ("keep.example", &before_keep),
        ("later.example", &before_later),
        ("refreshed.example", &before_refreshed),
    ] {
        let r = entry(name);
        assert_eq!(
            (r.last_seen_run, &r.last_seen_at),
            (before.last_seen_run, &before.last_seen_at),
            "{name} full-loss last_seen"
        );
        assert!(r.first_seen_at <= r.last_seen_at, "{name} timestamps");
    }
    let after_full_later = entry("later.example");
    rebuild(6).await;
    assert!(dropped("gone.example").is_some());
    assert!(dropped("later.example").is_none());
    assert!(dropped("refreshed.example").is_none());
    assert_eq!(
        (entry("later.example").last_seen_run, entry("later.example").last_seen_at),
        (after_full_later.last_seen_run, after_full_later.last_seen_at)
    );

    // Case C: post-listing import re-imports the exact bytes of an earlier full replacement.
    let rep_body = "keep.example\nreimported.example\n";
    download(rep_body, 7).await;
    // Switch policy so Run 8 is a full replacement of `rep_body` (`replay_from = 8`),
    // drop `reimported.example` on Run 9, then re-import `rep_body` on Run 10.
    def["format_options"] = json!({"strict_hostnames": true});
    update_feed(&c, "ag-imp", def).await;
    wait_until("the replacement reingest", || async {
        runs(&c, "ag-imp").await == 8 && !c.state.feeds.is_busy("ag-imp")
    })
    .await;
    download("keep.example\n", 9).await;
    assert!(dropped("reimported.example").is_some());
    import(rep_body, 10).await;
    assert!(dropped("reimported.example").is_none());

    let view = testkit::view(&c.state, "ag-imp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild(11).await;
    assert!(dropped("keep.example").is_none());
    assert!(
        dropped("reimported.example").is_none(),
        "post-listing import matching the replacement blob must still refresh on replay"
    );
    assert_eq!(testkit::view(&c.state, "ag-imp").unwrap().dropped_min, [None; 3]);

    // Case D: importing identical bytes to the newest listing preserves the import's last-seen
    // run and timestamp across both partial and full segment loss.
    download("same.example\n", 12).await;
    import("same.example\n", 13).await;
    let same_import_id = newest_run(&c, "ag-imp").await["id"].as_u64().unwrap();
    let before_same = entry("same.example");
    assert_eq!(before_same.last_seen_run, same_import_id);
    let view = testkit::view(&c.state, "ag-imp").unwrap();
    std::fs::remove_file(view.segs[0].path()).unwrap();
    drop(view);
    rebuild(14).await;
    assert_eq!(
        (entry("same.example").last_seen_run, entry("same.example").last_seen_at.as_str()),
        (before_same.last_seen_run, before_same.last_seen_at.as_str()),
        "identical-blob post-listing import must keep its last-seen metadata on partial rebuild"
    );
    let view = testkit::view(&c.state, "ag-imp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild(15).await;
    assert_eq!(
        (entry("same.example").last_seen_run, entry("same.example").last_seen_at.as_str()),
        (before_same.last_seen_run, before_same.last_seen_at.as_str()),
        "identical-blob post-listing import must restore its exact last-seen metadata on full rebuild"
    );

    // Case E: salvaged post-listing import survives rebuild undropped even after its blob is pruned.
    import("blobless.example\n", 16).await;
    assert!(dropped("blobless.example").is_none());
    let blobless_run = newest_run(&c, "ag-imp").await["id"].as_i64().unwrap();
    c.state
        .db
        .write(move |db| {
            db.execute("UPDATE feed_runs SET blob = NULL WHERE id = ?1", [blobless_run])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let view = testkit::view(&c.state, "ag-imp").unwrap();
    std::fs::remove_file(view.segs[0].path()).unwrap();
    drop(view);
    rebuild(17).await;
    assert!(
        dropped("blobless.example").is_none(),
        "salvaged post-listing import must stay undropped even when its blob was pruned"
    );
}

/// Rebuilding an import-only plain feed replays each accepted import with the `domains_as`
/// option it was accepted under and preserves its `first_seen_at`, `last_seen_run`, and
/// `last_seen_at` timestamps across both partial and full segment loss.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_preserves_each_imports_domains_as_flags() {
    use picket_core::feeds::testkit;
    use picket_rules::flags::Flags;

    let srv = TestServer::start(&[HOST], |_: &Seen| Reply::status(404)).await;
    let c = core_with(Some(&srv), None).await;
    let mut def = json!({
        "id": "ag-dom",
        "name": "AG DomainsAs",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/missing.txt")},
        "format": "plain",
        "format_options": {"domains_as": "exact"},
        "modes": {"dns": {"mode": "aggregate"}}
    });
    create_feed(&c, def.clone()).await;

    let import = |text: &'static str, want_runs: i64| {
        let c = &c;
        async move {
            let r = ui(c, Method::POST, "/feeds/ag-dom/import?mode=merge")
                .header("content-type", "text/plain")
                .body(text)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            wait_until("the import", || async {
                runs(c, "ag-dom").await == want_runs && !c.state.feeds.is_busy("ag-dom")
            })
            .await;
        }
    };
    let rebuild = |want_runs: i64| {
        let c = &c;
        async move {
            let dir = testkit::view(&c.state, "ag-dom").unwrap().dir;
            assert!(c.state.entries.registry().mark_damaged(dir, "test rebuild"));
            wait_until("the rebuild", || async {
                runs(c, "ag-dom").await == want_runs
                    && newest_run(c, "ag-dom").await["kind"] == "rebuild"
                    && !c.state.feeds.is_busy("ag-dom")
            })
            .await;
        }
    };
    let open_snapshot = || {
        let mut got: Vec<(String, u16, String, u64, String)> = common::feeds::stored(&c, "ag-dom")
            .into_iter()
            .filter(|r| r.is_open())
            .map(|r| (r.key, r.flags, r.first_seen_at, r.last_seen_run, r.last_seen_at))
            .collect();
        got.sort_unstable();
        got
    };

    import("one.example\n", 1).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    // Re-importing the identical blob advances `last_seen_*` while keeping the earlier `first_seen_at`.
    import("one.example\n", 2).await;
    let one_last_run = newest_run(&c, "ag-dom").await["id"].as_u64().unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;

    def["format_options"] = json!({"domains_as": "subdomains"});
    update_feed(&c, "ag-dom", def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("the domains_as edit", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    import("two.example\n", 3).await;
    let two_last_run = newest_run(&c, "ag-dom").await["id"].as_u64().unwrap();

    let before = open_snapshot();
    assert_eq!(before.len(), 2);
    assert_eq!(before[0].0, "example.one");
    assert_eq!(before[0].1, Flags::B_EXACT.bits());
    assert_eq!(before[0].3, one_last_run);
    assert!(
        before[0].2 < before[0].4,
        "repeated import should keep first_seen_at earlier than last_seen_at: {:?}",
        before[0]
    );
    assert_eq!(before[1].0, "example.two");
    assert_eq!(before[1].1, (Flags::B_EXACT | Flags::B_SUBS).bits());
    assert_eq!(before[1].3, two_last_run);
    assert_eq!(before[1].2, before[1].4);

    // Partial rebuild (both segments intact, forced rebuild) preserves flags and timestamps.
    rebuild(4).await;
    assert_eq!(open_snapshot(), before);

    // Full segment loss replays each import with its own `domains_as` flags and exact timestamps,
    // even after an earlier `rebuild` run row exists in `feed_runs`.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let view = testkit::view(&c.state, "ag-dom").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild(5).await;
    assert_eq!(open_snapshot(), before);
}

/// Imports spanning different `format` or `domains_as` settings mark the accepted view as mixed
/// so the next full download or re-ingest replaces all entries and advances `replay_from`.
#[tokio::test(flavor = "multi_thread")]
async fn mixed_format_imports_are_reconciled_by_next_full_download_and_reingest() {
    use picket_core::feeds::testkit;
    use picket_rules::flags::Flags;

    let dl_body: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let dl_body_srv = dl_body.clone();
    let srv = TestServer::start(&[HOST], move |req: &Seen| match req.path.as_str() {
        "/mix.txt" => match dl_body_srv.lock().unwrap().clone() {
            Some(body) => Reply::ok(body),
            None => Reply::status(404),
        },
        "/re.txt" => Reply::ok("||a.example^\n"),
        _ => Reply::status(404),
    })
    .await;
    let c = core_with(Some(&srv), None).await;

    let import = |feed: &'static str, text: &'static str, want_runs: i64| {
        let c = &c;
        async move {
            let r = ui(c, Method::POST, &format!("/feeds/{feed}/import?mode=merge"))
                .header("content-type", "text/plain")
                .body(text)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            wait_until("the import", || async {
                runs(c, feed).await == want_runs && !c.state.feeds.is_busy(feed)
            })
            .await;
        }
    };
    let open_rules = |feed: &str| {
        let mut got: Vec<(String, u16)> = common::feeds::stored(&c, feed)
            .into_iter()
            .filter(|r| r.is_open())
            .map(|r| (r.key, r.flags))
            .collect();
        got.sort_unstable();
        got
    };

    // Part A: mixed `domains_as` on an import-only feed is reconciled by the next full download.
    let mut def = json!({
        "id": "ag-mix-dl",
        "name": "AG Mixed Download",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/mix.txt")},
        "format": "plain",
        "format_options": {"domains_as": "exact", "strict_hostnames": true},
        "modes": {"dns": {"mode": "aggregate"}}
    });
    create_feed(&c, def.clone()).await;

    import("ag-mix-dl", "one.example\nshared.example\n", 1).await;
    def["format_options"] = json!({"domains_as": "subdomains", "strict_hostnames": true});
    update_feed(&c, "ag-mix-dl", def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("the domains_as edit", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    import("ag-mix-dl", "two.example\nshared.example\n", 2).await;

    let exact = Flags::B_EXACT.bits();
    let subs = (Flags::B_EXACT | Flags::B_SUBS).bits();
    assert_eq!(
        open_rules("ag-mix-dl"),
        vec![
            ("example.one".to_string(), exact),
            ("example.shared".to_string(), exact),
            ("example.shared".to_string(), subs),
            ("example.two".to_string(), subs),
        ]
    );
    // Mixing only `domains_as` must not clear `strict_hostnames` on export, and must surface
    // `mixed_format_settings: true` in both export forms while refusing silent broadening on re-import.
    let raw_export = client()
        .get(common::feeds::url(&c, "/feeds/ag-mix-dl/export"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec();
    let export: Value = serde_json::from_slice(&raw_export).unwrap();
    let (_, _, file_export, _) = visible(&c, "ag-mix-dl").await;
    assert_eq!(export["feed"]["format_options"]["strict_hostnames"], true);
    assert_eq!(export["feed"]["mixed_format_settings"], true);
    assert!(
        file_export.contains("! mixed_format_settings: true\n"),
        "file export must flag mixed format settings: {file_export}"
    );
    let r = ui(&c, Method::POST, "/feeds/import?id=mixed-json-copy")
        .header("content-type", "application/json")
        .body(raw_export)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let err_json = r.text().await.unwrap();
    assert!(err_json.contains("mixed_format_settings"), "{err_json}");
    let r = ui(&c, Method::POST, "/feeds/import?id=mixed-file-copy")
        .header("content-type", "text/plain")
        .body(file_export)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let err_file = r.text().await.unwrap();
    assert!(err_file.contains("mixed_format_settings"), "{err_file}");

    // Another import under the new setting and a rebuild must preserve the mixed marker.
    import("ag-mix-dl", "three.example\n", 3).await;
    let dir = testkit::view(&c.state, "ag-mix-dl").unwrap().dir;
    assert!(c.state.entries.registry().mark_damaged(dir, "test mixed rebuild"));
    wait_until("the mixed rebuild", || async {
        runs(&c, "ag-mix-dl").await == 4
            && newest_run(&c, "ag-mix-dl").await["kind"] == "rebuild"
            && !c.state.feeds.is_busy("ag-mix-dl")
    })
    .await;

    *dl_body.lock().unwrap() = Some("two.example\nshared.example\n".into());
    check_now(&c, "ag-mix-dl").await;
    wait_until("the reconciling download", || async {
        runs(&c, "ag-mix-dl").await == 5 && !c.state.feeds.is_busy("ag-mix-dl")
    })
    .await;
    let reconciled = vec![
        ("example.shared".to_string(), subs),
        ("example.two".to_string(), subs),
    ];
    assert_eq!(
        open_rules("ag-mix-dl"),
        reconciled,
        "full download must replace earlier exact-mode imports"
    );
    // Once reconciled, export clears `mixed_format_settings` and round-trips exact `(key, flags)`.
    let raw_clean_export = client()
        .get(common::feeds::url(&c, "/feeds/ag-mix-dl/export"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec();
    let clean_export: Value = serde_json::from_slice(&raw_clean_export).unwrap();
    assert!(clean_export["feed"].get("mixed_format_settings").is_none());
    let r = ui(&c, Method::POST, "/feeds/import?id=reconciled-copy")
        .header("content-type", "application/json")
        .body(raw_clean_export)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    wait_until("reconciled export copy", || async {
        runs(&c, "reconciled-copy").await == 1 && !c.state.feeds.is_busy("reconciled-copy")
    })
    .await;
    assert_eq!(open_rules("reconciled-copy"), reconciled);

    // Losing only the replacement delta (salvaging older exact segments) must still close them
    // via `replayed_replacement`, and a full-loss rebuild must not resurrect pre-replacement
    // imports either.
    *dl_body.lock().unwrap() = None;
    let view = testkit::view(&c.state, "ag-mix-dl").unwrap();
    assert!(view.segs.len() > 1);
    std::fs::remove_file(view.segs.last().unwrap().path()).unwrap();
    let dir = view.dir;
    drop(view);
    assert!(c.state.entries.registry().mark_damaged(dir, "test replacement delta loss"));
    wait_until("the partial post-reconcile rebuild", || async {
        runs(&c, "ag-mix-dl").await == 6
            && newest_run(&c, "ag-mix-dl").await["kind"] == "rebuild"
            && !c.state.feeds.is_busy("ag-mix-dl")
    })
    .await;
    assert_eq!(open_rules("ag-mix-dl"), reconciled);

    let view = testkit::view(&c.state, "ag-mix-dl").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    let dir = view.dir;
    drop(view);
    assert!(c.state.entries.registry().mark_damaged(dir, "test full post-reconcile rebuild"));
    wait_until("the full post-reconcile rebuild", || async {
        runs(&c, "ag-mix-dl").await == 7
            && newest_run(&c, "ag-mix-dl").await["kind"] == "rebuild"
            && !c.state.feeds.is_busy("ag-mix-dl")
    })
    .await;
    assert_eq!(open_rules("ag-mix-dl"), reconciled);

    // Once reconciled, subsequent same-setting imports aggregate normally across downloads.
    import("ag-mix-dl", "keep.example\n", 8).await;
    *dl_body.lock().unwrap() = Some("two.example\nshared.example\nnext.example\n".into());
    check_now(&c, "ag-mix-dl").await;
    wait_until("the post-reconcile aggregate download", || async {
        runs(&c, "ag-mix-dl").await == 9 && !c.state.feeds.is_busy("ag-mix-dl")
    })
    .await;
    assert_eq!(
        open_rules("ag-mix-dl"),
        vec![
            ("example.keep".to_string(), subs),
            ("example.next".to_string(), subs),
            ("example.shared".to_string(), subs),
            ("example.two".to_string(), subs),
        ]
    );

    // Part B: `mixed_format_settings` itself triggers `blob_to_reingest` even when the source
    // run, latest accepted import, and current feed definition all share identical format settings.
    let mut re_def = json!({
        "id": "ag-mix-re",
        "name": "AG Mixed Reingest",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/re.txt")},
        "format": "adblock",
        "format_options": {},
        "modes": {"dns": {"mode": "aggregate"}},
        "update_gates": {"max_parse_error_ratio": 0.0, "min_entries": 1}
    });
    create_feed(&c, re_def.clone()).await;
    first_run(&c, "ag-mix-re").await;
    assert_eq!(open_rules("ag-mix-re"), vec![("example.a".to_string(), subs)]);

    re_def["format"] = json!("plain");
    re_def["format_options"] = json!({"domains_as": "exact"});
    update_feed(&c, "ag-mix-re", re_def.clone()).await;
    wait_until("the rejected plain reingest", || async {
        runs(&c, "ag-mix-re").await == 2
            && newest_run(&c, "ag-mix-re").await["gate"] == "parse_errors"
            && !c.state.feeds.is_busy("ag-mix-re")
    })
    .await;

    import("ag-mix-re", "b.example\n", 3).await;
    assert_eq!(
        open_rules("ag-mix-re"),
        vec![("example.a".to_string(), subs), ("example.b".to_string(), exact)]
    );

    // Revert format to `adblock` while gating re-ingest with `min_entries: 2`, then import an
    // `adblock` rule so source D1, latest accepted import Run 5, and `def` all read alike;
    // only `mixed_format_settings` on Run 5 distinguishes the mixed view.
    re_def["format"] = json!("adblock");
    re_def["format_options"] = json!({});
    re_def["update_gates"] = json!({"max_parse_error_ratio": 0.0, "min_entries": 2});
    update_feed(&c, "ag-mix-re", re_def.clone()).await;
    wait_until("the entries-gated adblock reingest", || async {
        runs(&c, "ag-mix-re").await == 4
            && newest_run(&c, "ag-mix-re").await["gate"] == "entries"
            && !c.state.feeds.is_busy("ag-mix-re")
    })
    .await;

    import("ag-mix-re", "||c.example^\n", 5).await;
    assert_eq!(
        open_rules("ag-mix-re"),
        vec![
            ("example.a".to_string(), subs),
            ("example.b".to_string(), exact),
            ("example.c".to_string(), subs),
        ]
    );

    // Lower `min_entries` back to 1 (format unchanged) and trigger a rebuild so `after_rebuild`
    // runs `maybe_reingest`: `blob_to_reingest` must trigger solely because of `mixed_format_settings`.
    re_def["update_gates"] = json!({"max_parse_error_ratio": 0.0, "min_entries": 1});
    update_feed(&c, "ag-mix-re", re_def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("the gate edit", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    let dir = testkit::view(&c.state, "ag-mix-re").unwrap().dir;
    assert!(c.state.entries.registry().mark_damaged(dir, "trigger after_rebuild reingest"));
    wait_until("the reconciling reingest after rebuild", || async {
        runs(&c, "ag-mix-re").await == 7
            && newest_run(&c, "ag-mix-re").await["kind"] == "reingest"
            && newest_run(&c, "ag-mix-re").await["status"] == "accepted"
            && !c.state.feeds.is_busy("ag-mix-re")
    })
    .await;
    assert_eq!(
        open_rules("ag-mix-re"),
        vec![("example.a".to_string(), subs)],
        "mixed_format_settings alone must trigger blob_to_reingest and close mismatched imports"
    );
}

/// Covers rebuild edge cases identified in review:
/// 1. Imports skipped under `replace` mode neither backdate intact entries nor resurrect rules.
/// 2. Missing newest source blob never promotes an older source download to `Listing::Full`.
/// 3. Dropped-and-refreshed imports keep original `first_seen_at` without expiry and adopt the
///    new `first_seen_at` after expiry closes the entry.
/// 4. No-op/empty imports and post-expiry empty stores do not spuriously mark a view mixed.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_respects_import_eligibility_missing_head_blob_and_pre_listing_lifetime() {
    use picket_core::feeds::testkit;
    use picket_rules::flags::Flags;

    let dl_bodies: Arc<Mutex<std::collections::HashMap<String, Option<String>>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let dl_srv = dl_bodies.clone();
    let srv = TestServer::start(&[HOST], move |req: &Seen| {
        match dl_srv.lock().unwrap().get(&req.path).and_then(|v| v.clone()) {
            Some(body) => Reply::ok(body),
            None => Reply::status(404),
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    c.state.clock.pin(true);

    let set_body = |path: &str, body: Option<&str>| {
        dl_bodies
            .lock()
            .unwrap()
            .insert(path.to_string(), body.map(str::to_string));
    };
    let import = |feed: &'static str, text: &'static str, want_runs: i64| {
        let c = &c;
        async move {
            let r = ui(c, Method::POST, &format!("/feeds/{feed}/import?mode=merge"))
                .header("content-type", "text/plain")
                .body(text)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            wait_until("the import", || async {
                runs(c, feed).await == want_runs && !c.state.feeds.is_busy(feed)
            })
            .await;
        }
    };
    let rebuild = |feed: &'static str, want_runs: i64| {
        let c = &c;
        async move {
            let dir = testkit::view(&c.state, feed).unwrap().dir;
            assert!(c.state.entries.registry().mark_damaged(dir, "test rebuild"));
            wait_until("the rebuild", || async {
                runs(c, feed).await == want_runs
                    && newest_run(c, feed).await["kind"] == "rebuild"
                    && !c.state.feeds.is_busy(feed)
            })
            .await;
        }
    };
    let open_snapshot = |feed: &str| {
        let mut got: Vec<(String, u16, String, u64, String, Option<String>)> =
            common::feeds::stored(&c, feed)
                .into_iter()
                .filter(|r| r.is_open())
                .map(|r| {
                    (
                        r.key,
                        r.flags,
                        r.first_seen_at,
                        r.last_seen_run,
                        r.last_seen_at,
                        r.dropped_at,
                    )
                })
                .collect();
        got.sort_unstable();
        got
    };

    // 1. Import skipped under `replace` mode must neither backdate nor resurrect on rebuild.
    let mut elig_def = json!({
        "id": "ag-elig",
        "name": "AG Eligibility",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/elig.txt")},
        "format": "plain",
        "format_options": {"domains_as": "exact"},
        "modes": {"dns": {"mode": "replace"}}
    });
    create_feed(&c, elig_def.clone()).await;
    import("ag-elig", "x.example\n", 1).await;
    import("ag-elig", "skipped.example\n", 2).await;
    assert!(open_snapshot("ag-elig").is_empty());

    elig_def["modes"] = json!({"dns": {"mode": "aggregate"}});
    update_feed(&c, "ag-elig", elig_def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("the mode edit", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("ag-elig", "x.example\n", 3).await;
    let before_elig = open_snapshot("ag-elig");
    assert_eq!(before_elig.len(), 1);
    assert_eq!(before_elig[0].0, "example.x");
    assert_eq!(before_elig[0].2, before_elig[0].4, "first_seen must equal Run 3");

    // Intact forced rebuild must not backdate `x.example` to Run 1 or resurrect `skipped.example`.
    rebuild("ag-elig", 4).await;
    assert_eq!(open_snapshot("ag-elig"), before_elig);
    // Total segment loss must match too.
    let view = testkit::view(&c.state, "ag-elig").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild("ag-elig", 5).await;
    assert_eq!(open_snapshot("ag-elig"), before_elig);

    // 2. Missing newest source blob must not promote an older source download to `Full`.
    for (id, mode) in [("miss-agg", "aggregate"), ("miss-rep", "replace")] {
        let path = format!("/{id}.txt");
        set_body(&path, Some("d1.example\n"));
        create_feed(
            &c,
            json!({
                "id": id,
                "name": id,
                "provider": "http",
                "provider_config": {"url": format!("https://{HOST}{path}")},
                "format": "plain",
                "format_options": {"domains_as": "exact"},
                "modes": {"dns": {"mode": mode}}
            }),
        )
        .await;
        first_run(&c, id).await;
        set_body(&path, Some("d2.example\n"));
        check_now(&c, id).await;
        wait_until("second download", || async {
            runs(&c, id).await == 2 && !c.state.feeds.is_busy(id)
        })
        .await;
        let d2_id = newest_run(&c, id).await["id"].as_i64().unwrap();
        let before = open_snapshot(id);
        set_body(&path, None);
        c.state
            .db
            .write(move |db| {
                db.execute("UPDATE feed_runs SET blob = NULL WHERE id = ?1", [d2_id])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        rebuild(id, 3).await;
        assert_eq!(
            open_snapshot(id),
            before,
            "{id}: missing newest source blob must not promote D1 to Full"
        );
    }

    // 3a. Dropped-and-refreshed entry WITHOUT expiry keeps original `first_seen_at` on full loss.
    create_feed(
        &c,
        json!({
            "id": "life-no-exp",
            "name": "Life No Expire",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/life1.txt")},
            "format": "plain",
            "format_options": {"domains_as": "exact"},
            "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}}
        }),
    )
    .await;
    import("life-no-exp", "x.example\n", 1).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    set_body("/life1.txt", Some("y.example\n"));
    check_now(&c, "life-no-exp").await;
    wait_until("listing drops x", || async {
        runs(&c, "life-no-exp").await == 2 && !c.state.feeds.is_busy("life-no-exp")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("life-no-exp", "x.example\n", 3).await;
    let before_no_exp = open_snapshot("life-no-exp");
    let x_no_exp = before_no_exp.iter().find(|r| r.0 == "example.x").unwrap();
    assert!(x_no_exp.2 < x_no_exp.4 && x_no_exp.5.is_none());
    set_body("/life1.txt", None);
    let view = testkit::view(&c.state, "life-no-exp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild("life-no-exp", 4).await;
    assert_eq!(
        open_snapshot("life-no-exp"),
        before_no_exp,
        "drop-and-refresh without expiry must preserve original first_seen_at across full loss"
    );

    // 3b. Dropped, EXPIRED, then re-imported entry gets the new `first_seen_at` on full loss.
    create_feed(
        &c,
        json!({
            "id": "life-exp",
            "name": "Life Expire",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/life2.txt")},
            "format": "plain",
            "format_options": {"domains_as": "exact"},
            "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}}
        }),
    )
    .await;
    import("life-exp", "x.example\n", 1).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    set_body("/life2.txt", Some("y.example\n"));
    check_now(&c, "life-exp").await;
    wait_until("listing drops x", || async {
        runs(&c, "life-exp").await == 2 && !c.state.feeds.is_busy("life-exp")
    })
    .await;
    common::feeds::age_dropped(&c, "life-exp", "2020-01-01T00:00:00.000000Z").await;
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("expiry closes x", || async {
        runs(&c, "life-exp").await == 3 && !c.state.feeds.is_busy("life-exp")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("life-exp", "x.example\n", 4).await;
    let before_exp = open_snapshot("life-exp");
    let x_exp = before_exp.iter().find(|r| r.0 == "example.x").unwrap();
    assert_eq!(x_exp.2, x_exp.4, "re-import after expiry starts a new first_seen_at");
    set_body("/life2.txt", None);
    let view = testkit::view(&c.state, "life-exp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild("life-exp", 5).await;
    let after_exp = open_snapshot("life-exp");
    assert_eq!(
        after_exp.iter().find(|r| r.0 == "example.x"),
        Some(x_exp),
        "re-import after expiry must keep the post-expiry first_seen_at across full loss"
    );
    assert!(after_exp.iter().any(|r| r.0 == "example.y" && r.5.is_none()));

    // 4a. An empty import under setting B must not mark an A-only view mixed.
    let mut noop_def = json!({
        "id": "noop-mix",
        "name": "Noop Mix",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/noop.txt")},
        "format": "plain",
        "format_options": {"domains_as": "exact"},
        "modes": {"dns": {"mode": "aggregate"}}
    });
    create_feed(&c, noop_def.clone()).await;
    import("noop-mix", "a.example\n", 1).await;
    noop_def["format_options"] = json!({"domains_as": "subdomains"});
    update_feed(&c, "noop-mix", noop_def.clone()).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("edit to subdomains", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    import("noop-mix", "", 2).await;
    let (_, export, _, _) = visible(&c, "noop-mix").await;
    assert!(export["feed"].get("mixed_format_settings").is_none());
    assert_eq!(export["feed"]["format_options"]["domains_as"], "exact");
    noop_def["format_options"] = json!({"domains_as": "exact"});
    update_feed(&c, "noop-mix", noop_def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("edit back to exact", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    set_body("/noop.txt", Some("b.example\n"));
    check_now(&c, "noop-mix").await;
    wait_until("exact download after noop import", || async {
        runs(&c, "noop-mix").await == 3 && !c.state.feeds.is_busy("noop-mix")
    })
    .await;
    let exact = Flags::B_EXACT.bits();
    let mut keys: Vec<(String, u16)> = common::feeds::stored(&c, "noop-mix")
        .into_iter()
        .filter(|r| r.is_open())
        .map(|r| (r.key, r.flags))
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![("example.a".to_string(), exact), ("example.b".to_string(), exact)],
        "empty import under B must not cause a later A download to wipe A aggregate entries"
    );

    // 4b. Importing under setting B after `Expire` emptied the store must not mark mixed even
    // when `latest_applied` still records the pre-expiry non-zero total.
    let mut exp_def = json!({
        "id": "exp-empty",
        "name": "Expire Empty",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/exp-empty.txt")},
        "format": "plain",
        "format_options": {"domains_as": "exact"},
        "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}},
        "update_gates": {"min_entries": 0}
    });
    create_feed(&c, exp_def.clone()).await;
    import("exp-empty", "old.example\n", 1).await;
    set_body("/exp-empty.txt", Some("! empty\n"));
    check_now(&c, "exp-empty").await;
    wait_until("empty listing drops old", || async {
        runs(&c, "exp-empty").await == 2
            && newest_run(&c, "exp-empty").await["status"] == "accepted"
            && !c.state.feeds.is_busy("exp-empty")
    })
    .await;
    set_body("/exp-empty.txt", None);
    common::feeds::age_dropped(&c, "exp-empty", "2020-01-01T00:00:00.000000Z").await;
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("expiry empties store", || async {
        runs(&c, "exp-empty").await == 3 && !c.state.feeds.is_busy("exp-empty")
    })
    .await;
    assert!(open_snapshot("exp-empty").is_empty());
    // Gate the empty source re-ingest so `latest_applied` remains Run 2 (`exact`, total = 1)
    // while the live store has `open = 0`.
    exp_def["format_options"] = json!({"domains_as": "subdomains"});
    exp_def["update_gates"] = json!({"min_entries": 1});
    update_feed(&c, "exp-empty", exp_def).await;
    wait_until("gated empty reingest rejects", || async {
        runs(&c, "exp-empty").await == 4
            && newest_run(&c, "exp-empty").await["gate"] == "entries"
            && !c.state.feeds.is_busy("exp-empty")
    })
    .await;
    import("exp-empty", "fresh.example\n", 5).await;
    let (_, export, _, _) = visible(&c, "exp-empty").await;
    assert!(export["feed"].get("mixed_format_settings").is_none());

    // 5a. A no-op Plain import after a rejected MISP -> Plain edit preserves the MISP list type.
    set_body(
        "/misp-noop.json",
        Some(r#"{"name":"cidr","type":"cidr","list":["203.0.113.0/24"]}"#),
    );
    let mut misp_def = json!({
        "id": "misp-noop",
        "name": "MISP Noop",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/misp-noop.json")},
        "format": "misp-warninglist",
        "modes": {"ip": {"mode": "aggregate"}},
        "update_gates": {"max_parse_error_ratio": 0.0}
    });
    create_feed(&c, misp_def.clone()).await;
    first_run(&c, "misp-noop").await;
    misp_def["format"] = json!("plain");
    misp_def["format_options"] = json!({"domains_as": "exact"});
    update_feed(&c, "misp-noop", misp_def).await;
    wait_until("rejected plain reingest of MISP blob", || async {
        runs(&c, "misp-noop").await == 2
            && newest_run(&c, "misp-noop").await["gate"] == "parse_errors"
            && !c.state.feeds.is_busy("misp-noop")
    })
    .await;
    import("misp-noop", "", 3).await;
    let (_, export, _, _) = visible(&c, "misp-noop").await;
    assert_eq!(export["feed"]["format"], "misp-warninglist");
    assert_eq!(export["feed"]["misp_type"], "cidr");

    // 5b. Missing newest source blob must prevent `blob_to_reingest` from falling back to an
    // older D1 blob (whether for a settings change or mixed-settings reconciliation).
    set_body("/old-src.txt", Some("||d1.example^\n"));
    let mut old_src_def = json!({
        "id": "mix-old-src",
        "name": "Mix Old Source",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/old-src.txt")},
        "format": "adblock",
        "format_options": {},
        "modes": {"dns": {"mode": "aggregate"}},
        "update_gates": {"max_parse_error_ratio": 0.0}
    });
    create_feed(&c, old_src_def.clone()).await;
    first_run(&c, "mix-old-src").await;
    set_body("/old-src.txt", Some("||d1.example^\n||d2.example^\n"));
    check_now(&c, "mix-old-src").await;
    wait_until("D2 accepted", || async {
        runs(&c, "mix-old-src").await == 2 && !c.state.feeds.is_busy("mix-old-src")
    })
    .await;
    let d2_id = newest_run(&c, "mix-old-src").await["id"].as_i64().unwrap();
    set_body("/old-src.txt", None);
    // Clear D2's blob so only D1 still has a stored blob.
    c.state
        .db
        .write(move |db| {
            db.execute("UPDATE feed_runs SET blob = NULL WHERE id = ?1", [d2_id])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    old_src_def["format"] = json!("plain");
    old_src_def["format_options"] = json!({"domains_as": "exact"});
    update_feed(&c, "mix-old-src", old_src_def.clone()).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("edited to plain without falling back to D1", || async {
        c.state.feeds.config_seen().get() >= gen_after && !c.state.feeds.is_busy("mix-old-src")
    })
    .await;
    assert_eq!(runs(&c, "mix-old-src").await, 2);
    import("mix-old-src", "imp.example\n", 3).await;
    // Return to `adblock` with `strict_hostnames: true` (differing from D1's params too):
    // D2's blob is missing, so re-ingest must still not fall back to D1 and wipe `d2.example`.
    old_src_def["format"] = json!("adblock");
    old_src_def["format_options"] = json!({"strict_hostnames": true});
    update_feed(&c, "mix-old-src", old_src_def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("reverted to adblock", || async {
        c.state.feeds.config_seen().get() >= gen_after && !c.state.feeds.is_busy("mix-old-src")
    })
    .await;
    assert_eq!(runs(&c, "mix-old-src").await, 3);
    assert!(
        open_snapshot("mix-old-src").iter().any(|r| r.0 == "example.d2"),
        "D2 entry must not be wiped by older D1 blob"
    );

    // 5c. Pre-listing `first_seen_at` survives when the listing repeats an import's identical blob,
    // and resets when an expiry closed an earlier lifetime of the same blob.
    create_feed(
        &c,
        json!({
            "id": "life-same-blob",
            "name": "Life Same Blob",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/same-blob.txt")},
            "format": "plain",
            "format_options": {"domains_as": "exact"},
            "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}}
        }),
    )
    .await;
    import("life-same-blob", "x.example\n", 1).await;
    let t1_first = open_snapshot("life-same-blob")[0].2.clone();
    tokio::time::sleep(Duration::from_millis(5)).await;
    set_body("/same-blob.txt", Some("x.example\n"));
    check_now(&c, "life-same-blob").await;
    wait_until("identical listing", || async {
        runs(&c, "life-same-blob").await == 2 && !c.state.feeds.is_busy("life-same-blob")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("life-same-blob", "x.example\n", 3).await;
    let before_same = open_snapshot("life-same-blob");
    assert_eq!(before_same[0].2, t1_first);
    set_body("/same-blob.txt", None);
    let view = testkit::view(&c.state, "life-same-blob").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild("life-same-blob", 4).await;
    assert_eq!(
        open_snapshot("life-same-blob"),
        before_same,
        "listing repeating an earlier import blob must still preserve the first import's first_seen_at"
    );

    // Pre-listing expiry resets `first_seen_at` even when the same blob is re-imported before
    // a later listing and refreshed after it.
    create_feed(
        &c,
        json!({
            "id": "life-pre-exp",
            "name": "Life Pre Expire",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/pre-exp.txt")},
            "format": "plain",
            "format_options": {"domains_as": "exact"},
            "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}}
        }),
    )
    .await;
    import("life-pre-exp", "x.example\n", 1).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    set_body("/pre-exp.txt", Some("y1.example\n"));
    check_now(&c, "life-pre-exp").await;
    wait_until("first listing drops x", || async {
        runs(&c, "life-pre-exp").await == 2 && !c.state.feeds.is_busy("life-pre-exp")
    })
    .await;
    common::feeds::age_dropped(&c, "life-pre-exp", "2020-01-01T00:00:00.000000Z").await;
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("expiry closes first lifetime of x", || async {
        runs(&c, "life-pre-exp").await == 3 && !c.state.feeds.is_busy("life-pre-exp")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("life-pre-exp", "x.example\n", 4).await;
    let t4_first = open_snapshot("life-pre-exp")
        .into_iter()
        .find(|r| r.0 == "example.x")
        .unwrap()
        .2;
    tokio::time::sleep(Duration::from_millis(5)).await;
    set_body("/pre-exp.txt", Some("y2.example\n"));
    check_now(&c, "life-pre-exp").await;
    wait_until("second listing drops x", || async {
        runs(&c, "life-pre-exp").await == 5 && !c.state.feeds.is_busy("life-pre-exp")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("life-pre-exp", "x.example\n", 6).await;
    let x_before_pre_exp = open_snapshot("life-pre-exp")
        .into_iter()
        .find(|r| r.0 == "example.x")
        .unwrap();
    assert_eq!(x_before_pre_exp.2, t4_first);
    assert!(x_before_pre_exp.2 < x_before_pre_exp.4);
    set_body("/pre-exp.txt", None);
    let view = testkit::view(&c.state, "life-pre-exp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild("life-pre-exp", 7).await;
    let x_after_pre_exp = open_snapshot("life-pre-exp")
        .into_iter()
        .find(|r| r.0 == "example.x")
        .unwrap();
    assert_eq!(
        x_after_pre_exp, x_before_pre_exp,
        "pre-listing expiry must reset first_seen_at to the surviving lifetime's import"
    );
}

/// #135 item 59: recovery must verify the BLAKE3 digest of decoded retained feed bytes before
/// accepting rules. Tampered plain, re-gzipped, and MISP warninglist blobs (including invalid
/// JSON that stops the MISP parser early) must leave a visible recovery failure instead of
/// publishing tampered or silently truncated rules.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_fails_visibly_when_retained_feed_blob_digest_mismatches() {
    use std::io::Write;

    use picket_core::feeds::testkit;

    let gzip = |bytes: &[u8]| -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    };

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;

    // 1. Plain feed: test both a tampered plain-text blob and a tampered valid gzip blob.
    create_feed(
        &c,
        json!({"id": "hash-plain", "name": "Hash Plain", "provider": "manual", "format": "plain"}),
    )
    .await;
    let genuine_plain = "good1.example\ngood2.example\n";
    save_and_run(&c, "hash-plain", 1, genuine_plain.to_string()).await;
    let plain_blob: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT blob FROM feed_runs WHERE feed_id = 'hash-plain' AND status = 'accepted' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let plain_gz = picket_core::blobs::gz_path(&c.state.data_dir, &plain_blob).unwrap();
    let plain_raw = picket_core::blobs::path(&c.state.data_dir, &plain_blob).unwrap();
    let original_gz = std::fs::read(&plain_gz).unwrap();

    // Remove the store's segments so recovery relies on the retained blob, then replace the
    // retained gzip blob with a plain file containing different valid domains.
    let view = testkit::view(&c.state, "hash-plain").unwrap();
    let dir = view.dir;
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    std::fs::remove_file(&plain_gz).unwrap();
    std::fs::write(&plain_raw, b"tampered.example\n").unwrap();

    let failed_before = c.state.scheduler.heavy.stats().failed;
    assert!(c.state.entries.registry().mark_damaged(dir, "test missing base"));
    wait_until("failed rebuild on tampered plain blob", || async {
        c.state.scheduler.heavy.stats().failed > failed_before && !c.state.feeds.is_busy("hash-plain")
    })
    .await;

    assert!(
        c.state.entries.registry().is_damaged(dir),
        "store must stay damaged after digest mismatch"
    );
    let db_damaged: Option<String> = c
        .state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(picket_core::store::control::store(db, dir)?.unwrap().damaged))
        .await
        .unwrap();
    assert!(db_damaged.is_some(), "feed_store.damaged must remain set");
    assert_eq!(runs(&c, "hash-plain").await, 1, "no accepted rebuild run may be published");
    let entries_resp = ui(&c, Method::GET, "/feeds/hash-plain/entries").send().await.unwrap();
    assert!(
        !entries_resp.status().is_success(),
        "damaged store must visibly fail reads: {}",
        entries_resp.status()
    );

    // Next: replace with a valid gzip stream of different domains; recovery must still fail.
    std::fs::remove_file(&plain_raw).unwrap();
    std::fs::write(&plain_gz, gzip(b"tampered-gz.example\n")).unwrap();
    let failed_before = c.state.scheduler.heavy.stats().failed;
    assert!(picket_core::feeds::rebuild::request(&c.state));
    wait_until("failed rebuild on tampered gzip blob", || async {
        c.state.scheduler.heavy.stats().failed > failed_before && !c.state.feeds.is_busy("hash-plain")
    })
    .await;
    assert!(c.state.entries.registry().is_damaged(dir));
    assert_eq!(runs(&c, "hash-plain").await, 1);

    // Next: append a second valid gzip member onto the genuine member; recovery must decode and
    // hash all members and fail visibly rather than accepting the extra rules or succeeding.
    let mut multi_member = original_gz.clone();
    multi_member.extend_from_slice(&gzip(b"tampered-member2.example\n"));
    std::fs::write(&plain_gz, &multi_member).unwrap();
    let failed_before = c.state.scheduler.heavy.stats().failed;
    assert!(picket_core::feeds::rebuild::request(&c.state));
    wait_until("failed rebuild on multi-member tampered gzip blob", || async {
        c.state.scheduler.heavy.stats().failed > failed_before && !c.state.feeds.is_busy("hash-plain")
    })
    .await;
    assert!(c.state.entries.registry().is_damaged(dir));
    assert_eq!(runs(&c, "hash-plain").await, 1);

    // Restoring the genuine bytes lets the retry succeed and restores the authentic rules.
    std::fs::write(&plain_gz, &original_gz).unwrap();
    assert!(picket_core::feeds::rebuild::request(&c.state));
    wait_until("recovered plain rebuild", || async {
        runs(&c, "hash-plain").await == 2
            && newest_run(&c, "hash-plain").await["kind"] == "rebuild"
            && !c.state.feeds.is_busy("hash-plain")
    })
    .await;
    assert!(!c.state.entries.registry().is_damaged(dir));
    let mut keys = open_keys(&c, "hash-plain");
    keys.sort_unstable();
    assert_eq!(keys, ["dns:example.good1", "dns:example.good2"]);

    // 2. MISP warninglist feed: neither valid tampered JSON nor malformed tampered JSON may be
    //    swallowed by `parse_misp`'s InvalidData handling.
    create_feed(
        &c,
        json!({"id": "hash-misp", "name": "Hash MISP", "provider": "manual", "format": "misp-warninglist"}),
    )
    .await;
    let genuine_misp = r#"{"name":"m","type":"hostname","list":["good.example"]}"#;
    save_and_run(&c, "hash-misp", 1, genuine_misp.to_string()).await;
    let misp_blob: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT blob FROM feed_runs WHERE feed_id = 'hash-misp' AND status = 'accepted' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let misp_gz = picket_core::blobs::gz_path(&c.state.data_dir, &misp_blob).unwrap();
    let original_misp_gz = std::fs::read(&misp_gz).unwrap();

    let view = testkit::view(&c.state, "hash-misp").unwrap();
    let misp_dir = view.dir;
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);

    // 2a. Valid MISP JSON with tampered entry: digest mismatch must not be swallowed.
    std::fs::write(
        &misp_gz,
        gzip(br#"{"name":"m","type":"hostname","list":["tampered.example"]}"#),
    )
    .unwrap();
    let failed_before = c.state.scheduler.heavy.stats().failed;
    assert!(c.state.entries.registry().mark_damaged(misp_dir, "test missing misp base"));
    wait_until("failed rebuild on tampered valid MISP blob", || async {
        c.state.scheduler.heavy.stats().failed > failed_before && !c.state.feeds.is_busy("hash-misp")
    })
    .await;
    assert!(c.state.entries.registry().is_damaged(misp_dir));
    assert_eq!(runs(&c, "hash-misp").await, 1);

    // 2b. Invalid/truncated JSON in tampered gzip: parser stops before EOF, drain still catches mismatch.
    std::fs::write(&misp_gz, gzip(b"{not valid json")).unwrap();
    let failed_before = c.state.scheduler.heavy.stats().failed;
    assert!(picket_core::feeds::rebuild::request(&c.state));
    wait_until("failed rebuild on tampered malformed MISP blob", || async {
        c.state.scheduler.heavy.stats().failed > failed_before && !c.state.feeds.is_busy("hash-misp")
    })
    .await;
    assert!(c.state.entries.registry().is_damaged(misp_dir));
    assert_eq!(runs(&c, "hash-misp").await, 1);

    // Restoring genuine MISP bytes lets recovery succeed cleanly.
    std::fs::write(&misp_gz, &original_misp_gz).unwrap();
    assert!(picket_core::feeds::rebuild::request(&c.state));
    wait_until("recovered MISP rebuild", || async {
        runs(&c, "hash-misp").await == 2
            && newest_run(&c, "hash-misp").await["kind"] == "rebuild"
            && !c.state.feeds.is_busy("hash-misp")
    })
    .await;
    assert!(!c.state.entries.registry().is_damaged(misp_dir));
    assert_eq!(open_keys(&c, "hash-misp"), ["dns:example.good"]);
}

/// Decision 0060 §5 vs #135 item 59: an invalid/corrupt gzip download is skipped as an unreadable
/// source so recovery still publishes salvaged entries, whereas a valid stream whose decoded bytes
/// mismatch the expected BLAKE3 digest fails recovery visibly and leaves the store damaged.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_skips_invalid_gzip_as_unreadable_but_fails_on_digest_mismatch() {
    use std::io::Write;

    use picket_core::feeds::testkit;

    let gzip = |bytes: &[u8]| -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    };

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    create_feed(
        &c,
        json!({"id": "gzip-vs-digest", "name": "Gzip vs Digest", "provider": "manual", "format": "plain"}),
    )
    .await;
    save_and_run(&c, "gzip-vs-digest", 1, "salvaged.example\n".to_string()).await;

    let blob: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT blob FROM feed_runs WHERE feed_id = 'gzip-vs-digest' AND status = 'accepted' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let gz = picket_core::blobs::gz_path(&c.state.data_dir, &blob).unwrap();
    let view = testkit::view(&c.state, "gzip-vs-digest").unwrap();
    let dir = view.dir;
    drop(view);

    // 1. Valid gzip with mismatched decoded BLAKE3 fails recovery visibly and publishes nothing.
    std::fs::write(&gz, gzip(b"tampered.example\n")).unwrap();
    let failed_before = c.state.scheduler.heavy.stats().failed;
    assert!(
        c.state
            .entries
            .registry()
            .mark_damaged(dir, "test invalid gzip vs digest mismatch")
    );
    wait_until("failed rebuild on decoded digest mismatch", || async {
        c.state.scheduler.heavy.stats().failed > failed_before && !c.state.feeds.is_busy("gzip-vs-digest")
    })
    .await;
    assert!(c.state.entries.registry().is_damaged(dir));
    assert_eq!(runs(&c, "gzip-vs-digest").await, 1);

    // 2. Invalid gzip bytes (corrupt header/stream) are passed over as unreadable per 0060 §5,
    //    allowing recovery to publish the salvaged segment's entries and restore store health.
    std::fs::write(&gz, b"\x1f\x8b\x08\x00not-a-valid-gzip-stream").unwrap();
    assert!(picket_core::feeds::rebuild::request(&c.state));
    wait_until("recovered rebuild skipping invalid gzip download", || async {
        runs(&c, "gzip-vs-digest").await == 2
            && newest_run(&c, "gzip-vs-digest").await["kind"] == "rebuild"
            && !c.state.feeds.is_busy("gzip-vs-digest")
    })
    .await;
    let run = newest_run(&c, "gzip-vs-digest").await;
    assert_eq!(run["status"], "accepted");
    assert_eq!(run["parse"]["rebuild"]["downloads"], 0);
    assert_eq!(run["parse"]["rebuild"]["entries_read"], 1);
    assert!(!c.state.entries.registry().is_damaged(dir));
    assert_eq!(open_keys(&c, "gzip-vs-digest"), ["dns:example.salvaged"]);
}
