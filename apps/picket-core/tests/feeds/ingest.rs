//! Feeds end to end (build-and-test.md §5 rows "Formats", "Feed modes", "Rule policy",
//! "Providers", "Manual feeds", "Scheduler"): a running core with download providers pointed at
//! a local HTTPS server, the UI API, the ingest and its gates, `rule_policy`, presets, alerts and
//! what a run that did not finish leaves.

use crate::common;
use crate::common::FileSave;

use std::io::Write as _;
use std::sync::{Arc, Mutex};

use common::feeds::{check_now, create_feed, ui, update_feed, url, wait_until};
use common::{Core, client};
use jiff::Timestamp;
use picket_core::clock::far_away_schedule;
use picket_provider_sdk::testkit::{Reply, ReplyBody, Seen, TestServer};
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

async fn count(c: &Core, sql: &'static str, feed: &str) -> i64 {
    let f = feed.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(sql, [f], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

async fn runs(c: &Core, feed: &str) -> i64 {
    count(c, "SELECT count(*) FROM feed_runs WHERE feed_id = ?1", feed).await
}

async fn checks(c: &Core, feed: &str) -> i64 {
    count(
        c,
        "SELECT count(*) FROM feed_checks WHERE feed_id = ?1 AND method <> 'bootstrap'",
        feed,
    )
    .await
}

fn open_keys(c: &Core, feed: &str) -> Vec<String> {
    common::feeds::open_entry_keys(c, feed)
}

/// The newest run: (status, kind, gate, added, removed, total).
async fn newest_run(c: &Core, feed: &str) -> Value {
    let v = get_json(c, &format!("/feeds/{feed}/runs?limit=1")).await;
    v["items"][0].clone()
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

#[tokio::test(flavor = "multi_thread")]
async fn strict_hostname_edit_preserves_import_only_rules_until_the_first_source_update() {
    let response = Arc::new(Mutex::new(Reply::status(404)));
    let reply = response.clone();
    let srv = TestServer::start(&[HOST], move |_: &Seen| reply.lock().unwrap().clone()).await;
    let c = core_with(Some(&srv), None).await;
    let mut def = json!({"id":"seeded", "name":"Seeded", "provider":"http",
        "provider_config":{"url":format!("https://{HOST}/list.txt")}, "format":"plain",
        "modes":{"dns":{"mode":"aggregate"}}, "update_gates":{"max_parse_error_ratio":1.0}});
    create_feed(&c, def.clone()).await;
    async fn merge(c: &Core, body: &'static str) {
        let r = ui(c, Method::POST, "/feeds/seeded/import?mode=merge")
            .header("content-type", "text/plain")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let imported_file = "imported.com\nxn--n3h.com\n";
    merge(&c, imported_file).await;
    wait_until("the imported rule", || async {
        open_keys(&c, "seeded") == ["dns:com.imported", "dns:com.xn--n3h"] && !c.state.feeds.is_busy("seeded")
    })
    .await;

    def["format_options"] = json!({"strict_hostnames":true});
    update_feed(&c, "seeded", def).await;
    let generation = *c.state.config.subscribe().borrow();
    wait_until("the policy edit", || async {
        c.state.feeds.config_seen().get() >= generation
    })
    .await;
    assert_eq!(open_keys(&c, "seeded"), ["dns:com.imported", "dns:com.xn--n3h"]);
    let before = newest_run(&c, "seeded").await;
    merge(&c, imported_file).await;
    wait_until("the strict import", || async {
        newest_run(&c, "seeded").await["id"] != before["id"] && !c.state.feeds.is_busy("seeded")
    })
    .await;
    let c = restarted_with(c, &srv).await;
    let saved = get_json(&c, "/feeds/seeded").await;
    assert_eq!(saved["format_options"]["strict_hostnames"], true);
    assert_eq!(open_keys(&c, "seeded"), ["dns:com.imported", "dns:com.xn--n3h"]);
    assert_eq!(newest_run(&c, "seeded").await["kind"], "import");
    let export = get_json(&c, "/feeds/seeded/export").await;
    let options = export["feed"]["format_options"].as_object().unwrap();
    assert!(!options.contains_key("strict_hostnames"));

    async fn rebuild(c: &Core) {
        let before = newest_run(c, "seeded").await;
        let dir = picket_core::feeds::testkit::view(&c.state, "seeded").unwrap().dir;
        assert!(c.state.entries.registry().mark_damaged(dir, "test feed rebuild"));
        wait_until("the rebuild", || async {
            let run = newest_run(c, "seeded").await;
            run["kind"] == "rebuild" && run["id"] != before["id"] && !c.state.feeds.is_busy("seeded")
        })
        .await;
    }
    // Recover identical bytes accepted under two different hostname policies, without
    // using salvaged entries or a full source listing.
    let view = picket_core::feeds::testkit::view(&c.state, "seeded").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    rebuild(&c).await;
    assert_eq!(open_keys(&c, "seeded"), ["dns:com.imported", "dns:com.xn--n3h"]);

    *response.lock().unwrap() = Reply::ok("fresh.com\nxn--n3h.com\n");
    check_now(&c, "seeded").await;
    let run = newest_run(&c, "seeded").await;
    assert_eq!(run["kind"], "download");
    assert_eq!(run["status"], "accepted", "{run}");
    assert_eq!(run["parse"]["errors"], 1);
    let replacement_id = run["id"].as_i64().unwrap();
    let replacement_blob = run["blob"].as_str().unwrap().to_owned();
    assert_eq!(open_keys(&c, "seeded"), ["dns:com.fresh"]);
    let export = get_json(&c, "/feeds/seeded/export").await;
    assert_eq!(export["feed"]["format_options"]["strict_hostnames"], true);
    // Losing the replacement delta leaves an older segment with the imported name still open.
    let view = picket_core::feeds::testkit::view(&c.state, "seeded").unwrap();
    assert!(view.segs.len() > 1);
    std::fs::remove_file(view.segs.last().unwrap().path()).unwrap();
    rebuild(&c).await;
    assert_eq!(open_keys(&c, "seeded"), ["dns:com.fresh"]);

    // Once the mixed set has been replaced, same-policy imports aggregate normally.
    merge(&c, "keep.com\n").await;
    wait_until("the same-policy import", || async {
        open_keys(&c, "seeded") == ["dns:com.fresh", "dns:com.keep"] && !c.state.feeds.is_busy("seeded")
    })
    .await;
    *response.lock().unwrap() = Reply::ok("fresh.com\nnext.com\n");
    check_now(&c, "seeded").await;
    assert_eq!(
        open_keys(&c, "seeded"),
        ["dns:com.fresh", "dns:com.keep", "dns:com.next"]
    );
    // Even when ordinary run and download history expires, recovery still needs the
    // last full replacement to verify entries from older segments.
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE feed_runs SET downloaded_at = '2000-01-01T00:00:00Z' WHERE id = ?1",
                [replacement_id],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    use picket_core::retention::RetentionHook;
    let retention = picket_core::feeds::retention::FeedRetention::of(&c.state);
    while retention
        .step(&picket_core::retention::RetentionCx::of(&c.state))
        .await
        .unwrap()
        == picket_core::scheduler::Step::More
    {}
    let retained = get_json(&c, &format!("/feeds/seeded/runs/{replacement_id}")).await;
    assert_eq!(retained["run"]["blob"], replacement_blob);
    let c = restarted_with(c, &srv).await;
    // Recover the entries from retained source and import files alone, including the
    // later import while excluding the one that the full listing closed.
    let view = picket_core::feeds::testkit::view(&c.state, "seeded").unwrap();
    assert!(!view.segs.is_empty());
    for segment in &view.segs {
        std::fs::remove_file(segment.path()).unwrap();
    }
    rebuild(&c).await;
    assert_eq!(
        open_keys(&c, "seeded"),
        ["dns:com.fresh", "dns:com.keep", "dns:com.next"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn replace_mode_diffs_and_change_ratio_hold() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 200);
    create_feed(
        &c,
        json!({"id": "list", "name": "List", "provider": "http", "provider_config": {"url": format!("https://{HOST}/list.txt")}, "format": "plain"}),
    )
    .await;
    // The new feed is due at once.
    wait_until("the first run", || async {
        runs(&c, "list").await >= 1 && !c.state.feeds.is_busy("list")
    })
    .await;
    let r = newest_run(&c, "list").await;
    assert_eq!(r["status"], "accepted", "{r}");
    assert_eq!(r["added"]["dns"], 200);
    assert_eq!(open_keys(&c, "list").len(), 200);

    // 10 out, 10 in: within max(0.5 × 200, 100).
    *body.lock().unwrap() = format!("{}{}", names("a", 190), names("b", 10));
    check_now(&c, "list").await;
    let r = newest_run(&c, "list").await;
    assert_eq!(
        (
            r["status"].as_str(),
            r["added"]["dns"].as_u64(),
            r["removed"]["dns"].as_u64()
        ),
        (Some("accepted"), Some(10), Some(10)),
        "{r}"
    );
    assert_eq!(r["total"]["dns"], 200);
    let closed = common::feeds::closed_entries(&c, "list");
    assert_eq!(closed, 10, "closed entries stay for replay");

    // The same body again: unchanged, no run; the newest run is confirmed.
    let n = runs(&c, "list").await;
    check_now(&c, "list").await;
    assert_eq!(runs(&c, "list").await, n);
    assert!(newest_run(&c, "list").await["confirmed_at"].is_string());

    // A whole new list: 400 changes, over the limit → held, the applied set stays.
    *body.lock().unwrap() = names("z", 200);
    check_now(&c, "list").await;
    let held = newest_run(&c, "list").await;
    assert_eq!(held["status"], "held", "{held}");
    assert_eq!(held["gate"], "change_ratio");
    assert!(open_keys(&c, "list").iter().any(|k| k.contains("a0")));
    assert_eq!(alert_state(&c, "feed_held:list").await.as_deref(), Some("open"));
    let st = get_json(&c, "/feeds/list/status").await;
    assert_eq!(st["pending_update"]["run"], held["id"]);

    // A newer run within the limit of the applied one is applied; the held run is rejected.
    *body.lock().unwrap() = format!("{}{}", names("a", 195), names("c", 5));
    check_now(&c, "list").await;
    let r = newest_run(&c, "list").await;
    assert_eq!(r["status"], "accepted", "{r}");
    let old = get_json(&c, &format!("/feeds/list/runs/{}", held["id"])).await;
    assert_eq!(old["run"]["status"], "rejected");
    assert_eq!(old["run"]["gate"], "superseded");
    assert_eq!(old["run"]["gate_kind"], "outcome");
    assert_eq!(old["run"]["resolution"]["how"], "superseded");
    assert_eq!(old["run"]["resolution"]["run"], r["id"]);
    // #126: a superseded update is not accepted.
    let resp = ui(
        &c,
        Method::POST,
        &format!("/feeds/list/runs/{}/accept", held["id"]),
    )
    .json(&json!({"blob": held["blob"]}))
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let e: Value = resp.json().await.unwrap();
    assert_eq!(e["error"]["code"], "superseded", "{e}");
    assert_eq!(e["error"]["details"]["newer"], r["id"]);
    assert_eq!(
        alert_state(&c, "feed_held:list").await.as_deref(),
        Some("resolved")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn held_run_confirmed_after_confirm_after() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(
        &c,
        json!({"id": "conf", "name": "Conf", "provider": "http", "provider_config": {"url": format!("https://{HOST}/c.txt")},
               "format": "plain", "update_gates": {"max_change_ratio": 0.1, "min_change_allowance": 5, "confirm_after": "1h"}}),
    )
    .await;
    wait_until("the first run", || async {
        runs(&c, "conf").await >= 1 && !c.state.feeds.is_busy("conf")
    })
    .await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "conf").await;
    let held = newest_run(&c, "conf").await;
    assert_eq!(held["status"], "held");
    // Before confirm_after: an unchanged check confirms nothing.
    check_now(&c, "conf").await;
    assert_eq!(newest_run(&c, "conf").await["status"], "held");
    // Once confirm_after has passed (moved back here), the next check that finds the source
    // still serving it applies it.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_state SET held_since = '2020-01-01T00:00:00.000000Z' WHERE feed_id = 'conf'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    check_now(&c, "conf").await;
    wait_until("the confirmation", || async { !c.state.feeds.is_busy("conf") }).await;
    let r = get_json(&c, &format!("/feeds/conf/runs/{}", held["id"])).await;
    assert_eq!(r["run"]["status"], "accepted", "{r}");
    assert!(
        open_keys(&c, "conf").iter().all(|k| k.contains(":example.b")),
        "the held entries are applied"
    );
    assert_eq!(
        alert_state(&c, "feed_held:conf").await.as_deref(),
        Some("resolved")
    );
}

async fn post(c: &Core, path: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, Method::POST, path).json(&body).send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

/// #126: an admin accepts exactly the held update reviewed, once; a retried accept answers its
/// outcome; the old id finds where it went.
#[tokio::test(flavor = "multi_thread")]
async fn an_admin_accepts_the_held_update_reviewed() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(
        &c,
        json!({"id": "acc", "name": "Acc", "provider": "http", "provider_config": {"url": format!("https://{HOST}/a.txt")},
               "format": "plain", "update_gates": {"max_change_ratio": 0.1, "min_change_allowance": 5, "confirm_after": "1h",
               "reject_drop_ratio": null}}),
    )
    .await;
    wait_until("the first run", || async {
        runs(&c, "acc").await >= 1 && !c.state.feeds.is_busy("acc")
    })
    .await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "acc").await;
    let held = newest_run(&c, "acc").await;
    assert_eq!(held["status"], "held", "{held}");
    let p = get_json(&c, "/feeds/acc/status").await["pending_update"].clone();
    assert_eq!(
        (p["run"].clone(), p["status"].as_str()),
        (held["id"].clone(), Some("held")),
        "{p}"
    );
    assert_eq!(p["gate"], "change_ratio");
    assert_eq!(p["blob"], held["blob"]);
    assert_eq!(p["next"]["kind"], "judged_again");
    let since = picket_core::util::parse_ts(p["since"].as_str().unwrap()).unwrap();
    let earliest = picket_core::util::parse_ts(p["next"]["earliest"].as_str().unwrap()).unwrap();
    assert_eq!((earliest - since).as_secs(), 3600, "since + confirm_after");
    assert_eq!(p["actions"], json!(["accept", "discard", "check_now"]));
    let dns = p["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["rule_type"] == "dns")
        .unwrap()
        .clone();
    assert_eq!(
        (
            dns["added"].as_u64(),
            dns["removed"].as_u64(),
            dns["previous"].as_u64(),
            dns["limit"].as_u64()
        ),
        (Some(50), Some(50), Some(50), Some(5)),
        "{p}"
    );
    let alert = c.state.alerts.get_by_key("feed_held:acc").await.unwrap().unwrap();
    assert_eq!(
        alert.details["pending_update"]["run"], held["id"],
        "the alert carries the same object"
    );

    let path = format!("/feeds/acc/runs/{}/accept", held["id"]);
    let (st, e) = post(&c, &path, json!({"blob": "0000"})).await;
    assert_eq!(
        (st, e["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("superseded")),
        "{e}"
    );
    let (st, out) = post(&c, &path, json!({"blob": held["blob"]})).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert!(
        matches!(out["state"].as_str(), Some("queued" | "running")),
        "{out}"
    );
    wait_until("the accept", || async { !c.state.feeds.is_busy("acc") }).await;
    let r = get_json(&c, &format!("/feeds/acc/runs/{}", held["id"])).await["run"].clone();
    assert_eq!(r["status"], "accepted", "{r}");
    assert_eq!(r["source_run"], held["id"]);
    assert_eq!(
        (r["resolution"]["how"].as_str(), r["resolution"]["by"].as_str()),
        (Some("accepted"), Some("admin"))
    );
    assert!(
        open_keys(&c, "acc").iter().all(|k| k.contains(":example.b")),
        "the reviewed entries are applied"
    );
    assert_eq!(
        alert_state(&c, "feed_held:acc").await.as_deref(),
        Some("resolved")
    );
    assert!(get_json(&c, "/feeds/acc/status").await["pending_update"].is_null());
    // A retried request: the outcome, not a conflict.
    let (st, again) = post(&c, &path, json!({"blob": held["blob"]})).await;
    assert_eq!(st, StatusCode::OK, "{again}");
    assert_eq!(
        (again["state"].as_str(), again["accepted_as"].clone()),
        (Some("accepted"), r["id"].clone())
    );
}

/// #126: an accept that another gate rejects says so in the run's history and the pending
/// update, a rejected update is not accepted by hand, and discarding it ends the wait.
#[tokio::test(flavor = "multi_thread")]
async fn an_accept_another_gate_rejects_and_a_discard() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 200);
    let mut def = json!({"id": "rj", "name": "Rj", "provider": "http", "provider_config": {"url": format!("https://{HOST}/r.txt")},
                         "format": "plain", "update_gates": {"max_change_ratio": 0.1, "min_change_allowance": 5, "reject_drop_ratio": null}});
    create_feed(&c, def.clone()).await;
    wait_until("the first run", || async {
        runs(&c, "rj").await >= 1 && !c.state.feeds.is_busy("rj")
    })
    .await;
    // 200 → 1 with the drop gate off: held by the change limit.
    *body.lock().unwrap() = names("a", 1);
    check_now(&c, "rj").await;
    let held = newest_run(&c, "rj").await;
    assert_eq!(held["status"], "held", "{held}");
    // The drop gate turned on, without a re-gate (the held run's stored settings already say
    // so): the accept meets it.
    let id = held["id"].as_i64().unwrap();
    c.state
        .db
        .write(move |db| {
            let p: String = db.query_row("SELECT params_json FROM feed_runs WHERE id = ?1", [id], |r| {
                r.get(0)
            })?;
            let mut p: Value = serde_json::from_str(&p)?;
            p["update_gates"]["reject_drop_ratio"] = json!(0.5);
            db.execute(
                "UPDATE feed_runs SET params_json = ?2 WHERE id = ?1",
                rusqlite::params![id, p.to_string()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    def["update_gates"]["reject_drop_ratio"] = json!(0.5);
    update_feed(&c, "rj", def).await;
    wait_until("the edit", || async { !c.state.feeds.is_busy("rj") }).await;
    assert_eq!(newest_run(&c, "rj").await["status"], "held");
    let path = format!("/feeds/rj/runs/{id}/accept");
    let (st, out) = post(&c, &path, json!({"blob": held["blob"]})).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    wait_until("the accept", || async { !c.state.feeds.is_busy("rj") }).await;
    let r = get_json(&c, &format!("/feeds/rj/runs/{id}")).await["run"].clone();
    assert_eq!(
        (r["status"].as_str(), r["gate"].as_str()),
        (Some("rejected"), Some("drop")),
        "{r}"
    );
    assert_eq!(
        (
            r["resolution"]["how"].as_str(),
            r["resolution"]["by"].as_str(),
            r["resolution"]["gate"].as_str()
        ),
        (Some("rejected"), Some("admin"), Some("drop"))
    );
    assert_eq!(open_keys(&c, "rj").len(), 200, "the feed keeps what it had");
    let p = get_json(&c, "/feeds/rj/status").await["pending_update"].clone();
    assert_eq!(
        (p["status"].as_str(), p["gate"].as_str()),
        (Some("rejected"), Some("drop")),
        "{p}"
    );
    assert_eq!(p["last_judged"]["by"], "admin");
    assert_eq!(p["actions"], json!(["discard", "check_now"]));
    // Retried: the outcome. Never forced through.
    let (st, again) = post(&c, &path, json!({"blob": held["blob"]})).await;
    assert_eq!(
        (st, again["state"].as_str(), again["gate"].as_str()),
        (StatusCode::OK, Some("rejected"), Some("drop")),
        "{again}"
    );
    // Discard: the wait ends, the alert resolves; retried, the same row.
    let (st, row) = post(&c, &format!("/feeds/rj/runs/{id}/discard"), Value::Null).await;
    assert_eq!(st, StatusCode::OK, "{row}");
    assert_eq!(row["resolution"]["how"], "discarded");
    assert!(get_json(&c, "/feeds/rj/status").await["pending_update"].is_null());
    assert_eq!(alert_state(&c, "feed_held:rj").await.as_deref(), Some("resolved"));
    let (st, again) = post(&c, &format!("/feeds/rj/runs/{id}/discard"), Value::Null).await;
    assert_eq!(
        (
            st,
            again["error"]["code"].as_str(),
            again["resolution"]["how"].as_str()
        ),
        (StatusCode::OK, None, Some("discarded")),
        "a retried discard: {again}"
    );
    // A discarded update waits for nothing: accepting it is `409 not_waiting`, never "a gate
    // judged the content".
    let (st, e) = post(&c, &path, json!({"blob": held["blob"]})).await;
    assert_eq!(
        (st, e["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("not_waiting")),
        "{e}"
    );
    // So is a held update once discarded (gate `discarded`).
    *body.lock().unwrap() = format!("{}{}", names("a", 200), names("b", 50));
    check_now(&c, "rj").await;
    let held = newest_run(&c, "rj").await;
    assert_eq!(held["status"], "held", "{held}");
    let id = held["id"].as_i64().unwrap();
    let (st, row) = post(&c, &format!("/feeds/rj/runs/{id}/discard"), Value::Null).await;
    assert_eq!(
        (st, row["gate"].as_str()),
        (StatusCode::OK, Some("discarded")),
        "{row}"
    );
    let (st, e) = post(
        &c,
        &format!("/feeds/rj/runs/{id}/accept"),
        json!({"blob": held["blob"]}),
    )
    .await;
    assert_eq!(
        (st, e["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("not_waiting")),
        "{e}"
    );
}

/// A list server for the #115 discard tests: answers its body at once or, while `hold` names a
/// release, holds each answer until released and counts the held requests as they arrive (a
/// check that sends one is in its download, its feeds taken).
struct HeldList {
    body: Arc<Mutex<String>>,
    hold: Arc<Mutex<Option<tokio_util::sync::CancellationToken>>>,
    arrived: Arc<std::sync::atomic::AtomicUsize>,
}

async fn held_list_server() -> (TestServer, HeldList) {
    let h = HeldList {
        body: Arc::default(),
        hold: Arc::default(),
        arrived: Arc::default(),
    };
    let (body, hold, arrived) = (h.body.clone(), h.hold.clone(), h.arrived.clone());
    let srv = TestServer::start(&[HOST], move |_s: &Seen| {
        let text = body.lock().unwrap().clone();
        match hold.lock().unwrap().clone() {
            Some(release) => {
                arrived.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Reply {
                    body: ReplyBody::Gated {
                        chunk: text.into(),
                        release,
                    },
                    ..Reply::ok("")
                }
            }
            None => Reply::ok(text),
        }
    })
    .await;
    (srv, h)
}

/// A held update of a new http feed `id`: 200 names, then 1 with the drop gate off, held by the
/// change limit. Its run.
async fn held_update(c: &Core, h: &HeldList, id: &str) -> i64 {
    *h.body.lock().unwrap() = names("a", 200);
    create_feed(
        c,
        json!({"id": id, "name": "Held", "provider": "http", "provider_config": {"url": format!("https://{HOST}/{id}.txt")},
               "format": "plain", "update_gates": {"max_change_ratio": 0.1, "min_change_allowance": 5, "reject_drop_ratio": null}}),
    )
    .await;
    wait_until("the first run", || async {
        runs(c, id).await >= 1 && !c.state.feeds.is_busy(id)
    })
    .await;
    *h.body.lock().unwrap() = names("a", 1);
    check_now(c, id).await;
    let held = newest_run(c, id).await;
    assert_eq!(held["status"], "held", "{held}");
    held["id"].as_i64().unwrap()
}

/// Waits until nothing holds `feed` (an http feed: its provider has its id) and no check of it
/// runs.
async fn feed_free(c: &Core, feed: &str) {
    wait_until("the feed to be free", || async {
        !c.state.feeds.is_busy(feed) && !c.state.feeds.is_checking(feed)
    })
    .await;
}

/// Holds a check of `feed`'s provider at its download, started once nothing holds the feed: a
/// held request that arrives after this call shows the check took the feed.
async fn hold_check(c: &Core, h: &HeldList, feed: &str) -> tokio_util::sync::CancellationToken {
    feed_free(c, feed).await;
    let before = h.arrived.load(std::sync::atomic::Ordering::SeqCst);
    let release = tokio_util::sync::CancellationToken::new();
    *h.hold.lock().unwrap() = Some(release.clone());
    common::feeds::check_provider(c, feed).await;
    wait_until("the held download to arrive", || async {
        h.arrived.load(std::sync::atomic::Ordering::SeqCst) > before
    })
    .await;
    assert!(c.state.feeds.is_busy(feed), "the held check took the feed");
    release
}

async fn release_check(c: &Core, h: &HeldList, release: tokio_util::sync::CancellationToken, feed: &str) {
    *h.hold.lock().unwrap() = None;
    release.cancel();
    feed_free(c, feed).await;
}

/// What a discard writes, as the database has it: the feed's runs (raw), its `feed_held`
/// alert with its history, and the feed's `held_since`.
async fn discard_effects(c: &Core, feed: &str) -> Value {
    let f = feed.to_string();
    c.state
        .db
        .read(move |db| {
            use rusqlite::OptionalExtension as _;
            let mut st = db.prepare(
                "SELECT id, status, gate, hex(parse_json), hex(resolution_json) FROM feed_runs WHERE feed_id = ?1 ORDER BY id",
            )?;
            let runs = st
                .query_map([&f], |r| {
                    Ok(json!([
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?
                    ]))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let alert = db
                .query_row(
                    "SELECT state, count, last_seen, (SELECT json_group_array(json_array(h.change, h.at)) FROM alert_history h WHERE h.alert_id = a.id)
                     FROM alerts a WHERE dedupe_key = ?1",
                    [format!("feed_held:{f}")],
                    |r| {
                        Ok(json!([
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?
                        ]))
                    },
                )
                .optional()?;
            let held_since: Option<String> = db
                .query_row("SELECT held_since FROM feed_state WHERE feed_id = ?1", [&f], |r| r.get(0))
                .optional()?
                .flatten();
            Ok::<_, anyhow::Error>(json!({"runs": runs, "alert": alert, "held_since": held_since}))
        })
        .await
        .unwrap()
}

/// #115: once a discard committed, a retry answers the row it saved even while a run holds the
/// feed (a check of its provider, held at its download), where it was `409 busy`, and writes
/// nothing. A first discard still waits for the run: `409 busy`, writing nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_retried_discard_answers_while_a_run_holds_the_feed() {
    let (srv, h) = held_list_server().await;
    let c = core_with(Some(&srv), None).await;
    let id = held_update(&c, &h, "rd").await;
    let path = format!("/feeds/rd/runs/{id}/discard");

    let release = hold_check(&c, &h, "rd").await;
    let before = discard_effects(&c, "rd").await;
    let (st, e) = post(&c, &path, Value::Null).await;
    assert_eq!(
        (st, e["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("busy")),
        "{e}"
    );
    assert_eq!(
        discard_effects(&c, "rd").await,
        before,
        "a busy discard writes nothing"
    );
    release_check(&c, &h, release, "rd").await;
    let run = get_json(&c, &format!("/feeds/rd/runs/{id}")).await["run"].clone();
    assert_eq!(
        (run["status"].as_str(), &run["resolution"]),
        (Some("held"), &Value::Null),
        "{run}"
    );

    let (st, first) = post(&c, &path, Value::Null).await;
    assert_eq!(
        (st, first["resolution"]["how"].as_str()),
        (StatusCode::OK, Some("discarded")),
        "{first}"
    );
    assert_eq!(alert_state(&c, "feed_held:rd").await.as_deref(), Some("resolved"));

    let release = hold_check(&c, &h, "rd").await;
    let committed = discard_effects(&c, "rd").await;
    let (st, again) = post(&c, &path, Value::Null).await;
    assert_eq!(
        (
            st,
            again["error"]["code"].as_str(),
            again["resolution"]["how"].as_str()
        ),
        (StatusCode::OK, None, Some("discarded")),
        "a retried discard while the feed is busy: {again}"
    );
    assert_eq!(again, first, "the row the discard saved");
    assert_eq!(
        discard_effects(&c, "rd").await,
        committed,
        "a retried discard writes nothing"
    );
    assert!(c.state.feeds.is_busy("rd"), "the held check still holds the feed");
    release_check(&c, &h, release, "rd").await;
}

/// #1529: a discard that took the feed frees it before it returns, whether it answers or fails,
/// so the next request finds the feed free. A dropped discard holds the feed until its write has
/// ended, so nothing judges the run before the discard commits. A retried discard answering while
/// a run holds the feed took nothing and frees nothing. Runs on one thread, so no other task can
/// free the feed between the discard's return and the check.
#[tokio::test]
async fn a_discard_frees_the_feed_it_took_before_it_returns() {
    use picket_core::feeds::pending::discard;
    let (srv, h) = held_list_server().await;
    let c = core_with(Some(&srv), None).await;
    let id = held_update(&c, &h, "rd").await;
    let other = held_update(&c, &h, "re").await;

    // The first discard, with nothing else at work, then at once a request for no such run.
    feed_free(&c, "rd").await;
    let first = discard(&c.state, "rd", id).await.unwrap();
    assert_eq!(
        first.resolution.as_ref().map(|r| r.how.as_str()),
        Some("discarded"),
        "{first:?}"
    );
    assert!(!c.state.feeds.is_busy("rd"), "freed before the discard returns");
    let e = discard(&c.state, "rd", id + 1000).await.unwrap_err();
    assert_eq!(e.code, "not_found", "the feed was free for it: {e:?}");
    assert!(!c.state.feeds.is_busy("rd"), "a failed discard frees the feed");

    // A first discard dropped while its write waits for the writer (held) keeps the feed until
    // the write has committed.
    feed_free(&c, "re").await;
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let (started_tx, started) = tokio::sync::oneshot::channel::<()>();
    let db = c.state.db.clone();
    let writer = tokio::spawn(async move {
        db.write(move |_| {
            started_tx.send(()).unwrap();
            gate.recv().unwrap();
            Ok::<_, anyhow::Error>(())
        })
        .await
    });
    started.await.unwrap();
    let queued = c.state.db.pending_writes();
    let mut dropped = Box::pin(discard(&c.state, "re", other));
    let polled = futures_util::poll!(&mut dropped);
    assert!(polled.is_pending(), "the discard waits for the writer");
    wait_until("the discard's write to be queued", || async {
        c.state.db.pending_writes() > queued
    })
    .await;
    assert!(c.state.feeds.is_busy("re"), "the discard took the feed");
    drop(dropped);
    // A release left to a task would run now.
    tokio::task::yield_now().await;
    assert!(
        c.state.feeds.is_busy("re"),
        "a dropped discard keeps the feed while its write waits"
    );
    release.send(()).unwrap();
    writer.await.unwrap().unwrap();
    feed_free(&c, "re").await;
    let run = get_json(&c, &format!("/feeds/re/runs/{other}")).await["run"].clone();
    assert_eq!(
        (
            run["status"].as_str(),
            run["gate"].as_str(),
            run["resolution"]["how"].as_str()
        ),
        (Some("rejected"), Some("discarded"), Some("discarded")),
        "the dropped discard committed before the feed was free: {run}"
    );

    // A retry while a check holds the feed answers the saved row and leaves the check's hold.
    let release = hold_check(&c, &h, "rd").await;
    let again = discard(&c.state, "rd", id).await.unwrap();
    assert_eq!(
        (again.id, again.resolution.as_ref().map(|r| r.how.as_str())),
        (id, Some("discarded")),
        "{again:?}"
    );
    assert!(c.state.feeds.is_busy("rd"), "the held check still holds the feed");
    release_check(&c, &h, release, "rd").await;
}

/// #115: while the feed is busy, a discard answers a saved row only for a run of this feed that
/// a discard resolved. It reads that row alone and decodes only its resolution first, so a run of
/// another feed, or one of this feed no discard resolved (an unreadable parse summary, an
/// invalid resolution, a resolution of another kind, an operations error), is `409 busy`, never
/// a 500, and nothing is written.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_discard_answers_only_a_discarded_run_of_its_feed() {
    let (srv, h) = held_list_server().await;
    let c = core_with(Some(&srv), None).await;
    let held = held_update(&c, &h, "rd").await;
    // The rows are added while the check holds the feed, so no run of the feed reads them.
    let release = hold_check(&c, &h, "rd").await;
    let first = held + 1000;
    let resolution = |how: &str, run: i64| {
        json!({"how": how, "by": "admin", "run": run, "gate": null, "at": "2026-12-06T00:00:00.000000Z"})
            .to_string()
    };
    // (id, feed, status, gate, error, parse_json, resolution_json) as SQL; the ids above any run.
    let rows: Vec<(i64, &str, &str, &str, &str, &str, String)> = vec![
        (
            first,
            "zz",
            "rejected",
            "'discarded'",
            "NULL",
            "CAST(x'ff' AS TEXT)",
            format!("'{}'", resolution("discarded", first)),
        ),
        (
            first + 1,
            "rd",
            "held",
            "'change'",
            "NULL",
            "CAST(x'ff' AS TEXT)",
            "NULL".into(),
        ),
        (
            first + 2,
            "rd",
            "rejected",
            "'change'",
            "NULL",
            "NULL",
            "'{'".into(),
        ),
        (
            first + 3,
            "rd",
            "rejected",
            "'change'",
            "NULL",
            "NULL",
            "CAST(x'ff' AS TEXT)".into(),
        ),
        (
            first + 4,
            "rd",
            "rejected",
            "'drop'",
            "NULL",
            "NULL",
            format!("'{}'", resolution("rejected", first + 4)),
        ),
        (
            first + 5,
            "rd",
            "failed",
            "NULL",
            "'the download failed'",
            "NULL",
            "NULL".into(),
        ),
        (
            first + 6,
            "rd",
            "rejected",
            "'discarded'",
            "NULL",
            "NULL",
            format!("'{}'", resolution("discarded", first + 6)),
        ),
    ];
    let sql: Vec<String> = rows
        .iter()
        .map(|(id, feed, status, gate, error, parse, res)| {
            format!(
                "INSERT INTO feed_runs(id, feed_id, status, kind, gate, error, parse_json, resolution_json)
                 VALUES ({id}, '{feed}', '{status}', 'expire', {gate}, {error}, {parse}, {res})"
            )
        })
        .collect();
    c.state
        .db
        .write(move |db| {
            for s in &sql {
                db.execute(s, [])?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let before = discard_effects(&c, "rd").await;
    let cases = [
        (first, "another feed's run"),
        (first + 1, "an unreadable parse summary, not resolved"),
        (first + 2, "an invalid resolution"),
        (first + 3, "an unreadable resolution"),
        (first + 4, "a resolution of another kind"),
        (first + 5, "an operations error"),
        (held, "the held update itself"),
    ];
    for (run, what) in cases {
        let (st, e) = post(&c, &format!("/feeds/rd/runs/{run}/discard"), Value::Null).await;
        assert_eq!(
            (st, e["error"]["code"].as_str()),
            (StatusCode::CONFLICT, Some("busy")),
            "{what}: {e}"
        );
    }
    // A run of this feed a discard resolved: its row.
    let (st, row) = post(&c, &format!("/feeds/rd/runs/{}/discard", first + 6), Value::Null).await;
    assert_eq!(
        (st, row["id"].as_i64(), row["resolution"]["how"].as_str()),
        (StatusCode::OK, Some(first + 6), Some("discarded")),
        "{row}"
    );
    assert_eq!(discard_effects(&c, "rd").await, before, "nothing is written");
    assert!(c.state.feeds.is_busy("rd"), "the held check still holds the feed");
    // The rows the test added go before the check reads the feed's runs.
    c.state
        .db
        .write(move |db| {
            db.execute("DELETE FROM feed_runs WHERE id >= ?1", [first])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    release_check(&c, &h, release, "rd").await;
}

/// #115: a discard that overlaps another not yet committed (the core database's writer held
/// around that commit) is `409 busy` and sees nothing of it; the first commits once, and a retry
/// after the commit answers the same row, writing nothing more: one resolution, one alert
/// resolve.
#[tokio::test(flavor = "multi_thread")]
async fn an_overlapping_discard_before_the_commit_is_busy() {
    let (srv, h) = held_list_server().await;
    let c = core_with(Some(&srv), None).await;
    let id = held_update(&c, &h, "rd").await;
    let path = format!("/feeds/rd/runs/{id}/discard");
    feed_free(&c, "rd").await;
    let before = discard_effects(&c, "rd").await;
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let (started_tx, started) = tokio::sync::oneshot::channel::<()>();
    let db = c.state.db.clone();
    let writer = tokio::spawn(async move {
        db.write(move |_| {
            started_tx.send(()).unwrap();
            gate.recv().unwrap();
            Ok::<_, anyhow::Error>(())
        })
        .await
    });
    started.await.unwrap();
    let first = post(&c, &path, Value::Null);
    let overlap = async {
        // The first discard took the feed and waits for the writer to commit.
        wait_until("the first discard to wait for its commit", || async {
            c.state.feeds.is_busy("rd") && c.state.db.pending_writes() >= 1
        })
        .await;
        let (st, e) = post(&c, &path, Value::Null).await;
        assert_eq!(
            (st, e["error"]["code"].as_str()),
            (StatusCode::CONFLICT, Some("busy")),
            "{e}"
        );
        assert_eq!(discard_effects(&c, "rd").await, before, "nothing committed yet");
        release.send(()).unwrap();
    };
    let ((st, row), ()) = tokio::join!(first, overlap);
    writer.await.unwrap().unwrap();
    assert_eq!(
        (st, row["resolution"]["how"].as_str()),
        (StatusCode::OK, Some("discarded")),
        "{row}"
    );
    feed_free(&c, "rd").await;
    let committed = discard_effects(&c, "rd").await;
    let (st, again) = post(&c, &path, Value::Null).await;
    assert_eq!((st, &again), (StatusCode::OK, &row), "a retry after the commit");
    assert_eq!(
        discard_effects(&c, "rd").await,
        committed,
        "a retry writes nothing"
    );
    let changes: Vec<String> = serde_json::from_str::<Vec<Value>>(committed["alert"][3].as_str().unwrap())
        .unwrap()
        .iter()
        .map(|c| c[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        changes.iter().filter(|c| *c == "resolved").count(),
        1,
        "{changes:?}"
    );
}

/// #115: a busy discard answers only a discard of the feed's current life. A feed deleted after
/// its update was discarded and created again with its id before the deleted feed's purge
/// commits (the heavy lane held, so the purge waits and keeps the id busy) still has that run
/// under its id; a discard naming it is `409 busy`, never the deleted feed's discard.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_discard_never_answers_a_deleted_feeds_run() {
    let (srv, h) = held_list_server().await;
    let c = core_with(Some(&srv), None).await;
    let id = held_update(&c, &h, "rd").await;
    let path = format!("/feeds/rd/runs/{id}/discard");
    let (st, first) = post(&c, &path, Value::Null).await;
    assert_eq!(
        (st, first["resolution"]["how"].as_str()),
        (StatusCode::OK, Some("discarded")),
        "{first}"
    );
    feed_free(&c, "rd").await;
    let gate = Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    c.state.scheduler.heavy.submit_fn(
        "test",
        "block",
        picket_core::scheduler::Priority::P0,
        move || async move {
            g.notified().await;
            Ok(())
        },
    );
    wait_until("the heavy lane held", || async {
        c.state.scheduler.heavy.stats().running.as_deref() == Some("test:block")
    })
    .await;
    for p in ["/feeds/rd", "/feed-providers/rd"] {
        let r = ui(&c, Method::DELETE, p).json(&json!({})).send().await.unwrap();
        assert!(r.status().is_success(), "{p}: {}", r.text().await.unwrap());
    }
    create_feed(
        &c,
        json!({"id": "rd", "name": "Again", "provider": "manual", "format": "plain"}),
    )
    .await;
    wait_until("the purge to keep the id busy", || async {
        c.state.feeds.is_busy("rd")
    })
    .await;
    let (old, purges): (i64, i64) = c
        .state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>((
                db.query_row(
                    "SELECT count(*) FROM feed_runs WHERE id = ?1 AND feed_id = 'rd'",
                    [id],
                    |r| r.get(0),
                )?,
                db.query_row("SELECT count(*) FROM feed_purges WHERE feed_id = 'rd'", [], |r| {
                    r.get(0)
                })?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(
        (old, purges),
        (1, 1),
        "the deleted feed's run is still under its id, its purge waiting"
    );
    let (st, e) = post(&c, &path, Value::Null).await;
    assert_eq!(
        (st, e["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("busy")),
        "{e}"
    );
    gate.notify_one();
}

/// #115: a busy retry answers a discard only while it stands. An `update_gates` edit re-gates
/// the discarded update as before (judged under the new gates, it is held again), so a retry
/// while the feed is busy is `409 busy` rather than the earlier discard, and a discard once the
/// feed is free discards it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_retry_answers_a_discard_only_while_it_stands() {
    let (srv, h) = held_list_server().await;
    let c = core_with(Some(&srv), None).await;
    let id = held_update(&c, &h, "rd").await;
    let path = format!("/feeds/rd/runs/{id}/discard");
    let (st, first) = post(&c, &path, Value::Null).await;
    assert_eq!(
        (st, first["status"].as_str(), first["resolution"]["how"].as_str()),
        (StatusCode::OK, Some("rejected"), Some("discarded")),
        "{first}"
    );
    feed_free(&c, "rd").await;
    update_feed(
        &c,
        "rd",
        json!({"name": "Held", "provider": "http", "provider_config": {"url": format!("https://{HOST}/rd.txt")},
               "format": "plain", "update_gates": {"max_change_ratio": 0.2, "min_change_allowance": 5, "reject_drop_ratio": null}}),
    )
    .await;
    let run_path = format!("/feeds/rd/runs/{id}");
    wait_until("the re-gate to hold the update again", || async {
        get_json(&c, &run_path).await["run"]["status"] == "held"
    })
    .await;
    let release = hold_check(&c, &h, "rd").await;
    let (st, e) = post(&c, &path, Value::Null).await;
    assert_eq!(
        (st, e["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("busy")),
        "{e}"
    );
    release_check(&c, &h, release, "rd").await;
    let (st, again) = post(&c, &path, Value::Null).await;
    assert_eq!(
        (
            st,
            again["status"].as_str(),
            again["gate"].as_str(),
            again["resolution"]["how"].as_str()
        ),
        (
            StatusCode::OK,
            Some("rejected"),
            Some("discarded"),
            Some("discarded")
        ),
        "discarded again: {again}"
    );
}

/// #115: a busy discard whose lookup fails is `409 busy`, as without the lookup, never a 500:
/// here the core database's runs table can't be read (renamed away for the request) while a
/// check holds the feed. Once it reads again, the discard works as before.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_discard_whose_lookup_fails_is_busy() {
    let (srv, h) = held_list_server().await;
    let c = core_with(Some(&srv), None).await;
    let id = held_update(&c, &h, "rd").await;
    let path = format!("/feeds/rd/runs/{id}/discard");
    let rename = |from: &'static str, to: &'static str| {
        let db = c.state.db.clone();
        async move {
            db.write(move |db| {
                db.execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        }
    };
    let release = hold_check(&c, &h, "rd").await;
    rename("feed_runs", "feed_runs_away").await;
    let (st, e) = post(&c, &path, Value::Null).await;
    rename("feed_runs_away", "feed_runs").await;
    assert_eq!(
        (st, e["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("busy")),
        "{e}"
    );
    release_check(&c, &h, release, "rd").await;
    let (st, row) = post(&c, &path, Value::Null).await;
    assert_eq!(
        (st, row["resolution"]["how"].as_str()),
        (StatusCode::OK, Some("discarded")),
        "{row}"
    );
}

/// #115: a busy discard never waits for a reader of the core database: with every reader taken
/// by other work (held here until the test lets go) while a check holds the feed, a discard is
/// still `409 busy`, at once rather than once a reader frees. Once the readers and the feed are
/// free, the discard works as before.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_discard_never_waits_for_a_reader() {
    let (srv, h) = held_list_server().await;
    let c = core_with(Some(&srv), None).await;
    let id = held_update(&c, &h, "rd").await;
    let path = format!("/feeds/rd/runs/{id}/discard");
    let release = hold_check(&c, &h, "rd").await;
    // Readers taken one by one, each until the test lets go, until one waits: all are taken.
    let (mut held, mut readers) = (Vec::new(), Vec::new());
    loop {
        assert!(readers.len() < 64, "the readers never ran out");
        let (started_tx, started) = tokio::sync::oneshot::channel::<()>();
        let (let_go, wait) = std::sync::mpsc::channel::<()>();
        let db = c.state.db.clone();
        readers.push(tokio::spawn(async move {
            db.read(move |_| {
                if started_tx.send(()).is_err() {
                    return Ok(());
                }
                while wait.recv().is_ok() {}
                Ok::<_, anyhow::Error>(())
            })
            .await
        }));
        held.push(let_go);
        if tokio::time::timeout(std::time::Duration::from_millis(500), started)
            .await
            .is_err()
        {
            break;
        }
    }
    let (st, e) = tokio::time::timeout(std::time::Duration::from_secs(10), post(&c, &path, Value::Null))
        .await
        .expect("the busy answer doesn't wait for a reader");
    assert_eq!(
        (st, e["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("busy")),
        "{e}"
    );
    drop(held);
    for r in readers {
        r.await.unwrap().unwrap();
    }
    release_check(&c, &h, release, "rd").await;
    let (st, row) = post(&c, &path, Value::Null).await;
    assert_eq!(
        (st, row["resolution"]["how"].as_str()),
        (StatusCode::OK, Some("discarded")),
        "{row}"
    );
}

/// #223: busy discards' lookups hold one reader of the core database at most, even once their
/// requests have answered. Here each lookup is stalled for seconds (the purges table swapped for
/// a slow view while a check holds the feed), and more retries than there are readers come at
/// once: each is `409 busy`, and an unrelated read still gets a reader while the lookup reads.
/// Once it ends, a retry answers the row the discard saved, the feed still busy.
#[tokio::test(flavor = "multi_thread")]
async fn stalled_busy_discard_lookups_leave_readers_free() {
    let (srv, h) = held_list_server().await;
    let c = core_with(Some(&srv), None).await;
    let id = held_update(&c, &h, "rd").await;
    let path = format!("/feeds/rd/runs/{id}/discard");
    let (st, first) = post(&c, &path, Value::Null).await;
    assert_eq!(
        (st, first["resolution"]["how"].as_str()),
        (StatusCode::OK, Some("discarded")),
        "{first}"
    );
    let release = hold_check(&c, &h, "rd").await;
    let sql = |batch: &'static str| {
        let db = c.state.db.clone();
        async move {
            db.write(move |db| Ok::<_, anyhow::Error>(db.execute_batch(batch)?))
                .await
                .unwrap();
        }
    };
    // Some seconds of counting for every lookup that reads it.
    sql("ALTER TABLE feed_purges RENAME TO feed_purges_away;
         CREATE VIEW feed_purges(feed_id, run_id, at) AS
           WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 30000000)
           SELECT 'none' || max(i), max(i), '' FROM n;")
    .await;
    let retries = futures_util::future::join_all((0..8).map(|_| post(&c, &path, Value::Null))).await;
    sql("DROP VIEW feed_purges; ALTER TABLE feed_purges_away RENAME TO feed_purges;").await;
    for (st, e) in retries {
        assert_eq!(
            (st, e["error"]["code"].as_str()),
            (StatusCode::CONFLICT, Some("busy")),
            "{e}"
        );
    }
    let db = c.state.db.clone();
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        db.read(|db| {
            Ok::<i64, anyhow::Error>(db.query_row("SELECT count(*) FROM feed_runs", [], |r| r.get(0))?)
        }),
    )
    .await
    .expect("an unrelated read gets a reader while the lookup reads")
    .unwrap();
    assert!(n > 0);
    let saved = Mutex::new(None);
    wait_until("a retry to answer the saved row", || async {
        let (st, row) = post(&c, &path, Value::Null).await;
        let done = st == StatusCode::OK;
        *saved.lock().unwrap() = Some(row);
        done
    })
    .await;
    assert_eq!(
        saved.into_inner().unwrap(),
        Some(first),
        "the row the discard saved"
    );
    assert!(c.state.feeds.is_busy("rd"), "the held check still holds the feed");
    release_check(&c, &h, release, "rd").await;
}

/// #126: a rejected update is not accepted by hand.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_update_is_not_overridable() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 200);
    create_feed(
        &c,
        json!({"id": "no", "name": "No", "provider": "http", "provider_config": {"url": format!("https://{HOST}/n.txt")}, "format": "plain"}),
    )
    .await;
    wait_until("the first run", || async {
        runs(&c, "no").await >= 1 && !c.state.feeds.is_busy("no")
    })
    .await;
    *body.lock().unwrap() = names("a", 1);
    check_now(&c, "no").await;
    let r = newest_run(&c, "no").await;
    assert_eq!(r["gate"], "drop", "{r}");
    let (st, e) = post(
        &c,
        &format!("/feeds/no/runs/{}/accept", r["id"]),
        json!({"blob": r["blob"]}),
    )
    .await;
    assert_eq!(
        (st, e["error"]["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("not_overridable")),
        "{e}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_extreme_drop_is_rejected_not_held() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 200);
    let def = json!({"id": "drop", "name": "Drop", "provider": "http", "provider_config": {"url": format!("https://{HOST}/d.txt")},
                     "format": "plain"});
    create_feed(&c, def.clone()).await;
    wait_until("the first run", || async {
        runs(&c, "drop").await >= 1 && !c.state.feeds.is_busy("drop")
    })
    .await;
    assert_eq!(newest_run(&c, "drop").await["status"], "accepted");

    // 200 → 1 (99.5 %): rejected, never held for confirm_after; the applied set stays.
    *body.lock().unwrap() = names("a", 1);
    check_now(&c, "drop").await;
    let r = newest_run(&c, "drop").await;
    assert_eq!(
        (r["status"].as_str(), r["gate"].as_str()),
        (Some("rejected"), Some("drop")),
        "{r}"
    );
    assert_eq!(open_keys(&c, "drop").len(), 200);
    assert_eq!(alert_state(&c, "feed_held:drop").await.as_deref(), Some("open"));
    assert_eq!(
        get_json(&c, "/feeds/drop/status").await["pending_update"]["status"],
        "rejected"
    );

    // Turning the gate off judges the rejected run again: the change-ratio gate holds it.
    let mut off = def.clone();
    off["update_gates"] = json!({"reject_drop_ratio": null});
    update_feed(&c, "drop", off).await;
    wait_until("the re-gate", || async {
        newest_run(&c, "drop").await["status"] == "held"
    })
    .await;
    assert_eq!(newest_run(&c, "drop").await["gate"], "change_ratio");
    assert_eq!(open_keys(&c, "drop").len(), 200);

    // With the gate back on, the source recovering is applied and resolves feed_held.
    update_feed(&c, "drop", def).await;
    wait_until("the re-gate", || async {
        newest_run(&c, "drop").await["status"] == "rejected" && !c.state.feeds.is_busy("drop")
    })
    .await;
    *body.lock().unwrap() = format!("{}{}", names("a", 195), names("c", 5));
    check_now(&c, "drop").await;
    let r = newest_run(&c, "drop").await;
    assert_eq!(r["status"], "accepted", "{r}");
    assert_eq!(open_keys(&c, "drop").len(), 200);
    assert_eq!(
        alert_state(&c, "feed_held:drop").await.as_deref(),
        Some("resolved")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reject_gates_parse_errors_and_entry_counts() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = format!("{}not a name at all\n{}", names("a", 10), "bad..name\n".repeat(5));
    create_feed(
        &c,
        json!({"id": "bad", "name": "Bad", "provider": "http", "provider_config": {"url": format!("https://{HOST}/b.txt")}, "format": "plain"}),
    )
    .await;
    wait_until("the first run", || async {
        runs(&c, "bad").await >= 1 && !c.state.feeds.is_busy("bad")
    })
    .await;
    let r = newest_run(&c, "bad").await;
    assert_eq!(
        (r["status"].as_str(), r["gate"].as_str()),
        (Some("rejected"), Some("parse_errors")),
        "{r}"
    );
    assert!(open_keys(&c, "bad").is_empty(), "a rejected run is never applied");
    assert!(!r["parse"]["error_samples"].as_array().unwrap().is_empty());
    assert_eq!(alert_state(&c, "feed_held:bad").await.as_deref(), Some("open"));
    // The provider's last moved on: the same file isn't run again.
    let n = runs(&c, "bad").await;
    check_now(&c, "bad").await;
    assert_eq!(runs(&c, "bad").await, n);

    // Editing update_gates judges the newest rejected run again.
    update_feed(
        &c,
        "bad",
        json!({"name": "Bad", "provider": "http", "provider_config": {"url": format!("https://{HOST}/b.txt")}, "format": "plain",
               "update_gates": {"max_parse_error_ratio": 0.5}}),
    )
    .await;
    // The diff's entries show before the run's row is final (another heavy job, such as a bundle
    // build, may run between the two steps): wait for both.
    wait_until("the re-gate", || async {
        open_keys(&c, "bad").len() == 10 && newest_run(&c, "bad").await["status"] == "accepted"
    })
    .await;

    // Entry limits.
    update_feed(
        &c,
        "bad",
        json!({"name": "Bad", "provider": "http", "provider_config": {"url": format!("https://{HOST}/b.txt")}, "format": "plain",
               "update_gates": {"max_parse_error_ratio": 0.5, "min_entries": 50}}),
    )
    .await;
    *body.lock().unwrap() = names("q", 20);
    check_now(&c, "bad").await;
    let r = newest_run(&c, "bad").await;
    assert_eq!(
        (r["status"].as_str(), r["gate"].as_str()),
        (Some("rejected"), Some("entries")),
        "{r}"
    );
    assert_eq!(open_keys(&c, "bad").len(), 10);
}

/// A list keeps an entry its source dropped for the time that is set. One dropped while the clock ran ahead
/// is kept for that time from when this is known, not until the date it got.
#[tokio::test(flavor = "multi_thread")]
async fn an_entry_dropped_at_a_date_ahead_still_expires() {
    let (srv, body) = list_server().await;
    let time = picket_core::clock::ManualTime::new();
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        feed_http: picket_download::testkit::http_options(&srv),
        time: Some(time.clone()),
        ..Default::default()
    };
    let c = common::start_core_with(Some(json!({"web": {"tls": "off"}})), opts).await;
    c.state.clock.pin(true);
    *body.lock().unwrap() = "old.example\nnew.example\n".into();
    create_feed(
        &c,
        json!({"id": "agg", "name": "Agg", "provider": "http", "provider_config": {"url": format!("https://{HOST}/a.txt")}, "format": "plain",
               "schedule": {"kind": "cron", "cron": far_away_schedule(), "jitter": "0s"},
               "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}, "ip": {"mode": "drop"}}}),
    )
    .await;
    wait_until("the first run", || async {
        runs(&c, "agg").await >= 1 && !c.state.feeds.is_busy("agg")
    })
    .await;
    *body.lock().unwrap() = "new.example\n".into();
    check_now(&c, "agg").await;
    // A sweep while the clock is ahead for a moment ends nothing.
    let year = jiff::SignedDuration::from_hours(24 * 365);
    c.state.clock.last_step();
    time.step_wall(year);
    picket_core::feeds::sweep_expired(&c.state);
    common::settled(&c).await;
    assert_eq!(open_keys(&c, "agg").len(), 2);
    time.step_wall(-year);
    common::feeds::age_dropped(&c, "agg", "2099-01-01T00:00:00.000000Z").await;
    c.state.clock.last_step();
    time.advance(std::time::Duration::from_secs(3600));
    let marked = || {
        let mut marks = common::feeds::stored(&c, "agg");
        marks.retain(|r| r.is_open() && r.dropped_at.is_some());
        marks.into_iter().filter_map(|r| r.dropped_at).collect::<Vec<_>>()
    };
    // Until the clock is known to be right, a run changes no mark: the clock may be behind.
    c.state.clock.pin(false);
    *body.lock().unwrap() = "new.example\nthird.example\n".into();
    check_now(&c, "agg").await;
    assert_eq!(open_keys(&c, "agg").len(), 3);
    assert_eq!(marked(), ["2099-01-01T00:00:00.000000Z"]);
    c.state.clock.pin(true);
    // Core sweeps by itself as well, and leaves out a busy feed.
    let dropped = || {
        picket_core::feeds::sweep_expired(&c.state);
        marked()
    };
    wait_until("the mark of now", || async {
        let marks = dropped();
        !marks.is_empty() && !marks.iter().any(|at| at.starts_with("2099"))
    })
    .await;
    assert_eq!(open_keys(&c, "agg").len(), 3, "kept from now on");
    time.advance(std::time::Duration::from_secs(3601));
    wait_until("the end", || async { dropped().is_empty() }).await;
    assert_eq!(open_keys(&c, "agg").len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn aggregate_mode_expiry_drop_mode_and_first_seen() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    c.state.clock.pin(true);
    *body.lock().unwrap() = "! picket-first-seen: 2021-06-01\nold.example\nnew.example\n10.0.0.0/8\n".into();
    create_feed(
        &c,
        json!({"id": "agg", "name": "Agg", "provider": "http", "provider_config": {"url": format!("https://{HOST}/a.txt")},
               "format": "plain", "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}, "ip": {"mode": "drop"}}}),
    )
    .await;
    wait_until("the first run", || async {
        runs(&c, "agg").await >= 1 && !c.state.feeds.is_busy("agg")
    })
    .await;
    assert_eq!(
        open_keys(&c, "agg"),
        vec!["dns:example.new", "dns:example.old"],
        "ip is a drop type"
    );
    let fs: String = common::feeds::stored(&c, "agg")
        .iter()
        .find(|r| r.key == "example.old")
        .unwrap()
        .first_seen_at
        .clone();
    assert!(fs.starts_with("2021-06-01"), "{fs}");
    // The next download misses old.example: aggregate keeps it, marked dropped; a later date
    // in a directive never moves first_seen later.
    *body.lock().unwrap() = "! picket-first-seen: 2025-01-01\nnew.example\nthird.example\n".into();
    check_now(&c, "agg").await;
    assert_eq!(open_keys(&c, "agg").len(), 3);
    let dropped = common::feeds::stored(&c, "agg")
        .iter()
        .filter(|r| r.dropped_at.is_some() && r.is_open())
        .count();
    assert_eq!(dropped, 1);
    // An hour after the first run without it, the sweep closes it under an `expired` run.
    common::feeds::age_dropped(&c, "agg", "2020-01-01T00:00:00.000000Z").await;
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("the sweep", || async {
        open_keys(&c, "agg").len() == 2 && !c.state.feeds.is_busy("agg")
    })
    .await;
    let r = newest_run(&c, "agg").await;
    assert_eq!(
        (r["status"].as_str(), r["kind"].as_str()),
        (Some("entries_expired"), Some("expire")),
        "{r}"
    );
    assert!(r["blob"].is_null());
    assert_eq!(r["removed"]["dns"], 1);
    // It comes back if the source lists it again (and its dropped mark clears on return).
    *body.lock().unwrap() = "new.example\nthird.example\nold.example\n".into();
    check_now(&c, "agg").await;
    assert_eq!(open_keys(&c, "agg").len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn rule_policy_drop_keep_and_switching() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "0.0.0.0 block.example\n192.0.2.7 redirect.example\n".into();
    create_feed(
        &c,
        json!({"id": "hosts", "name": "Hosts", "provider": "http", "provider_config": {"url": format!("https://{HOST}/h.txt")}, "format": "hosts"}),
    )
    .await;
    wait_until("the first run", || async {
        runs(&c, "hosts").await >= 1 && !c.state.feeds.is_busy("hosts")
    })
    .await;
    assert_eq!(
        open_keys(&c, "hosts"),
        vec!["dns:example.block"],
        "a downloaded feed drops redirects"
    );
    let r = newest_run(&c, "hosts").await;
    assert_eq!(r["policy_dropped"]["redirects"], 1);
    assert_eq!(
        alert_state(&c, "feed_rules_dropped:hosts").await.as_deref(),
        Some("open")
    );
    let drops = get_json(&c, "/feeds/hosts/policy-drops").await;
    assert_eq!(drops["items"][0]["raw"], "192.0.2.7 redirect.example");
    // Switching to keep re-ingests the latest applied blob: the redirect comes in, and a
    // downloaded feed that keeps redirects and adds one alerts.
    let base = json!({"name": "Hosts", "provider": "http", "provider_config": {"url": format!("https://{HOST}/h.txt")}, "format": "hosts"});
    let mut keep = base.clone();
    keep["rule_policy"] = json!({"redirects": "keep"});
    let n = runs(&c, "hosts").await;
    update_feed(&c, "hosts", keep).await;
    wait_until("the re-ingest", || async {
        runs(&c, "hosts").await > n && !c.state.feeds.is_busy("hosts")
    })
    .await;
    assert_eq!(open_keys(&c, "hosts").len(), 2);
    let r = newest_run(&c, "hosts").await;
    assert_eq!(r["kind"], "reingest");
    assert_eq!(
        alert_state(&c, "feed_redirect_added:hosts").await.as_deref(),
        Some("open")
    );
    // And back to drop: the open redirect entry is closed under a new run.
    let mut drop = base.clone();
    drop["rule_policy"] = json!({"redirects": "drop"});
    let n = runs(&c, "hosts").await;
    update_feed(&c, "hosts", drop).await;
    wait_until("the policy run", || async {
        runs(&c, "hosts").await > n && !c.state.feeds.is_busy("hosts")
    })
    .await;
    assert_eq!(open_keys(&c, "hosts").len(), 1);
    // Manual feeds keep all three by default.
    create_feed(
        &c,
        json!({"id": "m", "name": "M", "provider": "manual", "format": "hosts"}),
    )
    .await;
    let f = get_json(&c, "/feeds/m").await;
    assert_eq!(
        f["rule_policy"],
        json!({"redirects": "keep", "client_rules": "keep", "browser_changes": "keep"})
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rule_policy_client_rules_and_browser_changes() {
    let c = core_with(None, None).await;
    let text = "||plain.example^\n||kid.example^$client=kid\nexample.org##.ad\nexample.org##+js(nobab)\n";
    // Dropping both options on a manual adblock feed with browser rules stored.
    create_feed(
        &c,
        json!({"id": "pol", "name": "Pol", "provider": "manual", "format": "adblock",
               "modes": {"browser": {"mode": "replace"}},
               "rule_policy": {"client_rules": "drop", "browser_changes": "drop"}}),
    )
    .await;
    assert_eq!(put_file(&c, "pol", text, None).await.status(), StatusCode::OK);
    wait_until("the run", || async {
        runs(&c, "pol").await == 1 && !c.state.feeds.is_busy("pol")
    })
    .await;
    let keys = open_keys(&c, "pol");
    assert_eq!(keys.len(), 2, "{keys:?}");
    assert!(keys.iter().any(|k| k == "dns:example.plain") && keys.iter().any(|k| k.starts_with("browser:")));
    let r = newest_run(&c, "pol").await;
    assert_eq!(
        (
            r["policy_dropped"]["client_rules"].as_u64(),
            r["policy_dropped"]["browser_changes"].as_u64()
        ),
        (Some(1), Some(1)),
        "{r}"
    );
    // Whole rules only: the $client rule never became a rule for every client.
    assert!(!keys.iter().any(|k| k.contains("kid")));
    // Keep both: re-ingested, all four are in.
    let n = runs(&c, "pol").await;
    update_feed(
        &c,
        "pol",
        json!({"name": "Pol", "provider": "manual", "format": "adblock", "modes": {"browser": {"mode": "replace"}},
               "rule_policy": {"client_rules": "keep", "browser_changes": "keep"}}),
    )
    .await;
    wait_until("the re-ingest", || async {
        runs(&c, "pol").await > n && !c.state.feeds.is_busy("pol")
    })
    .await;
    assert_eq!(open_keys(&c, "pol").len(), 4);
    // browser_changes has no effect while browser is drop: nothing browser is stored or counted.
    let n = runs(&c, "pol").await;
    update_feed(
        &c,
        "pol",
        json!({"name": "Pol", "provider": "manual", "format": "adblock", "modes": {"browser": {"mode": "drop"}},
               "rule_policy": {"client_rules": "keep", "browser_changes": "drop"}}),
    )
    .await;
    wait_until("the re-ingest", || async {
        runs(&c, "pol").await > n && !c.state.feeds.is_busy("pol")
    })
    .await;
    let keys = open_keys(&c, "pol");
    assert_eq!(keys.len(), 2, "{keys:?}");
    assert!(
        newest_run(&c, "pol").await["policy_dropped"]
            .get("browser_changes")
            .is_none()
    );
}

/// The edge knows a client by its address and MAC, and gives it its profile's tag. A rule for another
/// value is kept, and the run says that it never matches.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_rule_that_no_client_can_match_is_reported() {
    let c = core_with(None, None).await;
    let profile = json!({"id": "kids-room", "name": "Kids"});
    common::bundles::put_entity(&c, "profiles", "kids-room", profile).await;
    let text = "||mac.example^$client=AA-BB-CC-DD-EE-FF\n||address.example^$client=192.0.2.0/24\n\
                ||tag.example^$ctag=picket_kids_room\n||name.example^$client='Kids iPad'\n\
                ||all-but.example^$client=~'Kids iPad'\n||phone.example^$ctag=device_phone\n\
                ||typo.example^$ctag=picket_kid\n||both.example^$client=pc,ctag=~user_admin\n";
    create_feed(
        &c,
        json!({"id": "who", "name": "Who", "provider": "manual", "format": "adblock"}),
    )
    .await;
    assert_eq!(put_file(&c, "who", text, None).await.status(), StatusCode::OK);
    wait_until("the run", || async {
        runs(&c, "who").await == 1 && !c.state.feeds.is_busy("who")
    })
    .await;
    assert_eq!(open_keys(&c, "who").len(), 8, "none is dropped");
    let parse = &newest_run(&c, "who").await["parse"];
    assert_eq!(parse["notices"]["ClientNeverMatches"], 3, "{parse}");
    assert_eq!(parse["notices"]["TagNeverMatches"], 3, "{parse}");
    let samples = parse["notice_samples"].as_array().unwrap();
    let lines = |reason: &str| -> Vec<u64> {
        let of = samples.iter().filter(|s| s["reason"] == reason);
        of.map(|s| s["line_no"].as_u64().unwrap()).collect()
    };
    assert_eq!(lines("ClientNeverMatches"), [4, 5, 8], "{parse}");
    assert_eq!(lines("TagNeverMatches"), [6, 7, 8], "{parse}");
}

#[tokio::test(flavor = "multi_thread")]
async fn appends_to_hosts_and_adblock_manual_feeds() {
    let c = core_with(None, None).await;
    // One-click Block/Allow: lines appended to an adblock manual feed (manual-block exists).
    let r = ui(&c, Method::POST, "/feeds/manual-block/file/lines")
        .json(&json!({"lines": ["||clicked.example^"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("manual-block's run", || async {
        open_keys(&c, "manual-block").contains(&"dns:example.clicked".to_string())
    })
    .await;
    let r = ui(&c, Method::POST, "/feeds/manual-allow/file/lines")
        .json(&json!({"lines": ["@@||allowed.example^"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("manual-allow's run", || async {
        open_keys(&c, "manual-allow").contains(&"dns:example.allowed".to_string())
    })
    .await;
    // A script appending to a hosts feed (no file yet, no trailing newline issues).
    create_feed(
        &c,
        json!({"id": "h", "name": "H", "provider": "manual", "format": "hosts"}),
    )
    .await;
    assert_eq!(
        put_file(&c, "h", "0.0.0.0 first.example", None).await.status(),
        StatusCode::OK
    );
    let r = ui(&c, Method::POST, "/feeds/h/file/lines")
        .json(&json!({"lines": ["0.0.0.0 second.example", "192.0.2.1 mapped.example"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the hosts runs", || async { open_keys(&c, "h").len() == 3 }).await;
    let file = get_json(&c, "/feeds/h/file").await;
    assert_eq!(
        file["content"], "0.0.0.0 first.example\n0.0.0.0 second.example\n192.0.2.1 mapped.example\n",
        "a newline first when the file lacks one"
    );
    // System feeds stay: the lists Picket gives were ingested at start.
    wait_until("the run of Picket's blocks", || async {
        open_keys(&c, "picket--block").len() == 3
    })
    .await;
}

/// Without the metrics, a feed's decisions are unknown, not 0, and the rest of its status stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_status_without_the_metrics_says_that_the_decisions_are_unknown() {
    let c = core_with(None, None).await;
    let metrics = async |sql: &'static str| {
        let run = move |db: &mut rusqlite::Connection| Ok::<_, anyhow::Error>(db.execute_batch(sql)?);
        c.state.metrics_db.write(run).await.unwrap();
    };
    let status = async || get_json(&c, "/feeds/manual-block/status").await;
    let none = json!({"decisive": 0.0, "also_matched": 0.0});
    assert_eq!(status().await["hits_24h"], none);

    metrics("ALTER TABLE points RENAME TO away").await;
    let unknown = status().await;
    assert_eq!(unknown["hits_24h"], Value::Null);
    assert_eq!(unknown["name"], "Manual block", "{unknown}");

    metrics("ALTER TABLE away RENAME TO points").await;
    assert_eq!(status().await["hits_24h"], none);
}

/// A list that blocks a name that Picket allows says so at each save, also when nothing changes.
#[tokio::test(flavor = "multi_thread")]
async fn a_save_without_a_change_still_warns_of_a_name_that_picket_allows() {
    let c = core_with(None, None).await;
    let text = "||ipv4only.arpa^\n";
    let base = get_json(&c, "/feeds/manual-block/file").await["version"]
        .as_str()
        .unwrap()
        .to_string();
    let first: Value = put_file(&c, "manual-block", text, Some(&base))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(first["changed"], true, "{first}");
    assert_eq!(first["warnings"][0]["code"], "picket_allows", "{first}");

    let version = first["version"].as_str();
    let saved = put_file(&c, "manual-block", text, version).await;
    let appended = ui(&c, Method::POST, "/feeds/manual-block/file/lines")
        .json(&json!({"lines": ["||ipv4only.arpa^"]}))
        .send()
        .await
        .unwrap();
    let import = format!(
        "/feeds/manual-block/import?mode=replace&base_version={}",
        version.unwrap()
    );
    let imported = ui(&c, Method::POST, &import)
        .header("content-type", "text/plain")
        .body(text)
        .send()
        .await
        .unwrap();
    for same in [saved, appended, imported] {
        let same: Value = same.json().await.unwrap();
        assert_eq!(same["changed"], false, "{same}");
        assert_eq!(same["version"], first["version"], "{same}");
        assert_eq!(same["warnings"], first["warnings"], "{same}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn append_lines_avoids_duplicating_existing_permanent_rules() {
    let c = core_with(None, None).await;
    wait_until("startup manual-block idle", || async {
        !c.state.feeds.is_busy("manual-block")
    })
    .await;
    let initial = ui(&c, Method::GET, "/feeds/manual-block/file")
        .send()
        .await
        .unwrap();
    let base_version = if initial.status() == StatusCode::OK {
        let body: Value = initial.json().await.unwrap();
        body["version"].as_str().map(str::to_string)
    } else {
        None
    };
    let runs_before_seed = runs(&c, "manual-block").await;
    // Seed manual-block without a trailing newline and with a CRLF line.
    assert_eq!(
        put_file(
            &c,
            "manual-block",
            "||first.example^\r\n||second.example^",
            base_version.as_deref()
        )
        .await
        .status(),
        StatusCode::OK
    );
    wait_until("initial manual-block run", || async {
        runs(&c, "manual-block").await > runs_before_seed && !c.state.feeds.is_busy("manual-block")
    })
    .await;
    let runs_after_seed = runs(&c, "manual-block").await;
    let initial_file = get_json(&c, "/feeds/manual-block/file").await;
    let v1 = initial_file["version"].as_str().unwrap().to_string();

    // Appending a rule already present (CRLF or EOF without newline or case variant) is a no-op
    // and starts no extra run while still validating preconditions.
    let dup = ui(
        &c,
        Method::POST,
        "/feeds/manual-block/file/lines?expect_action=block&expect_rule_type=dns",
    )
    .json(&json!({"lines": ["||first.example^", "  ||SECOND.EXAMPLE^  "]}))
    .send()
    .await
    .unwrap();
    assert_eq!(dup.status(), StatusCode::OK);
    let dup_body: Value = dup.json().await.unwrap();
    assert_eq!(dup_body["changed"], false);
    assert_eq!(dup_body["version"], v1);
    assert_eq!(runs(&c, "manual-block").await, runs_after_seed);
    let after_dup = get_json(&c, "/feeds/manual-block/file").await;
    assert_eq!(after_dup["content"], "||first.example^\r\n||second.example^");

    // Stale precondition is still rejected even if the line already exists.
    let stale = ui(
        &c,
        Method::POST,
        "/feeds/manual-block/file/lines?expect_action=block&expect_rule_type=dns&expect_bundles=nonexistent",
    )
    .json(&json!({"lines": ["||first.example^"]}))
    .send()
    .await
    .unwrap();
    assert_eq!(stale.status(), StatusCode::CONFLICT);

    // Mixed batch skips existing lines and deduplicates repeated new lines within the same request.
    let mixed = ui(
        &c,
        Method::POST,
        "/feeds/manual-block/file/lines?expect_action=block&expect_rule_type=dns",
    )
    .json(&json!({"lines": ["||first.example^", "||third.example^", "||THIRD.EXAMPLE^"]}))
    .send()
    .await
    .unwrap();
    assert_eq!(mixed.status(), StatusCode::OK);
    let mixed_body: Value = mixed.json().await.unwrap();
    assert_eq!(mixed_body["changed"], true);
    let after_mixed = get_json(&c, "/feeds/manual-block/file").await;
    assert_eq!(
        after_mixed["content"],
        "||first.example^\r\n||second.example^\n||third.example^\n"
    );

    // Case-sensitive cosmetic rules and rules gated by `!#if` are not falsely deduplicated.
    let v_mixed = after_mixed["version"].as_str().unwrap().to_string();
    assert_eq!(
        put_file(
            &c,
            "manual-block",
            "!#if env_mobile\nexample.org##.ad\n!#endif\nexample.org##.banner\n",
            Some(&v_mixed),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let cosmetic = ui(&c, Method::POST, "/feeds/manual-block/file/lines")
        .json(&json!({"lines": ["example.org##.ad", "example.org##.Banner", "example.org##.banner"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(cosmetic.status(), StatusCode::OK);
    let cosmetic_body: Value = cosmetic.json().await.unwrap();
    assert_eq!(cosmetic_body["changed"], true);
    let after_cosmetic = get_json(&c, "/feeds/manual-block/file").await;
    assert_eq!(
        after_cosmetic["content"],
        "!#if env_mobile\nexample.org##.ad\n!#endif\nexample.org##.banner\nexample.org##.ad\nexample.org##.Banner\n"
    );
}

/// A rule that the file has with a note isn't added again without it or with another, and the one that is
/// there keeps its note.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_with_a_note_is_not_added_twice() {
    let c = core_with(None, None).await;
    for (format, text, again, more) in [
        (
            "adblock",
            "ads.example ; why\n||x.example^ !-- why\n||y.example^ # why\n",
            &["ads.example", "||x.example^", "||Y.example^ !-- other"][..],
            "0.0.0.0 ads.example",
        ),
        (
            "plain",
            "ads.example ;why\n*.x.example ! why\n",
            &["ads.example", "*.x.example # other"],
            "x.example",
        ),
        (
            "hosts",
            "0.0.0.0 ads.example # why\n",
            &["0.0.0.0 ads.example"],
            "0.0.0.0 x.example",
        ),
    ] {
        let id = format!("notes-{format}");
        create_feed(
            &c,
            json!({"id": id, "name": id, "provider": "manual", "format": format}),
        )
        .await;
        assert_eq!(put_file(&c, &id, text, None).await.status(), StatusCode::OK);
        let add = async |lines: &[&str]| {
            let r = ui(&c, Method::POST, &format!("/feeds/{id}/file/lines"))
                .json(&json!({"lines": lines}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{format}");
            r.json::<Value>().await.unwrap()["changed"] == true
        };
        assert!(!add(again).await, "{format}");
        let long = format!("{more} # {}", "why ".repeat(1000));
        assert!(add(&[&long]).await, "{format}");
        assert!(!add(&[&long]).await && !add(&[more]).await, "{format}");
        let file = get_json(&c, &format!("/feeds/{id}/file")).await;
        assert_eq!(file["content"], format!("{text}{long}\n"), "{format}");
    }
}

/// The text that a signature looks for has a letter case that counts. The same signature isn't added twice.
#[tokio::test(flavor = "multi_thread")]
async fn signatures_are_compared_as_written() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "sigs", "name": "Sigs", "provider": "manual", "format": "suricata"}),
    )
    .await;
    let signature =
        |text: &str| format!("alert http any any -> any any (msg:\"x\"; content:\"{text}\"; sid:1000001;)");
    let (upper, lower) = (signature("GET"), signature("get"));
    assert_eq!(
        put_file(&c, "sigs", &format!("{upper}\n"), None).await.status(),
        StatusCode::OK
    );
    for (lines, changed) in [
        (vec![&upper], false),
        (vec![&lower, &lower, &upper], true),
        (vec![&lower], false),
    ] {
        let r = ui(&c, Method::POST, "/feeds/sigs/file/lines")
            .json(&json!({"lines": lines}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{lines:?}");
        assert_eq!(r.json::<Value>().await.unwrap()["changed"], changed, "{lines:?}");
    }
    let file = get_json(&c, "/feeds/sigs/file").await;
    assert_eq!(file["content"], format!("{upper}\n{lower}\n"));
}

/// The file of a manual feed comes with the lines its format reads as comments, so an editor need
/// not tell a `//` note from a rule that starts so, and with the comments that hold a rule.
#[tokio::test(flavor = "multi_thread")]
async fn a_manual_file_says_which_lines_are_comments() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let text =
        "// my notes\nads.example.com\n\n  //tracker.example.com\n//t100.ru^$third-party\n; note\n# the last";
    for (format, comments, disabled) in [
        ("plain", json!([1, 4, 6, 7]), json!([4])),
        ("adblock", json!([1, 4, 7]), json!([4])),
    ] {
        let def = json!({"id": format, "name": format, "provider": "manual", "format": format,
            "update_gates": {"max_parse_error_ratio": 1.0}});
        create_feed(&c, def).await;
        let r = put_file(&c, format, text, None).await;
        assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
        let file = get_json(&c, &format!("/feeds/{format}/file")).await;
        assert_eq!(file["content"], text, "{format}");
        assert_eq!(file["comment_lines"], comments, "{format}");
        assert_eq!(file["disabled_lines"], disabled, "{format}");
    }
    // Rules without a dot, and notes that the parser would take for rules.
    let def = json!({"id": "off", "name": "off", "provider": "manual", "format": "adblock"});
    create_feed(&c, def).await;
    let text = "! Homepage: https://example.com/list\n! see example.com for more\n! ||zip^\n! ###banner\n\
        ! example.com##div > p\n! @@||example.org^\n! ads\n! 0.0.0.0 ads.example.com\n||example.net^\n\
        ! github.com  # Breaks git\n! ads.example ; note\n! Ads # example.com\n! see example.com # for more\n\
        ! Issue: #123\n! owner/repo #12\n! https://example.com/1 #note\n! 2001:db8::/32 # lan\n! /ads/ # x\n\
        ! [2001:db8::1] # lab\n";
    let r = put_file(&c, "off", text, None).await;
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    let file = get_json(&c, "/feeds/off/file").await;
    assert_eq!(
        file["comment_lines"],
        json!((1..=19).filter(|n| *n != 9).collect::<Vec<_>>())
    );
    assert_eq!(file["disabled_lines"], json!([3, 4, 5, 6, 8, 10, 11, 17, 18, 19]));
    // More of them than one part of the answer holds.
    let def = json!({"id": "many", "name": "many", "provider": "manual", "format": "hosts"});
    create_feed(&c, def).await;
    let r = put_file(&c, "many", &"#\n".repeat(30_000), None).await;
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    let file = get_json(&c, "/feeds/many/file").await;
    assert_eq!(file["comment_lines"], json!((1..=30_000).collect::<Vec<u64>>()));
}

async fn put_file(c: &Core, feed: &str, content: &str, base: Option<&str>) -> reqwest::Response {
    ui(c, Method::PUT, &format!("/feeds/{feed}/file"))
        .base_version(base)
        .header("content-type", "text/plain")
        .body(content.to_string())
        .send()
        .await
        .unwrap()
}

/// Files in `staging/` (uploads spool and stage there; nothing may stay after a refusal).
fn staged(c: &Core) -> usize {
    std::fs::read_dir(c.state.data_dir.join("staging")).map_or(0, Iterator::count)
}

/// #144: a save's body is the file as it is (`text/plain` or `application/octet-stream`, gzip
/// allowed): without its BOM, and refused when it isn't UTF-8 or is a feed export (422, naming
/// the line), when sent as JSON or another type (415), or past the cap as sent or decompressed
/// (413). Nothing changes on a refusal, and nothing stays in `staging/`.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_save_is_the_file_as_it_is() {
    let c = core_with(None, Some(json!({"feeds": {"max_download_mib": 1}}))).await;
    create_feed(
        &c,
        json!({"id": "raw", "name": "Raw", "provider": "manual", "format": "plain"}),
    )
    .await;
    let put = |ct: Option<&'static str>, enc: Option<&'static str>, body: Vec<u8>, base: Option<String>| {
        let mut r = ui(&c, Method::PUT, "/feeds/raw/file").base_version(&base);
        if let Some(ct) = ct {
            r = r.header("content-type", ct);
        }
        if let Some(enc) = enc {
            r = r.header("content-encoding", enc);
        }
        r.body(body).send()
    };
    // A BOM is dropped; every other byte is kept, CRLF included.
    let r = put(
        Some("application/octet-stream"),
        None,
        b"\xEF\xBB\xBFone.example\r\ntwo.example\n".to_vec(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    let v1 = r.json::<Value>().await.unwrap()["version"]
        .as_str()
        .unwrap()
        .to_string();
    let file = get_json(&c, "/feeds/raw/file").await;
    assert_eq!(file["content"], "one.example\r\ntwo.example\n");
    assert_eq!(file["size"], 25);
    let gzip = |b: &[u8]| {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b).unwrap();
        gz.finish().unwrap()
    };
    let cap = 1024 * 1024;
    for (ct, enc, body, status, says) in [
        (
            Some("text/plain"),
            None,
            b"a.example\nb\xe9.example\n".to_vec(),
            422,
            "line 2 isn't UTF-8",
        ),
        (
            Some("text/plain; charset=utf-8"),
            None,
            br#" {"picket_feed_export": 1, "feed": {}, "entries": []}"#.to_vec(),
            422,
            "feed export",
        ),
        (
            Some("application/json"),
            None,
            b"x.example\n".to_vec(),
            415,
            "the file itself",
        ),
        (
            Some("application/x-www-form-urlencoded"),
            None,
            b"x.example".to_vec(),
            415,
            "the file itself",
        ),
        (
            Some("text/plain; charset=iso-8859-1"),
            None,
            b"x.example\n".to_vec(),
            415,
            "UTF-8",
        ),
        (None, None, b"x.example\n".to_vec(), 415, "text/plain"),
        (
            Some("text/plain"),
            None,
            vec![b'x'; cap + 1],
            413,
            "over the 1 MiB download limit; raise feeds.max_download_mib",
        ),
        // Small on the wire, past the cap decompressed.
        (
            Some("text/plain"),
            Some("gzip"),
            gzip(&vec![b'a'; 2 * cap]),
            413,
            "raise feeds.max_download_mib",
        ),
        (Some("text/plain"), Some("br"), b"x".to_vec(), 415, "br"),
    ] {
        let r = put(ct, enc, body, Some(v1.clone())).await.unwrap();
        let st = r.status().as_u16();
        let text = r.text().await.unwrap();
        assert_eq!(st, status, "{ct:?} {enc:?}: {text}");
        assert!(text.contains(says), "{ct:?} {enc:?}: {text}");
    }
    assert_eq!(get_json(&c, "/feeds/raw/file").await["version"], v1.as_str());
    // A file of exactly the cap, after a BOM, as sent and gzip-compressed.
    let mut full = b"\xEF\xBB\xBF".to_vec();
    for i in 0..cap / 64 {
        full.extend_from_slice(format!("h{i:054}.example\n").as_bytes());
    }
    let r = put(Some("text/plain"), None, full.clone(), Some(v1.clone()))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    let v2 = r.json::<Value>().await.unwrap()["version"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(get_json(&c, "/feeds/raw/file").await["size"], cap);
    let r = put(Some("text/plain"), Some("gzip"), gzip(&full), Some(v2))
        .await
        .unwrap();
    assert_eq!(r.json::<Value>().await.unwrap()["changed"], false);
    // A stale version is refused before the body is read: a body that never ends still gets its
    // 409 at once (not the body deadline's 408).
    let never_ends = reqwest::Body::wrap_stream(futures_util::StreamExt::chain(
        futures_util::stream::iter(vec![Ok::<_, std::io::Error>(bytes::Bytes::from_static(
            b"a.example\n",
        ))]),
        futures_util::stream::pending(),
    ));
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        ui(&c, Method::PUT, "/feeds/raw/file")
            .base_version(&v1)
            .header("content-type", "text/plain")
            .body(never_ends)
            .send(),
    )
    .await
    .expect("refused before the body ends")
    .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    wait_until("staging/ empty", || async { staged(&c) == 0 }).await;
}

/// The entry list tells a rule from the note after it as the parser does, and says of an exception of a range
/// that it exempts nothing, as the run does.
#[tokio::test(flavor = "multi_thread")]
async fn an_entry_has_its_rule_apart_from_its_note() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "notes", "name": "Notes", "provider": "manual", "format": "adblock"}),
    )
    .await;
    let rows = [
        ("ads.example ; note", Some("ads.example"), false),
        ("||x.example^ !-- note", Some("||x.example^"), false),
        ("||y.example^ # note", Some("||y.example^"), false),
        ("##.a ; b", None, false),
        ("example.com##.a #top", None, false),
        ("||z.example^", None, false),
        ("@@192.0.2.0/24 # lan", Some("@@192.0.2.0/24"), true),
    ];
    let text: String = rows.iter().map(|(line, ..)| format!("{line}\n")).collect();
    assert_eq!(put_file(&c, "notes", &text, None).await.status(), StatusCode::OK);
    wait_until("the run", || async {
        runs(&c, "notes").await == 1 && !c.state.feeds.is_busy("notes")
    })
    .await;
    let parse = &newest_run(&c, "notes").await["parse"];
    assert_eq!(parse["notices"]["RangeException"], 1, "{parse}");
    // Also while the feed keeps its entries because the file can't be read in a new format.
    for format in ["adblock", "plain"] {
        if format == "plain" {
            let def = json!({"id": "notes", "name": "Notes", "provider": "manual", "format": format});
            update_feed(&c, "notes", def).await;
            wait_until("the refused format", || async {
                newest_run(&c, "notes").await["status"] == "rejected" && !c.state.feeds.is_busy("notes")
            })
            .await;
        }
        let (_, page) = common::bundles::get(&c, "/feeds/notes/entries").await;
        let items = page["items"].as_array().unwrap();
        for (line, rule, range) in rows {
            let entry = items.iter().find(|e| e["raw"] == line).unwrap();
            assert_eq!(entry["rule"].as_str(), rule, "{format}: {entry}");
            assert_eq!(entry["range_exception"] == true, range, "{format}: {entry}");
        }
    }
}

/// A line that is a DNS rule and a browser rule is taken for either, and the rule asked for says
/// whether it allows; a line that is neither, or not the one asked for, is refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_appended_line_may_be_two_rules() {
    let c = core_with(None, None).await;
    let append = async |feed: &str, line: &str, action: &str, rule_type: &str| {
        let path = format!("/feeds/{feed}/file/lines?expect_action={action}&expect_rule_type={rule_type}");
        let r = ui(&c, Method::POST, &path)
            .json(&json!({"lines": [line]}))
            .send()
            .await
            .unwrap();
        (r.status(), r.text().await.unwrap())
    };
    for (feed, line, action, rule_type) in [
        ("manual-block", "_728x60.", "block", "dns"),
        ("manual-block", ".ads.", "block", "dns"),
        ("manual-block", "://tracker.", "block", "dns"),
        ("manual-block", "||[2001:db8::7]^", "block", "ip"),
        ("manual-allow", "@@_468x60.", "allow", "dns"),
    ] {
        let (status, text) = append(feed, line, action, rule_type).await;
        assert_eq!(status, StatusCode::OK, "{line}: {text}");
    }
    for (line, action, rule_type, why) in [
        ("&ad=", "block", "dns", "rule parsed as browser instead of dns"),
        ("_728x90.", "block", "ip", "rule parsed as dns instead of ip"),
        ("_728x90.", "allow", "dns", "expected an allow exception"),
        ("@@_728x90.", "block", "dns", "expected a block rule"),
        ("a.example,b.example", "block", "dns", "Unusable"),
        (" @@192.0.2.0/24", "allow", "ip", "exempts no addresses"),
    ] {
        let (status, text) = append("manual-block", line, action, rule_type).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{line}: {text}");
        assert!(text.contains(why), "{line}: {text}");
    }
    wait_until("the appended lines", || async {
        let keys = open_keys(&c, "manual-block");
        ["dns:_728x60.", "dns:.ads.", "dns:||tracker.", "ip:2001:db8::7"]
            .iter()
            .all(|k| keys.contains(&(*k).to_string()))
    })
    .await;
}

/// In an allow bundle a block line allows the name, so the reach reviewed for a block holds the allow
/// bundles that take the rule type, and their profiles.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_is_reviewed_with_the_allow_bundles_that_hold_its_feed() {
    let c = core_with(None, None).await;
    create_feed(&c, json!({"id": "mine", "name": "Mine", "format": "adblock"})).await;
    let create = async |kind: &str, body: Value| {
        let r = ui(&c, Method::POST, &format!("/{kind}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    };
    let append = async |rule_type: &str, bundles: &str, profiles: &str| {
        let path = format!(
            "/feeds/mine/file/lines?expect_action=block&expect_rule_type={rule_type}&expect_bundles={bundles}&expect_profiles={profiles}"
        );
        let line = if rule_type == "ip" {
            "192.0.2.7"
        } else {
            "||target.example^"
        };
        ui(&c, Method::POST, &path)
            .json(&json!({"lines": [line]}))
            .send()
            .await
            .unwrap()
            .status()
    };
    create(
        "bundles",
        json!({"id": "deny", "name": "Deny", "purpose": "block", "feeds": [{"feed": "mine"}]}),
    )
    .await;
    create("profiles", json!({"id": "one", "name": "One", "block": ["deny"]})).await;
    assert_eq!(append("dns", "deny", "one").await, StatusCode::OK);

    create(
        "bundles",
        json!({"id": "names", "name": "Names", "purpose": "allow",
               "feeds": [{"feed": "mine", "rule_types": ["dns"]}]}),
    )
    .await;
    create(
        "profiles",
        json!({"id": "two", "name": "Two", "allow": ["names"]}),
    )
    .await;
    assert_eq!(append("dns", "deny", "one").await, StatusCode::CONFLICT);
    assert_eq!(append("dns", "deny,names", "one").await, StatusCode::CONFLICT);
    assert_eq!(append("dns", "deny,names", "one,two").await, StatusCode::OK);
    // The allow bundle takes no addresses from the feed.
    assert_eq!(append("ip", "deny", "one").await, StatusCode::OK);
}

/// #136: a save or an append that waits for its feed's save lock while the feed is deleted, or
/// deleted and created again with its id, publishes nothing: `404` for a feed that is gone,
/// `409` for the new one, which keeps no file; no `manual_files` row is left for the deleted id
/// and the refused file's blob is never registered.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_across_a_deletion_or_re_creation_publishes_nothing() {
    let c = core_with(None, None).await;
    let text = "late.example\n";
    let b3 = blake3::hash(text.as_bytes()).to_hex().to_string();
    for (append, again) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("append {append}, created again {again}");
        let feed = json!({"id": "g", "name": "G", "provider": "manual", "format": "plain"});
        create_feed(&c, feed.clone()).await;
        let lock = c.state.feeds.save_lock("g");
        let held = lock.lock().await;
        let write = async {
            if append {
                ui(&c, Method::POST, "/feeds/g/file/lines")
                    .json(&json!({"lines": ["late.example"]}))
                    .send()
                    .await
                    .unwrap()
            } else {
                put_file(&c, "g", text, None).await
            }
        };
        let race = async {
            // The write was accepted and its body read: it waits for the lock (the map's
            // reference, this test's and the write's).
            let l = &lock;
            wait_until("the write to wait for the save lock", || async move {
                Arc::strong_count(l) == 3
            })
            .await;
            let r = ui(&c, Method::DELETE, "/feeds/g")
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert!(r.status().is_success(), "{case}: {}", r.text().await.unwrap());
            if again {
                create_feed(&c, feed.clone()).await;
            }
            drop(held);
        };
        let (r, ()) = tokio::join!(write, race);
        let st = r.status();
        let body = r.text().await.unwrap();
        let want = if again {
            StatusCode::CONFLICT
        } else {
            StatusCode::NOT_FOUND
        };
        assert_eq!(st, want, "{case}: {body}");
        assert_eq!(
            count(&c, "SELECT count(*) FROM manual_files WHERE feed_id = ?1", "g").await,
            0,
            "{case}"
        );
        assert_eq!(
            count(&c, "SELECT count(*) FROM blobs WHERE blake3 = ?1", &b3).await,
            0,
            "{case}: the refused file is never registered"
        );
        wait_until("staging/ empty", || async { staged(&c) == 0 }).await;
        if again {
            let r = ui(&c, Method::GET, "/feeds/g/file").send().await.unwrap();
            assert_eq!(
                r.status(),
                StatusCode::NOT_FOUND,
                "{case}: the new feed has no file"
            );
            let r = ui(&c, Method::DELETE, "/feeds/g")
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert!(r.status().is_success(), "{case}: {}", r.text().await.unwrap());
        }
    }
}

/// A saved file's version and save time (`PUT feeds/{id}/file`, which must succeed).
async fn save_ok(c: &Core, feed: &str, content: &str, base: Option<&str>) -> (String, String) {
    let r = put_file(c, feed, content, base).await;
    let st = r.status();
    let v: Value = r.json().await.unwrap();
    assert_eq!(st, StatusCode::OK, "{feed}: {v}");
    (
        v["version"].as_str().unwrap().to_string(),
        v["saved_at"].as_str().unwrap().to_string(),
    )
}

async fn delete_feed(c: &Core, feed: &str) {
    let r = ui(c, Method::DELETE, &format!("/feeds/{feed}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{feed}: {}", r.text().await.unwrap());
}

/// When a test changes a feed under a write in progress.
#[derive(Clone, Copy, Debug)]
enum During {
    /// While the write's body still arrives (it was accepted and spools it).
    Body,
    /// While the write waits for the feed's save lock, its body read.
    Lock,
}

/// Sends `req` with a body of two parts for a write of `feed`, runs `meanwhile` at `during`, and
/// answers the write's status and JSON body.
async fn write_while(
    c: &Core,
    req: reqwest::RequestBuilder,
    feed: &str,
    (a, b): (&'static str, &'static str),
    during: During,
    meanwhile: impl std::future::Future<Output = ()>,
) -> (StatusCode, Value) {
    wait_until("staging/ empty", || async { staged(c) == 0 }).await;
    let r = match during {
        During::Lock => {
            let lock = c.state.feeds.save_lock(feed);
            let held = lock.lock().await;
            let send = req.body(format!("{a}{b}")).send();
            let race = async {
                // The map's reference, this test's and the write's.
                let l = &lock;
                wait_until("the write to wait for the save lock", || async move {
                    Arc::strong_count(l) == 3
                })
                .await;
                meanwhile.await;
                drop(held);
            };
            tokio::join!(send, race).0
        }
        During::Body => {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<&'static str>();
            let parts = futures_util::stream::unfold(rx, |mut rx| async move {
                let part = rx.recv().await?;
                Some((
                    Ok::<_, std::io::Error>(bytes::Bytes::from_static(part.as_bytes())),
                    rx,
                ))
            });
            tx.send(a).unwrap();
            let send = req.body(reqwest::Body::wrap_stream(parts)).send();
            let race = async {
                wait_until("the write to spool its body", || async { staged(c) > 0 }).await;
                meanwhile.await;
                tx.send(b).unwrap();
                drop(tx);
            };
            tokio::join!(send, race).0
        }
    };
    let r = r.unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

/// #136: a write that changes nothing is still bound to the feed it was accepted for, and a
/// feed deleted meanwhile is reported before a stale `base_version`: a save of the file's own
/// text whose file changed and whose feed was then deleted (`404`), an append of no lines to a
/// deleted feed (`404`), and a save of the same text to a feed deleted and created again with
/// its id and given that text again, so the same version (`409`). Nothing is published: the
/// new feed keeps its own save, and staging/ is left empty.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_changes_nothing_is_still_bound_to_its_feed() {
    let c = core_with(None, None).await;
    let text = "x.example\n";
    let feed = |id: &str| json!({"id": id, "name": "N", "provider": "manual", "format": "plain"});

    create_feed(&c, feed("stale")).await;
    let (v1, _) = save_ok(&c, "stale", text, None).await;
    let req = ui(&c, Method::PUT, "/feeds/stale/file")
        .base_version(&v1)
        .header("content-type", "text/plain");
    let (st, v) = write_while(&c, req, "stale", ("x.exa", "mple\n"), During::Body, async {
        save_ok(&c, "stale", "y.example\n", Some(v1.as_str())).await;
        delete_feed(&c, "stale").await;
    })
    .await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::NOT_FOUND, &json!("not_found")),
        "{v}"
    );

    create_feed(&c, feed("none")).await;
    save_ok(&c, "none", text, None).await;
    let req = ui(&c, Method::POST, "/feeds/none/file/lines").header("content-type", "application/json");
    let (st, v) = write_while(&c, req, "none", (r#"{"lines": "#, "[]}"), During::Body, async {
        delete_feed(&c, "none").await;
    })
    .await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::NOT_FOUND, &json!("not_found")),
        "{v}"
    );
    for id in ["stale", "none"] {
        assert_eq!(
            count(&c, "SELECT count(*) FROM manual_files WHERE feed_id = ?1", id).await,
            0,
            "{id}"
        );
    }

    create_feed(&c, feed("again")).await;
    let (v1, _) = save_ok(&c, "again", text, None).await;
    let saved = Mutex::new(None);
    let req = ui(&c, Method::PUT, "/feeds/again/file")
        .base_version(&v1)
        .header("content-type", "text/plain");
    let (st, v) = write_while(&c, req, "again", ("x.exa", "mple\n"), During::Body, async {
        delete_feed(&c, "again").await;
        create_feed(&c, feed("again")).await;
        let (v2, at) = save_ok(&c, "again", text, None).await;
        assert_eq!(v2, v1, "the same text, the same version");
        *saved.lock().unwrap() = Some(at);
    })
    .await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("conflict")),
        "{v}"
    );
    let file = get_json(&c, "/feeds/again/file").await;
    assert_eq!(file["version"], v1.as_str());
    assert_eq!(
        file["saved_at"].as_str(),
        saved.lock().unwrap().as_deref(),
        "the feed created again keeps its own save"
    );
    wait_until("staging/ empty", || async { staged(&c) == 0 }).await;
}

/// #136: a write is published only while its feed still takes it. An append to a feed edited
/// into a MISP warninglist, and an import into a manual feed edited to another format, while
/// the body arrives or while the write waits for the save lock, are `409` and change nothing; a
/// rename meanwhile (an edit that leaves them holding) is fine.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_is_published_only_while_its_feed_takes_it() {
    let c = core_with(None, None).await;
    for during in [During::Body, During::Lock] {
        for (append, edit) in [
            (true, "misp-warninglist"),
            (true, "plain"),
            (false, "hosts"),
            (false, "plain"),
        ] {
            let ok = edit == "plain";
            let id = format!("{}-{edit}-{during:?}", if append { "lines" } else { "import" }).to_lowercase();
            create_feed(
                &c,
                json!({"id": id, "name": "Old", "provider": "manual", "format": "plain"}),
            )
            .await;
            let (v1, _) = save_ok(&c, &id, "a.example\n", None).await;
            let (req, parts) = if append {
                (
                    ui(&c, Method::POST, &format!("/feeds/{id}/file/lines"))
                        .header("content-type", "application/json"),
                    (r#"{"lines": ["b.exa"#, r#"mple"]}"#),
                )
            } else {
                (
                    ui(&c, Method::POST, &format!("/feeds/{id}/import?mode=merge"))
                        .base_version(&v1)
                        .header("content-type", "text/plain"),
                    ("b.exa", "mple\n"),
                )
            };
            let edited = json!({"name": "Edited", "provider": "manual", "format": edit});
            let (st, v) = write_while(&c, req, &id, parts, during, async {
                update_feed(&c, &id, edited).await;
            })
            .await;
            let file = get_json(&c, &format!("/feeds/{id}/file")).await;
            if ok {
                assert_eq!(st, StatusCode::OK, "{id}: {v}");
                assert_ne!(file["version"], v1.as_str(), "{id}");
                assert!(
                    file["content"].as_str().unwrap().contains("b.example"),
                    "{id}: {file}"
                );
            } else {
                assert_eq!(
                    (st, &v["error"]["code"]),
                    (StatusCode::CONFLICT, &json!("conflict")),
                    "{id}: {v}"
                );
                assert!(
                    v["error"]["message"].as_str().unwrap().contains("edited"),
                    "{id}: {v}"
                );
                assert_eq!(
                    (&file["version"], &file["content"]),
                    (&json!(v1), &json!("a.example\n")),
                    "{id}"
                );
            }
            wait_until("staging/ empty", || async { staged(&c) == 0 }).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn manual_feed_saves_appends_and_limits() {
    let c = core_with(None, Some(json!({"feeds": {"max_download_mib": 1}}))).await;
    create_feed(
        &c,
        json!({"id": "mine", "name": "Mine", "provider": "manual", "format": "plain"}),
    )
    .await;
    // A save with base_version null while the feed has no file.
    let r = put_file(&c, "mine", "one.example\n10.1.0.0/16\n", None).await;
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    let v1 = v["version"].as_str().unwrap().to_string();
    assert_eq!(v["changed"], true);
    wait_until("the save's run", || async {
        runs(&c, "mine").await == 1 && !c.state.feeds.is_busy("mine")
    })
    .await;
    assert_eq!(open_keys(&c, "mine"), vec!["dns:example.one", "ip:10.1.0.0/16"]);
    // A stale base_version: 409, nothing changes.
    let r = put_file(&c, "mine", "x.example\n", None).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let r = put_file(&c, "mine", "x.example\n", Some("0000")).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    // The same text: no run.
    let r = put_file(&c, "mine", "one.example\n10.1.0.0/16\n", Some(&v1)).await;
    let v: Value = r.json().await.unwrap();
    assert_eq!(
        (v["changed"].as_bool(), v["version"].as_str()),
        (Some(false), Some(v1.as_str()))
    );
    // Appends: a script adding hostnames, a first-seen directive included.
    let r = ui(&c, Method::POST, "/feeds/mine/file/lines")
        .json(&json!({"lines": ["! picket-first-seen: 2022-02-02", "two.example"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v2 = r.json::<Value>().await.unwrap()["version"]
        .as_str()
        .unwrap()
        .to_string();
    wait_until("the append's run", || async {
        runs(&c, "mine").await == 2 && !c.state.feeds.is_busy("mine")
    })
    .await;
    assert!(open_keys(&c, "mine").contains(&"dns:example.two".to_string()));
    let file = get_json(&c, "/feeds/mine/file").await;
    assert_eq!(
        file["content"],
        "one.example\n10.1.0.0/16\n! picket-first-seen: 2022-02-02\ntwo.example\n"
    );
    assert_eq!(file["version"], v2);
    // Lines are JSON: as text, 415.
    let r = ui(&c, Method::POST, "/feeds/mine/file/lines")
        .header("content-type", "text/plain")
        .body("three.example\n")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // A line with a break in it: 422, nothing changes.
    let r = ui(&c, Method::POST, "/feeds/mine/file/lines")
        .json(&json!({"lines": ["a.example\nb.example"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // Past the size cap (1 MiB here): 413 for a save and for an append, nothing stored.
    let big = "x".repeat(1024 * 1024 + 10);
    let r = put_file(&c, "mine", &big, Some(&v2)).await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let r = ui(&c, Method::POST, "/feeds/mine/file/lines")
        .json(&json!({"lines": [big]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(get_json(&c, "/feeds/mine/file").await["version"], v2);
    // A gzip-compressed body.
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(b"three.example\n").unwrap();
    let r = ui(&c, Method::PUT, "/feeds/mine/file")
        .base_version(&v2)
        .header("content-type", "application/octet-stream")
        .header("content-encoding", "gzip")
        .body(gz.finish().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    wait_until("the gzip save's run", || async {
        open_keys(&c, "mine") == vec!["dns:example.three".to_string()]
    })
    .await;
    // Manual feeds skip the change-ratio gate: everything replaced at once.
    assert_eq!(newest_run(&c, "mine").await["status"], "accepted");
    // Not a manual feed: 422.
    create_feed(&c, json!({"id": "dl", "name": "Dl", "provider": "http", "enabled": false, "provider_config": {"url": "https://lists.example/x"}})).await;
    assert_eq!(
        put_file(&c, "dl", "x", None).await.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn manual_misp_file_writes_do_not_need_the_applied_import_type() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "wl", "name": "WL", "provider": "manual", "format": "misp-warninglist"}),
    )
    .await;
    create_feed(
        &c,
        json!({"id": "provider-wl", "name": "Provider", "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/warninglist")}, "format": "misp-warninglist", "enabled": false}),
    )
    .await;
    c.state
        .db
        .write(|db| {
            db.execute(
                "INSERT INTO feed_runs (feed_id, status, version) VALUES
                 ('wl', 'accepted', CAST(x'80' AS TEXT)), ('provider-wl', 'accepted', CAST(x'80' AS TEXT))",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    for path in [
        "/feeds/provider-wl/import?mode=replace",
        "/feeds/wl/import?format=hosts",
    ] {
        let refused = ui(&c, Method::POST, path)
            .header("content-type", "text/plain")
            .body("entry.example")
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY, "{path}");
    }
    let append = ui(&c, Method::POST, "/feeds/wl/file/lines")
        .json(&json!({"lines": ["entry.example"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(append.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let file = json!({"name": "Test", "type": "hostname", "list": ["entry.example"], "version": 1, "description": "test", "matching_attributes": ["hostname"]}).to_string();
    assert_eq!(put_file(&c, "wl", &file, None).await.status(), StatusCode::OK);
    assert_eq!(get_json(&c, "/feeds/wl/file").await["content"], file);
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE manual_files SET version = CAST(x'80' AS TEXT) WHERE feed_id = 'wl'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let refused = ui(&c, Method::POST, "/feeds/wl/file/lines")
        .json(&json!({"lines": ["another.example"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test(flavor = "multi_thread")]
async fn misp_warninglist_and_adblock_types() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "wl", "name": "WL", "provider": "manual", "format": "misp-warninglist"}),
    )
    .await;
    let list = json!({"name": "Test", "type": "hostname", "list": ["cloudfront.net", "akamai.net"], "version": 1, "description": "x", "matching_attributes": ["hostname"]});
    assert_eq!(
        put_file(&c, "wl", &list.to_string(), None).await.status(),
        StatusCode::OK
    );
    wait_until("the warninglist run", || async { open_keys(&c, "wl").len() == 2 }).await;
    create_feed(
        &c,
        json!({"id": "ab", "name": "AB", "provider": "manual", "format": "adblock", "modes": {"browser": {"mode": "replace"}}}),
    )
    .await;
    assert_eq!(
        put_file(
            &c,
            "ab",
            "||ads.example^\n||1.2.3.4^\nexample.org##.banner\n! comment\n",
            None
        )
        .await
        .status(),
        StatusCode::OK
    );
    wait_until("the adblock run", || async { open_keys(&c, "ab").len() == 3 }).await;
    let keys = open_keys(&c, "ab");
    assert!(
        keys.iter().any(|k| k.starts_with("browser:")) && keys.iter().any(|k| k.starts_with("ip:")),
        "{keys:?}"
    );
    let wl = get_json(&c, "/safety-findings").await;
    assert!(
        wl.as_array()
            .unwrap()
            .iter()
            .any(|b| b["bundle"] == "warn-common")
    );
}

/// An archive refusal names the member in the check history, and the history says which
/// refusal it was, so the UI can label it.
#[tokio::test(flavor = "multi_thread")]
async fn an_archive_refusal_is_named_in_the_check_history() {
    let body = picket_provider_sdk::testkit::tar(&[
        (b"lists/ads", b'0', b"a.example\n"),
        (b"lists/link", b'2', b""),
    ]);
    let srv = TestServer::start(&[HOST], move |_s: &Seen| Reply::ok(body.clone())).await;
    let c = core_with(Some(&srv), None).await;
    create_feed(
        &c,
        json!({"id": "packed", "name": "Packed", "provider": "http", "provider_config": {"url": format!("https://{HOST}/lists.tar")}}),
    )
    .await;
    wait_until("the failed check", || async {
        checks(&c, "packed").await >= 1 && !c.state.feeds.is_busy("packed")
    })
    .await;
    let error = r#"archive link or special entry: "lists/link" is a symbolic link"#;
    for path in ["/feeds/packed/checks", "/feed-providers/packed/checks"] {
        let ch = get_json(&c, path).await;
        assert_eq!(ch["items"][0]["ok"], false, "{path}");
        assert!(ch["items"][0]["error"].as_str().unwrap().contains(error), "{ch}");
        assert_eq!(ch["items"][0]["archive_refusal"], "special_entry", "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn failing_checks_raise_feed_down_and_back_off() {
    let ok = Arc::new(Mutex::new(false));
    let o = ok.clone();
    let srv = TestServer::start(&[HOST], move |_s: &Seen| {
        if *o.lock().unwrap() {
            Reply::ok("a.example\n")
        } else {
            Reply::status(503)
        }
    })
    .await;
    let c = core_with(
        Some(&srv),
        Some(json!({"alerts": {"delays": {"feed_down": "0s", "feed_provider_down": "0s"}}})),
    )
    .await;
    create_feed(
        &c,
        json!({"id": "down", "name": "Down", "provider": "http", "provider_config": {"url": format!("https://{HOST}/d.txt")}}),
    )
    .await;
    wait_until("the failed check", || async {
        checks(&c, "down").await >= 1 && !c.state.feeds.is_busy("down")
    })
    .await;
    // The provider's only file failed: the whole provider failed, so feed_provider_down covers
    // it and the feed raises no feed_down (core.md §9).
    wait_until("feed_provider_down", || async {
        alert_state(&c, "feed_provider_down:down").await.as_deref() == Some("open")
    })
    .await;
    assert_eq!(alert_state(&c, "feed_down:down").await, None);
    let st = get_json(&c, "/feeds/down/status").await;
    assert_eq!(st["failures"], 1);
    // The backoff: the next check about a minute later at the soonest... and min_interval (2 m).
    let due = picket_api::time::parse(st["next_check"].as_str().unwrap()).unwrap();
    let last = picket_api::time::parse(st["last_check"].as_str().unwrap()).unwrap();
    assert!(due - last >= jiff::SignedDuration::from_mins(2), "{due} {last}");
    let ch = get_json(&c, "/feeds/down/checks").await;
    assert_eq!(ch["items"][0]["ok"], false);
    assert!(ch["items"][0]["error"].as_str().unwrap().contains("503"));
    assert_eq!(ch["items"][0]["archive_refusal"], Value::Null);
    *ok.lock().unwrap() = true;
    check_now(&c, "down").await;
    assert_eq!(
        alert_state(&c, "feed_provider_down:down").await.as_deref(),
        Some("resolved")
    );
    // Check now right after a check: held back by min_interval; a feed has no check route.
    let r = ui(&c, Method::POST, "/feed-providers/down/check")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.json::<Value>().await.unwrap()["result"], "scheduled");
    let r = ui(&c, Method::POST, "/feeds/down/check")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::NOT_FOUND,
        "checks are per provider, never per feed"
    );
}

/// core.md §9: one file failing while the provider's other files work raises `feed_down` for
/// that feed (saying when the file is gone), not `feed_provider_down`.
#[tokio::test(flavor = "multi_thread")]
async fn one_file_failing_raises_feed_down_not_feed_provider_down() {
    // A provider of several files (`github`; an `http` provider is one URL): one goes, the
    // other stays.
    let (srv, repo) = common::github::fake().await;
    repo.lock()
        .unwrap()
        .set(1, &[("good.txt", "a.example\n"), ("gone.txt", "b.example\n")]);
    let c = core_with(
        Some(&srv),
        Some(json!({"alerts": {"delays": {"feed_down": "0s", "feed_provider_down": "0s"}}})),
    )
    .await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "two", "name": "Two", "module": "github", "config": {"owner": "o", "repo": "r"},
                      "files": [{"match": "*.txt", "feed": {"format": "plain"}}]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    // The first check lists and adds the feeds; the next one runs them.
    wait_until("the listing's feeds", || async {
        c.state.feeds.provider_feeds("two").len() == 2 && !c.state.feeds.is_checking("two")
    })
    .await;
    common::feeds::check_provider(&c, "two").await;
    wait_until("both feeds' first runs", || async {
        runs(&c, "two-good").await >= 1
            && runs(&c, "two-gone").await >= 1
            && !c.state.feeds.is_checking("two")
            && !c.state.feeds.is_busy("two-good")
            && !c.state.feeds.is_busy("two-gone")
    })
    .await;
    repo.lock().unwrap().set(2, &[("good.txt", "a.example\n")]);
    common::feeds::check_provider(&c, "two").await;
    wait_until("feed_down", || async {
        alert_state(&c, "feed_down:two-gone").await.as_deref() == Some("open")
    })
    .await;
    assert_eq!(alert_state(&c, "feed_provider_down:two").await, None);
    assert_eq!(alert_state(&c, "feed_down:two-good").await, None);
    let a = c
        .state
        .alerts
        .get_by_key("feed_down:two-gone")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.details["file_gone"], true, "{}", a.details);
    assert_eq!(a.feed_provider.as_deref(), Some("two"));
}

/// feeds.md §3 "Editing a feed provider": a new config clears the `last` of each of its feeds
/// and makes the next check a first check; the module checks the config at save time.
#[tokio::test(flavor = "multi_thread")]
async fn editing_the_provider_clears_last_and_checks_configs() {
    // The list server answers at once until the test holds its answers: a check started then
    // can't finish, so none records a new last check between two saves.
    let body = Arc::new(Mutex::new(names("a", 3)));
    let hold = Arc::new(Mutex::new(None::<tokio_util::sync::CancellationToken>));
    let (b, h) = (body.clone(), hold.clone());
    let srv = TestServer::start(&[HOST], move |_s: &Seen| {
        let text = b.lock().unwrap().clone();
        match h.lock().unwrap().clone() {
            Some(release) => Reply {
                body: ReplyBody::Gated {
                    chunk: text.into(),
                    release,
                },
                ..Reply::ok("")
            },
            None => Reply::ok(text),
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    create_feed(
        &c,
        json!({"id": "e", "name": "E", "provider": "http", "provider_config": {"url": format!("https://{HOST}/e.txt")}, "format": "plain"}),
    )
    .await;
    wait_until("the first run", || async {
        runs(&c, "e").await >= 1 && !c.state.feeds.is_busy("e")
    })
    .await;
    let last = |c: &Core| {
        let s = c.state.clone();
        async move {
            s.db.read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT last_json FROM feed_state WHERE feed_id = 'e'",
                    [],
                    |r| r.get::<_, Option<String>>(0),
                )?)
            })
            .await
            .unwrap()
        }
    };
    assert!(last(&c).await.is_some());
    // The provider's edit (its save comes before the feed's) makes the still-enabled feed due
    // at once: that check is held, so it records nothing before the assertion.
    let release = tokio_util::sync::CancellationToken::new();
    *hold.lock().unwrap() = Some(release.clone());
    update_feed(
        &c,
        "e",
        json!({"name": "E", "provider": "http", "enabled": false, "provider_config": {"url": format!("https://{HOST}/other.txt")}, "format": "plain"}),
    )
    .await;
    assert!(last(&c).await.is_none(), "the next check is a first check");
    release.cancel();
    // Config checks at save time: HTTPS only, credentials as secrets.
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&json!({"id": "x", "name": "X", "module": "http", "config": {"url": "http://lists.example/x.txt"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&json!({"id": "x", "name": "X", "module": "github", "config": {"owner": "o", "repo": "r", "token": "ghp_literal"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // A provider feed comes only from its provider's files.
    let r = ui(&c, Method::POST, "/feeds")
        .json(&json!({"id": "y", "name": "Y", "provider": "e", "file": "y.txt"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let mods = get_json(&c, "/download-modules").await;
    let ids: Vec<&str> = mods
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![
            "alphamountain_threat_1000",
            "emerging_threats",
            "github",
            "gitlab",
            "http",
            "misp"
        ]
    );
    for m in mods.as_array().unwrap() {
        let lists = !["alphamountain_threat_1000", "http"].contains(&m["id"].as_str().unwrap());
        assert_eq!(m["lists_files"], lists, "{}", m["id"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn secrets_resolve_for_checks_and_never_show() {
    let srv = TestServer::start(&[HOST], |s: &Seen| {
        if s.header("x-api-key") == Some("sup3r-s3cret-value") {
            Reply::ok("a.example\n")
        } else {
            Reply::status(401)
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let r = ui(&c, Method::PUT, "/secrets/listkey")
        .json(&json!({"value": "sup3r-s3cret-value"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    create_feed(
        &c,
        json!({"id": "s", "name": "S", "provider": "http", "format": "plain",
               "provider_config": {"url": format!("https://{HOST}/s.txt"), "headers": {"X-Api-Key": "${secret:listkey}"}}}),
    )
    .await;
    wait_until("the run", || async { runs(&c, "s").await >= 1 }).await;
    let p = get_json(&c, "/feed-providers/s").await;
    assert_eq!(p["config"]["headers"]["X-Api-Key"], "${secret:listkey}");
    let all = serde_json::to_string(&get_json(&c, "/feeds/s/checks").await).unwrap()
        + &serde_json::to_string(&get_json(&c, "/feed-providers/s/checks").await).unwrap()
        + &serde_json::to_string(&get_json(&c, "/feed-providers/s").await).unwrap();
    assert!(!all.contains("sup3r"));
}

/// R3 (README §2 JSON everywhere; core.md §12; api.md §7): Check now and a preset install read no
/// body. The JSON body a mutation carries is ignored when it is empty or malformed, never
/// answered with axum's plain-text `400`.
#[tokio::test(flavor = "multi_thread")]
async fn check_now_and_preset_installs_ignore_an_empty_or_malformed_body() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("a.example\n")).await;
    let c = core_with(Some(&srv), None).await;
    create_feed(
        &c,
        json!({"id": "b", "name": "B", "provider": "http", "provider_config": {"url": format!("https://{HOST}/b.txt")}}),
    )
    .await;
    for (path, status, field) in [
        ("/feed-providers/b/check", StatusCode::ACCEPTED, "result"),
        ("/feed-presets/private-ipv4", StatusCode::OK, "created"),
    ] {
        for body in ["", "{\"x\": "] {
            let r = ui(&c, Method::POST, path)
                .header("content-type", "application/json")
                .body(body)
                .send()
                .await
                .unwrap();
            let st = r.status();
            let ct = r
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let text = r.text().await.unwrap();
            assert_eq!(st, status, "{path} {body:?}: {text}");
            assert!(ct.starts_with("application/json"), "{path} {body:?}: {ct}");
            let v: Value = serde_json::from_str(&text).unwrap();
            assert!(v.get(field).is_some(), "{path} {body:?}: {text}");
        }
    }
}

/// Installs the FireHOL level 1 preset through the UI API, returning what it did.
async fn install_firehol(c: &Core) -> Value {
    let r = ui(c, Method::POST, "/feed-presets/firehol-level1")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    r.json().await.unwrap()
}

/// Whether `feed` is in `block-common`.
async fn in_block_common(c: &Core, feed: &str) -> bool {
    get_json(c, "/bundles/block-common").await["feeds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["feed"] == feed)
}

#[tokio::test(flavor = "multi_thread")]
async fn presets_install_and_restore() {
    let c = core_with(None, None).await;
    let list = get_json(&c, "/feed-presets").await;
    assert_eq!(list.as_array().unwrap().len(), 10);
    let r = ui(&c, Method::POST, "/feed-presets/private-ipv4")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    wait_until("the preset's run", || async {
        open_keys(&c, "private-ipv4").len() == 7
    })
    .await;
    let b = get_json(&c, "/bundles/block-common").await;
    assert!(
        b["feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["feed"] == "private-ipv4")
    );
    // A lost file comes back on the next install; an existing one is left as edited.
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM manual_files WHERE feed_id = 'private-ipv4'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let r: Value = ui(&c, Method::POST, "/feed-presets/private-ipv4")
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        (
            r["created"].as_bool(),
            r["file_restored"].as_bool(),
            r["bundle_added"].as_bool()
        ),
        (Some(false), Some(true), Some(false))
    );
    assert_eq!(
        get_json(&c, "/feed-presets")
            .await
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["installed"] == true)
            .count(),
        1
    );
    // A provider preset: its provider and its feeds (each preset's files select just its own),
    // in the bundle; a deleted preset feed comes back on the next install.
    let r: Value = ui(&c, Method::POST, "/feed-presets/firehol-level1")
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["provider"], "firehol");
    assert_eq!(r["feeds"], json!(["firehol"]));
    // Issue 116: the provider's creation already put its feed in the bundle (a fixed-file
    // provider's feeds come with it); the install says so.
    assert_eq!(
        (r["created"].as_bool(), r["bundle_added"].as_bool()),
        (Some(true), Some(true)),
        "{r}"
    );
    // The preset names its feed (a provider feed is otherwise named after its file); the id
    // stays `<provider>-<file>`.
    assert_eq!(get_json(&c, "/feeds/firehol").await["name"], "FireHOL level 1");
    let b = get_json(&c, "/bundles/block-common").await;
    assert!(
        b["feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["feed"] == "firehol")
    );
    // Installed again unchanged: nothing added.
    let r = install_firehol(&c).await;
    assert_eq!(
        (r["created"].as_bool(), r["bundle_added"].as_bool()),
        (Some(false), Some(false)),
        "{r}"
    );
    let r = ui(&c, Method::DELETE, "/feeds/firehol")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    assert_eq!(st, StatusCode::OK, "{}", r.text().await.unwrap());
    let p = get_json(&c, "/feed-providers/firehol").await;
    assert_eq!(p["exclude"], json!(["response"]));
    let r: Value = ui(&c, Method::POST, "/feed-presets/firehol-level1")
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["feeds"], json!(["firehol"]), "{r}");
    assert_eq!(
        r["bundle_added"], true,
        "the restored feed joins the bundle again: {r}"
    );
    assert!(in_block_common(&c, "firehol").await);
    assert_eq!(
        get_json(&c, "/feed-providers/firehol").await["exclude"],
        json!([])
    );
    assert_eq!(
        get_json(&c, "/feeds/firehol").await["name"],
        "FireHOL level 1",
        "a restored preset feed is named too"
    );
    // Taken out of the bundle only (the feed stays): installing again puts it back, and says so.
    let mut b = get_json(&c, "/bundles/block-common").await;
    b["feeds"]
        .as_array_mut()
        .unwrap()
        .retain(|f| f["feed"] != "firehol");
    let r = ui(&c, Method::PUT, "/bundles/block-common")
        .json(&b)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    assert!(!in_block_common(&c, "firehol").await);
    let r = install_firehol(&c).await;
    assert_eq!(r["bundle_added"], true, "{r}");
    assert!(in_block_common(&c, "firehol").await);
    // Issue 74: an `http` provider of https://big.oisd.nl/ under OISD big's id is no install of
    // the (GitHub) preset: not shown installed, and installing it is refused like any other
    // module's provider with the id, leaving it and the bundle as they are.
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "oisd-big", "name": "OISD big", "module": "http", "enabled": false,
                      "config": {"url": "https://big.oisd.nl/"}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let installed = |presets: &Value, id: &str| {
        presets
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == id)
            .unwrap()["installed"]
            .clone()
    };
    assert_eq!(installed(&get_json(&c, "/feed-presets").await, "oisd-big"), false);
    let r = ui(&c, Method::POST, "/feed-presets/oisd-big")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert_eq!(get_json(&c, "/feed-providers/oisd-big").await["module"], "http");
    assert!(
        !get_json(&c, "/bundles/block-common").await["feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["feed"] == "oisd-big")
    );
    // Another module's provider with a preset's id isn't merged into: refused, saying what to
    // do (ids never change, so not "rename"), and the preset isn't installed.
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "adguard", "name": "Mine", "module": "http", "enabled": false,
                      "config": {"url": "https://lists.example/adguard.txt"}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let r = ui(&c, Method::POST, "/feed-presets/adguard-dns-filter")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let msg = r.json::<Value>().await.unwrap()["error"]["message"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        msg.contains("delete it first") && !msg.contains("rename"),
        "{msg}"
    );
    assert_eq!(
        installed(&get_json(&c, "/feed-presets").await, "adguard-dns-filter"),
        false
    );
    // A name the admin gave stays on the next install.
    let mut f = get_json(&c, "/feeds/firehol").await;
    f["name"] = json!("Mine");
    let r = ui(&c, Method::PUT, "/feeds/firehol")
        .json(&f)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    ui(&c, Method::POST, "/feed-presets/firehol-level1")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(get_json(&c, "/feeds/firehol").await["name"], "Mine");
}

/// #73: a provider with a preset's id and module that reads another source is the admin's, not
/// the preset: not shown installed, and installing the preset is refused (409) with nothing
/// changed (the provider, its exclusions, feeds, bundles). The same source in another spelling is
/// the preset, installed, and a reinstall brings back its files and keeps the admin's settings.
#[tokio::test(flavor = "multi_thread")]
async fn preset_install_refuses_a_provider_of_another_source() {
    let c = core_with(None, None).await;
    let installed = |presets: Value, id: &str| {
        presets
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == id)
            .unwrap()["installed"]
            .clone()
    };
    let snapshot = || async {
        (
            get_json(&c, "/feed-providers/oisd-big").await,
            get_json(&c, "/feeds").await,
            get_json(&c, "/bundles/block-common").await,
        )
    };
    let try_install = |id: &'static str| {
        let c = &c;
        async move {
            let r = ui(c, Method::POST, &format!("/feed-presets/{id}"))
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            let status = r.status();
            (status, r.json::<Value>().await.unwrap())
        }
    };
    // The admin's own GitHub provider named `oisd-big`, of an unrelated repository, excluding a
    // file the preset selects.
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "oisd-big", "name": "Mine", "module": "github", "enabled": false,
                      "config": {"owner": "someone", "repo": "lists"},
                      "files": [{"match": "mine.txt", "feed": {"format": "plain", "category": "mixed"}}],
                      "exclude": ["abp_big.txt"]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    for (config, why) in [
        (
            json!({"owner": "someone", "repo": "lists"}),
            "another owner and repository",
        ),
        (
            json!({"owner": "sjhgvr", "repo": "lists", "branch": "main"}),
            "another repository",
        ),
        (
            json!({"owner": "someone", "repo": "oisd", "branch": "main"}),
            "another owner",
        ),
        (
            json!({"owner": "sjhgvr", "repo": "oisd"}),
            "the default branch, not the explicit one the preset follows",
        ),
    ] {
        let mut p = get_json(&c, "/feed-providers/oisd-big").await;
        p["config"] = config;
        let r = ui(&c, Method::PUT, "/feed-providers/oisd-big")
            .json(&p)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{why}: {}", r.text().await.unwrap());
        assert_eq!(
            installed(get_json(&c, "/feed-presets").await, "oisd-big"),
            false,
            "{why}"
        );
        let before = snapshot().await;
        let (status, body) = try_install("oisd-big").await;
        assert_eq!(status, StatusCode::CONFLICT, "{why}: {body}");
        let msg = body["error"]["message"].as_str().unwrap();
        assert!(
            msg.contains("another source") && msg.contains("delete it first") && msg.contains("keep it"),
            "{why}: {msg}"
        );
        assert_eq!(
            snapshot().await,
            before,
            "{why}: a refused install changes nothing"
        );
    }
    // The preset's source in another spelling (GitHub names are case-insensitive) is the
    // preset, installed; a reinstall brings back its files and keeps the admin's name, files
    // entry and other exclusions.
    let mut p = get_json(&c, "/feed-providers/oisd-big").await;
    p["config"] = json!({"owner": "SJHGVR", "repo": "OISD", "branch": "main"});
    p["exclude"] = json!(["abp_big.txt", "other.txt"]);
    let r = ui(&c, Method::PUT, "/feed-providers/oisd-big")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    assert_eq!(installed(get_json(&c, "/feed-presets").await, "oisd-big"), true);
    let (status, body) = try_install("oisd-big").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["created"], false);
    let p = get_json(&c, "/feed-providers/oisd-big").await;
    assert_eq!(p["name"], "Mine");
    assert_eq!(p["exclude"], json!(["other.txt"]));
    let files: Vec<&str> = p["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["match"].as_str().unwrap())
        .collect();
    assert_eq!(files, ["mine.txt", "abp_big.txt"]);

    // http: another URL under the preset's provider id is refused; the same canonical URL (host
    // case, the scheme's default port spelled out) is the preset.
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "firehol", "name": "Mine", "module": "http", "enabled": false,
                      "config": {"url": "https://lists.example/firehol_level2.netset"}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    let feeds_before = get_json(&c, "/feeds").await;
    let bundle_before = get_json(&c, "/bundles/block-common").await;
    assert_eq!(
        installed(get_json(&c, "/feed-presets").await, "firehol-level1"),
        false
    );
    let (status, body) = try_install("firehol-level1").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(get_json(&c, "/feeds").await, feeds_before);
    assert_eq!(get_json(&c, "/bundles/block-common").await, bundle_before);
    let mut p = get_json(&c, "/feed-providers/firehol").await;
    p["config"] = json!({"url": "https://IPLISTS.firehol.org:443/files/firehol_level1.netset"});
    let r = ui(&c, Method::PUT, "/feed-providers/firehol")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    assert_eq!(
        installed(get_json(&c, "/feed-presets").await, "firehol-level1"),
        true
    );
    let (status, body) = try_install("firehol-level1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(get_json(&c, "/feed-providers/firehol").await["name"], "Mine");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_or_interrupted_run_leaves_no_partial_applied_set() {
    let c = core_with(None, None).await;
    create_feed(&c, json!({"id": "u", "name": "U", "provider": "manual", "format": "plain", "modes": {"dns": {"mode": "aggregate"}}})).await;
    assert_eq!(
        put_file(&c, "u", "a.example\nb.example\n", None).await.status(),
        StatusCode::OK
    );
    wait_until("the first run", || async {
        runs(&c, "u").await == 1 && !c.state.feeds.is_busy("u")
    })
    .await;
    let snapshot = || {
        common::feeds::stored(&c, "u")
            .iter()
            .map(|r| {
                format!(
                    "{}|{}|{}|{}|{}|{}",
                    r.key,
                    r.last_seen_run,
                    r.last_seen_at,
                    r.first_seen_at,
                    r.dropped_at.clone().unwrap_or_default(),
                    r.removed_run.unwrap_or(0)
                )
            })
            .collect::<Vec<_>>()
    };
    let before = snapshot();
    assert_eq!(before.len(), 2);
    // A run that refreshes the already-open `b.example` (aggregate), marks `a.example` dropped
    // and adds `c.example`, stopped after its segment is written and before its final
    // transaction: what a crash leaves.
    let blob = {
        let staging = c.state.data_dir.join("staging");
        let mut w = picket_core::modules::download::ctx::stage_sync_in(&staging, "u", 1 << 20).unwrap();
        w.write(b"b.example\nc.example\n").unwrap();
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
                picket_core::blobs::register(
                    &tx,
                    &b,
                    "manual_file",
                    size,
                    &picket_core::clock::host_now_ts(),
                )?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        b3
    };
    assert!(!c.state.feeds.is_busy("u"));
    let source_gen = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(picket_core::feeds::store::source_gen(db, "u")?))
        .await
        .unwrap();
    let guard = picket_core::feeds::JobGuard::new(c.state.clone(), "u");
    let mut job = picket_core::feeds::ingest::IngestJob::new(
        c.state.clone(),
        "u",
        picket_core::feeds::ingest::Work::Download(picket_core::feeds::ingest::DownloadInput {
            blob,
            version: "v2".into(),
            updated_at: Timestamp::now(),
            downloaded_at: Timestamp::now(),
            state: json!({}),
            source_gen,
        }),
        guard,
    );
    use picket_core::scheduler::HeavyJob;
    // Every step up to the final transaction: the run's segment is written and placed.
    while !job.applied() {
        assert_eq!(job.step().await.unwrap(), picket_core::scheduler::Step::More);
    }
    assert_eq!(
        snapshot(),
        before,
        "a run publishes nothing before its final transaction"
    );
    // A crash: nothing runs the job's guard; the next start forgets the open run.
    std::mem::forget(job);
    let n = picket_core::feeds::store::forget_open_runs(&c.state.db)
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(snapshot(), before, "exactly the last finished run's set");
    assert_eq!(runs(&c, "u").await, 1, "the interrupted run never got a row");
    assert_eq!(
        count(&c, "SELECT count(*) FROM feed_runs_open WHERE feed_id = ?1", "u").await,
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn status_schedule_and_backtest_endpoints() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 5);
    create_feed(
        &c,
        json!({"id": "st", "name": "St", "provider": "http", "provider_config": {"url": format!("https://{HOST}/st.txt")}, "format": "plain"}),
    )
    .await;
    wait_until("the first run", || async {
        runs(&c, "st").await >= 1 && !c.state.feeds.is_busy("st")
    })
    .await;
    let st = get_json(&c, "/feeds/st/status").await;
    assert_eq!(st["totals"]["dns"], 5);
    assert!(st["next_check"].is_string());
    assert_eq!(st["checks_24h"], 1);
    let all = get_json(&c, "/feed-status").await;
    assert!(all["items"].as_array().unwrap().iter().any(|f| f["feed"] == "st"));
    let sched = get_json(&c, "/feeds/st/schedule").await;
    assert_eq!(sched["kind"], "dynamic");
    // The backtest is per provider (feed-scheduling.md §6).
    let bt = get_json(&c, "/feed-providers/st/backtest?days=1").await;
    assert_eq!(bt.as_array().unwrap().len(), 4);
    let ps = get_json(&c, "/feed-providers/st/status").await;
    assert_eq!(
        (ps["trigger"].as_str(), ps["checks_24h"].as_i64()),
        (Some("dynamic"), Some(1)),
        "{ps}"
    );
    assert_eq!(ps["feeds"], json!(["st"]));
    assert!(ps["next_check"].is_string());
    let all = get_json(&c, "/feed-provider-status").await;
    assert!(
        all["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["provider"] == "st")
    );
    let pc = get_json(&c, "/feed-providers/st/checks").await;
    assert_eq!(pc["items"][0]["cause"], "first", "{pc}");
    let files = get_json(&c, "/feed-providers/st/listing").await;
    assert_eq!(files["prefixes"], json!([]));
    assert_eq!(files["next_cursor"], Value::Null);
    assert_eq!(files["listing"], Value::Null);
    let items = files["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{files}");
    assert_eq!(
        (
            items[0]["file"].as_str(),
            items[0]["selected"].as_bool(),
            items[0]["feed"].as_str(),
            &items[0]["no_feed"],
        ),
        (Some("response"), Some(true), Some("st"), &Value::Null),
        "{files}"
    );
    let entries = get_json(&c, "/feeds/st/entries?rule_type=dns&q=a3").await;
    assert_eq!(entries["items"].as_array().unwrap().len(), 1);
    let openapi = get_json(&c, "/openapi.json").await;
    assert!(openapi["paths"]["/api/ui/v1/feeds/{id}/file/lines"].is_object());
}

/// api.md §3 pagination: the feed and feed-provider status lists page in id order, the cursor
/// naming the last id returned, and the last page has none.
#[tokio::test(flavor = "multi_thread")]
async fn status_lists_page_in_id_order() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 2);
    for id in ["pc", "pa", "pb"] {
        create_feed(
            &c,
            json!({"id": id, "name": id, "provider": "http", "provider_config": {"url": format!("https://{HOST}/{id}.txt")}, "format": "plain"}),
        )
        .await;
    }
    for (list, field) in [("/feed-status", "feed"), ("/feed-provider-status", "provider")] {
        let ids = |page: &Value| -> Vec<String> {
            page["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i[field].as_str().unwrap().to_string())
                .collect()
        };
        // Every id on one page (the built-in feeds too), in order.
        let all = ids(&get_json(&c, &format!("{list}?limit=500")).await);
        assert!(all.is_sorted(), "{all:?}");
        assert!(
            ["pa", "pb", "pc"].iter().all(|id| all.iter().any(|x| x == id)),
            "{all:?}"
        );
        let mut seen = Vec::new();
        let mut path = format!("{list}?limit=2");
        let mut pages = 0;
        loop {
            let page = get_json(&c, &path).await;
            pages += 1;
            let got = ids(&page);
            assert!(got.len() <= 2, "{page}");
            seen.extend(got);
            match page["next_cursor"].as_str() {
                Some(cur) => path = format!("{list}?limit=2&cursor={cur}"),
                None => break,
            }
        }
        assert_eq!(seen, all, "{list}");
        assert_eq!(pages, all.len().div_ceil(2), "{list}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn retention_keeps_what_bundle_versions_need() {
    use picket_core::retention::RetentionHook;
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "r", "name": "R", "provider": "manual", "format": "plain"}),
    )
    .await;
    let v1: Value = put_file(&c, "r", "a.example\nb.example\n", None)
        .await
        .json()
        .await
        .unwrap();
    wait_until("run 1", || async {
        runs(&c, "r").await == 1 && !c.state.feeds.is_busy("r")
    })
    .await;
    let first_blob: String = newest_run(&c, "r").await["blob"].as_str().unwrap().to_string();
    assert_eq!(
        put_file(&c, "r", "b.example\nc.example\n", v1["version"].as_str())
            .await
            .status(),
        StatusCode::OK
    );
    wait_until("run 2", || async {
        runs(&c, "r").await == 2 && !c.state.feeds.is_busy("r")
    })
    .await;
    let run1: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT min(id) FROM feed_runs WHERE feed_id = 'r'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    // Everything is old now; a bundle version still records run 1.
    common::feeds::age_entries(&c, "r", "2020-01-01T00:00:00.000000Z").await;
    c.state
        .db
        .write(move |db| {
            db.execute_batch(
                "UPDATE feed_runs SET downloaded_at = '2020-01-01T00:00:00.000000Z', confirmed_at = '2020-01-01T00:00:00.000000Z' WHERE feed_id = 'r';
                 UPDATE blobs SET created_at = '2020-01-01T00:00:00.000000Z';",
            )?;
            db.execute(
                "INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash, definition_json, published_at, compiler, incarnation)
                 VALUES ('b', 'h', '{}', ?1, 'd', '', '2020-01-01T00:00:00.000000Z', 1, 0)",
                [format!("{{\"r\":{run1}}}")],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let hook = picket_core::feeds::retention::FeedRetention::of(&c.state);
    while hook
        .step(&picket_core::retention::RetentionCx::of(&c.state))
        .await
        .unwrap()
        == picket_core::scheduler::Step::More
    {}
    let closed = common::feeds::closed_entries(&c, "r");
    assert_eq!(closed, 1, "a.example is needed to replay run 1");
    assert_eq!(runs(&c, "r").await, 2, "run 1 is recorded by a bundle version");
    // Once no version records it, the closed entry, the run and its raw download go.
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM bundle_versions", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    while hook
        .step(&picket_core::retention::RetentionCx::of(&c.state))
        .await
        .unwrap()
        == picket_core::scheduler::Step::More
    {}
    assert_eq!(common::feeds::closed_entries(&c, "r"), 0);
    assert_eq!(
        runs(&c, "r").await,
        1,
        "the newest (and latest applied) run stays"
    );
    assert_eq!(open_keys(&c, "r").len(), 2, "open entries never age out");
    let b = first_blob.clone();
    let left: i64 = c
        .state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM blobs WHERE blake3 = ?1",
                [b],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(left, 0, "a raw download nothing names goes");
    assert!(!picket_core::blobs::has_text(&c.state.data_dir, &first_blob));
    // The current file's blob stays (manual_files names it).
    assert!(
        get_json(&c, "/feeds/r/file").await["content"]
            .as_str()
            .unwrap()
            .contains("c.example")
    );
}

/// A feed keeps the download its entries were read from and the two newest earlier ones
/// (`retention.raw_downloads_previous`), each as a gzip file; an earlier one only while its run
/// is inside `retention.short_term` or a bundle version records it
/// (docs/decisions/0003-feed-storage.md, Raw downloads).
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_keeps_its_head_download_and_the_newest_earlier_ones() {
    use picket_core::retention::RetentionHook;
    let c = core_with(None, Some(json!({"retention": {"short_term": "1h"}}))).await;
    create_feed(
        &c,
        json!({"id": "k", "name": "K", "provider": "manual", "format": "plain"}),
    )
    .await;
    let mut version: Option<String> = None;
    let mut blobs: Vec<String> = Vec::new();
    for n in 1..=5 {
        let saved: Value = put_file(&c, "k", &format!("a{n}.example\n"), version.as_deref())
            .await
            .json()
            .await
            .unwrap();
        version = saved["version"].as_str().map(str::to_string);
        wait_until("the save's run", || async {
            runs(&c, "k").await == n && !c.state.feeds.is_busy("k")
        })
        .await;
        blobs.push(newest_run(&c, "k").await["blob"].as_str().unwrap().to_string());
    }
    let dir = c.state.data_dir.clone();
    let kept = || async {
        let mut out = Vec::new();
        for b in &blobs {
            let row = sql_i64(&c, &format!("SELECT count(*) FROM blobs WHERE blake3 = '{b}'")).await == 1;
            assert_eq!(row, picket_core::blobs::has_text(&dir, b), "{b}");
            out.push(row);
        }
        out
    };
    let pass = || async {
        let hook = picket_core::feeds::retention::FeedRetention::of(&c.state);
        while hook
            .step(&picket_core::retention::RetentionCx::of(&c.state))
            .await
            .unwrap()
            == picket_core::scheduler::Step::More
        {}
    };
    assert_eq!(kept().await, [true; 5]);
    // A feed file is stored gzip, under its text's hash.
    assert!(picket_core::blobs::gz_path(&dir, &blobs[4]).unwrap().exists());
    assert!(!picket_core::blobs::path(&dir, &blobs[4]).unwrap().exists());

    pass().await;
    assert_eq!(
        kept().await,
        [false, false, true, true, true],
        "the head's and two before it"
    );
    assert_eq!(runs(&c, "k").await, 5);
    assert_eq!(
        sql_i64(
            &c,
            "SELECT count(*) FROM feed_runs WHERE feed_id = 'k' AND blob IS NULL"
        )
        .await,
        2
    );

    // The runs leave the window; a bundle version records the fourth.
    let fourth = sql_i64(
        &c,
        "SELECT id FROM feed_runs WHERE feed_id = 'k' ORDER BY id LIMIT 1 OFFSET 3",
    )
    .await;
    let old = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(2)));
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE feed_runs SET downloaded_at = ?1, confirmed_at = ?1, updated_at = ?1 WHERE feed_id = 'k'",
                [&old],
            )?;
            db.execute(
                "INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash, definition_json, published_at, compiler, incarnation)
                 VALUES ('b', 'h', '{}', ?1, 'd', '', ?2, 1, 0)",
                [format!("{{\"k\":{fourth}}}"), old.clone()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    pass().await;
    assert_eq!(kept().await, [false, false, false, true, true]);
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM bundle_versions", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    pass().await;
    assert_eq!(
        kept().await,
        [false, false, false, false, true],
        "the head's stays whatever its age"
    );
    assert_eq!(
        runs(&c, "k").await,
        1,
        "expired unrecorded runs age out with short_term, keeping the head run"
    );
    // The file reads back, and the feed re-ingests from it.
    assert_eq!(get_json(&c, "/feeds/k/file").await["content"], "a5.example\n");
    update_feed(
        &c,
        "k",
        json!({"name": "K", "provider": "manual", "format": "plain", "format_options": {"domains_as": "subdomains"}}),
    )
    .await;
    wait_until("the re-ingest", || async {
        runs(&c, "k").await == 2 && !c.state.feeds.is_busy("k")
    })
    .await;
    let last = newest_run(&c, "k").await;
    assert_eq!(
        (&last["status"], &last["kind"]),
        (&json!("accepted"), &json!("reingest"))
    );
    assert_eq!(open_keys(&c, "k").len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_newer_run_within_the_held_runs_limit_confirms_it() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(
        &c,
        json!({"id": "nh", "name": "NH", "provider": "http", "provider_config": {"url": format!("https://{HOST}/nh.txt")},
               "format": "plain", "update_gates": {"max_change_ratio": 0.1, "min_change_allowance": 5, "confirm_after": "1h"}}),
    )
    .await;
    wait_until("the first run", || async {
        runs(&c, "nh").await >= 1 && !c.state.feeds.is_busy("nh")
    })
    .await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "nh").await;
    let first_held = newest_run(&c, "nh").await;
    assert_eq!(first_held["status"], "held");
    // Before confirm_after, a run close to the held one is held in its place (the hold goes on).
    *body.lock().unwrap() = format!("{}{}", names("b", 49), names("c", 1));
    check_now(&c, "nh").await;
    let second_held = newest_run(&c, "nh").await;
    assert_eq!(second_held["status"], "held", "{second_held}");
    let old = get_json(&c, &format!("/feeds/nh/runs/{}", first_held["id"])).await;
    assert_eq!(old["run"]["status"], "rejected");
    // After confirm_after (since the hold began), the next run within the held run's limit is
    // applied: the source confirmed the big change.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_state SET held_since = '2020-01-01T00:00:00.000000Z' WHERE feed_id = 'nh'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    *body.lock().unwrap() = format!("{}{}", names("b", 48), names("c", 2));
    check_now(&c, "nh").await;
    let r = newest_run(&c, "nh").await;
    assert_eq!(r["status"], "accepted", "{r}");
    assert_eq!(open_keys(&c, "nh").len(), 50);
    assert!(open_keys(&c, "nh").iter().all(|k| !k.contains(":example.a")));
    assert_eq!(alert_state(&c, "feed_held:nh").await.as_deref(), Some("resolved"));
}

// ---------------------------------------------------------------------------------------------
// Issue 76: a GitHub preset's feeds join its bundle once its provider lists them

async fn sql_i64(c: &Core, sql: &str) -> i64 {
    let s = sql.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&s, [], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

/// The feeds of `provider` in `block-common`.
async fn bundled(c: &Core, provider: &str) -> Vec<String> {
    let v = get_json(c, "/bundles/block-common").await;
    let ids: Vec<String> = v["feeds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["feed"].as_str().map(str::to_string))
        .collect();
    let mut out = Vec::new();
    for id in ids {
        let f = get_json(c, &format!("/feeds/{id}")).await;
        if f["provider"] == provider {
            out.push(id);
        }
    }
    out.sort();
    out
}

/// The preset's pending install as `GET feed-presets` shows it (null when complete).
async fn preset_pending(c: &Core, preset: &str) -> Value {
    get_json(c, "/feed-presets")
        .await
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == preset)
        .unwrap()
        .get("pending")
        .cloned()
        .unwrap_or(Value::Null)
}

async fn install_preset(c: &Core, preset: &str) -> (StatusCode, Value) {
    let r = ui(c, Method::POST, &format!("/feed-presets/{preset}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    (st, r.json().await.unwrap())
}

/// The provider's feeds, sorted.
fn provider_feed_ids(c: &Core, provider: &str) -> Vec<String> {
    let mut v: Vec<String> = c
        .state
        .feeds
        .provider_feeds(provider)
        .into_iter()
        .map(|f| f.id)
        .collect();
    v.sort();
    v
}

/// Deletes a provider's feeds, then the provider.
async fn delete_provider(c: &Core, provider: &str) {
    for f in provider_feed_ids(c, provider) {
        let r = ui(c, Method::DELETE, &format!("/feeds/{f}"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{f}: {}", r.text().await.unwrap());
    }
    let r = ui(c, Method::DELETE, &format!("/feed-providers/{provider}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{provider}: {}", r.text().await.unwrap());
}

/// Stops `c` and starts a core on a copy of its data directory, fetching through `srv`.
async fn restarted_with(c: Core, srv: &TestServer) -> Core {
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let stop = tokio_util::sync::CancellationToken::new();
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        feed_http: picket_download::testkit::http_options(srv),
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    let (state, info) = picket_core::run::start_with(dir.path(), stop.clone(), opts)
        .await
        .unwrap();
    let session = common::new_session(&state);
    Core {
        dir,
        init,
        state,
        info,
        stop,
        session,
    }
}

const PRESET_FILES: &[(&str, &str)] = &[
    ("adblock/other.txt", "||other.example^\n"),
    ("abp_big.txt", "||big.example^\n"),
    ("Filters/filter.txt", "||filter.example^\n"),
];

/// A fresh OISD big install while GitHub is down waits (nothing reported as done), survives a
/// failed listing, repeated installs and a restart, and completes with the next listing: just
/// the preset's feed in `block-common`, not announced for review. A file the admin selects
/// later stays out of the bundle; a feed the admin takes out stays out until the preset is
/// installed again, which also names a feed still on its default name and keeps the admin's.
#[tokio::test(flavor = "multi_thread")]
async fn a_github_preset_joins_its_bundle_once_listed() {
    let (srv, repo) = common::github::fake().await;
    {
        let mut r = repo.lock().unwrap();
        r.set(1, PRESET_FILES);
        r.down = true;
    }
    let c = core_with(Some(&srv), None).await;
    let (st, v) = install_preset(&c, "oisd-big").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["feeds"], json!([]), "{v}");
    assert_eq!(v["bundle_added"], false, "{v}");
    let waiting = json!({"bundle": "block-common", "files": ["abp_big.txt"], "state": "waiting"});
    assert_eq!(v["pending"], waiting, "{v}");
    assert_eq!(preset_pending(&c, "oisd-big").await, waiting);
    // The first listing fails; the intent stays.
    wait_until("the failed first check", || async {
        sql_i64(
            &c,
            "SELECT count(*) FROM feed_provider_state WHERE provider_id = 'oisd-big' AND failing_since IS NOT NULL",
        )
        .await
            == 1
            && !c.state.feeds.is_checking("oisd-big")
    })
    .await;
    // Installing again changes nothing: still one intent, waiting.
    let (st, v) = install_preset(&c, "oisd-big").await;
    assert_eq!((st, v["pending"].clone()), (StatusCode::OK, waiting.clone()));
    assert_eq!(sql_i64(&c, "SELECT count(*) FROM preset_pending").await, 1);
    assert!(provider_feed_ids(&c, "oisd-big").is_empty());
    // A restart, with GitHub back: the next listing adds the feeds and puts them in the bundle.
    repo.lock().unwrap().down = false;
    let c = restarted_with(c, &srv).await;
    assert_eq!(preset_pending(&c, "oisd-big").await, waiting);
    common::feeds::check_provider(&c, "oisd-big").await;
    wait_until("the listing's feeds", || async {
        provider_feed_ids(&c, "oisd-big").len() == 1 && !c.state.feeds.is_checking("oisd-big")
    })
    .await;
    let feeds = provider_feed_ids(&c, "oisd-big");
    assert_eq!(feeds, ["oisd-big-abp-big"]);
    assert_eq!(bundled(&c, "oisd-big").await, feeds);
    let mut feed = get_json(&c, "/feeds/oisd-big-abp-big").await;
    assert_eq!(feed["name"], "OISD big", "named by the preset");
    assert_eq!(preset_pending(&c, "oisd-big").await, Value::Null);
    assert_eq!(sql_i64(&c, "SELECT count(*) FROM preset_pending").await, 0);
    for f in &feeds {
        assert_eq!(
            sql_i64(
                &c,
                &format!("SELECT added_pending FROM feed_state WHERE feed_id = '{f}'")
            )
            .await,
            0,
            "{f}: in its bundle, nothing to review"
        );
    }
    // The admin selects another file of the repository: its feed is theirs to review.
    let mut p = get_json(&c, "/feed-providers/oisd-big").await;
    p["files"]
        .as_array_mut()
        .unwrap()
        .push(json!({"match": "adblock/other.txt", "feed": {"format": "adblock", "category": "mixed"}}));
    let r = ui(&c, Method::PUT, "/feed-providers/oisd-big")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    wait_until("the new file's feed", || async {
        provider_feed_ids(&c, "oisd-big").len() == 2 && !c.state.feeds.is_checking("oisd-big")
    })
    .await;
    assert_eq!(
        bundled(&c, "oisd-big").await,
        feeds,
        "the new file's feed isn't bundled"
    );
    // The admin takes the preset's feed out of the bundle: it stays out through later listings.
    let mut b = get_json(&c, "/bundles/block-common").await;
    b["feeds"]
        .as_array_mut()
        .unwrap()
        .retain(|f| f["feed"] != feeds[0].as_str());
    let r = ui(&c, Method::PUT, "/bundles/block-common")
        .json(&b)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    repo.lock().unwrap().set(2, PRESET_FILES);
    common::feeds::check_provider(&c, "oisd-big").await;
    wait_until("the next check", || async {
        sql_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'oisd-big' AND ok = 1",
        )
        .await
            >= 2
            && !c.state.feeds.is_checking("oisd-big")
    })
    .await;
    assert!(bundled(&c, "oisd-big").await.is_empty());
    // Installing the preset again asks again: the feed is back, done at once. A feed on its
    // default name (its file's) takes the preset's.
    let mut rename = async |name: &str| {
        feed["name"] = json!(name);
        let r = ui(&c, Method::PUT, "/feeds/oisd-big-abp-big")
            .json(&feed)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    };
    rename("abp_big.txt").await;
    let (st, v) = install_preset(&c, "oisd-big").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["bundle_added"], true, "{v}");
    assert!(v.get("pending").is_none(), "{v}");
    assert_eq!(bundled(&c, "oisd-big").await, feeds);
    assert_eq!(get_json(&c, "/feeds/oisd-big-abp-big").await["name"], "OISD big");
    rename("Mine").await;
    let (st, v) = install_preset(&c, "oisd-big").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(get_json(&c, "/feeds/oisd-big-abp-big").await["name"], "Mine");
}

/// The first check of a newly installed provider has run and ended (its state row, dropped with
/// any earlier provider of that id, has a `last_check`), so nothing else starts within
/// `min_interval` and "Check now" runs at once.
async fn install_check_done(c: &Core, provider: &str) -> bool {
    let s = get_json(c, &format!("/feed-providers/{provider}/status")).await;
    !s["last_check"].is_null() && s["checking"] == false
}

/// OISD big and the AdGuard DNS filter, installed while GitHub answers, join the bundle with
/// their first listing (discovery racing the install either way). An intent stops, saying why,
/// when the provider's source changes or the bundle goes before the listing, and attaches
/// nothing then; deleting the provider drops it.
#[tokio::test(flavor = "multi_thread")]
async fn github_presets_complete_or_say_why_not() {
    let (srv, repo) = common::github::fake().await;
    repo.lock().unwrap().set(1, PRESET_FILES);
    let c = core_with(Some(&srv), None).await;
    for (preset, provider, file) in [
        ("oisd-big", "oisd-big", "abp_big.txt"),
        ("adguard-dns-filter", "adguard", "Filters/filter.txt"),
    ] {
        let (st, v) = install_preset(&c, preset).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["provider"], provider, "{v}");
        // Done at once (a listing already stored) or waiting for this file.
        if let Some(p) = v.get("pending") {
            assert_eq!(p["files"], json!([file]), "{v}");
        }
        wait_until("the preset's feed in its bundle", || async {
            bundled(&c, provider).await.len() == 1
        })
        .await;
        wait_until("the intent done", || async {
            preset_pending(&c, preset).await.is_null()
        })
        .await;
        // The runtime loads the feed after the transaction that stored it with its bundle.
        wait_until("the runtime's feed", || async {
            bundled(&c, provider).await == provider_feed_ids(&c, provider)
        })
        .await;
    }
    // A new install whose provider points elsewhere before it lists: nothing attached.
    for p in ["oisd-big", "adguard"] {
        delete_provider(&c, p).await;
    }
    assert_eq!(sql_i64(&c, "SELECT count(*) FROM preset_pending").await, 0);
    repo.lock().unwrap().down = true;
    let (st, v) = install_preset(&c, "adguard-dns-filter").await;
    assert_eq!(
        (st, v["pending"]["state"].clone()),
        (StatusCode::OK, json!("waiting")),
        "{v}"
    );
    let mut p = get_json(&c, "/feed-providers/adguard").await;
    p["config"] = json!({"owner": "someone", "repo": "else"});
    let r = ui(&c, Method::PUT, "/feed-providers/adguard")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    repo.lock().unwrap().down = false;
    // The install started a check while the repository was down: a check asked for now would
    // only queue behind it, and then wait out `min_interval` after it.
    wait_until("the install's check", || install_check_done(&c, "adguard")).await;
    common::feeds::check_provider(&c, "adguard").await;
    wait_until("the other source's feed", || async {
        provider_feed_ids(&c, "adguard").len() == 1 && !c.state.feeds.is_checking("adguard")
    })
    .await;
    assert!(bundled(&c, "adguard").await.is_empty());
    assert_eq!(
        preset_pending(&c, "adguard-dns-filter").await["state"],
        "source_changed"
    );
    // The bundle gone before the listing (a stand-in bundle, deleted): nothing attached.
    repo.lock().unwrap().down = true;
    let (st, v) = install_preset(&c, "oisd-big").await;
    assert_eq!(
        (st, v["pending"]["state"].clone()),
        (StatusCode::OK, json!("waiting")),
        "{v}"
    );
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE preset_pending SET bundle_id = 'gone' WHERE provider_id = 'oisd-big'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    repo.lock().unwrap().down = false;
    // The install started a check while the repository was down: a check asked for now would
    // only queue behind it, and then wait out `min_interval` after it.
    wait_until("the install's check", || install_check_done(&c, "oisd-big")).await;
    common::feeds::check_provider(&c, "oisd-big").await;
    wait_until("the listing's feed", || async {
        provider_feed_ids(&c, "oisd-big").len() == 1 && !c.state.feeds.is_checking("oisd-big")
    })
    .await;
    assert!(bundled(&c, "oisd-big").await.is_empty());
    assert_eq!(
        preset_pending(&c, "oisd-big").await,
        json!({"bundle": "gone", "files": ["abp_big.txt"], "state": "bundle_missing"})
    );
    // Deleting the provider drops its intent.
    delete_provider(&c, "oisd-big").await;
    assert_eq!(preset_pending(&c, "oisd-big").await, Value::Null);
    // The bundle deleted, and one made again with its id, before the listing: the intent ends
    // with the deletion, so nothing joins the new bundle.
    let bundle = |id: &str| json!({"id": id, "name": "Stand-in", "purpose": "block", "feeds": []});
    let r = ui(&c, Method::POST, "/bundles")
        .json(&bundle("standin"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    repo.lock().unwrap().down = true;
    let (st, v) = install_preset(&c, "oisd-big").await;
    assert_eq!(
        (st, v["pending"]["state"].clone()),
        (StatusCode::OK, json!("waiting")),
        "{v}"
    );
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE preset_pending SET bundle_id = 'standin' WHERE provider_id = 'oisd-big'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let r = ui(&c, Method::DELETE, "/bundles/standin")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(preset_pending(&c, "oisd-big").await["state"], "bundle_missing");
    let r = ui(&c, Method::POST, "/bundles")
        .json(&bundle("standin"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    repo.lock().unwrap().down = false;
    // The install started a check while the repository was down: a check asked for now would
    // only queue behind it, and then wait out `min_interval` after it.
    wait_until("the install's check", || install_check_done(&c, "oisd-big")).await;
    common::feeds::check_provider(&c, "oisd-big").await;
    wait_until("the listing's feed", || async {
        provider_feed_ids(&c, "oisd-big").len() == 1 && !c.state.feeds.is_checking("oisd-big")
    })
    .await;
    assert_eq!(get_json(&c, "/bundles/standin").await["feeds"], json!([]));
    assert_eq!(preset_pending(&c, "oisd-big").await["state"], "bundle_missing");
}

/// Signatures that Picket keeps for the sensor alone, with no entry of their own for the other gates
/// to count, are held or refused by their own number.
#[tokio::test(flavor = "multi_thread")]
async fn a_signature_list_that_changes_or_shrinks_too_much_is_not_applied() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let signatures = |sids: std::ops::Range<u32>| -> String {
        sids.map(|sid| {
            format!("alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:\"scan {sid}\"; sid:{sid}; rev:1;)\n")
        })
        .collect()
    };
    *body.lock().unwrap() = signatures(1..301);
    create_feed(
        &c,
        json!({
            "id": "ids",
            "name": "IDS",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/ids.rules")},
            "format": "suricata"
        }),
    )
    .await;
    wait_until("the first run", || async {
        runs(&c, "ids").await >= 1 && !c.state.feeds.is_busy("ids")
    })
    .await;
    assert_eq!(newest_run(&c, "ids").await["status"], "accepted");
    let kept = async || {
        c.state
            .db
            .read(|db| {
                Ok::<i64, anyhow::Error>(db.query_row(
                    "SELECT count(*) FROM feed_suricata_signatures WHERE feed_id = 'ids'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap()
    };
    assert_eq!(kept().await, 300);
    // 300 signatures: at most 150 changes, and less than 99 % gone.
    for (list, status, gate, left) in [
        (0..0, "rejected", "entries", 300),
        (1000..1300, "held", "change_ratio", 300),
        (1..4, "rejected", "drop", 300),
        (1..152, "accepted", "", 151),
    ] {
        *body.lock().unwrap() = format!("# Signatures\n{}", signatures(list.clone()));
        check_now(&c, "ids").await;
        let run = newest_run(&c, "ids").await;
        assert_eq!(run["status"], status, "{list:?}: {run}");
        assert_eq!(run["gate"].as_str().unwrap_or_default(), gate, "{run}");
        assert_eq!(kept().await, left, "{list:?}");
    }
}

/// Streaming `Collapse -> Join` must never bypass `min_entries`/`max_entries` before joining:
/// empty comment-only downloads, duplicate-collapsed lists below `min_entries`, and downloads
/// exceeding `max_entries` reject before reading the head or mutating `params_json.replay_from`,
/// leaving `staging/` completely empty.
#[tokio::test(flavor = "multi_thread")]
async fn streaming_ingest_entry_gates_preserve_params_and_leave_staging_clean() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    // 1. Seed a populated replace-mode feed (default min_entries = 1) using the streaming path.
    *body.lock().unwrap() = names("s", 30);
    create_feed(
        &c,
        json!({
            "id": "sg",
            "name": "SG",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/sg.txt")},
            "format": "plain",
            "update_gates": {"min_entries": 1, "max_entries": 50}
        }),
    )
    .await;
    wait_until("initial streaming run", || async {
        runs(&c, "sg").await >= 1 && !c.state.feeds.is_busy("sg")
    })
    .await;
    assert_eq!(open_keys(&c, "sg").len(), 30);

    // 1b. Change format settings so an accepted run seeds a non-null `replay_from`; then an early
    //     `listing()` call on a subsequently rejected run would observably inherit it.
    let runs_before = runs(&c, "sg").await;
    update_feed(
        &c,
        "sg",
        json!({
            "name": "SG",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/sg.txt")},
            "format": "plain",
            "format_options": {"strict_hostnames": true},
            "update_gates": {"min_entries": 1, "max_entries": 50}
        }),
    )
    .await;
    let generation = *c.state.config.subscribe().borrow();
    wait_until("strict_hostnames edit seen", || async {
        c.state.feeds.config_seen().get() >= generation && !c.state.feeds.is_busy("sg")
    })
    .await;
    if runs(&c, "sg").await == runs_before {
        *body.lock().unwrap() = names("s", 31);
        check_now(&c, "sg").await;
    }
    let expected_open = open_keys(&c, "sg").len();
    assert!(expected_open >= 30);
    let seeded_params: Value = {
        let raw: String = c
            .state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT params_json FROM feed_runs WHERE feed_id = 'sg' ORDER BY id DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )?)
            })
            .await
            .unwrap();
        serde_json::from_str(&raw).unwrap()
    };
    assert!(
        seeded_params.get("replay_from").is_some_and(Value::is_u64),
        "expected accepted run after strict_hostnames change to carry non-null replay_from: {seeded_params}"
    );

    // 2. Comment-only empty download: must reject with gate="entries" without touching open entries
    //    or inheriting `replay_from` via an early pre-gate `listing()` call.
    *body.lock().unwrap() = "# comment only\n# empty\n".into();
    check_now(&c, "sg").await;
    let r = newest_run(&c, "sg").await;
    assert_eq!(
        (r["status"].as_str(), r["gate"].as_str()),
        (Some("rejected"), Some("entries")),
        "{r}"
    );
    let params_json: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT params_json FROM feed_runs WHERE feed_id = 'sg' ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )?)
        })
        .await
        .unwrap();
    let params: Value = serde_json::from_str(&params_json).unwrap();
    assert!(
        params.get("replay_from").is_none_or(Value::is_null),
        "rejected run must not mutate replay_from via pre-gate listing(): {params}"
    );
    assert_eq!(open_keys(&c, "sg").len(), expected_open);

    // 3. Exceeding max_entries rejects cleanly before join.
    *body.lock().unwrap() = names("big", 60);
    check_now(&c, "sg").await;
    let r = newest_run(&c, "sg").await;
    assert_eq!(
        (r["status"].as_str(), r["gate"].as_str()),
        (Some("rejected"), Some("entries")),
        "{r}"
    );
    assert_eq!(open_keys(&c, "sg").len(), expected_open);

    // 4. min_entries > 1 with duplicate lines collapsing below min_entries rejects cleanly.
    update_feed(
        &c,
        "sg",
        json!({
            "name": "SG",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/sg.txt")},
            "format": "plain",
            "format_options": {"strict_hostnames": true},
            "update_gates": {"min_entries": 10, "max_entries": 50}
        }),
    )
    .await;
    wait_until("re-gate settled", || async {
        newest_run(&c, "sg").await["resolution"]["by"] == "settings_changed" && !c.state.feeds.is_busy("sg")
    })
    .await;
    *body.lock().unwrap() = "dup.example\n".repeat(25);
    check_now(&c, "sg").await;
    let r = newest_run(&c, "sg").await;
    assert_eq!(
        (r["status"].as_str(), r["gate"].as_str()),
        (Some("rejected"), Some("entries")),
        "{r}"
    );
    assert_eq!(open_keys(&c, "sg").len(), expected_open);

    // 5. Staging directory must have zero leftover temp files.
    let leftover: Vec<_> = std::fs::read_dir(c.dir.path().join("staging"))
        .unwrap()
        .flatten()
        .collect();
    assert!(leftover.is_empty(), "leftover staging files: {leftover:?}");
}

/// Active counts by match kind and original signatures come from active storage, literal and
/// defanged search works across ordinary entries and Suricata originals, and long-retention daily
/// summaries outlive short `feed_runs` pruning.
#[tokio::test(flavor = "multi_thread")]
async fn daily_summaries_active_counts_and_defanged_search() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({
            "id": "mix",
            "name": "Mix",
            "format": "adblock",
            "modes": {
                "dns": {"mode": "replace"},
                "ip": {"mode": "replace"},
                "browser": {"mode": "replace"}
            }
        }),
    )
    .await;
    let content = "||sub.bad.example^\n|exact.bad.example^\n||*wild*.example^\n/rx[0-9]+\\.example/\n||rw.bad.example^$dnsrewrite=192.0.2.99\n@@||allow.bad.example^\n||198.51.100.7^\nexample.com##.ad\n";
    let r = ui(&c, Method::PUT, "/feeds/mix/file")
        .header("content-type", "text/plain")
        .body(content)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    wait_until("mix feed ingested", || async {
        runs(&c, "mix").await >= 1 && !c.state.feeds.is_busy("mix")
    })
    .await;

    let st = get_json(&c, "/feeds/mix/status").await;
    assert_eq!(st["active_by_kind"]["dns_subdomains"], 1, "{st}");
    assert_eq!(st["active_by_kind"]["dns_exact"], 1, "{st}");
    assert_eq!(st["active_by_kind"]["dns_pattern"], 1, "{st}");
    assert_eq!(st["active_by_kind"]["dns_regex"], 1, "{st}");
    assert_eq!(st["active_by_kind"]["dns_rewrite"], 1, "{st}");
    assert_eq!(st["active_by_kind"]["dns_exception"], 1, "{st}");
    assert_eq!(st["active_by_kind"]["ip_literal"], 1, "{st}");
    assert_eq!(st["active_by_kind"]["browser_cosmetic"], 1, "{st}");
    assert_eq!(st["totals"]["browser"], 1, "{st}");

    // Defanged search matches literal stored entries and returns effect/source/permanent_allow_eligible.
    let res = get_json(&c, "/feeds/mix/entries?q=sub[.]bad[.]example").await;
    let items = res["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{res}");
    assert_eq!(items[0]["raw"], "||sub.bad.example^");
    assert_eq!(items[0]["effect"], "block");
    assert_eq!(items[0]["source"], "manual");
    assert_eq!(items[0]["permanent_allow_eligible"], true);
    assert_eq!(items[0]["permanent_allow_name"], "sub.bad.example");

    let rw = get_json(&c, "/feeds/mix/entries?q=rw[.]bad[.]example").await;
    assert_eq!(rw["items"][0]["effect"], "rewrite", "{rw}");
    assert_eq!(rw["items"][0]["permanent_allow_eligible"], false, "{rw}");
    assert!(rw["items"][0].get("permanent_allow_name").is_none(), "{rw}");

    // Server-side precondition check on POST /feeds/{id}/file/lines rejects stale bundle reach
    // with 409 and rejects mismatched rule actions with 422.
    let stale_reach = ui(
        &c,
        Method::POST,
        "/feeds/mix/file/lines?expect_action=allow&expect_rule_type=dns&expect_bundles=nonexistent-bundle",
    )
    .header("content-type", "application/json")
    .body(r#"{"lines":["@@||sub.bad.example^"]}"#)
    .send()
    .await
    .unwrap();
    assert_eq!(
        stale_reach.status(),
        StatusCode::CONFLICT,
        "stale expect_bundles must return 409: {}",
        stale_reach.text().await.unwrap()
    );
    let wrong_action = ui(
        &c,
        Method::POST,
        "/feeds/mix/file/lines?expect_action=allow&expect_rule_type=dns&expect_bundles=&expect_profiles=",
    )
    .header("content-type", "application/json")
    .body(r#"{"lines":["||not-an-allow.example^"]}"#)
    .send()
    .await
    .unwrap();
    assert_eq!(
        wrong_action.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "non-allow rule for expect_action=allow must return 422: {}",
        wrong_action.text().await.unwrap()
    );

    // A line the feed would not read as a rule is refused, not stored for nothing.
    let mix = get_json(&c, "/feeds/mix/resolved").await["stored"].clone();
    let mut ignoring = mix.clone();
    ignoring["format_options"]["bare_ips"] = json!("ignore");
    update_feed(&c, "mix", ignoring).await;
    let ignored = ui(
        &c,
        Method::POST,
        "/feeds/mix/file/lines?expect_action=block&expect_rule_type=ip",
    )
    .header("content-type", "application/json")
    .body(r#"{"lines":["77.83.39.188"]}"#)
    .send()
    .await
    .unwrap();
    assert_eq!(ignored.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(ignored.text().await.unwrap().contains("BareIp"));
    update_feed(&c, "mix", mix).await;

    let exc = get_json(&c, "/feeds/mix/entries?q=allow[.]bad[.]example").await;
    assert_eq!(exc["items"][0]["effect"], "allow", "{exc}");

    // Daily summaries are populated and survive pruning of short-retention `feed_runs`.
    let sum = get_json(&c, "/feeds/mix/summaries").await;
    let sum_items = sum.as_array().unwrap();
    assert_eq!(sum_items.len(), 1, "{sum}");
    assert!(sum_items[0]["applied_runs"].as_u64().unwrap() >= 1);
    let all_sum = get_json(&c, "/feed-summaries?feed_id=mix").await;
    assert_eq!(all_sum.as_array().unwrap().len(), 1, "{all_sum}");

    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM feed_runs WHERE feed_id = 'mix'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let sum_after = get_json(&c, "/feeds/mix/summaries").await;
    assert_eq!(
        sum_after.as_array().unwrap().len(),
        1,
        "daily summaries remain independent of pruned feed_runs"
    );
    let st_after = get_json(&c, "/feeds/mix/status").await;
    assert_eq!(
        st_after["active_by_kind"]["dns_regex"], 1,
        "active counts come from feed_store even after feed_runs pruning"
    );

    // Suricata feed: original signatures are counted separately from extracted records and browsable
    // with `rule_type=suricata` including defanged query search.
    create_feed(
        &c,
        json!({
            "id": "et",
            "name": "ET",
            "format": "suricata",
            "category": "security"
        }),
    )
    .await;
    let sig = "alert dns any any -> any any (msg:\"ET C2\"; dns.query; content:\"c2.evil.example\"; bsize:15; sid:2001; rev:1;)\n\
               alert http any any -> any any (msg:\"ET HTTP\"; http.uri; content:\"/gate\"; sid:2002; rev:1;)\n";
    let r = ui(&c, Method::PUT, "/feeds/et/file")
        .header("content-type", "text/plain")
        .body(sig)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    wait_until("et feed ingested", || async {
        runs(&c, "et").await >= 1 && !c.state.feeds.is_busy("et")
    })
    .await;

    let et_st = get_json(&c, "/feeds/et/status").await;
    assert_eq!(et_st["totals"]["dns"], 1, "only 1 DNS rule extracted: {et_st}");
    assert_eq!(
        et_st["original_signatures"], 2,
        "both original Suricata signatures tracked separately: {et_st}"
    );
    let sig_entries = get_json(&c, "/feeds/et/entries?rule_type=suricata&q=c2[.]evil[.]example").await;
    let sig_items = sig_entries["items"].as_array().unwrap();
    assert_eq!(sig_items.len(), 1, "{sig_entries}");
    assert_eq!(sig_items[0]["rule_type"], "suricata");
    assert_eq!(sig_items[0]["effect"], "alert");
    assert_eq!(sig_items[0]["permanent_allow_eligible"], false);

    // Both JSON export and `?as=file` export include payload-only Suricata signatures (sid:2002)
    // so exporting and re-importing a Suricata feed preserves original-only signatures.
    let json_export_resp = ui(&c, Method::GET, "/feeds/et/export").send().await.unwrap();
    assert_eq!(json_export_resp.status(), StatusCode::OK);
    let json_export_raw = json_export_resp.text().await.unwrap();
    let json_export: Value = serde_json::from_str(&json_export_raw).unwrap();
    let exported_entries = json_export["entries"].as_array().unwrap();
    assert!(
        exported_entries
            .iter()
            .any(|e| e["raw"].as_str().is_some_and(|r| r.contains("sid:2002"))),
        "JSON export must include payload-only signature sid:2002: {json_export}"
    );
    let file_export_resp = ui(&c, Method::GET, "/feeds/et/export?as=file")
        .send()
        .await
        .unwrap();
    assert_eq!(file_export_resp.status(), StatusCode::OK);
    let file_export = file_export_resp.text().await.unwrap();
    assert!(
        file_export.contains("sid:2001") && file_export.contains("sid:2002"),
        "file export must include both extracted and payload-only Suricata signatures:\n{file_export}"
    );
    let reimport = ui(
        &c,
        Method::POST,
        "/feeds/import?id=et-roundtrip&name=ET+Roundtrip",
    )
    .header("content-type", "application/json")
    .body(json_export_raw)
    .send()
    .await
    .unwrap();
    assert_eq!(
        reimport.status(),
        StatusCode::CREATED,
        "re-importing Suricata JSON export must succeed: {}",
        reimport.text().await.unwrap()
    );
    wait_until("et-roundtrip ingested", || async {
        runs(&c, "et-roundtrip").await >= 1 && !c.state.feeds.is_busy("et-roundtrip")
    })
    .await;
    let rt_st = get_json(&c, "/feeds/et-roundtrip/status").await;
    assert_eq!(
        rt_st["original_signatures"], 2,
        "round-tripped Suricata export must retain both signatures: {rt_st}"
    );
}

fn et_open_test_archive() -> (Vec<u8>, String) {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut sid = 2_000_000u32;
    for preset_id in ["emerging-threats-open", "emerging-threats-open-alerts"] {
        let p = picket_core::feeds::presets::get(preset_id).unwrap();
        let files = p.provider.as_ref().unwrap()["files"].as_array().unwrap();
        for f in files {
            let path = f["match"].as_str().unwrap();
            if !seen.insert(path.to_string()) {
                continue;
            }
            sid += 1;
            let body = if path == "rules/compromised-ips.txt" {
                "198.51.100.10\n198.51.100.11\n".as_bytes().to_vec()
            } else if path == "rules/compromised.rules" {
                format!(
                    "alert ip [198.51.100.10] any -> $HOME_NET any (msg:\"ET COMPROMISED\"; sid:{sid}; rev:1;)\n"
                )
                .into_bytes()
            } else if path == "rules/botcc.rules"
                || path == "rules/drop.rules"
                || path == "rules/dshield.rules"
                || path == "rules/threatview_CS_c2.rules"
                || path == "rules/ciarmy.rules"
                || path == "rules/tor.rules"
            {
                let octet = (sid % 200) + 20;
                format!(
                    "alert ip [203.0.113.{octet}] any -> $HOME_NET any (msg:\"ET IP {sid}\"; sid:{sid}; rev:1;)\n"
                )
                .into_bytes()
            } else {
                format!(
                    "alert dns $HOME_NET any -> any any (msg:\"ET DNS {sid}\"; dns.query; content:\"bad-{sid}.example\"; endswith; sid:{sid}; rev:1;)\n"
                )
                .into_bytes()
            };
            entries.push((path.to_string(), body));
        }
    }
    entries.push((
        "rules/emerging-deleted.rules".into(),
        b"#alert dns $HOME_NET any -> any any (msg:\"ET OLD\"; dns.query; content:\"old.example\"; sid:2999999; rev:1;)\n"
            .to_vec(),
    ));
    let tar_entries: Vec<(&[u8], u8, &[u8])> = entries
        .iter()
        .map(|(n, b)| (n.as_bytes(), b'0', b.as_slice()))
        .collect();
    let gz = picket_provider_sdk::testkit::gzip(&picket_provider_sdk::testkit::tar(&tar_entries));
    let md5 = picket_core::modules::download::emerging_threats::md5::hex_digest(&gz);
    (gz, md5)
}

async fn bundle_feed_ids(c: &Core, bundle: &str) -> Vec<String> {
    get_json(c, &format!("/bundles/{bundle}")).await["feeds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["feed"].as_str().unwrap().to_string())
        .collect()
}

async fn preset_installed(c: &Core, preset_id: &str) -> bool {
    get_json(c, "/feed-presets")
        .await
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == preset_id)
        .unwrap()["installed"]
        .as_bool()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn emerging_threats_shared_provider_block_and_alerts_presets() {
    let (archive, md5) = et_open_test_archive();
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let version = Arc::new(Mutex::new("11360".to_string()));
    let srv = TestServer::start(&["rules.emergingthreats.net"], {
        let down = down.clone();
        let version = version.clone();
        move |req| {
            if down.load(std::sync::atomic::Ordering::SeqCst) {
                return Reply::status(503);
            }
            let ver = version.lock().unwrap().clone();
            let etag = format!("\"v-{ver}\"");
            match req.path.as_str() {
                "/open/suricata-8.0.7/version.txt" => {
                    if req.header("if-none-match") == Some(etag.as_str()) {
                        return Reply::status(304);
                    }
                    Reply::ok(format!("{ver}\n")).header("etag", &etag)
                }
                "/open/suricata-8.0.7/emerging.rules.tar.gz" => Reply::ok(archive.clone()),
                "/open/suricata-8.0.7/emerging.rules.tar.gz.md5" => Reply::ok(format!("{md5}\n")),
                _ => Reply::status(404),
            }
        }
    })
    .await;

    let c = core_with(Some(&srv), None).await;

    // Install both presets while ET is unreachable so both wait in preset_pending on one provider.
    let (st, v1) = install_preset(&c, "emerging-threats-open").await;
    assert_eq!(st, StatusCode::OK, "{v1}");
    assert_eq!(v1["created"], true);
    assert_eq!(v1["provider"], "emerging-threats");

    let (st, v2) = install_preset(&c, "emerging-threats-open-alerts").await;
    assert_eq!(st, StatusCode::OK, "{v2}");
    assert_eq!(v2["created"], false);
    assert_eq!(v2["provider"], "emerging-threats");

    assert_eq!(sql_i64(&c, "SELECT count(*) FROM preset_pending").await, 2);
    assert_eq!(
        preset_pending(&c, "emerging-threats-open").await["bundle"],
        "block-common"
    );
    assert_eq!(
        preset_pending(&c, "emerging-threats-open-alerts").await["bundle"],
        "ids-common"
    );
    assert!(preset_installed(&c, "emerging-threats-open").await);
    assert!(preset_installed(&c, "emerging-threats-open-alerts").await);
    assert!(!preset_installed(&c, "emerging-threats-open-ids").await);

    // Conflicting IDS-only install is refused without modifying config.
    let (st, conflict) = install_preset(&c, "emerging-threats-open-ids").await;
    assert_eq!(st, StatusCode::CONFLICT, "{conflict}");

    wait_until("initial failed check finished", || async {
        !c.state.feeds.is_checking("emerging-threats")
    })
    .await;

    // Bring ET online: discovery creates all 54 feeds across both bundles and populates them.
    srv.clear();
    down.store(false, std::sync::atomic::Ordering::SeqCst);
    common::feeds::check_provider(&c, "emerging-threats").await;
    wait_until("all 54 ET Open feeds created and bundled", || async {
        provider_feed_ids(&c, "emerging-threats").len() == 54
            && sql_i64(&c, "SELECT count(*) FROM preset_pending").await == 0
    })
    .await;

    let all_feeds = provider_feed_ids(&c, "emerging-threats");
    let block_feeds = bundle_feed_ids(&c, "block-common").await;
    let ids_feeds = bundle_feed_ids(&c, "ids-common").await;
    let et_in_block: Vec<_> = all_feeds
        .iter()
        .filter(|id| block_feeds.contains(id))
        .cloned()
        .collect();
    let et_in_ids: Vec<_> = all_feeds
        .iter()
        .filter(|id| ids_feeds.contains(id))
        .cloned()
        .collect();
    assert_eq!(et_in_block.len(), 12);
    assert_eq!(et_in_ids.len(), 42);

    // Wait for every ET feed to finish its ingest run and provider check to settle.
    wait_until("all 54 ET Open feeds have a run", || async {
        let mut ready = 0usize;
        for id in &all_feeds {
            if runs(&c, id).await >= 1 && !c.state.feeds.is_busy(id) {
                ready += 1;
            }
        }
        ready == 54 && !c.state.feeds.is_checking("emerging-threats")
    })
    .await;

    // Blocking feeds produce entries (including plain compromised-ips.txt); alert feeds produce 0.
    for id in &et_in_block {
        assert!(
            !open_keys(&c, id).is_empty(),
            "block feed {id} should have entries"
        );
    }
    for id in &et_in_ids {
        assert!(
            open_keys(&c, id).is_empty(),
            "alert-only feed {id} should not block"
        );
    }

    // Raw Suricata rules are served for both bundles on the downloads port.
    let block_rules = client()
        .get(format!("{}/lists/block-common.rules", c.downloads("http")))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let ids_rules = client()
        .get(format!("{}/lists/ids-common.rules", c.downloads("http")))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(block_rules.contains("ET COMPROMISED"), "{block_rules}");
    assert!(ids_rules.contains("ET DNS"), "{ids_rules}");

    // Follow-up check polls only version.txt (304) without re-downloading the archive.
    srv.clear();
    common::feeds::check_provider(&c, "emerging-threats").await;
    wait_until("conditional follow-up check finished", || async {
        !srv.seen().is_empty() && !c.state.feeds.is_checking("emerging-threats")
    })
    .await;
    let paths: Vec<String> = srv.seen().into_iter().map(|r| r.path).collect();
    assert_eq!(paths, vec!["/open/suricata-8.0.7/version.txt"]);

    // When version.txt advances, one single archive download covers all 54 feeds across both bundles.
    *version.lock().unwrap() = "11361".into();
    srv.clear();
    common::feeds::check_provider(&c, "emerging-threats").await;
    wait_until("version bump check finished", || async {
        srv.seen()
            .iter()
            .any(|r| r.path == "/open/suricata-8.0.7/emerging.rules.tar.gz.md5")
            && !c.state.feeds.is_checking("emerging-threats")
    })
    .await;
    let archive_gets = srv
        .seen()
        .into_iter()
        .filter(|r| r.path == "/open/suricata-8.0.7/emerging.rules.tar.gz")
        .count();
    assert_eq!(
        archive_gets, 1,
        "one archive download updates all 54 shared feeds"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn emerging_threats_ids_only_preset() {
    let (archive, md5) = et_open_test_archive();
    let srv = TestServer::start(&["rules.emergingthreats.net"], move |req| {
        match req.path.as_str() {
            "/open/suricata-8.0.7/version.txt" => Reply::ok("11360\n").header("etag", "\"v-11360\""),
            "/open/suricata-8.0.7/emerging.rules.tar.gz" => Reply::ok(archive.clone()),
            "/open/suricata-8.0.7/emerging.rules.tar.gz.md5" => Reply::ok(format!("{md5}\n")),
            _ => Reply::status(404),
        }
    })
    .await;

    let c = core_with(Some(&srv), None).await;
    let (st, v) = install_preset(&c, "emerging-threats-open-ids").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["created"], true);

    wait_until("all 53 IDS-only feeds created and bundled", || async {
        provider_feed_ids(&c, "emerging-threats").len() == 53
            && !c.state.feeds.is_checking("emerging-threats")
            && sql_i64(&c, "SELECT count(*) FROM preset_pending").await == 0
    })
    .await;

    let all_feeds = provider_feed_ids(&c, "emerging-threats");
    let block_feeds = bundle_feed_ids(&c, "block-common").await;
    let ids_feeds = bundle_feed_ids(&c, "ids-common").await;
    assert!(all_feeds.iter().all(|id| !block_feeds.contains(id)));
    assert_eq!(all_feeds.iter().filter(|id| ids_feeds.contains(id)).count(), 53);

    wait_until("all 53 IDS-only feeds ingested", || async {
        let mut ready = 0usize;
        for id in &all_feeds {
            if runs(&c, id).await >= 1 && !c.state.feeds.is_busy(id) {
                ready += 1;
            }
        }
        ready == 53 && !c.state.feeds.is_checking("emerging-threats")
    })
    .await;
    for id in &all_feeds {
        assert!(open_keys(&c, id).is_empty(), "IDS-only feed {id} must not block");
    }

    assert!(preset_installed(&c, "emerging-threats-open-ids").await);
    assert!(preset_installed(&c, "emerging-threats-open-alerts").await);
    assert!(!preset_installed(&c, "emerging-threats-open").await);
    let (st, conflict) = install_preset(&c, "emerging-threats-open").await;
    assert_eq!(st, StatusCode::CONFLICT, "{conflict}");

    // Installing alerts on top of IDS-only is a clean no-op (all 42 alert files are already present).
    let (st, v_alerts) = install_preset(&c, "emerging-threats-open-alerts").await;
    assert_eq!(st, StatusCode::OK, "{v_alerts}");
    assert_eq!(v_alerts["created"], false);
    assert_eq!(v_alerts["bundle_added"], false);

    // Deleting one IDS-only feed excludes it and marks the preset uninstalled; reinstalling restores it.
    let drop_feed = all_feeds[0].clone();
    let del = ui(&c, Method::DELETE, &format!("/feeds/{drop_feed}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK, "{}", del.text().await.unwrap());
    assert!(!preset_installed(&c, "emerging-threats-open-ids").await);
    let (st, restored) = install_preset(&c, "emerging-threats-open-ids").await;
    assert_eq!(st, StatusCode::OK, "{restored}");
    assert_eq!(restored["feeds"].as_array().unwrap().len(), 53, "{restored}");
    assert!(preset_installed(&c, "emerging-threats-open-ids").await);
    wait_until("restored IDS-only feed visible in runtime", || async {
        provider_feed_ids(&c, "emerging-threats").len() == 53
    })
    .await;

    let ids_rules = client()
        .get(format!("{}/lists/ids-common.rules", c.downloads("http")))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(ids_rules.contains("ET COMPROMISED"), "{ids_rules}");
    assert!(ids_rules.contains("ET DNS"), "{ids_rules}");
}
