//! Instance backup and restart-based recovery (decision record 0240; #81, #816).
//!
//! A core with a provider feed, manual feeds (one with a rejected save), a secret, an alert and
//! an edge with pending requests and temporary allows is backed up through `GET instance/backup`,
//! changed, and recovered offline with `picket-core recover`, then installed by the next start.

use crate::common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::Core;
use common::bundles::{build, manual_feed, put_entity, save};
use common::edge::FakeEdge;
use common::feeds::{ui, wait_until};
use picket_core::recovery::{self, archive};
use picket_provider_sdk::testkit::{Reply, Seen, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

fn opts(srv: &TestServer) -> picket_core::run::StartOptions {
    picket_core::run::StartOptions {
        release_dir: PathBuf::from("/nonexistent/picket-core/edge"),
        feed_http: picket_download::testkit::http_options(srv),
        ..Default::default()
    }
}

async fn core_with(srv: &TestServer) -> Core {
    common::start_core_with(Some(json!({"web": {"tls": "off"}})), opts(srv)).await
}

/// `edge_named`'s rows: (edge, kind, target, id, named_at, active_at).
type Named = (String, String, String, String, String, Option<String>);

async fn edge_named(c: &Core) -> Vec<Named> {
    c.state
        .db
        .read(|db| {
            let mut st = db.prepare(
                "SELECT edge_id, kind, target, id, named_at, active_at FROM edge_named ORDER BY edge_id, kind, target",
            )?;
            let rows = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?
                .collect::<rusqlite::Result<Vec<Named>>>()?;
            Ok::<_, anyhow::Error>(rows)
        })
        .await
        .unwrap()
}

async fn q_i64(c: &Core, sql: &str) -> i64 {
    let s = sql.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&s, [], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

async fn q_text(c: &Core, sql: &str) -> Option<String> {
    let s = sql.to_string();
    c.state
        .db
        .read(move |db| {
            use rusqlite::OptionalExtension;
            Ok::<_, anyhow::Error>(
                db.query_row(&s, [], |r| r.get::<_, Option<String>>(0))
                    .optional()?
                    .flatten(),
            )
        })
        .await
        .unwrap()
}

async fn server() -> TestServer {
    let body = Arc::new(Mutex::new("a.example\nb.example\n".to_string()));
    TestServer::start(&["lists.example"], move |s: &Seen| {
        if s.header("if-none-match") == Some("\"e1\"") {
            return Reply::status(304);
        }
        Reply::ok(body.lock().unwrap().clone()).header("etag", "\"e1\"")
    })
    .await
}

fn open_entries(state: &picket_core::state::AppState, feed: &str, key: &str) -> usize {
    picket_core::feeds::testkit::rows(state, feed)
        .iter()
        .filter(|r| r.is_open() && r.key == key)
        .count()
}

/// A core with a provider feed (applied), a manual feed, a manual feed whose last save was
/// rejected, a bundle, a secret, an alert and an edge with pending requests.
async fn populated(srv: &TestServer) -> (Core, FakeEdge) {
    let c = core_with(srv).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&json!({"id": "p", "name": "P", "module": "http", "config": {"url": "https://lists.example/l.txt"},
                      "files": [{"match": "response", "feed": {"format": "plain", "category": "security"}}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    wait_until("the provider feed's first run", || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_runs WHERE feed_id = 'p' AND status = 'accepted'",
        )
        .await
            >= 1
            && !c.state.feeds.is_busy("p")
            && !c.state.feeds.is_checking("p")
    })
    .await;
    manual_feed(&c, "m1", json!({"category": "security"})).await;
    save(&c, "m1", "||ads.example^\n||tracker.example^\n").await;
    put_entity(
        &c,
        "feeds",
        "m2",
        json!({"id": "m2", "name": "m2", "format": "plain"}),
    )
    .await;
    save(&c, "m2", "good.example\n").await;
    // Parse errors past max_parse_error_ratio: the run is rejected, the file still saved.
    save(&c, "m2", "good.example\nnew.example\nthis is not a plain line\n").await;
    assert_eq!(
        q_i64(
            &c,
            "SELECT count(*) FROM feed_runs WHERE feed_id = 'm2' AND status = 'rejected'"
        )
        .await,
        1
    );
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "m1"}, {"feed": "p"}]}),
    )
    .await;
    let r = ui(&c, Method::PUT, "/secrets/s1")
        .json(&json!({"value": "v1-secret"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    c.state
        .alerts
        .raise(picket_core::alerts::RaiseSpec::new(
            "feed_held",
            picket_core::alerts::Severity::Warning,
            "feed_held:m1",
            "held",
            json!({"why": "test"}),
        ))
        .await
        .unwrap();
    let edge = FakeEdge::registered(&c, "e1").await;
    picket_core::edges::requests::revoke_allow(&c.state, &edge.id, "allow-1")
        .await
        .unwrap();
    (c, edge)
}

async fn backup_bytes(c: &Core) -> Vec<u8> {
    let r = ui(c, Method::GET, "/instance/backup").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["content-type"], "application/zstd");
    assert!(
        r.headers()["content-disposition"]
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"picket-backup-")
    );
    assert_eq!(r.headers()["cache-control"], "no-store");
    r.bytes().await.unwrap().to_vec()
}

async fn recovery_view(c: &Core) -> Value {
    let r = ui(c, Method::GET, "/instance/recovery").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    r.json().await.unwrap()
}

/// Runs `picket-core recover --data-dir dir --archive <bytes>` offline.
fn recover_dir(dir: &Path, bytes: &[u8]) -> std::process::Output {
    let files = tempfile::tempdir().unwrap();
    let file = files.path().join("b.tar.zst");
    std::fs::write(&file, bytes).unwrap();
    common::run_bin(&[
        "recover",
        "--data-dir",
        dir.to_str().unwrap(),
        "--archive",
        file.to_str().unwrap(),
    ])
}

/// Stops `c`, snapshots its data directory to an unlocked copy, accepts `bytes` with
/// `picket-core recover`, and starts core on the recovered directory.
async fn recover_and_restart(c: Core, bytes: &[u8], srv: &TestServer) -> Core {
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let out = recover_dir(dir.path(), bytes);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Accepted"));
    let init = c.init.clone();
    common::start_core_in(dir, init, opts(srv)).await
}

/// A change without a session to a path outside the UI API, optionally naming a dataset: what
/// its router answers, never the guard's `starting` or `dataset_replaced` (#340).
async fn post_outside_the_api(c: &Core, path: &str, dataset: Option<&str>) -> reqwest::Response {
    let mut req = common::client()
        .post(format!("{}{path}", c.base("http")))
        .header("X-Picket-UI", "1");
    if let Some(d) = dataset {
        req = req.header("x-picket-dataset", d);
    }
    req.send().await.unwrap()
}

const OUTSIDE_THE_API: [&str; 5] = [
    "/lists/x",
    "/lanca/x",
    "/browser-extension/x",
    "/healthz",
    "/some-ui-route",
];

/// Starts a fresh core on a copy of `c`'s directory, with `c` stopped first.
async fn restart(c: Core, srv: &TestServer) -> Core {
    // The snapshot is one consistent state whether `c` still runs or not (`snapshot_dir`).
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    common::start_core_in(dir, init, opts(srv)).await
}

/// #81 / #816 acceptance: an online backup recovers its declared state and files offline via
/// `picket-core recover` without logical replay; what stays local stays; an active temporary
/// allow revoked after the backup stays revoked; manual files keep their saved, rejected and
/// applied versions; tabs of the old dataset can no longer write.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_recovers_the_instance_through_a_restart() {
    let srv = server().await;
    let (a, edge) = populated(&srv).await;
    // A plugin that somebody switched off. The backup has the choice, and not the program.
    a.state
        .db
        .write(|c| {
            c.execute(
                "INSERT INTO plugins(module, identity, description_json, version, protocol, file_name, size,
                    uploaded_at, core_release, off)
                 VALUES ('example_list', 'none', '{}', '1.0.0', 1, 'example', 1, '2026-01-01T00:00:00Z', '1.0.0', 1)",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let dataset_before = a.state.recovery.dataset.clone();
    let segments = q_i64(&a, "SELECT count(*) FROM feed_segments").await;
    assert!(segments > 0);
    // An active temporary allow present before the backup, to be revoked after the backup so
    // recovery must keep it revoked rather than restoring it as active.
    let edge_id = edge.id.clone();
    let allow_now = a.state.clock.now();
    let created_at = picket_core::util::ts(&allow_now);
    let expires_at = picket_core::util::ts(
        &allow_now
            .checked_add(jiff::SignedDuration::from_hours(1))
            .unwrap(),
    );
    a.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO temp_allows(edge_id, allow_id, client, kind, target, created_at, expires_at, updated_at)
                 VALUES (?1, 'allow-2', '192.0.2.10', 'domain', 'temp.example', ?2, ?3, ?2)",
                rusqlite::params![&edge_id, &created_at, &expires_at],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // What the edge was served (its publish names it) and runs (its report activates it).
    a.state.edges.publisher.trigger(Some(&edge.id));
    wait_until("the edge's config is named", || async {
        q_i64(&a, "SELECT count(*) FROM edge_named WHERE kind = 'config'").await > 0
    })
    .await;
    a.state
        .db
        .write(|db| {
            db.execute("UPDATE edge_named SET active_at = named_at", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let named_before = edge_named(&a).await;
    assert!(!named_before.is_empty());
    // Retention runs ANALYZE daily, so a backup usually carries SQLite's statistics tables.
    a.state
        .db
        .write(|db| {
            db.execute_batch("ANALYZE")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // A query's lookup waterfall follows its log record, which the backup leaves out; the
    // pending lookup it waits on is kept (#1492).
    let traced_at = picket_core::util::ts(&a.state.clock.now());
    a.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO lookup_queue(provider_id, name, reason, first_seen, next_at, trace_key)
                 VALUES ('lp', 'traced.example', 'test', ?1, '9999-01-01T00:00:00Z', 'w1')",
                [&traced_at],
            )?;
            db.execute(
                "INSERT INTO lookup_trace_queries(edge, boot, seq, provider, query_ts, clock_id, queued_us, work, generation, version, shared)
                 VALUES ('e1', 'b1', 1, 'lp', ?1, 'c1', 0, 'w1', 'g1', 1, 0)",
                [&traced_at],
            )?;
            db.execute(
                "INSERT INTO lookup_trace_results(work, generation, through_version, clock_id, end_us, settled_us, attempts, outcome, joined, recorded_at)
                 VALUES ('w1', 'g1', 1, 'c1', 1, 1, 1, 'clean', 0, ?1)",
                [&traced_at],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let bytes = backup_bytes(&a).await;
    for table in ["lookup_trace_queries", "lookup_trace_results"] {
        assert_eq!(
            q_i64(&a, &format!("SELECT count(*) FROM {table}")).await,
            1,
            "the backup leaves the live {table} alone"
        );
    }

    // Changes after the backup: some to be undone by the recovery, some that stay local.
    let r = ui(&a, Method::DELETE, "/feeds/m1").send().await.unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let r = ui(&a, Method::PUT, "/secrets/s1")
        .json(&json!({"value": "v2-secret"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let password = "a new admin password 123";
    let hash = picket_core::web::auth::hash_password(password).unwrap();
    a.state
        .db
        .write(move |db| {
            Ok::<_, anyhow::Error>(db.execute("UPDATE ui_account SET password_argon2id = ?1", [&hash])?)
        })
        .await
        .unwrap();
    let revoke_req_id = picket_core::edges::requests::revoke_allow(&a.state, &edge.id, "allow-2")
        .await
        .unwrap();

    // Recover refuses to run while core holds the data directory lock (exit 75).
    let busy = recover_dir(a.dir.path(), &bytes);
    assert_eq!(busy.status.code(), Some(75));

    let old_session = a.session.clone();
    let old_fingerprint = a.info.fingerprint.clone();
    a.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(a.dir.path(), dir.path());
    let out = recover_dir(dir.path(), &bytes);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Accepted"));
    let st = recovery::read_state(dir.path()).unwrap();
    let accepted = st.current.expect("accepted operation recorded");
    assert_eq!(accepted.phase, recovery::Phase::Accepted);
    assert_eq!(
        accepted.backup.as_ref().map(|b| b.fingerprint.as_str()),
        Some(old_fingerprint.as_str())
    );
    let id = accepted.id;
    // Verify the unpacked backup itself held `allow-2` active (unrevoked) before `carry()` runs.
    let cand_unrevoked: i64 =
        rusqlite::Connection::open(recovery::candidate_dir(dir.path(), &id).join("data/core.db"))
            .unwrap()
            .query_row(
                "SELECT count(*) FROM temp_allows
         WHERE allow_id = 'allow-2' AND revoke_requested_at IS NULL AND ended_at IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(cand_unrevoked, 1, "the backup held allow-2 active");
    // A second recover waits for the pending accepted recovery to finish.
    let second = recover_dir(dir.path(), &bytes);
    assert_eq!(second.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&second.stderr).contains("under way"));

    let b = common::start_core_in(dir, a.init.clone(), opts(&srv)).await;
    assert_eq!(
        q_i64(&b, "SELECT off FROM plugins WHERE module = 'example_list'").await,
        1,
        "it stays switched off"
    );
    // Installed and confirmed.
    let v = recovery_view(&b).await;
    assert!(v["current"].is_null(), "{v}");
    let op = &v["recent"][0];
    assert_eq!(op["id"], json!(id));
    assert_eq!(op["phase"], "completed", "{op}");
    assert_eq!(op["source"], "cli", "{op}");
    assert!(op["previous_kept_until"].is_string());
    assert!(recovery::previous_dir(b.dir.path(), &id).join("core.db").exists());
    // A new dataset; the old one's changes are refused.
    assert_ne!(b.state.recovery.dataset, dataset_before);
    assert_eq!(v["dataset"], json!(b.state.recovery.dataset));
    let r = ui(&b, Method::PUT, "/secrets/s2")
        .header("x-picket-dataset", &dataset_before)
        .json(&json!({"value": "stale"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "dataset_replaced", "{e}");
    // A page whose session the recovery ended is asked to sign in first: a request without a
    // session isn't told about the dataset.
    let r = common::client()
        .put(format!("{}/api/ui/v1/secrets/s2", b.base("http")))
        .header("X-Picket-UI", "1")
        .header("cookie", common::cookie_for(&old_session))
        .header("x-picket-dataset", &dataset_before)
        .json(&json!({"value": "stale"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // Nor is one outside the UI API: those paths answer as their router does, whatever dataset
    // it names.
    for path in OUTSIDE_THE_API {
        let named = post_outside_the_api(&b, path, Some(&dataset_before))
            .await
            .status();
        let unnamed = post_outside_the_api(&b, path, None).await.status();
        assert_eq!(named, unnamed, "{path}");
        assert_ne!(named, StatusCode::CONFLICT, "{path}");
    }
    // Signing in is no change to the data: a page of the replaced dataset signs in, then reloads.
    let r = common::client()
        .post(format!("{}/api/ui/v1/session", b.base("http")))
        .header("X-Picket-UI", "1")
        .header("x-picket-dataset", &dataset_before)
        .json(&json!({"user": "admin", "password": password}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = ui(&b, Method::PUT, "/secrets/s2")
        .header("x-picket-dataset", &b.state.recovery.dataset)
        .json(&json!({"value": "fresh"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let (_, id_info) = common::bundles::get(&b, "/identity").await;
    assert_eq!(id_info["dataset"], json!(b.state.recovery.dataset));
    // No earlier browser session comes back.
    let r = common::client()
        .get(format!("{}/api/ui/v1/identity", b.base("http")))
        .header("cookie", common::cookie_for(&old_session))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // The backup's state, physically: the feed stores as they were, no replay.
    assert_eq!(q_i64(&b, "SELECT count(*) FROM feeds WHERE id = 'm1'").await, 1);
    assert_eq!(q_i64(&b, "SELECT count(*) FROM feed_segments").await, segments);
    assert_eq!(open_entries(&b.state, "m1", "example.ads"), 1);
    let s1 = b.state.config.secret_values(vec!["s1".into()]).await.unwrap();
    assert_eq!(s1.get("s1").map(String::as_str), Some("v1-secret"));
    // A manual feed's saved file stays rejected; its applied version stays applied.
    assert_eq!(open_entries(&b.state, "m2", "example.good"), 1);
    assert_eq!(
        open_entries(&b.state, "m2", "example.new"),
        0,
        "the rejected save isn't applied"
    );
    let (_, f) = common::bundles::get(&b, "/feeds/m2/file").await;
    assert!(
        f.to_string().contains("not a plain line"),
        "the saved file stays: {f}"
    );
    // What stays local: the admin password, and the edge's newer operations.
    let r = common::sign_in(&b.base("http"), password).await;
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "the password set after the backup stays"
    );
    assert_eq!(
        q_i64(
            &b,
            "SELECT count(*) FROM temp_allows
             WHERE allow_id = 'allow-2' AND revoke_requested_at IS NOT NULL
               AND revoke_acked_at IS NULL AND ended_at IS NULL"
        )
        .await,
        1,
        "an active allow from the backup revoked afterwards stays revoked"
    );
    assert_eq!(
        q_text(
            &b,
            "SELECT request_id FROM edge_requests
             WHERE kind = 'revoked_allows' AND provider = '' AND retired_at IS NULL"
        )
        .await
        .as_deref(),
        Some(revoke_req_id.as_str()),
        "the outgoing revoke request survives recovery"
    );
    // No edge is reported converged on what the recovered instance names until it reports.
    // Every row the backup held is named again, with no activation, until its edge reports.
    let named_after = edge_named(&b).await;
    for (edge, kind, target, id, named_at, _) in &named_before {
        let row = named_after
            .iter()
            .find(|r| (&r.0, &r.1, &r.2) == (edge, kind, target))
            .unwrap_or_else(|| panic!("{edge} {kind} {target} is no longer named: {named_after:?}"));
        assert_eq!(&row.3, id, "{row:?}");
        assert!(row.4 > *named_at, "named again: {row:?}");
        assert!(row.5.is_none(), "not active until the edge reports: {row:?}");
    }
    // Logs and metrics start empty, and so do the lookup waterfalls of their records.
    assert_eq!(q_i64(&b, "SELECT count(*) FROM log_progress").await, 0);
    for table in ["lookup_trace_queries", "lookup_trace_results"] {
        assert_eq!(
            q_i64(&b, &format!("SELECT count(*) FROM {table}")).await,
            0,
            "{table} follows the left-out logs"
        );
    }
    assert_eq!(
        q_text(
            &b,
            "SELECT trace_key FROM lookup_queue WHERE name = 'traced.example'",
        )
        .await
        .as_deref(),
        Some("w1"),
        "the pending lookup is kept"
    );
    let logs: Vec<_> = std::fs::read_dir(b.dir.path().join("logs")).unwrap().collect();
    assert!(logs.is_empty());
    assert_eq!(
        q_text(&b, "SELECT source FROM dataset").await.as_deref(),
        Some("recovery")
    );
}

/// Disaster recovery: a new instance (`init`) takes a backup offline (`picket-core recover`),
/// installs it at its first start and becomes the backed-up instance, keeping its own admin
/// password.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_instance_recovers_offline_from_a_backup_file() {
    let srv = server().await;
    let (a, _) = populated(&srv).await;
    let bytes = backup_bytes(&a).await;
    let files = tempfile::tempdir().unwrap();
    let file = files.path().join("b.tar.zst");
    std::fs::write(&file, &bytes).unwrap();

    let (dir, init, _, _) = common::init_dir();
    let out = common::run_bin(&[
        "recover",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--archive",
        file.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Accepted"));
    let b = common::start_core_in(dir, init.clone(), opts(&srv)).await;
    assert_eq!(
        b.info.fingerprint, a.info.fingerprint,
        "core's identity comes with the backup"
    );
    assert_eq!(b.state.marker.instance_id, a.state.marker.instance_id);
    assert_eq!(
        b.state.lanca.load().fingerprint(),
        a.state.lanca.load().fingerprint()
    );
    assert_eq!(q_i64(&b, "SELECT count(*) FROM feeds WHERE id = 'm1'").await, 1);
    assert_eq!(open_entries(&b.state, "m1", "example.tracker"), 1);
    let r = common::sign_in(&b.base("http"), &init.password).await;
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "the new instance's own password stays"
    );
    let v = recovery_view(&b).await;
    assert_eq!(v["recent"][0]["phase"], "completed");
    assert_eq!(v["recent"][0]["source"], "cli");

    // A refused file changes nothing and exits 1.
    let bad = files.path().join("bad.tar.zst");
    std::fs::write(&bad, &bytes[..bytes.len() / 2]).unwrap();
    let (dir2, _, _, _) = common::init_dir();
    let before = common::listing(dir2.path());
    let out = common::run_bin(&[
        "recover",
        "--data-dir",
        dir2.path().to_str().unwrap(),
        "--archive",
        bad.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("refused"));
    let mut after = common::listing(dir2.path());
    after.retain(|n| n != recovery::DIR);
    assert_eq!(after, before);
}

/// `picket-core backup`, offline: the same archive a running core streams.
#[tokio::test(flavor = "multi_thread")]
async fn the_offline_backup_writes_a_complete_archive() {
    let (dir, init, _, _) = common::init_dir();
    // A build that stopped between registering its blobs and writing their files: the backup
    // leaves them out rather than failing on files that were never written.
    {
        let c = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
        let b3 = "ab".repeat(32);
        c.execute(
            "INSERT INTO blobs(blake3, kind, size, created_at) VALUES (?1, 'bundle', 1, '2026-12-01T00:00:00.000000Z')",
            [&b3],
        )
        .unwrap();
        c.execute(
            "INSERT INTO bundle_build_blobs(bundle_id, blake3) VALUES ('b', ?1)",
            [&b3],
        )
        .unwrap();
    }
    let files = tempfile::tempdir().unwrap();
    let file = files.path().join("o.tar.zst");
    let out = common::run_bin(&[
        "backup",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--output",
        file.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let m = unpacked(&file, &files.path().join("x")).0;
    assert_eq!(m.instance_id, init.marker.instance_id);
    assert_eq!(m.fingerprint, init.fingerprint);
    assert_eq!(m.core_schema, picket_core::db::schema::CORE.version);
    assert!(!m.excluded.is_empty());
    // An instance that never started (no LAN CA root recorded yet) recovers from its backup.
    let (other, _, _, _) = common::init_dir();
    let out = common::run_bin(&[
        "recover",
        "--data-dir",
        other.path().to_str().unwrap(),
        "--archive",
        file.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    // An existing file is never overwritten.
    let out = common::run_bin(&[
        "backup",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--output",
        file.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
}

/// Everything under `dir`, itself included, with its owner.
fn owners(dir: &Path) -> Vec<(PathBuf, (u32, u32))> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(dir).unwrap();
    let mut out = vec![(dir.to_path_buf(), (m.uid(), m.gid()))];
    if m.is_dir() {
        for e in std::fs::read_dir(dir).unwrap() {
            out.extend(owners(&e.unwrap().path()));
        }
    }
    out
}

/// Run as root, the offline commands must leave core, which runs as another user, files it can
/// read. As another user than root the test gives the data directory another group of that user.
#[test]
fn what_the_offline_commands_create_belongs_to_the_data_directorys_owner() {
    use std::os::unix::fs::{MetadataExt, chown};
    let (d, _, _, _) = common::init_dir();
    let dir = d.path();
    let before = std::fs::metadata(dir).unwrap();
    let given = if rustix::process::geteuid().is_root() {
        chown(dir, Some(1), Some(1)).is_ok()
    } else {
        rustix::process::getgroups()
            .unwrap()
            .into_iter()
            .any(|g| g.as_raw() != before.gid() && chown(dir, None, Some(g.as_raw())).is_ok())
    };
    if !given {
        eprintln!("skipped: this user can't give a directory another owner");
        return;
    }
    let owner = std::fs::metadata(dir).map(|m| (m.uid(), m.gid())).unwrap();
    assert_ne!(owner, (before.uid(), before.gid()));
    let kept = std::fs::metadata(dir.join("core.db")).unwrap();
    let recovery = recovery::dir(dir);
    let all_handed_over = |what: &str| {
        for (path, of) in owners(&recovery) {
            assert_eq!(of, owner, "{what}: {}", path.display());
        }
    };
    let run = |args: &[&str]| {
        let out = common::run_bin(&[args, &["--data-dir", dir.to_str().unwrap()]].concat());
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };

    let files = tempfile::tempdir().unwrap();
    let file = files.path().join("b.tar.zst");
    let file = file.to_str().unwrap();
    run(&["backup", "--output", file]);
    all_handed_over("backup");
    assert!(!recovery::work_dir(dir).exists(), "no scratch is left behind");

    // A journal that root wrote comes back too: it is written anew.
    let release = picket_api::release_version().to_string();
    recovery::write_state(
        dir,
        &recovery::State {
            blocked_upgrades: [release].into(),
            ..Default::default()
        },
    )
    .unwrap();
    chown(recovery.join("state.json"), None, Some(before.gid())).unwrap();
    run(&["retry-upgrade"]);
    all_handed_over("retry-upgrade");

    run(&["recover", "--archive", file]);
    let st = recovery::read_state(dir).unwrap();
    let candidate = recovery::candidate_dir(dir, &st.current.unwrap().id);
    assert!(candidate.join("data/core.db").is_file());
    all_handed_over("recover");

    // What was there before keeps its owner, also what the backup linked to.
    let now = std::fs::metadata(dir.join("core.db")).unwrap();
    assert_eq!((now.uid(), now.gid()), (kept.uid(), kept.gid()));
}

fn unpacked(file: &Path, out: &Path) -> (archive::Manifest, Vec<archive::Unpacked>) {
    let mut seen = Vec::new();
    let m = archive::unpack(
        file,
        out,
        &archive::Limits::default(),
        &mut |_| Ok(()),
        &mut |u| {
            seen.push(u.clone());
            Ok(())
        },
    )
    .unwrap();
    (m, seen)
}

/// Re-packs an unpacked backup at `dir` (after a test changed it), its manifest's sums updated.
fn repack(dir: &Path, m: &archive::Manifest, edit: impl FnOnce(&mut archive::Manifest)) -> Vec<u8> {
    let data = dir.join("data");
    let mut m = m.clone();
    let mut sources = Vec::new();
    for e in walkdir(&data) {
        let rel = e.strip_prefix(&data).unwrap().to_string_lossy().into_owned();
        let size = std::fs::metadata(&e).unwrap().len();
        sources.push(archive::Source {
            rel,
            path: e,
            size,
            want: None,
        });
    }
    for f in &mut m.files {
        let (size, b3) = recovery::backup::hash_file(&data.join(&f.path)).unwrap();
        f.size = size;
        f.blake3 = b3;
    }
    m.entries = sources.len() as u64;
    m.bytes = sources.iter().map(|s| s.size).sum();
    edit(&mut m);
    let mut out = Vec::new();
    archive::compress(&m, sources, &mut out).unwrap();
    out
}

fn walkdir(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walkdir(&p));
        } else {
            out.push(p);
        }
    }
    out.sort();
    out
}

#[test]
fn recovery_bounds_and_escapes_secret_identifiers() {
    use picket_core::config::{SecretsKey, secrets};

    const VALUE: &str = "synthetic-secret-value";
    let (source, _, _, _) = common::init_dir();
    let (target, _, _, _) = common::init_dir();
    let origin = recovery::backup::Origin {
        data_dir: source.path().to_owned(),
        store_root: source.path().to_owned(),
        core: None,
    };
    let refused = |reason: &str| {
        let mut bytes = Vec::new();
        recovery::backup::snapshot(&origin)
            .unwrap()
            .write(&mut bytes)
            .unwrap();
        let out = recover_dir(target.path(), &bytes);
        assert_eq!(out.status.code(), Some(1));
        let state = recovery::read_state(target.path()).unwrap();
        assert_eq!(state.recent[0].phase, recovery::Phase::Rejected);
        assert_eq!(state.recent[0].error.as_deref(), Some(reason));
        assert_eq!(
            String::from_utf8(out.stderr).unwrap(),
            format!("picket-core: the backup was refused; nothing changed: {reason}\n")
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(VALUE));
    };

    let c = rusqlite::Connection::open(source.path().join("core.db")).unwrap();
    let name = format!("admin\n{}", "é".repeat(1024));
    c.execute(
        "INSERT INTO secrets(name, value_enc, revision, updated_at) VALUES (?1, ?2, '1', 'now')",
        rusqlite::params![name, VALUE.as_bytes()],
    )
    .unwrap();
    refused(&format!(
        "the backup's secret admin\\n{}... doesn't open with its secrets.key",
        "é".repeat(60)
    ));

    // Opening the first row must still use its full, unescaped name to reach the provider row.
    let key = SecretsKey::load(source.path()).unwrap().unwrap();
    let sealed = secrets::seal(Some(&key), &name, VALUE).unwrap();
    c.execute("UPDATE secrets SET value_enc = ?1", [sealed]).unwrap();
    c.execute(
        "INSERT INTO provider_secrets(provider_id, name, value_enc, version, updated_at)
         VALUES (?1, ?2, zeroblob(65536), 1, 'now')",
        rusqlite::params![format!("p\r{}", "x".repeat(1024)), "refresh\u{1b}\t\\n"],
    )
    .unwrap();
    refused(&format!(
        "the backup's provider p\\r{}... secret refresh\\u{{1b}}\\t\\\\n is larger than core stores one",
        "x".repeat(125)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn provider_secrets_in_recovery_are_checked_without_administrator_secrets() {
    use picket_core::config::SecretsKey;

    const VALUE: &str = "synthetic-recovery-token";
    let srv = server().await;
    let (a, _) = populated(&srv).await;
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("b.tar.zst");
    std::fs::write(&file, backup_bytes(&a).await).unwrap();
    let d = tmp.path().join("unpacked");
    let (m, _) = unpacked(&file, &d);
    let data = d.join("data");
    let db = data.join("core.db");
    {
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute("DELETE FROM secrets", []).unwrap();
        let key = SecretsKey::load(&data).unwrap().unwrap();
        picket_core::feeds::provider_store::put_secret(
            &c,
            Some(&key),
            "p",
            "refresh",
            VALUE,
            picket_download::store::Expect::Absent,
            picket_core::clock::host_now(),
        )
        .unwrap()
        .unwrap();
    }
    let good = repack(&d, &m, |_| {});
    let (target, _, _, _) = common::init_dir();
    let recover = |bytes: &[u8]| {
        let out = recover_dir(target.path(), bytes);
        let state = recovery::read_state(target.path()).unwrap();
        for log in [&out.stdout, &out.stderr, &serde_json::to_vec(&state).unwrap()] {
            assert!(!String::from_utf8_lossy(log).contains(VALUE));
        }
        (out, state)
    };
    std::fs::remove_file(data.join("secrets.key")).unwrap();
    SecretsKey::create(&data).unwrap();
    let (out, state) = recover(&repack(&d, &m, |_| {}));
    assert_eq!(out.status.code(), Some(1));
    assert!(state.current.is_none());
    assert_eq!(state.recent[0].phase, recovery::Phase::Rejected);
    let want = "provider p secret refresh doesn't open with its secrets.key";
    assert!(String::from_utf8_lossy(&out.stderr).contains(want));
    assert!(state.recent[0].error.as_deref().unwrap().contains(want));

    rusqlite::Connection::open(db)
        .unwrap()
        .execute("UPDATE provider_secrets SET value_enc = zeroblob(65536)", [])
        .unwrap();
    let (out, _) = recover(&repack(&d, &m, |_| {}));
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("provider p secret refresh is larger"));

    let (out, _) = recover(&good);
    assert!(out.status.success());
}

/// #81 acceptance: invalid or unsupported candidates are rejected before activation, and leave
/// the instance as it was.
#[tokio::test(flavor = "multi_thread")]
async fn invalid_backups_are_refused_and_change_nothing() {
    let srv = server().await;
    let (a, _) = populated(&srv).await;
    let bytes = backup_bytes(&a).await;
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("b.tar.zst");
    std::fs::write(&file, &bytes).unwrap();
    let feeds = q_i64(&a, "SELECT count(*) FROM feeds").await;

    let mut cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "cut off",
            bytes[..bytes.len() * 2 / 3].to_vec(),
            "damaged or cut off",
        ),
        ("not a backup", b"plain text".to_vec(), "not a backup"),
    ];
    let fresh = |n: &str| {
        let d = tmp.path().join(n);
        let (m, _) = unpacked(&file, &d);
        (d, m)
    };
    // A provider naming a module this build lacks.
    let (d, m) = fresh("module");
    rusqlite::Connection::open(d.join("data/core.db"))
        .unwrap()
        .execute("UPDATE feed_providers SET module = 'not-in-this-build'", [])
        .unwrap();
    cases.push((
        "missing module",
        repack(&d, &m, |_| {}),
        "can't run the backup's configuration",
    ));
    // These identifiers can reach a refusal before their format has been checked.
    let raw = format!("bad\n{}", "x".repeat(4096));
    let shown = format!("bad\\n{}...", "x".repeat(123));
    for (what, sql) in [
        ("provider id", "UPDATE feed_providers SET id = ?1, module = ?1"),
        (
            "blob id",
            "INSERT INTO blobs(blake3, kind, size, created_at) VALUES (?1, 'bundle', 1, 'now')",
        ),
        ("segment name", "UPDATE feed_segments SET file = ?1"),
        (
            "key-set name",
            "UPDATE bundle_store SET files_json = json_set(files_json, '$[0].file', ?1)
             WHERE damaged IS NULL AND json_array_length(files_json) > 0",
        ),
        (
            "damaged key-set name",
            "UPDATE bundle_store SET damaged = 'test', files_json = json_set(files_json, '$[0].file', ?1)
             WHERE json_array_length(files_json) > 0",
        ),
    ] {
        let (d, m) = fresh(what);
        rusqlite::Connection::open(d.join("data/core.db"))
            .unwrap()
            .execute(sql, [&raw])
            .unwrap();
        cases.push((what, repack(&d, &m, |_| {}), &shown));
    }
    let (d, m) = fresh("manifest-path");
    cases.push((
        "manifest path",
        repack(&d, &m, |m| m.files[0].path.clone_from(&raw)),
        &shown,
    ));
    // A file of another size or content than the manifest says.
    let (d, m) = fresh("listed-size");
    cases.push((
        "listed size",
        repack(&d, &m, |m| m.files[0].size += 1),
        "doesn't match the manifest",
    ));
    let (d, m) = fresh("listed-content");
    cases.push((
        "listed content",
        repack(&d, &m, |m| m.files[0].blake3 = "0".repeat(64)),
        "doesn't match the manifest",
    ));
    // Another release's schema.
    let (d, m) = fresh("schema");
    cases.push(("schema", repack(&d, &m, |m| m.core_schema += 1), "schema version"));
    // Key material that doesn't match: another identity key, another secrets.key.
    let (d, m) = fresh("identity");
    let (_, other_key) = picket_core::identity::Identity::generate().unwrap();
    std::fs::write(d.join("data/identity/core.key"), other_key).unwrap();
    cases.push(("identity", repack(&d, &m, |_| {}), "identity"));
    let (d, m) = fresh("secrets");
    std::fs::remove_file(d.join("data/secrets.key")).unwrap();
    picket_core::config::SecretsKey::create(&d.join("data")).unwrap();
    cases.push((
        "secrets.key",
        repack(&d, &m, |_| {}),
        "doesn't open with its secrets.key",
    ));
    // A database that holds another LAN CA than the files.
    let (d, m) = fresh("lan-ca");
    let n = rusqlite::Connection::open(d.join("data/core.db"))
        .unwrap()
        .execute("UPDATE lanca_roots SET fingerprint = 'another'", [])
        .unwrap();
    assert_eq!(n, 1, "the instance has a LAN CA");
    cases.push((
        "LAN CA",
        repack(&d, &m, |_| {}),
        "LAN CA files aren't the root its database holds",
    ));
    // An administrator secret copied under the same name isn't a provider secret.
    let (d, m) = fresh("provider-secret");
    rusqlite::Connection::open(d.join("data/core.db"))
        .unwrap()
        .execute(
            "INSERT INTO provider_secrets(provider_id, name, value_enc, version, updated_at)
             SELECT 'p', name, value_enc, 1, updated_at FROM secrets WHERE name = 's1'",
            [],
        )
        .unwrap();
    cases.push((
        "provider secret",
        repack(&d, &m, |_| {}),
        "provider p secret s1 doesn't open with its secrets.key",
    ));
    // A feed segment another file replaced (whole: its own trailing hash matches), and one whose
    // bytes changed.
    let (d, m) = fresh("segment");
    let seg = walkdir(&d.join("data/feeds"))[0].clone();
    let mut b = std::fs::read(&seg).unwrap();
    let body = b.len() - 32;
    b[0] ^= 0xff;
    let h = *blake3::hash(&b[..body]).as_bytes();
    b[body..].copy_from_slice(&h);
    std::fs::write(&seg, b).unwrap();
    cases.push(("segment", repack(&d, &m, |_| {}), "feed segment"));
    let (d, m) = fresh("segment-bytes");
    let seg = walkdir(&d.join("data/feeds"))[0].clone();
    let mut b = std::fs::read(&seg).unwrap();
    b[0] ^= 0xff;
    std::fs::write(&seg, b).unwrap();
    cases.push((
        "segment bytes",
        repack(&d, &m, |_| {}),
        "doesn't match its own hash",
    ));
    // A file the database doesn't name.
    let (d, m) = fresh("extra");
    let mut stray = b"not named".to_vec();
    let h = *blake3::hash(&stray).as_bytes();
    stray.extend_from_slice(&h);
    let seg_dir = walkdir(&d.join("data/feeds"))[0].parent().unwrap().to_path_buf();
    std::fs::write(seg_dir.join("99-b.seg"), stray).unwrap();
    cases.push(("extra", repack(&d, &m, |_| {}), "doesn't name"));
    // A key-set file list naming more files than the backup holds (each one it names present).
    let (d, m) = fresh("key-set-list");
    let n = rusqlite::Connection::open(d.join("data/core.db"))
        .unwrap()
        .execute(
            "UPDATE bundle_store SET files_json = json_insert(files_json, '$[#]', json_extract(files_json, '$[0]'))
             WHERE damaged IS NULL AND json_array_length(files_json) > 0",
            [],
        )
        .unwrap();
    assert!(n > 0, "the instance has a key set with files");
    cases.push((
        "key-set list",
        repack(&d, &m, |_| {}),
        "names more key-set files than the backup holds",
    ));
    // An object this release's schema lacks, whose CHECK a row breaks: refused for its schema,
    // before the integrity check would evaluate the uploader's expression.
    let (d, m) = fresh("extra-check");
    rusqlite::Connection::open(d.join("data/core.db"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE extra (x INTEGER CHECK (x > 0));
             PRAGMA ignore_check_constraints = ON;
             INSERT INTO extra VALUES (0);",
        )
        .unwrap();
    cases.push((
        "extra check",
        repack(&d, &m, |_| {}),
        "doesn't have its release's schema",
    ));
    // The same under a name SQLite reserves for its own objects, which a crafted file can hold.
    let (d, m) = fresh("internal-name-check");
    rusqlite::Connection::open(d.join("data/core.db"))
        .unwrap()
        .execute_batch(
            "PRAGMA writable_schema = ON;
             CREATE TABLE sqlite_evil (x INTEGER CHECK (x > 0));
             PRAGMA writable_schema = OFF;
             PRAGMA ignore_check_constraints = ON;
             INSERT INTO sqlite_evil VALUES (0);",
        )
        .unwrap();
    cases.push((
        "internal-name check",
        repack(&d, &m, |_| {}),
        "doesn't have its release's schema",
    ));
    // A damaged store's rows may name files the backup lacks, but not paths: a rebuild or repair
    // unlinks each name under the store's directory.
    let (d, m) = fresh("damaged-feed-store");
    rusqlite::Connection::open(d.join("data/core.db"))
        .unwrap()
        .execute_batch(
            "UPDATE feed_store SET damaged = 'test';
             UPDATE feed_segments SET file = '../../escape';",
        )
        .unwrap();
    cases.push((
        "damaged feed store",
        repack(&d, &m, |_| {}),
        "isn't a plain file name",
    ));
    let (d, m) = fresh("damaged-key-set");
    let n = rusqlite::Connection::open(d.join("data/core.db"))
        .unwrap()
        .execute(
            "UPDATE bundle_store SET damaged = 'test',
                 files_json = json_set(files_json, '$[0].file', '/etc/escape')
             WHERE json_array_length(files_json) > 0",
            [],
        )
        .unwrap();
    assert!(n > 0, "the instance has a key set with files");
    cases.push((
        "damaged key set",
        repack(&d, &m, |_| {}),
        "isn't a plain file name",
    ));
    // The ids and list targets that name browser list files: a start writes `lists/<bundle>.txt` and
    // `lists/profiles/<profile>.txt`, and removes the files of a target it no longer has.
    for (what, sql, want) in [
        (
            "bundle id",
            "INSERT INTO bundles(id, name, purpose, max_shard_keys) VALUES ('../../escape', 'x', 'block', 1)",
            "is not a valid id",
        ),
        (
            "profile id",
            "INSERT INTO profiles SELECT '../../escape', 'x', 'escape', 0, body_json, intent_json FROM profiles LIMIT 1",
            "is not a profile id",
        ),
        (
            "browser list target",
            "INSERT INTO browser_lists(path, kind, target, blake3, written_at, version)
             VALUES ('lists/x.txt', 'all', '../../../escape', 'x', 'now', '1')",
            "isn't a plain file name",
        ),
    ] {
        let (d, m) = fresh(what);
        let n = rusqlite::Connection::open(d.join("data/core.db"))
            .unwrap()
            .execute(sql, [])
            .unwrap();
        assert_eq!(n, 1, "{what}");
        cases.push((what, repack(&d, &m, |_| {}), want));
    }
    // A damaged database.
    let (d, m) = fresh("db");
    {
        let p = d.join("data/core.db");
        let mut b = std::fs::read(&p).unwrap();
        let mid = b.len() / 2;
        for x in &mut b[mid..mid + 4096] {
            *x = 0x5a;
        }
        std::fs::write(&p, b).unwrap();
    }
    cases.push(("damaged db", repack(&d, &m, |_| {}), "core.db"));

    a.stop.cancel();
    let target = tempfile::tempdir().unwrap();
    common::snapshot_dir(a.dir.path(), target.path());

    for (what, body, want) in cases {
        let out = recover_dir(target.path(), &body);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{what}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(want), "{what}: {stderr}");
        let st = recovery::read_state(target.path()).unwrap();
        assert!(st.current.is_none(), "{what}: {st:?}");
        let done = &st.recent[0];
        assert_eq!(done.phase, recovery::Phase::Rejected, "{what}: {done:?}");
        assert!(
            done.error.as_deref().is_some_and(|e| e.contains(want)),
            "{what}: {done:?}"
        );
        if want == shown {
            for message in [stderr.as_ref(), done.error.as_deref().unwrap()] {
                assert_eq!(message.lines().count(), 1, "{what}");
                assert!(message.len() < raw.len(), "{what}: unbounded diagnostic");
            }
        }
        let kept_feeds: i64 = rusqlite::Connection::open(target.path().join("core.db"))
            .unwrap()
            .query_row("SELECT count(*) FROM feeds", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept_feeds, feeds, "{what}");
        assert!(
            !recovery::candidate_dir(target.path(), &done.id).exists(),
            "{what}: the refused candidate goes"
        );
    }
}

/// Decision record 0240 step 5: until a start confirms the install it runs, neither the UI's
/// changes nor what an edge sends are taken (a rollback would undo them); both are told to try
/// again, and are taken once it is confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_taken_until_the_install_is_confirmed() {
    let srv = server().await;
    let (a, edge) = populated(&srv).await;
    let line = common::edge::query(
        "b-held",
        1,
        &common::logs::ts(jiff::Timestamp::now()),
        "held.example",
        None,
    );
    let health = || common::client().get(format!("{}/healthz", a.base("http"))).send();
    a.state.recovery.set_confirmed_for_tests(false);
    assert_eq!(health().await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(edge.manifest(None).await.0, 503);
    let r = ui(&a, Method::PUT, "/secrets/held")
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "starting", "{e}");
    let r = edge.post_logs_once(std::slice::from_ref(&line)).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.headers().contains_key("retry-after"));
    // Outside the UI API, a request without a session isn't told core is starting.
    for path in OUTSIDE_THE_API {
        let r = post_outside_the_api(&a, path, None).await;
        assert_ne!(r.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
    }
    // Refused before anything was taken.
    assert_eq!(
        q_i64(&a, "SELECT count(*) FROM secrets WHERE name = 'held'").await,
        0
    );
    assert_eq!(
        q_i64(&a, "SELECT count(*) FROM edge_boots WHERE boot = 'b-held'").await,
        0
    );
    a.state.recovery.set_confirmed_for_tests(true);
    assert_eq!(health().await.unwrap().status(), StatusCode::OK);
    assert_eq!(edge.manifest(None).await.0, 200);
    let r = ui(&a, Method::PUT, "/secrets/held")
        .json(&json!({"value": "v"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let r = edge.post_logs(&[line]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        q_i64(&a, "SELECT count(*) FROM secrets WHERE name = 'held'").await,
        1
    );
    assert_eq!(
        q_i64(&a, "SELECT count(*) FROM edge_boots WHERE boot = 'b-held'").await,
        1
    );
}

/// One backup download at a time, with room on the disk; candidate validation refuses a disk
/// shortage before unpacking; `POST /instance/recovery` is no longer served.
#[tokio::test(flavor = "multi_thread")]
async fn downloads_and_validation_are_bounded() {
    let srv = server().await;
    let a = core_with(&srv).await;
    let r = ui(&a, Method::POST, "/instance/recovery")
        .header("content-type", "application/zstd")
        .body(vec![0u8; 4])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    a.state.recovery.set_margins(u64::MAX / 4, u64::MAX / 4);
    let r = ui(&a, Method::GET, "/instance/backup").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::INSUFFICIENT_STORAGE);
    a.state.recovery.set_margins(1, 1);
    let slot = a.state.recovery.begin_backup().unwrap();
    let r = ui(&a, Method::GET, "/instance/backup").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    drop(slot);
    // Room for the archive but not for what it unpacks to: refused in validation as a disk
    // shortage, before anything is unpacked.
    let bytes = backup_bytes(&a).await;
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("b.tar.zst");
    std::fs::write(&file, &bytes).unwrap();
    let out = tmp.path().join("candidate");
    let r = recovery::candidate::validate(
        &file,
        &out,
        &archive::Limits::default(),
        &a.state.config.modules,
        &mut |n| Err(archive::Refusal::Disk(n >> 20)),
    );
    let e = r.unwrap_err();
    assert!(matches!(e, archive::Refusal::Disk(_)), "{e}");
    assert!(e.to_string().contains("free space"), "{e}");
    assert!(!out.join("data/core.db").exists());
}

/// #81: a recovered instance that fails its first start is rolled back by the next start, which
/// runs the state from before, and reports why.
#[tokio::test(flavor = "multi_thread")]
async fn a_recovered_instance_that_fails_to_start_is_rolled_back() {
    let srv = server().await;
    let (a, _) = populated(&srv).await;
    let bytes = backup_bytes(&a).await;
    let r = ui(&a, Method::DELETE, "/feeds/m1").send().await.unwrap();
    assert!(r.status().is_success());
    a.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(a.dir.path(), dir.path());
    let out = recover_dir(dir.path(), &bytes);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let id = recovery::read_state(dir.path()).unwrap().current.unwrap().id;
    // Something the validation couldn't see: the accepted candidate's database changes to one this
    // release can't open (another schema version).
    rusqlite::Connection::open(recovery::candidate_dir(dir.path(), &id).join("data/core.db"))
        .unwrap()
        .execute_batch("PRAGMA user_version = 999")
        .unwrap();
    let o = picket_core::run::StartOptions {
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..opts(&srv)
    };
    let stop = tokio_util::sync::CancellationToken::new();
    let first = picket_core::run::start_with(dir.path(), stop.clone(), o.clone()).await;
    let e = first.err().expect("the bad candidate doesn't start");
    // Never 78: the supervisor starts core again, and that start rolls back.
    assert_eq!(e.code, 1, "{}", e.message);
    let b = common::start_core_in(dir, a.init.clone(), opts(&srv)).await;
    assert_eq!(
        q_i64(&b, "SELECT count(*) FROM feeds WHERE id = 'm1'").await,
        0,
        "the state from before"
    );
    let v = recovery_view(&b).await;
    let op = &v["recent"][0];
    assert_eq!(op["phase"], "failed", "{op}");
    assert!(op["error"].as_str().unwrap().contains("didn't start"), "{op}");
    assert!(recovery::failed_dir(b.dir.path(), &id).join("core.db").exists());
}

/// A backup of a host that is gone names listener addresses and TLS files the new host doesn't
/// have: `recover` names them at once and changes none, and `reset-listeners` resets them in the
/// accepted backup, not in the instance it replaces.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_of_another_host_starts_after_its_listeners_are_reset() {
    let (old, _, _, _) = common::init_dir();
    let file_tls = json!({"bind": "192.0.2.1", "tls": "file",
                          "cert_file": "/nonexistent/web.crt", "key_file": "/nonexistent/web.key"});
    common::set_settings(
        old.path(),
        json!({"web": file_tls, "downloads": {"bind": "192.0.2.2"}, "metrics": {"bind": "192.0.2.3"}}),
    );
    let files = tempfile::tempdir().unwrap();
    let file = files.path().join("b.tar.zst");
    let run = |args: &[&str]| {
        let out = common::run_bin(args);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        (
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };
    run(&[
        "backup",
        "--data-dir",
        old.path().to_str().unwrap(),
        "--output",
        file.to_str().unwrap(),
    ]);

    let (dir, init, _, _) = common::init_dir();
    common::set_settings(dir.path(), json!({"web": {"port": 9443}}));
    let data = dir.path().to_str().unwrap().to_owned();
    let (_, warned) = run(&[
        "recover",
        "--data-dir",
        &data,
        "--archive",
        file.to_str().unwrap(),
    ]);
    for want in [
        "web.bind is 192.0.2.1",
        "downloads.bind is 192.0.2.2",
        "/nonexistent/web.crt",
        "reset-listeners",
    ] {
        assert!(warned.contains(want), "{want}: {warned}");
    }
    assert!(!warned.contains("metrics.bind"), "metrics are off: {warned}");
    let settings = |dir: &Path| {
        picket_core::settings::load(&rusqlite::Connection::open(dir.join("core.db")).unwrap()).unwrap()
    };
    let id = recovery::read_state(dir.path()).unwrap().current.unwrap().id;
    let candidate = recovery::candidate_dir(dir.path(), &id).join("data");
    assert_eq!(settings(&candidate).web.bind, Some("192.0.2.1".parse().unwrap()));

    let (reset, _) = run(&["reset-listeners", "--data-dir", &data]);
    assert!(reset.contains(&id), "{reset}");
    assert_eq!(
        settings(dir.path()).web.port,
        9443,
        "the live instance stays as it is"
    );
    let core = common::start_core_in(dir, init, Default::default()).await;
    let done = recovery::read_state(core.dir.path()).unwrap();
    assert_eq!(done.recent[0].phase, recovery::Phase::Completed);
    assert_eq!(core.state.settings().web.bind, None);
}

/// The way out for a core.db that can't be read, end to end: the start says it last, also when the
/// instance can't start without core.db either; then the restore goes through, and the backup's
/// password signs in.
#[tokio::test(flavor = "multi_thread")]
async fn a_restore_goes_through_once_an_unreadable_core_db_is_moved_away() {
    let (old, backed_up, _, _) = common::init_dir();
    let bytes = offline_backup(old.path()).unwrap();
    let (dir, other, _, _) = common::init_dir();
    assert_ne!(backed_up.password, other.password);
    let data = dir.path().to_str().unwrap();
    let db = dir.path().join("core.db");
    let away = tempfile::tempdir().unwrap();
    std::fs::rename(&db, away.path().join("core.db")).unwrap();
    std::fs::create_dir(&db).unwrap();
    let out = recover_dir(dir.path(), &bytes);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    for _ in 0..2 {
        let out = common::run_bin(&["run", "--any-port", "--data-dir", data]);
        assert!(!out.status.success());
        let said = String::from_utf8(out.stderr).unwrap();
        let last = said.trim_end().lines().last().unwrap();
        let way_out = format!("move core.db, core.db-wal and core.db-shm out of {data} and run");
        assert!(last.contains(&way_out), "{said}");
    }

    std::fs::rename(&db, away.path().join("unreadable")).unwrap();
    let out = recover_dir(dir.path(), &bytes);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let c = common::start_core_in(dir, backed_up.clone(), Default::default()).await;
    let done = recovery::read_state(c.dir.path()).unwrap();
    assert_eq!(done.recent[0].phase, recovery::Phase::Completed);
    assert_eq!(c.state.marker.instance_id, backed_up.marker.instance_id);
    let hash = q_text(&c, "SELECT password_argon2id FROM ui_account")
        .await
        .unwrap();
    assert!(picket_core::web::auth::verify_password(
        &backed_up.password,
        &hash
    ));
}

/// An install confirmed before the clock is synchronised keeps the replaced instance undated;
/// retention sets its time once the clock is.
#[tokio::test(flavor = "multi_thread")]
async fn the_replaced_instance_is_dated_once_the_clock_is_synchronised() {
    let (dir, init, _, _) = common::init_dir();
    let bytes = offline_backup(dir.path()).unwrap();
    let out = recover_dir(dir.path(), &bytes);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let unsynced = picket_core::run::StartOptions {
        clock_synced: Some(false),
        ..Default::default()
    };
    let c = common::start_core_in(dir, init, unsynced).await;
    let last = || recovery::read_state(c.dir.path()).unwrap().recent.remove(0);
    assert_eq!(last().phase, recovery::Phase::Completed);
    assert!(last().awaiting_clock && last().previous_kept_until.is_none());
    c.state.clock.pin(true);
    common::logs::run_retention(&c).await;
    assert!(!last().awaiting_clock && last().previous_kept_until.is_some());
    assert!(
        recovery::previous_dir(c.dir.path(), &last().id)
            .join("core.db")
            .exists()
    );
}

/// Real binary end-to-end: `picket-core run` serves an online backup, stops and releases the
/// data-directory lock, `picket-core recover` accepts the archive on the same directory, and the
/// next `picket-core run` installs and confirms it.
#[tokio::test(flavor = "multi_thread")]
async fn the_real_process_recovers_offline_from_a_live_backup() {
    let (dir, init, _, _) = common::init_dir();
    common::set_settings(dir.path(), json!({"web": {"tls": "off"}}));
    let spawn = |d: &Path| {
        let mut child = std::process::Command::new(common::bin())
            .args(["run", "--any-port", "--data-dir"])
            .arg(d)
            .env("PICKET_CORE_LOG", "info")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<u16>();
        let log = Arc::new(Mutex::new(Vec::<String>::new()));
        let lines = log.clone();
        std::thread::spawn(move || {
            use std::io::BufRead;
            let mut tx = Some(tx);
            for line in std::io::BufReader::new(stderr).lines().map_while(Result::ok) {
                lines.lock().unwrap().push(line.clone());
                let plain = strip_ansi(&line);
                if plain.contains("picket-core started")
                    && let Some(addr) = plain.split(" admin: ").nth(1).and_then(|s| s.split(',').next())
                    && let Ok(sa) = addr.parse::<std::net::SocketAddr>()
                    && let Some(t) = tx.take()
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "test synchronization channel where receiver may have timed out"
                    )]
                    let _ = t.send(sa.port());
                }
            }
        });
        let port = match rx.recv_timeout(std::time::Duration::from_secs(60)) {
            Ok(p) => p,
            Err(e) => {
                common::kill(child);
                panic!(
                    "core never logged its start line: {e}; core logged:\n{}",
                    log.lock().unwrap().join("\n")
                );
            }
        };
        (KillChild(Some(child)), port)
    };

    let (mut first, web1) = spawn(dir.path());
    let base1 = format!("http://127.0.0.1:{web1}");
    let r = common::sign_in(&base1, &init.password).await;
    assert_eq!(r.status(), StatusCode::OK);
    let cookie = common::cookie_for(&common::set_session(&r).unwrap());
    let backup = common::client()
        .get(format!("{base1}/api/ui/v1/instance/backup"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(backup.status(), StatusCode::OK);
    let bytes = backup.bytes().await.unwrap();
    // Stop core cleanly and release the directory lock before offline recover.
    first.stop();

    let out = recover_dir(dir.path(), &bytes);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Accepted"));

    let (_second, web2) = spawn(dir.path());
    let base2 = format!("http://127.0.0.1:{web2}");
    let r = common::sign_in(&base2, &init.password).await;
    assert_eq!(r.status(), StatusCode::OK);
    let cookie2 = common::cookie_for(&common::set_session(&r).unwrap());
    let v: Value = common::client()
        .get(format!("{base2}/api/ui/v1/instance/recovery"))
        .header("cookie", &cookie2)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(v["current"].is_null(), "{v}");
    assert_eq!(v["recent"][0]["phase"], "completed", "{v}");
    assert_eq!(v["recent"][0]["source"], "cli", "{v}");
}

struct KillChild(Option<std::process::Child>);

fn strip_ansi(line: &str) -> String {
    let mut plain = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for d in chars.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            plain.push(c);
        }
    }
    plain
}

impl KillChild {
    fn stop(&mut self) {
        if let Some(c) = self.0.take() {
            common::kill(c);
        }
    }
}

impl Drop for KillChild {
    fn drop(&mut self) {
        self.stop();
    }
}

/// What `profile_and_edge_intents_survive_a_recovery` set, as core reports it: each value set
/// here is an override (one equal to its default too), everything else inherits.
async fn check_intents(c: &Core, edge_id: &str) {
    let (st, p) = common::bundles::get(c, "/profiles/kids/resolved").await;
    assert_eq!(st, StatusCode::OK, "{p}");
    let src = |path: &str| p["provenance"][path]["source"].clone();
    assert_eq!(src("query_log"), "override", "{p}");
    assert_eq!(
        src("before_answer_budget_ms"),
        "override",
        "set here, equal to the default: {p}"
    );
    assert_eq!(p["provenance"]["before_answer_budget_ms"]["inherited"], 10_000);
    assert_eq!(src("temporary_allows.max_duration"), "override");
    assert_eq!(src("temporary_allows.self_service"), "default");
    assert_eq!(src("ttl"), "default");
    assert_eq!(p["stored"]["query_log"], "blocked_and_problems");
    assert!(p["stored"].get("ttl").is_none(), "{p}");
    assert_eq!(p["effective"]["temporary_allows"]["self_service"], false);
    let (st, d) = common::bundles::get(c, "/profiles/default/resolved").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(d["provenance"]["query_log"]["source"], "default", "{d}");

    let (st, e) = common::bundles::get(c, &format!("/edges/{edge_id}/resolved")).await;
    assert_eq!(st, StatusCode::OK, "{e}");
    let src = |path: &str| e["provenance"][path]["source"].clone();
    assert_eq!(
        src("cache.size_mib"),
        "override",
        "set here, equal to the default: {e}"
    );
    assert_eq!(src("limits.client_qps"), "override");
    assert_eq!(src("limits.client_inflight"), "default");
    assert_eq!(src("overlay_budget_mib"), "default");
    assert_eq!(e["effective"]["overlay_budget_mib"], 16);
    assert_eq!(e["effective"]["limits"]["client_qps"], 50);
    assert_eq!(e["effective"]["limits"]["client_inflight"], 64);
}

/// #71: a profile's and an edge's intent survive a same-schema recovery. What each sets stays
/// set, an override equal to its default included, with its provenance; what each leaves out
/// still inherits, and is worked out again at each start from the intent, never from the
/// effective row it was last written to.
#[tokio::test(flavor = "multi_thread")]
async fn profile_and_edge_intents_survive_a_recovery() {
    let srv = server().await;
    let a = core_with(&srv).await;
    // Equal to the defaults: `before_answer_budget_ms` (10000) and `cache.size_mib` (8).
    let r = ui(&a, Method::POST, "/profiles")
        .json(
            &json!({"id": "kids", "name": "Kids", "query_log": "blocked_and_problems", "before_answer_budget_ms": 10_000,
                      "temporary_allows": {"max_duration": "2h"}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    let edge = FakeEdge::new(&a, "e1");
    let r = ui(&a, Method::POST, "/edges")
        .json(&json!({"name": "e1", "key": edge.fingerprint,
                      "cache": {"size_mib": 8}, "limits": {"client_qps": 50}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    let out: Value = r.json().await.unwrap();
    let edge_id = out["id"].as_str().unwrap().to_string();
    check_intents(&a, &edge_id).await;
    let bytes = backup_bytes(&a).await;

    // After the backup: another value set, to be undone by the recovery.
    let r = ui(&a, Method::PUT, "/profiles/kids")
        .json(&json!({"id": "kids", "name": "Kids", "ttl": {"min": 5, "max": 60}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let b = recover_and_restart(a, &bytes, &srv).await;
    check_intents(&b, &edge_id).await;
    let (_, p) = common::bundles::get(&b, "/profiles/kids").await;
    assert_eq!(p["ttl"]["min"], 0, "the recovery undid the later edit: {p}");

    // The effective rows as an older release would have left them: values other than this
    // release's defaults where the intents inherit. The next start works them out again.
    b.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE profiles SET body_json = json_set(body_json, '$.temporary_allows.self_service', json('true'))",
                [],
            )?;
            db.execute(
                "UPDATE edges SET settings_json = json_set(settings_json, '$.limits.client_inflight', 7)",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restart(b, &srv).await;
    check_intents(&c, &edge_id).await;
    let (_, p) = common::bundles::get(&c, "/profiles/kids").await;
    assert_eq!(p["temporary_allows"]["self_service"], false, "{p}");
    let (_, e) = common::bundles::get(&c, &format!("/edges/{edge_id}")).await;
    assert_eq!(e["limits"]["client_inflight"], 64, "{e}");
    let rows = q_text(&c, "SELECT settings_json FROM edges")
        .await
        .unwrap_or_default();
    assert!(
        rows.contains("\"client_inflight\":64"),
        "the row is brought in line at start: {rows}"
    );
}

/// The stored routes (#66): each group's and lookup provider's effective route columns and
/// intent, and each proxy's definition.
async fn route_rows(c: &Core) -> Vec<String> {
    c.state
        .db
        .read(|db| {
            let mut out = Vec::new();
            for sql in [
                "SELECT id || ' ' || coalesce(proxy_id, '-') || ' ' || coalesce(intent_json, '-')
                   FROM upstream_groups ORDER BY id",
                "SELECT id || ' ' || coalesce(proxy_id, '-') || ' ' || coalesce(dns_group_id, '-') || ' '
                        || coalesce(intent_json, '-') FROM lookup_providers ORDER BY id",
                "SELECT id || ' ' || body_json FROM proxies ORDER BY id",
            ] {
                let mut st = db.prepare(sql)?;
                let rows = st
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                out.extend(rows);
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await
        .unwrap()
}

/// Each consumer's route as core reports it: (path, effective proxy, its source, effective
/// `dns_group`).
async fn route_choices(c: &Core) -> Vec<(String, Value, Value, Value)> {
    let mut out = Vec::new();
    for path in [
        "/upstream-groups/g-inherit",
        "/upstream-groups/g-direct",
        "/upstream-groups/g-relay",
        "/lookup-providers/lp-inherit",
        "/lookup-providers/lp-direct",
        "/lookup-providers/lp-relay",
    ] {
        let (st, v) = common::bundles::get(c, &format!("{path}/resolved")).await;
        assert_eq!(st, StatusCode::OK, "{path}: {v}");
        out.push((
            path.to_owned(),
            v["effective"]["proxy"].clone(),
            v["provenance"]["proxy"]["source"].clone(),
            v["effective"]["dns_group"].clone(),
        ));
    }
    out
}

/// #66 with #81 (decision record 0240): a same-schema backup recovers the proxies with their
/// `reachable_from`, the references to them, and each consumer's stored route choice: a group's
/// and a lookup provider's inherited route, explicit direct, and a named proxy
/// (`upstream_groups.proxy_id`, `lookup_providers.proxy_id` and `dns_group_id`, and the intents).
/// Edits made after the backup are undone, and a recovered lookup provider then looks up through
/// its proxy with the recovered credentials.
#[tokio::test(flavor = "multi_thread")]
async fn proxies_and_route_choices_survive_a_recovery() {
    use common::proxy::{Kind, Proxy, basic};
    let srv = TestServer::start(&["lists.example", "api.example"], |_| Reply::ok(r#"{"risk": 9}"#)).await;
    let relay = Proxy::start(Kind::Http).await;
    let a = core_with(&srv).await;
    let send = |c: &Core, method: Method, path: String, body: Value| {
        let rq = ui(c, method, &path).json(&body);
        async move {
            let r = rq.send().await.unwrap();
            assert!(r.status().is_success(), "{path}: {}", r.text().await.unwrap());
        }
    };
    send(
        &a,
        Method::PUT,
        "/secrets/relay_pw".into(),
        json!({"value": "pw-1"}),
    )
    .await;
    send(
        &a,
        Method::POST,
        "/proxies".into(),
        json!({"id": "relay", "name": "Relay", "protocol": "http",
        "address": relay.addr.to_string(),
        "authentication": {"username": "core", "password_secret": "${secret:relay_pw}"},
        "reachable_from": {"core": true, "edges": "all"}}),
    )
    .await;
    send(
        &a,
        Method::POST,
        "/proxies".into(),
        json!({"id": "spare", "name": "Spare", "protocol": "socks5",
        "address": "127.0.0.1:1", "reachable_from": {"core": true, "edges": []}}),
    )
    .await;
    put_entity(
        &a,
        "upstreams",
        "u1",
        json!({"id": "u1", "name": "u1", "protocol": "doh", "ip": "192.0.2.53",
        "port": 443, "tls_host": "resolver.example", "path": "/dns-query", "operator": "test"}),
    )
    .await;
    let group = |id: &str, proxy: Option<Value>| {
        let mut g = json!({"id": id, "name": id, "upstreams": ["u1"], "strategy": "failover"});
        if let Some(p) = proxy {
            g["proxy"] = p;
        }
        g
    };
    put_entity(&a, "upstream-groups", "g-inherit", group("g-inherit", None)).await;
    put_entity(
        &a,
        "upstream-groups",
        "g-direct",
        group("g-direct", Some(Value::Null)),
    )
    .await;
    put_entity(
        &a,
        "upstream-groups",
        "g-relay",
        group("g-relay", Some(json!("relay"))),
    )
    .await;
    let provider = |id: &str, route: Value| {
        let mut p = json!({"id": id, "name": id, "module": "http_json",
            "config": {"url": format!("https://api.example:{}/{{domain}}", srv.addr.port()),
                       "verdict": {"path": "$.risk", "block_if": ">= 7"}},
            "recheck": {"enabled": false}});
        for (k, v) in route.as_object().unwrap() {
            p[k] = v.clone();
        }
        p
    };
    send(
        &a,
        Method::POST,
        "/lookup-providers".into(),
        provider("lp-inherit", json!({})),
    )
    .await;
    send(
        &a,
        Method::POST,
        "/lookup-providers".into(),
        provider("lp-direct", json!({"proxy": null, "dns_group": "g-relay"})),
    )
    .await;
    send(
        &a,
        Method::POST,
        "/lookup-providers".into(),
        provider("lp-relay", json!({"proxy": "relay"})),
    )
    .await;

    let rows = route_rows(&a).await;
    let choices = route_choices(&a).await;
    let by = |p: &str| choices.iter().find(|c| c.0 == p).unwrap().clone();
    for (path, proxy, source) in [
        ("/upstream-groups/g-inherit", Value::Null, "default"),
        ("/upstream-groups/g-direct", Value::Null, "override"),
        ("/upstream-groups/g-relay", json!("relay"), "override"),
        ("/lookup-providers/lp-inherit", Value::Null, "default"),
        ("/lookup-providers/lp-direct", Value::Null, "override"),
        ("/lookup-providers/lp-relay", json!("relay"), "override"),
    ] {
        let c = by(path);
        assert_eq!((&c.1, c.2.as_str()), (&proxy, Some(source)), "{c:?}");
    }
    assert_eq!(by("/lookup-providers/lp-direct").3, "g-relay");
    assert!(rows.iter().any(|r| r.starts_with("g-relay relay ")), "{rows:?}");
    assert!(
        rows.iter().any(|r| r.starts_with("lp-direct - g-relay ")),
        "{rows:?}"
    );
    assert!(
        rows.iter().any(|r| r.starts_with("lp-relay relay - ")),
        "{rows:?}"
    );
    let bytes = backup_bytes(&a).await;

    // After the backup: every choice changed, a proxy deleted, the credential rotated.
    send(
        &a,
        Method::PUT,
        "/upstream-groups/g-inherit".into(),
        group("g-inherit", Some(json!("relay"))),
    )
    .await;
    send(
        &a,
        Method::PUT,
        "/upstream-groups/g-direct".into(),
        group("g-direct", None),
    )
    .await;
    send(
        &a,
        Method::PUT,
        "/upstream-groups/g-relay".into(),
        group("g-relay", Some(Value::Null)),
    )
    .await;
    send(
        &a,
        Method::PUT,
        "/lookup-providers/lp-inherit".into(),
        provider("lp-inherit", json!({"proxy": "relay"})),
    )
    .await;
    send(
        &a,
        Method::PUT,
        "/lookup-providers/lp-direct".into(),
        provider("lp-direct", json!({})),
    )
    .await;
    send(
        &a,
        Method::PUT,
        "/lookup-providers/lp-relay".into(),
        provider("lp-relay", json!({"proxy": null})),
    )
    .await;
    let r = ui(&a, Method::DELETE, "/proxies/spare").send().await.unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    send(
        &a,
        Method::PUT,
        "/secrets/relay_pw".into(),
        json!({"value": "pw-2"}),
    )
    .await;
    assert_ne!(route_rows(&a).await, rows);

    let b = recover_and_restart(a, &bytes, &srv).await;
    assert_eq!(route_rows(&b).await, rows, "the stored routes as backed up");
    assert_eq!(route_choices(&b).await, choices, "the route choices as backed up");

    // The recovered provider looks up through its proxy, with the recovered credential.
    relay.require_basic("core", "pw-1");
    assert!(
        b.state
            .lookups
            .reloaded(&b.state, std::time::Duration::from_secs(10))
            .await
    );
    let client = b
        .state
        .lookups
        .client("lp-relay")
        .expect("core runs the provider");
    let r = client
        .lookup_async("bad.example", picket_lookup::AsyncOptions::default())
        .await;
    assert!(
        matches!(r.result, picket_lookup::AsyncResult::Answer { .. }),
        "{r:?}"
    );
    let tunnels = relay.tunnels();
    assert!(!tunnels.is_empty());
    assert!(
        tunnels
            .iter()
            .all(|t| *t == format!("api.example:{}", srv.addr.port())),
        "by name, through the proxy: {tunnels:?}"
    );
    assert_eq!(relay.auths().last(), Some(&basic("core", "pw-1")));
}

/// A feed whose rewrites changed places before the backup keeps their new order: a build after the
/// recovery reads it from the recovered entries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovered_feed_keeps_the_order_of_its_rewrites() {
    use common::bundles::{Q, decide, load};
    let srv = server().await;
    let c = core_with(&srv).await;
    let refused = "||home.example^$dnsrewrite=REFUSED;;\n";
    let nxdomain = "||home.example^$dnsrewrite=NXDOMAIN;;\n";
    manual_feed(&c, "order", json!({})).await;
    save(&c, "order", &format!("{refused}{nxdomain}")).await;
    save(&c, "order", &format!("{nxdomain}{refused}")).await;
    let bytes = backup_bytes(&c).await;
    let c = recover_and_restart(c, &bytes, &srv).await;
    let def = json!({"id": "after", "name": "after", "feeds": [{"feed": "order"}]});
    put_entity(&c, "bundles", "after", def).await;
    let head = build(&c, "after").await.unwrap();
    let (bundle, pages, _) = load(&c, &head);
    assert_eq!(
        decide(&bundle, &pages, &Q::name("home.example")),
        "rewrite rcode 3"
    );
}

/// Real backup and offline recovery preserve secret display names, alert `resolved_at`
/// timestamps, shared short-term / long-term retention settings, and LAN CA identity.
#[tokio::test(flavor = "multi_thread")]
async fn backup_and_restore_preserves_secret_display_names_alert_resolved_at_and_retention() {
    let srv = server().await;
    let c = core_with(&srv).await;
    c.state.clock.pin(true);

    let send = |core: &Core, method: Method, path: &str, body: Value| {
        let req = ui(core, method, path).json(&body);
        async move {
            let r = req.send().await.unwrap();
            let st = r.status();
            let v: Value = r.json().await.unwrap_or(Value::Null);
            (st, v)
        }
    };

    let (st, _) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"retention": {"short_term": "48h", "long_term": "30d"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, secret) = send(
        &c,
        Method::PUT,
        "/secrets/api_tok",
        json!({"value": "original-secret-value", "display_name": "Primary API Token"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{secret}");
    assert_eq!(secret["display_name"], json!("Primary API Token"));

    let raised = c
        .state
        .alerts
        .raise(picket_core::alerts::RaiseSpec::new(
            "feed_held",
            picket_core::alerts::Severity::Warning,
            "recover-alert-1",
            "Resolved before backup",
            json!({}),
        ))
        .await
        .unwrap();
    let resolved = c
        .state
        .alerts
        .resolve(&raised.dedupe_key, None)
        .await
        .unwrap()
        .unwrap();
    let resolved_at = resolved.resolved_at.expect("resolved_at recorded");
    let ca_fp = c.state.lanca.load().fingerprint();

    // Download a real backup archive.
    let bytes = backup_bytes(&c).await;

    // Mutate settings, secret display name & value, and delete the alert after the backup.
    let (st, _) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"retention": {"short_term": "24h", "long_term": "14d"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send(
        &c,
        Method::PUT,
        "/secrets/api_tok",
        json!({"value": "mutated-value", "display_name": "Mutated Name"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    c.state.alerts.delete(vec![resolved.id]).await.unwrap();

    // Recover offline and restart.
    let restored = recover_and_restart(c, &bytes, &srv).await;

    let settings: Value = ui(&restored, Method::GET, "/settings")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(settings["settings"]["retention"]["short_term"], json!("2d"));
    assert_eq!(settings["settings"]["retention"]["long_term"], json!("30d"));
    assert_eq!(settings["lanca"]["fingerprint"], json!(ca_fp));

    let secrets: Value = ui(&restored, Method::GET, "/secrets")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let item = secrets["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "api_tok")
        .expect("secret restored");
    assert_eq!(item["display_name"], json!("Primary API Token"));
    let decrypted = restored
        .state
        .config
        .secret_values(vec!["api_tok".into()])
        .await
        .unwrap();
    assert_eq!(
        decrypted.get("api_tok").map(String::as_str),
        Some("original-secret-value")
    );

    let restored_alert = restored
        .state
        .alerts
        .get_by_key("recover-alert-1")
        .await
        .unwrap()
        .expect("resolved alert restored");
    assert_eq!(restored_alert.resolved_at.as_deref(), Some(resolved_at.as_str()));

    let rec = recovery_view(&restored).await;
    let recent = rec["recent"].as_array().unwrap();
    assert!(
        recent
            .first()
            .is_some_and(|op| op["phase"] == "completed" && op["source"] == "cli"),
        "recovery history records the restore: {rec}"
    );
}

/// #1196 / #1200: offline backup documents the generated browser lists in `excluded`
/// without archiving `lists/`, writes cleanly to separate destination storage while enforcing
/// `create_new`, and leaves the source instance untouched when output creation fails.
#[test]
fn offline_backup_manifest_exclusions_separate_destination_and_create_new() {
    let (dir, init, _, _) = common::init_dir();
    std::fs::create_dir_all(dir.path().join("lists")).unwrap();
    std::fs::write(dir.path().join("lists/b1.txt"), b"example.com\n").unwrap();

    let dest = tempfile::tempdir().unwrap();
    let file = dest.path().join("separate-backup.tar.zst");
    let out = common::run_bin(&[
        "backup",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--output",
        file.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let saved = std::fs::read(&file).unwrap();

    let (m, seen) = unpacked(&file, &dest.path().join("unpacked"));
    assert_eq!(m.instance_id, init.marker.instance_id);
    assert!(
        m.excluded
            .iter()
            .any(|line| line.contains("browser") && line.contains("lists/")),
        "manifest exclusions must cover the generated browser lists: {:?}",
        m.excluded
    );
    assert!(
        seen.iter().all(|u| !u.rel.starts_with("lists/")),
        "generated lists/ files must remain excluded from archive contents"
    );

    // create_new refuses to overwrite an existing file and leaves its bytes intact.
    let retry = common::run_bin(&[
        "backup",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--output",
        file.to_str().unwrap(),
    ]);
    assert_eq!(retry.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&retry.stderr).contains("cannot create"));
    assert_eq!(std::fs::read(&file).unwrap(), saved);

    // An invalid output destination fails as an output error and leaves source & work_dir clean.
    let missing = dest.path().join("no-such-dir/backup.tar.zst");
    let failed = common::run_bin(&[
        "backup",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--output",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(failed.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(stderr.contains("cannot create"), "{stderr}");
    assert!(!stderr.contains("data volume"), "{stderr}");
    assert!(!missing.exists());
    assert!(
        std::fs::read_dir(recovery::work_dir(dir.path())).map_or(true, |mut rd| rd.next().is_none()),
        "backup snapshot work dir must be cleaned up"
    );
    assert_eq!(
        picket_core::instance::require_marker(dir.path())
            .unwrap()
            .instance_id,
        init.marker.instance_id
    );
}

/// #1195: recovery bounds and sanitizes parser, configuration, bundle metadata and marker errors
/// without echoing raw untrusted values, validates manifest/marker metadata formats, preserves
/// normal round trips, and leaves the working instance untouched on every refusal.
#[test]
fn recovery_bounds_diagnostics_and_validates_manifest_and_marker_metadata() {
    const RAW_LEAK: &str = "SYNTHETIC-LEAK-TOKEN";

    let (source, source_init, _, _) = common::init_dir();
    let origin = recovery::backup::Origin {
        data_dir: source.path().to_owned(),
        store_root: source.path().to_owned(),
        core: None,
    };
    let mut good_bytes = Vec::new();
    recovery::backup::snapshot(&origin)
        .unwrap()
        .write(&mut good_bytes)
        .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let good_file = tmp.path().join("good.tar.zst");
    std::fs::write(&good_file, &good_bytes).unwrap();
    let fresh = |name: &str| {
        let d = tmp.path().join(name);
        let (m, _) = unpacked(&good_file, &d);
        (d, m)
    };

    let raw_payload = format!("{RAW_LEAK}\n\r\u{1b}[31m{}", "é".repeat(512));
    let mut cases: Vec<(&str, Vec<u8>, &str)> = Vec::new();

    // 1. Raw manifest.json with wrong type embedding a synthetic raw value.
    {
        let bad_manifest = serde_json::json!({
            "format": archive::FORMAT,
            "format_version": raw_payload,
        })
        .to_string();
        let mut tar = Vec::new();
        let mut h = [0u8; 512];
        let name = archive::MANIFEST.as_bytes();
        h[..name.len()].copy_from_slice(name);
        h[100..108].copy_from_slice(b"0000600\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", bad_manifest.len());
        h[124..136].copy_from_slice(size_oct.as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].fill(b' ');
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        let sum_oct = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(sum_oct.as_bytes());
        tar.extend_from_slice(&h);
        tar.extend_from_slice(bad_manifest.as_bytes());
        let pad = (512 - bad_manifest.len() % 512) % 512;
        tar.resize(tar.len() + pad + 1024, 0);
        let z = ruzstd::encoding::compress_to_vec(&tar[..], ruzstd::encoding::CompressionLevel::Fastest);
        cases.push(("manifest json", z, "manifest is unreadable"));
    }

    // 2. Malformed and long manifest metadata fields.
    type MetadataCase = (&'static str, fn(&mut archive::Manifest, &str), &'static str);
    let metadata_cases: [MetadataCase; 5] = [
        (
            "bad manifest instance_id",
            |m, raw| m.instance_id = raw.into(),
            "invalid instance_id",
        ),
        (
            "bad manifest created_at",
            |m, raw| m.created_at = raw.into(),
            "invalid created_at",
        ),
        (
            "bad manifest core_version",
            |m, raw| m.core_version = raw.into(),
            "invalid core_version",
        ),
        (
            "bad manifest fingerprint",
            |m, raw| m.fingerprint = raw.into(),
            "invalid identity fingerprint",
        ),
        (
            "bad manifest lanca_fingerprint",
            |m, raw| m.lanca_fingerprint = raw.into(),
            "invalid LAN CA fingerprint",
        ),
    ];
    for (label, mutate, want) in metadata_cases {
        let (d, m) = fresh(label);
        cases.push((label, repack(&d, &m, |m| mutate(m, &raw_payload)), want));
    }

    // 3. Malformed marker JSON, invalid marker created_at, and unrecognized long confirmed_release.
    {
        let (d, m) = fresh("marker-json");
        let bad = serde_json::json!({ "format": raw_payload }).to_string();
        std::fs::write(d.join("data").join(picket_core::instance::MARKER), bad).unwrap();
        cases.push(("marker json", repack(&d, &m, |_| {}), "marker is unreadable"));
    }
    {
        let (d, m) = fresh("marker-created-at");
        let p = d.join("data").join(picket_core::instance::MARKER);
        let mut marker: picket_core::instance::Marker =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        marker.created_at = "2026-01-01T00:00:00Z".into();
        std::fs::write(&p, serde_json::to_vec(&marker).unwrap()).unwrap();
        cases.push((
            "marker created_at",
            repack(&d, &m, |_| {}),
            "marker has an invalid created_at",
        ));
    }
    {
        let (d, m) = fresh("marker-release");
        let p = d.join("data").join(picket_core::instance::MARKER);
        let mut marker: picket_core::instance::Marker =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        marker.confirmed_release = format!("bad\n\r\u{1b}{}", "é".repeat(512));
        std::fs::write(&p, serde_json::to_vec(&marker).unwrap()).unwrap();
        cases.push(("marker release", repack(&d, &m, |_| {}), "unrecognized release"));
    }

    // 4. Malformed bundle_store JSON with raw value in wrong-typed field.
    {
        let (d, m) = fresh("bundle-store-json");
        let bad_files = serde_json::json!([{
            "file": "1-b.kv",
            "bytes": raw_payload,
            "blake3": "00".repeat(32)
        }])
        .to_string();
        rusqlite::Connection::open(d.join("data/core.db"))
            .unwrap()
            .execute(
                "INSERT INTO bundle_store(bundle_id, dir, files_json, counts_json, damaged)
                 VALUES ('b1', 1, ?1, '{}', NULL)",
                [bad_files],
            )
            .unwrap();
        cases.push((
            "bundle_store json",
            repack(&d, &m, |_| {}),
            "bundle_store row of the backup is unreadable",
        ));
    }

    // 5. Malformed proxies.body_json triggering load_selected serde_json error.
    {
        let (d, m) = fresh("proxy-config-json");
        let bad_proxy = serde_json::json!({
            "id": "p1",
            "name": "P1",
            "protocol": raw_payload,
            "address": "127.0.0.1:8080"
        })
        .to_string();
        rusqlite::Connection::open(d.join("data/core.db"))
            .unwrap()
            .execute(
                "INSERT INTO proxies(id, body_json) VALUES ('p1', ?1)",
                [bad_proxy],
            )
            .unwrap();
        cases.push((
            "proxy config json",
            repack(&d, &m, |_| {}),
            "configuration doesn't load",
        ));
    }

    // 6. Provider bad_config with a raw payload + multiple unknown_* errors with long Unicode IDs.
    {
        let (d, m) = fresh("provider-bad-config");
        let bad_cfg = serde_json::json!({ "url": raw_payload, "timeout_s": raw_payload }).to_string();
        rusqlite::Connection::open(d.join("data/core.db"))
            .unwrap()
            .execute(
                "INSERT INTO feed_providers
                 (id, name, enabled, module, config_json, trigger_json, files_json)
                 VALUES ('p1', 'P1', 1, 'http', ?1, '{\"kind\":\"dynamic\"}', '[]')",
                [bad_cfg],
            )
            .unwrap();
        cases.push((
            "provider bad_config",
            repack(&d, &m, |_| {}),
            "feed_provider p1: invalid config",
        ));
    }
    {
        let (d, m) = fresh("many-config-errors");
        let c = rusqlite::Connection::open(d.join("data/core.db")).unwrap();
        for i in 0..8 {
            let pid = format!("p{i}\n{}", "é".repeat(200));
            let module = format!("mod{i}\r{}", "🦀".repeat(200));
            c.execute(
                "INSERT INTO feed_providers
                 (id, name, enabled, module, config_json, trigger_json, files_json)
                 VALUES (?1, 'P', 1, ?2, '{}', '{\"kind\":\"dynamic\"}', '[]')",
                rusqlite::params![pid, module],
            )
            .unwrap();
        }
        cases.push((
            "many config errors",
            repack(&d, &m, |_| {}),
            "can't run the backup's configuration",
        ));
    }

    let (target, target_init, _, _) = common::init_dir();
    let before = common::listing(target.path());

    for (label, bytes, want) in cases {
        let out = recover_dir(target.path(), &bytes);
        assert_eq!(out.status.code(), Some(1), "{label}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        let trimmed = stderr.trim_end_matches('\n');
        assert!(trimmed.contains(want), "{label}: {trimmed}");
        assert!(
            !trimmed.contains(RAW_LEAK),
            "{label}: echoed raw value: {trimmed}"
        );
        assert_eq!(
            trimmed.lines().count(),
            1,
            "{label}: multi-line stderr: {trimmed}"
        );
        assert!(
            !trimmed
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
            "{label}: control char in stderr: {trimmed:?}"
        );
        assert!(
            trimmed.len() <= 700,
            "{label}: unbounded stderr ({} B)",
            trimmed.len()
        );

        let state = recovery::read_state(target.path()).unwrap();
        assert!(state.current.is_none(), "{label}");
        let recent = &state.recent[0];
        assert_eq!(recent.phase, recovery::Phase::Rejected, "{label}");
        let err = recent.error.as_deref().unwrap();
        assert!(err.contains(want), "{label}: {err}");
        assert!(
            !err.contains(RAW_LEAK),
            "{label}: echoed raw value in state.json: {err}"
        );
        assert_eq!(err.lines().count(), 1, "{label}: multi-line error in state.json");
        assert!(
            !err.chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
            "{label}: control char in state.json: {err:?}"
        );
        assert!(
            err.len() <= 520,
            "{label}: unbounded state.json error ({} B)",
            err.len()
        );
        assert!(
            !recovery::candidate_dir(target.path(), &recent.id).exists(),
            "{label}"
        );

        // The working instance stays completely untouched across every refusal.
        let mut after = common::listing(target.path());
        after.retain(|n| n != recovery::DIR);
        assert_eq!(after, before, "{label}");
        assert_eq!(
            picket_core::instance::require_marker(target.path())
                .unwrap()
                .instance_id,
            target_init.marker.instance_id,
            "{label}"
        );
    }

    // Normal round trip succeeds and records validated bounded metadata in stdout and state.json.
    let ok = recover_dir(target.path(), &good_bytes);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    let stdout = String::from_utf8(ok.stdout).unwrap();
    let line = stdout.trim_end_matches('\n');
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(line.contains(&source_init.marker.instance_id), "{line}");
    let state = recovery::read_state(target.path()).unwrap();
    let accepted = state.current.expect("accepted operation recorded");
    assert_eq!(accepted.phase, recovery::Phase::Accepted);
    let info = accepted.backup.expect("BackupInfo recorded");
    assert_eq!(info.instance_id, source_init.marker.instance_id);
    assert_eq!(info.fingerprint, source_init.fingerprint);
    assert_eq!(info.core_version, picket_api::release_version());
    assert_eq!(info.created_at.len(), 27);
    assert!(line.contains(&info.created_at), "{line}");
}

/// #1199: recovery carries `edge_external_health` alongside `edge_status` for matching gateways
/// (same id and key), including updated and cleared entries, surfaces them immediately on restart
/// before the next heartbeat, keeps non-matching keys isolated, and restores pre-recovery state on
/// rollback.
#[tokio::test(flavor = "multi_thread")]
async fn recovery_keeps_gateway_and_external_health_from_same_report() {
    use common::edge::{heartbeat, hello, send};
    use picket_api::session::ExternalHealthStatus;

    let srv = server().await;
    let a = core_with(&srv).await;

    let e1 = FakeEdge::registered(&a, "gw-changed").await;
    let e2 = FakeEdge::registered(&a, "gw-rotated").await;
    let e3 = FakeEdge::registered(&a, "gw-cleared").await;

    // 1. Initial reports before the backup.
    let mut h1 = hello("b1");
    h1["external_health"] = json!([
        {
            "name": "picket-unifi-guard",
            "status": "ok",
            "version": "0.1.0",
            "summary": "initial gateway guard",
            "checked_at_unix": 1700000000_u64,
            "max_age_secs": 1800_u64
        },
        {
            "name": "picket-unifi-guard-ap-020000000053",
            "status": "ok",
            "version": "0.1.0",
            "summary": "initial AP guard",
            "checked_at_unix": 1700000005_u64,
            "max_age_secs": 1800_u64
        }
    ]);
    let (mut ws1, _) = e1.session(h1).await;

    let mut h2 = hello("b2");
    h2["external_health"] = json!([{
        "name": "picket-unifi-guard",
        "status": "ok",
        "version": "0.1.0",
        "summary": "backup key guard",
        "checked_at_unix": 1700000010_u64,
        "max_age_secs": 1800_u64
    }]);
    let (ws2, _) = e2.session(h2).await;

    let mut h3 = hello("b3");
    h3["external_health"] = json!([{
        "name": "picket-unifi-guard",
        "status": "ok",
        "version": "0.1.0",
        "summary": "will be cleared",
        "checked_at_unix": 1700000020_u64,
        "max_age_secs": 1800_u64
    }]);
    let (mut ws3, _) = e3.session(h3).await;

    wait_until("initial external_health rows stored", || async {
        q_i64(&a, "SELECT count(*) FROM edge_external_health").await == 4
    })
    .await;

    let backup = backup_bytes(&a).await;

    // 2. Post-backup reports:
    // - e1 (matching key): updated gateway guard + AP guard entry removed.
    let mut hb1 = heartbeat("b1", a.state.clock.now(), 2500, 42);
    hb1["external_health"] = json!([{
        "name": "picket-unifi-guard",
        "status": "ok",
        "version": "0.2.0",
        "summary": "updated gateway guard",
        "checked_at_unix": 1700000900_u64,
        "max_age_secs": 900_u64
    }]);
    send(&mut ws1, json!({"type": "heartbeat", "data": hb1})).await;

    // - e3 (matching key): all external health entries cleared.
    let mut hb3 = heartbeat("b3", a.state.clock.now(), 3500, 7);
    hb3["external_health"] = json!([]);
    send(&mut ws3, json!({"type": "heartbeat", "data": hb3})).await;

    // - e2: rotate to a replacement key and report newer external health under that key.
    drop(ws2);
    let mut e2_new = FakeEdge::new(&a, "gw-rotated");
    e2_new.id = e2.id.clone();
    let r = ui(&a, Method::PUT, &format!("/edges/{}", e2.id))
        .json(&json!({"name": "gw-rotated", "key": e2_new.fingerprint}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let mut h2_new = hello("b2-new");
    h2_new["external_health"] = json!([{
        "name": "picket-unifi-guard",
        "status": "ok",
        "version": "0.2.0",
        "summary": "replacement key guard",
        "checked_at_unix": 1700000950_u64,
        "max_age_secs": 900_u64
    }]);
    let (mut ws2_new, _) = e2_new.session(h2_new).await;
    let mut hb2_new = heartbeat("b2-new", a.state.clock.now(), 4500, 99);
    hb2_new["external_health"] = json!([{
        "name": "picket-unifi-guard",
        "status": "ok",
        "version": "0.2.0",
        "summary": "replacement key guard",
        "checked_at_unix": 1700000950_u64,
        "max_age_secs": 900_u64
    }]);
    send(&mut ws2_new, json!({"type": "heartbeat", "data": hb2_new})).await;

    wait_until("post-backup heartbeats and external health stored", || async {
        q_i64(
            &a,
            "SELECT count(*) FROM edge_external_health WHERE checked_at_unix IN (1700000900, 1700000950)",
        )
        .await
            == 2
            && q_i64(&a, "SELECT count(*) FROM edge_external_health").await == 2
            && q_i64(
                &a,
                "SELECT count(*) FROM edge_status WHERE json_extract(heartbeat_json, '$.up_ms') IN (2500, 3500, 4500)",
            )
            .await
                == 3
    })
    .await;

    drop(ws1);
    drop(ws2_new);
    drop(ws3);

    // Snapshot post-backup state twice: once for successful recovery, once for rollback.
    a.stop.cancel();
    let dir_ok = tempfile::tempdir().unwrap();
    common::snapshot_dir(a.dir.path(), dir_ok.path());
    let dir_rb = tempfile::tempdir().unwrap();
    common::snapshot_dir(a.dir.path(), dir_rb.path());

    // 3. Recover from the older backup and start WITHOUT any edge connecting (before next heartbeat).
    let out = recover_dir(dir_ok.path(), &backup);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let restored = common::start_core_in(dir_ok, a.init.clone(), opts(&srv)).await;

    let v1 = picket_core::edges::status::view(&restored.state, &e1.id)
        .await
        .unwrap();
    assert_eq!(
        v1.heartbeat.as_ref().and_then(|h| h["up_ms"].as_u64()),
        Some(2500),
        "e1 keeps carried newer heartbeat before next heartbeat"
    );
    assert_eq!(v1.external_health.len(), 1, "{:?}", v1.external_health);
    assert_eq!(v1.external_health[0].name, "picket-unifi-guard");
    assert_eq!(v1.external_health[0].status, ExternalHealthStatus::Ok);
    assert_eq!(v1.external_health[0].version.as_deref(), Some("0.2.0"));
    assert_eq!(
        v1.external_health[0].summary.as_deref(),
        Some("updated gateway guard")
    );
    assert_eq!(v1.external_health[0].checked_at_unix, 1700000900);
    assert_eq!(v1.external_health[0].max_age_secs, Some(900));

    let v3 = picket_core::edges::status::view(&restored.state, &e3.id)
        .await
        .unwrap();
    assert_eq!(
        v3.heartbeat.as_ref().and_then(|h| h["up_ms"].as_u64()),
        Some(3500)
    );
    assert!(
        v3.external_health.is_empty(),
        "e3's cleared external health must not revert to stale backup entries: {:?}",
        v3.external_health
    );

    let v2 = picket_core::edges::status::view(&restored.state, &e2.id)
        .await
        .unwrap();
    assert_eq!(
        v2.external_health.len(),
        1,
        "non-matching key keeps backup external health: {:?}",
        v2.external_health
    );
    assert_eq!(v2.external_health[0].version.as_deref(), Some("0.1.0"));
    assert_eq!(v2.external_health[0].summary.as_deref(), Some("backup key guard"));
    assert_eq!(v2.external_health[0].checked_at_unix, 1700000010);
    assert_eq!(v2.external_health[0].max_age_secs, Some(1800));

    // 4. Rollback preserves pre-recovery status and external health for every edge.
    let out = recover_dir(dir_rb.path(), &backup);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let rb_id = recovery::read_state(dir_rb.path()).unwrap().current.unwrap().id;
    rusqlite::Connection::open(recovery::candidate_dir(dir_rb.path(), &rb_id).join("data/core.db"))
        .unwrap()
        .execute_batch("PRAGMA user_version = 999")
        .unwrap();
    let o = picket_core::run::StartOptions {
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..opts(&srv)
    };
    let stop = tokio_util::sync::CancellationToken::new();
    let first = picket_core::run::start_with(dir_rb.path(), stop, o).await;
    assert_eq!(first.err().expect("bad candidate must fail").code, 1);

    let rolled = common::start_core_in(dir_rb, a.init.clone(), opts(&srv)).await;
    let rv1 = picket_core::edges::status::view(&rolled.state, &e1.id)
        .await
        .unwrap();
    assert_eq!(rv1.external_health.len(), 1);
    assert_eq!(rv1.external_health[0].checked_at_unix, 1700000900);
    let rv2 = picket_core::edges::status::view(&rolled.state, &e2.id)
        .await
        .unwrap();
    assert_eq!(rv2.external_health.len(), 1);
    assert_eq!(rv2.external_health[0].checked_at_unix, 1700000950);
    assert_eq!(
        rv2.external_health[0].summary.as_deref(),
        Some("replacement key guard")
    );
    let rv3 = picket_core::edges::status::view(&rolled.state, &e3.id)
        .await
        .unwrap();
    assert!(rv3.external_health.is_empty());
}

/// [`populated`] with its bundle built, so each store holds files.
async fn populated_and_built(srv: &TestServer) -> (Core, FakeEdge) {
    let (c, edge) = populated(srv).await;
    build(&c, "b1").await.expect("built");
    (c, edge)
}

/// Changes the file at `p` in place, as a damaged disk would: its length stays.
fn flip_a_byte(p: &Path) {
    let mut b = std::fs::read(p).unwrap();
    let mid = b.len() / 2;
    b[mid] ^= 1;
    std::fs::write(p, b).unwrap();
}

fn lose(p: &Path) {
    std::fs::remove_file(p).unwrap();
}

/// Puts another file that passes its own checks at `p`, of the same length where it can be: a
/// store file's body changes with its trailing hash, a gzip form holds another text.
fn swap_for_another_valid_file(p: &Path) {
    let mut b = std::fs::read(p).unwrap();
    if p.extension().is_some_and(|e| e == "gz") {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"another.example\n").unwrap();
        b = gz.finish().unwrap();
    } else {
        let body = b.len() - 32;
        b[body / 2] ^= 1;
        let h = blake3::hash(&b[..body]);
        b[body..].copy_from_slice(h.as_bytes());
    }
    std::fs::write(p, b).unwrap();
}

/// An offline backup of `dir`: the archive, or why it failed.
fn offline_backup(dir: &Path) -> Result<Vec<u8>, String> {
    let origin = recovery::backup::Origin {
        data_dir: dir.to_owned(),
        store_root: dir.to_owned(),
        core: None,
    };
    let mut bytes = Vec::new();
    recovery::backup::snapshot(&origin)
        .and_then(|s| s.write(&mut bytes))
        .map(|_| bytes)
        .map_err(|e| format!("{e:#}"))
}

/// A backup of another release with a setting that this one can't read is refused: the setting would quietly
/// become a default. In a backup of this release, it is the instance's own and stays as it is.
#[test]
fn a_setting_this_release_cant_read_refuses_another_releases_backup() {
    let recovered = |unknown: bool, version: &str| {
        let (d, _, _, _) = common::init_dir();
        if unknown {
            rusqlite::Connection::open(d.path().join("core.db"))
                .unwrap()
                .execute(
                    "INSERT INTO settings(key, value_json) VALUES ('of.another_release', '1')",
                    [],
                )
                .unwrap();
        }
        let out = tempfile::tempdir().unwrap();
        let file = out.path().join("b.tar.zst");
        std::fs::write(&file, offline_backup(d.path()).unwrap()).unwrap();
        let (m, _) = unpacked(&file, &out.path().join("unpacked"));
        let backup = repack(&out.path().join("unpacked"), &m, |m| {
            m.core_version = version.into();
        });
        let (target, _, _, _) = common::init_dir();
        let r = recover_dir(target.path(), &backup);
        let why = String::from_utf8_lossy(&r.stderr).into_owned();
        assert!(
            r.status.success() || why.contains("can't read settings of the backup's: of.another_release"),
            "{why}"
        );
        r.status.success()
    };
    let this = picket_api::VERSION;
    assert_eq!(
        [
            recovered(false, "999.0.0"),
            recovered(true, this),
            recovered(true, "999.0.0")
        ],
        [true, true, false]
    );
}

/// #2022: a backup checks each file as a recovery does. One with a damaged or missing file, or with
/// another valid file in its place, fails and names it. A damaged store is marked, so the next
/// backup recovers; a damaged blob blocks backups until an intact copy is back.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_with_a_damaged_file_fails_and_names_it() {
    let srv = server().await;
    let (c, _edge) = populated_and_built(&srv).await;
    let whole = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), whole.path());
    let files: Vec<String> = {
        let bytes = offline_backup(whole.path()).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("b.tar.zst");
        std::fs::write(&file, bytes).unwrap();
        let (_, seen) = unpacked(&file, &tmp.path().join("x"));
        let first = |of: fn(&archive::Kind) -> bool| seen.iter().find(|u| of(&u.kind)).unwrap().rel.clone();
        vec![
            first(|k| matches!(k, archive::Kind::Blob(_))),
            first(|k| matches!(k, archive::Kind::BlobGz(_))),
            first(|k| matches!(k, archive::Kind::Segment(..))),
            first(|k| matches!(k, archive::Kind::KeySetFile(..))),
        ]
    };
    for rel in &files {
        let dir = tempfile::tempdir().unwrap();
        for damage in [flip_a_byte, swap_for_another_valid_file, lose] {
            // A new copy each time: a backup marks the store it found damaged.
            std::fs::remove_dir_all(dir.path()).unwrap();
            std::fs::create_dir(dir.path()).unwrap();
            common::snapshot_dir(whole.path(), dir.path());
            let p = dir.path().join(rel);
            let intact = std::fs::read(&p).unwrap();
            damage(&p);
            let e = offline_backup(dir.path()).unwrap_err();
            assert!(e.contains(rel.as_str()), "{rel}: {e}");
            if rel.starts_with("blobs/") {
                let put_back = format!("Put an intact copy back at {},", p.display());
                assert!(e.contains(&put_back), "{rel}: {e}");
                std::fs::write(&p, intact).unwrap();
            } else {
                assert!(e.contains("take the backup again once"), "{rel}: {e}");
            }
        }
        let bytes = offline_backup(dir.path()).unwrap();
        let (target, _, _, _) = common::init_dir();
        let out = recover_dir(target.path(), &bytes);
        assert!(
            out.status.success(),
            "{rel}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// A blob lost from a running core fails the backup before its response begins: the answer names
/// the file and what to do.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_without_a_lost_blob_says_which_file_it_is() {
    let srv = server().await;
    let (c, _edge) = populated(&srv).await;
    let b3 = q_text(&c, "SELECT blob FROM manual_files WHERE feed_id = 'm1'")
        .await
        .unwrap();
    let dir = c.dir.path().join("blobs").join(&b3[..2]);
    for form in [b3.clone(), format!("{b3}.gz")] {
        recovery::remove_any(&dir.join(form)).unwrap();
    }
    let r = ui(&c, Method::GET, "/instance/backup").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let e: Value = r.json().await.unwrap();
    let text = e.to_string();
    assert!(text.contains("backup_failed") && text.contains(&b3), "{e}");
    assert!(text.contains("manual feed m1"), "{e}");
}

/// #2022: a damaged file ends the download of a running core's backup as a broken one. It doesn't
/// block the next: a live feed's store is rebuilt, and a deleted feed's, which nothing rebuilds,
/// is left out.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_store_breaks_one_download_and_not_the_next() {
    let srv = server().await;
    let (c, _edge) = populated_and_built(&srv).await;
    // The deleted feed's store stays: the bundle's version read it.
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "p"}]}),
    )
    .await;
    let r = ui(&c, Method::DELETE, "/feeds/m1").send().await.unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    wait_until("the deleted feed's closed store", || async {
        q_i64(&c, "SELECT count(*) FROM feed_store WHERE closed_run IS NOT NULL").await == 1
    })
    .await;
    // A build that still read a store could find its damage before the backup does.
    common::bundles::settle(&c, "b1").await;
    const LIVE: &str = "f.feed_id = 'p'";
    for which in ["f.closed_run IS NOT NULL", LIVE] {
        let rel = q_text(
            &c,
            &format!(
                "SELECT 'feeds/' || s.dir || '/' || s.file FROM feed_segments s
                 JOIN feed_store f ON f.dir = s.dir WHERE {which} LIMIT 1"
            ),
        )
        .await
        .unwrap();
        flip_a_byte(&c.dir.path().join(&rel));
        // The backup is small: it may fail before the response's head is sent.
        if let Ok(r) = ui(&c, Method::GET, "/instance/backup").send().await {
            assert_eq!(r.status(), StatusCode::OK);
            assert!(r.bytes().await.is_err(), "{rel}: a broken download");
        }
        if which == LIVE {
            wait_until("the live feed's rebuild", || async {
                q_i64(
                    &c,
                    "SELECT count(*) FROM feed_runs
                     WHERE feed_id = 'p' AND kind = 'rebuild' AND status = 'accepted'",
                )
                .await
                    == 1
            })
            .await;
        }
        let bytes = backup_bytes(&c).await;
        let (target, _, _, _) = common::init_dir();
        let out = recover_dir(target.path(), &bytes);
        assert!(
            out.status.success(),
            "{rel}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
