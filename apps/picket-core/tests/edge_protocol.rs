//! The edge API against an in-process fake edge (build-and-test.md §5 rows: mTLS / TOFU (the
//! bucket's access rules, a raw-download blob), Convergence (core side), Edge requests (core
//! side), Edge conditions, Metrics, LAN CA (a CSR for another edge's listener), Independence (a
//! batch with a record core parses but can't store), and log ingest (api.md §2, §5; core.md §6)).

use crate::common;

use std::time::Duration;

use common::edge::{
    FakeEdge, answer, closed, eventually, heartbeat, hello, query, recv_changed, recv_type, send,
};
use jiff::Timestamp;
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};
use rusqlite::OptionalExtension;
use serde_json::{Value, json};

fn plain() -> Option<Value> {
    Some(json!({"web": {"tls": "off"}}))
}

fn ts(t: Timestamp) -> String {
    picket_api::time::format_micros(&t)
}

async fn add_client(c: &common::Core, name: &str) {
    let mac = format!("02:00:00:00:00:{:02x}", name.len() as u8 + name.as_bytes()[0]);
    c.state
        .config
        .apply(
            EntityKind::Client,
            Op::Create(json!({"name": name, "macs": [mac]})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
}

async fn q1<T: rusqlite::types::FromSql + Send + 'static>(
    c: &common::Core,
    sql: &'static str,
    p: Vec<String>,
) -> Option<T> {
    c.state
        .db
        .read(move |conn| {
            Ok::<_, anyhow::Error>(
                conn.query_row(sql, rusqlite::params_from_iter(p.iter()), |r| r.get(0))
                    .optional()?,
            )
        })
        .await
        .unwrap()
}

async fn alert_open(c: &common::Core, key: &str) -> bool {
    c.state
        .alerts
        .get_by_key(key)
        .await
        .unwrap()
        .is_some_and(|a| a.state == picket_core::alerts::AlertState::Open)
}

#[tokio::test(flavor = "multi_thread")]
async fn config_objects_etags_ranges_and_access_rules() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    // Start-up's builds publish first, so the manifest stays the same for the checks below.
    common::settled(&c).await;

    // 200: the edge's own config, ETag = BLAKE3 of the bytes, no-store (api.md §2).
    let r = a.get(&a.config_path()).await;
    assert_eq!(r.status(), 200);
    let h = r.headers().clone();
    let body = r.bytes().await.unwrap();
    let id = picket_api::ids::object_id(&body);
    assert_eq!(h["etag"], format!("\"{id}\"").as_str());
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(h["accept-ranges"], "bytes");
    assert!(h.contains_key("last-modified"));
    assert_eq!(h["content-length"], body.len().to_string().as_str());
    // The manifest names the config by id (decision record 0131), served by the same rules.
    let manifest: Value = serde_json::from_slice(&body).unwrap();
    let cid = manifest["config"].as_str().unwrap().to_string();
    let r = a.get(&format!("/objects/configs/{}/{cid}.json", a.fp_path)).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["etag"], format!("\"{cid}\"").as_str());
    assert_eq!(r.headers()["cache-control"], "no-store");
    let config_bytes = r.bytes().await.unwrap();
    assert_eq!(picket_api::ids::object_id(&config_bytes), cid);
    let cfg: Value = serde_json::from_slice(&config_bytes).unwrap();
    assert_eq!(cfg["edge"]["id"], a.id.as_str());
    assert_eq!(cfg["edge"]["name"], "edge-a");
    // Only the edge's own: not under another edge's path, nor another edge's config under its own.
    assert_eq!(b.get(&format!("/objects/configs/{}/{cid}.json", a.fp_path)).await.status(), 403);
    assert_eq!(b.get(&format!("/objects/configs/{}/{cid}.json", b.fp_path)).await.status(), 404);
    // A name that isn't an id is no object (the client already folds `..` away).
    assert_eq!(a.get(&format!("/objects/configs/{}/x.json", a.fp_path)).await.status(), 404);
    assert_eq!(a.get(&format!("/objects/configs/{}/{cid}.json.bak", a.fp_path)).await.status(), 404);

    // 304 on a matching If-None-Match: the status alone.
    let (st, etag, _) = a.config(Some(&id)).await;
    assert_eq!(st, 304);
    assert_eq!(etag.as_deref(), Some(id.as_str()));
    let r = a
        .http
        .get(a.url(&a.config_path()))
        .header("If-None-Match", format!("\"{id}\""))
        .send()
        .await
        .unwrap();
    assert!(r.headers().get("content-type").is_none());

    // 403: another edge's config, existing or not.
    assert_eq!(a.get(&b.config_path()).await.status(), 403);
    assert_eq!(a.get("/objects/configs/AAAA.json").await.status(), 403);
    // 405: not GET or HEAD, with no body and no Content-Type.
    let r = a.http.post(a.url(&a.config_path())).send().await.unwrap();
    assert_eq!(r.status(), 405);
    assert!(r.headers().get("content-type").is_none());
    assert!(r.bytes().await.unwrap().is_empty());
    // 412: If-Match fails.
    let r = a
        .http
        .get(a.url(&a.config_path()))
        .header("If-Match", "\"0000\"")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 412);
    // Ranges: 206 with Content-Range; 416 for a bad one.
    let r = a
        .http
        .get(a.url(&a.config_path()))
        .header("Range", "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(
        r.headers()["content-range"],
        format!("bytes 0-9/{}", body.len()).as_str()
    );
    assert_eq!(r.bytes().await.unwrap(), body.slice(0..10));
    let r = a
        .http
        .get(a.url(&a.config_path()))
        .header("Range", "bytes=999999-")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 416);
    // HEAD: headers only.
    let r = a.http.head(a.url(&a.config_path())).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["etag"], format!("\"{id}\"").as_str());

    // Blobs: bundle and verdict-set kinds only; a raw download is 404 (api.md §2 Sources).
    let dd = c.state.data_dir.clone();
    let (raw, bundle_blob, head) = c
        .state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            let raw = picket_core::blobs::put(&tx, &dd, picket_core::blobs::kind::DOWNLOAD, b"||ads.example^\n")?;
            let bb = picket_core::blobs::put(&tx, &dd, picket_core::blobs::kind::BUNDLE, b"bundle file bytes")?;
            let head = picket_core::blobs::put(&tx, &dd, picket_core::blobs::kind::BUNDLE, br#"{"head":1}"#)?;
            tx.execute(
                "INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at)
                 VALUES ('block-common', ?1, '{}', '{}', 'x', '2026-01-01T00:00:00.000000Z')",
                [&head],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>((raw, bb, head))
        })
        .await
        .unwrap();
    assert_eq!(a.get(&format!("/objects/blobs/{raw}")).await.status(), 404);
    let r = a.get(&format!("/objects/blobs/{bundle_blob}")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "max-age=31536000, immutable");
    assert_eq!(r.headers()["etag"], format!("\"{bundle_blob}\"").as_str());
    assert_eq!(r.bytes().await.unwrap().as_ref(), b"bundle file bytes");
    let r = a
        .http
        .get(a.url(&format!("/objects/blobs/{bundle_blob}")))
        .header("Range", "bytes=-5")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(r.bytes().await.unwrap().as_ref(), b"bytes");
    let r = a
        .get(&format!("/objects/bundles/block-common/heads/{head}.json"))
        .await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.bytes().await.unwrap().as_ref(), br#"{"head":1}"#);
    assert_eq!(
        a.get(&format!("/objects/bundles/other/heads/{head}.json"))
            .await
            .status(),
        404
    );
    assert_eq!(a.get("/objects/nothing/here").await.status(), 404);
    assert_eq!(
        a.get("/objects/releases/0.1.0/picket-edge-0.1.0-x86_64.tar.gz")
            .await
            .status(),
        404
    );

    // Serving the manifest pinned the config it names for that edge (storage.md §4).
    let pinned: Option<String> = q1(
        &c,
        "SELECT id FROM edge_pins WHERE edge_id = ?1 AND kind = 'config'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(pinned.as_deref(), Some(cid.as_str()));
}

/// An edge takes a 404 on `blobs/` as a blob lost for good (#153 §5.3), so core answers 404
/// only when a blob's row or its file is gone. Any other failure to reach the file (here
/// ENOTDIR; EMFILE, EIO, EACCES and ESTALE alike) is core's own and answers 500, which the edge
/// retries.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_missing_blob_answers_404() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let dd = c.state.data_dir.clone();
    // Two bundle blobs under different two-character directories.
    let (gone, broken) = c
        .state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            let kind = picket_core::blobs::kind::BUNDLE;
            let gone = picket_core::blobs::put(&tx, &dd, kind, b"a blob whose file is deleted")?;
            let mut i = 0u32;
            let broken = loop {
                let b = picket_core::blobs::put(&tx, &dd, kind, format!("a blob core can't reach {i}").as_bytes())?;
                if b[..2] != gone[..2] {
                    break b;
                }
                i += 1;
            };
            tx.commit()?;
            Ok::<_, anyhow::Error>((gone, broken))
        })
        .await
        .unwrap();
    for b in [&gone, &broken] {
        assert_eq!(a.get(&format!("/objects/blobs/{b}")).await.status(), 200);
    }
    std::fs::remove_file(picket_core::blobs::path(&c.state.data_dir, &gone).unwrap()).unwrap();
    assert_eq!(a.get(&format!("/objects/blobs/{gone}")).await.status(), 404);
    // Its directory replaced by a file: the path can't be reached, though nothing says the blob
    // is gone.
    let path = picket_core::blobs::path(&c.state.data_dir, &broken).unwrap();
    let dir = path.parent().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::write(dir, b"not a directory").unwrap();
    let r = a.get(&format!("/objects/blobs/{broken}")).await;
    assert_eq!(r.status(), 500);
    let r = a
        .http
        .head(a.url(&format!("/objects/blobs/{broken}")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 500);
    // An id core has no row for is a miss.
    let unknown = picket_api::ids::object_id(b"never stored");
    assert_eq!(a.get(&format!("/objects/blobs/{unknown}")).await.status(), 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn session_flow_changed_after_an_edit_and_one_session_per_edge() {
    let c = common::start_core(plain()).await;
    // The system bundles' first builds publish config objects of their own: on a loaded machine
    // they land late, so the `changed` counted below would be theirs.
    common::settled(&c).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, welcome) = a.session(hello("b1")).await;
    assert_eq!(welcome["edge_id"], a.id.as_str());
    assert_eq!(welcome["edge_name"], "edge-a");
    assert_eq!(welcome["core_version"], picket_api::VERSION);
    assert!(welcome["server_time"].as_str().is_some());
    let version: Option<String> = q1(
        &c,
        "SELECT edge_version FROM edge_boots WHERE edge_id = ?1 AND boot = 'b1'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(version.as_deref(), Some(picket_api::VERSION));

    let (st, etag1, _) = a.config(None).await;
    assert_eq!(st, 200);
    let etag1 = etag1.unwrap();

    // A heartbeat lands in edge_status and the live state.
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 1000, 3)}),
    )
    .await;
    assert!(
        eventually(|| async {
            q1::<Option<String>>(
                &c,
                "SELECT heartbeat_json FROM edge_status WHERE edge_id = ?1",
                vec![a.id.clone()],
            )
            .await
            .flatten()
            .is_some()
        })
        .await
    );
    let view = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert!(view.online);
    assert!(view.session.is_some());
    assert_eq!(view.hello.as_ref().unwrap().arch, "x86_64");

    // A config edit → `changed` with the new ETag; the edge fetches it with If-None-Match. Each
    // `changed` names the object current when it was sent; the edit's is the one whose object
    // holds the client (any other publication is skipped, as the edge would refetch).
    add_client(&c, "office-pc").await;
    let mut last = etag1.clone();
    let etag2 = loop {
        let etag2 = recv_changed(&mut ws, &last).await.expect("changed");
        let (st, etag, body) = a.config(Some(&etag1)).await;
        assert_eq!(st, 200);
        let has = body["clients"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["name"] == "office-pc");
        if has && etag.as_deref() == Some(etag2.as_str()) {
            break etag2;
        }
        last = etag2;
    };
    assert_eq!(a.config(Some(&etag2)).await.0, 304);

    // A newer session replaces the older, which is closed; the newer gets `changed`.
    let (mut ws2, _) = a.session(hello("b1")).await;
    assert!(closed(&mut ws).await, "the older session closes");
    add_client(&c, "tablet").await;
    recv_changed(&mut ws2, &etag2)
        .await
        .expect("changed on the newer session");

    // A deleted edge loses its session.
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(a.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    assert!(closed(&mut ws2).await, "a deleted edge's session closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn log_ingest_dedupes_stores_answers_by_id_and_acks_after_commit() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (_ws, _) = a.session(hello("b1")).await;
    let now = Timestamp::now();
    let t1 = ts(now - jiff::SignedDuration::from_mins(1));
    // The previous hour, whatever the time now (never the same hour as t1).
    let h1 = now - jiff::SignedDuration::from_mins(1);
    let h0 = picket_core::logs::partition::hour_start(&h1) - jiff::SignedDuration::from_mins(30);
    let t0 = ts(h0);
    let wire = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00scrubbed answer";
    let (ans, aid) = answer("b1", 1, &t1, wire);
    let lines = vec![
        ans,
        query("b1", 2, &t1, "a.example.com", Some(&aid)),
        // The same answer referenced from the previous hour: stored there too (core.md §6).
        query("b1", 3, &t0, "b.example.com", Some(&aid)),
        // An answer neither the batch nor the partition holds.
        query("b1", 4, &t1, "c.example.com", Some("0123456789abcdef")),
        json!({"t": "event", "ts": t1, "boot": "b1", "seq": 5, "kind": "activated", "config": "x"}),
        json!({"t": "condition", "ts": t1, "boot": "b1", "seq": 6, "kind": "memory_low", "change": "appeared", "time": t1}),
        json!({"t": "allow", "ts": t1, "boot": "b1", "seq": 7, "action": "created", "allow_id": "a-19",
               "source_addr": "192.168.1.140", "kind": "ip", "target": "100.100.100.100", "via": "extension"}),
        json!({"t": "q", "ts": t1, "boot": "b1", "seq": 8}),
        query(
            "b1",
            9,
            &ts(now - jiff::SignedDuration::from_hours(100)),
            "old.example.com",
            None,
        ),
        // A boot core never heard a hello from: kept under release `unknown`.
        query("zz9", 1, &t1, "d.example.com", None),
    ];
    let r = a.post_logs(&lines).await;
    assert_eq!(r.status(), 200);
    let ack: Value = r.json().await.unwrap();
    assert_eq!(ack["acked"]["boot"], "zz9");
    assert_eq!(ack["acked"]["seq"], 1);

    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    let count = |hour: Timestamp, sql: &str| -> i64 {
        let p = store
            .open(&picket_core::logs::partition::hour_start(&hour), false)
            .unwrap()
            .unwrap();
        p.conn.query_row(sql, [], |r| r.get(0)).unwrap()
    };
    assert_eq!(count(h1, "SELECT count(*) FROM events WHERE edge_id <> ''"), 3);
    assert_eq!(count(h1, "SELECT count(*) FROM answers"), 1);
    assert_eq!(count(h0, "SELECT count(*) FROM events"), 1);
    assert_eq!(
        count(h0, "SELECT count(*) FROM answers"),
        1,
        "the answer goes with each partition's record"
    );
    assert_eq!(count(h1, "SELECT answer_missing FROM events WHERE seq = 4"), 1);
    assert_eq!(count(h1, "SELECT answer_missing FROM events WHERE seq = 2"), 0);
    assert_eq!(count(h1, "SELECT count(*) FROM version_sets"), 1);
    // Other records went to core.db.
    let n: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_events WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(n, Some(2));
    let allow: Option<String> = q1(
        &c,
        "SELECT target FROM temp_allows WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(allow.as_deref(), Some("100.100.100.100"));
    let unknown: Option<Option<String>> = q1(
        &c,
        "SELECT edge_version FROM edge_boots WHERE edge_id = ?1 AND boot = 'zz9'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(unknown, Some(None), "release unknown");
    // Dropped records are counted by reason.
    let dropped = |reason: &str| -> f64 {
        c.state
            .metrics
            .counters
            .totals()
            .iter()
            .filter(|((n, l), _)| n == "log_dropped" && l.get("reason").map(String::as_str) == Some(reason))
            .map(|(_, v)| *v)
            .sum()
    };
    assert_eq!(dropped("invalid"), 1.0);
    assert_eq!(dropped("too_old"), 1.0);

    // The same batch again (delivery is at-least-once): deduplicated, still acked.
    let r = a.post_logs(&lines).await;
    assert_eq!(r.status(), 200);
    assert_eq!(count(h1, "SELECT count(*) FROM events WHERE edge_id <> ''"), 3);
    assert_eq!(count(h1, "SELECT count(*) FROM answers"), 1);
    let n: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_events WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(n, Some(2));

    // Whole-batch errors are what the edge's splitter expects (edge.md §11).
    assert_eq!(a.post_raw_logs(b"not gzip".to_vec()).await.status(), 400);
    let many: Vec<Value> = (0..1001)
        .map(|i| query("b1", 100 + i, &t1, "x.example.com", None))
        .collect();
    assert_eq!(a.post_logs(&many).await.status(), 400);
    let r = a
        .http
        .post(a.url("/v1/logs"))
        .body(common::edge::gzip(b"{}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400, "no Content-Encoding: gzip");
    let huge: Vec<u8> = (0..(17u32 << 20))
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    assert_eq!(a.post_raw_logs(huge).await.status(), 413);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_core_cannot_store_is_dropped_and_an_io_failure_gets_503() {
    // build-and-test.md §5 Independence: a batch with a record core parses but can't store is
    // acked without it; a failure that isn't the record's gets 503 (core.md §6).
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let now = Timestamp::now() - jiff::SignedDuration::from_mins(2);
    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    let hour = picket_core::logs::partition::hour_start(&now);
    {
        let p = store.open(&hour, true).unwrap().unwrap();
        p.conn
            .execute_batch(
                "CREATE TRIGGER poison BEFORE INSERT ON events WHEN NEW.qname = 'poison.example'
                 BEGIN SELECT RAISE(ABORT, 'poison'); END;",
            )
            .unwrap();
    }
    let t = ts(now);
    let r = a
        .post_logs(&[
            query("b1", 1, &t, "good.example", None),
            query("b1", 2, &t, "poison.example", None),
            query("b1", 3, &t, "good2.example", None),
        ])
        .await;
    assert_eq!(r.status(), 200);
    let p = store.open(&hour, false).unwrap().unwrap();
    let n: i64 = p
        .conn
        .query_row("SELECT count(*) FROM events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 2);
    let failed: f64 = c
        .state
        .metrics
        .counters
        .totals()
        .iter()
        .filter(|((n, l), _)| {
            n == "log_dropped" && l.get("reason").map(String::as_str) == Some("store_failed")
        })
        .map(|(_, v)| *v)
        .sum();
    assert_eq!(failed, 1.0);

    // An hour whose partition can't be opened (a directory in its place): 503, retried.
    let bad = now - jiff::SignedDuration::from_hours(2);
    std::fs::create_dir_all(store.path_for(&picket_core::logs::partition::hour_start(&bad))).unwrap();
    let r = a
        .post_logs_once(&[query("b1", 9, &ts(bad), "x.example", None)])
        .await;
    assert_eq!(r.status(), 503);
    assert!(r.headers().contains_key("retry-after"));
}

#[tokio::test(flavor = "multi_thread")]
async fn heartbeat_metrics_take_deltas_within_a_boot_and_restart_from_zero() {
    let c = common::start_core(Some(
        json!({"web": {"tls": "off"}, "metrics": {"allow_networks": [{"network": "this-machine"}]}}),
    ))
    .await;
    // Several heartbeats in a row: store each (core stores one per 20 s otherwise).
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_mins(20);
    let (mut ws, _) = a.session(hello("b1")).await;
    let hb = |boot: &str, dt: i64, up: u64, q: u64, lat: &[u64]| {
        let mut v = heartbeat(boot, t0 + jiff::SignedDuration::from_secs(dt), up, q);
        let mut h = picket_api::Histogram::default();
        for us in lat {
            h.record(*us, *us);
        }
        v["metrics"]["latency_us"] = serde_json::to_value(&h).unwrap();
        v["metrics"]["upstream"] = json!({"cf-dot": {"queries": q, "invalid": {"bad_id": 0}}});
        json!({"type": "heartbeat", "data": v})
    };
    send(&mut ws, hb("b1", 0, 60_000, 10, &[100; 10])).await;
    send(&mut ws, hb("b1", 30, 90_000, 30, &[100; 30])).await;
    // A lost heartbeat changes nothing: the next one's totals cover its time.
    send(&mut ws, hb("b1", 90, 150_000, 70, &[100; 70])).await;
    let mdb = c.state.metrics_db.clone();
    let edge = a.id.clone();
    let samples = |n: i64| {
        let (mdb, edge) = (mdb.clone(), edge.clone());
        async move {
            mdb.read(move |conn| {
                conn.query_row("SELECT count(*) FROM samples WHERE edge_id = ?1", [edge], |r| {
                    r.get::<_, i64>(0)
                })
                .map_err(anyhow::Error::from)
            })
            .await
            .unwrap()
                == n
        }
    };
    // A replaced session's messages change nothing, so let these land first.
    assert!(eventually(|| samples(3)).await);
    drop(ws);
    // A restart: a new boot whose totals start from 0.
    let (mut ws, _) = a.session(hello("b2")).await;
    send(&mut ws, hb("b2", 150, 30_000, 5, &[5000; 5])).await;
    assert!(eventually(|| samples(4)).await);
    let chart = |series: Vec<String>, edges: picket_core::metrics::query::EdgeSel| {
        let mdb = mdb.clone();
        async move {
            mdb.read(move |conn| {
                picket_core::metrics::query::chart(
                    conn,
                    &series,
                    picket_core::metrics::query::Window::parse("1h").unwrap(),
                    &edges,
                    Timestamp::now().as_millisecond(),
                    72 * 3600,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))
            })
            .await
            .unwrap()
        }
    };
    let ch = chart(vec!["queries".into()], picket_core::metrics::query::EdgeSel::All).await;
    assert_eq!(ch.step_s, 30);
    let line = &ch.series[0];
    assert!(line.edge.is_none(), "summed across edges");
    let total: f64 = line.points.iter().filter_map(|(_, v)| *v).sum();
    assert!((total - 75.0).abs() < 1e-6, "10 + 20 + 40 + 5 = 75, got {total}");
    assert!(
        line.points.iter().filter_map(|(_, v)| *v).all(|v| v >= 0.0),
        "no negative counts"
    );
    // Before the first boot started there is no data: a gap, never a zero.
    assert!(line.points[0].1.is_none());
    // Per upstream, and per edge.
    let ch = chart(
        vec!["upstream.cf-dot.queries".into()],
        picket_core::metrics::query::EdgeSel::Each,
    )
    .await;
    assert_eq!(ch.series[0].edge.as_deref(), Some(a.id.as_str()));
    let up: f64 = ch.series[0].points.iter().filter_map(|(_, v)| *v).sum();
    assert!((up - 75.0).abs() < 1e-6, "{up}");
    // p99 from the summed buckets: the restart's slow queries show in their step.
    let ch = chart(
        vec!["latency_us.p99".into()],
        picket_core::metrics::query::EdgeSel::All,
    )
    .await;
    let max = ch.series[0]
        .points
        .iter()
        .filter_map(|(_, v)| *v)
        .fold(0.0, f64::max);
    assert!(max > 3000.0 && max <= 5657.0, "{max}");
    // A window longer than the metrics retention is refused.
    let mdb2 = mdb.clone();
    let r = mdb2
        .read(|conn| {
            Ok::<_, anyhow::Error>(picket_core::metrics::query::chart(
                conn,
                &["queries".into()],
                picket_core::metrics::query::Window::parse("72h").unwrap(),
                &picket_core::metrics::query::EdgeSel::All,
                Timestamp::now().as_millisecond(),
                24 * 3600,
            ))
        })
        .await
        .unwrap();
    assert!(r.is_err());

    // The Prometheus export carries the last heartbeat, labelled `edge`.
    let text = common::client()
        .get(format!("{}/metrics", c.base("http")))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let scrape = common::prom::parse(&text);
    assert_eq!(
        scrape.value("picket_queries_total", &[("edge", &a.id)]),
        Some(5.0)
    );
    assert_eq!(
        scrape.kind("picket_latency_us"),
        Some(prometheus_scraper::owned::MetricType::Histogram)
    );
    assert_eq!(
        scrape.value(
            "picket_upstream_queries_total",
            &[("edge", &a.id), ("upstream", "cf-dot")]
        ),
        Some(5.0)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn csr_signs_only_assigned_managed_listeners_with_names_from_core() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    for (id, edge, managed) in [
        ("lan-dot", &a.id, true),
        ("plain-dns", &a.id, false),
        ("b-dot", &b.id, true),
    ] {
        let mut body = json!({"id": id, "name": id, "proto": if managed { "dot" } else { "dns" },
            "bind": if id == "b-dot" { "192.168.1.2:853" } else if managed { "192.168.1.1:853" } else { "192.168.1.1:5335" },
            "edges": [edge]});
        if managed {
            body["tls"] = json!({"managed": if id == "b-dot" { "b.home.arpa" } else { "dns.home.arpa" }});
        }
        c.state
            .config
            .apply(EntityKind::Listener, Op::Create(body), Actor::cli(), None)
            .await
            .unwrap();
    }
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = rcgen::CertificateParams::new(vec!["evil.example.com".to_string()])
        .unwrap()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let post = |e: &FakeEdge, listener: &str, pem: &str| {
        e.http
            .post(e.url("/v1/csr"))
            .json(&json!({"csr_pem": pem, "listener": listener}))
            .send()
    };
    let r = post(&a, "lan-dot", &csr).await.unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    let pem = v["cert_pem"].as_str().unwrap();
    let der = picket_core::identity::pem_to_der(pem, "CERTIFICATE").unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    let sans: Vec<String> = cert
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(|g| format!("{g:?}"))
        .collect();
    let joined = sans.join(" ");
    assert!(
        joined.contains("dns.home.arpa") && joined.contains("*.dns.home.arpa"),
        "{joined}"
    );
    assert!(
        joined.contains("192.168.1.1") || joined.contains("[192, 168, 1, 1]"),
        "{joined}"
    );
    assert!(
        !joined.contains("evil"),
        "names come from the listener, never the CSR"
    );
    assert!(v["chain_pem"].as_str().unwrap().contains("BEGIN CERTIFICATE"));
    assert!(v["not_after"].as_str().is_some());

    // Another edge's listener, an unmanaged one, an unknown one: 403.
    assert_eq!(post(&a, "b-dot", &csr).await.unwrap().status(), 403);
    assert_eq!(post(&b, "lan-dot", &csr).await.unwrap().status(), 403);
    assert_eq!(post(&a, "plain-dns", &csr).await.unwrap().status(), 403);
    assert_eq!(post(&a, "nope", &csr).await.unwrap().status(), 403);
    // A CSR that doesn't parse or verify: 400.
    assert_eq!(post(&a, "lan-dot", "garbage").await.unwrap().status(), 400);
    // A leaf that would cover core's own address is refused.
    c.state
        .core_ips
        .store(std::sync::Arc::new(vec!["192.168.1.1".parse().unwrap()]));
    let r = post(&a, "lan-dot", &csr).await.unwrap();
    assert_eq!(r.status(), 403);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "conflict");
}

#[tokio::test(flavor = "multi_thread")]
async fn conditions_raise_after_their_threshold_and_resolve_when_cleared() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let now = Timestamp::now();
    let mut h = hello("b1");
    h["conditions"] = json!([
        {"kind": "memory_low", "since": ts(now - jiff::SignedDuration::from_hours(1))},
        {"kind": "upstream_down", "key": "cloudflare", "since": ts(now)},
        {"kind": "redirect_missing", "key": "ipv4", "since": ts(now - jiff::SignedDuration::from_mins(5))},
    ]);
    let (mut ws, _) = a.session(h).await;
    let mem = format!("edge_memory_low:{}", a.id);
    let up = format!("edge_upstream_down:{}:cloudflare", a.id);
    let redirect = format!("edge_redirect_missing:{}:ipv4", a.id);
    assert!(
        eventually(|| alert_open(&c, &mem)).await,
        "memory_low fires at once"
    );
    assert!(
        eventually(|| alert_open(&c, &redirect)).await,
        "held 5 min ≥ 2 min"
    );
    let ra = c.state.alerts.get_by_key(&redirect).await.unwrap().unwrap();
    assert!(ra.details["steps"].as_str().unwrap().contains("Policy Table"));
    assert!(!alert_open(&c, &up).await, "upstream_down waits for its 2 min");

    // The heartbeat no longer carries memory_low: resolved; upstream_down has now held 10 min.
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["conditions"] = json!([{"kind": "upstream_down", "key": "cloudflare", "since": ts(now - jiff::SignedDuration::from_mins(10))}]);
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { !alert_open(&c, &mem).await }).await);
    assert!(eventually(|| alert_open(&c, &up)).await);
    assert!(!alert_open(&c, &redirect).await);

    // A condition change from the log goes into the alert's history only.
    let r = a
        .post_logs(&[json!({"t": "condition", "ts": ts(Timestamp::now()), "boot": "b1", "seq": 1, "kind": "upstream_down",
                           "key": "cloudflare", "change": "appeared", "time": ts(now - jiff::SignedDuration::from_mins(10))})])
        .await;
    assert_eq!(r.status(), 200);
    let alert = c.state.alerts.get_by_key(&up).await.unwrap().unwrap();
    let (_, history, _) = c.state.alerts.get(alert.id).await.unwrap();
    assert!(history.iter().any(|h| h.change == "condition_appeared"));

    // A lost session clears nothing.
    drop(ws);
    assert!(eventually(|| async { c.state.edges.hub.session(&a.id).is_none() }).await);
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(alert_open(&c, &up).await);

    // After a restart core knows only the stored last-seen time: a core that started a moment
    // ago doesn't count its own outage as the edge's (review A14) …
    c.state.edges.hub.update_live(&a.id, |l| {
        l.last_seen = Some(Timestamp::now() - jiff::SignedDuration::from_mins(10));
        l.last_seen_mono = None;
    });
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let offline = format!("edge_offline:{}", a.id);
    assert!(!alert_open(&c, &offline).await, "core started under 5 min ago");
    // … while a core running for an hour does: edge_offline after 5 min without a heartbeat; a
    // new session resolves it.
    c.state.edges.backdate_start(Duration::from_secs(3600));
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(alert_open(&c, &offline).await);
    assert!(
        !picket_core::edges::all_healthy(&c.state.db, Timestamp::now())
            .await
            .unwrap()
    );
    let (_ws, _) = a.session(hello("b1")).await;
    assert!(eventually(|| async { !alert_open(&c, &offline).await }).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn update_outcomes_raise_once_and_only_a_later_success_resolves() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let now = Timestamp::now();
    let mut h = hello("b1");
    h["update"] = json!({"result_id": "r1", "outcome": "failed", "version": "9.9.9", "at": ts(now - jiff::SignedDuration::from_hours(1))});
    let (mut ws, _) = a.session(h).await;
    let key = format!("edge_update_failed:{}", a.id);
    assert!(eventually(|| alert_open(&c, &key)).await);
    // The same result arriving as a spooled event later: no second raise.
    let ev = |seq: u64, kind: &str, id: &str, at: Timestamp| json!({"t": "event", "ts": ts(at), "boot": "b1", "seq": seq, "kind": kind, "result_id": id, "version": "9.9.9", "stage": "verify"});
    assert_eq!(
        a.post_logs(&[ev(
            1,
            "update_failed",
            "r1",
            now - jiff::SignedDuration::from_hours(1)
        )])
        .await
        .status(),
        200
    );
    // An older success delivered last never clears the newer failure.
    assert_eq!(
        a.post_logs(&[ev(
            2,
            "update_ok",
            "r0",
            now - jiff::SignedDuration::from_hours(2)
        )])
        .await
        .status(),
        200
    );
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(al.count, 1);
    assert!(alert_open(&c, &key).await);
    // A later success resolves.
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["update"] = json!({"result_id": "r2", "outcome": "ok", "version": "9.9.9", "at": ts(now - jiff::SignedDuration::from_mins(30))});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { !alert_open(&c, &key).await }).await);
}

/// Records a bundle head and a published config of `edge`, as core's compiler and publisher
/// would (activation targets core offered).
async fn offered(c: &common::Core, edge: &str, bundle: &str, head: &str, config: &str) {
    let (edge, bundle, head, config) = (
        edge.to_string(),
        bundle.to_string(),
        head.to_string(),
        config.to_string(),
    );
    c.state
        .db
        .write(move |conn| {
            let now = picket_core::util::now_ts();
            conn.execute(
                "INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at)
                 VALUES (?1, ?2, '{}', '{}', 'x', ?3)",
                rusqlite::params![bundle, head, now],
            )?;
            conn.execute(
                "INSERT INTO edge_configs(config_id, edge_id, published_at, body_json) VALUES (?1, ?2, ?3, '{}')",
                rusqlite::params![config, edge, now],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn activation_failures_resolve_on_completion_or_plain_versions_only() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let head = picket_api::ids::object_id(b"head");
    let short = picket_api::ids::short_id(&head).to_string();
    let cfg = picket_api::ids::object_id(b"config c1");
    let cfg_short = picket_api::ids::short_id(&cfg).to_string();
    offered(&c, &a.id, "block-common", &head, &cfg).await;
    let t = ts(Timestamp::now());
    let r = a
        .post_logs(&[
            json!({"t": "event", "ts": t, "boot": "b1", "seq": 1, "kind": "activation_failed", "bundle": "block-common",
                   "head": short, "part": "shards/1", "stage": "verify", "reason": "blake3 mismatch"}),
            json!({"t": "event", "ts": t, "boot": "b1", "seq": 2, "kind": "activation_failed", "config": cfg,
                   "stage": "parse", "reason": "bad"}),
            json!({"t": "event", "ts": t, "boot": "b1", "seq": 3, "kind": "panic", "task": "x"}),
        ])
        .await;
    assert_eq!(r.status(), 200);
    // Keyed by the full id of what core offered, whichever form the edge logged.
    let bkey = format!("edge_activation_failed:{}:bundle:block-common:{head}", a.id);
    let ckey = format!("edge_activation_failed:{}:config:{cfg}", a.id);
    assert!(alert_open(&c, &bkey).await);
    assert!(alert_open(&c, &ckey).await);
    assert!(alert_open(&c, &format!("edge_panic:{}", a.id)).await);
    // A matching head inside the object form resolves nothing (a partial retry). The heartbeat's
    // alert effects commit with it, so once it is stored the answer is in.
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["versions"] = json!({"config": cfg_short, "bundles": {"block-common": {"head": short, "shards": {"0": short}, "ip_shards": {}, "segments": {}}}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async {
            q1::<Option<String>>(
                &c,
                "SELECT versions_json FROM edge_status WHERE edge_id = ?1",
                vec![a.id.clone()],
            )
            .await
            .flatten()
            .is_some()
        })
        .await
    );
    assert!(alert_open(&c, &bkey).await);
    // The plain form (every part active) resolves it.
    let mut hb = heartbeat("b1", Timestamp::now(), 2000, 0);
    hb["versions"] = json!({"config": cfg_short, "bundles": {"block-common": short}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { !alert_open(&c, &bkey).await }).await);
    // The completion event resolves the config's.
    let r = a
        .post_logs(&[json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": 4, "kind": "activated", "config": cfg_short})])
        .await;
    assert_eq!(r.status(), 200);
    assert!(!alert_open(&c, &ckey).await);
}

/// Records a manifest core published for `edge` (an activation's object), older than any the
/// publisher writes.
async fn published_manifest(c: &common::Core, edge: &str, id: &str) {
    let (edge, id) = (edge.to_string(), id.to_string());
    c.state
        .db
        .write(move |conn| {
            conn.execute(
                "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
                 VALUES (?1, ?2, -1, ?3, '{}')",
                rusqlite::params![id, edge, picket_core::util::now_ts()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// #153 §3.7: a revert that can't run raises `recovery_unavailable`, one alert per edge that
/// each leftover raises once: a duplicate record changes nothing, and neither does a later event
/// that leaves the leftover. Its leftover ends, and the alert resolves, with that boot's next
/// `activation_completed` or `activation_reverted`, or a hello from another boot (the pending
/// revert lives in the edge's memory); a late record of the replaced boot raises nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_revert_that_cant_run_raises_recovery_unavailable_until_its_leftover_ends() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (ws, _) = a.session(hello("b1")).await;
    let target = picket_api::ids::object_id(b"manifest t");
    let short = picket_api::ids::short_id(&target).to_string();
    published_manifest(&c, &a.id, &target).await;
    let key = format!("recovery_unavailable:{}", a.id);
    let event = |boot: &str, seq: u64, kind: &str, fields: Value| {
        let mut e = json!({"t": "event", "ts": ts(Timestamp::now()), "boot": boot, "seq": seq, "kind": kind});
        for (k, v) in fields.as_object().unwrap() {
            e[k] = v.clone();
        }
        e
    };
    let leftover = |boot: &str, seq: u64| {
        event(
            boot,
            seq,
            "recovery_unavailable",
            json!({"target": short, "reason": "bundle b: the budget refuses 3 MiB", "tries": 3}),
        )
    };
    let post = |lines: Vec<Value>| {
        let a = &a;
        async move { assert_eq!(a.post_logs(&lines).await.status(), 200) }
    };
    let history = |id: i64| {
        let c = &c;
        async move { c.state.alerts.get(id).await.unwrap().1 }
    };

    // Raised from the edge's event, naming the manifest core published by its full id.
    post(vec![leftover("b1", 10)]).await;
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(al.kind, "recovery_unavailable");
    assert_eq!(al.severity, picket_core::alerts::Severity::Warning);
    assert_eq!(al.alert_type, picket_core::alerts::AlertType::Operational);
    assert_eq!(al.area, picket_core::alerts::Area::Health);
    assert_eq!(al.edge.as_deref(), Some(a.id.as_str()));
    assert_eq!(al.title, format!("Edge edge-a: a failed activation can't be undone (manifest {short})"));
    assert_eq!(
        al.details,
        json!({"edge": a.id, "target": target, "claimed_target": null,
               "reason": "bundle b: the budget refuses 3 MiB", "tries": 3, "boot": "b1"})
    );
    assert_eq!((al.count, al.state), (1, picket_core::alerts::AlertState::Open));

    // The same record again (at-least-once delivery) changes nothing; events that leave the
    // leftover (a new attempt from it, its failure, another boot's completion) resolve nothing.
    post(vec![
        leftover("b1", 10),
        event("b1", 11, "activation_started", json!({"attempt_id": "a1b2c3d4e5f60708", "target_object": short, "seq_start": 11})),
        event("b1", 12, "activation_failed", json!({"config": "x", "stage": "budget", "reason": "r"})),
        event("b0", 99, "activation_completed", json!({"attempt_id": "0000000000000001", "target_object": short, "seq_start": 98, "seq_end": 99})),
    ])
    .await;
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!((al.count, al.state), (1, picket_core::alerts::AlertState::Open));
    assert_eq!(history(al.id).await.len(), 1, "raised once");

    // The attempt's config swap ends the leftover.
    post(vec![event(
        "b1",
        13,
        "activation_completed",
        json!({"attempt_id": "a1b2c3d4e5f60708", "target_object": short, "seq_start": 11, "seq_end": 13}),
    )])
    .await;
    assert!(!alert_open(&c, &key).await);
    let h = history(al.id).await;
    assert_eq!(h.last().map(|e| (e.change.as_str(), e.detail.clone())), Some(("resolved", Some(json!({"by": "activation_completed"})))));

    // The next leftover reopens it; the revert getting back where it started ends that one.
    post(vec![leftover("b1", 20)]).await;
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!((al.count, al.state), (2, picket_core::alerts::AlertState::Open));
    post(vec![event("b1", 21, "activation_reverted", json!({"object": "1111111111111111", "target": short}))]).await;
    assert!(!alert_open(&c, &key).await);

    // A hello of the same boot (a new session) keeps it; one from a new boot resolves it.
    post(vec![leftover("b1", 30)]).await;
    assert!(alert_open(&c, &key).await);
    drop(ws);
    let (ws, _) = a.session(hello("b1")).await;
    assert!(alert_open(&c, &key).await);
    drop(ws);
    let (_ws, _) = a.session(hello("b2")).await;
    assert!(!alert_open(&c, &key).await);
    let h = history(al.id).await;
    assert_eq!(h.last().and_then(|e| e.detail.clone()), Some(json!({"by": "new_boot", "boot": "b2"})));

    // A late record of the replaced boot raises nothing: its revert is gone.
    post(vec![leftover("b1", 40)]).await;
    assert!(!alert_open(&c, &key).await);

    // A target core never published for the edge is named as the edge claims it, if it is an id
    // at all.
    let other = picket_api::ids::object_id(b"never published");
    post(vec![event("b2", 1, "recovery_unavailable", json!({"target": other, "reason": "r", "tries": 1}))]).await;
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(al.state, picket_core::alerts::AlertState::Open);
    assert_eq!(
        al.title,
        format!("Edge edge-a: a failed activation can't be undone (manifest {})", picket_api::ids::short_id(&other))
    );
    assert_eq!((&al.details["target"], &al.details["claimed_target"]), (&Value::Null, &json!(other)));
    post(vec![event("b2", 2, "activation_reverted", json!({"object": "1111111111111111", "target": other}))]).await;
    post(vec![event("b2", 3, "recovery_unavailable", json!({"target": "not an id\n", "tries": 3}))]).await;
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(al.title, "Edge edge-a: a failed activation can't be undone (an unknown manifest)");
    assert_eq!((&al.details["target"], &al.details["claimed_target"], &al.details["reason"]), (&Value::Null, &Value::Null, &Value::Null));
}

/// #261 item 16: a `recovery_unavailable` of a boot whose hello core never heard, shipped after
/// another boot's hello, raises nothing when its record is older than that hello: the boot ran
/// before it, and its revert is gone. One newer than the hello (records may run ahead of their
/// boot's hello) raises it. (Without its own hello the boot was never known to be replaced, and
/// the alert stayed open until another hello.)
#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_unavailable_of_an_unheard_boot_older_than_the_hello_raises_nothing() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let earlier = Timestamp::now() - jiff::SignedDuration::from_secs(60);
    let (_ws, _) = a.session(hello("b2")).await;
    let target = picket_api::ids::object_id(b"manifest t");
    let short = picket_api::ids::short_id(&target).to_string();
    published_manifest(&c, &a.id, &target).await;
    let key = format!("recovery_unavailable:{}", a.id);
    let leftover = |boot: &str, at: Timestamp| {
        json!({"t": "event", "ts": ts(at), "boot": boot, "seq": 10, "kind": "recovery_unavailable",
               "target": short, "reason": "r", "tries": 3})
    };
    assert_eq!(a.post_logs(&[leftover("b1", earlier)]).await.status(), 200);
    assert!(
        c.state.alerts.get_by_key(&key).await.unwrap().is_none(),
        "b1 ran before b2's hello"
    );
    assert_eq!(a.post_logs(&[leftover("b3", Timestamp::now())]).await.status(), 200);
    assert!(alert_open(&c, &key).await, "b3's record is newer than b2's hello");
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_ride_in_the_config_and_stay_pending_until_applied() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let (_, etag0, _) = a.config(None).await;
    let etag0 = etag0.unwrap();

    // A flush: a new id in the config object; pending until `applied` carries it.
    let id = picket_core::edges::requests::flush(&c.state, &a.id, None)
        .await
        .unwrap();
    let etag1 = recv_changed(&mut ws, &etag0).await.expect("changed");
    let (st, etag, cfg) = a.config(Some(&etag0)).await;
    assert_eq!(st, 200);
    assert_eq!(etag.as_deref(), Some(etag1.as_str()));
    assert_eq!(cfg["requests"]["flush_dns"], id.as_str());
    let pending = |v: &picket_core::edges::status::EdgeStatusView, kind: &str| {
        v.requests.iter().find(|r| r.kind == kind).map(|r| r.pending)
    };
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert_eq!(pending(&v, "flush_dns"), Some(true));
    // Two more while "offline" collapse into one id.
    let _ = picket_core::edges::requests::flush(&c.state, &a.id, None)
        .await
        .unwrap();
    let id3 = picket_core::edges::requests::flush(&c.state, &a.id, None)
        .await
        .unwrap();
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["applied"] = json!({"flush_dns": id3});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async {
            let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
            pending(&v, "flush_dns") == Some(false)
        })
        .await
    );

    // A revoke: listed until the edge acknowledges a list id that covered it.
    let t = ts(Timestamp::now());
    a.post_logs(&[json!({"t": "allow", "ts": t, "boot": "b1", "seq": 1, "action": "created", "allow_id": "a-19",
                         "source_addr": "192.168.1.140", "kind": "ip", "target": "100.100.100.100", "via": "extension"})])
        .await;
    let rid = picket_core::edges::requests::revoke_allow(&c.state, &a.id, "a-19")
        .await
        .unwrap();
    assert!(
        eventually(|| async {
            let (_, _, cfg) = a.config(None).await;
            cfg["requests"]["revoked_allows"]["id"] == rid.as_str() && cfg["requests"]["revoked_allows"]["allows"] == json!(["a-19"])
        })
        .await
    );
    // An older list id acknowledges nothing (ids compare for equality only).
    let mut hb = heartbeat("b1", Timestamp::now(), 2000, 0);
    hb["applied"] = json!({"revoked_allows": "0000000000000000"});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    // Stored (the live copy follows the commit) and nothing acknowledged.
    assert!(
        eventually(|| async {
            c.state
                .edges
                .hub
                .live(&a.id)
                .heartbeat
                .is_some_and(|h| h.up_ms == 2000)
        })
        .await
    );
    let acked: Option<Option<String>> = q1(
        &c,
        "SELECT revoke_acked_at FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'a-19'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(acked, Some(None));
    let (_, _, cfg) = a.config(None).await;
    assert_eq!(cfg["requests"]["revoked_allows"]["allows"], json!(["a-19"]));
    // The current id: acknowledged, the list empties and is no longer rendered.
    let mut hb = heartbeat("b1", Timestamp::now(), 3000, 0);
    hb["applied"] = json!({"revoked_allows": rid});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async {
            let (_, _, cfg) = a.config(None).await;
            cfg["requests"]["revoked_allows"].is_null()
        })
        .await
    );
    // An allow the edge's log shows ended leaves the list too.
    let rid2 = picket_core::edges::requests::revoke_allow(&c.state, &a.id, "a-20")
        .await
        .unwrap();
    assert!(eventually(|| async { a.config(None).await.2["requests"]["revoked_allows"]["id"] == rid2.as_str() }).await);
    a.post_logs(&[json!({"t": "allow", "ts": ts(Timestamp::now()), "boot": "b1", "seq": 2, "action": "expired",
                         "allow_id": "a-20", "source_addr": "192.168.1.140", "kind": "dns", "target": "x.example", "via": "expiry"})])
        .await;
    assert!(eventually(|| async { a.config(None).await.2["requests"]["revoked_allows"].is_null() }).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn pins_end_on_a_have_report_and_convergence_is_tracked() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let (_, Some(id_a), cfg_a) = a.config(None).await else {
        panic!()
    };
    add_client(&c, "pc").await;
    let id_b = recv_changed(&mut ws, &id_a).await.expect("changed");
    let (st, _, cfg_b) = a.config(Some(&id_a)).await;
    assert_eq!(st, 200);
    // Pins name configs by their own id; `fetched` names the manifest (decision record 0131).
    let (config_a, config_b) = (
        cfg_a["config_id"].as_str().unwrap().to_string(),
        cfg_b["config_id"].as_str().unwrap().to_string(),
    );
    let pins = |c: &common::Core, edge: String| {
        let db = c.state.db.clone();
        async move {
            db.read(move |conn| {
                let mut st = conn
                    .prepare("SELECT id FROM edge_pins WHERE edge_id = ?1 AND kind = 'config' ORDER BY id")?;
                Ok::<_, anyhow::Error>(
                    st.query_map([edge], |r| r.get::<_, String>(0))?
                        .collect::<Result<Vec<_>, _>>()?,
                )
            })
            .await
            .unwrap()
        }
    };
    let mut both = vec![config_a.clone(), config_b.clone()];
    both.sort();
    assert_eq!(pins(&c, a.id.clone()).await, both);
    // The edge fetched B and runs it: A's pin ends, B's stays; B shows active.
    let mut events = c.state.events.subscribe();
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["have"] = json!({"config": [config_b], "fetched": id_b});
    hb["versions"] = json!({"config": picket_api::ids::short_id(&config_b), "bundles": {}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    // A stored heartbeat's `edge_status` event comes after its gauges are stored (the convergence
    // lag included): what follows reads what it handled.
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(e) if e.kind == "edge_status" && e.data["edge"] == a.id.as_str() && e.data["event"] == "heartbeat" => {
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(e) => panic!("events closed: {e}"),
            }
        }
    })
    .await
    .expect("the heartbeat was handled");
    assert_eq!(pins(&c, a.id.clone()).await, vec![config_b.clone()]);
    let active: Option<String> = q1(
        &c,
        "SELECT active_at FROM edge_named WHERE edge_id = ?1 AND kind = 'config'",
        vec![a.id.clone()],
    )
    .await;
    assert!(active.is_some());
    assert!(
        c.state.metrics.counters.gauges().iter().any(
            |((n, l), _)| n == "convergence_lag_s" && l.get("kind").map(String::as_str) == Some("config")
        )
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn crash_loops_and_listener_flags_from_hello() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    c.state
        .config
        .apply(
            EntityKind::Listener,
            Op::Create(json!({"id": "lan-dns", "name": "lan-dns", "proto": "dns", "bind": "192.168.1.1:5335", "edges": [a.id]})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    let mut h = hello("b1");
    h["starts"] = json!(4);
    h["allowed_binds"] = json!(["[::]:5335"]);
    let (_ws, _) = a.session(h).await;
    let crash = format!("edge_crash_loop:{}", a.id);
    assert!(eventually(|| alert_open(&c, &crash)).await);
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert_eq!(
        v.listeners[0].allowed,
        Some(false),
        "a bind outside allowed_binds is flagged"
    );
    // listener_rejected → alert; the listener unassigned → resolved by the watcher.
    let r = a
        .post_logs(&[
            json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": 1, "kind": "listener_rejected",
                           "listener": "lan-dns", "bind": "192.168.1.1:5335"}),
        ])
        .await;
    assert_eq!(r.status(), 200);
    let key = format!("edge_listener_rejected:{}:lan-dns", a.id);
    assert!(alert_open(&c, &key).await);
    c.state
        .config
        .apply(
            EntityKind::Listener,
            Op::Update("lan-dns".into(), json!({"id": "lan-dns", "name": "lan-dns", "proto": "dns", "bind": "192.168.1.1:5335", "edges": []})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &key).await);
}

// ---------------------------------------------------------------------------------------------
// Review round 1 (core edge side): one test per finding, each failing before its fix.

/// Replaces `edge`'s key with `fp` (Edges → the edge → key).
async fn replace_key(c: &common::Core, edge: &str, fp: &str) {
    let m = c.state.config.model().await.unwrap();
    let mut def = m.edges[edge].clone();
    def.key = fp.to_string();
    c.state
        .config
        .apply(
            EntityKind::Edge,
            Op::Update(edge.to_string(), serde_json::to_value(&def).unwrap()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_change_or_a_deletion_ends_waiting_and_open_sessions() {
    // api.md §1 Key change (A1): the old key stops working at once, for a session already up and
    // for one that upgraded and still waits to send its hello.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let rid = picket_core::edges::requests::revoke_allow(&c.state, &a.id, "a-1")
        .await
        .unwrap();
    let (mut open, _) = a.session(hello("b1")).await;
    let mut waiting = a.connect().await;
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    assert!(closed(&mut open).await, "the open session ends");
    // The waiting session's hello gets no session, and changes nothing: no status, no alert, no
    // acknowledgement of a revoke list it learned earlier, no boot.
    let mut h = hello("b2");
    h["applied"] = json!({"revoked_allows": rid});
    h["conditions"] =
        json!([{"kind": "memory_low", "since": ts(Timestamp::now() - jiff::SignedDuration::from_hours(1))}]);
    send(&mut waiting, json!({"type": "hello", "data": h})).await;
    assert!(common::edge::recv_type(&mut waiting, "welcome").await.is_none());
    assert_ne!(
        c.state.edges.hub.live(&a.id).hello.map(|h| h.boot).as_deref(),
        Some("b2")
    );
    assert!(!alert_open(&c, &format!("edge_memory_low:{}", a.id)).await);
    let acked: Option<Option<String>> = q1(
        &c,
        "SELECT revoke_acked_at FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'a-1'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(acked, Some(None));
    let b2: Option<i64> = q1(
        &c,
        "SELECT 1 FROM edge_boots WHERE edge_id = ?1 AND boot = 'b2'",
        vec![a.id.clone()],
    )
    .await;
    assert!(b2.is_none());
    // The old key is refused on new requests; the new key gets a session.
    assert!(a.http.get(a.url(&a.config_path())).send().await.is_err());
    let (_ws, _) = new.session(hello("b3")).await;

    // A deleted edge: its open session ends, a waiting one gets nothing.
    let d = FakeEdge::registered(&c, "edge-d").await;
    let (mut open_d, _) = d.session(hello("d1")).await;
    let mut waiting_d = d.connect().await;
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(d.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    assert!(closed(&mut open_d).await);
    send(&mut waiting_d, json!({"type": "hello", "data": hello("d2")})).await;
    assert!(common::edge::recv_type(&mut waiting_d, "welcome").await.is_none());
    let d2: Option<i64> = q1(
        &c,
        "SELECT 1 FROM edge_boots WHERE edge_id = ?1 AND boot = 'd2'",
        vec![d.id.clone()],
    )
    .await;
    assert!(d2.is_none());
}

/// Opens a raw HTTP/1.1 `POST /v1/logs` whose body never finishes (`Content-Length` far beyond
/// what is sent).
async fn endless_log_post(e: &FakeEdge) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    use tokio::io::AsyncWriteExt;
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", e.port))
        .await
        .unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(e.tls_config()))
        .connect(rustls_pki_types::ServerName::try_from("core").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(
        b"POST /v1/logs HTTP/1.1\r\nHost: core\r\nContent-Encoding: gzip\r\nContent-Type: application/jsonl\r\nContent-Length: 4000000\r\n\r\n\x1f\x8b",
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();
    tls
}

/// The status line of the response on `s`, or "" when none arrives within `wait`.
async fn status_within(
    s: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    wait: Duration,
) -> String {
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; 512];
    match tokio::time::timeout(wait, s.read(&mut buf)).await {
        Ok(Ok(n)) => String::from_utf8_lossy(&buf[..n])
            .lines()
            .next()
            .unwrap_or("")
            .to_string(),
        _ => String::new(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_log_body_is_read_only_once_the_edge_holds_its_slot() {
    // README §2 Bounded (A2): an edge's batch takes its slot before its body is read, so two
    // batches of one edge never hold two bodies: the second is refused with 503 before reading
    // its body (here a body that never ends), not after.
    let c = common::start_core(plain()).await;
    c.state.logs.set_admit_wait(Duration::from_millis(300));
    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut first = endless_log_post(&a).await;
    let mut second = endless_log_post(&a).await;
    let (s1, s2) = tokio::join!(
        status_within(&mut first, Duration::from_secs(5)),
        status_within(&mut second, Duration::from_secs(5))
    );
    let refused = [&s1, &s2]
        .iter()
        .filter(|s| s.starts_with("HTTP/1.1 503"))
        .count();
    assert_eq!(
        refused, 1,
        "one batch holds the slot, the other is refused: {s1:?} {s2:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_sessions_keep_their_connection_share() {
    // README §2 Bounded (A3): an upgraded session keeps its connection's share of the port, so
    // sessions waiting for their hello can't push one address past its share.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut held = Vec::new();
    for _ in 0..picket_core::edge_api::MAX_CONNECTIONS_PER_IP {
        held.push(a.connect().await);
    }
    assert!(
        a.http.get(a.url(&a.config_path())).send().await.is_err(),
        "this address's share is held by its sessions"
    );
    drop(held);
    assert!(
        eventually(|| async { a.http.get(a.url(&a.config_path())).send().await.is_ok() }).await,
        "the share comes back when the sessions end"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn session_messages_are_stored_at_a_capped_rate() {
    // README §2 Bounded, api.md §3 (A4): heartbeats sooner than the interval after the last
    // stored one only update the live copy; hellos are admitted at a capped rate per edge.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let now = Timestamp::now();
    for i in 0..5u64 {
        let hb = heartbeat(
            "b1",
            now + jiff::SignedDuration::from_secs(i as i64),
            1000 * (i + 1),
            10 * i,
        );
        send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    }
    assert!(
        eventually(|| async {
            c.state
                .edges
                .hub
                .live(&a.id)
                .heartbeat
                .is_some_and(|h| h.up_ms == 5000)
        })
        .await,
        "the live copy shows the last heartbeat"
    );
    let edge = a.id.clone();
    let samples: i64 = c
        .state
        .metrics_db
        .read(move |conn| {
            conn.query_row("SELECT count(*) FROM samples WHERE edge_id = ?1", [edge], |r| {
                r.get(0)
            })
            .map_err(anyhow::Error::from)
        })
        .await
        .unwrap();
    assert_eq!(samples, 1, "one heartbeat stored per interval");
    let stored: Option<String> = q1(
        &c,
        "SELECT heartbeat_json FROM edge_status WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    let stored: Value = serde_json::from_str(&stored.unwrap()).unwrap();
    assert_eq!(stored["up_ms"], 1000);
    drop(ws);
    // A reconnect loop with a fresh boot each time: a burst, then refused.
    let mut welcomed = 0;
    for i in 0..15 {
        let mut ws = a.connect().await;
        send(&mut ws, json!({"type": "hello", "data": hello(&format!("r{i}"))})).await;
        if common::edge::recv_type(&mut ws, "welcome").await.is_some() {
            welcomed += 1;
        }
    }
    let burst = picket_core::edges::hub::HELLO_BURST as i64;
    assert_eq!(welcomed, burst - 1, "the first session took one hello");
    let boots: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_boots WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(boots, Some(burst));
}

#[tokio::test(flavor = "multi_thread")]
async fn alert_effects_follow_their_reports_in_commit_order() {
    // core.md §9 (A6): an older success held up after its commit, then a newer failure from a
    // replacement session, then the success's effects: the stored outcome is the failure, and so
    // must be the alert. The metrics writer is held to delay the first report past its commit,
    // and only until the replacement's hello has committed (the hello itself writes metrics
    // before its `welcome`, so the test never waits for that while holding the writer).
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    // The hold: it begins before the heartbeat is sent, and ends when `hold_tx` sends or is
    // dropped (a failing assertion releases the writer at once).
    let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let mdb = c.state.metrics_db.clone();
    let held = tokio::spawn(async move {
        mdb.write(move |_| {
            #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
            let _ = started_tx.send(());
            #[expect(clippy::let_underscore_must_use, reason = "test wait bounded by timeout; timeout expiry is expected")]
            let _ = hold_rx.recv_timeout(Duration::from_secs(120));
            Ok::<_, anyhow::Error>(())
        })
        .await
    });
    started_rx.await.unwrap();
    let now = Timestamp::now();
    let mut hb = heartbeat("b1", now, 1000, 0);
    hb["update"] = json!({"result_id": "r2", "outcome": "ok", "version": "9.9.9", "at": ts(now - jiff::SignedDuration::from_mins(30))});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let record = || async {
        q1::<Option<String>>(
            &c,
            "SELECT update_result_json FROM edge_status WHERE edge_id = ?1",
            vec![a.id.clone()],
        )
        .await
        .flatten()
        .unwrap_or_default()
    };
    let key = format!("edge_update_failed:{}", a.id);
    assert!(
        within(Duration::from_secs(60), || async {
            record().await.contains("\"r2\"")
        })
        .await
    );
    // A replacement session reports a newer failure; its hello commits (the record and the
    // alert) before anything of it needs the held writer.
    let mut h = hello("b2");
    h["update"] = json!({"result_id": "r3", "outcome": "failed", "version": "9.9.9", "at": ts(now - jiff::SignedDuration::from_mins(10))});
    let mut ws2 = a.connect().await;
    send(&mut ws2, json!({"type": "hello", "data": h})).await;
    assert!(
        within(Duration::from_secs(60), || async {
            record().await.contains("\"r3\"") && alert_open(&c, &key).await
        })
        .await,
        "the replacement's hello committed"
    );
    // The first report resumes; its processing ends with an `edge_status` heartbeat event.
    let mut events = c.state.events.subscribe();
    hold_tx.send(()).unwrap();
    held.await.unwrap().unwrap();
    let done = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match events.recv().await {
                Ok(ev) if ev.kind == "edge_status" && ev.data["event"] == "heartbeat" => return,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(_) => panic!("events closed"),
            }
        }
    })
    .await;
    assert!(done.is_ok(), "the held heartbeat finished");
    assert!(record().await.contains("\"r3\""));
    assert!(
        alert_open(&c, &key).await,
        "the stored failure's alert stays open"
    );
    // The replacement session comes up once the writer is free (each wait is 10 s).
    let mut welcome = None;
    for _ in 0..6 {
        welcome = recv_type(&mut ws2, "welcome").await;
        if welcome.is_some() {
            break;
        }
    }
    assert!(welcome.is_some(), "the replacement session's welcome");
}

/// Polls `f` until it is true or `bound` passes (a generous bound: CI machines are slow).
async fn within<F, Fut>(bound: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let end = tokio::time::Instant::now() + bound;
    while tokio::time::Instant::now() < end {
        if f().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    f().await
}

#[tokio::test(flavor = "multi_thread")]
async fn activation_failures_of_unoffered_targets_share_one_alert() {
    // README §2 capped shares (A7): targets come from the edge; one core never offered can't make
    // its own alert key.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let lines: Vec<Value> = (1..=20u64)
        .map(|i| {
            json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": i, "kind": "activation_failed",
                   "bundle": format!("made-up-{i}"), "head": picket_api::ids::object_id(&i.to_be_bytes()),
                   "part": "head", "stage": "verify", "reason": "x"})
        })
        .collect();
    assert_eq!(a.post_logs(&lines).await.status(), 200);
    let other = format!("edge_activation_failed:{}:other", a.id);
    let al = c.state.alerts.get_by_key(&other).await.unwrap().unwrap();
    assert_eq!(al.count, 20);
    let n: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM alerts WHERE kind = 'edge_activation_failed' AND edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(n, Some(1));
    // A completion for an unknown target resolves nothing.
    let r = a
        .post_logs(&[
            json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": 21, "kind": "activated",
                            "bundle": "made-up-1", "head": picket_api::ids::object_id(&1u64.to_be_bytes())}),
        ])
        .await;
    assert_eq!(r.status(), 200);
    assert!(alert_open(&c, &other).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_condition_alert_raised_late_resolves_on_the_next_report() {
    // core.md §9 (A8): every report resolves the open condition alerts it doesn't carry, so one
    // the watcher raised just after a heartbeat cleared it doesn't stay open; and the watcher
    // raises only conditions the stored report still carries.
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 1000, 0)}),
    )
    .await;
    assert!(eventually(|| async { c.state.edges.hub.live(&a.id).heartbeat.is_some() }).await);
    let key = format!("edge_memory_low:{}", a.id);
    c.state
        .alerts
        .raise(
            picket_core::alerts::RaiseSpec::new(
                "edge_memory_low",
                picket_core::alerts::Severity::Warning,
                key.clone(),
                "late",
                Value::Null,
            )
            .edge(&a.id),
        )
        .await
        .unwrap();
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 2000, 0)}),
    )
    .await;
    assert!(eventually(|| async { !alert_open(&c, &key).await }).await);
    // The live copy says memory_low (a moment before the stored report), the stored report
    // doesn't: the watcher raises nothing.
    c.state.edges.hub.update_live(&a.id, |l| {
        l.conditions = vec![picket_api::session::Condition {
            kind: "memory_low".into(),
            key: None,
            since: Timestamp::now() - jiff::SignedDuration::from_hours(1),
            detail: None,
        }];
    });
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &key).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retry_across_an_hour_boundary_is_still_a_duplicate() {
    // core.md §6 (A11): a record whose ts is ahead of core's clock is clamped on each attempt;
    // a retry after the hour turns must land in the first attempt's partition and dedupe there.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let hour =
        picket_core::logs::partition::hour_start(&Timestamp::now()) - jiff::SignedDuration::from_hours(1);
    let raw = hour + jiff::SignedDuration::from_hours(1) + jiff::SignedDuration::from_secs(30);
    let line = query("b1", 7, &ts(raw), "x.example", None).to_string();
    let attempt = |now: Timestamp| {
        let ctx = picket_core::logs::decode::Context {
            now,
            oldest: now - jiff::SignedDuration::from_hours(72),
        };
        picket_core::logs::decode::decode_lines(line.as_bytes(), &ctx, &picket_core::logs::decode::LIMITS)
            .unwrap()
    };
    // First attempt just before the hour turns: clamped into the earlier hour.
    let r1 = c
        .state
        .logs
        .store_batch(
            &c.state,
            &a.id,
            &a.fingerprint,
            attempt(hour + jiff::SignedDuration::from_mins(59)),
        )
        .await
        .unwrap();
    assert_eq!(r1.stored, 1);
    // The ack was lost; the retry comes after the hour turned.
    let r2 = c
        .state
        .logs
        .store_batch(
            &c.state,
            &a.id,
            &a.fingerprint,
            attempt(raw + jiff::SignedDuration::from_secs(10)),
        )
        .await
        .unwrap();
    assert_eq!((r2.stored, r2.duplicates), (0, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn fw_drift_is_charted() {
    // core.md §10 (A12): fw_drift{edge, kind} is stored like the other core gauges.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["conditions"] = json!([{"kind": "fw_drift", "since": ts(Timestamp::now()), "detail": {"missing": 3, "unknown": 1, "longer": 0}}]);
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let mdb = c.state.metrics_db.clone();
    let missing = || {
        let mdb = mdb.clone();
        async move {
            mdb.read(|conn| {
                picket_core::metrics::query::chart(
                    conn,
                    &["fw_drift".to_string()],
                    picket_core::metrics::query::Window::parse("1h").unwrap(),
                    &picket_core::metrics::query::EdgeSel::All,
                    Timestamp::now().as_millisecond(),
                    72 * 3600,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))
            })
            .await
            .unwrap()
            .series
            .iter()
            .filter(|l| l.labels.get("kind").map(String::as_str) == Some("missing"))
            .flat_map(|l| l.points.iter().filter_map(|p| p.1))
            .collect::<Vec<f64>>()
        }
    };
    assert!(eventually(|| async { missing().await.contains(&3.0) }).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_logged_update_result_reaches_the_live_status() {
    // core.md §4–§5, §9 (A13): the status the UI reads follows the stored update record, also
    // when an update event from the log replaced it.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let now = Timestamp::now();
    let mut h = hello("b1");
    h["update"] = json!({"result_id": "r1", "outcome": "failed", "version": "9.9.9", "at": ts(now - jiff::SignedDuration::from_hours(1))});
    let (_ws, _) = a.session(h).await;
    let r = a
        .post_logs(&[
            json!({"t": "event", "ts": ts(now - jiff::SignedDuration::from_mins(5)), "boot": "b1", "seq": 1,
                            "kind": "update_ok", "result_id": "r2", "version": "9.9.9"}),
        ])
        .await;
    assert_eq!(r.status(), 200);
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert_eq!(v.update.map(|u| u.result_id).as_deref(), Some("r2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_crash_loop_never_costs_records_and_its_boots_age_out() {
    // core.md §6, storage.md §4 (A15): past the unknown-boot share, records are still stored;
    // boots first seen in spooled records while the edge has a current boot are superseded.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (_ws, _) = a.session(hello("current")).await;
    let n = picket_core::logs::ingest::MAX_UNKNOWN_BOOTS as u64 + 44;
    let lines: Vec<Value> = (0..n)
        .map(|i| json!({"t": "event", "ts": ts(Timestamp::now()), "boot": format!("crash{i}"), "seq": 1, "kind": "panic"}))
        .collect();
    assert_eq!(a.post_logs(&lines).await.status(), 200);
    let stored: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_events WHERE edge_id = ?1 AND kind = 'panic'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(stored, Some(n as i64));
    let unknown: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_boots WHERE edge_id = ?1 AND edge_version IS NULL",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(unknown, Some(picket_core::logs::ingest::MAX_UNKNOWN_BOOTS));
    let unsuperseded: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_boots WHERE edge_id = ?1 AND edge_version IS NULL AND superseded_at IS NULL",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(unsuperseded, Some(0));
    // The current boot's records still go in.
    let r = a
        .post_logs(&[
            json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "current", "seq": 1, "kind": "panic"}),
        ])
        .await;
    assert_eq!(r.status(), 200);
    let stored: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_events WHERE edge_id = ?1 AND kind = 'panic'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(stored, Some(n as i64 + 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn temporary_allows_stay_within_the_edges_share() {
    // README §2 Bounded (A5): allow ids come from the edge; a new one past the edge's share of
    // the table is dropped and counted, existing ones still update.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let cap = picket_core::logs::ingest::MAX_TEMP_ALLOWS_PER_EDGE;
    let edge = a.id.clone();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            for i in 0..cap - 1 {
                tx.execute(
                    "INSERT INTO temp_allows(edge_id, allow_id, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)",
                    rusqlite::params![edge, format!("pre-{i}"), picket_core::util::now_ts()],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let allow = |seq: u64, id: &str| {
        json!({"t": "allow", "ts": ts(Timestamp::now()), "boot": "b1", "seq": seq, "action": "created", "allow_id": id,
               "source_addr": "192.168.1.140", "kind": "ip", "target": "100.100.100.100", "via": "extension"})
    };
    let r = a
        .post_logs(&[allow(1, "new-1"), allow(2, "new-2"), allow(3, "pre-0")])
        .await;
    assert_eq!(r.status(), 200);
    let rows: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM temp_allows WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(rows, Some(cap));
    let new2: Option<i64> = q1(
        &c,
        "SELECT 1 FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'new-2'",
        vec![a.id.clone()],
    )
    .await;
    assert!(new2.is_none(), "over the share");
    let pre0: Option<Option<String>> = q1(
        &c,
        "SELECT target FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'pre-0'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(
        pre0,
        Some(Some("100.100.100.100".into())),
        "an existing allow still updates"
    );
    assert!(
        c.state
            .metrics
            .counters
            .totals()
            .iter()
            .any(|((n, l), v)| n == "log_dropped"
                && l.get("reason").map(String::as_str) == Some("store_failed")
                && *v >= 1.0)
    );
}

// ---------------------------------------------------------------------------------------------
// Review round 2 re-check (core edge side): one test per finding, each failing before its fix.

/// Waits until `n` heartbeats have finished processing (their `edge_status` event, the last
/// step of a stored heartbeat, after its metrics).
async fn heartbeats_done(rx: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>, n: usize) {
    let mut seen = 0;
    let done = tokio::time::timeout(Duration::from_secs(15), async {
        while seen < n {
            match rx.recv().await {
                Ok(ev) if ev.kind == "edge_status" && ev.data["event"] == "heartbeat" => seen += 1,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(_) => panic!("events closed"),
            }
        }
    })
    .await;
    assert!(done.is_ok(), "{n} heartbeats processed");
}

async fn metrics_q1(c: &common::Core, sql: &'static str, edge: &str) -> i64 {
    let edge = edge.to_string();
    c.state
        .metrics_db
        .read(move |conn| {
            Ok::<_, anyhow::Error>(
                conn.query_row(sql, rusqlite::params_from_iter([edge].iter()), |r| r.get(0))?,
            )
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn series_ids_of_a_failed_heartbeat_are_never_reused() {
    // core.md §10, README §2 Restarts (CC1): a heartbeat whose metrics transaction rolls back
    // leaves no series ids behind; the next heartbeat creates its series again and charts them.
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let mut events = c.state.events.subscribe();
    // Histogram rows fail on the metrics writer: the first heartbeat's transaction rolls back
    // after its series and points went in.
    c.state
        .metrics_db
        .write(|conn| {
            conn.execute_batch(
                "CREATE TEMP TRIGGER fail_hist BEFORE INSERT ON histograms BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(40);
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", t0, 60_000, 10)}),
    )
    .await;
    heartbeats_done(&mut events, 1).await;
    c.state
        .metrics_db
        .write(|conn| {
            conn.execute_batch("DROP TRIGGER temp.fail_hist;")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert_eq!(
        metrics_q1(&c, "SELECT count(*) FROM samples WHERE edge_id = ?1", &a.id).await,
        0,
        "the first heartbeat rolled back"
    );
    let t1 = t0 + jiff::SignedDuration::from_secs(30);
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", t1, 90_000, 30)}),
    )
    .await;
    heartbeats_done(&mut events, 1).await;
    let orphans = metrics_q1(
        &c,
        "SELECT count(*) FROM points p WHERE NOT EXISTS (SELECT 1 FROM series s WHERE s.id = p.series_id) AND ?1 <> ''",
        &a.id,
    )
    .await;
    assert_eq!(orphans, 0, "every point belongs to a series");
    let queries = metrics_q1(
        &c,
        "SELECT count(*) FROM points p JOIN series s ON s.id = p.series_id
         WHERE s.name = 'queries' AND json_extract(s.labels_json, '$.edge') = ?1",
        &a.id,
    )
    .await;
    assert_eq!(
        queries, 1,
        "the second heartbeat's queries point is under the queries series"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_watcher_never_resolves_a_crash_loop_raised_after_its_read() {
    // core.md §9 (CC2): edge_crash_loop resolves only after 10 min without a new boot, decided
    // when the resolve commits: a hello that registers a new boot and raises the alert while the
    // watcher waits for the writer must leave it open. Writer barriers order the steps: the
    // watcher's boot read, then the hello's commit, then the watcher's resolve.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (ws0, _) = a.session(hello("b0")).await;
    drop(ws0);
    // An earlier crash loop's alert, still open: its boots and its raise are 20 min old.
    let key = format!("edge_crash_loop:{}", a.id);
    c.state
        .alerts
        .raise(
            picket_core::alerts::RaiseSpec::new(
                "edge_crash_loop",
                picket_core::alerts::Severity::Critical,
                key.clone(),
                "earlier",
                Value::Null,
            )
            .edge(&a.id),
        )
        .await
        .unwrap();
    let (edge, k) = (a.id.clone(), key.clone());
    c.state
        .db
        .write(move |conn| {
            let old = ts(Timestamp::now() - jiff::SignedDuration::from_mins(20));
            conn.execute(
                "UPDATE edge_boots SET first_seen = ?2 WHERE edge_id = ?1",
                rusqlite::params![edge, old],
            )?;
            conn.execute(
                "UPDATE alerts SET last_seen = ?2 WHERE dedupe_key = ?1",
                rusqlite::params![k, old],
            )?;
            // Enough firewall repairs that the watcher raises edge_fw_repairs (a write) between
            // its boot read and its crash-loop resolve.
            for seq in 0..=picket_core::edges::status::FW_REPAIRS_PER_HOUR {
                conn.execute(
                    "INSERT INTO edge_events(edge_id, boot, seq, at, kind) VALUES (?1, 'b0', ?2, ?3, 'rules_repaired')",
                    rusqlite::params![edge, 100 + seq, ts(Timestamp::now())],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let hold = |db: picket_core::db::Db| {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let h = tokio::spawn(async move {
            db.write(move |_| {
                #[expect(clippy::let_underscore_must_use, reason = "test wait bounded by timeout; timeout expiry is expected")]
                let _ = rx.recv_timeout(Duration::from_secs(30));
                Ok::<_, anyhow::Error>(())
            })
            .await
        });
        (tx, h)
    };
    let pause = || tokio::time::sleep(Duration::from_millis(400));
    // The watcher queues behind a first barrier; a second barrier queues behind the watcher's
    // first write, so after that write the watcher reads the boots and waits behind it.
    let (release1, h1) = hold(c.state.db.clone());
    pause().await;
    let st = c.state.clone();
    let watcher = tokio::spawn(async move { picket_core::edges::status::watch_once(&st).await });
    pause().await;
    let (release2, h2) = hold(c.state.db.clone());
    pause().await;
    release1.send(()).unwrap();
    h1.await.unwrap().unwrap();
    pause().await;
    // A hello counting 4 starts, from a new boot, queues behind the second barrier, ahead of
    // the watcher's resolve.
    let mut ws = a.connect().await;
    let mut h = hello("b1");
    h["starts"] = json!(4);
    send(&mut ws, json!({"type": "hello", "data": h})).await;
    pause().await;
    release2.send(()).unwrap();
    h2.await.unwrap().unwrap();
    assert!(common::edge::recv_type(&mut ws, "welcome").await.is_some());
    watcher.await.unwrap().unwrap();
    assert!(alert_open(&c, &key).await, "the new boot's alert stays open");
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(alert_open(&c, &key).await);
    // Ten minutes on, with no new boot since: resolved.
    let (edge, k) = (a.id.clone(), key.clone());
    c.state
        .db
        .write(move |conn| {
            let old = ts(Timestamp::now() - jiff::SignedDuration::from_mins(11));
            conn.execute(
                "UPDATE edge_boots SET first_seen = ?2 WHERE edge_id = ?1",
                rusqlite::params![edge, old],
            )?;
            conn.execute(
                "UPDATE alerts SET last_seen = ?2 WHERE dedupe_key = ?1",
                rusqlite::params![k, old],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &key).await);
}

/// A batch of `q` records from `boot`, seqs `seqs`, all at `at` by the edge's clock, decoded
/// at core time `now`.
fn clamped_batch(
    boot: &str,
    seqs: impl IntoIterator<Item = u64>,
    at: Timestamp,
    now: Timestamp,
) -> picket_core::logs::decode::Batch {
    let text: String = seqs
        .into_iter()
        .map(|s| format!("{}\n", query(boot, s, &ts(at), "x.example", None)))
        .collect();
    let ctx = picket_core::logs::decode::Context {
        now,
        oldest: now - jiff::SignedDuration::from_hours(72),
    };
    picket_core::logs::decode::decode_lines(text.as_bytes(), &ctx, &picket_core::logs::decode::LIMITS)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edge_clock_hours_ahead_costs_core_db_a_row_per_run_not_per_record() {
    // README §2 Bounded, core.md §6 (CC3): an edge whose clock is hours ahead sends every query
    // record from a later hour. Their first attempts' hours are kept as runs of seqs, not one
    // core.db row per record, and every retry after the hour turns is still a duplicate.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let hour =
        picket_core::logs::partition::hour_start(&Timestamp::now()) - jiff::SignedDuration::from_hours(2);
    let ahead = hour + jiff::SignedDuration::from_hours(3);
    // A record logged before the clock jumped, never clamped: the run below comes to cover its
    // seq, but it stays in its own hour on every attempt.
    let early = hour - jiff::SignedDuration::from_mins(30);
    let r = c
        .state
        .logs
        .store_batch(
            &c.state,
            &a.id,
            &a.fingerprint,
            clamped_batch("b1", [2], early, hour + jiff::SignedDuration::from_mins(5)),
        )
        .await
        .unwrap();
    assert_eq!(r.stored, 1);
    // Seqs with gaps (other records of the spool take the rest), three batches in one hour.
    for (i, at) in [10, 20, 30].into_iter().enumerate() {
        let seqs = (0..50u64).map(move |k| 1 + 3 * (50 * i as u64 + k));
        let r = c
            .state
            .logs
            .store_batch(
                &c.state,
                &a.id,
                &a.fingerprint,
                clamped_batch("b1", seqs, ahead, hour + jiff::SignedDuration::from_mins(at)),
            )
            .await
            .unwrap();
        assert_eq!(r.stored, 50);
    }
    let rows: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM log_clamped WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(rows, Some(1), "one run for the hour");
    // Every record retried after the hour turned, regrouped: all duplicates.
    let r = c
        .state
        .logs
        .store_batch(
            &c.state,
            &a.id,
            &a.fingerprint,
            clamped_batch(
                "b1",
                (0..150u64).map(|k| 1 + 3 * k),
                ahead,
                hour + jiff::SignedDuration::from_mins(65),
            ),
        )
        .await
        .unwrap();
    assert_eq!((r.stored, r.duplicates), (0, 150));
    let r = c
        .state
        .logs
        .store_batch(
            &c.state,
            &a.id,
            &a.fingerprint,
            clamped_batch("b1", [2], early, hour + jiff::SignedDuration::from_mins(66)),
        )
        .await
        .unwrap();
    assert_eq!((r.stored, r.duplicates), (0, 1));
}

/// Opens a raw HTTP/1.1 `POST /v1/logs` with a `body` of known length, sending only its first
/// `sent` bytes.
async fn partial_log_post(
    e: &FakeEdge,
    body: &[u8],
    sent: usize,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    partial_post(
        e,
        "/v1/logs",
        "Content-Encoding: gzip\r\nContent-Type: application/jsonl\r\n",
        body,
        sent,
    )
    .await
}

/// A raw TLS connection to core's edge port as `e`.
async fn connect_tls(e: &FakeEdge) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", e.port))
        .await
        .unwrap();
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(e.tls_config()))
        .connect(rustls_pki_types::ServerName::try_from("core").unwrap(), tcp)
        .await
        .unwrap()
}

/// Sends one HTTP/1.1 request on an open connection and reads its response (head and body).
async fn exchange(
    s: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    method: &str,
    path: &str,
    body: &[u8],
) -> String {
    use tokio::io::AsyncWriteExt;
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: core\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    s.flush().await.unwrap();
    response_within(s, Duration::from_secs(10)).await
}

/// Opens a raw HTTP/1.1 `POST path` with `headers` (each line ending in CRLF) and a `body` of
/// known length, sending only its first `sent` bytes.
async fn partial_post(
    e: &FakeEdge,
    path: &str,
    headers: &str,
    body: &[u8],
    sent: usize,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    use tokio::io::AsyncWriteExt;
    let mut tls = connect_tls(e).await;
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: core\r\n{headers}Content-Length: {}\r\n\r\n",
        body.len()
    );
    tls.write_all(head.as_bytes()).await.unwrap();
    tls.write_all(&body[..sent]).await.unwrap();
    tls.flush().await.unwrap();
    tls
}

#[tokio::test(flavor = "multi_thread")]
async fn a_log_post_whose_key_was_replaced_while_its_body_arrived_stores_nothing() {
    // api.md §1 Key change (CC5): the old key is refused from the replacement on, also for a
    // batch whose request began before it: its allow records and update result change nothing.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let rid = picket_core::edges::requests::revoke_allow(&c.state, &a.id, "a-1")
        .await
        .unwrap();
    assert!(!rid.is_empty());
    let now = Timestamp::now();
    let lines = [
        json!({"t": "allow", "ts": ts(now), "boot": "b1", "seq": 1, "action": "revoked", "allow_id": "a-1",
               "source_addr": "192.168.1.140", "kind": "ip", "target": "100.100.100.100", "via": "extension"}),
        json!({"t": "event", "ts": ts(now), "boot": "b1", "seq": 2, "kind": "update_ok", "result_id": "r9",
               "version": "9.9.9"}),
    ];
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    let body = common::edge::gzip(text.as_bytes());
    let mut post = partial_log_post(&a, &body, body.len() / 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    {
        use tokio::io::AsyncWriteExt;
        post.write_all(&body[body.len() / 2..]).await.unwrap();
        post.flush().await.unwrap();
    }
    let status = status_within(&mut post, Duration::from_secs(10)).await;
    assert!(status.starts_with("HTTP/1.1 403"), "refused: {status:?}");
    let events: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_events WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(events, Some(0));
    let ended: Option<Option<String>> = q1(
        &c,
        "SELECT ended_at FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'a-1'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(ended, Some(None), "the allow stays on the revoke list");
}

/// A managed (LAN CA) listener `id` named `name` on `edge`.
async fn managed_listener(c: &common::Core, id: &str, edge: &str, bind: &str, name: &str) {
    c.state
        .config
        .apply(
            EntityKind::Listener,
            Op::Create(json!({"id": id, "name": id, "proto": "dot", "bind": bind, "edges": [edge],
                              "tls": {"managed": name}})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
}

/// A CSR's `POST /v1/csr` body for `listener` (a fresh key).
fn csr_body(listener: &str) -> Value {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pem = rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    json!({"csr_pem": pem, "listener": listener})
}

/// Reads one HTTP/1.1 response (head and `Content-Length` body) within `wait`; what arrived.
async fn response_within(
    s: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    wait: Duration,
) -> String {
    use tokio::io::AsyncReadExt;
    let mut got = Vec::new();
    let read = async {
        let mut buf = [0u8; 1024];
        loop {
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got);
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let len = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if body.len() >= len {
                    return;
                }
            }
        }
    };
    #[expect(clippy::let_underscore_must_use, reason = "a timeout leaves what arrived to assert on")]
    let _ = tokio::time::timeout(wait, read).await;
    String::from_utf8_lossy(&got).into_owned()
}

/// Sends the rest of a [`partial_post`]'s body and reads its response.
async fn finish_post(
    mut post: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    rest: &[u8],
) -> String {
    use tokio::io::AsyncWriteExt;
    post.write_all(rest).await.unwrap();
    post.flush().await.unwrap();
    response_within(&mut post, Duration::from_secs(10)).await
}

/// Waits until core's CSR handler has read the first bytes of a body
/// ([`picket_core::edge_api::api::CsrLimiter::notify_body_read`]).
async fn body_read(read: &tokio::sync::Notify) {
    tokio::time::timeout(Duration::from_secs(10), read.notified())
        .await
        .expect("core reads the CSR's body");
}

/// The incarnation core gives `edge`'s registration with `key` now.
fn incarnation(c: &common::Core, edge: &str, key: &str) -> u64 {
    c.state
        .edges
        .hub
        .incarnations()
        .of(edge, key)
        .expect("the edge is registered with the key")
}

/// Points managed listener `id` at `edge` again (deleting an edge drops it from its listeners).
async fn assign_listener(c: &common::Core, id: &str, edge: &str, bind: &str, name: &str) {
    c.state
        .config
        .apply(
            EntityKind::Listener,
            Op::Update(
                id.to_string(),
                json!({"id": id, "name": id, "proto": "dot", "bind": bind, "edges": [edge],
                       "tls": {"managed": name}}),
            ),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
}

/// Deletes edge `id` and adds it again under the same id, name and key, `lan-dot` its listener
/// again: the same credentials, a new registration.
async fn re_create(c: &common::Core, id: &str, name: &str, key: &str) {
    let config = &c.state.config;
    config
        .apply(EntityKind::Edge, Op::Delete(id.to_string()), Actor::cli(), None)
        .await
        .unwrap();
    let def = picket_core::config::model::EdgeDef {
        id: id.to_string(),
        name: name.to_string(),
        key: key.to_string(),
        ..Default::default()
    };
    config
        .apply(
            EntityKind::Edge,
            Op::Create(serde_json::to_value(&def).unwrap()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assign_listener(c, "lan-dot", id, "192.168.1.1:853", "dns.home.arpa").await;
}

/// `e`'s CSR for `lan-dot`.
fn post_csr(e: &FakeEdge) -> impl std::future::Future<Output = reqwest::Result<reqwest::Response>> + '_ {
    e.http
        .post(e.url("/v1/csr"))
        .json(&csr_body("lan-dot"))
        .send()
}

/// The response refuses the CSR because its registration is over.
async fn ended(r: reqwest::Response) {
    assert_eq!(r.status(), 403);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["message"], "this key is no longer registered");
}

/// Runs `change` once the CSR `e` sends reaches `point`, then lets the CSR go on; its response.
async fn csr_across<F: std::future::Future<Output = ()>>(
    c: &common::Core,
    e: &FakeEdge,
    point: picket_core::edge_api::api::CsrPoint,
    change: F,
) -> reqwest::Response {
    let held = c.state.edges.csr.pause_at(point);
    let meanwhile = async {
        tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
            .await
            .expect("the CSR reaches the point");
        change.await;
        held.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(e), meanwhile);
    r.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_key_was_replaced_or_edge_deleted_while_its_body_arrived_is_not_signed() {
    // api.md §1 Key change (#132): the key is checked again once a CSR's body is in, so a request
    // that began before the key change, then took its time over the body, gets no certificate;
    // the replaced registration's count goes with it, and the new one's allowance is whole.
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    let body = csr_body("lan-dot").to_string().into_bytes();
    let (head, rest) = body.split_at(body.len() / 2);
    let headers = "Content-Type: application/json\r\n";
    // The same body, its first half read before the rest is sent, the key unchanged: signed (the
    // refusal below is the key's alone), and one CSR of the registration's allowance taken.
    let read = csr.notify_body_read();
    let post = partial_post(&a, "/v1/csr", headers, &body, head.len()).await;
    body_read(&read).await;
    let r = finish_post(post, rest).await;
    assert!(r.starts_with("HTTP/1.1 200"), "signed: {r:?}");
    assert!(r.contains("BEGIN CERTIFICATE"), "{r:?}");
    assert_eq!(csr.remaining(&a.id, ia), per - 1);

    // The key replaced once core has read part of the body.
    let read = csr.notify_body_read();
    let post = partial_post(&a, "/v1/csr", headers, &body, head.len()).await;
    body_read(&read).await;
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    let r = finish_post(post, rest).await;
    assert!(r.starts_with("HTTP/1.1 403"), "refused: {r:?}");
    assert!(r.contains("this key is no longer registered"), "{r:?}");
    assert!(!r.contains("BEGIN CERTIFICATE"), "{r:?}");
    let inew = incarnation(&c, &a.id, &new.fingerprint);
    assert!(inew > ia);
    assert_eq!(csr.held().0, 0, "the replaced registration's count went with it");
    // The edge's new key gets its certificate, from an allowance of its own.
    assert_eq!(post_csr(&new).await.unwrap().status(), 200);
    assert_eq!(csr.remaining(&a.id, inew), per - 1);

    // An edge deleted once core has read part of the body: the same.
    let d = FakeEdge::registered(&c, "edge-d").await;
    managed_listener(&c, "d-dot", &d.id, "192.168.1.2:853", "d.home.arpa").await;
    let body = csr_body("d-dot").to_string().into_bytes();
    let (head, rest) = body.split_at(body.len() / 2);
    let read = csr.notify_body_read();
    let post = partial_post(&d, "/v1/csr", headers, &body, head.len()).await;
    body_read(&read).await;
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(d.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    let r = finish_post(post, rest).await;
    assert!(r.starts_with("HTTP/1.1 403"), "refused: {r:?}");
    assert!(r.contains("this key is no longer registered"), "{r:?}");
    assert_eq!(csr.held().0, 1, "edge-a's window only");

    // A whole body that isn't a CSR request: 400 while the key holds, 403 once the key was
    // replaced as it arrived. The registration is checked before the body is parsed, not only at
    // admission.
    let junk = format!("{{\"listener\": \"lan-dot\", \"csr_pem\": \"{}\"", "x".repeat(64)).into_bytes();
    let (head, rest) = junk.split_at(junk.len() / 2);
    let read = csr.notify_body_read();
    let post = partial_post(&new, "/v1/csr", headers, &junk, head.len()).await;
    body_read(&read).await;
    let r = finish_post(post, rest).await;
    assert!(r.starts_with("HTTP/1.1 400"), "not a CSR request: {r:?}");
    let read = csr.notify_body_read();
    let post = partial_post(&new, "/v1/csr", headers, &junk, head.len()).await;
    body_read(&read).await;
    let newer = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &newer.fingerprint).await;
    let r = finish_post(post, rest).await;
    assert!(r.starts_with("HTTP/1.1 403"), "refused before the body is parsed: {r:?}");
    assert!(r.contains("this key is no longer registered"), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_signed_as_its_key_was_replaced_or_edge_deleted_is_not_released() {
    // api.md §1 Key change (#132): the registration must still authorise the key when the LAN CA
    // has signed; a change committed while the leaf was signed drops it, and its count with it.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let new = FakeEdge::new(&c, "edge-a");
    ended(csr_across(&c, &a, AfterSigning, replace_key(&c, &a.id, &new.fingerprint)).await).await;
    assert_eq!(csr.held().0, 0);
    assert_eq!(csr.remaining(&a.id, incarnation(&c, &a.id, &new.fingerprint)), per);

    // The new key, its edge deleted while the leaf is signed: refused too.
    let delete = async {
        c.state
            .config
            .apply(EntityKind::Edge, Op::Delete(a.id.clone()), Actor::cli(), None)
            .await
            .unwrap();
    };
    ended(csr_across(&c, &new, AfterSigning, delete).await).await;
    assert_eq!(csr.held().0, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_is_released_only_on_the_registration_core_db_has_committed() {
    // api.md §1 Key change (#132): a commit refreshes the key registry just after it commits, so
    // for a moment the registry still pins a key core.db no longer holds. The last check before a
    // certificate is released reads core.db first. The fixture is that moment held open: the key
    // changed in core.db without the configuration store's commit hook, so the registry still
    // pins the old key and the incarnations haven't followed.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let new = FakeEdge::new(&c, "edge-a");
    let change = async {
        let (id, fp) = (a.id.clone(), new.fingerprint.clone());
        c.state
            .db
            .write(move |db| {
                db.execute("UPDATE edges SET key_sha256 = ?1 WHERE id = ?2", [fp, id])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        assert!(
            c.state.edges.hub.pins(&a.id, &a.fingerprint),
            "the registry hasn't caught up with core.db"
        );
        assert!(c.state.edges.hub.incarnations().of(&a.id, &a.fingerprint).is_some());
    };
    ended(csr_across(&c, &a, AfterSigning, change).await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_pending_across_a_re_creation_or_a_key_changed_away_and_back_is_not_released() {
    // #132: a CSR is bound to the registration it began under. An edge deleted and added again
    // with the same id and key, or its key changed away and back, is a new registration: the
    // CSR pending across it gets nothing from it (core.db alone would show the same id and key)
    // and costs it nothing, held after signing or before its admission.
    use picket_core::edge_api::api::CsrPoint::{AfterSigning, BeforeAdmission};
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let other = FakeEdge::new(&c, "edge-a");
    let away_and_back = || {
        let (c, a, other) = (&c, &a, &other);
        async move {
            replace_key(c, &a.id, &other.fingerprint).await;
            replace_key(c, &a.id, &a.fingerprint).await;
        }
    };
    let mut seen = vec![incarnation(&c, &a.id, &a.fingerprint)];

    ended(csr_across(&c, &a, AfterSigning, re_create(&c, &a.id, "edge-a", &a.fingerprint)).await).await;
    seen.push(incarnation(&c, &a.id, &a.fingerprint));
    ended(csr_across(&c, &a, AfterSigning, away_and_back()).await).await;
    seen.push(incarnation(&c, &a.id, &a.fingerprint));
    ended(csr_across(&c, &a, BeforeAdmission, re_create(&c, &a.id, "edge-a", &a.fingerprint)).await).await;
    seen.push(incarnation(&c, &a.id, &a.fingerprint));
    ended(csr_across(&c, &a, BeforeAdmission, away_and_back()).await).await;
    let now = incarnation(&c, &a.id, &a.fingerprint);
    seen.push(now);
    assert!(seen.windows(2).all(|w| w[0] < w[1]), "a new registration each time: {seen:?}");
    assert_eq!(csr.held().0, 0, "no count of an ended registration is kept");
    assert_eq!(csr.remaining(&a.id, now), per);
    // The registration as it is now gets its certificate.
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.remaining(&a.id, now), per - 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_re_created_registration_starts_with_a_whole_allowance() {
    // #132: an edge that spent its allowance, deleted and added again with the same id and key,
    // or with its key changed away and back, is a new registration: its first CSR is admitted
    // and the rest of the allowance is whole; the old count is gone.
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    for _ in 0..per {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
    re_create(&c, &a.id, "edge-a", &a.fingerprint).await;
    assert_eq!(csr.held().0, 0);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the first CSR of the new registration");
    assert_eq!(csr.remaining(&a.id, incarnation(&c, &a.id, &a.fingerprint)), per - 1);
    for _ in 1..per {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
    let other = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &other.fingerprint).await;
    replace_key(&c, &a.id, &a.fingerprint).await;
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "away and back: new again");
    assert_eq!(csr.remaining(&a.id, incarnation(&c, &a.id, &a.fingerprint)), per - 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn edits_that_keep_the_key_keep_the_registration_its_allowance_and_pending_csrs() {
    // #132: renaming the edge or editing its listener leaves the registration as it is: the same
    // incarnation, the count kept, and a CSR pending across the edits gets its certificate.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    for _ in 0..5 {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    let edits = async {
        let def = picket_core::config::model::EdgeDef {
            id: a.id.clone(),
            name: "edge-a-renamed".into(),
            key: a.fingerprint.clone(),
            ..Default::default()
        };
        c.state
            .config
            .apply(
                EntityKind::Edge,
                Op::Update(a.id.clone(), serde_json::to_value(&def).unwrap()),
                Actor::cli(),
                None,
            )
            .await
            .unwrap();
        assign_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
        managed_listener(&c, "other-dot", &a.id, "192.168.1.3:853", "other.home.arpa").await;
    };
    assert_eq!(csr_across(&c, &a, AfterSigning, edits).await.status(), 200);
    assert_eq!(incarnation(&c, &a.id, &a.fingerprint), ia);
    assert_eq!(csr.remaining(&a.id, ia), per - 6);
}

#[tokio::test(flavor = "multi_thread")]
async fn csr_windows_stay_bounded_through_registration_churn() {
    // README §2 Bounded (#132): each commit that ends a registration retires its CSR count, so
    // edges added and deleted, re-created with the same id and key, or given keys away and back
    // leave no window behind: at most one per live registration that asked.
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let other = FakeEdge::new(&c, "edge-a");
    for round in 0..8 {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
        assert_eq!(csr.held().0, 1);
        if round % 2 == 0 {
            re_create(&c, &a.id, "edge-a", &a.fingerprint).await;
        } else {
            replace_key(&c, &a.id, &other.fingerprint).await;
            replace_key(&c, &a.id, &a.fingerprint).await;
        }
        assert_eq!(csr.held().0, 0, "round {round}: the ended registration's count is gone");
        // An edge of its own, added, asking, deleted.
        let e = FakeEdge::registered(&c, &format!("churn-{round}")).await;
        assign_listener(&c, "lan-dot", &e.id, "192.168.1.1:853", "dns.home.arpa").await;
        assert_eq!(post_csr(&e).await.unwrap().status(), 200);
        assert_eq!(csr.held().0, 1);
        c.state
            .config
            .apply(EntityKind::Edge, Op::Delete(e.id.clone()), Actor::cli(), None)
            .await
            .unwrap();
        assert_eq!(csr.held().0, 0, "round {round}: the deleted edge's count is gone");
        assign_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    }
}

/// A well-formed key fingerprint for test registrations, distinct for each `(a, b)`.
fn test_key(a: u64, b: u64) -> String {
    let mut hash = [0u8; 32];
    hash[..8].copy_from_slice(&a.to_be_bytes());
    hash[8..16].copy_from_slice(&b.to_be_bytes());
    picket_api::ids::fingerprint_from_hash(&hash)
}

/// A key registry over `edges` rows `(id, key)` in a database of its own, followed as a commit's
/// hook does, with the CSR limiter it retires windows from.
struct Fleet {
    db: rusqlite::Connection,
    hub: std::sync::Arc<picket_core::edges::hub::Hub>,
    csr: picket_core::edge_api::api::CsrLimiter,
}

impl Fleet {
    fn new() -> Self {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE edges (id TEXT PRIMARY KEY, name TEXT, key_sha256 TEXT UNIQUE)")
            .unwrap();
        let hub = std::sync::Arc::new(picket_core::edges::hub::Hub::new());
        Self {
            db,
            hub: hub.clone(),
            csr: picket_core::edge_api::api::CsrLimiter::new(hub),
        }
    }

    /// Runs `sql` with each `(id, key)` as one commit, then follows it.
    fn commit<'a>(&mut self, sql: &str, rows: impl IntoIterator<Item = (&'a str, &'a str)>) {
        let tx = self.db.transaction().unwrap();
        for (id, key) in rows {
            tx.execute(sql, [id, key]).unwrap();
        }
        tx.commit().unwrap();
        picket_core::edges::follow_registry(&self.hub, &self.csr, &self.db).unwrap();
    }

    /// Runs `sql` as one commit and follows it, whatever rows can be read: whether every row could.
    fn change(&mut self, sql: &str) -> bool {
        self.db.execute_batch(sql).unwrap();
        picket_core::edges::follow_registry(&self.hub, &self.csr, &self.db).is_ok()
    }

    /// One CSR of `edge` with `key` whose request was pinned to `incarnation`.
    fn take(&self, edge: &str, key: &str, incarnation: u64) -> picket_core::edge_api::api::CsrAdmission {
        self.csr.admit(edge, key, incarnation)
    }

    fn incarnation(&self, edge: &str, key: &str) -> u64 {
        self.hub.incarnations().of(edge, key).unwrap()
    }
}

const ADD: &str = "INSERT INTO edges(id, name, key_sha256) VALUES (?1, ?1, ?2)";
const SET_KEY: &str = "UPDATE edges SET key_sha256 = ?2 WHERE id = ?1";
const DELETE: &str = "DELETE FROM edges WHERE id = ?1 AND key_sha256 = ?2";

#[tokio::test(start_paused = true)]
async fn csr_allowances_hold_for_a_whole_fleet_through_key_changes_re_creations_and_staggered_windows() {
    // README §2 Bounded (#132): every edge core can register (MAX_ENTITIES, above the 4096 the
    // limiter once held) has its registration's whole allowance, never refused for room. A key
    // change or a re-creation with the same id and key is a new registration: a whole allowance,
    // the old count retired with the commit, the old registration's late CSRs refused even when
    // pinned before the change. Windows that start at different
    // times end on their own; ended windows are dropped once a window.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended, Spent};
    use picket_core::edge_api::api::{CSR_PER_WINDOW, CSR_WINDOW};
    let fleet = picket_core::config::validate::MAX_ENTITIES;
    assert!(fleet > 4096);
    let half = fleet / 2;
    let per = CSR_PER_WINDOW;
    let ids: Vec<String> = (0..fleet).map(|e| format!("edge-{e}")).collect();
    let keys = |generation: usize| -> Vec<String> {
        (0..fleet)
            .map(|e| test_key(generation as u64, e as u64))
            .collect()
    };
    let (first, second) = (keys(0), keys(1));
    let mut f = Fleet::new();
    f.commit(ADD, ids.iter().map(String::as_str).zip(first.iter().map(String::as_str)));
    let spend_all = |f: &Fleet, edge: &str, key: &str| {
        let i = f.incarnation(edge, key);
        for _ in 0..per {
            assert_eq!(f.take(edge, key, i), Admitted);
        }
        assert_eq!(f.take(edge, key, i), Spent);
    };
    // Staggered: half the fleet spends its allowance now, the other half half a window later.
    for (edge, key) in ids.iter().zip(&first).take(half) {
        spend_all(&f, edge, key);
    }
    tokio::time::advance(CSR_WINDOW / 2).await;
    for (edge, key) in ids.iter().zip(&first).skip(half) {
        spend_all(&f, edge, key);
    }
    assert_eq!(f.csr.held(), (fleet, 1), "a window per edge, one pass");

    // A window after the first half began, its windows have ended and the second half's not: one
    // pass drops the first half's.
    tokio::time::advance(CSR_WINDOW / 2).await;
    let i = f.incarnation(&ids[half], &first[half]);
    assert_eq!(f.take(&ids[half], &first[half], i), Spent);
    assert_eq!(f.csr.held(), (fleet - half, 2));

    // The second half's keys change, in one commit: their windows retire with it. Each new key
    // has its whole allowance, exactly; the old keys' CSRs are refused, also those whose
    // pinned before the change, with no window left; no window is added.
    let old: Vec<u64> = (half..fleet).map(|e| f.incarnation(&ids[e], &first[e])).collect();
    f.commit(
        SET_KEY,
        ids.iter()
            .map(String::as_str)
            .zip(second.iter().map(String::as_str))
            .skip(half),
    );
    assert_eq!(f.csr.held(), (0, 2));
    for (e, was) in (half..fleet).zip(old) {
        let new = f.incarnation(&ids[e], &second[e]);
        assert!(new > was);
        assert_eq!(f.take(&ids[e], &first[e], was), Ended, "pinned before the change, no window");
        assert_eq!(f.csr.window_of(&ids[e]), None);
        assert_eq!(f.take(&ids[e], &second[e], new), Admitted);
        assert_eq!(f.take(&ids[e], &first[e], was), Ended);
        for _ in 1..per {
            assert_eq!(f.take(&ids[e], &second[e], new), Admitted);
        }
        assert_eq!(f.take(&ids[e], &second[e], new), Spent);
        assert_eq!(f.csr.remaining(&ids[e], new), 0);
    }
    assert_eq!(f.csr.held(), (fleet - half, 2));

    // The first half, its windows ended, has whole allowances again.
    for (edge, key) in ids.iter().zip(&first).take(half) {
        spend_all(&f, edge, key);
    }
    assert_eq!(f.csr.held(), (fleet, 2), "no pass within the window");

    // The first half deleted and added again with the same ids and keys, in two commits: each a
    // new registration with a whole allowance; the deletion retired the old counts.
    let pairs = || ids.iter().map(String::as_str).zip(first.iter().map(String::as_str)).take(half);
    let old: Vec<u64> = pairs().map(|(e, k)| f.incarnation(e, k)).collect();
    f.commit(DELETE, pairs());
    assert_eq!(f.csr.held(), (fleet - half, 2));
    f.commit(ADD, pairs());
    for ((edge, key), was) in pairs().zip(old) {
        let new = f.incarnation(edge, key);
        assert!(new > was);
        assert_eq!(f.take(edge, key, was), Ended);
        assert_eq!(f.take(edge, key, new), Admitted);
        assert_eq!(f.csr.remaining(edge, new), per - 1);
    }
    assert_eq!(f.csr.held(), (fleet, 2));
}

#[tokio::test]
async fn a_replaced_registrations_late_admission_leaves_the_new_allowance_exactly_intact() {
    // #132: a CSR of the old registration, pinned before a key change, admitted after the new
    // registration has spent part of its allowance, is refused and changes nothing of it; with admissions of both racing, the new registration's
    // successes are exactly what was left. A refresh that fails leaves admissions unsettled until
    // one succeeds, which gives every registration a new incarnation.
    use picket_core::edge_api::api::CSR_PER_WINDOW;
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended, Spent, Unsettled};
    let per = CSR_PER_WINDOW;
    let (old, new) = (test_key(0, 1), test_key(0, 2));
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", old.as_str())]);
    let io = f.incarnation("edge-a", &old);
    for _ in 0..7 {
        assert_eq!(f.take("edge-a", &old, io), Admitted);
    }
    f.commit(SET_KEY, [("edge-a", new.as_str())]);
    let i_new = f.incarnation("edge-a", &new);
    for _ in 0..10 {
        assert_eq!(f.take("edge-a", &new, i_new), Admitted);
    }
    assert_eq!(f.take("edge-a", &old, io), Ended, "pinned before the change");
    assert_eq!(f.csr.remaining("edge-a", i_new), per - 10);

    let f = std::sync::Arc::new(f.csr);
    let threads = 8;
    let start = std::sync::Arc::new(std::sync::Barrier::new(threads));
    let racing: Vec<_> = (0..threads)
        .map(|t| {
            let (l, start, old, new) = (f.clone(), start.clone(), old.clone(), new.clone());
            std::thread::spawn(move || {
                start.wait();
                let (mut new_won, mut old_won) = (0u32, 0u32);
                for i in 0..50 {
                    if (t + i) % 2 == 0 {
                        new_won += u32::from(l.admit("edge-a", &new, i_new) == Admitted);
                    } else {
                        old_won += u32::from(l.admit("edge-a", &old, io) == Admitted);
                    }
                }
                (new_won, old_won)
            })
        })
        .collect();
    let (new_won, old_won) = racing
        .into_iter()
        .map(|h| h.join().unwrap())
        .fold((0, 0), |(n, o), (a, b)| (n + a, o + b));
    assert_eq!(new_won, per - 10, "the new registration never gets more than its allowance");
    assert_eq!(old_won, 0);
    assert_eq!(f.remaining("edge-a", i_new), 0);
    assert_eq!(f.admit("edge-a", &new, i_new), Spent);

    // A refresh that fails: unsettled until one succeeds, then a new incarnation for everyone.
    let mut g = Fleet::new();
    g.commit(ADD, [("edge-a", new.as_str())]);
    let was = g.incarnation("edge-a", &new);
    g.db.execute_batch("ALTER TABLE edges RENAME TO gone").unwrap();
    assert!(picket_core::edges::follow_registry(&g.hub, &g.csr, &g.db).is_err());
    assert!(g.hub.incarnations().doubted());
    assert_eq!(g.take("edge-a", &new, was), Unsettled);
    g.db.execute_batch("ALTER TABLE gone RENAME TO edges").unwrap();
    picket_core::edges::follow_registry(&g.hub, &g.csr, &g.db).unwrap();
    let renewed = g.incarnation("edge-a", &new);
    assert!(renewed > was);
    assert_eq!(g.take("edge-a", &new, was), Unsettled, "pinned before: unconfirmed, retried");
    assert_eq!(g.take("edge-a", &new, renewed), Admitted);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_keys_csr_admitted_late_spends_none_of_the_new_registrations_allowance() {
    // api.md §1 Key change, README §2 Bounded (#132): the old key's CSR passes every check while
    // its key is registered, then is held before its admission. Meanwhile the key change commits
    // in core.db, with the registry following a moment later (held open here: the key changed in
    // core.db without the configuration store's commit hook). The new key's CSR waits for its
    // registration to settle (503) rather than being admitted under the old one's; once the
    // registry follows, as a commit's hook does, it takes 3 CSRs. Reaching its admission late,
    // the old key's CSR is refused, counting nowhere, the new registration's allowance exactly as
    // it was; the new key then gets exactly its allowance in all.
    use picket_core::edge_api::api::{CSR_PER_WINDOW, CsrPoint};
    let per = CSR_PER_WINDOW;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let hub = c.state.edges.hub.clone();
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let new = FakeEdge::new(&c, "edge-a");
    let meanwhile = async {
        let (id, fp) = (a.id.clone(), new.fingerprint.clone());
        c.state
            .db
            .write(move |db| {
                db.execute("UPDATE edges SET key_sha256 = ?1 WHERE id = ?2", [fp, id])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        let r = post_csr(&new).await.unwrap();
        assert_eq!(r.status(), 503, "not settled yet");
        assert_eq!(r.headers()["retry-after"], "1");
        assert_eq!(csr.held().0, 0);
        // The registry follows, on the writer, as a commit's hook does it.
        let (h, l) = (hub.clone(), csr.clone());
        c.state
            .db
            .write(move |db| {
                picket_core::edges::follow_registry(&h, &l, db)?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        for _ in 0..3 {
            assert_eq!(post_csr(&new).await.unwrap().status(), 200);
        }
        let inew = incarnation(&c, &a.id, &new.fingerprint);
        assert_eq!(csr.remaining(&a.id, inew), per - 3);
    };
    ended(csr_across(&c, &a, CsrPoint::BeforeAdmission, meanwhile).await).await;
    let inew = incarnation(&c, &a.id, &new.fingerprint);
    assert_eq!(csr.remaining(&a.id, inew), per - 3, "exactly as it was");
    assert_eq!(csr.held().0, 1);
    let mut signed = 3;
    loop {
        match post_csr(&new).await.unwrap().status().as_u16() {
            200 => signed += 1,
            429 => break,
            other => panic!("unexpected {other}"),
        }
        assert!(signed <= per, "more than the allowance");
    }
    assert_eq!(signed, per);
}

#[test]
fn a_csr_pinned_before_a_retirement_opens_no_window_after_it() {
    // #132: the commit hook publishes the registrations, then retires the windows of those that
    // ended. A CSR pinned to an ended registration, admitted after the retirement with no window
    // left for its edge (the new registration hasn't asked yet), is refused and opens none: the
    // admission reads the registrations under the windows lock, not a copy from before it.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended};
    let (k1, k2) = (test_key(0, 1), test_key(0, 2));
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", k1.as_str())]);
    let i1 = f.incarnation("edge-a", &k1);
    assert_eq!(f.take("edge-a", &k1, i1), Admitted);
    assert_eq!(f.csr.window_of("edge-a"), Some(i1));
    // A key change: published, then i1's window retired; no replacement window yet.
    f.commit(SET_KEY, [("edge-a", k2.as_str())]);
    assert_eq!(f.csr.window_of("edge-a"), None);
    assert_eq!(f.take("edge-a", &k1, i1), Ended);
    assert_eq!(f.csr.window_of("edge-a"), None, "no window re-opened for the ended registration");
    // A deletion and a re-creation with the same id and key: the same.
    let i2 = f.incarnation("edge-a", &k2);
    assert_eq!(f.take("edge-a", &k2, i2), Admitted);
    f.commit(DELETE, [("edge-a", k2.as_str())]);
    f.commit(ADD, [("edge-a", k2.as_str())]);
    assert_eq!(f.csr.window_of("edge-a"), None);
    assert_eq!(f.take("edge-a", &k2, i2), Ended);
    assert_eq!(f.csr.window_of("edge-a"), None);
    let i3 = f.incarnation("edge-a", &k2);
    assert_eq!(f.take("edge-a", &k2, i3), Admitted);
    assert_eq!(f.csr.window_of("edge-a"), Some(i3));
}

#[test]
fn admissions_racing_publication_and_retirement_leave_no_ended_window() {
    // #132: admissions of whatever registration was pinned last, racing a stream of key changes
    // (each published, then retired, as a commit's hook does it): once a change has been made and
    // an admission has run after it, the edge's window, if any, counts the registration current
    // then, never one the change ended. The wait for the racer is bounded, and the racer is
    // stopped and joined before any failure is reported.
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{TrySendError, sync_channel};
    let key = |n: u64| test_key(0, n);
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", key(0).as_str())]);
    let csr = std::sync::Arc::new(std::mem::replace(
        &mut f.csr,
        picket_core::edge_api::api::CsrLimiter::new(f.hub.clone()),
    ));
    let hub = f.hub.clone();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    // One message per admission made, at most one unread; closed when the racer ends.
    let (progress, admissions) = sync_channel::<()>(1);
    let (running, exited) = std::sync::mpsc::channel::<()>();
    let racer = {
        let (csr, hub, stop) = (csr.clone(), hub.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut pinned = None;
            while !stop.load(Ordering::Acquire) {
                // Pinned now, admitted a moment later: across a key change at times.
                let now = hub.incarnations();
                let current = (0..)
                    .take(4096)
                    .map(key)
                    .find_map(|k| now.of("edge-a", &k).map(|i| (k, i)));
                drop(now);
                if let Some(p) = current {
                    pinned = Some(p);
                }
                for _ in 0..8 {
                    if let Some((k, i)) = &pinned {
                        let _ = csr.admit("edge-a", k, *i);
                    }
                    match progress.try_send(()) {
                        Ok(()) | Err(TrySendError::Full(())) => {}
                        Err(TrySendError::Disconnected(())) => return,
                    }
                }
            }
            drop(running);
        })
    };
    let outcome = change_keys_under_admissions(&f, &hub, &csr, &admissions, &key);
    stop.store(true, Ordering::Release);
    drop(admissions);
    // The sender drops on normal exit, early return or panic. Bound cleanup even if admit stalls.
    assert!(
        matches!(
            exited.recv_timeout(Duration::from_secs(10)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        ),
        "the admission racer did not stop: {outcome:?}"
    );
    let joined = racer.join();
    if let Err(e) = outcome {
        panic!("{e}");
    }
    joined.expect("the racer ran until it was stopped");
}

/// Changes `edge-a`'s key 399 times, each followed as a commit's hook does it, waiting (10 s at
/// most) for two `admissions` after each: the edge's window, if any, must count the registration
/// current then.
fn change_keys_under_admissions(
    f: &Fleet,
    hub: &picket_core::edges::hub::Hub,
    csr: &picket_core::edge_api::api::CsrLimiter,
    admissions: &std::sync::mpsc::Receiver<()>,
    key: &dyn Fn(u64) -> String,
) -> Result<(), String> {
    use std::sync::mpsc::RecvTimeoutError;
    for n in 1..400u64 {
        f.db.execute(SET_KEY, ["edge-a", key(n).as_str()])
            .map_err(|e| e.to_string())?;
        picket_core::edges::follow_registry(hub, csr, &f.db).map_err(|e| e.to_string())?;
        let current = hub
            .incarnations()
            .of("edge-a", &key(n))
            .ok_or_else(|| format!("change {n}: no current registration"))?;
        // Two admissions reported after the change: the second began after it.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        if admissions.try_recv() == Err(std::sync::mpsc::TryRecvError::Disconnected) {
            return Err(format!("change {n}: the racer ended"));
        }
        for _ in 0..2 {
            admissions
                .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                .map_err(|e| match e {
                    RecvTimeoutError::Timeout => format!("change {n}: no admission within 10 s"),
                    RecvTimeoutError::Disconnected => format!("change {n}: the racer ended"),
                })?;
        }
        let window = csr.window_of("edge-a");
        if window.is_some() && window != Some(current) {
            return Err(format!("change {n}: window {window:?}, current {current}"));
        }
    }
    Ok(())
}

/// Makes the registry vouch for no key and core.db's edges unreadable (`true`), or undoes that
/// and follows core.db as a commit's hook does (`false`).
async fn registration_unreadable(c: &common::Core, unreadable: bool) {
    let (hub, csr) = (c.state.edges.hub.clone(), c.state.edges.csr.clone());
    c.state
        .db
        .write(move |db| {
            if unreadable {
                db.execute_batch("ALTER TABLE edges RENAME TO edges_away")?;
                hub.mark_registry_stale();
            } else {
                db.execute_batch("ALTER TABLE edges_away RENAME TO edges")?;
                picket_core::edges::follow_registry(&hub, &csr, db)?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// The raw response asks to retry because the registration can't be checked now.
fn asked_to_retry(r: &str) {
    assert!(r.starts_with("HTTP/1.1 503"), "{r:?}");
    assert!(r.to_ascii_lowercase().contains("\r\nretry-after: 5\r\n"), "{r:?}");
    assert!(r.contains("can't be checked now"), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_registration_cant_be_checked_is_asked_to_retry_and_other_requests_keep_their_answer() {
    // #132: when the registry doesn't vouch for a key and core.db can't be read, whether the key
    // is still registered isn't known: a CSR is asked to retry (503, Retry-After), not refused as
    // if its key had gone. Every other request keeps its answer (refused); a confirmed denial stays
    // 403 (the CSR tests above).
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    // Connections admitted while core.db can be read (an answer refused before its body was read
    // may close one, so each is used once while it can't).
    let mut for_csr = connect_tls(&a).await;
    let r = exchange(&mut for_csr, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    let mut for_other = connect_tls(&a).await;
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 "), "{r:?}");
    let mut for_get_csr = connect_tls(&a).await;
    let r = exchange(&mut for_get_csr, "GET", "/v1/csr", b"").await;
    assert!(r.starts_with("HTTP/1.1 405"), "{r:?}");
    registration_unreadable(&c, true).await;
    asked_to_retry(&exchange(&mut for_csr, "POST", "/v1/csr", &body).await);
    let r = exchange(&mut for_get_csr, "GET", "/v1/csr", b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r:?}");
    assert!(!r.to_ascii_lowercase().contains("\r\nretry-after:"));
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r:?}");
    registration_unreadable(&c, false).await;
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_registration_cant_be_checked_after_its_body_or_signing_is_asked_to_retry() {
    // #132: the same once the body is in, and at release: nothing counted, nothing released, and
    // the CSR gets its certificate once the registration can be checked again.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let (head, rest) = body.split_at(body.len() / 2);
    let read = csr.notify_body_read();
    let post = partial_post(&a, "/v1/csr", "Content-Type: application/json\r\n", &body, head.len()).await;
    body_read(&read).await;
    registration_unreadable(&c, true).await;
    asked_to_retry(&finish_post(post, rest).await);
    assert_eq!(csr.held().0, 0, "nothing counted");
    registration_unreadable(&c, false).await;

    let r = csr_across(&c, &a, AfterSigning, registration_unreadable(&c, true)).await;
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["code"], "unavailable");
    registration_unreadable(&c, false).await;
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificates_release_is_decided_on_the_writer_in_commit_order() {
    // #132: the last check before a certificate is released runs as one task on core.db's writer,
    // where each configuration commit runs with the registry refresh its hook makes. A release
    // asked while the writer works on a change waits for it and is decided on what the change
    // left: refused after the edge was deleted and added again with the same id and key (two
    // commits, each published as its hook does it), released when the registration is as it was.
    use picket_core::edge_api::api::CsrPoint::{AfterSigning, ReleaseQueued};
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    for re_create in [true, false] {
        let held = c.state.edges.csr.pause_at(AfterSigning);
        let queued = c.state.edges.csr.pause_at(ReleaseQueued);
        let csr = tokio::spawn(
            a.http
                .post(a.url("/v1/csr"))
                .json(&csr_body("lan-dot"))
                .send(),
        );
        tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
            .await
            .expect("the CSR is signed");
        let (busy_tx, busy_rx) = std::sync::mpsc::channel::<()>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (db, hub, limiter, id) = (
            c.state.db.clone(),
            c.state.edges.hub.clone(),
            c.state.edges.csr.clone(),
            a.id.clone(),
        );
        let writer = tokio::spawn(async move {
            db.write(move |conn| {
                busy_tx.send(()).map_err(anyhow::Error::from)?;
                go_rx
                    .recv_timeout(Duration::from_secs(10))
                    .map_err(anyhow::Error::from)?;
                if re_create {
                    conn.execute_batch("CREATE TEMP TABLE kept AS SELECT * FROM edges WHERE 0")?;
                    conn.execute("INSERT INTO temp.kept SELECT * FROM edges WHERE id = ?1", [&id])?;
                    conn.execute("DELETE FROM edges WHERE id = ?1", [&id])?;
                    picket_core::edges::follow_registry(&hub, &limiter, conn)?;
                    conn.execute_batch("INSERT INTO edges SELECT * FROM temp.kept; DROP TABLE temp.kept;")?;
                    picket_core::edges::follow_registry(&hub, &limiter, conn)?;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
        });
        tokio::task::spawn_blocking(move || busy_rx.recv_timeout(Duration::from_secs(10)))
            .await
            .unwrap()
            .expect("the change holds the writer");
        held.resume.notify_one();
        tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
            .await
            .expect("the certificate release entered the writer queue");
        queued.resume.notify_one();
        go_tx.send(()).unwrap();
        writer.await.unwrap().unwrap();
        let r = csr.await.unwrap().unwrap();
        if re_create {
            ended(r).await;
        } else {
            assert_eq!(r.status(), 200);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_is_bound_to_the_registration_its_request_was_pinned_to() {
    // #132: the registration is read when the request is pinned, before the pin check can wait.
    // A change between the pin and the handler (an edge re-created with the same id and key, its
    // key changed away and back) is a registration the CSR isn't bound to: refused, though the
    // handler, run after it, would find the same id and key registered. An edit that keeps the
    // key keeps the registration across the same boundary.
    use picket_core::edge_api::api::CsrPoint::Entered;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let other = FakeEdge::new(&c, "edge-a");
    ended(csr_across(&c, &a, Entered, re_create(&c, &a.id, "edge-a", &a.fingerprint)).await).await;
    let away_and_back = async {
        replace_key(&c, &a.id, &other.fingerprint).await;
        replace_key(&c, &a.id, &a.fingerprint).await;
    };
    ended(csr_across(&c, &a, Entered, away_and_back).await).await;
    assert_eq!(csr.held().0, 0);
    let now = incarnation(&c, &a.id, &a.fingerprint);
    let keep = assign_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa");
    assert_eq!(csr_across(&c, &a, Entered, keep).await.status(), 200);
    assert_eq!(csr.remaining(&a.id, now), per - 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_admitted_after_its_registration_retired_finds_no_window_and_opens_none() {
    // #132: a CSR held before its admission while its edge is deleted, or deleted and re-created
    // with the same id and key, and the new registration hasn't asked yet: the commit retired the
    // old window, and the late admission opens none; the new registration's first CSR then
    // starts a whole allowance.
    use picket_core::edge_api::api::CsrPoint::BeforeAdmission;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.window_of(&a.id), Some(ia));
    let re_created = async {
        re_create(&c, &a.id, "edge-a", &a.fingerprint).await;
        assert_eq!(csr.window_of(&a.id), None, "retired with the commit");
    };
    ended(csr_across(&c, &a, BeforeAdmission, re_created).await).await;
    assert_eq!(csr.window_of(&a.id), None, "the late admission opened none");
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert!(now > ia);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.window_of(&a.id), Some(now));
    assert_eq!(csr.remaining(&a.id, now), per - 1);

    // Deleted for good: the same, and nothing is left.
    let deleted = async {
        c.state
            .config
            .apply(EntityKind::Edge, Op::Delete(a.id.clone()), Actor::cli(), None)
            .await
            .unwrap();
    };
    let r = csr_across(&c, &a, BeforeAdmission, deleted).await;
    ended(r).await;
    assert_eq!(csr.held().0, 0);
}

#[test]
fn registrations_readable_on_their_own_are_followed_while_another_row_cant_be_read() {
    // #132: an `edges` row that can't be read fails the refresh, as before, but makes only its own
    // edge's registration unknown (every edge missing from the rows, while some row's id can't be
    // read); every registration whose id and key can be read keeps its incarnation and its count,
    // and each change to one is still a new registration. Only rows that can't be read at all
    // leave every registration unknown.
    use picket_core::edge_api::api::CSR_PER_WINDOW;
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended, Unsettled};
    use picket_core::edges::hub::Registration::{Current, Gone, Unknown};
    let key = |n: u32| test_key(0, u64::from(n));
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", key(1).as_str()), ("edge-b", key(2).as_str())]);
    let (ia, ib) = (f.incarnation("edge-a", &key(1)), f.incarnation("edge-b", &key(2)));
    for _ in 0..3 {
        assert_eq!(f.take("edge-a", &key(1), ia), Admitted);
    }
    // One row's name can't be read, one's key, one's id.
    let bad = format!(
        "INSERT INTO edges VALUES ('edge-name', NULL, '{}'); INSERT INTO edges VALUES ('edge-key', 'edge-key', NULL);
         INSERT INTO edges VALUES (NULL, 'ghost', '{}');",
        key(3),
        key(4)
    );
    assert!(!f.change(&bad), "the refresh fails, as before");
    let now = f.hub.incarnations();
    assert!(!now.doubted());
    assert_eq!(now.status("edge-a", &key(1)), Current(ia), "unaffected");
    assert_eq!(now.status("edge-b", &key(2)), Current(ib));
    assert!(matches!(now.status("edge-name", &key(3)), Current(_)), "its id and key can be read");
    assert_eq!(now.status("edge-key", &key(5)), Unknown);
    assert_eq!(now.status("edge-x", &key(6)), Unknown, "it may be the row whose id can't be read");
    assert_eq!(f.take("edge-a", &key(1), ia), Admitted);
    assert_eq!(f.csr.remaining("edge-a", ia), CSR_PER_WINDOW - 4, "its count kept");

    // Changes go on being followed: edge-b's key away and back, edge-a deleted and added again.
    assert!(!f.change(&format!("UPDATE edges SET key_sha256 = '{}' WHERE id = 'edge-b'", key(7))));
    assert!(!f.change(&format!("UPDATE edges SET key_sha256 = '{}' WHERE id = 'edge-b'", key(2))));
    let ib2 = f.incarnation("edge-b", &key(2));
    assert!(ib2 > ib);
    assert_eq!(f.take("edge-b", &key(2), ib), Ended);
    assert!(!f.change("CREATE TEMP TABLE kept AS SELECT * FROM edges WHERE id = 'edge-a'; DELETE FROM edges WHERE id = 'edge-a';"));
    assert_eq!(f.hub.incarnations().status("edge-a", &key(1)), Unknown, "gone, or the row without an id");
    assert!(!f.change("INSERT INTO edges SELECT * FROM temp.kept; DROP TABLE temp.kept;"));
    // Its deletion couldn't be told from the row without an id: back with the same key, it is
    // the same lineage, its count kept, and requests pinned before are unconfirmed.
    let ia2 = f.incarnation("edge-a", &key(1));
    assert!(ia2 > ia);
    assert_eq!(f.take("edge-a", &key(1), ia), Unsettled);
    assert_eq!(f.take("edge-a", &key(1), ia2), Admitted);
    assert_eq!(f.csr.remaining("edge-a", ia2), CSR_PER_WINDOW - 5, "its count carried over");
    // Every id readable again: an edge missing from the rows is gone.
    assert!(!f.change("DELETE FROM edges WHERE id IS NULL;"));
    assert_eq!(f.hub.incarnations().status("edge-x", &key(6)), Gone);
    assert_eq!(f.hub.incarnations().status("edge-a", &key(1)), Current(ia2));

    // The rows can't be read at all: every registration is unknown, until they can.
    assert!(!f.change("ALTER TABLE edges RENAME TO edges_away;"));
    assert!(f.hub.incarnations().doubted());
    assert_eq!(f.take("edge-a", &key(1), ia2), Unsettled);
    assert!(!f.change("ALTER TABLE edges_away RENAME TO edges;"));
    let ia3 = f.incarnation("edge-a", &key(1));
    assert!(ia3 > ia2, "renewed: what changed meanwhile isn't known");
    assert_eq!(f.csr.remaining("edge-a", ia3), CSR_PER_WINDOW - 5, "the same lineage: its count kept");
    assert!(f.change("DELETE FROM edges WHERE id IN ('edge-name', 'edge-key');"));
}

#[tokio::test(start_paused = true)]
async fn a_registry_read_failure_keeps_unchanged_registrations_counts_and_window_ends() {
    // #132: when the rows can't be read at all, or one edge's row, the registrations are renewed
    // once they can: every request pinned before is unconfirmed (retried, neither granted nor
    // refused as gone), but a registration that comes back with the same id and key is the same
    // lineage, its CSR count and its window's end carried over, partly used or spent. A key
    // replaced meanwhile is a new registration with an allowance of its own; a deletion seen
    // drops the count. A re-creation with the same id and key while the rows couldn't be read
    // can't be told from no change: its count is kept, which grants nothing.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended, Spent, Unsettled};
    use picket_core::edge_api::api::{CSR_PER_WINDOW, CSR_WINDOW};
    use picket_core::edges::hub::Registration::{Gone, Unknown};
    let per = CSR_PER_WINDOW;
    let key = |n: u32| test_key(0, u64::from(n));
    let mut f = Fleet::new();
    let edges = [("part", 1), ("spent", 2), ("rekeyed", 3), ("recreated", 4), ("deleted", 5), ("row", 6)];
    let keys: Vec<String> = edges.iter().map(|(_, n)| key(*n)).collect();
    f.commit(ADD, edges.iter().map(|(e, _)| *e).zip(keys.iter().map(String::as_str)));
    let i = |f: &Fleet, e: &str, k: &str| f.incarnation(e, k);
    let (ip, is, ir, ic, id, iw) = (
        i(&f, "part", &key(1)),
        i(&f, "spent", &key(2)),
        i(&f, "rekeyed", &key(3)),
        i(&f, "recreated", &key(4)),
        i(&f, "deleted", &key(5)),
        i(&f, "row", &key(6)),
    );
    let take_n = |f: &Fleet, e: &str, k: &str, n: u64, times: u32| {
        for _ in 0..times {
            assert_eq!(f.take(e, k, n), Admitted, "{e}");
        }
    };
    take_n(&f, "part", &key(1), ip, 10);
    take_n(&f, "spent", &key(2), is, per);
    assert_eq!(f.take("spent", &key(2), is), Spent);
    take_n(&f, "rekeyed", &key(3), ir, 4);
    take_n(&f, "recreated", &key(4), ic, per);
    take_n(&f, "deleted", &key(5), id, 1);
    take_n(&f, "row", &key(6), iw, 7);

    // Half a window on, the rows can't be read at all; meanwhile one key is replaced, one edge is
    // deleted and added again with the same id and key, one is deleted.
    tokio::time::advance(CSR_WINDOW / 2).await;
    assert!(!f.change("ALTER TABLE edges RENAME TO edges_away;"));
    assert!(f.hub.incarnations().doubted());
    assert_eq!(f.take("part", &key(1), ip), Unsettled);
    assert_eq!(f.csr.held().0, 6, "nothing retired while nothing is known");
    let meanwhile = format!(
        "UPDATE edges_away SET key_sha256 = '{}' WHERE id = 'rekeyed';
         DELETE FROM edges_away WHERE id = 'recreated';
         INSERT INTO edges_away VALUES ('recreated', 'recreated', '{}');
         DELETE FROM edges_away WHERE id = 'deleted';",
        key(7),
        key(4)
    );
    assert!(!f.change(&meanwhile));
    assert!(f.change("ALTER TABLE edges_away RENAME TO edges;"));
    assert_eq!(f.csr.held().0, 4, "the replaced key's and the deleted edge's counts dropped");

    // Unchanged: a new number, the same lineage; pins from before unconfirmed.
    let ip2 = i(&f, "part", &key(1));
    assert!(ip2 > ip);
    assert_eq!(f.take("part", &key(1), ip), Unsettled, "pinned before the failure");
    assert_eq!(f.csr.remaining("part", ip2), per - 10, "partly used: its count kept");
    assert_eq!(f.take("part", &key(1), ip2), Admitted);
    let is2 = i(&f, "spent", &key(2));
    assert_eq!(f.take("spent", &key(2), is2), Spent, "spent: still spent");
    // A real replacement: its own whole allowance; the old key's pins gone.
    let ir2 = i(&f, "rekeyed", &key(7));
    assert_eq!(f.take("rekeyed", &key(3), ir), Ended);
    assert_eq!(f.take("rekeyed", &key(7), ir2), Admitted);
    assert_eq!(f.csr.remaining("rekeyed", ir2), per - 1);
    // Re-created with the same id and key while nothing could be read: as if unchanged.
    let ic2 = i(&f, "recreated", &key(4));
    assert_eq!(f.take("recreated", &key(4), ic), Unsettled);
    assert_eq!(f.take("recreated", &key(4), ic2), Spent);
    assert_eq!(f.hub.incarnations().status("deleted", &key(5)), Gone);
    assert_eq!(f.csr.window_of("deleted"), None);

    // One edge's own row: its key can't be read for a while, then can, unchanged.
    assert!(!f.change("UPDATE edges SET key_sha256 = NULL WHERE id = 'row';"));
    assert_eq!(f.hub.incarnations().status("row", &key(6)), Unknown);
    assert_eq!(f.take("row", &key(6), iw), Unsettled);
    assert_eq!(f.take("part", &key(1), ip2), Admitted, "the others unaffected");
    assert!(f.change(&format!("UPDATE edges SET key_sha256 = '{}' WHERE id = 'row';", key(6))));
    let iw2 = i(&f, "row", &key(6));
    assert!(iw2 > iw);
    assert_eq!(f.take("row", &key(6), iw), Unsettled);
    assert_eq!(f.csr.remaining("row", iw2), per - 7, "its count kept");

    // The windows end when they would have: half a window after the failure.
    tokio::time::advance(CSR_WINDOW / 2).await;
    assert_eq!(f.take("spent", &key(2), is2), Admitted, "its original window ended");
    assert_eq!(f.take("recreated", &key(4), ic2), Admitted);
    assert_eq!(f.take("part", &key(1), ip2), Admitted);
    assert_eq!(f.csr.remaining("part", ip2), per - 1, "a new window");
    assert_eq!(f.take("row", &key(6), iw2), Admitted);
    assert_eq!(f.csr.remaining("row", iw2), per - 1);
}

#[tokio::test(start_paused = true)]
async fn an_admitted_csr_given_back_returns_only_to_its_own_window_and_only_so_often() {
    // #132: a CSR core answered 503 without a certificate is given back to the window it was
    // taken from: the same registration, the same window, at most CSR_GIVEN_BACK_PER_WINDOW times
    // in it, so signing stays at most CSR_PER_WINDOW plus that per registration and window; never
    // to a later window, nor to the registration that replaced it.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Spent};
    use picket_core::edge_api::api::{CSR_GIVEN_BACK_PER_WINDOW, CSR_PER_WINDOW, CSR_WINDOW};
    let per = CSR_PER_WINDOW;
    let (k1, k2) = (test_key(0, 1), test_key(0, 2));
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", k1.as_str())]);
    let i1 = f.incarnation("edge-a", &k1);
    let early = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
    for _ in 2..per {
        assert_eq!(f.take("edge-a", &k1, i1), Admitted);
    }
    let last = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
    assert_eq!(f.csr.remaining("edge-a", i1), 0);
    assert!(f.csr.give_back(last), "core failed it: given back");
    assert_eq!(f.csr.remaining("edge-a", i1), 1);
    let mut signed = per;
    for _ in 1..CSR_GIVEN_BACK_PER_WINDOW {
        let t = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
        signed += 1;
        assert!(f.csr.give_back(t));
    }
    let t = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
    signed += 1;
    assert!(!f.csr.give_back(t), "given back only so often in a window");
    assert_eq!(f.take("edge-a", &k1, i1), Spent);
    assert_eq!(signed, per + CSR_GIVEN_BACK_PER_WINDOW);

    // A later window: a ticket of the window before gives it nothing.
    tokio::time::advance(CSR_WINDOW).await;
    assert_eq!(f.take("edge-a", &k1, i1), Admitted);
    assert!(!f.csr.give_back(early));
    assert_eq!(f.csr.remaining("edge-a", i1), per - 1);
    // The registration replaced: its ticket gives its replacement nothing.
    let replaced = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
    f.commit(SET_KEY, [("edge-a", k2.as_str())]);
    let i2 = f.incarnation("edge-a", &k2);
    assert_eq!(f.take("edge-a", &k2, i2), Admitted);
    assert!(!f.csr.give_back(replaced));
    assert_eq!(f.csr.remaining("edge-a", i2), per - 1);
}

/// Runs `sql` on core.db's writer as a commit's hook would follow it: the registry marked stale
/// while it reads, then followed and ended CSR windows retired. Whether every row could be read.
async fn as_a_commit(c: &common::Core, sql: String) -> bool {
    let (hub, csr) = (c.state.edges.hub.clone(), c.state.edges.csr.clone());
    c.state
        .db
        .write(move |db| {
            db.execute_batch(&sql)?;
            hub.mark_registry_stale();
            Ok::<_, anyhow::Error>(picket_core::edges::follow_registry(&hub, &csr, db).is_ok())
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edge_renews_its_certificates_while_another_edges_row_cant_be_read() {
    // #132: rows of other edges that can't be read (bytes that aren't UTF-8: one's name, one's
    // key) fail the registry refresh as before, so requests ask core.db, but a registration
    // whose own id and key can be read keeps its incarnation: its CSRs are admitted, counted and
    // released. Its re-creation with the same id and key, or its key changed away and back, is
    // still a new registration that ends a CSR pending across it.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    use picket_core::edges::hub::Registration::{Current, Unknown};
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let hub = c.state.edges.hub.clone();
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    let key = |n: u32| test_key(0, u64::from(n));
    let cols = "(id, name, key_sha256, platform, settings_json, created_at)";
    // (A row whose id can't be read is in the hub's own test: while one is there, an edge's
    // deletion can't be told from it, so a re-creation is the same lineage.)
    let bad = format!(
        "INSERT INTO edges {cols} VALUES
           ('edge-name', CAST(X'FF' AS TEXT), '{}', 'debian', '{{}}', '2026-01-01T00:00:00Z'),
           ('edge-key', 'edge-key', CAST(X'FE' AS TEXT), 'debian', '{{}}', '2026-01-01T00:00:00Z');",
        key(3)
    );
    assert!(!as_a_commit(&c, bad).await, "the refresh fails, as a commit's would");
    assert!(hub.registry_stale(), "requests ask core.db, as before");
    assert_eq!(hub.incarnations().status(&a.id, &a.fingerprint), Current(ia));
    assert_eq!(hub.incarnations().status("edge-key", &key(5)), Unknown);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.remaining(&a.id, ia), per - 2);

    let id = a.id.clone();
    let re_created = async {
        as_a_commit(
            &c,
            format!("CREATE TEMP TABLE kept AS SELECT * FROM edges WHERE id = '{id}'; DELETE FROM edges WHERE id = '{id}';"),
        )
        .await;
        as_a_commit(&c, "INSERT INTO edges SELECT * FROM temp.kept; DROP TABLE temp.kept;".into()).await;
    };
    ended(csr_across(&c, &a, AfterSigning, re_created).await).await;
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert!(now > ia);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.remaining(&a.id, now), per - 1);
    let away_and_back = async {
        as_a_commit(&c, format!("UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';", key(6))).await;
        as_a_commit(&c, format!("UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';", a.fingerprint)).await;
    };
    ended(csr_across(&c, &a, AfterSigning, away_and_back).await).await;
    assert!(incarnation(&c, &a.id, &a.fingerprint) > now);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);

    // The rows gone: every row read again.
    let cleared = "DELETE FROM edges WHERE id IN ('edge-name', 'edge-key');";
    assert!(as_a_commit(&c, cleared.into()).await);
    assert!(!hub.registry_stale());
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

/// Makes core.db's `edges` table unreadable for a moment (`true`), or readable again: nothing
/// else changes, so the registry and the incarnations stay as they were.
async fn edges_away(c: &common::Core, away: bool) {
    let sql = if away {
        "ALTER TABLE edges RENAME TO edges_away"
    } else {
        "ALTER TABLE edges_away RENAME TO edges"
    };
    c.state
        .db
        .write(move |db| Ok::<_, anyhow::Error>(db.execute_batch(sql)?))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_held_back_by_core_at_the_allowance_limit_leaves_the_allowance_and_failures_stay_bounded() {
    // #132: a CSR signed but held back because its release couldn't be checked (core.db's edges
    // unreadable for a moment) is answered 503 and given back: at its allowance's last CSR the
    // edge still gets its certificate once core recovers. Releases that keep failing are given
    // back at most CSR_GIVEN_BACK_PER_WINDOW times a window, so signing stays bounded.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    use picket_core::edge_api::api::{CSR_GIVEN_BACK_PER_WINDOW, CSR_PER_WINDOW};
    let per = CSR_PER_WINDOW;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    for _ in 1..per {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    assert_eq!(csr.remaining(&a.id, ia), 1);
    let held_back = |n: usize| {
        let (c, a) = (&c, &a);
        async move {
            let r = csr_across(c, a, AfterSigning, edges_away(c, true)).await;
            edges_away(c, false).await;
            assert_eq!(r.status(), 503, "failure {n}");
            assert_eq!(r.headers()["retry-after"], "5");
        }
    };
    held_back(1).await;
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    assert_eq!(incarnation(&c, &a.id, &a.fingerprint), ia);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last CSR, once core recovers");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);

    // Another edge whose releases keep failing at its limit.
    let b = FakeEdge::registered(&c, "edge-b").await;
    managed_listener(&c, "b-dot", &b.id, "192.168.1.2:853", "b.home.arpa").await;
    let ib = incarnation(&c, &b.id, &b.fingerprint);
    let post_b = || b.http.post(b.url("/v1/csr")).json(&csr_body("b-dot")).send();
    for _ in 1..per {
        assert_eq!(post_b().await.unwrap().status(), 200);
    }
    for n in 0..=CSR_GIVEN_BACK_PER_WINDOW {
        let held = csr.pause_at(AfterSigning);
        let change = async {
            tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
                .await
                .expect("the CSR is signed");
            edges_away(&c, true).await;
            held.resume.notify_one();
        };
        let (r, ()) = tokio::join!(post_b(), change);
        edges_away(&c, false).await;
        assert_eq!(r.unwrap().status(), 503);
        let left = if n < CSR_GIVEN_BACK_PER_WINDOW { 1 } else { 0 };
        assert_eq!(csr.remaining(&b.id, ib), left, "failure {n}");
    }
    assert_eq!(post_b().await.unwrap().status(), 429, "signing stays bounded");
}

#[tokio::test(start_paused = true)]
async fn a_csr_failed_at_the_last_allowance_is_given_back_across_a_renewal_and_to_no_other_window() {
    // #132: the accounting window an admitted CSR is given back to is named by its serial, not by
    // the registration's number: kept when the same lineage is renewed under a new number (its row
    // couldn't be read for a while, then could, unchanged), so a CSR failed at the last allowance
    // gets it back; new when a window begins again, or a new registration (the same id and key
    // after its deletion was seen, or another key) opens one. The limit on giving back holds
    // across the renewal.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Spent};
    use picket_core::edge_api::api::{CSR_GIVEN_BACK_PER_WINDOW, CSR_PER_WINDOW, CSR_WINDOW};
    let per = CSR_PER_WINDOW;
    let key = |n: u32| test_key(0, u64::from(n));
    let (k1, k2, k3) = (key(1), key(2), key(3));
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", k1.as_str())]);
    let i1 = f.incarnation("edge-a", &k1);
    for _ in 1..per {
        assert_eq!(f.take("edge-a", &k1, i1), Admitted);
    }
    let last = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
    assert_eq!(f.csr.remaining("edge-a", i1), 0);
    assert!(!f.change("UPDATE edges SET key_sha256 = NULL WHERE id = 'edge-a';"));
    assert!(f.change(&format!("UPDATE edges SET key_sha256 = '{k1}' WHERE id = 'edge-a';")));
    let i2 = f.incarnation("edge-a", &k1);
    assert!(i2 > i1);
    assert_eq!(f.csr.window_of("edge-a"), Some(i2), "the same window under the new number");
    assert!(f.csr.give_back(last), "given back across the renewal");
    assert_eq!(f.csr.remaining("edge-a", i2), 1);
    for _ in 1..CSR_GIVEN_BACK_PER_WINDOW {
        let t = f.csr.admit_ticket("edge-a", &k1, i2).unwrap();
        assert!(f.csr.give_back(t));
    }
    let t = f.csr.admit_ticket("edge-a", &k1, i2).unwrap();
    assert!(!f.csr.give_back(t), "the limit counts what was given back before the renewal");
    assert_eq!(f.take("edge-a", &k1, i2), Spent);

    // A window begun again in place: one that ended after the last pass over the windows.
    f.commit(ADD, [("edge-b", k2.as_str())]);
    let ib = f.incarnation("edge-b", &k2);
    tokio::time::advance(Duration::from_secs(1)).await;
    let early = f.csr.admit_ticket("edge-b", &k2, ib).unwrap();
    tokio::time::advance(CSR_WINDOW - Duration::from_millis(500)).await;
    assert_eq!(f.take("edge-a", &k1, i2), Admitted, "a pass over the windows; edge-a's ended");
    assert_eq!(f.csr.window_of("edge-b"), Some(ib), "edge-b's hasn't");
    tokio::time::advance(Duration::from_millis(500)).await;
    assert_eq!(f.take("edge-b", &k2, ib), Admitted);
    assert!(!f.csr.give_back(early), "a window begun again");
    assert_eq!(f.csr.remaining("edge-b", ib), per - 1);
    let before = f.csr.admit_ticket("edge-b", &k2, ib).unwrap();
    f.commit(DELETE, [("edge-b", k2.as_str())]);
    f.commit(ADD, [("edge-b", k2.as_str())]);
    let ib2 = f.incarnation("edge-b", &k2);
    assert!(ib2 > ib);
    assert_eq!(f.take("edge-b", &k2, ib2), Admitted);
    assert!(!f.csr.give_back(before), "the same id and key after its deletion was seen");
    assert_eq!(f.csr.remaining("edge-b", ib2), per - 1);
    let before = f.csr.admit_ticket("edge-b", &k2, ib2).unwrap();
    f.commit(SET_KEY, [("edge-b", k3.as_str())]);
    let ib3 = f.incarnation("edge-b", &k3);
    assert_eq!(f.take("edge-b", &k3, ib3), Admitted);
    assert!(!f.csr.give_back(before), "another key");
    assert_eq!(f.csr.remaining("edge-b", ib3), per - 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edge_whose_own_key_cant_be_decoded_is_asked_to_retry_while_others_renew() {
    // #132: when the registry doesn't vouch for a key, the edge's row is read by its id, so a
    // key of its own that can't be decoded is uncertain (a CSR is asked to retry), not another
    // key (refused). Every other request keeps its answer, and a healthy edge renews; once the
    // key can be read again, the edge renews too.
    use picket_core::edges::hub::Registration::Unknown;
    let c = common::start_core(plain()).await;
    let hub = c.state.edges.hub.clone();
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    managed_listener(&c, "b-dot", &b.id, "192.168.1.2:853", "b.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let mut for_csr = connect_tls(&a).await;
    let r = exchange(&mut for_csr, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    let mut for_other = connect_tls(&a).await;
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 "), "{r:?}");
    let id = a.id.clone();
    let undecodable = format!("UPDATE edges SET key_sha256 = CAST(X'FE' AS TEXT) WHERE id = '{id}';");
    assert!(!as_a_commit(&c, undecodable).await);
    assert_eq!(hub.incarnations().status(&a.id, &a.fingerprint), Unknown);
    asked_to_retry(&exchange(&mut for_csr, "POST", "/v1/csr", &body).await);
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r:?}");
    let r = b
        .http
        .post(b.url("/v1/csr"))
        .json(&csr_body("b-dot"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "a healthy edge renews");
    let decodable = format!("UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';", a.fingerprint);
    assert!(as_a_commit(&c, decodable).await);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_held_back_at_the_last_allowance_while_its_key_cant_be_decoded_keeps_it() {
    // #132: the last CSR of an edge's allowance, signed while the edge's own key can't be decoded
    // at release, is asked to retry and given back. So is one signed while the key goes
    // undecodable and comes back unchanged: the edge is renewed under a new number, its pin is
    // from before (unconfirmed), and the unit goes back to the same accounting window under the
    // new number. Once the registration can be checked, the edge gets its last certificate.
    use picket_core::edge_api::api::CSR_PER_WINDOW;
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    let per = CSR_PER_WINDOW;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    for _ in 1..per {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    assert_eq!(csr.remaining(&a.id, ia), 1);
    let id = a.id.clone();
    let undecodable = format!("UPDATE edges SET key_sha256 = CAST(X'FE' AS TEXT) WHERE id = '{id}';");
    let decodable = format!("UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';", a.fingerprint);
    let retry = |r: reqwest::Response| {
        assert_eq!(r.status(), 503);
        assert_eq!(r.headers()["retry-after"], "5");
    };

    let held = async {
        assert!(!as_a_commit(&c, undecodable.clone()).await);
    };
    retry(csr_across(&c, &a, AfterSigning, held).await);
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    assert!(as_a_commit(&c, decodable.clone()).await);
    let i2 = incarnation(&c, &a.id, &a.fingerprint);
    assert!(i2 > ia);
    assert_eq!(csr.remaining(&a.id, i2), 1, "the same window, renewed");

    let away_and_back = async {
        assert!(!as_a_commit(&c, undecodable.clone()).await);
        assert!(as_a_commit(&c, decodable.clone()).await);
    };
    retry(csr_across(&c, &a, AfterSigning, away_and_back).await);
    let i3 = incarnation(&c, &a.id, &a.fingerprint);
    assert!(i3 > i2);
    assert_eq!(csr.remaining(&a.id, i3), 1, "given back to the same window under its new number");
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_name_refuses_ordinary_requests_as_before_and_admits_csr_submissions() {
    // #132: with the registry stale (an edge's row can't be read whole: its name), ordinary
    // requests on an established connection keep the full registration check they had, refused
    // while the row can't be read; so does GET /v1/csr. Only a CSR submission (POST /v1/csr)
    // judges the edge by its own id and key, which can be read: it is admitted and released.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let mut for_get = connect_tls(&a).await;
    let r = exchange(&mut for_get, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 ") && !r.starts_with("HTTP/1.1 403"), "{r:?}");
    let healthy_status = r.lines().next().unwrap().to_owned();
    let mut for_get_csr = connect_tls(&a).await;
    let r = exchange(&mut for_get_csr, "GET", "/v1/csr", b"").await;
    assert!(r.starts_with("HTTP/1.1 405"), "{r:?}");
    let mut for_post = connect_tls(&a).await;
    let r = exchange(&mut for_post, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    let id = a.id.clone();
    assert!(!as_a_commit(&c, format!("UPDATE edges SET name = CAST(X'FF' AS TEXT) WHERE id = '{id}';")).await);
    assert!(c.state.edges.hub.registry_stale());
    let r = exchange(&mut for_get, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "ordinary request: {r:?}");
    let r = exchange(&mut for_get_csr, "GET", "/v1/csr", b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "GET /v1/csr: {r:?}");
    let r = exchange(&mut for_post, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "POST /v1/csr: {r:?}");
    assert!(as_a_commit(&c, format!("UPDATE edges SET name = 'edge-a' WHERE id = '{id}';")).await);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    let r = exchange(&mut for_get, "GET", &a.config_path(), b"").await;
    assert_eq!(r.lines().next(), Some(healthy_status.as_str()));
    let r = exchange(&mut for_get_csr, "GET", "/v1/csr", b"").await;
    assert!(r.starts_with("HTTP/1.1 405"), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_row_is_missing_while_its_id_cant_be_read_is_asked_to_retry_across_recovery() {
    // #132: an edge's row read by id is missing while its id can't be read. Should the registry
    // recover while the CSR's check judges that read (before the handler, or once the body is
    // in), the read is not judged against the registrations as they are after it: it is
    // uncertain (retry), not a deletion. At release, on the writer, the same row is uncertain too
    // (and its unit given back). A deletion the registrations have followed is still refused.
    use picket_core::edge_api::api::CsrPoint::{AfterSigning, RowRead};
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let id = a.id.clone();
    let id_unreadable = format!("UPDATE edges SET id = CAST(X'FD' AS TEXT) WHERE id = '{id}';");
    let id_readable = format!("UPDATE edges SET id = '{id}' WHERE id = CAST(X'FD' AS TEXT);");
    let recovered_while_judged = |held: std::sync::Arc<picket_core::logs::analysis::Pause>| {
        let (c, sql) = (&c, id_readable.clone());
        async move {
            tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
                .await
                .expect("the row is read");
            assert!(as_a_commit(c, sql).await);
            held.resume.notify_one();
        }
    };

    // Before the handler.
    let mut s = connect_tls(&a).await;
    let r = exchange(&mut s, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    assert!(!as_a_commit(&c, id_unreadable.clone()).await);
    let held = csr.pause_at(RowRead);
    let (r, ()) = tokio::join!(exchange(&mut s, "POST", "/v1/csr", &body), recovered_while_judged(held));
    asked_to_retry(&r);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "recovered");

    // Once the body is in.
    let (head, rest) = body.split_at(body.len() / 2);
    let read = csr.notify_body_read();
    let post = partial_post(&a, "/v1/csr", "Content-Type: application/json\r\n", &body, head.len()).await;
    body_read(&read).await;
    assert!(!as_a_commit(&c, id_unreadable.clone()).await);
    let held = csr.pause_at(RowRead);
    let (r, ()) = tokio::join!(finish_post(post, rest), recovered_while_judged(held));
    asked_to_retry(&r);

    // A row missing while the registrations haven't followed the commit yet (they still have the
    // edge; held open here: the id changed in core.db without the commit's hook, and the stale
    // registry's retry held until the row is restored and followed): uncertain too.
    let mut s = connect_tls(&a).await;
    let r = exchange(&mut s, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    c.state.edges.hub.hold_registry_retry(true);
    let (sql, hub) = (id_unreadable.clone(), c.state.edges.hub.clone());
    c.state
        .db
        .write(move |db| {
            db.execute_batch(&sql)?;
            hub.mark_registry_stale();
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert!(c.state.edges.hub.incarnations().of(&a.id, &a.fingerprint).is_some());
    asked_to_retry(&exchange(&mut s, "POST", "/v1/csr", &body).await);
    assert!(as_a_commit(&c, id_readable.clone()).await);
    c.state.edges.hub.hold_registry_retry(false);

    // At release: uncertain while the id can't be read, its unit given back.
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    let left = csr.remaining(&a.id, ia);
    let unreadable = async {
        assert!(!as_a_commit(&c, id_unreadable.clone()).await);
    };
    let r = csr_across(&c, &a, AfterSigning, unreadable).await;
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    assert!(as_a_commit(&c, id_readable.clone()).await);
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert_eq!(csr.remaining(&a.id, now), left, "given back");

    // A deletion the registrations followed: refused.
    let mut s = connect_tls(&a).await;
    let r = exchange(&mut s, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(a.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    let r = exchange(&mut s, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r:?}");
}

/// Deletes `edge`'s row in core.db without the commit's hook (the registry marked stale, not
/// followed): the registrations haven't followed the deletion yet, nor will until the test has
/// them follow it (the stale registry's retry held).
async fn deleted_not_followed(c: &common::Core, edge: &str) {
    c.state.edges.hub.hold_registry_retry(true);
    let (edge, hub) = (edge.to_string(), c.state.edges.hub.clone());
    c.state
        .db
        .write(move |db| {
            db.execute("DELETE FROM edges WHERE id = ?1", [&edge])?;
            hub.mark_registry_stale();
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Once the CSR held at `held` (its row read) waits, the registry follows core.db as a commit's
/// hook does, publishing what changed; then the CSR goes on.
async fn published_while_judged(c: &common::Core, held: std::sync::Arc<picket_core::logs::analysis::Pause>) {
    tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
        .await
        .expect("the row is read");
    let (hub, csr) = (c.state.edges.hub.clone(), c.state.edges.csr.clone());
    c.state
        .db
        .write(move |db| {
            picket_core::edges::follow_registry(&hub, &csr, db)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    held.resume.notify_one();
}

// #132: a CSR's row is missing on its read by id (the edge deleted in core.db, the registry not
// following yet), and the deletion is published before the read is judged. The read and the
// registrations that would judge it are of different moments, so the CSR is asked to retry (503,
// Retry-After). A retry whose read is judged with nothing published meanwhile is refused (403):
// the deletion is confirmed.

#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_published_while_the_intake_judges_a_missing_row_asks_to_retry_then_refuses() {
    use picket_core::edge_api::api::CsrPoint::RowRead;
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let mut first = connect_tls(&a).await;
    let r = exchange(&mut first, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    let mut retry = connect_tls(&a).await;
    let r = exchange(&mut retry, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 ") && !r.starts_with("HTTP/1.1 403"), "{r:?}");
    deleted_not_followed(&c, &a.id).await;
    let held = c.state.edges.csr.pause_at(RowRead);
    let (r, ()) = tokio::join!(exchange(&mut first, "POST", "/v1/csr", &body), published_while_judged(&c, held));
    asked_to_retry(&r);
    let r = exchange(&mut retry, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 403"), "a stable retry: {r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_published_while_a_missing_row_is_judged_after_the_body_asks_to_retry_then_refuses() {
    use picket_core::edge_api::api::CsrPoint::RowRead;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let b = FakeEdge::registered(&c, "edge-b").await;
    managed_listener(&c, "b-dot", &b.id, "192.168.1.2:853", "b.home.arpa").await;
    let body = csr_body("b-dot").to_string().into_bytes();
    let (head, rest) = body.split_at(body.len() / 2);
    let mut retry = connect_tls(&b).await;
    let r = exchange(&mut retry, "GET", &b.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 ") && !r.starts_with("HTTP/1.1 403"), "{r:?}");
    let read = csr.notify_body_read();
    let post = partial_post(&b, "/v1/csr", "Content-Type: application/json\r\n", &body, head.len()).await;
    body_read(&read).await;
    deleted_not_followed(&c, &b.id).await;
    let held = csr.pause_at(RowRead);
    let (r, ()) = tokio::join!(finish_post(post, rest), published_while_judged(&c, held));
    asked_to_retry(&r);
    let r = exchange(&mut retry, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 403"), "a stable retry: {r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_key_that_isnt_a_key_is_uncertain_and_keeps_the_edges_count_until_it_recovers() {
    // #132: an edge's stored key that decodes but isn't a key (an incomplete fingerprint) is as
    // uncertain as one that can't be decoded: its CSR is asked to retry, its registration's
    // lineage and count are kept until the key reads again. Ordinary requests answer as before
    // (refused: no row holds the edge's key), and a healthy edge renews.
    use picket_core::edges::hub::Registration::Unknown;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    managed_listener(&c, "b-dot", &b.id, "192.168.1.2:853", "b.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    let body = csr_body("lan-dot").to_string().into_bytes();
    let mut for_csr = connect_tls(&a).await;
    let mut for_other = connect_tls(&a).await;
    for _ in 0..3 {
        let r = exchange(&mut for_csr, "POST", "/v1/csr", &body).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    }
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 ") && !r.starts_with("HTTP/1.1 403"), "{r:?}");
    let id = a.id.clone();
    assert!(as_a_commit(&c, format!("UPDATE edges SET key_sha256 = 'SHA256:abc' WHERE id = '{id}';")).await);
    assert_eq!(c.state.edges.hub.incarnations().status(&a.id, &a.fingerprint), Unknown);
    asked_to_retry(&exchange(&mut for_csr, "POST", "/v1/csr", &body).await);
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r:?}");
    let r = b
        .http
        .post(b.url("/v1/csr"))
        .json(&csr_body("b-dot"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "a healthy edge renews");
    assert!(as_a_commit(&c, format!("UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';", a.fingerprint)).await);
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert!(now > ia);
    assert_eq!(csr.remaining(&a.id, now), per - 3, "the same lineage: its count kept");
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_give_back_limit_spans_a_renewal_of_the_window() {
    // #132: an edge at its last allowance whose releases keep failing on core's side: units are
    // given back to the same accounting window before its registration is renewed, across the
    // renewal, and after it, CSR_GIVEN_BACK_PER_WINDOW in all; the next failure is charged.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    use picket_core::edge_api::api::{CSR_GIVEN_BACK_PER_WINDOW, CSR_PER_WINDOW};
    let per = CSR_PER_WINDOW;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    for _ in 1..per {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    let left = || csr.remaining(&a.id, incarnation(&c, &a.id, &a.fingerprint));
    assert_eq!(left(), 1);
    let fail = || {
        let (c, a) = (&c, &a);
        async move {
            let r = csr_across(c, a, AfterSigning, edges_away(c, true)).await;
            edges_away(c, false).await;
            assert_eq!(r.status(), 503);
        }
    };
    let before = 2;
    for _ in 0..before {
        fail().await;
        assert_eq!(left(), 1);
    }
    let id = a.id.clone();
    let renewed = async {
        let undecodable = format!("UPDATE edges SET key_sha256 = CAST(X'FE' AS TEXT) WHERE id = '{id}';");
        assert!(!as_a_commit(&c, undecodable).await);
        let decodable = format!("UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';", a.fingerprint);
        assert!(as_a_commit(&c, decodable).await);
    };
    assert_eq!(csr_across(&c, &a, AfterSigning, renewed).await.status(), 503);
    assert_eq!(left(), 1, "given back across the renewal");
    for _ in before + 1..CSR_GIVEN_BACK_PER_WINDOW {
        fail().await;
        assert_eq!(left(), 1);
    }
    fail().await;
    assert_eq!(left(), 0, "the limit reached: charged");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[test]
fn suspended_registrations_and_their_windows_stay_bounded_while_an_id_cant_be_read() {
    // #132: while some row's id can't be read, an edge missing from the rows may be that row, so
    // its registration is kept suspended (and its CSR window with it) to renew it should it come
    // back unchanged. At most SUSPENDED_MAX are kept, the newest, and so at most that many
    // windows: through churn, a lineage let go loses its window, and should its edge come back it
    // starts a lineage of its own (a pin from before refused, its ticket given nothing back); a
    // lineage kept is renewed with its window, and its ticket is still given back.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended, Unsettled};
    use picket_core::edges::hub::SUSPENDED_MAX;
    let mut f = Fleet::new();
    f.commit(ADD, [("oldest", test_key(1, 0).as_str())]);
    let ids: Vec<String> = (0..SUSPENDED_MAX).map(|e| format!("edge-{e}")).collect();
    let keys: Vec<String> = (0..SUSPENDED_MAX).map(|e| test_key(2, e as u64)).collect();
    f.commit(ADD, ids.iter().map(String::as_str).zip(keys.iter().map(String::as_str)));
    let i_oldest = f.incarnation("oldest", &test_key(1, 0));
    let t_oldest = f.csr.admit_ticket("oldest", &test_key(1, 0), i_oldest).unwrap();
    // The newest of the first edges: kept through all the churn below.
    let (kept, kept_key, i_kept) = ids
        .iter()
        .zip(&keys)
        .map(|(e, k)| (e.clone(), k.clone(), f.incarnation(e, k)))
        .max_by_key(|(_, _, n)| *n)
        .unwrap();
    let t_kept = f.csr.admit_ticket(&kept, &kept_key, i_kept).unwrap();
    for (e, k) in ids.iter().zip(&keys).filter(|(e, _)| **e != kept) {
        assert_eq!(f.take(e, k, f.incarnation(e, k)), Admitted);
    }
    assert_eq!(f.csr.held().0, SUSPENDED_MAX + 1);

    assert!(!f.change("INSERT INTO edges VALUES (NULL, 'ghost', NULL);"));
    assert!(!f.change("DELETE FROM edges WHERE id IS NOT NULL;"));
    let bounds = |f: &Fleet| {
        assert_eq!(f.hub.incarnations().suspended(), SUSPENDED_MAX);
        assert_eq!(f.csr.held().0, SUSPENDED_MAX, "a window per lineage kept, no more");
    };
    bounds(&f);
    assert_eq!(f.csr.window_of("oldest"), None, "let go: its window with it");
    assert_eq!(f.csr.window_of(&kept), Some(i_kept));

    // Churn: newer edges come, ask, and go, three times, pushing older lineages out.
    for round in 0..3u64 {
        let new_ids: Vec<String> = (0..100).map(|e| format!("churn-{round}-{e}")).collect();
        let new_keys: Vec<String> = (0..100).map(|e| test_key(3 + round, e)).collect();
        let rows: Vec<String> = new_ids
            .iter()
            .zip(&new_keys)
            .map(|(e, k)| format!("('{e}', '{e}', '{k}')"))
            .collect();
        assert!(!f.change(&format!("INSERT INTO edges VALUES {};", rows.join(", "))));
        for (e, k) in new_ids.iter().zip(&new_keys) {
            assert_eq!(f.take(e, k, f.incarnation(e, k)), Admitted);
        }
        assert!(!f.change("DELETE FROM edges WHERE id IS NOT NULL;"));
        bounds(&f);
        assert_eq!(f.csr.window_of(&kept), Some(i_kept), "round {round}: still kept");
    }

    // Back, unchanged: the edge let go starts afresh; the edge kept is renewed with its window.
    assert!(!f.change(&format!(
        "INSERT INTO edges VALUES ('oldest', 'oldest', '{}'), ('{kept}', '{kept}', '{kept_key}');",
        test_key(1, 0)
    )));
    assert_eq!(f.take("oldest", &test_key(1, 0), i_oldest), Ended, "let go: a lineage of its own");
    assert!(!f.csr.give_back(t_oldest), "its window is gone");
    assert_eq!(f.take(&kept, &kept_key, i_kept), Unsettled, "kept: renewed, the pin unconfirmed");
    let renewed = f.incarnation(&kept, &kept_key);
    assert_eq!(f.csr.window_of(&kept), Some(renewed));
    assert!(f.csr.give_back(t_kept), "kept: its ticket is still given back");
    assert_eq!(
        f.csr.remaining(&kept, renewed),
        picket_core::edge_api::api::CSR_PER_WINDOW
    );
}

/// Holds core.db's writer with a task of its own (once this returns, it holds it) until `go` is
/// sent, 30 s at most: what is queued behind it waits.
async fn hold_writer(c: &common::Core) -> (std::sync::mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
    let (busy_tx, busy_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let db = c.state.db.clone();
    let task = tokio::spawn(async move {
        db.write(move |_| {
            busy_tx.send(()).map_err(anyhow::Error::from)?;
            go_rx
                .recv_timeout(Duration::from_secs(30))
                .map_err(anyhow::Error::from)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    });
    tokio::task::spawn_blocking(move || busy_rx.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .expect("the writer is held");
    (go_tx, task)
}

/// Lets the held writer go, and waits until everything queued behind it so far has run.
async fn let_writer_go(c: &common::Core, go: std::sync::mpsc::Sender<()>, held: tokio::task::JoinHandle<()>) {
    go.send(()).unwrap();
    held.await.unwrap();
    c.state
        .db
        .write(|_| Ok::<_, anyhow::Error>(()))
        .await
        .unwrap();
}

/// Spends all but the last CSR of `a`'s allowance (`lan-dot`); its incarnation.
async fn at_the_last_allowance(c: &common::Core, a: &FakeEdge) -> u64 {
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    for _ in 1..per {
        assert_eq!(post_csr(a).await.unwrap().status(), 200);
    }
    let ia = incarnation(c, &a.id, &a.fingerprint);
    assert_eq!(c.state.edges.csr.remaining(&a.id, ia), 1);
    ia
}

/// The response asks to retry because the release couldn't be decided in time.
fn retried_in_time(r: &reqwest::Response, asked: tokio::time::Instant) {
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    assert!(asked.elapsed() < Duration::from_secs(10), "answered well within the edge's wait");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_release_kept_waiting_by_a_busy_writer_is_asked_to_retry_in_time_and_keeps_the_last_allowance() {
    // #132: the last CSR of an edge's allowance is signed and its release check queued on core.db's
    // writer, which is busy past the release deadline. The edge is answered 503 (retry) before
    // its own wait for an answer ends, nothing is released, and the unit is given back; once the
    // writer is free, the abandoned check is skipped (it reads nothing), and the edge's retry
    // gets its last certificate. The budget is cut short only once the CSR is held there, before
    // it waits for the answer, so however slowly the CSR got there, the deadline ends that wait.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::ReleaseQueued;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    let (go, held) = hold_writer(&c).await;
    let queued = csr.pause_at(ReleaseQueued);
    let reads = csr.release_reads();
    let asked = tokio::time::Instant::now();
    let in_queue = async {
        tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
            .await
            .expect("the release check is queued on the writer");
        csr.set_release_within(Duration::from_millis(300));
        queued.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(&a), in_queue);
    let r = r.unwrap();
    retried_in_time(&r, asked);
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    let_writer_go(&c, go, held).await;
    assert_eq!(csr.remaining(&a.id, ia), 1, "the late completion changed nothing");
    assert_eq!(csr.release_reads(), reads, "the abandoned check read nothing");
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance, once drained");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_release_waiting_for_a_place_in_a_full_writer_queue_is_asked_to_retry_in_time() {
    // #132: the same while the writer's queue is full, so the release check can't even be
    // queued: it waits for a place, the edge is answered 503 in time, the check is never queued,
    // the unit is given back, and once the queue drains the edge's retry gets its last
    // certificate. The budget is cut short only once the check waits for a place.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::ReleaseQueued;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    let (go, held) = hold_writer(&c).await;
    let places = c.state.db.write_queue_free();
    let fillers: Vec<_> = (0..places + 8)
        .map(|_| {
            let db = c.state.db.clone();
            tokio::spawn(async move { db.write(|_| Ok::<_, anyhow::Error>(())).await.unwrap() })
        })
        .collect();
    let full = tokio::time::timeout(Duration::from_secs(10), async {
        while c.state.db.write_queue_free() > 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    assert!(full.is_ok(), "the writer's queue fills");
    let waits = csr.notify_queue_wait();
    let queued = csr.pause_at(ReleaseQueued);
    let asked = tokio::time::Instant::now();
    let waiting = async {
        tokio::time::timeout(Duration::from_secs(10), waits.notified())
            .await
            .expect("the release check waits for a place in the queue");
        csr.set_release_within(Duration::from_millis(300));
    };
    let (r, ()) = tokio::join!(post_csr(&a), waiting);
    let r = r.unwrap();
    retried_in_time(&r, asked);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), queued.reached.notified())
            .await
            .is_err(),
        "never queued"
    );
    queued.resume.notify_one();
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    let_writer_go(&c, go, held).await;
    for f in fillers {
        f.await.unwrap();
    }
    assert_eq!(csr.remaining(&a.id, ia), 1);
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance, once drained");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_dropped_while_its_release_waits_gives_the_last_allowance_back() {
    // #132: the edge gives up on a CSR whose release waits for the busy writer (its connection
    // closes before an answer): the request is dropped with its unit, which goes back to its
    // window; its check, still queued and well within its deadline, is skipped once the writer is
    // free (it reads nothing); and the edge's retry gets its last certificate.
    use picket_core::edge_api::api::CsrPoint::ReleaseQueued;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    let (go, held) = hold_writer(&c).await;
    let queued = csr.pause_at(ReleaseQueued);
    let reads = csr.release_reads();
    let body = csr_body("lan-dot").to_string().into_bytes();
    let post = partial_post(&a, "/v1/csr", "Content-Type: application/json\r\n", &body, body.len()).await;
    tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
        .await
        .expect("the release check is queued on the writer");
    assert_eq!(csr.remaining(&a.id, ia), 0, "admitted: the unit is taken");
    drop(post);
    let back = tokio::time::timeout(Duration::from_secs(10), async {
        while csr.remaining(&a.id, ia) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(back.is_ok(), "the dropped request gave its unit back");
    queued.resume.notify_one();
    let_writer_go(&c, go, held).await;
    assert_eq!(csr.release_reads(), reads, "the dropped request's check read nothing");
    assert_eq!(csr.remaining(&a.id, ia), 1);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_release_the_writer_decides_after_its_deadline_is_held_back_though_seen_at_once() {
    // #132: the writer decides a CSR's release only after the release deadline: it reaches the
    // check once the deadline has passed, or the deadline passes while it reads. The CSR, held
    // before its wait for the answer, sees the answer as soon as it goes on. The writer decides by
    // the deadline or not at all: nothing is released, the edge is asked to retry, and the unit
    // is given back.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::ReleaseQueued;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;

    // Reached after the deadline: decided without a read.
    let (go, held) = hold_writer(&c).await;
    let queued = csr.pause_at(ReleaseQueued);
    let reads = csr.release_reads();
    let late = async {
        tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
            .await
            .expect("the release check is queued on the writer");
        csr.set_release_within(Duration::ZERO);
        let_writer_go(&c, go, held).await;
        queued.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(&a), late);
    let r = r.unwrap();
    assert_eq!(r.status(), 503, "not released");
    assert_eq!(r.headers()["retry-after"], "5");
    assert_eq!(csr.release_reads(), reads, "decided without a read: too late");
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");

    // The deadline passes while the writer reads: decided once read, as too late.
    csr.set_release_within(CSR_RELEASE_WITHIN);
    let queued = csr.pause_at(ReleaseQueued);
    let budget = c.state.edges.csr.clone();
    csr.on_release_read(move || budget.set_release_within(Duration::ZERO));
    let decided = async {
        tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
            .await
            .expect("the release check is queued on the writer");
        // Everything queued so far has run: the check has decided.
        c.state
            .db
            .write(|_| Ok::<_, anyhow::Error>(()))
            .await
            .unwrap();
        queued.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(&a), decided);
    let r = r.unwrap();
    assert_eq!(r.status(), 503, "not released");
    assert_eq!(r.headers()["retry-after"], "5");
    assert_eq!(csr.release_reads(), reads + 1, "read in time");
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");

    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

/// Has the registry follow core.db as a commit's hook does (its stale mark cleared).
async fn followed(c: &common::Core) {
    let (hub, csr) = (c.state.edges.hub.clone(), c.state.edges.csr.clone());
    c.state
        .db
        .write(move |db| {
            picket_core::edges::follow_registry(&hub, &csr, db)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registry_retry_already_on_its_way_when_held_follows_nothing() {
    // #132 (tests): a stale registry's retry that set out before the hold, its job queued behind
    // a busy writer, sees the hold when its turn comes and leaves the registry as it is, so a test
    // that holds the retry has core.db followed only when it chooses.
    let c = common::start_core(plain()).await;
    let hub = &c.state.edges.hub;
    let (go, held) = hold_writer(&c).await;
    let free = c.state.db.write_queue_free();
    let began = hub.notify_registry_retry();
    hub.mark_registry_stale();
    tokio::time::timeout(Duration::from_secs(10), began.notified())
        .await
        .expect("a retry sets out");
    let queued = tokio::time::timeout(Duration::from_secs(10), async {
        while c.state.db.write_queue_free() >= free {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    assert!(queued.is_ok(), "its job is queued");
    hub.hold_registry_retry(true);
    let_writer_go(&c, go, held).await;
    assert!(hub.registry_stale(), "the held retry followed nothing");
    hub.hold_registry_retry(false);
    followed(&c).await;
    assert!(!hub.registry_stale());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csrs_pin_check_stalled_on_core_db_is_asked_to_retry_without_waiting_for_it() {
    // #132: a CSR's pin check reads core.db (the registry doesn't vouch for its key), and the read
    // doesn't finish: as the request arrives, or again once its body is in. Either way the edge is
    // asked to retry once the release budget ends, while the read is still held, and nothing is
    // admitted. The budget is cut short only once the read is held.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::RowRead;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let hub = &c.state.edges.hub;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    hub.hold_registry_retry(true);

    // As the request arrives.
    hub.mark_registry_stale();
    let stalled = csr.pause_at(RowRead);
    let asked = tokio::time::Instant::now();
    let stalls = async {
        tokio::time::timeout(Duration::from_secs(10), stalled.reached.notified())
            .await
            .expect("the pin check's read is held");
        csr.set_release_within(Duration::from_millis(300));
    };
    let (r, ()) = tokio::join!(tokio::time::timeout(Duration::from_secs(10), post_csr(&a)), stalls);
    let r = r.expect("answered while the read is held").unwrap();
    retried_in_time(&r, asked);
    stalled.resume.notify_one();
    assert_eq!(csr.remaining(&a.id, ia), 1, "nothing admitted");

    // Once the body is in (the registry vouched for the key as the request arrived).
    followed(&c).await;
    csr.set_release_within(CSR_RELEASE_WITHIN);
    let body = csr_body("lan-dot").to_string().into_bytes();
    let (head, rest) = body.split_at(body.len() / 2);
    let read = csr.notify_body_read();
    let post = partial_post(&a, "/v1/csr", "Content-Type: application/json\r\n", &body, head.len()).await;
    body_read(&read).await;
    hub.mark_registry_stale();
    let stalled = csr.pause_at(RowRead);
    let stalls = async {
        tokio::time::timeout(Duration::from_secs(10), stalled.reached.notified())
            .await
            .expect("the pin check's read after the body is held");
        csr.set_release_within(Duration::from_millis(300));
    };
    let (r, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(10), finish_post(post, rest)),
        stalls
    );
    asked_to_retry(&r.expect("answered while the read is held"));
    stalled.resume.notify_one();
    assert_eq!(csr.remaining(&a.id, ia), 1, "nothing admitted");

    followed(&c).await;
    hub.hold_registry_retry(false);
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_release_deadline_counts_a_csrs_wait_at_its_pin_check() {
    // #132: a CSR's pin check reads core.db (the registry doesn't vouch for its key) for a while
    // before the handler begins. The budget counts from the request's arrival, not from the
    // handler: as the writer decides, the budget is set to one that has ended counted from the
    // arrival, though not from the handler's start. Nothing is released, the edge is asked to
    // retry, and the unit is given back. The CSR sees the writer's decision only once it is made.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::{ReleaseQueued, RowRead};
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let hub = &c.state.edges.hub;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    hub.hold_registry_retry(true);
    hub.mark_registry_stale();
    let pin = csr.pause_at(RowRead);
    let queued = csr.pause_at(ReleaseQueued);
    let held_for = Duration::from_millis(400);
    let reads = csr.release_reads();
    let asked = tokio::time::Instant::now();
    let waits = async {
        tokio::time::timeout(Duration::from_secs(10), pin.reached.notified())
            .await
            .expect("the pin check reads the row");
        // The request arrived before this; the handler begins after `resumed`.
        tokio::time::sleep(held_for).await;
        let resumed = tokio::time::Instant::now();
        // As the writer decides: ended `held_for` / 2 ago counted from the arrival, `held_for` / 2
        // to go counted from the handler's start.
        let budget = c.state.edges.csr.clone();
        csr.on_release_read(move || budget.set_release_within(resumed.elapsed() + held_for / 2));
        pin.resume.notify_one();
        tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
            .await
            .expect("the release check is queued on the writer");
        // Everything queued so far has run: the check has decided.
        c.state
            .db
            .write(|_| Ok::<_, anyhow::Error>(()))
            .await
            .unwrap();
        queued.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(&a), waits);
    let r = r.unwrap();
    retried_in_time(&r, asked);
    assert_eq!(csr.release_reads(), reads + 1, "decided by the writer");
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    followed(&c).await;
    hub.hold_registry_retry(false);
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_budget_ends_before_its_admission_is_asked_to_retry_and_takes_nothing() {
    // #132: the edge's wait for an answer includes sending the body, so a body still arriving
    // when the release budget ends is asked to retry (503, Retry-After), not timed out later; and
    // a CSR whose budget has ended by its admission, or while it waits for the allowance's lock,
    // takes nothing from the allowance (nothing given back either).
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::BeforeAdmission;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    let ia = incarnation(&c, &a.id, &a.fingerprint);

    // A body cut off halfway: answered once the budget ends.
    let body = csr_body("lan-dot").to_string().into_bytes();
    let read = csr.notify_body_read();
    let post = partial_post(&a, "/v1/csr", "Content-Type: application/json\r\n", &body, body.len() / 2).await;
    body_read(&read).await;
    csr.set_release_within(Duration::from_millis(300));
    let r = tokio::time::timeout(Duration::from_secs(10), finish_post(post, b""))
        .await
        .expect("answered while the body is still due");
    assert!(r.starts_with("HTTP/1.1 503"), "{r:?}");
    assert!(r.to_ascii_lowercase().contains("\r\nretry-after: 5\r\n"), "{r:?}");
    assert!(r.contains("couldn't answer in time"), "{r:?}");
    assert_eq!(csr.remaining(&a.id, ia), per - 1, "nothing taken");

    // Ended by the admission.
    csr.set_release_within(CSR_RELEASE_WITHIN);
    let held = csr.pause_at(BeforeAdmission);
    let ended = async {
        tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
            .await
            .expect("the CSR reaches its admission");
        csr.set_release_within(Duration::ZERO);
        held.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(&a), ended);
    let r = r.unwrap();
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    assert_eq!(csr.remaining(&a.id, ia), per - 1, "nothing taken");
    assert_eq!(csr.given_back(&a.id), 0, "nor given back");

    // Ended while it waited for the allowance's lock: checked again under it.
    csr.set_release_within(CSR_RELEASE_WITHIN);
    let budget = c.state.edges.csr.clone();
    csr.on_admission(move || budget.set_release_within(Duration::ZERO));
    let r = post_csr(&a).await.unwrap();
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    assert_eq!(csr.remaining(&a.id, ia), per - 1, "nothing taken");
    assert_eq!(csr.given_back(&a.id), 0, "nor given back");
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_signing_outlasts_its_deadline_gives_its_unit_back_only_once_signed() {
    // #132: the signing of a CSR's last allowance runs past its release deadline. The edge is
    // asked to retry in time, and nothing is released; the unit stays with the signing, which
    // still holds a blocking thread, and is given back once it ends.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    let (began, go) = csr.hold_signing();
    let asked = tokio::time::Instant::now();
    let signing = async {
        tokio::time::timeout(Duration::from_secs(10), began.notified())
            .await
            .expect("the CSR is being signed");
        csr.set_release_within(Duration::from_millis(300));
    };
    let (r, ()) = tokio::join!(post_csr(&a), signing);
    let r = r.unwrap();
    retried_in_time(&r, asked);
    assert_eq!(csr.remaining(&a.id, ia), 0, "still with the signing");
    go.send(()).unwrap();
    let back = tokio::time::timeout(Duration::from_secs(10), async {
        while csr.remaining(&a.id, ia) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(back.is_ok(), "given back once signed");
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn hellos_from_a_replaced_key_spend_none_of_the_edges_tokens() {
    // README §2 Bounded, api.md §1 (CC6): an edge's hello tokens are taken only by hellos from
    // its registered key, so sessions of an old key that upgraded before the key change can't
    // lock the edge's new key out.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let burst = picket_core::edges::hub::HELLO_BURST as usize;
    let mut waiting = Vec::new();
    for _ in 0..burst {
        waiting.push(a.connect().await);
    }
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    for (i, ws) in waiting.iter_mut().enumerate() {
        send(ws, json!({"type": "hello", "data": hello(&format!("old{i}"))})).await;
        assert!(common::edge::recv_type(ws, "welcome").await.is_none());
    }
    drop(waiting);
    let mut ws = new.connect().await;
    send(&mut ws, json!({"type": "hello", "data": hello("b1")})).await;
    assert!(
        common::edge::recv_type(&mut ws, "welcome").await.is_some(),
        "the new key gets its session"
    );
}

/// Sends a hello on each of `edge`'s waiting sessions at once; each is closed for its key (1008),
/// none for the rate (1013).
async fn refused_for_the_key(edge: &FakeEdge, waiting: &mut [common::edge::Ws]) {
    for (i, ws) in waiting.iter_mut().enumerate() {
        send(ws, json!({"type": "hello", "data": hello(&format!("{}-{i}", edge.id))})).await;
    }
    for ws in waiting.iter_mut() {
        assert_eq!(common::edge::close_code(ws).await, Some(1008), "closed for the key");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_change_takes_effect_with_its_commit() {
    // #102: the key registry refreshes on the writer with the commit, so a replaced key, or a
    // deleted edge's, is refused from the moment the change commits. Its hellos, all sent at
    // once, are each closed for the key (1008), never for the rate (1013): none registers or
    // spends the edge's tokens on a registry the change hasn't reached, and the new key gets its
    // session.
    let c = common::start_core(plain()).await;
    let hub = &c.state.edges.hub;
    let burst = picket_core::edges::hub::HELLO_BURST as usize;

    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut waiting = Vec::new();
    for _ in 0..burst {
        waiting.push(a.connect().await);
    }
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    assert!(
        !hub.pins(&a.id, &a.fingerprint),
        "the old key is refused as soon as the change commits"
    );
    assert!(hub.pins(&a.id, &new.fingerprint));
    refused_for_the_key(&a, &mut waiting).await;
    assert_eq!(hub.hellos_refused(), 0, "refused for the key, never for the rate");
    let mut ws = new.connect().await;
    send(&mut ws, json!({"type": "hello", "data": hello("b1")})).await;
    assert!(
        common::edge::recv_type(&mut ws, "welcome").await.is_some(),
        "the new key gets its session"
    );

    let d = FakeEdge::registered(&c, "edge-d").await;
    let mut waiting = Vec::new();
    for _ in 0..burst {
        waiting.push(d.connect().await);
    }
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(d.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    assert!(
        !hub.pins(&d.id, &d.fingerprint),
        "a deleted edge's key is refused as soon as the deletion commits"
    );
    refused_for_the_key(&d, &mut waiting).await;
    assert_eq!(hub.hellos_refused(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_registry_asks_the_database() {
    // #102: when a commit's refresh fails, the registry may still pin a replaced key. Marked
    // stale, it vouches for nothing: the old key's hellos are closed for the key (1008) before
    // they take a token, the new key and another edge get their sessions, confirmed by the
    // database.
    let c = common::start_core(plain()).await;
    let hub = &c.state.edges.hub;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    let mut waiting = Vec::new();
    for _ in 0..picket_core::edges::hub::HELLO_BURST as usize {
        waiting.push(a.connect().await);
    }
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    // The watch has handled the change, so nothing refreshes the registry below.
    let committed = *c.state.config.subscribe().borrow();
    let mut seen = c.state.edges.config_seen.subscribe();
    tokio::time::timeout(Duration::from_secs(10), seen.wait_for(|g| *g >= committed))
        .await
        .expect("the edge watch handles the key change")
        .unwrap();
    // The registry as a failed refresh leaves it: the old key still pinned, marked stale.
    hub.note_registered(
        &picket_core::edges::hub::Registered {
            id: a.id.clone(),
            name: "edge-a".into(),
            fingerprint: a.fingerprint.clone(),
        },
        &hub.registry_generation(),
    );
    hub.mark_registry_stale();
    assert!(hub.pins(&a.id, &a.fingerprint) && hub.registry_stale());
    refused_for_the_key(&a, &mut waiting).await;
    assert_eq!(hub.hellos_refused(), 0, "refused for the key, never for the rate");
    for (edge, boot) in [(&new, "n1"), (&b, "b1")] {
        let mut ws = edge.connect().await;
        send(&mut ws, json!({"type": "hello", "data": hello(boot)})).await;
        assert!(
            common::edge::recv_type(&mut ws, "welcome").await.is_some(),
            "{boot}: confirmed by the database"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_heartbeat_interval_runs_from_arrival_not_from_a_late_commit() {
    // README §2 Bounded, api.md §3 (CC7): a heartbeat is stored when the interval has passed
    // since the last stored one arrived, however long the writer took to commit it.
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::from_secs(1));
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let (release, rx) = std::sync::mpsc::channel::<()>();
    let db = c.state.db.clone();
    let held = tokio::spawn(async move {
        db.write(move |_| {
            #[expect(clippy::let_underscore_must_use, reason = "test wait bounded by timeout; timeout expiry is expected")]
            let _ = rx.recv_timeout(Duration::from_secs(30));
            Ok::<_, anyhow::Error>(())
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = Timestamp::now();
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", t0, 1000, 1)}),
    )
    .await;
    // The writer commits the first heartbeat 1.8 s after it arrived …
    tokio::time::sleep(Duration::from_millis(1800)).await;
    release.send(()).unwrap();
    held.await.unwrap().unwrap();
    // … and the second arrives 2 s after the first: the interval (1 s) has passed.
    tokio::time::sleep(Duration::from_millis(200)).await;
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", t0 + jiff::SignedDuration::from_secs(2), 3000, 2)}),
    )
    .await;
    assert!(
        eventually(|| async {
            c.state
                .edges
                .hub
                .live(&a.id)
                .heartbeat
                .is_some_and(|h| h.up_ms == 3000)
        })
        .await
    );
    let stored: Option<String> = q1(
        &c,
        "SELECT heartbeat_json FROM edge_status WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    let stored: Value = serde_json::from_str(&stored.unwrap()).unwrap();
    assert_eq!(stored["up_ms"], 3000, "the second heartbeat was stored");
}

/// Issue 79: an allow is history, never an alert. Each allow record updates its `temp_allows`
/// row (created, re-timed, revoked, expired; a repeated or older delivery changes nothing), and
/// no record raises an alert, makes an evidence rule or copies traffic, before or after it. The
/// setting that turned alerts on is gone.
#[tokio::test(flavor = "multi_thread")]
async fn allows_are_history_never_alerts() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (_ws, _) = a.session(hello("b1")).await;
    let now = Timestamp::now();
    let t = |s: i64| ts(now - jiff::SignedDuration::from_secs(60 - s));
    let exp = ts(now + jiff::SignedDuration::from_hours(1));
    let allow = |seq: u64, action: &str, id: &str, device: Option<&str>, kind: &str, target: &str| {
        let mut r = json!({"t": "allow", "ts": t(seq as i64), "boot": "b1", "seq": seq, "action": action,
                           "allow_id": id, "source_addr": "192.168.1.140", "kind": kind, "target": target,
                           "expires_at": exp, "via": "extension"});
        if let Some(d) = device {
            r["device"] = json!(d);
        }
        r
    };
    let q = |seq: u64, qname: &str, decision: &str| {
        let mut r = query("b1", seq, &t(seq as i64), qname, None);
        r["source_addr"] = json!("192.168.1.140");
        r["device"] = json!("emma-tablet");
        r["answers"] = json!(["192.0.2.1"]);
        r["decision"] = json!(decision);
        r
    };
    assert_eq!(a.post_logs(&[q(1, "cdn.example.org", "block")]).await.status(), 200);
    assert_eq!(
        a.post_logs(&[
            allow(2, "created", "a-1", Some("emma-tablet"), "dns", "cdn.example.org"),
            allow(3, "created", "a-2", None, "ip", "198.51.100.9"),
            q(4, "www.example.org", "allow"),
        ])
        .await
        .status(),
        200
    );
    let row = |id: &str| {
        q1::<String>(
            &c,
            "SELECT json_array(created_at, updated_at, ended_at, expires_at, kind, target, coalesce(device, '')) FROM temp_allows WHERE allow_id = ?1",
            vec![id.to_string()],
        )
    };
    let created: Value = serde_json::from_str(&row("a-1").await.unwrap()).unwrap();
    assert_eq!(
        created,
        json!([t(2), t(2), null, exp, "dns", "cdn.example.org", "emma-tablet"])
    );
    // A re-time, a revoke, a repeated creation and an expiry: the rows follow, nothing else.
    a.post_logs(&[
        allow(5, "changed", "a-1", Some("emma-tablet"), "dns", "cdn.example.org"),
        allow(6, "revoked", "a-1", Some("emma-tablet"), "dns", "cdn.example.org"),
        allow(2, "created", "a-1", Some("emma-tablet"), "dns", "cdn.example.org"),
        allow(7, "expired", "a-2", None, "ip", "198.51.100.9"),
        q(8, "example.org", "allow"),
    ])
    .await;
    let ended: Value = serde_json::from_str(&row("a-1").await.unwrap()).unwrap();
    assert_eq!((&ended[0], &ended[1], &ended[2]), (&json!(t(2)), &json!(t(6)), &json!(t(6))));
    let ip: Value = serde_json::from_str(&row("a-2").await.unwrap()).unwrap();
    assert_eq!(ip[2], json!(t(7)));
    for sql in [
        "SELECT count(*) FROM alerts WHERE type = 'security'",
        "SELECT count(*) FROM alert_evidence_rules",
        "SELECT count(*) FROM alert_evidence",
    ] {
        assert_eq!(q1::<i64>(&c, sql, vec![]).await, Some(0), "{sql}");
    }
    // No switch brings the alert back.
    assert!(
        c.state
            .config
            .patch_settings(json!({"alerts": {"temporary_allow": true}}), Actor::cli())
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_version_refusals_raise_one_alert_per_device_and_resolve_after_a_quiet_day() {
    // api.md §5 `tls_version_refused` → core.md §9-style `edge_tls_version_refused`.
    use picket_core::alerts::{AlertState, AlertType, Severity};
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let ev = |seq: u64, device: Value, client: &str, listener: &str, transport: &str, refused: u64| {
        json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": seq, "kind": "tls_version_refused",
               "listener": listener, "transport": transport, "source_addr": client, "device": device,
               "sni": "dns.home.arpa", "offered": "tls12", "refused": refused})
    };
    let batch = [
        ev(1, json!("old-printer"), "192.168.1.50", "lan-dot", "dot", 1),
        // The same device from another address and listener: the same alert, its latest details.
        ev(2, json!("old-printer"), "192.168.1.51", "lan-doh", "doh", 3),
        // A device with no name and no MAC: keyed on its address.
        ev(3, Value::Null, "::ffff:192.168.1.60", "lan-dot", "dot", 1),
    ];
    assert_eq!(a.post_logs(&batch).await.status(), 200);
    let key = format!("edge_tls_version_refused:{}:old-printer", a.id);
    let alert = c.state.alerts.get_by_key(&key).await.unwrap().expect("raised");
    assert_eq!(
        (alert.alert_type, alert.severity, alert.state),
        (AlertType::Operational, Severity::Warning, AlertState::Open)
    );
    assert_eq!(alert.count, 4, "the handshakes the records stand for");
    assert_eq!(alert.edge.as_deref(), Some(a.id.as_str()));
    assert_eq!(
        alert.details,
        json!({"edge": a.id, "device": "old-printer", "mac": null, "source_addr": "192.168.1.51", "listener": "lan-doh",
               "transport": "doh", "sni": "dns.home.arpa", "offered": "tls12"})
    );
    assert!(
        alert.title.contains("old-printer offers no TLS 1.3"),
        "{}",
        alert.title
    );
    let by_addr = format!("edge_tls_version_refused:{}:192.168.1.60", a.id);
    let other = c
        .state
        .alerts
        .get_by_key(&by_addr)
        .await
        .unwrap()
        .expect("raised");
    assert_eq!(other.details["device"], Value::Null);
    assert_eq!(other.count, 1);
    // Each record is on the edge's page; a resent one changes nothing.
    assert_eq!(a.post_logs(&batch[..1]).await.status(), 200);
    let stored: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_events WHERE edge_id = ?1 AND kind = 'tls_version_refused'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(stored, Some(3));
    assert_eq!(c.state.alerts.get_by_key(&key).await.unwrap().unwrap().count, 4);
    // A day without a new refusal resolves it; the other alert, refused just now, stays open.
    let k = key.clone();
    c.state
        .db
        .write(move |conn| {
            let old = ts(Timestamp::now() - jiff::SignedDuration::from_hours(25));
            conn.execute(
                "UPDATE alerts SET last_seen = ?2 WHERE dedupe_key = ?1",
                rusqlite::params![k, old],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &key).await);
    assert!(alert_open(&c, &by_addr).await);
    // The device trying again reopens it.
    let again = ev(4, json!("old-printer"), "192.168.1.51", "lan-dot", "dot", 2);
    assert_eq!(a.post_logs(&[again]).await.status(), 200);
    let reopened = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!((reopened.state, reopened.count), (AlertState::Open, 6));
}

/// A `tls_version_refused` event record.
fn tls_refused(seq: u64, fields: Value) -> Value {
    let mut e = json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": seq, "kind": "tls_version_refused",
                       "listener": "lan-dot", "transport": "dot", "source_addr": "192.168.1.50", "device": null,
                       "sni": "dns.home.arpa", "offered": "tls12", "refused": 1});
    e.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    e
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tls_refusal_title_claims_only_what_the_client_lacked() {
    // Review of edge wire pass 2: a hello without signature algorithms is refused before rustls
    // looks at its versions (it may offer TLS 1.3 with only a PSK), so its title claims no
    // version, and a reason core doesn't know, or none, claims nothing (decision record 0090).
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let cases = [
        ("192.168.1.51", json!("tls11_or_older"), "192.168.1.51 offers no TLS 1.3, so listener lan-dot refuses it"),
        ("192.168.1.52", json!("no_tls13"), "192.168.1.52 offers no TLS 1.3, so listener lan-dot refuses it"),
        (
            "192.168.1.53",
            json!("no_signature_algorithms"),
            "192.168.1.53 sends no TLS signature algorithms, so listener lan-dot refuses its handshake",
        ),
        ("192.168.1.54", json!("a_later_reason"), "listener lan-dot refuses the TLS handshake of 192.168.1.54"),
        ("192.168.1.55", Value::Null, "listener lan-dot refuses the TLS handshake of 192.168.1.55"),
    ];
    let batch: Vec<Value> = (1..)
        .zip(&cases)
        .map(|(seq, (client, offered, _))| {
            tls_refused(seq, json!({"source_addr": client, "offered": offered, "sni": null}))
        })
        .collect();
    assert_eq!(a.post_logs(&batch).await.status(), 200);
    for (client, offered, title) in cases {
        let key = format!("edge_tls_version_refused:{}:{client}", a.id);
        let alert = c
            .state
            .alerts
            .get_by_key(&key)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{key}"));
        assert_eq!(alert.title, format!("Edge edge-a: {title}"), "{offered}");
        assert_eq!(alert.details["offered"], offered);
        assert_eq!(alert.details["sni"], Value::Null);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_refusal_alerts_group_by_mac_then_name_and_keep_unicode_names() {
    // Review r10 U5: devices behind one client name are told apart by their MACs; T4: a name of
    // 128 characters (config's limit) in any script keeps its grouping.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let name = "子供のタブレット".repeat(6); // 48 characters, 144 bytes
    let batch = [
        tls_refused(
            1,
            json!({"device": "kids", "mac": "02:00:00:00:00:01", "source_addr": "192.168.1.51"}),
        ),
        tls_refused(
            2,
            json!({"device": "kids", "mac": "02:00:00:00:00:02", "source_addr": "192.168.1.52"}),
        ),
        tls_refused(3, json!({"device": name, "source_addr": "192.168.1.60"})),
        tls_refused(4, json!({"device": name, "source_addr": "fd00::60"})),
    ];
    assert_eq!(a.post_logs(&batch).await.status(), 200);
    for mac in ["02:00:00:00:00:01", "02:00:00:00:00:02"] {
        let key = format!("edge_tls_version_refused:{}:{mac}", a.id);
        let alert = c
            .state
            .alerts
            .get_by_key(&key)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{key}"));
        assert_eq!(
            (alert.details["mac"].as_str(), alert.details["device"].as_str()),
            (Some(mac), Some("kids"))
        );
        assert_eq!(alert.count, 1);
    }
    let key = format!("edge_tls_version_refused:{}:{name}", a.id);
    let alert = c
        .state
        .alerts
        .get_by_key(&key)
        .await
        .unwrap()
        .expect("keyed on the name");
    assert_eq!(alert.count, 2, "its IPv4 and IPv6 refusals are one device");
}

#[tokio::test(flavor = "multi_thread")]
async fn unlogged_tls_refusals_are_counted() {
    // Review r10 T3/U2: refusals the edge's full table couldn't attribute reach a core counter.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let batch = [
        tls_refused(1, json!({"unlogged": 5})),
        tls_refused(2, json!({"unlogged": 2, "source_addr": "192.168.1.9"})),
    ];
    assert_eq!(a.post_logs(&batch).await.status(), 200);
    let total: f64 = c
        .state
        .metrics
        .counters
        .totals()
        .into_iter()
        .filter(|((n, l), _)| n == "tls_refused_unlogged" && l.get("edge") == Some(&a.id))
        .map(|(_, v)| v)
        .sum();
    assert_eq!(total, 7.0);
}

#[tokio::test(flavor = "multi_thread")]
async fn unlogged_tls_refusals_from_a_clean_stop_are_counted_without_an_alert() {
    // Issue #130: on a clean stop the edge reports refusals no record carried (no pending pair
    // to attach them to) as a `tls_refusals_unlogged` event: counted, attributed to no device.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let ev = json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": 1,
                    "kind": "tls_refusals_unlogged", "unlogged": 4});
    assert_eq!(a.post_logs(&[ev]).await.status(), 200);
    let total: f64 = c
        .state
        .metrics
        .counters
        .totals()
        .into_iter()
        .filter(|((n, l), _)| n == "tls_refused_unlogged" && l.get("edge") == Some(&a.id))
        .map(|(_, v)| v)
        .sum();
    assert_eq!(total, 4.0);
    let raised: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM alerts WHERE kind = 'edge_tls_version_refused' AND edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(raised, Some(0), "no device, no alert");
    let stored: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_events WHERE edge_id = ?1 AND kind = 'tls_refusals_unlogged'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(stored, Some(1), "on the edge's page");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_edges_tls_refusal_alerts_resolve_and_keep_their_history() {
    // Issue #130: the 24 h quiet rule runs over configured edges, so a deleted edge's
    // `edge_tls_version_refused` alerts are resolved by the deleted-edge sweep instead, per
    // device, keeping their history and severity; a live edge's alert keeps the quiet rule.
    use picket_core::alerts::{AlertState, Severity};
    let c = common::start_core(plain()).await;
    let gone = FakeEdge::registered(&c, "gone").await;
    let kept = FakeEdge::registered(&c, "kept").await;
    let devices = [
        json!({"mac": "02:00:00:00:00:01", "source_addr": "192.168.1.51"}),
        json!({"device": "old-printer", "source_addr": "192.168.1.52"}),
    ];
    for (seq, d) in (1u64..).zip(&devices) {
        assert_eq!(gone.post_logs(&[tls_refused(seq, d.clone())]).await.status(), 200);
    }
    assert_eq!(kept.post_logs(&[tls_refused(1, devices[1].clone())]).await.status(), 200);
    let gone_keys = [
        format!("edge_tls_version_refused:{}:02:00:00:00:00:01", gone.id),
        format!("edge_tls_version_refused:{}:old-printer", gone.id),
    ];
    let kept_key = format!("edge_tls_version_refused:{}:old-printer", kept.id);
    for key in gone_keys.iter().chain([&kept_key]) {
        assert!(alert_open(&c, key).await, "{key}");
    }
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(gone.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    for key in &gone_keys {
        let al = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
        assert_eq!((al.state, al.severity), (AlertState::Resolved, Severity::Warning), "{key}");
        assert_eq!(al.edge.as_deref(), Some(gone.id.as_str()), "{key}");
        let (_, history, _) = c.state.alerts.get(al.id).await.unwrap();
        let changes: Vec<&str> = history.iter().map(|h| h.change.as_str()).collect();
        assert_eq!(changes, ["raised", "resolved"], "{key}");
        assert_eq!(history[1].detail, Some(json!({"edge_deleted": true})), "{key}");
    }
    // The live edge's alert, refused just now, stays open until a quiet day has passed.
    assert!(alert_open(&c, &kept_key).await);
    let k = kept_key.clone();
    c.state
        .db
        .write(move |conn| {
            let old = ts(Timestamp::now() - jiff::SignedDuration::from_hours(25));
            conn.execute(
                "UPDATE alerts SET last_seen = ?2 WHERE dedupe_key = ?1",
                rusqlite::params![k, old],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let al = c.state.alerts.get_by_key(&kept_key).await.unwrap().unwrap();
    assert_eq!(al.state, AlertState::Resolved);
    let (_, history, _) = c.state.alerts.get(al.id).await.unwrap();
    assert_eq!(
        history.last().unwrap().detail,
        Some(json!({"by": "24 h without a refused handshake"}))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn hourly_tls_refusals_never_crowd_other_events_off_the_edge_page() {
    // Review r10 U4: the edge page shows 72 h of events (core.md §9); refusal events, up to one
    // per listener and client an hour, take only a capped part of it.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_hours(10);
    let mut batch =
        vec![json!({"t": "event", "ts": ts(t0), "boot": "b1", "seq": 1, "kind": "panic", "task": "x"})];
    for i in 0..80u64 {
        let mut e = tls_refused(2 + i, json!({"source_addr": format!("192.168.1.{}", 10 + i)}));
        e["ts"] = json!(ts(t0 + jiff::SignedDuration::from_mins(i as i64)));
        batch.push(e);
    }
    assert_eq!(a.post_logs(&batch).await.status(), 200);
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert!(
        v.events.iter().any(|e| e.kind == "panic"),
        "{:?}",
        v.events.iter().map(|e| &e.kind).collect::<Vec<_>>()
    );
    let refusals = v
        .events
        .iter()
        .filter(|e| e.kind == "tls_version_refused")
        .count();
    assert!(refusals > 0 && refusals <= 20, "{refusals}");
    assert!(v.events.windows(2).all(|w| w[0].at >= w[1].at), "newest first");
}

// #71: log batches across a config restore ----------------------------------------------------

/// Decodes JSON lines into a batch as the ingest would.
pub(crate) fn batch_of(lines: &[Value]) -> picket_core::logs::decode::Batch {
    let now = Timestamp::now();
    let ctx = picket_core::logs::decode::Context {
        now,
        oldest: now - jiff::SignedDuration::from_hours(72),
    };
    let text = lines.iter().map(Value::to_string).collect::<Vec<_>>().join("\n");
    picket_core::logs::decode::decode_lines(text.as_bytes(), &ctx, &picket_core::logs::decode::LIMITS).unwrap()
}

async fn events_of(c: &common::Core, edge: &str) -> i64 {
    q1::<i64>(c, "SELECT count(*) FROM edge_events WHERE edge_id = ?1", vec![edge.to_string()])
        .await
        .unwrap()
}

/// `q` records in every partition.
async fn stored_queries(c: &common::Core) -> i64 {
    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    tokio::task::spawn_blocking(move || {
        let mut n = 0;
        for (hour, _) in store.list().unwrap() {
            if let Some(p) = store.open(&hour, false).unwrap() {
                n += p
                    .conn
                    .query_row("SELECT count(*) FROM events WHERE edge_id <> ''", [], |r| r.get::<_, i64>(0))
                    .unwrap();
            }
        }
        n
    })
    .await
    .unwrap()
}

fn delivery_batch(at: Timestamp) -> Vec<Value> {
    let stamp = ts(at);
    let mut q = query("delivery-boot", 1, &stamp, "trace.example", None);
    q["us"]["trace"] = json!({ "spans": [], "truncated": false });
    let delivery = json!({
        "t": "delivery", "boot": "delivery-boot", "ts": stamp, "seq": 2, "query_seq": 1,
        "delivery": { "start_us": 42, "end_us": 45, "outcome": "sent" }
    });
    vec![q, delivery]
}

#[tokio::test(flavor = "multi_thread")]
async fn delivery_batches_bound_historical_partition_work() {
    let c = common::start_core(plain()).await;
    let edge = FakeEdge::registered(&c, "edge-a").await;
    let now = Timestamp::now() - jiff::SignedDuration::from_mins(2);
    let mut lines = Vec::new();
    for hour in 0..7 {
        let mut record = delivery_batch(now - jiff::SignedDuration::from_hours(hour)).pop().unwrap();
        record["seq"] = json!(hour + 2);
        lines.push(record);
    }
    let report = c.state.logs.store_batch(&c.state, &edge.id, &edge.fingerprint, batch_of(&lines)).await.unwrap();
    assert_eq!(report.ack.seq, 8);
    assert_eq!(report.dropped.get("store_failed"), Some(&3));
    c.state.logs.drain_deliveries().await.unwrap();
    assert_eq!(stored_queries(&c).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn delivery_update_failure_acks_the_mixed_batch_and_admits_the_next_event() {
    let c = common::start_core(plain()).await;
    let edge = FakeEdge::registered(&c, "edge-a").await;
    let at = Timestamp::now() - jiff::SignedDuration::from_mins(2);
    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    let hour = picket_core::logs::partition::hour_start(&at);
    let p = store.open(&hour, true).unwrap().unwrap();
    p.conn
        .execute_batch(
            "CREATE TRIGGER fail_delivery BEFORE UPDATE OF trace_json ON events
             BEGIN SELECT RAISE(ABORT, 'delivery storage unavailable'); END;",
        )
        .unwrap();
    let lines = delivery_batch(at);
    let report = c
        .state
        .logs
        .store_batch(&c.state, &edge.id, &edge.fingerprint, batch_of(&lines))
        .await
        .unwrap();
    assert_eq!(report.ack.seq, 2);
    assert_eq!(report.stored, 1);
    c.state.logs.drain_deliveries().await.unwrap();
    assert!(c.state.metrics.counters.totals().iter().any(|((name, labels), count)| {
        name == "log_dropped" && labels.get("reason").is_some_and(|s| s == "store_failed") && *count == 1.0
    }));
    let late = json!({
        "t": "event", "ts": ts(at), "boot": "delivery-boot", "seq": 3, "kind": "panic", "task": "test"
    });
    assert_eq!(edge.post_logs(&[late]).await.status(), 200);
    assert_eq!(events_of(&c, &edge.id).await, 1);
    assert!(
        p.conn
            .prepare("SELECT 1 FROM events WHERE seq=1 AND json_valid(trace_json) AND json_type(trace_json,'$.delivery') IS NULL")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn key_replacement_before_delivery_commit_leaves_the_trace_untouched() {
    let c = common::start_core(plain()).await;
    let edge = FakeEdge::registered(&c, "edge-a").await;
    let at = Timestamp::now() - jiff::SignedDuration::from_mins(2);
    let lines = delivery_batch(at);
    assert_eq!(edge.post_logs(&lines[..1]).await.status(), 200);
    // Hold the partition writer. The marker must be acknowledged while it is still held.
    let (reached, waiting) = tokio::sync::oneshot::channel();
    let (resume, gate) = std::sync::mpsc::channel::<()>();
    let writer = c.state.logs.writer().clone();
    let hour = picket_core::logs::partition::hour_start(&at);
    let hold = tokio::spawn(async move {
        writer.with_partition(hour, move |_| {
            reached.send(()).unwrap();
            gate.recv()?;
            Ok(())
        }).await.unwrap()
    });
    waiting.await.unwrap();
    let ack = tokio::time::timeout(std::time::Duration::from_secs(10), edge.post_logs(&lines[1..])).await.unwrap();
    assert_eq!(ack.status(), 200);
    let id = edge.id.clone();
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE edges SET key_sha256=?1 WHERE id=?2",
                rusqlite::params!["f".repeat(64), id],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    resume.send(()).unwrap();
    hold.await.unwrap();
    c.state.logs.drain_deliveries().await.unwrap();
    assert_eq!(edge.post_logs(&lines[1..]).await.status(), 403);
    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    let p = store
        .open(&picket_core::logs::partition::hour_start(&at), false)
        .unwrap()
        .unwrap();
    assert!(
        p.conn
            .prepare("SELECT 1 FROM events WHERE seq=1 AND json_valid(trace_json) AND json_type(trace_json,'$.delivery') IS NULL")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

/// #69: an edge refusing to run with a helper of another protocol logs `helper_protocol_mismatch`
/// and exits before any session; the record reaches core later from the spool, under a boot core
/// never heard a hello from. Core keeps it and the edge page shows it with its fields.
#[tokio::test(flavor = "multi_thread")]
async fn a_spooled_helper_protocol_mismatch_is_stored_and_shown() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let t = ts(Timestamp::now() - jiff::SignedDuration::from_mins(20));
    let ev = json!({"t": "event", "ts": t, "boot": "refused-1", "seq": 1,
        "kind": picket_api::logs::event_kind::HELPER_PROTOCOL_MISMATCH,
        "helper_proto": 3, "edge_proto": 2, "helper_version": "9.9.9", "connection": "fast"});
    let r = a.post_logs(std::slice::from_ref(&ev)).await;
    assert_eq!(r.status(), 200);
    // A redelivery (a drain whose ack was lost) stores nothing new.
    assert_eq!(a.post_logs(&[ev]).await.status(), 200);
    let n: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_events WHERE edge_id = ?1 AND kind = 'helper_protocol_mismatch'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(n, Some(1));
    let view = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    let e = view
        .events
        .iter()
        .find(|e| e.kind == "helper_protocol_mismatch")
        .expect("on the edge page");
    assert_eq!(e.detail["helper_proto"], 3);
    assert_eq!(e.detail["edge_proto"], 2);
    assert_eq!(e.detail["helper_version"], "9.9.9");
    assert_eq!(e.detail["connection"], "fast");
}
