//! Log ingest (api.md §5; core.md §6): dedupe, answers stored by id and acks after commit, records
//! core can't store, bounded bodies and batches, edge clocks ahead, allows as history, delivery
//! batches and spooled helper records.

use super::*;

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
                    rusqlite::params![edge, format!("pre-{i}"), picket_core::clock::host_now_ts()],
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

/// An allow last changed at a date ahead takes a later change: it isn't an older one.
#[tokio::test(flavor = "multi_thread")]
async fn an_allow_changed_at_a_date_ahead_takes_the_next_change() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let put = |db: &mut rusqlite::Connection| {
        let sql = "INSERT INTO temp_allows(edge_id, allow_id, target, updated_at)
                   SELECT id, 'a1', 'old.example', '2099-01-01T00:00:00.000000Z' FROM edges";
        Ok::<_, anyhow::Error>(db.execute(sql, [])?)
    };
    assert_eq!(c.state.db.write(put).await.unwrap(), 1);
    let at = ts(picket_core::clock::host_now());
    let changed = json!({"t": "allow", "ts": at, "boot": "b1", "seq": 1, "action": "changed", "allow_id": "a1",
        "source_addr": "192.0.2.140", "kind": "dns", "target": "new.example", "via": "extension"});
    assert_eq!(a.post_logs(&[changed]).await.status(), 200);
    let target: Option<String> = q1(
        &c,
        "SELECT target FROM temp_allows WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(target.as_deref(), Some("new.example"));
}

#[tokio::test(flavor = "multi_thread")]
async fn ended_temporary_allows_do_not_block_active_replacements() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let cap = picket_core::logs::ingest::MAX_TEMP_ALLOWS_PER_EDGE;
    let edge = a.id.clone();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            let t = picket_core::clock::host_now_ts();
            for i in 0..cap {
                tx.execute(
                    "INSERT INTO temp_allows(edge_id, allow_id, created_at, ended_at, updated_at)
                     VALUES (?1, ?2, ?3, ?3, ?3)",
                    rusqlite::params![edge, format!("ended-{i}"), t],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let now = Timestamp::now();
    let created = json!({
        "t": "allow", "ts": ts(now), "boot": "b1", "seq": 1, "action": "created",
        "allow_id": "active-1", "source_addr": "192.168.1.140",
        "kind": "ip", "target": "100.100.100.100", "via": "extension"
    });
    let revoked = json!({
        "t": "allow", "ts": ts(now + jiff::SignedDuration::from_secs(1)), "boot": "b1", "seq": 2,
        "action": "revoked", "allow_id": "active-1", "source_addr": "192.168.1.140",
        "kind": "ip", "target": "100.100.100.100", "via": "extension"
    });
    let replacement = json!({
        "t": "allow", "ts": ts(now + jiff::SignedDuration::from_secs(2)), "boot": "b1", "seq": 3,
        "action": "created", "allow_id": "active-2", "source_addr": "192.168.1.140",
        "kind": "ip", "target": "100.100.100.101", "via": "extension"
    });
    let r = a.post_logs(&[created, revoked, replacement]).await;
    assert_eq!(r.status(), 200);
    let active1_ended: Option<i64> = q1(
        &c,
        "SELECT 1 FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'active-1' AND ended_at IS NOT NULL",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(
        active1_ended,
        Some(1),
        "revoked allow must be marked ended without failing on WITHOUT ROWID pruning"
    );
    let evicted: Option<i64> = q1(
        &c,
        "SELECT 1 FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'ended-0'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(
        evicted, None,
        "oldest ended row must be evicted once cap is exceeded"
    );
    let active2: Option<i64> = q1(
        &c,
        "SELECT 1 FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'active-2' AND ended_at IS NULL",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(
        active2,
        Some(1),
        "replacement allow stored despite 50k ended rows"
    );
    let ended_count: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM temp_allows WHERE edge_id = ?1 AND ended_at IS NOT NULL",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(ended_count, Some(cap), "ended history stays bounded at cap");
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
    // The edge's slot is taken once the post has passed its pin check and its handler waits for
    // the rest of the body. A probe that finds the slot free gives it back at once.
    common::wait::poll("the post's handler holds the edge's slot", || async {
        use futures_util::FutureExt as _;
        c.state.logs.admit(&a.id).now_or_never().is_none()
    })
    .await;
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
    assert_eq!(
        a.post_logs(&[q(1, "cdn.example.org", "block")]).await.status(),
        200
    );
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
    assert_eq!(
        (&ended[0], &ended[1], &ended[2]),
        (&json!(t(2)), &json!(t(6)), &json!(t(6)))
    );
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

// #71: log batches across a config restore ----------------------------------------------------

/// Decodes JSON lines into a batch as the ingest would.
pub(crate) fn batch_of(lines: &[Value]) -> picket_core::logs::decode::Batch {
    let now = Timestamp::now();
    let ctx = picket_core::logs::decode::Context {
        now,
        oldest: now - jiff::SignedDuration::from_hours(72),
    };
    let text = lines.iter().map(Value::to_string).collect::<Vec<_>>().join("\n");
    picket_core::logs::decode::decode_lines(text.as_bytes(), &ctx, &picket_core::logs::decode::LIMITS)
        .unwrap()
}

async fn events_of(c: &common::Core, edge: &str) -> i64 {
    q1::<i64>(
        c,
        "SELECT count(*) FROM edge_events WHERE edge_id = ?1",
        vec![edge.to_string()],
    )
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
                    .query_row("SELECT count(*) FROM events WHERE edge_id <> ''", [], |r| {
                        r.get::<_, i64>(0)
                    })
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

/// Waits until the deliveries core accepted so far are dealt with: it takes them in order, so
/// another edge's, accepted after them, is stored only then. Stores one query of that edge.
async fn deliveries_done(c: &common::Core) {
    let edge = FakeEdge::registered(c, "edge-fence").await;
    let at = Timestamp::now() - jiff::SignedDuration::from_mins(2);
    let lines = delivery_batch(at);
    assert_eq!(edge.post_logs(&lines[..1]).await.status(), 200);
    let p = picket_core::logs::LogStore::new(&c.state.data_dir)
        .open(&picket_core::logs::partition::hour_start(&at), false)
        .unwrap()
        .unwrap();
    // Core drops a delivery timing rather than wait for a busy core.db: sent until it is kept.
    common::wait::poll("a later delivery", || async {
        assert_eq!(edge.post_logs(&lines[1..]).await.status(), 200);
        p.conn
            .prepare("SELECT 1 FROM events WHERE edge_id=?1 AND json_type(trace_json,'$.delivery')='object'")
            .unwrap()
            .exists([&edge.id])
            .unwrap()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn delivery_batches_bound_historical_partition_work() {
    let c = common::start_core(plain()).await;
    let edge = FakeEdge::registered(&c, "edge-a").await;
    let now = Timestamp::now() - jiff::SignedDuration::from_mins(2);
    let mut lines = Vec::new();
    for hour in 0..7 {
        let mut record = delivery_batch(now - jiff::SignedDuration::from_hours(hour))
            .pop()
            .unwrap();
        record["seq"] = json!(hour + 2);
        lines.push(record);
    }
    let report = c
        .state
        .logs
        .store_batch(&c.state, &edge.id, &edge.fingerprint, batch_of(&lines))
        .await
        .unwrap();
    assert_eq!(report.ack.seq, 8);
    assert_eq!(report.dropped.get("store_failed"), Some(&3));
    deliveries_done(&c).await;
    assert_eq!(stored_queries(&c).await, 1, "only the fence's own");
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
    common::wait::poll("the delivery counted as dropped", || async {
        c.state
            .metrics
            .counters
            .totals()
            .iter()
            .any(|((name, labels), count)| {
                name == "log_dropped"
                    && labels.get("reason").is_some_and(|s| s == "store_failed")
                    && *count == 1.0
            })
    })
    .await;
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
        writer
            .with_partition(hour, move |_| {
                reached.send(()).unwrap();
                gate.recv()?;
                Ok(())
            })
            .await
            .unwrap()
    });
    waiting.await.unwrap();
    let ack = tokio::time::timeout(std::time::Duration::from_secs(10), edge.post_logs(&lines[1..]))
        .await
        .unwrap();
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
    deliveries_done(&c).await;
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

/// How many `too_old` records core counted.
fn too_old(c: &common::Core) -> f64 {
    c.state
        .metrics
        .counters
        .totals()
        .iter()
        .filter(|((n, l), _)| n == "log_dropped" && l.get("reason").map(String::as_str) == Some("too_old"))
        .map(|(_, v)| *v)
        .sum()
}

/// The event times of `q` records in `hour`'s partition.
fn times_in(c: &common::Core, hour: Timestamp) -> Vec<String> {
    let Some(p) = picket_core::logs::LogStore::new(&c.state.data_dir)
        .open(&hour, false)
        .unwrap()
    else {
        return vec![];
    };
    let mut q = p
        .conn
        .prepare("SELECT ts FROM events WHERE edge_id <> '' ORDER BY seq")
        .unwrap();
    q.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_a_wrong_clock_would_lose_or_misplace_waits_for_synchronisation() {
    // docs/clocks-and-lan-ca.md (#162): ahead by more than the log window, core would drop the
    // records and ack them; behind, it would keep them under an earlier hour.
    let hour = picket_core::logs::partition::hour_start(&Timestamp::now());
    let real = hour + jiff::SignedDuration::from_mins(30);
    let at = ts(hour + jiff::SignedDuration::from_mins(20));
    // Also if it counts as synchronised, for an hour after the step.
    for (hours, synced) in [(100, false), (-3, false), (100, true), (-3, true)] {
        let wrong = jiff::SignedDuration::from_hours(hours);
        let time = picket_core::clock::ManualTime::starting_at(real);
        let c = common::start_core_at(plain(), &time).await;
        let a = FakeEdge::registered(&c, "edge-a").await;
        c.state.clock.pin(synced);
        c.state.clock.last_step();
        time.step_wall(wrong);
        let lines = vec![
            query("b1", 1, &at, "a.example.com", None),
            json!({"t": "event", "ts": at, "boot": "b1", "seq": 2, "kind": "activated", "config": "x"}),
        ];
        assert_eq!(a.post_logs_once(&lines).await.status(), 503, "{wrong}");
        // Records other than queries wait as well.
        assert_eq!(a.post_logs_once(&lines[1..]).await.status(), 503, "{wrong}");
        assert_eq!(stored_queries(&c).await, 0, "{wrong}");
        assert_eq!(events_of(&c, &a.id).await, 0, "{wrong}");
        assert_eq!(too_old(&c), 0.0, "{wrong}");

        // The time service corrects the clock: the same batch goes in, in its own hour, once.
        time.step_wall(-wrong);
        c.state.clock.pin(true);
        for _ in 0..2 {
            let r = a.post_logs(&lines).await;
            assert_eq!(r.status(), 200, "{wrong}");
            let ack: Value = r.json().await.unwrap();
            assert_eq!(ack["acked"], json!({"boot": "b1", "seq": 2}), "{wrong}");
            assert_eq!(times_in(&c, hour), [at.as_str()], "{wrong}");
            assert_eq!(stored_queries(&c).await, 1, "{wrong}");
            assert_eq!(events_of(&c, &a.id).await, 1, "{wrong}");
        }
        assert_eq!(too_old(&c), 0.0, "{wrong}");

        // Synchronised, an hour later, retention is as ever: a record past the window is dropped and acked.
        time.advance(Duration::from_secs(3600));
        let old = ts(real - jiff::SignedDuration::from_hours(100));
        let r = a
            .post_logs(&[query("b1", 3, &old, "old.example.com", None)])
            .await;
        assert_eq!(r.status(), 200, "{wrong}");
        assert_eq!(stored_queries(&c).await, 1, "{wrong}");
        assert_eq!(too_old(&c), 1.0, "{wrong}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn batches_an_unsynchronised_clock_cannot_misplace_are_stored() {
    // docs/clocks-and-lan-ca.md (#162): the edge's spool is bounded, so a long clock outage
    // doesn't hold back records whose times stand whatever core's clock says.
    let hour = picket_core::logs::partition::hour_start(&Timestamp::now());
    let time = picket_core::clock::ManualTime::starting_at(hour + jiff::SignedDuration::from_mins(30));
    let c = common::start_core_at(plain(), &time).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    c.state.clock.pin(false);
    time.step_wall(jiff::SignedDuration::from_hours(5));
    let at = ts(hour + jiff::SignedDuration::from_mins(20));
    let r = a
        .post_logs_once(&[query("b1", 1, &at, "a.example.com", None)])
        .await;
    assert_eq!(r.status(), 200);
    assert_eq!(times_in(&c, hour), [at.as_str()]);
}

async fn delete_edge(c: &common::Core, edge: &str) {
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(edge.to_string()), Actor::cli(), None)
        .await
        .unwrap();
}

async fn revoke_edge(c: &common::Core, edge: &FakeEdge, delete: bool) {
    if delete {
        delete_edge(c, &edge.id).await;
    } else {
        let replacement = FakeEdge::new(c, "edge-replacement");
        replace_key(c, &edge.id, &replacement.fingerprint).await;
    }
}

fn part_count(c: &common::Core, hour: Timestamp, sql: &str) -> i64 {
    let Some(p) = picket_core::logs::LogStore::new(&c.state.data_dir)
        .open(&hour, false)
        .unwrap()
    else {
        return 0;
    };
    p.conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn transition_query(boot: &str, seq: u64, at: &str, qname: &str, attempt_id: &str) -> Value {
    let mut v = query(boot, seq, at, qname, None);
    v["t"] = json!("transition");
    v["attempt_id"] = json!(attempt_id);
    v
}

async fn install_partition_pause(
    c: &common::Core,
    hour: Timestamp,
    trigger: &'static str,
) -> (tokio::sync::oneshot::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    let _ = store.open(&hour, true).unwrap().unwrap();
    let (reached_tx, reached_rx) = tokio::sync::oneshot::channel::<()>();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
    let reached = std::sync::Mutex::new(Some(reached_tx));
    let gate = std::sync::Mutex::new(Some(resume_rx));
    c.state
        .logs
        .writer()
        .with_partition(hour, move |p| {
            p.conn.create_scalar_function(
                "pause_write",
                0,
                rusqlite::functions::FunctionFlags::SQLITE_UTF8,
                move |_| {
                    if let Some(tx) = reached.lock().unwrap().take() {
                        tx.send(()).ok();
                    }
                    if let Some(rx) = gate.lock().unwrap().take() {
                        rx.recv_timeout(Duration::from_secs(30))
                            .map_err(|e| rusqlite::Error::UserFunctionError(Box::new(e)))?;
                    }
                    Ok(0)
                },
            )?;
            p.conn.execute_batch(trigger)?;
            Ok(())
        })
        .await
        .unwrap()
        .expect("partition exists");
    (reached_rx, resume_tx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_replacement_and_deletion_block_queued_ordinary_and_transition_only_writes() {
    for delete in [false, true] {
        for transition_only in [false, true] {
            for in_tx in [false, true] {
                let c = common::start_core(plain()).await;
                let edge = FakeEdge::registered(&c, "edge-a").await;
                let now = Timestamp::now() - jiff::SignedDuration::from_mins(2);
                let hour = picket_core::logs::partition::hour_start(&now);
                let t = ts(now);
                let wire = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00queued answer";
                let (ans, aid) = answer("b-queued", 1, &t, wire);
                let lines = if transition_only {
                    vec![transition_query("b-queued", 2, &t, "queued.example", "attempt-1")]
                } else {
                    vec![ans, query("b-queued", 2, &t, "queued.example", Some(&aid))]
                };

                let response = if in_tx {
                    let trigger = if transition_only {
                        "CREATE TRIGGER pause_t AFTER INSERT ON transition_only_seen WHEN NEW.seq = 2
                         BEGIN SELECT pause_write(); END;"
                    } else {
                        "CREATE TRIGGER pause_q AFTER INSERT ON events WHEN NEW.qname = 'queued.example'
                         BEGIN SELECT pause_write(); END;"
                    };
                    let (reached, resume) = install_partition_pause(&c, hour, trigger).await;
                    let post = edge.post_logs_once(&lines);
                    let revoke = async {
                        tokio::time::timeout(Duration::from_secs(10), reached)
                            .await
                            .unwrap()
                            .unwrap();
                        revoke_edge(&c, &edge, delete).await;
                        resume.send(()).unwrap();
                    };
                    let (resp, ()) = tokio::join!(post, revoke);
                    resp
                } else {
                    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
                    let _ = store.open(&hour, true).unwrap().unwrap();
                    let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
                    let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
                    let writer = c.state.logs.writer().clone();
                    let hold = tokio::spawn(async move {
                        writer
                            .with_partition(hour, move |_| {
                                reached_tx.send(()).unwrap();
                                resume_rx.recv_timeout(Duration::from_secs(30))?;
                                Ok(())
                            })
                            .await
                            .unwrap()
                    });
                    reached_rx.await.unwrap();
                    let post = edge.post_logs_once(&lines);
                    let revoke = async {
                        common::wait::poll("register_boots committed", || async {
                            q1::<i64>(
                                &c,
                                "SELECT count(*) FROM edge_boots WHERE edge_id = ?1 AND boot = 'b-queued'",
                                vec![edge.id.clone()],
                            )
                            .await
                                == Some(1)
                        })
                        .await;
                        revoke_edge(&c, &edge, delete).await;
                        resume_tx.send(()).unwrap();
                    };
                    let (resp, ()) = tokio::join!(post, revoke);
                    hold.await.unwrap();
                    resp
                };

                assert_eq!(
                    response.status(),
                    403,
                    "delete={delete} transition_only={transition_only} in_tx={in_tx}"
                );
                assert_eq!(part_count(&c, hour, "SELECT count(*) FROM events"), 0);
                assert_eq!(part_count(&c, hour, "SELECT count(*) FROM answers"), 0);
                assert_eq!(part_count(&c, hour, "SELECT count(*) FROM transition_only"), 0);
                assert_eq!(
                    part_count(&c, hour, "SELECT count(*) FROM transition_only_seen"),
                    0
                );
                assert_eq!(
                    part_count(&c, hour, "SELECT count(*) FROM transition_only_totals"),
                    0
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_change_before_clamped_hour_write_prevents_new_pins() {
    for delete in [false, true] {
        let c = common::start_core(plain()).await;
        let edge = FakeEdge::registered(&c, "edge-a").await;
        common::settled(&c).await;

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel::<()>();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
        let reached = std::sync::Mutex::new(Some(reached_tx));
        let gate = std::sync::Mutex::new(Some(resume_rx));
        common::on_write(
            &c.state.db,
            "CREATE TRIGGER pause_boot AFTER INSERT ON edge_boots WHEN NEW.boot = 'b-clamp'
             BEGIN SELECT happened(); END;",
            move || {
                if let Some(tx) = reached.lock().unwrap().take() {
                    tx.send(()).ok();
                }
                if let Some(rx) = gate.lock().unwrap().take() {
                    rx.recv_timeout(Duration::from_secs(30)).ok();
                }
            },
        )
        .await;

        let future = ts(Timestamp::now() + jiff::SignedDuration::from_hours(2));
        let lines = vec![query("b-clamp", 1, &future, "clamped.example", None)];
        let post = edge.post_logs_once(&lines);
        let replacement = FakeEdge::new(&c, "edge-replacement");
        let id = edge.id.clone();
        let fp = replacement.fingerprint.clone();
        let cfg = c.state.config.clone();
        let pre = c.state.config.model().await.unwrap().edges[&id].clone();
        let db = c.state.db.clone();
        let change_fut = async move {
            tokio::time::timeout(Duration::from_secs(10), reached_rx)
                .await
                .unwrap()
                .unwrap();
            let queued = db.pending_writes();
            let op = if delete {
                Op::Delete(id.clone())
            } else {
                let mut def = pre;
                def.key = fp;
                Op::Update(id.clone(), serde_json::to_value(&def).unwrap())
            };
            let apply = cfg.apply(EntityKind::Edge, op, Actor::cli(), None);
            let release = async {
                common::wait::poll("key change queued ahead of pin_clamped_hours", || async {
                    db.pending_writes() > queued
                })
                .await;
                resume_tx.send(()).unwrap();
            };
            let (applied, ()) = tokio::join!(apply, release);
            applied.unwrap();
        };
        let (resp, ()) = tokio::join!(post, change_fut);
        assert_eq!(resp.status(), 403, "delete={delete}");
        let pins: Option<i64> = q1(&c, "SELECT count(*) FROM log_clamped", vec![]).await;
        assert_eq!(
            pins,
            Some(0),
            "no new pins written after key change (delete={delete})"
        );
        assert_eq!(stored_queries(&c).await, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_change_during_per_record_retry_and_multi_hour_batch_preserves_committed_rows() {
    // Part 1: per-record retry commits the first record, drops the poison record, and refuses
    // the third record when the key is replaced before its commit.
    {
        let c = common::start_core(plain()).await;
        let edge = FakeEdge::registered(&c, "edge-a").await;
        let now = Timestamp::now() - jiff::SignedDuration::from_mins(2);
        let hour = picket_core::logs::partition::hour_start(&now);
        let t = ts(now);
        let (reached, resume) = install_partition_pause(
            &c,
            hour,
            "CREATE TRIGGER poison BEFORE INSERT ON events WHEN NEW.qname = 'poison.example'
             BEGIN SELECT RAISE(ABORT, 'poison'); END;
             CREATE TRIGGER pause_second AFTER INSERT ON events WHEN NEW.qname = 'second.example'
             BEGIN SELECT pause_write(); END;",
        )
        .await;
        let (ans1, aid1) = answer(
            "b1",
            1,
            &t,
            b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00first",
        );
        let (ans2, aid2) = answer(
            "b1",
            2,
            &t,
            b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00second",
        );
        let lines = vec![
            ans1,
            ans2,
            query("b1", 3, &t, "first.example", Some(&aid1)),
            query("b1", 4, &t, "poison.example", None),
            query("b1", 5, &t, "second.example", Some(&aid2)),
        ];
        let post = edge.post_logs_once(&lines);
        let revoke = async {
            tokio::time::timeout(Duration::from_secs(10), reached)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                part_count(
                    &c,
                    hour,
                    "SELECT count(*) FROM events WHERE qname = 'first.example'"
                ),
                1,
                "first record already committed before retry reached second"
            );
            revoke_edge(&c, &edge, false).await;
            resume.send(()).unwrap();
        };
        let (resp, ()) = tokio::join!(post, revoke);
        assert_eq!(resp.status(), 403);
        assert_eq!(
            part_count(
                &c,
                hour,
                "SELECT count(*) FROM events WHERE qname = 'first.example'"
            ),
            1
        );
        assert_eq!(
            part_count(
                &c,
                hour,
                "SELECT count(*) FROM events WHERE qname = 'second.example'"
            ),
            0
        );
        assert_eq!(part_count(&c, hour, "SELECT count(*) FROM answers"), 1);
    }

    // Part 2: a batch spanning two hours keeps the already-committed first hour intact and
    // refuses the second hour after edge deletion.
    {
        let c = common::start_core(plain()).await;
        let edge = FakeEdge::registered(&c, "edge-a").await;
        let now = Timestamp::now() - jiff::SignedDuration::from_mins(2);
        let h2 = picket_core::logs::partition::hour_start(&now);
        let h1 = h2 - jiff::SignedDuration::from_hours(1);
        let t1 = ts(h1 + jiff::SignedDuration::from_mins(10));
        let t2 = ts(h2 + jiff::SignedDuration::from_secs(10));
        let (reached, resume) = install_partition_pause(
            &c,
            h2,
            "CREATE TRIGGER pause_h2 AFTER INSERT ON events WHEN NEW.qname = 'h2.example'
             BEGIN SELECT pause_write(); END;",
        )
        .await;
        let (ans1, aid1) = answer(
            "b1",
            1,
            &t1,
            b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00hour1",
        );
        let (ans2, aid2) = answer(
            "b1",
            2,
            &t2,
            b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00hour2",
        );
        let lines = vec![
            ans1,
            ans2,
            query("b1", 3, &t1, "h1.example", Some(&aid1)),
            query("b1", 4, &t2, "h2.example", Some(&aid2)),
        ];
        let post = edge.post_logs_once(&lines);
        let revoke = async {
            tokio::time::timeout(Duration::from_secs(10), reached)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(part_count(&c, h1, "SELECT count(*) FROM events"), 1);
            assert_eq!(part_count(&c, h1, "SELECT count(*) FROM answers"), 1);
            revoke_edge(&c, &edge, true).await;
            resume.send(()).unwrap();
        };
        let (resp, ()) = tokio::join!(post, revoke);
        assert_eq!(resp.status(), 403);
        assert_eq!(part_count(&c, h1, "SELECT count(*) FROM events"), 1);
        assert_eq!(part_count(&c, h1, "SELECT count(*) FROM answers"), 1);
        assert_eq!(part_count(&c, h2, "SELECT count(*) FROM events"), 0);
        assert_eq!(part_count(&c, h2, "SELECT count(*) FROM answers"), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn valid_key_writes_replays_dedupe_and_busy_partition_remains_retryable() {
    let c = common::start_core(plain()).await;
    let edge = FakeEdge::registered(&c, "edge-a").await;
    let now = Timestamp::now() - jiff::SignedDuration::from_mins(2);
    let hour = picket_core::logs::partition::hour_start(&now);
    let t = ts(now);
    let (ans, aid) = answer(
        "b1",
        1,
        &t,
        b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00valid",
    );
    let first = vec![ans, query("b1", 2, &t, "valid.example", Some(&aid))];
    assert_eq!(edge.post_logs_once(&first).await.status(), 200);
    assert_eq!(edge.post_logs_once(&first).await.status(), 200);
    assert_eq!(part_count(&c, hour, "SELECT count(*) FROM events"), 1);
    assert_eq!(part_count(&c, hour, "SELECT count(*) FROM answers"), 1);

    // Keep the test fast while exercising SQLITE_BUSY retryability on the partition handle.
    c.state
        .logs
        .writer()
        .with_partition(hour, |p| {
            p.conn.busy_timeout(Duration::from_millis(50))?;
            Ok(())
        })
        .await
        .unwrap();
    let locker = picket_core::logs::LogStore::new(&c.state.data_dir)
        .open(&hour, false)
        .unwrap()
        .unwrap();
    locker.conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    let second = vec![query("b1", 3, &t, "retry.example", None)];
    let busy = edge.post_logs_once(&second).await;
    assert_eq!(busy.status(), 503);
    assert!(busy.headers().contains_key("retry-after"));
    locker.conn.execute_batch("ROLLBACK").unwrap();
    drop(locker);

    let retried = edge.post_logs_once(&second).await;
    assert_eq!(retried.status(), 200);
    assert_eq!(part_count(&c, hour, "SELECT count(*) FROM events"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_change_before_unifi_inventory_and_topology_storage_commits_nothing() {
    use picket_api::edge_api::paths::{UNIFI_INVENTORY, UNIFI_TOPOLOGY};
    // An edge has one UniFi upload in progress, so each kind waits behind the key change on its own.
    for (delete, path) in [false, true]
        .into_iter()
        .flat_map(|d| [UNIFI_INVENTORY, UNIFI_TOPOLOGY].map(|p| (d, p)))
    {
        let c = common::views::core().await;
        add_profile(&c, "kids").await;
        let edge = FakeEdge::registered(&c, "edge-unifi").await;
        let generation = common::unifi::connect(&c, &edge.id).await;
        let now = c.state.clock.now();
        let t0 = ts(now - jiff::SignedDuration::from_mins(5));
        let t1 = ts(now - jiff::SignedDuration::from_mins(1));
        let mac = "02:00:00:00:00:42";

        let initial_inv = json!({
            "read_id": "r-init",
            "generation": generation,
            "url": "https://192.0.2.1",
            "started_at": t0,
            "observed_at": t0,
            "clock_synced": true,
            "complete": true,
            "capabilities": {"groups": true, "tags": true, "adoption": true},
            "site": {
                "id": "s1",
                "name": "default",
                "desc": "Home",
                "networks": [{"id": "lan", "name": "LAN", "purpose": "corporate", "subnets": ["192.0.2.0/24"], "enabled": true}],
                "clients": [{"id": "c-1", "mac": mac, "name": "Initial", "network_id": "lan", "groups": ["g-kids"], "active": true}],
                "devices": [],
                "groups": [{"id": "g-kids", "name": "Picket:Default:kids", "members": [mac]}],
                "tags": []
            }
        });
        let (st, v) = common::unifi::post_read_as(&edge, &initial_inv).await;
        assert_eq!((st.as_u16(), &v["stored"]), (200, &json!(true)), "{v}");

        // Create an alert with an enrichable device context (location unknown) under (generation, s1).
        let alert = c
            .state
            .alerts
            .raise(
                picket_core::alerts::RaiseSpec::new(
                    "category_blocked",
                    picket_core::alerts::Severity::Warning,
                    format!("category_blocked:{}:revoked-test", edge.id),
                    "Blocked test",
                    json!({"edge": edge.id, "device": mac}),
                )
                .edge(&edge.id),
            )
            .await
            .unwrap();
        let edge_id = edge.id.clone();
        let gen2 = generation.clone();
        let at_ms = (now - jiff::SignedDuration::from_mins(2)).as_millisecond();
        let at_s = ts(now - jiff::SignedDuration::from_mins(2));
        let now_s = ts(now);
        c.state
            .db
            .write(move |db| {
                db.execute(
                    "INSERT INTO unifi_assignments(assignment_id, edge_id, generation, site_id, created_at, body_json)
                     VALUES ('asgn-1', ?1, ?2, 's1', ?3, '{}')",
                    rusqlite::params![edge_id, gen2, now_s],
                )?;
                let rec = picket_core::logs::record::Rec {
                    edge: edge_id,
                    boot: "b1".into(),
                    seq: 1,
                    ts: at_s,
                    client_ip: "192.0.2.42".into(),
                    mac: Some(mac.into()),
                    assignment: Some("asgn-1".into()),
                    network: Some("lan".into()),
                    profile: Some("kids".into()),
                    ..Default::default()
                };
                picket_core::unifi::topology::capture_in(db, alert.id, &rec, &now_s)?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        let before_ctx = c
            .state
            .db
            .read(move |db| Ok::<_, anyhow::Error>(picket_core::unifi::topology::load(db, alert.id)?))
            .await
            .unwrap()
            .expect("context captured");
        assert_eq!(
            before_ctx.location,
            picket_core::unifi::topology::Location::Unknown
        );

        common::settled(&c).await;

        let revoked_inv = json!({
            "read_id": "r-revoked",
            "generation": generation,
            "url": "https://192.0.2.1",
            "started_at": t1,
            "observed_at": t1,
            "clock_synced": true,
            "complete": true,
            "capabilities": {"groups": true, "tags": true, "adoption": true},
            "site": {
                "id": "s1",
                "name": "default",
                "desc": "Home",
                "networks": [{"id": "lan", "name": "LAN", "purpose": "corporate", "subnets": ["192.0.2.0/24"], "enabled": true}],
                "clients": [{"id": "c-1", "mac": mac, "name": "Revoked", "network_id": "lan", "groups": [], "active": true}],
                "devices": [],
                "groups": [],
                "tags": []
            }
        });
        let revoked_topo = json!({
            "batch_id": "b-revoked",
            "generation": generation,
            "site": "s1",
            "events": [{
                "key": "s:r-revoked:mac",
                "at_ms": at_ms - 10_000,
                "mac": mac,
                "kind": "observed",
                "source": "snapshot",
                "device": false,
                "name": "Revoked",
                "network": "lan",
                "wired": true,
                "uplink": {"switch_mac": "02:00:00:00:00:aa", "port": 3, "port_name": "Port 3"},
                "ips": ["192.0.2.42"]
            }],
            "history_from_ms": at_ms - 20_000,
            "history_to_ms": at_ms + 20_000
        });

        let (go, held) = common::hold_writer(&c).await;
        let queued = c.state.db.pending_writes();
        let pre_edge = c.state.config.model().await.unwrap().edges[&edge.id].clone();
        let replacement = FakeEdge::new(&c, "edge-replacement");
        let op = if delete {
            Op::Delete(edge.id.clone())
        } else {
            let mut def = pre_edge;
            def.key = replacement.fingerprint.clone();
            Op::Update(edge.id.clone(), serde_json::to_value(&def).unwrap())
        };
        let change = c.state.config.apply(EntityKind::Edge, op, Actor::cli(), None);
        let body = if path == UNIFI_INVENTORY {
            &revoked_inv
        } else {
            &revoked_topo
        };
        let post = async {
            let r = edge
                .http
                .post(edge.url(path))
                .header("Content-Encoding", "gzip")
                .header("Content-Type", "application/json")
                .body(common::edge::gzip(body.to_string().as_bytes()))
                .send()
                .await
                .unwrap();
            let st = r.status();
            (st, r.json::<Value>().await.unwrap_or(Value::Null))
        };
        let release = async {
            common::wait::poll("the key change and the upload queued", || async {
                c.state.db.pending_writes() >= queued + 2
            })
            .await;
            go.send(()).unwrap();
        };
        let (changed, (st, answer), (), ()) = tokio::join!(biased; change, post, release, held);
        changed.unwrap();
        assert_eq!(st.as_u16(), 403, "delete={delete} {path}: {answer}");
        assert_eq!(
            answer["error"]["code"], "forbidden",
            "delete={delete} {path}: {answer}"
        );

        assert_eq!(
            q1::<i64>(
                &c,
                "SELECT count(*) FROM unifi_reads WHERE read_id = 'r-revoked'",
                vec![]
            )
            .await,
            Some(0)
        );
        if !delete {
            assert_eq!(
                q1::<String>(
                    &c,
                    "SELECT read_id FROM unifi_sites WHERE edge_id = ?1",
                    vec![edge.id.clone()],
                )
                .await
                .as_deref(),
                Some("r-init")
            );
        }
        assert_eq!(
            q1::<i64>(
                &c,
                "SELECT count(*) FROM unifi_membership WHERE read_id = 'r-revoked'",
                vec![],
            )
            .await,
            Some(0)
        );
        assert_eq!(
            q1::<i64>(&c, "SELECT count(*) FROM unifi_topology", vec![]).await,
            Some(0)
        );
        assert_eq!(
            q1::<i64>(&c, "SELECT count(*) FROM unifi_topology_spans", vec![]).await,
            Some(0)
        );
        let after_ctx = c
            .state
            .db
            .read(move |db| Ok::<_, anyhow::Error>(picket_core::unifi::topology::load(db, alert.id)?))
            .await
            .unwrap()
            .expect("context kept");
        assert_eq!(
            after_ctx.location,
            picket_core::unifi::topology::Location::Unknown
        );
        assert!(after_ctx.switch_mac.is_none());
    }
}

/// An edge that hangs up while its batch is stored doesn't get its next one in before that is done:
/// until then core holds the first one's records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_keeps_its_turn_until_it_is_stored() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(plain(), &time).await;
    let edge = FakeEdge::registered(&c, "edge-a").await;
    let now = time.now();
    let line = query("b1", 1, &ts(now), "a.example", None).to_string();
    let peer = picket_core::edge_api::EdgePeer {
        edge_id: edge.id.clone(),
        edge_name: edge.name.clone(),
        fingerprint: edge.fingerprint.clone(),
        addr: ([127, 0, 0, 1], 1).into(),
    };
    let (go, held) = common::hold_writer(&c).await;
    let state = c.state.clone();
    let request = tokio::spawn(async move {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("content-encoding", "gzip".parse().unwrap());
        let body = common::edge::gzip(line.as_bytes()).into();
        picket_core::edge_api::api::logs(axum::extract::State(state), axum::Extension(peer), headers, body)
            .await
    });
    common::edge::turn_taken(&c, &edge.id).await;
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());

    c.state.logs.set_admit_wait(Duration::from_millis(1));
    assert!(
        c.state.logs.admit(&edge.id).await.is_err(),
        "the batch is still held"
    );
    go.send(()).unwrap();
    held.await;
    common::wait::poll("the next turn", || async {
        c.state.logs.admit(&edge.id).await.is_ok()
    })
    .await;
    let hour = picket_core::logs::partition::hour_start(&now);
    let stored = part_count(&c, hour, "SELECT count(*) FROM events WHERE boot = 'b1'");
    assert_eq!(stored, 1, "and was stored");
}
