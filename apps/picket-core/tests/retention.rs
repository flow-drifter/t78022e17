//! The retention job (storage.md §4): it deletes what the foundation owns once it is older than
//! its window, keeps what is younger, and never touches alerts.

use crate::common;

use std::time::Duration;

use jiff::Timestamp;
use picket_core::scheduler::Priority;

#[tokio::test(flavor = "multi_thread")]
async fn hourly_job_ages_out_foundation_data() {
    let c = common::start_core(Some(
        serde_json::json!({"web": {"tls": "off"}, "retention": {"config_changes": "1h"}}),
    ))
    .await;
    c.state.clock.pin(true);
    let old = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(80)));
    let recent = picket_core::util::now_ts();
    let (o, r) = (old.clone(), recent.clone());
    c.state
        .db
        .write(move |conn| {
            for (at, id) in [(&o, "old"), (&r, "new")] {
                conn.execute(
                    "INSERT INTO config_changes(at, entity, entity_id, diff_json) VALUES (?1, 'test', ?2, '{}')",
                    rusqlite::params![at, id],
                )?;
                conn.execute(
                    "INSERT INTO edge_events(edge_id, boot, seq, at, kind) VALUES ('e1', 'b', ?1, ?2, 'panic')",
                    rusqlite::params![if id == "old" { 1 } else { 2 }, at],
                )?;
                conn.execute(
                    "INSERT INTO feed_checks(feed_id, t, ok) VALUES ('f', ?1, 1)",
                    [at],
                )?;
            }
            // WITHOUT ROWID tables age out too.
            for (id, at) in [("old", &o), ("new", &r)] {
                conn.execute(
                    "INSERT INTO temp_allows(edge_id, allow_id, created_at, ended_at) VALUES ('e1', ?1, ?2, ?2)",
                    rusqlite::params![id, at],
                )?;
                conn.execute(
                    "INSERT INTO crosscheck_seen(qname, qtype, at) VALUES (?1, 1, ?2)",
                    rusqlite::params![format!("{id}.example"), at],
                )?;
            }
            // Pending edge keys not seen for 30 days are forgotten.
            let stale = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 31)));
            for (key, seen) in [("SHA256:stale", &stale), ("SHA256:fresh", &o)] {
                conn.execute(
                    "INSERT INTO edge_pending(key_sha256, addr, first_seen, last_seen) VALUES (?1, NULL, ?2, ?2)",
                    rusqlite::params![key, seen],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // An old alert stays: alerts are kept until deleted in the UI.
    let a = c
        .state
        .alerts
        .raise(picket_core::alerts::RaiseSpec::new(
            "feed_held",
            picket_core::alerts::Severity::Warning,
            "k",
            "t",
            serde_json::json!({}),
        ))
        .await
        .unwrap();
    let id = a.id;
    c.state
        .db
        .write(move |conn| {
            conn.execute(
                "UPDATE alerts SET first_seen = ?1, last_seen = ?1 WHERE id = ?2",
                rusqlite::params![old, id],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // The heavy lane first finishes what start-up queued (the manual feeds' runs).
    let idle = |s: &picket_core::scheduler::HeavyStats| s.queued == 0 && s.running.is_none();
    for _ in 0..500 {
        let feeds_busy = [
            "manual-allow",
            "manual-block",
            "manual-warn",
            "lookup-exclude",
            "canaries",
        ]
        .iter()
        .any(|f| c.state.feeds.is_busy(f));
        if idle(&c.state.scheduler.heavy.stats()) && !feeds_busy {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let before = c.state.scheduler.heavy.stats();
    c.state.scheduler.heavy.submit(
        Priority::P3,
        Box::new(picket_core::retention::RetentionJob::of(&c.state, true)),
    );
    for _ in 0..200 {
        let s = c.state.scheduler.heavy.stats();
        if s.completed > before.completed && idle(&s) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut stats = c.state.scheduler.heavy.stats();
    stats.completed -= before.completed;
    stats.failed -= before.failed;
    // Another start-up job (a debounced bundle build on a loaded machine) may finish inside the
    // window too; the counts below show what the retention job itself did.
    assert!(
        stats.completed >= 1 && stats.failed == 0,
        "the retention job ran to the end: {stats:?}"
    );
    let counts: (i64, i64, i64, i64, i64) = c
        .state
        .db
        .read(|conn| {
            Ok::<_, anyhow::Error>((
                conn.query_row(
                    "SELECT count(*) FROM config_changes WHERE entity = 'test' AND entity_id = 'old'",
                    [],
                    |r| r.get(0),
                )?,
                conn.query_row(
                    "SELECT count(*) FROM config_changes WHERE entity = 'test' AND entity_id = 'new'",
                    [],
                    |r| r.get(0),
                )?,
                conn.query_row("SELECT count(*) FROM edge_events", [], |r| r.get(0))?,
                conn.query_row("SELECT count(*) FROM feed_checks WHERE feed_id = 'f'", [], |r| {
                    r.get(0)
                })?,
                conn.query_row("SELECT count(*) FROM alerts", [], |r| r.get(0))?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(counts.0, 0, "config change past its window deleted");
    assert_eq!(counts.1, 1, "recent config change kept");
    assert_eq!(counts.2, 1, "edge events: 72 h window");
    assert_eq!(counts.3, 2, "feed checks keep 60 days");
    assert_eq!(counts.4, 1, "alerts stay until deleted");
    let pending: Vec<String> = c
        .state
        .db
        .read(|conn| {
            let mut st = conn.prepare("SELECT key_sha256 FROM edge_pending ORDER BY key_sha256")?;
            let v = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
        .unwrap();
    assert_eq!(pending, vec!["SHA256:fresh"], "stale pending keys forgotten");
    let left: (Vec<String>, Vec<String>) = c
        .state
        .db
        .read(|conn| {
            let mut a = conn.prepare("SELECT allow_id FROM temp_allows")?;
            let mut x = conn.prepare("SELECT qname FROM crosscheck_seen")?;
            Ok::<_, anyhow::Error>((
                a.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?,
                x.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(left.0, vec!["new"], "temporary-allow history: 72 h");
    assert_eq!(
        left.1,
        vec!["new.example"],
        "cross-check admissions: dedupe window"
    );
}

/// Runs one retention job to its end, woken by the heavy lane's own signal.
pub(crate) async fn run_retention(c: &common::Core) {
    let before = c.state.scheduler.heavy.stats().completed;
    c.state.scheduler.heavy.submit(
        Priority::P3,
        Box::new(picket_core::retention::RetentionJob::of(&c.state, false)),
    );
    let s = c.state.clone();
    common::wait::Signals::of(&s)
        .until("the retention job to finish", || {
            let st = s.scheduler.heavy.stats();
            async move { st.completed > before && st.queued == 0 && st.running.is_none() }
        })
        .await;
}

/// #149: a run frees the free pages past the reserve kept for reuse, a whole batch per vacuum
/// step (one `execute_batch` freed a single page per step), checkpoints the WAL, which truncates
/// it (its sizes are read on the writer just before and after, so nothing else touches it in
/// between), and reports what it did.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_reclaims_free_pages_down_to_the_reserve_and_shrinks_the_wal() {
    let c = common::start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    common::settled(&c).await;
    // About 80 MB of rows in one transaction, then gone: free pages, and a WAL that held the
    // whole transaction, past the 64 MiB kept for reuse (without `journal_size_limit` it would
    // keep that size).
    c.state
        .db
        .write(|conn| {
            conn.execute_batch(
                "BEGIN;
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 40000)
                 INSERT INTO config_changes(at, entity, entity_id, diff_json)
                   SELECT '2000-01-01T00:00:00.000000Z', 'test', 'big', hex(randomblob(1000)) FROM n;
                 COMMIT;
                 DELETE FROM config_changes WHERE entity = 'test';",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    let m = c
        .state
        .retention
        .last_maintenance()
        .expect("the run reported its maintenance");
    assert!(m.freelist_before > 2 * m.reserve + 2_000, "{m:?}");
    assert_eq!(m.freelist_after, m.freelist_before - m.pages_freed, "{m:?}");
    assert!(m.freelist_after <= m.reserve, "down to the reserve: {m:?}");
    assert!(m.freelist_after > 0, "the reserve stays: {m:?}");
    assert!(
        m.pages_freed > 2 * (m.vacuum_steps as i64),
        "a batch per step, not a page: {m:?}"
    );
    assert!(
        m.vacuum_steps as i64 <= m.pages_freed / picket_core::retention::VACUUM_PAGES + 1,
        "{m:?}"
    );
    let cp = m.checkpoint.expect("checkpointed");
    assert!(!cp.busy && cp.checkpointed == cp.log_frames, "{m:?}");
    assert!(m.wal_bytes_before > 1024 * 1024, "the WAL grew: {m:?}");
    assert_eq!(m.wal_bytes_after, 0, "the checkpoint truncated it: {m:?}");
    assert_eq!(
        (cp.wal_bytes_before, cp.wal_bytes_after),
        (m.wal_bytes_before, m.wal_bytes_after)
    );
    // Nothing more to free: the next run leaves the reserve alone.
    run_retention(&c).await;
    let again = c.state.retention.last_maintenance().unwrap();
    assert_eq!(again.pages_freed, 0, "{again:?}");
}

/// #149: the reserve is the largest working set of the last day's builds in `core.db` (the pages
/// their work tables there released), so the next such build finds its pages free instead of
/// growing the file; the run stores what it did as `core_db_maintenance` gauges, in bytes. A
/// build's key work is in a file of its own (decision 0060): a build of 30,000 keys leaves
/// `core.db` next to nothing to release, and its work file goes with it.
#[tokio::test(flavor = "multi_thread")]
async fn the_reserve_keeps_room_for_the_last_days_builds() {
    use common::bundles::{build, manual_feed, put_entity, save};
    let c = common::start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    common::settled(&c).await;
    manual_feed(&c, "big", serde_json::json!({})).await;
    let lines: String = (0..30_000).map(|i| format!("||host-{i}.example^\n")).collect();
    save(&c, "big", &lines).await;
    put_entity(
        &c,
        "bundles",
        "b",
        serde_json::json!({"id": "b", "name": "b", "feeds": [{"feed": "big"}]}),
    )
    .await;
    build(&c, "b").await.expect("built");
    assert_eq!(c.state.keys.work_files(), 0, "the build's work file went with it");
    let work = c.state.retention.build_work_peak(c.state.clock.instant());
    assert!(work < 100, "the build's key work was not in core.db: {work} pages");
    run_retention(&c).await;
    let m = c.state.retention.last_maintenance().unwrap();
    assert_eq!(m.build_work, work, "{m:?}");
    assert_eq!(
        m.reserve,
        picket_core::retention::reserve_pages(m.used, m.page_size, work),
        "{m:?}"
    );
    assert!(m.reserve >= work, "{m:?}");
    assert!(
        m.freelist_after >= work.min(m.freelist_before),
        "the build's pages stay free: {m:?}"
    );
    let gauge = |measure: &str| {
        c.state
            .metrics
            .counters
            .gauges()
            .into_iter()
            .find(|((n, l), _)| {
                n == "core_db_maintenance" && l.get("measure").map(String::as_str) == Some(measure)
            })
            .map(|(_, v)| v)
    };
    let page = m.page_size as f64;
    assert_eq!(gauge("reserve"), Some(m.reserve as f64 * page));
    assert_eq!(gauge("build_work"), Some(work as f64 * page));
    assert_eq!(gauge("freed"), Some(m.pages_freed as f64 * page));
    assert_eq!(gauge("free_after"), Some(m.freelist_after as f64 * page));
    assert_eq!(gauge("wal_before"), Some(m.wal_bytes_before as f64));
    assert_eq!(gauge("wal_after"), Some(0.0));
}

async fn config_changes_named(c: &common::Core, id: &str) -> i64 {
    let id = id.to_string();
    c.state
        .db
        .read(move |conn| {
            Ok::<_, anyhow::Error>(conn.query_row(
                "SELECT count(*) FROM config_changes WHERE entity = 'test' AND entity_id = ?1",
                [id],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn deletes_wait_for_a_synchronised_clock() {
    // README §2 Clocks: retention cutoffs are wall-clock decisions; with the clock not yet
    // synchronised (it may be far ahead), nothing is deleted.
    let c = common::start_core(Some(
        serde_json::json!({"web": {"tls": "off"}, "retention": {"config_changes": "1h"}}),
    ))
    .await;
    c.state.clock.pin(false);
    let old = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(80)));
    c.state
        .db
        .write(move |conn| {
            conn.execute(
                "INSERT INTO config_changes(at, entity, entity_id, diff_json) VALUES (?1, 'test', 'old', '{}')",
                [old],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert_eq!(
        config_changes_named(&c, "old").await,
        1,
        "kept while unsynchronised"
    );
    c.state.clock.pin(true);
    run_retention(&c).await;
    assert_eq!(
        config_changes_named(&c, "old").await,
        0,
        "deleted once synchronised"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn temporary_allows_clamp_pins_and_metric_baselines_age_out() {
    // storage.md §4 (review A5, A10, A11): an allow is over when its end is logged, when the edge
    // acknowledged a revoke list holding it (one core never heard of too) or past its expiry;
    // one still on the revoke list stays. Hours of clamped records go with the log window.
    // Metrics keep each series' newest older value with the sample it came with.
    let c = common::start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    let now = Timestamp::now();
    let old = picket_core::util::ts(&(now - jiff::SignedDuration::from_hours(80)));
    let soon = picket_core::util::ts(&(now + jiff::SignedDuration::from_hours(1)));
    let recent = picket_core::util::ts(&now);
    let (o, s, r) = (old.clone(), soon.clone(), recent.clone());
    c.state
        .db
        .write(move |conn| {
            let ins = |id: &str, cols: &str, vals: &[&str]| -> rusqlite::Result<usize> {
                let marks: Vec<String> = (0..vals.len()).map(|i| format!("?{}", i + 3)).collect();
                let mut params: Vec<&dyn rusqlite::ToSql> = vec![&"e1", &id];
                for v in vals {
                    params.push(v);
                }
                conn.execute(
                    &format!(
                        "INSERT INTO temp_allows(edge_id, allow_id, {cols}) VALUES (?1, ?2, {})",
                        marks.join(", ")
                    ),
                    params.as_slice(),
                )
            };
            ins("expired", "expires_at, updated_at", &[&o, &o])?;
            ins("acked-unknown", "revoke_requested_at, revoke_acked_at", &[&o, &o])?;
            ins(
                "listed",
                "revoke_requested_at, expires_at, updated_at",
                &[&o, &o, &o],
            )?;
            ins("open", "expires_at, updated_at", &[&s, &o])?;
            ins("ended", "ended_at, updated_at", &[&o, &o])?;
            ins("no-expiry-recent", "updated_at", &[&r])?;
            for (seq, hour) in [(1, &o), (2, &r)] {
                conn.execute(
                    "INSERT INTO log_clamped(edge_id, boot, lo, hi, hour) VALUES ('e1', 'b', ?1, ?1, ?2)",
                    rusqlite::params![seq, hour],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // Metrics: fw.rejects was in the edge's heartbeat at t0 but not at t1 (the newest older
    // sample); queries in both.
    let ms = |h: i64| (now - jiff::SignedDuration::from_hours(h)).as_millisecond();
    let (t0, t1, t2) = (ms(82), ms(81), ms(1));
    c.state
        .metrics_db
        .write(move |conn| {
            for t in [t0, t1, t2] {
                conn.execute(
                    "INSERT INTO samples(edge_id, ts, boot, up_ms) VALUES ('e1', ?1, 'b', 1000)",
                    [t],
                )?;
            }
            conn.execute(
                "INSERT INTO series(name, labels_json) VALUES ('fw.rejects', '{\"edge\":\"e1\"}')",
                [],
            )?;
            let fw = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO series(name, labels_json) VALUES ('queries', '{\"edge\":\"e1\"}')",
                [],
            )?;
            let q = conn.last_insert_rowid();
            for (id, t) in [(fw, t0), (fw, t2), (q, t0), (q, t1), (q, t2)] {
                conn.execute(
                    "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, 1)",
                    rusqlite::params![id, t],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    let (allows, clamped): (Vec<String>, Vec<i64>) = c
        .state
        .db
        .read(|conn| {
            let mut a = conn.prepare("SELECT allow_id FROM temp_allows ORDER BY allow_id")?;
            let mut l = conn.prepare("SELECT lo FROM log_clamped ORDER BY lo")?;
            Ok::<_, anyhow::Error>((
                a.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?,
                l.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(allows, vec!["listed", "no-expiry-recent", "open"]);
    assert_eq!(clamped, vec![2]);
    let (samples, points): (Vec<i64>, Vec<(String, i64)>) = c
        .state
        .metrics_db
        .read(|conn| {
            let mut s = conn.prepare("SELECT ts FROM samples WHERE edge_id = 'e1' ORDER BY ts")?;
            let mut p = conn.prepare(
                "SELECT s.name, p.ts FROM points p JOIN series s ON s.id = p.series_id
                 WHERE s.labels_json = '{\"edge\":\"e1\"}' ORDER BY s.name, p.ts",
            )?;
            Ok::<_, anyhow::Error>((
                s.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?,
                p.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(samples, vec![t0, t1, t2], "t0 is fw.rejects' baseline sample");
    assert_eq!(
        points,
        vec![
            ("fw.rejects".to_string(), t0),
            ("fw.rejects".to_string(), t2),
            ("queries".to_string(), t1),
            ("queries".to_string(), t2)
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_clamped_records_hour_stays_pinned_while_its_partition_is_kept() {
    // storage.md §4, core.md §6 (review round 2, CC3): the hour a clamped record's first attempt
    // went to is kept as long as that hour's partition, which goes once the whole hour is past
    // the window; a retry in between is still a duplicate. The window is chosen so that its
    // start falls mid-hour.
    let now = Timestamp::now();
    let minute = now.as_second().rem_euclid(3600) / 60;
    let minutes = 72 * 60 + (minute - 30).rem_euclid(60);
    let c = common::start_core(Some(
        serde_json::json!({"web": {"tls": "off"}, "retention": {"query_logs": format!("{minutes}m")}}),
    ))
    .await;
    c.state.clock.pin(true);
    let a = common::edge::FakeEdge::registered(&c, "edge-a").await;
    let window = jiff::SignedDuration::from_mins(minutes);
    // The hour the window starts in: it began before the window, it ends inside it.
    let hour = picket_core::logs::partition::hour_start(&(now - window));
    let raw = hour + jiff::SignedDuration::from_hours(1) + jiff::SignedDuration::from_secs(30);
    let line =
        common::edge::query("b1", 7, &picket_api::time::format_micros(&raw), "x.example", None).to_string();
    let attempt = |at: Timestamp| {
        let ctx = picket_core::logs::decode::Context {
            now: at,
            oldest: at - window,
        };
        picket_core::logs::decode::decode_lines(line.as_bytes(), &ctx, &picket_core::logs::decode::LIMITS)
            .unwrap()
    };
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
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    let r2 = c
        .state
        .logs
        .store_batch(&c.state, &a.id, &a.fingerprint, attempt(Timestamp::now()))
        .await
        .unwrap();
    assert_eq!((r2.stored, r2.duplicates), (0, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edges_series_share_frees_up_when_its_series_age_out() {
    // README §2 capped shares, core.md §10, storage.md §4 (review round 2, CC4): an edge at its
    // series share has values for new series dropped, cheaply; once retention leaves a series
    // with no value in the window, the series goes and its room in the share comes back.
    use common::edge::{FakeEdge, heartbeat, hello, send};
    use serde_json::json;
    let c = common::start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let cap = picket_core::metrics::store::MAX_SERIES_PER_EDGE;
    let old = (Timestamp::now() - jiff::SignedDuration::from_hours(80)).as_millisecond();
    let edge = a.id.clone();
    c.state
        .metrics_db
        .write(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO samples(edge_id, ts, boot, up_ms) VALUES (?1, ?2, 'b0', 1000)",
                rusqlite::params![edge, old],
            )?;
            for i in 0..cap {
                tx.execute(
                    "INSERT INTO series(name, labels_json) VALUES ('upstream.queries', ?1)",
                    [serde_json::json!({"edge": edge, "upstream": format!("gone-{i}")}).to_string()],
                )?;
                tx.execute(
                    "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, 1)",
                    rusqlite::params![tx.last_insert_rowid(), old],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (mut ws, _) = a.session(hello("b1")).await;
    let mut events = c.state.events.subscribe();
    let heartbeat_done = |rx: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>| {
        let rx = rx.resubscribe();
        async move {
            let mut rx = rx;
            tokio::time::timeout(Duration::from_secs(60), async {
                loop {
                    match rx.recv().await {
                        Ok(ev) if ev.kind == "edge_status" && ev.data["event"] == "heartbeat" => return,
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(_) => panic!("events closed"),
                    }
                }
            })
            .await
            .expect("the heartbeat was processed");
        }
    };
    // Many new map keys over the share.
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 10);
    let ups: serde_json::Map<String, serde_json::Value> = (0..200)
        .map(|i| {
            (
                format!("new-{i}"),
                json!({"queries": 1, "hedges": 0, "errors": 0}),
            )
        })
        .collect();
    hb["metrics"]["upstream"] = serde_json::Value::Object(ups);
    let done = heartbeat_done(&mut events);
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    done.await;
    assert_eq!(
        c.state.metrics.series.scans(),
        1,
        "one count of the table, not one per value over the share"
    );
    let count = |name: &'static str| {
        let (mdb, edge) = (c.state.metrics_db.clone(), a.id.clone());
        async move {
            mdb.read(move |conn| {
                Ok::<i64, anyhow::Error>(conn.query_row(
                    "SELECT count(*) FROM series WHERE name = ?1 AND json_extract(labels_json, '$.edge') = ?2",
                    rusqlite::params![name, edge],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap()
        }
    };
    assert_eq!(count("queries").await, 0, "over the share");
    assert_eq!(count("upstream.queries").await, cap);
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert_eq!(count("upstream.queries").await, 0, "no value left in the window");
    let done = heartbeat_done(&mut events);
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 31_000, 20)}),
    )
    .await;
    done.await;
    assert_eq!(count("queries").await, 1, "room in the share again");
    assert_eq!(c.state.metrics.series.scans(), 1, "the counts follow retention");
}

/// One integer from core.db.
async fn scalar(c: &common::Core, sql: &'static str) -> i64 {
    c.state
        .db
        .read(move |conn| Ok::<i64, anyhow::Error>(conn.query_row(sql, [], |r| r.get(0))?))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn key_hits_go_once_their_key_leaves_the_bundle() {
    // storage.md §4 `bundle_key_hits`: "while the key is in the bundle". Hits whose key left its
    // bundle, a retired bundle's hits and a hit stored without its key go, across more than one
    // step of the walk; a hit of a key still in its bundle stays.
    let c = common::start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    let now = picket_core::util::now_ts();
    // `org.kept` is in bundle `zz`'s key set.
    c.state.keys.put_head("zz", &[("org.kept", 2)]).unwrap();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            let hash = |i: u32| (i as u128).to_be_bytes().to_vec();
            tx.execute(
                "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key) VALUES ('zz', ?1, ?2, 'org.kept')",
                rusqlite::params![hash(0), now],
            )?;
            // The same key in another bundle that no longer has it.
            tx.execute(
                "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key) VALUES ('aa', ?1, ?2, 'org.kept')",
                rusqlite::params![hash(0), now],
            )?;
            tx.execute(
                "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key) VALUES ('zz', ?1, ?2, NULL)",
                rusqlite::params![hash(1), now],
            )?;
            let chunk = picket_core::retention::CHUNK as u32;
            for i in 2..2 * chunk + 3 {
                tx.execute(
                    "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key) VALUES ('mm', ?1, ?2, ?3)",
                    rusqlite::params![hash(i), now, format!("org.gone{i}")],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert_eq!(scalar(&c, "SELECT count(*) FROM bundle_key_hits").await, 1);
    assert_eq!(
        scalar(
            &c,
            "SELECT count(*) FROM bundle_key_hits WHERE bundle_id = 'zz' AND key = 'org.kept'"
        )
        .await,
        1,
        "a key still in its bundle keeps its hit"
    );
}

/// The keys of `bundle`'s hits, in order.
async fn hit_keys(c: &common::Core, bundle: &'static str) -> Vec<String> {
    c.state
        .db
        .read(move |conn| {
            let mut st = conn.prepare("SELECT key FROM bundle_key_hits WHERE bundle_id = ?1 ORDER BY key")?;
            let keys = st
                .query_map([bundle], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            Ok::<_, anyhow::Error>(keys)
        })
        .await
        .unwrap()
}

/// Merge B review: the hits of a bundle whose key set is damaged stay until the set is whole
/// again. A set a start found damaged has no files, so every key would read as gone, and one a
/// read finds damaged can't answer at all; neither fails the step, which goes on to the other
/// bundles, whose hits go as before.
#[tokio::test(flavor = "multi_thread")]
async fn key_hits_of_a_damaged_key_set_stay_until_it_is_whole() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(serde_json::json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    let keys = c.state.keys.clone();
    let reg = keys.registry().clone();
    // `zz` stays whole; a start found `dd` damaged; a read finds `rr`'s key filter damaged.
    for b in ["dd", "rr", "zz"] {
        keys.put_head(b, &[("org.kept", 2)]).unwrap();
    }
    // The full builds the marks ask for fail and wait for a retry the manual clock never makes
    // due (neither bundle is defined: a build would retire it).
    c.state.compiler.fail_next_build("dd", "held by the test");
    c.state.compiler.fail_next_build("rr", "held by the test");
    let mut events = c.state.compiler.events();
    reg.install(reg.assemble("dd", None, Vec::new(), None, None, Default::default()).unwrap());
    reg.mark_damaged("dd", "a test found a file missing");
    let e = common::wait::next_build(&c, &mut events, "dd").await;
    assert!(matches!(e, picket_core::compiler::BuildEvent::Failed { .. }), "{e:?}");
    let file = reg.view("rr").keys[0].clone();
    let (off, len) = file.filter_part();
    let mut bytes = std::fs::read(file.path()).unwrap();
    bytes[usize::try_from(off + len / 2).unwrap()] ^= 0x5a;
    std::fs::write(file.path(), &bytes).unwrap();
    drop(file);
    let now = picket_core::util::now_ts();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            for (i, (b, key)) in [("dd", "org.gone"), ("dd", "org.kept"), ("rr", "org.gone"), ("rr", "org.kept"), ("zz", "org.gone"), ("zz", "org.kept")]
                .into_iter()
                .enumerate()
            {
                tx.execute(
                    "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![b, (i as u128).to_be_bytes().to_vec(), now, key],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0, "the step did not fail");
    assert!(reg.is_damaged("rr"), "the read marked the set");
    let e = common::wait::next_build(&c, &mut events, "rr").await;
    assert!(matches!(e, picket_core::compiler::BuildEvent::Failed { .. }), "{e:?}");
    assert_eq!(hit_keys(&c, "dd").await, ["org.gone", "org.kept"], "no files: nothing known");
    assert_eq!(hit_keys(&c, "rr").await, ["org.gone", "org.kept"], "unreadable: nothing known");
    assert_eq!(hit_keys(&c, "zz").await, ["org.kept"], "a whole set's gone key loses its hit");

    // Whole again (as its full build leaves it): its hits go as anyone's.
    keys.put_head("dd", &[("org.kept", 2)]).unwrap();
    reg.clear_damaged("dd");
    run_retention(&c).await;
    assert_eq!(hit_keys(&c, "dd").await, ["org.kept"]);
    assert_eq!(hit_keys(&c, "rr").await, ["org.gone", "org.kept"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edge_boot_stays_while_retained_records_reference_it() {
    // storage.md §4 edge boots: kept while current, the log window after `superseded_at`, and
    // while retained records or kept examples reference them. A superseded boot's spooled
    // records can still arrive for the window after it (the edge ages its spool by the same
    // window, edge.md §11), and the hour of their partition is their own time: an edge clock
    // ahead of core's puts them in a partition that outlives any margin past `superseded_at`
    // (README §2: timestamps are only clamped to core's clock, not to `superseded_at`). So a
    // boot stays while a retained partition or `edge_events` row holds its records.
    let c = common::start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    let ago = |m: i64| picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_mins(m)));
    let window = 72 * 60;
    let (inside, past, long) = (ago(window + 30), ago(window + 61), ago(window + 600));
    let first = ago(window + 900);
    // A record of the skewed boot an hour after it was superseded by core's clock, in a
    // partition kept for most of the window yet; one of the past boot's in a partition past it.
    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    for (boot, at) in [
        ("skewed", Timestamp::now() - jiff::SignedDuration::from_mins(30)),
        (
            "past",
            Timestamp::now() - jiff::SignedDuration::from_mins(window + 200),
        ),
    ] {
        let hour = picket_core::logs::partition::hour_start(&at);
        let p = store.open(&hour, true).unwrap().unwrap();
        p.conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts) VALUES ('e1', ?1, 1, ?2)",
                rusqlite::params![boot, picket_core::util::ts(&at)],
            )
            .unwrap();
    }
    let recent = ago(10);
    c.state
        .db
        .write(move |conn| {
            conn.execute(
                "INSERT INTO edge_events(edge_id, boot, seq, at, kind) VALUES ('e1', 'event', 1, ?1, 'panic')",
                [&recent],
            )?;
            for (boot, sup) in [
                ("current", None),
                ("last-hour", Some(&inside)),
                ("past", Some(&past)),
                ("skewed", Some(&past)),
                ("event", Some(&long)),
                ("example", Some(&long)),
            ] {
                conn.execute(
                    "INSERT INTO edge_boots(edge_id, boot, edge_version, first_seen, superseded_at) VALUES ('e1', ?1, '1.0.0', ?2, ?3)",
                    rusqlite::params![boot, first, sup],
                )?;
            }
            conn.execute(
                "INSERT INTO wire_examples(alert_id, edge_id, boot, seq, kind, record_json, at) VALUES (1, 'e1', 'example', 1, 'x', '{}', ?1)",
                [&first],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    let boots: Vec<String> = c
        .state
        .db
        .read(|conn| {
            let mut st = conn.prepare("SELECT boot FROM edge_boots ORDER BY boot")?;
            let v = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
        .unwrap();
    assert_eq!(boots, vec!["current", "event", "example", "last-hour", "skewed"]);
}

/// #196: a pass walks every candidate boot, a chunk per step. The oldest 1,000 (a whole chunk)
/// are kept by a retained partition's records; the five superseded after them, which nothing
/// references, still go (a pass used to stop at the chunk that deleted nothing). Later passes
/// start over from the oldest and delete nothing the records still need.
#[tokio::test(flavor = "multi_thread")]
async fn boots_kept_for_their_records_never_hide_later_ones() {
    let c = common::start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    let now = Timestamp::now();
    let ago = |h: i64| picket_core::util::ts(&(now - jiff::SignedDuration::from_hours(h)));
    let at = now - jiff::SignedDuration::from_mins(30);
    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    let p = store
        .open(&picket_core::logs::partition::hour_start(&at), true)
        .unwrap()
        .unwrap();
    let kept: Vec<String> = (0..1000).map(|i| format!("kept{i:04}")).collect();
    {
        let tx = p.conn.unchecked_transaction().unwrap();
        for b in &kept {
            tx.execute(
                "INSERT INTO events(edge_id, boot, seq, ts) VALUES ('e1', ?1, 1, ?2)",
                rusqlite::params![b, picket_core::util::ts(&at)],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let (first, old, later) = (ago(200), ago(100), ago(90));
    let (k, f) = (kept.clone(), first.clone());
    c.state
        .db
        .write(move |conn| {
            let (first, k) = (f, k);
            let tx = conn.transaction()?;
            for b in &k {
                tx.execute(
                    "INSERT INTO edge_boots(edge_id, boot, edge_version, first_seen, superseded_at) VALUES ('e1', ?1, '1.0.0', ?2, ?3)",
                    rusqlite::params![b, first, old],
                )?;
            }
            for i in 0..5 {
                tx.execute(
                    "INSERT INTO edge_boots(edge_id, boot, edge_version, first_seen, superseded_at) VALUES ('e1', ?1, '1.0.0', ?2, ?3)",
                    rusqlite::params![format!("free{i}"), first, later],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let boots = |like: &'static str| {
        let c = &c;
        async move {
            c.state
                .db
                .read(move |conn| {
                    Ok::<_, anyhow::Error>(conn.query_row(
                        "SELECT count(*) FROM edge_boots WHERE boot LIKE ?1",
                        [like],
                        |r| r.get::<_, i64>(0),
                    )?)
                })
                .await
                .unwrap()
        }
    };
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert_eq!(boots("free%").await, 0, "the boots after the kept chunk go");
    assert_eq!(boots("kept%").await, 1000, "their records keep the oldest");
    // The next pass starts from the oldest again: a boot superseded before all of them, which
    // nothing references, goes; the kept ones stay.
    let oldest = ago(150);
    c.state
        .db
        .write(move |conn| {
            conn.execute(
                "INSERT INTO edge_boots(edge_id, boot, edge_version, first_seen, superseded_at) VALUES ('e1', 'free-oldest', '1.0.0', ?1, ?2)",
                rusqlite::params![first, oldest],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    run_retention(&c).await;
    run_retention(&c).await;
    assert_eq!(boots("free%").await, 0, "a new pass starts at the oldest");
    assert_eq!(boots("kept%").await, 1000, "no pass deletes a referenced boot");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blob_goes_only_once_nothing_names_it() {
    // storage.md §4 (raw downloads: "always keep the blobs named by retained feed_runs rows and
    // by manual_files"; bundle and verdict-set blobs while a retained version names them):
    // blobs are deduplicated by hash and keep the kind they were first registered with, so one
    // blob can be a release, a feed's download, a bundle's or a verdict set's file at once. Each
    // collector deletes a blob of its kinds only once no row of any kind names it.
    let c = common::start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    // Start-up's feed runs and builds first: they register blobs of their own.
    common::settled(&c).await;
    let dir = c.state.data_dir.clone();
    let long_ago = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 30)));
    let blobs: Vec<String> = c
        .state
        .db
        .write(move |conn| {
            use picket_core::blobs::{kind, put};
            let tx = conn.transaction()?;
            let now = picket_core::util::now_ts();
            // Each first registered as one kind and named only by a row of another.
            let release = put(&tx, &dir, kind::RELEASE, b"edge release bytes a feed downloaded")?;
            tx.execute(
                "INSERT INTO feed_runs(feed_id, downloaded_at, status, blob) VALUES ('manual-block', ?2, 'rejected', ?1)",
                rusqlite::params![release, now],
            )?;
            let bundle = put(&tx, &dir, kind::BUNDLE, b"bundle bytes a manual file holds")?;
            tx.execute(
                "INSERT INTO manual_files(feed_id, blob, version, saved_at) VALUES ('no-such-feed', ?1, 'v', ?2)",
                rusqlite::params![bundle, now],
            )?;
            let set = put(&tx, &dir, kind::VERDICT_SET, b"verdict-set bytes a release holds")?;
            tx.execute(
                "INSERT INTO edge_releases(version, arch, blob, minisig, added_at) VALUES ('0.0.7', 'x86_64', ?1, 'sig', ?2)",
                rusqlite::params![set, now],
            )?;
            let download = put(&tx, &dir, kind::DOWNLOAD, b"downloaded bytes a bundle version holds")?;
            tx.execute(
                "INSERT INTO bundle_version_blobs(bundle_id, head_id, blake3) VALUES ('gone', 'h', ?1)",
                [&download],
            )?;
            let blobs = vec![release, bundle, set, download];
            for b in &blobs {
                tx.execute("UPDATE blobs SET created_at = ?1 WHERE blake3 = ?2", [&long_ago, b])?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(blobs)
        })
        .await
        .unwrap();
    let stored = || async {
        let mut out = Vec::new();
        for b in &blobs {
            // A feed file is stored gzip, any other blob as its bytes.
            let file = picket_core::blobs::has_text(&c.state.data_dir, b);
            let b = b.clone();
            let row = c
                .state
                .db
                .read(move |conn| picket_core::blobs::info(conn, &b))
                .await
                .unwrap();
            out.push((row.is_some(), file));
        }
        out
    };
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert_eq!(stored().await, vec![(true, true); 4], "each still named");

    // Nothing names them any more: each goes with its kind's collector.
    let named = blobs.clone();
    c.state
        .db
        .write(move |conn| {
            conn.execute("DELETE FROM feed_runs WHERE blob = ?1", [&named[0]])?;
            conn.execute("DELETE FROM manual_files WHERE blob = ?1", [&named[1]])?;
            conn.execute("DELETE FROM edge_releases WHERE blob = ?1", [&named[2]])?;
            conn.execute("DELETE FROM bundle_version_blobs WHERE blake3 = ?1", [&named[3]])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert_eq!(stored().await, vec![(false, false); 4]);
}

/// #130: `BundleRetention::step` reads `cx.clock.now()` instead of the system clock, so moving
/// core's manual clock drives `bundle_versions` expiry, `last_used_at` stamping and blob grace
/// deterministically (both past-clock non-expiry and future-clock expiry).
#[tokio::test(flavor = "multi_thread")]
async fn bundle_retention_uses_core_manual_clock() {
    use common::bundles::{build, manual_feed, put_entity, save};
    use picket_core::clock::ManualTime;
    use picket_core::compiler::retention::BundleRetention;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;

    let run_bundle_retention = |c: &common::Core| {
        let st = c.state.clone();
        async move {
            let hook = BundleRetention::of(&st);
            while hook.step(&RetentionCx::of(&st)).await.unwrap() == Step::More {}
        }
    };
    let version_last_used = |c: &common::Core, head: String| {
        let st = c.state.clone();
        async move {
            st.db
                .read(move |conn| {
                    use rusqlite::OptionalExtension;
                    Ok::<_, anyhow::Error>(
                        conn.query_row(
                            "SELECT last_used_at FROM bundle_versions WHERE bundle_id = 'b' AND head_id = ?1",
                            [&head],
                            |r| r.get::<_, Option<String>>(0),
                        )
                        .optional()?,
                    )
                })
                .await
                .unwrap()
        }
    };

    // Part 1: advance a manual clock starting now past `bundle_versions`: the old version and its
    // unreferenced head blob must be collected even though the host clock has not moved.
    let time = ManualTime::new();
    let c = common::start_core_at(Some(serde_json::json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    common::settled(&c).await;

    let earliest_time = ManualTime::starting_at(jiff::Timestamp::MIN);
    let earliest = RetentionCx {
        clock: picket_core::clock::Clock::with_time(Some(earliest_time)).into(),
        settings: c.state.settings(),
    };
    BundleRetention::of(&c.state)
        .step(&earliest)
        .await
        .expect("the blob grace window saturates at the earliest supported timestamp");

    manual_feed(&c, "f", serde_json::json!({})).await;
    put_entity(
        &c,
        "bundles",
        "b",
        serde_json::json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}]}),
    )
    .await;
    save(&c, "f", "||a.example^\n").await;
    let h1 = build(&c, "b").await.expect("v1 head");
    save(&c, "f", "||a.example^\n||b.example^\n").await;
    let h2 = build(&c, "b").await.expect("v2 head");
    assert_ne!(h1, h2);
    common::settled(&c).await;

    let window = c.state.settings().retention.bundle_versions.as_duration();
    let hour = Duration::from_secs(3600);
    assert!(window > hour);

    // Just inside `bundle_versions`: v1 stays, and v2's `last_used_at` is stamped at core's clock.
    time.advance(window - hour);
    run_bundle_retention(&c).await;
    assert!(
        version_last_used(&c, h1.clone()).await.is_some(),
        "v1 stays before bundle_versions elapses"
    );
    assert_eq!(
        version_last_used(&c, h2.clone()).await,
        Some(Some(c.state.clock.now_ts())),
        "active version is stamped with core's clock"
    );

    // Past `bundle_versions` (and blob grace): v1 and its head blob are collected.
    time.advance(hour * 2);
    run_bundle_retention(&c).await;
    assert!(
        version_last_used(&c, h1.clone()).await.is_none(),
        "v1 is collected once core's manual clock passes bundle_versions"
    );
    assert_eq!(
        version_last_used(&c, h2.clone()).await,
        Some(Some(c.state.clock.now_ts())),
        "v2 stays and its last_used_at advances with core's clock"
    );
    let h1_blob = c
        .state
        .db
        .read({
            let h1 = h1.clone();
            move |conn| picket_core::blobs::info(conn, &h1)
        })
        .await
        .unwrap();
    assert!(h1_blob.is_none(), "v1's unreferenced head blob row is collected");
    assert!(
        !picket_core::blobs::path(&c.state.data_dir, &h1).unwrap().exists(),
        "v1's unreferenced head blob file is removed"
    );

    // Part 2: a manual clock in the past must not let the host clock prematurely collect versions
    // or blobs stamped in the past, and must collect both expired version rows and unreferenced
    // blob rows/files once the manual clock advances past the window while preserving live blobs.
    let past_origin = "2020-01-01T00:00:00Z".parse().unwrap();
    let past = ManualTime::starting_at(past_origin);
    let c2 = common::start_core_at(Some(serde_json::json!({"web": {"tls": "off"}})), &past).await;
    c2.state.clock.pin(true);
    common::settled(&c2).await;

    let version_blobs = |c: &common::Core, head: String| {
        let st = c.state.clone();
        async move {
            st.db
                .read(move |conn| {
                    let mut st = conn.prepare(
                        "SELECT blake3 FROM bundle_version_blobs WHERE bundle_id = 'b' AND head_id = ?1",
                    )?;
                    let set = st
                        .query_map([&head], |r| r.get::<_, String>(0))?
                        .collect::<rusqlite::Result<std::collections::BTreeSet<String>>>()?;
                    Ok::<_, anyhow::Error>(set)
                })
                .await
                .unwrap()
        }
    };
    let blob_present = |c: &common::Core, id: String| {
        let st = c.state.clone();
        async move {
            let file = picket_core::blobs::path(&st.data_dir, &id).unwrap().exists();
            let row = st
                .db
                .read(move |conn| picket_core::blobs::info(conn, &id))
                .await
                .unwrap();
            (row, file)
        }
    };

    manual_feed(&c2, "f", serde_json::json!({})).await;
    put_entity(
        &c2,
        "bundles",
        "b",
        serde_json::json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}]}),
    )
    .await;
    save(&c2, "f", "||old.example^\n").await;
    let p1 = build(&c2, "b").await.expect("past v1 head");
    save(&c2, "f", "||old.example^\n||new.example^\n").await;
    let p2 = build(&c2, "b").await.expect("past v2 head");
    assert_ne!(p1, p2);
    common::settled(&c2).await;

    let p1_blobs = version_blobs(&c2, p1.clone()).await;
    let p2_blobs = version_blobs(&c2, p2.clone()).await;
    let p1_only: std::collections::BTreeSet<String> = p1_blobs.difference(&p2_blobs).cloned().collect();
    let shared: std::collections::BTreeSet<String> = p1_blobs.intersection(&p2_blobs).cloned().collect();
    assert!(p1_only.contains(&p1), "v1 head is unique to v1");
    assert!(p2_blobs.contains(&p2), "v2 head is live");
    assert!(!shared.is_empty(), "incremental v2 shares live blobs with v1");

    // All new bundle blobs are stamped from core's clock (2020), not host time.
    let expected_created = picket_core::util::ts(&past_origin);
    for id in p1_blobs.union(&p2_blobs) {
        let (row, file) = blob_present(&c2, id.clone()).await;
        let (kind, _, created_at) = row.expect("bundle blob row registered");
        assert_eq!(kind, picket_core::blobs::kind::BUNDLE);
        assert_eq!(created_at, expected_created, "blob {id} stamped from core clock");
        assert!(file, "blob {id} file present");
    }

    let window2 = c2.state.settings().retention.bundle_versions.as_duration();
    past.advance(window2 - hour);
    run_bundle_retention(&c2).await;
    assert!(
        version_last_used(&c2, p1.clone()).await.is_some(),
        "a past-clock version must not be collected early by the host clock"
    );
    assert_eq!(
        version_last_used(&c2, p2.clone()).await,
        Some(Some(c2.state.clock.now_ts()))
    );
    for id in &p1_only {
        let (row, file) = blob_present(&c2, id.clone()).await;
        assert!(row.is_some() && file, "v1 blob {id} stays before cutoff");
    }

    past.advance(hour * 2);
    run_bundle_retention(&c2).await;
    assert!(
        version_last_used(&c2, p1).await.is_none(),
        "past-clock version is collected once the manual clock passes bundle_versions"
    );
    assert_eq!(
        version_last_used(&c2, p2).await,
        Some(Some(c2.state.clock.now_ts())),
        "v2 stays and its last_used_at advances on the past manual clock"
    );
    for id in &p1_only {
        let (row, file) = blob_present(&c2, id.clone()).await;
        assert!(row.is_none(), "expired v1-only blob row {id} is collected");
        assert!(!file, "expired v1-only blob file {id} is removed");
    }
    for id in &p2_blobs {
        let (row, file) = blob_present(&c2, id.clone()).await;
        assert!(row.is_some(), "live v2 blob row {id} is preserved");
        assert!(file, "live v2 blob file {id} is preserved");
    }
}

/// #130: SQLite lexical TEXT ordering inverts different negative years (`"-000001-..." <
/// "-009999-..."`), so bundle blob grace and `bundle_versions` cutoffs must compare negative-year
/// timestamps temporally without collecting future blobs or versions when saturated at
/// `Timestamp::MIN` or running across negative-year dates.
#[tokio::test(flavor = "multi_thread")]
async fn bundle_retention_orders_negative_year_cutoffs_and_timestamp_min_temporally() {
    use picket_core::clock::ManualTime;
    use picket_core::compiler::retention::BundleRetention;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;
    use std::collections::{BTreeMap, BTreeSet};

    let c = common::start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    common::settled(&c).await;

    let run_at = |at: Timestamp| {
        let st = c.state.clone();
        async move {
            let cx = RetentionCx {
                clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at))).into(),
                settings: st.settings(),
            };
            let hook = BundleRetention::of(&st);
            while hook.step(&cx).await.unwrap() == Step::More {}
        }
    };

    let window = c.state.settings().retention.bundle_versions.as_duration();
    let hour = jiff::SignedDuration::from_hours(1);
    let us = jiff::SignedDuration::from_micros(1);

    let ts_min = Timestamp::MIN;
    let ts_min_1us = picket_api::time::saturating_add(ts_min, us);
    let now_neg5: Timestamp = "-000005-06-15T13:00:00Z".parse().unwrap();
    let grace_neg5 = picket_api::time::saturating_sub(now_neg5, hour);
    let ver_cutoff_neg5 = picket_core::util::window_start(now_neg5, window);
    let neg6: Timestamp = "-000006-12-31T23:59:59.999999Z".parse().unwrap();
    let neg4: Timestamp = "-000004-01-01T00:00:00Z".parse().unwrap();
    let neg1: Timestamp = "-000001-12-31T23:59:59.999999Z".parse().unwrap();
    let year0: Timestamp = "0000-01-01T00:00:00Z".parse().unwrap();
    let pos2020: Timestamp = "2020-01-01T00:00:00Z".parse().unwrap();

    let blob_specs: Vec<(&str, String)> = vec![
        ("b_min", picket_core::util::ts(&ts_min)),
        ("b_min_1us", picket_core::util::ts(&ts_min_1us)),
        ("b_neg6", picket_core::util::ts(&neg6)),
        (
            "b_neg5_before",
            picket_core::util::ts(&picket_api::time::saturating_sub(grace_neg5, us)),
        ),
        ("b_neg5_at", picket_core::util::ts(&grace_neg5)),
        (
            "b_neg5_after",
            picket_core::util::ts(&picket_api::time::saturating_add(grace_neg5, us)),
        ),
        ("b_neg4", picket_core::util::ts(&neg4)),
        ("b_neg1", picket_core::util::ts(&neg1)),
        ("b_zero_at", picket_core::util::ts(&year0)),
        ("b_pos", picket_core::util::ts(&pos2020)),
    ];
    let version_specs: Vec<(&str, String)> = vec![
        ("v_min", picket_core::util::ts(&ts_min)),
        ("v_neg6", picket_core::util::ts(&neg6)),
        (
            "v_neg5_before",
            picket_core::util::ts(&picket_api::time::saturating_sub(ver_cutoff_neg5, us)),
        ),
        ("v_neg5_at", picket_core::util::ts(&ver_cutoff_neg5)),
        (
            "v_neg5_after",
            picket_core::util::ts(&picket_api::time::saturating_add(ver_cutoff_neg5, us)),
        ),
        ("v_neg4", picket_core::util::ts(&neg4)),
        ("v_neg1", picket_core::util::ts(&neg1)),
        ("v_zero", picket_core::util::ts(&year0)),
        ("v_pos", picket_core::util::ts(&pos2020)),
    ];

    let mut blob_ids: BTreeMap<&str, String> = BTreeMap::new();
    for (label, _) in &blob_specs {
        let payload = format!("neg-year-bundle-blob-{label}");
        let id = picket_core::blobs::write_file(&c.state.data_dir, payload.as_bytes()).unwrap();
        blob_ids.insert(*label, id);
    }
    let reg_blobs: Vec<(String, u64, String)> = blob_specs
        .iter()
        .map(|(label, ts)| {
            let payload_len = format!("neg-year-bundle-blob-{label}").len() as u64;
            (blob_ids[label].clone(), payload_len, ts.clone())
        })
        .collect();
    let reg_versions: Vec<(String, String)> = version_specs
        .iter()
        .map(|(label, ts)| ((*label).to_string(), ts.clone()))
        .collect();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            for (id, size, created_at) in &reg_blobs {
                picket_core::blobs::register_at(
                    &tx,
                    id,
                    picket_core::blobs::kind::BUNDLE,
                    *size,
                    created_at,
                )?;
            }
            for (head, ts) in &reg_versions {
                tx.execute(
                    "INSERT INTO bundle_versions
                       (bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at, superseded_at)
                     VALUES ('neg', ?1, '{}', '{}', 'def', ?2, ?2)",
                    rusqlite::params![head, ts],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let assert_state = |stage: &str, expected_blobs: &[&str], expected_versions: &[&str]| {
        let st = c.state.clone();
        let blob_ids = blob_ids.clone();
        let expected_blobs: BTreeSet<String> = expected_blobs.iter().map(|s| (*s).to_string()).collect();
        let want_versions: BTreeSet<String> = expected_versions.iter().map(|s| (*s).to_string()).collect();
        let stage = stage.to_string();
        async move {
            for (label, id) in &blob_ids {
                let want = expected_blobs.contains(*label);
                let file_exists = picket_core::blobs::path(&st.data_dir, id).unwrap().exists();
                let id_q = id.clone();
                let row_exists = st
                    .db
                    .read(move |conn| picket_core::blobs::info(conn, &id_q))
                    .await
                    .unwrap()
                    .is_some();
                assert_eq!(row_exists, want, "{stage}: blob row for {label} ({id})");
                assert_eq!(file_exists, want, "{stage}: blob file for {label} ({id})");
            }
            let actual_versions: BTreeSet<String> = st
                .db
                .read(|conn| {
                    let mut stmt =
                        conn.prepare("SELECT head_id FROM bundle_versions WHERE bundle_id = 'neg'")?;
                    let set = stmt
                        .query_map([], |r| r.get::<_, String>(0))?
                        .collect::<rusqlite::Result<BTreeSet<String>>>()?;
                    Ok::<_, anyhow::Error>(set)
                })
                .await
                .unwrap();
            assert_eq!(actual_versions, want_versions, "{stage}: bundle_versions rows");
        }
    };

    let all_blobs = [
        "b_min",
        "b_min_1us",
        "b_neg6",
        "b_neg5_before",
        "b_neg5_at",
        "b_neg5_after",
        "b_neg4",
        "b_neg1",
        "b_zero_at",
        "b_pos",
    ];
    let all_versions = [
        "v_min",
        "v_neg6",
        "v_neg5_before",
        "v_neg5_at",
        "v_neg5_after",
        "v_neg4",
        "v_neg1",
        "v_zero",
        "v_pos",
    ];

    // 1. Saturated at Timestamp::MIN: nothing >= Timestamp::MIN is collected, including future
    // negative years whose TEXT form sorts lexically before `-009999-...`.
    run_at(ts_min).await;
    assert_state("at Timestamp::MIN", &all_blobs, &all_versions).await;

    // 2. Exact grace boundary (Timestamp::MIN + 1h -> grace == Timestamp::MIN): strict `<` keeps
    // the blob created at Timestamp::MIN itself.
    run_at(picket_api::time::saturating_add(ts_min, hour)).await;
    assert_state("at Timestamp::MIN + 1h", &all_blobs, &all_versions).await;

    // 3. 1 microsecond past the grace boundary collects only `b_min` (row and file) while keeping
    // `b_min_1us` and all later negative/positive blobs and versions.
    run_at(picket_api::time::saturating_add(ts_min_1us, hour)).await;
    assert_state("at Timestamp::MIN + 1h + 1us", &all_blobs[1..], &all_versions).await;

    // 4. Mid-negative-year run (`-000005-06-15T13:00:00Z`): collects strictly earlier negative
    // years (`-9999`, `-6`) and `-5` instants before each cutoff, while preserving exact boundary,
    // `+1us`, later negative years (`-4`, `-1`), year `0000`, and positive years (`2020`).
    run_at(now_neg5).await;
    assert_state(
        "at -000005-06-15T13:00:00Z",
        &[
            "b_neg5_at",
            "b_neg5_after",
            "b_neg4",
            "b_neg1",
            "b_zero_at",
            "b_pos",
        ],
        &["v_neg5_at", "v_neg5_after", "v_neg4", "v_neg1", "v_zero", "v_pos"],
    )
    .await;

    // 5. Year 0 grace boundary (`0000-01-01T01:00:00Z` -> grace `0000-01-01T00:00:00Z`): collects
    // all remaining negative-year blobs while preserving `b_zero_at` and `b_pos`; version cutoff
    // lies in late `-000001`, so `v_neg1` (inside window), `v_zero`, and `v_pos` stay.
    run_at(picket_api::time::saturating_add(year0, hour)).await;
    assert_state(
        "at 0000-01-01T01:00:00Z",
        &["b_zero_at", "b_pos"],
        &["v_neg1", "v_zero", "v_pos"],
    )
    .await;

    // 6. Year 0 version cutoff (`0000-01-01T00:00:00Z + window`): collects `v_neg1` and
    // `b_zero_at`, preserving exact year-0 version boundary `v_zero` and positive-year `v_pos`/`b_pos`.
    run_at(year0.checked_add(window).unwrap()).await;
    assert_state(
        "at 0000-01-01T00:00:00Z + window",
        &["b_pos"],
        &["v_zero", "v_pos"],
    )
    .await;
}

/// #130: `logs::transition_check::pinned_revisions` compares both `coalesce(closed_at, started_at)`
/// and `coalesce(last_query_at, started_at)` temporally across negative-year cutoffs (rather than
/// SQLite lexical `max(...) >= ?1`), so active windows pin their referenced bundle heads through
/// `BundleRetention` while expired negative-year windows release theirs.
#[tokio::test(flavor = "multi_thread")]
async fn pinned_revisions_orders_negative_year_windows_and_preserves_bundle_heads() {
    use picket_api::edge_config::Manifest;
    use picket_core::clock::ManualTime;
    use picket_core::compiler::retention::BundleRetention;
    use picket_core::logs::transition_check::pinned_revisions;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;
    use std::collections::{BTreeMap, BTreeSet};

    let c = common::start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    common::settled(&c).await;

    let us = jiff::SignedDuration::from_micros(1);
    let cutoff_neg5: Timestamp = "-000005-06-15T12:00:00Z".parse().unwrap();
    let cutoff_neg5_s = picket_core::util::ts(&cutoff_neg5);
    let cutoff_min_s = picket_core::util::ts(&Timestamp::MIN);
    let year0: Timestamp = "0000-01-01T00:00:00Z".parse().unwrap();
    let cutoff_zero_s = picket_core::util::ts(&year0);

    let old_ver_ts = picket_core::util::ts(&"-000008-01-01T00:00:00Z".parse().unwrap());
    let started_neg6 = picket_core::util::ts(&"-000006-01-01T00:00:00Z".parse().unwrap());
    let query_neg6 = picket_core::util::ts(&"-000006-06-01T00:00:00Z".parse().unwrap());
    let closed_before = picket_core::util::ts(&picket_api::time::saturating_sub(cutoff_neg5, us));
    let query_neg1 = picket_core::util::ts(&"-000001-06-01T00:00:00Z".parse().unwrap());
    let started_neg1 = picket_core::util::ts(&"-000001-01-01T00:00:00Z".parse().unwrap());

    let labels = [
        "query_later_neg",
        "boundary_at",
        "expired_neg",
        "pos_year",
        "open_later_neg",
        "unpinned",
    ];
    let mut head_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut manifest_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut reg_blobs: Vec<(String, u64)> = Vec::new();
    let mut manifests_to_insert: Vec<(String, i64, String)> = Vec::new();
    for (idx, label) in labels.iter().enumerate() {
        let payload = format!("pinned-neg-year-head-{label}");
        let head = picket_core::blobs::write_file(&c.state.data_dir, payload.as_bytes()).unwrap();
        head_ids.insert(*label, head.clone());
        reg_blobs.push((head.clone(), payload.len() as u64));
        if *label != "unpinned" {
            let mut m = Manifest::default();
            m.bundles.insert("pin".into(), head);
            let body = serde_json::to_string(&m).unwrap();
            let mid = picket_api::ids::object_id(body.as_bytes());
            manifest_ids.insert(*label, mid.clone());
            manifests_to_insert.push((mid, idx as i64 + 1, body));
        }
    }

    type WindowSpec = (String, String, String, Option<String>, Option<String>);
    let win_specs: Vec<WindowSpec> = vec![
        (
            "aa00000000000001".into(),
            manifest_ids["query_later_neg"].clone(),
            started_neg6.clone(),
            None,
            Some(query_neg1),
        ),
        (
            "aa00000000000002".into(),
            manifest_ids["boundary_at"].clone(),
            started_neg6.clone(),
            Some(cutoff_neg5_s.clone()),
            Some(query_neg6.clone()),
        ),
        (
            "aa00000000000003".into(),
            manifest_ids["expired_neg"].clone(),
            started_neg6.clone(),
            Some(closed_before),
            Some(query_neg6),
        ),
        (
            "aa00000000000004".into(),
            manifest_ids["pos_year"].clone(),
            started_neg6,
            None,
            Some(cutoff_zero_s.clone()),
        ),
        (
            "aa00000000000005".into(),
            manifest_ids["open_later_neg"].clone(),
            started_neg1,
            None,
            None,
        ),
    ];

    let all_heads: Vec<String> = head_ids.values().cloned().collect();
    let old_ts_db = old_ver_ts.clone();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            for (blob, size) in &reg_blobs {
                picket_core::blobs::register_at(
                    &tx,
                    blob,
                    picket_core::blobs::kind::BUNDLE,
                    *size,
                    &old_ts_db,
                )?;
            }
            for head in &all_heads {
                tx.execute(
                    "INSERT INTO bundle_versions
                       (bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at, superseded_at)
                     VALUES ('pin', ?1, '{}', '{}', 'def', ?2, ?2)",
                    rusqlite::params![head, old_ts_db],
                )?;
                tx.execute(
                    "INSERT INTO bundle_version_blobs(bundle_id, head_id, blake3) VALUES ('pin', ?1, ?1)",
                    [head],
                )?;
            }
            for (mid, seq, body) in &manifests_to_insert {
                tx.execute(
                    "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
                     VALUES (?1, 'e-pin', ?2, ?3, ?4)",
                    rusqlite::params![mid, seq, old_ts_db, body],
                )?;
            }
            for (i, (aid, mid, started, closed, last_q)) in win_specs.iter().enumerate() {
                tx.execute(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind, target_object_id,
                         start_seq, started_at, closed_at, last_query_at, status, dirty
                     ) VALUES ('e-pin', ?1, ?2, 'attempt', ?3, ?4, ?5, ?6, ?7, 'open', 0)",
                    rusqlite::params![aid, format!("boot-{i}"), mid, i as i64 + 1, started, closed, last_q],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let pinned_at = |cutoff: String| {
        let st = c.state.clone();
        async move {
            st.db
                .read(move |conn| Ok::<_, anyhow::Error>(pinned_revisions(conn, &cutoff)?))
                .await
                .unwrap()
        }
    };
    let head_set = |names: &[&str]| -> BTreeSet<(String, String)> {
        names
            .iter()
            .map(|n| ("pin".to_string(), head_ids[n].clone()))
            .collect()
    };

    // 1. At Timestamp::MIN every negative and year-0 window is temporally >= cutoff.
    assert_eq!(
        pinned_at(cutoff_min_s).await.bundles,
        head_set(&[
            "query_later_neg",
            "boundary_at",
            "expired_neg",
            "pos_year",
            "open_later_neg",
        ]),
        "Timestamp::MIN cutoff pins every window at or after Timestamp::MIN"
    );

    // 2. At -000005-06-15T12:00:00Z, lexical `max` and lexical `>=` fail on both
    // `query_later_neg` (later negative year in last_query_at) and `expired_neg` (older negative
    // year in started_at/closed_at); temporal ordering pins the four active windows and drops only
    // `expired_neg`.
    assert_eq!(
        pinned_at(cutoff_neg5_s).await.bundles,
        head_set(&["query_later_neg", "boundary_at", "pos_year", "open_later_neg"]),
        "negative-year cutoff pins active boundary/query windows and excludes expired negative window"
    );

    // 3. At 0000-01-01T00:00:00Z, only the window with a year-0 `last_query_at` remains pinned.
    assert_eq!(
        pinned_at(cutoff_zero_s).await.bundles,
        head_set(&["pos_year"]),
        "year-0 cutoff excludes all negative-year windows and keeps year-0 query window"
    );

    // 4. End-to-end `BundleRetention` at `cutoff_neg5 + query_logs`: the four pinned heads stay in
    // `bundle_versions` (stamped `last_used_at = now`) and keep their blobs on disk, while the
    // expired-window head and unpinned head are collected along with their blobs.
    let log_window = c.state.settings().retention.query_logs.as_duration();
    let run_now = cutoff_neg5.checked_add(log_window).unwrap();
    let run_now_s = picket_core::util::ts(&run_now);
    let cx = RetentionCx {
        clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(run_now))).into(),
        settings: c.state.settings(),
    };
    let hook = BundleRetention::of(&c.state);
    while hook.step(&cx).await.unwrap() == Step::More {}

    let versions: BTreeMap<String, Option<String>> = c
        .state
        .db
        .read(|conn| {
            let mut stmt =
                conn.prepare("SELECT head_id, last_used_at FROM bundle_versions WHERE bundle_id = 'pin'")?;
            let map = stmt
                .query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                })?
                .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
            Ok::<_, anyhow::Error>(map)
        })
        .await
        .unwrap();

    for kept in ["query_later_neg", "boundary_at", "pos_year", "open_later_neg"] {
        let h = &head_ids[kept];
        assert_eq!(
            versions.get(h),
            Some(&Some(run_now_s.clone())),
            "pinned head {kept} ({h}) stays and is stamped in use"
        );
        let h_q = h.clone();
        let row = c
            .state
            .db
            .read(move |conn| picket_core::blobs::info(conn, &h_q))
            .await
            .unwrap();
        assert!(row.is_some(), "pinned head blob row {kept} stays");
        assert!(
            picket_core::blobs::path(&c.state.data_dir, h).unwrap().exists(),
            "pinned head blob file {kept} stays"
        );
    }
    for dropped in ["expired_neg", "unpinned"] {
        let h = &head_ids[dropped];
        assert!(
            !versions.contains_key(h),
            "unpinned/expired head {dropped} ({h}) is collected"
        );
        let h_q = h.clone();
        let row = c
            .state
            .db
            .read(move |conn| picket_core::blobs::info(conn, &h_q))
            .await
            .unwrap();
        assert!(row.is_none(), "collected head blob row {dropped} removed");
        assert!(
            !picket_core::blobs::path(&c.state.data_dir, h).unwrap().exists(),
            "collected head blob file {dropped} removed"
        );
    }
}

/// #130: real log ingestion (`decode_lines` + `Ingest::store_batch`) and `transition_check`
/// window/bound updates must compute temporal min/max (`AttemptQueries::note`, `Sorted::note_boot`,
/// `activation_windows` and `activation_query_bounds` upserts/transfers) across negative years and
/// year zero so more recent negative-year queries advance `last_query_at` and survive both
/// `EdgesRetention` and `BundleRetention`.
#[tokio::test(flavor = "multi_thread")]
async fn negative_year_query_bounds_and_ingest_preserve_pins_through_retention() {
    use picket_api::edge_config::Manifest;
    use picket_core::clock::ManualTime;
    use picket_core::compiler::retention::BundleRetention;
    use picket_core::edges::EdgesRetention;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    common::wait::park_analysis(&c).await;
    common::settled(&c).await;

    let edge = common::edge::FakeEdge::registered(&c, "edge-neg-ingest").await;
    let boot = "b000000000000001";
    let log_window = c.state.settings().retention.query_logs.as_duration();

    let parse = |s: &str| -> Timestamp { s.parse().unwrap() };
    let fmt = |t: &Timestamp| -> String { picket_core::util::ts(t) };

    let t_old_ver = parse("-000008-01-01T00:00:00Z");
    let t_exp_start = parse("-000006-12-30T00:00:00Z");
    let t_exp_q = parse("-000006-12-30T01:00:00Z");
    let t_exp_close = parse("-000006-12-30T02:00:00Z");
    let t_live_start = parse("-000006-12-30T10:00:00Z");
    let t_live_close = parse("-000006-12-30T11:00:00Z");
    let t_pend_start = parse("-000006-12-31T21:00:00Z");
    let t_pend_q1 = parse("-000006-12-31T22:00:00Z");
    let t_live_q1 = parse("-000006-12-31T23:00:00Z");
    let t_live_q2 = parse("-000005-01-01T01:00:00Z");
    let t_pend_close = parse("-000005-01-01T02:00:00Z");
    let t_cutoff_neg5 = parse("-000005-01-01T04:00:00Z");
    let t_pend_q2 = parse("-000005-01-01T05:00:00Z");
    let t_live_q3 = parse("-000005-01-01T06:00:00Z");
    let t_y0_start = parse("-000001-12-31T22:00:00Z");
    let t_y0_q1 = parse("-000001-12-31T23:00:00Z");
    let t_y0_cutoff = parse("0000-01-01T00:00:00Z");
    let t_y0_q2 = parse("0000-01-01T01:00:00Z");

    let labels = ["live_neg5", "pending_bounds", "year0", "expired_neg6"];
    let mut head_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut manifest_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut reg_blobs: Vec<(String, u64)> = Vec::new();
    let mut manifests_to_insert: Vec<(String, i64, String)> = Vec::new();
    for (idx, label) in labels.iter().enumerate() {
        let payload = format!("neg-ingest-pin-head-{label}");
        let head = picket_core::blobs::write_file(&c.state.data_dir, payload.as_bytes()).unwrap();
        head_ids.insert(*label, head.clone());
        reg_blobs.push((head.clone(), payload.len() as u64));
        let mut m = Manifest::default();
        m.bundles.insert("negpin".into(), head);
        let body = serde_json::to_string(&m).unwrap();
        let mid = picket_api::ids::object_id(body.as_bytes());
        manifest_ids.insert(*label, mid.clone());
        manifests_to_insert.push((mid, idx as i64 + 1, body));
    }

    let edge_id = edge.id.clone();
    let all_heads: Vec<String> = head_ids.values().cloned().collect();
    let old_ts_s = fmt(&t_old_ver);
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            for (blob, size) in &reg_blobs {
                picket_core::blobs::register_at(
                    &tx,
                    blob,
                    picket_core::blobs::kind::BUNDLE,
                    *size,
                    &old_ts_s,
                )?;
            }
            for head in &all_heads {
                tx.execute(
                    "INSERT INTO bundle_versions
                       (bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at, superseded_at)
                     VALUES ('negpin', ?1, '{}', '{}', 'def', ?2, ?2)",
                    rusqlite::params![head, old_ts_s],
                )?;
                tx.execute(
                    "INSERT INTO bundle_version_blobs(bundle_id, head_id, blake3) VALUES ('negpin', ?1, ?1)",
                    [head],
                )?;
            }
            for (mid, seq, body) in &manifests_to_insert {
                tx.execute(
                    "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![mid, edge_id, seq, old_ts_s, body],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let wire_ts = |at: &Timestamp| -> String {
        // Wire RFC 3339 parser accepts 4-digit non-negative years; negative-year timestamps arrive
        // in production when `decode_lines` clamps edge records to a negative-year core clock.
        let s = fmt(at);
        if s.starts_with('-') {
            "2026-01-01T00:00:00.000000Z".into()
        } else {
            s
        }
    };
    let ev_rec = |b: &str, seq: u64, at: Timestamp, kind: &str, mut fields: serde_json::Value| {
        let m = fields.as_object_mut().unwrap();
        m.insert("t".into(), json!("event"));
        m.insert("ts".into(), json!(wire_ts(&at)));
        m.insert("boot".into(), json!(b));
        m.insert("seq".into(), json!(seq));
        m.insert("kind".into(), json!(kind));
        (at, fields.to_string())
    };
    let q_rec = |b: &str, seq: u64, at: Timestamp, aid: &str| {
        let mut q = common::edge::query(b, seq, &wire_ts(&at), "pin.example", None);
        q["attempt_id"] = json!(aid);
        q["publication_id"] = json!(seq);
        (at, q.to_string())
    };
    let decode_and_store = |edge_id: String, fp: String, recs: Vec<(Timestamp, String)>| {
        let st = c.state.clone();
        async move {
            let mut combined = picket_core::logs::decode::Batch::default();
            for (at, line) in recs {
                let ctx = picket_core::logs::decode::Context {
                    now: at,
                    oldest: picket_core::util::window_start(at, log_window),
                };
                let b = picket_core::logs::decode::decode_lines(
                    line.as_bytes(),
                    &ctx,
                    &picket_core::logs::decode::LIMITS,
                )
                .unwrap();
                assert!(
                    b.dropped.is_empty(),
                    "expected no dropped records for {at}: {:?}",
                    b.dropped
                );
                combined.lines += b.lines;
                if b.last.is_some() {
                    combined.last = b.last;
                }
                combined.records.extend(b.records);
            }
            st.logs.store_batch(&st, &edge_id, &fp, combined).await.unwrap()
        }
    };
    let ingest_lines =
        |recs: Vec<(Timestamp, String)>| decode_and_store(edge.id.clone(), edge.fingerprint.clone(), recs);

    let aid_live = "bb00000000000001";
    let aid_pend = "bb00000000000002";
    let aid_y0 = "bb00000000000003";
    let aid_exp = "bb00000000000004";
    let aid_bound_keep = "bb00000000000005";
    let aid_bound_exp = "bb00000000000006";

    // 1. Same-batch min/max across -6 and -5 (`AttemptQueries::note`) + subsequent batch update
    // (`mark_attempts_dirty_in` UPDATE `activation_windows`). Close `aid_live` in -6 so ONLY its
    // temporally maximized `last_query_at` in -5 keeps it alive at the -5 cutoff.
    let r = ingest_lines(vec![
        ev_rec(
            boot,
            1,
            t_live_start,
            "activation_started",
            json!({
                "attempt_id": aid_live,
                "target_object": manifest_ids["live_neg5"],
                "seq_start": 1,
            }),
        ),
        ev_rec(
            boot,
            2,
            t_live_close,
            "activation_completed",
            json!({
                "attempt_id": aid_live,
                "target_object": manifest_ids["live_neg5"],
                "seq_start": 1,
                "seq_end": 2,
            }),
        ),
        q_rec(boot, 3, t_live_q1, aid_live),
        q_rec(boot, 4, t_live_q2, aid_live),
    ])
    .await;
    assert_eq!((r.events, r.stored), (2, 2));

    let r = ingest_lines(vec![q_rec(boot, 5, t_live_q3, aid_live)]).await;
    assert_eq!(r.stored, 1);

    // 2. Pre-window `activation_query_bounds` INSERT + ON CONFLICT DO UPDATE across -6 and -5,
    // followed by window creation (`consume_pending_query_bounds_in`) and out-of-order
    // `activation_started` (`started_at` temporal min).
    let r = ingest_lines(vec![q_rec(boot, 10, t_pend_q1, aid_pend)]).await;
    assert_eq!(r.stored, 1);
    let r = ingest_lines(vec![q_rec(boot, 11, t_pend_q2, aid_pend)]).await;
    assert_eq!(r.stored, 1);

    let pending_bounds: (String, String) = c
        .state
        .db
        .read({
            let edge_id = edge.id.clone();
            move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_query_bounds
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![edge_id, aid_pend],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            }
        })
        .await
        .unwrap();
    assert_eq!(
        pending_bounds,
        (fmt(&t_pend_q1), fmt(&t_pend_q2)),
        "activation_query_bounds upsert must keep -6 as first_query_at and advance last_query_at to -5"
    );

    let r = ingest_lines(vec![ev_rec(
        boot,
        12,
        t_pend_close,
        "activation_completed",
        json!({
            "attempt_id": aid_pend,
            "target_object": manifest_ids["pending_bounds"],
            "seq_start": 10,
            "seq_end": 12,
        }),
    )])
    .await;
    assert_eq!(r.events, 1);

    let r = ingest_lines(vec![ev_rec(
        boot,
        9,
        t_pend_start,
        "activation_started",
        json!({
            "attempt_id": aid_pend,
            "target_object": manifest_ids["pending_bounds"],
            "seq_start": 9,
        }),
    )])
    .await;
    assert_eq!(r.events, 1);

    // 3. Expired -6 window (closed in -6 so later windows on the same boot do not stamp a newer
    // `closed_at`), plus two pre-window `activation_query_bounds` rows (one kept at -5, one
    // expired at -6), plus a window crossing -1 into year 0.
    let r = ingest_lines(vec![
        ev_rec(
            boot,
            20,
            t_exp_start,
            "activation_started",
            json!({
                "attempt_id": aid_exp,
                "target_object": manifest_ids["expired_neg6"],
                "seq_start": 20,
            }),
        ),
        ev_rec(
            boot,
            21,
            t_exp_close,
            "activation_completed",
            json!({
                "attempt_id": aid_exp,
                "target_object": manifest_ids["expired_neg6"],
                "seq_start": 20,
                "seq_end": 21,
            }),
        ),
        q_rec(boot, 22, t_exp_q, aid_exp),
        q_rec(boot, 23, t_pend_q2, aid_bound_keep),
        q_rec(boot, 24, t_exp_q, aid_bound_exp),
    ])
    .await;
    assert_eq!((r.events, r.stored), (2, 3));

    let r = ingest_lines(vec![
        ev_rec(
            boot,
            30,
            t_y0_start,
            "activation_started",
            json!({
                "attempt_id": aid_y0,
                "target_object": manifest_ids["year0"],
                "seq_start": 30,
            }),
        ),
        q_rec(boot, 31, t_y0_q1, aid_y0),
        q_rec(boot, 32, t_y0_q2, aid_y0),
    ])
    .await;
    assert_eq!((r.events, r.stored), (1, 2));

    // Verify stored timestamps on every ingested window before retention runs.
    let window_bounds = |aid: &'static str| {
        let st = c.state.clone();
        let edge_id = edge.id.clone();
        async move {
            st.db
                .read(move |conn| {
                    Ok::<_, anyhow::Error>(conn.query_row(
                        "SELECT started_at, first_query_at, last_query_at FROM activation_windows
                         WHERE edge_id = ?1 AND attempt_id = ?2",
                        rusqlite::params![edge_id, aid],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, Option<String>>(1)?,
                                r.get::<_, Option<String>>(2)?,
                            ))
                        },
                    )?)
                })
                .await
                .unwrap()
        }
    };
    assert_eq!(
        window_bounds(aid_live).await,
        (fmt(&t_live_start), Some(fmt(&t_live_q1)), Some(fmt(&t_live_q3))),
        "real ingest preserves temporal first/last across -6 and -5"
    );
    assert_eq!(
        window_bounds(aid_pend).await,
        (fmt(&t_pend_start), Some(fmt(&t_pend_q1)), Some(fmt(&t_pend_q2))),
        "transferred bounds and out-of-order activation_started preserve temporal min/max"
    );
    assert_eq!(
        window_bounds(aid_y0).await,
        (fmt(&t_y0_start), Some(fmt(&t_y0_q1)), Some(fmt(&t_y0_q2))),
        "real ingest preserves temporal first/last across -1 and year 0"
    );

    let run_edges_and_bundles_at = |at: Timestamp| {
        let st = c.state.clone();
        async move {
            let cx = RetentionCx {
                clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at))).into(),
                settings: st.settings(),
            };
            let edges_hook = EdgesRetention::of(&st);
            while edges_hook.step(&cx).await.unwrap() == Step::More {}
            let bundle_hook = BundleRetention::of(&st);
            while bundle_hook.step(&cx).await.unwrap() == Step::More {}
        }
    };
    let remaining_ids = |table: &'static str| {
        let st = c.state.clone();
        let edge_id = edge.id.clone();
        async move {
            st.db
                .read(move |conn| {
                    let mut st =
                        conn.prepare(&format!("SELECT attempt_id FROM {table} WHERE edge_id = ?1"))?;
                    let set = st
                        .query_map([&edge_id], |r| r.get::<_, String>(0))?
                        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                    Ok::<_, anyhow::Error>(set)
                })
                .await
                .unwrap()
        }
    };
    let remaining_heads = || {
        let st = c.state.clone();
        async move {
            st.db
                .read(|conn| {
                    let mut st =
                        conn.prepare("SELECT head_id FROM bundle_versions WHERE bundle_id = 'negpin'")?;
                    let set = st
                        .query_map([], |r| r.get::<_, String>(0))?
                        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                    Ok::<_, anyhow::Error>(set)
                })
                .await
                .unwrap()
        }
    };

    // 4. Run EdgesRetention + BundleRetention at cutoff `-000005-01-01T04:00:00Z`:
    // active -5 and year-0 windows/bounds/bundle heads survive; -6 expired window/bound/head go.
    run_edges_and_bundles_at(t_cutoff_neg5.checked_add(log_window).unwrap()).await;
    assert_eq!(
        remaining_ids("activation_windows").await,
        BTreeSet::from([aid_live.into(), aid_pend.into(), aid_y0.into()]),
        "EdgesRetention keeps active -5 and year-0 windows and expires -6 window"
    );
    assert_eq!(
        remaining_ids("activation_query_bounds").await,
        BTreeSet::from([aid_bound_keep.into()]),
        "EdgesRetention keeps active -5 query bound and expires -6 bound"
    );
    assert_eq!(
        remaining_heads().await,
        BTreeSet::from([
            head_ids["live_neg5"].clone(),
            head_ids["pending_bounds"].clone(),
            head_ids["year0"].clone(),
        ]),
        "BundleRetention preserves heads pinned by real negative-year and year-0 ingested queries"
    );
    assert!(
        !picket_core::blobs::path(&c.state.data_dir, &head_ids["expired_neg6"])
            .unwrap()
            .exists(),
        "expired -6 head blob file collected"
    );

    // 5. Advance cutoff to `0000-01-01T00:00:00Z`: only the year-0 window and its pinned head stay.
    run_edges_and_bundles_at(t_y0_cutoff.checked_add(log_window).unwrap()).await;
    assert_eq!(
        remaining_ids("activation_windows").await,
        BTreeSet::from([aid_y0.into()]),
        "year-0 cutoff expires all negative-year windows and keeps year-0 window"
    );
    assert!(
        remaining_ids("activation_query_bounds").await.is_empty(),
        "year-0 cutoff expires remaining negative-year query bound"
    );
    assert_eq!(
        remaining_heads().await,
        BTreeSet::from([head_ids["year0"].clone()]),
        "year-0 cutoff collects unpinned negative-year heads and keeps year-0 head"
    );
    assert!(
        picket_core::blobs::path(&c.state.data_dir, &head_ids["year0"])
            .unwrap()
            .exists(),
        "year-0 pinned head blob stays on disk"
    );

    // 6. Verify `Sorted::note_boot` + `close_older_boots_from_batch_in` across -6 and -5 on an
    // isolated edge so a newer boot in -5 closes an older boot's window started in -6 with
    // `closed_at == -5`.
    let edge2 = common::edge::FakeEdge::registered(&c, "edge-neg-boot").await;
    let boot_old = "b000000000000010";
    let boot_new = "b000000000000011";
    let aid_old_boot = "bb00000000000010";
    decode_and_store(
        edge2.id.clone(),
        edge2.fingerprint.clone(),
        vec![ev_rec(
            boot_old,
            1,
            t_exp_start,
            "activation_started",
            json!({
                "attempt_id": aid_old_boot,
                "target_object": manifest_ids["live_neg5"],
                "seq_start": 1,
            }),
        )],
    )
    .await;
    decode_and_store(
        edge2.id.clone(),
        edge2.fingerprint.clone(),
        vec![
            q_rec(boot_new, 1, t_live_q1, "bb00000000000011"),
            q_rec(boot_new, 2, t_live_q2, "bb00000000000011"),
        ],
    )
    .await;
    let closed_row: (String, Option<String>, Option<String>) = c
        .state
        .db
        .read({
            let edge_id = edge2.id.clone();
            move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT status, close_reason, closed_at FROM activation_windows
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![edge_id, aid_old_boot],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?)
            }
        })
        .await
        .unwrap();
    assert_eq!(
        closed_row,
        ("pending".into(), Some("new_boot".into()), Some(fmt(&t_live_q2))),
        "newer boot batch spanning -6 and -5 must pick -5 max_ts and close -6 predecessor window"
    );
}

/// #130: unmigrated pre-existing `activation_query_bounds` and `activation_windows` rows whose
/// negative-year `first_query_at` / `last_query_at` were stored reversed by earlier lexical
/// `min`/`max` (`first = -5`, `last = -6`) must keep live pins through `pinned_revisions`,
/// `EdgesRetention`, and `BundleRetention`, heal on new ingestion and transfer without losing the
/// live `-5` timestamp, and still expire cleanly once past the cutoff.
#[tokio::test(flavor = "multi_thread")]
async fn unmigrated_reversed_negative_year_bounds_and_windows_preserve_pins_and_heal() {
    use picket_api::edge_config::Manifest;
    use picket_core::clock::ManualTime;
    use picket_core::compiler::retention::BundleRetention;
    use picket_core::edges::EdgesRetention;
    use picket_core::logs::transition_check::pinned_revisions;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    common::wait::park_analysis(&c).await;
    common::settled(&c).await;

    let edge = common::edge::FakeEdge::registered(&c, "edge-legacy-rev").await;
    let boot = "b000000000000020";
    let log_window = c.state.settings().retention.query_logs.as_duration();

    let parse = |s: &str| -> Timestamp { s.parse().unwrap() };
    let fmt = |t: &Timestamp| -> String { picket_core::util::ts(t) };

    let t_old_ver = parse("-000008-01-01T00:00:00Z");
    let t_older_q = parse("-000006-12-30T00:00:00Z");
    let t_neg6_q = parse("-000006-12-31T23:00:00Z");
    let t_neg6_close = parse("-000006-12-31T23:30:00Z");
    let t_neg5_expired = parse("-000005-01-01T02:00:00Z");
    let t_cutoff_neg5 = parse("-000005-01-01T04:00:00Z");
    let t_neg5_live = parse("-000005-01-01T06:00:00Z");
    let t_cutoff_y0 = parse("0000-01-01T00:00:00Z");

    let labels = ["win_readonly", "bound_transfer", "win_ingest", "win_expired"];
    let mut head_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut manifest_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut reg_blobs: Vec<(String, u64)> = Vec::new();
    let mut manifests_to_insert: Vec<(String, i64, String)> = Vec::new();
    for (idx, label) in labels.iter().enumerate() {
        let payload = format!("legacy-reversed-pin-head-{label}");
        let head = picket_core::blobs::write_file(&c.state.data_dir, payload.as_bytes()).unwrap();
        head_ids.insert(*label, head.clone());
        reg_blobs.push((head.clone(), payload.len() as u64));
        let mut m = Manifest::default();
        m.bundles.insert("revpin".into(), head);
        let body = serde_json::to_string(&m).unwrap();
        let mid = picket_api::ids::object_id(body.as_bytes());
        manifest_ids.insert(*label, mid.clone());
        manifests_to_insert.push((mid, idx as i64 + 1, body));
    }

    let aid_win_ro = "cc00000000000001";
    let aid_bound_ro = "cc00000000000002";
    let aid_bound_ing = "cc00000000000003";
    let aid_win_ing = "cc00000000000004";
    let aid_win_exp = "cc00000000000005";
    let aid_bound_exp = "cc00000000000006";

    // Seed old-format reversed rows directly on disk (as written by older lexical min/max on -6/-5):
    // `first_query_at` holds the LATER timestamp (`-5`) while `last_query_at` holds `-6`.
    let edge_id = edge.id.clone();
    let all_heads: Vec<String> = head_ids.values().cloned().collect();
    let old_ts_s = fmt(&t_old_ver);
    let neg6_s = fmt(&t_neg6_q);
    let neg6_close_s = fmt(&t_neg6_close);
    let neg5_live_s = fmt(&t_neg5_live);
    let neg5_exp_s = fmt(&t_neg5_expired);
    let m_ro = manifest_ids["win_readonly"].clone();
    let m_ing = manifest_ids["win_ingest"].clone();
    let m_exp = manifest_ids["win_expired"].clone();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            for (blob, size) in &reg_blobs {
                picket_core::blobs::register_at(
                    &tx,
                    blob,
                    picket_core::blobs::kind::BUNDLE,
                    *size,
                    &old_ts_s,
                )?;
            }
            for head in &all_heads {
                tx.execute(
                    "INSERT INTO bundle_versions
                       (bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at, superseded_at)
                     VALUES ('revpin', ?1, '{}', '{}', 'def', ?2, ?2)",
                    rusqlite::params![head, old_ts_s],
                )?;
                tx.execute(
                    "INSERT INTO bundle_version_blobs(bundle_id, head_id, blake3) VALUES ('revpin', ?1, ?1)",
                    [head],
                )?;
            }
            for (mid, seq, body) in &manifests_to_insert {
                tx.execute(
                    "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![mid, edge_id, seq, old_ts_s, body],
                )?;
            }
            // Persisted reversed activation_windows rows (closed in -6, first_query_at = -5, last_query_at = -6).
            for (aid, mid, seq, first_q, last_q) in [
                (aid_win_ro, m_ro.as_str(), 1i64, neg5_live_s.as_str(), neg6_s.as_str()),
                (aid_win_ing, m_ing.as_str(), 2, neg5_live_s.as_str(), neg6_s.as_str()),
                (aid_win_exp, m_exp.as_str(), 3, neg5_exp_s.as_str(), neg6_s.as_str()),
            ] {
                tx.execute(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind, target_object_id,
                         start_seq, end_seq, started_at, closed_at,
                         first_query_at, last_query_at, status, dirty
                     ) VALUES (?1, ?2, ?3, 'attempt', ?4, ?5, ?5, ?6, ?7, ?8, ?9, 'pending', 0)",
                    rusqlite::params![edge_id, aid, boot, mid, seq, neg6_s, neg6_close_s, first_q, last_q],
                )?;
            }
            // Persisted reversed activation_query_bounds rows (`first = -5`, `last = -6`).
            for (aid, first_q, last_q) in [
                (aid_bound_ro, neg5_live_s.as_str(), neg6_s.as_str()),
                (aid_bound_ing, neg5_live_s.as_str(), neg6_s.as_str()),
                (aid_bound_exp, neg5_exp_s.as_str(), neg6_s.as_str()),
            ] {
                tx.execute(
                    "INSERT INTO activation_query_bounds(edge_id, attempt_id, first_query_at, last_query_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![edge_id, aid, first_q, last_q],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // 1. Before ANY recovery or ingestion: `pinned_revisions` conservatively preserves pins for
    // every unrecovered reversed year `-5` window (including `win_expired`, whose reversed
    // `(-5 02:00, -6 23:00)` could have omitted a later year `-5` event until `EdgesRetention`
    // checks retained partitions).
    let cutoff_s = fmt(&t_cutoff_neg5);
    let pinned = c
        .state
        .db
        .read(move |conn| Ok::<_, anyhow::Error>(pinned_revisions(conn, &cutoff_s)?))
        .await
        .unwrap();
    assert_eq!(
        pinned.bundles,
        BTreeSet::from([
            ("revpin".into(), head_ids["win_readonly"].clone()),
            ("revpin".into(), head_ids["win_ingest"].clone()),
            ("revpin".into(), head_ids["win_expired"].clone()),
        ]),
        "pinned_revisions conservatively pins unrecovered reversed year -5 rows before recovery"
    );

    // 2. Run EdgesRetention + BundleRetention at cutoff `-5 (04:00)` BEFORE touching readonly rows:
    // live reversed rows survive (windows, query bounds, and bundle heads), while expired reversed
    // rows (`aid_win_exp`, `aid_bound_exp`, `win_expired` head) are deleted.
    let run_edges_and_bundles_at = |at: Timestamp| {
        let st = c.state.clone();
        async move {
            let cx = RetentionCx {
                clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at))).into(),
                settings: st.settings(),
            };
            let edges_hook = EdgesRetention::of(&st);
            while edges_hook.step(&cx).await.unwrap() == Step::More {}
            let bundle_hook = BundleRetention::of(&st);
            while bundle_hook.step(&cx).await.unwrap() == Step::More {}
        }
    };
    let ids_in = |table: &'static str| {
        let st = c.state.clone();
        let edge_id = edge.id.clone();
        async move {
            st.db
                .read(move |conn| {
                    let mut st =
                        conn.prepare(&format!("SELECT attempt_id FROM {table} WHERE edge_id = ?1"))?;
                    let set = st
                        .query_map([&edge_id], |r| r.get::<_, String>(0))?
                        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                    Ok::<_, anyhow::Error>(set)
                })
                .await
                .unwrap()
        }
    };
    let remaining_heads = || {
        let st = c.state.clone();
        async move {
            st.db
                .read(|conn| {
                    let mut st =
                        conn.prepare("SELECT head_id FROM bundle_versions WHERE bundle_id = 'revpin'")?;
                    let set = st
                        .query_map([], |r| r.get::<_, String>(0))?
                        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                    Ok::<_, anyhow::Error>(set)
                })
                .await
                .unwrap()
        }
    };

    run_edges_and_bundles_at(t_cutoff_neg5.checked_add(log_window).unwrap()).await;
    assert_eq!(
        ids_in("activation_windows").await,
        BTreeSet::from([aid_win_ro.into(), aid_win_ing.into()]),
        "unmigrated reversed live windows survive EdgesRetention while expired reversed window goes"
    );
    assert_eq!(
        ids_in("activation_query_bounds").await,
        BTreeSet::from([aid_bound_ro.into(), aid_bound_ing.into()]),
        "unmigrated reversed live query bounds survive EdgesRetention while expired reversed bound goes"
    );
    assert_eq!(
        remaining_heads().await,
        BTreeSet::from([head_ids["win_readonly"].clone(), head_ids["win_ingest"].clone()]),
        "BundleRetention keeps unmigrated reversed live heads and collects expired/unpinned heads"
    );

    // Re-register `bound_transfer` version+blob so we can verify its transferred pin survives too.
    let bt_head = head_ids["bound_transfer"].clone();
    let bt_len = b"legacy-reversed-pin-head-bound_transfer".len() as u64;
    let bt_old = fmt(&t_old_ver);
    picket_core::blobs::write_file(&c.state.data_dir, b"legacy-reversed-pin-head-bound_transfer").unwrap();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            picket_core::blobs::register_at(&tx, &bt_head, picket_core::blobs::kind::BUNDLE, bt_len, &bt_old)?;
            tx.execute(
                "INSERT INTO bundle_versions
                   (bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at, superseded_at)
                 VALUES ('revpin', ?1, '{}', '{}', 'def', ?2, ?2)",
                rusqlite::params![bt_head, bt_old],
            )?;
            tx.execute(
                "INSERT INTO bundle_version_blobs(bundle_id, head_id, blake3) VALUES ('revpin', ?1, ?1)",
                [&bt_head],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let read_pair = |table: &'static str, aid: &'static str| {
        let st = c.state.clone();
        let edge_id = edge.id.clone();
        async move {
            st.db
                .read(move |conn| {
                    Ok::<_, anyhow::Error>(conn.query_row(
                        &format!(
                            "SELECT first_query_at, last_query_at FROM {table} WHERE edge_id = ?1 AND attempt_id = ?2"
                        ),
                        rusqlite::params![edge_id, aid],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                    )?)
                })
                .await
                .unwrap()
        }
    };

    // 3. Re-seed `aid_bound_ing`, `aid_win_ing`, and `aid_bound_ro` back into their unmigrated
    // reversed state (since step 2's `EdgesRetention` already repaired them) so step 3 genuinely
    // verifies new earlier-timestamp ingestion and transfer healing unmigrated reversed rows via
    // real `decode_lines` + `store_batch`.
    {
        let eid = edge.id.clone();
        let neg5_s = fmt(&t_neg5_live);
        let neg6_s = fmt(&t_neg6_q);
        c.state
            .db
            .write(move |conn| {
                let tx = conn.transaction()?;
                tx.execute(
                    "UPDATE activation_windows
                     SET first_query_at = ?1, last_query_at = ?2
                     WHERE edge_id = ?3 AND attempt_id = ?4",
                    rusqlite::params![neg5_s, neg6_s, eid, aid_win_ing],
                )?;
                for aid in [aid_bound_ing, aid_bound_ro] {
                    tx.execute(
                        "UPDATE activation_query_bounds
                         SET first_query_at = ?1, last_query_at = ?2
                         WHERE edge_id = ?3 AND attempt_id = ?4",
                        rusqlite::params![neg5_s, neg6_s, eid, aid],
                    )?;
                }
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }
    assert_eq!(
        read_pair("activation_query_bounds", aid_bound_ing).await,
        (fmt(&t_neg5_live), fmt(&t_neg6_q))
    );
    assert_eq!(
        read_pair("activation_windows", aid_win_ing).await,
        (fmt(&t_neg5_live), fmt(&t_neg6_q))
    );
    assert_eq!(
        read_pair("activation_query_bounds", aid_bound_ro).await,
        (fmt(&t_neg5_live), fmt(&t_neg6_q))
    );

    let decode_one = |at: Timestamp, line: String| {
        let ctx = picket_core::logs::decode::Context {
            now: at,
            oldest: picket_core::util::window_start(at, log_window),
        };
        let b = picket_core::logs::decode::decode_lines(
            line.as_bytes(),
            &ctx,
            &picket_core::logs::decode::LIMITS,
        )
        .unwrap();
        assert!(b.dropped.is_empty(), "{:?}", b.dropped);
        b
    };
    let make_q = |seq: u64, aid: &str| {
        let mut q = common::edge::query(boot, seq, "2026-01-01T00:00:00.000000Z", "heal.example", None);
        q["attempt_id"] = json!(aid);
        q["publication_id"] = json!(seq);
        q.to_string()
    };
    let ev_close = json!({
        "t": "event",
        "ts": "2026-01-01T00:00:00.000000Z",
        "boot": boot,
        "seq": 30,
        "kind": "activation_completed",
        "attempt_id": aid_bound_ro,
        "target_object": manifest_ids["bound_transfer"],
        "seq_start": 25,
        "seq_end": 30,
    })
    .to_string();

    for (at, line) in [
        (t_older_q, make_q(20, aid_bound_ing)),
        (t_older_q, make_q(21, aid_win_ing)),
        (t_neg6_close, ev_close),
    ] {
        let batch = decode_one(at, line);
        c.state
            .logs
            .store_batch(&c.state, &edge.id, &edge.fingerprint, batch)
            .await
            .unwrap();
    }
    assert_eq!(
        read_pair("activation_query_bounds", aid_bound_ing).await,
        (fmt(&t_older_q), fmt(&t_neg5_live)),
        "new earlier query into reversed activation_query_bounds heals bounds and keeps live -5"
    );
    assert_eq!(
        read_pair("activation_windows", aid_win_ing).await,
        (fmt(&t_older_q), fmt(&t_neg5_live)),
        "new earlier query into reversed activation_windows heals bounds and keeps live -5"
    );
    assert_eq!(
        read_pair("activation_windows", aid_bound_ro).await,
        (fmt(&t_neg6_q), fmt(&t_neg5_live)),
        "consuming reversed activation_query_bounds normalizes bounds onto activation_windows"
    );

    // Transferred pin survives EdgesRetention + BundleRetention at cutoff -5 (04:00).
    run_edges_and_bundles_at(t_cutoff_neg5.checked_add(log_window).unwrap()).await;
    assert_eq!(
        ids_in("activation_windows").await,
        BTreeSet::from([aid_win_ro.into(), aid_win_ing.into(), aid_bound_ro.into()]),
    );
    assert_eq!(
        remaining_heads().await,
        BTreeSet::from([
            head_ids["win_readonly"].clone(),
            head_ids["win_ingest"].clone(),
            head_ids["bound_transfer"].clone(),
        ]),
        "transferred reversed bound keeps its bundle head pinned through BundleRetention"
    );

    // 4. Advance cutoff to year 0: every -5 row expires cleanly and all bundle heads are collected.
    run_edges_and_bundles_at(t_cutoff_y0.checked_add(log_window).unwrap()).await;
    assert!(ids_in("activation_windows").await.is_empty());
    assert!(ids_in("activation_query_bounds").await.is_empty());
    assert!(remaining_heads().await.is_empty());
}

/// #130: `log_clamped.hour` stores Core-formatted signed-year timestamps when an edge record is
/// clamped to a negative-year core clock. Retrying the same `(edge, boot, seq)` after a year
/// rollover (`-6 -> -5` and `-1 -> 0000`) must read `log_clamped.hour` via `parse_stored_ts`,
/// preserve the original partition, deduplicate cleanly without creating a second partition or
/// advancing query bounds into the new year, and survive `RetentionJob` inside the log window.
#[tokio::test(flavor = "multi_thread")]
async fn clamped_signed_year_retry_preserves_partition_dedup_and_bounds_across_rollover() {
    use picket_core::clock::ManualTime;
    use picket_core::retention::RetentionJob;
    use picket_core::scheduler::{HeavyJob, Step};
    use serde_json::json;

    let parse = |s: &str| -> Timestamp { s.parse().unwrap() };
    let fmt = |t: &Timestamp| -> String { picket_core::util::ts(t) };

    let t_neg6_first = parse("-000006-12-31T23:59:00Z");
    let t_neg5_retry = parse("-000005-01-01T00:05:00Z");
    let t_neg1_first = parse("-000001-12-31T23:59:00Z");
    let t_y0_retry = parse("0000-01-01T00:05:00Z");

    let time = ManualTime::starting_at(t_neg6_first);
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    common::wait::park_analysis(&c).await;
    common::settled(&c).await;

    let edge = common::edge::FakeEdge::registered(&c, "edge-clamped-rollover").await;
    let boot = "b000000000000030";
    let log_window = c.state.settings().retention.query_logs.as_duration();

    let send_clamped = |at: Timestamp, seq: u64, aid: &str| {
        let st = c.state.clone();
        let edge_id = edge.id.clone();
        let fp = edge.fingerprint.clone();
        let mut q = common::edge::query(boot, seq, "2026-01-01T00:00:00.000000Z", "retry.example", None);
        q["attempt_id"] = json!(aid);
        q["publication_id"] = json!(seq);
        let line = q.to_string();
        async move {
            let ctx = picket_core::logs::decode::Context {
                now: at,
                oldest: picket_core::util::window_start(at, log_window),
            };
            let batch = picket_core::logs::decode::decode_lines(
                line.as_bytes(),
                &ctx,
                &picket_core::logs::decode::LIMITS,
            )
            .unwrap();
            assert!(batch.dropped.is_empty(), "{:?}", batch.dropped);
            st.logs.store_batch(&st, &edge_id, &fp, batch).await.unwrap()
        }
    };

    // Case 1: rollover from `-000006-12-31T23:59:00Z` to `-000005-01-01T00:05:00Z`.
    let aid_neg = "dd00000000000001";
    let r1 = send_clamped(t_neg6_first, 7, aid_neg).await;
    assert_eq!((r1.stored, r1.duplicates), (1, 0));

    // Run full `RetentionJob` at `-000005-01-01T00:05:00Z`: `log_clamped` pin must NOT be deleted.
    time.step_wall(t_neg5_retry - time.now());
    let mut ret = RetentionJob::of(&c.state, false);
    while ret.step().await.unwrap() == Step::More {}

    let clamped_hour: String = c
        .state
        .db
        .read({
            let edge_id = edge.id.clone();
            move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT hour FROM log_clamped WHERE edge_id = ?1 AND boot = ?2 AND lo = 7",
                    rusqlite::params![edge_id, boot],
                    |r| r.get(0),
                )?)
            }
        })
        .await
        .unwrap();
    assert_eq!(clamped_hour, "-000006-12-31T23:00:00.000000Z");

    // Retry the exact same `(edge, boot, seq = 7)` after the `-6 -> -5` rollover.
    let r2 = send_clamped(t_neg5_retry, 7, aid_neg).await;
    assert_eq!(
        (r2.stored, r2.duplicates),
        (0, 1),
        "signed-year clamped retry must hit original partition and deduplicate cleanly"
    );

    let store = c.state.logs.writer().store().clone();
    let hours: Vec<Timestamp> = store.list().unwrap().into_iter().map(|(h, _)| h).collect();
    let h_neg6 = picket_core::logs::partition::hour_start(&t_neg6_first);
    assert_eq!(
        hours,
        vec![h_neg6],
        "retry must not create a duplicate -000005-01-01T00 partition"
    );
    let count_neg6: i64 = store
        .open(&h_neg6, false)
        .unwrap()
        .unwrap()
        .conn
        .query_row(
            "SELECT count(*) FROM events WHERE edge_id = ?1 AND boot = ?2 AND seq = 7",
            rusqlite::params![edge.id, boot],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count_neg6, 1);

    let bounds_neg: (String, String) = c
        .state
        .db
        .read({
            let edge_id = edge.id.clone();
            move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_query_bounds
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![edge_id, aid_neg],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            }
        })
        .await
        .unwrap();
    assert_eq!(
        bounds_neg,
        (fmt(&t_neg6_first), "-000006-12-31T23:59:59.999999Z".into()),
        "retry stays pinned inside -6 hour and never advances bounds into -5"
    );

    // Case 2: rollover from `-000001-12-31T23:59:00Z` across year zero to `0000-01-01T00:05:00Z`.
    let aid_y0 = "dd00000000000002";
    time.step_wall(t_neg1_first - time.now());
    let r3 = send_clamped(t_neg1_first, 8, aid_y0).await;
    assert_eq!((r3.stored, r3.duplicates), (1, 0));

    time.step_wall(t_y0_retry - time.now());
    let r4 = send_clamped(t_y0_retry, 8, aid_y0).await;
    assert_eq!(
        (r4.stored, r4.duplicates),
        (0, 1),
        "signed-year clamped retry across year zero must deduplicate in -000001-12-31T23"
    );

    let hours2: Vec<Timestamp> = store.list().unwrap().into_iter().map(|(h, _)| h).collect();
    let h_neg1 = picket_core::logs::partition::hour_start(&t_neg1_first);
    assert_eq!(
        hours2,
        vec![h_neg6, h_neg1],
        "retry across year zero must not create a 0000-01-01T00 partition"
    );
    let bounds_y0: (String, String) = c
        .state
        .db
        .read({
            let edge_id = edge.id.clone();
            move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_query_bounds
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![edge_id, aid_y0],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            }
        })
        .await
        .unwrap();
    assert_eq!(
        bounds_y0,
        (fmt(&t_neg1_first), "-000001-12-31T23:59:59.999999Z".into()),
        "retry stays pinned inside -000001-12-31T23 and never advances bounds into year 0"
    );

    // Case 3: negative-year `log_clamped` retention cutoff at year `-5` deletes a year `-6` pin
    // while keeping a newer year `-4` pin (catching lexical negative-year reversal in cleanup).
    let t_neg4 = parse("-000004-01-01T00:00:00Z");
    let t_cutoff_neg5 = parse("-000005-06-01T00:00:00Z");
    {
        let eid = edge.id.clone();
        let neg4_s = fmt(&t_neg4);
        c.state
            .db
            .write(move |conn| {
                conn.execute(
                    "INSERT INTO log_clamped(edge_id, boot, lo, hi, hour)
                     VALUES (?1, ?2, 99, 99, ?3)",
                    rusqlite::params![eid, boot, neg4_s],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }
    let at_cutoff_neg5 = t_cutoff_neg5.checked_add(log_window).unwrap();
    time.step_wall(at_cutoff_neg5 - time.now());
    let mut ret_neg5 = RetentionJob::of(&c.state, false);
    while ret_neg5.step().await.unwrap() == Step::More {}
    let remaining_seqs: Vec<i64> = c
        .state
        .db
        .read({
            let eid = edge.id.clone();
            move |conn| {
                let mut st = conn.prepare(
                    "SELECT lo FROM log_clamped WHERE edge_id = ?1 AND boot = ?2 ORDER BY lo",
                )?;
                let v = st
                    .query_map(rusqlite::params![eid, boot], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok::<_, anyhow::Error>(v)
            }
        })
        .await
        .unwrap();
    assert_eq!(
        remaining_seqs,
        vec![8, 99],
        "year -5 retention cutoff deletes year -6 pin (seq 7) and keeps newer year -4 (seq 99) and -1 (seq 8) pins"
    );
}

/// #130: pre-upgrade multi-event negative-year bounds (`-6 23:00`, `-5 02:00`, `-5 06:00`) stored
/// by lexical `min`/`max` as `first = -5 02:00, last = -6 23:00` completely omitted `-5 06:00`.
/// At cutoff `-5 04:00`:
/// - `pinned_revisions` + `BundleRetention` conservatively preserve pins even before recovery;
/// - `store_batch` recovers `-5 06:00` before mutating or transferring a reversed row;
/// - `EdgesRetention` recovers exact bounds from retained partitions (`events` and
///   `transition_only`) for active (`open`), `pending`, and pre-window `activation_query_bounds`
///   rows, keeping rows with `-5 06:00` pinned while expiring reversed rows whose retained events
///   truly stopped at `-5 02:00`, and later expiring the recovered `-5 06:00` rows once cutoff
///   moves past `06:00`.
#[tokio::test(flavor = "multi_thread")]
async fn legacy_multi_event_negative_year_bounds_recover_omitted_latest_and_preserve_pins() {
    use picket_api::edge_config::Manifest;
    use picket_core::clock::ManualTime;
    use picket_core::compiler::retention::BundleRetention;
    use picket_core::edges::EdgesRetention;
    use picket_core::logs::transition_check::pinned_revisions;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    common::wait::park_analysis(&c).await;
    common::settled(&c).await;

    let edge = common::edge::FakeEdge::registered(&c, "edge-legacy-multi").await;
    let boot = "b000000000000040";
    let log_window = c.state.settings().retention.query_logs.as_duration();

    let parse = |s: &str| -> Timestamp { s.parse().unwrap() };
    let fmt = |t: &Timestamp| -> String { picket_core::util::ts(t) };

    let t_old_ver = parse("-000008-01-01T00:00:00Z");
    let t_older_q = parse("-000006-12-31T22:00:00Z");
    let t_q1_neg6 = parse("-000006-12-31T23:00:00Z");
    let t_neg6_close = parse("-000006-12-31T23:30:00Z");
    let t_q2_neg5 = parse("-000005-01-01T02:00:00Z");
    let t_cutoff_04 = parse("-000005-01-01T04:00:00Z");
    let t_q3_neg5 = parse("-000005-01-01T06:00:00Z");
    let t_cutoff_07 = parse("-000005-01-01T07:00:00Z");

    let labels = [
        "open_win",
        "pending_win",
        "ingest_win",
        "transfer_bound",
        "true_expired",
    ];
    let mut head_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut manifest_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut reg_blobs: Vec<(String, u64)> = Vec::new();
    let mut manifests_to_insert: Vec<(String, i64, String)> = Vec::new();
    for (idx, label) in labels.iter().enumerate() {
        let payload = format!("legacy-multi-event-head-{label}");
        let head = picket_core::blobs::write_file(&c.state.data_dir, payload.as_bytes()).unwrap();
        head_ids.insert(*label, head.clone());
        reg_blobs.push((head.clone(), payload.len() as u64));
        let mut m = Manifest::default();
        m.bundles.insert("multipin".into(), head);
        let body = serde_json::to_string(&m).unwrap();
        let mid = picket_api::ids::object_id(body.as_bytes());
        manifest_ids.insert(*label, mid.clone());
        manifests_to_insert.push((mid, idx as i64 + 1, body));
    }

    let aid_open = "ee00000000000001";
    let aid_pending = "ee00000000000002";
    let aid_ingest_win = "ee00000000000003";
    let aid_bound_ro = "ee00000000000004";
    let aid_bound_xfer = "ee00000000000005";
    let aid_win_exp = "ee00000000000006";
    let aid_bound_exp = "ee00000000000007";

    // Write retained log partitions holding the 3 old queries (`-6 23:00`, `-5 02:00`, `-5 06:00`)
    // for live attempts (covering both `events` and `transition_only`), and only the first 2
    // queries (`-6 23:00`, `-5 02:00`) for the truly-expired attempts.
    let store = c.state.logs.writer().store().clone();
    let mut seq = 1i64;
    let mut seed_partition_row = |ts: Timestamp, aid: &str, transition_only: bool| {
        let hour = picket_core::logs::partition::hour_start(&ts);
        let p = store.open(&hour, true).unwrap().unwrap();
        let ts_s = fmt(&ts);
        if transition_only {
            p.conn
                .execute(
                    "INSERT INTO transition_only(edge_id, boot, seq, ts, qname, decision, attempt_id)
                     VALUES (?1, ?2, ?3, ?4, 'multi.example', 'allow', ?5)",
                    rusqlite::params![edge.id, boot, seq, ts_s, aid],
                )
                .unwrap();
        } else {
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, attempt_id)
                     VALUES (?1, ?2, ?3, ?4, 'multi.example', 'allow', ?5)",
                    rusqlite::params![edge.id, boot, seq, ts_s, aid],
                )
                .unwrap();
        }
        seq += 1;
    };
    for (aid, has_06, to_06) in [
        (aid_open, true, false),
        (aid_pending, true, true), // 06:00 lives in `transition_only`
        (aid_ingest_win, true, false),
        (aid_bound_ro, true, false),
        (aid_bound_xfer, true, false),
        (aid_win_exp, false, false),
        (aid_bound_exp, false, false),
    ] {
        seed_partition_row(t_q1_neg6, aid, false);
        seed_partition_row(t_q2_neg5, aid, false);
        if has_06 {
            seed_partition_row(t_q3_neg5, aid, to_06);
        }
    }

    // Seed pre-upgrade reversed rows directly into `core.db` where lexical `min`/`max` stored
    // `(first = -5 02:00, last = -6 23:00)` and omitted `-5 06:00` from both columns.
    let edge_id = edge.id.clone();
    let all_heads: Vec<String> = head_ids.values().cloned().collect();
    let old_ts_s = fmt(&t_old_ver);
    let q1_s = fmt(&t_q1_neg6);
    let close_s = fmt(&t_neg6_close);
    let q2_s = fmt(&t_q2_neg5);
    let m_open = manifest_ids["open_win"].clone();
    let m_pend = manifest_ids["pending_win"].clone();
    let m_ing = manifest_ids["ingest_win"].clone();
    let m_exp = manifest_ids["true_expired"].clone();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            for (blob, size) in &reg_blobs {
                picket_core::blobs::register_at(
                    &tx,
                    blob,
                    picket_core::blobs::kind::BUNDLE,
                    *size,
                    &old_ts_s,
                )?;
            }
            for head in &all_heads {
                tx.execute(
                    "INSERT INTO bundle_versions
                       (bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at, superseded_at)
                     VALUES ('multipin', ?1, '{}', '{}', 'def', ?2, ?2)",
                    rusqlite::params![head, old_ts_s],
                )?;
                tx.execute(
                    "INSERT INTO bundle_version_blobs(bundle_id, head_id, blake3) VALUES ('multipin', ?1, ?1)",
                    [head],
                )?;
            }
            for (mid, pub_seq, body) in &manifests_to_insert {
                tx.execute(
                    "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![mid, edge_id, pub_seq, old_ts_s, body],
                )?;
            }
            for (aid, mid, start_seq, status, closed) in [
                (aid_open, m_open.as_str(), 1i64, "open", None),
                (aid_pending, m_pend.as_str(), 2, "pending", Some(close_s.as_str())),
                (aid_ingest_win, m_ing.as_str(), 3, "pending", Some(close_s.as_str())),
                (aid_win_exp, m_exp.as_str(), 4, "pending", Some(close_s.as_str())),
            ] {
                tx.execute(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind, target_object_id,
                         start_seq, end_seq, started_at, closed_at,
                         first_query_at, last_query_at, status, dirty
                     ) VALUES (?1, ?2, ?3, 'attempt', ?4, ?5, ?5, ?6, ?7, ?8, ?9, ?10, 0)",
                    rusqlite::params![edge_id, aid, boot, mid, start_seq, q1_s, closed, q2_s, q1_s, status],
                )?;
            }
            for aid in [aid_bound_ro, aid_bound_xfer, aid_bound_exp] {
                tx.execute(
                    "INSERT INTO activation_query_bounds(edge_id, attempt_id, first_query_at, last_query_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![edge_id, aid, q2_s, q1_s],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // 1. Before EdgesRetention runs: `pinned_revisions` and `BundleRetention` at cutoff `-5 04:00`
    // MUST conservatively preserve pins for all unrecovered reversed windows in year `-5` (even
    // though both stored columns `-5 02:00` and `-6 23:00` are `< -5 04:00`).
    let cutoff_04_s = fmt(&t_cutoff_04);
    let pre_pinned = c
        .state
        .db
        .read(move |conn| Ok::<_, anyhow::Error>(pinned_revisions(conn, &cutoff_04_s)?))
        .await
        .unwrap();
    assert_eq!(
        pre_pinned.bundles,
        BTreeSet::from([
            ("multipin".into(), head_ids["open_win"].clone()),
            ("multipin".into(), head_ids["pending_win"].clone()),
            ("multipin".into(), head_ids["ingest_win"].clone()),
            ("multipin".into(), head_ids["true_expired"].clone()),
        ]),
        "pinned_revisions conservatively pins unrecovered reversed year -5 rows before recovery"
    );

    let run_bundle_only_at = |at: Timestamp| {
        let st = c.state.clone();
        async move {
            let cx = RetentionCx {
                clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at))).into(),
                settings: st.settings(),
            };
            let hook = BundleRetention::of(&st);
            while hook.step(&cx).await.unwrap() == Step::More {}
        }
    };
    let run_edges_and_bundles_at = |at: Timestamp| {
        let st = c.state.clone();
        async move {
            let cx = RetentionCx {
                clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at))).into(),
                settings: st.settings(),
            };
            let edges_hook = EdgesRetention::of(&st);
            while edges_hook.step(&cx).await.unwrap() == Step::More {}
            let bundle_hook = BundleRetention::of(&st);
            while bundle_hook.step(&cx).await.unwrap() == Step::More {}
        }
    };
    let remaining_heads = || {
        let st = c.state.clone();
        async move {
            st.db
                .read(|conn| {
                    let mut st =
                        conn.prepare("SELECT head_id FROM bundle_versions WHERE bundle_id = 'multipin'")?;
                    let set = st
                        .query_map([], |r| r.get::<_, String>(0))?
                        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                    Ok::<_, anyhow::Error>(set)
                })
                .await
                .unwrap()
        }
    };
    let ids_in = |table: &'static str| {
        let st = c.state.clone();
        let edge_id = edge.id.clone();
        async move {
            st.db
                .read(move |conn| {
                    let mut st =
                        conn.prepare(&format!("SELECT attempt_id FROM {table} WHERE edge_id = ?1"))?;
                    let set = st
                        .query_map([&edge_id], |r| r.get::<_, String>(0))?
                        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                    Ok::<_, anyhow::Error>(set)
                })
                .await
                .unwrap()
        }
    };
    let read_pair = |table: &'static str, aid: &'static str| {
        let st = c.state.clone();
        let edge_id = edge.id.clone();
        async move {
            st.db
                .read(move |conn| {
                    Ok::<_, anyhow::Error>(conn.query_row(
                        &format!(
                            "SELECT first_query_at, last_query_at FROM {table} WHERE edge_id = ?1 AND attempt_id = ?2"
                        ),
                        rusqlite::params![edge_id, aid],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                    )?)
                })
                .await
                .unwrap()
        }
    };

    // Running BundleRetention BEFORE EdgesRetention preserves all four conservatively pinned heads.
    run_bundle_only_at(t_cutoff_04.checked_add(log_window).unwrap()).await;
    assert_eq!(
        remaining_heads().await,
        BTreeSet::from([
            head_ids["open_win"].clone(),
            head_ids["pending_win"].clone(),
            head_ids["ingest_win"].clone(),
            head_ids["true_expired"].clone(),
        ]),
        "BundleRetention before EdgesRetention keeps conservatively pinned heads"
    );

    // Re-register `transfer_bound` head so we also test its transferred pin below.
    let tb_head = head_ids["transfer_bound"].clone();
    let tb_len = b"legacy-multi-event-head-transfer_bound".len() as u64;
    let tb_old = fmt(&t_old_ver);
    picket_core::blobs::write_file(&c.state.data_dir, b"legacy-multi-event-head-transfer_bound").unwrap();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            picket_core::blobs::register_at(&tx, &tb_head, picket_core::blobs::kind::BUNDLE, tb_len, &tb_old)?;
            tx.execute(
                "INSERT INTO bundle_versions
                   (bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at, superseded_at)
                 VALUES ('multipin', ?1, '{}', '{}', 'def', ?2, ?2)",
                rusqlite::params![tb_head, tb_old],
            )?;
            tx.execute(
                "INSERT INTO bundle_version_blobs(bundle_id, head_id, blake3) VALUES ('multipin', ?1, ?1)",
                [&tb_head],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // 2. New earlier-timestamp ingest into reversed window (`aid_ingest_win`) and transfer of
    // reversed pending bound (`aid_bound_xfer`) BEFORE `EdgesRetention`: both must recover `-5 06:00`
    // from the retained partitions first rather than normalizing away the reversal marker.
    let decode_one = |at: Timestamp, line: String| {
        let ctx = picket_core::logs::decode::Context {
            now: at,
            oldest: picket_core::util::window_start(at, log_window),
        };
        let b = picket_core::logs::decode::decode_lines(
            line.as_bytes(),
            &ctx,
            &picket_core::logs::decode::LIMITS,
        )
        .unwrap();
        assert!(b.dropped.is_empty(), "{:?}", b.dropped);
        b
    };
    let mut earlier_q = common::edge::query(boot, 200, "2026-01-01T00:00:00.000000Z", "early.example", None);
    earlier_q["attempt_id"] = json!(aid_ingest_win);
    earlier_q["publication_id"] = json!(200);
    let ev_xfer = json!({
        "t": "event",
        "ts": "2026-01-01T00:00:00.000000Z",
        "boot": boot,
        "seq": 201,
        "kind": "activation_completed",
        "attempt_id": aid_bound_xfer,
        "target_object": manifest_ids["transfer_bound"],
        "seq_start": 1,
        "seq_end": 201,
    })
    .to_string();
    for (at, line) in [(t_older_q, earlier_q.to_string()), (t_neg6_close, ev_xfer)] {
        let batch = decode_one(at, line);
        c.state
            .logs
            .store_batch(&c.state, &edge.id, &edge.fingerprint, batch)
            .await
            .unwrap();
    }
    assert_eq!(
        read_pair("activation_windows", aid_ingest_win).await,
        (fmt(&t_older_q), fmt(&t_q3_neg5)),
        "new earlier query recovered omitted -5 06:00 before merging -6 22:00"
    );
    assert_eq!(
        read_pair("activation_windows", aid_bound_xfer).await,
        (fmt(&t_q1_neg6), fmt(&t_q3_neg5)),
        "consuming legacy reversed activation_query_bounds recovered omitted -5 06:00"
    );

    // 3. Run EdgesRetention + BundleRetention 1 minute later (still inside `-5 04:01 < -5 06:00`):
    // - `aid_open`, `aid_pending` (from `transition_only`), `aid_ingest_win`, `aid_bound_xfer`,
    //   and `aid_bound_ro` all recover `-5 06:00` and SURVIVE, with their bundle heads actively
    //   re-stamped `last_used_at = t_step3`.
    // - `aid_win_exp` and `aid_bound_exp` (whose retained events truly stopped at `-5 02:00`)
    //   recover `(-6 23:00, -5 02:00)` and EXPIRE CLEANLY; `true_expired` is no longer pinned
    //   (its `last_used_at` is NOT refreshed to `t_step3` and it is absent from `pinned_revisions`).
    let t_step1 = t_cutoff_04.checked_add(log_window).unwrap();
    let t_step3 = t_step1.checked_add(jiff::SignedDuration::from_mins(1)).unwrap();
    run_edges_and_bundles_at(t_step3).await;
    assert_eq!(
        ids_in("activation_windows").await,
        BTreeSet::from([
            aid_open.into(),
            aid_pending.into(),
            aid_ingest_win.into(),
            aid_bound_xfer.into(),
        ]),
        "open, pending, ingested, and transferred windows survive with recovered -5 06:00 while truly-expired window goes"
    );
    assert_eq!(
        ids_in("activation_query_bounds").await,
        BTreeSet::from([aid_bound_ro.into()]),
        "pending activation_query_bounds row with retained -5 06:00 survives while truly-expired bound goes"
    );
    assert_eq!(
        read_pair("activation_windows", aid_open).await,
        (fmt(&t_q1_neg6), fmt(&t_q3_neg5))
    );
    assert_eq!(
        read_pair("activation_windows", aid_pending).await,
        (fmt(&t_q1_neg6), fmt(&t_q3_neg5))
    );
    assert_eq!(
        read_pair("activation_query_bounds", aid_bound_ro).await,
        (fmt(&t_q1_neg6), fmt(&t_q3_neg5))
    );
    let cutoff_04_post = fmt(&t_cutoff_04);
    let post_pinned = c
        .state
        .db
        .read(move |conn| Ok::<_, anyhow::Error>(pinned_revisions(conn, &cutoff_04_post)?))
        .await
        .unwrap();
    assert_eq!(
        post_pinned.bundles,
        BTreeSet::from([
            ("multipin".into(), head_ids["open_win"].clone()),
            ("multipin".into(), head_ids["pending_win"].clone()),
            ("multipin".into(), head_ids["ingest_win"].clone()),
            ("multipin".into(), head_ids["transfer_bound"].clone()),
        ]),
        "after recovery, only -5 06:00 windows remain pinned; truly-expired window released its pin"
    );
    let last_used: BTreeMap<String, Option<String>> = c
        .state
        .db
        .read(|conn| {
            let mut st =
                conn.prepare("SELECT head_id, last_used_at FROM bundle_versions WHERE bundle_id = 'multipin'")?;
            let map = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?
                .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
            Ok::<_, anyhow::Error>(map)
        })
        .await
        .unwrap();
    for live in ["open_win", "pending_win", "ingest_win", "transfer_bound"] {
        assert_eq!(
            last_used.get(&head_ids[live]),
            Some(&Some(fmt(&t_step3))),
            "live recovered head {live} refreshed in use at step 3"
        );
    }
    assert_eq!(
        last_used.get(&head_ids["true_expired"]),
        Some(&Some(fmt(&t_step1))),
        "truly-expired head is no longer refreshed after recovery released its pin"
    );

    // 4. Advance past `-5 07:00` + `log_window` + `bundle_versions`: all recovered rows expire
    // cleanly and every unpinned bundle version + blob (including `true_expired`) is collected.
    let bundle_window = c.state.settings().retention.bundle_versions.as_duration();
    let t_step4 = t_cutoff_07
        .checked_add(log_window)
        .unwrap()
        .checked_add(bundle_window)
        .unwrap()
        .checked_add(jiff::SignedDuration::from_hours(2))
        .unwrap();
    run_edges_and_bundles_at(t_step4).await;
    assert!(ids_in("activation_windows").await.is_empty());
    assert!(ids_in("activation_query_bounds").await.is_empty());
    assert!(remaining_heads().await.is_empty());
    assert!(
        !picket_core::blobs::path(&c.state.data_dir, &head_ids["true_expired"])
            .unwrap()
            .exists(),
        "truly-expired head blob collected once retention window elapses"
    );
}

/// #130: Offline upgrade with a schema-6 partition (`PRAGMA user_version = 6`, no
/// `transition_only*` tables) where a later transition-only query at `06:10` only survived as a
/// durable hourly count in `transition_counts_json`. Reversed-bounds recovery must fold that
/// hourly bucket conservatively (preserving live manifest/bundle pins past cutoff `04:00` for both
/// `activation_windows` and `activation_query_bounds`), keep schema-7 retained rows precise
/// (`05:10`, expiring at `05:11`), stay idempotent across repeated repair/reopen, and expire
/// cleanly past `07:00`.
#[tokio::test(flavor = "multi_thread")]
async fn legacy_reversed_bounds_recovers_schema6_transition_counts_json_and_preserves_pins() {
    use picket_api::edge_config::Manifest;
    use picket_core::clock::ManualTime;
    use picket_core::compiler::retention::BundleRetention;
    use picket_core::edges::EdgesRetention;
    use picket_core::logs::transition_check::pinned_revisions;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};

    let fmt = picket_core::util::ts;
    let t_old_ver: Timestamp = "-000008-01-01T00:00:00Z".parse().unwrap();
    let t_q1_neg6: Timestamp = "-000006-12-31T23:00:00Z".parse().unwrap();
    let t_neg6_close: Timestamp = "-000006-12-31T23:30:00Z".parse().unwrap();
    let t_q2_neg5: Timestamp = "-000005-01-01T02:00:00Z".parse().unwrap();
    let t_cutoff_04: Timestamp = "-000005-01-01T04:00:00Z".parse().unwrap();
    let t_s7_precise: Timestamp = "-000005-01-01T05:10:00Z".parse().unwrap();
    let t_s7_bucket_end: Timestamp = "-000005-01-01T05:59:59.999999Z".parse().unwrap();
    let t_cutoff_0511: Timestamp = "-000005-01-01T05:11:00Z".parse().unwrap();
    let t_s6_hour: Timestamp = "-000005-01-01T06:00:00Z".parse().unwrap();
    let t_s6_bucket_end: Timestamp = "-000005-01-01T06:59:59.999999Z".parse().unwrap();
    let t_cutoff_07: Timestamp = "-000005-01-01T07:00:00Z".parse().unwrap();

    // Create a clean initial directory, enroll an edge, and seed pre-upgrade schema-6 / schema-7
    // partitions plus reversed rows, then snapshot & reopen a fresh Core to exercise offline upgrade.
    let c0 = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c0.state.clock.pin(true);
    common::settled(&c0).await;
    let edge = common::edge::FakeEdge::registered(&c0, "edge-s6-rev").await;
    let boot = "1234567890abcdef";
    let log_window = c0.state.settings().retention.query_logs.as_duration();
    let bundle_window = c0.state.settings().retention.bundle_versions.as_duration();

    let labels = ["s6_win", "s6_bound_xfer", "s7_precise", "s7_dropped"];
    let mut head_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut manifest_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut reg_blobs: Vec<(String, u64)> = Vec::new();
    let mut manifests_to_insert: Vec<(String, i64, String)> = Vec::new();
    for (idx, label) in labels.iter().enumerate() {
        let payload = format!("schema6-counts-recovery-head-{label}");
        let head = picket_core::blobs::write_file(&c0.state.data_dir, payload.as_bytes()).unwrap();
        head_ids.insert(*label, head.clone());
        reg_blobs.push((head.clone(), payload.len() as u64));
        let mut m = Manifest::default();
        m.bundles.insert("s6pin".into(), head);
        let body = serde_json::to_string(&m).unwrap();
        let mid = picket_api::ids::object_id(body.as_bytes());
        manifest_ids.insert(*label, mid.clone());
        manifests_to_insert.push((mid, idx as i64 + 1, body));
    }

    let aid_s6_win = "ff00000000000001";
    let aid_s6_bound_ro = "ff00000000000002";
    let aid_s6_bound_xfer = "ff00000000000003";
    let aid_s7_precise = "ff00000000000004";
    let aid_s7_dropped = "ff00000000000005";

    let store0 = c0.state.logs.writer().store().clone();
    let s6_hour_key = picket_core::logs::partition::hour_key(&t_s6_hour);
    let s7_hour = picket_core::logs::partition::hour_start(&t_s7_precise);
    let s7_hour_key = picket_core::logs::partition::hour_key(&s7_hour);

    // Build an authentic schema-6 partition at `-005-01-01T06.db` (`PRAGMA user_version = 6`,
    // without `transition_only`, `transition_only_seen`, or `transition_only_totals`).
    {
        let p6 = store0.open(&t_s6_hour, true).unwrap().unwrap();
        p6.conn
            .execute_batch(
                "DROP TABLE transition_only;
                 DROP TABLE transition_only_seen;
                 DROP TABLE transition_only_totals;
                 PRAGMA user_version = 6;",
            )
            .unwrap();
    }
    let reopened_p6 = store0.open(&t_s6_hour, false).unwrap().unwrap();
    assert_eq!(reopened_p6.schema_version, 6);
    assert!(!reopened_p6.has_table(picket_core::logs::partition::TRANSITION_ONLY));
    assert!(!reopened_p6.has_table("transition_only_seen"));
    assert!(!reopened_p6.has_table("transition_only_totals"));
    drop(reopened_p6);

    // Seed retained `events` rows at `-6 23:00` and `-5 02:00` for every attempt.
    let mut seq = 1i64;
    for aid in [
        aid_s6_win,
        aid_s6_bound_ro,
        aid_s6_bound_xfer,
        aid_s7_precise,
        aid_s7_dropped,
    ] {
        for ts in [t_q1_neg6, t_q2_neg5] {
            let h = picket_core::logs::partition::hour_start(&ts);
            let p = store0.open(&h, true).unwrap().unwrap();
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, attempt_id)
                     VALUES (?1, ?2, ?3, ?4, 'ev.example', 'allow', ?5)",
                    rusqlite::params![edge.id, boot, seq, fmt(&ts), aid],
                )
                .unwrap();
            seq += 1;
        }
    }

    // Seed genuine schema-7 partition at `-005-01-01T05.db` (`transition_only_totals` without
    // deduction columns and `PRAGMA user_version = 7`):
    // - `aid_s7_precise`: 1 kept `transition_only` row at `05:10:00` + matching totals `(1, 0)`
    // - `aid_s7_dropped`: totals `(1, 0)` with NO retained `transition_only` row (simulating rows
    //   already dropped or absent -> must conservatively use the `05` hour bucket).
    {
        let p7 = store0.open(&s7_hour, true).unwrap().unwrap();
        p7.conn
            .execute_batch(
                "DROP TABLE transition_only_totals;
                 CREATE TABLE transition_only_totals (
                     edge_id TEXT NOT NULL,
                     attempt_id TEXT NOT NULL,
                     kept INTEGER NOT NULL,
                     not_kept INTEGER NOT NULL,
                     PRIMARY KEY (edge_id, attempt_id)
                 );
                 PRAGMA user_version = 7;",
            )
            .unwrap();
        p7.conn
            .execute(
                "INSERT INTO transition_only(edge_id, boot, seq, ts, qname, decision, attempt_id)
                 VALUES (?1, ?2, ?3, ?4, 'precise.example', 'allow', ?5)",
                rusqlite::params![edge.id, boot, seq, fmt(&t_s7_precise), aid_s7_precise],
            )
            .unwrap();
        p7.conn
            .execute(
                "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                 VALUES (?1, ?2, ?3, ?4, 1)",
                rusqlite::params![edge.id, boot, seq, aid_s7_precise],
            )
            .unwrap();
        p7.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES (?1, ?2, 1, 0)",
                rusqlite::params![edge.id, aid_s7_precise],
            )
            .unwrap();
        p7.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES (?1, ?2, 1, 0)",
                rusqlite::params![edge.id, aid_s7_dropped],
            )
            .unwrap();
    }
    let reopened_p7 = store0.open(&s7_hour, false).unwrap().unwrap();
    assert_eq!(reopened_p7.schema_version, 7);
    assert!(!reopened_p7.has_column("transition_only_totals", "kept_deduct"));
    drop(reopened_p7);

    // Seed pre-upgrade reversed rows in `core.db` (`first = -5 02:00`, `last = -6 23:00`) with
    // `transition_counts_json` capturing the `06:10` schema-6 transition-only query as `[0, 1]`.
    let s6_counts_json =
        serde_json::to_string(&BTreeMap::from([(s6_hour_key.clone(), (0i64, 1i64))])).unwrap();
    let s7_counts_json =
        serde_json::to_string(&BTreeMap::from([(s7_hour_key.clone(), (1i64, 0i64))])).unwrap();
    let edge_id = edge.id.clone();
    let all_heads: Vec<String> = head_ids.values().cloned().collect();
    let old_ts_s = fmt(&t_old_ver);
    let q1_s = fmt(&t_q1_neg6);
    let close_s = fmt(&t_neg6_close);
    let q2_s = fmt(&t_q2_neg5);
    let m_s6_win = manifest_ids["s6_win"].clone();
    let m_s7_prec = manifest_ids["s7_precise"].clone();
    let m_s7_drop = manifest_ids["s7_dropped"].clone();
    c0.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            for (blob, size) in &reg_blobs {
                picket_core::blobs::register_at(
                    &tx,
                    blob,
                    picket_core::blobs::kind::BUNDLE,
                    *size,
                    &old_ts_s,
                )?;
            }
            for head in &all_heads {
                tx.execute(
                    "INSERT INTO bundle_versions
                       (bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at, superseded_at)
                     VALUES ('s6pin', ?1, '{}', '{}', 'def', ?2, ?2)",
                    rusqlite::params![head, old_ts_s],
                )?;
                tx.execute(
                    "INSERT INTO bundle_version_blobs(bundle_id, head_id, blake3) VALUES ('s6pin', ?1, ?1)",
                    [head],
                )?;
            }
            for (mid, pub_seq, body) in &manifests_to_insert {
                tx.execute(
                    "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![mid, edge_id, pub_seq, old_ts_s, body],
                )?;
            }
            for (aid, mid, start_seq, counts_json, kept_n, not_kept_n) in [
                (aid_s6_win, m_s6_win.as_str(), 1i64, s6_counts_json.as_str(), 0i64, 1i64),
                (aid_s7_precise, m_s7_prec.as_str(), 2, s7_counts_json.as_str(), 1, 0),
                (aid_s7_dropped, m_s7_drop.as_str(), 3, s7_counts_json.as_str(), 1, 0),
            ] {
                tx.execute(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind, target_object_id,
                         start_seq, end_seq, started_at, closed_at,
                         first_query_at, last_query_at, status, dirty,
                         transition_counts_json, transition_only_count, transition_only_not_kept
                     ) VALUES (?1, ?2, ?3, 'attempt', ?4, ?5, ?5, ?6, ?7, ?8, ?9, 'open', 0, ?10, ?11, ?12)",
                    rusqlite::params![
                        edge_id,
                        aid,
                        boot,
                        mid,
                        start_seq,
                        q1_s,
                        close_s,
                        q2_s,
                        q1_s,
                        counts_json,
                        kept_n,
                        not_kept_n,
                    ],
                )?;
            }
            for aid in [aid_s6_bound_ro, aid_s6_bound_xfer] {
                tx.execute(
                    "INSERT INTO activation_query_bounds(
                         edge_id, attempt_id, first_query_at, last_query_at,
                         transition_counts_json, transition_only_count, transition_only_not_kept
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 1)",
                    rusqlite::params![edge_id, aid, q2_s, q1_s, s6_counts_json],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // Simulate offline upgrade by shutting down `c0`, snapshotting its directory, and booting a
    // fresh Core (`c`) on the seeded on-disk database and schema-6/schema-7 partitions.
    let reopen = |old: common::Core| async move {
        old.stop.cancel();
        let dir = tempfile::tempdir().unwrap();
        common::snapshot_dir(old.dir.path(), dir.path());
        let init = old.init.clone();
        drop(old);
        let fresh = common::start_core_in(
            dir,
            init,
            picket_core::run::StartOptions {
                release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
                ..Default::default()
            },
        )
        .await;
        fresh.state.clock.pin(true);
        common::settled(&fresh).await;
        fresh
    };
    let c = reopen(c0).await;

    async fn read_pair(
        st: &picket_core::state::AppState,
        eid: &str,
        table: &'static str,
        aid: &'static str,
    ) -> (String, String) {
        let eid = eid.to_string();
        st.db
            .read(move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    &format!(
                        "SELECT first_query_at, last_query_at FROM {table}
                         WHERE edge_id = ?1 AND attempt_id = ?2"
                    ),
                    rusqlite::params![eid, aid],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )?)
            })
            .await
            .unwrap()
    }
    async fn run_edges_and_bundles_at(st: &picket_core::state::AppState, at: Timestamp) {
        let cx = RetentionCx {
            clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at))).into(),
            settings: st.settings(),
        };
        let edges_hook = EdgesRetention::of(st);
        while edges_hook.step(&cx).await.unwrap() == Step::More {}
        let bundle_hook = BundleRetention::of(st);
        while bundle_hook.step(&cx).await.unwrap() == Step::More {}
    }
    async fn remaining_heads(st: &picket_core::state::AppState) -> BTreeSet<String> {
        st.db
            .read(|conn| {
                let mut q =
                    conn.prepare("SELECT head_id FROM bundle_versions WHERE bundle_id = 's6pin'")?;
                let set = q
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                Ok::<_, anyhow::Error>(set)
            })
            .await
            .unwrap()
    }
    async fn ids_in(
        st: &picket_core::state::AppState,
        eid: &str,
        table: &'static str,
    ) -> BTreeSet<String> {
        let eid = eid.to_string();
        st.db
            .read(move |conn| {
                let mut q =
                    conn.prepare(&format!("SELECT attempt_id FROM {table} WHERE edge_id = ?1"))?;
                let set = q
                    .query_map([&eid], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                Ok::<_, anyhow::Error>(set)
            })
            .await
            .unwrap()
    }

    // 1. Transfer reversed pending bound (`aid_s6_bound_xfer`) via `activation_completed` ingest
    // BEFORE retention runs: must recover the schema-6 `06` bucket (`06:59:59.999999Z`) rather
    // than normalizing to `(-6 23:00, -5 02:00)`.
    let ev_xfer = json!({
        "t": "event",
        "ts": "2026-01-01T00:00:00.000000Z",
        "boot": boot,
        "seq": 301,
        "kind": "activation_completed",
        "attempt_id": aid_s6_bound_xfer,
        "target_object": manifest_ids["s6_bound_xfer"],
        "seq_start": 1,
        "seq_end": 301,
    })
    .to_string();
    let ctx_xfer = picket_core::logs::decode::Context {
        now: t_neg6_close,
        oldest: picket_core::util::window_start(t_neg6_close, log_window),
    };
    let batch_xfer = picket_core::logs::decode::decode_lines(
        ev_xfer.as_bytes(),
        &ctx_xfer,
        &picket_core::logs::decode::LIMITS,
    )
    .unwrap();
    assert!(batch_xfer.dropped.is_empty(), "{:?}", batch_xfer.dropped);
    c.state
        .logs
        .store_batch(&c.state, &edge.id, &edge.fingerprint, batch_xfer)
        .await
        .unwrap();
    assert_eq!(
        read_pair(&c.state, &edge.id, "activation_windows", aid_s6_bound_xfer).await,
        (fmt(&t_q1_neg6), fmt(&t_s6_bucket_end)),
        "ingesting activation_completed against reversed schema-6 pending bound recovers 06 bucket"
    );

    // 2. Run EdgesRetention + BundleRetention at cutoff `-5 04:00`:
    // - `aid_s6_win` and `aid_s6_bound_ro` recover `(-6 23:00, -5 06:59:59.999999Z)` from
    //   `transition_counts_json` and survive with live pins!
    // - `aid_s7_precise` recovers exact `(-6 23:00, -5 05:10:00.000000Z)` (NOT inflated to 05:59:59.999999).
    // - `aid_s7_dropped` recovers conservative `(-6 23:00, -5 05:59:59.999999Z)` since its kept row is absent.
    let at_04 = t_cutoff_04.checked_add(log_window).unwrap();
    run_edges_and_bundles_at(&c.state, at_04).await;
    assert_eq!(
        read_pair(&c.state, &edge.id, "activation_windows", aid_s6_win).await,
        (fmt(&t_q1_neg6), fmt(&t_s6_bucket_end))
    );
    assert_eq!(
        read_pair(&c.state, &edge.id, "activation_query_bounds", aid_s6_bound_ro).await,
        (fmt(&t_q1_neg6), fmt(&t_s6_bucket_end))
    );
    assert_eq!(
        read_pair(&c.state, &edge.id, "activation_windows", aid_s7_precise).await,
        (fmt(&t_q1_neg6), fmt(&t_s7_precise)),
        "schema-7 retained transition_only row keeps precise 05:10:00 timestamp"
    );
    assert_eq!(
        read_pair(&c.state, &edge.id, "activation_windows", aid_s7_dropped).await,
        (fmt(&t_q1_neg6), fmt(&t_s7_bucket_end)),
        "schema-7 dropped transition_only row falls back to full 05 hour bucket"
    );
    let cutoff_04_s = fmt(&t_cutoff_04);
    let pinned_04 = c
        .state
        .db
        .read(move |conn| Ok::<_, anyhow::Error>(pinned_revisions(conn, &cutoff_04_s)?))
        .await
        .unwrap();
    assert_eq!(
        pinned_04.bundles,
        BTreeSet::from([
            ("s6pin".into(), head_ids["s6_win"].clone()),
            ("s6pin".into(), head_ids["s6_bound_xfer"].clone()),
            ("s6pin".into(), head_ids["s7_precise"].clone()),
            ("s6pin".into(), head_ids["s7_dropped"].clone()),
        ]),
        "all four schema-6 and schema-7 windows remain pinned at cutoff 04:00"
    );
    assert_eq!(
        remaining_heads(&c.state).await,
        head_ids.values().cloned().collect::<BTreeSet<_>>()
    );

    // 3. Reopen Core a second time and re-run retention: repeated repair/reopen is a no-op and
    // preserves all recovered bounds and pins.
    let c2 = reopen(c).await;
    run_edges_and_bundles_at(
        &c2.state,
        at_04.checked_add(jiff::SignedDuration::from_mins(1)).unwrap(),
    )
    .await;
    assert_eq!(
        read_pair(&c2.state, &edge.id, "activation_windows", aid_s6_win).await,
        (fmt(&t_q1_neg6), fmt(&t_s6_bucket_end))
    );
    assert_eq!(
        read_pair(&c2.state, &edge.id, "activation_windows", aid_s7_precise).await,
        (fmt(&t_q1_neg6), fmt(&t_s7_precise))
    );
    assert_eq!(
        ids_in(&c2.state, &edge.id, "activation_query_bounds").await,
        BTreeSet::from([aid_s6_bound_ro.into()])
    );

    // 4. Advance cutoff to `-5 05:11:00`: precise schema-7 window (`05:10:00`) expires and
    // releases its pin, while bucket-only schema-7 (`05:59:59.999999`) and schema-6 (`06:59:59.999999`)
    // stay alive and pinned!
    let at_0511 = t_cutoff_0511.checked_add(log_window).unwrap();
    run_edges_and_bundles_at(&c2.state, at_0511).await;
    assert_eq!(
        ids_in(&c2.state, &edge.id, "activation_windows").await,
        BTreeSet::from([aid_s6_win.into(), aid_s6_bound_xfer.into(), aid_s7_dropped.into()]),
        "precise 05:10 window expires at 05:11 while bucket-only 05 and 06 windows survive"
    );
    let cutoff_0511_s = fmt(&t_cutoff_0511);
    let pinned_0511 = c2
        .state
        .db
        .read(move |conn| Ok::<_, anyhow::Error>(pinned_revisions(conn, &cutoff_0511_s)?))
        .await
        .unwrap();
    assert!(
        !pinned_0511
            .bundles
            .contains(&("s6pin".into(), head_ids["s7_precise"].clone())),
        "precise 05:10 window released its pin at 05:11"
    );
    assert!(
        pinned_0511
            .bundles
            .contains(&("s6pin".into(), head_ids["s6_win"].clone())),
        "schema-6 window stays pinned past 05:11"
    );

    // 5. Eventual expiry past `-5 07:00` + `log_window` + `bundle_window`: every schema-6 and
    // schema-7 window, pending bound, bundle version, and blob is collected cleanly.
    let at_expired = t_cutoff_07
        .checked_add(log_window)
        .unwrap()
        .checked_add(bundle_window)
        .unwrap()
        .checked_add(jiff::SignedDuration::from_hours(2))
        .unwrap();
    run_edges_and_bundles_at(&c2.state, at_expired).await;
    assert!(ids_in(&c2.state, &edge.id, "activation_windows").await.is_empty());
    assert!(
        ids_in(&c2.state, &edge.id, "activation_query_bounds")
            .await
            .is_empty()
    );
    assert!(remaining_heads(&c2.state).await.is_empty());
    for (label, head) in &head_ids {
        assert!(
            !picket_core::blobs::path(&c2.state.data_dir, head)
                .unwrap()
                .exists(),
            "blob for {label} collected once retention elapses"
        );
    }
}

/// #130: When more than 64 legacy reversed negative-year windows exist (`LEGACY_BOUNDS_REPAIR_CHUNK`),
/// a 65th candidate (and 65th pending `activation_query_bounds` row) with live schema-7 `00:20`
/// evidence at year-zero `00:10` cutoff must NOT be deleted or lose its manifest/bundle/verdict-set
/// pins during the first 64-row repair step or interleaved retention collectors before the second
/// repair step recovers it.
#[tokio::test(flavor = "multi_thread")]
async fn legacy_reversed_bounds_beyond_64_chunk_protects_final_candidate_and_manifest_at_year_zero() {
    use picket_api::edge_config::Manifest;
    use picket_core::clock::ManualTime;
    use picket_core::compiler::retention::BundleRetention;
    use picket_core::edges::EdgesRetention;
    use picket_core::logs::transition_check::pinned_revisions;
    use picket_core::lookups::verdict_sets::SetRetention;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;
    use serde_json::json;
    use std::collections::BTreeSet;

    let fmt = picket_core::util::ts;
    let t_old: Timestamp = "-000008-01-01T00:00:00Z".parse().unwrap();
    let t_neg2: Timestamp = "-000002-12-31T23:00:00Z".parse().unwrap();
    let t_neg1: Timestamp = "-000001-12-31T22:00:00Z".parse().unwrap();
    let t_close: Timestamp = "-000001-12-31T22:30:00Z".parse().unwrap();
    let t_cutoff_0010: Timestamp = "0000-01-01T00:10:00Z".parse().unwrap();
    let t_live_0120: Timestamp = "0000-01-01T01:20:00Z".parse().unwrap();
    let t_cutoff_0121: Timestamp = "0000-01-01T01:21:00Z".parse().unwrap();

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    common::settled(&c).await;
    let edge = common::edge::FakeEdge::registered(&c, "edge-chunk65").await;
    let boot = "abcdef1234567890";
    let log_window = c.state.settings().retention.query_logs.as_duration();
    let bundle_window = c.state.settings().retention.bundle_versions.as_duration();

    let b65_bytes = b"chunk65-live-bundle-head";
    let head65 = picket_core::blobs::write_file(&c.state.data_dir, b65_bytes).unwrap();
    let vs65_bytes = b"chunk65-live-verdict-set";
    let vs_head65 = picket_core::blobs::write_file(&c.state.data_dir, vs65_bytes).unwrap();

    let mut m65 = Manifest::default();
    m65.bundles.insert("b65".into(), head65.clone());
    m65.verdict_sets.insert("vp65".into(), vs_head65.clone());
    let m65_body = serde_json::to_string(&m65).unwrap();
    let mid65 = picket_api::ids::object_id(m65_body.as_bytes());

    let m_newest = Manifest {
        config: "cfg-newest".into(),
        ..Default::default()
    };
    let m_newest_body = serde_json::to_string(&m_newest).unwrap();
    let mid_newest = picket_api::ids::object_id(m_newest_body.as_bytes());

    let aid_65 = format!("cc0000000000{:04x}", 65);
    let bound_65 = "dd00000000000065".to_string();

    // Seed `0000-01-01T01.db` (past `00:00`!) holding durable `01:20` evidence for both
    // `aid_65` and `bound_65`.
    let store = c.state.logs.writer().store().clone();
    {
        let h1: Timestamp = "0000-01-01T01:00:00Z".parse().unwrap();
        let p1 = store.open(&h1, true).unwrap().unwrap();
        assert_eq!(p1.schema_version, picket_core::logs::partition::LOG_SCHEMA_VERSION);
        p1.conn
            .execute(
                "INSERT INTO transition_only(edge_id, boot, seq, ts, qname, decision, attempt_id)
                 VALUES (?1, ?2, 1, ?3, 'live65.example', 'allow', ?4)",
                rusqlite::params![edge.id, boot, fmt(&t_live_0120), aid_65],
            )
            .unwrap();
        p1.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES (?1, ?2, 1, 0)",
                rusqlite::params![edge.id, aid_65],
            )
            .unwrap();
        p1.conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, attempt_id)
                 VALUES (?1, ?2, 2, ?3, 'bound65.example', 'allow', ?4)",
                rusqlite::params![edge.id, boot, fmt(&t_live_0120), bound_65],
            )
            .unwrap();
    }

    // Seed 65 reversed windows (rows 1..64 expired; row 65 live at `00:20`), plus `bound_65`.
    let edge_id = edge.id.clone();
    let old_s = fmt(&t_old);
    let neg2_s = fmt(&t_neg2);
    let neg1_s = fmt(&t_neg1);
    let close_s = fmt(&t_close);
    let head65_db = head65.clone();
    let vs65_db = vs_head65.clone();
    let mid65_db = mid65.clone();
    let mid_newest_db = mid_newest.clone();
    let aid_65_db = aid_65.clone();
    let bound_65_db = bound_65.clone();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            picket_core::blobs::register_at(
                &tx,
                &head65_db,
                picket_core::blobs::kind::BUNDLE,
                b65_bytes.len() as u64,
                &old_s,
            )?;
            picket_core::blobs::register_at(
                &tx,
                &vs65_db,
                picket_core::blobs::kind::VERDICT_SET,
                vs65_bytes.len() as u64,
                &old_s,
            )?;
            tx.execute(
                "INSERT INTO bundle_versions
                   (bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at, superseded_at)
                 VALUES ('b65', ?1, '{}', '{}', 'def', ?2, ?2)",
                rusqlite::params![head65_db, old_s],
            )?;
            tx.execute(
                "INSERT INTO bundle_version_blobs(bundle_id, head_id, blake3) VALUES ('b65', ?1, ?1)",
                [&head65_db],
            )?;
            tx.execute(
                "INSERT INTO verdict_sets(provider_id, head_id, generation, published_at, superseded_at)
                 VALUES ('vp65', ?1, 'gen-65', ?2, ?2)",
                rusqlite::params![vs65_db, old_s],
            )?;
            tx.execute(
                "INSERT INTO verdict_set_blobs(provider_id, head_id, blake3) VALUES ('vp65', ?1, ?1)",
                [&vs65_db],
            )?;
            // `mid65` has `pub_seq = 1 < max(pub_seq) = 2` and `served_seq = 1 < max(served_seq) = 2`
            // so `edge_manifests` cleanup WOULD delete it immediately at `00:10` unless
            // `pinned_revisions` protects `aid_65`!
            tx.execute(
                "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, served_seq, published_at, body_json)
                 VALUES (?1, ?2, 1, 1, ?3, ?4)",
                rusqlite::params![mid65_db, edge_id, old_s, m65_body],
            )?;
            tx.execute(
                "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, served_seq, published_at, body_json)
                 VALUES (?1, ?2, 2, 2, ?3, ?4)",
                rusqlite::params![mid_newest_db, edge_id, old_s, m_newest_body],
            )?;
            for i in 1..=64u32 {
                let aid = format!("cc0000000000{:04x}", i);
                tx.execute(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind,
                         start_seq, end_seq, started_at, closed_at,
                         first_query_at, last_query_at, status, dirty
                     ) VALUES (?1, ?2, ?3, 'attempt', ?4, ?4, ?5, ?6, ?7, ?8, 'open', 0)",
                    rusqlite::params![edge_id, aid, boot, i64::from(i), neg2_s, close_s, neg1_s, neg2_s],
                )?;
            }
            tx.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, target_object_id,
                     start_seq, end_seq, started_at, closed_at,
                     first_query_at, last_query_at, status, dirty
                 ) VALUES (?1, ?2, ?3, 'attempt', ?4, 65, 65, ?5, ?6, ?7, ?8, 'open', 0)",
                rusqlite::params![edge_id, aid_65_db, boot, mid65_db, neg2_s, close_s, neg1_s, neg2_s],
            )?;
            for i in 1..=64u32 {
                let bid = format!("dd0000000000{:04x}", i);
                tx.execute(
                    "INSERT INTO activation_query_bounds(edge_id, attempt_id, first_query_at, last_query_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![edge_id, bid, neg1_s, neg2_s],
                )?;
            }
            tx.execute(
                "INSERT INTO activation_query_bounds(edge_id, attempt_id, first_query_at, last_query_at)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![edge_id, bound_65_db, neg1_s, neg2_s],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let at_0010 = t_cutoff_0010.checked_add(log_window).unwrap();
    let cx_0010 = RetentionCx {
        clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at_0010))).into(),
        settings: c.state.settings(),
    };

    // 1. Run ONLY the first step of EdgesRetention (repairs rows 1..64, leaving row 65 and
    // `bound_65` still reversed!): must return `Step::More` and protect row 65, `bound_65`,
    // `mid65`, `head65`, and `vs_head65`.
    let edges_hook = EdgesRetention::of(&c.state);
    assert_eq!(edges_hook.step(&cx_0010).await.unwrap(), Step::More);

    let (win_ids, bound_ids, win65_pair_mid, bound65_pair_mid, has_mid65) = {
        let eid = edge.id.clone();
        let mid_q = mid65.clone();
        let a_q = aid_65.clone();
        let b_q = bound_65.clone();
        c.state
            .db
            .read(move |conn| {
                let wins: BTreeSet<String> = conn
                    .prepare("SELECT attempt_id FROM activation_windows WHERE edge_id = ?1")?
                    .query_map([&eid], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                let bounds: BTreeSet<String> = conn
                    .prepare("SELECT attempt_id FROM activation_query_bounds WHERE edge_id = ?1")?
                    .query_map([&eid], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                let wp: (String, String) = conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_windows
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, a_q],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let bp: (String, String) = conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_query_bounds
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, b_q],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let has_m = conn
                    .prepare("SELECT 1 FROM edge_manifests WHERE manifest_id = ?1")?
                    .exists([&mid_q])?;
                Ok::<_, anyhow::Error>((wins, bounds, wp, bp, has_m))
            })
            .await
            .unwrap()
    };
    assert_eq!(
        win_ids,
        BTreeSet::from([aid_65.clone()]),
        "65th unresolved window must survive step 1 while expired 1..64 are cleaned up"
    );
    assert_eq!(
        bound_ids.len(),
        65,
        "all 65 unresolved pending bounds must survive step 1 while windows 1..64 are processed"
    );
    assert!(
        bound_ids.contains(&bound_65),
        "65th unresolved pending bound must survive step 1"
    );
    assert_eq!(
        win65_pair_mid,
        (fmt(&t_neg1), fmt(&t_neg2)),
        "65th window must stay reversed after step 1 until repaired in step 2"
    );
    assert_eq!(
        bound65_pair_mid,
        (fmt(&t_neg1), fmt(&t_neg2)),
        "65th pending bound must stay reversed after step 1 until repaired in step 2"
    );
    assert!(
        has_mid65,
        "65th window's manifest must survive step 1 at year-zero 00:10"
    );

    // 2. Interleaved pin readers / expiry consumers (`pinned_revisions`, `BundleRetention`,
    // `SetRetention`) BEFORE step 2 must all protect the 65th candidate's pins!
    let cutoff_0010_s = fmt(&t_cutoff_0010);
    let pins_mid = c
        .state
        .db
        .read(move |conn| Ok::<_, anyhow::Error>(pinned_revisions(conn, &cutoff_0010_s)?))
        .await
        .unwrap();
    assert!(pins_mid.manifests.contains(&mid65));
    assert!(pins_mid.bundles.contains(&("b65".into(), head65.clone())));
    assert!(
        pins_mid
            .verdict_sets
            .contains(&("vp65".into(), vs_head65.clone()))
    );

    let bundle_hook = BundleRetention::of(&c.state);
    while bundle_hook.step(&cx_0010).await.unwrap() == Step::More {}
    let vs_hook = SetRetention::of(&c.state);
    while vs_hook.step(&cx_0010).await.unwrap() == Step::More {}

    let (has_h65, has_v65) = {
        let h_q = head65.clone();
        let v_q = vs_head65.clone();
        c.state
            .db
            .read(move |conn| {
                let h = conn
                    .prepare("SELECT 1 FROM bundle_versions WHERE head_id = ?1")?
                    .exists([&h_q])?;
                let v = conn
                    .prepare("SELECT 1 FROM verdict_sets WHERE head_id = ?1")?
                    .exists([&v_q])?;
                Ok::<_, anyhow::Error>((h, v))
            })
            .await
            .unwrap()
    };
    assert!(
        has_h65,
        "BundleRetention before step 2 must keep 65th window's bundle head"
    );
    assert!(
        has_v65,
        "SetRetention before step 2 must keep 65th window's verdict set"
    );

    // 3. Reopen Core between pass 1 and pass 2 (durable second retention pass!), then run
    // EdgesRetention + BundleRetention + SetRetention at cutoff `00:10`: must search past `00:00`
    // into `0000-01-01T01.db`, repair row 65 and `bound_65` to live `01:20`, and preserve the
    // window, pending bound, manifest, bundle head, and verdict set.
    c.stop.cancel();
    let dir2 = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir2.path());
    let init2 = c.init.clone();
    drop(c);
    let c2 = common::start_core_in(
        dir2,
        init2,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await;
    c2.state.clock.pin(true);
    common::settled(&c2).await;
    let cx2_0010 = RetentionCx {
        clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at_0010))).into(),
        settings: c2.state.settings(),
    };
    let edges_hook2 = EdgesRetention::of(&c2.state);
    let bundle_hook2 = BundleRetention::of(&c2.state);
    let vs_hook2 = SetRetention::of(&c2.state);
    // Step 2 repairs `aid_65` (1 window) + 63 pending bounds (1..=63) = 64 candidates, hitting
    // the batch limit and deferring pending bounds 64 and `bound_65` still reversed.
    assert_eq!(edges_hook2.step(&cx2_0010).await.unwrap(), Step::More);
    let (win65_step2, bound_ids_step2, bound65_step2) = {
        let eid = edge.id.clone();
        let a_q = aid_65.clone();
        let b_q = bound_65.clone();
        c2.state
            .db
            .read(move |conn| {
                let wp: (String, String) = conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_windows
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, a_q],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let bounds: BTreeSet<String> = conn
                    .prepare("SELECT attempt_id FROM activation_query_bounds WHERE edge_id = ?1")?
                    .query_map([&eid], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                let bp: (String, String) = conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_query_bounds
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, b_q],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                Ok::<_, anyhow::Error>((wp, bounds, bp))
            })
            .await
            .unwrap()
    };
    assert_eq!(
        win65_step2,
        (fmt(&t_neg2), fmt(&t_live_0120)),
        "65th window must be repaired in step 2"
    );
    assert_eq!(
        bound_ids_step2,
        BTreeSet::from([format!("dd0000000000{:04x}", 64u32), bound_65.clone()]),
        "pending-candidate batch limit must defer overflow pending bounds to step 3"
    );
    assert_eq!(
        bound65_step2,
        (fmt(&t_neg1), fmt(&t_neg2)),
        "65th pending bound must stay reversed after step 2 hits the pending-candidate limit"
    );

    // Step 3 repairs the remaining overflow pending bounds (expiring bound 64 and recovering
    // `bound_65` to live `01:20`).
    assert_eq!(edges_hook2.step(&cx2_0010).await.unwrap(), Step::Done);
    while bundle_hook2.step(&cx2_0010).await.unwrap() == Step::More {}
    while vs_hook2.step(&cx2_0010).await.unwrap() == Step::More {}
    let (win_pair, bound_ids_step3, bound_pair, has_mid65_p2, has_h65_p2, has_v65_p2) = {
        let eid = edge.id.clone();
        let a_q = aid_65.clone();
        let b_q = bound_65.clone();
        let mid_q = mid65.clone();
        let h_q = head65.clone();
        let v_q = vs_head65.clone();
        c2.state
            .db
            .read(move |conn| {
                let wp: (String, String) = conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_windows
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, a_q],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let bounds: BTreeSet<String> = conn
                    .prepare("SELECT attempt_id FROM activation_query_bounds WHERE edge_id = ?1")?
                    .query_map([&eid], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                let bp: (String, String) = conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_query_bounds
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, b_q],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let m = conn
                    .prepare("SELECT 1 FROM edge_manifests WHERE manifest_id = ?1")?
                    .exists([&mid_q])?;
                let h = conn
                    .prepare("SELECT 1 FROM bundle_versions WHERE head_id = ?1")?
                    .exists([&h_q])?;
                let v = conn
                    .prepare("SELECT 1 FROM verdict_sets WHERE head_id = ?1")?
                    .exists([&v_q])?;
                Ok::<_, anyhow::Error>((wp, bounds, bp, m, h, v))
            })
            .await
            .unwrap()
    };
    assert_eq!(win_pair, (fmt(&t_neg2), fmt(&t_live_0120)));
    assert_eq!(bound_ids_step3, BTreeSet::from([bound_65.clone()]));
    assert_eq!(bound_pair, (fmt(&t_neg2), fmt(&t_live_0120)));
    assert!(
        has_mid65_p2 && has_h65_p2 && has_v65_p2,
        "durable second pass must keep live 01:20 manifest, bundle head, and verdict set"
    );

    // 4. Advance cutoff past `01:21` (+ retention windows): row 65, `bound_65`, `mid65`, `head65`,
    // and `vs_head65` all expire cleanly.
    let at_exp = t_cutoff_0121
        .checked_add(log_window)
        .unwrap()
        .checked_add(bundle_window)
        .unwrap()
        .checked_add(jiff::SignedDuration::from_hours(2))
        .unwrap();
    let cx_exp = RetentionCx {
        clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at_exp))).into(),
        settings: c2.state.settings(),
    };
    while edges_hook2.step(&cx_exp).await.unwrap() == Step::More {}
    while bundle_hook2.step(&cx_exp).await.unwrap() == Step::More {}
    while vs_hook2.step(&cx_exp).await.unwrap() == Step::More {}
    let (wins_left, bounds_left, has_mid65_after, has_h65_after, has_v65_after) = {
        let eid = edge.id.clone();
        let mid_q = mid65.clone();
        let h_q = head65.clone();
        let v_q = vs_head65.clone();
        c2.state
            .db
            .read(move |conn| {
                let w: i64 = conn.query_row(
                    "SELECT count(*) FROM activation_windows WHERE edge_id = ?1",
                    [&eid],
                    |r| r.get(0),
                )?;
                let b: i64 = conn.query_row(
                    "SELECT count(*) FROM activation_query_bounds WHERE edge_id = ?1",
                    [&eid],
                    |r| r.get(0),
                )?;
                let m = conn
                    .prepare("SELECT 1 FROM edge_manifests WHERE manifest_id = ?1")?
                    .exists([&mid_q])?;
                let h = conn
                    .prepare("SELECT 1 FROM bundle_versions WHERE head_id = ?1")?
                    .exists([&h_q])?;
                let v = conn
                    .prepare("SELECT 1 FROM verdict_sets WHERE head_id = ?1")?
                    .exists([&v_q])?;
                Ok::<_, anyhow::Error>((w, b, m, h, v))
            })
            .await
            .unwrap()
    };
    assert_eq!(
        (
            wins_left,
            bounds_left,
            has_mid65_after,
            has_h65_after,
            has_v65_after
        ),
        (0, 0, false, false, false)
    );

    // 5. Cross the Unix epoch mid-repair batch: seed 18 hourly partitions (`1969-12-31T09`..
    // `1970-01-01T02`, exceeding the 16-partition per-step budget) with `aid_post`'s live query in
    // the final partition (`1970-01-01T02:00:00Z`). Start repair before the epoch
    // (`1969-12-31T23:30:00Z`), verify `Step::More` keeps the row reversed, then advance the
    // cutoff past the Unix epoch (`1970-01-01T01:00:00Z`) on the SAME `edges_hook2` to prove the
    // saved pre-epoch scan state resumes cleanly and preserves the live window.
    let t_pre_cutoff: Timestamp = "1969-12-31T23:30:00Z".parse().unwrap();
    let t_post_cutoff: Timestamp = "1970-01-01T01:00:00Z".parse().unwrap();
    let t_post_live: Timestamp = "1970-01-01T02:00:00Z".parse().unwrap();
    let aid_post = "cc00000000000099";
    {
        let store2 = c2.state.logs.writer().store().clone();
        let first_epoch_h: Timestamp = "1969-12-31T09:00:00Z".parse().unwrap();
        for i in 0..18i64 {
            let h = first_epoch_h
                .checked_add(jiff::SignedDuration::from_hours(i))
                .unwrap();
            let p = store2.open(&h, true).unwrap().unwrap();
            if i == 17 {
                p.conn
                    .execute(
                        "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, attempt_id)
                         VALUES (?1, ?2, 777, ?3, 'post-epoch-live.example', 'allow', ?4)",
                        rusqlite::params![edge.id, boot, fmt(&t_post_live), aid_post],
                    )
                    .unwrap();
            }
        }
        let eid = edge.id.clone();
        let neg2_s = fmt(&t_neg2);
        let neg1_s = fmt(&t_neg1);
        let close_s = fmt(&t_close);
        c2.state
            .db
            .write(move |conn| {
                conn.execute(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind,
                         start_seq, end_seq, started_at, closed_at,
                         first_query_at, last_query_at, status, dirty
                     ) VALUES (?1, ?2, ?3, 'attempt', 99, 99, ?4, ?5, ?6, ?7, 'open', 0)",
                    rusqlite::params![eid, aid_post, boot, neg2_s, close_s, neg1_s, neg2_s],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }
    let at_pre = t_pre_cutoff.checked_add(log_window).unwrap();
    let cx_pre = RetentionCx {
        clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at_pre))).into(),
        settings: c2.state.settings(),
    };
    assert_eq!(
        edges_hook2.step(&cx_pre).await.unwrap(),
        Step::More,
        "pre-epoch step 1 must pause after 16 partitions before reaching 1970-01-01T02.db"
    );
    let mid_pair: (String, String) = c2
        .state
        .db
        .read({
            let eid = edge.id.clone();
            move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_windows
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, aid_post],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            }
        })
        .await
        .unwrap();
    assert_eq!(
        mid_pair,
        (fmt(&t_neg1), fmt(&t_neg2)),
        "partial pre-epoch repair batch must leave candidate reversed before crossing the Unix epoch"
    );
    let at_post = t_post_cutoff.checked_add(log_window).unwrap();
    let cx_post = RetentionCx {
        clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at_post))).into(),
        settings: c2.state.settings(),
    };
    assert_eq!(
        edges_hook2.step(&cx_post).await.unwrap(),
        Step::Done,
        "resumed pre-epoch batch must finish on the first post-epoch step without restarting all 18 partitions"
    );
    let post_pair: (String, String) = c2
        .state
        .db
        .read({
            let eid = edge.id.clone();
            move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_windows
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, aid_post],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            }
        })
        .await
        .unwrap();
    assert_eq!(
        post_pair,
        (fmt(&t_neg2), fmt(&t_post_live)),
        "crossing Unix epoch mid-batch must resume saved scan state and keep live 1970-01-01T02:00:00Z"
    );
}

/// #130: Legacy reversed-bounds repair bounds BOTH partitions opened and matching rows read per
/// retention step, keeping candidates reversed and protected across intermediate steps until every
/// retained partition has been scanned.
#[tokio::test(flavor = "multi_thread")]
async fn legacy_reversed_bounds_repair_bounds_partitions_and_matching_rows_per_step() {
    use picket_core::clock::ManualTime;
    use picket_core::edges::EdgesRetention;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;
    use serde_json::json;

    let fmt = picket_core::util::ts;
    let t_neg2: Timestamp = "-000002-12-31T23:00:00Z".parse().unwrap();
    let t_neg1_10: Timestamp = "-000001-12-31T10:00:00Z".parse().unwrap();
    let t_close_1030: Timestamp = "-000001-12-31T10:30:00Z".parse().unwrap();
    let t_cutoff_1130: Timestamp = "-000001-12-31T11:30:00Z".parse().unwrap();
    let t_probe_bucket_end: Timestamp = "-000001-12-31T11:59:59.999999Z".parse().unwrap();
    let t_neg1: Timestamp = "-000001-12-31T22:00:00Z".parse().unwrap();
    let t_close: Timestamp = "-000001-12-31T22:30:00Z".parse().unwrap();
    let t_cutoff_0010: Timestamp = "0000-01-01T00:10:00Z".parse().unwrap();
    let t_live_0120: Timestamp = "0000-01-01T01:20:00Z".parse().unwrap();

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    common::settled(&c).await;
    let edge = common::edge::FakeEdge::registered(&c, "edge-repair-bounded").await;
    let boot = "feedface12345678";
    let aid = "ee00000000000001";
    let aid_probe = "ee00000000000002";
    let log_window = c.state.settings().retention.query_logs.as_duration();

    // Part 1: 20 retained hourly partitions (`-000001-12-31T06` through `0000-01-01T01`),
    // exceeding the 16-partition per-step repair budget:
    // - Partition #5 (`-000001-12-31T11.db`) holds 120 matching rows (> 64-row probe cap) at
    //   `11:00:01..=11:02:00` for BOTH `aid` and `aid_probe`.
    // - Partition #19 (`0000-01-01T01.db`) holds the durable `01:20` live row for `aid` only,
    //   so `aid_probe` proves the 64-row probe cap conservatively expands to `11:59:59.999999Z`
    //   and survives cutoff `11:30:00`.
    let store = c.state.logs.writer().store().clone();
    let first_h: Timestamp = "-000001-12-31T06:00:00Z".parse().unwrap();
    for i in 0..20i64 {
        let h = first_h.checked_add(jiff::SignedDuration::from_hours(i)).unwrap();
        let p = store.open(&h, true).unwrap().unwrap();
        if i == 5 {
            let tx = p.conn.unchecked_transaction().unwrap();
            for seq in 1..=120i64 {
                let ts = fmt(&h.checked_add(jiff::SignedDuration::from_secs(seq)).unwrap());
                tx.execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, attempt_id)
                     VALUES (?1, ?2, ?3, ?4, 'many.example', 'allow', ?5)",
                    rusqlite::params![edge.id, boot, seq, ts, aid],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, attempt_id)
                     VALUES (?1, ?2, ?3, ?4, 'probe.example', 'allow', ?5)",
                    rusqlite::params![edge.id, boot, 1000 + seq, ts, aid_probe],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        } else if i == 19 {
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, attempt_id)
                     VALUES (?1, ?2, 999, ?3, 'live19.example', 'allow', ?4)",
                    rusqlite::params![edge.id, boot, fmt(&t_live_0120), aid],
                )
                .unwrap();
        }
    }

    {
        let eid = edge.id.clone();
        let neg2_s = fmt(&t_neg2);
        let neg1_10_s = fmt(&t_neg1_10);
        let close_1030_s = fmt(&t_close_1030);
        let neg1_s = fmt(&t_neg1);
        let close_s = fmt(&t_close);
        c.state
            .db
            .write(move |conn| {
                let tx = conn.transaction()?;
                tx.execute(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind,
                         start_seq, end_seq, started_at, closed_at,
                         first_query_at, last_query_at, status, dirty
                     ) VALUES (?1, ?2, ?3, 'attempt', 1, 1, ?4, ?5, ?6, ?7, 'open', 0)",
                    rusqlite::params![eid, aid, boot, neg2_s, close_s, neg1_s, neg2_s],
                )?;
                tx.execute(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind,
                         start_seq, end_seq, started_at, closed_at,
                         first_query_at, last_query_at, status, dirty
                     ) VALUES (?1, ?2, ?3, 'attempt', 2, 2, ?4, ?5, ?6, ?7, 'open', 0)",
                    rusqlite::params![eid, aid_probe, boot, neg2_s, close_1030_s, neg1_10_s, neg2_s],
                )?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }

    let at_1130 = t_cutoff_1130.checked_add(log_window).unwrap();
    let cx = RetentionCx {
        clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at_1130))).into(),
        settings: c.state.settings(),
    };
    let edges_hook = EdgesRetention::of(&c.state);

    async fn read_win(st: &picket_core::state::AppState, eid: &str, a: &str) -> (String, String) {
        let eid = eid.to_string();
        let a = a.to_string();
        st.db
            .read(move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_windows
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, a],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )?)
            })
            .await
            .unwrap()
    }

    // Step 1 stops at the 16-partition cap: returns `Step::More`, leaves both candidates reversed
    // and protected in `core.db` rather than prematurely committing partial bounds.
    assert_eq!(edges_hook.step(&cx).await.unwrap(), Step::More);
    assert_eq!(
        read_win(&c.state, &edge.id, aid).await,
        (fmt(&t_neg1), fmt(&t_neg2)),
        "partial repair step must keep candidate reversed and protected until all partitions are scanned"
    );
    assert_eq!(
        read_win(&c.state, &edge.id, aid_probe).await,
        (fmt(&t_neg1_10), fmt(&t_neg2)),
        "partial repair step must keep probe candidate reversed until all partitions are scanned"
    );

    // Step 2 scans the remaining 4 partitions (including #19 at `01:20`), commits repaired bounds,
    // preserves `aid` at `01:20`, and preserves `aid_probe` via conservative `11:59:59.999999Z`
    // expansion past the `11:30:00` cutoff.
    assert_eq!(edges_hook.step(&cx).await.unwrap(), Step::Done);
    assert_eq!(
        read_win(&c.state, &edge.id, aid).await,
        (fmt(&t_neg2), fmt(&t_live_0120))
    );
    assert_eq!(
        read_win(&c.state, &edge.id, aid_probe).await,
        (fmt(&t_neg2), fmt(&t_probe_bucket_end)),
        "exceeding 64-row per-probe cap must conservatively expand to end of hour bucket (11:59:59.999999Z)"
    );

    // Part 2: 2,048-row per-step budget pauses BEFORE exceeding 2,048 matching rows even inside a
    // single partition (32 reversed candidates x 65 rows = 2,080 > 2,048), and across 2 partitions
    // completes on step 2 to recover the `01:20` query.
    let c2 = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c2.state.clock.pin(true);
    common::settled(&c2).await;
    let edge2 = common::edge::FakeEdge::registered(&c2, "edge-repair-rowcap").await;
    let store2 = c2.state.logs.writer().store().clone();
    let h_part0: Timestamp = "-000001-12-31T22:00:00Z".parse().unwrap();
    let h_part1: Timestamp = "0000-01-01T01:00:00Z".parse().unwrap();
    let aid_rowcap_last = "ff00000000000020";
    {
        let p0 = store2.open(&h_part0, true).unwrap().unwrap();
        let tx = p0.conn.unchecked_transaction().unwrap();
        let mut seq = 1i64;
        for c_idx in 1..=32u32 {
            let a = format!("ff0000000000{:04x}", c_idx);
            for s in 1..=65i64 {
                let ts = fmt(&h_part0.checked_add(jiff::SignedDuration::from_secs(s)).unwrap());
                tx.execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, attempt_id)
                     VALUES (?1, ?2, ?3, ?4, 'rowcap.example', 'allow', ?5)",
                    rusqlite::params![edge2.id, boot, seq, ts, a],
                )
                .unwrap();
                seq += 1;
            }
        }
        tx.commit().unwrap();
    }
    let reset_reversed = |state: std::sync::Arc<picket_core::state::AppState>, eid: String| {
        let neg2_s = fmt(&t_neg2);
        let neg1_s = fmt(&t_neg1);
        let close_s = fmt(&t_close);
        async move {
            state
                .db
                .write(move |conn| {
                    let tx = conn.transaction()?;
                    tx.execute("DELETE FROM activation_windows WHERE edge_id = ?1", [&eid])?;
                    for c_idx in 1..=32u32 {
                        let a = format!("ff0000000000{:04x}", c_idx);
                        tx.execute(
                            "INSERT INTO activation_windows(
                                 edge_id, attempt_id, boot, kind,
                                 start_seq, end_seq, started_at, closed_at,
                                 first_query_at, last_query_at, status, dirty
                             ) VALUES (?1, ?2, ?3, 'attempt', ?4, ?4, ?5, ?6, ?7, ?8, 'open', 0)",
                            rusqlite::params![eid, a, boot, i64::from(c_idx), neg2_s, close_s, neg1_s, neg2_s],
                        )?;
                    }
                    tx.commit()?;
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .unwrap();
        }
    };
    reset_reversed(c2.state.clone(), edge2.id.clone()).await;
    let at_0010 = t_cutoff_0010.checked_add(log_window).unwrap();
    let cx2 = RetentionCx {
        clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(at_0010))).into(),
        settings: c2.state.settings(),
    };
    let edges_hook2 = EdgesRetention::of(&c2.state);
    // 2a. With ONLY `p0` on disk, reading all 32 x 65 = 2,080 rows would exceed the 2,048-row
    // budget and finish in 1 step; enforcing the budget before starting a probe must yield
    // `Step::More` inside `p0` and finish on step 2.
    assert_eq!(
        edges_hook2.step(&cx2).await.unwrap(),
        Step::More,
        "2,048-row per-step budget must pause inside a single 2,080-row partition without overrunning"
    );
    assert_eq!(
        read_win(&c2.state, &edge2.id, aid_rowcap_last).await,
        (fmt(&t_neg1), fmt(&t_neg2)),
        "single-partition row-cap pause must keep candidate reversed until remaining probes run"
    );
    assert_eq!(edges_hook2.step(&cx2).await.unwrap(), Step::Done);

    // 2b. Add `p1` with the `01:20` live row for `aid_rowcap_last`, re-seed the 32 reversed rows,
    // and verify step 1 pauses within budget while step 2 completes `p1` and recovers `01:20`.
    {
        let p1 = store2.open(&h_part1, true).unwrap().unwrap();
        p1.conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, attempt_id)
                 VALUES (?1, ?2, 9999, ?3, 'live-rowcap.example', 'allow', ?4)",
                rusqlite::params![edge2.id, boot, fmt(&t_live_0120), aid_rowcap_last],
            )
            .unwrap();
    }
    reset_reversed(c2.state.clone(), edge2.id.clone()).await;
    assert_eq!(
        edges_hook2.step(&cx2).await.unwrap(),
        Step::More,
        "2,048-row per-step budget must pause before finishing partition 0 even with only 2 partitions (< 16)"
    );
    assert_eq!(
        read_win(&c2.state, &edge2.id, aid_rowcap_last).await,
        (fmt(&t_neg1), fmt(&t_neg2)),
        "row-cap partial step must keep candidate reversed until partition 1 is scanned"
    );
    assert_eq!(edges_hook2.step(&cx2).await.unwrap(), Step::Done);
    assert_eq!(
        read_win(&c2.state, &edge2.id, aid_rowcap_last).await,
        (fmt(&t_neg2), fmt(&t_live_0120)),
        "second step completes partition 1 and repairs candidate to 01:20"
    );
}

/// #130/#144: After a pre-epoch legacy partition commit (`1970-01-01T00.db`) whose `core.db`
/// update was lost, both a legacy fractional-second retry (followed by Core reopen) and a direct
/// subsequent ingest recover durable `transition_only_totals` from `1970-01-01T00.db` and enforce
/// `transition_only_cap = 1` without double-counting when `core.db` already recorded that hour.
#[tokio::test(flavor = "multi_thread")]
async fn legacy_fractional_second_transition_only_recovers_cap_after_core_db_failure_and_reopen() {
    use serde_json::json;
    use std::collections::BTreeMap;

    let c0 = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c0.state.clock.pin(true);
    common::settled(&c0).await;
    c0.state.logs.set_transition_only_cap(1);
    let edge = common::edge::FakeEdge::registered(&c0, "edge-tcap-legacy").await;
    let boot = "1122334455667788";
    let log_window = c0.state.settings().retention.query_logs.as_duration();
    let h_23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
    let h_00: Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();
    let now_23: Timestamp = "1969-12-31T23:59:59.900000Z".parse().unwrap();

    let aid_retry = "aa11000000000001";
    let aid_subseq = "aa11000000000002";
    let aid_cap2 = "aa11000000000003";

    // Seed pre-upgrade committed `transition_only` rows in legacy neighbour `1970-01-01T00.db`
    // while `core.db` has NO row for `aid_retry` or `aid_subseq` (simulating partition commit
    // without `core.db` update), and already has `{"1970-01-01T00": [1, 0]}` for `aid_cap2`.
    let store0 = c0.state.logs.writer().store().clone();
    {
        let p00 = store0.open(&h_00, true).unwrap().unwrap();
        for (seq, aid) in [(1i64, aid_retry), (10, aid_subseq), (20, aid_cap2)] {
            p00.conn
                .execute(
                    "INSERT INTO transition_only(edge_id, boot, seq, ts, qname, decision, attempt_id)
                     VALUES (?1, ?2, ?3, '1969-12-31T23:59:59.500000Z', 'old.example', 'allow', ?4)",
                    rusqlite::params![edge.id, boot, seq, aid],
                )
                .unwrap();
            p00.conn
                .execute(
                    "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                     VALUES (?1, ?2, ?3, ?4, 1)",
                    rusqlite::params![edge.id, boot, seq, aid],
                )
                .unwrap();
            p00.conn
                .execute(
                    "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                     VALUES (?1, ?2, 1, 0)",
                    rusqlite::params![edge.id, aid],
                )
                .unwrap();
        }
    }
    {
        let eid = edge.id.clone();
        c0.state
            .db
            .write(move |conn| {
                conn.execute(
                    "INSERT INTO activation_query_bounds(
                         edge_id, attempt_id, first_query_at, last_query_at,
                         transition_counts_json, transition_only_count, transition_only_not_kept
                     ) VALUES (?1, ?2, '1969-12-31T23:59:59.500000Z', '1969-12-31T23:59:59.500000Z',
                               '{\"1970-01-01T00\":[1,0]}', 1, 0)",
                    rusqlite::params![eid, aid_cap2],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }

    let decode_t = |seq: u64, ts_s: &str, aid: &str| {
        let mut q = common::edge::query(boot, seq, ts_s, "tcap.example", None);
        q["t"] = json!("transition");
        q["attempt_id"] = json!(aid);
        q["publication_id"] = json!(seq);
        let ctx = picket_core::logs::decode::Context {
            now: now_23,
            oldest: picket_core::util::window_start(now_23, log_window),
        };
        let b = picket_core::logs::decode::decode_lines(
            q.to_string().as_bytes(),
            &ctx,
            &picket_core::logs::decode::LIMITS,
        )
        .unwrap();
        assert!(b.dropped.is_empty(), "{:?}", b.dropped);
        b
    };

    // 1. Retry `seq=1` (`1969-12-31T23:59:59.500000Z`) for `aid_retry`: dedup recognizes it in
    // `1970-01-01T00.db`, does NOT create `1969-12-31T23.db`, AND recovers `1970-01-01T00`'s
    // durable `(1, 0)` count into `core.db`.
    let r_retry = c0
        .state
        .logs
        .store_batch(
            &c0.state,
            &edge.id,
            &edge.fingerprint,
            decode_t(1, "1969-12-31T23:59:59.500000Z", aid_retry),
        )
        .await
        .unwrap();
    assert_eq!(
        (r_retry.stored, r_retry.transition_only, r_retry.duplicates),
        (0, 0, 1)
    );
    assert!(
        store0.open(&h_23, false).unwrap().is_none(),
        "deduplicated legacy retry must not create an empty 1969-12-31T23.db"
    );
    let (retry_kept, retry_not_kept, retry_json): (i64, i64, String) = {
        let eid = edge.id.clone();
        c0.state
            .db
            .read(move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT transition_only_count, transition_only_not_kept, transition_counts_json
                     FROM activation_query_bounds WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, aid_retry],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?)
            })
            .await
            .unwrap()
    };
    let retry_map: BTreeMap<String, (i64, i64)> = serde_json::from_str(&retry_json).unwrap();
    assert_eq!((retry_kept, retry_not_kept), (1, 0));
    assert_eq!(retry_map.get("1970-01-01T00"), Some(&(1, 0)));

    // 2. Reopen Core with cap = 1 and ingest new `seq=2` for `aid_retry`: must NOT be admitted.
    c0.stop.cancel();
    let dir1 = tempfile::tempdir().unwrap();
    common::snapshot_dir(c0.dir.path(), dir1.path());
    let init1 = c0.init.clone();
    drop(c0);
    let c1 = common::start_core_in(
        dir1,
        init1,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await;
    c1.state.clock.pin(true);
    common::settled(&c1).await;
    c1.state.logs.set_transition_only_cap(1);

    let r_next = c1
        .state
        .logs
        .store_batch(
            &c1.state,
            &edge.id,
            &edge.fingerprint,
            decode_t(2, "1969-12-31T23:59:59.600000Z", aid_retry),
        )
        .await
        .unwrap();
    assert_eq!(
        r_next.transition_only, 0,
        "at cap 1 after reopen, seq 2 must be not_kept rather than wrongly admitted"
    );
    let store1 = c1.state.logs.writer().store().clone();
    let p23_rows: i64 = store1
        .open(&h_23, false)
        .unwrap()
        .unwrap()
        .conn
        .query_row(
            "SELECT count(*) FROM transition_only WHERE edge_id = ?1 AND attempt_id = ?2",
            rusqlite::params![edge.id, aid_retry],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(p23_rows, 0);
    let (after_kept, after_not_kept): (i64, i64) = {
        let eid = edge.id.clone();
        c1.state
            .db
            .read(move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT transition_only_count, transition_only_not_kept
                     FROM activation_query_bounds WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, aid_retry],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap()
    };
    assert_eq!((after_kept, after_not_kept), (1, 1));

    // 3. Subsequent ingest WITHOUT prior retry (`aid_subseq`, cap = 1): `seq=11` must see
    // `1970-01-01T00.db`'s uncommitted-to-core.db `(1, 0)` immediately, reject `seq=11` as
    // `not_kept`, and record both hours in `core.db`.
    let r_subseq = c1
        .state
        .logs
        .store_batch(
            &c1.state,
            &edge.id,
            &edge.fingerprint,
            decode_t(11, "1969-12-31T23:59:59.600000Z", aid_subseq),
        )
        .await
        .unwrap();
    assert_eq!(
        r_subseq.transition_only, 0,
        "subsequent ingest without retry still enforces cap 1"
    );
    let (sub_kept, sub_not_kept, sub_json): (i64, i64, String) = {
        let eid = edge.id.clone();
        c1.state
            .db
            .read(move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT transition_only_count, transition_only_not_kept, transition_counts_json
                     FROM activation_query_bounds WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, aid_subseq],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?)
            })
            .await
            .unwrap()
    };
    let sub_map: BTreeMap<String, (i64, i64)> = serde_json::from_str(&sub_json).unwrap();
    assert_eq!((sub_kept, sub_not_kept), (1, 1));
    assert_eq!(sub_map.get("1970-01-01T00"), Some(&(1, 0)));
    assert_eq!(sub_map.get("1969-12-31T23"), Some(&(0, 1)));

    // 4. Cap = 2 positive control (`aid_cap2`, where `core.db` ALREADY recorded `1970-01-01T00`):
    // must NOT double-count `1970-01-01T00`, admitting `seq=21` and rejecting `seq=22`.
    c1.state.logs.set_transition_only_cap(2);
    let r_21 = c1
        .state
        .logs
        .store_batch(
            &c1.state,
            &edge.id,
            &edge.fingerprint,
            decode_t(21, "1969-12-31T23:59:59.600000Z", aid_cap2),
        )
        .await
        .unwrap();
    assert_eq!(
        r_21.transition_only, 1,
        "cap 2 admits second row without double-counting legacy hour"
    );
    let r_22 = c1
        .state
        .logs
        .store_batch(
            &c1.state,
            &edge.id,
            &edge.fingerprint,
            decode_t(22, "1969-12-31T23:59:59.700000Z", aid_cap2),
        )
        .await
        .unwrap();
    assert_eq!(r_22.transition_only, 0, "cap 2 rejects third row once 1+1=2 kept");

    // 5. Duplicate copies of ONE key across `1969-12-31T23.db` and `1970-01-01T00.db` (even with
    // stale inflated `core.db` count = 2) must NOT exhaust cap = 2 prematurely: distinct key `31`
    // is admitted (2 distinct kept keys) and distinct key `32` is rejected.
    let aid_dup_cap2 = "aa11000000000004";
    {
        for h in [h_23, h_00] {
            let p = store1.open(&h, true).unwrap().unwrap();
            p.conn
                .execute(
                    "INSERT INTO transition_only(edge_id, boot, seq, ts, qname, decision, attempt_id)
                     VALUES (?1, ?2, 30, '1969-12-31T23:59:59.500000Z', 'dup.example', 'allow', ?3)",
                    rusqlite::params![edge.id, boot, aid_dup_cap2],
                )
                .unwrap();
            p.conn
                .execute(
                    "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                     VALUES (?1, ?2, 30, ?3, 1)",
                    rusqlite::params![edge.id, boot, aid_dup_cap2],
                )
                .unwrap();
            p.conn
                .execute(
                    "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                     VALUES (?1, ?2, 1, 0)",
                    rusqlite::params![edge.id, aid_dup_cap2],
                )
                .unwrap();
        }
        let eid = edge.id.clone();
        c1.state
            .db
            .write(move |conn| {
                conn.execute(
                    "INSERT INTO activation_query_bounds(
                         edge_id, attempt_id, first_query_at, last_query_at,
                         transition_counts_json, transition_only_count, transition_only_not_kept
                     ) VALUES (?1, ?2, '1969-12-31T23:59:59.500000Z', '1969-12-31T23:59:59.500000Z',
                               '{\"1969-12-31T23\":[1,0],\"1970-01-01T00\":[1,0]}', 2, 0)",
                    rusqlite::params![eid, aid_dup_cap2],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }
    let r_31 = c1
        .state
        .logs
        .store_batch(
            &c1.state,
            &edge.id,
            &edge.fingerprint,
            decode_t(31, "1969-12-31T23:59:59.600000Z", aid_dup_cap2),
        )
        .await
        .unwrap();
    assert_eq!(
        r_31.transition_only, 1,
        "two copies of one key across adjacent pre-epoch partitions must not exhaust cap = 2"
    );
    let r_32 = c1
        .state
        .logs
        .store_batch(
            &c1.state,
            &edge.id,
            &edge.fingerprint,
            decode_t(32, "1969-12-31T23:59:59.700000Z", aid_dup_cap2),
        )
        .await
        .unwrap();
    assert_eq!(
        r_32.transition_only, 0,
        "third distinct key is rejected once two distinct keys are kept"
    );
    let (dup_kept, dup_not_kept): (i64, i64) = {
        let eid = edge.id.clone();
        c1.state
            .db
            .read(move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT transition_only_count, transition_only_not_kept
                     FROM activation_query_bounds WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, aid_dup_cap2],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap()
    };
    assert_eq!((dup_kept, dup_not_kept), (2, 1));

    // 6. Production 100,000 cap across reopen + submitting two hours later: commit 100,000 kept
    // in `2026-06-01T10.db` without updating `core.db`, reopen Core at the production 100,000 cap,
    // and submit row 100,001 two hours later (`2026-06-01T12:10:00Z`): must NOT admit row 100,001.
    let aid_prod = "aa11000000000005";
    let h_10: Timestamp = "2026-06-01T10:00:00Z".parse().unwrap();
    let t_1210: Timestamp = "2026-06-01T12:10:00Z".parse().unwrap();
    {
        let p10 = store1.open(&h_10, true).unwrap().unwrap();
        p10.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES (?1, ?2, ?3, 0)",
                rusqlite::params![
                    edge.id,
                    aid_prod,
                    picket_core::logs::transition_check::MAX_TRANSITION_ONLY_PER_WINDOW
                ],
            )
            .unwrap();
    }
    c1.stop.cancel();
    let dir2 = tempfile::tempdir().unwrap();
    common::snapshot_dir(c1.dir.path(), dir2.path());
    let init2 = c1.init.clone();
    drop(c1);
    let c2 = common::start_core_in(
        dir2,
        init2,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await;
    c2.state.clock.pin(true);
    common::settled(&c2).await;
    // Keep production default cap (100,000).
    let mut q_late = common::edge::query(boot, 100_001, "2026-06-01T12:10:00.000000Z", "late.example", None);
    q_late["t"] = json!("transition");
    q_late["attempt_id"] = json!(aid_prod);
    q_late["publication_id"] = json!(100_001u64);
    let late_ctx = picket_core::logs::decode::Context {
        now: t_1210,
        oldest: picket_core::util::window_start(t_1210, log_window),
    };
    let late_batch = picket_core::logs::decode::decode_lines(
        q_late.to_string().as_bytes(),
        &late_ctx,
        &picket_core::logs::decode::LIMITS,
    )
    .unwrap();
    let r_late = c2
        .state
        .logs
        .store_batch(&c2.state, &edge.id, &edge.fingerprint, late_batch)
        .await
        .unwrap();
    assert_eq!(
        r_late.transition_only, 0,
        "after reopen, submitting 2 hours later against 100,000 committed rows must not admit #100,001"
    );
    let (prod_kept, prod_not_kept): (i64, i64) = {
        let eid = edge.id.clone();
        c2.state
            .db
            .read(move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT transition_only_count, transition_only_not_kept
                     FROM activation_query_bounds WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, aid_prod],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap()
    };
    assert_eq!(
        (prod_kept, prod_not_kept),
        (
            picket_core::logs::transition_check::MAX_TRANSITION_ONLY_PER_WINDOW,
            1
        )
    );
}

/// #130/#144: Cross-partition pre-epoch overlap deductions survive `LogRetention` deleting
/// `1969-12-31T23.db` (lazily migrating schema-7 `1970-01-01T00.db` to schema 8), subsequent
/// writes into `1970-01-01T00.db` (respecting the distinct-key cap without double-counting the
/// duplicate), and Core reopen reconciliation.
#[tokio::test(flavor = "multi_thread")]
async fn pre_epoch_overlap_deduction_survives_retention_reopen_and_subsequent_writes() {
    use picket_core::clock::ManualTime;
    use picket_core::logs::LogRetention;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;
    use serde_json::json;

    let c0 = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c0.state.clock.pin(true);
    common::settled(&c0).await;
    let edge = common::edge::FakeEdge::registered(&c0, "edge-overlap-persist").await;
    let boot = "aabbccddeeff0011";
    let aid = "bb44000000000001";
    let log_window = c0.state.settings().retention.query_logs.as_duration();
    let h_23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
    let h_00: Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();

    // Seed genuine schema-7 partitions (`transition_only_totals` WITHOUT `kept_deduct` /
    // `not_kept_deduct` and `PRAGMA user_version = 7`):
    // - `1969-12-31T23.db`: kept keys {seq 1, seq 2} (`kept = 2, not_kept = 0`)
    // - `1970-01-01T00.db`: duplicate kept key {seq 2} (`kept = 1, not_kept = 0`)
    let downgrade_to_schema_7 = |conn: &rusqlite::Connection| {
        conn.execute_batch(
            "DROP TABLE transition_only_totals;
             CREATE TABLE transition_only_totals (
                 edge_id TEXT NOT NULL,
                 attempt_id TEXT NOT NULL,
                 kept INTEGER NOT NULL,
                 not_kept INTEGER NOT NULL,
                 PRIMARY KEY (edge_id, attempt_id)
             );
             PRAGMA user_version = 7;",
        )
        .unwrap();
    };
    {
        let store0 = c0.state.logs.writer().store().clone();
        let p23 = store0.open(&h_23, true).unwrap().unwrap();
        downgrade_to_schema_7(&p23.conn);
        for (seq, ts_s) in [
            (1i64, "1969-12-31T23:59:59.100000Z"),
            (2, "1969-12-31T23:59:59.500000Z"),
        ] {
            p23.conn
                .execute(
                    "INSERT INTO transition_only(edge_id, boot, seq, ts, qname, decision, attempt_id)
                     VALUES (?1, ?2, ?3, ?4, 'dup.example', 'allow', ?5)",
                    rusqlite::params![edge.id, boot, seq, ts_s, aid],
                )
                .unwrap();
            p23.conn
                .execute(
                    "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                     VALUES (?1, ?2, ?3, ?4, 1)",
                    rusqlite::params![edge.id, boot, seq, aid],
                )
                .unwrap();
        }
        p23.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES (?1, ?2, 2, 0)",
                rusqlite::params![edge.id, aid],
            )
            .unwrap();

        let p00 = store0.open(&h_00, true).unwrap().unwrap();
        downgrade_to_schema_7(&p00.conn);
        p00.conn
            .execute(
                "INSERT INTO transition_only(edge_id, boot, seq, ts, qname, decision, attempt_id)
                 VALUES (?1, ?2, 2, '1969-12-31T23:59:59.500000Z', 'dup.example', 'allow', ?3)",
                rusqlite::params![edge.id, boot, aid],
            )
            .unwrap();
        p00.conn
            .execute(
                "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                 VALUES (?1, ?2, 2, ?3, 1)",
                rusqlite::params![edge.id, boot, aid],
            )
            .unwrap();
        p00.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES (?1, ?2, 1, 0)",
                rusqlite::params![edge.id, aid],
            )
            .unwrap();
    }
    // Seed an active window in `core.db` that has not yet reconciled those partition counts.
    {
        let eid = edge.id.clone();
        c0.state
            .db
            .write(move |conn| {
                conn.execute(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind,
                         start_seq, end_seq, started_at, closed_at,
                         first_query_at, last_query_at, status, dirty,
                         transition_counts_json, transition_only_count, transition_only_not_kept
                     ) VALUES (?1, ?2, ?3, 'attempt', 1, 10,
                               '1969-12-31T23:59:50.000000Z', '1970-01-01T00:05:00.000000Z',
                               '1969-12-31T23:59:59.100000Z', '1970-01-01T00:05:00.000000Z',
                               'open', 0, '{}', 0, 0)",
                    rusqlite::params![eid, aid, boot],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }

    let read_counts = |state: std::sync::Arc<picket_core::state::AppState>, eid: String| async move {
        state
            .db
            .read(move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT transition_only_count, transition_only_not_kept
                     FROM activation_windows WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![eid, aid],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                )?)
            })
            .await
            .unwrap()
    };

    // 0. Deletion-first check: snapshot `c0` before any ingest/reconciliation has run, verify
    // `1970-01-01T00.db` is still schema 7 right before retention, then run `LogRetention` alone
    // and verify `LogRetention` itself migrates `00.db` to schema 8 and persists `kept_deduct = 1`.
    let retention_now = "1970-01-01T00:30:00Z"
        .parse::<Timestamp>()
        .unwrap()
        .checked_add(log_window)
        .unwrap();
    c0.stop.cancel();
    let dir_del = tempfile::tempdir().unwrap();
    common::snapshot_dir(c0.dir.path(), dir_del.path());
    let dir1 = tempfile::tempdir().unwrap();
    common::snapshot_dir(c0.dir.path(), dir1.path());
    let init1 = c0.init.clone();
    drop(c0);
    {
        let c_del = common::start_core_in(
            dir_del,
            init1.clone(),
            picket_core::run::StartOptions {
                release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
                ..Default::default()
            },
        )
        .await;
        c_del.state.clock.pin(true);
        common::settled(&c_del).await;
        {
            let store_del = c_del.state.logs.writer().store().clone();
            let p00_before = store_del.open(&h_00, false).unwrap().unwrap();
            assert_eq!(
                p00_before.schema_version, 7,
                "00.db must still be schema 7 immediately before deletion-first LogRetention"
            );
            assert!(
                !p00_before.has_column("transition_only_totals", "kept_deduct"),
                "00.db must not yet have kept_deduct before deletion-first LogRetention"
            );
        }
        let cx_del = RetentionCx {
            clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(retention_now))).into(),
            settings: c_del.state.settings(),
        };
        // T14: Inject a `core.db` count-write failure before the first deletion-first step and
        // verify T23 stays on disk available for retry until the fault clears.
        c_del
            .state
            .db
            .write({
                let sql = format!(
                    "CREATE TRIGGER refuse_del_counts_win BEFORE UPDATE ON activation_windows
                     WHEN NEW.attempt_id = '{aid}'
                     BEGIN SELECT RAISE(ABORT, 'inject core.db count write failure'); END;
                     CREATE TRIGGER refuse_del_counts_bounds BEFORE INSERT ON activation_query_bounds
                     WHEN NEW.attempt_id = '{aid}'
                     BEGIN SELECT RAISE(ABORT, 'inject core.db bounds write failure'); END;"
                );
                move |c| {
                    c.execute_batch(&sql)?;
                    Ok::<_, anyhow::Error>(())
                }
            })
            .await
            .unwrap();
        assert_eq!(
            LogRetention::of(&c_del.state).step(&cx_del).await.unwrap(),
            Step::Done
        );
        {
            let store_del = c_del.state.logs.writer().store().clone();
            assert!(
                store_del.open(&h_23, false).unwrap().is_some(),
                "failed pre-delete core.db count write must leave 1969-12-31T23.db on disk for retry"
            );
        }
        c_del
            .state
            .db
            .write(|c| {
                c.execute_batch(
                    "DROP TRIGGER refuse_del_counts_win; DROP TRIGGER refuse_del_counts_bounds;",
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        assert_eq!(
            LogRetention::of(&c_del.state).step(&cx_del).await.unwrap(),
            Step::Done
        );
        {
            let store_del = c_del.state.logs.writer().store().clone();
            assert!(
                store_del.open(&h_23, false).unwrap().is_none(),
                "deletion-first LogRetention must delete 1969-12-31T23.db"
            );
            let p00_after = store_del.open(&h_00, false).unwrap().unwrap();
            assert_eq!(
                p00_after.schema_version,
                picket_core::logs::partition::LOG_SCHEMA_VERSION,
                "deletion-first LogRetention must migrate schema-7 00.db to schema 8"
            );
            let deduct: (i64, i64, i64) = p00_after
                .conn
                .query_row(
                    "SELECT kept_deduct, not_kept_deduct, next_not_kept_deduct FROM transition_only_totals
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    rusqlite::params![edge.id, aid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(
                deduct,
                (1, 0, 0),
                "deletion-first LogRetention must persist kept_deduct = 1 before any ingest or reconciliation"
            );
        }
        // T13: Deletion-first LogRetention must durably reconcile `23.db`'s kept contribution into
        // `core.db` before persisting `kept_deduct = 1` on `00.db` and unlinking `23.db`, so
        // admission retains the kept count (`2`, not `0`) for the replayable keys.
        assert_eq!(
            read_counts(c_del.state.clone(), edge.id.clone()).await,
            (2, 0),
            "deletion-first LogRetention must preserve expiring 23.db kept counts in core.db before unlink"
        );
        // Arch #2: A single expired pre-epoch partition whose pre-delete handoff fails must defer
        // only itself without blocking deletion of later unrelated expired partitions (`LogStore::list`
        // sorts oldest-first, so place the failing T19/T20 pair earlier than independent T22 with an
        // empty T21 gap and already-deleted T23).
        let h_fail: Timestamp = "1969-12-31T19:00:00Z".parse().unwrap();
        let h_pair: Timestamp = "1969-12-31T20:00:00Z".parse().unwrap();
        let h_later_indep: Timestamp = "1969-12-31T22:00:00Z".parse().unwrap();
        let aid_defer = "bb44000000000099";
        {
            let store_del = c_del.state.logs.writer().store().clone();
            let p_fail = store_del.open(&h_fail, true).unwrap().unwrap();
            p_fail
                .conn
                .execute(
                    "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                     VALUES (?1, ?2, 1, 0)",
                    rusqlite::params![edge.id, aid_defer],
                )
                .unwrap();
            let _ = store_del.open(&h_pair, true).unwrap().unwrap();
            let _ = store_del.open(&h_later_indep, true).unwrap().unwrap();
        }
        c_del
            .state
            .db
            .write({
                let sql = format!(
                    "CREATE TRIGGER refuse_defer_bounds BEFORE INSERT ON activation_query_bounds
                     WHEN NEW.attempt_id = '{aid_defer}'
                     BEGIN SELECT RAISE(ABORT, 'inject pre-delete handoff failure'); END;"
                );
                move |c| {
                    c.execute_batch(&sql)?;
                    Ok::<_, anyhow::Error>(())
                }
            })
            .await
            .unwrap();
        assert_eq!(
            LogRetention::of(&c_del.state).step(&cx_del).await.unwrap(),
            Step::Done
        );
        {
            let store_del = c_del.state.logs.writer().store().clone();
            assert!(
                store_del.open(&h_later_indep, false).unwrap().is_none(),
                "independent expired partition sorting after the failing pair must still be deleted"
            );
            assert!(
                !store_del.path_for(&h_pair).exists(),
                "expired healthy neighbor T20 is deleted in pass 1, leaving T19 isolated"
            );
            assert!(
                store_del.path_for(&h_fail).exists(),
                "expired partition whose pre-delete core.db handoff failed must remain deferred on disk"
            );
        }
        // Pass 2 (with neighbor T20 already removed so T19 is now isolated, trigger STILL active):
        // retention MUST still run pre-delete reconciliation and keep T19 on disk rather than
        // unlinking it via an isolated shortcut before its counts reach core.db.
        assert_eq!(
            LogRetention::of(&c_del.state).step(&cx_del).await.unwrap(),
            Step::Done
        );
        assert!(
            c_del.state.logs.writer().store().path_for(&h_fail).exists(),
            "isolated retry with failing core.db handoff must keep T19 on disk"
        );
        // Clear fault and run pass 3: isolated T19 must reconcile its (1, 0) count into core.db
        // before unlinking.
        c_del
            .state
            .db
            .write(|c| {
                c.execute_batch("DROP TRIGGER refuse_defer_bounds;")?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        assert_eq!(
            LogRetention::of(&c_del.state).step(&cx_del).await.unwrap(),
            Step::Done
        );
        assert!(
            !c_del.state.logs.writer().store().path_for(&h_fail).exists(),
            "T19 must unlink once isolated pre-delete handoff succeeds"
        );
        let deferred_counts: (i64, i64) = c_del
            .state
            .db
            .read({
                let eid = edge.id.clone();
                move |c| {
                    Ok::<_, anyhow::Error>(c.query_row(
                        "SELECT transition_only_count, transition_only_not_kept
                         FROM activation_query_bounds WHERE edge_id = ?1 AND attempt_id = ?2",
                        rusqlite::params![eid, aid_defer],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?)
                }
            })
            .await
            .unwrap();
        assert_eq!(
            deferred_counts,
            (1, 0),
            "isolated retry after neighbor deletion must preserve T19's kept count in core.db"
        );
        c_del.stop.cancel();
    }

    // 1. Reopen Core (`c1`) and trigger startup reconciliation by posting a duplicate retry of
    // seq 2 into `00.db`: `core.db` must count 2 distinct kept keys (never 3).
    let c1 = common::start_core_in(
        dir1,
        init1,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await;
    c1.state.clock.pin(true);
    common::settled(&c1).await;
    c1.state.logs.set_transition_only_cap(3);

    // Send duplicate seq 2 at `1969-12-31T23:59:59.500000Z` -> triggers reconciliation + dedup.
    let now_0001: Timestamp = "1970-01-01T00:01:00Z".parse().unwrap();
    let send_t_only = |state: &std::sync::Arc<picket_core::state::AppState>,
                       eid: &str,
                       fp: &str,
                       seq: u64,
                       ts_s: &str,
                       qname: &str| {
        let mut q = common::edge::query(boot, seq, ts_s, qname, None);
        q["t"] = json!("transition");
        q["attempt_id"] = json!(aid);
        q["publication_id"] = json!(seq);
        let ctx = picket_core::logs::decode::Context {
            now: now_0001,
            oldest: picket_core::util::window_start(now_0001, log_window),
        };
        let batch = picket_core::logs::decode::decode_lines(
            q.to_string().as_bytes(),
            &ctx,
            &picket_core::logs::decode::LIMITS,
        )
        .unwrap();
        let state = state.clone();
        let eid = eid.to_string();
        let fp = fp.to_string();
        async move { state.logs.store_batch(&state, &eid, &fp, batch).await.unwrap() }
    };

    let r_dup = send_t_only(
        &c1.state,
        &edge.id,
        &edge.fingerprint,
        2,
        "1969-12-31T23:59:59.500000Z",
        "dup.example",
    )
    .await;
    assert_eq!(r_dup.transition_only, 0);
    assert_eq!(
        read_counts(c1.state.clone(), edge.id.clone()).await,
        (2, 0),
        "initial reconciliation must count 2 distinct kept keys across 23.db and 00.db"
    );
    common::settled(&c1).await;

    // 2. Run `LogRetention` with cutoff `1970-01-01T00:30:00Z`: deletes `1969-12-31T23.db` while
    // retaining `1970-01-01T00.db` with `kept_deduct = 1`.
    let cx_ret = RetentionCx {
        clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(retention_now))).into(),
        settings: c1.state.settings(),
    };
    let log_ret = LogRetention::of(&c1.state);
    assert_eq!(log_ret.step(&cx_ret).await.unwrap(), Step::Done);
    {
        let store1 = c1.state.logs.writer().store().clone();
        assert!(
            store1.open(&h_23, false).unwrap().is_none(),
            "LogRetention must delete 1969-12-31T23.db"
        );
        let p00 = store1
            .open(&h_00, false)
            .unwrap()
            .expect("1970-01-01T00.db must remain retained");
        assert_eq!(
            p00.schema_version,
            picket_core::logs::partition::LOG_SCHEMA_VERSION,
            "LogRetention delete must migrate surviving schema-7 00.db to schema 8"
        );
        let (kept_d, nk_d): (i64, i64) = p00
            .conn
            .query_row(
                "SELECT kept_deduct, not_kept_deduct FROM transition_only_totals
                 WHERE edge_id = ?1 AND attempt_id = ?2",
                rusqlite::params![edge.id, aid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            (kept_d, nk_d),
            (1, 0),
            "persisted overlap deduction on surviving 00.db must equal 1"
        );
    }

    // 3. Submit a NEW distinct key `seq 3` into `00.db` with `cap = 3`: MUST be accepted as the
    // 3rd distinct key (not blocked by double-counting seq 2!), bringing total to `(3, 0)`.
    let r_new3 = send_t_only(
        &c1.state,
        &edge.id,
        &edge.fingerprint,
        3,
        "1970-01-01T00:00:30.000000Z",
        "third.example",
    )
    .await;
    assert_eq!(
        r_new3.transition_only, 1,
        "3rd distinct key must be accepted after 23.db deletion (overlap must not consume its cap slot)"
    );
    assert_eq!(
        read_counts(c1.state.clone(), edge.id.clone()).await,
        (3, 0),
        "subsequent write into 00.db must yield 3 kept keys, never 4"
    );

    // 4. Submit a 4th distinct key `seq 4` into `00.db`: exceeds cap 3 -> dropped, total `(3, 1)`.
    let r_new4 = send_t_only(
        &c1.state,
        &edge.id,
        &edge.fingerprint,
        4,
        "1970-01-01T00:00:40.000000Z",
        "fourth.example",
    )
    .await;
    assert_eq!(r_new4.transition_only, 0, "4th distinct key must be dropped at cap = 3");
    assert_eq!(
        read_counts(c1.state.clone(), edge.id.clone()).await,
        (3, 1),
        "dropped 4th key must record (3, 1)"
    );

    // 5. Reopen Core (`c2`) with `23.db` gone and trigger startup reconciliation: persisted
    // `kept_deduct = 1` on `00.db` must keep `(3, 1)` intact (never inflating back to `(4, 1)`).
    c1.stop.cancel();
    let dir2 = tempfile::tempdir().unwrap();
    common::snapshot_dir(c1.dir.path(), dir2.path());
    let init2 = c1.init.clone();
    drop(c1);
    let c2 = common::start_core_in(
        dir2,
        init2,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await;
    c2.state.clock.pin(true);
    common::settled(&c2).await;
    c2.state.logs.set_transition_only_cap(3);

    let r_reopen_dup = send_t_only(
        &c2.state,
        &edge.id,
        &edge.fingerprint,
        3,
        "1970-01-01T00:00:30.000000Z",
        "third.example",
    )
    .await;
    assert_eq!(r_reopen_dup.transition_only, 0);
    assert_eq!(
        read_counts(c2.state.clone(), edge.id.clone()).await,
        (3, 1),
        "reopen reconciliation after 23.db deletion must preserve (3, 1) without double-counting"
    );
    {
        let store2 = c2.state.logs.writer().store().clone();
        let p00 = store2.open(&h_00, false).unwrap().unwrap();
        let raw_and_deduct: (i64, i64, i64, i64) = p00
            .conn
            .query_row(
                "SELECT kept, not_kept, kept_deduct, not_kept_deduct FROM transition_only_totals
                 WHERE edge_id = ?1 AND attempt_id = ?2",
                rusqlite::params![edge.id, aid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            raw_and_deduct,
            (2, 1, 1, 0),
            "00.db must retain raw (2, 1) with persisted deduction (1, 0)"
        );
    }
}

#[tokio::test]
async fn http_log_ingest_uses_core_clock_for_retention_window() {
    use picket_core::clock::ManualTime;
    use picket_core::logs::LogRetention;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;
    use serde_json::json;

    let host_now = Timestamp::now();
    let core_now = host_now
        .checked_add(jiff::SignedDuration::from_hours(96))
        .unwrap();
    let time = ManualTime::starting_at(core_now);
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    common::settled(&c).await;
    let edge = common::edge::FakeEdge::registered(&c, "edge-http-clock").await;
    let boot = "0123456789abcdef";

    // With Core's manual clock 4 days ahead of host time and the default 72h query-log window:
    // 1. A host-time query posted via `POST /v1/logs` is outside Core's 72h window and must be
    //    dropped as `too_old` (no host-time partition created).
    let q_host = common::edge::query(boot, 1, &picket_core::util::ts(&host_now), "host.example", None);
    let resp_host = edge.post_logs(&[q_host]).await;
    assert_eq!(resp_host.status(), 200, "{}", resp_host.text().await.unwrap());

    let store = c.state.logs.writer().store().clone();
    let host_hour = picket_core::logs::partition::hour_start(&host_now);
    assert!(
        store.open(&host_hour, false).unwrap().is_none(),
        "host-time query 4 days behind Core's clock must be dropped by POST /v1/logs"
    );

    // 2. A Core-clock query posted via `POST /v1/logs` must be stored in Core's clock hour (not
    //    clamped to host time) and survive a retention pass without advancing either clock.
    let q_core = common::edge::query(boot, 2, &picket_core::util::ts(&core_now), "core.example", None);
    let resp_core = edge.post_logs(&[q_core]).await;
    assert_eq!(resp_core.status(), 200, "{}", resp_core.text().await.unwrap());

    let core_hour = picket_core::logs::partition::hour_start(&core_now);
    let stored_before: i64 = store
        .open(&core_hour, false)
        .unwrap()
        .expect("POST /v1/logs must store Core-clock query in Core's clock hour")
        .conn
        .query_row(
            "SELECT count(*) FROM events WHERE edge_id = ?1 AND qname = 'core.example'",
            [&edge.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored_before, 1);
    assert!(
        store.open(&host_hour, false).unwrap().is_none(),
        "Core-clock query must not be clamped back to host time"
    );

    let cx = RetentionCx {
        clock: c.state.clock.clone(),
        settings: c.state.settings(),
    };
    assert_eq!(LogRetention::of(&c.state).step(&cx).await.unwrap(), Step::Done);
    let stored_after: i64 = store
        .open(&core_hour, false)
        .unwrap()
        .expect("LogRetention using Core's clock must preserve the POST /v1/logs partition")
        .conn
        .query_row(
            "SELECT count(*) FROM events WHERE edge_id = ?1 AND qname = 'core.example'",
            [&edge.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored_after, 1);
}

#[tokio::test]
async fn readable_expired_partition_deletes_beside_persistently_unreadable_pre_epoch_neighbor() {
    use picket_core::clock::ManualTime;
    use picket_core::logs::LogRetention;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;
    use serde_json::json;

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    common::settled(&c).await;
    let edge = common::edge::FakeEdge::registered(&c, "edge-corrupt-neighbor").await;
    let log_window = c.state.settings().retention.query_logs.as_duration();
    let cutoff: Timestamp = "1970-01-01T00:01:00Z".parse().unwrap();
    let retention_now = cutoff.checked_add(log_window).unwrap();
    let cx = RetentionCx {
        clock: picket_core::clock::Clock::with_time(Some(ManualTime::starting_at(retention_now))).into(),
        settings: c.state.settings(),
    };

    let h_15: Timestamp = "1969-12-31T15:00:00Z".parse().unwrap();
    let h_16: Timestamp = "1969-12-31T16:00:00Z".parse().unwrap();
    let h_17: Timestamp = "1969-12-31T17:00:00Z".parse().unwrap();
    let h_18: Timestamp = "1969-12-31T18:00:00Z".parse().unwrap();
    let h_19: Timestamp = "1969-12-31T19:00:00Z".parse().unwrap();
    let h_20: Timestamp = "1969-12-31T20:00:00Z".parse().unwrap();
    let h_23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
    let h_00: Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();
    let aid_next = "aa55000000000001";
    let aid_prev = "aa55000000000002";
    let aid_clamped = "aa55000000000003";

    // Case A: readable expired T23 (with client IP/device payload + transition_only_totals (2, 0))
    // beside persistently corrupt LIVE T00 (not yet expired).
    // Case B: persistently corrupt expired T19 beside readable expired T20 (with client IP/device
    // payload + transition_only_totals (1, 0)).
    // Case C: two adjacent expired persistently corrupt pre-epoch partitions T17 and T18 (must
    // both take the terminal unlink path without deadlocking each other).
    // Case D: persistently corrupt expired T15 beside readable expired T16 whose kept_deduct = 1
    // was never backed by core.db (terminal unlink of T15 clamps T16's unbacked deduction to 0 so
    // T16 preserves its (1, 0) kept count in core.db).
    let store = c.state.logs.writer().store().clone();
    {
        let p16 = store.open(&h_16, true).unwrap().unwrap();
        p16.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept, kept_deduct)
                 VALUES (?1, ?2, 1, 0, 1)",
                rusqlite::params![edge.id, aid_clamped],
            )
            .unwrap();

        let p23 = store.open(&h_23, true).unwrap().unwrap();
        p23.conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts, client_ip, device, qname, decision)
                 VALUES (?1, 'b1', 1, '1969-12-31T23:30:00.000000Z', '192.0.2.10', 'dev-23', 'expired.example', 'allow')",
                [&edge.id],
            )
            .unwrap();
        p23.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES (?1, ?2, 2, 0)",
                rusqlite::params![edge.id, aid_next],
            )
            .unwrap();

        let p20 = store.open(&h_20, true).unwrap().unwrap();
        p20.conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts, client_ip, device, qname, decision)
                 VALUES (?1, 'b1', 2, '1969-12-31T20:30:00.000000Z', '192.0.2.20', 'dev-20', 'expired20.example', 'allow')",
                [&edge.id],
            )
            .unwrap();
        p20.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES (?1, ?2, 1, 0)",
                rusqlite::params![edge.id, aid_prev],
            )
            .unwrap();

        std::fs::write(store.path_for(&h_15), b"corrupt-expired-t15").unwrap();
        std::fs::write(store.path_for(&h_17), b"corrupt-expired-t17").unwrap();
        std::fs::write(store.path_for(&h_18), b"corrupt-expired-t18").unwrap();
        std::fs::write(store.path_for(&h_19), b"corrupt-expired-t19").unwrap();
        std::fs::write(store.path_for(&h_00), b"corrupt-live-t00").unwrap();
    }

    // Single pass:
    // - Case A: readable expired T23 reconciles raw (2, 0) and is deleted while corrupt live T00 stays.
    // - Case B: corrupt expired T19 takes terminal unlink; readable expired T20 reconciles (1, 0) and deletes.
    // - Case C: adjacent corrupt expired T17 & T18 both take terminal unlink without deadlocking.
    // - Case D: corrupt expired T15 clamps T16's unbacked kept_deduct to 0 before unlinking, so
    //   readable expired T16 reconciles (1, 0) into core.db and deletes.
    assert_eq!(LogRetention::of(&c.state).step(&cx).await.unwrap(), Step::Done);
    assert!(
        !store.path_for(&h_23).exists(),
        "readable expired T23 must be deleted even while corrupt live T00 remains on disk"
    );
    assert!(
        store.path_for(&h_00).exists(),
        "unexpired corrupt T00 must remain untouched until it expires"
    );
    assert!(
        !store.path_for(&h_20).exists() && !store.path_for(&h_19).exists(),
        "corrupt expired T19 and readable expired T20 must both delete cleanly"
    );
    assert!(
        !store.path_for(&h_17).exists() && !store.path_for(&h_18).exists(),
        "two adjacent expired unreadable partitions must both unlink via the terminal path"
    );
    assert!(
        !store.path_for(&h_15).exists() && !store.path_for(&h_16).exists(),
        "corrupt expired T15 and readable expired T16 must both delete cleanly"
    );

    let read_bound_counts = |aid: &'static str| {
        let state = c.state.clone();
        let eid = edge.id.clone();
        async move {
            state
                .db
                .read(move |conn| {
                    Ok::<_, anyhow::Error>(conn.query_row(
                        "SELECT transition_only_count, transition_only_not_kept
                         FROM activation_query_bounds WHERE edge_id = ?1 AND attempt_id = ?2",
                        rusqlite::params![eid, aid],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                    )?)
                })
                .await
                .unwrap()
        }
    };
    assert_eq!(
        read_bound_counts(aid_next).await,
        (2, 0),
        "T23 raw transition-only counts must be reconciled conservatively before deletion"
    );
    assert_eq!(
        read_bound_counts(aid_prev).await,
        (1, 0),
        "T20 raw transition-only counts must be reconciled conservatively before deletion"
    );
    assert_eq!(
        read_bound_counts(aid_clamped).await,
        (1, 0),
        "terminal unlink of corrupt T15 must clamp T16's unbacked deduction so T16 preserves (1, 0)"
    );
}
