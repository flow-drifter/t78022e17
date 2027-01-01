//! The retention job: deletes expired short-term and long-term history (including resolved
//! alerts aged from resolution time), while keeping recent, open, live, and pinned data.

use crate::common;

use std::time::Duration;

use jiff::Timestamp;
use picket_core::scheduler::Priority;

#[tokio::test(flavor = "multi_thread")]
async fn hourly_job_ages_out_foundation_data() {
    let c = common::start_core(Some(
        serde_json::json!({"web": {"tls": "off"}, "retention": {"short_term": "1h"}}),
    ))
    .await;
    c.state.clock.pin(true);
    let old = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(80)));
    let recent = picket_core::clock::host_now_ts();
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
                    "INSERT INTO crosscheck_seen(qname, qtype, \"check\", at) VALUES (?1, 'A', 'sinkhole', ?2)",
                    rusqlite::params![format!("{id}.example"), at],
                )?;
            }
            // #273: one check's row expiring leaves the other check's row for the name.
            conn.execute(
                "INSERT INTO crosscheck_seen(qname, qtype, \"check\", at) VALUES ('old.example', 'A', 'negative', ?1)",
                [&r],
            )?;
            // Pending edge keys not seen for 72 hours are forgotten.
            let stale = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(73)));
            let fresh_pending =
                picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(70)));
            for (key, seen) in [("SHA256:stale", &stale), ("SHA256:fresh", &fresh_pending)] {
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
    common::wait::poll("start-up's feed runs to end", || {
        let feeds_busy = [
            "manual-allow",
            "manual-block",
            "manual-warn",
            "lookup-exclude",
            "picket--allow",
            "picket--block",
            "picket--lookup-exclude",
        ]
        .iter()
        .any(|f| c.state.feeds.is_busy(f));
        let done = idle(&c.state.scheduler.heavy.stats()) && !feeds_busy;
        async move { done }
    })
    .await;
    let before = c.state.scheduler.heavy.stats();
    c.state.scheduler.heavy.submit(
        Priority::P3,
        Box::new(picket_core::retention::RetentionJob::of(&c.state, true)),
    );
    // The heavy lane's activity signal moves with every job's end.
    common::wait::Signals::of(&c.state)
        .until("the retention job to end", || {
            let s = c.state.scheduler.heavy.stats();
            let done = s.completed > before.completed && idle(&s);
            async move { done }
        })
        .await;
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
    assert_eq!(counts.0, 0, "config change past short-term window deleted");
    assert_eq!(counts.1, 1, "recent config change kept");
    assert_eq!(counts.2, 1, "edge events follow short-term window");
    assert_eq!(counts.3, 2, "feed checks keep long-term 60 days");
    assert_eq!(counts.4, 1, "open alerts stay regardless of age");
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
            let mut x = conn.prepare("SELECT qname || ' ' || \"check\" FROM crosscheck_seen ORDER BY 1")?;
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
        vec!["new.example sinkhole", "old.example negative"],
        "cross-check admissions: dedupe window, per check"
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
/// step, and truncates the WAL. A live core's background readers can legitimately defer
/// truncation, so run the job on initialized databases without starting the server.
#[tokio::test]
async fn a_run_reclaims_free_pages_down_to_the_reserve_and_shrinks_the_wal() {
    use picket_core::db::{Db, DbOptions};
    use picket_core::retention::{Retention, RetentionJob};
    use picket_core::scheduler::{HeavyJob, Step};
    use std::sync::Arc;

    let (dir, ..) = common::init_dir();
    let db = Db::open(DbOptions::core(dir.path())).unwrap();
    let metrics_db = Db::open(DbOptions::metrics(dir.path())).unwrap();
    let settings = db.read(picket_core::settings::load).await.unwrap();
    let config = picket_core::config::ConfigStore::new(db.clone(), None, settings);
    let clock = Arc::new(picket_core::clock::Clock::new());
    clock.pin(true);
    let retention = Retention::default();
    let run = async || {
        let mut job = RetentionJob::new(
            db.clone(),
            metrics_db.clone(),
            clock.clone(),
            config.clone(),
            retention.clone(),
            Arc::default(),
            false,
        );
        while job.step().await.unwrap() == Step::More {}
        retention
            .last_maintenance()
            .expect("the run reported its maintenance")
    };

    // About 80 MB of rows in one transaction, then gone: free pages, and a WAL that held the
    // whole transaction, past the 64 MiB kept for reuse (without `journal_size_limit` it would
    // keep that size).
    db.write(|conn| {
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
    let m = run().await;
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
    let again = run().await;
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
    assert!(
        work < 100,
        "the build's key work was not in core.db: {work} pages"
    );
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
    // A busy checkpoint leaves the WAL in place. Later writes can grow it again after truncation.
    let cp = m.checkpoint.expect("checkpointed");
    let expected = if cp.busy { cp.wal_bytes_before } else { 0 };
    assert_eq!(gauge("wal_after"), Some(expected as f64));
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
        serde_json::json!({"web": {"tls": "off"}, "retention": {"short_term": "1h"}}),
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
        serde_json::json!({"web": {"tls": "off"}, "retention": {"short_term": format!("{minutes}m")}}),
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
    let now = picket_core::clock::host_now_ts();
    // `org.kept` is in bundle `zz`'s key set.
    c.state.keys.put_head("zz", &[("org.kept", 2)]).unwrap();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            let hash = |i: u32| (i as u128).to_be_bytes().to_vec();
            tx.execute(
                "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key, stored_seq) VALUES ('zz', ?1, ?2, 'org.kept', 1)",
                rusqlite::params![hash(0), now],
            )?;
            // The same key in another bundle that no longer has it.
            tx.execute(
                "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key, stored_seq) VALUES ('aa', ?1, ?2, 'org.kept', 1)",
                rusqlite::params![hash(0), now],
            )?;
            tx.execute(
                "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key, stored_seq) VALUES ('zz', ?1, ?2, NULL, 1)",
                rusqlite::params![hash(1), now],
            )?;
            let chunk = picket_core::retention::CHUNK as u32;
            for i in 2..2 * chunk + 3 {
                tx.execute(
                    "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key, stored_seq) VALUES ('mm', ?1, ?2, ?3, 1)",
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
    reg.install(
        reg.assemble("dd", None, Vec::new(), None, None, Default::default())
            .unwrap(),
    );
    reg.mark_damaged("dd", "a test found a file missing");
    let e = common::wait::next_build(&c, &mut events, "dd").await;
    assert!(
        matches!(e, picket_core::compiler::BuildEvent::Failed { .. }),
        "{e:?}"
    );
    let file = reg.view("rr").keys[0].clone();
    let (off, len) = file.filter_part();
    let mut bytes = std::fs::read(file.path()).unwrap();
    bytes[usize::try_from(off + len / 2).unwrap()] ^= 0x5a;
    std::fs::write(file.path(), &bytes).unwrap();
    drop(file);
    let now = picket_core::clock::host_now_ts();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            for (i, (b, key)) in [("dd", "org.gone"), ("dd", "org.kept"), ("rr", "org.gone"), ("rr", "org.kept"), ("zz", "org.gone"), ("zz", "org.kept")]
                .into_iter()
                .enumerate()
            {
                tx.execute(
                    "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key, stored_seq) VALUES (?1, ?2, ?3, ?4, 1)",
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
    assert!(
        matches!(e, picket_core::compiler::BuildEvent::Failed { .. }),
        "{e:?}"
    );
    assert_eq!(
        hit_keys(&c, "dd").await,
        ["org.gone", "org.kept"],
        "no files: nothing known"
    );
    assert_eq!(
        hit_keys(&c, "rr").await,
        ["org.gone", "org.kept"],
        "unreadable: nothing known"
    );
    assert_eq!(
        hit_keys(&c, "zz").await,
        ["org.kept"],
        "a whole set's gone key loses its hit"
    );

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

/// #977: a `-wal` or `-shm` file left without its partition (a crash, or a reader that opened
/// the partition as retention deleted it) goes once its hour is past the log window; one whose
/// hour is still inside the window stays.
#[tokio::test(flavor = "multi_thread")]
async fn orphaned_partition_sidecars_age_out() {
    let c = common::start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    std::fs::create_dir_all(store.dir()).unwrap();
    // Each file alone on its hour: either suffix by itself names an orphan.
    let sidecar = |hours_ago: i64, suffix: &str| {
        let at = Timestamp::now() - jiff::SignedDuration::from_hours(hours_ago);
        let db = store.path_for(&picket_core::logs::partition::hour_start(&at));
        std::path::PathBuf::from(format!("{}{suffix}", db.display()))
    };
    let old = [sidecar(80, "-wal"), sidecar(81, "-shm")];
    let recent = [sidecar(2, "-wal"), sidecar(3, "-shm")];
    for p in old.iter().chain(&recent) {
        std::fs::write(p, b"").unwrap();
    }
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert!(
        old.iter().all(|p| !p.exists()),
        "orphaned files past the window are deleted"
    );
    assert!(
        recent.iter().all(|p| p.exists()),
        "orphaned files inside the window stay"
    );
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
            let now = picket_core::clock::host_now_ts();
            // Each first registered as one kind and named only by a row of another.
            let release = put(&tx, jiff::Timestamp::now(), &dir, kind::RELEASE, b"edge release bytes a feed downloaded")?;
            tx.execute(
                "INSERT INTO feed_runs(feed_id, downloaded_at, status, blob) VALUES ('manual-block', ?2, 'rejected', ?1)",
                rusqlite::params![release, now],
            )?;
            let bundle = put(&tx, jiff::Timestamp::now(), &dir, kind::BUNDLE, b"bundle bytes a manual file holds")?;
            tx.execute(
                "INSERT INTO manual_files(feed_id, blob, version, saved_at) VALUES ('no-such-feed', ?1, 'v', ?2)",
                rusqlite::params![bundle, now],
            )?;
            let set = put(&tx, jiff::Timestamp::now(), &dir, kind::VERDICT_SET, b"verdict-set bytes a release holds")?;
            tx.execute(
                "INSERT INTO edge_releases(version, arch, blob, minisig, added_at, edge_blob, helper_blob, updater_blob, suricata_blob) VALUES ('0.0.7', 'x86_64', ?1, 'sig', ?2, ?1, ?1, ?1, ?1)",
                rusqlite::params![set, now],
            )?;
            let download = put(&tx, jiff::Timestamp::now(), &dir, kind::DOWNLOAD, b"downloaded bytes a bundle version holds")?;
            tx.execute(
                "INSERT INTO bundle_version_blobs(blake3, bundle_id, first) VALUES (?1, 'gone', 1)",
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

/// #130: bundle retention and the bundle blobs a build registers follow core's clock. On a
/// manual clock set in the past, an old version stays until that clock passes `bundle_versions`,
/// then goes with the blobs only it named; the live version and its blobs stay.
#[tokio::test(flavor = "multi_thread")]
async fn bundle_retention_follows_core_clock() {
    use std::collections::BTreeSet;

    use common::bundles::{build, manual_feed, put_entity, save};
    use picket_core::clock::ManualTime;
    use picket_core::compiler::retention::BundleRetention;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;

    let origin: Timestamp = "2020-01-01T00:00:00Z".parse().unwrap();
    let time = ManualTime::starting_at(origin);
    let c = common::start_core_at(Some(serde_json::json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    common::settled(&c).await;
    manual_feed(&c, "f", serde_json::json!({})).await;
    put_entity(
        &c,
        "bundles",
        "b",
        serde_json::json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}]}),
    )
    .await;
    save(&c, "f", "||old.example^\n").await;
    let v1 = build(&c, "b").await.expect("v1 head");
    save(&c, "f", "||old.example^\n||new.example^\n").await;
    let v2 = build(&c, "b").await.expect("v2 head");
    assert_ne!(v1, v2);
    common::settled(&c).await;

    let retain = || async {
        let hook = BundleRetention::of(&c.state);
        while hook.step(&RetentionCx::of(&c.state)).await.unwrap() == Step::More {}
    };
    // The version's `last_used_at` (`None` once collected) and the blobs it names.
    let version = |head: String| {
        c.state.db.read(move |conn| {
            use rusqlite::OptionalExtension;
            let used: Option<Option<String>> = conn
                .query_row(
                    "SELECT last_used_at FROM bundle_versions WHERE bundle_id = 'b' AND head_id = ?1",
                    [&head],
                    |r| r.get(0),
                )
                .optional()?;
            let blobs = picket_core::compiler::store::version_blobs(conn, "b", &head)?;
            Ok::<_, anyhow::Error>((used, blobs.into_iter().collect::<BTreeSet<String>>()))
        })
    };
    // The blob's row (kind, size, created_at) and whether its file is there.
    let blob = |id: String| async {
        let file = picket_core::blobs::path(&c.state.data_dir, &id).unwrap().exists();
        let row = c
            .state
            .db
            .read(move |conn| picket_core::blobs::info(conn, &id))
            .await
            .unwrap();
        (row, file)
    };

    let (_, v1_blobs) = version(v1.clone()).await.unwrap();
    let (_, v2_blobs) = version(v2.clone()).await.unwrap();
    let only_v1: BTreeSet<String> = v1_blobs.difference(&v2_blobs).cloned().collect();
    assert!(only_v1.contains(&v1));
    for id in v1_blobs.union(&v2_blobs) {
        let (row, file) = blob(id.clone()).await;
        let (_, _, created_at) = row.expect("a registered bundle blob");
        assert_eq!(
            created_at,
            picket_core::util::ts(&origin),
            "blob {id} is stamped on core's clock"
        );
        assert!(file);
    }

    let window = c.state.settings().retention.short_term.as_duration();
    let hour = Duration::from_secs(3600);
    time.advance(window - hour);
    retain().await;
    let (used, _) = version(v1.clone()).await.unwrap();
    assert!(used.is_some(), "v1 stays inside short_term on core's clock");
    let (used, _) = version(v2.clone()).await.unwrap();
    assert_eq!(
        used,
        Some(Some(c.state.clock.now_ts())),
        "the live version is used at core's time"
    );
    for id in &only_v1 {
        assert!(blob(id.clone()).await.1, "v1's blob {id} stays");
    }

    time.advance(hour * 2);
    retain().await;
    let (used, _) = version(v1).await.unwrap();
    assert!(used.is_none(), "v1 goes once core's clock passes bundle_versions");
    for id in &only_v1 {
        assert_eq!(blob(id.clone()).await, (None, false), "v1's blob {id} goes");
    }
    for id in &v2_blobs {
        let (row, file) = blob(id.clone()).await;
        assert!(row.is_some() && file, "the live version's blob {id} stays");
    }
}

/// A version of a list that an edge says it runs, or ran before, stays however old it is: the edge still
/// answers from it and its records name it. One that no edge names goes, and the others once they are out of use.
#[tokio::test(flavor = "multi_thread")]
async fn a_version_an_edge_reports_is_kept() {
    use common::bundles::{build, manual_feed, put_entity, save};
    use common::edge::{FakeEdge, eventually, heartbeat, hello, send};
    use picket_core::compiler::retention::BundleRetention;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;

    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(serde_json::json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    common::settled(&c).await;
    manual_feed(&c, "f", serde_json::json!({})).await;
    let bundle = serde_json::json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}]});
    put_entity(&c, "bundles", "b", bundle).await;
    let mut heads = vec![];
    for n in 0..4 {
        save(&c, "f", &format!("||n{n}.example^\n")).await;
        heads.push(build(&c, "b").await.expect("a head"));
    }
    common::settled(&c).await;

    c.state
        .edges
        .hub
        .set_heartbeat_interval(std::time::Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let mut up_ms = 0;
    let mut report = async |head: &str| {
        up_ms += 1000;
        let mut hb = heartbeat("b1", c.state.clock.now(), up_ms, 0);
        hb["versions"] =
            serde_json::json!({"config": "c", "bundles": {"b": picket_api::ids::short_id(head)}});
        send(&mut ws, serde_json::json!({"type": "heartbeat", "data": hb})).await;
        let stored = || async {
            let up = c.state.db.read(|conn| {
                let sql = "SELECT json_extract(heartbeat_json, '$.up_ms') FROM edge_status";
                Ok::<_, anyhow::Error>(conn.query_row(sql, [], |r| r.get::<_, Option<u64>>(0))?)
            });
            up.await.unwrap() == Some(up_ms)
        };
        assert!(eventually(stored).await);
    };
    // Which of the four versions are left once the window has passed again.
    let kept = async || {
        time.advance(c.state.settings().retention.short_term.as_duration() + Duration::from_secs(3600));
        let hook = BundleRetention::of(&c.state);
        while hook.step(&RetentionCx::of(&c.state)).await.unwrap() == Step::More {}
        let sql = "SELECT head_id FROM bundle_versions WHERE bundle_id = 'b'";
        let left = c.state.db.read(move |conn| {
            let mut st = conn.prepare(sql)?;
            let rows = st.query_map([], |r| r.get::<_, String>(0))?;
            Ok::<_, anyhow::Error>(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        });
        let left = left.await.unwrap();
        heads.iter().map(|h| left.contains(h)).collect::<Vec<_>>()
    };

    report(&heads[0]).await;
    report(&heads[1]).await;
    assert_eq!(
        kept().await,
        [true, true, false, true],
        "ran before, runs, unused, live"
    );
    report(&heads[3]).await;
    assert_eq!(kept().await, [false, true, false, true]);
}

/// The changes asked of a UniFi controller go with the short-term data.
#[tokio::test(flavor = "multi_thread")]
async fn asked_unifi_changes_go_after_the_window() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(serde_json::json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    let at = c.state.clock.now_ts();
    let ask = move |db: &mut rusqlite::Connection| {
        let sql = "INSERT INTO unifi_writes(write_id, generation, site_id, edge_id, op_kind, target, op_json,
                       requested_at, state) VALUES ('w1', 'g', 'default', 'e', 'rename_client', 't', '{}', ?1, 'done')";
        Ok::<_, anyhow::Error>(db.execute(sql, [at])?)
    };
    c.state.db.write(ask).await.unwrap();
    let hour = Duration::from_secs(3600);
    let mut left = vec![];
    for step in [
        c.state.settings().retention.short_term.as_duration() - hour,
        hour * 2,
    ] {
        time.advance(step);
        run_retention(&c).await;
        let count = |db: &rusqlite::Connection| {
            Ok::<i64, anyhow::Error>(db.query_row("SELECT count(*) FROM unifi_writes", [], |r| r.get(0))?)
        };
        left.push(c.state.db.read(count).await.unwrap());
    }
    assert_eq!(left, [1, 0]);
}

/// #279: log retention follows core's clock. A partition stays until core's clock passes the end
/// of its hour plus `query_logs`, then goes with its progress, as does the progress of an hour
/// with no partition; the next hour stays. Ingest's window is on the same clock: a record of the
/// expired hour is dropped as too old, so the partition isn't made again.
#[tokio::test(flavor = "multi_thread")]
async fn log_retention_follows_core_clock() {
    use picket_core::logs::partition::{hour_key, hour_start, partition_file_name};

    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(serde_json::json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    common::settled(&c).await;
    let a = common::edge::FakeEdge::registered(&c, "edge-a").await;
    let hour = jiff::SignedDuration::from_hours(1);
    let next = hour_start(&c.state.clock.now());
    let old = next - hour;
    let orphan = old - hour;
    let record = |seq: u64, at: Timestamp| {
        common::edge::query(
            "b1",
            seq,
            &picket_api::time::format_micros(&at),
            "x.example",
            None,
        )
    };
    let r = a
        .post_logs(&[
            record(1, old + jiff::SignedDuration::from_mins(30)),
            record(2, c.state.clock.now()),
        ])
        .await;
    assert_eq!(r.status(), 200);
    let file = |h: Timestamp| c.dir.path().join("logs").join(partition_file_name(&h));
    assert!(file(old).exists() && file(next).exists());
    let (o, n, p) = (hour_key(&old), hour_key(&next), hour_key(&orphan));
    c.state
        .db
        .write(move |conn| {
            for h in [&o, &n, &p] {
                conn.execute(
                    "INSERT OR IGNORE INTO retro_progress(hour, seen) VALUES (?1, 1)",
                    [h],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // Whether the hour has progress kept.
    let progress = |h: Timestamp| {
        let k = hour_key(&h);
        c.state.db.read(move |conn| {
            Ok::<_, anyhow::Error>(conn.query_row(
                "SELECT count(*) > 0 FROM retro_progress WHERE hour = ?1",
                [k],
                |r| r.get::<_, bool>(0),
            )?)
        })
    };

    // Core's clock is moved to just before, then just past, the end of each hour plus the
    // window: first the hour with no partition (it ends where the old hour starts), then the old
    // hour.
    let window = c.state.settings().retention.short_term.as_duration();
    let to = |end: Timestamp| {
        let since = Duration::try_from(c.state.clock.now().duration_since(end)).unwrap_or_default();
        let left = Duration::try_from(end.duration_since(c.state.clock.now())).unwrap_or_default();
        window + left - since
    };
    time.advance(to(old) - Duration::from_secs(60));
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert!(
        progress(orphan).await.unwrap(),
        "progress of an hour with no partition stays inside query_logs on core's clock"
    );
    time.advance(Duration::from_secs(120));
    run_retention(&c).await;
    assert!(!progress(orphan).await.unwrap(), "then goes");
    assert!(
        file(old).exists() && progress(old).await.unwrap(),
        "the old hour stays"
    );

    time.advance(to(next) - Duration::from_secs(60));
    run_retention(&c).await;
    assert!(
        file(old).exists() && progress(old).await.unwrap(),
        "the old hour stays inside query_logs on core's clock"
    );
    time.advance(Duration::from_secs(120));
    run_retention(&c).await;
    assert!(
        !file(old).exists(),
        "the old hour goes once core's clock passes query_logs"
    );
    assert!(!progress(old).await.unwrap(), "its progress goes with it");
    assert!(file(next).exists(), "the next hour stays");
    assert!(progress(next).await.unwrap());

    // A record of the expired hour, arriving late, is too old on core's clock.
    let dropped = || -> f64 {
        c.state
            .metrics
            .counters
            .totals()
            .iter()
            .filter(|((n, l), _)| {
                n == "log_dropped" && l.get("reason").map(String::as_str) == Some("too_old")
            })
            .map(|(_, v)| *v)
            .sum()
    };
    let before = dropped();
    let r = a
        .post_logs(&[record(3, old + jiff::SignedDuration::from_mins(45))])
        .await;
    assert_eq!(r.status(), 200);
    assert_eq!(dropped() - before, 1.0, "dropped as too old");
    assert!(!file(old).exists(), "the expired hour isn't made again");
}

/// A clock that is ahead for a moment, though synchronised, deletes no logs. Once it has gone an hour without a
/// step, it counts.
#[tokio::test(flavor = "multi_thread")]
async fn a_clock_ahead_for_a_moment_deletes_nothing() {
    use picket_core::logs::partition::{hour_start, partition_file_name};
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(serde_json::json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    common::settled(&c).await;
    let a = common::edge::FakeEdge::registered(&c, "edge-a").await;
    let at = picket_api::time::format_micros(&c.state.clock.now());
    let r = a
        .post_logs(&[common::edge::query("b1", 1, &at, "x.example", None)])
        .await;
    assert_eq!(r.status(), 200);
    let hour = partition_file_name(&hour_start(&c.state.clock.now()));
    let file = c.dir.path().join("logs").join(hour);
    let ahead = jiff::SignedDuration::from_hours(24 * 400);
    c.state.clock.last_step();
    for step in [ahead, -ahead] {
        time.step_wall(step);
        run_retention(&c).await;
        assert!(file.exists(), "{step}");
    }
    time.step_wall(ahead);
    run_retention(&c).await;
    time.advance(Duration::from_secs(3600));
    run_retention(&c).await;
    assert!(!file.exists(), "past the window by a steady clock");
}

/// #279: the lookups' retention sweep reads core's clock: what it keeps for the log window
/// (resend ranges, answers no record holds) stays until core's clock passes `query_logs`.
#[tokio::test(flavor = "multi_thread")]
async fn verdict_retention_follows_core_clock() {
    use picket_core::lookups::VerdictRetention;
    use picket_core::retention::{RetentionCx, RetentionHook};
    use picket_core::scheduler::Step;

    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(serde_json::json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    let at = c.state.clock.now_ts();
    c.state
        .db
        .write(move |conn| {
            conn.execute(
                "INSERT INTO lookup_ingested(edge_id, boot, ranges_json, updated_at) VALUES ('e1', 'b1', '[]', ?1)",
                [&at],
            )?;
            conn.execute(
                "INSERT INTO lookup_unrecorded(name, profile, edge_id, first_seen, last_seen, count, counted_json)
                 VALUES ('x.example', 'p1', 'e1', ?1, ?1, 1, '{}')",
                [&at],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let retain = || async {
        let hook = VerdictRetention::of(&c.state);
        while hook.step(&RetentionCx::of(&c.state)).await.unwrap() == Step::More {}
    };
    let rows = || async {
        c.state
            .db
            .read(|conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT (SELECT count(*) FROM lookup_ingested) + (SELECT count(*) FROM lookup_unrecorded)",
                    [],
                    |r| r.get::<_, i64>(0),
                )?)
            })
            .await
            .unwrap()
    };

    let window = c.state.settings().retention.short_term.as_duration();
    time.advance(window - Duration::from_secs(60));
    retain().await;
    assert_eq!(rows().await, 2, "kept inside short_term on core's clock");
    time.advance(Duration::from_secs(120));
    retain().await;
    assert_eq!(rows().await, 0, "gone once core's clock passes short_term");
}

/// Shared short-term (72h) and long-term (60d) retention, resolved alert expiry aged strictly
/// from resolution time, protection for open and reopened alerts, and separation of pending
/// registration expiry (30d).
#[tokio::test(flavor = "multi_thread")]
async fn resolved_alerts_age_out_under_long_term_retention_and_protect_open_and_reopened() {
    use picket_core::alerts::{RaiseSpec, Severity};
    use serde_json::{Value, json};

    let t0 = Timestamp::from_second(1_800_000_000).unwrap();
    let time = picket_core::clock::ManualTime::starting_at(t0);
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    common::settled(&c).await;

    let ui = |method: reqwest::Method, path: &str| {
        common::client()
            .request(method, format!("{}/api/ui/v1{path}", c.base("http")))
            .header("cookie", c.cookie())
            .header("X-Picket-UI", "1")
    };

    // Coverage reports 72h short-term and 60d long-term (including alerts).
    let cov: Value = ui(reqwest::Method::GET, "/coverage")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cov["query_logs"]["retention_s"], json!(72 * 3600));
    assert_eq!(cov["metrics"]["retention_s"], json!(72 * 3600));
    assert_eq!(cov["dnssec_results"]["retention_s"], json!(72 * 3600));
    assert_eq!(cov["alerts"]["retention_s"], json!(60 * 86_400));

    let raise = |key: &str| {
        let alerts = c.state.alerts.clone();
        let key = key.to_string();
        async move {
            alerts
                .raise(RaiseSpec::new(
                    "feed_held",
                    Severity::Warning,
                    key.clone(),
                    format!("Alert {key}"),
                    json!({}),
                ))
                .await
                .unwrap()
        }
    };

    // Seed five alerts + short-term, long-term, and pending-registration rows at T0.
    let open_old = raise("k-open-old").await;
    let resolved_early = raise("k-resolved-early").await;
    let resolved_late = raise("k-resolved-late").await;
    let reopened_hand = raise("k-reopened-hand").await;
    let reopened_raise = raise("k-reopened-raise").await;
    assert_eq!(open_old.resolved_at, None);

    let t0_s = picket_core::util::ts(&t0);
    let early_id = resolved_early.id;
    c.state
        .db
        .write(move |conn| {
            conn.execute(
                "INSERT INTO config_changes(at, entity, entity_id, diff_json) VALUES (?1, 'test', 'short', '{}')",
                [&t0_s],
            )?;
            conn.execute(
                "INSERT INTO feed_checks(feed_id, t, ok) VALUES ('f', ?1, 1)",
                [&t0_s],
            )?;
            conn.execute(
                "INSERT INTO feed_changes(feed_id, t_seen) VALUES ('f', ?1)",
                [&t0_s],
            )?;
            conn.execute(
                "INSERT INTO edge_pending(key_sha256, addr, first_seen, last_seen) VALUES ('SHA256:pending', NULL, ?1, ?1)",
                [&t0_s],
            )?;
            conn.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json)
                 VALUES (?1, 'e1', 'b1', 1, ?2, '{}')",
                rusqlite::params![early_id, t0_s],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // T0 + 1h: resolve early, reopened_hand (by hand), and reopened_raise.
    time.advance(Duration::from_secs(3600));
    let resolved_early = c
        .state
        .alerts
        .resolve(&resolved_early.dedupe_key, None)
        .await
        .unwrap()
        .unwrap();
    assert!(resolved_early.resolved_at.is_some());
    assert!(
        c.state
            .alerts
            .resolve_id(reopened_hand.id)
            .await
            .unwrap()
            .resolved_at
            .is_some()
    );
    assert!(
        c.state
            .alerts
            .resolve(&reopened_raise.dedupe_key, None)
            .await
            .unwrap()
            .unwrap()
            .resolved_at
            .is_some()
    );

    let alert_keys = || async {
        c.state
            .db
            .read(|conn| {
                let mut st = conn.prepare("SELECT dedupe_key FROM alerts ORDER BY dedupe_key")?;
                let v = st
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok::<_, anyhow::Error>(v)
            })
            .await
            .unwrap()
    };
    let table_count = |sql: &'static str| {
        let db = c.state.db.clone();
        async move {
            db.read(move |conn| Ok::<_, anyhow::Error>(conn.query_row(sql, [], |r| r.get::<_, i64>(0))?))
                .await
                .unwrap()
        }
    };

    // T0 + 4d (> 72h short_term and > 72h PENDING_MAX_AGE, < 60d long_term): short-term and
    // 4d-old pending key expire, long-term and alerts stay.
    time.advance(Duration::from_secs(4 * 86_400 - 3600));
    run_retention(&c).await;
    assert_eq!(
        table_count("SELECT count(*) FROM config_changes WHERE entity = 'test'").await,
        0,
        "short-term history expires after 72h"
    );
    assert_eq!(
        table_count("SELECT count(*) FROM edge_pending WHERE key_sha256 = 'SHA256:pending'").await,
        0,
        "pending registration expires after its 72h limit"
    );
    assert_eq!(
        table_count("SELECT count(*) FROM feed_checks WHERE feed_id = 'f'").await,
        1
    );
    assert_eq!(
        table_count("SELECT count(*) FROM feed_changes WHERE feed_id = 'f'").await,
        1
    );
    assert_eq!(alert_keys().await.len(), 5);

    // Shortening retention.short_term to 1d ages short-term history at 1d while leaving pending
    // edge registration expiry at its fixed 72h window.
    let t4d_s = picket_core::util::ts(&c.state.clock.now());
    c.state
        .db
        .write(move |conn| {
            conn.execute(
                "INSERT INTO config_changes(at, entity, entity_id, diff_json) VALUES (?1, 'test', 'short-1d', '{}')",
                [&t4d_s],
            )?;
            conn.execute(
                "INSERT INTO edge_pending(key_sha256, addr, first_seen, last_seen)
                 VALUES ('SHA256:pending-1d', NULL, ?1, ?1)",
                [&t4d_s],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    c.state
        .config
        .patch_settings(
            json!({"retention": {"short_term": "1d"}}),
            picket_core::config::Actor::cli(),
        )
        .await
        .unwrap();
    // T0 + 6d (2d after T0 + 4d: > 1d short_term, < 72h PENDING_MAX_AGE).
    time.advance(Duration::from_secs(2 * 86_400));
    run_retention(&c).await;
    assert_eq!(
        table_count("SELECT count(*) FROM config_changes WHERE entity = 'test'").await,
        0,
        "short-term history follows shortened 1d window"
    );
    assert_eq!(
        table_count("SELECT count(*) FROM edge_pending WHERE key_sha256 = 'SHA256:pending-1d'").await,
        1,
        "registration expiry stays at 72h independently of short-term retention"
    );
    c.state
        .config
        .patch_settings(
            json!({"retention": {"short_term": null}}),
            picket_core::config::Actor::cli(),
        )
        .await
        .unwrap();

    // T0 + 10d: reopen reopened_hand by hand -> resolved_at clears to NULL.
    time.advance(Duration::from_secs(4 * 86_400));
    let reopened = c.state.alerts.reopen_id(reopened_hand.id).await.unwrap();
    assert_eq!(reopened.resolved_at, None);

    // T0 + 20d: resolve resolved_late (aged from T0 + 20d, not T0).
    time.advance(Duration::from_secs(10 * 86_400));
    let late = c
        .state
        .alerts
        .resolve(&resolved_late.dedupe_key, None)
        .await
        .unwrap()
        .unwrap();
    assert!(late.resolved_at.is_some());

    // T0 + 31d: pending registration (> 30d) expires, while long-term (60d) stays.
    time.advance(Duration::from_secs(11 * 86_400));
    run_retention(&c).await;
    assert_eq!(
        table_count("SELECT count(*) FROM edge_pending WHERE key_sha256 = 'SHA256:pending'").await,
        0,
        "stale pending registration expires independently"
    );
    assert_eq!(
        table_count("SELECT count(*) FROM feed_checks WHERE feed_id = 'f'").await,
        1
    );
    assert_eq!(alert_keys().await.len(), 5);

    // T0 + 50d: re-raise reopened_raise (clears resolved_at), then resolve again at T0 + 55d.
    time.advance(Duration::from_secs(19 * 86_400));
    let reraised = raise("k-reopened-raise").await;
    assert_eq!(reraised.resolved_at, None);
    time.advance(Duration::from_secs(5 * 86_400));
    let resolved_again = c
        .state
        .alerts
        .resolve(&reopened_raise.dedupe_key, None)
        .await
        .unwrap()
        .unwrap();
    assert!(resolved_again.resolved_at.is_some());

    // T0 + 60d + 2h: long-term feed checks/changes and resolved_early (resolved at T0 + 1h) expire
    // together with its history and evidence; open, reopened, and later-resolved alerts stay.
    time.advance(Duration::from_secs(5 * 86_400 + 7200));
    run_retention(&c).await;
    assert_eq!(
        table_count("SELECT count(*) FROM feed_checks WHERE feed_id = 'f'").await,
        0
    );
    assert_eq!(
        table_count("SELECT count(*) FROM feed_changes WHERE feed_id = 'f'").await,
        0
    );
    assert_eq!(
        alert_keys().await,
        vec![
            "k-open-old",
            "k-reopened-hand",
            "k-reopened-raise",
            "k-resolved-late",
        ],
        "only resolved_early is >60d past resolution"
    );
    assert_eq!(
        table_count("SELECT count(*) FROM alert_evidence").await,
        0,
        "expired alert's evidence rows are cleaned up"
    );
    let early_hist: i64 = c
        .state
        .db
        .read(move |conn| {
            Ok::<_, anyhow::Error>(conn.query_row(
                "SELECT count(*) FROM alert_history WHERE alert_id = ?1",
                [early_id],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(early_hist, 0, "expired alert's history rows are cleaned up");

    // T0 + 116d: resolved_late (resolved T0 + 20d) and reopened_raise (resolved T0 + 55d) expire;
    // open_old and reopened_hand stay protected forever while open.
    time.advance(Duration::from_secs(56 * 86_400));
    run_retention(&c).await;
    assert_eq!(
        alert_keys().await,
        vec!["k-open-old", "k-reopened-hand"],
        "open and reopened alerts never expire"
    );

    // Updating retention.long_term updates /coverage immediately. The manual clock moved far past
    // web.session_lifetime (12h), so sign in again first.
    let login = common::sign_in(&c.base("http"), &c.init.password).await;
    assert_eq!(login.status(), reqwest::StatusCode::OK);
    let fresh_cookie = common::cookie_for(&common::set_session(&login).expect("session cookie"));
    let ui_fresh = |method: reqwest::Method, path: &str| {
        let mut req = common::client()
            .request(method.clone(), format!("{}/api/ui/v1{path}", c.base("http")))
            .header("cookie", fresh_cookie.clone());
        if method != reqwest::Method::GET {
            req = req.header("X-Picket-UI", "1");
        }
        req
    };
    let r = ui_fresh(reqwest::Method::PUT, "/settings")
        .json(&json!({"retention": {"short_term": "48h", "long_term": "30d"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    let cov: Value = ui_fresh(reqwest::Method::GET, "/coverage")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cov["query_logs"]["retention_s"], json!(48 * 3600));
    assert_eq!(cov["alerts"]["retention_s"], json!(30 * 86_400));
}

/// #1489: deleting an edge ends its active temporary allows (pending revokes included, which it
/// can no longer acknowledge), drops its revoke-only placeholders and external health, and
/// supersedes its current boot, so none of them stays listed, published or kept for ever.
/// Expired and revoked allows keep their outcome, and retention ages everything out: allows past
/// the window, the boot past the window and its arrival margin.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_edges_allows_boots_and_health_end_and_age_out() {
    use picket_core::config::model::{EdgeDef, EntityKind};
    use picket_core::config::{Actor, Op};

    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(serde_json::json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    common::settled(&c).await;
    let edge = common::edge::FakeEdge::registered(&c, "edge-a").await;
    let id = edge.id.clone();
    let t0 = c.state.clock.now();
    let at = |mins: i64| picket_core::util::ts(&(t0 + jiff::SignedDuration::from_mins(mins)));
    let (past, recent, before, later) = (at(-120), at(-20), at(-10), at(60));
    let e = id.clone();
    c.state
        .db
        .write(move |conn| {
            for (allow, created, expires, ended, requested, acked) in [
                ("a-active", &recent, Some(&later), None, None, None),
                // Past its expiry: only its pending revoke keeps it active.
                ("a-pending", &recent, Some(&before), None, None, None),
                ("expired", &past, Some(&before), None, None, None),
                ("revoked", &past, Some(&later), None, Some(&recent), Some(&before)),
                ("ended", &past, Some(&later), Some(&before), None, None),
            ] {
                conn.execute(
                    "INSERT INTO temp_allows(edge_id, allow_id, created_at, expires_at, ended_at,
                        revoke_requested_at, revoke_acked_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?3)",
                    rusqlite::params![e, allow, created, expires, ended, requested, acked],
                )?;
            }
            for (boot, superseded) in [("b-old", Some(&recent)), ("b-now", None)] {
                conn.execute(
                    "INSERT INTO edge_boots(edge_id, boot, edge_version, first_seen, superseded_at)
                     VALUES (?1, ?2, '1.0.0', ?3, ?4)",
                    rusqlite::params![e, boot, past, superseded],
                )?;
            }
            conn.execute(
                "INSERT INTO edge_external_health(edge_id, name, status, checked_at_unix)
                 VALUES (?1, 'guard', 'ok', ?2)",
                rusqlite::params![e, t0.as_second()],
            )?;
            conn.execute(
                "INSERT INTO edge_nat_unverified(edge_id, intent_key) VALUES (?1, 'k')",
                [&e],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // A revoke of an issued allow, and of one core never heard of (a revoke-only placeholder).
    for allow in ["a-pending", "a-unknown"] {
        picket_core::edges::requests::revoke_allow(&c.state, &id, allow)
            .await
            .unwrap();
    }
    // Each allow's outcome columns.
    type Row = (String, Option<String>, Option<String>, Option<String>);
    let rows = || {
        let e = id.clone();
        c.state.db.read(move |conn| {
            let mut st = conn.prepare(
                "SELECT allow_id, expires_at, ended_at, revoke_acked_at FROM temp_allows
                 WHERE edge_id = ?1 ORDER BY allow_id",
            )?;
            let v = st
                .query_map([e], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<Vec<Row>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
    };
    let history = |rows: &[Row]| -> Vec<Row> {
        rows.iter()
            .filter(|r| ["ended", "expired", "revoked"].contains(&r.0.as_str()))
            .cloned()
            .collect()
    };
    let kept = history(&rows().await.unwrap());
    assert_eq!(kept.len(), 3);
    // What `GET temp-allows` lists for the edge: (allow id, state).
    let listed = |state: &'static str| {
        let (c, e) = (&c, id.clone());
        async move {
            let path = format!("/temp-allows?edge={e}&state={state}");
            let (st, v) = common::bundles::get(c, &path).await;
            assert_eq!(st, reqwest::StatusCode::OK, "{v}");
            v["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| {
                    let s = |k: &str| a[k].as_str().unwrap().to_string();
                    (s("allow_id"), s("state"))
                })
                .collect::<std::collections::BTreeMap<String, String>>()
        }
    };
    assert_eq!(listed("active").await.len(), 2);

    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    assert!(
        listed("active").await.is_empty(),
        "no allow of a deleted edge is active"
    );
    let all = listed("all").await;
    let want: std::collections::BTreeMap<String, String> = [
        ("a-active", "ended"),
        ("a-pending", "ended"),
        ("ended", "ended"),
        ("expired", "expired"),
        ("revoked", "revoked"),
    ]
    .into_iter()
    .map(|(a, s)| (a.to_string(), s.to_string()))
    .collect();
    assert_eq!(all, want, "the placeholder stays out of every state");
    let after = rows().await.unwrap();
    assert_eq!(
        history(&after),
        kept,
        "expired and revoked outcomes are not rewritten"
    );
    assert!(
        after.iter().all(|r| r.0 != "a-unknown"),
        "the revoke-only placeholder goes: {after:?}"
    );
    let e = id.clone();
    let (current, health, gaps): (i64, i64, i64) = c
        .state
        .db
        .read(move |conn| {
            Ok::<_, anyhow::Error>((
                conn.query_row(
                    "SELECT count(*) FROM edge_boots WHERE edge_id = ?1 AND superseded_at IS NULL",
                    [&e],
                    |r| r.get(0),
                )?,
                conn.query_row(
                    "SELECT count(*) FROM edge_external_health WHERE edge_id = ?1",
                    [&e],
                    |r| r.get(0),
                )?,
                conn.query_row(
                    "SELECT count(*) FROM edge_nat_unverified WHERE edge_id = ?1",
                    [&e],
                    |r| r.get(0),
                )?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(
        (current, health, gaps),
        (0, 0, 0),
        "the boot is superseded; the health and the redirect gaps go"
    );

    // An edge added again under the same id is neither sent nor charged the old revokes.
    let again = common::edge::FakeEdge::new(&c, "edge-a");
    picket_core::edges::add(
        &c.state.config,
        EdgeDef {
            id: id.clone(),
            name: "edge-a".into(),
            key: again.fingerprint.clone(),
            ..Default::default()
        },
        Actor::cli(),
    )
    .await
    .unwrap();
    let requests = picket_core::edges::requests(&c.state.db, &c.state.clock, &id)
        .await
        .unwrap();
    assert!(requests.revoked_allows.is_none(), "{requests:?}");
    picket_core::edges::requests::revoke_allow(&c.state, &id, "a-new")
        .await
        .unwrap();
    let requests = picket_core::edges::requests(&c.state.db, &c.state.clock, &id)
        .await
        .unwrap();
    assert_eq!(requests.revoked_allows.unwrap().allows, ["a-new"]);
    assert!(listed("active").await.is_empty());
    assert_eq!(history(&rows().await.unwrap()), kept);

    // Retention: the allows go past the window, the boot only past its arrival margin too.
    let boots = || {
        let e = id.clone();
        c.state.db.read(move |conn| {
            let mut st = conn.prepare("SELECT boot FROM edge_boots WHERE edge_id = ?1 ORDER BY boot")?;
            let v = st
                .query_map([e], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
    };
    let window = c.state.settings().retention.short_term.as_duration();
    let margin = picket_core::edges::BOOT_ARRIVAL_MARGIN;
    time.advance(window + margin - Duration::from_secs(60));
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    let left: Vec<String> = rows().await.unwrap().into_iter().map(|r| r.0).collect();
    assert_eq!(left, ["a-new"], "only the new edge's pending revoke stays");
    assert_eq!(boots().await.unwrap(), ["b-now"], "inside its arrival margin");
    time.advance(Duration::from_secs(120));
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert!(boots().await.unwrap().is_empty(), "past it");
}
