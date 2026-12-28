//! The indexes a partition gets once its hour has closed.

use std::time::Duration;

use jiff::Timestamp;
use picket_core::logs::{LogStore, analysis, partition, query};
use serde_json::Value;

use crate::common::logs::Setup;

const LATE: &str = "SELECT coalesce(group_concat(name, ' '), '') FROM (SELECT name FROM sqlite_master
    WHERE type = 'index' AND name IN ('events_qname', 'events_client_ip', 'events_device') ORDER BY name)";
const ALL: &str = "events_client_ip events_device events_qname";

/// The seqs that searches by exact name, device and address find in `hour`.
fn found(store: &LogStore, hour: Timestamp, now: Timestamp) -> [Vec<i64>; 3] {
    let search = |set: fn(&mut query::LogFilters)| {
        let mut q = query::LogQuery::default();
        q.filters.from = Some(crate::common::logs::ts(hour));
        set(&mut q.filters);
        let page = query::search(store, &q, Duration::from_secs(72 * 3600), now).unwrap();
        page.items.iter().map(|r| r.seq).collect()
    };
    [
        search(|f| {
            f.qname = Some("a.example".into());
            f.match_ = Some("exact".into());
        }),
        search(|f| f.device = Some("tablet".into())),
        search(|f| f.source_addr = Some("192.0.2.10".into())),
    ]
}

/// An open hour goes without the indexes and gets them when it closes, also after a build that
/// failed. Searches find the same records before and after. A late record goes into them,
/// and an hour whose first record comes after its close gets them too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partition_gets_its_last_indexes_when_its_hour_closes() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let store = s.c.state.logs.writer().store().clone();
    let hour = partition::hour_start(&time.now());
    let q = |seq, at, name| s.q("b-ix", seq, at, name, "allow", Value::Null);
    s.post(vec![
        q(1, hour, "a.example"),
        q(2, hour, "b.example"),
        q(3, hour, "a.example"),
    ])
    .await;
    s.drain().await;
    analysis::drain_retro(&s.c.state).await.unwrap();
    assert_eq!(s.part::<String>(hour, LATE), "", "the hour is open");
    let open = found(&store, hour, time.now());
    assert_eq!(open, [vec![3, 1], vec![3, 2, 1], vec![3, 2, 1]]);

    // The hour closes, but its last index can't be built: the name is taken. The hour isn't closed
    // without it, as after a stop between two indexes, and the next step goes on from there.
    let alter = |sql| {
        let p = store.open(&hour, false).unwrap().unwrap();
        p.conn.execute_batch(sql).unwrap();
    };
    alter("CREATE TABLE events_device(x)");
    time.advance(Duration::from_secs(3600 + 121));
    analysis::drain_retro(&s.c.state).await.unwrap_err();
    assert_eq!(s.part::<String>(hour, LATE), "events_client_ip events_qname");
    let closed = "SELECT count(*) FROM retro_progress WHERE closed";
    assert_eq!(s.scalar_core::<i64>(closed).await, 0);
    alter("DROP TABLE events_device");
    analysis::drain_retro(&s.c.state).await.unwrap();
    assert_eq!(s.part::<String>(hour, LATE), ALL);
    assert_eq!(found(&store, hour, time.now()), open);

    // Late records: one of the closed hour, and the first of the hour before it.
    let before = hour - jiff::SignedDuration::from_hours(1);
    s.post(vec![q(4, hour, "a.example"), q(5, before, "a.example")])
        .await;
    s.drain().await;
    assert_eq!(found(&store, hour, time.now())[0], [4, 3, 1]);
    analysis::drain_retro(&s.c.state).await.unwrap();
    assert_eq!(s.part::<String>(before, LATE), ALL);
    assert_eq!(s.part::<String>(hour, "PRAGMA integrity_check"), "ok");
}

/// An edge sends records again after its SSD was away, hours or days later: core has them once. It takes
/// none that are older than it keeps, so that holds at any age.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_that_come_again_are_dropped_at_any_age() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let store = s.c.state.logs.writer().store().clone();
    let hour = partition::hour_start(&time.now());
    let at = crate::common::logs::ts(hour);
    let batch = || {
        let mut lines: Vec<Value> = (1..=3)
            .map(|seq| s.q("b-again", seq, hour, "a.example", "allow", Value::Null))
            .collect();
        let event = serde_json::json!({"t": "event", "ts": at, "boot": "b-again", "seq": 4, "kind": "activated", "config": "x"});
        lines.push(event);
        lines
    };
    let events = "SELECT count(*) FROM edge_events WHERE boot = 'b-again'";
    s.post(batch()).await;
    let mut age = 0;
    // The hour has closed and has its last indexes; then the last hours of the 72 that core keeps.
    for hours in [2, 30, 71] {
        time.advance(Duration::from_secs(3600 * (hours - age)));
        age = hours;
        analysis::drain_retro(&s.c.state).await.unwrap();
        s.post(batch()).await;
        assert_eq!(s.part::<i64>(hour, "SELECT count(*) FROM events"), 3, "{hours} h");
        assert_eq!(s.scalar_core::<i64>(events).await, 1, "{hours} h");
    }
    // Its file is gone by now, or goes with the next clean-up. Nothing makes it anew.
    time.advance(Duration::from_secs(3 * 3600));
    store.delete(&hour).unwrap();
    s.post(batch()).await;
    assert!(store.open(&hour, false).unwrap().is_none());
}
