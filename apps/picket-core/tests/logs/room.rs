//! The free space core keeps: below it no log batch is taken and retro-match rests, and both go on
//! by themselves once there is room.

use std::time::Duration;

use jiff::Timestamp;
use picket_core::clock::ManualTime;
use picket_core::logs::room::RESERVE;
use picket_core::logs::{analysis, partition};
use picket_core::run::StartOptions;
use serde_json::{Value, json};

use crate::common::logs::{Setup, run_retention, ts};
use crate::common::{self, set_free, test_disk};

fn opts(time: &ManualTime) -> StartOptions {
    StartOptions {
        time: Some(time.clone()),
        disk_space: test_disk,
        ..Default::default()
    }
}

/// The records kept of the hour of `at`, by seq.
fn seqs(s: &Setup, at: Timestamp) -> String {
    s.part(
        at,
        "SELECT coalesce(group_concat(seq, ' '), '') FROM (SELECT seq FROM events ORDER BY seq)",
    )
}

/// Under the reserve a batch is refused whole, its event too, and stored once when the edge sends it
/// again; at the reserve it is taken. Retention goes on meanwhile, and leaves the hours it always
/// leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_waits_for_free_space_and_is_stored_once() {
    let time = ManualTime::new();
    let s = Setup::start(None, opts(&time)).await;
    let data = s.c.dir.path().to_path_buf();
    let old = partition::hour_start(&time.now());
    s.post(vec![s.q("b", 1, old, "a.example", "allow", Value::Null)])
        .await;
    let window = s.c.state.settings().retention.short_term.as_duration();
    time.advance(window - Duration::from_secs(3600));
    let kept = time.now();
    s.post(vec![s.q("b", 2, kept, "b.example", "allow", Value::Null)])
        .await;

    set_free(&data, RESERVE - 1);
    let at = time.now();
    let batch = [
        s.q("b", 3, at, "c.example", "allow", Value::Null),
        json!({"t": "event", "ts": ts(at), "boot": "b", "seq": 4, "kind": "panic", "task": "test"}),
    ];
    let events = "SELECT count(*) FROM edge_events WHERE kind = 'panic'";
    let r = s.edge.post_logs_once(&batch).await;
    assert_eq!(r.status(), 503);
    assert!(r.headers().contains_key("retry-after"));
    let why = r.text().await.unwrap();
    assert!(
        why.contains("511 MiB free") && why.contains("512 MiB needed"),
        "{why}"
    );
    assert_eq!(seqs(&s, kept), "2");
    assert_eq!(s.scalar_core::<i64>(events).await, 0);

    time.advance(Duration::from_secs(2 * 3600 + 60));
    let store = s.c.state.logs.writer().store().clone();
    assert!(store.path_for(&old).exists());
    run_retention(&s.c).await;
    assert!(!store.path_for(&old).exists(), "past its retention");
    assert_eq!(seqs(&s, kept), "2", "retention hasn't ended for these");

    set_free(&data, RESERVE);
    for _ in 0..2 {
        assert_eq!(s.edge.post_logs_once(&batch).await.status(), 200);
        assert_eq!(seqs(&s, at), "2 3");
        assert_eq!(s.scalar_core::<i64>(events).await, 1);
    }
}

/// Logs on a disk of their own count by that disk's free space, and by the data directory's too:
/// what core notes of a batch goes there. A core that starts without the room refuses logs as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disk_for_the_logs_alone_counts_by_itself() {
    let time = ManualTime::new();
    let s = Setup::start(None, opts(&time)).await;
    let (data, logs) = (s.c.dir.path().to_path_buf(), s.c.dir.path().join("logs"));
    let line = |seq| common::edge::query("b", seq, &ts(time.now()), "a.example", None);
    // The first batch makes the directory.
    s.post(vec![line(1)]).await;
    for (data_free, logs_free, status) in [(RESERVE, 0, 503), (0, RESERVE, 503), (RESERVE, RESERVE, 200)] {
        set_free(&data, data_free);
        set_free(&logs, logs_free);
        let r = s.edge.post_logs_once(&[line(2)]).await;
        assert_eq!(r.status(), status, "{data_free} {logs_free}");
        if logs_free == 0 {
            let why = r.text().await.unwrap();
            assert!(why.contains(logs.to_str().unwrap()), "{why}");
        }
    }

    set_free(&logs, 0);
    s.c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(&data, dir.path());
    set_free(&dir.path().join("logs"), 0);
    let c = common::start_core_in(dir, s.c.init.clone(), opts(&time)).await;
    let mut edge = s.edge;
    edge.port = c.info.edge.port();
    let late = [line(3)];
    assert_eq!(edge.post_logs_once(&late).await.status(), 503);
    set_free(&c.dir.path().join("logs"), RESERVE);
    assert_eq!(edge.post_logs_once(&late).await.status(), 200);
}

/// The checks of stored logs and retro-match rest under the reserve, and an index waits until the disk has what building it takes
/// for a while besides; then the hour closes and its matches count once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_match_and_indexes_wait_for_free_space() {
    const INDEXES: &str = "SELECT count(*) FROM sqlite_master WHERE type = 'index'
        AND name IN ('events_qname', 'events_client_ip', 'events_device')";
    let time = ManualTime::new();
    let mut s = Setup::start(None, opts(&time)).await;
    let data = s.c.dir.path().to_path_buf();
    let hour = partition::hour_start(&time.now());
    let lines = (1..=300).map(|i| {
        let [label, last] = [62, 42].map(|n| "\\001".repeat(n));
        let name = format!("{i}.{label}.{label}.{label}.{last}.later.example");
        s.q("b", i, hour, &name, "allow", Value::Null)
    });
    s.post(lines.collect()).await;
    let checked = "SELECT count(*) FROM events WHERE wire_check IS NOT NULL OR trial_check IS NOT NULL";
    set_free(&data, RESERVE - 1);
    s.c.state.analysis.wake([hour]);
    assert!(!analysis::batches(&s.c.state).await.unwrap());
    assert_eq!(s.part::<i64>(hour, checked), 0);
    set_free(&data, RESERVE);
    while analysis::batches(&s.c.state).await.unwrap() {}
    assert_ne!(s.part::<i64>(hour, checked), 0);
    time.advance(Duration::from_secs(3600 + 121));
    let closed = "SELECT count(*) FROM retro_progress WHERE closed";
    let answered = "SELECT count(*) FROM answered_names";

    set_free(&data, RESERVE - 1);
    assert_eq!(analysis::drain_retro(&s.c.state).await.unwrap(), 0);
    assert_eq!(s.part::<i64>(hour, answered), 0);

    // 300 names of over 900 characters: some 4 MiB for a while, on the disk of the logs.
    set_free(&s.c.dir.path().join("logs"), RESERVE + (1 << 20));
    set_free(&data, RESERVE + (2 << 20));
    let e = analysis::drain_retro(&s.c.state).await.unwrap_err();
    assert!(e.to_string().contains("no room for the index of qname"), "{e:#}");
    assert_eq!(s.part::<i64>(hour, INDEXES), 0);
    assert_eq!(s.scalar_core::<i64>(closed).await, 0);

    set_free(&s.c.dir.path().join("logs"), RESERVE + (8 << 20));
    analysis::drain_retro(&s.c.state).await.unwrap();
    assert_eq!(s.part::<i64>(hour, INDEXES), 3);
    assert_eq!(s.part::<i64>(hour, answered), 300);
    assert_eq!(s.scalar_core::<i64>(closed).await, 1);

    // The time that passed ended the first.
    s.c.session = common::new_session(&s.c.state);
    common::bundles::save(&s.c, "f-sec", "||ads.example^\n||later.example^\n").await;
    set_free(&data, RESERVE - 1);
    assert_eq!(analysis::drain_retro(&s.c.state).await.unwrap(), 0);
    set_free(&data, RESERVE);
    assert_eq!(analysis::drain_retro(&s.c.state).await.unwrap(), 300);
    assert_eq!(analysis::drain_retro(&s.c.state).await.unwrap(), 0);
}
