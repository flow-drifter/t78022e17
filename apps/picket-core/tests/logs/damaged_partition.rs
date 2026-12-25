//! A log partition whose file is damaged.

use std::time::Duration;

use picket_core::logs::{analysis, partition};
use serde_json::Value;

use crate::common::bundles::get;
use crate::common::logs::Setup;

/// A damaged partition refuses the batches with records of its hour, and fails the log page, only
/// until the analysis sets it aside. Its hour then starts anew: the batch goes in, and its records
/// are analysed, whatever the progress in the damaged one was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_partition_is_set_aside_and_its_hour_starts_anew() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let store = s.c.state.logs.writer().store().clone();
    let hour = partition::hour_start(&time.now());
    let before = hour - Duration::from_secs(3600);
    let q = |seq, at, name| s.q("b-dmg", seq, at, name, "allow", Value::Null);
    s.post(vec![q(1, hour, "a.example")]).await;
    s.drain().await;

    let damaged = b"not a sqlite database";
    let path = store.path_for(&before);
    std::fs::write(&path, damaged).unwrap();
    let hk = partition::hour_key(&before);
    s.c.state
        .db
        .write(move |c| Ok::<_, anyhow::Error>(analysis::progress_set(c, &hk, "analysis", 7)?))
        .await
        .unwrap();

    let batch = vec![q(2, before, "b.example"), q(3, hour, "c.example")];
    assert_eq!(s.edge.post_logs_once(&batch).await.status(), 503);
    assert_eq!(analysis::set_aside_damaged(&s.c.state).await, 1);
    let aside = format!("{}.damaged", path.display());
    assert_eq!(std::fs::read(&aside).unwrap(), damaged);
    s.post(batch).await;
    assert_eq!(s.drain().await, 2);
    let progress = format!(
        "SELECT value FROM log_progress WHERE kind = 'analysis' AND hour = '{}'",
        partition::hour_key(&before)
    );
    assert_eq!(s.scalar_core::<i64>(&progress).await, 1);

    // Found by a read, in an hour that gets no more records. The other hours stay.
    let older = store.path_for(&(before - Duration::from_secs(3600)));
    std::fs::write(&older, damaged).unwrap();
    assert_eq!(get(&s.c, "/logs").await.0, 500);
    assert_eq!(analysis::set_aside_damaged(&s.c.state).await, 1);
    let (st, page) = get(&s.c, "/logs").await;
    assert_eq!(st, 200);
    assert_eq!(page["items"].as_array().unwrap().len(), 3);
    assert_eq!(
        analysis::set_aside_damaged(&s.c.state).await,
        0,
        "nothing suspected"
    );
}
