//! A core killed (`kill -9`) while it analyses a stream of batches, started again on what the
//! kill left: every record's effects count once.

use crate::common;
use common::logs::Setup;
use jiff::Timestamp;
use picket_core::logs::partition::{hour_key, partition_file_name};
use serde_json::Value;
use std::path::Path;

const ROUNDS: u64 = 2;
const BATCHES: u64 = 12;

/// One number from the database `file`, beside the core process that writes it.
fn number(file: &Path, sql: &str) -> i64 {
    let c = rusqlite::Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.busy_timeout(std::time::Duration::from_secs(30)).unwrap();
    c.query_row(sql, [], |r| r.get(0))
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

fn points(dir: &Path, series: &str, label: &str) -> i64 {
    number(
        &dir.join("metrics.db"),
        &format!(
            "SELECT CAST(coalesce(sum(p.value), 0) AS INTEGER) FROM points p JOIN series s ON s.id = p.series_id
             WHERE s.name = '{series}' AND s.labels_json LIKE '%{label}%'"
        ),
    )
}

/// Waits until core has analysed every stored record and moved every increment.
async fn analysed(dir: &Path, at: Timestamp) {
    let (core, metrics) = (dir.join("core.db"), dir.join("metrics.db"));
    let log = dir.join("logs").join(partition_file_name(&at));
    let progress = format!(
        "SELECT coalesce(max(value), 0) FROM log_progress WHERE kind = 'analysis' AND hour = '{}'",
        hour_key(&at)
    );
    common::wait::poll("the stream's analysis", || async {
        number(&core, &progress) == number(&log, "SELECT max(rowid) FROM events")
            && number(&core, "SELECT coalesce(max(id), 0) FROM metric_outbox")
                <= number(&metrics, "SELECT coalesce(max(last_id), 0) FROM outbox_applied")
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_core_killed_between_batches_counts_each_record_once() {
    let mut s = Setup::new(None).await;
    s.c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(s.c.dir.path(), dir.path());
    // flaky-ok: core processes with the real clock read these records; one time keeps one hour.
    let at = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let mut seq = 0;
    for _ in 0..ROUNDS {
        let (child, port) = common::spawn_run(dir.path());
        s.edge.port = port;
        for _ in 0..BATCHES {
            let lines: Vec<Value> = (seq + 1..=seq + 5)
                .map(|n| match n % 5 {
                    0 => s.block("b-kill", n, at, "ads.example", "ads.example"),
                    _ => s.q("b-kill", n, at, "plain.example", "allow", Value::Null),
                })
                .collect();
            seq += 5;
            s.post(lines).await;
        }
        // SIGKILL right after the last acknowledgement, with the analysis at work.
        common::kill(child);
    }
    let (child, _) = common::spawn_run(dir.path());
    analysed(dir.path(), at).await;
    common::kill(child);

    let records = i64::try_from(seq).unwrap();
    let blocks = records / 5;
    assert_eq!(points(dir.path(), "dnssec_answers", ""), records - blocks);
    assert_eq!(
        points(dir.path(), "dnssec_coverage", "\"class\":\"edge\""),
        records - blocks
    );
    assert_eq!(points(dir.path(), "feed_hits", "\"feed\":\"f-sec\""), blocks);
    let core = dir.path().join("core.db");
    assert_eq!(
        number(&core, "SELECT count FROM alerts WHERE kind = 'category_blocked'"),
        blocks
    );
}
