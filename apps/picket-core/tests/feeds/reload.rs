//! A read of the feed definitions that fails for a while, at start or after an edit: the feeds
//! runtime reads them again without waiting for another edit, and reports a configuration
//! generation as seen only once it has applied it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::common;

use common::feeds::wait_until;
use picket_core::config::model::FeedDef;
use picket_core::run::Headless;
use picket_core::state::SharedState;
use tokio_util::sync::CancellationToken;

/// Moves aside a table every read of the feed definitions reads: while it's aside, those reads
/// fail. Nothing else a core without SQS queues runs reads it.
const ASIDE: &str = "ALTER TABLE sqs_queue_state RENAME TO sqs_queue_state_aside";
/// Puts it back.
const BACK: &str = "ALTER TABLE sqs_queue_state_aside RENAME TO sqs_queue_state";

/// A disabled manual feed: nothing runs for it.
fn feed(id: &str) -> FeedDef {
    FeedDef {
        id: id.into(),
        name: id.into(),
        enabled: false,
        ..Default::default()
    }
}

async fn execute(state: &SharedState, sql: &'static str) {
    state
        .db
        .write(move |db| {
            db.execute_batch(sql)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// A core opened without starting anything, the feeds runtime included, with the feed `kept`
/// stored and the reads of the feed definitions failing ([`ASIDE`]).
async fn opened_with_reads_failing(dir: &Path, shutdown: CancellationToken) -> Headless {
    let opts = picket_core::run::StartOptions {
        release_dir: PathBuf::from("/nonexistent/picket-core/edge"),
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    let core = picket_core::run::open_headless(dir, shutdown, opts)
        .await
        .unwrap();
    core.state()
        .db
        .write(|db| {
            let tx = db.transaction()?;
            picket_core::config::store::write_feed(&tx, &feed("kept"))?;
            picket_core::feeds::store::new_source_gen(&tx, "kept")?;
            tx.execute_batch(ASIDE)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    core
}

/// How long a start whose reads fail is watched before the test changes anything: the first
/// read fails at once and the next one waits half a second. While the table is aside no read
/// can succeed, so the start can't end within it however loaded the machine is.
const WATCHED: Duration = Duration::from_secs(1);

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_read_at_start_is_tried_again_before_the_start_ends() {
    let (dir, _, _, _) = common::init_dir();
    let shutdown = CancellationToken::new();
    let core = opened_with_reads_failing(dir.path(), shutdown.clone()).await;
    let start = picket_core::feeds::start(core.state());
    tokio::pin!(start);
    assert!(
        tokio::time::timeout(WATCHED, &mut start).await.is_err(),
        "a start whose read of the definitions fails waits for one that succeeds"
    );
    assert!(core.state().feeds.def("kept").is_none());
    execute(core.state(), BACK).await;
    start.await.expect("the start ends once a read succeeds");
    assert!(
        core.state().feeds.def("kept").is_some(),
        "the start loaded the definitions"
    );
    shutdown.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_stopped_before_the_definitions_are_read_fails() {
    let (dir, _, _, _) = common::init_dir();
    let shutdown = CancellationToken::new();
    let core = opened_with_reads_failing(dir.path(), shutdown.clone()).await;
    let start = picket_core::feeds::start(core.state());
    tokio::pin!(start);
    assert!(
        tokio::time::timeout(WATCHED, &mut start).await.is_err(),
        "a start whose read of the definitions fails waits for one that succeeds"
    );
    shutdown.cancel();
    assert!(
        start.await.is_err(),
        "a start that stops without the definitions fails, so core doesn't serve without them"
    );
    assert!(core.state().feeds.def("kept").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_read_after_an_edit_is_tried_again_without_another_edit() {
    let c = common::start_core(None).await;
    execute(&c.state, ASIDE).await;
    c.state
        .config
        .change(|tx| {
            picket_core::config::store::write_feed(tx, &feed("added"))
                .map_err(picket_core::error::CoreError::Other)?;
            picket_core::feeds::store::new_source_gen(tx, "added")
                .map_err(|e| picket_core::error::CoreError::Other(e.into()))?;
            Ok(())
        })
        .await
        .unwrap();
    let generation = *c.state.config.subscribe().borrow();
    let seen = common::wait::poll_within(Duration::from_millis(500), || async {
        c.state.feeds.config_seen().get() >= generation
    })
    .await;
    assert!(!seen, "an edit whose definitions couldn't be read isn't seen");
    assert!(c.state.feeds.def("added").is_none());
    execute(&c.state, BACK).await;
    wait_until("the edit loads without another edit", || async {
        c.state.feeds.def("added").is_some() && c.state.feeds.config_seen().get() >= generation
    })
    .await;
}

/// Core stopped right after a feed was deleted, and can't write to the alerts at its next start: its alert ends
/// with the next look at the configuration, without another such change.
#[tokio::test(flavor = "multi_thread")]
async fn a_gone_feeds_alert_that_cant_end_at_the_start_ends_with_the_next_change() {
    use picket_core::alerts::{AlertState, RaiseSpec, Severity};

    let (dir, _, _, _) = common::init_dir();
    let shutdown = CancellationToken::new();
    let core = opened_with_reads_failing(dir.path(), shutdown.clone()).await;
    let state = core.state();
    execute(state, BACK).await;
    let key = "feed_down:gone";
    let spec = RaiseSpec::new(
        "feed_down",
        Severity::Warning,
        key,
        "left open",
        serde_json::json!({}),
    );
    state.alerts.raise(spec).await.unwrap();
    execute(
        state,
        "CREATE TRIGGER busy BEFORE UPDATE ON alerts BEGIN SELECT RAISE(ABORT, 'busy'); END",
    )
    .await;
    picket_core::feeds::start(state).await.unwrap();
    let now = || async { state.alerts.get_by_key(key).await.unwrap().unwrap().state };
    assert_eq!(now().await, AlertState::Open);

    execute(state, "DROP TRIGGER busy").await;
    state
        .config
        .patch_settings(
            serde_json::json!({"feeds": {"max_download_mib": 2}}),
            picket_core::config::Actor::cli(),
        )
        .await
        .unwrap();
    wait_until("the alert to end", || async {
        now().await == AlertState::Resolved
    })
    .await;
    shutdown.cancel();
}
