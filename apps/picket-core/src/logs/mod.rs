//! Query logs (core.md §6): hourly SQLite partitions, ingest, and the seams attribution,
//! retro-match, trial checks and the wire check work from.
//!
//! - [`partition`]: the partition files and their schema (never migrated).
//! - [`decode`]: `POST /v1/logs` bodies → checked records (fuzzed).
//! - [`writer`]: the one thread that writes partitions (durable before the ack).
//! - [`ingest`]: the ingest pipeline (dedupe, answers by id, `answer_missing`, unknown boots,
//!   `edge_events`, `temp_allows`, alert effects, metrics, the ack).
//! - [`LogRetention`]: deletes whole partitions past `retention.short_term`.
//! - [`analysis`]: the pass over new records after ingest (light lane, never delaying the ack):
//!   [`attribution`] by [`replay`], [`trial`] checks, unchecked [`cold`] lookups, the [`wire`]
//!   check; [`retro`]-match and hour closes; alert [`evidence`].
//! - [`room`]: the free space below which core takes no logs and derives nothing more from them.
//! - [`record`], [`query`], [`api`]: records as read back, the query-log reads and the UI routes.

pub mod analysis;
pub mod api;
pub mod attribution;
pub mod cold;
pub mod cold_share;
pub mod decode;
mod delivery;
pub mod evidence;
pub mod ingest;
pub mod overblock;
pub mod partition;
pub mod protection;
pub mod query;
pub mod record;
pub mod replay;
pub mod retro;
pub mod room;
pub mod transition_check;
pub mod trial;
pub mod wire;
pub mod writer;

pub use ingest::{Ingest, IngestError, IngestReport};
pub use partition::{LogStore, Partition};
pub use writer::LogWriter;

use crate::retention::RetentionHook;
use crate::scheduler::{BoxFuture, Step};
use crate::state::AppState;

/// Deletes whole hourly partitions whose hour ended before the log retention window
/// (storage.md §4: "delete whole hourly partition files"), through the partition writer so an
/// open partition is closed first. Clock-gated like every retention delete.
pub struct LogRetention {
    db: crate::db::Db,
    writer: LogWriter,
}

impl LogRetention {
    /// Over `core.db` (`db`, the progress kept per partition) and the partitions `writer` writes.
    pub fn new(db: crate::db::Db, writer: LogWriter) -> Self {
        Self { db, writer }
    }

    /// With core's own log store.
    pub fn of(state: &AppState) -> Self {
        Self::new(state.db.clone(), state.logs.writer().clone())
    }
}

impl RetentionHook for LogRetention {
    fn name(&self) -> &str {
        "log_partitions"
    }

    fn step<'a>(&'a self, cx: &'a crate::retention::RetentionCx) -> BoxFuture<'a, anyhow::Result<Step>> {
        Box::pin(async move {
            let window = cx.settings.retention.short_term.as_duration();
            let now = cx.clock.now();
            let cutoff = crate::util::window_start(now, window);
            let writer = self.writer.clone();
            let store = writer.store().clone();
            let hours = tokio::task::spawn_blocking(move || store.hours_on_disk()).await??;
            for hour in hours {
                // A partition holds an hour's records; it goes once that whole hour is past the
                // window (ingest drops records older than the window on arrival), and so does a
                // `-wal` or `-shm` file left without it.
                if picket_api::time::saturating_add(hour, jiff::SignedDuration::from_hours(1)) <= cutoff {
                    writer.delete(hour).await?;
                    // The progress kept for the partition goes with it (logs::analysis,
                    // logs::retro, logs::trial).
                    analysis::forget_hour(&self.db, hour).await?;
                    tracing::info!(hour = %hour, "log partition deleted (retention)");
                }
            }
            // Progress a stop left behind for partitions already deleted.
            analysis::prune_progress(&self.db, &cx.settings, self.writer.store(), now).await?;
            // Retro-match's record of feed runs: a run older than the window follows no
            // retained answer. The newest stays, so numbers (`seq`) are never given out twice.
            let c = crate::util::ts(&picket_api::time::saturating_sub(
                cutoff,
                jiff::SignedDuration::from_hours(1),
            ));
            self.db
                .write(move |db| {
                    db.execute(
                        "DELETE FROM retro_runs WHERE at < ?1 AND seq < (SELECT max(seq) FROM retro_runs)",
                        [c],
                    )?;
                    Ok::<_, anyhow::Error>(())
                })
                .await?;
            Ok(Step::Done)
        })
    }
}
