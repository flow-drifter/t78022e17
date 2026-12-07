//! Query logs (core.md §6): hourly SQLite partitions, ingest, and the seams attribution,
//! retro-match, trial checks and the wire check work from.
//!
//! - [`partition`]: the partition files and their schema (never migrated).
//! - [`decode`]: `POST /v1/logs` bodies → checked records (fuzzed).
//! - [`writer`]: the one thread that writes partitions (durable before the ack).
//! - [`ingest`]: the ingest pipeline (dedupe, answers by id, `answer_missing`, unknown boots,
//!   `edge_events`, `temp_allows`, alert effects, metrics, the ack).
//! - [`LogRetention`]: deletes whole partitions past `retention.query_logs` (storage.md §4).
//! - [`analysis`]: the pass over new records after ingest (light lane, never delaying the ack):
//!   [`attribution`] by [`replay`], [`trial`] checks, unchecked [`cold`] lookups, the [`wire`]
//!   check; [`retro`]-match and hour closes; alert [`evidence`].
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
pub mod partition;
pub mod protection;
pub mod query;
pub mod record;
pub mod replay;
pub mod retro;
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
            let now = cx.clock.now();
            let window = cx.settings.retention.query_logs.as_duration();
            let cutoff = crate::util::window_start(now, window);
            let writer = self.writer.clone();
            let store = writer.store().clone();
            let list = tokio::task::spawn_blocking(move || store.list()).await??;
            for (hour, _) in list {
                // A partition holds an hour's records; it goes once that whole hour is past the
                // window (ingest drops records older than the window on arrival).
                if partition::hour_end(&hour) <= cutoff {
                    let store_for_check = writer.store().clone();
                    let needs_handoff = match tokio::task::spawn_blocking(move || {
                        writer::has_pre_epoch_neighbor_on_disk(&store_for_check, hour)
                    })
                    .await
                    {
                        Ok(Ok(v)) => v,
                        Ok(Err(e)) => {
                            tracing::warn!(
                                hour = %hour,
                                error = %format!("{e:#}"),
                                "neighbor check failed; deferring expired log partition delete"
                            );
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(
                                hour = %hour,
                                error = %e,
                                "neighbor check task failed; deferring expired log partition delete"
                            );
                            continue;
                        }
                    };
                    let del_res = if needs_handoff {
                        // Flush queued writes, snapshot `hour`'s transition-only write generation,
                        // commit its effective counts (plus following-neighbor reverse deductions)
                        // durably into `core.db`, and unlink only if no late write arrived since.
                        let pre_res = async {
                            let expected_gen =
                                writer.flush_hour_gen(hour).await.map_err(anyhow::Error::from)?;
                            transition_check::reconcile_partition_before_delete(
                                &self.db,
                                writer.store(),
                                hour,
                            )
                            .await?;
                            Ok::<_, anyhow::Error>(expected_gen)
                        }
                        .await;
                        match pre_res {
                            Ok(expected_gen) => writer.delete_if_unchanged(hour, expected_gen).await,
                            Err(e) => Err(e),
                        }
                    } else {
                        writer.delete(hour).await
                    };
                    if let Err(e) = del_res {
                        tracing::warn!(
                            hour = %hour,
                            error = %format!("{e:#}"),
                            "deferring expired log partition delete; continuing retention"
                        );
                        continue;
                    }
                    // The progress kept for the partition goes with it (logs::analysis,
                    // logs::retro, logs::trial).
                    analysis::forget_hour(&self.db, hour).await?;
                    tracing::info!(hour = %hour, "log partition deleted (retention)");
                }
            }
            // Progress a stop left behind for partitions already deleted.
            analysis::prune_progress_at(&self.db, &cx.settings, self.writer.store(), now).await?;
            // Retro-match's record of feed runs: a run older than the window follows no
            // retained answer (core.md §6).
            let c = crate::util::ts(&picket_api::time::saturating_sub(
                cutoff,
                jiff::SignedDuration::from_hours(1),
            ));
            if let Some((year, rest)) = crate::blobs::parse_negative_year_ts(&c) {
                let rest = rest.to_string();
                let sql = format!(
                    "DELETE FROM retro_runs WHERE {} AND run_id < (SELECT max(run_id) FROM retro_runs)",
                    crate::blobs::negative_year_before_sql("at", "?1", "?2"),
                );
                self.db
                    .write(move |db| {
                        db.execute(&sql, rusqlite::params![year, rest])?;
                        Ok::<_, anyhow::Error>(())
                    })
                    .await?;
            } else {
                self.db
                    .write(move |db| {
                        db.execute(
                            "DELETE FROM retro_runs WHERE at < ?1 AND run_id < (SELECT max(run_id) FROM retro_runs)",
                            [c],
                        )?;
                        Ok::<_, anyhow::Error>(())
                    })
                    .await?;
            }
            Ok(Step::Done)
        })
    }
}
