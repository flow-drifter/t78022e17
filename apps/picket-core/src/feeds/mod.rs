//! Feeds (feeds.md, feed-scheduling.md, providers.md §2–§3): feed providers and their triggers,
//! checks and downloads through the download modules ([`crate::modules::download`]), new
//! provider feeds, parse, classify, ingest and diff.
//!
//! | Module | Job |
//! |---|---|
//! | this one | the runtime: providers' due times and triggers, feeds' busy marks and asks, job guards, timers |
//! | [`check`] | one check of a feed provider: secrets, the module in the light lane, per-file outcomes, recording, confirmation, the runs it starts, the listing (feeds.md §3 steps 1–3) |
//! | [`manual`], [`body`] | manual feeds: save, append, read, and the run a save starts (feeds.md §1 "Manual feeds", api.md §7) |
//! | [`ingest`] | one run in the heavy lane: parse → staging → gates → diff → `feed_runs` (feeds.md §3 step 4, §2, §5, §8), imports included |
//! | [`gates`] | the update gates (feeds.md §5) |
//! | [`browse`] | the feeds module's own reads of a feed's store: the entry list and the export |
//! | [`schedule`] | asks, triggers, due times, backoff, the learner (feed-scheduling.md §3–§6) |
//! | [`select`] | which files a provider's `files` and `exclude` select, the feeds core creates, `feed_added` (feeds.md §1) |
//! | [`stale`] | `feed_stale` (feed-scheduling.md §8) |
//! | [`sqs`] | the `sqs` trigger's long polls (feed-scheduling.md §7) |
//! | [`transfer`] | export and import of a feed's entries (feeds.md §4) |
//! | [`dirty`] | bundles a feed change made dirty, for the compiler (bundles.md §2) |
//! | [`presets`] | bundled feed presets (feeds.md §9) |
//! | [`api`] | the UI API routes for feed providers and feeds |
//! | [`retention`] | old runs, raw downloads, resolved policy drops, deleted feeds' data (storage.md §4) |
//! | [`maintain`] | the stores' floors, merges and folds, and the removal of deleted feeds' stores |
//! | [`purge`] | retiring a deleted feed's data, so a feed created again with its id starts clean |
//! | [`metrics`] | feed time series (feeds.md §6) |
//!
//! **One check per provider** (providers.md §2): a provider is due by its trigger and its feeds'
//! asks ([`schedule::provider_due`]); one check covers every enabled feed of it that isn't busy.
//! **One thing at a time per feed:** a feed is *busy* while a check that includes it runs or a run
//! of it is queued or running in the heavy lane; a busy feed is left out of a provider's check,
//! with no check recorded, until its run is stored: it keeps what made the provider due (the
//! nudges recorded before the check stay) and, once freed, makes its provider due again for the
//! same cause ([`Feeds::owe`]), so "Check now", a nudge or a cron slot waits for it (feeds.md §3
//! step 1; each file is judged against its own `last`). A trigger edit takes effect at once: the
//! trigger's next time and the feeds' asks are re-derived ([`Feeds::reload`]). Accepted imports
//! into provider feeds wait durably in `feed_imports` and run when the feed is free
//! ([`Feeds::resume_import`]). Config edits that need a re-ingest or a re-gate are derived from durable state (the
//! parameters stored on the latest applied run, and on the newest held or rejected one), so a
//! restart never loses one.
//!
//! **Source generations** (feeds.md §3 "Editing a feed provider"; storage.md §4): each creation
//! of a feed, and each edit of its provider's `module` or `config`, gives it a new
//! `feed_state.source_gen` in the config transaction (the provider gets one too). A check reads
//! them with the stored sources (which must be the ones it runs), and each transaction that
//! stores what it observed checks, inside the writer, that they are still current
//! ([`store::source_current`], [`store::provider_source_current`]). A check or run in flight
//! across a deletion, a re-creation or a source edit so stores nothing of the old source.
//!
//! **Run ids** follow the order runs change a feed's entries: every run takes a new id when it
//! starts, a confirmation or re-gate of a waiting run included (the waiting row moves to it,
//! `source_run` keeping its old id). Replay (`first_run ≤ r < removed_run`, storage.md §3), "the
//! latest applied run" and retention compare ids.
//!
//! `feed_hits` comes from attribution (`logs::analysis`, core.md §6). The learner's acceptance
//! backtests on recorded OISD, AdGuard and jpgpi250 histories are [`schedule::backtest`]'s tests
//! (feed-scheduling.md §6).
//!
//! **Clocks:** due times are wall-clock (cron, phases), but the loop sleeps for durations and
//! re-reads the clock at least every 30 s. The expiry sweep waits for a synchronised clock (it
//! closes entries by age).

pub mod activity;
pub mod api;
pub mod body;
pub mod browse;
pub mod check;
pub mod dirty;
pub mod discovery;
pub mod gates;
pub mod ingest;
pub mod maintain;
pub mod manual;
pub mod metrics;
pub mod misp;
pub mod pending;
pub mod presets;
mod proxy;
pub mod purge;
pub mod rebuild;
pub mod retention;
pub mod schedule;
pub mod select;
pub mod sqs;
pub mod stale;
pub mod store;
#[cfg(any(test, feature = "testkit"))]
#[doc(hidden)]
pub mod testkit;
pub mod transfer;
pub mod types;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::Instrument;

use jiff::Timestamp;
use tokio::sync::Notify;

use crate::config::model::{FeedDef, FeedProviderDef, Trigger};
use crate::modules::download::Registry;
use crate::modules::download::client::{Http, HttpOptions};
use crate::scheduler::Priority;
use crate::settings::ResolverGroup;
use crate::state::SharedState;
use ingest::{IngestJob, Work};
pub use schedule::learner::Learner;
use types::{IngestParams, RunStatus, TypeCounts};

#[derive(Clone, Copy, Debug, Default)]
struct ProviderGenerations {
    route: proxy::RouteRevision,
    source: Option<i64>,
    trigger: i64,
}

/// Pair definitions with their durable generations in a single read transaction.
async fn feed_config(
    state: &SharedState,
) -> anyhow::Result<(crate::config::model::Model, HashMap<String, ProviderGenerations>)> {
    let modules = state.config.modules.clone();
    state
        .db
        .read(move |db| {
            let tx = db.unchecked_transaction()?;
            let kind = crate::config::EntityKind::Feed;
            let model = crate::config::store::load_selected(&tx, Some(kind), &modules)?;
            Ok((model, provider_generations(&tx)?))
        })
        .await
}

fn provider_generations(
    tx: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<HashMap<String, ProviderGenerations>> {
    let mut statement = tx.prepare(
        "SELECT provider_id, creation_gen, proxy_gen, source_gen, trigger_gen
         FROM feed_provider_state",
    )?;
    let rows = statement.query_map([], |row| {
        let route = proxy::RouteRevision {
            creation_gen: row.get(1)?,
            proxy_gen: row.get(2)?,
        };
        let generations = ProviderGenerations {
            route,
            source: row.get(3)?,
            trigger: row.get(4)?,
        };
        Ok((row.get(0)?, generations))
    })?;
    rows.collect()
}

/// What started a check of a provider (`feed_provider_checks.cause`, `due_cause`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The provider's trigger, or a feed's ask.
    Trigger,
    /// An SQS message (feed-scheduling.md §7).
    Sqs,
    /// The `sqs` backstop.
    Backstop,
    /// "Check now" (`POST feed-providers/{id}/check`): bypasses the trigger, not `min_interval`.
    CheckNow,
    /// The provider's first check.
    First,
    /// An edit of its `module`, `config`, `files` or `exclude`.
    Edit,
}

impl Cause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trigger => "trigger",
            Self::Sqs => "sqs",
            Self::Backstop => "backstop",
            Self::CheckNow => "check_now",
            Self::First => "first",
            Self::Edit => "edit",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "sqs" => Self::Sqs,
            "backstop" => Self::Backstop,
            "check_now" => Self::CheckNow,
            "first" => Self::First,
            "edit" => Self::Edit,
            _ => Self::Trigger,
        }
    }

    /// Due at once (within `min_interval`), whatever the trigger says.
    fn now_wanted(self) -> bool {
        matches!(self, Self::Sqs | Self::CheckNow | Self::First | Self::Edit)
    }

    /// Of two causes waiting for one check, the one it runs for: "Check now" (it bypasses a
    /// cron feed's `! Expires:` floor), then any cause due at once, then the others; the newer
    /// on a tie.
    fn merge(old: Option<Self>, new: Self) -> Self {
        let rank = |c: Self| match c {
            Self::CheckNow => 2,
            c if c.now_wanted() => 1,
            _ => 0,
        };
        match old {
            Some(o) if rank(o) > rank(new) => o,
            _ => new,
        }
    }
}

/// What a trigger did.
#[derive(Clone, Debug, PartialEq)]
pub enum Triggered {
    Started,
    /// A check of the provider (or a run of the manual feed) is in progress; this one runs when
    /// it ends.
    Queued,
    /// `min_interval` (or a rate-limit pause of the provider's scope) puts the check at this time.
    Scheduled(Timestamp),
    Disabled,
    Unknown,
}

/// An admin's accept of a held run (#126): the run and the content reviewed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptReq {
    pub run: i64,
    pub blob: String,
    /// False while it waits for the feed's job in progress.
    pub running: bool,
}

/// Per-feed repair wake obligations recorded once a repair of this feed's retained blob verified
/// its live guard and observed damaged bytes or a missing `blobs` row. Scoped to one `source_gen`
/// with independent per-feed ownership on [`FeedRt`], naturally bounded by the feed's actual
/// retained digests in SQLite (no arbitrary FIFO eviction of still-retained digests), and pruned
/// on discharge, retention release, deletion, purge, or retarget.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PendingBlobRepairs {
    source_gen: Option<i64>,
    /// Retained digests whose bytes or missing `blobs` row need repair and a post-repair wake.
    digests: std::collections::HashSet<String>,
    /// Retained digests whose `blobs.size` metadata write failed and must bypass 304 validators
    /// until the metadata update commits (without waking a rebuild on metadata-only correction).
    metadata_digests: std::collections::HashSet<String>,
}

impl PendingBlobRepairs {
    fn clear(&mut self) {
        self.source_gen = None;
        self.digests.clear();
        self.metadata_digests.clear();
    }

    fn is_empty(&self) -> bool {
        self.digests.is_empty() && self.metadata_digests.is_empty()
    }

    fn contains_any(&self, blake3: &str) -> bool {
        self.digests.contains(blake3) || self.metadata_digests.contains(blake3)
    }

    fn has_for_gen(&self, source_gen: Option<i64>) -> bool {
        !self.is_empty() && self.source_gen == source_gen
    }

    fn advance_gen_for_note(&mut self, source_gen: Option<i64>) -> bool {
        if !self.is_empty() && self.source_gen != source_gen {
            if source_gen < self.source_gen {
                return false;
            }
            self.digests.clear();
            self.metadata_digests.clear();
        }
        self.source_gen = source_gen;
        true
    }

    fn peek(&mut self, source_gen: Option<i64>, blake3: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        if self.source_gen == source_gen {
            return self.digests.contains(blake3);
        }
        if self.source_gen < source_gen {
            // `source_gen` is strictly monotonic and the caller just verified `source_gen` is
            // live, so any strictly older generation's obligations are obsolete.
            self.clear();
        }
        false
    }

    fn note(&mut self, source_gen: Option<i64>, blake3: &str) {
        if self.advance_gen_for_note(source_gen) {
            self.digests.insert(blake3.to_string());
        }
    }

    fn note_metadata(&mut self, source_gen: Option<i64>, blake3: &str) {
        if self.advance_gen_for_note(source_gen) {
            self.metadata_digests.insert(blake3.to_string());
        }
    }

    fn clear_metadata(&mut self, source_gen: Option<i64>, blake3: &str) {
        if self.is_empty() {
            return;
        }
        if self.source_gen == source_gen {
            if self.metadata_digests.remove(blake3) && self.is_empty() {
                self.source_gen = None;
            }
        } else if self.source_gen < source_gen {
            self.clear();
        }
    }

    fn take(&mut self, source_gen: Option<i64>, blake3: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        if self.source_gen == source_gen {
            if self.digests.remove(blake3) {
                if self.is_empty() {
                    self.source_gen = None;
                }
                return true;
            }
        } else if self.source_gen < source_gen {
            // `source_gen` is strictly monotonic and the caller just verified `source_gen` is
            // live, so any strictly older generation's obligations are obsolete.
            self.clear();
        }
        false
    }

    fn prune(&mut self, source_gen: Option<i64>, blake3: &str) {
        if self.is_empty() {
            return;
        }
        if self.source_gen == source_gen {
            let removed = self.digests.remove(blake3) | self.metadata_digests.remove(blake3);
            if removed && self.is_empty() {
                self.source_gen = None;
            }
        } else if self.source_gen < source_gen {
            self.clear();
        }
    }
}

/// Cloneable handle into [`Feeds`]'s per-feed `pending_blob_repairs` slot inside [`FeedRt`].
/// Owned independently per live configured feed and bounded by actual retained digests rather
/// than an unbounded global map or arbitrary FIFO cap.
#[derive(Clone)]
pub(crate) struct RepairTracker(Arc<Mutex<Inner>>);

impl RepairTracker {
    /// Records that `feed` (if currently configured and not purging in [`Feeds`]) observed
    /// damaged bytes or a missing `blobs` row for `(source_gen, blake3)` under a verified live
    /// guard and still owes its post-repair scheduling wake once durability and commit succeed.
    pub(crate) fn note_pending_blob_repair(&self, feed: &str, source_gen: Option<i64>, blake3: &str) {
        if let Ok(mut i) = self.0.lock()
            && let Some(f) = i.feeds.get_mut(feed)
            && f.def.is_some()
            && f.purging.is_none()
        {
            f.pending_blob_repairs.note(source_gen, blake3);
        }
    }

    /// Records that `feed` needs a `blobs.size` metadata correction for `(source_gen, blake3)`
    /// so conditional 304 validators are bypassed if the metadata update fails, without triggering
    /// a rebuild once a metadata-only update commits.
    pub(crate) fn note_pending_metadata_repair(&self, feed: &str, source_gen: Option<i64>, blake3: &str) {
        if let Ok(mut i) = self.0.lock()
            && let Some(f) = i.feeds.get_mut(feed)
            && f.def.is_some()
            && f.purging.is_none()
        {
            f.pending_blob_repairs.note_metadata(source_gen, blake3);
        }
    }

    /// Clears a pending `blobs.size` metadata repair after the update commits.
    pub(crate) fn clear_pending_metadata_repair(&self, feed: &str, source_gen: Option<i64>, blake3: &str) {
        if let Ok(mut i) = self.0.lock()
            && let Some(f) = i.feeds.get_mut(feed)
        {
            f.pending_blob_repairs.clear_metadata(source_gen, blake3);
        }
    }

    /// Non-destructive check whether `feed` holds any pending repair obligation for `source_gen`.
    pub(crate) fn has_pending_for_gen(&self, feed: &str, source_gen: Option<i64>) -> bool {
        self.0
            .lock()
            .ok()
            .and_then(|i| {
                i.feeds
                    .get(feed)
                    .map(|f| f.pending_blob_repairs.has_for_gen(source_gen))
            })
            .unwrap_or(false)
    }

    /// Non-destructive check whether `feed` holds a pending byte or metadata repair obligation
    /// specifically for `(source_gen, blake3)`.
    pub(crate) fn has_pending_for_gen_digest(
        &self,
        feed: &str,
        source_gen: Option<i64>,
        blake3: &str,
    ) -> bool {
        self.0
            .lock()
            .ok()
            .and_then(|i| {
                i.feeds.get(feed).map(|f| {
                    f.pending_blob_repairs.has_for_gen(source_gen)
                        && f.pending_blob_repairs.contains_any(blake3)
                })
            })
            .unwrap_or(false)
    }

    /// Non-destructive check whether `feed` holds a pending repair obligation for
    /// `(source_gen, blake3)` so callers can keep the obligation armed until wake handoff
    /// (while still clearing strictly obsolete older-generation obligations).
    pub(crate) fn has_pending_blob_repair_for_gen(
        &self,
        feed: &str,
        source_gen: Option<i64>,
        blake3: &str,
    ) -> bool {
        self.0
            .lock()
            .ok()
            .and_then(|mut i| {
                i.feeds
                    .get_mut(feed)
                    .map(|f| f.pending_blob_repairs.peek(source_gen, blake3))
            })
            .unwrap_or(false)
    }

    /// Consumes and returns `true` if `feed` holds a pending repair wake obligation matching
    /// `(source_gen, blake3)` without disturbing other retained digests in the same generation.
    pub(crate) fn take_pending_blob_repair(&self, feed: &str, source_gen: Option<i64>, blake3: &str) -> bool {
        let Ok(mut i) = self.0.lock() else {
            return false;
        };
        let Some(f) = i.feeds.get_mut(feed) else {
            return false;
        };
        f.pending_blob_repairs.take(source_gen, blake3)
    }

    /// Prunes a specific `(source_gen, blake3)` obligation once proven no longer retained.
    pub(crate) fn prune_blob_repair(&self, feed: &str, source_gen: Option<i64>, blake3: &str) {
        if let Ok(mut i) = self.0.lock()
            && let Some(f) = i.feeds.get_mut(feed)
        {
            f.pending_blob_repairs.prune(source_gen, blake3);
        }
    }

    /// Fast O(1) check whether any feed currently holds a pending repair wake obligation.
    pub(crate) fn has_any(&self) -> bool {
        self.0
            .lock()
            .ok()
            .is_some_and(|i| i.feeds.values().any(|f| !f.pending_blob_repairs.is_empty()))
    }

    /// If `(feed, blake3)` is currently tracked, returns `Some(source_gen)` so retention can
    /// check and prune ONLY the specific `(feed, source_gen, blake3)` pairs actually released in
    /// that writer step without touching other digests, other feeds, or a newer generation.
    pub(crate) fn tracked_gen(&self, feed: &str, blake3: &str) -> Option<Option<i64>> {
        let i = self.0.lock().ok()?;
        let f = i.feeds.get(feed)?;
        f.pending_blob_repairs
            .contains_any(blake3)
            .then_some(f.pending_blob_repairs.source_gen)
    }

    /// Snapshots `(source_gen, digests)` for a single `feed`, if it has any tracked obligations.
    pub(crate) fn tracked_for_feed(&self, feed: &str) -> Option<(Option<i64>, Vec<String>)> {
        let i = self.0.lock().ok()?;
        let f = i.feeds.get(feed)?;
        if f.pending_blob_repairs.is_empty() {
            return None;
        }
        let mut digests: std::collections::HashSet<String> = f.pending_blob_repairs.digests.clone();
        digests.extend(f.pending_blob_repairs.metadata_digests.iter().cloned());
        Some((f.pending_blob_repairs.source_gen, digests.into_iter().collect()))
    }

    /// Prunes `(feed_id, source_gen, blake3)` tuples that retention confirmed are no longer
    /// retained, without affecting a newer generation of the same feed.
    pub(crate) fn prune_unretained(&self, unretained: &[(String, Option<i64>, String)]) {
        if unretained.is_empty() {
            return;
        }
        if let Ok(mut i) = self.0.lock() {
            for (feed, sgen, b3) in unretained {
                if let Some(f) = i.feeds.get_mut(feed) {
                    f.pending_blob_repairs.prune(*sgen, b3);
                }
            }
        }
    }

    /// Clears all pending repair wake obligations for `feed`.
    pub(crate) fn clear_pending_blob_repair(&self, feed: &str) {
        if let Ok(mut i) = self.0.lock()
            && let Some(f) = i.feeds.get_mut(feed)
        {
            f.pending_blob_repairs.clear();
        }
    }

    #[cfg(test)]
    pub(crate) fn has_pending_blob_repair(&self, feed: &str) -> bool {
        self.0
            .lock()
            .ok()
            .and_then(|i| i.feeds.get(feed).map(|f| !f.pending_blob_repairs.is_empty()))
            .unwrap_or(false)
    }

    #[cfg(test)]
    pub(crate) fn has_pending_blob_repair_for(&self, feed: &str, blake3: &str) -> bool {
        self.0
            .lock()
            .ok()
            .and_then(|i| {
                i.feeds
                    .get(feed)
                    .map(|f| f.pending_blob_repairs.contains_any(blake3))
            })
            .unwrap_or(false)
    }

    #[cfg(test)]
    pub(crate) fn pending_blob_repair_count(&self) -> usize {
        self.0
            .lock()
            .ok()
            .map(|i| {
                i.feeds
                    .values()
                    .map(|f| {
                        f.pending_blob_repairs.digests.len() + f.pending_blob_repairs.metadata_digests.len()
                    })
                    .sum()
            })
            .unwrap_or(0)
    }
}

#[derive(Clone, Debug, Default)]
struct RepairWake {
    any_omitted: bool,
    digests: std::collections::BTreeSet<String>,
}

impl RepairWake {
    fn is_empty(&self) -> bool {
        !self.any_omitted && self.digests.is_empty()
    }

    fn record(&mut self, repaired_blob: Option<&str>) {
        match repaired_blob {
            Some(b3) => {
                self.digests.insert(b3.to_string());
            }
            None => {
                self.any_omitted = true;
            }
        }
    }

    fn clear(&mut self) {
        self.any_omitted = false;
        self.digests.clear();
    }
}

#[derive(Clone, Debug, Default)]
struct FeedRt {
    def: Option<FeedDef>,
    busy: bool,
    pending_reingest: bool,
    pending_regate: bool,
    /// An admin's accept of a held run (#126): waiting for the feed to be free, then running.
    accept: Option<AcceptReq>,
    /// The feed's ask (feed-scheduling.md §5): its model's, or its error backoff.
    ask: Option<Timestamp>,
    /// The feed id is busy with the purge of a deleted feed's data (its run id).
    purging: Option<i64>,
    /// A purge waits for the feed id to be free (its run id).
    pending_purge: Option<i64>,
    /// The feed is busy with the rebuild of its damaged store ([`rebuild`]), queued or running.
    rebuilding: bool,
    /// The `(dir, damage_marks)` identity that the currently in-flight rebuild started on, so
    /// fresh post-repair damage arriving before [`Feeds::release`] can be distinguished from the
    /// same damage mark on a failing rebuild (which must back off for `RETRY`).
    rebuilding_damage: Option<(u64, u64)>,
    /// The feed's store is damaged: its rebuild starts when the feed is free.
    pending_rebuild: bool,
    /// Explicit repair or omitted-replay follow-up requested while this feed was busy or
    /// rebuilding; checked against `active_omitted_replays` even if an in-flight rebuild installs
    /// a healthy view before release.
    pending_repair_wake: RepairWake,
    /// Retained blob repairs whose post-repair scheduling wakes are still owed by this feed.
    pending_blob_repairs: PendingBlobRepairs,
    /// When an inconclusive startup/follow-up omitted-replay probe is retried.
    omitted_replay_retry: Option<Timestamp>,
    /// Monotonic counter bumped whenever `retry_omitted_replay` arms a deadline so an earlier
    /// wake continuation never clears a retry armed for another omitted blob while it was awaiting.
    omitted_replay_retry_gen: u64,
    /// The earliest next full download the last list's `! Expires:` allows (its download time
    /// plus the header's interval): a `cron` provider's check leaves the feed out until then
    /// (feeds.md §5).
    floor: Option<Timestamp>,
    /// A manual feed's save waits for the feed to be free.
    queued_save: bool,
    /// A manual feed's run that couldn't start or failed runs again at this time: a saved file
    /// is never left waiting for the next save or a restart (feeds.md §1).
    manual_retry: Option<Timestamp>,
    /// A check of its provider left this busy feed out (feeds.md §3 step 1): when it is freed,
    /// its provider is due at once for this cause, so the feed is checked once its run is stored
    /// ("Check now" and a nudge wait the same way).
    owed: Option<Cause>,
    /// Accepted imports wait in `feed_imports` (feeds.md §4): when the feed is freed, the oldest
    /// one's run starts ([`Feeds::resume_import`]).
    imports: bool,
    /// The import whose run was queued last: still pending when the feed is freed again, its run
    /// failed or couldn't be queued, and it waits for `import_retry`.
    import_last: Option<i64>,
    /// When a pending import whose run failed or couldn't be queued is tried again.
    import_retry: Option<Timestamp>,
    /// Loaded from `feed_state` at start, before the first reload gave it its definition.
    restored: bool,
}

impl FeedRt {
    /// An in-flight run can publish different parameters even when the last applied run
    /// matches an edit. Its release must repeat the comparison using the saved definition.
    fn idle_for_reingest(&mut self) -> Option<&FeedDef> {
        let def = self.def.as_ref()?;
        if self.busy {
            self.pending_reingest = true;
            return None;
        }
        Some(def)
    }
}

#[derive(Clone, Debug, Default)]
struct ProviderRt {
    def: Option<FeedProviderDef>,
    /// When the next check is due (`None`: not scheduled, e.g. disabled).
    due: Option<Timestamp>,
    /// What makes it due.
    cause: Option<Cause>,
    checking: bool,
    /// "Check now" or a nudge while a check runs: another check when it ends.
    queued: Option<Cause>,
    /// No check is dispatched before this ([`Feeds::retry_at`]): a full light lane's retry, a
    /// voided check's wait for its configuration reload, a failed setup's backoff. Recomputing
    /// the schedule never puts `due` earlier; it ends when a check starts or an edit of the
    /// provider's source makes it due.
    retry_at: Option<Timestamp>,
    /// An edit of the provider (`module`, `config`, `files`, `exclude`, enabling it) arrived
    /// during the running check: when the check ends, its edit replaces any `retry_at` the check
    /// left (a voided check's wait is for exactly that edit).
    edited_during: bool,
    /// Due at once (within `min_interval`) whatever `cause` is: a cause made it due now
    /// ([`Feeds::want_now`]), until its check is taken.
    force: bool,
    /// A first check is wanted (a new provider, or a feed created again once its purge is done):
    /// it carries no `min_interval` over, whatever other cause joins it, until a check is taken.
    first: bool,
    last_check: Option<Timestamp>,
    /// The trigger's own next time: the next cron time, or the `sqs` backstop.
    trigger_next: Option<Timestamp>,
    /// Checks in a row that failed before anything could be recorded (in-memory backoff).
    setup_failures: u32,
    /// Loaded from the stored state at start, before the first reload gave it its definition.
    restored: bool,
    generations: ProviderGenerations,
    /// Monotonic incarnation ID minted when a provider runtime is created or recreated, so a
    /// `trigger_edited` commit distinguishes delete/recreate from non-trigger reload edits.
    incarnation: u64,
    /// Monotonic generation bumped on every schedule write/clear/edit so an in-flight retry task
    /// can never overwrite or resurrect a newer persisted schedule.
    schedule_gen: u64,
    /// Monotonic generation bumped only when a `trigger_edited` write commits to SQLite, so a
    /// queued check completion never clobbers a newer trigger edit's `next_check_at`.
    trigger_commit_gen: u64,
    /// Pending schedule write whose SQLite persistence failed and must be retried so live and
    /// persisted schedules converge before a restart.
    schedule_retry: Option<ScheduleRetry>,
}

/// Snapshot returned atomically by [`Feeds::provider_checked`], pairing the computed deadline with
/// the schedule and trigger-commit generations observed under the same lock.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ProviderChecked {
    pub trigger_next: Option<Timestamp>,
    pub trigger_edited: bool,
    pub schedule_gen: u64,
    pub trigger_commit_gen: u64,
}

/// Check-completion schedule payload queued for persistence retry, bound to the provider's
/// SQLite `source_gen` and `list_gen` so a source or selection edit never replays a stale deadline.
/// When `next` is `None`, a newer trigger edit already persisted `next_check_at` and only
/// `due_cause` should be persisted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProviderNextRetry {
    pub next: Option<Option<Timestamp>>,
    pub due_cause: Option<&'static str>,
    pub source_gen: Option<i64>,
    pub list_gen: Option<i64>,
}

/// Pending schedule persistence retry after a transient database write failure.
#[derive(Clone, Debug)]
struct ScheduleRetry {
    at: Timestamp,
    attempts: u32,
    /// Unique claim ID that owns the currently in-flight retry task, if any.
    persisting_claim: Option<u64>,
    generation: u64,
    /// Re-derive and persist feed asks and `next_check_at` after a trigger edit.
    trigger_edit: bool,
    /// Persist `(next_check_at, due_cause)` from check completion while source/list gens match.
    provider_next: Option<ProviderNextRetry>,
}

fn next_nonzero_u64(counter: &mut u64) -> u64 {
    *counter = counter.wrapping_add(1);
    if *counter == 0 {
        *counter = 1;
    }
    *counter
}

fn recompute_due_in(i: &mut Inner, provider: &str, now: Timestamp) {
    let mine: Vec<&FeedRt> = i
        .feeds
        .values()
        .filter(|f| {
            f.def
                .as_ref()
                .is_some_and(|d| d.enabled && d.provider.as_deref() == Some(provider))
        })
        .collect();
    let asks: Vec<Timestamp> = mine.iter().filter_map(|f| f.ask).collect();
    // Under cron, a feed before its list's `! Expires:` floor waits for it (feeds.md §5): the
    // trigger's next time is the earliest at which some feed may be checked.
    let floors: Vec<Option<Timestamp>> = mine.iter().map(|f| f.floor).collect();
    let Some(p) = i.providers.get_mut(provider) else {
        return;
    };
    let Some(def) = p.def.clone() else {
        p.due = None;
        return;
    };
    if !def.enabled {
        p.due = None;
        return;
    }
    let trigger_next = match (&def.trigger, p.trigger_next) {
        (Trigger::Cron { .. }, Some(t)) if !floors.is_empty() => {
            floors.iter().map(|f| f.map_or(t, |f| f.max(t))).min().or(Some(t))
        }
        (_, t) => t,
    };
    let due = schedule::provider_due(&schedule::ProviderDue {
        now,
        trigger: &def.trigger,
        // A first check (a new provider, or a feed created again once its purge is done)
        // carries no `min_interval` over.
        last_check: if p.first { None } else { p.last_check },
        asks,
        trigger_next,
        globs: def.has_globs(),
        now_wanted: p.force || p.cause.is_some_and(Cause::now_wanted),
    });
    // An explicit retry holds whatever the schedule says.
    p.due = Some(match p.retry_at {
        Some(r) if r > now => due.max(r),
        Some(_) => {
            p.retry_at = None;
            due
        }
        None => due,
    });
}

fn schedule_retry_delay(attempts: u32) -> jiff::SignedDuration {
    let secs = 1i64 << attempts.saturating_sub(1).min(6);
    jiff::SignedDuration::from_secs(secs.min(60))
}

#[derive(Default)]
struct DueWork {
    providers: Vec<(String, Cause)>,
    manual: Vec<String>,
    imports: Vec<String>,
    omitted_replays: Vec<String>,
    omitted_replay_scan: bool,
    schedule_retries: Vec<(String, u64)>,
    next: Option<Timestamp>,
}

impl ProviderRt {
    /// An edit of the provider's source (`module`, `config`, `files`, `exclude`, enabling it)
    /// makes it due at once. During a check, the edit's check follows it (the running check's
    /// end would otherwise drop the cause) and replaces the retry the check leaves: a voided
    /// check's wait is for this edit (#45).
    fn edited(&mut self) {
        if self.checking {
            self.queued = Some(Cause::merge(self.queued, Cause::Edit));
            self.edited_during = true;
        } else {
            self.cause = Some(Cause::merge(self.cause, Cause::Edit));
            self.force = true;
            self.retry_at = None;
        }
    }
}

#[derive(Default)]
struct Inner {
    feeds: HashMap<String, FeedRt>,
    providers: HashMap<String, ProviderRt>,
    /// Pause scope ([`Registry::pause_scope`]) → no check of a provider in it starts until then
    /// (providers.md §2).
    pauses: HashMap<String, Timestamp>,
    /// Process-wide monotonic counter for schedule persistence generations, so removing and
    /// recreating a provider with the same ID can never reuse an earlier retry's generation.
    next_schedule_gen: u64,
    /// Process-wide monotonic counter for in-flight schedule retry claims, so a failed attempt's
    /// fallback can never release or advance a newer attempt's claim.
    next_retry_claim: u64,
    /// When to retry the startup omitted-replay marker enumeration after a transient read failure.
    omitted_replay_scan_retry: Option<Timestamp>,
}

/// The feeds runtime, one per running core.
pub struct Feeds {
    clock: Arc<crate::clock::Clock>,
    registry: Registry,
    http_opts: HttpOptions,
    transport: Option<Arc<dyn crate::modules::DownloadTransport>>,
    http: Mutex<Option<(Option<ResolverGroup>, Http)>>,
    provider_pools: Mutex<HashMap<String, proxy::ProviderPools>>,
    inner: Arc<Mutex<Inner>>,
    pub(crate) claims: Arc<crate::queues::Claims<String>>,
    checked: Notify,
    dirty: dirty::Dirty,
    /// The configuration generation the feed set was last reloaded from ([`spawn_config_watch`]).
    config_seen: crate::config::Seen,
    save_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    learners: Mutex<HashMap<String, Learner>>,
    /// Manual feed uploads and imports in progress ([`manual::MAX_UPLOADS`]).
    uploads: Arc<tokio::sync::Semaphore>,
    /// Request-body bytes spooled now, across uploads ([`manual`]).
    spooled: Arc<std::sync::atomic::AtomicU64>,
    /// Verified manual-file snapshot bytes reserved across in-flight `GET feeds/{id}/file` responses.
    file_read_snapshots: Arc<std::sync::atomic::AtomicU64>,
    /// The SQS long-poll tasks ([`sqs`]).
    pub(crate) sqs: sqs::Tasks,
    /// The merge or fold of a feed's store in progress ([`maintain`]).
    pub(crate) maintain: Arc<maintain::Maintain>,
    /// Held by [`Feeds::reload`] from its read of the definitions to its last step: reloads run
    /// one at a time, in the order they read the configuration.
    reloading: Arc<tokio::sync::Mutex<()>>,
}

/// The bundled catalogue, for unit tests; a running core uses the catalogue it was started
/// with ([`Feeds::with_transport`]).
#[cfg(test)]
impl Default for Feeds {
    fn default() -> Self {
        Self::with_registry(
            HttpOptions::default(),
            crate::modules::download::builtin().clone(),
        )
    }
}

/// The longest the loop sleeps before it reads the clock again.
const MAX_SLEEP: Duration = Duration::from_secs(30);
/// First checks after a start are spread over this long.
const START_SPREAD_S: i64 = 60;

impl Feeds {
    /// A runtime whose HTTP client uses `http_opts` (tests add a root and host overrides) and
    /// whose modules are the selected catalogue's.
    pub fn with_registry(http_opts: HttpOptions, registry: Registry) -> Self {
        Self::with_transport(http_opts, registry, None)
    }

    pub fn with_transport(
        http_opts: HttpOptions,
        registry: Registry,
        transport: Option<Arc<dyn crate::modules::DownloadTransport>>,
    ) -> Self {
        Self::with_clock(http_opts, registry, transport, Arc::default())
    }

    pub(crate) fn with_clock(
        http_opts: HttpOptions,
        registry: Registry,
        transport: Option<Arc<dyn crate::modules::DownloadTransport>>,
        clock: Arc<crate::clock::Clock>,
    ) -> Self {
        Self {
            clock,
            registry,
            http_opts,
            transport,
            http: Mutex::new(None),
            provider_pools: Mutex::default(),
            inner: Arc::new(Mutex::new(Inner::default())),
            claims: Default::default(),
            checked: Notify::new(),
            dirty: dirty::Dirty::default(),
            config_seen: crate::config::Seen::default(),
            save_locks: Mutex::new(HashMap::new()),
            learners: Mutex::new(HashMap::new()),
            uploads: Arc::new(tokio::sync::Semaphore::new(manual::MAX_UPLOADS)),
            spooled: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            file_read_snapshots: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            sqs: sqs::Tasks::default(),
            maintain: Arc::default(),
            reloading: Arc::default(),
        }
    }

    pub(crate) fn queue_counts(&self, now: Timestamp) -> crate::queues::report::Counts {
        use crate::queues::{WaitingReason, report::Counts};
        self.with(|inner| {
            let mut counts = Counts::default();
            for p in inner.providers.values() {
                if p.checking {
                    counts.in_flight += 1;
                    if p.queued.is_none() {
                        continue;
                    }
                }
                let Some(due) = p.due else { continue };
                let pause = p
                    .def
                    .as_ref()
                    .and_then(|def| {
                        inner
                            .pauses
                            .get(&self.registry.pause_scope(&def.module, &def.config))
                    })
                    .filter(|until| **until > now);
                if let Some(at) = p.retry_at.filter(|at| *at > now) {
                    counts.retries += 1;
                    let at = crate::util::ts(&at);
                    if counts.next_retry.as_ref().is_none_or(|next| at < *next) {
                        counts.next_retry = Some(at);
                    }
                    counts.waiting = Some(WaitingReason::RetryBackoff);
                }
                if due > now || pause.is_some() || p.checking {
                    counts.delayed += 1;
                    if pause.is_some() {
                        counts.waiting = Some(WaitingReason::RateLimited);
                    }
                } else {
                    counts.ready += 1;
                    counts.oldest_ready = Some(counts.oldest_ready.map_or(due, |t| t.min(due)));
                }
            }
            let activity = self.claims.activity();
            counts.wait_ms = activity.wait_ms;
            counts.run_ms = activity.run_ms;
            counts
        })
        .unwrap_or_default()
    }

    /// A slot for one manual feed upload or import, if one is free (README §2 Bounded).
    pub(crate) fn upload_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.uploads.clone().try_acquire_owned().ok()
    }

    /// The shared count of spooled request-body bytes.
    pub(crate) fn spooled(&self) -> Arc<std::sync::atomic::AtomicU64> {
        self.spooled.clone()
    }

    /// The shared count of bytes reserved for verified manual-file read snapshots.
    pub(crate) fn file_read_snapshots(&self) -> Arc<std::sync::atomic::AtomicU64> {
        self.file_read_snapshots.clone()
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The bundles waiting for the compiler (bundles.md §2).
    pub fn dirty(&self) -> &dirty::Dirty {
        &self.dirty
    }

    /// The configuration generation the feed set has been reloaded from: its feeds' runs are
    /// queued and its deleted feeds retired.
    pub fn config_seen(&self) -> &crate::config::Seen {
        &self.config_seen
    }

    /// The HTTP client for core's resolver as it runs now (`ConfigStore::refs`: the `resolver`
    /// setting's group resolved to its members), rebuilt when that changes: an edit to the group
    /// or one of its upstreams included.
    pub fn http(&self, resolver: Option<&ResolverGroup>) -> anyhow::Result<Http> {
        let want = resolver.cloned();
        let mut g = self
            .http
            .lock()
            .map_err(|_| anyhow::anyhow!("http client lock poisoned"))?;
        if let Some((r, h)) = g.as_ref()
            && *r == want
        {
            return Ok(h.clone());
        }
        let opts = HttpOptions {
            resolver: want.clone(),
            ..self.http_opts.clone()
        };
        let h = match &self.transport {
            Some(factory) => factory.build(opts)?,
            None => Http::new(opts)?,
        };
        *g = Some((want, h.clone()));
        Ok(h)
    }

    /// The options every feed client starts from (test roots and host overrides), without a
    /// resolver.
    pub fn base_http_options(&self) -> HttpOptions {
        self.http_opts.clone()
    }

    /// The save lock of a manual feed (saves to one feed run one at a time, feeds.md §1).
    pub fn save_lock(&self, feed: &str) -> Arc<tokio::sync::Mutex<()>> {
        let Ok(mut m) = self.save_locks.lock() else {
            return Arc::new(tokio::sync::Mutex::new(()));
        };
        if m.len() > 4096 {
            m.retain(|_, l| Arc::strong_count(l) > 1);
        }
        m.entry(feed.to_string()).or_default().clone()
    }

    fn with<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> Option<T> {
        self.inner.lock().ok().map(|mut g| f(&mut g))
    }

    /// Lightweight cloneable handle to this runtime's per-feed repair-obligation state inside
    /// [`FeedRt`] (bounded by configured feeds; no global accumulator).
    pub(crate) fn repair_tracker(&self) -> RepairTracker {
        RepairTracker(self.inner.clone())
    }

    /// Clears any pending retained-blob repair obligation for `feed` (e.g., once a newer file
    /// commits for that feed).
    pub(crate) fn clear_pending_blob_repair(&self, feed: &str) {
        self.repair_tracker().clear_pending_blob_repair(feed);
    }

    #[cfg(test)]
    pub(crate) fn insert_test_feed(&self, def: FeedDef) {
        let id = def.id.clone();
        self.with(|i| {
            i.feeds.entry(id).or_default().def = Some(def);
        });
    }

    /// The feed's definition as the runtime last loaded it.
    pub fn def(&self, feed: &str) -> Option<FeedDef> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.def.clone()))
            .flatten()
    }

    /// The provider's definition as the runtime last loaded it.
    pub fn provider_def(&self, provider: &str) -> Option<FeedProviderDef> {
        self.with(|i| i.providers.get(provider).and_then(|p| p.def.clone()))
            .flatten()
    }

    /// The feeds of a provider the runtime knows, sorted by id.
    pub fn provider_feeds(&self, provider: &str) -> Vec<FeedDef> {
        let mut v: Vec<FeedDef> = self
            .with(|i| {
                i.feeds
                    .values()
                    .filter_map(|f| f.def.clone())
                    .filter(|d| d.provider.as_deref() == Some(provider))
                    .collect()
            })
            .unwrap_or_default();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    /// The feed's definition, reloading the runtime first when it doesn't know the feed yet (a
    /// request right after the feed's creation, before the config watcher ran).
    pub async fn def_or_reload(&self, state: &SharedState, feed: &str) -> Option<FeedDef> {
        self.or_reload(state, |f| f.def(feed)).await
    }

    /// [`Feeds::def_or_reload`] for a provider.
    pub async fn provider_or_reload(&self, state: &SharedState, provider: &str) -> Option<FeedProviderDef> {
        self.or_reload(state, |f| f.provider_def(provider)).await
    }

    /// `get`, after one reload of the runtime when it finds nothing.
    async fn or_reload<T>(&self, state: &SharedState, get: impl Fn(&Self) -> Option<T>) -> Option<T> {
        if let Some(d) = get(self) {
            return Some(d);
        }
        self.reload(state).await;
        get(self)
    }

    /// True while a check including the feed, or a run of it, is in progress.
    pub fn is_busy(&self, feed: &str) -> bool {
        self.with(|i| i.feeds.get(feed).is_some_and(|f| f.busy))
            .unwrap_or(false)
    }

    /// True while an SQS long-poll task runs for the provider (tests).
    #[doc(hidden)]
    #[cfg(feature = "testkit")]
    pub async fn sqs_running(&self, provider: &str) -> bool {
        self.sqs.running(provider).await
    }

    /// Holds the SQS task machinery once at `point` (tests drive races with it).
    #[doc(hidden)]
    #[cfg(feature = "testkit")]
    pub fn sqs_pause_once(
        &self,
        point: sqs::PausePoint,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        self.sqs.pause_once(point)
    }

    /// True while a check of the provider is in progress.
    pub fn is_checking(&self, provider: &str) -> bool {
        self.with(|i| i.providers.get(provider).is_some_and(|p| p.checking))
            .unwrap_or(false)
    }

    /// The provider's last check, as the runtime knows it (none for a new provider, or since an
    /// edit of its `module` or `config`).
    pub fn last_check(&self, provider: &str) -> Option<Timestamp> {
        self.with(|i| i.providers.get(provider).and_then(|p| p.last_check))
            .flatten()
    }

    /// When the provider's next check is due.
    pub fn next_due(&self, provider: &str) -> Option<Timestamp> {
        self.with(|i| {
            let p = i.providers.get(provider)?;
            let due = p.due?;
            // A running pause of its scope holds it (as the loop does).
            let pause = p
                .def
                .as_ref()
                .and_then(|d| i.pauses.get(&self.registry.pause_scope(&d.module, &d.config)));
            Some(pause.filter(|u| **u > due).copied().unwrap_or(due))
        })
        .flatten()
    }

    /// The feed's ask (feed-scheduling.md §5).
    pub fn ask(&self, feed: &str) -> Option<Timestamp> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.ask)).flatten()
    }

    /// Moves the provider's last check back by its `min_interval`, so the next "Check now", or
    /// a check something already asked for (an edit, a nudge, a due ask), isn't held back by it
    /// (tests drive several checks in a row; not used by core itself). A provider checked before
    /// stays one: this alone makes no check due.
    #[doc(hidden)]
    pub fn clear_last_check(&self, provider: &str) {
        let now = self.clock.now();
        self.with(|i| {
            if let Some(p) = i.providers.get_mut(provider)
                && p.last_check.is_some()
            {
                let min =
                    crate::util::sat_i64(p.def.as_ref().map_or(0, |d| d.trigger.min_interval().as_secs()));
                let back =
                    jiff::SignedDuration::from_secs(min).saturating_add(jiff::SignedDuration::from_millis(1));
                p.last_check = Some(picket_api::time::saturating_sub(now, back));
            }
        });
        self.recompute_due(provider);
    }

    /// The rate-limit pause of a pause scope ([`Registry::pause_scope`]), if one is running.
    pub fn paused_until(&self, scope: &str) -> Option<Timestamp> {
        let now = self.clock.now();
        self.with(|i| i.pauses.get(scope).copied().filter(|u| *u > now))
            .flatten()
    }

    /// The rate-limit pause that holds a provider's checks, if one is running.
    pub fn provider_paused_until(&self, def: &FeedProviderDef) -> Option<Timestamp> {
        self.paused_until(&self.registry.pause_scope(&def.module, &def.config))
    }

    pub(crate) fn set_pause(&self, scope: &str, until: Timestamp) {
        let Some(until) = crate::modules::download::dates::bound_cooldown(until, self.clock.now()) else {
            return;
        };
        self.with(|i| {
            let e = i.pauses.entry(scope.to_string()).or_insert(until);
            *e = (*e).max(until);
        });
        self.claims.wake.notify_one();
    }

    /// The pauses a restart reads back (providers.md §2): each one still running is kept whole,
    /// however long past an hour, held only to [`crate::modules::download::dates::MAX_COOLDOWN`]
    /// from `now` (a clock set back can't stretch one).
    pub(crate) fn restore_pauses(&self, pauses: Vec<(String, Timestamp)>, now: Timestamp) {
        let max = picket_api::time::saturating_add(now, crate::modules::download::dates::MAX_COOLDOWN);
        self.with(|i| {
            for (scope, u) in pauses {
                if u > now {
                    let e = i.pauses.entry(scope).or_insert(u);
                    *e = (*e).max(u).min(max);
                }
            }
        });
    }

    /// Sets a feed's ask and recomputes its provider's due time.
    pub(crate) fn set_ask(&self, feed: &str, ask: Option<Timestamp>) {
        let provider = self
            .with(|i| {
                let f = i.feeds.entry(feed.to_string()).or_default();
                f.ask = ask;
                f.def.as_ref().and_then(|d| d.provider.clone())
            })
            .flatten();
        if let Some(p) = provider {
            self.recompute_due(&p);
        }
    }

    /// The earliest next full download the feed's last list allows (`! Expires:`, feeds.md §5).
    pub(crate) fn set_floor(&self, feed: &str, floor: Option<Timestamp>) {
        let provider = self
            .with(|i| {
                let f = i.feeds.get_mut(feed)?;
                f.floor = floor;
                f.def.as_ref().and_then(|d| d.provider.clone())
            })
            .flatten();
        if let Some(p) = provider {
            self.recompute_due(&p);
        }
    }

    /// The feed's `! Expires:` floor, if one holds now.
    pub(crate) fn floor(&self, feed: &str) -> Option<Timestamp> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.floor)).flatten()
    }

    /// Sets what a provider check that started under trigger `used` left: its time, and the
    /// trigger's next time, from the provider's current definition (a trigger edited during the
    /// check decides at once, feed-scheduling.md §5), and makes the provider's due time follow
    /// its feeds' asks. Returns the trigger's next time, and whether the trigger is no longer
    /// `used` (the feeds' asks the check stored are then the old trigger's:
    /// [`Feeds::trigger_edited`] derives them again).
    ///
    /// `source_gen` is the provider source generation the check ran under. An edit of the source
    /// while it ran (a newer generation: a source, module, config or proxy change) reset the
    /// provider's last check, so the edited source's own check isn't held back by `min_interval`
    /// (`config::change` feed providers); this check, of the old source, leaves that
    /// reset in place rather than record its time over it, and leaves the trigger's next time to
    /// the edited source's own check.
    pub(crate) fn provider_checked(
        &self,
        provider: &str,
        at: Timestamp,
        used: &Trigger,
        source_gen: Option<i64>,
    ) -> ProviderChecked {
        let r = self
            .with(|i| {
                let p = i.providers.entry(provider.to_string()).or_default();
                let trigger = p.def.as_ref().map_or(used, |d| &d.trigger);
                let changed = trigger != used;
                if p.generations.source == source_gen {
                    p.trigger_next = schedule::trigger_next(trigger, at, Some(at));
                    p.last_check = Some(at);
                }
                p.cause = None;
                p.force = false;
                ProviderChecked {
                    trigger_next: p.trigger_next,
                    trigger_edited: changed,
                    schedule_gen: p.schedule_gen,
                    trigger_commit_gen: p.trigger_commit_gen,
                }
            })
            .unwrap_or_default();
        self.recompute_due(provider);
        r
    }

    /// Makes a provider due at once (within `min_interval`) for `cause`.
    pub(crate) fn want_now(&self, provider: &str, cause: Cause) {
        self.with(|i| {
            let p = i.providers.entry(provider.to_string()).or_default();
            if cause == Cause::First {
                p.first = true;
            }
            if p.checking {
                p.queued = Some(Cause::merge(p.queued, cause));
            } else {
                p.cause = Some(Cause::merge(p.cause, cause));
                p.force = true;
            }
        });
        self.recompute_due(provider);
    }

    /// A check of `provider` for `cause` left these busy feeds out (feeds.md §3 step 1: a feed
    /// whose run is staged or waiting is left out until its run is stored; "Check now" waits the
    /// same way): each makes its provider due at once when it is freed ([`Feeds::release`]); one
    /// freed meanwhile does so now.
    pub(crate) fn owe(&self, provider: &str, feeds: &[String], cause: Cause) {
        let freed = self
            .with(|i| {
                let mut freed = false;
                for id in feeds {
                    match i.feeds.get_mut(id) {
                        Some(f) if f.busy && f.def.is_some() => f.owed = Some(Cause::merge(f.owed, cause)),
                        Some(f) if f.def.is_some() => freed = true,
                        _ => {}
                    }
                }
                freed
            })
            .unwrap_or(false);
        if freed {
            self.want_now(provider, cause);
        }
    }

    /// The cause a freed feed owes its provider, if a check left it out (tests).
    #[doc(hidden)]
    pub fn owed(&self, feed: &str) -> Option<&'static str> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.owed).map(Cause::as_str))
            .flatten()
    }

    /// Holds a provider's next check until `at` at the earliest: a full light lane's retry, a
    /// voided check's wait for its configuration reload, a failed setup's backoff. Set before
    /// the check ends ([`Feeds::provider_done`]), so the scheduler never sees the provider free
    /// without it, and kept through every recomputation of the schedule until a check starts or
    /// an edit of the provider's source makes it due (feeds.md §3; #45).
    pub(crate) fn retry_at(&self, provider: &str, at: Timestamp) {
        self.with(|i| {
            if let Some(p) = i.providers.get_mut(provider) {
                p.retry_at = Some(p.retry_at.map_or(at, |r| r.max(at)));
                p.due = Some(p.due.map_or(at, |d| d.max(at)));
            }
        });
        self.claims.wake.notify_one();
    }

    /// The retry a provider's next check waits for, if one holds ([`Feeds::retry_at`]; tests).
    #[doc(hidden)]
    pub fn retry_pending(&self, provider: &str) -> Option<Timestamp> {
        let now = self.clock.now();
        self.with(|i| {
            i.providers
                .get(provider)
                .and_then(|p| p.retry_at)
                .filter(|r| *r > now)
        })
        .flatten()
    }

    /// Whether a failed schedule write is waiting to be retried for `provider` (tests).
    #[doc(hidden)]
    pub fn schedule_retry_pending(&self, provider: &str) -> bool {
        self.with(|i| {
            i.providers
                .get(provider)
                .is_some_and(|p| p.schedule_retry.is_some())
        })
        .unwrap_or(false)
    }

    /// Current monotonic schedule persistence generation for `provider`.
    pub(crate) fn schedule_gen(&self, provider: &str) -> u64 {
        self.with(|i| i.providers.get(provider).map_or(0, |p| p.schedule_gen))
            .unwrap_or(0)
    }

    /// Current monotonic trigger-edit commit generation for `provider`.
    pub(crate) fn trigger_commit_gen(&self, provider: &str) -> u64 {
        self.with(|i| i.providers.get(provider).map_or(0, |p| p.trigger_commit_gen))
            .unwrap_or(0)
    }

    /// Records a failed schedule persistence write so the scheduler loop retries it with backoff.
    pub(crate) fn record_schedule_persist_failure(
        &self,
        provider: &str,
        provider_next: Option<ProviderNextRetry>,
        trigger_edit: bool,
    ) {
        self.record_schedule_persist_failure_inner(provider, None, provider_next, trigger_edit);
    }

    /// Like [`Self::record_schedule_persist_failure`], but ignores the call if `provider`'s
    /// `schedule_gen` has already moved past `expected_gen` (so a superseded failure or post-await
    /// fallback never resurrects or overwrites a newer writer commit).
    pub(crate) fn record_schedule_persist_failure_if(
        &self,
        provider: &str,
        expected_gen: u64,
        provider_next: Option<ProviderNextRetry>,
        trigger_edit: bool,
    ) {
        self.record_schedule_persist_failure_inner(provider, Some(expected_gen), provider_next, trigger_edit);
    }

    fn record_schedule_persist_failure_inner(
        &self,
        provider: &str,
        expected_gen: Option<u64>,
        provider_next: Option<ProviderNextRetry>,
        trigger_edit: bool,
    ) {
        let now = self.clock.now();
        let armed = self
            .with(|i| {
                let Some(p) = i.providers.get_mut(provider) else {
                    return false;
                };
                if p.def.is_none() || expected_gen.is_some_and(|g| p.schedule_gen != g) {
                    return false;
                }
                let generation = next_nonzero_u64(&mut i.next_schedule_gen);
                p.schedule_gen = generation;
                let entry = p.schedule_retry.get_or_insert(ScheduleRetry {
                    at: now,
                    attempts: 0,
                    persisting_claim: None,
                    generation,
                    trigger_edit: false,
                    provider_next: None,
                });
                entry.generation = generation;
                entry.attempts = entry.attempts.saturating_add(1);
                entry.at = now + schedule_retry_delay(entry.attempts);
                entry.trigger_edit |= trigger_edit;
                if provider_next.is_some() {
                    entry.provider_next = provider_next;
                }
                true
            })
            .unwrap_or(false);
        if armed {
            self.claims.wake.notify_one();
        }
    }

    /// Re-arms backoff after an in-flight `retry_schedule_persist` attempt fails, without
    /// resurrecting a cleared retry, overwriting a newer `schedule_retry` generation, or
    /// disturbing another retry attempt's claim or double-bumping backoff.
    fn rearm_schedule_persist_retry(&self, provider: &str, taken_gen: u64, claim_id: u64) {
        let now = self.clock.now();
        let wake = self
            .with(|i| {
                let Some(p) = i.providers.get_mut(provider) else {
                    return false;
                };
                let Some(r) = p.schedule_retry.as_mut() else {
                    return false;
                };
                if r.persisting_claim != Some(claim_id) {
                    return false;
                }
                r.persisting_claim = None;
                if r.generation == taken_gen {
                    r.attempts = r.attempts.saturating_add(1);
                    r.at = now + schedule_retry_delay(r.attempts);
                }
                true
            })
            .unwrap_or(false);
        if wake {
            self.claims.wake.notify_one();
        }
    }

    /// True if `taken_gen` is still the current pending retry generation for `provider`.
    fn schedule_retry_current(&self, provider: &str, taken_gen: u64) -> bool {
        self.with(|i| {
            i.providers
                .get(provider)
                .and_then(|p| p.schedule_retry.as_ref())
                .is_some_and(|r| r.generation == taken_gen)
        })
        .unwrap_or(false)
    }

    /// Clears any pending `set_provider_next` retry once a newer write has persisted.
    pub(crate) fn clear_provider_next_retry(&self, provider: &str) {
        self.with(|i| {
            let Some(p) = i.providers.get_mut(provider) else {
                return;
            };
            let generation = next_nonzero_u64(&mut i.next_schedule_gen);
            p.schedule_gen = generation;
            if let Some(r) = p.schedule_retry.as_mut() {
                r.provider_next = None;
                r.generation = generation;
                if !r.trigger_edit {
                    p.schedule_retry = None;
                }
            }
        });
    }

    /// Puts a provider's next check at `at` (a rate-limit pause).
    pub(crate) fn set_due(&self, provider: &str, at: Timestamp) {
        self.with(|i| {
            if let Some(p) = i.providers.get_mut(provider) {
                p.due = Some(at);
            }
        });
        self.claims.wake.notify_one();
    }

    /// Recomputes a provider's due time from its trigger, its feeds' asks and what made it due
    /// (feed-scheduling.md §5).
    pub(crate) fn recompute_due(&self, provider: &str) {
        let now = self.clock.now();
        self.with(|i| recompute_due_in(i, provider, now));
        self.claims.wake.notify_one();
    }

    /// A check failed before anything could be recorded: the streak, for the backoff.
    pub(crate) fn setup_failed(&self, provider: &str) -> u32 {
        self.with(|i| {
            let p = i.providers.entry(provider.to_string()).or_default();
            p.setup_failures = p.setup_failures.saturating_add(1);
            p.setup_failures
        })
        .unwrap_or(1)
    }

    pub(crate) fn setup_ok(&self, provider: &str) {
        self.with(|i| {
            if let Some(p) = i.providers.get_mut(provider) {
                p.setup_failures = 0;
            }
        });
    }

    /// Marks the feed busy; false when it already is.
    fn try_acquire(&self, feed: &str) -> bool {
        self.with(|i| {
            let f = i.feeds.entry(feed.to_string()).or_default();
            if f.busy {
                false
            } else {
                f.busy = true;
                true
            }
        })
        .unwrap_or(false)
    }

    /// Marks each of `feeds` busy that isn't; returns the ones taken.
    pub(crate) fn acquire_many(&self, feeds: &[String]) -> Vec<String> {
        self.with(|i| {
            feeds
                .iter()
                .filter(|id| {
                    let f = i.feeds.entry((*id).clone()).or_default();
                    if f.busy || f.def.is_none() {
                        false
                    } else {
                        f.busy = true;
                        true
                    }
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default()
    }

    /// A provider check ended: frees the provider, and runs a check queued meanwhile
    /// ([`Feeds::complete`]).
    pub(crate) fn provider_done(&self, state: &SharedState, provider: &str) {
        if let Some(cause) = self.complete(provider, self.clock.now()) {
            spawn_check(state, provider, cause);
        }
        self.checked.notify_waiters();
    }

    /// The end of a provider check, in one step under the runtime's lock (#45): the provider
    /// is freed, a retry the check left is kept (or replaced by an edit that arrived meanwhile),
    /// and the follow-up queued during the check is consumed once. A queued "Check now" starts
    /// here, in the same step, when it may (else it is scheduled as [`Feeds::trigger_provider`]
    /// would); any other queued cause makes the provider due at once. Neither the scheduler nor
    /// another explicit start can see the provider free with its follow-up still queued, so the
    /// follow-up runs once. A provider deleted during the check leaves the runtime now (one
    /// created again with its id meanwhile has its definition back, and stays). Returns the
    /// cause of the check this started: the caller spawns it.
    pub(crate) fn complete(&self, provider: &str, now: Timestamp) -> Option<Cause> {
        let started = self
            .with(|i| {
                let p = i.providers.get_mut(provider)?;
                p.checking = false;
                if std::mem::take(&mut p.edited_during) {
                    p.retry_at = None;
                }
                if p.def.is_none() {
                    // Deleted while it ran (`reload` kept it for this check): nothing waits.
                    i.providers.remove(provider);
                    return None;
                }
                let c = p.queued.take()?;
                if c == Cause::First {
                    p.first = true;
                }
                p.cause = Some(Cause::merge(p.cause, c));
                p.force = true;
                if c == Cause::CheckNow && start_decision(self.registry(), i, provider, c, now).is_ok() {
                    return Some(c);
                }
                None
            })
            .flatten();
        self.recompute_due(provider);
        started
    }

    /// A purge ended: the feed id is free, unless another deletion asked for a newer purge. A
    /// feed created again with the id is a new feed (a manual one runs its start check).
    pub(crate) fn purge_done(&self, state: &SharedState, feed: &str) {
        let (manual, provider) = self
            .with(|i| {
                let f = i.feeds.get_mut(feed)?;
                f.purging = None;
                // Nothing the deleted feed's checks left in memory carries over.
                f.floor = None;
                f.manual_retry = None;
                f.ask = None;
                f.rebuilding_damage = None;
                f.pending_blob_repairs.clear();
                let def = f.def.as_ref()?;
                Some((def.is_manual(), def.provider.clone()))
            })
            .flatten()
            .unwrap_or((false, None));
        self.release(state, feed);
        if manual {
            let _ = self.trigger_manual(state, feed);
        }
        if let Some(p) = provider {
            // A feed created again is a new feed: due at once, with no `min_interval` carried
            // over from checks that left it out while its id was being purged.
            self.want_now(&p, Cause::First);
        }
    }

    /// Frees a busy feed and starts what waited for it: a purge, a pending rebuild, a queued
    /// save, and a re-ingest or re-gate an edit asked for meanwhile (re-derived from the stored
    /// runs, so a run that already used the new parameters isn't repeated).
    ///
    /// Lock ordering: acquires `Feeds.inner` first, and only inside `Feeds.inner` queries
    /// `store::feed::Registry` (which never calls back into `Feeds` while holding its own lock).
    /// Deciding purge, rebuild, and `busy = false` in a single `Feeds.inner` lock step eliminates
    /// the race where fresh damage queues `pending_rebuild` after a stale healthy check or before
    /// `busy` clears, while still consuming stale `pending_rebuild` without looping on a healthy
    /// store.
    pub(crate) fn release(&self, state: &SharedState, feed: &str) {
        let reg = state.entries.registry();
        let next = self
            .with(|i| decide_release_next(i, reg, feed))
            .unwrap_or(ReleaseNext::None);
        match next {
            ReleaseNext::None => {}
            ReleaseNext::Purge(run) => {
                queue_purge(state, feed, run);
                return;
            }
            ReleaseNext::Rebuild => {
                rebuild::submit(state, feed);
                return;
            }
            ReleaseNext::Free(free) => self.dispatch_released_feed(state, feed, free),
        }
        self.claims.wake.notify_one();
    }

    fn dispatch_released_feed(&self, state: &SharedState, feed: &str, free: ReleasedFollowUp) {
        if !free.repair_wake.is_empty() {
            let (s, f, wake) = (state.clone(), feed.to_string(), free.repair_wake);
            tokio::spawn(async move { check_post_release_repair_wake(s, f, wake).await });
        }
        if let Some((provider, cause)) = free.owed {
            // Its run is stored: the check that left it out catches it up (feeds.md §3 step 1).
            self.want_now(&provider, cause);
        }
        if free.imports {
            let (s, f) = (state.clone(), feed.to_string());
            tokio::spawn(async move { s.feeds.resume_import(&s, &f, false).await });
        }
        if let Some(a) = free.accept {
            self.start_accept(state, feed, a.run, a.blob);
        }
        if free.reingest || free.regate {
            let (s, f) = (state.clone(), feed.to_string());
            let (reingest, regate, save) = (free.reingest, free.regate, free.save);
            tokio::spawn(async move {
                if reingest {
                    s.feeds.maybe_reingest(&s, &f).await;
                }
                if regate {
                    s.feeds.maybe_regate(&s, &f).await;
                }
                if save {
                    let _ = s.feeds.trigger_manual(&s, &f);
                }
            });
        } else if free.save {
            let _ = self.trigger_manual(state, feed);
        }
    }

    /// The store of feed `feed` was rebuilt: its source is asked again when the rebuild's job
    /// frees the feed ([`Feeds::release`]). A run that met the damage, or that found the store
    /// waiting for its rebuild, failed and published nothing, and the rebuild read only the
    /// downloads of applied runs: a manual feed's saved file runs if no run has read it, and a
    /// provider feed's provider is due at once.
    pub(crate) fn after_rebuild(&self, feed: &str) {
        self.with(|i| {
            if let Some(f) = i.feeds.get_mut(feed)
                && let Some(def) = &f.def
            {
                // Recovery restored accepted entries. A saved edit still needs a normal gated run.
                f.pending_reingest = true;
                if def.is_manual() {
                    f.queued_save = true;
                } else {
                    f.owed = Some(Cause::merge(f.owed, Cause::Trigger));
                }
            }
        });
    }

    /// The store of feed `feed` is damaged: its rebuild starts now, or when the feed's job in
    /// progress ends. Nothing for a feed that is being rebuilt, was deleted, or is unknown.
    pub(crate) fn want_rebuild(&self, state: &SharedState, feed: &str) {
        self.want_rebuild_inner(state, feed, None);
    }

    fn want_rebuild_inner(
        &self,
        state: &SharedState,
        feed: &str,
        explicit_repair: Option<Option<&str>>,
    ) -> bool {
        let reg = state.entries.registry();
        let (start, handled) = self
            .with(|i| {
                let Some(f) = i.feeds.get_mut(feed) else {
                    return (false, false);
                };
                if f.def.is_none() || f.purging.is_some() {
                    return (false, false);
                }
                let current = reg.live_damage_state(feed);
                if f.rebuilding {
                    if let Some(repaired) = explicit_repair {
                        f.pending_repair_wake.record(repaired);
                        f.pending_rebuild = true;
                        return (false, true);
                    } else if let Some(cur) = current
                        && f.rebuilding_damage != Some(cur)
                    {
                        f.pending_rebuild = true;
                        return (false, true);
                    }
                    return (false, false);
                }
                let Some(current) = current else {
                    return (false, false);
                };
                if f.busy {
                    if let Some(repaired) = explicit_repair {
                        f.pending_repair_wake.record(repaired);
                    }
                    f.pending_rebuild = true;
                    return (false, true);
                }
                f.busy = true;
                f.rebuilding = true;
                f.rebuilding_damage = Some(current);
                (true, true)
            })
            .unwrap_or((false, false));
        if start {
            rebuild::submit(state, feed);
        }
        handled
    }

    fn clear_omitted_replay_retry_if_gen(&self, feed: &str, expected_gen: Option<u64>) {
        self.with(|i| {
            if let Some(f) = i.feeds.get_mut(feed)
                && Some(f.omitted_replay_retry_gen) == expected_gen
            {
                f.omitted_replay_retry = None;
            }
        });
    }

    /// Marks `feed`'s live store for rebuild and wakes the rebuild scheduler ONLY after confirming
    /// inside SQLite that `verified_digest` is still an active omission of `feed`. Returns `true`
    /// when the live store was marked and a rebuild was queued; if `verified_digest` was released
    /// while other omissions remain active, schedules a follow-up scan without marking damage.
    pub(crate) async fn wake_omitted_replay_rebuild(
        &self,
        state: &SharedState,
        feed: &str,
        verified_digest: &str,
    ) -> bool {
        for attempt in 0..2 {
            let before_gen = self
                .with(|i| i.feeds.get(feed).map(|f| f.omitted_replay_retry_gen))
                .flatten();
            let outcome = match mark_active_omitted_replay(state, feed, verified_digest).await {
                Ok(outcome) => outcome,
                Err(e) => {
                    tracing::warn!(
                        feed = %feed,
                        error = %format!("{e:#}"),
                        "cannot confirm omitted replay marker before waking rebuild; scheduling retry"
                    );
                    self.retry_omitted_replay(feed, state.clock.now() + OMITTED_REPLAY_RETRY);
                    return false;
                }
            };
            match outcome {
                OmittedWakeOutcome::Marked => {
                    // Use `Some(None)` so a running rebuild retains the general omitted-replay
                    // follow-up for any other restored omissions even if it replays this digest.
                    let handled = self.want_rebuild_inner(state, feed, Some(None));
                    state.entries.registry().notify_damage();
                    if handled {
                        self.clear_omitted_replay_retry_if_gen(feed, before_gen);
                        return true;
                    }
                    // An in-flight rebuild may have published and released the live store as
                    // healthy between `mark_damaged` and `want_rebuild_inner`: recheck active
                    // omissions once rather than clearing the retry or acknowledging unassigned
                    // work. If still unhandled on the retry, arm a follow-up probe.
                    if attempt == 0 {
                        continue;
                    }
                    self.retry_omitted_replay(feed, state.clock.now() + OMITTED_REPLAY_RETRY);
                    return false;
                }
                OmittedWakeOutcome::RetryOtherOmissions => {
                    self.retry_omitted_replay(feed, state.clock.now() + OMITTED_REPLAY_RETRY);
                    return false;
                }
                OmittedWakeOutcome::Inactive => return false,
            }
        }
        false
    }

    /// Schedules a retry of the startup omitted-replay marker enumeration after a DB failure.
    pub(crate) fn retry_omitted_replay_scan(&self, at: Timestamp) {
        self.with(|i| {
            i.omitted_replay_scan_retry = Some(i.omitted_replay_scan_retry.map_or(at, |r| r.min(at)));
        });
        self.claims.wake.notify_one();
    }

    /// Schedules a follow-up probe for a feed whose omitted-replay scan hit an inconclusive I/O
    /// error (for example at startup) so an unrelated inaccessible blob cannot stall recovery
    /// indefinitely.
    pub(crate) fn retry_omitted_replay(&self, feed: &str, at: Timestamp) {
        self.with(|i| {
            if let Some(f) = i.feeds.get_mut(feed)
                && f.def.is_some()
                && f.purging.is_none()
            {
                f.omitted_replay_retry = Some(f.omitted_replay_retry.map_or(at, |r| r.min(at)));
                f.omitted_replay_retry_gen = f.omitted_replay_retry_gen.wrapping_add(1);
            }
        });
        self.claims.wake.notify_one();
    }

    #[cfg(test)]
    pub(crate) fn omitted_replay_retry_at(&self, feed: &str) -> Option<Timestamp> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.omitted_replay_retry))
            .flatten()
    }

    #[cfg(test)]
    pub(crate) fn begin_test_rebuild_on_damage(
        &self,
        state: &SharedState,
        feed: &str,
        dir: u64,
        reason: &str,
    ) -> bool {
        let reg = state.entries.registry();
        self.with(|i| {
            let Some(f) = i.feeds.get_mut(feed) else {
                return false;
            };
            if f.busy || f.def.is_none() || f.purging.is_some() {
                return false;
            }
            if !reg.mark_damaged(dir, reason) {
                return false;
            }
            let Some(current) = reg.live_damage_state(feed) else {
                return false;
            };
            f.busy = true;
            f.rebuilding = true;
            f.rebuilding_damage = Some(current);
            true
        })
        .unwrap_or(false)
    }

    /// Synchronously wakes damaged-store rebuild (queueing a follow-up rebuild even if an
    /// in-flight rebuild started against the old corrupt blob or just installed a view that
    /// omitted `repaired_blob`) and, for manual feeds, triggers [`Feeds::trigger_manual`].
    /// Called immediately after a retained-blob repair durably commits.
    pub(crate) fn wake_after_blob_repair(
        &self,
        state: &SharedState,
        feed: &str,
        manual: bool,
        repaired_blob: Option<&str>,
    ) {
        let reg = state.entries.registry();
        let damaged = reg.live_is_damaged(feed);
        let handled = self.want_rebuild_inner(state, feed, Some(repaired_blob));
        if damaged {
            reg.notify_damage();
        }
        if !handled && let Some(b3) = repaired_blob {
            // A rebuild may have just published `b3` as omitted and released the feed before
            // `want_rebuild_inner` ran (even if `live_is_damaged` returned `true` just beforehand):
            // recheck active omissions so `b3` triggers a rebuild only if still omitted (without
            // spinning if the completed rebuild already replayed it).
            let mut wake = RepairWake::default();
            wake.record(Some(b3));
            let s = state.clone();
            let f = feed.to_string();
            tokio::spawn(async move { check_post_release_repair_wake(s, f, wake).await });
        }
        if manual {
            let _ = self.trigger_manual(state, feed);
        }
    }

    /// Queues a run of a feed the caller holds busy. A job the heavy lane refuses frees it.
    pub(crate) fn submit(&self, state: &SharedState, feed: &str, work: Work) {
        let import = match &work {
            Work::Import { import, source_gen } => Some((*import, *source_gen)),
            _ => None,
        };
        let guard = JobGuard::new(state.clone(), feed);
        let job = IngestJob::new(state.clone(), feed, work, guard);
        if state.scheduler.heavy.submit(Priority::P1, Box::new(job)) == crate::scheduler::Submitted::Dropped {
            if state.scheduler.heavy.is_closed() {
                // Shutting down, not full: no retry, and an import's refusal is no attempt (its
                // run starts again with the next start).
                return;
            }
            tracing::warn!(feed = %feed, "the heavy lane is full; the feed's run waits for its next check");
            // A manual feed has no next scheduled check: its run is tried again in a minute.
            self.retry_manual(feed, self.clock.now() + jiff::SignedDuration::from_mins(1));
            if let Some((id, sgen)) = import {
                // An import's run refused counts as an attempt, so its retries are bounded too
                // (README §2 Bounded): past the attempts its run would be rejected at its start,
                // and one that can't even be queued then is dropped, and counted as a rejected
                // run of the feed that says why (`ingest::record_dropped_import`).
                let (s, f) = (state.clone(), feed.to_string());
                let def = self.def(feed);
                tokio::spawn(async move {
                    let alerts = s.alerts.clone();
                    let coalesced = s.events.coalesced().clone();
                    let f2 = f.clone();
                    let r =
                        s.db.write(move |c| {
                            let tx = c.transaction()?;
                            let n = store::import_attempt(&tx, id, &f2, sgen, true)?;
                            let mut ch = crate::alerts::Changes::default();
                            let mut event = None;
                            let dropped = n.filter(|n| n.attempts > ingest::MAX_IMPORT_ATTEMPTS);
                            if let Some(n) = dropped {
                                let reason = ingest::dropped_reason(n.started(), n.refused);
                                event = match &def {
                                    Some(def) => ingest::record_dropped_import(
                                        &tx, &alerts, def, id, sgen, &reason, &mut ch,
                                    )?,
                                    None => {
                                        store::delete_import(&tx, id, &f2, sgen)?;
                                        None
                                    }
                                };
                            }
                            tx.commit()?;
                            alerts.committed(&ch);
                            // On the writer, right after the commit (`web::events` module docs).
                            if let Some(e) = &event {
                                coalesced.feed_run(e.clone());
                            }
                            Ok::<_, anyhow::Error>((dropped.is_some(), event.is_some(), ch))
                        })
                        .await;
                    match r {
                        Ok((true, stored, ch)) => {
                            tracing::warn!(feed = %f, import = id,
                                "an import's run was refused or failed too often; the import is dropped");
                            s.alerts.announce(ch);
                            if stored {
                                metrics::run_stored(
                                    &s,
                                    &f,
                                    RunStatus::Rejected,
                                    &TypeCounts::default(),
                                    &TypeCounts::default(),
                                    &TypeCounts::default(),
                                    0,
                                    false,
                                )
                                .await;
                            }
                        }
                        Ok((false, _, _)) => {}
                        Err(e) => tracing::warn!(feed = %f, import = id, error = %format!("{e:#}"),
                            "cannot count an import's refused run"),
                    }
                });
            }
        }
    }

    /// When a manual feed's run that couldn't start or failed runs again, if one waits.
    pub fn manual_retry(&self, feed: &str) -> Option<Timestamp> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.manual_retry))
            .flatten()
    }

    /// A manual feed's run couldn't start or failed: it runs again at `at`, or earlier if a
    /// retry already waits (no-op for provider feeds). Public for tests, which move a retry
    /// earlier.
    pub fn retry_manual(&self, feed: &str, at: Timestamp) {
        self.with(|i| {
            if let Some(f) = i.feeds.get_mut(feed)
                && f.def.as_ref().is_some_and(FeedDef::is_manual)
            {
                f.manual_retry = Some(f.manual_retry.map_or(at, |r| r.min(at)));
            }
        });
        self.claims.wake.notify_one();
    }

    /// Starts (or queues) the run of a manual feed's current file (a save, or the run core makes
    /// at start for a file no run has read yet; feeds.md §1).
    pub fn trigger_manual(&self, state: &SharedState, feed: &str) -> Triggered {
        let decision = self.with(|i| {
            let Some(f) = i.feeds.get_mut(feed) else {
                return Triggered::Unknown;
            };
            let Some(def) = &f.def else {
                return Triggered::Unknown;
            };
            if !def.is_manual() {
                return Triggered::Unknown;
            }
            if !def.enabled {
                // A disabled feed gets no runs; its saves are kept and ingested when it is
                // enabled again.
                return Triggered::Disabled;
            }
            if f.busy {
                f.queued_save = true;
                return Triggered::Queued;
            }
            f.busy = true;
            f.manual_retry = None;
            Triggered::Started
        });
        match decision {
            Some(Triggered::Started) => {
                let (s, f) = (state.clone(), feed.to_string());
                tokio::spawn(async move { manual::run(s, f).await });
                Triggered::Started
            }
            Some(other) => other,
            None => Triggered::Unknown,
        }
    }

    /// "Check now" and the other causes that make a provider due at once: starts the check, or
    /// queues it behind a running one, or schedules it at `min_interval` (or the end of a
    /// rate-limit pause of its scope: a server's cooldown holds "Check now" too).
    pub fn trigger_provider(&self, state: &SharedState, provider: &str, cause: Cause) -> Triggered {
        let now = self.clock.now();
        match self.with(|i| start_decision(self.registry(), i, provider, cause, now)) {
            None => Triggered::Unknown,
            Some(Err(r)) => {
                self.claims.wake.notify_one();
                r
            }
            Some(Ok(())) => {
                spawn_check(state, provider, cause);
                Triggered::Started
            }
        }
    }

    /// Re-ingests the latest applied blob when the feed's ingest parameters no longer match the
    /// ones it was applied with (feeds.md §3 "Editing a feed", §8). The comparison is with the
    /// latest *applied* source run, not the newest run: a run that read the new parameters but
    /// ended held or rejected changed no entries, so the applied set still has the old ones.
    pub(crate) async fn maybe_reingest(&self, state: &SharedState, feed: &str) {
        // Leave idle feeds available for their first download during the database read.
        let want = self.with(|i| i.feeds.get_mut(feed)?.idle_for_reingest().map(IngestParams::of));
        let Some(want) = want.flatten() else { return };
        let f = feed.to_string();
        let need = state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::blob_to_reingest(c, &f, &want)?.is_some()))
            .await
            .unwrap_or(false);
        if !need {
            return;
        }
        let start = self.with(|i| {
            let f = i.feeds.get_mut(feed)?;
            f.idle_for_reingest()?;
            f.busy = true;
            Some(())
        });
        if start.flatten().is_some() {
            self.submit(state, feed, Work::Reingest);
        }
    }

    /// Judges the newest held or rejected run again after a `update_gates` edit (feeds.md §3).
    pub(crate) async fn maybe_regate(&self, state: &SharedState, feed: &str) {
        let Some(def) = self.def(feed) else { return };
        let f = feed.to_string();
        let update_gates = def.update_gates.clone();
        let run = state
            .db
            .read(move |c| {
                let newest = store::newest_download(c, &f)?;
                Ok::<_, anyhow::Error>(newest.filter(|r| {
                    matches!(r.status, Some(RunStatus::Held | RunStatus::Rejected))
                        && r.gate.as_deref() != Some("superseded")
                        && r.params.as_ref().is_some_and(|p| p.update_gates != update_gates)
                }))
            })
            .await
            .ok()
            .flatten();
        let Some(run) = run else { return };
        if self.try_acquire(feed) {
            self.submit(state, feed, Work::Regate { run_id: run.id });
        } else {
            self.with(|i| {
                if let Some(f) = i.feeds.get_mut(feed) {
                    f.pending_regate = true;
                }
            });
        }
    }

    /// Runs an admin's accept of held run `run` with the content `blob` (#126): now, or when the
    /// feed's job in progress ends. The run checks again that it is still the newest held run
    /// with that content.
    pub(crate) fn start_accept(&self, state: &SharedState, feed: &str, run: i64, blob: String) {
        let start = self
            .with(|i| {
                let Some(f) = i.feeds.get_mut(feed) else {
                    return false;
                };
                if f.def.is_none() {
                    return false;
                }
                let running = !f.busy;
                f.accept = Some(AcceptReq {
                    run,
                    blob: blob.clone(),
                    running,
                });
                f.busy = true;
                running
            })
            .unwrap_or(false);
        if start {
            self.submit(state, feed, Work::Accept { run_id: run, blob });
        }
    }

    /// Takes the feed busy for an admin's action on its runs (#126); false while busy. The
    /// caller frees it with a [`JobGuard`].
    pub(crate) fn try_take(&self, feed: &str) -> bool {
        self.try_acquire(feed)
    }

    /// The admin's accept queued or running for the feed (#126).
    pub fn accept_pending(&self, feed: &str) -> Option<AcceptReq> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.accept.clone()))
            .flatten()
    }

    /// True while a re-gate of the feed's waiting run waits for the feed to be free.
    pub fn regate_pending(&self, feed: &str) -> bool {
        self.with(|i| i.feeds.get(feed).is_some_and(|f| f.pending_regate))
            .unwrap_or(false)
    }

    /// Takes a feed busy for an import merged into it (feeds.md §4: it waits for any run of the
    /// feed in progress); false while busy.
    pub(crate) fn acquire_for_import(&self, feed: &str) -> bool {
        self.try_acquire(feed)
    }

    /// When a pending import of the feed whose run failed or couldn't be queued runs again
    /// (tests).
    #[doc(hidden)]
    pub fn import_retry_at(&self, feed: &str) -> Option<Timestamp> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.import_retry))
            .flatten()
    }

    /// An import into the feed was accepted (its record is in `feed_imports`) and its run is
    /// being queued now.
    pub(crate) fn import_accepted(&self, feed: &str, import: i64) {
        self.with(|i| {
            let f = i.feeds.entry(feed.to_string()).or_default();
            f.imports = true;
            f.import_last = Some(import);
        });
    }

    /// Starts the run of the feed's oldest pending import once the feed is free (feeds.md §4): at
    /// start, when the feed is freed, or at `import_retry` (`retry`) after a run of it failed or
    /// couldn't be queued, which waits a minute instead of retrying at once.
    pub(crate) async fn resume_import(&self, state: &SharedState, feed: &str, retry: bool) {
        if !self.try_acquire(feed) {
            return; // freed later, it comes back here
        }
        let f = feed.to_string();
        let row = state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::oldest_import(c, &f)?))
            .await;
        let later = self.clock.now() + jiff::SignedDuration::from_mins(1);
        match row {
            Err(e) => {
                tracing::warn!(feed = %feed, error = %format!("{e:#}"), "cannot read the feed's pending imports");
                self.with(|i| {
                    if let Some(f) = i.feeds.get_mut(feed) {
                        f.import_retry = Some(later);
                    }
                });
                self.release(state, feed);
            }
            Ok(None) => {
                self.with(|i| {
                    if let Some(f) = i.feeds.get_mut(feed) {
                        f.imports = false;
                        f.import_last = None;
                        f.import_retry = None;
                    }
                });
                self.release(state, feed);
            }
            Ok(Some(r)) => {
                let again = self
                    .with(|i| i.feeds.get(feed).and_then(|f| f.import_last) == Some(r.id))
                    .unwrap_or(false);
                if again && !retry {
                    tracing::warn!(feed = %feed, import = r.id, "an import's run failed or couldn't be queued; it runs again in a minute");
                    self.with(|i| {
                        if let Some(f) = i.feeds.get_mut(feed) {
                            f.import_retry = Some(later);
                        }
                    });
                    self.release(state, feed);
                    self.claims.wake.notify_one();
                    return;
                }
                self.with(|i| {
                    if let Some(f) = i.feeds.get_mut(feed) {
                        f.imports = true;
                        f.import_last = Some(r.id);
                        f.import_retry = None;
                    }
                });
                self.submit(
                    state,
                    feed,
                    Work::Import {
                        import: r.id,
                        source_gen: r.source_gen,
                    },
                );
            }
        }
    }

    /// Providers due now, with what made them due: marked checking and returned; manual feeds,
    /// imports and failed schedule writes whose retry is due; and when the loop should wake next.
    fn take_due(&self, now: Timestamp) -> DueWork {
        self.with(|i| {
            let pauses = i.pauses.clone();
            let mut due = Vec::new();
            let mut manual = Vec::new();
            let mut imports = Vec::new();
            let mut omitted_replays = Vec::new();
            let mut omitted_replay_scan = false;
            let mut schedule_retries = Vec::new();
            let mut next: Option<Timestamp> = None;
            match i.omitted_replay_scan_retry {
                Some(r) if r <= now => {
                    i.omitted_replay_scan_retry = None;
                    omitted_replay_scan = true;
                }
                Some(r) => next = Some(r),
                None => {}
            }
            let next_claim = &mut i.next_retry_claim;
            for (id, p) in i.providers.iter_mut() {
                let Some(def) = &p.def else { continue };
                if let Some(r) = p.schedule_retry.as_mut()
                    && r.persisting_claim.is_none()
                {
                    if r.at <= now {
                        let claim_id = next_nonzero_u64(next_claim);
                        r.persisting_claim = Some(claim_id);
                        schedule_retries.push((id.clone(), claim_id));
                    } else {
                        next = Some(next.map_or(r.at, |n| n.min(r.at)));
                    }
                }
                if !def.enabled || p.checking {
                    continue;
                }
                let Some(mut d) = p.due else { continue };
                if let Some(u) = pauses
                    .get(&self.registry.pause_scope(&def.module, &def.config))
                    .filter(|u| **u > d)
                {
                    d = *u;
                }
                if d <= now {
                    p.checking = true;
                    p.force = false;
                    p.retry_at = None;
                    p.edited_during = false;
                    let first = std::mem::take(&mut p.first);
                    let cause = match p.cause.take() {
                        // "Check now" keeps its name (it bypasses a cron `! Expires:` floor).
                        Some(Cause::CheckNow) => Cause::CheckNow,
                        _ if first || p.last_check.is_none() => Cause::First,
                        Some(c) => c,
                        None if matches!(def.trigger, Trigger::Sqs { .. })
                            && p.trigger_next.is_some_and(|t| t <= now) =>
                        {
                            Cause::Backstop
                        }
                        None => Cause::Trigger,
                    };
                    due.push((id.clone(), cause));
                } else {
                    next = Some(next.map_or(d, |n| n.min(d)));
                }
            }
            for (id, f) in i.feeds.iter_mut() {
                if f.def.is_none() || f.busy {
                    continue;
                }
                match f.import_retry {
                    Some(r) if r <= now => {
                        f.import_retry = None;
                        imports.push(id.clone());
                    }
                    Some(r) => next = Some(next.map_or(r, |n| n.min(r))),
                    None => {}
                }
                match f.omitted_replay_retry {
                    Some(r) if r <= now => {
                        f.omitted_replay_retry = None;
                        omitted_replays.push(id.clone());
                    }
                    Some(r) => next = Some(next.map_or(r, |n| n.min(r))),
                    None => {}
                }
                let Some(def) = &f.def else { continue };
                if !def.is_manual() || !def.enabled {
                    continue;
                }
                match f.manual_retry {
                    Some(r) if r <= now => {
                        f.busy = true;
                        f.manual_retry = None;
                        manual.push(id.clone());
                    }
                    Some(r) => next = Some(next.map_or(r, |n| n.min(r))),
                    None => {}
                }
            }
            due.sort_by(|a, b| a.0.cmp(&b.0));
            manual.sort();
            imports.sort();
            omitted_replays.sort();
            schedule_retries.sort();
            DueWork {
                providers: due,
                manual,
                imports,
                omitted_replays,
                omitted_replay_scan,
                schedule_retries,
                next,
            }
        })
        .unwrap_or_default()
    }

    /// Loads the learners from the stored history (feed-scheduling.md §4 "Rebuild": the current
    /// epoch's last 60 days), with each provider's `k`.
    async fn rebuild_learners(&self, state: &SharedState) {
        let feeds: Vec<(String, String)> = self
            .with(|i| {
                i.feeds
                    .iter()
                    .filter_map(|(id, f)| {
                        let d = f.def.as_ref()?;
                        Some((id.clone(), d.provider.clone()?))
                    })
                    .collect()
            })
            .unwrap_or_default();
        for (id, provider) in feeds {
            let (f, p) = (id.clone(), provider.clone());
            let loaded = state
                .db
                .read(move |c| {
                    let obs = schedule::epoch_observations(c, &f, Timestamp::now())?;
                    let k = store::load_provider_state(c, &p)?.k;
                    Ok::<_, anyhow::Error>((obs, k))
                })
                .await;
            let Ok((obs, k)) = loaded else { continue };
            let l = tokio::task::spawn_blocking(move || Learner::replay(&obs))
                .await
                .unwrap_or_default();
            if let Ok(mut m) = self.learners.lock() {
                let prev_chosen = m.get(&id).and_then(|l| l.k_chosen_at);
                let mut l = l;
                if let Some(k) = k.filter(|k| (0.1..=50.0).contains(k)) {
                    l.k = k;
                }
                l.k_chosen_at = prev_chosen;
                m.insert(id, l);
            }
        }
    }

    /// Puts a trained copy of the feed's learner in place (a check's transaction, once it
    /// committed with the feed's source current), keeping the `k` chosen meanwhile.
    pub(crate) fn install_learner(&self, feed: &str, mut l: Learner) {
        if let Ok(mut m) = self.learners.lock() {
            if let Some(cur) = m.get(feed) {
                l.k = cur.k;
                l.k_chosen_at = cur.k_chosen_at;
            }
            m.insert(feed.to_string(), l);
        }
    }

    /// Rebuilds every feed's learner from the stored history now, as core does at start and
    /// daily (tests).
    #[doc(hidden)]
    pub async fn rebuild_learners_now(&self, state: &SharedState) {
        self.rebuild_learners(state).await;
    }

    /// Runs `f` on the feed's learner only if it has one: a learner dropped meanwhile (a new model
    /// epoch, a deletion) isn't brought back by a result computed for the old one.
    pub(crate) fn with_existing_learner<T>(
        &self,
        feed: &str,
        f: impl FnOnce(&mut Learner) -> T,
    ) -> Option<T> {
        let mut m = self.learners.lock().ok()?;
        m.get_mut(feed).map(f)
    }

    /// A copy of the feed's learner.
    pub fn learner(&self, feed: &str) -> Option<Learner> {
        self.learners.lock().ok()?.get(feed).cloned()
    }

    /// Drops a feed's learner (a new model epoch, a deletion).
    pub(crate) fn drop_learner(&self, feed: &str) {
        if let Ok(mut m) = self.learners.lock() {
            m.remove(feed);
        }
    }

    /// Applies the current definitions: new, changed and removed feed providers and feeds
    /// (core.md §2 edits).
    ///
    /// Reloads run one at a time, each holding [`Feeds::reloading`] from its read of the model to
    /// its end. The config watcher's reload and a one-off one (a request for a feed not loaded
    /// yet, a preset install, an import) can be called at once, and an older reload applying the
    /// model it read after a newer one applied its own would put older definitions back until
    /// the next edit: a task for an `sqs` trigger already edited away, say, which ends at once
    /// and leaves the provider's queue unread (feed-scheduling.md §7: one task per enabled `sqs`
    /// provider). A reload reads the model only once it holds the lock, so the last one applies
    /// the newest definitions.
    pub(crate) async fn reload(&self, state: &SharedState) {
        let lock = self.reloading.clone().lock_owned();
        #[cfg(feature = "testkit")]
        let lock = self.sqs.observe_lock(lock, sqs::PausePoint::ReloadWaiting);
        let serial = lock.await;
        // A lookup request can disappear while sync waits. Once admitted, the reload owns
        // the lock until it has applied every change derived from the previous definitions.
        let state = state.clone();
        let task = tokio::spawn(
            async move {
                let _serial = serial;
                state.feeds.apply_reload(&state).await;
            }
            .in_current_span(),
        );
        if let Err(e) = task.await {
            if e.is_panic() {
                std::panic::resume_unwind(e.into_panic());
            }
            tracing::warn!("feed reload task was cancelled");
        }
    }

    async fn apply_reload(&self, state: &SharedState) {
        let (model, gens) = match feed_config(state).await {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %e, "cannot reload feeds");
                return;
            }
        };
        #[cfg(feature = "testkit")]
        self.sqs.checkpoint(sqs::PausePoint::ReloadRead).await;
        if let Ok(mut pool) = self.provider_pools.lock() {
            pool.retain(|id, _| model.feed_providers.get(id).is_some_and(|p| p.enabled));
        }
        // Deleted feeds' data to retire (written with each deletion): the feed id is taken for
        // the purge in the same step that loads a feed created again with that id, so the new
        // feed's first check can't start before the purge is done.
        let purges = purge::pending(&state.db).await.unwrap_or_else(|e| {
            tracing::warn!(error = %format!("{e:#}"), "cannot read the pending feed purges");
            vec![]
        });
        if !purges.is_empty() {
            // A deletion closed its feed's store in its transaction; the store's view follows
            // here, so nothing reads a deleted feed's entries at the head while its purge waits.
            let reg = state.entries.registry().clone();
            if let Err(e) = state.db.write(move |c| purge::close_views(c, &reg)).await {
                tracing::warn!(error = %format!("{e:#}"), "cannot close the deleted feeds' stores yet");
            }
        }
        let mut start_purges = Vec::new();
        let mut reingest = Vec::new();
        let mut regate = Vec::new();
        let mut start_manual = Vec::new();
        let mut removed = Vec::new();
        let mut disabled = Vec::new();
        let mut providers_gone = Vec::new();
        let mut providers_disabled = Vec::new();
        let mut retargeted: Vec<String> = Vec::new();
        let mut touched: Vec<String> = Vec::new();
        let mut trigger_edits: Vec<String> = Vec::new();
        // Providers whose `sqs` task stops for good: their trigger state ends (and why).
        let mut left_sqs: Vec<(String, &'static str)> = Vec::new();
        self.with(|i| {
            // Providers.
            let gone: Vec<String> = i
                .providers
                .iter()
                .filter(|(k, p)| p.def.is_some() && !model.feed_providers.contains_key(*k))
                .map(|(k, _)| k.clone())
                .collect();
            for k in &gone {
                let checking = i.providers.get(k).is_some_and(|p| p.checking);
                if checking {
                    if let Some(p) = i.providers.get_mut(k) {
                        p.def = None;
                        p.due = None;
                        p.schedule_gen = next_nonzero_u64(&mut i.next_schedule_gen);
                        p.schedule_retry = None;
                    }
                } else {
                    i.providers.remove(k);
                }
            }
            providers_gone = gone;
            let reg = self.registry();
            let key = |d: &FeedProviderDef| {
                reg.get(&d.module)
                    .map(|m| format!("{}|{}", d.module, m.epoch_key(&d.config)))
                    .unwrap_or_default()
            };
            for (id, def) in &model.feed_providers {
                let p = i.providers.entry(id.clone()).or_default();
                let current = gens.get(id).copied().unwrap_or_default();
                let previous = std::mem::replace(&mut p.generations, current);
                let recreated = previous.route.creation_gen.is_some()
                    && current.route.creation_gen.is_some()
                    && previous.route.creation_gen != current.route.creation_gen;
                if previous.route != current.route
                    && let Ok(mut pool) = self.provider_pools.lock()
                {
                    pool.remove(id);
                }
                let source_changed = previous.source.is_some()
                    && current.source.is_some()
                    && previous.source != current.source;
                if recreated {
                    // Deleted and created again between two reloads: a new provider.
                    p.def = None;
                }
                match p.def.replace(def.clone()) {
                    None if std::mem::take(&mut p.restored) => {
                        // Its stored state after a start: its due time stands.
                    }
                    None => {
                        // A new provider (one created again with a deleted one's id too): its
                        // first check is due at once.
                        p.last_check = None;
                        p.trigger_next = None;
                        p.cause = Some(Cause::First);
                        p.first = true;
                        // A retry or back-off is the old provider's: the end of its check, if it
                        // still runs, drops the one it leaves too ([`Feeds::complete`]).
                        p.retry_at = None;
                        p.incarnation = next_nonzero_u64(&mut i.next_schedule_gen);
                        p.schedule_gen = next_nonzero_u64(&mut i.next_schedule_gen);
                        p.schedule_retry = None;
                        if p.checking {
                            // The old provider's check, ending, would clear the cause above and
                            // record its time: the new one's first check waits behind it.
                            p.edited_during = true;
                            p.queued = Some(Cause::merge(p.queued, Cause::First));
                        }
                    }
                    Some(old) => {
                        let mut edit = false;
                        if source_changed
                            || old.module != def.module
                            || old.config != def.config
                            || old.proxy != def.proxy
                        {
                            edit = true;
                            p.last_check = None;
                            if key(&old) != key(def) {
                                retargeted.push(id.clone());
                            }
                        }
                        if old.files != def.files || old.exclude != def.exclude {
                            edit = true;
                        }
                        if old.trigger != def.trigger {
                            // The new trigger decides once its re-derived schedule persists in
                            // `trigger_edited` below (feed-scheduling.md §5), so live and stored
                            // schedules stay in sync if the database write fails.
                            trigger_edits.push(id.clone());
                            if matches!(old.trigger, Trigger::Sqs { .. })
                                && !matches!(def.trigger, Trigger::Sqs { .. })
                            {
                                left_sqs.push((id.clone(), "trigger changed"));
                            }
                        }
                        if !old.enabled && def.enabled {
                            edit = true;
                        }
                        if old.enabled && !def.enabled {
                            providers_disabled.push(id.clone());
                            // Its task stops: the trigger state ends as on a trigger change, so
                            // enabling it again starts no streak where this one left off
                            // (feed-scheduling.md §7).
                            if matches!(old.trigger, Trigger::Sqs { .. })
                                && !left_sqs.iter().any(|(p, _)| p == id)
                            {
                                left_sqs.push((id.clone(), "feed provider disabled"));
                            }
                        }
                        if edit {
                            p.edited();
                            // Source, selection, or re-enable edits supersede any failed
                            // `provider_next` retry from an earlier check.
                            let generation = next_nonzero_u64(&mut i.next_schedule_gen);
                            p.schedule_gen = generation;
                            if let Some(r) = p.schedule_retry.as_mut() {
                                r.provider_next = None;
                                r.generation = generation;
                                if !r.trigger_edit {
                                    p.schedule_retry = None;
                                }
                            }
                        }
                    }
                }
                touched.push(id.clone());
            }
            // Feeds.
            removed = i
                .feeds
                .iter()
                .filter(|(k, f)| f.def.is_some() && !model.feeds.contains_key(*k))
                .map(|(k, _)| k.clone())
                .collect();
            for k in &removed {
                // A busy entry stays (without its definition) until its job ends: the purge of
                // the deleted feed's data waits for it.
                let busy = i.feeds.get(k).is_some_and(|f| f.busy);
                if busy {
                    if let Some(f) = i.feeds.get_mut(k) {
                        f.def = None;
                        f.queued_save = false;
                        f.pending_reingest = false;
                        f.pending_regate = false;
                        f.pending_blob_repairs.clear();
                        f.accept = None;
                    }
                } else {
                    i.feeds.remove(k);
                }
            }
            let mut new_provider_feeds: Vec<String> = Vec::new();
            for (id, def) in &model.feeds {
                let f = i.feeds.entry(id.clone()).or_default();
                match f.def.replace(def.clone()) {
                    None => {
                        let restored = std::mem::take(&mut f.restored);
                        if def.is_manual() {
                            start_manual.push(id.clone());
                        } else if !restored && let Some(p) = &def.provider {
                            // A new provider feed is checked like any feed: its provider is due
                            // at once (within min_interval).
                            new_provider_feeds.push(p.clone());
                        }
                        reingest.push(id.clone());
                        regate.push(id.clone());
                    }
                    Some(old) => {
                        if old.provider != def.provider || old.file != def.file {
                            f.pending_blob_repairs.clear();
                        }
                        if IngestParams::of(&old).reads_differently(&IngestParams::of(def)) {
                            reingest.push(id.clone());
                        }
                        if old.update_gates != def.update_gates {
                            regate.push(id.clone());
                        }
                        if !old.enabled && def.enabled && def.is_manual() {
                            start_manual.push(id.clone());
                        }
                        if old.enabled && !def.enabled {
                            disabled.push(id.clone());
                        }
                    }
                }
            }
            for p in new_provider_feeds {
                if let Some(pr) = i.providers.get_mut(&p) {
                    if pr.checking {
                        pr.queued.get_or_insert(Cause::Edit);
                    } else if pr.cause.is_none() {
                        pr.cause = Some(Cause::Edit);
                    }
                }
            }
            for (feed, run) in &purges {
                if mark_purge(i.feeds.entry(feed.clone()).or_default(), *run) {
                    start_purges.push((feed.clone(), *run));
                }
            }
            // A retargeted provider's feeds start new epochs: no old floor or ask carries over.
            for p in &retargeted {
                for f in i.feeds.values_mut() {
                    if f.def.as_ref().and_then(|d| d.provider.as_deref()) == Some(p.as_str()) {
                        f.floor = None;
                        f.ask = None;
                        f.pending_blob_repairs.clear();
                    }
                }
            }
        });
        for (feed, run) in start_purges {
            queue_purge(state, &feed, run);
        }
        // The SQS tasks follow the definitions first: a task stopped here is cancelled before the
        // alerts below resolve and its trigger state ends, so a result of a request it still had
        // in flight writes nothing after that (`sqs::record`).
        sqs::sync(state).await;
        let mut resolve: Vec<(String, &'static str)> = Vec::new();
        for id in &removed {
            self.drop_learner(id);
            for kind in ["feed_down", "feed_held", "feed_stale"] {
                resolve.push((format!("{kind}:{id}"), "feed deleted"));
            }
        }
        for id in &disabled {
            // A disabled feed isn't checked: its source can't be "down" or stale.
            resolve.push((format!("feed_down:{id}"), "feed disabled"));
            resolve.push((format!("feed_stale:{id}"), "feed disabled"));
        }
        for p in providers_gone.iter().chain(providers_disabled.iter()) {
            let by = if providers_gone.contains(p) {
                "feed provider deleted"
            } else {
                "feed provider disabled"
            };
            for kind in [
                "feed_provider_down",
                "feed_provider_trigger_down",
                "feed_provider_listing_incomplete",
            ] {
                // A provider whose `sqs` task stops has its trigger alert resolved below, in the
                // transaction that ends its receive streak: resolved here first, a reader could
                // see the alert resolved and the streak still running.
                if kind == "feed_provider_trigger_down" && left_sqs.iter().any(|(l, _)| l == p) {
                    continue;
                }
                resolve.push((format!("{kind}:{p}"), by));
            }
            for f in model
                .feeds
                .values()
                .filter(|f| f.provider.as_deref() == Some(p.as_str()))
            {
                resolve.push((format!("feed_down:{}", f.id), by));
                resolve.push((format!("feed_stale:{}", f.id), by));
            }
        }
        for p in &retargeted {
            for f in model
                .feeds
                .values()
                .filter(|f| f.provider.as_deref() == Some(p.as_str()))
            {
                self.drop_learner(&f.id);
            }
        }
        for (key, by) in resolve {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort alert state update")]
            let _ = state
                .alerts
                .resolve(&key, Some(serde_json::json!({"by": by})))
                .await;
        }
        // A new epoch drops the staleness reference in the config transaction; an open
        // `feed_stale` without one resolves (feed-scheduling.md §8: reason retargeted).
        stale::resolve_retargeted(state).await;
        for p in &touched {
            self.recompute_due(p);
        }
        if let Ok(mut pools) = self.provider_pools.lock() {
            for (id, _) in &left_sqs {
                if let Some(pool) = pools.get_mut(id) {
                    pool.forget_sqs();
                }
            }
        }
        for (p, by) in &left_sqs {
            sqs::trigger_left(state, p, by).await;
        }
        for p in &trigger_edits {
            if let Err(e) = self.trigger_edited(state, p).await {
                tracing::warn!(
                    provider = %p,
                    error = %format!("{e:#}"),
                    "cannot persist feed schedules after a trigger edit; retrying"
                );
            }
        }
        for id in reingest {
            self.maybe_reingest(state, &id).await;
        }
        for id in regate {
            self.maybe_regate(state, &id).await;
        }
        for id in start_manual {
            let _ = self.trigger_manual(state, &id);
        }
        select::announce(state).await;
        select::resolve_reviewed(state).await;
        self.claims.wake.notify_one();
    }
}

impl Feeds {
    /// A trigger edit (feed-scheduling.md §5): each enabled feed's ask follows the new trigger at
    /// once, from its stored state (a failing feed keeps its error backoff, a `dynamic` one asks
    /// by its model, under `cron` or `sqs` the others ask nothing), so no ask of the old trigger
    /// holds the provider; the asks and the trigger's own next time are stored before applying in
    /// memory so live and persisted schedules stay in sync on restart. On a storage error, arms a
    /// background persistence retry and returns the error.
    pub(crate) async fn trigger_edited(&self, state: &SharedState, provider: &str) -> anyhow::Result<()> {
        self.trigger_edited_inner(state, provider, None).await
    }

    async fn trigger_edited_inner(
        &self,
        state: &SharedState,
        provider: &str,
        from_retry: Option<(u64, u64)>,
    ) -> anyhow::Result<()> {
        let snap_gen = self.schedule_gen(provider);
        let p = provider.to_string();
        let state_check = state.clone();
        let closure_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran = closure_ran.clone();
        if let Err(e) = state
            .db
            .write(move |c| {
                ran.store(true, std::sync::atomic::Ordering::Release);
                let mut cleared_dirty = false;
                let rearm_dirty = |c: &rusqlite::Connection, p: &str| {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort dirty marker restore after concurrent last_check race"
                    )]
                    let _ = c.execute(
                        "UPDATE feed_provider_state SET schedule_dirty = 1 WHERE provider_id = ?1",
                        [p],
                    );
                };
                for attempt in 0..2 {
                    if let Some((taken_gen, _claim_id)) = from_retry
                        && !state_check.feeds.schedule_retry_current(&p, taken_gen)
                    {
                        if cleared_dirty {
                            rearm_dirty(c, &p);
                        }
                        return Ok::<_, anyhow::Error>(());
                    }
                    // Snapshot the provider's `last_check`, incarnation, and any pending retry on
                    // the writer thread so asks and `trigger_next` are derived against the latest
                    // committed SQLite trigger/feed state and absorb any failed `finish_feeds`
                    // write queued immediately ahead of this job.
                    let Some((last_check, pre_incarnation, snap_retry_gen, pending_provider_next)) =
                        state_check
                            .feeds
                            .with(|i| {
                                let pr = i.providers.get(&p)?;
                                pr.def.as_ref()?;
                                let retry = pr
                                    .schedule_retry
                                    .as_ref()
                                    .map(|r| (r.generation, r.provider_next));
                                Some((
                                    pr.last_check,
                                    pr.incarnation,
                                    retry.map(|(g, _)| g),
                                    retry.and_then(|(_, pn)| pn),
                                ))
                            })
                            .flatten()
                    else {
                        return Ok::<_, anyhow::Error>(());
                    };
                    let now = state_check.clock.now();
                    let since = crate::util::ts(&(now - jiff::SignedDuration::from_hours(24 * 7)));
                    enum TxOutcome {
                        Committed {
                            asks: Vec<(String, Option<Timestamp>)>,
                            trigger_next: Option<Timestamp>,
                        },
                        Gone,
                        StaleLastCheck,
                    }
                    let res = (|| -> anyhow::Result<TxOutcome> {
                        use rusqlite::OptionalExtension;
                        let tx = c.transaction()?;
                        // Derive against the trigger and enabled feeds currently committed in
                        // SQLite so clearing `schedule_dirty = 0` always covers every enabled
                        // feed under the persisted trigger definition.
                        let Some(trigger_json): Option<String> = tx
                            .query_row(
                                "SELECT trigger_json FROM feed_providers WHERE id = ?1",
                                [&p],
                                |r| r.get(0),
                            )
                            .optional()?
                        else {
                            return Ok(TxOutcome::Gone);
                        };
                        let trigger: Trigger = serde_json::from_str(&trigger_json)?;
                        let fids: Vec<String> = {
                            let mut stmt = tx.prepare(
                                "SELECT id FROM feeds WHERE provider_id = ?1 AND enabled != 0 ORDER BY id",
                            )?;
                            let rows = stmt.query_map([&p], |r| r.get::<_, String>(0))?;
                            rows.collect::<rusqlite::Result<Vec<_>>>()?
                        };
                        let trigger_next = schedule::trigger_next(&trigger, now, last_check);
                        let mut asks = Vec::with_capacity(fids.len());
                        for f in &fids {
                            let st = store::load_state(&tx, f)?;
                            let bytes: Option<f64> = tx.query_row(
                                "SELECT avg(bytes) FROM feed_checks WHERE feed_id = ?1 AND ok = 1 AND changed = 0 AND t >= ?2 AND method <> 'bootstrap'",
                                rusqlite::params![f, since],
                                |r| r.get(0),
                            )?;
                            let learner = state_check.feeds.learner(f);
                            let ask = schedule::feed_ask(&schedule::Inputs {
                                now,
                                schedule: &trigger,
                                last_check: st.last_check_at,
                                failures: st.failures,
                                expires_s: st.expires_s,
                                last_download: st.last_download_at,
                                learner: learner.as_ref(),
                                cost_factor: schedule::cost_factor(bytes),
                            });
                            store::set_ask(&tx, f, ask)?;
                            asks.push((f.clone(), ask));
                        }
                        let carry_due_cause = match pending_provider_next {
                            Some(pn)
                                if store::provider_source_current(&tx, &p, pn.source_gen)?
                                    && store::provider_list_current(&tx, &p, pn.list_gen)? =>
                            {
                                Some(pn.due_cause)
                            }
                            _ => None,
                        };
                        if let Some(due_cause) = carry_due_cause {
                            store::set_provider_next(&tx, &p, trigger_next, due_cause)?;
                            tx.execute(
                                "UPDATE feed_provider_state SET schedule_dirty = 0 WHERE provider_id = ?1",
                                [&p],
                            )?;
                        } else {
                            store::ensure_provider_state(&tx, &p)?;
                            tx.execute(
                                "UPDATE feed_provider_state SET next_check_at = ?2, schedule_dirty = 0 WHERE provider_id = ?1",
                                rusqlite::params![p, trigger_next.as_ref().map(crate::util::ts)],
                            )?;
                        }
                        // If a check completed and updated `last_check` while we derived the
                        // schedule, roll back so we never publish a backstop from an older
                        // `last_check` snapshot.
                        let still_fresh = state_check
                            .feeds
                            .with(|i| i.providers.get(&p).is_some_and(|pr| pr.last_check == last_check))
                            .unwrap_or(false);
                        if !still_fresh {
                            return Ok(TxOutcome::StaleLastCheck);
                        }
                        tx.commit()?;
                        Ok(TxOutcome::Committed { asks, trigger_next })
                    })();
                    match res {
                        Ok(TxOutcome::Gone) => {
                            if let Some((taken_gen, claim_id)) = from_retry {
                                state_check.feeds.with(|i| {
                                    if let Some(pr) = i.providers.get_mut(&p)
                                        && pr.schedule_retry.as_ref().is_some_and(|r| {
                                            r.generation == taken_gen && r.persisting_claim == Some(claim_id)
                                        })
                                    {
                                        pr.schedule_retry = None;
                                    }
                                });
                            }
                            return Ok(());
                        }
                        Ok(TxOutcome::StaleLastCheck) => {
                            if attempt == 0 {
                                continue;
                            }
                            if cleared_dirty {
                                rearm_dirty(c, &p);
                            }
                            match from_retry {
                                Some((taken_gen, claim_id)) => {
                                    state_check
                                        .feeds
                                        .rearm_schedule_persist_retry(&p, taken_gen, claim_id);
                                }
                                None => state_check.feeds.record_schedule_persist_failure(&p, None, true),
                            }
                            return Ok(());
                        }
                        Ok(TxOutcome::Committed { asks, trigger_next }) => {
                            // Apply asks, `trigger_next`, `due`, generation bumps, and retry
                            // cleanup atomically under one lock on the writer thread before the
                            // next queued DB job can execute. Compare `incarnation` (not
                            // `schedule_gen`) so non-trigger reload edits do not leave SQLite
                            // clean while skipping the live update.
                            enum ApplyOutcome {
                                Applied,
                                Skipped,
                                StaleLastCheck,
                            }
                            let outcome = state_check
                                .feeds
                                .with(|i| {
                                    let Some(pr) = i.providers.get(&p) else {
                                        return ApplyOutcome::Skipped;
                                    };
                                    if pr.def.is_none() || pr.incarnation != pre_incarnation {
                                        return ApplyOutcome::Skipped;
                                    }
                                    if pr.last_check != last_check {
                                        return ApplyOutcome::StaleLastCheck;
                                    }
                                    let new_gen = next_nonzero_u64(&mut i.next_schedule_gen);
                                    for (f, ask) in &asks {
                                        if let Some(fr) = i.feeds.get_mut(f) {
                                            fr.ask = *ask;
                                        }
                                    }
                                    if let Some(pr) = i.providers.get_mut(&p) {
                                        pr.trigger_next = trigger_next;
                                        pr.schedule_gen = new_gen;
                                        pr.trigger_commit_gen = pr.trigger_commit_gen.wrapping_add(1);
                                        if let Some(g) = snap_retry_gen
                                            && pr.schedule_retry.as_ref().is_some_and(|r| r.generation == g)
                                        {
                                            pr.schedule_retry = None;
                                        }
                                    }
                                    recompute_due_in(i, &p, now);
                                    ApplyOutcome::Applied
                                })
                                .unwrap_or(ApplyOutcome::Skipped);
                            match outcome {
                                ApplyOutcome::Applied => {
                                    state_check.feeds.claims.wake.notify_one();
                                    return Ok(());
                                }
                                ApplyOutcome::Skipped => return Ok(()),
                                ApplyOutcome::StaleLastCheck => {
                                    cleared_dirty = true;
                                    if attempt == 0 {
                                        continue;
                                    }
                                    rearm_dirty(c, &p);
                                    match from_retry {
                                        Some((taken_gen, claim_id)) => {
                                            state_check.feeds.rearm_schedule_persist_retry(
                                                &p, taken_gen, claim_id,
                                            );
                                        }
                                        None => state_check
                                            .feeds
                                            .record_schedule_persist_failure(&p, None, true),
                                    }
                                    return Ok(());
                                }
                            }
                        }
                        Err(e) => {
                            if cleared_dirty {
                                rearm_dirty(c, &p);
                            }
                            match from_retry {
                                Some((taken_gen, claim_id)) => {
                                    state_check
                                        .feeds
                                        .rearm_schedule_persist_retry(&p, taken_gen, claim_id);
                                }
                                None => state_check.feeds.record_schedule_persist_failure(&p, None, true),
                            }
                            return Err(e);
                        }
                    }
                }
                Ok(())
            })
            .await
        {
            // Fallback only if `Db::write` failed before running the closure.
            if !closure_ran.load(std::sync::atomic::Ordering::Acquire) {
                match from_retry {
                    Some((taken_gen, claim_id)) => {
                        self.rearm_schedule_persist_retry(provider, taken_gen, claim_id);
                    }
                    None => self.record_schedule_persist_failure_if(provider, snap_gen, None, true),
                }
            }
            return Err(e.context(format!(
                "persisting feed schedules after trigger edit for provider {provider}"
            )));
        }
        Ok(())
    }

    /// Retries a previously failed schedule write for `provider`.
    pub(crate) async fn retry_schedule_persist(&self, state: &SharedState, provider: &str, claim_id: u64) {
        let pending = self
            .with(|i| {
                let r = i.providers.get(provider)?.schedule_retry.as_ref()?;
                if r.persisting_claim != Some(claim_id) {
                    return None;
                }
                Some((r.generation, r.provider_next, r.trigger_edit))
            })
            .flatten();
        let Some((taken_gen, provider_next, trigger_edit)) = pending else {
            return;
        };
        if trigger_edit {
            if let Err(e) = self
                .trigger_edited_inner(state, provider, Some((taken_gen, claim_id)))
                .await
            {
                tracing::warn!(
                    provider = %provider,
                    error = %format!("{e:#}"),
                    "cannot persist feed schedules after a trigger edit; retrying"
                );
                return;
            }
        } else if let Some(pn) = provider_next {
            let p = provider.to_string();
            let state_check = state.clone();
            let closure_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let ran = closure_ran.clone();
            if let Err(e) = state
                .db
                .write(move |c| {
                    ran.store(true, std::sync::atomic::Ordering::Release);
                    if !state_check.feeds.schedule_retry_current(&p, taken_gen) {
                        return Ok::<_, anyhow::Error>(());
                    }
                    let res = (|| -> rusqlite::Result<()> {
                        // Reject replay if a source or selection edit committed in SQLite since
                        // this check ran (even before `reload()` runs in memory).
                        if !store::provider_source_current(c, &p, pn.source_gen)?
                            || !store::provider_list_current(c, &p, pn.list_gen)?
                        {
                            return Ok(());
                        }
                        match pn.next {
                            Some(next) => store::set_provider_next(c, &p, next, pn.due_cause),
                            None => store::set_provider_due_cause(c, &p, pn.due_cause),
                        }
                    })();
                    match res {
                        Ok(()) => {
                            state_check.feeds.with(|i| {
                                if let Some(pr) = i.providers.get_mut(&p)
                                    && let Some(r) = pr.schedule_retry.as_mut()
                                    && r.generation == taken_gen
                                {
                                    r.provider_next = None;
                                    if !r.trigger_edit {
                                        pr.schedule_retry = None;
                                    }
                                }
                            });
                            Ok(())
                        }
                        Err(e) => {
                            state_check
                                .feeds
                                .rearm_schedule_persist_retry(&p, taken_gen, claim_id);
                            Err(e.into())
                        }
                    }
                })
                .await
            {
                tracing::warn!(
                    provider = %provider,
                    error = %format!("{e:#}"),
                    "cannot persist the provider's next check schedule; retrying"
                );
                // Fallback only if `Db::write` failed before running the closure; also gated by
                // unique `claim_id` so it can never touch a newer retry attempt's claim.
                if !closure_ran.load(std::sync::atomic::Ordering::Acquire) {
                    self.rearm_schedule_persist_retry(provider, taken_gen, claim_id);
                }
                return;
            }
        }
        let wake = self
            .with(|i| {
                if let Some(pr) = i.providers.get_mut(provider)
                    && let Some(r) = pr.schedule_retry.as_mut()
                    && r.persisting_claim == Some(claim_id)
                {
                    r.persisting_claim = None;
                    return true;
                }
                false
            })
            .unwrap_or(false);
        if wake {
            self.claims.wake.notify_one();
        }
    }
}

/// Whether an explicit cause may start a check of `provider` now, decided under the runtime's
/// lock ([`Feeds::trigger_provider`], a queued "Check now" at [`Feeds::complete`]): `Ok` marks it
/// checking (the caller spawns the check); otherwise it is queued behind a running check, or
/// scheduled at `min_interval` or the end of a rate-limit pause of its scope. An explicit cause
/// doesn't wait
/// for a retry ([`Feeds::retry_at`]); the check it starts ends that retry.
fn start_decision(
    reg: &Registry,
    i: &mut Inner,
    provider: &str,
    cause: Cause,
    now: Timestamp,
) -> Result<(), Triggered> {
    let scope = {
        let Some(p) = i.providers.get(provider) else {
            return Err(Triggered::Unknown);
        };
        let Some(def) = &p.def else {
            return Err(Triggered::Unknown);
        };
        if !def.enabled {
            return Err(Triggered::Disabled);
        }
        reg.pause_scope(&def.module, &def.config)
    };
    let pause = i.pauses.get(&scope).copied().filter(|u| *u > now);
    let p = i.providers.get_mut(provider).ok_or(Triggered::Unknown)?;
    let Some(def) = p.def.clone() else {
        return Err(Triggered::Unknown);
    };
    if p.checking {
        p.queued = Some(Cause::merge(p.queued, cause));
        return Err(Triggered::Queued);
    }
    let min = jiff::SignedDuration::from_secs(crate::util::sat_i64(def.trigger.min_interval().as_secs()));
    if let Some(lc) = p.last_check
        && picket_api::time::saturating_add(lc, min) > now
    {
        let at = picket_api::time::saturating_add(lc, min);
        p.cause = Some(cause);
        p.force = true;
        p.retry_at = None;
        p.due = Some(p.due.map_or(at, |d| d.min(at)));
        // The loop holds it for a running pause too: say when it really runs.
        return Err(Triggered::Scheduled(pause.map_or(at, |u| u.max(at))));
    }
    if let Some(u) = pause {
        p.cause = Some(cause);
        p.force = true;
        p.retry_at = None;
        p.due = Some(u);
        return Err(Triggered::Scheduled(u));
    }
    p.checking = true;
    p.cause = None;
    p.force = false;
    p.first = false;
    p.retry_at = None;
    p.edited_during = false;
    Ok(())
}

/// Spawns the check of a provider just marked checking.
fn spawn_check(state: &SharedState, provider: &str, cause: Cause) {
    let (s, p) = (state.clone(), provider.to_string());
    tokio::spawn(async move { check::run(s, p, cause).await });
}

struct ReleasedFollowUp {
    accept: Option<AcceptReq>,
    save: bool,
    reingest: bool,
    regate: bool,
    owed: Option<(String, Cause)>,
    imports: bool,
    repair_wake: RepairWake,
}

enum ReleaseNext {
    None,
    Purge(i64),
    Rebuild,
    Free(ReleasedFollowUp),
}

fn decide_release_next(i: &mut Inner, reg: &crate::store::feed::Registry, feed: &str) -> ReleaseNext {
    let Some(f) = i.feeds.get_mut(feed) else {
        return ReleaseNext::None;
    };
    let was_rebuilding = std::mem::take(&mut f.rebuilding);
    let prev_rebuild_damage = f.rebuilding_damage.take();
    if let Some(run) = f.pending_purge.take() {
        f.busy = false;
        f.pending_repair_wake.clear();
        return if mark_purge(f, run) {
            ReleaseNext::Purge(run)
        } else {
            ReleaseNext::None
        };
    }
    // A damaged store is rebuilt before anything else of the feed runs: until then its runs fail.
    // Evaluate live damage inside `Feeds.inner` right when consuming `pending_rebuild` and before
    // clearing `busy`, so:
    // - a concurrent damage watcher that queued `pending_rebuild` while `busy == true` can never
    //   be swallowed by stale healthy evidence,
    // - fresh damage arriving after a rebuild installed a healthy view (distinct
    //   `(dir, damage_marks)`) but before `release` runs immediately launches a new rebuild
    //   instead of stalling idle for 600s,
    // - a failed rebuild on the SAME `(dir, damage_marks)` with no `pending_rebuild` still backs
    //   off for `RETRY`, and a healthy store stays completely quiet for watcher-only requests,
    // - an explicit blob-repair wake (`pending_repair_wake`) is still verified against
    //   `active_omitted_replays` even if an in-flight rebuild cleared the damage mark before
    //   seeing the repaired blob.
    let pending_rebuild = std::mem::take(&mut f.pending_rebuild);
    let repair_wake = std::mem::take(&mut f.pending_repair_wake);
    let current_damage = if f.def.is_some() {
        reg.live_damage_state(feed)
    } else {
        None
    };
    let fresh_after_rebuild =
        was_rebuilding && current_damage.is_some() && current_damage != prev_rebuild_damage;
    if (pending_rebuild || fresh_after_rebuild || !repair_wake.is_empty())
        && let Some(dmg) = current_damage
    {
        f.rebuilding = true;
        f.rebuilding_damage = Some(dmg);
        return ReleaseNext::Rebuild;
    }
    let accept = f.accept.take().filter(|a| !a.running && f.def.is_some());
    f.busy = false;
    if f.def.is_none() {
        // A deleted feed: nothing waits for it any more.
        i.feeds.remove(feed);
        return ReleaseNext::None;
    }
    let owed = f
        .owed
        .take()
        .and_then(|c| Some((f.def.as_ref()?.provider.clone()?, c)));
    let imports = f.imports && f.import_retry.is_none();
    ReleaseNext::Free(ReleasedFollowUp {
        accept,
        save: std::mem::take(&mut f.queued_save),
        reingest: std::mem::take(&mut f.pending_reingest),
        regate: std::mem::take(&mut f.pending_regate),
        owed,
        imports,
        repair_wake,
    })
}

async fn check_post_release_repair_wake(state: SharedState, feed: String, wake: RepairWake) {
    let f = feed.clone();
    let active = match state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(store::active_omitted_replays(c, &f)?))
        .await
    {
        Ok(active) => active,
        Err(e) => {
            tracing::warn!(feed = %feed, error = %format!("{e:#}"), "cannot check omitted replays after rebuild release");
            state
                .feeds
                .retry_omitted_replay(&feed, state.clock.now() + OMITTED_REPLAY_RETRY);
            return;
        }
    };
    if active.is_empty() {
        return;
    }
    if let Some(matched) = wake.digests.iter().find(|b| active.contains(*b)) {
        let _ = state
            .feeds
            .wake_omitted_replay_rebuild(&state, &feed, matched)
            .await;
        return;
    }
    if wake.any_omitted {
        match any_omitted_blob_readable(&state, &active, None).await {
            Ok(Some(verified)) => {
                let _ = state
                    .feeds
                    .wake_omitted_replay_rebuild(&state, &feed, &verified)
                    .await;
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(feed = %feed, error = %format!("{e:#}"), "cannot verify omitted replays after rebuild release");
                state
                    .feeds
                    .retry_omitted_replay(&feed, state.clock.now() + OMITTED_REPLAY_RETRY);
            }
        }
    }
}

/// Takes the feed id for a purge: true when the caller queues it now; a busy feed runs it when
/// freed; one under way is left alone (another deletion's newer run id is picked up after it).
fn mark_purge(f: &mut FeedRt, run: i64) -> bool {
    f.pending_blob_repairs.clear();
    f.pending_repair_wake.clear();
    f.omitted_replay_retry = None;
    if let Some(cur) = f.purging {
        if run > cur {
            f.pending_purge = Some(f.pending_purge.map_or(run, |r| r.max(run)));
        }
        return false;
    }
    if f.busy {
        f.pending_purge = Some(f.pending_purge.map_or(run, |r| r.max(run)));
        return false;
    }
    f.busy = true;
    f.purging = Some(run);
    true
}

/// Queues a purge whose feed id [`mark_purge`] took (or a failed purge's retry: the id stays
/// taken), in the heavy lane's reserved places when the queue is full.
pub(crate) fn queue_purge(state: &SharedState, feed: &str, run: i64) {
    let job = Box::new(purge::PurgeJob::new(state.clone(), feed, run));
    if let Err(job) = state.scheduler.heavy.try_submit_reserved(Priority::P1, job) {
        // Even the reserve is full: its drop retries a minute later, the feed id kept busy.
        drop(job);
    }
}

/// Keeps a feed busy for a queued or running heavy job; when dropped it frees the feed, after
/// forgetting the job's run if it didn't finish (a failure, a panic, a full queue). Such a run
/// published nothing, so only its registration goes ([`store::forget_run`]), and nothing changes
/// when the run turns out finished (its final transaction committed: the writer runs in order,
/// so a final transaction queued before the job was dropped commits first). At shutdown nothing
/// runs: the next start forgets a run still open.
pub struct JobGuard {
    state: Option<SharedState>,
    feed: String,
    run: Option<i64>,
    done: bool,
}

impl JobGuard {
    pub fn new(state: SharedState, feed: &str) -> Self {
        Self {
            state: Some(state),
            feed: feed.to_string(),
            run: None,
            done: false,
        }
    }

    /// The run the job opened.
    pub fn set_run(&mut self, run: i64) {
        self.run = Some(run);
    }

    /// The run is stored (or there was nothing to do).
    pub fn finished(&mut self) {
        self.done = true;
    }

    /// The job forgot its own run (in the step that failed): only the feed is left to free.
    pub fn forgotten(&mut self) {
        self.run = None;
    }

    /// The run the job opened, if any.
    pub fn run(&self) -> Option<i64> {
        self.run
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        let Some(state) = self.state.take() else { return };
        if state.scheduler.heavy.is_closed() {
            // Shutting down: nothing more is queued; the next start forgets an open run.
            return;
        }
        let feed = std::mem::take(&mut self.feed);
        let forget = if self.done { None } else { self.run };
        // Without a runtime the process is shutting down: the next start forgets an open run.
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                if let Some(run) = forget
                    && let Err(e) = store::forget_run(&state.db, run).await
                {
                    tracing::warn!(feed = %feed, run, error = %format!("{e:#}"),
                        "cannot forget a feed run that did not finish; the next start does");
                }
                state.feeds.release(&state, &feed);
            });
        }
    }
}

/// Starts the feeds runtime (after the database is open, before serving): forgets runs a stop
/// interrupted, loads the providers and feeds and their schedules, rebuilds the learners, and
/// starts the loop, the config watcher, the SQS polls and the timers.
pub async fn start(state: &SharedState) -> anyhow::Result<()> {
    // Each module's share of the light lane, inside the feed checks' share (core.md §3:
    // per-provider limits; README §2 capped shares).
    let reg = state.feeds.registry();
    for id in reg.ids() {
        if let Some(m) = reg.get(id) {
            state
                .scheduler
                .light
                .set_limit(&format!("feed:{id}"), m.max_concurrent());
        }
    }
    state.scheduler.light.set_limit(
        crate::modules::download::FEED_SHARE_KEY,
        crate::modules::download::FEED_SHARE,
    );
    // An interrupted run changed nothing a reader uses: only its registration is left
    // (docs/decisions/0003-feed-storage.md, Start-up).
    let n = store::forget_open_runs(&state.db).await?;
    if n > 0 {
        tracing::info!(
            runs = n,
            "forgot feed runs a stop interrupted; they had published nothing"
        );
    }
    let pauses = state
        .db
        .read(|c| Ok::<_, anyhow::Error>(store::load_pauses(c)?))
        .await?;
    let states = state
        .db
        .read(|c| Ok::<_, anyhow::Error>(store::load_states(c)?))
        .await?;
    let pstates = state
        .db
        .read(|c| Ok::<_, anyhow::Error>(store::load_provider_states(c)?))
        .await?;
    let now = state.clock.now();
    state.feeds.restore_pauses(pauses, now);
    // Subscribed before the first reload reads the model: a change committed meanwhile is seen
    // again by the watch, never missed.
    let config = state.config.subscribe();
    let start_generation = *config.borrow();
    let dirty_schedules: Vec<String> = pstates
        .iter()
        .filter(|(_, st)| st.schedule_dirty)
        .map(|(id, _)| id.clone())
        .collect();
    state.feeds.with(|i| {
        for (id, st) in states {
            let f = i.feeds.entry(id).or_default();
            // Only mark feeds that already completed a check as restored; newly selected feeds
            // that have never been checked (even if a dynamic trigger edit already wrote
            // `next_ask_at`) must still trigger `Cause::Edit` on the initial reload.
            f.restored = st.last_check_at.is_some();
            f.ask = st.next_ask_at;
            f.floor = schedule::expires_floor(st.last_download_at, st.expires_s);
        }
        for (n, (id, st)) in pstates.into_iter().enumerate() {
            let incarnation = next_nonzero_u64(&mut i.next_schedule_gen);
            let p = i.providers.entry(id).or_default();
            p.incarnation = incarnation;
            p.restored = true;
            p.last_check = st.last_check_at;
            // A due time in the past (core was down) spreads over the first minute.
            let spread =
                jiff::SignedDuration::from_secs(crate::util::sat_i64(n).saturating_mul(7) % START_SPREAD_S);
            p.trigger_next = st.next_check_at;
            p.cause = match (st.nudged_at, st.due_cause.as_deref()) {
                // A nudge recorded before a restart: due at once (feed-scheduling.md §7).
                (Some(_), _) => Some(Cause::Sqs),
                (None, Some(c)) if Cause::parse(c).now_wanted() => Some(Cause::parse(c)),
                _ => None,
            };
            p.due = Some(st.next_check_at.unwrap_or(now).max(now + spread));
        }
    });
    state.feeds.reload(state).await;
    state.feeds.config_seen.mark(start_generation);
    state.feeds.rebuild_learners(state).await;
    for p in &dirty_schedules {
        if let Err(e) = state.feeds.trigger_edited(state, p).await {
            tracing::warn!(
                provider = %p,
                error = %format!("{e:#}"),
                "cannot recover pending trigger-edit schedule on startup; retrying"
            );
        }
    }
    resume_imports(state).await;
    {
        let s = state.clone();
        tokio::spawn(async move { resume_omitted_replays(&s).await });
    }
    rebuild::spawn_watch(state);
    spawn_loop(state.clone());
    spawn_config_watch(state.clone(), config);
    spawn_timers(state.clone());
    Ok(())
}

/// Imports accepted before a stop whose runs weren't stored (feeds.md §4; README §2 Restarts):
/// those of feeds deleted, created again or retargeted since go, the others run again.
async fn resume_imports(state: &SharedState) {
    let feeds = state
        .db
        .write(|c| {
            c.execute(
                "DELETE FROM feed_imports WHERE feed_id NOT IN (SELECT id FROM feeds)
                   OR source_gen IS NOT (SELECT s.source_gen FROM feed_state s WHERE s.feed_id = feed_imports.feed_id)",
                [],
            )?;
            Ok::<_, anyhow::Error>(store::feeds_with_imports(c)?)
        })
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %format!("{e:#}"), "cannot read the pending feed imports");
            vec![]
        });
    for feed in feeds {
        state.feeds.with(|i| {
            if let Some(f) = i.feeds.get_mut(&feed) {
                // As at a start: nothing in memory about earlier attempts.
                f.imports = true;
                f.import_last = None;
                f.import_retry = None;
            }
        });
        let s = state.clone();
        tokio::spawn(async move { s.feeds.resume_import(&s, &feed, false).await });
    }
}

/// [`resume_imports`] as a start runs it (tests drive it to stand for a restart; core runs it
/// only at start).
#[doc(hidden)]
pub async fn resume_imports_now(state: &SharedState) {
    resume_imports(state).await;
}

/// Bounded fallback decode cap for historical replay eligibility when a retained blob's `blobs`
/// metadata row is absent (preserves replayability after `max_download_mib` is lowered while still
/// bounding corrupt-stream work).
pub(super) const HISTORICAL_REPLAY_FALLBACK_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum supported historical download cap (`feeds.max_download_mib` max is 4096 MiB in
/// `settings.rs`), bounding historical blob verification and merge budgets.
pub(super) const HISTORICAL_MAX_BLOB_BYTES: u64 = 4096 * 1024 * 1024;
const OMITTED_REPLAY_RETRY: jiff::SignedDuration = jiff::SignedDuration::from_secs(60);

enum OmittedWakeOutcome {
    Marked,
    RetryOtherOmissions,
    Inactive,
}

async fn mark_active_omitted_replay(
    state: &SharedState,
    feed: &str,
    verified_digest: &str,
) -> anyhow::Result<OmittedWakeOutcome> {
    let f = feed.to_string();
    let b3 = verified_digest.to_string();
    let reg = state.entries.registry().clone();
    state
        .db
        .write(move |c| {
            let active = store::active_omitted_replays(c, &f)?;
            if !active.contains(&b3) {
                return Ok::<_, anyhow::Error>(if active.is_empty() {
                    OmittedWakeOutcome::Inactive
                } else {
                    OmittedWakeOutcome::RetryOtherOmissions
                });
            }
            if let Some(view) = reg.live(&f) {
                reg.mark_damaged(view.dir, "replaying restored download");
                return Ok(OmittedWakeOutcome::Marked);
            }
            Ok(OmittedWakeOutcome::Inactive)
        })
        .await
}

/// Reads a blob's recorded decoded byte size from `blobs.size`, treating a missing row or a
/// negative/non-integer value as `None` (so callers fall back to bounded verification caps
/// instead of failing with `IntegralValueOutOfRange`) while propagating unrelated SQLite errors.
pub(super) fn read_recorded_blob_size(c: &rusqlite::Connection, b3: &str) -> rusqlite::Result<Option<u64>> {
    use rusqlite::OptionalExtension;
    let mut st = c.prepare_cached("SELECT size FROM blobs WHERE blake3 = ?1")?;
    match st
        .query_row([b3], |r| r.get::<_, rusqlite::types::Value>(0))
        .optional()?
    {
        Some(rusqlite::types::Value::Integer(n)) => Ok(u64::try_from(n).ok()),
        Some(_) | None => Ok(None),
    }
}

fn load_omitted_blob_caps(
    c: &rusqlite::Connection,
    digests: Vec<String>,
    current_cap: u64,
    fallback_cap: u64,
) -> anyhow::Result<(Vec<(String, u64)>, Option<anyhow::Error>)> {
    let ceiling = HISTORICAL_MAX_BLOB_BYTES.max(fallback_cap);
    let mut out = Vec::with_capacity(digests.len());
    let mut first_err: Option<anyhow::Error> = None;
    for b3 in digests {
        match read_recorded_blob_size(c, &b3) {
            Ok(Some(size)) => out.push((b3, size.min(ceiling).max(current_cap))),
            Ok(None) => out.push((b3, fallback_cap)),
            Err(e) => {
                first_err.get_or_insert_with(|| e.into());
            }
        }
    }
    Ok((out, first_err))
}

fn verify_omitted_blob_with_fallback(
    data_dir: &std::path::Path,
    b3: &str,
    cap: u64,
    fallback_cap: u64,
) -> anyhow::Result<bool> {
    match crate::blobs::verify_text_outcome(data_dir, b3, cap)? {
        crate::blobs::VerifyTextOutcome::Verified => Ok(true),
        // A stale `blobs.size` below the real decoded length (under a lowered `max_download_mib`)
        // must not hide a valid historical blob that fits the bounded historical fallback.
        crate::blobs::VerifyTextOutcome::TooLarge if cap < fallback_cap => Ok(matches!(
            crate::blobs::verify_text_outcome(data_dir, b3, fallback_cap)?,
            crate::blobs::VerifyTextOutcome::Verified
        )),
        crate::blobs::VerifyTextOutcome::Unreadable | crate::blobs::VerifyTextOutcome::TooLarge => Ok(false),
    }
}

/// Returns a verified readable digest from `omitted` (preferring `known_readable` if present) so
/// callers can confirm the same digest is still an active omission before marking the live store
/// damaged. Uses each retained blob's recorded decoded size (or a bounded fallback when metadata
/// is absent) rather than failing historical blobs under a lowered `max_download_mib` cap, and
/// continues checking remaining digests past an unrelated I/O error so one inaccessible file never
/// hides a readable replay source.
pub(crate) async fn any_omitted_blob_readable(
    state: &SharedState,
    omitted: &std::collections::BTreeSet<String>,
    known_readable: Option<&str>,
) -> anyhow::Result<Option<String>> {
    if omitted.is_empty() {
        return Ok(None);
    }
    if let Some(b3) = known_readable
        && omitted.contains(b3)
    {
        return Ok(Some(b3.to_string()));
    }
    let current_cap = u64::from(state.settings().feeds.max_download_mib) * 1024 * 1024;
    let fallback_cap = HISTORICAL_REPLAY_FALLBACK_BYTES.max(current_cap);
    let digests: Vec<String> = omitted.iter().cloned().collect();
    let (targets, first_db_err) = state
        .db
        .read(move |c| load_omitted_blob_caps(c, digests, current_cap, fallback_cap))
        .await?;
    let data_dir = state.data_dir.clone();
    tokio::task::spawn_blocking(move || {
        let mut first_err: Option<anyhow::Error> = first_db_err;
        for (b3, cap) in &targets {
            match verify_omitted_blob_with_fallback(&data_dir, b3, *cap, fallback_cap) {
                Ok(true) => return Ok(Some(b3.clone())),
                Ok(false) => {}
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(None),
        }
    })
    .await
    .map_err(|e| anyhow::anyhow!("verifying omitted replay blobs stopped: {e}"))?
}

struct OmittedProbeResult {
    ready: Option<String>,
    retry_err: Option<anyhow::Error>,
}

/// Verifies, syncs durability, and reconciles `blobs` registration metadata for omitted replay
/// digests before authorizing a rebuild. Inspects every eligible digest so one failing repair
/// records its pending obligation and preserves retry scheduling even when another independent
/// omitted digest is ready to rebuild.
async fn probe_and_reconcile_omitted_replay(
    state: &SharedState,
    feed: &str,
    omitted: &std::collections::BTreeSet<String>,
    blocked: &std::collections::BTreeSet<String>,
) -> OmittedProbeResult {
    let repairs = state.feeds.repair_tracker();
    let mut ready: Option<String> = None;
    let mut retry_err: Option<anyhow::Error> = None;
    for b3 in omitted {
        if blocked.contains(b3) || repairs.tracked_gen(feed, b3).is_some() {
            continue;
        }
        match check::reconcile_retained_blob_for_replay(state, feed, b3).await {
            Ok(check::LocalReconcileOutcome::Ready) => {
                ready.get_or_insert_with(|| b3.clone());
            }
            Ok(
                check::LocalReconcileOutcome::Unavailable
                | check::LocalReconcileOutcome::Unretained
                | check::LocalReconcileOutcome::Stale,
            ) => {}
            Ok(check::LocalReconcileOutcome::Inconclusive) => {
                retry_err.get_or_insert_with(|| {
                    anyhow::anyhow!("omitted replay blob {b3} exceeded verification cap")
                });
            }
            Err(e) => {
                retry_err.get_or_insert(e);
            }
        }
    }
    OmittedProbeResult { ready, retry_err }
}

async fn handle_omitted_probe_outcome(
    state: &SharedState,
    feed: &str,
    probe: OmittedProbeResult,
    prior_retry_needed: bool,
    context: &str,
) {
    let need_retry = prior_retry_needed || probe.retry_err.is_some();
    if let Some(e) = probe.retry_err {
        tracing::warn!(
            feed = %feed,
            error = %format!("{e:#}"),
            "cannot verify or reconcile omitted replay blobs {context}; scheduling retry"
        );
    }
    if let Some(verified) = probe.ready {
        let _ = state
            .feeds
            .wake_omitted_replay_rebuild(state, feed, &verified)
            .await;
    }
    // Arm retry AFTER `wake_omitted_replay_rebuild` returns so waking a rebuild for an
    // independent ready digest never clears the retry deadline owed by a still-failing digest.
    if need_retry {
        state
            .feeds
            .retry_omitted_replay(feed, state.clock.now() + OMITTED_REPLAY_RETRY);
    }
}

async fn retry_omitted_replay_one(state: SharedState, feed: String) {
    // Finish any pending local durability/metadata repair (e.g. after a partial identical-save
    // publication whose fsync or SQLite commit failed). If one digest fails, preserve retry
    // scheduling for it while still probing independent readable omissions so unrelated digests
    // can recover.
    let mut blocked = std::collections::BTreeSet::new();
    let mut local_retry_needed = false;
    if let Some((sgen, _)) = state.feeds.repair_tracker().tracked_for_feed(&feed) {
        let local = check::retry_local_pending_repairs(&state, &feed, sgen).await;
        local_retry_needed = local.retry_needed;
        blocked = local.blocked_digests;
    }
    let f = feed.clone();
    let omitted = match state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(store::active_omitted_replays(c, &f)?))
        .await
    {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(feed = %feed, error = %format!("{e:#}"), "cannot read omitted replay markers during retry");
            state
                .feeds
                .retry_omitted_replay(&feed, state.clock.now() + OMITTED_REPLAY_RETRY);
            return;
        }
    };
    if omitted.is_empty() {
        if local_retry_needed {
            state
                .feeds
                .retry_omitted_replay(&feed, state.clock.now() + OMITTED_REPLAY_RETRY);
        }
        return;
    }
    let probe = probe_and_reconcile_omitted_replay(&state, &feed, &omitted, &blocked).await;
    handle_omitted_probe_outcome(&state, &feed, probe, local_retry_needed, "during retry").await;
}

/// Startup recovery for feeds whose previous rebuild omitted retained source blobs that have
/// since become readable on disk (for example after a crash between blob repair and rebuild).
/// Reconciles directory durability and `blobs` metadata before authorizing replay so restart
/// cannot clear an omission over an unregistered or unsynced replacement.
async fn resume_omitted_replays(state: &SharedState) {
    let store::ActiveOmittedReplaysScan {
        feeds,
        failed: failed_feeds,
    } = match state
        .db
        .read(|c| Ok::<_, anyhow::Error>(store::feeds_with_active_omitted_replays(c)?))
        .await
    {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!(
                error = %format!("{e:#}"),
                "cannot read omitted replay markers on startup; scheduling retry"
            );
            state
                .feeds
                .retry_omitted_replay_scan(state.clock.now() + OMITTED_REPLAY_RETRY);
            return;
        }
    };
    for feed in failed_feeds {
        state
            .feeds
            .retry_omitted_replay(&feed, state.clock.now() + OMITTED_REPLAY_RETRY);
    }
    let no_blocked = std::collections::BTreeSet::new();
    for (feed, omitted) in feeds {
        let probe = probe_and_reconcile_omitted_replay(state, &feed, &omitted, &no_blocked).await;
        handle_omitted_probe_outcome(state, &feed, probe, false, "on startup").await;
    }
}

fn spawn_loop(state: SharedState) {
    tokio::spawn(crate::queues::run::<Checks>(state));
}

struct Checks;

impl crate::queues::ItemQueue for Checks {
    fn wake(state: &SharedState) -> &Notify {
        &state.feeds.claims.wake
    }
    async fn turn(state: &SharedState) -> anyhow::Result<Duration> {
        Ok(check_turn(state))
    }
}

/// One feed scheduling turn, also driven directly against a controlled clock in tests.
pub fn check_turn(state: &SharedState) -> Duration {
    let now = state.clock.now();
    let work = state.feeds.take_due(now);
    for (provider, claim_id) in work.schedule_retries {
        let s = state.clone();
        tokio::spawn(async move { s.feeds.retry_schedule_persist(&s, &provider, claim_id).await });
    }
    for feed in work.imports {
        let s = state.clone();
        tokio::spawn(async move { s.feeds.resume_import(&s, &feed, true).await });
    }
    if work.omitted_replay_scan {
        let s = state.clone();
        tokio::spawn(async move { resume_omitted_replays(&s).await });
    }
    for feed in work.omitted_replays {
        let s = state.clone();
        tokio::spawn(async move { retry_omitted_replay_one(s, feed).await });
    }
    for (provider, cause) in work.providers {
        spawn_check(state, &provider, cause);
    }
    for feed in work.manual {
        let s = state.clone();
        tokio::spawn(async move { manual::run(s, feed).await });
    }
    work.next
        .map(|n| std::time::Duration::try_from(n - state.clock.now()).unwrap_or(Duration::ZERO))
        .unwrap_or(MAX_SLEEP)
        .min(MAX_SLEEP)
}

/// Reloads the feed set after every configuration commit, then marks the generation it read as
/// seen ([`Feeds::config_seen`]).
fn spawn_config_watch(state: SharedState, mut rx: tokio::sync::watch::Receiver<u64>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                r = rx.changed() => if r.is_err() { return },
            }
            let generation = *rx.borrow_and_update();
            state.feeds.reload(&state).await;
            state.feeds.config_seen.mark(generation);
        }
    });
}

/// The hourly expiry sweep (feeds.md §2), the daily learner rebuild and the weekly `k` choice
/// (feed-scheduling.md §4–§5).
fn spawn_timers(state: SharedState) {
    let s = state.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(3600));
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        t.tick().await;
        loop {
            tokio::select! {
                _ = s.shutdown.cancelled() => return,
                _ = t.tick() => {}
            }
            sweep_expired(&s);
        }
    });
    let s = state.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(86_400));
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        t.tick().await;
        loop {
            tokio::select! {
                _ = s.shutdown.cancelled() => return,
                _ = t.tick() => {}
            }
            s.feeds.rebuild_learners(&s).await;
            check::choose_ks(&s).await;
        }
    });
}

/// Submits an expiry sweep for every free feed with an `expire_after` type. Waits for a
/// synchronised clock: the sweep closes entries by age (README §2 Clocks).
pub fn sweep_expired(state: &SharedState) {
    if !state.clock.synced() {
        tracing::debug!("the aggregate expiry sweep waits for a synchronised clock");
        return;
    }
    let feeds: Vec<String> = state
        .feeds
        .with(|i| {
            i.feeds
                .iter()
                .filter(|(_, f)| {
                    f.def.as_ref().is_some_and(|d| {
                        let p = IngestParams::of(d);
                        picket_rules::RuleType::ALL
                            .iter()
                            .any(|t| p.expire_after(*t).is_some())
                    })
                })
                .map(|(id, _)| id.clone())
                .collect()
        })
        .unwrap_or_default();
    for feed in feeds {
        if state.feeds.try_acquire(&feed) {
            state.feeds.submit(state, &feed, Work::Expire);
        }
    }
}

/// The provider runtime's check lifecycle (#45), driven step by step on a bare [`Feeds`]: no
/// timers or sleeps, each interleaving is the order of the calls.
#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use jiff::SignedDuration;
    use picket_api::DurationStr;

    const P: &str = "prov";

    fn feeds_with(min_interval_s: u64) -> Feeds {
        let f = Feeds::default();
        f.with(|i| {
            i.providers.insert(
                P.into(),
                ProviderRt {
                    def: Some(FeedProviderDef {
                        id: P.into(),
                        module: "http".into(),
                        trigger: Trigger::Dynamic {
                            min_interval: DurationStr::secs(min_interval_s),
                        },
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
        });
        f
    }

    fn rt<T>(f: &Feeds, g: impl FnOnce(&mut ProviderRt) -> T) -> T {
        f.with(|i| g(i.providers.get_mut(P).unwrap())).unwrap()
    }

    fn secs(n: i64) -> SignedDuration {
        SignedDuration::from_secs(n)
    }

    /// Claims the provider as the scheduler loop would at `now`: the causes it dispatched.
    fn tick(f: &Feeds, now: Timestamp) -> Vec<Cause> {
        f.take_due(now).providers.into_iter().map(|(_, c)| c).collect()
    }

    /// A due provider claimed by the scheduler, then checked: its check is under way.
    fn claimed(f: &Feeds, now: Timestamp) {
        rt(f, |p| {
            p.due = Some(now - secs(1));
            p.last_check = Some(now - secs(3600));
        });
        assert_eq!(tick(f, now).len(), 1, "claimed");
        assert!(f.is_checking(P));
    }

    #[test]
    fn a_retry_holds_through_completion_and_recomputation() {
        let f = feeds_with(0);
        let now = Timestamp::now();
        claimed(&f, now);
        // A full light lane (1 min), set before the check ends, as `check::run` does.
        f.retry_at(P, now + secs(60));
        assert_eq!(f.complete(P, now), None);
        assert!(!f.is_checking(P));
        // The schedule still says "due" (the check stored nothing): the retry holds anyway.
        f.recompute_due(P);
        assert!(f.next_due(P).unwrap() >= now + secs(60), "{:?}", f.next_due(P));
        assert!(tick(&f, now).is_empty(), "no rapid retry");
        assert!(tick(&f, now + secs(30)).is_empty());
        assert_eq!(tick(&f, now + secs(61)).len(), 1, "due once the retry passed");
        assert_eq!(
            rt(&f, |p| p.retry_at),
            None,
            "the check that started ended the retry"
        );
    }

    #[test]
    fn a_setup_backoff_is_in_place_before_the_provider_is_free() {
        let f = feeds_with(0);
        let now = Timestamp::now();
        claimed(&f, now);
        f.retry_at(P, now + schedule::backoff(1));
        // The scheduler runs between the two steps: still checking, nothing to claim.
        assert!(tick(&f, now).is_empty());
        f.complete(P, now);
        assert!(tick(&f, now).is_empty(), "free, but backing off");
        assert_eq!(tick(&f, now + schedule::backoff(1) + secs(1)).len(), 1);
    }

    #[test]
    fn an_edit_replaces_a_voided_checks_retry() {
        // The edit's reload arrives during the check: it replaces the retry the void leaves.
        let f = feeds_with(0);
        let now = Timestamp::now();
        claimed(&f, now);
        rt(&f, ProviderRt::edited);
        f.retry_at(P, now + secs(5));
        assert_eq!(f.complete(P, now), None);
        assert_eq!(rt(&f, |p| p.retry_at), None);
        // (`recompute_due` reads the clock: "at once" is a moment after `now`.)
        assert_eq!(
            tick(&f, now + secs(1)),
            vec![Cause::Edit],
            "the edit's check, at once"
        );
        // The reload arrives after the check ended: it replaces the retry then.
        let f = feeds_with(0);
        claimed(&f, now);
        f.retry_at(P, now + secs(5));
        f.complete(P, now);
        assert!(tick(&f, now).is_empty(), "waiting for the reload");
        rt(&f, ProviderRt::edited);
        f.recompute_due(P);
        assert_eq!(tick(&f, now + secs(1)), vec![Cause::Edit]);
    }

    #[test]
    fn a_queued_check_now_runs_once_when_completion_races_the_scheduler() {
        let f = feeds_with(120);
        let now = Timestamp::now();
        claimed(&f, now);
        // Timer ticks during the check skip it; "Check now" twice coalesces into one follow-up.
        assert!(tick(&f, now).is_empty());
        for _ in 0..2 {
            let r = f
                .with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now))
                .unwrap();
            assert_eq!(r, Err(Triggered::Queued));
        }
        // An early exit records no check: `min_interval` doesn't hold the follow-up, so the end
        // starts it in the same step; neither the scheduler nor another explicit start sees
        // the provider free with it still queued.
        assert_eq!(f.complete(P, now), Some(Cause::CheckNow));
        assert!(f.is_checking(P), "the follow-up is under way");
        assert_eq!(rt(&f, |p| p.queued), None, "consumed");
        assert!(tick(&f, now).is_empty(), "the scheduler can't claim it again");
        let r = f
            .with(|i| start_decision(f.registry(), i, P, Cause::Sqs, now))
            .unwrap();
        assert_eq!(r, Err(Triggered::Queued), "at most one check at a time");
        // That follow-up ends with nothing queued but the nudge: one more check, no more.
        assert_eq!(f.complete(P, now), None);
        assert_eq!(tick(&f, now + secs(1)), vec![Cause::Sqs]);
        // This one records its check: nothing more is due within `min_interval`.
        rt(&f, |p| p.last_check = Some(now + secs(1)));
        f.complete(P, now + secs(1));
        assert!(tick(&f, now + secs(2)).is_empty());
    }

    #[test]
    fn a_queued_check_now_within_min_interval_is_scheduled_once() {
        let f = feeds_with(120);
        let now = Timestamp::now();
        claimed(&f, now);
        let _ = f.with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now));
        // The check recorded its time: the follow-up waits for `min_interval`.
        rt(&f, |p| p.last_check = Some(now));
        assert_eq!(f.complete(P, now), None);
        assert!(!f.is_checking(P));
        assert!(tick(&f, now + secs(60)).is_empty());
        assert_eq!(tick(&f, now + secs(121)), vec![Cause::CheckNow]);
        f.complete(P, now + secs(121));
        assert!(tick(&f, now + secs(121)).is_empty(), "once");
    }

    /// Issue #65: a weekly choice finished after its feed's learner was dropped (a new model
    /// epoch) doesn't bring the learner back.
    #[test]
    fn a_late_choice_does_not_recreate_a_dropped_learner() {
        let f = Feeds::default();
        f.learners.lock().unwrap().insert("a".into(), Learner::default());
        assert_eq!(
            f.with_existing_learner("a", |l| {
                l.k = 3.0;
            }),
            Some(())
        );
        assert_eq!(f.learner("a").map(|l| l.k), Some(3.0));
        f.drop_learner("a");
        assert_eq!(
            f.with_existing_learner("a", |l| {
                l.k = 4.0;
            }),
            None
        );
        assert!(f.learner("a").is_none());
    }

    /// Issue #65: a restart keeps each stored pause still running whole, however long past an
    /// hour, drops an ended one and holds a far one to the longest cooldown honoured.
    #[test]
    fn a_restart_keeps_a_pause_whole() {
        let f = Feeds::default();
        let now = Timestamp::now();
        let max = crate::modules::download::dates::MAX_COOLDOWN;
        f.restore_pauses(
            vec![
                ("http:https://a.example".into(), now + secs(3 * 3600)),
                ("github".into(), now - secs(5)),
                ("http:https://b.example".into(), now + secs(90 * 86_400)),
            ],
            now,
        );
        assert_eq!(
            f.paused_until("http:https://a.example"),
            Some(now + secs(3 * 3600))
        );
        assert_eq!(f.paused_until("github"), None);
        assert_eq!(f.paused_until("http:https://b.example"), Some(now + max));
    }

    #[test]
    fn a_live_cooldown_is_bounded_by_the_feed_clock() {
        let now = Timestamp::now() + secs(30 * 86_400);
        let time = crate::clock::ManualTime::starting_at(now);
        let f = Feeds {
            clock: Arc::new(crate::clock::Clock::with_time(Some(time.clone()))),
            ..Feeds::default()
        };
        f.set_pause("scope", Timestamp::MAX);
        assert_eq!(
            f.paused_until("scope"),
            Some(now + crate::modules::download::dates::MAX_COOLDOWN)
        );
        time.advance(Duration::from_secs(8 * 86_400));
        assert_eq!(f.paused_until("scope"), None);
    }

    /// Issue #65: a pause holds the providers of its scope (an `http` provider's origin), scheduled
    /// checks and "Check now" alike, past an hour; one on another origin goes ahead.
    #[test]
    fn a_pause_holds_its_scope_only() {
        let f = feeds_with(0);
        rt(&f, |p| {
            if let Some(d) = p.def.as_mut() {
                d.config = serde_json::json!({"url": "https://lists.example/a.txt"});
            }
        });
        let now = Timestamp::now();
        f.set_pause("http:https://other.example", now + secs(3600));
        rt(&f, |p| p.due = Some(now - secs(1)));
        assert_eq!(tick(&f, now).len(), 1, "another origin's pause holds nothing");
        assert_eq!(f.complete(P, now), None);

        let until = now + secs(3 * 3600);
        f.set_pause("http:https://lists.example", until);
        rt(&f, |p| {
            p.due = Some(now - secs(1));
            p.last_check = Some(now - secs(7200));
        });
        assert!(tick(&f, now).is_empty(), "its own origin's pause holds it");
        assert!(tick(&f, now + secs(3600 + 60)).is_empty(), "past an hour too");
        assert_eq!(f.next_due(P), Some(until), "the status says when it really runs");
        assert_eq!(
            f.with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now))
                .unwrap(),
            Err(Triggered::Scheduled(until)),
            "Check now waits too"
        );
        assert_eq!(tick(&f, until + secs(1)), vec![Cause::CheckNow]);
    }

    /// An explicit cause doesn't wait for a retry, even when `min_interval` or a rate-limit pause
    /// schedules it: a recompute before then keeps the time it reported.
    #[test]
    fn a_scheduled_check_now_drops_the_retry() {
        let now = Timestamp::now();
        for paused in [false, true] {
            let f = feeds_with(if paused { 0 } else { 600 });
            claimed(&f, now - secs(500));
            f.retry_at(P, now + secs(960));
            rt(&f, |p| p.last_check = Some(now - secs(500)));
            f.complete(P, now);
            if paused {
                f.set_pause("http", now + secs(100));
            }
            let r = f
                .with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now))
                .unwrap();
            assert_eq!(r, Err(Triggered::Scheduled(now + secs(100))), "paused: {paused}");
            f.recompute_due(P);
            assert_eq!(
                tick(&f, now + secs(101)),
                vec![Cause::CheckNow],
                "paused: {paused}"
            );
        }
    }

    #[test]
    fn a_queued_check_now_waits_for_a_module_pause() {
        let f = feeds_with(0);
        let now = Timestamp::now();
        claimed(&f, now);
        f.set_pause("http", now + secs(300));
        let _ = f.with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now));
        assert_eq!(f.complete(P, now), None, "paused: not started");
        assert!(tick(&f, now + secs(299)).is_empty());
        assert_eq!(tick(&f, now + secs(301)), vec![Cause::CheckNow]);
    }

    #[test]
    fn a_provider_deleted_during_its_check_leaves_when_the_check_ends() {
        let f = feeds_with(0);
        let now = Timestamp::now();
        claimed(&f, now);
        // `reload` keeps a deleted provider while it checks, without its definition.
        rt(&f, |p| {
            p.def = None;
            p.due = None;
        });
        let _ = f.with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now));
        assert_eq!(f.complete(P, now), None);
        assert!(!f.with(|i| i.providers.contains_key(P)).unwrap(), "retired");
        // Created again with the same id during the check: the new provider stays, and its
        // first check is the next.
        let f = feeds_with(0);
        claimed(&f, now);
        let def = rt(&f, |p| p.def.take());
        rt(&f, |p| {
            p.def = def;
            p.cause = Some(Cause::First);
            p.first = true;
        });
        assert_eq!(f.complete(P, now), None);
        assert!(f.with(|i| i.providers.contains_key(P)).unwrap(), "kept");
        assert_eq!(tick(&f, now + secs(1)), vec![Cause::First]);
        // As `reload` leaves a provider created again during a check: the old check, recording
        // its end, clears the cause, so the first check comes from the queue.
        let f = feeds_with(0);
        claimed(&f, now);
        rt(&f, |p| {
            p.cause = Some(Cause::First);
            p.first = true;
            p.edited_during = true;
            p.queued = Some(Cause::merge(p.queued, Cause::First));
        });
        let used = rt(&f, |p| p.def.as_ref().unwrap().trigger.clone());
        let source = rt(&f, |p| p.generations.source);
        f.provider_checked(P, now, &used, source);
        let _ = f.complete(P, now);
        assert_eq!(
            tick(&f, now + secs(1)),
            vec![Cause::First],
            "the new provider's first check"
        );
    }

    /// A check task that panics or is cancelled frees its provider, but only once its
    /// light-lane job has ended.
    #[tokio::test]
    async fn a_cancelled_or_panicking_check_frees_the_provider_after_its_download() {
        for panics in [false, true] {
            let f = Arc::new(feeds_with(0));
            let now = Timestamp::now();
            claimed(&f, now);
            let (lane_gate, lane_wait) = tokio::sync::oneshot::channel::<()>();
            let lane = tokio::spawn(async move {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = lane_wait.await;
            });
            let (in_lane, mut reached) = tokio::sync::mpsc::channel::<()>(1);
            let f2 = Arc::clone(&f);
            let task = tokio::spawn(async move {
                let f3 = Arc::clone(&f2);
                let mut release = check::Release::new(move || {
                    f3.complete(P, Timestamp::now());
                });
                release.lane(lane);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = in_lane.send(()).await;
                if panics {
                    panic!("injected fault outside the light worker");
                }
                std::future::pending::<()>().await;
                release.now();
            });
            reached.recv().await.unwrap();
            if !panics {
                task.abort();
            }
            assert!(task.await.is_err());
            tokio::task::yield_now().await;
            assert!(
                f.is_checking(P),
                "the download still runs: not freed (panics {panics})"
            );
            assert!(tick(&f, now).is_empty());
            lane_gate.send(()).unwrap();
            for _ in 0..100 {
                if !f.is_checking(P) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(
                !f.is_checking(P),
                "freed once the download ended (panics {panics})"
            );
            rt(&f, |p| p.due = Some(now - secs(1)));
            assert_eq!(tick(&f, now).len(), 1, "a later check starts without a restart");
        }
        // Without a running download, the provider is freed at once.
        let f = Arc::new(feeds_with(0));
        let now = Timestamp::now();
        claimed(&f, now);
        let f2 = Arc::clone(&f);
        drop(check::Release::new(move || {
            f2.complete(P, Timestamp::now());
        }));
        assert!(!f.is_checking(P));
    }

    #[test]
    fn different_providers_check_at_once() {
        let f = feeds_with(0);
        let now = Timestamp::now();
        f.with(|i| {
            let mut q = i.providers.get(P).unwrap().clone();
            q.def.as_mut().unwrap().id = "other".into();
            i.providers.insert("other".into(), q);
            for p in i.providers.values_mut() {
                p.due = Some(now - secs(1));
            }
        });
        assert_eq!(tick(&f, now).len(), 2);
    }

    #[test]
    fn stale_schedule_retry_failure_never_resurrects_or_overwrites_newer_state() {
        let f = feeds_with(0);
        let t_old = Timestamp::now() + secs(3600);
        let t_new = Timestamp::now() + secs(60);
        let pn = |next: Option<Timestamp>, due_cause: Option<&'static str>| ProviderNextRetry {
            next: Some(next),
            due_cause,
            source_gen: Some(1),
            list_gen: Some(1),
        };

        let claim = |f: &Feeds| -> (u64, u64) {
            f.with(|i| {
                let claim_id = next_nonzero_u64(&mut i.next_retry_claim);
                let r = i.providers.get_mut(P).unwrap().schedule_retry.as_mut().unwrap();
                r.persisting_claim = Some(claim_id);
                (r.generation, claim_id)
            })
            .unwrap()
        };

        // Case 1: in-flight retry fails after a newer `finish_feeds` succeeded and cleared retry.
        f.record_schedule_persist_failure(P, Some(pn(Some(t_old), None)), false);
        let (old_gen, old_claim) = claim(&f);
        f.clear_provider_next_retry(P);
        assert!(!f.schedule_retry_pending(P));
        assert!(!f.schedule_retry_current(P, old_gen));
        f.rearm_schedule_persist_retry(P, old_gen, old_claim);
        assert!(
            !f.schedule_retry_pending(P),
            "stale retry failure must not resurrect a cleared schedule_retry"
        );

        // Case 2: in-flight retry fails after a newer `finish_feeds` failed with a newer timestamp.
        f.record_schedule_persist_failure(P, Some(pn(Some(t_old), None)), false);
        let (old_gen, old_claim) = claim(&f);
        let g2 = f.schedule_gen(P);
        f.record_schedule_persist_failure(P, Some(pn(Some(t_new), Some("edit"))), false);
        assert!(!f.schedule_retry_current(P, old_gen));
        f.rearm_schedule_persist_retry(P, old_gen, old_claim);
        let (persisting_claim, provider_next, attempts_after_rearm) = rt(&f, |p| {
            let r = p.schedule_retry.as_ref().unwrap();
            (r.persisting_claim, r.provider_next, r.attempts)
        });
        assert_eq!(
            persisting_claim, None,
            "finishing stale retry releases its persisting claim"
        );
        assert_eq!(
            provider_next,
            Some(pn(Some(t_new), Some("edit"))),
            "stale retry failure must preserve newer provider_next"
        );

        // Case 3: a failed retry attempt that already re-armed on the writer thread cannot later
        // clear or double-bump a newer attempt that reclaimed the *same* generation.
        let (same_gen, claim_a) = claim(&f);
        f.rearm_schedule_persist_retry(P, same_gen, claim_a);
        let attempts_after_a = rt(&f, |p| p.schedule_retry.as_ref().unwrap().attempts);
        assert_eq!(attempts_after_a, attempts_after_rearm + 1);
        let (same_gen_b, claim_b) = claim(&f);
        assert_eq!(same_gen_b, same_gen);
        assert_ne!(claim_b, claim_a);
        f.rearm_schedule_persist_retry(P, same_gen, claim_a);
        let (persisting_claim, attempts_after_stale_fallback) = rt(&f, |p| {
            let r = p.schedule_retry.as_ref().unwrap();
            (r.persisting_claim, r.attempts)
        });
        assert_eq!(
            persisting_claim,
            Some(claim_b),
            "stale attempt fallback must not clear a newer attempt's claim for the same generation"
        );
        assert_eq!(attempts_after_stale_fallback, attempts_after_a);

        // Case 4: failure registration from a superseded generation is ignored.
        f.clear_provider_next_retry(P);
        assert!(!f.schedule_retry_pending(P));
        f.record_schedule_persist_failure_if(P, g2, Some(pn(Some(t_old), None)), false);
        assert!(
            !f.schedule_retry_pending(P),
            "superseded failure registration must be ignored once schedule_gen advanced"
        );

        // Case 5: removing an idle provider and recreating it with the same ID mints strictly
        // newer generations so an older retry task can never match the recreated provider.
        f.record_schedule_persist_failure(P, Some(pn(Some(t_old), None)), false);
        let (pre_remove_gen, _) = claim(&f);
        let saved_def = rt(&f, |p| p.def.clone().unwrap());
        f.with(|i| {
            i.providers.remove(P);
            let p = i.providers.entry(P.into()).or_default();
            p.def = Some(saved_def);
            p.schedule_gen = next_nonzero_u64(&mut i.next_schedule_gen);
        });
        f.record_schedule_persist_failure(P, Some(pn(Some(t_new), None)), false);
        assert!(
            !f.schedule_retry_current(P, pre_remove_gen),
            "recreated provider must not reuse a pre-removal retry generation"
        );
        assert!(f.schedule_gen(P) > pre_remove_gen);
    }

    #[test]
    fn load_omitted_blob_caps_falls_back_on_negative_size_and_clamps_large_size() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let c = crate::db::open_connection(&opts, 1024).unwrap();
        let ts = "2026-11-24T12:00:00.000000Z";
        let neg_b3 = picket_api::ids::object_id(b"neg-size");
        let valid_large_b3 = picket_api::ids::object_id(b"valid-large");
        let huge_b3 = picket_api::ids::object_id(b"huge-corrupt");
        let missing_b3 = picket_api::ids::object_id(b"missing-row");
        let three_hundred_mib: i64 = 300 * 1024 * 1024;
        c.execute(
            "INSERT INTO blobs(blake3, kind, size, created_at, refcount) VALUES (?1, 'download', -42, ?2, 1)",
            rusqlite::params![neg_b3, ts],
        )
        .unwrap();
        c.execute(
            "INSERT INTO blobs(blake3, kind, size, created_at, refcount) VALUES (?1, 'download', ?2, ?3, 1)",
            rusqlite::params![valid_large_b3, three_hundred_mib, ts],
        )
        .unwrap();
        c.execute(
            "INSERT INTO blobs(blake3, kind, size, created_at, refcount) VALUES (?1, 'download', ?2, ?3, 1)",
            rusqlite::params![huge_b3, i64::MAX, ts],
        )
        .unwrap();

        let current_cap = 1024 * 1024;
        let fallback_cap = HISTORICAL_REPLAY_FALLBACK_BYTES;
        let (caps, err) = load_omitted_blob_caps(
            &c,
            vec![
                neg_b3.clone(),
                valid_large_b3.clone(),
                huge_b3.clone(),
                missing_b3.clone(),
            ],
            current_cap,
            fallback_cap,
        )
        .unwrap();
        assert!(
            err.is_none(),
            "negative blobs.size must not produce an error: {err:?}"
        );
        assert_eq!(
            caps,
            vec![
                (neg_b3, fallback_cap),
                (valid_large_b3, three_hundred_mib as u64),
                (huge_b3, HISTORICAL_MAX_BLOB_BYTES),
                (missing_b3, fallback_cap),
            ]
        );
    }
}
