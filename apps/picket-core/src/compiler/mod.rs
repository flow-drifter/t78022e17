//! The bundle compiler (bundles.md §1–§7, core.md §1 `compiler`): incremental builds from the
//! feeds' entries, full shard builds, deltas, compaction, hot/cold tiering, guardrails and
//! compile-time warnings, versions and their publication to edges.
//!
//! | Module | Job |
//! |---|---|
//! | this one | the runtime: build requests, one build per bundle at a time, start-time re-derivation, triggers (feed runs, definition changes, timers), failures, retirement |
//! | [`spec`] | what a build compiles: members, definition hash, snapshot runs |
//! | [`source`] | reading rules from the entry source at a snapshot, in bundle order |
//! | [`keyset`] | the head's compiled keys and a build's work on them, behind the key-set traits |
//! | [`compile`] | rules → key values, patterns, IP runs; bundle-wide rewrite orders and entities |
//! | [`build`] | the build job: collect, expand, key pass |
//! | [`ipfold`] | the IP pass in bounded steps: staged rules, a resumable fold, changed shards' runs |
//! | [`assemble`] | IP shards, patterns, shard plans, bases, deltas, segments, `overrides.bin`, head |
//! | [`side_index`] | the allow and answer items a head's `overrides.bin` and `answers_digest` come from |
//! | [`commit`] | the one transaction that publishes a version |
//! | [`tier`] | hot/cold placement, ranking, re-rank, promotions |
//! | [`guard`] | guardrail alerts (`broad_block`, `broad_allow`, `bundle_guardrail`) |
//! | [`warn`] | compile-time warnings from warn and allow bundles (bundles.md §3) |
//! | [`budget`] | per-edge heads within `bundle_budget_mib`, the overlays on each edge (bundles.md §2 Budget, §5) |
//! | [`retention`] | versions and their blobs, kept while pinned, current or in use (storage.md §4) |
//! | [`api`] | the UI API routes for bundles |
//!
//! **Triggers** (bundles.md §2): a member feed's run (the feeds' dirty set, debounced 10 s,
//! [`crate::feeds::dirty`]), a definition change (the configuration watch), the daily compaction
//! and re-rank timers, a build that pushed the hot part past `hot_max_mib`, the UI's "Build now".
//! At start every bundle whose last build recorded an older run for a member feed than that
//! feed's newest run that changed entries, or another definition hash, builds again.
//!
//! **One build per bundle at a time:** requests for a bundle whose build is running are merged
//! and run when it ends ([`RunGuard`]). Builds of different bundles may interleave step by step in
//! the heavy lane; each has its own work rows.
//!
//! **Failures** keep the previous version (nothing is published), raise `bundle_build_failed`
//! (resolved by the next good build), and retry after [`RETRY_AFTER`].
//!
//! **Signals** (tests and anything else that waits on the compiler, #158):
//! - [`Compiler::events`] reports how each build ended ([`BuildEvent`]), after its result is in
//!   core.db.
//! - [`Compiler::activity`] changes whenever a request, a build's start or end, a retry or a
//!   configuration change it has caught up with changes what [`Compiler::idle`] or
//!   [`Compiler::config_seen`] say.
//!
//! The retry deadlines, the sweep and the times a build or failure records come from
//! [`crate::clock::Clock`], so a test on a manual clock drives a retry without waiting.
//!
//! **What it reaches** (#18). Builds, tiering dry runs and warning checks take a [`BuildCx`], not
//! core's state: `core.db`, the key sets and feed stores they read and write, the configuration,
//! the clock, the alerts, the heavy lane they run on, retention's account of their working sets,
//! and the query-log partitions dry runs replay. The rest of core is reached only through the
//! [`publication`] boundary: a commit's or a retirement's effects, and a verdict set's
//! compaction, go out through [`publication::Publication`], and what edges are served is read
//! through [`publication::Served`]. [`start`] is the one place that takes core's state: it
//! assembles the context and registers the compiler with the feeds, the key sets and retention.

pub mod api;
pub mod assemble;
pub mod budget;
pub mod build;
pub mod commit;
pub mod compile;
pub mod guard;
pub mod ipfold;
pub mod keyset;
pub mod publication;
pub mod retention;
pub mod side_index;
pub mod source;
pub mod spec;
pub mod store;
pub mod tier;
pub mod warn;

use rusqlite::OptionalExtension;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;

use crate::alerts::{Changes, RaiseSpec, Severity};
use crate::scheduler::{Priority, Submitted};
use crate::state::{AppState, SharedState};
pub use build::Request;

/// The heavy-lane job kind of a bundle build (coalesced per bundle).
pub const JOB_KIND: &str = "bundle_build";
/// A failed build is retried after this long.
pub const RETRY_AFTER: Duration = Duration::from_secs(300);
/// How often pending requests, retries and refused submissions are re-checked.
const SWEEP_EVERY: Duration = Duration::from_secs(30);
/// The compaction backstop and the re-rank run this often (bundles.md §2, §5).
const DAILY: Duration = Duration::from_secs(86_400);

/// Maintenance work carried across a bundle's retry backoff without losing ownership boundaries.
#[derive(Clone, Debug, Default)]
pub(crate) struct RetryWork {
    /// Maintenance work known to belong to one specific bundle incarnation (`compact`, `rerank`).
    pub(crate) owned: Option<(i64, Request)>,
    /// Maintenance work from an early setup read failure before `bundles.incarnation` could be
    /// read (`compact`, `rerank`, `force`); applied only when the live incarnation already has
    /// committed state so it never contaminates a freshly recreated replacement.
    pub(crate) unidentified: Option<Request>,
}

impl RetryWork {
    pub(crate) fn is_empty(&self) -> bool {
        self.owned.is_none() && self.unidentified.is_none()
    }

    pub(crate) fn merge_owned(&mut self, inc: i64, req: Request) {
        if req.compact.is_empty() && !req.rerank && !req.force {
            return;
        }
        match &mut self.owned {
            Some((cur_inc, cur_req)) if *cur_inc == inc => cur_req.merge(req),
            slot => *slot = Some((inc, req)),
        }
    }

    pub(crate) fn merge_unidentified(&mut self, req: Request) {
        if req.compact.is_empty() && !req.rerank && !req.force {
            return;
        }
        match &mut self.unidentified {
            Some(cur_req) => cur_req.merge(req),
            slot => *slot = Some(req),
        }
    }

    pub(crate) fn merge_from(&mut self, other: RetryWork) {
        if let Some((inc, req)) = other.owned {
            self.merge_owned(inc, req);
        }
        if let Some(req) = other.unidentified {
            self.merge_unidentified(req);
        }
    }
}

#[derive(Default)]
struct Inner {
    running: HashSet<String>,
    queued: HashSet<String>,
    requests: HashMap<String, Request>,
    priorities: HashMap<String, Priority>,
    /// Monotonic counter incremented on every [`Compiler::schedule_retry_work`] call so post-commit
    /// retirement cleanup never drops unowned retries created after the retirement committed.
    retry_gen: u64,
    /// `(owning_incarnation, retry_seq, due_at)`: deadlines stay scoped to the incarnation that
    /// failed and the generation at which they were scheduled.
    retry_at: HashMap<String, (Option<i64>, u64, tokio::time::Instant)>,
    /// `(unidentified_seq, work)`: carried retry maintenance work together with the latest
    /// generation at which `unidentified` work was recorded.
    retry_work: HashMap<String, (u64, RetryWork)>,
}

/// How a build ended, as [`Compiler::events`] reports it. Sent once its result is in core.db and
/// what it sets off directly (browser lists, warnings, follow-up requests) has run. It is sent
/// before the build's "building" mark is cleared, so [`Compiler::busy`] may still be true.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildEvent {
    /// A version was committed: `head` is the bundle's head (`None`: no edge bundle), and
    /// `published` says whether it is a new one.
    Built {
        bundle: String,
        head: Option<String>,
        published: bool,
    },
    /// The build failed; the previous version stays and a retry is scheduled.
    Failed { bundle: String, error: String },
    /// The bundle was deleted and its compiled state retired.
    Retired { bundle: String },
    /// The build found nothing to do (its feeds' runs, definition and state are those of its
    /// last version, and nothing forced it): no version was committed.
    UpToDate { bundle: String },
}

impl BuildEvent {
    pub fn bundle(&self) -> &str {
        match self {
            Self::Built { bundle, .. }
            | Self::Failed { bundle, .. }
            | Self::Retired { bundle }
            | Self::UpToDate { bundle } => bundle,
        }
    }
}

/// The compiler's signals ([`Compiler::events`], [`Compiler::activity`]).
struct Signals {
    events: tokio::sync::broadcast::Sender<BuildEvent>,
    activity: tokio::sync::watch::Sender<u64>,
    /// The configuration generation the compiler has derived its builds from.
    config_seen: std::sync::atomic::AtomicU64,
}

impl Default for Signals {
    fn default() -> Self {
        Self {
            events: tokio::sync::broadcast::Sender::new(256),
            activity: tokio::sync::watch::Sender::new(0),
            config_seen: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

/// A snapshot of the compiler's bookkeeping, for a test's failure message.
#[derive(Clone, Debug, Default)]
pub struct Pending {
    pub running: Vec<String>,
    pub queued: Vec<String>,
    pub requested: Vec<String>,
    /// Failed bundles and when their retry is due ([`crate::clock::Clock::instant`]).
    pub retrying: Vec<(String, tokio::time::Instant)>,
}

/// What the compiler reaches (#18): its builds, its tiering dry runs and its warnings take this,
/// not core's state. Its fields are the crate's: a context only comes from [`BuildCx::of`], so the
/// lock it holds is always that of the core whose databases and directory it writes. Assembled at start ([`BuildCx::of`]); what a commit sets off outside the
/// compiler goes through its [`publication::Publication`], and the edges are read only through
/// [`publication::Served`].
#[derive(Clone)]
pub struct BuildCx {
    pub(crate) db: crate::db::Db,
    pub(crate) compiler: Arc<Compiler>,
    /// The bundles' key sets.
    pub(crate) keys: keyset::Keys,
    /// The feed stores builds read.
    pub(crate) entries: crate::entries::Entries,
    pub(crate) config: crate::config::ConfigStore,
    pub(crate) clock: Arc<crate::clock::Clock>,
    pub(crate) alerts: crate::alerts::Alerts,
    /// Where blob and staging files are.
    pub(crate) data_dir: std::path::PathBuf,
    /// Where builds, dry runs and warning checks run.
    pub(crate) heavy: crate::scheduler::HeavyLane,
    /// Builds' working sets count toward the free space kept ([`crate::retention`]).
    pub(crate) retention: crate::retention::Retention,
    /// What edges are served now (overlay budgets).
    pub(crate) served: Arc<dyn publication::Served>,
    /// The query-log partitions a tiering dry run replays.
    pub(crate) logs: crate::logs::LogStore,
    /// The data directory's lock: held while anything that may still write holds the context
    /// (a build stepped by hand, a failure's write queued behind others).
    pub(crate) lock: Arc<crate::instance::DataDirLock>,
}

impl BuildCx {
    /// Core's own.
    pub fn of(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            compiler: Arc::clone(&state.compiler),
            keys: state.keys.clone(),
            entries: state.entries.clone(),
            config: state.config.clone(),
            clock: Arc::clone(&state.clock),
            alerts: state.alerts.clone(),
            data_dir: state.data_dir.clone(),
            heavy: state.scheduler.heavy.clone(),
            retention: state.retention.clone(),
            served: Arc::clone(&state.edges.publisher) as Arc<dyn publication::Served>,
            logs: state.logs.writer().store().clone(),
            lock: Arc::clone(&state.dir_lock),
        }
    }

    /// The current settings snapshot.
    pub fn settings(&self) -> Arc<crate::settings::Settings> {
        self.config.settings()
    }
}

/// The compiler runtime, one per running core.
#[derive(Default)]
pub struct Compiler {
    inner: Mutex<Inner>,
    /// What publishes a committed build ([`publication`]), set at start.
    publication: std::sync::RwLock<Option<Arc<dyn publication::Publication>>>,
    /// A fixed `issued_at` / `created_at` (tests of byte-identical output).
    fixed_time: Mutex<Option<String>>,
    /// Rows per step of urlfilter's exact filing, when not the default (tests of paging).
    order_rows: Mutex<Option<usize>>,
    /// Rows (or work) per step of the IP pass, the re-rank, the bundle-wide inputs and the
    /// pattern admission, when not the defaults (tests: many steps on a small bundle).
    step_rows: Mutex<Option<usize>>,
    /// Cap on `Phase::Keys`'s ancestor cache, when not the default (tests of cache clear parity).
    ancestor_cache_cap: Mutex<Option<usize>>,
    /// The last `safety_check_against` / profile pairing digest seen ([`warn::pairing_digest`]).
    pairing: Mutex<Option<String>>,
    /// Per bundle: the digest of its pattern rules and the reference's admission of them, so a
    /// build whose patterns didn't change skips building every regex to cost it.
    admissions: Mutex<HashMap<String, (String, picket_rules::matcher::PatternAdmission)>>,
    /// Tiering dry runs aren't submitted (tests watching a split held for its dry run).
    dry_runs_paused: std::sync::atomic::AtomicBool,
    /// Per bundle, the lock one tiering dry-run step holds ([`tier::DryRunJob`]).
    dry_run_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Awaited inside the next build's commit, right before its write (tests: a bundle deleted
    /// after the build's step read it).
    commit_pause: Mutex<Option<futures_util::future::BoxFuture<'static, ()>>>,
    /// Awaited by the next [`tier::submit_dry_runs`] right before it registers a due proposal
    /// (tests: a pause set while it is suspended there).
    dry_run_register_pause: Mutex<Option<futures_util::future::BoxFuture<'static, ()>>>,
    /// Awaited inside the next [`tier::dry_run_step`] right before persisting progress/completion
    /// (tests: a bundle deleted and recreated while an earlier incarnation's dry run is in flight).
    #[cfg(feature = "testkit")]
    dry_run_store_pause: Mutex<Option<futures_util::future::BoxFuture<'static, ()>>>,
    /// Per bundle, an error its next build fails with right after it starts (tests).
    inject_failure: Mutex<HashMap<String, String>>,
    /// Per bundle, an error its next `fail_attempt` DB write fails with (tests: transient
    /// failure-persistence error).
    #[cfg(feature = "testkit")]
    inject_failure_persist: Mutex<HashMap<String, String>>,
    /// Per bundle, a panic message its next build panics with right after setup snapshots state
    /// (tests: panic recovery and durable outcome recording).
    #[cfg(feature = "testkit")]
    inject_panic: Mutex<HashMap<String, String>>,
    /// Per bundle, an error its next initial setup DB read fails with before identifying the
    /// bundle's incarnation (tests: unidentified setup failure must retry without writing against
    /// an unknown owner).
    #[cfg(feature = "testkit")]
    inject_setup_read_failure: Mutex<HashMap<String, String>>,
    /// Per bundle, an error its next `record_up_to_date` DB write fails with (tests: retry without
    /// falsely announcing `UpToDate`).
    #[cfg(feature = "testkit")]
    inject_up_to_date_write_failure: Mutex<HashMap<String, String>>,
    /// Awaited inside the next [`retire_inner`] right before its DB write (tests: hold retirement
    /// deterministically across status reads or replacement failures).
    #[cfg(feature = "testkit")]
    retire_pause: Mutex<Option<futures_util::future::BoxFuture<'static, ()>>>,
    /// Awaited inside the next [`retire_inner`] right after its DB write commits and before
    /// `clear_retired` runs (tests: retirement committing while a bundle is absent and resuming
    /// after a replacement schedules a retry).
    #[cfg(feature = "testkit")]
    retire_after_commit_pause: Mutex<Option<futures_util::future::BoxFuture<'static, ()>>>,
    /// Configuration-watch build dispatch is paused while retirements still run (tests: observe
    /// manual-clock retry timers without config-watch queueing a separate build).
    #[cfg(feature = "testkit")]
    config_watch_builds_paused: std::sync::atomic::AtomicBool,
    /// One-shot blocking barrier run inside `bundle_status` / `statuses` right after reading
    /// `bundles.incarnation` and before reading `bundle_builds` (tests: proves single SQLite read
    /// snapshot prevents tearing across a concurrent delete that seals an unowned row).
    #[cfg(feature = "testkit")]
    status_read_pause: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// One-shot signal fired by `compiler::api::build_now` once its detached acceptance task has
    /// entered and is queueing `accept_build_request` on the SQLite writer (tests).
    #[cfg(feature = "testkit")]
    build_accept_queued: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    signals: Signals,
}

impl Compiler {
    /// Makes the next build of `bundle` fail with `error` right after it starts, as a build
    /// whose step returned that error would (tests: a controlled failure). Compiled only with
    /// the `testkit` feature, which the integration tests turn on: the shipped binary can't
    /// inject a failure.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn fail_next_build(&self, bundle: &str, error: &str) {
        self.inject_failure
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(bundle.to_string(), error.to_string());
    }

    /// Makes the next `fail_attempt` DB persistence for `bundle` return a transient error (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn fail_next_failure_persist(&self, bundle: &str, error: &str) {
        self.inject_failure_persist
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(bundle.to_string(), error.to_string());
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn take_injected_failure_persist(&self, bundle: &str) -> Option<String> {
        self.inject_failure_persist
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(bundle)
    }

    /// Makes the next build of `bundle` panic with `msg` right after snapshotting its durable
    /// request watermark (tests: panic recovery).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn panic_next_build(&self, bundle: &str, msg: &str) {
        self.inject_panic
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(bundle.to_string(), msg.to_string());
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn take_injected_panic(&self, bundle: &str) -> Option<String> {
        self.inject_panic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(bundle)
    }

    /// Makes the next initial `setup()` DB read for `bundle` fail before reading
    /// `bundles.incarnation` (tests: unidentified setup failure retry without owner attribution).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn fail_next_setup_read(&self, bundle: &str, error: &str) {
        self.inject_setup_read_failure
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(bundle.to_string(), error.to_string());
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn take_injected_setup_read_failure(&self, bundle: &str) -> Option<String> {
        self.inject_setup_read_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(bundle)
    }

    /// Makes the next `record_up_to_date` DB write for `bundle` fail with `error` (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn fail_next_up_to_date_write(&self, bundle: &str, error: &str) {
        self.inject_up_to_date_write_failure
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(bundle.to_string(), error.to_string());
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn take_injected_up_to_date_write_failure(&self, bundle: &str) -> Option<String> {
        self.inject_up_to_date_write_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(bundle)
    }

    /// Awaits `pause` once inside the next [`retire_inner`] right before its DB write (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn pause_next_retire(&self, pause: futures_util::future::BoxFuture<'static, ()>) {
        *self.retire_pause.lock().unwrap_or_else(|p| p.into_inner()) = Some(pause);
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn take_retire_pause(&self) -> Option<futures_util::future::BoxFuture<'static, ()>> {
        self.retire_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Awaits `pause` once inside the next [`retire_inner`] after its DB write commits and before
    /// `clear_retired` runs (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn pause_next_retire_after_commit(&self, pause: futures_util::future::BoxFuture<'static, ()>) {
        *self
            .retire_after_commit_pause
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(pause);
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn take_retire_after_commit_pause(
        &self,
    ) -> Option<futures_util::future::BoxFuture<'static, ()>> {
        self.retire_after_commit_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Holds configuration-watch build requests while still allowing retirements to run (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_config_watch_builds_paused(&self, paused: bool) {
        self.config_watch_builds_paused
            .store(paused, std::sync::atomic::Ordering::Release);
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn config_watch_builds_paused(&self) -> bool {
        self.config_watch_builds_paused
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Runs `pause` once inside the next `bundle_status` or `statuses` SQLite read snapshot right
    /// after reading `bundles.incarnation` and before reading `bundle_builds` (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn pause_next_status_read<F: FnOnce() + Send + 'static>(&self, pause: F) {
        *self.status_read_pause.lock().unwrap_or_else(|p| p.into_inner()) = Some(Box::new(pause));
    }

    /// Registers a one-shot notification fired when the next `POST /bundles/{id}/build` detached
    /// task has started and is queueing durable acceptance on the SQLite writer (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn notify_next_build_accept_queued(&self, tx: tokio::sync::oneshot::Sender<()>) {
        *self.build_accept_queued.lock().unwrap_or_else(|p| p.into_inner()) = Some(tx);
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn signal_build_accept_queued(&self) {
        if let Some(tx) = self
            .build_accept_queued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            tx.send(()).ok();
        }
    }

    /// Awaits `pause` once inside the next `tier::dry_run_step` right before persisting dry-run
    /// progress or completion (tests: late dry-run completion across delete/recreate).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn pause_next_dry_run_store(&self, pause: futures_util::future::BoxFuture<'static, ()>) {
        *self.dry_run_store_pause.lock().unwrap_or_else(|p| p.into_inner()) = Some(pause);
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn take_dry_run_store_pause(&self) -> Option<futures_util::future::BoxFuture<'static, ()>> {
        self.dry_run_store_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn take_status_read_pause(&self) -> Option<Box<dyn FnOnce() + Send>> {
        self.status_read_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Sets the `Phase::Keys` ancestor-cache entry cap (tests of cache eviction parity).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_ancestor_cache_cap(&self, cap: Option<usize>) {
        *self
            .ancestor_cache_cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = cap;
    }

    pub(crate) fn ancestor_cache_cap(&self) -> usize {
        self.ancestor_cache_cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unwrap_or(build::ANCESTOR_CACHE_CAP)
    }

    pub(crate) fn take_injected_failure(&self, bundle: &str) -> Option<String> {
        self.inject_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(bundle)
    }

    /// Reports how each build ends from now on. Subscribe before asking for the build you wait
    /// for; a receiver that falls more than 256 events behind loses the oldest.
    pub fn events(&self) -> tokio::sync::broadcast::Receiver<BuildEvent> {
        self.signals.events.subscribe()
    }

    pub(crate) fn announce(&self, e: BuildEvent) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort channel send; receiver may have dropped"
        )]
        let _ = self.signals.events.send(e);
    }

    /// Changes whenever what [`Compiler::idle`], [`Compiler::busy`], [`Compiler::pending`] or
    /// [`Compiler::config_seen`] report may have changed.
    pub fn activity(&self) -> tokio::sync::watch::Receiver<u64> {
        self.signals.activity.subscribe()
    }

    fn touch(&self) {
        self.signals.activity.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// The configuration generation ([`crate::config::ConfigStore::subscribe`]) whose bundle
    /// definitions the compiler has acted on: its builds are requested and its deleted bundles
    /// retired.
    pub fn config_seen(&self) -> u64 {
        self.signals.config_seen.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn saw_config(&self, generation: u64) {
        self.signals
            .config_seen
            .fetch_max(generation, std::sync::atomic::Ordering::SeqCst);
        self.touch();
    }

    /// What the compiler is doing or waiting to do.
    pub fn pending(&self) -> Pending {
        let sorted = |s: &mut dyn Iterator<Item = &String>| {
            let mut v: Vec<String> = s.cloned().collect();
            v.sort();
            v
        };
        self.inner
            .lock()
            .map(|g| Pending {
                running: sorted(&mut g.running.iter()),
                queued: sorted(&mut g.queued.iter()),
                requested: sorted(&mut g.requests.keys()),
                retrying: {
                    let mut v: Vec<(String, tokio::time::Instant)> = g
                        .retry_at
                        .iter()
                        .map(|(b, (_, _, at))| (b.clone(), *at))
                        .collect();
                    v.sort();
                    v
                },
            })
            .unwrap_or_default()
    }

    /// Gives the compiler what publishes its committed builds ([`publication`]): core's at
    /// start; tests may watch them instead.
    pub fn set_publication(&self, p: Arc<dyn publication::Publication>) {
        *self
            .publication
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(p);
    }

    pub(crate) fn publication(&self) -> Option<Arc<dyn publication::Publication>> {
        self.publication
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Awaits `pause` inside the next build's commit, right before its write (tests).
    #[doc(hidden)]
    pub fn pause_next_commit(&self, pause: futures_util::future::BoxFuture<'static, ()>) {
        *self.commit_pause.lock().unwrap_or_else(|p| p.into_inner()) = Some(pause);
    }

    pub(crate) fn take_commit_pause(&self) -> Option<futures_util::future::BoxFuture<'static, ()>> {
        self.commit_pause.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    /// Awaits `pause` in the next [`tier::submit_dry_runs`], right before it registers a due
    /// proposal (tests).
    #[doc(hidden)]
    pub fn pause_next_dry_run_register(&self, pause: futures_util::future::BoxFuture<'static, ()>) {
        *self
            .dry_run_register_pause
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(pause);
    }

    pub(crate) fn take_dry_run_register_pause(&self) -> Option<futures_util::future::BoxFuture<'static, ()>> {
        self.dry_run_register_pause
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
    }

    /// Stops (or resumes) tiering dry runs (tests, which may then step a `DryRunJob` themselves):
    /// from now on none is registered, submitted or released (no build is asked for), whatever
    /// call is in flight: each checks the pause right before each of those side effects (a
    /// registration checks on the writer). SeqCst: a call that reads rows written after the pause
    /// sees it.
    pub fn set_dry_runs_paused(&self, paused: bool) {
        self.dry_runs_paused
            .store(paused, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn dry_runs_paused(&self) -> bool {
        self.dry_runs_paused.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The lock of `bundle`'s dry-run steps.
    pub(crate) fn dry_run_lock(&self, bundle: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut m = self.dry_run_locks.lock().unwrap_or_else(|p| p.into_inner());
        if m.len() > 256 {
            m.retain(|_, l| Arc::strong_count(l) > 1);
        }
        m.entry(bundle.to_string()).or_default().clone()
    }

    /// The cached admission for `bundle`'s patterns with this digest.
    pub(crate) fn admission(
        &self,
        bundle: &str,
        digest: &str,
    ) -> Option<picket_rules::matcher::PatternAdmission> {
        self.admissions
            .lock()
            .ok()?
            .get(bundle)
            .filter(|(d, _)| d == digest)
            .map(|(_, a)| a.clone())
    }

    pub(crate) fn remember_admission(
        &self,
        bundle: &str,
        digest: String,
        a: picket_rules::matcher::PatternAdmission,
    ) {
        if let Ok(mut m) = self.admissions.lock() {
            m.insert(bundle.to_string(), (digest, a));
        }
    }
}

impl Compiler {
    /// The time a build stamps on its head and deltas: the fixed time a test set, else `clock`'s.
    pub fn now(&self, clock: &crate::clock::Clock) -> String {
        self.fixed_time
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| clock.now_ts())
    }

    /// Rows per step of urlfilter's exact filing set by [`Self::set_order_rows`].
    pub fn order_rows(&self) -> Option<usize> {
        self.order_rows.lock().ok().and_then(|g| *g)
    }

    /// Sets the rows per step of urlfilter's exact filing (tests: several pages on a small
    /// bundle; `None`: the default).
    pub fn set_order_rows(&self, n: Option<usize>) {
        if let Ok(mut g) = self.order_rows.lock() {
            *g = n.map(|n| n.max(1));
        }
    }

    /// The rows (or work) per step for a bounded phase whose default is `default`.
    pub fn step_rows(&self, default: usize) -> usize {
        self.step_rows.lock().ok().and_then(|g| *g).unwrap_or(default)
    }

    /// Sets the rows (or work) per step of the IP pass, the re-rank, the bundle-wide inputs and
    /// the pattern admission (tests: many steps on a small bundle; `None`: the defaults).
    pub fn set_step_rows(&self, n: Option<usize>) {
        if let Ok(mut g) = self.step_rows.lock() {
            *g = n.map(|n| n.max(1));
        }
    }

    /// Makes every build stamp `t` (tests: identical inputs give byte-identical blobs).
    pub fn set_fixed_time(&self, t: Option<String>) {
        if let Ok(mut g) = self.fixed_time.lock() {
            *g = t;
        }
    }

    /// Asks for a build of `bundle` (merged with any pending request; run after the current build
    /// of the bundle ends).
    pub fn request(&self, cx: &BuildCx, bundle: &str, req: Request, priority: Priority) {
        let submit = {
            let Ok(mut g) = self.inner.lock() else { return };
            g.requests.entry(bundle.to_string()).or_default().merge(req);
            let p = {
                let p = g.priorities.entry(bundle.to_string()).or_insert(priority);
                *p = (*p).min(priority);
                *p
            };
            if g.queued.contains(bundle) {
                // A queued build takes the request; resubmitting raises its priority if needed.
                Some(p)
            } else if g.running.contains(bundle) {
                // The running build resubmits at its end.
                None
            } else {
                g.queued.insert(bundle.to_string());
                Some(p)
            }
        };
        if let Some(p) = submit {
            let r = cx
                .heavy
                .submit(p, Box::new(build::BuildJob::new(cx.clone(), bundle)));
            if r == Submitted::Dropped
                && let Ok(mut g) = self.inner.lock()
            {
                g.queued.remove(bundle);
            }
        }
        self.touch();
    }

    /// Starts a build of `bundle` in `cx`: `None` when one is running (its end runs the
    /// request).
    pub(crate) fn begin(&self, cx: &BuildCx, bundle: &str) -> Option<RunGuard> {
        let mut g = self.inner.lock().ok()?;
        g.queued.remove(bundle);
        let started = g.running.insert(bundle.to_string());
        if started {
            g.retry_at.remove(bundle);
        }
        drop(g);
        self.touch();
        if !started {
            return None;
        }
        Some(RunGuard {
            bundle: bundle.to_string(),
            cx: cx.clone(),
        })
    }

    /// Takes the merged request for `bundle` together with any maintenance work carried across a
    /// prior failed attempt's retry backoff.
    pub(crate) fn take_request_with_retry(&self, bundle: &str) -> (Request, RetryWork) {
        self.inner
            .lock()
            .ok()
            .map(|mut g| {
                g.priorities.remove(bundle);
                let req = g.requests.remove(bundle).unwrap_or_default();
                let retry = g.retry_work.remove(bundle).map(|(_, w)| w).unwrap_or_default();
                (req, retry)
            })
            .unwrap_or_default()
    }

    /// Clears `bundle`'s mark; the priority to resubmit it at when requests arrived meanwhile.
    /// The caller resubmits before [`Compiler::touch`], so `idle` never reads true in between.
    fn end(&self, bundle: &str) -> Option<Priority> {
        let mut g = self.inner.lock().ok()?;
        g.running.remove(bundle);
        if g.requests.contains_key(bundle) && !g.queued.contains(bundle) {
            g.queued.insert(bundle.to_string());
            return Some(g.priorities.get(bundle).copied().unwrap_or(Priority::P0));
        }
        None
    }

    fn retry_gen(&self) -> u64 {
        self.inner.lock().map(|g| g.retry_gen).unwrap_or(0)
    }

    pub(crate) fn schedule_retry_work(
        &self,
        bundle: &str,
        owner_inc: Option<i64>,
        now: tokio::time::Instant,
        work: RetryWork,
    ) {
        if let Ok(mut g) = self.inner.lock() {
            g.retry_gen = g.retry_gen.saturating_add(1);
            let retry_seq = g.retry_gen;
            g.retry_at
                .insert(bundle.to_string(), (owner_inc, retry_seq, now + RETRY_AFTER));
            if !work.is_empty() {
                let has_unidentified = work.unidentified.is_some();
                let entry = g
                    .retry_work
                    .entry(bundle.to_string())
                    .or_insert_with(|| (0, RetryWork::default()));
                entry.1.merge_from(work);
                if has_unidentified {
                    entry.0 = retry_seq;
                }
            }
        }
        self.touch();
    }

    /// Drops any retry timer and carried retry maintenance flags owned by a retired bundle
    /// incarnation without discarding queued requests, retry timers owned by a newly recreated
    /// bundle with the same id, or unidentified retries recorded after the retirement committed.
    fn clear_retired(&self, bundle: &str, scope: ClearScope) {
        let Ok(mut g) = self.inner.lock() else { return };
        if scope == ClearScope::All {
            g.retry_work.remove(bundle);
            g.retry_at.remove(bundle);
            return;
        }
        let (target, max_unowned_seq) = match scope {
            ClearScope::Incarnation { inc, max_unowned_seq } => (Some(inc), max_unowned_seq),
            ClearScope::UnownedBefore(cut) => (None, Some(cut)),
            ClearScope::All => (None, None),
        };
        if let Some((unidentified_seq, w)) = g.retry_work.get_mut(bundle) {
            if target.is_some() && w.owned.as_ref().is_some_and(|(id, _)| Some(*id) == target) {
                w.owned = None;
            }
            if max_unowned_seq.is_some_and(|cut| *unidentified_seq <= cut) {
                w.unidentified = None;
                *unidentified_seq = 0;
            }
            if w.is_empty() {
                g.retry_work.remove(bundle);
            }
        }
        let remove_timer = g.retry_at.get(bundle).is_some_and(|(owner, retry_seq, _)| {
            (owner.is_none() && max_unowned_seq.is_some_and(|cut| *retry_seq <= cut))
                || (target.is_some() && *owner == target)
        });
        if remove_timer {
            g.retry_at.remove(bundle);
        }
    }

    /// Snapshots the set of bundles currently running or waiting for a build.
    pub(crate) fn busy_bundles(&self) -> BTreeSet<String> {
        self.inner
            .lock()
            .map(|g| {
                let mut busy = BTreeSet::new();
                busy.extend(g.running.iter().cloned());
                busy.extend(g.queued.iter().cloned());
                busy.extend(g.requests.keys().cloned());
                busy
            })
            .unwrap_or_default()
    }

    /// True while a build of `bundle` runs or waits.
    pub fn busy(&self, bundle: &str) -> bool {
        self.inner
            .lock()
            .map(|g| {
                g.running.contains(bundle) || g.queued.contains(bundle) || g.requests.contains_key(bundle)
            })
            .unwrap_or(false)
    }

    /// True while any build runs or waits (tests).
    pub fn idle(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.running.is_empty() && g.queued.is_empty() && g.requests.is_empty())
            .unwrap_or(true)
    }
}

/// A bundle's "building" mark; dropping it (the build ended, failed or panicked) clears it and
/// runs the requests that arrived meanwhile.
pub struct RunGuard {
    bundle: String,
    /// What runs the requests that arrived meanwhile.
    cx: BuildCx,
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        let cx = &self.cx;
        if let Some(p) = cx.compiler.end(&self.bundle) {
            let r = cx
                .heavy
                .submit(p, Box::new(build::BuildJob::new(cx.clone(), &self.bundle)));
            // A full heavy queue refused it: not queued, so the sweep resubmits the request
            // (#168).
            if r == Submitted::Dropped
                && let Ok(mut g) = cx.compiler.inner.lock()
            {
                g.queued.remove(&self.bundle);
            }
        }
        cx.compiler.touch();
    }
}

/// Records a failed build: the previous version stays, `bundle_build_failed` is raised, the work
/// rows go, and a retry is scheduled (bundles.md §2; core.md §9).
pub async fn fail(cx: &BuildCx, bundle: &str, error: &str) {
    fail_attempt(
        cx,
        bundle,
        error,
        None,
        None,
        None,
        None,
        None,
        None,
        RetryWork::default(),
    )
    .await;
}

#[expect(
    clippy::too_many_arguments,
    reason = "records a failed build attempt together with its durable metadata, request watermark, and retry maintenance flags"
)]
pub(crate) async fn fail_attempt(
    cx: &BuildCx,
    bundle: &str,
    error: &str,
    expected_incarnation: Option<i64>,
    definition_hash: Option<String>,
    saved_definition_hash: Option<String>,
    observed_config_seq: Option<u64>,
    target_request_seq: Option<u64>,
    duration_ms: Option<u64>,
    retry_work: RetryWork,
) {
    let b = bundle.to_string();
    let msg = crate::util::sanitize_for_message(error, 1000);
    let alerts = cx.alerts.clone();
    let clock = Arc::clone(&cx.clock);
    let def_hash_for_db = definition_hash.clone();
    #[cfg(feature = "testkit")]
    let inject_persist_err = cx.compiler.take_injected_failure_persist(bundle);
    // The write may run after this future is gone (a stop): it holds the directory's lock.
    let lock = Arc::clone(&cx.lock);
    let r = cx
        .db
        .write(move |c| {
            let _held = &lock;
            #[cfg(feature = "testkit")]
            if let Some(err) = inject_persist_err {
                anyhow::bail!(err);
            }
            // Stamped inside the write, as the failure is recorded, not when it was queued.
            let now = clock.now_ts();
            let tx = c.transaction()?;
            let Some(pending) = store::record_failure_attempt(
                &tx,
                &b,
                &msg,
                &now,
                expected_incarnation,
                def_hash_for_db,
                saved_definition_hash,
                observed_config_seq,
                target_request_seq,
                duration_ms,
            )?
            else {
                store::clear_work(&tx, &b)?;
                tx.commit()?;
                return Ok::<_, anyhow::Error>(None);
            };
            store::clear_work(&tx, &b)?;
            let row_after = store::build_row(&tx, &b)?;
            let purpose: Option<String> = tx
                .query_row("SELECT purpose FROM bundles WHERE id = ?1", [&b], |r| r.get(0))
                .optional()?;
            let legacy_edge_head = row_after
                .as_ref()
                .is_some_and(|r| r.head_id.is_none() && r.state.legacy_continuity)
                && any_edge_serves_restored_head(&tx, &b)?;
            let has_published_version =
                legacy_edge_head || row_after.as_ref().is_some_and(|r| r.head_id.is_some());
            let has_previous_version =
                has_published_version || row_after.as_ref().is_some_and(|r| r.built_at.is_some());
            let title = if has_published_version {
                format!("Bundle {b} failed to build; edges keep its previous version")
            } else if has_previous_version {
                format!("Bundle {b} failed to build; the previous version stays")
            } else {
                format!("Bundle {b} failed to build; there is no built version yet")
            };
            let mut details = json!({
                "bundle": b,
                "error": msg,
                "has_previous_version": has_previous_version,
                "has_published_version": has_published_version,
            });
            if let (Some(obj), Some(purpose)) = (details.as_object_mut(), purpose) {
                obj.insert("purpose".into(), json!(purpose));
            }
            let mut ch = Changes::default();
            let spec = RaiseSpec::new(
                "bundle_build_failed",
                Severity::Warning,
                format!("bundle_build_failed:{b}"),
                title,
                details,
            )
            .bundle(b.clone());
            alerts.raise_in(&tx, &spec, &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok(Some((ch, pending)))
        })
        .await;
    cx.keys.end_build(bundle);
    let mut pending = store::AttemptPending::default();
    match r {
        Ok(None) => {
            // Stale in-flight failure for an already deleted/recreated incarnation: retire only
            // that old incarnation without clobbering the replacement or raising an alert.
            if let Err(e) = retire_incarnation(cx, bundle, expected_incarnation).await {
                tracing::warn!(bundle = %bundle, error = %format!("{e:#}"), "cannot retire stale failed build");
            }
            return;
        }
        Ok(Some((ch, p))) => {
            pending = p;
            cx.alerts.announce(ch);
        }
        Err(e) => tracing::warn!(bundle = %bundle, error = %format!("{e:#}"), "cannot record a failed build"),
    }
    // A definition saved while this build ran (#168 — including a bounce back to a reusable hash
    // that bumped `config_seq`), or a newer explicit Build now accepted while this build ran:
    // build right away instead of waiting for RETRY_AFTER.
    if pending.more_requests {
        cx.compiler.request(
            cx,
            bundle,
            Request {
                reasons: ["build now (UI)".to_string()].into(),
                ..Request::default()
            },
            Priority::P0,
        );
    } else if pending.unseen_config
        || (definition_hash.is_some()
            && commit::current_hash(cx, bundle)
                .await
                .is_some_and(|current| definition_hash.as_deref() != Some(current.as_str())))
    {
        cx.compiler.request(
            cx,
            bundle,
            Request {
                reasons: ["definition changed during the failed build".to_string()].into(),
                ..Request::default()
            },
            Priority::P0,
        );
    }
    cx.compiler
        .schedule_retry_work(bundle, expected_incarnation, cx.clock.instant(), retry_work);
    cx.compiler.announce(BuildEvent::Failed {
        bundle: bundle.to_string(),
        error: error.to_string(),
    });
}

/// True when at least one live edge's latest persisted manifest names a head of `bundle` whose
/// `bundle_versions` artifact is still present on disk/DB (used to avoid reporting a first-build
/// failure when a post-upgrade rebuild fails while an edge keeps serving a pre-upgrade head).
fn any_edge_serves_restored_head(tx: &rusqlite::Transaction<'_>, bundle: &str) -> rusqlite::Result<bool> {
    let mut st = tx.prepare(
        "SELECT m.body_json
         FROM edge_manifests m
         JOIN edges e ON e.id = m.edge_id
         WHERE m.pub_seq = (
             SELECT max(m2.pub_seq) FROM edge_manifests m2 WHERE m2.edge_id = m.edge_id
         )",
    )?;
    let bodies: Vec<String> = st
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(st);
    for body in bodies {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else {
            continue;
        };
        let Some(head) = v
            .get("bundles")
            .and_then(|b| b.get(bundle))
            .and_then(|x| x.as_str())
        else {
            continue;
        };
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2 LIMIT 1",
                rusqlite::params![bundle, head],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if exists {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A deleted bundle: its compiled state goes (its versions age out with retention, while edges
/// still run them). Explicit callers retire compiled state unconditionally.
pub async fn retire(cx: &BuildCx, bundle: &str) -> anyhow::Result<()> {
    retire_inner(cx, bundle, RetireMode::Force).await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClearScope {
    All,
    Incarnation { inc: i64, max_unowned_seq: Option<u64> },
    UnownedBefore(u64),
}

enum RetireMode {
    Force,
    IfDeleted,
    Incarnation(i64),
}

enum RetireOutcome {
    /// Compiled state of the deleted or replaced old incarnation was cleaned up, carrying the
    /// retired row's incarnation (if known) and whether no live bundle existed at commit time so
    /// post-commit cleanup never cancels a replacement's retry timer or unidentified carried work.
    Retired {
        changes: Changes,
        retired_inc: Option<i64>,
        absent_at_commit: bool,
    },
    /// A replacement incarnation already owns committed state (or the bundle was recreated
    /// before an untargeted `retire` ran): nothing in SQLite or keyset was removed.
    Skipped,
}

/// Retires compiled state for a deleted bundle or a specific superseded `retiring_inc`, never
/// removing `bundle_builds` rows or committed state owned by a live replacement incarnation.
pub(crate) async fn retire_incarnation(
    cx: &BuildCx,
    bundle: &str,
    retiring_inc: Option<i64>,
) -> anyhow::Result<()> {
    let mode = match retiring_inc {
        Some(inc) => RetireMode::Incarnation(inc),
        None => RetireMode::IfDeleted,
    };
    retire_inner(cx, bundle, mode).await
}

fn retire_in_tx(
    tx: &rusqlite::Transaction<'_>,
    swaps: &mut crate::store::publish::Swaps,
    alerts: &crate::alerts::Alerts,
    keys: &keyset::Keys,
    b: &str,
    retiring_inc: Option<i64>,
    force: bool,
) -> anyhow::Result<crate::store::publish::Decision<RetireOutcome>> {
    let live_inc = store::incarnation(tx, b)?;
    let (row_belongs_to_live, retired_inc) = if force {
        (false, retiring_inc)
    } else {
        // Untargeted retire (from `derive_pending` seeing a deleted bundle): if a live
        // replacement now exists, leave it alone; its own setup/build owns its state.
        if (retiring_inc.is_none() && live_inc.is_some())
            || (retiring_inc.is_some() && live_inc == retiring_inc)
        {
            return Ok(crate::store::publish::Decision::Drop(RetireOutcome::Skipped));
        }
        let row_state = store::build_state(tx, b)?;
        let row_inc = row_state.as_ref().and_then(|s| s.incarnation);
        let belongs = live_inc.is_some() && row_inc == live_inc;
        if belongs && row_state.as_ref().is_some_and(|s| s.attempt > 0) {
            return Ok(crate::store::publish::Decision::Drop(RetireOutcome::Skipped));
        }
        (belongs, retiring_inc.or(row_inc))
    };
    let mut ch = Changes::default();
    guard::retire_public_suffix(tx, alerts, b, &mut ch)?;
    let retired = keys.retire(tx, b)?;
    swaps.then(move || retired.install());
    for t in ["bundle_shards", "bundle_ip_shards"] {
        tx.execute(&format!("DELETE FROM {t} WHERE bundle_id = ?1"), [b])?;
    }
    // Preserve `bundle_builds` and `tier_dry_runs` when a replacement incarnation
    // already recorded durable state (e.g. accepted `Build now` requests or a new dry
    // run waiting to finish), and keep a live bundle's `tier_dry_runs` across an
    // explicit `retire` of its compiled state.
    if !row_belongs_to_live {
        if live_inc.is_none() {
            alerts.resolve_in(
                tx,
                &format!("bundle_build_failed:{b}"),
                Some(&json!({"bundle_deleted": true})),
                &mut ch,
            )?;
        }
        tx.execute("DELETE FROM bundle_builds WHERE bundle_id = ?1", [b])?;
        if !(force && live_inc.is_some()) {
            tx.execute("DELETE FROM tier_dry_runs WHERE bundle_id = ?1", [b])?;
        }
    }
    store::clear_work(tx, b)?;
    Ok(crate::store::publish::Decision::Publish(RetireOutcome::Retired {
        changes: ch,
        retired_inc,
        absent_at_commit: live_inc.is_none(),
    }))
}

async fn retire_inner(cx: &BuildCx, bundle: &str, mode: RetireMode) -> anyhow::Result<()> {
    #[cfg(feature = "testkit")]
    if let Some(p) = cx.compiler.take_retire_pause() {
        p.await;
    }
    let b = bundle.to_string();
    let alerts = cx.alerts.clone();
    let keys = cx.keys.clone();
    let compiler = Arc::clone(&cx.compiler);
    let retiring_inc = match mode {
        RetireMode::Incarnation(inc) => Some(inc),
        RetireMode::Force | RetireMode::IfDeleted => None,
    };
    let force = matches!(mode, RetireMode::Force);
    let lock = Arc::clone(&cx.lock);
    let (outcome, commit_retry_seq) = cx
        .db
        .write(move |c| {
            let _held = &lock;
            let published = crate::store::publish::publish(c, Vec::new(), |tx, swaps| {
                retire_in_tx(tx, swaps, &alerts, &keys, &b, retiring_inc, force)
            })?;
            if let RetireOutcome::Retired {
                ref changes,
                absent_at_commit,
                ..
            } = published.value
            {
                // Drop scratch work while still holding the SQLite writer lock (only when no live
                // replacement exists at commit time, or on explicit `force`) so a late retirement
                // cannot discard a replacement build's active scratch work.
                if absent_at_commit || force {
                    keys.end_build(&b);
                }
                alerts.committed(changes);
            }
            // Snapshot the retry generation while still holding the SQLite writer lock so no
            // recreated replacement bundle can exist or fail a build before this boundary.
            let cutoff = compiler.retry_gen();
            Ok::<_, anyhow::Error>((published.value, cutoff))
        })
        .await?;
    #[cfg(feature = "testkit")]
    if let Some(p) = cx.compiler.take_retire_after_commit_pause() {
        p.await;
    }
    match outcome {
        RetireOutcome::Skipped => {
            if let Some(inc) = retiring_inc {
                cx.compiler.clear_retired(
                    bundle,
                    ClearScope::Incarnation {
                        inc,
                        max_unowned_seq: None,
                    },
                );
            }
            return Ok(());
        }
        RetireOutcome::Retired {
            changes: ch,
            retired_inc,
            absent_at_commit,
        } => {
            let max_unowned_seq = absent_at_commit.then_some(commit_retry_seq);
            let scope = if force {
                Some(ClearScope::All)
            } else if let Some(inc) = retired_inc {
                Some(ClearScope::Incarnation { inc, max_unowned_seq })
            } else {
                max_unowned_seq.map(ClearScope::UnownedBefore)
            };
            if let Some(scope) = scope {
                cx.compiler.clear_retired(bundle, scope);
            }
            cx.alerts.announce(ch);
        }
    }
    tracing::info!(bundle = %bundle, "a deleted bundle's compiled state was retired");
    // Edges get configs without it at once, then its warnings resolve (bundles.md §3: no block
    // bundle holds the feed any more).
    if let Some(p) = cx.compiler.publication() {
        p.retired(bundle).await;
    }
    warn::bundle_retired(cx, bundle).await;
    cx.compiler.announce(BuildEvent::Retired {
        bundle: bundle.to_string(),
    });
    Ok(())
}

/// The feeds' dirty set hands bundles to the compiler (feeds.md §3; bundles.md §2 "Triggers").
/// It holds core's state weakly: the dirty set's timers may outlive it.
struct Sink(std::sync::Weak<AppState>);

impl crate::feeds::dirty::BuildSink for Sink {
    fn build(&self, bundle: &str, feeds: Vec<String>) {
        let Some(core) = self.0.upgrade() else { return };
        let req = Request {
            reasons: feeds.into_iter().map(|f| format!("feed {f}")).collect(),
            ..Request::default()
        };
        let cx = BuildCx::of(&core);
        cx.compiler.request(&cx, bundle, req, Priority::P0);
    }
}

/// Requests a build of every bundle whose recorded state is behind its feeds or definition.
pub async fn derive_pending(cx: &BuildCx, reason: &str) -> anyhow::Result<usize> {
    derive_pending_inner(cx, reason, false).await
}

async fn derive_pending_inner(cx: &BuildCx, reason: &str, recover_requests: bool) -> anyhow::Result<usize> {
    let model = cx.config.model().await?;
    let specs: Vec<spec::Spec> = model
        .bundles
        .values()
        .map(|d| spec::Spec::of(d, &model))
        .collect();
    let specs2 = specs;
    let now = cx.clock.now();
    let entries = cx.entries.clone();
    let (due, gone) = cx
        .db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            let rows = store::build_rows(&tx)?;
            let incs = store::incarnations(&tx)?;
            let mut due: Vec<(String, bool)> = Vec::new();
            for saved in &specs2 {
                let Some(live_inc) = incs.get(&saved.id).copied() else {
                    // Deleted between the cached model snapshot and the DB read: never schedule a build.
                    continue;
                };
                // The split a build would apply now: a proposed one waits for its dry run.
                let (s, _) = tier::effective_in_for(&tx, saved, now, Some(live_inc))?;
                let effective_matches_saved = s.def_hash == saved.def_hash;
                let s = &s;
                let runs = spec::snapshot(&entries, s).runs;
                let row = rows
                    .get(&s.id)
                    .filter(|r| store::row_matches_incarnation(&r.state, Some(live_inc)));
                let behind = match row {
                    None => true,
                    Some(r) => {
                        r.definition_hash != s.def_hash
                            || r.status != "ok"
                            || r.state.config_seq > r.state.attempt_config_seq
                            || (effective_matches_saved && r.state.config_seq > r.state.built_config_seq)
                            || runs
                                .iter()
                                .any(|(f, run)| r.feed_runs.get(f).copied().unwrap_or(0) < *run)
                    }
                };
                let has_pending_req = recover_requests
                    && row.is_some_and(|r| r.state.next_request_id > r.state.served_request_id);
                if behind || has_pending_req {
                    due.push((s.id.clone(), has_pending_req));
                }
            }
            let ids: HashSet<&str> = specs2
                .iter()
                .filter(|s| incs.contains_key(&s.id))
                .map(|s| s.id.as_str())
                .collect();
            let gone: Vec<String> = rows
                .keys()
                .filter(|k| !ids.contains(k.as_str()))
                .cloned()
                .collect();
            Ok::<_, anyhow::Error>((due, gone))
        })
        .await?;
    for b in &gone {
        retire_incarnation(cx, b, None).await?;
    }
    let count = due.len();
    #[cfg(feature = "testkit")]
    let skip_due = reason == "definition change" && cx.compiler.config_watch_builds_paused();
    #[cfg(not(feature = "testkit"))]
    let skip_due = false;
    if !skip_due {
        for (b, force) in due {
            cx.compiler.request(
                cx,
                &b,
                Request {
                    reasons: [reason.to_string()].into(),
                    force,
                    ..Request::default()
                },
                Priority::P0,
            );
        }
    }
    // A changed tier or `hot_max_mib` is dry run as soon as it is seen (bundles.md §2 Tiering).
    tier::submit_dry_runs(cx).await;
    Ok(count)
}

/// What start does after a stop that may have interrupted builds (README §2 Restarts): empties
/// the work tables (scratch of builds that will start over) and requests a build of every bundle
/// behind its feeds or definition. Returns how many were requested.
pub async fn recover(cx: &BuildCx) -> anyhow::Result<usize> {
    let model = cx.config.model().await?;
    let edge_bundles: HashSet<String> = model
        .bundles
        .values()
        .filter(|d| spec::Spec::of(d, &model).has_edge_bundle())
        .map(|d| d.id.clone())
        .collect();
    cx.db
        .write(move |c| {
            let tx = c.transaction()?;
            for t in store::WORK_TABLES {
                tx.execute(&format!("DELETE FROM {t}"), [])?;
            }
            // Clear orphan shard rows on headless bundles (preserving DNS `lookup_scope` and other
            // edge bundles via `Spec::has_edge_bundle`). Legacy unowned `bundle_builds` rows stay
            // unowned without synthetic owners so `derive_pending_inner` conservatively rebuilds them.
            let _ = store::retire_headless_orphans(&tx, &edge_bundles)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await?;
    cx.keys.end_builds();
    derive_pending_inner(cx, "start", true).await
}

/// A bundle whose key set is damaged: the mark is recorded in its row (a restart keeps it) and
/// a full build is requested, its reason saying why. Runs on the runtime.
fn damaged_key_set(cx: &BuildCx, bundle: &str, why: &str) {
    let (b, w) = (bundle.to_string(), why.to_string());
    let st = cx.clone();
    let reg = cx.keys.registry().clone();
    // The write may run after this task is gone (a stop): it holds the directory's lock.
    let lock = Arc::clone(&cx.lock);
    tokio::spawn(async move {
        // On the writer, in order with the commits: a full build that replaced the key set
        // meanwhile cleared the mark, and the row stays as it left it.
        let r = st
            .db
            .write(move |c| {
                let _held = &lock;
                if reg.is_damaged(&b) {
                    crate::store::keys::set_damaged(c, &b, Some(&w))?;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await;
        if let Err(e) = r {
            tracing::warn!(error = %format!("{e:#}"), "cannot record a damaged key set");
        }
    });
    cx.compiler.request(
        cx,
        bundle,
        Request {
            reasons: [format!("key set damaged: {why}")].into(),
            force: true,
            ..Request::default()
        },
        Priority::P0,
    );
}

/// Starts the compiler: empties the work tables, registers with the feeds' dirty set, builds what
/// is behind, and keeps the triggers and timers running.
pub async fn start(core: &SharedState) -> anyhow::Result<()> {
    let cx = &BuildCx::of(core);
    core.feeds.dirty().set_sink(Box::new(Sink(Arc::downgrade(core))));
    // Subscribed before `recover` reads the model: a change committed meanwhile is seen again by
    // the watch below, never missed.
    let config = cx.config.subscribe();
    let start_generation = *config.borrow();
    let n = recover(cx).await?;
    if n > 0 {
        tracing::info!(bundles = n, "bundles behind their feeds or definition build now");
    }
    // A damaged key set (found at start, or by a read or the scrub later) builds its bundle in
    // full (decision 0003, Start-up), whatever else the bundle waits for; other bundles' builds
    // go on as before.
    // The hook may run on the database writer's thread: the work goes to the runtime. It holds
    // core's state weakly: the key sets hold the hook.
    let weak = Arc::downgrade(core);
    let rt = tokio::runtime::Handle::current();
    cx.keys.registry().on_damage(move |bundle, why| {
        let (weak, b, w) = (weak.clone(), bundle.to_string(), why.to_string());
        rt.spawn(async move {
            if let Some(st) = weak.upgrade() {
                damaged_key_set(&BuildCx::of(&st), &b, &w);
            }
        });
    });
    for (bundle, why) in cx.keys.registry().damaged() {
        damaged_key_set(cx, &bundle, &why);
    }
    cx.retention
        .register(Arc::new(retention::BundleRetention::of(core)));
    cx.retention
        .register(Arc::new(retention::KeyHitRetention::of(core)));
    cx.compiler.saw_config(start_generation);
    // Warning re-checks a stop interrupted, and a pairing change made while core was down
    // (README §2 Restarts; bundles.md §3 When).
    let model = cx.config.model().await?;
    let digest = warn::resume(cx, &model).await?;
    if let Ok(mut g) = cx.compiler.pairing.lock() {
        *g = Some(digest);
    }
    spawn_config_watch(cx.clone(), core.shutdown.clone(), config);
    spawn_sweep(cx.clone(), core.shutdown.clone());
    spawn_daily(cx.clone(), &core.scheduler, core.shutdown.clone());
    Ok(())
}

/// A definition change builds the bundle (bundles.md §2 "Triggers"); a deleted bundle retires.
fn spawn_config_watch(
    cx: BuildCx,
    shutdown: tokio_util::sync::CancellationToken,
    mut rx: tokio::sync::watch::Receiver<u64>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                r = rx.changed() => if r.is_err() { return },
            }
            let generation = *rx.borrow_and_update();
            if let Err(e) = derive_pending(&cx, "definition change").await {
                tracing::warn!(error = %format!("{e:#}"), "cannot check bundles after a configuration change");
            }
            // A changed safety_check_against or allow/block pairing re-checks every warning (bundles.md §3).
            if let Ok(model) = cx.config.model().await {
                let d = warn::pairing_digest(&model);
                let changed = cx
                    .compiler
                    .pairing
                    .lock()
                    .map(|mut g| {
                        let changed = g.as_deref().is_some_and(|old| old != d);
                        *g = Some(d.clone());
                        changed
                    })
                    .unwrap_or(false);
                if changed {
                    warn::pairing_changed(&cx, d).await;
                }
            }
            cx.compiler.saw_config(generation);
        }
    });
}

/// Retries failed builds and submissions the full heavy queue refused: at once, then
/// [`SWEEP_EVERY`] after each sweep, on the core's clock.
fn spawn_sweep(cx: BuildCx, shutdown: tokio_util::sync::CancellationToken) {
    // The first deadline is taken here, not when the task first runs, so a manual clock advanced
    // right after the start still passes it.
    let mut next = cx.clock.instant();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = cx.clock.sleep_until(next) => {}
            }
            let now = cx.clock.instant();
            next = now + SWEEP_EVERY;
            let (retry, resubmit): (Vec<String>, Vec<(String, Priority)>) = {
                let Ok(mut g) = cx.compiler.inner.lock() else {
                    continue;
                };
                let retry: Vec<String> = g
                    .retry_at
                    .iter()
                    .filter(|(_, (_, _, at))| *at <= now)
                    .map(|(b, _)| b.clone())
                    .collect();
                for b in &retry {
                    g.retry_at.remove(b);
                }
                let resubmit: Vec<(String, Priority)> = g
                    .requests
                    .keys()
                    .filter(|b| !g.running.contains(*b) && !g.queued.contains(*b))
                    .map(|b| (b.clone(), g.priorities.get(b).copied().unwrap_or(Priority::P0)))
                    .collect();
                (retry, resubmit)
            };
            for b in retry {
                cx.compiler.request(
                    &cx,
                    &b,
                    Request {
                        reasons: ["retry after a failed build".into()].into(),
                        ..Request::default()
                    },
                    Priority::P0,
                );
            }
            for (b, p) in resubmit {
                cx.compiler.request(&cx, &b, Request::default(), p);
            }
        }
    });
}

/// The daily compaction backstop (old bases, long chains) and the daily re-rank (P2).
fn spawn_daily(
    cx: BuildCx,
    scheduler: &crate::scheduler::Scheduler,
    shutdown: tokio_util::sync::CancellationToken,
) {
    scheduler.every(Duration::from_secs(3600), DAILY, shutdown, move |_| {
        let cx = cx.clone();
        tokio::spawn(async move {
            let Ok(model) = cx.config.model().await else {
                return;
            };
            for (id, def) in &model.bundles {
                let spec = spec::Spec::of(def, &model);
                if !spec.has_edge_bundle() {
                    continue;
                }
                let rerank = spec.cold_capable() && spec.hot_max_mib.is_some();
                cx.compiler.request(
                    &cx,
                    id,
                    Request {
                        reasons: ["daily compaction and re-rank".into()].into(),
                        rerank,
                        force: true,
                        ..Request::default()
                    },
                    Priority::P2,
                );
            }
        });
    });
}

/// What the UI shows for one bundle (core.md §12 Bundles).
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct BundleStatus {
    pub bundle: String,
    pub purpose: String,
    /// `ok`, `failed`, or `never` (not built yet).
    pub status: String,
    pub error: Option<String>,
    /// When the last failed build was recorded (RFC 3339 UTC; null unless the last build failed).
    pub failed_at: Option<String>,
    /// A build is running or waiting.
    pub building: bool,
    /// Live bundle incarnation as a decimal string (changes if the bundle is deleted and
    /// recreated with the same id, allowing UI callers to settle obsolete `Build now` asks).
    pub incarnation: Option<String>,
    /// Durable monotonic count of completed build attempts for this bundle incarnation
    /// (persisted across core restarts and cleared when the bundle retires).
    #[serde(default)]
    pub attempt: u64,
    /// The definition hash of the last committed build (null when never built).
    pub built_definition_hash: Option<String>,
    /// The effective definition hash targeted by the most recent completed build attempt
    /// (or the last committed build when no attempt hash was recorded and status is `ok`).
    pub attempt_definition_hash: Option<String>,
    /// The saved originating definition hash (`Spec::of`) that triggered the most recent
    /// completed build attempt (differs from `attempt_definition_hash` while a tiering dry-run
    /// hold applies the previous split).
    pub attempt_saved_definition_hash: Option<String>,
    /// Highest per-incarnation `config_seq` actually observed by a completed build attempt (`ok`,
    /// `failed`, or up-to-date verification), allowing callers to verify causal completion of a
    /// save even when definition hashes repeat or pre-save status reads were delayed.
    #[serde(default)]
    pub attempt_config_seq: u64,
    /// Highest per-incarnation `config_seq` satisfied by a committed or verified up-to-date `ok`
    /// build whose effective definition matched the saved definition (not advanced while a
    /// tiering dry-run hold applies an older split).
    #[serde(default)]
    pub built_config_seq: u64,
    /// Recent completed explicit `Build now` attempts and their terminal outcomes, preserved
    /// across separate attempts, automatic retries, and core restarts.
    #[serde(default)]
    pub request_outcomes: Vec<store::BuildRequestOutcome>,
    /// The head core names (null: no edge bundle, or none yet).
    pub head: Option<String>,
    pub built_at: Option<String>,
    /// The feed runs the last build read, by feed id.
    pub feed_runs: BTreeMap<String, i64>,
    /// The last build's counts and sizes.
    pub stats: Option<serde_json::Value>,
    /// The browser list's URL path, when the bundle has one.
    pub browser_list: Option<String>,
    /// Open guardrail and build alerts of the bundle.
    pub open_alerts: i64,
}

fn has_browser_list(def: &crate::config::model::BundleDef) -> bool {
    !matches!(
        def.purpose,
        crate::config::model::BundlePurpose::Reference | crate::config::model::BundlePurpose::LookupScope
    ) && def.feeds.iter().any(|f| {
        f.rule_types
            .as_ref()
            .is_none_or(|ts| ts.contains(&crate::config::model::RuleType::Browser))
    })
}

/// Builds one [`BundleStatus`] view from its definition, live incarnation, durable
/// `bundle_builds` row, busy mark, and open alert count without cloning or hashing other bundles.
pub(crate) fn status_from_row(
    def: &crate::config::model::BundleDef,
    live_incarnation: Option<i64>,
    r: Option<&store::BuildRow>,
    building: bool,
    open_alerts: i64,
) -> BundleStatus {
    let r = r.filter(|r| store::row_matches_incarnation(&r.state, live_incarnation));
    let inc_str = live_incarnation.map(|i| i.to_string());
    let built_definition_hash = r
        .filter(|r| !r.definition_hash.is_empty())
        .map(|r| r.definition_hash.clone());
    let attempt_definition_hash = r
        .and_then(|r| r.state.attempt_definition_hash.clone())
        .or_else(|| {
            r.is_some_and(|r| r.status == "ok")
                .then(|| built_definition_hash.clone())
                .flatten()
        });
    let attempt_saved_definition_hash = r.and_then(|r| r.state.attempt_saved_definition_hash.clone());
    let request_outcomes = r
        .map(|r| {
            r.state
                .request_outcomes
                .iter()
                .filter(|o| inc_str.as_deref().is_none_or(|live| o.incarnation == live))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    BundleStatus {
        bundle: def.id.clone(),
        purpose: def.purpose.as_str().into(),
        status: r.map_or("never".into(), |r| r.status.clone()),
        error: r.and_then(|r| r.error.clone()),
        failed_at: r.and_then(|r| r.failed_at.clone()),
        building,
        incarnation: inc_str,
        attempt: r.map_or(0, |r| r.state.attempt),
        built_definition_hash,
        attempt_definition_hash,
        attempt_saved_definition_hash,
        attempt_config_seq: r.map_or(0, |r| r.state.attempt_config_seq),
        built_config_seq: r.map_or(0, |r| r.state.built_config_seq),
        request_outcomes,
        head: r.and_then(|r| r.head_id.clone()),
        built_at: r.and_then(|r| r.built_at.clone()),
        feed_runs: r.map(|r| r.feed_runs.clone()).unwrap_or_default(),
        stats: r.and_then(|r| r.stats.clone()),
        browser_list: has_browser_list(def).then(|| format!("/lists/{}.txt", def.id)),
        open_alerts,
    }
}

/// Every bundle's status.
pub async fn statuses(cx: &BuildCx) -> anyhow::Result<Vec<BundleStatus>> {
    // Snapshot busy marks before reading `core.db` so a cleared busy mark always pairs with its
    // committed `bundle_builds` row, then read definitions, incarnations, builds, and alerts from
    // one consistent SQLite snapshot so a concurrent delete/seal cannot tear across reads.
    let busy = cx.compiler.busy_bundles();
    #[cfg(feature = "testkit")]
    let pause = cx.compiler.take_status_read_pause();
    cx.db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            let incs = store::incarnations(&tx)?;
            #[cfg(feature = "testkit")]
            if let Some(pause) = pause {
                pause();
            }
            let model = crate::config::store::load_model(&tx)?;
            let rows = store::build_rows(&tx)?;
            let mut st = tx.prepare(
                "SELECT bundle_id, count(*) FROM alerts WHERE state = 'open' AND bundle_id IS NOT NULL GROUP BY bundle_id",
            )?;
            let open = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
            Ok::<_, anyhow::Error>(
                model
                    .bundles
                    .values()
                    .filter_map(|d| {
                        let live_inc = incs.get(&d.id).copied()?;
                        Some(status_from_row(
                            d,
                            Some(live_inc),
                            rows.get(&d.id),
                            busy.contains(&d.id),
                            open.get(&d.id).copied().unwrap_or(0),
                        ))
                    })
                    .collect(),
            )
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_retired_keeps_replacement_incarnation_retry_deadline() {
        let compiler = Compiler::default();
        let now = tokio::time::Instant::now();
        // Replacement incarnation 200 fails a plain Build now (no RetryWork flags).
        compiler.schedule_retry_work("b", Some(200), now, RetryWork::default());
        let cut = compiler.retry_gen();
        assert_eq!(compiler.pending().retrying.len(), 1);
        // Old incarnation 100 or an unowned deletion retirement must NOT remove incarnation 200's timer.
        compiler.clear_retired(
            "b",
            ClearScope::Incarnation {
                inc: 100,
                max_unowned_seq: Some(cut),
            },
        );
        assert_eq!(compiler.pending().retrying.len(), 1);
        compiler.clear_retired("b", ClearScope::UnownedBefore(cut));
        assert_eq!(compiler.pending().retrying.len(), 1);
        // Retiring incarnation 200 itself DOES clear its timer.
        compiler.clear_retired(
            "b",
            ClearScope::Incarnation {
                inc: 200,
                max_unowned_seq: None,
            },
        );
        assert!(compiler.pending().retrying.is_empty());

        // Pre-commit unidentified retry is cleared, while a post-commit unidentified retry
        // (e.g. a recreated replacement whose first Build now failed before reading incarnation)
        // survives when the paused old retirement finishes cleanup.
        let mut pre_work = RetryWork::default();
        pre_work.merge_unidentified(Request {
            force: true,
            ..Request::default()
        });
        compiler.schedule_retry_work("b", None, now, pre_work);
        let commit_cut = compiler.retry_gen();

        // Post-commit replacement fails before reading its incarnation, scheduling an unowned
        // retry and carrying unidentified force work after `commit_cut`.
        let mut post_work = RetryWork::default();
        post_work.merge_unidentified(Request {
            force: true,
            rerank: true,
            ..Request::default()
        });
        compiler.schedule_retry_work("b", None, now, post_work);

        compiler.clear_retired(
            "b",
            ClearScope::Incarnation {
                inc: 100,
                max_unowned_seq: Some(commit_cut),
            },
        );
        assert_eq!(
            compiler.pending().retrying.len(),
            1,
            "post-commit unidentified retry deadline must survive old retirement cleanup"
        );
        let (_, carried) = compiler.take_request_with_retry("b");
        assert!(
            carried.unidentified.as_ref().is_some_and(|r| r.force && r.rerank),
            "post-commit unidentified carried work must survive old retirement cleanup"
        );

        // An unowned timer recorded at or before the commit boundary IS cleared.
        let cut_after = compiler.retry_gen();
        compiler.clear_retired("b", ClearScope::UnownedBefore(cut_after));
        assert!(compiler.pending().retrying.is_empty());
    }
}
