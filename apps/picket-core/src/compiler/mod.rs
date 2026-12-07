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

use std::collections::{BTreeMap, HashMap, HashSet};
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

#[derive(Default)]
struct Inner {
    running: HashSet<String>,
    /// Count of jobs popped by the heavy-lane worker that have not yet entered [`Compiler::begin`]
    /// (or dropped). Preserves the bundle's request if a newer submission is discarded on close.
    picked: HashMap<String, usize>,
    queued: HashSet<String>,
    requests: HashMap<String, Request>,
    priorities: HashMap<String, Priority>,
    retry_at: HashMap<String, tokio::time::Instant>,
    /// Set once the heavy lane closes or the sweep task exits on shutdown: no later sweep will
    /// resubmit full-queue refusals, so unqueued requests are cleared deterministically.
    closed: bool,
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
    /// Awaited by the next spawned key-damage callback before calling [`damaged_key_set`] (tests).
    #[cfg(feature = "testkit")]
    damage_callback_pause: Mutex<Option<futures_util::future::BoxFuture<'static, ()>>>,
    /// Spawned key-damage callbacks that have not yet admitted their rebuild request (or exited
    /// on shutdown/drop). Checked by [`Compiler::idle`] so waiters cannot return in the gap
    /// between `on_damage` spawning and [`damaged_key_set`] requesting the rebuild.
    pending_damage: std::sync::atomic::AtomicUsize,
    /// Per bundle, an error its next build fails with right after it starts (tests).
    inject_failure: Mutex<HashMap<String, String>>,
    signals: Signals,
}

struct DamageGuard(Arc<Compiler>);

impl Drop for DamageGuard {
    fn drop(&mut self) {
        self.0
            .pending_damage
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        self.0.touch();
    }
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
                    let mut v: Vec<(String, tokio::time::Instant)> =
                        g.retry_at.iter().map(|(b, at)| (b.clone(), *at)).collect();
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

    /// Awaits `pause` in the next spawned key-damage callback right before [`damaged_key_set`]
    /// requests the full rebuild (tests).
    #[doc(hidden)]
    #[cfg(feature = "testkit")]
    pub fn pause_next_damage_callback(&self, pause: futures_util::future::BoxFuture<'static, ()>) {
        *self
            .damage_callback_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(pause);
    }

    #[cfg(feature = "testkit")]
    fn take_damage_callback_pause(&self) -> Option<futures_util::future::BoxFuture<'static, ()>> {
        self.damage_callback_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    fn begin_damage(self: &Arc<Self>) -> DamageGuard {
        self.pending_damage
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.touch();
        DamageGuard(Arc::clone(self))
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
            if g.closed || cx.heavy.is_closed() {
                if !g.running.contains(bundle) && !g.queued.contains(bundle) && !g.picked.contains_key(bundle)
                {
                    g.requests.remove(bundle);
                    g.priorities.remove(bundle);
                }
                None
            } else {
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
                if (g.closed || cx.heavy.is_closed())
                    && !g.running.contains(bundle)
                    && !g.picked.contains_key(bundle)
                {
                    g.requests.remove(bundle);
                    g.priorities.remove(bundle);
                }
            }
        }
        self.touch();
    }

    /// Marks `bundle` as picked by the heavy-lane worker before [`Compiler::begin`] runs, so a
    /// concurrent shutdown discard or closed submission cannot wipe the request this job owns.
    pub(crate) fn mark_picked(&self, bundle: &str) {
        if let Ok(mut g) = self.inner.lock() {
            *g.picked.entry(bundle.to_string()).or_default() += 1;
        }
    }

    /// Releases a picked-job mark when a picked [`build::BuildJob`] drops before calling
    /// [`Compiler::begin`], clearing any undrainable request if the lane has closed.
    pub(crate) fn release_picked(&self, cx: &BuildCx, bundle: &str) {
        if let Ok(mut g) = self.inner.lock() {
            if let Some(n) = g.picked.get_mut(bundle) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    g.picked.remove(bundle);
                }
            }
            if (g.closed || cx.heavy.is_closed())
                && !g.running.contains(bundle)
                && !g.queued.contains(bundle)
                && !g.picked.contains_key(bundle)
            {
                g.requests.remove(bundle);
                g.priorities.remove(bundle);
            }
        }
        self.touch();
    }

    /// Starts a build of `bundle` in `cx`: `None` when one is running (its end runs the
    /// request).
    pub(crate) fn begin(&self, cx: &BuildCx, bundle: &str, was_picked: bool) -> Option<RunGuard> {
        let mut g = self.inner.lock().ok()?;
        if was_picked && let Some(n) = g.picked.get_mut(bundle) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.picked.remove(bundle);
            }
        }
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

    /// Takes the merged request for `bundle`.
    pub(crate) fn take_request(&self, bundle: &str) -> Request {
        self.inner
            .lock()
            .ok()
            .and_then(|mut g| {
                g.priorities.remove(bundle);
                g.requests.remove(bundle)
            })
            .unwrap_or_default()
    }

    /// Clears `bundle`'s mark; the priority to resubmit it at when requests arrived meanwhile.
    /// The caller resubmits before [`Compiler::touch`], so `idle` never reads true in between.
    fn end(&self, bundle: &str) -> Option<Priority> {
        let mut g = self.inner.lock().ok()?;
        g.running.remove(bundle);
        if g.closed {
            g.requests.remove(bundle);
            g.priorities.remove(bundle);
            return None;
        }
        if g.requests.contains_key(bundle) && !g.queued.contains(bundle) {
            g.queued.insert(bundle.to_string());
            return Some(g.priorities.get(bundle).copied().unwrap_or(Priority::P0));
        }
        None
    }

    fn schedule_retry(&self, bundle: &str, now: tokio::time::Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.retry_at.insert(bundle.to_string(), now + RETRY_AFTER);
        }
        self.touch();
    }

    /// True while a build of `bundle` runs or waits.
    pub fn busy(&self, bundle: &str) -> bool {
        self.inner
            .lock()
            .map(|g| {
                g.running.contains(bundle)
                    || g.picked.contains_key(bundle)
                    || g.queued.contains(bundle)
                    || g.requests.contains_key(bundle)
            })
            .unwrap_or(false)
    }

    /// Clears a bundle's queued and requested bookkeeping when its queued [`build::BuildJob`] is
    /// discarded by [`crate::scheduler::HeavyLane::close`] during shutdown, so `Compiler::idle` is
    /// not left wedged on an undrainable request. Never called for coalesced replacements, and
    /// never clears a request while a build for `bundle` is running or already picked by the
    /// worker.
    pub(crate) fn discard_on_shutdown(&self, bundle: &str) {
        if let Ok(mut g) = self.inner.lock() {
            g.queued.remove(bundle);
            if !g.running.contains(bundle) && !g.picked.contains_key(bundle) {
                g.requests.remove(bundle);
                g.priorities.remove(bundle);
            }
        }
        self.touch();
    }

    /// Marks the compiler closed for shutdown and clears every request waiting only for the sweep
    /// (neither running, picked, nor queued), so requests refused earlier by a full heavy lane do
    /// not strand [`Compiler::idle`] when shutdown preempts the sweep.
    pub(crate) fn discard_unqueued_on_shutdown(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.closed = true;
            let unqueued: Vec<String> = g
                .requests
                .keys()
                .filter(|b| !g.running.contains(*b) && !g.picked.contains_key(*b) && !g.queued.contains(*b))
                .cloned()
                .collect();
            for b in unqueued {
                g.requests.remove(&b);
                g.priorities.remove(&b);
            }
        }
        self.touch();
    }

    /// True when no build runs or waits and no key-damage callback awaits rebuild admission
    /// (tests). Checks both under `inner` so a damage callback cannot move its rebuild into the
    /// maps between the two reads.
    pub fn idle(&self) -> bool {
        self.inner
            .lock()
            .map(|g| {
                g.running.is_empty()
                    && g.picked.is_empty()
                    && g.queued.is_empty()
                    && g.requests.is_empty()
                    && self.pending_damage.load(std::sync::atomic::Ordering::SeqCst) == 0
            })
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
            // (#168). If the lane is closed (shutdown), drop the undrainable request too.
            if r == Submitted::Dropped
                && let Ok(mut g) = cx.compiler.inner.lock()
            {
                g.queued.remove(&self.bundle);
                if (g.closed || cx.heavy.is_closed())
                    && !g.running.contains(&self.bundle)
                    && !g.picked.contains_key(&self.bundle)
                {
                    g.requests.remove(&self.bundle);
                    g.priorities.remove(&self.bundle);
                }
            }
        }
        cx.compiler.touch();
    }
}

/// Records a failed build: the previous version stays, `bundle_build_failed` is raised, the work
/// rows go, and a retry is scheduled (bundles.md §2; core.md §9).
pub async fn fail(cx: &BuildCx, bundle: &str, error: &str) {
    let b = bundle.to_string();
    let msg = crate::util::sanitize_for_message(error, 1000);
    let alerts = cx.alerts.clone();
    let clock = Arc::clone(&cx.clock);
    // The write may run after this future is gone (a stop): it holds the directory's lock.
    let lock = Arc::clone(&cx.lock);
    let r = cx
        .db
        .write(move |c| {
            let _held = &lock;
            // Stamped inside the write, as the failure is recorded, not when it was queued.
            let now = clock.now_ts();
            let tx = c.transaction()?;
            store::record_failure(&tx, &b, &msg, &now)?;
            store::clear_work(&tx, &b)?;
            let mut ch = Changes::default();
            let spec = RaiseSpec::new(
                "bundle_build_failed",
                Severity::Warning,
                format!("bundle_build_failed:{b}"),
                format!("Bundle {b} failed to build; edges keep its previous version"),
                json!({"bundle": b, "error": msg}),
            )
            .bundle(b.clone());
            alerts.raise_in(&tx, &spec, &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await;
    cx.keys.end_build(bundle);
    match r {
        Ok(ch) => cx.alerts.announce(ch),
        Err(e) => tracing::warn!(bundle = %bundle, error = %format!("{e:#}"), "cannot record a failed build"),
    }
    cx.compiler.schedule_retry(bundle, cx.clock.instant());
    cx.compiler.announce(BuildEvent::Failed {
        bundle: bundle.to_string(),
        error: error.to_string(),
    });
}

/// A deleted bundle: its compiled state goes (its versions age out with retention, while edges
/// still run them).
pub async fn retire(cx: &BuildCx, bundle: &str) -> anyhow::Result<()> {
    let b = bundle.to_string();
    let alerts = cx.alerts.clone();
    let keys = cx.keys.clone();
    let ch = cx
        .db
        .write(move |c| {
            let published = crate::store::publish::publish(c, Vec::new(), |tx, swaps| {
                let mut ch = Changes::default();
                guard::retire_public_suffix(tx, &alerts, &b, &mut ch)?;
                let retired = keys.retire(tx, &b)?;
                swaps.then(move || retired.install());
                for t in ["bundle_shards", "bundle_ip_shards", "bundle_builds"] {
                    tx.execute(&format!("DELETE FROM {t} WHERE bundle_id = ?1"), [&b])?;
                }
                store::clear_work(tx, &b)?;
                Ok(crate::store::publish::Decision::Publish(ch))
            })?;
            alerts.committed(&published.value);
            Ok::<_, anyhow::Error>(published.value)
        })
        .await?;
    cx.keys.end_build(bundle);
    cx.alerts.announce(ch);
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
            let rows = store::build_rows(c)?;
            let mut due = Vec::new();
            for s in &specs2 {
                // The split a build would apply now: a proposed one waits for its dry run.
                let (s, _) = tier::effective_in(c, s, now)?;
                let s = &s;
                let runs = spec::snapshot(&entries, s).runs;
                let behind = match rows.get(&s.id) {
                    None => true,
                    Some(r) => {
                        r.definition_hash != s.def_hash
                            || r.status != "ok"
                            || runs
                                .iter()
                                .any(|(f, run)| r.feed_runs.get(f).copied().unwrap_or(0) < *run)
                    }
                };
                if behind {
                    due.push(s.id.clone());
                }
            }
            let ids: HashSet<&str> = specs2.iter().map(|s| s.id.as_str()).collect();
            let gone: Vec<String> = rows
                .keys()
                .filter(|k| !ids.contains(k.as_str()))
                .cloned()
                .collect();
            Ok::<_, anyhow::Error>((due, gone))
        })
        .await?;
    for b in &gone {
        retire(cx, b).await?;
    }
    for b in &due {
        cx.compiler.request(
            cx,
            b,
            Request {
                reasons: [reason.to_string()].into(),
                ..Request::default()
            },
            Priority::P0,
        );
    }
    // A changed tier or `hot_max_mib` is dry run as soon as it is seen (bundles.md §2 Tiering).
    tier::submit_dry_runs(cx).await;
    Ok(due.len())
}

/// What start does after a stop that may have interrupted builds (README §2 Restarts): empties
/// the work tables (scratch of builds that will start over) and requests a build of every bundle
/// behind its feeds or definition. Returns how many were requested.
pub async fn recover(cx: &BuildCx) -> anyhow::Result<usize> {
    cx.db
        .write(|c| {
            for t in store::WORK_TABLES {
                c.execute(&format!("DELETE FROM {t}"), [])?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await?;
    cx.keys.end_builds();
    derive_pending(cx, "start").await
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
        let Some(compiler) = weak.upgrade().map(|st| Arc::clone(&st.compiler)) else {
            return;
        };
        let guard = compiler.begin_damage();
        let (weak, b, w) = (weak.clone(), bundle.to_string(), why.to_string());
        rt.spawn(async move {
            let _guard = guard;
            #[cfg(feature = "testkit")]
            if let Some(pause) = compiler.take_damage_callback_pause() {
                pause.await;
            }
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
                biased;
                _ = shutdown.cancelled() => {
                    cx.compiler.discard_unqueued_on_shutdown();
                    return;
                }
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
                    .filter(|(_, at)| **at <= now)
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
    /// A build is running or waiting.
    pub building: bool,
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

/// Every bundle's status.
pub async fn statuses(cx: &BuildCx) -> anyhow::Result<Vec<BundleStatus>> {
    let model = cx.config.model().await?;
    let rows = cx
        .db
        .read(|c| Ok::<_, anyhow::Error>(store::build_rows(c)?))
        .await?;
    let open: BTreeMap<String, i64> = cx
        .db
        .read(|c| {
            let mut st = c.prepare(
                "SELECT bundle_id, count(*) FROM alerts WHERE state = 'open' AND bundle_id IS NOT NULL GROUP BY bundle_id",
            )?;
            let v = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await?;
    Ok(model
        .bundles
        .values()
        .map(|d| {
            let s = spec::Spec::of(d, &model);
            let r = rows.get(&d.id);
            BundleStatus {
                bundle: d.id.clone(),
                purpose: d.purpose.as_str().into(),
                status: r.map_or("never".into(), |r| r.status.clone()),
                error: r.and_then(|r| r.error.clone()),
                building: cx.compiler.busy(&d.id),
                head: r.and_then(|r| r.head_id.clone()),
                built_at: r.and_then(|r| r.built_at.clone()),
                feed_runs: r.map(|r| r.feed_runs.clone()).unwrap_or_default(),
                stats: r.and_then(|r| r.stats.clone()),
                browser_list: s.has_browser_list().then(|| format!("/lists/{}.txt", d.id)),
                open_alerts: open.get(&d.id).copied().unwrap_or(0),
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cancelling `spawn_sweep` on shutdown must clear unqueued full-queue requests and prevent
    /// late requests from re-stranding `Compiler::idle`, even while `HeavyLane::close` has not
    /// been called (`!heavy.is_closed()`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sweep_shutdown_clears_full_queue_request_without_heavy_close() {
        let dir = tempfile::tempdir().unwrap();
        crate::instance::init(&crate::instance::InitOptions {
            data_dir: dir.path().to_path_buf(),
            web_port: None,
            web_addresses: None,
            edge_port: None,
            lanca_zones: None,
        })
        .unwrap();
        let time = crate::clock::ManualTime::new();
        let state_stop = tokio_util::sync::CancellationToken::new();
        let headless = crate::run::open_headless(
            dir.path(),
            state_stop,
            crate::run::StartOptions {
                release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
                time: Some(time),
                clock_synced: Some(true),
                disk_watch: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cx = BuildCx::of(&headless);

        // Start only `spawn_sweep` on its own cancellation token without running or closing the
        // heavy lane so `HeavyLane::on_close` never fires.
        let sweep_stop = tokio_util::sync::CancellationToken::new();
        spawn_sweep(cx.clone(), sweep_stop.clone());

        // Fill the heavy lane to capacity so the compiler's submission is refused (`Dropped`) and
        // stays unqueued in `requests`.
        for i in 0..crate::scheduler::HeavyLane::CAP {
            cx.heavy
                .submit_fn("test_fill", &format!("sweep-{i}"), Priority::P3, || async {
                    Ok(())
                });
        }
        let dropped_before = cx.heavy.stats().dropped;
        cx.compiler.request(&cx, "b", Request::default(), Priority::P0);
        assert!(cx.heavy.stats().dropped > dropped_before);
        assert!(!cx.heavy.is_closed(), "heavy lane remains open");
        assert!(!cx.compiler.idle());
        assert_eq!(cx.compiler.pending().requested, vec!["b".to_string()]);

        // Cancel only the sweep task while the heavy lane stays open.
        let mut activity = cx.compiler.activity();
        sweep_stop.cancel();
        tokio::time::timeout(Duration::from_secs(10), async {
            while !cx.compiler.idle() {
                activity.changed().await.unwrap();
            }
        })
        .await
        .expect("sweep shutdown cleared unqueued request without HeavyLane::close");
        assert!(!cx.heavy.is_closed(), "close callback never ran");
        assert!(cx.compiler.pending().requested.is_empty());

        // A late request arriving after sweep shutdown (while heavy is still open) must not
        // re-strand `Compiler::idle`.
        cx.compiler.request(&cx, "b", Request::default(), Priority::P0);
        assert!(cx.compiler.idle());
        assert!(cx.compiler.pending().requested.is_empty());
    }
}
