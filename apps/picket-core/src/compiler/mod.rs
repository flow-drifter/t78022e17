//! The bundle compiler (bundles.md §1–§7, core.md §1 `compiler`): incremental builds from the
//! feeds' entries, full shard builds, deltas, compaction, hot/cold tiering, guardrails and
//! compile-time warnings, versions and their publication to edges.
//!
//! | Module | Job |
//! |---|---|
//! | this one | the runtime: build requests, one build per bundle at a time, start-time re-derivation, triggers (feed runs, definition changes, timers), failures, retirement |
//! | [`spec`] | what a build compiles: members, definition hash, snapshot runs |
//! | [`source`] | reading rules from the entry source at a snapshot, in bundle order |
//! | [`ignore`] | the rules of feeds from a provider that a block bundle leaves out |
//! | [`keyset`] | the head's compiled keys and a build's work on them, behind the key-set traits |
//! | [`compile`] | rules → key values, patterns, IP runs; bundle-wide rewrite orders and entities |
//! | [`build`] | the build job: collect, expand, key pass |
//! | [`ipfold`] | the IP pass in bounded steps: staged rules, a resumable fold, changed shards' runs |
//! | [`assemble`] | IP shards, patterns, shard plans, bases, deltas, segments, `overrides.bin`, head |
//! | [`chains`] | what the last builds knew about the parts' delta chains, in memory |
//! | [`side_index`] | the allow and answer items a head's `overrides.bin` and `answers_digest` come from |
//! | [`commit`] | the one transaction that publishes a version |
//! | [`tier`] | hot/cold placement, ranking, re-rank, promotions |
//! | [`guard`] | guardrail alerts (`broad_block`, `broad_allow`, `bundle_guardrail`) |
//! | [`broad`] | the broad blocks an edit would make effective, for review before it is saved |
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
//! **A daily re-rank gives way.** It takes minutes where an update takes seconds, so an update with
//! new feed runs is built before it, and one that arrives while it runs stops it: the re-rank keeps
//! nothing and starts again after the update. That happens at most [`build::MAX_PUT_OFF`] times, then
//! it runs to its end.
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
pub mod broad;
pub mod budget;
pub mod build;
mod chains;
pub mod commit;
pub mod compile;
pub mod guard;
pub mod ignore;
mod ignore_api;
pub mod ipfold;
pub mod keyset;
pub mod major;
pub mod publication;
pub mod retention;
pub mod rewrite_order;
pub mod rich_cut;
pub mod side_index;
pub mod source;
pub mod spec;
pub mod store;
pub mod tier;
pub mod warn;
pub mod warn_names;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;

use crate::alerts::{Changes, RaiseSpec, Severity, names};
use crate::scheduler::{Priority, Submitted};
use crate::state::{AppState, SharedState};
pub use build::Request;
use std::sync::PoisonError;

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
    queued: HashSet<String>,
    requests: HashMap<String, Request>,
    priorities: HashMap<String, Priority>,
    retry_at: HashMap<String, tokio::time::Instant>,
    /// Bundles whose builds wait, and the feeds they wait for ([`Compiler::wait_for_feed`]).
    waiting: HashMap<String, HashSet<String>>,
}

impl Inner {
    fn waits(&self, bundle: &str) -> bool {
        self.waiting.contains_key(bundle)
    }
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
    pub fn settings(&self) -> Arc<crate::settings::Snapshot> {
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
    #[cfg(feature = "testkit")]
    fixed_time: Mutex<Option<String>>,
    /// Rows per step of urlfilter's exact filing, when not the default (tests of paging).
    #[cfg(feature = "testkit")]
    order_rows: Mutex<Option<usize>>,
    /// Rows (or work) per step of the IP pass, the re-rank, the bundle-wide inputs and the
    /// pattern admission, when not the defaults (tests: many steps on a small bundle).
    #[cfg(feature = "testkit")]
    step_rows: Mutex<Option<usize>>,
    /// Cap on `Phase::Keys`'s ancestor cache, when not the default (tests of cache clear parity).
    #[cfg(feature = "testkit")]
    ancestor_cache_cap: Mutex<Option<usize>>,
    /// The last global safety-check / profile pairing digest seen ([`warn::pairing_digest`]).
    pairing: Mutex<Option<String>>,
    /// Per bundle: the digest of its pattern rules and the reference's admission of them, so a
    /// build whose patterns didn't change skips building every regex to cost it.
    admissions: Mutex<HashMap<String, (String, assemble::CostedAdmission)>>,
    /// What the last builds knew about their parts' delta chains.
    chains: Mutex<chains::Chains>,
    /// Per reference or allow bundle, how many names it held when a warning check last counted them.
    names: Mutex<HashMap<String, (warn::Source, u64)>>,
    /// Tiering dry runs aren't submitted (tests watching a split held for its dry run).
    #[cfg(feature = "testkit")]
    dry_runs_paused: std::sync::atomic::AtomicBool,
    /// Per bundle, the lock one tiering dry-run step holds ([`tier::DryRunJob`]).
    dry_run_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Awaited inside the next build's commit, right before its write (tests: a bundle deleted
    /// after the build's step read it).
    #[cfg(feature = "testkit")]
    commit_pause: Mutex<Option<futures_util::future::BoxFuture<'static, ()>>>,
    /// Awaited by the next [`tier::submit_dry_runs`] right before it registers a due proposal
    /// (tests: a pause set while it is suspended there).
    #[cfg(feature = "testkit")]
    dry_run_register_pause: Mutex<Option<futures_util::future::BoxFuture<'static, ()>>>,
    /// Per bundle, an error its next build fails with right after it starts (tests).
    #[cfg(feature = "testkit")]
    inject_failure: Mutex<HashMap<String, String>>,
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
            .unwrap_or_else(PoisonError::into_inner)
            .insert(bundle.to_string(), error.to_string());
    }

    /// Sets the `Phase::Keys` ancestor-cache entry cap (tests of cache eviction parity).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_ancestor_cache_cap(&self, cap: Option<usize>) {
        *self
            .ancestor_cache_cap
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = cap;
    }

    pub(crate) fn ancestor_cache_cap(&self) -> usize {
        #[cfg(feature = "testkit")]
        if let Some(cap) = *self
            .ancestor_cache_cap
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return cap;
        }
        build::ANCESTOR_CACHE_CAP
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn take_injected_failure(&self, bundle: &str) -> Option<String> {
        self.inject_failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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
        *self.publication.write().unwrap_or_else(PoisonError::into_inner) = Some(p);
    }

    pub(crate) fn publication(&self) -> Option<Arc<dyn publication::Publication>> {
        self.publication
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Awaits `pause` inside the next build's commit, right before its write (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn pause_next_commit(&self, pause: futures_util::future::BoxFuture<'static, ()>) {
        *self.commit_pause.lock().unwrap_or_else(PoisonError::into_inner) = Some(pause);
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn take_commit_pause(&self) -> Option<futures_util::future::BoxFuture<'static, ()>> {
        self.commit_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Awaits `pause` in the next [`tier::submit_dry_runs`], right before it registers a due
    /// proposal (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn pause_next_dry_run_register(&self, pause: futures_util::future::BoxFuture<'static, ()>) {
        *self
            .dry_run_register_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(pause);
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn take_dry_run_register_pause(&self) -> Option<futures_util::future::BoxFuture<'static, ()>> {
        self.dry_run_register_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Stops (or resumes) tiering dry runs (tests, which may then step a `DryRunJob` themselves):
    /// from now on none is registered, submitted or released (no build is asked for), whatever
    /// call is in flight: each checks the pause right before each of those side effects (a
    /// registration checks on the writer). SeqCst: a call that reads rows written after the pause
    /// sees it.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_dry_runs_paused(&self, paused: bool) {
        self.dry_runs_paused
            .store(paused, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn dry_runs_paused(&self) -> bool {
        self.dry_runs_paused.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The lock of `bundle`'s dry-run steps.
    pub(crate) fn dry_run_lock(&self, bundle: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut m = self.dry_run_locks.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() > 256 {
            m.retain(|_, l| Arc::strong_count(l) > 1);
        }
        m.entry(bundle.to_string()).or_default().clone()
    }

    /// The cached admission for `bundle`'s patterns with this digest.
    pub(crate) fn admission(&self, bundle: &str, digest: &str) -> Option<assemble::CostedAdmission> {
        self.admissions
            .lock()
            .ok()?
            .get(bundle)
            .filter(|(d, _)| d == digest)
            .map(|(_, a)| a.clone())
    }

    pub(crate) fn chains(&self) -> std::sync::MutexGuard<'_, chains::Chains> {
        self.chains.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The names reference or allow bundle `id` holds, when they were counted as `source` has them.
    pub(crate) fn names_of(&self, id: &str, source: &warn::Source) -> Option<u64> {
        let names = self.names.lock().ok()?;
        names.get(id).filter(|(s, _)| s == source).map(|(_, n)| *n)
    }

    pub(crate) fn remember_names(&self, id: &str, source: warn::Source, names: u64) {
        if let Ok(mut m) = self.names.lock() {
            m.insert(id.to_string(), (source, names));
        }
    }

    /// Drops what is kept for bundles `model` no longer has.
    fn forget_deleted(&self, model: &crate::config::Model) {
        if let Ok(mut m) = self.admissions.lock() {
            m.retain(|id, _| model.bundles.contains_key(id));
        }
        if let Ok(mut m) = self.names.lock() {
            m.retain(|id, _| model.bundles.contains_key(id));
        }
        self.chains().retain(|id| model.bundles.contains_key(id));
    }

    pub(crate) fn remember_admission(&self, bundle: &str, digest: String, a: assemble::CostedAdmission) {
        if let Ok(mut m) = self.admissions.lock() {
            m.insert(bundle.to_string(), (digest, a));
        }
    }
}

impl Compiler {
    /// The time a build stamps on its head and deltas: `clock`'s.
    pub fn now(&self, clock: &crate::clock::Clock) -> String {
        #[cfg(feature = "testkit")]
        if let Some(t) = self.fixed_time.lock().ok().and_then(|g| g.clone()) {
            return t;
        }
        clock.now_ts()
    }

    /// The rows per step of urlfilter's exact filing.
    pub(crate) fn order_rows(&self) -> usize {
        #[cfg(feature = "testkit")]
        if let Some(n) = self.order_rows.lock().ok().and_then(|g| *g) {
            return n;
        }
        build::ORDER_ROWS_PER_STEP
    }

    /// Sets the rows per step of urlfilter's exact filing (tests: several pages on a small
    /// bundle; `None`: the default).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_order_rows(&self, n: Option<usize>) {
        if let Ok(mut g) = self.order_rows.lock() {
            *g = n.map(|n| n.max(1));
        }
    }

    /// The rows (or work) per step for a bounded phase whose default is `default`.
    pub fn step_rows(&self, default: usize) -> usize {
        #[cfg(feature = "testkit")]
        if let Some(n) = self.step_rows.lock().ok().and_then(|g| *g) {
            return n;
        }
        default
    }

    /// Sets the rows (or work) per step of the IP pass, the re-rank, the bundle-wide inputs and
    /// the pattern admission (tests: many steps on a small bundle; `None`: the defaults).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_step_rows(&self, n: Option<usize>) {
        if let Ok(mut g) = self.step_rows.lock() {
            *g = n.map(|n| n.max(1));
        }
    }

    /// Makes every build stamp `t` (tests: identical inputs give byte-identical blobs).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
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
            if g.waits(bundle) {
                // The last of its feeds to settle submits it.
                None
            } else if g.queued.contains(bundle) {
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

    /// Holds the builds of `bundles` until `feed` settles ([`Self::feed_settled`]): its accepted
    /// file is being read again by a new parser, and a build now would only be repeated. A build
    /// already queued or running goes on.
    pub(crate) fn wait_for_feed(&self, feed: &str, bundles: &[String]) {
        if let Ok(mut g) = self.inner.lock() {
            for b in bundles {
                g.waiting.entry(b.clone()).or_default().insert(feed.to_string());
            }
        }
    }

    /// Submits what waited only for `feed`.
    pub(crate) fn feed_settled(&self, cx: &BuildCx, feed: &str) {
        let ready: Vec<(String, Priority)> = {
            let Ok(mut g) = self.inner.lock() else { return };
            let mut free = Vec::new();
            g.waiting.retain(|bundle, feeds| {
                if feeds.remove(feed) && feeds.is_empty() {
                    free.push(bundle.clone());
                }
                !feeds.is_empty()
            });
            free.retain(|b| g.requests.contains_key(b));
            free.into_iter()
                .map(|b| {
                    let p = g.priorities.get(&b).copied().unwrap_or(Priority::P0);
                    (b, p)
                })
                .collect()
        };
        for (bundle, p) in ready {
            self.request(cx, &bundle, Request::default(), p);
        }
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

    /// True when more than background work waits for the running build of `bundle` to end.
    pub(crate) fn update_waits(&self, bundle: &str) -> bool {
        self.inner.lock().is_ok_and(|g| {
            g.requests.contains_key(bundle)
                && !g.waits(bundle)
                && g.priorities.get(bundle).is_some_and(|p| *p < Priority::P2)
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
        if g.requests.contains_key(bundle) && !g.queued.contains(bundle) && !g.waits(bundle) {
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
                g.running.contains(bundle) || g.queued.contains(bundle) || g.requests.contains_key(bundle)
            })
            .unwrap_or(false)
    }

    /// The bundles a build of runs or waits.
    pub fn busy_bundles(&self) -> HashSet<String> {
        self.inner
            .lock()
            .map(|g| {
                g.running
                    .iter()
                    .chain(&g.queued)
                    .chain(g.requests.keys())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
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
/// rows go, and a retry is scheduled. The retry doesn't rank: a re-rank that failed (`ranked`) waits
/// for the next one asked for, so that one that always fails isn't tried again all the time.
pub async fn fail(cx: &BuildCx, bundle: &str, error: &str, incarnation: Option<i64>, ranked: bool) {
    let b = bundle.to_string();
    let msg = crate::util::sanitize_for_message(error, 1000);
    let alerts = cx.alerts.clone();
    let keys = cx.keys.clone();
    let clock = Arc::clone(&cx.clock);
    // The write may run after this future is gone (a stop): it holds the directory's lock.
    let lock = Arc::clone(&cx.lock);
    let r = cx
        .db
        .write(move |c| {
            let _held = &lock;
            // Stamped inside the write, as the failure is recorded, not when it was queued.
            let now = clock.now_ts();
            let published = crate::store::publish::publish(c, Vec::new(), |tx, swaps| {
                let previous = store::record_failure(tx, &b, incarnation, &msg, &now)?;
                if ranked && let Some(incarnation) = incarnation {
                    store::put_rerank_off(tx, &b, incarnation, 0)?;
                }
                store::clear_work(tx, &b)?;
                let mut ch = Changes::default();
                // A bundle deleted meanwhile raises nothing: its retirement follows.
                if let Some(previous) = previous {
                    // No build of the bundle as defined now has completed, so no scan of it raised
                    // its public-suffix or cancellation warnings, and no build of it left shards or
                    // a key set: any under its id are a deleted bundle's, whose retirement skips
                    // this row (the id was reused before it retired). The warnings resolve, and
                    // can't be reopened, rather than read as current; the shards and key set go,
                    // rather than read as this bundle's data.
                    if previous == store::Previous::None {
                        guard::retire_public_suffix(tx, &alerts, &b, &mut ch)?;
                        guard::retire_cancellations(tx, &alerts, &b, &mut ch)?;
                        guard::retire_build_warnings(tx, &alerts, &b, &mut ch)?;
                        for t in ["bundle_shards", "bundle_ip_shards"] {
                            tx.execute(&format!("DELETE FROM {t} WHERE bundle_id = ?1"), [&b])?;
                        }
                        let retired = keys.retire(tx, &b)?;
                        swaps.then(move || retired.install());
                    }
                    let named = names::bundle(&b);
                    let mut title = match previous {
                        store::Previous::Version | store::Previous::Build => {
                            format!("Bundle {named} failed to build; the previous build is retained")
                        }
                        store::Previous::None => {
                            format!("Bundle {named} failed to build; no build has succeeded yet")
                        }
                    };
                    // A build without a version, of a bundle that blocked nothing then, doesn't end that.
                    if previous != store::Previous::Version && crate::lookups::scope::excludes(tx, &b)? {
                        title.push_str(". Lookups that exclude its names pause until its first version");
                    }
                    let spec = RaiseSpec::new(
                        "bundle_build_failed",
                        Severity::Warning,
                        format!("bundle_build_failed:{b}"),
                        title,
                        json!({"bundle": b, "error": msg, "previous": previous}),
                    )
                    .bundle(b.clone());
                    alerts.raise_in(tx, &spec, &mut ch)?;
                }
                Ok(crate::store::publish::Decision::Publish(ch))
            })?;
            alerts.committed(&published.value);
            Ok::<_, anyhow::Error>(published.value)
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

/// A deleted bundle (or one created again since): its compiled state goes (its versions age out
/// with retention, while edges still run them), and its build failure is resolved. With the
/// `incarnation` retired, a build row of another one (the bundle created again has built since)
/// is not the deleted bundle's: nothing is retired. `None` retires what the bundle has. For the
/// bundle's own build, or one that holds the bundle's run.
pub async fn retire(cx: &BuildCx, bundle: &str, incarnation: Option<i64>) -> anyhow::Result<()> {
    retire_as(cx, bundle, incarnation, false).await
}

/// Retires the `incarnation` of a bundle that an earlier read of the configuration no longer
/// defined ([`derive_pending`]), without holding its run. The read may be stale: the bundle may
/// have been created again since, and a build of it may be running or have committed. Nothing is
/// retired while the bundle is defined when the retirement writes: the new bundle's own build or
/// failure replaces the earlier incarnation's row.
pub async fn retire_deleted(cx: &BuildCx, bundle: &str, incarnation: i64) -> anyhow::Result<()> {
    retire_as(cx, bundle, Some(incarnation), true).await
}

async fn retire_as(
    cx: &BuildCx,
    bundle: &str,
    incarnation: Option<i64>,
    only_if_undefined: bool,
) -> anyhow::Result<()> {
    let b = bundle.to_string();
    let alerts = cx.alerts.clone();
    let keys = cx.keys.clone();
    let clock = Arc::clone(&cx.clock);
    let ch = cx
        .db
        .write(move |c| {
            if only_if_undefined && store::incarnation(c, &b)?.is_some() {
                return Ok::<_, anyhow::Error>(None);
            }
            if let Some(inc) = incarnation
                && store::build_row(c, &b)?.is_some_and(|r| r.incarnation != inc)
            {
                return Ok::<_, anyhow::Error>(None);
            }
            let published = crate::store::publish::publish(c, Vec::new(), |tx, swaps| {
                let mut ch = Changes::default();
                guard::retire_public_suffix(tx, &alerts, &b, &mut ch)?;
                guard::retire_cancellations(tx, &alerts, &b, &mut ch)?;
                guard::retire_build_warnings(tx, &alerts, &b, &mut ch)?;
                alerts.resolve_in(
                    tx,
                    &format!("bundle_build_failed:{b}"),
                    Some(&json!({"retired": clock.now_ts()})),
                    &mut ch,
                )?;
                let retired = keys.retire(tx, &b)?;
                swaps.then(move || retired.install());
                for t in ["bundle_shards", "bundle_ip_shards", "bundle_builds"] {
                    tx.execute(&format!("DELETE FROM {t} WHERE bundle_id = ?1"), [&b])?;
                }
                store::clear_work(tx, &b)?;
                Ok(crate::store::publish::Decision::Publish(ch))
            })?;
            // The work files go on the writer, in order with the rows: a build of the bundle
            // created again empties its work in a later write and only then starts its own.
            keys.end_build(&b);
            alerts.committed(&published.value);
            Ok(Some(published.value))
        })
        .await?;
    let Some(ch) = ch else {
        tracing::info!(bundle = %bundle, "the bundle is defined again or built since: nothing is retired");
        return Ok(());
    };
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
            let live = store::incarnations(c)?;
            let mut due = Vec::new();
            for s in &specs2 {
                // The split a build would apply now: a proposed one waits for its dry run.
                let (s, _) = tier::effective_in(c, s, now)?;
                let s = &s;
                let snapshot = spec::snapshot(&entries, s);
                let changed = snapshot.changed_runs;
                // A row of another incarnation is the deleted bundle's: this one never built.
                let row = rows
                    .get(&s.id)
                    .filter(|r| live.get(&s.id) == Some(&r.incarnation));
                let behind = match row {
                    None => true,
                    Some(r) => {
                        r.definition_hash != s.def_hash
                            || r.status != "ok"
                            || !spec::feeds_up_to_date(&r.feed_runs, &changed)
                            || r.state.ignores != s.ignores
                            || ignore::read_otherwise(&entries, &s.ignores, &snapshot.runs, &r.state)
                            // The re-rank its last build asked for hasn't run.
                            || r.state.tier.as_ref().is_some_and(|t| !t.hold_for(s))
                    }
                };
                if behind {
                    due.push((s.id.clone(), Priority::P0));
                } else if row.is_some_and(|r| r.reranks_put_off > 0) {
                    // Only its re-rank is due, which feed runs go before.
                    due.push((s.id.clone(), Priority::P2));
                }
            }
            let ids: HashSet<&str> = specs2.iter().map(|s| s.id.as_str()).collect();
            let gone: Vec<(String, i64)> = rows
                .iter()
                .filter(|(k, _)| !ids.contains(k.as_str()))
                .map(|(k, r)| (k.clone(), r.incarnation))
                .collect();
            Ok::<_, anyhow::Error>((due, gone))
        })
        .await?;
    for (b, inc) in &gone {
        retire_deleted(cx, b, *inc).await?;
    }
    for (b, priority) in &due {
        cx.compiler.request(
            cx,
            b,
            Request {
                reasons: [reason.to_string()].into(),
                ..Request::default()
            },
            *priority,
        );
    }
    // A changed tier or `hot_max_mib` is dry run as soon as it is seen (bundles.md §2 Tiering).
    tier::submit_dry_runs(cx).await;
    Ok(due.len())
}

/// Empties the work tables of builds a stop interrupted, which start over; their work files went as
/// the state was opened. Only before the heavy lane's worker starts: a build that runs has its own
/// work there. Without rows it writes nothing, which a full disk would refuse: SQLite writes a page
/// for a `DELETE` without a condition even when the table is empty.
pub async fn clear_interrupted(db: &crate::db::Db) -> anyhow::Result<()> {
    db.write(|c| {
        for t in store::WORK_TABLES {
            if c.query_row(&format!("SELECT EXISTS (SELECT 1 FROM {t})"), [], |r| r.get(0))? {
                c.execute(&format!("DELETE FROM {t}"), [])?;
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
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

/// Starts the compiler: registers with the feeds' dirty set, builds what is behind, and keeps the
/// triggers and timers running. Builds may run by now ([`clear_interrupted`]).
pub async fn start(core: &SharedState) -> anyhow::Result<()> {
    let cx = &BuildCx::of(core);
    core.feeds.dirty().set_sink(Box::new(Sink(Arc::downgrade(core))));
    // Subscribed before `derive_pending` reads the model: a change committed meanwhile is seen again by
    // the watch below, never missed.
    let config = cx.config.subscribe();
    let start_generation = *config.borrow();
    let n = derive_pending(cx, "start").await?;
    if n > 0 {
        tracing::info!(bundles = n, "bundles behind their feeds or definition build now");
    }
    // A damaged key set (found at start, or by a read or the scrub later) builds its bundle in
    // full (decision 0003, Start-up), whatever else the bundle waits for but its feeds' parser
    // replays; other bundles' builds go on as before.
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
            // A changed safety-check setting, feed category/unassigned state, or allow/block pairing
            // re-checks affected warnings.
            if let Ok(model) = cx.config.model().await {
                cx.compiler.forget_deleted(&model);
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
                    warn::pairing_changed(&cx, d, model.settings.safety_checks.major_sites).await;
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
                    .filter(|(_, at)| **at <= now)
                    .map(|(b, _)| b.clone())
                    .collect();
                for b in &retry {
                    g.retry_at.remove(b);
                }
                let resubmit: Vec<(String, Priority)> = g
                    .requests
                    .keys()
                    .filter(|b| !g.running.contains(*b) && !g.queued.contains(*b) && !g.waits(b))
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

/// Deduplicated compiled totals for a bundle across DNS keys, patterns, IP runs, browser rules,
/// and original Suricata signatures.
#[derive(Clone, Debug, Default, serde::Serialize, schemars::JsonSchema)]
pub struct CompiledTotals {
    pub dns_keys: u64,
    pub hot_keys: u64,
    pub cold_keys: u64,
    pub wildcard_patterns: u64,
    pub regex_patterns: u64,
    pub rich_rules: u64,
    pub ip_runs: u64,
    pub browser_rules: u64,
    pub suricata_signatures: u64,
}

/// Compact build result for the bundle overview.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct PatternNotice {
    pub dropped: usize,
    pub used_percent: f64,
    pub budget_mib: usize,
    pub recommended_mib: Option<u64>,
}

/// What the UI shows for one bundle.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct BundleStatus {
    pub bundle: String,
    pub purpose: String,
    /// `ok`, `failed`, or `never` (not built yet).
    pub status: String,
    pub error: Option<String>,
    /// When the last build failed (null unless `status` is `failed`).
    pub failed_at: Option<String>,
    /// How many builds of the bundle ended with a version or a failure: `status` is the last
    /// one's. It only grows while the bundle is defined, so a build asked for when it was `n`
    /// has ended once a status read after the request shows more than `n` and no build running
    /// or waiting.
    pub attempt: i64,
    /// A build is running or waiting.
    pub building: bool,
    /// The head core names (null: no edge bundle, or none yet).
    pub head: Option<String>,
    pub built_at: Option<String>,
    /// The feed runs the last build read, by feed id.
    pub feed_runs: BTreeMap<String, i64>,
    /// Member feeds whose entries changed after the last build's recorded run (or that are not in
    /// the last build yet). Empty when the built version already holds every member's current
    /// entries.
    pub behind_feeds: Vec<String>,
    /// Member feeds with entries another version of core's parser made (`FeedStatus.parser` says
    /// why). Left out when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub earlier_parser_feeds: Vec<String>,
    /// The last build's counts and sizes.
    pub stats: Option<serde_json::Value>,
    /// Deduplicated compiled totals for this bundle across DNS keys, patterns, IP runs, browser
    /// rules, and original Suricata signatures.
    pub compiled_totals: CompiledTotals,
    /// Present while the last successful build was near or over its pattern budget.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_notice: Option<PatternNotice>,
    /// What a failed build leaves (with `status` `failed`: what the last one left): `version`, a
    /// built head is retained; `build`, an earlier build without an edge version; `none`, no
    /// build has succeeded yet. Core keeps no publication history, so `version` does not say
    /// that edges run it.
    pub previous: store::Previous,
    /// The browser list's URL path on the downloads port (`services` in GET identity), when the
    /// bundle has one.
    pub browser_list: Option<String>,
    /// The Suricata rules file's URL path on the downloads port, when the bundle's `suricata`
    /// feeds have signatures, or had some once when it was fetched (it is then served empty).
    pub rules_file: Option<String>,
    /// Open guardrail and build alerts of the bundle.
    pub open_alerts: i64,
}

/// Every bundle's status.
pub async fn statuses(cx: &BuildCx) -> anyhow::Result<Vec<BundleStatus>> {
    let model = cx.config.model().await?;
    // Which builds run or wait is taken before the rows are read: a build that is not busy here
    // has its outcome in them.
    let busy = cx.compiler.busy_bundles();
    let model_for_states = model.clone();
    let (rows, rule_files, bundle_sig_counts, browser_counts, unlike_parser) = cx
        .db
        .read(move |c| {
            let live = store::incarnations(c)?;
            let mut rows = store::build_rows(c)?;
            rows.retain(|b, r| live.get(b) == Some(&r.incarnation));
            let sig_counts = crate::feeds::suricata_sigs::active_counts_by_feed(c)?;
            let served = crate::lists::rules::served(c)?;
            let mut rule_files: HashMap<String, String> = HashMap::new();
            let mut bundle_sig_counts: HashMap<String, u64> = HashMap::new();
            for d in model_for_states.bundles.values() {
                if let Some(path) = crate::lists::rules::url_path(d, &model_for_states, &sig_counts, &served)
                {
                    rule_files.insert(d.id.clone(), path);
                }
                let sig_feeds = crate::lists::rules::rules_feeds(d, &model_for_states);
                let populated: Vec<&str> = sig_feeds
                    .iter()
                    .map(String::as_str)
                    .filter(|f| sig_counts.contains_key(*f))
                    .collect();
                let count = match populated.as_slice() {
                    [] => 0,
                    [single] => sig_counts.get(*single).copied().unwrap_or(0),
                    many => crate::feeds::suricata_sigs::distinct_count_for_feeds(c, many)?,
                };
                if count > 0 {
                    bundle_sig_counts.insert(d.id.clone(), count);
                }
            }
            let mut st_bl =
                c.prepare("SELECT target, stats_json FROM browser_lists WHERE kind = 'bundle'")?;
            let browser_counts: HashMap<String, u64> = st_bl
                .query_map([], |r| {
                    let target: String = r.get(0)?;
                    let sj: Option<String> = r.get(1)?;
                    let rules = sj
                        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                        .and_then(|v| v.get("rules").and_then(serde_json::Value::as_u64))
                        .unwrap_or(0);
                    Ok((target, rules))
                })?
                .collect::<rusqlite::Result<_>>()?;
            Ok::<_, anyhow::Error>((
                rows,
                rule_files,
                bundle_sig_counts,
                browser_counts,
                crate::feeds::replay::unlike_parser_feeds(c)?,
            ))
        })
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
            let changed = spec::snapshot(&cx.entries, &s).changed_runs;
            let feed_runs = r.map(|r| r.feed_runs.clone()).unwrap_or_default();
            let behind_feeds = spec::behind_feeds(&feed_runs, &changed);
            let stats = r.and_then(|r| r.stats.clone());
            let stat_u64 = |k: &str| {
                stats
                    .as_ref()
                    .and_then(|v| v.get(k))
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
            };
            let hot_keys = stat_u64("hot_keys");
            let cold_keys = stat_u64("cold_keys");
            let regex_patterns = stat_u64("regex_patterns");
            let wildcard_patterns = stat_u64("wildcard_patterns");
            let compiled_totals = CompiledTotals {
                dns_keys: hot_keys.saturating_add(cold_keys),
                hot_keys,
                cold_keys,
                wildcard_patterns,
                regex_patterns,
                rich_rules: stat_u64("rich_rules"),
                ip_runs: stat_u64("ip_runs"),
                browser_rules: if s.has_browser_list() {
                    browser_counts.get(&d.id).copied().unwrap_or(0)
                } else {
                    0
                },
                suricata_signatures: bundle_sig_counts.get(&d.id).copied().unwrap_or(0),
            };
            BundleStatus {
                bundle: d.id.clone(),
                purpose: d.purpose.as_str().into(),
                status: r.map_or("never".into(), |r| r.status.clone()),
                error: r.and_then(|r| r.error.clone()),
                failed_at: r.and_then(|r| r.failed_at.clone()),
                attempt: r.map_or(0, |r| r.attempt),
                building: busy.contains(&d.id),
                head: r.and_then(|r| r.head_id.clone()),
                built_at: r.and_then(|r| r.built_at.clone()),
                feed_runs,
                behind_feeds,
                earlier_parser_feeds: s
                    .members
                    .iter()
                    .map(|m| m.feed.clone())
                    .filter(|f| unlike_parser.contains(f))
                    .collect(),
                pattern_notice: stats
                    .as_ref()
                    .and_then(|v| serde_json::from_value(v.get("pattern_notice")?.clone()).ok()),
                stats,
                compiled_totals,
                previous: r.map_or(store::Previous::None, store::BuildRow::previous),
                browser_list: s.has_browser_list().then(|| format!("/lists/{}.txt", d.id)),
                rules_file: rule_files.get(&d.id).cloned(),
                open_alerts: open.get(&d.id).copied().unwrap_or(0),
            }
        })
        .collect())
}
