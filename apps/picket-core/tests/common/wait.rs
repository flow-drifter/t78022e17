//! Waiting on core's own signals instead of sleeping or polling (#158).
//!
//! A test that sleeps, or polls and then takes a quiet moment for "done", fails or passes with
//! the machine's load. The helpers here wake on what core reports:
//!
//! - [`Signals`] are the heavy lane's, the compiler's and the edge publisher's activity, the
//!   configuration generation, and how far each subscriber that reacts to it in its own task
//!   (the compiler, the feeds, the edges) has caught up. [`Signals::until`] re-checks a condition
//!   after each change to any of them. It panics after [`LIMIT`] with the condition's name and
//!   what core still had pending.
//! - [`idle`] waits until no build is requested, queued or running, the heavy lane is empty and
//!   idle, and the compiler, the feeds and the edges have acted on the current configuration
//!   (builds requested, feed runs queued, edge configs marked for a render). [`settled`] drives
//!   core's pending work to its end. It hands bundles waiting in the feeds' dirty set to the
//!   compiler at once, rather than after their 10 s debounce. It waits for [`idle`], an empty
//!   dirty set and an idle edge publisher.
//! - `compiler.events()` reports how each build ended ([`picket_core::compiler::BuildEvent`]),
//!   including one that found the bundle up to date. [`next_build`] waits for a bundle's next
//!   one. Subscribe before asking for the build.
//!
//! The signal helpers don't sleep: a condition is checked again only when core changed something
//! it signals. So a condition must depend only on state that changes together with one of the
//! signals: a build, a heavy job (feed runs, retention), an edge config render, or a
//! configuration commit and the reactions to it. For other state, such as an edge's session or
//! a download server's requests, wait on that component's own signal, or poll it with a bound.
//!
//! **Bounded polling.** [`poll`], [`poll_within`], [`poll_blocking`] and [`Retry`] are the only
//! places the integration tests sleep on the wall clock, and CI enforces it
//! (`scripts/check-core-test-sleeps.py`). Each re-checks a condition and stops at a deadline.
//! A sleep elsewhere stands in for "the work is done" or "nothing more happens" and passes or
//! fails with the machine's load (decision 0004). For a negative check, wait for what would have
//! done the thing (the run, the build, the render, the response) and then check it didn't, or
//! drive a [`picket_core::clock::ManualTime`] past the deadline.
//!
//! **Manual time.** Start a core with `StartOptions { time: Some(ManualTime::new()), .. }` (or
//! [`super::start_core_at`]). The compiler's failure retries, the times its builds and failures
//! record, its tier dry runs and bundle retention then follow that clock: `m.advance(RETRY_AFTER)`
//! makes a retry due at once. Everything else still runs in real time, including the feeds' 10 s
//! dirty-set debounce, the heavy lane's aging and the edge publisher. `picket_core::clock` lists
//! what follows the clock.

use std::collections::HashMap;
use std::future::Future;
use std::time::{Duration, Instant};

use picket_core::compiler::BuildEvent;
use picket_core::state::SharedState;
use tokio::sync::{broadcast, watch};

use super::Core;

/// The longest a helper here waits. Shorter than nextest's 300 s kill limit so a stalled test
/// panics here with its `pending` diagnostics instead of being killed silently.
pub const LIMIT: Duration = Duration::from_secs(240);

/// Core's change signals.
pub struct Signals {
    state: SharedState,
    heavy: watch::Receiver<u64>,
    compiler: watch::Receiver<u64>,
    publisher: watch::Receiver<u64>,
    config: watch::Receiver<u64>,
    feeds_seen: watch::Receiver<u64>,
    feeds_activity: watch::Receiver<u64>,
    edges_seen: watch::Receiver<u64>,
}

impl Signals {
    pub fn of(state: &SharedState) -> Self {
        Self {
            state: state.clone(),
            heavy: state.scheduler.heavy.activity(),
            compiler: state.compiler.activity(),
            publisher: state.edges.publisher.activity(),
            config: state.config.subscribe(),
            feeds_seen: state.feeds.config_seen().subscribe(),
            feeds_activity: state.feeds.activity(),
            edges_seen: state.edges.config_seen.subscribe(),
        }
    }

    /// Waits until `check` holds. It checks now, then again after each change to a signal. It
    /// panics after [`LIMIT`], naming `what` and core's pending work ([`pending`]).
    pub async fn until<F, Fut>(&mut self, what: &str, mut check: F)
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = bool>,
    {
        let done = tokio::time::timeout(LIMIT, async {
            loop {
                // Marked before the check: a change during it wakes the wait below.
                self.heavy.borrow_and_update();
                self.compiler.borrow_and_update();
                self.publisher.borrow_and_update();
                self.config.borrow_and_update();
                self.feeds_seen.borrow_and_update();
                self.feeds_activity.borrow_and_update();
                self.edges_seen.borrow_and_update();
                if check().await {
                    return;
                }
                tokio::select! {
                    r = self.heavy.changed() => gone(r),
                    r = self.compiler.changed() => gone(r),
                    r = self.publisher.changed() => gone(r),
                    r = self.config.changed() => gone(r),
                    r = self.feeds_seen.changed() => gone(r),
                    r = self.feeds_activity.changed() => gone(r),
                    r = self.edges_seen.changed() => gone(r),
                }
            }
        })
        .await;
        if done.is_err() {
            panic!(
                "{what}: not reached within {} s; core had pending: {}",
                LIMIT.as_secs(),
                pending(&self.state)
            );
        }
    }
}

/// A signal whose sender went away means the core stopped: nothing will change again.
fn gone(r: Result<(), watch::error::RecvError>) {
    if r.is_err() {
        panic!("the core stopped while a test waited on it");
    }
}

/// What core is doing or waiting to do, for failure messages.
pub fn pending(s: &SharedState) -> String {
    let h = s.scheduler.heavy.stats();
    format!(
        "compiler {:?}; heavy lane running {:?}, {} queued; configuration generation {}, acted on by the compiler {}, the feeds {}, the edges {}; busy manual feeds {:?}; dirty bundles {:?}; edge publisher idle: {}",
        s.compiler.pending(),
        h.running,
        s.scheduler.heavy.depth(),
        *s.config.subscribe().borrow(),
        s.compiler.config_seen(),
        s.feeds.config_seen().get(),
        s.edges.config_seen.get(),
        s.feeds.busy_manual_feeds(),
        s.feeds.dirty().pending().keys().collect::<Vec<_>>(),
        s.edges.publisher.idle(),
    )
}

/// True when the compiler, the feeds and the edges have acted on the current configuration, no
/// manual feed run or follow-up is in flight, no build is requested, queued or running, and the
/// heavy lane is empty and idle. Each of them reacts to a commit in its own task, so without
/// their marks a check right after a commit could pass before they queued the work it sets off.
/// The marks are read first: each queues that work before it marks the generation seen, so the
/// queues read after them hold it. Read after the queues, a subscriber could queue its work and
/// mark it seen in between.
pub fn is_idle(s: &SharedState) -> bool {
    let generation = *s.config.subscribe().borrow();
    s.compiler.config_seen() >= generation
        && s.feeds.config_seen().get() >= generation
        && s.edges.config_seen.get() >= generation
        && !s.feeds.manual_busy()
        && s.compiler.idle()
        && s.scheduler.heavy.idle()
}

/// Pauses the log analysis loop and waits until the turn it was in is over. `set_paused` alone
/// leaves a turn that already passed its pause check running to its end, and that turn submits the
/// tiering dry runs due (`logs::analysis`, every `DRY_RUN_EVERY`, and at its first turn): one the
/// test hasn't accounted for. The wake makes the loop take another turn, which starts only once
/// the one before it ended and, counted after the pause was set, sees the pause and does nothing.
/// The pause is set before the turns are counted: counted first, an unpaused turn could start in
/// between and pass for that one.
pub async fn park_analysis(c: &Core) {
    let analysis = &c.state.analysis;
    analysis.set_paused(true);
    let before = analysis.turns();
    analysis.wake([]);
    poll("the paused analysis loop's next turn", || async {
        analysis.turns() > before
    })
    .await;
}

/// Waits for [`is_idle`].
pub async fn idle(c: &Core) {
    let s = c.state.clone();
    Signals::of(&s)
        .until("the compiler and the heavy lane to idle", || {
            let s = s.clone();
            async move { is_idle(&s) }
        })
        .await;
}

/// Bundles whose last successful build recorded an older feed run than a feed's newest
/// content-changing run (`last_changed_run`), mapped to the snapshot's changed runs. Bundles that
/// failed (`status != "ok"`) or never built successfully are skipped so deliberate build failures
/// stay failed without retry loops; definition-hash mismatches are left to the configuration watch.
async fn behind_bundles(s: &SharedState) -> Vec<(String, picket_core::compiler::spec::Runs)> {
    let Ok(model) = s.config.model().await else {
        return Vec::new();
    };
    let specs: Vec<_> = model
        .bundles
        .values()
        .map(|d| picket_core::compiler::spec::Spec::of(d, &model))
        .collect();
    let entries = s.entries.clone();
    s.db.read(move |c| {
        let rows = picket_core::compiler::store::build_rows(c)?;
        let live = picket_core::compiler::store::incarnations(c)?;
        let mut due = Vec::new();
        for spec in &specs {
            let changed = picket_core::compiler::spec::snapshot(&entries, spec).changed_runs;
            let Some(row) = rows
                .get(&spec.id)
                .filter(|r| live.get(&spec.id) == Some(&r.incarnation) && r.status == "ok")
            else {
                continue;
            };
            if !picket_core::compiler::spec::feeds_up_to_date(&row.feed_runs, &changed) {
                due.push((spec.id.clone(), changed));
            }
        }
        Ok::<_, anyhow::Error>(due)
    })
    .await
    .unwrap_or_default()
}

/// Drives core's startup and follow-up work to its end: [`is_idle`], with no bundle waiting in
/// the feeds' dirty set, no successfully built bundle still behind its feeds' current runs, and
/// the edge publisher idle. A bundle in the dirty set is handed to the compiler at once instead
/// of after its 10 s debounce. Otherwise its build could land in the middle of the test. The
/// system bundles' first builds publish new config objects, so a test that counts `changed`
/// messages waits for them first. On a loaded machine they run late.
pub async fn settled(c: &Core) {
    let s = c.state.clone();
    let mut signals = Signals::of(&s);
    // Request each behind bundle at most once per feed-run snapshot so even a build that ends ok
    // without advancing `feed_runs` cannot loop.
    let mut requested: HashMap<String, picket_core::compiler::spec::Runs> = HashMap::new();
    loop {
        signals
            .until("core's startup work to settle", || {
                let s = s.clone();
                async move {
                    let dirty = s.feeds.dirty();
                    let flushed = || {
                        if dirty.pending().is_empty() {
                            return false;
                        }
                        // The compiler's request wakes the wait.
                        dirty.flush();
                        true
                    };
                    // Again after the heavy lane read idle: a feed run that ended in between marked
                    // its bundles dirty first.
                    !flushed() && is_idle(&s) && s.edges.publisher.idle() && !flushed()
                }
            })
            .await;
        let due: Vec<_> = behind_bundles(&s)
            .await
            .into_iter()
            .filter(|(b, runs)| requested.get(b) != Some(runs))
            .collect();
        if due.is_empty() {
            if s.feeds.dirty().pending().is_empty() && is_idle(&s) && s.edges.publisher.idle() {
                return;
            }
            continue;
        }
        let cx = picket_core::compiler::BuildCx::of(&s);
        for (bundle, runs) in due {
            requested.insert(bundle.clone(), runs);
            s.compiler.request(
                &cx,
                &bundle,
                picket_core::compiler::Request {
                    reasons: ["settled".into()].into(),
                    ..Default::default()
                },
                picket_core::scheduler::Priority::P0,
            );
        }
    }
}

/// The next [`BuildEvent`] of `bundle` on `events`. Subscribe with `compiler.events()` before
/// asking for the build. Panics after [`LIMIT`] with core's pending work.
pub async fn next_build(c: &Core, events: &mut broadcast::Receiver<BuildEvent>, bundle: &str) -> BuildEvent {
    let got = tokio::time::timeout(LIMIT, async {
        loop {
            match events.recv().await {
                Ok(e) if e.bundle() == bundle => return e,
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    panic!("missed {n} build events waiting for bundle {bundle}'s")
                }
                Err(broadcast::error::RecvError::Closed) => panic!("the core stopped"),
            }
        }
    })
    .await;
    got.unwrap_or_else(|_| {
        panic!(
            "bundle {bundle}: no build ended within {} s; core had pending: {}",
            LIMIT.as_secs(),
            pending(&c.state)
        )
    })
}

/// How long [`poll`] and [`poll_within`] wait between checks.
const POLL_EVERY: Duration = Duration::from_millis(50);

/// Polls `check` until it holds, for state no core signal covers. Panics after [`LIMIT`], naming
/// `what`.
pub async fn poll<F, Fut>(what: &str, check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    if !poll_within(LIMIT, check).await {
        panic!("{what}: not reached within {} s", LIMIT.as_secs());
    }
}

/// Polls `check` until it holds or `within` passes, and says whether it held. The check runs once
/// more at the deadline.
pub async fn poll_within<F, Fut>(within: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let end = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < end {
        if check().await {
            return true;
        }
        tokio::time::sleep(POLL_EVERY).await;
    }
    check().await
}

/// [`poll`] for a check that blocks (a child process, the file system) outside an async context.
pub fn poll_blocking(what: &str, mut check: impl FnMut() -> bool) {
    let end = Instant::now() + LIMIT;
    while Instant::now() < end {
        if check() {
            return;
        }
        std::thread::sleep(POLL_EVERY * 5);
    }
    if !check() {
        panic!("{what}: not reached within {} s", LIMIT.as_secs());
    }
}

/// Paces the retries of an action that failed for a reason outside the test (a busy database, a
/// lock another test's child process briefly holds), waiting longer each time up to a deadline.
pub struct Retry {
    end: tokio::time::Instant,
    wait: Duration,
    max: Duration,
}

impl Retry {
    /// Waits `first` before the first retry, doubling up to `max`, for `within` in all.
    pub fn new(within: Duration, first: Duration, max: Duration) -> Self {
        Self {
            end: tokio::time::Instant::now() + within,
            wait: first,
            max,
        }
    }

    /// Waits before the next try and says whether to make it: false, without waiting, once the
    /// wait would end past the deadline.
    pub async fn again(&mut self) -> bool {
        if tokio::time::Instant::now() + self.wait > self.end {
            return false;
        }
        tokio::time::sleep(self.wait).await;
        self.wait = (self.wait * 2).min(self.max);
        true
    }
}
