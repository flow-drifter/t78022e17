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
//! Nothing here sleeps: a condition is checked again only when core changed something it
//! signals. So a condition must depend only on state that changes together with one of the
//! signals: a build, a heavy job (feed runs, retention), an edge config render, or a
//! configuration commit and the reactions to it. For other state, such as an edge's session or
//! a download server's requests, wait on that component's own signal, or use `bundles::wait`,
//! which polls.
//!
//! **Manual time.** Start a core with `StartOptions { time: Some(ManualTime::new()), .. }` (or
//! [`super::start_core_at`]). The compiler's failure retries, the times its builds and failures
//! record, bundle retention and its tier dry runs' timestamps and decisions then follow that
//! clock: `m.advance(RETRY_AFTER)` makes a retry due at once. Everything else still runs in real
//! time, including the feeds' 10 s dirty-set debounce, the heavy lane's aging and the edge
//! publisher. `picket_core::clock` lists what follows the clock.

use std::future::Future;
use std::time::Duration;

use picket_core::compiler::BuildEvent;
use picket_core::state::SharedState;
use tokio::sync::{broadcast, watch};

use super::Core;

/// The longest a helper here waits. It is far past any build these tests make, even on a loaded
/// CI machine, so reaching it means the awaited thing will never happen.
pub const LIMIT: Duration = Duration::from_secs(600);

/// Core's change signals.
pub struct Signals {
    state: SharedState,
    heavy: watch::Receiver<u64>,
    compiler: watch::Receiver<u64>,
    publisher: watch::Receiver<u64>,
    config: watch::Receiver<u64>,
    feeds_seen: watch::Receiver<u64>,
    feeds_submissions: watch::Receiver<u64>,
    edges_seen: watch::Receiver<u64>,
    dirty: watch::Receiver<u64>,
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
            feeds_submissions: state.feeds.submissions_activity(),
            edges_seen: state.edges.config_seen.subscribe(),
            dirty: state.feeds.dirty().activity(),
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
                self.feeds_submissions.borrow_and_update();
                self.edges_seen.borrow_and_update();
                self.dirty.borrow_and_update();
                if check().await {
                    return;
                }
                tokio::select! {
                    r = self.heavy.changed() => gone(r),
                    r = self.compiler.changed() => gone(r),
                    r = self.publisher.changed() => gone(r),
                    r = self.config.changed() => gone(r),
                    r = self.feeds_seen.changed() => gone(r),
                    r = self.feeds_submissions.changed() => gone(r),
                    r = self.edges_seen.changed() => gone(r),
                    r = self.dirty.changed() => gone(r),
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
        "compiler {:?}; heavy lane running {:?}, {} queued; configuration generation {}, acted on by the compiler {}, the feeds {}, the edges {}; feeds submissions idle: {}; dirty bundles {:?} (idle: {}); edge publisher idle: {} (stop_outcome: {:?})",
        s.compiler.pending(),
        h.running,
        s.scheduler.heavy.depth(),
        *s.config.subscribe().borrow(),
        s.compiler.config_seen(),
        s.feeds.config_seen().get(),
        s.edges.config_seen.get(),
        s.feeds.submissions_idle(),
        s.feeds.dirty().pending().keys().collect::<Vec<_>>(),
        s.feeds.dirty().idle(),
        s.edges.publisher.idle(),
        s.edges.publisher.stop_outcome(),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct IdleEpoch {
    config: u64,
    compiler: u64,
    heavy: u64,
    feeds_seen: u64,
    feeds_submissions: u64,
    edges_seen: u64,
}

fn idle_epoch(s: &SharedState) -> IdleEpoch {
    IdleEpoch {
        config: *s.config.subscribe().borrow(),
        compiler: *s.compiler.activity().borrow(),
        heavy: *s.scheduler.heavy.activity().borrow(),
        feeds_seen: s.feeds.config_seen().get(),
        feeds_submissions: *s.feeds.submissions_activity().borrow(),
        edges_seen: s.edges.config_seen.get(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SettledEpoch {
    idle: IdleEpoch,
    publisher: u64,
    dirty: u64,
}

fn settled_epoch(s: &SharedState) -> SettledEpoch {
    SettledEpoch {
        idle: idle_epoch(s),
        publisher: *s.edges.publisher.activity().borrow(),
        dirty: *s.feeds.dirty().activity().borrow(),
    }
}

/// True when no build is requested, queued or running, the heavy lane is empty and idle, no
/// spawned feed submission awaits admission, and the compiler, the feeds and the edges have acted
/// on the current configuration. Each subscriber queues or tracks the work a commit sets off
/// before marking that generation seen, so acknowledgments are checked before the queues and the
/// signal epoch is verified unchanged afterwards so a torn sample across a commit, acknowledgment
/// or hand-off never passes as idle.
pub fn is_idle(s: &SharedState) -> bool {
    let before = idle_epoch(s);
    if s.compiler.config_seen() < before.config
        || s.feeds.config_seen().get() < before.config
        || s.edges.config_seen.get() < before.config
    {
        return false;
    }
    if !s.feeds.submissions_idle() || !s.compiler.idle() || !s.scheduler.heavy.idle() {
        return false;
    }
    idle_epoch(s) == before
}

/// True when [`is_idle`] holds, no bundle waits in or is leaving the feeds' dirty set, and the
/// edge publisher is idle — all sampled consistently across signal epochs.
pub fn is_settled(s: &SharedState) -> bool {
    let before = settled_epoch(s);
    if s.compiler.config_seen() < before.idle.config
        || s.feeds.config_seen().get() < before.idle.config
        || s.edges.config_seen.get() < before.idle.config
    {
        return false;
    }
    if !s.feeds.submissions_idle()
        || !s.feeds.dirty().idle()
        || !s.compiler.idle()
        || !s.scheduler.heavy.idle()
        || !s.edges.publisher.idle()
    {
        return false;
    }
    settled_epoch(s) == before
}

/// Pauses the log analysis loop and waits until it has parked. `set_paused` alone leaves a turn
/// that already passed its pause check running to its end, and that turn submits the tiering dry
/// runs due (`logs::analysis`, every `DRY_RUN_EVERY`, and at its first turn): one the test hasn't
/// accounted for. The wake makes the loop take a turn that sees the pause, so once it goes idle
/// after that, any earlier turn is over. The pause is set before the turns are counted: counted
/// first, a turn could start unpaused in between and an idle published before it would pass for
/// the parked loop.
pub async fn park_analysis(c: &Core) {
    let analysis = &c.state.analysis;
    analysis.set_paused(true);
    let before = analysis.turns();
    analysis.wake([]);
    tokio::time::timeout(LIMIT, analysis.idle_after(before))
        .await
        .expect("the paused analysis loop parks");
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

/// Drives core's startup and follow-up work to its end: [`is_idle`], with no bundle waiting in
/// the feeds' dirty set and the edge publisher idle. A bundle in the dirty set is handed to the
/// compiler at once instead of after its 10 s debounce. Otherwise its build could land in the
/// middle of the test. The system bundles' first builds publish new config objects, so a test
/// that counts `changed` messages waits for them first. On a loaded machine they run late.
pub async fn settled(c: &Core) {
    let s = c.state.clone();
    Signals::of(&s)
        .until("core's startup work to settle", || {
            let s = s.clone();
            async move {
                let before = settled_epoch(&s);
                if s.compiler.config_seen() < before.idle.config
                    || s.feeds.config_seen().get() < before.idle.config
                    || s.edges.config_seen.get() < before.idle.config
                {
                    return false;
                }
                let dirty = s.feeds.dirty();
                if !dirty.pending().is_empty() {
                    // The compiler's request wakes the wait.
                    dirty.flush();
                    return false;
                }
                if !s.feeds.submissions_idle()
                    || !dirty.idle()
                    || !s.compiler.idle()
                    || !s.scheduler.heavy.idle()
                    || !s.edges.publisher.idle()
                {
                    return false;
                }
                // Re-check dirty after heavy/compiler/publisher: a feed run could have marked
                // a bundle dirty right before the heavy lane went idle.
                if !dirty.pending().is_empty() {
                    dirty.flush();
                    return false;
                }
                if !dirty.idle() {
                    return false;
                }
                settled_epoch(&s) == before
            }
        })
        .await;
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
