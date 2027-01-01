//! Background queues on the existing light and heavy lanes (decision 0120).
//!
//! Implement [`ItemQueue`] to select ordered candidates, evaluate gates and apply results
//! to the component's own store. The same bounded turn is callable by tests and by [`run`].
//! Take a [`Claims`] guard before dispatch, and move it into the lane future. Check gates
//! before dispatch and before I/O. A refused lane submission leaves durable work ready.
//! An admission batch merges existing keys first and charges new keys to [`Capacity`] on
//! the writer. Emit drops with the transaction that discards the work.
//!
//! Apply commits before acknowledging a particular admission or scan cursor. A retry or
//! a gate leaves its acknowledgement pending. A restart reconstructs work from the owning
//! table or cursor. Heavy jobs keep their priority scheduler.
//!
//! Choose a stable ID and register the queue in [`registry::ALL`]. Expose ready and delayed
//! units, actual in-flight work and the oldest ready time through [`report::QueueReport`].
//! Share [`WaitingReason`] with component status. Charge a failed call through [`RetryBudget`],
//! calculate retries with [`Backoff`] and compare retention against [`expiry_cutoff`].
//! An observed lookup snapshots its generation, row version, need and due re-checks on claim.
//! A successful same-kind merge can share its answer. Mid-call re-checks stay queued.
//! Publish only after the transaction and supersede detached or stale-generation observers.
//! Test with a direct turn, a controlled clock, a request receipt or a committed scan cursor.

pub mod registry;
pub mod report;
pub mod scan;

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use schemars::JsonSchema;
use serde::Serialize;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::scheduler::{LightLane, LightSlot};
use crate::state::SharedState;
use std::sync::PoisonError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WaitingReason {
    RateLimited,
    ProviderBusy,
    CircuitOpen,
    InvalidCredentials,
    /// DNSSEC checks that need a request wait for a reachable member of `dnssec.group` (#72).
    UpstreamUnreachable,
    /// The module of a lookup provider is a plugin that is missing, or pauses after a crash.
    WaitingForPlugin,
    /// Core has no route to a lookup provider or an upstream of the cross-check, or to the proxy it is reached through.
    WaitingForRoute,
    ClockUnsynchronised,
    Scheduled,
    RetryBackoff,
    LaneFull,
    Disabled,
    NotConfigured,
}

/// Select and apply one bounded turn. The returned delay is the next time to check if
/// no admission, gate change or released claim wakes the queue first.
pub trait ItemQueue: Send + Sync + 'static {
    fn wake(state: &SharedState) -> &Notify;
    fn turn(state: &SharedState) -> impl Future<Output = anyhow::Result<Duration>> + Send;
}

/// How long a queue waits after a turn that failed, and holds a claim whose work couldn't start: the
/// release of a claim wakes the queue, which would otherwise try again at once.
pub const FAILED_WAIT: Duration = Duration::from_secs(5);

/// Waits [`FAILED_WAIT`], or until core stops.
pub async fn wait_after_failure(state: &crate::state::AppState) {
    tokio::select! {
        () = state.shutdown.cancelled() => {}
        () = state.clock.sleep_until(state.clock.instant() + FAILED_WAIT) => {}
    }
}

pub async fn run<Q: ItemQueue>(state: SharedState) {
    loop {
        if state.shutdown.is_cancelled() {
            return;
        }
        let gate = state.clock.sync_changed.notified();
        tokio::pin!(gate);
        gate.as_mut().enable();
        let delay = match Q::turn(&state).await {
            Ok(delay) => delay,
            Err(error) => {
                tracing::warn!(queue = std::any::type_name::<Q>(), %error, "queue turn failed");
                // The claims it dropped have woken the queue. A wake keeps its permit, and the
                // next turn reads the clock itself, so neither is lost meanwhile.
                wait_after_failure(&state).await;
                continue;
            }
        };
        tokio::select! {
            _ = state.shutdown.cancelled() => return,
            () = &mut gate => {}
            _ = Q::wake(&state).notified() => {}
            _ = state.clock.sleep_until(state.clock.instant() + delay) => {}
        }
    }
}

/// A terminal outcome belongs to a particular admission, after its writer commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion {
    Done,
    Dropped(DropReason),
    Superseded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    Full,
    TooOld,
    Attempts,
    NoLongerApplies,
    /// A daily allowance was used up (a lookup provider's re-checks over `max_per_day`).
    DailyLimit,
    /// Re-checks may take half of the lookup queue, and it is at least half full.
    Rechecks,
}

impl DropReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::TooOld => "too_old",
            Self::Attempts => "attempts",
            Self::NoLongerApplies => "no_longer_applies",
            Self::DailyLimit => "daily_limit",
            Self::Rechecks => "rechecks",
        }
    }

    pub fn metric(self, queue: &str, now: jiff::Timestamp, count: f64) -> crate::metrics::outbox::Item {
        (
            "queue_dropped".into(),
            crate::metrics::labels("", &[("queue", queue), ("reason", self.label())]),
            now.as_millisecond(),
            count,
        )
    }
}

/// A failed attempt either earns a retry deadline or exhausts the queue's budget.
/// Callers decide how to persist terminal domain results (including DNSSEC indeterminate).
pub struct RetryBudget(pub i64);

impl RetryBudget {
    pub fn after_failure(self, previous: i64) -> Result<i64, DropReason> {
        let next = previous.saturating_add(1);
        if next < self.0.max(1) {
            Ok(next)
        } else {
            Err(DropReason::Attempts)
        }
    }
}

/// Compare stored canonical timestamps against this boundary after checking clock sync. Nothing is before it
/// right after a step of the clock ([`crate::clock::Clock::window_start`]).
pub fn expiry_cutoff(clock: &crate::clock::Clock, retention: Duration) -> String {
    crate::util::ts(&clock.window_start(retention))
}

#[derive(Clone, Copy)]
pub struct Backoff {
    pub first: Duration,
    pub cap: Duration,
    pub jitter: bool,
}

impl Backoff {
    pub fn delay(self, failures: u32) -> Duration {
        self.with_factor(
            failures,
            if self.jitter {
                rand::random_range(0.8..=1.2)
            } else {
                1.0
            },
        )
    }

    pub fn with_factor(self, failures: u32, factor: f64) -> Duration {
        self.first
            .saturating_mul(1u32 << failures.saturating_sub(1).min(31))
            .min(self.cap)
            .mul_f64(factor)
    }
}

/// Counts on the writer, from the start of a batch through its final admission.
#[derive(Default, Clone, Debug)]
pub struct Capacity {
    pub total: i64,
    pub shares: BTreeMap<String, i64>,
}

impl Capacity {
    pub fn load(tx: &rusqlite::Transaction<'_>, grouped_counts: &str) -> rusqlite::Result<Self> {
        let mut statement = tx.prepare_cached(grouped_counts)?;
        let shares: BTreeMap<String, i64> = statement
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Self {
            total: shares.values().sum(),
            shares,
        })
    }

    pub fn fits(&self, key: &str, cap: i64, share: i64) -> bool {
        self.total < cap && self.shares.get(key).copied().unwrap_or(0) < share
    }

    pub fn took(&mut self, key: &str) {
        self.total += 1;
        *self.shares.entry(key.to_owned()).or_default() += 1;
    }

    pub fn admit_edge(&mut self, key: &str, cap: i64) -> bool {
        let edges = self.shares.len() + usize::from(!self.shares.contains_key(key));
        let edges = i64::try_from(edges).unwrap_or(i64::MAX).max(1);
        if !self.fits(key, cap, (cap / edges).max(cap / 4).max(1)) {
            return false;
        }
        self.took(key);
        true
    }
}

#[derive(Default, Clone, Copy)]
pub struct Activity {
    pub running: usize,
    pub wait_ms: Option<u64>,
    pub run_ms: Option<u64>,
}

struct Claimed<K> {
    /// The value becomes true when the light lane starts the job.
    keys: HashMap<K, bool>,
    activity: Activity,
}

/// Exclusive keys and the per-queue bound, shared by direct turns and background work.
pub struct Claims<K> {
    state: Mutex<Claimed<K>>,
    /// Wakes the queue's run loop. Its one stored permit belongs to that loop alone.
    pub wake: Notify,
    /// Wakes [`Claims::wait_released`] callers, so they never take the run loop's permit.
    released: Notify,
}

impl<K> Default for Claims<K> {
    fn default() -> Self {
        Self {
            state: Mutex::new(Claimed {
                keys: HashMap::new(),
                activity: Activity::default(),
            }),
            wake: Notify::new(),
            released: Notify::new(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Busy,
    Full,
}

impl<K: Eq + Hash + Clone> Claims<K> {
    pub fn claim(self: &Arc<Self>, key: K, limit: usize) -> Result<Claim<K>, Refused> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.keys.contains_key(&key) {
            return Err(Refused::Busy);
        }
        if state.keys.len() >= limit {
            return Err(Refused::Full);
        }
        state.keys.insert(key.clone(), false);
        Ok(Claim {
            owner: self.clone(),
            key,
            queued: Instant::now(),
            started: None,
        })
    }

    /// Wait until the owner has finished applying the active claim, including post-commit work.
    pub async fn wait_released(&self, key: &K) {
        loop {
            let released = self.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            if !self
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .keys
                .contains_key(key)
            {
                return;
            }
            released.await;
        }
    }

    /// Includes claims waiting for a lane slot as well as running jobs.
    pub(crate) fn count_matching(&self, matches: impl Fn(&K) -> bool) -> usize {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.keys.keys().filter(|key| matches(key)).count()
    }

    pub fn running_keys(&self) -> (Activity, Vec<K>) {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let keys = state
            .keys
            .iter()
            .filter(|(_, running)| **running)
            .map(|(key, _)| key.clone())
            .collect();
        (state.activity, keys)
    }

    pub fn activity(&self) -> Activity {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).activity
    }
}

pub struct Claim<K: Eq + Hash> {
    owner: Arc<Claims<K>>,
    key: K,
    queued: Instant,
    started: Option<Instant>,
}

impl<K: Eq + Hash + Send + Sync + 'static> Claim<K> {
    pub(crate) fn key(&self) -> &K {
        &self.key
    }

    /// Marks an already slotted item as running (several DNSSEC items share a lane slot).
    pub(crate) fn start(&mut self) {
        let started = Instant::now();
        {
            let mut state = self.owner.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(running) = state.keys.get_mut(&self.key) {
                *running = true;
            }
            state.activity.running += 1;
            state.activity.wait_ms = Some(picket_api::duration::as_millis_u64(started - self.queued));
        }
        self.started = Some(started);
    }

    pub fn spawn<F, Fut>(mut self, lane: &LightLane, keys: &[&str], f: F) -> Option<JoinHandle<Fut::Output>>
    where
        F: FnOnce(LightSlot) -> Fut + Send + 'static,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        lane.spawn_slotted(keys, move |slot| async move {
            self.start();
            let result = f(slot).await;
            drop(self);
            result
        })
    }
}

impl<K: Eq + Hash> Drop for Claim<K> {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.keys.remove(&self.key);
        if let Some(started) = self.started {
            state.activity.running -= 1;
            state.activity.run_ms = Some(picket_api::duration::as_millis_u64(started.elapsed()));
        }
        drop(state);
        self.owner.released.notify_waiters();
        self.owner.wake.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn abort_before_first_poll_and_panic_return_both_claims() {
        let claims = Arc::new(Claims::default());
        let lane = LightLane::new(1, 1);
        let job = claims
            .claim(1, 1)
            .unwrap()
            .spawn(&lane, &[], |_| std::future::pending::<()>())
            .unwrap();
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        assert_eq!(lane.depth(), 0);
        let job = claims
            .claim(1, 1)
            .unwrap()
            .spawn(&lane, &[], |_| async { panic!("worker failed") })
            .unwrap();
        assert!(job.await.unwrap_err().is_panic());
        assert_eq!(lane.depth(), 0);
        assert!(claims.claim(1, 1).is_ok());
    }

    /// A release waiter and the run loop each get their wake: the waiter never consumes the
    /// permit an admission left for the loop.
    #[tokio::test]
    async fn a_release_waiter_leaves_the_run_loops_wake() {
        let claims = Arc::new(Claims::default());
        let claim = claims.claim(1, 2).unwrap();
        let mut released = std::pin::pin!(claims.wait_released(&1));
        assert!(futures_util::poll!(&mut released).is_pending());
        claims.wake.notify_one();
        assert!(
            futures_util::poll!(&mut released).is_pending(),
            "an admission's wake"
        );
        let mut run_loop = std::pin::pin!(claims.wake.notified());
        assert!(
            futures_util::poll!(&mut run_loop).is_ready(),
            "the admission's permit is kept"
        );
        drop(claim);
        released.await;
        let mut run_loop = std::pin::pin!(claims.wake.notified());
        assert!(
            futures_util::poll!(&mut run_loop).is_ready(),
            "the release's permit"
        );
    }
}
