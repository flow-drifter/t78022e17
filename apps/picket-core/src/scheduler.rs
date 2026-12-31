//! Job lanes (core.md §3).
//!
//! | Lane | Concurrency |
//! |---|---|
//! | realtime | not queued: plain `tokio::spawn` (sessions, ingest, UI, alerts) |
//! | [`LightLane`] | 8 in total, plus per-key (per-provider) limits |
//! | [`HeavyLane`] | 1 at a time, and small jobs beside a long build's step; priority queue P0–P3 |
//!
//! Heavy jobs run in **steps** ([`HeavyJob::step`]) and the lane re-checks the queue between
//! steps, so a P0 delta runs between two shards of a P2 rebuild. A job that finds only
//! once it runs that it is a large one goes on at a lower priority ([`HeavyJob::large`]). Some
//! steps of a build take longer the larger its bundle is, so P0 jobs that allow it run **beside**
//! a build that takes long ([`HeavyJob::lets_small_jobs_in`], [`HeavyJob::runs_beside`]): how long
//! a saved rule waits doesn't depend on the size of a bundle. A queued job of the same kind
//! for the same target is **replaced** (coalesced), not duplicated. A job that has started is
//! not queued: a newer one of its kind and target waits behind it and it keeps its progress,
//! unless it says a newer one makes its remaining steps useless ([`HeavyJob::supersedable`]).
//! A waiting job **ages** one priority level per 10 min of waiting, up to P1; time spent running
//! its steps doesn't count (core.md §3). Feed → bundle builds are **debounced** 10 s
//! ([`Debouncer`]). Admission is bounded: a job that doesn't fit is dropped and counted.
//!
//! At shutdown the heavy worker **closes** the lane ([`HeavyLane::close`]): admission stops,
//! reserved places included, and the queued jobs are dropped, so nothing they hold (the core's
//! state, and with it the data directory's lock) outlives the core. Work they leave unfinished
//! is picked up at the next start (a feed run left open published nothing and is forgotten then).

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::hash::Hash;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::FutureExt;
use serde::Serialize;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Heavy-lane priorities; P0 runs first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Priority {
    /// Incremental bundle deltas, saved manual lists, verdict-set deltas, browser-list rewrites. A
    /// job that turns out large goes on at a lower priority ([`HeavyJob::large`]).
    P0 = 0,
    /// Feed parse, ingest and diff.
    P1 = 1,
    /// Full shard rebuilds, compaction, verdict-set base rebuilds, the daily re-rank.
    P2 = 2,
    /// Retention deletes, `incremental_vacuum`, `ANALYZE`.
    P3 = 3,
}

/// What a step left to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    More,
    Done,
}

/// A heavy job, run one step at a time.
pub trait HeavyJob: Send + 'static {
    /// The job kind (e.g. `bundle_delta`), for coalescing and metrics.
    fn kind(&self) -> &str;
    /// The target (e.g. the bundle id); same kind + target coalesce.
    fn target(&self) -> &str;
    /// Current phase, when the job can name the work in its next bounded step.
    fn phase(&self) -> Option<&str> {
        None
    }

    /// The priority a P0 job goes on at once it knows that it is no small change; `None` until
    /// then. As P2 it goes before the jobs queued at P2, and it runs beside no other.
    fn large(&self) -> Option<Priority> {
        None
    }
    /// True when small jobs may run beside the next step, should the job take long: everything it
    /// reads that they could change is pinned.
    fn lets_small_jobs_in(&self) -> bool {
        false
    }
    /// True when the job may run beside a step of another one that takes long
    /// ([`HeavyJob::lets_small_jobs_in`]), while it is P0.
    fn runs_beside(&self) -> bool {
        false
    }

    /// Runs one bounded step (one shard, one chunk).
    fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>>;
    /// True when a newer job of the same kind and target makes this one's remaining steps
    /// useless (a rebuild whose inputs changed): the newer job then replaces it between steps.
    /// By default a started job runs to its end and the newer one waits behind it.
    fn supersedable(&self) -> bool {
        false
    }
}

/// A one-step heavy job from a closure.
pub struct FnJob<F> {
    kind: String,
    target: String,
    f: Option<F>,
}

impl<F, Fut> FnJob<F>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    pub fn new(kind: impl Into<String>, target: impl Into<String>, f: F) -> Self {
        Self {
            kind: kind.into(),
            target: target.into(),
            f: Some(f),
        }
    }
}

impl<F, Fut> HeavyJob for FnJob<F>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    fn kind(&self) -> &str {
        &self.kind
    }
    fn target(&self) -> &str {
        &self.target
    }
    fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
        let f = self.f.take();
        Box::pin(async move {
            if let Some(f) = f {
                f().await?;
            }
            Ok(Step::Done)
        })
    }
}

/// The result of a submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submitted {
    Queued,
    /// A queued job of the same kind and target was replaced.
    Coalesced,
    /// The queue was full; the job was dropped and counted.
    Dropped,
}

struct Entry {
    base: Priority,
    /// When the job was first queued: the order among equal priorities.
    enqueued: Instant,
    /// When its current wait began (first queued, or put back after a step).
    wait_start: Instant,
    /// Time spent waiting before the current wait: aging counts waiting only (core.md §3).
    waited: Duration,
    /// Time spent running its steps.
    ran: Duration,
    /// Queued at P0, and [large](HeavyJob::large).
    was_p0: bool,
    /// It has run a step: no longer replaced by a newer submission.
    started: bool,
    /// When its first step began (a job run's duration, [`JobRun::ms`]).
    first_step: Option<Instant>,
    completed_steps: u64,
    seq: u64,
    job: Box<dyn HeavyJob>,
}

impl Entry {
    /// The order at `priority`, its own now: the time queued, after the large jobs that were P0
    /// among those that are P2.
    fn order(&self, priority: u8) -> (u8, bool, Instant, u64) {
        let first = self.was_p0 && priority == Priority::P2 as u8;
        (priority, !first, self.enqueued, self.seq)
    }

    fn key(&self) -> (String, String) {
        (self.job.kind().to_string(), self.job.target().to_string())
    }
}

/// A heavy job's run as the lane reports it to its observer ([`HeavyLane::observe`]): when it
/// takes its first step, and when it ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobRun {
    /// The lane's id of this run (its queue entry's sequence number): a run's start and end carry
    /// the same one, and another run of the same job (`kind:target`) another, so reports of two
    /// runs never stand for each other (a newer run can take steps between two of an older one's:
    /// core.md §3 preemption by splitting).
    pub run: u64,
    /// `kind:target`.
    pub job: String,
    pub kind: String,
    pub target: String,
    /// `None` at the start; at the end `ok`, `failed`, or `superseded` (a newer job of its kind
    /// and target replaced it between steps).
    pub outcome: Option<&'static str>,
    /// At the end: from its first step to its end, in milliseconds.
    pub ms: Option<u64>,
}

/// Called with each job run; it must not block (the lane's worker calls it).
pub type JobObserver = Arc<dyn Fn(JobRun) + Send + Sync>;

#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct QueueJob {
    pub kind: String,
    /// The kind's name on System → Queues, when the queue registry lists the kind.
    pub name: Option<&'static str>,
    pub target: String,
    /// Effective priority after aging, from P0 (first) through P3.
    pub priority: u8,
    /// Priority assigned when the job was submitted.
    pub base_priority: u8,
    /// Named work in the current step, when the job exposes it.
    pub phase: Option<String>,
    pub completed_steps: u64,
    pub wait_ms: u64,
}

#[derive(Clone, Debug, Default, Serialize, schemars::JsonSchema)]
pub struct HeavyQueue {
    pub running: Option<QueueJob>,
    /// Waiting jobs in the order the scheduler would select them; a Queues response lists the
    /// first 100.
    pub waiting: Vec<QueueJob>,
    /// Every waiting job, including those past the listed ones.
    pub waiting_total: u64,
    /// Every running job: `running`, and those it runs beside.
    #[serde(skip)]
    pub running_total: usize,
}

/// Largest `snapshot_seq` emitted within one [`JobsSnapshot::epoch`] before rotating the epoch:
/// `2^53 - 1`, so every sequence number stays an exact JavaScript safe integer.
const MAX_SNAPSHOT_SEQ: u64 = (1u64 << 53) - 1;

/// Coherent snapshot of both job lanes' externally visible state (`GET /jobs` and `job` WebSocket
/// frames), paired with a process-unique `epoch` and strictly monotonic `seq` derived atomically
/// under one mutex whenever any visible field changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobsSnapshot {
    pub epoch: String,
    pub seq: u64,
    pub light_depth: usize,
    pub light_dropped: u64,
    pub heavy_depth: usize,
    pub heavy_dropped: u64,
    pub heavy_completed: u64,
    pub heavy_failed: u64,
    pub heavy_running: Option<String>,
}

impl JobsSnapshot {
    fn new() -> Self {
        Self {
            epoch: crate::util::random_hex(16),
            seq: 0,
            light_depth: 0,
            light_dropped: 0,
            heavy_depth: 0,
            heavy_dropped: 0,
            heavy_completed: 0,
            heavy_failed: 0,
            heavy_running: None,
        }
    }

    fn bump_seq(&mut self) {
        if self.seq < MAX_SNAPSHOT_SEQ {
            self.seq += 1;
        } else {
            self.epoch = crate::util::random_hex(16);
            self.seq = 0;
        }
    }

    fn sync_heavy(&mut self, s: &HeavyStats) {
        let changed = self.heavy_depth != s.queued
            || self.heavy_dropped != s.dropped
            || self.heavy_completed != s.completed
            || self.heavy_failed != s.failed
            || self.heavy_running != s.running;
        if changed {
            self.heavy_depth = s.queued;
            self.heavy_dropped = s.dropped;
            self.heavy_completed = s.completed;
            self.heavy_failed = s.failed;
            self.heavy_running.clone_from(&s.running);
            self.bump_seq();
        }
    }
}

/// Heavy-lane counters.
#[derive(Clone, Debug, Default, Serialize)]
pub struct HeavyStats {
    pub queued: usize,
    pub dropped: u64,
    pub coalesced: u64,
    pub steps: u64,
    pub completed: u64,
    pub failed: u64,
    /// The job running now, as `kind:target`; with a small job beside a long step, the small one.
    pub running: Option<String>,
    /// The jobs running now by their run's id: one, or a long step's job and those beside it.
    #[serde(skip)]
    active: Vec<(u64, QueueJob)>,
}

impl HeavyStats {
    fn start(&mut self, run: u64, job: QueueJob) {
        self.active.push((run, job));
        self.name_running();
    }

    fn stop(&mut self, run: u64) {
        self.active.retain(|(r, _)| *r != run);
        self.name_running();
    }

    fn name_running(&mut self) {
        self.running = self
            .active
            .last()
            .map(|(_, j)| format!("{}:{}", j.kind, j.target));
    }
}

/// Last observed wait and run durations. A queue with no completed work has no sample.
#[derive(Clone, Copy, Default)]
pub(crate) struct Timings {
    pub wait_ms: Option<u64>,
    pub run_ms: Option<u64>,
}

struct HeavyInner {
    timings: Mutex<HashMap<String, Timings>>,
    full: Mutex<HashMap<String, u64>>,
    queue: Mutex<Vec<Entry>>,
    /// Set once, under the queue lock, when the lane shuts down ([`HeavyLane::close`]).
    closed: AtomicBool,
    notify: Notify,
    cap: usize,
    aging_step: Duration,
    seq: AtomicU64,
    stats: Mutex<HeavyStats>,
    /// Shared coherent snapshot leaf lock (lock order: `queue` -> `stats` -> `snapshot`).
    snapshot: Arc<Mutex<JobsSnapshot>>,
    observer: Mutex<Option<JobObserver>>,
    /// Bumped with every change to `stats` ([`HeavyLane::activity`]).
    activity: tokio::sync::watch::Sender<u64>,
}

tokio::task_local! { static RUNNING_HEAVY: (HeavyLane, u64); }

/// A job can enter several phases inside a single step. Only the running worker updates its view.
pub(crate) fn report_phase(phase: &str) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "task-local may not be set outside scoped task"
    )]
    let _ = RUNNING_HEAVY.try_with(|(lane, run)| {
        lane.bump(|stats| {
            if let Some((_, active)) = stats.active.iter_mut().find(|(r, _)| r == run) {
                active.phase = Some(phase.to_owned());
            }
        })
    });
}

/// The heavy lane: one job at a time from a priority queue.
#[derive(Clone)]
pub struct HeavyLane {
    inner: Arc<HeavyInner>,
}

impl HeavyLane {
    /// Default admission cap.
    pub const CAP: usize = 4096;
    /// Places past the cap kept for jobs that must run in the lane and may not be dropped
    /// ([`HeavyLane::try_submit_reserved`]): a deleted feed's purge, at most one per feed (the
    /// feed stays busy until it ran), so another heavy job never runs next to it (core.md §3).
    pub const RESERVE: usize = 256;
    /// One priority level per 10 minutes of waiting (core.md §3).
    pub const AGING_STEP: Duration = Duration::from_secs(600);
    /// Small jobs may run beside the steps of a job that has run this long
    /// ([`HeavyJob::lets_small_jobs_in`]).
    pub const LONG: Duration = Duration::from_secs(5);
    /// The most jobs that run at once: a large build, a small one that takes long as well (it can
    /// rewrite its bundle's whole key set), and one beside both. Each may hold one of core's four
    /// database readers.
    const AT_ONCE: usize = 3;

    pub fn new(cap: usize, aging_step: Duration) -> Self {
        Self::with_snapshot(cap, aging_step, Arc::new(Mutex::new(JobsSnapshot::new())))
    }

    fn with_snapshot(cap: usize, aging_step: Duration, snapshot: Arc<Mutex<JobsSnapshot>>) -> Self {
        Self {
            inner: Arc::new(HeavyInner {
                queue: Mutex::new(Vec::new()),
                closed: AtomicBool::new(false),
                notify: Notify::new(),
                cap,
                aging_step,
                seq: AtomicU64::new(0),
                timings: Default::default(),
                full: Default::default(),
                stats: Mutex::new(HeavyStats::default()),
                snapshot,
                observer: Mutex::new(None),
                activity: tokio::sync::watch::Sender::new(0),
            }),
        }
    }

    /// Queues a job, replacing a queued one of the same kind and target that hasn't started (it
    /// keeps the earlier queue time and the higher priority of the two).
    pub fn submit(&self, priority: Priority, job: Box<dyn HeavyJob>) -> Submitted {
        match self.try_submit(priority, job) {
            Ok(s) => s,
            Err(_) => Submitted::Dropped,
        }
    }

    /// [`HeavyLane::submit`], but a job the full queue refuses comes back to the caller (counted
    /// as dropped), for work that must not be lost.
    pub fn try_submit(
        &self,
        priority: Priority,
        job: Box<dyn HeavyJob>,
    ) -> Result<Submitted, Box<dyn HeavyJob>> {
        self.admit(priority, job, self.inner.cap)
    }

    /// [`HeavyLane::try_submit`] with [`HeavyLane::RESERVE`] more places, for jobs that may be
    /// neither dropped nor run outside the lane (a deleted feed's purge). A job even the reserve
    /// refuses comes back; its caller retries admission later, unless the lane is closed
    /// ([`HeavyLane::is_closed`]).
    pub fn try_submit_reserved(
        &self,
        priority: Priority,
        job: Box<dyn HeavyJob>,
    ) -> Result<Submitted, Box<dyn HeavyJob>> {
        self.admit(priority, job, self.inner.cap.saturating_add(Self::RESERVE))
    }

    fn admit(
        &self,
        priority: Priority,
        job: Box<dyn HeavyJob>,
        cap: usize,
    ) -> Result<Submitted, Box<dyn HeavyJob>> {
        let Ok(mut q) = self.inner.queue.lock() else {
            return Err(job);
        };
        // Read under the queue lock, as `close` sets it: no job joins a queue already emptied.
        if self.inner.closed.load(Ordering::Acquire) {
            drop(q);
            tracing::debug!(kind = %job.kind(), target = %job.target(), "heavy lane closed; job not queued");
            return Err(job);
        }
        let key = (job.kind().to_string(), job.target().to_string());
        let result = if let Some(e) = q.iter_mut().find(|e| !e.started && e.key() == key) {
            e.job = job;
            e.base = e.base.min(priority);
            let len = q.len();
            self.update_stats(|s| {
                s.coalesced += 1;
                s.queued = len;
            });
            Submitted::Coalesced
        } else if q.len() >= cap {
            self.update_stats(|s| s.dropped += 1);
            if crate::queues::registry::ALL
                .iter()
                .any(|q| q.is_heavy_kind(&key.0))
            {
                let mut full = self.inner.full.lock().unwrap_or_else(PoisonError::into_inner);
                let count = full.entry(key.0.clone()).or_default();
                *count = count.saturating_add(1);
            }
            drop(q);
            self.signal_activity();
            tracing::warn!(kind = %key.0, target = %key.1, "heavy queue full; job dropped");
            return Err(job);
        } else {
            let now = Instant::now();
            q.push(Entry {
                base: priority,
                enqueued: now,
                wait_start: now,
                waited: Duration::ZERO,
                ran: Duration::ZERO,
                was_p0: false,
                started: false,
                first_step: None,
                completed_steps: 0,
                seq: self.inner.seq.fetch_add(1, Ordering::Relaxed),
                job,
            });
            let len = q.len();
            self.update_stats(|s| s.queued = len);
            Submitted::Queued
        };
        drop(q);
        self.signal_activity();
        self.inner.notify.notify_one();
        Ok(result)
    }

    /// Queues a one-step job from a closure.
    pub fn submit_fn<F, Fut>(&self, kind: &str, target: &str, priority: Priority, f: F) -> Submitted
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        self.submit(priority, Box::new(FnJob::new(kind, target, f)))
    }

    /// True once the lane shut down: it queues nothing more.
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    /// Shuts the lane: refuses every later submission (reserved ones too) and drops the jobs
    /// still queued, so what they hold (the core's state) is released. The entries leave the
    /// queue under its lock and are dropped after it is released: a job's drop may submit work
    /// (a failed purge's retry), which then finds the lane closed instead of the lock held.
    /// The worker calls it when it stops; calling it again does nothing more.
    pub fn close(&self) {
        let pending = {
            let mut q = self.inner.queue.lock().unwrap_or_else(PoisonError::into_inner);
            self.inner.closed.store(true, Ordering::Release);
            let pending = std::mem::take(&mut *q);
            self.update_stats(|s| s.queued = 0);
            drop(q);
            pending
        };
        self.signal_activity();
        if !pending.is_empty() {
            tracing::debug!(jobs = pending.len(), "heavy lane closed; queued jobs dropped");
        }
        drop(pending);
    }

    pub fn depth(&self) -> usize {
        self.inner.queue.lock().map(|q| q.len()).unwrap_or(0)
    }

    /// Jobs queued or currently running. Reads both under `queue -> stats`, the order
    /// [`Self::pick`] and [`Self::requeue`] change them in, so a running job is counted once and
    /// never double-counted or lost between steps.
    pub fn active_depth(&self) -> usize {
        let q = self.inner.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let s = self.inner.stats.lock().unwrap_or_else(PoisonError::into_inner);
        q.len().saturating_add(s.active.len())
    }

    /// True when no job is queued or running. Reads both under `queue -> stats`, the order
    /// [`Self::pick`] and [`Self::requeue`] change them in, so a job between steps (queued again,
    /// no longer running) never reads as idle.
    pub fn idle(&self) -> bool {
        self.active_depth() == 0
    }

    pub fn stats(&self) -> HeavyStats {
        self.inner.stats.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub(crate) fn take_full_by_kind(&self) -> HashMap<String, u64> {
        std::mem::take(&mut *self.inner.full.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn timings(&self, kind: Option<&str>) -> Timings {
        self.inner
            .timings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(kind.unwrap_or("heavy"))
            .copied()
            .unwrap_or_default()
    }

    fn record_times(&self, kind: &str, sample: Timings) {
        let mut times = self.inner.timings.lock().unwrap_or_else(PoisonError::into_inner);
        times.insert("heavy".into(), sample);
        if crate::queues::registry::ALL.iter().any(|q| q.is_heavy_kind(kind)) {
            times.insert(kind.to_owned(), sample);
        }
    }

    fn queue_job(&self, e: &Entry, now: Instant) -> QueueJob {
        let wait = e.waited + now.saturating_duration_since(e.wait_start);
        QueueJob {
            kind: e.job.kind().to_owned(),
            name: crate::queues::registry::heavy_name(e.job.kind()),
            target: e.job.target().to_owned(),
            priority: self.effective(e.base, wait),
            base_priority: self.effective(e.base, Duration::ZERO),
            phase: e.job.phase().map(str::to_owned),
            completed_steps: e.completed_steps,
            wait_ms: picket_api::duration::as_millis_u64(wait),
        }
    }

    /// Waiting jobs in the order the scheduler would select them at this instant.
    pub fn queue_view(&self, kind: Option<&str>) -> HeavyQueue {
        let q = self.inner.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let mut jobs: Vec<_> = q
            .iter()
            .filter(|e| kind.is_none_or(|k| k == e.job.kind()))
            .map(|e| {
                let job = self.queue_job(e, now);
                (e.order(job.priority), job)
            })
            .collect();
        jobs.sort_by_key(|(order, _)| *order);
        let mut active = self.stats().active;
        active.retain(|(_, j)| kind.is_none_or(|k| k == j.kind));
        HeavyQueue {
            running_total: active.len(),
            running: active.pop().map(|(_, j)| j),
            waiting_total: u64::try_from(jobs.len()).unwrap_or(u64::MAX),
            waiting: jobs.into_iter().map(|(_, job)| job).collect(),
        }
    }

    /// Changes after every change to what [`HeavyLane::stats`] and [`HeavyLane::depth`] report: a
    /// job queued, coalesced, picked, put back between steps or ended (tests wait on it instead of
    /// polling).
    pub fn activity(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.activity.subscribe()
    }

    /// Reports each job's start (its first step) and end to `f` (the UI's `job` events).
    pub fn observe(&self, f: JobObserver) {
        if let Ok(mut o) = self.inner.observer.lock() {
            *o = Some(f);
        }
    }

    fn report(
        &self,
        run: u64,
        label: &str,
        kind: &str,
        target: &str,
        outcome: Option<&'static str>,
        ms: Option<u64>,
    ) {
        let f = self.inner.observer.lock().ok().and_then(|o| o.clone());
        if let Some(f) = f {
            f(JobRun {
                run,
                job: label.to_string(),
                kind: kind.to_string(),
                target: target.to_string(),
                outcome,
                ms,
            });
        }
    }

    /// Updates `stats` and `snapshot` without signaling `activity`. Any caller holding `queue`
    /// must call this under `queue`, release `queue` (`drop(q)`), and only then call
    /// [`Self::signal_activity`] so `watch::Sender::send_modify` never acquires its write lock
    /// under `queue` (avoiding lock inversion with callers holding `activity().borrow()`).
    fn update_stats(&self, f: impl FnOnce(&mut HeavyStats)) {
        if let Ok(mut s) = self.inner.stats.lock() {
            f(&mut s);
            let mut snap = self.inner.snapshot.lock().unwrap_or_else(PoisonError::into_inner);
            snap.sync_heavy(&s);
        }
    }

    fn signal_activity(&self) {
        self.inner.activity.send_modify(|n| *n = n.wrapping_add(1));
    }

    fn bump(&self, f: impl FnOnce(&mut HeavyStats)) {
        self.update_stats(f);
        self.signal_activity();
    }

    /// The priority a waiting job has now: one level better per aging step, never better than
    /// P1 (P0 stays P0).
    pub fn effective(&self, base: Priority, waited: Duration) -> u8 {
        let b = base as u8;
        if b <= 1 {
            return b;
        }
        let levels = (waited.as_nanos() / self.inner.aging_step.as_nanos().max(1)).min(3) as u8;
        b.saturating_sub(levels).max(1)
    }

    /// The next job to run a step of; with `beside`, only one that may run beside a long step.
    fn pick(&self, beside: bool) -> Option<Entry> {
        let mut q = self.inner.queue.lock().ok()?;
        let now = Instant::now();
        let best = q
            .iter()
            .enumerate()
            .filter(|(_, e)| !beside || e.base == Priority::P0 && e.job.runs_beside())
            .min_by_key(|(_, e)| {
                let waited = e.waited + now.saturating_duration_since(e.wait_start);
                e.order(self.effective(e.base, waited))
            })
            .map(|(i, _)| i)?;
        // Marked running and dequeued atomically under queue -> stats -> snapshot: at every
        // instant the job is queued or running, never neither and never double-counted in depth.
        let active = self.queue_job(&q[best], now);
        let mut e = q.swap_remove(best);
        e.waited += now.saturating_duration_since(e.wait_start);
        let len = q.len();
        self.update_stats(|s| {
            s.start(e.seq, active);
            s.queued = len;
        });
        drop(q);
        self.signal_activity();
        Some(e)
    }

    /// Puts a partly done job back for its next step and clears `running` atomically under
    /// `queue -> stats -> snapshot`, so no observer sees the job both queued and running or sees
    /// an idle lane between steps. Its wait starts again now, so the time its step ran doesn't
    /// age it.
    ///
    /// A supersedable job whose newer replacement is queued, or any job on a closed lane, is
    /// dropped after releasing `queue` and before clearing `running` (so any `Drop` follow-up
    /// finishes without deadlocking and before the lane can report idle).
    fn requeue(&self, mut e: Entry) -> bool {
        let run = e.seq;
        let drop_entry = {
            let Ok(mut q) = self.inner.queue.lock() else {
                drop(e);
                self.bump(|s| {
                    s.steps += 1;
                    s.stop(run);
                });
                return false;
            };
            if self.inner.closed.load(Ordering::Acquire)
                || (e.job.supersedable() && q.iter().any(|x| !x.started && x.key() == e.key()))
            {
                drop(q);
                Some(e)
            } else {
                e.started = true;
                if e.base == Priority::P0
                    && let Some(p) = e.job.large()
                {
                    e.base = p;
                    e.was_p0 = true;
                }
                e.wait_start = Instant::now();
                q.push(e);
                let len = q.len();
                self.update_stats(|s| {
                    s.steps += 1;
                    s.queued = len;
                    s.stop(run);
                });
                drop(q);
                None
            }
        };
        if let Some(e) = drop_entry {
            drop(e);
            self.bump(|s| {
                s.steps += 1;
                s.stop(run);
            });
            false
        } else {
            self.signal_activity();
            true
        }
    }

    /// The lane's worker: runs until `shutdown`, then closes the lane ([`HeavyLane::close`]).
    /// Spawn it once.
    pub async fn run(self, shutdown: CancellationToken) {
        loop {
            // A stop that came as a step ended starts no other job.
            if shutdown.is_cancelled() {
                self.close();
                return;
            }
            let Some(entry) = self.pick(false) else {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {}
                    _ = self.inner.notify.notified() => {}
                }
                continue;
            };
            let stopped = async {
                shutdown.cancelled().await;
                // Closed before the running jobs drop, so their drop queues nothing.
                self.close();
            };
            tokio::select! {
                biased;
                _ = stopped => {
                    self.bump(|s| {
                        s.active.clear();
                        s.running = None;
                    });
                    return;
                }
                _ = self.take_step(entry, 1) => {}
            }
            tokio::task::yield_now().await;
        }
    }

    /// Runs one step of a picked job, then puts it back or ends it. With it `at_once` jobs run.
    fn take_step(&self, mut entry: Entry, at_once: usize) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let (kind, target) = (entry.job.kind().to_string(), entry.job.target().to_string());
            let label = format!("{kind}:{target}");
            // One entry is one run: a submission replaces only an entry that hasn't started.
            // (`pick` marked it running already.)
            let run = entry.seq;
            let started = Instant::now();
            let first = !entry.started;
            if first {
                entry.first_step = Some(started);
                self.report(run, &label, &kind, &target, None, None);
            }
            let since = entry.first_step.unwrap_or(started);
            let lets_in = at_once < Self::AT_ONCE && entry.job.lets_small_jobs_in();
            let long_at = started + Self::LONG.saturating_sub(entry.ran);
            // A panicking step costs its job, never the lane.
            let step =
                AssertUnwindSafe(RUNNING_HEAVY.scope((self.clone(), run), entry.job.step())).catch_unwind();
            let r = if lets_in {
                self.with_small_jobs(step, long_at, at_once).await
            } else {
                step.await
            };
            let r = r.unwrap_or_else(|_| Err(anyhow::anyhow!("the job panicked")));
            entry.ran += started.elapsed();
            entry.completed_steps += 1;
            let ms = || Some(picket_api::duration::as_millis_u64(since.elapsed()));
            let wait_ms = picket_api::duration::as_millis_u64(entry.waited);
            let ended = match r {
                Ok(Step::More) => (!self.requeue(entry)).then_some("superseded"),
                Ok(Step::Done) => {
                    // Drop the finished job before clearing `running`, so any Drop guard (such
                    // as `RunGuard` clearing a build mark and resubmitting merged requests)
                    // finishes before `JobsSnapshot` or `HeavyLane` can report idle.
                    drop(entry);
                    self.bump(|s| {
                        s.steps += 1;
                        s.completed += 1;
                        s.stop(run);
                    });
                    tracing::debug!(job = %label, ms = picket_api::duration::as_millis_u64(started.elapsed()), "heavy job done");
                    Some("ok")
                }
                Err(e) => {
                    drop(entry);
                    self.bump(|s| {
                        s.steps += 1;
                        s.failed += 1;
                        s.stop(run);
                    });
                    tracing::warn!(job = %label, error = %format!("{e:#}"), "heavy job failed");
                    Some("failed")
                }
            };
            if let Some(outcome) = ended {
                let run_ms = ms();
                self.record_times(
                    &kind,
                    Timings {
                        wait_ms: Some(wait_ms),
                        run_ms,
                    },
                );
                self.report(run, &label, &kind, &target, Some(outcome), run_ms);
            }
        })
    }

    /// Awaits `step`; from `long_at` on, steps of small jobs run beside it, one at a time. One that
    /// takes long as well lets another in beside its own step.
    async fn with_small_jobs<T>(&self, step: impl Future<Output = T>, long_at: Instant, at_once: usize) -> T {
        let mut step = std::pin::pin!(step);
        if let Ok(r) = tokio::time::timeout_at(long_at, &mut step).await {
            return r;
        }
        loop {
            let small = async {
                loop {
                    if let Some(e) = self.pick(true) {
                        return e;
                    }
                    self.inner.notify.notified().await;
                }
            };
            let entry = tokio::select! {
                biased;
                r = &mut step => return r,
                e = small => e,
            };
            // Both go on together: the long step may hold what the small one waits for.
            let mut beside = self.take_step(entry, at_once + 1);
            tokio::select! {
                biased;
                r = &mut step => {
                    beside.await;
                    return r;
                }
                () = &mut beside => {}
            }
        }
    }
}

/// How many jobs of one key may run at once, and their slots.
type KeySlots = (usize, Arc<Semaphore>);

/// The light lane: at most 8 jobs at once, plus per-key limits (per provider).
#[derive(Clone)]
pub struct LightLane {
    queued_at: Arc<Mutex<BTreeSet<(Instant, u64)>>>,
    sequence: Arc<AtomicU64>,
    timing: Arc<Mutex<Timings>>,
    concurrency: usize,
    global: Arc<Semaphore>,
    /// The places of slow downloads ([`LightSlot::downloading`]).
    downloads: Arc<Semaphore>,
    keyed: Arc<Mutex<HashMap<String, KeySlots>>>,
    snapshot: Arc<Mutex<JobsSnapshot>>,
    cap: usize,
    /// Told each job's duration once it ends: its kind ([`job_kind`] of its first key, else
    /// `light`) and milliseconds (`job_ms`, core.md §10).
    timer: Arc<Mutex<Option<JobTimer>>>,
}

/// Receives a light-lane job's kind and duration in milliseconds; it must not block.
pub type JobTimer = Arc<dyn Fn(&str, u64) + Send + Sync>;

/// A light-lane job's kind for `job_ms{kind}` (core.md §10) from its first key: the part before
/// a `:` (`lookup:<provider>` is `lookup`, `feed:<module>` is `feed_check`), else the key itself
/// (`dnssec`, `crosscheck`, `retro_match`), so the kinds are a small fixed set, not one per
/// provider.
pub fn job_kind(key: &str) -> String {
    match key.split_once(':').map(|(k, _)| k).unwrap_or(key) {
        "feed" | crate::modules::download::FEED_SHARE_KEY => "feed_check".to_string(),
        k => k.to_string(),
    }
}

impl LightLane {
    /// Total concurrency (core.md §3).
    pub const CONCURRENCY: usize = 8;
    /// Admission cap: jobs waiting or running.
    pub const CAP: usize = 10_000;
    /// The per-key limit when none was set.
    pub const DEFAULT_KEY_LIMIT: usize = 4;
    /// The jobs that can download without a slot at once.
    pub const DOWNLOADS: usize = 8;
    /// How long a download keeps its job's slots. Most files are here by then, so a job with many of them
    /// doesn't queue again after each.
    pub const SLOW_DOWNLOAD: Duration = Duration::from_secs(10);

    pub fn new(concurrency: usize, cap: usize) -> Self {
        Self::with_snapshot(concurrency, cap, Arc::new(Mutex::new(JobsSnapshot::new())))
    }

    fn with_snapshot(concurrency: usize, cap: usize, snapshot: Arc<Mutex<JobsSnapshot>>) -> Self {
        Self {
            timing: Default::default(),
            queued_at: Default::default(),
            sequence: Default::default(),
            concurrency,
            global: Arc::new(Semaphore::new(concurrency)),
            downloads: Arc::new(Semaphore::new(Self::DOWNLOADS)),
            keyed: Arc::new(Mutex::new(HashMap::new())),
            snapshot,
            cap,
            timer: Arc::new(Mutex::new(None)),
        }
    }

    /// Reports each job's duration to `f` when it ends.
    pub fn time_jobs(&self, f: JobTimer) {
        if let Ok(mut g) = self.timer.lock() {
            *g = Some(f);
        }
    }

    /// Sets the concurrency limit for `key` (e.g. a provider's `max_inflight` share). Takes
    /// effect for jobs that start waiting after the call. The limit that `key` has already changes
    /// nothing, so its running jobs still count.
    pub fn set_limit(&self, key: &str, limit: usize) {
        let limit = limit.max(1);
        if let Ok(mut m) = self.keyed.lock()
            && m.get(key).is_none_or(|(now, _)| *now != limit)
        {
            m.insert(key.to_string(), (limit, Arc::new(Semaphore::new(limit))));
        }
    }

    fn key_semaphore(&self, key: &str) -> Option<Arc<Semaphore>> {
        let mut m = self.keyed.lock().ok()?;
        Some(
            m.entry(key.to_string())
                .or_insert_with(|| {
                    let limit = Self::DEFAULT_KEY_LIMIT;
                    (limit, Arc::new(Semaphore::new(limit)))
                })
                .1
                .clone(),
        )
    }

    /// Runs `fut` when a slot (and `key`'s slot) is free. `None` when the lane is at its
    /// admission cap: the job is dropped and counted.
    pub fn spawn<F>(&self, key: Option<&str>, fut: F) -> Option<JoinHandle<F::Output>>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let keys: Vec<&str> = key.into_iter().collect();
        self.spawn_slotted(&keys, move |_| fut)
    }

    /// Runs the future `f` makes once a slot of each of `keys` (in that order: a provider's
    /// share, then a group's share such as all feed checks) and a global slot are free. The
    /// [`LightSlot`] lets the job give its slots back while it waits on another job (and take
    /// them again after), so waiting never holds a slot. `None` when the lane is at its
    /// admission cap: the job is dropped and counted.
    pub fn spawn_slotted<F, Fut>(&self, keys: &[&str], f: F) -> Option<JoinHandle<Fut::Output>>
    where
        F: FnOnce(LightSlot) -> Fut + Send + 'static,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        let admitted_ok = {
            let mut snap = self.snapshot.lock().unwrap_or_else(PoisonError::into_inner);
            if snap.light_depth >= self.cap {
                snap.light_dropped += 1;
                snap.bump_seq();
                false
            } else {
                snap.light_depth += 1;
                snap.bump_seq();
                true
            }
        };
        if !admitted_ok {
            return None;
        }
        let lane = self.clone();
        let timer = self.timer.clone();
        let kind = keys
            .first()
            .map(|k| job_kind(k))
            .unwrap_or_else(|| "light".into());
        let keys: Arc<[String]> = keys.iter().map(ToString::to_string).collect();
        let snapshot = self.snapshot.clone();
        // Capture the guard before spawn: abort can drop a task before its first poll.
        let queued = Instant::now();
        let timing = self.timing.clone();
        let key = (queued, self.sequence.fetch_add(1, Ordering::Relaxed));
        self.queued_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key);
        let waiting_for_slot = WaitingForSlot {
            lane: self.clone(),
            key,
        };
        let admitted = Admitted(snapshot);
        Some(tokio::spawn(async move {
            let _admitted = admitted;
            let permit = lane.acquire(&keys).await;
            drop(waiting_for_slot);
            let slot = LightSlot {
                lane,
                keys,
                kept: 0,
                held: Arc::new(Held {
                    slots: Mutex::new(HeldSlots { away: 0, permit }),
                    taking: tokio::sync::Mutex::new(()),
                }),
            };
            // The job's slots are held until it ends, whatever `f` does with its handle.
            let _held = slot.clone();
            let started = Instant::now();
            let out = f(slot).await;
            *timing.lock().unwrap_or_else(PoisonError::into_inner) = Timings {
                wait_ms: Some(picket_api::duration::as_millis_u64(started - queued)),
                run_ms: Some(picket_api::duration::as_millis_u64(started.elapsed())),
            };
            if let Some(t) = timer.lock().ok().and_then(|g| g.clone()) {
                t(&kind, picket_api::duration::as_millis_u64(started.elapsed()));
            }
            out
        }))
    }

    /// Waits for a slot of each key, in order, then a global one: the keys' slots first, so a
    /// provider at its limit holds no global slot.
    async fn acquire(&self, keys: &[String]) -> LightPermit {
        let mut held = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(s) = self.key_semaphore(k)
                && let Ok(p) = s.acquire_owned().await
            {
                held.push(p);
            }
        }
        let global = self.global.clone().acquire_owned().await.ok();
        LightPermit { keyed: held, global }
    }

    pub(crate) fn is_full(&self) -> bool {
        self.depth() >= self.cap
    }

    pub(crate) fn oldest_wait(&self) -> Option<Duration> {
        self.queued_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .first()
            .map(|(t, _)| t.elapsed())
    }

    pub(crate) fn timings(&self) -> Timings {
        *self.timing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn running(&self) -> usize {
        self.concurrency.saturating_sub(self.global.available_permits())
    }

    /// Jobs waiting or running.
    pub fn depth(&self) -> usize {
        self.snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .light_depth
    }

    pub fn dropped(&self) -> u64 {
        self.snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .light_dropped
    }
}

/// A light-lane job's slots (its keys' and a global one); dropping it frees them.
struct LightPermit {
    keyed: Vec<tokio::sync::OwnedSemaphorePermit>,
    global: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// A running light-lane job's hold on its slots. Parts of the job can give them back at once, one
/// within another too: the job has them again once none is away.
#[derive(Clone)]
pub struct LightSlot {
    lane: LightLane,
    keys: Arc<[String]>,
    /// How many of the keys' slots, from the first, the job never gives back.
    kept: usize,
    held: Arc<Held>,
}

struct Held {
    slots: Mutex<HeldSlots>,
    /// Held while a part takes the job's slots again. Two at once could wait for one another.
    taking: tokio::sync::Mutex<()>,
}

struct HeldSlots {
    /// The parts that wait or download without the job's slots.
    away: usize,
    permit: LightPermit,
}

impl Held {
    fn slots(&self) -> std::sync::MutexGuard<'_, HeldSlots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A part of a job that needs none of its slots.
struct Away<'a>(&'a Held);

impl Drop for Away<'_> {
    fn drop(&mut self) {
        self.0.slots().away -= 1;
    }
}

#[async_trait::async_trait]
impl picket_download::ctx::WaitSlot for LightSlot {
    async fn released(&self, wait: BoxFuture<'_, ()>) {
        LightSlot::released(self, wait).await;
    }

    async fn downloading(&self, mut download: BoxFuture<'_, ()>) {
        if tokio::time::timeout(LightLane::SLOW_DOWNLOAD, &mut download)
            .await
            .is_ok()
        {
            return;
        }
        let place = tokio::select! {
            biased;
            () = &mut download => return,
            p = self.lane.downloads.acquire() => p,
        };
        let away = self.away();
        download.await;
        // Its place goes first: a job that waits for slots must not keep another's download on its own.
        drop(place);
        drop(away);
        self.take_again().await;
    }
}

impl LightSlot {
    /// This hold, for a job that never gives back the slots of its first `keys` keys.
    pub fn keeping(self, keys: usize) -> Self {
        Self { kept: keys, ..self }
    }

    /// Runs `fut` (a wait on another job, such as a shared request in flight) without holding
    /// the job's slots, then waits for them again: waiting holds no slot another job could use.
    pub async fn released<T>(&self, fut: impl Future<Output = T>) -> T {
        let away = self.away();
        let out = fut.await;
        drop(away);
        self.take_again().await;
        out
    }

    /// Gives the job's slots back for a part of it.
    fn away(&self) -> Away<'_> {
        let mut slots = self.held.slots();
        slots.away += 1;
        slots.permit.keyed.truncate(self.kept);
        slots.permit.global = None;
        Away(&self.held)
    }

    /// Waits for the slots that the job lacks, unless a part of it is away.
    async fn take_again(&self) {
        let _taking = self.held.taking.lock().await;
        let have = {
            let slots = self.held.slots();
            if slots.away > 0 || slots.permit.global.is_some() {
                return;
            }
            slots.permit.keyed.len()
        };
        let missing = self.lane.acquire(&self.keys[have..]).await;
        let mut slots = self.held.slots();
        // Another part may have started to wait or download meanwhile, and takes them later.
        if slots.away == 0 {
            slots.permit.keyed.extend(missing.keyed);
            slots.permit.global = missing.global;
        }
    }
}

/// One admitted light-lane job; dropping it frees its admission slot.
struct Admitted(Arc<Mutex<JobsSnapshot>>);

/// Removed both when a job takes its slot and when a waiting future is cancelled.
struct WaitingForSlot {
    lane: LightLane,
    key: (Instant, u64),
}

impl Drop for WaitingForSlot {
    fn drop(&mut self) {
        self.lane
            .queued_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        let mut snap = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        snap.light_depth = snap.light_depth.saturating_sub(1);
        snap.bump_seq();
    }
}

/// Trailing debounce: `trigger(k)` runs the callback once `delay` has passed without another
/// trigger for `k` (feed → bundle builds, 10 s), and at the latest `max_wait` after the first
/// trigger of a burst, so a key that keeps changing still runs (bounded wait).
pub struct Debouncer<K> {
    delay: Duration,
    max_wait: Duration,
    /// Key → (deadline, first trigger of the burst).
    deadlines: Arc<Mutex<HashMap<K, (Instant, Instant)>>>,
    callback: Arc<dyn Fn(K) + Send + Sync>,
    cap: usize,
}

impl<K> Clone for Debouncer<K> {
    fn clone(&self) -> Self {
        Self {
            delay: self.delay,
            max_wait: self.max_wait,
            deadlines: self.deadlines.clone(),
            callback: self.callback.clone(),
            cap: self.cap,
        }
    }
}

impl<K: Eq + Hash + Clone + Send + 'static> Debouncer<K> {
    /// A debouncer whose bursts wait at most six delays.
    pub fn new(delay: Duration, callback: impl Fn(K) + Send + Sync + 'static) -> Self {
        Self::with_max_wait(delay, delay.saturating_mul(6), callback)
    }

    pub fn with_max_wait(
        delay: Duration,
        max_wait: Duration,
        callback: impl Fn(K) + Send + Sync + 'static,
    ) -> Self {
        Self {
            delay,
            max_wait: max_wait.max(delay),
            deadlines: Arc::new(Mutex::new(HashMap::new())),
            callback: Arc::new(callback),
            cap: 100_000,
        }
    }

    /// (Re)starts `key`'s timer. Returns false when the key table is full (the trigger is
    /// dropped and the caller should run the work directly).
    pub fn trigger(&self, key: K) -> bool {
        let now = Instant::now();
        let spawn = {
            let Ok(mut m) = self.deadlines.lock() else {
                return false;
            };
            match m.get_mut(&key) {
                Some((deadline, first)) => {
                    *deadline = (now + self.delay).min(*first + self.max_wait);
                    false
                }
                None => {
                    if m.len() >= self.cap {
                        return false;
                    }
                    m.insert(key.clone(), (now + self.delay, now));
                    true
                }
            }
        };
        if spawn {
            let this = self.clone();
            tokio::spawn(async move {
                loop {
                    let due = this.deadlines.lock().ok().and_then(|m| m.get(&key).map(|d| d.0));
                    let Some(due) = due else { return };
                    if Instant::now() >= due {
                        let fire = this
                            .deadlines
                            .lock()
                            .map(|mut m| match m.get(&key) {
                                Some((d, _)) if *d <= Instant::now() => m.remove(&key).is_some(),
                                _ => false,
                            })
                            .unwrap_or(false);
                        if fire {
                            (this.callback)(key);
                            return;
                        }
                        continue;
                    }
                    tokio::time::sleep_until(due).await;
                }
            });
        }
        true
    }

    pub fn pending(&self) -> usize {
        self.deadlines.lock().map(|m| m.len()).unwrap_or(0)
    }
}

/// Read-only view of a [`Scheduler`]'s lanes, exposed via [`std::ops::Deref`] (never `DerefMut`)
/// so callers can use and clone `scheduler.light` and `scheduler.heavy` without replacing either
/// lane handle with one disconnected from [`Scheduler::snapshot`].
#[non_exhaustive]
pub struct SchedulerLanes {
    pub light: LightLane,
    pub heavy: HeavyLane,
}

/// The lanes core runs.
#[derive(Clone)]
pub struct Scheduler {
    lanes: Arc<SchedulerLanes>,
    snapshot: Arc<Mutex<JobsSnapshot>>,
}

impl std::ops::Deref for Scheduler {
    type Target = SchedulerLanes;

    fn deref(&self) -> &Self::Target {
        &self.lanes
    }
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl Scheduler {
    pub fn new() -> Self {
        let snapshot = Arc::new(Mutex::new(JobsSnapshot::new()));
        Self {
            lanes: Arc::new(SchedulerLanes {
                light: LightLane::with_snapshot(LightLane::CONCURRENCY, LightLane::CAP, snapshot.clone()),
                heavy: HeavyLane::with_snapshot(HeavyLane::CAP, HeavyLane::AGING_STEP, snapshot.clone()),
            }),
            snapshot,
        }
    }

    /// A single atomic snapshot of both lanes' externally visible depths, counters and running
    /// heavy job, paired with its coherent `(epoch, seq)` ordering stamp.
    pub fn snapshot(&self) -> JobsSnapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Starts the heavy worker.
    pub fn start(&self, shutdown: CancellationToken) -> JoinHandle<()> {
        tokio::spawn(self.heavy.clone().run(shutdown))
    }

    /// Calls `submit` every `every` (first after `first`), until shutdown: the periodic jobs
    /// (retention hourly, re-rank daily) submit heavy jobs from here.
    pub fn every(
        &self,
        first: Duration,
        every: Duration,
        shutdown: CancellationToken,
        submit: impl Fn(&HeavyLane) + Send + 'static,
    ) -> JoinHandle<()> {
        let heavy = self.heavy.clone();
        tokio::spawn(async move {
            let mut next = Instant::now() + first;
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep_until(next) => {}
                }
                submit(&heavy);
                next += every;
                if next < Instant::now() {
                    next = Instant::now() + every;
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn job_kinds_are_not_per_entity() {
        assert_eq!(job_kind("lookup:quad9"), "lookup");
        assert_eq!(job_kind("lookup:spamhaus"), "lookup");
        assert_eq!(job_kind("feed:http"), "feed_check");
        assert_eq!(job_kind("dnssec"), "dnssec");
    }

    /// A job that logs each step into a shared vec and takes `steps` steps.
    struct Logged {
        kind: String,
        target: String,
        steps: usize,
        done: usize,
        log: Arc<Mutex<Vec<String>>>,
    }

    impl HeavyJob for Logged {
        fn kind(&self) -> &str {
            &self.kind
        }
        fn target(&self) -> &str {
            &self.target
        }
        fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
            Box::pin(async move {
                self.done += 1;
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("{}:{}#{}", self.kind, self.target, self.done));
                tokio::task::yield_now().await;
                Ok(if self.done >= self.steps {
                    Step::Done
                } else {
                    Step::More
                })
            })
        }
    }

    fn job(kind: &str, target: &str, steps: usize, log: &Arc<Mutex<Vec<String>>>) -> Box<dyn HeavyJob> {
        Box::new(Logged {
            kind: kind.into(),
            target: target.into(),
            steps,
            done: 0,
            log: log.clone(),
        })
    }

    async fn wait_idle(lane: &HeavyLane) {
        for _ in 0..1000 {
            if lane.idle() {
                tokio::task::yield_now().await;
                if lane.idle() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("lane never went idle");
    }

    /// A job whose `kind()` blocks once it is armed (the worker thread stalls inside it), and
    /// whose step waits for `go`.
    struct Sticky {
        armed: Arc<std::sync::atomic::AtomicBool>,
        started: Arc<std::sync::atomic::AtomicBool>,
        go: Arc<tokio::sync::Notify>,
    }

    impl HeavyJob for Sticky {
        fn kind(&self) -> &str {
            if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(400));
            }
            "sticky"
        }
        fn target(&self) -> &str {
            "t"
        }
        fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
            Box::pin(async move {
                self.started.store(true, std::sync::atomic::Ordering::SeqCst);
                self.go.notified().await;
                Ok(Step::Done)
            })
        }
    }

    /// #144 item 17: between the steps of a job (requeued, no longer running) the lane never
    /// reads as idle to an observer on another thread.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_job_between_steps_is_never_seen_idle() {
        const STEPS: usize = 5_000;
        let lane = HeavyLane::new(100, Duration::from_secs(600));
        let log = Arc::new(Mutex::new(Vec::new()));
        lane.submit(Priority::P0, job("multi", "t", STEPS, &log));
        let observer = std::thread::spawn({
            let (lane, log) = (lane.clone(), log.clone());
            move || {
                let mut seen_idle = false;
                loop {
                    // Sampled before the log: idle after the last step is the job's end.
                    let idle = lane.idle();
                    if log.lock().unwrap().len() >= STEPS {
                        return seen_idle;
                    }
                    seen_idle |= idle;
                }
            }
        });
        let stop = CancellationToken::new();
        let h = tokio::spawn(lane.clone().run(stop.clone()));
        let seen_idle = tokio::task::spawn_blocking(move || observer.join().unwrap())
            .await
            .unwrap();
        assert!(!seen_idle, "the lane looked idle between a job's steps");
        wait_idle(&lane).await;
        stop.cancel();
        h.await.unwrap();
    }

    /// C12 (the `idle` checks tests and core rely on): from submit to its start a job is always
    /// queued or running, even when the worker thread stalls between taking the job and
    /// starting it (a host stall; here a blocking `kind()`), so the lane never looks idle then.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_picked_job_is_never_seen_idle() {
        let lane = HeavyLane::new(100, Duration::from_secs(600));
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        // A first job holds the worker while the sticky one is queued and armed.
        let hold = Arc::new(tokio::sync::Notify::new());
        let held_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        lane.submit(
            Priority::P0,
            Box::new(Sticky {
                armed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                started: held_started.clone(),
                go: hold.clone(),
            }),
        );
        let h = tokio::spawn(lane.clone().run(stop.clone()));
        while !held_started.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let go = Arc::new(tokio::sync::Notify::new());
        lane.submit(
            Priority::P1,
            Box::new(Sticky {
                armed: armed.clone(),
                started: started.clone(),
                go: go.clone(),
            }),
        );
        armed.store(true, std::sync::atomic::Ordering::SeqCst);
        hold.notify_one();
        let mut seen_idle = false;
        while !started.load(std::sync::atomic::Ordering::SeqCst) {
            if lane.idle() {
                seen_idle = true;
            }
            tokio::task::yield_now().await;
        }
        assert!(!seen_idle, "the lane looked idle while a job was picked");
        go.notify_one();
        lane.submit(Priority::P3, job("after", "x", 1, &log));
        wait_idle(&lane).await;
        stop.cancel();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn priority_order_and_coalescing() {
        let lane = HeavyLane::new(100, Duration::from_secs(600));
        let log = Arc::new(Mutex::new(Vec::new()));
        assert_eq!(
            lane.submit(Priority::P3, job("retention", "all", 1, &log)),
            Submitted::Queued
        );
        assert_eq!(
            lane.submit(Priority::P1, job("ingest", "f1", 1, &log)),
            Submitted::Queued
        );
        assert_eq!(
            lane.submit(Priority::P1, job("policy", "f1", 1, &log)),
            Submitted::Queued
        );
        assert_eq!(
            lane.submit(Priority::P0, job("delta", "b1", 1, &log)),
            Submitted::Queued
        );
        // Same kind + target: replaced, not duplicated.
        assert_eq!(
            lane.submit(Priority::P0, job("delta", "b1", 1, &log)),
            Submitted::Coalesced
        );
        assert_eq!(lane.depth(), 4);
        let stop = CancellationToken::new();
        let h = tokio::spawn(lane.clone().run(stop.clone()));
        wait_idle(&lane).await;
        stop.cancel();
        h.await.unwrap();
        let log = log.lock().unwrap().clone();
        // P0 first; ingest before policy (same priority, in order); P3 last.
        assert_eq!(
            log,
            vec!["delta:b1#1", "ingest:f1#1", "policy:f1#1", "retention:all#1"]
        );
        assert_eq!(lane.stats().coalesced, 1);
    }

    /// F6 (api.md §7 `job` events): the observer hears each job once at its first step and once
    /// at its end, with the outcome; a job's further steps report nothing.
    #[tokio::test]
    async fn the_observer_hears_each_jobs_start_and_end() {
        let lane = HeavyLane::new(100, Duration::from_secs(600));
        let heard = Arc::new(Mutex::new(Vec::new()));
        let h2 = heard.clone();
        lane.observe(Arc::new(move |r: JobRun| {
            h2.lock().unwrap().push((r.job, r.outcome, r.ms.is_some()));
        }));
        let log = Arc::new(Mutex::new(Vec::new()));
        lane.submit(Priority::P1, job("rebuild", "b1", 3, &log));
        lane.submit_fn("bad", "x", Priority::P2, || async { anyhow::bail!("no") });
        let stop = CancellationToken::new();
        let h = tokio::spawn(lane.clone().run(stop.clone()));
        wait_idle(&lane).await;
        stop.cancel();
        h.await.unwrap();
        assert_eq!(
            heard.lock().unwrap().clone(),
            vec![
                ("rebuild:b1".to_string(), None, false),
                ("rebuild:b1".to_string(), Some("ok"), true),
                ("bad:x".to_string(), None, false),
                ("bad:x".to_string(), Some("failed"), true),
            ]
        );
    }

    /// R4 (api.md §7 `job` events; core.md §3 preemption by splitting): a newer run of a job
    /// with a better priority takes steps between two of an older run's; each run's start and
    /// end carry its own run id, so the older run's end never stands for the newer one's start.
    #[tokio::test]
    async fn each_run_of_a_job_reports_its_own_run_id() {
        let lane = HeavyLane::new(100, Duration::from_secs(600));
        let heard = Arc::new(Mutex::new(Vec::new()));
        let h2 = heard.clone();
        lane.observe(Arc::new(move |r: JobRun| {
            h2.lock().unwrap().push((r.run, r.job, r.outcome));
        }));
        let log = Arc::new(Mutex::new(Vec::new()));
        lane.submit(Priority::P2, job("rebuild", "b1", 5, &log));
        let stop = CancellationToken::new();
        let h = tokio::spawn(lane.clone().run(stop.clone()));
        while log.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
        // The first run has started: a newer one of the same job is queued beside it.
        assert_eq!(
            lane.submit(Priority::P0, job("rebuild", "b1", 1, &log)),
            Submitted::Queued
        );
        wait_idle(&lane).await;
        stop.cancel();
        h.await.unwrap();
        let heard = heard.lock().unwrap().clone();
        let phases: Vec<_> = heard.iter().map(|(r, j, o)| (*r, j.as_str(), *o)).collect();
        let (first, second) = (heard[0].0, heard[1].0);
        assert_ne!(first, second, "{heard:?}");
        assert_eq!(
            phases,
            vec![
                (first, "rebuild:b1", None),
                (second, "rebuild:b1", None),
                (second, "rebuild:b1", Some("ok")),
                (first, "rebuild:b1", Some("ok")),
            ]
        );
    }

    #[tokio::test]
    async fn p0_runs_between_steps_of_p2() {
        let lane = HeavyLane::new(100, Duration::from_secs(600));
        let log = Arc::new(Mutex::new(Vec::new()));
        lane.submit(Priority::P2, job("rebuild", "b1", 3, &log));
        let stop = CancellationToken::new();
        let h = tokio::spawn(lane.clone().run(stop.clone()));
        // Wait for the first step, then submit a P0.
        while log.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
        lane.submit(Priority::P0, job("delta", "b2", 1, &log));
        wait_idle(&lane).await;
        stop.cancel();
        h.await.unwrap();
        let log = log.lock().unwrap().clone();
        let delta = log.iter().position(|s| s == "delta:b2#1").unwrap();
        let last = log.iter().position(|s| s == "rebuild:b1#3").unwrap();
        assert!(delta < last, "{log:?}");
        assert_eq!(log.len(), 4);
    }

    /// Steps of `step` each; it logs as [`Logged`] does, at a step's end.
    struct Timed {
        inner: Logged,
        step: Duration,
        lets_in: bool,
        beside: bool,
        /// It says that it is large after its first step.
        large: bool,
    }

    impl HeavyJob for Timed {
        fn kind(&self) -> &str {
            self.inner.kind()
        }
        fn target(&self) -> &str {
            self.inner.target()
        }
        fn large(&self) -> Option<Priority> {
            (self.large && self.inner.done > 0).then_some(Priority::P2)
        }
        fn lets_small_jobs_in(&self) -> bool {
            self.lets_in
        }
        fn runs_beside(&self) -> bool {
            self.beside
        }
        fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
            Box::pin(async move {
                tokio::time::sleep(self.step).await;
                self.inner.step().await
            })
        }
    }

    type Log = Arc<Mutex<Vec<String>>>;

    /// A build as the compiler queues it: P0, whatever its size.
    fn build(target: &str, steps: usize, secs: u64, log: &Log) -> Box<Timed> {
        Box::new(Timed {
            inner: Logged {
                kind: "build".into(),
                target: target.into(),
                steps,
                done: 0,
                log: log.clone(),
            },
            step: Duration::from_secs(secs),
            lets_in: true,
            beside: true,
            large: false,
        })
    }

    fn large(target: &str, steps: usize, secs: u64, log: &Log) -> Box<Timed> {
        let mut b = build(target, steps, secs, log);
        b.large = true;
        b
    }

    /// Runs a lane of `submit`'s jobs to its end on a paused clock; what they logged.
    async fn logged<F: Future<Output = ()>>(submit: impl FnOnce(HeavyLane, Log) -> F) -> Vec<String> {
        let lane = HeavyLane::new(100, HeavyLane::AGING_STEP);
        let log = Log::default();
        let stop = CancellationToken::new();
        let worker = tokio::spawn(lane.clone().run(stop.clone()));
        submit(lane.clone(), log.clone()).await;
        let mut activity = lane.activity();
        while !lane.idle() {
            activity.changed().await.unwrap();
        }
        stop.cancel();
        worker.await.unwrap();
        log.lock().unwrap().clone()
    }

    /// #2127: a build is queued at P0 before anyone knows that it is a large one. Once it knows,
    /// feeds and small builds queued after it go first, and it still goes before a P2 job.
    #[tokio::test(start_paused = true)]
    async fn a_p0_job_that_is_large_gives_way() {
        let log = logged(|lane, log| async move {
            lane.submit(Priority::P2, job("rerank", "x", 1, &log));
            lane.submit(Priority::P0, large("large", 4, 2, &log));
            lane.submit(Priority::P0, large("second", 2, 2, &log));
            tokio::time::sleep(Duration::from_secs(1)).await;
            lane.submit(Priority::P1, job("ingest", "f", 1, &log));
            lane.submit(Priority::P0, build("small", 2, 1, &log));
        })
        .await;
        assert_eq!(
            log,
            [
                "build:large#1",
                "build:second#1",
                "build:small#1",
                "build:small#2",
                "ingest:f#1",
                "build:large#2",
                "build:large#3",
                "build:large#4",
                "build:second#2",
                "rerank:x#1",
            ],
            "and one large job after the other"
        );
    }

    /// A large build that aged up to P1 while it waited still lets P0 jobs past.
    #[tokio::test(start_paused = true)]
    async fn a_large_job_that_aged_still_gives_way_to_p0() {
        let log = logged(|lane, log| async move {
            lane.submit(Priority::P0, large("large", 4, 1, &log));
            lane.submit(Priority::P1, build("import", 1, 1300, &log));
            lane.submit(Priority::P0, large("second", 2, 1, &log));
            // During the build's second step, after the import: the build is P1 by then.
            tokio::time::sleep(Duration::from_millis(1_302_500)).await;
            lane.submit(Priority::P1, job("ingest", "f", 1, &log));
            lane.submit(Priority::P0, job("delta", "x", 1, &log));
        })
        .await;
        assert_eq!(
            log,
            [
                "build:large#1",
                "build:second#1",
                "build:import#1",
                "build:large#2",
                "delta:x#1",
                "build:large#3",
                "build:large#4",
                "build:second#2",
                "ingest:f#1",
            ],
            "and at P1 the order is that of the queue"
        );
    }

    /// #2127: a build's step can take as long as its bundle is large. P0 jobs that allow it run
    /// beside it to their end, however long that takes, and every other job waits.
    #[tokio::test(start_paused = true)]
    async fn small_jobs_run_beside_a_long_step() {
        let log = logged(|lane, log| async move {
            lane.submit(Priority::P0, large("large", 2, 100, &log));
            tokio::time::sleep(Duration::from_secs(1)).await;
            lane.submit(Priority::P0, job("verdicts", "p", 1, &log));
            lane.submit(Priority::P1, build("feed", 1, 1, &log));
            lane.submit(Priority::P0, build("a", 5, 4, &log));
            lane.submit(Priority::P0, large("b", 2, 1, &log));
            assert_eq!(lane.active_depth(), 5);
            tokio::time::sleep(Duration::from_millis(4500)).await;
            let q = lane.queue_view(None);
            assert_eq!(q.running.unwrap().target, "a", "the small job is the one shown");
            assert_eq!((q.running_total, lane.active_depth()), (2, 5), "both count");
            tokio::time::sleep(Duration::from_secs(25)).await;
            assert_eq!(lane.stats().running.as_deref(), Some("build:large"));
            assert_eq!(log.lock().unwrap().len(), 6);
        })
        .await;
        assert_eq!(
            log,
            [
                "build:a#1",
                "build:b#1", // beside `a`, which takes long by now
                "build:a#2",
                "build:a#3",
                "build:a#4",
                "build:a#5",
                "build:large#1",
                "verdicts:p#1",
                "build:feed#1",
                "build:large#2",
                "build:b#2",
            ]
        );
    }

    /// A step that doesn't allow it has nothing run beside it; one beside another does, and there
    /// it ends.
    #[tokio::test(start_paused = true)]
    async fn at_most_three_jobs_run_at_once() {
        let log = logged(|lane, log| async move {
            let mut setup = build("setup", 1, 100, &log);
            setup.lets_in = false;
            lane.submit(Priority::P0, setup);
            for (target, secs) in [("a", 100), ("b", 60), ("c", 20), ("d", 1)] {
                lane.submit(Priority::P0, build(target, 1, secs, &log));
            }
            tokio::time::sleep(Duration::from_secs(116)).await;
            assert_eq!(lane.queue_view(None).running_total, 3);
        })
        .await;
        assert_eq!(
            log,
            [
                "build:setup#1",
                "build:c#1",
                "build:d#1",
                "build:b#1",
                "build:a#1"
            ]
        );
    }

    /// A stop during a long step ends the job beside it too, and what either's drop queues is
    /// refused.
    #[tokio::test(start_paused = true)]
    async fn a_stop_drops_both_running_jobs() {
        let lane = HeavyLane::new(100, HeavyLane::AGING_STEP);
        let log = Log::default();
        let stop = CancellationToken::new();
        let worker = tokio::spawn(lane.clone().run(stop.clone()));
        lane.submit(Priority::P0, build("large", 1, 100, &log));
        lane.submit(Priority::P0, build("small", 1, 50, &log));
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(lane.active_depth(), 2);
        stop.cancel();
        worker.await.unwrap();
        assert!(lane.idle() && lane.is_closed());
        assert!(lane.stats().running.is_none());
        assert_eq!(Arc::strong_count(&log), 1, "both jobs are gone");
    }

    /// System → Queues names a job by its kind's registry entry, and counts every waiting job.
    #[tokio::test]
    async fn a_queue_view_names_listed_kinds_and_counts_every_waiting_job() {
        let lane = HeavyLane::new(100, Duration::from_secs(600));
        let log = Arc::new(Mutex::new(Vec::new()));
        for target in ["a", "b", "c"] {
            lane.submit(Priority::P2, job("retention", target, 1, &log));
        }
        lane.submit(Priority::P2, job("unlisted", "d", 1, &log));
        let view = lane.queue_view(Some("retention"));
        assert_eq!((view.waiting.len(), view.waiting_total), (3, 3));
        assert!(view.waiting.iter().all(|j| j.name == Some("Retention")));
        assert_eq!(lane.queue_view(Some("unlisted")).waiting[0].name, None);
        assert_eq!(lane.queue_view(None).waiting_total, 4);
    }

    #[test]
    fn aging() {
        let lane = HeavyLane::new(10, Duration::from_secs(600));
        let m = |x: u64| Duration::from_secs(x * 60);
        assert_eq!(lane.effective(Priority::P3, m(0)), 3);
        assert_eq!(lane.effective(Priority::P3, m(10)), 2);
        assert_eq!(lane.effective(Priority::P3, m(20)), 1);
        assert_eq!(lane.effective(Priority::P3, m(500)), 1, "never better than P1");
        assert_eq!(lane.effective(Priority::P2, m(15)), 1);
        assert_eq!(lane.effective(Priority::P1, m(500)), 1);
        assert_eq!(lane.effective(Priority::P0, m(0)), 0);
    }

    #[tokio::test]
    async fn aged_job_overtakes_newer_same_level() {
        let lane = HeavyLane::new(100, Duration::from_millis(20));
        let log = Arc::new(Mutex::new(Vec::new()));
        lane.submit(Priority::P3, job("old", "x", 1, &log));
        tokio::time::sleep(Duration::from_millis(50)).await; // aged to P1
        lane.submit(Priority::P2, job("new", "y", 1, &log));
        let stop = CancellationToken::new();
        let h = tokio::spawn(lane.clone().run(stop.clone()));
        wait_idle(&lane).await;
        stop.cancel();
        h.await.unwrap();
        assert_eq!(log.lock().unwrap()[0], "old:x#1");
    }

    #[tokio::test]
    async fn time_spent_running_does_not_age_a_job() {
        // core.md §3: aging is for waiting jobs. A long P2 job between two of its steps must not
        // outrank a P1 ingest queued after it started.
        let lane = HeavyLane::new(100, Duration::from_millis(20));
        let log = Arc::new(Mutex::new(Vec::new()));
        struct Slow(Arc<Mutex<Vec<String>>>, usize);
        impl HeavyJob for Slow {
            fn kind(&self) -> &str {
                "rebuild"
            }
            fn target(&self) -> &str {
                "b1"
            }
            fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
                Box::pin(async move {
                    self.1 += 1;
                    self.0.lock().unwrap().push(format!("rebuild#{}", self.1));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Ok(if self.1 >= 3 { Step::Done } else { Step::More })
                })
            }
        }
        lane.submit(Priority::P2, Box::new(Slow(log.clone(), 0)));
        let stop = CancellationToken::new();
        let h = tokio::spawn(lane.clone().run(stop.clone()));
        while log.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
        lane.submit(Priority::P1, job("ingest", "f1", 1, &log));
        wait_idle(&lane).await;
        stop.cancel();
        h.await.unwrap();
        let log = log.lock().unwrap().clone();
        assert_eq!(log, vec!["rebuild#1", "ingest:f1#1", "rebuild#2", "rebuild#3"]);
    }

    #[tokio::test]
    async fn a_newer_submission_does_not_throw_away_a_running_job() {
        // core.md §3: coalescing replaces queued jobs; a started job keeps its progress (an
        // hourly retention run doesn't restart from its first table) and the newer one runs
        // after it.
        struct Tagged(&'static str, usize, usize, Arc<Mutex<Vec<String>>>);
        impl HeavyJob for Tagged {
            fn kind(&self) -> &str {
                "retention"
            }
            fn target(&self) -> &str {
                "core"
            }
            fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
                Box::pin(async move {
                    self.1 += 1;
                    self.3.lock().unwrap().push(format!("{}#{}", self.0, self.1));
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok(if self.1 >= self.2 { Step::Done } else { Step::More })
                })
            }
        }
        let lane = HeavyLane::new(100, Duration::from_secs(600));
        let log = Arc::new(Mutex::new(Vec::new()));
        lane.submit(Priority::P3, Box::new(Tagged("first", 0, 3, log.clone())));
        let stop = CancellationToken::new();
        let h = tokio::spawn(lane.clone().run(stop.clone()));
        while log.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            lane.submit(Priority::P3, Box::new(Tagged("second", 0, 1, log.clone()))),
            Submitted::Queued
        );
        // A third one coalesces into the queued second, not into the running first.
        assert_eq!(
            lane.submit(Priority::P3, Box::new(Tagged("third", 0, 1, log.clone()))),
            Submitted::Coalesced
        );
        wait_idle(&lane).await;
        stop.cancel();
        h.await.unwrap();
        let log = log.lock().unwrap().clone();
        assert_eq!(log, vec!["first#1", "first#2", "first#3", "third#1"]);
    }

    #[tokio::test]
    async fn bounded_queue_drops() {
        let lane = HeavyLane::new(2, Duration::from_secs(600));
        let log = Arc::new(Mutex::new(Vec::new()));
        lane.submit(Priority::P3, job("a", "1", 1, &log));
        lane.submit(Priority::P3, job("a", "2", 1, &log));
        assert_eq!(
            lane.submit(Priority::P3, job("a", "3", 1, &log)),
            Submitted::Dropped
        );
        assert_eq!(lane.stats().dropped, 1);
    }

    #[tokio::test]
    async fn light_lane_limits() {
        let lane = LightLane::new(8, 100);
        lane.set_limit("prov", 2);
        let running = Arc::new(AtomicUsize::new(0));
        let max_prov = Arc::new(AtomicUsize::new(0));
        let mut hs = Vec::new();
        for _ in 0..10 {
            // Said again with each reload of the configuration: the jobs under way still count.
            lane.set_limit("prov", 2);
            let r = running.clone();
            let m = max_prov.clone();
            hs.push(
                lane.spawn(Some("prov"), async move {
                    let n = r.fetch_add(1, Ordering::SeqCst) + 1;
                    m.fetch_max(n, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    r.fetch_sub(1, Ordering::SeqCst);
                })
                .unwrap(),
            );
        }
        for h in hs {
            h.await.unwrap();
        }
        assert!(max_prov.load(Ordering::SeqCst) <= 2);
        assert_eq!(lane.depth(), 0);

        // Global limit of 8.
        let running = Arc::new(AtomicUsize::new(0));
        let max = Arc::new(AtomicUsize::new(0));
        let mut hs = Vec::new();
        for i in 0..30 {
            let r = running.clone();
            let m = max.clone();
            let key = format!("k{i}");
            hs.push(
                lane.spawn(Some(&key), async move {
                    let n = r.fetch_add(1, Ordering::SeqCst) + 1;
                    m.fetch_max(n, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    r.fetch_sub(1, Ordering::SeqCst);
                })
                .unwrap(),
            );
        }
        for h in hs {
            h.await.unwrap();
        }
        assert!(max.load(Ordering::SeqCst) <= 8);

        let small = LightLane::new(1, 1);
        let gate = Arc::new(Notify::new());
        let g = gate.clone();
        let h = small.spawn(None, async move { g.notified().await }).unwrap();
        assert!(small.spawn(None, async {}).is_none());
        assert_eq!(small.dropped(), 1);
        gate.notify_one();
        h.await.unwrap();
    }

    /// core.md §3, README §2 capped shares: jobs under a group key (all feed checks) never take
    /// more than the group's share of the lane, whatever their own keys (providers); other light
    /// work always finds the rest free.
    #[tokio::test]
    async fn light_lane_group_share_leaves_room_for_other_work() {
        let lane = LightLane::new(8, 100);
        lane.set_limit("feeds", 4);
        for p in ["a", "b", "c", "d"] {
            lane.set_limit(&format!("feed:{p}"), 2);
        }
        let gate = Arc::new(Notify::new());
        let running = Arc::new(AtomicUsize::new(0));
        let mut hs = Vec::new();
        for i in 0..16 {
            let (g, r) = (gate.clone(), running.clone());
            let key = format!("feed:{}", ["a", "b", "c", "d"][i % 4]);
            hs.push(
                lane.spawn_slotted(&[key.as_str(), "feeds"], move |_| async move {
                    r.fetch_add(1, Ordering::SeqCst);
                    g.notified().await;
                    r.fetch_sub(1, Ordering::SeqCst);
                })
                .unwrap(),
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            running.load(Ordering::SeqCst),
            4,
            "feed checks hold at most half the lane"
        );
        // Other light work still runs at once.
        let other = tokio::time::timeout(Duration::from_secs(5), lane.spawn(None, async { 7 }).unwrap())
            .await
            .expect("not starved")
            .unwrap();
        assert_eq!(other, 7);
        for _ in 0..2000 {
            if hs.iter().all(|h| h.is_finished()) {
                break;
            }
            gate.notify_waiters();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        for h in hs {
            h.await.unwrap();
        }
        assert_eq!(lane.depth(), 0);
    }

    /// A job waiting on another job ([`LightSlot::released`]) holds no slot meanwhile.
    #[tokio::test]
    async fn light_slot_released_while_waiting() {
        let lane = LightLane::new(1, 10);
        let gate = Arc::new(Notify::new());
        let g = gate.clone();
        let waiter = lane
            .spawn_slotted(&[], move |slot| async move {
                slot.released(g.notified()).await;
                "woke"
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        // The only slot is free while the first job waits.
        let other = tokio::time::timeout(Duration::from_secs(5), lane.spawn(None, async { 1 }).unwrap())
            .await
            .expect("the waiting job gave its slot back")
            .unwrap();
        assert_eq!(other, 1);
        gate.notify_one();
        assert_eq!(waiter.await.unwrap(), "woke");
    }

    /// The internet of a check: each answer is a body that ends once the test says so.
    struct Bodies(Mutex<Vec<tokio::sync::oneshot::Receiver<()>>>);

    #[async_trait::async_trait]
    impl picket_download::HttpClient for Bodies {
        async fn send(
            &self,
            req: picket_download::Req,
        ) -> Result<picket_download::Resp, picket_download::HttpError> {
            let end = self.0.lock().unwrap().remove(0);
            let body = futures_util::stream::once(async move {
                end.await.ok();
                Ok(bytes::Bytes::from_static(b"a.example\n"))
            });
            Ok(picket_download::Resp {
                head: Default::default(),
                url: req.request.url,
                redirects: 0,
                body: Box::pin(body),
            })
        }
    }

    /// The checks of a test: jobs of one lane that each download a file.
    struct Checks {
        lane: LightLane,
        dir: tempfile::TempDir,
    }

    type Ends = tokio::sync::oneshot::Sender<()>;

    impl Checks {
        /// A lane with core's shares: two checks for a module, four in all.
        fn new() -> Self {
            let lane = LightLane::new(8, 100);
            lane.set_limit("feeds", 4);
            for module in ["feed:a", "feed:b", "feed:c", "feed:d", "feed:e"] {
                lane.set_limit(module, 2);
            }
            let dir = tempfile::tempdir().unwrap();
            Self { lane, dir }
        }

        /// A context whose downloads end when the senders say so.
        fn ctx(&self, downloads: usize) -> (picket_download::Ctx, Vec<Ends>) {
            let (ends, bodies) = (0..downloads).map(|_| tokio::sync::oneshot::channel()).unzip();
            let http = Arc::new(Bodies(Mutex::new(bodies)));
            let ctx = picket_download::Ctx::new(http, "p", self.dir.path(), 1 << 20, Default::default());
            (ctx, ends)
        }

        /// Starts a check of `module` that downloads one file, and gives what ends the download.
        fn slow(&self, module: &str) -> (Ends, JoinHandle<()>) {
            self.start(module, 0)
        }

        fn start(&self, module: &str, kept: usize) -> (Ends, JoinHandle<()>) {
            let (ctx, mut ends) = self.ctx(1);
            let check = self
                .lane
                .spawn_slotted(&[module, "feeds"], move |slot| async move {
                    let ctx = ctx.with_slot(slot.keeping(kept));
                    stage(&ctx).await;
                });
            (ends.remove(0), check.unwrap())
        }

        /// Runs a check of `module` that needs no download, unless its slots stay taken.
        async fn runs(&self, module: &str) -> bool {
            let mut check = self.lane.spawn_slotted(&[module, "feeds"], |_| async {}).unwrap();
            let ran = tokio::time::timeout(Duration::from_millis(100), &mut check)
                .await
                .is_ok();
            check.abort();
            ran
        }

        fn free(&self) -> (usize, usize, usize) {
            let key = |k| self.lane.key_semaphore(k).unwrap().available_permits();
            (
                key("feed:a"),
                key("feeds"),
                self.lane.downloads.available_permits(),
            )
        }
    }

    async fn stage(ctx: &picket_download::Ctx) {
        let req = picket_download::Req::get("https://lists.example/a".parse().unwrap());
        let resp = ctx.send(req).await.unwrap();
        ctx.stage(resp).await.unwrap();
    }

    /// Lets every job get as far as it can, `secs` later.
    async fn pass(secs: u64) {
        tokio::time::sleep(Duration::from_secs(secs)).await; // flaky-ok: a paused clock
    }

    /// Slow downloads leave the checks' slots to others, of the same module and of another one. A small
    /// file keeps them, so that its check doesn't queue again.
    #[tokio::test(start_paused = true)]
    async fn slow_downloads_leave_the_slots_to_others() {
        let checks = Checks::new();
        let slow = ["feed:a", "feed:a", "feed:b", "feed:b"].map(|m| checks.slow(m));
        pass(9).await;
        assert!(!checks.runs("feed:a").await);
        assert!(!checks.runs("feed:c").await);
        pass(2).await;
        assert!(checks.runs("feed:a").await);
        assert!(checks.runs("feed:c").await);
        assert_eq!(checks.free(), (2, 4, 4));
        for (end, check) in slow {
            end.send(()).unwrap();
            check.await.unwrap();
        }
        assert_eq!(checks.free(), (2, 4, LightLane::DOWNLOADS));
    }

    /// A ninth slow download goes on under its check's slots, and changes over when one ends. One that
    /// ends itself frees its place before its check waits for the slots.
    #[tokio::test(start_paused = true)]
    async fn a_ninth_slow_download_keeps_its_slots_until_one_ends() {
        let checks = Checks::new();
        let mut slow = Vec::new();
        for module in ["feed:a", "feed:b", "feed:c", "feed:d"] {
            slow.extend([checks.slow(module), checks.slow(module)]);
            pass(11).await;
        }
        assert_eq!(checks.free(), (2, 4, 0));
        let (ninth_ends, ninth) = checks.slow("feed:a");
        let (tenth_ends, tenth) = checks.slow("feed:a");
        pass(60).await;
        assert_eq!(checks.free(), (0, 2, 0), "they download on under their own slots");
        tenth_ends.send(()).unwrap();
        tenth.await.unwrap();
        assert_eq!(checks.free(), (1, 3, 0));

        // The others hold every slot now, so the first check waits for them after its download.
        let (stop, _) = tokio::sync::broadcast::channel::<()>(1);
        for module in ["feed:b", "feed:c", "feed:d"] {
            let mut stopped = stop.subscribe();
            checks
                .lane
                .spawn_slotted(
                    &[module, "feeds"],
                    |_| async move { stopped.recv().await.is_ok() },
                )
                .unwrap();
        }
        pass(1).await;
        let (end, first) = slow.swap_remove(7);
        end.send(()).unwrap();
        pass(1).await;
        // The ninth has the place, and its slot let the first check end.
        assert_eq!(checks.free(), (2, 1, 0));
        assert!(first.is_finished());
        ninth_ends.send(()).unwrap();
        stop.send(()).unwrap();
        ninth.await.unwrap();
        for (end, check) in slow {
            end.send(()).unwrap();
            check.await.unwrap();
        }
        assert_eq!(checks.free(), (2, 4, LightLane::DOWNLOADS));
    }

    /// Two checks of a module that keeps its slot (`misp`) never overlap. Other modules use the shared one.
    #[tokio::test(start_paused = true)]
    async fn a_module_can_keep_its_own_slot_while_it_downloads() {
        let checks = Checks::new();
        checks.lane.set_limit("feed:a", 1);
        let (end, first) = checks.start("feed:a", 1);
        pass(11).await;
        assert_eq!(checks.free(), (0, 4, 7));
        assert!(!checks.runs("feed:a").await);
        assert!(checks.runs("feed:b").await);
        end.send(()).unwrap();
        first.await.unwrap();
        assert!(checks.runs("feed:a").await);
    }

    /// A download within a wait, side by side with another and given up halfway: the check goes on
    /// without its slots until none of them is under way, and has them then.
    #[tokio::test(start_paused = true)]
    async fn parts_of_a_check_can_be_away_together() {
        let checks = Checks::new();
        let (ctx, mut ends) = checks.ctx(4);
        let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
        let check = checks
            .lane
            .spawn_slotted(&["feed:a", "feeds"], move |slot| async move {
                let ctx = ctx.with_slot(slot);
                ctx.waiting(stage(&ctx)).await;
                tell.send("nested").unwrap();
                let one = async {
                    stage(&ctx).await;
                    tell.send("one").unwrap();
                };
                let two = async {
                    stage(&ctx).await;
                    tell.send("two").unwrap();
                };
                tokio::join!(one, two);
                let given_up = tokio::time::timeout(Duration::from_secs(30), stage(&ctx)).await;
                assert!(given_up.is_err());
                // The next wait of the check brings them back.
                ctx.waiting(async {}).await;
                tell.send("given up").unwrap();
                std::future::pending::<()>().await;
            });
        let check = check.unwrap();
        pass(1).await;
        assert_eq!(checks.free(), (2, 4, 8), "a wait gives them back at once");
        ends.remove(0).send(()).unwrap();
        assert_eq!(told.recv().await, Some("nested"));
        assert_eq!(checks.free(), (1, 3, 8));
        pass(11).await;
        assert_eq!(checks.free(), (2, 4, 6));
        ends.remove(0).send(()).unwrap();
        assert_eq!(told.recv().await, Some("one"));
        assert_eq!(checks.free(), (2, 4, 7), "the other still downloads");
        ends.remove(0).send(()).unwrap();
        assert_eq!(told.recv().await, Some("two"));
        assert_eq!(told.recv().await, Some("given up"));
        assert_eq!(checks.free(), (1, 3, 8));
        check.abort();
        assert!(check.await.unwrap_err().is_cancelled());
        assert_eq!(checks.free(), (2, 4, 8));
    }

    /// A download that starts while another part of its check waits for the slots goes on, and so does that
    /// part. A check that ends meanwhile holds nothing.
    #[tokio::test(start_paused = true)]
    async fn a_download_starts_while_the_slots_are_taken_again() {
        let checks = Checks::new();
        checks.lane.set_limit("feed:a", 1);
        let (ctx, mut ends) = checks.ctx(2);
        let (go, started) = tokio::sync::oneshot::channel::<()>();
        let check = checks
            .lane
            .spawn_slotted(&["feed:a", "feeds"], move |slot| async move {
                let ctx = ctx.with_slot(slot);
                let later = async {
                    started.await.unwrap();
                    stage(&ctx).await;
                };
                tokio::join!(stage(&ctx), later);
                ctx.uncounted()
            });
        pass(11).await;
        // Another check has the module's slot when the first download ends.
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let other = checks
            .lane
            .spawn_slotted(&["feed:a", "feeds"], |_| async { stopped.await.is_ok() })
            .unwrap();
        pass(1).await;
        ends.remove(0).send(()).unwrap();
        pass(1).await;
        go.send(()).unwrap();
        pass(20).await;
        assert_eq!(checks.free(), (0, 3, 7), "the second one has a place");
        stop.send(()).unwrap();
        assert!(other.await.unwrap());
        pass(1).await;
        assert_eq!(
            checks.free(),
            (1, 4, 7),
            "nothing is held for the part that waited"
        );
        ends.remove(0).send(()).unwrap();
        // Neither the downloads nor the wait for the slots count towards the check's deadline.
        assert_eq!(check.unwrap().await.unwrap(), Duration::from_secs(34));
        assert_eq!(checks.free(), (1, 4, 8));
    }

    /// A job whose step panics.
    struct Panics;

    impl HeavyJob for Panics {
        fn kind(&self) -> &str {
            "panics"
        }
        fn target(&self) -> &str {
            "x"
        }
        fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
            Box::pin(async { panic!("boom") })
        }
    }

    #[tokio::test]
    async fn heavy_lane_survives_a_panicking_job() {
        let lane = HeavyLane::new(100, Duration::from_secs(600));
        let log = Arc::new(Mutex::new(Vec::new()));
        lane.submit(Priority::P0, Box::new(Panics));
        lane.submit(Priority::P1, job("after", "y", 1, &log));
        let stop = CancellationToken::new();
        let h = tokio::spawn(lane.clone().run(stop.clone()));
        for _ in 0..1000 {
            if !log.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(
            log.lock().unwrap().clone(),
            vec!["after:y#1"],
            "the lane kept running"
        );
        assert_eq!(lane.stats().failed, 1);
        assert!(!h.is_finished());
        stop.cancel();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn light_lane_panic_frees_its_slot() {
        let lane = LightLane::new(2, 2);
        let h = lane
            .spawn(None, async {
                if lane_panics() {
                    panic!("boom");
                }
            })
            .unwrap();
        assert!(h.await.is_err());
        assert_eq!(lane.depth(), 0, "a panicking job leaves no phantom entry");
        assert!(lane.spawn(None, async {}).unwrap().await.is_ok());
        assert!(lane.spawn(None, async {}).unwrap().await.is_ok());
    }

    fn lane_panics() -> bool {
        true
    }

    #[tokio::test(start_paused = true)]
    async fn debounce_is_bounded_by_max_wait() {
        let fired = Arc::new(Mutex::new(Vec::new()));
        let f = fired.clone();
        let t0 = Instant::now();
        let d = Debouncer::with_max_wait(
            Duration::from_secs(10),
            Duration::from_secs(30),
            move |k: String| f.lock().unwrap().push((k, Instant::now())),
        );
        // A key triggered every 5 s never goes quiet for 10 s, yet still fires within 30 s.
        for i in 0..12u64 {
            tokio::time::sleep_until(t0 + Duration::from_secs(i * 5)).await;
            d.trigger("busy".to_string());
        }
        tokio::time::sleep_until(t0 + Duration::from_secs(80)).await;
        let f = fired.lock().unwrap().clone();
        assert!(f.len() >= 2, "{f:?}");
        assert!(f[0].1 - t0 <= Duration::from_secs(31), "{:?}", f[0].1 - t0);
    }

    #[tokio::test(start_paused = true)]
    async fn debounce() {
        let fired = Arc::new(Mutex::new(Vec::new()));
        let f = fired.clone();
        let d = Debouncer::new(Duration::from_secs(10), move |k: String| {
            f.lock().unwrap().push(k)
        });
        d.trigger("b1".to_string());
        tokio::time::sleep(Duration::from_secs(5)).await;
        d.trigger("b1".to_string()); // restarts the timer
        d.trigger("b2".to_string());
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(fired.lock().unwrap().is_empty(), "nothing yet at 11 s");
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut got = fired.lock().unwrap().clone();
        got.sort();
        assert_eq!(got, vec!["b1", "b2"]);
        assert_eq!(d.pending(), 0);
    }

    /// Owns a heavy lane, as the core's state owns its scheduler.
    struct Owner {
        heavy: HeavyLane,
    }

    /// A job that, when dropped, submits another job holding `owner` (as a job's drop may
    /// queue its follow-up) and records what the lane answered.
    struct SubmitsOnDrop {
        owner: Arc<Owner>,
        reserved: bool,
        answered: Arc<Mutex<Vec<bool>>>,
    }

    impl HeavyJob for SubmitsOnDrop {
        fn kind(&self) -> &str {
            "submits_on_drop"
        }
        fn target(&self) -> &str {
            "x"
        }
        fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
            Box::pin(std::future::pending())
        }
    }

    impl Drop for SubmitsOnDrop {
        fn drop(&mut self) {
            let held = self.owner.clone();
            let job = Box::new(FnJob::new("follow_up", "x", move || async move {
                drop(held);
                Ok(())
            }));
            let r = if self.reserved {
                self.owner.heavy.try_submit_reserved(Priority::P0, job)
            } else {
                self.owner.heavy.try_submit(Priority::P0, job)
            };
            self.answered.lock().unwrap().push(r.is_ok());
        }
    }

    /// Issue 82: a core cancelled while its heavy lane still holds jobs that hold its state must
    /// release that state once the worker stops (state → scheduler → queue → job → state).
    #[tokio::test]
    async fn shutdown_releases_queued_owner_state() {
        let lane = HeavyLane::new(10, Duration::from_secs(600));
        let state = Arc::new(Owner { heavy: lane.clone() });
        let weak = Arc::downgrade(&state);
        let started = Arc::new(Notify::new());
        let signal = started.clone();
        lane.submit_fn("blocked", "first", Priority::P0, move || async move {
            signal.notify_one();
            std::future::pending::<()>().await;
            Ok(())
        });
        let held = state.clone();
        lane.submit_fn("queued", "owns_state", Priority::P3, move || async move {
            drop(held);
            Ok(())
        });
        let stop = CancellationToken::new();
        let worker = tokio::spawn(lane.clone().run(stop.clone()));
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lane.depth(), 0);
        assert_eq!(lane.stats().running, None);
        assert!(lane.is_closed());
        drop(state);
        drop(lane);
        assert!(weak.upgrade().is_none(), "the queued job released the owner");
    }

    /// A stop that comes while a step finishes (the step itself cancels, then asks for another
    /// step) ends the lane there: no other queued job starts, the partly done job isn't put back,
    /// and nothing stays queued.
    #[tokio::test]
    async fn a_stop_as_a_step_ends_starts_nothing_more() {
        struct StopsThenMore(CancellationToken, Arc<Mutex<Vec<String>>>);
        impl HeavyJob for StopsThenMore {
            fn kind(&self) -> &str {
                "stops"
            }
            fn target(&self) -> &str {
                "a"
            }
            fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
                Box::pin(async move {
                    self.1.lock().unwrap().push("stops".into());
                    self.0.cancel();
                    Ok(Step::More)
                })
            }
        }
        let lane = HeavyLane::new(10, Duration::from_secs(600));
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        lane.submit(Priority::P0, Box::new(StopsThenMore(stop.clone(), log.clone())));
        lane.submit(Priority::P3, job("next", "b", 1, &log));
        let worker = tokio::spawn(lane.clone().run(stop.clone()));
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(log.lock().unwrap().clone(), vec!["stops"]);
        assert_eq!(lane.depth(), 0);
        assert!(lane.is_closed());
        assert_eq!(lane.stats().running, None);
    }

    /// After shutdown the lane admits nothing, reserved places included; a job dropped by the
    /// shutdown (the running one, or a queued one) that submits from its drop finds the lane
    /// closed, never its queue lock held, and leaves nothing queued to hold the owner.
    #[tokio::test]
    async fn closed_lane_admits_nothing_and_drops_queue_nothing() {
        let lane = HeavyLane::new(10, Duration::from_secs(600));
        let state = Arc::new(Owner { heavy: lane.clone() });
        let weak = Arc::downgrade(&state);
        let answered = Arc::new(Mutex::new(Vec::new()));
        // Running when the stop comes (its step never ends), and one queued behind it.
        lane.submit(
            Priority::P0,
            Box::new(SubmitsOnDrop {
                owner: state.clone(),
                reserved: true,
                answered: answered.clone(),
            }),
        );
        let stop = CancellationToken::new();
        let worker = tokio::spawn(lane.clone().run(stop.clone()));
        for _ in 0..1000 {
            if lane.stats().running.is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(lane.stats().running.as_deref(), Some("submits_on_drop:x"));
        struct Second(SubmitsOnDrop);
        impl HeavyJob for Second {
            fn kind(&self) -> &str {
                "second"
            }
            fn target(&self) -> &str {
                "y"
            }
            fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
                self.0.step()
            }
        }
        lane.submit(
            Priority::P3,
            Box::new(Second(SubmitsOnDrop {
                owner: state.clone(),
                reserved: false,
                answered: answered.clone(),
            })),
        );
        assert_eq!(lane.depth(), 1);
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            *answered.lock().unwrap(),
            vec![false, false],
            "both drops were refused"
        );
        assert_eq!(lane.depth(), 0);
        // Later submissions are refused too, and counted as nothing queued.
        assert_eq!(
            lane.submit_fn("late", "z", Priority::P0, || async { Ok(()) }),
            Submitted::Dropped
        );
        assert!(
            lane.try_submit_reserved(
                Priority::P0,
                Box::new(FnJob::new("late", "r", || async { Ok(()) }))
            )
            .is_err()
        );
        assert_eq!(lane.depth(), 0);
        drop(state);
        drop(lane);
        assert!(weak.upgrade().is_none());
    }

    /// The activity signal changes with each queue change, so a waiter needs no polling: it
    /// sees the job queued, and wakes at the end of the job's last step.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn activity_signals_every_change() {
        let lane = HeavyLane::new(100, Duration::from_secs(600));
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut activity = lane.activity();
        activity.borrow_and_update();
        lane.submit(Priority::P0, job("k", "t", 3, &log));
        assert!(activity.has_changed().unwrap(), "queued");
        let stop = CancellationToken::new();
        let worker = tokio::spawn(lane.clone().run(stop.clone()));
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                activity.borrow_and_update();
                let s = lane.stats();
                if lane.depth() == 0 && s.running.is_none() && s.completed == 1 {
                    return;
                }
                activity.changed().await.unwrap();
            }
        })
        .await
        .expect("the lane signals the job's end");
        assert_eq!(log.lock().unwrap().len(), 3);
        stop.cancel();
        worker.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jobs_snapshot_orders_all_visible_fields_atomically_and_rotates_epoch() {
        let sched = Scheduler::new();
        let sched2 = Scheduler::new();
        let s0 = sched.snapshot();
        assert_ne!(
            s0.epoch,
            sched2.snapshot().epoch,
            "each Scheduler instance gets a distinct snapshot epoch"
        );
        assert_eq!(s0.seq, 0);
        assert_eq!(s0.light_depth, 0);
        assert_eq!(s0.light_dropped, 0);
        assert_eq!(s0.heavy_depth, 0);
        assert_eq!(s0.heavy_dropped, 0);
        assert_eq!(s0.heavy_completed, 0);
        assert_eq!(s0.heavy_failed, 0);
        assert_eq!(s0.heavy_running, None);

        // 1. Light lane depth & dropped transitions advance `snapshot_seq` monotonically.
        let gate = Arc::new(tokio::sync::Notify::new());
        let entered = Arc::new(tokio::sync::Notify::new());
        let g2 = gate.clone();
        let e2 = entered.clone();
        let light_handle = sched
            .light
            .spawn(None, async move {
                e2.notify_one();
                g2.notified().await;
            })
            .unwrap();
        let s1 = sched.snapshot();
        assert_eq!(s1.epoch, s0.epoch);
        assert_eq!(s1.seq, 1);
        assert_eq!(s1.light_depth, 1);
        entered.notified().await;
        gate.notify_one();
        light_handle.await.unwrap();
        let s2 = sched.snapshot();
        assert_eq!(s2.seq, 2);
        assert_eq!(s2.light_depth, 0);

        // Separate capped light lane proves `light_dropped` also bumps `seq` atomically.
        let capped_snap = Arc::new(Mutex::new(JobsSnapshot::new()));
        let capped_light = LightLane::with_snapshot(1, 1, capped_snap.clone());
        let gate2 = Arc::new(tokio::sync::Notify::new());
        let g3 = gate2.clone();
        let h1 = capped_light
            .spawn(None, async move {
                g3.notified().await;
            })
            .unwrap();
        assert!(capped_light.spawn(None, async {}).is_none());
        let cs = capped_snap.lock().unwrap().clone();
        assert_eq!(cs.light_depth, 1);
        assert_eq!(cs.light_dropped, 1);
        assert_eq!(cs.seq, 2);
        gate2.notify_one();
        h1.await.unwrap();
        let cs_done = capped_snap.lock().unwrap().clone();
        assert_eq!(cs_done.light_depth, 0);
        assert_eq!(cs_done.light_dropped, 1);
        assert_eq!(cs_done.seq, 3);

        // 2. Heavy lane transitions: submit (depth), coalesce (no visible JobsView change ->
        //    no spurious seq bump), pick (running + depth atomically in 1 step), complete (ok),
        //    and fail each advance `seq` monotonically under the same `epoch`.
        let step_started = Arc::new(tokio::sync::Notify::new());
        let step_release = Arc::new(tokio::sync::Notify::new());
        let ss = step_started.clone();
        let sr = step_release.clone();
        assert_eq!(
            sched
                .heavy
                .submit_fn("bundle_build", "b1", Priority::P1, move || async move {
                    ss.notify_one();
                    sr.notified().await;
                    Ok(())
                }),
            Submitted::Queued
        );
        let s3 = sched.snapshot();
        assert_eq!(s3.heavy_depth, 1);
        assert_eq!(sched.heavy.active_depth(), 1);
        assert!(s3.seq > s2.seq);

        // Coalescing replaces the queued entry without changing any JobsView field.
        let ss2 = step_started.clone();
        let sr2 = step_release.clone();
        assert_eq!(
            sched
                .heavy
                .submit_fn("bundle_build", "b1", Priority::P0, move || async move {
                    ss2.notify_one();
                    sr2.notified().await;
                    Ok(())
                }),
            Submitted::Coalesced
        );
        assert_eq!(sched.snapshot().seq, s3.seq);

        let stop = CancellationToken::new();
        let worker = sched.start(stop.clone());
        step_started.notified().await;
        let s_running = sched.snapshot();
        assert_eq!(s_running.epoch, s0.epoch);
        assert_eq!(s_running.heavy_depth, 0);
        assert_eq!(sched.heavy.active_depth(), 1);
        assert_eq!(s_running.heavy_running.as_deref(), Some("bundle_build:b1"));
        assert_eq!(s_running.heavy_completed, 0);
        assert_eq!(
            s_running.seq,
            s3.seq + 1,
            "pick updates heavy_running and heavy_depth in one atomic transition"
        );

        let mut act = sched.heavy.activity();
        act.borrow_and_update();
        step_release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let s = sched.snapshot();
                if s.heavy_completed == 1 && s.heavy_running.is_none() {
                    break;
                }
                act.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        let s_done = sched.snapshot();
        assert_eq!(s_done.heavy_completed, 1);
        assert_eq!(s_done.heavy_running, None);
        assert_eq!(sched.heavy.active_depth(), 0);
        assert_eq!(
            s_done.seq,
            s_running.seq + 1,
            "completion increments heavy_completed and clears heavy_running atomically"
        );

        // Failing job increments heavy_failed and clears heavy_running atomically.
        assert_eq!(
            sched
                .heavy
                .submit_fn("feed_ingest", "f1", Priority::P1, || async {
                    Err(anyhow::anyhow!("boom"))
                }),
            Submitted::Queued
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let s = sched.snapshot();
                if s.heavy_failed == 1 && s.heavy_running.is_none() {
                    break;
                }
                act.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        let s_fail = sched.snapshot();
        assert_eq!(s_fail.heavy_failed, 1);
        assert_eq!(s_fail.heavy_running, None);
        assert!(s_fail.seq > s_done.seq);

        // 3. Heavy drop advances `seq` atomically.
        let capped_heavy_snap = Arc::new(Mutex::new(JobsSnapshot::new()));
        let capped_heavy = HeavyLane::with_snapshot(1, Duration::from_secs(600), capped_heavy_snap.clone());
        assert_eq!(
            capped_heavy.submit_fn("k", "a", Priority::P1, || async { Ok(()) }),
            Submitted::Queued
        );
        assert_eq!(
            capped_heavy.submit_fn("k", "b", Priority::P1, || async { Ok(()) }),
            Submitted::Dropped
        );
        let chs = capped_heavy_snap.lock().unwrap().clone();
        assert_eq!(chs.heavy_depth, 1);
        assert_eq!(chs.heavy_dropped, 1);
        assert_eq!(chs.seq, 2);

        // 4. Rollover past MAX_SNAPSHOT_SEQ rotates `epoch` and resets `seq = 0`.
        let mut wrap = JobsSnapshot::new();
        let old_epoch = wrap.epoch.clone();
        wrap.seq = MAX_SNAPSHOT_SEQ;
        wrap.bump_seq();
        assert_ne!(wrap.epoch, old_epoch);
        assert_eq!(wrap.seq, 0);

        stop.cancel();
        worker.await.unwrap();
    }

    struct SamplerGuard {
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl SamplerGuard {
        fn spawn(f: impl FnOnce(Arc<AtomicBool>) + Send + 'static) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let f_stop = Arc::clone(&stop);
            let handle = std::thread::spawn(move || f(f_stop));
            Self {
                stop,
                handle: Some(handle),
            }
        }

        fn finish(mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(h) = self.handle.take() {
                h.join().unwrap();
            }
        }
    }

    impl Drop for SamplerGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(h) = self.handle.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort sampler thread cleanup during unwind"
                )]
                let _ = h.join();
            }
        }
    }

    async fn wait_until_snapshot(
        sched: &Scheduler,
        mut act: tokio::sync::watch::Receiver<u64>,
        mut pred: impl FnMut(&JobsSnapshot) -> bool,
    ) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if pred(&sched.snapshot()) {
                    break;
                }
                act.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
    }

    struct TwoStepJob {
        step: usize,
        step1_started: Arc<Notify>,
        step1_release: Arc<Notify>,
        step2_started: Arc<Notify>,
        step2_release: Arc<Notify>,
    }

    impl HeavyJob for TwoStepJob {
        fn kind(&self) -> &str {
            "two"
        }
        fn target(&self) -> &str {
            "step"
        }
        fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
            self.step += 1;
            let step = self.step;
            let s1_start = Arc::clone(&self.step1_started);
            let s1_rel = Arc::clone(&self.step1_release);
            let s2_start = Arc::clone(&self.step2_started);
            let s2_rel = Arc::clone(&self.step2_release);
            Box::pin(async move {
                if step == 1 {
                    s1_start.notify_one();
                    s1_rel.notified().await;
                    Ok(Step::More)
                } else {
                    s2_start.notify_one();
                    s2_rel.notified().await;
                    Ok(Step::Done)
                }
            })
        }
    }

    struct DropEnqueueJob {
        kind: &'static str,
        target: &'static str,
        remaining: usize,
        fail_on_last: bool,
        supersedable: bool,
        lane: HeavyLane,
        followup_kind: &'static str,
        followup_started: Arc<Notify>,
        followup_release: Arc<Notify>,
        queue_lock_held_in_drop: Arc<AtomicBool>,
        in_drop_tx: Option<std::sync::mpsc::Sender<()>>,
        drop_release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl HeavyJob for DropEnqueueJob {
        fn kind(&self) -> &str {
            self.kind
        }
        fn target(&self) -> &str {
            self.target
        }
        fn supersedable(&self) -> bool {
            self.supersedable
        }
        fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
            if self.remaining > 1 {
                self.remaining -= 1;
                Box::pin(async { Ok(Step::More) })
            } else if self.fail_on_last {
                Box::pin(async { Err(anyhow::anyhow!("controlled failure")) })
            } else {
                Box::pin(async { Ok(Step::Done) })
            }
        }
    }

    impl Drop for DropEnqueueJob {
        fn drop(&mut self) {
            if let Some(tx) = self.in_drop_tx.take() {
                #[expect(clippy::let_underscore_must_use, reason = "test drop synchronization channel")]
                let _ = tx.send(());
            }
            if let Some(rx) = self.drop_release_rx.take() {
                #[expect(clippy::let_underscore_must_use, reason = "test drop synchronization channel")]
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            match self.lane.inner.queue.try_lock() {
                Ok(guard) => drop(guard),
                Err(std::sync::TryLockError::WouldBlock) => {
                    self.queue_lock_held_in_drop.store(true, Ordering::Release);
                    return;
                }
                Err(std::sync::TryLockError::Poisoned(_)) => return,
            }
            let started = Arc::clone(&self.followup_started);
            let release = Arc::clone(&self.followup_release);
            self.lane
                .submit_fn(self.followup_kind, "f", Priority::P0, move || async move {
                    started.notify_one();
                    release.notified().await;
                    Ok(())
                });
        }
    }

    struct SupersededDropJob {
        lane: HeavyLane,
        entered: Arc<Notify>,
        go: Arc<Notify>,
        followup_started: Arc<Notify>,
        followup_release: Arc<Notify>,
        queue_lock_held_in_drop: Arc<AtomicBool>,
        in_drop_tx: Option<std::sync::mpsc::Sender<()>>,
        drop_release_rx: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl HeavyJob for SupersededDropJob {
        fn kind(&self) -> &str {
            "sup"
        }
        fn target(&self) -> &str {
            "x"
        }
        fn supersedable(&self) -> bool {
            true
        }
        fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
            let entered = Arc::clone(&self.entered);
            let go = Arc::clone(&self.go);
            Box::pin(async move {
                entered.notify_one();
                go.notified().await;
                Ok(Step::More)
            })
        }
    }

    impl Drop for SupersededDropJob {
        fn drop(&mut self) {
            if let Some(tx) = self.in_drop_tx.take() {
                #[expect(clippy::let_underscore_must_use, reason = "test drop synchronization channel")]
                let _ = tx.send(());
            }
            if let Some(rx) = self.drop_release_rx.take() {
                #[expect(clippy::let_underscore_must_use, reason = "test drop synchronization channel")]
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            match self.lane.inner.queue.try_lock() {
                Ok(guard) => drop(guard),
                Err(std::sync::TryLockError::WouldBlock) => {
                    self.queue_lock_held_in_drop.store(true, Ordering::Release);
                    return;
                }
                Err(std::sync::TryLockError::Poisoned(_)) => return,
            }
            let started = Arc::clone(&self.followup_started);
            let release = Arc::clone(&self.followup_release);
            // Must not deadlock `queue` lock!
            self.lane
                .submit_fn("after_sup", "f", Priority::P1, move || async move {
                    started.notify_one();
                    release.notified().await;
                    Ok(())
                });
        }
    }

    /// Regression for heavy-lane snapshot coherence: a yielding multi-step job transitions
    /// atomically from `(depth=0, running=Some)` to `(depth=1, running=None)` in ONE
    /// `snapshot_seq` step — never appearing both queued and running, and never appearing idle
    /// between steps.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jobs_snapshot_yielding_two_step_requeue_is_atomic() {
        let sched = Scheduler::new();
        let stop = CancellationToken::new();
        let worker = sched.start(stop.clone());
        let s1_start = Arc::new(Notify::new());
        let s1_rel = Arc::new(Notify::new());
        let s2_start = Arc::new(Notify::new());
        let s2_rel = Arc::new(Notify::new());
        assert_eq!(
            sched.heavy.submit(
                Priority::P1,
                Box::new(TwoStepJob {
                    step: 0,
                    step1_started: Arc::clone(&s1_start),
                    step1_release: Arc::clone(&s1_rel),
                    step2_started: Arc::clone(&s2_start),
                    step2_release: Arc::clone(&s2_rel),
                }),
            ),
            Submitted::Queued
        );
        tokio::time::timeout(Duration::from_secs(5), s1_start.notified())
            .await
            .expect("step 1 starts promptly");
        let snap_step1 = sched.snapshot();
        assert_eq!(snap_step1.seq, 2);
        assert_eq!(snap_step1.heavy_depth, 0);
        assert_eq!(snap_step1.heavy_running.as_deref(), Some("two:step"));

        // Sample continuously while step 1 yields and step 2 is picked: must never see the job
        // both queued AND running (`depth + running == 2`) or idle (`depth + running == 0`).
        let bad_sample = Arc::new(Mutex::new(None::<String>));
        let s_obs = sched.clone();
        let f_bad = Arc::clone(&bad_sample);
        let sampler = SamplerGuard::spawn(move |f_stop| {
            while !f_stop.load(Ordering::Acquire) {
                let snap = s_obs.snapshot();
                let count = snap.heavy_depth + usize::from(snap.heavy_running.is_some());
                if count != 1 {
                    *f_bad.lock().unwrap() = Some(format!(
                        "incoherent snapshot seq={}: depth={} running={:?}",
                        snap.seq, snap.heavy_depth, snap.heavy_running
                    ));
                    break;
                }
                let qv = s_obs.heavy.queue_view(None);
                let qcount = qv.waiting_total + u64::from(qv.running.is_some());
                if qcount != 1 {
                    *f_bad.lock().unwrap() = Some(format!(
                        "incoherent queue_view: waiting={} running={:?}",
                        qv.waiting_total,
                        qv.running.map(|r| r.kind)
                    ));
                    break;
                }
            }
        });
        s1_rel.notify_one();
        tokio::time::timeout(Duration::from_secs(5), s2_start.notified())
            .await
            .expect("requeued job enters step 2 promptly");
        sampler.finish();
        assert_eq!(bad_sample.lock().unwrap().as_deref(), None);

        let snap_step2 = sched.snapshot();
        assert_eq!(
            snap_step2.seq,
            snap_step1.seq + 2,
            "requeue+clear_running must be 1 atomic seq bump (+1) and second pick (+1)"
        );
        assert_eq!(snap_step2.heavy_depth, 0);
        assert_eq!(snap_step2.heavy_running.as_deref(), Some("two:step"));
        let mut act = sched.heavy.activity();
        act.borrow_and_update();
        s2_rel.notify_one();
        wait_until_snapshot(&sched, act, |s| {
            s.heavy_completed == 1 && s.heavy_running.is_none()
        })
        .await;
        assert_eq!(sched.snapshot().seq, snap_step2.seq + 1);
        stop.cancel();
        worker.await.unwrap();
    }

    async fn assert_drop_followup_stays_non_idle(fail_on_last: bool) {
        let (parent_kind, followup_kind, expected_outcome, expected_completed) = if fail_on_last {
            ("parent_err", "after_err", "failed", 1)
        } else {
            ("parent_ok", "after_ok", "ok", 2)
        };
        let sched = Scheduler::new();
        let end_snaps = Arc::new(Mutex::new(Vec::<(String, &'static str, JobsSnapshot)>::new()));
        let obs_sched = sched.clone();
        let obs_log = Arc::clone(&end_snaps);
        sched.heavy.observe(Arc::new(move |r| {
            if let Some(outcome) = r.outcome {
                obs_log
                    .lock()
                    .unwrap()
                    .push((r.job, outcome, obs_sched.snapshot()));
            }
        }));
        let stop = CancellationToken::new();
        let worker = sched.start(stop.clone());

        let followup_started = Arc::new(Notify::new());
        let followup_release = Arc::new(Notify::new());
        let queue_lock_held_in_drop = Arc::new(AtomicBool::new(false));
        let (in_drop_tx, in_drop_rx) = std::sync::mpsc::channel();
        let (drop_rel_tx, drop_rel_rx) = std::sync::mpsc::channel();

        assert_eq!(
            sched.heavy.submit(
                Priority::P0,
                Box::new(DropEnqueueJob {
                    kind: parent_kind,
                    target: "t",
                    remaining: 25,
                    fail_on_last,
                    supersedable: false,
                    lane: sched.heavy.clone(),
                    followup_kind,
                    followup_started: Arc::clone(&followup_started),
                    followup_release: Arc::clone(&followup_release),
                    queue_lock_held_in_drop: Arc::clone(&queue_lock_held_in_drop),
                    in_drop_tx: Some(in_drop_tx),
                    drop_release_rx: Some(drop_rel_rx),
                }),
            ),
            Submitted::Queued
        );

        // Continuous sampler across 25 Step::More requeues + Drop follow-up submission:
        // never sees false idle (`depth == 0 && running == None`).
        let saw_false_idle = Arc::new(AtomicBool::new(false));
        let s_obs = sched.clone();
        let f_idle = Arc::clone(&saw_false_idle);
        let sampler = SamplerGuard::spawn(move |f_stop| {
            while !f_stop.load(Ordering::Acquire) {
                let snap = s_obs.snapshot();
                if snap.heavy_depth == 0 && snap.heavy_running.is_none() {
                    f_idle.store(true, Ordering::Release);
                    break;
                }
            }
        });

        // Deterministically paused inside `Drop::drop` BEFORE follow-up is submitted.
        in_drop_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("job enters Drop before running clears");
        let while_dropping = sched.snapshot();
        assert_eq!(
            while_dropping.heavy_running.as_deref(),
            Some(format!("{parent_kind}:t").as_str()),
            "job must still be marked running while Drop executes"
        );
        assert_eq!(while_dropping.heavy_completed, 0);
        assert_eq!(while_dropping.heavy_failed, 0);
        assert_eq!(while_dropping.heavy_depth, 0);

        drop_rel_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), followup_started.notified())
            .await
            .expect("follow-up starts right after parent drops");
        sampler.finish();
        assert!(
            !queue_lock_held_in_drop.load(Ordering::Acquire),
            "queue lock must not be held when Drop executes"
        );
        assert!(
            !saw_false_idle.load(Ordering::Acquire),
            "snapshot must never report idle across Step::More requeues or Drop follow-up (fail={fail_on_last})"
        );

        // End report for parent must have observed post-Drop state (counter incremented,
        // follow-up already queued or running — never idle).
        {
            let log = end_snaps.lock().unwrap();
            let (job, outcome, snap) = &log[0];
            assert_eq!(job, &format!("{parent_kind}:t"));
            assert_eq!(*outcome, expected_outcome);
            assert_eq!(snap.heavy_completed, u64::from(!fail_on_last));
            assert_eq!(snap.heavy_failed, u64::from(fail_on_last));
            assert!(
                snap.heavy_depth > 0 || snap.heavy_running.is_some(),
                "parent end report must see follow-up already admitted, never idle: {snap:?}"
            );
        }

        let mut act = sched.heavy.activity();
        act.borrow_and_update();
        followup_release.notify_one();
        wait_until_snapshot(&sched, act, |s| s.heavy_depth == 0 && s.heavy_running.is_none()).await;
        let final_snap = sched.snapshot();
        assert_eq!(final_snap.heavy_completed, expected_completed);
        assert_eq!(final_snap.heavy_failed, u64::from(fail_on_last));
        stop.cancel();
        worker.await.unwrap();
    }

    /// Regression for heavy-lane snapshot coherence: finished (`Step::Done`) and failed (`Err`)
    /// jobs drop BEFORE `running` clears and BEFORE any idle snapshot or end report is emitted, so
    /// a `Drop` guard that submits a follow-up never exposes a transient idle gap.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jobs_snapshot_drop_followups_stay_non_idle_across_done_and_err() {
        assert_drop_followup_stays_non_idle(false).await;
        assert_drop_followup_stays_non_idle(true).await;
    }

    /// Regression for heavy-lane snapshot coherence: a supersedable `Step::More` job drops AFTER
    /// releasing `queue` and BEFORE clearing `running`, so an enqueue-on-drop never deadlocks and
    /// never exposes idle.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jobs_snapshot_superseded_step_more_drops_before_clearing_running() {
        let sched = Scheduler::new();
        let stop = CancellationToken::new();
        let worker = sched.start(stop.clone());
        let step1_entered = Arc::new(Notify::new());
        let step1_go = Arc::new(Notify::new());
        let followup_started = Arc::new(Notify::new());
        let followup_release = Arc::new(Notify::new());
        let queue_lock_held_in_drop = Arc::new(AtomicBool::new(false));
        let (in_drop_tx, in_drop_rx) = std::sync::mpsc::channel();
        let (drop_rel_tx, drop_rel_rx) = std::sync::mpsc::channel();

        assert_eq!(
            sched.heavy.submit(
                Priority::P1,
                Box::new(SupersededDropJob {
                    lane: sched.heavy.clone(),
                    entered: Arc::clone(&step1_entered),
                    go: Arc::clone(&step1_go),
                    followup_started: Arc::clone(&followup_started),
                    followup_release: Arc::clone(&followup_release),
                    queue_lock_held_in_drop: Arc::clone(&queue_lock_held_in_drop),
                    in_drop_tx: Some(in_drop_tx),
                    drop_release_rx: Some(drop_rel_rx),
                }),
            ),
            Submitted::Queued
        );
        tokio::time::timeout(Duration::from_secs(5), step1_entered.notified())
            .await
            .expect("superseded job enters step 1 promptly");
        // Submit replacement of same (kind, target) so step 1 returning Step::More supersedes it.
        assert_eq!(
            sched
                .heavy
                .submit_fn("sup", "x", Priority::P0, || async { Ok(()) }),
            Submitted::Queued
        );
        step1_go.notify_one();
        in_drop_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("superseded job enters Drop before running clears");
        assert_eq!(sched.snapshot().heavy_running.as_deref(), Some("sup:x"));
        assert_eq!(sched.snapshot().heavy_depth, 1);
        drop_rel_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), followup_started.notified())
            .await
            .expect("follow-up enqueued from superseded Drop runs without deadlock");
        assert!(
            !queue_lock_held_in_drop.load(Ordering::Acquire),
            "queue lock must be released before dropping superseded job"
        );
        let mut act = sched.heavy.activity();
        act.borrow_and_update();
        followup_release.notify_one();
        wait_until_snapshot(&sched, act, |s| {
            s.heavy_depth == 0 && s.heavy_running.is_none() && s.heavy_completed == 2
        })
        .await;
        stop.cancel();
        worker.await.unwrap();
    }

    /// Regression for lock ordering between `activity().borrow()` (watch read lock) and
    /// `HeavyLane::depth()` (`queue` lock): `admit` must release `queue` BEFORE calling
    /// `signal_activity` (`watch::Sender::send_modify`), so holding `activity().borrow()` while
    /// reading `depth()` never deadlocks against a concurrent admission.
    #[test]
    fn heavy_activity_borrow_does_not_deadlock_admission_and_depth() {
        let sched = Scheduler::new();
        let heavy_clone = sched.heavy.clone();
        let act = sched.heavy.activity();
        let guard = act.borrow();

        let admitter = std::thread::spawn(move || {
            heavy_clone.submit_fn("kind", "target", Priority::P1, || async { Ok(()) })
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while sched.snapshot().heavy_depth != 1 {
            assert!(Instant::now() < deadline, "admitter failed to update snapshot");
            std::thread::yield_now();
        }
        // Admitter has updated stats/snapshot and will release `queue` before waiting in
        // `signal_activity` for `guard`. Retry `try_lock` until the lock drops or `deadline`
        // expires (if signaling ever moves back under `queue`, this times out instead of hanging).
        let q = loop {
            if let Ok(q) = sched.heavy.inner.queue.try_lock() {
                break q;
            }
            assert!(
                Instant::now() < deadline,
                "queue lock must be released before signaling activity"
            );
            std::thread::yield_now();
        };
        assert_eq!(q.len(), 1);
        drop(q);
        assert_eq!(sched.heavy.depth(), 1);
        drop(guard);
        assert_eq!(admitter.join().unwrap(), Submitted::Queued);
    }

    #[tokio::test]
    async fn scheduler_cloned_lanes_stay_connected_to_shared_snapshot() {
        let sched = Scheduler::new();
        let heavy = sched.heavy.clone();
        let light = sched.light.clone();
        assert_eq!(
            heavy.submit_fn("k", "t", Priority::P1, || async { Ok(()) }),
            Submitted::Queued
        );
        let hold = Arc::new(Notify::new());
        let hold_task = Arc::clone(&hold);
        let h = light
            .spawn(Some("lookup:p"), async move {
                hold_task.notified().await;
            })
            .unwrap();
        let snap = sched.snapshot();
        assert_eq!(snap.heavy_depth, 1);
        assert_eq!(snap.light_depth, 1);
        hold.notify_one();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn heavy_active_depth_counts_running_and_queued_jobs() {
        let lane = HeavyLane::new(100, Duration::from_secs(600));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let s = started.clone();
        let r = release.clone();
        lane.submit_fn("feed_ingest", "a", Priority::P1, move || async move {
            s.notify_one();
            r.notified().await;
            Ok(())
        });
        assert_eq!(lane.depth(), 1);
        assert_eq!(lane.active_depth(), 1);

        let stop = CancellationToken::new();
        let worker = tokio::spawn(lane.clone().run(stop.clone()));
        started.notified().await;
        assert_eq!(lane.depth(), 0);
        assert_eq!(lane.active_depth(), 1);

        lane.submit_fn("feed_ingest", "b", Priority::P1, || async { Ok(()) });
        assert_eq!(lane.depth(), 1);
        assert_eq!(lane.active_depth(), 2);

        release.notify_one();
        wait_idle(&lane).await;
        assert_eq!(lane.depth(), 0);
        assert_eq!(lane.active_depth(), 0);
        stop.cancel();
        worker.await.unwrap();
    }
}
