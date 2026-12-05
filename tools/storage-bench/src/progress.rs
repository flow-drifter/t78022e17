//! Phase/run deadline enforcement and periodic non-percentage progress reporting.
//!
//! Progress snapshots intentionally never estimate overall completion percentages from seed
//! counts (which under-report expansion/key-pass work). Instead they emit elapsed wall time,
//! processed work units, RSS, and `picket_core::store::stats::StoreStats` deltas.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use picket_core::store::stats::StoreStats;

/// Computes `Instant::now() + dur`, rejecting durations that overflow `Instant`.
pub fn checked_deadline(dur: Duration, flag: &str) -> Result<Instant> {
    Instant::now()
        .checked_add(dur)
        .ok_or_else(|| anyhow::anyhow!("{flag}: duration {dur:?} exceeds representable Instant"))
}

/// Validates a timeout duration option up front so an unrepresentable deadline is rejected before
/// touching benchmark directories.
pub fn validate_timeout(dur: Option<Duration>, flag: &str) -> Result<Option<Duration>> {
    if let Some(d) = dur {
        let _ = checked_deadline(d, flag)?;
    }
    Ok(dur)
}

#[cfg(test)]
pub(crate) fn test_serial_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Returned when a phase or total-run wall-clock deadline expires.
#[derive(Clone, Debug)]
pub struct TimeoutError {
    pub kind: &'static str,
    pub detail: String,
}

impl fmt::Display for TimeoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for TimeoutError {}

/// True when `err` (or any source in its chain) is a [`TimeoutError`].
pub fn is_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.is::<TimeoutError>())
}

struct Active {
    id: u64,
    phase: String,
    stage: String,
    unit_label: &'static str,
    units: u64,
    started: Instant,
    phase_deadline: Option<Instant>,
    run_deadline: Option<Instant>,
    progress_every: Option<Duration>,
    last_report: Instant,
    last_stats: StoreStats,
}

static NEXT_SCOPE_ID: AtomicU64 = AtomicU64::new(1);
/// Tests: the [`checkpoint`] calls since the active scope was entered, and the call that fails
/// as an expired deadline would (0: none), to expire one at an exact place.
#[cfg(test)]
static CHECKS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static FAIL_AT: AtomicU64 = AtomicU64::new(0);

/// Tests: the [`checkpoint`] calls since the active scope was entered.
#[cfg(test)]
pub(crate) fn test_checks() -> u64 {
    CHECKS.load(Ordering::Acquire)
}

/// Tests: the `n`-th [`checkpoint`] of the active scope fails as an expired deadline (0: none).
#[cfg(test)]
pub(crate) fn test_fail_at(n: u64) {
    FAIL_AT.store(n, Ordering::Release);
}
static ACTIVE_FLAG: AtomicBool = AtomicBool::new(false);
static ACTIVE: OnceLock<Mutex<Option<Active>>> = OnceLock::new();

fn slot() -> &'static Mutex<Option<Active>> {
    ACTIVE.get_or_init(|| Mutex::new(None))
}

/// RAII guard clearing its own active phase monitor on drop.
pub struct Scope {
    id: u64,
}

impl Drop for Scope {
    fn drop(&mut self) {
        let mut g = slot().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.as_ref().is_some_and(|a| a.id == self.id) {
            *g = None;
            ACTIVE_FLAG.store(false, Ordering::Release);
        }
    }
}

/// Registers an active phase with optional deadlines and periodic progress reporting.
pub fn enter(
    phase: &str,
    phase_deadline: Option<Instant>,
    run_deadline: Option<Instant>,
    progress_every: Option<Duration>,
) -> Scope {
    let now = Instant::now();
    let id = NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed);
    let mut g = slot().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    *g = Some(Active {
        id,
        phase: phase.to_string(),
        stage: String::new(),
        unit_label: "items",
        units: 0,
        started: now,
        phase_deadline,
        run_deadline,
        progress_every,
        last_report: now,
        last_stats: StoreStats::snapshot(),
    });
    #[cfg(test)]
    CHECKS.store(0, Ordering::Release);
    ACTIVE_FLAG.store(true, Ordering::Release);
    Scope { id }
}

/// Updates the current sub-stage label and resets the processed-unit counter.
pub fn set_stage(stage: impl Into<String>, unit_label: &'static str) {
    if !ACTIVE_FLAG.load(Ordering::Acquire) {
        return;
    }
    let mut g = slot().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(active) = g.as_mut() {
        active.stage = stage.into();
        active.unit_label = unit_label;
        active.units = 0;
    }
}

/// Increments the processed-unit counter for the active stage.
pub fn add_units(n: u64) {
    if !ACTIVE_FLAG.load(Ordering::Acquire) {
        return;
    }
    let mut g = slot().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(active) = g.as_mut() {
        active.units = active.units.saturating_add(n);
    }
}

/// Checks explicit deadlines against `now` without touching the global scope.
pub fn check_deadlines_at(
    now: Instant,
    phase_deadline: Option<Instant>,
    run_deadline: Option<Instant>,
) -> Result<()> {
    if let Some(dl) = phase_deadline
        && now >= dl
    {
        return Err(TimeoutError {
            kind: "phase_timeout",
            detail: "phase wall-clock deadline reached".to_string(),
        }
        .into());
    }
    if let Some(dl) = run_deadline
        && now >= dl
    {
        return Err(TimeoutError {
            kind: "run_timeout",
            detail: "total run wall-clock deadline reached".to_string(),
        }
        .into());
    }
    Ok(())
}

/// Checks explicit deadlines against `Instant::now()` without touching the global scope.
pub fn check_deadlines(phase_deadline: Option<Instant>, run_deadline: Option<Instant>) -> Result<()> {
    check_deadlines_at(Instant::now(), phase_deadline, run_deadline)
}

/// Rows a row loop reads between two [`checkpoint_every`] checks.
pub const ROWS_PER_CHECK: u64 = 4096;

/// [`checkpoint`] on every [`ROWS_PER_CHECK`]-th call that `count` counts: for loops over rows,
/// where a check per row would cost more than the row.
pub fn checkpoint_every(count: &mut u64) -> Result<()> {
    *count += 1;
    if count.is_multiple_of(ROWS_PER_CHECK) {
        checkpoint()
    } else {
        Ok(())
    }
}

/// Checks the active phase/run deadlines and emits a periodic non-percentage progress snapshot
/// when `progress_every` has elapsed.
pub fn checkpoint() -> Result<()> {
    if !ACTIVE_FLAG.load(Ordering::Acquire) {
        return Ok(());
    }
    #[cfg(test)]
    if CHECKS.fetch_add(1, Ordering::AcqRel) + 1 == FAIL_AT.load(Ordering::Acquire) {
        return Err(TimeoutError {
            kind: "phase_timeout",
            detail: "a test expired the deadline here".to_string(),
        }
        .into());
    }
    let now = Instant::now();
    let mut g = slot().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(active) = g.as_mut() else {
        return Ok(());
    };
    if let Some(dl) = active.phase_deadline
        && now >= dl
    {
        return Err(TimeoutError {
            kind: "phase_timeout",
            detail: format!(
                "phase {} exceeded deadline after {:.2}s (stage={}, processed={} {})",
                active.phase,
                now.saturating_duration_since(active.started).as_secs_f64(),
                active.stage,
                active.units,
                active.unit_label,
            ),
        }
        .into());
    }
    if let Some(dl) = active.run_deadline
        && now >= dl
    {
        return Err(TimeoutError {
            kind: "run_timeout",
            detail: format!(
                "run deadline reached during phase {} after {:.2}s (stage={}, processed={} {})",
                active.phase,
                now.saturating_duration_since(active.started).as_secs_f64(),
                active.stage,
                active.units,
                active.unit_label,
            ),
        }
        .into());
    }
    if let Some(every) = active.progress_every
        && now.saturating_duration_since(active.last_report) >= every
    {
        let cur_stats = StoreStats::snapshot();
        let delta = cur_stats.since(active.last_stats);
        let elapsed = now.saturating_duration_since(active.started).as_secs_f64();
        let rss_mib = crate::measure::mib(crate::measure::rss());
        let seek_total = delta.seek_cache_hits + delta.seek_cache_misses;
        let seek_info = if seek_total > 0 {
            format!(" seek_hits={}/{}", delta.seek_cache_hits, seek_total)
        } else {
            String::new()
        };
        let stage_info = if active.stage.is_empty() {
            String::new()
        } else {
            format!(" stage={}", active.stage)
        };
        eprintln!(
            "    [progress] phase={}{stage_info} elapsed={elapsed:.1}s processed={} {} rss={rss_mib:.1}MiB blks=+{} inflates=+{} kv_get=+{} workdb=+{}{seek_info}",
            active.phase,
            active.units,
            active.unit_label,
            delta.block_reads,
            delta.block_inflates,
            delta.kv_get_calls,
            delta.workdb_queries,
        );
        active.last_report = now;
        active.last_stats = cur_stats;
    }
    Ok(())
}
