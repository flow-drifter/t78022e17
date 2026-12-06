//! Linearizable global allocator wrapper that tracks exact Rust-owned live heap bytes,
//! whole-window high-water mark, and per-batch min/peak/causal trough-to-peak rise on every
//! allocation.
//!
//! All state transitions (`alloc`, `dealloc`, `realloc`, `start_window`, `take_batch_and_reset`,
//! `reset_batch`) are serialized through a lightweight pure-atomic TTAS spinlock while the
//! underlying `std::alloc::System` calls execute outside the lock. This gives a single total order
//! over every tracking update so:
//! - `max_rise_bytes` is strictly causal (`max_{t1 <= t2} (H[t2] - H[t1])`) and can never subtract
//!   a later `min` from an earlier `live` value, and
//! - `take_batch_and_reset` can never close a batch while an earlier allocation update is still
//!   in flight.
//!
//! Accounting semantics:
//! - Each allocation carries an inline ownership tag (`TAG_TRACKED` vs `TAG_UNTRACKED`) stored
//!   immediately before the returned user pointer in a `max(layout.align(), align_of::<usize>())`
//!   prefix. This preserves exact allocation lifetime across scopes, threads, `realloc`, and
//!   `dealloc` with O(1) cost and zero auxiliary maps or recursive allocator calls:
//!   - Allocations created outside [`PeakAlloc::without_tracking`] remain tracked through any
//!     subsequent `realloc` or `dealloc`, even if resized or freed inside `without_tracking` or on
//!     another thread.
//!   - Allocations created inside [`PeakAlloc::without_tracking`] remain untracked through any
//!     subsequent `realloc` or `dealloc`, even if resized or freed outside `without_tracking` or on
//!     another thread.
//! - `alloc` / `alloc_zeroed` record `+layout.size()` (the exact Rust-requested size, excluding the
//!   internal tag prefix) after a non-null `System` return when tracked.
//! - `dealloc` records `-layout.size()` before `System::dealloc` when the allocation's tag is
//!   tracked, so memory recycled by the system allocator across threads is never double-counted
//!   while simultaneously Rust-owned allocations always overlap in `live`.
//! - `realloc` records the net requested live-byte delta (`new_size - old_size` or
//!   `old_size - new_size`) after a non-null `System::realloc` return when the allocation's tag is
//!   tracked. An out-of-place system `realloc` may transiently hold `old_size + new_size` inside
//!   libc before returning; OS RSS `VmHWM` tracks that allocator-internal copy separately.
//!
//! Kept in its own excluded crate under `tools/plan153/` so workspace crates retain
//! `unsafe_code = "forbid"`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, UnsafeCell};
use std::cmp::Ordering as CmpOrdering;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

std::thread_local! {
    /// Per-thread nesting depth for [`PeakAlloc::without_tracking`].
    ///
    /// Constant-initialized TLS (`const { Cell::new(0) }`) uses direct ELF TLS with no heap
    /// allocation or destructor registration, so it is safe to query inside `GlobalAlloc` hooks.
    static TRACKING_SUPPRESSED: Cell<usize> = const { Cell::new(0) };
}

const HEADER_SIZE: usize = std::mem::size_of::<usize>();
const HEADER_ALIGN: usize = std::mem::align_of::<usize>();

const _: () = {
    assert!(HEADER_SIZE == HEADER_ALIGN);
    assert!(HEADER_ALIGN.is_power_of_two());
};

const TAG_UNTRACKED: usize = 0x504B_0000usize;
const TAG_TRACKED: usize = 0x504B_0001usize;

/// Returns `(prefix_bytes, underlying_layout)` for a user allocation with `layout`.
///
/// The inline ownership tag lives at `raw.add(prefix - HEADER_SIZE)` immediately before the
/// returned `user_ptr = raw.add(prefix)`. Since `prefix` is a power of two `>= max(layout.align(),
/// HEADER_ALIGN)`, both `raw` and `user_ptr` satisfy `layout.align()`, and the tag slot is aligned
/// to `HEADER_ALIGN` strictly within `[raw, user_ptr)`.
#[inline]
fn underlying_layout(layout: Layout) -> Option<(usize, Layout)> {
    let prefix = layout.align().max(HEADER_ALIGN);
    let total = prefix.checked_add(layout.size())?;
    let underlying = Layout::from_size_align(total, prefix).ok()?;
    Some((prefix, underlying))
}

#[inline]
fn is_tracking_suppressed() -> bool {
    TRACKING_SUPPRESSED
        .try_with(|depth| depth.get() > 0)
        .unwrap_or(false)
}

/// Snapshot of live heap extremes observed in a single batch epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchHeapStats {
    /// Live heap bytes at the moment the batch closed.
    pub end_bytes: isize,
    /// Minimum live heap bytes observed during the batch.
    pub min_bytes: isize,
    /// Maximum live heap bytes observed during the batch.
    pub peak_bytes: isize,
    /// Exact causal maximum trough-to-subsequent-peak rise `max_{t1 <= t2} (H[t2] - H[t1])`
    /// observed in the batch.
    pub max_rise_bytes: isize,
    /// Whole-window high-water mark of live heap bytes up to the moment the batch closed.
    pub global_peak_bytes: isize,
}

/// Pure single-order state machine for live heap, window high-water mark, and per-batch extremes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeakTracker {
    live: isize,
    global_peak: isize,
    batch_min: isize,
    batch_peak: isize,
    batch_max_rise: isize,
}

impl PeakTracker {
    const fn new() -> Self {
        Self {
            live: 0,
            global_peak: 0,
            batch_min: 0,
            batch_peak: 0,
            batch_max_rise: 0,
        }
    }

    #[inline]
    fn on_alloc(&mut self, delta: usize) {
        if delta == 0 {
            return;
        }
        let delta = isize::try_from(delta).unwrap_or(isize::MAX);
        self.live = self.live.saturating_add(delta);
        if self.live > self.global_peak {
            self.global_peak = self.live;
        }
        if self.live > self.batch_peak {
            self.batch_peak = self.live;
        }
        let rise = self.live.saturating_sub(self.batch_min);
        if rise > self.batch_max_rise {
            self.batch_max_rise = rise;
        }
    }

    #[inline]
    fn on_dealloc(&mut self, delta: usize) {
        if delta == 0 {
            return;
        }
        let delta = isize::try_from(delta).unwrap_or(isize::MAX);
        self.live = self.live.saturating_sub(delta);
        if self.live < self.batch_min {
            self.batch_min = self.live;
        }
    }

    #[inline]
    fn on_realloc(&mut self, old_size: usize, new_size: usize) {
        match new_size.cmp(&old_size) {
            CmpOrdering::Greater => self.on_alloc(new_size - old_size),
            CmpOrdering::Less => self.on_dealloc(old_size - new_size),
            CmpOrdering::Equal => {}
        }
    }

    #[inline]
    fn start_window(&mut self) -> isize {
        let cur = self.live;
        self.global_peak = cur;
        self.batch_min = cur;
        self.batch_peak = cur;
        self.batch_max_rise = 0;
        cur
    }

    #[inline]
    fn take_batch_and_reset(&mut self) -> BatchHeapStats {
        let cur = self.live;
        let stats = BatchHeapStats {
            end_bytes: cur,
            min_bytes: self.batch_min,
            peak_bytes: self.batch_peak,
            max_rise_bytes: self.batch_max_rise,
            global_peak_bytes: self.global_peak,
        };
        self.batch_min = cur;
        self.batch_peak = cur;
        self.batch_max_rise = 0;
        stats
    }

    #[inline]
    fn reset_batch(&mut self) -> isize {
        let cur = self.live;
        self.batch_min = cur;
        self.batch_peak = cur;
        self.batch_max_rise = 0;
        cur
    }
}

/// Non-allocating test-and-test-and-set spinlock safe to call from `GlobalAlloc` hooks.
struct SpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `SpinLock<T>` enforces mutual exclusion before exposing `&mut T`, so sharing
// `&SpinLock<T>` across threads is sound whenever `T: Send`.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        if self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            self.lock_slow();
        }
        struct Unlock<'a>(&'a AtomicBool);
        impl Drop for Unlock<'_> {
            #[inline]
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = Unlock(&self.locked);
        // SAFETY: The `Acquire` CAS above guarantees exclusive access to `self.value` until
        // `_guard` drops and performs the `Release` store.
        unsafe { f(&mut *self.value.get()) }
    }

    #[cold]
    #[inline(never)]
    fn lock_slow(&self) {
        let mut spins = 0u32;
        loop {
            while self.locked.load(Ordering::Relaxed) {
                spins = spins.wrapping_add(1);
                if spins & 63 == 0 {
                    // `sched_yield` on Linux: does not allocate on the Rust heap.
                    std::thread::yield_now();
                } else {
                    std::hint::spin_loop();
                }
            }
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
        }
    }
}

/// Global allocator wrapper over `std::alloc::System` with strictly linearizable exact
/// high-water-mark and per-batch rise tracking.
pub struct PeakAlloc {
    state: SpinLock<PeakTracker>,
}

impl fmt::Debug for PeakAlloc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snap = self.state.with_lock(|t| *t);
        f.debug_struct("PeakAlloc")
            .field("live", &snap.live)
            .field("global_peak", &snap.global_peak)
            .field("batch_min", &snap.batch_min)
            .field("batch_peak", &snap.batch_peak)
            .field("batch_max_rise", &snap.batch_max_rise)
            .finish()
    }
}

impl PeakAlloc {
    /// Creates a new `PeakAlloc` suitable for a `#[global_allocator]` static.
    pub const fn new() -> Self {
        Self {
            state: SpinLock::new(PeakTracker::new()),
        }
    }

    /// Current live heap bytes (`allocated - deallocated`).
    #[inline]
    pub fn live_bytes(&self) -> isize {
        self.state.with_lock(|t| t.live)
    }

    /// Whole-window high-water mark since the last [`Self::start_window`].
    #[inline]
    pub fn global_peak_bytes(&self) -> isize {
        self.state.with_lock(|t| t.global_peak)
    }

    #[inline]
    fn record_alloc(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        self.state.with_lock(|t| t.on_alloc(delta));
    }

    #[inline]
    fn record_dealloc(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        self.state.with_lock(|t| t.on_dealloc(delta));
    }

    #[inline]
    fn record_realloc(&self, old_size: usize, new_size: usize) {
        if old_size == new_size {
            return;
        }
        self.state.with_lock(|t| t.on_realloc(old_size, new_size));
    }

    /// Starts a new measurement window: resets both the whole-window high-water mark and the
    /// active batch state to the current live heap, and returns that starting live heap bytes.
    pub fn start_window(&self) -> isize {
        self.state.with_lock(PeakTracker::start_window)
    }

    /// Closes the active batch atomically, starts a fresh batch at the current live heap, and
    /// returns the closed batch's exact heap statistics plus the whole-window peak so far.
    pub fn take_batch_and_reset(&self) -> BatchHeapStats {
        self.state.with_lock(PeakTracker::take_batch_and_reset)
    }

    /// Discards the current batch state and starts a fresh batch without resetting `global_peak`.
    /// Useful after an observer finishes its own bookkeeping allocations so they do not pollute
    /// the next batch's metrics. Returns the live heap at the start of the fresh batch.
    pub fn reset_batch(&self) -> isize {
        self.state.with_lock(PeakTracker::reset_batch)
    }

    /// Executes `f` with new allocations marked untracked on the calling thread only.
    ///
    /// Calls may nest arbitrarily and an RAII guard restores the previous depth if `f` unwinds.
    /// Concurrent allocations on other threads continue to be tracked normally.
    ///
    /// Because ownership is stored inline per allocation, memory allocated inside
    /// `without_tracking` stays untracked even if resized or freed outside `without_tracking` or on
    /// another thread, and previously tracked allocations stay tracked even if resized or freed
    /// inside `without_tracking`.
    pub fn without_tracking<R>(&self, f: impl FnOnce() -> R) -> R {
        struct Restore;
        impl Drop for Restore {
            #[inline]
            fn drop(&mut self) {
                let _ = TRACKING_SUPPRESSED.try_with(|depth| {
                    depth.set(depth.get().saturating_sub(1));
                });
            }
        }
        TRACKING_SUPPRESSED.with(|depth| {
            depth.set(depth.get().saturating_add(1));
        });
        let _restore = Restore;
        f()
    }
}

impl Default for PeakAlloc {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: Every method delegates to `std::alloc::System` outside the tracking lock with a
// power-of-two prefix `>= max(layout.align(), align_of::<usize>())` so returned user pointers
// preserve exact alignment, zero-initialization (for `alloc_zeroed`), and byte-preservation (for
// `realloc`). The inline ownership tag at `raw + prefix - HEADER_SIZE` is read/written strictly
// within the allocated prefix, the tracking lock performs only non-allocating atomic operations
// and arithmetic, and `TRACKING_SUPPRESSED` uses const-initialized ELF TLS.
unsafe impl GlobalAlloc for PeakAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some((prefix, underlying)) = underlying_layout(layout) else {
            return std::ptr::null_mut();
        };
        let raw = unsafe { System.alloc(underlying) };
        if raw.is_null() {
            return std::ptr::null_mut();
        }
        let tracked = !is_tracking_suppressed();
        unsafe {
            raw.add(prefix - HEADER_SIZE).cast::<usize>().write(if tracked {
                TAG_TRACKED
            } else {
                TAG_UNTRACKED
            });
        }
        if tracked {
            self.record_alloc(layout.size());
        }
        unsafe { raw.add(prefix) }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let Some((prefix, underlying)) = underlying_layout(layout) else {
            return std::ptr::null_mut();
        };
        let raw = unsafe { System.alloc_zeroed(underlying) };
        if raw.is_null() {
            return std::ptr::null_mut();
        }
        let tracked = !is_tracking_suppressed();
        unsafe {
            raw.add(prefix - HEADER_SIZE).cast::<usize>().write(if tracked {
                TAG_TRACKED
            } else {
                TAG_UNTRACKED
            });
        }
        if tracked {
            self.record_alloc(layout.size());
        }
        unsafe { raw.add(prefix) }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let prefix = layout.align().max(HEADER_ALIGN);
        let raw = unsafe { ptr.sub(prefix) };
        let tag = unsafe { raw.add(prefix - HEADER_SIZE).cast::<usize>().read() };
        debug_assert!(
            tag == TAG_TRACKED || tag == TAG_UNTRACKED,
            "corrupt PeakAlloc tag: {tag:#x}"
        );
        if tag == TAG_TRACKED {
            self.record_dealloc(layout.size());
        }
        let underlying = unsafe { Layout::from_size_align_unchecked(prefix + layout.size(), prefix) };
        unsafe { System.dealloc(raw, underlying) };
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let prefix = layout.align().max(HEADER_ALIGN);
        let Some(new_total) = prefix.checked_add(new_size) else {
            return std::ptr::null_mut();
        };
        if Layout::from_size_align(new_total, prefix).is_err() {
            return std::ptr::null_mut();
        }
        let old_raw = unsafe { ptr.sub(prefix) };
        let tag = unsafe { old_raw.add(prefix - HEADER_SIZE).cast::<usize>().read() };
        debug_assert!(
            tag == TAG_TRACKED || tag == TAG_UNTRACKED,
            "corrupt PeakAlloc tag: {tag:#x}"
        );
        let old_underlying = unsafe { Layout::from_size_align_unchecked(prefix + layout.size(), prefix) };
        let new_raw = unsafe { System.realloc(old_raw, old_underlying, new_total) };
        if new_raw.is_null() {
            return std::ptr::null_mut();
        }
        debug_assert_eq!(
            unsafe { new_raw.add(prefix - HEADER_SIZE).cast::<usize>().read() },
            tag
        );
        if tag == TAG_TRACKED {
            self.record_realloc(layout.size(), new_size);
        }
        unsafe { new_raw.add(prefix) }
    }
}

#[cfg(test)]
mod tests {
    use super::{PeakAlloc, PeakTracker};
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::hint::black_box;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier, Mutex};
    use std::time::Instant;

    #[global_allocator]
    static GLOBAL: PeakAlloc = PeakAlloc::new();
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn brute_force_max_rise(history: &[isize]) -> isize {
        let mut best = 0isize;
        for i in 0..history.len() {
            for j in i..history.len() {
                best = best.max(history[j] - history[i]);
            }
        }
        best
    }

    #[test]
    fn tracker_enforces_causal_rise_across_interleaved_realloc_and_dealloc() {
        let _guard = TEST_LOCK.lock().unwrap();
        // Exact interleaving scenario: growth to +50, then free -80 (trough at -30), then small
        // growth +30 (back to 0). A non-linearized tracker that pairs earlier `cur` (+50) with
        // later `min` (-30) would falsely compute max_rise = 80; causal max_rise must be 50.
        let mut t = PeakTracker::new();
        t.on_alloc(100);
        assert_eq!(t.start_window(), 100);

        t.on_realloc(10, 60); // +50 -> live 150, rise 50
        t.on_dealloc(80); // -80 -> live 70, min 70
        t.on_alloc(30); // +30 -> live 100, rise 30 (max_rise stays 50)
        let b1 = t.take_batch_and_reset();
        assert_eq!(b1.end_bytes, 100);
        assert_eq!(b1.min_bytes, 70);
        assert_eq!(b1.peak_bytes, 150);
        assert_eq!(b1.max_rise_bytes, 50);
        assert_eq!(b1.global_peak_bytes, 150);

        // Next batch: shrink via realloc then grow past prior start, checking exact causal rise.
        t.on_realloc(50, 10); // -40 -> live 60, min 60
        t.on_realloc(10, 100); // +90 -> live 150, rise 90
        t.on_dealloc(120); // -120 -> live 30, min 30 (must NOT inflate max_rise to 150 - 30 = 120)
        t.on_alloc(10); // +10 -> live 40, rise 10 (max_rise stays 90)
        let b2 = t.take_batch_and_reset();
        assert_eq!(b2.end_bytes, 40);
        assert_eq!(b2.min_bytes, 30);
        assert_eq!(b2.peak_bytes, 150);
        assert_eq!(b2.max_rise_bytes, 90);
        assert_eq!(b2.global_peak_bytes, 150);
    }

    #[test]
    fn tracker_matches_bruteforce_oracle_over_adversarial_traces() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut t = PeakTracker::new();
        t.on_alloc(500);
        let mut seed = 0x5eed_cafe_1234_5678u64;
        let mut next_u64 = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };

        let mut expected_global = t.start_window();
        for _batch in 0..40 {
            let mut history = vec![t.live];
            for _step in 0..64 {
                let op = next_u64() % 4;
                let mag = ((next_u64() % 256) + 1) as usize;
                match op {
                    0 => t.on_alloc(mag),
                    1 => t.on_dealloc(mag.min(t.live.max(0) as usize)),
                    2 => {
                        let old = (next_u64() % 128) as usize;
                        t.on_realloc(old, old + mag);
                    }
                    _ => {
                        let new = (next_u64() % 128) as usize;
                        let shrink = mag.min(t.live.max(0) as usize);
                        t.on_realloc(new + shrink, new);
                    }
                }
                history.push(t.live);
                expected_global = expected_global.max(t.live);
            }
            let stats = t.take_batch_and_reset();
            assert_eq!(stats.end_bytes, *history.last().unwrap());
            assert_eq!(stats.min_bytes, *history.iter().min().unwrap());
            assert_eq!(stats.peak_bytes, *history.iter().max().unwrap());
            assert_eq!(stats.max_rise_bytes, brute_force_max_rise(&history));
            assert_eq!(stats.global_peak_bytes, expected_global);
        }
    }

    #[test]
    fn catches_brief_transient_spike_and_isolates_batches() {
        let _guard = TEST_LOCK.lock().unwrap();
        let start = GLOBAL.start_window();
        {
            let spike = black_box(vec![1u8; 4 * 1024 * 1024]);
            assert_eq!(spike.len(), 4 * 1024 * 1024);
        }
        let b1 = GLOBAL.take_batch_and_reset();
        assert!(
            b1.peak_bytes - start >= 4 * 1024 * 1024,
            "batch 1 missed 4 MiB brief spike: start={start} b1={b1:?}"
        );
        assert!(
            b1.max_rise_bytes >= 4 * 1024 * 1024,
            "batch 1 max_rise missed 4 MiB spike: b1={b1:?}"
        );
        assert!(
            b1.global_peak_bytes - start >= 4 * 1024 * 1024,
            "global_peak missed 4 MiB spike: start={start} b1={b1:?}"
        );

        let b2_start = GLOBAL.reset_batch();
        {
            let small = black_box(vec![2u8; 64 * 1024]);
            assert_eq!(small.len(), 64 * 1024);
        }
        let b2 = GLOBAL.take_batch_and_reset();
        assert!(
            b2.peak_bytes - b2_start >= 64 * 1024,
            "batch 2 missed 64 KiB spike: b2_start={b2_start} b2={b2:?}"
        );
        assert!(
            b2.peak_bytes - b2_start < 1024 * 1024,
            "batch 1 spike leaked into batch 2: b2_start={b2_start} b2={b2:?}"
        );
        assert!(
            b2.max_rise_bytes < 1024 * 1024,
            "batch 1 rise leaked into batch 2: b2={b2:?}"
        );
    }

    #[test]
    fn tracks_realloc_growth_and_shrink_and_trough_to_peak() {
        let _guard = TEST_LOCK.lock().unwrap();
        let held = black_box(vec![0u8; 2 * 1024 * 1024]);
        let start = GLOBAL.start_window();
        drop(held);
        let mut v = Vec::with_capacity(128 * 1024);
        v.resize(3 * 1024 * 1024, 7u8);
        let _ = black_box(&v);
        v.truncate(64 * 1024);
        v.shrink_to_fit();
        drop(v);
        let stats = GLOBAL.take_batch_and_reset();
        assert!(
            start - stats.min_bytes >= 2 * 1024 * 1024,
            "trough not observed: start={start} stats={stats:?}"
        );
        assert!(
            stats.max_rise_bytes >= 3 * 1024 * 1024,
            "trough-to-peak rise missed 3 MiB growth: stats={stats:?}"
        );
        assert!(
            stats.peak_bytes - start >= 1024 * 1024 - 64 * 1024,
            "net peak missed: start={start} stats={stats:?}"
        );
    }

    #[test]
    fn barrier_synchronized_closure_never_misses_peak_or_bleeds_across_batches() {
        let _guard = TEST_LOCK.lock().unwrap();
        const SPIKE: usize = 2 * 1024 * 1024;
        let round_start = Arc::new(Barrier::new(2));
        let round_done = Arc::new(Barrier::new(2));
        let rs = Arc::clone(&round_start);
        let rd = Arc::clone(&round_done);
        let worker = std::thread::spawn(move || {
            for _ in 0..40 {
                rs.wait();
                // Grow via realloc and immediately drop right before batch closure.
                let mut v = Vec::with_capacity(64 * 1024);
                v.resize(SPIKE, 0xA5);
                let _ = black_box(&v);
                drop(v);
                rd.wait();
            }
        });

        let _ = GLOBAL.start_window();
        for round in 0..40 {
            let b_start = GLOBAL.reset_batch();
            round_start.wait();
            round_done.wait();
            let closed = GLOBAL.take_batch_and_reset();
            assert!(
                closed.peak_bytes - b_start >= SPIKE as isize,
                "round {round}: closed batch missed 2 MiB realloc spike: start={b_start} closed={closed:?}"
            );
            assert!(
                closed.max_rise_bytes >= SPIKE as isize,
                "round {round}: closed batch max_rise missed spike: closed={closed:?}"
            );
            // Quiet batch immediately after closure must see zero residual bleed from the spike.
            let quiet_start = GLOBAL.reset_batch();
            let quiet = GLOBAL.take_batch_and_reset();
            assert!(
                quiet.peak_bytes - quiet_start < 256 * 1024,
                "round {round}: spike bled into quiet batch: quiet_start={quiet_start} quiet={quiet:?}"
            );
            assert!(
                quiet.max_rise_bytes < 256 * 1024,
                "round {round}: rise bled into quiet batch: quiet={quiet:?}"
            );
        }
        worker.join().unwrap();
    }

    #[test]
    fn concurrent_alloc_realloc_dealloc_and_epoch_closures_preserve_invariants() {
        let _guard = TEST_LOCK.lock().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let start_barrier = Arc::new(Barrier::new(5));
        let mut threads = Vec::new();
        for tid in 0..4usize {
            let s = Arc::clone(&stop);
            let b = Arc::clone(&start_barrier);
            threads.push(std::thread::spawn(move || {
                b.wait();
                let mut i = 0usize;
                while !s.load(Ordering::Relaxed) {
                    let mut v = Vec::with_capacity(128 + (tid * 64));
                    v.resize(4096 + ((i & 7) * 2048), (tid as u8).wrapping_add(1));
                    let _ = black_box(&v);
                    v.truncate(256);
                    v.shrink_to_fit();
                    drop(v);
                    i = i.wrapping_add(1);
                }
            }));
        }

        let _ = GLOBAL.start_window();
        start_barrier.wait();
        let mut prev_global = isize::MIN;
        for epoch in 0..250 {
            let stats = GLOBAL.take_batch_and_reset();
            assert!(
                stats.min_bytes <= stats.end_bytes && stats.end_bytes <= stats.peak_bytes,
                "epoch {epoch}: ordering violated: {stats:?}"
            );
            assert!(
                stats.max_rise_bytes >= 0 && stats.max_rise_bytes <= stats.peak_bytes - stats.min_bytes,
                "epoch {epoch}: max_rise out of bounds: {stats:?}"
            );
            assert!(
                stats.global_peak_bytes >= stats.peak_bytes,
                "epoch {epoch}: global_peak < batch peak: {stats:?}"
            );
            assert!(
                stats.global_peak_bytes >= prev_global,
                "epoch {epoch}: global_peak regressed: {prev_global} -> {}",
                stats.global_peak_bytes
            );
            prev_global = stats.global_peak_bytes;
            std::thread::yield_now();
        }
        stop.store(true, Ordering::Relaxed);
        for t in threads {
            t.join().unwrap();
        }
    }

    #[test]
    fn reports_allocator_overhead_single_and_multi_thread() {
        let _guard = TEST_LOCK.lock().unwrap();
        let layout = Layout::from_size_align(256, 8).unwrap();
        const N_SINGLE: usize = 100_000;

        let t0 = Instant::now();
        for _ in 0..N_SINGLE {
            // SAFETY: Valid non-zero layout allocated and immediately freed on `System`.
            unsafe {
                let p = black_box(System.alloc(layout));
                assert!(!p.is_null());
                System.dealloc(p, layout);
            }
        }
        let sys_ns = t0.elapsed().as_nanos() as f64 / N_SINGLE as f64;

        let t1 = Instant::now();
        for _ in 0..N_SINGLE {
            // SAFETY: Valid non-zero layout allocated and immediately freed on `PeakAlloc`.
            unsafe {
                let p = black_box(GLOBAL.alloc(layout));
                assert!(!p.is_null());
                GLOBAL.dealloc(p, layout);
            }
        }
        let peak_ns = t1.elapsed().as_nanos() as f64 / N_SINGLE as f64;

        // 4-thread contended alloc+dealloc pair throughput.
        const THREADS: usize = 4;
        const N_MT: usize = 25_000;
        let run_mt = |use_peak: bool| {
            let b = Arc::new(Barrier::new(THREADS + 1));
            let mut hs = Vec::new();
            for _ in 0..THREADS {
                let bb = Arc::clone(&b);
                hs.push(std::thread::spawn(move || {
                    bb.wait();
                    for _ in 0..N_MT {
                        // SAFETY: Valid non-zero layout allocated and immediately freed.
                        unsafe {
                            if use_peak {
                                let p = black_box(GLOBAL.alloc(layout));
                                assert!(!p.is_null());
                                GLOBAL.dealloc(p, layout);
                            } else {
                                let p = black_box(System.alloc(layout));
                                assert!(!p.is_null());
                                System.dealloc(p, layout);
                            }
                        }
                    }
                }));
            }
            b.wait();
            let start = Instant::now();
            for h in hs {
                h.join().unwrap();
            }
            start.elapsed().as_nanos() as f64 / (THREADS * N_MT) as f64
        };
        let sys_mt_ns = run_mt(false);
        let peak_mt_ns = run_mt(true);

        eprintln!(
            "peak-alloc overhead (256B alloc+dealloc pair): single System={sys_ns:.1}ns PeakAlloc={peak_ns:.1}ns (+{:.1}ns); 4-thread System={sys_mt_ns:.1}ns PeakAlloc={peak_mt_ns:.1}ns (+{:.1}ns)",
            peak_ns - sys_ns,
            peak_mt_ns - sys_mt_ns
        );
    }

    #[test]
    fn without_tracking_excludes_current_thread_nests_restores_on_panic_and_tracks_other_threads() {
        let _g = TEST_LOCK.lock().unwrap();
        let start = GLOBAL.start_window();

        // 1. Nested `without_tracking` allocates, reallocs, and drops 64 KiB + 2 KiB without
        //    perturbing `live`, `global_peak`, or any per-batch metric.
        GLOBAL.without_tracking(|| {
            let mut v = Vec::<u8>::with_capacity(2 * 1024);
            v.resize(64 * 1024, 0x5A);
            GLOBAL.without_tracking(|| {
                let inner = vec![0xA5u8; 16 * 1024];
                black_box(&inner);
            });
            black_box(&v);
        });
        let quiet = GLOBAL.take_batch_and_reset();
        assert_eq!(quiet.end_bytes, start);
        assert_eq!(quiet.min_bytes, start);
        assert_eq!(quiet.peak_bytes, start);
        assert_eq!(quiet.max_rise_bytes, 0);
        assert_eq!(quiet.global_peak_bytes, start);

        // 2. Panic inside `without_tracking` restores tracking cleanly via RAII guard, AND
        //    dropping the caught panic payload OUTSIDE `without_tracking` leaves `live_bytes`
        //    exact because the payload retained its `TAG_UNTRACKED` inline ownership tag.
        let res = std::panic::catch_unwind(|| {
            GLOBAL.without_tracking(|| {
                let scratch = vec![1u8; 32 * 1024];
                black_box(&scratch);
                panic!("expected unwind inside without_tracking");
            });
        });
        assert!(res.is_err());
        drop(res);
        assert_eq!(GLOBAL.live_bytes(), start);

        // Subsequent tracked allocation on the same thread MUST be observed in full.
        let post_panic = GLOBAL.start_window();
        let tracked = vec![0x33u8; 64 * 1024];
        black_box(&tracked);
        let after_panic = GLOBAL.take_batch_and_reset();
        drop(tracked);
        assert_eq!(after_panic.peak_bytes - post_panic, 64 * 1024);
        assert_eq!(after_panic.max_rise_bytes, 64 * 1024);
        assert_eq!(after_panic.global_peak_bytes - post_panic, 64 * 1024);
        assert_eq!(GLOBAL.live_bytes(), start);

        // 3. Cross-scope and cross-thread ownership preservation:
        //    (a) Suppressed 64 KiB alloc returned OUT of `without_tracking`, resized via realloc
        //        (grow to 128 KiB, shrink to 16 KiB) outside suppression, and freed on another
        //        thread outside suppression MUST NOT cause negative `-65536` drift or any peak!
        let cross_start = GLOBAL.start_window();
        let mut suppressed_buf = GLOBAL.without_tracking(|| vec![0x42u8; 64 * 1024]);
        suppressed_buf.resize(128 * 1024, 0x24);
        suppressed_buf.truncate(16 * 1024);
        suppressed_buf.shrink_to_fit();
        assert_eq!(suppressed_buf.len(), 16 * 1024);
        assert!(suppressed_buf.iter().all(|&b| b == 0x42));
        // Drop on the same thread outside `without_tracking`: zero perturbation.
        drop(suppressed_buf);
        let suppressed_buf_2 = GLOBAL.without_tracking(|| vec![0x99u8; 64 * 1024]);
        let cross_drop_stats = GLOBAL.take_batch_and_reset();
        assert_eq!(cross_drop_stats.end_bytes, cross_start);
        assert_eq!(cross_drop_stats.min_bytes, cross_start);
        assert_eq!(cross_drop_stats.peak_bytes, cross_start);
        assert_eq!(cross_drop_stats.max_rise_bytes, 0);
        assert_eq!(cross_drop_stats.global_peak_bytes, cross_start);
        // Drop on another thread outside `without_tracking`: still zero drift.
        let t_drop = std::thread::spawn(move || {
            black_box(&suppressed_buf_2);
            drop(suppressed_buf_2);
        });
        t_drop.join().unwrap();
        assert_eq!(GLOBAL.live_bytes(), cross_start);

        //    (b) Tracked 64 KiB product alloc resized (grow to 128 KiB) and freed INSIDE
        //        `without_tracking` MUST still preserve full product tracking and exact 0 B drift!
        let prod_start = GLOBAL.start_window();
        let mut prod_buf = vec![0x11u8; 64 * 1024];
        black_box(&prod_buf);
        GLOBAL.without_tracking(|| {
            prod_buf.resize(128 * 1024, 0x22);
            black_box(&prod_buf);
            drop(prod_buf);
        });
        let prod_stats = GLOBAL.take_batch_and_reset();
        assert_eq!(prod_stats.end_bytes, prod_start);
        assert_eq!(prod_stats.min_bytes, prod_start);
        assert_eq!(prod_stats.peak_bytes - prod_start, 128 * 1024);
        assert_eq!(prod_stats.max_rise_bytes, 128 * 1024);
        assert_eq!(prod_stats.global_peak_bytes - prod_start, 128 * 1024);

        //    (c) High-alignment `alloc_zeroed` (64 B and 4096 B) both tracked and untracked:
        //        user memory is strictly zeroed, properly aligned, and tracked by exact `layout.size()`.
        for align in [64usize, 4096usize] {
            let layout = Layout::from_size_align(8192, align).unwrap();
            let a_start = GLOBAL.start_window();
            let p_tracked = unsafe { GLOBAL.alloc_zeroed(layout) };
            assert!(!p_tracked.is_null());
            assert_eq!(p_tracked as usize % align, 0);
            let slice_t = unsafe { std::slice::from_raw_parts(p_tracked, layout.size()) };
            assert!(slice_t.iter().all(|&b| b == 0));
            let p_untracked = GLOBAL.without_tracking(|| unsafe { GLOBAL.alloc_zeroed(layout) });
            assert!(!p_untracked.is_null());
            assert_eq!(p_untracked as usize % align, 0);
            let slice_u = unsafe { std::slice::from_raw_parts(p_untracked, layout.size()) };
            assert!(slice_u.iter().all(|&b| b == 0));
            let a_stats = GLOBAL.take_batch_and_reset();
            assert_eq!(a_stats.peak_bytes - a_start, 8192);
            assert_eq!(a_stats.end_bytes - a_start, 8192);
            // Free untracked outside suppression and tracked inside suppression: exact return to `a_start`.
            unsafe { GLOBAL.dealloc(p_untracked, layout) };
            GLOBAL.without_tracking(|| unsafe { GLOBAL.dealloc(p_tracked, layout) });
            assert_eq!(GLOBAL.live_bytes(), a_start);
        }

        // 4. Concurrent thread running `without_tracking` does NOT mask a tracked worker thread,
        //    nor does its 128 KiB scratch inflate the tracked worker's 32 KiB spike.
        let b_enter = Arc::new(Barrier::new(2));
        let b_alloc = Arc::new(Barrier::new(2));
        let b_done = Arc::new(Barrier::new(2));
        let e2 = Arc::clone(&b_enter);
        let a2 = Arc::clone(&b_alloc);
        let d2 = Arc::clone(&b_done);

        let observer_thread = std::thread::spawn(move || {
            GLOBAL.without_tracking(|| {
                e2.wait();
                let scratch = vec![0x77u8; 128 * 1024];
                black_box(&scratch);
                a2.wait();
                d2.wait();
                drop(scratch);
            });
        });

        b_enter.wait();
        let w_start = GLOBAL.start_window();
        b_alloc.wait();
        let worker_buf = vec![0x22u8; 32 * 1024];
        black_box(&worker_buf);
        let w_stats = GLOBAL.take_batch_and_reset();
        drop(worker_buf);
        b_done.wait();
        observer_thread.join().unwrap();

        assert_eq!(w_stats.peak_bytes - w_start, 32 * 1024);
        assert_eq!(w_stats.max_rise_bytes, 32 * 1024);
        assert_eq!(w_stats.global_peak_bytes - w_start, 32 * 1024);
    }
}
