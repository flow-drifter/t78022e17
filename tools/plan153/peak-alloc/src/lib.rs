//! Lock-free global allocator wrapper that tracks exact live heap bytes, whole-window
//! high-water mark, and epoch-isolated per-batch min/peak/trough-to-peak rise on every
//! allocation.
//!
//! Kept in its own crate under `tools/plan153/` so workspace crates retain
//! `unsafe_code = "forbid"` while `tools/plan153/edge_heap_measure.rs` catches brief
//! allocation spikes without 500 us polling and without cross-batch boundary races.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cmp::Ordering as CmpOrdering;
use std::sync::atomic::{AtomicIsize, AtomicU64, Ordering};

const SLOTS: usize = 4;
const MASK_48: u64 = (1u64 << 48) - 1;

#[derive(Debug)]
struct BatchSlot {
    /// Packed `(epoch_tag: u16 << 48) | (bytes: u48)`.
    min: AtomicU64,
    /// Packed `(epoch_tag: u16 << 48) | (bytes: u48)`.
    peak: AtomicU64,
    /// Packed `(epoch_tag: u16 << 48) | (bytes: u48)`.
    max_rise: AtomicU64,
}

impl BatchSlot {
    const fn new() -> Self {
        Self {
            min: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            max_rise: AtomicU64::new(0),
        }
    }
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
    /// Maximum trough-to-subsequent-peak rise `max_{t1 <= t2} (H[t2] - H[t1])` in the batch.
    pub max_rise_bytes: isize,
    /// Whole-window high-water mark of live heap bytes up to the moment the batch closed.
    pub global_peak_bytes: isize,
}

/// Global allocator wrapper over `std::alloc::System` with exact high-water-mark tracking.
#[derive(Debug)]
pub struct PeakAlloc {
    live: AtomicIsize,
    global_peak: AtomicIsize,
    epoch: AtomicU64,
    slots: [BatchSlot; SLOTS],
}

#[inline]
fn clamp_u48(v: isize) -> u64 {
    if v <= 0 { 0 } else { (v as u64).min(MASK_48) }
}

#[inline]
const fn pack(tag: u16, val: u64) -> u64 {
    ((tag as u64) << 48) | (val & MASK_48)
}

#[inline]
const fn unpack_tag(packed: u64) -> u16 {
    (packed >> 48) as u16
}

#[inline]
const fn unpack_val(packed: u64) -> u64 {
    packed & MASK_48
}

#[inline]
fn update_slot_max(atom: &AtomicU64, tag: u16, val: u64) {
    let val = val & MASK_48;
    let mut prev = atom.load(Ordering::Relaxed);
    loop {
        if unpack_tag(prev) != tag {
            return;
        }
        if val <= unpack_val(prev) {
            return;
        }
        let next = pack(tag, val);
        match atom.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => prev = actual,
        }
    }
}

#[inline]
fn update_slot_min(atom: &AtomicU64, tag: u16, val: u64) {
    let val = val & MASK_48;
    let mut prev = atom.load(Ordering::Relaxed);
    loop {
        if unpack_tag(prev) != tag {
            return;
        }
        if val >= unpack_val(prev) {
            return;
        }
        let next = pack(tag, val);
        match atom.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => prev = actual,
        }
    }
}

impl PeakAlloc {
    /// Creates a new `PeakAlloc` suitable for a `#[global_allocator]` static.
    pub const fn new() -> Self {
        Self {
            live: AtomicIsize::new(0),
            global_peak: AtomicIsize::new(0),
            epoch: AtomicU64::new(0),
            slots: [
                BatchSlot::new(),
                BatchSlot::new(),
                BatchSlot::new(),
                BatchSlot::new(),
            ],
        }
    }

    /// Current live heap bytes (`allocated - deallocated`).
    #[inline]
    pub fn live_bytes(&self) -> isize {
        self.live.load(Ordering::Acquire)
    }

    /// Whole-window high-water mark since the last [`Self::start_window`].
    #[inline]
    pub fn global_peak_bytes(&self) -> isize {
        self.global_peak.load(Ordering::Acquire).max(self.live_bytes())
    }

    #[inline]
    fn record_slot_high(&self, ep: u64, val: u64) {
        let slot = &self.slots[(ep as usize) & (SLOTS - 1)];
        let tag = ep as u16;
        update_slot_max(&slot.peak, tag, val);
        let min_packed = slot.min.load(Ordering::Relaxed);
        if unpack_tag(min_packed) == tag {
            let min_val = unpack_val(min_packed);
            if val > min_val {
                update_slot_max(&slot.max_rise, tag, val - min_val);
            }
        }
    }

    #[inline]
    fn record_slot_low(&self, ep: u64, val: u64) {
        let slot = &self.slots[(ep as usize) & (SLOTS - 1)];
        let tag = ep as u16;
        update_slot_min(&slot.min, tag, val);
    }

    #[inline]
    fn record_alloc(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        let delta = delta as isize;
        let ep1 = self.epoch.load(Ordering::Acquire);
        let cur = self.live.fetch_add(delta, Ordering::AcqRel) + delta;
        self.global_peak.fetch_max(cur, Ordering::Relaxed);
        let ep2 = self.epoch.load(Ordering::Acquire);
        if ep1 == ep2 {
            self.record_slot_high(ep1, clamp_u48(cur));
        } else {
            let live_now = self.live.load(Ordering::Acquire);
            self.global_peak.fetch_max(live_now, Ordering::Relaxed);
            self.record_slot_high(ep2, clamp_u48(live_now));
        }
    }

    #[inline]
    fn record_dealloc(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        let delta = delta as isize;
        let ep1 = self.epoch.load(Ordering::Acquire);
        let cur = self.live.fetch_sub(delta, Ordering::AcqRel) - delta;
        let ep2 = self.epoch.load(Ordering::Acquire);
        if ep1 == ep2 {
            self.record_slot_low(ep1, clamp_u48(cur));
        } else {
            let live_now = self.live.load(Ordering::Acquire);
            self.record_slot_low(ep2, clamp_u48(live_now));
        }
    }

    /// Advances to a fresh batch epoch, returning the live heap bytes at the start of the new
    /// epoch. Must be serialized by the caller (never called concurrently with itself).
    fn advance_epoch(&self) -> (u64, isize, isize) {
        let old_ep = self.epoch.load(Ordering::Acquire);
        let cur_signed = self.live.load(Ordering::Acquire);
        let cur = clamp_u48(cur_signed);
        self.record_slot_low(old_ep, cur);
        self.record_slot_high(old_ep, cur);

        let new_ep = old_ep.wrapping_add(1);
        let next_tag = new_ep as u16;
        let next_slot = &self.slots[(new_ep as usize) & (SLOTS - 1)];
        let packed_cur = pack(next_tag, cur);
        next_slot.min.store(packed_cur, Ordering::Relaxed);
        next_slot.peak.store(packed_cur, Ordering::Relaxed);
        next_slot.max_rise.store(pack(next_tag, 0), Ordering::Relaxed);

        self.epoch.store(new_ep, Ordering::Release);

        let post_signed = self.live.load(Ordering::Acquire);
        let post = clamp_u48(post_signed);
        self.record_slot_low(new_ep, post);
        self.record_slot_high(new_ep, post);
        (old_ep, cur_signed, post_signed)
    }

    /// Starts a new measurement window: resets both the whole-window high-water mark and the
    /// active batch slot to the current live heap, and returns that starting live heap bytes.
    pub fn start_window(&self) -> isize {
        let (_, _, start) = self.advance_epoch();
        self.global_peak.store(start, Ordering::Release);
        let cur = self.live.load(Ordering::Acquire);
        self.global_peak.fetch_max(cur, Ordering::AcqRel);
        start
    }

    /// Closes the active batch epoch, switches atomically to a fresh epoch for the next batch,
    /// and returns the closed batch's exact heap statistics plus the whole-window peak so far.
    pub fn take_batch_and_reset(&self) -> BatchHeapStats {
        let (old_ep, end_bytes, _) = self.advance_epoch();
        let global_peak_bytes = self.global_peak.load(Ordering::Acquire).max(end_bytes);
        let old_slot = &self.slots[(old_ep as usize) & (SLOTS - 1)];
        let min_bytes = unpack_val(old_slot.min.load(Ordering::Acquire)) as isize;
        let peak_bytes = unpack_val(old_slot.peak.load(Ordering::Acquire)) as isize;
        let max_rise_bytes = unpack_val(old_slot.max_rise.load(Ordering::Acquire)) as isize;
        BatchHeapStats {
            end_bytes,
            min_bytes,
            peak_bytes: peak_bytes.max(end_bytes).max(min_bytes),
            max_rise_bytes,
            global_peak_bytes,
        }
    }

    /// Discards the current batch slot and starts a fresh one without resetting `global_peak`.
    /// Useful after an observer finishes its own bookkeeping allocations so they do not pollute
    /// the next batch's metrics. Returns the live heap at the start of the fresh batch.
    pub fn reset_batch(&self) -> isize {
        let (_, _, start) = self.advance_epoch();
        start
    }
}

impl Default for PeakAlloc {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: Every method delegates directly to `std::alloc::System` with the exact `Layout` and
// pointer contracts preserved, and updates only lock-free atomics (never allocating or taking
// locks inside allocator hooks).
unsafe impl GlobalAlloc for PeakAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size());
        }
        ptr
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size());
        }
        ptr
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.record_dealloc(layout.size());
        unsafe { System.dealloc(ptr, layout) };
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let out = unsafe { System.realloc(ptr, layout, new_size) };
        if !out.is_null() {
            match new_size.cmp(&layout.size()) {
                CmpOrdering::Greater => self.record_alloc(new_size - layout.size()),
                CmpOrdering::Less => self.record_dealloc(layout.size() - new_size),
                CmpOrdering::Equal => {}
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::PeakAlloc;
    use std::hint::black_box;
    use std::sync::{Arc, Barrier, Mutex};

    #[global_allocator]
    static GLOBAL: PeakAlloc = PeakAlloc::new();
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn catches_brief_transient_spike_and_isolates_batches() {
        let _guard = TEST_LOCK.lock().unwrap();
        let start = GLOBAL.start_window();
        // Batch 1: allocate a brief 4 MiB spike and drop it immediately (would be missed by 500 us polling).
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

        // Batch 2: only a tiny 64 KiB spike — batch 1's 4 MiB spike must NOT bleed into batch 2.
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
        // Drop `held` first (creating a 2 MiB trough), then grow via realloc to 3 MiB.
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
    fn catches_cross_thread_allocations() {
        let _guard = TEST_LOCK.lock().unwrap();
        let start = GLOBAL.start_window();
        let barrier = Arc::new(Barrier::new(3));
        let mut threads = Vec::new();
        for _ in 0..2 {
            let b = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                let buf = black_box(vec![3u8; 1024 * 1024]);
                b.wait();
                b.wait();
                drop(buf);
            }));
        }
        barrier.wait();
        barrier.wait();
        for t in threads {
            t.join().unwrap();
        }
        let stats = GLOBAL.take_batch_and_reset();
        assert!(
            stats.peak_bytes - start >= 2 * 1024 * 1024,
            "cross-thread 2 MiB peak missed: start={start} stats={stats:?}"
        );
    }
}
