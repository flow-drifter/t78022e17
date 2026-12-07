//! Dedicated `harness = false` integration binary exercising `#[global_allocator] static GLOBAL:
//! PeakAlloc` on real standard-library allocations (`Vec`, `String`, `Box`, `catch_unwind` panics,
//! and cross-thread transfers) with exact-byte assertions under ordinary `cargo test`.
//!
//! Running with `harness = false` removes libtest's coordinator thread completely so neither
//! sibling workers nor libtest's `running_tests` / `timeout_queue` maps can allocate through
//! `GLOBAL` during quiet exact-byte windows. Replacing the panic hook with a non-allocating no-op
//! only during the intentional `catch_unwind` keeps unwind reporting allocation-free.

use plan153_peak_alloc::PeakAlloc;
use std::hint::black_box;
use std::sync::{Arc, Barrier, Condvar, Mutex};

#[global_allocator]
static GLOBAL: PeakAlloc = PeakAlloc::new();

/// Panic-safe one-shot completion latch: if a worker thread panics before marking success, its
/// drop guard signals `Some(false)` so the parent wakes immediately and joins the worker to report
/// the panic instead of blocking forever on a `Barrier`.
struct CompletionSignal {
    state: Mutex<Option<bool>>,
    cvar: Condvar,
}

impl CompletionSignal {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(None),
            cvar: Condvar::new(),
        })
    }

    fn arm_guard(self: &Arc<Self>) -> CompletionGuard {
        CompletionGuard {
            signal: Arc::clone(self),
            succeeded: false,
        }
    }

    fn wait_success(&self) -> bool {
        let mut g = self.state.lock().unwrap();
        while g.is_none() {
            g = self.cvar.wait(g).unwrap();
        }
        g.unwrap_or(false)
    }
}

struct CompletionGuard {
    signal: Arc<CompletionSignal>,
    succeeded: bool,
}

impl CompletionGuard {
    fn mark_success(mut self) {
        self.succeeded = true;
    }
}

impl Drop for CompletionGuard {
    fn drop(&mut self) {
        let mut g = self.signal.state.lock().unwrap();
        *g = Some(self.succeeded);
        self.signal.cvar.notify_all();
    }
}

fn main() {
    global_allocator_exact_byte_invariants_across_scopes_threads_and_panic();
}

fn global_allocator_exact_byte_invariants_across_scopes_threads_and_panic() {
    // 1. Nested `without_tracking` with real `Vec` alloc/realloc/drop leaves exact 0 B perturbation.
    let start = GLOBAL.start_window();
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

    // 2. Real `panic!` inside `without_tracking` restores tracking via RAII guard and drops its
    //    caught panic payload outside `without_tracking` with exact 0 B live drift.
    //    Install a non-allocating silent panic hook for this controlled unwind so libtest's
    //    tracked output-capture buffer does not reallocate during the panic hook.
    let prev_hook = GLOBAL.without_tracking(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        prev
    });
    let res = std::panic::catch_unwind(|| {
        GLOBAL.without_tracking(|| {
            let scratch = vec![1u8; 32 * 1024];
            black_box(&scratch);
            panic!("expected unwind inside without_tracking");
        });
    });
    GLOBAL.without_tracking(|| {
        std::panic::set_hook(prev_hook);
    });
    assert!(res.is_err());
    drop(res);
    assert_eq!(GLOBAL.live_bytes(), start);

    // Subsequent tracked `Vec` on the same thread MUST be observed in full.
    let post_panic = GLOBAL.start_window();
    let tracked = vec![0x33u8; 64 * 1024];
    black_box(&tracked);
    let after_panic = GLOBAL.take_batch_and_reset();
    drop(tracked);
    assert_eq!(after_panic.peak_bytes - post_panic, 64 * 1024);
    assert_eq!(after_panic.max_rise_bytes, 64 * 1024);
    assert_eq!(after_panic.global_peak_bytes - post_panic, 64 * 1024);
    assert_eq!(GLOBAL.live_bytes(), start);

    // 3. Cross-scope & cross-thread real `Vec` ownership preservation (with helper threads
    //    pre-spawned behind barriers before `start_window()` so thread creation/teardown stays
    //    strictly outside the exact-byte window).
    let slot_untracked: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let b_u_go = Arc::new(Barrier::new(2));
    let sig_u_done = CompletionSignal::new();
    let su = Arc::clone(&slot_untracked);
    let ug = Arc::clone(&b_u_go);
    let ud = Arc::clone(&sig_u_done);
    let t_drop_untracked = GLOBAL.without_tracking(|| {
        std::thread::spawn(move || {
            let guard = ud.arm_guard();
            ug.wait();
            // Runs OUTSIDE `without_tracking` on a different thread.
            let buf = su.lock().unwrap().take().unwrap();
            black_box(&buf);
            drop(buf);
            guard.mark_success();
        })
    });

    let cross_start = GLOBAL.start_window();
    let mut suppressed = GLOBAL.without_tracking(|| vec![0x42u8; 64 * 1024]);
    suppressed.resize(128 * 1024, 0x24);
    suppressed.truncate(16 * 1024);
    suppressed.shrink_to_fit();
    assert_eq!(suppressed.len(), 16 * 1024);
    assert!(suppressed.iter().all(|&b| b == 0x42));
    drop(suppressed);

    let suppressed_mt = GLOBAL.without_tracking(|| vec![0x99u8; 64 * 1024]);
    *slot_untracked.lock().unwrap() = Some(suppressed_mt);
    b_u_go.wait();
    if !sig_u_done.wait_success() {
        GLOBAL.without_tracking(|| t_drop_untracked.join().unwrap());
        panic!("untracked worker exited without signalling success");
    }
    let cross_stats = GLOBAL.take_batch_and_reset();
    assert_eq!(cross_stats.end_bytes, cross_start);
    assert_eq!(cross_stats.min_bytes, cross_start);
    assert_eq!(cross_stats.peak_bytes, cross_start);
    assert_eq!(cross_stats.max_rise_bytes, 0);
    assert_eq!(cross_stats.global_peak_bytes, cross_start);
    GLOBAL.without_tracking(|| t_drop_untracked.join().unwrap());
    assert_eq!(GLOBAL.live_bytes(), cross_start);

    // Tracked `Vec` resized and freed inside `without_tracking` (both on main thread and on a
    // pre-spawned worker thread) MUST preserve full product tracking and exact 0 B drift.
    let slot_tracked: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let b_t_go = Arc::new(Barrier::new(2));
    let sig_t_done = CompletionSignal::new();
    let st = Arc::clone(&slot_tracked);
    let tg = Arc::clone(&b_t_go);
    let td = Arc::clone(&sig_t_done);
    let t_drop_tracked = GLOBAL.without_tracking(|| {
        std::thread::spawn(move || {
            let guard = td.arm_guard();
            tg.wait();
            GLOBAL.without_tracking(|| {
                let mut buf = st.lock().unwrap().take().unwrap();
                buf.reserve_exact(32 * 1024);
                buf.resize(96 * 1024, 0x34);
                assert_eq!(buf.capacity(), 96 * 1024);
                black_box(&buf);
                drop(buf);
            });
            guard.mark_success();
        })
    });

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

    let prod_mt_start = GLOBAL.start_window();
    let prod_mt_buf = vec![0x12u8; 64 * 1024];
    *slot_tracked.lock().unwrap() = Some(prod_mt_buf);
    b_t_go.wait();
    if !sig_t_done.wait_success() {
        GLOBAL.without_tracking(|| t_drop_tracked.join().unwrap());
        panic!("tracked worker exited without signalling success");
    }
    let prod_mt_stats = GLOBAL.take_batch_and_reset();
    assert_eq!(prod_mt_stats.end_bytes, prod_mt_start);
    assert_eq!(prod_mt_stats.min_bytes, prod_mt_start);
    assert_eq!(prod_mt_stats.peak_bytes - prod_mt_start, 96 * 1024);
    assert_eq!(prod_mt_stats.max_rise_bytes, 96 * 1024);
    GLOBAL.without_tracking(|| t_drop_tracked.join().unwrap());
    assert_eq!(GLOBAL.live_bytes(), prod_mt_start);

    // 4. Concurrent observer thread running `without_tracking` does NOT mask tracked `Vec` on
    //    another thread nor inflate its exact 32 KiB spike.
    let b_enter = Arc::new(Barrier::new(2));
    let b_alloc = Arc::new(Barrier::new(2));
    let b_done = Arc::new(Barrier::new(2));
    let e2 = Arc::clone(&b_enter);
    let a2 = Arc::clone(&b_alloc);
    let d2 = Arc::clone(&b_done);
    let observer_thread = GLOBAL.without_tracking(|| {
        std::thread::spawn(move || {
            GLOBAL.without_tracking(|| {
                e2.wait();
                let scratch = vec![0x77u8; 128 * 1024];
                black_box(&scratch);
                a2.wait();
                d2.wait();
                drop(scratch);
            });
        })
    });

    b_enter.wait();
    let w_start = GLOBAL.start_window();
    b_alloc.wait();
    let worker_buf = vec![0x22u8; 32 * 1024];
    black_box(&worker_buf);
    let w_stats = GLOBAL.take_batch_and_reset();
    drop(worker_buf);
    b_done.wait();
    GLOBAL.without_tracking(|| observer_thread.join().unwrap());

    assert_eq!(w_stats.peak_bytes - w_start, 32 * 1024);
    assert_eq!(w_stats.max_rise_bytes, 32 * 1024);
    assert_eq!(w_stats.global_peak_bytes - w_start, 32 * 1024);
}
