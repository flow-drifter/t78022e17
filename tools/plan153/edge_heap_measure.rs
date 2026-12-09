//! Plan 153 §5.2 / §7 exact in-process verification harness:
//! - Uses `PeakAlloc` (`tools/plan153/peak-alloc`), a linearizable global allocator wrapper that
//!   updates live heap, whole-activation high-water mark, and per-batch min/peak/causal
//!   trough-to-peak rise on every allocation (catching brief spikes missed by 500 us polling and
//!   preventing cross-batch boundary races).
//! - Accurately separates exact live-heap accounting from sampled RSS observations:
//!   `PeakAlloc` gives exact Rust-owned live heap bytes (`true`/`false` reserve verdicts), while
//!   Linux `/proc/self/status` `VmRSS` and `VmHWM` deltas (even with `/proc/self/clear_refs` `5`
//!   resets) have unquantified endpoint error: per-thread lazy `rss_stat` counter batching,
//!   allocator retention, background memory activity, and reset windows can both overstate and
//!   understate true activation RSS growth. `SharedRss` reads every baseline strictly *before*
//!   calling `clear_refs` (so no pre-baseline RSS drop can manufacture a phantom causal rise),
//!   folds intervening `VmHWM` into whole-activation `global_peak_rss_kib` before resetting for
//!   the next batch (so observer-gap spikes are not dropped), latches to sampled-only without
//!   importing stale `VmHWM` on any `clear_refs` failure, and reports observed RSS values and
//!   observational relations only — emitting no definitive RSS coverage verdict (`null`) rather
//!   than issuing false passes or false failures.
//! - Isolates `MockCore` in a dedicated child OS process (`IsolatedMockCore`) so serving multi-MiB
//!   bundle blobs and TLS/HTTP/WS buffers induces zero mock-server heap or OS RSS in the measured
//!   `picket-edge` process.
//! - Uses `PublicationObserver` (`Tuning.bundles.observe` — both `published` and `planned`,
//!   capturing the runtime `ObjectPlan` inside `GLOBAL.without_tracking` so the testkit-only
//!   `BundleManager::last_plan` clone never allocates on the tracked heap) and
//!   `edge.bundles.executed()` to prove:
//!   1. Layered activation genuinely attaches and serves `overrides.bin` on intermediate publications
//!      (`Bundle::layer_bytes() > 0`, `BundleParts.transition.len() == 2`),
//!   2. The witness (`shop.<cold-parent>`) is NOT false-blocked at ANY intermediate publication,
//!   3. `executed().ran == executed().approved` and `executed().divergences.is_empty()`,
//!   4. Only the target activation's publications are counted (ignoring background version
//!      refreshes such as the storage follower's), and the sampler/test wait synchronizes with
//!      the publisher's last callback before stopping capture or reading peaks,
//!   5. Aligned whole-activation AND per-batch boundary live heap / RSS / accounted-memory checks
//!      against the runtime's own `ObjectPlan` (`WitnessObserver::planned`) across tight,
//!      intermediate (128 MiB), and UniFi-default (384 MiB) budgets,
//!   6. Exact mid-activation revert verification (`verify_revert_publications`) proving how many
//!      forward shard-swap batches published before 404, how many reverse `"revert ..."` batches ran,
//!      and unconditional zero fallback fetches of ANY old object (target blobs, companion blobs,
//!      old target head, and all old companion heads).

#![recursion_limit = "256"]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    clippy::cast_precision_loss,
    clippy::print_stdout,
    clippy::too_many_arguments,
    clippy::type_complexity,
    reason = "standalone measurement harness"
)]

mod bundlekit;
mod dnsh;
mod support;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bundlekit::*;
use dnsh::*;
use picket_api::logs::BundleVersion;
use picket_bundle::compile::{BuildOptions, BuiltBundle, CompileOptions, build, compile_rules};
use picket_bundle::head::Head;
use picket_bundle::matcher::Bundle;
use picket_edge::bundles::PublicationObserver;
use picket_edge::bundles::plan::StepKind;
use picket_edge::bundles::plan::object::{
    Mode as PlanMode, ObjectPlan, Outcome as PlanOutcome, Phase as PlanPhase, Start, plan_object,
};
use picket_edge::desired::Desired;
use picket_edge::edge::{ActiveState, Edge};
use picket_edge::hooks::ActivationTarget;
use picket_edge::service::{self, Options, Tuning};
use picket_rules::Flags;
use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines, parse_rfc3339};
use picket_rules::matcher::BundlePurpose;
use picket_rules::psl::PublicSuffixList;
use plan153_peak_alloc::PeakAlloc;
use serde_json::{Value, json};
use tokio::sync::Notify;

#[global_allocator]
static GLOBAL: PeakAlloc = PeakAlloc::new();

/// Serializes full-campaign async tests (`verify_layers_batches_and_reserve` and
/// `verify_revert_publications`) when invoked concurrently in the same process so they never
/// interleave process-wide `GLOBAL` live-heap or `/proc/self/clear_refs` `VmHWM` windows.
fn heap_campaign_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

const MIB: u64 = 1 << 20;
const T: Duration = Duration::from_secs(120);

fn proc_rss_and_hwm_kib() -> (u64, u64) {
    GLOBAL.without_tracking(|| {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let parse_kib = |prefix: &str| -> u64 {
            status
                .lines()
                .find_map(|l| l.strip_prefix(prefix))
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .parse()
                .unwrap()
        };
        (parse_kib("VmRSS:"), parse_kib("VmHWM:"))
    })
}

fn proc_rss_kib() -> u64 {
    proc_rss_and_hwm_kib().0
}

fn reset_vm_hwm() -> std::io::Result<()> {
    GLOBAL.without_tracking(|| std::fs::write("/proc/self/clear_refs", b"5\n"))
}

/// Evaluates whether `reserve_bytes` covers `excess_bytes` for an exact linearized Rust
/// live-heap measurement (`PeakAlloc`).
fn exact_live_heap_reserve_verdict(excess_bytes: i64, reserve_bytes: u64) -> bool {
    excess_bytes <= reserve_bytes as i64
}

/// Sampled `/proc/self/status` `VmRSS` / `VmHWM` deltas have unquantified endpoint error
/// (per-thread lazy `rss_stat` batching, allocator retention, and background memory activity can
/// both overstate and understate true activation RSS growth), so they cannot support a definitive
/// reserve coverage pass (`true`) or failure (`false`).
fn sampled_rss_reserve_verdict(_excess_bytes: i64, _reserve_bytes: u64) -> Option<bool> {
    None
}

/// Descriptive observational relation between a sampled `/proc` RSS excess and `reserve_bytes`.
/// Observational only — never a definitive reserve coverage verdict.
fn rss_observed_relation(excess_bytes: i64, reserve_bytes: u64) -> &'static str {
    if excess_bytes > reserve_bytes as i64 {
        "observed_above_reserve"
    } else {
        "observed_within_reserve"
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BatchRssStats {
    end_rss_kib: u64,
    sampled_min_rss_kib: u64,
    /// Temporally ordered peak RSS observed in this batch (`max(sampled_peak, VmHWM)` when
    /// `batch_hwm_backed == true`, else 500 us sampled peak). Observational only: `/proc` RSS
    /// deltas can both overstate and understate true activation growth.
    peak_rss_kib: u64,
    /// Temporally ordered observation of per-batch trough-to-peak rise
    /// (`max(sampled_rise, hwm - batch_start)` when `batch_hwm_backed`, else `sampled_rise`).
    /// Observational only (no definitive reserve verdict).
    max_rise_rss_observed_kib: u64,
    /// Temporally ordered peak RSS across the continuous activation window `[start_window, now]`
    /// (including `VmHWM` folded before any observer-gap reset). Observational only.
    global_peak_rss_kib: u64,
    /// True iff `clear_refs` succeeded after this batch's baseline read (and never failed earlier
    /// in this window), so kernel `VmHWM` was folded into `peak_rss_kib`.
    batch_hwm_backed: bool,
    /// True iff `clear_refs` succeeded after `start_window`'s baseline read and every boundary
    /// up to this batch, so kernel `VmHWM` was folded continuously into `global_peak_rss_kib`.
    window_hwm_backed: bool,
    /// True iff kernel `VmHWM` was folded into `global_peak_rss_kib` at least once during the
    /// current window (even if a later `clear_refs` reset failed and degraded subsequent batches
    /// to sampled-only).
    window_hwm_contributed: bool,
    /// First `clear_refs` reset error observed during the current window, if any.
    reset_error: Option<String>,
}

fn machine_meta() -> Value {
    let uname = std::process::Command::new("uname")
        .args(["-s", "-r", "-m", "-o"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
    let cpu = std::fs::read_to_string("/proc/cpuinfo").ok().and_then(|s| {
        s.lines()
            .find(|l| l.starts_with("model name") || l.starts_with("Model"))
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim().to_owned())
    });
    json!({
        "uname": uname,
        "cpu_model": cpu,
    })
}

struct RssBatchState {
    global_peak_rss_kib: u64,
    batch_start_rss_kib: u64,
    min_rss_kib: u64,
    peak_rss_kib: u64,
    max_rise_rss_kib: u64,
    batch_hwm_valid: bool,
    window_hwm_valid: bool,
    window_hwm_contributed: bool,
    reset_error: Option<String>,
}

impl RssBatchState {
    fn new(r: u64, hwm_reset: std::io::Result<()>) -> Self {
        let (hwm_ok, reset_error) = match hwm_reset {
            Ok(()) => (true, None),
            Err(e) => (false, Some(e.to_string())),
        };
        Self {
            global_peak_rss_kib: r,
            batch_start_rss_kib: r,
            min_rss_kib: r,
            peak_rss_kib: r,
            max_rise_rss_kib: 0,
            batch_hwm_valid: hwm_ok,
            window_hwm_valid: hwm_ok,
            window_hwm_contributed: false,
            reset_error,
        }
    }

    fn record(&mut self, r: u64) {
        if r > self.global_peak_rss_kib {
            self.global_peak_rss_kib = r;
        }
        if r < self.min_rss_kib {
            self.min_rss_kib = r;
        }
        if r > self.peak_rss_kib {
            self.peak_rss_kib = r;
        }
        let rise_r = r.saturating_sub(self.min_rss_kib);
        if rise_r > self.max_rise_rss_kib {
            self.max_rise_rss_kib = rise_r;
        }
    }

    fn reset_batch(&mut self, r: u64) {
        self.batch_start_rss_kib = r;
        self.min_rss_kib = r;
        self.peak_rss_kib = r;
        self.max_rise_rss_kib = 0;
    }
}

struct SharedRssInner {
    state: RssBatchState,
    read_rss_hwm: Box<dyn FnMut() -> (u64, u64) + Send>,
    reset_hwm: Box<dyn FnMut() -> std::io::Result<()> + Send>,
}

/// Synchronized RSS tracker: reads `/proc/self/status` *while holding* its mutex so a background
/// sample read during batch `i` can never land in batch `i + 1`.
///
/// Temporal-ordering and continuity guarantees:
/// 1. Every baseline (`start_window`, `take_batch_and_reset`, `reset_batch`) is read *before*
///    calling `/proc/self/clear_refs` (`5`), so any subsequent `VmHWM` reading is strictly
///    temporally after the baseline (`t_baseline < t_reset <= t_hwm`) and a pre-baseline RSS drop
///    can never manufacture a phantom causal rise.
/// 2. Before `reset_batch()` resets `VmHWM` for the next batch after observer bookkeeping, it
///    reads and folds the intervening `VmHWM` into `global_peak_rss_kib` so concurrent process RSS
///    spikes during observer bookkeeping are never dropped from the activation-window peak.
/// 3. Any `clear_refs` failure permanently latches `window_hwm_valid = false` and
///    `batch_hwm_valid = false` for the rest of the window so subsequent batches never import
///    stale `VmHWM`.
/// 4. Even with successful `clear_refs` resets, Linux's per-thread lazy `rss_stat` counter
///    batching (`TASK_RSS_EVENTS_THRESH`), allocator retention, and background memory activity
///    mean `/proc/self/status` `VmRSS`/`VmHWM` deltas can both overstate and understate true
///    activation RSS growth; all RSS outputs are observational only and emit no definitive
///    reserve coverage verdict (`null`).
struct SharedRss {
    inner: Mutex<SharedRssInner>,
}

impl SharedRss {
    fn new() -> Self {
        Self::with_io(Box::new(proc_rss_and_hwm_kib), Box::new(reset_vm_hwm))
    }

    fn with_io(
        mut read_rss_hwm: Box<dyn FnMut() -> (u64, u64) + Send>,
        mut reset_hwm: Box<dyn FnMut() -> std::io::Result<()> + Send>,
    ) -> Self {
        // Read baseline strictly BEFORE resetting `VmHWM` so `t_baseline < t_reset`.
        let (r, hwm_res) = GLOBAL.without_tracking(|| {
            let (r, _) = read_rss_hwm();
            let hwm_res = reset_hwm();
            (r, hwm_res)
        });
        let state = GLOBAL.without_tracking(|| RssBatchState::new(r, hwm_res));
        Self {
            inner: Mutex::new(SharedRssInner {
                state,
                read_rss_hwm,
                reset_hwm,
            }),
        }
    }

    fn start_window(&self) -> u64 {
        GLOBAL.without_tracking(|| {
            let mut g = self.inner.lock().unwrap();
            // Read window/batch baseline strictly BEFORE calling `clear_refs` so any `VmHWM`
            // observed later occurred strictly after `r` (`t_baseline < t_reset <= t_hwm`).
            let (r, _) = (g.read_rss_hwm)();
            g.state.global_peak_rss_kib = r;
            g.state.window_hwm_contributed = false;
            g.state.reset_batch(r);
            match (g.reset_hwm)() {
                Ok(()) => {
                    g.state.batch_hwm_valid = true;
                    g.state.window_hwm_valid = true;
                    g.state.reset_error = None;
                }
                Err(e) => {
                    g.state.batch_hwm_valid = false;
                    g.state.window_hwm_valid = false;
                    g.state.reset_error = Some(e.to_string());
                }
            }
            r
        })
    }

    fn sample(&self) {
        GLOBAL.without_tracking(|| {
            let mut g = self.inner.lock().unwrap();
            let (r, _) = (g.read_rss_hwm)();
            g.state.record(r);
        });
    }

    /// Snapshots RSS statistics for the batch ending now without performing a redundant
    /// intermediate `clear_refs` reset.
    ///
    /// Callers starting a subsequent batch call [`Self::reset_batch`] after observer bookkeeping
    /// completes, which folds any intervening `VmHWM` into `global_peak_rss_kib` and performs the
    /// single `clear_refs` reset for the next batch. Leaving `batch_hwm_valid = false` here ensures
    /// a caller that skips `reset_batch` never imports stale `VmHWM`.
    ///
    /// Note: `window_hwm_backed` indicates that every `clear_refs` reset succeeded, not gapless
    /// HWM coverage — a spike beginning and ending between reading `VmHWM` and calling
    /// `clear_refs` at `start_window()` or `reset_batch()` cannot be recovered.
    fn take_batch(&self) -> BatchRssStats {
        GLOBAL.without_tracking(|| {
            let mut g = self.inner.lock().unwrap();
            let (cur_r, hwm_r) = (g.read_rss_hwm)();
            g.state.record(cur_r);
            let batch_hwm_backed = g.state.batch_hwm_valid;
            let window_hwm_backed = g.state.window_hwm_valid;
            if batch_hwm_backed {
                g.state.global_peak_rss_kib = g.state.global_peak_rss_kib.max(hwm_r);
                g.state.peak_rss_kib = g.state.peak_rss_kib.max(hwm_r);
                g.state.window_hwm_contributed = true;
                // `batch_start_rss_kib` was read strictly before `clear_refs`, so `hwm_r` occurred
                // strictly after `batch_start_rss_kib` and `hwm_r - batch_start_rss_kib` is a
                // temporally ordered observed rise (still subject to `/proc` endpoint error).
                let causal_hwm_rise = hwm_r.saturating_sub(g.state.batch_start_rss_kib);
                g.state.max_rise_rss_kib = g.state.max_rise_rss_kib.max(causal_hwm_rise);
            }
            let out = BatchRssStats {
                end_rss_kib: cur_r,
                sampled_min_rss_kib: g.state.min_rss_kib,
                peak_rss_kib: g.state.peak_rss_kib,
                max_rise_rss_observed_kib: g.state.max_rise_rss_kib,
                global_peak_rss_kib: g.state.global_peak_rss_kib,
                batch_hwm_backed,
                window_hwm_backed,
                window_hwm_contributed: g.state.window_hwm_contributed,
                reset_error: g.state.reset_error.clone(),
            };
            g.state.reset_batch(cur_r);
            // Do not import `VmHWM` for a subsequent batch until `reset_batch()` resets it.
            g.state.batch_hwm_valid = false;
            out
        })
    }

    /// Re-seeds the next batch after observer bookkeeping completes without dropping concurrent
    /// spikes from the activation-window `global_peak_rss_kib`:
    /// 1. Reads `(cur_r, hwm_r)` first and folds both (when `window_hwm_valid`) into
    ///    `global_peak_rss_kib`.
    /// 2. Seeds the next batch's baseline to `cur_r` strictly *before* calling `clear_refs`.
    /// 3. Performs the single `clear_refs` reset for the next batch; if `clear_refs` fails here,
    ///    latches `batch_hwm_valid = false` and `window_hwm_valid = false` so subsequent batches
    ///    never import stale `VmHWM`.
    ///
    /// A spike beginning and ending between step 1 (`read_rss_hwm`) and step 3 (`clear_refs`)
    /// cannot be recovered even when the reset succeeds.
    fn reset_batch(&self) -> u64 {
        GLOBAL.without_tracking(|| {
            let mut g = self.inner.lock().unwrap();
            let (cur_r, hwm_r) = (g.read_rss_hwm)();
            g.state.global_peak_rss_kib = g.state.global_peak_rss_kib.max(cur_r);
            if g.state.window_hwm_valid {
                g.state.global_peak_rss_kib = g.state.global_peak_rss_kib.max(hwm_r);
                g.state.window_hwm_contributed = true;
            }
            g.state.reset_batch(cur_r);
            if g.state.window_hwm_valid {
                match (g.reset_hwm)() {
                    Ok(()) => {
                        g.state.batch_hwm_valid = true;
                    }
                    Err(e) => {
                        g.state.batch_hwm_valid = false;
                        g.state.window_hwm_valid = false;
                        g.state.reset_error.get_or_insert_with(|| e.to_string());
                    }
                }
            } else {
                g.state.batch_hwm_valid = false;
            }
            cur_r
        })
    }
}

struct RssSampler {
    stop: Arc<(Mutex<bool>, std::sync::Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RssSampler {
    /// Spawns the 500 us `/proc/self/status` sampler thread and blocks until it has entered
    /// `GLOBAL.without_tracking` and completed one warm-up sample.
    ///
    /// Always call this strictly BEFORE both `rss.start_window()` and `GLOBAL.start_window()` so
    /// thread creation, stack page faults, and initial `/proc` reads precede BOTH baselines.
    /// Both `finish(self)` and `Drop` signal the condvar and join the thread inside
    /// `GLOBAL.without_tracking`, preventing background reads from continuing after drop/unwind
    /// while preserving exact-byte `PeakAlloc` boundaries.
    fn start(rss: Arc<SharedRss>) -> Self {
        use std::sync::atomic::AtomicU8;
        const STARTING: u8 = 0;
        const READY: u8 = 1;
        const PANICKED: u8 = 2;

        let (stop, ready, thread) = GLOBAL.without_tracking(|| {
            let stop = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
            let ready = Arc::new(AtomicU8::new(STARTING));
            let s = Arc::clone(&stop);
            let r = Arc::clone(&ready);
            let thread = std::thread::spawn(move || {
                struct ReadyAbortGuard(Arc<AtomicU8>);
                impl Drop for ReadyAbortGuard {
                    fn drop(&mut self) {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort panic signal if sampler unwinds before READY"
                        )]
                        let _ = self.0.compare_exchange(
                            STARTING,
                            PANICKED,
                            Ordering::Release,
                            Ordering::Relaxed,
                        );
                    }
                }
                let _abort_guard = ReadyAbortGuard(Arc::clone(&r));
                GLOBAL.without_tracking(|| {
                    // Warm thread stack and `/proc/self/status` read before signalling readiness so
                    // startup page faults occur strictly before `rss.start_window()` / `GLOBAL.start_window()`.
                    rss.sample();
                    r.store(READY, Ordering::Release);
                    let (lock, cv) = &*s;
                    loop {
                        let g = lock.lock().unwrap_or_else(|p| p.into_inner());
                        if *g {
                            break;
                        }
                        let (g, _) = cv
                            .wait_timeout(g, Duration::from_micros(500))
                            .unwrap_or_else(|p| p.into_inner());
                        if *g {
                            break;
                        }
                        drop(g);
                        rss.sample();
                    }
                });
            });
            (stop, ready, thread)
        });

        let mut sampler = Self {
            stop,
            thread: Some(thread),
        };
        loop {
            match ready.load(Ordering::Acquire) {
                READY => return sampler,
                PANICKED => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "join panicked sampler thread before propagating panic"
                    )]
                    let _ = sampler.stop_and_join();
                    panic!("RssSampler thread panicked during warm-up sample");
                }
                _ => std::thread::yield_now(),
            }
        }
    }

    fn stop_and_join(&mut self) -> std::thread::Result<()> {
        GLOBAL.without_tracking(|| {
            let (lock, cv) = &*self.stop;
            {
                let mut stopped = lock.lock().unwrap_or_else(|p| p.into_inner());
                *stopped = true;
            }
            cv.notify_all();
            match self.thread.take() {
                Some(handle) => handle.join(),
                None => Ok(()),
            }
        })
    }

    fn finish(mut self) {
        self.stop_and_join().unwrap();
    }
}

impl Drop for RssSampler {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop must stop and join sampler thread cleanly without double-panicking on unwind"
        )]
        let _ = self.stop_and_join();
    }
}

fn feeds_dir() -> PathBuf {
    PathBuf::from(std::env::var("PLAN153_FEEDS").expect("set PLAN153_FEEDS"))
}

fn psl_path() -> PathBuf {
    std::env::var("PLAN153_PSL").map_or_else(
        |_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../picket-core/data/public_suffix_list.dat"),
        PathBuf::from,
    )
}

fn build_with_psl(
    name: &str,
    lines: &[String],
    psl: Option<&PublicSuffixList>,
    part_of: Option<PartOf<'_>>,
    max_shard_keys: u64,
) -> BuiltBundle {
    let text = lines.join("\n");
    let cfg = ParseConfig::new(
        Format::Adblock,
        DomainsAs::Exact,
        parse_rfc3339("2026-11-28T15:57:40Z").unwrap(),
    );
    let mut rules = Vec::new();
    parse_lines(text.as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
    let c = compile_rules(&rules, &CompileOptions::new(BundlePurpose::Block, psl));
    let mut o = BuildOptions::new(name, BundlePurpose::Block);
    o.part_of = part_of;
    o.max_shard_keys = max_shard_keys;
    build(&c, &o).unwrap()
}

fn companion_bundle(name: &str, seed: u64, n: usize) -> BuiltBundle {
    let mut x = seed;
    let lines: Vec<String> = (0..n)
        .map(|i| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            format!("||p{seed}-{i:06}-{x:016x}.pad.plan153.example^")
        })
        .collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let cap = ((n as f64 / 7.0).ceil() as u64).max(16_384);
    build_sharded(name, &refs, None, cap)
}

fn load_mem_bundle(head: &Head, blobs: &Store) -> (String, Arc<Bundle>) {
    let hb = head.to_bytes();
    let id = picket_api::ids::object_id(&hb);
    let pages = picket_bundle::page::MemPages {
        files: blobs.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
    };
    let b = picket_bundle::compile::load_bundle(
        &hb,
        blobs,
        Some(&pages),
        picket_bundle::patterns::DEFAULT_BUDGET,
    )
    .unwrap();
    (id, Arc::new(b))
}

fn desired_for(budget_mib: u32, bundles: BTreeMap<String, String>) -> Desired {
    let block_list: Vec<String> = bundles.keys().cloned().collect();
    let cfg: picket_api::edge_config::EdgeConfig = serde_json::from_value(json!({
        "edge": {"id": "e-01", "name": "plan", "platform": "debian"},
        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:5353"}],
        "default_profile": "default",
        "profiles": {"default": {
            "upstream_group": "g",
            "block": block_list,
            "block_response": {"type": "nxdomain", "ttl": 10},
        }},
        "upstreams": {"up1": {"proto": "udp", "address": "127.0.0.1:5354"}},
        "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
        "memory": {"bundle_budget_mib": budget_mib, "overlay_budget_mib": 16}
    }))
    .unwrap();
    Desired {
        policy: Arc::new(cfg),
        bundles,
        verdict_sets: BTreeMap::new(),
        release: None,
    }
}

fn plan_transition(
    b1_id: &str,
    b1_bundle: &Arc<Bundle>,
    b1_head: &Head,
    h2: &Head,
    companions: &[(String, String, Arc<Bundle>, Head)],
    budget_mib: u32,
    cold_ok: bool,
    step_by_step: bool,
) -> ObjectPlan {
    let h2_id = picket_api::ids::object_id(&h2.to_bytes());
    let mut active: HashMap<Arc<str>, Arc<Bundle>> = HashMap::new();
    let mut heads: HashMap<String, Head> = HashMap::new();
    let mut old_bundles = BTreeMap::new();
    let mut new_bundles = BTreeMap::new();

    active.insert(Arc::from("b"), Arc::clone(b1_bundle));
    heads.insert(b1_id.to_owned(), b1_head.clone());
    heads.insert(h2_id.clone(), h2.clone());
    old_bundles.insert("b".to_owned(), b1_id.to_owned());
    new_bundles.insert("b".to_owned(), h2_id);

    for (name, cid, cb, ch) in companions {
        active.insert(Arc::from(name.as_str()), Arc::clone(cb));
        heads.insert(cid.clone(), ch.clone());
        old_bundles.insert(name.clone(), cid.clone());
        new_bundles.insert(name.clone(), cid.clone());
    }
    let old_des = desired_for(budget_mib, old_bundles);
    let new_des = desired_for(budget_mib, new_bundles);
    let target = ActivationTarget {
        object_id: "plan-check".into(),
        config_version: "v1".into(),
        config_hash: "h1".into(),
        config: Arc::new(new_des),
        config_changed: false,
        from_disk: false,
        attempt_id: None,
        cautious: false,
    };
    let pinned = HashMap::new();
    plan_object(&Start {
        target: &target,
        old: Some(&old_des),
        active: &active,
        heads: &heads,
        sets: &BTreeMap::new(),
        set_heads: &BTreeMap::new(),
        cold_ok,
        outside: 0,
        waitable: 0,
        pinned: &pinned,
        leftover: false,
        step_by_step,
        split_staged: false,
    })
}

type CompanionPool = Vec<(String, Arc<BuiltBundle>, String, Arc<Bundle>)>;

fn tune_tight_scenario(
    label: &str,
    b1: &BuiltBundle,
    h2: &Head,
    big_pool: &mut CompanionPool,
    fixed_budget: Option<u32>,
    cold_ok: bool,
    want_joining: bool,
) -> (u32, Vec<(String, Arc<BuiltBundle>)>, ObjectPlan) {
    let (b1_id, b1_loaded) = load_mem_bundle(&b1.head, &b1.blobs);
    let b1_ram = b1_loaded.memory_usage() as u64;
    let probe = plan_transition(&b1_id, &b1_loaded, &b1.head, h2, &[], 512, cold_ok, true);
    let layer_ram: u64 = probe
        .steps
        .iter()
        .filter(|s| s.phase == PlanPhase::Begin)
        .map(|s| s.builds)
        .sum();
    let layer_peak: u64 = probe
        .steps
        .iter()
        .filter(|s| s.phase == PlanPhase::Begin)
        .map(|s| s.builds + s.scratch + s.margin)
        .max()
        .unwrap_or(0);
    let mut all_builds = 0u64;
    let mut all_scratch = 0u64;
    let mut all_margin = 0u64;
    let mut max_step_cost = 0u64;
    for s in probe.steps.iter().filter(|s| s.phase != PlanPhase::Begin) {
        all_builds = all_builds.saturating_add(s.builds);
        all_scratch = all_scratch.max(s.scratch);
        all_margin = all_margin.saturating_add(s.margin);
        max_step_cost = max_step_cost.max(s.builds + s.scratch + s.margin);
    }
    let all_delta = all_builds + all_scratch + all_margin;
    let min_headroom = (layer_ram + max_step_cost).max(layer_peak) + 192 * 1024;

    let budget_mib = fixed_budget.unwrap_or_else(|| {
        [24u32, 32, 48, 64, 96, 128, 192, 256, 384]
            .into_iter()
            .find(|&b| {
                let bud = u64::from(b) * MIB;
                let res = bud * 2 / 100;
                bud >= b1_ram + min_headroom + 4 * MIB
                    && all_delta + res >= min_headroom + 384 * 1024
            })
            .expect("no budget_mib fits tight scenario")
    });
    let budget = u64::from(budget_mib) * MIB;
    let reserve = budget * 2 / 100;
    let upper = (all_delta + reserve).saturating_sub(128 * 1024);
    let mut target_headroom = if want_joining && all_delta > layer_ram + max_step_cost + 256 * 1024 {
        upper.saturating_sub((upper.saturating_sub(min_headroom)) / 4)
    } else {
        min_headroom + (upper.saturating_sub(min_headroom)) / 2
    };

    let mut chosen_big = Vec::new();
    let mut big_ram = 0u64;
    let initial_pad_need = budget.saturating_sub(b1_ram + target_headroom);
    let mut pool_idx = 0usize;
    while big_ram + 34 * MIB < initial_pad_need {
        if pool_idx >= big_pool.len() {
            let cname = format!("comp{pool_idx}");
            let cb = Arc::new(companion_bundle(&cname, 5000 + pool_idx as u64, 950_000));
            let (cid, cl) = load_mem_bundle(&cb.head, &cb.blobs);
            big_pool.push((cname, cb, cid, cl));
        }
        let (cname, _, cid, cl) = &big_pool[pool_idx];
        big_ram += cl.memory_usage() as u64;
        chosen_big.push((
            cname.clone(),
            cid.clone(),
            Arc::clone(cl),
            big_pool[pool_idx].1.head.clone(),
            pool_idx,
        ));
        pool_idx += 1;
    }

    let mut lo_headroom = min_headroom;
    let mut hi_headroom = all_delta + reserve;
    let mut trim_keys = ((budget
        .saturating_sub(b1_ram + big_ram + target_headroom)
        .max(256 * 1024))
        / 34) as usize;
    let mut final_trim: Option<BuiltBundle> = None;
    let mut final_plan: Option<ObjectPlan> = None;

    for attempt in 0..8usize {
        let trim = companion_bundle("padtrim", 8800 + attempt as u64, trim_keys.max(4_000));
        let (tid, tl) = load_mem_bundle(&trim.head, &trim.blobs);
        let trim_ram = tl.memory_usage() as u64;
        let mut comp_view: Vec<(String, String, Arc<Bundle>, Head)> = chosen_big
            .iter()
            .map(|(n, id, b, h, _)| (n.clone(), id.clone(), Arc::clone(b), h.clone()))
            .collect();
        comp_view.push(("padtrim".to_owned(), tid, tl, trim.head.clone()));
        let p = plan_transition(&b1_id, &b1_loaded, &b1.head, h2, &comp_view, budget_mib, cold_ok, false);
        let actual_headroom = budget.saturating_sub(b1_ram + big_ram + trim_ram);
        let ok_normal = matches!(p.outcome, PlanOutcome::Normal);
        let ok_split = !p.all_at_once && p.batches.len() >= 2;
        let ok_join = !want_joining || p.batches.iter().any(|b| b.steps.len() >= 2);
        if ok_normal && ok_split && (ok_join || attempt >= 5) {
            eprintln!(
                "[tune:{label}] budget={budget_mib}MiB start={}B headroom={}B batches={} steps={:?} mode={:?}",
                p.start,
                actual_headroom,
                p.batches.len(),
                p.batches.iter().map(|b| b.steps.len()).collect::<Vec<_>>(),
                p.modes.get("b"),
            );
            final_trim = Some(trim);
            final_plan = Some(p);
            break;
        }
        if p.all_at_once {
            hi_headroom = hi_headroom.min(actual_headroom);
            target_headroom = lo_headroom + (hi_headroom.saturating_sub(lo_headroom)) / 2;
        } else if !ok_normal {
            lo_headroom = lo_headroom.max(actual_headroom);
            target_headroom = lo_headroom + (hi_headroom.saturating_sub(lo_headroom)) / 2;
        } else {
            lo_headroom = lo_headroom.max(actual_headroom);
            target_headroom = lo_headroom + (hi_headroom.saturating_sub(lo_headroom)) * 3 / 4;
        }
        let want_trim = budget.saturating_sub(b1_ram + big_ram + target_headroom);
        let bpk = (trim_ram as f64 / trim_keys.max(1) as f64).max(20.0);
        trim_keys = ((want_trim as f64 / bpk) as usize).max(4_000);
        final_trim = Some(trim);
        final_plan = Some(p);
    }

    let plan = final_plan.unwrap();
    assert!(
        matches!(plan.outcome, PlanOutcome::Normal) && !plan.all_at_once && plan.batches.len() >= 2,
        "{label}: failed to tune tight scenario: outcome={:?} all_at_once={} batches={}",
        plan.outcome,
        plan.all_at_once,
        plan.batches.len()
    );
    let mut out_comps: Vec<(String, Arc<BuiltBundle>)> = chosen_big
        .into_iter()
        .map(|(n, _, _, _, idx)| (n, Arc::clone(&big_pool[idx].1)))
        .collect();
    out_comps.push(("padtrim".to_owned(), Arc::new(final_trim.unwrap())));
    (budget_mib, out_comps, plan)
}

/// One bundle of a real config: its name, its old version (`None`: the config adds it), and its
/// new version (`None`: unchanged).
struct ConfigBundle<'a> {
    name: &'a str,
    old: &'a BuiltBundle,
    new: Option<(&'a Head, &'a Store)>,
}

/// Plans a whole real config's update, as the edge would, with nothing added to it.
fn plan_config(bundles: &[ConfigBundle<'_>], budget_mib: u32) -> ObjectPlan {
    let mut active: HashMap<Arc<str>, Arc<Bundle>> = HashMap::new();
    let mut heads: HashMap<String, Head> = HashMap::new();
    let mut old_bundles = BTreeMap::new();
    let mut new_bundles = BTreeMap::new();
    for b in bundles {
        let (old_id, old_loaded) = load_mem_bundle(&b.old.head, &b.old.blobs);
        active.insert(Arc::from(b.name), old_loaded);
        heads.insert(old_id.clone(), b.old.head.clone());
        old_bundles.insert(b.name.to_owned(), old_id.clone());
        let new_id = match b.new {
            Some((h, _)) => {
                let id = picket_api::ids::object_id(&h.to_bytes());
                heads.insert(id.clone(), h.clone());
                id
            }
            None => old_id,
        };
        new_bundles.insert(b.name.to_owned(), new_id);
    }
    let target = ActivationTarget {
        object_id: "plan-check".into(),
        config_version: "v1".into(),
        config_hash: "h1".into(),
        config: Arc::new(desired_for(budget_mib, new_bundles)),
        config_changed: false,
        from_disk: false,
        attempt_id: None,
        cautious: false,
    };
    let old_des = desired_for(budget_mib, old_bundles);
    let pinned = HashMap::new();
    plan_object(&Start {
        target: &target,
        old: Some(&old_des),
        active: &active,
        heads: &heads,
        sets: &BTreeMap::new(),
        set_heads: &BTreeMap::new(),
        cold_ok: true,
        outside: 0,
        waitable: 0,
        pinned: &pinned,
        leftover: false,
        step_by_step: false,
        split_staged: false,
    })
}

/// #119: batch counts and planned per-batch peaks of real, unpadded configs at 64, 128 and
/// 384 MiB, and whether `BATCH_RESERVE` changes them. The planner alone decides the batches, so
/// this plans without running an edge. Bundles are built with production's defaults
/// (`max_shard_keys` 1,000,000, no hot/cold tiering).
#[test]
fn unpadded_batch_counts() {
    const PROD_MAX_SHARD_KEYS: u64 = 1_000_000;
    let dir = feeds_dir();
    let psl = PublicSuffixList::parse(&std::fs::read_to_string(psl_path()).unwrap());
    let read = |f: &str| -> Vec<String> {
        std::fs::read_to_string(dir.join(f))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let hagezi_old = read("old.txt");
    let hagezi_new = read("new.txt");
    let tif = read("tif.txt");
    let adguard = read("adguard_filter.txt");
    // One AdGuard revision is pinned; the next adds the same churn `verify_layers_batches_and_reserve` uses.
    let mut adguard_v2 = adguard.clone();
    adguard_v2.push("@@||extra-allow-v2.plan153.example^".to_owned());
    adguard_v2.push("||extra-block-v2.plan153.example^".to_owned());
    for k in 0..400u32 {
        adguard_v2.push(format!("||adg-delta-churn-{k:04}.plan153.example^"));
    }

    // Each changing bundle: its old build, its next version as a delta, and as a base.
    let versions = |name: &str, old: &[String], new: &[String]| {
        let b1 = build_with_psl(name, old, Some(&psl), None, PROD_MAX_SHARD_KEYS);
        let refs: Vec<&str> = new.iter().map(String::as_str).collect();
        let (dh, ds, _, _) = incremental(&b1.head, &b1.blobs, &b1.hot_keys, &b1.cold_keys, &refs, None, 1);
        let mut base = build_with_psl(name, new, Some(&psl), None, PROD_MAX_SHARD_KEYS);
        picket_bundle::alloc::rehint(&mut base.head, &|id| base.blobs.get(id).cloned()).unwrap();
        (b1, (dh, ds), base)
    };
    let (hg1, hg_delta, hg_base) = versions("hagezi_ultimate", &hagezi_old, &hagezi_new);
    let (adg1, adg_delta, adg_base) = versions("adguard_dns", &adguard, &adguard_v2);
    let tif1 = build_with_psl("hagezi_tif", &tif, Some(&psl), None, PROD_MAX_SHARD_KEYS);

    for b in [&hg1, &adg1, &tif1] {
        let (_, l) = load_mem_bundle(&b.head, &b.blobs);
        println!(
            "PLAN153_119_BUNDLE {}",
            json!({"bundle": b.head.bundle, "keys": b.hot_keys.len() + b.cold_keys.len(),
                   "memory_usage": l.memory_usage()})
        );
    }

    for mode in ["delta", "base"] {
        let (hg_new, adg_new) = if mode == "delta" {
            ((&hg_delta.0, &hg_delta.1), (&adg_delta.0, &adg_delta.1))
        } else {
            ((&hg_base.head, &hg_base.blobs), (&adg_base.head, &adg_base.blobs))
        };
        let hg = |new| ConfigBundle {
            name: "hagezi_ultimate",
            old: &hg1,
            new,
        };
        let adg = |new| ConfigBundle {
            name: "adguard_dns",
            old: &adg1,
            new,
        };
        let tifb = || ConfigBundle {
            name: "hagezi_tif",
            old: &tif1,
            new: None,
        };
        let configs: [(&str, Vec<ConfigBundle<'_>>); 4] = [
            ("hagezi_ultimate", vec![hg(Some(hg_new))]),
            ("adguard_dns", vec![adg(Some(adg_new))]),
            (
                "hagezi_ultimate_changes+adguard+tif",
                vec![hg(Some(hg_new)), adg(None), tifb()],
            ),
            (
                "hagezi_ultimate_and_adguard_change+tif",
                vec![hg(Some(hg_new)), adg(Some(adg_new)), tifb()],
            ),
        ];
        for (config, bundles) in &configs {
            for budget_mib in [64u32, 128, 384] {
                let p = plan_config(bundles, budget_mib);
                // The same steps cut with no reserve: the batches `BATCH_RESERVE` costs.
                let no_reserve = if p.all_at_once {
                    p.batches.len()
                } else {
                    picket_edge::bundles::plan::batch::batches(p.start, &p.steps, p.budget, 0, &p.detach)
                        .len()
                };
                let max_peak = p.batches.iter().map(|b| b.peak).max().unwrap_or(p.start);
                let max_rise = p
                    .batches
                    .iter()
                    .map(|b| b.peak.saturating_sub(b.start))
                    .max()
                    .unwrap_or(0);
                let outcome = match &p.outcome {
                    PlanOutcome::Normal => "normal".to_owned(),
                    PlanOutcome::Degraded(_) => "degraded".to_owned(),
                    PlanOutcome::Wait { reason, .. } => format!("wait: {reason}"),
                    PlanOutcome::Refused(r) => format!("refused: {}", r.reason),
                };
                println!(
                    "PLAN153_119_PLAN {}",
                    json!({
                        "config": config,
                        "mode": mode,
                        "budget_mib": budget_mib,
                        "outcome": outcome,
                        // The variant only: a layer's debug form names every overrides blob.
                        "modes": p.modes.iter().map(|(k, v)| {
                            let d = format!("{v:?}");
                            (k.clone(), d.split('(').next().unwrap_or_default().to_owned())
                        }).collect::<BTreeMap<_, _>>(),
                        "all_at_once": p.all_at_once,
                        "steps": p.steps.len(),
                        "batches": p.batches.len(),
                        "batches_without_reserve": no_reserve,
                        "steps_per_batch": p.batches.iter().map(|b| b.steps.len()).collect::<Vec<_>>(),
                        "start": p.start,
                        "steady": p.steady,
                        "budget": p.budget,
                        "reserve": p.reserve,
                        "max_batch_peak": max_peak,
                        "max_batch_rise": max_rise,
                        "headroom_at_peak": p.budget.saturating_sub(max_peak),
                        "revert_headroom": p.revert_headroom().len(),
                    })
                );
            }
        }
    }
}

fn pick_revert_fail_blob(
    label: &str,
    plan: &ObjectPlan,
    old_blobs: &Store,
    target_head: &Head,
) -> (usize, u32, String) {
    let is_data_step = |idx: usize| -> bool {
        matches!(
            plan.steps[idx].kind,
            Some(
                StepKind::Hot(_)
                    | StepKind::Cold(_)
                    | StepKind::HotGroup { .. }
                    | StepKind::ColdGroup { .. }
            )
        )
    };
    let mut first_data_batch: Option<usize> = None;
    for (bi, b) in plan.batches.iter().enumerate() {
        if b.steps.clone().any(is_data_step) {
            first_data_batch = Some(bi);
            break;
        }
    }
    let first_bi = first_data_batch.expect("plan must have at least one shard swap batch");
    for (bi, b) in plan.batches.iter().enumerate().rev() {
        if bi <= first_bi {
            break;
        }
        for si in b.steps.clone().rev() {
            let Some(StepKind::Hot(shard_num)) = plan.steps[si].kind else {
                continue;
            };
            let Some(sref) = target_head.shard(shard_num) else {
                continue;
            };
            if let Some(d) = sref.deltas.last().filter(|d| !old_blobs.contains_key(&d.blake3)) {
                return (bi, shard_num, d.blake3.clone());
            }
            if !old_blobs.contains_key(&sref.base) {
                return (bi, shard_num, sref.base.clone());
            }
        }
    }
    panic!(
        "{label}: could not find a Hot shard in a later batch (> {first_bi}) to fail for revert; batches={:?}",
        plan.batches.iter().map(|b| b.steps.clone()).collect::<Vec<_>>()
    );
}

/// Resolves the batch index in `plan` (typically the runtime-captured `ObjectPlan`) that
/// schedules `fail_shard_num` for `bundle`.
fn resolve_fail_batch_index(plan: &ObjectPlan, bundle: &str, fail_shard_num: u32) -> Option<usize> {
    plan.batches.iter().enumerate().find_map(|(bi, batch)| {
        batch
            .steps
            .clone()
            .any(|si| {
                let step = &plan.steps[si];
                if step.bundle.as_deref() != Some(bundle) {
                    return false;
                }
                match &step.kind {
                    Some(StepKind::Hot(n)) => *n == fail_shard_num,
                    Some(StepKind::HotGroup { add, .. }) => add.contains(&fail_shard_num),
                    Some(StepKind::Whole) => true,
                    _ => false,
                }
            })
            .then_some(bi)
    })
}

#[derive(Debug, Clone)]
struct PubSnapshot {
    pub_index: usize,
    step_names: Vec<String>,
    total_accounted_bytes: usize,
    target_bundle_memory_usage: usize,
    layer_bytes: usize,
    transition_heads: usize,
    witness_blocked: Option<bool>,
    batch_start_heap_bytes: isize,
    pub_heap_bytes: isize,
    batch_min_heap_bytes: isize,
    batch_peak_heap_bytes: isize,
    batch_max_rise_heap_bytes: isize,
    batch_start_rss_kib: u64,
    pub_rss_kib: u64,
    batch_min_rss_kib: u64,
    batch_peak_rss_kib: u64,
    batch_max_rise_rss_observed_kib: u64,
    batch_rss_hwm_backed: bool,
}

struct CaptureState {
    capturing: bool,
    plan_observed: bool,
    target_object: String,
    attempt_id: Option<String>,
    stop_on_target_commit: bool,
    last_ran_len: usize,
    final_observed: bool,
    final_peak_heap: Option<isize>,
    final_peak_rss_kib: Option<u64>,
    final_rss_window_hwm_backed: bool,
    final_rss_window_hwm_contributed: bool,
    final_rss_reset_error: Option<String>,
    next_batch_start_heap: isize,
    next_batch_start_rss_kib: u64,
    last_plan: Option<(String, ObjectPlan)>,
    last_executed: Option<picket_edge::bundles::executed::Executed>,
    snaps: Vec<PubSnapshot>,
}

/// Captured observer outputs. `PeakAlloc`'s inline per-allocation ownership tags preserve exact
/// lifetime automatically when these buffers are dropped outside `GLOBAL.without_tracking`.
struct ObservedCapture {
    attempt_id: Option<String>,
    final_peak_heap: Option<isize>,
    final_peak_rss_kib: Option<u64>,
    final_rss_window_hwm_backed: bool,
    final_rss_window_hwm_contributed: bool,
    final_rss_reset_error: Option<String>,
    last_plan: Option<(String, ObjectPlan)>,
    last_executed: Option<picket_edge::bundles::executed::Executed>,
    snaps: Vec<PubSnapshot>,
}

/// Convert a full bundle witness lookup [`picket_bundle::matcher::Decision`] into a tri-state
/// witness result: `Some(true)` on block, `None` when the cold check could not be completed
/// (`ColdCheck::Unchecked` or `ColdCheck::Needed`, which MUST NOT pass the no-false-block gate),
/// and `Some(false)` only when the lookup completed cleanly without blocking.
fn witness_lookup_outcome(out: &picket_bundle::matcher::Decision) -> Option<bool> {
    if matches!(out.outcome, picket_rules::matcher::Outcome::Block) {
        Some(true)
    } else if matches!(
        out.cold,
        picket_bundle::matcher::ColdCheck::Unchecked { .. }
            | picket_bundle::matcher::ColdCheck::Needed
    ) {
        None
    } else {
        Some(false)
    }
}

/// True only after `Convergence` finishes the entire activation future for `object_id` (returning
/// `Activation::Active` after `sync_cold`, `persist`, `bypass.recheck_all`, `wait_all_freed`,
/// `prune_heads`, and `gc`) and clears `in_progress` with `ActivationState::Applied`.
fn activation_fully_applied(edge: &Edge, object_id: &str) -> bool {
    let a = edge.active();
    let conv = edge.convergence.load();
    a.object_id.as_deref() == Some(object_id)
        && a.versions.as_deref().is_some_and(|v| v.not_loaded.is_empty())
        && conv.in_progress.is_none()
        && conv.activation.as_ref().is_some_and(|act| {
            act.state == picket_api::session::ActivationState::Applied
                && act.target.as_deref() == Some(object_id)
        })
}

/// Read-only `PageReader` backed by `edge.bundles.pages.get(file)` that reads registered cold page
/// files directly without mutating `edge.metrics.cold`, preventing witness probes from lazily
/// allocating or rehashing product metric maps inside `GLOBAL.without_tracking`.
struct ReadOnlyPages<'a>(&'a picket_edge::bundles::pages::FilePages);

impl picket_bundle::page::PageReader for ReadOnlyPages<'_> {
    fn read_page(
        &self,
        file: &str,
        file_page: u64,
        buf: &mut [u8; picket_bundle::page::PAGE_SIZE],
    ) -> std::io::Result<()> {
        use std::os::unix::fs::FileExt;
        let f = self
            .0
            .get(file)
            .ok_or_else(|| std::io::Error::other("page file not held"))?;
        if f.refetching {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                "page file being fetched again",
            ));
        }
        let offset = file_page
            .checked_mul(picket_bundle::page::PAGE_SIZE as u64)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "page out of range")
            })?;
        let fh = std::fs::File::open(&f.path)?;
        fh.read_exact_at(buf, offset)
    }
}

const MOCK_CORE_CTL_ENV: &str = "PLAN153_MOCK_CORE_CTL_SOCK";
const MOCK_CORE_FAULT_ENV: &str = "PLAN153_MOCK_CORE_TEST_FAULT";

/// RAII child-process guard constructed immediately after `Command::spawn()` so ANY handshake
/// error, EOF before ready, timeout, panic unwind, or normal drop always kills and reaps the child
/// within a bounded grace period (preventing leaked orphans or unreaped zombies).
struct ChildGuard {
    child: Option<std::process::Child>,
    grace: Duration,
}

impl ChildGuard {
    fn new(child: std::process::Child, grace: Duration) -> Self {
        Self {
            child: Some(child),
            grace,
        }
    }

    fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(std::process::Child::id)
    }

    fn set_grace(&mut self, grace: Duration) {
        self.grace = grace;
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => {
                let status = c.try_wait()?;
                if status.is_some() {
                    self.child = None;
                }
                Ok(status)
            }
            None => Ok(None),
        }
    }

    /// Waits up to `timeout` for the child to exit cleanly, retaining ownership of `self.child`
    /// on timeout or polling error so `Drop` / [`Self::reap`] still kills and reaps the child.
    fn wait_exit_bounded(&mut self, timeout: Duration) -> Result<std::process::ExitStatus, String> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match self.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => {
                    if self.child.is_none() {
                        return Err("child already reaped".into());
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(format!("timed out after {timeout:?} waiting for child exit"));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(format!("poll child exit: {e}")),
            }
        }
    }

    fn reap(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let deadline = std::time::Instant::now() + self.grace;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort child process kill/reap on drop or early handshake failure"
                    )]
                    {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                    return;
                }
            }
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.reap();
    }
}

const EXACT_HEAP_TEST_CHILD_ENV: &str = "PLAN153_EXACT_HEAP_TEST_CHILD";

/// Isolates an exact-byte `#[global_allocator] static GLOBAL: PeakAlloc` control test inside a
/// single-test child process so concurrent libtest execution (`RUST_TEST_THREADS=1/2/4` or
/// default parallel `cargo test`) never contaminates global heap deltas while preserving exact
/// byte assertions unchanged.
///
/// Returns `false` inside the isolated single-test child (`PLAN153_EXACT_HEAP_TEST_CHILD=1`) so
/// the caller executes its test body directly with zero sibling libtest threads.
fn run_in_isolated_single_test_process(test_name: &str, timeout: Duration) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    if std::env::var_os(EXACT_HEAP_TEST_CHILD_ENV).as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        return false;
    }

    let exe = std::env::current_exe()
        .expect("resolve current_exe for isolated exact heap control test");
    let mut out_file = tempfile::tempfile()
        .expect("create stdout capture file for isolated exact heap control test");
    let mut err_file = tempfile::tempfile()
        .expect("create stderr capture file for isolated exact heap control test");
    let out_stdio = std::process::Stdio::from(
        out_file
            .try_clone()
            .expect("clone stdout capture file for isolated exact heap control test"),
    );
    let err_stdio = std::process::Stdio::from(
        err_file
            .try_clone()
            .expect("clone stderr capture file for isolated exact heap control test"),
    );

    let mut cmd = std::process::Command::new(exe);
    cmd.args([test_name, "--exact", "--nocapture", "--test-threads=1"])
        .env(EXACT_HEAP_TEST_CHILD_ENV, "1")
        .env("RUST_TEST_THREADS", "1")
        .stdin(std::process::Stdio::null())
        .stdout(out_stdio)
        .stderr(err_stdio);

    let mut guard = ChildGuard::new(
        cmd.spawn()
            .unwrap_or_else(|e| panic!("spawn isolated child for {test_name}: {e}")),
        Duration::from_millis(50),
    );

    let wait_res = guard.wait_exit_bounded(timeout);
    if wait_res.is_err() {
        guard.reap();
    }

    let read_capture = |f: &mut std::fs::File| -> String {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort read of isolated child capture file"
        )]
        let _ = f.seek(SeekFrom::Start(0));
        let mut s = String::new();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort read of isolated child capture file"
        )]
        let _ = f.read_to_string(&mut s);
        s
    };
    let stdout = read_capture(&mut out_file);
    let stderr = read_capture(&mut err_file);

    let status = wait_res.unwrap_or_else(|err| {
        panic!(
            "isolated exact heap control test {test_name} did not exit cleanly: {err}\n--- child stdout ---\n{stdout}\n--- child stderr ---\n{stderr}"
        )
    });
    assert!(
        status.success(),
        "isolated exact heap control test {test_name} failed with {status}\n--- child stdout ---\n{stdout}\n--- child stderr ---\n{stderr}"
    );
    assert!(
        stdout.contains("running 1 test") && stdout.contains("test result: ok. 1 passed; 0 failed"),
        "isolated exact heap control test {test_name} did not execute exactly 1 passing test\n--- child stdout ---\n{stdout}\n--- child stderr ---\n{stderr}"
    );
    // Relay campaign summary records (without duplicating child libtest headers) so non-exact
    // `--nocapture` invocations still print `HEAP_VERIFY_SUMMARY` / `REVERT_VERIFY_SUMMARY`.
    for summary in stdout.lines().filter_map(summary_record) {
        println!("{summary}");
    }
    true
}

/// The campaign summary record on one line of an isolated child's stdout, if any. libtest
/// writes `test <name> ... ` before a test's first `println!` when output isn't captured, so a
/// record can follow that prefix on the same line; the prefix is dropped.
fn summary_record(line: &str) -> Option<&str> {
    ["HEAP_VERIFY_SUMMARY ", "REVERT_VERIFY_SUMMARY "]
        .iter()
        .filter_map(|marker| line.find(marker))
        .min()
        .map(|idx| &line[idx..])
}

#[test]
fn summary_records_are_relayed_with_or_without_a_libtest_prefix() {
    assert_eq!(
        summary_record("HEAP_VERIFY_SUMMARY {\"a\":1}"),
        Some("HEAP_VERIFY_SUMMARY {\"a\":1}")
    );
    assert_eq!(
        summary_record("REVERT_VERIFY_SUMMARY {\"b\":2}"),
        Some("REVERT_VERIFY_SUMMARY {\"b\":2}")
    );
    assert_eq!(
        summary_record("test verify_revert_publications ... REVERT_VERIFY_SUMMARY {\"b\":2}"),
        Some("REVERT_VERIFY_SUMMARY {\"b\":2}")
    );
    assert_eq!(
        summary_record("test verify_layers_batches_and_reserve ... HEAP_VERIFY_SUMMARY {\"a\":1}"),
        Some("HEAP_VERIFY_SUMMARY {\"a\":1}")
    );
    for header in [
        "running 1 test",
        "test verify_revert_publications ... ok",
        "test result: ok. 1 passed; 0 failed; 0 ignored",
        "",
    ] {
        assert_eq!(summary_record(header), None, "{header:?}");
    }
}

struct IsolatedCtl {
    writer: std::os::unix::net::UnixStream,
    reader: std::io::BufReader<std::os::unix::net::UnixStream>,
}

/// Runs `support::MockCore` inside a separate child OS process (re-execing this test binary's
/// `isolated_mock_core_child_process` ignored helper) and controls it over a private Unix domain
/// socket so serving multi-MiB bundle blobs, TLS 1.3 sessions, and hyper buffers induces zero
/// mock-server tracked heap (`PeakAlloc`) or OS RSS (`VmRSS`/`VmHWM`) in the measured Edge process.
struct IsolatedMockCore {
    _dir: tempfile::TempDir,
    ctl: Mutex<IsolatedCtl>,
    child: ChildGuard,
    pid: u32,
    url: String,
    fingerprint: String,
}

impl IsolatedMockCore {
    fn start() -> Self {
        Self::try_start_with_fault(None, Duration::from_secs(30), Duration::from_secs(30))
            .unwrap_or_else(|(_, err)| panic!("{err}"))
    }

    fn try_start_with_fault(
        fault_mode: Option<&str>,
        accept_timeout: Duration,
        handshake_timeout: Duration,
    ) -> Result<Self, (Option<u32>, String)> {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;

        let exe = std::env::current_exe()
            .map_err(|e| (None, format!("resolve current_exe for isolated MockCore: {e}")))?;
        let dir = tempfile::tempdir()
            .map_err(|e| (None, format!("create isolated MockCore tempdir: {e}")))?;
        let sock_path = dir.path().join("mock-core.sock");
        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| (None, format!("bind isolated MockCore control socket: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| (None, format!("configure isolated MockCore listener: {e}")))?;

        let mut cmd = std::process::Command::new(exe);
        cmd.args([
            "isolated_mock_core_child_process",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(MOCK_CORE_CTL_ENV, &sock_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit());
        if let Some(mode) = fault_mode {
            cmd.env(MOCK_CORE_FAULT_ENV, mode);
        } else {
            cmd.env_remove(MOCK_CORE_FAULT_ENV);
        }

        // Guard the spawned child immediately so ANY error, EOF, timeout, or panic unwind during
        // handshake kills and reaps it within a bounded grace period.
        let mut child = ChildGuard::new(
            cmd.spawn()
                .map_err(|e| (None, format!("spawn isolated MockCore child process: {e}")))?,
            Duration::from_millis(50),
        );
        let spawned_pid = child.pid();

        let deadline = std::time::Instant::now() + accept_timeout;
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Some(status) = child
                        .try_wait()
                        .map_err(|e| (spawned_pid, format!("poll isolated MockCore child: {e}")))?
                    {
                        return Err((
                            spawned_pid,
                            format!("isolated MockCore child exited early before connecting: {status}"),
                        ));
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err((
                            spawned_pid,
                            "timed out waiting for isolated MockCore child to connect".into(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    return Err((
                        spawned_pid,
                        format!("accept isolated MockCore control socket: {e}"),
                    ));
                }
            }
        };
        stream
            .set_nonblocking(false)
            .map_err(|e| (spawned_pid, format!("set blocking on control socket: {e}")))?;
        stream
            .set_read_timeout(Some(handshake_timeout))
            .map_err(|e| (spawned_pid, format!("set handshake read timeout: {e}")))?;
        stream
            .set_write_timeout(Some(handshake_timeout))
            .map_err(|e| (spawned_pid, format!("set handshake write timeout: {e}")))?;

        let writer = stream
            .try_clone()
            .map_err(|e| (spawned_pid, format!("clone control socket: {e}")))?;
        let mut reader = BufReader::new(stream);
        let mut ready_line = String::new();
        let n = reader
            .read_line(&mut ready_line)
            .map_err(|e| (spawned_pid, format!("read isolated MockCore ready banner: {e}")))?;
        if n == 0 {
            return Err((
                spawned_pid,
                "isolated MockCore closed control socket (EOF) before ready banner".into(),
            ));
        }
        let ready: Value = serde_json::from_str(ready_line.trim()).map_err(|e| {
            (
                spawned_pid,
                format!("invalid isolated MockCore ready banner {ready_line:?}: {e}"),
            )
        })?;
        let pid = ready["pid"]
            .as_u64()
            .ok_or_else(|| (spawned_pid, "isolated MockCore ready banner missing pid".into()))?
            as u32;
        if pid == std::process::id() {
            return Err((
                spawned_pid,
                "isolated MockCore must run in a distinct OS process".into(),
            ));
        }
        let url = ready["url"]
            .as_str()
            .ok_or_else(|| (spawned_pid, "isolated MockCore ready banner missing url".into()))?
            .to_owned();
        let fingerprint = ready["fingerprint"]
            .as_str()
            .ok_or_else(|| {
                (
                    spawned_pid,
                    "isolated MockCore ready banner missing fingerprint".into(),
                )
            })?
            .to_owned();

        // Handshake succeeded: switch to steady-state RPC timeouts and clean shutdown grace.
        reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(60)))
            .map_err(|e| (spawned_pid, format!("set RPC read timeout: {e}")))?;
        writer
            .set_write_timeout(Some(Duration::from_secs(60)))
            .map_err(|e| (spawned_pid, format!("set RPC write timeout: {e}")))?;
        child.set_grace(Duration::from_millis(500));

        Ok(Self {
            _dir: dir,
            ctl: Mutex::new(IsolatedCtl { writer, reader }),
            child,
            pid,
            url,
            fingerprint,
        })
    }

    fn rpc(&self, header: &Value, payloads: &[&[u8]]) -> Value {
        use std::io::{BufRead, Write};

        let mut ctl = self.ctl.lock().unwrap();
        let mut req = serde_json::to_vec(header).unwrap();
        req.push(b'\n');
        ctl.writer.write_all(&req).unwrap();
        for p in payloads {
            ctl.writer.write_all(p).unwrap();
        }
        ctl.writer.flush().unwrap();

        let mut line = String::new();
        let n = ctl.reader.read_line(&mut line).unwrap();
        assert!(n > 0, "isolated MockCore control socket closed unexpectedly");
        let resp: Value = serde_json::from_str(line.trim()).unwrap_or_else(|e| {
            panic!("invalid isolated MockCore response {line:?}: {e}")
        });
        assert_eq!(
            resp["ok"].as_bool(),
            Some(true),
            "isolated MockCore RPC failed: {resp}"
        );
        resp
    }

    fn put_object(&self, key: &str, bytes: &[u8]) {
        self.rpc(
            &json!({"op": "put_object", "key": key, "len": bytes.len()}),
            &[bytes],
        );
    }

    fn set_config(&self, cfg: &Value) -> String {
        let bytes = serde_json::to_vec(cfg).unwrap();
        let resp = self.rpc(
            &json!({"op": "set_config", "len": bytes.len()}),
            &[&bytes],
        );
        resp["object_id"].as_str().unwrap().to_owned()
    }

    fn stage_config(&self, object_id: &str, config_id: &str, manifest: &[u8], config_bytes: &[u8]) {
        self.rpc(
            &json!({
                "op": "stage_config",
                "object_id": object_id,
                "config_id": config_id,
                "manifest_len": manifest.len(),
                "config_len": config_bytes.len(),
            }),
            &[manifest, config_bytes],
        );
    }

    /// Triggers the staged config swap + WebSocket `changed` broadcast strictly inside the child
    /// `MockCore` process using only static/stack buffers inside `GLOBAL.without_tracking`, so
    /// activating `o2` performs zero heap allocations and zero deallocations in the measured Edge
    /// process.
    fn activate_staged(&self) {
        GLOBAL.without_tracking(|| {
            use std::io::{Read, Write};

            let mut ctl = self.ctl.lock().unwrap();
            assert!(
                ctl.reader.buffer().is_empty(),
                "isolated MockCore reader had unexpected buffered bytes"
            );
            ctl.writer
                .write_all(b"{\"op\":\"activate_staged\"}\n")
                .unwrap();
            ctl.writer.flush().unwrap();

            let mut reply = [0u8; 64];
            let mut len = 0usize;
            let raw_rx = ctl.reader.get_mut();
            loop {
                assert!(
                    len < reply.len(),
                    "isolated MockCore activate_staged reply exceeded stack buffer"
                );
                let mut b = [0u8; 1];
                raw_rx.read_exact(&mut b).unwrap();
                reply[len] = b[0];
                len += 1;
                if b[0] == b'\n' {
                    break;
                }
            }
            assert_eq!(
                &reply[..len],
                b"{\"ok\":true}\n",
                "isolated MockCore activate_staged failed: {:?}",
                String::from_utf8_lossy(&reply[..len])
            );
        });
    }

    fn remove_object(&self, key: &str) -> bool {
        let resp = self.rpc(&json!({"op": "remove_object", "key": key}), &[]);
        resp["removed"].as_bool().unwrap()
    }

    fn has_object(&self, key: &str) -> bool {
        let resp = self.rpc(&json!({"op": "has_object", "key": key}), &[]);
        resp["present"].as_bool().unwrap()
    }

    fn missing_objects(&self, keys: &BTreeSet<String>) -> Vec<String> {
        let list: Vec<&str> = keys.iter().map(String::as_str).collect();
        let resp = self.rpc(&json!({"op": "missing_objects", "keys": list}), &[]);
        resp["missing"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    }

    fn object_gets(&self) -> BTreeMap<String, u32> {
        let resp = self.rpc(&json!({"op": "object_gets"}), &[]);
        resp["gets"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_u64().unwrap() as u32))
            .collect()
    }

    fn clear_objects(&self) {
        self.rpc(&json!({"op": "clear"}), &[]);
    }
}

impl Drop for IsolatedMockCore {
    fn drop(&mut self) {
        use std::io::Write;

        if let Ok(mut ctl) = self.ctl.lock() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort child process shutdown on drop"
            )]
            {
                let _ = ctl.writer.write_all(b"{\"op\":\"shutdown\"}\n");
                let _ = ctl.writer.flush();
                let _ = ctl.writer.shutdown(std::net::Shutdown::Both);
            }
        }
        self.child.reap();
    }
}

fn write_edge_json_for_core(path: &std::path::Path, core: &IsolatedMockCore, extra: Value) {
    let mut v = json!({
        "updates_enabled": false,
        "core_url": core.url,
        "core_key": core.fingerprint,
    });
    if let (Some(m), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        for (k, x) in e {
            m.insert(k.clone(), x.clone());
        }
    }
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

fn publish_isolated(core: &IsolatedMockCore, head: &Head, store: &Store) -> String {
    let (bytes, id) = head.to_blob();
    core.put_object(&format!("bundles/{}/heads/{id}.json", head.bundle), &bytes);
    for (k, v) in store {
        core.put_object(&format!("blobs/{k}"), v);
    }
    id
}

/// Child-process helper launched by [`IsolatedMockCore::start`] via `current_exe()`.
///
/// No-op unless `PLAN153_MOCK_CORE_CTL_SOCK` is set so manual `--ignored` runs stay safe.
#[test]
#[ignore]
fn isolated_mock_core_child_process() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream;

    let Some(sock_path) = std::env::var_os(MOCK_CORE_CTL_ENV) else {
        return;
    };
    if let Ok(fault) = std::env::var(MOCK_CORE_FAULT_ENV) {
        match fault.as_str() {
            "hang_before_connect" => {
                std::thread::sleep(Duration::from_secs(30));
                return;
            }
            "eof_before_ready" => {
                let s = UnixStream::connect(&sock_path).unwrap();
                drop(s);
                // Linger so the parent must actively kill+reap rather than relying on fast exit.
                std::thread::sleep(Duration::from_secs(30));
                return;
            }
            "eof_and_exit" => {
                let s = UnixStream::connect(&sock_path).unwrap();
                drop(s);
                return;
            }
            "invalid_banner" => {
                let mut s = UnixStream::connect(&sock_path).unwrap();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test fault injection writes malformed banner"
                )]
                {
                    let _ = writeln!(s, "not-valid-json");
                    let _ = s.flush();
                }
                std::thread::sleep(Duration::from_secs(30));
                return;
            }
            "hang_before_ready" => {
                let _s = UnixStream::connect(&sock_path).unwrap();
                std::thread::sleep(Duration::from_secs(30));
                return;
            }
            other => panic!("unknown {MOCK_CORE_FAULT_ENV} mode: {other}"),
        }
    }
    let stream = UnixStream::connect(&sock_path).expect("connect to IsolatedMockCore parent");
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let core = rt.block_on(support::MockCore::start());

    let banner = serde_json::to_string(&json!({
        "pid": std::process::id(),
        "url": core.url(),
        "fingerprint": core.id.fingerprint,
    }))
    .unwrap();
    writeln!(writer, "{banner}").unwrap();
    writer.flush().unwrap();

    let mut staged: Option<(String, Vec<u8>, String)> = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = match reader.read_line(&mut line) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        let cmd: Value = serde_json::from_str(line.trim()).unwrap();
        let op = cmd["op"].as_str().unwrap();
        let reply = match op {
            "put_object" => {
                let key = cmd["key"].as_str().unwrap().to_owned();
                let len = cmd["len"].as_u64().unwrap() as usize;
                let mut bytes = vec![0u8; len];
                reader.read_exact(&mut bytes).unwrap();
                core.with(|s| {
                    s.objects.insert(key, bytes);
                });
                json!({"ok": true})
            }
            "set_config" => {
                let len = cmd["len"].as_u64().unwrap() as usize;
                let mut bytes = vec![0u8; len];
                reader.read_exact(&mut bytes).unwrap();
                let cfg: Value = serde_json::from_slice(&bytes).unwrap();
                let object_id = core.set_config(&cfg);
                json!({"ok": true, "object_id": object_id})
            }
            "stage_config" => {
                let object_id = cmd["object_id"].as_str().unwrap().to_owned();
                let config_id = cmd["config_id"].as_str().unwrap().to_owned();
                let manifest_len = cmd["manifest_len"].as_u64().unwrap() as usize;
                let config_len = cmd["config_len"].as_u64().unwrap() as usize;
                let mut manifest = vec![0u8; manifest_len];
                let mut config_bytes = vec![0u8; config_len];
                reader.read_exact(&mut manifest).unwrap();
                reader.read_exact(&mut config_bytes).unwrap();
                core.with(|s| {
                    s.by_id.insert(config_id.clone(), config_bytes);
                });
                staged = Some((object_id, manifest, config_id));
                json!({"ok": true})
            }
            "activate_staged" => {
                let (object_id, manifest, config_id) =
                    staged.take().expect("activate_staged without staged config");
                core.with(|s| {
                    s.config = Some(manifest);
                    s.config_id = Some(config_id);
                });
                core.changed(&object_id);
                json!({"ok": true})
            }
            "remove_object" => {
                let key = cmd["key"].as_str().unwrap();
                let removed = core.with(|s| s.objects.remove(key).is_some());
                json!({"ok": true, "removed": removed})
            }
            "has_object" => {
                let key = cmd["key"].as_str().unwrap();
                let present = core.with(|s| s.objects.contains_key(key));
                json!({"ok": true, "present": present})
            }
            "missing_objects" => {
                let keys = cmd["keys"].as_array().unwrap();
                let missing: Vec<String> = core.with(|s| {
                    keys.iter()
                        .filter_map(|v| v.as_str())
                        .filter(|k| !s.objects.contains_key(*k))
                        .map(str::to_owned)
                        .collect()
                });
                json!({"ok": true, "missing": missing})
            }
            "object_gets" => {
                let gets: BTreeMap<String, u32> = core.with(|s| {
                    s.object_gets
                        .iter()
                        .map(|(k, v)| (k.clone(), *v))
                        .collect()
                });
                json!({"ok": true, "gets": gets})
            }
            "clear" => {
                staged = None;
                core.with(|s| {
                    s.objects.clear();
                    s.by_id.clear();
                });
                json!({"ok": true})
            }
            "shutdown" => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort shutdown ack before child exit"
                )]
                {
                    let _ = writeln!(writer, "{{\"ok\":true}}");
                    let _ = writer.flush();
                }
                break;
            }
            other => panic!("unknown isolated MockCore op: {other}"),
        };
        let encoded = serde_json::to_string(&reply).unwrap();
        if writeln!(writer, "{encoded}").is_err() || writer.flush().is_err() {
            break;
        }
    }
    drop(core);
    rt.shutdown_timeout(Duration::from_secs(5));
}

/// Pre-split target config staged inside the out-of-process [`IsolatedMockCore`] before RSS/heap
/// baselines while `MockCore` still serves the previous config, so Edge cannot fetch `o2`
/// prematurely and activating `o2` allocates/frees zero bytes in the measured process.
struct PreparedActivation {
    object_id: String,
}

fn prepare_activation(core: &IsolatedMockCore, cfg: &Value) -> PreparedActivation {
    let (manifest, config_id, config_bytes) = support::split_config(cfg);
    let object_id = picket_api::ids::object_id(&manifest);
    core.stage_config(&object_id, &config_id, &manifest, &config_bytes);
    PreparedActivation { object_id }
}

impl PreparedActivation {
    fn publish_and_notify(&self, core: &IsolatedMockCore) {
        core.activate_staged();
    }
}

struct WitnessObserver {
    bundle: String,
    witness_labels: Vec<Vec<u8>>,
    active: AtomicBool,
    ignored_while_armed: AtomicUsize,
    rss: Arc<SharedRss>,
    capture: Mutex<CaptureState>,
    notify: Notify,
}

impl WitnessObserver {
    fn new(bundle: String, witness_labels: Vec<Vec<u8>>, rss: Arc<SharedRss>) -> Self {
        Self {
            bundle,
            witness_labels,
            active: AtomicBool::new(false),
            ignored_while_armed: AtomicUsize::new(0),
            rss,
            capture: Mutex::new(CaptureState {
                capturing: false,
                plan_observed: false,
                target_object: String::new(),
                attempt_id: None,
                stop_on_target_commit: true,
                last_ran_len: 0,
                final_observed: false,
                final_peak_heap: None,
                final_peak_rss_kib: None,
                final_rss_window_hwm_backed: false,
                final_rss_window_hwm_contributed: false,
                final_rss_reset_error: None,
                next_batch_start_heap: 0,
                next_batch_start_rss_kib: 0,
                last_plan: None,
                last_executed: None,
                snaps: Vec::new(),
            }),
            notify: Notify::new(),
        }
    }

    fn arm(&self, target_object: &str, stop_on_target_commit: bool, start_heap: isize, start_rss_kib: u64) {
        GLOBAL.without_tracking(|| {
            let mut g = self.capture.lock().unwrap();
            g.plan_observed = false;
            g.target_object = target_object.to_owned();
            g.attempt_id = None;
            g.stop_on_target_commit = stop_on_target_commit;
            g.last_ran_len = 0;
            g.final_observed = false;
            g.final_peak_heap = None;
            g.final_peak_rss_kib = None;
            g.final_rss_window_hwm_backed = false;
            g.final_rss_window_hwm_contributed = false;
            g.final_rss_reset_error = None;
            g.next_batch_start_heap = start_heap;
            g.next_batch_start_rss_kib = start_rss_kib;
            g.last_plan = None;
            g.last_executed = None;
            g.snaps.clear();
            g.capturing = true;
            self.ignored_while_armed.store(0, Ordering::Relaxed);
            self.active.store(true, Ordering::Release);
        });
    }

    fn ignored_while_armed(&self) -> usize {
        self.ignored_while_armed.load(Ordering::Relaxed)
    }

    fn final_observed(&self) -> bool {
        self.capture.lock().unwrap().final_observed
    }

    fn captured_len(&self) -> usize {
        self.capture.lock().unwrap().snaps.len()
    }

    fn captured_attempt_id(&self) -> Option<String> {
        self.capture.lock().unwrap().attempt_id.clone()
    }

    fn captured_executed_matches(&self, attempt_id: &str) -> bool {
        let g = self.capture.lock().unwrap();
        g.attempt_id.as_deref() == Some(attempt_id)
            && g.last_executed.as_ref().is_some_and(|ex| {
                ex.attempt_id.as_deref() == Some(attempt_id) && ex.ran.len() == g.snaps.len()
            })
    }

    fn stop_and_take(&self) -> ObservedCapture {
        GLOBAL.without_tracking(|| {
            self.active.store(false, Ordering::Release);
            let mut g = self.capture.lock().unwrap();
            g.capturing = false;
            ObservedCapture {
                attempt_id: g.attempt_id.take(),
                final_peak_heap: g.final_peak_heap,
                final_peak_rss_kib: g.final_peak_rss_kib,
                final_rss_window_hwm_backed: g.final_rss_window_hwm_backed,
                final_rss_window_hwm_contributed: g.final_rss_window_hwm_contributed,
                final_rss_reset_error: g.final_rss_reset_error.take(),
                last_plan: g.last_plan.take(),
                last_executed: g.last_executed.take(),
                snaps: std::mem::take(&mut g.snaps),
            }
        })
    }
}

impl std::fmt::Debug for WitnessObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WitnessObserver")
            .field("bundle", &self.bundle)
            .finish()
    }
}

impl PublicationObserver for WitnessObserver {
    fn planned(&self, object_id: &str, attempt_id: Option<&str>, plan: &ObjectPlan) -> bool {
        // Consume the runtime `ObjectPlan` inside `GLOBAL.without_tracking` and return `true` so
        // `BundleManager` skips the testkit-only `self.last_plan` clone on the tracked heap while
        // real product `plan_object` construction remains fully tracked.
        GLOBAL.without_tracking(|| {
            if !self.active.load(Ordering::Acquire) {
                return;
            }
            let mut g = self.capture.lock().unwrap();
            if !g.capturing || object_id != g.target_object {
                return;
            }
            if g.attempt_id.is_some() && attempt_id != g.attempt_id.as_deref() {
                // A retry attempt for the same target object has begun; freeze the first
                // attempt's captured plan, snapshots, and execution record without mixing attempts.
                g.capturing = false;
                self.active.store(false, Ordering::Release);
                return;
            }
            if g.attempt_id.is_none() {
                g.attempt_id = attempt_id.map(str::to_owned);
            }
            g.plan_observed = true;
            g.last_plan = Some((object_id.to_owned(), plan.clone()));
        });
        true
    }

    fn published(&self, edge: &Edge, state: &ActiveState) {
        // Keep ALL observer bookkeeping (ignored-refresh checks, `/proc/self/status` reads,
        // `executed.ran` clones, witness lookup scratch, and `cap.snaps` storage) strictly outside
        // `GLOBAL`'s measured allocations so neither activation-wide `global_peak_bytes` nor
        // per-batch `PeakAlloc` metrics are inflated by the observer itself. Concurrent Edge
        // worker threads remain tracked normally because `without_tracking` is per-thread.
        GLOBAL.without_tracking(|| {
            if !self.active.load(Ordering::Acquire) {
                return;
            }
            let mut cap = self.capture.lock().unwrap();
            if !cap.capturing {
                return;
            }
            // Wait for `planned()` on the newly armed attempt before reading `executed` so a
            // re-armed observer cannot bind to a retained `Executed` record from an earlier
            // attempt for the same target object.
            if !cap.plan_observed {
                self.ignored_while_armed.fetch_add(1, Ordering::Relaxed);
                return;
            }
            // Count ONLY publications of the armed target activation and its bound attempt_id:
            // background version refreshes and retries of a newer attempt_id are excluded.
            let Some((exec_attempt, ran_len)) = edge.bundles.executed_attempt_len(&cap.target_object)
            else {
                self.ignored_while_armed.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if cap.attempt_id.is_some() && exec_attempt != cap.attempt_id {
                if cap.last_ran_len == 0 {
                    // A background refresh fired between `planned()` and `self.executed` swap,
                    // observing a prior attempt's retained `Executed`; ignore and keep waiting.
                    self.ignored_while_armed.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                cap.capturing = false;
                self.active.store(false, Ordering::Release);
                return;
            }
            if cap.attempt_id.is_none() {
                cap.attempt_id = exec_attempt;
            }
            if ran_len <= cap.last_ran_len {
                self.ignored_while_armed.fetch_add(1, Ordering::Relaxed);
                return;
            }

            // Atomically close batch `k` and open batch `k + 1` at `heap.end_bytes` BEFORE any
            // observer work. `SharedRss::take_batch()` reads RSS/VmHWM without a redundant
            // intermediate `clear_refs`; non-final batches perform the single reset in
            // `reset_batch()` after observer work finishes.
            let heap = GLOBAL.take_batch_and_reset();
            let rss_snap = self.rss.take_batch();

            let pub_index = ran_len - 1;
            let total_accounted = edge.bundles.accounted(edge).0;
            let exec_snap = edge.bundles.executed();

            let batch_start_heap = cap.next_batch_start_heap;
            let batch_start_rss = cap.next_batch_start_rss_kib;
            if let Some(b) = state.bundles.bundles.get(self.bundle.as_str()) {
                let step_names = exec_snap
                    .ran
                    .get(pub_index)
                    .cloned()
                    .unwrap_or_default();
                let trans = match b.versions() {
                    BundleVersion::Parts(p) => p.transition.len(),
                    BundleVersion::Plain(_) => 0,
                };
                let labels: Vec<&[u8]> = self.witness_labels.iter().map(Vec::as_slice).collect();
                let ctx = picket_rules::QueryCtx {
                    qtype: 1,
                    ..Default::default()
                };
                let out = if state.bundles.pages.is_some() {
                    let reader = ReadOnlyPages(&edge.bundles.pages);
                    b.lookup_labels_full(&labels, &ctx, &reader)
                } else {
                    b.lookup_labels(&labels, &ctx)
                };
                let witness_blocked = witness_lookup_outcome(&out);
                cap.snaps.push(PubSnapshot {
                    pub_index,
                    step_names,
                    total_accounted_bytes: total_accounted,
                    target_bundle_memory_usage: b.memory_usage(),
                    layer_bytes: b.layer_bytes(),
                    transition_heads: trans,
                    witness_blocked,
                    batch_start_heap_bytes: batch_start_heap,
                    pub_heap_bytes: heap.end_bytes,
                    batch_min_heap_bytes: heap.min_bytes,
                    batch_peak_heap_bytes: heap.peak_bytes,
                    batch_max_rise_heap_bytes: heap.max_rise_bytes,
                    batch_start_rss_kib: batch_start_rss,
                    pub_rss_kib: rss_snap.end_rss_kib,
                    batch_min_rss_kib: rss_snap.sampled_min_rss_kib,
                    batch_peak_rss_kib: rss_snap.peak_rss_kib,
                    batch_max_rise_rss_observed_kib: rss_snap.max_rise_rss_observed_kib,
                    batch_rss_hwm_backed: rss_snap.batch_hwm_backed,
                });
            }
            cap.last_executed = Some(exec_snap);
            cap.last_ran_len = ran_len;

            let is_final = cap.stop_on_target_commit
                && state.object_id.as_deref() == Some(cap.target_object.as_str());
            if is_final {
                cap.final_peak_heap = Some(heap.global_peak_bytes);
                cap.final_peak_rss_kib = Some(rss_snap.global_peak_rss_kib);
                cap.final_rss_window_hwm_backed = rss_snap.window_hwm_backed;
                cap.final_rss_window_hwm_contributed = rss_snap.window_hwm_contributed;
                cap.final_rss_reset_error = rss_snap.reset_error.clone();
                cap.final_observed = true;
                cap.capturing = false;
                self.active.store(false, Ordering::Release);
            } else {
                drop(rss_snap);
                cap.next_batch_start_rss_kib = self.rss.reset_batch();
                cap.next_batch_start_heap = heap.end_bytes;
            }
            drop(cap);
            self.notify.notify_waiters();
        });
    }
}

/// Returns true when the test binary was invoked directly for exactly this single test
/// (matching the `--exact` filter path used by `run_campaign.sh` and `run_unifi_arm.sh`).
fn is_exact_single_test_invocation(test_name: &str) -> bool {
    let args: Vec<String> = std::env::args().collect();
    let mut has_exact = false;
    let mut filters: Vec<&str> = Vec::new();
    let mut skip_next = false;
    for arg in args.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--exact" {
            has_exact = true;
        } else if matches!(
            arg.as_str(),
            "--test-threads"
                | "--skip"
                | "--format"
                | "--color"
                | "--logfile"
                | "--report-time"
                | "--shuffle-seed"
        ) {
            skip_next = true;
        } else if !arg.starts_with('-') {
            filters.push(arg.as_str());
        }
    }
    has_exact && filters.len() == 1 && filters[0] == test_name
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_layers_batches_and_reserve() {
    if !is_exact_single_test_invocation("verify_layers_batches_and_reserve")
        && run_in_isolated_single_test_process(
            "verify_layers_batches_and_reserve",
            Duration::from_secs(600),
        )
    {
        return;
    }
    let _campaign_guard = heap_campaign_lock().lock().await;
    let dir = feeds_dir();
    let psl = PublicSuffixList::parse(&std::fs::read_to_string(psl_path()).unwrap());

    let layer_parent = (0..1000u32)
        .map(|i| format!("layerparent{i}.plan153.example"))
        .find(|d| {
            let rev: String = d.split('.').rev().collect::<Vec<_>>().join(".");
            picket_bundle::hash::KeyHash::of(153, rev.as_bytes()).low64() % 2 == 1
        })
        .unwrap();
    let layer_witness = format!("shop.{layer_parent}");
    let witness_labels: Vec<Vec<u8>> = layer_witness
        .split('.')
        .map(|s| s.as_bytes().to_vec())
        .collect();

    let load_feed = |label: &str, with_pair: bool| {
        let mut lines: Vec<String> = std::fs::read_to_string(dir.join(format!("{label}.txt")))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        lines.extend(
            [
                "|exact.plan153.example|",
                "||rich.plan153.example^$dnstype=A",
                "@@||exception.plan153.example^",
            ]
            .map(String::from),
        );
        if with_pair {
            lines.push(format!("||{layer_parent}^"));
            lines.push(format!("@@||{layer_witness}^"));
        }
        lines
    };

    let old_lay = load_feed("old", true);
    let new_lay = load_feed("new", false);
    let adguard: Vec<String> = std::fs::read_to_string(dir.join("adguard_filter.txt"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let mut adguard_v2 = adguard.clone();
    adguard_v2.push("@@||extra-allow-v2.plan153.example^".to_owned());
    adguard_v2.push("||extra-block-v2.plan153.example^".to_owned());
    for k in 0..400u32 {
        adguard_v2.push(format!("||adg-delta-churn-{k:04}.plan153.example^"));
    }

    let tiering = |k: &str, _: Flags| {
        if picket_bundle::hash::KeyHash::of(153, k.as_bytes()).low64() % 2 == 1 {
            picket_rules::compile::Part::Cold
        } else {
            picket_rules::compile::Part::Hot
        }
    };
    let part = Some(&tiering as PartOf<'_>);

    let refs_ol: Vec<&str> = old_lay.iter().map(String::as_str).collect();
    let refs_nl: Vec<&str> = new_lay.iter().map(String::as_str).collect();
    let b1_hg = build_sharded("b", &refs_ol, part, 16_384);
    let (h2_hg_delta, blobs2_hg_delta, _, _) = incremental(
        &b1_hg.head,
        &b1_hg.blobs,
        &b1_hg.hot_keys,
        &b1_hg.cold_keys,
        &refs_nl,
        part,
        1,
    );
    let mut b2_hg_base = build_sharded("b", &refs_nl, part, 16_384);
    picket_bundle::alloc::rehint(&mut b2_hg_base.head, &|id| b2_hg_base.blobs.get(id).cloned()).unwrap();

    let b1_adg = build_with_psl("b", &adguard, Some(&psl), None, 16_384);
    let refs_adg2: Vec<&str> = adguard_v2.iter().map(String::as_str).collect();
    let (h2_adg_delta, blobs2_adg_delta, _, _) = incremental(
        &b1_adg.head,
        &b1_adg.blobs,
        &b1_adg.hot_keys,
        &b1_adg.cold_keys,
        &refs_adg2,
        None,
        1,
    );
    let mut b2_adg_base = build_with_psl("b", &adguard_v2, Some(&psl), None, 16_384);
    picket_bundle::alloc::rehint(&mut b2_adg_base.head, &|id| b2_adg_base.blobs.get(id).cloned()).unwrap();

    let mut big_pool: CompanionPool = Vec::new();
    let mut report_rows = Vec::new();
    for (case_name, b1, h2, blobs2, fixed_budget, check_witness_layer, want_joining) in [
        ("hagezi_delta_layered_tight", &b1_hg, &h2_hg_delta, &blobs2_hg_delta, None, true, true),
        ("hagezi_delta_layered_128mib", &b1_hg, &h2_hg_delta, &blobs2_hg_delta, Some(128), true, true),
        ("hagezi_delta_layered_384mib", &b1_hg, &h2_hg_delta, &blobs2_hg_delta, Some(384), true, true),
        ("hagezi_base_layered_tight", &b1_hg, &b2_hg_base.head, &b2_hg_base.blobs, None, true, true),
        ("adguard_delta_tight", &b1_adg, &h2_adg_delta, &blobs2_adg_delta, None, false, false),
        ("adguard_base_tight", &b1_adg, &b2_adg_base.head, &b2_adg_base.blobs, None, false, true),
    ] {
        let (tight_mib, comps, _preplan) = tune_tight_scenario(
            case_name,
            b1,
            h2,
            &mut big_pool,
            fixed_budget,
            true,
            want_joining,
        );

        let up = FakeUpstream::plain(|m, _| {
            Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
        })
        .await;
        let core = IsolatedMockCore::start();
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("edge.json");
        let data = tmp.path().join("data");
        let run = tmp.path().join("run");
        write_edge_json_for_core(&config, &core, json!({}));

        let id1 = publish_isolated(&core, &b1.head, &b1.blobs);
        let id2 = publish_isolated(&core, h2, blobs2);
        let mut comp_ids: Vec<(String, String, Head)> = Vec::new();
        for (cname, cb) in &comps {
            let cid = publish_isolated(&core, &cb.head, &cb.blobs);
            comp_ids.push((cname.clone(), cid, cb.head.clone()));
        }
        let make_cfg = |head_id: &str| {
            let mut bundles = serde_json::Map::new();
            bundles.insert("b".into(), json!(head_id));
            let mut block_list = vec![json!("b")];
            for (cname, cid, _) in &comp_ids {
                bundles.insert(cname.clone(), json!(cid));
                block_list.push(json!(cname));
            }
            json!({
                "edge": {"id": "e-01", "name": "verify", "platform": "debian"},
                "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
                "default_profile": "default",
                "profiles": {"default": {"upstream_group": "g", "block": block_list, "block_response": {"type": "nxdomain", "ttl": 10}}},
                "upstreams": {"up1": plain_upstream(&up, "udp")},
                "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                "bundles": Value::Object(bundles),
                "logging": {"spool_after_s": 1},
                "memory": {"bundle_budget_mib": tight_mib, "overlay_budget_mib": 16}
            })
        };

        let rss = Arc::new(SharedRss::new());
        let observer = Arc::new(WitnessObserver::new(
            "b".into(),
            witness_labels.clone(),
            Arc::clone(&rss),
        ));

        let mut t = Tuning {
            platform: Some(picket_edge::paths::HostPlatform::Debian),
            clock: Some(picket_edge::clock::Clock::fixed(true)),
            update_result: Some(data.join("no-update-result.json")),
            service: Some(false),
            firmware_file: data.join("no-such-version-file"),
            ..Default::default()
        };
        t.bundles.step_by_step = false;
        t.bundles.observe = Some(Arc::clone(&observer) as Arc<dyn PublicationObserver>);
        t.firewall.socket = run.join("no-helper.sock");

        let o1 = core.set_config(&make_cfg(&id1));
        let running = service::start(
            Options {
                config: Some(config),
                data_dir: Some(data),
                runtime_dir: run,
            },
            t,
            |_| {},
        )
        .await
        .unwrap();

        // Wait until `o1`'s entire activation future has returned `Activation::Active` (after
        // `sync_cold`, `persist`, `bypass.recheck_all`, `wait_all_freed`, `prune_heads`, and `gc`)
        // so trailing `o1` cleanup allocations cannot leak into `o2`'s RSS or heap window.
        assert!(
            support::wait_until(T, || activation_fully_applied(&running.edge, &o1)).await,
            "{case_name}: v1 did not finish full activation; conv={:?}",
            running.edge.convergence.load()
        );

        let active_before = running.edge.active();
        let start_total_accounted = running.edge.bundles.accounted(&running.edge).0;
        let start_accounted = active_before
            .bundles
            .bundles
            .get("b")
            .unwrap()
            .memory_usage();
        drop(active_before);

        // Stage `o2` inside the out-of-process `IsolatedMockCore` before baselines while
        // `MockCore` still serves `o1`, and start/synchronize `RssSampler` strictly BEFORE BOTH
        // `rss.start_window()` and `GLOBAL.start_window()` so neither sampler startup nor mock
        // config staging can perturb exact baselines.
        let prepared = prepare_activation(&core, &make_cfg(&id2));
        let o2 = prepared.object_id.clone();
        let sampler = RssSampler::start(Arc::clone(&rss));
        let start_rss = rss.start_window();
        let start_heap = GLOBAL.start_window();
        observer.arm(&o2, true, start_heap, start_rss);
        prepared.publish_and_notify(&core);

        assert!(
            support::wait_until(T, || {
                let a = running.edge.active();
                a.object_id.as_deref() == Some(o2.as_str())
                    && a.versions
                        .as_deref()
                        .is_some_and(|v| v.not_loaded.is_empty())
                    && observer.final_observed()
            })
            .await,
            "{case_name}: v2 did not converge or final publication callback did not complete; conv={:?}",
            running.edge.convergence.load()
        );

        sampler.finish();
        let obs_capture = observer.stop_and_take();
        drop(prepared);
        let final_peak_heap = obs_capture.final_peak_heap;
        let final_peak_rss = obs_capture.final_peak_rss_kib;
        let final_rss_window_hwm_backed = obs_capture.final_rss_window_hwm_backed;
        let final_rss_window_hwm_contributed = obs_capture.final_rss_window_hwm_contributed;
        let final_rss_reset_error = obs_capture.final_rss_reset_error.clone();
        let captured = &obs_capture.snaps;
        let peak_heap = final_peak_heap
            .unwrap_or_else(|| panic!("{case_name}: final callback did not record peak_heap"));
        let peak_rss = final_peak_rss
            .unwrap_or_else(|| panic!("{case_name}: final callback did not record peak_rss"));

        // Use the runtime's own `ObjectPlan` captured via `WitnessObserver::planned` inside
        // `GLOBAL.without_tracking` (proving testkit `BundleManager::last_plan` stayed `None` and
        // never cloned on the tracked heap).
        assert!(
            running.edge.bundles.last_plan().is_none(),
            "{case_name}: testkit BundleManager::last_plan must be skipped when WitnessObserver::planned consumes it"
        );
        let (plan_object_id, planned) = obs_capture
            .last_plan
            .as_ref()
            .unwrap_or_else(|| panic!("{case_name}: observer did not capture runtime ObjectPlan"));
        assert_eq!(
            plan_object_id, &o2,
            "{case_name}: runtime last_plan object mismatch"
        );
        let max_planned_batch_delta = planned
            .batches
            .iter()
            .map(|b| b.peak.saturating_sub(b.start))
            .max()
            .unwrap_or(0);
        let max_planned_batch_peak = planned
            .batches
            .iter()
            .map(|b| b.peak)
            .max()
            .unwrap_or(0);
        let plan_peak_above_activation_start =
            max_planned_batch_peak.saturating_sub(planned.start);
        let max_planned_revert_peak = planned
            .batches
            .iter()
            .filter_map(|b| b.revert_peak)
            .filter(|&p| p < u64::MAX)
            .max();

        let executed = running.edge.bundles.executed();
        assert_eq!(executed.object, o2, "{case_name}: executed object mismatch");
        assert_eq!(
            executed.ran, executed.approved,
            "{case_name}: executed batches diverged from approved plan"
        );
        assert!(
            executed.divergences.is_empty(),
            "{case_name}: unexpected divergences: {:?}",
            executed.divergences
        );

        assert_eq!(
            captured.len(),
            planned.batches.len(),
            "{case_name}: observer publications ({}) != planned batches ({})",
            captured.len(),
            planned.batches.len()
        );

        let max_layer_bytes = captured.iter().map(|s| s.layer_bytes).max().unwrap_or(0);
        let max_transition_heads = captured.iter().map(|s| s.transition_heads).max().unwrap_or(0);
        let max_obs_bundle_mem = captured
            .iter()
            .map(|s| s.target_bundle_memory_usage)
            .max()
            .unwrap_or(0);
        let any_witness_blocked = captured.iter().any(|s| s.witness_blocked == Some(true));
        let any_witness_incomplete = captured.iter().any(|s| s.witness_blocked.is_none());

        assert!(
            matches!(planned.modes.get("b"), Some(PlanMode::Layer(_))),
            "{case_name}: expected Mode::Layer, got {:?}",
            planned.modes.get("b")
        );
        assert!(
            max_layer_bytes > 0 && max_transition_heads >= 2,
            "{case_name}: expected real intermediate layer publication! outcome={} batches={} max_layer={} trans={}",
            executed.outcome,
            executed.ran.len(),
            max_layer_bytes,
            max_transition_heads
        );
        if check_witness_layer {
            assert!(
                !any_witness_incomplete,
                "{case_name}: incomplete cold witness check (ColdCheck::Unchecked/Needed) cannot pass no-false-block gate!"
            );
            assert!(
                !any_witness_blocked,
                "{case_name}: FALSE BLOCK of witness during intermediate layered publication!"
            );
        }

        // Build aligned per-batch boundary table matching `planned.batches[i]` with `captured[i]`.
        let mut per_batch_json = Vec::new();
        let mut max_joining_heap_excess_from_min: Option<i64> = None;
        let mut max_joining_rss_excess_from_boundary: Option<i64> = None;
        let mut max_joining_rss_excess_from_min_obs: Option<i64> = None;
        let mut all_joining_rss_hwm_backed = true;
        let mut max_all_batch_heap_excess_from_min = i64::MIN;
        let mut max_all_batch_rss_excess_from_boundary = i64::MIN;
        let mut max_all_batch_rss_excess_from_min_obs = i64::MIN;

        for (i, (b, obs)) in planned.batches.iter().zip(captured.iter()).enumerate() {
            assert_eq!(
                obs.pub_index, i,
                "{case_name}: batch publication index mismatch at {i}"
            );
            let plan_batch_delta = b.peak.saturating_sub(b.start);
            let plan_peak_above_act_start = b.peak.saturating_sub(planned.start);
            let is_joining = b.steps.len() >= 2;
            let heap_delta_from_boundary =
                (obs.batch_peak_heap_bytes - obs.batch_start_heap_bytes).max(0) as u64;
            let heap_delta_from_min = obs.batch_max_rise_heap_bytes.max(0) as u64;
            let rss_delta_from_boundary =
                obs.batch_peak_rss_kib.saturating_sub(obs.batch_start_rss_kib) * 1024;
            let rss_delta_from_min_obs = obs.batch_max_rise_rss_observed_kib * 1024;
            let heap_excess_from_min = heap_delta_from_min as i64 - plan_batch_delta as i64;
            let heap_excess_from_boundary = heap_delta_from_boundary as i64 - plan_batch_delta as i64;
            let rss_excess_from_min_obs = rss_delta_from_min_obs as i64 - plan_batch_delta as i64;
            let rss_excess_from_boundary = rss_delta_from_boundary as i64 - plan_batch_delta as i64;

            max_all_batch_heap_excess_from_min =
                max_all_batch_heap_excess_from_min.max(heap_excess_from_min);
            max_all_batch_rss_excess_from_boundary =
                max_all_batch_rss_excess_from_boundary.max(rss_excess_from_boundary);
            max_all_batch_rss_excess_from_min_obs =
                max_all_batch_rss_excess_from_min_obs.max(rss_excess_from_min_obs);
            if is_joining {
                all_joining_rss_hwm_backed &= obs.batch_rss_hwm_backed;
                max_joining_heap_excess_from_min = Some(
                    max_joining_heap_excess_from_min
                        .map_or(heap_excess_from_min, |v| v.max(heap_excess_from_min)),
                );
                max_joining_rss_excess_from_boundary = Some(
                    max_joining_rss_excess_from_boundary
                        .map_or(rss_excess_from_boundary, |v| v.max(rss_excess_from_boundary)),
                );
                max_joining_rss_excess_from_min_obs = Some(
                    max_joining_rss_excess_from_min_obs
                        .map_or(rss_excess_from_min_obs, |v| v.max(rss_excess_from_min_obs)),
                );
            }

            per_batch_json.push(json!({
                "batch_index": i,
                "steps": b.steps.len(),
                "is_joining_batch": is_joining,
                "step_names": obs.step_names,
                "planned_start": b.start,
                "planned_peak": b.peak,
                "planned_end": b.end,
                "planned_batch_delta": plan_batch_delta,
                "planned_peak_above_activation_start": plan_peak_above_act_start,
                "planned_revert_peak": b.revert_peak,
                "obs_total_accounted_bytes": obs.total_accounted_bytes,
                "obs_total_accounted_minus_planned_end": obs.total_accounted_bytes as i64 - b.end as i64,
                "obs_target_bundle_bytes": obs.target_bundle_memory_usage,
                "obs_layer_bytes": obs.layer_bytes,
                "obs_transition_heads": obs.transition_heads,
                "witness_blocked": obs.witness_blocked,
                "boundary_start_heap_bytes": obs.batch_start_heap_bytes,
                "batch_min_heap_bytes": obs.batch_min_heap_bytes,
                "batch_peak_heap_bytes": obs.batch_peak_heap_bytes,
                "pub_end_heap_bytes": obs.pub_heap_bytes,
                "batch_heap_delta_from_boundary_bytes": heap_delta_from_boundary,
                "batch_heap_delta_from_min_bytes": heap_delta_from_min,
                "batch_heap_excess_vs_planned_delta_from_boundary_bytes": heap_excess_from_boundary,
                "batch_heap_excess_vs_planned_delta_from_min_bytes": heap_excess_from_min,
                "boundary_start_rss_kib": obs.batch_start_rss_kib,
                "batch_min_rss_sampled_kib": obs.batch_min_rss_kib,
                "batch_peak_rss_kib": obs.batch_peak_rss_kib,
                "pub_end_rss_kib": obs.pub_rss_kib,
                "batch_rss_vm_hwm_backed": obs.batch_rss_hwm_backed,
                "batch_rss_from_boundary_measurement_kind": if obs.batch_rss_hwm_backed {
                    "proc_status_vm_hwm_and_500us_observed"
                } else {
                    "proc_status_500us_sampled_observed"
                },
                "batch_rss_from_min_measurement_kind": if obs.batch_rss_hwm_backed {
                    "proc_status_vm_hwm_and_500us_observed"
                } else {
                    "proc_status_500us_sampled_observed"
                },
                "batch_rss_delta_from_boundary_bytes": rss_delta_from_boundary,
                "batch_rss_delta_from_min_observed_bytes": rss_delta_from_min_obs,
                "batch_rss_excess_vs_planned_delta_from_boundary_bytes": rss_excess_from_boundary,
                "batch_rss_excess_vs_planned_delta_from_min_observed_bytes": rss_excess_from_min_obs,
                "batch_rss_from_boundary_observed_relation_to_reserve": rss_observed_relation(
                    rss_excess_from_boundary,
                    planned.reserve,
                ),
                "batch_rss_from_min_observed_relation_to_reserve": rss_observed_relation(
                    rss_excess_from_min_obs,
                    planned.reserve,
                ),
                "reserve_covers_batch_heap_excess_from_min": exact_live_heap_reserve_verdict(
                    heap_excess_from_min,
                    planned.reserve,
                ),
                // Sampled `/proc/self/status` RSS deltas can both overstate and understate true
                // activation growth: emit no definitive RSS coverage verdict (`null`).
                "reserve_covers_batch_rss_excess_from_boundary": sampled_rss_reserve_verdict(
                    rss_excess_from_boundary,
                    planned.reserve,
                ),
                "reserve_covers_batch_rss_excess_from_min": sampled_rss_reserve_verdict(
                    rss_excess_from_min_obs,
                    planned.reserve,
                ),
            }));
        }

        let batch_step_counts: Vec<usize> = executed.ran.iter().map(Vec::len).collect();
        let has_joining_batch = batch_step_counts.iter().any(|&c| c > 1);
        let reserve_bytes = (u64::from(tight_mib) * MIB) * 2 / 100;
        let end_state = running.edge.active();
        let end_total_accounted = running.edge.bundles.accounted(&running.edge).0;
        let end_accounted = end_state.bundles.bundles.get("b").unwrap().memory_usage();
        drop(end_state);

        let delta_live_heap = (peak_heap - start_heap).max(0) as u64;
        let delta_rss_bytes = peak_rss.saturating_sub(start_rss) * 1024;
        // Aligned whole-activation comparison: both RSS/heap growth and planner peak start from
        // activation start (`planned.start`).
        let excess_live_heap_vs_activation_plan =
            delta_live_heap as i64 - plan_peak_above_activation_start as i64;
        let excess_rss_vs_activation_plan =
            delta_rss_bytes as i64 - plan_peak_above_activation_start as i64;
        // Sampled `/proc/self/status` RSS deltas have unquantified endpoint error (can both
        // overstate and understate true activation growth): emit no definitive coverage verdict.
        let reserve_covers_activation_rss =
            sampled_rss_reserve_verdict(excess_rss_vs_activation_plan, planned.reserve);

        report_rows.push(json!({
            "case": case_name,
            "plan_source": "runtime_plan_object",
            "heap_measurement": "linearizable_allocator_exact_rust_live_bytes",
            "rss_vm_hwm_window_backed": final_rss_window_hwm_backed,
            "rss_vm_hwm_reset_error": final_rss_reset_error,
            "activation_rss_measurement_kind": if final_rss_window_hwm_backed {
                "proc_status_vm_hwm_and_500us_observed"
            } else if final_rss_window_hwm_contributed {
                "proc_status_partial_vm_hwm_and_500us_observed"
            } else {
                "proc_status_500us_sampled_observed"
            },
            "activation_rss_observed_relation_to_reserve": rss_observed_relation(
                excess_rss_vs_activation_plan,
                planned.reserve,
            ),
            "activation_rss_verdict_note": "unbounded_proc_rss_endpoint_error_no_definitive_verdict",
            "budget_mib": tight_mib,
            "plan_all_at_once": planned.all_at_once,
            "plan_start_bytes": planned.start,
            "plan_steady_bytes": planned.steady,
            "plan_reserve_bytes": planned.reserve,
            "batch_reserve_bytes": reserve_bytes,
            "max_planned_batch_delta_bytes": max_planned_batch_delta,
            "max_planned_batch_peak_bytes": max_planned_batch_peak,
            "plan_peak_above_activation_start_bytes": plan_peak_above_activation_start,
            "max_planned_revert_peak_bytes": max_planned_revert_peak,
            "executed_outcome": executed.outcome,
            "executed_modes": executed.modes,
            "batches_count": executed.ran.len(),
            "batch_step_counts": batch_step_counts,
            "has_multi_step_joining_batch": has_joining_batch,
            "divergences": executed.divergences,
            "publications_observed": captured.len(),
            "max_layer_bytes_observed": max_layer_bytes,
            "max_transition_heads_observed": max_transition_heads,
            "witness_false_blocked_any_pub": any_witness_blocked,
            "start_total_accounted_bytes": start_total_accounted,
            "end_total_accounted_bytes": end_total_accounted,
            "start_target_accounted_bytes": start_accounted,
            "max_published_target_accounted_bytes": max_obs_bundle_mem,
            "end_target_accounted_bytes": end_accounted,
            "start_live_heap_bytes": start_heap,
            "peak_live_heap_bytes": peak_heap,
            "delta_live_heap_bytes": delta_live_heap,
            "excess_live_heap_vs_activation_plan_peak_bytes": excess_live_heap_vs_activation_plan,
            "reserve_covers_activation_live_heap_excess": exact_live_heap_reserve_verdict(
                excess_live_heap_vs_activation_plan,
                planned.reserve,
            ),
            "start_rss_kib": start_rss,
            "peak_rss_kib": peak_rss,
            "delta_rss_bytes": delta_rss_bytes,
            "excess_rss_vs_activation_plan_peak_bytes": excess_rss_vs_activation_plan,
            "reserve_covers_activation_rss_excess": reserve_covers_activation_rss,
            "max_all_batch_heap_excess_from_min_bytes": max_all_batch_heap_excess_from_min,
            "max_all_batch_rss_excess_from_boundary_bytes": max_all_batch_rss_excess_from_boundary,
            "max_all_batch_rss_excess_from_min_observed_bytes": max_all_batch_rss_excess_from_min_obs,
            "max_joining_batch_heap_excess_from_min_bytes": max_joining_heap_excess_from_min,
            "max_joining_batch_rss_excess_from_boundary_bytes": max_joining_rss_excess_from_boundary,
            "max_joining_batch_rss_excess_from_min_observed_bytes": max_joining_rss_excess_from_min_obs,
            "joining_batches_all_rss_hwm_backed": has_joining_batch && all_joining_rss_hwm_backed,
            "reserve_covers_joining_batch_heap_excess": max_joining_heap_excess_from_min
                .map(|v| exact_live_heap_reserve_verdict(v, planned.reserve)),
            "joining_batch_rss_from_boundary_observed_relation_to_reserve": max_joining_rss_excess_from_boundary
                .map(|v| rss_observed_relation(v, planned.reserve)),
            "joining_batch_rss_from_min_observed_relation_to_reserve": max_joining_rss_excess_from_min_obs
                .map(|v| rss_observed_relation(v, planned.reserve)),
            // Sampled `/proc/self/status` RSS deltas emit no definitive coverage verdict (`null`).
            "reserve_covers_joining_batch_rss_excess_from_boundary": max_joining_rss_excess_from_boundary
                .and_then(|v| sampled_rss_reserve_verdict(v, planned.reserve)),
            "reserve_covers_joining_batch_rss_excess_from_min": max_joining_rss_excess_from_min_obs
                .and_then(|v| sampled_rss_reserve_verdict(v, planned.reserve)),
            "per_batch_observations": per_batch_json,
        }));

        running.shutdown().await;
        core.clear_objects();
    }

    println!(
        "HEAP_VERIFY_SUMMARY {}",
        json!({
            "measurement": "layer_batch_reserve_verification",
            "machine": machine_meta(),
            "cases": report_rows,
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_revert_publications() {
    if !is_exact_single_test_invocation("verify_revert_publications")
        && run_in_isolated_single_test_process(
            "verify_revert_publications",
            Duration::from_secs(600),
        )
    {
        return;
    }
    let _campaign_guard = heap_campaign_lock().lock().await;
    let dir = feeds_dir();
    let psl = PublicSuffixList::parse(&std::fs::read_to_string(psl_path()).unwrap());

    let adguard: Vec<String> = std::fs::read_to_string(dir.join("adguard_filter.txt"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let hagezi_old: Vec<String> = std::fs::read_to_string(dir.join("old.txt"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let hagezi_new: Vec<String> = std::fs::read_to_string(dir.join("new.txt"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let adguard_exc: Vec<String> = adguard
        .iter()
        .filter(|l| l.starts_with("@@"))
        .cloned()
        .collect();

    let mut hg_adg_v1 = hagezi_old.clone();
    hg_adg_v1.extend(adguard_exc.iter().cloned());
    hg_adg_v1.push("||revert-witness-old.plan153.example^".to_owned());

    let mut hg_adg_v2 = hagezi_new.clone();
    hg_adg_v2.extend(adguard_exc.iter().cloned());
    hg_adg_v2.push("@@||extra-allow-v2.plan153.example^".to_owned());
    hg_adg_v2.push("||revert-witness-new.plan153.example^".to_owned());

    let mut adg_v1 = adguard.clone();
    adg_v1.push("||revert-witness-old.plan153.example^".to_owned());
    let mut adg_v2 = adguard.clone();
    adg_v2.push("@@||extra-allow-v2.plan153.example^".to_owned());
    adg_v2.push("||revert-witness-new.plan153.example^".to_owned());
    for k in 0..400u32 {
        adg_v2.push(format!("||adg-delta-churn-{k:04}.plan153.example^"));
    }

    let tiering = |k: &str, _: Flags| {
        if picket_bundle::hash::KeyHash::of(153, k.as_bytes()).low64() % 2 == 1 {
            picket_rules::compile::Part::Cold
        } else {
            picket_rules::compile::Part::Hot
        }
    };
    let part = Some(&tiering as PartOf<'_>);

    let mut big_pool: CompanionPool = Vec::new();
    let mut rows = Vec::new();
    for (bundle_label, v1_lines, v2_lines, use_cold) in [
        ("adguard_dns_filter", &adg_v1, &adg_v2, false),
        ("hagezi_plus_adguard_exc", &hg_adg_v1, &hg_adg_v2, true),
    ] {
        let p_opt = if use_cold { part } else { None };
        let b1 = build_with_psl("b", v1_lines, Some(&psl), p_opt, 16_384);
        let mut b2_base = build_with_psl("b", v2_lines, Some(&psl), p_opt, 16_384);
        picket_bundle::alloc::rehint(&mut b2_base.head, &|id| b2_base.blobs.get(id).cloned()).unwrap();
        let refs_v2: Vec<&str> = v2_lines.iter().map(String::as_str).collect();
        let (h2_delta, blobs2_delta, _, _) = incremental(
            &b1.head,
            &b1.blobs,
            &b1.hot_keys,
            &b1.cold_keys,
            &refs_v2,
            p_opt,
            1,
        );

        for (mode_label, target_head, target_blobs, want_join) in [
            ("delta_update", &h2_delta, &blobs2_delta, false),
            ("base_replacement", &b2_base.head, &b2_base.blobs, true),
        ] {
            for fixed_budget in [None, Some(384u32)] {
                let b_tag = fixed_budget.map_or_else(|| "tight".into(), |m| format!("{m}mib"));
                let label = format!("{bundle_label}_{mode_label}_{b_tag}");
                let (budget_mib, comps, plan) = tune_tight_scenario(
                    &label,
                    &b1,
                    target_head,
                    &mut big_pool,
                    fixed_budget,
                    use_cold,
                    want_join,
                );
                let (tuned_fail_batch_idx, fail_shard_num, fail_blob) =
                    pick_revert_fail_blob(&label, &plan, &b1.blobs, target_head);

                let up = FakeUpstream::plain(|m, _| {
                    Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
                })
                .await;
                let core = IsolatedMockCore::start();
                let tmp = tempfile::tempdir().unwrap();
                let config = tmp.path().join("edge.json");
                let data = tmp.path().join("data");
                let run = tmp.path().join("run");
                write_edge_json_for_core(&config, &core, json!({}));

                let id1 = publish_isolated(&core, &b1.head, &b1.blobs);
                let id2 = publish_isolated(&core, target_head, target_blobs);
                let mut comp_ids: Vec<(String, String)> = Vec::new();
                for (cname, cb) in &comps {
                    let cid = publish_isolated(&core, &cb.head, &cb.blobs);
                    comp_ids.push((cname.clone(), cid));
                }
                let make_cfg = |head_id: &str| {
                    let mut bundles = serde_json::Map::new();
                    bundles.insert("b".into(), json!(head_id));
                    let mut block_list = vec![json!("b")];
                    for (cname, cid) in &comp_ids {
                        bundles.insert(cname.clone(), json!(cid));
                        block_list.push(json!(cname));
                    }
                    json!({
                        "edge": {"id": "e-01", "name": "verify-rev", "platform": "debian"},
                        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
                        "default_profile": "default",
                        "profiles": {"default": {"upstream_group": "g", "block": block_list, "block_response": {"type": "nxdomain", "ttl": 10}}},
                        "upstreams": {"up1": plain_upstream(&up, "udp")},
                        "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                        "bundles": Value::Object(bundles),
                        "logging": {"spool_after_s": 1},
                        "memory": {"bundle_budget_mib": budget_mib, "overlay_budget_mib": 16}
                    })
                };

                let rss = Arc::new(SharedRss::new());
                let observer = Arc::new(WitnessObserver::new(
                    "b".into(),
                    vec![
                        b"revert-witness-old".to_vec(),
                        b"plan153".to_vec(),
                        b"example".to_vec(),
                    ],
                    Arc::clone(&rss),
                ));

                let mut t = Tuning {
                    platform: Some(picket_edge::paths::HostPlatform::Debian),
                    clock: Some(picket_edge::clock::Clock::fixed(true)),
                    update_result: Some(data.join("no-update-result.json")),
                    service: Some(false),
                    firmware_file: data.join("no-such-version-file"),
                    ..Default::default()
                };
                t.bundles.step_by_step = false;
                t.bundles.observe = Some(Arc::clone(&observer) as Arc<dyn PublicationObserver>);
                t.firewall.socket = run.join("no-helper.sock");

                let o1 = core.set_config(&make_cfg(&id1));
                let running = service::start(
                    Options {
                        config: Some(config),
                        data_dir: Some(data),
                        runtime_dir: run,
                    },
                    t,
                    |_| {},
                )
                .await
                .unwrap();

                assert!(
                    support::wait_until(T, || activation_fully_applied(&running.edge, &o1)).await,
                    "{label}: v1 did not finish full activation"
                );

                // Remove planned later-batch shard blob to force mid-activation revert!
                let fail_key = format!("blobs/{fail_blob}");
                assert!(
                    core.remove_object(&fail_key),
                    "{label}: missing {fail_key}"
                );

                // Unconditional check: EVERY old blob (target + ALL companions) + old target head
                // + ALL old companion heads!
                let mut all_old_keys: BTreeSet<String> = b1
                    .blobs
                    .keys()
                    .map(|k| format!("blobs/{k}"))
                    .collect();
                for (_, cb) in &comps {
                    for k in cb.blobs.keys() {
                        all_old_keys.insert(format!("blobs/{k}"));
                    }
                }
                all_old_keys.insert(format!("bundles/b/heads/{id1}.json"));
                for (cname, cid) in &comp_ids {
                    all_old_keys.insert(format!("bundles/{cname}/heads/{cid}.json"));
                }
                let missing_old = core.missing_objects(&all_old_keys);
                assert!(
                    missing_old.is_empty(),
                    "{label}: old object keys missing from isolated mock core: {missing_old:?}"
                );

                let gets_before = core.object_gets();

                let prepared = prepare_activation(&core, &make_cfg(&id2));
                let o2 = prepared.object_id.clone();
                let start_rss = rss.start_window();
                let start_heap = GLOBAL.start_window();
                observer.arm(&o2, false, start_heap, start_rss);
                prepared.publish_and_notify(&core);
                assert!(
                    support::wait_until(T, || {
                        let c = running.edge.bundles.counts();
                        c.reverts.completed >= 1
                            && observer.captured_attempt_id().is_some_and(|aid| {
                                running.edge.bundles.attempt_window(&aid).is_some()
                                    && observer.captured_executed_matches(&aid)
                            })
                    })
                    .await,
                    "{label}: revert did not complete for bound attempt; conv={:?} counts={:?}",
                    running.edge.convergence.load(),
                    running.edge.bundles.counts()
                );
                let revert_obs = observer.stop_and_take();
                drop(prepared);
                let revert_captured = &revert_obs.snaps;
                let bound_attempt_id = revert_obs
                    .attempt_id
                    .as_deref()
                    .unwrap_or_else(|| panic!("{label}: observer did not capture attempt_id"));
                assert!(
                    running.edge.bundles.attempt_window(bound_attempt_id).is_some(),
                    "{label}: bound attempt_id {bound_attempt_id} missing from attempt_window"
                );

                assert!(
                    running.edge.bundles.last_plan().is_none(),
                    "{label}: testkit BundleManager::last_plan must be skipped when WitnessObserver::planned consumes it"
                );
                let (plan_object_id, runtime_plan) = revert_obs
                    .last_plan
                    .as_ref()
                    .unwrap_or_else(|| panic!("{label}: observer did not capture runtime ObjectPlan"));
                assert_eq!(plan_object_id, &o2, "{label}: runtime last_plan object mismatch");

                let fail_batch_idx =
                    resolve_fail_batch_index(runtime_plan, "b", fail_shard_num).unwrap_or_else(
                        || {
                            panic!(
                                "{label}: runtime ObjectPlan does not schedule failed hot shard {fail_shard_num}; batches={:?}",
                                runtime_plan
                                    .batches
                                    .iter()
                                    .map(|b| b.steps.clone())
                                    .collect::<Vec<_>>()
                            )
                        },
                    );
                assert!(
                    fail_batch_idx < runtime_plan.batches.len(),
                    "{label}: resolved fail_batch_idx {fail_batch_idx} out of range ({})",
                    runtime_plan.batches.len()
                );

                let executed = revert_obs
                    .last_executed
                    .as_ref()
                    .unwrap_or_else(|| panic!("{label}: observer did not capture Executed bound to attempt"));
                assert_eq!(
                    executed.attempt_id.as_deref(),
                    Some(bound_attempt_id),
                    "{label}: captured Executed attempt_id disagrees with observer attempt_id"
                );
                assert_eq!(
                    revert_captured.len(),
                    executed.ran.len(),
                    "{label}: revert observer publications ({}) != executed.ran ({})",
                    revert_captured.len(),
                    executed.ran.len()
                );
                let forward_batches: Vec<&Vec<String>> = executed
                    .ran
                    .iter()
                    .filter(|steps| !steps.iter().any(|s| s.starts_with("revert ")))
                    .collect();
                let revert_batches: Vec<&Vec<String>> = executed
                    .ran
                    .iter()
                    .filter(|steps| steps.iter().any(|s| s.starts_with("revert ")))
                    .collect();
                assert!(
                    forward_batches.len() >= 2,
                    "{label}: expected >= 2 forward batches published before 404, got {:?}",
                    executed.ran
                );
                assert!(
                    !revert_batches.is_empty(),
                    "{label}: expected >= 1 revert publication, got {:?}",
                    executed.ran
                );
                if executed.divergences.is_empty() {
                    assert!(
                        forward_batches.len() <= fail_batch_idx,
                        "{label}: forward batches ({}) exceeded runtime fail_batch_index ({fail_batch_idx})",
                        forward_batches.len()
                    );
                }

                // Verify unconditional ZERO fetches of ANY old blob or head!
                let gets_after = core.object_gets();
                let (old_fetches, old_detail, fail_404_gets, new_200_distinct, new_200_total) = {
                    let mut old_f = 0u32;
                    let mut detail = Vec::new();
                    for k in &all_old_keys {
                        let d = gets_after
                            .get(k)
                            .copied()
                            .unwrap_or(0)
                            .saturating_sub(gets_before.get(k).copied().unwrap_or(0));
                        if d > 0 {
                            old_f += d;
                            detail.push((k.clone(), d));
                        }
                    }
                    let f404 = gets_after
                        .get(&fail_key)
                        .copied()
                        .unwrap_or(0)
                        .saturating_sub(gets_before.get(&fail_key).copied().unwrap_or(0));
                    let mut n200_d = 0u32;
                    let mut n200_t = 0u32;
                    for k in target_blobs.keys() {
                        if b1.blobs.contains_key(k) || k == &fail_blob {
                            continue;
                        }
                        let key = format!("blobs/{k}");
                        let d = gets_after
                            .get(&key)
                            .copied()
                            .unwrap_or(0)
                            .saturating_sub(gets_before.get(&key).copied().unwrap_or(0));
                        if d > 0 {
                            n200_d += 1;
                            n200_t += d;
                        }
                    }
                    (old_f, detail, f404, n200_d, n200_t)
                };
                assert_eq!(
                    old_fetches, 0,
                    "{label}: unconditional old-object fetch check FAILED! detail={old_detail:?}"
                );
                assert!(fail_404_gets >= 1, "{label}: expected fail_blob 404 request");

                // Confirm original v1 witness policy restored in active state!
                let active_after = running.edge.active();
                let b_after = active_after.bundles.bundles.get("b").unwrap();
                let ctx = picket_rules::QueryCtx {
                    qtype: 1,
                    ..Default::default()
                };
                let check_dom = |dom: &str| {
                    let labels: Vec<&[u8]> = dom.split('.').map(str::as_bytes).collect();
                    let out = match active_after.bundles.pages.as_deref() {
                        Some(reader) => b_after.lookup_labels_full(&labels, &ctx, reader),
                        None => b_after.lookup_labels(&labels, &ctx),
                    };
                    matches!(out.outcome, picket_rules::matcher::Outcome::Block)
                };
                assert!(check_dom("revert-witness-old.plan153.example"), "{label}: old witness not restored!");
                assert!(!check_dom("revert-witness-new.plan153.example"), "{label}: new witness leaked after revert!");
                drop(active_after);

                let planned_batches_json: Vec<Value> = runtime_plan
                    .batches
                    .iter()
                    .enumerate()
                    .map(|(bi, b)| {
                        json!({
                            "batch_index": bi,
                            "steps": b.steps.len(),
                            "start": b.start,
                            "peak": b.peak,
                            "peak_minus_start": b.peak.saturating_sub(b.start),
                            "peak_minus_plan_start": b.peak.saturating_sub(runtime_plan.start),
                            "revert_peak": b.revert_peak,
                            "end": b.end,
                        })
                    })
                    .collect();

                rows.push(json!({
                    "case": label,
                    "bundle": bundle_label,
                    "mode": mode_label,
                    "budget_mib": budget_mib,
                    "plan_source": "runtime_plan_object",
                    "plan_start_bytes": runtime_plan.start,
                    "plan_reserve_bytes": runtime_plan.reserve,
                    "planned_batches": planned_batches_json,
                    "fail_batch_index": fail_batch_idx,
                    "tuned_fail_batch_index": tuned_fail_batch_idx,
                    "fail_shard_num": fail_shard_num,
                    "executed_ran": executed.ran,
                    "forward_batches_published": forward_batches.len(),
                    "revert_batches_published": revert_batches.len(),
                    "publications_observed": revert_captured.len(),
                    "old_companion_heads_checked": comp_ids.len(),
                    "unconditional_old_object_fetches": old_fetches,
                    "failed_blob_404_gets": fail_404_gets,
                    "target_new_blobs_200_distinct": new_200_distinct,
                    "target_new_blobs_200_total_gets": new_200_total,
                    "reverts_completed": running.edge.bundles.counts().reverts.completed,
                    "reverting_ms": running.edge.bundles.counts().reverts.reverting_ms,
                }));

                running.shutdown().await;
                core.clear_objects();
            }
        }
    }

    println!(
        "REVERT_VERIFY_SUMMARY {}",
        json!({
            "measurement": "revert_publications_verification",
            "machine": machine_meta(),
            "cases": rows,
        })
    );
}

#[test]
fn regression_observer_filters_background_refreshes_and_uses_runtime_plan() {
    if run_in_isolated_single_test_process(
        "regression_observer_filters_background_refreshes_and_uses_runtime_plan",
        Duration::from_secs(300),
    ) {
        return;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let lines_v1: Vec<String> = (0..200u32)
            .map(|i| format!("||reg-old-{i:04}.plan153.example^"))
            .chain(["@@||allow-v1.plan153.example^".to_owned()])
            .collect();
        let lines_v2: Vec<String> = (0..200u32)
            .map(|i| format!("||reg-new-{i:04}.plan153.example^"))
            .chain(["@@||allow-v2.plan153.example^".to_owned()])
            .collect();
        let refs1: Vec<&str> = lines_v1.iter().map(String::as_str).collect();
        let refs2: Vec<&str> = lines_v2.iter().map(String::as_str).collect();
        let b1 = build_sharded("b", &refs1, None, 64);
        let (h2, blobs2, _, _) = incremental(
            &b1.head,
            &b1.blobs,
            &b1.hot_keys,
            &b1.cold_keys,
            &refs2,
            None,
            1,
        );
        let comp = companion_bundle("comp0", 1234, 200);

        let up = FakeUpstream::plain(|m, _| {
            Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
        })
        .await;
        let core = IsolatedMockCore::start();
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("edge.json");
        let data = tmp.path().join("data");
        let run = tmp.path().join("run");
        write_edge_json_for_core(&config, &core, json!({}));

        let id1 = publish_isolated(&core, &b1.head, &b1.blobs);
        let id2 = publish_isolated(&core, &h2, &blobs2);
        let cid = publish_isolated(&core, &comp.head, &comp.blobs);

        let make_cfg = |head_id: &str| {
            json!({
                "edge": {"id": "e-01", "name": "reg", "platform": "debian"},
                "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
                "default_profile": "default",
                "profiles": {"default": {"upstream_group": "g", "block": ["b", "comp0"], "block_response": {"type": "nxdomain", "ttl": 10}}},
                "upstreams": {"up1": plain_upstream(&up, "udp")},
                "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                "bundles": {"b": head_id, "comp0": cid},
                "logging": {"spool_after_s": 1},
                "memory": {"bundle_budget_mib": 64, "overlay_budget_mib": 16}
            })
        };

        let rss = Arc::new(SharedRss::new());
        let observer = Arc::new(WitnessObserver::new(
            "b".into(),
            vec![b"allow-v1".to_vec(), b"plan153".to_vec(), b"example".to_vec()],
            Arc::clone(&rss),
        ));

        let mut t = Tuning {
            platform: Some(picket_edge::paths::HostPlatform::Debian),
            clock: Some(picket_edge::clock::Clock::fixed(true)),
            update_result: Some(data.join("no-update-result.json")),
            service: Some(false),
            firmware_file: data.join("no-such-version-file"),
            ..Default::default()
        };
        // Aggressive follower cadence + step_by_step batches directly exercises the #88 race where
        // background `follow_locations -> refresh_versions` publishes while the observer is armed.
        t.bundles.follow_every = Duration::from_millis(15);
        t.bundles.step_by_step = true;
        t.bundles.observe = Some(Arc::clone(&observer) as Arc<dyn PublicationObserver>);
        t.firewall.socket = run.join("no-helper.sock");

        let o1 = core.set_config(&make_cfg(&id1));
        let running = service::start(
            Options {
                config: Some(config),
                data_dir: Some(data),
                runtime_dir: run,
            },
            t,
            |_| {},
        )
        .await
        .unwrap();

        assert!(
            support::wait_until(T, || activation_fully_applied(&running.edge, &o1)).await,
            "v1 did not finish full activation"
        );

        let prepared = prepare_activation(&core, &make_cfg(&id2));
        let o2 = prepared.object_id.clone();
        let sampler = RssSampler::start(Arc::clone(&rss));
        let start_rss = rss.start_window();
        let start_heap = GLOBAL.start_window();
        observer.arm(&o2, true, start_heap, start_rss);
        // Directly invoke `follow_locations` (which calls `refresh_versions` -> `store_active` ->
        // `observer.published`) while armed BEFORE `o2` begins: reproduces the #88 background refresh!
        running.edge.bundles.follow_locations(&running.edge).await;
        assert_eq!(
            observer.ignored_while_armed(),
            1,
            "background follow_locations refresh_versions before o2 must be ignored"
        );
        assert_eq!(observer.captured_len(), 0);
        prepared.publish_and_notify(&core);

        assert!(
            support::wait_until(T, || {
                let a = running.edge.active();
                a.object_id.as_deref() == Some(o2.as_str())
                    && a.versions.as_deref().is_some_and(|v| v.not_loaded.is_empty())
                    && observer.final_observed()
            })
            .await,
            "v2 did not converge or final callback did not finish"
        );
        // Invoke `follow_locations` again after convergence to prove capture already stopped on the
        // final callback and post-activation refreshes are not counted.
        running.edge.bundles.follow_locations(&running.edge).await;
        sampler.finish();
        let reg_obs = observer.stop_and_take();
        drop(prepared);
        let peak_heap = reg_obs
            .final_peak_heap
            .expect("final callback must record peak_heap");
        let peak_rss = reg_obs
            .final_peak_rss_kib
            .expect("final callback must record peak_rss");
        let captured = &reg_obs.snaps;
        assert!(peak_heap >= start_heap);
        assert!(peak_rss >= start_rss);

        assert!(
            running.edge.bundles.last_plan().is_none(),
            "testkit BundleManager::last_plan must be skipped when WitnessObserver::planned consumes it"
        );
        let (plan_obj, planned) = reg_obs
            .last_plan
            .as_ref()
            .expect("observer must capture runtime ObjectPlan");
        assert_eq!(plan_obj, &o2);
        let executed = running.edge.bundles.executed();
        assert_eq!(executed.object, o2);
        assert_eq!(executed.ran, executed.approved);
        assert!(executed.divergences.is_empty());
        assert!(planned.batches.len() >= 2, "step_by_step must yield >= 2 batches");
        assert_eq!(
            captured.len(),
            planned.batches.len(),
            "background refresh_versions must not inflate publication count"
        );
        for (i, snap) in captured.iter().enumerate() {
            assert_eq!(snap.pub_index, i);
            assert!(snap.batch_peak_heap_bytes >= snap.batch_min_heap_bytes);
            assert!(snap.batch_peak_rss_kib >= snap.batch_min_rss_kib);
        }

        // Re-arming for the same target object over a retained `Executed` record BEFORE the next
        // attempt calls `planned()` MUST ignore background refreshes instead of binding to the
        // completed attempt's retained `Executed` record.
        observer.arm(&o2, false, GLOBAL.live_bytes(), proc_rss_kib());
        running.edge.bundles.follow_locations(&running.edge).await;
        assert_eq!(
            observer.ignored_while_armed(),
            1,
            "re-armed observer must ignore background refresh before planned() over retained Executed"
        );
        assert_eq!(observer.captured_len(), 0);
        assert_eq!(
            observer.captured_attempt_id(),
            None,
            "re-armed observer must not bind attempt_id to a prior retained Executed before planned()"
        );

        // Also test the `ran_len <= last_ran_len` filter branch (e.g., revert mode where
        // `stop_on_target_commit == false` and `follow_locations` fires after `planned()` while
        // `executed.object == o2` with unchanged `executed.ran.len()`).
        {
            let mut g = observer.capture.lock().unwrap();
            g.plan_observed = true;
            g.attempt_id = executed.attempt_id.clone();
            g.last_ran_len = executed.ran.len();
        }
        running.edge.bundles.follow_locations(&running.edge).await;
        assert_eq!(
            observer.ignored_while_armed(),
            2,
            "post-batch follow_locations with unchanged executed.ran.len() must be ignored"
        );
        assert_eq!(observer.captured_len(), 0);
        let _ = observer.stop_and_take();

        // Also verify the companion head key is present in isolated MockCore where revert checks look for it.
        let comp_head_key = format!("bundles/comp0/heads/{cid}.json");
        assert!(
            core.has_object(&comp_head_key),
            "companion head key missing: {comp_head_key}"
        );

        running.shutdown().await;
        drop(core);
        drop(up);
    });
    rt.shutdown_timeout(Duration::from_secs(5));
}

#[test]
fn shared_rss_handles_clear_refs_reset_failures_and_distinguishes_bounds() {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::{Arc, Mutex};

    // --- 1. Stateful mock kernel: benign pre-reset drop must NOT fabricate a phantom rise, AND
    //        an observer-bookkeeping spike MUST be preserved in activation global_peak_rss_kib ---
    struct MockKernel {
        cur_rss: u64,
        hwm_rss: u64,
        ops: Vec<&'static str>,
        on_reset: VecDeque<Box<dyn FnMut(&mut u64, &mut u64) -> io::Result<()> + Send>>,
    }
    impl MockKernel {
        fn new(initial: u64) -> Arc<Mutex<Self>> {
            Arc::new(Mutex::new(Self {
                cur_rss: initial,
                hwm_rss: initial,
                ops: Vec::new(),
                on_reset: VecDeque::new(),
            }))
        }
        fn set_rss(k: &Arc<Mutex<Self>>, rss: u64) {
            let mut g = k.lock().unwrap();
            g.cur_rss = rss;
            if rss > g.hwm_rss {
                g.hwm_rss = rss;
            }
        }
        fn make_shared(k: &Arc<Mutex<Self>>) -> SharedRss {
            let kr = Arc::clone(k);
            let kw = Arc::clone(k);
            SharedRss::with_io(
                Box::new(move || {
                    let mut g = kr.lock().unwrap();
                    g.ops.push("read");
                    (g.cur_rss, g.hwm_rss)
                }),
                Box::new(move || {
                    let mut g = kw.lock().unwrap();
                    g.ops.push("reset");
                    if let Some(mut hook) = g.on_reset.pop_front() {
                        let (mut c, mut h) = (g.cur_rss, g.hwm_rss);
                        let res = hook(&mut c, &mut h);
                        g.cur_rss = c;
                        g.hwm_rss = h;
                        res
                    } else {
                        g.hwm_rss = g.cur_rss;
                        Ok(())
                    }
                }),
            )
        }
    }

    // Benign drop right between baseline read and `clear_refs` at `start_window()` AND `reset_batch()`.
    // Under the buggy `reset-before-read` order, dropping RSS from 20_000 -> 10_000 between reset
    // and baseline read latched VmHWM=20_000 against start_rss=10_000, fabricating a +10_000 KiB
    // phantom rise. With `read-before-reset`, the rise is 0 KiB!
    let mk = MockKernel::new(20_000);
    {
        let mut g = mk.lock().unwrap();
        // 1st reset (with_io): normal
        g.on_reset.push_back(Box::new(|c, h| {
            *h = *c;
            Ok(())
        }));
        // 2nd reset (start_window): concurrent drop 20_000 -> 10_000 right before clear_refs!
        g.on_reset.push_back(Box::new(|c, h| {
            *c = 10_000;
            *h = *c;
            Ok(())
        }));
        // 3rd reset (reset_batch after observer — take_batch performs NO redundant intermediate
        // reset!): concurrent drop 25_000 -> 15_000 before clear_refs!
        g.on_reset.push_back(Box::new(|c, h| {
            *c = 15_000;
            *h = *c;
            Ok(())
        }));
    }
    let rss_order = MockKernel::make_shared(&mk);
    // Verify `with_io` performed read BEFORE reset.
    assert_eq!(mk.lock().unwrap().ops, vec!["read", "reset"]);
    mk.lock().unwrap().ops.clear();

    let start_r = rss_order.start_window();
    assert_eq!(start_r, 20_000);
    assert_eq!(mk.lock().unwrap().ops, vec!["read", "reset"]);

    // Batch 0 stays flat at 10_000: zero rise occurred after baseline 20_000, and `take_batch()`
    // performs ONLY a read (no redundant intermediate `clear_refs` reset).
    mk.lock().unwrap().ops.clear();
    let b0_benign = rss_order.take_batch();
    assert_eq!(
        mk.lock().unwrap().ops,
        vec!["read"],
        "take_batch must not perform a redundant intermediate clear_refs reset"
    );
    assert!(b0_benign.batch_hwm_backed && b0_benign.window_hwm_backed);
    assert_eq!(b0_benign.peak_rss_kib, 20_000);
    assert_eq!(b0_benign.peak_rss_kib.saturating_sub(start_r), 0);
    assert_eq!(
        b0_benign.max_rise_rss_observed_kib, 0,
        "benign pre-reset drop fabricated a phantom causal rise: {b0_benign:?}"
    );
    assert_eq!(b0_benign.global_peak_rss_kib, 20_000);

    // During observer bookkeeping between `take_batch` and `reset_batch`, a background
    // thread spikes RSS to 48_000 and then settles at 25_000 before `reset_batch()`.
    MockKernel::set_rss(&mk, 48_000);
    MockKernel::set_rss(&mk, 25_000);
    mk.lock().unwrap().ops.clear();
    let b1_start = rss_order.reset_batch();
    assert_eq!(b1_start, 25_000);
    assert_eq!(
        mk.lock().unwrap().ops,
        vec!["read", "reset"],
        "reset_batch must read & fold observer-gap VmHWM before calling clear_refs"
    );

    // Batch 1 stays flat at 15_000 (after benign pre-reset drop 25_000 -> 15_000):
    // - Batch 1 itself sees ZERO phantom rise and is NOT polluted by the 48_000 observer spike.
    // - Activation `global_peak_rss_kib` PRESERVES the 48_000 spike from the observer gap!
    let b1_benign = rss_order.take_batch();
    assert!(b1_benign.batch_hwm_backed && b1_benign.window_hwm_backed);
    assert_eq!(b1_benign.peak_rss_kib, 25_000);
    assert_eq!(b1_benign.peak_rss_kib.saturating_sub(b1_start), 0);
    assert_eq!(
        b1_benign.max_rise_rss_observed_kib, 0,
        "benign pre-reset drop at reset_batch fabricated a phantom rise: {b1_benign:?}"
    );
    assert_eq!(
        b1_benign.global_peak_rss_kib, 48_000,
        "observer-bookkeeping spike was dropped from global_peak_rss_kib: {b1_benign:?}"
    );

    // --- 2. clear_refs failure at reset_batch after batch 0 must NOT import stale VmHWM into batch 1 ---
    let mut reads = VecDeque::from([
        (10_000u64, 10_000u64), // with_io()
        (10_000, 10_000),       // start_window()
        (8_000, 10_000),        // batch 0 sample()
        (12_000, 50_000),       // batch 0 take_batch() (genuine post-reset spike 50_000)
        (12_000, 50_000),       // reset_batch() after batch 0 (clear_refs denied)
        (19_000, 50_000),       // batch 1 sample() (stale kernel VmHWM still 50_000)
        (20_000, 50_000),       // batch 1 take_batch() (must NOT import stale 50_000)
    ]);
    let mut resets: VecDeque<io::Result<()>> = VecDeque::from([
        Ok(()), // with_io()
        Ok(()), // start_window()
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "clear_refs denied")), // reset_batch after batch 0
    ]);

    let rss = SharedRss::with_io(
        Box::new(move || reads.pop_front().expect("unexpected extra rss read")),
        Box::new(move || resets.pop_front().expect("unexpected extra clear_refs call")),
    );

    assert_eq!(rss.start_window(), 10_000);
    rss.sample();
    let b0 = rss.take_batch();
    assert!(b0.batch_hwm_backed, "batch 0 started after successful clear_refs");
    assert!(b0.window_hwm_backed, "window was HWM-backed through batch 0");
    assert!(b0.window_hwm_contributed, "batch 0 folded VmHWM into global peak");
    assert_eq!(b0.reset_error, None);
    assert_eq!(b0.peak_rss_kib, 50_000);
    assert_eq!(b0.global_peak_rss_kib, 50_000);
    assert_eq!(b0.max_rise_rss_observed_kib, 40_000);

    assert_eq!(rss.reset_batch(), 12_000);
    rss.sample();
    let b1 = rss.take_batch();
    assert!(!b1.batch_hwm_backed, "batch 1 must not claim HWM backing after reset failure");
    assert!(!b1.window_hwm_backed, "window HWM backing must stay false after reset failure");
    assert!(
        b1.window_hwm_contributed,
        "window still has partial VmHWM contribution from batch 0 after later reset failure"
    );
    assert!(
        b1.reset_error
            .as_deref()
            .is_some_and(|e| e.contains("clear_refs denied")),
        "reset error must be surfaced, got {:?}",
        b1.reset_error
    );
    assert_eq!(
        b1.peak_rss_kib, 20_000,
        "stale VmHWM 50_000 leaked into batch 1: {b1:?}"
    );
    assert_eq!(b1.sampled_min_rss_kib, 12_000);
    assert_eq!(b1.max_rise_rss_observed_kib, 8_000);

    // --- 3. clear_refs failure inside `reset_batch()` still preserves prior observer-gap HWM
    //        and blocks stale HWM in batch 1 ---
    let mut reads2 = VecDeque::from([
        (10_000u64, 10_000u64), // with_io()
        (10_000, 10_000),       // start_window()
        (11_000, 30_000),       // batch 0 take_batch()
        (11_000, 34_000),       // reset_batch() read (observer-gap HWM 34_000) before failed reset
        (12_000, 34_000),       // batch 1 take_batch() with stale 34_000 HWM
    ]);
    let mut resets2: VecDeque<io::Result<()>> = VecDeque::from([
        Ok(()), // with_io()
        Ok(()), // start_window()
        Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "clear_refs ro")), // reset_batch()
    ]);
    let rss2 = SharedRss::with_io(
        Box::new(move || reads2.pop_front().expect("unexpected extra rss read")),
        Box::new(move || resets2.pop_front().expect("unexpected extra clear_refs call")),
    );
    assert_eq!(rss2.start_window(), 10_000);
    let first = rss2.take_batch();
    assert!(first.batch_hwm_backed && first.window_hwm_backed);
    assert_eq!(rss2.reset_batch(), 11_000);
    let second = rss2.take_batch();
    assert!(!second.batch_hwm_backed);
    assert!(!second.window_hwm_backed);
    assert!(second.window_hwm_contributed);
    assert!(
        second
            .reset_error
            .as_deref()
            .is_some_and(|e| e.contains("clear_refs ro"))
    );
    assert_eq!(
        second.peak_rss_kib, 12_000,
        "stale VmHWM 34_000 leaked into batch 1 after reset_batch failure: {second:?}"
    );
    assert_eq!(
        second.global_peak_rss_kib, 34_000,
        "valid observer-gap VmHWM 34_000 before failed reset must still be preserved in global peak"
    );

    // --- 3b. When `start_window()` itself fails `clear_refs`, VmHWM never contributes ---
    let mut reads3 = VecDeque::from([
        (10_000u64, 50_000u64), // with_io()
        (10_000, 50_000),       // start_window() (clear_refs fails)
        (14_000, 50_000),       // batch 0 take_batch() (sampled-only, must not fold 50_000)
    ]);
    let mut resets3: VecDeque<io::Result<()>> = VecDeque::from([
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "init denied")),
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "start denied")),
    ]);
    let rss3 = SharedRss::with_io(
        Box::new(move || reads3.pop_front().expect("unexpected extra rss read")),
        Box::new(move || resets3.pop_front().expect("unexpected extra clear_refs call")),
    );
    assert_eq!(rss3.start_window(), 10_000);
    let sampled_only = rss3.take_batch();
    assert!(!sampled_only.batch_hwm_backed);
    assert!(!sampled_only.window_hwm_backed);
    assert!(!sampled_only.window_hwm_contributed);
    assert_eq!(sampled_only.peak_rss_kib, 14_000);
    assert_eq!(sampled_only.global_peak_rss_kib, 14_000);

    // --- 4. Exact live-heap verdicts vs non-definitive sampled `/proc` RSS observations ---
    assert!(exact_live_heap_reserve_verdict(100, 100));
    assert!(!exact_live_heap_reserve_verdict(101, 100));
    assert!(exact_live_heap_reserve_verdict(-50, 100));
    // Sampled `/proc` RSS emits NO definitive coverage verdict (neither `true` nor `false`)
    // regardless of whether observed excess is within or above the reserve.
    assert_eq!(sampled_rss_reserve_verdict(100, 100), None);
    assert_eq!(sampled_rss_reserve_verdict(-50, 100), None);
    assert_eq!(sampled_rss_reserve_verdict(101, 100), None);
    assert_eq!(rss_observed_relation(100, 100), "observed_within_reserve");
    assert_eq!(rss_observed_relation(-50, 100), "observed_within_reserve");
    assert_eq!(rss_observed_relation(101, 100), "observed_above_reserve");
}

#[test]
fn observer_callback_boundary_preserves_retained_64kib_batch_delta() {
    if run_in_isolated_single_test_process(
        "observer_callback_boundary_preserves_retained_64kib_batch_delta",
        Duration::from_secs(300),
    ) {
        return;
    }

    use std::io;
    use std::sync::atomic::AtomicUsize;

    // Build two small multi-shard bundles with max-length valid `safe_name`s (<= 128 bytes) so
    // `executed.ran` occupies ~62+ KiB on the heap when cloned by `WitnessObserver::published`.
    let long_a = format!("a{}", "x".repeat(126));
    let long_b = format!("b{}", "y".repeat(126));
    let make_pair = |tag: &str| {
        let lines_v1: Vec<String> = (0..320u32)
            .map(|i| format!("||cb-{tag}-old-{i:04}.plan153.example^"))
            .chain([format!("@@||cb-{tag}-allow-v1.plan153.example^")])
            .collect();
        let lines_v2: Vec<String> = (0..320u32)
            .map(|i| format!("||cb-{tag}-new-{i:04}.plan153.example^"))
            .chain([format!("@@||cb-{tag}-allow-v2.plan153.example^")])
            .collect();
        (lines_v1, lines_v2)
    };
    let (a_v1_lines, a_v2_lines) = make_pair("a");
    let (b_v1_lines, b_v2_lines) = make_pair("b");
    let a_refs1: Vec<&str> = a_v1_lines.iter().map(String::as_str).collect();
    let a_refs2: Vec<&str> = a_v2_lines.iter().map(String::as_str).collect();
    let b_refs1: Vec<&str> = b_v1_lines.iter().map(String::as_str).collect();
    let b_refs2: Vec<&str> = b_v2_lines.iter().map(String::as_str).collect();

    let a1 = build_sharded(&long_a, &a_refs1, None, 2);
    let (ah2, ablobs2, _, _) = incremental(
        &a1.head,
        &a1.blobs,
        &a1.hot_keys,
        &a1.cold_keys,
        &a_refs2,
        None,
        1,
    );
    let b1 = build_sharded(&long_b, &b_refs1, None, 2);
    let (bh2, bblobs2, _, _) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &b_refs2,
        None,
        1,
    );

    // Run live `picket-edge` convergence on a dedicated Tokio runtime, then shut down the
    // runtime completely so ZERO background worker/timer/I/O threads exist during the exact
    // 0-byte quiet and 64 KiB retained observer/sampler phases below.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (_tmp, edge, active, o2) = rt.block_on(async {
        let up = FakeUpstream::plain(|m, _| {
            Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
        })
        .await;
        let core = IsolatedMockCore::start();
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("edge.json");
        let data = tmp.path().join("data");
        let run = tmp.path().join("run");
        write_edge_json_for_core(&config, &core, json!({}));

        let aid1 = publish_isolated(&core, &a1.head, &a1.blobs);
        let aid2 = publish_isolated(&core, &ah2, &ablobs2);
        let bid1 = publish_isolated(&core, &b1.head, &b1.blobs);
        let bid2 = publish_isolated(&core, &bh2, &bblobs2);
        let make_cfg = |a_head: &str, b_head: &str| {
            let mut bundles = serde_json::Map::new();
            bundles.insert(long_a.clone(), json!(a_head));
            bundles.insert(long_b.clone(), json!(b_head));
            json!({
                "edge": {"id": "e-01", "name": "cb-boundary", "platform": "debian"},
                "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
                "default_profile": "default",
                "profiles": {"default": {"upstream_group": "g", "block": [long_a, long_b], "block_response": {"type": "nxdomain", "ttl": 10}}},
                "upstreams": {"up1": plain_upstream(&up, "udp")},
                "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                "bundles": Value::Object(bundles),
                "logging": {"spool_after_s": 1},
                "memory": {"bundle_budget_mib": 64, "overlay_budget_mib": 16}
            })
        };

        let mut t = Tuning {
            platform: Some(picket_edge::paths::HostPlatform::Debian),
            clock: Some(picket_edge::clock::Clock::fixed(true)),
            update_result: Some(data.join("no-update-result.json")),
            service: Some(false),
            firmware_file: data.join("no-such-version-file"),
            ..Default::default()
        };
        t.bundles.step_by_step = true;
        t.firewall.socket = run.join("no-helper.sock");

        let o1 = core.set_config(&make_cfg(&aid1, &bid1));
        let running = service::start(
            Options {
                config: Some(config),
                data_dir: Some(data),
                runtime_dir: run,
            },
            t,
            |_| {},
        )
        .await
        .unwrap();

        assert!(
            support::wait_until(T, || activation_fully_applied(&running.edge, &o1)).await,
            "v1 did not finish activation; conv={:?}",
            running.edge.convergence.load()
        );

        let prepared = prepare_activation(&core, &make_cfg(&aid2, &bid2));
        let o2 = prepared.object_id.clone();
        prepared.publish_and_notify(&core);
        assert!(
            support::wait_until(T, || activation_fully_applied(&running.edge, &o2)).await,
            "v2 did not finish activation; conv={:?}",
            running.edge.convergence.load()
        );

        let edge = Arc::clone(&running.edge);
        let active = edge.active();
        running.shutdown().await;
        drop(core);
        drop(up);
        (tmp, edge, active, o2)
    });
    rt.shutdown_timeout(Duration::from_secs(5));

    let ran_heap_bytes = {
        let before = GLOBAL.live_bytes();
        let ran = edge.bundles.executed().ran;
        let delta = GLOBAL.live_bytes() - before;
        eprintln!(
            "callback boundary test: executed.ran len={} heap_bytes={delta}",
            ran.len()
        );
        assert!(
            ran.len() >= 256,
            "expected >= 256 step_by_step batches so executed.ran is ~62 KiB, got {}",
            ran.len()
        );
        drop(ran);
        delta
    };
    assert!(
        ran_heap_bytes >= 56 * 1024,
        "expected executed.ran heap footprint >= 56 KiB to exercise boundary release, got {ran_heap_bytes} B"
    );

    let witness_labels = vec![
        b"cb-a-allow-v2".to_vec(),
        b"plan153".to_vec(),
        b"example".to_vec(),
    ];

    // --- Part A: `executed.ran` (~68 KiB) must NOT perturb batch OR activation-wide `global_peak` ---
    let rss_clean = Arc::new(SharedRss::with_io(
        Box::new(|| (10_000, 10_000)),
        Box::new(|| Ok(())),
    ));
    let obs_a = WitnessObserver::new(long_a.clone(), witness_labels.clone(), Arc::clone(&rss_clean));
    let live_before_a = GLOBAL.live_bytes();
    let start_r_a = rss_clean.start_window();
    let start_h_a = GLOBAL.start_window();
    obs_a.arm(&o2, false, start_h_a, start_r_a);
    obs_a.capture.lock().unwrap().plan_observed = true;
    obs_a.published(&edge, &active);

    let retained_a = vec![0x5Au8; 64 * 1024];
    std::hint::black_box(&retained_a);
    obs_a.capture.lock().unwrap().last_ran_len = 0;
    obs_a.published(&edge, &active);
    let global_peak_a = GLOBAL.global_peak_bytes();
    let obs_a_cap = obs_a.stop_and_take();
    drop(retained_a);

    assert_eq!(obs_a_cap.snaps.len(), 2);
    let delta_a = obs_a_cap.snaps[1].batch_peak_heap_bytes - obs_a_cap.snaps[1].batch_start_heap_bytes;
    let trough_a = obs_a_cap.snaps[1].batch_start_heap_bytes - obs_a_cap.snaps[1].batch_min_heap_bytes;
    let act_delta_a = global_peak_a - start_h_a;
    assert_eq!(
        delta_a,
        64 * 1024,
        "batch 1 must report exact 64 KiB retained increase (ran_heap_bytes={ran_heap_bytes} B): {:?}",
        obs_a_cap.snaps[1]
    );
    assert_eq!(
        trough_a, 0,
        "observer executed.ran temporary must not drop into batch 1: {:?}",
        obs_a_cap.snaps[1]
    );
    assert_eq!(
        obs_a_cap.snaps[1].batch_max_rise_heap_bytes,
        64 * 1024,
        "batch 1 causal rise must equal exact 64 KiB: {:?}",
        obs_a_cap.snaps[1]
    );
    assert_eq!(
        act_delta_a,
        64 * 1024,
        "activation-wide global_peak must NOT be inflated by executed.ran (~68 KiB) or cap.snaps (got {act_delta_a} B)"
    );
    drop(obs_a_cap);
    assert_eq!(
        GLOBAL.live_bytes(),
        live_before_a,
        "ObservedCapture drop must leave GLOBAL.live_bytes() balanced"
    );

    // --- Part B & C: Live 500 us `/proc/self/status` `RssSampler` (~2 KiB per read) + 62 KiB
    //     `rss_snap` + 62 KiB `read_rss_hwm` scratch + 68 KiB `executed.ran` + ignored background
    //     refresh MUST leave BOTH quiet-batch AND activation-wide `global_peak_bytes` at 0 B,
    //     and report an exact 64 KiB increase when 64 KiB is retained! ---
    let reset_calls = Arc::new(AtomicUsize::new(0));
    let reset_calls_cb = Arc::clone(&reset_calls);
    let proc_reads = Arc::new(AtomicUsize::new(0));
    let proc_reads_cb = Arc::clone(&proc_reads);
    let rss_heavy = Arc::new(SharedRss::with_io(
        Box::new(move || {
            proc_reads_cb.fetch_add(1, Ordering::Relaxed);
            // Perform a REAL `/proc/self/status` read (~2 KiB String) PLUS a 62 KiB callback scratch
            // buffer so both normal `/proc` sampling and large callback scratch are exercised.
            let (cur, hwm) = proc_rss_and_hwm_kib();
            let scratch = vec![0x11u8; 62 * 1024];
            std::hint::black_box(&scratch);
            drop(scratch);
            (cur, hwm)
        }),
        Box::new(move || {
            let n = reset_calls_cb.fetch_add(1, Ordering::Relaxed);
            if n == 1 || n == 3 {
                // n == 1 fails on Phase 1 `start_window()`, n == 3 fails on Phase 2 batch 0
                // `take_batch_and_reset()`, exercising both pre-existing and mid-window 62 KiB
                // `reset_error` Strings cloned into `rss_snap`.
                Err(io::Error::other("e".repeat(62 * 1024)))
            } else {
                Ok(())
            }
        }),
    ));
    let obs_b = WitnessObserver::new(long_a, witness_labels, Arc::clone(&rss_heavy));

    // Phase 1: Completely quiet activation with live 500 us RssSampler + ignored refresh +
    // intermediate publication + final target commit publication.
    let live_before_quiet = GLOBAL.live_bytes();
    let sampler_q = RssSampler::start(Arc::clone(&rss_heavy));
    proc_reads.store(0, Ordering::Relaxed);
    let start_r_q = rss_heavy.start_window();
    let start_h_q = GLOBAL.start_window();
    obs_b.arm(&o2, false, start_h_q, start_r_q);
    obs_b.capture.lock().unwrap().plan_observed = true;

    // Let live 500 us `/proc` sampler run concurrently during quiet batch 0.
    let q0_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while proc_reads.load(Ordering::Relaxed) < 5 && std::time::Instant::now() < q0_deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    // Intermediate publication (exercises 68 KiB `executed.ran`, 62 KiB `rss_snap`, 62 KiB
    // `reset_batch`, and `cap.snaps.push` inside the activation window).
    obs_b.published(&edge, &active);

    // Fire an ignored background refresh (`ran_len <= last_ran_len`) during quiet batch 1.
    obs_b.published(&edge, &active);
    assert_eq!(obs_b.ignored_while_armed(), 1);
    let q1_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while proc_reads.load(Ordering::Relaxed) < 10 && std::time::Instant::now() < q1_deadline {
        std::thread::sleep(Duration::from_millis(2));
    }

    // Final commit publication (captures `final_peak_heap = global_peak_bytes` and stops).
    {
        let mut g = obs_b.capture.lock().unwrap();
        g.stop_on_target_commit = true;
        g.last_ran_len = 0;
    }
    obs_b.published(&edge, &active);
    assert!(obs_b.final_observed());
    sampler_q.finish();
    let quiet_proc_reads = proc_reads.load(Ordering::Relaxed);
    let quiet_cap = obs_b.stop_and_take();

    assert!(
        quiet_proc_reads >= 10,
        "expected >= 10 live /proc RssSampler reads during quiet activation, got {quiet_proc_reads}"
    );
    assert_eq!(quiet_cap.snaps.len(), 2);
    let quiet_act_delta = quiet_cap.final_peak_heap.unwrap() - start_h_q;
    let quiet_b0_delta = quiet_cap.snaps[0].batch_peak_heap_bytes - quiet_cap.snaps[0].batch_start_heap_bytes;
    let quiet_b1_delta = quiet_cap.snaps[1].batch_peak_heap_bytes - quiet_cap.snaps[1].batch_start_heap_bytes;
    let quiet_b1_trough = quiet_cap.snaps[1].batch_start_heap_bytes - quiet_cap.snaps[1].batch_min_heap_bytes;
    assert_eq!(
        quiet_act_delta, 0,
        "observer + live /proc sampler inflated activation-wide global_peak on quiet run by {quiet_act_delta} B"
    );
    assert_eq!(
        quiet_b0_delta, 0,
        "live /proc sampler inflated quiet batch 0 by {quiet_b0_delta} B: {:?}",
        quiet_cap.snaps[0]
    );
    assert_eq!(
        quiet_b1_delta, 0,
        "observer + live /proc sampler inflated quiet batch 1 by {quiet_b1_delta} B: {:?}",
        quiet_cap.snaps[1]
    );
    assert_eq!(
        quiet_b1_trough, 0,
        "observer temporaries dropped after boundary into quiet batch 1 (trough={quiet_b1_trough} B): {:?}",
        quiet_cap.snaps[1]
    );
    assert_eq!(quiet_cap.snaps[1].batch_max_rise_heap_bytes, 0);
    drop(quiet_cap);
    assert_eq!(
        GLOBAL.live_bytes(),
        live_before_quiet,
        "dropping quiet ObservedCapture must leave GLOBAL.live_bytes() exact"
    );

    // Phase 2: Real retained 64 KiB allocation under the exact same live 500 us `/proc` sampler
    // + 68 KiB `executed.ran` + 62 KiB `rss_snap` + 62 KiB `reset_batch` scratch.
    let sampler_b = RssSampler::start(Arc::clone(&rss_heavy));
    proc_reads.store(0, Ordering::Relaxed);
    let start_r_b = rss_heavy.start_window();
    let start_h_b = GLOBAL.start_window();
    obs_b.arm(&o2, false, start_h_b, start_r_b);
    obs_b.capture.lock().unwrap().plan_observed = true;

    obs_b.published(&edge, &active);
    let retained_b = vec![0xA5u8; 64 * 1024];
    std::hint::black_box(&retained_b);
    let rb_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while proc_reads.load(Ordering::Relaxed) < 10 && std::time::Instant::now() < rb_deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    {
        let mut g = obs_b.capture.lock().unwrap();
        g.stop_on_target_commit = true;
        g.last_ran_len = 0;
    }
    obs_b.published(&edge, &active);
    assert!(obs_b.final_observed());
    sampler_b.finish();
    let retained_proc_reads = proc_reads.load(Ordering::Relaxed);
    let retained_cap = obs_b.stop_and_take();
    drop(retained_b);

    assert!(
        retained_proc_reads >= 10,
        "expected >= 10 live /proc RssSampler reads during retained phase, got {retained_proc_reads}"
    );
    assert_eq!(retained_cap.snaps.len(), 2);
    let act_delta_b = retained_cap.final_peak_heap.unwrap() - start_h_b;
    let delta_b = retained_cap.snaps[1].batch_peak_heap_bytes - retained_cap.snaps[1].batch_start_heap_bytes;
    let trough_b = retained_cap.snaps[1].batch_start_heap_bytes - retained_cap.snaps[1].batch_min_heap_bytes;
    assert_eq!(
        act_delta_b,
        64 * 1024,
        "activation-wide peak must equal exact 64 KiB retained allocation (got {act_delta_b} B)"
    );
    assert_eq!(
        delta_b,
        64 * 1024,
        "batch 1 must report exact 64 KiB retained increase (got {delta_b} B): {:?}",
        retained_cap.snaps[1]
    );
    assert_eq!(
        trough_b, 0,
        "batch 1 had unexpected post-reset trough ({trough_b} B): {:?}",
        retained_cap.snaps[1]
    );
    assert_eq!(
        retained_cap.snaps[1].batch_max_rise_heap_bytes,
        64 * 1024,
        "batch 1 causal rise must equal exact 64 KiB: {:?}",
        retained_cap.snaps[1]
    );
    drop(retained_cap);
    assert_eq!(
        GLOBAL.live_bytes(),
        live_before_quiet,
        "dropping retained ObservedCapture must leave GLOBAL.live_bytes() exact"
    );
    eprintln!(
        "callback boundary: first retained={act_delta_a} B; quiet={quiet_act_delta} B ({quiet_proc_reads} reads); last retained={act_delta_b} B ({retained_proc_reads} reads)"
    );
    drop(active);
    drop(edge);
}

#[test]
fn resolve_fail_batch_index_uses_runtime_plan_when_batching_differs() {
    let lines_v1: Vec<String> = (0..300u32)
        .map(|i| format!("||rev-old-{i:04}.plan153.example^"))
        .chain(["@@||rev-allow-v1.plan153.example^".to_owned()])
        .collect();
    let lines_v2: Vec<String> = (0..300u32)
        .map(|i| format!("||rev-new-{i:04}.plan153.example^"))
        .chain(["@@||rev-allow-v2.plan153.example^".to_owned()])
        .collect();
    let refs1: Vec<&str> = lines_v1.iter().map(String::as_str).collect();
    let refs2: Vec<&str> = lines_v2.iter().map(String::as_str).collect();
    let b1 = build_sharded("b", &refs1, None, 32);
    let (h2, _blobs2, _, _) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &refs2,
        None,
        1,
    );
    let (b1_id, b1_loaded) = load_mem_bundle(&b1.head, &b1.blobs);

    // Plan A (step_by_step = true): splits each hot shard into its own batch.
    let tuned_plan = plan_transition(&b1_id, &b1_loaded, &b1.head, &h2, &[], 64, false, true);
    assert!(tuned_plan.batches.len() >= 3);
    let (tuned_bi, fail_shard_num, _fail_blob) =
        pick_revert_fail_blob("unit", &tuned_plan, &b1.blobs, &h2);
    assert_eq!(
        resolve_fail_batch_index(&tuned_plan, "b", fail_shard_num),
        Some(tuned_bi)
    );

    // Plan B (step_by_step = false, generous budget): packs all steps into fewer batches so the
    // exact same `fail_shard_num` lives at a DIFFERENT batch index than in `tuned_plan`.
    let runtime_plan = plan_transition(&b1_id, &b1_loaded, &b1.head, &h2, &[], 64, false, false);
    assert!(runtime_plan.batches.len() < tuned_plan.batches.len());
    let runtime_bi = resolve_fail_batch_index(&runtime_plan, "b", fail_shard_num)
        .expect("runtime plan must contain the failed shard");
    assert_ne!(
        runtime_bi, tuned_bi,
        "expected runtime batch index ({runtime_bi}) to differ from tuned batch index ({tuned_bi})"
    );
    assert!(
        runtime_plan.batches[runtime_bi]
            .steps
            .clone()
            .any(|si| matches!(runtime_plan.steps[si].kind, Some(StepKind::Hot(n)) if n == fail_shard_num))
    );

    // Unknown bundle or shard returns None.
    assert_eq!(resolve_fail_batch_index(&runtime_plan, "other", fail_shard_num), None);
    assert_eq!(resolve_fail_batch_index(&runtime_plan, "b", u32::MAX), None);
}

#[test]
fn actual_observed_edge_path_preserves_baselines_cold_counters_and_8kib_retained_delta() {
    if run_in_isolated_single_test_process(
        "actual_observed_edge_path_preserves_baselines_cold_counters_and_8kib_retained_delta",
        Duration::from_secs(300),
    ) {
        return;
    }

    use picket_bundle::page::{PAGE_SIZE, PageReader};
    use picket_edge::bundles::pages::{FilePages, Owner};
    use picket_edge::metrics::Metrics;

    // --- Part 1: Pre-baseline staging + RssSampler readiness must NOT understate 8,192 B ---
    // Exercises the exact `prepare_activation` -> `RssSampler::start` -> `rss.start_window()` ->
    // `GLOBAL.start_window()` -> `publish_and_notify` path against an out-of-process
    // `IsolatedMockCore` (zero mock-server threads or allocations in the measured process).
    {
        let core_ctrl = IsolatedMockCore::start();
        let mk = |tag: &str| {
            json!({
                "edge": {"id": "e-01", "name": tag, "platform": "debian"},
                "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
                "default_profile": "default",
                "profiles": {"default": {"upstream_group": "g", "block": [], "block_response": {"type": "nxdomain", "ttl": 10}}},
                "upstreams": {"up1": {"proto": "udp", "address": "127.0.0.1:5353"}},
                "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                "bundles": {},
                "logging": {"spool_after_s": 1},
                "memory": {"bundle_budget_mib": 64, "overlay_budget_mib": 16}
            })
        };
        let _o1 = core_ctrl.set_config(&mk("ctrl-v1"));
        let rss = Arc::new(SharedRss::new());

        // 1a. Quiet case: zero negative drop & zero peak on out-of-process `activate_staged`.
        let prepared_q = prepare_activation(&core_ctrl, &mk("ctrl-v2"));
        let sampler_q = RssSampler::start(Arc::clone(&rss));
        let _start_r_q = rss.start_window();
        let start_h_q = GLOBAL.start_window();
        prepared_q.publish_and_notify(&core_ctrl);
        std::thread::sleep(Duration::from_millis(10));
        let q_stats = GLOBAL.take_batch_and_reset();
        sampler_q.finish();
        drop(prepared_q);
        assert_eq!(
            q_stats.min_bytes, start_h_q,
            "quiet pre-baseline staging dipped below baseline: start={start_h_q} stats={q_stats:?}"
        );
        assert_eq!(
            q_stats.peak_bytes - start_h_q,
            0,
            "quiet pre-baseline staging inflated peak: start={start_h_q} stats={q_stats:?}"
        );
        assert_eq!(q_stats.max_rise_bytes, 0);

        // 1b. Retained 8,192 B case: MUST report exact 8,192 B (never understated as 6,624 B).
        let prepared_r = prepare_activation(&core_ctrl, &mk("ctrl-v3"));
        let sampler_r = RssSampler::start(Arc::clone(&rss));
        let _start_r_r = rss.start_window();
        let start_h_r = GLOBAL.start_window();
        prepared_r.publish_and_notify(&core_ctrl);
        let retained_8k = vec![0x5Au8; 8192];
        std::hint::black_box(&retained_8k);
        std::thread::sleep(Duration::from_millis(10));
        let r_stats = GLOBAL.take_batch_and_reset();
        sampler_r.finish();
        drop(retained_8k);
        drop(prepared_r);
        assert_eq!(
            r_stats.min_bytes, start_h_r,
            "retained 8 KiB case dipped below baseline: start={start_h_r} stats={r_stats:?}"
        );
        assert_eq!(
            r_stats.peak_bytes - start_h_r,
            8192,
            "retained 8,192 B was understated/distorted: start={start_h_r} stats={r_stats:?}"
        );
        assert_eq!(r_stats.end_bytes - start_h_r, 8192);
        assert_eq!(r_stats.max_rise_bytes, 8192);

        drop(core_ctrl);
    }

    // --- Part 2: Real cold+hot Edge activation path + cold-counter ownership preservation ---
    let cold_part = cold_if(&["coldparent"]);
    let make_lines = |tag: &str, with_allow: bool| -> Vec<String> {
        let mut lines: Vec<String> = (0..64u32)
            .map(|i| format!("||edge-{tag}-{i:03}.plan153.example^"))
            .collect();
        lines.push("||coldparent.plan153.example^".to_owned());
        if with_allow {
            lines.push("@@||shop.coldparent.plan153.example^".to_owned());
        }
        lines
    };
    let v1_lines = make_lines("v1", false);
    let v2_lines = make_lines("v2", true);
    let v3_lines = make_lines("v3", true);
    let v1_refs: Vec<&str> = v1_lines.iter().map(String::as_str).collect();
    let v2_refs: Vec<&str> = v2_lines.iter().map(String::as_str).collect();
    let v3_refs: Vec<&str> = v3_lines.iter().map(String::as_str).collect();

    let b1 = build_sharded("b", &v1_refs, Some(&cold_part), 8);
    assert!(
        !b1.cold_keys.is_empty(),
        "test bundle must place coldparent.plan153.example in a cold shard"
    );
    let (h2, blobs2, hot2, cold2) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &v2_refs,
        Some(&cold_part),
        1,
    );
    let (h3, blobs3, _, _) = incremental(
        &h2,
        &blobs2,
        &hot2,
        &cold2,
        &v3_refs,
        Some(&cold_part),
        2,
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cold_page_path = rt.block_on(async {
        let up = FakeUpstream::plain(|m, _| {
            Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
        })
        .await;
        let core = IsolatedMockCore::start();
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("edge.json");
        let data = tmp.path().join("data");
        let run = tmp.path().join("run");
        write_edge_json_for_core(&config, &core, json!({}));

        let id1 = publish_isolated(&core, &b1.head, &b1.blobs);
        let id2 = publish_isolated(&core, &h2, &blobs2);
        let id3 = publish_isolated(&core, &h3, &blobs3);
        let make_cfg = |head_id: &str| {
            json!({
                "edge": {"id": "e-01", "name": "real-cold-obs", "platform": "debian"},
                "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
                "default_profile": "default",
                "profiles": {"default": {"upstream_group": "g", "block": ["b"], "block_response": {"type": "nxdomain", "ttl": 10}}},
                "upstreams": {"up1": plain_upstream(&up, "udp")},
                "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                "bundles": {"b": head_id},
                "logging": {"spool_after_s": 1},
                "memory": {"bundle_budget_mib": 64, "overlay_budget_mib": 16}
            })
        };

        let witness_labels = vec![
            b"shop".to_vec(),
            b"coldparent".to_vec(),
            b"plan153".to_vec(),
            b"example".to_vec(),
        ];
        let rss = Arc::new(SharedRss::new());
        let observer = Arc::new(WitnessObserver::new(
            "b".into(),
            witness_labels.clone(),
            Arc::clone(&rss),
        ));

        let mut t = Tuning {
            platform: Some(picket_edge::paths::HostPlatform::Debian),
            clock: Some(picket_edge::clock::Clock::fixed(true)),
            update_result: Some(data.join("no-update-result.json")),
            service: Some(false),
            firmware_file: data.join("no-such-version-file"),
            ..Default::default()
        };
        t.bundles.step_by_step = true;
        t.bundles.observe = Some(Arc::clone(&observer) as Arc<dyn PublicationObserver>);
        t.firewall.socket = run.join("no-helper.sock");

        let o1 = core.set_config(&make_cfg(&id1));
        let running = service::start(
            Options {
                config: Some(config),
                data_dir: Some(data),
                runtime_dir: run,
            },
            t,
            |_| {},
        )
        .await
        .unwrap();

        assert!(
            support::wait_until(T, || activation_fully_applied(&running.edge, &o1)).await,
            "v1 did not finish full activation"
        );
        // Verify that the witness genuinely hits the cold bloom filter (requiring a cold page read
        // during `lookup_labels_full`), and capture `edge.metrics.cold` page_reads before `v1 -> v2`.
        let witness_slices: Vec<&[u8]> = witness_labels.iter().map(Vec::as_slice).collect();
        let cold_check_v1 = running
            .edge
            .active()
            .bundles
            .bundles
            .get("b")
            .unwrap()
            .lookup_labels(
                &witness_slices,
                &picket_rules::QueryCtx {
                    qtype: 1,
                    ..Default::default()
                },
            );
        assert_eq!(
            cold_check_v1.cold,
            picket_bundle::matcher::ColdCheck::Needed,
            "witness must trigger a real cold-shard probe during WitnessObserver::published"
        );
        let cold_reads_before_v2 = running
            .edge
            .metrics
            .cold
            .snapshot(|c| c.page_reads.load(Ordering::Relaxed))
            .get("b")
            .copied()
            .unwrap_or(0);

        // 2a. Quiet real Edge layered activation (`v1 -> v2`) with cold shard witness probes.
        let prepared2 = prepare_activation(&core, &make_cfg(&id2));
        let o2 = prepared2.object_id.clone();
        let sampler2 = RssSampler::start(Arc::clone(&rss));
        let start_rss2 = rss.start_window();
        let start_heap2 = GLOBAL.start_window();
        observer.arm(&o2, true, start_heap2, start_rss2);
        prepared2.publish_and_notify(&core);

        assert!(
            support::wait_until(T, || {
                let a = running.edge.active();
                a.object_id.as_deref() == Some(o2.as_str())
                    && a.versions.as_deref().is_some_and(|v| v.not_loaded.is_empty())
                    && observer.final_observed()
            })
            .await,
            "v2 did not converge"
        );
        sampler2.finish();
        let cap2 = observer.stop_and_take();
        drop(prepared2);

        assert!(
            running.edge.bundles.last_plan().is_none(),
            "testkit BundleManager::last_plan must stay None when WitnessObserver::planned is installed"
        );
        let (plan_obj2, plan2) = cap2
            .last_plan
            .as_ref()
            .expect("WitnessObserver::planned must capture v2 runtime ObjectPlan");
        assert_eq!(plan_obj2, &o2);
        assert_eq!(cap2.snaps.len(), plan2.batches.len());
        assert!(cap2.snaps.len() >= 2);
        assert!(
            cap2.snaps.iter().any(|s| s.layer_bytes > 0 && s.transition_heads >= 2),
            "expected layered intermediate publication with overrides.bin"
        );
        assert!(
            !cap2.snaps.iter().any(|s| s.witness_blocked.is_none()),
            "cold witness must complete cleanly without ColdCheck::Unchecked during layered publications"
        );
        assert!(
            !cap2.snaps.iter().any(|s| s.witness_blocked == Some(true)),
            "cold witness must NOT be false-blocked during layered intermediate publications"
        );
        // ReadOnlyPages must NOT have incremented or mutated product `edge.metrics.cold` across
        // all intermediate cold witness probes!
        let cold_reads_after_v2 = running
            .edge
            .metrics
            .cold
            .snapshot(|c| c.page_reads.load(Ordering::Relaxed))
            .get("b")
            .copied()
            .unwrap_or(0);
        assert_eq!(
            cold_reads_after_v2, cold_reads_before_v2,
            "observer witness probes mutated product edge.metrics.cold (before={cold_reads_before_v2}, after={cold_reads_after_v2}, batches={})",
            cap2.snaps.len()
        );
        // Exact continuity and activation-vs-batch peak reconciliation on real Edge activation.
        assert_eq!(cap2.snaps[0].batch_start_heap_bytes, start_heap2);
        for w in cap2.snaps.windows(2) {
            assert_eq!(
                w[1].batch_start_heap_bytes, w[0].pub_heap_bytes,
                "broken inter-batch heap continuity"
            );
        }
        let max_b_peak2 = cap2
            .snaps
            .iter()
            .map(|s| s.batch_peak_heap_bytes)
            .max()
            .unwrap();
        assert_eq!(cap2.final_peak_heap.unwrap(), max_b_peak2);
        assert_eq!(cap2.snaps[0].batch_start_rss_kib, start_rss2);
        let max_b_rss2 = cap2.snaps.iter().map(|s| s.batch_peak_rss_kib).max().unwrap();
        assert!(cap2.final_peak_rss_kib.unwrap() >= max_b_rss2);

        // Wait for v2's post-active prune/GC to finish before starting the v3 measurement window.
        assert!(
            support::wait_until(T, || activation_fully_applied(&running.edge, &o2)).await,
            "v2 did not finish post-active cleanup before v3; conv={:?}",
            running.edge.convergence.load()
        );

        // 2b. Retained 64 KiB across actual observed Edge activation (`v2 -> v3`).
        let prepared3 = prepare_activation(&core, &make_cfg(&id3));
        let o3 = prepared3.object_id.clone();
        let sampler3 = RssSampler::start(Arc::clone(&rss));
        let start_rss3 = rss.start_window();
        let start_heap3 = GLOBAL.start_window();
        observer.arm(&o3, true, start_heap3, start_rss3);
        let retained_64k = vec![0x3Cu8; 64 * 1024];
        std::hint::black_box(&retained_64k);
        prepared3.publish_and_notify(&core);

        assert!(
            support::wait_until(T, || {
                let a = running.edge.active();
                a.object_id.as_deref() == Some(o3.as_str())
                    && a.versions.as_deref().is_some_and(|v| v.not_loaded.is_empty())
                    && observer.final_observed()
            })
            .await,
            "v3 did not converge"
        );
        sampler3.finish();
        let cap3 = observer.stop_and_take();
        drop(retained_64k);
        drop(prepared3);
        assert!(
            running.edge.bundles.last_plan().is_none(),
            "testkit BundleManager::last_plan must stay None on v2->v3"
        );
        assert_eq!(
            cap3.last_plan.as_ref().map(|(id, _)| id.as_str()),
            Some(o3.as_str())
        );
        assert!(
            cap3.final_peak_heap.unwrap() - start_heap3 >= 64 * 1024,
            "actual observed Edge activation missed 64 KiB retained allocation: delta={}",
            cap3.final_peak_heap.unwrap() - start_heap3
        );
        assert_eq!(
            cap3.final_peak_heap.unwrap(),
            cap3.snaps
                .iter()
                .map(|s| s.batch_peak_heap_bytes)
                .max()
                .unwrap()
        );
        let cold_reads_after_v3 = running
            .edge
            .metrics
            .cold
            .snapshot(|c| c.page_reads.load(Ordering::Relaxed))
            .get("b")
            .copied()
            .unwrap_or(0);
        assert_eq!(
            cold_reads_after_v3, cold_reads_before_v2,
            "observer witness probes mutated product edge.metrics.cold during v2->v3 (before={cold_reads_before_v2}, after={cold_reads_after_v3})"
        );

        // Grab a real cold page file copy before shutting down so Part 3 can exercise real
        // `FilePages::read_page` -> `Metrics.cold.get()` in complete thread isolation.
        let cold_manifest =
            picket_bundle::head::Manifest::from_bytes(&blobs3[&h3.cold_shards[0].base]).unwrap();
        let cold_blob_id = cold_manifest.files[picket_bundle::head::COLD_PAGES]
            .blake3
            .clone();
        let pf = running
            .edge
            .bundles
            .pages
            .get(&cold_blob_id)
            .expect("cold shard page file must be registered in FilePages");
        let page_bytes = std::fs::read(&pf.path).unwrap();
        assert!(page_bytes.len() >= PAGE_SIZE);

        running.shutdown().await;
        drop(core);
        drop(up);
        (cold_blob_id, page_bytes)
    });
    rt.shutdown_timeout(Duration::from_secs(5));

    // --- Part 3: Real `FilePages` -> `edge.metrics.cold` (393 B) ownership & tracking test ---
    // Single-threaded after Tokio shutdown: verifies zero `-393 B` drift if a cold counter is
    // allocated under suppression and dropped outside, AND verifies real tracked cold reads ARE
    // tracked accurately and drop back to exact baseline.
    let (cold_id, cold_bytes) = cold_page_path;
    let tmp_cold = tempfile::tempdir().unwrap();
    let page_file = tmp_cold.path().join("cold.page");
    std::fs::write(&page_file, &cold_bytes).unwrap();
    let mut buf = [0u8; PAGE_SIZE];

    let live_before_suppressed_cold = GLOBAL.live_bytes();
    {
        let m = Metrics::new();
        let fp = FilePages::new(Arc::clone(&m));
        fp.register(
            &cold_id,
            page_file.clone(),
            Owner::Bundle(Arc::from("b")),
            Some(cold_bytes.len() as u64),
        );
        GLOBAL.without_tracking(|| {
            fp.read_page(&cold_id, 0, &mut buf).unwrap();
        });
        assert_eq!(
            m.cold
                .snapshot(|c| c.page_reads.load(Ordering::Relaxed))
                .get("b"),
            Some(&1)
        );
        // Drop `fp` and `m` OUTSIDE `without_tracking`: inline ownership tag prevents `-393 B` drift!
    }
    assert_eq!(
        GLOBAL.live_bytes(),
        live_before_suppressed_cold,
        "dropping real cold Edge counters allocated under without_tracking drifted GLOBAL.live_bytes()"
    );

    // Normal tracked product cold read MUST be tracked (> 0 B) and drop cleanly back to exact baseline.
    let live_before_tracked_cold = GLOBAL.live_bytes();
    {
        let m = Metrics::new();
        let fp = FilePages::new(Arc::clone(&m));
        fp.register(
            &cold_id,
            page_file.clone(),
            Owner::Bundle(Arc::from("b")),
            Some(cold_bytes.len() as u64),
        );
        let w_start = GLOBAL.start_window();
        fp.read_page(&cold_id, 0, &mut buf).unwrap();
        let w_after = GLOBAL.take_batch_and_reset();
        assert!(
            w_after.end_bytes > w_start,
            "tracked product FilePages::read_page must track real cold counter allocation"
        );
    }
    assert_eq!(
        GLOBAL.live_bytes(),
        live_before_tracked_cold,
        "dropping tracked cold Edge counters must return GLOBAL.live_bytes() to exact baseline"
    );
}

#[test]
fn isolated_mock_core_4mib_fetch_and_untracked_plan_controls() {
    if run_in_isolated_single_test_process(
        "isolated_mock_core_4mib_fetch_and_untracked_plan_controls",
        Duration::from_secs(300),
    ) {
        return;
    }

    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::TokioIo;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};

    #[derive(Debug)]
    struct AcceptMockServer;
    impl ServerCertVerifier for AcceptMockServer {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    // --- Part 1: Paired A/B control for 4 MiB blob serving (out-of-process `IsolatedMockCore` vs
    //     in-process `support::MockCore`) ---
    // Serving a 4 MiB blob in-process via `support::MockCore` (`s.objects.get(key).cloned()`)
    // induces >= 4 MiB (~4.29 MB) tracked heap peak + OS RSS in the measured process without Edge
    // doing anything. With `IsolatedMockCore` in a child OS process, streaming the exact same
    // 4 MiB blob over TLS 1.3 keeps parent `PeakAlloc` peak < 512 KiB and RSS delta < 2 MiB.
    const BLOB_LEN: usize = 4 * 1024 * 1024;
    let payload: Vec<u8> = (0..BLOB_LEN)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8)
        .collect();
    let expected_hash = blake3::hash(&payload);

    let measure_streaming_fetch = |addr: String| -> (usize, blake3::Hash, u64, u64) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let res = rt.block_on(async {
            let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            let cert = params.self_signed(&kp).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptMockServer))
                .with_client_auth_cert(
                    vec![cert.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())),
                )
                .unwrap();
            tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
            let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
            let tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                .max_buf_size(64 * 1024)
                .handshake(TokioIo::new(tls))
                .await
                .unwrap();
            let conn_task = tokio::spawn(async move {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test client HTTP/1.1 connection closes when sender drops"
                )]
                let _ = conn.await;
            });

            // Warm the keep-alive TLS + HTTP/1.1 session before opening the measured window.
            let warm_req = http::Request::builder()
                .method("GET")
                .uri("/objects/blobs/warmup")
                .header(http::header::HOST, "localhost")
                .body(Empty::<bytes::Bytes>::new())
                .unwrap();
            let warm_resp = sender.send_request(warm_req).await.unwrap();
            assert_eq!(warm_resp.status(), 200);
            let warm_body = warm_resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&warm_body[..], b"plan153-warmup!!");

            let rss = Arc::new(SharedRss::new());
            let sampler = RssSampler::start(Arc::clone(&rss));
            let start_rss = rss.start_window();
            let start_heap = GLOBAL.start_window();

            let req = http::Request::builder()
                .method("GET")
                .uri("/objects/blobs/control-4mib")
                .header(http::header::HOST, "localhost")
                .body(Empty::<bytes::Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), 200);
            let mut body = resp.into_body();
            let mut hasher = blake3::Hasher::new();
            let mut total = 0usize;
            while let Some(frame) = body.frame().await {
                let frame = frame.unwrap();
                if let Some(chunk) = frame.data_ref() {
                    total += chunk.len();
                    hasher.update(chunk);
                }
            }

            let heap_stats = GLOBAL.take_batch_and_reset();
            let rss_stats = rss.take_batch();
            sampler.finish();
            drop(sender);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test client connection task completes on sender drop"
            )]
            let _ = conn_task.await;

            (
                total,
                hasher.finalize(),
                (heap_stats.peak_bytes - start_heap).max(0) as u64,
                rss_stats.peak_rss_kib.saturating_sub(start_rss) * 1024,
            )
        });
        rt.shutdown_timeout(Duration::from_secs(5));
        res
    };

    // 1a. Out-of-process `IsolatedMockCore`:
    let core = IsolatedMockCore::start();
    assert_ne!(core.pid, std::process::id());
    core.put_object("blobs/warmup", b"plan153-warmup!!");
    core.put_object("blobs/control-4mib", &payload);
    let iso_addr = core
        .url
        .strip_prefix("https://")
        .expect("core url must be https://")
        .to_owned();
    let (got_bytes, got_hash, fetch_heap_peak, fetch_rss_delta) = measure_streaming_fetch(iso_addr);
    drop(core);

    assert_eq!(got_bytes, BLOB_LEN);
    assert_eq!(got_hash, expected_hash);
    assert!(
        fetch_heap_peak < 512 * 1024,
        "4 MiB blob fetch from IsolatedMockCore inflated parent PeakAlloc to {fetch_heap_peak} B (expected < 512 KiB)"
    );
    assert!(
        fetch_rss_delta < 2 * 1024 * 1024,
        "4 MiB blob fetch from IsolatedMockCore inflated parent RSS by {fetch_rss_delta} B (expected < 2 MiB)"
    );

    // 1b. Paired in-process `support::MockCore` control (proves the defect IsolatedMockCore fixes):
    let inproc_heap_peak = {
        let rt_srv = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let inproc = rt_srv.block_on(support::MockCore::start());
        inproc.with(|s| {
            s.objects
                .insert("blobs/warmup".into(), b"plan153-warmup!!".to_vec());
            s.objects.insert("blobs/control-4mib".into(), payload);
        });
        let inproc_addr = inproc
            .url()
            .strip_prefix("https://")
            .unwrap()
            .to_owned();
        let (b, h, peak, _rss) = measure_streaming_fetch(inproc_addr);
        assert_eq!(b, BLOB_LEN);
        assert_eq!(h, expected_hash);
        drop(inproc);
        rt_srv.shutdown_timeout(Duration::from_secs(5));
        peak
    };
    assert!(
        inproc_heap_peak >= BLOB_LEN as u64,
        "paired in-process MockCore control expected >= 4 MiB tracked heap peak, got {inproc_heap_peak} B"
    );

    // --- Part 2: `WitnessObserver::planned` excludes testkit `ObjectPlan` clone (~7+ KB) while
    //     real product `plan_object` construction remains fully tracked ---
    // Runs strictly single-threaded after Tokio shutdown so exact 0 B checks have zero noise.
    let v1_lines: Vec<String> = (0..320u32)
        .map(|i| format!("||plan-ctrl-old-{i:04}.plan153.example^"))
        .collect();
    let v2_lines: Vec<String> = (0..320u32)
        .map(|i| format!("||plan-ctrl-new-{i:04}.plan153.example^"))
        .collect();
    let refs1: Vec<&str> = v1_lines.iter().map(String::as_str).collect();
    let refs2: Vec<&str> = v2_lines.iter().map(String::as_str).collect();
    let b1 = build_sharded("b", &refs1, None, 2);
    let (h2, _blobs2, _, _) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &refs2,
        None,
        1,
    );
    let (b1_id, b1_loaded) = load_mem_bundle(&b1.head, &b1.blobs);
    let runtime_plan = plan_transition(&b1_id, &b1_loaded, &b1.head, &h2, &[], 64, false, true);

    let plan_clone_bytes = {
        let before = GLOBAL.live_bytes();
        let cloned = runtime_plan.clone();
        std::hint::black_box(&cloned);
        let delta = GLOBAL.live_bytes() - before;
        drop(cloned);
        delta
    };
    assert!(
        plan_clone_bytes >= 6 * 1024,
        "expected multi-shard ObjectPlan clone >= 6 KiB to exercise testkit last_plan copy, got {plan_clone_bytes} B"
    );

    // 2a. `WitnessObserver::planned` consumes the plan inside `GLOBAL.without_tracking` -> exact 0 B!
    let rss_noop = Arc::new(SharedRss::with_io(
        Box::new(|| (10_000, 10_000)),
        Box::new(|| Ok(())),
    ));
    let obs = WitnessObserver::new("b".into(), vec![], rss_noop);
    let live_before = GLOBAL.live_bytes();
    let w_start = GLOBAL.start_window();
    obs.arm("obj-plan-ctrl", true, w_start, 10_000);
    assert!(
        obs.planned("obj-plan-ctrl", Some("attempt-ctrl"), &runtime_plan),
        "WitnessObserver::planned must return true so BundleManager skips testkit self.last_plan"
    );
    let obs_stats = GLOBAL.take_batch_and_reset();
    let obs_cap = obs.stop_and_take();
    assert_eq!(
        obs_stats.peak_bytes - w_start,
        0,
        "WitnessObserver::planned leaked tracked heap peak: {obs_stats:?}"
    );
    assert_eq!(obs_stats.max_rise_bytes, 0);
    assert_eq!(obs_stats.end_bytes, w_start);
    let (cap_id, cap_plan) = obs_cap
        .last_plan
        .as_ref()
        .expect("WitnessObserver::planned must retain runtime ObjectPlan");
    assert_eq!(cap_id, "obj-plan-ctrl");
    assert_eq!(cap_plan.batches.len(), runtime_plan.batches.len());
    drop(obs_cap);
    assert_eq!(
        GLOBAL.live_bytes(),
        live_before,
        "dropping WitnessObserver::planned capture drifted GLOBAL.live_bytes()"
    );

    // 2b. Real product `plan_object` construction remains fully tracked (>= `plan_clone_bytes`)!
    let prod_start = GLOBAL.start_window();
    let prod_plan = plan_transition(&b1_id, &b1_loaded, &b1.head, &h2, &[], 64, false, true);
    std::hint::black_box(&prod_plan);
    let prod_stats = GLOBAL.take_batch_and_reset();
    drop(prod_plan);
    assert!(
        prod_stats.peak_bytes - prod_start >= plan_clone_bytes,
        "real product plan_object allocation was suppressed: peak_delta={} expected>={plan_clone_bytes}",
        prod_stats.peak_bytes - prod_start
    );
    assert_eq!(
        GLOBAL.live_bytes(),
        live_before,
        "dropping real product ObjectPlan must return GLOBAL.live_bytes() to exact baseline"
    );

    // Print diagnostics strictly AFTER all exact `GLOBAL.live_bytes()` checks so libtest capture
    // buffering cannot perturb exact-byte assertions.
    eprintln!(
        "isolated mock control: 4 MiB fetch inproc PeakAlloc={inproc_heap_peak} B vs isolated PeakAlloc={fetch_heap_peak} B (RSS_delta={fetch_rss_delta} B); ObjectPlan clone={plan_clone_bytes} B excluded by WitnessObserver::planned (0 B tracked)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_fallback_and_consumed_plan_clears_stale_manager_last_plan() {
    #[derive(Debug)]
    struct TogglePlanObserver {
        consume: AtomicBool,
        consumed_plan: Mutex<Option<(String, ObjectPlan)>>,
    }

    impl PublicationObserver for TogglePlanObserver {
        fn planned(&self, object_id: &str, _attempt_id: Option<&str>, plan: &ObjectPlan) -> bool {
            if !self.consume.load(Ordering::Acquire) {
                return false;
            }
            GLOBAL.without_tracking(|| {
                *self.consumed_plan.lock().unwrap() = Some((object_id.to_owned(), plan.clone()));
            });
            true
        }

        fn published(&self, _edge: &Edge, _state: &ActiveState) {}
    }

    let make_lines = |tag: &str| -> Vec<String> {
        (0..48u32)
            .map(|i| format!("||toggle-{tag}-{i:03}.plan153.example^"))
            .collect()
    };
    let v1_lines = make_lines("v1");
    let v2_lines = make_lines("v2");
    let v3_lines = make_lines("v3");
    let v1_refs: Vec<&str> = v1_lines.iter().map(String::as_str).collect();
    let v2_refs: Vec<&str> = v2_lines.iter().map(String::as_str).collect();
    let v3_refs: Vec<&str> = v3_lines.iter().map(String::as_str).collect();

    let b1 = build_sharded("b", &v1_refs, None, 16);
    let (h2, blobs2, hot2, cold2) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &v2_refs,
        None,
        1,
    );
    let (h3, blobs3, _, _) = incremental(&h2, &blobs2, &hot2, &cold2, &v3_refs, None, 2);

    let up = FakeUpstream::plain(|m, _| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
    })
    .await;
    let core = IsolatedMockCore::start();
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("edge.json");
    let data = tmp.path().join("data");
    let run = tmp.path().join("run");
    write_edge_json_for_core(&config, &core, json!({}));

    let id1 = publish_isolated(&core, &b1.head, &b1.blobs);
    let id2 = publish_isolated(&core, &h2, &blobs2);
    let id3 = publish_isolated(&core, &h3, &blobs3);
    let make_cfg = |head_id: &str| {
        json!({
            "edge": {"id": "e-01", "name": "toggle-plan", "platform": "debian"},
            "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
            "default_profile": "default",
            "profiles": {"default": {"upstream_group": "g", "block": ["b"], "block_response": {"type": "nxdomain", "ttl": 10}}},
            "upstreams": {"up1": plain_upstream(&up, "udp")},
            "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
            "bundles": {"b": head_id},
            "logging": {"spool_after_s": 1},
            "memory": {"bundle_budget_mib": 64, "overlay_budget_mib": 16}
        })
    };

    let obs = Arc::new(TogglePlanObserver {
        consume: AtomicBool::new(false),
        consumed_plan: Mutex::new(None),
    });
    let mut t = Tuning {
        platform: Some(picket_edge::paths::HostPlatform::Debian),
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        update_result: Some(data.join("no-update-result.json")),
        service: Some(false),
        firmware_file: data.join("no-such-version-file"),
        ..Default::default()
    };
    t.bundles.step_by_step = true;
    t.bundles.observe = Some(Arc::clone(&obs) as Arc<dyn PublicationObserver>);
    t.firewall.socket = run.join("no-helper.sock");

    // 1. Activation v1 with `consume = false`: fallback `BundleManager::last_plan` MUST record `o1`.
    let o1 = core.set_config(&make_cfg(&id1));
    let running = service::start(
        Options {
            config: Some(config),
            data_dir: Some(data),
            runtime_dir: run,
        },
        t,
        |_| {},
    )
    .await
    .unwrap();

    assert!(
        support::wait_until(T, || activation_fully_applied(&running.edge, &o1)).await,
        "v1 did not load"
    );
    assert_eq!(
        running
            .edge
            .bundles
            .last_plan()
            .as_ref()
            .map(|(id, _)| id.as_str()),
        Some(o1.as_str()),
        "v1 fallback last_plan must hold o1 when observer returns false"
    );
    assert!(obs.consumed_plan.lock().unwrap().is_none());

    // 2. Activation v2 with `consume = true`: observer consumes `o2` AND older manager fallback
    //    (`o1`) MUST be cleared to `None` (regression guard for superseded `self.last_plan`).
    obs.consume.store(true, Ordering::Release);
    let p2 = prepare_activation(&core, &make_cfg(&id2));
    let o2 = p2.object_id.clone();
    p2.publish_and_notify(&core);
    assert!(
        support::wait_until(T, || activation_fully_applied(&running.edge, &o2)).await,
        "v2 did not load"
    );
    assert!(
        running.edge.bundles.last_plan().is_none(),
        "consuming v2 via observer.planned must clear stale v1 fallback in BundleManager::last_plan"
    );
    assert_eq!(
        obs.consumed_plan
            .lock()
            .unwrap()
            .as_ref()
            .map(|(id, _)| id.as_str()),
        Some(o2.as_str()),
        "observer must receive o2 plan when consume=true"
    );

    // 3. Activation v3 back to `consume = false`: fallback `BundleManager::last_plan` populates `o3`
    //    again while observer keeps its earlier consumed record untouched.
    obs.consume.store(false, Ordering::Release);
    let p3 = prepare_activation(&core, &make_cfg(&id3));
    let o3 = p3.object_id.clone();
    p3.publish_and_notify(&core);
    assert!(
        support::wait_until(T, || activation_fully_applied(&running.edge, &o3)).await,
        "v3 did not load"
    );
    assert_eq!(
        running
            .edge
            .bundles
            .last_plan()
            .as_ref()
            .map(|(id, _)| id.as_str()),
        Some(o3.as_str()),
        "v3 fallback last_plan must hold o3 when observer returns false again"
    );

    running.shutdown().await;
    drop(core);
    drop(up);
}

#[test]
fn isolated_mock_core_and_rss_sampler_lifecycle_cleanup_on_drop_and_early_failures() {
    if run_in_isolated_single_test_process(
        "isolated_mock_core_and_rss_sampler_lifecycle_cleanup_on_drop_and_early_failures",
        Duration::from_secs(300),
    ) {
        return;
    }

    // --- Part A: `RssSampler` stops & joins cleanly on Drop, panic unwind, AND explicit finish,
    //     preserving exact-byte `PeakAlloc` boundaries with 0 reads after drop! ---
    let reads = Arc::new(AtomicUsize::new(0));
    let reads_cb = Arc::clone(&reads);
    let rss = Arc::new(SharedRss::with_io(
        Box::new(move || {
            reads_cb.fetch_add(1, Ordering::Relaxed);
            (10_000, 10_000)
        }),
        Box::new(|| Ok(())),
    ));
    let wait_for_reads = |target: usize| {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while reads.load(Ordering::Relaxed) < target && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
    };

    // A1. Plain `drop(sampler)` (without calling `finish()`): MUST stop immediately (0 reads after).
    reads.store(0, Ordering::Relaxed);
    {
        let _sampler = RssSampler::start(Arc::clone(&rss));
        wait_for_reads(2);
        assert!(
            reads.load(Ordering::Relaxed) >= 2,
            "sampler must perform live reads while active"
        );
    }
    let reads_at_drop = reads.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(60));
    let reads_after_drop = reads.load(Ordering::Relaxed);
    assert_eq!(
        reads_after_drop, reads_at_drop,
        "RssSampler continued reading after Drop ({} extra reads in 60ms)",
        reads_after_drop - reads_at_drop
    );

    // A2. Panic unwind while `RssSampler` is live: Drop MUST stop & join cleanly (0 reads after).
    reads.store(0, Ordering::Relaxed);
    let rss_unwind = Arc::clone(&rss);
    let reads_unwind = Arc::clone(&reads);
    let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _sampler = RssSampler::start(rss_unwind);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while reads_unwind.load(Ordering::Relaxed) < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("expected unwind while RssSampler is live");
    }));
    assert!(unwind_res.is_err());
    let reads_at_unwind = reads.load(Ordering::Relaxed);
    assert!(reads_at_unwind >= 2);
    std::thread::sleep(Duration::from_millis(60));
    let reads_after_unwind = reads.load(Ordering::Relaxed);
    assert_eq!(
        reads_after_unwind, reads_at_unwind,
        "RssSampler continued reading after panic unwind ({} extra reads in 60ms)",
        reads_after_unwind - reads_at_unwind
    );

    // A3. Explicit `finish()` path: 0 reads after finish.
    reads.store(0, Ordering::Relaxed);
    let sampler_fin = RssSampler::start(Arc::clone(&rss));
    wait_for_reads(2);
    sampler_fin.finish();
    let reads_at_fin = reads.load(Ordering::Relaxed);
    assert!(reads_at_fin >= 2);
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!(
        reads.load(Ordering::Relaxed),
        reads_at_fin,
        "RssSampler continued reading after finish()"
    );

    // A4. Exact-byte `PeakAlloc` boundary stability across `RssSampler::start` + `drop(sampler)`:
    //     zero tracked heap peak, rise, or live-byte drift.
    let live_before = GLOBAL.live_bytes();
    let w_start = GLOBAL.start_window();
    {
        let _s = RssSampler::start(Arc::clone(&rss));
        std::thread::sleep(Duration::from_millis(10));
    }
    let w_stats = GLOBAL.take_batch_and_reset();
    assert_eq!(
        w_stats.peak_bytes - w_start,
        0,
        "RssSampler start+drop leaked tracked heap peak: {w_stats:?}"
    );
    assert_eq!(w_stats.max_rise_bytes, 0);
    assert_eq!(w_stats.end_bytes, w_start);
    assert_eq!(GLOBAL.live_bytes(), live_before);

    // --- Part B: `IsolatedMockCore` `ChildGuard` reaps subprocess on ALL early failure paths AND
    //     normal drop (zero lingering orphans and zero unreaped zombies in `/proc/<pid>`) ---
    let assert_pid_reaped = |pid: u32, label: &str| {
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        let stat_path = proc_dir.join("stat");
        assert!(
            !stat_path.exists(),
            "{label}: child pid {pid} was NOT reaped (still exists in /proc: {:?})",
            std::fs::read_to_string(&stat_path)
        );
    };

    for (fault_mode, expected_err) in [
        ("eof_before_ready", "EOF"),
        ("eof_and_exit", "EOF"),
        ("invalid_banner", "invalid isolated MockCore ready banner"),
        ("hang_before_connect", "timed out waiting for isolated MockCore child to connect"),
        ("hang_before_ready", "read isolated MockCore ready banner"),
    ] {
        let res = IsolatedMockCore::try_start_with_fault(
            Some(fault_mode),
            Duration::from_millis(250),
            Duration::from_millis(250),
        );
        let Err((maybe_pid, err_msg)) = res else {
            panic!("{fault_mode}: expected handshake failure, but start succeeded");
        };
        assert!(
            err_msg.contains(expected_err),
            "{fault_mode}: expected error containing {expected_err:?}, got {err_msg:?}"
        );
        let pid = maybe_pid.unwrap_or_else(|| panic!("{fault_mode}: expected spawned child pid"));
        assert_pid_reaped(pid, fault_mode);
    }

    // Normal lifecycle path: spawn, serve RPC, drop -> child cleanly reaped!
    let normal_pid = {
        let core = IsolatedMockCore::start();
        let pid = core.pid;
        assert_ne!(pid, std::process::id());
        core.put_object("blobs/lifecycle-check", b"ok");
        assert!(core.has_object("blobs/lifecycle-check"));
        pid
    };
    assert_pid_reaped(normal_pid, "normal_drop");
}

#[test]
fn witness_lookup_outcome_rejects_incomplete_cold_checks_and_observer_binds_single_attempt() {
    use picket_bundle::matcher::{ColdCheck, Decision};
    use picket_rules::matcher::Outcome;

    // 1. ColdCheck::Unchecked / ColdCheck::Needed on non-blocking hot outcome MUST return None
    //    (incomplete witness), NEVER Some(false), while Outcome::Block stays Some(true).
    assert_eq!(
        witness_lookup_outcome(&Decision {
            outcome: Outcome::None,
            reason: None,
            cold: ColdCheck::Unchecked {
                refetch: vec!["s0.pages".into()],
            },
        }),
        None
    );
    assert_eq!(
        witness_lookup_outcome(&Decision {
            outcome: Outcome::None,
            reason: None,
            cold: ColdCheck::Needed,
        }),
        None
    );
    assert_eq!(
        witness_lookup_outcome(&Decision {
            outcome: Outcome::Allow,
            reason: None,
            cold: ColdCheck::Unchecked { refetch: vec![] },
        }),
        None
    );
    assert_eq!(
        witness_lookup_outcome(&Decision {
            outcome: Outcome::None,
            reason: None,
            cold: ColdCheck::Clear,
        }),
        Some(false)
    );
    assert_eq!(
        witness_lookup_outcome(&Decision {
            outcome: Outcome::None,
            reason: None,
            cold: ColdCheck::NotApplicable,
        }),
        Some(false)
    );
    assert_eq!(
        witness_lookup_outcome(&Decision {
            outcome: Outcome::Block,
            reason: None,
            cold: ColdCheck::Matched,
        }),
        Some(true)
    );
    assert_eq!(
        witness_lookup_outcome(&Decision {
            outcome: Outcome::Block,
            reason: None,
            cold: ColdCheck::Unchecked { refetch: vec![] },
        }),
        Some(true)
    );

    // 2. WitnessObserver::planned binds capture to the first attempt_id for target_object and
    //    freezes capture immediately if a retry starts with a different attempt_id.
    let rss = Arc::new(SharedRss::new());
    let observer = WitnessObserver::new("b".into(), vec![b"example".to_vec()], rss);
    observer.arm("obj-retry", false, 0, 100);
    let plan_attempt_1 = ObjectPlan {
        budget: 100,
        reserve: 2,
        start: 10,
        steady: 12,
        overlays: 0,
        overlay_budget: 0,
        detach: Vec::new(),
        staged_sets: false,
        all_at_once: false,
        step_by_step: false,
        modes: BTreeMap::new(),
        tainted: Default::default(),
        outcome: picket_edge::bundles::plan::object::Outcome::Normal,
        steps: Vec::new(),
        batches: Vec::new(),
    };
    let plan_attempt_2 = ObjectPlan {
        budget: 200,
        reserve: 4,
        start: 20,
        steady: 24,
        overlays: 0,
        overlay_budget: 0,
        detach: Vec::new(),
        staged_sets: false,
        all_at_once: false,
        step_by_step: false,
        modes: BTreeMap::new(),
        tainted: Default::default(),
        outcome: picket_edge::bundles::plan::object::Outcome::Normal,
        steps: Vec::new(),
        batches: Vec::new(),
    };
    assert!(observer.planned("obj-retry", Some("attempt-1"), &plan_attempt_1));
    assert_eq!(observer.captured_attempt_id().as_deref(), Some("attempt-1"));
    // A second attempt (retry) for the SAME target object must freeze attempt-1 without overwriting.
    assert!(observer.planned("obj-retry", Some("attempt-2"), &plan_attempt_2));
    let cap = observer.stop_and_take();
    assert_eq!(cap.attempt_id.as_deref(), Some("attempt-1"));
    let (obj, captured_plan) = cap.last_plan.expect("attempt-1 plan preserved");
    assert_eq!(obj, "obj-retry");
    assert_eq!(captured_plan.budget, 100);
}
