//! Plan 153 §5.2 / §7 exact in-process verification harness:
//! - Uses `StatsAlloc` with `bytes_allocated - bytes_deallocated` (fixing the `bytes_reallocated`
//!   double-count in `apps/picket-edge/tests/peak.rs`, matching `crates/picket-bundle/tests/peak.rs`).
//! - Uses `PublicationObserver` (`Tuning.bundles.observe`) and `edge.bundles.executed()` to prove:
//!   1. Layered activation genuinely attaches and serves `overrides.bin` on intermediate publications
//!      (`Bundle::layer_bytes() > 0`, `BundleParts.transition.len() == 2`),
//!   2. The witness (`shop.<cold-parent>`) is NOT false-blocked at ANY intermediate publication,
//!   3. `executed().ran == executed().approved` and `executed().divergences.is_empty()`,
//!   4. Aligned whole-activation AND per-batch boundary live heap / RSS / accounted-memory checks
//!      against `ObjectPlan` (`Batch::peak - plan.start` for activation-level peaks, `Batch::peak -
//!      Batch::start` for each individual batch and joining batches with `steps >= 2`, and
//!      `Bundle::memory_of` vs `Batch::end`) across tight, intermediate (128 MiB), and UniFi-default
//!      (384 MiB) budgets,
//!   5. Exact mid-activation revert verification (`verify_revert_publications`) proving how many
//!      forward shard-swap batches published before 404, how many reverse `"revert ..."` batches ran,
//!      and unconditional zero fallback fetches of ANY old object (target, companions, or old head).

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
    clippy::type_complexity,
    reason = "standalone measurement harness"
)]

mod bundlekit;
mod dnsh;
mod support;

use std::alloc::System;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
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
use serde_json::{Value, json};
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

const MIB: u64 = 1 << 20;
const T: Duration = Duration::from_secs(120);

/// Exact live heap bytes: `bytes_allocated - bytes_deallocated` (NO `bytes_reallocated` double-count).
fn live_heap() -> isize {
    let s = GLOBAL.stats();
    s.bytes_allocated as isize - s.bytes_deallocated as isize
}

fn proc_rss_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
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

struct BatchTracker {
    min_heap: isize,
    peak_after_min_heap: isize,
    max_rise_heap: isize,
    min_rss_kib: u64,
    peak_after_min_rss_kib: u64,
    max_rise_rss_kib: u64,
}

impl BatchTracker {
    fn new(h: isize, r: u64) -> Self {
        Self {
            min_heap: h,
            peak_after_min_heap: h,
            max_rise_heap: 0,
            min_rss_kib: r,
            peak_after_min_rss_kib: r,
            max_rise_rss_kib: 0,
        }
    }

    fn record(&mut self, h: isize, r: u64) {
        if h < self.min_heap {
            self.min_heap = h;
            self.peak_after_min_heap = h;
        } else if h > self.peak_after_min_heap {
            self.peak_after_min_heap = h;
        }
        let rise_h = h - self.min_heap;
        if rise_h > self.max_rise_heap {
            self.max_rise_heap = rise_h;
        }
        if r < self.min_rss_kib {
            self.min_rss_kib = r;
            self.peak_after_min_rss_kib = r;
        } else if r > self.peak_after_min_rss_kib {
            self.peak_after_min_rss_kib = r;
        }
        let rise_r = r.saturating_sub(self.min_rss_kib);
        if rise_r > self.max_rise_rss_kib {
            self.max_rise_rss_kib = rise_r;
        }
    }
}

struct SharedPeaks {
    global_peak_heap: AtomicIsize,
    global_peak_rss_kib: AtomicU64,
    batch: Mutex<BatchTracker>,
}

impl SharedPeaks {
    fn new(h: isize, r: u64) -> Self {
        Self {
            global_peak_heap: AtomicIsize::new(h),
            global_peak_rss_kib: AtomicU64::new(r),
            batch: Mutex::new(BatchTracker::new(h, r)),
        }
    }

    fn record(&self, h: isize, r: u64) {
        self.global_peak_heap.fetch_max(h, Ordering::Relaxed);
        self.global_peak_rss_kib.fetch_max(r, Ordering::Relaxed);
        self.batch.lock().unwrap().record(h, r);
    }

    /// Snapshot the current batch's post-trough `(min_heap, peak_after_min_heap, max_rise_heap,
    /// min_rss_kib, peak_after_min_rss_kib, max_rise_rss_kib)` inclusive of `(cur_h, cur_r)`,
    /// then reset batch tracking to `(cur_h, cur_r)` for the next batch.
    /// Tracking trough-to-subsequent-peak (`max_{t1 <= t2} (H[t2] - H[t1])`) prevents the prior
    /// batch's pre-`wait_all_freed` tail from contaminating the next batch's measured rise.
    fn take_batch_and_reset(&self, cur_h: isize, cur_r: u64) -> (isize, isize, isize, u64, u64, u64) {
        self.global_peak_heap.fetch_max(cur_h, Ordering::Relaxed);
        self.global_peak_rss_kib.fetch_max(cur_r, Ordering::Relaxed);
        let mut g = self.batch.lock().unwrap();
        g.record(cur_h, cur_r);
        let out = (
            g.min_heap,
            g.peak_after_min_heap,
            g.max_rise_heap,
            g.min_rss_kib,
            g.peak_after_min_rss_kib,
            g.max_rise_rss_kib,
        );
        *g = BatchTracker::new(cur_h, cur_r);
        out
    }
}

struct HeapSampler {
    stop: Arc<AtomicBool>,
    peaks: Arc<SharedPeaks>,
    thread: std::thread::JoinHandle<()>,
}

impl HeapSampler {
    fn start(peaks: Arc<SharedPeaks>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let p = Arc::clone(&peaks);
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                p.record(live_heap(), proc_rss_kib());
                std::thread::sleep(Duration::from_micros(500));
            }
        });
        Self {
            stop,
            peaks,
            thread,
        }
    }

    fn finish(self) -> (isize, u64) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.join().unwrap();
        let h = live_heap();
        let r = proc_rss_kib();
        (
            self.peaks.global_peak_heap.load(Ordering::Relaxed).max(h),
            self.peaks.global_peak_rss_kib.load(Ordering::Relaxed).max(r),
        )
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

#[derive(Debug, Clone)]
struct PubSnapshot {
    pub_index: usize,
    step_names: Vec<String>,
    total_accounted_bytes: usize,
    target_bundle_memory_usage: usize,
    layer_bytes: usize,
    transition_heads: usize,
    witness_blocked: Option<bool>,
    pub_heap_bytes: isize,
    pub_rss_kib: u64,
    batch_min_heap_bytes: isize,
    batch_peak_heap_bytes: isize,
    batch_max_rise_heap_bytes: isize,
    batch_min_rss_kib: u64,
    batch_peak_rss_kib: u64,
    batch_max_rise_rss_kib: u64,
}

struct WitnessObserver {
    bundle: String,
    witness_labels: Vec<Vec<u8>>,
    active: Arc<AtomicBool>,
    peaks: Arc<SharedPeaks>,
    snaps: Arc<Mutex<Vec<PubSnapshot>>>,
}

impl std::fmt::Debug for WitnessObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WitnessObserver")
            .field("bundle", &self.bundle)
            .finish()
    }
}

impl PublicationObserver for WitnessObserver {
    fn published(&self, edge: &Edge, state: &ActiveState) {
        if !self.active.load(Ordering::Relaxed) {
            return;
        }
        let cur_h = live_heap();
        let cur_r = proc_rss_kib();
        let (min_h, peak_h, rise_h, min_r, peak_r, rise_r) =
            self.peaks.take_batch_and_reset(cur_h, cur_r);
        let ran = edge.bundles.executed().ran;
        let pub_index = ran.len().saturating_sub(1);
        let step_names = ran.last().cloned().unwrap_or_default();
        let total_accounted = Bundle::memory_of(state.bundles.bundles.values().map(|b| &**b));

        let mut snaps = self.snaps.lock().unwrap();
        if let Some(b) = state.bundles.bundles.get(self.bundle.as_str()) {
            let trans = match b.versions() {
                BundleVersion::Parts(p) => p.transition.len(),
                BundleVersion::Plain(_) => 0,
            };
            let labels: Vec<&[u8]> = self.witness_labels.iter().map(Vec::as_slice).collect();
            let ctx = picket_rules::QueryCtx {
                qtype: 1,
                ..Default::default()
            };
            let out = match state.bundles.pages.as_deref() {
                Some(reader) => b.lookup_labels_full(&labels, &ctx, reader),
                None => b.lookup_labels(&labels, &ctx),
            };
            let blocked = matches!(out.outcome, picket_rules::matcher::Outcome::Block);
            snaps.push(PubSnapshot {
                pub_index,
                step_names,
                total_accounted_bytes: total_accounted,
                target_bundle_memory_usage: b.memory_usage(),
                layer_bytes: b.layer_bytes(),
                transition_heads: trans,
                witness_blocked: Some(blocked),
                pub_heap_bytes: cur_h,
                pub_rss_kib: cur_r,
                batch_min_heap_bytes: min_h,
                batch_peak_heap_bytes: peak_h,
                batch_max_rise_heap_bytes: rise_h,
                batch_min_rss_kib: min_r,
                batch_peak_rss_kib: peak_r,
                batch_max_rise_rss_kib: rise_r,
            });
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_layers_batches_and_reserve() {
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
        let core = support::MockCore::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("edge.json");
        let data = tmp.path().join("data");
        let run = tmp.path().join("run");
        support::write_edge_json(&config, Some(&core), json!({}));

        let id1 = publish(&core, &b1.head, &b1.blobs);
        let id2 = publish(&core, h2, blobs2);
        let mut comp_ids: Vec<(String, String, Head)> = Vec::new();
        for (cname, cb) in &comps {
            let cid = publish(&core, &cb.head, &cb.blobs);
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

        let obs_active = Arc::new(AtomicBool::new(false));
        let snaps = Arc::new(Mutex::new(Vec::new()));
        let peaks = Arc::new(SharedPeaks::new(live_heap(), proc_rss_kib()));
        let observer = Arc::new(WitnessObserver {
            bundle: "b".into(),
            witness_labels: witness_labels.clone(),
            active: Arc::clone(&obs_active),
            peaks: Arc::clone(&peaks),
            snaps: Arc::clone(&snaps),
        });

        let mut t = Tuning {
            platform: Some(picket_edge::paths::HostPlatform::Debian),
            clock: Some(picket_edge::clock::Clock::fixed(true)),
            update_result: Some(data.join("no-update-result.json")),
            service: Some(false),
            firmware_file: data.join("no-such-version-file"),
            ..Default::default()
        };
        t.bundles.step_by_step = false;
        t.bundles.observe = Some(observer);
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
            support::wait_until(T, || {
                let a = running.edge.active();
                a.object_id.as_deref() == Some(o1.as_str())
                    && a.versions
                        .as_deref()
                        .is_some_and(|v| v.not_loaded.is_empty())
            })
            .await,
            "{case_name}: v1 did not load; conv={:?}",
            running.edge.convergence.load()
        );

        let active_before = running.edge.active();
        let start_total_accounted =
            Bundle::memory_of(active_before.bundles.bundles.values().map(|b| &**b));
        let start_accounted = active_before
            .bundles
            .bundles
            .get("b")
            .unwrap()
            .memory_usage();

        let mut heads_map: HashMap<String, Head> = HashMap::new();
        heads_map.insert(id1.clone(), b1.head.clone());
        heads_map.insert(id2.clone(), h2.clone());
        for (_, cid, ch) in &comp_ids {
            heads_map.insert(cid.clone(), ch.clone());
        }
        let old_cfg = active_before.config.as_deref().unwrap();
        let mut next_cfg = old_cfg.clone();
        next_cfg.bundles.insert("b".into(), id2.clone());
        let target_plan_input = ActivationTarget {
            object_id: "plan-check".into(),
            config_version: active_before.config_version.clone().unwrap_or_default(),
            config_hash: active_before.config_hash.clone().unwrap_or_default(),
            config: Arc::new(next_cfg),
            config_changed: false,
            from_disk: false,
            attempt_id: None,
            cautious: false,
        };
        let planned = plan_object(&Start {
            target: &target_plan_input,
            old: Some(old_cfg),
            active: &active_before.bundles.bundles,
            heads: &heads_map,
            sets: &BTreeMap::new(),
            set_heads: &BTreeMap::new(),
            cold_ok: true,
            outside: 0,
            waitable: 0,
            leftover: false,
            step_by_step: false,
            split_staged: false,
        });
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
        drop(active_before);

        let start_heap = live_heap();
        let start_rss = proc_rss_kib();
        let _ = peaks.take_batch_and_reset(start_heap, start_rss);
        peaks.global_peak_heap.store(start_heap, Ordering::SeqCst);
        peaks.global_peak_rss_kib.store(start_rss, Ordering::SeqCst);

        obs_active.store(true, Ordering::SeqCst);
        let sampler = HeapSampler::start(Arc::clone(&peaks));

        let o2 = core.set_config(&make_cfg(&id2));
        core.changed(&o2);
        assert!(
            support::wait_until(T, || {
                let a = running.edge.active();
                a.object_id.as_deref() == Some(o2.as_str())
                    && a.versions
                        .as_deref()
                        .is_some_and(|v| v.not_loaded.is_empty())
            })
            .await,
            "{case_name}: v2 did not converge; conv={:?}",
            running.edge.convergence.load()
        );

        let (peak_heap, peak_rss) = sampler.finish();
        obs_active.store(false, Ordering::SeqCst);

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

        let captured = snaps.lock().unwrap().clone();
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
                !any_witness_blocked,
                "{case_name}: FALSE BLOCK of witness during intermediate layered publication!"
            );
        }

        // Build aligned per-batch boundary table matching `planned.batches[i]` with `captured[i]`.
        let mut prev_boundary_heap = start_heap;
        let mut prev_boundary_rss = start_rss;
        let mut per_batch_json = Vec::new();
        let mut max_joining_heap_excess_from_min: Option<i64> = None;
        let mut max_joining_rss_excess_from_min: Option<i64> = None;
        let mut max_all_batch_heap_excess_from_min = i64::MIN;
        let mut max_all_batch_rss_excess_from_min = i64::MIN;

        for (i, (b, obs)) in planned.batches.iter().zip(captured.iter()).enumerate() {
            let plan_batch_delta = b.peak.saturating_sub(b.start);
            let plan_peak_above_act_start = b.peak.saturating_sub(planned.start);
            let is_joining = b.steps.len() >= 2;
            let heap_delta_from_boundary = (obs.batch_peak_heap_bytes - prev_boundary_heap).max(0) as u64;
            let heap_delta_from_min = obs.batch_max_rise_heap_bytes.max(0) as u64;
            let rss_delta_from_boundary = obs.batch_peak_rss_kib.saturating_sub(prev_boundary_rss) * 1024;
            let rss_delta_from_min = obs.batch_max_rise_rss_kib * 1024;
            let heap_excess_from_min = heap_delta_from_min as i64 - plan_batch_delta as i64;
            let heap_excess_from_boundary = heap_delta_from_boundary as i64 - plan_batch_delta as i64;
            let rss_excess_from_min = rss_delta_from_min as i64 - plan_batch_delta as i64;
            let rss_excess_from_boundary = rss_delta_from_boundary as i64 - plan_batch_delta as i64;

            max_all_batch_heap_excess_from_min = max_all_batch_heap_excess_from_min.max(heap_excess_from_min);
            max_all_batch_rss_excess_from_min = max_all_batch_rss_excess_from_min.max(rss_excess_from_min);
            if is_joining {
                max_joining_heap_excess_from_min = Some(
                    max_joining_heap_excess_from_min
                        .map_or(heap_excess_from_min, |v| v.max(heap_excess_from_min)),
                );
                max_joining_rss_excess_from_min = Some(
                    max_joining_rss_excess_from_min
                        .map_or(rss_excess_from_min, |v| v.max(rss_excess_from_min)),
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
                "boundary_start_heap_bytes": prev_boundary_heap,
                "batch_min_heap_bytes": obs.batch_min_heap_bytes,
                "batch_peak_heap_bytes": obs.batch_peak_heap_bytes,
                "pub_end_heap_bytes": obs.pub_heap_bytes,
                "batch_heap_delta_from_boundary_bytes": heap_delta_from_boundary,
                "batch_heap_delta_from_min_bytes": heap_delta_from_min,
                "batch_heap_excess_vs_planned_delta_from_boundary_bytes": heap_excess_from_boundary,
                "batch_heap_excess_vs_planned_delta_from_min_bytes": heap_excess_from_min,
                "boundary_start_rss_kib": prev_boundary_rss,
                "batch_min_rss_kib": obs.batch_min_rss_kib,
                "batch_peak_rss_kib": obs.batch_peak_rss_kib,
                "pub_end_rss_kib": obs.pub_rss_kib,
                "batch_rss_delta_from_boundary_bytes": rss_delta_from_boundary,
                "batch_rss_delta_from_min_bytes": rss_delta_from_min,
                "batch_rss_excess_vs_planned_delta_from_boundary_bytes": rss_excess_from_boundary,
                "batch_rss_excess_vs_planned_delta_from_min_bytes": rss_excess_from_min,
                "reserve_covers_batch_heap_excess_from_min": heap_excess_from_min <= planned.reserve as i64,
                "reserve_covers_batch_rss_excess_from_min": rss_excess_from_min <= planned.reserve as i64,
            }));

            prev_boundary_heap = obs.pub_heap_bytes;
            prev_boundary_rss = obs.pub_rss_kib;
        }

        let batch_step_counts: Vec<usize> = executed.ran.iter().map(Vec::len).collect();
        let has_joining_batch = batch_step_counts.iter().any(|&c| c > 1);
        let reserve_bytes = (u64::from(tight_mib) * MIB) * 2 / 100;
        let end_state = running.edge.active();
        let end_total_accounted =
            Bundle::memory_of(end_state.bundles.bundles.values().map(|b| &**b));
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

        report_rows.push(json!({
            "case": case_name,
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
            "reserve_covers_activation_live_heap_excess": excess_live_heap_vs_activation_plan <= planned.reserve as i64,
            "start_rss_kib": start_rss,
            "peak_rss_kib": peak_rss,
            "delta_rss_bytes": delta_rss_bytes,
            "excess_rss_vs_activation_plan_peak_bytes": excess_rss_vs_activation_plan,
            "reserve_covers_activation_rss_excess": excess_rss_vs_activation_plan <= planned.reserve as i64,
            "max_all_batch_heap_excess_from_min_bytes": max_all_batch_heap_excess_from_min,
            "max_all_batch_rss_excess_from_min_bytes": max_all_batch_rss_excess_from_min,
            "max_joining_batch_heap_excess_from_min_bytes": max_joining_heap_excess_from_min,
            "max_joining_batch_rss_excess_from_min_bytes": max_joining_rss_excess_from_min,
            "reserve_covers_joining_batch_heap_excess": max_joining_heap_excess_from_min.map(|v| v <= planned.reserve as i64),
            "reserve_covers_joining_batch_rss_excess": max_joining_rss_excess_from_min.map(|v| v <= planned.reserve as i64),
            "per_batch_observations": per_batch_json,
        }));

        running.shutdown().await;
        core.with(|s| {
            s.objects.clear();
            s.by_id.clear();
        });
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
                let (fail_batch_idx, fail_shard_num, fail_blob) =
                    pick_revert_fail_blob(&label, &plan, &b1.blobs, target_head);

                let up = FakeUpstream::plain(|m, _| {
                    Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
                })
                .await;
                let core = support::MockCore::start().await;
                let tmp = tempfile::tempdir().unwrap();
                let config = tmp.path().join("edge.json");
                let data = tmp.path().join("data");
                let run = tmp.path().join("run");
                support::write_edge_json(&config, Some(&core), json!({}));

                let id1 = publish(&core, &b1.head, &b1.blobs);
                let id2 = publish(&core, target_head, target_blobs);
                let mut comp_ids: Vec<(String, String)> = Vec::new();
                for (cname, cb) in &comps {
                    let cid = publish(&core, &cb.head, &cb.blobs);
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

                let obs_active = Arc::new(AtomicBool::new(false));
                let snaps = Arc::new(Mutex::new(Vec::new()));
                let peaks = Arc::new(SharedPeaks::new(live_heap(), proc_rss_kib()));
                let observer = Arc::new(WitnessObserver {
                    bundle: "b".into(),
                    witness_labels: vec![
                        b"revert-witness-old".to_vec(),
                        b"plan153".to_vec(),
                        b"example".to_vec(),
                    ],
                    active: Arc::clone(&obs_active),
                    peaks: Arc::clone(&peaks),
                    snaps: Arc::clone(&snaps),
                });

                let mut t = Tuning {
                    platform: Some(picket_edge::paths::HostPlatform::Debian),
                    clock: Some(picket_edge::clock::Clock::fixed(true)),
                    update_result: Some(data.join("no-update-result.json")),
                    service: Some(false),
                    firmware_file: data.join("no-such-version-file"),
                    ..Default::default()
                };
                t.bundles.step_by_step = false;
                t.bundles.observe = Some(observer);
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
                    support::wait_until(T, || {
                        let a = running.edge.active();
                        a.object_id.as_deref() == Some(o1.as_str())
                            && a.versions
                                .as_deref()
                                .is_some_and(|v| v.not_loaded.is_empty())
                    })
                    .await,
                    "{label}: v1 did not load"
                );

                // Remove planned later-batch shard blob to force mid-activation revert!
                let fail_key = format!("blobs/{fail_blob}");
                core.with(|s| {
                    assert!(s.objects.remove(&fail_key).is_some(), "{label}: missing {fail_key}");
                });

                // Unconditional check: EVERY old blob (target + ALL companions) + old head!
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

                let gets_before: BTreeMap<String, u32> = core.with(|s| {
                    s.object_gets
                        .iter()
                        .map(|(k, v)| (k.clone(), *v))
                        .collect()
                });

                obs_active.store(true, Ordering::SeqCst);
                let o2 = core.set_config(&make_cfg(&id2));
                core.changed(&o2);
                assert!(
                    support::wait_until(T, || {
                        let c = running.edge.bundles.counts();
                        c.reverts.completed >= 1
                            && matches!(
                                running.edge.convergence.load().activation.as_ref().map(|a| a.state),
                                Some(
                                    picket_api::session::ActivationState::Blocked
                                        | picket_api::session::ActivationState::Retrying
                                )
                            )
                    })
                    .await,
                    "{label}: revert did not complete; conv={:?} counts={:?}",
                    running.edge.convergence.load(),
                    running.edge.bundles.counts()
                );
                obs_active.store(false, Ordering::SeqCst);

                let executed = running.edge.bundles.executed();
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

                // Verify unconditional ZERO fetches of ANY old blob or head!
                let (old_fetches, old_detail, fail_404_gets, new_200_distinct, new_200_total) =
                    core.with(|s| {
                        let mut old_f = 0u32;
                        let mut detail = Vec::new();
                        for k in &all_old_keys {
                            let d = s
                                .object_gets
                                .get(k)
                                .copied()
                                .unwrap_or(0)
                                .saturating_sub(gets_before.get(k).copied().unwrap_or(0));
                            if d > 0 {
                                old_f += d;
                                detail.push((k.clone(), d));
                            }
                        }
                        let f404 = s
                            .object_gets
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
                            let d = s
                                .object_gets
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
                    });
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

                let planned_batches_json: Vec<Value> = plan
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
                            "peak_minus_plan_start": b.peak.saturating_sub(plan.start),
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
                    "plan_start_bytes": plan.start,
                    "plan_reserve_bytes": plan.reserve,
                    "planned_batches": planned_batches_json,
                    "fail_batch_index": fail_batch_idx,
                    "fail_shard_num": fail_shard_num,
                    "executed_ran": executed.ran,
                    "forward_batches_published": forward_batches.len(),
                    "revert_batches_published": revert_batches.len(),
                    "publications_observed": snaps.lock().unwrap().len(),
                    "unconditional_old_object_fetches": old_fetches,
                    "failed_blob_404_gets": fail_404_gets,
                    "target_new_blobs_200_distinct": new_200_distinct,
                    "target_new_blobs_200_total_gets": new_200_total,
                    "reverts_completed": running.edge.bundles.counts().reverts.completed,
                    "reverting_ms": running.edge.bundles.counts().reverts.reverting_ms,
                }));

                running.shutdown().await;
                core.with(|s| {
                    s.objects.clear();
                    s.by_id.clear();
                });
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
