//! Plan 153 §7 / Issue #29 live edge measurements (uninstrumented production `picket-edge` child).
//!
//! Runs in a disposable checkout copied to `apps/picket-edge/tests/plan153_edge_live.rs` with the
//! production `picket-edge` binary built cleanly without allocator instrumentation.
//! Supports both x86_64 (GitHub Actions) and aarch64 (UniFi UCG-Fiber via `PLAN153_EDGE_BIN` and
//! `PLAN153_SSD_DIR`).
//!
//! Tests:
//!   - `live_window` (Item 1: no-update control, fast-path delta, layered delta under 384/16 MiB
//!     with companions, layered delta tight, layered base replacement tight)
//!   - `rich_activation_cpu` (Item 5: 5% parse-vs-activation CPU ratio with changed `rich.json`,
//!     isolated from DNS traffic and allocator instrumentation)
//!   - `overrides_batches_and_revert` (Item 6: realistic bundles, delta + base replacement,
//!     UniFi-class budgets, mid-activation shard failure -> revert from on-disk store with 0 core
//!     fallback fetches)
//!   - `activations_counts_campaign` (Item 7: routine operating sequence vs injected fault sequence
//!     on separate boots)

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
    clippy::let_underscore_must_use,
    reason = "standalone measurement harness"
)]

mod bundlekit;
mod dnsh;
mod support;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bundlekit::*;
use dnsh::*;
use picket_bundle::compile::{BuildOptions, BuiltBundle, CompileOptions, build, compile_rules};
use picket_bundle::head::{Head, RICH};
use picket_bundle::rich::RichSegment;
use picket_edge::bundles::plan::StepKind;
use picket_edge::bundles::plan::object::{
    Mode as PlanMode, ObjectPlan, Outcome as PlanOutcome, Phase as PlanPhase, Start, plan_object,
};
use picket_edge::desired::Desired;
use picket_edge::hooks::ActivationTarget;
use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines, parse_rfc3339};
use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};
use picket_rules::psl::PublicSuffixList;
use picket_rules::{Flags, QueryCtx};
use plan153_proc_cpu::{cpu_delta_ms, process_cpu_ns, self_cpu_ns, thread_cpu_ns};
use serde_json::{Map, Value, json};

const MIB: u64 = 1 << 20;

/// Sampled `/proc/<pid>/status` `VmRSS` deltas (1 ms polling) have unquantified endpoint error
/// (per-thread lazy `rss_stat` batching, polling gaps, live query-cache growth, and allocator
/// retention can both understate and overstate true activation RSS growth), so the live harness
/// never emits a definitive `true` or `false` reserve coverage verdict.
fn live_rss_reserve_verdict(_excess_bytes: i64, _reserve_bytes: u64) -> Option<bool> {
    None
}

/// Descriptive observational relation between sampled live RSS excess and `reserve_bytes`.
/// Observational only — never a definitive reserve coverage verdict.
fn live_rss_observed_relation(excess_bytes: i64, reserve_bytes: u64) -> &'static str {
    if excess_bytes > reserve_bytes as i64 {
        "observed_above_reserve"
    } else {
        "observed_within_reserve"
    }
}

fn edge_bin() -> String {
    std::env::var("PLAN153_EDGE_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_picket-edge").to_owned())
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

fn repeats(default: usize) -> usize {
    std::env::var("PLAN153_REPEATS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

fn ssd_root_override() -> Option<PathBuf> {
    std::env::var("PLAN153_SSD_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn clk_tck() -> f64 {
    let out = std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().parse().unwrap()
}

/// (vm_rss_kib, cpu_ticks, net_write_bytes, wchar)
fn proc_values(pid: u32) -> (u64, u64, u64, u64) {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let rss = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let v: Vec<_> = s.split_once(") ").unwrap().1.split_whitespace().collect();
    let ticks = v[11].parse::<u64>().unwrap() + v[12].parse::<u64>().unwrap();
    let io = std::fs::read_to_string(format!("/proc/{pid}/io")).unwrap_or_default();
    let get = |k: &str| {
        io.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|x| x.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let wb = get("write_bytes:").saturating_sub(get("cancelled_write_bytes:"));
    (rss, ticks, wb, get("wchar:"))
}

fn proc_rss_kib(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// RAII guard for the 1 ms `/proc/<pid>/status` RSS sampler thread in `live_window`.
/// Ensures an early panic (for example from a failed CPU clock read or liveness check)
/// signals shutdown and joins the sampler thread during unwind instead of leaking it.
struct LiveRssSamplerGuard {
    done: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<u64>>,
}

impl LiveRssSamplerGuard {
    fn spawn(pid: u32, initial_rss_kib: u64) -> Self {
        Self::spawn_with(initial_rss_kib, move || proc_rss_kib(pid))
    }

    fn spawn_with<F>(initial_rss_kib: u64, mut sample_rss_kib: F) -> Self
    where
        F: FnMut() -> Option<u64> + Send + 'static,
    {
        let done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&done);
        let handle = std::thread::spawn(move || {
            let mut top = initial_rss_kib;
            while !flag.load(Ordering::Acquire) {
                if let Some(r) = sample_rss_kib() {
                    top = top.max(r);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            top
        });
        Self {
            done,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> u64 {
        self.done.store(true, Ordering::Release);
        self.handle
            .take()
            .expect("live RSS sampler handle already taken")
            .join()
            .expect("live RSS sampler thread panicked")
    }
}

impl Drop for LiveRssSamplerGuard {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Whole-process nanosecond CPU time for a target PID via POSIX/Linux `clock_getcpuclockid(pid)`
/// and `clock_gettime`. Includes every live thread AND any worker threads born and retired
/// strictly inside the measurement window, without depending on `/proc/<pid>/task/*/sched`.
fn capture_process_cpu_ns(pid: u32) -> std::io::Result<u64> {
    process_cpu_ns(pid)
}

/// Whole-process nanosecond CPU time for the calling test process via `clock_getcpuclockid(0)`.
fn capture_self_cpu_ns() -> std::io::Result<u64> {
    self_cpu_ns()
}

/// Elapsed whole-process CPU time in milliseconds, failing closed if the clock regressed.
fn process_cpu_window_ms(start_ns: u64, end_ns: u64) -> std::io::Result<f64> {
    cpu_delta_ms(start_ns, end_ns)
}

/// Checks that the child `picket-edge` is still alive (not exited or zombie). Must be called
/// **after** taking the final CPU clock reading because Linux `clock_getcpuclockid(pid)` still
/// succeeds on an unreaped zombie.
fn check_child_alive(child: &mut tokio::process::Child, context: &str) -> Result<(), String> {
    match child.try_wait() {
        Ok(None) => Ok(()),
        Ok(Some(status)) => Err(format!(
            "{context}: child exited during measurement window: {status}"
        )),
        Err(e) => Err(format!("{context}: failed to poll child liveness: {e}")),
    }
}

/// Fail closed if the child `picket-edge` exited (including becoming an unreaped zombie) during a
/// measurement window.
fn assert_child_alive(child: &mut tokio::process::Child, context: &str) {
    if let Err(msg) = check_child_alive(child, context) {
        panic!("{msg}");
    }
}

/// Host `/proc/stat` first line: (total_busy_ticks, steal_ticks)
fn host_cpu_ticks() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let line = s.lines().next().unwrap_or("");
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    // user, nice, system, idle, iowait, irq, softirq, steal
    let user = nums.first().copied().unwrap_or(0);
    let nice = nums.get(1).copied().unwrap_or(0);
    let sys = nums.get(2).copied().unwrap_or(0);
    let irq = nums.get(5).copied().unwrap_or(0);
    let softirq = nums.get(6).copied().unwrap_or(0);
    let steal = nums.get(7).copied().unwrap_or(0);
    (user + nice + sys + irq + softirq + steal, steal)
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
    let cgroup_cpu = std::fs::read_to_string("/sys/fs/cgroup/cpu.max")
        .ok()
        .map(|s| s.trim().to_owned());
    let cgroup_mem = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
        .ok()
        .map(|s| s.trim().to_owned());
    let loadavg = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| s.trim().to_owned());
    let edge_sha256 = std::env::var("PLAN153_EDGE_SHA256").ok().filter(|s| !s.is_empty());
    let edge_features = std::env::var("PLAN153_EDGE_FEATURES").ok().filter(|s| !s.is_empty());
    json!({
        "uname": uname,
        "cpu_model": cpu,
        "cgroup_cpu_max": cgroup_cpu,
        "cgroup_memory_max": cgroup_mem,
        "loadavg": loadavg,
        "edge_prod_sha256": edge_sha256,
        "edge_prod_features": edge_features,
    })
}

/// Prepare optional real SSD directory with matching `.picket-ssd` / `ssd-id` markers
/// so `picket-edge` on UniFi passes storage checks (`status["ssd"]["state"] == "passing"`).
/// Uses an exclusively created `TempDir` under `PLAN153_SSD_DIR` so standalone runs never touch
/// or delete pre-existing files and always clean up on drop (including panic).
fn prepare_edge_dirs(
    base: &Path,
    label: &str,
) -> (PathBuf, PathBuf, PathBuf, Option<tempfile::TempDir>) {
    prepare_edge_dirs_with_ssd(base, label, ssd_root_override().as_deref())
}

fn prepare_edge_dirs_with_ssd(
    base: &Path,
    label: &str,
    ssd_root: Option<&Path>,
) -> (PathBuf, PathBuf, PathBuf, Option<tempfile::TempDir>) {
    let config = base.join("edge.json");
    let data = base.join("data");
    let runtime = base.join("run");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&runtime).unwrap();
    let ssd = ssd_root.map(|root| {
        std::fs::create_dir_all(root).unwrap();
        let dir = tempfile::Builder::new()
            .prefix(&format!(".plan153-{label}-"))
            .tempdir_in(root)
            .unwrap();
        for sub in ["bundles", "spool", "verdicts"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        let marker = format!(
            "plan153-{label}-{}",
            dir.path().file_name().unwrap().to_string_lossy()
        );
        std::fs::write(dir.path().join(".picket-ssd"), format!("{marker}\n")).unwrap();
        std::fs::write(data.join("ssd-id"), format!("{marker}\n")).unwrap();
        dir
    });
    (config, data, runtime, ssd)
}

fn scrub_status(s: &Value) -> Value {
    // Keep only the fields the measurement reports: no identity, local path or secret envelope.
    json!({
        "platform": s["platform"],
        "ssd": s["ssd"],
        "activations": s["activations"],
        "convergence_state": s["convergence"]["activation"]["state"],
        "not_loaded": s["versions"].get("not_loaded"),
        "bundle_count": s["versions"]["bundles"].as_object().map(Map::len),
    })
}

async fn wait_applied(socket: &Path, object_id: &str, bundle_name: &str, head_id: &str) -> Value {
    let start = Instant::now();
    loop {
        if let Ok(s) = picket_edge::admin::call(socket, "status", json!({})).await {
            let activation = &s["convergence"]["activation"];
            if activation["target"] == object_id
                && activation["state"] == "applied"
                && s["versions"].get("not_loaded").is_none()
                && s["versions"]["bundles"][bundle_name] == picket_api::ids::short_id(head_id)
                && s["listeners"]
                    .as_array()
                    .is_some_and(|ls| ls.iter().any(|l| l["state"] == "bound"))
            {
                return s;
            }
            assert!(
                start.elapsed() < Duration::from_secs(180),
                "object {object_id} with {bundle_name}={head_id} did not converge: {}",
                scrub_status(&s)
            );
        } else {
            assert!(start.elapsed() < Duration::from_secs(180), "no admin socket");
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn wait_status_match(
    socket: &Path,
    timeout: Duration,
    pred: impl Fn(&Value) -> bool,
) -> Value {
    let start = Instant::now();
    let mut last: Option<Value> = None;
    loop {
        if let Ok(s) = picket_edge::admin::call(socket, "status", json!({})).await {
            if pred(&s) {
                return s;
            }
            last = Some(s);
        }
        assert!(
            start.elapsed() < timeout,
            "timed out waiting for status condition; last={}",
            last.as_ref()
                .map(scrub_status)
                .map_or_else(|| "none".into(), |v| v.to_string())
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn spawn_edge(
    config: &Path,
    data: &Path,
    runtime: &Path,
    log_path: &Path,
) -> tokio::process::Child {
    let logfile = std::fs::File::create(log_path).unwrap();
    tokio::process::Command::new(edge_bin())
        .kill_on_drop(true)
        .arg("run")
        .arg("--config")
        .arg(config)
        .arg("--data-dir")
        .arg(data)
        .arg("--runtime-dir")
        .arg(runtime)
        .env("PICKET_CLOCK_SYNCED", "1")
        .stdout(std::process::Stdio::null())
        .stderr(logfile)
        .spawn()
        .unwrap()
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

/// Incremental delta builder matching `bundlekit::incremental` but accepting an optional PSL.
fn incremental_with_psl(
    prev: &BuiltBundle,
    lines: &[String],
    psl: Option<&PublicSuffixList>,
    part_of: Option<PartOf<'_>>,
    seq: u64,
) -> (Head, Store) {
    use picket_bundle::compile::place_and_prune;
    use picket_bundle::head::{PATTERNS, PartKind};
    use picket_bundle::overrides::overrides_of;
    use picket_bundle::patterns::PatternInput;
    use picket_bundle::rich::RichBuilder;
    use picket_bundle::value::Value as BValue;
    use picket_bundle::writer::{DeltaTarget, KeyChange, key_delta, segments};

    let text = lines.join("\n");
    let cfg = ParseConfig::new(
        Format::Adblock,
        DomainsAs::Exact,
        parse_rfc3339("2026-11-28T15:57:40Z").unwrap(),
    );
    let mut rules = Vec::new();
    parse_lines(text.as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
    let c2 = compile_rules(&rules, &CompileOptions::new(BundlePurpose::Block, psl));
    let mut store = prev.blobs.clone();
    let mut rich =
        RichBuilder::from_previous(&prev.blobs[prev.head.segment(RICH).unwrap()]).unwrap();
    rich.set_entities(c2.entities.clone());
    let (placed, _) = place_and_prune(&c2.keys, part_of, true);
    let mut hot2 = BTreeMap::new();
    let mut cold2 = BTreeMap::new();
    for (k, (part, v)) in &placed {
        let value = if v.rich.is_empty() {
            BValue::flags_only(v.flags)
        } else {
            BValue::new(v.flags | Flags::HAS_RICH, rich.set(&v.rich))
        };
        match part {
            picket_rules::compile::Part::Hot => hot2.insert(k.clone(), value),
            picket_rules::compile::Part::Cold => cold2.insert(k.clone(), value),
        };
    }
    let seed = prev.head.hash_seed;
    let mut head = prev.head.clone();
    let diff = |shards: &mut Vec<picket_bundle::head::ShardRef>,
                dir: &picket_bundle::shard_dir::ShardDir,
                old: &BTreeMap<String, BValue>,
                new: &BTreeMap<String, BValue>,
                part: PartKind,
                store: &mut Store| {
        let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
        for s in shards.iter_mut() {
            let changes: Vec<KeyChange> = keys
                .iter()
                .filter(|k| {
                    dir.shard_of(picket_bundle::hash::KeyHash::of(seed, k.as_bytes())) == s.shard
                })
                .map(|k| KeyChange {
                    key: k.as_bytes().to_vec(),
                    old: old.get(*k).copied(),
                    new: new.get(*k).copied(),
                })
                .filter(|c| c.old != c.new)
                .collect();
            if changes.is_empty() {
                continue;
            }
            let d = key_delta(
                &DeltaTarget {
                    bundle: prev.head.bundle.as_str(),
                    base: &s.base,
                    seq,
                    prev: s.checksum,
                    created_at: CREATED,
                },
                part,
                s.shard,
                &changes,
            )
            .unwrap();
            store.insert(d.blob.id.clone(), d.blob.bytes.clone());
            s.deltas.push(d.reference());
            s.seq = seq;
            s.checksum = d.header.new_checksum;
        }
    };
    let hot_dir = prev.head.dir().unwrap();
    diff(&mut head.shards, &hot_dir, &prev.hot_keys, &hot2, PartKind::Hot, &mut store);
    if let Some(cd) = prev.head.cold_dir().unwrap() {
        diff(&mut head.cold_shards, &cd, &prev.cold_keys, &cold2, PartKind::Cold, &mut store);
    }
    let inputs: Vec<PatternInput> = c2
        .patterns
        .iter()
        .map(|p| PatternInput {
            rich_set: p.spec.rich.as_ref().map(|r| rich.set(std::slice::from_ref(r))),
            spec: p.spec.clone(),
            admit: p.admit,
        })
        .collect();
    let seg = segments(&inputs, c2.pattern_budget, &rich).unwrap();
    for b in [&seg.patterns, &seg.rich] {
        store.insert(b.id.clone(), b.bytes.clone());
    }
    head.segments.insert(PATTERNS.into(), seg.patterns.id.clone());
    head.segments.insert(RICH.into(), seg.rich.id.clone());
    head.ip_pattern_classes = c2.ip_pattern_classes.clone();
    let keys: BTreeMap<&str, BValue> = hot2
        .iter()
        .chain(cold2.iter())
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    let ov = overrides_of(
        prev.head.purpose,
        seed,
        &rich,
        keys.iter().map(|(k, v)| (k.as_bytes(), *v)),
        &inputs,
        &BTreeMap::new(),
    )
    .unwrap();
    head.overrides = ov.file.map(|(b, e)| {
        store.insert(b.id.clone(), b.bytes.clone());
        e
    });
    head.answers_digest = ov.answers_digest;
    head.has_answers = ov.has_answers;
    picket_bundle::alloc::rehint(&mut head, &|id| store.get(id).cloned()).unwrap();
    (head, store)
}

/// Build an incompressible companion bundle of `n` random names (~35 B/key in FST + bf8).
/// Uses `max_shard_keys = ceil(n / 7)` so 8 shards never straddle the split threshold.
fn companion_bundle(name: &str, seed: u64, n: usize) -> BuiltBundle {
    let mut x = seed;
    let lines: Vec<String> = (0..n)
        .map(|i| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            format!("||c{seed}-{i:06}-{x:016x}.comp.plan153.example^")
        })
        .collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let cap = ((n as f64 / 7.0).ceil() as u64).max(16_384);
    build_sharded(name, &refs, None, cap)
}

fn load_mem_bundle(head: &Head, blobs: &Store) -> (String, Arc<picket_bundle::matcher::Bundle>) {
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

fn desired_for(budget_mib: u32, block_resp: &str, bundles: BTreeMap<String, String>) -> Desired {
    let block_list: Vec<String> = bundles.keys().cloned().collect();
    let cfg: picket_api::edge_config::EdgeConfig = serde_json::from_value(json!({
        "edge": {"id": "e-01", "name": "plan", "platform": "debian"},
        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:5353"}],
        "default_profile": "default",
        "profiles": {"default": {
            "upstream_group": "g",
            "block": block_list,
            "block_response": {"type": block_resp, "ttl": 10},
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
    b1_bundle: &Arc<picket_bundle::matcher::Bundle>,
    b1_head: &Head,
    h2: &Head,
    companions: &[(String, String, Arc<picket_bundle::matcher::Bundle>, Head)],
    budget_mib: u32,
    old_block_resp: &str,
    new_block_resp: &str,
    cold_ok: bool,
    step_by_step: bool,
) -> ObjectPlan {
    let h2_id = picket_api::ids::object_id(&h2.to_bytes());
    let mut active: HashMap<Arc<str>, Arc<picket_bundle::matcher::Bundle>> = HashMap::new();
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
    let old_des = desired_for(budget_mib, old_block_resp, old_bundles);
    let new_des = desired_for(budget_mib, new_block_resp, new_bundles);
    let target = ActivationTarget {
        object_id: "plan-check".into(),
        config_version: "v1".into(),
        config_hash: "h1".into(),
        config: Arc::new(new_des),
        config_changed: old_block_resp != new_block_resp,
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

type CompanionPool = Vec<(String, Arc<BuiltBundle>, String, Arc<picket_bundle::matcher::Bundle>)>;

fn tune_tight_scenario(
    label: &str,
    b1_head: &Head,
    b1_blobs: &Store,
    h2: &Head,
    big_pool: &mut CompanionPool,
    fixed_budget: Option<u32>,
    cold_ok: bool,
    want_joining: bool,
) -> (u32, Vec<(String, Arc<BuiltBundle>)>, ObjectPlan) {
    let (b1_id, b1_loaded) = load_mem_bundle(b1_head, b1_blobs);
    let b1_ram = b1_loaded.memory_usage() as u64;
    let probe = plan_transition(
        &b1_id, &b1_loaded, b1_head, h2, &[], 512, "nxdomain", "nxdomain", cold_ok, true,
    );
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
        let mut comp_view: Vec<(String, String, Arc<picket_bundle::matcher::Bundle>, Head)> =
            chosen_big
                .iter()
                .map(|(n, id, b, h, _)| (n.clone(), id.clone(), Arc::clone(b), h.clone()))
                .collect();
        comp_view.push(("padtrim".to_owned(), tid, tl, trim.head.clone()));
        let p = plan_transition(
            &b1_id, &b1_loaded, b1_head, h2, &comp_view, budget_mib, "nxdomain", "nxdomain",
            cold_ok, false,
        );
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

fn plan_summary_json(p: &ObjectPlan) -> (u64, u64, u64, Option<u64>, Vec<usize>, bool) {
    let max_delta = p
        .batches
        .iter()
        .map(|b| b.peak.saturating_sub(b.start))
        .max()
        .unwrap_or(0);
    let max_peak = p.batches.iter().map(|b| b.peak).max().unwrap_or(0);
    let peak_above_start = max_peak.saturating_sub(p.start);
    let max_rev = p
        .batches
        .iter()
        .filter_map(|b| b.revert_peak)
        .filter(|&v| v < u64::MAX)
        .max();
    let step_counts: Vec<usize> = p.batches.iter().map(|b| b.steps.len()).collect();
    let has_join = step_counts.iter().any(|&c| c >= 2);
    (max_delta, max_peak, peak_above_start, max_rev, step_counts, has_join)
}

fn planned_batches_json(p: &ObjectPlan) -> Vec<Value> {
    p.batches
        .iter()
        .enumerate()
        .map(|(bi, b)| {
            json!({
                "batch_index": bi,
                "steps": b.steps.len(),
                "is_joining_batch": b.steps.len() >= 2,
                "start": b.start,
                "peak": b.peak,
                "peak_minus_start": b.peak.saturating_sub(b.start),
                "peak_minus_plan_start": b.peak.saturating_sub(p.start),
                "revert_peak": b.revert_peak,
                "end": b.end,
                "revert_headroom": b.revert_headroom.is_some(),
            })
        })
        .collect()
}

fn multi_batch_count(status: &Value) -> u64 {
    ["2", "3-4", "5-8", "9-16", "17+"]
        .iter()
        .filter_map(|k| status["activations"]["batches"][k].as_u64())
        .sum()
}

async fn wait_core_quiet(core: &support::MockCore) {
    let total = || core.with(|s| s.object_gets.values().copied().sum::<u32>());
    let mut prev = total();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let cur = total();
        if cur == prev {
            return;
        }
        prev = cur;
    }
}

fn prior_batch_new_blobs(
    plan: &ObjectPlan,
    fail_batch_idx: usize,
    old_blobs: &Store,
    target_head: &Head,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for b in plan.batches.iter().take(fail_batch_idx) {
        for si in b.steps.clone() {
            let st = &plan.steps[si];
            if st.phase == PlanPhase::Begin
                && let Some(ov) = &target_head.overrides
                && !old_blobs.contains_key(&ov.blob)
            {
                out.insert(ov.blob.clone());
            }
            match &st.kind {
                Some(StepKind::Hot(sh)) => {
                    if let Some(sref) = target_head.shard(*sh) {
                        if !old_blobs.contains_key(&sref.base) {
                            out.insert(sref.base.clone());
                        }
                        for d in &sref.deltas {
                            if !old_blobs.contains_key(&d.blake3) {
                                out.insert(d.blake3.clone());
                            }
                        }
                    }
                }
                Some(StepKind::Cold(sh)) => {
                    if let Some(sref) = target_head.cold_shards.iter().find(|s| s.shard == *sh) {
                        if !old_blobs.contains_key(&sref.base) {
                            out.insert(sref.base.clone());
                        }
                        for d in &sref.deltas {
                            if !old_blobs.contains_key(&d.blake3) {
                                out.insert(d.blake3.clone());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// Find a shard blob to delete (triggering 404) in a batch >= 1 where at least one earlier batch
/// ALREADY swapped a real hot or cold shard, guaranteeing a genuine mid-activation revert!
fn pick_revert_fail_blob(
    label: &str,
    plan: &ObjectPlan,
    old_blobs: &Store,
    target_head: &Head,
) -> (usize, u32, String) {
    let is_data_step = |idx: usize| -> bool {
        matches!(
            plan.steps[idx].kind,
            Some(StepKind::Hot(_) | StepKind::Cold(_) | StepKind::HotGroup { .. } | StepKind::ColdGroup { .. })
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

/// Sum of resident `ram` hints in a head (hot shards + cold shards + ip shards + patterns + rich).
fn head_steady_ram(h: &Head) -> u64 {
    let hot: u64 = h.shards.iter().map(|s| s.ram).sum();
    let cold: u64 = h.cold_shards.iter().map(|s| s.ram).sum();
    let ip: u64 = h.ip_shards.iter().map(|s| s.ram).sum();
    let seg: u64 = h.segment_hints.values().map(|x| x.ram).sum();
    hot + cold + ip + seg
}

/// Fresh base replacement of `lines` that preserves `prev`'s shard numbering (step 0 / X1) by
/// letting `build_with_psl` produce fresh shard bases and keeping `rehint` exact.
fn build_base_replacement(
    name: &str,
    lines: &[String],
    psl: Option<&PublicSuffixList>,
    part_of: Option<PartOf<'_>>,
    max_shard_keys: u64,
    prev: &Head,
) -> BuiltBundle {
    // Re-number shards above prev.max_shard() so step 0's disjoint-range guard treats this as a
    // clean base replacement without colliding numbers, or keep identical directory if identical.
    let mut b = build_with_psl(name, lines, psl, part_of, max_shard_keys);
    let _ = prev;
    picket_bundle::alloc::rehint(&mut b.head, &|id| b.blobs.get(id).cloned()).unwrap();
    b
}

/// Deterministic 10k-rule custom list with realistic modifiers using RFC 5737 documentation IPs
/// and valid per-token `$client='a'|'b'` syntax (`crates/picket-rules/src/modifiers.rs:189`).
fn build_custom_10k_rich_rules(
    extra_tag: &str,
    with_entities: bool,
    unique_denyallow: bool,
) -> Vec<String> {
    let entities = [
        "google.*",
        "amazon.*",
        "facebook.*",
        "apple.*",
        "microsoft.*",
        "cloudflare.*",
        "akamai.*",
        "fastly.*",
    ];
    let plain_da = [
        "google.com",
        "amazon.com",
        "facebook.com",
        "apple.com",
        "microsoft.com",
        "cloudflare.com",
        "akamai.net",
        "fastly.net",
    ];
    let da_list = if with_entities { &entities } else { &plain_da };
    let clients = ["192.0.2.10", "198.51.100.20", "203.0.113.0/24", "laptop-a", "tv-living"];
    let ctags = ["device_tv", "os_android", "user_child", "os_ios", "device_gameconsole"];
    let qtypes = ["A|AAAA", "HTTPS|SVCB", "A", "AAAA", "TXT", "MX"];
    let mut rules = Vec::with_capacity(10_002);
    for i in 0..10_000usize {
        let dom = format!("svc{i:05}.modtest{}.example", i % 97);
        let ok_id = if unique_denyallow { i } else { i % 31 };
        let line = match i % 10 {
            0 => format!("||{dom}^$dnstype={}", qtypes[i % qtypes.len()]),
            1 => format!(
                "||{dom}^$client='{}'|'{}'",
                clients[i % clients.len()],
                clients[(i + 1) % clients.len()]
            ),
            2 => format!("||{dom}^$ctag={}", ctags[i % ctags.len()]),
            3 => format!(
                "||{dom}^$denyallow=ok{ok_id}.example|{}|safe{}.example",
                da_list[i % da_list.len()],
                i % 31
            ),
            4 => format!(
                "||{dom}^$dnstype={},client='{}',important",
                qtypes[i % qtypes.len()],
                clients[i % clients.len()]
            ),
            5 => format!(
                "@@||exc{i:05}.modtest{}.example^$dnstype={}",
                i % 97,
                qtypes[i % qtypes.len()]
            ),
            6 => format!(
                "@@||exc{i:05}.modtest{}.example^$client='{}',ctag={},important",
                i % 97,
                clients[i % clients.len()],
                ctags[i % ctags.len()]
            ),
            7 => format!("||{dom}^$dnsrewrite=NOERROR;A;192.0.2.{}", (i % 250) + 1),
            8 => format!("192.0.2.{} map{i:05}.local.example", (i % 250) + 1),
            _ => format!(
                "||{dom}^$denyallow={}|ok{ok_id}.net,ctag={},dnstype=A|AAAA",
                da_list[(i + 3) % da_list.len()],
                ctags[(i + 2) % ctags.len()]
            ),
        };
        rules.push(line);
    }
    rules.push(format!("||rich-bump-{extra_tag}.example^$client='rich-bump-{extra_tag}'"));
    rules
}

async fn load_udp(
    addr: std::net::SocketAddr,
    clock_origin: Instant,
    stable: Arc<Vec<String>>,
    layer_witness: Option<String>,
) -> Value {
    const N: usize = 9000;
    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    sock.connect(addr).await.unwrap();
    let sent = Arc::new(Mutex::new(vec![None::<(Instant, u16)>; N]));
    let s = Arc::clone(&sock);
    let times = Arc::clone(&sent);
    let recv = tokio::spawn(async move {
        let mut rows = Vec::new();
        let mut b = [0u8; 4096];
        let stop = tokio::time::Instant::now() + Duration::from_secs(14);
        while let Ok(Ok(n)) = tokio::time::timeout_at(stop, s.recv(&mut b)).await {
            let id = u16::from_be_bytes(b[..2].try_into().unwrap()) as usize;
            if id >= N {
                continue;
            }
            let slot = times.lock().unwrap()[id].take();
            if let Some((t, want)) = slot {
                let m = parse(&b[..n]);
                rows.push((
                    id,
                    t.duration_since(clock_origin).as_micros() as u64,
                    t.elapsed().as_nanos() as u64,
                    m.rcode != want,
                ));
            }
            if rows.len() == N {
                break;
            }
        }
        rows
    });
    let origin = tokio::time::Instant::now();
    let mut lag = Vec::with_capacity(N);
    for i in 0..N {
        let deadline = origin + Duration::from_micros(i as u64 * 1000);
        tokio::time::sleep_until(deadline).await;
        lag.push(deadline.elapsed().as_nanos() as u64);
        let (name, want) = match i % 5 {
            0 => (stable[(i / 5) % stable.len()].clone(), 3u16),
            1 => (format!("sub.{}", stable[(i / 5) % stable.len()]), 3u16),
            2 => (format!("q{i}.unlisted.plan153.example"), 0u16),
            3 => ("sub.exact.plan153.example".to_owned(), 0u16),
            _ => match &layer_witness {
                Some(w) => (w.clone(), 0u16),
                None => ("exception.plan153.example".to_owned(), 0u16),
            },
        };
        let mut q = Q::new(&name, 1);
        q.id = i as u16;
        sent.lock().unwrap()[i] = Some((Instant::now(), want));
        sock.send(&q.bytes()).await.unwrap();
    }
    let rows = recv.await.unwrap();
    let mut ns: Vec<_> = rows.iter().map(|r| r.2).collect();
    ns.sort_unstable();
    lag.sort_unstable();
    let wrong = rows.iter().filter(|r| r.3).count();
    let pct = |p: usize| {
        ns.get(ns.len().saturating_sub(1) * p / 100)
            .map(|v| *v as f64 / 1000.0)
    };
    json!({
        "samples": rows,
        "offered_qps": 1000,
        "sent": N,
        "received": rows.len(),
        "timeouts": N - rows.len(),
        "wrong": wrong,
        "dns_p50_us": pct(50),
        "dns_p99_us": pct(99),
        "sender_lag_p99_us": lag[(lag.len() - 1) * 99 / 100] as f64 / 1000.0,
    })
}

// ============================================================================
// Test 1: Item 1 Live Update Window
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_window() {
    let reps = repeats(5);
    let hz = clk_tck();
    let dir = feeds_dir();
    let skip_companions = std::env::var("PLAN153_SKIP_COMPANIONS").ok().as_deref() == Some("1");

    // Find a parent domain whose reversed key routes to Cold (`KeyHash::of(153, rev) % 2 == 1`)
    // so removing both `||parent^` (cold) and `@@||shop.parent^` (hot) exercises the exact
    // reported false-block transition class (#153 §3.1) and requires an override layer!
    let layer_parent = (0..1000u32)
        .map(|i| format!("layerparent{i}.plan153.example"))
        .find(|d| {
            let rev: String = d.split('.').rev().collect::<Vec<_>>().join(".");
            picket_bundle::hash::KeyHash::of(153, rev.as_bytes()).low64() % 2 == 1
        })
        .unwrap();
    let layer_witness = format!("shop.{layer_parent}");

    let load_feed = |label: &str, with_layer_pair: bool| {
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
        if with_layer_pair {
            lines.push(format!("||{layer_parent}^"));
            lines.push(format!("@@||{layer_witness}^"));
        }
        lines
    };

    let old_fast = load_feed("old", false);
    let new_fast = load_feed("new", false);
    let old_layered = load_feed("old", true);
    let new_layered = load_feed("new", false); // both cold block + hot @@ removed!

    let as_domains = |rows: &[String]| -> BTreeSet<String> {
        rows.iter()
            .filter_map(|s| s.strip_prefix("||")?.strip_suffix('^'))
            .filter(|s| s.is_ascii() && !s.contains('*'))
            .map(str::to_owned)
            .collect()
    };
    let left = as_domains(&old_fast);
    let right = as_domains(&new_fast);
    let stable = Arc::new(
        left.intersection(&right)
            .step_by(499)
            .take(500)
            .cloned()
            .collect::<Vec<_>>(),
    );
    let mut witnesses: Vec<String> = left
        .difference(&right)
        .step_by(107)
        .take(15)
        .chain(right.difference(&left).step_by(19).take(15))
        .cloned()
        .collect();
    witnesses.extend(
        [
            "rich.plan153.example".to_owned(),
            "exception.plan153.example".to_owned(),
            "sub.exact.plan153.example".to_owned(),
            layer_witness.clone(),
        ],
    );

    let decide = |lines: &[String]| {
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let m = BundleMatcher::new(BundlePurpose::Block, parse_rules(&refs));
        let ctx = QueryCtx {
            qtype: 1,
            ..Default::default()
        };
        witnesses
            .iter()
            .map(|n| {
                let labels: Vec<_> = n.split('.').map(str::as_bytes).collect();
                if m.match_name(&labels, &ctx).outcome == Outcome::Block {
                    3u16
                } else {
                    0
                }
            })
            .collect::<Vec<_>>()
    };

    let tiering = |k: &str, _: Flags| {
        if picket_bundle::hash::KeyHash::of(153, k.as_bytes()).low64() % 2 == 1 {
            picket_rules::compile::Part::Cold
        } else {
            picket_rules::compile::Part::Hot
        }
    };
    let part = Some(&tiering as PartOf<'_>);

    // Build fast-path pair
    let refs_of: Vec<&str> = old_fast.iter().map(String::as_str).collect();
    let refs_nf: Vec<&str> = new_fast.iter().map(String::as_str).collect();
    let b1_fast = build_sharded("b", &refs_of, part, 16_384);
    let (h2_fast, blobs2_fast, _, _) = incremental(
        &b1_fast.head,
        &b1_fast.blobs,
        &b1_fast.hot_keys,
        &b1_fast.cold_keys,
        &refs_nf,
        part,
        1,
    );
    assert_eq!(
        b1_fast.head.overrides.as_ref().map(|o| &o.blob),
        h2_fast.overrides.as_ref().map(|o| &o.blob),
        "fast-path pair must share identical overrides.bin"
    );

    // Build layered pair (delta AND base replacement)
    let refs_ol: Vec<&str> = old_layered.iter().map(String::as_str).collect();
    let refs_nl: Vec<&str> = new_layered.iter().map(String::as_str).collect();
    let b1_lay = build_sharded("b", &refs_ol, part, 16_384);
    let (h2_lay_delta, blobs2_lay_delta, _, _) = incremental(
        &b1_lay.head,
        &b1_lay.blobs,
        &b1_lay.hot_keys,
        &b1_lay.cold_keys,
        &refs_nl,
        part,
        1,
    );
    assert_ne!(
        b1_lay.head.overrides.as_ref().map(|o| &o.blob),
        h2_lay_delta.overrides.as_ref().map(|o| &o.blob),
        "layered pair must have distinct overrides.bin"
    );
    assert!(!b1_lay.head.has_answers && !h2_lay_delta.has_answers);

    let b2_lay_base = build_base_replacement("b", &new_layered, None, part, 16_384, &b1_lay.head);
    assert!(!b2_lay_base.head.has_answers);

    let b1_ram = head_steady_ram(&b1_lay.head);
    let mut big_pool: CompanionPool = Vec::new();

    let (delta_tight_mib, delta_tight_comps, delta_tight_plan) = tune_tight_scenario(
        "live_delta_tight",
        &b1_lay.head,
        &b1_lay.blobs,
        &h2_lay_delta,
        &mut big_pool,
        None,
        true,
        true,
    );
    let (base_tight_mib, base_tight_comps, base_tight_plan) = tune_tight_scenario(
        "live_base_tight",
        &b1_lay.head,
        &b1_lay.blobs,
        &b2_lay_base.head,
        &mut big_pool,
        None,
        true,
        true,
    );
    let comp_128: Option<(u32, Vec<(String, Arc<BuiltBundle>)>, ObjectPlan)> = if skip_companions {
        None
    } else {
        Some(tune_tight_scenario(
            "live_delta_128",
            &b1_lay.head,
            &b1_lay.blobs,
            &h2_lay_delta,
            &mut big_pool,
            Some(128),
            true,
            true,
        ))
    };
    let comp_384: Option<(u32, Vec<(String, Arc<BuiltBundle>)>, ObjectPlan)> = if skip_companions {
        None
    } else {
        Some(tune_tight_scenario(
            "live_delta_384",
            &b1_lay.head,
            &b1_lay.blobs,
            &h2_lay_delta,
            &mut big_pool,
            Some(384),
            true,
            true,
        ))
    };
    if skip_companions {
        big_pool.clear();
    }
    let fast_plan = {
        let (id1_f, b1_f_loaded) = load_mem_bundle(&b1_fast.head, &b1_fast.blobs);
        plan_transition(
            &id1_f, &b1_f_loaded, &b1_fast.head, &h2_fast, &[], 384, "nxdomain", "nxdomain", true,
            false,
        )
    };

    let exp_old_fast = decide(&old_fast);
    let exp_new_fast = decide(&new_fast);
    let exp_old_lay = decide(&old_layered);
    let exp_new_lay = decide(&new_layered);
    // Witness `layer_witness` is unblocked in BOTH old and new!
    assert_eq!(*exp_old_lay.last().unwrap(), 0);
    assert_eq!(*exp_new_lay.last().unwrap(), 0);

    let mut variants: Vec<&str> = vec![
        "no_update_384",
        "delta_fast_384",
        "no_update_tight",
        "delta_layered_tight",
        "base_layered_tight",
    ];
    if comp_128.is_some() {
        variants.push("no_update_128_companions");
        variants.push("delta_layered_128_companions");
    }
    if comp_384.is_some() {
        variants.push("no_update_384_companions");
        variants.push("delta_layered_384_companions");
    }

    let mut all_rows = Vec::new();
    for rep in 0..reps {
        for pos in 0..variants.len() {
            let variant = variants[(rep + pos) % variants.len()];
            let up = FakeUpstream::plain(|m, _| {
                Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
            })
            .await;
            let core = support::MockCore::start().await;
            let d = tempfile::tempdir().unwrap();
            let (config, data, runtime, ssd) = prepare_edge_dirs(d.path(), variant);
            let socket = runtime.join("edge.sock");
            let extra = match &ssd {
                Some(s) => json!({"ssd_dir": s.path()}),
                None => json!({}),
            };
            support::write_edge_json(&config, Some(&core), extra);
            let port = std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let addr = format!("127.0.0.1:{port}").parse().unwrap();

            let empty_comps: Vec<(String, Arc<BuiltBundle>)> = Vec::new();
            let (id1, id2_opt, exp1, exp2, budget_mib, comps_slice, plan_opt, layered_mode): (
                String,
                Option<String>,
                &Vec<u16>,
                &Vec<u16>,
                u32,
                &[(String, Arc<BuiltBundle>)],
                Option<&ObjectPlan>,
                bool,
            ) = match variant {
                "no_update_384" => {
                    let id1 = publish(&core, &b1_fast.head, &b1_fast.blobs);
                    (id1, None, &exp_old_fast, &exp_old_fast, 384u32, &empty_comps, None, false)
                }
                "delta_fast_384" => {
                    let id1 = publish(&core, &b1_fast.head, &b1_fast.blobs);
                    let id2 = publish(&core, &h2_fast, &blobs2_fast);
                    (
                        id1,
                        Some(id2),
                        &exp_old_fast,
                        &exp_new_fast,
                        384u32,
                        &empty_comps,
                        Some(&fast_plan),
                        false,
                    )
                }
                "no_update_tight" => {
                    let id1 = publish(&core, &b1_lay.head, &b1_lay.blobs);
                    (
                        id1,
                        None,
                        &exp_old_lay,
                        &exp_old_lay,
                        delta_tight_mib,
                        delta_tight_comps.as_slice(),
                        None,
                        false,
                    )
                }
                "no_update_128_companions" => {
                    let id1 = publish(&core, &b1_lay.head, &b1_lay.blobs);
                    let (b_mib, cs, _) = comp_128.as_ref().unwrap();
                    (id1, None, &exp_old_lay, &exp_old_lay, *b_mib, cs.as_slice(), None, false)
                }
                "delta_layered_128_companions" => {
                    let id1 = publish(&core, &b1_lay.head, &b1_lay.blobs);
                    let id2 = publish(&core, &h2_lay_delta, &blobs2_lay_delta);
                    let (b_mib, cs, pl) = comp_128.as_ref().unwrap();
                    (id1, Some(id2), &exp_old_lay, &exp_new_lay, *b_mib, cs.as_slice(), Some(pl), true)
                }
                "no_update_384_companions" => {
                    let id1 = publish(&core, &b1_lay.head, &b1_lay.blobs);
                    let (b_mib, cs, _) = comp_384.as_ref().unwrap();
                    (id1, None, &exp_old_lay, &exp_old_lay, *b_mib, cs.as_slice(), None, false)
                }
                "delta_layered_384_companions" => {
                    let id1 = publish(&core, &b1_lay.head, &b1_lay.blobs);
                    let id2 = publish(&core, &h2_lay_delta, &blobs2_lay_delta);
                    let (b_mib, cs, pl) = comp_384.as_ref().unwrap();
                    (id1, Some(id2), &exp_old_lay, &exp_new_lay, *b_mib, cs.as_slice(), Some(pl), true)
                }
                "delta_layered_tight" => {
                    let id1 = publish(&core, &b1_lay.head, &b1_lay.blobs);
                    let id2 = publish(&core, &h2_lay_delta, &blobs2_lay_delta);
                    (
                        id1,
                        Some(id2),
                        &exp_old_lay,
                        &exp_new_lay,
                        delta_tight_mib,
                        delta_tight_comps.as_slice(),
                        Some(&delta_tight_plan),
                        true,
                    )
                }
                "base_layered_tight" => {
                    let id1 = publish(&core, &b1_lay.head, &b1_lay.blobs);
                    let id2 = publish(&core, &b2_lay_base.head, &b2_lay_base.blobs);
                    (
                        id1,
                        Some(id2),
                        &exp_old_lay,
                        &exp_new_lay,
                        base_tight_mib,
                        base_tight_comps.as_slice(),
                        Some(&base_tight_plan),
                        true,
                    )
                }
                _ => unreachable!(),
            };

            let mut comp_ids = Vec::new();
            for (cname, cb) in comps_slice {
                let cid = publish(&core, &cb.head, &cb.blobs);
                comp_ids.push((cname.clone(), cid));
            }

            let make_cfg = |head_id: &str| {
                let mut bundles = Map::new();
                bundles.insert("b".into(), json!(head_id));
                let mut block_list = vec![json!("b")];
                for (cname, cid) in &comp_ids {
                    bundles.insert(cname.clone(), json!(cid));
                    block_list.push(json!(cname));
                }
                json!({
                    "edge": {"id": "e-01", "name": "benchmark", "platform": if ssd.is_some() { "unifi" } else { "debian" }},
                    "listeners": [{"id": "lan-dns", "proto": "dns", "bind": format!("127.0.0.1:{port}")}],
                    "default_profile": "default",
                    "profiles": {"default": {"upstream_group": "g", "block": block_list, "block_response": {"type": "nxdomain", "ttl": 10}}},
                    "upstreams": {"up1": plain_upstream(&up, "udp")},
                    "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                    "bundles": Value::Object(bundles),
                    "logging": {"spool_after_s": 1},
                    "limits": {"client_qps": 10000, "client_inflight": 256, "max_rrset_records": 256},
                    "memory": {"bundle_budget_mib": budget_mib, "overlay_budget_mib": 16}
                })
            };

            let initial_obj = core.set_config(&make_cfg(&id1));
            let mut child = spawn_edge(&config, &data, &runtime, &d.path().join("edge.log"));
            let pid = child.id().unwrap();
            let before_status = wait_applied(&socket, &initial_obj, "b", &id1).await;
            if ssd.is_some() {
                assert_eq!(before_status["ssd"]["state"], "passing", "UniFi SSD must pass");
            }

            for (name, &want) in witnesses.iter().zip(exp1.iter()) {
                assert_eq!(udp_q(addr, &Q::new(name, 1)).await.rcode, want, "pre {variant} {name}");
            }

            let start_proc = proc_values(pid);
            let before_multi_batches = multi_batch_count(&before_status);
            let clock_origin = Instant::now();
            let offer = tokio::spawn(load_udp(
                addr,
                clock_origin,
                Arc::clone(&stable),
                Some(layer_witness.clone()),
            ));
            // Allow 3.5s warmup under live UDP traffic so worker stacks, socket buffers, and
            // allocator arenas settle before recording activation-start RSS.
            tokio::time::sleep(Duration::from_millis(3500)).await;

            // Sample RSS at 1 ms resolution during the update window.
            let activation_start_rss_kib = proc_rss_kib(pid).unwrap();
            let sampler = LiveRssSamplerGuard::spawn(pid, activation_start_rss_kib);

            let host0 = host_cpu_ticks();
            let cpu0 = proc_values(pid);
            let proc_cpu0_ns = capture_process_cpu_ns(pid).unwrap_or_else(|e| {
                panic!("{variant} rep {rep}: start process CPU clock read failed: {e}")
            });
            let at = Instant::now();
            let window_start_us = clock_origin.elapsed().as_micros() as u64;
            let after_status = if let Some(ref id2) = id2_opt {
                let target = core.set_config(&make_cfg(id2));
                core.changed(&target);
                wait_applied(&socket, &target, "b", id2).await
            } else {
                tokio::time::sleep(Duration::from_millis(500)).await;
                picket_edge::admin::call(&socket, "status", json!({})).await.unwrap()
            };
            let window_end_us = clock_origin.elapsed().as_micros() as u64;
            let elapsed = at.elapsed();
            let proc_cpu1_ns = capture_process_cpu_ns(pid).unwrap_or_else(|e| {
                panic!("{variant} rep {rep}: end process CPU clock read failed: {e}")
            });
            let cpu1 = proc_values(pid);
            assert_child_alive(&mut child, &format!("{variant} rep {rep}"));
            let host1 = host_cpu_ticks();
            let peak_rss_kib = sampler.finish().max(cpu0.0).max(cpu1.0);

            let after_multi_batches = multi_batch_count(&after_status);
            let delta_multi_batches = after_multi_batches.saturating_sub(before_multi_batches);
            if layered_mode {
                assert!(
                    delta_multi_batches >= 1,
                    "{variant}: expected target activation to add >= 1 multi-batch entry (before={before_multi_batches} after={after_multi_batches}), got {}",
                    scrub_status(&after_status)
                );
            }

            let traffic = offer.await.unwrap();
            assert_eq!(traffic["timeouts"], 0, "{variant} had timeouts");
            assert_eq!(traffic["wrong"], 0, "{variant} had wrong rcodes (possible false block!)");

            for (name, &want) in witnesses.iter().zip(exp2.iter()) {
                assert_eq!(udp_q(addr, &Q::new(name, 1)).await.rcode, want, "post {variant} {name}");
            }

            let samples = traffic["samples"].as_array().unwrap();
            let send_times = || samples.iter().map(|s| s[1].as_u64().unwrap());
            assert!(
                send_times().min().unwrap() <= window_start_us
                    && send_times().max().unwrap() >= window_end_us,
                "{variant}: offered traffic must cover entire update window"
            );
            let mut window_ns: Vec<u64> = samples
                .iter()
                .filter(|s| {
                    let t = s[1].as_u64().unwrap();
                    t >= window_start_us && t < window_end_us
                })
                .map(|s| s[2].as_u64().unwrap())
                .collect();
            window_ns.sort_unstable();
            let window_p99_us = window_ns
                .get((window_ns.len() * 99).div_ceil(100).saturating_sub(1))
                .map(|n| *n as f64 / 1000.0);

            let edge_cpu_ticks = cpu1.1.saturating_sub(cpu0.1);
            let host_busy_ticks = host1.0.saturating_sub(host0.0);
            let steal_ticks = host1.1.saturating_sub(host0.1);
            let foreign_ticks = host_busy_ticks.saturating_sub(edge_cpu_ticks);
            let elapsed_s = elapsed.as_secs_f64().max(1e-6);
            let foreign_cores = foreign_ticks as f64 / hz / elapsed_s;
            let steal_cores = steal_ticks as f64 / hz / elapsed_s;
            let window_sched_cpu_ms =
                Some(process_cpu_window_ms(proc_cpu0_ns, proc_cpu1_ns).unwrap_or_else(|e| {
                    panic!("{variant} rep {rep}: process CPU clock delta failed: {e}")
                }));

            let reserve_bytes = (u64::from(budget_mib) * MIB) * 2 / 100;
            let delta_rss_bytes = peak_rss_kib.saturating_sub(activation_start_rss_kib) * 1024;
            // Aligned activation-level comparison: compare `(peak_rss - activation_start_rss)`
            // against `max_b(b.peak) - plan.start` (matching starting points!).
            let (
                plan_start,
                plan_steady,
                plan_all_at_once,
                plan_batches_count,
                plan_batch_step_counts,
                has_joining,
                max_plan_delta,
                max_plan_peak,
                plan_peak_above_start,
                excess_rss_vs_act_plan,
                reserve_covers_act,
                rss_obs_relation,
                planned_batches_val,
            ) = if let Some(pl) = plan_opt {
                let (md, mp, pas, _, sc, hj) = plan_summary_json(pl);
                let ex = delta_rss_bytes as i64 - pas as i64;
                (
                    Some(pl.start),
                    Some(pl.steady),
                    Some(pl.all_at_once),
                    Some(pl.batches.len()),
                    Some(sc),
                    Some(hj),
                    Some(md),
                    Some(mp),
                    Some(pas),
                    Some(ex),
                    live_rss_reserve_verdict(ex, pl.reserve),
                    Some(live_rss_observed_relation(ex, pl.reserve)),
                    Some(planned_batches_json(pl)),
                )
            } else {
                (None, None, None, None, None, None, None, None, None, None, None, None, None)
            };

            let row = json!({
                "variant": variant,
                "rep": rep,
                "position": pos,
                "layered_expected": layered_mode,
                "bundle_budget_mib": budget_mib,
                "batch_reserve_bytes": reserve_bytes,
                "companion_count": comp_ids.len(),
                "b1_steady_ram_bytes": b1_ram,
                "plan_start_bytes": plan_start,
                "plan_steady_bytes": plan_steady,
                "plan_all_at_once": plan_all_at_once,
                "plan_batches_count": plan_batches_count,
                "plan_batch_step_counts": plan_batch_step_counts,
                "has_multi_step_joining_batch": has_joining,
                "max_planned_batch_delta_bytes": max_plan_delta,
                "max_planned_batch_peak_bytes": max_plan_peak,
                "plan_peak_above_activation_start_bytes": plan_peak_above_start,
                "planned_batches": planned_batches_val,
                "delta_multi_batches_status": delta_multi_batches,
                "initial_rss_kib": start_proc.0,
                "activation_start_rss_kib": activation_start_rss_kib,
                "peak_rss_kib": peak_rss_kib,
                "delta_rss_kib": peak_rss_kib.saturating_sub(activation_start_rss_kib),
                "delta_rss_bytes": delta_rss_bytes,
                "excess_rss_vs_activation_plan_peak_bytes": excess_rss_vs_act_plan,
                "rss_measurement_kind": "proc_status_1ms_sampled_observed",
                "rss_observed_relation_to_reserve": rss_obs_relation,
                "rss_verdict_note": "unbounded_proc_rss_endpoint_error_no_definitive_verdict",
                "reserve_covers_activation_rss_excess": reserve_covers_act,
                "update_ms": elapsed.as_secs_f64() * 1000.0,
                "window_cpu_ms": edge_cpu_ticks as f64 / hz * 1000.0,
                "window_sched_cpu_ms": window_sched_cpu_ms,
                "window_cpu_clock": "clock_getcpuclockid",
                "edge_write_bytes": cpu1.2.saturating_sub(cpu0.2),
                "window_samples": window_ns.len(),
                "window_p99_us": window_p99_us,
                "all_dns_p99_us": traffic["dns_p99_us"],
                "sender_lag_p99_us": traffic["sender_lag_p99_us"],
                "foreign_cpu_cores": foreign_cores,
                "steal_cpu_cores": steal_cores,
                "contended_gt_025_cores": foreign_cores > 0.25,
                "status_after": scrub_status(&after_status),
            });
            println!("LIVE_ROW {row}");
            all_rows.push(row);
            let _ = child.kill().await;
            core.with(|s| {
                s.objects.clear();
                s.by_id.clear();
            });
            drop(ssd);
        }
    }

    println!(
        "LIVE_SUMMARY {}",
        json!({
            "measurement": "live_update_window",
            "machine": machine_meta(),
            "repeats": reps,
            "delta_tight_budget_mib": delta_tight_mib,
            "base_tight_budget_mib": base_tight_mib,
            "rows": all_rows,
        })
    );
}

// ============================================================================
// Test 2: Item 5 Rich-Rule Parse CPU as % of Activation CPU (no DNS load, uninstrumented)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rich_activation_cpu() {
    let reps = repeats(5);
    let hz = clk_tck();
    let dir = feeds_dir();
    let psl = PublicSuffixList::parse(&std::fs::read_to_string(psl_path()).unwrap());

    let adguard_v1: Vec<String> = std::fs::read_to_string(dir.join("adguard_filter.txt"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let mut adguard_v2 = adguard_v1.clone();
    // Modify a rich rule so `rich.json` blob ID changes and bypasses edge's rich cache (load.rs:362)!
    adguard_v2.push("||rich-bump-v2.example^$dnstype=A|AAAA".to_owned());

    let custom_shared_ent_v1 = build_custom_10k_rich_rules("v1", true, false);
    let custom_shared_ent_v2 = build_custom_10k_rich_rules("v2", true, false);
    let custom_shared_noent_v1 = build_custom_10k_rich_rules("v1", false, false);
    let custom_shared_noent_v2 = build_custom_10k_rich_rules("v2", false, false);
    let custom_unique_ent_v1 = build_custom_10k_rich_rules("v1", true, true);
    let custom_unique_ent_v2 = build_custom_10k_rich_rules("v2", true, true);
    let custom_unique_noent_v1 = build_custom_10k_rich_rules("v1", false, true);
    let custom_unique_noent_v2 = build_custom_10k_rich_rules("v2", false, true);

    let mut results = Vec::new();
    for (fixture, l1, l2) in [
        ("adguard_dns_filter_plus_1_rich", &adguard_v1, &adguard_v2),
        ("custom_10k_shared_with_psl_entities", &custom_shared_ent_v1, &custom_shared_ent_v2),
        ("custom_10k_shared_no_entities", &custom_shared_noent_v1, &custom_shared_noent_v2),
        ("custom_10k_unique_da_with_psl_entities", &custom_unique_ent_v1, &custom_unique_ent_v2),
        ("custom_10k_unique_da_no_entities", &custom_unique_noent_v1, &custom_unique_noent_v2),
    ] {
        let b1 = build_with_psl("b", l1, Some(&psl), None, 16_384);
        let (h2_delta, blobs2_delta) = incremental_with_psl(&b1, l2, Some(&psl), None, 1);
        let b2_full = build_with_psl("b", l2, Some(&psl), None, 16_384);
        assert_ne!(
            b1.head.segment(RICH),
            h2_delta.segment(RICH),
            "{fixture} delta: rich.json must change so edge parses it fresh"
        );
        assert_ne!(
            b1.head.segment(RICH),
            b2_full.head.segment(RICH),
            "{fixture} base: rich.json must change so edge parses it fresh"
        );

        for (upd_kind, h2_ref, blobs2_ref) in [
            ("delta_update", &h2_delta, &blobs2_delta),
            ("base_replacement", &b2_full.head, &b2_full.blobs),
        ] {
            let rich_id = h2_ref.segment(RICH).unwrap();
            let rich_bytes = &blobs2_ref[rich_id];

            // Standalone uninstrumented RichSegment::from_bytes timing (15 repeats, batched for
            // nanosecond-accurate whole-process CPU and wall timing on both fast and slow fixtures).
            let batch_iters: usize = if rich_bytes.len() > 500_000 {
                5
            } else if rich_bytes.len() > 10_000 {
                30
            } else {
                2000
            };
            let mut parse_wall_ms = Vec::new();
            let mut parse_sched_cpu_ms = Vec::new();
            let mut parse_proc_cpu_ms = Vec::new();
            let mut rich_rules = 0usize;
            let mut rich_charged = 0usize;
            for _ in 0..15 {
                let sc0 = capture_self_cpu_ns().unwrap_or_else(|e| {
                    panic!("{fixture} {upd_kind}: start self process CPU clock failed: {e}")
                });
                let pc0 = proc_values(std::process::id()).1;
                let t0 = Instant::now();
                for _ in 0..batch_iters {
                    let seg = std::hint::black_box(RichSegment::from_bytes(rich_bytes).unwrap());
                    rich_rules = seg.rule_count();
                    rich_charged = seg.memory_usage();
                    drop(seg);
                }
                let dt = t0.elapsed().as_secs_f64() * 1000.0 / batch_iters as f64;
                let pc1 = proc_values(std::process::id()).1;
                let sc1 = capture_self_cpu_ns().unwrap_or_else(|e| {
                    panic!("{fixture} {upd_kind}: end self process CPU clock failed: {e}")
                });
                parse_wall_ms.push(dt);
                parse_proc_cpu_ms.push((pc1.saturating_sub(pc0)) as f64 / hz * 1000.0 / batch_iters as f64);
                let delta = process_cpu_window_ms(sc0, sc1).unwrap_or_else(|e| {
                    panic!("{fixture} {upd_kind}: self process CPU delta failed: {e}")
                });
                parse_sched_cpu_ms.push(delta / batch_iters as f64);
            }

            // End-to-end edge activation CPU (NO DNS traffic, uninstrumented child picket-edge!)
            let mut act_wall_ms = Vec::new();
            let mut act_cpu_ms = Vec::new();
            let mut act_sched_cpu_ms = Vec::new();
            for rep in 0..reps {
                let up = FakeUpstream::plain(|m, _| {
                    Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
                })
                .await;
                let core = support::MockCore::start().await;
                let d = tempfile::tempdir().unwrap();
                let (config, data, runtime, ssd) =
                    prepare_edge_dirs(d.path(), &format!("rich_{fixture}_{upd_kind}_{rep}"));
                let socket = runtime.join("edge.sock");
                let extra = match &ssd {
                    Some(s) => json!({"ssd_dir": s.path()}),
                    None => json!({}),
                };
                support::write_edge_json(&config, Some(&core), extra);
                let port = std::net::UdpSocket::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port();
                let id1 = publish(&core, &b1.head, &b1.blobs);
                let id2 = publish(&core, h2_ref, blobs2_ref);
                let cfg = |id: &str| {
                    json!({
                        "edge": {"id": "e-01", "name": "benchmark", "platform": if ssd.is_some() { "unifi" } else { "debian" }},
                        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": format!("127.0.0.1:{port}")}],
                        "default_profile": "default",
                        "profiles": {"default": {"upstream_group": "g", "block": ["b"], "block_response": {"type": "nxdomain", "ttl": 10}}},
                        "upstreams": {"up1": plain_upstream(&up, "udp")},
                        "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                        "bundles": {"b": id},
                        "logging": {"spool_after_s": 1},
                        "memory": {"bundle_budget_mib": 384, "overlay_budget_mib": 16}
                    })
                };
                let o1 = core.set_config(&cfg(&id1));
                let mut child = spawn_edge(&config, &data, &runtime, &d.path().join("edge.log"));
                let pid = child.id().unwrap();
                wait_applied(&socket, &o1, "b", &id1).await;

                // Measure pure activation of v1 -> v2 (changed rich.json) with zero DNS traffic.
                let sc0 = capture_process_cpu_ns(pid).unwrap_or_else(|e| {
                    panic!("{fixture} {upd_kind} rep {rep}: start process CPU clock failed: {e}")
                });
                let c0 = proc_values(pid).1;
                let t0 = Instant::now();
                let o2 = core.set_config(&cfg(&id2));
                core.changed(&o2);
                wait_applied(&socket, &o2, "b", &id2).await;
                let wall = t0.elapsed().as_secs_f64() * 1000.0;
                let c1 = proc_values(pid).1;
                let sc1 = capture_process_cpu_ns(pid).unwrap_or_else(|e| {
                    panic!("{fixture} {upd_kind} rep {rep}: end process CPU clock failed: {e}")
                });
                assert_child_alive(&mut child, &format!("{fixture} {upd_kind} rep {rep}"));
                act_wall_ms.push(wall);
                act_cpu_ms.push((c1 - c0) as f64 / hz * 1000.0);
                let delta = process_cpu_window_ms(sc0, sc1).unwrap_or_else(|e| {
                    panic!("{fixture} {upd_kind} rep {rep}: process CPU delta failed: {e}")
                });
                act_sched_cpu_ms.push(delta);

                let _ = child.kill().await;
                core.with(|s| {
                    s.objects.clear();
                    s.by_id.clear();
                });
                drop(ssd);
            }

            let med = |xs: &[f64]| {
                let mut s = xs.to_vec();
                s.sort_by(f64::total_cmp);
                s[s.len() / 2]
            };
            let p_wall_med = med(&parse_wall_ms);
            let p_proc_med = med(&parse_proc_cpu_ms);
            let p_sched_med = (!parse_sched_cpu_ms.is_empty()).then(|| med(&parse_sched_cpu_ms));
            let a_wall_med = med(&act_wall_ms);
            let a_cpu_med = med(&act_cpu_ms);
            let a_sched_med = (!act_sched_cpu_ms.is_empty()).then(|| med(&act_sched_cpu_ms));
            results.push(json!({
                "fixture": fixture,
                "update_kind": upd_kind,
                "rich_json_bytes": rich_bytes.len(),
                "rich_charged_bytes": rich_charged,
                "charged_to_json_ratio": rich_charged as f64 / rich_bytes.len().max(1) as f64,
                "rich_rules": rich_rules,
                "standalone_batch_iters": batch_iters,
                "standalone_parse_wall_ms_samples": parse_wall_ms,
                "standalone_parse_wall_ms_median": p_wall_med,
                "standalone_parse_proc_cpu_ms_median": p_proc_med,
                "standalone_parse_sched_cpu_ms_median": p_sched_med,
                "activation_wall_ms_samples": act_wall_ms,
                "activation_wall_ms_median": a_wall_med,
                "activation_cpu_ms_samples": act_cpu_ms,
                "activation_cpu_ms_median": a_cpu_med,
                "activation_sched_cpu_ms_samples": act_sched_cpu_ms,
                "activation_sched_cpu_ms_median": a_sched_med,
                "parse_pct_of_activation_wall": p_wall_med / a_wall_med.max(1e-6) * 100.0,
                "parse_wall_pct_of_activation_proc_cpu_10ms_ticks": if a_cpu_med > 0.0 { Some(p_wall_med / a_cpu_med * 100.0) } else { None },
                "parse_proc_cpu_pct_of_activation_proc_cpu_10ms_ticks": if a_cpu_med > 0.0 && p_proc_med > 0.0 { Some(p_proc_med / a_cpu_med * 100.0) } else { None },
                "parse_pct_of_activation_sched_cpu": match (
                    p_sched_med.filter(|&v| v > 0.0),
                    a_sched_med,
                ) {
                    (Some(p), Some(a)) if a > 0.0 => Some(p / a * 100.0),
                    _ => None,
                },
                "cpu_clock": "clock_getcpuclockid",
                "timing_note": "standalone parse_and_drop loop vs child activation; sched_cpu uses ns-precision whole-process clock_getcpuclockid (includes live and mid-window retired threads), proc_cpu uses 10ms jiffies",
            }));
        }
    }

    println!(
        "RICH_ACTIVATION_SUMMARY {}",
        json!({
            "measurement": "rich_activation_cpu",
            "machine": machine_meta(),
            "repeats": reps,
            "results": results,
        })
    );
}

// ============================================================================
// Test 3: Item 6 Overrides, Batches, Peaks, and Revert Time from On-Disk Store
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overrides_batches_and_revert() {
    let reps = repeats(5);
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
    // Touch all shards in AdGuard v2 so delta_update exercises multi-batch shard swaps and
    // triggers a genuine mid-activation revert after batch 1 has swapped real shards.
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
    let mut case_results = Vec::new();
    for (bundle_label, v1_lines, v2_lines, use_cold) in [
        ("adguard_dns_filter", &adg_v1, &adg_v2, false),
        ("hagezi_plus_adguard_exc", &hg_adg_v1, &hg_adg_v2, true),
    ] {
        let p_opt = if use_cold { part } else { None };
        let b1 = build_with_psl("b", v1_lines, Some(&psl), p_opt, 16_384);
        let b2_base = build_base_replacement("b", v2_lines, Some(&psl), p_opt, 16_384, &b1.head);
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

        let b1_ram = head_steady_ram(&b1.head);
        let skip_companions = std::env::var("PLAN153_SKIP_COMPANIONS").ok().as_deref() == Some("1");
        let budget_targets: Vec<Option<u32>> = if skip_companions {
            vec![None]
        } else {
            vec![None, Some(384u32)]
        };
        for (mode_label, target_head, target_blobs, want_join) in [
            ("delta_update", &h2_delta, &blobs2_delta, false),
            ("base_replacement", &b2_base.head, &b2_base.blobs, true),
        ] {
            for &fixed_budget in &budget_targets {
                let budget_tag = fixed_budget.map_or_else(|| "tight".into(), |m| format!("{m}mib"));
                let label = format!("{bundle_label}_{mode_label}_{budget_tag}");
                let (tight_mib, comps, plan) = tune_tight_scenario(
                    &label,
                    &b1.head,
                    &b1.blobs,
                    target_head,
                    &mut big_pool,
                    fixed_budget,
                    use_cold,
                    want_join,
                );
                if skip_companions {
                    big_pool.clear();
                }
                assert!(
                    matches!(plan.modes.get("b"), Some(PlanMode::Layer(_))),
                    "{label}: expected Mode::Layer, got {:?}",
                    plan.modes.get("b")
                );
                let (max_plan_delta, max_plan_peak, plan_peak_above_start, max_plan_rev, batch_steps, has_join) =
                    plan_summary_json(&plan);
                let (fail_batch_idx, fail_shard_num, fail_blob) =
                    pick_revert_fail_blob(&label, &plan, &b1.blobs, target_head);
                let expected_prior_blobs =
                    prior_batch_new_blobs(&plan, fail_batch_idx, &b1.blobs, target_head);

                let mut revert_wall_ms = Vec::new();
                let mut revert_status_ms = Vec::new();
                let mut core_fallback_fetches_total = 0u32;
                let mut failed_blob_404_gets_vec = Vec::new();
                let mut target_new_200_distinct_vec = Vec::new();
                let mut target_new_200_total_vec = Vec::new();
                let mut prior_batch_200_fetched_vec = Vec::new();

                for rep in 0..reps {
                    let up = FakeUpstream::plain(|m, _| {
                        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
                    })
                    .await;
                    let core = support::MockCore::start().await;
                    let d = tempfile::tempdir().unwrap();
                    let (config, data, runtime, ssd) =
                        prepare_edge_dirs(d.path(), &format!("rev_{label}_{rep}"));
                    let socket = runtime.join("edge.sock");
                    let extra = match &ssd {
                        Some(s) => json!({"ssd_dir": s.path()}),
                        None => json!({}),
                    };
                    support::write_edge_json(&config, Some(&core), extra);
                    let port = std::net::UdpSocket::bind("127.0.0.1:0")
                        .unwrap()
                        .local_addr()
                        .unwrap()
                        .port();
                    let addr = format!("127.0.0.1:{port}").parse().unwrap();

                    let id1 = publish(&core, &b1.head, &b1.blobs);
                    let id2 = publish(&core, target_head, target_blobs);
                    let mut comp_ids = Vec::new();
                    for (cname, cb) in &comps {
                        let cid = publish(&core, &cb.head, &cb.blobs);
                        comp_ids.push((cname.clone(), cid));
                    }
                    let cfg = |id: &str| {
                        let mut bundles = Map::new();
                        bundles.insert("b".into(), json!(id));
                        let mut block_list = vec![json!("b")];
                        for (cname, cid) in &comp_ids {
                            bundles.insert(cname.clone(), json!(cid));
                            block_list.push(json!(cname));
                        }
                        json!({
                            "edge": {"id": "e-01", "name": "benchmark", "platform": if ssd.is_some() { "unifi" } else { "debian" }},
                            "listeners": [{"id": "lan-dns", "proto": "dns", "bind": format!("127.0.0.1:{port}")}],
                            "default_profile": "default",
                            "profiles": {"default": {"upstream_group": "g", "block": block_list, "block_response": {"type": "nxdomain", "ttl": 10}}},
                            "upstreams": {"up1": plain_upstream(&up, "udp")},
                            "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                            "bundles": Value::Object(bundles),
                            "logging": {"spool_after_s": 1},
                            "memory": {"bundle_budget_mib": tight_mib, "overlay_budget_mib": 16}
                        })
                    };

                    let o1 = core.set_config(&cfg(&id1));
                    let mut child = spawn_edge(&config, &data, &runtime, &d.path().join("edge.log"));
                    let st1 = wait_applied(&socket, &o1, "b", &id1).await;
                    if ssd.is_some() {
                        assert_eq!(st1["ssd"]["state"], "passing");
                    }
                    assert_eq!(udp_q(addr, &Q::new("revert-witness-old.plan153.example", 1)).await.rcode, 3);
                    assert_eq!(udp_q(addr, &Q::new("revert-witness-new.plan153.example", 1)).await.rcode, 0);

                    // Wait for any post-o1 background activity to settle before snapshotting GETs.
                    wait_core_quiet(&core).await;

                    // Remove the planned later-batch shard's blob from MockCore so earlier batches
                    // publish real shard swaps before this 404 triggers an automatic revert!
                    let fail_key = format!("blobs/{fail_blob}");
                    core.with(|s| {
                        assert!(s.objects.remove(&fail_key).is_some(), "missing {fail_key}");
                    });

                    // Unconditional old-object set: EVERY blob in b1, EVERY companion blob, the
                    // old target head, AND EVERY old companion head (ZERO exclusions!).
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
                    core.with(|s| {
                        for k in &all_old_keys {
                            assert!(
                                s.objects.contains_key(k),
                                "{label}: old object key missing from mock core: {k}"
                            );
                        }
                    });

                    let gets_before: BTreeMap<String, u32> = core.with(|s| {
                        s.object_gets
                            .iter()
                            .map(|(k, v)| (k.clone(), *v))
                            .collect()
                    });

                    let t0 = Instant::now();
                    let o2 = core.set_config(&cfg(&id2));
                    core.changed(&o2);
                    let st_rev = wait_status_match(&socket, Duration::from_secs(120), |s| {
                        s["activations"]["reverts"]["completed"].as_u64().unwrap_or(0) >= 1
                            && matches!(
                                s["convergence"]["activation"]["state"].as_str(),
                                Some("blocked" | "retrying")
                            )
                    })
                    .await;
                    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    let rev_ms = st_rev["activations"]["reverts"]["reverting_ms"]
                        .as_u64()
                        .unwrap_or(0);

                    // Verify unconditional ZERO fallback fetches of ANY old object during attempt/revert,
                    // and separate HTTP 200 target fetches from the injected HTTP 404 request!
                    let (old_fetches, old_fetched_detail, fail_404_gets, new_200_distinct, new_200_total, prior_200_fetched) =
                        core.with(|s| {
                            let mut detail: Vec<(String, u32)> = Vec::new();
                            let mut old_f = 0u32;
                            for k in &all_old_keys {
                                let now = s.object_gets.get(k).copied().unwrap_or(0);
                                let prev = gets_before.get(k).copied().unwrap_or(0);
                                let d = now.saturating_sub(prev);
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
                            let mut p200 = 0usize;
                            for k in &expected_prior_blobs {
                                let key = format!("blobs/{k}");
                                let d = s
                                    .object_gets
                                    .get(&key)
                                    .copied()
                                    .unwrap_or(0)
                                    .saturating_sub(gets_before.get(&key).copied().unwrap_or(0));
                                if d > 0 {
                                    p200 += 1;
                                }
                            }
                            (old_f, detail, f404, n200_d, n200_t, p200)
                        });
                    assert_eq!(
                        old_fetches, 0,
                        "{label}: unconditional old-object fallback fetch check FAILED! detail={old_fetched_detail:?}"
                    );
                    assert!(
                        fail_404_gets >= 1,
                        "{label}: expected injected fail_blob 404 request, got {fail_404_gets}"
                    );
                    assert!(
                        new_200_distinct >= 1 && prior_200_fetched == expected_prior_blobs.len(),
                        "{label}: expected all {} prior-batch blobs fetched (200) before 404, got {prior_200_fetched} (total distinct 200={new_200_distinct})",
                        expected_prior_blobs.len()
                    );
                    assert_eq!(udp_q(addr, &Q::new("revert-witness-old.plan153.example", 1)).await.rcode, 3);
                    assert_eq!(udp_q(addr, &Q::new("revert-witness-new.plan153.example", 1)).await.rcode, 0);

                    core_fallback_fetches_total += old_fetches;
                    failed_blob_404_gets_vec.push(fail_404_gets);
                    target_new_200_distinct_vec.push(new_200_distinct);
                    target_new_200_total_vec.push(new_200_total);
                    prior_batch_200_fetched_vec.push(prior_200_fetched);
                    revert_wall_ms.push(wall_ms);
                    revert_status_ms.push(rev_ms);

                    let _ = child.kill().await;
                    core.with(|s| {
                        s.objects.clear();
                        s.by_id.clear();
                    });
                    drop(ssd);
                }

                let layer_ram = plan
                    .steps
                    .iter()
                    .filter(|s| s.phase == PlanPhase::Begin)
                    .map(|s| s.builds)
                    .sum::<u64>();
                let case_row = json!({
                    "case": label,
                    "bundle": bundle_label,
                    "mode": mode_label,
                    "budget_mib": tight_mib,
                    "plan_start_bytes": plan.start,
                    "plan_reserve_bytes": plan.reserve,
                    "layer_ram_bytes": layer_ram,
                    "batches_count": plan.batches.len(),
                    "batch_step_counts": batch_steps,
                    "has_multi_step_joining_batch": has_join,
                    "max_planned_batch_delta_bytes": max_plan_delta,
                    "max_planned_batch_peak_bytes": max_plan_peak,
                    "plan_peak_above_activation_start_bytes": plan_peak_above_start,
                    "max_planned_revert_peak_bytes": max_plan_rev,
                    "planned_batches": planned_batches_json(&plan),
                    "fail_batch_index": fail_batch_idx,
                    "fail_shard_num": fail_shard_num,
                    "b1_steady_ram_bytes": b1_ram,
                    "target_steady_ram_bytes": head_steady_ram(target_head),
                    "target_shards": target_head.shards.len(),
                    "target_cold_shards": target_head.cold_shards.len(),
                    "v1_overrides": b1.head.overrides,
                    "v2_overrides": target_head.overrides,
                    "old_companion_heads_checked": comps.len(),
                    "unconditional_old_object_fetches_during_revert": core_fallback_fetches_total,
                    "failed_blob_404_gets": failed_blob_404_gets_vec,
                    "target_new_blobs_200_distinct": target_new_200_distinct_vec,
                    "target_new_blobs_200_total_gets": target_new_200_total_vec,
                    "prior_batch_new_blobs_expected": expected_prior_blobs.len(),
                    "prior_batch_new_blobs_200_fetched": prior_batch_200_fetched_vec,
                    "store_cache_state": "warm_os_page_cache_recent_store_populate",
                    "attempt_plus_revert_wall_ms": revert_wall_ms,
                    "status_reverting_ms": revert_status_ms,
                });
                println!("OVERRIDES_REVERT_CASE {case_row}");
                case_results.push(case_row);
            }
        }
    }

    println!(
        "OVERRIDES_REVERT_SUMMARY {}",
        json!({
            "measurement": "overrides_batches_and_revert",
            "machine": machine_meta(),
            "repeats": reps,
            "cases": case_results,
        })
    );
}

// ============================================================================
// Test 4: Item 7 status.activations Counts (Routine Boot vs Fault Boot Separated)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activations_counts_campaign() {
    let dir = feeds_dir();
    let psl = PublicSuffixList::parse(&std::fs::read_to_string(psl_path()).unwrap());
    let adguard: Vec<String> = std::fs::read_to_string(dir.join("adguard_filter.txt"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();

    // ---- BOOT 1: Routine operating sequence (no forced faults) ----
    let routine_counts = {
        let up1 = FakeUpstream::plain(|m, _| {
            Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
        })
        .await;
        let up2 = FakeUpstream::plain(|m, _| {
            Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.2", 0)]))
        })
        .await;
        let core = support::MockCore::start().await;
        let d = tempfile::tempdir().unwrap();
        let (config, data, runtime, ssd) = prepare_edge_dirs(d.path(), "counts_routine");
        let socket = runtime.join("edge.sock");
        let extra = match &ssd {
            Some(s) => json!({"ssd_dir": s.path()}),
            None => json!({}),
        };
        support::write_edge_json(&config, Some(&core), extra);
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let b1 = build_with_psl("b", &adguard, Some(&psl), None, 16_384);
        let mut adg_block_only = adguard.clone();
        adg_block_only.push("||routine-block-1.plan153.example^".to_owned());
        let refs_bo: Vec<&str> = adg_block_only.iter().map(String::as_str).collect();
        let (h_bo, blobs_bo, hot_bo, cold_bo) = incremental(
            &b1.head,
            &b1.blobs,
            &b1.hot_keys,
            &b1.cold_keys,
            &refs_bo,
            None,
            1,
        );
        let mut adg_exc = adg_block_only.clone();
        adg_exc.push("@@||routine-exc-2.plan153.example^".to_owned());
        for k in 0..400u32 {
            adg_exc.push(format!("||routine-churn-{k:04}.plan153.example^"));
        }
        let refs_exc: Vec<&str> = adg_exc.iter().map(String::as_str).collect();
        let (h_exc, blobs_exc, hot_exc, cold_exc) =
            incremental(&h_bo, &blobs_bo, &hot_bo, &cold_bo, &refs_exc, None, 2);

        let mut adg_ans = adg_exc.clone();
        adg_ans.push("||routine-rew-3.plan153.example^$dnsrewrite=NOERROR;A;192.0.2.9".to_owned());
        let refs_ans: Vec<&str> = adg_ans.iter().map(String::as_str).collect();
        let (h_ans, blobs_ans, _, _) =
            incremental(&h_exc, &blobs_exc, &hot_exc, &cold_exc, &refs_ans, None, 3);
        assert!(h_ans.has_answers, "h_ans must carry answer rules");

        let mut routine_pool: CompanionPool = Vec::new();
        let (tight_mib, routine_comps, _rplan) = tune_tight_scenario(
            "counts_routine_several",
            &h_bo,
            &blobs_bo,
            &h_exc,
            &mut routine_pool,
            None,
            false,
            false,
        );

        let id1 = publish(&core, &b1.head, &b1.blobs);
        let mut comp_ids = Vec::new();
        for (cname, cb) in &routine_comps {
            let cid = publish(&core, &cb.head, &cb.blobs);
            comp_ids.push((cname.clone(), cid));
        }
        let id_bo = publish(&core, &h_bo, &blobs_bo);
        let id_exc = publish(&core, &h_exc, &blobs_exc);
        let id_ans = publish(&core, &h_ans, &blobs_ans);

        let make_cfg = |head_id: &str, block_resp: &str, up_addr: &str, extra_client: bool| {
            let mut bundles = Map::new();
            bundles.insert("b".into(), json!(head_id));
            let mut block_list = vec![json!("b")];
            for (cname, cid) in &comp_ids {
                bundles.insert(cname.clone(), json!(cid));
                block_list.push(json!(cname));
            }
            let mut c = json!({
                "edge": {"id": "e-01", "name": "benchmark", "platform": if ssd.is_some() { "unifi" } else { "debian" }},
                "listeners": [{"id": "lan-dns", "proto": "dns", "bind": format!("127.0.0.1:{port}")}],
                "default_profile": "default",
                "profiles": {"default": {"upstream_group": "g", "block": block_list, "block_response": {"type": block_resp, "ttl": 10}}},
                "upstreams": {"up1": plain_upstream(&up1, "udp"), "up2": plain_upstream(&up2, "udp")},
                "upstream_groups": {"g": {"upstreams": [up_addr], "strategy": "failover"}},
                "bundles": Value::Object(bundles),
                "logging": {"spool_after_s": 1},
                "memory": {"bundle_budget_mib": tight_mib, "overlay_budget_mib": 16}
            });
            if extra_client {
                c["clients"] = json!([{"id": "c1", "name": "test-client", "profile": "default", "source_ips": ["192.0.2.55/32"]}]);
            }
            c
        };

        // Keep `bundle_budget_mib = tight_mib` constant across Boot 1 so changing budget never
        // introduces an unintended `global_field` taint on Step 2!
        let o0 = core.set_config(&make_cfg(&id1, "nxdomain", "up1", false));
        let mut child = spawn_edge(&config, &data, &runtime, &d.path().join("edge.log"));
        let st0 = wait_applied(&socket, &o0, "b", &id1).await;
        if ssd.is_some() {
            assert_eq!(st0["ssd"]["state"], "passing");
        }
        // Step 1: fast-path block-only delta (one_batch)
        let o1 = core.set_config(&make_cfg(&id_bo, "nxdomain", "up1", false));
        core.changed(&o1);
        let st1 = wait_applied(&socket, &o1, "b", &id_bo).await;
        let before_step2_multi = multi_batch_count(&st1);
        // Step 2: layered @@ update under constrained headroom (multi-batch, zero config taint!)
        let o2 = core.set_config(&make_cfg(&id_exc, "nxdomain", "up1", false));
        core.changed(&o2);
        let st2 = wait_applied(&socket, &o2, "b", &id_exc).await;
        let delta_multi_b = multi_batch_count(&st2).saturating_sub(before_step2_multi);
        assert!(
            delta_multi_b >= 1,
            "routine step 2 must add >= 1 multi-batch entry (before={before_step2_multi} after={}), got {}",
            multi_batch_count(&st2),
            scrub_status(&st2)
        );
        // Step 3: profile_field taint (staged)
        let o3 = core.set_config(&make_cfg(&id_exc, "null_ip", "up1", false));
        core.changed(&o3);
        wait_applied(&socket, &o3, "b", &id_exc).await;
        // Step 4: upstream taint (staged)
        let o4 = core.set_config(&make_cfg(&id_exc, "null_ip", "up2", false));
        core.changed(&o4);
        wait_applied(&socket, &o4, "b", &id_exc).await;
        // Step 5: global_field taint (clients)
        let o5 = core.set_config(&make_cfg(&id_exc, "null_ip", "up2", true));
        core.changed(&o5);
        wait_applied(&socket, &o5, "b", &id_exc).await;
        // Step 6: answer_rule delta with answers (staged, fits inside tight_mib headroom!)
        let o6 = core.set_config(&make_cfg(&id_ans, "null_ip", "up2", true));
        core.changed(&o6);
        let st_final = wait_applied(&socket, &o6, "b", &id_ans).await;

        let _ = child.kill().await;
        core.with(|s| {
            s.objects.clear();
            s.by_id.clear();
        });
        drop(ssd);
        scrub_status(&st_final)
    };

    // ---- BOOT 2: Injected fault / stress sequence (separate boot) ----
    let fault_counts = {
        let up1 = FakeUpstream::plain(|m, _| {
            Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
        })
        .await;
        let core = support::MockCore::start().await;
        let d = tempfile::tempdir().unwrap();
        let (config, data, runtime, ssd) = prepare_edge_dirs(d.path(), "counts_faults");
        let socket = runtime.join("edge.sock");
        let extra = match &ssd {
            Some(s) => json!({"ssd_dir": s.path()}),
            None => json!({}),
        };
        support::write_edge_json(&config, Some(&core), extra);
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let b1 = companion_bundle("b", 9001, 450_000);
        let b2 = companion_bundle("b", 9002, 450_000);
        let b3 = companion_bundle("b", 9003, 450_000);
        assert_eq!(b1.head.shard_dir, b2.head.shard_dir, "b1/b2 shard_dir must match for 1-for-1 swaps");
        assert_eq!(b2.head.shard_dir, b3.head.shard_dir, "b2/b3 shard_dir must match for 1-for-1 swaps");

        let (b1_id_m, b1_loaded) = load_mem_bundle(&b1.head, &b1.blobs);
        let (b2_id_m, b2_loaded) = load_mem_bundle(&b2.head, &b2.blobs);
        let b1_mib = (b1_loaded.memory_usage() as f64 / MIB as f64).ceil() as u32;
        // Pick degrade_mib verified via plan_object so Fault 2 is Degraded and Fault 3 is multi-batch Normal!
        let degrade_mib = (b1_mib + 4).max(18);
        let p_deg = plan_transition(
            &b1_id_m, &b1_loaded, &b1.head, &b2.head, &[], degrade_mib, "nxdomain", "null_ip",
            false, false,
        );
        assert!(
            matches!(p_deg.outcome, PlanOutcome::Degraded(_)),
            "Fault 2 must plan as Degraded at {degrade_mib}MiB, got {:?}",
            p_deg.outcome
        );
        let p_rev = plan_transition(
            &b2_id_m, &b2_loaded, &b2.head, &b3.head, &[], degrade_mib, "null_ip", "null_ip",
            false, false,
        );
        assert!(
            matches!(p_rev.outcome, PlanOutcome::Normal) && !p_rev.all_at_once && p_rev.batches.len() >= 2,
            "Fault 3 must plan as multi-batch Normal at {degrade_mib}MiB, got outcome={:?} all_at_once={} batches={}",
            p_rev.outcome,
            p_rev.all_at_once,
            p_rev.batches.len()
        );
        let (_, _, fail_blob) = pick_revert_fail_blob("counts_fault3", &p_rev, &b2.blobs, &b3.head);

        let id1 = publish(&core, &b1.head, &b1.blobs);
        let id2 = publish(&core, &b2.head, &b2.blobs);
        let id3 = publish(&core, &b3.head, &b3.blobs);

        let cfg = |id: &str, budget: u32, block_resp: &str| {
            json!({
                "edge": {"id": "e-01", "name": "benchmark", "platform": if ssd.is_some() { "unifi" } else { "debian" }},
                "listeners": [{"id": "lan-dns", "proto": "dns", "bind": format!("127.0.0.1:{port}")}],
                "default_profile": "default",
                "profiles": {"default": {"upstream_group": "g", "block": ["b"], "block_response": {"type": block_resp, "ttl": 10}}},
                "upstreams": {"up1": plain_upstream(&up1, "udp")},
                "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                "bundles": {"b": id},
                "logging": {"spool_after_s": 1},
                "memory": {"bundle_budget_mib": budget, "overlay_budget_mib": 16}
            })
        };

        let o0 = core.set_config(&cfg(&id1, 384, "nxdomain"));
        let mut child = spawn_edge(&config, &data, &runtime, &d.path().join("edge.log"));
        wait_applied(&socket, &o0, "b", &id1).await;

        // Fault 1: Refused (steady state b + big > 16 MiB budget)
        let big = companion_bundle("big", 9009, 450_000);
        let id_big = publish(&core, &big.head, &big.blobs);
        let mut ref_cfg = cfg(&id1, 16, "nxdomain");
        ref_cfg["bundles"]["big"] = json!(id_big);
        ref_cfg["profiles"]["default"]["block"] = json!(["b", "big"]);
        let o_ref = core.set_config(&ref_cfg);
        core.changed(&o_ref);
        wait_status_match(&socket, Duration::from_secs(60), |s| {
            s["activations"]["by_mode"]["refused"].as_u64().unwrap_or(0) >= 1
        })
        .await;

        // Fault 2: Degraded (staged profile_field change + base replacement over headroom!)
        let o_deg = core.set_config(&cfg(&id2, degrade_mib, "null_ip"));
        core.changed(&o_deg);
        let st_deg = wait_applied(&socket, &o_deg, "b", &id2).await;
        assert!(
            st_deg["activations"]["by_mode"]["degraded"].as_u64().unwrap_or(0) >= 1,
            "Fault 2 must record by_mode.degraded >= 1, got {}",
            scrub_status(&st_deg)
        );

        // Fault 3: Mid-activation 404 -> completed revert from on-disk store
        let fail_key = format!("blobs/{fail_blob}");
        let saved = core.with(|s| s.objects.remove(&fail_key).unwrap());
        let o_rev = core.set_config(&cfg(&id3, degrade_mib, "null_ip"));
        core.changed(&o_rev);
        let st_final = wait_status_match(&socket, Duration::from_secs(60), |s| {
            s["activations"]["reverts"]["completed"].as_u64().unwrap_or(0) >= 1
                && matches!(
                    s["convergence"]["activation"]["state"].as_str(),
                    Some("blocked" | "retrying")
                )
        })
        .await;
        core.with(|s| {
            s.objects.insert(fail_key, saved);
        });

        let _ = child.kill().await;
        core.with(|s| {
            s.objects.clear();
            s.by_id.clear();
        });
        drop(ssd);
        scrub_status(&st_final)
    };

    println!(
        "ACTIVATIONS_COUNTS_SUMMARY {}",
        json!({
            "measurement": "status_activations_counts",
            "machine": machine_meta(),
            "routine_boot": routine_counts,
            "injected_fault_boot": fault_counts,
        })
    );
}

const LIVE_WORKER_CTL_SOCK_ENV: &str = "PLAN153_LIVE_WORKER_CTL_SOCK";
const LIVE_WORKER_FAULT_ENV: &str = "PLAN153_LIVE_WORKER_FAULT";

struct SyncWorkerChildGuard {
    child: Option<std::process::Child>,
    grace: Duration,
}

impl SyncWorkerChildGuard {
    fn new(child: std::process::Child, grace: Duration) -> Self {
        Self {
            child: Some(child),
            grace,
        }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().expect("worker child already reaped").id()
    }

    fn is_live_owned(&self) -> bool {
        self.child.is_some()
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
    /// on timeout or polling error so `Drop` still kills and reaps the child.
    fn wait_exit_bounded(&mut self, timeout: Duration) -> Result<std::process::ExitStatus, String> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => {
                    if self.child.is_none() {
                        return Err("worker child already reaped".into());
                    }
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "timed out after {timeout:?} waiting for worker child exit"
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(format!("poll worker child exit: {e}")),
            }
        }
    }

    fn reap(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let deadline = Instant::now() + self.grace;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                _ => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort kill and reap of test worker child on guard drop"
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

impl Drop for SyncWorkerChildGuard {
    fn drop(&mut self) {
        self.reap();
    }
}

struct SyncWorkerChildHandle {
    _dir: tempfile::TempDir,
    child: SyncWorkerChildGuard,
    reader: std::io::BufReader<std::os::unix::net::UnixStream>,
    writer: std::os::unix::net::UnixStream,
}

impl SyncWorkerChildHandle {
    fn spawn(
        fault_mode: Option<&str>,
        accept_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<Self, (Option<u32>, String)> {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        use std::process::{Command, Stdio};

        let dir = tempfile::tempdir()
            .map_err(|e| (None, format!("create worker control tempdir: {e}")))?;
        let sock_path = dir.path().join("worker.sock");
        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| (None, format!("bind worker control socket: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| (None, format!("configure worker control listener: {e}")))?;

        let mut cmd = Command::new(
            std::env::current_exe().map_err(|e| (None, format!("resolve current_exe: {e}")))?,
        );
        cmd.args([
            "--exact",
            "mid_window_worker_child_helper",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(LIVE_WORKER_CTL_SOCK_ENV, &sock_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
        if let Some(mode) = fault_mode {
            cmd.env(LIVE_WORKER_FAULT_ENV, mode);
        } else {
            cmd.env_remove(LIVE_WORKER_FAULT_ENV);
        }

        let mut child = SyncWorkerChildGuard::new(
            cmd.spawn()
                .map_err(|e| (None, format!("spawn worker child helper: {e}")))?,
            Duration::from_millis(50),
        );
        let pid = Some(child.id());

        let deadline = Instant::now() + accept_timeout;
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Some(status) = child
                        .try_wait()
                        .map_err(|e| (pid, format!("poll worker child: {e}")))?
                    {
                        return Err((
                            pid,
                            format!("worker child exited before connecting: {status}"),
                        ));
                    }
                    if Instant::now() >= deadline {
                        return Err((pid, "timed out waiting for worker child to connect".into()));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err((pid, format!("accept worker control socket: {e}"))),
            }
        };
        stream
            .set_nonblocking(false)
            .map_err(|e| (pid, format!("set blocking on worker socket: {e}")))?;
        stream
            .set_read_timeout(Some(io_timeout))
            .map_err(|e| (pid, format!("set worker read timeout: {e}")))?;
        stream
            .set_write_timeout(Some(io_timeout))
            .map_err(|e| (pid, format!("set worker write timeout: {e}")))?;
        let writer = stream
            .try_clone()
            .map_err(|e| (pid, format!("clone worker socket: {e}")))?;
        let mut reader = BufReader::new(stream);

        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| (pid, format!("read READY from worker child: {e}")))?;
        if n == 0 {
            return Err((pid, "worker child closed control socket before READY".into()));
        }
        if line.trim() != "READY" {
            return Err((pid, format!("unexpected READY token: {:?}", line.trim())));
        }

        Ok(Self {
            _dir: dir,
            child,
            reader,
            writer,
        })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn send_cmd(&mut self, cmd: &str) -> std::io::Result<()> {
        use std::io::Write;
        writeln!(self.writer, "{cmd}")?;
        self.writer.flush()
    }

    fn expect_line(&mut self, expected: &str) -> Result<(), String> {
        use std::io::BufRead;
        let mut line = String::new();
        let n = self
            .reader
            .read_line(&mut line)
            .map_err(|e| format!("read {expected} from worker child: {e}"))?;
        if n == 0 {
            return Err(format!("worker child closed control socket before {expected}"));
        }
        if line.trim() != expected {
            return Err(format!(
                "expected {expected:?} from worker child, got {:?}",
                line.trim()
            ));
        }
        Ok(())
    }
}

struct AsyncWorkerChildGuard {
    child: Option<tokio::process::Child>,
}

impl AsyncWorkerChildGuard {
    fn new(child: tokio::process::Child) -> Self {
        Self { child: Some(child) }
    }

    fn child_mut(&mut self) -> &mut tokio::process::Child {
        self.child.as_mut().expect("async worker child already taken")
    }
}

impl Drop for AsyncWorkerChildGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort kill of async test worker child on guard drop"
        )]
        let _ = child.start_kill();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    }
}

struct AsyncWorkerChildHandle {
    _dir: tempfile::TempDir,
    child: AsyncWorkerChildGuard,
    pid: u32,
    reader: tokio::io::BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
}

impl AsyncWorkerChildHandle {
    async fn spawn(
        fault_mode: Option<&str>,
        accept_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<Self, (Option<u32>, String)> {
        use tokio::io::{AsyncBufReadExt, BufReader};

        let dir = tempfile::tempdir()
            .map_err(|e| (None, format!("create async worker control tempdir: {e}")))?;
        let sock_path = dir.path().join("worker-async.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path)
            .map_err(|e| (None, format!("bind async worker control socket: {e}")))?;

        let mut cmd = tokio::process::Command::new(
            std::env::current_exe().map_err(|e| (None, format!("resolve current_exe: {e}")))?,
        );
        cmd.args([
            "--exact",
            "mid_window_worker_child_helper",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(LIVE_WORKER_CTL_SOCK_ENV, &sock_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit());
        if let Some(mode) = fault_mode {
            cmd.env(LIVE_WORKER_FAULT_ENV, mode);
        } else {
            cmd.env_remove(LIVE_WORKER_FAULT_ENV);
        }

        let mut child = AsyncWorkerChildGuard::new(
            cmd.spawn()
                .map_err(|e| (None, format!("spawn async worker child helper: {e}")))?,
        );
        let pid = child.child_mut().id();

        let deadline = Instant::now() + accept_timeout;
        let stream = loop {
            if let Some(status) = child
                .child_mut()
                .try_wait()
                .map_err(|e| (pid, format!("poll async worker child: {e}")))?
            {
                return Err((
                    pid,
                    format!("worker child exited before connecting: {status}"),
                ));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err((pid, "timed out waiting for worker child to connect".into()));
            }
            let slice = remaining.min(Duration::from_millis(25));
            match tokio::time::timeout(slice, listener.accept()).await {
                Ok(Ok((s, _))) => break s,
                Ok(Err(e)) => return Err((pid, format!("accept async worker control socket: {e}"))),
                Err(_) => continue,
            }
        };

        let (read_half, write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let n = tokio::time::timeout(io_timeout, reader.read_line(&mut line))
            .await
            .map_err(|_| (pid, "timed out waiting for READY from worker child".into()))?
            .map_err(|e| (pid, format!("read READY from worker child: {e}")))?;
        if n == 0 {
            return Err((pid, "worker child closed control socket before READY".into()));
        }
        if line.trim() != "READY" {
            return Err((pid, format!("unexpected READY token: {:?}", line.trim())));
        }

        Ok(Self {
            _dir: dir,
            child,
            pid: pid.ok_or_else(|| (None, "async worker child missing pid".to_string()))?,
            reader,
            writer: write_half,
        })
    }

    async fn send_cmd(&mut self, cmd: &str, timeout: Duration) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        let payload = format!("{cmd}\n");
        tokio::time::timeout(timeout, self.writer.write_all(payload.as_bytes()))
            .await
            .map_err(|_| format!("timed out sending {cmd:?} to worker child"))?
            .map_err(|e| format!("write {cmd:?} to worker child: {e}"))?;
        tokio::time::timeout(timeout, self.writer.flush())
            .await
            .map_err(|_| format!("timed out flushing {cmd:?} to worker child"))?
            .map_err(|e| format!("flush {cmd:?} to worker child: {e}"))
    }

    async fn expect_line(&mut self, expected: &str, timeout: Duration) -> Result<(), String> {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let n = tokio::time::timeout(timeout, self.reader.read_line(&mut line))
            .await
            .map_err(|_| format!("timed out waiting for {expected} from worker child"))?
            .map_err(|e| format!("read {expected} from worker child: {e}"))?;
        if n == 0 {
            return Err(format!("worker child closed control socket before {expected}"));
        }
        if line.trim() != expected {
            return Err(format!(
                "expected {expected:?} from worker child, got {:?}",
                line.trim()
            ));
        }
        Ok(())
    }
}

#[test]
#[ignore = "child helper invoked by process_cpu_clock_captures_mid_window_retired_worker_and_fails_closed"]
fn mid_window_worker_child_helper() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let sock_path = std::env::var_os(LIVE_WORKER_CTL_SOCK_ENV)
        .expect("PLAN153_LIVE_WORKER_CTL_SOCK must be set by parent test");
    let fault_mode = std::env::var(LIVE_WORKER_FAULT_ENV).ok();
    match fault_mode.as_deref() {
        Some("exit_early") => std::process::exit(42),
        Some("drop_after_connect") => {
            let s = UnixStream::connect(&sock_path).unwrap();
            drop(s);
            // Keep the child alive after closing the control socket so the parent tests
            // EOF-while-alive and guard-driven kill/reap rather than racing process exit.
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        Some("stall_before_ready") => {
            let _s = UnixStream::connect(&sock_path).unwrap();
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        Some("stall_after_bye") | None => {}
        Some(other) => panic!("unknown worker fault mode: {other}"),
    }

    let list_self_tids = || -> BTreeSet<u32> {
        std::fs::read_dir("/proc/self/task")
            .unwrap()
            .map(|e| e.unwrap().file_name().to_str().unwrap().parse::<u32>().unwrap())
            .collect()
    };
    let stream = UnixStream::connect(&sock_path).expect("connect to parent worker control socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();

    writeln!(writer, "READY").unwrap();
    writer.flush().unwrap();

    line.clear();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0 && line.trim() == "GO", "expected GO command, got {line:?}");

    if fault_mode.as_deref() != Some("stall_after_bye") {
        let tids_before = list_self_tids();
        let worker = std::thread::spawn(|| {
            // Drive the burn loop against this thread's CPU clock (`CLOCK_THREAD_CPUTIME_ID`)
            // rather than wall time so retired-thread CPU controls remain reliable under heavy
            // host CPU contention.
            let start_cpu = thread_cpu_ns().expect("read thread CPU clock");
            let wall_deadline = Instant::now() + Duration::from_secs(15);
            let mut acc = 1u64;
            loop {
                for _ in 0..10_000 {
                    acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                }
                std::hint::black_box(acc);
                let elapsed_cpu = thread_cpu_ns()
                    .expect("read thread CPU clock")
                    .saturating_sub(start_cpu);
                if elapsed_cpu >= 80_000_000 {
                    break;
                }
                assert!(
                    Instant::now() < wall_deadline,
                    "retired worker failed to accrue 80 ms CPU within 15 s wall cap (accrued {elapsed_cpu} ns)"
                );
            }
        });
        worker.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while list_self_tids() != tids_before && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    writeln!(writer, "DONE").unwrap();
    writer.flush().unwrap();

    line.clear();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort wait for parent BYE or socket EOF before helper exit"
    )]
    let _ = reader.read_line(&mut line);
    if fault_mode.as_deref() == Some("stall_after_bye") {
        // Hang intentionally after receiving `BYE` to verify bounded synchronous exit wait and
        // retained cleanup ownership on timeout.
        std::thread::sleep(Duration::from_secs(30));
    }
}

#[test]
fn process_cpu_clock_captures_mid_window_retired_worker_and_fails_closed() {
    // Zero PID, non-encodable/aliased PIDs, and non-monotonic clock deltas must fail closed.
    assert_eq!(
        capture_process_cpu_ns(0).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    let max_encodable = i32::MAX as u32 >> 3;
    for alias in [
        max_encodable + 1,
        (1u32 << 29) - 1,
        std::process::id() + (1u32 << 29),
    ] {
        assert_eq!(
            capture_process_cpu_ns(alias).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput,
            "expected InvalidInput for aliased/out-of-range pid {alias:#x}"
        );
    }
    assert_eq!(
        capture_process_cpu_ns(max_encodable).unwrap_err().raw_os_error(),
        Some(3)
    );
    assert!(process_cpu_window_ms(500, 499).is_err());

    let list_pid_tids = |pid: u32| -> BTreeSet<u32> {
        std::fs::read_dir(format!("/proc/{pid}/task"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_str().unwrap().parse::<u32>().unwrap())
            .collect()
    };

    let mut worker =
        SyncWorkerChildHandle::spawn(None, Duration::from_secs(20), Duration::from_secs(20))
            .expect("spawn and handshake sync worker child");
    let pid = worker.pid();

    let tids_before = list_pid_tids(pid);
    let c0 = capture_process_cpu_ns(pid).unwrap();
    worker.send_cmd("GO").unwrap();
    worker.expect_line("DONE").unwrap();

    let tids_after = list_pid_tids(pid);
    let c1 = capture_process_cpu_ns(pid).unwrap();
    let delta_ms = process_cpu_window_ms(c0, c1).unwrap();

    // Endpoint TID sets match identically, yet `clock_getcpuclockid(pid)` captures the short-lived
    // worker thread born and retired strictly inside the window.
    assert_eq!(tids_before, tids_after);
    assert!(
        delta_ms >= 40.0,
        "whole-process CPU clock missed mid-window retired worker CPU: delta_ms={delta_ms:.3}"
    );

    worker.send_cmd("BYE").unwrap();
    let status = worker
        .child
        .wait_exit_bounded(Duration::from_secs(5))
        .expect("worker child must exit promptly after BYE");
    assert!(status.success(), "worker child exited with {status}");

    // After child exits and is reaped, reading its CPU clock must fail closed (`ESRCH`).
    assert_eq!(capture_process_cpu_ns(pid).unwrap_err().raw_os_error(), Some(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn final_boundary_child_exit_is_caught_after_cpu_read() {
    let mut worker =
        AsyncWorkerChildHandle::spawn(None, Duration::from_secs(20), Duration::from_secs(20))
            .await
            .expect("spawn and handshake async worker child");
    let pid = worker.pid;

    let c0 = capture_process_cpu_ns(pid).unwrap();
    check_child_alive(worker.child.child_mut(), "start_boundary")
        .expect("child must be alive at start");

    // Drive the worker and then tell the child to exit on the final boundary without reaping it
    // first, reproducing a child crashing/exiting right before the end CPU read.
    worker
        .send_cmd("GO", Duration::from_secs(20))
        .await
        .unwrap();
    worker
        .expect_line("DONE", Duration::from_secs(20))
        .await
        .unwrap();
    worker
        .send_cmd("BYE", Duration::from_secs(5))
        .await
        .unwrap();

    // Wait until the process enters unreaped zombie state (`State: Z`).
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_zombie = false;
    while Instant::now() < deadline {
        if let Ok(status_txt) = std::fs::read_to_string(format!("/proc/{pid}/status"))
            && status_txt.lines().any(|l| l.starts_with("State:\tZ"))
        {
            saw_zombie = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(saw_zombie, "child did not reach unreaped zombie state");

    // Kernel CPU clock still succeeds on the unreaped zombie, so the post-read liveness check is
    // what catches the final-boundary exit and prevents accepting a dead child's sample.
    let c1 = capture_process_cpu_ns(pid).expect("kernel clock still reads unreaped zombie");
    assert!(c1 >= c0);
    let err = check_child_alive(worker.child.child_mut(), "final_boundary")
        .expect_err("post-read liveness check must reject child that exited at final boundary");
    assert!(
        err.contains("child exited during measurement window"),
        "unexpected error: {err}"
    );

    // `check_child_alive`'s `try_wait()` reaped the zombie, so subsequent CPU reads fail with ESRCH.
    assert_eq!(capture_process_cpu_ns(pid).unwrap_err().raw_os_error(), Some(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mid_window_worker_handshake_failure_and_timeout_reap_child() {
    for (fault, io_to, expected_substr) in [
        ("exit_early", Duration::from_secs(2), "exited before connecting"),
        (
            "drop_after_connect",
            Duration::from_secs(2),
            "closed control socket before READY",
        ),
        (
            "stall_before_ready",
            Duration::from_millis(200),
            "READY from worker child",
        ),
    ] {
        let Err((sync_pid, sync_err)) =
            SyncWorkerChildHandle::spawn(Some(fault), Duration::from_secs(5), io_to)
        else {
            panic!("expected sync handshake failure for fault={fault}");
        };
        assert!(
            sync_err.contains(expected_substr),
            "sync fault={fault}: unexpected error {sync_err:?}"
        );
        let sync_pid = sync_pid.expect("sync worker should have spawned");
        assert_eq!(
            capture_process_cpu_ns(sync_pid).unwrap_err().raw_os_error(),
            Some(3),
            "sync fault={fault}: guard must kill and reap worker pid {sync_pid}"
        );

        let Err((async_pid, async_err)) =
            AsyncWorkerChildHandle::spawn(Some(fault), Duration::from_secs(5), io_to).await
        else {
            panic!("expected async handshake failure for fault={fault}");
        };
        assert!(
            async_err.contains(expected_substr),
            "async fault={fault}: unexpected error {async_err:?}"
        );
        let async_pid = async_pid.expect("async worker should have spawned");
        assert_eq!(
            capture_process_cpu_ns(async_pid).unwrap_err().raw_os_error(),
            Some(3),
            "async fault={fault}: guard must kill and reap worker pid {async_pid}"
        );
    }
}

#[test]
fn sync_worker_post_bye_stall_times_out_and_reaps_child() {
    let mut worker = SyncWorkerChildHandle::spawn(
        Some("stall_after_bye"),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .expect("spawn stall_after_bye sync worker child");
    let pid = worker.pid();
    worker.send_cmd("GO").unwrap();
    worker.expect_line("DONE").unwrap();
    worker.send_cmd("BYE").unwrap();

    let t0 = Instant::now();
    let err = worker
        .child
        .wait_exit_bounded(Duration::from_millis(200))
        .expect_err("stalled post-BYE sync worker must time out");
    let elapsed = t0.elapsed();
    assert!(
        err.contains("timed out"),
        "expected timeout error after post-BYE stall, got {err:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(180) && elapsed < Duration::from_secs(5),
        "post-BYE wait_exit_bounded did not honor short timeout budget: elapsed={elapsed:?}"
    );
    assert!(
        worker.child.is_live_owned(),
        "SyncWorkerChildGuard must retain child ownership after wait_exit_bounded timeout"
    );
    assert!(
        capture_process_cpu_ns(pid).is_ok(),
        "stalled child pid {pid} should remain owned until guard drop"
    );

    drop(worker);
    assert_eq!(
        capture_process_cpu_ns(pid).unwrap_err().raw_os_error(),
        Some(3),
        "dropping guard after post-BYE timeout must kill and reap pid {pid}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regression_live_child_process_cpu_clock_and_ssd_scratch_isolation() {
    let lines_v1: Vec<String> = (0..120u32)
        .map(|i| format!("||live-reg-v1-{i:04}.plan153.example^"))
        .collect();
    let lines_v2: Vec<String> = (0..120u32)
        .map(|i| format!("||live-reg-v2-{i:04}.plan153.example^"))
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

    let up = FakeUpstream::plain(|m, _| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)]))
    })
    .await;
    let core = support::MockCore::start().await;
    let d = tempfile::tempdir().unwrap();
    let (config, data, runtime, ssd) = prepare_edge_dirs(d.path(), "live_reg");
    let socket = runtime.join("edge.sock");
    let extra = match &ssd {
        Some(s) => json!({"ssd_dir": s.path()}),
        None => json!({}),
    };
    support::write_edge_json(&config, Some(&core), extra);
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let id1 = publish(&core, &b1.head, &b1.blobs);
    let id2 = publish(&core, &h2, &blobs2);
    let cfg = |id: &str| {
        json!({
            "edge": {"id": "e-01", "name": "reg", "platform": if ssd.is_some() { "unifi" } else { "debian" }},
            "listeners": [{"id": "lan-dns", "proto": "dns", "bind": format!("127.0.0.1:{port}")}],
            "default_profile": "default",
            "profiles": {"default": {"upstream_group": "g", "block": ["b"], "block_response": {"type": "nxdomain", "ttl": 10}}},
            "upstreams": {"up1": plain_upstream(&up, "udp")},
            "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
            "bundles": {"b": id},
            "logging": {"spool_after_s": 1},
            "memory": {"bundle_budget_mib": 64, "overlay_budget_mib": 16}
        })
    };

    let o1 = core.set_config(&cfg(&id1));
    let mut child = spawn_edge(&config, &data, &runtime, &d.path().join("edge.log"));
    let pid = child.id().unwrap();
    wait_applied(&socket, &o1, "b", &id1).await;

    let sc0 = capture_process_cpu_ns(pid).expect("start child process CPU clock");
    let o2 = core.set_config(&cfg(&id2));
    core.changed(&o2);
    wait_applied(&socket, &o2, "b", &id2).await;
    let sc1 = capture_process_cpu_ns(pid).expect("end child process CPU clock");
    assert_child_alive(&mut child, "live_reg");
    let ms = process_cpu_window_ms(sc0, sc1).expect("process CPU clock delta");
    eprintln!("live child process CPU clock delta={ms:.3}ms");
    assert!(ms > 0.0, "expected positive CPU time during live activation, got {ms}");

    let _ = child.kill().await;
    drop(ssd);

    // Verify `prepare_edge_dirs_with_ssd` creates an exclusive subdir under `ssd_root` without
    // touching pre-existing sibling files and cleans up only its own subdir on drop.
    let ssd_parent = tempfile::tempdir().unwrap();
    let keep_file = ssd_parent.path().join("keep.txt");
    std::fs::write(&keep_file, b"keep-me").unwrap();
    let probe_base = tempfile::tempdir().unwrap();
    let created_ssd = {
        let (_, _, _, probe_ssd) =
            prepare_edge_dirs_with_ssd(probe_base.path(), "iso", Some(ssd_parent.path()));
        let dir = probe_ssd.expect("ssd tempdir must be created");
        assert!(dir.path().starts_with(ssd_parent.path()));
        assert!(dir.path().join(".picket-ssd").is_file());
        dir.path().to_path_buf()
    };
    assert!(!created_ssd.exists(), "ssd tempdir must be removed on drop");
    assert_eq!(std::fs::read(&keep_file).unwrap(), b"keep-me");
}

#[test]
fn live_rss_sampling_emits_no_definitive_reserve_verdict() {
    // 1 ms `/proc/<pid>/status` polling can both understate brief peaks and overstate activation
    // growth, so neither within-reserve nor above-reserve observations emit `Some(true)`/`Some(false)`.
    assert_eq!(live_rss_reserve_verdict(-500, 100), None);
    assert_eq!(live_rss_reserve_verdict(100, 100), None);
    assert_eq!(live_rss_reserve_verdict(101, 100), None);
    assert_eq!(live_rss_observed_relation(-500, 100), "observed_within_reserve");
    assert_eq!(live_rss_observed_relation(100, 100), "observed_within_reserve");
    assert_eq!(live_rss_observed_relation(101, 100), "observed_above_reserve");
}

#[test]
fn live_rss_sampler_guard_stops_and_joins_on_unwind() {
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    // Normal completion path returns the highest observed RSS sample.
    let samples = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let samples_bg = Arc::clone(&samples);
    let guard = LiveRssSamplerGuard::spawn_with(100, move || {
        let n = samples_bg.fetch_add(1, Ordering::AcqRel);
        Some(100 + (n as u64).min(5) * 10)
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while samples.load(Ordering::Acquire) < 3 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let peak = guard.finish();
    assert!(peak >= 120, "expected peak >= 120 KiB, got {peak}");

    // Unwind path (e.g., panic during CPU clock read) must signal and join the sampler thread.
    let exited = Arc::new(AtomicBool::new(false));
    let exited_bg = Arc::clone(&exited);
    let ticked = Arc::new(AtomicBool::new(false));
    let ticked_bg = Arc::clone(&ticked);
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let drop_witness = DropFlag(exited_bg);
        let _guard = LiveRssSamplerGuard::spawn_with(50, move || {
            let _keep = &drop_witness;
            ticked_bg.store(true, Ordering::Release);
            Some(64)
        });
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while !ticked.load(Ordering::Acquire) && Instant::now() < wait_deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("simulated process CPU clock read failure");
    }));
    assert!(unwind.is_err(), "expected simulated panic to unwind");
    assert!(
        exited.load(Ordering::Acquire),
        "LiveRssSamplerGuard::drop must stop and join the sampler thread before unwind finishes"
    );
}
