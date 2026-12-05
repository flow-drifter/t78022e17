//! Measurements: allocated disk bytes by component, a sampler for the peak during a phase, the
//! bytes this process wrote (`/proc/self/io`), the peak resident set (`VmHWM`, reset per phase),
//! wall time, and latency distributions.
//!
//! Linux only: the numbers come from `/proc`. Disk is counted as allocated blocks
//! (`st_blocks * 512`), so sparse files and file-system rounding show as they cost.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use picket_core::store::stats::StoreStats;
use serde::Serialize;

/// What a file under the bench directory counts as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Component {
    /// The verbatim downloaded source files a layout keeps.
    Sources,
    /// Compiled artifacts: shard bases, deltas, segments, heads.
    Artifacts,
    /// The main SQLite database (or the control store) file.
    Db,
    /// Its write-ahead log and shm file.
    Wal,
    /// Per-feed entry files (segments, snapshots, their indexes).
    FeedFiles,
    /// Per-bundle compiled-set files.
    BundleFiles,
    /// Disposable work: scratch databases, sort spill, staging, SQLite temp files.
    Scratch,
}

/// Bytes per component.
pub type Breakdown = BTreeMap<Component, u64>;

/// Classifies a path relative to the bench directory.
pub fn classify(rel: &Path) -> Component {
    let s = rel.to_string_lossy();
    let first = rel
        .components()
        .next()
        .map(|c| c.as_os_str().to_string_lossy().into_owned());
    match first.as_deref() {
        Some("sources") => Component::Sources,
        Some("blobs") if s.ends_with(".gz") => Component::Sources,
        Some("blobs") => Component::Artifacts,
        Some("feeds") => Component::FeedFiles,
        Some("bundles") => Component::BundleFiles,
        Some("tmp") | Some("staging") | Some("scratch") => Component::Scratch,
        _ if s.ends_with("-wal") || s.ends_with("-shm") => Component::Wal,
        _ if s.starts_with("scratch") => Component::Scratch,
        _ => Component::Db,
    }
}

fn walk(dir: &Path, root: &Path, out: &mut Breakdown) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        // A file may vanish between the listing and the stat (temp files, renamed staging).
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if md.is_dir() {
            walk(&p, root, out);
        } else if md.is_file() {
            let rel = p.strip_prefix(root).unwrap_or(&p);
            *out.entry(classify(rel)).or_insert(0) += md.blocks() * 512;
        }
    }
}

/// Allocated bytes under `root` by component.
pub fn disk(root: &Path) -> Breakdown {
    let mut out = Breakdown::new();
    walk(root, root, &mut out);
    out
}

pub fn total(b: &Breakdown) -> u64 {
    b.values().sum()
}

/// Samples the directory while a phase runs and keeps the breakdown at the largest total.
pub struct PeakSampler {
    stop: Arc<AtomicBool>,
    peak: Arc<Mutex<Breakdown>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl PeakSampler {
    pub fn start(root: &Path, every: Duration) -> PeakSampler {
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(Mutex::new(disk(root)));
        let (s, p, r) = (stop.clone(), peak.clone(), root.to_path_buf());
        let handle = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                std::thread::sleep(every);
                let now = disk(&r);
                let mut g = p.lock().unwrap();
                if total(&now) > total(&g) {
                    *g = now;
                }
            }
        });
        PeakSampler {
            stop,
            peak,
            handle: Some(handle),
        }
    }

    /// Stops sampling; the final state counts too.
    pub fn finish(mut self, root: &Path) -> Breakdown {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let now = disk(root);
        let mut g = self.peak.lock().unwrap();
        if total(&now) > total(&g) {
            *g = now;
        }
        g.clone()
    }
}

/// `write_bytes` minus `cancelled_write_bytes`, and `wchar`, of this process.
pub fn io_counters() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/self/io").unwrap_or_default();
    let get = |k: &str| -> u64 {
        s.lines()
            .find_map(|l| l.strip_prefix(k).and_then(|v| v.trim().parse().ok()))
            .unwrap_or(0)
    };
    let written = get("write_bytes:").saturating_sub(get("cancelled_write_bytes:"));
    (written, get("wchar:"))
}

fn status_kib(key: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// The peak resident set since the last reset, in bytes.
pub fn peak_rss() -> u64 {
    status_kib("VmHWM:") * 1024
}

/// The resident set now, in bytes.
pub fn rss() -> u64 {
    status_kib("VmRSS:") * 1024
}

/// Resets `VmHWM` to the current resident set (Linux ≥ 4.0).
pub fn reset_peak_rss() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

/// A latency distribution in microseconds.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Dist {
    pub n: usize,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub mean_us: u64,
    pub total_ms: u64,
}

pub fn dist(samples: &mut [u64]) -> Dist {
    if samples.is_empty() {
        return Dist::default();
    }
    samples.sort_unstable();
    let q = |p: f64| samples[((samples.len() - 1) as f64 * p).round() as usize];
    let sum: u64 = samples.iter().sum();
    Dist {
        n: samples.len(),
        p50_us: q(0.50),
        p95_us: q(0.95),
        p99_us: q(0.99),
        max_us: *samples.last().unwrap(),
        mean_us: sum / samples.len() as u64,
        total_ms: sum / 1000,
    }
}

/// Durations of the write transactions a layout runs on its durable database (what another
/// writer of that file waits behind), collected per phase.
#[derive(Clone, Default)]
pub struct TxnLog(Arc<Mutex<Vec<u64>>>);

impl TxnLog {
    pub fn record(&self, started: Instant) {
        self.record_elapsed(started.elapsed());
    }
    pub fn record_elapsed(&self, d: Duration) {
        self.0.lock().unwrap().push(d.as_micros() as u64);
    }
    pub fn take(&self) -> Vec<u64> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// A second writer of the durable database: one small committed insert every `every`, each
/// timed. It stands for core's time-critical writes (log acknowledgements, UI saves) waiting
/// behind feed and compiler transactions on the same file.
pub struct Probe {
    stop: Arc<AtomicBool>,
    samples: Arc<Mutex<Vec<u64>>>,
    failed: Arc<AtomicU64>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Probe {
    pub fn start(db: PathBuf, every: Duration) -> Probe {
        let stop = Arc::new(AtomicBool::new(false));
        let samples = Arc::new(Mutex::new(Vec::new()));
        let failed = Arc::new(AtomicU64::new(0));
        let (s, v, f) = (stop.clone(), samples.clone(), failed.clone());
        let handle = std::thread::spawn(move || {
            let Ok(c) = rusqlite::Connection::open(&db) else {
                return;
            };
            let _ = c.busy_timeout(Duration::from_secs(120));
            let _ = c.execute_batch("PRAGMA synchronous = FULL;");
            let mut n = 0i64;
            while !s.load(Ordering::Relaxed) {
                std::thread::sleep(every);
                n += 1;
                let t = Instant::now();
                match c.execute("INSERT INTO probe(n) VALUES (?1)", [n]) {
                    Ok(_) => v.lock().unwrap().push(t.elapsed().as_micros() as u64),
                    Err(_) => {
                        f.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        Probe {
            stop,
            samples,
            failed,
            handle: Some(handle),
        }
    }

    pub fn finish(mut self) -> (Dist, u64) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let mut v = std::mem::take(&mut *self.samples.lock().unwrap());
        (dist(&mut v), self.failed.load(Ordering::Relaxed))
    }
}

/// One measured phase of a workload.
#[derive(Clone, Debug, Serialize)]
pub struct Phase {
    pub name: String,
    pub status: String,
    pub elapsed_ms: u64,
    /// Bytes sent to the storage layer during the phase.
    pub written_bytes: u64,
    /// Bytes passed to write calls during the phase.
    pub wchar_bytes: u64,
    pub peak_rss_bytes: u64,
    pub disk_after: Breakdown,
    pub disk_after_total: u64,
    pub disk_peak: Breakdown,
    pub disk_peak_total: u64,
    /// Write transactions on the durable database during the phase.
    pub txn: Dist,
    /// The probe writer's commit latency during the phase.
    pub probe: Dist,
    pub probe_failed: u64,
    /// What the phase reported (counts, checksums, store counters).
    pub detail: serde_json::Value,
}

/// Runtime controls for [`phase_controlled`].
#[derive(Clone, Copy, Debug)]
pub struct PhaseControl {
    pub probe: bool,
    pub phase_deadline: Option<Instant>,
    pub run_deadline: Option<Instant>,
    pub progress_every: Option<Duration>,
    /// When true, suppresses printing the phase summary line (caller prints via [`print_phase`]
    /// after attaching external probe metrics).
    pub quiet: bool,
}

impl Default for PhaseControl {
    fn default() -> Self {
        Self {
            probe: true,
            phase_deadline: None,
            run_deadline: None,
            progress_every: None,
            quiet: false,
        }
    }
}

/// Prints a one-line stderr summary for `ph`.
pub fn print_phase(ph: &Phase) {
    let tag = if ph.status == "timed_out" {
        " TIMED_OUT"
    } else {
        ""
    };
    eprintln!(
        "  [{}{tag}] {:.2}s written={:.1}MiB rss_peak={:.1}MiB disk={:.1}MiB peak={:.1}MiB txn_max={:.0}ms probe_p99={:.1}ms",
        ph.name,
        ph.elapsed_ms as f64 / 1000.0,
        mib(ph.written_bytes),
        mib(ph.peak_rss_bytes),
        mib(ph.disk_after_total),
        mib(ph.disk_peak_total),
        ph.txn.max_us as f64 / 1000.0,
        ph.probe.p99_us as f64 / 1000.0,
    );
}

/// Outcome of [`phase_controlled`].
pub struct ControlledOut<T> {
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "retained for generic phase_controlled callers and overrun tests"
        )
    )]
    pub value: Option<T>,
    pub phase: Phase,
    pub timed_out: bool,
}

/// Runs `f` as a measured phase with deadline, probe, and progress controls.
///
/// Deadlines are enforced both cooperatively (via `progress::checkpoint()` inside `f`) and on
/// `Ok` return so an overrun phase never reports `"completed"`.
pub fn phase_controlled<T>(
    root: &Path,
    probe_db: Option<&Path>,
    txns: &TxnLog,
    name: &str,
    ctrl: PhaseControl,
    f: impl FnOnce() -> anyhow::Result<(T, serde_json::Value)>,
) -> anyhow::Result<ControlledOut<T>> {
    let _ = txns.take();
    reset_peak_rss();
    let stats_before = StoreStats::snapshot();
    let (w0, c0) = io_counters();
    let sampler = PeakSampler::start(root, Duration::from_millis(100));
    let probe = if ctrl.probe {
        probe_db.map(|p| Probe::start(p.to_path_buf(), Duration::from_millis(20)))
    } else {
        None
    };
    let _scope = crate::progress::enter(name, ctrl.phase_deadline, ctrl.run_deadline, ctrl.progress_every);
    let t = Instant::now();
    let r = f();
    let finished_at = Instant::now();
    let elapsed = finished_at.saturating_duration_since(t);
    drop(_scope);
    let (probe, probe_failed) = probe.map(Probe::finish).unwrap_or_default();
    let disk_peak = sampler.finish(root);
    let disk_after = disk(root);
    let (w1, c1) = io_counters();
    let stats_delta = StoreStats::snapshot().since(stats_before);
    let stats_val = serde_json::to_value(stats_delta).unwrap_or(serde_json::Value::Null);

    let (value, mut detail, timed_out) = match r {
        Ok((val, mut detail)) => {
            if let Some(obj) = detail.as_object_mut() {
                obj.entry("store_stats".to_string()).or_insert(stats_val);
            }
            let deadline_res =
                crate::progress::check_deadlines_at(finished_at, ctrl.phase_deadline, ctrl.run_deadline)
                    .and_then(|()| crate::progress::check_deadlines(None, ctrl.run_deadline));
            match deadline_res {
                Ok(()) => (Some(val), detail, false),
                Err(err) => {
                    let msg = format!("{err:#}");
                    if let Some(obj) = detail.as_object_mut() {
                        obj.insert("overrun".to_string(), serde_json::json!(true));
                        obj.insert("timeout_reason".to_string(), serde_json::json!(&msg));
                    }
                    (Some(val), detail, true)
                }
            }
        }
        Err(err) if crate::progress::is_timeout(&err) => {
            let msg = format!("{err:#}");
            let detail = serde_json::json!({
                "timeout_reason": &msg,
                "store_stats": stats_val,
            });
            (None, detail, true)
        }
        Err(err) => return Err(err),
    };

    let status = if timed_out { "timed_out" } else { "completed" }.to_string();
    if let Some(obj) = detail.as_object_mut() {
        obj.entry("probe_enabled".to_string())
            .or_insert(serde_json::json!(ctrl.probe && probe_db.is_some()));
    }
    let mut tx = txns.take();
    let ph = Phase {
        name: name.to_string(),
        status,
        elapsed_ms: elapsed.as_millis() as u64,
        written_bytes: w1.saturating_sub(w0),
        wchar_bytes: c1.saturating_sub(c0),
        peak_rss_bytes: peak_rss(),
        disk_after_total: total(&disk_after),
        disk_after,
        disk_peak_total: total(&disk_peak),
        disk_peak,
        txn: dist(&mut tx),
        probe,
        probe_failed,
        detail,
    };
    if !ctrl.quiet {
        print_phase(&ph);
    }
    Ok(ControlledOut {
        value,
        phase: ph,
        timed_out,
    })
}

pub fn mib(b: u64) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

/// What the run was measured on.
#[derive(Clone, Debug, Serialize)]
pub struct Host {
    pub cpus: usize,
    pub mem_total_bytes: u64,
    pub loadavg: String,
    pub kernel: String,
    pub fs: String,
}

pub fn host(root: &Path) -> Host {
    let mem = std::fs::read_to_string("/proc/meminfo")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        .unwrap_or(0)
        * 1024;
    let fs = std::fs::read_to_string("/proc/mounts")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (_dev, mount, ty) = (it.next()?, it.next()?, it.next()?);
            root.starts_with(mount).then(|| (mount.len(), ty.to_string()))
        })
        .max()
        .map(|x| x.1)
        .unwrap_or_default();
    Host {
        cpus: std::thread::available_parallelism().map_or(0, |n| n.get()),
        mem_total_bytes: mem,
        loadavg: std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
            .to_string(),
        kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string(),
        fs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_controlled_marks_overrun_ok_as_timed_out() {
        let _serial = crate::progress::test_serial_lock();
        let dir = std::env::temp_dir().join(picket_core::store::sort::temp_name("bench-measure-overrun"));
        std::fs::create_dir_all(&dir).unwrap();
        let txns = TxnLog::default();
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let out = phase_controlled(
            &dir,
            None,
            &txns,
            "overrun-phase",
            PhaseControl {
                probe: false,
                phase_deadline: Some(expired),
                run_deadline: None,
                progress_every: None,
                quiet: false,
            },
            || Ok((42u64, serde_json::json!({"ok": true}))),
        )
        .unwrap();
        assert!(out.timed_out);
        assert_eq!(out.value, Some(42));
        assert_eq!(out.phase.status, "timed_out");
        assert_eq!(out.phase.detail["overrun"], serde_json::json!(true));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
