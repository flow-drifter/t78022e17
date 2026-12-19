//! Resource sampling from `/proc` (Linux only): each tracked process's CPU time, resident memory
//! and disk I/O, the whole machine's busy CPU (so other processes' load, "foreign CPU", can be
//! told apart from picket's) and the load average. Also the machine description a run records.
//!
//! The sampler runs on a thread of its own, off the async runtime the harness's API polling
//! uses, so its reads neither wait for nor delay that work.
//!
//! **Restarts.** A name can stand for several processes over a run (core is restarted): each
//! sample records the pid it read, and every counter (CPU time, bytes read and written) is
//! summed per pid. A pid that first appears inside a window started inside it (the harness
//! tracks each process from its spawn), so its whole count belongs to the window.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

/// One process at one moment.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ProcSample {
    pub pid: u32,
    /// utime + stime, clock ticks.
    pub cpu_ticks: u64,
    pub rss_kib: u64,
    /// The kernel's resident-memory high-water mark (`VmHWM`).
    pub hwm_kib: u64,
    pub rss_anon_kib: u64,
    pub rss_file_kib: u64,
    pub rss_shmem_kib: u64,
    pub threads: u64,
    /// Bytes the process caused to be read from / written to storage (`/proc/<pid>/io`).
    pub read_bytes: u64,
    pub write_bytes: u64,
}

/// Every tracked process and the machine at one moment.
#[derive(Clone, Debug, Serialize)]
pub struct Sample {
    /// Milliseconds since sampling began.
    pub t_ms: u64,
    pub procs: BTreeMap<String, ProcSample>,
    /// The machine's busy ticks (all CPUs; idle and iowait excluded) and total ticks.
    pub busy_ticks: u64,
    pub total_ticks: u64,
    pub load1: f64,
}

pub fn read_proc(pid: u32) -> Option<ProcSample> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the command name, which is in parentheses and may hold spaces.
    let rest = stat.rsplit_once(')')?.1;
    let f: Vec<&str> = rest.split_whitespace().collect();
    // utime and stime are fields 14 and 15 of the whole line: 11 and 12 after `) state`.
    let utime: u64 = f.get(11)?.parse().ok()?;
    let stime: u64 = f.get(12)?.parse().ok()?;
    let mut s = ProcSample {
        pid,
        cpu_ticks: utime + stime,
        ..ProcSample::default()
    };
    if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in status.lines() {
            let mut it = line.split_whitespace();
            let (Some(k), Some(v)) = (it.next(), it.next()) else {
                continue;
            };
            let v: u64 = v.parse().unwrap_or(0);
            match k {
                "VmRSS:" => s.rss_kib = v,
                "VmHWM:" => s.hwm_kib = v,
                "RssAnon:" => s.rss_anon_kib = v,
                "RssFile:" => s.rss_file_kib = v,
                "RssShmem:" => s.rss_shmem_kib = v,
                "Threads:" => s.threads = v,
                _ => {}
            }
        }
    }
    if let Ok(io) = std::fs::read_to_string(format!("/proc/{pid}/io")) {
        for line in io.lines() {
            if let Some(v) = line.strip_prefix("read_bytes: ") {
                s.read_bytes = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("write_bytes: ") {
                s.write_bytes = v.trim().parse().unwrap_or(0);
            }
        }
    }
    Some(s)
}

/// (busy, total) ticks over all CPUs from `/proc/stat`.
fn machine_ticks() -> (u64, u64) {
    let Ok(s) = std::fs::read_to_string("/proc/stat") else {
        return (0, 0);
    };
    let Some(line) = s.lines().next() else {
        return (0, 0);
    };
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    let total: u64 = v.iter().take(8).sum();
    // idle (3) and iowait (4) are not busy.
    let idle = v.get(3).copied().unwrap_or(0) + v.get(4).copied().unwrap_or(0);
    (total.saturating_sub(idle), total)
}

pub fn loadavg() -> (f64, f64, f64) {
    let s = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let v: Vec<f64> = s
        .split_whitespace()
        .take(3)
        .filter_map(|x| x.parse().ok())
        .collect();
    (
        v.first().copied().unwrap_or(0.0),
        v.get(1).copied().unwrap_or(0.0),
        v.get(2).copied().unwrap_or(0.0),
    )
}

/// Clock ticks per second (`getconf CLK_TCK`; 100 where it can't be read).
pub fn clk_tck() -> f64 {
    std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(100.0)
}

/// Samples the tracked processes every `every`, on its own thread, until dropped.
pub struct Sampler {
    pub samples: Arc<Mutex<Vec<Sample>>>,
    pids: Arc<Mutex<BTreeMap<String, u32>>>,
    pub start: Instant,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Sampler {
    pub fn start(every: Duration) -> Self {
        let samples = Arc::new(Mutex::new(Vec::new()));
        let pids: Arc<Mutex<BTreeMap<String, u32>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let start = Instant::now();
        let (s2, p2, stop2) = (samples.clone(), pids.clone(), stop.clone());
        let thread = std::thread::Builder::new()
            .name("sampler".into())
            .spawn(move || {
                let mut next = start;
                while !stop2.load(Ordering::Relaxed) {
                    let tracked = p2.lock().map(|g| g.clone()).unwrap_or_default();
                    let procs = tracked
                        .iter()
                        .filter_map(|(k, pid)| read_proc(*pid).map(|s| (k.clone(), s)))
                        .collect();
                    let (busy_ticks, total_ticks) = machine_ticks();
                    let sample = Sample {
                        t_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                        procs,
                        busy_ticks,
                        total_ticks,
                        load1: loadavg().0,
                    };
                    if let Ok(mut g) = s2.lock() {
                        g.push(sample);
                    }
                    // On schedule, without catching up after a stall.
                    next += every;
                    let now = Instant::now();
                    if next > now {
                        std::thread::sleep(next - now);
                    } else {
                        next = now;
                    }
                }
            })
            .ok();
        Self {
            samples,
            pids,
            start,
            stop,
            thread,
        }
    }

    /// Tracks (or, with a new pid, re-tracks) a process under `name`.
    pub fn track(&self, name: &str, pid: u32) {
        if let Ok(mut g) = self.pids.lock() {
            g.insert(name.to_string(), pid);
        }
    }

    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn snapshot(&self) -> Vec<Sample> {
        self.samples.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// One process's resource use over a window.
#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
pub struct ProcWindow {
    /// Mean CPU while a process of the name ran in the window, in cores (1.0 = one CPU busy all
    /// the time).
    pub cpu_mean: f64,
    /// The busiest one-second stretch, in cores.
    pub cpu_peak_1s: f64,
    pub rss_mean_mib: f64,
    pub rss_peak_mib: f64,
    /// `VmHWM` at the window's end: the peak since the process started.
    pub hwm_mib: f64,
    pub rss_anon_peak_mib: f64,
    pub threads_peak: u64,
    pub read_mib: f64,
    pub write_mib: f64,
    /// CPU time over the window, in milliseconds (every pid under the name).
    #[serde(default)]
    pub cpu_ms: f64,
    /// Processes seen under the name in the window (2 across a restart).
    #[serde(default)]
    pub pids: usize,
}

/// Resource use over a window `[from_ms, to_ms]` of a sample series.
#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
pub struct Window {
    pub secs: f64,
    pub procs: BTreeMap<String, ProcWindow>,
    /// The whole machine's busy CPU, in cores.
    pub machine_cpu_mean: f64,
    /// Busy CPU no tracked process accounts for (other agents' builds, the system), in cores.
    pub foreign_cpu_mean: f64,
    pub foreign_cpu_peak_1s: f64,
    pub load1_start: f64,
    pub load1_end: f64,
}

/// A counter of one name summed per pid, so it stays continuous when the pid changes: at each
/// sample, the total so far (`None` before the name's first sample in `s`; carried over while
/// no process of the name runs). A pid absent from the first sample starts from zero (it started
/// inside the window).
pub fn continuous(s: &[&Sample], name: &str, counter: impl Fn(&ProcSample) -> u64) -> Vec<Option<u64>> {
    let mut out = Vec::with_capacity(s.len());
    let mut total: Option<u64> = None;
    // The pid being followed and its value at the previous sample.
    let mut cur: Option<(u32, u64)> = None;
    for (i, x) in s.iter().enumerate() {
        if let Some(p) = x.procs.get(name) {
            let v = counter(p);
            let delta = match cur {
                Some((pid, prev)) if pid == p.pid => v.saturating_sub(prev),
                // A new pid: from zero unless it was already running at the window's start.
                _ if i == 0 => 0,
                _ => v,
            };
            total = Some(total.unwrap_or(0) + delta);
            cur = Some((p.pid, v));
        }
        out.push(total);
    }
    out
}

pub fn window(samples: &[Sample], from_ms: u64, to_ms: u64, tck: f64) -> Window {
    let s: Vec<&Sample> = samples
        .iter()
        .filter(|x| x.t_ms >= from_ms && x.t_ms <= to_ms)
        .collect();
    let (Some(first), Some(last)) = (s.first(), s.last()) else {
        return Window::default();
    };
    let secs = ms_to_s(last.t_ms.saturating_sub(first.t_ms));
    let mut out = Window {
        secs,
        load1_start: first.load1,
        load1_end: last.load1,
        ..Window::default()
    };
    if secs <= 0.0 {
        return out;
    }
    let mib = |k: u64| to_f64(k) / 1024.0;
    let mut names: Vec<&String> = s.iter().flat_map(|x| x.procs.keys()).collect();
    names.sort();
    names.dedup();
    let mut tracked_cpu = 0.0;
    // Every name's continuous CPU ticks, for the foreign CPU per stretch below.
    let mut ours: Vec<u64> = vec![0; s.len()];
    for name in names {
        let present: Vec<(u64, ProcSample)> = s
            .iter()
            .filter_map(|x| x.procs.get(name).map(|p| (x.t_ms, *p)))
            .collect();
        let (Some((t0, _)), Some((t1, p1))) = (present.first(), present.last()) else {
            continue;
        };
        let cpu = continuous(&s, name, |p| p.cpu_ticks);
        let read = continuous(&s, name, |p| p.read_bytes);
        let write = continuous(&s, name, |p| p.write_bytes);
        let last_of = |v: &[Option<u64>]| v.last().copied().flatten().unwrap_or(0);
        for (o, c) in ours.iter_mut().zip(&cpu) {
            *o += c.unwrap_or(0);
        }
        let mut pids: Vec<u32> = present.iter().map(|(_, p)| p.pid).collect();
        pids.dedup();
        let cpu_s = to_f64(last_of(&cpu)) / tck;
        // While a process of the name ran: from its first sample here to its last.
        let span = ms_to_s(t1.saturating_sub(*t0));
        let mut w = ProcWindow {
            hwm_mib: mib(p1.hwm_kib),
            read_mib: to_f64(last_of(&read)) / 1_048_576.0,
            write_mib: to_f64(last_of(&write)) / 1_048_576.0,
            cpu_ms: cpu_s * 1000.0,
            pids: pids.len(),
            ..ProcWindow::default()
        };
        if span > 0.0 {
            w.cpu_mean = cpu_s / span;
        }
        tracked_cpu += cpu_s / secs;
        let series: Vec<(u64, f64)> = s
            .iter()
            .zip(&cpu)
            .filter_map(|(x, c)| c.map(|c| (x.t_ms, to_f64(c) / tck)))
            .collect();
        w.cpu_peak_1s = peak_rate(&series, |v| *v);
        let n = to_f64(u64::try_from(present.len()).unwrap_or(u64::MAX));
        w.rss_mean_mib = present.iter().map(|(_, p)| mib(p.rss_kib)).sum::<f64>() / n;
        w.rss_peak_mib = present.iter().map(|(_, p)| mib(p.rss_kib)).fold(0.0, f64::max);
        w.rss_anon_peak_mib = present
            .iter()
            .map(|(_, p)| mib(p.rss_anon_kib))
            .fold(0.0, f64::max);
        w.threads_peak = present.iter().map(|(_, p)| p.threads).max().unwrap_or(0);
        out.procs.insert(name.clone(), w);
    }
    let busy = to_f64(last.busy_ticks.saturating_sub(first.busy_ticks)) / tck;
    out.machine_cpu_mean = busy / secs;
    out.foreign_cpu_mean = (out.machine_cpu_mean - tracked_cpu).max(0.0);
    // Foreign CPU per one-second stretch: machine busy minus every tracked process's.
    let series: Vec<(u64, f64)> = s
        .iter()
        .zip(&ours)
        .map(|(x, o)| {
            let busy = to_f64(x.busy_ticks.saturating_sub(first.busy_ticks));
            (x.t_ms, (busy - to_f64(*o)) / tck)
        })
        .collect();
    out.foreign_cpu_peak_1s = peak_rate(&series, |v| *v).max(0.0);
    out
}

/// CPU milliseconds `name` used between the last sample at or before `from_ms` and the first at
/// or after `to_ms` (the samples that bracket the span: an upper bound at the sampling interval),
/// and the bracketed span in milliseconds.
pub fn cpu_ms_between(
    samples: &[Sample],
    name: &str,
    from_ms: u64,
    to_ms: u64,
    tck: f64,
) -> Option<(f64, f64)> {
    let a = samples.iter().rposition(|x| x.t_ms <= from_ms)?;
    let b = a + samples.get(a..)?.iter().position(|x| x.t_ms >= to_ms)?;
    let s: Vec<&Sample> = samples.get(a..=b)?.iter().collect();
    let cpu = continuous(&s, name, |p| p.cpu_ticks);
    let span = to_f64(s.last()?.t_ms.saturating_sub(s.first()?.t_ms));
    cpu.last()
        .copied()
        .flatten()
        .map(|t| (to_f64(t) / tck * 1000.0, span))
}

/// Milliseconds as seconds.
pub fn ms_to_s(ms: u64) -> f64 {
    to_f64(ms) / 1000.0
}

/// A count as a float: exact below 2^53, which every count, tick and byte total here stays under
/// (a widening the cast lints allow).
pub fn to_f64(v: u64) -> f64 {
    v as f64
}

/// The highest rate of `value` over any stretch of about one second.
fn peak_rate<T>(series: &[(u64, T)], value: impl Fn(&T) -> f64) -> f64 {
    let mut peak = 0.0f64;
    let mut j = 0;
    for i in 0..series.len() {
        while j < i && series[i].0.saturating_sub(series[j].0) > 1000 {
            j += 1;
        }
        let dt = ms_to_s(series[i].0.saturating_sub(series[j].0));
        if dt >= 0.5 {
            peak = peak.max((value(&series[i].1) - value(&series[j].1)) / dt);
        }
    }
    peak
}

/// What the run records about the machine.
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct Machine {
    pub cpus: usize,
    pub cpu_model: String,
    pub mem_total_mib: u64,
    pub kernel: String,
    /// cgroup v2 `cpu.max` and `memory.max` when readable (container limits).
    pub cgroup_cpu_max: Option<String>,
    pub cgroup_memory_max: Option<String>,
    pub arch: String,
}

pub fn machine() -> Machine {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let cpu_model = cpuinfo
        .lines()
        .find_map(|l| {
            l.strip_prefix("model name")
                .map(|r| r.trim_start_matches([' ', '\t', ':']).to_string())
        })
        .unwrap_or_default();
    let mem_total_mib = std::fs::read_to_string("/proc/meminfo")
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            l.strip_prefix("MemTotal:")
                .and_then(|r| r.split_whitespace().next()?.parse::<u64>().ok())
        })
        .unwrap_or(0)
        / 1024;
    let read = |p: &str| std::fs::read_to_string(p).ok().map(|s| s.trim().to_string());
    Machine {
        cpus: std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1),
        cpu_model,
        mem_total_mib,
        kernel: read("/proc/sys/kernel/osrelease").unwrap_or_default(),
        cgroup_cpu_max: read("/sys/fs/cgroup/cpu.max"),
        cgroup_memory_max: read("/sys/fs/cgroup/memory.max"),
        arch: std::env::consts::ARCH.to_string(),
    }
}

/// Aggregated KiB totals across one or more `/proc/<pid>/smaps` mappings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct SmapsTotals {
    pub mappings: usize,
    pub size_kib: u64,
    pub rss_kib: u64,
    pub pss_kib: u64,
    pub private_clean_kib: u64,
    pub private_dirty_kib: u64,
    pub shared_clean_kib: u64,
    pub shared_dirty_kib: u64,
    pub anonymous_kib: u64,
    pub swap_kib: u64,
}

impl SmapsTotals {
    fn add_assign(&mut self, other: &Self) {
        self.mappings += other.mappings;
        self.size_kib += other.size_kib;
        self.rss_kib += other.rss_kib;
        self.pss_kib += other.pss_kib;
        self.private_clean_kib += other.private_clean_kib;
        self.private_dirty_kib += other.private_dirty_kib;
        self.shared_clean_kib += other.shared_clean_kib;
        self.shared_dirty_kib += other.shared_dirty_kib;
        self.anonymous_kib += other.anonymous_kib;
        self.swap_kib += other.swap_kib;
    }
}

/// One sanitized `/proc/<pid>/smaps` mapping entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct SmapsMapping {
    pub category: String,
    pub perms: String,
    pub name: String,
    pub size_kib: u64,
    pub rss_kib: u64,
    pub pss_kib: u64,
    pub private_dirty_kib: u64,
    pub anonymous_kib: u64,
}

/// Per-category and top-mapping breakdown parsed from `/proc/<pid>/smaps`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct SmapsSummary {
    pub total: SmapsTotals,
    pub categories: BTreeMap<String, SmapsTotals>,
    pub top_mappings: Vec<SmapsMapping>,
}

fn parse_smaps_header(line: &str) -> Option<(&str, &str)> {
    let mut rest = line.trim_start();
    let mut fields = [""; 5];
    for slot in &mut fields {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if end == 0 {
            return None;
        }
        *slot = &rest[..end];
        rest = rest[end..].trim_start();
    }
    let [range, perms, _, _, _] = fields;
    if range.ends_with(':') || !range.contains('-') || perms.len() != 4 {
        return None;
    }
    Some((perms, rest.trim_end()))
}

fn classify_smaps(perms: &str, path: &str, core_bin: &str, core_bin_name: &str) -> &'static str {
    let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
    let bytes = perms.as_bytes();
    let is_read = bytes.first() == Some(&b'r');
    let is_write = bytes.get(1) == Some(&b'w');
    let is_exec = bytes.get(2) == Some(&b'x');

    if clean == "[heap]" {
        return "heap";
    }
    if clean == "[stack]" || clean.starts_with("[stack:") {
        return "stack";
    }
    if clean.starts_with('[') {
        return "other";
    }
    if clean.is_empty() || clean.starts_with("anon_inode:") {
        return if is_write { "anon_rw" } else { "other" };
    }
    let is_core_bin = (!core_bin.is_empty() && clean == core_bin)
        || (!core_bin_name.is_empty()
            && std::path::Path::new(clean)
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                == Some(core_bin_name));
    if is_core_bin {
        return if is_exec {
            "binary_text"
        } else if is_write {
            "binary_data"
        } else if is_read {
            "binary_rodata"
        } else {
            "other"
        };
    }
    if clean.contains(".so")
        && (clean.starts_with("/lib/") || clean.starts_with("/lib64/") || clean.starts_with("/usr/lib"))
    {
        return if is_exec {
            "shared_lib_text"
        } else if is_write {
            "shared_lib_data"
        } else if is_read {
            "shared_lib_rodata"
        } else {
            "other"
        };
    }
    "data_files"
}

fn sanitize_smaps_path(path: &str, core_bin: &str, core_bin_name: &str, work_prefix: &str) -> String {
    let (clean, suffix) = match path.strip_suffix(" (deleted)") {
        Some(base) => (base, " (deleted)"),
        None => (path, ""),
    };
    if clean.is_empty() {
        return "[anon]".to_string();
    }
    if clean.starts_with('[') || clean.starts_with("anon_inode:") {
        return path.to_string();
    }
    if (!core_bin.is_empty() && clean == core_bin)
        || (!core_bin_name.is_empty()
            && std::path::Path::new(clean)
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                == Some(core_bin_name))
    {
        return format!("<core-bin>{suffix}");
    }
    if !work_prefix.is_empty()
        && let Some(rel) = clean.strip_prefix(work_prefix)
    {
        let rel = rel.trim_start_matches('/');
        return format!("<work>/{rel}{suffix}");
    }
    if clean.starts_with("/usr/")
        || clean.starts_with("/lib/")
        || clean.starts_with("/lib64/")
        || clean.starts_with("/etc/")
        || clean.starts_with("/dev/")
    {
        return format!("{clean}{suffix}");
    }
    let base = std::path::Path::new(clean)
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("unknown");
    format!("<file>/{base}{suffix}")
}

/// Parses `/proc/<pid>/smaps` into category totals and the top 20 resident mappings (sanitized).
pub fn parse_smaps(raw: &str, core_bin: &str, work_prefix: &str) -> SmapsSummary {
    let core_bin_name = std::path::Path::new(core_bin)
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("");
    let mut summary = SmapsSummary::default();
    let mut all_mappings: Vec<SmapsMapping> = Vec::new();
    let mut current: Option<(&'static str, String, String, SmapsTotals)> = None;

    let flush = |entry: Option<(&'static str, String, String, SmapsTotals)>,
                 summary: &mut SmapsSummary,
                 all_mappings: &mut Vec<SmapsMapping>| {
        let Some((cat, perms, name, totals)) = entry else {
            return;
        };
        summary.total.add_assign(&totals);
        summary
            .categories
            .entry(cat.to_string())
            .or_default()
            .add_assign(&totals);
        if totals.rss_kib > 0 {
            all_mappings.push(SmapsMapping {
                category: cat.to_string(),
                perms,
                name,
                size_kib: totals.size_kib,
                rss_kib: totals.rss_kib,
                pss_kib: totals.pss_kib,
                private_dirty_kib: totals.private_dirty_kib,
                anonymous_kib: totals.anonymous_kib,
            });
        }
    };

    for line in raw.lines() {
        if let Some((perms, path)) = parse_smaps_header(line) {
            flush(current.take(), &mut summary, &mut all_mappings);
            let cat = classify_smaps(perms, path, core_bin, core_bin_name);
            let name = sanitize_smaps_path(path, core_bin, core_bin_name, work_prefix);
            current = Some((
                cat,
                perms.to_string(),
                name,
                SmapsTotals {
                    mappings: 1,
                    ..SmapsTotals::default()
                },
            ));
            continue;
        }
        let Some((_, _, _, totals)) = current.as_mut() else {
            continue;
        };
        let mut it = line.split_whitespace();
        let (Some(k), Some(v)) = (it.next(), it.next()) else {
            continue;
        };
        let Ok(v) = v.parse::<u64>() else {
            continue;
        };
        match k {
            "Size:" => totals.size_kib = v,
            "Rss:" => totals.rss_kib = v,
            "Pss:" => totals.pss_kib = v,
            "Private_Clean:" => totals.private_clean_kib = v,
            "Private_Dirty:" => totals.private_dirty_kib = v,
            "Shared_Clean:" => totals.shared_clean_kib = v,
            "Shared_Dirty:" => totals.shared_dirty_kib = v,
            "Anonymous:" => totals.anonymous_kib = v,
            "Swap:" => totals.swap_kib = v,
            _ => {}
        }
    }
    flush(current.take(), &mut summary, &mut all_mappings);
    all_mappings.sort_by(|a, b| {
        b.rss_kib
            .cmp(&a.rss_kib)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.name.cmp(&b.name))
    });
    all_mappings.truncate(20);
    summary.top_mappings = all_mappings;
    summary
}

/// Reads and parses `/proc/<pid>/smaps` (Linux only). Prefers `/proc/<pid>/exe` over `core_bin`
/// when readable so binary mappings still classify under `<core-bin>` if `core_bin` is a wrapper.
pub fn read_smaps(pid: u32, core_bin: &std::path::Path, work_dir: &std::path::Path) -> Option<SmapsSummary> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/smaps")).ok()?;
    let resolved_exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
    let bin_path = resolved_exe.as_deref().unwrap_or(core_bin);
    let core_bin_s = std::fs::canonicalize(bin_path)
        .unwrap_or_else(|_| bin_path.to_path_buf())
        .display()
        .to_string();
    let work_s = std::fs::canonicalize(work_dir)
        .unwrap_or_else(|_| work_dir.to_path_buf())
        .display()
        .to_string();
    Some(parse_smaps(&raw, &core_bin_s, &work_s))
}

/// Sanitized executable basename for `pid` from `/proc/<pid>/exe` (fallback `/proc/<pid>/comm`).
pub fn proc_exe_name(pid: u32) -> Option<String> {
    if let Ok(link) = std::fs::read_link(format!("/proc/{pid}/exe"))
        && let Some(name) = link.file_name().and_then(std::ffi::OsStr::to_str)
    {
        return Some(name.strip_suffix(" (deleted)").unwrap_or(name).to_string());
    }
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Returns the kernel start time (`starttime` ticks from `/proc/<pid>/stat`) if `pid` is live
/// (non-zombie). The `(pid, start_ticks)` pair uniquely identifies a process instance on Linux.
pub fn proc_start_ticks(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (state, _, _, starttime) = parse_stat_meta(&stat)?;
    (state != "Z").then_some(starttime)
}

/// Returns true iff `pid` is a live (non-zombie) process whose executable matches `target_exe`.
pub fn pid_is_live_exe(pid: u32, target_exe: &str) -> bool {
    proc_start_ticks(pid).is_some() && pid_matches_exe(pid, target_exe)
}

/// Returns true iff `pid` is the exact live process instance with `expected_start_ticks` whose
/// executable matches `target_exe`, preventing signals to a reused PID.
pub fn pid_matches_instance(pid: u32, expected_start_ticks: u64, target_exe: &str) -> bool {
    proc_start_ticks(pid) == Some(expected_start_ticks) && pid_matches_exe(pid, target_exe)
}

fn pid_matches_exe(pid: u32, target_exe: &str) -> bool {
    if let Ok(link) = std::fs::read_link(format!("/proc/{pid}/exe"))
        && let Some(name) = link.file_name().and_then(std::ffi::OsStr::to_str)
    {
        return name.strip_suffix(" (deleted)").unwrap_or(name) == target_exe;
    }
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .is_some_and(|c| c.trim() == target_exe)
}

/// Resolves the live process matching `target_exe` at or beneath `root_pid` in `/proc`.
/// Used when a profiling launcher (e.g. `heaptrack`) spawns `picket-core` as a child process.
pub fn resolve_descendant_pid(root_pid: u32, target_exe: &str) -> Option<u32> {
    if pid_is_live_exe(root_pid, target_exe) {
        return Some(root_pid);
    }
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let rd = std::fs::read_dir("/proc").ok()?;
    for entry in rd.filter_map(Result::ok) {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some((_, rest)) = stat.rsplit_once(')') else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let Some(state) = fields.next() else {
            continue;
        };
        if state == "Z" {
            continue;
        }
        let Some(ppid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        children.entry(ppid).or_default().push(pid);
    }
    let mut queue = std::collections::VecDeque::from([root_pid]);
    let mut visited = std::collections::HashSet::from([root_pid]);
    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children.get(&cur) {
            let mut sorted = kids.clone();
            sorted.sort_unstable();
            for kid in sorted {
                if !visited.insert(kid) {
                    continue;
                }
                if pid_matches_exe(kid, target_exe) {
                    return Some(kid);
                }
                queue.push_back(kid);
            }
        }
    }
    None
}

/// Parses `(state, ppid, pgrp, starttime_ticks)` from `/proc/<pid>/stat`.
fn parse_stat_meta(stat: &str) -> Option<(&str, u32, u32, u64)> {
    let rest = stat.rsplit_once(')')?.1;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let pgrp = fields.next()?.parse::<u32>().ok()?;
    // Fields 0..=2 already consumed; field 22 of /proc/<pid>/stat is index 19 after `)`.
    let starttime = fields.nth(16)?.parse::<u64>().ok()?;
    Some((state, ppid, pgrp, starttime))
}

/// Kernel-measured elapsed age of `pid` in milliseconds (from `/proc/uptime` and `/proc/<pid>/stat`
/// `starttime`), used to align profiled child processes onto the sampler clock.
pub fn proc_start_age_ms(pid: u32, tck: f64) -> Option<u64> {
    if !tck.is_finite() || tck <= 0.0 {
        return None;
    }
    let uptime_raw = std::fs::read_to_string("/proc/uptime").ok()?;
    let uptime_s: f64 = uptime_raw.split_whitespace().next()?.parse().ok()?;
    if !uptime_s.is_finite() || uptime_s < 0.0 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, _, _, starttime_ticks) = parse_stat_meta(&stat)?;
    let start_s = to_f64(starttime_ticks) / tck;
    let age_s = (uptime_s - start_s).max(0.0);
    let dur = Duration::try_from_secs_f64(age_s).ok()?;
    u64::try_from(dur.as_millis()).ok()
}

/// Returns `true` if any non-zombie process in `/proc` currently belongs to process group `pgid`.
pub fn pgid_alive(pgid: u32) -> bool {
    if pgid == 0 {
        return false;
    }
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return false;
    };
    for entry in rd.filter_map(Result::ok) {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        if let Some((state, _, pgrp, _)) = parse_stat_meta(&stat)
            && state != "Z"
            && pgrp == pgid
        {
            return true;
        }
    }
    false
}

/// Total bytes of the files under `dir`, and of each top-level entry.
pub fn dir_sizes(dir: &std::path::Path) -> (u64, BTreeMap<String, u64>) {
    fn walk(p: &std::path::Path) -> u64 {
        let Ok(md) = std::fs::symlink_metadata(p) else {
            return 0;
        };
        if md.is_dir() {
            std::fs::read_dir(p)
                .map(|rd| rd.filter_map(Result::ok).map(|e| walk(&e.path())).sum())
                .unwrap_or(0)
        } else {
            md.len()
        }
    }
    let mut each = BTreeMap::new();
    let mut total = 0;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.filter_map(Result::ok) {
            let n = walk(&e.path());
            total += n;
            each.insert(e.file_name().to_string_lossy().into_owned(), n);
        }
    }
    (total, each)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_reads() {
        let p = read_proc(std::process::id()).unwrap();
        assert!(p.rss_kib > 0);
        assert!(p.threads >= 1);
    }

    fn sample(t_ms: u64, procs: &[(&str, u32, u64)], busy: u64) -> Sample {
        Sample {
            t_ms,
            procs: procs
                .iter()
                .map(|(n, pid, ticks)| {
                    (
                        n.to_string(),
                        ProcSample {
                            pid: *pid,
                            cpu_ticks: *ticks,
                            write_bytes: *ticks * 1_048_576,
                            ..ProcSample::default()
                        },
                    )
                })
                .collect(),
            busy_ticks: busy,
            total_ticks: busy * 4,
            load1: 0.0,
        }
    }

    #[test]
    fn a_restarted_process_is_summed_per_pid() {
        // core (pid 10) uses 100 ticks and stops; core (pid 11) starts and uses 50 more.
        let s = vec![
            sample(0, &[("core", 10, 1000)], 0),
            sample(1000, &[("core", 10, 1100)], 100),
            sample(2000, &[], 100),
            sample(3000, &[("core", 11, 20)], 120),
            sample(4000, &[("core", 11, 50)], 150),
        ];
        let w = window(&s, 0, 4000, 100.0);
        let c = &w.procs["core"];
        assert_eq!(c.pids, 2);
        // 150 ticks at 100 a second.
        assert!((c.cpu_ms - 1500.0).abs() < 1e-9, "{}", c.cpu_ms);
        assert!((c.write_mib - 150.0).abs() < 1e-9, "{}", c.write_mib);
        // The machine's busy time is all core's: nothing foreign.
        assert!(w.foreign_cpu_mean.abs() < 1e-9, "{}", w.foreign_cpu_mean);
        assert!(w.foreign_cpu_peak_1s.abs() < 1e-9, "{}", w.foreign_cpu_peak_1s);
        assert_eq!(
            cpu_ms_between(&s, "core", 2500, 3500, 100.0),
            Some((500.0, 2000.0))
        );
    }

    #[test]
    fn peak_rate_finds_the_busiest_second() {
        let series: Vec<(u64, f64)> = vec![(0, 0.0), (500, 0.1), (1000, 0.2), (1500, 1.2), (2000, 1.3)];
        let p = peak_rate(&series, |v| *v);
        // From 500 ms to 1500 ms: 1.1 over one second.
        assert!((p - 1.1).abs() < 1e-9, "{p}");
    }

    #[test]
    fn smaps_parses_categories_totals_and_sanitizes_paths() {
        let sample = concat!(
            "555555554000-555556554000 r-xp 00001000 08:01 101 /private/runner/bins/picket-core\n",
            "Size:              16384 kB\n",
            "Rss:               12000 kB\n",
            "Pss:               12000 kB\n",
            "Private_Clean:     12000 kB\n",
            "Private_Dirty:         0 kB\n",
            "Anonymous:             0 kB\n",
            "555556554000-555556954000 r--p 01001000 08:01 101 /private/runner/bins/picket-core\n",
            "Size:               4096 kB\n",
            "Rss:                3000 kB\n",
            "Pss:                3000 kB\n",
            "Private_Clean:      3000 kB\n",
            "555556954000-555556a54000 rw-p 00000000 00:00 0 [heap]\n",
            "Size:               1024 kB\n",
            "Rss:                 800 kB\n",
            "Pss:                 800 kB\n",
            "Private_Dirty:       800 kB\n",
            "Anonymous:           800 kB\n",
            "7f0000000000-7f0000200000 rw-p 00000000 00:00 0\n",
            "Size:               2048 kB\n",
            "Rss:                1500 kB\n",
            "Pss:                1500 kB\n",
            "Private_Dirty:      1500 kB\n",
            "Anonymous:          1500 kB\n",
            "7f0001000000-7f0001100000 r--s 00000000 08:01 202 /private/work/run-1/core/picket.db-shm (deleted)\n",
            "Size:               1024 kB\n",
            "Rss:                 256 kB\n",
            "Pss:                 256 kB\n",
            "Shared_Clean:        256 kB\n",
            "7f0002000000-7f0002100000 r-xp 00001000 08:01 303 /usr/lib/x86_64-linux-gnu/libc.so.6\n",
            "Size:               1024 kB\n",
            "Rss:                 512 kB\n",
            "Pss:                 128 kB\n",
            "Shared_Clean:        512 kB\n",
        );
        let parsed = parse_smaps(sample, "/private/runner/bins/picket-core", "/private/work/run-1");
        assert_eq!(parsed.total.rss_kib, 18_068);
        assert_eq!(parsed.total.anonymous_kib, 2_300);
        assert_eq!(parsed.categories["binary_text"].rss_kib, 12_000);
        assert_eq!(parsed.categories["binary_rodata"].rss_kib, 3_000);
        assert_eq!(parsed.categories["heap"].rss_kib, 800);
        assert_eq!(parsed.categories["anon_rw"].rss_kib, 1_500);
        assert_eq!(parsed.categories["data_files"].rss_kib, 256);
        assert_eq!(parsed.categories["shared_lib_text"].rss_kib, 512);
        let cat_sum: u64 = parsed.categories.values().map(|c| c.rss_kib).sum();
        assert_eq!(cat_sum, parsed.total.rss_kib);
        // No private host path prefix leaks into sanitized names.
        for m in &parsed.top_mappings {
            assert!(!m.name.contains("/private/"), "leaked path: {}", m.name);
        }
        assert!(parsed.top_mappings.iter().any(|m| m.name == "<core-bin>"));
        assert!(
            parsed
                .top_mappings
                .iter()
                .any(|m| m.name == "<work>/core/picket.db-shm (deleted)")
        );
    }

    #[test]
    fn this_process_smaps_reads() {
        let exe = std::env::current_exe().unwrap();
        let summary = read_smaps(std::process::id(), &exe, std::path::Path::new("/tmp")).unwrap();
        assert!(summary.total.rss_kib > 0);
        let cat_sum: u64 = summary.categories.values().map(|c| c.rss_kib).sum();
        assert_eq!(cat_sum, summary.total.rss_kib);
    }

    #[test]
    fn stat_meta_start_age_and_pgid_alive_work() {
        let sample_stat =
            "1234 (picket core) S 100 200 200 0 -1 4194304 1 2 3 4 50 60 0 0 20 0 4 0 987654 100 200";
        let (state, ppid, pgrp, starttime) = parse_stat_meta(sample_stat).unwrap();
        assert_eq!(state, "S");
        assert_eq!(ppid, 100);
        assert_eq!(pgrp, 200);
        assert_eq!(starttime, 987_654);

        let pid = std::process::id();
        let age = proc_start_age_ms(pid, clk_tck());
        assert!(age.is_some(), "current process start age must be readable");

        let my_stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let (_, _, my_pgrp, _) = parse_stat_meta(&my_stat).unwrap();
        assert!(pgid_alive(my_pgrp), "current process group must be alive");
        assert!(!pgid_alive(0));
    }
}
