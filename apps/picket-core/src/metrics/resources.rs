//! Core's own resource gauges and work series (core.md §10 "Core"; §12 System → Resources, Work),
//! sampled every 30 s with core's presence sample:
//!
//! - `core_rss` (bytes, from `/proc/self/status` `VmRSS`) and `core_cpu_ms` (CPU time from
//!   `/proc/self/stat`, `utime + stime`, counted as the milliseconds used since the previous
//!   sample, so a chart step's value over its length is the CPU share; 100 % is one core);
//! - `plugin_cpu_ms{module}` and `plugin_mem{module}`, for each plugin that can run: the CPU time of its processes since
//!   the previous sample, and the most memory of their own (without mapped files) that they were seen with at once
//!   since then. Core's own series leave them out. Both are 0 while none runs;
//! - `core_disk_used` (the data directory's size, walked with a bound) and `core_disk_free`
//!   (`statvfs` free bytes on its filesystem);
//! - `store_bytes{part}`: what that walk found per part of the file stores
//!   (docs/decisions/0003-feed-storage.md): `segments` (the feeds' entries, `feeds/`),
//!   `downloads` (the feed files kept, gzip, in `blobs/`), `blobs` (every other blob: bundle and
//!   verdict-set files, edge releases) and `staging` (work in progress);
//! - `db_bytes{db}`: `core`, `metrics` and `logs` (all partitions), each with its WAL;
//! - `queue_depth{queue}` for the `light` and `heavy` lanes and their registered queues;
//! - `job_ms{kind}`: a histogram of the job durations that ended since the previous sample, one
//!   row per kind and sample ([`JobTimes`], fed by the heavy lane's job reports and the light
//!   lane's timed jobs).

use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Mutex;

use picket_api::Histogram;

use crate::state::AppState;
use std::sync::PoisonError;

/// Directory entries the data-directory walk visits at most (README §2 Bounded): past it the
/// size counts what it saw.
pub const MAX_WALK: usize = 500_000;
/// Job kinds one sample keeps at most; others count under `other`.
pub const MAX_KINDS: usize = 64;

/// Job durations per kind: since the last sample (the `job_ms` series, core.md §10), and since
/// core started (the Prometheus export, api.md §7: "`job_ms` as totals since core started").
#[derive(Default)]
pub struct JobTimes {
    inner: Mutex<BTreeMap<String, Histogram>>,
    totals: Mutex<BTreeMap<String, Histogram>>,
}

/// One histogram per kind, at most [`MAX_KINDS`] (others under `other`).
fn record_in(m: &mut BTreeMap<String, Histogram>, kind: &str, ms: u64) {
    let key = if m.contains_key(kind) || m.len() < MAX_KINDS {
        kind.to_string()
    } else {
        "other".to_string()
    };
    m.entry(key).or_default().record(ms.saturating_mul(1000), ms);
}

impl JobTimes {
    /// Records one ended job of `kind` that took `ms`.
    pub fn record(&self, kind: &str, ms: u64) {
        if let Ok(mut g) = self.inner.lock() {
            record_in(&mut g, kind, ms);
        }
        if let Ok(mut g) = self.totals.lock() {
            record_in(&mut g, kind, ms);
        }
    }

    /// The histograms since core started.
    pub fn totals(&self) -> BTreeMap<String, Histogram> {
        self.totals.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// The histograms since the previous call.
    pub fn take(&self) -> BTreeMap<String, Histogram> {
        self.inner
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }
}

/// Most distinct `<upstream>` / `<upstream>@<group>` keys tracked for Core's own DNS traffic.
pub const MAX_CORE_UPSTREAMS: usize = 1024;

/// Core's own upstream query counts and latencies since the last 30 s sample.
#[derive(Clone, Debug, Default)]
pub struct CoreUpstreamDelta {
    pub queries: u64,
    pub errors: u64,
    pub rtt_ms: Histogram,
}

/// Records Core's own outbound upstream DNS queries (Core resolver, DNSSEC audit, cross-check,
/// and DNS lookup providers) for 24 h per-sender health and `metrics.db` persistence.
#[derive(Default)]
pub struct CoreUpstreamMetrics {
    pending: Mutex<BTreeMap<String, CoreUpstreamDelta>>,
}

impl CoreUpstreamMetrics {
    /// Key matching the Edge convention: `<upstream>` for direct queries, `<upstream>@<group>`
    /// for queries through a routed group's proxy.
    pub fn key(upstream: &str, routed_group: Option<&str>) -> String {
        match routed_group {
            Some(group) if !group.is_empty() => format!("{upstream}@{group}"),
            _ => upstream.to_owned(),
        }
    }

    /// Records one completed Core upstream query.
    pub fn record(&self, upstream: &str, routed_group: Option<&str>, ok: bool, rtt: std::time::Duration) {
        if upstream.is_empty() {
            return;
        }
        let key = Self::key(upstream, routed_group);
        if let Ok(mut g) = self.pending.lock() {
            if g.len() >= MAX_CORE_UPSTREAMS && !g.contains_key(&key) {
                return;
            }
            let entry = g.entry(key).or_default();
            entry.queries = entry.queries.saturating_add(1);
            if !ok {
                entry.errors = entry.errors.saturating_add(1);
            }
            let ms = picket_api::duration::as_millis_u64(rtt);
            entry.rtt_ms.record(ms.saturating_mul(1000), ms);
        }
    }

    /// Returns a callback for `HttpOptions::resolver_observer` and Core DNS callers.
    pub fn observer(
        self: &std::sync::Arc<Self>,
    ) -> crate::modules::download::client::resolver::UpstreamObserver {
        let me = std::sync::Arc::clone(self);
        crate::modules::download::client::resolver::UpstreamObserver(std::sync::Arc::new(
            move |upstream, routed_group, ok, rtt| me.record(upstream, routed_group, ok, rtt),
        ))
    }

    /// Snapshot of pending (not yet flushed to `metrics.db`) counts for a key.
    pub fn pending_for(&self, key: &str) -> CoreUpstreamDelta {
        self.pending
            .lock()
            .ok()
            .and_then(|g| g.get(key).cloned())
            .unwrap_or_default()
    }

    /// Takes pending deltas for persistence in `metrics.db`.
    pub fn take(&self) -> BTreeMap<String, CoreUpstreamDelta> {
        self.pending
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }
}

/// `VmRSS` in bytes.
pub fn rss_bytes() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib.saturating_mul(1024))
}

/// `utime + stime` in milliseconds.
pub fn cpu_ms() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/stat").ok()?;
    // The command name may hold spaces: the fields after it start past the last ')'.
    let rest = &s[s.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // Fields 14 and 15 of the full line are 12 and 13 here (state is field 3).
    let utime: u64 = f.get(11)?.parse().ok()?;
    let stime: u64 = f.get(12)?.parse().ok()?;
    let hz = rustix::param::clock_ticks_per_second().max(1);
    Some((utime + stime).saturating_mul(1000) / hz)
}

/// The parts of the file stores `store_bytes` names.
pub const STORE_PARTS: [&str; 5] = ["segments", "downloads", "blobs", "staging", "key_sets"];

/// The size of the files under a data directory, and of each of [`STORE_PARTS`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirBytes {
    pub total: u64,
    pub parts: [u64; 5],
}

/// The part a file belongs to: by the directory right under the data directory, and for a blob
/// by its name (a feed file is stored as `<id>.gz`, `crate::blobs`).
fn part_of(top: Option<usize>, name: &std::ffi::OsStr) -> Option<usize> {
    match top {
        Some(2) if name.to_string_lossy().ends_with(".gz") => Some(1),
        other => other,
    }
}

/// The size of the files under `dir`, without following symbolic links. A file with several hard
/// links (a kept instance's blobs under `recovery/`) counts once in the total, as the disk holds
/// it once; a part counts each of its own entries, so the walk's order never moves bytes
/// between parts.
pub fn dir_bytes(dir: &Path) -> DirBytes {
    let mut out = DirBytes::default();
    let mut seen = 0usize;
    // The hard-linked files already in the total, by device and inode.
    let mut linked: HashSet<(u64, u64)> = HashSet::new();
    // Each directory with the part its files count under.
    let mut stack: Vec<(std::path::PathBuf, Option<usize>)> = vec![(dir.to_path_buf(), None)];
    let mut root = true;
    while let Some((d, top)) = stack.pop() {
        let at_root = std::mem::take(&mut root);
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            seen += 1;
            if seen > MAX_WALK {
                return out;
            }
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                let top = match (at_root, e.file_name().to_str()) {
                    (true, Some("feeds")) => Some(0),
                    (true, Some(crate::blobs::BLOBS_DIR)) => Some(2),
                    (true, Some("staging")) => Some(3),
                    (true, Some("bundles")) => Some(4),
                    (true, _) => None,
                    (false, _) => top,
                };
                stack.push((e.path(), top));
            } else if m.is_file() {
                if m.nlink() < 2 || linked.insert((m.dev(), m.ino())) {
                    out.total = out.total.saturating_add(m.len());
                }
                if let Some(p) = part_of(top, &e.file_name())
                    && let Some(part) = out.parts.get_mut(p)
                {
                    *part = part.saturating_add(m.len());
                }
            }
        }
    }
    out
}

fn file_len(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

/// A database file with its WAL.
fn db_with_wal(p: &Path) -> u64 {
    let wal = p.with_file_name(format!(
        "{}-wal",
        p.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    file_len(p) + file_len(&wal)
}

/// One resource sample.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sample {
    pub rss: Option<u64>,
    pub cpu_ms: Option<u64>,
    pub disk_used: u64,
    pub disk_free: Option<u64>,
    /// The data disk's size (A-15).
    pub disk_total: Option<u64>,
    /// The host and cgroup core runs in (A-15).
    pub host: picket_api::session::HostInfo,
    pub mem_available: Option<u64>,
    pub db: BTreeMap<&'static str, u64>,
    /// Bytes per part of the file stores, as [`STORE_PARTS`] orders them.
    pub store: [u64; 5],
}

/// Reads one sample of the data directory `dir` (blocking: run it off the runtime).
pub fn sample(dir: &Path) -> Sample {
    let logs: u64 = std::fs::read_dir(dir.join("logs"))
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".db"))
                .map(|e| db_with_wal(&e.path()))
                .sum()
        })
        .unwrap_or(0);
    let mut db = BTreeMap::new();
    db.insert("core", db_with_wal(&dir.join("core.db")));
    db.insert("metrics", db_with_wal(&dir.join("metrics.db")));
    db.insert("logs", logs);
    let walked = dir_bytes(dir);
    let space = crate::run::disk_space(dir).ok();
    let mem_available = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| picket_api::host::meminfo(&t).1);
    Sample {
        rss: rss_bytes(),
        cpu_ms: cpu_ms(),
        disk_used: walked.total,
        disk_free: space.map(|(free, _)| free),
        disk_total: space.map(|(_, total)| total),
        host: picket_api::host::this_host(),
        mem_available,
        db,
        store: walked.parts,
    }
}

/// The CPU time at the previous sample, plus which optional host swap gauges `resources::write`
/// previously published (so they are removed from the export if collection later fails, without
/// disturbing gauges that were never written here).
#[derive(Default)]
pub struct CpuBase {
    cpu_ms: Mutex<Option<u64>>,
    lane_drops: Mutex<[u64; 2]>,
    swap_seen: [std::sync::atomic::AtomicBool; 5],
}

impl CpuBase {
    fn observe_cpu_ms(&self, sample: Option<u64>) -> Option<u64> {
        let mut g = self.cpu_ms.lock().unwrap_or_else(PoisonError::into_inner);
        match sample {
            Some(now_ms) => g.replace(now_ms).map(|prev| now_ms.saturating_sub(prev)),
            None => {
                *g = None;
                None
            }
        }
    }
}

/// Appends present host swap gauges to `gauges` and removes any previously-published swap gauge
/// from `counters` when it becomes unavailable (`None`), so Prometheus stops exporting stale
/// values after a collection failure or `swapoff`.
fn sync_host_swap_gauges(
    host: &picket_api::session::HostInfo,
    base: &CpuBase,
    counters: &super::CoreCounters,
    gauges: &mut Vec<(String, super::Labels, f64)>,
) {
    let l = |extra: &[(&str, &str)]| super::labels("", extra);
    let entries: [(&str, super::Labels, Option<u64>); 5] = [
        (
            "core_host_swap_size",
            l(&[("backing", "disk")]),
            host.swap_disk_size,
        ),
        (
            "core_host_swap_used",
            l(&[("backing", "disk")]),
            host.swap_disk_used,
        ),
        (
            "core_host_swap_size",
            l(&[("backing", "zram")]),
            host.swap_zram_size,
        ),
        (
            "core_host_swap_used",
            l(&[("backing", "zram")]),
            host.swap_zram_used,
        ),
        ("core_host_zram_mem_used", l(&[]), host.zram_mem_used),
    ];
    for (seen, (name, labels, value)) in base.swap_seen.iter().zip(entries) {
        if let Some(v) = value {
            seen.store(true, std::sync::atomic::Ordering::Relaxed);
            gauges.push((name.into(), labels, v as f64));
        } else if seen.swap(false, std::sync::atomic::Ordering::Relaxed) {
            counters.remove_gauge(name, &labels);
        }
    }
}

async fn record_lane_drops(state: &AppState, base: &CpuBase) {
    let totals = [
        state.scheduler.light.dropped(),
        state.scheduler.heavy.stats().dropped,
    ];
    let prev = std::mem::replace(
        &mut *base.lane_drops.lock().unwrap_or_else(PoisonError::into_inner),
        totals,
    );
    let synced = state.clock.synced();
    let now = state.clock.now();
    let mut drops: Vec<_> = ["light", "heavy"]
        .into_iter()
        .zip(totals)
        .zip(prev)
        .filter_map(|((lane, total), old)| {
            let change = total.saturating_sub(old);
            (change > 0).then(|| {
                crate::queues::DropReason::Full.metric(
                    lane,
                    now,
                    f64::from(u32::try_from(change).unwrap_or(u32::MAX)),
                )
            })
        })
        .collect();
    drops.extend(
        state
            .scheduler
            .heavy
            .take_full_by_kind()
            .into_iter()
            .map(|(kind, change)| {
                crate::queues::DropReason::Full.metric(
                    &kind,
                    now,
                    f64::from(u32::try_from(change).unwrap_or(u32::MAX)),
                )
            }),
    );
    if synced {
        state.metrics.count(&state.metrics_db, drops).await;
    } else {
        for (name, labels, _, value) in drops {
            state.metrics.counters.add(&name, labels, value);
        }
    }
}

async fn flush_upstream_metrics(state: &AppState) {
    let upstreams = state.metrics.upstreams.take();
    if upstreams.is_empty() {
        return;
    }
    let ts = state.clock.now().as_millisecond();
    let mut counts = Vec::new();
    let mut hists = Vec::new();
    for (key, mut delta) in upstreams {
        let lbl = super::labels("", &[("upstream", &key)]);
        if delta.queries > 0 {
            counts.push((
                "core_upstream_queries".to_string(),
                lbl.clone(),
                ts,
                delta.queries as f64,
            ));
        }
        if delta.errors > 0 {
            counts.push((
                "core_upstream_errors".to_string(),
                lbl.clone(),
                ts,
                delta.errors as f64,
            ));
        }
        if delta.rtt_ms.count > 0 {
            delta.rtt_ms.trim();
            hists.push(("core_upstream_rtt_ms".to_string(), lbl, ts, delta.rtt_ms));
        }
    }
    state.metrics.count(&state.metrics_db, counts).await;
    state.metrics.histograms(&state.metrics_db, hists).await;
}

/// What each plugin used since the previous sample.
fn plugins(state: &AppState) -> Vec<(String, super::Labels, f64)> {
    let mut points = Vec::new();
    for (module, used) in state.plugins.programs.take_used(&state.config.modules.plugins()) {
        let l = super::labels("", &[("module", &module)]);
        let (cpu, memory) = (used.cpu_ms as f64, used.memory as f64);
        state.metrics.counters.add("plugin_cpu_ms", l.clone(), cpu);
        state.metrics.counters.set_gauge("plugin_mem", l.clone(), memory);
        points.push(("plugin_cpu_ms".into(), l.clone(), cpu));
        points.push(("plugin_mem".into(), l, memory));
    }
    points
}

/// Writes one sample's presence row, gauges, CPU time used since the previous sample, lane depths
/// and job durations.
pub async fn write(state: &AppState, base: &CpuBase) {
    let dir = state.data_dir.clone();
    let Ok(s) = tokio::task::spawn_blocking(move || sample(&dir)).await else {
        base.observe_cpu_ms(None);
        state.metrics.cpu_ratio("", None);
        state
            .metrics
            .counters
            .remove_gauge("core_host_cpu_busy_ratio", &super::labels("", &[]));
        let ts = state.clock.now().as_millisecond();
        let boot = state.metrics.core_boot.clone();
        let up = picket_api::duration::as_millis_i64(state.metrics.started.elapsed());
        if let Err(e) = super::store::write_core_sample(
            &state.metrics_db,
            &state.metrics.series,
            ts,
            boot,
            up,
            Vec::new(),
        )
        .await
        {
            tracing::warn!(error = %e, "cannot store core's metrics sample");
        }
        return;
    };
    let sample_ts = state.clock.now().as_millisecond();
    let boot = state.metrics.core_boot.clone();
    let up = picket_api::duration::as_millis_i64(state.metrics.started.elapsed());
    let l = |extra: &[(&str, &str)]| super::labels("", extra);
    let mut gauges: Vec<(String, super::Labels, f64)> =
        vec![("core_disk_used".into(), l(&[]), s.disk_used as f64)];
    gauges.extend(crate::queues::registry::gauges(state).await);
    record_lane_drops(state, base).await;
    if let Some(r) = s.rss {
        gauges.push(("core_rss".into(), l(&[]), r as f64));
    }
    if let Some(f) = s.disk_free {
        gauges.push(("core_disk_free".into(), l(&[]), f as f64));
    }
    // A-15: core's host; a value that can't be read is left out, never zero.
    let host = [
        ("core_disk_size", s.disk_total),
        ("core_host_mem_size", s.host.mem_total),
        ("core_host_mem_available", s.mem_available),
        ("core_host_cpu_count", s.host.cpu_count.map(u64::from)),
        ("core_cgroup_mem_limit", s.host.cgroup_mem_limit),
    ];
    for (name, v) in host {
        if let Some(v) = v {
            gauges.push((name.into(), l(&[]), v as f64));
        }
    }
    sync_host_swap_gauges(&s.host, base, &state.metrics.counters, &mut gauges);
    if let Some(r) = state.metrics.cpu_ratio("", Some(&s.host)) {
        gauges.push(("core_host_cpu_busy_ratio".into(), l(&[]), r));
    } else {
        state
            .metrics
            .counters
            .remove_gauge("core_host_cpu_busy_ratio", &l(&[]));
    }
    for (name, bytes) in &s.db {
        gauges.push(("db_bytes".into(), l(&[("db", name)]), *bytes as f64));
    }
    for (part, bytes) in STORE_PARTS.iter().zip(s.store) {
        gauges.push(("store_bytes".into(), l(&[("part", part)]), bytes as f64));
    }
    for (name, labels, value) in &gauges {
        state.metrics.counters.set_gauge(name, labels.clone(), *value);
    }
    let cpu_delta = base.observe_cpu_ms(s.cpu_ms);
    let mut points = gauges;
    points.extend(plugins(state));
    if let Some(used) = cpu_delta {
        let used = used as f64;
        state.metrics.counters.add("core_cpu_ms", l(&[]), used);
        points.push(("core_cpu_ms".into(), l(&[]), used));
    }
    if let Err(e) = super::store::write_core_sample(
        &state.metrics_db,
        &state.metrics.series,
        sample_ts,
        boot,
        up,
        points,
    )
    .await
    {
        tracing::warn!(error = %e, "cannot store core's metrics sample");
    }
    let jobs = state.metrics.jobs.take();
    if !jobs.is_empty() {
        let ts = state.clock.now().as_millisecond();
        let items: Vec<(String, super::Labels, i64, Histogram)> = jobs
            .into_iter()
            .map(|(kind, mut h)| {
                h.trim();
                ("job_ms".to_string(), l(&[("kind", &kind)]), ts, h)
            })
            .collect();
        if let Err(e) = super::store::write_histograms(&state.metrics_db, &state.metrics.series, items).await
        {
            tracing::warn!(error = %e, "cannot store job durations");
        }
    }
    flush_upstream_metrics(state).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_times_reset_per_sample() {
        let j = JobTimes::default();
        j.record("compile", 1500);
        j.record("compile", 20);
        j.record("ingest", 3);
        let t = j.take();
        assert_eq!(t["compile"].count, 2);
        assert_eq!(t["compile"].sum, 1520);
        assert!(j.take().is_empty());
        assert_eq!(j.totals()["compile"].count, 2, "totals since start stay");
    }

    #[test]
    fn process_figures_read() {
        assert!(rss_bytes().unwrap() > 0);
        assert!(cpu_ms().is_some());
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("logs")).unwrap();
        std::fs::write(d.path().join("logs/2026-11-24T10.db"), b"12345").unwrap();
        std::fs::write(d.path().join("core.db"), b"123").unwrap();
        std::fs::write(d.path().join("core.db-wal"), b"12").unwrap();
        let s = sample(d.path());
        assert_eq!(s.db["core"], 5);
        assert_eq!(s.db["logs"], 5);
        assert_eq!(s.disk_used, 10);
        assert!(s.disk_free.is_some());
        assert_eq!(s.store, [0; 5]);
    }

    /// The walk counts each file once in the total, and under its part of the file stores.
    #[test]
    fn the_walk_counts_the_file_stores_by_part() {
        let d = tempfile::tempdir().unwrap();
        let put = |path: &str, n: usize| {
            let p = d.path().join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, vec![0u8; n]).unwrap();
        };
        put("core.db", 7);
        put("feeds/3/12-b.seg", 100);
        put("feeds/3/14-d.seg", 20);
        put("blobs/ab/abcd.gz", 30);
        put("blobs/ab/abce", 400);
        put("blobs/cd/cdef", 5);
        put("staging/sort-1.tmp", 9);
        put("bundles/7/3-b.kv", 60);
        put("bundles/7/4-i.kv", 6);
        // A directory of another name deeper down is no part of its own.
        put("logs/staging/x", 1000);
        let w = dir_bytes(d.path());
        assert_eq!(w.total, 7 + 120 + 30 + 405 + 9 + 66 + 1000);
        assert_eq!(w.parts, [120, 30, 405, 9, 66]);
        assert_eq!(sample(d.path()).store, w.parts);
        // An upgrade keeps the previous instance's blobs as hard links: one copy on the disk.
        let kept = d.path().join("recovery/previous/op/blobs/ab");
        std::fs::create_dir_all(&kept).unwrap();
        for name in ["abcd.gz", "abce"] {
            std::fs::hard_link(d.path().join("blobs/ab").join(name), kept.join(name)).unwrap();
        }
        assert_eq!(dir_bytes(d.path()), w);
        // Once the store drops its own link, the kept one still takes the space.
        std::fs::remove_file(d.path().join("blobs/ab/abce")).unwrap();
        let after = dir_bytes(d.path());
        assert_eq!(after.total, w.total);
        assert_eq!(after.parts, [120, 30, 5, 9, 66]);
    }

    #[test]
    fn host_swap_gauges_clear_when_unavailable_and_return_on_recovery() {
        let base = CpuBase::default();
        let counters = super::super::CoreCounters::default();
        let apply = |host: &picket_api::session::HostInfo| {
            let mut gauges = Vec::new();
            sync_host_swap_gauges(host, &base, &counters, &mut gauges);
            for (name, labels, value) in gauges {
                counters.set_gauge(&name, labels, value);
            }
        };
        let get = |name: &str, backing: Option<&str>| {
            let l = match backing {
                Some(b) => super::super::labels("", &[("backing", b)]),
                None => super::super::labels("", &[]),
            };
            counters
                .gauges()
                .into_iter()
                .find(|((n, lab), _)| n == name && lab == &l)
                .map(|(_, v)| v)
        };

        // 1. Successful mixed SSD + zram sample exports all five gauges.
        apply(&picket_api::session::HostInfo {
            swap_disk_size: Some(2_000),
            swap_disk_used: Some(1_100),
            swap_zram_size: Some(1_500),
            swap_zram_used: Some(0),
            zram_mem_used: Some(12_288),
            ..Default::default()
        });
        assert_eq!(get("core_host_swap_size", Some("disk")), Some(2_000.0));
        assert_eq!(get("core_host_swap_used", Some("disk")), Some(1_100.0));
        assert_eq!(get("core_host_swap_size", Some("zram")), Some(1_500.0));
        assert_eq!(get("core_host_swap_used", Some("zram")), Some(0.0));
        assert_eq!(get("core_host_zram_mem_used", None), Some(12_288.0));

        // 2. Collection failure (unreadable/malformed /proc/swaps): all five are removed.
        apply(&picket_api::session::HostInfo::default());
        assert_eq!(get("core_host_swap_size", Some("disk")), None);
        assert_eq!(get("core_host_swap_used", Some("disk")), None);
        assert_eq!(get("core_host_swap_size", Some("zram")), None);
        assert_eq!(get("core_host_swap_used", Some("zram")), None);
        assert_eq!(get("core_host_zram_mem_used", None), None);

        // 3. Recovery (disk-only, no zram mm_stat): backing gauges return with fresh values;
        //    zram_mem_used stays absent.
        apply(&picket_api::session::HostInfo {
            swap_disk_size: Some(2_000),
            swap_disk_used: Some(500),
            swap_zram_size: Some(0),
            swap_zram_used: Some(0),
            zram_mem_used: None,
            ..Default::default()
        });
        assert_eq!(get("core_host_swap_size", Some("disk")), Some(2_000.0));
        assert_eq!(get("core_host_swap_used", Some("disk")), Some(500.0));
        assert_eq!(get("core_host_swap_size", Some("zram")), Some(0.0));
        assert_eq!(get("core_host_swap_used", Some("zram")), Some(0.0));
        assert_eq!(get("core_host_zram_mem_used", None), None);

        // 4. Full recovery including zram mm_stat restores all five gauges.
        apply(&picket_api::session::HostInfo {
            swap_disk_size: Some(2_000),
            swap_disk_used: Some(1_900),
            swap_zram_size: Some(1_500),
            swap_zram_used: Some(250),
            zram_mem_used: Some(96_000),
            ..Default::default()
        });
        assert_eq!(get("core_host_swap_used", Some("disk")), Some(1_900.0));
        assert_eq!(get("core_host_swap_used", Some("zram")), Some(250.0));
        assert_eq!(get("core_host_zram_mem_used", None), Some(96_000.0));

        // 5. zram disabled while /proc/swaps stays readable: zram_mem_used is removed,
        //    backing gauges update to 0.
        apply(&picket_api::session::HostInfo {
            swap_disk_size: Some(2_000),
            swap_disk_used: Some(1_900),
            swap_zram_size: Some(0),
            swap_zram_used: Some(0),
            zram_mem_used: None,
            ..Default::default()
        });
        assert_eq!(get("core_host_swap_size", Some("zram")), Some(0.0));
        assert_eq!(get("core_host_swap_used", Some("zram")), Some(0.0));
        assert_eq!(get("core_host_zram_mem_used", None), None);
    }

    #[test]
    fn cpu_base_clears_on_unavailable_sample_and_reseeds_on_recovery() {
        let base = CpuBase::default();
        assert_eq!(
            base.observe_cpu_ms(Some(1_000)),
            None,
            "first sample seeds baseline"
        );
        assert_eq!(base.observe_cpu_ms(Some(1_500)), Some(500));
        assert_eq!(
            base.observe_cpu_ms(None),
            None,
            "unavailable sample clears baseline"
        );
        assert_eq!(
            base.observe_cpu_ms(Some(9_000)),
            None,
            "first sample after outage reseeds without lumping missing intervals"
        );
        assert_eq!(base.observe_cpu_ms(Some(9_250)), Some(250));
    }
}
