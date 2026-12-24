//! The host a Picket process runs on (UI need A-15): memory, swap (split by disk vs. zram), CPU
//! time and the process's cgroup limits, read from `/proc`, `/sys/block` and the cgroup file
//! system. One reader for the edge (its heartbeat's `host`) and core (its own `core_host_*`
//! series), so both account the same way.
//!
//! Every value is optional: one that can't be read is left out, never reported as zero. The CPU
//! figures are running totals in clock ticks since the host started; whoever charts them takes
//! the busy share from the difference of two readings (core does, per edge), so a process
//! restart changes nothing and a host restart shows as totals that went down.
//!
//! Also whether the host's clock is synchronised ([`clock_synced`]), for both.

use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::session::HostInfo;

fn read(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// `MemTotal` and `MemAvailable` from `/proc/meminfo` text, in bytes.
pub fn meminfo(text: &str) -> (Option<u64>, Option<u64>) {
    let field = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
            .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
            .map(|kib| kib.saturating_mul(1024))
    };
    (field("MemTotal"), field("MemAvailable"))
}

/// Busy and total CPU ticks, and the number of CPUs, from `/proc/stat` text. Total is user,
/// nice, system, idle, iowait, irq, softirq and steal (guest time is already in user); idle and
/// iowait are not busy.
pub fn cpu(text: &str) -> (Option<(u64, u64)>, Option<u32>) {
    let ticks = text.lines().find_map(|l| {
        let rest = l.strip_prefix("cpu ")?;
        let v: Vec<u64> = rest
            .split_whitespace()
            .take(8)
            .filter_map(|x| x.parse().ok())
            .collect();
        if v.len() < 5 {
            return None;
        }
        let total = v.iter().fold(0u64, |a, b| a.saturating_add(*b));
        let idle = v[3].saturating_add(v[4]);
        Some((total.saturating_sub(idle), total))
    });
    let count = text
        .lines()
        .filter(|l| {
            l.strip_prefix("cpu")
                .and_then(|r| r.chars().next())
                .is_some_and(|c| c.is_ascii_digit())
        })
        .count();
    (ticks, u32::try_from(count).ok().filter(|n| *n > 0))
}

/// A cgroup path from `/proc/self/cgroup` joined under `root`, refusing anything but plain
/// components.
fn under(root: &Path, rel: &str) -> Option<PathBuf> {
    let rel = Path::new(rel.trim_start_matches('/'));
    if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(root.join(rel))
}

/// A cgroup file, with whether it is cgroup v2's.
pub type CgroupFile = Option<(PathBuf, bool)>;

/// The files the process's cgroup limits are read from: the memory limit and the CPU
/// statistics, with whether they are cgroup v2's (`memory.max`, `cpu.stat` `throttled_usec`) or
/// v1's (`memory.limit_in_bytes`, `cpu.stat` `throttled_time` in ns). `cgroup` is
/// `/proc/self/cgroup`'s text and `root` the cgroup mount (`/sys/fs/cgroup`).
pub fn cgroup_files(cgroup: &str, root: &Path) -> (CgroupFile, CgroupFile) {
    let (mut mem, mut cpu) = (None, None);
    for line in cgroup.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(_), Some(controllers), Some(path)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if controllers.is_empty() {
            // v2: one unified hierarchy.
            let Some(dir) = under(root, path) else { continue };
            mem.get_or_insert((dir.join("memory.max"), true));
            cpu.get_or_insert((dir.join("cpu.stat"), true));
            continue;
        }
        let names: Vec<&str> = controllers.split(',').collect();
        if names.contains(&"memory")
            && let Some(dir) = under(&root.join("memory"), path)
        {
            mem = Some((dir.join("memory.limit_in_bytes"), false));
        }
        if names.contains(&"cpu")
            && let Some(dir) = under(&root.join(controllers), path)
        {
            cpu = Some((dir.join("cpu.stat"), false));
        }
    }
    (mem, cpu)
}

/// A memory limit file's value: `None` for no limit (`max`, or v1's page-rounded `i64::MAX`)
/// and for text that isn't a number.
pub fn mem_limit(text: &str, v2: bool) -> Option<u64> {
    let t = text.trim();
    if v2 && t == "max" {
        return None;
    }
    let n: u64 = t.parse().ok()?;
    // cgroup v1 writes "no limit" as i64::MAX rounded down to a page.
    (n < (1u64 << 62)).then_some(n)
}

/// Time throttled, in microseconds, from a `cpu.stat` file.
pub fn throttled_us(text: &str, v2: bool) -> Option<u64> {
    let key = if v2 { "throttled_usec" } else { "throttled_time" };
    let v: u64 = text
        .lines()
        .find_map(|l| l.strip_prefix(key)?.split_whitespace().next()?.parse().ok())?;
    Some(if v2 { v } else { v / 1000 })
}

/// Parsed `/proc/swaps` totals in bytes, split into disk-backed vs. zram devices, plus the
/// active zram block device names (`zram0`, …) for reading `/sys/block/zram*/mm_stat`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Swaps {
    pub disk_size: u64,
    pub disk_used: u64,
    pub zram_size: u64,
    pub zram_used: u64,
    pub zram_devices: Vec<String>,
}

/// Host swap measurements, each `None` when it can't be read (never reported as zero).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapStats {
    pub disk_size: Option<u64>,
    pub disk_used: Option<u64>,
    pub zram_size: Option<u64>,
    pub zram_used: Option<u64>,
    pub zram_mem_used: Option<u64>,
}

/// Extracts `zram<digits>` from a `/dev/zram<digits>` swap path; `None` for non-zram paths.
fn zram_device_name(filename: &str) -> Option<&str> {
    let name = filename.strip_prefix("/dev/")?;
    let suffix = name.strip_prefix("zram")?;
    (!suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())).then_some(name)
}

/// Splits off the last ASCII-whitespace-delimited field (`' '` or `'\t'`), returning
/// `(remaining_prefix, field)`.
fn pop_ascii_field(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_end_matches([' ', '\t']);
    if s.is_empty() {
        return None;
    }
    match s.rfind([' ', '\t']) {
        Some(i) => Some((s[..i].trim_end_matches([' ', '\t']), &s[i + 1..])),
        None => Some(("", s)),
    }
}

/// Parses `/proc/swaps` text into disk and zram swap totals (bytes). Returns `None` if the
/// text lacks the `Filename` header or contains a malformed swap line.
pub fn swaps(text: &str) -> Option<Swaps> {
    let mut lines = text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim_matches([' ', '\t']).is_empty());
    let header = lines.next()?;
    if header.split([' ', '\t']).find(|s| !s.is_empty()) != Some("Filename") {
        return None;
    }
    let mut out = Swaps::default();
    for line in lines {
        // Linux's `swap_show` writes `<filename>[ (deleted)] <type> <size_kib> <used_kib> <priority>`
        // and only escapes ASCII space/tab/newline/backslash in `<filename>`, leaving Unicode
        // whitespace intact. Parse the trailing 4 columns by ASCII space/tab so filenames with
        // Unicode whitespace or ` (deleted)` stay whole.
        let (rest, prio) = pop_ascii_field(line)?;
        let (rest, used_col) = pop_ascii_field(rest)?;
        let (rest, size_col) = pop_ascii_field(rest)?;
        let (rest, kind) = pop_ascii_field(rest)?;
        if !matches!(kind, "partition" | "file") {
            return None;
        }
        let filename = rest
            .strip_suffix(" (deleted)")
            .unwrap_or(rest)
            .trim_start_matches([' ', '\t']);
        if filename.is_empty() {
            return None;
        }
        let size_kib: u64 = size_col.parse().ok()?;
        let used_kib: u64 = used_col.parse().ok()?;
        let _priority: i32 = prio.parse().ok()?;
        let size = size_kib.saturating_mul(1024);
        let used = used_kib.saturating_mul(1024);
        if let Some(dev) = zram_device_name(filename) {
            out.zram_size = out.zram_size.saturating_add(size);
            out.zram_used = out.zram_used.saturating_add(used);
            if !out.zram_devices.iter().any(|d| d == dev) {
                out.zram_devices.push(dev.to_string());
            }
        } else {
            out.disk_size = out.disk_size.saturating_add(size);
            out.disk_used = out.disk_used.saturating_add(used);
        }
    }
    Some(out)
}

/// `mem_used_total` (field 3, in bytes) from `/sys/block/zram*/mm_stat` text: physical RAM
/// allocated for compressed zram pages and allocator metadata.
pub fn zram_mm_stat(text: &str) -> Option<u64> {
    text.split_whitespace().nth(2)?.parse().ok()
}

/// Reads host swap statistics under `proc` (`/proc`) and `sys_block` (`/sys/block`).
pub fn read_swap(proc: &Path, sys_block: &Path) -> SwapStats {
    let Some(s) = read(&proc.join("swaps")).and_then(|t| swaps(&t)) else {
        return SwapStats::default();
    };
    let zram_mem_used = if s.zram_devices.is_empty() {
        None
    } else {
        s.zram_devices.iter().try_fold(0u64, |acc, dev| {
            let text = read(&sys_block.join(dev).join("mm_stat"))?;
            let bytes = zram_mm_stat(&text)?;
            Some(acc.saturating_add(bytes))
        })
    };
    SwapStats {
        disk_size: Some(s.disk_size),
        disk_used: Some(s.disk_used),
        zram_size: Some(s.zram_size),
        zram_used: Some(s.zram_used),
        zram_mem_used,
    }
}

/// [`read_swap`] of the running system.
pub fn this_swap() -> SwapStats {
    read_swap(Path::new("/proc"), Path::new("/sys/block"))
}

/// Reads the host under `proc` (`/proc`), `cgroup_root` (`/sys/fs/cgroup`) and `sys_block`
/// (`/sys/block`).
pub fn read_host(proc: &Path, cgroup_root: &Path, sys_block: &Path) -> HostInfo {
    let (mem_total, _) = read(&proc.join("meminfo"))
        .map(|t| meminfo(&t))
        .unwrap_or_default();
    let (ticks, cpu_count) = read(&proc.join("stat")).map(|t| cpu(&t)).unwrap_or_default();
    let (mem, cpu) = read(&proc.join("self/cgroup"))
        .map(|t| cgroup_files(&t, cgroup_root))
        .unwrap_or_default();
    let swap = read_swap(proc, sys_block);
    HostInfo {
        mem_total,
        cpu_busy_ticks: ticks.map(|t| t.0),
        cpu_total_ticks: ticks.map(|t| t.1),
        cpu_count,
        cgroup_mem_limit: mem.and_then(|(p, v2)| mem_limit(&read(&p)?, v2)),
        cgroup_cpu_throttled_us: cpu.and_then(|(p, v2)| throttled_us(&read(&p)?, v2)),
        swap_disk_size: swap.disk_size,
        swap_disk_used: swap.disk_used,
        swap_zram_size: swap.zram_size,
        swap_zram_used: swap.zram_used,
        zram_mem_used: swap.zram_mem_used,
    }
}

/// [`read_host`] of the running system.
pub fn this_host() -> HostInfo {
    read_host(
        Path::new("/proc"),
        Path::new("/sys/fs/cgroup"),
        Path::new("/sys/block"),
    )
}

/// The busy share of the CPU between two readings of busy and total ticks: `None` when either
/// reading lacks them, when the totals went down (the host restarted) or didn't move, or when the
/// busy ticks went down; never below 0 or above 1.
pub fn busy_ratio(prev: (u64, u64), now: (u64, u64)) -> Option<f64> {
    let (db, dt) = (now.0.checked_sub(prev.0)?, now.1.checked_sub(prev.1)?);
    if dt == 0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss, reason = "a share of tick counts")]
    let r = db as f64 / dt as f64;
    Some(r.clamp(0.0, 1.0))
}

/// systemd-timesyncd's flag: it exists once the clock has been synchronised since boot.
pub const TIMESYNCD_FLAG: &str = "/run/systemd/timesync/synchronized";
/// How long `timedatectl` gets to answer before it is killed.
const TIMEDATECTL_TIMEOUT: Duration = Duration::from_secs(3);
/// How often to look whether `timedatectl` has ended.
const TIMEDATECTL_POLL: Duration = Duration::from_millis(50);

/// Whether systemd-timesyncd's flag says it has synchronised the clock since boot.
pub fn timesyncd_flag_present() -> bool {
    matches!(Path::new(TIMESYNCD_FLAG).try_exists(), Ok(true))
}

/// Whether the host's clock is synchronised: [`TIMESYNCD_FLAG`], else `timedatectl`'s
/// `NTPSynchronized`, which reports the kernel's state whatever NTP client sets it. Unknown counts
/// as not synchronised. Blocks for up to [`TIMEDATECTL_TIMEOUT`].
pub fn clock_synced() -> bool {
    timesyncd_flag_present() || timedatectl()
}

fn timedatectl() -> bool {
    use std::process::{Command, Stdio};
    let child = Command::new("timedatectl")
        .args(["show", "-p", "NTPSynchronized", "--value"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return false };
    let deadline = std::time::Instant::now() + TIMEDATECTL_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(TIMEDATECTL_POLL),
            _ => {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort child process cleanup")]
                let _ = child.kill();
                #[expect(clippy::let_underscore_must_use, reason = "best-effort child process cleanup")]
                let _ = child.wait();
                return false;
            }
        }
    }
    let mut out = String::new();
    if let Some(mut so) = child.stdout.take() {
        use std::io::Read;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort bounded read; empty/partial result is handled"
        )]
        let _ = (&mut so).take(64).read_to_string(&mut out);
    }
    out.trim() == "yes"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_proc_text() {
        assert_eq!(
            meminfo("MemTotal:        4000 kB\nMemFree: 1 kB\nMemAvailable:    2000 kB\n"),
            (Some(4_096_000), Some(2_048_000))
        );
        let stat = "cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 50 0 25 400 25 0 0 0 0 0\ncpu1 50 0 25 400 25 0 0 0 0 0\nintr 1\n";
        assert_eq!(cpu(stat), (Some((150, 1000)), Some(2)));
        assert_eq!(cpu("nothing"), (None, None));
    }

    #[test]
    fn finds_cgroup_files_v1_and_v2() {
        let root = Path::new("/sys/fs/cgroup");
        let (m, c) = cgroup_files("0::/system.slice/picket-edge.service\n", root);
        assert_eq!(
            m,
            Some((root.join("system.slice/picket-edge.service/memory.max"), true))
        );
        assert_eq!(
            c,
            Some((root.join("system.slice/picket-edge.service/cpu.stat"), true))
        );
        let (m, c) = cgroup_files("5:cpu,cpuacct:/a.service\n4:memory:/a.service\n", root);
        assert_eq!(
            m,
            Some((root.join("memory/a.service/memory.limit_in_bytes"), false))
        );
        assert_eq!(c, Some((root.join("cpu,cpuacct/a.service/cpu.stat"), false)));
        assert_eq!(cgroup_files("0::/../../etc\n", root), (None, None));
    }

    #[test]
    fn limits_and_throttling() {
        assert_eq!(mem_limit("max\n", true), None);
        assert_eq!(mem_limit("536870912\n", true), Some(536_870_912));
        assert_eq!(mem_limit("9223372036854771712\n", false), None);
        assert_eq!(
            throttled_us("nr_periods 3\nthrottled_usec 1500\n", true),
            Some(1500)
        );
        assert_eq!(throttled_us("throttled_time 2000000\n", false), Some(2000));
    }

    #[test]
    fn busy_ratios_never_spike() {
        assert_eq!(busy_ratio((100, 1000), (150, 1100)), Some(0.5));
        assert_eq!(busy_ratio((100, 1000), (50, 500)), None, "the host restarted");
        assert_eq!(busy_ratio((100, 1000), (100, 1000)), None);
        assert_eq!(busy_ratio((100, 1000), (90, 1100)), None);
        assert_eq!(busy_ratio((0, 0), (500, 400)), Some(1.0));
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("picket-api-host-{tag}-{}-{n}", std::process::id()));
            #[expect(clippy::let_underscore_must_use, reason = "best-effort test fixture cleanup")]
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort test fixture cleanup")]
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parses_proc_swaps_and_mm_stat() {
        // No swap: header only.
        let none = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
        assert_eq!(swaps(none), Some(Swaps::default()));

        // Disk-only: multiple partitions + swap files (deleted, path containing "zram", and
        // Unicode whitespace which Linux's `swap_show` leaves unescaped).
        let disk_only = concat!(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
            "/dev/md0                                partition\t2097148\t\t1152000\t\t2000\n",
            "/var/zram.swapfile                      file\t\t524288\t\t1024\t\t-2\n",
            "/swapfile (deleted)                     file\t\t1024\t\t512\t\t-3\n",
            "/swap\u{00a0}file                        file\t\t2048\t\t256\t\t-4\n",
        );
        assert_eq!(
            swaps(disk_only),
            Some(Swaps {
                disk_size: (2_097_148 + 524_288 + 1024 + 2048) * 1024,
                disk_used: (1_152_000 + 1024 + 512 + 256) * 1024,
                zram_size: 0,
                zram_used: 0,
                zram_devices: vec![],
            })
        );

        // Unicode whitespace in a disk swapfile does not disable zram telemetry on other lines.
        let unicode_and_zram = concat!(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
            "/swap\u{00a0}file (deleted)              file\t\t4096\t\t1024\t\t-2\n",
            "/dev/zram0                              partition\t1468004\t\t512\t\t1500\n",
        );
        assert_eq!(
            swaps(unicode_and_zram),
            Some(Swaps {
                disk_size: 4096 * 1024,
                disk_used: 1024 * 1024,
                zram_size: 1_468_004 * 1024,
                zram_used: 512 * 1024,
                zram_devices: vec!["zram0".into()],
            })
        );

        // Zram-only: multiple zram devices.
        let zram_only = concat!(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
            "/dev/zram0                              partition\t1468004\t\t524288\t\t1500\n",
            "/dev/zram1                              partition\t524288\t\t1024\t\t1500\n",
        );
        assert_eq!(
            swaps(zram_only),
            Some(Swaps {
                disk_size: 0,
                disk_used: 0,
                zram_size: (1_468_004 + 524_288) * 1024,
                zram_used: (524_288 + 1024) * 1024,
                zram_devices: vec!["zram0".into(), "zram1".into()],
            })
        );

        // Mixed SSD + zram (UniFi Cloud Gateway layout).
        let mixed = concat!(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
            "/dev/md0                                partition\t2097148\t\t1152000\t\t2000\n",
            "/dev/zram0                              partition\t1468004\t\t0\t\t1500\n",
        );
        assert_eq!(
            swaps(mixed),
            Some(Swaps {
                disk_size: 2_097_148 * 1024,
                disk_used: 1_152_000 * 1024,
                zram_size: 1_468_004 * 1024,
                zram_used: 0,
                zram_devices: vec!["zram0".into()],
            })
        );

        // Malformed inputs return None rather than zero.
        assert_eq!(swaps(""), None);
        assert_eq!(swaps("not a swaps table\n"), None);
        assert_eq!(
            swaps("Filename Type Size Used Priority\n/dev/md0 partition nope 0 100\n"),
            None
        );
        assert_eq!(
            swaps("Filename Type Size Used Priority\n/dev/md0 partition 100 0\n"),
            None
        );

        // mm_stat field 3 (mem_used_total), in bytes.
        assert_eq!(
            zram_mm_stat(
                "    4096      128    12288        0    12288        0        0        0        0\n"
            ),
            Some(12_288)
        );
        assert_eq!(zram_mm_stat("4096 128\n"), None);
        assert_eq!(zram_mm_stat("4096 128 nope\n"), None);
    }

    #[test]
    fn read_host_reads_synthetic_swap_and_mm_stat_layouts() {
        let dir = TempDir::new("swaps");
        let proc = dir.path().join("proc");
        let cgroup = dir.path().join("cgroup");
        let sys_block = dir.path().join("sys_block");
        std::fs::create_dir_all(&proc).unwrap();
        std::fs::create_dir_all(&cgroup).unwrap();
        std::fs::create_dir_all(&sys_block).unwrap();
        std::fs::write(proc.join("meminfo"), "MemTotal: 4000 kB\nMemAvailable: 2000 kB\n").unwrap();

        // Missing /proc/swaps -> all swap fields None (never zero).
        let h = read_host(&proc, &cgroup, &sys_block);
        assert_eq!(h.mem_total, Some(4_096_000));
        assert_eq!(h.swap_disk_size, None);
        assert_eq!(h.swap_disk_used, None);
        assert_eq!(h.swap_zram_size, None);
        assert_eq!(h.swap_zram_used, None);
        assert_eq!(h.zram_mem_used, None);

        // Readable /proc/swaps with no swap configured -> explicit zeros, no zram_mem_used.
        std::fs::write(
            proc.join("swaps"),
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
        )
        .unwrap();
        let h = read_host(&proc, &cgroup, &sys_block);
        assert_eq!(h.swap_disk_size, Some(0));
        assert_eq!(h.swap_disk_used, Some(0));
        assert_eq!(h.swap_zram_size, Some(0));
        assert_eq!(h.swap_zram_used, Some(0));
        assert_eq!(h.zram_mem_used, None);

        // Disk-only: even if an unused zram0 exists in /sys/block, it is not counted.
        std::fs::create_dir_all(sys_block.join("zram0")).unwrap();
        std::fs::write(
            sys_block.join("zram0/mm_stat"),
            "4096 128 12288 0 12288 0 0 0 0\n",
        )
        .unwrap();
        std::fs::write(
            proc.join("swaps"),
            "Filename\tType\tSize\tUsed\tPriority\n/dev/md0 partition 2097148 1152000 2000\n",
        )
        .unwrap();
        let h = read_host(&proc, &cgroup, &sys_block);
        assert_eq!(h.swap_disk_size, Some(2_097_148 * 1024));
        assert_eq!(h.swap_disk_used, Some(1_152_000 * 1024));
        assert_eq!(h.swap_zram_size, Some(0));
        assert_eq!(h.swap_zram_used, Some(0));
        assert_eq!(h.zram_mem_used, None);

        // Mixed SSD + zram with mm_stat.
        std::fs::write(
            proc.join("swaps"),
            concat!(
                "Filename\tType\tSize\tUsed\tPriority\n",
                "/dev/md0 partition 2097148 1152000 2000\n",
                "/dev/zram0 partition 1468004 0 1500\n",
            ),
        )
        .unwrap();
        let h = read_host(&proc, &cgroup, &sys_block);
        assert_eq!(h.swap_disk_size, Some(2_097_148 * 1024));
        assert_eq!(h.swap_disk_used, Some(1_152_000 * 1024));
        assert_eq!(h.swap_zram_size, Some(1_468_004 * 1024));
        assert_eq!(h.swap_zram_used, Some(0));
        assert_eq!(h.zram_mem_used, Some(12_288));

        // Zram-only with two zram devices: sums mm_stat across devices.
        std::fs::create_dir_all(sys_block.join("zram1")).unwrap();
        std::fs::write(
            sys_block.join("zram1/mm_stat"),
            "8192 2048 20480 0 20480 0 0 0 0\n",
        )
        .unwrap();
        std::fs::write(
            proc.join("swaps"),
            concat!(
                "Filename\tType\tSize\tUsed\tPriority\n",
                "/dev/zram0 partition 1468004 500000 1500\n",
                "/dev/zram1 partition 500000 100000 1500\n",
            ),
        )
        .unwrap();
        let h = read_host(&proc, &cgroup, &sys_block);
        assert_eq!(h.swap_disk_size, Some(0));
        assert_eq!(h.swap_disk_used, Some(0));
        assert_eq!(h.swap_zram_size, Some((1_468_004 + 500_000) * 1024));
        assert_eq!(h.swap_zram_used, Some(600_000 * 1024));
        assert_eq!(h.zram_mem_used, Some(12_288 + 20_480));

        // Missing mm_stat for one active zram device -> zram_mem_used omitted (never partial/zero).
        std::fs::remove_file(sys_block.join("zram1/mm_stat")).unwrap();
        let h = read_host(&proc, &cgroup, &sys_block);
        assert_eq!(h.swap_zram_size, Some((1_468_004 + 500_000) * 1024));
        assert_eq!(h.swap_zram_used, Some(600_000 * 1024));
        assert_eq!(h.zram_mem_used, None);
    }
}
