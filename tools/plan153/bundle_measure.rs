//! Plan 153 §7 / Issue #29 bundle-level measurements (no product changes).
//!
//! Run by `tools/plan153/run_campaign.sh`, which copies it into a disposable checkout and builds it as:
//!   `cargo build --release --locked -p picket-bundle --features delta-bench --example plan153_bundle_measure`
//!
//! Subcommands:
//!   arm-cold-probe <keys_scale1> <keys_old> <work_dir> [--inpage-rounds N] [--cold-rounds N]
//!   compaction-ssd <history_json> <feeds_dir> <ssd_dir> [--block-dev DEV] [--write-ssd 0|1]
//!   ip-deltas <ip_feeds_dir> [--rounds N]
//!   physical-writes <history_json> <revisions_dir> <root> [--tier hot|cold] [--layout split|fixedN]
//!     [--budget-mib N] [--overlay exact|slot] [--codec front|legacy] [--block-dev DEV] [--revisions N]
//!   rich-rules <adguard_filter> <psl_path> <keys_old_raw> [--rounds N]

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
    clippy::let_underscore_must_use,
    reason = "standalone measurement harness"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File};
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use picket_bundle::alloc::{Allowance, range_ops_bytes};
use picket_bundle::checksum::SetChecksum;
use picket_bundle::compile::{
    BuildOptions, CompileOptions, PartOf, build, compile_rules, place_and_prune, segment_hints,
};
use picket_bundle::delta::candidate::{self, write_key_delta};
use picket_bundle::delta::{
    DeltaHeader, DeltaInput, KeyOp, MAX_OPS, RangeDelta, RangeOp, read_range_input,
    write_range_delta,
};
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::head::{
    COLD_BF8, COLD_IDX, COLD_PAGES, DeltaRef, Head, Hint, PATTERNS, PartKind, RICH, ShardRef,
};
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::overrides::{OverridesPart, OverridesRef, overrides_of};
use picket_bundle::overlay::{MAX_OVERLAY_ENTRIES, table_bytes};
use picket_bundle::page::front::{Directory, find as front_find};
use picket_bundle::page::{
    MAGIC, PAGE_PAYLOAD, PAGE_SIZE, PageError, PageFileHeader, PageFileKind, PageReader,
    seal_header_page, seal_record_page,
};
use picket_bundle::reader::{ColdBaseBlobs, ColdProbe, ColdShard};
use picket_bundle::rich::RichSegment;
use picket_bundle::runs::diff_runs;
use picket_bundle::patterns::PatternInput;
use picket_bundle::rich::RichBuilder;
use picket_bundle::shard_dir::{Histogram, ShardDir, ShardEntry, plan as plan_shards};
use picket_bundle::value::Value;
use picket_bundle::writer::{
    Blob, ColdBaseWriter, DeltaTarget, HotBaseWriter, KeyChange, key_delta, segments,
    shard_of as dir_shard_of,
};
use picket_rules::Flags;
use picket_rules::compile::Part;
use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines, parse_rfc3339};
use picket_rules::matcher::BundlePurpose;
use picket_rules::psl::PublicSuffixList;
use serde_json::{Value as Json, json};
use xxhash_rust::xxh3::xxh3_64_with_seed;

const SEED: u64 = 0x5eed_0153;
const CHECKSUM_AT: usize = PAGE_SIZE - 8;
const LEGACY_RECORD_OVERHEAD: usize = 18; // 16-byte hash + 2-byte value length
const LEGACY_VALUE_BYTES: usize = 8; // u64 value in codec 1
const LEGACY_ROW_BYTES: usize = LEGACY_RECORD_OVERHEAD + LEGACY_VALUE_BYTES; // 26 B

fn read_keys(path: &Path) -> Vec<Vec<u8>> {
    let mut s = Vec::new();
    File::open(path).unwrap().read_to_end(&mut s).unwrap();
    s.split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

fn block_value() -> Value {
    Value::flags_only(Flags::B_EXACT | Flags::B_SUBS)
}

fn proc_self_cpu_ticks() -> u64 {
    let s = fs::read_to_string("/proc/self/stat").unwrap();
    let v: Vec<_> = s.split_once(") ").unwrap().1.split_whitespace().collect();
    v[11].parse::<u64>().unwrap() + v[12].parse::<u64>().unwrap()
}

fn clk_tck() -> f64 {
    let out = Command::new("getconf").arg("CLK_TCK").output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().parse().unwrap()
}

fn proc_self_io() -> (u64, u64, u64) {
    let io = fs::read_to_string("/proc/self/io").unwrap_or_default();
    let get = |k: &str| {
        io.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let wb = get("write_bytes:");
    let cwb = get("cancelled_write_bytes:");
    let wchar = get("wchar:");
    (wb.saturating_sub(cwb), wb, wchar)
}

fn block_dev_sectors_written(dev: &str) -> Option<u64> {
    let stat = fs::read_to_string(format!("/sys/block/{dev}/stat")).ok()?;
    // field 6 (0-based): sectors written (512-byte sectors)
    let fields: Vec<&str> = stat.split_whitespace().collect();
    fields.get(6)?.parse::<u64>().ok()
}

fn nvme_smart_snapshot(dev: &str) -> Option<Json> {
    let out = Command::new("nvme")
        .args(["smart-log", &format!("/dev/{dev}"), "-o", "json"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

fn cpu_freq_and_thermals() -> Json {
    let mut freqs = Vec::new();
    for cpu in 0..16 {
        let p = format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_cur_freq");
        if let Ok(s) = fs::read_to_string(&p)
            && let Ok(khz) = s.trim().parse::<u64>()
        {
            freqs.push(khz);
        }
    }
    let governor = fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        .ok()
        .map(|s| s.trim().to_owned());
    let mut temps_mc = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/class/thermal") {
        let mut zones: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        zones.sort();
        for z in zones {
            if let Ok(s) = fs::read_to_string(z.join("temp"))
                && let Ok(t) = s.trim().parse::<i64>()
                && t > 0
                && t < 150_000
            {
                temps_mc.push(t);
            }
        }
    }
    json!({
        "governor": governor,
        "scaling_cur_freq_khz": freqs,
        "thermal_zones_millic": temps_mc,
    })
}

fn machine_meta() -> Json {
    let uname = Command::new("uname")
        .args(["-s", "-r", "-m", "-o"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
    let cpu_model = fs::read_to_string("/proc/cpuinfo").ok().and_then(|s| {
        s.lines()
            .find(|l| l.starts_with("model name") || l.starts_with("Model"))
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim().to_owned())
    });
    let mem_kib = fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
        s.lines()
            .find(|l| l.starts_with("MemTotal:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
    });
    let loadavg = fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| s.trim().to_owned());
    json!({
        "uname": uname,
        "cpu_model": cpu_model,
        "mem_total_kib": mem_kib,
        "loadavg": loadavg,
        "freq_thermals": cpu_freq_and_thermals(),
    })
}

fn median_range(vals: &[f64]) -> Json {
    let mut s = vals.to_vec();
    s.sort_by(f64::total_cmp);
    let n = s.len();
    let med = if n == 0 {
        0.0
    } else if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    };
    let mean = if n == 0 {
        0.0
    } else {
        s.iter().sum::<f64>() / n as f64
    };
    json!({
        "n": n,
        "median": med,
        "min": s.first().copied().unwrap_or(0.0),
        "max": s.last().copied().unwrap_or(0.0),
        "mean": mean,
        "samples": vals,
    })
}

/// Exclusively created per-run scratch subdirectory inside a caller-supplied directory.
/// Recursively removes every entry strictly inside an opened directory descriptor via `openat`
/// and `unlinkat`, never following symlinks or resolving user-visible pathnames.
fn clear_dir_via_fd(dir_fd: std::os::fd::BorrowedFd<'_>) -> Result<(), String> {
    use rustix::fs::{AtFlags, Dir, Mode, OFlags, openat, unlinkat};
    use std::os::fd::AsFd;

    let iter_fd = openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("openat('.') failed ({})", std::io::Error::from(e).kind()))?;
    let mut dir =
        Dir::new(iter_fd).map_err(|e| format!("fdopendir failed ({})", std::io::Error::from(e).kind()))?;
    let mut names = Vec::new();
    for entry in dir.by_ref() {
        let entry = entry.map_err(|e| format!("readdir failed ({})", std::io::Error::from(e).kind()))?;
        let raw = entry.file_name().to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        names.push(entry.file_name().to_owned());
    }
    drop(dir);

    for name in names {
        match unlinkat(dir_fd, name.as_c_str(), AtFlags::empty()) {
            Ok(()) => {}
            Err(rustix::io::Errno::ISDIR | rustix::io::Errno::PERM) => {
                let child_fd = openat(
                    dir_fd,
                    name.as_c_str(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| {
                    format!("openat child dir failed ({})", std::io::Error::from(e).kind())
                })?;
                clear_dir_via_fd(child_fd.as_fd())?;
                drop(child_fd);
                unlinkat(dir_fd, name.as_c_str(), AtFlags::REMOVEDIR).map_err(|e| {
                    format!("unlinkat(AT_REMOVEDIR) failed ({})", std::io::Error::from(e).kind())
                })?;
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => {
                return Err(format!(
                    "unlinkat child entry failed ({})",
                    std::io::Error::from(e).kind()
                ));
            }
        }
    }
    Ok(())
}

/// Ensures standalone invocations of `arm-cold-probe` or `compaction-ssd` never overwrite or
/// delete pre-existing sibling files/directories, bind cleanup strictly to the kernel directory
/// handle created by this run, and leave any replacement directory untouched if the path is swapped.
struct RunScratchDir {
    path: PathBuf,
    name: String,
    parent: OpenedTargetDir,
    opened: OpenedTargetDir,
}

impl RunScratchDir {
    fn new_in(parent: &Path, prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        fs::create_dir_all(parent).unwrap();
        assert!(
            fs::metadata(parent).unwrap().is_dir(),
            "scratch parent is not a directory: {}",
            parent.display()
        );
        let parent_opened = OpenedTargetDir::open(parent)
            .unwrap_or_else(|e| panic!("failed to open scratch parent {}: {e}", parent.display()));
        let pid = std::process::id();
        for _ in 0..64 {
            let mut rnd = [0u8; 8];
            let filled = File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut rnd))
                .is_ok();
            let token = if filled {
                u64::from_ne_bytes(rnd)
            } else {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos() as u64);
                nanos ^ SEQ.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            };
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let name = format!(".plan153-{prefix}-{pid}-{seq}-{token:016x}");
            let candidate = parent.join(&name);
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => {
                    let opened = OpenedTargetDir::open(&candidate).unwrap_or_else(|e| {
                        panic!("failed to open created scratch dir {}: {e}", candidate.display())
                    });
                    return Self {
                        path: candidate,
                        name,
                        parent: parent_opened,
                        opened,
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!(
                    "failed to create exclusive scratch dir {}: {e}",
                    candidate.display()
                ),
            }
        }
        panic!(
            "failed to create unique scratch dir under {} after 64 attempts",
            parent.display()
        );
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RunScratchDir {
    fn drop(&mut self) {
        use rustix::fs::{AtFlags, unlinkat};
        use std::os::fd::AsFd;

        if let Err(e) = self.opened.verify_path_matches_opened(&self.path) {
            eprintln!(
                "WARNING: skipping scratch cleanup because {} no longer matches created directory ({e})",
                self.path.display()
            );
            return;
        }
        if let Err(e) = clear_dir_via_fd(self.opened.file.as_fd()) {
            eprintln!(
                "WARNING: failed to clear scratch directory contents for {}: {e}",
                self.path.display()
            );
            return;
        }
        if let Err(e) = self.opened.verify_path_matches_opened(&self.path) {
            eprintln!(
                "WARNING: skipping final scratch rmdir because {} changed during cleanup ({e})",
                self.path.display()
            );
            return;
        }
        if let Some(parent_path) = self.path.parent()
            && let Err(e) = self.parent.verify_path_matches_opened(parent_path)
        {
            eprintln!(
                "WARNING: skipping final scratch rmdir because parent of {} changed ({e})",
                self.path.display()
            );
            return;
        }
        if let Err(e) = unlinkat(self.parent.file.as_fd(), self.name.as_str(), AtFlags::REMOVEDIR) {
            eprintln!(
                "WARNING: failed to remove scratch directory {} ({})",
                self.path.display(),
                std::io::Error::from(e).kind()
            );
        }
    }
}

/// Edge-matching atomic write: tmp -> write -> sync_all -> rename + dir sync_all.
fn atomic_write_synced(dir: &Path, name: &str, bytes: &[u8]) {
    let tmp = dir.join(format!(".{name}.tmp"));
    let dst = dir.join(name);
    {
        let mut f = File::create(&tmp).unwrap();
        f.write_all(bytes).unwrap();
        f.sync_all().unwrap();
    }
    fs::rename(&tmp, &dst).unwrap();
    File::open(dir).unwrap().sync_all().unwrap();
}

// ============================================================================
// Reconstructed Legacy Codec-1 Hash Page Format (plan §1.2, §6.3, plan153_formats.rs)
// ============================================================================

fn legacy_page_of(hash: u128, pages: u32) -> u32 {
    ((u128::from(hash as u64) * u128::from(pages)) >> 64) as u32
}

fn page_seed(identity: u128, page: u32) -> u64 {
    (identity as u64)
        ^ u64::from(page)
            .wrapping_add(1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

fn legacy_checked_body(data: &[u8; PAGE_SIZE], page: u32, identity: u128) -> Result<&[u8], PageError> {
    let (body, sum) = data.split_at(CHECKSUM_AT);
    let mut sb = [0u8; 8];
    sb.copy_from_slice(sum);
    if xxh3_64_with_seed(body, page_seed(identity, page)) != u64::from_le_bytes(sb) {
        return Err(PageError::Checksum(u64::from(page) + 1));
    }
    Ok(body)
}

/// Reconstructed codec-1 writer: 80% target fill, up to 65 attempts, 26-byte sorted rows
/// `(u128 hash, u16 len=8, u64 value)` per 4 KiB page, sealed with identical xxh3 checksum.
fn write_legacy_codec1_pages(
    keys: &[&[u8]],
    hash_seed: u64,
    shard: u32,
    identity: u128,
) -> (Vec<u8>, u32) {
    let val = block_value().0;
    let mut recs: Vec<(u128, u64)> = keys
        .iter()
        .map(|k| (KeyHash::of(hash_seed, k).0, val))
        .collect();
    recs.sort_unstable_by_key(|(h, _)| *h);
    assert!(
        recs.windows(2).all(|w| w[0].0 != w[1].0),
        "duplicate hash in legacy codec-1 control"
    );
    let total = recs.len() * LEGACY_ROW_BYTES;
    let target = PAGE_PAYLOAD * 4 / 5;
    let mut pages = u32::try_from(total.div_ceil(target).max(1)).unwrap();
    let mut found = None;
    for _ in 0..65 {
        let mut fill = vec![0usize; pages as usize];
        let ok = recs.iter().all(|(h, _)| {
            let p = legacy_page_of(*h, pages) as usize;
            fill[p] += LEGACY_ROW_BYTES;
            fill[p] <= PAGE_PAYLOAD
        });
        if ok {
            found = Some(pages);
            break;
        }
        pages = pages + pages / 8 + 1;
    }
    let page_count = found.expect("legacy codec-1 page fit");
    let mut by_page: Vec<Vec<(u128, u64)>> = vec![Vec::new(); page_count as usize];
    for &(h, v) in &recs {
        by_page[legacy_page_of(h, page_count) as usize].push((h, v));
    }
    let mut out = Vec::with_capacity((page_count as usize + 1) * PAGE_SIZE);
    // Header page (format = 1, kind = 1)
    let mut hdr = [0u8; PAGE_SIZE];
    hdr[0..8].copy_from_slice(&MAGIC);
    hdr[8..12].copy_from_slice(&1u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&1u32.to_le_bytes());
    hdr[16..20].copy_from_slice(&page_count.to_le_bytes());
    hdr[24..32].copy_from_slice(&(recs.len() as u64).to_le_bytes());
    hdr[32..48].copy_from_slice(&identity.to_le_bytes());
    hdr[48..56].copy_from_slice(&hash_seed.to_le_bytes());
    hdr[56..64].copy_from_slice(&u64::from(shard).to_le_bytes());
    seal_header_page(&mut hdr);
    out.extend_from_slice(&hdr);

    for (pi, bucket) in by_page.iter_mut().enumerate() {
        bucket.sort_unstable_by_key(|(h, _)| *h);
        let mut page = [0u8; PAGE_SIZE];
        let count = u16::try_from(bucket.len()).unwrap();
        page[0..2].copy_from_slice(&count.to_le_bytes());
        let mut at = 2usize;
        for &(h, v) in bucket.iter() {
            page[at..at + 16].copy_from_slice(&h.to_le_bytes());
            page[at + 16..at + 18].copy_from_slice(&(LEGACY_VALUE_BYTES as u16).to_le_bytes());
            page[at + 18..at + 26].copy_from_slice(&v.to_le_bytes());
            at += LEGACY_ROW_BYTES;
        }
        seal_record_page(&mut page, pi as u32, identity);
        out.extend_from_slice(&page);
    }
    (out, page_count)
}

/// Reconstructed codec-1 in-page search: verifies xxh3 checksum once, scans sorted 26-byte rows
/// with early exit when `rec_hash > target_hash`.
fn legacy_find_in_page(
    data: &[u8; PAGE_SIZE],
    page: u32,
    identity: u128,
    target_hash: u128,
) -> Result<Option<Value>, PageError> {
    let body = legacy_checked_body(data, page, identity)?;
    let count = u16::from_le_bytes([body[0], body[1]]) as usize;
    let mut at = 2usize;
    for _ in 0..count {
        if at + LEGACY_ROW_BYTES > body.len() {
            return Err(PageError::Malformed(u64::from(page) + 1));
        }
        let h = u128::from_le_bytes(body[at..at + 16].try_into().unwrap());
        if h == target_hash {
            let vlen = u16::from_le_bytes([body[at + 16], body[at + 17]]) as usize;
            if vlen != LEGACY_VALUE_BYTES {
                return Err(PageError::Malformed(u64::from(page) + 1));
            }
            let v = u64::from_le_bytes(body[at + 18..at + 26].try_into().unwrap());
            return Ok(Some(Value::from_stored(v)));
        }
        if h > target_hash {
            return Ok(None);
        }
        at += LEGACY_ROW_BYTES;
    }
    Ok(None)
}

/// Parse `cold.idx` directory bytes to locate `(page_no, first_separator)` for preselection.
struct DirIndex {
    table_bytes: usize,
    bytes: Vec<u8>,
}

impl DirIndex {
    fn new(bytes: Vec<u8>, pages: u32) -> Self {
        Self {
            table_bytes: pages as usize * 4,
            bytes,
        }
    }
    fn entry(&self, page: usize) -> &[u8] {
        let (table, keys) = self.bytes.split_at(self.table_bytes);
        let start = u32::from_le_bytes(table[page * 4..page * 4 + 4].try_into().unwrap()) as usize;
        let end = if (page + 1) * 4 < table.len() {
            u32::from_le_bytes(table[(page + 1) * 4..(page + 1) * 4 + 4].try_into().unwrap())
                as usize
        } else {
            keys.len()
        };
        &keys[start..end]
    }
    fn locate(&self, key: &[u8]) -> Option<(u32, &[u8])> {
        let count = self.table_bytes / 4;
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo.midpoint(hi);
            if self.entry(mid) <= key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let i = lo.checked_sub(1)?;
        Some((i as u32, self.entry(i)))
    }
}

/// Production-matching PageReader: open -> pread 1 page -> close (no persistent open fd).
struct OpenPreadCloseReader {
    paths: HashMap<String, PathBuf>,
}

impl PageReader for OpenPreadCloseReader {
    fn read_page(&self, file: &str, file_page: u64, buf: &mut [u8; PAGE_SIZE]) -> std::io::Result<()> {
        let p = self
            .paths
            .get(file)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "unknown file"))?;
        let f = File::open(p)?;
        f.read_exact_at(buf, file_page * PAGE_SIZE as u64)
    }
}

fn thread_cpu_ns() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

/// The files were fsynced at creation. Check all of them outside the timer with
/// util-linux fincore (native mincore on the gateway kernel).
fn evict_and_count_resident(paths: &[PathBuf]) -> usize {
    for path in paths {
        let file = File::open(path).unwrap();
        rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed).unwrap();
    }
    let out = Command::new("fincore")
        .args(["--raw", "--noheadings", "--output", "PAGES", "--"])
        .args(paths)
        .output()
        .expect("arm-cold-probe requires util-linux fincore on PATH");
    assert!(out.status.success(), "fincore failed: {}", String::from_utf8_lossy(&out.stderr));
    let counts: Vec<usize> = std::str::from_utf8(&out.stdout).unwrap()
        .split_whitespace().map(|n| n.parse().unwrap()).collect();
    assert_eq!(counts.len(), paths.len(), "missing residency result");
    counts.iter().sum()
}

fn shuffle_indices(n: usize, mut seed: u64) -> Vec<usize> {
    let mut v: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let j = (seed as usize) % (i + 1);
        v.swap(i, j);
    }
    v
}

// ============================================================================
// Subcommand 1: arm-cold-probe (Item 3)
// ============================================================================

#[derive(Debug, Clone)]
struct BdiSysfsRoots {
    sys_class_bdi: PathBuf,
    sys_dev_block: PathBuf,
    sys_fs_btrfs: PathBuf,
    mountinfo: PathBuf,
}

impl BdiSysfsRoots {
    fn system() -> Self {
        Self {
            sys_class_bdi: PathBuf::from("/sys/class/bdi"),
            sys_dev_block: PathBuf::from("/sys/dev/block"),
            sys_fs_btrfs: PathBuf::from("/sys/fs/btrfs"),
            mountinfo: PathBuf::from("/proc/self/mountinfo"),
        }
    }
}

fn read_read_ahead_kb(path: &Path, redacted_label: &str) -> Result<Option<u32>, String> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let trimmed = text.trim();
            trimmed
                .parse::<u32>()
                .map(Some)
                .map_err(|_| format!("invalid read_ahead_kb value in {redacted_label}"))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed to read {redacted_label} ({})", e.kind())),
    }
}

fn parse_dev_maj_min(text: &str) -> Option<(u32, u32)> {
    let (maj_s, min_s) = text.trim().split_once(':')?;
    let maj = maj_s.parse::<u32>().ok()?;
    let min = min_s.parse::<u32>().ok()?;
    Some((maj, min))
}

fn unescape_mountinfo_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b))
        {
            let val = ((bytes[i + 1] - b'0') << 6)
                | ((bytes[i + 2] - b'0') << 3)
                | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn unescape_mountinfo_path_bytes(raw: &[u8]) -> PathBuf {
    PathBuf::from(OsString::from_vec(unescape_mountinfo_bytes(raw)))
}

#[derive(Debug, Clone)]
struct MountInfoEntry {
    mount_id: u64,
    parent_id: u64,
    major: u32,
    minor: u32,
    mount_point: PathBuf,
    fstype: String,
}

fn parse_mountinfo_line(line: &[u8]) -> Option<MountInfoEntry> {
    let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
    let sep = fields.iter().position(|f| *f == b"-")?;
    if sep < 6 || fields.len() < sep + 3 {
        return None;
    }
    let mount_id = std::str::from_utf8(fields[0]).ok()?.parse::<u64>().ok()?;
    let parent_id = std::str::from_utf8(fields[1]).ok()?.parse::<u64>().ok()?;
    let (major, minor) = parse_dev_maj_min(std::str::from_utf8(fields[2]).ok()?)?;
    let mount_point = unescape_mountinfo_path_bytes(fields[4]);
    let fstype = String::from_utf8_lossy(fields[sep + 1]).into_owned();
    Some(MountInfoEntry {
        mount_id,
        parent_id,
        major,
        minor,
        mount_point,
        fstype,
    })
}

fn is_non_block_fstype(fstype: &str) -> bool {
    let ft = fstype.trim().to_ascii_lowercase();
    if ft.is_empty() || ft.starts_with("fuse") {
        return true;
    }
    matches!(
        ft.as_str(),
        "9p" | "autofs"
            | "binfmt_misc"
            | "bpf"
            | "cgroup"
            | "cgroup2"
            | "cifs"
            | "debugfs"
            | "devpts"
            | "devtmpfs"
            | "efivarfs"
            | "hugetlbfs"
            | "mqueue"
            | "nfs"
            | "nfs4"
            | "none"
            | "overlay"
            | "overlayfs"
            | "proc"
            | "pstore"
            | "ramfs"
            | "rootfs"
            | "securityfs"
            | "smb3"
            | "squashfs"
            | "sysfs"
            | "tmpfs"
            | "tracefs"
            | "virtiofs"
    )
}

fn is_safe_btrfs_fsid(fsid: &str) -> bool {
    !fsid.is_empty()
        && fsid != "."
        && fsid != ".."
        && !fsid.contains('/')
        && !fsid.contains('\\')
        && !fsid.chars().any(char::is_whitespace)
}

fn mount_parent_of(entries: &[MountInfoEntry], by_id: &HashMap<u64, usize>, idx: usize) -> Option<usize> {
    let pid = entries[idx].parent_id;
    if pid == entries[idx].mount_id {
        return None;
    }
    by_id.get(&pid).copied().filter(|&p| p != idx)
}

fn is_mount_visible_under_coverage(
    entries: &[MountInfoEntry],
    by_id: &HashMap<u64, usize>,
    covered: &[bool],
    idx: usize,
) -> bool {
    if covered[idx] {
        return false;
    }
    let mut cur = idx;
    for _ in 0..entries.len() {
        let Some(parent_idx) = mount_parent_of(entries, by_id, cur) else {
            return true;
        };
        if covered[parent_idx] && entries[cur].mount_point != entries[parent_idx].mount_point {
            return false;
        }
        cur = parent_idx;
    }
    false
}

/// Walk past any covered same-mountpoint overmount chain to find the attaching parent mount
/// of `idx` in the visible mount tree (e.g. `50 -> 40 -> 22` at `/volume1` attaches to `22`).
fn effective_visible_parent(
    entries: &[MountInfoEntry],
    by_id: &HashMap<u64, usize>,
    covered: &[bool],
    idx: usize,
) -> Option<usize> {
    let mp = &entries[idx].mount_point;
    let mut cur = idx;
    for _ in 0..entries.len() {
        let parent_idx = mount_parent_of(entries, by_id, cur)?;
        if covered[parent_idx] && entries[parent_idx].mount_point == *mp {
            cur = parent_idx;
            continue;
        }
        return Some(parent_idx);
    }
    None
}

/// Bind the opened directory file descriptor's kernel `mount_id` (from `/proc/self/fdinfo/<fd>`)
/// directly to `/proc/self/mountinfo` at the raw-byte level.
///
/// Resolves coverage via the kernel `parent_id` mount tree (matching
/// `fixtures/mountinfo-visibility.txt`, so a hidden lower-mount child listed later at the same
/// path never shadows a visible mount) while tolerating unrelated non-UTF-8 mount paths and valid
/// visible mounts whose parent lies outside a chroot.
fn find_visible_mount(
    canonical: &Path,
    opened_mount_id: u64,
    mountinfo_path: &Path,
) -> Result<MountInfoEntry, String> {
    if !canonical.is_absolute() {
        return Err("target directory path is not absolute".into());
    }
    let raw = fs::read(mountinfo_path)
        .map_err(|e| format!("failed to read mountinfo ({})", e.kind()))?;

    let mut entries = Vec::new();
    let mut by_id: HashMap<u64, usize> = HashMap::new();
    for (lineno, raw_line) in raw.split(|&b| b == b'\n').enumerate() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let entry = parse_mountinfo_line(line)
            .ok_or_else(|| format!("malformed mountinfo line {}", lineno + 1))?;
        let idx = entries.len();
        if by_id.insert(entry.mount_id, idx).is_some() {
            return Err(format!("duplicate mount_id {} in mountinfo", entry.mount_id));
        }
        entries.push(entry);
    }

    let &target_idx = by_id
        .get(&opened_mount_id)
        .ok_or_else(|| "opened directory mount_id is not present in mountinfo".to_owned())?;
    let target_entry = &entries[target_idx];
    if !canonical.starts_with(&target_entry.mount_point) {
        return Err("opened directory path does not lie under its mountinfo mount point".into());
    }

    // Walk in-table parent links from `target_idx` upward to build its ancestor set and detect cycles.
    let mut ancestors_set = BTreeSet::new();
    let mut walk = target_idx;
    loop {
        if !ancestors_set.insert(walk) {
            return Err("cycle detected in mountinfo parent chain".into());
        }
        match mount_parent_of(&entries, &by_id, walk) {
            Some(parent_idx) => walk = parent_idx,
            None => break,
        }
    }

    // 1) Mark parent-child direct overmounts (`parent_id` links at identical mount point).
    let n = entries.len();
    let mut covered = vec![false; n];
    for (idx, entry) in entries.iter().enumerate() {
        if let Some(parent_idx) = mount_parent_of(&entries, &by_id, idx)
            && entries[parent_idx].mount_point == entry.mount_point
        {
            covered[parent_idx] = true;
        }
    }

    // 2) Resolve duplicate mount points top-down by mount-point depth (preserving row order
    //    within each path) and recheck visibility against live `covered` state so a mount hidden
    //    beneath an overmounted ancestor never covers an earlier visible mount at the same path.
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| (entries[i].mount_point.components().count(), i));
    let mut seen_visible_mp: HashMap<&OsStr, usize> = HashMap::new();
    let mut visible_overmounts: Vec<usize> = Vec::new();
    for idx in order {
        if !is_mount_visible_under_coverage(&entries, &by_id, &covered, idx) {
            continue;
        }
        let mp = entries[idx].mount_point.as_os_str();
        if let Some(prev_idx) = seen_visible_mp.insert(mp, idx) {
            covered[prev_idx] = true;
            visible_overmounts.push(idx);
        }
    }
    let visible: Vec<bool> = (0..n)
        .map(|i| is_mount_visible_under_coverage(&entries, &by_id, &covered, i))
        .collect();

    if covered[target_idx] {
        return Err("opened directory mount_id is shadowed by an overmount".into());
    }
    if !visible[target_idx] {
        return Err("opened directory mount_id is hidden beneath an overmount".into());
    }

    // 3) Reject if a visible child mount (including an overmount attached via covered layers at the
    //    same path) lies along `canonical` beneath `target_idx`.
    for (idx, entry) in entries.iter().enumerate() {
        if !visible[idx] {
            continue;
        }
        if effective_visible_parent(&entries, &by_id, &covered, idx) == Some(target_idx)
            && entry.mount_point.starts_with(&target_entry.mount_point)
            && canonical.starts_with(&entry.mount_point)
        {
            return Err(
                "opened directory mount_id disagrees with visible child mount along target path"
                    .into(),
            );
        }
    }

    // 4) For external-parent chroot overmounts (whose parent lies outside this mountinfo table),
    //    reject if a later visible external-parent overmount covers a prefix of `target_idx`.
    for &ov_idx in &visible_overmounts {
        if ov_idx > target_idx
            && visible[ov_idx]
            && !ancestors_set.contains(&ov_idx)
            && mount_parent_of(&entries, &by_id, ov_idx).is_none()
            && target_entry
                .mount_point
                .starts_with(&entries[ov_idx].mount_point)
        {
            return Err("opened directory mount_id is hidden beneath an overmount".into());
        }
    }

    Ok(target_entry.clone())
}

fn read_fd_mount_id(raw_fd: std::os::fd::RawFd) -> Result<u64, String> {
    let fdinfo_path = format!("/proc/self/fdinfo/{raw_fd}");
    let text = fs::read_to_string(&fdinfo_path)
        .map_err(|e| format!("failed to read opened probe directory fdinfo ({})", e.kind()))?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("mnt_id:") {
            return rest
                .trim()
                .parse::<u64>()
                .map_err(|_| "invalid mnt_id in opened probe directory fdinfo".to_owned());
        }
    }
    Err("missing mnt_id in opened probe directory fdinfo".into())
}

/// An opened target directory descriptor whose `st_dev`, live mount path (`/proc/self/fd/<fd>`),
/// live mount ID (`/proc/self/fdinfo/<fd>` `mnt_id`), inode number, and live Btrfs FSID
/// (`BTRFS_IOC_FS_INFO`) are all resolved directly on that open kernel file descriptor (preventing
/// alias retargeting, hidden chroot submounts, or path swap TOCTOU).
struct OpenedTargetDir {
    file: File,
    path: PathBuf,
    mount_id: u64,
    major: u32,
    minor: u32,
    ino: u64,
}

impl OpenedTargetDir {
    fn open(dir: &Path) -> Result<Self, String> {
        use rustix::fs::{Mode, OFlags};

        let owned = rustix::fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("failed to open probe directory ({})", std::io::Error::from(e).kind()))?;
        let file = File::from(owned);
        let meta = file
            .metadata()
            .map_err(|e| format!("failed to fstat opened probe directory ({})", e.kind()))?;
        let dev = meta.dev();
        let major = rustix::fs::major(dev);
        let minor = rustix::fs::minor(dev);
        let ino = meta.ino();

        let fd_link = format!("/proc/self/fd/{}", file.as_raw_fd());
        let path = fs::read_link(&fd_link)
            .map_err(|e| format!("failed to resolve opened probe directory fd path ({})", e.kind()))?;
        if !path.is_absolute() || path.as_os_str().as_bytes().ends_with(b" (deleted)") {
            return Err("opened probe directory is unmounted or deleted".into());
        }
        let mount_id = read_fd_mount_id(file.as_raw_fd())?;

        Ok(Self {
            file,
            path,
            mount_id,
            major,
            minor,
            ino,
        })
    }

    fn btrfs_fsid(&self) -> Result<String, String> {
        let info = plan153_proc_cpu::btrfs_fs_info_from_fd(self.file.as_fd()).map_err(|e| {
            format!(
                "BTRFS_IOC_FS_INFO ioctl on opened probe directory failed ({})",
                e.kind()
            )
        })?;
        if !is_safe_btrfs_fsid(&info.fsid) {
            return Err("invalid BTRFS_IOC_FS_INFO fsid response".into());
        }
        Ok(info.fsid)
    }

    fn verify_path_matches_opened(&self, dir: &Path) -> Result<(), String> {
        let reopened = Self::open(dir)?;
        if reopened.major != self.major
            || reopened.minor != self.minor
            || reopened.ino != self.ino
            || reopened.mount_id != self.mount_id
            || reopened.path != self.path
        {
            return Err("probe directory identity changed after opening".into());
        }
        Ok(())
    }

    fn verify_child_on_same_fs(&self, child: &Path) -> Result<(), String> {
        let opened_child = Self::open(child)?;
        if opened_child.major != self.major
            || opened_child.minor != self.minor
            || opened_child.mount_id != self.mount_id
            || !opened_child.path.starts_with(&self.path)
        {
            return Err(
                "layout/workload directory resides on a different mount or device than the opened scratch root"
                    .into(),
            );
        }
        Ok(())
    }
}

fn query_btrfs_fsid_at_path(path: &Path) -> Result<String, String> {
    let opened = OpenedTargetDir::open(path)?;
    opened.btrfs_fsid()
}

fn resolve_read_ahead_kib_for_opened_dir(
    target: &OpenedTargetDir,
    roots: &BdiSysfsRoots,
    fd_btrfs_fsid_override: Option<Result<&str, &str>>,
    mp_btrfs_fsid_override: Option<Result<&str, &str>>,
) -> Result<u32, String> {
    let major = target.major;
    let minor = target.minor;
    // Always bind directly to the opened directory fd's kernel `mount_id` in mountinfo
    // (respecting overmounts, hidden submounts, non-UTF-8 unrelated entries, and no-root chroots).
    let mount = find_visible_mount(&target.path, target.mount_id, &roots.mountinfo)?;
    if is_non_block_fstype(&mount.fstype) {
        return Err(format!(
            "visible mount for probe path is non-block filesystem ({}:{}); place the probe on a block-backed filesystem",
            mount.major, mount.minor
        ));
    }

    if mount.fstype.eq_ignore_ascii_case("btrfs") {
        if major != 0 || mount.major != 0 {
            return Err(format!(
                "btrfs visible mount ({}:{}) disagrees with opened directory st_dev ({major}:{minor})",
                mount.major, mount.minor
            ));
        }

        // Bind FSID directly to the opened target directory fd (`BTRFS_IOC_FS_INFO`) rather than
        // resolving `mount.mount_source` aliases, so retargeted aliases can never steer BDI lookup.
        let fsid = match fd_btrfs_fsid_override {
            Some(Ok(raw)) => {
                if !is_safe_btrfs_fsid(raw) {
                    return Err("invalid btrfs fsid".into());
                }
                raw.to_owned()
            }
            Some(Err(msg)) => return Err(msg.to_owned()),
            None => target.btrfs_fsid()?,
        };

        // 1) Linux >= 5.9 exposes `/sys/fs/btrfs/<fsid>/bdi/read_ahead_kb` bound to that exact FSID.
        let fsid_ra = read_read_ahead_kb(
            &roots.sys_fs_btrfs.join(&fsid).join("bdi").join("read_ahead_kb"),
            "/sys/fs/btrfs/<fsid>/bdi/read_ahead_kb",
        )?;

        // 2) Kernel `dev_t`-bound BDI for the opened fd's own `0:<minor>`.
        let fd_dev_label = format!("/sys/class/bdi/0:{minor}/read_ahead_kb");
        let fd_dev_ra = read_read_ahead_kb(
            &roots.sys_class_bdi.join(format!("0:{minor}")).join("read_ahead_kb"),
            &fd_dev_label,
        )?;

        if let (Some(a), Some(b)) = (fsid_ra, fd_dev_ra) {
            if a != b {
                return Err(format!(
                    "conflicting read_ahead_kb between fd-bound /sys/fs/btrfs/<fsid>/bdi ({a}) and /sys/class/bdi/0:{minor} ({b})"
                ));
            }
            return Ok(a);
        }
        if let Some(v) = fsid_ra {
            return Ok(v);
        }
        if let Some(v) = fd_dev_ra {
            return Ok(v);
        }

        // 3) For nested Btrfs subvolumes on older kernels (< 5.9) without `/sys/fs/btrfs/<fsid>/bdi`
        //    or per-subvolume `0:<minor>`, only consult `0:<mount.minor>` after verifying the
        //    visible mount point itself belongs to the exact same Btrfs FSID.
        if mount.minor != minor {
            let mp_fsid = match mp_btrfs_fsid_override {
                Some(Ok(raw)) => raw.to_owned(),
                Some(Err(msg)) => return Err(msg.to_owned()),
                None => query_btrfs_fsid_at_path(&mount.mount_point)?,
            };
            if mp_fsid != fsid {
                return Err(
                    "visible btrfs mount point FSID disagrees with opened target directory FSID"
                        .into(),
                );
            }
            let mount_dev_label = format!("/sys/class/bdi/0:{}/read_ahead_kb", mount.minor);
            if let Some(v) = read_read_ahead_kb(
                &roots
                    .sys_class_bdi
                    .join(format!("0:{}", mount.minor))
                    .join("read_ahead_kb"),
                &mount_dev_label,
            )? {
                return Ok(v);
            }
        }

        // Never fall back to scanning unbound `/sys/class/bdi/btrfs-*` entries: even a lone
        // `btrfs-*` entry lacks any kernel binding proving it corresponds to the opened mount.
        return Err(format!(
            "no kernel-bound BDI read_ahead_kb found for visible btrfs mount (st_dev=0:{minor}, mount_dev=0:{}); unbound /sys/class/bdi/btrfs-* entries cannot prove correspondence",
            mount.minor
        ));
    }

    if major == 0 {
        return Err(format!(
            "probe path has anonymous st_dev (0:{minor}) on unsupported filesystem; place the probe on a block-backed filesystem"
        ));
    }
    if mount.major != major || mount.minor != minor {
        return Err(format!(
            "visible mount dev ({}:{}) does not match opened directory st_dev ({major}:{minor})",
            mount.major, mount.minor
        ));
    }

    let dev_key = format!("{major}:{minor}");
    let class_label = format!("/sys/class/bdi/{dev_key}/read_ahead_kb");
    if let Some(v) =
        read_read_ahead_kb(&roots.sys_class_bdi.join(&dev_key).join("read_ahead_kb"), &class_label)?
    {
        return Ok(v);
    }

    let dev_entry = roots.sys_dev_block.join(&dev_key);
    let dev_bdi_label = format!("/sys/dev/block/{dev_key}/bdi/read_ahead_kb");
    if let Some(v) = read_read_ahead_kb(&dev_entry.join("bdi").join("read_ahead_kb"), &dev_bdi_label)?
    {
        return Ok(v);
    }

    // Partitioned block devices (e.g. nvme0n1p1 -> 259:1) do not register their own BDI; Linux
    // exposes `read_ahead_kb` on the parent whole-disk sysfs directory. Only climb one directory
    // when the sysfs `partition` attribute proves this entry is a real partition.
    if let Ok(canonical_dev) = fs::canonicalize(&dev_entry)
        && canonical_dev.join("partition").is_file()
        && let Some(parent_disk) = canonical_dev.parent()
        && parent_disk != canonical_dev
        && !parent_disk.join("partition").is_file()
    {
        if let Some(v) = read_read_ahead_kb(
            &parent_disk.join("bdi").join("read_ahead_kb"),
            "/sys/dev/block/<parent>/bdi/read_ahead_kb",
        )? {
            return Ok(v);
        }
        if let Ok(parent_dev_txt) = fs::read_to_string(parent_disk.join("dev"))
            && let Some((pmaj, pmin)) = parse_dev_maj_min(&parent_dev_txt)
            && pmaj > 0
        {
            let parent_key = format!("{pmaj}:{pmin}");
            let parent_label = format!("/sys/class/bdi/{parent_key}/read_ahead_kb");
            if let Some(v) = read_read_ahead_kb(
                &roots.sys_class_bdi.join(&parent_key).join("read_ahead_kb"),
                &parent_label,
            )? {
                return Ok(v);
            }
        }
    }

    Err(format!(
        "no BDI read_ahead_kb found for visible block mount {dev_key} (checked direct BDI and partition parent BDI); place the probe on a block-backed filesystem"
    ))
}

fn resolve_read_ahead_kib_opened(target: &OpenedTargetDir) -> Result<u32, String> {
    resolve_read_ahead_kib_for_opened_dir(target, &BdiSysfsRoots::system(), None, None)
}

fn arm_cold_probe_cmd(args: &[String]) {
    let scale1_path = Path::new(&args[0]);
    let old_path = Path::new(&args[1]);
    let work_dir = Path::new(&args[2]);
    let mut inpage_rounds = 15usize;
    let mut cold_rounds = 5usize;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--inpage-rounds" => {
                inpage_rounds = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--cold-rounds" => {
                cold_rounds = args[i + 1].parse().unwrap();
                i += 2;
            }
            other => panic!("unknown flag {other}"),
        }
    }
    assert!(inpage_rounds > 0 && cold_rounds > 0);
    assert_eq!(rustix::param::page_size(), PAGE_SIZE, "probe requires a 4 KiB kernel page");
    let run_dir = RunScratchDir::new_in(work_dir, "arm-cold-probe");
    let opened_run_dir = OpenedTargetDir::open(run_dir.path())
        .unwrap_or_else(|e| panic!("failed to open probe directory: {e}"));
    let readahead_kib: u32 = resolve_read_ahead_kib_opened(&opened_run_dir)
        .unwrap_or_else(|e| panic!("failed to resolve BDI read_ahead_kb: {e}"));
    opened_run_dir
        .verify_path_matches_opened(run_dir.path())
        .unwrap_or_else(|e| panic!("probe directory verification failed: {e}"));
    let gap = (readahead_kib / (PAGE_SIZE as u32 / 1024) + 1).max(8);
    let meta_before = machine_meta();

    let scale1_keys = read_keys(scale1_path);
    let old_keys = read_keys(old_path);

    // First validate legacy codec-1 page count against pages.md on low64 % 17 (must be 9,532).
    let legacy_17_mod_pages: u64 = {
        let mut parts: Vec<Vec<&[u8]>> = vec![Vec::new(); 17];
        for k in &scale1_keys {
            let idx = (KeyHash::of(SEED, k).low64() % 17) as usize;
            parts[idx].push(k.as_slice());
        }
        parts
            .iter()
            .enumerate()
            .map(|(si, part)| {
                let (_, pc) = write_legacy_codec1_pages(part, SEED, si as u32, 0x153 + si as u128);
                u64::from(pc)
            })
            .sum()
    };
    assert_eq!(
        legacy_17_mod_pages, 9532,
        "legacy 17-shard control must match pages.md (9532 record pages)"
    );

    let mut layout_results = Vec::new();
    let mut layout_dirs: Vec<PathBuf> = Vec::new();
    for (label, all_keys, use_sharded, expected_legacy_pages) in [
        ("scale1_1shard", &scale1_keys, false, Some(9770u64)),
        ("scale1_16shard_dir", &scale1_keys, true, None),
        ("old_1shard", &old_keys, false, Some(2528u64)),
    ] {
        let layout_dir = run_dir.path().join(label);
        fs::create_dir_all(&layout_dir).unwrap();
        opened_run_dir
            .verify_child_on_same_fs(&layout_dir)
            .unwrap_or_else(|e| panic!("layout directory {label} binding failed before writes: {e}"));
        layout_dirs.push(layout_dir.clone());

        // Build query sample identical to plan153_formats.rs (every 97th key + 3 near misses).
        let key_set: BTreeSet<&[u8]> = all_keys.iter().map(Vec::as_slice).collect();
        let mut hits: Vec<Vec<u8>> = Vec::new();
        let mut misses: Vec<Vec<u8>> = Vec::new();
        for k in all_keys.iter().step_by(97) {
            hits.push(k.clone());
            let mut glued = k.clone();
            let last = glued.iter().rposition(|b| *b == b'.').map_or(0, |i| i + 1);
            glued.splice(last..last, b"not".iter().copied());
            let mut child = k.clone();
            child.extend_from_slice(b".zz");
            let mut shorter = k.clone();
            shorter.pop();
            for m in [glued, child, shorter] {
                if !key_set.contains(m.as_slice()) {
                    misses.push(m);
                }
            }
        }

        // Partition keys using production ShardDir.
        let dir = if use_sharded {
            let mut hist = Histogram::default();
            for k in all_keys {
                hist.add(KeyHash::of(SEED, k));
            }
            // Plan with max_shard_keys = 80_000 -> 16 balanced shards (depth 4) on 1.09M keys.
            plan_shards(&ShardDir::single(0), &hist, 80_000, 1).unwrap().dir
        } else {
            ShardDir::single(0)
        };

        let mut shard_keys: BTreeMap<u32, Vec<&[u8]>> = BTreeMap::new();
        for e in dir.entries() {
            shard_keys.insert(e.shard, Vec::new());
        }
        for k in all_keys {
            let s = dir_shard_of(&dir, SEED, k);
            shard_keys.get_mut(&s).unwrap().push(k.as_slice());
        }

        // Build both codec-2 (production ColdBaseWriter) and reconstructed codec-1 per shard.
        struct ShardBuilt {
            identity: u128,
            c2_pages_bytes: Vec<u8>,
            c2_pages_path: PathBuf,
            cold: ColdShard,
            c2_dir: Directory,
            c2_dir_index: DirIndex,
            c2_bf8: picket_bundle::filter::KeyFilter,
            c1_pages_bytes: Vec<u8>,
            c1_pages_path: PathBuf,
            c1_page_count: u32,
        }

        let mut shards: BTreeMap<u32, ShardBuilt> = BTreeMap::new();
        let mut c2_total_pages = 0u64;
        let mut c1_total_pages = 0u64;
        let mut c2_total_bytes = 0u64;
        let mut c1_total_bytes = 0u64;
        let mut c2_dir_bytes = 0u64;
        let mut c2_bf8_bytes = 0u64;
        let mut reader_paths = HashMap::new();

        for (&shard_id, ks) in &shard_keys {
            let mut w = ColdBaseWriter::new("bench", shard_id, SEED);
            for &k in ks {
                w.insert(k, block_value()).unwrap();
            }
            let base = w.finish().unwrap();
            let c2_pages = base.file(COLD_PAGES).unwrap().bytes.clone();
            let c2_idx = base.file(COLD_IDX).unwrap().bytes.clone();
            let c2_bf8_blob = base.file(COLD_BF8).unwrap().bytes.clone();
            let hdr = PageFileHeader::parse(&c2_pages[..PAGE_SIZE]).unwrap();
            let c2_dir = Directory::parse(c2_idx.as_slice(), hdr.page_count, PageFileKind::ColdShard).unwrap();
            let c2_dir_index = DirIndex::new(c2_idx.clone(), hdr.page_count);
            let c2_bf8 = picket_bundle::filter::KeyFilter::from_bytes(&c2_bf8_blob).unwrap();

            let (c1_pages, c1_page_count) =
                write_legacy_codec1_pages(ks, SEED, shard_id, hdr.identity);

            let c2_path = layout_dir.join(format!("s{shard_id}_c2.pages"));
            let c1_path = layout_dir.join(format!("s{shard_id}_c1.pages"));
            atomic_write_synced(&layout_dir, &format!("s{shard_id}_c2.pages"), &c2_pages);
            atomic_write_synced(&layout_dir, &format!("s{shard_id}_c1.pages"), &c1_pages);

            let cold = ColdShard::load("bench", base.id().into(), SEED, 0, ColdBaseBlobs {
                base_id: base.id(), manifest: &base.manifest.bytes, bf8: &c2_bf8_blob,
                index: c2_idx.clone(),
            }, &c2_pages[..PAGE_SIZE]).unwrap();
            reader_paths.insert(cold.pages_file().to_owned(), c2_path.clone());

            c2_total_pages += u64::from(hdr.page_count);
            c1_total_pages += u64::from(c1_page_count);
            c2_total_bytes += c2_pages.len() as u64;
            c1_total_bytes += c1_pages.len() as u64;
            c2_dir_bytes += c2_idx.len() as u64;
            c2_bf8_bytes += c2_bf8_blob.len() as u64;

            shards.insert(
                shard_id,
                ShardBuilt {
                    identity: hdr.identity,
                    c2_pages_bytes: c2_pages,
                    c2_pages_path: c2_path,
                    cold,
                    c2_dir,
                    c2_dir_index,
                    c2_bf8,
                    c1_pages_bytes: c1_pages,
                    c1_pages_path: c1_path,
                    c1_page_count,
                },
            );
        }

        if let Some(exp) = expected_legacy_pages {
            assert_eq!(
                c1_total_pages, exp,
                "{label}: reconstructed codec-1 record pages mismatch"
            );
        }

        // Check bf8 filter selectivity (no-read misses) and verify 100% lookup parity across both codecs!
        let mut miss_filtered_by_bf8 = 0usize;
        let mut miss_bf8_fp = 0usize;
        for q in &hits {
            let s = dir_shard_of(&dir, SEED, q);
            let sb = &shards[&s];
            let kh = KeyHash::of(SEED, q);
            assert!(sb.c2_bf8.contains(kh.low64()), "bf8 false negative on hit!");
            let (p2, sep) = sb.c2_dir_index.locate(q).unwrap();
            let off2 = (p2 as usize + 1) * PAGE_SIZE;
            let buf2: &[u8; PAGE_SIZE] = sb.c2_pages_bytes[off2..off2 + PAGE_SIZE].try_into().unwrap();
            let r2 = front_find(buf2, p2, sb.identity, sep, q).unwrap();
            let p1 = legacy_page_of(kh.0, sb.c1_page_count);
            let off1 = (p1 as usize + 1) * PAGE_SIZE;
            let buf1: &[u8; PAGE_SIZE] = sb.c1_pages_bytes[off1..off1 + PAGE_SIZE].try_into().unwrap();
            let r1 = legacy_find_in_page(buf1, p1, sb.identity, kh.0).unwrap();
            assert_eq!(r2, Some(block_value()), "c2 hit mismatch");
            assert_eq!(r1, Some(block_value()), "c1 hit mismatch");
        }
        for q in &misses {
            let s = dir_shard_of(&dir, SEED, q);
            let sb = &shards[&s];
            let kh = KeyHash::of(SEED, q);
            if sb.c2_bf8.contains(kh.low64()) {
                miss_bf8_fp += 1;
            } else {
                miss_filtered_by_bf8 += 1;
            }
            let (p2, sep) = sb.c2_dir_index.locate(q).unwrap();
            let off2 = (p2 as usize + 1) * PAGE_SIZE;
            let buf2: &[u8; PAGE_SIZE] = sb.c2_pages_bytes[off2..off2 + PAGE_SIZE].try_into().unwrap();
            let r2 = front_find(buf2, p2, sb.identity, sep, q).unwrap();
            let p1 = legacy_page_of(kh.0, sb.c1_page_count);
            let off1 = (p1 as usize + 1) * PAGE_SIZE;
            let buf1: &[u8; PAGE_SIZE] = sb.c1_pages_bytes[off1..off1 + PAGE_SIZE].try_into().unwrap();
            let r1 = legacy_find_in_page(buf1, p1, sb.identity, kh.0).unwrap();
            assert_eq!(r2, None, "c2 false positive on miss");
            assert_eq!(r1, None, "c1 false positive on miss");
        }

        // ---- PART A: In-page CPU decode only (preselected 4 KiB page buffers in RAM) ----
        struct Preselected<'a> {
            q_idx: usize,
            hash: u128,
            identity: u128,
            c2_page: u32,
            c2_sep: &'a [u8],
            c2_buf: &'a [u8; PAGE_SIZE],
            c1_page: u32,
            c1_buf: &'a [u8; PAGE_SIZE],
        }

        let build_pre = |qs: &[Vec<u8>]| {
            qs.iter()
                .enumerate()
                .map(|(q_idx, q)| {
                    let s = dir_shard_of(&dir, SEED, q);
                    let sb = &shards[&s];
                    let kh = KeyHash::of(SEED, q);
                    let (p2, sep) = sb.c2_dir_index.locate(q).unwrap();
                    let off2 = (p2 as usize + 1) * PAGE_SIZE;
                    let c2_buf: &[u8; PAGE_SIZE] =
                        sb.c2_pages_bytes[off2..off2 + PAGE_SIZE].try_into().unwrap();
                    let p1 = legacy_page_of(kh.0, sb.c1_page_count);
                    let off1 = (p1 as usize + 1) * PAGE_SIZE;
                    let c1_buf: &[u8; PAGE_SIZE] =
                        sb.c1_pages_bytes[off1..off1 + PAGE_SIZE].try_into().unwrap();
                    Preselected {
                        q_idx,
                        hash: kh.0,
                        identity: sb.identity,
                        c2_page: p2,
                        c2_sep: sep,
                        c2_buf,
                        c1_page: p1,
                        c1_buf,
                    }
                })
                .collect::<Vec<_>>()
        };

        let pre_hits = build_pre(&hits);
        let pre_misses = build_pre(&misses);
        let hit_order = shuffle_indices(pre_hits.len(), 0x1111);
        let miss_order = shuffle_indices(pre_misses.len(), 0x2222);

        let mut warm = json!({"rounds": inpage_rounds});
        for (kind, qs, probes, order) in [
            ("hit", &hits, &pre_hits, &hit_order),
            ("miss", &misses, &pre_misses, &miss_order),
        ] {
            let mut wall = [Vec::new(), Vec::new()];
            let mut cpu = [Vec::new(), Vec::new()];
            // Discard one warmup round; alternate codec order thereafter.
            for r in 0..=inpage_rounds {
                for codec in [r % 2, 1 - r % 2] {
                    let c0 = thread_cpu_ns();
                    let t0 = Instant::now();
                    let mut found = 0;
                    for &idx in order {
                        let p = &probes[idx];
                        let value = if codec == 1 {
                            front_find(p.c2_buf, p.c2_page, p.identity, p.c2_sep, &qs[p.q_idx]).unwrap()
                        } else {
                            legacy_find_in_page(p.c1_buf, p.c1_page, p.identity, p.hash).unwrap()
                        };
                        found += usize::from(std::hint::black_box(value).is_some());
                    }
                    let dt = t0.elapsed();
                    let dc = thread_cpu_ns() - c0;
                    assert_eq!(found, if kind == "hit" { order.len() } else { 0 });
                    if r > 0 {
                        wall[codec].push(dt.as_nanos() as f64 / order.len() as f64);
                        cpu[codec].push(dc as f64 / order.len() as f64);
                    }
                }
            }
            for (codec, prefix) in ["codec1", "codec2"].into_iter().enumerate() {
                warm[format!("{prefix}_{kind}_ns_per_probe")] = median_range(&wall[codec]);
                warm[format!("{prefix}_{kind}_cpu_ns_per_probe")] = median_range(&cpu[codec]);
            }
        }

        // Choose distinct file pages farther apart than the backing device's readahead.
        let select_distinct_pages = |qs: &[Vec<u8>], max_n: usize, seed: u64| -> Vec<(usize, u32, u32, u32)> {
            let mut seen_c2: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
            let mut seen_c1: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
            let mut out = Vec::new();
            for idx in shuffle_indices(qs.len(), seed) {
                let q = &qs[idx];
                let s = dir_shard_of(&dir, SEED, q);
                let sb = &shards[&s];
                let (p2, _) = sb.c2_dir_index.locate(q).unwrap();
                let p1 = legacy_page_of(KeyHash::of(SEED, q).0, sb.c1_page_count);
                // Avoid pages 0..=3 (file pages 1..=4) to avoid Linux initial-file readahead.
                if p2 < 4 || p1 < 4 {
                    continue;
                }
                let too_close_c2 = seen_c2
                    .get(&s)
                    .is_some_and(|ps| ps.iter().any(|&p| p.abs_diff(p2) < gap));
                if too_close_c2 {
                    continue;
                }
                let too_close_c1 = seen_c1
                    .get(&s)
                    .is_some_and(|ps| ps.iter().any(|&p| p.abs_diff(p1) < gap));
                if too_close_c1 {
                    continue;
                }
                seen_c2.entry(s).or_default().push(p2);
                seen_c1.entry(s).or_default().push(p1);
                out.push((idx, s, p2, p1));
                if out.len() >= max_n {
                    break;
                }
            }
            out
        };

        let cold_hit_plan = select_distinct_pages(&hits, 250, 0x3333);
        let cold_miss_plan = select_distinct_pages(&misses, 250, 0x4444);

        let reader = OpenPreadCloseReader {
            paths: reader_paths.clone(),
        };
        let c2_file_paths: Vec<PathBuf> = shards.values().map(|s| s.c2_pages_path.clone()).collect();
        let c1_file_paths: Vec<PathBuf> = shards.values().map(|s| s.c1_pages_path.clone()).collect();

        let mut cold_results = Vec::new();
        for full in [false, true] {
            let mut stats = json!({
                "rounds": cold_rounds, "hits_per_round": cold_hit_plan.len(),
                "misses_per_round": cold_miss_plan.len(),
            });
            for (kind, qs, plan) in [("hit", &hits, &cold_hit_plan), ("miss", &misses, &cold_miss_plan)] {
                assert!(!plan.is_empty());
                let mut cpu = [Vec::new(), Vec::new()];
                let mut wall = [Vec::new(), Vec::new()];
                let mut rejected = [0, 0];
                for r in 0..cold_rounds {
                    let order = shuffle_indices(plan.len(), 0x5555 + r as u64 * 17 + u64::from(kind == "hit"));
                    for codec in [r % 2, 1 - r % 2] {
                        let paths = if codec == 1 { &c2_file_paths } else { &c1_file_paths };
                        let mut retries = 0;
                        while evict_and_count_resident(paths) != 0 {
                            rejected[codec] += 1;
                            retries += 1;
                            assert!(retries < 10, "could not establish a cold round");
                        }
                        let c0 = thread_cpu_ns();
                        let t0 = Instant::now();
                        let mut found = 0;
                        for &oi in &order {
                            let (idx, selected_shard, _, _) = plan[oi];
                            let q = &qs[idx];
                            let hash = KeyHash::of(SEED, q);
                            let shard = if full { dir.shard_of(hash) } else { selected_shard };
                            let sb = &shards[&shard];
                            let res = if codec == 1 && full {
                                match sb.cold.probe(q, hash, &reader) {
                                    ColdProbe::Hit(v) => Some(v),
                                    ColdProbe::Miss => None,
                                    ColdProbe::Failed(e) => panic!("cold lookup failed: {e:?}"),
                                }
                            } else if codec == 1 {
                                sb.c2_dir.lookup(&reader, sb.cold.pages_file(), sb.identity, q).unwrap()
                            } else if full && !sb.cold.may_contain(q, hash) {
                                None
                            } else {
                                let page = legacy_page_of(hash.0, sb.c1_page_count);
                                let mut buf = [0u8; PAGE_SIZE];
                                File::open(&sb.c1_pages_path).unwrap()
                                    .read_exact_at(&mut buf, (u64::from(page) + 1) * PAGE_SIZE as u64).unwrap();
                                legacy_find_in_page(&buf, page, sb.identity, hash.0).unwrap()
                            };
                            found += usize::from(std::hint::black_box(res).is_some());
                        }
                        let dt = t0.elapsed();
                        let dc = thread_cpu_ns() - c0;
                        assert_eq!(found, if kind == "hit" { order.len() } else { 0 });
                        wall[codec].push(dt.as_secs_f64() * 1e6 / order.len() as f64);
                        cpu[codec].push(dc as f64 / 1000.0 / order.len() as f64);
                    }
                }
                for (codec, prefix) in ["codec1", "codec2"].into_iter().enumerate() {
                    stats[format!("{prefix}_{kind}_cpu_us_per_probe_by_round")] = median_range(&cpu[codec]);
                    stats[format!("{prefix}_{kind}_wall_us_per_probe_by_round")] = median_range(&wall[codec]);
                    stats[format!("{prefix}_{kind}_rejected_rounds")] = json!(rejected[codec]);
                }
            }
            cold_results.push(stats);
        }

        layout_results.push(json!({
            "layout": label,
            "keys": all_keys.len(),
            "shards": shards.len(),
            "codec2_record_pages": c2_total_pages,
            "codec1_record_pages": c1_total_pages,
            "codec2_pages_bytes": c2_total_bytes,
            "codec1_pages_bytes": c1_total_bytes,
            "codec2_dir_bytes": c2_dir_bytes,
            "codec2_bf8_bytes": c2_bf8_bytes,
            "hit_queries_inpage": pre_hits.len(),
            "miss_queries_inpage": pre_misses.len(),
            "miss_filtered_by_bf8_no_disk_read": miss_filtered_by_bf8,
            "miss_bf8_false_positives": miss_bf8_fp,
            "bf8_fp_rate": miss_bf8_fp as f64 / misses.len() as f64,
            "inpage_decode": warm,
            "os_cold_probe": cold_results[0],
            "end_to_end": cold_results[1],
        }));
    }

    // Re-check scratch root and every layout directory identity after all layout reads complete
    // and before reporting results so any mount swap that remains in place at completion fails closed.
    opened_run_dir
        .verify_path_matches_opened(run_dir.path())
        .unwrap_or_else(|e| panic!("probe directory verification failed after reads: {e}"));
    for ldir in &layout_dirs {
        opened_run_dir
            .verify_child_on_same_fs(ldir)
            .unwrap_or_else(|e| panic!("layout directory verification failed after reads: {e}"));
    }

    let meta_after = machine_meta();
    let out = json!({
        "measurement": "arm_cold_probe",
        "cpu_clock": "CLOCK_THREAD_CPUTIME_ID",
        "read_ahead_kib": readahead_kib,
        "min_page_spacing": gap,
        "legacy_17shard_mod_validation_pages": legacy_17_mod_pages,
        "machine_before": meta_before,
        "machine_after": meta_after,
        "layouts": layout_results,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

// ============================================================================
// Subcommand 2: compaction-ssd (Item 2)
// ============================================================================

fn parse_adblock_domains(bytes: &[u8]) -> BTreeSet<Vec<u8>> {
    let mut out = BTreeSet::new();
    for line in bytes.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(rest) = line.strip_prefix(b"||").and_then(|s| s.strip_suffix(b"^")) {
            let trimmed = rest.strip_suffix(b".").unwrap_or(rest);
            if trimmed.is_empty() || trimmed.len() > 253 {
                continue;
            }
            let lower: Vec<u8> = trimmed.iter().map(u8::to_ascii_lowercase).collect();
            let ok = lower.split(|b| *b == b'.').all(|lab| {
                !lab.is_empty()
                    && lab.len() <= 63
                    && lab
                        .iter()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
            });
            if !ok {
                continue;
            }
            let mut rev = Vec::with_capacity(lower.len());
            for (idx, lab) in lower.split(|b| *b == b'.').rev().enumerate() {
                if idx > 0 {
                    rev.push(b'.');
                }
                rev.extend_from_slice(lab);
            }
            out.insert(rev);
        }
    }
    out
}

fn parse_iso_days(iso: &str) -> i64 {
    // Minimal YYYY-MM-DDTHH:MM:SSZ -> epoch seconds (for 30-day age backstop comparison).
    let y: i64 = iso[0..4].parse().unwrap();
    let m: i64 = iso[5..7].parse().unwrap();
    let d: i64 = iso[8..10].parse().unwrap();
    let hh: i64 = iso[11..13].parse().unwrap();
    let mm: i64 = iso[14..16].parse().unwrap();
    let ss: i64 = iso[17..19].parse().unwrap();
    // Howard Hinnant civil-from-days formula
    let y2 = y - i64::from(m <= 2);
    let era = y2.div_euclid(400);
    let yoe = y2.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + hh * 3600 + mm * 60 + ss
}

#[derive(Clone, Default)]
struct SimShard {
    overlay_entries: u64,
    overlay_key_bytes: u64,
    touched_keys: std::collections::HashSet<Vec<u8>>,
    deltas: u64,
    created_at_s: i64,
}

impl SimShard {
    fn overlay_bytes(&self, exact: bool) -> u64 {
        let entries = usize::try_from(self.overlay_entries).unwrap_or(usize::MAX);
        let kb = if exact {
            usize::try_from(self.overlay_key_bytes).unwrap_or(usize::MAX)
        } else {
            0
        };
        table_bytes(entries, kb) as u64
    }
}

fn compaction_ssd_cmd(args: &[String]) {
    let history_json = Path::new(&args[0]);
    let feeds_dir = Path::new(&args[1]);
    let ssd_dir = Path::new(&args[2]);
    let mut block_dev: Option<String> = None;
    let mut write_ssd = true;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--block-dev" => {
                block_dev = Some(args[i + 1].clone());
                i += 2;
            }
            "--write-ssd" => {
                write_ssd = args[i + 1] != "0";
                i += 2;
            }
            other => panic!("unknown flag {other}"),
        }
    }
    // Verify legacy control formula matches plan §2 (4,100 entries -> 123,024 B).
    assert_eq!(table_bytes(4100, 0), 123_024);

    let swap_used_kib = || -> u64 {
        let s = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let get = |k: &str| {
            s.lines()
                .find(|l| l.starts_with(k))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
        };
        get("SwapTotal:").saturating_sub(get("SwapFree:"))
    };
    let vmstat_swap = || -> (u64, u64) {
        let s = fs::read_to_string("/proc/vmstat").unwrap_or_default();
        let get = |k: &str| {
            s.lines()
                .find_map(|l| l.strip_prefix(k))
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };
        (get("pswpin "), get("pswpout "))
    };
    let swap_before_kib = swap_used_kib();
    let (pswpin_before, pswpout_before) = vmstat_swap();

    let manifest: Json = serde_json::from_slice(&fs::read(history_json).unwrap()).unwrap();
    let commits = manifest["commits"].as_array().unwrap();

    let seed = bundle_hash_seed("b");
    let is_cold = |k: &[u8]| KeyHash::of(153, k).low64() % 2 == 1;
    let max_hot = 16_384u64;
    let max_cold = 65_536u64;

    // Stream revisions one pair at a time (<= 40 MiB RAM — zero swap on 2.8 GiB UniFi gateway!).
    // Store only compact per-rev metadata + histograms (~1 MiB) and per-step diffs (~5 MiB).
    struct RevMeta {
        sha: String,
        file: PathBuf,
        ts_s: i64,
        hot_hist: Histogram,
        cold_hist: Histogram,
    }
    struct StepDiff {
        hot_added: Vec<Vec<u8>>,
        hot_removed: Vec<Vec<u8>>,
        cold_added: Vec<Vec<u8>>,
        cold_removed: Vec<Vec<u8>>,
    }

    let mut metas: Vec<RevMeta> = Vec::with_capacity(commits.len());
    let mut diffs: Vec<StepDiff> = Vec::with_capacity(commits.len().saturating_sub(1));
    let mut prev_keys: Option<BTreeSet<Vec<u8>>> = None;
    let mut total_hot_ops = 0u64;
    let mut total_cold_ops = 0u64;
    let mut total_cold_key_bytes = 0u64;

    for c in commits {
        let file = feeds_dir.join("hagezi_nov").join(c["file"].as_str().unwrap());
        let date = c["date"].as_str().unwrap();
        let sha = c["sha"].as_str().unwrap().to_owned();
        let bytes = fs::read(&file).unwrap();
        let cur = parse_adblock_domains(&bytes);
        drop(bytes);

        let mut hot_hist = Histogram::default();
        let mut cold_hist = Histogram::default();
        for k in &cur {
            let kh = KeyHash::of(seed, k);
            if is_cold(k) {
                cold_hist.add(kh);
            } else {
                hot_hist.add(kh);
            }
        }
        if let Some(prev) = &prev_keys {
            let mut hot_added = Vec::new();
            let mut hot_removed = Vec::new();
            let mut cold_added = Vec::new();
            let mut cold_removed = Vec::new();
            for k in cur.difference(prev) {
                if is_cold(k) {
                    total_cold_ops += 1;
                    total_cold_key_bytes += k.len() as u64;
                    cold_added.push(k.clone());
                } else {
                    total_hot_ops += 1;
                    hot_added.push(k.clone());
                }
            }
            for k in prev.difference(&cur) {
                if is_cold(k) {
                    total_cold_ops += 1;
                    total_cold_key_bytes += k.len() as u64;
                    cold_removed.push(k.clone());
                } else {
                    total_hot_ops += 1;
                    hot_removed.push(k.clone());
                }
            }
            diffs.push(StepDiff {
                hot_added,
                hot_removed,
                cold_added,
                cold_removed,
            });
        }
        metas.push(RevMeta {
            sha,
            file,
            ts_s: parse_iso_days(date),
            hot_hist,
            cold_hist,
        });
        prev_keys = Some(cur);
    }
    drop(prev_keys);

    struct SimOut {
        summary: Json,
        cold_rebuilds: Vec<(usize, u32, ShardDir)>,
        cold_delta_events: Vec<(usize, u32, ShardDir)>,
    }

    // Core compaction replay (assemble.rs): replays splits, merges, age (30d), chain (1000),
    // MAX_OPS, MAX_OVERLAY_ENTRIES, and overlay_budget_mib compaction (largest overlay first).
    let simulate = |exact: bool, budget_mib: f64, bundle_copies: u64| -> SimOut {
        let budget_bytes = (budget_mib * (1u64 << 20) as f64) as u64;
        let mut hot_dir = ShardDir::single(0);
        let mut cold_dir = ShardDir::single(0);
        let mut next_hot = 1u32;
        let mut next_cold = 1u32;
        let mut hot_rows: BTreeMap<u32, SimShard> = BTreeMap::new();
        let mut cold_rows: BTreeMap<u32, SimShard> = BTreeMap::new();

        let mut split_merge_hot = 0u64;
        let mut split_merge_cold = 0u64;
        let mut age_rebuilds = 0u64;
        let mut chain_rebuilds = 0u64;
        let mut cap_rebuilds = 0u64;
        let mut budget_rebuilds_hot = 0u64;
        let mut budget_rebuilds_cold = 0u64;
        let mut budget_events = 0u64;
        let mut total_hot_deltas = 0u64;
        let mut total_cold_deltas = 0u64;
        let mut peak_overlay_bytes = 0u64;
        let mut cold_rebuilt_shard_steps: Vec<(usize, u32)> = Vec::new();
        let mut cold_rebuilds_full: Vec<(usize, u32, ShardDir)> = Vec::new();
        let mut cold_delta_events: Vec<(usize, u32, ShardDir)> = Vec::new();
        let mut cold_delta_ops_written = 0u64;

        let t0 = metas[0].ts_s;
        let hp = plan_shards(&hot_dir, &metas[0].hot_hist, max_hot, next_hot).unwrap();
        hot_dir = hp.dir;
        next_hot = hot_dir.max_shard() + 1;
        for e in hot_dir.entries() {
            hot_rows.insert(
                e.shard,
                SimShard {
                    created_at_s: t0,
                    ..Default::default()
                },
            );
        }
        let cp = plan_shards(&cold_dir, &metas[0].cold_hist, max_cold, next_cold).unwrap();
        cold_dir = cp.dir;
        next_cold = cold_dir.max_shard() + 1;
        for e in cold_dir.entries() {
            cold_rows.insert(
                e.shard,
                SimShard {
                    created_at_s: t0,
                    ..Default::default()
                },
            );
        }

        for step in 1..metas.len() {
            let now = metas[step].ts_s;
            let old_cutoff = now - 30 * 86_400;
            let hp = plan_shards(&hot_dir, &metas[step].hot_hist, max_hot, next_hot).unwrap();
            let cp = plan_shards(&cold_dir, &metas[step].cold_hist, max_cold, next_cold).unwrap();

            let mut hot_bases: BTreeSet<u32> = BTreeSet::new();
            let mut cold_bases: BTreeSet<u32> = BTreeSet::new();
            let old_h: BTreeSet<u32> = hot_dir.entries().iter().map(|e| e.shard).collect();
            let old_c: BTreeSet<u32> = cold_dir.entries().iter().map(|e| e.shard).collect();
            for e in hp.dir.entries() {
                if !old_h.contains(&e.shard) {
                    hot_bases.insert(e.shard);
                    split_merge_hot += 1;
                }
            }
            for e in cp.dir.entries() {
                if !old_c.contains(&e.shard) {
                    cold_bases.insert(e.shard);
                    split_merge_cold += 1;
                }
            }
            hot_dir = hp.dir;
            cold_dir = cp.dir;
            next_hot = next_hot.max(hot_dir.max_shard() + 1);
            next_cold = next_cold.max(cold_dir.max_shard() + 1);
            let live_h: BTreeSet<u32> = hot_dir.entries().iter().map(|e| e.shard).collect();
            let live_c: BTreeSet<u32> = cold_dir.entries().iter().map(|e| e.shard).collect();
            hot_rows.retain(|s, _| live_h.contains(s));
            cold_rows.retain(|s, _| live_c.contains(s));

            let d = &diffs[step - 1];
            let mut h_ops: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
            let mut c_ops: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
            let mut h_keys: BTreeMap<u32, Vec<&[u8]>> = BTreeMap::new();
            let mut c_keys: BTreeMap<u32, Vec<&[u8]>> = BTreeMap::new();
            for k in d.hot_added.iter().chain(d.hot_removed.iter()) {
                let s = dir_shard_of(&hot_dir, seed, k);
                let e = h_ops.entry(s).or_default();
                e.0 += 1;
                e.1 += k.len() as u64;
                h_keys.entry(s).or_default().push(k.as_slice());
            }
            for k in d.cold_added.iter().chain(d.cold_removed.iter()) {
                let s = dir_shard_of(&cold_dir, seed, k);
                let e = c_ops.entry(s).or_default();
                e.0 += 1;
                e.1 += k.len() as u64;
                c_keys.entry(s).or_default().push(k.as_slice());
            }

            let mut hot_deltas = BTreeSet::new();
            let mut cold_deltas = BTreeSet::new();
            for (s, ops_map, rows, bases, deltas, is_c) in [
                (0u8, &h_ops, &mut hot_rows, &mut hot_bases, &mut hot_deltas, false),
                (1u8, &c_ops, &mut cold_rows, &mut cold_bases, &mut cold_deltas, true),
            ] {
                let _ = s;
                let dir_ref = if is_c { &cold_dir } else { &hot_dir };
                for e in dir_ref.entries() {
                    let sh = e.shard;
                    if bases.contains(&sh) {
                        continue;
                    }
                    let row = rows.get(&sh).cloned().unwrap_or_default();
                    let (ops, _kb) = ops_map.get(&sh).copied().unwrap_or((0, 0));
                    let old_base = row.created_at_s > 0 && row.created_at_s < old_cutoff;
                    if ops == 0 && !old_base && row.deltas < 1000 {
                        continue;
                    }
                    if old_base {
                        bases.insert(sh);
                        age_rebuilds += 1;
                    } else if row.deltas + 1 > 1000 {
                        bases.insert(sh);
                        chain_rebuilds += 1;
                    } else if ops > MAX_OPS as u64
                        || row.overlay_entries + ops > MAX_OVERLAY_ENTRIES as u64
                    {
                        bases.insert(sh);
                        cap_rebuilds += 1;
                    } else {
                        deltas.insert(sh);
                    }
                }
            }

            let mut cands: Vec<(u64, bool, u32)> = Vec::new();
            let mut total_ov = 0u64;
            for (is_c, dir_ref, rows, bases, deltas, ops_map) in [
                (false, &hot_dir, &hot_rows, &hot_bases, &hot_deltas, &h_ops),
                (true, &cold_dir, &cold_rows, &cold_bases, &cold_deltas, &c_ops),
            ] {
                for e in dir_ref.entries() {
                    if bases.contains(&e.shard) {
                        continue;
                    }
                    let mut r = rows.get(&e.shard).cloned().unwrap_or_default();
                    if deltas.contains(&e.shard)
                        && let Some(&(o, kb)) = ops_map.get(&e.shard)
                    {
                        r.overlay_entries += o;
                        r.overlay_key_bytes += kb;
                    }
                    let b = r.overlay_bytes(exact) * bundle_copies;
                    if b > 0 {
                        total_ov += b;
                        cands.push((b, is_c, e.shard));
                    }
                }
            }
            peak_overlay_bytes = peak_overlay_bytes.max(total_ov);

            if total_ov > budget_bytes {
                budget_events += 1;
                cands.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
                let mut cur = total_ov;
                for (b, is_c, sh) in cands {
                    if cur <= budget_bytes {
                        break;
                    }
                    if is_c {
                        cold_deltas.remove(&sh);
                        cold_bases.insert(sh);
                        budget_rebuilds_cold += 1;
                    } else {
                        hot_deltas.remove(&sh);
                        hot_bases.insert(sh);
                        budget_rebuilds_hot += 1;
                    }
                    cur = cur.saturating_sub(b);
                }
            }

            for sh in &hot_bases {
                hot_rows.insert(
                    *sh,
                    SimShard {
                        created_at_s: now,
                        ..Default::default()
                    },
                );
            }
            for sh in &cold_bases {
                cold_rows.insert(
                    *sh,
                    SimShard {
                        created_at_s: now,
                        ..Default::default()
                    },
                );
                cold_rebuilt_shard_steps.push((step, *sh));
                cold_rebuilds_full.push((step, *sh, cold_dir.clone()));
            }
            // Carry forward DISTINCT keys touched since the base was built (matching production
            // `apps/picket-core/src/compiler/assemble.rs:1431-1445`, where preflight above used
            // the step's op count as an upper bound and persisted `live.entries()` / `live.key_bytes()`).
            for sh in &hot_deltas {
                let r = hot_rows.entry(*sh).or_default();
                if let Some(ks) = h_keys.get(sh) {
                    for &k in ks {
                        if r.touched_keys.insert(k.to_vec()) {
                            r.overlay_entries += 1;
                            r.overlay_key_bytes += k.len() as u64;
                        }
                    }
                }
                r.deltas += 1;
                total_hot_deltas += 1;
            }
            for sh in &cold_deltas {
                let r = cold_rows.entry(*sh).or_default();
                let (o, _) = c_ops.get(sh).copied().unwrap_or((0, 0));
                if let Some(ks) = c_keys.get(sh) {
                    for &k in ks {
                        if r.touched_keys.insert(k.to_vec()) {
                            r.overlay_entries += 1;
                            r.overlay_key_bytes += k.len() as u64;
                        }
                    }
                }
                r.deltas += 1;
                total_cold_deltas += 1;
                cold_delta_ops_written += o;
                cold_delta_events.push((step, *sh, cold_dir.clone()));
            }
        }

        let end_overlay_bytes: u64 = hot_rows
            .values()
            .chain(cold_rows.values())
            .map(|r| r.overlay_bytes(exact) * bundle_copies)
            .sum();

        SimOut {
            summary: json!({
                "mode": if exact { "exact_overlay" } else { "legacy_slot_only" },
                "overlay_budget_mib": budget_mib,
                "bundle_copies": bundle_copies,
                "synchronized_copies_sensitivity_model": bundle_copies > 1,
                "carry_forward_accounting": "distinct_touched_keys_since_base_matching_assemble_rs_1431",
                "revisions": metas.len(),
                "hot_shards_end": hot_dir.entries().len(),
                "cold_shards_end": cold_dir.entries().len(),
                "peak_overlay_bytes": peak_overlay_bytes,
                "end_overlay_bytes": end_overlay_bytes,
                "budget_compaction_events": budget_events,
                "budget_rebuilds_hot": budget_rebuilds_hot,
                "budget_rebuilds_cold": budget_rebuilds_cold,
                "split_merge_rebuilds_hot": split_merge_hot,
                "split_merge_rebuilds_cold": split_merge_cold,
                "age_backstop_rebuilds": age_rebuilds,
                "chain_backstop_rebuilds": chain_rebuilds,
                "cap_backstop_rebuilds": cap_rebuilds,
                "total_hot_deltas": total_hot_deltas,
                "total_cold_deltas": total_cold_deltas,
                "cold_delta_ops_written": cold_delta_ops_written,
                "cold_base_rebuilds_total": cold_rebuilt_shard_steps.len(),
            }),
            cold_rebuilds: cold_rebuilds_full,
            cold_delta_events,
        }
    };

    let mut sims = Vec::new();
    // Also simulate "whole-base replacement by default" (budget_mib = 0.0: every touched shard
    // rebuilds its base, zero overlays — #29 comment on #23 format decisions).
    sims.push(simulate(true, 0.0, 1).summary);
    sims.push(simulate(false, 0.0, 1).summary);
    for &(budget_mib, copies) in &[(16.0, 1u64), (4.0, 1), (2.0, 1), (1.0, 1), (16.0, 4), (4.0, 4)] {
        sims.push(simulate(true, budget_mib, copies).summary);
        sims.push(simulate(false, budget_mib, copies).summary);
    }

    // ---- Real physical SSD write measurements ----
    let mut ssd_results = json!(null);
    if write_ssd {
        let run_dir = RunScratchDir::new_in(ssd_dir, "compaction-ssd");
        let opened_run_dir = OpenedTargetDir::open(run_dir.path())
            .unwrap_or_else(|e| panic!("failed to open compaction scratch directory: {e}"));
        let sync_all_os = || {
            let _ = Command::new("sync").status();
        };
        let measure_io_window = |label: &str, f: &mut dyn FnMut() -> (u64, usize)| -> Json {
            sync_all_os();
            let dev_before = block_dev.as_deref().and_then(block_dev_sectors_written);
            let smart_before = block_dev.as_deref().and_then(nvme_smart_snapshot);
            let (io_net0, io_wb0, io_wc0) = proc_self_io();
            let t0 = Instant::now();
            let (logical_bytes, files_written) = f();
            sync_all_os();
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let (io_net1, io_wb1, io_wc1) = proc_self_io();
            let dev_after = block_dev.as_deref().and_then(block_dev_sectors_written);
            let smart_after = block_dev.as_deref().and_then(nvme_smart_snapshot);
            let dev_bytes = match (dev_before, dev_after) {
                (Some(a), Some(b)) => Some(b.saturating_sub(a) * 512),
                _ => None,
            };
            let smart_duw_delta = match (&smart_before, &smart_after) {
                (Some(a), Some(b)) => match (
                    a.get("data_units_written").and_then(Json::as_u64),
                    b.get("data_units_written").and_then(Json::as_u64),
                ) {
                    (Some(x), Some(y)) => Some(y.saturating_sub(x)),
                    _ => None,
                },
                _ => None,
            };
            json!({
                "label": label,
                "logical_bytes": logical_bytes,
                "files_written": files_written,
                "proc_io_net_write_bytes": io_net1.saturating_sub(io_net0),
                "proc_io_raw_write_bytes": io_wb1.saturating_sub(io_wb0),
                "proc_io_wchar_bytes": io_wc1.saturating_sub(io_wc0),
                "block_dev_host_write_bytes": dev_bytes,
                "nvme_smart_data_units_written_delta": smart_duw_delta,
                "nvme_smart_host_bytes_approx": smart_duw_delta.map(|d| d * 512_000),
                "elapsed_ms": elapsed_ms,
            })
        };

        // Idle control window before writes (5s)
        let idle_before = measure_io_window("idle_control_before_5s", &mut || {
            std::thread::sleep(Duration::from_secs(5));
            (0, 0)
        });

        // Experiment 2A: Identical cold base replacement schedule (scale1 1-shard + 16-shard cold base,
        // 3 repeats interleaved), writing ALL content-addressed blobs (pages + idx + bf8 + manifest).
        let scale1_keys = read_keys(&feeds_dir.join("keys_scale1.txt"));
        let s1_refs: Vec<&[u8]> = scale1_keys.iter().map(Vec::as_slice).collect();
        let mut c2_w = ColdBaseWriter::new("scale1", 0, SEED);
        for &k in &s1_refs {
            c2_w.insert(k, block_value()).unwrap();
        }
        let c2_base = c2_w.finish().unwrap();
        let c2_pages = c2_base.file(COLD_PAGES).unwrap().bytes.clone();
        let c2_idx = c2_base.file(COLD_IDX).unwrap().bytes.clone();
        let c2_bf8 = c2_base.file(COLD_BF8).unwrap().bytes.clone();
        let c2_manifest = c2_base.manifest.bytes.clone();
        let hdr = PageFileHeader::parse(&c2_pages[..PAGE_SIZE]).unwrap();
        let (c1_pages, _) = write_legacy_codec1_pages(&s1_refs, SEED, 0, hdr.identity);
        // Legacy codec-1 manifest omits cold.idx (has cold.pages + cold.bf8).
        let c1_manifest = serde_json::to_vec(&json!({
            "format": 1,
            "files": {
                "cold.pages": {"blob": blake3::hash(&c1_pages).to_hex().to_string(), "size": c1_pages.len()},
                "cold.bf8": {"blob": blake3::hash(&c2_bf8).to_hex().to_string(), "size": c2_bf8.len()},
            }
        }))
        .unwrap();

        let ident_dir = run_dir.path().join("identical_replacement");
        fs::create_dir_all(&ident_dir).unwrap();
        opened_run_dir
            .verify_child_on_same_fs(&ident_dir)
            .unwrap_or_else(|e| panic!("compaction ident_dir mount check failed before writes: {e}"));
        let mut ident_runs = Vec::new();
        for rep in 0..3 {
            let run_c2 = |rep: usize| {
                measure_io_window(&format!("identical_c2_rep{rep}"), &mut || {
                    let mut total = 0u64;
                    for (name, bytes) in [
                        (format!("c2_r{rep}.pages"), c2_pages.as_slice()),
                        (format!("c2_r{rep}.idx"), c2_idx.as_slice()),
                        (format!("c2_r{rep}.bf8"), c2_bf8.as_slice()),
                        (format!("c2_r{rep}.manifest"), c2_manifest.as_slice()),
                    ] {
                        atomic_write_synced(&ident_dir, &name, bytes);
                        total += bytes.len() as u64;
                    }
                    (total, 4)
                })
            };
            let run_c1 = |rep: usize| {
                measure_io_window(&format!("identical_c1_rep{rep}"), &mut || {
                    let mut total = 0u64;
                    for (name, bytes) in [
                        (format!("c1_r{rep}.pages"), c1_pages.as_slice()),
                        (format!("c1_r{rep}.bf8"), c2_bf8.as_slice()),
                        (format!("c1_r{rep}.manifest"), c1_manifest.as_slice()),
                    ] {
                        atomic_write_synced(&ident_dir, &name, bytes);
                        total += bytes.len() as u64;
                    }
                    (total, 3)
                })
            };
            if rep % 2 == 0 {
                ident_runs.push(run_c2(rep));
                ident_runs.push(run_c1(rep));
            } else {
                ident_runs.push(run_c1(rep));
                ident_runs.push(run_c2(rep));
            }
        }
        opened_run_dir
            .verify_child_on_same_fs(&ident_dir)
            .unwrap_or_else(|e| panic!("compaction ident_dir mount check failed after writes: {e}"));
        let _ = fs::remove_dir_all(&ident_dir);

        // Experiment 2B: Independently compacted churn schedules on disk:
        // - 1 MiB single-bundle & 4 MiB 4-bundle (where both exact and legacy compact),
        // - 16 MiB single-bundle (UniFi default, deltas only — 0 budget compactions),
        // - whole-base-by-default (budget = 0, every touched cold shard rebuilds its codec-2 base
        //   on every revision, zero overlays — answers #23/#29 format decision!).
        let churn_dir = run_dir.path().join("compacted_churn");
        fs::create_dir_all(&churn_dir).unwrap();
        opened_run_dir
            .verify_child_on_same_fs(&churn_dir)
            .unwrap_or_else(|e| panic!("compaction churn_dir mount check failed before writes: {e}"));
        let mut churn_ssd_runs = Vec::new();

        for &(budget_mib, copies, tag, run_legacy) in &[
            (16.0, 1u64, "16mib_1bundle_unifi_default", true),
            (1.0, 1u64, "1mib_1bundle", true),
            (4.0, 4u64, "4mib_4bundle", true),
            (0.0, 1u64, "whole_base_by_default_1bundle", false),
        ] {
            let modes: &[bool] = if run_legacy { &[true, false] } else { &[true] };
            for &exact in modes {
                let sim = simulate(exact, budget_mib, copies);
                let label = format!(
                    "churn_{tag}_{}",
                    if exact { "exact_codec2" } else { "legacy_codec1" }
                );
                // Stream blobs directly to disk one revision at a time (<50 MiB RAM -> ZERO swap!).
                let mut base_logical_bytes = 0u64;
                let mut delta_logical_bytes = 0u64;
                let run = measure_io_window(&label, &mut || {
                    let mut total_bytes = 0u64;
                    let mut files = 0usize;
                    let sub = churn_dir.join(&label);
                    fs::create_dir_all(&sub).unwrap();
                    opened_run_dir
                        .verify_child_on_same_fs(&sub)
                        .unwrap_or_else(|e| {
                            panic!("compaction target dir {label} mount check failed before writes: {e}")
                        });

                    // Group cold base rebuilds by revision so each feed file is read once.
                    let mut by_rev: BTreeMap<usize, Vec<(usize, u32, ShardDir)>> = BTreeMap::new();
                    for (idx, (rev_idx, sh, dir_snap)) in sim.cold_rebuilds.iter().enumerate() {
                        by_rev
                            .entry(*rev_idx)
                            .or_default()
                            .push((idx, *sh, dir_snap.clone()));
                    }
                    for (rev_idx, items) in by_rev {
                        let rev_bytes = fs::read(&metas[rev_idx].file).unwrap();
                        let rev_keys = parse_adblock_domains(&rev_bytes);
                        drop(rev_bytes);
                        for (idx, sh, dir_snap) in items {
                            let shard_ks: Vec<&[u8]> = rev_keys
                                .iter()
                                .filter(|k| is_cold(k) && dir_shard_of(&dir_snap, seed, k) == sh)
                                .map(Vec::as_slice)
                                .collect();
                            let mut w = ColdBaseWriter::new("b", sh, seed);
                            for &k in &shard_ks {
                                w.insert(k, block_value()).unwrap();
                            }
                            let base = w.finish().unwrap();
                            let bf8 = base.file(COLD_BF8).unwrap().bytes.clone();
                            if exact {
                                let pages = base.file(COLD_PAGES).unwrap().bytes.clone();
                                let idx_b = base.file(COLD_IDX).unwrap().bytes.clone();
                                let man = base.manifest.bytes.clone();
                                for copy in 0..copies {
                                    for (n, b) in [
                                        (format!("b{idx}_c{copy}.pages"), pages.as_slice()),
                                        (format!("b{idx}_c{copy}.idx"), idx_b.as_slice()),
                                        (format!("b{idx}_c{copy}.bf8"), bf8.as_slice()),
                                        (format!("b{idx}_c{copy}.man"), man.as_slice()),
                                    ] {
                                        atomic_write_synced(&sub, &n, b);
                                        total_bytes += b.len() as u64;
                                        base_logical_bytes += b.len() as u64;
                                        files += 1;
                                    }
                                }
                            } else {
                                let (pages, _) =
                                    write_legacy_codec1_pages(&shard_ks, seed, sh, idx as u128 + 1);
                                let man = serde_json::to_vec(&json!({
                                    "format": 1,
                                    "files": {"cold.pages": pages.len(), "cold.bf8": bf8.len()}
                                }))
                                .unwrap();
                                for copy in 0..copies {
                                    for (n, b) in [
                                        (format!("b{idx}_c{copy}.pages"), pages.as_slice()),
                                        (format!("b{idx}_c{copy}.bf8"), bf8.as_slice()),
                                        (format!("b{idx}_c{copy}.man"), man.as_slice()),
                                    ] {
                                        atomic_write_synced(&sub, &n, b);
                                        total_bytes += b.len() as u64;
                                        base_logical_bytes += b.len() as u64;
                                        files += 1;
                                    }
                                }
                            }
                        }
                    }

                    // Stream cold delta blobs from compact in-memory diffs.
                    for (didx, (rev_idx, sh, dir_snap)) in sim.cold_delta_events.iter().enumerate() {
                        let d = &diffs[*rev_idx - 1];
                        let mut changes = Vec::new();
                        let mut ops = Vec::new();
                        for k in &d.cold_added {
                            if dir_shard_of(dir_snap, seed, k) == *sh {
                                changes.push(KeyChange {
                                    key: k.clone(),
                                    old: None,
                                    new: Some(block_value()),
                                });
                                ops.push(KeyOp::Upsert {
                                    key: k.clone(),
                                    value: block_value(),
                                });
                            }
                        }
                        for k in &d.cold_removed {
                            if dir_shard_of(dir_snap, seed, k) == *sh {
                                changes.push(KeyChange {
                                    key: k.clone(),
                                    old: Some(block_value()),
                                    new: None,
                                });
                                ops.push(KeyOp::Delete { key: k.clone() });
                            }
                        }
                        if changes.is_empty() {
                            continue;
                        }
                        let blob = if exact {
                            key_delta(
                                &DeltaTarget {
                                    bundle: "b",
                                    base: &"a".repeat(64),
                                    seq: didx as u64 + 1,
                                    prev: SetChecksum::ZERO,
                                    created_at: "2026-11-28T00:00:00Z",
                                },
                                PartKind::Cold,
                                *sh,
                                &changes,
                            )
                            .unwrap()
                            .blob
                            .bytes
                        } else {
                            let h = DeltaHeader {
                                bundle: "b".into(),
                                shard: None,
                                cold_shard: Some(*sh),
                                ip_shard: None,
                                base: "a".repeat(64),
                                seq: didx as u64 + 1,
                                prev_checksum: SetChecksum::ZERO,
                                mid_checksum: None,
                                new_checksum: SetChecksum(1),
                                created_at: "2026-11-28T00:00:00Z".into(),
                            };
                            write_key_delta(&h, &ops)
                        };
                        for copy in 0..copies {
                            atomic_write_synced(&sub, &format!("d{didx}_c{copy}.delta"), &blob);
                            total_bytes += blob.len() as u64;
                            delta_logical_bytes += blob.len() as u64;
                            files += 1;
                        }
                    }
                    opened_run_dir
                        .verify_child_on_same_fs(&sub)
                        .unwrap_or_else(|e| {
                            panic!("compaction target dir {label} mount check failed after writes: {e}")
                        });
                    let _ = fs::remove_dir_all(&sub);
                    (total_bytes, files)
                });
                churn_ssd_runs.push(json!({
                    "tag": tag,
                    "mode": if exact { "exact_codec2" } else { "legacy_codec1" },
                    "cold_base_rebuilds_per_bundle": sim.cold_rebuilds.len(),
                    "cold_deltas_per_bundle": sim.cold_delta_events.len(),
                    "bundle_copies": copies,
                    "base_logical_bytes": base_logical_bytes,
                    "delta_logical_bytes": delta_logical_bytes,
                    "write_window": run,
                }));
            }
        }
        opened_run_dir
            .verify_child_on_same_fs(&churn_dir)
            .unwrap_or_else(|e| panic!("compaction churn_dir mount check failed after writes: {e}"));
        let _ = fs::remove_dir_all(&churn_dir);

        let idle_after = measure_io_window("idle_control_after_5s", &mut || {
            std::thread::sleep(Duration::from_secs(5));
            (0, 0)
        });
        opened_run_dir
            .verify_path_matches_opened(run_dir.path())
            .unwrap_or_else(|e| panic!("compaction scratch directory verification failed after writes: {e}"));

        ssd_results = json!({
            "block_dev": block_dev,
            "note_counters": "block_dev_host_write_bytes (/sys/block/<dev>/stat) and nvme_smart_data_units_written_delta measure host writes reaching the physical SSD, not internal NAND flash media write amplification",
            "idle_before": idle_before,
            "idle_after": idle_after,
            "identical_replacement_scale1": {
                "codec2_logical_breakdown": {
                    "cold_pages": c2_pages.len(),
                    "cold_idx": c2_idx.len(),
                    "cold_bf8": c2_bf8.len(),
                    "manifest": c2_manifest.len(),
                    "total": c2_pages.len() + c2_idx.len() + c2_bf8.len() + c2_manifest.len(),
                },
                "codec1_logical_breakdown": {
                    "cold_pages": c1_pages.len(),
                    "cold_bf8": c2_bf8.len(),
                    "manifest": c1_manifest.len(),
                    "total": c1_pages.len() + c2_bf8.len() + c1_manifest.len(),
                },
                "runs": ident_runs,
            },
            "compacted_churn_runs": churn_ssd_runs,
        });
    }

    let swap_after_kib = swap_used_kib();
    let (pswpin_after, pswpout_after) = vmstat_swap();
    let out = json!({
        "measurement": "compaction_and_ssd_writes",
        "machine": machine_meta(),
        "swap_used_before_kib": swap_before_kib,
        "swap_used_after_kib": swap_after_kib,
        "swap_used_signed_delta_kib": swap_after_kib as i64 - swap_before_kib as i64,
        "vmstat_pswpin_delta": pswpin_after.saturating_sub(pswpin_before),
        "vmstat_pswpout_delta": pswpout_after.saturating_sub(pswpout_before),
        "history": {
            "revisions": metas.len(),
            "first_sha": metas.first().unwrap().sha,
            "last_sha": metas.last().unwrap().sha,
            "span_days": (metas.last().unwrap().ts_s - metas.first().unwrap().ts_s) as f64 / 86_400.0,
            "total_hot_ops": total_hot_ops,
            "total_cold_ops": total_cold_ops,
            "total_cold_key_bytes": total_cold_key_bytes,
            "mean_cold_key_bytes": total_cold_key_bytes as f64 / total_cold_ops.max(1) as f64,
        },
        "legacy_4100_validation_bytes": table_bytes(4100, 0),
        "simulations": sims,
        "ssd_writes": ssd_results,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

// ============================================================================
// Subcommand 3: ip-deltas (Item 4)
// ============================================================================

fn gzip_raw_len(gz: &[u8]) -> u64 {
    let mut dec = GzDecoder::new(gz);
    let mut buf = [0u8; 8192];
    let mut n = 0u64;
    loop {
        let k = dec.read(&mut buf).unwrap();
        if k == 0 {
            break;
        }
        n += k as u64;
    }
    n
}

fn parse_ip_lines_to_runs(path: &Path, is_v4: bool) -> BTreeMap<IpShardId, Vec<Run>> {
    let text = fs::read_to_string(path).unwrap();
    let val = block_value();
    let mut by_shard: BTreeMap<IpShardId, Vec<Run>> = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        let (first, last) = if let Some((addr_s, pfx_s)) = line.split_once('/') {
            let pfx: u32 = pfx_s.parse().unwrap();
            if is_v4 {
                let ip: std::net::Ipv4Addr = addr_s.parse().unwrap();
                let bits = u32::from(ip);
                let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
                let lo = bits & mask;
                let hi = lo | !mask;
                (u128::from(lo), u128::from(hi))
            } else {
                let ip: std::net::Ipv6Addr = addr_s.parse().unwrap();
                let bits = u128::from(ip);
                let mask = if pfx == 0 { 0 } else { !0u128 << (128 - pfx) };
                let lo = bits & mask;
                let hi = lo | !mask;
                (lo, hi)
            }
        } else if is_v4 {
            let ip: std::net::Ipv4Addr = line.parse().unwrap();
            let b = u128::from(u32::from(ip));
            (b, b)
        } else {
            let ip: std::net::Ipv6Addr = line.parse().unwrap();
            let b = u128::from(ip);
            (b, b)
        };
        if is_v4 {
            // Split across /8 octet shards if a CIDR spans octets.
            let mut cur = first;
            while cur <= last {
                let oct = (cur >> 24) as u8;
                let shard_hi = ((u128::from(oct) + 1) << 24) - 1;
                let end = last.min(shard_hi);
                by_shard.entry(IpShardId::V4(oct)).or_default().push(Run {
                    first: cur,
                    last: end,
                    value: val,
                });
                cur = end + 1;
            }
        } else {
            by_shard.entry(IpShardId::V6).or_default().push(Run {
                first,
                last,
                value: val,
            });
        }
    }
    // Sort and merge overlapping/adjacent runs per shard.
    for runs in by_shard.values_mut() {
        runs.sort_by_key(|r| (r.first, r.last));
        let mut merged: Vec<Run> = Vec::with_capacity(runs.len());
        for r in runs.drain(..) {
            if let Some(prev) = merged.last_mut()
                && r.first <= prev.last.saturating_add(1)
                && prev.value == r.value
            {
                prev.last = prev.last.max(r.last);
                continue;
            }
            merged.push(r);
        }
        *runs = merged;
    }
    by_shard
}

fn ip_deltas_cmd(args: &[String]) {
    let ip_dir = Path::new(&args[0]);
    let mut rounds = 15usize;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--rounds" {
            rounds = args[i + 1].parse().unwrap();
            i += 2;
        } else {
            panic!("unknown flag {}", args[i]);
        }
    }

    let make_header = |shard: IpShardId| DeltaHeader {
        bundle: "b".into(),
        shard: None,
        cold_shard: None,
        ip_shard: Some(shard),
        base: "a".repeat(64),
        seq: 1,
        prev_checksum: SetChecksum(1),
        mid_checksum: None,
        new_checksum: SetChecksum(2),
        created_at: "2026-11-28T15:57:40Z".into(),
    };

    // Case list: (case_name, Vec<(DeltaHeader, Vec<RangeOp>)>). The shipped codec takes each
    // address width from the header's shard, so no case carries one.
    let mut cases: Vec<(String, Vec<(DeltaHeader, Vec<RangeOp>)>)> = Vec::new();

    // 1. Historical gate.rs control (4,100 deterministic IPv4 and IPv6 ranges)
    for (name, shard) in [
        ("control_gate_v4_4100", IpShardId::V4(10)),
        ("control_gate_v6_4100", IpShardId::V6),
    ] {
        let mut ops = Vec::with_capacity(4100);
        let mut state = 17u64;
        let mut first = if matches!(shard, IpShardId::V4(_)) {
            0x0a00_0000u128
        } else {
            0x2001_0db8u128 << 96
        };
        for idx in 0..4100u32 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            first += u128::from((state >> 53) + 64);
            let last = first + u128::from((state >> 32) & 63);
            ops.push(if idx % 3 != 2 {
                RangeOp::Upsert {
                    first,
                    last,
                    value: block_value(),
                }
            } else {
                RangeOp::Delete { first, last }
            });
        }
        cases.push((name.into(), vec![(make_header(shard), ops)]));
    }

    // 2. Real pinned IP feed diffs (split across real IpShardId shards!)
    for (name, old_f, new_f, is_v4) in [
        ("real_hagezi_tif_v4", "tif_ips_old.txt", "tif_ips_new.txt", true),
        ("real_rir_us_v4_cidr", "rir_us_v4_old.txt", "rir_us_v4_new.txt", true),
        ("real_rir_us_v6_cidr", "rir_us_v6_old.txt", "rir_us_v6_new.txt", false),
    ] {
        let old_m = parse_ip_lines_to_runs(&ip_dir.join(old_f), is_v4);
        let new_m = parse_ip_lines_to_runs(&ip_dir.join(new_f), is_v4);
        let shards: BTreeSet<IpShardId> = old_m.keys().chain(new_m.keys()).copied().collect();
        let mut shard_deltas = Vec::new();
        for sh in shards {
            let o = old_m.get(&sh).map(Vec::as_slice).unwrap_or(&[]);
            let n = new_m.get(&sh).map(Vec::as_slice).unwrap_or(&[]);
            let (deletes, upserts) = diff_runs(o, n);
            let mut ops = Vec::with_capacity(deletes.len() + upserts.len());
            for r in deletes {
                ops.push(RangeOp::Delete {
                    first: r.first,
                    last: r.last,
                });
            }
            for r in upserts {
                ops.push(RangeOp::Upsert {
                    first: r.first,
                    last: r.last,
                    value: r.value,
                });
            }
            if !ops.is_empty() {
                shard_deltas.push((make_header(sh), ops));
            }
        }
        cases.push((name.into(), shard_deltas));
    }

    let mut rows = Vec::new();
    for (name, shard_deltas) in &cases {
        let total_ops: usize = shard_deltas.iter().map(|(_, ops)| ops.len()).sum();
        let mut json_blobs = Vec::new();
        let mut bin_blobs = Vec::new();
        let mut expected = Vec::new();

        for (h, ops) in shard_deltas {
            let j_gz = candidate::write_range_delta(h, ops);
            let exp = candidate::read_range_delta(&j_gz).unwrap();
            let j_raw = gzip_raw_len(&j_gz);
            let j_ref = DeltaRef {
                seq: h.seq,
                blake3: blake3::hash(&j_gz).to_hex().to_string(),
                size: j_gz.len() as u64,
                ops: exp.ops.len() as u32,
                raw: j_raw,
            };
            let (b_gz, b_raw) = write_range_delta(h, &exp.ops).unwrap();
            let b_ref = DeltaRef {
                seq: h.seq,
                blake3: blake3::hash(&b_gz).to_hex().to_string(),
                size: b_gz.len() as u64,
                ops: exp.ops.len() as u32,
                raw: b_raw,
            };
            json_blobs.push((j_gz, j_ref));
            bin_blobs.push((b_gz, b_ref));
            expected.push(exp);
        }

        let json_wire: usize = json_blobs.iter().map(|(b, _)| b.len()).sum();
        let bin_wire: usize = bin_blobs.iter().map(|(b, _)| b.len()).sum();

        // Three decoders. The JSON lines are the codec #69 retired, kept in `delta::candidate`:
        // 1) json_unlisted: `candidate::read_range_delta`, with no `DeltaRef` to bound it;
        // 2) json_production_listed: `candidate::read_range_input` with a `DeltaRef` and an
        //    `Allowance`, the way the edge reads a delta (`reader.rs`, `IpShard::stage_chain`);
        // 3) binary_production_listed: the shipped codec 2 through that same production path.
        let decode_json_unlisted = || -> Vec<RangeDelta> {
            json_blobs
                .iter()
                .map(|(gz, _)| candidate::read_range_delta(gz).unwrap())
                .collect()
        };
        let decode_json_listed = || -> Vec<RangeDelta> {
            let allowance = Allowance::new(64 << 20);
            json_blobs
                .iter()
                .map(|(gz, r)| {
                    let d =
                        candidate::read_range_input(DeltaInput::listed(gz, r).within(allowance.remaining()))
                            .unwrap();
                    let _h = allowance.hold(range_ops_bytes(d.ops.capacity() as u64), "ops").unwrap();
                    d
                })
                .collect()
        };
        let decode_bin_listed = || -> Vec<RangeDelta> {
            let allowance = Allowance::new(64 << 20);
            bin_blobs
                .iter()
                .map(|(gz, r)| {
                    let d = read_range_input(DeltaInput::listed(gz, r).within(allowance.remaining()))
                        .unwrap();
                    let _h = allowance.hold(range_ops_bytes(d.ops.capacity() as u64), "ops").unwrap();
                    d
                })
                .collect()
        };

        let mut allocs = Vec::new();
        for (lbl, f) in [
            ("json_unlisted", &decode_json_unlisted as &dyn Fn() -> Vec<RangeDelta>),
            ("json_production_listed", &decode_json_listed as &dyn Fn() -> Vec<RangeDelta>),
            ("binary_production_listed", &decode_bin_listed as &dyn Fn() -> Vec<RangeDelta>),
        ] {
            let mut out = None;
            let c = allocation_counter::measure(|| {
                out = Some(f());
            });
            assert_eq!(out.as_ref().unwrap(), &expected, "{name} {lbl} parity mismatch");
            // Also measure max single-shard peak live heap (edge loads one IP shard step at a time).
            let mut max_shard_peak = 0u64;
            let mut max_shard_allocs = 0u64;
            for (sidx, exp_shard) in expected.iter().enumerate() {
                let mut single = None;
                let sc = allocation_counter::measure(|| {
                    single = Some(match lbl {
                        "json_unlisted" => candidate::read_range_delta(&json_blobs[sidx].0).unwrap(),
                        "json_production_listed" => {
                            let al = Allowance::new(64 << 20);
                            let (gz, r) = &json_blobs[sidx];
                            let d = candidate::read_range_input(
                                DeltaInput::listed(gz, r).within(al.remaining()),
                            )
                            .unwrap();
                            let _h = al.hold(range_ops_bytes(d.ops.capacity() as u64), "ops").unwrap();
                            d
                        }
                        _ => {
                            let al = Allowance::new(64 << 20);
                            let (gz, r) = &bin_blobs[sidx];
                            let d =
                                read_range_input(DeltaInput::listed(gz, r).within(al.remaining()))
                                    .unwrap();
                            let _h =
                                al.hold(range_ops_bytes(d.ops.capacity() as u64), "ops").unwrap();
                            d
                        }
                    });
                });
                assert_eq!(single.as_ref().unwrap(), exp_shard);
                max_shard_peak = max_shard_peak.max(sc.bytes_max);
                max_shard_allocs = max_shard_allocs.max(sc.count_total);
            }
            allocs.push((lbl, c.bytes_max, c.count_total, max_shard_peak, max_shard_allocs));
        }

        let mut times: [Vec<f64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        allocation_counter::opt_out(|| {
            let fns: [&dyn Fn() -> Vec<RangeDelta>; 3] = [
                &decode_json_unlisted,
                &decode_json_listed,
                &decode_bin_listed,
            ];
            for r in 0..rounds {
                for pos in 0..3 {
                    let idx = (r + pos) % 3;
                    let t0 = Instant::now();
                    let v = std::hint::black_box(fns[idx]());
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    drop(v);
                    times[idx].push(ms);
                }
            }
        });

        rows.push(json!({
            "case": name,
            "shards": shard_deltas.len(),
            "total_ops": total_ops,
            "json_wire_bytes": json_wire,
            "binary_wire_bytes": bin_wire,
            "wire_ratio_bin_vs_json": bin_wire as f64 / json_wire.max(1) as f64,
            "decoders": [
                {
                    "encoding": allocs[0].0,
                    "wire_bytes": json_wire,
                    "peak_live_bytes": allocs[0].1,
                    "per_shard_max_peak_live_bytes": allocs[0].3,
                    "allocations": allocs[0].2,
                    "per_shard_max_allocations": allocs[0].4,
                    "decode_ms": median_range(&times[0]),
                },
                {
                    "encoding": allocs[1].0,
                    "wire_bytes": json_wire,
                    "peak_live_bytes": allocs[1].1,
                    "per_shard_max_peak_live_bytes": allocs[1].3,
                    "allocations": allocs[1].2,
                    "per_shard_max_allocations": allocs[1].4,
                    "decode_ms": median_range(&times[1]),
                },
                {
                    "encoding": allocs[2].0,
                    "wire_bytes": bin_wire,
                    "peak_live_bytes": allocs[2].1,
                    "per_shard_max_peak_live_bytes": allocs[2].3,
                    "allocations": allocs[2].2,
                    "per_shard_max_allocations": allocs[2].4,
                    "decode_ms": median_range(&times[2]),
                },
            ]
        }));
    }

    let out = json!({
        "measurement": "ip_range_deltas",
        "machine": machine_meta(),
        "rounds": rounds,
        "cases": rows,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

// ============================================================================
// Subcommand 4: rich-rules (Item 5 & Item 6 overrides.bin stats)
// ============================================================================

/// Deterministic 10k-rule custom list with realistic modifiers using RFC 5737 documentation IPs
/// and valid per-token `$client='a'|'b'` syntax (`crates/picket-rules/src/modifiers.rs:189`).
/// - `with_entities`: includes 8 PSL wildcard `$denyallow` entities (`google.*`, etc.).
/// - `unique_denyallow`: when false (representative shared-rule list), `$denyallow` exceptions
///   reuse a bounded pool so `RichBuilder` deduplication works as designed; when true (high-
///   cardinality stress list), each rule carries a distinct `$denyallow` name.
fn build_custom_10k_rich_rules(with_entities: bool, unique_denyallow: bool) -> Vec<String> {
    let entities = ["google.*", "amazon.*", "facebook.*", "apple.*", "microsoft.*", "cloudflare.*", "akamai.*", "fastly.*"];
    let plain_da = ["google.com", "amazon.com", "facebook.com", "apple.com", "microsoft.com", "cloudflare.com", "akamai.net", "fastly.net"];
    let clients = ["192.0.2.10", "198.51.100.20", "203.0.113.0/24", "laptop-a", "tv-living"];
    let ctags = ["device_tv", "os_android", "user_child", "os_ios", "device_gameconsole"];
    let qtypes = ["A|AAAA", "HTTPS|SVCB", "A", "AAAA", "TXT", "MX"];
    let mut rules = Vec::with_capacity(10_000);
    for i in 0..10_000usize {
        let dom = format!("svc{i:05}.modtest{}.example", i % 97);
        let da_list = if with_entities { &entities } else { &plain_da };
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
            5 => format!("@@||exc{i:05}.modtest{}.example^$dnstype={}", i % 97, qtypes[i % qtypes.len()]),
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
    assert_eq!(rules.len(), 10_000);
    rules
}

fn rich_rules_cmd(args: &[String]) {
    let adguard_path = Path::new(&args[0]);
    let psl_path = Path::new(&args[1]);
    let old_hagezi_path = Path::new(&args[2]);
    let mut rounds = 15usize;
    let mut i = 3;
    while i < args.len() {
        if args[i] == "--rounds" {
            rounds = args[i + 1].parse().unwrap();
            i += 2;
        } else {
            panic!("unknown flag {}", args[i]);
        }
    }

    let psl_text = fs::read_to_string(psl_path).unwrap();
    let psl = PublicSuffixList::parse(&psl_text);
    let adguard_text = fs::read_to_string(adguard_path).unwrap();
    let adguard_lines: Vec<String> = adguard_text.lines().map(str::to_owned).collect();
    let custom_shared_ent = build_custom_10k_rich_rules(true, false);
    let custom_shared_noent = build_custom_10k_rich_rules(false, false);
    let custom_unique_ent = build_custom_10k_rich_rules(true, true);
    let custom_unique_noent = build_custom_10k_rich_rules(false, true);
    let hagezi_text = fs::read_to_string(old_hagezi_path).unwrap();
    let hagezi_lines: Vec<String> = hagezi_text.lines().map(str::to_owned).collect();

    // Also construct HaGeZi Ultimate + AdGuard @@ exceptions, and HaGeZi Ultimate + custom 10k.
    let adguard_exceptions: Vec<String> = adguard_lines
        .iter()
        .filter(|l| l.starts_with("@@"))
        .cloned()
        .collect();
    let mut hagezi_plus_adguard_exc = hagezi_lines.clone();
    hagezi_plus_adguard_exc.extend(adguard_exceptions.iter().cloned());

    let mut hagezi_plus_custom10k = hagezi_lines.clone();
    hagezi_plus_custom10k.extend(custom_shared_ent.iter().cloned());

    let hz = clk_tck();
    let mut rich_results = Vec::new();
    let mut override_results = Vec::new();

    for (name, lines, measure_rich_parse) in [
        ("adguard_dns_filter", &adguard_lines, true),
        ("custom_10k_shared_with_psl_entities", &custom_shared_ent, true),
        ("custom_10k_shared_no_entities", &custom_shared_noent, true),
        ("custom_10k_unique_da_with_psl_entities", &custom_unique_ent, true),
        ("custom_10k_unique_da_no_entities", &custom_unique_noent, true),
        ("hagezi_ultimate_plus_adguard_exc", &hagezi_plus_adguard_exc, false),
        ("hagezi_ultimate_plus_custom_10k", &hagezi_plus_custom10k, false),
    ] {
        let parse_cfg = ParseConfig::new(
            Format::Adblock,
            DomainsAs::Exact,
            parse_rfc3339("2026-11-28T15:57:40Z").unwrap(),
        );
        let joined = lines.join("\n");
        let mut parsed = Vec::new();
        parse_lines(joined.as_bytes(), &parse_cfg, |e| parsed.push(e.rule)).unwrap();
        let compiled = compile_rules(&parsed, &CompileOptions::new(BundlePurpose::Block, Some(&psl)));
        let mut opts = BuildOptions::new(name, BundlePurpose::Block);
        opts.max_shard_keys = 16_384;
        let built = build(&compiled, &opts).unwrap();

        let rich_id = built.head.segment(RICH).unwrap();
        let rich_bytes = &built.blobs[rich_id];
        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        gz_enc.write_all(rich_bytes).unwrap();
        let rich_gz_len = gz_enc.finish().unwrap().len();

        // Measure overrides.bin stats (Item 6)
        let ov_info = if let Some(ov_ref) = &built.head.overrides {
            let ov_blob = &built.blobs[&ov_ref.blob];
            let loaded = OverridesPart::load_within(
                std::sync::Arc::from(name),
                ov_ref,
                ov_blob,
                built.head.hash_seed,
                &Allowance::new(128 << 20),
            )
            .unwrap();
            json!({
                "blob_bytes": ov_blob.len(),
                "head_ram_hint": ov_ref.ram,
                "head_scratch_hint": ov_ref.scratch,
                "loaded_memory_usage": loaded.memory_usage(),
                "pattern_cost": ov_ref.pattern_cost,
                "entities": ov_ref.entities,
                "override_keys": loaded.key_count(),
                "override_ip_runs": loaded.run_counts(),
                "override_rich_rules": loaded.rich().rule_count(),
                "has_answers": built.head.has_answers,
            })
        } else {
            json!(null)
        };
        override_results.push(json!({
            "bundle": name,
            "input_lines": lines.len(),
            "parsed_rules": parsed.len(),
            "compiled_keys": compiled.keys.len(),
            "compiled_patterns": compiled.patterns.len(),
            "overrides": ov_info,
        }));

        if measure_rich_parse {
            let mut seg_opt = None;
            let alloc = allocation_counter::measure(|| {
                seg_opt = Some(RichSegment::from_bytes(rich_bytes).unwrap());
            });
            let seg = seg_opt.unwrap();
            let charged = seg.memory_usage();
            let rule_count = seg.rule_count();
            let set_count = seg.set_count();
            let unlinked = seg.unlinked();
            let linked_entities = compiled.entities.len();
            drop(seg);

            let mut parse_ms = Vec::with_capacity(rounds);
            let mut parse_cpu_ms = Vec::with_capacity(rounds);
            let mut actual_parses = 0usize;
            allocation_counter::opt_out(|| {
                for _ in 0..rounds {
                    let c0 = proc_self_cpu_ticks();
                    let t0 = Instant::now();
                    let s = std::hint::black_box(RichSegment::from_bytes(rich_bytes).unwrap());
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    let c1 = proc_self_cpu_ticks();
                    assert_eq!(s.rule_count(), rule_count);
                    drop(s);
                    actual_parses += 1;
                    parse_ms.push(ms);
                    parse_cpu_ms.push((c1 - c0) as f64 / hz * 1000.0);
                }
            });

            let ratio = if rich_bytes.is_empty() {
                0.0
            } else {
                charged as f64 / rich_bytes.len() as f64
            };
            rich_results.push(json!({
                "fixture": name,
                "input_lines": lines.len(),
                "parsed_rules": parsed.len(),
                "compiled_rich_rules": rule_count,
                "compiled_rich_sets": set_count,
                "linked_entities": linked_entities,
                "unlinked_entities": unlinked,
                "rich_json_bytes": rich_bytes.len(),
                "rich_json_gzip_bytes": rich_gz_len,
                "charged_bytes": charged,
                "charged_to_json_ratio": ratio,
                "exceeds_2x_rule": ratio > 2.0,
                "peak_live_alloc_bytes": alloc.bytes_max,
                "total_allocations": alloc.count_total,
                "actual_parse_count": actual_parses,
                "parse_wall_ms": median_range(&parse_ms),
                "parse_cpu_ms": median_range(&parse_cpu_ms),
            }));
        }
    }

    let out = json!({
        "measurement": "rich_rules_and_overrides",
        "machine": machine_meta(),
        "rounds": rounds,
        "rich_rules": rich_results,
        "overrides": override_results,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

// ============================================================================
// Subcommand: physical-writes (#118)
// ============================================================================
//
// Replays a feed's revisions through core's compiler and compaction rules and writes every file
// the edge keeps for one bundle, as the edge writes it, so the block device's own counters (journal
// included) can be read around the run. One configuration per run; `run_physical_writes.sh` gives
// each run a fresh ext4 image on a loop device and reads the device's counters after unmounting it.

/// Production's default `max_shard_keys` (`BundleDef::default`, `BuildOptions::new`).
const PW_MAX_SHARD_KEYS: u64 = 1_000_000;
/// Core's age backstop: a base older than this is rebuilt.
const PW_AGE_S: i64 = 30 * 86_400;
/// Core's chain backstop: a shard with this many deltas is rebuilt.
const PW_CHAIN: u64 = 1000;

/// One revision as core's compiler places it: keys by part, and the head's other objects.
struct PwRevision {
    hot: BTreeMap<String, Value>,
    cold: BTreeMap<String, Value>,
    patterns: Blob,
    rich: Blob,
    segment_hints: BTreeMap<String, Hint>,
    overrides: Option<(Blob, OverridesRef)>,
    answers_digest: String,
    has_answers: bool,
}

/// Core's compile of one revision (`compile.rs` `build`, without writing the shards): parse,
/// compile, place by the feed's tier and prune, then the segments and `overrides.bin`.
fn pw_compile(text: &[u8], date: &str, cold_tier: bool, seed: u64) -> PwRevision {
    let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, parse_rfc3339(date).unwrap());
    let mut rules = Vec::new();
    parse_lines(text, &cfg, |e| rules.push(e.rule)).unwrap();
    let c = compile_rules(&rules, &CompileOptions::new(BundlePurpose::Block, None));
    assert!(c.ip_rules.is_empty(), "the replay writes no IP shards");
    let cold_part = |_: &str, _: Flags| Part::Cold;
    let part_of: Option<PartOf<'_>> = if cold_tier { Some(&cold_part) } else { None };
    let (placed, _) = place_and_prune(&c.keys, part_of, true);
    let mut rich = RichBuilder::new();
    rich.set_entities(c.entities.clone());
    let mut hot = BTreeMap::new();
    let mut cold = BTreeMap::new();
    for (k, (part, v)) in placed {
        let value = if v.rich.is_empty() {
            Value::flags_only(v.flags)
        } else {
            Value::new(v.flags | Flags::HAS_RICH, rich.set(&v.rich))
        };
        match part {
            Part::Hot => hot.insert(k, value),
            Part::Cold => cold.insert(k, value),
        };
    }
    let inputs: Vec<PatternInput> = c
        .patterns
        .iter()
        .map(|p| PatternInput {
            rich_set: p.spec.rich.as_ref().map(|r| rich.set(std::slice::from_ref(r))),
            spec: p.spec.clone(),
            admit: p.admit,
        })
        .collect();
    let seg = segments(&inputs, c.pattern_budget, &rich).unwrap();
    let keys: BTreeMap<&str, Value> = hot
        .iter()
        .chain(cold.iter())
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    let ov = overrides_of(
        BundlePurpose::Block,
        seed,
        &rich,
        keys.iter().map(|(k, v)| (k.as_bytes(), *v)),
        &inputs,
        &BTreeMap::new(),
    )
    .unwrap();
    PwRevision {
        segment_hints: segment_hints(&seg.patterns.bytes, &seg.rich.bytes).unwrap(),
        patterns: seg.patterns,
        rich: seg.rich,
        overrides: ov.file,
        answers_digest: ov.answers_digest,
        has_answers: ov.has_answers,
        hot,
        cold,
    }
}

/// The files the run has written, by path under its root, and the bytes written of each kind.
struct PwDisk {
    root: PathBuf,
    present: BTreeSet<String>,
    written: BTreeMap<&'static str, (u64, u64)>,
    deletes: u64,
}

impl PwDisk {
    /// Writes a file as the edge does (tmp → fsync → rename → directory fsync), unless the edge
    /// already has it: every file but `active.json` is named by its content.
    fn put(&mut self, kind: &'static str, rel: String, bytes: &[u8]) {
        if rel != "active.json" && self.present.contains(&rel) {
            return;
        }
        let path = self.root.join(&rel);
        let (dir, name) = (
            path.parent().unwrap(),
            path.file_name().unwrap().to_str().unwrap(),
        );
        atomic_write_synced(dir, name, bytes);
        self.present.insert(rel);
        let e = self.written.entry(kind).or_default();
        e.0 += bytes.len() as u64;
        e.1 += 1;
    }

    /// The edge's garbage collection: after an activation, files neither the active nor the
    /// previous head uses are deleted.
    fn gc(&mut self, keep: &BTreeSet<String>) {
        let gone: Vec<String> = self
            .present
            .iter()
            .filter(|p| *p != "active.json" && !keep.contains(*p))
            .cloned()
            .collect();
        for p in gone {
            fs::remove_file(self.root.join(&p)).unwrap();
            self.present.remove(&p);
            self.deletes += 1;
        }
    }
}

struct PwShard {
    row: SimShard,
    sref: ShardRef,
    /// Paths of the base's files and of each delta.
    files: Vec<String>,
}

struct PwPart {
    cold: bool,
    dir: ShardDir,
    next: u32,
    shards: BTreeMap<u32, PwShard>,
    rebuilds: BTreeMap<&'static str, u64>,
    deltas: u64,
}

struct PwCfg {
    cold_tier: bool,
    /// `Some(bits)`: a fixed partition of `1 << bits` shards that never splits or merges.
    fixed_bits: Option<u8>,
    budget_bytes: u64,
    exact: bool,
    legacy: bool,
}

/// Builds and writes one shard's base from the keys it holds at `seq` (its row's age is the
/// caller's to set).
fn pw_base(
    cfg: &PwCfg,
    cold: bool,
    shard: u32,
    keys: &[(&str, Value)],
    seed: u64,
    seq: u64,
    disk: &mut PwDisk,
) -> PwShard {
    let mut files = Vec::new();
    let (id, checksum, cost) = if !cold {
        let mut w = HotBaseWriter::new("b", shard, seed);
        for (k, v) in keys {
            w.insert(k.as_bytes(), *v).unwrap();
        }
        let base = w.finish().unwrap();
        for b in std::iter::once(&base.manifest).chain(base.files.iter().map(|(_, b)| b)) {
            let rel = format!("bundles/b/blobs/{}", b.id);
            disk.put("hot_base", rel.clone(), &b.bytes);
            files.push(rel);
        }
        (base.id().to_owned(), base.checksum, base.cost())
    } else {
        let mut w = ColdBaseWriter::new("b", shard, seed);
        for (k, v) in keys {
            w.insert(k.as_bytes(), *v).unwrap();
        }
        let base = w.finish().unwrap();
        if cfg.legacy {
            // Legacy codec-1 pages, with the same filter; its manifest names pages and filter.
            let ks: Vec<&[u8]> = keys.iter().map(|(k, _)| k.as_bytes()).collect();
            let identity = (u128::from(seq) << 32) | u128::from(shard) | (1 << 127);
            let (pages, _) = write_legacy_codec1_pages(&ks, seed, shard, identity);
            let bf8 = base.file(COLD_BF8).unwrap();
            let pages_id = blake3::hash(&pages).to_hex().to_string();
            let man = serde_json::to_vec(&json!({
                "format": 1,
                "files": {
                    "cold.pages": {"blob": pages_id, "size": pages.len()},
                    "cold.bf8": {"blob": bf8.id, "size": bf8.bytes.len()},
                }
            }))
            .unwrap();
            let man_id = blake3::hash(&man).to_hex().to_string();
            for (id, b) in [
                (&man_id, man.as_slice()),
                (&pages_id, pages.as_slice()),
                (&bf8.id, bf8.bytes.as_slice()),
            ] {
                let rel = format!("bundles/b/cold/{id}");
                disk.put("cold_base", rel.clone(), b);
                files.push(rel);
            }
            (man_id, base.checksum, base.cost())
        } else {
            for b in std::iter::once(&base.manifest).chain(base.files.iter().map(|(_, b)| b)) {
                let rel = format!("bundles/b/cold/{}", b.id);
                disk.put("cold_base", rel.clone(), &b.bytes);
                files.push(rel);
            }
            (base.id().to_owned(), base.checksum, base.cost())
        }
    };
    PwShard {
        row: SimShard::default(),
        sref: ShardRef {
            shard,
            base: id,
            seq,
            checksum,
            deltas: Vec::new(),
            base_seq: seq,
            ram: cost.ram,
            scratch: cost.scratch,
        },
        files,
    }
}

/// Builds and writes one shard's delta, and adds it to the shard's chain and overlay.
fn pw_delta(
    cfg: &PwCfg,
    cold: bool,
    s: &mut PwShard,
    changes: &[KeyChange],
    seq: u64,
    created_at: &str,
    disk: &mut PwDisk,
) {
    let (bytes, dref, new_checksum) = if cold && cfg.legacy {
        // The legacy JSON-lines delta the codec-1 runs of §7 item 2 wrote.
        let ops: Vec<KeyOp> = changes
            .iter()
            .map(|c| match c.new {
                Some(value) => KeyOp::Upsert {
                    key: c.key.clone(),
                    value,
                },
                None => KeyOp::Delete { key: c.key.clone() },
            })
            .collect();
        let h = DeltaHeader {
            bundle: "b".into(),
            shard: None,
            cold_shard: Some(s.sref.shard),
            ip_shard: None,
            base: s.sref.base.clone(),
            seq,
            prev_checksum: s.sref.checksum,
            mid_checksum: None,
            new_checksum: s.sref.checksum,
            created_at: created_at.into(),
        };
        let bytes = write_key_delta(&h, &ops);
        let blob = Blob::new(bytes);
        let r = blob.delta_ref(seq, ops.len() as u32, blob.bytes.len() as u64);
        (blob, r, s.sref.checksum)
    } else {
        let d = key_delta(
            &DeltaTarget {
                bundle: "b",
                base: &s.sref.base,
                seq,
                prev: s.sref.checksum,
                created_at,
            },
            if cold { PartKind::Cold } else { PartKind::Hot },
            s.sref.shard,
            changes,
        )
        .unwrap();
        let r = d.reference();
        (d.blob, r, d.header.new_checksum)
    };
    let rel = format!("bundles/b/{}/{}", if cold { "cold" } else { "blobs" }, bytes.id);
    disk.put(
        if cold { "cold_delta" } else { "hot_delta" },
        rel.clone(),
        &bytes.bytes,
    );
    s.files.push(rel);
    s.sref.deltas.push(dref);
    s.sref.seq = seq;
    s.sref.checksum = new_checksum;
    for c in changes {
        if s.row.touched_keys.insert(c.key.clone()) {
            s.row.overlay_entries += 1;
            s.row.overlay_key_bytes += c.key.len() as u64;
        }
    }
    s.row.deltas += 1;
}

fn pw_fixed_dir(bits: u8) -> ShardDir {
    let entries = (0..1u32 << bits)
        .map(|i| ShardEntry {
            prefix: i,
            prefix_bits: bits,
            shard: i,
        })
        .collect();
    ShardDir::new(entries).unwrap()
}

/// Keys by shard.
fn pw_by_shard<'k>(
    dir: &ShardDir,
    seed: u64,
    keys: &'k BTreeMap<String, Value>,
) -> BTreeMap<u32, Vec<(&'k str, Value)>> {
    let mut out: BTreeMap<u32, Vec<(&str, Value)>> = BTreeMap::new();
    for e in dir.entries() {
        out.insert(e.shard, Vec::new());
    }
    for (k, v) in keys {
        out.entry(dir.shard_of(KeyHash::of(seed, k.as_bytes())))
            .or_default()
            .push((k.as_str(), *v));
    }
    out
}

/// The changed keys between two revisions' keys, by shard.
fn pw_changes(
    dir: &ShardDir,
    seed: u64,
    old: &BTreeMap<String, Value>,
    new: &BTreeMap<String, Value>,
) -> BTreeMap<u32, Vec<KeyChange>> {
    let mut out: BTreeMap<u32, Vec<KeyChange>> = BTreeMap::new();
    let mut push = |k: &str, o: Option<Value>, n: Option<Value>| {
        out.entry(dir.shard_of(KeyHash::of(seed, k.as_bytes())))
            .or_default()
            .push(KeyChange {
                key: k.as_bytes().to_vec(),
                old: o,
                new: n,
            });
    };
    let (mut a, mut b) = (old.iter().peekable(), new.iter().peekable());
    loop {
        match (a.peek(), b.peek()) {
            (None, None) => break,
            (Some((ka, va)), Some((kb, vb))) if ka == kb => {
                if va != vb {
                    push(ka, Some(**va), Some(**vb));
                }
                a.next();
                b.next();
            }
            (Some((ka, va)), Some((kb, _))) if ka < kb => {
                push(ka, Some(**va), None);
                a.next();
            }
            (Some((ka, va)), None) => {
                push(ka, Some(**va), None);
                a.next();
            }
            (_, Some((kb, vb))) => {
                push(kb, None, Some(**vb));
                b.next();
            }
        }
    }
    out
}

fn pw_part_keys(rev: &PwRevision, cold: bool) -> &BTreeMap<String, Value> {
    if cold { &rev.cold } else { &rev.hot }
}

fn physical_writes_cmd(args: &[String]) {
    let history_json = Path::new(&args[0]);
    let revs_dir = Path::new(&args[1]);
    let root = PathBuf::from(&args[2]);
    let mut cfg = PwCfg {
        cold_tier: false,
        fixed_bits: None,
        budget_bytes: 16 << 20,
        exact: true,
        legacy: false,
    };
    let mut block_dev: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut i = 3;
    while i < args.len() {
        let v = args.get(i + 1).map(String::as_str).unwrap_or("");
        match args[i].as_str() {
            "--tier" => {
                cfg.cold_tier = match v {
                    "hot" => false,
                    "cold" => true,
                    _ => panic!("--tier hot|cold"),
                }
            }
            "--layout" => {
                cfg.fixed_bits = match v {
                    "split" => None,
                    _ => {
                        let n: u32 = v
                            .strip_prefix("fixed")
                            .and_then(|n| n.parse().ok())
                            .expect("--layout split|fixedN");
                        assert!(
                            n.is_power_of_two() && (2..=256).contains(&n),
                            "fixedN: N a power of two, 2-256"
                        );
                        Some(n.trailing_zeros() as u8)
                    }
                }
            }
            "--budget-mib" => cfg.budget_bytes = v.parse::<u64>().unwrap() << 20,
            "--overlay" => {
                cfg.exact = match v {
                    "exact" => true,
                    "slot" => false,
                    _ => panic!("--overlay exact|slot"),
                }
            }
            "--codec" => {
                cfg.legacy = match v {
                    "front" => false,
                    "legacy" => true,
                    _ => panic!("--codec front|legacy"),
                }
            }
            "--block-dev" => block_dev = Some(v.to_owned()),
            "--revisions" => limit = Some(v.parse().unwrap()),
            other => panic!("unknown flag {other}"),
        }
        i += 2;
    }
    let manifest: Json = serde_json::from_slice(&fs::read(history_json).unwrap()).unwrap();
    let mut commits: Vec<&Json> = manifest["commits"].as_array().unwrap().iter().collect();
    if let Some(n) = limit {
        commits.truncate(n);
    }
    assert!(commits.len() >= 2);
    for d in ["bundles/b/heads", "bundles/b/blobs", "bundles/b/cold"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    let sync_fs = || {
        assert!(
            Command::new("sync")
                .arg("-f")
                .arg(&root)
                .status()
                .unwrap()
                .success()
        );
    };
    let dev_sectors = || block_dev.as_deref().and_then(block_dev_sectors_written);
    sync_fs();
    let dev_start = dev_sectors();
    let t0 = Instant::now();
    let seed = bundle_hash_seed("b");
    let mut disk = PwDisk {
        root: root.clone(),
        present: BTreeSet::new(),
        written: BTreeMap::new(),
        deletes: 0,
    };
    let new_part = |cold: bool| {
        let (dir, next) = match cfg.fixed_bits {
            Some(bits) => (pw_fixed_dir(bits), 1u32 << bits),
            None => (ShardDir::single(0), 1),
        };
        PwPart {
            cold,
            dir,
            next,
            shards: BTreeMap::new(),
            rebuilds: BTreeMap::new(),
            deltas: 0,
        }
    };
    let mut parts = [new_part(false), new_part(true)];
    let mut prev: Option<PwRevision> = None;
    let mut keep_prev: BTreeSet<String> = BTreeSet::new();
    let mut prev_head = String::new();
    let mut peak_overlay = 0u64;
    let mut budget_events = 0u64;
    let mut dev_after_first = None;
    let mut first_keys = (0usize, 0usize);
    let mut compile_s = 0f64;
    for (seq, c) in commits.iter().enumerate() {
        let seq = seq as u64;
        let date = c["date"].as_str().unwrap();
        let now = parse_iso_days(date);
        let text = fs::read(revs_dir.join(c["file"].as_str().unwrap())).unwrap();
        let tc = Instant::now();
        let rev = pw_compile(&text, date, cfg.cold_tier, seed);
        compile_s += tc.elapsed().as_secs_f64();
        drop(text);
        if seq == 0 {
            first_keys = (rev.hot.len(), rev.cold.len());
        }
        // Which shards rebuild their base, which get a delta, and their changes.
        let mut plans: Vec<(BTreeSet<u32>, BTreeMap<u32, Vec<KeyChange>>)> = Vec::new();
        for part in &mut parts {
            let keys = pw_part_keys(&rev, part.cold);
            // A cold part exists from the first revision with cold keys (the hot part always).
            if part.cold && part.shards.is_empty() && keys.is_empty() {
                plans.push((BTreeSet::new(), BTreeMap::new()));
                continue;
            }
            let mut rebuild: BTreeSet<u32> = BTreeSet::new();
            if part.shards.is_empty() {
                if cfg.fixed_bits.is_none() {
                    let mut hist = Histogram::default();
                    for k in keys.keys() {
                        hist.add(KeyHash::of(seed, k.as_bytes()));
                    }
                    let p = plan_shards(&ShardDir::single(0), &hist, PW_MAX_SHARD_KEYS, 1).unwrap();
                    part.dir = p.dir;
                    part.next = part.dir.max_shard() + 1;
                }
                rebuild.extend(part.dir.entries().iter().map(|e| e.shard));
                *part.rebuilds.entry("first").or_default() += rebuild.len() as u64;
                plans.push((rebuild, BTreeMap::new()));
                continue;
            }
            if cfg.fixed_bits.is_none() {
                let mut hist = Histogram::default();
                for k in keys.keys() {
                    hist.add(KeyHash::of(seed, k.as_bytes()));
                }
                let p = plan_shards(&part.dir, &hist, PW_MAX_SHARD_KEYS, part.next).unwrap();
                for e in p.dir.entries() {
                    if !part.shards.contains_key(&e.shard) {
                        rebuild.insert(e.shard);
                        *part.rebuilds.entry("split_merge").or_default() += 1;
                    }
                }
                part.dir = p.dir;
                part.next = part.next.max(part.dir.max_shard() + 1);
                let live: BTreeSet<u32> = part.dir.entries().iter().map(|e| e.shard).collect();
                part.shards.retain(|s, _| live.contains(s));
            }
            let old = pw_part_keys(prev.as_ref().unwrap(), part.cold);
            let changes = pw_changes(&part.dir, seed, old, keys);
            for e in part.dir.entries() {
                let sh = e.shard;
                if rebuild.contains(&sh) {
                    continue;
                }
                let s = &part.shards[&sh];
                let ops = changes.get(&sh).map_or(0, |c| c.len() as u64);
                let reason = if s.row.created_at_s < now - PW_AGE_S {
                    Some("age")
                } else if s.row.deltas + 1 > PW_CHAIN {
                    Some("chain")
                } else if ops > MAX_OPS as u64 || s.row.overlay_entries + ops > MAX_OVERLAY_ENTRIES as u64 {
                    Some("cap")
                } else {
                    None
                };
                if let Some(r) = reason {
                    rebuild.insert(sh);
                    *part.rebuilds.entry(r).or_default() += 1;
                }
            }
            plans.push((rebuild, changes));
        }
        // The overlay budget: past it, the largest overlays (both parts) rebuild first.
        let mut cands: Vec<(u64, usize, u32)> = Vec::new();
        let mut total = 0u64;
        for (pi, part) in parts.iter().enumerate() {
            let (rebuild, changes) = &plans[pi];
            for (sh, s) in &part.shards {
                if rebuild.contains(sh) || !part.dir.entries().iter().any(|e| e.shard == *sh) {
                    continue;
                }
                let mut r = SimShard {
                    overlay_entries: s.row.overlay_entries,
                    overlay_key_bytes: s.row.overlay_key_bytes,
                    ..Default::default()
                };
                if let Some(ch) = changes.get(sh) {
                    r.overlay_entries += ch.len() as u64;
                    r.overlay_key_bytes += ch.iter().map(|c| c.key.len() as u64).sum::<u64>();
                }
                let b = r.overlay_bytes(cfg.exact);
                if b > 0 {
                    total += b;
                    cands.push((b, pi, *sh));
                }
            }
        }
        peak_overlay = peak_overlay.max(total);
        if total > cfg.budget_bytes {
            budget_events += 1;
            cands.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
            let mut cur = total;
            for (b, pi, sh) in cands {
                if cur <= cfg.budget_bytes {
                    break;
                }
                plans[pi].0.insert(sh);
                *parts[pi].rebuilds.entry("budget").or_default() += 1;
                cur -= b;
            }
        }
        // Write the version: bases, deltas, segments, overrides.bin, the head, active.json.
        for (pi, part) in parts.iter_mut().enumerate() {
            let (rebuild, changes) = &plans[pi];
            if !rebuild.is_empty() {
                let by_shard = pw_by_shard(&part.dir, seed, pw_part_keys(&rev, part.cold));
                for sh in rebuild {
                    let mut s = pw_base(&cfg, part.cold, *sh, &by_shard[sh], seed, seq, &mut disk);
                    s.row.created_at_s = now;
                    part.shards.insert(*sh, s);
                }
            }
            for (sh, ch) in changes {
                if rebuild.contains(sh) {
                    continue;
                }
                let s = part.shards.get_mut(sh).unwrap();
                pw_delta(&cfg, part.cold, s, ch, seq, date, &mut disk);
                part.deltas += 1;
            }
        }
        let mut keep: BTreeSet<String> = BTreeSet::new();
        for (kind, b) in [("segment", &rev.patterns), ("segment", &rev.rich)] {
            let rel = format!("bundles/b/blobs/{}", b.id);
            disk.put(kind, rel.clone(), &b.bytes);
            keep.insert(rel);
        }
        if let Some((b, _)) = &rev.overrides {
            let rel = format!("bundles/b/blobs/{}", b.id);
            disk.put("overrides", rel.clone(), &b.bytes);
            keep.insert(rel);
        }
        for part in &parts {
            for s in part.shards.values() {
                keep.extend(s.files.iter().cloned());
            }
        }
        let [hot, cold] = &parts;
        let head = Head {
            bundle: "b".into(),
            format: picket_bundle::FORMAT,
            hash_seed: seed,
            shard_dir: hot.dir.entries().to_vec(),
            shards: hot.shards.values().map(|s| s.sref.clone()).collect(),
            cold_shard_dir: if cold.shards.is_empty() {
                Vec::new()
            } else {
                cold.dir.entries().to_vec()
            },
            cold_shards: cold.shards.values().map(|s| s.sref.clone()).collect(),
            ip_shards: Vec::new(),
            segments: [
                (PATTERNS.to_owned(), rev.patterns.id.clone()),
                (RICH.to_owned(), rev.rich.id.clone()),
            ]
            .into_iter()
            .collect(),
            segment_hints: rev.segment_hints.clone(),
            ip_pattern_classes: Vec::new(),
            feed_runs: [("hagezi".to_owned(), seq + 1)].into_iter().collect(),
            issued_at: date.to_owned(),
            purpose: BundlePurpose::Block,
            max_shard_keys: if cfg.fixed_bits.is_some() {
                0
            } else {
                PW_MAX_SHARD_KEYS
            },
            next_shard: hot.next,
            next_cold_shard: if cold.shards.is_empty() { 0 } else { cold.next },
            overrides: rev.overrides.as_ref().map(|(_, r)| r.clone()),
            answers_digest: rev.answers_digest.clone(),
            has_answers: rev.has_answers,
        };
        let (hb, head_id) = head.to_blob();
        let rel = format!("bundles/b/heads/{head_id}.json");
        disk.put("head", rel.clone(), &hb);
        keep.insert(rel);
        let active = serde_json::to_vec(&json!({
            "format": 1,
            "bundles": {"b": {"head": head_id, "previous": prev_head}},
        }))
        .unwrap();
        disk.put("active_json", "active.json".to_owned(), &active);
        let mut both = keep.clone();
        both.extend(keep_prev.iter().cloned());
        disk.gc(&both);
        keep_prev = keep;
        prev_head = head_id;
        prev = Some(rev);
        if seq == 0 {
            sync_fs();
            dev_after_first = dev_sectors();
        }
    }
    sync_fs();
    let dev_end = dev_sectors();
    let elapsed = t0.elapsed().as_secs_f64();
    let first = commits.first().unwrap();
    let last = commits.last().unwrap();
    let span_days = (parse_iso_days(last["date"].as_str().unwrap())
        - parse_iso_days(first["date"].as_str().unwrap())) as f64
        / 86_400.0;
    let sectors = |a: Option<u64>, b: Option<u64>| match (a, b) {
        (Some(a), Some(b)) => Some((b - a) * 512),
        _ => None,
    };
    let part_json = |p: &PwPart| {
        json!({
            "shards_end": p.shards.len(),
            "rebuilds": p.rebuilds,
            "deltas": p.deltas,
        })
    };
    let last_rev = prev.unwrap();
    let out = json!({
        "measurement": "physical_writes",
        "config": {
            "tier": if cfg.cold_tier { "cold" } else { "hot" },
            "layout": cfg.fixed_bits.map_or("split".to_owned(), |b| format!("fixed{}", 1u32 << b)),
            "max_shard_keys": if cfg.fixed_bits.is_some() { 0 } else { PW_MAX_SHARD_KEYS },
            "overlay_budget_mib": cfg.budget_bytes >> 20,
            "overlay": if cfg.exact { "exact" } else { "slot" },
            "cold_codec": if cfg.legacy { "legacy" } else { "front" },
        },
        "history": {
            "revisions": commits.len(),
            "first_sha": first["sha"],
            "last_sha": last["sha"],
            "span_days": span_days,
            "keys_first": {"hot": first_keys.0, "cold": first_keys.1},
            "keys_last": {"hot": last_rev.hot.len(), "cold": last_rev.cold.len()},
        },
        "hot": part_json(&parts[0]),
        "cold": part_json(&parts[1]),
        "budget_events": budget_events,
        "peak_overlay_bytes": peak_overlay,
        "logical": disk.written.iter().map(|(k, (b, f))| (k.to_string(), json!({"bytes": b, "files": f}))).collect::<serde_json::Map<_, _>>(),
        "logical_total_bytes": disk.written.values().map(|(b, _)| b).sum::<u64>(),
        "files_written": disk.written.values().map(|(_, f)| f).sum::<u64>(),
        "files_deleted": disk.deletes,
        "block_dev": block_dev,
        "dev_write_bytes_first_revision": sectors(dev_start, dev_after_first),
        "dev_write_bytes_total_before_unmount": sectors(dev_start, dev_end),
        "compile_s": compile_s,
        "elapsed_s": elapsed,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("arm-cold-probe") => arm_cold_probe_cmd(&args[1..]),
        Some("compaction-ssd") => compaction_ssd_cmd(&args[1..]),
        Some("physical-writes") => physical_writes_cmd(&args[1..]),
        Some("ip-deltas") => ip_deltas_cmd(&args[1..]),
        Some("rich-rules") => rich_rules_cmd(&args[1..]),
        _ => panic!(
            "usage: plan153_bundle_measure <arm-cold-probe|compaction-ssd|ip-deltas|physical-writes|rich-rules> ..."
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BdiSysfsRoots, OpenedTargetDir, RunScratchDir, atomic_write_synced, find_visible_mount,
        resolve_read_ahead_kib_for_opened_dir,
    };
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    fn open_with_dev(dir: &Path, mount_id: u64, major: u32, minor: u32) -> OpenedTargetDir {
        let mut opened = OpenedTargetDir::open(dir).unwrap();
        opened.mount_id = mount_id;
        opened.major = major;
        opened.minor = minor;
        opened
    }

    fn resolve_test_bdi(
        run_dir: &Path,
        mount_id: u64,
        major: u32,
        minor: u32,
        roots: &BdiSysfsRoots,
        fd_btrfs_fsid: Option<Result<&str, &str>>,
        mp_btrfs_fsid: Option<Result<&str, &str>>,
    ) -> Result<u32, String> {
        let opened = open_with_dev(run_dir, mount_id, major, minor);
        resolve_read_ahead_kib_for_opened_dir(&opened, roots, fd_btrfs_fsid, mp_btrfs_fsid)
    }

    fn make_roots(base: &Path) -> BdiSysfsRoots {
        let sys_class_bdi = base.join("sys/class/bdi");
        let sys_dev_block = base.join("sys/dev/block");
        let sys_fs_btrfs = base.join("sys/fs/btrfs");
        let mountinfo = base.join("proc/self/mountinfo");
        fs::create_dir_all(&sys_class_bdi).unwrap();
        fs::create_dir_all(&sys_dev_block).unwrap();
        fs::create_dir_all(&sys_fs_btrfs).unwrap();
        fs::create_dir_all(mountinfo.parent().unwrap()).unwrap();
        fs::write(&mountinfo, "").unwrap();
        BdiSysfsRoots {
            sys_class_bdi,
            sys_dev_block,
            sys_fs_btrfs,
            mountinfo,
        }
    }

    fn escape_mountinfo(p: &Path) -> String {
        p.to_str()
            .unwrap()
            .replace('\\', "\\134")
            .replace(' ', "\\040")
            .replace('\t', "\\011")
            .replace('\n', "\\012")
    }

    #[test]
    fn bdi_read_ahead_whole_disk_and_stacked_dm() {
        let scratch = RunScratchDir::new_in(&std::env::temp_dir(), "bdi-whole-dm");
        let base = scratch.path();
        let roots = make_roots(base);
        let run_whole = base.join("run_whole");
        let run_dm = base.join("run_dm");
        fs::create_dir_all(&run_whole).unwrap();
        fs::create_dir_all(&run_dm).unwrap();

        fs::write(
            &roots.mountinfo,
            format!(
                "1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n\
                 2 1 253:0 / {} rw,relatime - ext4 /dev/dm-0 rw\n",
                escape_mountinfo(&fs::canonicalize(&run_dm).unwrap()),
            ),
        )
        .unwrap();

        // Whole disk nvme0n1 (259:0) directly in /sys/class/bdi/259:0/read_ahead_kb.
        let bdi_259_0 = base.join("sys/devices/virtual/bdi/259:0");
        fs::create_dir_all(&bdi_259_0).unwrap();
        fs::write(bdi_259_0.join("read_ahead_kb"), "128\n").unwrap();
        symlink(&bdi_259_0, roots.sys_class_bdi.join("259:0")).unwrap();
        assert_eq!(
            resolve_test_bdi(&run_whole, 1, 259, 0, &roots, None, None).unwrap(),
            128
        );

        // Stacked dm-0 (253:0) resolved through /sys/dev/block/253:0/bdi/read_ahead_kb.
        let dm0 = base.join("sys/devices/virtual/block/dm-0");
        let bdi_253_0 = base.join("sys/devices/virtual/bdi/253:0");
        fs::create_dir_all(&dm0).unwrap();
        fs::create_dir_all(&bdi_253_0).unwrap();
        fs::write(bdi_253_0.join("read_ahead_kb"), "512\n").unwrap();
        symlink(&bdi_253_0, dm0.join("bdi")).unwrap();
        symlink(&dm0, roots.sys_dev_block.join("253:0")).unwrap();
        assert_eq!(
            resolve_test_bdi(&run_dm, 2, 253, 0, &roots, None, None).unwrap(),
            512
        );

        // Mismatched `st_dev` against the visible mount fails closed!
        let err = resolve_test_bdi(&run_dm, 2, 259, 0, &roots, None, None).unwrap_err();
        assert!(
            err.contains("does not match opened directory st_dev"),
            "expected visible-mount st_dev mismatch error, got: {err}"
        );

        // Mismatched parent `mount_id=1` on `/run_dm` when child mount `2` covers `/run_dm` fails closed!
        let err = resolve_test_bdi(&run_dm, 1, 259, 0, &roots, None, None).unwrap_err();
        assert!(
            err.contains("disagrees with visible child mount"),
            "expected mount_id child mismatch error, got: {err}"
        );

        // Live `/proc/self/fdinfo/<fd>` `mnt_id` resolves directly against real `/proc/self/mountinfo`!
        let live_opened = OpenedTargetDir::open(&run_whole).unwrap();
        let live_mount =
            find_visible_mount(&live_opened.path, live_opened.mount_id, Path::new("/proc/self/mountinfo"))
                .unwrap();
        assert_eq!(live_mount.mount_id, live_opened.mount_id);
        live_opened.verify_path_matches_opened(&run_whole).unwrap();
    }

    #[test]
    fn bdi_read_ahead_ext4_partition_resolves_parent_whole_disk() {
        let scratch = RunScratchDir::new_in(&std::env::temp_dir(), "bdi-ext4-part");
        let base = scratch.path();
        let roots = make_roots(base);
        let run_dir = base.join("run");
        fs::create_dir_all(&run_dir).unwrap();

        fs::write(
            &roots.mountinfo,
            format!(
                "1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n\
                 2 1 259:1 / {} rw,relatime - ext4 /dev/nvme0n1p1 rw\n",
                escape_mountinfo(&fs::canonicalize(&run_dir).unwrap()),
            ),
        )
        .unwrap();

        // Kernel-shaped NVMe partition: /sys/dev/block/259:1 -> .../nvme0n1/nvme0n1p1
        // with NO /sys/class/bdi/259:1 entry!
        let disk_dir = base.join("sys/devices/pci0000:00/0000:04:00.0/nvme/nvme0/nvme0n1");
        let part_dir = disk_dir.join("nvme0n1p1");
        let bdi_259_0 = base.join("sys/devices/virtual/bdi/259:0");
        fs::create_dir_all(&part_dir).unwrap();
        fs::create_dir_all(&bdi_259_0).unwrap();
        fs::write(part_dir.join("partition"), "1\n").unwrap();
        fs::write(disk_dir.join("dev"), "259:0\n").unwrap();
        fs::write(bdi_259_0.join("read_ahead_kb"), "256\n").unwrap();
        symlink(&bdi_259_0, disk_dir.join("bdi")).unwrap();
        symlink(&part_dir, roots.sys_dev_block.join("259:1")).unwrap();

        assert_eq!(
            resolve_test_bdi(&run_dir, 2, 259, 1, &roots, None, None).unwrap(),
            256
        );

        // Even if parent disk's `bdi` symlink is absent, parent `dev` -> `/sys/class/bdi/259:0`
        // resolves cleanly.
        fs::remove_file(disk_dir.join("bdi")).unwrap();
        fs::write(bdi_259_0.join("read_ahead_kb"), "1024\n").unwrap();
        symlink(&bdi_259_0, roots.sys_class_bdi.join("259:0")).unwrap();
        assert_eq!(
            resolve_test_bdi(&run_dir, 2, 259, 1, &roots, None, None).unwrap(),
            1024
        );
    }

    #[test]
    fn bdi_read_ahead_btrfs_binds_opened_fd_fsid_resists_alias_retarget_and_redacts_errors() {
        let scratch = RunScratchDir::new_in(&std::env::temp_dir(), "bdi-btrfs");
        let base = scratch.path();
        let roots = make_roots(base);

        // Regression test: mountinfo records `/dev/mapper/pool` which has been RETARGETED to a
        // different Btrfs filesystem (`fsid_retargeted`, 4096 KiB), while the opened target
        // directory fd actually belongs to mounted device `0:42` and `fsid_actual` (128 KiB).
        let dev_dir = base.join("dev");
        let mapper_dir = dev_dir.join("mapper");
        fs::create_dir_all(&mapper_dir).unwrap();
        let dev_actual = dev_dir.join("nvme0n1p1");
        let dev_retargeted = dev_dir.join("dm-9");
        let dev_pool_alias = mapper_dir.join("pool");
        fs::write(&dev_actual, b"").unwrap();
        fs::write(&dev_retargeted, b"").unwrap();
        // Alias retargeted to `dm-9` (fsid_retargeted, 4096 KiB)!
        symlink(&dev_retargeted, &dev_pool_alias).unwrap();

        let mnt_actual = base.join("mnt/btrfs actual");
        let nested_subvol = mnt_actual.join("subvol/probe");
        fs::create_dir_all(&nested_subvol).unwrap();

        let mountinfo_txt = format!(
            "29 1 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n\
             101 29 0:42 /@actual {} rw,relatime shared:50 - btrfs {} rw,ssd,subvol=/@actual\n",
            escape_mountinfo(&fs::canonicalize(&mnt_actual).unwrap()),
            escape_mountinfo(&dev_pool_alias),
        );
        fs::write(&roots.mountinfo, mountinfo_txt).unwrap();

        let bdi_actual = base.join("sys/devices/virtual/bdi/btrfs-1");
        let bdi_retargeted = base.join("sys/devices/virtual/bdi/btrfs-2");
        fs::create_dir_all(&bdi_actual).unwrap();
        fs::create_dir_all(&bdi_retargeted).unwrap();
        fs::write(bdi_actual.join("read_ahead_kb"), "128\n").unwrap();
        fs::write(bdi_retargeted.join("read_ahead_kb"), "4096\n").unwrap();
        symlink(&bdi_actual, roots.sys_class_bdi.join("btrfs-1")).unwrap();
        symlink(&bdi_retargeted, roots.sys_class_bdi.join("btrfs-2")).unwrap();
        symlink(&bdi_actual, roots.sys_class_bdi.join("0:42")).unwrap();

        let fsid_actual_id = "11111111-1111-1111-1111-111111111111";
        let fsid_retargeted_id = "22222222-2222-2222-2222-222222222222";
        let fsid_actual = roots.sys_fs_btrfs.join(fsid_actual_id);
        let fsid_retargeted = roots.sys_fs_btrfs.join(fsid_retargeted_id);
        fs::create_dir_all(fsid_actual.join("devices/nvme0n1p1")).unwrap();
        fs::create_dir_all(fsid_retargeted.join("devices/dm-9")).unwrap();
        symlink(&bdi_actual, fsid_actual.join("bdi")).unwrap();
        symlink(&bdi_retargeted, fsid_retargeted.join("bdi")).unwrap();

        // 1) MUST select 128 KiB from opened-fd `fsid_actual` (NOT 4096 KiB from retargeted alias)!
        assert_eq!(
            resolve_test_bdi(
                &mnt_actual,
                101,
                0,
                42,
                &roots,
                Some(Ok(fsid_actual_id)),
                Some(Ok(fsid_actual_id)),
            )
            .unwrap(),
            128
        );
        // Nested subvolume (0:43 under mount 101 / 0:42) also resolves 128 KiB from fd-bound FSID!
        assert_eq!(
            resolve_test_bdi(
                &nested_subvol,
                101,
                0,
                43,
                &roots,
                Some(Ok(fsid_actual_id)),
                Some(Ok(fsid_actual_id)),
            )
            .unwrap(),
            128
        );

        // 2) Corrupt `read_ahead_kb` under `/sys/fs/btrfs/<FSID>/bdi/read_ahead_kb` MUST fail
        //    closed AND MUST NOT leak the raw FSID, private base path, or raw invalid value!
        fs::write(bdi_actual.join("read_ahead_kb"), "SECRET-BAD-RA-VALUE\n").unwrap();
        let err = resolve_test_bdi(
            &mnt_actual,
            101,
            0,
            42,
            &roots,
            Some(Ok(fsid_actual_id)),
            Some(Ok(fsid_actual_id)),
        )
        .unwrap_err();
        assert!(err.contains("invalid read_ahead_kb"), "unexpected error: {err}");
        assert!(err.contains("/sys/fs/btrfs/<fsid>/bdi/read_ahead_kb"), "unexpected error: {err}");
        assert!(!err.contains(fsid_actual_id), "FSID leaked in error: {err}");
        assert!(!err.contains("SECRET-BAD-RA-VALUE"), "raw value leaked in error: {err}");
        assert!(
            !err.contains(base.to_str().unwrap()),
            "private scratch path leaked in error: {err}"
        );
        fs::write(bdi_actual.join("read_ahead_kb"), "128\n").unwrap();

        // 2b) Unreadable `/sys/fs/btrfs/<FSID>/bdi/read_ahead_kb` MUST fail closed without leaking
        //     the raw FSID or private base path! Use a directory at `read_ahead_kb` (`EISDIR`) so
        //     this non-NotFound read error is deterministic even under `CAP_DAC_OVERRIDE`/root.
        let ra_path = bdi_actual.join("read_ahead_kb");
        fs::remove_file(&ra_path).unwrap();
        fs::create_dir(&ra_path).unwrap();
        let err = resolve_test_bdi(
            &mnt_actual,
            101,
            0,
            42,
            &roots,
            Some(Ok(fsid_actual_id)),
            Some(Ok(fsid_actual_id)),
        )
        .unwrap_err();
        fs::remove_dir(&ra_path).unwrap();
        fs::write(&ra_path, "128\n").unwrap();
        assert!(err.contains("/sys/fs/btrfs/<fsid>/bdi/read_ahead_kb"), "unexpected error: {err}");
        assert!(!err.contains(fsid_actual_id), "FSID leaked on unreadable read_ahead_kb: {err}");
        assert!(
            !err.contains(base.to_str().unwrap()),
            "private path leaked on unreadable read_ahead_kb: {err}"
        );

        // 3) Conflicting `0:42` vs fd-bound FSID BDI fails closed.
        let bdi_conflict = base.join("sys/devices/virtual/bdi/conflict");
        fs::create_dir_all(&bdi_conflict).unwrap();
        fs::write(bdi_conflict.join("read_ahead_kb"), "4096\n").unwrap();
        fs::remove_file(roots.sys_class_bdi.join("0:42")).unwrap();
        symlink(&bdi_conflict, roots.sys_class_bdi.join("0:42")).unwrap();
        let err = resolve_test_bdi(
            &mnt_actual,
            101,
            0,
            42,
            &roots,
            Some(Ok(fsid_actual_id)),
            Some(Ok(fsid_actual_id)),
        )
        .unwrap_err();
        assert!(err.contains("conflicting read_ahead_kb"), "unexpected error: {err}");
        assert!(!err.contains(fsid_actual_id), "FSID leaked in conflict error: {err}");
        fs::remove_file(roots.sys_class_bdi.join("0:42")).unwrap();

        // 4) Removing `/sys/fs/btrfs/<fsid>/bdi` and `0:42` MUST fail closed EVEN WHEN only a lone
        //    unbound `/sys/class/bdi/btrfs-2` entry remains!
        fs::remove_file(fsid_actual.join("bdi")).unwrap();
        fs::remove_file(roots.sys_class_bdi.join("btrfs-1")).unwrap();
        let err = resolve_test_bdi(
            &nested_subvol,
            101,
            0,
            43,
            &roots,
            Some(Ok(fsid_actual_id)),
            Some(Ok(fsid_actual_id)),
        )
        .unwrap_err();
        assert!(
            err.contains("unbound /sys/class/bdi/btrfs-* entries cannot prove correspondence"),
            "expected unbound btrfs-* refusal, got: {err}"
        );

        // 5) Legacy fallback to `0:<mount_minor>` for nested subvolume `0:43` succeeds ONLY when
        //    the visible mount point's FSID matches the opened fd's FSID; mismatch fails closed!
        symlink(&bdi_actual, roots.sys_class_bdi.join("0:42")).unwrap();
        assert_eq!(
            resolve_test_bdi(
                &nested_subvol,
                101,
                0,
                43,
                &roots,
                Some(Ok(fsid_actual_id)),
                Some(Ok(fsid_actual_id)),
            )
            .unwrap(),
            128
        );
        let err = resolve_test_bdi(
            &nested_subvol,
            101,
            0,
            43,
            &roots,
            Some(Ok(fsid_actual_id)),
            Some(Ok(fsid_retargeted_id)),
        )
        .unwrap_err();
        assert!(
            err.contains("visible btrfs mount point FSID disagrees"),
            "expected mount-point FSID mismatch refusal, got: {err}"
        );
        assert!(!err.contains(fsid_actual_id) && !err.contains(fsid_retargeted_id));

        // 6) Injected ioctl failure fails closed deterministically even if TMPDIR is on Btrfs,
        //    and real `OpenedDir::btrfs_fsid()` on guaranteed non-Btrfs `/proc` also fails closed.
        let err = resolve_test_bdi(
            &mnt_actual,
            101,
            0,
            42,
            &roots,
            Some(Err("injected BTRFS_IOC_FS_INFO ENOTTY")),
            None,
        )
        .unwrap_err();
        assert!(
            err.contains("injected BTRFS_IOC_FS_INFO ENOTTY"),
            "expected injected BTRFS_IOC_FS_INFO failure to propagate, got: {err}"
        );
        let proc_dir = super::OpenedTargetDir::open(Path::new("/proc")).expect("open /proc");
        let proc_err = proc_dir
            .btrfs_fsid()
            .expect_err("real BTRFS_IOC_FS_INFO ioctl must fail on non-Btrfs /proc");
        assert!(
            proc_err.contains("BTRFS_IOC_FS_INFO ioctl on opened probe directory failed"),
            "unexpected /proc BTRFS_IOC_FS_INFO error: {proc_err}"
        );
    }

    #[test]
    fn bdi_read_ahead_respects_overmounts_hidden_submounts_and_visible_tmpfs() {
        let scratch = RunScratchDir::new_in(&std::env::temp_dir(), "bdi-overmount");
        let base = scratch.path();
        let roots = make_roots(base);

        let dev_dir = base.join("dev");
        fs::create_dir_all(&dev_dir).unwrap();
        let dev_nvme = dev_dir.join("nvme0n1p1");
        fs::write(&dev_nvme, b"").unwrap();

        let mnt = base.join("mnt");
        let hidden_sub = mnt.join("sub");
        let probe_dir = hidden_sub.join("probe");
        fs::create_dir_all(&probe_dir).unwrap();
        let mnt_c = fs::canonicalize(&mnt).unwrap();
        let sub_c = fs::canonicalize(&hidden_sub).unwrap();

        // Prepare valid BDIs for the hidden Btrfs submount AND for tmpfs (0:65) AND for ext4 (259:1, 259:5).
        let bdi_btrfs = base.join("sys/devices/virtual/bdi/btrfs-9");
        let bdi_0_65 = base.join("sys/devices/virtual/bdi/0:65");
        let bdi_259_1 = base.join("sys/devices/virtual/bdi/259:1");
        let bdi_259_5 = base.join("sys/devices/virtual/bdi/259:5");
        for (d, val) in [
            (&bdi_btrfs, "256\n"),
            (&bdi_0_65, "128\n"),
            (&bdi_259_1, "256\n"),
            (&bdi_259_5, "512\n"),
        ] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("read_ahead_kb"), val).unwrap();
        }
        symlink(&bdi_0_65, roots.sys_class_bdi.join("0:65")).unwrap();
        symlink(&bdi_259_1, roots.sys_class_bdi.join("259:1")).unwrap();
        symlink(&bdi_259_5, roots.sys_class_bdi.join("259:5")).unwrap();
        let fsid_id = "44444444-4444-4444-4444-444444444444";
        let fsid = roots.sys_fs_btrfs.join(fsid_id);
        fs::create_dir_all(fsid.join("devices/nvme0n1p1")).unwrap();
        symlink(&bdi_btrfs, fsid.join("bdi")).unwrap();

        // Case 1: Parent-chained tmpfs overmount (40 on top of 20 at `/mnt`) hides deeper `/mnt/sub`
        // (mount 30, btrfs, child of 20)! Path `/mnt/sub/probe` MUST see visible `tmpfs` and fail closed!
        fs::write(
            &roots.mountinfo,
            format!(
                "10 1 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n\
                 20 10 259:1 / {} rw,relatime - ext4 /dev/nvme0n1p1 rw\n\
                 30 20 0:42 / {} rw,relatime - btrfs {} rw,ssd\n\
                 40 20 0:65 / {} rw,nosuid,nodev - tmpfs tmpfs rw\n",
                escape_mountinfo(&mnt_c),
                escape_mountinfo(&sub_c),
                escape_mountinfo(&dev_nvme),
                escape_mountinfo(&mnt_c),
            ),
        )
        .unwrap();
        for (mid, maj, min, expected_sub) in [
            (40, 0, 65, "non-block filesystem"),
            (30, 0, 42, "hidden beneath an overmount"),
            (20, 259, 1, "shadowed by an overmount"),
        ] {
            let err = resolve_test_bdi(
                &probe_dir,
                mid,
                maj,
                min,
                &roots,
                Some(Ok(fsid_id)),
                Some(Ok(fsid_id)),
            )
            .unwrap_err();
            assert!(
                err.contains(expected_sub),
                "parent-chained tmpfs overmount must reject mid={mid} ({maj}:{min}) with {expected_sub}, got: {err}"
            );
        }

        // Case 2: Sibling-parent tmpfs overmount (40 with parent 10 at `/mnt`) also hides deeper
        // `/mnt/sub` (mount 30, child of 20)!
        fs::write(
            &roots.mountinfo,
            format!(
                "10 1 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n\
                 20 10 259:1 / {} rw,relatime - ext4 /dev/nvme0n1p1 rw\n\
                 30 20 0:42 / {} rw,relatime - btrfs {} rw,ssd\n\
                 40 10 0:65 / {} rw,nosuid,nodev - tmpfs tmpfs rw\n",
                escape_mountinfo(&mnt_c),
                escape_mountinfo(&sub_c),
                escape_mountinfo(&dev_nvme),
                escape_mountinfo(&mnt_c),
            ),
        )
        .unwrap();
        let err = resolve_test_bdi(
            &probe_dir,
            40,
            0,
            65,
            &roots,
            Some(Ok(fsid_id)),
            Some(Ok(fsid_id)),
        )
        .unwrap_err();
        assert!(
            err.contains("non-block filesystem"),
            "sibling tmpfs overmount must fail as non-block, got: {err}"
        );
        let err = resolve_test_bdi(
            &probe_dir,
            30,
            0,
            42,
            &roots,
            Some(Ok(fsid_id)),
            Some(Ok(fsid_id)),
        )
        .unwrap_err();
        assert!(
            err.contains("hidden beneath an overmount"),
            "stale hidden submount id under sibling overmount must fail closed, got: {err}"
        );

        // Case 3: A block overmount (40, ext4 259:5 at `/mnt`) hiding deeper ext4 `/mnt/sub` (30, 259:1)
        // rejects hidden `30` and rejects `st_dev` mismatch on `40`, while resolving visible `40` (`259:5`, 512 KiB)!
        fs::write(
            &roots.mountinfo,
            format!(
                "10 1 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n\
                 20 10 259:1 / {} rw,relatime - ext4 /dev/nvme0n1p1 rw\n\
                 30 20 259:1 / {} rw,relatime - ext4 /dev/nvme0n1p1 rw\n\
                 40 20 259:5 / {} rw,relatime - ext4 /dev/nvme1n1 rw\n",
                escape_mountinfo(&mnt_c),
                escape_mountinfo(&sub_c),
                escape_mountinfo(&mnt_c),
            ),
        )
        .unwrap();
        let err = resolve_test_bdi(&probe_dir, 40, 259, 1, &roots, None, None).unwrap_err();
        assert!(
            err.contains("259:5") && err.contains("does not match opened directory st_dev"),
            "expected hidden submount mismatch against visible 259:5, got: {err}"
        );
        let err = resolve_test_bdi(&probe_dir, 30, 259, 1, &roots, None, None).unwrap_err();
        assert!(
            err.contains("hidden beneath an overmount"),
            "expected hidden mount_id refusal, got: {err}"
        );
        assert_eq!(
            resolve_test_bdi(&probe_dir, 40, 259, 5, &roots, None, None).unwrap(),
            512
        );

        // Case 4: A visible submount (50, btrfs) mounted ON TOP OF the tmpfs overmount (parent 40)
        // IS visible and resolves its fd-bound FSID BDI (256 KiB), whereas passing parent `40` on
        // `/mnt/sub/probe` fails closed as a mount_id mismatch!
        fs::write(
            &roots.mountinfo,
            format!(
                "10 1 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n\
                 20 10 259:1 / {} rw,relatime - ext4 /dev/nvme0n1p1 rw\n\
                 40 20 0:65 / {} rw,nosuid,nodev - tmpfs tmpfs rw\n\
                 50 40 0:42 / {} rw,relatime - btrfs {} rw,ssd\n",
                escape_mountinfo(&mnt_c),
                escape_mountinfo(&mnt_c),
                escape_mountinfo(&sub_c),
                escape_mountinfo(&dev_nvme),
            ),
        )
        .unwrap();
        assert_eq!(
            resolve_test_bdi(
                &probe_dir,
                50,
                0,
                42,
                &roots,
                Some(Ok(fsid_id)),
                Some(Ok(fsid_id)),
            )
            .unwrap(),
            256
        );
        let err = resolve_test_bdi(&probe_dir, 40, 0, 65, &roots, None, None).unwrap_err();
        assert!(
            err.contains("disagrees with visible child mount"),
            "parent mount_id on child submount path must fail closed, got: {err}"
        );
    }

    #[test]
    fn bdi_read_ahead_tolerates_non_utf8_mounts_and_chroot_external_parents_without_slash() {
        let scratch = RunScratchDir::new_in(&std::env::temp_dir(), "bdi-chroot-nonutf8");
        let base = scratch.path();
        let roots = make_roots(base);

        let work = base.join("work");
        let sub = work.join("sub");
        let probe_dir = sub.join("probe");
        let unrelated = base.join("other");
        fs::create_dir_all(&probe_dir).unwrap();
        fs::create_dir_all(&unrelated).unwrap();
        let work_c = fs::canonicalize(&work).unwrap();
        let sub_c = fs::canonicalize(&sub).unwrap();

        let bdi_259_1 = base.join("sys/devices/virtual/bdi/259:1");
        let bdi_259_2 = base.join("sys/devices/virtual/bdi/259:2");
        fs::create_dir_all(&bdi_259_1).unwrap();
        fs::create_dir_all(&bdi_259_2).unwrap();
        fs::write(bdi_259_1.join("read_ahead_kb"), "128\n").unwrap();
        fs::write(bdi_259_2.join("read_ahead_kb"), "4096\n").unwrap();
        symlink(&bdi_259_1, roots.sys_class_bdi.join("259:1")).unwrap();
        symlink(&bdi_259_2, roots.sys_class_bdi.join("259:2")).unwrap();

        // Case 1 (No-root chroot with `/work` over older hidden `/work/sub`, BOTH having an
        // external parent outside the chroot, plus unrelated non-UTF-8 mount path):
        // - When `/work` (60, 128 KiB) covers older hidden `/work/sub` (61, 4096 KiB), the opened
        //   probe directory fd reports `mount_id = 60` (`259:1`) and MUST return `128` KiB (NOT `4096`)!
        // - When `/work/sub` (61, 4096 KiB) IS actually visible on top, the opened probe directory
        //   fd reports `mount_id = 61` (`259:2`) and returns `4096` KiB!
        let mut raw_mi_ext = Vec::new();
        raw_mi_ext.extend_from_slice(b"50 999 0:70 / /mnt/unrelated-\xff-\x80 rw - tmpfs tmpfs rw\n");
        raw_mi_ext.extend_from_slice(
            format!(
                "61 998 259:2 / {} rw,relatime - ext4 /dev/nvme0n1p2 rw\n\
                 60 999 259:1 / {} rw,relatime - ext4 /dev/nvme0n1p1 rw\n",
                escape_mountinfo(&sub_c),
                escape_mountinfo(&work_c),
            )
            .as_bytes(),
        );
        fs::write(&roots.mountinfo, &raw_mi_ext).unwrap();
        assert_eq!(
            resolve_test_bdi(&probe_dir, 60, 259, 1, &roots, None, None).unwrap(),
            128
        );
        assert_eq!(
            resolve_test_bdi(&probe_dir, 61, 259, 2, &roots, None, None).unwrap(),
            4096
        );
        // Mount ID mismatches fail closed:
        // - `mount_id` outside mountinfo (9999)
        let err = resolve_test_bdi(&probe_dir, 9999, 259, 1, &roots, None, None).unwrap_err();
        assert!(
            err.contains("mount_id is not present in mountinfo"),
            "expected absent mount_id refusal, got: {err}"
        );
        // - `mount_id` pointing at unrelated mount point (`50` -> `/mnt/unrelated-...`)
        let err = resolve_test_bdi(&probe_dir, 50, 0, 70, &roots, None, None).unwrap_err();
        assert!(
            err.contains("does not lie under its mountinfo mount point"),
            "expected out-of-prefix mount_id refusal, got: {err}"
        );
        // - `mount_id` pointing at `/work` (60) for unrelated path `/other`
        let err = resolve_test_bdi(&unrelated, 60, 259, 1, &roots, None, None).unwrap_err();
        assert!(
            err.contains("does not lie under its mountinfo mount point"),
            "expected unmatched chroot path refusal, got: {err}"
        );
        // - `mount_id` (61) paired with wrong `st_dev` (`259:1`)
        let err = resolve_test_bdi(&probe_dir, 61, 259, 1, &roots, None, None).unwrap_err();
        assert!(
            err.contains("does not match opened directory st_dev"),
            "expected st_dev mismatch refusal, got: {err}"
        );

        // Case 2: In-table nested child (`61` has parent `60` in no-root chroot):
        // passing visible `61` returns `4096` KiB, whereas stale parent `60` for `/work/sub/probe`
        // fails closed because visible child `61` covers `/work/sub/probe`!
        let mut raw_mi = Vec::new();
        raw_mi.extend_from_slice(b"50 999 0:70 / /mnt/unrelated-\xff-\x80 rw - tmpfs tmpfs rw\n");
        raw_mi.extend_from_slice(
            format!(
                "60 999 259:1 / {} rw,relatime - ext4 /dev/nvme0n1p1 rw\n\
                 61 60 259:2 / {} rw,relatime - ext4 /dev/nvme0n1p2 rw\n",
                escape_mountinfo(&work_c),
                escape_mountinfo(&sub_c),
            )
            .as_bytes(),
        );
        fs::write(&roots.mountinfo, &raw_mi).unwrap();
        assert_eq!(
            resolve_test_bdi(&work, 60, 259, 1, &roots, None, None).unwrap(),
            128
        );
        assert_eq!(
            resolve_test_bdi(&probe_dir, 61, 259, 2, &roots, None, None).unwrap(),
            4096
        );
        let err = resolve_test_bdi(&probe_dir, 60, 259, 1, &roots, None, None).unwrap_err();
        assert!(
            err.contains("disagrees with visible child mount"),
            "parent mount_id on child submount must fail closed, got: {err}"
        );

        // Case 3: Overmount safeguards MUST STILL HOLD in chroot/no-`/` mode!
        // 3a) Parent-chained tmpfs overmount on `/work` (62 on top of external root 60) hides `61`!
        let mut raw_mi3 = raw_mi.clone();
        raw_mi3.extend_from_slice(
            format!("62 60 0:65 / {} rw,nosuid - tmpfs tmpfs rw\n", escape_mountinfo(&work_c))
                .as_bytes(),
        );
        fs::write(&roots.mountinfo, &raw_mi3).unwrap();
        let err = resolve_test_bdi(&probe_dir, 62, 0, 65, &roots, None, None).unwrap_err();
        assert!(
            err.contains("non-block filesystem"),
            "chroot overmount must fail as non-block, got: {err}"
        );
        let err = resolve_test_bdi(&probe_dir, 61, 259, 2, &roots, None, None).unwrap_err();
        assert!(
            err.contains("hidden beneath an overmount"),
            "chroot hidden submount id must fail closed, got: {err}"
        );

        // 3b) Sibling external-parent overmount at `/work` (63 with parent 999 mounted AFTER 60 &
        //     external-parent 64 at `/work/sub`) hides `64` and rejects `63` as non-block!
        let raw_mi4 = format!(
            "60 999 259:1 / {} rw,relatime - ext4 /dev/nvme0n1p1 rw\n\
             64 998 259:2 / {} rw,relatime - ext4 /dev/nvme0n1p2 rw\n\
             63 999 0:65 / {} rw,nosuid - tmpfs tmpfs rw\n",
            escape_mountinfo(&work_c),
            escape_mountinfo(&sub_c),
            escape_mountinfo(&work_c),
        );
        fs::write(&roots.mountinfo, raw_mi4).unwrap();
        let err = resolve_test_bdi(&probe_dir, 63, 0, 65, &roots, None, None).unwrap_err();
        assert!(
            err.contains("non-block filesystem"),
            "sibling external-parent overmount must fail as non-block, got: {err}"
        );
        let err = resolve_test_bdi(&probe_dir, 64, 259, 2, &roots, None, None).unwrap_err();
        assert!(
            err.contains("hidden beneath an overmount"),
            "sibling external-parent overmount must hide older deeper mount 64, got: {err}"
        );
    }

    #[test]
    fn bdi_read_ahead_fails_closed_on_missing_evidence_and_non_block_mounts() {
        let scratch = RunScratchDir::new_in(&std::env::temp_dir(), "bdi-fail-closed");
        let base = scratch.path();
        let roots = make_roots(base);

        // 1) tmpfs mount (0:65) MUST fail closed even if `/sys/class/bdi/0:65/read_ahead_kb` exists.
        let tmp_mnt = base.join("mnt/tmp");
        let blk_mnt = base.join("mnt/blk");
        fs::create_dir_all(&tmp_mnt).unwrap();
        fs::create_dir_all(&blk_mnt).unwrap();
        let bdi_0_65 = base.join("sys/devices/virtual/bdi/0:65");
        fs::create_dir_all(&bdi_0_65).unwrap();
        fs::write(bdi_0_65.join("read_ahead_kb"), "128\n").unwrap();
        symlink(&bdi_0_65, roots.sys_class_bdi.join("0:65")).unwrap();
        let write_mountinfo = |blk_maj: u32, blk_min: u32| {
            fs::write(
                &roots.mountinfo,
                format!(
                    "1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n\
                     200 1 0:65 / {} rw,nosuid,nodev - tmpfs tmpfs rw\n\
                     201 1 {blk_maj}:{blk_min} / {} rw,relatime - ext4 /dev/nvme0n1p1 rw\n",
                    escape_mountinfo(&fs::canonicalize(&tmp_mnt).unwrap()),
                    escape_mountinfo(&fs::canonicalize(&blk_mnt).unwrap()),
                ),
            )
            .unwrap();
        };
        write_mountinfo(259, 1);
        let err = resolve_test_bdi(&tmp_mnt, 200, 0, 65, &roots, None, None).unwrap_err();
        assert!(
            err.contains("non-block filesystem"),
            "expected tmpfs refusal, got: {err}"
        );

        // 2) Missing BDI for a block device fails closed.
        let err = resolve_test_bdi(&blk_mnt, 201, 259, 1, &roots, None, None).unwrap_err();
        assert!(err.contains("no BDI read_ahead_kb"), "unexpected error: {err}");

        // 3) Non-partition sysfs entry (no `partition` attribute) must NOT climb to parent `bdi`.
        write_mountinfo(259, 2);
        let parent_dir = base.join("sys/devices/fake_parent");
        let child_dir = parent_dir.join("not_a_part");
        fs::create_dir_all(parent_dir.join("bdi")).unwrap();
        fs::create_dir_all(&child_dir).unwrap();
        fs::write(parent_dir.join("bdi/read_ahead_kb"), "128\n").unwrap();
        symlink(&child_dir, roots.sys_dev_block.join("259:2")).unwrap();
        let err = resolve_test_bdi(&blk_mnt, 201, 259, 2, &roots, None, None).unwrap_err();
        assert!(err.contains("no BDI read_ahead_kb"), "unexpected error: {err}");

        // 4) Partition whose parent lacks both `bdi/read_ahead_kb` and `/sys/class/bdi/<parent>` fails closed.
        write_mountinfo(259, 10);
        let disk_no_bdi = base.join("sys/devices/nvme_empty");
        let part_no_bdi = disk_no_bdi.join("nvme9n1p1");
        fs::create_dir_all(&part_no_bdi).unwrap();
        fs::write(part_no_bdi.join("partition"), "1\n").unwrap();
        fs::write(disk_no_bdi.join("dev"), "259:9\n").unwrap();
        symlink(&part_no_bdi, roots.sys_dev_block.join("259:10")).unwrap();
        let err = resolve_test_bdi(&blk_mnt, 201, 259, 10, &roots, None, None).unwrap_err();
        assert!(err.contains("no BDI read_ahead_kb"), "unexpected error: {err}");

        // 5) Corrupt/unparseable `read_ahead_kb` fails closed AND redacts private path + raw text.
        write_mountinfo(259, 3);
        let bdi_bad = base.join("sys/devices/virtual/bdi/259:3");
        fs::create_dir_all(&bdi_bad).unwrap();
        fs::write(bdi_bad.join("read_ahead_kb"), "not-a-number\n").unwrap();
        symlink(&bdi_bad, roots.sys_class_bdi.join("259:3")).unwrap();
        let err = resolve_test_bdi(&blk_mnt, 201, 259, 3, &roots, None, None).unwrap_err();
        assert!(err.contains("invalid read_ahead_kb"), "unexpected error: {err}");
        assert!(!err.contains("not-a-number"), "raw value leaked: {err}");
        assert!(!err.contains(base.to_str().unwrap()), "private path leaked: {err}");

        // 6) Malformed mountinfo line fails closed without leaking private path.
        fs::write(&roots.mountinfo, "not a valid mountinfo line\n").unwrap();
        let err = resolve_test_bdi(&blk_mnt, 201, 259, 3, &roots, None, None).unwrap_err();
        assert!(err.contains("malformed mountinfo"), "unexpected error: {err}");
        assert!(!err.contains(base.to_str().unwrap()), "private path leaked: {err}");
    }

    #[test]
    fn run_scratch_dir_preserves_siblings_and_cleans_only_itself() {
        let base_dir = RunScratchDir::new_in(&std::env::temp_dir(), "scratch-test-parent");
        let base = base_dir.path();
        assert_eq!(fs::metadata(base).unwrap().permissions().mode() & 0o777, 0o700);
        fs::create_dir_all(base.join("identical_replacement")).unwrap();
        fs::create_dir_all(base.join("compacted_churn")).unwrap();
        fs::create_dir_all(base.join("scale1_1shard")).unwrap();
        fs::write(base.join("identical_replacement/keep.txt"), b"keep-ident").unwrap();
        fs::write(base.join("compacted_churn/keep.txt"), b"keep-churn").unwrap();
        fs::write(base.join("scale1_1shard/s0_c2.pages"), b"keep-page").unwrap();

        let created_comp = {
            let run = RunScratchDir::new_in(base, "compaction-ssd");
            let p = run.path().to_path_buf();
            assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o700);
            let sub = p.join("identical_replacement");
            fs::create_dir_all(&sub).unwrap();
            atomic_write_synced(&sub, "c2_r0.pages", b"transient");
            p
        };
        assert!(
            !created_comp.exists(),
            "exclusive compaction scratch dir must be removed on drop"
        );

        let created_probe = {
            let run = RunScratchDir::new_in(base, "arm-cold-probe");
            let p = run.path().to_path_buf();
            assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o700);
            let sub = p.join("scale1_1shard");
            fs::create_dir_all(&sub).unwrap();
            atomic_write_synced(&sub, "s0_c2.pages", b"transient-page");
            p
        };
        assert!(
            !created_probe.exists(),
            "exclusive probe scratch dir must be removed on drop"
        );

        assert_eq!(
            fs::read(base.join("identical_replacement/keep.txt")).unwrap(),
            b"keep-ident"
        );
        assert_eq!(
            fs::read(base.join("compacted_churn/keep.txt")).unwrap(),
            b"keep-churn"
        );
        assert_eq!(
            fs::read(base.join("scale1_1shard/s0_c2.pages")).unwrap(),
            b"keep-page"
        );

        let parent_path = base.to_path_buf();
        drop(base_dir);
        assert!(
            !parent_path.exists(),
            "exclusive test parent dir must be removed on drop"
        );
    }

    #[test]
    fn find_visible_mount_matches_shared_mountinfo_visibility_fixture() {
        let scratch = RunScratchDir::new_in(&std::env::temp_dir(), "mountinfo-fixture");
        let vectors = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/mountinfo-visibility.txt");
        let raw = fs::read_to_string(&vectors).expect("read fixtures/mountinfo-visibility.txt");

        for (sec_idx, section) in raw.split("\n===\n").enumerate() {
            let Some((meta, body)) = section.split_once("\n---\n") else {
                continue;
            };
            let mi_path = scratch.path().join(format!("mountinfo-{sec_idx}"));
            fs::write(&mi_path, body).unwrap();
            let parsed: Vec<super::MountInfoEntry> = body
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| super::parse_mountinfo_line(l.as_bytes()).unwrap())
                .collect();
            for row in meta.lines().filter_map(|l| l.trim().strip_prefix("query:")) {
                let (qp, exp) = row.split_once("=>").unwrap();
                let query_path = Path::new(qp.trim());
                let expected_dev = exp.trim();
                let mut accepted: Vec<String> = Vec::new();
                for entry in &parsed {
                    if let Ok(found) = find_visible_mount(query_path, entry.mount_id, &mi_path) {
                        accepted.push(format!("{}:{}", found.major, found.minor));
                    }
                }
                if expected_dev == "NONE" {
                    assert!(
                        accepted.is_empty(),
                        "{meta}: expected no visible mount for {query_path:?}, accepted {accepted:?}"
                    );
                } else {
                    assert_eq!(
                        accepted,
                        vec![expected_dev.to_owned()],
                        "{meta}: wrong visible mount set for {query_path:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn verify_path_matches_opened_rejects_replaced_scratch_dir() {
        let parent = RunScratchDir::new_in(&std::env::temp_dir(), "recheck-parent");
        let probe_path = parent.path().join("probe");
        let moved_path = parent.path().join("probe-moved");
        fs::create_dir(&probe_path).unwrap();
        let opened = OpenedTargetDir::open(&probe_path).unwrap();
        opened.verify_path_matches_opened(&probe_path).unwrap();

        // Replace `probe_path` with a newly created directory (different inode).
        fs::rename(&probe_path, &moved_path).unwrap();
        fs::create_dir(&probe_path).unwrap();
        let err = opened
            .verify_path_matches_opened(&probe_path)
            .expect_err("replaced directory at probe path must fail final re-check");
        assert!(
            err.contains("changed") || err.contains("replaced") || err.contains("mismatch") || err.contains("disagrees"),
            "unexpected mismatch error: {err}"
        );
    }

    #[test]
    fn run_scratch_dir_leaves_replaced_directory_intact_on_drop() {
        let outer = RunScratchDir::new_in(&std::env::temp_dir(), "replace-drop-outer");
        let scratch = RunScratchDir::new_in(outer.path(), "victim");
        let scratch_path = scratch.path().to_path_buf();
        fs::write(scratch_path.join("original.txt"), b"orig").unwrap();

        // Simulate an external actor renaming our scratch dir aside and placing a populated
        // replacement directory at the same path before Drop runs (e.g. during unwind).
        let moved_aside = outer.path().join("moved-aside");
        fs::rename(&scratch_path, &moved_aside).unwrap();
        fs::create_dir(&scratch_path).unwrap();
        let survivor = scratch_path.join("do-not-delete.txt");
        fs::write(&survivor, b"precious-replacement-data").unwrap();

        drop(scratch);

        assert!(
            survivor.is_file(),
            "RunScratchDir::drop must not delete a replacement directory at the swapped path"
        );
        assert_eq!(fs::read(&survivor).unwrap(), b"precious-replacement-data");
        assert!(moved_aside.join("original.txt").is_file());
    }

    #[test]
    fn verify_child_on_same_fs_accepts_same_mount_and_rejects_different_mount() {
        let scratch = RunScratchDir::new_in(&std::env::temp_dir(), "child-fs");
        let opened = OpenedTargetDir::open(scratch.path()).unwrap();
        let layout_dir = scratch.path().join("scale1_1shard");
        fs::create_dir(&layout_dir).unwrap();
        opened
            .verify_child_on_same_fs(&layout_dir)
            .expect("child dir inside scratch root on same mount must pass");

        let err = opened
            .verify_child_on_same_fs(Path::new("/proc"))
            .expect_err("directory on different mount (/proc) must be rejected");
        assert!(
            err.contains("different mount or device"),
            "unexpected child fs mismatch error: {err}"
        );
    }

    #[test]
    fn find_visible_mount_ignores_hidden_duplicate_listed_after_visible_mount() {
        // Parent mount 20 (`/mnt`) is covered by external/sibling mount 40 (`/mnt`).
        // Visible mount 50 (`/mnt/sub`, parent 40) is listed BEFORE hidden mount 30 (`/mnt/sub`,
        // parent 20). Rechecking visibility against live coverage ensures hidden mount 30 never
        // covers visible mount 50.
        let mountinfo = concat!(
            "10 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "20 10 8:2 / /mnt rw - ext4 /dev/sda2 rw\n",
            "40 10 8:3 / /mnt rw - ext4 /dev/sda3 rw\n",
            "50 40 8:4 / /mnt/sub rw - ext4 /dev/sda4 rw\n",
            "30 20 8:5 / /mnt/sub rw - ext4 /dev/sda5 rw\n",
        );
        let tmp = RunScratchDir::new_in(&std::env::temp_dir(), "hidden-dup-mi");
        let mi_path = tmp.path().join("mountinfo");
        fs::write(&mi_path, mountinfo).unwrap();
        let entry = find_visible_mount(Path::new("/mnt/sub/work"), 50, &mi_path)
            .expect("hidden duplicate child mount 30 must not cover visible mount 50");
        assert_eq!(entry.mount_id, 50);
        assert_eq!(entry.major, 8);
        assert_eq!(entry.minor, 4);

        let hidden_err = find_visible_mount(Path::new("/mnt/sub/work"), 30, &mi_path)
            .expect_err("hidden mount 30 beneath covered parent 20 must be rejected");
        assert!(
            hidden_err.contains("hidden") || hidden_err.contains("overmount"),
            "unexpected error for hidden mount 30: {hidden_err}"
        );
    }
}
