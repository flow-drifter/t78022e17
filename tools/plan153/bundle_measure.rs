//! Plan 153 §7 / Issue #29 bundle-level measurements (no product changes).
//!
//! Run in a disposable checkout via `tools/plan153/run_bundle_measure.sh` as:
//!   `cargo build --release --locked -p picket-bundle --features delta-bench --example plan153_bundle_measure`
//!
//! Subcommands:
//!   arm-cold-probe <keys_scale1> <keys_old> <work_dir> [--inpage-rounds N] [--cold-rounds N]
//!   compaction-ssd <history_json> <feeds_dir> <ssd_dir> [--block-dev DEV] [--write-ssd 0|1]
//!   ip-deltas <ip_feeds_dir> [--rounds N]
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
    reason = "standalone measurement harness"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use picket_bundle::alloc::{Allowance, range_ops_bytes};
use picket_bundle::checksum::SetChecksum;
use picket_bundle::compile::{BuildOptions, CompileOptions, build, compile_rules};
use picket_bundle::delta::candidate::write_key_delta;
use picket_bundle::delta::{
    DeltaHeader, DeltaInput, KeyOp, MAX_OPS, RangeDelta, RangeOp, read_range_delta,
    read_range_input, write_range_delta,
};
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::head::{COLD_BF8, COLD_IDX, COLD_PAGES, DeltaRef, PartKind, RICH};
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::overrides::OverridesPart;
use picket_bundle::overlay::{MAX_OVERLAY_ENTRIES, table_bytes};
use picket_bundle::page::front::{Directory, find as front_find};
use picket_bundle::page::{
    MAGIC, PAGE_PAYLOAD, PAGE_SIZE, PageError, PageFileHeader, PageFileKind, PageReader,
    seal_header_page, seal_record_page,
};
use picket_bundle::rich::RichSegment;
use picket_bundle::runs::diff_runs;
use picket_bundle::shard_dir::{Histogram, ShardDir, plan as plan_shards};
use picket_bundle::value::Value;
use picket_bundle::writer::{ColdBaseWriter, DeltaTarget, KeyChange, key_delta, shard_of as dir_shard_of};
use picket_rules::Flags;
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
        if let Ok(s) = fs::read_to_string(&p) {
            if let Ok(khz) = s.trim().parse::<u64>() {
                freqs.push(khz);
            }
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
            if let Ok(s) = fs::read_to_string(z.join("temp")) {
                if let Ok(t) = s.trim().parse::<i64>() {
                    if t > 0 && t < 150_000 {
                        temps_mc.push(t);
                    }
                }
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

fn percentiles_ns(vals: &[u64]) -> Json {
    let mut s = vals.to_vec();
    s.sort_unstable();
    let n = s.len();
    let pct = |p: usize| -> f64 {
        if n == 0 {
            return 0.0;
        }
        let idx = (n * p).div_ceil(100).saturating_sub(1).min(n - 1);
        s[idx] as f64 / 1000.0
    };
    let mean_us = if n == 0 {
        0.0
    } else {
        s.iter().sum::<u64>() as f64 / n as f64 / 1000.0
    };
    json!({
        "n": n,
        "p50_us": pct(50),
        "p95_us": pct(95),
        "p99_us": pct(99),
        "mean_us": mean_us,
        "min_us": s.first().copied().unwrap_or(0) as f64 / 1000.0,
        "max_us": s.last().copied().unwrap_or(0) as f64 / 1000.0,
    })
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

/// Calls python3 (outside the timed loop) to sync, POSIX_FADV_DONTNEED, and verify 0 resident pages
/// via mincore; or inspect resident pages after a cold round.
fn py_evict_and_mincore(paths: &[PathBuf]) -> Vec<usize> {
    let mut cmd = Command::new("python3");
    cmd.arg("-c").arg(
        r#"
import ctypes, os, sys
os.sync()
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
out = []
for p in sys.argv[1:]:
    fd = os.open(p, os.O_RDONLY)
    sz = os.fstat(fd).st_size
    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    if sz > 0:
        pages = (sz + 4095) // 4096
        addr = libc.mmap(None, sz, 1, 2, fd, 0)
        vec = (ctypes.c_ubyte * pages)()
        rc = libc.mincore(addr, sz, vec)
        assert rc == 0, f"mincore failed on {p}"
        res = sum(1 for v in vec if v & 1)
        libc.munmap(addr, sz)
    else:
        res = 0
    os.close(fd)
    out.append(str(res))
print(" ".join(out))
"#,
    );
    for p in paths {
        cmd.arg(p);
    }
    let out = cmd.output().expect("python3 evict+mincore");
    assert!(
        out.status.success(),
        "evict failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .split_whitespace()
        .map(|x| x.parse::<usize>().unwrap())
        .collect()
}

fn py_mincore_pages(path: &Path) -> Vec<u32> {
    let out = Command::new("python3")
        .arg("-c")
        .arg(
            r#"
import ctypes, os, sys
p = sys.argv[1]
fd = os.open(p, os.O_RDONLY)
sz = os.fstat(fd).st_size
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
pages = (sz + 4095) // 4096
addr = libc.mmap(None, sz, 1, 2, fd, 0)
vec = (ctypes.c_ubyte * pages)()
rc = libc.mincore(addr, sz, vec)
assert rc == 0
res = [str(i) for i, v in enumerate(vec) if v & 1]
libc.munmap(addr, sz)
os.close(fd)
print(" ".join(res))
"#,
        )
        .arg(path)
        .output()
        .expect("python3 mincore");
    assert!(
        out.status.success(),
        "mincore failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .split_whitespace()
        .map(|x| x.parse::<u32>().unwrap())
        .collect()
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
    fs::create_dir_all(work_dir).unwrap();
    let hz = clk_tck();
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
    for (label, all_keys, use_sharded, expected_legacy_pages) in [
        ("scale1_1shard", &scale1_keys, false, Some(9770u64)),
        ("scale1_16shard_dir", &scale1_keys, true, None),
        ("old_1shard", &old_keys, false, Some(2528u64)),
    ] {
        let layout_dir = work_dir.join(label);
        fs::create_dir_all(&layout_dir).unwrap();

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
            c2_file_id: String,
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

            let c2_file_id = format!("c2_{shard_id}");
            reader_paths.insert(c2_file_id.clone(), c2_path.clone());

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
                    c2_file_id,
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

        let mut inpage_c2_hit_ns = Vec::new();
        let mut inpage_c1_hit_ns = Vec::new();
        let mut inpage_c2_miss_ns = Vec::new();
        let mut inpage_c1_miss_ns = Vec::new();
        let mut inpage_c2_hit_cpu_ms = Vec::new();
        let mut inpage_c1_hit_cpu_ms = Vec::new();
        let mut inpage_c2_miss_cpu_ms = Vec::new();
        let mut inpage_c1_miss_cpu_ms = Vec::new();

        // Warmup 1 pass
        for &idx in &hit_order {
            let p = &pre_hits[idx];
            std::hint::black_box(front_find(p.c2_buf, p.c2_page, p.identity, p.c2_sep, &hits[p.q_idx]).unwrap());
            std::hint::black_box(legacy_find_in_page(p.c1_buf, p.c1_page, p.identity, p.hash).unwrap());
        }

        for r in 0..inpage_rounds {
            let c2_first = r % 2 == 0;
            let run_c2_hits = || {
                let c0 = proc_self_cpu_ticks();
                let t0 = Instant::now();
                let mut found = 0usize;
                for &idx in &hit_order {
                    let p = &pre_hits[idx];
                    if std::hint::black_box(
                        front_find(p.c2_buf, p.c2_page, p.identity, p.c2_sep, &hits[p.q_idx]).unwrap(),
                    )
                    .is_some()
                    {
                        found += 1;
                    }
                }
                let dt = t0.elapsed();
                let c1 = proc_self_cpu_ticks();
                assert_eq!(found, pre_hits.len());
                (
                    dt.as_nanos() as f64 / pre_hits.len() as f64,
                    (c1 - c0) as f64 / hz * 1000.0,
                )
            };
            let run_c1_hits = || {
                let c0 = proc_self_cpu_ticks();
                let t0 = Instant::now();
                let mut found = 0usize;
                for &idx in &hit_order {
                    let p = &pre_hits[idx];
                    if std::hint::black_box(
                        legacy_find_in_page(p.c1_buf, p.c1_page, p.identity, p.hash).unwrap(),
                    )
                    .is_some()
                    {
                        found += 1;
                    }
                }
                let dt = t0.elapsed();
                let c1 = proc_self_cpu_ticks();
                assert_eq!(found, pre_hits.len());
                (
                    dt.as_nanos() as f64 / pre_hits.len() as f64,
                    (c1 - c0) as f64 / hz * 1000.0,
                )
            };
            if c2_first {
                let (ns, cpu) = run_c2_hits();
                inpage_c2_hit_ns.push(ns);
                inpage_c2_hit_cpu_ms.push(cpu);
                let (ns, cpu) = run_c1_hits();
                inpage_c1_hit_ns.push(ns);
                inpage_c1_hit_cpu_ms.push(cpu);
            } else {
                let (ns, cpu) = run_c1_hits();
                inpage_c1_hit_ns.push(ns);
                inpage_c1_hit_cpu_ms.push(cpu);
                let (ns, cpu) = run_c2_hits();
                inpage_c2_hit_ns.push(ns);
                inpage_c2_hit_cpu_ms.push(cpu);
            }

            let run_c2_misses = || {
                let c0 = proc_self_cpu_ticks();
                let t0 = Instant::now();
                let mut found = 0usize;
                for &idx in &miss_order {
                    let p = &pre_misses[idx];
                    if std::hint::black_box(
                        front_find(p.c2_buf, p.c2_page, p.identity, p.c2_sep, &misses[p.q_idx]).unwrap(),
                    )
                    .is_some()
                    {
                        found += 1;
                    }
                }
                let dt = t0.elapsed();
                let c1 = proc_self_cpu_ticks();
                assert_eq!(found, 0);
                (
                    dt.as_nanos() as f64 / pre_misses.len() as f64,
                    (c1 - c0) as f64 / hz * 1000.0,
                )
            };
            let run_c1_misses = || {
                let c0 = proc_self_cpu_ticks();
                let t0 = Instant::now();
                let mut found = 0usize;
                for &idx in &miss_order {
                    let p = &pre_misses[idx];
                    if std::hint::black_box(
                        legacy_find_in_page(p.c1_buf, p.c1_page, p.identity, p.hash).unwrap(),
                    )
                    .is_some()
                    {
                        found += 1;
                    }
                }
                let dt = t0.elapsed();
                let c1 = proc_self_cpu_ticks();
                assert_eq!(found, 0);
                (
                    dt.as_nanos() as f64 / pre_misses.len() as f64,
                    (c1 - c0) as f64 / hz * 1000.0,
                )
            };
            if c2_first {
                let (ns, cpu) = run_c2_misses();
                inpage_c2_miss_ns.push(ns);
                inpage_c2_miss_cpu_ms.push(cpu);
                let (ns, cpu) = run_c1_misses();
                inpage_c1_miss_ns.push(ns);
                inpage_c1_miss_cpu_ms.push(cpu);
            } else {
                let (ns, cpu) = run_c1_misses();
                inpage_c1_miss_ns.push(ns);
                inpage_c1_miss_cpu_ms.push(cpu);
                let (ns, cpu) = run_c2_misses();
                inpage_c2_miss_ns.push(ns);
                inpage_c2_miss_cpu_ms.push(cpu);
            }
        }

        // ---- PART B: OS cold-cache full probe (production open+pread+close, Directory resident) ----
        // Select a shuffled subset of hits and misses such that EVERY query in a cold round:
        // - avoids file pages 0..=4 (so initial-offset sequential readahead cannot trigger),
        // - is spaced at least 8 pages (32 KiB) apart from every other query in BOTH codec 2 and
        //   codec 1 (so Linux ext4/block readahead cannot warm any sibling query's page!).
        // Combined with before-round mincore==0 and after-round mincore checking for extra pages,
        // this proves 100% OS-page-cache-cold reads immediately before access.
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
                    .is_some_and(|ps| ps.iter().any(|&p| p.abs_diff(p2) < 8));
                if too_close_c2 {
                    continue;
                }
                let too_close_c1 = seen_c1
                    .get(&s)
                    .is_some_and(|ps| ps.iter().any(|&p| p.abs_diff(p1) < 8));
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

        let mut cold_c2_hit_lat = Vec::new();
        let mut cold_c1_hit_lat = Vec::new();
        let mut cold_c2_miss_lat = Vec::new();
        let mut cold_c1_miss_lat = Vec::new();
        let mut cold_c2_hit_round_us = Vec::new();
        let mut cold_c1_hit_round_us = Vec::new();
        let mut cold_c2_miss_round_us = Vec::new();
        let mut cold_c1_miss_round_us = Vec::new();
        let mut cold_c2_hit_cpu_us = Vec::new();
        let mut cold_c1_hit_cpu_us = Vec::new();
        let mut cold_c2_miss_cpu_us = Vec::new();
        let mut cold_c1_miss_cpu_us = Vec::new();
        let mut mincore_extra_pages_c2 = 0usize;
        let mut mincore_extra_pages_c1 = 0usize;
        let mut mincore_before_nonzero = 0usize;

        for r in 0..cold_rounds {
            let c2_first = r % 2 == 0;
            for &is_hit in &[true, false] {
                let plan = if is_hit { &cold_hit_plan } else { &cold_miss_plan };
                let qs = if is_hit { &hits } else { &misses };
                let order = shuffle_indices(plan.len(), 0x5555 + r as u64 * 17 + u64::from(is_hit));

                let mut run_codec = |is_c2: bool| {
                    let paths = if is_c2 { &c2_file_paths } else { &c1_file_paths };
                    let before = py_evict_and_mincore(paths);
                    mincore_before_nonzero += before.iter().sum::<usize>();

                    let mut expected_pages: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
                    let mut lats = Vec::with_capacity(plan.len());
                    let cpu0 = proc_self_cpu_ticks();
                    let t_round = Instant::now();
                    for &oi in &order {
                        let (qidx, shard_id, p2, p1) = plan[oi];
                        let q = &qs[qidx];
                        let sb = &shards[&shard_id];
                        let t0 = Instant::now();
                        let res = if is_c2 {
                            expected_pages.entry(shard_id).or_default().insert(p2 + 1);
                            sb.c2_dir
                                .lookup(&reader, &sb.c2_file_id, sb.identity, q)
                                .unwrap()
                        } else {
                            expected_pages.entry(shard_id).or_default().insert(p1 + 1);
                            let kh = KeyHash::of(SEED, q);
                            let page_no = legacy_page_of(kh.0, sb.c1_page_count);
                            let mut buf = [0u8; PAGE_SIZE];
                            let f = File::open(&sb.c1_pages_path).unwrap();
                            f.read_exact_at(&mut buf, (u64::from(page_no) + 1) * PAGE_SIZE as u64)
                                .unwrap();
                            legacy_find_in_page(&buf, page_no, sb.identity, kh.0).unwrap()
                        };
                        let dt_ns = t0.elapsed().as_nanos() as u64;
                        if is_hit {
                            assert_eq!(res, Some(block_value()));
                        } else {
                            assert_eq!(res, None);
                        }
                        lats.push(dt_ns);
                    }
                    let round_us = t_round.elapsed().as_secs_f64() * 1e6 / plan.len() as f64;
                    let cpu1 = proc_self_cpu_ticks();
                    let cpu_us = (cpu1 - cpu0) as f64 / hz * 1e6 / plan.len() as f64;

                    // Verify mincore after round: count any resident pages NOT in expected_pages
                    // (would indicate kernel readahead warming unprobed pages).
                    for (&shard_id, sb) in &shards {
                        let path = if is_c2 {
                            &sb.c2_pages_path
                        } else {
                            &sb.c1_pages_path
                        };
                        let res_pages = py_mincore_pages(path);
                        let exp = expected_pages.get(&shard_id);
                        let extra = res_pages
                            .iter()
                            .filter(|p| !exp.is_some_and(|e| e.contains(*p)))
                            .count();
                        if is_c2 {
                            mincore_extra_pages_c2 += extra;
                        } else {
                            mincore_extra_pages_c1 += extra;
                        }
                    }

                    if is_c2 && is_hit {
                        cold_c2_hit_lat.extend_from_slice(&lats);
                        cold_c2_hit_round_us.push(round_us);
                        cold_c2_hit_cpu_us.push(cpu_us);
                    } else if !is_c2 && is_hit {
                        cold_c1_hit_lat.extend_from_slice(&lats);
                        cold_c1_hit_round_us.push(round_us);
                        cold_c1_hit_cpu_us.push(cpu_us);
                    } else if is_c2 && !is_hit {
                        cold_c2_miss_lat.extend_from_slice(&lats);
                        cold_c2_miss_round_us.push(round_us);
                        cold_c2_miss_cpu_us.push(cpu_us);
                    } else {
                        cold_c1_miss_lat.extend_from_slice(&lats);
                        cold_c1_miss_round_us.push(round_us);
                        cold_c1_miss_cpu_us.push(cpu_us);
                    }
                };

                if c2_first {
                    run_codec(true);
                    run_codec(false);
                } else {
                    run_codec(false);
                    run_codec(true);
                }
            }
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
            "inpage_decode": {
                "rounds": inpage_rounds,
                "codec2_hit_ns_per_probe": median_range(&inpage_c2_hit_ns),
                "codec1_hit_ns_per_probe": median_range(&inpage_c1_hit_ns),
                "codec2_miss_ns_per_probe": median_range(&inpage_c2_miss_ns),
                "codec1_miss_ns_per_probe": median_range(&inpage_c1_miss_ns),
                "codec2_hit_cpu_ms_per_round": median_range(&inpage_c2_hit_cpu_ms),
                "codec1_hit_cpu_ms_per_round": median_range(&inpage_c1_hit_cpu_ms),
                "codec2_miss_cpu_ms_per_round": median_range(&inpage_c2_miss_cpu_ms),
                "codec1_miss_cpu_ms_per_round": median_range(&inpage_c1_miss_cpu_ms),
            },
            "os_cold_probe": {
                "rounds": cold_rounds,
                "hits_per_round": cold_hit_plan.len(),
                "misses_per_round": cold_miss_plan.len(),
                "mincore_before_round_nonzero_pages": mincore_before_nonzero,
                "mincore_after_round_extra_readahead_pages_c2": mincore_extra_pages_c2,
                "mincore_after_round_extra_readahead_pages_c1": mincore_extra_pages_c1,
                "drive_internal_cache_state": "unknown (OS page cache verified cold via mincore; NVMe controller DRAM/SLC cache cannot be flushed from userspace)",
                "codec2_hit_wall_us_per_probe_by_round": median_range(&cold_c2_hit_round_us),
                "codec1_hit_wall_us_per_probe_by_round": median_range(&cold_c1_hit_round_us),
                "codec2_miss_wall_us_per_probe_by_round": median_range(&cold_c2_miss_round_us),
                "codec1_miss_wall_us_per_probe_by_round": median_range(&cold_c1_miss_round_us),
                "codec2_hit_cpu_us_per_probe_by_round": median_range(&cold_c2_hit_cpu_us),
                "codec1_hit_cpu_us_per_probe_by_round": median_range(&cold_c1_hit_cpu_us),
                "codec2_miss_cpu_us_per_probe_by_round": median_range(&cold_c2_miss_cpu_us),
                "codec1_miss_cpu_us_per_probe_by_round": median_range(&cold_c1_miss_cpu_us),
                "codec2_hit_all_probes": percentiles_ns(&cold_c2_hit_lat),
                "codec1_hit_all_probes": percentiles_ns(&cold_c1_hit_lat),
                "codec2_miss_all_probes": percentiles_ns(&cold_c2_miss_lat),
                "codec1_miss_all_probes": percentiles_ns(&cold_c1_miss_lat),
            }
        }));
    }

    let meta_after = machine_meta();
    let out = json!({
        "measurement": "arm_cold_probe",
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
    fs::create_dir_all(ssd_dir).unwrap();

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
                    if deltas.contains(&e.shard) {
                        if let Some(&(o, kb)) = ops_map.get(&e.shard) {
                            r.overlay_entries += o;
                            r.overlay_key_bytes += kb;
                        }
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

        let ident_dir = ssd_dir.join("identical_replacement");
        fs::create_dir_all(&ident_dir).unwrap();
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
        let _ = fs::remove_dir_all(&ident_dir);

        // Experiment 2B: Independently compacted churn schedules on disk:
        // - 1 MiB single-bundle & 4 MiB 4-bundle (where both exact and legacy compact),
        // - 16 MiB single-bundle (UniFi default, deltas only — 0 budget compactions),
        // - whole-base-by-default (budget = 0, every touched cold shard rebuilds its codec-2 base
        //   on every revision, zero overlays — answers #23/#29 format decision!).
        let churn_dir = ssd_dir.join("compacted_churn");
        fs::create_dir_all(&churn_dir).unwrap();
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
        let _ = fs::remove_dir_all(&churn_dir);

        let idle_after = measure_io_window("idle_control_after_5s", &mut || {
            std::thread::sleep(Duration::from_secs(5));
            (0, 0)
        });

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

fn varint_put(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

fn varint_read(r: &mut impl Read) -> u64 {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b).unwrap();
        v |= u64::from(b[0] & 0x7f) << shift;
        if b[0] < 128 {
            return v;
        }
        shift += 7;
    }
}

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
            if let Some(prev) = merged.last_mut() {
                if r.first <= prev.last.saturating_add(1) && prev.value == r.value {
                    prev.last = prev.last.max(r.last);
                    continue;
                }
            }
            merged.push(r);
        }
        *runs = merged;
    }
    by_shard
}

fn encode_binary_range_delta(h: &DeltaHeader, ops: &[RangeOp], width: usize) -> (Vec<u8>, u64) {
    let mut raw = serde_json::to_vec(h).unwrap();
    raw.push(b'\n');
    raw.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    for op in ops {
        let (first, last, value) = match *op {
            RangeOp::Upsert { first, last, value } => (first, last, Some(value)),
            RangeOp::Delete { first, last } => (first, last, None),
        };
        raw.push(u8::from(value.is_some()));
        for addr in [first, last] {
            raw.extend_from_slice(&addr.to_le_bytes()[..width]);
        }
        if let Some(v) = value {
            varint_put(&mut raw, v.0);
        }
    }
    let raw_len = raw.len() as u64;
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw).unwrap();
    (enc.finish().unwrap(), raw_len)
}

struct CountingReader<R> {
    inner: R,
    read: u64,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read = self.read.saturating_add(n as u64);
        Ok(n)
    }
}

fn decode_binary_range_delta(
    gz: &[u8],
    width: usize,
    listed_ref: Option<&DeltaRef>,
    allowance: Option<&Allowance>,
) -> RangeDelta {
    // Match production `crates/picket-bundle/src/delta.rs:309`: use `flate2::bufread::GzDecoder`
    // directly over the existing input slice (zero extra 32 KiB input buffer) with identical raw
    // byte limit, trailing-bytes, and Allowance enforcement.
    let raw_limit = listed_ref.map_or(u64::MAX / 2, |r| r.raw);
    let dec = flate2::bufread::GzDecoder::new(gz);
    let counted = CountingReader {
        inner: dec.take(raw_limit.saturating_add(1)),
        read: 0,
    };
    let mut reader = std::io::BufReader::new(counted);
    let mut meta = Vec::new();
    reader.read_until(b'\n', &mut meta).unwrap();
    let header: DeltaHeader = serde_json::from_slice(&meta).unwrap();
    let mut n_buf = [0u8; 4];
    reader.read_exact(&mut n_buf).unwrap();
    let n = u32::from_le_bytes(n_buf);
    assert!(n as usize <= MAX_OPS);
    if let Some(r) = listed_ref {
        assert_eq!(header.seq, r.seq);
        assert_eq!(n, r.ops);
    }
    let _hold = allowance.map(|a| {
        a.hold(range_ops_bytes(u64::from(n)), "binary range ops")
            .unwrap()
    });
    let bounds = header.ip_shard.unwrap().bounds();
    let mut ops = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let mut tag = [0u8; 1];
        reader.read_exact(&mut tag).unwrap();
        let mut addr = || {
            let mut a = [0u8; 16];
            reader.read_exact(&mut a[..width]).unwrap();
            u128::from_le_bytes(a)
        };
        let (first, last) = (addr(), addr());
        assert!(bounds.0 <= first && first <= last && last <= bounds.1);
        let op = match tag[0] {
            0 => RangeOp::Delete { first, last },
            1 => RangeOp::Upsert {
                first,
                last,
                value: Value::from_stored(varint_read(&mut reader)),
            },
            _ => panic!("bad tag"),
        };
        ops.push(op);
    }
    assert!(reader.fill_buf().unwrap().is_empty());
    let counted = reader.into_inner();
    if let Some(r) = listed_ref {
        assert_eq!(counted.read, r.raw, "binary raw length mismatch");
    }
    assert!(
        counted.inner.into_inner().into_inner().is_empty(),
        "trailing compressed bytes after binary gzip stream"
    );
    RangeDelta { header, ops }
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

    // Case list: (case_name, width, Vec<(DeltaHeader, Vec<RangeOp>)>)
    let mut cases: Vec<(String, usize, Vec<(DeltaHeader, Vec<RangeOp>)>)> = Vec::new();

    // 1. Historical gate.rs control (4,100 deterministic IPv4 and IPv6 ranges)
    for (name, shard, width) in [
        ("control_gate_v4_4100", IpShardId::V4(10), 4usize),
        ("control_gate_v6_4100", IpShardId::V6, 16usize),
    ] {
        let mut ops = Vec::with_capacity(4100);
        let mut state = 17u64;
        let mut first = if width == 4 {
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
        cases.push((name.into(), width, vec![(make_header(shard), ops)]));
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
        cases.push((name.into(), if is_v4 { 4 } else { 16 }, shard_deltas));
    }

    let mut rows = Vec::new();
    for (name, width, shard_deltas) in &cases {
        let total_ops: usize = shard_deltas.iter().map(|(_, ops)| ops.len()).sum();
        let mut json_blobs = Vec::new();
        let mut bin_blobs = Vec::new();
        let mut expected = Vec::new();

        for (h, ops) in shard_deltas {
            let j_gz = write_range_delta(h, ops);
            let exp = read_range_delta(&j_gz).unwrap();
            let j_raw = gzip_raw_len(&j_gz);
            let j_ref = DeltaRef {
                seq: h.seq,
                blake3: blake3::hash(&j_gz).to_hex().to_string(),
                size: j_gz.len() as u64,
                ops: exp.ops.len() as u32,
                raw: j_raw,
            };
            let (b_gz, b_raw) = encode_binary_range_delta(h, &exp.ops, *width);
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

        // Measure 3 decoders:
        // 1) json_unlisted (`read_range_delta`, historical gate.rs path)
        // 2) json_production_listed (`read_range_input` with DeltaRef + Allowance, reader.rs:939)
        // 3) binary_production_listed (fixed-width binary with DeltaRef + Allowance)
        let decode_json_unlisted = || -> Vec<RangeDelta> {
            json_blobs
                .iter()
                .map(|(gz, _)| read_range_delta(gz).unwrap())
                .collect()
        };
        let decode_json_listed = || -> Vec<RangeDelta> {
            let allowance = Allowance::new(64 << 20);
            json_blobs
                .iter()
                .map(|(gz, r)| {
                    let d = read_range_input(DeltaInput::listed(gz, r).within(allowance.remaining()))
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
                .map(|(gz, r)| decode_binary_range_delta(gz, *width, Some(r), Some(&allowance)))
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
                        "json_unlisted" => read_range_delta(&json_blobs[sidx].0).unwrap(),
                        "json_production_listed" => {
                            let al = Allowance::new(64 << 20);
                            let (gz, r) = &json_blobs[sidx];
                            let d = read_range_input(DeltaInput::listed(gz, r).within(al.remaining()))
                                .unwrap();
                            let _h = al.hold(range_ops_bytes(d.ops.capacity() as u64), "ops").unwrap();
                            d
                        }
                        _ => {
                            let al = Allowance::new(64 << 20);
                            let (gz, r) = &bin_blobs[sidx];
                            decode_binary_range_delta(gz, *width, Some(r), Some(&al))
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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("arm-cold-probe") => arm_cold_probe_cmd(&args[1..]),
        Some("compaction-ssd") => compaction_ssd_cmd(&args[1..]),
        Some("ip-deltas") => ip_deltas_cmd(&args[1..]),
        Some("rich-rules") => rich_rules_cmd(&args[1..]),
        _ => panic!(
            "usage: plan153_bundle_measure <arm-cold-probe|compaction-ssd|ip-deltas|rich-rules> ..."
        ),
    }
}
