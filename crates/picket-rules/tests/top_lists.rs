//! AdGuard parity on the top lists (build-and-test.md §5 "AdGuard parity": ≥ 99.99 % agreement
//! with urlfilter "on the top lists"; rules.md §3; review round 1, R16): the real AdGuard DNS
//! filter, EasyList, HaGeZi Pro and TIF and FireHOL level 1, fetched by
//! `tools/urlfilter-oracle/fetch-top-lists.sh` as one snapshot into a cache directory
//! (`PICKET_TOP_LISTS_DIR`, default `~/.cache/picket/top-lists`, whose `current` link names the
//! snapshot; or a snapshot directory itself), never committed. The snapshot's `MANIFEST.tsv` is
//! validated before any list file is opened, the snapshot directory is pinned once, and each list
//! is hashed on the exact bytes passed to the parity comparison so a result names the bytes it was
//! measured on (decision 0013). Each list is one bundle, read as an `adblock` feed (FireHOL too:
//! this measures AdGuard parity of that reading; Picket's preset reads it as `plain`, whose
//! indicators aren't AdGuard rules), checked on names sampled from its own rules (each key, a
//! subdomain of it, a pattern's literal in a name), the corpus names, and answer addresses.
//! Exclusions are urlfilter_parity.rs's.
//!
//! Runs when `PICKET_URLFILTER_ORACLE` is set and a list is present; skipped otherwise, and says so.
//! A live run (`PICKET_PARITY_LIVE=1`, PARITY.md §8) fails instead when the oracle, the manifest or
//! any list is missing.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use common::{
    Case, Explained, Group, Query, Target, block_matcher, decision, evaluate, normalise_oracle, parse_rules,
    run_oracle,
};
use picket_rules::Kind;

const LISTS: &[&str] = &[
    "adguard-dns.txt",
    "easylist.txt",
    "hagezi-pro.txt",
    "hagezi-tif.txt",
    "firehol-level1.netset",
];

const MANIFEST_NAME: &str = "MANIFEST.tsv";

/// Names sampled per list, at most.
const SAMPLE: usize = 6_000;

fn cache_root() -> PathBuf {
    std::env::var_os("PICKET_TOP_LISTS_DIR").map_or_else(
        || {
            std::env::var_os("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
                .unwrap_or_else(|| PathBuf::from("."))
                .join("picket")
                .join("top-lists")
        },
        PathBuf::from,
    )
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
}

/// Locates a managed cache's persistent `snapshots` directory for any managed path spelling
/// (cache root, `current`, `snapshots/<id>`, relative `.` / `current` / `../<id>`, trailing `/`
/// or `/.`) without resolving a `current` symlink before acquiring the lock. Returns `None` for
/// standalone or flat legacy directories.
fn find_snapshots_lock_dir_in(path: &Path, cwd: &Path) -> Option<PathBuf> {
    use std::path::Component;

    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let mut parts: Vec<Component<'_>> = Vec::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                } else if !matches!(parts.last(), Some(Component::RootDir)) {
                    parts.push(comp);
                }
            }
            _ => parts.push(comp),
        }
    }
    let normalized: PathBuf = parts.iter().collect();
    let leaf = normalized.file_name();
    let parent_abs = match normalized.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => std::fs::canonicalize(parent).ok()?,
        _ => normalized.clone(),
    };
    if leaf.is_some_and(|n| n == "current") {
        let snaps = parent_abs.join("snapshots");
        return is_real_dir(&snaps).then_some(snaps);
    }
    if parent_abs.file_name().is_some_and(|n| n == "snapshots") && is_real_dir(&parent_abs) {
        return Some(parent_abs);
    }
    if leaf.is_some_and(|n| n == "snapshots") {
        let snaps = parent_abs.join("snapshots");
        return is_real_dir(&snaps).then_some(snaps);
    }
    let self_path = match leaf {
        Some(name) => parent_abs.join(name),
        None => parent_abs,
    };
    if let Ok(self_abs) = std::fs::canonicalize(&self_path) {
        let snaps = self_abs.join("snapshots");
        if is_real_dir(&snaps) {
            return Some(snaps);
        }
        if self_abs.file_name().is_some_and(|n| n == "snapshots") && is_real_dir(&self_abs) {
            return Some(self_abs);
        }
        if let Some(parent) = self_abs.parent()
            && parent.file_name().is_some_and(|n| n == "snapshots")
            && is_real_dir(parent)
        {
            return Some(parent.to_path_buf());
        }
    }
    None
}

fn find_snapshots_lock_dir(path: &Path) -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    find_snapshots_lock_dir_in(path, &cwd)
}

/// Acquires a shared lock on a managed cache's persistent `snapshots` directory before resolving
/// `current`, compatible with `fetch-top-lists.sh`'s `flock` on the same directory. Returns
/// `Ok(None)` for standalone or flat legacy directories without a `snapshots` directory.
#[cfg(unix)]
fn acquire_shared_cache_lock(path: &Path) -> Result<Option<std::fs::File>, String> {
    use std::os::unix::fs::MetadataExt;

    let Some(lock_dir) = find_snapshots_lock_dir(path) else {
        return Ok(None);
    };
    let meta = match std::fs::symlink_metadata(&lock_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("inspecting {}: {e}", lock_dir.display())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "{} must be a directory, not a symlink",
            lock_dir.display()
        ));
    }
    let file = std::fs::File::open(&lock_dir).map_err(|e| format!("opening {}: {e}", lock_dir.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("inspecting {}: {e}", lock_dir.display()))?;
    if !fmeta.file_type().is_dir() || (meta.dev(), meta.ino()) != (fmeta.dev(), fmeta.ino()) {
        return Err(format!("{} changed while opening", lock_dir.display()));
    }
    file.lock_shared()
        .map_err(|e| format!("locking {}: {e}", lock_dir.display()))?;
    Ok(Some(file))
}

#[cfg(not(unix))]
fn acquire_shared_cache_lock(_path: &Path) -> Result<Option<std::fs::File>, String> {
    Ok(None)
}

/// Resolves and pins the snapshot directory once: follows `$root/current` when that entry exists
/// (failing on a dangling `current` symlink rather than silently falling back), or uses `$root`
/// itself for a flat snapshot directory / legacy pre-snapshot cache.
fn resolve_snapshot_dir(root: &Path) -> Result<PathBuf, String> {
    let current = root.join("current");
    match std::fs::symlink_metadata(&current) {
        Ok(_) => {
            let pinned = std::fs::canonicalize(&current)
                .map_err(|e| format!("resolving {}: {e}", current.display()))?;
            let meta =
                std::fs::metadata(&pinned).map_err(|e| format!("inspecting {}: {e}", pinned.display()))?;
            if !meta.is_dir() {
                return Err(format!("{} is not a directory", current.display()));
            }
            Ok(pinned)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::fs::symlink_metadata(root) {
            Ok(_) => std::fs::canonicalize(root).map_err(|e| format!("resolving {}: {e}", root.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(root.to_path_buf()),
            Err(err) => Err(format!("inspecting {}: {err}", root.display())),
        },
        Err(e) => Err(format!("inspecting {}: {e}", current.display())),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ManifestEntry {
    name: String,
    bytes: String,
    sum: String,
}

#[derive(Debug, PartialEq, Eq)]
struct VerifiedManifest {
    id: String,
    entries: Vec<ManifestEntry>,
}

fn is_safe_manifest_name(name: &str) -> bool {
    !name.is_empty()
        && name != MANIFEST_NAME
        && !name.starts_with('.')
        && !name.contains('/')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_canonical_uint(s: &str) -> bool {
    s == "0" || (!s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_manifest_url(url: &str) -> bool {
    !url.is_empty() && !url.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

/// Checks via `symlink_metadata` that `path` is a regular file (never a symlink, dangling symlink,
/// FIFO, directory, or device) before opening it, and re-checks the opened descriptor.
fn open_regular_file(path: &Path) -> Result<std::fs::File, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{} must be a regular file, not a symlink",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let fmeta = file.metadata().map_err(|e| format!("{}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(format!("{} changed while opening", path.display()));
        }
    }
    Ok(file)
}

/// Parses and validates UTF-8 `MANIFEST.tsv` contents without opening any list file on disk.
/// Mirrors `validate_manifest` in `tools/urlfilter-oracle/fetch-top-lists.sh` so shell and Rust
/// accept and reject the same manifest set.
fn parse_manifest(text: &str) -> Result<VerifiedManifest, String> {
    if text.contains('\0') {
        return Err("MANIFEST.tsv contains a NUL byte".to_string());
    }
    if text.contains('\r') {
        return Err("MANIFEST.tsv contains a carriage return".to_string());
    }
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Err("MANIFEST.tsv is empty".to_string());
    };
    if !header.starts_with("# picket top-lists snapshot ") {
        return Err(format!("bad MANIFEST.tsv header: {header:?}"));
    }

    let mut seen = BTreeSet::new();
    let mut entries = Vec::with_capacity(LISTS.len());
    let mut id_input = String::new();
    for line in lines {
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            return Err("blank line in MANIFEST.tsv".to_string());
        }
        let mut parts = line.split('\t');
        let (Some(name), Some(bytes), Some(sum), Some(url), Some(rev), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(format!("bad MANIFEST.tsv line {line:?}"));
        };
        if !is_safe_manifest_name(name) {
            return Err(format!("bad list name in MANIFEST.tsv: {name:?}"));
        }
        if !LISTS.contains(&name) {
            return Err(format!("unexpected list name in MANIFEST.tsv: {name:?}"));
        }
        if !seen.insert(name) {
            return Err(format!("duplicate list name in MANIFEST.tsv: {name:?}"));
        }
        if !is_canonical_uint(bytes) {
            return Err(format!("bad byte count for {name} in MANIFEST.tsv: {bytes:?}"));
        }
        if !is_sha256_hex(sum) {
            return Err(format!("bad sha256 for {name} in MANIFEST.tsv: {sum:?}"));
        }
        if !is_valid_manifest_url(url) {
            return Err(format!("bad URL for {name} in MANIFEST.tsv: {url:?}"));
        }
        if rev.is_empty() {
            return Err(format!("missing revision for {name} in MANIFEST.tsv"));
        }
        writeln!(id_input, "{sum}  {name}").unwrap();
        entries.push(ManifestEntry {
            name: name.to_string(),
            bytes: bytes.to_string(),
            sum: sum.to_string(),
        });
    }

    let missing: Vec<&str> = LISTS
        .iter()
        .copied()
        .filter(|list| !seen.contains(*list))
        .collect();
    if !missing.is_empty() {
        return Err(format!("incomplete MANIFEST.tsv: missing {}", missing.join(", ")));
    }
    let id: String = common::sha256_hex(id_input.as_bytes()).chars().take(16).collect();
    let expected_header = format!("# picket top-lists snapshot {id}");
    if header != expected_header {
        return Err(format!(
            "MANIFEST.tsv's id doesn't match its entries (expected {expected_header:?}, got {header:?})"
        ));
    }
    Ok(VerifiedManifest { id, entries })
}

/// Loads and validates `MANIFEST.tsv` from `d` before any list file is opened.
/// Returns `Ok(None)` strictly when `MANIFEST.tsv` does not exist (`NotFound`), never for a
/// dangling symlink, symlink, FIFO, directory, or non-UTF-8 file.
fn load_manifest(d: &Path) -> Result<Option<VerifiedManifest>, String> {
    let manifest_path = d.join(MANIFEST_NAME);
    match std::fs::symlink_metadata(&manifest_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("inspecting {}: {e}", manifest_path.display())),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "{} must be a regular file, not a symlink",
                manifest_path.display()
            ));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(format!("{} is not a regular file", manifest_path.display()));
        }
        Ok(_) => {}
    }
    let mut file = open_regular_file(&manifest_path)?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)
        .map_err(|e| format!("reading {}: {e}", manifest_path.display()))?;
    let text =
        String::from_utf8(raw).map_err(|e| format!("{} is not valid UTF-8: {e}", manifest_path.display()))?;
    parse_manifest(&text).map(Some)
}

/// A pinned snapshot whose manifest has been validated and whose regular list file descriptors
/// were opened under the cache's shared publish lock before that lock was released. Holding only
/// open FDs (not buffered contents) keeps peak memory bounded to one list at a time while keeping
/// the bytes safe even if a subsequent publisher removes a `.hold` dir or prunes the snapshot.
struct OpenedSnapshot {
    dir: PathBuf,
    manifest: Option<VerifiedManifest>,
    files: BTreeMap<&'static str, std::fs::File>,
}

fn open_snapshot(root_or_dir: &Path, resolve_current: bool) -> Result<OpenedSnapshot, String> {
    open_snapshot_with_hook(root_or_dir, resolve_current, || {})
}

fn open_snapshot_with_hook(
    root_or_dir: &Path,
    resolve_current: bool,
    after_lock: impl FnOnce(),
) -> Result<OpenedSnapshot, String> {
    let shared_lock = acquire_shared_cache_lock(root_or_dir)?;
    after_lock();
    let dir = if resolve_current {
        resolve_snapshot_dir(root_or_dir)?
    } else {
        match std::fs::symlink_metadata(root_or_dir) {
            Ok(_) => std::fs::canonicalize(root_or_dir)
                .map_err(|e| format!("resolving {}: {e}", root_or_dir.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => root_or_dir.to_path_buf(),
            Err(e) => return Err(format!("inspecting {}: {e}", root_or_dir.display())),
        }
    };
    let manifest = load_manifest(&dir)?;
    let mut files = BTreeMap::new();
    match &manifest {
        Some(m) => {
            for entry in &m.entries {
                let &list_name = LISTS.iter().find(|&&l| l == entry.name).unwrap();
                let path = dir.join(list_name);
                let file = open_regular_file(&path)?;
                let meta = file
                    .metadata()
                    .map_err(|e| format!("{list_name}, listed in {}/{MANIFEST_NAME}: {e}", dir.display()))?;
                if meta.len().to_string() != entry.bytes {
                    return Err(format!(
                        "{list_name} isn't the file {MANIFEST_NAME} records in {} (run fetch-top-lists.sh verify)",
                        dir.display()
                    ));
                }
                files.insert(list_name, file);
            }
        }
        None => {
            for &list in LISTS {
                let path = dir.join(list);
                match std::fs::symlink_metadata(&path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(format!("inspecting {}: {e}", path.display())),
                    Ok(_) => {
                        files.insert(list, open_regular_file(&path)?);
                    }
                }
            }
        }
    }
    drop(shared_lock);
    Ok(OpenedSnapshot { dir, manifest, files })
}

/// Streams an already-open regular list file in fixed chunks to check its byte count and SHA-256
/// without buffering the entire file in memory.
fn verify_open_file_streaming(
    mut file: std::fs::File,
    d: &Path,
    entry: &ManifestEntry,
) -> Result<(), String> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("{}, listed in {}/{MANIFEST_NAME}: {e}", entry.name, d.display()))?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).unwrap();
        hasher.update(&buf[..n]);
    }
    let mut sum = String::with_capacity(64);
    for b in hasher.finalize() {
        write!(sum, "{b:02x}").unwrap();
    }
    if total.to_string() != entry.bytes || sum != entry.sum {
        return Err(format!(
            "{} isn't the file {MANIFEST_NAME} records in {} (run fetch-top-lists.sh verify)",
            entry.name,
            d.display()
        ));
    }
    Ok(())
}

/// Reads an already-open regular list file once into memory, verifies its byte count and SHA-256
/// on the exact bytes read, and returns them as UTF-8 for parity comparison without reopening.
fn read_verified_file_text(
    mut file: std::fs::File,
    d: &Path,
    entry: &ManifestEntry,
) -> Result<String, String> {
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)
        .map_err(|e| format!("{}, listed in {}/{MANIFEST_NAME}: {e}", entry.name, d.display()))?;
    if raw.len().to_string() != entry.bytes || common::sha256_hex(&raw) != entry.sum {
        return Err(format!(
            "{} isn't the file {MANIFEST_NAME} records in {} (run fetch-top-lists.sh verify)",
            entry.name,
            d.display()
        ));
    }
    String::from_utf8(raw).map_err(|e| format!("{}/{}: invalid UTF-8: {e}", d.display(), entry.name))
}

/// Verifies a snapshot directory (acquiring any cache shared lock before resolving symlinks,
/// validating the manifest, opening all regular list descriptors, releasing the lock, then
/// streaming each open descriptor). Returns `Ok(Some(id))`, `Ok(None)` strictly when
/// `MANIFEST.tsv` is absent (`NotFound`), or `Err` on any mismatch.
fn verify_snapshot_checked(d: &Path) -> Result<Option<String>, String> {
    let mut opened = open_snapshot(d, false)?;
    let Some(manifest) = opened.manifest else {
        return Ok(None);
    };
    for entry in &manifest.entries {
        let file = opened.files.remove(entry.name.as_str()).unwrap();
        verify_open_file_streaming(file, &opened.dir, entry)?;
    }
    Ok(Some(manifest.id))
}

fn dotted(n: &str) -> Vec<Vec<u8>> {
    n.split('.').map(|l| l.as_bytes().to_vec()).collect()
}

/// Names a list's own rules reach: each sampled key, a name below it, and a name around a
/// pattern's literal; plus the corpus names.
fn names_for(lines: &[String]) -> Vec<Vec<Vec<u8>>> {
    let rules = parse_rules(lines);
    let mut set: BTreeSet<String> = BTreeSet::new();
    let keyed: Vec<_> = rules.iter().filter_map(|r| r.name()).collect();
    let step = (keyed.len() / (SAMPLE / 2)).max(1);
    for n in keyed.iter().step_by(step) {
        set.insert(n.as_str().to_string());
        set.insert(format!("x.{}", n.as_str()));
    }
    let patterns: Vec<_> = rules
        .iter()
        .filter(|r| matches!(r.kind, Kind::Pattern | Kind::Regex))
        .filter_map(|r| r.pattern_spec()?.shortcut)
        .collect();
    let step = (patterns.len() / 1_000).max(1);
    for s in patterns.iter().step_by(step) {
        let lit: String = s
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let lit = lit.trim_matches('.');
        if !lit.is_empty() && !lit.contains("..") && lit.len() < 200 {
            set.insert(format!("{lit}.example.com"));
            set.insert(format!("a.{lit}"));
        }
    }
    set.extend(common::ORDINARY_NAMES.iter().map(|n| n.to_string()));
    let mut out: Vec<Vec<Vec<u8>>> = set.iter().map(|n| dotted(n)).collect();
    out.extend(common::unusual_names());
    out
}

/// Addresses: the corpus's, plus each sampled IP or range start of the list.
fn ips_for(lines: &[String]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = common::IP_CHECKS.iter().map(|s| s.parse().unwrap()).collect();
    let found: Vec<IpAddr> = lines
        .iter()
        .filter_map(|l| {
            let t = l.trim().trim_start_matches("||").trim_end_matches('^');
            let t = t.split('/').next()?;
            t.parse::<IpAddr>().ok()
        })
        .collect();
    let step = (found.len() / 2_000).max(1);
    out.extend(found.iter().step_by(step).copied());
    out
}

fn queries(names: &[Vec<Vec<u8>>], ips: &[IpAddr]) -> Vec<Query> {
    let mut out = Vec::new();
    for n in names {
        out.push(Query {
            target: Target::Name(n.clone()),
            qtype: 1,
            client_ip: None,
            client_name: None,
            tags: vec![],
        });
        out.push(Query {
            target: Target::Name(n.clone()),
            qtype: 28,
            client_ip: Some("192.168.1.5".parse().unwrap()),
            client_name: Some("kid".into()),
            tags: vec!["device_phone".into()],
        });
    }
    for ip in ips {
        out.push(Query {
            target: Target::Ip(*ip),
            qtype: if ip.is_ipv4() { 1 } else { 28 },
            client_ip: None,
            client_name: None,
            tags: vec![],
        });
    }
    out
}

#[test]
fn top_lists_differential() {
    let Some(bin) = common::oracle_bin("top_lists_differential") else {
        return;
    };
    let mut opened = open_snapshot(&cache_root(), true).unwrap_or_else(|e| panic!("{e}"));
    let mut report = String::new();
    match &opened.manifest {
        Some(m) => {
            writeln!(
                report,
                "top-lists snapshot {} ({}), manifest verified",
                m.id,
                opened.dir.display()
            )
            .unwrap();
        }
        None => {
            assert!(
                !common::live(),
                "PICKET_PARITY_LIVE=1: no MANIFEST.tsv in {} (fetch a snapshot with tools/urlfilter-oracle/fetch-top-lists.sh)",
                opened.dir.display()
            );
            writeln!(
                report,
                "UNVERIFIED top lists: no MANIFEST.tsv in {}; this result names no snapshot",
                opened.dir.display()
            )
            .unwrap();
        }
    }
    let mut failures = Vec::new();
    let mut ran = 0usize;
    for list in LISTS {
        let text = match &opened.manifest {
            Some(m) => {
                let entry = m.entries.iter().find(|e| e.name == *list).unwrap();
                let file = opened.files.remove(*list).unwrap();
                read_verified_file_text(file, &opened.dir, entry).unwrap_or_else(|e| panic!("{e}"))
            }
            None => {
                let Some(mut file) = opened.files.remove(*list) else {
                    assert!(
                        !common::live(),
                        "PICKET_PARITY_LIVE=1: {list} is missing in {}",
                        opened.dir.display()
                    );
                    writeln!(
                        report,
                        "[{list}] NOT COMPARED: not present in {}",
                        opened.dir.display()
                    )
                    .unwrap();
                    continue;
                };
                let mut raw = Vec::new();
                file.read_to_end(&mut raw)
                    .unwrap_or_else(|e| panic!("reading {}/{list}: {e}", opened.dir.display()));
                String::from_utf8(raw)
                    .unwrap_or_else(|e| panic!("{}/{list} is not valid UTF-8: {e}", opened.dir.display()))
            }
        };
        ran += 1;
        let lines: Vec<String> = text.lines().map(String::from).collect();
        drop(text);
        let names = names_for(&lines);
        let ips = ips_for(&lines);
        let case = Case {
            id: format!("top-{list}"),
            group: Group::Main,
            rules: lines.clone(),
            queries: queries(&names, &ips),
        };
        let cases = vec![case];
        let oracle = run_oracle(&bin, &cases);
        let case = &cases[0];
        let m = block_matcher(parse_rules(&case.rules));
        let alt = common::Alternatives::new(&case.rules);
        let mut tally: BTreeMap<&str, u64> = BTreeMap::new();
        let mut examples: Vec<String> = Vec::new();
        for (qi, q) in case.queries.iter().enumerate() {
            let ours = decision(&evaluate(&m, q).outcome);
            let theirs = normalise_oracle(&oracle[0][qi]);
            let class = if ours == theirs {
                if theirs == "none" {
                    "agree (none)"
                } else {
                    "agree (decided)"
                }
            } else {
                match alt.explain(q, &theirs) {
                    Explained::Extension => "excluded: protocol/port extension",
                    Explained::UnusualBytes => "excluded: unusual bytes",
                    Explained::PathNames => "owner decision: path rules × `/` names (R10)",
                    Explained::No => {
                        examples.push(format!(
                            "{} qtype={}: picket={ours} adguard={theirs}",
                            q.host_text(),
                            q.qtype
                        ));
                        "disagree"
                    }
                }
            };
            *tally.entry(class).or_default() += 1;
        }
        let agree = tally.get("agree (none)").copied().unwrap_or(0)
            + tally.get("agree (decided)").copied().unwrap_or(0);
        let total = agree + tally.get("disagree").copied().unwrap_or(0);
        let pct = agree as f64 * 100.0 / total.max(1) as f64;
        writeln!(
            report,
            "[{list}] {} rules, {} queries: {agree}/{total} agree ({pct:.4} %); {tally:?}",
            lines.len(),
            case.queries.len()
        )
        .unwrap();
        for e in examples.iter().take(20) {
            writeln!(report, "    {e}").unwrap();
        }
        if pct < 99.99 {
            failures.push(format!("{list}: {pct:.4} %"));
        }
    }
    eprintln!("{report}");
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort test report file write"
    )]
    let _ = std::fs::write(
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("top-lists-report.txt"),
        &report,
    );
    if ran == 0 {
        eprintln!(
            "NO LIVE COMPARISON: no top lists in {} (run tools/urlfilter-oracle/fetch-top-lists.sh)",
            opened.dir.display()
        );
    }
    assert!(failures.is_empty(), "below 99.99 %: {failures:?}\n{report}");
}

mod manifest_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("top-lists-{label}-{}-{id}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            if self.0.exists() && std::fs::remove_dir_all(&self.0).is_err() {
                #[cfg(unix)]
                let _status = std::process::Command::new("find")
                    .arg(&self.0)
                    .args(["-type", "d", "-exec", "chmod", "u+rwx", "--", "{}", ";"])
                    .status();
                let _res = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    fn fixture_lists(tag: &str) -> [(&'static str, Vec<u8>); 5] {
        [
            (
                "adguard-dns.txt",
                format!("! Version: 1.0-{tag}\n||ads-{tag}.example^\n").into_bytes(),
            ),
            (
                "easylist.txt",
                format!("! Last modified: 06 Dec 2026 ({tag})\n||banner-{tag}.example^\n").into_bytes(),
            ),
            (
                "hagezi-pro.txt",
                format!("||tracker-{tag}.example^\n").into_bytes(),
            ),
            (
                "hagezi-tif.txt",
                format!("||malware-{tag}.example^\n").into_bytes(),
            ),
            (
                "firehol-level1.netset",
                format!("192.0.2.0/24 # {tag}\n").into_bytes(),
            ),
        ]
    }

    fn row_for(name: &str, bytes: usize, sum: &str, url: &str, rev: &str) -> String {
        format!("{name}\t{bytes}\t{sum}\t{url}\t{rev}")
    }

    fn build_manifest(
        rows: &[String],
        id_override: Option<&str>,
        headers: bool,
        trailing_nl: bool,
    ) -> (String, String) {
        let mut id_in = String::new();
        for row in rows {
            let mut p = row.split('\t');
            if let (Some(n), Some(_), Some(s)) = (p.next(), p.next(), p.next()) {
                writeln!(id_in, "{s}  {n}").unwrap();
            }
        }
        let id: String = common::sha256_hex(id_in.as_bytes()).chars().take(16).collect();
        let mut out = format!("# picket top-lists snapshot {}\n", id_override.unwrap_or(&id));
        if headers {
            out.push_str("# fetched 2026-12-06T00:00:00Z\n# name\tbytes\tsha256\turl\trevision\n");
        }
        for (i, row) in rows.iter().enumerate() {
            out.push_str(row);
            if trailing_nl || i + 1 < rows.len() {
                out.push('\n');
            }
        }
        (id, out)
    }

    fn write_fixture_files(dir: &Path, tag: &str) -> Vec<String> {
        std::fs::create_dir_all(dir).unwrap();
        fixture_lists(tag)
            .into_iter()
            .map(|(name, bytes)| {
                std::fs::write(dir.join(name), &bytes).unwrap();
                row_for(
                    name,
                    bytes.len(),
                    &common::sha256_hex(&bytes),
                    &format!("https://fixture.test/{tag}/{name}"),
                    "version 1",
                )
            })
            .collect()
    }

    fn splice_after_first_line(s: &str, insert: &[u8]) -> Vec<u8> {
        let mut out = s.as_bytes().to_vec();
        let pos = s.find('\n').unwrap() + 1;
        out.splice(pos..pos, insert.iter().copied());
        out
    }

    #[test]
    fn rust_verifier_validates_filenames_checks_regular_files_and_hashes_comparison_bytes() {
        let tmp = TempDir::new("rust-core");
        std::fs::write(tmp.path().join("outside.txt"), b"outside\n").unwrap();
        let snap = tmp.path().join("snap");
        std::fs::create_dir_all(&snap).unwrap();

        assert_eq!(verify_snapshot_checked(&snap), Ok(None));
        std::fs::create_dir_all(snap.join(MANIFEST_NAME)).unwrap();
        assert!(verify_snapshot_checked(&snap).is_err());
        std::fs::remove_dir(snap.join(MANIFEST_NAME)).unwrap();
        std::fs::write(snap.join(MANIFEST_NAME), b"# bad \xff\xfe\n").unwrap();
        assert!(verify_snapshot_checked(&snap).is_err());

        // Bad/unexpected/reserved names must fail in pass 1 before opening any list file.
        let sum = common::sha256_hex(b"outside\n");
        for (bad_name, reason) in [
            ("../outside.txt", "bad list name"),
            ("/etc/hosts", "bad list name"),
            (".hidden", "bad list name"),
            ("sub/adguard-dns.txt", "bad list name"),
            (MANIFEST_NAME, "bad list name"),
            ("extra.txt", "unexpected list name"),
        ] {
            let mut rows = vec![row_for(bad_name, 8, &sum, "https://fixture.test/x", "v1")];
            rows.extend(
                LISTS
                    .iter()
                    .map(|n| row_for(n, 8, &sum, "https://fixture.test/ok", "v1")),
            );
            std::fs::write(
                snap.join(MANIFEST_NAME),
                build_manifest(&rows, None, true, true).1,
            )
            .unwrap();
            let err = verify_snapshot_checked(&snap).unwrap_err();
            assert!(
                err.contains(reason),
                "{bad_name:?}: expected {reason:?}, got {err}"
            );
        }

        // Valid snapshot: open_snapshot + read_verified_file_text hashes exact comparison bytes
        // and detects same-length tampering.
        let rows = write_fixture_files(&snap, "v1");
        let (id, manifest) = build_manifest(&rows, None, true, true);
        std::fs::write(snap.join(MANIFEST_NAME), manifest).unwrap();
        let mut opened = open_snapshot(&snap, false).unwrap();
        let m = opened.manifest.as_ref().unwrap();
        assert_eq!(m.id, id);
        let first = &m.entries[0];
        let f = opened.files.remove(first.name.as_str()).unwrap();
        assert!(
            read_verified_file_text(f, &opened.dir, first)
                .unwrap()
                .contains("ads-v1.example")
        );
        let mut tampered = std::fs::read(snap.join(&first.name)).unwrap();
        tampered[0] = b'#';
        std::fs::write(snap.join(&first.name), tampered).unwrap();
        let mut opened_bad = open_snapshot(&snap, false).unwrap();
        let f_bad = opened_bad.files.remove(first.name.as_str()).unwrap();
        assert!(read_verified_file_text(f_bad, &opened_bad.dir, first).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let cache = tmp.path().join("cache");
            let snaps = cache.join("snapshots");
            let s1 = snaps.join("0123456789abcdef");
            let s2 = snaps.join("fedcba9876543210");
            std::fs::create_dir_all(&s1).unwrap();
            std::fs::create_dir_all(&s2).unwrap();
            symlink("snapshots/missing", cache.join("current")).unwrap();
            assert!(resolve_snapshot_dir(&cache).is_err());

            // Managed lock-dir lookup handles all relative/trailing/dangling spellings without
            // resolving `current`, and returns None for standalone directories.
            let canon_snaps = std::fs::canonicalize(&snaps).unwrap();
            assert_eq!(
                find_snapshots_lock_dir_in(Path::new("."), &s1),
                Some(canon_snaps.clone())
            );
            assert_eq!(
                find_snapshots_lock_dir_in(Path::new("./"), &s1),
                Some(canon_snaps.clone())
            );
            assert_eq!(
                find_snapshots_lock_dir_in(Path::new("../0123456789abcdef"), &s2),
                Some(canon_snaps.clone())
            );
            assert_eq!(
                find_snapshots_lock_dir_in(Path::new("current"), &cache),
                Some(canon_snaps.clone())
            );
            assert_eq!(
                find_snapshots_lock_dir_in(Path::new("./current/."), &cache),
                Some(canon_snaps.clone())
            );
            assert_eq!(
                find_snapshots_lock_dir_in(&cache.join("current/"), tmp.path()),
                Some(canon_snaps.clone())
            );
            assert_eq!(
                find_snapshots_lock_dir_in(Path::new("."), &cache),
                Some(canon_snaps.clone())
            );
            assert_eq!(find_snapshots_lock_dir_in(&cache, tmp.path()), Some(canon_snaps));
            assert_eq!(find_snapshots_lock_dir_in(Path::new("."), &snap), None);
            assert_eq!(find_snapshots_lock_dir_in(&snap, tmp.path()), None);

            let sym_snap = tmp.path().join("sym-snap");
            std::fs::create_dir_all(&sym_snap).unwrap();
            symlink("missing-manifest.tsv", sym_snap.join(MANIFEST_NAME)).unwrap();
            assert!(verify_snapshot_checked(&sym_snap).is_err());
        }
    }

    // Shell integration tests target Linux/GNU runners (`sha256sum`, `mv -T`, `flock`, `iconv`, `mkfifo`).
    #[cfg(target_os = "linux")]
    struct ShellRig {
        tmp: TempDir,
        bin: PathBuf,
        upstream: PathBuf,
        curl_log: PathBuf,
    }

    #[cfg(target_os = "linux")]
    impl ShellRig {
        fn new(label: &str) -> Self {
            let tmp = TempDir::new(label);
            let (bin, upstream, curl_log) = (
                tmp.path().join("bin"),
                tmp.path().join("upstream"),
                tmp.path().join("curl.log"),
            );
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::create_dir_all(&upstream).unwrap();
            std::fs::write(&curl_log, b"").unwrap();
            Self::write_exec(
                &bin.join("curl"),
                concat!(
                    "#!/bin/sh\nset -eu\nout=''; url=''\n",
                    "while [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift 2 ;;",
                    " --proto|--retry|--max-time|--max-filesize) shift 2 ;; -*) shift ;; *) url=\"$1\"; shift ;; esac; done\n",
                    "printf '%s\\n' \"$url\" >> \"$STUB_CURL_LOG\"\n",
                    "rel=\"${url#https://fixture.test/}\"\n",
                    "[ -f \"$STUB_CURL_SRC/$rel\" ] && cp \"$STUB_CURL_SRC/$rel\" \"$out\" || cp \"$STUB_CURL_SRC/${url##*/}\" \"$out\"\n",
                    "if [ -n \"${STUB_BARRIER_FILE:-}\" ] && [ \"${url##*/}\" = \"firehol-level1.netset\" ]; then\n",
                    "  printf '1\\n' >> \"$STUB_BARRIER_FILE\"; i=0\n",
                    "  while [ \"$(wc -l < \"$STUB_BARRIER_FILE\" | tr -d ' ')\" -lt \"${STUB_BARRIER_COUNT:-2}\" ]; do\n",
                    "    i=$((i + 1)); [ \"$i\" -lt 200 ] || break; sleep 0.01\n",
                    "  done\nfi\n",
                ),
            );
            Self {
                tmp,
                bin,
                upstream,
                curl_log,
            }
        }

        fn write_exec(path: &Path, body: &str) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(path, body).unwrap();
            let mut p = std::fs::metadata(path).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(path, p).unwrap();
        }

        fn mkfifo(path: &Path) {
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(path)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        fn run(
            &self,
            cache: &Path,
            bin: Option<&Path>,
            env: &[(&str, &str)],
            args: &[&str],
        ) -> std::process::Output {
            let script =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/urlfilter-oracle/fetch-top-lists.sh");
            let mut cmd = std::process::Command::new("sh");
            cmd.arg(script).args(args).env("PICKET_TOP_LISTS_DIR", cache);
            if let Some(b) = bin {
                let mut path = std::ffi::OsString::from(b.as_os_str());
                path.push(":");
                path.push(std::env::var_os("PATH").unwrap_or_default());
                cmd.env("PATH", path);
            }
            cmd.env("STUB_CURL_SRC", &self.upstream)
                .env("STUB_CURL_LOG", &self.curl_log);
            for (k, v) in env {
                cmd.env(k, v);
            }
            cmd.output().unwrap()
        }

        fn repro(&self, cache: &Path, manifest: &Path) -> std::process::Output {
            self.run(
                cache,
                Some(&self.bin),
                &[],
                &["reproduce", manifest.to_str().unwrap()],
            )
        }

        fn assert_verify_agrees(&self, label: &str, snap: &Path, expected_ok: bool) {
            let rust = verify_snapshot_checked(snap);
            let shell = self.run(snap, None, &[], &["verify", snap.to_str().unwrap()]);
            assert_eq!(
                matches!(rust, Ok(Some(_))),
                expected_ok,
                "[{label}] Rust={rust:?}"
            );
            assert_eq!(
                shell.status.success(),
                expected_ok,
                "[{label}] shell={}",
                String::from_utf8_lossy(&shell.stderr)
            );
            if expected_ok {
                let id = rust.unwrap().unwrap();
                assert!(
                    String::from_utf8_lossy(&shell.stdout).contains(&format!("snapshot {id} verified")),
                    "[{label}]"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn manifest_verification_agrees_between_shell_and_rust() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("verify-agree");
        let snap = rig.tmp.path().join("snap");
        let rows = write_fixture_files(&snap, "base");
        let (base_id, base_m) = build_manifest(&rows, None, true, true);
        let extra = b"||extra.example^\n";
        let esum = common::sha256_hex(extra);
        std::fs::write(snap.join("extra.txt"), extra).unwrap();
        std::fs::write(rig.tmp.path().join("outside.txt"), extra).unwrap();

        let mut rev_rows = rows.clone();
        rev_rows.reverse();
        let mut utf8_rows = rows.clone();
        utf8_rows[0] = utf8_rows[0].replacen("version 1", "version 1 — café \u{10FFFF}", 1);
        let utf8_m = build_manifest(&utf8_rows, None, true, true).1.replacen(
            "# fetched ",
            "# note: café \u{10FFFF}\n# fetched ",
            1,
        );
        for (label, m) in [
            ("valid", base_m.clone()),
            (
                "unterminated-final-row",
                build_manifest(&rows, None, true, false).1,
            ),
            ("permuted-order", build_manifest(&rev_rows, None, true, true).1),
            ("minimal-header", build_manifest(&rows, None, false, true).1),
            ("utf8-max-scalar-u10ffff", utf8_m),
        ] {
            std::fs::write(snap.join(MANIFEST_NAME), m).unwrap();
            rig.assert_verify_agrees(label, &snap, true);
        }

        let (n0, b0) = &fixture_lists("base")[0];
        let s0 = common::sha256_hex(b0);
        let u0 = "https://fixture.test/base/adguard-dns.txt";
        let replace0 = |row: String| {
            let mut r = rows.clone();
            r[0] = row;
            build_manifest(&r, None, true, true).1.into_bytes()
        };
        let append = |base: &[String], row: String, nl: bool| {
            let mut r = base.to_vec();
            r.push(row);
            build_manifest(&r, None, true, nl).1.into_bytes()
        };
        let mut bad_last = rows.clone();
        bad_last[4] = row_for("firehol-level1.netset", 19, &"0".repeat(64), u0, "v1");
        let mut bad_utf8_rev = base_m.as_bytes().to_vec();
        let pos = base_m.find("version 1").unwrap();
        bad_utf8_rev.splice(pos..pos + 9, b"ver \x80".iter().copied());
        let mut bad_scalar_rev = base_m.as_bytes().to_vec();
        bad_scalar_rev.splice(pos..pos + 9, b"v\xf4\x90\x80\x80".iter().copied());

        for (label, content) in [
            (
                "header-only",
                build_manifest(&[], None, true, true).1.into_bytes(),
            ),
            (
                "incomplete",
                build_manifest(&rows[..4], None, true, true).1.into_bytes(),
            ),
            ("dup-5th", append(&rows[..4], rows[0].clone(), true)),
            ("dup-6th", append(&rows, rows[0].clone(), true)),
            ("dup-6th-no-nl", append(&rows, rows[0].clone(), false)),
            (
                "extra-list",
                append(&rows, row_for("extra.txt", extra.len(), &esum, u0, "v1"), true),
            ),
            (
                "reserved-name",
                append(&rows, row_for(MANIFEST_NAME, extra.len(), &esum, u0, "v1"), true),
            ),
            (
                "path-traversal",
                append(
                    &rows,
                    row_for("../outside.txt", extra.len(), &esum, u0, "v1"),
                    true,
                ),
            ),
            (
                "wrong-id",
                build_manifest(&rows, Some("0000000000000000"), true, true)
                    .1
                    .into_bytes(),
            ),
            (
                "bad-prefix",
                base_m
                    .replacen(
                        &format!("# picket top-lists snapshot {base_id}"),
                        &format!("# wrong {base_id}"),
                        1,
                    )
                    .into_bytes(),
            ),
            (
                "bad-last-no-nl",
                build_manifest(&bad_last, None, true, false).1.into_bytes(),
            ),
            ("wrong-bytes", replace0(row_for(n0, b0.len() + 1, &s0, u0, "v1"))),
            (
                "leading-zero",
                replace0(format!("{n0}\t0{}\t{s0}\t{u0}\tv1", b0.len())),
            ),
            (
                "upper-sha",
                replace0(row_for(n0, b0.len(), &s0.to_ascii_uppercase(), u0, "v1")),
            ),
            ("blank-line", format!("{base_m}\n").into_bytes()),
            ("crlf", base_m.replace('\n', "\r\n").into_bytes()),
            (
                "nul-byte",
                base_m.replacen("# fetched ", "# fetched \0", 1).into_bytes(),
            ),
            (
                "non-utf8-comment",
                splice_after_first_line(&base_m, b"# bad \xff\xfe\n"),
            ),
            ("non-utf8-rev", bad_utf8_rev),
            (
                "out-of-range-scalar-comment",
                splice_after_first_line(&base_m, b"# bad \xf4\x90\x80\x80\n"),
            ),
            ("out-of-range-scalar-rev", bad_scalar_rev),
            ("extra-col", replace0(format!("{}\textra", rows[0]))),
            ("empty-rev", replace0(row_for(n0, b0.len(), &s0, u0, ""))),
            ("empty-url", replace0(row_for(n0, b0.len(), &s0, "", "v1"))),
        ] {
            std::fs::write(snap.join(MANIFEST_NAME), content).unwrap();
            rig.assert_verify_agrees(label, &snap, false);
        }

        // Symlinks, dangling symlinks, FIFOs, corrupted and missing entries.
        let (ext_m, ext_l) = (rig.tmp.path().join("ext.tsv"), rig.tmp.path().join("ext.txt"));
        std::fs::write(&ext_m, &base_m).unwrap();
        std::fs::copy(snap.join("easylist.txt"), &ext_l).unwrap();
        for (label, kind) in [
            ("symlink-manifest", 0u8),
            ("dangling-manifest", 1),
            ("fifo-manifest", 2),
        ] {
            std::fs::remove_file(snap.join(MANIFEST_NAME)).unwrap();
            match kind {
                0 => symlink(&ext_m, snap.join(MANIFEST_NAME)).unwrap(),
                1 => symlink(rig.tmp.path().join("missing.tsv"), snap.join(MANIFEST_NAME)).unwrap(),
                _ => ShellRig::mkfifo(&snap.join(MANIFEST_NAME)),
            }
            assert!(
                verify_snapshot_checked(&snap).is_err(),
                "[{label}] must not return Ok(None)"
            );
            rig.assert_verify_agrees(label, &snap, false);
        }
        std::fs::remove_file(snap.join(MANIFEST_NAME)).unwrap();
        std::fs::write(snap.join(MANIFEST_NAME), &base_m).unwrap();

        for (label, kind) in [
            ("symlink-list", 0u8),
            ("dangling-list", 1),
            ("fifo-list", 2),
            ("corrupt-list", 3),
            ("missing-list", 4),
        ] {
            let p = snap.join("easylist.txt");
            if std::fs::symlink_metadata(&p).is_ok() {
                std::fs::remove_file(&p).unwrap();
            }
            match kind {
                0 => symlink(&ext_l, &p).unwrap(),
                1 => symlink(rig.tmp.path().join("missing.txt"), &p).unwrap(),
                2 => ShellRig::mkfifo(&p),
                3 => std::fs::write(&p, b"corrupted\n").unwrap(),
                _ => {}
            }
            rig.assert_verify_agrees(label, &snap, false);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reproduce_validates_manifest_and_sizes_before_publishing() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("repro-validate");
        let rows = write_fixture_files(&rig.upstream.join("v1"), "v1");
        let cache = rig.tmp.path().join("cache");
        let (expected_id, no_nl) = build_manifest(&rows, None, true, false);
        let m_path = rig.tmp.path().join("no-nl.tsv");
        std::fs::write(&m_path, &no_nl).unwrap();

        assert!(rig.repro(&cache, &m_path).status.success());
        rig.assert_verify_agrees("repro-no-nl", &cache.join("current"), true);
        assert_eq!(
            verify_snapshot_checked(&cache.join("current")),
            Ok(Some(expected_id.clone()))
        );

        let min_path = rig.tmp.path().join("minimal.tsv");
        std::fs::write(&min_path, build_manifest(&rows, None, false, true).1).unwrap();
        let min_cache = rig.tmp.path().join("cache-min");
        assert!(rig.repro(&min_cache, &min_path).status.success());
        rig.assert_verify_agrees("repro-minimal", &min_cache.join("current"), true);

        // Valid max Unicode scalar U+10FFFF reproduces and verifies across shell and Rust.
        let mut max_scalar_rows = rows.clone();
        max_scalar_rows[0] = max_scalar_rows[0].replacen("version 1", "version \u{10FFFF}", 1);
        let max_scalar_m = build_manifest(&max_scalar_rows, None, true, true).1.replacen(
            "# fetched ",
            "# scalar \u{10FFFF}\n# fetched ",
            1,
        );
        let ms_path = rig.tmp.path().join("max-scalar.tsv");
        std::fs::write(&ms_path, max_scalar_m).unwrap();
        let ms_cache = rig.tmp.path().join("cache-max-scalar");
        assert!(rig.repro(&ms_cache, &ms_path).status.success());
        rig.assert_verify_agrees("repro-max-scalar", &ms_cache.join("current"), true);

        let mut dup = rows.clone();
        dup.push(rows[0].clone());
        let mut reserved = rows.clone();
        reserved[4] = reserved[4].replacen("firehol-level1.netset", MANIFEST_NAME, 1);
        let mut non_https = rows.clone();
        non_https[0] = non_https[0].replacen("https://", "http://", 1);
        for (label, bytes) in [
            (
                "header-only",
                build_manifest(&[], None, true, true).1.into_bytes(),
            ),
            (
                "incomplete",
                build_manifest(&rows[..4], None, true, true).1.into_bytes(),
            ),
            ("duplicate", build_manifest(&dup, None, true, true).1.into_bytes()),
            (
                "reserved",
                build_manifest(&reserved, None, true, true).1.into_bytes(),
            ),
            (
                "wrong-id",
                build_manifest(&rows, Some("deadbeefdeadbeef"), true, true)
                    .1
                    .into_bytes(),
            ),
            (
                "non-https",
                build_manifest(&non_https, None, true, true).1.into_bytes(),
            ),
            ("non-utf8", splice_after_first_line(&no_nl, b"# bad \xff\xfe\n")),
            (
                "out-of-range-scalar",
                splice_after_first_line(&no_nl, b"# bad \xf4\x90\x80\x80\n"),
            ),
        ] {
            std::fs::write(&rig.curl_log, b"").unwrap();
            let bad = rig.tmp.path().join(format!("bad-{label}.tsv"));
            std::fs::write(&bad, bytes).unwrap();
            assert!(!rig.repro(&cache, &bad).status.success(), "[{label}] succeeded");
            assert!(
                std::fs::read_to_string(&rig.curl_log).unwrap().is_empty(),
                "[{label}] called curl"
            );
        }
        for kind in ["symlink", "fifo"] {
            std::fs::write(&rig.curl_log, b"").unwrap();
            let p = rig.tmp.path().join(format!("in-{kind}.tsv"));
            if kind == "symlink" {
                symlink(&m_path, &p).unwrap();
            } else {
                ShellRig::mkfifo(&p);
            }
            assert!(!rig.repro(&cache, &p).status.success(), "[{kind}] succeeded");
            assert!(
                std::fs::read_to_string(&rig.curl_log).unwrap().is_empty(),
                "[{kind}] called curl"
            );
        }

        // Wrong stated byte count with matching SHA-256 fails without publishing; drift preserves current.
        let (n0, b0) = &fixture_lists("v1")[0];
        let mut ws = rows.clone();
        ws[0] = row_for(
            n0,
            b0.len() + 7,
            &common::sha256_hex(b0),
            "https://fixture.test/v1/adguard-dns.txt",
            "version 1",
        );
        let ws_path = rig.tmp.path().join("wrong-size.tsv");
        std::fs::write(&ws_path, build_manifest(&ws, None, true, true).1).unwrap();
        let ws_cache = rig.tmp.path().join("cache-ws");
        assert!(!rig.repro(&ws_cache, &ws_path).status.success());
        assert!(!ws_cache.join("current").exists());

        let drifted = rig.tmp.path().join("drift");
        let _ = write_fixture_files(&drifted.join("v1"), "v1");
        std::fs::write(drifted.join("v1/hagezi-pro.txt"), b"||drifted^\n").unwrap();
        assert!(
            !rig.run(
                &cache,
                Some(&rig.bin),
                &[("STUB_CURL_SRC", drifted.to_str().unwrap())],
                &["reproduce", m_path.to_str().unwrap()]
            )
            .status
            .success()
        );
        assert_eq!(
            verify_snapshot_checked(&cache.join("current")),
            Ok(Some(expected_id))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn repair_and_interrupted_swap_recovery() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let rig = ShellRig::new("repair");
        let rows = write_fixture_files(&rig.upstream.join("v1"), "v1");
        for &name in LISTS {
            std::fs::set_permissions(
                rig.upstream.join("v1").join(name),
                std::fs::Permissions::from_mode(0o664),
            )
            .unwrap();
        }
        let (id, manifest) = build_manifest(&rows, None, true, true);
        let saved = rig.tmp.path().join("saved.tsv");
        std::fs::write(&saved, manifest).unwrap();
        let cache = rig.tmp.path().join("cache with spaces");
        let (snap, current) = (cache.join("snapshots").join(&id), cache.join("current"));

        assert!(rig.repro(&cache, &saved).status.success());
        rig.assert_verify_agrees("seeded", &current, true);
        let seeded_modes: Vec<(&str, u32)> = std::iter::once(MANIFEST_NAME)
            .chain(LISTS.iter().copied())
            .map(|n| {
                (
                    n,
                    std::fs::metadata(snap.join(n)).unwrap().permissions().mode() & 0o777,
                )
            })
            .collect();

        // Corrupt list inside a read-only 0555 snapshot dir: repair creates hardlinked .hold and
        // cleans .hold + .replacing without chmodding hard-linked published files.
        std::fs::write(snap.join("easylist.txt"), b"corrupt\n").unwrap();
        std::fs::set_permissions(&snap, std::fs::Permissions::from_mode(0o555)).unwrap();
        rig.assert_verify_agrees("corrupt", &current, false);
        let out = rig.repro(&cache, &saved);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        rig.assert_verify_agrees("repaired-list", &current, true);
        for (name, expected_mode) in seeded_modes {
            let mode = std::fs::metadata(snap.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, expected_mode,
                "{name} mode changed after hold cleanup: {mode:o} != {expected_mode:o}"
            );
            assert_eq!(
                mode & 0o111,
                0,
                "{name} gained execute bits after hold cleanup: {mode:o}"
            );
        }

        std::fs::remove_file(snap.join("firehol-level1.netset")).unwrap();
        assert!(rig.repro(&cache, &snap.join(MANIFEST_NAME)).status.success());
        rig.assert_verify_agrees("repaired-in-place", &current, true);

        let mut swapped = rows.clone();
        swapped.reverse();
        std::fs::write(
            snap.join(MANIFEST_NAME),
            build_manifest(&swapped, None, true, true).1,
        )
        .unwrap();
        assert!(rig.repro(&cache, &saved).status.success());
        assert_eq!(verify_snapshot_checked(&current), Ok(Some(id.clone())));

        let decoy = rig.tmp.path().join("decoy");
        std::fs::create_dir_all(&decoy).unwrap();
        std::fs::remove_dir_all(&snap).unwrap();
        symlink(&decoy, &snap).unwrap();
        assert!(rig.repro(&cache, &saved).status.success());
        assert!(!std::fs::symlink_metadata(&snap).unwrap().file_type().is_symlink());
        let reuse = rig.repro(&cache, &saved);
        assert!(
            reuse.status.success()
                && String::from_utf8_lossy(&reuse.stdout).contains(&format!("same bytes as snapshot {id}"))
        );

        // Interrupted repair #1: SIGKILL right after moving old -> .replacing; current stays valid on .hold.
        std::fs::write(snap.join("easylist.txt"), b"corrupt-pre-kill\n").unwrap();
        let kill_bin = rig.tmp.path().join("kill-bin");
        std::fs::create_dir_all(&kill_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), kill_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &kill_bin.join("mv"),
            "#!/bin/sh\n/usr/bin/mv \"$@\"\nfor a in \"$@\"; do case \"$a\" in */.replacing.*/old) kill -KILL \"$PPID\" ;; esac; done\n",
        );
        let cur_m = current.join(MANIFEST_NAME);
        assert!(
            !rig.run(
                &cache,
                Some(&kill_bin),
                &[],
                &["reproduce", cur_m.to_str().unwrap()]
            )
            .status
            .success()
        );
        rig.assert_verify_agrees("valid-mid-crash", &current, true);
        assert!(rig.repro(&cache, &cur_m).status.success());
        assert_eq!(
            std::fs::read_link(&current).unwrap(),
            PathBuf::from(format!("snapshots/{id}"))
        );
        rig.assert_verify_agrees("recovered-sigkill", &current, true);

        // Interrupted repair #2: pre-existing dangling `current` with `.replacing.<id>.*/old`.
        std::fs::write(snap.join("adguard-dns.txt"), b"corrupt-replacing\n").unwrap();
        let crashed = cache.join("snapshots").join(format!(".replacing.{id}.dead"));
        std::fs::create_dir_all(&crashed).unwrap();
        std::fs::rename(&snap, crashed.join("old")).unwrap();
        assert!(!current.exists());
        assert!(rig.repro(&cache, &cur_m).status.success());
        rig.assert_verify_agrees("recovered-dangling", &current, true);
        assert!(!crashed.exists());

        // Offline `fetch`: invalid scalar F4 90 80 80 in `! Version:` falls back cleanly while
        // valid max scalar U+10FFFF in `! Last modified:` is preserved; re-fetch repairs damage.
        let v1 = fixture_lists("v1");
        let bad_ver = b"! Version: bad \xf4\x90\x80\x80\n||ads-v1.example^\n";
        let max_mod = "! Last modified: ok \u{10FFFF}\n||banner-v1.example^\n".as_bytes();
        for (src, data) in [
            ("filter.txt", bad_ver.as_slice()),
            ("easylist.txt", max_mod),
            ("pro.txt", v1[2].1.as_slice()),
            ("tif.txt", v1[3].1.as_slice()),
            ("firehol_level1.netset", v1[4].1.as_slice()),
        ] {
            std::fs::write(rig.upstream.join(src), data).unwrap();
        }
        ShellRig::write_exec(
            &rig.bin.join("git"),
            "#!/bin/sh\nprintf '0123456789abcdef0123456789abcdef01234567\\trefs/heads/main\\n'\n",
        );
        let fcache = rig.tmp.path().join("fetch-cache");
        assert!(rig.run(&fcache, Some(&rig.bin), &[], &["fetch"]).status.success());
        let fid = verify_snapshot_checked(&fcache.join("current")).unwrap().unwrap();
        let fetched_manifest = std::fs::read_to_string(fcache.join("current").join(MANIFEST_NAME)).unwrap();
        assert!(fetched_manifest.contains("adguard-dns.txt\t") && fetched_manifest.contains("\t-\n"));
        assert!(fetched_manifest.contains("modified ok \u{10FFFF}"));
        std::fs::write(
            fcache.join("snapshots").join(&fid).join("adguard-dns.txt"),
            b"bad\n",
        )
        .unwrap();
        assert!(rig.run(&fcache, Some(&rig.bin), &[], &["fetch"]).status.success());
        rig.assert_verify_agrees("fetch-repaired", &fcache.join("current"), true);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_publishers_and_pinned_verification() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("concurrent");
        let (mut ids, mut manifests) = (Vec::new(), Vec::new());
        for tag in ["s1", "s2", "s3", "s4"] {
            let rows = write_fixture_files(&rig.upstream.join(tag), tag);
            let (id, text) = build_manifest(&rows, None, true, true);
            let p = rig.tmp.path().join(format!("{tag}.tsv"));
            std::fs::write(&p, text).unwrap();
            ids.push(id);
            manifests.push(p);
        }

        // Deterministic concurrent publish + reader: oldest s1 reuse vs new s4 prune (keep=3) + verify.
        for round in 0..2 {
            let cache = rig.tmp.path().join(format!("cache-{round}"));
            for m in &manifests[..3] {
                assert!(rig.repro(&cache, m).status.success());
            }
            let barrier = rig.tmp.path().join(format!("barrier-{round}"));
            std::fs::write(&barrier, b"").unwrap();
            let spawn = |args: Vec<String>, use_barrier: bool| {
                let (cache, bin, up, log, bar) = (
                    cache.clone(),
                    rig.bin.clone(),
                    rig.upstream.clone(),
                    rig.curl_log.clone(),
                    barrier.clone(),
                );
                std::thread::spawn(move || {
                    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../../tools/urlfilter-oracle/fetch-top-lists.sh");
                    let mut cmd = std::process::Command::new("sh");
                    let mut path = std::ffi::OsString::from(bin.as_os_str());
                    path.push(":");
                    path.push(std::env::var_os("PATH").unwrap_or_default());
                    cmd.arg(script)
                        .args(&args)
                        .env("PICKET_TOP_LISTS_DIR", &cache)
                        .env("PATH", path)
                        .env("STUB_CURL_SRC", &up)
                        .env("STUB_CURL_LOG", &log);
                    if use_barrier {
                        cmd.env("STUB_BARRIER_FILE", &bar).env("STUB_BARRIER_COUNT", "2");
                    }
                    cmd.output().unwrap()
                })
            };
            let t1 = spawn(
                vec!["reproduce".into(), manifests[0].to_str().unwrap().into()],
                true,
            );
            let t2 = spawn(
                vec!["reproduce".into(), manifests[3].to_str().unwrap().into()],
                true,
            );
            let tv = spawn(
                vec!["verify".into(), cache.join("current").to_str().unwrap().into()],
                false,
            );
            assert!(t1.join().unwrap().status.success());
            assert!(t2.join().unwrap().status.success());
            assert!(tv.join().unwrap().status.success());
            rig.assert_verify_agrees(&format!("concurrent-{round}"), &cache.join("current"), true);
        }

        // Deterministic shell verify pinning: flip `current` A -> B right after A's manifest hash.
        let fcache = rig.tmp.path().join("flip-cache");
        assert!(rig.repro(&fcache, &manifests[0]).status.success());
        assert!(rig.repro(&fcache, &manifests[1]).status.success());
        let cur = fcache.join("current");
        let flip_bin = rig.tmp.path().join("flip-bin");
        std::fs::create_dir_all(&flip_bin).unwrap();
        let flag = rig.tmp.path().join("flipped.flag");
        ShellRig::write_exec(
            &flip_bin.join("sha256sum"),
            "#!/bin/sh\nset -eu\nout=$(/usr/bin/sha256sum \"$@\")\nif [ ! -f \"$FLIP_FLAG\" ]; then : > \"$FLIP_FLAG\"; ln -sfn \"snapshots/$FLIP_TO_ID\" \"$FLIP_CACHE/.cur.flip\"; /usr/bin/mv -T \"$FLIP_CACHE/.cur.flip\" \"$FLIP_CACHE/current\"; fi\nprintf '%s\\n' \"$out\"\n",
        );
        let fenv = [
            ("FLIP_FLAG", flag.to_str().unwrap()),
            ("FLIP_CACHE", fcache.to_str().unwrap()),
            ("FLIP_TO_ID", ids[1].as_str()),
        ];

        std::fs::remove_file(&cur).unwrap();
        symlink(format!("snapshots/{}", ids[0]), &cur).unwrap();
        let out = rig.run(
            &fcache,
            Some(&flip_bin),
            &fenv,
            &["verify", cur.to_str().unwrap()],
        );
        assert!(
            out.status.success()
                && String::from_utf8_lossy(&out.stdout).contains(&format!("snapshot {} verified", ids[0]))
        );
        assert_eq!(
            std::fs::read_link(&cur).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[1]))
        );

        // Corrupt A while B is intact, flip `current` A -> B mid-verify: must fail on A, not verify B!
        std::fs::remove_file(&cur).unwrap();
        symlink(format!("snapshots/{}", ids[0]), &cur).unwrap();
        std::fs::remove_file(&flag).unwrap();
        std::fs::write(
            fcache.join("snapshots").join(&ids[0]).join("easylist.txt"),
            b"corrupt-A\n",
        )
        .unwrap();
        assert!(
            !rig.run(
                &fcache,
                Some(&flip_bin),
                &fenv,
                &["verify", cur.to_str().unwrap()]
            )
            .status
            .success()
        );

        // Deterministic reader/writer tests on the persistent `snapshots/` directory lock
        // (including legacy managed caches with NO `.publish.lock` file ever created):
        let flock_bin = rig.tmp.path().join("flock-bin");
        std::fs::create_dir_all(&flock_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), flock_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &flock_bin.join("flock"),
            "#!/bin/sh\n[ -n \"${FLOCK_MARKER:-}\" ] && : > \"$FLOCK_MARKER\"\nexec /usr/bin/flock \"$@\"\n",
        );

        let seed_legacy_cache = |root: &Path| {
            let snaps = root.join("snapshots");
            for (idx, tag) in ["s1", "s2", "s3"].iter().enumerate() {
                let dir = snaps.join(&ids[idx]);
                let rows = write_fixture_files(&dir, tag);
                std::fs::write(dir.join(MANIFEST_NAME), build_manifest(&rows, None, true, true).1).unwrap();
                let ts = format!("@{}", 1_700_000_000 + idx * 100);
                assert!(
                    std::process::Command::new("touch")
                        .args(["-d", &ts, dir.to_str().unwrap()])
                        .status()
                        .unwrap()
                        .success()
                );
            }
            symlink(format!("snapshots/{}", ids[0]), root.join("current")).unwrap();
            assert!(!root.join(".publish.lock").exists());
        };

        let spawn_shell =
            |cache: &Path, bin: &Path, cwd: Option<&Path>, env: &[(&str, &str)], args: &[&str]| {
                let script = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../tools/urlfilter-oracle/fetch-top-lists.sh");
                let mut path = std::ffi::OsString::from(bin.as_os_str());
                path.push(":");
                path.push(std::env::var_os("PATH").unwrap_or_default());
                let mut cmd = std::process::Command::new("sh");
                cmd.arg(script)
                    .args(args)
                    .env("PICKET_TOP_LISTS_DIR", cache)
                    .env("PATH", path)
                    .env("STUB_CURL_SRC", &rig.upstream)
                    .env("STUB_CURL_LOG", &rig.curl_log);
                if let Some(d) = cwd {
                    cmd.current_dir(d);
                }
                for (k, v) in env {
                    cmd.env(k, v);
                }
                std::thread::spawn(move || cmd.output().unwrap())
            };

        // 1) Initial Rust managed reader on a legacy cache (no `.publish.lock`) BEFORE the first
        //    publisher: exercises `open_snapshot`'s OWN shared lock (no test-owned extra shared
        //    lock!). Inside `open_snapshot_with_hook`, spawn the first shell publisher (`s4`,
        //    which prunes oldest `s1`), verify it blocks at `flock -x 9` until `open_snapshot`
        //    finishes opening all 5 FDs and releases its own lock, then publisher prunes `s1` and
        //    Rust still verifies & reads all 5 lists from its pinned FDs.
        let rw_cache = rig.tmp.path().join("rw-legacy-rust");
        seed_legacy_cache(&rw_cache);
        let s1_dir = rw_cache.join("snapshots").join(&ids[0]);
        let pub_marker = rig.tmp.path().join("pub-legacy-flock");
        let mut pub_thread = None;
        let mut opened = open_snapshot_with_hook(&rw_cache, true, || {
            let t = spawn_shell(
                &rw_cache,
                &flock_bin,
                None,
                &[("FLOCK_MARKER", pub_marker.to_str().unwrap())],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            for _ in 0..500 {
                if pub_marker.exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(
                pub_marker.exists(),
                "first publisher never reached snapshots/ flock"
            );
            std::thread::sleep(std::time::Duration::from_millis(40));
            assert!(
                s1_dir.exists(),
                "first publisher bypassed open_snapshot's own shared lock"
            );
            pub_thread = Some(t);
        })
        .unwrap();
        let pub_out = pub_thread.unwrap().join().unwrap();
        assert!(
            pub_out.status.success(),
            "{}",
            String::from_utf8_lossy(&pub_out.stderr)
        );
        assert!(
            !s1_dir.exists(),
            "publisher did not prune oldest s1 after open_snapshot unlocked"
        );
        let m = opened.manifest.as_ref().unwrap();
        assert_eq!(m.id, ids[0]);
        for entry in &m.entries {
            let file = opened.files.remove(entry.name.as_str()).unwrap();
            assert!(
                !read_verified_file_text(file, &opened.dir, entry)
                    .unwrap()
                    .is_empty()
            );
        }

        // 2) Exclusive writer holding `snapshots/` lock blocks `open_snapshot`'s OWN shared lock
        //    BEFORE resolving `current` (deleting `.hold` and repointing `current` under lock).
        let hold_cache = rig.tmp.path().join("rw-rust-waits-hold");
        seed_legacy_cache(&hold_cache);
        let hold_s1 = hold_cache.join("snapshots").join(&ids[0]);
        let hold_dir = hold_cache
            .join("snapshots")
            .join(format!(".hold.{}.live", ids[0]));
        std::fs::create_dir_all(&hold_dir).unwrap();
        for name in std::iter::once(MANIFEST_NAME).chain(LISTS.iter().copied()) {
            std::fs::hard_link(hold_s1.join(name), hold_dir.join(name)).unwrap();
        }
        let hold_cur = hold_cache.join("current");
        std::fs::remove_file(&hold_cur).unwrap();
        symlink(format!("snapshots/.hold.{}.live", ids[0]), &hold_cur).unwrap();

        let excl_snaps = std::fs::File::open(hold_cache.join("snapshots")).unwrap();
        excl_snaps.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let hc = hold_cache.clone();
        let reader_thread = std::thread::spawn(move || {
            let res = open_snapshot(&hc, true);
            tx.send(res).unwrap();
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(80)).is_err(),
            "open_snapshot did not block on exclusive snapshots/ lock"
        );
        std::fs::remove_file(&hold_cur).unwrap();
        symlink(format!("snapshots/{}", ids[0]), &hold_cur).unwrap();
        std::fs::remove_dir_all(&hold_dir).unwrap();
        drop(excl_snaps);

        let mut opened_after = rx.recv().unwrap().unwrap();
        reader_thread.join().unwrap();
        assert_eq!(opened_after.dir, std::fs::canonicalize(&hold_s1).unwrap());
        let m2 = opened_after.manifest.as_ref().unwrap();
        for entry in &m2.entries {
            let file = opened_after.files.remove(entry.name.as_str()).unwrap();
            assert!(
                !read_verified_file_text(file, &opened_after.dir, entry)
                    .unwrap()
                    .is_empty()
            );
        }

        // 3) Managed `verify .` from inside `snapshots/<id>` on a legacy cache (no `.publish.lock`)
        //    acquires shared lock on `snapshots/` and blocks first publisher from pruning `<id>`
        //    while `verify .` is reading.
        let dot_cache = rig.tmp.path().join("rw-verify-dot");
        seed_legacy_cache(&dot_cache);
        let dot_s1 = dot_cache.join("snapshots").join(&ids[0]);
        let sha_pause = rig.tmp.path().join("sha-paused");
        let sha_go = rig.tmp.path().join("sha-go");
        let dot_bin = rig.tmp.path().join("dot-bin");
        std::fs::create_dir_all(&dot_bin).unwrap();
        std::fs::copy(flock_bin.join("flock"), dot_bin.join("flock")).unwrap();
        ShellRig::write_exec(
            &dot_bin.join("sha256sum"),
            "#!/bin/sh\nset -eu\nif [ -n \"${SHA_PAUSE:-}\" ] && [ ! -f \"$SHA_PAUSE\" ]; then : > \"$SHA_PAUSE\"; i=0; while [ ! -f \"$SHA_GO\" ]; do i=$((i + 1)); [ \"$i\" -lt 500 ] || break; sleep 0.01; done; fi\nexec /usr/bin/sha256sum \"$@\"\n",
        );
        let verify_dot_thread = spawn_shell(
            &dot_cache,
            &dot_bin,
            Some(&dot_s1),
            &[
                ("SHA_PAUSE", sha_pause.to_str().unwrap()),
                ("SHA_GO", sha_go.to_str().unwrap()),
            ],
            &["verify", "."],
        );
        for _ in 0..500 {
            if sha_pause.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(sha_pause.exists(), "verify . did not enter sha256sum under lock");

        let dot_pub_marker = rig.tmp.path().join("dot-pub-flock");
        let dot_pub_thread = spawn_shell(
            &dot_cache,
            &flock_bin,
            None,
            &[("FLOCK_MARKER", dot_pub_marker.to_str().unwrap())],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        for _ in 0..500 {
            if dot_pub_marker.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            dot_pub_marker.exists(),
            "publisher did not reach flock against verify ."
        );
        std::thread::sleep(std::time::Duration::from_millis(40));
        assert!(
            dot_s1.exists(),
            "publisher pruned s1 while `verify .` held shared lock"
        );

        std::fs::write(&sha_go, b"go").unwrap();
        let vd_out = verify_dot_thread.join().unwrap();
        let dp_out = dot_pub_thread.join().unwrap();
        assert!(
            vd_out.status.success(),
            "verify . failed: {}",
            String::from_utf8_lossy(&vd_out.stderr)
        );
        assert!(
            dp_out.status.success(),
            "publisher failed: {}",
            String::from_utf8_lossy(&dp_out.stderr)
        );
        assert!(
            !dot_s1.exists(),
            "publisher did not prune oldest s1 after verify . released lock"
        );

        // 4) Shell `reproduce` acquires shared flock on `snapshots/` BEFORE resolving `current`
        //    and drops it before downloading/publishing (no upgrade deadlock).
        let rep_cache = rig.tmp.path().join("rw-repro");
        seed_legacy_cache(&rep_cache);
        let rep_s1 = rep_cache.join("snapshots").join(&ids[0]);
        let rep_hold = rep_cache.join("snapshots").join(format!(".hold.{}.live", ids[0]));
        std::fs::create_dir_all(&rep_hold).unwrap();
        for name in std::iter::once(MANIFEST_NAME).chain(LISTS.iter().copied()) {
            std::fs::hard_link(rep_s1.join(name), rep_hold.join(name)).unwrap();
        }
        let rep_cur = rep_cache.join("current");
        std::fs::remove_file(&rep_cur).unwrap();
        symlink(format!("snapshots/.hold.{}.live", ids[0]), &rep_cur).unwrap();

        let excl_lock = std::fs::File::open(rep_cache.join("snapshots")).unwrap();
        excl_lock.lock().unwrap();
        let rep_marker = rig.tmp.path().join("repro-reached-flock");
        std::fs::write(&rig.curl_log, b"").unwrap();
        let rep_thread = spawn_shell(
            &rep_cache,
            &flock_bin,
            None,
            &[("FLOCK_MARKER", rep_marker.to_str().unwrap())],
            &["reproduce", rep_cur.join(MANIFEST_NAME).to_str().unwrap()],
        );
        for _ in 0..500 {
            if rep_marker.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            rep_marker.exists(),
            "reproduce never reached shared flock on snapshots/"
        );
        assert!(
            std::fs::read_to_string(&rig.curl_log).unwrap().is_empty(),
            "reproduce started downloads while exclusive lock was held"
        );
        std::fs::remove_file(&rep_cur).unwrap();
        symlink(format!("snapshots/{}", ids[0]), &rep_cur).unwrap();
        std::fs::remove_dir_all(&rep_hold).unwrap();
        drop(excl_lock);

        let rep_out = rep_thread.join().unwrap();
        assert!(
            rep_out.status.success(),
            "reproduce failed after publisher removed .hold: {}",
            String::from_utf8_lossy(&rep_out.stderr)
        );
        rig.assert_verify_agrees("rw-repro-after-hold-removal", &rep_cur, true);

        // Standalone snapshot directory continues working with `verify .` without any `snapshots/` dir.
        let standalone = rig.tmp.path().join("standalone-snap");
        let st_rows = write_fixture_files(&standalone, "s1");
        std::fs::write(
            standalone.join(MANIFEST_NAME),
            build_manifest(&st_rows, None, true, true).1,
        )
        .unwrap();
        let st_out = spawn_shell(&standalone, &flock_bin, Some(&standalone), &[], &["verify", "."])
            .join()
            .unwrap();
        assert!(
            st_out.status.success(),
            "standalone verify . failed: {}",
            String::from_utf8_lossy(&st_out.stderr)
        );
        assert_eq!(verify_snapshot_checked(&standalone), Ok(Some(ids[0].clone())));
    }
}
