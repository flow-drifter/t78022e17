//! AdGuard parity on the top lists (build-and-test.md §5 "AdGuard parity": ≥ 99.99 % agreement
//! with urlfilter "on the top lists"; rules.md §3; review round 1, R16): the real AdGuard DNS
//! filter, EasyList, HaGeZi Pro and TIF and FireHOL level 1, fetched by
//! `tools/urlfilter-oracle/fetch-top-lists.sh` as one snapshot into a cache directory
//! The snapshot's `MANIFEST.tsv` is validated before any list file is opened, the snapshot
//! directory is pinned once (via a shared `snapshots/` lock and portable descriptor-relative
//! `openat`/`statat` opens on Unix, without requiring `/proc/self/fd`, and without directory locks
//! on non-Unix or standalone caches), and each list is hashed on the exact bytes passed to the
//! parity comparison so a result names the bytes it was measured on (decision 0013). Cooperative
//! publishers serialize on the `snapshots/` lock; once converged, open directory and file handles
//! remain coherent across whole-cache renames. Each list is one bundle, read as an `adblock` feed
//! (FireHOL too: this measures AdGuard parity of that reading; Picket's preset reads it as
//! `plain`, whose indicators aren't AdGuard rules), checked on names sampled from its own rules
//! (each key, a subdomain of it, a pattern's literal in a name), the corpus names, and answer
//! addresses. Exclusions are urlfilter_parity.rs's.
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

const MAX_MANAGED_LOCK_DEPTH: usize = 4;

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
}

fn is_managed_snapshot_entry_name(name: &std::ffi::OsStr) -> bool {
    let Some(s) = name.to_str() else {
        return false;
    };
    if s.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    s.starts_with(".hold.")
        || s.starts_with(".replacing.")
        || s.starts_with(".staging.")
        || s.starts_with(".pruning.")
        || (s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn parent_has_current(snaps_dir: &Path) -> bool {
    snaps_dir
        .parent()
        .is_some_and(|p| std::fs::symlink_metadata(p.join("current")).is_ok())
}

fn push_lock_dir(chain: &mut Vec<PathBuf>, dir: PathBuf) -> Result<(), String> {
    if chain.contains(&dir) {
        return Ok(());
    }
    if chain.len() >= MAX_MANAGED_LOCK_DEPTH {
        return Err(format!(
            "nested snapshots lock depth exceeds limit ({MAX_MANAGED_LOCK_DEPTH}): {}",
            dir.display()
        ));
    }
    chain.push(dir);
    Ok(())
}

/// Collects enclosing managed `snapshots` ancestors of `abs` in strict outer-to-inner order.
/// A strict ancestor `S` named `snapshots` is managed when its immediate child along `abs` is
/// a managed snapshot/recovery entry name (`16-hex`, `.hold.*`, `.replacing.*`, `.staging.*`)
/// or when `S`'s parent directory has a `current` entry.
fn collect_enclosing_managed_snapshots(abs: &Path) -> Result<Vec<PathBuf>, String> {
    let mut rev = Vec::new();
    let mut cur = abs;
    while let Some(parent) = cur.parent() {
        if parent.file_name().is_some_and(|n| n == "snapshots")
            && is_real_dir(parent)
            && cur
                .file_name()
                .is_some_and(|c| is_managed_snapshot_entry_name(c) || parent_has_current(parent))
        {
            if rev.len() >= MAX_MANAGED_LOCK_DEPTH {
                return Err(format!(
                    "nested snapshots lock depth exceeds limit ({MAX_MANAGED_LOCK_DEPTH}): {}",
                    abs.display()
                ));
            }
            rev.push(parent.to_path_buf());
        }
        cur = parent;
    }
    rev.reverse();
    Ok(rev)
}

fn lock_chain_for_canonical(abs: &Path) -> Result<Vec<PathBuf>, String> {
    let mut chain = collect_enclosing_managed_snapshots(abs)?;
    let child = abs.join("snapshots");
    if is_real_dir(&child) {
        push_lock_dir(&mut chain, child)?;
    } else if abs.file_name().is_some_and(|n| n == "snapshots") && is_real_dir(abs) {
        push_lock_dir(&mut chain, abs.to_path_buf())?;
    }
    Ok(chain)
}

/// Resolves the ordered outer-to-inner chain of managed `snapshots` directories protecting `path`
/// (cache root, including a cache root named `snapshots`, `current`, direct or nested
/// `snapshots/.../<id>`, nested managed caches `snapshots/B/snapshots/A`, relative `.` / `current`
/// / `../<id>`, trailing `/` or `/.`) without resolving a `current` symlink before acquiring the
/// lock. Returns empty for standalone, flat legacy, or unrelated directories named `snapshots`.
fn find_snapshots_lock_chain_in(path: &Path, cwd: &Path) -> Result<Vec<PathBuf>, String> {
    let joined = cwd.join(path);
    // Canonicalize the parent on disk: an intermediate ".." can follow a symlink
    // into a different directory. Leave a final "current" unresolved until locked.
    if let (Some(leaf), Some(parent)) = (joined.file_name(), joined.parent()) {
        let Ok(parent) = std::fs::canonicalize(parent) else {
            return Ok(Vec::new());
        };
        if leaf == "current" {
            let mut chain = collect_enclosing_managed_snapshots(&parent)?;
            let snaps = parent.join("snapshots");
            if is_real_dir(&snaps) {
                push_lock_dir(&mut chain, snaps)?;
            } else if parent.file_name().is_some_and(|n| n == "snapshots") && is_real_dir(&parent) {
                push_lock_dir(&mut chain, parent)?;
            }
            return Ok(chain);
        }
        let cand = parent.join(leaf);
        if let Ok(cand_abs) = std::fs::canonicalize(&cand) {
            let found = lock_chain_for_canonical(&cand_abs)?;
            if !found.is_empty() || is_real_dir(&cand) {
                return Ok(found);
            }
        }
        let mut chain = collect_enclosing_managed_snapshots(&parent)?;
        if parent.file_name().is_some_and(|n| n == "snapshots") && is_real_dir(&parent) {
            push_lock_dir(&mut chain, parent)?;
        }
        return Ok(chain);
    }
    let Ok(self_abs) = std::fs::canonicalize(&joined) else {
        return Ok(Vec::new());
    };
    lock_chain_for_canonical(&self_abs)
}

fn find_snapshots_lock_chain(path: &Path) -> Result<Vec<PathBuf>, String> {
    let Ok(cwd) = std::env::current_dir() else {
        return Ok(Vec::new());
    };
    find_snapshots_lock_chain_in(path, &cwd)
}

#[cfg(test)]
fn find_snapshots_lock_dir_in(path: &Path, cwd: &Path) -> Option<PathBuf> {
    find_snapshots_lock_chain_in(path, cwd).ok()?.pop()
}

#[cfg(target_os = "linux")]
fn find_snapshots_lock_dir(path: &Path) -> Option<PathBuf> {
    find_snapshots_lock_chain(path).ok()?.pop()
}

struct SharedCacheLock {
    dir: PathBuf,
    #[cfg(unix)]
    dev_ino: (u64, u64),
    #[cfg(unix)]
    file: std::fs::File,
}

impl SharedCacheLock {
    fn matches_dir(&self, needed_dir: &Path) -> bool {
        if self.dir != needed_dir {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            std::fs::symlink_metadata(needed_dir).is_ok_and(|meta| {
                !meta.file_type().is_symlink()
                    && meta.file_type().is_dir()
                    && (meta.dev(), meta.ino()) == self.dev_ino
            })
        }
        #[cfg(not(unix))]
        {
            true
        }
    }
}

struct SharedLockChain {
    locks: Vec<SharedCacheLock>,
}

impl SharedLockChain {
    fn matches_chain(&self, needed: &[PathBuf]) -> bool {
        self.locks.len() == needed.len()
            && self
                .locks
                .iter()
                .zip(needed)
                .all(|(lock, dir)| lock.matches_dir(dir))
    }

    fn innermost(&self) -> &SharedCacheLock {
        self.locks.last().unwrap()
    }
}

#[cfg(unix)]
fn acquire_shared_lock_on_dir(lock_dir: &Path) -> Result<Option<SharedCacheLock>, String> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;
    use std::os::unix::fs::MetadataExt;

    let meta = match std::fs::symlink_metadata(lock_dir) {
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
    let fd = match rustix::fs::open(
        lock_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP | Errno::MLINK | Errno::NOTDIR) => {
            return Err(format!(
                "{} must be a directory, not a symlink",
                lock_dir.display()
            ));
        }
        Err(e) => {
            return Err(format!(
                "opening {}: {}",
                lock_dir.display(),
                std::io::Error::from(e)
            ));
        }
    };
    let file = std::fs::File::from(fd);
    let fmeta = file
        .metadata()
        .map_err(|e| format!("inspecting {}: {e}", lock_dir.display()))?;
    if !fmeta.file_type().is_dir() || (meta.dev(), meta.ino()) != (fmeta.dev(), fmeta.ino()) {
        return Ok(None);
    }
    file.lock_shared()
        .map_err(|e| format!("locking {}: {e}", lock_dir.display()))?;
    Ok(Some(SharedCacheLock {
        dir: lock_dir.to_path_buf(),
        dev_ino: (fmeta.dev(), fmeta.ino()),
        file,
    }))
}

#[cfg(unix)]
fn acquire_shared_lock_under(
    parent_lock: &SharedCacheLock,
    lock_dir: &Path,
) -> Result<Option<SharedCacheLock>, String> {
    use std::os::unix::fs::MetadataExt;

    let meta = match std::fs::symlink_metadata(lock_dir) {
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
    let Ok(rel) = lock_dir.strip_prefix(&parent_lock.dir) else {
        return Ok(None);
    };
    let mut cur_owned: Option<std::fs::File> = None;
    for comp in rel.components() {
        let std::path::Component::Normal(seg) = comp else {
            return Ok(None);
        };
        let base = cur_owned.as_ref().unwrap_or(&parent_lock.file);
        let Some(next) = open_dir_step(base, seg, false, lock_dir)? else {
            return Ok(None);
        };
        cur_owned = Some(next);
    }
    let Some(file) = cur_owned else {
        return Ok(None);
    };
    let expected = (meta.dev(), meta.ino());
    if !file_matches_dir_dev_ino(&file, expected) {
        return Ok(None);
    }
    file.lock_shared()
        .map_err(|e| format!("locking {}: {e}", lock_dir.display()))?;
    Ok(Some(SharedCacheLock {
        dir: lock_dir.to_path_buf(),
        dev_ino: expected,
        file,
    }))
}

#[cfg(unix)]
fn acquire_shared_lock_chain(dirs: &[PathBuf]) -> Result<Option<SharedLockChain>, String> {
    if dirs.is_empty() {
        return Ok(None);
    }
    if dirs.len() > MAX_MANAGED_LOCK_DEPTH {
        return Err(format!(
            "nested snapshots lock depth exceeds limit ({MAX_MANAGED_LOCK_DEPTH})"
        ));
    }
    let Some(first) = acquire_shared_lock_on_dir(&dirs[0])? else {
        return Ok(None);
    };
    let mut locks = Vec::with_capacity(dirs.len());
    locks.push(first);
    for dir in &dirs[1..] {
        let Some(next) = acquire_shared_lock_under(locks.last().unwrap(), dir)? else {
            return Ok(None);
        };
        locks.push(next);
    }
    Ok(Some(SharedLockChain { locks }))
}

#[cfg(not(unix))]
fn acquire_shared_lock_chain(_dirs: &[PathBuf]) -> Result<Option<SharedLockChain>, String> {
    Ok(None)
}

/// Acquires the ordered outer-to-inner shared lock chain on a managed cache's persistent
/// `snapshots` directories before resolving `current`, compatible with `fetch-top-lists.sh`'s
/// `flock` on the same directories. Returns `Ok(None)` for standalone, flat legacy, or unrelated
/// directories named `snapshots`.
fn acquire_shared_cache_lock(path: &Path) -> Result<Option<SharedLockChain>, String> {
    let lock_dirs = find_snapshots_lock_chain(path)?;
    acquire_shared_lock_chain(&lock_dirs)
}

enum ResolvedDir {
    Existing {
        path: PathBuf,
        #[cfg(unix)]
        dev_ino: (u64, u64),
    },
    Absent(PathBuf),
}

impl ResolvedDir {
    fn existing(&self) -> Option<&Path> {
        match self {
            Self::Existing { path, .. } => Some(path.as_path()),
            Self::Absent(_) => None,
        }
    }
}

#[cfg(unix)]
enum DirHandle {
    /// Open directory descriptor for portable `openat`/`statat` opens without `/proc/self/fd`.
    Fd(std::fs::File),
    /// Standalone path fallback when a non-managed entry cannot be opened as a readable directory.
    Path,
}

struct AnchoredDir {
    display_dir: PathBuf,
    #[cfg(unix)]
    handle: DirHandle,
}

enum AnchoredTarget {
    Existing(AnchoredDir),
    Absent(PathBuf),
}

fn existing_resolved_dir(pinned: PathBuf, display: &Path, require_dir: bool) -> Result<ResolvedDir, String> {
    let meta = std::fs::metadata(&pinned).map_err(|e| format!("inspecting {}: {e}", pinned.display()))?;
    if require_dir && !meta.is_dir() {
        return Err(format!("{} is not a directory", display.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(ResolvedDir::Existing {
            path: pinned,
            dev_ino: (meta.dev(), meta.ino()),
        })
    }
    #[cfg(not(unix))]
    {
        Ok(ResolvedDir::Existing { path: pinned })
    }
}

/// Resolves and pins the snapshot directory once: follows `$root/current` when that entry exists
/// (failing on a dangling `current` symlink rather than silently falling back), or uses `$root`
/// itself for a flat snapshot directory / legacy pre-snapshot cache. Distinguishes an absent path
/// (`ResolvedDir::Absent`) so callers never reopen an unresolved path after final lock discovery.
fn resolve_snapshot_dir(root: &Path) -> Result<ResolvedDir, String> {
    let current = root.join("current");
    match std::fs::symlink_metadata(&current) {
        Ok(_) => {
            let pinned = std::fs::canonicalize(&current)
                .map_err(|e| format!("resolving {}: {e}", current.display()))?;
            existing_resolved_dir(pinned, &current, true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::fs::symlink_metadata(root) {
            Ok(_) => {
                let pinned =
                    std::fs::canonicalize(root).map_err(|e| format!("resolving {}: {e}", root.display()))?;
                existing_resolved_dir(pinned, root, false)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok(ResolvedDir::Absent(root.to_path_buf()))
            }
            Err(err) => Err(format!("inspecting {}: {err}", root.display())),
        },
        Err(e) => Err(format!("inspecting {}: {e}", current.display())),
    }
}

#[cfg(unix)]
fn file_matches_dir_dev_ino(file: &std::fs::File, expected_dev_ino: (u64, u64)) -> bool {
    use std::os::unix::fs::MetadataExt;

    file.metadata()
        .is_ok_and(|meta| meta.file_type().is_dir() && (meta.dev(), meta.ino()) == expected_dev_ino)
}

#[cfg(unix)]
fn open_dir_step(
    base: &std::fs::File,
    seg: &std::ffi::OsStr,
    follow_symlink: bool,
    display: &Path,
) -> Result<Option<std::fs::File>, String> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    let mut flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if !follow_symlink {
        flags |= OFlags::NOFOLLOW;
    }
    match rustix::fs::openat(base, seg, flags, Mode::empty()) {
        Ok(fd) => Ok(Some(std::fs::File::from(fd))),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::MLINK) => Ok(None),
        Err(e) => Err(format!(
            "opening {}: {}",
            display.display(),
            std::io::Error::from(e)
        )),
    }
}

#[cfg(unix)]
fn parent_snapshots_matches_lock(parent_fd: &std::fs::File, lock_dev_ino: (u64, u64)) -> bool {
    use rustix::fs::{Mode, OFlags};

    let Ok(fd) = rustix::fs::openat(
        parent_fd,
        "snapshots",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    file_matches_dir_dev_ino(&std::fs::File::from(fd), lock_dev_ino)
}

#[cfg(unix)]
fn rel_entry_exists_under(lock_fd: &std::fs::File, rel: &Path) -> bool {
    use rustix::fs::{AtFlags, Mode, OFlags};

    let comps: Vec<&std::ffi::OsStr> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    if comps.is_empty() || comps.len() != rel.components().count() {
        return false;
    }
    let (&last, parents) = comps.split_last().unwrap();
    let mut cur_owned: Option<std::fs::File> = None;
    for &seg in parents {
        let base = cur_owned.as_ref().unwrap_or(lock_fd);
        let Ok(fd) = rustix::fs::openat(
            base,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return false;
        };
        cur_owned = Some(std::fs::File::from(fd));
    }
    let base = cur_owned.as_ref().unwrap_or(lock_fd);
    rustix::fs::statat(base, last, AtFlags::SYMLINK_NOFOLLOW).is_ok()
}

#[cfg(unix)]
fn open_managed_dir_under_lock(
    lock: &SharedCacheLock,
    dir: &Path,
    expected_dev_ino: (u64, u64),
) -> Result<Option<std::fs::File>, String> {
    if dir == lock.dir {
        if lock.dev_ino != expected_dev_ino {
            return Ok(None);
        }
        let Some(file) = open_dir_step(&lock.file, std::ffi::OsStr::new("."), true, dir)? else {
            return Ok(None);
        };
        return Ok(file_matches_dir_dev_ino(&file, expected_dev_ino).then_some(file));
    }
    if let Ok(rel) = dir.strip_prefix(&lock.dir) {
        let mut cur_owned: Option<std::fs::File> = None;
        for comp in rel.components() {
            let std::path::Component::Normal(seg) = comp else {
                return Ok(None);
            };
            let base = cur_owned.as_ref().unwrap_or(&lock.file);
            let Some(next) = open_dir_step(base, seg, false, dir)? else {
                return Ok(None);
            };
            cur_owned = Some(next);
        }
        return Ok(cur_owned.filter(|f| file_matches_dir_dev_ino(f, expected_dev_ino)));
    }
    if lock.dir.parent() == Some(dir) {
        let Some(parent) = open_dir_step(&lock.file, std::ffi::OsStr::new(".."), true, dir)? else {
            return Ok(None);
        };
        if !parent_snapshots_matches_lock(&parent, lock.dev_ino) {
            return Ok(None);
        }
        return Ok(file_matches_dir_dev_ino(&parent, expected_dev_ino).then_some(parent));
    }
    if dir.parent() == lock.dir.parent() && dir.file_name().is_some_and(|n| n == "current") {
        let Some(parent) = open_dir_step(&lock.file, std::ffi::OsStr::new(".."), true, dir)? else {
            return Ok(None);
        };
        if !parent_snapshots_matches_lock(&parent, lock.dev_ino) {
            return Ok(None);
        }
        let Some(cur) = open_dir_step(&parent, std::ffi::OsStr::new("current"), false, dir)? else {
            return Ok(None);
        };
        return Ok(file_matches_dir_dev_ino(&cur, expected_dev_ino).then_some(cur));
    }
    Err(format!(
        "cannot bind managed snapshot target {} to lock directory {}",
        dir.display(),
        lock.dir.display()
    ))
}

#[cfg(unix)]
fn open_standalone_dir_handle(
    path: &Path,
    expected_dev_ino: (u64, u64),
) -> Result<Option<DirHandle>, String> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;
    use std::os::unix::fs::MetadataExt;

    match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let file = std::fs::File::from(fd);
            if file_matches_dir_dev_ino(&file, expected_dev_ino) {
                Ok(Some(DirHandle::Fd(file)))
            } else {
                Ok(None)
            }
        }
        Err(Errno::ACCESS) => {
            // Execute-only standalone directory (e.g., 0111): verify pathname still resolves to
            // the same non-symlink directory inode before falling back to pathname-based reads.
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                return Ok(None);
            };
            if !meta.file_type().is_symlink()
                && meta.file_type().is_dir()
                && (meta.dev(), meta.ino()) == expected_dev_ino
            {
                Ok(Some(DirHandle::Path))
            } else {
                Ok(None)
            }
        }
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::MLINK) => Ok(None),
        Err(e) => Err(format!("opening {}: {}", path.display(), std::io::Error::from(e))),
    }
}

#[cfg(unix)]
fn anchor_resolved_target(
    held_lock: Option<&SharedCacheLock>,
    resolved: ResolvedDir,
) -> Result<Option<AnchoredTarget>, String> {
    match resolved {
        ResolvedDir::Absent(dir) => {
            if let Some(lock) = held_lock
                && let Ok(rel) = dir.strip_prefix(&lock.dir)
                && rel_entry_exists_under(&lock.file, rel)
            {
                return Ok(None);
            }
            Ok(Some(AnchoredTarget::Absent(dir)))
        }
        ResolvedDir::Existing { path, dev_ino } => {
            if let Some(lock) = held_lock {
                let Some(dir_file) = open_managed_dir_under_lock(lock, &path, dev_ino)? else {
                    return Ok(None);
                };
                return Ok(Some(AnchoredTarget::Existing(AnchoredDir {
                    display_dir: path,
                    handle: DirHandle::Fd(dir_file),
                })));
            }
            let Some(handle) = open_standalone_dir_handle(&path, dev_ino)? else {
                return Ok(None);
            };
            Ok(Some(AnchoredTarget::Existing(AnchoredDir {
                display_dir: path,
                handle,
            })))
        }
    }
}

#[cfg(not(unix))]
fn anchor_resolved_target(
    _held_lock: Option<&SharedCacheLock>,
    resolved: ResolvedDir,
) -> Result<Option<AnchoredTarget>, String> {
    match resolved {
        ResolvedDir::Absent(dir) => Ok(Some(AnchoredTarget::Absent(dir))),
        ResolvedDir::Existing { path } => {
            Ok(Some(AnchoredTarget::Existing(AnchoredDir { display_dir: path })))
        }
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

#[cfg(unix)]
fn open_regular_file_at(
    dir_fd: &std::fs::File,
    name: &str,
    display_path: &Path,
) -> Result<std::fs::File, String> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    let st = rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| format!("{}: {}", display_path.display(), std::io::Error::from(e)))?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft == FileType::Symlink {
        return Err(format!(
            "{} must be a regular file, not a symlink",
            display_path.display()
        ));
    }
    if ft != FileType::RegularFile {
        return Err(format!("{} is not a regular file", display_path.display()));
    }
    let fd = match rustix::fs::openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::LOOP | Errno::MLINK) => {
            return Err(format!(
                "{} must be a regular file, not a symlink",
                display_path.display()
            ));
        }
        Err(e) => {
            return Err(format!("{}: {}", display_path.display(), std::io::Error::from(e)));
        }
    };
    let fst = rustix::fs::fstat(&fd)
        .map_err(|e| format!("{}: {}", display_path.display(), std::io::Error::from(e)))?;
    if FileType::from_raw_mode(fst.st_mode) != FileType::RegularFile {
        return Err(format!("{} is not a regular file", display_path.display()));
    }
    if (st.st_dev, st.st_ino) != (fst.st_dev, fst.st_ino) {
        return Err(format!("{} changed while opening", display_path.display()));
    }
    Ok(std::fs::File::from(fd))
}

/// Checks via `symlink_metadata` that `path` is a regular file (never a symlink, dangling symlink,
/// FIFO, directory, or device) before opening it, and re-checks the opened descriptor.
fn open_regular_file(path: &Path, display_path: &Path) -> Result<std::fs::File, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", display_path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{} must be a regular file, not a symlink",
            display_path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", display_path.display()));
    }
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", display_path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", display_path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("{} is not a regular file", display_path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(format!("{} changed while opening", display_path.display()));
        }
    }
    Ok(file)
}

enum EntryState {
    Missing,
    Symlink,
    Regular,
    Other,
}

fn inspect_entry(dir: &AnchoredDir, name: &str) -> Result<EntryState, String> {
    let display_path = dir.display_dir.join(name);
    #[cfg(unix)]
    if let DirHandle::Fd(dir_fd) = &dir.handle {
        use rustix::fs::{AtFlags, FileType};
        use rustix::io::Errno;

        return match rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => Ok(EntryState::Missing),
            Err(e) => Err(format!(
                "inspecting {}: {}",
                display_path.display(),
                std::io::Error::from(e)
            )),
            Ok(st) => Ok(match FileType::from_raw_mode(st.st_mode) {
                FileType::Symlink => EntryState::Symlink,
                FileType::RegularFile => EntryState::Regular,
                _ => EntryState::Other,
            }),
        };
    }
    let path = dir.display_dir.join(name);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(EntryState::Missing),
        Err(e) => Err(format!("inspecting {}: {e}", display_path.display())),
        Ok(meta) if meta.file_type().is_symlink() => Ok(EntryState::Symlink),
        Ok(meta) if meta.file_type().is_file() => Ok(EntryState::Regular),
        Ok(_) => Ok(EntryState::Other),
    }
}

fn open_regular_entry(dir: &AnchoredDir, name: &str) -> Result<std::fs::File, String> {
    let display_path = dir.display_dir.join(name);
    #[cfg(unix)]
    if let DirHandle::Fd(dir_fd) = &dir.handle {
        return open_regular_file_at(dir_fd, name, &display_path);
    }
    open_regular_file(&dir.display_dir.join(name), &display_path)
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

/// Loads and validates `MANIFEST.tsv` from `dir` (descriptor-relative via `statat`/`openat` on
/// Unix, without `/proc/self/fd`) before any list file is opened. Returns `Ok(None)` strictly when
/// `MANIFEST.tsv` does not exist (`NotFound`), never for a dangling symlink, symlink, FIFO,
/// directory, or non-UTF-8 file.
fn load_manifest(dir: &AnchoredDir) -> Result<Option<VerifiedManifest>, String> {
    let display_path = dir.display_dir.join(MANIFEST_NAME);
    match inspect_entry(dir, MANIFEST_NAME)? {
        EntryState::Missing => return Ok(None),
        EntryState::Symlink => {
            return Err(format!(
                "{} must be a regular file, not a symlink",
                display_path.display()
            ));
        }
        EntryState::Other => {
            return Err(format!("{} is not a regular file", display_path.display()));
        }
        EntryState::Regular => {}
    }
    let mut file = open_regular_entry(dir, MANIFEST_NAME)?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)
        .map_err(|e| format!("reading {}: {e}", display_path.display()))?;
    let text =
        String::from_utf8(raw).map_err(|e| format!("{} is not valid UTF-8: {e}", display_path.display()))?;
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
    unmanifested_errors: BTreeMap<&'static str, String>,
}

#[derive(Debug, PartialEq, Eq)]
enum LoadedList {
    Text(String),
    NotCompared(String),
}

impl OpenedSnapshot {
    /// Reads `list` from an opened snapshot:
    /// - With a verified manifest: checks exact bytes and SHA-256 and requires valid UTF-8
    ///   (always returns `Err` on any mismatch or decode error).
    /// - Without a manifest (flat legacy cache): returns `Ok(LoadedList::NotCompared(_))` when
    ///   `live == false` and the list is missing, unreadable, non-regular, or invalid UTF-8, and
    ///   returns `Err(_)` when `live == true`.
    fn take_list_text(&mut self, list: &'static str, live: bool) -> Result<LoadedList, String> {
        if let Some(m) = &self.manifest {
            let entry = m.entries.iter().find(|e| e.name == list).unwrap();
            let file = self.files.remove(list).unwrap();
            return read_verified_file_text(file, &self.dir, entry).map(LoadedList::Text);
        }
        let reason = match self.files.remove(list) {
            Some(mut file) => {
                let mut raw = Vec::new();
                match file.read_to_end(&mut raw) {
                    Err(e) => format!("reading {}/{list}: {e}", self.dir.display()),
                    Ok(_) => match String::from_utf8(raw) {
                        Ok(text) => return Ok(LoadedList::Text(text)),
                        Err(e) => format!("{}/{list} is not valid UTF-8: {e}", self.dir.display()),
                    },
                }
            }
            None => self
                .unmanifested_errors
                .remove(list)
                .unwrap_or_else(|| format!("not present in {}", self.dir.display())),
        };
        if live {
            Err(format!("PICKET_PARITY_LIVE=1: {list}: {reason}"))
        } else {
            Ok(LoadedList::NotCompared(reason))
        }
    }
}

fn resolve_target_dir(root_or_dir: &Path, resolve_current: bool) -> Result<ResolvedDir, String> {
    if resolve_current {
        resolve_snapshot_dir(root_or_dir)
    } else {
        match std::fs::symlink_metadata(root_or_dir) {
            Ok(_) => {
                let pinned = std::fs::canonicalize(root_or_dir)
                    .map_err(|e| format!("resolving {}: {e}", root_or_dir.display()))?;
                existing_resolved_dir(pinned, root_or_dir, false)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(ResolvedDir::Absent(root_or_dir.to_path_buf()))
            }
            Err(e) => Err(format!("inspecting {}: {e}", root_or_dir.display())),
        }
    }
}

fn needed_lock_chain(
    resolved: &Result<ResolvedDir, String>,
    root_or_dir: &Path,
) -> Result<Vec<PathBuf>, String> {
    if let Ok(resolved_dir) = resolved.as_ref()
        && let Some(existing) = resolved_dir.existing()
    {
        let chain = find_snapshots_lock_chain(existing)?;
        if !chain.is_empty() {
            return Ok(chain);
        }
    }
    find_snapshots_lock_chain(root_or_dir)
}

fn open_snapshot(root_or_dir: &Path, resolve_current: bool) -> Result<OpenedSnapshot, String> {
    open_snapshot_with_all_hooks(root_or_dir, resolve_current, || {}, || {}, || {})
}

#[cfg(target_os = "linux")]
fn open_snapshot_with_hook(
    root_or_dir: &Path,
    resolve_current: bool,
    after_lock: impl FnOnce(),
) -> Result<OpenedSnapshot, String> {
    open_snapshot_with_all_hooks(root_or_dir, resolve_current, after_lock, || {}, || {})
}

#[cfg(target_os = "linux")]
fn open_snapshot_with_hooks(
    root_or_dir: &Path,
    resolve_current: bool,
    after_initial_lock: impl FnOnce(),
    after_late_lock: impl FnOnce(),
) -> Result<OpenedSnapshot, String> {
    open_snapshot_with_all_hooks(
        root_or_dir,
        resolve_current,
        after_initial_lock,
        after_late_lock,
        || {},
    )
}

fn open_manifested_files(
    dir: &AnchoredDir,
    manifest: &VerifiedManifest,
) -> Result<BTreeMap<&'static str, std::fs::File>, String> {
    let mut files = BTreeMap::new();
    for entry in &manifest.entries {
        let &list_name = LISTS.iter().find(|&&l| l == entry.name).unwrap();
        let file = open_regular_entry(dir, list_name)?;
        let meta = file.metadata().map_err(|e| {
            format!(
                "{list_name}, listed in {}/{MANIFEST_NAME}: {e}",
                dir.display_dir.display()
            )
        })?;
        if meta.len().to_string() != entry.bytes {
            return Err(format!(
                "{list_name} isn't the file {MANIFEST_NAME} records in {} (run fetch-top-lists.sh verify)",
                dir.display_dir.display()
            ));
        }
        files.insert(list_name, file);
    }
    Ok(files)
}

fn open_unmanifested_files(
    dir: &AnchoredDir,
) -> (
    BTreeMap<&'static str, std::fs::File>,
    BTreeMap<&'static str, String>,
) {
    let mut files = BTreeMap::new();
    let mut errors = BTreeMap::new();
    for &list in LISTS {
        match inspect_entry(dir, list) {
            Ok(EntryState::Missing) => {}
            Err(e) => {
                errors.insert(list, e);
            }
            Ok(_) => match open_regular_entry(dir, list) {
                Ok(file) => {
                    files.insert(list, file);
                }
                Err(e) => {
                    errors.insert(list, e);
                }
            },
        }
    }
    (files, errors)
}

const MAX_LOCK_DISCOVERY_ROUNDS: usize = 4;

fn try_converged_anchor(
    held_locks: &Option<SharedLockChain>,
    needed_chain: &[PathBuf],
    resolved: Result<ResolvedDir, String>,
) -> Result<Option<AnchoredTarget>, String> {
    let Some(chain) = held_locks.as_ref() else {
        return Ok(None);
    };
    if !chain.matches_chain(needed_chain) {
        return Ok(None);
    }
    let resolved_dir = resolved?;
    anchor_resolved_target(Some(chain.innermost()), resolved_dir)
}

fn acquire_converged_snapshot_lock_with(
    root_or_dir: &Path,
    resolve_current: bool,
    supports_dir_lock: bool,
    mut on_lock_step: impl FnMut(usize, Option<&Path>),
) -> Result<(Option<SharedLockChain>, AnchoredTarget), String> {
    if !supports_dir_lock {
        on_lock_step(0, None);
        let resolved_dir = resolve_target_dir(root_or_dir, resolve_current)?;
        let anchored = anchor_resolved_target(None, resolved_dir)?
            .ok_or_else(|| format!("resolving {} changed while opening", root_or_dir.display()))?;
        return Ok((None, anchored));
    }

    let mut held_locks = acquire_shared_cache_lock(root_or_dir)?;
    on_lock_step(0, held_locks.as_ref().map(|c| c.innermost().dir.as_path()));
    let mut resolved = resolve_target_dir(root_or_dir, resolve_current);

    for step in 1..=MAX_LOCK_DISCOVERY_ROUNDS {
        let needed_chain = needed_lock_chain(&resolved, root_or_dir)?;
        if needed_chain.is_empty() {
            drop(held_locks);
            let anchored = anchor_resolved_target(None, resolved?)?
                .ok_or_else(|| format!("resolving {} changed while opening", root_or_dir.display()))?;
            return Ok((None, anchored));
        }
        if let Some(anchored) = try_converged_anchor(&held_locks, &needed_chain, resolved)? {
            return Ok((held_locks, anchored));
        }
        drop(held_locks);
        held_locks = acquire_shared_lock_chain(&needed_chain)?;
        on_lock_step(step, held_locks.as_ref().map(|c| c.innermost().dir.as_path()));
        resolved = resolve_target_dir(root_or_dir, resolve_current);
    }

    let needed_chain = needed_lock_chain(&resolved, root_or_dir)?;
    if needed_chain.is_empty() {
        drop(held_locks);
        let anchored = anchor_resolved_target(None, resolved?)?
            .ok_or_else(|| format!("resolving {} changed while opening", root_or_dir.display()))?;
        return Ok((None, anchored));
    }
    if let Some(anchored) = try_converged_anchor(&held_locks, &needed_chain, resolved)? {
        return Ok((held_locks, anchored));
    }
    Err(format!(
        "snapshot lock did not converge for {} (needed {})",
        root_or_dir.display(),
        needed_chain.last().unwrap().display()
    ))
}

fn is_managed_snapshot_target(display_dir: &Path, held_lock: Option<&SharedLockChain>) -> bool {
    if let Some(chain) = held_lock {
        return chain
            .locks
            .iter()
            .any(|lock| display_dir.starts_with(&lock.dir) && display_dir != lock.dir);
    }
    collect_enclosing_managed_snapshots(display_dir)
        .map(|chain| {
            chain
                .iter()
                .any(|snaps| display_dir.starts_with(snaps) && display_dir != snaps)
        })
        .unwrap_or(true)
}

fn open_snapshot_with_mode_and_hooks(
    root_or_dir: &Path,
    resolve_current: bool,
    supports_dir_lock: bool,
    on_lock_step: impl FnMut(usize, Option<&Path>),
    after_discovery: impl FnOnce(),
) -> Result<OpenedSnapshot, String> {
    let (held_lock, anchored) =
        acquire_converged_snapshot_lock_with(root_or_dir, resolve_current, supports_dir_lock, on_lock_step)?;
    after_discovery();
    let anchored_dir = match anchored {
        AnchoredTarget::Existing(dir) => dir,
        AnchoredTarget::Absent(dir) => {
            drop(held_lock);
            return Ok(OpenedSnapshot {
                dir,
                manifest: None,
                files: BTreeMap::new(),
                unmanifested_errors: BTreeMap::new(),
            });
        }
    };
    let (display_dir, manifest, files, unmanifested_errors) = {
        let manifest = load_manifest(&anchored_dir)?;
        let (files, unmanifested_errors) = match &manifest {
            Some(m) => (open_manifested_files(&anchored_dir, m)?, BTreeMap::new()),
            None if is_managed_snapshot_target(&anchored_dir.display_dir, held_lock.as_ref()) => {
                return Err(format!(
                    "{}/{MANIFEST_NAME} is missing in managed snapshot",
                    anchored_dir.display_dir.display()
                ));
            }
            None => open_unmanifested_files(&anchored_dir),
        };
        (anchored_dir.display_dir, manifest, files, unmanifested_errors)
    };
    drop(held_lock);
    Ok(OpenedSnapshot {
        dir: display_dir,
        manifest,
        files,
        unmanifested_errors,
    })
}

fn open_snapshot_with_step_hook(
    root_or_dir: &Path,
    resolve_current: bool,
    on_lock_step: impl FnMut(usize, Option<&Path>),
    after_discovery: impl FnOnce(),
) -> Result<OpenedSnapshot, String> {
    open_snapshot_with_mode_and_hooks(
        root_or_dir,
        resolve_current,
        cfg!(unix),
        on_lock_step,
        after_discovery,
    )
}

fn open_snapshot_with_all_hooks(
    root_or_dir: &Path,
    resolve_current: bool,
    after_initial_lock: impl FnOnce(),
    after_late_lock: impl FnOnce(),
    after_discovery: impl FnOnce(),
) -> Result<OpenedSnapshot, String> {
    let mut initial_hook = Some(after_initial_lock);
    let mut late_hook = Some(after_late_lock);
    open_snapshot_with_step_hook(
        root_or_dir,
        resolve_current,
        |step, _| {
            if step == 0
                && let Some(f) = initial_hook.take()
            {
                f();
            } else if step == 1
                && let Some(f) = late_hook.take()
            {
                f();
            }
        },
        after_discovery,
    )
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
        let text = match opened
            .take_list_text(list, common::live())
            .unwrap_or_else(|e| panic!("{e}"))
        {
            LoadedList::Text(text) => text,
            LoadedList::NotCompared(reason) => {
                writeln!(report, "[{list}] NOT COMPARED: {reason}").unwrap();
                continue;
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
            std::fs::remove_file(cache.join("current")).unwrap();
            symlink(&s1, cache.join("current")).unwrap();
            for path in ["current/../fedcba9876543210", "current/.."] {
                assert_eq!(
                    find_snapshots_lock_dir_in(Path::new(path), &cache),
                    Some(canon_snaps.clone())
                );
            }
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

        fn run_with_shell(
            &self,
            shell: &str,
            cache: &Path,
            bin: Option<&Path>,
            env: &[(&str, &str)],
            args: &[&str],
        ) -> std::process::Output {
            let script =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/urlfilter-oracle/fetch-top-lists.sh");
            let mut cmd = std::process::Command::new(shell);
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

        fn run(
            &self,
            cache: &Path,
            bin: Option<&Path>,
            env: &[(&str, &str)],
            args: &[&str],
        ) -> std::process::Output {
            self.run_with_shell("sh", cache, bin, env, args)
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
            if expected_ok {
                let id = rust
                    .unwrap_or_else(|e| panic!("[{label}] expected Ok(Some(_)), got Err({e:?})"))
                    .unwrap_or_else(|| panic!("[{label}] expected Ok(Some(_)), got Ok(None)"));
                assert!(
                    shell.status.success(),
                    "[{label}] shell={}",
                    String::from_utf8_lossy(&shell.stderr)
                );
                assert!(
                    String::from_utf8_lossy(&shell.stdout).contains(&format!("snapshot {id} verified")),
                    "[{label}]"
                );
            } else {
                assert!(
                    rust.is_err(),
                    "[{label}] expected Err for invalid snapshot, got {rust:?}"
                );
                assert!(
                    !shell.status.success(),
                    "[{label}] expected shell verify failure, got stdout={}",
                    String::from_utf8_lossy(&shell.stdout)
                );
            }
        }

        fn build_snapshot_fixtures(&self, tags: &[&str]) -> (Vec<String>, Vec<PathBuf>) {
            let (mut ids, mut manifests) = (Vec::new(), Vec::new());
            for tag in tags {
                let rows = write_fixture_files(&self.upstream.join(tag), tag);
                let (id, text) = build_manifest(&rows, None, true, true);
                let p = self.tmp.path().join(format!("{tag}.tsv"));
                std::fs::write(&p, text).unwrap();
                ids.push(id);
                manifests.push(p);
            }
            (ids, manifests)
        }

        fn install_flock_probe(&self, name: &str) -> PathBuf {
            let dir = self.tmp.path().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::copy(self.bin.join("curl"), dir.join("curl")).unwrap();
            Self::write_exec(
                &dir.join("flock"),
                concat!(
                    "#!/bin/sh\n",
                    "for a in \"$@\"; do [ \"$a\" = \"7\" ] && exec /usr/bin/flock \"$@\"; done\n",
                    "if /usr/bin/flock -n \"$@\" 2>/dev/null; then\n",
                    "  [ -n \"${FLOCK_STATE:-}\" ] && printf 'uncontended\\n' >> \"$FLOCK_STATE\"\n",
                    "  [ -n \"${FLOCK_MARKER:-}\" ] && : > \"$FLOCK_MARKER\"\n",
                    "  exit 0\n",
                    "fi\n",
                    "[ -n \"${FLOCK_STATE:-}\" ] && printf 'contended\\n' >> \"$FLOCK_STATE\"\n",
                    "[ -n \"${FLOCK_MARKER:-}\" ] && : > \"$FLOCK_MARKER\"\n",
                    "exec /usr/bin/flock \"$@\"\n",
                ),
            );
            dir
        }

        fn seed_legacy_cache(&self, root: &Path, ids: &[String], tags: &[&str]) {
            use std::os::unix::fs::symlink;

            let snaps = root.join("snapshots");
            for (idx, tag) in tags.iter().enumerate() {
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
        }

        fn spawn_with_shell(
            &self,
            shell: &str,
            cache: &Path,
            bin: &Path,
            cwd: Option<&Path>,
            env: &[(&str, &str)],
            args: &[&str],
        ) -> std::thread::JoinHandle<std::process::Output> {
            let script =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/urlfilter-oracle/fetch-top-lists.sh");
            let mut path = std::ffi::OsString::from(bin.as_os_str());
            path.push(":");
            path.push(std::env::var_os("PATH").unwrap_or_default());
            let mut cmd = std::process::Command::new(shell);
            cmd.arg(script)
                .args(args)
                .env("PICKET_TOP_LISTS_DIR", cache)
                .env("PATH", path)
                .env("STUB_CURL_SRC", &self.upstream)
                .env("STUB_CURL_LOG", &self.curl_log);
            if let Some(d) = cwd {
                cmd.current_dir(d);
            }
            for (k, v) in env {
                cmd.env(k, v);
            }
            std::thread::spawn(move || cmd.output().unwrap())
        }

        fn spawn_shell(
            &self,
            cache: &Path,
            bin: &Path,
            cwd: Option<&Path>,
            env: &[(&str, &str)],
            args: &[&str],
        ) -> std::thread::JoinHandle<std::process::Output> {
            self.spawn_with_shell("sh", cache, bin, cwd, env, args)
        }

        fn wait_for_path(path: &Path, label: &str) {
            // A spawned shell can take well over 5 s to reach its lock on a loaded runner (#432).
            for _ in 0..6000 {
                if path.exists() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("{label}: timed out waiting for {}", path.display());
        }

        fn verify_all_opened_lists(opened: &mut OpenedSnapshot, expected_id: &str) {
            let m = opened.manifest.as_ref().unwrap();
            assert_eq!(m.id, expected_id);
            for entry in &m.entries {
                let file = opened.files.remove(entry.name.as_str()).unwrap();
                assert!(
                    !read_verified_file_text(file, &opened.dir, entry)
                        .unwrap()
                        .is_empty()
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
            ("large-comment", format!("{base_m}#{}\n", "x".repeat(1 << 20))),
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

        // Absent MANIFEST.tsv is distinguished explicitly: Rust returns Ok(None) while shell fails.
        std::fs::remove_file(snap.join(MANIFEST_NAME)).unwrap();
        assert_eq!(verify_snapshot_checked(&snap), Ok(None));
        assert!(
            !rig.run(&snap, None, &[], &["verify", snap.to_str().unwrap()])
                .status
                .success()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn relative_tmpdir_works_through_reproduce_and_verify() {
        let rig = ShellRig::new("relative-tmpdir");
        let (_, manifests) = rig.build_snapshot_fixtures(&["v1"]);
        let cache = rig.tmp.path().join("cache");
        let tmp = rig.tmp.path().join("scratch space");
        std::fs::create_dir(&tmp).unwrap();
        for args in [vec!["reproduce", manifests[0].to_str().unwrap()], vec!["verify"]] {
            let output = rig
                .spawn_shell(
                    &cache,
                    &rig.bin,
                    Some(rig.tmp.path()),
                    &[("TMPDIR", "scratch space")],
                    &args,
                )
                .join()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(tmp.read_dir().unwrap().count(), 0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_unrelated_manifest_leaves_recovery_backups_in_place() {
        let rig = ShellRig::new("unrelated-manifest");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["v1"]);
        let cache = rig.tmp.path().join("cache");
        assert!(rig.repro(&cache, &manifests[0]).status.success());
        let snapshots = cache.join("snapshots");
        let live = snapshots.join(&ids[0]);
        let backup = snapshots.join(format!(".hold.{}.saved", ids[0]));
        std::fs::rename(&live, &backup).unwrap();
        // Neither the configured output cache nor an enclosing cache can establish which
        // manifest the caller meant when the named input is unrelated to its current snapshot.
        for missing in [rig.tmp.path().join("absent.tsv"), snapshots.join("absent.tsv")] {
            assert!(!rig.repro(&cache, &missing).status.success());
            assert!(!live.exists());
            assert!(backup.join(MANIFEST_NAME).is_file());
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
    fn curl_configuration_cannot_add_a_snapshot_source() {
        let rig = ShellRig::new("curl-config");
        ShellRig::write_exec(&rig.bin.join("git"), "#!/bin/sh\nprintf '%040d\\tref\\n' 1\n");
        // Preserve curl's arguments and their order. Only map the HTTPS sources to local files.
        ShellRig::write_exec(
            &rig.bin.join("curl"),
            r#"#!/bin/bash
set -eu
args=("$@")
for i in "${!args[@]}"; do
    case "${args[i]}" in
        =https) args[i]='=file' ;;
        https://*) source=${args[i]##*/}; args[i]='file:///dev/fd/3' ;;
    esac
done
command -p curl "${args[@]}" 3<"$STUB_CURL_SRC/$source" 4<"$STUB_CURL_SRC/extra"
"#,
        );
        std::fs::write(rig.upstream.join(".curlrc"), "url = \"file:///dev/fd/4\"\n").unwrap();
        std::fs::write(rig.upstream.join("extra"), b"configured source\n").unwrap();
        let lists = fixture_lists("expected");
        for (source, (_, bytes)) in [
            "filter.txt",
            "easylist.txt",
            "pro.txt",
            "tif.txt",
            "firehol_level1.netset",
        ]
        .into_iter()
        .zip(&lists)
        {
            std::fs::write(rig.upstream.join(source), bytes).unwrap();
        }
        for (label, shell) in [("sh", "/bin/sh"), ("bash", "bash")] {
            let cache = rig.tmp.path().join(label);
            let output = rig.run_with_shell(
                shell,
                &cache,
                Some(&rig.bin),
                &[("CURL_HOME", rig.upstream.to_str().unwrap())],
                &["fetch"],
            );
            assert!(
                output.status.success(),
                "{shell}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let current = cache.join("current");
            for (name, bytes) in &lists {
                assert_eq!(
                    std::fs::read(current.join(name)).unwrap(),
                    *bytes,
                    "{shell}: {name}"
                );
            }
            rig.assert_verify_agrees(shell, &current, true);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_list_transfer_never_publishes_its_output() {
        let rig = ShellRig::new("failed-list-transfer");
        ShellRig::write_exec(
            &rig.bin.join("git"),
            "#!/bin/sh\nprintf '%040d\\tref\\n' 1\nexit \"${GIT_EXIT:-0}\"\n",
        );
        ShellRig::write_exec(
            &rig.bin.join("curl"),
            r#"#!/bin/sh
set -eu
globoff=no
while [ "$1" != -o ]; do
    if [ "$1" = --globoff ]; then globoff=yes; fi
    shift
done
name=${3##*/}
case "$name" in '{missing,easylist.txt}')
    [ "$globoff" = no ] || exit 22
    name=easylist.txt
esac
if [ "$name" = "${FAIL_LIST:-}" ] && [ "${PARTIAL:-}" = yes ]; then
    printf 'truncated\n' > "$2"
else
    printf '%s %s\n' "$TAG" "$name" > "$2"
fi
[ "$name" != "${FAIL_LIST:-}" ] || exit 18
"#,
        );
        for (label, shell) in [("sh", "/bin/sh"), ("bash", "bash")] {
            let cache = rig.tmp.path().join(label);
            let other = rig.tmp.path().join(format!("{label}-other"));
            let run = |dir: &Path, env: &[(&str, &str)], args: &[&str]| {
                rig.run_with_shell(shell, dir, Some(&rig.bin), env, args)
            };
            assert!(run(&cache, &[("TAG", "prior")], &["fetch"]).status.success());
            assert!(run(&other, &[("TAG", "next")], &["fetch"]).status.success());
            let current = cache.join("current");
            let prior = std::fs::read_link(&current).unwrap();
            let manifest = other.join("current").join(MANIFEST_NAME);
            let reproduce = ["reproduce", manifest.to_str().unwrap()];
            for (args, name, partial) in [
                (&["fetch"][..], "easylist.txt", "yes"),
                (&["fetch"][..], "pro.txt", "yes"),
                (&reproduce[..], "easylist.txt", "no"),
            ] {
                let output = run(
                    &cache,
                    &[("TAG", "next"), ("FAIL_LIST", name), ("PARTIAL", partial)],
                    args,
                );
                assert!(
                    !output.status.success(),
                    "{shell} {args:?} accepted failed transfer of {name}"
                );
                assert_eq!(std::fs::read_link(&current).unwrap(), prior);
                assert_eq!(std::fs::read_dir(cache.join("snapshots")).unwrap().count(), 1);
                rig.assert_verify_agrees(shell, &current, true);
            }
            let glob_manifest = rig.tmp.path().join(format!("{label}-literal-url.tsv"));
            let input = std::fs::read_to_string(&manifest).unwrap();
            let literal = input.replace("/easylist/easylist.txt", "/easylist/{missing,easylist.txt}");
            assert_ne!(input, literal);
            std::fs::write(&glob_manifest, literal).unwrap();
            for (args, git_exit) in [
                (vec!["fetch"], "1"),
                (vec!["reproduce", glob_manifest.to_str().unwrap()], "0"),
            ] {
                assert!(
                    !run(&cache, &[("TAG", "next"), ("GIT_EXIT", git_exit)], &args)
                        .status
                        .success()
                );
                assert_eq!(std::fs::read_link(&current).unwrap(), prior);
                assert_eq!(std::fs::read_dir(cache.join("snapshots")).unwrap().count(), 1);
                rig.assert_verify_agrees(shell, &current, true);
            }
            assert!(run(&cache, &[("TAG", "next")], &reproduce).status.success());
            assert_eq!(
                std::fs::read_link(&current).unwrap(),
                std::fs::read_link(other.join("current")).unwrap()
            );
        }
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

    #[test]
    fn unmanifested_flat_cache_skips_unusable_lists_when_non_live() {
        let tmp = TempDir::new("flat-fallback");
        let flat = tmp.path().join("flat");
        std::fs::create_dir_all(&flat).unwrap();

        // Invalid UTF-8, valid UTF-8, non-regular entry, and missing entry in a flat cache
        // without MANIFEST.tsv.
        std::fs::write(flat.join("adguard-dns.txt"), b"||ads.example^\n\xff\xfe\n").unwrap();
        std::fs::write(flat.join("easylist.txt"), b"||banner.example^\n").unwrap();
        std::fs::create_dir(flat.join("hagezi-pro.txt")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(flat.join("easylist.txt"), flat.join("hagezi-tif.txt")).unwrap();
        }

        let mut opened = open_snapshot(&flat, true).unwrap();
        assert!(opened.manifest.is_none());
        assert!(matches!(
            opened.take_list_text("adguard-dns.txt", false).unwrap(),
            LoadedList::NotCompared(ref r) if r.contains("UTF-8")
        ));
        assert_eq!(
            opened.take_list_text("easylist.txt", false).unwrap(),
            LoadedList::Text("||banner.example^\n".to_string())
        );
        assert!(matches!(
            opened.take_list_text("hagezi-pro.txt", false).unwrap(),
            LoadedList::NotCompared(_)
        ));
        #[cfg(unix)]
        assert!(matches!(
            opened.take_list_text("hagezi-tif.txt", false).unwrap(),
            LoadedList::NotCompared(_)
        ));
        assert!(matches!(
            opened.take_list_text("firehol-level1.netset", false).unwrap(),
            LoadedList::NotCompared(ref r) if r.contains("not present")
        ));

        // PICKET_PARITY_LIVE=1 still treats invalid UTF-8 / unusable / missing entries as fatal.
        let mut live_opened = open_snapshot(&flat, true).unwrap();
        assert!(live_opened.take_list_text("adguard-dns.txt", true).is_err());
        assert!(live_opened.take_list_text("hagezi-pro.txt", true).is_err());
        assert!(live_opened.take_list_text("firehol-level1.netset", true).is_err());

        // Unreadable (mode 0000) regular file in a non-live unmanifested flat cache is also
        // skipped rather than aborting remaining usable lists (when enforced by OS permissions).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let flat_perm = tmp.path().join("flat-perm");
            std::fs::create_dir_all(&flat_perm).unwrap();
            let unreadable = flat_perm.join("adguard-dns.txt");
            std::fs::write(&unreadable, b"||ads.example^\n").unwrap();
            std::fs::write(flat_perm.join("easylist.txt"), b"||banner.example^\n").unwrap();
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::File::open(&unreadable).is_err() {
                let mut perm_opened = open_snapshot(&flat_perm, true).unwrap();
                assert!(matches!(
                    perm_opened.take_list_text("adguard-dns.txt", false).unwrap(),
                    LoadedList::NotCompared(_)
                ));
                assert_eq!(
                    perm_opened.take_list_text("easylist.txt", false).unwrap(),
                    LoadedList::Text("||banner.example^\n".to_string())
                );
            }
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Manifest-backed snapshots remain strictly fatal on invalid UTF-8 even in non-live mode.
        let manifested = tmp.path().join("manifested");
        let mut rows = write_fixture_files(&manifested, "m1");
        let bad_bytes = b"||ads.example^\n\xff\xfe\n";
        std::fs::write(manifested.join("adguard-dns.txt"), bad_bytes).unwrap();
        rows[0] = row_for(
            "adguard-dns.txt",
            bad_bytes.len(),
            &common::sha256_hex(bad_bytes),
            "https://fixture.test/m1/adguard-dns.txt",
            "version 1",
        );
        std::fs::write(
            manifested.join(MANIFEST_NAME),
            build_manifest(&rows, None, true, true).1,
        )
        .unwrap();
        let mut m_opened = open_snapshot(&manifested, false).unwrap();
        assert!(m_opened.manifest.is_some());
        assert!(m_opened.take_list_text("adguard-dns.txt", false).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_publishers_and_verify_converge() {
        let rig = ShellRig::new("concurrent-conv");
        let (_ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);

        for round in 0..2 {
            let cache = rig.tmp.path().join(format!("cache-{round}"));
            for m in &manifests[..3] {
                assert!(rig.repro(&cache, m).status.success());
            }
            let barrier = rig.tmp.path().join(format!("barrier-{round}"));
            std::fs::write(&barrier, b"").unwrap();
            let bar_env = [
                ("STUB_BARRIER_FILE", barrier.to_str().unwrap()),
                ("STUB_BARRIER_COUNT", "2"),
            ];
            let t1 = rig.spawn_shell(
                &cache,
                &rig.bin,
                None,
                &bar_env,
                &["reproduce", manifests[0].to_str().unwrap()],
            );
            let t2 = rig.spawn_shell(
                &cache,
                &rig.bin,
                None,
                &bar_env,
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            let cur = cache.join("current");
            let tv = rig.spawn_shell(&cache, &rig.bin, None, &[], &["verify", cur.to_str().unwrap()]);
            assert!(t1.join().unwrap().status.success());
            assert!(t2.join().unwrap().status.success());
            assert!(tv.join().unwrap().status.success());
            rig.assert_verify_agrees(&format!("concurrent-{round}"), &cur, true);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shell_verify_pins_snapshot_across_current_flip() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("verify-flip");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2"]);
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
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn legacy_cache_rust_reader_blocks_pruning_publisher() {
        let rig = ShellRig::new("rw-legacy-rust");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let flock_bin = rig.install_flock_probe("flock-bin");
        let rw_cache = rig.tmp.path().join("cache");
        rig.seed_legacy_cache(&rw_cache, &ids, &["s1", "s2", "s3"]);

        let s1_dir = rw_cache.join("snapshots").join(&ids[0]);
        let pub_marker = rig.tmp.path().join("pub-flock-marker");
        let pub_state = rig.tmp.path().join("pub-flock-state");
        let mut pub_thread = None;
        let mut opened = open_snapshot_with_hook(&rw_cache, true, || {
            let t = rig.spawn_shell(
                &rw_cache,
                &flock_bin,
                None,
                &[
                    ("FLOCK_MARKER", pub_marker.to_str().unwrap()),
                    ("FLOCK_STATE", pub_state.to_str().unwrap()),
                ],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            ShellRig::wait_for_path(&pub_marker, "publisher flock probe");
            assert_eq!(
                std::fs::read_to_string(&pub_state).unwrap().trim(),
                "contended",
                "first publisher did not contend on open_snapshot's shared snapshots/ lock"
            );
            assert!(
                s1_dir.exists(),
                "first publisher pruned s1 while open_snapshot held shared lock"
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
        ShellRig::verify_all_opened_lists(&mut opened, &ids[0]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exclusive_lock_blocks_rust_reader_until_hold_cleanup() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("rw-rust-hold");
        let (ids, _manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3"]);
        let hold_cache = rig.tmp.path().join("cache");
        rig.seed_legacy_cache(&hold_cache, &ids, &["s1", "s2", "s3"]);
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
            tx.send(open_snapshot(&hc, true)).unwrap();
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
        ShellRig::verify_all_opened_lists(&mut opened_after, &ids[0]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shell_verify_dot_and_reproduce_coordinate_via_snapshots_lock() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("rw-shell-lock");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let flock_bin = rig.install_flock_probe("flock-bin");

        // 1) `verify .` from inside `snapshots/<id>` on a legacy cache blocks pruning publisher
        //    (proven directly via nonblocking `flock -n` contention).
        let dot_cache = rig.tmp.path().join("verify-dot");
        rig.seed_legacy_cache(&dot_cache, &ids, &["s1", "s2", "s3"]);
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
        let verify_dot_thread = rig.spawn_shell(
            &dot_cache,
            &dot_bin,
            Some(&dot_s1),
            &[
                ("SHA_PAUSE", sha_pause.to_str().unwrap()),
                ("SHA_GO", sha_go.to_str().unwrap()),
            ],
            &["verify", "."],
        );
        ShellRig::wait_for_path(&sha_pause, "verify . entering sha256sum under lock");

        let dot_pub_marker = rig.tmp.path().join("dot-pub-marker");
        let dot_pub_state = rig.tmp.path().join("dot-pub-state");
        let dot_pub_thread = rig.spawn_shell(
            &dot_cache,
            &flock_bin,
            None,
            &[
                ("FLOCK_MARKER", dot_pub_marker.to_str().unwrap()),
                ("FLOCK_STATE", dot_pub_state.to_str().unwrap()),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        ShellRig::wait_for_path(&dot_pub_marker, "publisher flock probe against verify .");
        assert_eq!(
            std::fs::read_to_string(&dot_pub_state).unwrap().trim(),
            "contended",
            "publisher did not contend on verify .'s shared snapshots/ lock"
        );
        assert!(
            dot_s1.exists(),
            "publisher pruned s1 while verify . held shared lock"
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

        // 2) Shell `reproduce` acquires shared flock on `snapshots/` BEFORE resolving `current`
        //    (proven via nonblocking `flock -n` contention) and drops it before downloading.
        let rep_cache = rig.tmp.path().join("repro");
        rig.seed_legacy_cache(&rep_cache, &ids, &["s1", "s2", "s3"]);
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
        let rep_marker = rig.tmp.path().join("repro-marker");
        let rep_state = rig.tmp.path().join("repro-state");
        std::fs::write(&rig.curl_log, b"").unwrap();
        let rep_thread = rig.spawn_shell(
            &rep_cache,
            &flock_bin,
            None,
            &[
                ("FLOCK_MARKER", rep_marker.to_str().unwrap()),
                ("FLOCK_STATE", rep_state.to_str().unwrap()),
            ],
            &["reproduce", rep_cur.join(MANIFEST_NAME).to_str().unwrap()],
        );
        ShellRig::wait_for_path(&rep_marker, "reproduce shared flock probe");
        assert_eq!(
            std::fs::read_to_string(&rep_state).unwrap().lines().next(),
            Some("contended"),
            "reproduce did not contend on exclusive snapshots/ lock"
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

        // 3) Standalone snapshot directory continues working with `verify .` and `CDPATH=.`.
        let standalone = rig.tmp.path().join("standalone-snap");
        let st_rows = write_fixture_files(&standalone, "s1");
        std::fs::write(
            standalone.join(MANIFEST_NAME),
            build_manifest(&st_rows, None, true, true).1,
        )
        .unwrap();
        let st_out = rig
            .spawn_shell(&standalone, &flock_bin, Some(&standalone), &[], &["verify", "."])
            .join()
            .unwrap();
        assert!(
            st_out.status.success(),
            "standalone verify . failed: {}",
            String::from_utf8_lossy(&st_out.stderr)
        );
        let relative = rig
            .spawn_shell(
                &standalone,
                &flock_bin,
                Some(rig.tmp.path()),
                &[("CDPATH", ".")],
                &["verify", "standalone-snap"],
            )
            .join()
            .unwrap();
        assert!(
            relative.status.success(),
            "{}",
            String::from_utf8_lossy(&relative.stderr)
        );
        assert_eq!(verify_snapshot_checked(&standalone), Ok(Some(ids[0].clone())));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn empty_cache_readers_lock_when_first_publication_races() {
        let rig = ShellRig::new("empty-cache-race");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let flock_bin = rig.install_flock_probe("flock-bin");

        // 1) Rust reader starts on a completely empty cache (no `snapshots/` yet). First
        //    publication initializes `snapshots/` + `current` before resolution; reader must
        //    detect the newly managed cache, acquire the shared lock, re-resolve under lock,
        //    and block a pruning publisher (`s4` pruning `s1`) until all FDs are opened.
        let rust_cache = rig.tmp.path().join("rust-empty");
        std::fs::create_dir_all(&rust_cache).unwrap();
        let s1_dir = rust_cache.join("snapshots").join(&ids[0]);
        let pub_marker = rig.tmp.path().join("empty-pub-marker");
        let pub_state = rig.tmp.path().join("empty-pub-state");
        let mut pub_thread = None;
        let mut late_hook_ran = false;

        let mut opened = open_snapshot_with_hooks(
            &rust_cache,
            true,
            || {
                assert!(!rust_cache.join("snapshots").exists());
                rig.seed_legacy_cache(&rust_cache, &ids, &["s1", "s2", "s3"]);
            },
            || {
                late_hook_ran = true;
                let t = rig.spawn_shell(
                    &rust_cache,
                    &flock_bin,
                    None,
                    &[
                        ("FLOCK_MARKER", pub_marker.to_str().unwrap()),
                        ("FLOCK_STATE", pub_state.to_str().unwrap()),
                    ],
                    &["reproduce", manifests[3].to_str().unwrap()],
                );
                ShellRig::wait_for_path(&pub_marker, "pruning publisher after empty-cache late lock");
                assert_eq!(
                    std::fs::read_to_string(&pub_state).unwrap().trim(),
                    "contended",
                    "publisher did not contend on late-acquired shared lock"
                );
                assert!(s1_dir.exists(), "publisher pruned s1 during late-locked open");
                pub_thread = Some(t);
            },
        )
        .unwrap();

        assert!(
            late_hook_ran,
            "reader did not acquire late shared lock on empty cache"
        );
        let pub_out = pub_thread.unwrap().join().unwrap();
        assert!(
            pub_out.status.success(),
            "{}",
            String::from_utf8_lossy(&pub_out.stderr)
        );
        assert!(!s1_dir.exists(), "publisher did not prune s1 after unlock");
        ShellRig::verify_all_opened_lists(&mut opened, &ids[0]);

        // 2) Shell `reproduce` and `verify` starting on an empty cache: `snapshots/` + `current`
        //    appear ONLY AFTER initial `find_snapshots_lock_dir` returned empty; both must enter
        //    the late-lock path, acquire shared `flock -s 8`, and re-resolve under lock.
        let seed_src = rig.tmp.path().join("seed-src");
        rig.seed_legacy_cache(&seed_src, &ids, &["s1", "s2", "s3"]);
        let race_bin = rig.tmp.path().join("race-bin");
        std::fs::create_dir_all(&race_bin).unwrap();
        std::fs::copy(flock_bin.join("curl"), race_bin.join("curl")).unwrap();
        std::fs::copy(flock_bin.join("flock"), race_bin.join("flock")).unwrap();
        ShellRig::write_exec(
            &race_bin.join("dirname"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "n=0; [ -f \"$DN_COUNT\" ] && n=$(cat \"$DN_COUNT\"); n=$((n + 1)); printf '%s' \"$n\" > \"$DN_COUNT\"\n",
                "if [ \"$n\" -eq \"$SEED_AT\" ] && [ ! -e \"$RACE_CACHE/snapshots\" ]; then\n",
                "  cp -a \"$SEED_SRC/snapshots\" \"$RACE_CACHE/snapshots\"\n",
                "  cp -a \"$SEED_SRC/current\" \"$RACE_CACHE/current\"\n",
                "  : > \"$SEEDED_MARKER\"\n",
                "fi\n",
                "exec /usr/bin/dirname \"$@\"\n",
            ),
        );

        // 2a) `reproduce`: dirname calls 1-3 finish initial empty-cache lookup; call 4 is the
        //     late-lock lookup inside `if [ -z "$rep_lock_dir" ]`.
        let sh_cache = rig.tmp.path().join("shell-empty-repro");
        std::fs::create_dir_all(&sh_cache).unwrap();
        let sh_state = rig.tmp.path().join("shell-empty-repro-flock");
        let dn_count = rig.tmp.path().join("repro-dirname-count");
        let seeded_repro = rig.tmp.path().join("repro-seeded");
        let sh_out = rig.run(
            &sh_cache,
            Some(&race_bin),
            &[
                ("DN_COUNT", dn_count.to_str().unwrap()),
                ("SEED_AT", "4"),
                ("SEEDED_MARKER", seeded_repro.to_str().unwrap()),
                ("RACE_CACHE", sh_cache.to_str().unwrap()),
                ("SEED_SRC", seed_src.to_str().unwrap()),
                ("FLOCK_STATE", sh_state.to_str().unwrap()),
            ],
            &[
                "reproduce",
                sh_cache.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(
            sh_out.status.success(),
            "shell empty-cache race reproduce failed: {}",
            String::from_utf8_lossy(&sh_out.stderr)
        );
        assert!(
            seeded_repro.exists(),
            "reproduce did not reach late-lock dirname call #4"
        );
        let lock_events: Vec<String> = std::fs::read_to_string(&sh_state)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert!(
            lock_events.len() >= 2,
            "expected both late shared lock and publish exclusive lock, got {lock_events:?}"
        );
        rig.assert_verify_agrees("shell-empty-cache-repro", &sh_cache.join("current"), true);

        // 2b) `verify`: dirname call 1 finishes initial empty-cache lookup; call 2 is the
        //     late-lock lookup inside `if [ -z "$ver_lock_dir" ]`.
        let ver_cache = rig.tmp.path().join("shell-empty-verify");
        std::fs::create_dir_all(&ver_cache).unwrap();
        let ver_state = rig.tmp.path().join("shell-empty-verify-flock");
        let ver_count = rig.tmp.path().join("verify-dirname-count");
        let seeded_ver = rig.tmp.path().join("verify-seeded");
        let ver_out = rig.run(
            &ver_cache,
            Some(&race_bin),
            &[
                ("DN_COUNT", ver_count.to_str().unwrap()),
                ("SEED_AT", "2"),
                ("SEEDED_MARKER", seeded_ver.to_str().unwrap()),
                ("RACE_CACHE", ver_cache.to_str().unwrap()),
                ("SEED_SRC", seed_src.to_str().unwrap()),
                ("FLOCK_STATE", ver_state.to_str().unwrap()),
            ],
            &["verify", ver_cache.join("current").to_str().unwrap()],
        );
        assert!(
            ver_out.status.success(),
            "shell empty-cache race verify failed: {}",
            String::from_utf8_lossy(&ver_out.stderr)
        );
        assert!(
            seeded_ver.exists(),
            "verify did not reach late-lock dirname call #2"
        );
        assert_eq!(
            std::fs::read_to_string(&ver_state).unwrap().trim(),
            "uncontended",
            "verify did not acquire late shared flock on newly created snapshots/"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dangling_current_only_recovers_its_exact_target() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("exact-target");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["v1"]);
        let id = &ids[0];
        for (label, shell) in [("dash", "/bin/sh"), ("bash", "bash")] {
            let cache = rig.tmp.path().join(label);
            let current = cache.join("current");
            let manifest = current.join(MANIFEST_NAME);
            let snapshot = cache.join("snapshots").join(id);
            let backup = cache.join("snapshots").join(format!(".hold.{id}.offline"));
            assert!(rig.repro(&cache, &manifests[0]).status.success());
            fs::rename(&snapshot, &backup).unwrap();
            fs::remove_file(&current).unwrap();
            let recover = || {
                rig.run_with_shell(
                    shell,
                    &cache,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifest.to_str().unwrap()],
                )
            };
            for suffix in ["\n", "\n\n"] {
                let target = PathBuf::from(format!("snapshots/{id}{suffix}"));
                symlink(&target, &current).unwrap();
                assert!(
                    !recover().status.success(),
                    "{label} recovered a different target"
                );
                assert_eq!(fs::read_link(&current).unwrap(), target);
                assert!(backup.join(MANIFEST_NAME).is_file());
                assert!(!snapshot.exists());
                fs::remove_file(&current).unwrap();
            }
            symlink(format!("snapshots/{id}"), &current).unwrap();
            assert!(recover().status.success());
            assert!(manifest.is_file());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dangling_current_and_rollback_failure_preserve_backups() {
        let rig = ShellRig::new("backup-safety");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["v1"]);
        let id = &ids[0];
        let cache = rig.tmp.path().join("cache");
        let snap = cache.join("snapshots").join(id);
        let current = cache.join("current");
        let cur_m = current.join(MANIFEST_NAME);
        assert!(rig.repro(&cache, &manifests[0]).status.success());

        // 1) Corrupt `.replacing.<id>.*/old` with dangling `current` MUST NOT be promoted when
        //    `reproduce` fails (bad input or upstream drift), and MUST remain usable for a
        //    subsequent valid `reproduce current/MANIFEST.tsv`!
        std::fs::write(snap.join("adguard-dns.txt"), b"corrupt-backup\n").unwrap();
        let corrupt_rep = cache.join("snapshots").join(format!(".replacing.{id}.corrupt"));
        std::fs::create_dir_all(&corrupt_rep).unwrap();
        std::fs::rename(&snap, corrupt_rep.join("old")).unwrap();
        assert!(!current.exists());

        let bad_in = rig.tmp.path().join("bad-input.tsv");
        std::fs::write(&bad_in, b"# picket top-lists snapshot 0000000000000000\n").unwrap();
        assert!(!rig.repro(&cache, &bad_in).status.success());
        assert!(!current.exists(), "bad input promoted corrupt .replacing backup");
        assert!(!snap.exists(), "corrupt backup was moved into snapshots/{id}");
        assert!(corrupt_rep.join("old").exists(), "corrupt backup was deleted");

        let drifted = rig.tmp.path().join("drifted");
        let _ = write_fixture_files(&drifted.join("v1"), "v1");
        std::fs::write(drifted.join("v1/easylist.txt"), b"||drifted^\n").unwrap();
        assert!(
            !rig.run(
                &cache,
                Some(&rig.bin),
                &[("STUB_CURL_SRC", drifted.to_str().unwrap())],
                &["reproduce", cur_m.to_str().unwrap()],
            )
            .status
            .success()
        );
        assert!(
            !current.exists(),
            "drifted reproduce exposed corrupt backup as current"
        );
        assert!(!snap.exists(), "drifted reproduce promoted corrupt backup");
        assert!(
            corrupt_rep.join("old").exists(),
            "drifted reproduce deleted backup"
        );

        // Now valid upstream succeeds by reading the valid MANIFEST.tsv from `.replacing` without
        // ever promoting the corrupt tree, installs fresh verified bytes, and cleans `.replacing`.
        let repair_out = rig.repro(&cache, &cur_m);
        assert!(
            repair_out.status.success(),
            "reproduce from backup manifest failed: {}",
            String::from_utf8_lossy(&repair_out.stderr)
        );
        rig.assert_verify_agrees("repaired-from-backup-manifest", &current, true);
        assert!(!corrupt_rep.exists());

        // 2) A verified (intact) `.replacing.<id>.*/old` backup IS promoted cleanly by recovery.
        let intact_rep = cache.join("snapshots").join(format!(".replacing.{id}.intact"));
        std::fs::create_dir_all(&intact_rep).unwrap();
        std::fs::rename(&snap, intact_rep.join("old")).unwrap();
        assert!(!current.exists());
        assert!(
            !rig.run(
                &cache,
                Some(&rig.bin),
                &[("STUB_CURL_SRC", drifted.to_str().unwrap())],
                &["reproduce", cur_m.to_str().unwrap()],
            )
            .status
            .success()
        );
        assert!(current.exists(), "verified .replacing backup was not promoted");
        assert!(!intact_rep.exists(), "promoted .replacing dir was not cleaned");
        rig.assert_verify_agrees("promoted-verified-backup", &current, true);

        // 3) If BOTH staging publish `mv` AND rollback `mv` fail, retain `.replacing.*/old` intact
        //    and report its path in stderr.
        std::fs::write(snap.join("easylist.txt"), b"corrupt-before-mv-fail\n").unwrap();
        let fail_mv_bin = rig.tmp.path().join("fail-mv-bin");
        std::fs::create_dir_all(&fail_mv_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), fail_mv_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &fail_mv_bin.join("mv"),
            concat!(
                "#!/bin/sh\n",
                "for last in \"$@\"; do :; done\n",
                "case \"$last\" in\n",
                "  */snapshots/\"$FAIL_TARGET_ID\"|./\"$FAIL_TARGET_ID\") exit 1 ;;\n",
                "  *) exec /usr/bin/mv \"$@\" ;;\n",
                "esac\n",
            ),
        );
        let fail_out = rig.run(
            &cache,
            Some(&fail_mv_bin),
            &[("FAIL_TARGET_ID", id.as_str())],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(!fail_out.status.success());
        let stderr = String::from_utf8_lossy(&fail_out.stderr);
        let prefix = "rollback failed; backup retained at ";
        let pos = stderr
            .find(prefix)
            .unwrap_or_else(|| panic!("expected rollback backup path in stderr, got: {stderr}"));
        let retained = PathBuf::from(stderr[pos + prefix.len()..].trim());
        assert!(
            retained.is_dir(),
            "reported backup dir missing: {}",
            retained.display()
        );
        assert_eq!(
            std::fs::read(retained.join("easylist.txt")).unwrap(),
            b"corrupt-before-mv-fail\n"
        );
        assert!(retained.join(MANIFEST_NAME).is_file());
    }

    #[cfg(target_os = "linux")]
    fn set_mtime(path: &Path, unix_secs: u64) {
        let ts = format!("@{unix_secs}");
        assert!(
            std::process::Command::new("touch")
                .args(["-d", &ts, path.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );
    }

    #[cfg(target_os = "linux")]
    fn matching_entries(dir: &Path, prefix: &str) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(std::ffi::OsStr::to_str)
                    .is_some_and(|n| n.starts_with(prefix))
            })
            .collect();
        out.sort();
        out
    }

    #[cfg(target_os = "linux")]
    fn install_fail_mv_bin(rig: &ShellRig, name: &str) -> PathBuf {
        let dir = rig.tmp.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(rig.bin.join("curl"), dir.join("curl")).unwrap();
        ShellRig::write_exec(
            &dir.join("mv"),
            concat!(
                "#!/bin/sh\n",
                "for last in \"$@\"; do :; done\n",
                "case \"$last\" in\n",
                "  */snapshots/\"$FAIL_TARGET_ID\"|./\"$FAIL_TARGET_ID\") exit 1 ;;\n",
                "  *) exec /usr/bin/mv \"$@\" ;;\n",
                "esac\n",
            ),
        );
        dir
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn double_failure_backup_survives_unrelated_publish_until_restore_or_expiry() {
        let rig = ShellRig::new("double-fail-retention");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let fail_mv_bin = install_fail_mv_bin(&rig, "fail-mv");
        let id_a = &ids[0];

        // 1) A double-failure (while A is current) -> unrelated B published -> A's valid hold and
        //    backup survive while corrupt/duplicate debris is bounded -> restoring A cleans them.
        let c1 = rig.tmp.path().join("c1");
        let s1_dir = c1.join("snapshots").join(id_a);
        assert!(rig.repro(&c1, &manifests[0]).status.success());
        std::fs::write(s1_dir.join("easylist.txt"), b"corrupt-a\n").unwrap();
        assert!(
            !rig.run(
                &c1,
                Some(&fail_mv_bin),
                &[("FAIL_TARGET_ID", id_a.as_str())],
                &["reproduce", manifests[0].to_str().unwrap()],
            )
            .status
            .success()
        );
        let snaps1 = c1.join("snapshots");
        assert!(!s1_dir.exists());
        let holds_before = matching_entries(&snaps1, &format!(".hold.{id_a}."));
        let reps_before = matching_entries(&snaps1, &format!(".replacing.{id_a}."));
        assert_eq!(holds_before.len(), 1);
        assert_eq!(reps_before.len(), 1);

        // Plant corrupt, duplicate older, and malformed debris to verify strict debris bounding.
        let bad_hold = snaps1.join(format!(".hold.{id_a}.corrupt"));
        std::fs::create_dir_all(&bad_hold).unwrap();
        std::fs::write(bad_hold.join(MANIFEST_NAME), b"corrupt\n").unwrap();
        let old_hold = snaps1.join(format!(".hold.{id_a}.older"));
        let rows_a = write_fixture_files(&old_hold, "s1");
        std::fs::write(
            old_hold.join(MANIFEST_NAME),
            build_manifest(&rows_a, None, true, true).1,
        )
        .unwrap();
        set_mtime(&old_hold, 1_700_000_001);
        let bad_rep = snaps1.join(format!(".replacing.{id_a}.corrupt"));
        std::fs::create_dir_all(bad_rep.join("old")).unwrap();
        std::fs::write(bad_rep.join("old").join(MANIFEST_NAME), b"corrupt\n").unwrap();
        let old_rep = snaps1.join(format!(".replacing.{id_a}.older"));
        let _ = write_fixture_files(&old_rep.join("old"), "s1");
        std::fs::write(
            old_rep.join("old").join(MANIFEST_NAME),
            build_manifest(&rows_a, None, true, true).1,
        )
        .unwrap();
        set_mtime(&old_rep, 1_700_000_001);
        let junk_hold = snaps1.join(".hold.nothex.junk");
        std::fs::create_dir_all(&junk_hold).unwrap();
        set_mtime(&holds_before[0], 1_700_000_050);
        set_mtime(&reps_before[0], 1_700_000_050);

        // Publish unrelated B: A's newest valid hold and its fully verified backup (`old_rep`,
        // preferred over the newer manifest-only corrupt backup `reps_before[0]`) MUST survive;
        // duplicate/corrupt debris is pruned.
        assert!(rig.repro(&c1, &manifests[1]).status.success());
        rig.assert_verify_agrees("c1-after-b", &c1.join("current"), true);
        assert_eq!(
            matching_entries(&snaps1, &format!(".hold.{id_a}.")),
            holds_before,
            "B publication discarded A's valid hold or failed to prune duplicate/corrupt holds"
        );
        assert_eq!(
            matching_entries(&snaps1, &format!(".replacing.{id_a}.")),
            vec![old_rep],
            "B publication did not prefer A's fully verified backup over the newer manifest-only backup"
        );
        assert!(!junk_hold.exists());

        // Restore A directly via `snapshots/<A>/MANIFEST.tsv` (reading recovery manifest):
        // A is restored and all recovery material for A is cleaned up.
        let restore_out = rig.repro(&c1, &s1_dir.join(MANIFEST_NAME));
        assert!(
            restore_out.status.success(),
            "restoring A failed: {}",
            String::from_utf8_lossy(&restore_out.stderr)
        );
        rig.assert_verify_agrees("c1-restored-a", &c1.join("current"), true);
        assert!(matching_entries(&snaps1, &format!(".hold.{id_a}.")).is_empty());
        assert!(matching_entries(&snaps1, &format!(".replacing.{id_a}.")).is_empty());

        // 2) Distinct-ID retention & legitimate expiry (keep=3):
        //    A double-failure -> B published -> C published (still 3 distinct IDs: C, B, A -> kept)
        //    -> D published (top 3 are D, C, B -> A's hold + backup legitimately expire).
        let c2 = rig.tmp.path().join("c2");
        let snaps2 = c2.join("snapshots");
        assert!(rig.repro(&c2, &manifests[0]).status.success());
        std::fs::write(snaps2.join(id_a).join("easylist.txt"), b"corrupt-a2\n").unwrap();
        assert!(
            !rig.run(
                &c2,
                Some(&fail_mv_bin),
                &[("FAIL_TARGET_ID", id_a.as_str())],
                &["reproduce", manifests[0].to_str().unwrap()],
            )
            .status
            .success()
        );
        for p in matching_entries(&snaps2, &format!(".hold.{id_a}."))
            .into_iter()
            .chain(matching_entries(&snaps2, &format!(".replacing.{id_a}.")))
        {
            set_mtime(&p, 1_700_000_100);
        }
        assert!(rig.repro(&c2, &manifests[1]).status.success());
        set_mtime(&snaps2.join(&ids[1]), 1_700_000_200);
        assert_eq!(matching_entries(&snaps2, &format!(".hold.{id_a}.")).len(), 1);
        assert_eq!(matching_entries(&snaps2, &format!(".replacing.{id_a}.")).len(), 1);

        assert!(rig.repro(&c2, &manifests[2]).status.success());
        set_mtime(&snaps2.join(&ids[2]), 1_700_000_300);
        assert_eq!(
            matching_entries(&snaps2, &format!(".hold.{id_a}.")).len(),
            1,
            "A's hold expired prematurely while A was still the 3rd distinct ID"
        );
        assert_eq!(
            matching_entries(&snaps2, &format!(".replacing.{id_a}.")).len(),
            1,
            "A's backup expired prematurely while A was still the 3rd distinct ID"
        );

        assert!(rig.repro(&c2, &manifests[3]).status.success());
        assert!(
            matching_entries(&snaps2, &format!(".hold.{id_a}.")).is_empty(),
            "A's hold did not expire once outside keep=3 distinct IDs"
        );
        assert!(
            matching_entries(&snaps2, &format!(".replacing.{id_a}.")).is_empty(),
            "A's backup did not expire once outside keep=3 distinct IDs"
        );

        // 3) Non-current A double-failure (no .hold created, only .replacing backup):
        //    survives unrelated C publication, then restores A cleanly.
        let c3 = rig.tmp.path().join("c3");
        let snaps3 = c3.join("snapshots");
        assert!(rig.repro(&c3, &manifests[0]).status.success());
        assert!(rig.repro(&c3, &manifests[1]).status.success());
        std::fs::write(snaps3.join(id_a).join("easylist.txt"), b"corrupt-noncur\n").unwrap();
        assert!(
            !rig.run(
                &c3,
                Some(&fail_mv_bin),
                &[("FAIL_TARGET_ID", id_a.as_str())],
                &["reproduce", manifests[0].to_str().unwrap()],
            )
            .status
            .success()
        );
        assert!(matching_entries(&snaps3, &format!(".hold.{id_a}.")).is_empty());
        assert_eq!(matching_entries(&snaps3, &format!(".replacing.{id_a}.")).len(), 1);
        assert!(rig.repro(&c3, &manifests[2]).status.success());
        assert_eq!(
            matching_entries(&snaps3, &format!(".replacing.{id_a}.")).len(),
            1,
            "unrelated C publication discarded non-current A's only backup"
        );
        assert!(
            rig.repro(&c3, &snaps3.join(id_a).join(MANIFEST_NAME))
                .status
                .success()
        );
        rig.assert_verify_agrees("c3-restored-noncur-a", &c3.join("current"), true);
        assert!(matching_entries(&snaps3, &format!(".replacing.{id_a}.")).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn post_discovery_first_publication_does_not_leak_unlocked_snapshot() {
        let rig = ShellRig::new("post-discovery");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3"]);

        // 1) Rust: `cache/current` absent through final discovery -> first publication runs in
        //    `after_discovery` -> reader returns observed absence, NEVER opens published snapshot.
        let c_cur = rig.tmp.path().join("rust-cur");
        std::fs::create_dir_all(&c_cur).unwrap();
        let opened_cur = open_snapshot_with_all_hooks(
            &c_cur.join("current"),
            false,
            || {},
            || {},
            || rig.seed_legacy_cache(&c_cur, &ids, &["s1", "s2", "s3"]),
        )
        .unwrap();
        assert!(opened_cur.manifest.is_none());
        assert!(opened_cur.files.is_empty());

        // 2) Rust: nonexistent cache root absent through final discovery -> first publication runs
        //    in `after_discovery` -> reader returns observed absence.
        let c_nonexist = rig.tmp.path().join("rust-nonexist");
        let opened_nonexist = open_snapshot_with_all_hooks(
            &c_nonexist,
            true,
            || {},
            || {},
            || rig.seed_legacy_cache(&c_nonexist, &ids, &["s1", "s2", "s3"]),
        )
        .unwrap();
        assert!(opened_nonexist.manifest.is_none());
        assert!(opened_nonexist.files.is_empty());

        // 3) Rust: existing empty cache root with `resolve_current: true` -> first publication in
        //    `after_discovery` -> pinned to empty root, does not touch newly created `current`.
        let c_empty = rig.tmp.path().join("rust-empty");
        std::fs::create_dir_all(&c_empty).unwrap();
        let opened_empty = open_snapshot_with_all_hooks(
            &c_empty,
            true,
            || {},
            || {},
            || rig.seed_legacy_cache(&c_empty, &ids, &["s1", "s2", "s3"]),
        )
        .unwrap();
        assert!(opened_empty.manifest.is_none());
        assert!(opened_empty.files.is_empty());

        // 4) Standalone flat directory semantics remain intact.
        let flat = rig.tmp.path().join("standalone-flat");
        std::fs::create_dir_all(&flat).unwrap();
        std::fs::write(flat.join("easylist.txt"), b"||standalone.example^\n").unwrap();
        let mut opened_flat = open_snapshot(&flat, true).unwrap();
        assert!(opened_flat.manifest.is_none());
        assert_eq!(
            opened_flat.take_list_text("easylist.txt", false).unwrap(),
            LoadedList::Text("||standalone.example^\n".to_string())
        );

        // 5) Shell `reproduce` on absent `cache/current/MANIFEST.tsv`: fails immediately on
        //    observed absence without calling `mktemp`/`curl`, and under concurrent first
        //    publication never succeeds without acquiring the shared `snapshots/` lock.
        let sh_absent = rig.tmp.path().join("shell-absent");
        std::fs::create_dir_all(&sh_absent).unwrap();
        std::fs::write(&rig.curl_log, b"").unwrap();
        let spy_bin = rig.tmp.path().join("spy-bin");
        std::fs::create_dir_all(&spy_bin).unwrap();
        let mktemp_hit = rig.tmp.path().join("mktemp-hit");
        ShellRig::write_exec(
            &spy_bin.join("mktemp"),
            "#!/bin/sh\n: > \"$MKTEMP_HIT\"\nexec /usr/bin/mktemp \"$@\"\n",
        );
        let abs_out = rig.run(
            &sh_absent,
            Some(&spy_bin),
            &[("MKTEMP_HIT", mktemp_hit.to_str().unwrap())],
            &[
                "reproduce",
                sh_absent.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(!abs_out.status.success());
        assert!(
            !mktemp_hit.exists(),
            "reproduce entered validate_manifest on an absent unresolved path"
        );
        assert!(std::fs::read_to_string(&rig.curl_log).unwrap().is_empty());

        // Concurrent first publication vs `reproduce "$race/current/MANIFEST.tsv"`:
        // either fails with observed absence or succeeds WITH shared lock acquisition recorded.
        let flock_bin = rig.install_flock_probe("post-disc-flock");
        for round in 0..4 {
            let race = rig.tmp.path().join(format!("sh-race-{round}"));
            std::fs::create_dir_all(&race).unwrap();
            let state = rig.tmp.path().join(format!("sh-race-state-{round}"));
            let t_pub = rig.spawn_shell(
                &race,
                &rig.bin,
                None,
                &[],
                &["reproduce", manifests[0].to_str().unwrap()],
            );
            let t_rep = rig.spawn_shell(
                &race,
                &flock_bin,
                None,
                &[("FLOCK_STATE", state.to_str().unwrap())],
                &[
                    "reproduce",
                    race.join("current").join(MANIFEST_NAME).to_str().unwrap(),
                ],
            );
            assert!(t_pub.join().unwrap().status.success());
            let rep_out = t_rep.join().unwrap();
            if rep_out.status.success() {
                let events: Vec<String> = std::fs::read_to_string(&state)
                    .unwrap_or_default()
                    .lines()
                    .map(String::from)
                    .collect();
                assert!(
                    events.len() >= 2,
                    "[round {round}] reproduce succeeded without shared lock: {events:?}"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cache_root_named_snapshots_shares_lock_across_all_spellings() {
        let rig = ShellRig::new("root-named-snapshots");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let flock_bin = rig.install_flock_probe("flock-bin");

        // Cache root ITSELF named `snapshots` (`.../outer/snapshots`), plus a cache nested inside
        // a parent named `snapshots` (`.../snapshots/nested`).
        let root = rig.tmp.path().join("outer").join("snapshots");
        rig.seed_legacy_cache(&root, &ids, &["s1", "s2", "s3"]);
        let container = root.join("snapshots");
        let cur = root.join("current");
        let leaf = container.join(&ids[0]);
        let canon_lock = std::fs::canonicalize(&container).unwrap();

        assert_eq!(
            find_snapshots_lock_dir_in(&root, rig.tmp.path()),
            Some(canon_lock.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(Path::new("snapshots"), root.parent().unwrap()),
            Some(canon_lock.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(Path::new("."), &root),
            Some(canon_lock.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(&container, rig.tmp.path()),
            Some(canon_lock.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(Path::new("."), &container),
            Some(canon_lock.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(&cur, rig.tmp.path()),
            Some(canon_lock.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(Path::new("current"), &root),
            Some(canon_lock.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(&leaf, rig.tmp.path()),
            Some(canon_lock.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(Path::new("."), &leaf),
            Some(canon_lock.clone())
        );

        let nested = rig
            .tmp
            .path()
            .join("nested-parent")
            .join("snapshots")
            .join("nested");
        rig.seed_legacy_cache(&nested, &ids, &["s1", "s2", "s3"]);
        assert_eq!(
            find_snapshots_lock_dir_in(&nested, rig.tmp.path()),
            Some(std::fs::canonicalize(nested.join("snapshots")).unwrap())
        );

        // Real flock contention witness between Rust and shell publisher for all 4 spellings
        // (root, snapshots container, current, and snapshot leaf) on a root named `snapshots`.
        for (label, mode) in [("root", 0u8), ("container", 1), ("current", 2), ("leaf", 3)] {
            let cache_root = rig.tmp.path().join(format!("contend-{label}")).join("snapshots");
            rig.seed_legacy_cache(&cache_root, &ids, &["s1", "s2", "s3"]);
            let s1_dir = cache_root.join("snapshots").join(&ids[0]);
            let marker = rig.tmp.path().join(format!("m-{label}"));
            let state = rig.tmp.path().join(format!("s-{label}"));

            let run_pub_and_assert_contended = || {
                let t = rig.spawn_shell(
                    &cache_root,
                    &flock_bin,
                    None,
                    &[
                        ("FLOCK_MARKER", marker.to_str().unwrap()),
                        ("FLOCK_STATE", state.to_str().unwrap()),
                    ],
                    &["reproduce", manifests[3].to_str().unwrap()],
                );
                ShellRig::wait_for_path(&marker, label);
                assert_eq!(
                    std::fs::read_to_string(&state).unwrap().trim(),
                    "contended",
                    "[{label}] shell publisher did not contend on the same lock as Rust"
                );
                assert!(s1_dir.exists(), "[{label}] publisher pruned s1 under Rust lock");
                t
            };

            let pub_thread = match mode {
                0 => {
                    let mut handle = None;
                    let mut opened = open_snapshot_with_hook(&cache_root, true, || {
                        handle = Some(run_pub_and_assert_contended());
                    })
                    .unwrap();
                    let t = handle.unwrap();
                    let out = t.join().unwrap();
                    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
                    ShellRig::verify_all_opened_lists(&mut opened, &ids[0]);
                    assert!(!s1_dir.exists(), "[{label}] s1 not pruned after unlock");
                    continue;
                }
                1 => {
                    let lock = acquire_shared_cache_lock(&cache_root.join("snapshots"))
                        .unwrap()
                        .expect("container lock must be Some");
                    let t = run_pub_and_assert_contended();
                    drop(lock);
                    t
                }
                2 => {
                    let mut handle = None;
                    let mut opened = open_snapshot_with_hook(&cache_root.join("current"), false, || {
                        handle = Some(run_pub_and_assert_contended());
                    })
                    .unwrap();
                    let t = handle.unwrap();
                    let out = t.join().unwrap();
                    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
                    ShellRig::verify_all_opened_lists(&mut opened, &ids[0]);
                    assert!(!s1_dir.exists(), "[{label}] s1 not pruned after unlock");
                    continue;
                }
                _ => {
                    let mut handle = None;
                    let mut opened = open_snapshot_with_hook(&s1_dir, false, || {
                        handle = Some(run_pub_and_assert_contended());
                    })
                    .unwrap();
                    let t = handle.unwrap();
                    let out = t.join().unwrap();
                    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
                    ShellRig::verify_all_opened_lists(&mut opened, &ids[0]);
                    assert!(!s1_dir.exists(), "[{label}] s1 not pruned after unlock");
                    continue;
                }
            };
            let out = pub_thread.join().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            assert!(!s1_dir.exists(), "[{label}] s1 not pruned after unlock");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verification_requires_a_successful_manifest_id_hash() {
        let rig = ShellRig::new("manifest-id-hash");
        let snap = rig.tmp.path().join("standalone");
        let rows = write_fixture_files(&snap, "v1");
        let (_, manifest) = build_manifest(&rows, None, true, true);
        std::fs::write(snap.join(MANIFEST_NAME), manifest).unwrap();
        for hash_command in [
            "#!/bin/sh\n/usr/bin/sha256sum\nexit 1\n",
            "#!/bin/sh\nprintf '%s\\n' invalid\n",
        ] {
            ShellRig::write_exec(&rig.bin.join("sha256sum"), hash_command);
            let out = rig.run(&snap, Some(&rig.bin), &[], &["verify", snap.to_str().unwrap()]);
            assert!(!out.status.success());
            assert!(String::from_utf8_lossy(&out.stderr).contains("could not compute snapshot id"));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn standalone_shell_verify_handles_atomic_file_replacement_consistently() {
        let rig = ShellRig::new("atomic-rename");
        let snap = rig.tmp.path().join("standalone");
        let rows = write_fixture_files(&snap, "v1");
        let (_id, valid_manifest) = build_manifest(&rows, None, true, true);
        std::fs::write(snap.join(MANIFEST_NAME), &valid_manifest).unwrap();

        // 1) Atomic replacement of MANIFEST.tsv after single capture must not mix with NUL/UTF-8
        //    validation or row parsing.
        let bad_manifest = rig.tmp.path().join("bad-replacement.tsv");
        std::fs::write(&bad_manifest, b"# bad \x00 \xff\xfe\n").unwrap();
        let tr_bin = rig.tmp.path().join("tr-bin");
        std::fs::create_dir_all(&tr_bin).unwrap();
        let tr_flag = rig.tmp.path().join("tr-swapped");
        ShellRig::write_exec(
            &tr_bin.join("tr"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ ! -f \"$SWAP_FLAG\" ]; then\n",
                "  : > \"$SWAP_FLAG\"\n",
                "  /usr/bin/mv -f \"$SWAP_SRC\" \"$SWAP_DST\"\n",
                "fi\n",
                "exec /usr/bin/tr \"$@\"\n",
            ),
        );
        let out_m = rig.run(
            &snap,
            Some(&tr_bin),
            &[
                ("SWAP_FLAG", tr_flag.to_str().unwrap()),
                ("SWAP_SRC", bad_manifest.to_str().unwrap()),
                ("SWAP_DST", snap.join(MANIFEST_NAME).to_str().unwrap()),
            ],
            &["verify", snap.to_str().unwrap()],
        );
        assert!(
            out_m.status.success(),
            "atomic MANIFEST.tsv replacement broke single-capture verify: {}",
            String::from_utf8_lossy(&out_m.stderr)
        );
        assert!(tr_flag.exists(), "tr swap hook did not fire");
        assert!(
            !rig.run(&snap, None, &[], &["verify", snap.to_str().unwrap()])
                .status
                .success(),
            "replaced corrupt manifest was unexpectedly accepted on subsequent verify"
        );

        // 2) Atomic replacement of a list file during sha256sum MUST NOT produce a false pass when
        //    manifest states (bytes = file_B.len(), sha = sha(file_A)) — matching neither file.
        let file_a = fixture_lists("v1")[1].1.clone();
        let file_b = b"||completely-different-longer-replacement-list.example^\n".to_vec();
        assert_ne!(file_a.len(), file_b.len());
        let mut tampered_rows = rows.clone();
        tampered_rows[1] = row_for(
            "easylist.txt",
            file_b.len(),
            &common::sha256_hex(&file_a),
            "https://fixture.test/v1/easylist.txt",
            "version 1",
        );
        std::fs::write(
            snap.join(MANIFEST_NAME),
            build_manifest(&tampered_rows, None, true, true).1,
        )
        .unwrap();
        std::fs::write(snap.join("easylist.txt"), &file_a).unwrap();

        let sha_bin = rig.tmp.path().join("sha-swap-bin");
        std::fs::create_dir_all(&sha_bin).unwrap();
        ShellRig::write_exec(
            &sha_bin.join("sha256sum"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "n=0; [ -f \"$SHA_CNT\" ] && n=$(cat \"$SHA_CNT\"); n=$((n + 1)); printf '%s' \"$n\" > \"$SHA_CNT\"\n",
                "if [ \"$n\" -eq 3 ] && [ -f \"$SWAP_SRC\" ]; then\n",
                "  /usr/bin/mv -f \"$SWAP_SRC\" \"$SWAP_DST\"\n",
                "  : > \"$SWAP_FLAG\"\n",
                "fi\n",
                "exec /usr/bin/sha256sum \"$@\"\n",
            ),
        );
        let b_src1 = rig.tmp.path().join("file-b-1");
        std::fs::write(&b_src1, &file_b).unwrap();
        let sha_cnt1 = rig.tmp.path().join("sha-cnt-1");
        let sha_flag1 = rig.tmp.path().join("sha-flag-1");
        let out_false_pass = rig.run(
            &snap,
            Some(&sha_bin),
            &[
                ("SHA_CNT", sha_cnt1.to_str().unwrap()),
                ("SWAP_SRC", b_src1.to_str().unwrap()),
                ("SWAP_DST", snap.join("easylist.txt").to_str().unwrap()),
                ("SWAP_FLAG", sha_flag1.to_str().unwrap()),
            ],
            &["verify", snap.to_str().unwrap()],
        );
        assert!(sha_flag1.exists(), "easylist sha256sum swap hook did not fire");
        assert!(
            !out_false_pass.status.success(),
            "atomic list rename produced a false pass by mixing digest of file_A with size of file_B"
        );

        // 3) Valid manifest matching file_A: atomic replacement to file_B during sha256sum still
        //    yields a consistent pass on the pinned single stream of file_A.
        std::fs::write(snap.join(MANIFEST_NAME), &valid_manifest).unwrap();
        std::fs::write(snap.join("easylist.txt"), &file_a).unwrap();
        let b_src2 = rig.tmp.path().join("file-b-2");
        std::fs::write(&b_src2, &file_b).unwrap();
        let sha_cnt2 = rig.tmp.path().join("sha-cnt-2");
        let sha_flag2 = rig.tmp.path().join("sha-flag-2");
        let out_consistent = rig.run(
            &snap,
            Some(&sha_bin),
            &[
                ("SHA_CNT", sha_cnt2.to_str().unwrap()),
                ("SWAP_SRC", b_src2.to_str().unwrap()),
                ("SWAP_DST", snap.join("easylist.txt").to_str().unwrap()),
                ("SWAP_FLAG", sha_flag2.to_str().unwrap()),
            ],
            &["verify", snap.to_str().unwrap()],
        );
        assert!(sha_flag2.exists(), "consistent swap hook did not fire");
        assert!(
            out_consistent.status.success(),
            "single-stream verify failed inconsistently across atomic rename: {}",
            String::from_utf8_lossy(&out_consistent.stderr)
        );
        assert_eq!(std::fs::read(snap.join("easylist.txt")).unwrap(), file_b);

        // 4) Failure propagation: failing `wc` or `sha256sum` during list streaming fails verify.
        std::fs::write(snap.join("easylist.txt"), &file_a).unwrap();
        let fail_wc_bin = rig.tmp.path().join("fail-wc-bin");
        std::fs::create_dir_all(&fail_wc_bin).unwrap();
        let wc_cnt = rig.tmp.path().join("wc-cnt");
        ShellRig::write_exec(
            &fail_wc_bin.join("wc"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "n=0; [ -f \"$WC_CNT\" ] && n=$(cat \"$WC_CNT\"); n=$((n + 1)); printf '%s' \"$n\" > \"$WC_CNT\"\n",
                "if [ \"$n\" -ge 3 ]; then exit 1; fi\n",
                "exec /usr/bin/wc \"$@\"\n",
            ),
        );
        assert!(
            !rig.run(
                &snap,
                Some(&fail_wc_bin),
                &[("WC_CNT", wc_cnt.to_str().unwrap())],
                &["verify", snap.to_str().unwrap()],
            )
            .status
            .success(),
            "verify ignored wc failure inside stream_sha_and_bytes"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recovery_atomic_replacement_stays_bound_to_requested_id_and_bytes() {
        let rig = ShellRig::new("recovery-atomic-bind");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2"]);
        let (id_a, id_b) = (&ids[0], &ids[1]);
        assert_ne!(id_a, id_b);

        // Include a >1 MiB comment in A's manifest to prove byte-exact preservation without
        // comment reconstruction or shell-variable accumulation.
        let orig_a = std::fs::read_to_string(&manifests[0]).unwrap();
        let big_manifest_a = format!("{orig_a}# keep-exact-comment {}\n", "c".repeat(1 << 20));
        let big_path_a = rig.tmp.path().join("big-a.tsv");
        std::fs::write(&big_path_a, &big_manifest_a).unwrap();

        let cache = rig.tmp.path().join("cache");
        let snap_a = cache.join("snapshots").join(id_a);
        let snap_b = cache.join("snapshots").join(id_b);
        let cur = cache.join("current");
        let cur_m = cur.join(MANIFEST_NAME);

        // 1) Direct reproduce preserves large-comment manifest byte-for-byte.
        let direct = rig.repro(&cache, &big_path_a);
        assert!(
            direct.status.success(),
            "{}",
            String::from_utf8_lossy(&direct.stderr)
        );
        assert_eq!(
            std::fs::read(snap_a.join(MANIFEST_NAME)).unwrap(),
            big_manifest_a.as_bytes()
        );
        rig.assert_verify_agrees("direct-large-comment", &cur, true);

        // 2) Atomic replacement of `.replacing.<A>.*/old/MANIFEST.tsv` from A -> B right after
        //    capture during recovery must still publish A with A's exact bytes (never B).
        std::fs::write(snap_a.join("adguard-dns.txt"), b"corrupt-a\n").unwrap();
        let rep_dir = cache.join("snapshots").join(format!(".replacing.{id_a}.race"));
        std::fs::create_dir_all(&rep_dir).unwrap();
        std::fs::rename(&snap_a, rep_dir.join("old")).unwrap();
        assert!(!cur.exists());

        let tr_bin = rig.tmp.path().join("tr-swap-b");
        std::fs::create_dir_all(&tr_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), tr_bin.join("curl")).unwrap();
        let shared_seen = rig.tmp.path().join("shared-lock-seen");
        let swap_flag = rig.tmp.path().join("tr-swapped-b");
        let b_copy = rig.tmp.path().join("b-swap-src.tsv");
        std::fs::copy(&manifests[1], &b_copy).unwrap();
        ShellRig::write_exec(
            &tr_bin.join("flock"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do case \"$a\" in -s) : > \"$SHARED_SEEN\" ;; esac; done\n",
                "exec /usr/bin/flock \"$@\"\n",
            ),
        );
        ShellRig::write_exec(
            &tr_bin.join("tr"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ -f \"$SHARED_SEEN\" ] && [ ! -f \"$SWAP_FLAG\" ]; then\n",
                "  : > \"$SWAP_FLAG\"\n",
                "  /usr/bin/mv -f \"$SWAP_SRC\" \"$SWAP_DST\"\n",
                "fi\n",
                "exec /usr/bin/tr \"$@\"\n",
            ),
        );
        let rec_out = rig.run(
            &cache,
            Some(&tr_bin),
            &[
                ("SHARED_SEEN", shared_seen.to_str().unwrap()),
                ("SWAP_FLAG", swap_flag.to_str().unwrap()),
                ("SWAP_SRC", b_copy.to_str().unwrap()),
                (
                    "SWAP_DST",
                    rep_dir.join("old").join(MANIFEST_NAME).to_str().unwrap(),
                ),
            ],
            &["reproduce", cur_m.to_str().unwrap()],
        );
        assert!(
            swap_flag.exists(),
            "recovery atomic-replacement hook did not fire"
        );
        assert!(
            rec_out.status.success(),
            "recovery reproduce failed: {}",
            String::from_utf8_lossy(&rec_out.stderr)
        );
        assert_eq!(verify_snapshot_checked(&cur), Ok(Some(id_a.clone())));
        assert!(!snap_b.exists(), "recovery for A published unrelated snapshot B");
        assert_eq!(
            std::fs::read(snap_a.join(MANIFEST_NAME)).unwrap(),
            big_manifest_a.as_bytes()
        );
        for (name, expected_bytes) in fixture_lists("s1") {
            assert_eq!(std::fs::read(snap_a.join(name)).unwrap(), expected_bytes);
        }

        // 3) Atomic replacement during `snapshots/<A>/MANIFEST.tsv` recovery while B is current
        //    also stays bound to A's captured bytes and restores A.
        assert!(rig.repro(&cache, &manifests[1]).status.success());
        assert_eq!(verify_snapshot_checked(&cur), Ok(Some(id_b.clone())));
        std::fs::write(snap_a.join("adguard-dns.txt"), b"corrupt-a-noncur\n").unwrap();
        let rep_nc = cache.join("snapshots").join(format!(".replacing.{id_a}.noncur"));
        std::fs::create_dir_all(&rep_nc).unwrap();
        std::fs::rename(&snap_a, rep_nc.join("old")).unwrap();
        std::fs::remove_file(&shared_seen).unwrap();
        std::fs::remove_file(&swap_flag).unwrap();
        std::fs::copy(&manifests[1], &b_copy).unwrap();
        let nc_out = rig.run(
            &cache,
            Some(&tr_bin),
            &[
                ("SHARED_SEEN", shared_seen.to_str().unwrap()),
                ("SWAP_FLAG", swap_flag.to_str().unwrap()),
                ("SWAP_SRC", b_copy.to_str().unwrap()),
                (
                    "SWAP_DST",
                    rep_nc.join("old").join(MANIFEST_NAME).to_str().unwrap(),
                ),
            ],
            &["reproduce", snap_a.join(MANIFEST_NAME).to_str().unwrap()],
        );
        assert!(swap_flag.exists(), "non-current recovery swap hook did not fire");
        assert!(
            nc_out.status.success(),
            "non-current recovery reproduce failed: {}",
            String::from_utf8_lossy(&nc_out.stderr)
        );
        assert_eq!(verify_snapshot_checked(&cur), Ok(Some(id_a.clone())));
        assert_eq!(
            std::fs::read(snap_a.join(MANIFEST_NAME)).unwrap(),
            big_manifest_a.as_bytes()
        );

        // 4) Atomic replacement with B's manifest BEFORE capture must fail rather than publish B.
        std::fs::remove_dir_all(&snap_b).unwrap();
        std::fs::write(snap_a.join("adguard-dns.txt"), b"corrupt-a2\n").unwrap();
        let rep_pre = cache.join("snapshots").join(format!(".replacing.{id_a}.pre"));
        std::fs::create_dir_all(&rep_pre).unwrap();
        std::fs::rename(&snap_a, rep_pre.join("old")).unwrap();
        std::fs::copy(&manifests[1], rep_pre.join("old").join(MANIFEST_NAME)).unwrap();
        assert!(!cur.exists());
        assert!(
            !rig.repro(&cache, &cur_m).status.success(),
            "recovery for A accepted B's manifest"
        );
        assert!(!snap_b.exists(), "failed recovery for A published B");
        assert!(!cur.exists(), "failed recovery exposed damaged backup as current");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn empty_root_named_snapshots_reacquires_inner_lock_on_first_publication() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("empty-root-snapshots");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let flock_bin = rig.install_flock_probe("flock-bin");

        // 1) Rust: empty cache root named `snapshots` initially locks the outer root itself.
        //    First publication creates & locks `root/snapshots/`. Reader MUST detect the mismatch,
        //    drop the outer lock, acquire `root/snapshots/`, re-resolve under it, and visibly
        //    contend against a subsequent pruning publisher on `root/snapshots/`.
        let root = rig.tmp.path().join("outer").join("snapshots");
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(
            find_snapshots_lock_dir(&root),
            Some(std::fs::canonicalize(&root).unwrap()),
            "precondition: empty root named snapshots initially resolves to outer root"
        );
        let s1_dir = root.join("snapshots").join(&ids[0]);
        let pub_marker = rig.tmp.path().join("inner-pub-marker");
        let pub_state = rig.tmp.path().join("inner-pub-state");
        let mut pub_thread = None;
        let mut switched_lock = false;

        let mut opened = open_snapshot_with_hooks(
            &root,
            true,
            || {
                assert!(!root.join("snapshots").exists());
                rig.seed_legacy_cache(&root, &ids, &["s1", "s2", "s3"]);
            },
            || {
                switched_lock = true;
                let t = rig.spawn_shell(
                    &root,
                    &flock_bin,
                    None,
                    &[
                        ("FLOCK_MARKER", pub_marker.to_str().unwrap()),
                        ("FLOCK_STATE", pub_state.to_str().unwrap()),
                    ],
                    &["reproduce", manifests[3].to_str().unwrap()],
                );
                ShellRig::wait_for_path(&pub_marker, "publisher contending on inner snapshots/");
                assert_eq!(
                    std::fs::read_to_string(&pub_state).unwrap().trim(),
                    "contended",
                    "reader kept wrong outer snapshots lock instead of inner snapshots/"
                );
                assert!(s1_dir.exists(), "publisher pruned s1 under inner lock");
                pub_thread = Some(t);
            },
        )
        .unwrap();

        assert!(
            switched_lock,
            "reader never switched from outer root to inner snapshots/"
        );
        let pub_out = pub_thread.unwrap().join().unwrap();
        assert!(
            pub_out.status.success(),
            "{}",
            String::from_utf8_lossy(&pub_out.stderr)
        );
        assert!(!s1_dir.exists(), "publisher did not prune s1 after unlock");
        ShellRig::verify_all_opened_lists(&mut opened, &ids[0]);

        // 2) Rust: observed absence is preserved when empty root named `snapshots` remains empty
        //    through final discovery and first publication occurs in `after_discovery`.
        let absent_root = rig.tmp.path().join("absent-outer").join("snapshots");
        std::fs::create_dir_all(&absent_root).unwrap();
        let opened_absent = open_snapshot_with_all_hooks(
            &absent_root,
            true,
            || {},
            || panic!("should not re-lock when cache remained empty through discovery"),
            || rig.seed_legacy_cache(&absent_root, &ids, &["s1", "s2", "s3"]),
        )
        .unwrap();
        assert!(opened_absent.manifest.is_none());
        assert!(opened_absent.files.is_empty());

        // 3) Shell `verify`: when initial lock hits an outer `snapshots` directory (symlink inside
        //    `decoy/snapshots/alias -> real_cache/current` while `real_cache` starts empty),
        //    once `real_cache` is populated before resolution `verify` must switch locks to
        //    `real_cache/snapshots` and contend against a pruning publisher on `real_cache`.
        let decoy_snaps = rig.tmp.path().join("decoy").join("snapshots");
        std::fs::create_dir_all(&decoy_snaps).unwrap();
        let real_cache = rig.tmp.path().join("real-cache");
        std::fs::create_dir_all(&real_cache).unwrap();
        let alias = decoy_snaps.join("alias");
        symlink(real_cache.join("current"), &alias).unwrap();

        let seed_src = rig.tmp.path().join("seed-shell-inner");
        rig.seed_legacy_cache(&seed_src, &ids, &["s1", "s2", "s3"]);
        let sh_bin = rig.tmp.path().join("sh-switch-bin");
        std::fs::create_dir_all(&sh_bin).unwrap();
        let sha_pause = rig.tmp.path().join("sh-switch-pause");
        let sha_go = rig.tmp.path().join("sh-switch-go");
        let sh_flock_cnt = rig.tmp.path().join("sh-flock-cnt");
        ShellRig::write_exec(
            &sh_bin.join("flock"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "n=0; [ -f \"$FLOCK_CNT\" ] && n=$(cat \"$FLOCK_CNT\"); n=$((n + 1)); printf '%s' \"$n\" > \"$FLOCK_CNT\"\n",
                "if [ \"$n\" -eq 1 ] && [ ! -e \"$REAL_CACHE/snapshots\" ]; then\n",
                "  cp -a \"$SEED_SRC/snapshots\" \"$REAL_CACHE/snapshots\"\n",
                "  cp -a \"$SEED_SRC/current\" \"$REAL_CACHE/current\"\n",
                "fi\n",
                "exec /usr/bin/flock \"$@\"\n",
            ),
        );
        ShellRig::write_exec(
            &sh_bin.join("sha256sum"),
            "#!/bin/sh\nset -eu\nif [ ! -f \"$SHA_PAUSE\" ]; then : > \"$SHA_PAUSE\"; i=0; while [ ! -f \"$SHA_GO\" ]; do i=$((i + 1)); [ \"$i\" -lt 500 ] || break; sleep 0.01; done; fi\nexec /usr/bin/sha256sum \"$@\"\n",
        );

        let ver_thread = rig.spawn_shell(
            &real_cache,
            &sh_bin,
            None,
            &[
                ("FLOCK_CNT", sh_flock_cnt.to_str().unwrap()),
                ("REAL_CACHE", real_cache.to_str().unwrap()),
                ("SEED_SRC", seed_src.to_str().unwrap()),
                ("SHA_PAUSE", sha_pause.to_str().unwrap()),
                ("SHA_GO", sha_go.to_str().unwrap()),
            ],
            &["verify", alias.to_str().unwrap()],
        );
        ShellRig::wait_for_path(&sha_pause, "shell verify entering sha256sum after lock switch");
        assert_eq!(
            std::fs::read_to_string(&sh_flock_cnt).unwrap().trim(),
            "2",
            "shell verify did not switch from decoy outer snapshots to real_cache/snapshots"
        );

        let sh_pub_marker = rig.tmp.path().join("sh-inner-pub-marker");
        let sh_pub_state = rig.tmp.path().join("sh-inner-pub-state");
        let sh_pub_thread = rig.spawn_shell(
            &real_cache,
            &flock_bin,
            None,
            &[
                ("FLOCK_MARKER", sh_pub_marker.to_str().unwrap()),
                ("FLOCK_STATE", sh_pub_state.to_str().unwrap()),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        ShellRig::wait_for_path(
            &sh_pub_marker,
            "shell publisher contending after verify lock switch",
        );
        assert_eq!(
            std::fs::read_to_string(&sh_pub_state).unwrap().trim(),
            "contended",
            "shell verify held wrong outer lock instead of real_cache/snapshots"
        );
        assert!(real_cache.join("snapshots").join(&ids[0]).exists());

        std::fs::write(&sha_go, b"go").unwrap();
        let vo = ver_thread.join().unwrap();
        let po = sh_pub_thread.join().unwrap();
        assert!(vo.status.success(), "{}", String::from_utf8_lossy(&vo.stderr));
        assert!(po.status.success(), "{}", String::from_utf8_lossy(&po.stderr));
        assert!(!real_cache.join("snapshots").join(&ids[0]).exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn promoted_full_backup_preserves_identity_immutable_manifest_and_blocks_tamper() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("promoted-backup-bind");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2"]);
        let (id_a, id_b) = (&ids[0], &ids[1]);

        let orig_a = std::fs::read_to_string(&manifests[0]).unwrap();
        let marked_a = format!("{orig_a}# promoted-exact-A\n");
        let marked_path_a = rig.tmp.path().join("marked-a.tsv");
        std::fs::write(&marked_path_a, &marked_a).unwrap();

        // 1) Valid full `.replacing.<A>.intact/old` backup promoted before `reproduce`:
        //    even if `current` is flipped to B AND `snapshots/A/MANIFEST.tsv` is overwritten with
        //    B right after promotion completes, `reproduce` carries A's immutable validated
        //    manifest bytes and requested ID A through download, staging, and publication.
        let cache = rig.tmp.path().join("cache-promo");
        let snap_a = cache.join("snapshots").join(id_a);
        let snap_b = cache.join("snapshots").join(id_b);
        let cur = cache.join("current");
        let cur_m = cur.join(MANIFEST_NAME);
        assert!(rig.repro(&cache, &marked_path_a).status.success());
        assert!(rig.repro(&cache, &manifests[1]).status.success());
        std::fs::remove_file(&cur).unwrap();
        symlink(format!("snapshots/{id_a}"), &cur).unwrap();
        let rep_intact = cache.join("snapshots").join(format!(".replacing.{id_a}.intact"));
        std::fs::create_dir_all(&rep_intact).unwrap();
        std::fs::rename(&snap_a, rep_intact.join("old")).unwrap();
        assert!(!cur.exists());

        let tamper_bin = rig.tmp.path().join("tamper-post-promo");
        std::fs::create_dir_all(&tamper_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), tamper_bin.join("curl")).unwrap();
        let tamper_flag = rig.tmp.path().join("tamper-post-promo.flag");
        ShellRig::write_exec(
            &tamper_bin.join("mv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "/usr/bin/mv \"$@\"\n",
                "for last in \"$@\"; do :; done\n",
                "if [ ! -f \"$TAMPER_FLAG\" ]; then\n",
                "  case \"$last\" in\n",
                "    */snapshots/\"$TARGET_A\"|./\"$TARGET_A\")\n",
                "      : > \"$TAMPER_FLAG\"\n",
                "      ln -sfn \"snapshots/$TARGET_B\" \"$TAMPER_CACHE/.cur.tamper\"\n",
                "      /usr/bin/mv -T \"$TAMPER_CACHE/.cur.tamper\" \"$TAMPER_CACHE/current\"\n",
                "      cp \"$MANIFEST_B\" \"$last/MANIFEST.tsv\"\n",
                "      ;;\n",
                "  esac\n",
                "fi\n",
            ),
        );
        let out = rig.run(
            &cache,
            Some(&tamper_bin),
            &[
                ("TAMPER_FLAG", tamper_flag.to_str().unwrap()),
                ("TARGET_A", id_a.as_str()),
                ("TARGET_B", id_b.as_str()),
                ("TAMPER_CACHE", cache.to_str().unwrap()),
                ("MANIFEST_B", manifests[1].to_str().unwrap()),
            ],
            &["reproduce", cur_m.to_str().unwrap()],
        );
        assert!(tamper_flag.exists(), "post-promotion tamper hook did not fire");
        assert!(
            out.status.success(),
            "promoted reproduce failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(&format!("snapshot {id_a} is current:")),
            "reproduce announced unexpected ID: {stdout}"
        );
        assert_eq!(verify_snapshot_checked(&cur), Ok(Some(id_a.clone())));
        assert_eq!(
            std::fs::read(snap_a.join(MANIFEST_NAME)).unwrap(),
            marked_a.as_bytes()
        );

        // 2) Mutating a `.hold.<A>.*` backup BEFORE its list file is copied into private staging
        //    must block promotion so a tree that no longer matches is never promoted.
        let c2 = rig.tmp.path().join("cache-hold-mut");
        let s2_a = c2.join("snapshots").join(id_a);
        let c2_cur = c2.join("current");
        assert!(rig.repro(&c2, &marked_path_a).status.success());
        let hold_mid = c2.join("snapshots").join(format!(".hold.{id_a}.mid"));
        std::fs::rename(&s2_a, &hold_mid).unwrap();
        assert!(!c2_cur.exists());

        let cat_bin = rig.tmp.path().join("cat-corrupt-bin");
        std::fs::create_dir_all(&cat_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), cat_bin.join("curl")).unwrap();
        let cat_flag = rig.tmp.path().join("cat-corrupt.flag");
        ShellRig::write_exec(
            &cat_bin.join("cat"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "/usr/bin/cat \"$@\"\n",
                "if [ ! -f \"$CAT_FLAG\" ] && [ -f \"$MUTATE_TARGET\" ]; then\n",
                "  : > \"$CAT_FLAG\"\n",
                "  printf 'corrupted-mid-copy\\n' > \"$MUTATE_TARGET\"\n",
                "fi\n",
            ),
        );
        let drifted = rig.tmp.path().join("drifted-hold");
        let _ = write_fixture_files(&drifted.join("s1"), "s1");
        std::fs::write(drifted.join("s1/easylist.txt"), b"||drifted^\n").unwrap();
        let mid_out = rig.run(
            &c2,
            Some(&cat_bin),
            &[
                ("CAT_FLAG", cat_flag.to_str().unwrap()),
                ("MUTATE_TARGET", hold_mid.join("easylist.txt").to_str().unwrap()),
                ("STUB_CURL_SRC", drifted.to_str().unwrap()),
            ],
            &["reproduce", c2_cur.join(MANIFEST_NAME).to_str().unwrap()],
        );
        assert!(cat_flag.exists(), "mid-copy corruption hook did not fire");
        assert!(!mid_out.status.success());
        assert!(
            !s2_a.exists(),
            "corrupted .hold backup was promoted into snapshots/{id_a}"
        );
        assert!(!c2_cur.exists(), "corrupted .hold backup became live current");

        // 3) Direct `reproduce "$cache/snapshots/<A>/MANIFEST.tsv"` when `snapshots/<A>/MANIFEST.tsv`
        //    was replaced with B's manifest must fail and never publish B.
        let c3 = rig.tmp.path().join("cache-direct-bind");
        assert!(rig.repro(&c3, &manifests[0]).status.success());
        std::fs::copy(&manifests[1], c3.join("snapshots").join(id_a).join(MANIFEST_NAME)).unwrap();
        assert!(
            !rig.repro(&c3, &c3.join("snapshots").join(id_a).join(MANIFEST_NAME))
                .status
                .success(),
            "direct snapshots/<A>/MANIFEST.tsv reproduce accepted B's manifest"
        );
        assert!(!c3.join("snapshots").join(id_b).exists());
        assert!(snap_b.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn multi_step_lock_discovery_converges_and_cleanup_is_invocation_scoped() {
        let rig = ShellRig::new("converge-and-cleanup");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let flock_bin = rig.install_flock_probe("flock-bin");

        // 1) Rust 2-step convergence: previously MISSING root named `snapshots` -> empty root
        //    named `snapshots` appears -> inner `snapshots/` + `current` appear in sequence.
        //    Reader must converge from None -> outer root -> inner `snapshots/` and visibly
        //    contend against a pruning shell publisher on the inner `snapshots/`.
        let root = rig.tmp.path().join("seq-outer").join("snapshots");
        assert!(!root.exists());
        let s1_dir = root.join("snapshots").join(&ids[0]);
        let pub_marker = rig.tmp.path().join("seq-pub-marker");
        let pub_state = rig.tmp.path().join("seq-pub-state");
        let mut pub_thread = None;
        let mut steps_seen = Vec::new();

        let mut opened = open_snapshot_with_step_hook(
            &root,
            true,
            |step, locked| {
                steps_seen.push(step);
                match step {
                    0 => {
                        assert!(locked.is_none());
                        std::fs::create_dir_all(&root).unwrap();
                    }
                    1 => {
                        assert_eq!(locked, Some(std::fs::canonicalize(&root).unwrap().as_path()));
                        rig.seed_legacy_cache(&root, &ids, &["s1", "s2", "s3"]);
                    }
                    2 => {
                        assert_eq!(
                            locked,
                            Some(std::fs::canonicalize(root.join("snapshots")).unwrap().as_path())
                        );
                        let t = rig.spawn_shell(
                            &root,
                            &flock_bin,
                            None,
                            &[
                                ("FLOCK_MARKER", pub_marker.to_str().unwrap()),
                                ("FLOCK_STATE", pub_state.to_str().unwrap()),
                            ],
                            &["reproduce", manifests[3].to_str().unwrap()],
                        );
                        ShellRig::wait_for_path(&pub_marker, "publisher after 2-step Rust convergence");
                        assert_eq!(
                            std::fs::read_to_string(&pub_state).unwrap().trim(),
                            "contended",
                            "reader did not converge to inner snapshots/ lock"
                        );
                        assert!(s1_dir.exists(), "publisher pruned s1 during converged lock");
                        pub_thread = Some(t);
                    }
                    _ => panic!("unexpected extra lock discovery step {step}"),
                }
            },
            || {},
        )
        .unwrap();

        assert_eq!(steps_seen, vec![0, 1, 2]);
        let pub_out = pub_thread.unwrap().join().unwrap();
        assert!(
            pub_out.status.success(),
            "{}",
            String::from_utf8_lossy(&pub_out.stderr)
        );
        assert!(!s1_dir.exists());
        ShellRig::verify_all_opened_lists(&mut opened, &ids[0]);

        // 2) Shell `verify` 2-step convergence: missing outer `snapshots` dir -> dangling alias
        //    inside `decoy/snapshots/` appears -> real cache's `snapshots/` + `current` appear.
        let decoy_snaps = rig.tmp.path().join("seq-decoy").join("snapshots");
        let real_cache = rig.tmp.path().join("seq-real");
        std::fs::create_dir_all(&real_cache).unwrap();
        let alias = decoy_snaps.join("alias");
        assert!(!decoy_snaps.exists());

        let seed_src = rig.tmp.path().join("seq-seed");
        rig.seed_legacy_cache(&seed_src, &ids, &["s1", "s2", "s3"]);
        let seq_bin = rig.tmp.path().join("seq-sh-bin");
        std::fs::create_dir_all(&seq_bin).unwrap();
        let dn_cnt = rig.tmp.path().join("seq-dn-cnt");
        let fl_cnt = rig.tmp.path().join("seq-fl-cnt");
        let sha_pause = rig.tmp.path().join("seq-sha-pause");
        let sha_go = rig.tmp.path().join("seq-sha-go");
        ShellRig::write_exec(
            &seq_bin.join("dirname"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "n=0; [ -f \"$DN_CNT\" ] && n=$(cat \"$DN_CNT\"); n=$((n + 1)); printf '%s' \"$n\" > \"$DN_CNT\"\n",
                "if [ \"$n\" -eq 2 ] && [ ! -e \"$DECOY_SNAPS\" ]; then\n",
                "  mkdir -p \"$DECOY_SNAPS\"\n",
                "  ln -s \"$REAL_CACHE/current\" \"$DECOY_SNAPS/alias\"\n",
                "fi\n",
                "exec /usr/bin/dirname \"$@\"\n",
            ),
        );
        ShellRig::write_exec(
            &seq_bin.join("flock"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "n=0; [ -f \"$FL_CNT\" ] && n=$(cat \"$FL_CNT\"); n=$((n + 1)); printf '%s' \"$n\" > \"$FL_CNT\"\n",
                "if [ \"$n\" -eq 1 ] && [ ! -e \"$REAL_CACHE/snapshots\" ]; then\n",
                "  cp -a \"$SEED_SRC/snapshots\" \"$REAL_CACHE/snapshots\"\n",
                "  cp -a \"$SEED_SRC/current\" \"$REAL_CACHE/current\"\n",
                "fi\n",
                "exec /usr/bin/flock \"$@\"\n",
            ),
        );
        ShellRig::write_exec(
            &seq_bin.join("sha256sum"),
            "#!/bin/sh\nset -eu\nif [ ! -f \"$SHA_PAUSE\" ]; then : > \"$SHA_PAUSE\"; i=0; while [ ! -f \"$SHA_GO\" ]; do i=$((i + 1)); [ \"$i\" -lt 500 ] || break; sleep 0.01; done; fi\nexec /usr/bin/sha256sum \"$@\"\n",
        );

        let ver_thread = rig.spawn_shell(
            &real_cache,
            &seq_bin,
            None,
            &[
                ("DN_CNT", dn_cnt.to_str().unwrap()),
                ("FL_CNT", fl_cnt.to_str().unwrap()),
                ("DECOY_SNAPS", decoy_snaps.to_str().unwrap()),
                ("REAL_CACHE", real_cache.to_str().unwrap()),
                ("SEED_SRC", seed_src.to_str().unwrap()),
                ("SHA_PAUSE", sha_pause.to_str().unwrap()),
                ("SHA_GO", sha_go.to_str().unwrap()),
            ],
            &["verify", alias.to_str().unwrap()],
        );
        ShellRig::wait_for_path(&sha_pause, "shell verify 2-step convergence");
        assert_eq!(std::fs::read_to_string(&fl_cnt).unwrap().trim(), "2");

        let sh_m = rig.tmp.path().join("seq-sh-pub-m");
        let sh_s = rig.tmp.path().join("seq-sh-pub-s");
        let sh_pub = rig.spawn_shell(
            &real_cache,
            &flock_bin,
            None,
            &[
                ("FLOCK_MARKER", sh_m.to_str().unwrap()),
                ("FLOCK_STATE", sh_s.to_str().unwrap()),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        ShellRig::wait_for_path(&sh_m, "publisher contending after 2-step shell convergence");
        assert_eq!(std::fs::read_to_string(&sh_s).unwrap().trim(), "contended");
        assert!(real_cache.join("snapshots").join(&ids[0]).exists());

        std::fs::write(&sha_go, b"go").unwrap();
        let vo = ver_thread.join().unwrap();
        let po = sh_pub.join().unwrap();
        assert!(vo.status.success(), "{}", String::from_utf8_lossy(&vo.stderr));
        assert!(po.status.success(), "{}", String::from_utf8_lossy(&po.stderr));
        assert!(!real_cache.join("snapshots").join(&ids[0]).exists());

        // 3) Cleanup is strictly limited to invocation-owned paths: inherited environment values
        //    for `staging`, `recovery_staging`, or `captured_manifest` are never deleted on either
        //    failing or succeeding runs.
        let canary_staging = rig.tmp.path().join("canary-staging");
        let canary_recovery = rig.tmp.path().join("canary-recovery");
        let canary_manifest = rig.tmp.path().join("canary-manifest.tsv");
        std::fs::create_dir_all(&canary_staging).unwrap();
        std::fs::create_dir_all(&canary_recovery).unwrap();
        std::fs::write(canary_staging.join("keep.txt"), b"keep-staging\n").unwrap();
        std::fs::write(canary_recovery.join("keep.txt"), b"keep-recovery\n").unwrap();
        std::fs::write(&canary_manifest, b"keep-manifest\n").unwrap();
        let bad_m = rig.tmp.path().join("bad-cleanup.tsv");
        std::fs::write(&bad_m, b"# bad\n").unwrap();
        let clean_cache = rig.tmp.path().join("clean-env-cache");
        let env_canaries = [
            ("staging", canary_staging.to_str().unwrap()),
            ("recovery_staging", canary_recovery.to_str().unwrap()),
            ("captured_manifest", canary_manifest.to_str().unwrap()),
        ];

        assert!(
            !rig.run(
                &clean_cache,
                Some(&rig.bin),
                &env_canaries,
                &["reproduce", bad_m.to_str().unwrap()],
            )
            .status
            .success()
        );
        assert!(
            rig.run(
                &clean_cache,
                Some(&rig.bin),
                &env_canaries,
                &["reproduce", manifests[0].to_str().unwrap()],
            )
            .status
            .success()
        );
        assert!(
            rig.run(
                &clean_cache,
                None,
                &env_canaries,
                &["verify", clean_cache.join("current").to_str().unwrap()],
            )
            .status
            .success()
        );
        assert_eq!(
            std::fs::read(canary_staging.join("keep.txt")).unwrap(),
            b"keep-staging\n"
        );
        assert_eq!(
            std::fs::read(canary_recovery.join("keep.txt")).unwrap(),
            b"keep-recovery\n"
        );
        assert_eq!(std::fs::read(&canary_manifest).unwrap(), b"keep-manifest\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reproduce_dangling_fallback_keeps_requested_id_when_another_writer_switches_current() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("dangling-fallback-id");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2"]);
        let (id_a, id_b) = (&ids[0], &ids[1]);

        let orig_a = std::fs::read_to_string(&manifests[0]).unwrap();
        let marked_a = format!("{orig_a}# keep-A-fallback\n");
        let marked_path_a = rig.tmp.path().join("marked-a.tsv");
        std::fs::write(&marked_path_a, &marked_a).unwrap();

        // 1) Dangling current -> snapshots/A; another writer restores A AND switches current -> B
        //    right before `recover_dangling_current` locks. `reproduce` must keep A as the
        //    required identity throughout fallback, capture A's verified manifest, and publish A.
        let c1 = rig.tmp.path().join("c1");
        let s1_a = c1.join("snapshots").join(id_a);
        let cur1 = c1.join("current");
        assert!(rig.repro(&c1, &marked_path_a).status.success());
        assert!(rig.repro(&c1, &manifests[1]).status.success());
        std::fs::remove_file(&cur1).unwrap();
        symlink(format!("snapshots/{id_a}"), &cur1).unwrap();
        let rep1 = c1.join("snapshots").join(format!(".replacing.{id_a}.intact"));
        std::fs::create_dir_all(&rep1).unwrap();
        std::fs::rename(&s1_a, rep1.join("old")).unwrap();
        assert!(!cur1.exists());

        let race_bin = rig.tmp.path().join("writer-switch-bin");
        std::fs::create_dir_all(&race_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), race_bin.join("curl")).unwrap();
        let hook1 = rig.tmp.path().join("hook1.flag");
        ShellRig::write_exec(
            &race_bin.join("flock"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ ! -f \"$HOOK_FLAG\" ]; then\n",
                "  : > \"$HOOK_FLAG\"\n",
                "  if [ \"${RESTORE_A:-1}\" -eq 1 ]; then\n",
                "    /usr/bin/mv \"$REP_DIR/old\" \"$CACHE/snapshots/$ID_A\"\n",
                "  fi\n",
                "  rm -rf \"$REP_DIR\"\n",
                "  ln -sfn \"snapshots/$ID_B\" \"$CACHE/.cur.other\"\n",
                "  /usr/bin/mv -T \"$CACHE/.cur.other\" \"$CACHE/current\"\n",
                "fi\n",
                "exec /usr/bin/flock \"$@\"\n",
            ),
        );
        let out1 = rig.run(
            &c1,
            Some(&race_bin),
            &[
                ("HOOK_FLAG", hook1.to_str().unwrap()),
                ("RESTORE_A", "1"),
                ("REP_DIR", rep1.to_str().unwrap()),
                ("CACHE", c1.to_str().unwrap()),
                ("ID_A", id_a.as_str()),
                ("ID_B", id_b.as_str()),
            ],
            &["reproduce", cur1.join(MANIFEST_NAME).to_str().unwrap()],
        );
        assert!(hook1.exists(), "writer-switch hook did not fire");
        assert!(
            out1.status.success(),
            "fallback reproduce for A failed: {}",
            String::from_utf8_lossy(&out1.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out1.stdout).contains(&format!("snapshot {id_a} is current:")),
            "reproduce did not publish A: {}",
            String::from_utf8_lossy(&out1.stdout)
        );
        assert_eq!(verify_snapshot_checked(&cur1), Ok(Some(id_a.clone())));
        assert_eq!(
            std::fs::read(s1_a.join(MANIFEST_NAME)).unwrap(),
            marked_a.as_bytes()
        );

        // 2) Same race, except the other writer removes A completely and switches current -> B:
        //    `reproduce` must fail cleanly without touching or announcing B.
        let c2 = rig.tmp.path().join("c2");
        let s2_a = c2.join("snapshots").join(id_a);
        let cur2 = c2.join("current");
        assert!(rig.repro(&c2, &marked_path_a).status.success());
        assert!(rig.repro(&c2, &manifests[1]).status.success());
        std::fs::remove_file(&cur2).unwrap();
        symlink(format!("snapshots/{id_a}"), &cur2).unwrap();
        let rep2 = c2.join("snapshots").join(format!(".replacing.{id_a}.gone"));
        std::fs::create_dir_all(&rep2).unwrap();
        std::fs::rename(&s2_a, rep2.join("old")).unwrap();
        let hook2 = rig.tmp.path().join("hook2.flag");
        std::fs::write(&rig.curl_log, b"").unwrap();
        let out2 = rig.run(
            &c2,
            Some(&race_bin),
            &[
                ("HOOK_FLAG", hook2.to_str().unwrap()),
                ("RESTORE_A", "0"),
                ("REP_DIR", rep2.to_str().unwrap()),
                ("CACHE", c2.to_str().unwrap()),
                ("ID_A", id_a.as_str()),
                ("ID_B", id_b.as_str()),
            ],
            &["reproduce", cur2.join(MANIFEST_NAME).to_str().unwrap()],
        );
        assert!(hook2.exists(), "writer-remove-A hook did not fire");
        assert!(
            !out2.status.success(),
            "reproduce switched from requested A to B when A disappeared"
        );
        assert!(std::fs::read_to_string(&rig.curl_log).unwrap().is_empty());
        assert_eq!(verify_snapshot_checked(&cur2), Ok(Some(id_b.clone())));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_readers_require_a_readable_lock_directory() {
        use std::os::unix::fs::PermissionsExt;

        let rig = ShellRig::new("searchable-managed-cache");
        let (_, manifests) = rig.build_snapshot_fixtures(&["s1"]);
        let cache = rig.tmp.path().join("cache");
        assert!(rig.repro(&cache, &manifests[0]).status.success());
        let snapshots = cache.join("snapshots");
        let current = cache.join("current");
        let manifest = current.join(MANIFEST_NAME);
        let perms = std::fs::metadata(&snapshots).unwrap().permissions();
        std::fs::set_permissions(&snapshots, std::fs::Permissions::from_mode(0o111)).unwrap();
        if std::fs::File::open(&snapshots).is_ok() {
            // A privileged process can open and lock the directory.
            std::fs::set_permissions(&snapshots, perms).unwrap();
            return;
        }
        let readable_manifest = std::fs::read(&manifest);
        let rust = open_snapshot(&current, true);
        let verify = rig.run(&cache, None, &[], &["verify", current.to_str().unwrap()]);
        let reproduce = rig.repro(&rig.tmp.path().join("other"), &manifest);
        std::fs::set_permissions(&snapshots, perms).unwrap();
        assert!(readable_manifest.is_ok());
        assert!(rust.is_err());
        for result in [verify, reproduce] {
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("not a readable directory"));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn renamed_recreated_cache_inode_convergence_and_failing_flock_propagation() {
        let rig = ShellRig::new("inode-converge-flock-err");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let flock_bin = rig.install_flock_probe("flock-bin");

        // 1) Rust: cache directory is renamed away and recreated at the EXACT SAME pathname
        //    (new `snapshots/` inode). Convergence must compare `(dev, ino)` of the held FD,
        //    re-lock the new inode, and visibly contend with a publisher on the new cache.
        let r_cache = rig.tmp.path().join("rust-recreate");
        let r_old = rig.tmp.path().join("rust-recreate.old");
        rig.seed_legacy_cache(&r_cache, &ids, &["s1", "s2", "s3"]);
        let r_marker = rig.tmp.path().join("rust-recreate-m");
        let r_state = rig.tmp.path().join("rust-recreate-s");
        let mut r_pub = None;
        let mut r_steps = Vec::new();
        let mut opened = open_snapshot_with_step_hook(
            &r_cache,
            true,
            |step, locked| {
                r_steps.push(step);
                if step == 0 {
                    std::fs::rename(&r_cache, &r_old).unwrap();
                    rig.seed_legacy_cache(&r_cache, &ids, &["s1", "s2", "s3"]);
                } else if step == 1 {
                    assert_eq!(
                        locked,
                        Some(
                            std::fs::canonicalize(r_cache.join("snapshots"))
                                .unwrap()
                                .as_path()
                        )
                    );
                    let t = rig.spawn_shell(
                        &r_cache,
                        &flock_bin,
                        None,
                        &[
                            ("FLOCK_MARKER", r_marker.to_str().unwrap()),
                            ("FLOCK_STATE", r_state.to_str().unwrap()),
                        ],
                        &["reproduce", manifests[3].to_str().unwrap()],
                    );
                    ShellRig::wait_for_path(&r_marker, "publisher after Rust inode re-lock");
                    assert_eq!(
                        std::fs::read_to_string(&r_state).unwrap().trim(),
                        "contended",
                        "Rust kept old inode lock instead of re-locking recreated snapshots/"
                    );
                    assert!(r_cache.join("snapshots").join(&ids[0]).exists());
                    r_pub = Some(t);
                }
            },
            || {},
        )
        .unwrap();
        assert_eq!(r_steps, vec![0, 1]);
        assert!(r_pub.unwrap().join().unwrap().status.success());
        assert!(!r_cache.join("snapshots").join(&ids[0]).exists());
        ShellRig::verify_all_opened_lists(&mut opened, &ids[0]);

        // 2) Rust: continuous rename/recreate across all retry rounds fails cleanly with bounded
        //    convergence error.
        let churn = rig.tmp.path().join("rust-churn");
        rig.seed_legacy_cache(&churn, &ids, &["s1", "s2", "s3"]);
        let err = open_snapshot_with_step_hook(
            &churn,
            true,
            |step, _| {
                std::fs::rename(&churn, rig.tmp.path().join(format!("rust-churn.old.{step}"))).unwrap();
                rig.seed_legacy_cache(&churn, &ids, &["s1", "s2", "s3"]);
            },
            || {},
        )
        .err()
        .expect("continuous inode churn must fail convergence");
        assert!(err.contains("did not converge"), "unexpected error: {err}");

        // 3) Shell `verify`: cache renamed away and recreated at same pathname right after first
        //    `flock -s 8`; FD 8 inode check detects mismatch, re-locks new inode, and contends
        //    with a pruning publisher on the recreated cache.
        let sh_cache = rig.tmp.path().join("shell-recreate");
        let sh_old = rig.tmp.path().join("shell-recreate.old");
        let sh_seed = rig.tmp.path().join("shell-recreate.seed");
        rig.seed_legacy_cache(&sh_cache, &ids, &["s1", "s2", "s3"]);
        rig.seed_legacy_cache(&sh_seed, &ids, &["s1", "s2", "s3"]);
        let sh_bin = rig.tmp.path().join("sh-inode-bin");
        std::fs::create_dir_all(&sh_bin).unwrap();
        let sh_fl_cnt = rig.tmp.path().join("sh-inode-fl-cnt");
        let sh_pause = rig.tmp.path().join("sh-inode-pause");
        let sh_go = rig.tmp.path().join("sh-inode-go");
        ShellRig::write_exec(
            &sh_bin.join("flock"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "/usr/bin/flock \"$@\"\n",
                "n=0; [ -f \"$FL_CNT\" ] && n=$(cat \"$FL_CNT\"); n=$((n + 1)); printf '%s' \"$n\" > \"$FL_CNT\"\n",
                "if [ \"$n\" -eq 1 ]; then\n",
                "  /usr/bin/mv \"$SH_CACHE\" \"$SH_OLD\"\n",
                "  /usr/bin/mv \"$SH_SEED\" \"$SH_CACHE\"\n",
                "fi\n",
            ),
        );
        ShellRig::write_exec(
            &sh_bin.join("sha256sum"),
            "#!/bin/sh\nset -eu\nif [ ! -f \"$SHA_PAUSE\" ]; then : > \"$SHA_PAUSE\"; i=0; while [ ! -f \"$SHA_GO\" ]; do i=$((i + 1)); [ \"$i\" -lt 500 ] || break; sleep 0.01; done; fi\nexec /usr/bin/sha256sum \"$@\"\n",
        );
        let ver_t = rig.spawn_shell(
            &sh_cache,
            &sh_bin,
            None,
            &[
                ("FL_CNT", sh_fl_cnt.to_str().unwrap()),
                ("SH_CACHE", sh_cache.to_str().unwrap()),
                ("SH_OLD", sh_old.to_str().unwrap()),
                ("SH_SEED", sh_seed.to_str().unwrap()),
                ("SHA_PAUSE", sh_pause.to_str().unwrap()),
                ("SHA_GO", sh_go.to_str().unwrap()),
            ],
            &["verify", sh_cache.join("current").to_str().unwrap()],
        );
        ShellRig::wait_for_path(&sh_pause, "shell verify after inode re-lock");
        assert_eq!(
            std::fs::read_to_string(&sh_fl_cnt).unwrap().trim(),
            "2",
            "shell verify did not detect recreated cache inode on FD 8"
        );
        let sh_m = rig.tmp.path().join("sh-recreate-m");
        let sh_s = rig.tmp.path().join("sh-recreate-s");
        let sh_pub = rig.spawn_shell(
            &sh_cache,
            &flock_bin,
            None,
            &[
                ("FLOCK_MARKER", sh_m.to_str().unwrap()),
                ("FLOCK_STATE", sh_s.to_str().unwrap()),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        ShellRig::wait_for_path(&sh_m, "publisher contending on recreated shell cache");
        assert_eq!(std::fs::read_to_string(&sh_s).unwrap().trim(), "contended");
        assert!(sh_cache.join("snapshots").join(&ids[0]).exists());
        std::fs::write(&sh_go, b"go").unwrap();
        assert!(ver_t.join().unwrap().status.success());
        assert!(sh_pub.join().unwrap().status.success());
        assert!(!sh_cache.join("snapshots").join(&ids[0]).exists());

        // 4) Failing `flock` propagates errors cleanly for BOTH `verify` and `reproduce`.
        let fail_flock = rig.tmp.path().join("fail-flock-bin");
        std::fs::create_dir_all(&fail_flock).unwrap();
        std::fs::copy(rig.bin.join("curl"), fail_flock.join("curl")).unwrap();
        ShellRig::write_exec(&fail_flock.join("flock"), "#!/bin/sh\nexit 1\n");
        std::fs::write(&rig.curl_log, b"").unwrap();
        assert!(
            !rig.run(
                &sh_cache,
                Some(&fail_flock),
                &[],
                &["verify", sh_cache.join("current").to_str().unwrap()],
            )
            .status
            .success(),
            "verify ignored failing flock"
        );
        assert!(
            !rig.run(
                &sh_cache,
                Some(&fail_flock),
                &[],
                &[
                    "reproduce",
                    sh_cache.join("current").join(MANIFEST_NAME).to_str().unwrap(),
                ],
            )
            .status
            .success(),
            "reproduce ignored failing flock"
        );
        assert!(
            std::fs::read_to_string(&rig.curl_log).unwrap().is_empty(),
            "reproduce downloaded lists after flock failed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn post_convergence_cache_replacement_stays_fd_anchored_for_readers_and_readonly() {
        use std::os::unix::fs::PermissionsExt;

        let rig = ShellRig::new("fd-anchor-readers");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2"]);

        // 1) Rust `open_snapshot`: cache directory renamed away and replaced AFTER final lock
        //    convergence (`after_discovery`) with a cache whose same-path `snapshots/s1` is
        //    corrupted and whose `current` points to `s2`. Must finish coherently against the
        //    locked old cache.
        let r_cache = rig.tmp.path().join("rust-post");
        let r_old = rig.tmp.path().join("rust-post.old");
        let r_seed = rig.tmp.path().join("rust-post.seed");
        assert!(rig.repro(&r_cache, &manifests[0]).status.success());
        assert!(rig.repro(&r_seed, &manifests[0]).status.success());
        assert!(rig.repro(&r_seed, &manifests[1]).status.success());
        std::fs::write(
            r_seed.join("snapshots").join(&ids[0]).join("easylist.txt"),
            b"corrupt-new-cache\n",
        )
        .unwrap();
        let mut opened = open_snapshot_with_all_hooks(
            &r_cache,
            true,
            || {},
            || {},
            || {
                std::fs::rename(&r_cache, &r_old).unwrap();
                std::fs::rename(&r_seed, &r_cache).unwrap();
            },
        )
        .expect("Rust reader must remain anchored to converged FD after cache replacement");
        ShellRig::verify_all_opened_lists(&mut opened, &ids[0]);
        assert!(verify_snapshot_checked(&r_cache.join("snapshots").join(&ids[0])).is_err());

        // 2) Read-only (0555) managed and standalone caches keep working for Rust and shell
        //    without needing write permissions or creating new lock files.
        let ro_managed = rig.tmp.path().join("ro-managed");
        assert!(rig.repro(&ro_managed, &manifests[0]).status.success());
        let ro_snap = ro_managed.join("snapshots").join(&ids[0]);
        let ro_standalone = rig.tmp.path().join("ro-standalone");
        let ro_rows = write_fixture_files(&ro_standalone, "s1");
        std::fs::write(
            ro_standalone.join(MANIFEST_NAME),
            build_manifest(&ro_rows, None, true, true).1,
        )
        .unwrap();
        for p in [
            &ro_snap,
            &ro_managed.join("snapshots"),
            &ro_managed,
            &ro_standalone,
        ] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        let ro_rust_m = open_snapshot(&ro_managed, true);
        let ro_rust_s = open_snapshot(&ro_standalone, false);
        let ro_ver_m = rig.run(
            &ro_managed,
            None,
            &[],
            &["verify", ro_managed.join("current").to_str().unwrap()],
        );
        let ro_ver_s = rig.run(
            &ro_standalone,
            None,
            &[],
            &["verify", ro_standalone.to_str().unwrap()],
        );
        let ro_out = rig.tmp.path().join("ro-repro-target");
        let ro_rep_m = rig.repro(&ro_out, &ro_managed.join("current").join(MANIFEST_NAME));
        for p in [
            &ro_managed,
            &ro_managed.join("snapshots"),
            &ro_snap,
            &ro_standalone,
        ] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        ShellRig::verify_all_opened_lists(&mut ro_rust_m.unwrap(), &ids[0]);
        ShellRig::verify_all_opened_lists(&mut ro_rust_s.unwrap(), &ids[0]);
        assert!(
            ro_ver_m.status.success(),
            "{}",
            String::from_utf8_lossy(&ro_ver_m.stderr)
        );
        assert!(
            ro_ver_s.status.success(),
            "{}",
            String::from_utf8_lossy(&ro_ver_s.stderr)
        );
        assert!(
            ro_rep_m.status.success(),
            "{}",
            String::from_utf8_lossy(&ro_rep_m.stderr)
        );
        assert_eq!(
            verify_snapshot_checked(&ro_out.join("current")),
            Ok(Some(ids[0].clone()))
        );

        // 3) Shell `verify`: cache replaced after final lock convergence (on first `mktemp`,
        //    inside `verify_dir`) with a cache whose `snapshots/s1` is corrupted. Must verify
        //    the locked old cache coherently.
        let v_cache = rig.tmp.path().join("sh-ver-post");
        let v_old = rig.tmp.path().join("sh-ver-post.old");
        let v_seed = rig.tmp.path().join("sh-ver-post.seed");
        assert!(rig.repro(&v_cache, &manifests[0]).status.success());
        assert!(rig.repro(&v_seed, &manifests[0]).status.success());
        std::fs::write(
            v_seed.join("snapshots").join(&ids[0]).join("easylist.txt"),
            b"corrupt-sh-ver\n",
        )
        .unwrap();
        let swap_mktemp_bin = rig.tmp.path().join("swap-mktemp-bin");
        std::fs::create_dir_all(&swap_mktemp_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), swap_mktemp_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &swap_mktemp_bin.join("mktemp"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ ! -f \"$SWAP_FLAG\" ]; then\n",
                "  : > \"$SWAP_FLAG\"\n",
                "  /usr/bin/mv \"$SWAP_CACHE\" \"$SWAP_OLD\"\n",
                "  /usr/bin/mv \"$SWAP_SEED\" \"$SWAP_CACHE\"\n",
                "fi\n",
                "exec /usr/bin/mktemp \"$@\"\n",
            ),
        );
        let v_flag = rig.tmp.path().join("sh-ver-swap.flag");
        let v_out = rig.run(
            &v_cache,
            Some(&swap_mktemp_bin),
            &[
                ("SWAP_FLAG", v_flag.to_str().unwrap()),
                ("SWAP_CACHE", v_cache.to_str().unwrap()),
                ("SWAP_OLD", v_old.to_str().unwrap()),
                ("SWAP_SEED", v_seed.to_str().unwrap()),
            ],
            &["verify", v_cache.join("current").to_str().unwrap()],
        );
        assert!(v_flag.exists(), "verify post-convergence swap hook did not fire");
        assert!(
            v_out.status.success(),
            "shell verify followed recreated cache instead of FD 8: {}",
            String::from_utf8_lossy(&v_out.stderr)
        );
        assert!(verify_snapshot_checked(&v_cache.join("current")).is_err());

        // 4) Shell `reproduce`: cache replaced right after `lock_and_resolve_dir` returns (on
        //    `mktemp_manifest`, BEFORE `anchor_to_fd 8` runs). Must capture the manifest from
        //    FD 8's locked old cache rather than the recreated unlocked cache.
        let orig_s1 = std::fs::read_to_string(&manifests[0]).unwrap();
        let old_marker_m = rig.tmp.path().join("old-marker.tsv");
        let new_marker_m = rig.tmp.path().join("new-marker.tsv");
        std::fs::write(&old_marker_m, format!("{orig_s1}# from-locked-old-cache\n")).unwrap();
        std::fs::write(&new_marker_m, format!("{orig_s1}# from-unlocked-new-cache\n")).unwrap();
        let rep_cache = rig.tmp.path().join("sh-rep-post");
        let rep_old = rig.tmp.path().join("sh-rep-post.old");
        let rep_seed = rig.tmp.path().join("sh-rep-post.seed");
        let rep_target = rig.tmp.path().join("sh-rep-target");
        assert!(rig.repro(&rep_cache, &old_marker_m).status.success());
        assert!(rig.repro(&rep_seed, &new_marker_m).status.success());
        let rep_flag = rig.tmp.path().join("sh-rep-swap.flag");
        let rep_out = rig.run(
            &rep_target,
            Some(&swap_mktemp_bin),
            &[
                ("SWAP_FLAG", rep_flag.to_str().unwrap()),
                ("SWAP_CACHE", rep_cache.to_str().unwrap()),
                ("SWAP_OLD", rep_old.to_str().unwrap()),
                ("SWAP_SEED", rep_seed.to_str().unwrap()),
            ],
            &[
                "reproduce",
                rep_cache.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(
            rep_flag.exists(),
            "reproduce post-convergence swap hook did not fire"
        );
        assert!(
            rep_out.status.success(),
            "shell reproduce failed after post-convergence swap: {}",
            String::from_utf8_lossy(&rep_out.stderr)
        );
        let published_m =
            std::fs::read_to_string(rep_target.join("snapshots").join(&ids[0]).join(MANIFEST_NAME)).unwrap();
        assert!(
            published_m.contains("# from-locked-old-cache"),
            "reproduce read unlocked recreated cache instead of FD 8: {published_m}"
        );
        assert!(!published_m.contains("# from-unlocked-new-cache"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn publish_stays_fd9_anchored_and_rejects_pre_lock_or_detached_replacement() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("fd9-publish");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);

        // 1) Cache renamed away BEFORE `publish()` acquires `flock -x 9` (without creating a
        //    replacement at the old pathname): because `stage()` pinned the original cache root
        //    (FD 7) and `snapshots/` (FD 9), `publish()` MUST NOT create a replacement cache at
        //    `$dir`, MUST NOT leave private staging orphaned, and MUST finish coherently in
        //    `p1_old`.
        let p1_cache = rig.tmp.path().join("pub-rename-pre-lock");
        let p1_old = rig.tmp.path().join("pub-rename-pre-lock.old");
        assert!(rig.repro(&p1_cache, &manifests[0]).status.success());
        let pre_bin = rig.tmp.path().join("pre-lock-bin");
        std::fs::create_dir_all(&pre_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), pre_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &pre_bin.join("flock"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "  -x)\n",
                "    if [ ! -f \"$SWAP_FLAG\" ]; then\n",
                "      : > \"$SWAP_FLAG\"\n",
                "      /usr/bin/mv \"$SWAP_CACHE\" \"$SWAP_OLD\"\n",
                "      if [ -n \"${SWAP_SEED:-}\" ]; then /usr/bin/mv \"$SWAP_SEED\" \"$SWAP_CACHE\"; fi\n",
                "    fi\n",
                "    ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/flock \"$@\"\n",
            ),
        );
        let p1_flag = rig.tmp.path().join("pre-lock-noreplace.flag");
        let p1_out = rig.run(
            &p1_cache,
            Some(&pre_bin),
            &[
                ("SWAP_FLAG", p1_flag.to_str().unwrap()),
                ("SWAP_CACHE", p1_cache.to_str().unwrap()),
                ("SWAP_OLD", p1_old.to_str().unwrap()),
            ],
            &["reproduce", manifests[2].to_str().unwrap()],
        );
        assert!(p1_flag.exists(), "pre-lock rename hook did not fire");
        assert!(
            p1_out.status.success(),
            "publish failed after pre-lock rename of pinned stage parent: {}",
            String::from_utf8_lossy(&p1_out.stderr)
        );
        assert!(
            !p1_cache.exists(),
            "publish created a replacement cache at old pathname"
        );
        assert_eq!(
            verify_snapshot_checked(&p1_old.join("current")),
            Ok(Some(ids[2].clone()))
        );
        assert!(matching_entries(&p1_old.join("snapshots"), ".staging.").is_empty());

        // 1b) Cache renamed away AND replaced with an unrelated cache BEFORE `flock -x 9`:
        //     `publish()` completes coherently in `p1b_old` and leaves recreated `p1b_cache`
        //     completely untouched with zero orphaned staging.
        let p1b_cache = rig.tmp.path().join("pub-replace-pre-lock");
        let p1b_old = rig.tmp.path().join("pub-replace-pre-lock.old");
        let p1b_seed = rig.tmp.path().join("pub-replace-pre-lock.seed");
        assert!(rig.repro(&p1b_cache, &manifests[0]).status.success());
        assert!(rig.repro(&p1b_seed, &manifests[1]).status.success());
        let p1b_flag = rig.tmp.path().join("pre-lock-replace.flag");
        let p1b_out = rig.run(
            &p1b_cache,
            Some(&pre_bin),
            &[
                ("SWAP_FLAG", p1b_flag.to_str().unwrap()),
                ("SWAP_CACHE", p1b_cache.to_str().unwrap()),
                ("SWAP_OLD", p1b_old.to_str().unwrap()),
                ("SWAP_SEED", p1b_seed.to_str().unwrap()),
            ],
            &["reproduce", manifests[2].to_str().unwrap()],
        );
        assert!(p1b_flag.exists(), "pre-lock replace hook did not fire");
        assert!(
            p1b_out.status.success(),
            "publish failed after pre-lock replace: {}",
            String::from_utf8_lossy(&p1b_out.stderr)
        );
        assert_eq!(
            verify_snapshot_checked(&p1b_old.join("current")),
            Ok(Some(ids[2].clone()))
        );
        assert!(matching_entries(&p1b_old.join("snapshots"), ".staging.").is_empty());
        assert_eq!(
            verify_snapshot_checked(&p1b_cache.join("current")),
            Ok(Some(ids[1].clone()))
        );
        assert!(!p1b_cache.join("snapshots").join(&ids[2]).exists());
        assert!(matching_entries(&p1b_cache.join("snapshots"), ".staging.").is_empty());

        // 1c) Cache renamed away mid-download before a downstream failure (upstream drift):
        //     cleanup removes private staging inside pinned `p1c_old`, creates no replacement
        //     cache at `p1c_cache`, and leaves no orphaned `.staging.*`.
        let p1c_cache = rig.tmp.path().join("pub-rename-fail");
        let p1c_old = rig.tmp.path().join("pub-rename-fail.old");
        assert!(rig.repro(&p1c_cache, &manifests[0]).status.success());
        let drifted = rig.tmp.path().join("drifted-s2");
        let _ = write_fixture_files(&drifted.join("s2"), "s2");
        std::fs::write(drifted.join("s2/easylist.txt"), b"||drifted^\n").unwrap();
        let drift_bin = rig.tmp.path().join("drift-rename-bin");
        std::fs::create_dir_all(&drift_bin).unwrap();
        let orig_curl = std::fs::read_to_string(rig.bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &drift_bin.join("curl"),
            &format!(
                "{orig_curl}\nif [ ! -f \"$RENAME_FLAG\" ]; then : > \"$RENAME_FLAG\"; /usr/bin/mv \"$RENAME_CACHE\" \"$RENAME_OLD\"; fi\n"
            ),
        );
        let p1c_flag = rig.tmp.path().join("drift-rename.flag");
        let p1c_out = rig.run(
            &p1c_cache,
            Some(&drift_bin),
            &[
                ("STUB_CURL_SRC", drifted.to_str().unwrap()),
                ("RENAME_FLAG", p1c_flag.to_str().unwrap()),
                ("RENAME_CACHE", p1c_cache.to_str().unwrap()),
                ("RENAME_OLD", p1c_old.to_str().unwrap()),
            ],
            &["reproduce", manifests[1].to_str().unwrap()],
        );
        assert!(p1c_flag.exists());
        assert!(!p1c_out.status.success());
        assert!(!p1c_cache.exists(), "failed reproduce created replacement cache");
        assert!(
            matching_entries(&p1c_old.join("snapshots"), ".staging.").is_empty(),
            "private staging was left orphaned after rename before failure"
        );

        // 2) Cache replaced AFTER `publish()` acquires exclusive FD 9: all install, `current`
        //    switching, and pruning must complete coherently against pinned `p2_old`, leaving
        //    recreated `p2_cache` completely untouched.
        let p2_cache = rig.tmp.path().join("pub-post-lock");
        let p2_old = rig.tmp.path().join("pub-post-lock.old");
        let p2_seed = rig.tmp.path().join("pub-post-lock.seed");
        rig.seed_legacy_cache(&p2_cache, &ids, &["s1", "s2", "s3"]);
        assert!(rig.repro(&p2_seed, &manifests[0]).status.success());
        let post_bin = rig.tmp.path().join("post-lock-bin");
        std::fs::create_dir_all(&post_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), post_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &post_bin.join("flock"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "/usr/bin/flock \"$@\"\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "  -x)\n",
                "    if [ ! -f \"$SWAP_FLAG\" ]; then\n",
                "      : > \"$SWAP_FLAG\"\n",
                "      /usr/bin/mv \"$SWAP_CACHE\" \"$SWAP_OLD\"\n",
                "      /usr/bin/mv \"$SWAP_SEED\" \"$SWAP_CACHE\"\n",
                "    fi\n",
                "    ;;\n",
                "  esac\n",
                "done\n",
            ),
        );
        let p2_flag = rig.tmp.path().join("post-lock.flag");
        let p2_out = rig.run(
            &p2_cache,
            Some(&post_bin),
            &[
                ("SWAP_FLAG", p2_flag.to_str().unwrap()),
                ("SWAP_CACHE", p2_cache.to_str().unwrap()),
                ("SWAP_OLD", p2_old.to_str().unwrap()),
                ("SWAP_SEED", p2_seed.to_str().unwrap()),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        assert!(p2_flag.exists(), "post-FD9 swap hook did not fire");
        assert!(
            p2_out.status.success(),
            "publish failed after post-FD9 cache rename: {}",
            String::from_utf8_lossy(&p2_out.stderr)
        );
        assert_eq!(
            verify_snapshot_checked(&p2_old.join("current")),
            Ok(Some(ids[3].clone()))
        );
        assert!(
            !p2_old.join("snapshots").join(&ids[0]).exists(),
            "locked old cache was not pruned"
        );
        assert_eq!(
            verify_snapshot_checked(&p2_cache.join("current")),
            Ok(Some(ids[0].clone()))
        );
        assert!(
            !p2_cache.join("snapshots").join(&ids[3]).exists(),
            "publish leaked snapshot into recreated cache"
        );
        assert!(matching_entries(&p2_cache, ".current.new.").is_empty());

        // 3) `snapshots/` reparented under an UNRELATED directory (`mv cache/snapshots
        //    unrelated/snapshots`) both right after `flock -x 9` AND right before `switch_current`
        //    (`ln` hook): because CWD is pinned to the original cache root (FD 7) rather than
        //    traversing `..` from FD 9, publish fails closed, NEVER touches `unrelated/current`,
        //    preserves `cache/current`, and cleans up private staging without touching unrelated
        //    entries.
        for (label, hook_tool) in [("after-flock", "flock"), ("before-switch", "ln")] {
            let p3_cache = rig.tmp.path().join(format!("pub-reparent-{label}"));
            let unrelated = rig.tmp.path().join(format!("unrelated-root-{label}"));
            std::fs::create_dir_all(&unrelated).unwrap();
            let unrelated_cur = unrelated.join("current");
            symlink("unrelated-canary-target", &unrelated_cur).unwrap();
            assert!(rig.repro(&p3_cache, &manifests[0]).status.success());
            let rep_bin = rig.tmp.path().join(format!("reparent-bin-{label}"));
            std::fs::create_dir_all(&rep_bin).unwrap();
            std::fs::copy(rig.bin.join("curl"), rep_bin.join("curl")).unwrap();
            if hook_tool == "flock" {
                ShellRig::write_exec(
                    &rep_bin.join("flock"),
                    concat!(
                        "#!/bin/sh\nset -eu\n",
                        "/usr/bin/flock \"$@\"\n",
                        "for a in \"$@\"; do\n",
                        "  case \"$a\" in\n",
                        "  -x)\n",
                        "    if [ ! -f \"$DETACH_FLAG\" ]; then\n",
                        "      : > \"$DETACH_FLAG\"\n",
                        "      /usr/bin/mv \"$CACHE/snapshots\" \"$UNRELATED/snapshots\"\n",
                        "      /usr/bin/mkdir -p \"$CACHE/snapshots\"\n",
                        "    fi\n",
                        "    ;;\n",
                        "  esac\n",
                        "done\n",
                    ),
                );
            } else {
                ShellRig::write_exec(
                    &rep_bin.join("ln"),
                    concat!(
                        "#!/bin/sh\nset -eu\n",
                        "/usr/bin/ln \"$@\"\n",
                        "for a in \"$@\"; do\n",
                        "  case \"$a\" in\n",
                        "  ./.current.new.*)\n",
                        "    if [ ! -f \"$DETACH_FLAG\" ]; then\n",
                        "      : > \"$DETACH_FLAG\"\n",
                        "      /usr/bin/mv \"$CACHE/snapshots\" \"$UNRELATED/snapshots\"\n",
                        "      /usr/bin/mkdir -p \"$CACHE/snapshots\"\n",
                        "    fi\n",
                        "    ;;\n",
                        "  esac\n",
                        "done\n",
                    ),
                );
            }
            let d_flag = rig.tmp.path().join(format!("reparent-{label}.flag"));
            let p3_out = rig.run(
                &p3_cache,
                Some(&rep_bin),
                &[
                    ("DETACH_FLAG", d_flag.to_str().unwrap()),
                    ("CACHE", p3_cache.to_str().unwrap()),
                    ("UNRELATED", unrelated.to_str().unwrap()),
                ],
                &["reproduce", manifests[1].to_str().unwrap()],
            );
            assert!(d_flag.exists(), "{label}: reparent hook did not fire");
            assert!(
                !p3_out.status.success(),
                "{label}: publish must fail closed when snapshots/ is reparented"
            );
            assert!(
                String::from_utf8_lossy(&p3_out.stderr).contains("detached from original cache root"),
                "{label}: unexpected stderr: {}",
                String::from_utf8_lossy(&p3_out.stderr)
            );
            assert_eq!(
                std::fs::read_link(&unrelated_cur).unwrap(),
                PathBuf::from("unrelated-canary-target"),
                "{label}: publish overwrote unrelated/current after snapshots/ reparenting"
            );
            assert!(matching_entries(&unrelated, ".current.new.").is_empty());
            assert!(matching_entries(&p3_cache, ".current.new.").is_empty());
            assert_eq!(
                std::fs::read_link(p3_cache.join("current")).unwrap(),
                PathBuf::from(format!("snapshots/{}", ids[0]))
            );
            assert!(
                matching_entries(&unrelated.join("snapshots"), ".staging.").is_empty(),
                "{label}: private staging left orphaned in reparented snapshots/"
            );
            assert!(
                verify_snapshot_checked(&unrelated.join("snapshots").join(&ids[0]))
                    == Ok(Some(ids[0].clone())),
                "{label}: unrelated/snapshots existing snapshot was damaged"
            );
        }
    }

    #[test]
    fn non_unix_lock_mode_opens_managed_and_standalone_snapshots_without_convergence_loop() {
        let tmp = TempDir::new("non-unix-mode");
        let standalone = tmp.path().join("standalone");
        let rows = write_fixture_files(&standalone, "s1");
        let (id, manifest_text) = build_manifest(&rows, None, true, true);
        std::fs::write(standalone.join(MANIFEST_NAME), &manifest_text).unwrap();

        let cache = tmp.path().join("managed");
        let snap = cache.join("snapshots").join(&id);
        let _ = write_fixture_files(&snap, "s1");
        std::fs::write(snap.join(MANIFEST_NAME), &manifest_text).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(format!("snapshots/{id}"), cache.join("current")).unwrap();

        #[cfg(unix)]
        let current = cache.join("current");
        let cases: Vec<(&Path, bool)> = vec![
            (&snap, false),
            (&standalone, true),
            #[cfg(unix)]
            (&cache, true),
            #[cfg(unix)]
            (&current, false),
        ];
        for (target, resolve_current) in cases {
            let mut steps = Vec::new();
            let mut opened = open_snapshot_with_mode_and_hooks(
                target,
                resolve_current,
                false,
                |step, locked| {
                    steps.push((step, locked.map(Path::to_path_buf)));
                },
                || {},
            )
            .unwrap_or_else(|e| panic!("non-unix lock mode failed for {}: {e}", target.display()));
            assert_eq!(steps, vec![(0, None)]);
            assert_eq!(opened.manifest.as_ref().map(|m| m.id.as_str()), Some(id.as_str()));
            for &list in LISTS {
                assert!(matches!(
                    opened.take_list_text(list, true).unwrap(),
                    LoadedList::Text(_)
                ));
            }
        }

        let absent = cache.join("snapshots").join("missing");
        let opened_absent =
            open_snapshot_with_mode_and_hooks(&absent, false, false, |_, _| {}, || {}).unwrap();
        assert!(opened_absent.manifest.is_none());
        assert!(opened_absent.files.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn portable_unix_descriptor_relative_reads_succeed_without_procfs() {
        use rustix::fs::{Mode, OFlags};
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = TempDir::new("unix-openat-noprocs");
        let standalone = tmp.path().join("standalone");
        let rows = write_fixture_files(&standalone, "s1");
        let (id, manifest_text) = build_manifest(&rows, None, true, true);
        std::fs::write(standalone.join(MANIFEST_NAME), &manifest_text).unwrap();

        let assert_verified = |mut opened: OpenedSnapshot| {
            assert_eq!(opened.manifest.as_ref().map(|m| m.id.as_str()), Some(id.as_str()));
            for &list in LISTS {
                assert!(matches!(
                    opened.take_list_text(list, true).unwrap(),
                    LoadedList::Text(_)
                ));
            }
        };

        // 1) Positive managed reads across all documented layouts using pure `rustix::fs::openat`
        //    (no `/proc/self/fd`), including readable read-only `0555` caches, nested `current`,
        //    legacy flat root with `snapshots/`, and real directory named `current`.
        let ro_cache = tmp.path().join("ro-managed");
        let ro_snap = ro_cache.join("snapshots").join(&id);
        let _ = write_fixture_files(&ro_snap, "s1");
        std::fs::write(ro_snap.join(MANIFEST_NAME), &manifest_text).unwrap();
        symlink(format!("snapshots/{id}"), ro_cache.join("current")).unwrap();
        for p in [&ro_snap, &ro_cache.join("snapshots"), &ro_cache, &standalone] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        let ro_res = [
            open_snapshot(&ro_cache, true),
            open_snapshot(&ro_cache.join("current"), false),
            open_snapshot(&ro_snap, false),
            open_snapshot(&standalone, true),
        ];
        for p in [&ro_cache, &ro_cache.join("snapshots"), &ro_snap, &standalone] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        for res in ro_res {
            assert_verified(res.expect("readable 0555 cache must open via openat"));
        }

        // Legacy flat root alongside `snapshots/` and real dir `current` beside `snapshots/`.
        let legacy = tmp.path().join("legacy-with-snaps");
        std::fs::create_dir_all(legacy.join("snapshots")).unwrap();
        let _ = write_fixture_files(&legacy, "s1");
        std::fs::write(legacy.join(MANIFEST_NAME), &manifest_text).unwrap();
        assert_verified(open_snapshot(&legacy, true).unwrap());

        let real_cur = tmp.path().join("real-cur");
        std::fs::create_dir_all(real_cur.join("snapshots")).unwrap();
        let _ = write_fixture_files(&real_cur.join("current"), "s1");
        std::fs::write(real_cur.join("current").join(MANIFEST_NAME), &manifest_text).unwrap();
        assert_verified(open_snapshot(&real_cur, true).unwrap());

        // 2) Rename/replace between selection (`after_discovery`) and opening (`load_manifest` +
        //    list opens) for both direct `snapshots/<id>` and nested `snapshots/nested/<id>`
        //    through `current`: descriptor-relative `openat` stays bound to the locked cache.
        for nested in [false, true] {
            let label = if nested { "nested" } else { "direct" };
            let live = tmp.path().join(format!("rename-{label}"));
            let moved = tmp.path().join(format!("rename-{label}.old"));
            let decoy = tmp.path().join(format!("rename-{label}.decoy"));
            for (root, corrupt) in [(&live, false), (&decoy, true)] {
                let target = if nested {
                    root.join("snapshots").join("nested").join(&id)
                } else {
                    root.join("snapshots").join(&id)
                };
                let _ = write_fixture_files(&target, "s1");
                std::fs::write(target.join(MANIFEST_NAME), &manifest_text).unwrap();
                if corrupt {
                    std::fs::write(target.join("easylist.txt"), b"corrupt-decoy\n").unwrap();
                }
                let link_target = if nested {
                    format!("snapshots/nested/{id}")
                } else {
                    format!("snapshots/{id}")
                };
                symlink(link_target, root.join("current")).unwrap();
            }
            let opened = open_snapshot_with_all_hooks(
                &live,
                true,
                || {},
                || {},
                || {
                    std::fs::rename(&live, &moved).unwrap();
                    std::fs::rename(&decoy, &live).unwrap();
                },
            )
            .unwrap_or_else(|e| panic!("{label}: openat failed after post-selection rename: {e}"));
            assert_verified(opened);
            assert!(verify_snapshot_checked(&live.join("current")).is_err());
        }

        // 3) Descriptor-relative `open_regular_file_at` enforces regular-file and symlink checks
        //    against the pinned FD even after the directory is renamed and replaced at its path.
        let check_dir = tmp.path().join("fd-regular-check");
        let check_moved = tmp.path().join("fd-regular-check.old");
        std::fs::create_dir_all(check_dir.join("subdir")).unwrap();
        std::fs::write(check_dir.join("real.txt"), b"real\n").unwrap();
        symlink("real.txt", check_dir.join("sym.txt")).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(check_dir.join("pipe.txt"))
                .status()
                .unwrap()
                .success()
        );
        let dir_fd = std::fs::File::from(
            rustix::fs::open(
                &check_dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap(),
        );
        std::fs::rename(&check_dir, &check_moved).unwrap();
        std::fs::create_dir_all(&check_dir).unwrap();
        for name in ["sym.txt", "subdir", "pipe.txt"] {
            std::fs::write(check_dir.join(name), b"decoy-regular\n").unwrap();
        }
        assert!(
            open_regular_file_at(&dir_fd, "sym.txt", &check_dir.join("sym.txt"))
                .err()
                .unwrap()
                .contains("must be a regular file, not a symlink")
        );
        assert!(
            open_regular_file_at(&dir_fd, "subdir", &check_dir.join("subdir"))
                .err()
                .unwrap()
                .contains("is not a regular file")
        );
        assert!(
            open_regular_file_at(&dir_fd, "pipe.txt", &check_dir.join("pipe.txt"))
                .err()
                .unwrap()
                .contains("is not a regular file")
        );
        let mut real_f = open_regular_file_at(&dir_fd, "real.txt", &check_dir.join("real.txt")).unwrap();
        let mut buf = String::new();
        real_f.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "real\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pruning_prefers_fully_verified_backup_over_newer_manifest_only_and_reclaims_owned_recovery_staging() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("prune-backup-and-staging");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let id_a = &ids[0];
        let manifest_a = std::fs::read_to_string(&manifests[0]).unwrap();

        // 1) Older fully verified `.replacing.A.*/old` is preferred over a newer manifest-only
        //    (damaged) `.replacing.A.*/old`, older duplicate full backups, and garbage backups;
        //    distinct-ID retention (keep=3) still expires A on the 4th distinct snapshot.
        let c1 = rig.tmp.path().join("c1");
        let snaps1 = c1.join("snapshots");
        assert!(rig.repro(&c1, &manifests[0]).status.success());
        assert!(rig.repro(&c1, &manifests[1]).status.success());
        // Make A missing while `current` points to live B so pruning (not dangling-current
        // recovery) decides which `.replacing.A.*` backup is retained.
        std::fs::remove_dir_all(snaps1.join(id_a)).unwrap();

        let full0 = snaps1.join(format!(".replacing.{id_a}.full0"));
        let full1 = snaps1.join(format!(".replacing.{id_a}.full1"));
        let partial = snaps1.join(format!(".replacing.{id_a}.partial"));
        let bad = snaps1.join(format!(".replacing.{id_a}.bad"));
        for (dir, ts, corrupt_list, corrupt_manifest) in [
            (&full0, 1_700_000_010u64, false, false),
            (&full1, 1_700_000_020, false, false),
            (&partial, 1_700_000_030, true, false),
            (&bad, 1_700_000_040, false, true),
        ] {
            let old_dir = dir.join("old");
            let _ = write_fixture_files(&old_dir, "s1");
            std::fs::write(
                old_dir.join(MANIFEST_NAME),
                if corrupt_manifest {
                    "bad\n"
                } else {
                    manifest_a.as_str()
                },
            )
            .unwrap();
            if corrupt_list {
                std::fs::write(old_dir.join("easylist.txt"), b"damaged\n").unwrap();
            }
            set_mtime(dir, ts);
        }

        // Also plant interrupted protocol-owned `.staging.recover.*` scratch dirs alongside a
        // live fetch `.staging.*` dir and caller-owned paths that must never be touched.
        let outside = rig.tmp.path().join("outside-replacement");
        let _ = write_fixture_files(&outside.join("old"), "s1");
        std::fs::write(outside.join("old").join(MANIFEST_NAME), &manifest_a).unwrap();
        symlink(&outside, snaps1.join(format!(".replacing.{id_a}.link"))).unwrap();

        let own_empty = snaps1.join(".staging.recover.abc123");
        let own_partial = snaps1.join(".staging.recover.def456");
        let live_fetch = snaps1.join(".staging.live99");
        let caller_extra = snaps1.join(".staging.recover.usr999");
        let caller_sym = snaps1.join(".staging.recover.sym123");
        let caller_sub = snaps1.join(".staging.recover.sub123");
        let caller_long = snaps1.join(".staging.recover.customlong");
        let ext_canary = rig.tmp.path().join("ext-canary");
        let caller_link_dir = snaps1.join(".staging.recover.lnk123");
        for d in [
            &own_empty,
            &own_partial,
            &live_fetch,
            &caller_extra,
            &caller_sym,
            &caller_sub,
            &caller_long,
            &ext_canary,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(own_partial.join(MANIFEST_NAME), &manifest_a).unwrap();
        std::fs::write(own_partial.join("adguard-dns.txt"), b"partial\n").unwrap();
        std::fs::write(live_fetch.join("easylist.txt"), b"in-flight\n").unwrap();
        std::fs::write(caller_extra.join("notes.txt"), b"keep-caller\n").unwrap();
        std::fs::write(ext_canary.join("secret.txt"), b"keep-canary\n").unwrap();
        symlink(ext_canary.join("secret.txt"), caller_sym.join("easylist.txt")).unwrap();
        std::fs::create_dir_all(caller_sub.join("adguard-dns.txt")).unwrap();
        symlink(&ext_canary, &caller_link_dir).unwrap();

        // Publish B: keep `full1` (not newer `partial`), reclaim ONLY owned `.staging.recover.*`.
        assert!(rig.repro(&c1, &manifests[1]).status.success());
        assert_eq!(
            matching_entries(&snaps1, &format!(".replacing.{id_a}.")),
            vec![full1.clone()],
            "pruning did not prefer the newest fully verified backup over a newer manifest-only backup"
        );
        assert_eq!(
            verify_snapshot_checked(&full1.join("old")),
            Ok(Some(id_a.clone()))
        );
        assert_eq!(
            verify_snapshot_checked(&outside.join("old")),
            Ok(Some(id_a.clone()))
        );
        assert!(
            !own_empty.exists(),
            "empty interrupted .staging.recover.* was not reclaimed"
        );
        assert!(
            !own_partial.exists(),
            "partial interrupted .staging.recover.* was not reclaimed"
        );
        assert_eq!(
            std::fs::read(live_fetch.join("easylist.txt")).unwrap(),
            b"in-flight\n"
        );
        assert_eq!(
            std::fs::read(caller_extra.join("notes.txt")).unwrap(),
            b"keep-caller\n"
        );
        assert!(caller_sym.join("easylist.txt").symlink_metadata().is_ok());
        assert!(caller_sub.join("adguard-dns.txt").is_dir());
        assert!(caller_long.is_dir());
        assert!(caller_link_dir.symlink_metadata().is_ok());
        assert_eq!(
            std::fs::read(ext_canary.join("secret.txt")).unwrap(),
            b"keep-canary\n"
        );

        // Distinct-ID retention: C keeps A (3 distinct IDs: C, B, A); D expires A.
        set_mtime(&snaps1.join(&ids[1]), 1_700_000_050);
        assert!(rig.repro(&c1, &manifests[2]).status.success());
        set_mtime(&snaps1.join(&ids[2]), 1_700_000_060);
        assert!(
            full1.exists(),
            "A's verified backup expired early with only 3 distinct IDs"
        );
        assert!(rig.repro(&c1, &manifests[3]).status.success());
        assert!(
            !full1.exists(),
            "A's verified backup failed to expire on 4th distinct ID"
        );

        // 2) Manifest-only fallback: when NO full backup exists for A, keep the newest valid
        //    manifest-only backup and prune older/corrupt ones.
        let c2 = rig.tmp.path().join("c2");
        let snaps2 = c2.join("snapshots");
        assert!(rig.repro(&c2, &manifests[0]).status.success());
        std::fs::remove_dir_all(snaps2.join(id_a)).unwrap();
        let m1 = snaps2.join(format!(".replacing.{id_a}.m1"));
        let m2 = snaps2.join(format!(".replacing.{id_a}.m2"));
        let mbad = snaps2.join(format!(".replacing.{id_a}.mbad"));
        for (dir, ts, corrupt_manifest) in [
            (&m1, 1_700_000_010u64, false),
            (&m2, 1_700_000_020, false),
            (&mbad, 1_700_000_030, true),
        ] {
            let old_dir = dir.join("old");
            let _ = write_fixture_files(&old_dir, "s1");
            std::fs::write(old_dir.join("easylist.txt"), b"damaged\n").unwrap();
            std::fs::write(
                old_dir.join(MANIFEST_NAME),
                if corrupt_manifest {
                    "bad\n"
                } else {
                    manifest_a.as_str()
                },
            )
            .unwrap();
            set_mtime(dir, ts);
        }
        assert!(rig.repro(&c2, &manifests[1]).status.success());
        assert_eq!(
            matching_entries(&snaps2, &format!(".replacing.{id_a}.")),
            vec![m2],
            "manifest-only fallback did not retain the newest valid manifest-only backup"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reproduce_dangling_id_mismatch_makes_no_mutations_when_current_switches_to_dangling_b() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("dangling-a-to-b-no-mutate");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2"]);
        let (id_a, id_b) = (&ids[0], &ids[1]);

        // 1) `reproduce "$cache/current/MANIFEST.tsv"` pins dangling A, then before FD 9 is
        //    locked, another writer removes A and switches `current` to a DIFFERENT dangling
        //    target `snapshots/B` that has intact `.replacing.B.intact/old` and `.hold.B.intact`.
        //    `reproduce` must reject the mismatch BEFORE any mutation, leaving B's backups and
        //    dangling `current -> snapshots/B` untouched.
        let c1 = rig.tmp.path().join("c1");
        let snaps1 = c1.join("snapshots");
        let cur1 = c1.join("current");
        assert!(rig.repro(&c1, &manifests[0]).status.success());
        assert!(rig.repro(&c1, &manifests[1]).status.success());
        let hold_b = snaps1.join(format!(".hold.{id_b}.intact"));
        let rep_b = snaps1.join(format!(".replacing.{id_b}.intact"));
        let rows_b = write_fixture_files(&hold_b, "s2");
        std::fs::write(
            hold_b.join(MANIFEST_NAME),
            build_manifest(&rows_b, None, true, true).1,
        )
        .unwrap();
        std::fs::create_dir_all(&rep_b).unwrap();
        std::fs::rename(snaps1.join(id_b), rep_b.join("old")).unwrap();
        std::fs::remove_dir_all(snaps1.join(id_a)).unwrap();
        std::fs::remove_file(&cur1).unwrap();
        symlink(format!("snapshots/{id_a}"), &cur1).unwrap();

        let switch_bin = rig.tmp.path().join("switch-dangling-b-bin");
        std::fs::create_dir_all(&switch_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), switch_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &switch_bin.join("flock"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ ! -f \"$HOOK_FLAG\" ]; then\n",
                "  : > \"$HOOK_FLAG\"\n",
                "  ln -sfn \"snapshots/$ID_B\" \"$CACHE/.cur.other\"\n",
                "  /usr/bin/mv -T \"$CACHE/.cur.other\" \"$CACHE/current\"\n",
                "fi\n",
                "exec /usr/bin/flock \"$@\"\n",
            ),
        );
        let hook = rig.tmp.path().join("switch-b.flag");
        std::fs::write(&rig.curl_log, b"").unwrap();
        let out1 = rig.run(
            &c1,
            Some(&switch_bin),
            &[
                ("HOOK_FLAG", hook.to_str().unwrap()),
                ("CACHE", c1.to_str().unwrap()),
                ("ID_B", id_b.as_str()),
            ],
            &["reproduce", cur1.join(MANIFEST_NAME).to_str().unwrap()],
        );
        assert!(hook.exists(), "dangling A->B switch hook did not fire");
        assert!(
            !out1.status.success(),
            "reproduce must fail when requested A is unavailable"
        );
        assert!(std::fs::read_to_string(&rig.curl_log).unwrap().is_empty());
        assert!(
            !snaps1.join(id_b).exists(),
            "reproduce mutated cache by promoting B"
        );
        assert_eq!(
            verify_snapshot_checked(&rep_b.join("old")),
            Ok(Some(id_b.clone()))
        );
        assert_eq!(verify_snapshot_checked(&hold_b), Ok(Some(id_b.clone())));
        assert_eq!(
            std::fs::read_link(&cur1).unwrap(),
            PathBuf::from(format!("snapshots/{id_b}"))
        );
        assert!(matching_entries(&snaps1, ".staging.recover.").is_empty());

        // 2) Direct missing `snapshots/A/MANIFEST.tsv` while `current` already dangles at B:
        //    must also leave B's backup and dangling `current -> snapshots/B` untouched.
        let out2 = rig.run(
            &c1,
            Some(&rig.bin),
            &[],
            &[
                "reproduce",
                snaps1.join(id_a).join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(!out2.status.success());
        assert!(std::fs::read_to_string(&rig.curl_log).unwrap().is_empty());
        assert!(
            !snaps1.join(id_b).exists(),
            "missing snapshots/A reproduce promoted dangling B"
        );
        assert_eq!(
            verify_snapshot_checked(&rep_b.join("old")),
            Ok(Some(id_b.clone()))
        );
        assert_eq!(
            std::fs::read_link(&cur1).unwrap(),
            PathBuf::from(format!("snapshots/{id_b}"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reproduce_preserves_requested_dangling_a_across_standalone_fallback_and_publish_recovery() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("dangling-a-standalone-and-publish");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2"]);
        let (id_a, id_b) = (&ids[0], &ids[1]);

        let standalone_b = rig.tmp.path().join("standalone-b");
        let _ = write_fixture_files(&standalone_b, "s2");
        std::fs::write(
            standalone_b.join(MANIFEST_NAME),
            std::fs::read_to_string(&manifests[1]).unwrap(),
        )
        .unwrap();

        // 1) Dangling `current -> snapshots/A`, then right after `recover_dangling_current`
        //    finishes (on cleaning up its unused temp manifest) `snapshots/` is removed and
        //    `current` becomes a standalone directory containing valid B: lock rediscovery falls
        //    back to standalone, which MUST still enforce requested ID `A` and reject `B`.
        let c1 = rig.tmp.path().join("c1");
        let cur1 = c1.join("current");
        assert!(rig.repro(&c1, &manifests[0]).status.success());
        std::fs::remove_dir_all(c1.join("snapshots").join(id_a)).unwrap();
        let to_standalone_bin = rig.tmp.path().join("to-standalone-bin");
        std::fs::create_dir_all(&to_standalone_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), to_standalone_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &to_standalone_bin.join("rm"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "/usr/bin/rm \"$@\"\n",
                "if [ ! -f \"$HOOK_FLAG\" ]; then\n",
                "  : > \"$HOOK_FLAG\"\n",
                "  /usr/bin/rm -rf \"$CACHE/snapshots\" \"$CACHE/current\"\n",
                "  cp -a \"$STANDALONE_B\" \"$CACHE/current\"\n",
                "fi\n",
            ),
        );
        let h1 = rig.tmp.path().join("standalone-h1.flag");
        std::fs::write(&rig.curl_log, b"").unwrap();
        let out1 = rig.run(
            &c1,
            Some(&to_standalone_bin),
            &[
                ("HOOK_FLAG", h1.to_str().unwrap()),
                ("CACHE", c1.to_str().unwrap()),
                ("STANDALONE_B", standalone_b.to_str().unwrap()),
            ],
            &["reproduce", cur1.join(MANIFEST_NAME).to_str().unwrap()],
        );
        assert!(h1.exists(), "standalone fallback swap hook did not fire");
        assert!(
            !out1.status.success(),
            "reproduce accepted standalone B when dangling A was requested"
        );
        assert!(
            String::from_utf8_lossy(&out1.stderr).contains(&format!("expected {id_a}, got {id_b}")),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&out1.stderr)
        );
        assert!(std::fs::read_to_string(&rig.curl_log).unwrap().is_empty());

        // 2) Dangling `current -> snapshots/A` while A remains available via manifest-only backup
        //    in `c2/snapshots`: another writer switches `current -> standalone-b` before FD 9
        //    locks. `reproduce` keeps A bound to original `c2/snapshots`, finds A, and publishes A.
        let c2 = rig.tmp.path().join("c2");
        let cur2 = c2.join("current");
        assert!(rig.repro(&c2, &manifests[0]).status.success());
        std::fs::write(c2.join("snapshots").join(id_a).join("easylist.txt"), b"damaged\n").unwrap();
        let rep_a2 = c2.join("snapshots").join(format!(".replacing.{id_a}.partial"));
        std::fs::create_dir_all(&rep_a2).unwrap();
        std::fs::rename(c2.join("snapshots").join(id_a), rep_a2.join("old")).unwrap();
        let sw_standalone_bin = rig.tmp.path().join("sw-standalone-bin");
        std::fs::create_dir_all(&sw_standalone_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), sw_standalone_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &sw_standalone_bin.join("flock"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ ! -f \"$HOOK_FLAG\" ]; then\n",
                "  : > \"$HOOK_FLAG\"\n",
                "  ln -sfn \"$STANDALONE_B\" \"$CACHE/.cur.sb\"\n",
                "  /usr/bin/mv -T \"$CACHE/.cur.sb\" \"$CACHE/current\"\n",
                "fi\n",
                "exec /usr/bin/flock \"$@\"\n",
            ),
        );
        let h2 = rig.tmp.path().join("standalone-h2.flag");
        let out2 = rig.run(
            &c2,
            Some(&sw_standalone_bin),
            &[
                ("HOOK_FLAG", h2.to_str().unwrap()),
                ("CACHE", c2.to_str().unwrap()),
                ("STANDALONE_B", standalone_b.to_str().unwrap()),
            ],
            &["reproduce", cur2.join(MANIFEST_NAME).to_str().unwrap()],
        );
        assert!(h2.exists());
        assert!(
            out2.status.success(),
            "reproduce failed when A remained available: {}",
            String::from_utf8_lossy(&out2.stderr)
        );
        assert_eq!(verify_snapshot_checked(&cur2), Ok(Some(id_a.clone())));

        // 3) Dangling `current -> snapshots/A` while A remains available (manifest-only backup)
        //    and `current` switches to dangling `snapshots/B` (with intact `.replacing.B.intact/old`).
        //    (3a) When staged A fails verification inside `publish()`, `publish()` MUST fail BEFORE
        //         any recovery mutation so B is NOT promoted and `current` still dangles at B.
        //    (3b) When staged A succeeds, `publish()` installs A WITHOUT promoting dangling B.
        for tamper_staging in [true, false] {
            let tag = if tamper_staging { "tamper" } else { "clean" };
            let c3 = rig.tmp.path().join(format!("c3-{tag}"));
            let snaps3 = c3.join("snapshots");
            let cur3 = c3.join("current");
            assert!(rig.repro(&c3, &manifests[0]).status.success());
            assert!(rig.repro(&c3, &manifests[1]).status.success());
            let rep_b3 = snaps3.join(format!(".replacing.{id_b}.intact"));
            std::fs::create_dir_all(&rep_b3).unwrap();
            std::fs::rename(snaps3.join(id_b), rep_b3.join("old")).unwrap();
            std::fs::write(snaps3.join(id_a).join("easylist.txt"), b"damaged-a\n").unwrap();
            let rep_a3 = snaps3.join(format!(".replacing.{id_a}.partial"));
            std::fs::create_dir_all(&rep_a3).unwrap();
            std::fs::rename(snaps3.join(id_a), rep_a3.join("old")).unwrap();
            std::fs::remove_file(&cur3).unwrap();
            symlink(format!("snapshots/{id_a}"), &cur3).unwrap();

            let p3_bin = rig.tmp.path().join(format!("pub-rec-bin-{tag}"));
            std::fs::create_dir_all(&p3_bin).unwrap();
            std::fs::copy(rig.bin.join("curl"), p3_bin.join("curl")).unwrap();
            ShellRig::write_exec(
                &p3_bin.join("flock"),
                concat!(
                    "#!/bin/sh\nset -eu\n",
                    "for a in \"$@\"; do [ \"$a\" = \"7\" ] && exec /usr/bin/flock \"$@\"; done\n",
                    "n=0; [ -f \"$FL_CNT\" ] && n=$(cat \"$FL_CNT\"); n=$((n + 1)); printf '%s' \"$n\" > \"$FL_CNT\"\n",
                    "if [ \"$n\" -eq 1 ]; then\n",
                    "  ln -sfn \"snapshots/$ID_B\" \"$CACHE/.cur.b\"\n",
                    "  /usr/bin/mv -T \"$CACHE/.cur.b\" \"$CACHE/current\"\n",
                    "elif [ \"$n\" -eq 3 ] && [ \"${TAMPER_STAGING:-0}\" -eq 1 ]; then\n",
                    "  for s in \"$CACHE/snapshots\"/.staging.*; do\n",
                    "    [ -d \"$s\" ] && printf 'tampered\\n' > \"$s/easylist.txt\"\n",
                    "  done\n",
                    "fi\n",
                    "exec /usr/bin/flock \"$@\"\n",
                ),
            );
            let fl_cnt = rig.tmp.path().join(format!("c3-fl-{tag}.cnt"));
            let out3 = rig.run(
                &c3,
                Some(&p3_bin),
                &[
                    ("FL_CNT", fl_cnt.to_str().unwrap()),
                    ("CACHE", c3.to_str().unwrap()),
                    ("ID_B", id_b.as_str()),
                    ("TAMPER_STAGING", if tamper_staging { "1" } else { "0" }),
                ],
                &["reproduce", cur3.join(MANIFEST_NAME).to_str().unwrap()],
            );
            assert!(
                !snaps3.join(id_b).exists(),
                "{tag}: publish promoted dangling B while reproducing requested dangling A"
            );
            assert_eq!(
                verify_snapshot_checked(&rep_b3.join("old")),
                Ok(Some(id_b.clone())),
                "{tag}: B's verified backup was altered or deleted"
            );
            if tamper_staging {
                assert!(!out3.status.success());
                assert!(
                    String::from_utf8_lossy(&out3.stderr).contains("staged snapshot failed verification"),
                    "unexpected stderr: {}",
                    String::from_utf8_lossy(&out3.stderr)
                );
                assert_eq!(
                    std::fs::read_link(&cur3).unwrap(),
                    PathBuf::from(format!("snapshots/{id_b}"))
                );
                assert!(matching_entries(&snaps3, ".staging.").is_empty());
            } else {
                assert!(
                    out3.status.success(),
                    "clean reproduce of available A failed: {}",
                    String::from_utf8_lossy(&out3.stderr)
                );
                assert_eq!(verify_snapshot_checked(&cur3), Ok(Some(id_a.clone())));
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_readers_bind_nested_targets_and_fail_closed_when_outside_locked_cache() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("nested-and-unbindable");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2"]);

        // 1) Nested target inside `snapshots/` reached through `current`
        //    (`current -> snapshots/nested/s1`): both Rust (post-convergence `after_discovery`
        //    cache replacement) and Shell `verify` + `reproduce` (post-convergence `mktemp`
        //    cache replacement, using pure-POSIX CWD=FD8 without `/proc/self/fd`) stay bound
        //    to the locked old cache.
        let orig_s1 = std::fs::read_to_string(&manifests[0]).unwrap();
        let nested_old_m = format!("{orig_s1}# nested-locked-old\n");
        let nested_new_m = format!("{orig_s1}# nested-unlocked-new\n");

        let make_nested_cache = |root: &Path, corrupt: bool, mtext: &str| {
            let target = root.join("snapshots").join("nested").join(&ids[0]);
            let _ = write_fixture_files(&target, "s1");
            std::fs::write(target.join(MANIFEST_NAME), mtext).unwrap();
            if corrupt {
                std::fs::write(target.join("easylist.txt"), b"corrupt-nested\n").unwrap();
            }
            symlink(format!("snapshots/nested/{}", ids[0]), root.join("current")).unwrap();
        };

        let r_cache = rig.tmp.path().join("rust-nested");
        let r_old = rig.tmp.path().join("rust-nested.old");
        let r_seed = rig.tmp.path().join("rust-nested.seed");
        make_nested_cache(&r_cache, false, &nested_old_m);
        make_nested_cache(&r_seed, true, &nested_new_m);
        let mut r_opened = open_snapshot_with_all_hooks(
            &r_cache,
            true,
            || {},
            || {},
            || {
                std::fs::rename(&r_cache, &r_old).unwrap();
                std::fs::rename(&r_seed, &r_cache).unwrap();
            },
        )
        .expect("Rust must bind nested target through current to lock FD");
        ShellRig::verify_all_opened_lists(&mut r_opened, &ids[0]);

        let swap_bin = rig.tmp.path().join("nested-swap-bin");
        std::fs::create_dir_all(&swap_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), swap_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &swap_bin.join("mktemp"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ ! -f \"$SWAP_FLAG\" ]; then\n",
                "  : > \"$SWAP_FLAG\"\n",
                "  /usr/bin/mv \"$SWAP_CACHE\" \"$SWAP_OLD\"\n",
                "  /usr/bin/mv \"$SWAP_SEED\" \"$SWAP_CACHE\"\n",
                "fi\n",
                "exec /usr/bin/mktemp \"$@\"\n",
            ),
        );

        let sv_cache = rig.tmp.path().join("sh-nested-ver");
        let sv_old = rig.tmp.path().join("sh-nested-ver.old");
        let sv_seed = rig.tmp.path().join("sh-nested-ver.seed");
        make_nested_cache(&sv_cache, false, &nested_old_m);
        make_nested_cache(&sv_seed, true, &nested_new_m);
        let sv_flag = rig.tmp.path().join("sh-nested-ver.flag");
        let sv_out = rig.run(
            &sv_cache,
            Some(&swap_bin),
            &[
                ("SWAP_FLAG", sv_flag.to_str().unwrap()),
                ("SWAP_CACHE", sv_cache.to_str().unwrap()),
                ("SWAP_OLD", sv_old.to_str().unwrap()),
                ("SWAP_SEED", sv_seed.to_str().unwrap()),
            ],
            &["verify", sv_cache.join("current").to_str().unwrap()],
        );
        assert!(sv_flag.exists());
        assert!(
            sv_out.status.success(),
            "shell verify failed on nested target through current: {}",
            String::from_utf8_lossy(&sv_out.stderr)
        );

        let sr_cache = rig.tmp.path().join("sh-nested-rep");
        let sr_old = rig.tmp.path().join("sh-nested-rep.old");
        let sr_seed = rig.tmp.path().join("sh-nested-rep.seed");
        let sr_target = rig.tmp.path().join("sh-nested-target");
        make_nested_cache(&sr_cache, false, &nested_old_m);
        make_nested_cache(&sr_seed, false, &nested_new_m);
        let sr_flag = rig.tmp.path().join("sh-nested-rep.flag");
        let sr_out = rig.run(
            &sr_target,
            Some(&swap_bin),
            &[
                ("SWAP_FLAG", sr_flag.to_str().unwrap()),
                ("SWAP_CACHE", sr_cache.to_str().unwrap()),
                ("SWAP_OLD", sr_old.to_str().unwrap()),
                ("SWAP_SEED", sr_seed.to_str().unwrap()),
            ],
            &[
                "reproduce",
                sr_cache.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(sr_flag.exists());
        assert!(
            sr_out.status.success(),
            "shell reproduce failed on nested target through current: {}",
            String::from_utf8_lossy(&sr_out.stderr)
        );
        let pub_m =
            std::fs::read_to_string(sr_target.join("snapshots").join(&ids[0]).join(MANIFEST_NAME)).unwrap();
        assert!(
            pub_m.contains("# nested-locked-old"),
            "shell reproduce read recreated nested cache instead of locked FD 8: {pub_m}"
        );

        // 2) Unbindable managed target (`cache/current -> /tmp/outside-standalone`): both Rust
        //    and Shell fail closed clearly instead of opening an unbound path under a false lock.
        let outside = rig.tmp.path().join("outside-standalone");
        let _ = write_fixture_files(&outside, "s2");
        std::fs::write(
            outside.join(MANIFEST_NAME),
            std::fs::read_to_string(&manifests[1]).unwrap(),
        )
        .unwrap();
        let bad_cache = rig.tmp.path().join("bad-external-cur");
        std::fs::create_dir_all(bad_cache.join("snapshots")).unwrap();
        symlink(&outside, bad_cache.join("current")).unwrap();

        let r_err = open_snapshot(&bad_cache, true)
            .err()
            .expect("Rust must reject managed current pointing outside locked cache");
        assert!(
            r_err.contains("cannot bind managed snapshot target"),
            "unexpected Rust error: {r_err}"
        );
        let sv_bad = rig.run(
            &bad_cache,
            None,
            &[],
            &["verify", bad_cache.join("current").to_str().unwrap()],
        );
        assert!(!sv_bad.status.success());
        assert!(
            String::from_utf8_lossy(&sv_bad.stderr).contains("cannot bind managed snapshot target"),
            "unexpected shell verify stderr: {}",
            String::from_utf8_lossy(&sv_bad.stderr)
        );
        let sr_bad = rig.repro(
            &rig.tmp.path().join("bad-ext-target"),
            &bad_cache.join("current").join(MANIFEST_NAME),
        );
        assert!(!sr_bad.status.success());
        assert!(
            String::from_utf8_lossy(&sr_bad.stderr).contains("cannot bind managed snapshot target"),
            "unexpected shell reproduce stderr: {}",
            String::from_utf8_lossy(&sr_bad.stderr)
        );

        // 3) Legitimate documented layouts remain preserved:
        //    (a) cache root with legacy flat snapshot files alongside `snapshots/` (no `current`)
        //    (b) real directory literally named `current` beside `snapshots/`
        let legacy_root = rig.tmp.path().join("legacy-with-snaps");
        std::fs::create_dir_all(legacy_root.join("snapshots")).unwrap();
        let _ = write_fixture_files(&legacy_root, "s1");
        std::fs::write(legacy_root.join(MANIFEST_NAME), &orig_s1).unwrap();
        assert_eq!(verify_snapshot_checked(&legacy_root), Ok(Some(ids[0].clone())));
        assert!(
            rig.run(
                &legacy_root,
                None,
                &[],
                &["verify", legacy_root.to_str().unwrap()]
            )
            .status
            .success()
        );

        let real_cur_cache = rig.tmp.path().join("real-dir-current");
        std::fs::create_dir_all(real_cur_cache.join("snapshots")).unwrap();
        let real_cur = real_cur_cache.join("current");
        let _ = write_fixture_files(&real_cur, "s1");
        std::fs::write(real_cur.join(MANIFEST_NAME), &orig_s1).unwrap();
        assert_eq!(verify_snapshot_checked(&real_cur), Ok(Some(ids[0].clone())));
        assert!(
            rig.run(
                &real_cur_cache,
                None,
                &[],
                &["verify", real_cur.to_str().unwrap()],
            )
            .status
            .success()
        );
    }

    #[cfg(target_os = "linux")]
    fn spawn_contending_publisher(
        rig: &ShellRig,
        flock_bin: &Path,
        cache: &Path,
        manifest: &Path,
        s1_dir: &Path,
        label: &str,
    ) -> std::thread::JoinHandle<std::process::Output> {
        let marker = rig.tmp.path().join(format!("contend-marker-{label}"));
        let state = rig.tmp.path().join(format!("contend-state-{label}"));
        let t = rig.spawn_shell(
            cache,
            flock_bin,
            None,
            &[
                ("FLOCK_MARKER", marker.to_str().unwrap()),
                ("FLOCK_STATE", state.to_str().unwrap()),
            ],
            &["reproduce", manifest.to_str().unwrap()],
        );
        ShellRig::wait_for_path(&marker, label);
        assert_eq!(
            std::fs::read_to_string(&state).unwrap().trim(),
            "contended",
            "[{label}] publisher did not contend on snapshots/ lock"
        );
        assert!(
            s1_dir.exists(),
            "[{label}] publisher pruned s1 while reader held shared lock"
        );
        t
    }

    #[cfg(target_os = "linux")]
    fn create_nested_snapshot(cache: &Path, id: &str, tag: &str, manifest_text: &str) -> PathBuf {
        let nested = cache.join("snapshots").join("nested").join(id);
        let _ = write_fixture_files(&nested, tag);
        std::fs::write(nested.join(MANIFEST_NAME), manifest_text).unwrap();
        nested
    }

    #[cfg(target_os = "linux")]
    struct ModeGuard(Vec<PathBuf>);

    #[cfg(target_os = "linux")]
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            for p in self.0.iter().rev() {
                drop(std::fs::set_permissions(
                    p,
                    std::fs::Permissions::from_mode(0o755),
                ));
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_nested_snapshot_paths_acquire_shared_lock_and_contend_with_publisher() {
        use std::os::unix::fs::PermissionsExt;

        let rig = ShellRig::new("direct-nested-lock");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let orig_s1 = std::fs::read_to_string(&manifests[0]).unwrap();
        let flock_bin = rig.install_flock_probe("nested-flock-bin");

        // 1) Discovery unit assertions across direct nested, missing nested, backup, nested-cache,
        //    standalone, and 0555 read-only standalone paths.
        let disc = rig.tmp.path().join("disc-cache");
        rig.seed_legacy_cache(&disc, &ids, &["s1", "s2", "s3"]);
        let disc_snaps = std::fs::canonicalize(disc.join("snapshots")).unwrap();
        let disc_nested = create_nested_snapshot(&disc, &ids[0], "s1", &orig_s1);
        let disc_rep = disc
            .join("snapshots")
            .join(format!(".replacing.{}.prior", ids[0]))
            .join("old");
        std::fs::create_dir_all(&disc_rep).unwrap();
        assert_eq!(
            find_snapshots_lock_dir_in(&disc_nested, rig.tmp.path()),
            Some(disc_snaps.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(Path::new("."), &disc_nested),
            Some(disc_snaps.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(
                &disc.join("snapshots").join("nested").join("missing"),
                rig.tmp.path()
            ),
            Some(disc_snaps.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(
                &disc.join("snapshots").join("nested").join("current"),
                rig.tmp.path()
            ),
            Some(disc_snaps.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(&disc_rep, rig.tmp.path()),
            Some(disc_snaps)
        );
        assert_eq!(
            find_snapshots_lock_dir_in(&disc.join("not-a-snapshot"), rig.tmp.path()),
            None
        );

        let inner_cache = rig.tmp.path().join("outer").join("snapshots").join("nested");
        rig.seed_legacy_cache(&inner_cache, &ids, &["s1", "s2", "s3"]);
        let inner_lock = std::fs::canonicalize(inner_cache.join("snapshots")).unwrap();
        let inner_deep = inner_cache.join("snapshots").join("deep").join(&ids[0]);
        std::fs::create_dir_all(&inner_deep).unwrap();
        assert_eq!(
            find_snapshots_lock_dir_in(&inner_cache, rig.tmp.path()),
            Some(inner_lock.clone())
        );
        assert_eq!(
            find_snapshots_lock_dir_in(&inner_deep, rig.tmp.path()),
            Some(inner_lock)
        );

        // 2) Live flock contention on direct `cache/snapshots/nested/<id>` from Rust, Shell verify,
        //    and Shell reproduce.
        let r_cache = rig.tmp.path().join("rust-direct-nested");
        rig.seed_legacy_cache(&r_cache, &ids, &["s1", "s2", "s3"]);
        let r_nested = create_nested_snapshot(&r_cache, &ids[0], "s1", &orig_s1);
        let r_s1 = r_cache.join("snapshots").join(&ids[0]);
        let mut r_pub = None;
        let mut r_opened = open_snapshot_with_hook(&r_nested, false, || {
            r_pub = Some(spawn_contending_publisher(
                &rig,
                &flock_bin,
                &r_cache,
                &manifests[3],
                &r_s1,
                "rust-direct-nested",
            ));
        })
        .unwrap();
        let r_pub_out = r_pub.unwrap().join().unwrap();
        assert!(
            r_pub_out.status.success(),
            "{}",
            String::from_utf8_lossy(&r_pub_out.stderr)
        );
        assert!(!r_s1.exists(), "publisher did not prune s1 after Rust unlock");
        ShellRig::verify_all_opened_lists(&mut r_opened, &ids[0]);

        let pause_bin = rig.tmp.path().join("nested-pause-bin");
        std::fs::create_dir_all(&pause_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), pause_bin.join("curl")).unwrap();
        let pause_script = concat!(
            "#!/bin/sh\nset -eu\n",
            "if [ -n \"${PAUSE_AT:-}\" ] && [ ! -f \"$PAUSE_AT\" ]; then\n",
            "  : > \"$PAUSE_AT\"\n",
            "  while [ ! -f \"$PAUSE_GO\" ]; do sleep 0.01; done\n",
            "fi\n",
        );
        ShellRig::write_exec(
            &pause_bin.join("sha256sum"),
            &format!("{pause_script}exec /usr/bin/sha256sum \"$@\"\n"),
        );
        ShellRig::write_exec(
            &pause_bin.join("tr"),
            &format!("{pause_script}exec /usr/bin/tr \"$@\"\n"),
        );

        let v_cache = rig.tmp.path().join("ver-direct-nested");
        rig.seed_legacy_cache(&v_cache, &ids, &["s1", "s2", "s3"]);
        let v_nested = create_nested_snapshot(&v_cache, &ids[0], "s1", &orig_s1);
        let v_s1 = v_cache.join("snapshots").join(&ids[0]);
        let v_pause = rig.tmp.path().join("ver-nested.pause");
        let v_go = rig.tmp.path().join("ver-nested.go");
        let v_reader = rig.spawn_shell(
            &v_cache,
            &pause_bin,
            None,
            &[
                ("PAUSE_AT", v_pause.to_str().unwrap()),
                ("PAUSE_GO", v_go.to_str().unwrap()),
            ],
            &["verify", v_nested.to_str().unwrap()],
        );
        ShellRig::wait_for_path(&v_pause, "shell verify paused under lock");
        let v_pub = spawn_contending_publisher(
            &rig,
            &flock_bin,
            &v_cache,
            &manifests[3],
            &v_s1,
            "shell-verify-direct-nested",
        );
        std::fs::write(&v_go, b"go").unwrap();
        let v_read_out = v_reader.join().unwrap();
        let v_pub_out = v_pub.join().unwrap();
        assert!(
            v_read_out.status.success(),
            "shell verify failed: {}",
            String::from_utf8_lossy(&v_read_out.stderr)
        );
        assert!(
            v_pub_out.status.success(),
            "publisher failed: {}",
            String::from_utf8_lossy(&v_pub_out.stderr)
        );
        assert!(!v_s1.exists());

        let rep_src = rig.tmp.path().join("rep-direct-nested-src");
        let rep_dst = rig.tmp.path().join("rep-direct-nested-dst");
        rig.seed_legacy_cache(&rep_src, &ids, &["s1", "s2", "s3"]);
        let rep_nested = create_nested_snapshot(&rep_src, &ids[0], "s1", &orig_s1);
        let rep_s1 = rep_src.join("snapshots").join(&ids[0]);
        let rep_pause = rig.tmp.path().join("rep-nested.pause");
        let rep_go = rig.tmp.path().join("rep-nested.go");
        let rep_reader = rig.spawn_shell(
            &rep_dst,
            &pause_bin,
            None,
            &[
                ("PAUSE_AT", rep_pause.to_str().unwrap()),
                ("PAUSE_GO", rep_go.to_str().unwrap()),
            ],
            &["reproduce", rep_nested.join(MANIFEST_NAME).to_str().unwrap()],
        );
        ShellRig::wait_for_path(&rep_pause, "shell reproduce paused under lock");
        let rep_pub = spawn_contending_publisher(
            &rig,
            &flock_bin,
            &rep_src,
            &manifests[3],
            &rep_s1,
            "shell-reproduce-direct-nested",
        );
        std::fs::write(&rep_go, b"go").unwrap();
        let rep_read_out = rep_reader.join().unwrap();
        let rep_pub_out = rep_pub.join().unwrap();
        assert!(
            rep_read_out.status.success(),
            "shell reproduce failed: {}",
            String::from_utf8_lossy(&rep_read_out.stderr)
        );
        assert!(
            rep_pub_out.status.success(),
            "publisher failed: {}",
            String::from_utf8_lossy(&rep_pub_out.stderr)
        );
        assert!(!rep_s1.exists());
        assert_eq!(
            verify_snapshot_checked(&rep_dst.join("current")),
            Ok(Some(ids[0].clone()))
        );

        // 3) Standalone and 0555 read-only modes remain preserved (both standalone and read-only
        //    managed nested snapshot).
        let ro_standalone = rig.tmp.path().join("ro-standalone");
        let _ = write_fixture_files(&ro_standalone, "s1");
        std::fs::write(ro_standalone.join(MANIFEST_NAME), &orig_s1).unwrap();
        let ro_managed = rig.tmp.path().join("ro-managed");
        let ro_nested = create_nested_snapshot(&ro_managed, &ids[0], "s1", &orig_s1);
        std::os::unix::fs::symlink(format!("snapshots/nested/{}", ids[0]), ro_managed.join("current"))
            .unwrap();
        let ro_dirs = vec![
            ro_standalone.clone(),
            ro_managed.clone(),
            ro_managed.join("snapshots"),
            ro_managed.join("snapshots").join("nested"),
            ro_nested.clone(),
        ];
        let _mode_guard = ModeGuard(ro_dirs.clone());
        for d in ro_dirs.iter().rev() {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        assert_eq!(find_snapshots_lock_dir_in(&ro_standalone, rig.tmp.path()), None);
        assert_eq!(
            find_snapshots_lock_dir_in(&ro_nested, rig.tmp.path()),
            Some(std::fs::canonicalize(ro_managed.join("snapshots")).unwrap())
        );
        assert_eq!(verify_snapshot_checked(&ro_standalone), Ok(Some(ids[0].clone())));
        assert_eq!(verify_snapshot_checked(&ro_nested), Ok(Some(ids[0].clone())));
        assert!(
            rig.run(
                &ro_standalone,
                None,
                &[],
                &["verify", ro_standalone.to_str().unwrap()]
            )
            .status
            .success()
        );
        assert!(
            rig.run(&ro_managed, None, &[], &["verify", ro_nested.to_str().unwrap()])
                .status
                .success()
        );
        let ro_dst = rig.tmp.path().join("ro-standalone-dst");
        assert!(
            rig.repro(&ro_dst, &ro_standalone.join(MANIFEST_NAME))
                .status
                .success()
        );
        assert_eq!(
            verify_snapshot_checked(&ro_dst.join("current")),
            Ok(Some(ids[0].clone()))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pruning_and_recovery_agree_on_verified_manifest_identity_in_mismatched_replacing_dir() {
        use std::os::unix::fs::symlink;

        let rig = ShellRig::new("replacing-manifest-id");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let (id_a, id_b) = (&ids[0], &ids[1]);

        // 1) B is current while A's ONLY verified backup lives in `.replacing.<B>.prior/old`.
        //    Pruning must classify it under actual verified manifest ID `A` (keeping it despite B
        //    being current, preferring it over a newer manifest-only `.replacing.<A>.partial`,
        //    discarding corrupt/symlinked debris, retaining it while within keep=3 distinct IDs,
        //    and expiring it cleanly once a 4th distinct ID arrives).
        let c1 = rig.tmp.path().join("c1");
        let snaps1 = c1.join("snapshots");
        assert!(rig.repro(&c1, &manifests[0]).status.success());
        assert!(rig.repro(&c1, &manifests[1]).status.success());
        let rep_b_prior = snaps1.join(format!(".replacing.{id_b}.prior"));
        std::fs::create_dir_all(&rep_b_prior).unwrap();
        std::fs::rename(snaps1.join(id_a), rep_b_prior.join("old")).unwrap();

        let rep_a_partial = snaps1.join(format!(".replacing.{id_a}.partial"));
        let _ = write_fixture_files(&rep_a_partial.join("old"), "s1");
        std::fs::copy(&manifests[0], rep_a_partial.join("old").join(MANIFEST_NAME)).unwrap();
        std::fs::write(rep_a_partial.join("old").join("easylist.txt"), b"damaged\n").unwrap();

        let rep_a_garbage = snaps1.join(format!(".replacing.{id_a}.garbage"));
        std::fs::create_dir_all(rep_a_garbage.join("old")).unwrap();
        std::fs::write(rep_a_garbage.join("old").join(MANIFEST_NAME), b"not-a-manifest\n").unwrap();

        let rep_a_sym = snaps1.join(format!(".replacing.{id_a}.symlink"));
        symlink(rep_b_prior.file_name().unwrap(), &rep_a_sym).unwrap();

        set_mtime(&rep_b_prior, 1_700_000_100);
        set_mtime(&rep_a_partial, 1_700_000_150);
        set_mtime(&rep_a_garbage, 1_700_000_160);
        set_mtime(&snaps1.join(id_b), 1_700_000_200);

        let repub_b = rig.repro(&c1, &manifests[1]);
        assert!(
            repub_b.status.success(),
            "{}",
            String::from_utf8_lossy(&repub_b.stderr)
        );
        assert!(
            rep_b_prior.exists(),
            ".replacing.<B>.prior/old (verified manifest A) was deleted while B was current"
        );
        assert!(
            !rep_a_partial.exists(),
            "newer manifest-only backup for A should be pruned in favor of verified .replacing.<B>.prior"
        );
        assert!(
            !rep_a_garbage.exists(),
            "corrupt .replacing debris was not pruned"
        );
        assert!(
            std::fs::symlink_metadata(&rep_a_sym).is_err(),
            "symlinked .replacing entry was not pruned"
        );
        assert_eq!(
            verify_snapshot_checked(&rep_b_prior.join("old")),
            Ok(Some(id_a.clone()))
        );

        assert!(rig.repro(&c1, &manifests[2]).status.success());
        set_mtime(&snaps1.join(&ids[2]), 1_700_000_300);
        assert!(
            rep_b_prior.exists(),
            ".replacing.<B>.prior (id A) expired prematurely within keep=3 distinct IDs"
        );

        assert!(rig.repro(&c1, &manifests[3]).status.success());
        assert!(
            !rep_b_prior.exists(),
            ".replacing.<B>.prior (id A) did not expire once outside keep=3 distinct IDs"
        );

        // 2) After surviving B's republication, `.replacing.<B>.prior/old` promotes offline when
        //    `current` dangles at `snapshots/A` (even when upstream curl is unavailable).
        let c2 = rig.tmp.path().join("c2");
        let snaps2 = c2.join("snapshots");
        let cur2 = c2.join("current");
        assert!(rig.repro(&c2, &manifests[0]).status.success());
        assert!(rig.repro(&c2, &manifests[1]).status.success());
        let rep2 = snaps2.join(format!(".replacing.{id_b}.prior"));
        std::fs::create_dir_all(&rep2).unwrap();
        std::fs::rename(snaps2.join(id_a), rep2.join("old")).unwrap();
        assert!(rig.repro(&c2, &manifests[1]).status.success());
        assert!(rep2.exists());
        std::fs::remove_file(&cur2).unwrap();
        symlink(format!("snapshots/{id_a}"), &cur2).unwrap();
        let offline_bin = rig.tmp.path().join("offline-curl-bin");
        std::fs::create_dir_all(&offline_bin).unwrap();
        ShellRig::write_exec(&offline_bin.join("curl"), "#!/bin/sh\nexit 1\n");
        let rec2_offline = rig.run(
            &c2,
            Some(&offline_bin),
            &[],
            &["reproduce", cur2.join(MANIFEST_NAME).to_str().unwrap()],
        );
        assert!(
            !rec2_offline.status.success(),
            "offline reproduce unexpectedly succeeded without curl"
        );
        assert_eq!(
            verify_snapshot_checked(&cur2),
            Ok(Some(id_a.clone())),
            "recovery did not promote verified .replacing.<B>.prior/old offline"
        );
        assert!(!rep2.exists(), "promoted .replacing.<B>.prior was not cleaned up");
        let rec2 = rig.repro(&c2, &cur2.join(MANIFEST_NAME));
        assert!(rec2.status.success(), "{}", String::from_utf8_lossy(&rec2.stderr));
        assert_eq!(verify_snapshot_checked(&cur2), Ok(Some(id_a.clone())));

        // 3) Manifest-only fallback in `.replacing.<B>.manifestonly/old` (valid HTTPS manifest A,
        //    damaged list) also survives B's republication and enables recovery re-fetch of A.
        let c3 = rig.tmp.path().join("c3");
        let snaps3 = c3.join("snapshots");
        let cur3 = c3.join("current");
        assert!(rig.repro(&c3, &manifests[0]).status.success());
        assert!(rig.repro(&c3, &manifests[1]).status.success());
        std::fs::write(snaps3.join(id_a).join("easylist.txt"), b"damaged-m\n").unwrap();
        let rep3 = snaps3.join(format!(".replacing.{id_b}.manifestonly"));
        std::fs::create_dir_all(&rep3).unwrap();
        std::fs::rename(snaps3.join(id_a), rep3.join("old")).unwrap();
        assert!(rig.repro(&c3, &manifests[1]).status.success());
        assert!(
            rep3.exists(),
            "manifest-only .replacing.<B>.manifestonly (id A) was deleted while B was current"
        );
        std::fs::remove_file(&cur3).unwrap();
        symlink(format!("snapshots/{id_a}"), &cur3).unwrap();
        let rec3 = rig.repro(&c3, &cur3.join(MANIFEST_NAME));
        assert!(rec3.status.success(), "{}", String::from_utf8_lossy(&rec3.stderr));
        assert_eq!(verify_snapshot_checked(&cur3), Ok(Some(id_a.clone())));
        assert!(!rep3.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_promotion_after_snapshots_detach_cleans_only_original_staging_and_stat_symlink_fails_closed() {
        let rig = ShellRig::new("detach-promo-and-stat");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2"]);
        let id_a = &ids[0];

        // 1) Durable E2E for failed promotion cleanup after `snapshots/` detaches right before
        //    `promote_verified_backup_locked`'s final `check_root_snapshots_coherent`, exercised
        //    under both `/bin/sh` (dash) and `bash`.
        let detach_bin = rig.tmp.path().join("detach-stat-bin");
        std::fs::create_dir_all(&detach_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), detach_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &detach_bin.join("stat"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ ! -f \"$DETACH_FLAG\" ]; then\n",
                "  for rs in \"$DETACH_CACHE/snapshots\"/.staging.recover.*; do\n",
                "    if [ -f \"$rs/firehol-level1.netset\" ]; then\n",
                "      rs_name=${rs##*/}\n",
                "      : > \"$DETACH_FLAG\"\n",
                "      printf '%s\\n' \"$rs_name\" > \"$DETACH_NAME\"\n",
                "      /usr/bin/mv \"$DETACH_CACHE/snapshots\" \"$DETACH_CACHE/snapshots.moved\"\n",
                "      /usr/bin/mkdir -p \"$DETACH_CACHE/snapshots/$rs_name\"\n",
                "      printf 'do-not-delete\\n' > \"$DETACH_CACHE/snapshots/$rs_name/keep.txt\"\n",
                "      break\n",
                "    fi\n",
                "  done\n",
                "fi\n",
                "exec /usr/bin/stat \"$@\"\n",
            ),
        );

        for (label, shell_bin) in [("dash", "/bin/sh"), ("bash", "bash")] {
            let cache = rig.tmp.path().join(format!("detach-{label}"));
            let snaps = cache.join("snapshots");
            let cur = cache.join("current");
            assert!(rig.repro(&cache, &manifests[0]).status.success());
            let rep = snaps.join(format!(".replacing.{id_a}.intact"));
            std::fs::create_dir_all(&rep).unwrap();
            std::fs::rename(snaps.join(id_a), rep.join("old")).unwrap();
            assert!(!cur.exists());

            let flag = rig.tmp.path().join(format!("detach-{label}.flag"));
            let name_file = rig.tmp.path().join(format!("detach-{label}.name"));
            let out = rig.run_with_shell(
                shell_bin,
                &cache,
                Some(&detach_bin),
                &[
                    ("DETACH_CACHE", cache.to_str().unwrap()),
                    ("DETACH_FLAG", flag.to_str().unwrap()),
                    ("DETACH_NAME", name_file.to_str().unwrap()),
                ],
                &["reproduce", cur.join(MANIFEST_NAME).to_str().unwrap()],
            );
            assert!(flag.exists(), "[{label}] promotion detach hook did not fire");
            let rs_name = std::fs::read_to_string(&name_file).unwrap().trim().to_string();
            assert!(!rs_name.is_empty(), "[{label}] missing staged recovery name");
            assert!(
                !out.status.success(),
                "[{label}] reproduce succeeded after snapshots/ detached before promotion"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("snapshots directory detached from original cache root"),
                "[{label}] unexpected stderr: {stderr}"
            );
            assert!(
                !cache.join("snapshots.moved").join(&rs_name).exists(),
                "[{label}] original recovery staging leaked inside moved snapshots/"
            );
            assert_eq!(
                std::fs::read_to_string(cache.join("snapshots").join(&rs_name).join("keep.txt")).unwrap(),
                "do-not-delete\n",
                "[{label}] same-named replacement staging directory was modified or deleted"
            );
            assert_eq!(
                verify_snapshot_checked(
                    &cache
                        .join("snapshots.moved")
                        .join(format!(".replacing.{id_a}.intact"))
                        .join("old")
                ),
                Ok(Some(id_a.clone()))
            );
        }

        // 2) Deterministic fail-closed test for `fd_stat_id`: if `stat ... -` reports a symlink
        //    identity (e.g., `/dev/stdin`) or any non-directory / malformed dev:ino value, verify,
        //    managed reproduce, and publish all fail closed with zero curl calls and zero mutation.
        let bad_stat_bin = rig.tmp.path().join("bad-stat-bin");
        std::fs::create_dir_all(&bad_stat_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), bad_stat_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &bad_stat_bin.join("stat"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  if [ \"$a\" = \"-\" ]; then\n",
                "    printf '%s\\n' \"$FAKE_STDIN_STAT\"\n",
                "    exit 0\n",
                "  fi\n",
                "done\n",
                "exec /usr/bin/stat \"$@\"\n",
            ),
        );

        let c_stat = rig.tmp.path().join("stat-fail-closed");
        assert!(rig.repro(&c_stat, &manifests[0]).status.success());
        std::fs::write(&rig.curl_log, b"").unwrap();

        for fake in ["symbolic link:5:999", "regular file:5:999", "directory:bad:ino"] {
            let v_out = rig.run(
                &c_stat,
                Some(&bad_stat_bin),
                &[("FAKE_STDIN_STAT", fake)],
                &["verify", c_stat.join("current").to_str().unwrap()],
            );
            assert!(!v_out.status.success(), "verify accepted fake stdin stat {fake}");
            assert!(
                String::from_utf8_lossy(&v_out.stderr).contains("could not inspect"),
                "unexpected verify stderr for {fake}: {}",
                String::from_utf8_lossy(&v_out.stderr)
            );
        }

        let rep_read = rig.run(
            &c_stat,
            Some(&bad_stat_bin),
            &[("FAKE_STDIN_STAT", "symbolic link:5:999")],
            &[
                "reproduce",
                c_stat.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(!rep_read.status.success());
        assert!(String::from_utf8_lossy(&rep_read.stderr).contains("could not inspect"));

        let rep_pub = rig.run(
            &c_stat,
            Some(&bad_stat_bin),
            &[("FAKE_STDIN_STAT", "symbolic link:5:999")],
            &["reproduce", manifests[1].to_str().unwrap()],
        );
        assert!(!rep_pub.status.success());
        assert!(String::from_utf8_lossy(&rep_pub.stderr).contains("could not inspect"));
        assert!(
            std::fs::read_to_string(&rig.curl_log).unwrap().is_empty(),
            "fail-closed stat check still invoked curl"
        );
        assert_eq!(
            verify_snapshot_checked(&c_stat.join("current")),
            Ok(Some(id_a.clone()))
        );
        assert!(matching_entries(&c_stat.join("snapshots"), ".staging.").is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reparented_current_after_convergence_fails_closed_for_verify_and_reproduce() {
        let rig = ShellRig::new("reparent-current");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2"]);
        let orig_s1 = std::fs::read_to_string(&manifests[0]).unwrap();
        let orig_s2 = std::fs::read_to_string(&manifests[1]).unwrap();

        let make_real_cur_cache = |root: &Path, tag: &str, mtext: &str| {
            std::fs::create_dir_all(root.join("snapshots")).unwrap();
            let cur = root.join("current");
            let _ = write_fixture_files(&cur, tag);
            std::fs::write(cur.join(MANIFEST_NAME), mtext).unwrap();
        };

        // Normal (non-reparented) real-dir `current` beside `snapshots/` succeeds in verify and
        // reproduce.
        let normal = rig.tmp.path().join("normal-real-cur");
        make_real_cur_cache(&normal, "s1", &orig_s1);
        let normal_ver = rig.run(
            &normal,
            None,
            &[],
            &["verify", normal.join("current").to_str().unwrap()],
        );
        assert!(
            normal_ver.status.success(),
            "normal real-dir current verify failed: {}",
            String::from_utf8_lossy(&normal_ver.stderr)
        );
        let normal_dst = rig.tmp.path().join("normal-dst");
        let normal_rep = rig.repro(&normal_dst, &normal.join("current").join(MANIFEST_NAME));
        assert!(
            normal_rep.status.success(),
            "normal real-dir current reproduce failed: {}",
            String::from_utf8_lossy(&normal_rep.stderr)
        );
        assert_eq!(
            verify_snapshot_checked(&normal_dst.join("current")),
            Ok(Some(ids[0].clone()))
        );

        // Hook fires immediately after `anchor_target_on_fd8` checks `stat ../current`, moving
        // `cache_a/snapshots` under `cache_b` (which owns a different valid `current` directory).
        let reparent_bin = rig.tmp.path().join("reparent-stat-bin");
        std::fs::create_dir_all(&reparent_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), reparent_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &reparent_bin.join("stat"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "hit=0\n",
                "for a in \"$@\"; do [ \"$a\" = \"../current\" ] && hit=1; done\n",
                "out=$(/usr/bin/stat \"$@\")\n",
                "if [ \"$hit\" -eq 1 ] && [ ! -f \"$REPARENT_FLAG\" ]; then\n",
                "  : > \"$REPARENT_FLAG\"\n",
                "  /usr/bin/mv \"$REPARENT_SRC\" \"$REPARENT_DST\"\n",
                "fi\n",
                "printf '%s\\n' \"$out\"\n",
            ),
        );

        // 1) `verify` must fail closed instead of verifying cache_b's `current` (s2).
        let va = rig.tmp.path().join("ver-a");
        let vb = rig.tmp.path().join("ver-b");
        make_real_cur_cache(&va, "s1", &orig_s1);
        let _ = write_fixture_files(&vb.join("current"), "s2");
        std::fs::write(vb.join("current").join(MANIFEST_NAME), &orig_s2).unwrap();
        let v_flag = rig.tmp.path().join("ver-reparent.flag");
        let v_out = rig.run(
            &va,
            Some(&reparent_bin),
            &[
                ("REPARENT_FLAG", v_flag.to_str().unwrap()),
                ("REPARENT_SRC", va.join("snapshots").to_str().unwrap()),
                ("REPARENT_DST", vb.join("snapshots").to_str().unwrap()),
            ],
            &["verify", va.join("current").to_str().unwrap()],
        );
        assert!(v_flag.exists(), "verify reparent hook did not fire");
        assert!(
            !v_out.status.success(),
            "verify unexpectedly accepted reparented parent's current: {}",
            String::from_utf8_lossy(&v_out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&v_out.stderr).contains("snapshot directory changed before verification"),
            "unexpected verify stderr: {}",
            String::from_utf8_lossy(&v_out.stderr)
        );

        // 2) `reproduce` must fail closed instead of reading cache_b's `current/MANIFEST.tsv` (s2).
        let ra = rig.tmp.path().join("rep-a");
        let rb = rig.tmp.path().join("rep-b");
        let r_dst = rig.tmp.path().join("rep-dst");
        make_real_cur_cache(&ra, "s1", &orig_s1);
        let _ = write_fixture_files(&rb.join("current"), "s2");
        std::fs::write(rb.join("current").join(MANIFEST_NAME), &orig_s2).unwrap();
        std::fs::write(&rig.curl_log, b"").unwrap();
        let r_flag = rig.tmp.path().join("rep-reparent.flag");
        let r_out = rig.run(
            &r_dst,
            Some(&reparent_bin),
            &[
                ("REPARENT_FLAG", r_flag.to_str().unwrap()),
                ("REPARENT_SRC", ra.join("snapshots").to_str().unwrap()),
                ("REPARENT_DST", rb.join("snapshots").to_str().unwrap()),
            ],
            &[
                "reproduce",
                ra.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(r_flag.exists(), "reproduce reparent hook did not fire");
        assert!(
            !r_out.status.success(),
            "reproduce unexpectedly read reparented parent's current"
        );
        assert!(
            String::from_utf8_lossy(&r_out.stderr).contains("manifest directory changed before reading"),
            "unexpected reproduce stderr: {}",
            String::from_utf8_lossy(&r_out.stderr)
        );
        assert!(
            std::fs::read_to_string(&rig.curl_log).unwrap().is_empty(),
            "reproduce fetched upstream after reparenting mismatch"
        );
        assert!(!r_dst.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inconclusive_backup_checks_preserve_potentially_complete_backups_until_cleared() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let rig = ShellRig::new("inconclusive-pruning");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let (id_a, id_b) = (&ids[0], &ids[1]);

        // 1) List-level transient verification failure (sha256sum tool error on backup dirs):
        //    A has older complete `.replacing.<A>.complete/old` + `.hold.<A>.saved` alongside a
        //    newer manifest-only `.replacing.<A>.partial/old`, genuinely corrupt debris, and
        //    symlinked `.replacing`/`.hold` entries.
        let c1 = rig.tmp.path().join("c1-list-err");
        let snaps1 = c1.join("snapshots");
        let cur1 = c1.join("current");
        assert!(rig.repro(&c1, &manifests[0]).status.success());
        assert!(rig.repro(&c1, &manifests[1]).status.success());

        let rep_complete = snaps1.join(format!(".replacing.{id_a}.complete"));
        std::fs::create_dir_all(&rep_complete).unwrap();
        std::fs::rename(snaps1.join(id_a), rep_complete.join("old")).unwrap();

        let hold_saved = snaps1.join(format!(".hold.{id_a}.saved"));
        let _ = write_fixture_files(&hold_saved, "s1");
        std::fs::copy(&manifests[0], hold_saved.join(MANIFEST_NAME)).unwrap();

        let rep_partial = snaps1.join(format!(".replacing.{id_a}.partial"));
        let _ = write_fixture_files(&rep_partial.join("old"), "s1");
        std::fs::copy(&manifests[0], rep_partial.join("old").join(MANIFEST_NAME)).unwrap();
        std::fs::write(rep_partial.join("old").join("easylist.txt"), b"damaged\n").unwrap();

        let rep_corrupt = snaps1.join(format!(".replacing.{id_a}.corrupt"));
        std::fs::create_dir_all(rep_corrupt.join("old")).unwrap();
        std::fs::write(rep_corrupt.join("old").join(MANIFEST_NAME), b"corrupt\n").unwrap();

        let rep_sym = snaps1.join(format!(".replacing.{id_a}.sym"));
        symlink(rep_complete.file_name().unwrap(), &rep_sym).unwrap();
        let hold_sym = snaps1.join(format!(".hold.{id_a}.sym"));
        symlink(hold_saved.file_name().unwrap(), &hold_sym).unwrap();

        set_mtime(&rep_complete, 1_700_000_100);
        set_mtime(&hold_saved, 1_700_000_100);
        set_mtime(&rep_partial, 1_700_000_150);
        set_mtime(&rep_corrupt, 1_700_000_160);
        set_mtime(&snaps1.join(id_b), 1_700_000_200);

        // Fail sha256sum operationally ONLY when verify_dir has entered the complete backup or hold.
        let fail_sha_bin = rig.tmp.path().join("fail-sha-backup");
        std::fs::create_dir_all(&fail_sha_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), fail_sha_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &fail_sha_bin.join("sha256sum"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "case \"$(pwd -P)\" in\n",
                "  */.replacing.*.complete/old | */.hold.*.saved) exit 1 ;;\n",
                "esac\n",
                "exec /usr/bin/sha256sum \"$@\"\n",
            ),
        );

        let repub_uncertain = rig.run(
            &c1,
            Some(&fail_sha_bin),
            &[],
            &["reproduce", manifests[1].to_str().unwrap()],
        );
        assert!(
            repub_uncertain.status.success(),
            "{}",
            String::from_utf8_lossy(&repub_uncertain.stderr)
        );
        assert!(
            rep_complete.exists(),
            "complete backup was discarded after operationally inconclusive verification"
        );
        assert!(
            hold_saved.exists(),
            "hold backup was discarded after operationally inconclusive verification"
        );
        assert!(
            rep_partial.exists(),
            "manifest-only fallback should wait while full check is inconclusive"
        );
        assert!(!rep_corrupt.exists(), "proved corrupt debris was not pruned");
        assert!(
            std::fs::symlink_metadata(&rep_sym).is_err(),
            "symlinked .replacing was not pruned"
        );
        assert!(
            std::fs::symlink_metadata(&hold_sym).is_err(),
            "symlinked .hold was not pruned"
        );

        let iconv = rig.bin.join("iconv");
        ShellRig::write_exec(
            &iconv,
            concat!(
                "#!/bin/sh\n",
                "case \"$(pwd -P)\" in */.replacing.*.complete/old | */.hold.*.saved)\n",
                "  echo 'iconv: error while reading the input: Input/output error' >&2; exit 1 ;;\n",
                "esac\nexec /usr/bin/iconv \"$@\"\n",
            ),
        );
        assert!(rig.repro(&c1, &manifests[1]).status.success());
        assert!(rep_complete.exists(), "iconv read error lost the complete backup");
        assert!(hold_saved.exists(), "iconv read error lost the hold");
        std::fs::remove_file(iconv).unwrap();

        // Once the transient error clears, republishing B prefers the complete backup and prunes
        // the newer manifest-only backup; offline recovery from `.replacing.<A>.complete/old` works.
        assert!(rig.repro(&c1, &manifests[1]).status.success());
        assert!(
            rep_complete.exists(),
            "complete backup disappeared after clearing error"
        );
        assert!(
            !rep_partial.exists(),
            "manifest-only backup was not pruned once complete backup verified"
        );
        assert!(hold_saved.exists());

        std::fs::remove_dir_all(&hold_saved).unwrap();
        std::fs::remove_file(&cur1).unwrap();
        symlink(format!("snapshots/{id_a}"), &cur1).unwrap();
        let offline_bin = rig.tmp.path().join("offline-curl-inc");
        std::fs::create_dir_all(&offline_bin).unwrap();
        ShellRig::write_exec(&offline_bin.join("curl"), "#!/bin/sh\nexit 1\n");
        let rec_off = rig.run(
            &c1,
            Some(&offline_bin),
            &[],
            &["reproduce", cur1.join(MANIFEST_NAME).to_str().unwrap()],
        );
        assert!(!rec_off.status.success());
        assert_eq!(verify_snapshot_checked(&cur1), Ok(Some(id_a.clone())));
        assert!(!rep_complete.exists());

        // 2) Manifest-level transient error (unreadable MANIFEST.tsv during classification across
        //    all prune passes + final keep=3 retention) preserves `.replacing.<B>.prior/old`,
        //    while proved corrupt debris is still pruned; clearing restores normal preference and
        //    keep=3 expiration.
        let c2 = rig.tmp.path().join("c2-manifest-err");
        let snaps2 = c2.join("snapshots");
        assert!(rig.repro(&c2, &manifests[0]).status.success());
        assert!(rig.repro(&c2, &manifests[1]).status.success());
        let rep_prior = snaps2.join(format!(".replacing.{id_b}.prior"));
        std::fs::create_dir_all(&rep_prior).unwrap();
        std::fs::rename(snaps2.join(id_a), rep_prior.join("old")).unwrap();
        let rep_prior_m = rep_prior.join("old").join(MANIFEST_NAME);

        let rep_p2 = snaps2.join(format!(".replacing.{id_a}.partial"));
        let _ = write_fixture_files(&rep_p2.join("old"), "s1");
        std::fs::copy(&manifests[0], rep_p2.join("old").join(MANIFEST_NAME)).unwrap();
        std::fs::write(rep_p2.join("old").join("easylist.txt"), b"damaged2\n").unwrap();

        let rep_bad2 = snaps2.join(format!(".replacing.{id_a}.bad"));
        std::fs::create_dir_all(rep_bad2.join("old")).unwrap();
        std::fs::write(rep_bad2.join("old").join(MANIFEST_NAME), b"not-valid\n").unwrap();

        set_mtime(&rep_prior, 1_700_000_100);
        set_mtime(&rep_p2, 1_700_000_150);
        set_mtime(&rep_bad2, 1_700_000_160);
        set_mtime(&snaps2.join(id_b), 1_700_000_200);

        std::fs::set_permissions(&rep_prior_m, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable_enforced = std::fs::File::open(&rep_prior_m).is_err();
        if unreadable_enforced {
            let repub_m = rig.repro(&c2, &manifests[1]);
            assert!(
                repub_m.status.success(),
                "{}",
                String::from_utf8_lossy(&repub_m.stderr)
            );
            assert!(
                rep_prior.exists(),
                "unreadable manifest caused .replacing.<B>.prior to be classified as debris and deleted"
            );
            assert!(!rep_bad2.exists(), "corrupt debris was not pruned");
            assert!(rig.repro(&c2, &manifests[2]).status.success());
            assert!(rig.repro(&c2, &manifests[3]).status.success());
            assert!(
                rep_prior.exists(),
                "uncertain .replacing.<B>.prior was dropped during final retention before error cleared"
            );
        }
        std::fs::set_permissions(&rep_prior_m, std::fs::Permissions::from_mode(0o644)).unwrap();

        // After clearing the manifest error on a clean B+A cache, normal preference + keep=3 work.
        let c3 = rig.tmp.path().join("c3-clear-and-keep3");
        let snaps3 = c3.join("snapshots");
        assert!(rig.repro(&c3, &manifests[0]).status.success());
        assert!(rig.repro(&c3, &manifests[1]).status.success());
        let rep3 = snaps3.join(format!(".replacing.{id_b}.prior"));
        std::fs::create_dir_all(&rep3).unwrap();
        std::fs::rename(snaps3.join(id_a), rep3.join("old")).unwrap();
        set_mtime(&rep3, 1_700_000_100);
        set_mtime(&snaps3.join(id_b), 1_700_000_200);
        assert!(rig.repro(&c3, &manifests[1]).status.success());
        assert!(rep3.exists());
        assert!(rig.repro(&c3, &manifests[2]).status.success());
        set_mtime(&snaps3.join(&ids[2]), 1_700_000_300);
        assert!(rep3.exists(), "A expired prematurely within keep=3");
        assert!(rig.repro(&c3, &manifests[3]).status.success());
        assert!(!rep3.exists(), "A did not expire once 4th distinct ID published");

        // Current-ID backup cleanup remains intact once A becomes current.
        assert!(rig.repro(&c3, &manifests[0]).status.success());
        let stale_a = snaps3.join(format!(".replacing.{id_a}.stale"));
        let _ = write_fixture_files(&stale_a.join("old"), "s1");
        std::fs::copy(&manifests[0], stale_a.join("old").join(MANIFEST_NAME)).unwrap();
        assert!(rig.repro(&c3, &manifests[0]).status.success());
        assert!(!stale_a.exists(), "stale backup for current ID A was not pruned");
    }

    #[cfg(target_os = "linux")]
    fn wait_for_contended_state(state: &Path, label: &str) {
        // As `ShellRig::wait_for_path`: a 60 s deadline, not 5 s (#432).
        for _ in 0..6000 {
            if let Ok(text) = std::fs::read_to_string(state)
                && text.lines().any(|l| l.trim() == "contended")
            {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!(
            "{label}: timed out waiting for 'contended' in {} (got {:?})",
            state.display(),
            std::fs::read_to_string(state)
        );
    }

    #[cfg(target_os = "linux")]
    fn build_nested_managed_cache(rig: &ShellRig, ids: &[String], name: &str) -> (PathBuf, PathBuf, PathBuf) {
        use std::os::unix::fs::symlink;

        let outer = rig.tmp.path().join(name);
        // Outer has s1 (B, oldest -> pruned when s4 published), s2, s3.
        rig.seed_legacy_cache(&outer, ids, &["s1", "s2", "s3"]);
        let b_dir = outer.join("snapshots").join(&ids[0]);
        // Inner managed cache at `outer/snapshots/<B>` has s2 (A, oldest -> pruned when s4
        // published into inner), s3, s1.
        let inner_ids = vec![ids[1].clone(), ids[2].clone(), ids[0].clone()];
        rig.seed_legacy_cache(&b_dir, &inner_ids, &["s2", "s3", "s1"]);
        let a_dir = b_dir.join("snapshots").join(&ids[1]);
        // Point `outer/current` -> `snapshots/<B>/snapshots/<A>`.
        std::fs::remove_file(outer.join("current")).unwrap();
        symlink(
            format!("snapshots/{}/snapshots/{}", ids[0], ids[1]),
            outer.join("current"),
        )
        .unwrap();
        // Reset B's mtime to oldest in `outer/snapshots` after seeding inner cache inside B so
        // an outer publisher publishing s4 prunes B itself unless B is updated first.
        set_mtime(&b_dir, 1_700_000_000);
        (outer, b_dir, a_dir)
    }

    #[cfg(target_os = "linux")]
    fn spawn_outer_and_inner_publishers(
        rig: &ShellRig,
        flock_bin: &Path,
        outer: &Path,
        inner: &Path,
        manifest_s4: &Path,
        a_dir: &Path,
        label: &str,
    ) -> (
        std::thread::JoinHandle<std::process::Output>,
        std::thread::JoinHandle<std::process::Output>,
    ) {
        let out_state = rig.tmp.path().join(format!("nested-out-state-{label}"));
        let in_state = rig.tmp.path().join(format!("nested-in-state-{label}"));
        let t_in = rig.spawn_shell(
            inner,
            flock_bin,
            None,
            &[("FLOCK_STATE", in_state.to_str().unwrap())],
            &["reproduce", manifest_s4.to_str().unwrap()],
        );
        wait_for_contended_state(&in_state, &format!("{label}-inner"));
        let t_out = rig.spawn_shell(
            outer,
            flock_bin,
            None,
            &[("FLOCK_STATE", out_state.to_str().unwrap())],
            &["reproduce", manifest_s4.to_str().unwrap()],
        );
        wait_for_contended_state(&out_state, &format!("{label}-outer"));
        assert!(
            inner.exists() && a_dir.exists(),
            "[{label}] publisher pruned enclosing B or inner A while reader held lock chain"
        );
        (t_out, t_in)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nested_managed_snapshots_hold_enclosing_and_inner_locks_for_readers_and_writers() {
        use std::os::unix::fs::PermissionsExt;

        let rig = ShellRig::new("nested-managed-locks");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let orig_s1 = std::fs::read_to_string(&manifests[0]).unwrap();
        let flock_bin = rig.install_flock_probe("nested-chain-flock");

        // 1) Discovery lock-chain assertions (managed nesting vs unrelated `snapshots` dirs).
        let (disc_outer, disc_b, disc_a) = build_nested_managed_cache(&rig, &ids, "disc-nested");
        let canon_out_snaps = std::fs::canonicalize(disc_outer.join("snapshots")).unwrap();
        let canon_in_snaps = std::fs::canonicalize(disc_b.join("snapshots")).unwrap();
        let both = vec![canon_out_snaps.clone(), canon_in_snaps.clone()];
        assert_eq!(
            find_snapshots_lock_chain_in(&disc_a, rig.tmp.path()),
            Ok(both.clone())
        );
        assert_eq!(
            find_snapshots_lock_chain_in(&disc_b.join("current"), rig.tmp.path()),
            Ok(both.clone())
        );
        assert_eq!(find_snapshots_lock_chain_in(&disc_b, rig.tmp.path()), Ok(both));
        assert_eq!(
            find_snapshots_lock_chain_in(&disc_outer.join("current"), rig.tmp.path()),
            Ok(vec![canon_out_snaps])
        );

        let unrelated_snaps = rig.tmp.path().join("unrelated").join("snapshots");
        let unrelated_s1 = unrelated_snaps.join("my-standalone");
        let unrelated_deep = unrelated_snaps.join("team").join("my-standalone");
        let unrelated_inner_cache = unrelated_snaps.join("project").join("cache");
        for d in [&unrelated_s1, &unrelated_deep] {
            let _ = write_fixture_files(d, "s1");
            std::fs::write(d.join(MANIFEST_NAME), &orig_s1).unwrap();
        }
        rig.seed_legacy_cache(&unrelated_inner_cache, &ids, &["s1", "s2", "s3"]);
        assert_eq!(
            find_snapshots_lock_chain_in(&unrelated_s1, rig.tmp.path()),
            Ok(Vec::new())
        );
        assert_eq!(
            find_snapshots_lock_chain_in(&unrelated_deep, rig.tmp.path()),
            Ok(Vec::new())
        );
        assert_eq!(
            find_snapshots_lock_chain_in(&unrelated_inner_cache, rig.tmp.path()),
            Ok(vec![
                std::fs::canonicalize(unrelated_inner_cache.join("snapshots")).unwrap()
            ])
        );

        // 2) Rust reader via `outer/current` AND via direct `outer/snapshots/<B>/snapshots/<A>`:
        //    (a) Outer-only publisher trying to prune B itself contends on enclosing lock, leaves
        //        B intact while reader is open, and prunes B once reader unlocks.
        let (ro_only_out, ro_only_b, ro_only_a) =
            build_nested_managed_cache(&rig, &ids, "rust-cur-outer-prune");
        let mut ro_only_pub = None;
        let mut ro_only_opened = open_snapshot_with_hooks(
            &ro_only_out.join("current"),
            false,
            || {},
            || {
                let st = rig.tmp.path().join("rust-cur-outer-only.state");
                let t = rig.spawn_shell(
                    &ro_only_out,
                    &flock_bin,
                    None,
                    &[("FLOCK_STATE", st.to_str().unwrap())],
                    &["reproduce", manifests[3].to_str().unwrap()],
                );
                wait_for_contended_state(&st, "rust-cur-outer-only");
                assert!(
                    ro_only_b.exists() && ro_only_a.exists(),
                    "outer publisher pruned B while Rust reader held outer+inner locks"
                );
                ro_only_pub = Some(t);
            },
        )
        .unwrap();
        assert!(ro_only_pub.unwrap().join().unwrap().status.success());
        ShellRig::verify_all_opened_lists(&mut ro_only_opened, &ids[1]);
        assert!(
            !ro_only_b.exists(),
            "outer publisher did not prune oldest B after Rust reader unlocked"
        );

        //    (b) Simultaneous outer + inner publishers both contend while Rust reads via
        //        `outer/current` and via direct `outer/snapshots/<B>/snapshots/<A>`.
        let (r_cur_out, r_cur_b, r_cur_a) = build_nested_managed_cache(&rig, &ids, "rust-cur-nested");
        let mut r_cur_pubs = None;
        let mut r_cur_opened = open_snapshot_with_hooks(
            &r_cur_out.join("current"),
            false,
            || {},
            || {
                r_cur_pubs = Some(spawn_outer_and_inner_publishers(
                    &rig,
                    &flock_bin,
                    &r_cur_out,
                    &r_cur_b,
                    &manifests[3],
                    &r_cur_a,
                    "rust-via-current",
                ));
            },
        )
        .unwrap();
        let (t_out, t_in) = r_cur_pubs.expect("Rust never converged onto nested lock chain");
        assert!(t_in.join().unwrap().status.success());
        assert!(t_out.join().unwrap().status.success());
        ShellRig::verify_all_opened_lists(&mut r_cur_opened, &ids[1]);
        assert!(!r_cur_a.exists(), "inner publisher did not prune A after unlock");
        assert!(
            !r_cur_out.join("snapshots").join(&ids[1]).exists(),
            "outer publisher did not prune oldest outer snapshot after unlock"
        );

        let (r_dir_out, r_dir_b, r_dir_a) = build_nested_managed_cache(&rig, &ids, "rust-dir-nested");
        let mut r_dir_pubs = None;
        let mut r_dir_opened = open_snapshot_with_hook(&r_dir_a, false, || {
            r_dir_pubs = Some(spawn_outer_and_inner_publishers(
                &rig,
                &flock_bin,
                &r_dir_out,
                &r_dir_b,
                &manifests[3],
                &r_dir_a,
                "rust-direct",
            ));
        })
        .unwrap();
        let (t_out2, t_in2) = r_dir_pubs.unwrap();
        assert!(t_in2.join().unwrap().status.success());
        assert!(t_out2.join().unwrap().status.success());
        ShellRig::verify_all_opened_lists(&mut r_dir_opened, &ids[1]);
        assert!(!r_dir_a.exists());
        assert!(!r_dir_out.join("snapshots").join(&ids[1]).exists());

        // 3) Shell `verify` and `reproduce` via `outer/current` AND direct path hold BOTH locks.
        let pause_bin = rig.tmp.path().join("nested-pause-bin");
        std::fs::create_dir_all(&pause_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), pause_bin.join("curl")).unwrap();
        let pause_hdr = concat!(
            "#!/bin/sh\nset -eu\n",
            "if [ -n \"${PAUSE_AT:-}\" ] && [ ! -f \"$PAUSE_AT\" ]; then\n",
            "  : > \"$PAUSE_AT\"\n",
            "  while [ ! -f \"$PAUSE_GO\" ]; do sleep 0.01; done\n",
            "fi\n",
        );
        ShellRig::write_exec(
            &pause_bin.join("sha256sum"),
            &format!("{pause_hdr}exec /usr/bin/sha256sum \"$@\"\n"),
        );
        ShellRig::write_exec(
            &pause_bin.join("tr"),
            &format!("{pause_hdr}exec /usr/bin/tr \"$@\"\n"),
        );

        for (label, via_current, is_reproduce) in [
            ("sh-ver-cur", true, false),
            ("sh-ver-dir", false, false),
            ("sh-rep-cur", true, true),
            ("sh-rep-dir", false, true),
        ] {
            let (out_c, b_c, a_c) = build_nested_managed_cache(&rig, &ids, label);
            let p_at = rig.tmp.path().join(format!("{label}.pause"));
            let p_go = rig.tmp.path().join(format!("{label}.go"));
            let target = if via_current {
                out_c.join("current")
            } else {
                a_c.clone()
            };
            let dst_c = rig.tmp.path().join(format!("{label}-dst"));
            let reader_cache = if is_reproduce { &dst_c } else { &out_c };
            let arg_path = if is_reproduce {
                target.join(MANIFEST_NAME)
            } else {
                target
            };
            let subcmd = if is_reproduce { "reproduce" } else { "verify" };
            let t_read = rig.spawn_shell(
                reader_cache,
                &pause_bin,
                None,
                &[
                    ("PAUSE_AT", p_at.to_str().unwrap()),
                    ("PAUSE_GO", p_go.to_str().unwrap()),
                ],
                &[subcmd, arg_path.to_str().unwrap()],
            );
            ShellRig::wait_for_path(&p_at, label);
            let (tp_out, tp_in) =
                spawn_outer_and_inner_publishers(&rig, &flock_bin, &out_c, &b_c, &manifests[3], &a_c, label);
            std::fs::write(&p_go, b"go").unwrap();
            let read_out = t_read.join().unwrap();
            assert!(
                read_out.status.success(),
                "[{label}] reader failed: {}",
                String::from_utf8_lossy(&read_out.stderr)
            );
            assert!(
                tp_in.join().unwrap().status.success(),
                "[{label}] inner pub failed"
            );
            assert!(
                tp_out.join().unwrap().status.success(),
                "[{label}] outer pub failed"
            );
            assert!(!a_c.exists(), "[{label}] inner pub did not prune A after unlock");
            assert!(
                !out_c.join("snapshots").join(&ids[1]).exists(),
                "[{label}] outer pub did not prune oldest outer snapshot after unlock"
            );
            if is_reproduce {
                assert_eq!(
                    verify_snapshot_checked(&dst_c.join("current")),
                    Ok(Some(ids[1].clone()))
                );
            }
        }

        // Outer-only pruning witness against paused Shell `verify outer/current`: B itself is
        // protected while verify holds the outer+inner lock chain, then pruned once verify exits.
        let (sh_op_out, sh_op_b, sh_op_a) = build_nested_managed_cache(&rig, &ids, "sh-ver-outer-prune");
        let sh_op_pause = rig.tmp.path().join("sh-op.pause");
        let sh_op_go = rig.tmp.path().join("sh-op.go");
        let t_sh_op_ver = rig.spawn_shell(
            &sh_op_out,
            &pause_bin,
            None,
            &[
                ("PAUSE_AT", sh_op_pause.to_str().unwrap()),
                ("PAUSE_GO", sh_op_go.to_str().unwrap()),
            ],
            &["verify", sh_op_out.join("current").to_str().unwrap()],
        );
        ShellRig::wait_for_path(&sh_op_pause, "sh-ver-outer-prune");
        let sh_op_state = rig.tmp.path().join("sh-op-out.state");
        let t_sh_op_pub = rig.spawn_shell(
            &sh_op_out,
            &flock_bin,
            None,
            &[("FLOCK_STATE", sh_op_state.to_str().unwrap())],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        wait_for_contended_state(&sh_op_state, "sh-ver-outer-prune");
        assert!(sh_op_b.exists() && sh_op_a.exists());
        std::fs::write(&sh_op_go, b"go").unwrap();
        assert!(t_sh_op_ver.join().unwrap().status.success());
        assert!(t_sh_op_pub.join().unwrap().status.success());
        assert!(
            !sh_op_b.exists(),
            "outer publisher did not prune B itself after shell verify released outer lock"
        );

        // 4) Genuine inner publisher holds enclosing SH lock on `outer/snapshots` so a concurrent
        //    outer publisher cannot prune B mid-publish; concurrent inner publishers serialize
        //    cleanly without deadlock.
        let (w_out, w_b, _) = build_nested_managed_cache(&rig, &ids, "inner-writer-prot");
        let w_pause = rig.tmp.path().join("inner-w.pause");
        let w_go = rig.tmp.path().join("inner-w.go");
        let w_bin = rig.tmp.path().join("inner-w-bin");
        std::fs::create_dir_all(&w_bin).unwrap();
        ShellRig::write_exec(
            &w_bin.join("curl"),
            &format!("{pause_hdr}exec \"{}\" \"$@\"\n", rig.bin.join("curl").display()),
        );
        let t_inner_w = rig.spawn_shell(
            &w_b,
            &w_bin,
            None,
            &[
                ("PAUSE_AT", w_pause.to_str().unwrap()),
                ("PAUSE_GO", w_go.to_str().unwrap()),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        ShellRig::wait_for_path(&w_pause, "inner publisher paused under enclosing SH lock");
        let w_out_state = rig.tmp.path().join("inner-w-out.state");
        let t_outer_w = rig.spawn_shell(
            &w_out,
            &flock_bin,
            None,
            &[("FLOCK_STATE", w_out_state.to_str().unwrap())],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        wait_for_contended_state(&w_out_state, "outer publisher vs inner publisher");
        assert!(
            w_b.exists(),
            "outer publisher pruned B while inner publisher was staging"
        );
        std::fs::write(&w_go, b"go").unwrap();
        let in_w_out = t_inner_w.join().unwrap();
        assert!(
            in_w_out.status.success(),
            "inner publisher failed: {}",
            String::from_utf8_lossy(&in_w_out.stderr)
        );
        assert!(t_outer_w.join().unwrap().status.success());
        assert_eq!(
            verify_snapshot_checked(&w_b.join("current")),
            Ok(Some(ids[3].clone()))
        );
        assert!(!w_out.join("snapshots").join(&ids[1]).exists());

        // Two concurrent inner publishers on the same nested managed cache serialize deadlock-free.
        let (_, conc_b, _) = build_nested_managed_cache(&rig, &ids, "conc-inner-pubs");
        let t_p1 = rig.spawn_shell(
            &conc_b,
            &rig.bin,
            None,
            &[],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        let t_p2 = rig.spawn_shell(
            &conc_b,
            &rig.bin,
            None,
            &[],
            &["reproduce", manifests[2].to_str().unwrap()],
        );
        assert!(t_p1.join().unwrap().status.success());
        assert!(t_p2.join().unwrap().status.success());

        // 5) Preservation checks: unrelated 0111 dir named `snapshots`, 0555 read-only nested
        //    cache, depth limit (> 4 fails closed), and non-Unix lock mode.
        let orig_perms = std::fs::metadata(&unrelated_snaps).unwrap().permissions();
        std::fs::set_permissions(&unrelated_snaps, std::fs::Permissions::from_mode(0o111)).unwrap();
        let unrelated_guard = ModeGuard(vec![unrelated_snaps.clone()]);
        assert_eq!(verify_snapshot_checked(&unrelated_s1), Ok(Some(ids[0].clone())));
        assert_eq!(verify_snapshot_checked(&unrelated_deep), Ok(Some(ids[0].clone())));
        assert_eq!(
            verify_snapshot_checked(&unrelated_inner_cache.join("current")),
            Ok(Some(ids[0].clone()))
        );
        let mut opened_unrelated_root = open_snapshot(&unrelated_inner_cache, true).unwrap();
        ShellRig::verify_all_opened_lists(&mut opened_unrelated_root, &ids[0]);
        for target in [
            &unrelated_s1,
            &unrelated_deep,
            &unrelated_inner_cache.join("current"),
        ] {
            let v = rig.run(target, None, &[], &["verify", target.to_str().unwrap()]);
            assert!(
                v.status.success(),
                "unrelated 0111 snapshots broke verify: {}",
                String::from_utf8_lossy(&v.stderr)
            );
        }
        drop(unrelated_guard);
        std::fs::set_permissions(&unrelated_snaps, orig_perms).unwrap();

        let (ro_out, ro_b, ro_a) = build_nested_managed_cache(&rig, &ids, "ro-nested-cache");
        let ro_dirs = vec![
            ro_out.clone(),
            ro_out.join("snapshots"),
            ro_b.clone(),
            ro_b.join("snapshots"),
            ro_a.clone(),
        ];
        let _ro_guard = ModeGuard(ro_dirs.clone());
        for d in ro_dirs.iter().rev() {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        assert_eq!(
            verify_snapshot_checked(&ro_out.join("current")),
            Ok(Some(ids[1].clone()))
        );
        assert_eq!(verify_snapshot_checked(&ro_a), Ok(Some(ids[1].clone())));
        assert!(
            rig.run(
                &ro_out,
                None,
                &[],
                &["verify", ro_out.join("current").to_str().unwrap()]
            )
            .status
            .success()
        );
        assert!(
            rig.run(&ro_out, None, &[], &["verify", ro_a.to_str().unwrap()])
                .status
                .success()
        );

        // Non-Unix lock mode (`supports_dir_lock = false`) opens nested `outer/current` cleanly.
        let mut non_unix =
            open_snapshot_with_mode_and_hooks(&ro_out.join("current"), false, false, |_, _| {}, || {})
                .unwrap();
        ShellRig::verify_all_opened_lists(&mut non_unix, &ids[1]);

        // Bounded depth (> 4 nested managed `snapshots/` fails closed in Rust and Shell).
        let mut deep = rig.tmp.path().join("deep-limit");
        for _ in 0..5 {
            deep = deep.join("snapshots").join(&ids[0]);
        }
        let _ = write_fixture_files(&deep, "s1");
        std::fs::write(deep.join(MANIFEST_NAME), &orig_s1).unwrap();
        let r_deep_err = open_snapshot(&deep, false)
            .err()
            .expect("Rust must enforce depth limit");
        assert!(
            r_deep_err.contains("nested snapshots lock depth exceeds limit"),
            "unexpected Rust depth error: {r_deep_err}"
        );
        let sh_deep = rig.run(&deep, None, &[], &["verify", deep.to_str().unwrap()]);
        assert!(!sh_deep.status.success());
        assert!(
            String::from_utf8_lossy(&sh_deep.stderr).contains("nested snapshots lock depth exceeds limit"),
            "unexpected Shell depth error: {}",
            String::from_utf8_lossy(&sh_deep.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    fn seed_keep3_slot_race_cache(
        rig: &ShellRig,
        ids: &[String],
        manifests: &[PathBuf],
        name: &str,
    ) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
        let cache = rig.tmp.path().join(name);
        let snaps = cache.join("snapshots");
        for m in manifests {
            assert!(rig.repro(&cache, m).status.success());
        }
        // D is current (400), C is live (300), A's newer manifest-only backup is at 250 (slot 3),
        // B is live at 200 (4th distinct ID), A's only complete copy is at 100, and corrupt debris
        // sits at 260.
        let (id_a, id_b, id_c, id_d) = (&ids[0], &ids[1], &ids[2], &ids[3]);
        let rep_complete = snaps.join(format!(".replacing.{id_a}.complete"));
        let _ = write_fixture_files(&rep_complete.join("old"), "s1");
        std::fs::copy(&manifests[0], rep_complete.join("old").join(MANIFEST_NAME)).unwrap();

        let rep_partial = snaps.join(format!(".replacing.{id_a}.partial"));
        let _ = write_fixture_files(&rep_partial.join("old"), "s1");
        std::fs::copy(&manifests[0], rep_partial.join("old").join(MANIFEST_NAME)).unwrap();
        std::fs::write(rep_partial.join("old").join("easylist.txt"), b"damaged\n").unwrap();

        let rep_corrupt = snaps.join(format!(".replacing.{id_a}.corrupt"));
        std::fs::create_dir_all(rep_corrupt.join("old")).unwrap();
        std::fs::write(rep_corrupt.join("old").join(MANIFEST_NAME), b"corrupt\n").unwrap();

        set_mtime(&rep_complete, 1_700_000_100);
        set_mtime(&snaps.join(id_b), 1_700_000_200);
        set_mtime(&rep_partial, 1_700_000_250);
        set_mtime(&rep_corrupt, 1_700_000_260);
        set_mtime(&snaps.join(id_c), 1_700_000_300);
        set_mtime(&snaps.join(id_d), 1_700_000_400);
        (cache, rep_complete, rep_partial, rep_corrupt, snaps.join(id_b))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn final_pass_inconclusive_classification_preserves_complete_backup_and_slot() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let rig = ShellRig::new("final-pass-slot");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let id_a = &ids[0];

        // 1) A is within keep=3 via newer `.replacing.<A>.partial` (250 > B at 200), while A's
        //    only complete backup `.replacing.<A>.complete` (100) hits a transient list read error.
        //    Once `.replacing.<A>.complete` is inspected in Pass 0, make `.replacing.<A>.partial`'s
        //    manifest validation hit a transient iconv read error on Pass 2 / any later pass.
        //    Stable learned identities carried across passes must keep A's slot 3 and preserve
        //    `.replacing.<A>.complete`, while pruning proved corrupt debris and expired B.
        let (c1, rep_comp1, rep_part1, rep_bad1, live_b1) =
            seed_keep3_slot_race_cache(&rig, &ids, &manifests, "c1-late-inconclusive");
        let saw_complete = rig.tmp.path().join("c1-saw-complete");
        let late_bin = rig.tmp.path().join("c1-late-bin");
        std::fs::create_dir_all(&late_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), late_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &late_bin.join("sha256sum"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "case \"$(pwd -P)\" in\n",
                "  */.replacing.*.complete/old)\n",
                "    : > \"$SAW_COMPLETE\"\n",
                "    exit 1 ;;\n",
                "esac\n",
                "exec /usr/bin/sha256sum \"$@\"\n",
            ),
        );
        ShellRig::write_exec(
            &late_bin.join("iconv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ -f \"$SAW_COMPLETE\" ]; then\n",
                "  echo 'iconv: error while reading the input: Input/output error' >&2\n",
                "  exit 1\n",
                "fi\n",
                "exec /usr/bin/iconv \"$@\"\n",
            ),
        );

        let out1 = rig.run(
            &c1,
            Some(&late_bin),
            &[("SAW_COMPLETE", saw_complete.to_str().unwrap())],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        assert!(out1.status.success(), "{}", String::from_utf8_lossy(&out1.stderr));
        assert!(
            saw_complete.exists(),
            "list-error hook on complete backup did not fire"
        );
        assert!(
            rep_comp1.exists(),
            "complete backup for A was deleted during final retention after late inconclusive check"
        );
        assert!(
            rep_part1.exists(),
            "newer manifest-only backup for A should stay while uncertain"
        );
        assert!(!rep_bad1.exists(), "proved corrupt debris was not pruned");
        assert!(
            !live_b1.exists(),
            "older B outside keep=3 should expire once A holds slot 3"
        );

        // Once transient errors clear: republishing D prefers `.replacing.<A>.complete`, prunes
        // `.replacing.<A>.partial`, and offline recovery from `.replacing.<A>.complete/old` works.
        assert!(rig.repro(&c1, &manifests[3]).status.success());
        assert!(rep_comp1.exists(), "complete backup disappeared once readable");
        assert!(
            !rep_part1.exists(),
            "manifest-only backup was not pruned once complete backup verified"
        );
        let cur1 = c1.join("current");
        std::fs::remove_file(&cur1).unwrap();
        symlink(format!("snapshots/{id_a}"), &cur1).unwrap();
        let off_bin = rig.tmp.path().join("c1-offline-curl");
        std::fs::create_dir_all(&off_bin).unwrap();
        ShellRig::write_exec(&off_bin.join("curl"), "#!/bin/sh\nexit 1\n");
        let rec1 = rig.run(
            &c1,
            Some(&off_bin),
            &[],
            &["reproduce", cur1.join(MANIFEST_NAME).to_str().unwrap()],
        );
        assert!(!rec1.status.success());
        assert_eq!(verify_snapshot_checked(&cur1), Ok(Some(id_a.clone())));
        assert!(!rep_comp1.exists());

        // 2) Even if `.replacing.<A>.partial` (mtime 250, ahead of B at 200) is already unreadable
        //    in Pass 0 (KIND_UNCERTAIN before the keep=3 cutoff) while `.replacing.<A>.complete`
        //    (100) is readable, final retention must not let B steal A's slot and evict A's only
        //    complete copy. Once readable, verified-full preference and normal keep=3 expiry resume.
        let (c2, rep_comp2, rep_part2, rep_bad2, _) =
            seed_keep3_slot_race_cache(&rig, &ids, &manifests, "c2-early-uncertain-slot");
        let part2_m = rep_part2.join("old").join(MANIFEST_NAME);
        std::fs::set_permissions(&part2_m, std::fs::Permissions::from_mode(0o000)).unwrap();
        let _perm_guard = ModeGuard(vec![part2_m.clone()]);
        if std::fs::File::open(&part2_m).is_err() {
            let out2 = rig.repro(&c2, &manifests[3]);
            assert!(out2.status.success(), "{}", String::from_utf8_lossy(&out2.stderr));
            assert!(
                rep_comp2.exists(),
                "uncertain newer backup before keep=3 cutoff evicted older complete copy"
            );
            assert!(rep_part2.exists());
            assert!(!rep_bad2.exists(), "proved corrupt debris was not pruned");
        }
        std::fs::set_permissions(&part2_m, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Now readable with D (400), C (300), B (200) all strictly newer than A (100):
        // verified-full `.replacing.<A>.complete` replaces `.replacing.<A>.partial`, and once B
        // stays newer than `.replacing.<A>.complete`, normal keep=3 expires A cleanly.
        assert!(rig.repro(&c2, &manifests[3]).status.success());
        assert!(
            !rep_part2.exists(),
            "manifest-only backup should be pruned once readable"
        );
        assert!(
            !rep_comp2.exists(),
            "once readable with 3 strictly newer verified IDs (D, C, B), A should expire normally"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unreadable_list_in_newer_backup_preserves_older_verified_copy_at_its_rank() {
        let rig = ShellRig::new("redundant-backup-rank");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let (cache, complete, recent, _, older_b) =
            seed_keep3_slot_race_cache(&rig, &ids, &manifests, "rank");
        std::fs::copy(complete.join("old/easylist.txt"), recent.join("old/easylist.txt")).unwrap();
        let bin = rig.tmp.path().join("unavailable-verifier");
        std::fs::create_dir(&bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &bin.join("sha256sum"),
            "#!/bin/sh\ncase \"$(pwd -P)\" in */.replacing.*.partial/old) exit 1 ;; esac\nexec /usr/bin/sha256sum \"$@\"\n",
        );
        let out = rig.run(
            &cache,
            Some(&bin),
            &[],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(
            verify_snapshot_checked(&complete.join("old")),
            Ok(Some(ids[0].clone()))
        );
        assert!(!older_b.exists(), "A's newer backup ranks ahead of B");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn newline_cache_roots_support_verify_reproduce_and_nested_lock_protection() {
        let rig = ShellRig::new("newline-paths");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let flock_bin = rig.install_flock_probe("nl-flock");

        // 1) Cache roots containing embedded newlines AND trailing newlines (plus TMPDIR with
        //    embedded/trailing newlines) work through reproduce, direct/current/root verify, and
        //    managed reproduce under both `/bin/sh` (dash) and `bash`, agreeing with Rust.
        let nl_tmp = rig.tmp.path().join("tmp\nscratch\n");
        std::fs::create_dir_all(&nl_tmp).unwrap();
        for (label, dir_name, shell_bin) in [
            ("dash-embedded", "cache\nline2", "/bin/sh"),
            ("bash-embedded", "cache\nline2-bash", "bash"),
            ("dash-trailing", "cache-trail\n", "/bin/sh"),
            ("bash-trailing", "cache-trail-bash\n", "bash"),
        ] {
            let cache = rig.tmp.path().join(dir_name);
            let tmp_env = [("TMPDIR", nl_tmp.to_str().unwrap())];
            let rep_init = rig.run_with_shell(
                shell_bin,
                &cache,
                Some(&rig.bin),
                &tmp_env,
                &["reproduce", manifests[0].to_str().unwrap()],
            );
            assert!(
                rep_init.status.success(),
                "[{label}] initial reproduce failed: {}",
                String::from_utf8_lossy(&rep_init.stderr)
            );
            let cur = cache.join("current");
            let direct = cache.join("snapshots").join(&ids[0]);
            for target in [cur.as_path(), direct.as_path()] {
                let ver = rig.run_with_shell(
                    shell_bin,
                    &cache,
                    None,
                    &tmp_env,
                    &["verify", target.to_str().unwrap()],
                );
                assert!(
                    ver.status.success(),
                    "[{label}] verify {:?} failed: {}",
                    target,
                    String::from_utf8_lossy(&ver.stderr)
                );
            }
            let ver_default = rig.run_with_shell(shell_bin, &cache, None, &tmp_env, &["verify"]);
            assert!(
                ver_default.status.success(),
                "[{label}] default verify failed: {}",
                String::from_utf8_lossy(&ver_default.stderr)
            );
            assert_eq!(verify_snapshot_checked(&cur), Ok(Some(ids[0].clone())));
            assert_eq!(verify_snapshot_checked(&direct), Ok(Some(ids[0].clone())));
            let mut opened_root = open_snapshot(&cache, true).unwrap();
            ShellRig::verify_all_opened_lists(&mut opened_root, &ids[0]);

            // Standalone snapshot directory itself containing embedded/trailing newlines.
            let standalone = rig.tmp.path().join(format!("standalone-{dir_name}"));
            let _ = write_fixture_files(&standalone, "s1");
            std::fs::copy(&manifests[0], standalone.join(MANIFEST_NAME)).unwrap();
            let ver_standalone = rig.run_with_shell(
                shell_bin,
                &standalone,
                None,
                &tmp_env,
                &["verify", standalone.to_str().unwrap()],
            );
            assert!(
                ver_standalone.status.success(),
                "[{label}] standalone verify failed: {}",
                String::from_utf8_lossy(&ver_standalone.stderr)
            );
            assert_eq!(verify_snapshot_checked(&standalone), Ok(Some(ids[0].clone())));

            // Managed reproduce reading from `<newline-cache>/current/MANIFEST.tsv` and
            // `<newline-cache>/snapshots/<id>/MANIFEST.tsv` into another newline cache root.
            let dst = rig.tmp.path().join(format!("dst\n{label}\n"));
            for src_m in [cur.join(MANIFEST_NAME), direct.join(MANIFEST_NAME)] {
                let rep_from = rig.run_with_shell(
                    shell_bin,
                    &dst,
                    Some(&rig.bin),
                    &tmp_env,
                    &["reproduce", src_m.to_str().unwrap()],
                );
                assert!(
                    rep_from.status.success(),
                    "[{label}] managed reproduce from {:?} failed: {}",
                    src_m,
                    String::from_utf8_lossy(&rep_from.stderr)
                );
            }
            assert_eq!(
                verify_snapshot_checked(&dst.join("current")),
                Ok(Some(ids[0].clone()))
            );
        }

        // 2) Nested managed cache under an embedded-newline outer root
        //    (`outer\nline2/snapshots/<B>/snapshots/<A>`, `outer\nline2/current -> ...`):
        //    Shell verify (via current AND direct) and nested inner writer hold both enclosing
        //    and inner locks cleanly without newline-splitting corruption.
        let pause_bin = rig.tmp.path().join("nl-pause-bin");
        std::fs::create_dir_all(&pause_bin).unwrap();
        let pause_hdr = concat!(
            "#!/bin/sh\nset -eu\n",
            "if [ -n \"${PAUSE_AT:-}\" ] && [ ! -f \"$PAUSE_AT\" ]; then\n",
            "  : > \"$PAUSE_AT\"\n",
            "  while [ ! -f \"$PAUSE_GO\" ]; do sleep 0.01; done\n",
            "fi\n",
        );
        ShellRig::write_exec(
            &pause_bin.join("sha256sum"),
            &format!("{pause_hdr}exec /usr/bin/sha256sum \"$@\"\n"),
        );
        let curl_pause_bin = rig.tmp.path().join("nl-curl-pause-bin");
        std::fs::create_dir_all(&curl_pause_bin).unwrap();
        ShellRig::write_exec(
            &curl_pause_bin.join("curl"),
            &format!("{pause_hdr}exec \"{}\" \"$@\"\n", rig.bin.join("curl").display()),
        );

        for (label, via_current) in [("nl-nested-cur", true), ("nl-nested-dir", false)] {
            let (out_c, b_c, a_c) = build_nested_managed_cache(&rig, &ids, &format!("outer\n{label}"));
            let canon_out = std::fs::canonicalize(out_c.join("snapshots")).unwrap();
            let canon_in = std::fs::canonicalize(b_c.join("snapshots")).unwrap();
            assert_eq!(
                find_snapshots_lock_chain_in(&a_c, rig.tmp.path()),
                Ok(vec![canon_out, canon_in])
            );
            assert_eq!(
                verify_snapshot_checked(&out_c.join("current")),
                Ok(Some(ids[1].clone()))
            );
            assert_eq!(verify_snapshot_checked(&a_c), Ok(Some(ids[1].clone())));

            let p_at = rig.tmp.path().join(format!("{label}.pause"));
            let p_go = rig.tmp.path().join(format!("{label}.go"));
            let target = if via_current {
                out_c.join("current")
            } else {
                a_c.clone()
            };
            let t_ver = rig.spawn_shell(
                &out_c,
                &pause_bin,
                None,
                &[
                    ("PAUSE_AT", p_at.to_str().unwrap()),
                    ("PAUSE_GO", p_go.to_str().unwrap()),
                ],
                &["verify", target.to_str().unwrap()],
            );
            ShellRig::wait_for_path(&p_at, label);
            let (tp_out, tp_in) =
                spawn_outer_and_inner_publishers(&rig, &flock_bin, &out_c, &b_c, &manifests[3], &a_c, label);
            std::fs::write(&p_go, b"go").unwrap();
            let ver_out = t_ver.join().unwrap();
            assert!(
                ver_out.status.success(),
                "[{label}] nested newline verify failed: {}",
                String::from_utf8_lossy(&ver_out.stderr)
            );
            assert!(
                tp_in.join().unwrap().status.success(),
                "[{label}] inner pub failed"
            );
            assert!(
                tp_out.join().unwrap().status.success(),
                "[{label}] outer pub failed"
            );
            assert!(!a_c.exists());
        }

        // Nested inner publisher under an embedded-newline outer root blocks outer prune of B.
        let (nw_out, nw_b, _) = build_nested_managed_cache(&rig, &ids, "outer\nnested-writer\n");
        let nw_pause = rig.tmp.path().join("nw.pause");
        let nw_go = rig.tmp.path().join("nw.go");
        let t_nw_in = rig.spawn_shell(
            &nw_b,
            &curl_pause_bin,
            None,
            &[
                ("PAUSE_AT", nw_pause.to_str().unwrap()),
                ("PAUSE_GO", nw_go.to_str().unwrap()),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        ShellRig::wait_for_path(&nw_pause, "nl nested writer paused");
        let nw_state = rig.tmp.path().join("nw-out.state");
        let t_nw_out = rig.spawn_shell(
            &nw_out,
            &flock_bin,
            None,
            &[("FLOCK_STATE", nw_state.to_str().unwrap())],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        wait_for_contended_state(&nw_state, "nl outer pub vs nested writer");
        assert!(
            nw_b.exists(),
            "outer publisher pruned B under newline root while inner writer ran"
        );
        std::fs::write(&nw_go, b"go").unwrap();
        let nw_in_out = t_nw_in.join().unwrap();
        assert!(
            nw_in_out.status.success(),
            "nested newline inner writer failed: {}",
            String::from_utf8_lossy(&nw_in_out.stderr)
        );
        assert!(t_nw_out.join().unwrap().status.success());
        assert_eq!(
            verify_snapshot_checked(&nw_b.join("current")),
            Ok(Some(ids[3].clone()))
        );
    }

    #[cfg(target_os = "linux")]
    fn set_mtime_spec(path: &Path, spec: &str) {
        assert!(
            std::process::Command::new("touch")
                .args(["-d", spec, "--", path.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );
    }

    #[cfg(target_os = "linux")]
    struct DelimiterSnapshotFixture {
        nested_caches: Vec<(PathBuf, String)>,
        kept_sentinels: Vec<(PathBuf, &'static str)>,
        debris: Vec<PathBuf>,
    }

    #[cfg(target_os = "linux")]
    fn seed_delimiter_snapshot_children(
        rig: &ShellRig,
        shell_bin: &str,
        outer_snaps: &Path,
        ids: &[String],
        manifests: &[PathBuf],
    ) -> DelimiterSnapshotFixture {
        // Actual nested caches published directly inside `outer/snapshots/` with embedded or
        // trailing newlines/tabs and suffixes matching synthetic or real 16-hex snapshot IDs.
        let nested_specs = [
            ("nested_cache\n0123456789abcdef".to_string(), 0usize),
            (format!("nested_real\n{}", ids[0]), 1usize),
            (format!("{}\n", ids[1]), 2usize),
            (format!("nested_tab\t{}", ids[2]), 0usize),
        ];
        let mut nested_caches = Vec::new();
        for (name, m_idx) in nested_specs {
            let nested_root = outer_snaps.join(&name);
            let out = rig.run_with_shell(
                shell_bin,
                &nested_root,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[m_idx].to_str().unwrap()],
            );
            assert!(
                out.status.success(),
                "[{shell_bin}] nested publish into {:?} failed: {}",
                nested_root,
                String::from_utf8_lossy(&out.stderr)
            );
            set_mtime_spec(&nested_root, "@1700000500.000000000");
            nested_caches.push((nested_root, ids[m_idx].clone()));
        }

        // Arbitrary delimiter-laden directories mimicking managed recovery/dotfile prefixes plus
        // a `.staging.recover.XXXXXX` directory containing an unexpected trailing-newline file.
        let arbitrary_dirs = [
            (format!(".replacing.{}.user\n{}", ids[0], ids[1]), "keep.txt"),
            (format!(".hold.{}.user\n", ids[0]), "keep.txt"),
            (".staging.recover.ab\ncde".to_string(), "keep.txt"),
            (".staging.recover.abcdef\n".to_string(), "keep.txt"),
            (".\n0123456789abcdef".to_string(), "keep.txt"),
            ("..\n0123456789abcdef".to_string(), "keep.txt"),
            (".staging.recover.abc123".to_string(), "easylist.txt\n"),
        ];
        let mut kept_sentinels = Vec::new();
        for (dir_name, sentinel) in arbitrary_dirs {
            let dir = outer_snaps.join(&dir_name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(sentinel), b"do-not-delete\n").unwrap();
            if dir_name == ".staging.recover.abc123" {
                std::fs::copy(&manifests[0], dir.join(MANIFEST_NAME)).unwrap();
            }
            set_mtime_spec(&dir, "@1700000600.000000000");
            kept_sentinels.push((dir, sentinel));
        }

        // Genuine managed debris that pruning must still clean up.
        let bad_rep = outer_snaps.join(format!(".replacing.{}.corrupt", ids[0]));
        std::fs::create_dir_all(bad_rep.join("old")).unwrap();
        std::fs::write(bad_rep.join("old").join(MANIFEST_NAME), b"corrupt\n").unwrap();
        let sym_rep = outer_snaps.join(format!(".replacing.{}.sym", ids[0]));
        std::os::unix::fs::symlink("nonexistent-target", &sym_rep).unwrap();
        let junk_hold = outer_snaps.join(".hold.nothex.junk");
        std::fs::create_dir_all(&junk_hold).unwrap();
        let empty_rec = outer_snaps.join(".staging.recover.dead01");
        std::fs::create_dir_all(&empty_rec).unwrap();

        let debris = vec![bad_rep, sym_rep, junk_hold, empty_rec];
        DelimiterSnapshotFixture {
            nested_caches,
            kept_sentinels,
            debris,
        }
    }

    #[cfg(target_os = "linux")]
    fn assert_delimiter_children_intact(rig: &ShellRig, shell_bin: &str, fixture: &DelimiterSnapshotFixture) {
        for (nested_root, expected_id) in &fixture.nested_caches {
            assert_eq!(
                verify_snapshot_checked(&nested_root.join("current")),
                Ok(Some(expected_id.clone())),
                "[{shell_bin}] nested cache {:?} damaged after outer prune",
                nested_root
            );
            let ver = rig.run_with_shell(
                shell_bin,
                nested_root,
                None,
                &[],
                &["verify", nested_root.join("current").to_str().unwrap()],
            );
            assert!(
                ver.status.success(),
                "[{shell_bin}] shell verify on nested cache {:?} failed: {}",
                nested_root,
                String::from_utf8_lossy(&ver.stderr)
            );
        }
        for (dir, sentinel) in &fixture.kept_sentinels {
            assert_eq!(
                std::fs::read_to_string(dir.join(sentinel)).unwrap(),
                "do-not-delete\n",
                "[{shell_bin}] arbitrary delimiter entry {:?} was modified or deleted",
                dir
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn arbitrary_newline_children_in_snapshots_do_not_corrupt_pruning_or_nested_caches() {
        let rig = ShellRig::new("enum-delimiters");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);

        // Rust/shell parity on rejecting control bytes in managed snapshot entry names.
        for bad in [
            "nested_cache\n0123456789abcdef",
            &format!("{}\n", ids[0]),
            &format!(".replacing.{}.user\nfoo", ids[0]),
            &format!(".hold.{}.user\tbar", ids[0]),
            ".staging.recover.ab\ncde",
        ] {
            assert!(
                !is_managed_snapshot_entry_name(std::ffi::OsStr::new(bad)),
                "control-byte name unexpectedly treated as managed: {bad:?}"
            );
        }
        assert!(is_managed_snapshot_entry_name(std::ffi::OsStr::new(&ids[0])));
        assert!(is_managed_snapshot_entry_name(std::ffi::OsStr::new(&format!(
            ".replacing.{}.ok",
            ids[0]
        ))));

        for (label, shell_bin) in [("dash", "/bin/sh"), ("bash", "bash")] {
            let outer = rig.tmp.path().join(format!("outer-{label}"));
            let outer_snaps = outer.join("snapshots");
            for m in &manifests[0..3] {
                let out = rig.run_with_shell(
                    shell_bin,
                    &outer,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()],
                );
                assert!(
                    out.status.success(),
                    "[{label}] outer seed failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }

            let fixture = seed_delimiter_snapshot_children(&rig, shell_bin, &outer_snaps, &ids, &manifests);

            // Set real snapshot mtimes strictly older than all nested/arbitrary entries, spanning
            // a 1-nanosecond boundary (`.999999999` vs `1.000000000`) to test subsecond ordering.
            set_mtime_spec(&outer_snaps.join(&ids[0]), "@1700000000.000000042");
            set_mtime_spec(&outer_snaps.join(&ids[1]), "@1700000000.999999999");
            set_mtime_spec(&outer_snaps.join(&ids[2]), "@1700000001.000000000");

            // Republish C on outer: only 3 real IDs (A, B, C) exist, so all 3 must survive while
            // genuine debris is pruned and every nested cache / delimiter child stays untouched.
            let repub_c = rig.run_with_shell(
                shell_bin,
                &outer,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[2].to_str().unwrap()],
            );
            assert!(
                repub_c.status.success(),
                "[{label}] outer republish C failed: {}",
                String::from_utf8_lossy(&repub_c.stderr)
            );
            for id in &ids[0..3] {
                assert_eq!(
                    verify_snapshot_checked(&outer_snaps.join(id)),
                    Ok(Some(id.clone())),
                    "[{label}] real snapshot {id} was prematurely pruned by delimiter-named child"
                );
            }
            for junk in &fixture.debris {
                assert!(
                    std::fs::symlink_metadata(junk).is_err(),
                    "[{label}] genuine debris {:?} was not pruned",
                    junk
                );
            }
            assert_delimiter_children_intact(&rig, shell_bin, &fixture);

            // Enclosing lock chain still protects nested caches under `outer/snapshots` via
            // `parent_has_current` even with embedded newlines.
            let nested_snap = fixture.nested_caches[0].0.join("snapshots").join(&ids[0]);
            assert_eq!(
                find_snapshots_lock_chain_in(&nested_snap, rig.tmp.path()),
                Ok(vec![
                    std::fs::canonicalize(&outer_snaps).unwrap(),
                    std::fs::canonicalize(fixture.nested_caches[0].0.join("snapshots")).unwrap(),
                ])
            );

            // Make B (`1700000000.999999999`) strictly older than C (`1700000001.000000000`) by
            // 1 nanosecond and older than A (`1700000001.500000000`), then publish 4th ID D.
            // Subsecond ordering must expire B while keeping D, A, C and all nested caches intact.
            set_mtime_spec(&outer_snaps.join(&ids[1]), "@1700000000.999999999");
            set_mtime_spec(&outer_snaps.join(&ids[2]), "@1700000001.000000000");
            set_mtime_spec(&outer_snaps.join(&ids[0]), "@1700000001.500000000");

            let pub_d = rig.run_with_shell(
                shell_bin,
                &outer,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                pub_d.status.success(),
                "[{label}] outer publish D failed: {}",
                String::from_utf8_lossy(&pub_d.stderr)
            );
            assert!(
                !outer_snaps.join(&ids[1]).exists(),
                "[{label}] oldest real snapshot B (1ns older than C) did not expire on 4th ID"
            );
            for keep_id in [&ids[0], &ids[2], &ids[3]] {
                assert_eq!(
                    verify_snapshot_checked(&outer_snaps.join(keep_id)),
                    Ok(Some(keep_id.clone())),
                    "[{label}] retained snapshot {keep_id} missing after 4th ID publish"
                );
            }
            assert_delimiter_children_intact(&rig, shell_bin, &fixture);

            // Recovery of a dangling `current -> snapshots/<id_A>` must ignore a delimiter-named
            // `.hold.<id_A>.user\n` directory (even when it contains a complete copy of A) and
            // promote the genuine `.replacing.<id_A>.real/old` backup instead.
            let fake_hold = outer_snaps.join(format!(".hold.{}.user\n", ids[0]));
            let real_rep = outer_snaps.join(format!(".replacing.{}.real", ids[0]));
            let snap_a = outer_snaps.join(&ids[0]);
            for f in std::fs::read_dir(&snap_a).unwrap() {
                let f = f.unwrap();
                std::fs::copy(f.path(), fake_hold.join(f.file_name())).unwrap();
            }
            std::fs::create_dir_all(&real_rep).unwrap();
            std::fs::rename(&snap_a, real_rep.join("old")).unwrap();
            let cur_link = outer.join("current");
            std::fs::remove_file(&cur_link).unwrap();
            std::os::unix::fs::symlink(format!("snapshots/{}", ids[0]), &cur_link).unwrap();
            assert!(
                !cur_link.exists(),
                "[{label}] current should dangle before recovery"
            );

            let rec_out = rig.run_with_shell(
                shell_bin,
                &outer,
                Some(&rig.bin),
                &[],
                &["reproduce", cur_link.join(MANIFEST_NAME).to_str().unwrap()],
            );
            assert!(
                rec_out.status.success(),
                "[{label}] dangling recovery failed: {}",
                String::from_utf8_lossy(&rec_out.stderr)
            );
            assert_eq!(verify_snapshot_checked(&cur_link), Ok(Some(ids[0].clone())));
            assert!(
                !real_rep.exists(),
                "[{label}] promoted genuine .replacing backup was not cleaned"
            );
            assert_eq!(
                std::fs::read_to_string(fake_hold.join("keep.txt")).unwrap(),
                "do-not-delete\n",
                "[{label}] recovery modified or deleted delimiter-named .hold directory"
            );
            assert_delimiter_children_intact(&rig, shell_bin, &fixture);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn denied_readdir_fails_closed_for_recovery_staging_and_outer_pruning() {
        use std::os::unix::fs::PermissionsExt;

        let rig = ShellRig::new("denied-readdir");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);

        let race_find_bin = rig.tmp.path().join("race-find-bin");
        std::fs::create_dir_all(&race_find_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), race_find_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &race_find_bin.join("find"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    */.staging.recover.race01)\n",
                "      if [ ! -f \"$RACE_FIRED\" ]; then\n",
                "        : > \"$RACE_FIRED\"\n",
                "        /usr/bin/chmod 0100 \"$RACE_DIR\"\n",
                "      fi\n",
                "      ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/find \"$@\"\n",
            ),
        );

        let deny_snaps_bin = rig.tmp.path().join("deny-snaps-bin");
        std::fs::create_dir_all(&deny_snaps_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), deny_snaps_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &deny_snaps_bin.join("find"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  if [ \"$a\" = \".\" ] && [ \"$(pwd -P)\" = \"$TARGET_SNAPS_CANON\" ] && [ ! -f \"$SNAPS_DENIED\" ]; then\n",
                "    : > \"$SNAPS_DENIED\"\n",
                "    /usr/bin/chmod 0300 \"$TARGET_SNAPS\"\n",
                "  fi\n",
                "done\n",
                "exec /usr/bin/find \"$@\"\n",
            ),
        );

        // Verify kernel enforces permissions for this UID (skip mode-denied assertions only if root).
        let probe_dir = rig.tmp.path().join("perm-probe");
        std::fs::create_dir_all(&probe_dir).unwrap();
        std::fs::set_permissions(&probe_dir, std::fs::Permissions::from_mode(0o100)).unwrap();
        let _probe_guard = ModeGuard(vec![probe_dir.clone()]);
        if std::fs::read_dir(&probe_dir).is_ok() {
            return;
        }

        for (label, shell_bin) in [("dash", "/bin/sh"), ("bash", "bash")] {
            // 1) Mode change on `.staging.recover.race01` to 0100 AFTER preliminary `[ -r ] && [ -x ]`
            //    check, plus pre-existing 000/100/300/400 staging dirs: none may be mistaken for
            //    empty owned recovery scratch or deleted, while genuine owned scratch & debris are.
            let c_stg = rig.tmp.path().join(format!("stg-{label}"));
            let snaps_stg = c_stg.join("snapshots");
            for m in &manifests[0..2] {
                assert!(
                    rig.run_with_shell(
                        shell_bin,
                        &c_stg,
                        Some(&rig.bin),
                        &[],
                        &["reproduce", m.to_str().unwrap()]
                    )
                    .status
                    .success()
                );
            }
            let race_dir = snaps_stg.join(".staging.recover.race01");
            std::fs::create_dir_all(&race_dir).unwrap();
            std::fs::copy(&manifests[0], race_dir.join(MANIFEST_NAME)).unwrap();
            std::fs::write(race_dir.join("keep.txt"), b"do-not-delete\n").unwrap();

            let mut guarded = vec![race_dir.clone()];
            let static_modes = [
                (".staging.recover.mod000", 0o000u32, "keep.txt"),
                (".staging.recover.mod100", 0o100u32, "keep.txt"),
                (".staging.recover.mod300", 0o300u32, "keep.txt"),
                (".staging.recover.mod400", 0o400u32, "easylist.txt"),
            ];
            for (name, mode, file) in static_modes {
                let d = snaps_stg.join(name);
                std::fs::create_dir_all(&d).unwrap();
                std::fs::write(d.join(file), b"do-not-delete\n").unwrap();
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
                guarded.push(d);
            }
            let _stg_guard = ModeGuard(guarded);

            let own_empty = snaps_stg.join(".staging.recover.own001");
            std::fs::create_dir_all(&own_empty).unwrap();
            let corrupt_rep = snaps_stg.join(format!(".replacing.{}.corrupt", ids[0]));
            std::fs::create_dir_all(corrupt_rep.join("old")).unwrap();
            std::fs::write(corrupt_rep.join("old").join(MANIFEST_NAME), b"corrupt\n").unwrap();

            let fired = rig.tmp.path().join(format!("race-fired-{label}"));
            let out_stg = rig.run_with_shell(
                shell_bin,
                &c_stg,
                Some(&race_find_bin),
                &[
                    ("RACE_FIRED", fired.to_str().unwrap()),
                    ("RACE_DIR", race_dir.to_str().unwrap()),
                ],
                &["reproduce", manifests[1].to_str().unwrap()],
            );
            assert!(
                out_stg.status.success(),
                "[{label}] staging race publish failed: {}",
                String::from_utf8_lossy(&out_stg.stderr)
            );
            assert!(fired.exists(), "[{label}] post-precheck chmod hook did not fire");
            assert!(
                !own_empty.exists(),
                "[{label}] genuine empty recovery staging not reclaimed"
            );
            assert!(
                !corrupt_rep.exists(),
                "[{label}] genuine corrupt debris not pruned"
            );

            std::fs::set_permissions(&race_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                std::fs::read_to_string(race_dir.join("keep.txt")).unwrap(),
                "do-not-delete\n",
                "[{label}] race-denied .staging.recover.race01 caller file was deleted"
            );
            for (name, _, file) in static_modes {
                let d = snaps_stg.join(name);
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
                assert_eq!(
                    std::fs::read_to_string(d.join(file)).unwrap(),
                    "do-not-delete\n",
                    "[{label}] restricted {name} caller file was modified or deleted"
                );
            }

            // 2) Outer `snapshots/` becoming write/search-only (0300, denied readdir) under lock
            //    before pruning must fail closed rather than falsely claiming completed pruning.
            let c_out = rig.tmp.path().join(format!("outer-deny-{label}"));
            let snaps_out = c_out.join("snapshots");
            for (idx, m) in manifests[0..3].iter().enumerate() {
                assert!(
                    rig.run_with_shell(
                        shell_bin,
                        &c_out,
                        Some(&rig.bin),
                        &[],
                        &["reproduce", m.to_str().unwrap()]
                    )
                    .status
                    .success()
                );
                set_mtime(&snaps_out.join(&ids[idx]), 1_700_000_100 + (idx as u64) * 50);
            }
            let _out_guard = ModeGuard(vec![snaps_out.clone()]);
            let denied = rig.tmp.path().join(format!("snaps-denied-{label}"));
            let snaps_out_canon = std::fs::canonicalize(&snaps_out).unwrap();
            let out_fail = rig.run_with_shell(
                shell_bin,
                &c_out,
                Some(&deny_snaps_bin),
                &[
                    ("SNAPS_DENIED", denied.to_str().unwrap()),
                    ("TARGET_SNAPS", snaps_out.to_str().unwrap()),
                    ("TARGET_SNAPS_CANON", snaps_out_canon.to_str().unwrap()),
                ],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                denied.exists(),
                "[{label}] outer snaps chmod 0300 hook did not fire"
            );
            assert!(
                !out_fail.status.success(),
                "[{label}] publish falsely claimed completed pruning when snapshots/ readdir was denied"
            );
            assert!(
                String::from_utf8_lossy(&out_fail.stderr).contains("could not list"),
                "[{label}] unexpected stderr on denied outer readdir: {}",
                String::from_utf8_lossy(&out_fail.stderr)
            );
            assert!(
                String::from_utf8_lossy(&out_fail.stderr)
                    .contains(&format!("selected snapshot {} before retention failed", ids[3]))
            );
            assert_eq!(
                std::fs::read_link(c_out.join("current")).unwrap(),
                Path::new("snapshots").join(&ids[3])
            );
            std::fs::set_permissions(&snaps_out, std::fs::Permissions::from_mode(0o700)).unwrap();
            for id in &ids[0..4] {
                assert_eq!(
                    verify_snapshot_checked(&snaps_out.join(id)),
                    Ok(Some(id.clone())),
                    "[{label}] snapshot {id} damaged after failed prune"
                );
            }
            // Retry once readable: succeeds cleanly and expires oldest A while keeping B, C, D.
            let retry = rig.run_with_shell(
                shell_bin,
                &c_out,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                retry.status.success(),
                "[{label}] retry publish after restoring snapshots/ permissions failed: {}",
                String::from_utf8_lossy(&retry.stderr)
            );
            assert!(
                !snaps_out.join(&ids[0]).exists(),
                "[{label}] oldest A should expire on retry"
            );
            for id in &ids[1..4] {
                assert_eq!(verify_snapshot_checked(&snaps_out.join(id)), Ok(Some(id.clone())));
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn seed_ordered_live_a_rank_cache(
        rig: &ShellRig,
        shell_bin: &str,
        cache: &Path,
        ids: &[String],
        manifests: &[PathBuf],
        damage_newer_list: bool,
    ) -> (PathBuf, PathBuf, Vec<PathBuf>) {
        let snaps = cache.join("snapshots");
        for m in &manifests[0..3] {
            let out = rig.run_with_shell(
                shell_bin,
                cache,
                Some(&rig.bin),
                &[],
                &["reproduce", m.to_str().unwrap()],
            );
            assert!(
                out.status.success(),
                "[{shell_bin}] seed failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let newer_backup = snaps.join(format!(".replacing.{}.newer", ids[0]));
        let _ = write_fixture_files(&newer_backup.join("old"), "s1");
        std::fs::copy(&manifests[0], newer_backup.join("old").join(MANIFEST_NAME)).unwrap();
        if damage_newer_list {
            std::fs::write(newer_backup.join("old").join("easylist.txt"), b"damaged\n").unwrap();
        }

        let nested = snaps.join("nested_cache\n0123456789abcdef");
        let n_out = rig.run_with_shell(
            shell_bin,
            &nested,
            Some(&rig.bin),
            &[],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(
            n_out.status.success(),
            "[{shell_bin}] nested seed failed: {}",
            String::from_utf8_lossy(&n_out.stderr)
        );
        set_mtime_spec(&nested, "@1700000500.000000000");

        let bad_rep = snaps.join(format!(".replacing.{}.corrupt", ids[0]));
        std::fs::create_dir_all(bad_rep.join("old")).unwrap();
        std::fs::write(bad_rep.join("old").join(MANIFEST_NAME), b"corrupt\n").unwrap();
        let sym_rep = snaps.join(format!(".replacing.{}.sym", ids[0]));
        std::os::unix::fs::symlink("nonexistent-target", &sym_rep).unwrap();
        let junk_hold = snaps.join(".hold.nothex.junk");
        std::fs::create_dir_all(&junk_hold).unwrap();
        let own_rec = snaps.join(".staging.recover.dead02");
        std::fs::create_dir_all(&own_rec).unwrap();

        // Nanosecond order across the `.999999999` / `1.000000000` boundary:
        // older live A < B (1ns older) < newer backup A < C.
        set_mtime_spec(&snaps.join(&ids[0]), "@1700000000.000000042");
        set_mtime_spec(&snaps.join(&ids[1]), "@1700000000.999999999");
        set_mtime_spec(&newer_backup, "@1700000001.000000000");
        set_mtime_spec(&snaps.join(&ids[2]), "@1700000001.500000000");

        (newer_backup, nested, vec![bad_rep, sym_rep, junk_hold, own_rec])
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn newer_unreadable_backup_carries_rank_when_redundant_with_older_live_snapshot() {
        use std::os::unix::fs::PermissionsExt;

        let rig = ShellRig::new("live-redundant-rank");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let (id_a, id_b, id_c, id_d) = (&ids[0], &ids[1], &ids[2], &ids[3]);

        let unreadable_bin = rig.tmp.path().join("unreadable-newer-bin");
        std::fs::create_dir_all(&unreadable_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), unreadable_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &unreadable_bin.join("sha256sum"),
            "#!/bin/sh\ncase \"$(pwd -P)\" in */.replacing.*.newer/old) exit 1 ;; esac\nexec /usr/bin/sha256sum \"$@\"\n",
        );

        let offline_bin = rig.tmp.path().join("offline-curl-bin");
        std::fs::create_dir_all(&offline_bin).unwrap();
        ShellRig::write_exec(&offline_bin.join("curl"), "#!/bin/sh\nexit 1\n");

        for (label, shell_bin) in [("dash", "/bin/sh"), ("bash", "bash")] {
            // 1) Witness: ordered C, newer unreadable backup A, B, older verified LIVE A.
            //    Publishing D cleans the redundant newer backup while preserving A's logical rank
            //    ahead of B, retaining live A, C, D, expiring B, pruning debris, and preserving
            //    delimiter-named nested caches.
            let c_live = rig.tmp.path().join(format!("live-witness-{label}"));
            let snaps_live = c_live.join("snapshots");
            let (newer_bk, nested, debris) =
                seed_ordered_live_a_rank_cache(&rig, shell_bin, &c_live, &ids, &manifests, false);
            let pub_d = rig.run_with_shell(
                shell_bin,
                &c_live,
                Some(&unreadable_bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                pub_d.status.success(),
                "[{label}] witness publish D failed: {}",
                String::from_utf8_lossy(&pub_d.stderr)
            );
            assert!(
                !newer_bk.exists(),
                "[{label}] redundant newer backup A was not cleaned"
            );
            assert!(
                !snaps_live.join(id_b).exists(),
                "[{label}] older B should expire behind A"
            );
            for keep_id in [id_a, id_c, id_d] {
                assert_eq!(
                    verify_snapshot_checked(&snaps_live.join(keep_id)),
                    Ok(Some(keep_id.clone())),
                    "[{label}] snapshot {keep_id} must be retained"
                );
                assert!(
                    rig.run_with_shell(
                        shell_bin,
                        &c_live,
                        None,
                        &[],
                        &["verify", snaps_live.join(keep_id).to_str().unwrap()]
                    )
                    .status
                    .success(),
                    "[{label}] shell verify failed for retained {keep_id}"
                );
            }
            for junk in &debris {
                assert!(
                    std::fs::symlink_metadata(junk).is_err(),
                    "[{label}] genuine debris {:?} was not pruned",
                    junk
                );
            }
            assert_eq!(
                verify_snapshot_checked(&nested.join("current")),
                Ok(Some(id_a.clone())),
                "[{label}] nested delimiter cache damaged"
            );

            // 2) Same witness with real kernel EACCES (`chmod 000`) on newer backup's list file.
            let c_perm = rig.tmp.path().join(format!("live-perm-{label}"));
            let snaps_perm = c_perm.join("snapshots");
            let (perm_bk, perm_nested, _) =
                seed_ordered_live_a_rank_cache(&rig, shell_bin, &c_perm, &ids, &manifests, false);
            let perm_list = perm_bk.join("old").join("easylist.txt");
            std::fs::set_permissions(&perm_list, std::fs::Permissions::from_mode(0o000)).unwrap();
            let _list_guard = ModeGuard(vec![perm_list.clone()]);
            if std::fs::File::open(&perm_list).is_err() {
                let out_perm = rig.run_with_shell(
                    shell_bin,
                    &c_perm,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifests[3].to_str().unwrap()],
                );
                assert!(
                    out_perm.status.success(),
                    "[{label}] kernel-EACCES witness failed: {}",
                    String::from_utf8_lossy(&out_perm.stderr)
                );
                assert!(!perm_bk.exists());
                assert!(!snaps_perm.join(id_b).exists(), "[{label}] B should expire");
                for keep_id in [id_a, id_c, id_d] {
                    assert_eq!(
                        verify_snapshot_checked(&snaps_perm.join(keep_id)),
                        Ok(Some(keep_id.clone()))
                    );
                }
                assert_eq!(
                    verify_snapshot_checked(&perm_nested.join("current")),
                    Ok(Some(id_a.clone()))
                );
            }

            // 3) Control: complete backup `.replacing.<A>.complete` instead of live A, plus
            //    offline dangling-current recovery and online retry.
            let c_comp = rig.tmp.path().join(format!("complete-ctrl-{label}"));
            let snaps_comp = c_comp.join("snapshots");
            let (comp_newer, comp_nested, _) =
                seed_ordered_live_a_rank_cache(&rig, shell_bin, &c_comp, &ids, &manifests, false);
            let comp_older = snaps_comp.join(format!(".replacing.{id_a}.complete"));
            std::fs::create_dir_all(&comp_older).unwrap();
            std::fs::rename(snaps_comp.join(id_a), comp_older.join("old")).unwrap();
            set_mtime_spec(&comp_older, "@1700000000.000000042");
            let out_comp = rig.run_with_shell(
                shell_bin,
                &c_comp,
                Some(&unreadable_bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                out_comp.status.success(),
                "[{label}] complete-backup control failed: {}",
                String::from_utf8_lossy(&out_comp.stderr)
            );
            assert!(!comp_newer.exists());
            assert!(
                !snaps_comp.join(id_b).exists(),
                "[{label}] B should expire behind A"
            );
            assert_eq!(
                verify_snapshot_checked(&comp_older.join("old")),
                Ok(Some(id_a.clone()))
            );
            assert_eq!(
                verify_snapshot_checked(&comp_nested.join("current")),
                Ok(Some(id_a.clone()))
            );
            let cur_comp = c_comp.join("current");
            std::fs::remove_file(&cur_comp).unwrap();
            std::os::unix::fs::symlink(format!("snapshots/{id_a}"), &cur_comp).unwrap();
            let rec_off = rig.run_with_shell(
                shell_bin,
                &c_comp,
                Some(&offline_bin),
                &[],
                &["reproduce", cur_comp.join(MANIFEST_NAME).to_str().unwrap()],
            );
            assert!(
                !rec_off.status.success(),
                "[{label}] offline curl should fail after promote"
            );
            assert_eq!(verify_snapshot_checked(&cur_comp), Ok(Some(id_a.clone())));
            assert!(!comp_older.exists());
            let rec_retry = rig.run_with_shell(
                shell_bin,
                &c_comp,
                Some(&rig.bin),
                &[],
                &["reproduce", cur_comp.join(MANIFEST_NAME).to_str().unwrap()],
            );
            assert!(
                rec_retry.status.success(),
                "[{label}] online retry after recovery failed: {}",
                String::from_utf8_lossy(&rec_retry.stderr)
            );
            assert_eq!(verify_snapshot_checked(&cur_comp), Ok(Some(id_a.clone())));

            // 4) Control: confirmed-damaged (readable) newer partial backup A with older live A
            //    does NOT preserve A's rank ahead of B; D, C, B survive and older live A expires.
            let c_dmg = rig.tmp.path().join(format!("damaged-ctrl-{label}"));
            let snaps_dmg = c_dmg.join("snapshots");
            let (dmg_newer, dmg_nested, _) =
                seed_ordered_live_a_rank_cache(&rig, shell_bin, &c_dmg, &ids, &manifests, true);
            let out_dmg = rig.run_with_shell(
                shell_bin,
                &c_dmg,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                out_dmg.status.success(),
                "[{label}] damaged-backup control failed: {}",
                String::from_utf8_lossy(&out_dmg.stderr)
            );
            assert!(!dmg_newer.exists());
            assert!(
                !snaps_dmg.join(id_a).exists(),
                "[{label}] older live A should expire when newer backup is proved damaged"
            );
            for keep_id in [id_b, id_c, id_d] {
                assert_eq!(
                    verify_snapshot_checked(&snaps_dmg.join(keep_id)),
                    Ok(Some(keep_id.clone()))
                );
            }
            assert_eq!(
                verify_snapshot_checked(&dmg_nested.join("current")),
                Ok(Some(id_a.clone()))
            );
        }
    }

    #[cfg(target_os = "linux")]
    struct TieCase<'a> {
        manifests: &'a [PathBuf],
        ids: &'a [String],
        a_idx: usize,
        b_idx: usize,
        expect_a_retained: bool,
        tag: &'a str,
    }

    #[cfg(target_os = "linux")]
    fn assert_tie_scenario(rig: &ShellRig, shell_bin: &str, unreadable_bin: &Path, case: &TieCase<'_>) {
        let (id_a, id_b, id_c, id_d) = (
            &case.ids[case.a_idx],
            &case.ids[case.b_idx],
            &case.ids[2],
            &case.ids[3],
        );
        let tag = case.tag;
        for noop_first in [false, true] {
            let mode = if noop_first { "noop-then-d" } else { "direct-d" };
            let cache = rig.tmp.path().join(format!("tie-{tag}-{mode}"));
            let snaps = cache.join("snapshots");
            for m_idx in [case.a_idx, case.b_idx, 2usize] {
                assert!(
                    rig.run_with_shell(
                        shell_bin,
                        &cache,
                        Some(&rig.bin),
                        &[],
                        &["reproduce", case.manifests[m_idx].to_str().unwrap()]
                    )
                    .status
                    .success()
                );
            }
            let newer = snaps.join(format!(".replacing.{id_a}.newer"));
            let _ = write_fixture_files(&newer.join("old"), if case.a_idx == 0 { "s1" } else { "s2" });
            std::fs::copy(&case.manifests[case.a_idx], newer.join("old").join(MANIFEST_NAME)).unwrap();

            // Exact same nanosecond timestamp on B and A's newer backup.
            set_mtime_spec(&snaps.join(id_a), "@1700000000.000000042");
            set_mtime_spec(&snaps.join(id_b), "@1700000001.000000000");
            set_mtime_spec(&newer, "@1700000001.000000000");
            set_mtime_spec(&snaps.join(id_c), "@1700000001.500000000");

            if noop_first {
                let noop_c = rig.run_with_shell(
                    shell_bin,
                    &cache,
                    Some(unreadable_bin),
                    &[],
                    &["reproduce", case.manifests[2].to_str().unwrap()],
                );
                assert!(
                    noop_c.status.success(),
                    "[{tag}/{mode}] noop C failed: {}",
                    String::from_utf8_lossy(&noop_c.stderr)
                );
                assert!(
                    !newer.exists(),
                    "[{tag}/{mode}] redundant newer backup not cleaned"
                );
            }
            let pub_d = rig.run_with_shell(
                shell_bin,
                &cache,
                Some(unreadable_bin),
                &[],
                &["reproduce", case.manifests[3].to_str().unwrap()],
            );
            assert!(
                pub_d.status.success(),
                "[{tag}/{mode}] publish D failed: {}",
                String::from_utf8_lossy(&pub_d.stderr)
            );
            assert_eq!(
                snaps.join(id_a).exists(),
                case.expect_a_retained,
                "[{tag}/{mode}] A retention mismatch at exact mtime tie"
            );
            assert_eq!(
                snaps.join(id_b).exists(),
                !case.expect_a_retained,
                "[{tag}/{mode}] B retention mismatch at exact mtime tie"
            );
            for must_keep in [id_c, id_d] {
                assert_eq!(
                    verify_snapshot_checked(&snaps.join(must_keep)),
                    Ok(Some(must_keep.clone()))
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn assert_backup_noop_rank_persists(
        rig: &ShellRig,
        shell_bin: &str,
        unreadable_bin: &Path,
        offline_bin: &Path,
        ids: &[String],
        manifests: &[PathBuf],
        label: &str,
    ) {
        let (id_a, id_b, id_c, id_d) = (&ids[0], &ids[1], &ids[2], &ids[3]);
        for do_recovery in [false, true] {
            let mode = if do_recovery { "recover" } else { "direct" };
            let c_bk = rig.tmp.path().join(format!("noop-bk-{mode}-{label}"));
            let snaps_bk = c_bk.join("snapshots");
            let (bk_newer, bk_nested, _) =
                seed_ordered_live_a_rank_cache(rig, shell_bin, &c_bk, ids, manifests, false);
            let bk_older = snaps_bk.join(format!(".replacing.{id_a}.complete"));
            std::fs::create_dir_all(&bk_older).unwrap();
            std::fs::rename(snaps_bk.join(id_a), bk_older.join("old")).unwrap();
            set_mtime_spec(&bk_older, "@1700000000.000000042");

            for _ in 0..2 {
                let noop_c = rig.run_with_shell(
                    shell_bin,
                    &c_bk,
                    Some(unreadable_bin),
                    &[],
                    &["reproduce", manifests[2].to_str().unwrap()],
                );
                assert!(
                    noop_c.status.success(),
                    "[{label}/{mode}] backup noop C failed: {}",
                    String::from_utf8_lossy(&noop_c.stderr)
                );
            }
            assert!(!bk_newer.exists());
            assert!(bk_older.exists());

            if do_recovery {
                let cur = c_bk.join("current");
                std::fs::remove_file(&cur).unwrap();
                std::os::unix::fs::symlink(format!("snapshots/{id_a}"), &cur).unwrap();
                let rec_off = rig.run_with_shell(
                    shell_bin,
                    &c_bk,
                    Some(offline_bin),
                    &[],
                    &["reproduce", cur.join(MANIFEST_NAME).to_str().unwrap()],
                );
                assert!(!rec_off.status.success());
                assert_eq!(verify_snapshot_checked(&cur), Ok(Some(id_a.clone())));
                assert!(!bk_older.exists());
            }

            let pub_d_bk = rig.run_with_shell(
                shell_bin,
                &c_bk,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                pub_d_bk.status.success(),
                "[{label}/{mode}] publish D failed: {}",
                String::from_utf8_lossy(&pub_d_bk.stderr)
            );
            assert!(
                !snaps_bk.join(id_b).exists(),
                "[{label}/{mode}] B should expire behind A"
            );
            let survivor_dir = if do_recovery {
                snaps_bk.join(id_a)
            } else {
                bk_older.join("old")
            };
            assert_eq!(verify_snapshot_checked(&survivor_dir), Ok(Some(id_a.clone())));
            for keep_id in [id_c, id_d] {
                assert_eq!(
                    verify_snapshot_checked(&snaps_bk.join(keep_id)),
                    Ok(Some(keep_id.clone()))
                );
            }
            assert_eq!(
                verify_snapshot_checked(&bk_nested.join("current")),
                Ok(Some(id_a.clone()))
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn assert_damaged_noop_does_not_promote(
        rig: &ShellRig,
        shell_bin: &str,
        ids: &[String],
        manifests: &[PathBuf],
        label: &str,
    ) {
        let (id_a, id_b, id_c, id_d) = (&ids[0], &ids[1], &ids[2], &ids[3]);
        for use_backup in [false, true] {
            let kind = if use_backup { "bk" } else { "live" };
            let c_dmg = rig.tmp.path().join(format!("noop-dmg-{kind}-{label}"));
            let snaps_dmg = c_dmg.join("snapshots");
            let (dmg_newer, _, _) =
                seed_ordered_live_a_rank_cache(rig, shell_bin, &c_dmg, ids, manifests, true);
            let dmg_older = snaps_dmg.join(format!(".replacing.{id_a}.complete"));
            if use_backup {
                std::fs::create_dir_all(&dmg_older).unwrap();
                std::fs::rename(snaps_dmg.join(id_a), dmg_older.join("old")).unwrap();
                set_mtime_spec(&dmg_older, "@1700000000.000000042");
            }
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &c_dmg,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifests[2].to_str().unwrap()]
                )
                .status
                .success()
            );
            assert!(!dmg_newer.exists());
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &c_dmg,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifests[3].to_str().unwrap()]
                )
                .status
                .success()
            );
            assert!(!snaps_dmg.join(id_a).exists());
            assert!(!dmg_older.exists());
            for keep_id in [id_b, id_c, id_d] {
                assert_eq!(
                    verify_snapshot_checked(&snaps_dmg.join(keep_id)),
                    Ok(Some(keep_id.clone()))
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn persisted_logical_rank_survives_noop_republish_recovery_and_ties() {
        let rig = ShellRig::new("persist-rank-across-invocations");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let (id_a, id_b, id_c, id_d) = (&ids[0], &ids[1], &ids[2], &ids[3]);

        let unreadable_bin = rig.tmp.path().join("persist-unreadable-bin");
        std::fs::create_dir_all(&unreadable_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), unreadable_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &unreadable_bin.join("sha256sum"),
            "#!/bin/sh\ncase \"$(pwd -P)\" in */.replacing.*.newer/old) exit 1 ;; esac\nexec /usr/bin/sha256sum \"$@\"\n",
        );

        let fail_touch_bin = rig.tmp.path().join("fail-touch-r-bin");
        std::fs::create_dir_all(&fail_touch_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), fail_touch_bin.join("curl")).unwrap();
        std::fs::copy(unreadable_bin.join("sha256sum"), fail_touch_bin.join("sha256sum")).unwrap();
        ShellRig::write_exec(
            &fail_touch_bin.join("touch"),
            "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = \"-r\" ] && exit 1; done\nexec /usr/bin/touch \"$@\"\n",
        );

        let fail_compare_bin = rig.tmp.path().join("fail-compare-bin");
        std::fs::create_dir_all(&fail_compare_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), fail_compare_bin.join("curl")).unwrap();
        std::fs::copy(
            unreadable_bin.join("sha256sum"),
            fail_compare_bin.join("sha256sum"),
        )
        .unwrap();
        ShellRig::write_exec(&fail_compare_bin.join("awk"), "#!/bin/sh\nexit 2\n");

        let offline_bin = rig.tmp.path().join("persist-offline-bin");
        std::fs::create_dir_all(&offline_bin).unwrap();
        ShellRig::write_exec(&offline_bin.join("curl"), "#!/bin/sh\nexit 1\n");

        let (lo_idx, hi_idx) = if ids[0] < ids[1] {
            (0usize, 1usize)
        } else {
            (1usize, 0usize)
        };

        for (label, shell_bin) in [("dash", "/bin/sh"), ("bash", "bash")] {
            // 1) Live A survivor: repeated no-op `reproduce C` persists A's nanosecond rank onto
            //    `snapshots/<A>` before removing `.replacing.<A>.newer`, so a later `reproduce D`
            //    retains A, C, D and expires B (1ns older than the cleaned duplicate).
            let c_live = rig.tmp.path().join(format!("noop-live-{label}"));
            let snaps_live = c_live.join("snapshots");
            let (live_newer, live_nested, live_debris) =
                seed_ordered_live_a_rank_cache(&rig, shell_bin, &c_live, &ids, &manifests, false);
            for pass in 0..2 {
                let noop_c = rig.run_with_shell(
                    shell_bin,
                    &c_live,
                    Some(&unreadable_bin),
                    &[],
                    &["reproduce", manifests[2].to_str().unwrap()],
                );
                assert!(
                    noop_c.status.success(),
                    "[{label}] live noop C pass {pass} failed: {}",
                    String::from_utf8_lossy(&noop_c.stderr)
                );
            }
            assert!(
                !live_newer.exists(),
                "[{label}] redundant newer backup not cleaned"
            );
            for junk in &live_debris {
                assert!(std::fs::symlink_metadata(junk).is_err());
            }
            let pub_d_live = rig.run_with_shell(
                shell_bin,
                &c_live,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                pub_d_live.status.success(),
                "[{label}] live publish D after noop C failed: {}",
                String::from_utf8_lossy(&pub_d_live.stderr)
            );
            assert!(
                !snaps_live.join(id_b).exists(),
                "[{label}] B should expire behind persisted A"
            );
            for keep_id in [id_a, id_c, id_d] {
                assert_eq!(
                    verify_snapshot_checked(&snaps_live.join(keep_id)),
                    Ok(Some(keep_id.clone()))
                );
            }
            assert_eq!(
                verify_snapshot_checked(&live_nested.join("current")),
                Ok(Some(id_a.clone()))
            );

            // 2) Complete backup A survivor across repeated no-op C, direct D, and offline recovery.
            assert_backup_noop_rank_persists(
                &rig,
                shell_bin,
                &unreadable_bin,
                &offline_bin,
                &ids,
                &manifests,
                label,
            );

            // 3) Proved-damaged newer duplicate must NOT promote A across invocations.
            assert_damaged_noop_does_not_promote(&rig, shell_bin, &ids, &manifests, label);

            // 4) Exact nanosecond tie semantics: invariant across direct D vs noop C -> D for
            //    both `id_A < id_B` and `id_A > id_B`.
            let lo_tag = format!("lo-{label}");
            let hi_tag = format!("hi-{label}");
            assert_tie_scenario(
                &rig,
                shell_bin,
                &unreadable_bin,
                &TieCase {
                    manifests: &manifests,
                    ids: &ids,
                    a_idx: lo_idx,
                    b_idx: hi_idx,
                    expect_a_retained: true,
                    tag: &lo_tag,
                },
            );
            assert_tie_scenario(
                &rig,
                shell_bin,
                &unreadable_bin,
                &TieCase {
                    manifests: &manifests,
                    ids: &ids,
                    a_idx: hi_idx,
                    b_idx: lo_idx,
                    expect_a_retained: false,
                    tag: &hi_tag,
                },
            );

            // 5) Failure/order guard: if persisting the newer duplicate's mtime (`touch -m -r`)
            //    fails, pruning must fail closed BEFORE deleting the duplicate, and retry works.
            let c_err = rig.tmp.path().join(format!("touch-err-{label}"));
            let snaps_err = c_err.join("snapshots");
            let (err_newer, _, _) =
                seed_ordered_live_a_rank_cache(&rig, shell_bin, &c_err, &ids, &manifests, false);
            for (bin, expected) in [
                (&fail_compare_bin, "could not compare snapshot mtimes"),
                (&fail_touch_bin, "could not preserve snapshot mtime"),
            ] {
                let failure = rig.run_with_shell(
                    shell_bin,
                    &c_err,
                    Some(bin),
                    &[],
                    &["reproduce", manifests[2].to_str().unwrap()],
                );
                assert!(!failure.status.success(), "[{label}] expected {expected}");
                let diagnostic = String::from_utf8_lossy(&failure.stderr);
                assert!(diagnostic.contains(expected), "[{label}] {diagnostic}");
                assert!(err_newer.exists(), "[{label}] newer duplicate was removed");
            }
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &c_err,
                    Some(&unreadable_bin),
                    &[],
                    &["reproduce", manifests[2].to_str().unwrap()]
                )
                .status
                .success()
            );
            assert!(!err_newer.exists());
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &c_err,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifests[3].to_str().unwrap()]
                )
                .status
                .success()
            );
            assert!(!snaps_err.join(id_b).exists());
            assert_eq!(
                verify_snapshot_checked(&snaps_err.join(id_a)),
                Ok(Some(id_a.clone()))
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_find_reporter_and_removal_errors_propagate_under_both_shells() {
        let rig = ShellRig::new("reporter-and-removal-errors");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let (id_a, id_b, id_c, id_d) = (&ids[0], &ids[1], &ids[2], &ids[3]);

        let bad_printf_bin = rig.tmp.path().join("bad-printf-bin");
        std::fs::create_dir_all(&bad_printf_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), bad_printf_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &bad_printf_bin.join("printf"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ \"${1:-}\" = \"${FAIL_PRINTF_FMT:-}\" ]; then\n",
                "  : > \"$PRINTF_HIT\"\n",
                "  exit 1\n",
                "fi\n",
                "exec /usr/bin/printf \"$@\"\n",
            ),
        );

        let bad_rm_bin = rig.tmp.path().join("bad-rm-bin");
        std::fs::create_dir_all(&bad_rm_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), bad_rm_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &bad_rm_bin.join("rm"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    *\"$FAIL_RM_SUBSTR\"*)\n",
                "      : > \"$RM_HIT\"\n",
                "      exit 1 ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/rm \"$@\"\n",
            ),
        );

        for (label, shell_bin) in [("dash", "/bin/sh"), ("bash", "bash")] {
            // 1) Failed batched `bad%.0s\n` reporter inside `is_owned_recovery_staging_dir`:
            //    `find` exits non-zero, staging dir with unexpected subdirectory is retained
            //    untouched (never mistaken for owned empty scratch), while valid empty recovery
            //    staging IS reclaimed and non-owned staging with notes.txt stays untouched.
            let c_rep = rig.tmp.path().join(format!("rep-bad-{label}"));
            let snaps_rep = c_rep.join("snapshots");
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &c_rep,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifests[0].to_str().unwrap()]
                )
                .status
                .success()
            );
            let caller_sub = snaps_rep.join(".staging.recover.rep002");
            std::fs::create_dir_all(caller_sub.join("sub")).unwrap();
            std::fs::write(caller_sub.join("sub").join("keep.txt"), b"keep-sub\n").unwrap();
            let own_empty = snaps_rep.join(".staging.recover.own002");
            std::fs::create_dir_all(&own_empty).unwrap();
            let caller_file = snaps_rep.join(".staging.recover.usr002");
            std::fs::create_dir_all(&caller_file).unwrap();
            std::fs::write(caller_file.join("notes.txt"), b"keep-notes\n").unwrap();

            let hit_bad = rig.tmp.path().join(format!("hit-bad-{label}"));
            let out_bad = rig.run_with_shell(
                shell_bin,
                &c_rep,
                Some(&bad_printf_bin),
                &[
                    ("FAIL_PRINTF_FMT", "bad%.0s\\n"),
                    ("PRINTF_HIT", hit_bad.to_str().unwrap()),
                ],
                &["reproduce", manifests[0].to_str().unwrap()],
            );
            assert!(
                out_bad.status.success(),
                "[{label}] bad-marker staging retain run failed: {}",
                String::from_utf8_lossy(&out_bad.stderr)
            );
            assert!(hit_bad.exists(), "[{label}] bad%.0s\\n printf stub did not fire");
            assert_eq!(
                std::fs::read_to_string(caller_sub.join("sub").join("keep.txt")).unwrap(),
                "keep-sub\n",
                "[{label}] failed reporter deleted non-owned staging dir"
            );
            assert!(
                !own_empty.exists(),
                "[{label}] valid empty staging control not reclaimed"
            );
            assert_eq!(
                std::fs::read_to_string(caller_file.join("notes.txt")).unwrap(),
                "keep-notes\n"
            );

            // 2) Failed `dir%.0s\n` reporter on outer enumeration fails closed non-zero.
            let hit_dir = rig.tmp.path().join(format!("hit-dir-{label}"));
            let out_dir = rig.run_with_shell(
                shell_bin,
                &c_rep,
                Some(&bad_printf_bin),
                &[
                    ("FAIL_PRINTF_FMT", "dir%.0s\\n"),
                    ("PRINTF_HIT", hit_dir.to_str().unwrap()),
                ],
                &["reproduce", manifests[0].to_str().unwrap()],
            );
            assert!(hit_dir.exists(), "[{label}] dir%.0s\\n printf stub did not fire");
            assert!(
                !out_dir.status.success(),
                "[{label}] failed outer find reporter falsely returned success"
            );

            // 3) Refused debris removal propagates non-zero exit status cleanly.
            let c_rm = rig.tmp.path().join(format!("rm-fail-{label}"));
            let snaps_rm = c_rm.join("snapshots");
            for (idx, m) in manifests[0..3].iter().enumerate() {
                assert!(
                    rig.run_with_shell(
                        shell_bin,
                        &c_rm,
                        Some(&rig.bin),
                        &[],
                        &["reproduce", m.to_str().unwrap()]
                    )
                    .status
                    .success()
                );
                set_mtime(&snaps_rm.join(&ids[idx]), 1_700_000_100 + (idx as u64) * 50);
            }
            let corrupt_rep = snaps_rm.join(format!(".replacing.{id_a}.refused"));
            std::fs::create_dir_all(corrupt_rep.join("old")).unwrap();
            std::fs::write(corrupt_rep.join("old").join(MANIFEST_NAME), b"corrupt\n").unwrap();

            let hit_debris = rig.tmp.path().join(format!("hit-debris-{label}"));
            let out_debris = rig.run_with_shell(
                shell_bin,
                &c_rm,
                Some(&bad_rm_bin),
                &[
                    ("FAIL_RM_SUBSTR", ".refused"),
                    ("RM_HIT", hit_debris.to_str().unwrap()),
                ],
                &["reproduce", manifests[2].to_str().unwrap()],
            );
            assert!(hit_debris.exists(), "[{label}] debris rm stub did not fire");
            assert!(
                !out_debris.status.success(),
                "[{label}] refused debris removal falsely returned success"
            );
            assert!(!corrupt_rep.exists());
            assert_eq!(matching_entries(&snaps_rm, ".pruning.").len(), 1);
            // Once removal works again, detached pruning debris cleans up cleanly.
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &c_rm,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifests[2].to_str().unwrap()]
                )
                .status
                .success()
            );
            assert!(!corrupt_rep.exists());
            assert!(matching_entries(&snaps_rm, ".pruning.").is_empty());

            // 4) Refused expired-ID removal on 4th distinct ID propagates non-zero status while
            //    keeping A detached inside `.pruning.*`; ordinary keep=3 retry cleans it cleanly.
            let hit_exp = rig.tmp.path().join(format!("hit-exp-{label}"));
            let out_exp = rig.run_with_shell(
                shell_bin,
                &c_rm,
                Some(&bad_rm_bin),
                &[
                    ("FAIL_RM_SUBSTR", id_a.as_str()),
                    ("RM_HIT", hit_exp.to_str().unwrap()),
                ],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(hit_exp.exists(), "[{label}] expired-ID rm stub did not fire");
            assert!(
                !out_exp.status.success(),
                "[{label}] refused expired-ID removal falsely returned success"
            );
            assert!(!snaps_rm.join(id_a).exists());
            assert_eq!(matching_entries(&snaps_rm, ".pruning.").len(), 1);

            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &c_rm,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifests[3].to_str().unwrap()]
                )
                .status
                .success()
            );
            assert!(!snaps_rm.join(id_a).exists());
            assert!(matching_entries(&snaps_rm, ".pruning.").is_empty());
            for keep_id in [id_b, id_c, id_d] {
                assert_eq!(
                    verify_snapshot_checked(&snaps_rm.join(keep_id)),
                    Ok(Some(keep_id.clone()))
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn seed_abc_with_arbitrary_pruning_dirs(
        rig: &ShellRig,
        shell_bin: &str,
        cache: &Path,
        ids: &[String],
        manifests: &[PathBuf],
    ) -> (Vec<PathBuf>, PathBuf, Option<PathBuf>) {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let snaps = cache.join("snapshots");
        for (idx, m) in manifests[0..3].iter().enumerate() {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    cache,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()]
                )
                .status
                .success()
            );
            set_mtime(&snaps.join(&ids[idx]), 1_700_000_100 + (idx as u64) * 50);
        }

        // Pre-existing arbitrary `.pruning.*` directories and unsafe names that must never be
        // claimed or deleted by protocol pruning cleanup.
        let ext_target = rig.tmp.path().join(format!(
            "ext-prune-canary-{}",
            cache.file_name().unwrap().to_string_lossy()
        ));
        std::fs::create_dir_all(&ext_target).unwrap();
        std::fs::write(ext_target.join("secret.txt"), b"keep-ext\n").unwrap();
        let valid_marker_src = ext_target.join("marker-src");
        std::fs::write(&valid_marker_src, b"# picket top-lists pruning\n").unwrap();

        let empty_dir = snaps.join(".pruning.empty1");
        let caller_dir = snaps.join(".pruning.callr1");
        let bad_mk_dir = snaps.join(".pruning.badmk1");
        let extra_dir = snaps.join(".pruning.extra1");
        let sym_mk_dir = snaps.join(".pruning.symmk1");
        let sym_ch_dir = snaps.join(".pruning.symch1");
        let long_dir = snaps.join(".pruning.customlong");
        let nl_dir = snaps.join(".pruning.nl0001\n");
        let link_dir = snaps.join(".pruning.link01");

        for d in [
            &empty_dir,
            &caller_dir,
            &bad_mk_dir,
            &extra_dir,
            &sym_mk_dir,
            &sym_ch_dir,
            &long_dir,
            &nl_dir,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(caller_dir.join("keep.txt"), b"keep\n").unwrap();
        std::fs::write(bad_mk_dir.join(".picket-pruning"), b"wrong marker\n").unwrap();
        std::fs::create_dir_all(bad_mk_dir.join("0123456789abcdef")).unwrap();
        std::fs::write(extra_dir.join(".picket-pruning"), b"# picket top-lists pruning\n").unwrap();
        std::fs::write(extra_dir.join("keep.txt"), b"keep\n").unwrap();
        symlink(&valid_marker_src, sym_mk_dir.join(".picket-pruning")).unwrap();
        std::fs::write(
            sym_ch_dir.join(".picket-pruning"),
            b"# picket top-lists pruning\n",
        )
        .unwrap();
        symlink(&ext_target, sym_ch_dir.join("0123456789abcdef")).unwrap();
        std::fs::write(long_dir.join("keep.txt"), b"keep\n").unwrap();
        std::fs::write(nl_dir.join("keep.txt"), b"keep\n").unwrap();
        symlink(&ext_target, &link_dir).unwrap();

        let mod_dir = snaps.join(".pruning.mod100");
        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::write(mod_dir.join(".picket-pruning"), b"# picket top-lists pruning\n").unwrap();
        std::fs::write(mod_dir.join("keep.txt"), b"keep\n").unwrap();
        std::fs::set_permissions(&mod_dir, std::fs::Permissions::from_mode(0o100)).unwrap();
        let restricted = if std::fs::read_dir(&mod_dir).is_err() {
            Some(mod_dir)
        } else {
            std::fs::set_permissions(&mod_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::remove_dir_all(&mod_dir).unwrap();
            None
        };

        let preserved = vec![
            empty_dir, caller_dir, bad_mk_dir, extra_dir, sym_mk_dir, sym_ch_dir, long_dir, nl_dir, link_dir,
        ];
        (preserved, ext_target, restricted)
    }

    #[cfg(target_os = "linux")]
    fn assert_arbitrary_pruning_dirs_intact(
        preserved: &[PathBuf],
        ext_target: &Path,
        restricted: Option<&Path>,
        label: &str,
    ) {
        use std::os::unix::fs::PermissionsExt;

        for p in preserved {
            assert!(
                std::fs::symlink_metadata(p).is_ok(),
                "[{label}] pre-existing arbitrary pruning path {:?} was deleted",
                p
            );
        }
        assert_eq!(
            std::fs::read_to_string(ext_target.join("secret.txt")).unwrap(),
            "keep-ext\n",
            "[{label}] symlink target outside snapshots/ was modified"
        );
        if let Some(mod_dir) = restricted {
            std::fs::set_permissions(mod_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                std::fs::read_to_string(mod_dir.join("keep.txt")).unwrap(),
                "keep\n",
                "[{label}] restricted .pruning.mod100 caller file was deleted"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn partial_prune_and_interruption_never_promote_doomed_snapshot_or_claim_arbitrary_dirs() {
        let rig = ShellRig::new("partial-prune-atomicity");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);
        let (id_a, id_b, id_c, id_d) = (&ids[0], &ids[1], &ids[2], &ids[3]);

        // Rust/shell parity on `.pruning.*` managed name classification.
        assert!(is_managed_snapshot_entry_name(std::ffi::OsStr::new(
            ".pruning.abc123"
        )));
        assert!(!is_managed_snapshot_entry_name(std::ffi::OsStr::new(
            ".pruning.abc123\n"
        )));

        // Stub `rm` that deletes 5 of 6 files inside doomed A (bumping its directory mtime!) and
        // fails on the 6th file, reproducing the exact partial-prune bug on benign owned fixtures.
        let partial_rm_bin = rig.tmp.path().join("partial-rm-bin");
        std::fs::create_dir_all(&partial_rm_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), partial_rm_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &partial_rm_bin.join("rm"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    */\"$TARGET_A\")\n",
                "      if [ -d \"$a\" ] && [ ! -f \"$PARTIAL_HIT\" ]; then\n",
                "        : > \"$PARTIAL_HIT\"\n",
                "        /usr/bin/rm -f -- \"$a/MANIFEST.tsv\" \"$a/adguard-dns.txt\" \"$a/easylist.txt\" \"$a/hagezi-pro.txt\" \"$a/hagezi-tif.txt\"\n",
                "        exit 1\n",
                "      fi ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/rm \"$@\"\n",
            ),
        );

        // Report failure either before or after the actual rename.
        let fail_detach_bin = rig.tmp.path().join("fail-detach-mv-bin");
        std::fs::create_dir_all(&fail_detach_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), fail_detach_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &fail_detach_bin.join("mv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for last in \"$@\"; do :; done\n",
                "case \"$last\" in\n",
                "  */.pruning.*/\"$TARGET_A\")\n",
                "    : > \"$DETACH_FAIL_HIT\"\n",
                "    if [ \"${MOVE_FIRST:-0}\" = 1 ]; then /usr/bin/mv \"$@\"; fi\n",
                "    exit 1 ;;\n",
                "esac\n",
                "exec /usr/bin/mv \"$@\"\n",
            ),
        );

        // Stub `mv` that sends SIGKILL immediately after detaching A (true interruption with zero
        // error-path cleanup).
        let sigkill_after_detach_bin = rig.tmp.path().join("sigkill-detach-mv-bin");
        std::fs::create_dir_all(&sigkill_after_detach_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), sigkill_after_detach_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &sigkill_after_detach_bin.join("mv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "/usr/bin/mv \"$@\"\n",
                "for last in \"$@\"; do :; done\n",
                "case \"$last\" in\n",
                "  */.pruning.*/\"$TARGET_A\")\n",
                "    : > \"$KILL_HIT\"\n",
                "    kill -KILL \"$PPID\" ;;\n",
                "esac\n",
            ),
        );

        for (label, shell_bin) in [("dash", "/bin/sh"), ("bash", "bash")] {
            // 1) Partial deletion (5 of 6 files removed from A, 6th undeletable) + pre-existing
            //    arbitrary `.pruning.*` / unsafe dirs + retained complete backup of B:
            //    initial `reproduce D` fails cleanly; retry `reproduce D` cleans detached A and
            //    retains valid B, C, D while leaving every arbitrary dir untouched.
            let c1 = rig.tmp.path().join(format!("partial-del-{label}"));
            let snaps1 = c1.join("snapshots");
            let (arb1, ext1, mod1) =
                seed_abc_with_arbitrary_pruning_dirs(&rig, shell_bin, &c1, &ids, &manifests);
            let _mod1_guard = ModeGuard(mod1.iter().cloned().collect());
            // Keep B as a verified complete recovery backup alongside live C and current D to
            // verify complete retained backups stay safe too.
            let b_bk = snaps1.join(format!(".replacing.{id_b}.saved"));
            std::fs::create_dir_all(&b_bk).unwrap();
            std::fs::rename(snaps1.join(id_b), b_bk.join("old")).unwrap();
            set_mtime(&b_bk, 1_700_000_150);

            let p_hit = rig.tmp.path().join(format!("partial-hit-{label}"));
            let out1 = rig.run_with_shell(
                shell_bin,
                &c1,
                Some(&partial_rm_bin),
                &[
                    ("TARGET_A", id_a.as_str()),
                    ("PARTIAL_HIT", p_hit.to_str().unwrap()),
                ],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(p_hit.exists(), "[{label}] partial rm stub did not fire");
            assert!(
                !out1.status.success(),
                "[{label}] partial delete falsely succeeded"
            );
            assert!(
                !snaps1.join(id_a).exists(),
                "[{label}] doomed A remained at live path during partial deletion"
            );
            let retry1 = rig.run_with_shell(
                shell_bin,
                &c1,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                retry1.status.success(),
                "[{label}] retry D after partial deletion failed: {}",
                String::from_utf8_lossy(&retry1.stderr)
            );
            assert!(!snaps1.join(id_a).exists());
            assert_eq!(verify_snapshot_checked(&b_bk.join("old")), Ok(Some(id_b.clone())));
            assert_eq!(
                verify_snapshot_checked(&snaps1.join(id_c)),
                Ok(Some(id_c.clone()))
            );
            assert_eq!(
                verify_snapshot_checked(&snaps1.join(id_d)),
                Ok(Some(id_d.clone()))
            );
            assert_eq!(
                verify_snapshot_checked(&c1.join("current")),
                Ok(Some(id_d.clone()))
            );
            assert_eq!(
                matching_entries(&snaps1, ".pruning.").len(),
                arb1.len() + usize::from(mod1.is_some()),
                "[{label}] protocol pruning container leaked after retry"
            );
            assert_arbitrary_pruning_dirs_intact(&arb1, &ext1, mod1.as_deref(), label);

            // 2) True SIGKILL interruption immediately after detaching A (zero error-path cleanup):
            //    retry D finishes removing detached A and retains B, C, D.
            let c2 = rig.tmp.path().join(format!("sigkill-detach-{label}"));
            let snaps2 = c2.join("snapshots");
            for (idx, m) in manifests[0..3].iter().enumerate() {
                assert!(
                    rig.run_with_shell(
                        shell_bin,
                        &c2,
                        Some(&rig.bin),
                        &[],
                        &["reproduce", m.to_str().unwrap()]
                    )
                    .status
                    .success()
                );
                set_mtime(&snaps2.join(&ids[idx]), 1_700_000_100 + (idx as u64) * 50);
            }
            let k_hit = rig.tmp.path().join(format!("kill-hit-{label}"));
            let out2 = rig.run_with_shell(
                shell_bin,
                &c2,
                Some(&sigkill_after_detach_bin),
                &[("TARGET_A", id_a.as_str()), ("KILL_HIT", k_hit.to_str().unwrap())],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(k_hit.exists(), "[{label}] SIGKILL detach hook did not fire");
            assert!(!out2.status.success());
            assert!(!snaps2.join(id_a).exists());
            assert_eq!(matching_entries(&snaps2, ".pruning.").len(), 1);
            let retry2 = rig.run_with_shell(
                shell_bin,
                &c2,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                retry2.status.success(),
                "[{label}] retry after SIGKILL failed: {}",
                String::from_utf8_lossy(&retry2.stderr)
            );
            assert!(matching_entries(&snaps2, ".pruning.").is_empty());
            assert!(!snaps2.join(id_a).exists());
            for keep_id in [id_b, id_c, id_d] {
                assert_eq!(
                    verify_snapshot_checked(&snaps2.join(keep_id)),
                    Ok(Some(keep_id.clone()))
                );
            }

            // 3) Detach error with ZERO children removed (`mv` fails): A stays intact at its
            //    exact original mtime with zero `.pruning.*` leaked; retry D expires A cleanly.
            let c3 = rig.tmp.path().join(format!("zero-removed-{label}"));
            let snaps3 = c3.join("snapshots");
            for (idx, m) in manifests[0..3].iter().enumerate() {
                assert!(
                    rig.run_with_shell(
                        shell_bin,
                        &c3,
                        Some(&rig.bin),
                        &[],
                        &["reproduce", m.to_str().unwrap()]
                    )
                    .status
                    .success()
                );
                set_mtime(&snaps3.join(&ids[idx]), 1_700_000_100 + (idx as u64) * 50);
            }
            let orig_a_mtime = std::fs::metadata(snaps3.join(id_a)).unwrap().modified().unwrap();
            let d_hit = rig.tmp.path().join(format!("detach-fail-hit-{label}"));
            let out3 = rig.run_with_shell(
                shell_bin,
                &c3,
                Some(&fail_detach_bin),
                &[
                    ("TARGET_A", id_a.as_str()),
                    ("DETACH_FAIL_HIT", d_hit.to_str().unwrap()),
                ],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(d_hit.exists(), "[{label}] detach fail stub did not fire");
            assert!(!out3.status.success());
            assert_eq!(
                verify_snapshot_checked(&snaps3.join(id_a)),
                Ok(Some(id_a.clone()))
            );
            assert_eq!(
                std::fs::metadata(snaps3.join(id_a)).unwrap().modified().unwrap(),
                orig_a_mtime,
                "[{label}] zero-removed detach failure altered A's mtime"
            );
            assert!(matching_entries(&snaps3, ".pruning.").is_empty());
            let moved = rig.run_with_shell(
                shell_bin,
                &c3,
                Some(&fail_detach_bin),
                &[
                    ("TARGET_A", id_a.as_str()),
                    ("DETACH_FAIL_HIT", d_hit.to_str().unwrap()),
                    ("MOVE_FIRST", "1"),
                ],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(!moved.status.success());
            assert!(!snaps3.join(id_a).exists());
            let detached = matching_entries(&snaps3, ".pruning.");
            assert_eq!(detached.len(), 1);
            assert!(detached[0].join(".picket-pruning").is_file());
            assert_eq!(
                verify_snapshot_checked(&detached[0].join(id_a)),
                Ok(Some(id_a.clone()))
            );
            let retry3 = rig.run_with_shell(
                shell_bin,
                &c3,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                retry3.status.success(),
                "[{label}] retry after zero-removed failure failed: {}",
                String::from_utf8_lossy(&retry3.stderr)
            );
            assert!(!snaps3.join(id_a).exists());
            assert!(matching_entries(&snaps3, ".pruning.").is_empty());
            for keep_id in [id_b, id_c, id_d] {
                assert_eq!(
                    verify_snapshot_checked(&snaps3.join(keep_id)),
                    Ok(Some(keep_id.clone()))
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn assert_rust_and_shell_verify_ok(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        snap: &Path,
        expected_id: &str,
    ) {
        assert_eq!(
            verify_snapshot_checked(snap),
            Ok(Some(expected_id.to_string())),
            "[{label}] Rust verification failed for {}",
            snap.display()
        );
        let sh_ver = rig.run_with_shell(shell_bin, snap, None, &[], &["verify", snap.to_str().unwrap()]);
        assert!(
            sh_ver.status.success(),
            "[{label}] Shell verification failed for {}: {}",
            snap.display(),
            String::from_utf8_lossy(&sh_ver.stderr)
        );
        assert!(
            String::from_utf8_lossy(&sh_ver.stdout).contains(&format!("snapshot {expected_id} verified")),
            "[{label}] Shell verification output mismatch for {}: {}",
            snap.display(),
            String::from_utf8_lossy(&sh_ver.stdout)
        );
    }

    #[cfg(target_os = "linux")]
    fn seed_abc_with_unrelated_sibling(
        rig: &ShellRig,
        shell_bin: &str,
        cache: &Path,
        ids: &[String],
        manifests: &[PathBuf],
    ) -> PathBuf {
        let snaps = cache.join("snapshots");
        for (idx, m) in manifests[0..3].iter().enumerate() {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    cache,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()]
                )
                .status
                .success()
            );
            set_mtime(&snaps.join(&ids[idx]), 1_700_000_100 + (idx as u64) * 50);
        }
        let sibling = snaps.join("unrelated_sibling");
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(sibling.join("keep.txt"), b"do-not-touch\n").unwrap();
        snaps
    }

    #[cfg(target_os = "linux")]
    fn seed_replacement_abcd_snaps(
        rig: &ShellRig,
        shell_bin: &str,
        repl_cache: &Path,
        ids: &[String],
        manifests: &[PathBuf],
    ) -> PathBuf {
        let repl_snaps = repl_cache.join("snapshots");
        for (idx, m) in manifests[0..3].iter().enumerate() {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    repl_cache,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()]
                )
                .status
                .success()
            );
            set_mtime(&repl_snaps.join(&ids[idx]), 1_700_000_100 + (idx as u64) * 50);
        }
        let d_seed = rig.tmp.path().join(format!(
            "seed-d-{}",
            repl_cache.file_name().unwrap().to_string_lossy()
        ));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &d_seed,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()]
            )
            .status
            .success()
        );
        std::fs::rename(d_seed.join("snapshots").join(&ids[3]), repl_snaps.join(&ids[3])).unwrap();
        set_mtime(&repl_snaps.join(&ids[3]), 1_700_000_250);
        std::fs::remove_dir_all(&d_seed).unwrap();
        for id in &ids[0..4] {
            assert_eq!(
                verify_snapshot_checked(&repl_snaps.join(id)),
                Ok(Some(id.clone()))
            );
        }
        repl_snaps
    }

    #[cfg(target_os = "linux")]
    fn assert_replacement_abcd_untouched(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        repl_snaps: &Path,
        ids: &[String],
    ) {
        assert!(
            matching_entries(repl_snaps, ".pruning.").is_empty(),
            "[{label}] replacement snapshots/ received unexpected .pruning.* entries"
        );
        for id in &ids[0..4] {
            assert_rust_and_shell_verify_ok(rig, shell_bin, label, &repl_snaps.join(id), id);
        }
    }

    #[cfg(target_os = "linux")]
    fn write_swap_mktemp_stub(bin_dir: &Path) {
        ShellRig::write_exec(
            &bin_dir.join("mktemp"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    */.pruning.*)\n",
                "      if [ ! -f \"$SWAP_HIT\" ]; then\n",
                "        : > \"$SWAP_HIT\"\n",
                "        /usr/bin/mv -- \"$LIVE_SNAPS\" \"$ORIG_SNAPS_DST\"\n",
                "        /usr/bin/mv -- \"$REPL_SNAPS_SRC\" \"$LIVE_SNAPS\"\n",
                "      fi\n",
                "      ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/mktemp \"$@\"\n",
            ),
        );
    }

    #[cfg(target_os = "linux")]
    fn reattach_and_verify_retry_idempotent(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        orig_snaps: &Path,
        ids: &[String],
        manifest_d: &Path,
    ) {
        use std::os::unix::fs::symlink;

        let retry_root = rig.tmp.path().join(format!(
            "retry-{}",
            orig_snaps.file_name().unwrap().to_string_lossy()
        ));
        std::fs::create_dir_all(&retry_root).unwrap();
        let retry_snaps = retry_root.join("snapshots");
        std::fs::rename(orig_snaps, &retry_snaps).unwrap();
        symlink(format!("snapshots/{}", ids[3]), retry_root.join("current")).unwrap();

        for pass in ["retry", "idempotent"] {
            let out = rig.run_with_shell(
                shell_bin,
                &retry_root,
                Some(&rig.bin),
                &[],
                &["reproduce", manifest_d.to_str().unwrap()],
            );
            assert!(
                out.status.success(),
                "[{label}/{pass}] reproduce D on reattached original cache failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !retry_snaps.join(&ids[0]).exists(),
                "[{label}/{pass}] expired A reappeared"
            );
            assert!(
                matching_entries(&retry_snaps, ".pruning.").is_empty(),
                "[{label}/{pass}] .pruning.* container leaked"
            );
            for keep_id in &ids[1..4] {
                assert_rust_and_shell_verify_ok(
                    rig,
                    shell_bin,
                    &format!("{label}/{pass}"),
                    &retry_snaps.join(keep_id),
                    keep_id,
                );
            }
            assert_rust_and_shell_verify_ok(
                rig,
                shell_bin,
                &format!("{label}/{pass}"),
                &retry_root.join("current"),
                &ids[3],
            );
            assert_eq!(
                std::fs::read_to_string(retry_snaps.join("unrelated_sibling").join("keep.txt")).unwrap(),
                "do-not-touch\n",
                "[{label}/{pass}] unrelated sibling dir modified or deleted"
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn run_mid_prune_swap_basic(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
        swap_bin: &Path,
    ) {
        let cache = rig.tmp.path().join(format!("swap-basic-{label}"));
        let live_snaps = seed_abc_with_unrelated_sibling(rig, shell_bin, &cache, ids, manifests);
        let orig_dst = cache.join("snapshots.orig");
        let repl_cache = rig.tmp.path().join(format!("swap-basic-repl-{label}"));
        let repl_src = seed_replacement_abcd_snaps(rig, shell_bin, &repl_cache, ids, manifests);
        let repl_a_mtime = std::fs::metadata(repl_src.join(&ids[0]))
            .unwrap()
            .modified()
            .unwrap();

        // Hold an independent exclusive flock on the replacement directory throughout the run.
        let repl_lock = std::fs::File::open(&repl_src).unwrap();
        repl_lock.lock().unwrap();
        let swap_hit = rig.tmp.path().join(format!("swap-basic-hit-{label}"));
        let out = rig.run_with_shell(
            shell_bin,
            &cache,
            Some(swap_bin),
            &[
                ("SWAP_HIT", swap_hit.to_str().unwrap()),
                ("LIVE_SNAPS", live_snaps.to_str().unwrap()),
                ("ORIG_SNAPS_DST", orig_dst.to_str().unwrap()),
                ("REPL_SNAPS_SRC", repl_src.to_str().unwrap()),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        drop(repl_lock);

        assert!(swap_hit.exists(), "[{label}] mid-prune swap hook did not fire");
        assert!(
            !out.status.success(),
            "[{label}] publish falsely succeeded after mid-prune snapshots/ replacement"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains("snapshots directory detached from original cache root"),
            "[{label}] unexpected stderr on mid-prune swap: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_replacement_abcd_untouched(rig, shell_bin, label, &live_snaps, ids);
        assert_eq!(
            std::fs::metadata(live_snaps.join(&ids[0]))
                .unwrap()
                .modified()
                .unwrap(),
            repl_a_mtime,
            "[{label}] replacement snapshot A mtime changed"
        );

        assert!(
            !orig_dst.join(&ids[0]).exists(),
            "[{label}] original snapshots/ did not prune its own expired A"
        );
        assert!(matching_entries(&orig_dst, ".pruning.").is_empty());
        for keep_id in &ids[1..4] {
            assert_rust_and_shell_verify_ok(rig, shell_bin, label, &orig_dst.join(keep_id), keep_id);
        }
        assert_eq!(
            std::fs::read_to_string(orig_dst.join("unrelated_sibling").join("keep.txt")).unwrap(),
            "do-not-touch\n"
        );
    }

    #[cfg(target_os = "linux")]
    fn run_mid_prune_swap_partial_rm(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
        bin_dir: &Path,
    ) {
        let cache = rig.tmp.path().join(format!("swap-partial-{label}"));
        let live_snaps = seed_abc_with_unrelated_sibling(rig, shell_bin, &cache, ids, manifests);
        let orig_dst = cache.join(format!("snapshots-orig-partial-{label}"));
        let repl_cache = rig.tmp.path().join(format!("swap-partial-repl-{label}"));
        let repl_src = seed_replacement_abcd_snaps(rig, shell_bin, &repl_cache, ids, manifests);

        let repl_lock = std::fs::File::open(&repl_src).unwrap();
        repl_lock.lock().unwrap();
        let swap_hit = rig.tmp.path().join(format!("swap-partial-hit-{label}"));
        let rm_hit = rig.tmp.path().join(format!("swap-partial-rm-hit-{label}"));
        let out = rig.run_with_shell(
            shell_bin,
            &cache,
            Some(bin_dir),
            &[
                ("SWAP_HIT", swap_hit.to_str().unwrap()),
                ("LIVE_SNAPS", live_snaps.to_str().unwrap()),
                ("ORIG_SNAPS_DST", orig_dst.to_str().unwrap()),
                ("REPL_SNAPS_SRC", repl_src.to_str().unwrap()),
                ("TARGET_A", ids[0].as_str()),
                ("PARTIAL_HIT", rm_hit.to_str().unwrap()),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        drop(repl_lock);

        assert!(swap_hit.exists(), "[{label}] swap hook did not fire");
        assert!(rm_hit.exists(), "[{label}] partial rm hook did not fire");
        assert!(!out.status.success());
        assert_replacement_abcd_untouched(rig, shell_bin, label, &live_snaps, ids);
        assert!(!orig_dst.join(&ids[0]).exists());
        let detached = matching_entries(&orig_dst, ".pruning.");
        assert_eq!(detached.len(), 1);
        assert!(detached[0].join(".picket-pruning").is_file());
        assert!(detached[0].join(&ids[0]).is_dir());
        reattach_and_verify_retry_idempotent(
            rig,
            shell_bin,
            &format!("{label}-partial"),
            &orig_dst,
            ids,
            &manifests[3],
        );
    }

    #[cfg(target_os = "linux")]
    fn run_mid_prune_swap_post_rename_mv(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
        bin_dir: &Path,
    ) {
        let cache = rig.tmp.path().join(format!("swap-mvfail-{label}"));
        let live_snaps = seed_abc_with_unrelated_sibling(rig, shell_bin, &cache, ids, manifests);
        let orig_dst = cache.join(format!("snapshots-orig-mvfail-{label}"));
        let repl_cache = rig.tmp.path().join(format!("swap-mvfail-repl-{label}"));
        let repl_src = seed_replacement_abcd_snaps(rig, shell_bin, &repl_cache, ids, manifests);

        let repl_lock = std::fs::File::open(&repl_src).unwrap();
        repl_lock.lock().unwrap();
        let swap_hit = rig.tmp.path().join(format!("swap-mvfail-hit-{label}"));
        let mv_hit = rig.tmp.path().join(format!("swap-mvfail-mv-hit-{label}"));
        let out = rig.run_with_shell(
            shell_bin,
            &cache,
            Some(bin_dir),
            &[
                ("SWAP_HIT", swap_hit.to_str().unwrap()),
                ("LIVE_SNAPS", live_snaps.to_str().unwrap()),
                ("ORIG_SNAPS_DST", orig_dst.to_str().unwrap()),
                ("REPL_SNAPS_SRC", repl_src.to_str().unwrap()),
                ("TARGET_A", ids[0].as_str()),
                ("DETACH_FAIL_HIT", mv_hit.to_str().unwrap()),
                ("MOVE_FIRST", "1"),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        drop(repl_lock);

        assert!(swap_hit.exists(), "[{label}] swap hook did not fire");
        assert!(
            mv_hit.exists(),
            "[{label}] post-rename mv failure hook did not fire"
        );
        assert!(!out.status.success());
        assert_replacement_abcd_untouched(rig, shell_bin, label, &live_snaps, ids);
        assert!(!orig_dst.join(&ids[0]).exists());
        let detached = matching_entries(&orig_dst, ".pruning.");
        assert_eq!(detached.len(), 1);
        assert!(detached[0].join(".picket-pruning").is_file());
        assert_eq!(
            verify_snapshot_checked(&detached[0].join(&ids[0])),
            Ok(Some(ids[0].clone()))
        );
        reattach_and_verify_retry_idempotent(
            rig,
            shell_bin,
            &format!("{label}-mvfail"),
            &orig_dst,
            ids,
            &manifests[3],
        );
    }

    #[cfg(target_os = "linux")]
    fn run_mid_prune_swap_before_persist_mtime(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
        touch_swap_bin: &Path,
    ) {
        let cache = rig.tmp.path().join(format!("swap-mtime-{label}"));
        let live_snaps = cache.join("snapshots");
        for (idx, m) in manifests[0..2].iter().enumerate() {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &cache,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()]
                )
                .status
                .success()
            );
            set_mtime(&live_snaps.join(&ids[idx]), 1_700_000_100 + (idx as u64) * 50);
        }
        // Seed a verified newer `.hold.<id_A>.rank1` so publishing C runs `persist_newer_mtime`
        // (`touch -m -r ./.hold.<id_A>.rank1 -- ./<id_A>`) before removing the redundant hold.
        let hold_a = live_snaps.join(format!(".hold.{}.rank1", ids[0]));
        std::fs::create_dir_all(&hold_a).unwrap();
        for entry in std::fs::read_dir(live_snaps.join(&ids[0])).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), hold_a.join(entry.file_name())).unwrap();
        }
        set_mtime(&hold_a, 1_700_000_350);
        let expected_orig_a_mtime = std::fs::metadata(&hold_a).unwrap().modified().unwrap();

        let repl_cache = rig.tmp.path().join(format!("swap-mtime-repl-{label}"));
        let repl_src = seed_replacement_abcd_snaps(rig, shell_bin, &repl_cache, ids, manifests);
        set_mtime(&repl_src.join(&ids[0]), 1_700_000_050);
        let expected_repl_a_mtime = std::fs::metadata(repl_src.join(&ids[0]))
            .unwrap()
            .modified()
            .unwrap();

        let orig_dst = cache.join("snapshots.orig");
        let repl_lock = std::fs::File::open(&repl_src).unwrap();
        repl_lock.lock().unwrap();
        let swap_hit = rig.tmp.path().join(format!("swap-mtime-hit-{label}"));
        let out = rig.run_with_shell(
            shell_bin,
            &cache,
            Some(touch_swap_bin),
            &[
                ("SWAP_HIT", swap_hit.to_str().unwrap()),
                ("LIVE_SNAPS", live_snaps.to_str().unwrap()),
                ("ORIG_SNAPS_DST", orig_dst.to_str().unwrap()),
                ("REPL_SNAPS_SRC", repl_src.to_str().unwrap()),
                ("TARGET_A", ids[0].as_str()),
            ],
            &["reproduce", manifests[2].to_str().unwrap()],
        );
        drop(repl_lock);

        assert!(swap_hit.exists(), "[{label}] touch swap hook did not fire");
        assert!(
            !out.status.success(),
            "[{label}] publish falsely succeeded after mid-prune replacement before touch"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains("snapshots directory detached from original cache root"),
            "[{label}] unexpected stderr on persist_newer_mtime swap: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_replacement_abcd_untouched(rig, shell_bin, label, &live_snaps, ids);
        assert_eq!(
            std::fs::metadata(live_snaps.join(&ids[0]))
                .unwrap()
                .modified()
                .unwrap(),
            expected_repl_a_mtime,
            "[{label}] persist_newer_mtime mutated replacement snapshot A's mtime"
        );
        assert_eq!(
            std::fs::metadata(orig_dst.join(&ids[0]))
                .unwrap()
                .modified()
                .unwrap(),
            expected_orig_a_mtime,
            "[{label}] original snapshot A mtime was not updated from its own hold"
        );
        assert!(!orig_dst.join(format!(".hold.{}.rank1", ids[0])).exists());
        assert!(matching_entries(&orig_dst, ".pruning.").is_empty());
    }

    #[cfg(target_os = "linux")]
    fn run_nested_locking_and_original_manifest_parity(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
    ) {
        let (outer, b_dir, a_dir) = build_nested_managed_cache(rig, ids, &format!("nested-fd9-{label}"));
        let outer_snaps = outer.join("snapshots");
        let inner_snaps = b_dir.join("snapshots");
        let sibling = inner_snaps.join("unrelated_sibling");
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(sibling.join("keep.txt"), b"nested-keep\n").unwrap();

        assert_eq!(
            find_snapshots_lock_chain_in(&a_dir, rig.tmp.path()),
            Ok(vec![
                std::fs::canonicalize(&outer_snaps).unwrap(),
                std::fs::canonicalize(&inner_snaps).unwrap(),
            ])
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &outer.join("current"), &ids[1]);
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &a_dir, &ids[1]);

        // Publish D into nested inner cache under FD-9 anchoring + enclosing outer lock.
        let inner_pub = rig.run_with_shell(
            shell_bin,
            &b_dir,
            Some(&rig.bin),
            &[],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        assert!(
            inner_pub.status.success(),
            "[{label}] nested inner publish failed: {}",
            String::from_utf8_lossy(&inner_pub.stderr)
        );
        assert!(!a_dir.exists(), "[{label}] oldest inner snapshot was not pruned");
        assert!(matching_entries(&inner_snaps, ".pruning.").is_empty());
        assert_eq!(
            std::fs::read_to_string(sibling.join("keep.txt")).unwrap(),
            "nested-keep\n"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &b_dir.join("current"), &ids[3]);
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &outer_snaps.join(&ids[2]), &ids[2]);

        // Reproduce from the nested snapshot's original manifest into a fresh cache and verify
        // byte-for-byte manifest parity across Shell and Rust.
        let repro_dst = rig.tmp.path().join(format!("nested-repro-dst-{label}"));
        let nested_manifest = b_dir.join("current").join(MANIFEST_NAME);
        let repro_out = rig.run_with_shell(
            shell_bin,
            &repro_dst,
            Some(&rig.bin),
            &[],
            &["reproduce", nested_manifest.to_str().unwrap()],
        );
        assert!(
            repro_out.status.success(),
            "[{label}] reproduce from nested manifest failed: {}",
            String::from_utf8_lossy(&repro_out.stderr)
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &repro_dst.join("current"), &ids[3]);
        assert_eq!(
            std::fs::read(repro_dst.join("current").join(MANIFEST_NAME)).unwrap(),
            std::fs::read(&manifests[3]).unwrap(),
            "[{label}] reproduced manifest bytes diverged from original manifest"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mid_prune_snapshots_replacement_stays_anchored_to_locked_fd9() {
        let rig = ShellRig::new("fd9-anchored-prune");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);

        let swap_basic_bin = rig.tmp.path().join("swap-basic-bin");
        std::fs::create_dir_all(&swap_basic_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), swap_basic_bin.join("curl")).unwrap();
        write_swap_mktemp_stub(&swap_basic_bin);

        let swap_partial_bin = rig.tmp.path().join("swap-partial-bin");
        std::fs::create_dir_all(&swap_partial_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), swap_partial_bin.join("curl")).unwrap();
        write_swap_mktemp_stub(&swap_partial_bin);
        ShellRig::write_exec(
            &swap_partial_bin.join("rm"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    */\"$TARGET_A\")\n",
                "      if [ -d \"$a\" ] && [ ! -f \"$PARTIAL_HIT\" ]; then\n",
                "        : > \"$PARTIAL_HIT\"\n",
                "        /usr/bin/rm -f -- \"$a/MANIFEST.tsv\" \"$a/adguard-dns.txt\" \"$a/easylist.txt\" \"$a/hagezi-pro.txt\" \"$a/hagezi-tif.txt\"\n",
                "        exit 1\n",
                "      fi ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/rm \"$@\"\n",
            ),
        );

        let swap_mvfail_bin = rig.tmp.path().join("swap-mvfail-bin");
        std::fs::create_dir_all(&swap_mvfail_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), swap_mvfail_bin.join("curl")).unwrap();
        write_swap_mktemp_stub(&swap_mvfail_bin);
        ShellRig::write_exec(
            &swap_mvfail_bin.join("mv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for last in \"$@\"; do :; done\n",
                "case \"$last\" in\n",
                "  */.pruning.*/\"$TARGET_A\")\n",
                "    : > \"$DETACH_FAIL_HIT\"\n",
                "    if [ \"${MOVE_FIRST:-0}\" = 1 ]; then /usr/bin/mv \"$@\"; fi\n",
                "    exit 1 ;;\n",
                "esac\n",
                "exec /usr/bin/mv \"$@\"\n",
            ),
        );

        let swap_touch_bin = rig.tmp.path().join("swap-touch-bin");
        std::fs::create_dir_all(&swap_touch_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), swap_touch_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &swap_touch_bin.join("touch"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "is_ref=0\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    -r) is_ref=1 ;;\n",
                "    */\"$TARGET_A\")\n",
                "      if [ \"$is_ref\" -eq 1 ] && [ ! -f \"$SWAP_HIT\" ]; then\n",
                "        : > \"$SWAP_HIT\"\n",
                "        /usr/bin/mv -- \"$LIVE_SNAPS\" \"$ORIG_SNAPS_DST\"\n",
                "        /usr/bin/mv -- \"$REPL_SNAPS_SRC\" \"$LIVE_SNAPS\"\n",
                "      fi\n",
                "      ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/touch \"$@\"\n",
            ),
        );

        for (label, shell_bin) in [("dash", "/bin/sh"), ("bash", "bash")] {
            run_mid_prune_swap_basic(&rig, shell_bin, label, &ids, &manifests, &swap_basic_bin);
            run_mid_prune_swap_partial_rm(&rig, shell_bin, label, &ids, &manifests, &swap_partial_bin);
            run_mid_prune_swap_post_rename_mv(&rig, shell_bin, label, &ids, &manifests, &swap_mvfail_bin);
            run_mid_prune_swap_before_persist_mtime(
                &rig,
                shell_bin,
                label,
                &ids,
                &manifests,
                &swap_touch_bin,
            );
            run_nested_locking_and_original_manifest_parity(&rig, shell_bin, label, &ids, &manifests);
        }
    }

    #[cfg(target_os = "linux")]
    fn run_make_hold_copy_failure_preserves_current(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
        fail_hold_bin: &Path,
    ) {
        let cache = rig.tmp.path().join(format!("hold-copy-fail-{label}"));
        let snaps = cache.join("snapshots");
        assert!(
            rig.run_with_shell(
                shell_bin,
                &cache,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        std::fs::write(snaps.join(&ids[0]).join("easylist.txt"), b"damaged\n").unwrap();

        let ln_hit = rig.tmp.path().join(format!("hold-ln-hit-{label}"));
        let cp_hit = rig.tmp.path().join(format!("hold-cp-hit-{label}"));
        let out = rig.run_with_shell(
            shell_bin,
            &cache,
            Some(fail_hold_bin),
            &[
                ("HOLD_LN_HIT", ln_hit.to_str().unwrap()),
                ("HOLD_CP_HIT", cp_hit.to_str().unwrap()),
            ],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(ln_hit.exists(), "[{label}] hold ln stub did not fire");
        assert!(cp_hit.exists(), "[{label}] hold cp stub did not fire");
        assert!(
            !out.status.success(),
            "[{label}] reproduce falsely succeeded when make_hold_copy failed"
        );
        assert_eq!(
            std::fs::read_link(cache.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[0])),
            "[{label}] current switched to incomplete hold after make_hold_copy failure"
        );
        assert!(
            matching_entries(&snaps, ".hold.").is_empty(),
            "[{label}] failed incomplete hold directory leaked"
        );
        assert!(
            matching_entries(&snaps, ".replacing.").is_empty(),
            "[{label}] unexpected .replacing.* created after hold copy failure"
        );

        let retry = rig.run_with_shell(
            shell_bin,
            &cache,
            Some(&rig.bin),
            &[],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(
            retry.status.success(),
            "[{label}] retry repair after make_hold_copy failure failed: {}",
            String::from_utf8_lossy(&retry.stderr)
        );
        assert_eq!(
            std::fs::read_link(cache.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[0]))
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &cache.join("current"), &ids[0]);
    }

    #[cfg(target_os = "linux")]
    fn run_ambiguous_committed_hold_and_backup_renames(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
        commit_fail_mv_bin: &Path,
    ) {
        // 1a) `mv -T` switching `./current` to `.hold` commits on disk then exits non-zero:
        //     `publish` must detect exact symlink inode and preserve the selected hold.
        let c_hold = rig.tmp.path().join(format!("ambig-hold-mv-{label}"));
        let snaps_h = c_hold.join("snapshots");
        assert!(
            rig.run_with_shell(
                shell_bin,
                &c_hold,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        std::fs::write(snaps_h.join(&ids[0]).join("easylist.txt"), b"damaged\n").unwrap();

        let hit_cur = rig.tmp.path().join(format!("ambig-cur-hit-{label}"));
        let out_cur = rig.run_with_shell(
            shell_bin,
            &c_hold,
            Some(commit_fail_mv_bin),
            &[
                ("COMMIT_FAIL_MODE", "current"),
                ("COMMIT_FAIL_HIT", hit_cur.to_str().unwrap()),
            ],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(
            hit_cur.exists(),
            "[{label}] current commit-fail mv stub did not fire"
        );
        assert!(!out_cur.status.success());
        let cur_link = std::fs::read_link(c_hold.join("current")).unwrap();
        let cur_str = cur_link.to_string_lossy();
        assert!(
            cur_str.starts_with(&format!("snapshots/.hold.{}.", ids[0])),
            "[{label}] expected current to point at committed hold, got {cur_str}"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_hold.join("current"), &ids[0]);
        assert!(matching_entries(&c_hold, ".current.new.").is_empty());

        let retry_cur = rig.run_with_shell(
            shell_bin,
            &c_hold,
            Some(&rig.bin),
            &[],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(
            retry_cur.status.success(),
            "[{label}] retry after committed hold-switch failure failed: {}",
            String::from_utf8_lossy(&retry_cur.stderr)
        );
        assert_eq!(
            std::fs::read_link(c_hold.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[0]))
        );
        assert!(matching_entries(&snaps_h, ".hold.").is_empty());
        assert!(matching_entries(&snaps_h, ".replacing.").is_empty());
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_hold.join("current"), &ids[0]);

        // 1b) `mv -T` moving damaged non-current `old` into `.replacing.<id>/old` commits then
        //     exits non-zero: must preserve the sole recoverable backup instead of removing it.
        let c_bk = rig.tmp.path().join(format!("ambig-bk-mv-{label}"));
        let snaps_bk = c_bk.join("snapshots");
        for m in &manifests[0..2] {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &c_bk,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()]
                )
                .status
                .success()
            );
        }
        std::fs::write(snaps_bk.join(&ids[0]).join("easylist.txt"), b"damaged\n").unwrap();
        let hit_bk = rig.tmp.path().join(format!("ambig-bk-hit-{label}"));
        let out_bk = rig.run_with_shell(
            shell_bin,
            &c_bk,
            Some(commit_fail_mv_bin),
            &[
                ("COMMIT_FAIL_MODE", "backup"),
                ("COMMIT_FAIL_HIT", hit_bk.to_str().unwrap()),
            ],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(
            hit_bk.exists(),
            "[{label}] backup commit-fail mv stub did not fire"
        );
        assert!(!out_bk.status.success());
        assert!(!snaps_bk.join(&ids[0]).exists());
        let reps = matching_entries(&snaps_bk, &format!(".replacing.{}.", ids[0]));
        assert_eq!(reps.len(), 1, "[{label}] sole recoverable backup was deleted");
        assert_eq!(
            std::fs::read(reps[0].join("old").join(MANIFEST_NAME)).unwrap(),
            std::fs::read(&manifests[0]).unwrap(),
            "[{label}] retained backup manifest damaged"
        );
        let retry_bk = rig.run_with_shell(
            shell_bin,
            &c_bk,
            Some(&rig.bin),
            &[],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(
            retry_bk.status.success(),
            "[{label}] retry after committed backup-move failure failed: {}",
            String::from_utf8_lossy(&retry_bk.stderr)
        );
        assert!(matching_entries(&snaps_bk, ".replacing.").is_empty());
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_bk.join("current"), &ids[0]);
    }

    #[cfg(target_os = "linux")]
    fn run_root_current_temp_isolation_and_no_orphan_accumulation(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
    ) {
        use std::os::unix::fs::symlink;

        // 2a) Root FD 7 lock serializes competing publishers across `snapshots/` replacement,
        //     and `prune_snapshots_locked` only touches its own FD 9 `.current.new.<dev>_<ino>`
        //     slot (never unlinking foreign `.current.new.*` links or caller `.current.new.caller`).
        let orig_bin = rig.tmp.path().join(format!("cur-iso-orig-bin-{label}"));
        std::fs::create_dir_all(&orig_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), orig_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &orig_bin.join("mktemp"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    */.pruning.*)\n",
                "      if [ ! -f \"$SWAPPED_SIG\" ]; then\n",
                "        /usr/bin/mv -- \"$LIVE_SNAPS\" \"$ORIG_SNAPS_DST\"\n",
                "        /usr/bin/mv -- \"$REPL_SNAPS_SRC\" \"$LIVE_SNAPS\"\n",
                "        : > \"$SWAPPED_SIG\"\n",
                "        i=0\n",
                "        while [ ! -f \"$ORIG_GO\" ]; do i=$((i + 1)); [ \"$i\" -lt 1000 ] || exit 1; sleep 0.01; done\n",
                "      fi ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/mktemp \"$@\"\n",
            ),
        );

        let repl_bin = rig.tmp.path().join(format!("cur-iso-repl-bin-{label}"));
        std::fs::create_dir_all(&repl_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), repl_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &repl_bin.join("flock"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "is_fd7=0\n",
                "for a in \"$@\"; do [ \"$a\" = \"7\" ] && is_fd7=1; done\n",
                "if [ \"$is_fd7\" -eq 1 ]; then\n",
                "  if /usr/bin/flock -n \"$@\" 2>/dev/null; then\n",
                "    printf 'uncontended\\n' >> \"$ROOT_FLOCK_STATE\"\n",
                "    : > \"$ROOT_FLOCK_MARK\"\n",
                "    exit 0\n",
                "  fi\n",
                "  printf 'contended\\n' >> \"$ROOT_FLOCK_STATE\"\n",
                "  : > \"$ROOT_FLOCK_MARK\"\n",
                "fi\n",
                "exec /usr/bin/flock \"$@\"\n",
            ),
        );

        let cache = rig.tmp.path().join(format!("cur-iso-cache-{label}"));
        let live_snaps = seed_abc_with_unrelated_sibling(rig, shell_bin, &cache, ids, manifests);
        let caller_dir = cache.join(".current.new.caller");
        std::fs::create_dir_all(&caller_dir).unwrap();
        std::fs::write(caller_dir.join("keep.txt"), b"caller-keep\n").unwrap();
        let foreign_link = cache.join(".current.new.0_999999999");
        symlink(format!("snapshots/{}", ids[2]), &foreign_link).unwrap();

        let repl_cache = rig.tmp.path().join(format!("cur-iso-repl-{label}"));
        let repl_src = seed_replacement_abcd_snaps(rig, shell_bin, &repl_cache, ids, manifests);
        let orig_dst = cache.join("snapshots.orig");
        let swapped_sig = rig.tmp.path().join(format!("cur-iso-swapped-{label}"));
        let orig_go = rig.tmp.path().join(format!("cur-iso-orig-go-{label}"));
        let root_flock_mark = rig.tmp.path().join(format!("cur-iso-fd7-mark-{label}"));
        let root_flock_state = rig.tmp.path().join(format!("cur-iso-fd7-state-{label}"));

        let t_orig = rig.spawn_with_shell(
            shell_bin,
            &cache,
            &orig_bin,
            None,
            &[
                ("SWAPPED_SIG", swapped_sig.to_str().unwrap()),
                ("ORIG_GO", orig_go.to_str().unwrap()),
                ("LIVE_SNAPS", live_snaps.to_str().unwrap()),
                ("ORIG_SNAPS_DST", orig_dst.to_str().unwrap()),
                ("REPL_SNAPS_SRC", repl_src.to_str().unwrap()),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );

        ShellRig::wait_for_path(&swapped_sig, "orig publisher snapshots swap");

        // Competing replacement publisher must block on root FD 7 until orig exits.
        let t_repl = rig.spawn_with_shell(
            shell_bin,
            &cache,
            &repl_bin,
            None,
            &[
                ("ROOT_FLOCK_MARK", root_flock_mark.to_str().unwrap()),
                ("ROOT_FLOCK_STATE", root_flock_state.to_str().unwrap()),
            ],
            &["reproduce", manifests[2].to_str().unwrap()],
        );

        ShellRig::wait_for_path(&root_flock_mark, "replacement publisher root FD 7 contention");
        assert_eq!(
            std::fs::read_to_string(&root_flock_state).unwrap().trim(),
            "contended",
            "[{label}] competing replacement publisher did not serialize on root FD 7"
        );

        std::fs::write(&orig_go, b"go").unwrap();
        let orig_out = t_orig.join().unwrap();
        assert!(!orig_out.status.success());
        assert!(
            String::from_utf8_lossy(&orig_out.stderr)
                .contains("snapshots directory detached from original cache root"),
            "[{label}] unexpected stderr: {}",
            String::from_utf8_lossy(&orig_out.stderr)
        );
        let repl_out = t_repl.join().unwrap();
        assert!(
            repl_out.status.success(),
            "[{label}] replacement publisher failed after root lock handoff: {}",
            String::from_utf8_lossy(&repl_out.stderr)
        );
        assert!(
            std::fs::symlink_metadata(&foreign_link).is_ok(),
            "[{label}] publisher unlinked foreign .current.new.* symlink"
        );
        assert_eq!(
            std::fs::read_to_string(caller_dir.join("keep.txt")).unwrap(),
            "caller-keep\n",
            "[{label}] caller .current.new.caller directory was removed"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &cache.join("current"), &ids[2]);

        // 2b) Repeated SIGKILL between `ln -s` and `mv -T` reuses the single per-FD-9 slot
        //     without orphan accumulation, and the next successful publish removes it cleanly.
        let kill_ln_bin = rig.tmp.path().join(format!("kill-ln-bin-{label}"));
        std::fs::create_dir_all(&kill_ln_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), kill_ln_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &kill_ln_bin.join("ln"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "/usr/bin/ln \"$@\"\n",
                "for last in \"$@\"; do :; done\n",
                "case \"$last\" in\n",
                "  ./.current.new.*) kill -KILL \"$PPID\" ;;\n",
                "esac\n",
            ),
        );
        let c_orb = rig.tmp.path().join(format!("cur-no-orphan-{label}"));
        for round in 0..3 {
            let k_out = rig.run_with_shell(
                shell_bin,
                &c_orb,
                Some(&kill_ln_bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()],
            );
            assert!(!k_out.status.success());
            assert_eq!(
                matching_entries(&c_orb, ".current.new.").len(),
                1,
                "[{label}] orphan .current.new.* accumulated on SIGKILL round {round}"
            );
        }
        let recover_orb = rig.run_with_shell(
            shell_bin,
            &c_orb,
            Some(&rig.bin),
            &[],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(
            recover_orb.status.success(),
            "[{label}] recovery after repeated SIGKILL failed: {}",
            String::from_utf8_lossy(&recover_orb.stderr)
        );
        assert!(
            matching_entries(&c_orb, ".current.new.").is_empty(),
            "[{label}] .current.new.* not reclaimed after recovery"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_orb.join("current"), &ids[0]);
    }

    #[cfg(target_os = "linux")]
    fn run_staging_pinned_across_mid_download_snapshots_swap(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
    ) {
        let swap_curl_bin = rig.tmp.path().join(format!("swap-curl-bin-{label}"));
        std::fs::create_dir_all(&swap_curl_bin).unwrap();
        ShellRig::write_exec(
            &swap_curl_bin.join("curl"),
            &format!(
                concat!(
                    "#!/bin/sh\nset -eu\n",
                    "\"{}\" \"$@\"\n",
                    "if [ ! -f \"$DL_SWAP_HIT\" ]; then\n",
                    "  st_base=$(basename \"$(pwd -P)\")\n",
                    "  printf '%s\\n' \"$st_base\" > \"$DL_SWAP_HIT\"\n",
                    "  /usr/bin/mv -- \"$LIVE_SNAPS\" \"$ORIG_SNAPS_DST\"\n",
                    "  /usr/bin/mv -- \"$REPL_SNAPS_SRC\" \"$LIVE_SNAPS\"\n",
                    "  /usr/bin/mkdir -p \"$LIVE_SNAPS/$st_base\"\n",
                    "  printf 'repl-only\\n' > \"$LIVE_SNAPS/$st_base/repl-sentinel.txt\"\n",
                    "fi\n",
                ),
                rig.bin.join("curl").display()
            ),
        );

        let cache = rig.tmp.path().join(format!("dl-pin-cache-{label}"));
        let live_snaps = cache.join("snapshots");
        assert!(
            rig.run_with_shell(
                shell_bin,
                &cache,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let repl_cache = rig.tmp.path().join(format!("dl-pin-repl-{label}"));
        let repl_src = seed_replacement_abcd_snaps(rig, shell_bin, &repl_cache, ids, manifests);
        let orig_dst = cache.join("snapshots.orig");
        let hit = rig.tmp.path().join(format!("dl-pin-hit-{label}"));

        let out = rig.run_with_shell(
            shell_bin,
            &cache,
            Some(&swap_curl_bin),
            &[
                ("DL_SWAP_HIT", hit.to_str().unwrap()),
                ("LIVE_SNAPS", live_snaps.to_str().unwrap()),
                ("ORIG_SNAPS_DST", orig_dst.to_str().unwrap()),
                ("REPL_SNAPS_SRC", repl_src.to_str().unwrap()),
            ],
            &["reproduce", manifests[1].to_str().unwrap()],
        );
        assert!(hit.exists(), "[{label}] mid-download swap hook did not fire");
        assert!(
            !out.status.success(),
            "[{label}] publish falsely succeeded after mid-download snapshots/ replacement"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains("snapshots directory detached from original cache root"),
            "[{label}] unexpected stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let st_base = std::fs::read_to_string(&hit).unwrap().trim().to_string();
        let repl_decoy = live_snaps.join(&st_base);
        let decoy_entries: Vec<String> = std::fs::read_dir(&repl_decoy)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            decoy_entries,
            vec!["repl-sentinel.txt".to_string()],
            "[{label}] downloads or manifest leaked into replacement snapshots/{st_base}: {decoy_entries:?}"
        );
        assert!(
            matching_entries(&orig_dst, ".staging.").is_empty(),
            "[{label}] original staging directory was not cleaned via FD 9"
        );
        assert_replacement_abcd_untouched(rig, shell_bin, label, &live_snaps, ids);
    }

    #[cfg(target_os = "linux")]
    fn run_exact_target_rename_and_postcondition_anti_nesting(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
        commit_fail_mv_bin: &Path,
    ) {
        use std::os::unix::fs::symlink;

        // 4a) Damaged-snapshot repair where `mv -T ./$staging ./$pub_id` commits then exits 1:
        //     must NOT attempt rollback that could nest `old` inside `./$pub_id/old`.
        let c_rep = rig.tmp.path().join(format!("anti-nest-rep-{label}"));
        let snaps_r = c_rep.join("snapshots");
        assert!(
            rig.run_with_shell(
                shell_bin,
                &c_rep,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        std::fs::write(snaps_r.join(&ids[0]).join("easylist.txt"), b"damaged\n").unwrap();

        let hit_inst = rig.tmp.path().join(format!("anti-nest-inst-hit-{label}"));
        let out_inst = rig.run_with_shell(
            shell_bin,
            &c_rep,
            Some(commit_fail_mv_bin),
            &[
                ("COMMIT_FAIL_MODE", "target_id"),
                ("TARGET_ID", ids[0].as_str()),
                ("COMMIT_FAIL_HIT", hit_inst.to_str().unwrap()),
            ],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(
            hit_inst.exists(),
            "[{label}] install commit-fail mv stub did not fire"
        );
        assert!(!out_inst.status.success());
        assert!(
            !snaps_r.join(&ids[0]).join("old").exists(),
            "[{label}] rollback nested old/ inside newly installed snapshot"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &snaps_r.join(&ids[0]), &ids[0]);
        assert_eq!(
            matching_entries(&snaps_r, &format!(".replacing.{}.", ids[0])).len(),
            1,
            "[{label}] backup dir missing after ambiguous install failure"
        );

        let retry_rep = rig.run_with_shell(
            shell_bin,
            &c_rep,
            Some(&rig.bin),
            &[],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(
            retry_rep.status.success(),
            "[{label}] retry after ambiguous install failed: {}",
            String::from_utf8_lossy(&retry_rep.stderr)
        );
        assert!(matching_entries(&snaps_r, ".hold.").is_empty());
        assert!(matching_entries(&snaps_r, ".replacing.").is_empty());
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_rep.join("current"), &ids[0]);

        // 4b) Dangling-current recovery with TWO verified backups where `mv -T` promoting the
        //     first backup commits then exits 1: must NOT loop to second backup or nest a
        //     `.staging.recover.*` dir inside `./<id_A>`.
        let c_rec = rig.tmp.path().join(format!("anti-nest-rec-{label}"));
        let snaps_rec = c_rec.join("snapshots");
        assert!(
            rig.run_with_shell(
                shell_bin,
                &c_rec,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let bk_hold = snaps_rec.join(format!(".hold.{}.bk1", ids[0]));
        let bk_rep_old = snaps_rec.join(format!(".replacing.{}.bk2", ids[0])).join("old");
        std::fs::create_dir_all(&bk_hold).unwrap();
        std::fs::create_dir_all(&bk_rep_old).unwrap();
        for entry in std::fs::read_dir(snaps_rec.join(&ids[0])).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), bk_hold.join(entry.file_name())).unwrap();
            std::fs::copy(entry.path(), bk_rep_old.join(entry.file_name())).unwrap();
        }
        std::fs::remove_dir_all(snaps_rec.join(&ids[0])).unwrap();
        std::fs::remove_file(c_rec.join("current")).unwrap();
        symlink(format!("snapshots/{}", ids[0]), c_rec.join("current")).unwrap();

        let hit_rec = rig.tmp.path().join(format!("anti-nest-rec-hit-{label}"));
        let out_rec = rig.run_with_shell(
            shell_bin,
            &c_rec,
            Some(commit_fail_mv_bin),
            &[
                ("COMMIT_FAIL_MODE", "target_id"),
                ("TARGET_ID", ids[0].as_str()),
                ("COMMIT_FAIL_HIT", hit_rec.to_str().unwrap()),
            ],
            &["reproduce", manifests[1].to_str().unwrap()],
        );
        assert!(
            hit_rec.exists(),
            "[{label}] recovery commit-fail mv stub did not fire"
        );
        assert!(!out_rec.status.success());
        assert!(
            matching_entries(&snaps_rec.join(&ids[0]), ".staging.").is_empty(),
            "[{label}] second recovery promotion nested .staging.recover.* inside snapshot A"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &snaps_rec.join(&ids[0]), &ids[0]);

        let retry_rec = rig.run_with_shell(
            shell_bin,
            &c_rec,
            Some(&rig.bin),
            &[],
            &["reproduce", manifests[1].to_str().unwrap()],
        );
        assert!(
            retry_rec.status.success(),
            "[{label}] retry after ambiguous recovery promotion failed: {}",
            String::from_utf8_lossy(&retry_rec.stderr)
        );
        assert!(matching_entries(&snaps_rec, ".hold.").is_empty());
        assert!(matching_entries(&snaps_rec, ".replacing.").is_empty());
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &snaps_rec.join(&ids[0]), &ids[0]);
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_rec.join("current"), &ids[1]);
    }

    #[cfg(target_os = "linux")]
    fn run_rmdir_failure_retains_marker_and_preserves_unmarked_dirs(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
        rmdir_bins: (&Path, &Path),
    ) {
        let (fail_rmdir_bin, fail_mv_and_rmdir_bin) = rmdir_bins;

        // 5a) `rmdir` fails at end of `finish_pruning_dir`: protocol container retains its
        //     `.picket-pruning` marker and is cleanly reclaimed on retry, while caller's empty
        //     unmarked `.pruning.caller` and populated `.pruning.keep01` stay untouched.
        let c1 = rig.tmp.path().join(format!("rmdir-fail-fin-{label}"));
        let snaps1 = seed_abc_with_unrelated_sibling(rig, shell_bin, &c1, ids, manifests);
        let caller_empty = snaps1.join(".pruning.caller");
        let caller_keep = snaps1.join(".pruning.keep01");
        std::fs::create_dir_all(&caller_empty).unwrap();
        std::fs::create_dir_all(&caller_keep).unwrap();
        std::fs::write(caller_keep.join("keep.txt"), b"caller-file\n").unwrap();

        let hit1 = rig.tmp.path().join(format!("rmdir-hit-1-{label}"));
        let out1 = rig.run_with_shell(
            shell_bin,
            &c1,
            Some(fail_rmdir_bin),
            &[("RMDIR_HIT", hit1.to_str().unwrap())],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        assert!(
            hit1.exists(),
            "[{label}] finish_pruning_dir rmdir stub did not fire"
        );
        assert!(!out1.status.success());
        assert!(!snaps1.join(&ids[0]).exists());
        let proto1: Vec<PathBuf> = matching_entries(&snaps1, ".pruning.")
            .into_iter()
            .filter(|p| p != &caller_empty && p != &caller_keep)
            .collect();
        assert_eq!(
            proto1.len(),
            1,
            "[{label}] expected 1 marked protocol pruning dir"
        );
        assert_eq!(
            std::fs::read_to_string(proto1[0].join(".picket-pruning")).unwrap(),
            "# picket top-lists pruning\n",
            "[{label}] rmdir failure lost .picket-pruning ownership marker"
        );
        assert!(caller_empty.is_dir());
        assert_eq!(
            std::fs::read_to_string(caller_keep.join("keep.txt")).unwrap(),
            "caller-file\n"
        );

        for pass in ["retry", "idempotent"] {
            let r = rig.run_with_shell(
                shell_bin,
                &c1,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[3].to_str().unwrap()],
            );
            assert!(
                r.status.success(),
                "[{label}/{pass}] retry after rmdir failure failed: {}",
                String::from_utf8_lossy(&r.stderr)
            );
            assert!(
                !proto1[0].exists(),
                "[{label}/{pass}] marked .pruning.* not reclaimed"
            );
            assert!(
                caller_empty.is_dir(),
                "[{label}/{pass}] caller empty unmarked .pruning.caller was deleted"
            );
            assert_eq!(
                std::fs::read_to_string(caller_keep.join("keep.txt")).unwrap(),
                "caller-file\n"
            );
            for keep_id in &ids[1..4] {
                assert_rust_and_shell_verify_ok(rig, shell_bin, label, &snaps1.join(keep_id), keep_id);
            }
        }

        // 5b) `mv -T` fails without moving AND `rmdir` ALSO fails during empty-container cleanup
        //     in `detach_and_remove_snapshot_dir`: marker is retained so retry cleans BOTH the
        //     empty protocol container and expired A while preserving caller unmarked dirs.
        let c2 = rig.tmp.path().join(format!("rmdir-fail-det-{label}"));
        let snaps2 = seed_abc_with_unrelated_sibling(rig, shell_bin, &c2, ids, manifests);
        let caller_empty2 = snaps2.join(".pruning.caller");
        std::fs::create_dir_all(&caller_empty2).unwrap();

        let mv_hit2 = rig.tmp.path().join(format!("rmdir-mv-hit-2-{label}"));
        let rm_hit2 = rig.tmp.path().join(format!("rmdir-rm-hit-2-{label}"));
        let out2 = rig.run_with_shell(
            shell_bin,
            &c2,
            Some(fail_mv_and_rmdir_bin),
            &[
                ("TARGET_A", ids[0].as_str()),
                ("DETACH_FAIL_HIT", mv_hit2.to_str().unwrap()),
                ("RMDIR_HIT", rm_hit2.to_str().unwrap()),
            ],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        assert!(mv_hit2.exists(), "[{label}] detach mv fail stub did not fire");
        assert!(
            rm_hit2.exists(),
            "[{label}] detach cleanup rmdir fail stub did not fire"
        );
        assert!(!out2.status.success());
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &snaps2.join(&ids[0]), &ids[0]);
        let proto2: Vec<PathBuf> = matching_entries(&snaps2, ".pruning.")
            .into_iter()
            .filter(|p| p != &caller_empty2)
            .collect();
        assert_eq!(proto2.len(), 1);
        assert_eq!(
            std::fs::read_to_string(proto2[0].join(".picket-pruning")).unwrap(),
            "# picket top-lists pruning\n"
        );

        let retry2 = rig.run_with_shell(
            shell_bin,
            &c2,
            Some(&rig.bin),
            &[],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        assert!(
            retry2.status.success(),
            "[{label}] retry after detach+rmdir failure failed: {}",
            String::from_utf8_lossy(&retry2.stderr)
        );
        assert!(!proto2[0].exists());
        assert!(!snaps2.join(&ids[0]).exists());
        assert!(caller_empty2.is_dir());
        for keep_id in &ids[1..4] {
            assert_rust_and_shell_verify_ok(rig, shell_bin, label, &snaps2.join(keep_id), keep_id);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ambiguous_renames_staging_pinning_current_isolation_and_rmdir_recovery() {
        let rig = ShellRig::new("rename-stage-rmdir-hardening");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);

        let fail_hold_bin = rig.tmp.path().join("fail-hold-bin");
        std::fs::create_dir_all(&fail_hold_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), fail_hold_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &fail_hold_bin.join("ln"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for last in \"$@\"; do :; done\n",
                "case \"$last\" in\n",
                "  */.hold.*/easylist.txt|.hold.*/easylist.txt)\n",
                "    : > \"$HOLD_LN_HIT\"\n",
                "    exit 1 ;;\n",
                "esac\n",
                "exec /usr/bin/ln \"$@\"\n",
            ),
        );
        ShellRig::write_exec(
            &fail_hold_bin.join("cp"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for last in \"$@\"; do :; done\n",
                "case \"$last\" in\n",
                "  */.hold.*/easylist.txt|.hold.*/easylist.txt)\n",
                "    : > \"$HOLD_CP_HIT\"\n",
                "    exit 1 ;;\n",
                "esac\n",
                "exec /usr/bin/cp \"$@\"\n",
            ),
        );

        let commit_fail_mv_bin = rig.tmp.path().join("commit-fail-mv-bin");
        std::fs::create_dir_all(&commit_fail_mv_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), commit_fail_mv_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &commit_fail_mv_bin.join("mv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "/usr/bin/mv \"$@\"\n",
                "for last in \"$@\"; do :; done\n",
                "case \"${COMMIT_FAIL_MODE:-}\" in\n",
                "  current)\n",
                "    if [ \"$last\" = \"./current\" ] && [ ! -f \"$COMMIT_FAIL_HIT\" ]; then\n",
                "      : > \"$COMMIT_FAIL_HIT\"\n",
                "      exit 1\n",
                "    fi ;;\n",
                "  backup)\n",
                "    case \"$last\" in\n",
                "      */.replacing.*/old|.replacing.*/old)\n",
                "        if [ ! -f \"$COMMIT_FAIL_HIT\" ]; then\n",
                "          : > \"$COMMIT_FAIL_HIT\"\n",
                "          exit 1\n",
                "        fi ;;\n",
                "    esac ;;\n",
                "  target_id)\n",
                "    if [ \"$last\" = \"./$TARGET_ID\" ] && [ ! -f \"$COMMIT_FAIL_HIT\" ]; then\n",
                "      : > \"$COMMIT_FAIL_HIT\"\n",
                "      exit 1\n",
                "    fi ;;\n",
                "esac\n",
            ),
        );

        let fail_rmdir_bin = rig.tmp.path().join("fail-rmdir-bin");
        std::fs::create_dir_all(&fail_rmdir_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), fail_rmdir_bin.join("curl")).unwrap();
        let rmdir_stub = concat!(
            "#!/bin/sh\nset -eu\n",
            "for last in \"$@\"; do :; done\n",
            "case \"$last\" in\n",
            "  */.pruning.*|.pruning.*)\n",
            "    if [ ! -f \"$RMDIR_HIT\" ]; then\n",
            "      : > \"$RMDIR_HIT\"\n",
            "      exit 1\n",
            "    fi ;;\n",
            "esac\n",
            "exec /usr/bin/rmdir \"$@\"\n",
        );
        ShellRig::write_exec(&fail_rmdir_bin.join("rmdir"), rmdir_stub);

        let fail_mv_and_rmdir_bin = rig.tmp.path().join("fail-mv-rmdir-bin");
        std::fs::create_dir_all(&fail_mv_and_rmdir_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), fail_mv_and_rmdir_bin.join("curl")).unwrap();
        ShellRig::write_exec(&fail_mv_and_rmdir_bin.join("rmdir"), rmdir_stub);
        ShellRig::write_exec(
            &fail_mv_and_rmdir_bin.join("mv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for last in \"$@\"; do :; done\n",
                "case \"$last\" in\n",
                "  */.pruning.*/\"$TARGET_A\")\n",
                "    : > \"$DETACH_FAIL_HIT\"\n",
                "    exit 1 ;;\n",
                "esac\n",
                "exec /usr/bin/mv \"$@\"\n",
            ),
        );

        for (label, shell_bin) in [("dash", "/bin/sh"), ("bash", "bash")] {
            run_make_hold_copy_failure_preserves_current(
                &rig,
                shell_bin,
                label,
                &ids,
                &manifests,
                &fail_hold_bin,
            );
            run_ambiguous_committed_hold_and_backup_renames(
                &rig,
                shell_bin,
                label,
                &ids,
                &manifests,
                &commit_fail_mv_bin,
            );
            run_root_current_temp_isolation_and_no_orphan_accumulation(
                &rig, shell_bin, label, &ids, &manifests,
            );
            run_staging_pinned_across_mid_download_snapshots_swap(&rig, shell_bin, label, &ids, &manifests);
            run_exact_target_rename_and_postcondition_anti_nesting(
                &rig,
                shell_bin,
                label,
                &ids,
                &manifests,
                &commit_fail_mv_bin,
            );
            run_rmdir_failure_retains_marker_and_preserves_unmarked_dirs(
                &rig,
                shell_bin,
                label,
                &ids,
                &manifests,
                (&fail_rmdir_bin, &fail_mv_and_rmdir_bin),
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn run_publication_protocol_competing_and_external_swaps(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
    ) {
        // 1a) Competing cooperative publishers sharing cache root R across a `snapshots/`
        //     replacement serialize on root FD 7; the replaced publisher fails closed and leaves
        //     the competing replacement publisher's newer valid `current -> snapshots/C` alone.
        let p1_bin = rig.tmp.path().join(format!("cr1-competing-p1-{label}"));
        std::fs::create_dir_all(&p1_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), p1_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &p1_bin.join("flock"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  if [ \"$a\" = \"7\" ] && [ ! -f \"$P1_AT_FD7\" ]; then\n",
                "    : > \"$P1_AT_FD7\"\n",
                "    i=0\n",
                "    while [ ! -f \"$P1_GO\" ]; do i=$((i + 1)); [ \"$i\" -lt 1000 ] || exit 1; sleep 0.01; done\n",
                "  fi\n",
                "done\n",
                "exec /usr/bin/flock \"$@\"\n",
            ),
        );

        let c_comp = rig.tmp.path().join(format!("cr1-competing-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &c_comp,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let repl_c = rig.tmp.path().join(format!("cr1-competing-repl-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &repl_c,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let p1_at_fd7 = rig.tmp.path().join(format!("cr1-p1-fd7-{label}"));
        let p1_go = rig.tmp.path().join(format!("cr1-p1-go-{label}"));
        let t_p1 = rig.spawn_with_shell(
            shell_bin,
            &c_comp,
            &p1_bin,
            None,
            &[
                ("P1_AT_FD7", p1_at_fd7.to_str().unwrap()),
                ("P1_GO", p1_go.to_str().unwrap()),
            ],
            &["reproduce", manifests[1].to_str().unwrap()],
        );
        ShellRig::wait_for_path(&p1_at_fd7, "P1 paused before root FD 7");

        // Replace `snapshots/` with `repl_c/snapshots` (contains A, NOT B), then run competing
        // cooperative publisher P2 publishing C cleanly under FD 7 + FD 9.
        let comp_orig = c_comp.join("snapshots.orig");
        std::fs::rename(c_comp.join("snapshots"), &comp_orig).unwrap();
        std::fs::rename(repl_c.join("snapshots"), c_comp.join("snapshots")).unwrap();
        let p2_out = rig.run_with_shell(
            shell_bin,
            &c_comp,
            Some(&rig.bin),
            &[],
            &["reproduce", manifests[2].to_str().unwrap()],
        );
        assert!(
            p2_out.status.success(),
            "[{label}] competing P2 failed: {}",
            String::from_utf8_lossy(&p2_out.stderr)
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_comp.join("current"), &ids[2]);

        // Release P1: must fail closed and leave P2's newer valid `current -> snapshots/C` alone.
        std::fs::write(&p1_go, b"go").unwrap();
        let p1_out = t_p1.join().unwrap();
        assert!(!p1_out.status.success());
        assert!(
            String::from_utf8_lossy(&p1_out.stderr)
                .contains("snapshots directory detached from original cache root"),
            "[{label}] unexpected P1 stderr: {}",
            String::from_utf8_lossy(&p1_out.stderr)
        );
        assert_eq!(
            std::fs::read_link(c_comp.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[2])),
            "[{label}] replaced P1 clobbered P2's newer valid current"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_comp.join("current"), &ids[2]);
        assert!(!c_comp.join("snapshots").join(&ids[1]).exists());
        assert!(matching_entries(&comp_orig, ".staging.").is_empty());

        // Shared `mv` stub simulating an external uncooperative replacement of `./snapshots`
        // right in the window between the pre-`mv` coherence check and `mv -T` on `./current`.
        let ext_mv_bin = rig.tmp.path().join(format!("cr1-ext-mv-bin-{label}"));
        std::fs::create_dir_all(&ext_mv_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), ext_mv_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &ext_mv_bin.join("mv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for last in \"$@\"; do :; done\n",
                "if [ \"$last\" = \"./current\" ] && [ ! -f \"$EXT_SWAP_HIT\" ]; then\n",
                "  : > \"$EXT_SWAP_HIT\"\n",
                "  /usr/bin/mv -- \"$LIVE_SNAPS\" \"$ORIG_SNAPS_DST\"\n",
                "  /usr/bin/mv -- \"$REPL_SNAPS_SRC\" \"$LIVE_SNAPS\"\n",
                "  /usr/bin/mv \"$@\"\n",
                "  if [ -n \"${NEWER_CURRENT_TARGET:-}\" ]; then\n",
                "    /usr/bin/ln -sfn -- \"$NEWER_CURRENT_TARGET\" \"./.ext.newer\"\n",
                "    /usr/bin/mv -T -- \"./.ext.newer\" \"./current\"\n",
                "  fi\n",
                "  exit 0\n",
                "fi\n",
                "exec /usr/bin/mv \"$@\"\n",
            ),
        );

        // 1b) External uncooperative replacement between pre-`mv` check and `mv -T`: replacement
        //     has A (current) and NOT B -> post-`mv` rollback must restore `current -> snapshots/A`.
        let c_ext = rig.tmp.path().join(format!("cr1-ext-nob-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &c_ext,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let r_ext = rig.tmp.path().join(format!("cr1-ext-nob-repl-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &r_ext,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let hit_ext = rig.tmp.path().join(format!("cr1-ext-nob-hit-{label}"));
        let out_ext = rig.run_with_shell(
            shell_bin,
            &c_ext,
            Some(&ext_mv_bin),
            &[
                ("EXT_SWAP_HIT", hit_ext.to_str().unwrap()),
                ("LIVE_SNAPS", c_ext.join("snapshots").to_str().unwrap()),
                ("ORIG_SNAPS_DST", c_ext.join("snapshots.orig").to_str().unwrap()),
                ("REPL_SNAPS_SRC", r_ext.join("snapshots").to_str().unwrap()),
            ],
            &["reproduce", manifests[1].to_str().unwrap()],
        );
        assert!(
            hit_ext.exists(),
            "[{label}] external swap-before-mv hook did not fire"
        );
        assert!(!out_ext.status.success());
        assert!(
            String::from_utf8_lossy(&out_ext.stderr)
                .contains("snapshots directory detached from original cache root")
        );
        assert_eq!(
            std::fs::read_link(c_ext.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[0])),
            "[{label}] current left dangling at snapshots/B instead of rolling back to A"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_ext.join("current"), &ids[0]);
        assert!(matching_entries(&c_ext, ".current.new.").is_empty());

        // 1c) Same-ID / different-bytes boundary: replacement contains valid A AND a directory
        //     named B with corrupted/different bytes -> post-`mv` coherence still detects inode
        //     replacement and rolls back `current -> snapshots/A`.
        let c_same = rig.tmp.path().join(format!("cr1-ext-sameid-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &c_same,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let r_same = rig.tmp.path().join(format!("cr1-ext-sameid-repl-{label}"));
        for m in &manifests[0..2] {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &r_same,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()]
                )
                .status
                .success()
            );
        }
        std::fs::write(
            r_same.join("snapshots").join(&ids[1]).join("easylist.txt"),
            b"different-bytes-in-replacement\n",
        )
        .unwrap();
        let hit_same = rig.tmp.path().join(format!("cr1-ext-sameid-hit-{label}"));
        let out_same = rig.run_with_shell(
            shell_bin,
            &c_same,
            Some(&ext_mv_bin),
            &[
                ("EXT_SWAP_HIT", hit_same.to_str().unwrap()),
                ("LIVE_SNAPS", c_same.join("snapshots").to_str().unwrap()),
                ("ORIG_SNAPS_DST", c_same.join("snapshots.orig").to_str().unwrap()),
                ("REPL_SNAPS_SRC", r_same.join("snapshots").to_str().unwrap()),
            ],
            &["reproduce", manifests[1].to_str().unwrap()],
        );
        assert!(hit_same.exists());
        assert!(!out_same.status.success());
        assert_eq!(
            std::fs::read_link(c_same.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[0])),
            "[{label}] same-ID/different-bytes replacement left current pointing at corrupt B"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_same.join("current"), &ids[0]);

        // 1d) External replacement installs a newer valid `current -> snapshots/C` immediately
        //     after `mv -T`: rollback sees a different symlink inode and leaves C untouched.
        let c_newer = rig.tmp.path().join(format!("cr1-ext-newer-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &c_newer,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let r_newer = rig.tmp.path().join(format!("cr1-ext-newer-repl-{label}"));
        for m in [&manifests[0], &manifests[2]] {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &r_newer,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()]
                )
                .status
                .success()
            );
        }
        let hit_newer = rig.tmp.path().join(format!("cr1-ext-newer-hit-{label}"));
        let out_newer = rig.run_with_shell(
            shell_bin,
            &c_newer,
            Some(&ext_mv_bin),
            &[
                ("EXT_SWAP_HIT", hit_newer.to_str().unwrap()),
                ("LIVE_SNAPS", c_newer.join("snapshots").to_str().unwrap()),
                ("ORIG_SNAPS_DST", c_newer.join("snapshots.orig").to_str().unwrap()),
                ("REPL_SNAPS_SRC", r_newer.join("snapshots").to_str().unwrap()),
                ("NEWER_CURRENT_TARGET", &format!("snapshots/{}", ids[2])),
            ],
            &["reproduce", manifests[1].to_str().unwrap()],
        );
        assert!(hit_newer.exists());
        assert!(!out_newer.status.success());
        assert_eq!(
            std::fs::read_link(c_newer.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[2])),
            "[{label}] rollback overwrote newer valid current -> snapshots/C"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_newer.join("current"), &ids[2]);

        // 1e) Repair hold boundary: while repairing damaged A, external replacement swaps
        //     `snapshots/` right before `mv -T` switching `current` to `.hold.A.*`. Replacement
        //     has valid A (no `.hold`) -> rollback restores `current -> snapshots/A`, cleans
        //     unused `.hold` in `snapshots.orig` via FD 9, and leaves replacement untouched.
        let c_hold = rig.tmp.path().join(format!("cr1-ext-hold-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &c_hold,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        std::fs::write(
            c_hold.join("snapshots").join(&ids[0]).join("easylist.txt"),
            b"damaged-orig-a\n",
        )
        .unwrap();
        let r_hold = rig.tmp.path().join(format!("cr1-ext-hold-repl-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &r_hold,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let hit_hold = rig.tmp.path().join(format!("cr1-ext-hold-hit-{label}"));
        let orig_hold_dst = c_hold.join("snapshots.orig");
        let out_hold = rig.run_with_shell(
            shell_bin,
            &c_hold,
            Some(&ext_mv_bin),
            &[
                ("EXT_SWAP_HIT", hit_hold.to_str().unwrap()),
                ("LIVE_SNAPS", c_hold.join("snapshots").to_str().unwrap()),
                ("ORIG_SNAPS_DST", orig_hold_dst.to_str().unwrap()),
                ("REPL_SNAPS_SRC", r_hold.join("snapshots").to_str().unwrap()),
            ],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(hit_hold.exists());
        assert!(!out_hold.status.success());
        assert_eq!(
            std::fs::read_link(c_hold.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[0])),
            "[{label}] repair hold boundary left current dangling at absent .hold"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_hold.join("current"), &ids[0]);
        assert!(matching_entries(&c_hold.join("snapshots"), ".hold.").is_empty());
        assert!(matching_entries(&orig_hold_dst, ".hold.").is_empty());
    }

    #[cfg(target_os = "linux")]
    fn run_inconclusive_replacing_lookup_preserves_backup_and_reclaims_debris(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
    ) {
        use std::os::unix::fs::PermissionsExt;

        // Verify kernel enforces 0400 (no +x search) for this UID (skip chmod-only checks if root).
        let probe_dir = rig.tmp.path().join(format!("cr2-probe-{label}"));
        std::fs::create_dir_all(&probe_dir).unwrap();
        std::fs::write(probe_dir.join("probe.txt"), b"x\n").unwrap();
        std::fs::set_permissions(&probe_dir, std::fs::Permissions::from_mode(0o400)).unwrap();
        let _probe_guard = ModeGuard(vec![probe_dir.clone()]);
        let enforces_no_search = std::fs::metadata(probe_dir.join("probe.txt")).is_err();

        // 2a) `stat` stub injects BOTH:
        //     - mode 0400 on `.replacing.*.race1/old` AFTER `[ ! -r ] || [ ! -x ]` precheck and
        //       BEFORE `old/MANIFEST.tsv` lookup (in `classify_snapshot_entry`), AND
        //     - mode 0400 on `.replacing.*.postlookup` AFTER Pass 1 manifest lookup and BEFORE
        //       Pass 1B/Pass 2 prune, AND
        //     - transient `stat` exit 1 on `.replacing.*.statfail/old/MANIFEST.tsv` while 0700.
        let stat_bin = rig.tmp.path().join(format!("cr2-stat-bin-{label}"));
        std::fs::create_dir_all(&stat_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), stat_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &stat_bin.join("stat"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    *.race1/old/MANIFEST.tsv)\n",
                "      if [ -n \"${RACE_OLD_DIR:-}\" ] && [ ! -f \"$RACE_HIT\" ]; then\n",
                "        : > \"$RACE_HIT\"\n",
                "        /usr/bin/chmod 0400 \"$RACE_OLD_DIR\"\n",
                "      fi ;;\n",
                "    *.statfail/old/MANIFEST.tsv)\n",
                "      if [ -n \"${STATFAIL_HIT:-}\" ]; then\n",
                "        : > \"$STATFAIL_HIT\"\n",
                "        exit 1\n",
                "      fi ;;\n",
                "    *.postlookup/old)\n",
                "      if [ -n \"${POST_DIR:-}\" ]; then\n",
                "        n=0; [ -f \"$POST_CNT\" ] && n=$(cat \"$POST_CNT\"); n=$((n + 1)); printf '%s' \"$n\" > \"$POST_CNT\"\n",
                "        if [ \"$n\" -eq 2 ] && [ ! -f \"$POST_HIT\" ]; then\n",
                "          : > \"$POST_HIT\"\n",
                "          /usr/bin/chmod 0400 \"$POST_DIR\"\n",
                "        fi\n",
                "      fi ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/stat \"$@\"\n",
            ),
        );

        let cache = rig.tmp.path().join(format!("cr2-cache-{label}"));
        let snaps = cache.join("snapshots");
        for (idx, m) in manifests[0..3].iter().enumerate() {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &cache,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()]
                )
                .status
                .success()
            );
            set_mtime(&snaps.join(&ids[idx]), 1_700_000_100 + (idx as u64) * 50);
        }

        // Convert live A into a valid full backup `.replacing.<id_A>.race1/old`, plus a second
        // valid backup `.replacing.<id_A>.statfail/old` (for inconclusive stat failure), plus a
        // manifest-only backup `.replacing.<id_A>.postlookup/old` (for post-lookup mode drop),
        // plus genuine verified debris (empty dir without `old`, corrupt manifest, absent manifest).
        let race_dir = snaps.join(format!(".replacing.{}.race1", ids[0]));
        let race_old = race_dir.join("old");
        std::fs::create_dir_all(&race_dir).unwrap();
        std::fs::rename(snaps.join(&ids[0]), &race_old).unwrap();
        set_mtime(&race_dir, 1_700_000_260);

        let statfail_dir = snaps.join(format!(".replacing.{}.statfail", ids[0]));
        let statfail_old = statfail_dir.join("old");
        std::fs::create_dir_all(&statfail_old).unwrap();
        for entry in std::fs::read_dir(&race_old).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), statfail_old.join(entry.file_name())).unwrap();
        }
        set_mtime(&statfail_dir, 1_700_000_255);

        let post_dir = snaps.join(format!(".replacing.{}.postlookup", ids[0]));
        let post_old = post_dir.join("old");
        std::fs::create_dir_all(&post_old).unwrap();
        std::fs::copy(&manifests[0], post_old.join(MANIFEST_NAME)).unwrap();
        set_mtime(&post_dir, 1_700_000_250);

        let deb_empty = snaps.join(format!(".replacing.{}.empty", ids[0]));
        std::fs::create_dir_all(&deb_empty).unwrap();
        let deb_corrupt = snaps.join(format!(".replacing.{}.corrupt", ids[0]));
        std::fs::create_dir_all(deb_corrupt.join("old")).unwrap();
        std::fs::write(deb_corrupt.join("old").join(MANIFEST_NAME), b"not-a-manifest\n").unwrap();
        let deb_nomani = snaps.join(format!(".replacing.{}.nomani", ids[0]));
        std::fs::create_dir_all(deb_nomani.join("old")).unwrap();
        std::fs::write(deb_nomani.join("old").join("easylist.txt"), b"orphan\n").unwrap();

        let _mode_guard = ModeGuard(vec![race_old.clone(), post_dir.clone()]);
        let race_hit = rig.tmp.path().join(format!("cr2-race-hit-{label}"));
        let statfail_hit = rig.tmp.path().join(format!("cr2-statfail-hit-{label}"));
        let post_hit = rig.tmp.path().join(format!("cr2-post-hit-{label}"));
        let post_cnt = rig.tmp.path().join(format!("cr2-post-cnt-{label}"));

        let mut env_pairs: Vec<(&str, &str)> = vec![("STATFAIL_HIT", statfail_hit.to_str().unwrap())];
        if enforces_no_search {
            env_pairs.push(("RACE_OLD_DIR", race_old.to_str().unwrap()));
            env_pairs.push(("RACE_HIT", race_hit.to_str().unwrap()));
            env_pairs.push(("POST_DIR", post_dir.to_str().unwrap()));
            env_pairs.push(("POST_HIT", post_hit.to_str().unwrap()));
            env_pairs.push(("POST_CNT", post_cnt.to_str().unwrap()));
        }

        let out = rig.run_with_shell(
            shell_bin,
            &cache,
            Some(&stat_bin),
            &env_pairs,
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        assert!(
            out.status.success(),
            "[{label}] publish with inconclusive backup lookups failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(statfail_hit.exists(), "[{label}] statfail hook did not fire");
        assert!(
            statfail_dir.exists(),
            "[{label}] valid backup deleted after inconclusive stat failure on old/MANIFEST.tsv"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &statfail_old, &ids[0]);
        if enforces_no_search {
            assert!(
                race_hit.exists(),
                "[{label}] post-precheck chmod 0400 hook did not fire"
            );
            assert!(
                post_hit.exists(),
                "[{label}] post-lookup chmod 0400 hook did not fire"
            );
            assert!(
                race_dir.exists(),
                "[{label}] valid backup deleted after post-precheck EACCES on old/MANIFEST.tsv"
            );
            assert!(
                post_dir.exists(),
                "[{label}] backup deleted after post-lookup EACCES before Pass 2 prune"
            );
            std::fs::set_permissions(&race_old, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&post_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_rust_and_shell_verify_ok(rig, shell_bin, label, &race_old, &ids[0]);
            assert_eq!(
                std::fs::read(post_old.join(MANIFEST_NAME)).unwrap(),
                std::fs::read(&manifests[0]).unwrap()
            );
        }
        // Genuine verified debris MUST still be reclaimed!
        assert!(
            !deb_empty.exists(),
            "[{label}] empty .replacing.* debris not reclaimed"
        );
        assert!(
            !deb_corrupt.exists(),
            "[{label}] corrupt .replacing.* debris not reclaimed"
        );
        assert!(
            !deb_nomani.exists(),
            "[{label}] missing-manifest .replacing.* debris not reclaimed"
        );

        // Retry with normal tools: keeps the newest verified backup (`race1`, mtime 260) plus C & D,
        // cleans redundant older duplicates (`statfail`, `postlookup`), and expires oldest live B.
        let retry = rig.run_with_shell(
            shell_bin,
            &cache,
            Some(&rig.bin),
            &[],
            &["reproduce", manifests[3].to_str().unwrap()],
        );
        assert!(
            retry.status.success(),
            "[{label}] retry after restoring backup permissions failed: {}",
            String::from_utf8_lossy(&retry.stderr)
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &race_old, &ids[0]);
        assert!(
            !statfail_dir.exists(),
            "[{label}] redundant backup duplicate not pruned on retry"
        );
        assert!(
            !post_dir.exists(),
            "[{label}] redundant manifest-only backup not pruned on retry"
        );
        assert!(
            !snaps.join(&ids[1]).exists(),
            "[{label}] oldest live B not expired on retry"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &snaps.join(&ids[2]), &ids[2]);
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &cache.join("current"), &ids[3]);
    }

    #[cfg(target_os = "linux")]
    fn run_reproduce_enforces_https_before_mutating_dangling_backup(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
    ) {
        use std::os::unix::fs::symlink;

        let http_manifest = std::fs::read_to_string(&manifests[0])
            .unwrap()
            .replacen("https://", "http://", 1);
        assert!(http_manifest.contains("http://"));

        // Seed a helper verified offline snapshot for A whose MANIFEST.tsv contains an `http://`
        // URL (valid for offline `verify`, ineligible for `reproduce`).
        let seed_a = rig.tmp.path().join(format!("cr3-seed-a-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &seed_a,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let seed_a_dir = seed_a.join("snapshots").join(&ids[0]);
        std::fs::write(seed_a_dir.join(MANIFEST_NAME), &http_manifest).unwrap();
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &seed_a_dir, &ids[0]);

        // Spy `mktemp` that records if `.staging.recover.*` is ever allocated inside the cache
        // before HTTPS validation rejects an ineligible backup manifest.
        let no_staging_bin = rig.tmp.path().join(format!("cr3-nostage-bin-{label}"));
        std::fs::create_dir_all(&no_staging_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), no_staging_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &no_staging_bin.join("mktemp"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    *.staging.recover.*) : > \"$STAGING_CREATED_FLAG\" ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/mktemp \"$@\"\n",
            ),
        );

        // Test BOTH `current/MANIFEST.tsv` AND `snapshots/<id_A>/MANIFEST.tsv` paths (with both
        // `.hold` and `.replacing` verified non-HTTPS backups) without creating `.staging.recover.*`
        // or mutating the named cache.
        for (case_tag, use_hold, via_current, cur_points_b) in [
            ("current-hold", true, true, false),
            ("current-replacing", false, true, false),
            ("snaps-dangling-replacing", false, false, false),
            ("snaps-live-b-replacing", false, false, true),
        ] {
            let cache = rig.tmp.path().join(format!("cr3-{case_tag}-{label}"));
            let snaps = cache.join("snapshots");
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &cache,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifests[1].to_str().unwrap()]
                )
                .status
                .success()
            );
            let b_manifest_before = std::fs::read(snaps.join(&ids[1]).join(MANIFEST_NAME)).unwrap();

            let (bk_root, bk_verify_dir) = if use_hold {
                let h = snaps.join(format!(".hold.{}.http01", ids[0]));
                std::fs::create_dir_all(&h).unwrap();
                (h.clone(), h)
            } else {
                let r = snaps.join(format!(".replacing.{}.http01", ids[0]));
                let o = r.join("old");
                std::fs::create_dir_all(&o).unwrap();
                (r, o)
            };
            for entry in std::fs::read_dir(&seed_a_dir).unwrap() {
                let entry = entry.unwrap();
                std::fs::copy(entry.path(), bk_verify_dir.join(entry.file_name())).unwrap();
            }
            if !cur_points_b {
                std::fs::remove_file(cache.join("current")).unwrap();
                symlink(format!("snapshots/{}", ids[0]), cache.join("current")).unwrap();
            }
            let expected_cur = if cur_points_b {
                PathBuf::from(format!("snapshots/{}", ids[1]))
            } else {
                PathBuf::from(format!("snapshots/{}", ids[0]))
            };

            let arg_path = if via_current {
                cache.join("current").join(MANIFEST_NAME)
            } else {
                snaps.join(&ids[0]).join(MANIFEST_NAME)
            };

            let staging_flag = rig.tmp.path().join(format!("cr3-stg-{case_tag}-{label}"));
            std::fs::write(&rig.curl_log, b"").unwrap();
            let out = rig.run_with_shell(
                shell_bin,
                &cache,
                Some(&no_staging_bin),
                &[("STAGING_CREATED_FLAG", staging_flag.to_str().unwrap())],
                &["reproduce", arg_path.to_str().unwrap()],
            );
            assert!(
                !out.status.success(),
                "[{label}/{case_tag}] reproduce accepted non-HTTPS backup manifest"
            );
            assert!(
                !staging_flag.exists(),
                "[{label}/{case_tag}] reproduce created .staging.recover.* before HTTPS check"
            );
            assert!(
                matching_entries(&snaps, ".staging.recover.").is_empty(),
                "[{label}/{case_tag}] .staging.recover.* present in cache after ineligible reproduce"
            );
            assert!(
                std::fs::read_to_string(&rig.curl_log).unwrap().is_empty(),
                "[{label}/{case_tag}] reproduce started downloads for ineligible manifest"
            );
            assert!(
                !snaps.join(&ids[0]).exists(),
                "[{label}/{case_tag}] reproduce promoted ineligible backup before HTTPS check"
            );
            assert!(
                bk_root.exists(),
                "[{label}/{case_tag}] reproduce deleted ineligible backup before HTTPS check"
            );
            assert_eq!(
                std::fs::read_link(cache.join("current")).unwrap(),
                expected_cur,
                "[{label}/{case_tag}] current selection mutated on ineligible reproduce"
            );
            assert_eq!(
                std::fs::read(snaps.join(&ids[1]).join(MANIFEST_NAME)).unwrap(),
                b_manifest_before,
                "[{label}/{case_tag}] published snapshot B bytes altered"
            );
            assert_rust_and_shell_verify_ok(rig, shell_bin, label, &bk_verify_dir, &ids[0]);

            // Preserve offline verify recovery: an eligible HTTPS publish into `cache` still
            // recovers the dangling offline-verified snapshot `A` cleanly for `verify`.
            if !cur_points_b {
                let elig = rig.run_with_shell(
                    shell_bin,
                    &cache,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifests[2].to_str().unwrap()],
                );
                assert!(
                    elig.status.success(),
                    "[{label}/{case_tag}] eligible HTTPS publish failed to recover offline backup: {}",
                    String::from_utf8_lossy(&elig.stderr)
                );
                assert_rust_and_shell_verify_ok(rig, shell_bin, label, &snaps.join(&ids[0]), &ids[0]);
                assert_rust_and_shell_verify_ok(rig, shell_bin, label, &cache.join("current"), &ids[2]);
                assert!(!bk_root.exists());
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn run_final_hold_to_named_switch_regressions(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
    ) {
        use std::os::unix::fs::symlink;

        // `mv` stub that lets the earlier `named -> .hold` switch succeed normally, then swaps
        // `snapshots/` right before the FINAL `.hold -> named` switch on `./current`.
        let final_mv_bin = rig.tmp.path().join(format!("final-hold-mv-bin-{label}"));
        std::fs::create_dir_all(&final_mv_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), final_mv_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &final_mv_bin.join("mv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for last in \"$@\"; do :; done\n",
                "if [ \"$last\" = \"./current\" ] && [ ! -f \"$FINAL_SWAP_HIT\" ]; then\n",
                "  cur_now=$(/usr/bin/readlink ./current 2>/dev/null || true)\n",
                "  case \"$cur_now\" in\n",
                "    snapshots/.hold.*)\n",
                "      : > \"$FINAL_SWAP_HIT\"\n",
                "      /usr/bin/mv -- \"$LIVE_SNAPS\" \"$ORIG_SNAPS_DST\"\n",
                "      /usr/bin/mv -- \"$REPL_SNAPS_SRC\" \"$LIVE_SNAPS\"\n",
                "      if [ -n \"${BAD_HOLD_KIND:-}\" ]; then\n",
                "        hold_dst=\"$LIVE_SNAPS/${cur_now#snapshots/}\"\n",
                "        if [ \"$BAD_HOLD_KIND\" = \"damaged\" ]; then\n",
                "          /usr/bin/cp -R -- \"$LIVE_SNAPS/$BAD_HOLD_ID\" \"$hold_dst\"\n",
                "          printf 'corrupted-hold\\n' > \"$hold_dst/easylist.txt\"\n",
                "        elif [ \"$BAD_HOLD_KIND\" = \"symlink\" ]; then\n",
                "          /usr/bin/ln -s -- \"$LIVE_SNAPS/$BAD_HOLD_ID\" \"$hold_dst\"\n",
                "        fi\n",
                "      fi\n",
                "      /usr/bin/mv \"$@\"\n",
                "      if [ -n \"${NEWER_CURRENT_TARGET:-}\" ]; then\n",
                "        /usr/bin/ln -sfn -- \"$NEWER_CURRENT_TARGET\" \"./.ext.newer\"\n",
                "        /usr/bin/mv -T -- \"./.ext.newer\" \"./current\"\n",
                "      fi\n",
                "      exit 0 ;;\n",
                "  esac\n",
                "fi\n",
                "exec /usr/bin/mv \"$@\"\n",
            ),
        );

        let seed_damaged_a = |name: &str| {
            let c = rig.tmp.path().join(format!("fh-{name}-{label}"));
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &c,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifests[0].to_str().unwrap()]
                )
                .status
                .success()
            );
            std::fs::write(
                c.join("snapshots").join(&ids[0]).join("easylist.txt"),
                b"damaged-before-repair\n",
            )
            .unwrap();
            c
        };

        // A) Replacement has valid matching `snapshots/A` (former `.hold` absent): keeps
        //    `current -> snapshots/A`, fails closed on detachment, default `verify` passes,
        //    and retry from `current/MANIFEST.tsv` succeeds cleanly.
        let c_ok = seed_damaged_a("valid");
        let r_ok = rig.tmp.path().join(format!("fh-valid-repl-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &r_ok,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let hit_ok = rig.tmp.path().join(format!("fh-valid-hit-{label}"));
        let out_ok = rig.run_with_shell(
            shell_bin,
            &c_ok,
            Some(&final_mv_bin),
            &[
                ("FINAL_SWAP_HIT", hit_ok.to_str().unwrap()),
                ("LIVE_SNAPS", c_ok.join("snapshots").to_str().unwrap()),
                ("ORIG_SNAPS_DST", c_ok.join("snapshots.orig").to_str().unwrap()),
                ("REPL_SNAPS_SRC", r_ok.join("snapshots").to_str().unwrap()),
            ],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(
            hit_ok.exists(),
            "[{label}] final .hold->named swap hook did not fire"
        );
        assert!(!out_ok.status.success());
        assert!(
            String::from_utf8_lossy(&out_ok.stderr)
                .contains("snapshots directory detached from original cache root")
        );
        assert_eq!(
            std::fs::read_link(c_ok.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[0])),
            "[{label}] final repair switch rolled back to missing .hold instead of keeping valid snapshots/A"
        );
        let def_ver = rig.run_with_shell(shell_bin, &c_ok, None, &[], &["verify"]);
        assert!(
            def_ver.status.success(),
            "[{label}] default verify failed after keeping valid snapshots/A: {}",
            String::from_utf8_lossy(&def_ver.stderr)
        );
        assert_eq!(
            verify_snapshot_checked(&c_ok.join("current")),
            Ok(Some(ids[0].clone()))
        );
        let retry_cur = rig.run_with_shell(
            shell_bin,
            &c_ok,
            Some(&rig.bin),
            &[],
            &[
                "reproduce",
                c_ok.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(
            retry_cur.status.success(),
            "[{label}] retry from current/MANIFEST.tsv failed: {}",
            String::from_utf8_lossy(&retry_cur.stderr)
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_ok.join("current"), &ids[0]);

        // B) Wrong-ID snapshot at `snapshots/<id_A>` in replacement (contains valid B's files):
        //    must NOT keep wrong-ID destination; rolls back to `.hold` and fails default `verify`.
        let c_wrong = seed_damaged_a("wrongid");
        let r_wrong = rig.tmp.path().join(format!("fh-wrongid-repl-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &r_wrong,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[1].to_str().unwrap()]
            )
            .status
            .success()
        );
        std::fs::rename(
            r_wrong.join("snapshots").join(&ids[1]),
            r_wrong.join("snapshots").join(&ids[0]),
        )
        .unwrap();
        let hit_wrong = rig.tmp.path().join(format!("fh-wrongid-hit-{label}"));
        let out_wrong = rig.run_with_shell(
            shell_bin,
            &c_wrong,
            Some(&final_mv_bin),
            &[
                ("FINAL_SWAP_HIT", hit_wrong.to_str().unwrap()),
                ("LIVE_SNAPS", c_wrong.join("snapshots").to_str().unwrap()),
                ("ORIG_SNAPS_DST", c_wrong.join("snapshots.orig").to_str().unwrap()),
                ("REPL_SNAPS_SRC", r_wrong.join("snapshots").to_str().unwrap()),
            ],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(hit_wrong.exists());
        assert!(!out_wrong.status.success());
        let wrong_link = std::fs::read_link(c_wrong.join("current")).unwrap();
        assert!(
            wrong_link
                .to_string_lossy()
                .starts_with(&format!("snapshots/.hold.{}.", ids[0])),
            "[{label}] wrong-ID replacement was kept instead of rolling back: {}",
            wrong_link.display()
        );
        assert!(
            !rig.run_with_shell(shell_bin, &c_wrong, None, &[], &["verify"])
                .status
                .success()
        );

        // C) Symlink destination at `snapshots/<id_A>` in replacement pointing to an external
        //    valid A directory: must NOT keep symlink destination; rolls back to `.hold`.
        let c_sym = seed_damaged_a("symlink");
        let ext_a = rig.tmp.path().join(format!("fh-symlink-ext-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &ext_a,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let r_sym_snaps = rig.tmp.path().join(format!("fh-symlink-repl-snaps-{label}"));
        std::fs::create_dir_all(&r_sym_snaps).unwrap();
        symlink(ext_a.join("snapshots").join(&ids[0]), r_sym_snaps.join(&ids[0])).unwrap();
        let hit_sym = rig.tmp.path().join(format!("fh-symlink-hit-{label}"));
        let out_sym = rig.run_with_shell(
            shell_bin,
            &c_sym,
            Some(&final_mv_bin),
            &[
                ("FINAL_SWAP_HIT", hit_sym.to_str().unwrap()),
                ("LIVE_SNAPS", c_sym.join("snapshots").to_str().unwrap()),
                ("ORIG_SNAPS_DST", c_sym.join("snapshots.orig").to_str().unwrap()),
                ("REPL_SNAPS_SRC", r_sym_snaps.to_str().unwrap()),
            ],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(hit_sym.exists());
        assert!(!out_sym.status.success());
        let sym_link = std::fs::read_link(c_sym.join("current")).unwrap();
        assert!(
            sym_link
                .to_string_lossy()
                .starts_with(&format!("snapshots/.hold.{}.", ids[0])),
            "[{label}] symlink destination at snapshots/<id> was kept: {}",
            sym_link.display()
        );
        assert!(
            !rig.run_with_shell(shell_bin, &c_sym, None, &[], &["verify"])
                .status
                .success()
        );

        // D) Newer valid `current -> snapshots/C` installed right after final `.hold -> named`
        //    `mv -T`: rollback sees a different inode and leaves `current -> snapshots/C` alone.
        let c_newer = seed_damaged_a("newer");
        let r_newer = rig.tmp.path().join(format!("fh-newer-repl-{label}"));
        for m in [&manifests[0], &manifests[2]] {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &r_newer,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()]
                )
                .status
                .success()
            );
        }
        let hit_newer = rig.tmp.path().join(format!("fh-newer-hit-{label}"));
        let out_newer = rig.run_with_shell(
            shell_bin,
            &c_newer,
            Some(&final_mv_bin),
            &[
                ("FINAL_SWAP_HIT", hit_newer.to_str().unwrap()),
                ("LIVE_SNAPS", c_newer.join("snapshots").to_str().unwrap()),
                ("ORIG_SNAPS_DST", c_newer.join("snapshots.orig").to_str().unwrap()),
                ("REPL_SNAPS_SRC", r_newer.join("snapshots").to_str().unwrap()),
                ("NEWER_CURRENT_TARGET", &format!("snapshots/{}", ids[2])),
            ],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(hit_newer.exists());
        assert!(!out_newer.status.success());
        assert_eq!(
            std::fs::read_link(c_newer.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[2])),
            "[{label}] newer current was overwritten after final .hold->named swap"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_newer.join("current"), &ids[2]);

        // E) Replacement has BOTH valid `snapshots/A` AND a damaged directory (or symlink) at the
        //    old `.hold.<id_A>.*` path: must keep verified `snapshots/A`, never restore the
        //    damaged or symlink `.hold.*`.
        for bad_kind in ["damaged", "symlink"] {
            let c_badh = seed_damaged_a(&format!("badhold-{bad_kind}"));
            let r_badh = rig.tmp.path().join(format!("fh-badhold-{bad_kind}-repl-{label}"));
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &r_badh,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifests[0].to_str().unwrap()]
                )
                .status
                .success()
            );
            let hit_badh = rig.tmp.path().join(format!("fh-badhold-{bad_kind}-hit-{label}"));
            let out_badh = rig.run_with_shell(
                shell_bin,
                &c_badh,
                Some(&final_mv_bin),
                &[
                    ("FINAL_SWAP_HIT", hit_badh.to_str().unwrap()),
                    ("LIVE_SNAPS", c_badh.join("snapshots").to_str().unwrap()),
                    ("ORIG_SNAPS_DST", c_badh.join("snapshots.orig").to_str().unwrap()),
                    ("REPL_SNAPS_SRC", r_badh.join("snapshots").to_str().unwrap()),
                    ("BAD_HOLD_KIND", bad_kind),
                    ("BAD_HOLD_ID", &ids[0]),
                ],
                &["reproduce", manifests[0].to_str().unwrap()],
            );
            assert!(hit_badh.exists(), "[{label}/{bad_kind}] swap hook did not fire");
            assert!(!out_badh.status.success());
            assert!(
                String::from_utf8_lossy(&out_badh.stderr)
                    .contains("snapshots directory detached from original cache root")
            );
            assert_eq!(
                std::fs::read_link(c_badh.join("current")).unwrap(),
                PathBuf::from(format!("snapshots/{}", ids[0])),
                "[{label}/{bad_kind}] restored damaged/symlink .hold over valid snapshots/A"
            );
            assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_badh.join("current"), &ids[0]);
            let retry_badh = rig.run_with_shell(
                shell_bin,
                &c_badh,
                Some(&rig.bin),
                &[],
                &[
                    "reproduce",
                    c_badh.join("current").join(MANIFEST_NAME).to_str().unwrap(),
                ],
            );
            assert!(
                retry_badh.status.success(),
                "[{label}/{bad_kind}] retry after keeping valid snapshots/A failed: {}",
                String::from_utf8_lossy(&retry_badh.stderr)
            );
        }

        // F) Second non-locking `snapshots/` swap mid-`verify_dir`: `verify_dir` finishes inside
        //    the first replacement's valid `A`, while live `snapshots/A` is swapped to an
        //    unverified wrong-ID directory. Post-verification inode checks must fail closed and
        //    roll back rather than keeping the unverified target.
        let midver_bin = rig.tmp.path().join(format!("fh-midver-bin-{label}"));
        std::fs::create_dir_all(&midver_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), midver_bin.join("curl")).unwrap();
        std::fs::copy(final_mv_bin.join("mv"), midver_bin.join("mv")).unwrap();
        ShellRig::write_exec(
            &midver_bin.join("sha256sum"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ -f \"$FINAL_SWAP_HIT\" ] && [ ! -f \"$SECOND_SWAP_HIT\" ]; then\n",
                "  if [ \"$(basename \"$PWD\")\" = \"$SWAP_TARGET_ID\" ]; then\n",
                "    : > \"$SECOND_SWAP_HIT\"\n",
                "    /usr/bin/mv -- \"$LIVE_SNAPS\" \"$REPL1_SNAPS_DST\"\n",
                "    /usr/bin/mv -- \"$REPL2_SNAPS_SRC\" \"$LIVE_SNAPS\"\n",
                "  fi\n",
                "fi\n",
                "exec /usr/bin/sha256sum \"$@\"\n",
            ),
        );
        let c_mid = seed_damaged_a("midver");
        let r_mid1 = rig.tmp.path().join(format!("fh-midver-r1-{label}"));
        let r_mid2 = rig.tmp.path().join(format!("fh-midver-r2-{label}"));
        for (dst, manifest) in [(&r_mid1, &manifests[0]), (&r_mid2, &manifests[1])] {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    dst,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", manifest.to_str().unwrap()]
                )
                .status
                .success()
            );
        }
        std::fs::rename(
            r_mid2.join("snapshots").join(&ids[1]),
            r_mid2.join("snapshots").join(&ids[0]),
        )
        .unwrap();
        let hit_mid1 = rig.tmp.path().join(format!("fh-midver-hit1-{label}"));
        let hit_mid2 = rig.tmp.path().join(format!("fh-midver-hit2-{label}"));
        let out_mid = rig.run_with_shell(
            shell_bin,
            &c_mid,
            Some(&midver_bin),
            &[
                ("FINAL_SWAP_HIT", hit_mid1.to_str().unwrap()),
                ("SECOND_SWAP_HIT", hit_mid2.to_str().unwrap()),
                ("SWAP_TARGET_ID", &ids[0]),
                ("LIVE_SNAPS", c_mid.join("snapshots").to_str().unwrap()),
                ("ORIG_SNAPS_DST", c_mid.join("snapshots.orig").to_str().unwrap()),
                ("REPL_SNAPS_SRC", r_mid1.join("snapshots").to_str().unwrap()),
                ("REPL1_SNAPS_DST", c_mid.join("snapshots.repl1").to_str().unwrap()),
                ("REPL2_SNAPS_SRC", r_mid2.join("snapshots").to_str().unwrap()),
            ],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(hit_mid1.exists(), "[{label}] first swap hook did not fire");
        assert!(
            hit_mid2.exists(),
            "[{label}] mid-verify_dir second swap hook did not fire"
        );
        assert!(!out_mid.status.success());
        let mid_link = std::fs::read_link(c_mid.join("current")).unwrap();
        assert!(
            mid_link
                .to_string_lossy()
                .starts_with(&format!("snapshots/.hold.{}.", ids[0])),
            "[{label}] mid-verify_dir swap kept unverified snapshots/A instead of rolling back: {}",
            mid_link.display()
        );
        assert!(
            !rig.run_with_shell(shell_bin, &c_mid, None, &[], &["verify"])
                .status
                .success()
        );

        // G) Replacement has NEITHER old `.hold.<id_A>.*` NOR `snapshots/A`, only a verified
        //    `.replacing.<id_A>.*/old` backup: rollback preserves the canonical dangling
        //    `snapshots/<id_A>` link (still reporting detachment and failing `verify`), so the
        //    next `reproduce current/MANIFEST.tsv` recovers A cleanly from the backup.
        let c_bk = seed_damaged_a("bkonly");
        let r_bk = rig.tmp.path().join(format!("fh-bkonly-repl-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &r_bk,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let r_bk_rep = r_bk
            .join("snapshots")
            .join(format!(".replacing.{}.bkonly", ids[0]));
        std::fs::create_dir_all(&r_bk_rep).unwrap();
        std::fs::rename(r_bk.join("snapshots").join(&ids[0]), r_bk_rep.join("old")).unwrap();
        let hit_bk = rig.tmp.path().join(format!("fh-bkonly-hit-{label}"));
        let out_bk = rig.run_with_shell(
            shell_bin,
            &c_bk,
            Some(&final_mv_bin),
            &[
                ("FINAL_SWAP_HIT", hit_bk.to_str().unwrap()),
                ("LIVE_SNAPS", c_bk.join("snapshots").to_str().unwrap()),
                ("ORIG_SNAPS_DST", c_bk.join("snapshots.orig").to_str().unwrap()),
                ("REPL_SNAPS_SRC", r_bk.join("snapshots").to_str().unwrap()),
            ],
            &["reproduce", manifests[0].to_str().unwrap()],
        );
        assert!(hit_bk.exists(), "[{label}] bkonly swap hook did not fire");
        assert!(!out_bk.status.success());
        assert!(
            String::from_utf8_lossy(&out_bk.stderr)
                .contains("snapshots directory detached from original cache root")
        );
        assert_eq!(
            std::fs::read_link(c_bk.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[0])),
            "[{label}] restored missing .hold over canonical dangling snapshots/A, blocking recovery"
        );
        assert!(
            !rig.run_with_shell(shell_bin, &c_bk, None, &[], &["verify"])
                .status
                .success()
        );
        let retry_bk = rig.run_with_shell(
            shell_bin,
            &c_bk,
            Some(&rig.bin),
            &[],
            &[
                "reproduce",
                c_bk.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(
            retry_bk.status.success(),
            "[{label}] recovery retry after missing-hold detachment failed: {}",
            String::from_utf8_lossy(&retry_bk.stderr)
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_bk.join("current"), &ids[0]);
    }

    #[cfg(target_os = "linux")]
    fn run_pre_staging_manifest_capture_interruption_and_source_change(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
    ) {
        use std::os::unix::fs::symlink;
        use std::os::unix::process::ExitStatusExt;

        let https_manifest = std::fs::read_to_string(&manifests[0]).unwrap();
        let http_manifest = https_manifest.replacen("https://", "http://", 1);
        let http_file = rig.tmp.path().join(format!("prestage-http-{label}.tsv"));
        std::fs::write(&http_file, &http_manifest).unwrap();

        let seed_a = rig.tmp.path().join(format!("prestage-seed-a-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &seed_a,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let seed_a_dir = seed_a.join("snapshots").join(&ids[0]);

        // 1) SIGKILL the entire recovery shell tree (including the `pvb_staged` subshell that owns
        //    the EXIT trap and the parent `fetch-top-lists.sh` process) during outside-cache HTTPS
        //    manifest validation of an HTTP-only backup (for BOTH `current/MANIFEST.tsv` AND
        //    `snapshots/<id_A>/MANIFEST.tsv`). Confirming the outside-cache manifest temp files
        //    survive in isolated `TMPDIR` proves no EXIT trap ran, while zero `.staging.recover.*`
        //    directories exist in the cache.
        let kill_iconv_bin = rig.tmp.path().join(format!("prestage-kill-iconv-{label}"));
        std::fs::create_dir_all(&kill_iconv_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), kill_iconv_bin.join("curl")).unwrap();
        let script_arg =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/urlfilter-oracle/fetch-top-lists.sh");
        ShellRig::write_exec(
            &kill_iconv_bin.join("iconv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ ! -f \"$KILL_HIT\" ]; then\n",
                "  : > \"$KILL_HIT\"\n",
                "  pids=\"\"\n",
                "  p=\"$PPID\"\n",
                "  while [ \"$p\" -gt 1 ] && [ -r \"/proc/$p/cmdline\" ] && [ -r \"/proc/$p/stat\" ]; do\n",
                "    if tr '\\0' '\\n' < \"/proc/$p/cmdline\" | grep -Fqx \"$KILL_SCRIPT\"; then\n",
                "      pids=\"$p $pids\"\n",
                "      rest=$(sed 's/^.*) //' \"/proc/$p/stat\")\n",
                "      set -- $rest\n",
                "      p=\"$2\"\n",
                "    else\n",
                "      break\n",
                "    fi\n",
                "  done\n",
                "  [ -n \"$pids\" ] || exit 99\n",
                "  kill -KILL $pids\n",
                "  exit 137\n",
                "fi\n",
                "exec /usr/bin/iconv \"$@\"\n",
            ),
        );
        for (tag, via_current) in [("kill-current", true), ("kill-named", false)] {
            let c_kill = rig.tmp.path().join(format!("prestage-{tag}-{label}"));
            let kill_tmpdir = rig.tmp.path().join(format!("prestage-tmpdir-{tag}-{label}"));
            std::fs::create_dir_all(&kill_tmpdir).unwrap();
            let snaps_k = c_kill.join("snapshots");
            let bk_old = snaps_k
                .join(format!(".replacing.{}.httpkill", ids[0]))
                .join("old");
            std::fs::create_dir_all(&bk_old).unwrap();
            for entry in std::fs::read_dir(&seed_a_dir).unwrap() {
                let entry = entry.unwrap();
                std::fs::copy(entry.path(), bk_old.join(entry.file_name())).unwrap();
            }
            std::fs::write(bk_old.join(MANIFEST_NAME), &http_manifest).unwrap();
            symlink(format!("snapshots/{}", ids[0]), c_kill.join("current")).unwrap();

            let kill_hit = rig.tmp.path().join(format!("prestage-kill-hit-{tag}-{label}"));
            let arg = if via_current {
                c_kill.join("current").join(MANIFEST_NAME)
            } else {
                snaps_k.join(&ids[0]).join(MANIFEST_NAME)
            };
            std::fs::write(&rig.curl_log, b"").unwrap();
            let out_k = rig.run_with_shell(
                shell_bin,
                &c_kill,
                Some(&kill_iconv_bin),
                &[
                    ("KILL_HIT", kill_hit.to_str().unwrap()),
                    ("KILL_SCRIPT", script_arg.to_str().unwrap()),
                    ("TMPDIR", kill_tmpdir.to_str().unwrap()),
                ],
                &["reproduce", arg.to_str().unwrap()],
            );
            assert!(kill_hit.exists(), "[{label}/{tag}] iconv kill hook did not fire");
            assert_eq!(
                out_k.status.signal(),
                Some(9),
                "[{label}/{tag}] expected SIGKILL of recovery shell process tree, got {:?}",
                out_k.status
            );
            // Both `current/MANIFEST.tsv` and `snapshots/<dangling-id>/MANIFEST.tsv` allocate
            // `captured_manifest` (outer trap) and `pvb_manifest_copy` (`pvb_staged` trap).
            let remaining_tmp = matching_entries(&kill_tmpdir, "fetch-top-lists-manifest.");
            assert_eq!(
                remaining_tmp.len(),
                2,
                "[{label}/{tag}] expected both manifest temp files to survive to prove EXIT traps did not run, got {:?}",
                remaining_tmp
            );
            assert!(
                matching_entries(&snaps_k, ".staging.recover.").is_empty(),
                "[{label}/{tag}] SIGKILL during manifest validation left .staging.recover.* in cache"
            );
            assert!(!snaps_k.join(&ids[0]).exists());
            assert!(std::fs::read_to_string(&rig.curl_log).unwrap().is_empty());
            assert_rust_and_shell_verify_ok(rig, shell_bin, label, &bk_old, &ids[0]);
        }

        // 2) Changed source manifest right after outside-cache capture/validation (`https -> http`
        //    before `.staging.recover.*` copies it): promoted snapshot and reproduced snapshot
        //    MUST contain the exact validated `https://` bytes, never the mutated `http://` source.
        let mutate_src_bin = rig.tmp.path().join(format!("prestage-mutsrc-bin-{label}"));
        std::fs::create_dir_all(&mutate_src_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), mutate_src_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &mutate_src_bin.join("mktemp"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    *.staging.recover.*)\n",
                "      if [ ! -f \"$MUTATE_HIT\" ]; then\n",
                "        : > \"$MUTATE_HIT\"\n",
                "        /usr/bin/cp -- \"$MUTATE_CONTENT\" \"$MUTATE_TARGET\"\n",
                "      fi ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/mktemp \"$@\"\n",
            ),
        );

        let c_mut = rig.tmp.path().join(format!("prestage-mut-manifest-{label}"));
        let snaps_m = c_mut.join("snapshots");
        let bk_m_old = snaps_m.join(format!(".replacing.{}.srcrace", ids[0])).join("old");
        std::fs::create_dir_all(&bk_m_old).unwrap();
        for entry in std::fs::read_dir(&seed_a_dir).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), bk_m_old.join(entry.file_name())).unwrap();
        }
        symlink(format!("snapshots/{}", ids[0]), c_mut.join("current")).unwrap();
        let mut_hit = rig.tmp.path().join(format!("prestage-mut-hit-{label}"));
        let out_m = rig.run_with_shell(
            shell_bin,
            &c_mut,
            Some(&mutate_src_bin),
            &[
                ("MUTATE_HIT", mut_hit.to_str().unwrap()),
                ("MUTATE_CONTENT", http_file.to_str().unwrap()),
                ("MUTATE_TARGET", bk_m_old.join(MANIFEST_NAME).to_str().unwrap()),
            ],
            &[
                "reproduce",
                c_mut.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(
            mut_hit.exists(),
            "[{label}] source-manifest mutation hook did not fire"
        );
        assert!(
            out_m.status.success(),
            "[{label}] reproduce failed after source manifest mutated post-capture: {}",
            String::from_utf8_lossy(&out_m.stderr)
        );
        let promoted_manifest = std::fs::read_to_string(snaps_m.join(&ids[0]).join(MANIFEST_NAME)).unwrap();
        assert_eq!(
            promoted_manifest, https_manifest,
            "[{label}] promoted snapshot did not keep exact validated HTTPS manifest bytes"
        );
        assert!(!promoted_manifest.contains("http://"));
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_mut.join("current"), &ids[0]);

        // 3) Corrupted source list file right after outside-cache manifest capture: `verify_dir`
        //    against the validated manifest rejects the tampered list copy, cleans up
        //    `.staging.recover.*`, and never promotes corrupted bytes.
        let bad_list = rig.tmp.path().join(format!("prestage-badlist-{label}.txt"));
        std::fs::write(&bad_list, b"corrupted-mid-capture\n").unwrap();
        let fail_curl_mut_bin = rig.tmp.path().join(format!("prestage-badlist-bin-{label}"));
        std::fs::create_dir_all(&fail_curl_mut_bin).unwrap();
        std::fs::copy(mutate_src_bin.join("mktemp"), fail_curl_mut_bin.join("mktemp")).unwrap();
        ShellRig::write_exec(&fail_curl_mut_bin.join("curl"), "#!/bin/sh\nexit 1\n");

        let c_bad = rig.tmp.path().join(format!("prestage-mut-list-{label}"));
        let snaps_b = c_bad.join("snapshots");
        let bk_b_old = snaps_b
            .join(format!(".replacing.{}.listrace", ids[0]))
            .join("old");
        std::fs::create_dir_all(&bk_b_old).unwrap();
        for entry in std::fs::read_dir(&seed_a_dir).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), bk_b_old.join(entry.file_name())).unwrap();
        }
        symlink(format!("snapshots/{}", ids[0]), c_bad.join("current")).unwrap();
        let bad_hit = rig.tmp.path().join(format!("prestage-badlist-hit-{label}"));
        let out_b = rig.run_with_shell(
            shell_bin,
            &c_bad,
            Some(&fail_curl_mut_bin),
            &[
                ("MUTATE_HIT", bad_hit.to_str().unwrap()),
                ("MUTATE_CONTENT", bad_list.to_str().unwrap()),
                ("MUTATE_TARGET", bk_b_old.join("easylist.txt").to_str().unwrap()),
            ],
            &[
                "reproduce",
                c_bad.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(
            bad_hit.exists(),
            "[{label}] source-list corruption hook did not fire"
        );
        assert!(!out_b.status.success());
        assert!(
            !snaps_b.join(&ids[0]).exists(),
            "[{label}] corrupted list copy was promoted to snapshots/<id>"
        );
        assert!(
            matching_entries(&snaps_b, ".staging.recover.").is_empty(),
            "[{label}] failed recovery staging leaked after corrupted list copy"
        );
    }

    #[cfg(target_os = "linux")]
    fn run_recovery_acknowledgement_and_publish_inconclusive_regressions(
        rig: &ShellRig,
        shell_bin: &str,
        label: &str,
        ids: &[String],
        manifests: &[PathBuf],
    ) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        let seed_a = rig.tmp.path().join(format!("ack-seed-a-{label}"));
        assert!(
            rig.run_with_shell(
                shell_bin,
                &seed_a,
                Some(&rig.bin),
                &[],
                &["reproduce", manifests[0].to_str().unwrap()]
            )
            .status
            .success()
        );
        let seed_a_dir = seed_a.join("snapshots").join(&ids[0]);

        let seed_dangling_backup = |tag: &str| {
            let c = rig.tmp.path().join(format!("ack-{tag}-{label}"));
            let snaps = c.join("snapshots");
            let bk_name = format!(".replacing.{}.{tag}", ids[0]);
            let bk_old = snaps.join(&bk_name).join("old");
            std::fs::create_dir_all(&bk_old).unwrap();
            for entry in std::fs::read_dir(&seed_a_dir).unwrap() {
                let entry = entry.unwrap();
                std::fs::copy(entry.path(), bk_old.join(entry.file_name())).unwrap();
            }
            symlink(format!("snapshots/{}", ids[0]), c.join("current")).unwrap();
            (c, snaps, bk_name)
        };

        // 1) Recovery acknowledgement when backup cleanup fails right after promotion commits.
        let fail_clean_bin = rig.tmp.path().join(format!("ack-failclean-bin-{label}"));
        std::fs::create_dir_all(&fail_clean_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), fail_clean_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &fail_clean_bin.join("mv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    *\"$FAIL_BK_NAME\") exit 1 ;;\n",
                "  esac\n",
                "done\n",
                "exec /usr/bin/mv \"$@\"\n",
            ),
        );
        let (c_fc, snaps_fc, bk_fc) = seed_dangling_backup("failclean");
        let out_fc = rig.run_with_shell(
            shell_bin,
            &c_fc,
            Some(&fail_clean_bin),
            &[("FAIL_BK_NAME", &bk_fc)],
            &[
                "reproduce",
                c_fc.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(!out_fc.status.success());
        let fc_stderr = String::from_utf8_lossy(&out_fc.stderr);
        assert!(
            fc_stderr.contains(&format!("recovered dangling snapshot {}", ids[0])),
            "[{label}] missing immediate recovery acknowledgement before cleanup failure: {fc_stderr}"
        );
        assert!(
            fc_stderr.contains(&format!(
                "recovered snapshot {} before backup cleanup failed; the next publish will remove leftover backup {}",
                ids[0], bk_fc
            )),
            "[{label}] missing post-recovery cleanup failure message: {fc_stderr}"
        );
        assert!(snaps_fc.join(&ids[0]).is_dir());
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_fc.join("current"), &ids[0]);
        // Retrying reproduce once `mv` succeeds reaches publication and removes leftover `bk_fc`.
        let retry_fc = rig.run_with_shell(
            shell_bin,
            &c_fc,
            Some(&rig.bin),
            &[],
            &[
                "reproduce",
                c_fc.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(
            retry_fc.status.success(),
            "[{label}] retry after backup cleanup failure did not succeed: {}",
            String::from_utf8_lossy(&retry_fc.stderr)
        );
        assert!(
            !snaps_fc.join(&bk_fc).exists(),
            "[{label}] leftover backup was not cleaned up by subsequent publish"
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_fc.join("current"), &ids[0]);

        // 1b) If `snapshots/` detaches right after recovery promotion renames inside FD 9, the
        //     coherence check must fail BEFORE announcing recovery (since live `current` still
        //     dangles in the replacement).
        let detach_promo_bin = rig.tmp.path().join(format!("ack-detachpromo-bin-{label}"));
        std::fs::create_dir_all(&detach_promo_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), detach_promo_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &detach_promo_bin.join("mv"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "for last in \"$@\"; do :; done\n",
                "if [ \"$last\" = \"./$DETACH_PROMO_ID\" ] && [ ! -f \"$DETACH_PROMO_HIT\" ]; then\n",
                "  /usr/bin/mv \"$@\"\n",
                "  : > \"$DETACH_PROMO_HIT\"\n",
                "  /usr/bin/mv -- \"$LIVE_SNAPS\" \"$ORIG_SNAPS_DST\"\n",
                "  /usr/bin/mkdir -p -- \"$LIVE_SNAPS\"\n",
                "  exit 0\n",
                "fi\n",
                "exec /usr/bin/mv \"$@\"\n",
            ),
        );
        let (c_dp, snaps_dp, _) = seed_dangling_backup("detachpromo");
        let dp_hit = rig.tmp.path().join(format!("ack-detachpromo-hit-{label}"));
        let out_dp = rig.run_with_shell(
            shell_bin,
            &c_dp,
            Some(&detach_promo_bin),
            &[
                ("DETACH_PROMO_ID", &ids[0]),
                ("DETACH_PROMO_HIT", dp_hit.to_str().unwrap()),
                ("LIVE_SNAPS", snaps_dp.to_str().unwrap()),
                ("ORIG_SNAPS_DST", c_dp.join("snapshots.orig").to_str().unwrap()),
            ],
            &[
                "reproduce",
                c_dp.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(
            dp_hit.exists(),
            "[{label}] post-promotion detach hook did not fire"
        );
        assert!(!out_dp.status.success());
        let dp_stderr = String::from_utf8_lossy(&out_dp.stderr);
        assert!(
            dp_stderr.contains("snapshots directory detached from original cache root"),
            "[{label}] missing detachment diagnostic on post-promotion detach: {dp_stderr}"
        );
        assert!(
            !dp_stderr.contains("recovered dangling snapshot"),
            "[{label}] falsely announced recovery despite post-promotion detachment: {dp_stderr}"
        );
        assert!(!c_dp.join("current").exists());

        // 2) Recovery acknowledgement when a subsequent `reproduce` download fails (curl error).
        let fail_curl_bin = rig.tmp.path().join(format!("ack-failcurl-bin-{label}"));
        std::fs::create_dir_all(&fail_curl_bin).unwrap();
        ShellRig::write_exec(&fail_curl_bin.join("curl"), "#!/bin/sh\nexit 22\n");
        let (c_dl, snaps_dl, bk_dl) = seed_dangling_backup("failcurl");
        let out_dl = rig.run_with_shell(
            shell_bin,
            &c_dl,
            Some(&fail_curl_bin),
            &[],
            &[
                "reproduce",
                c_dl.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(!out_dl.status.success());
        let dl_stderr = String::from_utf8_lossy(&out_dl.stderr);
        assert!(
            dl_stderr.contains(&format!("recovered dangling snapshot {}", ids[0])),
            "[{label}] missing recovery acknowledgement before curl failure: {dl_stderr}"
        );
        assert!(
            dl_stderr.contains(&format!("after recovering dangling snapshot {}", ids[0])),
            "[{label}] missing download failure recovery note: {dl_stderr}"
        );
        assert!(!snaps_dl.join(&bk_dl).exists());
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_dl.join("current"), &ids[0]);

        // 3) Recovery acknowledgement when a subsequent `reproduce` detects upstream drift
        //    (must not falsely report "(the previous snapshot stays current)").
        let drifted = rig.tmp.path().join(format!("ack-drifted-{label}"));
        std::fs::create_dir_all(drifted.join("s1")).unwrap();
        for &name in LISTS {
            std::fs::copy(rig.upstream.join("s1").join(name), drifted.join("s1").join(name)).unwrap();
        }
        std::fs::write(drifted.join("s1").join("easylist.txt"), b"! drifted\n").unwrap();
        let (c_dr, snaps_dr, bk_dr) = seed_dangling_backup("drift");
        let out_dr = rig.run_with_shell(
            shell_bin,
            &c_dr,
            Some(&rig.bin),
            &[("STUB_CURL_SRC", drifted.to_str().unwrap())],
            &[
                "reproduce",
                c_dr.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(!out_dr.status.success());
        let dr_stderr = String::from_utf8_lossy(&out_dr.stderr);
        assert!(
            dr_stderr.contains(&format!("recovered dangling snapshot {}", ids[0])),
            "[{label}] missing recovery acknowledgement on upstream drift: {dr_stderr}"
        );
        assert!(
            !dr_stderr.contains("(the previous snapshot stays current)"),
            "[{label}] drift error hid dangling snapshot recovery: {dr_stderr}"
        );
        assert!(!snaps_dr.join(&bk_dr).exists());
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_dr.join("current"), &ids[0]);

        // 4) `publish()` preserves an intact existing destination snapshot on inconclusive
        //    verification (both transient `sha256sum` tool failure and `0000` unreadable file),
        //    never replacing the existing directory or losing its original manifest metadata.
        let orig_manifest_text = std::fs::read_to_string(&manifests[0]).unwrap();
        let alt_manifest_text = orig_manifest_text
            .lines()
            .map(|l| {
                if l.starts_with("# fetched ") {
                    "# fetched 2099-01-01T00:00:00Z"
                } else {
                    l
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        assert_ne!(orig_manifest_text, alt_manifest_text);
        let alt_manifest = rig.tmp.path().join(format!("pub-inc-alt-{label}.tsv"));
        std::fs::write(&alt_manifest, &alt_manifest_text).unwrap();

        // 4a) Transient `sha256sum` failure inside existing destination `snapshots/<id_A>`
        //     (first on the manifest-ID hash check, then separately on a list-file hash after
        //     the manifest-ID check succeeds).
        let fail_sha_bin = rig.tmp.path().join(format!("pub-inc-sha-bin-{label}"));
        std::fs::create_dir_all(&fail_sha_bin).unwrap();
        std::fs::copy(rig.bin.join("curl"), fail_sha_bin.join("curl")).unwrap();
        ShellRig::write_exec(
            &fail_sha_bin.join("sha256sum"),
            concat!(
                "#!/bin/sh\nset -eu\n",
                "if [ \"$(basename \"$PWD\")\" = \"$FAIL_SHA_ID\" ]; then\n",
                "  if [ -n \"${FAIL_SHA_SKIP_FIRST:-}\" ] && [ ! -f \"$FAIL_SHA_SKIP_FIRST\" ]; then\n",
                "    : > \"$FAIL_SHA_SKIP_FIRST\"\n",
                "    exec /usr/bin/sha256sum \"$@\"\n",
                "  fi\n",
                "  : > \"$FAIL_SHA_HIT\"\n",
                "  exit 2\n",
                "fi\n",
                "exec /usr/bin/sha256sum \"$@\"\n",
            ),
        );
        for (sha_tag, fail_on_list) in [("manifest", false), ("list", true)] {
            let c_sha = rig.tmp.path().join(format!("pub-inc-sha-{sha_tag}-{label}"));
            for m in [&manifests[0], &manifests[1]] {
                assert!(
                    rig.run_with_shell(
                        shell_bin,
                        &c_sha,
                        Some(&rig.bin),
                        &[],
                        &["reproduce", m.to_str().unwrap()]
                    )
                    .status
                    .success()
                );
            }
            assert_eq!(
                std::fs::read_link(c_sha.join("current")).unwrap(),
                PathBuf::from(format!("snapshots/{}", ids[1]))
            );
            let snap_sha = c_sha.join("snapshots").join(&ids[0]);
            let orig_sha_meta = std::fs::symlink_metadata(&snap_sha).unwrap();
            let orig_sha_id = (orig_sha_meta.dev(), orig_sha_meta.ino());
            let orig_sha_manifest = std::fs::read_to_string(snap_sha.join(MANIFEST_NAME)).unwrap();
            let sha_hit = rig.tmp.path().join(format!("pub-inc-sha-{sha_tag}-hit-{label}"));
            let sha_skip = rig.tmp.path().join(format!("pub-inc-sha-{sha_tag}-skip-{label}"));
            let mut env_pairs: Vec<(&str, &str)> = vec![
                ("FAIL_SHA_ID", &ids[0]),
                ("FAIL_SHA_HIT", sha_hit.to_str().unwrap()),
            ];
            if fail_on_list {
                env_pairs.push(("FAIL_SHA_SKIP_FIRST", sha_skip.to_str().unwrap()));
            }
            let out_sha = rig.run_with_shell(
                shell_bin,
                &c_sha,
                Some(&fail_sha_bin),
                &env_pairs,
                &["reproduce", alt_manifest.to_str().unwrap()],
            );
            if fail_on_list {
                assert!(
                    sha_skip.exists(),
                    "[{label}/{sha_tag}] manifest-ID hash did not pass before list-file hash failure"
                );
            }
            assert!(
                sha_hit.exists(),
                "[{label}/{sha_tag}] sha256sum inconclusive hook did not fire"
            );
            assert!(!out_sha.status.success());
            assert!(
                String::from_utf8_lossy(&out_sha.stderr)
                    .contains(&format!("could not verify existing snapshot {}", ids[0])),
                "[{label}/{sha_tag}] unexpected stderr on inconclusive sha256sum: {}",
                String::from_utf8_lossy(&out_sha.stderr)
            );
            assert_eq!(
                std::fs::read_link(c_sha.join("current")).unwrap(),
                PathBuf::from(format!("snapshots/{}", ids[1])),
                "[{label}/{sha_tag}] current switched away from B despite inconclusive verification of A"
            );
            let after_sha_meta = std::fs::symlink_metadata(&snap_sha).unwrap();
            assert_eq!(
                (after_sha_meta.dev(), after_sha_meta.ino()),
                orig_sha_id,
                "[{label}/{sha_tag}] existing snapshot directory was replaced despite inconclusive sha256sum"
            );
            assert_eq!(
                std::fs::read_to_string(snap_sha.join(MANIFEST_NAME)).unwrap(),
                orig_sha_manifest,
                "[{label}/{sha_tag}] original manifest metadata was overwritten on inconclusive sha256sum"
            );
            assert!(matching_entries(&c_sha.join("snapshots"), ".hold.").is_empty());
            assert!(matching_entries(&c_sha.join("snapshots"), ".replacing.").is_empty());
            assert!(matching_entries(&c_sha.join("snapshots"), ".staging.").is_empty());
            assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_sha.join("current"), &ids[1]);

            let retry_sha = rig.run_with_shell(
                shell_bin,
                &c_sha,
                Some(&rig.bin),
                &[],
                &["reproduce", alt_manifest.to_str().unwrap()],
            );
            assert!(
                retry_sha.status.success(),
                "[{label}/{sha_tag}] clean retry after inconclusive sha256sum failed: {}",
                String::from_utf8_lossy(&retry_sha.stderr)
            );
            assert_eq!(
                std::fs::read_link(c_sha.join("current")).unwrap(),
                PathBuf::from(format!("snapshots/{}", ids[0]))
            );
            assert_eq!(
                std::fs::read_to_string(snap_sha.join(MANIFEST_NAME)).unwrap(),
                orig_sha_manifest
            );
            assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_sha.join("current"), &ids[0]);
        }

        // 4b) Unreadable `0000` list file inside existing destination `snapshots/<id_A>` while B
        //     is current.
        let c_perm = rig.tmp.path().join(format!("pub-inc-perm-{label}"));
        for m in [&manifests[0], &manifests[1]] {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &c_perm,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()]
                )
                .status
                .success()
            );
        }
        assert_eq!(
            std::fs::read_link(c_perm.join("current")).unwrap(),
            PathBuf::from(format!("snapshots/{}", ids[1]))
        );
        let snap_perm = c_perm.join("snapshots").join(&ids[0]);
        let perm_list = snap_perm.join("easylist.txt");
        let orig_perm_meta = std::fs::symlink_metadata(&snap_perm).unwrap();
        let orig_perm_id = (orig_perm_meta.dev(), orig_perm_meta.ino());
        let orig_perm_manifest = std::fs::read_to_string(snap_perm.join(MANIFEST_NAME)).unwrap();
        std::fs::set_permissions(&perm_list, std::fs::Permissions::from_mode(0o000)).unwrap();
        let _perm_guard = ModeGuard(vec![perm_list.clone()]);
        if std::fs::File::open(&perm_list).is_err() {
            let out_perm = rig.run_with_shell(
                shell_bin,
                &c_perm,
                Some(&rig.bin),
                &[],
                &["reproduce", alt_manifest.to_str().unwrap()],
            );
            std::fs::set_permissions(&perm_list, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(!out_perm.status.success());
            assert!(
                String::from_utf8_lossy(&out_perm.stderr)
                    .contains(&format!("could not verify existing snapshot {}", ids[0])),
                "[{label}] unexpected stderr on unreadable existing list: {}",
                String::from_utf8_lossy(&out_perm.stderr)
            );
            assert_eq!(
                std::fs::read_link(c_perm.join("current")).unwrap(),
                PathBuf::from(format!("snapshots/{}", ids[1])),
                "[{label}] current switched away from B despite EACCES verifying A"
            );
            let after_perm_meta = std::fs::symlink_metadata(&snap_perm).unwrap();
            assert_eq!(
                (after_perm_meta.dev(), after_perm_meta.ino()),
                orig_perm_id,
                "[{label}] existing snapshot directory was replaced despite EACCES"
            );
            assert_eq!(
                std::fs::read_to_string(snap_perm.join(MANIFEST_NAME)).unwrap(),
                orig_perm_manifest,
                "[{label}] original manifest metadata was overwritten despite EACCES"
            );
            assert!(matching_entries(&c_perm.join("snapshots"), ".hold.").is_empty());
            assert!(matching_entries(&c_perm.join("snapshots"), ".replacing.").is_empty());
            assert!(matching_entries(&c_perm.join("snapshots"), ".staging.").is_empty());

            // Once readable again, publishing succeeds as `same bytes` selecting A and keeping
            // A's original manifest metadata.
            let retry_perm = rig.run_with_shell(
                shell_bin,
                &c_perm,
                Some(&rig.bin),
                &[],
                &["reproduce", alt_manifest.to_str().unwrap()],
            );
            assert!(
                retry_perm.status.success(),
                "[{label}] retry after restoring permissions failed: {}",
                String::from_utf8_lossy(&retry_perm.stderr)
            );
            assert!(
                String::from_utf8_lossy(&retry_perm.stdout)
                    .contains(&format!("same bytes as snapshot {}", ids[0]))
            );
            assert_eq!(
                std::fs::read_link(c_perm.join("current")).unwrap(),
                PathBuf::from(format!("snapshots/{}", ids[0]))
            );
            assert_eq!(
                std::fs::read_to_string(snap_perm.join(MANIFEST_NAME)).unwrap(),
                orig_perm_manifest
            );
            assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_perm.join("current"), &ids[0]);
        } else {
            std::fs::set_permissions(&perm_list, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        // 5) Cross-cache `reproduce`: when `PICKET_TOP_LISTS_DIR` points to a separate output
        //    cache, reproducing a dangling `current/MANIFEST.tsv` (or direct missing
        //    `snapshots/<id>/MANIFEST.tsv`) from a source cache prefers a fully verified backup
        //    over a bad-size hold, reads it read-only without mutating the source cache, and
        //    rejects a source cache that has only an unverified manifest-only backup.
        let (c_src, snaps_src, bk_src) = seed_dangling_backup("crosssrc");
        let bad_hold = snaps_src.join(format!(".hold.{}.badsize", ids[0]));
        std::fs::create_dir_all(&bad_hold).unwrap();
        for entry in std::fs::read_dir(&seed_a_dir).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), bad_hold.join(entry.file_name())).unwrap();
        }
        let orig_m = std::fs::read_to_string(bad_hold.join(MANIFEST_NAME)).unwrap();
        let bad_size_m = orig_m
            .lines()
            .map(|l| {
                if l.starts_with("easylist.txt\t") {
                    let mut cols: Vec<&str> = l.split('\t').collect();
                    cols[1] = "999999";
                    cols.join("\t")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        std::fs::write(bad_hold.join(MANIFEST_NAME), &bad_size_m).unwrap();
        for (tag, arg) in [
            ("via-current", c_src.join("current").join(MANIFEST_NAME)),
            ("via-named", snaps_src.join(&ids[0]).join(MANIFEST_NAME)),
        ] {
            let c_out = rig.tmp.path().join(format!("ack-crossout-{tag}-{label}"));
            let out_cross = rig.run_with_shell(
                shell_bin,
                &c_out,
                Some(&rig.bin),
                &[],
                &["reproduce", arg.to_str().unwrap()],
            );
            assert!(
                out_cross.status.success(),
                "[{label}/{tag}] cross-cache reproduce did not prefer verified backup over bad-size hold: {}",
                String::from_utf8_lossy(&out_cross.stderr)
            );
            assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_out.join("current"), &ids[0]);
            assert!(
                !snaps_src.join(&ids[0]).exists(),
                "[{label}/{tag}] cross-cache reproduce mutated foreign source cache"
            );
            assert!(
                snaps_src.join(&bk_src).is_dir(),
                "[{label}/{tag}] cross-cache reproduce consumed foreign source backup"
            );
            assert_eq!(
                std::fs::read_link(c_src.join("current")).unwrap(),
                PathBuf::from(format!("snapshots/{}", ids[0])),
                "[{label}/{tag}] cross-cache reproduce modified or removed foreign current symlink"
            );
            assert!(!c_src.join("current").exists());
        }

        // Relative `PICKET_TOP_LISTS_DIR` still recognizes the same cache for manifest-only
        // backup rebuild when B is current and missing snapshot A has only a backup manifest.
        let c_rel_parent = rig.tmp.path().join(format!("ack-rel-parent-{label}"));
        let c_rel = c_rel_parent.join("cache");
        for m in [&manifests[0], &manifests[1]] {
            assert!(
                rig.run_with_shell(
                    shell_bin,
                    &c_rel,
                    Some(&rig.bin),
                    &[],
                    &["reproduce", m.to_str().unwrap()]
                )
                .status
                .success()
            );
        }
        let rel_snaps = c_rel.join("snapshots");
        let rel_bk_old = rel_snaps
            .join(format!(".replacing.{}.relmonly", ids[0]))
            .join("old");
        std::fs::create_dir_all(&rel_bk_old).unwrap();
        std::fs::copy(
            rel_snaps.join(&ids[0]).join(MANIFEST_NAME),
            rel_bk_old.join(MANIFEST_NAME),
        )
        .unwrap();
        std::fs::remove_dir_all(rel_snaps.join(&ids[0])).unwrap();
        let rel_out = rig
            .spawn_with_shell(
                shell_bin,
                Path::new("cache"),
                &rig.bin,
                Some(&c_rel_parent),
                &[],
                &[
                    "reproduce",
                    &format!("cache/snapshots/{}/{MANIFEST_NAME}", ids[0]),
                ],
            )
            .join()
            .unwrap();
        assert!(
            rel_out.status.success(),
            "[{label}] relative PICKET_TOP_LISTS_DIR failed manifest-only same-cache rebuild: {}",
            String::from_utf8_lossy(&rel_out.stderr)
        );
        assert_rust_and_shell_verify_ok(rig, shell_bin, label, &c_rel.join("current"), &ids[0]);

        // Cross-cache reproduce refuses a manifest-only backup lacking verified list files.
        let c_monly_src = rig.tmp.path().join(format!("ack-crossmonly-src-{label}"));
        let snaps_monly = c_monly_src.join("snapshots");
        let monly_hold = snaps_monly.join(format!(".hold.{}.monly", ids[0]));
        std::fs::create_dir_all(&monly_hold).unwrap();
        std::fs::copy(seed_a_dir.join(MANIFEST_NAME), monly_hold.join(MANIFEST_NAME)).unwrap();
        symlink(format!("snapshots/{}", ids[0]), c_monly_src.join("current")).unwrap();
        let c_monly_out = rig.tmp.path().join(format!("ack-crossmonly-out-{label}"));
        std::fs::write(&rig.curl_log, b"").unwrap();
        let out_monly = rig.run_with_shell(
            shell_bin,
            &c_monly_out,
            Some(&rig.bin),
            &[],
            &[
                "reproduce",
                c_monly_src.join("current").join(MANIFEST_NAME).to_str().unwrap(),
            ],
        );
        assert!(
            !out_monly.status.success(),
            "[{label}] cross-cache reproduce accepted unverified manifest-only hidden backup"
        );
        assert!(
            std::fs::read_to_string(&rig.curl_log).unwrap().is_empty(),
            "[{label}] cross-cache reproduce contacted upstream from unverified manifest-only backup"
        );
    }

    #[cfg(target_os = "linux")]
    fn run_standalone_inode_mismatch_and_managed_missing_manifest_regressions(
        rig: &ShellRig,
        ids: &[String],
        manifests: &[PathBuf],
    ) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        // 1) `open_standalone_dir_handle` never falls back to `DirHandle::Path` on an observed
        //    inode mismatch, while preserving matching Fd and matching execute-only `0111` reads.
        let dir_a = rig.tmp.path().join("standalone-ino-a");
        let dir_b = rig.tmp.path().join("standalone-ino-b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        let meta_a = std::fs::symlink_metadata(&dir_a).unwrap();
        let meta_b = std::fs::symlink_metadata(&dir_b).unwrap();
        let ino_a = (meta_a.dev(), meta_a.ino());
        let ino_b = (meta_b.dev(), meta_b.ino());
        assert_ne!(ino_a, ino_b);
        assert!(matches!(open_standalone_dir_handle(&dir_b, ino_a), Ok(None)));
        assert!(matches!(
            open_standalone_dir_handle(&dir_b, ino_b),
            Ok(Some(DirHandle::Fd(_)))
        ));
        std::fs::set_permissions(&dir_b, std::fs::Permissions::from_mode(0o111)).unwrap();
        let _dir_b_guard = ModeGuard(vec![dir_b.clone()]);
        if std::fs::read_dir(&dir_b).is_err() {
            assert!(matches!(open_standalone_dir_handle(&dir_b, ino_a), Ok(None)));
            assert!(matches!(
                open_standalone_dir_handle(&dir_b, ino_b),
                Ok(Some(DirHandle::Path))
            ));
        }
        std::fs::set_permissions(&dir_b, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 2) Managed snapshots without `MANIFEST.tsv` fail closed instead of falling back to
        //    unverified `open_unmanifested_files` (both Unix and non-Unix lock modes), while a
        //    flat legacy directory without `MANIFEST.tsv` still opens cleanly.
        let managed = rig.tmp.path().join("managed-missing-manifest");
        assert!(rig.repro(&managed, &manifests[0]).status.success());
        let managed_snap = managed.join("snapshots").join(&ids[0]);
        std::fs::remove_file(managed_snap.join(MANIFEST_NAME)).unwrap();
        let assert_missing_manifest_err = |res: Result<OpenedSnapshot, String>, ctx: &str| {
            let err = res
                .err()
                .unwrap_or_else(|| panic!("{ctx}: expected missing-manifest error"));
            assert!(
                err.contains("is missing in managed snapshot"),
                "{ctx}: unexpected error: {err}"
            );
        };
        assert_missing_manifest_err(open_snapshot(&managed, true), "managed cache root");
        assert_missing_manifest_err(
            open_snapshot(&managed.join("current"), false),
            "managed current symlink",
        );
        assert_missing_manifest_err(open_snapshot(&managed_snap, false), "direct managed snapshot");
        let ver_err = verify_snapshot_checked(&managed_snap)
            .expect_err("verify_snapshot_checked returned Ok(None) for managed snapshot missing manifest");
        assert!(
            ver_err.contains("is missing in managed snapshot"),
            "verify_snapshot_checked unexpected error: {ver_err}"
        );
        assert_missing_manifest_err(
            open_snapshot_with_mode_and_hooks(&managed, true, false, |_, _| {}, || {}),
            "non-Unix lock mode",
        );
        // Even when a managed snapshot hosts a nested inner `snapshots/` directory (so the
        // innermost lock is below `managed_snap`), missing `MANIFEST.tsv` must still fail closed
        // specifically for the missing manifest (not an earlier anchoring error).
        std::fs::create_dir_all(managed_snap.join("snapshots")).unwrap();
        assert_missing_manifest_err(
            open_snapshot(&managed, true),
            "managed snapshot hosting nested snapshots/",
        );
        assert_missing_manifest_err(
            open_snapshot(&managed_snap, false),
            "direct managed snapshot hosting nested snapshots/",
        );
        assert_missing_manifest_err(
            open_snapshot_with_mode_and_hooks(&managed, true, false, |_, _| {}, || {}),
            "non-Unix lock mode when managed snapshot hosts nested snapshots/",
        );
        // Deeply nested managed cache (> MAX_MANAGED_LOCK_DEPTH) also fails closed for missing
        // manifest in no-lock mode instead of falling back to unmanifested reads.
        let mut deep = rig.tmp.path().join("deep-nolock");
        for i in 0..=MAX_MANAGED_LOCK_DEPTH {
            deep = deep.join("snapshots").join(format!("{i:016x}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("easylist.txt"), b"||deep.example^\n").unwrap();
        assert_missing_manifest_err(
            open_snapshot_with_mode_and_hooks(&deep, false, false, |_, _| {}, || {}),
            "deeply nested managed snapshot in no-lock mode",
        );
        let flat = rig.tmp.path().join("flat-legacy-unmanifested");
        std::fs::create_dir_all(&flat).unwrap();
        std::fs::write(flat.join("easylist.txt"), b"||legacy.example^\n").unwrap();
        let mut opened_flat = open_snapshot(&flat, true).unwrap();
        assert!(opened_flat.manifest.is_none());
        assert_eq!(
            opened_flat.take_list_text("easylist.txt", false).unwrap(),
            LoadedList::Text("||legacy.example^\n".to_string())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn publication_selection_protocol_inconclusive_backup_and_https_precheck() {
        let rig = ShellRig::new("pub-protocol-inconclusive-https");
        let (ids, manifests) = rig.build_snapshot_fixtures(&["s1", "s2", "s3", "s4"]);

        for (label, shell_bin) in [("dash", "/bin/sh"), ("bash", "bash")] {
            run_publication_protocol_competing_and_external_swaps(&rig, shell_bin, label, &ids, &manifests);
            run_final_hold_to_named_switch_regressions(&rig, shell_bin, label, &ids, &manifests);
            run_inconclusive_replacing_lookup_preserves_backup_and_reclaims_debris(
                &rig, shell_bin, label, &ids, &manifests,
            );
            run_reproduce_enforces_https_before_mutating_dangling_backup(
                &rig, shell_bin, label, &ids, &manifests,
            );
            run_pre_staging_manifest_capture_interruption_and_source_change(
                &rig, shell_bin, label, &ids, &manifests,
            );
            run_recovery_acknowledgement_and_publish_inconclusive_regressions(
                &rig, shell_bin, label, &ids, &manifests,
            );
        }
        run_standalone_inode_mismatch_and_managed_missing_manifest_regressions(&rig, &ids, &manifests);
    }
}
