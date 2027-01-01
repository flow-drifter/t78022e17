//! Storage locations and the SSD (edge-unifi.md §1).
//!
//! The SSD is checked before anything is written there (bundles, verdict sets, the log spool and
//! the service's diagnostics, [`crate::diag_log`]): at start, every minute, and within a
//! second of any mount change (`/proc/self/mountinfo`, polled each second). All must hold:
//! 1. the host's mount table (`/proc/1/mountinfo`) and the edge's own show the same non-root
//!    filesystem (major:minor) containing `ssd_dir`'s resolved parent (supporting direct mount
//!    children, nested directories such as `/volume/<uuid>/.srv/picket`, and symlinked parents
//!    such as `/srv/picket -> /volume/<uuid>/.srv/picket`), and it isn't `data_dir`'s
//!    (`unmounted`, `stale_mount`); a table that can't be read fails as `unmounted`;
//! 2. the marker `<ssd_dir>/.picket-ssd`, dropped from the page cache before it is read, matches
//!    `<data_dir>/ssd-id` (`no_marker`, `foreign`);
//! 3. `bundles/`, `spool/` and `verdicts/` there are writable (`not_writable`);
//! 4. at least max(1 GiB, 1 %) of the drive is free to `picket` (`f_bavail`), counting Picket's
//!    own files there as free (`low_space`).
//!
//! A failure holds `ssd_unavailable` with the reason. The service tells the spool and the bundle
//! and verdict-set code ([`crate::bundles::store`]) where their files go ([`crate::place`]).
//! The edge never holds a file open on the SSD between uses.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio::sync::{Notify, watch};

use picket_api::session::{DiagDestination, DiagLog, Disk, DiskUse, SsdParts, condition_kind};

use crate::clock::Clock;
use crate::conditions::Conditions;
use crate::fsutil;
use crate::logs::Class;
use crate::logs::spool::{Loc, SpoolDirs, SpoolEnv, SsdSpace};
use crate::paths::{DataLayout, SsdLayout};
use crate::place::{BundlePlace, Limits};
use std::sync::PoisonError;

/// The longest an SSD check may take. A healthy drive answers in milliseconds and one that spins up
/// in 5 to 15 s; one that takes longer than this has stopped answering, and the kernel may hold the
/// check's thread for as long as it does.
pub const CHECK_LIMIT: Duration = Duration::from_secs(20);
/// How long an edge that stops lets its log shipper use the SSD. What isn't written by then goes to internal
/// storage, so that the stop ends well before systemd's `TimeoutStopSec`.
const STOP_LIMIT: Duration = Duration::from_secs(3);
const GIB: u64 = 1 << 30;

/// Why the SSD fails its checks (api.md §3 `ssd_unavailable` detail).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsdFailure {
    Unmounted,
    StaleMount,
    NoMarker,
    Foreign,
    /// It can still be read.
    NotWritable,
    /// Reported as [`Self::NotWritable`] too.
    Unreadable,
    LowSpace,
    /// A check didn't finish within [`CHECK_LIMIT`].
    Stalled,
}

impl SsdFailure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unmounted => "unmounted",
            Self::StaleMount => "stale_mount",
            Self::NoMarker => "no_marker",
            Self::Foreign => "foreign",
            Self::NotWritable | Self::Unreadable => "not_writable",
            Self::LowSpace => "low_space",
            Self::Stalled => "stalled",
        }
    }
}

/// The SSD's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsdState {
    /// This edge has no SSD ([`crate::local_config::SsdSetting::dir`]).
    NotConfigured,
    /// Not checked yet.
    Unknown,
    Passing,
    Failing(SsdFailure),
}

/// The SSD checks' stand-in (tests: a drive that mounts late without a second filesystem).
#[cfg(feature = "testkit")]
pub type SsdCheckFn = Arc<dyn Fn() -> Result<(), SsdFailure> + Send + Sync>;

/// Knobs tests set.
#[derive(Clone)]
pub struct StorageTuning {
    pub place: Limits,
    /// The longest an SSD check may take ([`CHECK_LIMIT`]).
    pub check_limit: Duration,
    /// Replaces the four checks when set.
    #[cfg(feature = "testkit")]
    pub ssd_check: Option<SsdCheckFn>,
    /// Without an SSD, keep verdict sets in `data_dir` (a test host's, which isn't a gateway's
    /// eMMC).
    pub verdicts_in_data_dir: bool,
}

impl Default for StorageTuning {
    fn default() -> Self {
        Self {
            place: Limits::default(),
            check_limit: CHECK_LIMIT,
            #[cfg(feature = "testkit")]
            ssd_check: None,
            verdicts_in_data_dir: false,
        }
    }
}

/// Paths of the mount tables (injectable for tests).
#[derive(Clone, Debug)]
pub struct MountTables {
    pub host: PathBuf,
    pub own: PathBuf,
}

impl Default for MountTables {
    fn default() -> Self {
        Self {
            host: PathBuf::from("/proc/1/mountinfo"),
            own: PathBuf::from("/proc/self/mountinfo"),
        }
    }
}

/// The four SSD checks.
#[derive(Clone, Debug)]
pub struct SsdChecker {
    pub ssd: SsdLayout,
    pub data: DataLayout,
    pub mounts: MountTables,
}

/// One mount table entry we care about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountEntry {
    pub id: Option<u32>,
    pub parent_id: Option<u32>,
    pub dev: String,
    pub mount_point: PathBuf,
    pub fstype: String,
    pub source: String,
}

/// Parses `/proc/<pid>/mountinfo`: `id parent major:minor root mount-point options … - fstype source …`.
pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let sep = f.iter().position(|&s| s == "-");
            let fstype = sep
                .and_then(|i| f.get(i + 1))
                .copied()
                .unwrap_or_default()
                .to_owned();
            let source = sep
                .and_then(|i| f.get(i + 2))
                .map(|s| unescape_octal(s))
                .unwrap_or_default();
            Some(MountEntry {
                id: f.first().and_then(|s| s.parse().ok()),
                parent_id: f.get(1).and_then(|s| s.parse().ok()),
                dev: (*f.get(2)?).to_owned(),
                mount_point: PathBuf::from(unescape_octal(f.get(4)?)),
                fstype,
                source,
            })
        })
        .collect()
}

/// mountinfo escapes space, tab, newline and backslash as `\ooo`, the octal value of one byte
/// (`\000` to `\377`). Anything else, such as `\444`, is kept as written (untrusted input:
/// README §2).
fn unescape_octal(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if let [b'\\', o1 @ b'0'..=b'3', o2 @ b'0'..=b'7', o3 @ b'0'..=b'7', ..] = b[i..] {
            out.push((o1 - b'0') * 64 + (o2 - b'0') * 8 + (o3 - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The visible mount `path` lives on: the deepest non-hidden mount point that contains it
/// (excluding mounts directly overmounted by a child in the `parent_id` tree and any child
/// mounted strictly beneath an overmounted ancestor).
fn mount_containing<'a>(table: &'a [MountEntry], path: &Path) -> Option<&'a MountEntry> {
    let by_id: HashMap<u32, usize> = table
        .iter()
        .enumerate()
        .filter_map(|(i, e)| e.id.map(|id| (id, i)))
        .collect();
    let parent_of = |i: usize| -> Option<usize> {
        let pid = table[i].parent_id?;
        by_id.get(&pid).copied().filter(|&p| p != i)
    };
    let mut covered = vec![false; table.len()];
    for (i, entry) in table.iter().enumerate() {
        if let Some(p) = parent_of(i)
            && table[p].mount_point == entry.mount_point
        {
            covered[p] = true;
        }
    }
    let is_visible = |i: usize| -> bool {
        if covered[i] {
            return false;
        }
        let mut cur = i;
        for _ in 0..table.len() {
            let Some(p) = parent_of(cur) else {
                return true;
            };
            if covered[p] && table[cur].mount_point != table[p].mount_point {
                return false;
            }
            cur = p;
        }
        false
    };
    table
        .iter()
        .enumerate()
        .filter(|&(i, e)| path.starts_with(&e.mount_point) && is_visible(i))
        .max_by_key(|(i, e)| (e.mount_point.components().count(), *i))
        .map(|(_, e)| e)
}

const NON_STORAGE_FSTYPES: [&str; 10] = [
    "", "tmpfs", "ramfs", "overlay", "squashfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2",
];

/// Whether `m` is an acceptable non-root storage mount for `resolved_parent`: rejects pseudo/virtual
/// filesystems, and requires a `/dev/...` block-device source when `resolved_parent` is nested
/// beneath `m.mount_point`.
fn is_usable_ssd_mount(m: &MountEntry, resolved_parent: &Path) -> bool {
    if m.mount_point == Path::new("/") || NON_STORAGE_FSTYPES.contains(&m.fstype.as_str()) {
        return false;
    }
    if resolved_parent != m.mount_point {
        return m
            .source
            .strip_prefix("/dev/")
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with(".."));
    }
    true
}

/// Appends `rel` onto `base`, canonicalizing `base` before popping any `..` so symlinks are
/// resolved with POSIX semantics rather than folded lexically.
fn join_resolving_parents(mut base: PathBuf, rel: &Path) -> Option<PathBuf> {
    for c in rel.components() {
        match c {
            std::path::Component::RootDir => base = PathBuf::from("/"),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                base = std::fs::canonicalize(&base).ok()?;
                base.pop();
            }
            std::path::Component::Normal(s) => base.push(s),
            std::path::Component::Prefix(_) => {}
        }
    }
    Some(base)
}

/// Resolves `path` for mountinfo matching, following symlinks even when a tail component (such as
/// `.srv` on a drive mounted in `/proc/1/mountinfo` but missing from `picket-edge`'s stale mount
/// namespace) does not exist in our namespace.
fn resolve_path_allowing_missing_tail(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let mut cur = join_resolving_parents(PathBuf::from("/"), path)?;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut hops = 0usize;
    while tail.len() < 128 {
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                hops += 1;
                if hops > 40 {
                    return None;
                }
                let target = std::fs::read_link(&cur).ok()?;
                let base = if target.is_absolute() {
                    PathBuf::from("/")
                } else {
                    std::fs::canonicalize(cur.parent()?).ok()?
                };
                let mut next = join_resolving_parents(base, &target)?;
                for part in tail.drain(..).rev() {
                    next.push(part);
                }
                if let Ok(canon) = std::fs::canonicalize(&next) {
                    return Some(canon);
                }
                cur = next;
            }
            Ok(m) => {
                if !tail.is_empty() && !m.file_type().is_dir() {
                    return None;
                }
                let mut base = std::fs::canonicalize(&cur).ok()?;
                for part in tail.into_iter().rev() {
                    base.push(part);
                }
                return Some(base);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tail.push(cur.file_name()?.to_os_string());
                cur = cur.parent()?.to_path_buf();
            }
            Err(_) => return None,
        }
    }
    None
}

impl SsdChecker {
    /// Runs all four checks. `own_bytes` is the size of Picket's files on the SSD.
    pub fn check(&self, own_bytes: u64) -> Result<(), SsdFailure> {
        let parent = self.ssd.root.parent().ok_or(SsdFailure::Unmounted)?;
        let resolved_parent = resolve_path_allowing_missing_tail(parent).ok_or(SsdFailure::Unmounted)?;
        // 1. Same non-root filesystem in the host's and the unit's mount tables, not data_dir's.
        let own = fsutil::read_bounded(&self.mounts.own, 4 << 20)
            .map(|b| parse_mountinfo(&String::from_utf8_lossy(&b)))
            .map_err(|_| SsdFailure::Unmounted)?;
        // Both tables must agree. One the edge can't read can't show the drive is (still)
        // mounted, so it fails as `unmounted`: the unit's own table alone can be a stale
        // namespace that keeps passing after UniFi changed or removed the host mount.
        let host = fsutil::read_bounded(&self.mounts.host, 4 << 20)
            .map(|b| parse_mountinfo(&String::from_utf8_lossy(&b)))
            .map_err(|_| SsdFailure::Unmounted)?;
        let Some(host_mount) = mount_containing(&host, &resolved_parent) else {
            return Err(SsdFailure::Unmounted);
        };
        if !is_usable_ssd_mount(host_mount, &resolved_parent) {
            return Err(SsdFailure::Unmounted);
        }
        let own_mount = mount_containing(&own, &resolved_parent);
        if own_mount.is_none_or(|m| !is_usable_ssd_mount(m, &resolved_parent) || m.dev != host_mount.dev) {
            return Err(SsdFailure::StaleMount);
        }
        let canon_parent = std::fs::canonicalize(parent).map_err(|_| SsdFailure::Unmounted)?;
        let parent_dev = std::fs::metadata(&canon_parent)
            .map_err(|_| SsdFailure::Unmounted)?
            .dev();
        let data_dev = std::fs::metadata(&self.data.root).map(|m| m.dev()).ok();
        if data_dev == Some(parent_dev) {
            return Err(SsdFailure::Unmounted);
        }
        if let Ok(canon_data) = std::fs::canonicalize(&self.data.root)
            && let Some(data_mount) = mount_containing(&host, &canon_data)
            && data_mount.dev == host_mount.dev
        {
            return Err(SsdFailure::Unmounted);
        }
        // `ssd_dir` itself must be a real directory on the same filesystem as its resolved parent,
        // never a symlink escaping the SSD mount or a submount onto another filesystem.
        match std::fs::symlink_metadata(&self.ssd.root) {
            Ok(m) if !m.is_dir() => return Err(SsdFailure::Unreadable),
            Ok(m) if m.dev() != parent_dev => return Err(SsdFailure::Unmounted),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(SsdFailure::NoMarker),
            Err(_) => return Err(SsdFailure::Unreadable),
        }
        // 2. The marker. All else here can come from memory while the drive hangs.
        let marker = match fsutil::read_nofollow_uncached(&self.ssd.marker(), 256) {
            Ok(b) => String::from_utf8_lossy(&b).trim().to_owned(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(SsdFailure::NoMarker),
            Err(_) => return Err(SsdFailure::Unreadable),
        };
        if marker.is_empty() {
            return Err(SsdFailure::NoMarker);
        }
        let local = fsutil::read_nofollow_bounded(&self.data.ssd_id(), 256)
            .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
            .unwrap_or_default();
        if local != marker {
            return Err(SsdFailure::Foreign);
        }
        // 3. Writable directories (access(2) also reports a read-only mount).
        for dir in [
            self.ssd.bundles_dir(),
            self.ssd.spool_dir(),
            self.ssd.verdicts_dir(),
        ] {
            if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
                return Err(SsdFailure::Unreadable);
            }
            if rustix::fs::access(&dir, rustix::fs::Access::WRITE_OK).is_err() {
                return Err(SsdFailure::NotWritable);
            }
        }
        // 4. Free space, Picket's own files counted as free.
        let (avail, floor) = ssd_space(&self.ssd.root).ok_or(SsdFailure::Unreadable)?;
        if avail.saturating_add(own_bytes) < floor {
            return Err(SsdFailure::LowSpace);
        }
        Ok(())
    }
}

/// (`f_bavail × f_frsize`, max(1 GiB, 1 % of the drive)) for the filesystem holding `path`: the
/// SSD check's floor, which the spool also leaves free on `data_dir`.
pub fn ssd_space(path: &Path) -> Option<(u64, u64)> {
    let s = rustix::fs::statvfs(path).ok()?;
    let avail = s.f_bavail.saturating_mul(s.f_frsize);
    let total = s.f_blocks.saturating_mul(s.f_frsize);
    Some((avail, floor(total)))
}

/// The free space left on a file system of `total` bytes: max(1 GiB, 1 %).
fn floor(total: u64) -> u64 {
    GIB.max(total / 100)
}

/// The file system holding `path` (heartbeat `disk.*`, A-15): free (`f_bavail`), size
/// (`f_blocks`), reserved (`f_bfree − f_bavail`) and its [`floor`], all null when `statvfs` fails.
fn fs_use(path: &Path) -> DiskUse {
    match rustix::fs::statvfs(path) {
        Ok(s) => {
            let size = s.f_blocks.saturating_mul(s.f_frsize);
            DiskUse {
                free: Some(s.f_bavail.saturating_mul(s.f_frsize)),
                size: Some(size),
                reserved: Some(s.f_bfree.saturating_sub(s.f_bavail).saturating_mul(s.f_frsize)),
                floor: Some(floor(size)),
                ..DiskUse::default()
            }
        }
        Err(_) => DiskUse::default(),
    }
}

/// What holds Picket's bytes on the SSD (heartbeat `disk.ssd_parts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsdPart {
    Bundles,
    Spool,
    Verdicts,
    Logs,
}

/// Where a change in Picket's disk use is counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    DataDir,
    Ssd(SsdPart),
}

/// Picket's disk use per location: running totals, recounted at start (api.md §3 `disk`).
#[derive(Default)]
pub struct DiskUsage {
    data_dir: AtomicU64,
    /// By [`SsdPart`], in its order.
    ssd: [AtomicU64; 4],
    /// Set once the first recount finished (before it, `used` is null).
    pub counted: std::sync::atomic::AtomicBool,
}

impl DiskUsage {
    fn counter(&self, at: Place) -> &AtomicU64 {
        match at {
            Place::DataDir => &self.data_dir,
            Place::Ssd(p) => &self.ssd[p as usize],
        }
    }

    pub fn add(&self, at: Place, delta: i64) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "closure always returns Some; try_update cannot fail"
        )]
        let _ = self
            .counter(at)
            .try_update(Relaxed, Relaxed, |v| Some(v.saturating_add_signed(delta)));
    }

    fn set(&self, at: Place, bytes: u64) {
        self.counter(at).store(bytes, Relaxed);
    }

    /// The total at `loc` (on the SSD, all its parts).
    pub fn get(&self, loc: Loc) -> u64 {
        match loc {
            Loc::DataDir => self.data_dir.load(Relaxed),
            Loc::Ssd => self
                .ssd
                .iter()
                .fold(0u64, |acc, c| acc.saturating_add(c.load(Relaxed))),
        }
    }

    pub fn ssd_parts(&self) -> SsdParts {
        let part = |p: SsdPart| self.ssd[p as usize].load(Relaxed);
        SsdParts {
            bundles: part(SsdPart::Bundles),
            spool: part(SsdPart::Spool),
            verdicts: part(SsdPart::Verdicts),
            logs: part(SsdPart::Logs),
        }
    }
}

/// Sums the allocated size of the files under `roots` (bounded walk, no symlinks followed).
pub fn count_bytes(roots: &[PathBuf]) -> u64 {
    let mut total = 0u64;
    let mut stack: Vec<(PathBuf, u32)> = roots.iter().map(|r| (r.clone(), 0)).collect();
    let mut seen = 0usize;
    while let Some((p, depth)) = stack.pop() {
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        seen += 1;
        crate::ssd_jobs::got_on();
        if seen > 2_000_000 {
            break;
        }
        if m.is_file() {
            total = total.saturating_add(fsutil::allocated_bytes(&m));
        } else if m.is_dir()
            && depth < 12
            && let Ok(rd) = std::fs::read_dir(&p)
        {
            for e in rd.flatten() {
                stack.push((e.path(), depth + 1));
            }
        }
    }
    total
}

/// The storage service: SSD state, locations, disk use.
pub struct Storage {
    verdicts_in_data_dir: std::sync::atomic::AtomicBool,
    place: std::sync::Mutex<(BundlePlace, Limits)>,
    pub data: DataLayout,
    pub ssd: Option<SsdLayout>,
    checker: Option<SsdChecker>,
    state: watch::Sender<SsdState>,
    recheck: Notify,
    conditions: Arc<Conditions>,
    pub disk: DiskUsage,
    clock: Arc<Clock>,
    last_check: ArcSwap<Option<Instant>>,
    /// The SSD has passed its checks at least once since start.
    ever_passed: std::sync::atomic::AtomicBool,
    check_limit: std::sync::Mutex<Duration>,
    /// Held by the thread that checks the SSD: one at a time, however long the drive holds it.
    checking: Arc<tokio::sync::Mutex<()>>,
    /// That thread is past the checks and counts the files on the drive.
    counting: std::sync::atomic::AtomicBool,
    /// Work on the SSD's files that nobody waits for any more.
    pub(crate) given_up: std::sync::Mutex<crate::ssd_jobs::GivenUp>,
    /// Until when the shipper uses the SSD, once the edge stops ([`STOP_LIMIT`]).
    stop: watch::Sender<Option<tokio::time::Instant>>,
    /// The SSD's room at its last check: asking a drive that hangs would hold the caller.
    ssd_use: std::sync::Mutex<DiskUse>,
    #[cfg(feature = "testkit")]
    check_override: std::sync::Mutex<Option<SsdCheckFn>>,
    /// Why the diagnostic writer's lines go to stderr, as it last said ([`crate::diag_log::Target::off_ssd`]).
    diag_failure: std::sync::Mutex<Option<&'static str>>,
    /// The writer's full queue sent lines to stderr since the check before the last one.
    diag_backlog: std::sync::atomic::AtomicBool,
}

impl Storage {
    pub fn new(
        data: DataLayout,
        ssd_dir: Option<PathBuf>,
        mounts: MountTables,
        conditions: Arc<Conditions>,
        clock: Arc<Clock>,
    ) -> Arc<Self> {
        let ssd = ssd_dir.map(|root| SsdLayout { root });
        let checker = ssd.clone().map(|ssd| SsdChecker {
            ssd,
            data: data.clone(),
            mounts,
        });
        let initial = if checker.is_some() {
            SsdState::Unknown
        } else {
            SsdState::NotConfigured
        };
        // A copy that wasn't moved back is newer than what the SSD holds.
        let internal =
            ssd.is_none() || std::fs::symlink_metadata(data.bundles_dir().join("active.json")).is_ok();
        Arc::new(Self {
            verdicts_in_data_dir: std::sync::atomic::AtomicBool::new(false),
            place: std::sync::Mutex::new((BundlePlace::new(internal, Instant::now()), Limits::default())),
            data,
            ssd,
            checker,
            state: watch::channel(initial).0,
            recheck: Notify::new(),
            conditions,
            disk: DiskUsage::default(),
            clock,
            last_check: ArcSwap::from_pointee(None),
            ever_passed: std::sync::atomic::AtomicBool::new(false),
            check_limit: std::sync::Mutex::new(CHECK_LIMIT),
            checking: Arc::default(),
            counting: std::sync::atomic::AtomicBool::new(false),
            given_up: Default::default(),
            stop: watch::Sender::new(None),
            ssd_use: Default::default(),
            #[cfg(feature = "testkit")]
            check_override: std::sync::Mutex::new(None),
            diag_failure: std::sync::Mutex::new(None),
            diag_backlog: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Applies test knobs.
    pub fn tune(&self, t: &StorageTuning) {
        self.place().1 = t.place;
        *self.check_limit.lock().unwrap_or_else(PoisonError::into_inner) = t.check_limit;
        #[cfg(feature = "testkit")]
        {
            *self.check_override.lock().unwrap_or_else(PoisonError::into_inner) = t.ssd_check.clone();
        }
        self.verdicts_in_data_dir.store(t.verdicts_in_data_dir, Relaxed);
    }

    pub fn ssd_state(&self) -> SsdState {
        *self.state.borrow()
    }

    pub fn ssd_passing(&self) -> bool {
        self.ssd_state() == SsdState::Passing
    }

    /// Whether its files can be read: also while it is full or takes no writes, but not while work that was
    /// given up still hangs there.
    pub fn ssd_readable(&self) -> bool {
        match self.ssd_state() {
            SsdState::Passing => true,
            SsdState::Failing(SsdFailure::LowSpace | SsdFailure::NotWritable) => self.given_up().jobs == 0,
            _ => false,
        }
    }

    /// The edge stops: [`STOP_LIMIT`] begins.
    pub fn stopping(&self) {
        self.stop.send_modify(|until| {
            until.get_or_insert_with(|| tokio::time::Instant::now() + STOP_LIMIT);
        });
    }

    async fn stopped(&self) {
        let mut stop = self.stop.subscribe();
        let until = stop.wait_for(Option::is_some).await.ok().and_then(|until| *until);
        match until {
            Some(until) => tokio::time::sleep_until(until).await,
            None => std::future::pending().await,
        }
    }

    /// Changes in the SSD's state.
    pub fn subscribe(&self) -> watch::Receiver<SsdState> {
        self.state.subscribe()
    }

    /// Waits, for at most `limit`, until a configured SSD has had its first check. At once
    /// without one, or when it was checked before.
    pub async fn first_check(&self, limit: Duration) {
        let mut state = self.subscribe();
        let checked = state.wait_for(|s| *s != SsdState::Unknown);
        if tokio::time::timeout(limit, checked).await.is_err() {
            tracing::debug!("the SSD's first check isn't done after {limit:?}: going on without it");
        }
    }

    /// Asks for a check within a second (a write on the SSD failed).
    pub fn recheck(&self) {
        self.recheck.notify_one();
    }

    fn place(&self) -> std::sync::MutexGuard<'_, (BundlePlace, Limits)> {
        self.place.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The directory bundle files are kept in now. `None` while the SSD is down and may be back
    /// soon: nothing is written, and what is loaded stays in memory only.
    pub fn bundles_root(&self) -> Option<PathBuf> {
        if self.place().0.internal() {
            return Some(self.data.bundles_dir());
        }
        self.ssd_bundles()
    }

    fn ssd_bundles(&self) -> Option<PathBuf> {
        let ssd = self.ssd.as_ref().filter(|_| self.ssd_passing());
        ssd.map(SsdLayout::bundles_dir)
    }

    /// Where they should be: [`Self::bundles_root`], or the SSD when they are due to go back.
    pub fn bundles_target(&self) -> Option<PathBuf> {
        let place = self.place();
        let back = place.0.back_due(&place.1, Instant::now());
        drop(place);
        if back {
            self.ssd_bundles()
        } else {
            self.bundles_root()
        }
    }

    /// Every bundle file is on the SSD again: it is their place from now on.
    pub fn bundles_back_on_ssd(&self) {
        self.place().0.back_on_ssd();
    }

    /// Where verdict sets live: only on the SSD. Lookups ask the provider without them.
    pub fn verdict_root(&self) -> Option<PathBuf> {
        match &self.ssd {
            Some(s) => self.ssd_passing().then(|| s.root.clone()),
            None => (self.verdicts_in_data_dir.load(Relaxed)).then(|| self.data.root.clone()),
        }
    }

    /// Whether `bytes` more may be written at `path`, a bundle file, which counts them: refused, with
    /// the reason, only on internal storage. Asked before each file, so that what others write there
    /// counts too.
    pub fn admit(&self, path: &Path, bytes: u64) -> Result<(), &'static str> {
        if !path.starts_with(self.data.bundles_dir()) {
            return Ok(());
        }
        // UniFi OS has an overlay at `/`: these are the figures of its writable layer.
        let fs = rustix::fs::statvfs(&self.data.root).map_or((0, 0), |s| {
            let bytes = |blocks: u64| blocks.saturating_mul(s.f_frsize);
            (bytes(s.f_bavail), bytes(s.f_blocks))
        });
        let mut place = self.place();
        let limits = place.1;
        place.0.admit(bytes, fs, &limits, Instant::now())
    }

    /// Runs the checks now and publishes the result. Blocks for as long as the drive does.
    pub fn check_now(&self) -> SsdState {
        let st = self.checked();
        self.publish_check(st);
        st
    }

    /// [`Self::check_now`] in a thread of its own. A check that takes longer than [`CHECK_LIMIT`]
    /// fails the SSD as `stalled`. Its thread can't be stopped, and no other check starts until it
    /// ends: a drive that never answers holds one thread. What such a check finds in the end is out
    /// of date, so another one is asked for instead.
    pub async fn check(self: &Arc<Self>) {
        if self.checker.is_none() {
            return;
        }
        let limit = self.check_limit();
        let (tx, checked) = tokio::sync::oneshot::channel();
        let me = Arc::clone(self);
        let run = async move {
            let turn = Arc::clone(&me.checking).lock_owned().await;
            let job = tokio::task::spawn_blocking(move || {
                let _turn = turn;
                let start = Instant::now();
                let st = me.checked();
                me.counting.store(true, Relaxed);
                if tx.send(()).is_ok() {
                    me.publish_check(st);
                }
                me.counting.store(false, Relaxed);
                if start.elapsed() > limit {
                    // The drive may have gone while its files were counted.
                    me.recheck();
                }
            });
            // An error is a check that panicked: it says nothing of the drive, as no answer does.
            checked.await.ok().map(|()| job)
        };
        match tokio::time::timeout(limit, run).await {
            // A drive that passes again has its files counted before it is used, and can stop
            // answering then too: it isn't in use until the count ends.
            Ok(Some(published)) => {
                if tokio::time::timeout(limit, published).await.is_err() {
                    tracing::debug!("counting the files on the SSD goes on");
                }
            }
            // Whatever the state was still says so, but for the first check since the start.
            Err(_) if self.counting.load(Relaxed) && self.ssd_state() != SsdState::Unknown => {}
            // Asked again at once: that waits for the thread, and the drive may answer any moment.
            Err(_) => {
                self.publish_check(SsdState::Failing(SsdFailure::Stalled));
                self.recheck();
            }
            Ok(None) => self.publish_check(SsdState::Failing(SsdFailure::Stalled)),
        }
    }

    fn checked(&self) -> SsdState {
        match self.checker.as_ref().map(|c| self.run_checks(c)) {
            None => SsdState::NotConfigured,
            Some(Ok(())) => {
                self.look_at_room();
                SsdState::Passing
            }
            Some(Err(f)) => SsdState::Failing(f),
        }
    }

    fn look_at_room(&self) {
        if let Some(s) = &self.ssd {
            *self.ssd_use.lock().unwrap_or_else(PoisonError::into_inner) = fs_use(&s.root);
        }
    }

    /// The longest an SSD check may take ([`CHECK_LIMIT`]).
    pub(crate) fn check_limit(&self) -> Duration {
        *self.check_limit.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn publish_check(&self, st: SsdState) {
        if st == SsdState::NotConfigured {
            return;
        }
        self.last_check.store(Arc::new(Some(Instant::now())));
        let st = self.apply(st);
        if st != SsdState::Passing {
            // The spool's writes to `data_dir` are the SSD's failure now. Every check, not only
            // on the change: a fallback that raced it may have set the condition after.
            for c in Class::ALL {
                self.conditions
                    .clear(condition_kind::SPOOL_OFF_SSD, Some(c.dir_name()));
            }
        }
        // Lines the full queue turned away since the last check: `backlog` until a check
        // interval passes without any.
        self.diag_backlog
            .store(crate::diag_log::take_overflowed(), Relaxed);
        let failure = self.diag_failure.lock().unwrap_or_else(PoisonError::into_inner);
        self.publish_diag(*failure);
    }

    fn run_checks(&self, c: &SsdChecker) -> Result<(), SsdFailure> {
        #[cfg(feature = "testkit")]
        {
            let stand_in = self
                .check_override
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(f) = stand_in {
                return f();
            }
        }
        let result = c.check(self.disk.get(Loc::Ssd));
        if result != Err(SsdFailure::LowSpace) {
            return result;
        }
        // Picket's own files count as free: make sure that count is current (the drive may
        // have been mounted after start, or the spool grown since the last recount) before
        // failing the drive for space.
        self.recount_ssd();
        c.check(self.disk.get(Loc::Ssd))
    }

    /// `diag_off_ssd` while the SSD passes but diagnostics go to stderr: a failed write's reason
    /// first, else [`crate::diag_log::BACKLOG`]. Not while the SSD fails (`ssd_unavailable`).
    /// Callers hold `diag_failure` so a periodic check can't clear a reason the writer just set.
    fn publish_diag(&self, failure: Option<&'static str>) {
        let backlog = self
            .diag_backlog
            .load(Relaxed)
            .then_some(crate::diag_log::BACKLOG);
        match failure.or(backlog).filter(|_| self.ssd_passing()) {
            Some(r) => self.conditions.set(
                condition_kind::DIAG_OFF_SSD,
                None,
                Some(serde_json::json!({ "reason": r })),
            ),
            None => self.conditions.clear(condition_kind::DIAG_OFF_SSD, None),
        }
    }

    /// The heartbeat's `diag_log`: where the service's diagnostic lines go now, and why not the
    /// SSD.
    pub fn diag_log(&self) -> DiagLog {
        self.diag_log_with(crate::diag_log::routed())
    }

    /// [`Self::diag_log`], `routed` saying whether the writer thread takes the lines.
    fn diag_log_with(&self, routed: bool) -> DiagLog {
        let reason = match self.ssd_state() {
            SsdState::NotConfigured => Some("not_configured"),
            _ if !routed => Some("not_routed"),
            SsdState::Unknown => Some("not_checked"),
            SsdState::Failing(f) => Some(f.as_str()),
            SsdState::Passing => {
                let failure = *self.diag_failure.lock().unwrap_or_else(PoisonError::into_inner);
                failure.or_else(|| {
                    self.diag_backlog
                        .load(Relaxed)
                        .then_some(crate::diag_log::BACKLOG)
                })
            }
        };
        DiagLog {
            destination: match reason {
                None => DiagDestination::Ssd,
                Some(_) => DiagDestination::Journal,
            },
            reason: reason.map(str::to_owned),
            lost: crate::diag_log::lost(),
        }
    }

    /// Publishes a check result: the condition, the state, and what follows a change.
    /// A drive that passes while work that was given up may still write there counts as `stalled`; the
    /// work asks for another check when it ends. Returns the state.
    fn apply(&self, st: SsdState) -> SsdState {
        let prev = self.ssd_state();
        if st == SsdState::Passing && prev != st {
            let first = !self.ever_passed.swap(true, Relaxed);
            if let Some(s) = &self.ssd {
                // Temporary files an earlier run left on the drive. Only at the first pass: after a
                // failure they can belong to downloads that are still running.
                if first {
                    for d in [s.bundles_dir(), s.spool_dir(), s.verdicts_dir()] {
                        fsutil::sweep_temp_files_tree(&d, 8);
                    }
                }
                // Picket's bytes there, which the drive may hold from before it went away.
                self.recount_ssd();
            }
        }
        // Held until the state is out, so that work can't be given up in between.
        let given_up = self.given_up();
        let st = if st == SsdState::Passing && given_up.jobs > 0 {
            SsdState::Failing(SsdFailure::Stalled)
        } else {
            st
        };
        self.place().0.ssd(st == SsdState::Passing, Instant::now());
        if prev != st {
            match st {
                SsdState::Failing(f) => {
                    self.conditions
                        .set(condition_kind::SSD_UNAVAILABLE, None, Some(f.as_str().into()))
                }
                _ => self.conditions.clear(condition_kind::SSD_UNAVAILABLE, None),
            }
            self.state.send_replace(st);
        }
        st
    }

    /// Recounts Picket's disk use (at start, then periodically to correct drift), `with_ssd` while that
    /// passes its checks: one that fails them may hold the thread, and is counted when it passes again.
    pub fn recount(&self, with_ssd: bool) {
        let data = count_bytes(std::slice::from_ref(&self.data.root));
        self.disk.set(Place::DataDir, data);
        if with_ssd {
            self.recount_ssd();
        }
        self.disk.counted.store(true, Relaxed);
    }

    /// Recounts Picket's files on the SSD, each part on its own.
    fn recount_ssd(&self) {
        if let Some(s) = &self.ssd {
            let count = |d: PathBuf| count_bytes(&[d]);
            self.disk
                .set(Place::Ssd(SsdPart::Bundles), count(s.bundles_dir()));
            self.disk.set(Place::Ssd(SsdPart::Spool), count(s.spool_dir()));
            self.disk
                .set(Place::Ssd(SsdPart::Verdicts), count(s.verdicts_dir()));
            // Of `logs/`, only the service's own log files count: what its retention can free.
            self.disk.set(
                Place::Ssd(SsdPart::Logs),
                crate::diag_log::own_bytes(&s.logs_dir()),
            );
        }
    }

    /// The heartbeat's `disk` block.
    pub fn disk_snapshot(&self) -> Disk {
        let counted = self.disk.counted.load(Relaxed);
        let parts = self
            .ssd
            .as_ref()
            .filter(|_| counted)
            .map(|_| self.disk.ssd_parts());
        Disk {
            data_dir: Some(DiskUse {
                used: counted.then(|| self.disk.get(Loc::DataDir)),
                ..fs_use(&self.data.root)
            }),
            ssd_dir: self.ssd.as_ref().map(|_| DiskUse {
                // The parts' sum, from the same reading as `ssd_parts`.
                used: parts.map(|p| {
                    p.bundles
                        .saturating_add(p.spool)
                        .saturating_add(p.verdicts)
                        .saturating_add(p.logs)
                }),
                ..if self.ssd_passing() {
                    *self.ssd_use.lock().unwrap_or_else(PoisonError::into_inner)
                } else {
                    DiskUse::default()
                }
            }),
            ssd_parts: parts,
        }
    }

    /// Checks at start, every minute, within a second of a mount change and on request; recounts
    /// disk use every 10 minutes.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        let own_table = self
            .checker
            .as_ref()
            .map(|c| c.mounts.own.clone())
            .unwrap_or_default();
        // Read before the first check, so a mount change after it is noticed by the first poll.
        let mut last_table = mount_digest(&own_table);
        // The check first: a start from disk waits for it (`first_check`), and not for the walk
        // through the data directory.
        self.check().await;
        let me = Arc::clone(&self);
        let mut recount = tokio::task::spawn_blocking(move || me.recount(me.ssd_passing()));
        if self.checker.is_none() {
            let mut every = tokio::time::interval(Duration::from_secs(600));
            every.tick().await;
            loop {
                every.tick().await;
                let me = Arc::clone(&self);
                tokio::task::spawn_blocking(move || me.recount(me.ssd_passing())).await?;
            }
        }
        let mut poll = tokio::time::interval(Duration::from_secs(1));
        let mut last_full = Instant::now();
        let mut last_recount = Instant::now();
        loop {
            tokio::select! {
                _ = poll.tick() => {}
                _ = self.recheck.notified() => { last_table = None; }
            }
            let digest = mount_digest(&own_table);
            let due = digest != last_table || last_full.elapsed() >= Duration::from_secs(60);
            if due {
                last_table = digest;
                last_full = Instant::now();
                self.check().await;
            }
            let left = {
                let mut place = self.place();
                let limits = place.1;
                place.0.leave_ssd(&limits, Instant::now())
            };
            if left {
                self.state.send_modify(|_| {});
            }
            // Not waited for: a drive that stops answering holds it, and the checks go on.
            if last_recount.elapsed() >= Duration::from_secs(600) && recount.is_finished() {
                last_recount = Instant::now();
                let me = Arc::clone(&self);
                recount = tokio::task::spawn_blocking(move || me.recount(me.ssd_passing()));
            }
        }
    }
}

fn mount_digest(p: &Path) -> Option<blake3::Hash> {
    fsutil::read_bounded(p, 4 << 20).ok().map(|b| blake3::hash(&b))
}

/// The service's diagnostics go to `<ssd_dir>/logs` while the SSD passes, else to stderr.
impl crate::diag_log::Target for Storage {
    fn log_dir(&self) -> Option<PathBuf> {
        match (&self.ssd, self.ssd_passing()) {
            (Some(s), true) => Some(s.logs_dir()),
            _ => None,
        }
    }

    fn clock_synced(&self) -> bool {
        self.clock.synced()
    }

    fn write_failed(&self) {
        self.recheck();
    }

    fn disk_delta(&self, delta: i64) {
        self.disk.add(Place::Ssd(SsdPart::Logs), delta);
    }

    fn run_step(
        self: Arc<Self>,
        dir: &Path,
        len: usize,
        step: Box<dyn FnOnce() + Send>,
    ) -> std::io::Result<()> {
        if !crate::fsutil::on_many_threads() {
            step();
            return Ok(());
        }
        let paths = [dir];
        let work = self.on_disk(&paths, (), move |turn| {
            turn.holds(len);
            step();
        });
        tokio::runtime::Handle::current().block_on(work)
    }

    fn off_ssd(&self, reason: Option<&'static str>) {
        let mut failure = self.diag_failure.lock().unwrap_or_else(PoisonError::into_inner);
        *failure = reason;
        self.publish_diag(*failure);
    }
}

impl SpoolEnv for Arc<Storage> {
    fn dirs(&self) -> SpoolDirs {
        SpoolDirs {
            data: self.data.spool_dir(),
            ssd: match (&self.ssd, self.ssd_passing()) {
                (Some(s), true) => Some(s.spool_dir()),
                _ => None,
            },
        }
    }

    fn ssd_space(&self) -> Option<SsdSpace> {
        let root = self.ssd.as_ref()?.root.clone();
        let at = root.clone();
        let space = crate::logs::spool::on_drive(self, &at, 0, move || Ok(ssd_space(&root)));
        let (avail, floor) = space.ok()??;
        Some(SsdSpace { avail, floor })
    }

    /// A step on the SSD runs in a thread of its own and is given up as other work there is. Those on internal
    /// storage run right here, and so does all of it on a runtime with one thread, which the caller holds.
    fn run_step(&self, path: &Path, holds: usize, step: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
        if !self.on_ssd(path) || !crate::fsutil::on_many_threads() {
            step();
            return Ok(());
        }
        let paths = [path];
        let work = self.on_disk(&paths, (), move |turn| {
            turn.holds(holds);
            step();
        });
        let work = async {
            tokio::select! {
                biased;
                () = self.stopped() => Err(crate::ssd_jobs::stopped_answering()),
                r = work => r,
            }
        };
        crate::fsutil::blocking(|| tokio::runtime::Handle::current().block_on(work))
    }

    /// `data_dir` keeps the SSD check's floor too, max(1 GiB, 1 %), Picket's own files not
    /// counted as free: on UniFi it is the eMMC's `/data`, which UniFi OS shares (hard rule 8),
    /// so no `spool_max_mib` can make the spool fill it.
    fn data_space(&self) -> Option<SsdSpace> {
        let (avail, floor) = ssd_space(&self.data.root)?;
        Some(SsdSpace { avail, floor })
    }

    fn ssd_failed(&self) {
        self.recheck();
    }

    fn clock_synced(&self) -> bool {
        self.clock.synced()
    }

    fn disk_delta(&self, loc: Loc, delta: i64) {
        let at = match loc {
            Loc::DataDir => Place::DataDir,
            Loc::Ssd => Place::Ssd(SsdPart::Spool),
        };
        self.disk.add(at, delta);
    }

    fn spool_off_ssd(&self, class: Class, reason: Option<&'static str>) {
        let key = Some(class.dir_name());
        match reason.filter(|_| self.ssd_passing()) {
            Some(r) => self.conditions.set(
                condition_kind::SPOOL_OFF_SSD,
                key,
                Some(serde_json::json!({ "reason": r })),
            ),
            None => self.conditions.clear(condition_kind::SPOOL_OFF_SSD, key),
        }
    }

    fn evicting(&self, loc: Loc, on: bool) {
        // One condition; its detail names where the spool evicts (api.md §3).
        let mut wh: Vec<&str> = vec![];
        let cur = self
            .conditions
            .snapshot()
            .into_iter()
            .find(|c| c.kind == condition_kind::SPOOL_EVICTING)
            .and_then(|c| c.detail)
            .and_then(|d| d.as_str().map(str::to_owned))
            .unwrap_or_default();
        for l in [Loc::DataDir, Loc::Ssd] {
            let was = cur.split(',').any(|w| w.trim() == l.as_str());
            if (l == loc && on) || (l != loc && was) {
                wh.push(l.as_str());
            }
        }
        if wh.is_empty() {
            self.conditions.clear(condition_kind::SPOOL_EVICTING, None);
        } else {
            self.conditions
                .set(condition_kind::SPOOL_EVICTING, None, Some(wh.join(",").into()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::LogProducer;

    struct Fixture {
        _d: tempfile::TempDir,
        checker: SsdChecker,
    }

    /// A fake SSD: `ssd_parent` is a separate filesystem only if the temp dir and /dev/shm differ;
    /// we fake the mount tables instead and use a data_dir on another device when possible.
    fn fixture() -> Fixture {
        let d = tempfile::tempdir().unwrap();
        let vol = d.path().join("volume1");
        let ssd = vol.join(".picket");
        for sub in ["bundles", "spool", "verdicts"] {
            std::fs::create_dir_all(ssd.join(sub)).unwrap();
        }
        std::fs::write(ssd.join(".picket-ssd"), "abc123\n").unwrap();
        // data_dir on a different device than the temp dir, if /dev/shm is one; else /proc.
        let data_root = PathBuf::from("/proc/self");
        let data = DataLayout::new(data_root);
        let mounts = MountTables {
            host: d.path().join("host-mountinfo"),
            own: d.path().join("own-mountinfo"),
        };
        let line = format!(
            "36 25 259:1 / {} rw,relatime shared:1 - ext4 /dev/nvme0n1 rw\n",
            vol.display()
        );
        std::fs::write(&mounts.host, &line).unwrap();
        std::fs::write(&mounts.own, &line).unwrap();
        let checker = SsdChecker {
            ssd: SsdLayout { root: ssd },
            data,
            mounts,
        };
        Fixture { _d: d, checker }
    }

    /// The marker check reads data_dir/ssd-id; with data_dir at /proc/self we can't write it,
    /// so these tests point the checker at a writable data dir on the same fs and expect
    /// `unmounted` where the device check applies.
    #[test]
    fn mount_table_checks() {
        let f = fixture();
        let c = &f.checker;
        // Not mounted at all on the host or in our namespace.
        let mut c2 = c.clone();
        std::fs::write(&c2.mounts.host, "1 0 8:1 / / rw - ext4 /dev/root rw\n").unwrap();
        std::fs::write(&c2.mounts.own, "1 0 8:1 / / rw - ext4 /dev/root rw\n").unwrap();
        assert_eq!(c2.check(0), Err(SsdFailure::Unmounted));
        // Mounted on the host, but this unit sees something else there: stale.
        let vol = c.ssd.root.parent().unwrap().display().to_string();
        std::fs::write(
            &c2.mounts.host,
            format!("36 25 259:1 / {vol} rw - ext4 /dev/nvme0n1 rw\n"),
        )
        .unwrap();
        std::fs::write(
            &c2.mounts.own,
            format!("36 25 0:55 / {vol} rw - tmpfs tmpfs rw\n"),
        )
        .unwrap();
        assert_eq!(c2.check(0), Err(SsdFailure::StaleMount));
        c2.mounts.own = c2.mounts.host.clone();
        // Same mount everywhere; data_dir (/proc/self) is another fs: past check 1, then the
        // marker check compares with /proc/self/ssd-id, which doesn't exist → foreign.
        assert_eq!(c2.check(0), Err(SsdFailure::Foreign));
        // The host's table can't be read: the unit's own table alone can't show the drive is
        // still mounted on the host (edge-unifi.md §1: both tables must agree).
        let mut c3 = c2.clone();
        c3.mounts.host = c.ssd.root.join("no-such-mountinfo");
        assert_eq!(c3.check(0), Err(SsdFailure::Unmounted));
    }

    #[test]
    fn nested_and_symlinked_ssd_paths_match_containing_mount() {
        let d = tempfile::tempdir().unwrap();
        let vol = d.path().join("volume/01234567-89ab-cdef-0123-456789abcdef");
        let dot_srv = vol.join(".srv");
        let picket = dot_srv.join("picket");
        for sub in ["bundles", "spool", "verdicts"] {
            std::fs::create_dir_all(picket.join(sub)).unwrap();
        }
        std::fs::write(picket.join(".picket-ssd"), "abc123\n").unwrap();
        // `/srv` -> `/volume/<uuid>/.srv`, as on UCG-Fiber 6.0.19.
        let srv_link = d.path().join("srv");
        std::os::unix::fs::symlink(&dot_srv, &srv_link).unwrap();
        let canon_vol = std::fs::canonicalize(&vol).unwrap();
        let canon_dot_srv = std::fs::canonicalize(&dot_srv).unwrap();

        let mounts = MountTables {
            host: d.path().join("host-mountinfo"),
            own: d.path().join("own-mountinfo"),
        };
        let mounted = format!(
            "1 0 179:2 / / rw - ext4 /dev/root rw\n\
             30 1 179:5 / /data rw - ext4 /dev/mmcblk0p5 rw\n\
             36 1 259:1 / {} rw,relatime shared:1 - ext4 /dev/md3 rw\n",
            canon_vol.display()
        );
        std::fs::write(&mounts.host, &mounted).unwrap();
        std::fs::write(&mounts.own, &mounted).unwrap();

        // Both nested `/volume/<uuid>/.srv/picket` and symlinked `/srv/picket` pass check 1
        // (reaching Foreign because `/proc/self` has no `ssd-id`).
        for root in [picket.clone(), srv_link.join("picket")] {
            let c = SsdChecker {
                ssd: SsdLayout { root: root.clone() },
                data: DataLayout::new("/proc/self"),
                mounts: mounts.clone(),
            };
            assert_eq!(c.check(0), Err(SsdFailure::Foreign), "{}", root.display());
        }

        // Systemd `ReadWritePaths` bind mount on a subdirectory of the same device in `own` passes.
        std::fs::write(
            &mounts.own,
            format!(
                "{mounted}40 36 259:1 /.srv {} rw,relatime - ext4 /dev/md3 rw\n",
                canon_dot_srv.display()
            ),
        )
        .unwrap();
        let c_srv = SsdChecker {
            ssd: SsdLayout {
                root: srv_link.join("picket"),
            },
            data: DataLayout::new("/proc/self"),
            mounts: mounts.clone(),
        };
        assert_eq!(c_srv.check(0), Err(SsdFailure::Foreign));

        // When the SSD isn't mounted (only `/` and `/data` in host mountinfo), both nested and
        // symlinked paths fail as `unmounted` — never falling back to rootfs `/`.
        let unmounted =
            "1 0 179:2 / / rw - ext4 /dev/root rw\n30 1 179:5 / /data rw - ext4 /dev/mmcblk0p5 rw\n";
        std::fs::write(&mounts.host, unmounted).unwrap();
        assert_eq!(c_srv.check(0), Err(SsdFailure::Unmounted));

        // Restored on host, but `own` only has rootfs `/`: stale mount.
        std::fs::write(&mounts.host, &mounted).unwrap();
        std::fs::write(&mounts.own, unmounted).unwrap();
        assert_eq!(c_srv.check(0), Err(SsdFailure::StaleMount));

        // `ssd_dir` itself as a symlink is refused (never escapes the SSD mount).
        std::fs::write(&mounts.own, &mounted).unwrap();
        let escaped = d.path().join("escaped");
        std::fs::create_dir_all(&escaped).unwrap();
        let bad_link = dot_srv.join("picket-link");
        std::os::unix::fs::symlink(&escaped, &bad_link).unwrap();
        let c_bad = SsdChecker {
            ssd: SsdLayout { root: bad_link },
            data: DataLayout::new("/proc/self"),
            mounts: mounts.clone(),
        };
        assert_eq!(c_bad.check(0), Err(SsdFailure::Unreadable));

        // When `.srv` doesn't exist in `picket-edge`'s stale mount namespace (making `/srv` a
        // dangling symlink and `<vol>/.srv` missing on disk) while the host mount table has `<vol>`
        // mounted and `own` does not, both nested and symlinked paths report `StaleMount` (never
        // `Unmounted`).
        std::fs::remove_dir_all(&dot_srv).unwrap();
        assert!(!dot_srv.exists());
        std::fs::write(&mounts.host, &mounted).unwrap();
        std::fs::write(&mounts.own, unmounted).unwrap();
        for root in [picket.clone(), srv_link.join("picket")] {
            let c = SsdChecker {
                ssd: SsdLayout { root: root.clone() },
                data: DataLayout::new("/proc/self"),
                mounts: mounts.clone(),
            };
            assert_eq!(c.check(0), Err(SsdFailure::StaleMount), "{}", root.display());
        }
        // When `host` also lacks `<vol>` (truly unmounted everywhere), they report `Unmounted`.
        std::fs::write(&mounts.host, unmounted).unwrap();
        for root in [picket, srv_link.join("picket")] {
            let c = SsdChecker {
                ssd: SsdLayout { root: root.clone() },
                data: DataLayout::new("/proc/self"),
                mounts: mounts.clone(),
            };
            assert_eq!(c.check(0), Err(SsdFailure::Unmounted), "{}", root.display());
        }
    }

    #[test]
    fn marker_writability_and_space() {
        let f = fixture();
        let d = tempfile::tempdir().unwrap();
        // A data dir on another filesystem than the SSD fixture: use /dev/shm when it is one.
        let shm = Path::new("/dev/shm");
        let tmp_dev = std::fs::metadata(f.checker.ssd.root.parent().unwrap())
            .unwrap()
            .dev();
        let data_root = if shm.is_dir() && std::fs::metadata(shm).unwrap().dev() != tmp_dev {
            tempfile::tempdir_in(shm).unwrap().keep()
        } else {
            // No second filesystem available: skip the rest (the device check would fail).
            return;
        };
        let mut c = f.checker.clone();
        c.data = DataLayout::new(&data_root);
        std::fs::write(c.data.ssd_id(), "abc123").unwrap();
        assert_eq!(c.check(0), Ok(()));
        std::fs::write(c.data.ssd_id(), "other").unwrap();
        assert_eq!(c.check(0), Err(SsdFailure::Foreign));
        std::fs::write(c.data.ssd_id(), "abc123").unwrap();
        std::fs::remove_file(c.ssd.marker()).unwrap();
        assert_eq!(c.check(0), Err(SsdFailure::NoMarker));
        std::fs::write(c.ssd.marker(), "abc123").unwrap();
        std::fs::remove_dir(c.ssd.verdicts_dir()).unwrap();
        assert_eq!(c.check(0), Err(SsdFailure::Unreadable));
        std::os::unix::fs::symlink(d.path(), c.ssd.verdicts_dir()).unwrap();
        assert_eq!(
            c.check(0),
            Err(SsdFailure::Unreadable),
            "a symlink isn't the directory"
        );
        std::fs::remove_file(c.ssd.verdicts_dir()).unwrap();
        std::fs::create_dir(c.ssd.verdicts_dir()).unwrap();
        assert_eq!(c.check(0), Ok(()));
        #[expect(clippy::let_underscore_must_use, reason = "best-effort test fixture cleanup")]
        let _ = std::fs::remove_dir_all(&data_root);
    }

    #[test]
    fn low_space_counts_own_files_as_free() {
        // The floor is at least 1 GiB; a temp filesystem may have more or less free. Compute
        // the expected answer from statvfs and check own_bytes tips it.
        let f = fixture();
        let (avail, floor) = ssd_space(&f.checker.ssd.root).unwrap();
        let shortfall = floor.saturating_sub(avail);
        let shm = Path::new("/dev/shm");
        let tmp_dev = std::fs::metadata(f.checker.ssd.root.parent().unwrap())
            .unwrap()
            .dev();
        if !(shm.is_dir() && std::fs::metadata(shm).unwrap().dev() != tmp_dev) {
            return;
        }
        let data_root = tempfile::tempdir_in(shm).unwrap().keep();
        let mut c = f.checker.clone();
        c.data = DataLayout::new(&data_root);
        std::fs::write(c.data.ssd_id(), "abc123").unwrap();
        if shortfall > 0 {
            assert_eq!(c.check(0), Err(SsdFailure::LowSpace));
            assert_eq!(c.check(shortfall), Ok(()));
        } else {
            assert_eq!(c.check(0), Ok(()));
        }
        #[expect(clippy::let_underscore_must_use, reason = "best-effort test fixture cleanup")]
        let _ = std::fs::remove_dir_all(&data_root);
    }

    #[test]
    fn mountinfo_parsing() {
        let t = "36 25 259:1 / /volume1 rw,relatime shared:1 - ext4 /dev/nvme0n1 rw\n37 25 0:5 / /with\\040space rw - tmpfs t rw\n";
        let e = parse_mountinfo(t);
        assert_eq!(e[0].dev, "259:1");
        assert_eq!(e[1].mount_point, PathBuf::from("/with space"));
        assert_eq!(
            mount_containing(&e, Path::new("/volume1")).map(|m| m.dev.as_str()),
            Some("259:1")
        );
        assert_eq!(
            mount_containing(&e, Path::new("/volume1/.srv")).map(|m| m.dev.as_str()),
            Some("259:1")
        );
        assert!(mount_containing(&e, Path::new("/volume10")).is_none());
        // Overmount at `/volume1` hides both the older `/volume1` and its child `/volume1/.srv`.
        let over = parse_mountinfo(
            "22 1 179:2 / / rw - ext4 /dev/root rw\n\
             40 22 259:1 / /volume1 rw - ext4 /dev/nvme0n1p1 rw\n\
             41 40 259:2 / /volume1/.srv rw - ext4 /dev/nvme0n1p2 rw\n\
             50 40 259:3 / /volume1 rw - ext4 /dev/nvme1n1p1 rw\n",
        );
        assert_eq!(
            mount_containing(&over, Path::new("/volume1/.srv")).map(|m| m.dev.as_str()),
            Some("259:3")
        );
        // Linux 6.8+ recycled lower mnt_id overmount listed before its parent still wins, and a
        // hidden child listed after a visible child at the same path cannot shadow the visible one.
        let recycled = parse_mountinfo(
            "22 1 179:2 / / rw - ext4 /dev/root rw\n\
             12 45 259:4 / /volume1/.srv rw - ext4 /dev/nvme1n1p2 rw\n\
             45 100 259:3 / /volume1 rw - ext4 /dev/nvme1n1p1 rw\n\
             100 22 259:1 / /volume1 rw - ext4 /dev/nvme0n1p1 rw\n\
             101 100 259:2 / /volume1/.srv rw - ext4 /dev/nvme0n1p2 rw\n",
        );
        assert_eq!(
            mount_containing(&recycled, Path::new("/volume1")).map(|m| m.dev.as_str()),
            Some("259:3")
        );
        assert_eq!(
            mount_containing(&recycled, Path::new("/volume1/.srv")).map(|m| m.dev.as_str()),
            Some("259:4")
        );
        // fuzz/edge local_files found `\444` overflowing a byte: an escape is one byte's octal
        // value, so a first digit over 3 isn't one and stays as written.
        let e = parse_mountinfo("44 3 z  \\444");
        assert_eq!(e[0].mount_point, PathBuf::from("\\444"));
        assert_eq!(unescape_octal("a\\377\\134\\400\\7\\"), "a\u{fffd}\\\\400\\7\\");

        // Shared visibility test vectors keep `storage::mount_containing` in lockstep with
        // `picket-edge-update::hostinfo::mount_containing`.
        let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mountinfo-visibility.txt");
        let raw = std::fs::read_to_string(&vectors).expect("shared mountinfo visibility fixture");
        for section in raw.split("\n===\n") {
            let Some((meta, body)) = section.split_once("\n---\n") else {
                continue;
            };
            let parsed = parse_mountinfo(body);
            for row in meta.lines().filter_map(|l| l.trim().strip_prefix("query:")) {
                let (qp, exp) = row.split_once("=>").unwrap();
                let actual = mount_containing(&parsed, Path::new(qp.trim())).map(|m| m.dev.as_str());
                let expected = match exp.trim() {
                    "NONE" => None,
                    dev => Some(dev),
                };
                assert_eq!(actual, expected, "{meta}");
            }
        }

        // Disallowed pseudo/virtual fstypes and nested non-block mounts are rejected by the SSD
        // mount guard, matching `picket-edge-update::hostinfo::ssd_mount_usable`.
        for fs in [
            "tmpfs", "ramfs", "overlay", "squashfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2",
        ] {
            let tbl = parse_mountinfo(&format!("31 22 0:25 / /run rw - {fs} {fs} rw\n"));
            assert!(!is_usable_ssd_mount(&tbl[0], Path::new("/run")), "{fs}");
            assert!(!is_usable_ssd_mount(&tbl[0], Path::new("/run/media/ssd")), "{fs}");
        }
        let nfs = parse_mountinfo("40 22 0:90 / /mnt/share rw - nfs4 192.0.2.10:/export rw\n");
        assert!(is_usable_ssd_mount(&nfs[0], Path::new("/mnt/share")));
        assert!(!is_usable_ssd_mount(&nfs[0], Path::new("/mnt/share/sub")));
    }

    #[test]
    fn diagnostics_off_the_ssd_hold_a_condition() {
        use crate::diag_log::Target as _;
        let d = tempfile::tempdir().unwrap();
        let (p, _rx) = LogProducer::new("b".into(), Arc::default());
        let conds = Conditions::new(p);
        let s = Storage::new(
            DataLayout::new(d.path().join("var")),
            Some(d.path().join("volume1/.picket")),
            MountTables {
                host: d.path().join("none"),
                own: d.path().join("none"),
            },
            Arc::clone(&conds),
            Clock::fixed(true),
        );
        let ok: SsdCheckFn = Arc::new(|| Ok(()));
        s.tune(&StorageTuning {
            ssd_check: Some(ok),
            ..StorageTuning::default()
        });
        assert_eq!(s.check_now(), SsdState::Passing);
        let reason = |c: &Conditions| {
            c.snapshot()
                .into_iter()
                .find(|c| c.kind == condition_kind::DIAG_OFF_SSD)
                .map(|c| c.detail.unwrap()["reason"].as_str().unwrap().to_owned())
        };
        s.off_ssd(Some("dir_refused"));
        assert_eq!(reason(&conds).as_deref(), Some("dir_refused"));
        s.off_ssd(None);
        assert_eq!(reason(&conds), None);
        // A backlog seen by a check holds until a check sees none; a write failure's reason wins.
        s.diag_backlog.store(true, Relaxed);
        s.publish_diag(None);
        assert_eq!(reason(&conds).as_deref(), Some(crate::diag_log::BACKLOG));
        s.off_ssd(Some("floor"));
        assert_eq!(reason(&conds).as_deref(), Some("floor"));
        s.off_ssd(None);
        assert_eq!(reason(&conds).as_deref(), Some(crate::diag_log::BACKLOG));
        s.check_now(); // no lines turned away since
        assert_eq!(reason(&conds), None);
        // Not while the SSD fails: ssd_unavailable says so.
        s.off_ssd(Some("write_error"));
        let bad: SsdCheckFn = Arc::new(|| Err(SsdFailure::Unmounted));
        s.tune(&StorageTuning {
            ssd_check: Some(bad),
            ..StorageTuning::default()
        });
        s.check_now();
        assert_eq!(reason(&conds), None);
    }

    #[test]
    fn reports_where_diagnostics_go_and_why_not_the_ssd() {
        use crate::diag_log::Target as _;
        let d = tempfile::tempdir().unwrap();
        let (p, _rx) = LogProducer::new("b".into(), Arc::default());
        let storage = |ssd: Option<PathBuf>| {
            Storage::new(
                DataLayout::new(d.path().join("var")),
                ssd,
                MountTables {
                    host: d.path().join("none"),
                    own: d.path().join("none"),
                },
                Conditions::new(p.clone()),
                Clock::fixed(true),
            )
        };
        let why = |s: &Storage, routed: bool| {
            let r = s.diag_log_with(routed);
            assert_eq!(r.destination == DiagDestination::Ssd, r.reason.is_none(), "{r:?}");
            r.reason
        };
        assert_eq!(why(&storage(None), true).as_deref(), Some("not_configured"));
        let s = storage(Some(d.path().join("volume1/.picket")));
        assert_eq!(why(&s, true).as_deref(), Some("not_checked"));
        assert_eq!(why(&s, false).as_deref(), Some("not_routed"));
        let set = |check: SsdCheckFn| {
            s.tune(&StorageTuning {
                ssd_check: Some(check),
                ..StorageTuning::default()
            });
            s.check_now();
        };
        set(Arc::new(|| Err(SsdFailure::Unmounted)));
        assert_eq!(why(&s, true).as_deref(), Some("unmounted"));
        set(Arc::new(|| Ok(())));
        assert_eq!(why(&s, true), None);
        s.off_ssd(Some("dir_refused"));
        assert_eq!(why(&s, true).as_deref(), Some("dir_refused"));
        s.off_ssd(None);
        s.diag_backlog.store(true, Relaxed);
        assert_eq!(why(&s, true).as_deref(), Some(crate::diag_log::BACKLOG));
    }

    /// A drive that stops answering fails the checks, holds one thread however often it is asked,
    /// and passes again once it answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_check_that_hangs_fails_the_ssd_and_holds_one_thread() {
        let d = tempfile::tempdir().unwrap();
        let (p, _rx) = LogProducer::new("b".into(), Arc::default());
        let conds = Conditions::new(p);
        let s = Storage::new(
            DataLayout::new(d.path().join("var")),
            Some(d.path().join("volume1/.picket")),
            MountTables {
                host: d.path().join("none"),
                own: d.path().join("none"),
            },
            Arc::clone(&conds),
            Clock::fixed(true),
        );
        let (release, hung) = std::sync::mpsc::channel::<()>();
        let hung = std::sync::Mutex::new(hung);
        let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&started);
        let check: SsdCheckFn = Arc::new(move || {
            count.fetch_add(1, Relaxed);
            // The sender is only ever dropped: from then on checks pass at once.
            assert!(hung.lock().unwrap().recv().is_err());
            Ok(())
        });
        let tune = |check_limit| {
            s.tune(&StorageTuning {
                check_limit,
                ssd_check: Some(Arc::clone(&check)),
                ..StorageTuning::default()
            });
        };
        tune(Duration::from_millis(20));
        // The first may give up before its thread runs.
        while started.load(Relaxed) == 0 {
            s.check().await;
        }
        for _ in 0..3 {
            s.check().await;
            assert_eq!(s.ssd_state(), SsdState::Failing(SsdFailure::Stalled));
        }
        assert_eq!(started.load(Relaxed), 1);
        assert_eq!(conds.snapshot()[0].detail, Some("stalled".into()));
        // What the late check found isn't taken; the next one is.
        tune(Duration::from_secs(30));
        drop(release);
        drop(s.checking.lock().await);
        assert_eq!(s.ssd_state(), SsdState::Failing(SsdFailure::Stalled));
        s.check().await;
        assert_eq!(started.load(Relaxed), 2);
        assert!(s.ssd_passing());
        assert!(!conds.is_set(condition_kind::SSD_UNAVAILABLE, None));
    }

    #[tokio::test]
    async fn the_places_follow_the_ssd() {
        let d = tempfile::tempdir().unwrap();
        let (p, _rx) = LogProducer::new("b".into(), Arc::default());
        let conds = Conditions::new(p);
        let open = |ssd: Option<PathBuf>| {
            let data = DataLayout::new(d.path().join("var"));
            let none = d.path().join("none");
            let mounts = MountTables {
                host: none.clone(),
                own: none,
            };
            Storage::new(data, ssd, mounts, Arc::clone(&conds), Clock::fixed(true))
        };
        let ssd = d.path().join("volume1/.picket");
        let copy = d.path().join("var/bundles");
        let s = open(Some(ssd.clone()));
        assert_eq!(s.bundles_root(), None, "may still mount");
        let spool = s.dirs();
        assert_eq!((spool.data, spool.ssd), (d.path().join("var/spool"), None));
        assert_eq!(s.check_now(), SsdState::Failing(SsdFailure::Unmounted));
        assert!(conds.is_set(condition_kind::SSD_UNAVAILABLE, None));
        assert_eq!(conds.snapshot()[0].detail, Some("unmounted".into()));
        assert_eq!((s.bundles_root(), s.verdict_root()), (None, None));
        assert!(s.dirs().ssd.is_none());
        s.apply(SsdState::Passing);
        assert_eq!(s.bundles_root(), Some(ssd.join("bundles")));
        assert_eq!(s.verdict_root(), Some(ssd.clone()));
        s.apply(SsdState::Failing(SsdFailure::Unmounted));
        assert_eq!(s.bundles_target(), None, "may be back soon");

        assert_eq!(open(None).bundles_root(), Some(copy.clone()));
        assert_eq!(open(None).verdict_root(), None);
        // A copy an earlier run left is newer than the SSD's files, until they went back.
        std::fs::create_dir_all(&copy).unwrap();
        std::fs::write(copy.join("active.json"), "{}").unwrap();
        let s = open(Some(ssd.clone()));
        s.apply(SsdState::Passing);
        assert_eq!(s.bundles_target(), Some(copy));
        s.place().1.back_after = Duration::ZERO;
        assert_eq!(s.bundles_target(), Some(ssd.join("bundles")));
        s.bundles_back_on_ssd();
        assert_eq!(s.bundles_root(), Some(ssd.join("bundles")));
    }

    #[tokio::test]
    async fn passing_sweeps_temp_files_on_the_ssd_and_recounts_its_bytes() {
        let d = tempfile::tempdir().unwrap();
        let ssd = d.path().join("volume1/.picket");
        let seg_dir = ssd.join("spool/bulk");
        std::fs::create_dir_all(&seg_dir).unwrap();
        std::fs::write(seg_dir.join("7.jsonl.gz"), vec![1u8; 20_000]).unwrap();
        std::fs::write(seg_dir.join(fsutil::tmp_name("8.jsonl.gz")), b"x").unwrap();
        let (p, _rx) = LogProducer::new("b".into(), Arc::default());
        let s = Storage::new(
            DataLayout::new(d.path().join("var")),
            Some(ssd),
            MountTables::default(),
            Conditions::new(p),
            Clock::fixed(true),
        );
        assert_eq!(s.disk.get(Loc::Ssd), 0, "counted while the drive was away");
        s.apply(SsdState::Passing);
        assert_eq!(std::fs::read_dir(&seg_dir).unwrap().count(), 1);
        assert!(s.disk.get(Loc::Ssd) >= 20_000);
        // The heartbeat splits the total by part and gives each file system's floor.
        s.recount(true);
        s.look_at_room();
        let disk = s.disk_snapshot();
        let ssd = disk.ssd_dir.unwrap();
        let parts = disk.ssd_parts.unwrap();
        assert!(parts.spool >= 20_000);
        assert_eq!((parts.bundles, parts.verdicts, parts.logs), (0, 0, 0));
        assert_eq!(ssd.used, Some(parts.spool));
        assert_eq!(ssd.floor, ssd.size.map(floor));
        assert!(ssd.floor >= Some(GIB));
        let data = disk.data_dir.unwrap();
        assert_eq!(data.floor, data.size.map(floor));
        // After a failure, a temporary file can be a download still running: it stays, and the
        // bytes are counted again.
        let running = seg_dir.join(fsutil::tmp_name("9.jsonl.gz"));
        std::fs::write(&running, vec![1u8; 20_000]).unwrap();
        s.apply(SsdState::Failing(SsdFailure::LowSpace));
        s.apply(SsdState::Passing);
        assert!(running.exists());
        assert!(s.disk.get(Loc::Ssd) >= 40_000);
    }

    #[test]
    fn spool_off_ssd_holds_only_while_the_ssd_passes() {
        let d = tempfile::tempdir().unwrap();
        let (p, _rx) = LogProducer::new("b".into(), Arc::default());
        let conds = Conditions::new(p);
        let s = Storage::new(
            DataLayout::new(d.path().join("var")),
            Some(d.path().join("volume1/.picket")),
            MountTables::default(),
            Arc::clone(&conds),
            Clock::fixed(true),
        );
        let reason = |c: &Conditions, class: Class| {
            c.snapshot()
                .into_iter()
                .find(|c| {
                    c.kind == condition_kind::SPOOL_OFF_SSD && c.key.as_deref() == Some(class.dir_name())
                })
                .map(|c| c.detail.unwrap()["reason"].as_str().unwrap().to_owned())
        };
        let (bulk, sec) = (Class::Bulk, Class::Security);
        s.spool_off_ssd(bulk, Some("no_room"));
        assert_eq!(reason(&conds, bulk), None, "not before the SSD passes");
        s.apply(SsdState::Passing);
        s.spool_off_ssd(bulk, Some("no_room"));
        assert_eq!(reason(&conds, bulk).as_deref(), Some("no_room"));
        // One class reaching the SSD says nothing of the other's writes.
        s.spool_off_ssd(sec, None);
        assert_eq!(reason(&conds, bulk).as_deref(), Some("no_room"));
        s.spool_off_ssd(bulk, None);
        assert_eq!(reason(&conds, bulk), None);
        s.spool_off_ssd(bulk, Some("write_error"));
        s.spool_off_ssd(sec, Some("no_room"));
        assert_eq!(reason(&conds, bulk).as_deref(), Some("write_error"));
        // A check that finds the SSD failing clears both, then and at every later check:
        // ssd_unavailable says so.
        let bad: SsdCheckFn = Arc::new(|| Err(SsdFailure::Unmounted));
        s.tune(&StorageTuning {
            ssd_check: Some(bad),
            ..StorageTuning::default()
        });
        s.check_now();
        assert_eq!((reason(&conds, bulk), reason(&conds, sec)), (None, None));
        // Set by a fallback that raced the check (as if the state were still passing).
        conds.set(
            condition_kind::SPOOL_OFF_SSD,
            Some("bulk"),
            Some(serde_json::json!({ "reason": "write_error" })),
        );
        s.check_now();
        assert_eq!(reason(&conds, bulk), None);
    }

    #[tokio::test]
    async fn only_an_unchecked_ssd_is_waited_for() {
        let d = tempfile::tempdir().unwrap();
        let storage = |ssd: Option<PathBuf>| {
            Storage::new(
                DataLayout::new(d.path().join("var")),
                ssd,
                MountTables::default(),
                Conditions::new(LogProducer::new("b".into(), Arc::default()).0),
                Clock::fixed(true),
            )
        };
        let returns = async |s: &Storage, limit: Duration| {
            tokio::time::timeout(Duration::from_secs(10), s.first_check(limit))
                .await
                .is_ok()
        };
        let long = Duration::from_secs(3600);
        assert!(returns(&storage(None), long).await, "no SSD");
        let s = storage(Some(d.path().join("volume1/.picket")));
        assert!(returns(&s, Duration::from_millis(1)).await, "the limit passes");
        assert_eq!(s.ssd_state(), SsdState::Unknown);
        s.apply(SsdState::Failing(SsdFailure::Unmounted));
        assert!(returns(&s, long).await, "failing");
        s.apply(SsdState::Passing);
        assert!(returns(&s, long).await, "passing");
    }

    #[test]
    fn evicting_condition_tracks_locations() {
        let d = tempfile::tempdir().unwrap();
        let (p, _rx) = LogProducer::new("b".into(), Arc::default());
        let conds = Conditions::new(p);
        let s = Storage::new(
            DataLayout::new(d.path()),
            None,
            MountTables::default(),
            Arc::clone(&conds),
            Clock::fixed(true),
        );
        s.evicting(Loc::DataDir, true);
        assert_eq!(conds.snapshot()[0].detail, Some("data_dir".into()));
        s.evicting(Loc::Ssd, true);
        assert_eq!(conds.snapshot()[0].detail, Some("data_dir,ssd_dir".into()));
        s.evicting(Loc::DataDir, false);
        assert_eq!(conds.snapshot()[0].detail, Some("ssd_dir".into()));
        s.evicting(Loc::Ssd, false);
        assert!(conds.snapshot().is_empty());
    }

    #[test]
    fn disk_counting() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a"), vec![1u8; 10_000]).unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        std::fs::write(d.path().join("sub/b"), vec![1u8; 10_000]).unwrap();
        assert!(count_bytes(&[d.path().to_path_buf()]) >= 20_000);
        let u = DiskUsage::default();
        u.add(Place::DataDir, 100);
        u.add(Place::DataDir, -300);
        assert_eq!(u.get(Loc::DataDir), 0);
        // The SSD's total is its parts'.
        u.add(Place::Ssd(SsdPart::Spool), 300);
        u.add(Place::Ssd(SsdPart::Logs), 40);
        u.add(Place::Ssd(SsdPart::Logs), -10);
        assert_eq!(u.get(Loc::Ssd), 330);
        assert_eq!(
            u.ssd_parts(),
            SsdParts {
                spool: 300,
                logs: 30,
                ..SsdParts::default()
            }
        );
    }
}
