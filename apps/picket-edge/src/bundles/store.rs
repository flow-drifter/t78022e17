//! Where bundle and verdict-set files live, and how they are fetched (edge.md §2, §13;
//! edge-unifi.md §1 "Bundles"; bundles.md §7; api.md §2 objects).
//!
//! - **Hot files** (heads, hot shard bases, IP shard bases, segments, hot and IP deltas):
//!   `<bundles>/<bundle>/heads/<head>.json` and `<bundles>/<bundle>/blobs/<blake3>`.
//! - **Cold files** (cold shard manifests, cold filters, page files, cold deltas):
//!   `<bundles>/<bundle>/cold/<blake3>`.
//!
//!   `<bundles>` is on the SSD, or on internal storage while that is down for long
//!   ([`crate::storage::Storage::bundles_root`]). While neither is decided hot files stay in memory
//!   only, and cold parts aren't loaded.
//! - **Verdict sets:** `<ssd_dir>/verdicts/<provider>/heads/<head>.json` and `…/blobs/<blake3>`.
//!
//! Every file is named by its BLAKE3 and verified before use, so a file can come from the SSD,
//! the eMMC copy or core. A local file whose bytes were read and aren't the ones it is named for is
//! deleted and fetched again; one that can't be read is left alone and the next copy is tried.
//! Writes are tmp → fsync → rename; the edge never keeps a file open on the SSD between uses. A
//! write that fails on the SSD asks for an SSD re-check (the bytes stay usable in memory for the
//! activation at hand); a move to the SSD ([`place`]) reports it instead.
//!
//! **RAM:** every object is capped before it is read ([`Caps`]: no
//! file the edge loads can be larger than its bundle budget, nor a delta larger than its
//! overlays could hold); a blob downloaded where files are kept is streamed to disk (verified as
//! it arrives) and read back once, so it is never held twice (`patterns.bin` is read back an entry
//! at a time, so it is never held whole); only in the memory-only window is a download buffered
//! in RAM.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use picket_api::edge_api::keys;
use picket_api::reason::Reason;

use crate::core_client::{ClientError, ObjectReply};
use crate::edge::Edge;
use crate::fsutil::{self, WriteOpts};
use crate::ssd_jobs::{self, Turn};
use crate::storage::{Place, SsdPart, Storage};

/// Largest head (`head.json`, verdict-set head) accepted (picket-bundle's own limit).
pub const MAX_HEAD: u64 = picket_bundle::head::MAX_HEAD_BYTES as u64;
/// Largest shard manifest.
pub const MAX_MANIFEST: u64 = 1 << 20;
/// Largest file read into memory (segments, `ips.bin`, shard files, deltas), whatever the budgets.
pub const MAX_BLOB: u64 = 1 << 30;
/// Largest page file (cold shard base, verdict-set base): never read into memory.
pub const MAX_PAGE_FILE: u64 = 16 << 30;
/// How much of a copy is written before it is synced.
const SYNC_EVERY: u64 = 64 << 20;
/// Between a download and the thread that writes it.
const DOWNLOAD_BUFFER: usize = 256 << 10;

/// The largest object of each kind the edge reads into memory, from its budgets (edge.md §17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// A file loaded into RAM (shard files, `ips.bin`, segments, cold filters): no single file
    /// can be larger than the whole bundle budget.
    pub file: u64,
    /// A delta, compressed and decompressed (as its head lists them), and a verdict delta's
    /// decoded ops (a bundle's are held to the step's allowance): its ops all land in an
    /// overlay, so a delta past a multiple of the overlay budget can't fit (8×: encoded ops are
    /// smaller than overlay entries; a policy bound), and never past `file`.
    pub delta: u64,
}

impl Caps {
    pub fn of(m: &picket_api::edge_config::MemoryConfig) -> Caps {
        let file = u64::from(m.bundle_budget_mib)
            .saturating_mul(1 << 20)
            .clamp(1 << 20, MAX_BLOB);
        let delta = u64::from(m.overlay_budget_mib)
            .saturating_mul(8 << 20)
            .clamp(1 << 20, file);
        Caps { file, delta }
    }
}

/// Why a step of an activation failed (`activation_failed`'s `stage` and `reason`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepError {
    pub stage: &'static str,
    pub reason: Reason,
    /// The object can't run as it stands (it doesn't fit the budget, or core sent something
    /// invalid, or lost a file): not attempted again until core sends another object or, for a
    /// lost file, has it again.
    pub permanent: bool,
    /// The key of the file core lost, when that is why ([`Self::lost`]).
    pub lost: Option<String>,
}

impl StepError {
    pub fn retry(stage: &'static str, reason: impl Into<Reason>) -> Self {
        Self {
            stage,
            reason: crate::diag::cap_reason(&reason.into()),
            permanent: false,
            lost: None,
        }
    }
    pub fn permanent(stage: &'static str, reason: impl Into<Reason>) -> Self {
        Self {
            stage,
            reason: crate::diag::cap_reason(&reason.into()),
            permanent: true,
            lost: None,
        }
    }
    /// Core names the file `key` but answers 404 for it.
    pub fn lost(stage: &'static str, key: &str) -> Self {
        Self {
            lost: Some(key.to_owned()),
            ..Self::permanent(stage, file(key).text(": core doesn't have it (404)"))
        }
    }
}

/// The local copies of one file that couldn't be read. They may be good (no free file descriptors,
/// a drive that went away for a moment), so they are left in place and the next copy is tried.
#[derive(Default)]
pub(super) struct Unreadable {
    why: Vec<String>,
    /// Reading one again may work: not for a file refused for what it is (over the size limit,
    /// not a regular file).
    retry: bool,
}

impl Unreadable {
    pub(super) fn note(&mut self, e: &io::Error) {
        if e.kind() == io::ErrorKind::NotFound {
            return;
        }
        self.retry |= !matches!(e.kind(), io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput);
        tracing::warn!(
            "a local copy can't be read and is left as it is: {}",
            crate::diag::cap(e)
        );
        let cause = crate::diag::cap(fsutil::cause(e));
        if !self.why.contains(&cause) {
            self.why.push(cause);
        }
    }

    /// `e`, which came of trying core instead, with why the local copies didn't do. Retried even
    /// when core has lost the file, if a local copy may be readable by then.
    pub(super) fn explain(&self, mut e: StepError) -> StepError {
        // A copy tried twice is named once.
        let new: Vec<&str> = self
            .why
            .iter()
            .map(String::as_str)
            .filter(|w| !e.reason.contains(w))
            .collect();
        if !new.is_empty() {
            let new = format!("; can't read the local copy: {}", new.join("; "));
            e.reason = crate::diag::cap_reason(&e.reason.text(new));
        }
        if self.retry {
            e.permanent = false;
            e.lost = None;
        }
        e
    }
}

impl StepError {
    /// What [`Display`](std::fmt::Display) writes, with its resources.
    pub fn said(&self) -> Reason {
        Reason::from(format!("{}: ", self.stage)).then(&self.reason)
    }
}

/// The file `key` as a reason names it: by its list or provider, not by its path.
fn file(key: &str) -> Reason {
    let short = |id: &str| picket_api::ids::short_id(id.trim_end_matches(".json")).to_owned();
    match key.split('/').collect::<Vec<_>>()[..] {
        ["bundles", b, "heads", id] => Reason::from(format!("version {} of bundle ", short(id))).bundle(b),
        ["verdict-sets", p, "heads", id] => {
            Reason::from(format!("verdicts {} of lookup provider ", short(id))).lookup_provider(p)
        }
        ["blobs", id] => Reason::from(format!("file {}", short(id))),
        _ => key.into(),
    }
}

impl std::fmt::Display for StepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.stage, self.reason)
    }
}

/// Which tree a file belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tree {
    /// A bundle's hot files.
    Hot,
    /// A bundle's cold files.
    Cold,
    /// A verdict set's files.
    Verdicts,
}

/// Every directory hot files may be read from: the eMMC copy, then the SSD while
/// it can be read. A file is verified whatever its source.
pub fn hot_read_roots(edge: &Edge) -> Vec<PathBuf> {
    read_roots(&edge.storage)
}

pub(super) fn read_roots(storage: &Storage) -> Vec<PathBuf> {
    let mut v = vec![storage.data.bundles_dir()];
    if let Some(s) = &storage.ssd
        && storage.ssd_readable()
    {
        v.push(s.bundles_dir());
    }
    v
}

/// The verdict-set tree, if verdict sets can be loaded now.
pub fn verdicts_root(edge: &Edge) -> Option<PathBuf> {
    edge.storage.verdict_root().map(|r| r.join("verdicts"))
}

const COLD_DIR: &str = "cold";

/// A file's path in `root` for `scope` (a bundle or provider id).
pub fn blob_path(root: &Path, tree: Tree, scope: &str, id: &str) -> PathBuf {
    match tree {
        Tree::Hot | Tree::Verdicts => root.join(scope).join("blobs").join(id),
        Tree::Cold => root.join(scope).join(COLD_DIR).join(id),
    }
}

/// A head's path in `root`.
pub fn head_path(root: &Path, scope: &str, id: &str) -> PathBuf {
    root.join(scope).join("heads").join(format!("{id}.json"))
}

/// Where a path's bytes count, for disk-use accounting: the bundle store writes bundle and
/// verdict-set files.
fn place_of(edge: &Edge, p: &Path) -> Place {
    match &edge.storage.ssd {
        Some(s) if p.starts_with(s.verdicts_dir()) => Place::Ssd(SsdPart::Verdicts),
        Some(s) if p.starts_with(&s.root) => Place::Ssd(SsdPart::Bundles),
        _ => Place::DataDir,
    }
}

// A cancelled caller can leave a blocking unlink or rename running. Keep the page install
// lock through that operation and its disk accounting ([`Storage::on_disk`]'s `held`).
pub(super) type Install = Arc<tokio::sync::OwnedMutexGuard<()>>;

fn charge(edge: &Edge, path: &Path) -> impl FnOnce(i64) + Send + 'static {
    let storage = Arc::clone(&edge.storage);
    let place = place_of(edge, path);
    move |delta| storage.disk.add(place, delta)
}

/// Remove a corrupt file outside trials and release its disk charge on success.
pub(super) async fn remove(edge: &Edge, path: &Path, install: Option<Install>) {
    let bundles = Arc::clone(&edge.bundles);
    let charge = charge(edge, path);
    let file = path.to_owned();
    let remove = move |_: &Turn| {
        if !bundles.in_trial()
            && let Ok(m) = std::fs::symlink_metadata(&file) // NOSONAR: in a blocking thread
            && std::fs::remove_file(/* NOSONAR: in a blocking thread */ file).is_ok()
        {
            charge(fsutil::byte_delta(0, fsutil::allocated_bytes(&m)));
        }
    };
    if let Err(e) = edge.storage.on_disk(&[path], install, remove).await {
        tracing::warn!("removing a bundle file: {}", crate::diag::cap(e));
    }
}

/// The stage of a file internal storage doesn't take ([`Storage::admit`]): the attempt ends, and what
/// runs goes on. Only an edge that runs nothing yet goes on from memory.
pub const REFUSED: &str = "no_place";

fn admit(edge: &Edge, path: &Path, bytes: u64) -> Result<(), StepError> {
    let r = edge.storage.admit(path, bytes);
    r.map_err(|why| StepError::retry(REFUSED, why))
}

/// Whether what `e` kept from being written is held in memory instead.
fn goes_to_memory(edge: &Edge, e: &StepError) -> bool {
    let refused = e.stage == REFUSED && edge.active().config.is_none();
    if refused {
        edge.bundles.hot_write_failed();
    } else if e.stage == "store" {
        edge.storage.recheck();
    }
    refused || e.stage == "store"
}

async fn create_dir(edge: &Edge, dir: &Path) -> io::Result<()> {
    let d = dir.to_owned();
    let make = move |_: &Turn| fsutil::create_dir_all_mode(&d, 0o750);
    edge.storage.on_disk(&[dir], (), make).await?
}

/// Whether to leave the file at `path` alone and take a new copy from core, which is there.
pub(super) fn core_first(edge: &Edge, path: &Path) -> bool {
    edge.session.load().state == crate::edge::CoreState::Connected && edge.storage.keeps_failing(path)
}

/// Whether there is something at `path` that can be looked at.
pub(super) async fn exists(edge: &Edge, path: &Path) -> bool {
    let p = path.to_owned();
    let look = move |_: &Turn| std::fs::metadata(p).is_ok(); // NOSONAR: in a blocking thread
    edge.storage.on_disk(&[path], (), look).await.unwrap_or(false)
}

/// Writes `bytes` at `path`. Only a move between storage locations requires that to succeed.
async fn write_file(edge: &Edge, path: &Path, bytes: Arc<Vec<u8>>) -> io::Result<()> {
    let charge = charge(edge, path);
    let file = path.to_owned();
    let write = move |turn: &Turn| {
        turn.holds(bytes.len());
        fsutil::accounted_write(
            &file,
            || {
                if let Some(dir) = file.parent() {
                    fsutil::create_dir_all_mode(dir, 0o750)?;
                }
                fsutil::atomic_write(&file, &bytes, WriteOpts::mode(0o640))
            },
            charge,
        )
    };
    edge.storage.on_disk(&[path], (), write).await?
}

/// The error `e` at `path`, where the file `key` belongs: the path goes to the edge's log only.
fn at_path(stage: &'static str, key: &str, path: &Path, e: &io::Error) -> StepError {
    tracing::warn!("{}: {}", path.display(), crate::diag::cap(e));
    StepError::retry(stage, file(key).text(format!(": {}", fsutil::cause(e))))
}

fn client_error(stage: &'static str, key: &str, e: ClientError) -> StepError {
    match e {
        // Core sent something that fails verification or a limit: core is untrusted (README §2).
        ClientError::Invalid(m) => StepError::retry("verify", file(key).text(format!(": {m}"))),
        ClientError::Refused(why) => StepError::retry(REFUSED, why),
        // A blob a head names that core no longer has is lost, not late: an attempt would end the
        // same way until core names another head or has the file again.
        ClientError::NotFound if key.starts_with("blobs/") => StepError::lost(stage, key),
        other => StepError::retry(stage, file(key).text(format!(": {other}"))),
    }
}

/// Where a fetched blob is: on disk, verified when it is read ([`read_verified`]), or in memory on
/// an edge with nowhere to keep it.
#[derive(Debug)]
pub enum Local {
    Path(PathBuf),
    Bytes(Vec<u8>),
}

impl Local {
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::Path(p) => Some(p),
            Self::Bytes(_) => None,
        }
    }
}

/// Makes blob `id` local without reading it into memory where it can be kept on disk (#153 §5.3,
/// streamed reads): a copy in `read_roots` (hashed as it streams), else streamed from core to
/// `write_root` and verified as it arrives; only an edge with no `write_root` holds it in memory.
/// [`read_verified`] checks it again when it is read.
#[expect(
    clippy::too_many_arguments,
    reason = "one fetch: where it reads and writes, what, and its size limit"
)]
pub async fn fetch_local(
    edge: &Edge,
    read_roots: &[PathBuf],
    write_root: Option<&Path>,
    tree: Tree,
    scope: &str,
    id: &str,
    key: &str,
    max: u64,
) -> Result<Local, StepError> {
    let mut unreadable = Unreadable::default();
    for root in read_roots {
        let p = blob_path(root, tree, scope, id);
        match verifies(edge, &p, id, max).await {
            Ok(true) => {
                // The follower copies it to where the files are kept now.
                if tree == Tree::Hot && write_root.is_some_and(|w| w != root) {
                    edge.bundles.hot_write_failed();
                }
                return Ok(Local::Path(p));
            }
            Ok(false) => {
                tracing::warn!("{} fails its BLAKE3 check; fetching it again", p.display());
                remove(edge, &p, None).await;
            }
            Err(e) => unreadable.note(&e),
        }
    }
    if let Some(w) = write_root
        && let Some(core) = edge.core.load_full()
    {
        let p = blob_path(w, tree, scope, id);
        match download_to(edge, &core, &p, id, key, max, None).await {
            Ok(()) => return Ok(Local::Path(p)),
            Err(e) if goes_to_memory(edge, &e) => {}
            Err(e) => return Err(unreadable.explain(e)),
        }
    }
    // Looks at the local copies again, so its error says why they didn't do.
    fetch_bytes(edge, read_roots, write_root, tree, scope, id, key, max)
        .await
        .map(Local::Bytes)
}

/// The bytes of a [`Local`] blob, at most `max`, checked against its id (blocking).
pub fn read_verified(local: Local, id: &str, max: u64) -> Result<Vec<u8>, String> {
    match local {
        Local::Bytes(b) => Ok(b),
        Local::Path(p) => {
            let b = fsutil::read_nofollow_bounded(&p, max).map_err(|e| {
                tracing::warn!("reading {}: {e}", p.display());
                format!("its file: {}", fsutil::cause(&e))
            })?;
            if picket_api::ids::object_id(&b) != id {
                tracing::warn!("{} fails its BLAKE3 check", p.display());
                return Err("its file fails its BLAKE3 check".into());
            }
            Ok(b)
        }
    }
}

/// The bytes of an object `id` (its BLAKE3) of `tree`/`scope`: from a local copy that verifies,
/// else from core (`key` in the objects bucket), written where that tree is kept now. `None` for
/// `write_root` keeps a downloaded file in memory only.
#[expect(
    clippy::too_many_arguments,
    reason = "one fetch: where it reads and writes, what, and its size limit"
)]
pub async fn fetch_bytes(
    edge: &Edge,
    read_roots: &[PathBuf],
    write_root: Option<&Path>,
    tree: Tree,
    scope: &str,
    id: &str,
    key: &str,
    max: u64,
) -> Result<Vec<u8>, StepError> {
    let is_head = key.ends_with(".json") && key.contains("/heads/");
    let path_for = |root: &Path| {
        if is_head {
            head_path(root, scope, id)
        } else {
            blob_path(root, tree, scope, id)
        }
    };
    let mut unreadable = Unreadable::default();
    for root in read_roots {
        let p = path_for(root);
        if let Some(b) = read_local(edge, &p, id, max, &mut unreadable).await {
            // Copy a verified file to the current write root if it is missing there.
            if let Some(w) = write_root
                && w != root.as_path()
            {
                let dst = path_for(w);
                if !exists(edge, &dst).await {
                    return cache_file(edge, tree, &dst, b).await;
                }
            }
            return Ok(b);
        }
    }
    fetch_from_core(edge, write_root.map(path_for), tree, id, key, max, is_head)
        .await
        .map_err(|e| unreadable.explain(e))
}

/// The bytes of object `id` from core, kept at `dest` when there is one.
async fn fetch_from_core(
    edge: &Edge,
    dest: Option<PathBuf>,
    tree: Tree,
    id: &str,
    key: &str,
    max: u64,
    is_head: bool,
) -> Result<Vec<u8>, StepError> {
    let Some(core) = edge.core.load_full() else {
        return Err(StepError::retry(
            "fetch",
            file(key).text(": no usable local copy, and no core to fetch it from"),
        ));
    };
    // Where files are kept: streamed to disk as it arrives (verified), then read back once.
    if let Some(p) = &dest
        && !is_head
    {
        match download_to(edge, &core, p, id, key, max, None).await {
            Ok(()) => match read_file(edge, p, max).await {
                Ok(b) => return Ok(b),
                _ => {
                    tracing::warn!("reading back {}", p.display());
                    edge.storage.recheck();
                }
            },
            // The SSD may have just gone away: fetch into memory for this activation
            // (edge-unifi.md §1: retried where it would go after a failed check).
            Err(e) if goes_to_memory(edge, &e) => {}
            Err(e) => return Err(e),
        }
    }
    let bytes = Vec::from(fetch_verified(&core, id, key, max).await?);
    if let Some(p) = &dest {
        return cache_file(edge, tree, p, bytes).await;
    }
    if tree == Tree::Hot {
        edge.bundles.hot_write_failed();
    }
    Ok(bytes)
}

/// Object `id` from core, into memory: its bytes match the id.
async fn fetch_verified(
    core: &crate::core_client::CoreClient,
    id: &str,
    key: &str,
    max: u64,
) -> Result<bytes::Bytes, StepError> {
    let bytes = match core.get_object(key, None, max).await {
        Ok(ObjectReply::Body { bytes, .. }) => bytes,
        Ok(ObjectReply::NotModified) => {
            return Err(StepError::retry("fetch", file(key).text(": unexpected 304")));
        }
        Err(e) => return Err(client_error("fetch", key, e)),
    };
    if picket_api::ids::object_id(&bytes) != id {
        return Err(StepError::retry("verify", file(key).text(": blake3 mismatch")));
    }
    Ok(bytes)
}

/// Writes a file read into memory where its tree is kept. The bytes stay usable when that fails;
/// a hot file, which a restart needs, is then written again by the follower.
async fn cache_file(edge: &Edge, tree: Tree, path: &Path, bytes: Vec<u8>) -> Result<Vec<u8>, StepError> {
    match admit(edge, path, u64::try_from(bytes.len()).unwrap_or(u64::MAX)) {
        Err(e) if goes_to_memory(edge, &e) => return Ok(bytes),
        r => r?,
    }
    let bytes = Arc::new(bytes);
    if let Err(e) = write_file(edge, path, Arc::clone(&bytes)).await {
        tracing::warn!("writing {}: {}", path.display(), crate::diag::cap(e));
        edge.storage.recheck();
        if tree == Tree::Hot {
            edge.bundles.hot_write_failed();
        }
    }
    // Work that was given up still holds them.
    Ok(Arc::unwrap_or_clone(bytes))
}

/// Downloads object `id` from core straight to `path` (streamed, BLAKE3-checked as it arrives,
/// tmp → fsync → rename), keeping the disk-use count. A local write failure is stage `store`.
async fn download_to(
    edge: &Edge,
    core: &crate::core_client::CoreClient,
    path: &Path,
    id: &str,
    key: &str,
    max: u64,
    install: Option<Install>,
) -> Result<(), StepError> {
    let dir = path
        .parent()
        .ok_or_else(|| StepError::retry("store", "a file with no directory"))?;
    if let Err(e) = create_dir(edge, dir).await {
        return Err(at_path("store", key, dir, &e));
    }
    match download(edge, core, path, id, key, max, install).await {
        Err(ClientError::Io(m)) => Err(StepError::retry("store", file(key).text(format!(": {m}")))),
        r => r.map_err(|e| client_error("fetch", key, e)),
    }
}

/// Streams object `id` from core to `path`. One thread does all of it on disk, so that nothing of it
/// goes on unseen, however the download ends.
async fn download(
    edge: &Edge,
    core: &crate::core_client::CoreClient,
    path: &Path,
    id: &str,
    key: &str,
    max: u64,
    install: Option<Install>,
) -> Result<(), ClientError> {
    let object = core.object(key, id, max).await?;
    admit_size(edge, path, object.size)?;
    let (mut to_disk, from_core) = tokio::io::duplex(DOWNLOAD_BUFFER);
    let (whole, verified) = tokio::sync::oneshot::channel();
    let (dest, charge) = (path.to_owned(), charge(edge, path));
    let store = move |turn: &Turn| {
        let from = tokio_util::io::SyncIoBridge::new(from_core);
        let tmp = write_beside(&dest, from, turn)?;
        // Nobody says so after an error, or once the caller has gone.
        if verified.blocking_recv().is_err() || turn.given_up() {
            discard(&tmp);
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the download didn't end",
            ));
        }
        install_file(&tmp, &dest, charge)
    };
    let paths = [path];
    let mut stored = Box::pin(edge.storage.on_disk(&paths, install, store));
    // On the heap: an activation's future is deep on the stack already.
    let mut streamed = Box::pin(async move {
        object.stream(&mut to_disk).await?;
        // Before the end of the bytes.
        whole
            .send(())
            .map_err(|()| ClientError::Io("the file's writer is gone".into()))
    });
    let ended = tokio::select! {
        biased;
        r = &mut stored => Err(r),
        r = &mut streamed => Ok(r),
    };
    drop(streamed);
    let on_disk = match ended {
        // An I/O error here is the writer's, which knows more.
        Ok(Ok(()) | Err(ClientError::Io(_))) => stored.await,
        Ok(Err(e)) => return Err(e),
        Err(r) => r,
    };
    on_disk.flatten().map_err(|e| {
        tracing::warn!("storing a file: {}", crate::diag::cap(&e));
        ClientError::Io(crate::diag::cap(fsutil::cause(&e)))
    })
}

fn admit_size(edge: &Edge, path: &Path, bytes: u64) -> Result<(), ClientError> {
    edge.storage.admit(path, bytes).map_err(ClientError::Refused)
}

/// Renames the synced file `tmp` to `dest`, beside it, then syncs the directory.
fn install_file(tmp: &Path, dest: &Path, charge: impl FnOnce(i64)) -> io::Result<()> {
    let rename = || {
        std::fs::rename(tmp, dest)?;
        dest.parent().map_or(Ok(()), fsutil::fsync_dir)
    };
    let r = fsutil::accounted_write(dest, rename, charge);
    if r.is_err() {
        discard(tmp);
    }
    r
}

fn discard(tmp: &Path) {
    #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
    let _ = std::fs::remove_file(tmp);
}

/// Puts object `id` at `dest` for a move between locations (edge-unifi.md §1): kept when the file
/// there verifies, else copied from a local copy in `read_roots` that verifies, else downloaded
/// from core. Unlike [`fetch_bytes`], a failed write is an error: the move stops there.
pub async fn place(
    edge: &Edge,
    read_roots: &[PathBuf],
    dest: &Path,
    id: &str,
    key: &str,
    max: u64,
    is_head: bool,
) -> Result<(), StepError> {
    let rel = |root: &Path| -> Option<PathBuf> {
        // The same file in another root: the destination's path below its own root.
        let name = dest.file_name()?;
        let parent = dest.parent()?;
        let sub = parent.file_name()?; // blobs | heads | cold
        let scope = parent.parent()?.file_name()?;
        Some(root.join(scope).join(sub).join(name))
    };
    let sources: Vec<PathBuf> = read_roots
        .iter()
        .filter_map(|root| rel(root))
        .filter(|p| p != dest)
        .collect();
    copy_or_download(edge, &sources, dest, id, key, max, is_head).await
}

/// Keeps hot object `id` at `dest` for a part being loaded: as [`place`], copying from the first
/// of `sources` that verifies. The part loads either way, so a failed write is left to the
/// follower to make good.
pub async fn place_from(
    edge: &Edge,
    sources: &[PathBuf],
    dest: &Path,
    id: &str,
    key: &str,
    max: u64,
    is_head: bool,
) -> Result<(), StepError> {
    let placed = copy_or_download(edge, sources, dest, id, key, max, is_head).await;
    if placed.as_ref().is_err_and(|e| e.stage == "store") {
        edge.bundles.hot_write_failed();
    }
    placed
}

/// Leaves a file at `dest` that verifies, else copies the first of `sources` that does, else
/// downloads it from core.
pub(super) async fn copy_or_download(
    edge: &Edge,
    sources: &[PathBuf],
    dest: &Path,
    id: &str,
    key: &str,
    max: u64,
    is_head: bool,
) -> Result<(), StepError> {
    // The follower can find the same missing page file as a read-triggered repair.
    // Lock before verifying so the second installer sees the first one's replacement.
    let install = if dest.parent().is_some_and(|dir| dir.ends_with(COLD_DIR)) {
        Some(Arc::new(edge.bundles.pages.lock_install(dest).await))
    } else {
        None
    };
    // Hashes and copies stream (64 KiB at a time): a move never holds a file in RAM.
    let mut unreadable = Unreadable::default();
    match verifies(edge, dest, id, max).await {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(e) => unreadable.note(&e),
    }
    for src in sources {
        match verifies(edge, src, id, max).await {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                unreadable.note(&e);
                continue;
            }
        }
        let from = src.clone();
        let len = move |_: &Turn| std::fs::metadata(from).map(|m| m.len()); // NOSONAR: in a blocking thread
        let len = edge.storage.read_in_use(&[src], len).await.flatten();
        admit(edge, dest, len.unwrap_or(max))?;
        let (from, to, charge) = (src.clone(), dest.to_owned(), charge(edge, dest));
        let copy = move |turn: &Turn| {
            let tmp = copy_file(&from, &to, turn)?;
            install_file(&tmp, &to, charge)
        };
        let copied = edge.storage.copy_file(src, dest, install.clone(), copy).await;
        match copied.flatten() {
            Ok(()) => match verifies(edge, dest, id, max).await {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    remove(edge, dest, install).await;
                    let why = file(key).text(": the copy doesn't verify");
                    return Err(StepError::retry("store", why));
                }
                Err(e) => return Err(at_path("store", key, dest, &e)),
            },
            Err(e) => {
                return Err(at_path("store", key, dest, &e));
            }
        }
    }
    download_copy(edge, dest, id, key, max, is_head, install)
        .await
        .map_err(|e| unreadable.explain(e))
}

/// Downloads object `id` from core to `dest`.
async fn download_copy(
    edge: &Edge,
    dest: &Path,
    id: &str,
    key: &str,
    max: u64,
    is_head: bool,
    install: Option<Install>,
) -> Result<(), StepError> {
    let Some(core) = edge.core.load_full() else {
        return Err(StepError::retry(
            "fetch",
            file(key).text(": no usable local copy, and no core to fetch it from"),
        ));
    };
    if is_head {
        let bytes = fetch_verified(&core, id, key, max).await?;
        admit(edge, dest, u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        return write_file(edge, dest, Arc::new(Vec::from(bytes)))
            .await
            .map_err(|e| at_path("store", key, dest, &e));
    }
    download_to(edge, &core, dest, id, key, max, install).await
}

/// Copies `src` to a synced temporary file beside `dest`, and returns that.
fn copy_file(src: &Path, dest: &Path, turn: &Turn) -> io::Result<PathBuf> {
    if let Some(dir) = dest.parent() {
        fsutil::create_dir_all_mode(dir, 0o750)?;
    }
    write_beside(dest, std::fs::File::open(src)?, turn)
}

/// Writes all of `from` to a synced temporary file beside `dest` (0640), streaming, and returns that.
/// Makes no directory: a drive that went away since leaves its mount point on the internal flash.
fn write_beside(dest: &Path, from: impl Read, turn: &Turn) -> io::Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = dest
        .parent()
        .ok_or_else(|| io::Error::other("a file with no directory"))?;
    let name = dest
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(|| io::Error::other("a file with no name"))?;
    let tmp = dir.join(fsutil::tmp_name(name));
    let mut from = ssd_jobs::reading(from);
    let r = (|| {
        let mut to = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .custom_flags(fsutil::o_nofollow())
            .open(&tmp)?;
        // Synced in steps, each of which a slow drive ends well within the time without progress.
        while !turn.given_up() && io::copy(&mut from.by_ref().take(SYNC_EVERY), &mut to)? > 0 {
            to.flush()?;
            to.sync_all()?;
            ssd_jobs::got_on();
        }
        Ok(())
    })();
    if r.is_err() || turn.given_up() {
        discard(&tmp);
    }
    r.map(|()| tmp)
}

/// The file at `path`, read whole.
pub(super) async fn read_file(edge: &Edge, path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let p = path.to_owned();
    let read = move |_: &Turn| fsutil::read_nofollow_bounded(&p, max);
    edge.storage.read_in_use(&[path], read).await?
}

async fn read_local(
    edge: &Edge,
    path: &Path,
    id: &str,
    max: u64,
    unreadable: &mut Unreadable,
) -> Option<Vec<u8>> {
    if core_first(edge, path) {
        unreadable.note(&ssd_jobs::stopped_answering());
        return None;
    }
    let (p, id) = (path.to_path_buf(), id.to_owned());
    let read = move |_: &Turn| {
        let b = fsutil::read_nofollow_bounded(&p, max)?;
        Ok((picket_api::ids::object_id(&b) == id).then_some(b))
    };
    match edge.storage.read_in_use(&[path], read).await.flatten() {
        Ok(Some(b)) => Some(b),
        Ok(None) => {
            tracing::warn!("{} fails its BLAKE3 check; fetching it again", path.display());
            remove(edge, path, None).await;
            None
        }
        Err(e) => {
            unreadable.note(&e);
            None
        }
    }
}

/// Whether the file at `path` is object `id`, hashed as it streams (never read whole). An error
/// says nothing about its bytes: it isn't there, can't be read, is over `max`, or comes from core first.
async fn verifies(edge: &Edge, path: &Path, id: &str, max: u64) -> io::Result<bool> {
    if core_first(edge, path) {
        return Err(ssd_jobs::stopped_answering());
    }
    let (p, id) = (path.to_owned(), id.to_owned());
    let hash = move |_: &Turn| {
        let (f, _) = fsutil::open_nofollow_bounded(&p, max)?;
        Ok(hash_file(ssd_jobs::reading(f)).map_err(|e| fsutil::annotate(e, &p))? == id)
    };
    edge.storage.read_in_use(&[path], hash).await?
}

/// Makes sure the page file `id` is at `path` and verified (streaming BLAKE3, never read into
/// memory): a local copy is hashed, else it is downloaded from core straight to disk.
/// `verified` remembers files already hashed by this process.
pub async fn ensure_page_file(
    edge: &Edge,
    path: &Path,
    id: &str,
    key: &str,
    size: Option<u64>,
    already_verified: bool,
) -> Result<(), StepError> {
    let install = Arc::new(edge.bundles.pages.lock_install(path).await);
    if already_verified && exists(edge, path).await {
        return Ok(());
    }
    let local = if core_first(edge, path) {
        PageFileState::Unreadable(ssd_jobs::stopped_answering())
    } else {
        page_file_state(edge, path, id, None).await
    };
    let mut unreadable = Unreadable::default();
    match local {
        PageFileState::Intact => return Ok(()),
        PageFileState::Corrupt | PageFileState::Short => remove(edge, path, Some(Arc::clone(&install))).await,
        PageFileState::Missing => {}
        PageFileState::Unreadable(e) => unreadable.note(&e),
    }
    fetch_page_file(edge, path, id, key, size, install)
        .await
        .map_err(|e| unreadable.explain(e))
}

/// Downloads the page file `id` to `path`, making its directory.
async fn fetch_page_file(
    edge: &Edge,
    path: &Path,
    id: &str,
    key: &str,
    size: Option<u64>,
    install: Install,
) -> Result<(), StepError> {
    let Some(core) = edge.core.load_full() else {
        return Err(StepError::retry(
            "fetch",
            file(key).text(": no usable local copy, and no core to fetch it from"),
        ));
    };
    let dir = path
        .parent()
        .ok_or_else(|| StepError::retry("fetch", "page file has no directory"))?;
    if let Err(e) = create_dir(edge, dir).await {
        edge.storage.recheck();
        return Err(at_path("fetch", key, dir, &e));
    }
    let max = size.unwrap_or(MAX_PAGE_FILE).min(MAX_PAGE_FILE);
    download_page_file(edge, &core, dir, id, key, max, install).await
}

pub(super) async fn refetch_page_file_locked(
    edge: &Edge,
    path: &Path,
    id: &str,
    size: Option<u64>,
    install: Install,
) -> Result<(), StepError> {
    let key = blob_key(id);
    let Some(core) = edge.core.load_full() else {
        return Err(StepError::retry(
            "fetch",
            file(&key).text(": no core to fetch it from"),
        ));
    };
    let dir = path
        .parent()
        .ok_or_else(|| StepError::retry("fetch", file(&key).text(": no parent directory")))?;
    let max = size.unwrap_or(MAX_PAGE_FILE).min(MAX_PAGE_FILE);
    download_page_file(edge, &core, dir, id, &key, max, install).await
}

async fn download_page_file(
    edge: &Edge,
    core: &crate::core_client::CoreClient,
    dir: &Path,
    id: &str,
    key: &str,
    max: u64,
    install: Install,
) -> Result<(), StepError> {
    match download(edge, core, &dir.join(id), id, key, max, Some(install)).await {
        Err(ClientError::Io(m)) => {
            edge.storage.recheck();
            Err(StepError::retry("fetch", file(key).text(format!(": {m}"))))
        }
        r => r.map_err(|e| client_error("fetch", key, e)),
    }
}

pub(super) enum PageFileState {
    Intact,
    Missing,
    Short,
    Corrupt,
    Unreadable(io::Error),
}

impl PageFileState {
    /// The file couldn't be looked for, as its drive was away or didn't answer.
    pub(super) fn away(&self) -> bool {
        use io::ErrorKind::{ResourceBusy, TimedOut};
        matches!(self, Self::Missing)
            || matches!(self, Self::Unreadable(e) if matches!(e.kind(), ResourceBusy | TimedOut))
    }
}

/// The state of page file `id` at `path`, which its manifest or an earlier look says has `size` bytes.
pub(super) async fn page_file_state(edge: &Edge, path: &Path, id: &str, size: Option<u64>) -> PageFileState {
    let (p, id) = (path.to_owned(), id.to_owned());
    let look = move |_: &Turn| state_of(&p, &id, size);
    let r = edge.storage.on_disk(&[path], (), look).await;
    r.unwrap_or_else(PageFileState::Unreadable)
}

fn state_of(path: &Path, id: &str, size: Option<u64>) -> PageFileState {
    match std::fs::metadata(path) {
        Ok(m) if size.is_some_and(|n| m.len() < n) => return PageFileState::Short,
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return PageFileState::Missing,
        Err(e) => return PageFileState::Unreadable(fsutil::annotate(e, path)),
    }
    match std::fs::File::open(path).and_then(|f| hash_file(ssd_jobs::reading(f))) {
        Ok(hash) if hash == id => PageFileState::Intact,
        Ok(_) => PageFileState::Corrupt,
        Err(e) => PageFileState::Unreadable(fsutil::annotate(e, path)),
    }
}

/// The BLAKE3 of a file, streamed.
fn hash_file(mut f: impl Read) -> io::Result<String> {
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().to_hex().to_string())
}

/// The objects-bucket key of a blob.
pub fn blob_key(id: &str) -> String {
    keys::blob(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_names_a_file_by_its_list_and_keeps_the_cause() {
        let id = "7f".repeat(32);
        let said = |key: &str, e| client_error("fetch", key, e).reason;
        let head = said(&keys::bundle_head("ads", &id), ClientError::NotFound);
        let cause = ClientError::NotFound.to_string();
        assert_eq!(
            head.to_string(),
            format!("version 7f7f7f7f7f7f7f7f of bundle ads: {cause}")
        );
        assert_eq!(
            head,
            Reason::from("version 7f7f7f7f7f7f7f7f of bundle ")
                .bundle("ads")
                .text(format!(": {cause}"))
        );
        let set = said(
            &keys::verdict_set_head("vp", &id),
            ClientError::Invalid("blake3 mismatch".into()),
        );
        assert_eq!(
            set.to_string(),
            "verdicts 7f7f7f7f7f7f7f7f of lookup provider vp: blake3 mismatch"
        );
        assert_eq!(set.resources().count(), 1);
        let blob = said(&keys::blob(&id), ClientError::NotFound);
        assert_eq!(
            blob.to_string(),
            "file 7f7f7f7f7f7f7f7f: core doesn't have it (404)"
        );
    }

    /// A copy holds all of the file, also when that takes several synced steps, and one that fails leaves
    /// nothing.
    #[test]
    fn a_copy_beside_its_place_is_whole_or_gone() {
        struct Fails;
        impl Read for Fails {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::Other.into())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("pages");
        let left = || std::fs::read_dir(dir.path()).unwrap().count();
        let turn = Turn::new();
        for len in [0, 1, SYNC_EVERY + 1] {
            let tmp = write_beside(&dest, io::repeat(7).take(len), &turn).unwrap();
            assert_eq!(std::fs::metadata(&tmp).unwrap().len(), len);
            std::fs::remove_file(tmp).unwrap();
        }
        assert!(write_beside(&dest, b"start".chain(Fails), &turn).is_err());
        assert_eq!(left(), 0);
    }

    #[test]
    fn a_file_core_lost_is_retried_only_while_a_local_copy_may_become_readable() {
        for (kind, retried) in [
            (io::ErrorKind::NotFound, false),
            (io::ErrorKind::InvalidData, false), // over the size limit
            (io::ErrorKind::PermissionDenied, true),
            (io::ErrorKind::Other, true),
        ] {
            let mut unreadable = Unreadable::default();
            unreadable.note(&kind.into());
            let e = unreadable.explain(StepError::lost("fetch", "blobs/x"));
            assert_eq!(e.permanent, !retried, "{kind:?}");
            assert_eq!(e.lost.is_none(), retried, "{kind:?}");
        }
    }
}
