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

use crate::core_client::{ClientError, ObjectReply};
use crate::edge::Edge;
use crate::fsutil::{self, WriteOpts};
use crate::storage::{Place, SsdPart, Storage};

/// Largest head (`head.json`, verdict-set head) accepted (picket-bundle's own limit).
pub const MAX_HEAD: u64 = picket_bundle::head::MAX_HEAD_BYTES as u64;
/// Largest shard manifest.
pub const MAX_MANIFEST: u64 = 1 << 20;
/// Largest file read into memory (segments, `ips.bin`, shard files, deltas), whatever the budgets.
pub const MAX_BLOB: u64 = 1 << 30;
/// Largest page file (cold shard base, verdict-set base): never read into memory.
pub const MAX_PAGE_FILE: u64 = 16 << 30;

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
    pub reason: String,
    /// The object can't run as it stands (it doesn't fit the budget, or core sent something
    /// invalid, or lost a file): not attempted again until core sends another object or, for a
    /// lost file, has it again.
    pub permanent: bool,
    /// The key of the file core lost, when that is why ([`Self::lost`]).
    pub lost: Option<String>,
}

impl StepError {
    pub fn retry(stage: &'static str, reason: impl Into<String>) -> Self {
        Self {
            stage,
            reason: crate::diag::cap(reason.into()),
            permanent: false,
            lost: None,
        }
    }
    pub fn permanent(stage: &'static str, reason: impl Into<String>) -> Self {
        Self {
            stage,
            reason: crate::diag::cap(reason.into()),
            permanent: true,
            lost: None,
        }
    }
    /// Core names the file `key` but answers 404 for it.
    pub fn lost(stage: &'static str, key: &str) -> Self {
        Self {
            lost: Some(key.to_owned()),
            ..Self::permanent(stage, format!("{key}: core doesn't have it (404)"))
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
        let e = crate::diag::cap(e);
        tracing::warn!("a local copy can't be read and is left as it is: {e}");
        self.why.push(e);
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
            e.reason = crate::diag::cap(format_args!(
                "{}; can't read the local copy: {}",
                e.reason,
                new.join("; ")
            ));
        }
        if self.retry {
            e.permanent = false;
            e.lost = None;
        }
        e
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
/// it passes. A file is verified whatever its source.
pub fn hot_read_roots(edge: &Edge) -> Vec<PathBuf> {
    read_roots(&edge.storage)
}

pub(super) fn read_roots(storage: &Storage) -> Vec<PathBuf> {
    let mut v = vec![storage.data.bundles_dir()];
    if let Some(s) = &storage.ssd
        && storage.ssd_passing()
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
// lock through that operation and its disk accounting.
pub(super) type Install = Arc<tokio::sync::OwnedMutexGuard<()>>;

fn charge(edge: &Edge, path: &Path, install: Option<Install>) -> impl FnOnce(i64) + Send + 'static {
    let storage = Arc::clone(&edge.storage);
    let place = place_of(edge, path);
    move |delta| {
        storage.disk.add(place, delta);
        drop(install);
    }
}

/// Remove a corrupt file outside trials and release its disk charge on success.
pub(super) async fn remove(edge: &Edge, path: &Path, install: Option<Install>) {
    let bundles = Arc::clone(&edge.bundles);
    let charge = charge(edge, path, install);
    let path = path.to_owned();
    if let Err(e) = tokio::task::spawn_blocking(move || {
        if !bundles.in_trial()
            && let Ok(m) = std::fs::symlink_metadata(&path)
            && std::fs::remove_file(path).is_ok()
        {
            charge(fsutil::byte_delta(0, fsutil::allocated_bytes(&m)));
        }
    })
    .await
    {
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

async fn create_dir(dir: &Path) -> io::Result<()> {
    let dir = dir.to_owned();
    tokio::task::spawn_blocking(move || fsutil::create_dir_all_mode(&dir, 0o750))
        .await
        .map_err(io::Error::other)?
}

/// Move the buffer into the blocking job and return it even on a disk error. Only a move
/// between storage locations requires the write itself to succeed.
async fn write_file<B: AsRef<[u8]> + Send + 'static>(
    edge: &Edge,
    path: &Path,
    bytes: B,
) -> Result<(B, io::Result<()>), StepError> {
    let charge = charge(edge, path, None);
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let result = fsutil::accounted_write(
            &path,
            || {
                if let Some(dir) = path.parent() {
                    fsutil::create_dir_all_mode(dir, 0o750)?;
                }
                fsutil::atomic_write(&path, bytes.as_ref(), WriteOpts::mode(0o640))
            },
            charge,
        );
        (bytes, result)
    })
    .await
    .map_err(|e| StepError::retry("store", crate::diag::cap(e)))
}

fn client_error(stage: &'static str, key: &str, e: ClientError) -> StepError {
    match e {
        // Core sent something that fails verification or a limit: core is untrusted (README §2).
        ClientError::Invalid(m) => StepError::retry("verify", format!("{key}: {m}")),
        ClientError::Refused(why) => StepError::retry(REFUSED, why),
        // A blob a head names that core no longer has is lost, not late: an attempt would end the
        // same way until core names another head or has the file again.
        ClientError::NotFound if key.starts_with("blobs/") => StepError::lost(stage, key),
        other => StepError::retry(stage, format!("{key}: {other}")),
    }
}

/// Where a fetched blob is: on disk, verified when it is read ([`read_verified`]), or in memory on
/// an edge with nowhere to keep it.
#[derive(Debug)]
pub enum Local {
    Path(PathBuf),
    Bytes(Vec<u8>),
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
        match verifies(&p, id, max).await {
            Ok(true) => return Ok(Local::Path(p)),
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
            let b = fsutil::read_nofollow_bounded(&p, max).map_err(|e| format!("{}: {e}", p.display()))?;
            if picket_api::ids::object_id(&b) != id {
                return Err(format!("{} fails its BLAKE3 check", p.display()));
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
                if tokio::fs::metadata(&dst).await.is_err() {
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
            format!("{key}: no usable local copy, and no core to fetch it from"),
        ));
    };
    // Where files are kept: streamed to disk as it arrives (verified), then read back once.
    if let Some(p) = &dest
        && !is_head
    {
        match download_to(edge, &core, p, id, key, max, None).await {
            Ok(()) => {
                let p2 = p.clone();
                match tokio::task::spawn_blocking(move || fsutil::read_nofollow_bounded(&p2, max)).await {
                    Ok(Ok(b)) => return Ok(b),
                    _ => {
                        tracing::warn!("reading back {}", p.display());
                        edge.storage.recheck();
                    }
                }
            }
            // The SSD may have just gone away: fetch into memory for this activation
            // (edge-unifi.md §1: retried where it would go after a failed check).
            Err(e) if goes_to_memory(edge, &e) => {}
            Err(e) => return Err(e),
        }
    }
    let bytes = match core.get_object(key, None, max).await {
        Ok(ObjectReply::Body { bytes, .. }) => bytes,
        Ok(ObjectReply::NotModified) => {
            return Err(StepError::retry("fetch", format!("{key}: unexpected 304")));
        }
        Err(e) => return Err(client_error("fetch", key, e)),
    };
    if picket_api::ids::object_id(&bytes) != id {
        return Err(StepError::retry("verify", format!("{key}: blake3 mismatch")));
    }
    let bytes = Vec::from(bytes);
    if let Some(p) = &dest {
        return cache_file(edge, tree, p, bytes).await;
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
    let (bytes, result) = write_file(edge, path, bytes).await?;
    if let Err(e) = result {
        tracing::warn!("writing {}: {}", path.display(), crate::diag::cap(e));
        edge.storage.recheck();
        if tree == Tree::Hot {
            edge.bundles.hot_write_failed();
        }
    }
    Ok(bytes)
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
    if let Err(e) = create_dir(dir).await {
        return Err(StepError::retry("store", format!("{}: {e}", dir.display())));
    }
    match core
        .download_object(
            key,
            dir,
            id,
            max,
            &|n| edge.storage.admit(path, n),
            charge(edge, path, install),
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(ClientError::Io(m)) => Err(StepError::retry("store", format!("{key}: {m}"))),
        Err(e) => Err(client_error("fetch", key, e)),
    }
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
        Some(Arc::new(edge.bundles.pages.lock_install(id).await))
    } else {
        None
    };
    // Hashes and copies stream (64 KiB at a time): a move never holds a file in RAM.
    let mut unreadable = Unreadable::default();
    match verifies(dest, id, max).await {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(e) => unreadable.note(&e),
    }
    for src in sources {
        match verifies(src, id, max).await {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                unreadable.note(&e);
                continue;
            }
        }
        admit(
            edge,
            dest,
            tokio::fs::metadata(src).await.map_or(max, |m| m.len()),
        )?;
        let charge = charge(edge, dest, install.clone());
        let (src, dst) = (src.clone(), dest.to_owned());
        let copied = tokio::task::spawn_blocking(move || {
            fsutil::accounted_write(&dst, || copy_file(&src, &dst), charge)
        })
        .await
        .unwrap_or_else(|e| Err(io::Error::other(e)));
        match copied {
            Ok(()) => match verifies(dest, id, max).await {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    remove(edge, dest, install).await;
                    return Err(StepError::retry(
                        "store",
                        format!("{}: the copy doesn't verify", dest.display()),
                    ));
                }
                Err(e) => return Err(StepError::retry("store", format!("reading back the copy: {e}"))),
            },
            Err(e) => {
                return Err(StepError::retry("store", format!("{}: {e}", dest.display())));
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
            format!("{key}: no usable local copy, and no core to fetch it from"),
        ));
    };
    if is_head {
        let bytes = match core.get_object(key, None, max).await {
            Ok(ObjectReply::Body { bytes, .. }) => bytes,
            Ok(ObjectReply::NotModified) => {
                return Err(StepError::retry("fetch", format!("{key}: unexpected 304")));
            }
            Err(e) => return Err(client_error("fetch", key, e)),
        };
        if picket_api::ids::object_id(&bytes) != id {
            return Err(StepError::retry("verify", format!("{key}: blake3 mismatch")));
        }
        admit(edge, dest, u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        return write_file(edge, dest, bytes)
            .await?
            .1
            .map_err(|e| StepError::retry("store", format!("{}: {e}", dest.display())));
    }
    download_to(edge, &core, dest, id, key, max, install).await
}

/// Copies `src` to `dest` (tmp → fsync → rename, 0640, then the directory synced), streaming.
fn copy_file(src: &Path, dest: &Path) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = dest
        .parent()
        .ok_or_else(|| std::io::Error::other("a file with no directory"))?;
    fsutil::create_dir_all_mode(dir, 0o750)?;
    let name = dest
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(|| std::io::Error::other("a file with no name"))?;
    let tmp = dir.join(fsutil::tmp_name(name));
    let r = (|| {
        let mut from = std::fs::File::open(src)?;
        let mut to = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .custom_flags(fsutil::o_nofollow())
            .open(&tmp)?;
        std::io::copy(&mut from, &mut to)?;
        to.flush()?;
        to.sync_all()?;
        std::fs::rename(&tmp, dest)?;
        fsutil::fsync_dir(dir)
    })();
    if r.is_err() {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

async fn read_local(
    edge: &Edge,
    path: &Path,
    id: &str,
    max: u64,
    unreadable: &mut Unreadable,
) -> Option<Vec<u8>> {
    let (p, id) = (path.to_path_buf(), id.to_owned());
    let read = tokio::task::spawn_blocking(move || {
        let b = fsutil::read_nofollow_bounded(&p, max)?;
        Ok((picket_api::ids::object_id(&b) == id).then_some(b))
    })
    .await
    .unwrap_or_else(|e| Err(io::Error::other(e)));
    match read {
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
/// says nothing about its bytes: it isn't there, can't be read, or is over `max`.
async fn verifies(path: &Path, id: &str, max: u64) -> io::Result<bool> {
    let (path, id) = (path.to_owned(), id.to_owned());
    tokio::task::spawn_blocking(move || {
        let (f, _) = fsutil::open_nofollow_bounded(&path, max)?;
        Ok(hash_file(f).map_err(|e| fsutil::annotate(e, &path))? == id)
    })
    .await
    .map_err(io::Error::other)?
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
    let install = Arc::new(edge.bundles.pages.lock_install(id).await);
    if already_verified && tokio::fs::metadata(path).await.is_ok() {
        return Ok(());
    }
    let p = path.to_path_buf();
    let id2 = id.to_owned();
    let local = tokio::task::spawn_blocking(move || page_file_state(&p, &id2, None))
        .await
        .map_err(|e| StepError::retry("verify", crate::diag::cap(e)))?;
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
            format!("{key}: no usable local copy, and no core to fetch it from"),
        ));
    };
    let dir = path
        .parent()
        .ok_or_else(|| StepError::retry("fetch", "page file has no directory"))?;
    if let Err(e) = create_dir(dir).await {
        edge.storage.recheck();
        return Err(StepError::retry("fetch", format!("{}: {}", dir.display(), e)));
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
            format!("{key}: no core to fetch it from"),
        ));
    };
    let dir = path
        .parent()
        .ok_or_else(|| StepError::retry("fetch", format!("{key}: no parent directory")))?;
    let meta = tokio::fs::metadata(dir)
        .await
        .map_err(|e| StepError::retry("fetch", format!("{key}: {}: {e}", dir.display())))?;
    if !meta.is_dir() {
        return Err(StepError::retry(
            "fetch",
            format!("{key}: {} is not a directory", dir.display()),
        ));
    }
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
    let path = dir.join(id);
    let charge = charge(edge, &path, Some(install));
    let admit = |n| edge.storage.admit(&path, n);
    match core.download_object(key, dir, id, max, &admit, charge).await {
        Ok(_) => Ok(()),
        Err(ClientError::Io(m)) => {
            edge.storage.recheck();
            Err(StepError::retry("fetch", format!("{key}: {m}")))
        }
        Err(e) => Err(client_error("fetch", key, e)),
    }
}

pub(super) enum PageFileState {
    Intact,
    Missing,
    Short,
    Corrupt,
    Unreadable(io::Error),
}

pub(super) fn page_file_state(path: &Path, id: &str, size: Option<u64>) -> PageFileState {
    match std::fs::metadata(path) {
        Ok(m) if size.is_some_and(|n| m.len() < n) => return PageFileState::Short,
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return PageFileState::Missing,
        Err(e) => return PageFileState::Unreadable(fsutil::annotate(e, path)),
    }
    match std::fs::File::open(path).and_then(hash_file) {
        Ok(hash) if hash == id => PageFileState::Intact,
        Ok(_) => PageFileState::Corrupt,
        Err(e) => PageFileState::Unreadable(fsutil::annotate(e, path)),
    }
}

/// The BLAKE3 of a file, streamed.
fn hash_file(mut f: std::fs::File) -> io::Result<String> {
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
