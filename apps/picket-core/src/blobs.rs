//! The content-addressed blob store `blobs/<b3[0:2]>/<blake3>`: immutable,
//! deduplicated by hash, registered in the `blobs` table with a kind.
//!
//! **Feed files are stored gzip** (docs/decisions/0003-feed-storage.md, Raw downloads): a
//! `download` or `manual_file` blob is the file `<blake3>.gz`, where `<blake3>` names its text
//! and `blobs.size` is the text's length. Whoever reads a feed file reads its text
//! ([`open_text`], [`read`]): the gzip form inflated, or the plain file when the same bytes are
//! in the store under another kind. A blob of any other kind is always the plain file, which
//! the edge API serves with `Range`.
//!
//! Small blobs are written from memory ([`put`]); large files (edge releases) are streamed in
//! through `staging/` and hash-checked ([`copy_in`]). The edge API serves blobs with `Range`
//! (`edge_api::objects`). The compiler and `lookups::verdict_sets` register the blobs of a new
//! version first and then write their files outside the writer ([`write_file`]), so retention
//! collects those of a version that is never committed. Edge releases are copied in at start
//! ([`copy_in`], `edges::releases`).
//!
//! **Collection** (storage.md §4: blobs go once nothing retained names them). A blob keeps the
//! kind it was first registered with, so one blob can be a feed's download, a manual file, a
//! bundle's or a verdict set's file and an edge release at once (the same bytes). Each collector
//! (`feeds::retention` for `download` and `manual_file`, `compiler::retention` for `bundle`,
//! `lookups::verdict_sets` for `verdict_set`, `edges::releases` for `release`) applies its own age
//! rule to the blobs of its kinds, and takes only those no row of any kind names
//! ([`REFERENCES`], [`unreferenced`]); a blob another kind still names waits for that row, then
//! goes with its own kind's collector.
//!
//! **At start** ([`sweep_unregistered`], before any runtime that writes blobs starts): every file
//! in the store that no `blobs` row names goes. Such a file was written by a run that stopped
//! before the commit that would have registered it (a feed's file, an edge release's registration);
//! its run's own cleanup never came, and a later one need not name the same bytes (a core upgraded
//! after such a crash offers another release).
//! The sweep reads the store a bounded batch at a time, so its memory does not grow with the
//! number of files.
//!
//! **Durability.** Before a writer hands back a blob file a row may then name, it makes the
//! file's entries durable up to the data directory ([`make_durable`]): the prefix directory every
//! time, `blobs/` and the data directory the first time this process uses that prefix. It does so
//! whether it renamed the file in or found it already there (another writer's file not yet
//! synced, or a retry after a sync that failed), so no committed row names a file, or a
//! directory created at start, that a crash can still lose.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use rusqlite::{OptionalExtension, Transaction};

pub const BLOBS_DIR: &str = "blobs";

/// Blob kinds (api.md §2 serves only bundle and verdict-set kinds to edges).
pub mod kind {
    pub const MANUAL_FILE: &str = "manual_file";
    pub const DOWNLOAD: &str = "download";
    pub const BUNDLE: &str = "bundle";
    pub const VERDICT_SET: &str = "verdict_set";
    pub const RELEASE: &str = "release";
}

/// Every column that names a blob (storage.md §4), the larger indexed tables first. A table
/// that names blobs must be listed here, or a collector may delete a blob it still names.
pub const REFERENCES: &[(&str, &str)] = &[
    ("bundle_version_blobs", "blake3"),
    ("bundle_build_blobs", "blake3"),
    ("verdict_set_blobs", "blake3"),
    ("feed_runs", "blob"),
    ("manual_files", "blob"),
    ("feed_imports", "blob"),
    // The file a feed's check stored, named in the same transaction, which its ingest job holds
    // in memory until its run names it (`feeds::check`): a download whose bytes an older blob
    // already had would otherwise go in between.
    ("feed_state", "seen_blake3"),
    ("edge_releases", "blob"),
    ("edge_releases", "edge_blob"),
    ("edge_releases", "helper_blob"),
    ("edge_releases", "updater_blob"),
    ("edge_releases", "suricata_blob"),
    ("edge_guard_releases", "blob"),
    ("edge_guard_releases", "binary_blob"),
];

/// An SQL condition, true when no row of [`REFERENCES`] names the blob `<alias>.blake3`.
pub fn unreferenced_sql(alias: &str) -> String {
    REFERENCES
        .iter()
        .map(|(t, c)| format!("NOT EXISTS (SELECT 1 FROM {t} r WHERE r.{c} = {alias}.blake3)"))
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// Up to `limit` blobs of `kinds` registered before `before` (any time with `None`) that nothing
/// names (module docs): what a collector of those kinds may delete ([`collect`]).
pub fn unreferenced(
    c: &rusqlite::Connection,
    kinds: &[&str],
    before: Option<&str>,
    limit: i64,
) -> rusqlite::Result<Vec<String>> {
    let kinds_json = serde_json::to_string(kinds).unwrap_or_else(|_| "[]".into());
    let mut st = c.prepare_cached(&format!(
        "SELECT b.blake3 FROM blobs b
         WHERE b.kind IN (SELECT value FROM json_each(?1)) AND (?2 IS NULL OR b.created_at < ?2)
           AND {}
         LIMIT ?3",
        unreferenced_sql("b")
    ))?;
    st.query_map(rusqlite::params![kinds_json, before, limit], |r| r.get(0))?
        .collect()
}

/// The path of a blob.
pub fn path(data_dir: &Path, b3: &str) -> Result<PathBuf> {
    if !picket_api::ids::is_object_id(b3) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad blob id").into());
    }
    Ok(data_dir.join(BLOBS_DIR).join(&b3[..2]).join(b3))
}

/// The suffix of a feed file's stored form.
const GZ: &str = ".gz";

/// True for the kinds whose blobs are feed files, stored gzip (module docs).
pub fn is_text_kind(kind: &str) -> bool {
    kind == kind::DOWNLOAD || kind == kind::MANUAL_FILE
}

/// The path of the gzip form of feed file `b3`.
pub fn gz_path(data_dir: &Path, b3: &str) -> Result<PathBuf> {
    let mut p = path(data_dir, b3)?.into_os_string();
    p.push(GZ);
    Ok(p.into())
}

/// Checks whether the store holds feed file `b3`, in either form, propagating filesystem errors
/// instead of treating unreadable paths as absent.
pub fn try_has_text(data_dir: &Path, b3: &str) -> Result<bool> {
    if gz_path(data_dir, b3)?.try_exists()? {
        return Ok(true);
    }
    Ok(path(data_dir, b3)?.try_exists()?)
}

/// True when the store holds feed file `b3` and its text, at most `max` bytes, hashes to `b3`.
/// A file that is missing, unreadable, damaged or longer is not a match: the caller replaces it
/// with its verified copy, so a damaged file never outlives a new copy of the same bytes (#278).
pub(crate) fn text_matches(data_dir: &Path, b3: &str, max: u64) -> bool {
    use std::io::Read;
    // `Text` reports its end only once the bytes read hash to `b3`.
    open_text(data_dir, b3)
        .and_then(|t| std::io::copy(&mut t.take(max.saturating_add(1)), &mut std::io::sink()))
        .is_ok_and(|n| n <= max)
}

/// True when the store holds feed file `b3`, in either form.
pub fn has_text(data_dir: &Path, b3: &str) -> bool {
    try_has_text(data_dir, b3).unwrap_or(false)
}

/// The text of a feed file being read ([`open_text`]). The bytes read are hashed as they go,
/// and the end of the text is reported only when they hash to the blob's name: text that does
/// not ends in an [`std::io::ErrorKind::InvalidData`] error instead, as damaged data does.
pub struct Text {
    inner: TextForm,
    want: String,
    hasher: blake3::Hasher,
    checked: bool,
}

enum TextForm {
    Gz(Box<flate2::read::GzDecoder<std::io::BufReader<std::fs::File>>>),
    Plain(std::fs::File),
}

impl std::io::Read for Text {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.checked || buf.is_empty() {
            return Ok(0);
        }
        let n = match &mut self.inner {
            TextForm::Gz(r) => r.read(buf)?,
            TextForm::Plain(r) => r.read(buf)?,
        };
        if n > 0 {
            self.hasher.update(&buf[..n]);
            return Ok(n);
        }
        if self.hasher.finalize().to_hex().as_str() != self.want {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("feed file {} fails its hash check", self.want),
            ));
        }
        self.checked = true;
        Ok(0)
    }
}

/// Opens feed file `b3` for reading its text (module docs).
pub fn open_text(data_dir: &Path, b3: &str) -> std::io::Result<Text> {
    let gz = gz_path(data_dir, b3).map_err(std::io::Error::other)?;
    let inner = match std::fs::File::open(&gz) {
        Ok(f) => TextForm::Gz(Box::new(flate2::read::GzDecoder::new(
            std::io::BufReader::with_capacity(64 * 1024, f),
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => TextForm::Plain(std::fs::File::open(
            path(data_dir, b3).map_err(std::io::Error::other)?,
        )?),
        Err(e) => return Err(e),
    };
    Ok(Text {
        inner,
        want: b3.to_string(),
        hasher: blake3::Hasher::new(),
        checked: false,
    })
}

/// Removes up to `limit` blobs of `kinds` that nothing names ([`unreferenced`]): each file, then its
/// row, so the next run tries a file again that can't be removed now. True when there may be more.
///
/// It commits a transaction of its own. Call it on the writer after the commit that deletes what
/// named the blobs, never before: were that undone, its rows would name files already gone. Undoing
/// this one, or a stop before it commits, leaves rows without files that nothing names, which the
/// next run deletes. Until then a writer of the same bytes finds no file and writes it again. It must
/// be called in the same writer's turn as that commit, so that no registration comes in between.
pub fn collect(
    c: &mut rusqlite::Connection,
    data_dir: &Path,
    kinds: &[&str],
    before: Option<&str>,
    limit: i64,
) -> Result<bool> {
    let tx = c.transaction()?;
    let found = unreferenced(&tx, kinds, before, limit)?;
    let mut removed = 0usize;
    for b3 in &found {
        if let Err(e) = remove_files(data_dir, b3) {
            tracing::warn!(blob = %b3, error = %e, "an unused blob's file can't be removed; retention tries again");
            continue;
        }
        tx.execute("DELETE FROM blobs WHERE blake3 = ?1", [b3])?;
        removed += 1;
    }
    tx.commit()?;
    // Files that can't be removed are found again: a step that removes none is the last.
    Ok(removed > 0 && crate::util::sat_i64(found.len()) >= limit)
}

/// Removes both forms of blob `b3`; one that isn't there is no error.
fn remove_files(data_dir: &Path, b3: &str) -> std::io::Result<()> {
    for p in [path(data_dir, b3), gz_path(data_dir, b3)].into_iter().flatten() {
        match std::fs::remove_file(p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// Moves the finished file `tmp` (under `staging/`, synced) into the store at `dst`, one of
/// blob `b3`'s paths, and makes it durable ([`make_durable`]). If it can't be moved, it is removed.
fn place(data_dir: &Path, b3: &str, tmp: &Path, dst: &Path) -> Result<()> {
    let dir = dst.parent().context("blob dir")?;
    let moved = crate::util::ensure_dir(dir)
        .and_then(|()| Ok(std::fs::rename(tmp, dst)?))
        .with_context(|| format!("move a blob into {}", dir.display()));
    if moved.is_err() {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(tmp);
    }
    moved?;
    make_durable(data_dir, b3)
}

/// Makes blob `b3`'s entry durable through the data root. Every path that hands back a blob file
/// a row may then name calls it, the one that renamed the file in and one that found it there
/// alike: a file another writer renamed in and has not synced yet, or one whose sync failed
/// after the rename, is made durable by whoever reuses it.
///
/// The prefix directory (the file's entry) is fsynced every time. `blobs/` (the prefix's entry)
/// and the data directory (`blobs/`'s entry) are fsynced the first time this process makes a file
/// in that prefix durable, which covers directories created at start or by a run that stopped
/// before syncing them; a directory is remembered ([`DURABLE_DIRS`]) only once its sync has
/// succeeded, so a failed one is retried by the next writer. One fsync per blob in the steady
/// state, as before the rename was followed by its directory's.
fn make_durable(data_dir: &Path, b3: &str) -> Result<()> {
    let file = path(data_dir, b3)?;
    let prefix = file.parent().context("blob dir")?;
    sync_dir(prefix)?;
    if known_durable(prefix) {
        return Ok(());
    }
    let root = data_dir.join(BLOBS_DIR);
    sync_dir(&root)?;
    if !known_durable(&root) {
        sync_dir(data_dir)?;
        remember_durable(&root);
    }
    remember_durable(prefix);
    Ok(())
}

/// Directories whose own entry (in their parent) this process has fsynced: the data directory's
/// `blobs/` and its prefix directories. The store never removes a directory.
static DURABLE_DIRS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<PathBuf>>> =
    std::sync::LazyLock::new(Default::default);

fn known_durable(dir: &Path) -> bool {
    DURABLE_DIRS.lock().is_ok_and(|s| s.contains(dir))
}

fn remember_durable(dir: &Path) {
    if let Ok(mut s) = DURABLE_DIRS.lock() {
        s.insert(dir.to_path_buf());
    }
}

/// Forgets what [`make_durable`] knew of `data_dir`'s store: called at every start, before
/// anything writes blobs, since a start may have replaced `blobs/` (an instance recovery
/// installs its own) with directories this process never synced. Their entries are synced again
/// before any row names a file in them.
pub fn forget_durable(data_dir: &Path) {
    let root = data_dir.join(BLOBS_DIR);
    if let Ok(mut s) = DURABLE_DIRS.lock() {
        s.retain(|d| !d.starts_with(&root));
    }
}

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(test)]
    fsync_hook::observe(dir)?;
    crate::util::fsync_dir(dir)
}

/// Records, per thread, the directories [`sync_dir`] fsyncs, and fails the next one asked to.
#[cfg(test)]
pub(crate) mod fsync_hook {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static SYNCED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static FAIL: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    pub(crate) fn observe(dir: &Path) -> anyhow::Result<()> {
        if FAIL.with(|f| f.borrow().as_deref() == Some(dir)) {
            FAIL.with(|f| f.borrow_mut().take());
            anyhow::bail!("injected fsync failure for {}", dir.display());
        }
        SYNCED.with(|s| s.borrow_mut().push(dir.to_path_buf()));
        Ok(())
    }

    /// The directories synced since the last call.
    pub(crate) fn take() -> Vec<PathBuf> {
        SYNCED.with(|s| std::mem::take(&mut *s.borrow_mut()))
    }

    /// The next fsync of `dir` on this thread fails.
    pub(crate) fn fail_next(dir: &Path) {
        FAIL.with(|f| *f.borrow_mut() = Some(dir.to_path_buf()));
    }
}

/// Moves the gzip form `gz` of feed file `b3` (under `staging/`, synced) into the store. Called
/// in the writer's turn, in the transaction that registers the blob, so no collection comes
/// between the file and its row.
pub fn place_text(data_dir: &Path, b3: &str, gz: &Path) -> Result<()> {
    place(data_dir, b3, gz, &gz_path(data_dir, b3)?)
}

/// Stores `bytes` and registers it, both if new. Returns its BLAKE3.
pub fn put(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    data_dir: &Path,
    kind: &str,
    bytes: &[u8],
) -> Result<String> {
    let b3 = picket_api::ids::object_id(bytes);
    let text = is_text_kind(kind);
    let have = if text {
        try_has_text(data_dir, &b3)?
    } else {
        path(data_dir, &b3)?.try_exists()?
    };
    if have {
        make_durable(data_dir, &b3)?;
    } else {
        // Written in staging/ (emptied at every start, README §2 Restarts), then renamed into
        // place, so a crash never leaves a partial file in the blob store.
        let staging = data_dir.join("staging");
        crate::util::ensure_dir(&staging)?;
        let tmp = staging.join(format!("blob-{}-{}.tmp", &b3[..16], crate::util::random_hex(8)));
        if text {
            use std::io::Write;
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(bytes)?;
            crate::util::write_private_new(&tmp, &enc.finish()?)?;
            place(data_dir, &b3, &tmp, &gz_path(data_dir, &b3)?)?;
        } else {
            crate::util::write_private_new(&tmp, bytes)?;
            place(data_dir, &b3, &tmp, &path(data_dir, &b3)?)?;
        }
    }
    tx.execute(
        "INSERT INTO blobs(blake3, kind, size, created_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(blake3) DO NOTHING",
        rusqlite::params![b3, kind, bytes.len(), crate::util::ts(&now)],
    )?;
    Ok(b3)
}

/// Writes `bytes` into the store as a file (if it isn't there yet), through `staging/`, without
/// touching the database: the compiler writes a version's blobs before its commit and registers
/// them in that transaction ([`register_named`]). A file whose commit never happens is harmless
/// (nothing names it): the same bytes reuse it, and the next start removes it if nothing
/// registered it ([`sweep_unregistered`]). Returns its BLAKE3.
pub fn write_file(data_dir: &Path, bytes: &[u8]) -> Result<String> {
    let b3 = picket_api::ids::object_id(bytes);
    let p = path(data_dir, &b3)?;
    if existing_matches(&p, &b3, bytes.len() as u64)?.is_some() {
        make_durable(data_dir, &b3)?;
        return Ok(b3);
    }
    let staging = data_dir.join("staging");
    crate::util::ensure_dir(&staging)?;
    let tmp = staging.join(format!("blob-{}-{}.tmp", &b3[..16], crate::util::random_hex(8)));
    crate::util::write_private_new(&tmp, bytes)?;
    place(data_dir, &b3, &tmp, &p)?;
    Ok(b3)
}

/// Registers a blob [`write_file`] wrote, as `kind`, if it is new. A new row's `created_at` is
/// `now`, core's time.
pub fn register_named(tx: &Transaction<'_>, b3: &str, kind: &str, size: u64, now: &str) -> Result<()> {
    register(tx, b3, kind, size, now)
}

/// The size of the file at the blob path `p` when it holds `b3`'s bytes, at most `max` of
/// them; `None` when it holds other bytes or more than `max`, is not a regular file, is missing
/// or unreadable (a writer replaces it with verified bytes). The path is opened without
/// following a symlink and without blocking (a FIFO or a device there can't hold the open), the
/// opened descriptor is what is checked, and at most `max + 1` bytes are read whatever its size
/// says or becomes: the size returned is the count of bytes hashed. Other filesystem errors (a
/// symlink at the path) propagate.
fn existing_matches(p: &Path, b3: &str, max: u64) -> Result<Option<u64>> {
    use std::os::unix::fs::OpenOptionsExt;
    let check = || -> std::io::Result<Option<u64>> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOFOLLOW)
                    .bits()
                    .cast_signed(),
            )
            .open(p)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > max {
            return Ok(None);
        }
        hash_at_most(file, b3, max)
    };
    match check() {
        Ok(found) => Ok(found),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e).with_context(|| format!("check {}", p.display())),
    }
}

/// The count of bytes `r` yields when they are at most `max` and hash to `b3`; `None` otherwise.
/// Reads at most `max + 1` bytes.
fn hash_at_most(r: impl std::io::Read, b3: &str, max: u64) -> std::io::Result<Option<u64>> {
    use std::io::Read;
    let mut input = r.take(max.saturating_add(1));
    let mut hash = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max {
            return Ok(None);
        }
        hash.update(&buf[..n]);
    }
    Ok((hash.finalize().to_hex().as_str() == b3).then_some(total))
}

/// Streams the file at `src` into the blob store as `expected` (its BLAKE3), through
/// `staging/` (emptied at every start), checking the hash and the size bound before the rename,
/// so the store never holds a partial or different file. A file already at `expected`'s path is
/// reused only when its bytes hash to `expected`: one with other bytes (a damaged disk, a hand
/// edit, the same length or not) is replaced by `src`'s verified copy, or, when `src` fails its
/// check too, the error is returned and the caller offers nothing. Filesystem only: register it
/// with [`register`]. Returns the size.
pub fn copy_in(data_dir: &Path, src: &Path, expected: &str, max: u64) -> Result<u64> {
    use std::io::{Read, Write};
    let dst = path(data_dir, expected)?;
    if let Some(len) = existing_matches(&dst, expected, max)? {
        make_durable(data_dir, expected)?;
        return Ok(len);
    }
    let staging = data_dir.join("staging");
    crate::util::ensure_dir(&staging)?;
    let tmp = staging.join(format!(
        "blob-{}-{}.tmp",
        &expected[..16],
        crate::util::random_hex(8)
    ));
    let result = (|| -> Result<u64> {
        let mut input = std::fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > max {
                bail!("{} is larger than {max} bytes", src.display());
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        out.sync_all()?;
        if hasher.finalize().to_hex().as_str() != expected {
            bail!("{} changed while it was copied", src.display());
        }
        drop(out);
        place(data_dir, expected, &tmp, &dst)?;
        Ok(total)
    })();
    if result.is_err() {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Registers a blob already in the store (from [`copy_in`]), if it is new. A new row's
/// `created_at` is `now`, core's time: retention compares it with core's clock.
pub fn register(tx: &Transaction<'_>, b3: &str, kind: &str, size: u64, now: &str) -> Result<()> {
    tx.execute(
        "INSERT INTO blobs(blake3, kind, size, created_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(blake3) DO NOTHING",
        rusqlite::params![b3, kind, size, now],
    )?;
    Ok(())
}

/// A blob's kind, size and creation time, if it is registered.
pub fn info(c: &rusqlite::Connection, b3: &str) -> Result<Option<(String, u64, String)>> {
    Ok(c.query_row(
        "SELECT kind, size, created_at FROM blobs WHERE blake3 = ?1",
        [b3],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                crate::util::nonneg(r.get(1)?),
                r.get::<_, String>(2)?,
            ))
        },
    )
    .optional()?)
}

/// How many files the start sweep holds at once: its memory stays bounded whatever the store
/// holds, every file registered or not.
const SWEEP_BATCH: usize = 1024;

/// The store's files, what it names `blobs/<b3[0:2]>/<b3>` or a feed file's `<b3>.gz`, read a
/// batch at a time ([`Self::next_batch`]) from the open directories, never listed whole.
struct BlobFiles {
    prefixes: Option<std::fs::ReadDir>,
    current: Option<(String, std::fs::ReadDir)>,
}

impl BlobFiles {
    fn new(root: &Path) -> Self {
        Self {
            prefixes: std::fs::read_dir(root).ok(),
            current: None,
        }
    }

    /// Up to `n` more files with their blob ids; empty once the walk is done. A file removed
    /// after it was returned does not disturb the rest of the walk.
    fn next_batch(&mut self, n: usize) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        while out.len() < n {
            if let Some((prefix, entries)) = self.current.as_mut() {
                match entries.next() {
                    Some(Ok(e)) => {
                        let name = e.file_name();
                        let Some(name) = name.to_str() else { continue };
                        let b3 = name.strip_suffix(GZ).unwrap_or(name);
                        if picket_api::ids::is_object_id(b3)
                            && b3.starts_with(prefix.as_str())
                            && e.file_type().is_ok_and(|t| t.is_file())
                        {
                            out.push((b3.to_string(), e.path()));
                        }
                    }
                    Some(Err(_)) => {}
                    None => self.current = None,
                }
                continue;
            }
            let Some(d) = self.prefixes.as_mut().and_then(Iterator::next) else {
                break;
            };
            let Ok(d) = d else { continue };
            if !d.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let Some(prefix) = d.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if prefix.len() != 2 {
                continue;
            }
            if let Ok(entries) = std::fs::read_dir(d.path()) {
                self.current = Some((prefix, entries));
            }
        }
        out
    }
}

fn unnamed_files(c: &rusqlite::Connection, files: Vec<(String, PathBuf)>) -> Result<Vec<PathBuf>> {
    let mut statement = c.prepare_cached("SELECT 1 FROM blobs WHERE blake3 = ?1")?;
    let mut unnamed = Vec::new();
    for (b3, path) in files {
        if !statement.exists([b3])? {
            unnamed.push(path);
        }
    }
    Ok(unnamed)
}

fn remove_unnamed(files: Vec<PathBuf>) -> usize {
    let mut removed = 0;
    for path in files {
        match std::fs::remove_file(&path) {
            Ok(()) => removed += 1,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "cannot remove a blob file no row names")
            }
        }
    }
    removed
}

/// Removes the store's files that no `blobs` row names (module docs: at start); how many. Only
/// at start, before anything writes blobs: a writer puts a blob's file in place before the commit
/// that registers it, and reuses a file already there.
///
/// `lock` is the data directory's lock. Every detached step (the store's directory opened, a
/// batch read, a batch looked up in the rows, a batch removed) holds a reference to it, so a
/// start cancelled while one runs (its future dropped, the step running on) keeps the directory
/// locked until the step ends: a later start can't begin, write and commit a blob while a
/// lookup or removal decided before it is still under way.
pub async fn sweep_unregistered(
    db: &crate::db::Db,
    data_dir: &Path,
    lock: std::sync::Arc<crate::instance::DataDirLock>,
) -> Result<usize> {
    sweep_in_batches(db, data_dir, SWEEP_BATCH, lock, Sweep).await
}

/// A detached step of the sweep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SweepStep {
    /// `blobs/` opened.
    Open,
    /// A batch read from the directories.
    Walk,
    /// A batch looked up in the rows.
    Lookup,
    /// A batch's unnamed files removed.
    Remove,
}

/// What the sweep does at each step: [`Sweep`]; tests pause a step.
trait SweepSteps: Clone + Send + Sync + 'static {
    /// Called at the start of `step`, on the thread that runs it.
    fn begin(&self, _step: SweepStep) {}
    fn remove(&self, files: Vec<PathBuf>) -> usize {
        remove_unnamed(files)
    }
}

#[derive(Clone)]
struct Sweep;

impl SweepSteps for Sweep {}

/// [`sweep_unregistered`], holding at most `batch` files at once: each batch is read from the
/// directories, checked against the rows and its unnamed files removed before the next.
async fn sweep_in_batches<S: SweepSteps>(
    db: &crate::db::Db,
    data_dir: &Path,
    batch: usize,
    lock: std::sync::Arc<crate::instance::DataDirLock>,
    steps: S,
) -> Result<usize> {
    let root = data_dir.join(BLOBS_DIR);
    let (held, s) = (lock.clone(), steps.clone());
    let mut files = tokio::task::spawn_blocking(move || {
        let _held = held;
        s.begin(SweepStep::Open);
        BlobFiles::new(&root)
    })
    .await?;
    let mut removed = 0;
    loop {
        let (held, s) = (lock.clone(), steps.clone());
        let (walk, next) = tokio::task::spawn_blocking(move || {
            let _held = held;
            s.begin(SweepStep::Walk);
            let next = files.next_batch(batch);
            (files, next)
        })
        .await?;
        files = walk;
        if next.is_empty() {
            return Ok(removed);
        }
        let (held, s) = (lock.clone(), steps.clone());
        let unnamed = db
            .read(move |c| {
                let _held = held;
                s.begin(SweepStep::Lookup);
                unnamed_files(c, next)
            })
            .await?;
        let (held, s) = (lock.clone(), steps.clone());
        removed += tokio::task::spawn_blocking(move || {
            let _held = held;
            s.begin(SweepStep::Remove);
            // The lock reference goes only once every file of the batch is gone.
            s.remove(unnamed)
        })
        .await?;
    }
}

/// Reads a whole blob after checking its hash.
pub fn read(tx: &rusqlite::Connection, data_dir: &Path, b3: &str) -> Result<Option<Vec<u8>>> {
    let known: Option<String> = tx
        .query_row("SELECT blake3 FROM blobs WHERE blake3 = ?1", [b3], |r| r.get(0))
        .optional()?;
    if known.is_none() {
        return Ok(None);
    }
    let bytes = match std::fs::read(path(data_dir, b3)?) {
        Ok(b) => b,
        // A feed file: its text.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut text = Vec::new();
            std::io::Read::read_to_end(&mut open_text(data_dir, b3)?, &mut text)?;
            text
        }
        Err(e) => return Err(e.into()),
    };
    if picket_api::ids::object_id(&bytes) != b3 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("blob {b3} fails its hash check"),
        )
        .into());
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Collects bundle blobs until a step says that there are no more, and returns those left.
    fn collected(c: &mut rusqlite::Connection, dir: &Path) -> Vec<String> {
        while collect(c, dir, &[kind::BUNDLE], None, 2).unwrap() {}
        let mut st = c.prepare("SELECT blake3 FROM blobs ORDER BY size").unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    #[test]
    fn a_blob_whose_file_cannot_be_removed_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = rusqlite::Connection::open(&opts.path).unwrap();
        let ids: Vec<String> = (1..=7)
            .map(|n| write_file(dir.path(), &vec![b'x'; n]).unwrap())
            .collect();
        let tx = c.transaction().unwrap();
        for (n, id) in (1..).zip(&ids) {
            register(&tx, id, kind::BUNDLE, n, "2026-01-01T00:00:00.000000Z").unwrap();
        }
        tx.commit().unwrap();
        let file = |n: usize| path(dir.path(), &ids[n]).unwrap();
        // One is named, one is lost already, and one can't be removed: a directory in its place.
        c.execute(
            "INSERT INTO bundle_version_blobs(blake3, bundle_id, first) VALUES (?1, 'b', 1)",
            [&ids[0]],
        )
        .unwrap();
        std::fs::remove_file(file(1)).unwrap();
        std::fs::remove_file(file(2)).unwrap();
        std::fs::create_dir(file(2)).unwrap();

        // A collection that can't commit has removed files, and only of blobs that nothing names.
        c.execute_batch(
            "CREATE TRIGGER fails BEFORE DELETE ON blobs WHEN old.size > 3 BEGIN SELECT RAISE(ABORT, 'x'); END",
        )
        .unwrap();
        assert!(collect(&mut c, dir.path(), &[kind::BUNDLE], None, 100).is_err());
        assert!(file(0).exists());
        c.execute_batch("DROP TRIGGER fails").unwrap();
        let rows: i64 = c
            .query_row("SELECT count(*) FROM blobs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 7, "all or none of the rows go");
        assert!((3..7).any(|n| !file(n).exists()));

        assert_eq!(collected(&mut c, dir.path()), [ids[0].clone(), ids[2].clone()]);
        assert!(file(0).exists() && (3..7).all(|n| !file(n).exists()));
        std::fs::remove_dir(file(2)).unwrap();
        std::fs::write(file(2), b"xxx").unwrap();
        assert_eq!(collected(&mut c, dir.path()), [ids[0].clone()]);
        assert!(file(0).exists() && !file(2).exists());
    }

    #[test]
    fn rewriting_a_blob_repairs_corruption_at_its_content_address() {
        let dir = tempfile::tempdir().unwrap();
        let good = b"record index";
        let id = write_file(dir.path(), good).unwrap();
        let blob = path(dir.path(), &id).unwrap();
        std::fs::write(&blob, b"wrong  index").unwrap();
        assert_eq!(write_file(dir.path(), good).unwrap(), id);
        assert_eq!(std::fs::read(blob).unwrap(), good);
    }

    #[test]
    fn rewriting_replaces_an_unreadable_blob_but_propagates_other_io_errors() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let good = b"record index";
        let id = write_file(dir.path(), good).unwrap();
        let blob = path(dir.path(), &id).unwrap();
        std::fs::write(&blob, b"wrong  index").unwrap();
        std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(write_file(dir.path(), good).unwrap(), id);
        assert_eq!(std::fs::read(&blob).unwrap(), good);

        std::fs::remove_file(&blob).unwrap();
        symlink(&blob, &blob).unwrap();
        assert!(write_file(dir.path(), good).is_err());
        assert_eq!(std::fs::read_link(&blob).unwrap(), blob);
    }

    /// A file already at a release's address is reused only when its bytes are the release's:
    /// one of the same length with other bytes is replaced from the verified source, and when
    /// the source does not verify either, nothing is reused.
    #[test]
    fn copy_in_verifies_a_cached_blob_before_reusing_it() {
        let d = tempfile::tempdir().unwrap();
        let good = b"release tarball bytes";
        let id = picket_api::ids::object_id(good);
        let src = d.path().join("src.tar");
        std::fs::write(&src, good).unwrap();
        let dst = path(d.path(), &id).unwrap();
        assert_eq!(copy_in(d.path(), &src, &id, 1 << 20).unwrap(), good.len() as u64);
        assert_eq!(std::fs::read(&dst).unwrap(), good);

        // Same length, other bytes: repaired.
        let bad = b"release tarball BYTES";
        assert_eq!(bad.len(), good.len());
        std::fs::write(&dst, bad).unwrap();
        assert_eq!(copy_in(d.path(), &src, &id, 1 << 20).unwrap(), good.len() as u64);
        assert_eq!(std::fs::read(&dst).unwrap(), good);

        // Other length: repaired too.
        std::fs::write(&dst, b"short").unwrap();
        assert_eq!(copy_in(d.path(), &src, &id, 1 << 20).unwrap(), good.len() as u64);
        assert_eq!(std::fs::read(&dst).unwrap(), good);

        // The cached file and the source are both wrong: refused, the cached file not reused.
        std::fs::write(&dst, bad).unwrap();
        std::fs::write(&src, bad).unwrap();
        assert!(copy_in(d.path(), &src, &id, 1 << 20).is_err());
        assert_eq!(std::fs::read_dir(d.path().join("staging")).unwrap().count(), 0);

        // A cached file past the bound is not hashed or reused.
        std::fs::write(&src, good).unwrap();
        std::fs::write(&dst, vec![0u8; 64]).unwrap();
        assert!(copy_in(d.path(), &src, &id, 32).is_ok());
        assert_eq!(std::fs::read(&dst).unwrap(), good);

        // An id that isn't an object id names no path.
        assert!(copy_in(d.path(), &src, "short", 1 << 20).is_err(), "short id");
        let traversal = format!("../../etc/passwd{}", "0".repeat(48));
        assert_eq!(traversal.len(), id.len());
        assert!(
            copy_in(d.path(), &src, &traversal, 1 << 20).is_err(),
            "traversal id"
        );
    }

    /// The directories a blob's durability needs, in the order they are synced.
    fn chain(data_dir: &Path, b3: &str) -> Vec<PathBuf> {
        let file = path(data_dir, b3).unwrap();
        vec![
            file.parent().unwrap().to_path_buf(),
            data_dir.join(BLOBS_DIR),
            data_dir.to_path_buf(),
        ]
    }

    /// A FIFO (or anything but a regular file) at a blob's path neither blocks the check nor is
    /// reused: it is replaced by the verified bytes.
    #[test]
    fn a_fifo_at_a_blob_path_does_not_block_and_is_replaced() {
        let d = tempfile::tempdir().unwrap();
        let good = b"bytes behind a fifo";
        let id = picket_api::ids::object_id(good);
        let blob = path(d.path(), &id).unwrap();
        let mkfifo = || {
            std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &blob,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
        };
        mkfifo();
        assert_eq!(write_file(d.path(), good).unwrap(), id);
        assert_eq!(std::fs::read(&blob).unwrap(), good);

        std::fs::remove_file(&blob).unwrap();
        mkfifo();
        let src = d.path().join("src");
        std::fs::write(&src, good).unwrap();
        assert_eq!(copy_in(d.path(), &src, &id, 1 << 20).unwrap(), good.len() as u64);
        assert_eq!(std::fs::read(&blob).unwrap(), good);
    }

    /// The check reads at most `max + 1` bytes whatever the input holds, and returns the count
    /// it hashed.
    #[test]
    fn the_existing_blob_check_reads_a_bounded_input() {
        let zeros = vec![0u8; 100];
        let id = picket_api::ids::object_id(&zeros);
        assert_eq!(hash_at_most(&zeros[..], &id, 100).unwrap(), Some(100));
        assert_eq!(hash_at_most(&zeros[..], &id, 99).unwrap(), None);
        // An input that never ends (a file that keeps growing) stops at the bound.
        assert_eq!(hash_at_most(std::io::repeat(0), &id, 1 << 20).unwrap(), None);
        assert_eq!(hash_at_most(&zeros[..50], &id, 100).unwrap(), None);
    }

    /// Every way a blob file is handed back syncs its directories through the data root, also
    /// when the file was already there: one another writer renamed in without syncing yet.
    #[test]
    fn a_reused_blob_is_made_durable_through_the_data_root() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        let plain = b"plain bytes";
        let id = picket_api::ids::object_id(plain);
        let blob = path(d.path(), &id).unwrap();
        // Another writer's rename, its sync not done.
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(&blob, plain).unwrap();
        // The first file made durable in a prefix syncs the whole chain; later ones the prefix.
        // The first in a prefix also syncs `blobs/`, and the very first the data directory.
        let mut seen = std::collections::HashSet::new();
        let mut expect = |b3: &str| {
            let c = chain(d.path(), b3);
            let first = seen.is_empty();
            match (seen.insert(c[0].clone()), first) {
                (true, true) => c,
                (true, false) => c[..2].to_vec(),
                (false, _) => c[..1].to_vec(),
            }
        };
        fsync_hook::take();
        assert_eq!(write_file(d.path(), plain).unwrap(), id);
        assert_eq!(fsync_hook::take(), expect(&id), "write_file");
        let src = d.path().join("src");
        std::fs::write(&src, plain).unwrap();
        copy_in(d.path(), &src, &id, 1 << 20).unwrap();
        assert_eq!(fsync_hook::take(), expect(&id), "copy_in");
        put(&tx, jiff::Timestamp::now(), d.path(), kind::BUNDLE, plain).unwrap();
        assert_eq!(fsync_hook::take(), expect(&id), "put");
        // A feed file whose gzip form is there.
        let text = b"||a.example^\n";
        let t3 = put(&tx, jiff::Timestamp::now(), d.path(), kind::DOWNLOAD, text).unwrap();
        assert_eq!(fsync_hook::take(), expect(&t3), "put, new");
        put(&tx, jiff::Timestamp::now(), d.path(), kind::DOWNLOAD, text).unwrap();
        assert_eq!(fsync_hook::take(), expect(&t3), "put, reused");
    }

    /// CodeRabbit review: a store replaced under the same path (a second start in this process
    /// after a recovery installed another `blobs/`) has its entries synced again once forgotten.
    #[test]
    fn a_replaced_store_is_synced_again_after_a_start_forgets_it() {
        let d = tempfile::tempdir().unwrap();
        let first = b"first store";
        let id = write_file(d.path(), first).unwrap();
        fsync_hook::take();
        // Replaced, as an installation replaces it, the same prefix directory recreated.
        std::fs::remove_dir_all(d.path().join(BLOBS_DIR)).unwrap();
        forget_durable(d.path());
        assert_eq!(write_file(d.path(), first).unwrap(), id);
        assert_eq!(fsync_hook::take(), chain(d.path(), &id), "the whole chain again");
    }

    /// A sync that fails after the rename fails the write; the retry finds the file in place and
    /// syncs it before handing it back.
    #[test]
    fn a_retry_after_a_failed_sync_makes_the_blob_durable() {
        let bytes = b"synced on retry";
        let id = picket_api::ids::object_id(bytes);
        for at in 0..3 {
            let d = tempfile::tempdir().unwrap();
            let blob = path(d.path(), &id).unwrap();
            let failing = chain(d.path(), &id)[at].clone();
            fsync_hook::take();
            fsync_hook::fail_next(&failing);
            assert!(write_file(d.path(), bytes).is_err(), "{}", failing.display());
            assert!(blob.try_exists().unwrap(), "renamed before the sync failed");
            fsync_hook::take();
            assert_eq!(write_file(d.path(), bytes).unwrap(), id);
            assert_eq!(fsync_hook::take(), chain(d.path(), &id), "{}", failing.display());
        }
    }

    /// Writers of the same bytes at once: each syncs the file's entry itself before it returns,
    /// the one that finds the other's file as well as the one that renamed it in.
    #[test]
    fn concurrent_writers_of_one_blob_each_make_it_durable() {
        let d = tempfile::tempdir().unwrap();
        let bytes = b"written twice at once".to_vec();
        let id = picket_api::ids::object_id(&bytes);
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        let got = write_file(d.path(), &bytes).unwrap();
                        (got, fsync_hook::take())
                    })
                })
                .collect();
            // Each syncs the file's entry itself; the prefix's and `blobs/`'s entries were synced
            // (by one of them) before any returned.
            let full = chain(d.path(), &id);
            let mut all = Vec::new();
            for h in handles {
                let (got, synced) = h.join().unwrap();
                assert_eq!(got, id);
                assert_eq!(synced[0], full[0]);
                all.extend(synced);
            }
            assert!(full.iter().all(|dir| all.contains(dir)), "{all:?}");
        });
        assert_eq!(std::fs::read(path(d.path(), &id).unwrap()).unwrap(), bytes);
    }

    /// The sweep's walk returns every store file once, never more than a batch at a time.
    #[test]
    fn the_blob_walk_is_batched() {
        let d = tempfile::tempdir().unwrap();
        let mut want = Vec::new();
        for i in 0..40u32 {
            want.push(write_file(d.path(), format!("blob {i}").as_bytes()).unwrap());
        }
        // Not blob files: skipped.
        let root = d.path().join(BLOBS_DIR);
        std::fs::write(root.join("stray"), b"x").unwrap();
        std::fs::create_dir_all(root.join("zz")).unwrap();
        std::fs::write(root.join("zz").join(&want[0]), b"x").unwrap();
        let mut walk = BlobFiles::new(&root);
        let mut got = Vec::new();
        loop {
            let batch = walk.next_batch(3);
            assert!(batch.len() <= 3);
            if batch.is_empty() {
                break;
            }
            got.extend(batch.into_iter().map(|(b3, _)| b3));
        }
        got.sort();
        want.sort();
        assert_eq!(got, want);
        assert!(BlobFiles::new(&d.path().join("missing")).next_batch(3).is_empty());
    }

    /// The start sweep removes, batch by batch, every file no row names and keeps the others.
    #[tokio::test]
    async fn the_start_sweep_works_in_batches() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut named = Vec::new();
        {
            let mut c = crate::db::open_connection(&opts, 1024).unwrap();
            let tx = c.transaction().unwrap();
            for i in 0..9u32 {
                named.push(
                    put(
                        &tx,
                        jiff::Timestamp::now(),
                        d.path(),
                        kind::BUNDLE,
                        format!("named {i}").as_bytes(),
                    )
                    .unwrap(),
                );
            }
            tx.commit().unwrap();
        }
        let mut unnamed = Vec::new();
        for i in 0..11u32 {
            unnamed.push(write_file(d.path(), format!("unnamed {i}").as_bytes()).unwrap());
        }
        let db = crate::db::Db::open(opts).unwrap();
        let lock = std::sync::Arc::new(crate::instance::lock_data_dir(d.path()).unwrap());
        assert_eq!(
            sweep_in_batches(&db, d.path(), 4, lock.clone(), Sweep)
                .await
                .unwrap(),
            11
        );
        for b in &named {
            assert!(path(d.path(), b).unwrap().exists());
        }
        for b in &unnamed {
            assert!(!path(d.path(), b).unwrap().exists());
        }
        assert_eq!(sweep_in_batches(&db, d.path(), 4, lock, Sweep).await.unwrap(), 0);
    }

    /// Pauses the sweep at one step until released.
    #[derive(Clone)]
    struct PauseAt {
        step: SweepStep,
        started: std::sync::mpsc::Sender<()>,
        release: std::sync::Arc<std::sync::Mutex<std::sync::mpsc::Receiver<()>>>,
    }

    impl SweepSteps for PauseAt {
        fn begin(&self, step: SweepStep) {
            if step == self.step {
                self.started.send(()).unwrap();
                self.release.lock().unwrap().recv().unwrap();
            }
        }
    }

    /// A start cancelled while the sweep runs a detached step (the store's directory opened, a
    /// batch looked up in the rows, a batch removed) keeps the data directory locked until that
    /// step ends: a later start can't take the directory (and commit the same blob) while a
    /// lookup or removal decided before it is still under way.
    #[tokio::test]
    async fn a_cancelled_sweep_keeps_the_lock_until_its_detached_step_ends() {
        use std::sync::{Arc, Mutex, mpsc};
        for step in [SweepStep::Open, SweepStep::Lookup, SweepStep::Remove] {
            let d = tempfile::tempdir().unwrap();
            let opts = crate::db::DbOptions::core(d.path());
            crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
            let unnamed: Vec<String> = (0..3u32)
                .map(|i| write_file(d.path(), format!("unnamed {i}").as_bytes()).unwrap())
                .collect();
            let db = crate::db::Db::open(opts).unwrap();
            let lock = Arc::new(crate::instance::lock_data_dir(d.path()).unwrap());
            let (started, started_rx) = mpsc::channel::<()>();
            let (release_tx, release) = mpsc::channel::<()>();
            let pause = PauseAt {
                step,
                started,
                release: Arc::new(Mutex::new(release)),
            };
            let dir = d.path().to_path_buf();
            let start = tokio::spawn(async move { sweep_in_batches(&db, &dir, 1024, lock, pause).await });
            tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
                .await
                .unwrap();
            start.abort();
            assert!(start.await.unwrap_err().is_cancelled(), "{step:?}");
            let busy = crate::instance::lock_data_dir(d.path()).unwrap_err();
            assert_eq!(
                busy.code,
                crate::error::EXIT_IN_USE,
                "{step:?}: the detached step holds it"
            );
            for b in &unnamed {
                assert!(
                    path(d.path(), b).unwrap().try_exists().unwrap(),
                    "{step:?}: not removed yet"
                );
            }

            release_tx.send(()).unwrap();
            let mut free = None;
            for _ in 0..500 {
                if let Ok(l) = crate::instance::lock_data_dir(d.path()) {
                    free = Some(l);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(free.is_some(), "{step:?}: the lock goes once the step has ended");
            let gone = step == SweepStep::Remove;
            for b in &unnamed {
                assert_eq!(
                    !path(d.path(), b).unwrap().try_exists().unwrap(),
                    gone,
                    "{step:?}: a removal under way finishes before the lock goes; no later step runs"
                );
            }
        }
    }

    #[test]
    fn put_and_read_leave_no_temporary_file() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        let b3 = put(
            &tx,
            jiff::Timestamp::now(),
            d.path(),
            kind::MANUAL_FILE,
            b"||a.example^\n",
        )
        .unwrap();
        assert_eq!(
            put(
                &tx,
                jiff::Timestamp::now(),
                d.path(),
                kind::MANUAL_FILE,
                b"||a.example^\n"
            )
            .unwrap(),
            b3
        );
        assert_eq!(read(&tx, d.path(), &b3).unwrap().unwrap(), b"||a.example^\n");
        let fan = d.path().join(BLOBS_DIR).join(&b3[..2]);
        assert_eq!(std::fs::read_dir(fan).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(d.path().join("staging")).unwrap().count(), 0);
    }

    /// A feed file is stored gzip under its text's hash and read back as its text, whichever
    /// way it came in; a blob of another kind stays the plain file.
    #[test]
    fn a_feed_file_is_stored_gzip_and_read_as_text() {
        use std::io::Read;
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        let text = "||a.example^\n".repeat(500);
        let b3 = put(
            &tx,
            jiff::Timestamp::now(),
            d.path(),
            kind::DOWNLOAD,
            text.as_bytes(),
        )
        .unwrap();
        assert_eq!(b3, picket_api::ids::object_id(text.as_bytes()));
        assert!(!path(d.path(), &b3).unwrap().exists());
        let stored = std::fs::metadata(gz_path(d.path(), &b3).unwrap()).unwrap().len();
        assert!(stored < text.len() as u64 / 10, "{stored} bytes stored");
        assert_eq!(info(&tx, &b3).unwrap().unwrap().1, text.len() as u64);
        assert_eq!(read(&tx, d.path(), &b3).unwrap().unwrap(), text.as_bytes());
        let mut back = String::new();
        open_text(d.path(), &b3)
            .unwrap()
            .read_to_string(&mut back)
            .unwrap();
        assert_eq!(back, text);

        // The same bytes under another kind first: the plain file serves both.
        let plain = put(&tx, jiff::Timestamp::now(), d.path(), kind::BUNDLE, b"same bytes").unwrap();
        assert_eq!(
            put(
                &tx,
                jiff::Timestamp::now(),
                d.path(),
                kind::DOWNLOAD,
                b"same bytes"
            )
            .unwrap(),
            plain
        );
        assert!(path(d.path(), &plain).unwrap().exists());
        assert!(!gz_path(d.path(), &plain).unwrap().exists());
        let mut back = Vec::new();
        open_text(d.path(), &plain)
            .unwrap()
            .read_to_end(&mut back)
            .unwrap();
        assert_eq!(back, b"same bytes");

        remove_files(d.path(), &b3).unwrap();
        assert!(!has_text(d.path(), &b3));
    }

    #[test]
    fn try_has_text_propagates_fs_errors() {
        let d = tempfile::tempdir().unwrap();
        let b3 = picket_api::ids::object_id(b"loop");
        let gz = gz_path(d.path(), &b3).unwrap();
        std::fs::create_dir_all(gz.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&gz, &gz).unwrap();
        assert!(
            try_has_text(d.path(), &b3).is_err(),
            "symlink loop must surface as Err rather than pretending the blob is absent"
        );
    }

    fn staged(data_dir: &Path) -> Vec<std::ffi::OsString> {
        let left = std::fs::read_dir(data_dir.join("staging")).unwrap();
        left.map(|f| f.unwrap().file_name()).collect()
    }

    /// A limit on the size of a file stands for the full disk. It is the whole process's, and each test has one of
    /// its own.
    #[tokio::test]
    async fn a_blob_that_there_is_no_room_for_leaves_no_file() {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        // Without a handler SIGXFSZ ends the process, and the write returns no error.
        let size_exceeded = rustix::process::Signal::XFSZ.as_raw();
        let _handled =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::from_raw(size_exceeded)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let saved = getrlimit(Resource::Fsize);
        let current = Some(64 << 10);
        setrlimit(Resource::Fsize, Rlimit { current, ..saved }).unwrap();
        let written = write_file(dir.path(), &vec![b'x'; 1 << 20]);
        setrlimit(Resource::Fsize, saved).unwrap();
        written.unwrap_err();
        assert_eq!(staged(dir.path()), [""; 0]);
    }

    /// Nor does one whose folder can't be made, as a full disk has no room for that either.
    #[test]
    fn a_blob_without_a_folder_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let b3 = picket_api::ids::object_id(b"a blob");
        let dst = path(dir.path(), &b3).unwrap();
        std::fs::create_dir(dir.path().join(BLOBS_DIR)).unwrap();
        std::fs::write(dst.parent().unwrap(), "in its place").unwrap();
        let staging = dir.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("blob.tmp"), "a blob").unwrap();
        place(dir.path(), &b3, &staging.join("blob.tmp"), &dst).unwrap_err();
        assert_eq!(staged(dir.path()), [""; 0]);
    }
}

/// Adopt a verified feed file in the same writer turn that registers its blob. A staged file
/// is compressed before that turn ([`picket_download::StagedFile::compressed`]): the writer
/// only renames, and refuses one that wasn't. A stored copy is kept only when its text hashes to
/// the file's ([`text_matches`]); a damaged one is replaced by the verified staged file.
pub fn store_staged(data_dir: &Path, file: &mut picket_download::StagedFile) -> Result<()> {
    let size = file.size();
    file.publish(|id, path| {
        if text_matches(data_dir, id, size) {
            make_durable(data_dir, id)
        } else {
            place_text(data_dir, id, path)
        }
    })
}
#[cfg(test)]
mod staging_tests {
    use picket_download::ctx::stage_sync_in;
    /// A staged feed file, compressed ahead, becomes the store's gzip form and leaves nothing
    /// in `staging/`; one that is dropped takes its gzip form along. One not compressed ahead is
    /// refused (the writer never compresses, #136): nothing is placed.
    #[tokio::test]
    async fn a_staged_file_is_stored_gzip() {
        use std::io::Read;
        let d = tempfile::tempdir().unwrap();
        let staging = d.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let stage = |text: &'static str| {
            let mut w = stage_sync_in(&staging, "f", 1 << 20).unwrap();
            w.write(text.as_bytes()).unwrap();
            w.finish().unwrap()
        };
        let read = |b3: &str| {
            let mut s = String::new();
            crate::blobs::open_text(d.path(), b3)
                .unwrap()
                .read_to_string(&mut s)
                .unwrap();
            s
        };
        let left = || std::fs::read_dir(&staging).unwrap().count();

        let mut f = stage("||a.example^\n").compressed().await.unwrap();
        assert_eq!(left(), 2, "the file and its gzip form");
        super::store_staged(d.path(), &mut f).unwrap();
        assert_eq!(read(f.blake3()), "||a.example^\n");
        assert!(!crate::blobs::path(d.path(), f.blake3()).unwrap().exists());
        assert_eq!(left(), 0);

        // The same bytes again: the store keeps its file.
        let mut again = stage("||a.example^\n").compressed().await.unwrap();
        super::store_staged(d.path(), &mut again).unwrap();
        assert_eq!(left(), 0);

        // A stored copy whose text is damaged (other text, or not gzip at all) is replaced by
        // the verified staged file of the same bytes (#278).
        let gz = crate::blobs::gz_path(d.path(), f.blake3()).unwrap();
        let other_text = {
            use std::io::Write;
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(b"||z.example^\n").unwrap();
            e.finish().unwrap()
        };
        for damaged in [other_text, b"not gzip".to_vec()] {
            std::fs::write(&gz, damaged).unwrap();
            let mut repair = stage("||a.example^\n").compressed().await.unwrap();
            super::store_staged(d.path(), &mut repair).unwrap();
            assert_eq!(read(f.blake3()), "||a.example^\n");
            assert_eq!(left(), 0);
        }

        // Not compressed ahead: refused, and nothing reaches the store.
        let mut g = stage("||b.example^\n");
        assert!(super::store_staged(d.path(), &mut g).is_err());
        assert!(!crate::blobs::try_has_text(d.path(), g.blake3()).unwrap());
        assert_eq!(left(), 1, "only the staged file, never its gzip form");
        drop(g);
        assert_eq!(left(), 0);

        let h = stage("||c.example^\n").compressed().await.unwrap();
        drop(h);
        assert_eq!(left(), 0, "a dropped file takes its gzip form along");
    }
}
