//! The content-addressed blob store `blobs/<b3[0:2]>/<blake3>` (storage.md §1–§3): immutable,
//! deduplicated by hash, registered in the `blobs` table with a kind and a refcount.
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
//! (`edge_api::objects`). Bundle blobs are written by the compiler outside the writer
//! ([`write_file`]), then registered with the version that names them ([`register_named`]);
//! `lookups::verdict_sets` registers verdict-set heads, bases and deltas the same way. Edge
//! releases are copied in at start ([`copy_in`], `edges::releases`).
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
//! before the commit that would have registered it (a compiler's or verdict set's build, an edge
//! release's registration); its run's own cleanup never came, and a later
//! one need not name the same bytes (a core upgraded after such a crash offers another release).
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
/// names (module docs): what a collector of those kinds may delete, in its transaction, removing
/// their files after its commit while still in the writer's turn, so no registration can come
/// in between.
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

/// True when the store holds feed file `b3`, in either form.
pub fn has_text(data_dir: &Path, b3: &str) -> bool {
    try_has_text(data_dir, b3).unwrap_or(false)
}

/// Error attached to an `io::Error` (`ErrorKind::InvalidData`) when a blob's decoded bytes do not
/// match its expected BLAKE3 object id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestMismatch {
    pub expected: String,
    pub actual: String,
}

impl std::fmt::Display for DigestMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "blob {} fails its hash check", self.expected)
    }
}

impl std::error::Error for DigestMismatch {}

enum TextKind<R: std::io::Read = std::fs::File> {
    Gz(Box<flate2::bufread::MultiGzDecoder<std::io::BufReader<R>>>),
    Plain(R),
}

/// The text of a feed file being read ([`open_text`]).
///
/// Hashes decoded bytes as they are read and verifies their BLAKE3 digest against the expected
/// object id at EOF. Once verified, the reader stays at EOF.
pub struct Text<R: std::io::Read = std::fs::File> {
    kind: TextKind<R>,
    expected: String,
    hasher: blake3::Hasher,
    verified: bool,
}

impl<R: std::io::Read> Text<R> {
    fn new(kind: TextKind<R>, expected: &str) -> Self {
        Self {
            kind,
            expected: expected.to_string(),
            hasher: blake3::Hasher::new(),
            verified: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_reader(reader: R, gzip: bool, expected: &str) -> Self {
        let kind = if gzip {
            TextKind::Gz(Box::new(flate2::bufread::MultiGzDecoder::new(
                std::io::BufReader::with_capacity(64 * 1024, reader),
            )))
        } else {
            TextKind::Plain(reader)
        };
        Self::new(kind, expected)
    }

    /// True once the reader has reached EOF and its decoded bytes matched the expected digest.
    pub fn is_verified(&self) -> bool {
        self.verified
    }

    /// Exact decoded byte count once the reader has reached EOF and matched the expected digest.
    pub fn verified_size(&self) -> Option<u64> {
        self.verified.then(|| self.hasher.count())
    }
}

impl<R: std::io::Read> std::io::Read for Text<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.verified {
            return Ok(0);
        }
        let n = match &mut self.kind {
            TextKind::Gz(r) => r.read(buf)?,
            TextKind::Plain(r) => r.read(buf)?,
        };
        if n > 0 {
            self.hasher.update(&buf[..n]);
            return Ok(n);
        }
        let actual = self.hasher.finalize().to_hex();
        if actual.as_str() != self.expected {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                DigestMismatch {
                    expected: self.expected.clone(),
                    actual: actual.to_string(),
                },
            ));
        }
        self.verified = true;
        Ok(0)
    }
}

/// Opens feed file `b3` for reading its text (module docs).
pub fn open_text(data_dir: &Path, b3: &str) -> std::io::Result<Text> {
    open_text_with(data_dir, b3, |f| f)
}

/// Opens feed file `b3` for reading its text, wrapping the underlying file before any gzip
/// decompression so callers can meter and cancel compressed input reads.
pub fn open_text_with<R, F>(data_dir: &Path, b3: &str, wrap: F) -> std::io::Result<Text<R>>
where
    R: std::io::Read,
    F: FnOnce(std::fs::File) -> R,
{
    let gz = gz_path(data_dir, b3).map_err(std::io::Error::other)?;
    let kind = match open_regular_file(&gz) {
        Ok(f) => TextKind::Gz(Box::new(flate2::bufread::MultiGzDecoder::new(
            std::io::BufReader::with_capacity(64 * 1024, wrap(f)),
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => TextKind::Plain(wrap(open_regular_file(
            &path(data_dir, b3).map_err(std::io::Error::other)?,
        )?)),
        Err(e) => return Err(e),
    };
    Ok(Text::new(kind, b3))
}

/// Raw-byte bounded reader for stored blob files (caps compressed input independently of decoded
/// output so multi-member gzip streams cannot spin on large corrupt inputs).
pub(crate) struct BoundedRaw {
    inner: std::fs::File,
    read: u64,
    limit: u64,
    exceeded: bool,
}

impl std::io::Read for BoundedRaw {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.exceeded && !buf.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "blob exceeds compressed input bound",
            ));
        }
        let n = self.inner.read(buf)?;
        self.read = self.read.saturating_add(n as u64);
        if self.read > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "blob exceeds compressed input bound",
            ));
        }
        Ok(n)
    }
}

/// Opens feed file `b3` for reading its text with an explicit upper bound on raw file bytes read.
pub(crate) fn open_bounded_text(
    data_dir: &Path,
    b3: &str,
    raw_limit: u64,
) -> std::io::Result<Text<BoundedRaw>> {
    open_text_with(data_dir, b3, |inner| BoundedRaw {
        inner,
        read: 0,
        limit: raw_limit,
        exceeded: false,
    })
}

/// Upper bound on raw gzip bytes read when verifying a blob expected to decode to at most
/// `max_decoded` bytes. Generous enough for incompressible stored blocks and multi-member small
/// files while bounding raw work on empty-member gzip floods or oversized corrupt streams.
pub(crate) fn raw_gzip_cap(max_decoded: u64) -> u64 {
    max_decoded.saturating_mul(2).saturating_add(64 * 1024)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl FileIdentity {
    fn from_metadata(m: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime_sec: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
        }
    }
}

/// Verified state of one blob representation (`<b3>.gz` or `<b3>`) on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RepState {
    Missing,
    Valid(FileIdentity),
    Corrupt(FileIdentity),
    /// Exceeded a heuristic verification cap before EOF (inconclusive: neither verified nor proven corrupt).
    OverLimit(FileIdentity),
}

/// Independently inspected state of both `<b3>.gz` and `<b3>` on disk, carrying file identities
/// so the SQLite writer can validate that neither representation changed before adoption without
/// re-running decode/hash scans on the writer thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TextPlan {
    pub gz: RepState,
    pub plain: RepState,
    /// Verified decoded byte count from an intact representation on disk, if any.
    pub verified_size: Option<u64>,
}

impl TextPlan {
    pub(crate) fn needs_gz(self) -> bool {
        matches!(
            (self.gz, self.plain),
            (RepState::Missing, RepState::Missing) | (RepState::Corrupt(_), _)
        )
    }

    pub(crate) fn needs_plain(self) -> bool {
        matches!(self.plain, RepState::Corrupt(_))
    }

    pub(crate) fn needs_write(self) -> bool {
        self.needs_gz() || self.needs_plain()
    }

    pub(crate) fn is_over_limit(self) -> bool {
        matches!(self.gz, RepState::OverLimit(_)) || matches!(self.plain, RepState::OverLimit(_))
    }
}

/// Maximum number of off-writer inspect/prepare retries when a blob representation changes
/// concurrently before the SQLite writer turn adopts it.
pub(crate) const MAX_ADOPT_RETRIES: usize = 4;

#[derive(Debug)]
pub(crate) enum AdoptError {
    /// Either `<b3>.gz` or `<b3>` changed on disk after off-writer inspection; re-inspect off the
    /// SQLite writer thread and retry.
    Changed,
    Other(anyhow::Error),
}

#[derive(Debug)]
enum VerifyError {
    Digest(std::io::Error),
    Corrupt(std::io::Error),
    TooLarge(std::io::Error),
    Io(std::io::Error),
    SinkIo(std::io::Error),
}

/// Wraps the raw underlying reader to distinguish genuine OS/filesystem I/O errors from gzip
/// decoder errors and to bound raw compressed bytes read during verification.
struct TrackIo<R> {
    inner: R,
    raw_read: u64,
    raw_limit: Option<u64>,
    io_failed: std::rc::Rc<std::cell::Cell<bool>>,
    raw_exceeded: std::rc::Rc<std::cell::Cell<bool>>,
}

impl<R: std::io::Read> std::io::Read for TrackIo<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.inner.read(buf) {
                Ok(0) => return Ok(0),
                Ok(n) => {
                    self.raw_read = self.raw_read.saturating_add(n as u64);
                    if self.raw_limit.is_some_and(|limit| self.raw_read > limit) {
                        self.raw_exceeded.set(true);
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "blob exceeds raw size bound",
                        ));
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.io_failed.set(true);
                    return Err(e);
                }
            }
        }
    }
}

fn digest_err(b3: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        DigestMismatch {
            expected: b3.to_string(),
            actual: String::new(),
        },
    )
}

#[cfg(test)]
fn verify_text_reader<R: std::io::Read>(
    inner: R,
    gzip: bool,
    b3: &str,
    max_decoded: Option<u64>,
) -> std::result::Result<u64, VerifyError> {
    verify_text_reader_into(inner, gzip, b3, max_decoded, None::<&mut std::io::Sink>)
}

fn verify_text_reader_into<R: std::io::Read, W: std::io::Write>(
    inner: R,
    gzip: bool,
    b3: &str,
    max_decoded: Option<u64>,
    mut sink: Option<&mut W>,
) -> std::result::Result<u64, VerifyError> {
    use std::cell::Cell;
    use std::io::Read;
    use std::rc::Rc;

    let io_failed = Rc::new(Cell::new(false));
    let raw_exceeded = Rc::new(Cell::new(false));
    let raw_limit = max_decoded.map(|limit| if gzip { raw_gzip_cap(limit) } else { limit });
    let tracked = TrackIo {
        inner,
        raw_read: 0,
        raw_limit,
        io_failed: io_failed.clone(),
        raw_exceeded: raw_exceeded.clone(),
    };
    let kind = if gzip {
        TextKind::Gz(Box::new(flate2::bufread::MultiGzDecoder::new(
            std::io::BufReader::with_capacity(64 * 1024, tracked),
        )))
    } else {
        TextKind::Plain(tracked)
    };
    let mut reader = Text::new(kind, b3);
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => {
                if let Some(w) = sink.as_deref_mut() {
                    w.flush().map_err(VerifyError::SinkIo)?;
                }
                return Ok(total);
            }
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if max_decoded.is_some_and(|limit| total > limit) {
                    return Err(VerifyError::TooLarge(digest_err(b3)));
                }
                if let Some(w) = sink.as_deref_mut() {
                    w.write_all(&buf[..n]).map_err(VerifyError::SinkIo)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(classify_verify_err(
                    e,
                    gzip,
                    b3,
                    io_failed.get(),
                    raw_exceeded.get(),
                ));
            }
        }
    }
}

fn classify_verify_err(
    e: std::io::Error,
    gzip: bool,
    b3: &str,
    io_failed: bool,
    raw_exceeded: bool,
) -> VerifyError {
    if io_failed {
        return VerifyError::Io(e);
    }
    if raw_exceeded {
        return VerifyError::TooLarge(digest_err(b3));
    }
    if e.get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<DigestMismatch>)
    {
        return VerifyError::Digest(e);
    }
    if gzip
        && matches!(
            e.kind(),
            std::io::ErrorKind::InvalidData
                | std::io::ErrorKind::InvalidInput
                | std::io::ErrorKind::UnexpectedEof
        )
    {
        return VerifyError::Corrupt(e);
    }
    VerifyError::Io(e)
}

fn verify_text_file(
    file: &mut std::fs::File,
    gzip: bool,
    b3: &str,
    max_decoded: Option<u64>,
) -> std::result::Result<u64, VerifyError> {
    verify_text_file_into(file, gzip, b3, max_decoded, None::<&mut std::io::Sink>)
}

fn verify_text_file_into<W: std::io::Write>(
    file: &mut std::fs::File,
    gzip: bool,
    b3: &str,
    max_decoded: Option<u64>,
    sink: Option<&mut W>,
) -> std::result::Result<u64, VerifyError> {
    let meta = file.metadata().map_err(VerifyError::Io)?;
    if !meta.is_file() {
        return Err(VerifyError::Io(non_regular_file_error(&meta)));
    }
    if let Some(limit) = max_decoded {
        let raw_cap = if gzip { raw_gzip_cap(limit) } else { limit };
        if meta.len() > raw_cap {
            return Err(VerifyError::TooLarge(digest_err(b3)));
        }
    }
    verify_text_reader_into(file, gzip, b3, max_decoded, sink)
}

fn non_regular_file_error(meta: &std::fs::Metadata) -> std::io::Error {
    if meta.is_dir() {
        std::io::Error::from(std::io::ErrorKind::IsADirectory)
    } else {
        std::io::Error::other("blob path is not a regular file")
    }
}

/// Opens `path` with `O_NONBLOCK` so a FIFO or device node never blocks the caller before
/// descriptor metadata confirms it is a regular file.
fn open_regular_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(non_regular_file_error(&meta));
    }
    Ok(file)
}

fn inspect_one_rep(
    path: &Path,
    gzip: bool,
    b3: &str,
    max_decoded: Option<u64>,
    exact_limit: bool,
) -> Result<(RepState, Option<u64>)> {
    for _ in 0..3 {
        let mut f = match open_regular_file(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((RepState::Missing, None)),
            Err(e) => return Err(e.into()),
        };
        let id_before = FileIdentity::from_metadata(&f.metadata()?);
        match verify_text_file(&mut f, gzip, b3, max_decoded) {
            Ok(size) => {
                let id_after = FileIdentity::from_metadata(&f.metadata()?);
                if id_after == id_before {
                    return Ok((RepState::Valid(id_after), Some(size)));
                }
            }
            Err(VerifyError::Digest(_) | VerifyError::Corrupt(_)) => {
                let id_after = FileIdentity::from_metadata(&f.metadata()?);
                return Ok((RepState::Corrupt(id_after), None));
            }
            Err(VerifyError::TooLarge(_)) => {
                let id_after = FileIdentity::from_metadata(&f.metadata()?);
                let state = if exact_limit {
                    RepState::Corrupt(id_after)
                } else {
                    RepState::OverLimit(id_after)
                };
                return Ok((state, None));
            }
            Err(VerifyError::Io(e) | VerifyError::SinkIo(e)) => return Err(e.into()),
        }
    }
    bail!(
        "blob file {} changed repeatedly during verification",
        path.display()
    )
}

/// Independently inspects both `<b3>.gz` and `<b3>` on disk, bounding both raw and decoded work
/// and propagating actual filesystem I/O errors distinctly from invalid gzip, digest mismatch, or
/// heuristic size-limit cutoffs.
pub(crate) fn inspect_text_plan(data_dir: &Path, b3: &str, max_decoded: Option<u64>) -> Result<TextPlan> {
    let gz_p = gz_path(data_dir, b3)?;
    let plain_p = path(data_dir, b3)?;
    let (mut gz, mut gz_size) = inspect_one_rep(&gz_p, true, b3, max_decoded, false)?;
    let (mut plain, mut plain_size) = inspect_one_rep(&plain_p, false, b3, max_decoded, false)?;
    // If one representation verified against `b3`, we now know the exact decoded size of `b3`:
    // re-inspect any heuristic `OverLimit` counterpart under the exact-size policy so a valid
    // preferred copy is kept while an oversized corrupt copy is classified `Corrupt` for repair.
    if let Some(size) = plain_size
        && matches!(gz, RepState::OverLimit(_))
    {
        (gz, gz_size) = inspect_one_rep(&gz_p, true, b3, Some(size), true)?;
    } else if let Some(size) = gz_size
        && matches!(plain, RepState::OverLimit(_))
    {
        (plain, plain_size) = inspect_one_rep(&plain_p, false, b3, Some(size), true)?;
    }
    Ok(TextPlan {
        gz,
        plain,
        verified_size: gz_size.or(plain_size),
    })
}

/// Inspects both `<b3>.gz` and `<b3>` when the exact decoded size of `b3` is known (so any
/// representation exceeding `exact_decoded` or `raw_gzip_cap(exact_decoded)` is proven `Corrupt`
/// and eligible for repair).
fn inspect_text_plan_exact(data_dir: &Path, b3: &str, exact_decoded: u64) -> Result<TextPlan> {
    let exact = Some(exact_decoded);
    let (gz, gz_size) = inspect_one_rep(&gz_path(data_dir, b3)?, true, b3, exact, true)?;
    let (plain, plain_size) = inspect_one_rep(&path(data_dir, b3)?, false, b3, exact, true)?;
    Ok(TextPlan {
        gz,
        plain,
        verified_size: gz_size.or(plain_size),
    })
}

/// Prepares `file` off the SQLite writer thread: inspects both `<b3>.gz` and `<b3>` (using the
/// known exact decoded size of `file`) and pre-compresses `file` only when the gzip representation
/// must be written or repaired.
pub(crate) fn prepare_staged_text(
    data_dir: &Path,
    file: &mut picket_download::StagedFile,
) -> Result<TextPlan> {
    let plan = inspect_text_plan_exact(data_dir, file.blake3(), file.size())?;
    if plan.needs_gz() {
        file.compress()?;
    }
    Ok(plan)
}

/// True when neither `<b3>.gz` nor `<b3>` changed file identity since `plan` was inspected.
pub(crate) fn text_plan_unchanged(data_dir: &Path, b3: &str, plan: &TextPlan) -> Result<bool> {
    Ok(identity_matches(&gz_path(data_dir, b3)?, plan.gz)?
        && identity_matches(&path(data_dir, b3)?, plan.plain)?)
}

/// Stages a fresh [`picket_download::StagedFile`] from whichever representation in `plan`
/// verified intact on disk, verifying its BLAKE3 digest while copying so a partial repair can
/// complete the missing or corrupt counterpart off the SQLite writer thread.
pub(crate) fn stage_verified_from_surviving(
    data_dir: &Path,
    staging: &Path,
    feed: &str,
    b3: &str,
    plan: &TextPlan,
    max_decoded: u64,
) -> Result<Option<picket_download::StagedFile>> {
    let (rep_path, gzip) = if matches!(plan.gz, RepState::Valid(_)) {
        (gz_path(data_dir, b3)?, true)
    } else if matches!(plan.plain, RepState::Valid(_)) {
        (path(data_dir, b3)?, false)
    } else {
        return Ok(None);
    };
    let mut src = match open_regular_file(&rep_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    struct StagedSink(picket_download::ctx::SyncStageWriter);
    impl std::io::Write for StagedSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.write(buf).map_err(std::io::Error::other)?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut sink = StagedSink(picket_download::ctx::stage_sync_in(staging, feed, max_decoded)?);
    match verify_text_file_into(&mut src, gzip, b3, Some(max_decoded), Some(&mut sink)) {
        Ok(_) => {
            let staged = sink.0.finish()?;
            if staged.blake3() != b3 {
                return Ok(None);
            }
            Ok(Some(staged))
        }
        Err(VerifyError::Digest(_) | VerifyError::Corrupt(_) | VerifyError::TooLarge(_)) => Ok(None),
        Err(VerifyError::Io(e) | VerifyError::SinkIo(e)) => Err(e.into()),
    }
}

fn stat_identity(p: &Path) -> Result<Option<FileIdentity>> {
    match std::fs::metadata(p) {
        Ok(m) => {
            if !m.is_file() {
                return Err(non_regular_file_error(&m).into());
            }
            Ok(Some(FileIdentity::from_metadata(&m)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn identity_matches(p: &Path, expected: RepState) -> Result<bool> {
    match (stat_identity(p)?, expected) {
        (None, RepState::Missing) => Ok(true),
        (Some(cur), RepState::Valid(id) | RepState::Corrupt(id) | RepState::OverLimit(id)) => Ok(cur == id),
        _ => Ok(false),
    }
}

/// A verified feed file reader ready to stream, paired with its verified decoded byte count.
pub struct VerifiedText {
    pub reader: Text,
    pub size: u64,
}

/// Error returned by [`open_verified_text`], distinguishing missing files, digest mismatches,
/// corrupt streams/bounds, source I/O failures, and local staging snapshot I/O failures.
#[derive(Debug)]
pub enum OpenTextError {
    Missing(std::io::Error),
    Digest(std::io::Error),
    Corrupt(std::io::Error),
    Io(std::io::Error),
    SnapshotIo(std::io::Error),
}

impl std::fmt::Display for OpenTextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(e) | Self::Digest(e) | Self::Corrupt(e) | Self::Io(e) | Self::SnapshotIo(e) => {
                e.fmt(f)
            }
        }
    }
}

impl std::error::Error for OpenTextError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Missing(e) | Self::Digest(e) | Self::Corrupt(e) | Self::Io(e) | Self::SnapshotIo(e) => {
                Some(e)
            }
        }
    }
}

/// Outcome of verifying a retained blob on disk within a heuristic byte limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VerifyTextOutcome {
    Verified,
    Unreadable,
    /// Hit the verification size limit before EOF; inconclusive without proving corruption.
    TooLarge,
}

fn open_blob_for_verify(
    data_dir: &Path,
    b3: &str,
) -> std::result::Result<(std::fs::File, bool), OpenTextError> {
    let gz = gz_path(data_dir, b3).map_err(|e| OpenTextError::Io(std::io::Error::other(e)))?;
    match open_regular_file(&gz) {
        Ok(f) => Ok((f, true)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let p = path(data_dir, b3).map_err(|e| OpenTextError::Io(std::io::Error::other(e)))?;
            match open_regular_file(&p) {
                Ok(f) => Ok((f, false)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(OpenTextError::Missing(e)),
                Err(e) => Err(OpenTextError::Io(e)),
            }
        }
        Err(e) => Err(OpenTextError::Io(e)),
    }
}

fn create_unlinked_snapshot(staging: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = staging.join(format!("verified-{}.tmp", crate::util::random_hex(12)));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    // Propagate unlink failures before writing decoded bytes so failed unlinks never leave full
    // decoded copies behind in `staging/`.
    if let Err(e) = std::fs::remove_file(&tmp) {
        drop(file);
        return Err(e);
    }
    Ok(file)
}

/// Opens feed file `b3`, verifies its full decoded contents against its BLAKE3 object id (up to
/// `max_decoded` decoded bytes and bounded raw gzip bytes) while writing an unlinked private
/// snapshot under `staging/`, and returns a verifying [`Text`] reader over that immutable snapshot
/// plus the verified byte length (so in-place writes to the blob file cannot change streamed bytes).
pub fn open_verified_text(
    data_dir: &Path,
    b3: &str,
    max_decoded: u64,
) -> std::result::Result<VerifiedText, OpenTextError> {
    use std::io::{Seek, SeekFrom};
    let (mut file, gzip) = open_blob_for_verify(data_dir, b3)?;
    let staging = data_dir.join("staging");
    crate::util::ensure_dir(&staging).map_err(|e| OpenTextError::SnapshotIo(std::io::Error::other(e)))?;
    let mut snapshot = create_unlinked_snapshot(&staging).map_err(OpenTextError::SnapshotIo)?;
    let size = {
        let mut writer = std::io::BufWriter::with_capacity(64 * 1024, &mut snapshot);
        verify_text_file_into(&mut file, gzip, b3, Some(max_decoded), Some(&mut writer)).map_err(
            |e| match e {
                VerifyError::Digest(e) => OpenTextError::Digest(e),
                VerifyError::Corrupt(e) | VerifyError::TooLarge(e) => OpenTextError::Corrupt(e),
                VerifyError::Io(e) => OpenTextError::Io(e),
                VerifyError::SinkIo(e) => OpenTextError::SnapshotIo(e),
            },
        )?
    };
    snapshot
        .seek(SeekFrom::Start(0))
        .map_err(OpenTextError::SnapshotIo)?;
    Ok(VerifiedText {
        reader: Text::new(TextKind::Plain(snapshot), b3),
        size,
    })
}

/// Classifies `b3` on disk within `max_decoded` into verified, confirmed unreadable, or
/// inconclusive over-limit; propagates underlying filesystem I/O errors without creating a snapshot.
pub(crate) fn verify_text_outcome(data_dir: &Path, b3: &str, max_decoded: u64) -> Result<VerifyTextOutcome> {
    let (mut file, gzip) = match open_blob_for_verify(data_dir, b3) {
        Ok(v) => v,
        Err(OpenTextError::Missing(_) | OpenTextError::Corrupt(_) | OpenTextError::Digest(_)) => {
            return Ok(VerifyTextOutcome::Unreadable);
        }
        Err(OpenTextError::Io(e) | OpenTextError::SnapshotIo(e)) => return Err(e.into()),
    };
    match verify_text_file(&mut file, gzip, b3, Some(max_decoded)) {
        Ok(_) => Ok(VerifyTextOutcome::Verified),
        Err(VerifyError::Digest(_) | VerifyError::Corrupt(_)) => Ok(VerifyTextOutcome::Unreadable),
        Err(VerifyError::TooLarge(_)) => Ok(VerifyTextOutcome::TooLarge),
        Err(VerifyError::Io(e) | VerifyError::SinkIo(e)) => Err(e.into()),
    }
}

/// True when `b3` has a present, readable, BLAKE3-verified text blob on disk within
/// `max_decoded`. Returns `Ok(false)` when missing, corrupt, digest-mismatched, or oversized;
/// propagates underlying non-corruption I/O errors without creating a snapshot file.
#[cfg(test)]
pub(crate) fn is_verified_text(data_dir: &Path, b3: &str, max_decoded: u64) -> Result<bool> {
    Ok(matches!(
        verify_text_outcome(data_dir, b3, max_decoded)?,
        VerifyTextOutcome::Verified
    ))
}

/// Removes both forms of blob `b3` (its row is gone).
pub fn remove(data_dir: &Path, b3: &str) {
    for p in [path(data_dir, b3), gz_path(data_dir, b3)].into_iter().flatten() {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(p);
    }
}

fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Moves the finished file `tmp` (under `staging/`, synced) into the store at `dst`, one of
/// blob `b3`'s paths, and makes it durable ([`make_durable`]).
fn place(data_dir: &Path, b3: &str, tmp: &Path, dst: &Path) -> Result<()> {
    let dir = dst.parent().context("blob dir")?;
    crate::util::ensure_dir(dir)?;
    if let Err(e) = std::fs::rename(tmp, dst) {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(tmp);
        return Err(e).with_context(|| format!("move a blob into {}", dir.display()));
    }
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
pub(crate) fn make_durable(data_dir: &Path, b3: &str) -> Result<()> {
    let file = path(data_dir, b3)?;
    let prefix = file.parent().context("blob dir")?;
    let root = data_dir.join(BLOBS_DIR);
    let epoch = durable_epoch(&root);
    sync_dir(prefix)?;
    if known_durable(prefix) {
        return Ok(());
    }
    sync_dir(&root)?;
    if !known_durable(&root) {
        sync_dir(data_dir)?;
        remember_durable(&root, &root, epoch);
    }
    remember_durable(&root, prefix, epoch);
    Ok(())
}

#[derive(Default)]
struct DurableDirs {
    dirs: std::collections::HashSet<PathBuf>,
    epochs: std::collections::HashMap<PathBuf, u64>,
}

/// Directories whose own entry (in their parent) this process has fsynced: the data directory's
/// `blobs/` and its prefix directories. The store never removes a directory. Per-root epochs
/// ensure an in-flight sync started before [`forget_durable`] cannot re-populate a forgotten dir
/// without affecting unrelated data directories.
static DURABLE_DIRS: std::sync::LazyLock<std::sync::Mutex<DurableDirs>> =
    std::sync::LazyLock::new(Default::default);

fn durable_epoch(root: &Path) -> u64 {
    DURABLE_DIRS
        .lock()
        .ok()
        .and_then(|s| s.epochs.get(root).copied())
        .unwrap_or(0)
}

fn known_durable(dir: &Path) -> bool {
    DURABLE_DIRS.lock().is_ok_and(|s| s.dirs.contains(dir))
}

fn remember_durable(root: &Path, dir: &Path, epoch: u64) {
    if let Ok(mut s) = DURABLE_DIRS.lock()
        && s.epochs.get(root).copied().unwrap_or(0) == epoch
    {
        s.dirs.insert(dir.to_path_buf());
    }
}

/// Forgets what [`make_durable`] knew of `data_dir`'s store: called at every start, before
/// anything writes blobs, since a start may have replaced `blobs/` (an instance recovery
/// installs its own) with directories this process never synced. Their entries are synced again
/// before any row names a file in them.
pub fn forget_durable(data_dir: &Path) {
    let root = data_dir.join(BLOBS_DIR);
    if let Ok(mut s) = DURABLE_DIRS.lock() {
        let entry = s.epochs.entry(root.clone()).or_default();
        *entry = entry.wrapping_add(1);
        s.dirs.retain(|d| !d.starts_with(&root));
    }
}
fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(test)]
    fsync_hook::observe(dir)?;
    crate::util::fsync_dir(dir)
}

/// Records the directories [`sync_dir`] fsyncs and injects test fsync failures (both per-thread
/// single-shot hooks matching `#140` and path-scoped cross-thread persistent EIO guards for
/// multi-threaded `Db::write` / `spawn_blocking` tests).
#[cfg(test)]
pub(crate) mod fsync_hook {
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};

    thread_local! {
        static SYNCED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static FAIL: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    fn persistent_fails() -> &'static Mutex<HashSet<PathBuf>> {
        static SET: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
        SET.get_or_init(|| Mutex::new(HashSet::new()))
    }

    fn root_logs() -> &'static Mutex<HashMap<PathBuf, Vec<PathBuf>>> {
        static LOGS: OnceLock<Mutex<HashMap<PathBuf, Vec<PathBuf>>>> = OnceLock::new();
        LOGS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(crate) fn observe(dir: &Path) -> anyhow::Result<()> {
        let persistent = persistent_fails()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(dir);
        if persistent {
            return Err(anyhow::Error::new(std::io::Error::from_raw_os_error(5))
                .context(format!("injected persistent fsync EIO for {}", dir.display())));
        }
        if FAIL.with(|f| f.borrow().as_deref() == Some(dir)) {
            FAIL.with(|f| f.borrow_mut().take());
            anyhow::bail!("injected fsync failure for {}", dir.display());
        }
        SYNCED.with(|s| s.borrow_mut().push(dir.to_path_buf()));
        let mut logs = root_logs()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (root, entries) in logs.iter_mut() {
            if dir.starts_with(root) {
                entries.push(dir.to_path_buf());
            }
        }
        Ok(())
    }

    /// The directories synced on this thread since the last call.
    pub(crate) fn take() -> Vec<PathBuf> {
        SYNCED.with(|s| std::mem::take(&mut *s.borrow_mut()))
    }

    /// The next fsync of `dir` on this thread fails.
    pub(crate) fn fail_next(dir: &Path) {
        FAIL.with(|f| *f.borrow_mut() = Some(dir.to_path_buf()));
    }
    /// Fails every fsync of `dir` across all threads with `EIO` until dropped.
    pub(crate) struct ScopedFail(PathBuf);

    impl ScopedFail {
        pub(crate) fn new(dir: PathBuf) -> Self {
            persistent_fails()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(dir.clone());
            Self(dir)
        }
    }

    impl Drop for ScopedFail {
        fn drop(&mut self) {
            persistent_fails()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.0);
        }
    }

    /// Records every successful fsync under `root` across all threads until dropped.
    pub(crate) struct ScopedRootLog(PathBuf);

    impl ScopedRootLog {
        pub(crate) fn new(root: PathBuf) -> Self {
            root_logs()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(root.clone(), Vec::new());
            Self(root)
        }

        pub(crate) fn take(&self) -> Vec<PathBuf> {
            let mut logs = root_logs()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            logs.get_mut(&self.0).map(std::mem::take).unwrap_or_default()
        }
    }

    impl Drop for ScopedRootLog {
        fn drop(&mut self) {
            root_logs()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.0);
        }
    }
}

/// Moves the gzip form `gz` of feed file `b3` (under `staging/`, synced) into the store. Called
/// in the writer's turn, in the transaction that registers the blob, so no collection comes
/// between the file and its row.
pub fn place_text(data_dir: &Path, b3: &str, gz: &Path) -> Result<()> {
    place(data_dir, b3, gz, &gz_path(data_dir, b3)?)
}

fn write_staged_bytes(data_dir: &Path, b3: &str, gzip: bool, bytes: &[u8], dst: &Path) -> Result<()> {
    // Written in staging/ (emptied at every start, README §2 Restarts), then renamed into
    // place, so a crash never leaves a partial file in the blob store.
    let staging = data_dir.join("staging");
    crate::util::ensure_dir(&staging)?;
    let tmp = staging.join(format!("blob-{}-{}.tmp", &b3[..16], crate::util::random_hex(8)));
    if gzip {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(bytes)?;
        crate::util::write_private_new(&tmp, &enc.finish()?)?;
    } else {
        crate::util::write_private_new(&tmp, bytes)?;
    }
    place(data_dir, b3, &tmp, dst)
}

/// Stores `bytes` (if new or repairing any corrupted representation), registers it and adds one
/// reference. Returns its BLAKE3.
pub fn put(tx: &Transaction<'_>, data_dir: &Path, kind: &str, bytes: &[u8]) -> Result<String> {
    let b3 = picket_api::ids::object_id(bytes);
    let plan = inspect_text_plan_exact(data_dir, &b3, bytes.len() as u64)?;
    let (write_gz, write_plain) = if is_text_kind(kind) {
        (plan.needs_gz(), plan.needs_plain())
    } else {
        (
            matches!(plan.gz, RepState::Corrupt(_)),
            !matches!(plan.plain, RepState::Valid(_)),
        )
    };
    if write_gz {
        write_staged_bytes(data_dir, &b3, true, bytes, &gz_path(data_dir, &b3)?)?;
    }
    if write_plain {
        write_staged_bytes(data_dir, &b3, false, bytes, &path(data_dir, &b3)?)?;
    }
    if !write_gz && !write_plain {
        make_durable(data_dir, &b3)?;
    }
    tx.execute(
        "INSERT INTO blobs(blake3, kind, size, created_at, refcount) VALUES (?1, ?2, ?3, ?4, 1)
         ON CONFLICT(blake3) DO UPDATE SET refcount = refcount + 1",
        rusqlite::params![b3, kind, bytes.len(), crate::util::now_ts()],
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

/// Registers a blob [`write_file`] wrote, as `kind`, and adds one reference (one per version that
/// names it).
pub fn register_named(tx: &Transaction<'_>, b3: &str, kind: &str, size: u64) -> Result<()> {
    register(tx, b3, kind, size)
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

fn stream_and_hash_text(
    src: &Path,
    expected: &str,
    max: u64,
    mut gz_out: Option<&mut flate2::write::GzEncoder<std::io::BufWriter<std::fs::File>>>,
    mut plain_out: Option<&mut std::io::BufWriter<std::fs::File>>,
) -> Result<u64> {
    use std::io::{Read, Write};
    let mut input = std::fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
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
        if let Some(e) = gz_out.as_deref_mut() {
            e.write_all(&buf[..n])?;
        }
        if let Some(w) = plain_out.as_deref_mut() {
            w.write_all(&buf[..n])?;
        }
    }
    if hasher.finalize().to_hex().as_str() != expected {
        bail!("{} changed while it was copied", src.display());
    }
    Ok(total)
}

fn copy_in_text_inner(
    data_dir: &Path,
    src: &Path,
    expected: &str,
    max: u64,
    plan: TextPlan,
    tmp_gz: Option<&Path>,
    tmp_plain: Option<&Path>,
) -> Result<u64> {
    let mut gz_out = match tmp_gz {
        Some(tmp) => Some((
            flate2::write::GzEncoder::new(
                std::io::BufWriter::with_capacity(64 * 1024, create_private(tmp)?),
                flate2::Compression::default(),
            ),
            tmp,
            gz_path(data_dir, expected)?,
        )),
        None => None,
    };
    let mut plain_out = match tmp_plain {
        Some(tmp) => Some((
            std::io::BufWriter::with_capacity(64 * 1024, create_private(tmp)?),
            tmp,
            path(data_dir, expected)?,
        )),
        None => None,
    };
    let total = stream_and_hash_text(
        src,
        expected,
        max,
        gz_out.as_mut().map(|(e, _, _)| e),
        plain_out.as_mut().map(|(w, _, _)| w),
    )?;
    if !plan.needs_write() {
        make_durable(data_dir, expected)?;
        return Ok(total);
    }
    if let Some((e, tmp, dst)) = gz_out {
        let f = e
            .finish()?
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)?;
        f.sync_all()?;
        drop(f);
        place(data_dir, expected, tmp, &dst)?;
    }
    if let Some((w, tmp, dst)) = plain_out {
        let f = w.into_inner().map_err(std::io::IntoInnerError::into_error)?;
        f.sync_all()?;
        drop(f);
        place(data_dir, expected, tmp, &dst)?;
    }
    Ok(total)
}

/// [`copy_in`] for a feed file: the store gets its gzip form, unless intact representation(s)
/// already exist (corrupted gzip and/or legacy plain blobs are atomically replaced in place).
/// Returns the text's size.
pub fn copy_in_text(data_dir: &Path, src: &Path, expected: &str, max: u64) -> Result<u64> {
    let plan = inspect_text_plan_exact(data_dir, expected, max)?;
    let staging = data_dir.join("staging");
    let mut tmp_gz = None;
    let mut tmp_plain = None;
    if plan.needs_write() {
        crate::util::ensure_dir(&staging)?;
        if plan.needs_gz() {
            tmp_gz = Some(staging.join(format!(
                "blob-{}-{}.gz.tmp",
                &expected[..16],
                crate::util::random_hex(8)
            )));
        }
        if plan.needs_plain() {
            tmp_plain = Some(staging.join(format!(
                "blob-{}-{}.tmp",
                &expected[..16],
                crate::util::random_hex(8)
            )));
        }
    }
    let result = copy_in_text_inner(
        data_dir,
        src,
        expected,
        max,
        plan,
        tmp_gz.as_deref(),
        tmp_plain.as_deref(),
    );
    if result.is_err() {
        for tmp in tmp_gz.into_iter().chain(tmp_plain) {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = std::fs::remove_file(tmp);
        }
    }
    result
}

/// Registers a blob already in the store (from [`copy_in`]) and adds one reference.
pub fn register(tx: &Transaction<'_>, b3: &str, kind: &str, size: u64) -> Result<()> {
    tx.execute(
        "INSERT INTO blobs(blake3, kind, size, created_at, refcount) VALUES (?1, ?2, ?3, ?4, 1)
         ON CONFLICT(blake3) DO UPDATE SET refcount = refcount + 1",
        rusqlite::params![b3, kind, size, crate::util::now_ts()],
    )?;
    Ok(())
}

/// Compares the stored size directly, including damaged negative values, during repair.
pub(crate) fn registered_size_matches(c: &rusqlite::Connection, b3: &str, size: u64) -> Result<Option<bool>> {
    Ok(c.query_row(
        "SELECT size = ?2 FROM blobs WHERE blake3 = ?1",
        rusqlite::params![b3, size],
        |row| row.get(0),
    )
    .optional()?)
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
    // Preserve any blob still registered in `blobs` OR still referenced by live feed recovery
    // tables (`feed_runs`, `manual_files`, `feed_imports`): if a `blobs` registry row went missing
    // before an interrupted repair/restart, keeping its referenced bytes lets startup rebuild
    // recover the feed's rules instead of sweeping the recovery source away, while truly
    // unreferenced orphan placements (and expired runs whose `feed_runs.blob` retention nulled)
    // are still deleted cleanly.
    //
    // Fast indexed checks (`blobs` PK and `feed_runs_blob`) run first; `manual_files` and
    // `feed_imports` have no `blob` index, so their distinct blob ids are lazily loaded at most
    // once per call (never once per orphan) into a HashSet only if a file misses both indexes.
    let mut in_blobs = c.prepare_cached("SELECT 1 FROM blobs WHERE blake3 = ?1 LIMIT 1")?;
    let mut in_feed_runs = c.prepare_cached("SELECT 1 FROM feed_runs WHERE blob = ?1 LIMIT 1")?;
    let mut extra_refs: Option<std::collections::HashSet<String>> = None;
    let mut unnamed = Vec::new();
    for (b3, path) in files {
        if in_blobs.exists([b3.as_str()])? {
            continue;
        }
        if in_feed_runs.exists([b3.as_str()])? {
            continue;
        }
        let extra = match &mut extra_refs {
            Some(set) => set,
            None => {
                let mut set = std::collections::HashSet::new();
                for sql in [
                    "SELECT DISTINCT blob FROM manual_files WHERE blob IS NOT NULL",
                    "SELECT DISTINCT blob FROM feed_imports WHERE blob IS NOT NULL",
                ] {
                    let mut st = c.prepare_cached(sql)?;
                    let rows = st.query_map([], |r| r.get::<_, String>(0))?;
                    for row in rows {
                        set.insert(row?);
                    }
                }
                extra_refs.insert(set)
            }
        };
        if !extra.contains(b3.as_str()) {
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

/// Synchronous [`sweep_unregistered`] for tools. Run at startup before any blob writer starts.
#[doc(hidden)]
pub fn sweep_unregistered_sync(c: &rusqlite::Connection, data_dir: &Path) -> Result<usize> {
    let mut files = BlobFiles::new(&data_dir.join(BLOBS_DIR));
    let mut removed = 0;
    loop {
        let batch = files.next_batch(SWEEP_BATCH);
        if batch.is_empty() {
            return Ok(removed);
        }
        removed += remove_unnamed(unnamed_files(c, batch)?);
    }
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
    let actual = picket_api::ids::object_id(&bytes);
    if actual != b3 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            DigestMismatch {
                expected: b3.to_string(),
                actual,
            },
        )
        .into());
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        put(&tx, d.path(), kind::BUNDLE, plain).unwrap();
        assert_eq!(fsync_hook::take(), expect(&id), "put");
        // A feed file whose gzip form is there.
        let text = b"||a.example^\n";
        let t3 = put(&tx, d.path(), kind::DOWNLOAD, text).unwrap();
        assert_eq!(fsync_hook::take(), expect(&t3), "put, new");
        put(&tx, d.path(), kind::DOWNLOAD, text).unwrap();
        assert_eq!(fsync_hook::take(), expect(&t3), "put, reused");
        std::fs::write(&src, text).unwrap();
        copy_in_text(d.path(), &src, &t3, 1 << 20).unwrap();
        assert_eq!(fsync_hook::take(), expect(&t3), "copy_in_text");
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
                named.push(put(&tx, d.path(), kind::BUNDLE, format!("named {i}").as_bytes()).unwrap());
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
        let b3 = put(&tx, d.path(), kind::MANUAL_FILE, b"||a.example^\n").unwrap();
        assert_eq!(
            put(&tx, d.path(), kind::MANUAL_FILE, b"||a.example^\n").unwrap(),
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
        let b3 = put(&tx, d.path(), kind::DOWNLOAD, text.as_bytes()).unwrap();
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

        // Copied in from a file, and compressed from a staged file.
        let src = d.path().join("src.txt");
        let other = "b.example\n".repeat(300);
        std::fs::write(&src, &other).unwrap();
        let o3 = picket_api::ids::object_id(other.as_bytes());
        assert_eq!(
            copy_in_text(d.path(), &src, &o3, 1 << 20).unwrap(),
            other.len() as u64
        );
        assert_eq!(
            copy_in_text(d.path(), &src, &o3, 1 << 20).unwrap(),
            other.len() as u64
        );
        assert!(
            copy_in_text(d.path(), &src, &b3, 1 << 20).is_err(),
            "another file's hash"
        );
        assert!(copy_in_text(d.path(), &src, &o3, 16).is_err(), "past the cap");
        assert!(
            copy_in_text(d.path(), &src, "short", 1 << 20).is_err(),
            "invalid short id"
        );
        assert!(
            copy_in_text(
                d.path(),
                &src,
                "../../etc/passwd000000000000000000000000000000000000000000000000",
                1 << 20
            )
            .is_err(),
            "invalid traversal id"
        );
        register(&tx, &o3, kind::MANUAL_FILE, other.len() as u64).unwrap();
        assert_eq!(read(&tx, d.path(), &o3).unwrap().unwrap(), other.as_bytes());
        assert_eq!(std::fs::read_dir(d.path().join("staging")).unwrap().count(), 0);

        // The same bytes under another kind first: the plain file serves both.
        let plain = put(&tx, d.path(), kind::BUNDLE, b"same bytes").unwrap();
        assert_eq!(put(&tx, d.path(), kind::DOWNLOAD, b"same bytes").unwrap(), plain);
        assert!(path(d.path(), &plain).unwrap().exists());
        assert!(!gz_path(d.path(), &plain).unwrap().exists());
        let mut back = Vec::new();
        open_text(d.path(), &plain)
            .unwrap()
            .read_to_end(&mut back)
            .unwrap();
        assert_eq!(back, b"same bytes");

        remove(d.path(), &b3);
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

    #[test]
    fn open_text_rejects_mismatched_plain_and_gzip_digests() {
        use std::io::{Read, Write};

        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();

        // Plain blob: valid read verifies digest, modified plain bytes fail with DigestMismatch.
        let plain_id = put(&tx, d.path(), kind::BUNDLE, b"good.example\n").unwrap();
        let mut ok_reader = open_text(d.path(), &plain_id).unwrap();
        assert_eq!(ok_reader.read(&mut []).unwrap(), 0);
        assert!(!ok_reader.is_verified());
        let mut buf = String::new();
        ok_reader.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "good.example\n");
        assert!(ok_reader.is_verified());

        std::fs::OpenOptions::new()
            .append(true)
            .open(path(d.path(), &plain_id).unwrap())
            .unwrap()
            .write_all(b"\n")
            .unwrap();
        assert_eq!(ok_reader.read(&mut [0u8; 1]).unwrap(), 0);

        std::fs::write(path(d.path(), &plain_id).unwrap(), b"evil.example\n").unwrap();
        let mut bad_plain = open_text(d.path(), &plain_id).unwrap();
        let mut out = String::new();
        let err = bad_plain.read_to_string(&mut out).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let mismatch = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<DigestMismatch>())
            .expect("expected DigestMismatch");
        assert_eq!(mismatch.expected, plain_id);
        assert_eq!(mismatch.actual, picket_api::ids::object_id(b"evil.example\n"));
        assert!(!bad_plain.is_verified());

        // Gzip blob: valid gzip stream of different bytes fails with DigestMismatch.
        let gz_id = put(&tx, d.path(), kind::DOWNLOAD, b"good.example\n").unwrap();
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b"evil.example\n").unwrap();
        std::fs::write(gz_path(d.path(), &gz_id).unwrap(), enc.finish().unwrap()).unwrap();
        let mut bad_gz = open_text(d.path(), &gz_id).unwrap();
        let mut out = String::new();
        let err = bad_gz.read_to_string(&mut out).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let mismatch = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<DigestMismatch>())
            .expect("expected DigestMismatch");
        assert_eq!(mismatch.expected, gz_id);
        assert_eq!(mismatch.actual, picket_api::ids::object_id(b"evil.example\n"));
        assert!(!bad_gz.is_verified());
    }

    #[test]
    fn open_text_verifies_all_gzip_members_and_rejects_trailing_garbage() {
        use std::io::{Read, Write};

        let gzip = |bytes: &[u8]| -> Vec<u8> {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(bytes).unwrap();
            enc.finish().unwrap()
        };

        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();

        // Concatenated valid gzip members matching the expected digest decode and verify cleanly.
        let combined_id = put(&tx, d.path(), kind::DOWNLOAD, b"first.example\nsecond.example\n").unwrap();
        let mut two_members = gzip(b"first.example\n");
        two_members.extend_from_slice(&gzip(b"second.example\n"));
        std::fs::write(gz_path(d.path(), &combined_id).unwrap(), &two_members).unwrap();
        let mut ok_multi = open_text(d.path(), &combined_id).unwrap();
        let mut text = String::new();
        ok_multi.read_to_string(&mut text).unwrap();
        assert_eq!(text, "first.example\nsecond.example\n");
        assert!(ok_multi.is_verified());

        // Appending a second gzip member to a valid member must trigger DigestMismatch.
        let single_id = put(&tx, d.path(), kind::DOWNLOAD, b"first.example\n").unwrap();
        std::fs::write(gz_path(d.path(), &single_id).unwrap(), &two_members).unwrap();
        let mut bad_multi = open_text(d.path(), &single_id).unwrap();
        let mut out = String::new();
        let err = bad_multi.read_to_string(&mut out).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let mismatch = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<DigestMismatch>())
            .expect("expected DigestMismatch for extra gzip member");
        assert_eq!(mismatch.expected, single_id);
        assert_eq!(
            mismatch.actual,
            picket_api::ids::object_id(b"first.example\nsecond.example\n")
        );
        assert!(!bad_multi.is_verified());

        // Appending trailing non-gzip bytes after a valid member must fail rather than verify.
        let mut with_garbage = gzip(b"first.example\n");
        with_garbage.extend_from_slice(b"not-a-gzip-member");
        std::fs::write(gz_path(d.path(), &single_id).unwrap(), &with_garbage).unwrap();
        let mut bad_tail = open_text(d.path(), &single_id).unwrap();
        let mut out = String::new();
        assert!(bad_tail.read_to_string(&mut out).is_err());
        assert!(!bad_tail.is_verified());
    }
}

/// Verifies that the on-disk representations inspected in `plan` (when `!plan.needs_write()`)
/// have not changed concurrently, then makes the full directory chain durable through `data_dir`.
/// Returns `Err(AdoptError::Changed)` if either representation changed concurrently, or
/// `Err(AdoptError::Other)` on I/O failure.
pub(crate) fn ensure_durable_unchanged(
    data_dir: &Path,
    b3: &str,
    plan: TextPlan,
) -> std::result::Result<(), AdoptError> {
    let gz = gz_path(data_dir, b3).map_err(AdoptError::Other)?;
    let plain = path(data_dir, b3).map_err(AdoptError::Other)?;
    let gz_ok = identity_matches(&gz, plan.gz).map_err(AdoptError::Other)?;
    let plain_ok = identity_matches(&plain, plan.plain).map_err(AdoptError::Other)?;
    if !(gz_ok && plain_ok) {
        return Err(AdoptError::Changed);
    }
    make_durable(data_dir, b3).map_err(AdoptError::Other)
}

/// Adopts a previously inspected and pre-compressed staged file inside the SQLite writer turn
/// without performing any decode or hash scan on the writer thread. Validates the filesystem
/// identities of both `<b3>.gz` and `<b3>` before placing or reusing; returns
/// [`AdoptError::Changed`] (preserving `file` intact) if either representation changed
/// concurrently so the caller can re-prepare off the writer thread and retry.
pub(crate) fn adopt_prepared_staged(
    data_dir: &Path,
    file: &mut picket_download::StagedFile,
    plan: TextPlan,
) -> std::result::Result<(), AdoptError> {
    if !file.is_staged() {
        return Ok(());
    }
    let b3 = file.blake3().to_string();
    let gz = gz_path(data_dir, &b3).map_err(AdoptError::Other)?;
    let plain = path(data_dir, &b3).map_err(AdoptError::Other)?;
    let gz_ok = identity_matches(&gz, plan.gz).map_err(AdoptError::Other)?;
    let plain_ok = identity_matches(&plain, plan.plain).map_err(AdoptError::Other)?;
    if !(gz_ok && plain_ok) {
        return Err(AdoptError::Changed);
    }
    match (plan.needs_gz(), plan.needs_plain()) {
        (true, true) => file
            .publish_both(
                |id, p| place_text(data_dir, id, p),
                |p| place(data_dir, &b3, p, &plain),
            )
            .map_err(AdoptError::Other),
        (true, false) => file
            .publish(|id, p| place_text(data_dir, id, p))
            .map_err(AdoptError::Other),
        (false, true) => file
            .publish_plain(|p| place(data_dir, &b3, p, &plain))
            .map_err(AdoptError::Other),
        (false, false) => {
            make_durable(data_dir, &b3).map_err(AdoptError::Other)?;
            file.discard();
            Ok(())
        }
    }
}

/// Adopt a verified feed file synchronously (inspecting and retrying if a concurrent actor changes
/// a representation). A staged file whose gzip form must be written must already be compressed
/// ([`picket_download::StagedFile::compressed`]); the writer never compresses. Async callers on
/// the SQLite writer must use [`prepare_staged_text`] off the writer paired with
/// [`adopt_prepared_staged`] inside the transaction.
pub fn store_staged(data_dir: &Path, file: &mut picket_download::StagedFile) -> Result<()> {
    if !file.is_staged() {
        return Ok(());
    }
    for _ in 0..MAX_ADOPT_RETRIES {
        let plan = inspect_text_plan_exact(data_dir, file.blake3(), file.size())?;
        match adopt_prepared_staged(data_dir, file, plan) {
            Ok(()) => return Ok(()),
            Err(AdoptError::Changed) => continue,
            Err(AdoptError::Other(e)) => return Err(e),
        }
    }
    bail!(
        "blob {} changed concurrently while adopting after {} attempts",
        file.blake3(),
        MAX_ADOPT_RETRIES
    )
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

    #[tokio::test]
    async fn text_writers_skip_intact_and_repair_corrupt_gz_and_legacy_plain() {
        use std::io::{Read, Write};
        use std::os::unix::fs::MetadataExt;

        let gzip = |bytes: &[u8], level: flate2::Compression| -> Vec<u8> {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), level);
            enc.write_all(bytes).unwrap();
            enc.finish().unwrap()
        };

        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        let staging = d.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();

        let stage = |bytes: &[u8]| {
            let mut w = stage_sync_in(&staging, "f", 1 << 20).unwrap();
            w.write(bytes).unwrap();
            w.finish().unwrap()
        };
        let read_text = |b3: &str| {
            let mut s = String::new();
            super::open_text(d.path(), b3)
                .unwrap()
                .read_to_string(&mut s)
                .unwrap();
            s
        };

        let good = "||good.example^\n".repeat(16);
        let b3 = super::put(&tx, d.path(), super::kind::DOWNLOAD, good.as_bytes()).unwrap();
        let gz = super::gz_path(d.path(), &b3).unwrap();
        let src = d.path().join("good.txt");
        std::fs::write(&src, &good).unwrap();

        // Write a distinct valid gzip encoding (level 0) to detect any unnecessary rewrite.
        let level0 = gzip(good.as_bytes(), flate2::Compression::none());
        std::fs::write(&gz, &level0).unwrap();
        let ino_before = std::fs::metadata(&gz).unwrap().ino();

        let mut f = stage(good.as_bytes()).compressed().await.unwrap();
        super::store_staged(d.path(), &mut f).unwrap();
        assert_eq!(
            super::put(&tx, d.path(), super::kind::DOWNLOAD, good.as_bytes()).unwrap(),
            b3
        );
        assert_eq!(
            super::copy_in_text(d.path(), &src, &b3, 1 << 20).unwrap(),
            good.len() as u64
        );
        assert_eq!(
            std::fs::metadata(&gz).unwrap().ino(),
            ino_before,
            "intact .gz must not be rewritten"
        );
        assert_eq!(std::fs::read(&gz).unwrap(), level0);
        assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);

        // Corrupt preferred .gz in several ways and verify store_staged, put, and copy_in_text each repair it.
        let mut trailing_garbage = gzip(good.as_bytes(), flate2::Compression::default());
        trailing_garbage.extend_from_slice(b"trailing-garbage");
        let corrupt_variants: Vec<(&str, Vec<u8>)> = vec![
            (
                "digest_mismatch",
                gzip(b"||tampered.example^\n", flate2::Compression::default()),
            ),
            ("bad_gzip_header", b"\x1f\x8b\x08\x00not-gzip".to_vec()),
            (
                "truncated_gzip",
                gzip(good.as_bytes(), flate2::Compression::default())[..12].to_vec(),
            ),
            ("trailing_garbage", trailing_garbage),
        ];

        for (label, corrupt) in &corrupt_variants {
            // 1. store_staged
            std::fs::write(&gz, corrupt).unwrap();
            let mut f = stage(good.as_bytes()).compressed().await.unwrap();
            super::store_staged(d.path(), &mut f).unwrap();
            assert_eq!(read_text(&b3), good, "store_staged should repair {label}");
            assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);

            // 2. put
            std::fs::write(&gz, corrupt).unwrap();
            assert_eq!(
                super::put(&tx, d.path(), super::kind::DOWNLOAD, good.as_bytes()).unwrap(),
                b3
            );
            assert_eq!(read_text(&b3), good, "put should repair {label}");
            assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);

            // 3. copy_in_text
            std::fs::write(&gz, corrupt).unwrap();
            assert_eq!(
                super::copy_in_text(d.path(), &src, &b3, 1 << 20).unwrap(),
                good.len() as u64
            );
            assert_eq!(read_text(&b3), good, "copy_in_text should repair {label}");
            assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
        }

        // Legacy/shared plain blob (no .gz): intact stays plain without rewrite; corrupt plain is
        // repaired in place so both open_text() and blobs::read() succeed.
        let plain_text = "||legacy-plain.example^\n";
        let pb3 = super::put(&tx, d.path(), super::kind::BUNDLE, plain_text.as_bytes()).unwrap();
        let plain_path = super::path(d.path(), &pb3).unwrap();
        let plain_gz = super::gz_path(d.path(), &pb3).unwrap();
        let plain_src = d.path().join("plain.txt");
        std::fs::write(&plain_src, plain_text).unwrap();
        let plain_ino = std::fs::metadata(&plain_path).unwrap().ino();

        let mut f = stage(plain_text.as_bytes()).compressed().await.unwrap();
        super::store_staged(d.path(), &mut f).unwrap();
        assert_eq!(
            super::put(&tx, d.path(), super::kind::DOWNLOAD, plain_text.as_bytes()).unwrap(),
            pb3
        );
        assert_eq!(
            super::copy_in_text(d.path(), &plain_src, &pb3, 1 << 20).unwrap(),
            plain_text.len() as u64
        );
        assert_eq!(
            std::fs::metadata(&plain_path).unwrap().ino(),
            plain_ino,
            "intact plain must not be rewritten"
        );
        assert!(!plain_gz.exists());

        for corrupt_plain in [
            b"||corrupted-same-len!^\n".as_slice(),
            b"||corrupted-and-longer-than-original.example^\n".as_slice(),
        ] {
            // store_staged (both pre-compressed and uncompressed)
            std::fs::write(&plain_path, corrupt_plain).unwrap();
            let mut f = stage(plain_text.as_bytes()).compressed().await.unwrap();
            super::store_staged(d.path(), &mut f).unwrap();
            assert!(
                !plain_gz.exists(),
                "plain repair must replace plain blob in place"
            );
            assert_eq!(read_text(&pb3), plain_text);
            assert_eq!(
                super::read(&tx, d.path(), &pb3).unwrap().unwrap(),
                plain_text.as_bytes()
            );

            std::fs::write(&plain_path, corrupt_plain).unwrap();
            let mut f = stage(plain_text.as_bytes());
            super::store_staged(d.path(), &mut f).unwrap();
            assert!(!plain_gz.exists());
            assert_eq!(read_text(&pb3), plain_text);
            assert_eq!(
                super::read(&tx, d.path(), &pb3).unwrap().unwrap(),
                plain_text.as_bytes()
            );

            // put (both text and non-text kind)
            std::fs::write(&plain_path, corrupt_plain).unwrap();
            assert_eq!(
                super::put(&tx, d.path(), super::kind::DOWNLOAD, plain_text.as_bytes()).unwrap(),
                pb3
            );
            assert!(!plain_gz.exists());
            assert_eq!(
                super::read(&tx, d.path(), &pb3).unwrap().unwrap(),
                plain_text.as_bytes()
            );

            std::fs::write(&plain_path, corrupt_plain).unwrap();
            assert_eq!(
                super::put(&tx, d.path(), super::kind::BUNDLE, plain_text.as_bytes()).unwrap(),
                pb3
            );
            assert_eq!(
                super::read(&tx, d.path(), &pb3).unwrap().unwrap(),
                plain_text.as_bytes()
            );

            // copy_in_text
            std::fs::write(&plain_path, corrupt_plain).unwrap();
            assert_eq!(
                super::copy_in_text(d.path(), &plain_src, &pb3, 1 << 20).unwrap(),
                plain_text.len() as u64
            );
            assert!(!plain_gz.exists());
            assert_eq!(read_text(&pb3), plain_text);
            assert_eq!(
                super::read(&tx, d.path(), &pb3).unwrap().unwrap(),
                plain_text.as_bytes()
            );
        }
        assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn text_writers_propagate_non_corruption_io_errors() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        let staging = d.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();

        let stage = |bytes: &[u8]| {
            let mut w = stage_sync_in(&staging, "f", 1 << 20).unwrap();
            w.write(bytes).unwrap();
            w.finish().unwrap()
        };

        // 1. Symlink loop (ELOOP) at .gz path must propagate across all three writers.
        let loop_bytes = b"||eloop.example^\n";
        let loop_b3 = picket_api::ids::object_id(loop_bytes);
        let loop_gz = super::gz_path(d.path(), &loop_b3).unwrap();
        std::fs::create_dir_all(loop_gz.parent().unwrap()).unwrap();
        symlink(&loop_gz, &loop_gz).unwrap();
        let loop_src = d.path().join("loop.txt");
        std::fs::write(&loop_src, loop_bytes).unwrap();

        let mut f = stage(loop_bytes).compressed().await.unwrap();
        assert!(super::store_staged(d.path(), &mut f).is_err());
        assert!(super::put(&tx, d.path(), super::kind::DOWNLOAD, loop_bytes).is_err());
        assert!(super::copy_in_text(d.path(), &loop_src, &loop_b3, 1 << 20).is_err());
        assert_eq!(std::fs::read_link(&loop_gz).unwrap(), loop_gz);
        drop(f);

        // 2. Directory (EISDIR) at .gz path and at plain path must propagate without overwriting.
        let dir_bytes = b"||eisdir.example^\n";
        let dir_b3 = picket_api::ids::object_id(dir_bytes);
        let dir_gz = super::gz_path(d.path(), &dir_b3).unwrap();
        std::fs::create_dir_all(&dir_gz).unwrap();
        let dir_src = d.path().join("dir.txt");
        std::fs::write(&dir_src, dir_bytes).unwrap();

        let mut f = stage(dir_bytes).compressed().await.unwrap();
        assert!(super::store_staged(d.path(), &mut f).is_err());
        assert!(super::put(&tx, d.path(), super::kind::DOWNLOAD, dir_bytes).is_err());
        assert!(super::copy_in_text(d.path(), &dir_src, &dir_b3, 1 << 20).is_err());
        assert!(dir_gz.is_dir());
        drop(f);

        std::fs::remove_dir(&dir_gz).unwrap();
        let dir_plain = super::path(d.path(), &dir_b3).unwrap();
        std::fs::create_dir_all(&dir_plain).unwrap();
        let mut f = stage(dir_bytes).compressed().await.unwrap();
        assert!(super::store_staged(d.path(), &mut f).is_err());
        assert!(super::put(&tx, d.path(), super::kind::DOWNLOAD, dir_bytes).is_err());
        assert!(super::copy_in_text(d.path(), &dir_src, &dir_b3, 1 << 20).is_err());
        assert!(dir_plain.is_dir());
        drop(f);

        // 3. PermissionDenied (chmod 000) must propagate when not running as root.
        let perm_bytes = b"||perm.example^\n";
        let perm_b3 = super::put(&tx, d.path(), super::kind::DOWNLOAD, perm_bytes).unwrap();
        let perm_gz = super::gz_path(d.path(), &perm_b3).unwrap();
        std::fs::set_permissions(&perm_gz, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&perm_gz).is_err() {
            let perm_src = d.path().join("perm.txt");
            std::fs::write(&perm_src, perm_bytes).unwrap();
            let mut f = stage(perm_bytes).compressed().await.unwrap();
            assert!(super::store_staged(d.path(), &mut f).is_err());
            assert!(super::put(&tx, d.path(), super::kind::DOWNLOAD, perm_bytes).is_err());
            assert!(super::copy_in_text(d.path(), &perm_src, &perm_b3, 1 << 20).is_err());
            assert_eq!(
                std::fs::metadata(&perm_gz).unwrap().permissions().mode() & 0o777,
                0o000
            );
            drop(f);
        }
        std::fs::set_permissions(&perm_gz, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
    }

    #[test]
    fn concurrent_store_staged_repairs_leave_valid_blob_and_clean_staging() {
        use std::io::Read;
        use std::sync::{Arc, Barrier};

        let d = tempfile::tempdir().unwrap();
        let staging = d.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let good = "||race-repair.example^\n".repeat(64);
        let b3 = picket_api::ids::object_id(good.as_bytes());
        let gz = super::gz_path(d.path(), &b3).unwrap();
        std::fs::create_dir_all(gz.parent().unwrap()).unwrap();
        std::fs::write(&gz, b"corrupt-bytes").unwrap();

        let workers = 8;
        let barrier = Arc::new(Barrier::new(workers));
        let root = d.path().to_path_buf();
        let handles: Vec<_> = (0..workers)
            .map(|i| {
                let barrier = barrier.clone();
                let root = root.clone();
                let staging = staging.clone();
                let good = good.clone();
                std::thread::spawn(move || {
                    let mut w = stage_sync_in(&staging, &format!("f{i}"), 1 << 20).unwrap();
                    w.write(good.as_bytes()).unwrap();
                    let mut f = w.finish().unwrap();
                    f.compress().unwrap();
                    barrier.wait();
                    super::store_staged(&root, &mut f)
                })
            })
            .collect();
        let mut successes = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(()) => successes += 1,
                Err(e) => {
                    let msg = format!("{e:#}");
                    assert!(
                        msg.contains("changed concurrently"),
                        "unexpected non-contention error: {msg}"
                    );
                }
            }
        }
        assert!(
            successes >= 1,
            "at least one racing writer must publish the repair"
        );
        let mut out = String::new();
        let mut verified = super::open_verified_text(d.path(), &b3, 1 << 20).unwrap();
        assert_eq!(verified.size, good.len() as u64);
        verified.reader.read_to_string(&mut out).unwrap();
        assert_eq!(out, good);
        assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
    }

    #[test]
    fn open_verified_text_validates_before_returning_and_rewinds() {
        use std::io::{Read, Write};

        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();

        let content = "||verified.example^\n||second.example^\n";
        let gz_b3 = super::put(&tx, d.path(), super::kind::DOWNLOAD, content.as_bytes()).unwrap();
        let mut verified = super::open_verified_text(d.path(), &gz_b3, 1024).unwrap();
        assert_eq!(verified.size, content.len() as u64);
        // Overwriting the stored blob file in place after verification must not alter the stream.
        let gz_file = super::gz_path(d.path(), &gz_b3).unwrap();
        std::fs::write(&gz_file, b"overwritten-in-place").unwrap();
        let mut out = String::new();
        verified.reader.read_to_string(&mut out).unwrap();
        assert_eq!(out, content);
        assert!(verified.reader.is_verified());
        // Restore valid gzip blob for subsequent assertions below.
        let _ = super::put(&tx, d.path(), super::kind::DOWNLOAD, content.as_bytes()).unwrap();

        // A FIFO at a blob path must be rejected immediately without blocking.
        let fifo_bytes = b"||fifo.example^\n";
        let fifo_b3 = picket_api::ids::object_id(fifo_bytes);
        let fifo_gz = super::gz_path(d.path(), &fifo_b3).unwrap();
        std::fs::create_dir_all(fifo_gz.parent().unwrap()).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo_gz,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert!(matches!(
            super::open_verified_text(d.path(), &fifo_b3, 1024),
            Err(super::OpenTextError::Io(_))
        ));
        assert!(super::is_verified_text(d.path(), &fifo_b3, 1024).is_err());
        assert!(super::open_text(d.path(), &fifo_b3).is_err());
        assert!(super::put(&tx, d.path(), super::kind::DOWNLOAD, fifo_bytes).is_err());
        std::fs::remove_file(&fifo_gz).unwrap();

        // Decoded size exceeding max_decoded is rejected before returning a reader.
        assert!(matches!(
            super::open_verified_text(d.path(), &gz_b3, 4),
            Err(super::OpenTextError::Corrupt(_))
        ));

        // Digest mismatch on gzip fails before returning any reader.
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b"||wrong.example^\n").unwrap();
        std::fs::write(super::gz_path(d.path(), &gz_b3).unwrap(), enc.finish().unwrap()).unwrap();
        assert!(matches!(
            super::open_verified_text(d.path(), &gz_b3, 1024),
            Err(super::OpenTextError::Digest(_))
        ));

        // Corrupt gzip fails before returning any reader.
        std::fs::write(super::gz_path(d.path(), &gz_b3).unwrap(), b"not-gzip").unwrap();
        assert!(matches!(
            super::open_verified_text(d.path(), &gz_b3, 1024),
            Err(super::OpenTextError::Corrupt(_))
        ));

        // Raw compressed size exceeding raw_gzip_cap (e.g. empty-member gzip flood) is bounded and
        // rejected as Corrupt without scanning unbounded bytes.
        let empty_member = {
            let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.finish().unwrap()
        };
        let flood_len = (super::raw_gzip_cap(1024) as usize / empty_member.len()) + 8;
        let mut flood = Vec::with_capacity(flood_len * empty_member.len());
        for _ in 0..flood_len {
            flood.extend_from_slice(&empty_member);
        }
        std::fs::write(super::gz_path(d.path(), &gz_b3).unwrap(), &flood).unwrap();
        assert!(matches!(
            super::open_verified_text(d.path(), &gz_b3, 1024),
            Err(super::OpenTextError::Corrupt(_))
        ));

        // Missing blob returns Missing.
        super::remove(d.path(), &gz_b3);
        assert!(matches!(
            super::open_verified_text(d.path(), &gz_b3, 1024),
            Err(super::OpenTextError::Missing(_))
        ));

        // Valid plain blob also verifies and rewinds cleanly; tampered plain fails with Digest.
        let plain_b3 = super::put(&tx, d.path(), super::kind::BUNDLE, b"plain.example\n").unwrap();
        let mut verified = super::open_verified_text(d.path(), &plain_b3, 1024).unwrap();
        assert_eq!(verified.size, b"plain.example\n".len() as u64);
        let mut out = String::new();
        verified.reader.read_to_string(&mut out).unwrap();
        assert_eq!(out, "plain.example\n");
        assert!(verified.reader.is_verified());

        std::fs::write(super::path(d.path(), &plain_b3).unwrap(), b"wrong.example\n").unwrap();
        assert!(matches!(
            super::open_verified_text(d.path(), &plain_b3, 1024),
            Err(super::OpenTextError::Digest(_))
        ));
    }

    #[tokio::test]
    async fn good_gzip_never_hides_corrupt_plain_and_both_corrupt_repair_independently() {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;

        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        let staging = d.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();

        let stage = |bytes: &[u8]| {
            let mut w = stage_sync_in(&staging, "f", 1 << 20).unwrap();
            w.write(bytes).unwrap();
            w.finish().unwrap()
        };

        let text = b"||shared-blob.example^\n";
        let b3 = super::put(&tx, d.path(), super::kind::DOWNLOAD, text).unwrap();
        let gz = super::gz_path(d.path(), &b3).unwrap();
        let plain = super::path(d.path(), &b3).unwrap();
        let src = d.path().join("shared.txt");
        std::fs::write(&src, text).unwrap();

        // 1. Valid .gz + corrupt plain: every writer repairs plain in place without rewriting good .gz.
        let gz_ino = std::fs::metadata(&gz).unwrap().ino();
        std::fs::write(&plain, b"||bad-plain.example!^\n").unwrap();
        let mut f = stage(text);
        super::store_staged(d.path(), &mut f).unwrap();
        assert_eq!(
            std::fs::metadata(&gz).unwrap().ino(),
            gz_ino,
            "good .gz must stay untouched"
        );
        assert_eq!(super::read(&tx, d.path(), &b3).unwrap().unwrap(), text);

        std::fs::write(&plain, b"||bad-plain.example!^\n").unwrap();
        assert_eq!(
            super::put(&tx, d.path(), super::kind::DOWNLOAD, text).unwrap(),
            b3
        );
        assert_eq!(std::fs::metadata(&gz).unwrap().ino(), gz_ino);
        assert_eq!(super::read(&tx, d.path(), &b3).unwrap().unwrap(), text);

        std::fs::write(&plain, b"||bad-plain.example!^\n").unwrap();
        assert_eq!(
            super::copy_in_text(d.path(), &src, &b3, 1 << 20).unwrap(),
            text.len() as u64
        );
        assert_eq!(std::fs::metadata(&gz).unwrap().ino(), gz_ino);
        assert_eq!(super::read(&tx, d.path(), &b3).unwrap().unwrap(), text);

        // 2. Both .gz and plain corrupt: every writer repairs BOTH representations.
        for mode in ["store_staged", "put", "copy_in_text"] {
            std::fs::write(&gz, b"not-gzip").unwrap();
            std::fs::write(&plain, b"bad-plain").unwrap();
            match mode {
                "store_staged" => {
                    let mut f = stage(text);
                    f.compress().unwrap();
                    super::store_staged(d.path(), &mut f).unwrap();
                }
                "put" => {
                    assert_eq!(
                        super::put(&tx, d.path(), super::kind::DOWNLOAD, text).unwrap(),
                        b3
                    );
                }
                "copy_in_text" => {
                    assert_eq!(
                        super::copy_in_text(d.path(), &src, &b3, 1 << 20).unwrap(),
                        text.len() as u64
                    );
                }
                _ => unreachable!(),
            }
            let mut decoded = Vec::new();
            super::open_text(d.path(), &b3)
                .unwrap()
                .read_to_end(&mut decoded)
                .unwrap();
            assert_eq!(decoded, text, "{mode} must repair .gz");
            assert_eq!(
                super::read(&tx, d.path(), &b3).unwrap().unwrap(),
                text,
                "{mode} must repair plain"
            );
        }

        // 3. Non-text put (BUNDLE) with valid plain + corrupt .gz repairs .gz without rewriting plain.
        let plain_ino = std::fs::metadata(&plain).unwrap().ino();
        std::fs::write(&gz, b"corrupt-gz").unwrap();
        assert_eq!(super::put(&tx, d.path(), super::kind::BUNDLE, text).unwrap(), b3);
        assert_eq!(std::fs::metadata(&plain).unwrap().ino(), plain_ino);
        let mut decoded = Vec::new();
        super::open_text(d.path(), &b3)
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, text);
        assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
    }

    #[test]
    fn verify_text_reader_distinguishes_underlying_io_errors_from_invalid_gzip() {
        struct FailReader {
            kind: std::io::ErrorKind,
        }
        impl std::io::Read for FailReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(self.kind, "injected os read failure"))
            }
        }

        let b3 = picket_api::ids::object_id(b"ok\n");
        for kind in [
            std::io::ErrorKind::InvalidInput,
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::PermissionDenied,
        ] {
            let err = super::verify_text_reader(FailReader { kind }, true, &b3, Some(1024)).unwrap_err();
            assert!(
                matches!(err, super::VerifyError::Io(_)),
                "underlying OS {kind:?} must propagate as VerifyError::Io, got {err:?}"
            );
        }

        // Corrupt gzip bytes delivered cleanly by the underlying reader map to VerifyError::Corrupt.
        let err = super::verify_text_reader(
            std::io::Cursor::new(b"\x1f\x8b\x08\x00not-gzip".as_slice()),
            true,
            &b3,
            Some(1024),
        )
        .unwrap_err();
        assert!(matches!(err, super::VerifyError::Corrupt(_)), "got {err:?}");
    }

    #[test]
    fn adopt_prepared_staged_detects_concurrent_identity_change_and_preserves_staging_for_retry() {
        use std::io::Read;

        let d = tempfile::tempdir().unwrap();
        let staging = d.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let text = b"||concurrent-identity.example^\n";
        let mut w = stage_sync_in(&staging, "f", 1 << 20).unwrap();
        w.write(text).unwrap();
        let mut file = w.finish().unwrap();
        let b3 = file.blake3().to_string();

        // Prepare while blob is Missing.
        let plan = super::prepare_staged_text(d.path(), &mut file).unwrap();
        assert!(plan.needs_gz());

        // Concurrently, another actor writes a corrupt plain blob before adoption runs.
        let plain = super::path(d.path(), &b3).unwrap();
        std::fs::create_dir_all(plain.parent().unwrap()).unwrap();
        std::fs::write(&plain, b"corrupt-concurrent").unwrap();

        // Adoption detects the identity mismatch and returns Changed without consuming `file`.
        let err = super::adopt_prepared_staged(d.path(), &mut file, plan).unwrap_err();
        assert!(matches!(err, super::AdoptError::Changed));
        assert!(file.is_staged(), "staged file must stay alive for retry");

        // Re-preparing off-writer sees CorruptPlain and retries cleanly.
        let plan2 = super::prepare_staged_text(d.path(), &mut file).unwrap();
        assert!(!plan2.needs_gz());
        assert!(plan2.needs_plain());
        super::adopt_prepared_staged(d.path(), &mut file, plan2).unwrap();
        assert!(!super::gz_path(d.path(), &b3).unwrap().exists());
        let mut out = Vec::new();
        super::open_text(d.path(), &b3)
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, text);
        assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
    }

    #[test]
    fn adopt_prepared_staged_persistent_eio_on_blobs_dir_syncs_complete_chain_on_reuse_before_registration() {
        let d = tempfile::tempdir().unwrap();
        let staging = d.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut conn = crate::db::open_connection(&opts, 1024).unwrap();

        let stage = |bytes: &[u8]| {
            let mut w = stage_sync_in(&staging, "f", 1 << 20).unwrap();
            w.write(bytes).unwrap();
            w.finish().unwrap()
        };

        let text = b"||durable-chain.example^\n";
        let b3 = picket_api::ids::object_id(text);
        let gz = super::gz_path(d.path(), &b3).unwrap();
        let blobs_root = d.path().join(super::BLOBS_DIR);
        let chain = vec![
            gz.parent().unwrap().to_path_buf(),
            blobs_root.clone(),
            d.path().to_path_buf(),
        ];

        // Attempt 1: fsync(blobs/) fails with EIO AFTER rename. Transaction rolls back with zero
        // registration even though renamed bytes are now present on disk.
        let mut file1 = stage(text);
        let plan1 = super::prepare_staged_text(d.path(), &mut file1).unwrap();
        assert!(plan1.needs_gz());
        super::fsync_hook::take();
        super::fsync_hook::fail_next(&blobs_root);
        {
            let tx = conn.transaction().unwrap();
            let err = super::adopt_prepared_staged(d.path(), &mut file1, plan1).unwrap_err();
            assert!(matches!(err, super::AdoptError::Other(_)));
            drop(tx);
        }
        drop(file1);
        assert!(
            gz.try_exists().unwrap(),
            "bytes were renamed before fsync(blobs/) failed"
        );
        assert!(
            super::info(&conn, &b3).unwrap().is_none(),
            "must not register after fsync EIO"
        );

        // Attempt 2 (persistent EIO on blobs/): off-writer prepare sees Valid bytes (!needs_write),
        // reuse path must still sync the full chain through data_dir and fail on blobs/ without
        // registering.
        let mut file2 = stage(text);
        let plan2 = super::prepare_staged_text(d.path(), &mut file2).unwrap();
        assert!(!plan2.needs_write(), "reuse path after prior rename");
        super::fsync_hook::take();
        super::fsync_hook::fail_next(&blobs_root);
        {
            let tx = conn.transaction().unwrap();
            let err = super::adopt_prepared_staged(d.path(), &mut file2, plan2).unwrap_err();
            assert!(matches!(err, super::AdoptError::Other(_)));
            drop(tx);
        }
        assert!(
            file2.is_staged(),
            "failed reuse sync must not discard staging prematurely"
        );
        drop(file2);
        assert!(
            super::info(&conn, &b3).unwrap().is_none(),
            "persistent EIO on blobs/ must keep blob unregistered"
        );

        // Attempt 3 (EIO cleared): reuse path syncs the complete directory chain through data_dir
        // before committing exactly one registration (refcount = 1).
        let mut file3 = stage(text);
        let plan3 = super::prepare_staged_text(d.path(), &mut file3).unwrap();
        assert!(!plan3.needs_write());
        super::fsync_hook::take();
        {
            let tx = conn.transaction().unwrap();
            super::adopt_prepared_staged(d.path(), &mut file3, plan3).unwrap();
            assert_eq!(super::fsync_hook::take(), chain);
            super::register(&tx, &b3, super::kind::DOWNLOAD, file3.size()).unwrap();
            tx.commit().unwrap();
        }
        let refcount: i64 = conn
            .query_row("SELECT refcount FROM blobs WHERE blake3 = ?1", [&b3], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            refcount, 1,
            "zero duplicate registrations across failed sync retries"
        );
        assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);

        // Verify every other blob writer's placement + reuse syncs the full chain through data_dir.
        let src = d.path().join("src.txt");
        let other = b"||other-chain.example^\n";
        std::fs::write(&src, other).unwrap();
        let ob3 = picket_api::ids::object_id(other);
        let ochain = vec![
            super::path(d.path(), &ob3)
                .unwrap()
                .parent()
                .unwrap()
                .to_path_buf(),
            blobs_root.clone(),
            d.path().to_path_buf(),
        ];

        // write_file placement + reuse after each link fails (simulating cold-start durability)
        for failing in &ochain {
            super::forget_durable(d.path());
            std::fs::remove_file(super::path(d.path(), &ob3).unwrap()).ok();
            super::fsync_hook::take();
            super::fsync_hook::fail_next(failing);
            assert!(super::write_file(d.path(), other).is_err());
            super::fsync_hook::take();
            assert_eq!(super::write_file(d.path(), other).unwrap(), ob3);
            assert_eq!(super::fsync_hook::take(), ochain);
        }

        // copy_in reuse syncs full chain on a fresh start
        super::forget_durable(d.path());
        super::fsync_hook::take();
        assert_eq!(
            super::copy_in(d.path(), &src, &ob3, 1024).unwrap(),
            other.len() as u64
        );
        assert_eq!(super::fsync_hook::take(), ochain);

        // copy_in_text reuse syncs full chain on a fresh start
        super::forget_durable(d.path());
        super::fsync_hook::take();
        assert_eq!(
            super::copy_in_text(d.path(), &src, &ob3, 1024).unwrap(),
            other.len() as u64
        );
        assert_eq!(super::fsync_hook::take(), ochain);

        // put reuse syncs full chain on a fresh start
        super::forget_durable(d.path());
        super::fsync_hook::take();
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(
                super::put(&tx, d.path(), super::kind::DOWNLOAD, other).unwrap(),
                ob3
            );
            assert_eq!(super::fsync_hook::take(), ochain);
        }
    }

    #[tokio::test]
    async fn sweep_unregistered_cleans_64_failed_novel_placements_and_preserves_registered_blob() {
        let d = tempfile::tempdir().unwrap();
        let staging = d.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();

        let stage = |bytes: &[u8]| {
            let mut w = picket_download::ctx::stage_sync_in(&staging, "f", 1024).unwrap();
            w.write(bytes).unwrap();
            w.finish().unwrap()
        };

        // Store and register one healthy blob that must survive the orphan sweep.
        let healthy = b"||keep-healthy.example^\n";
        let healthy_b3 = picket_api::ids::object_id(healthy);
        {
            let mut f = stage(healthy);
            let plan = super::prepare_staged_text(d.path(), &mut f).unwrap();
            super::adopt_prepared_staged(d.path(), &mut f, plan).unwrap();
            let b = healthy_b3.clone();
            let sz = f.size();
            db.write(move |c| {
                let tx = c.transaction()?;
                super::register(&tx, &b, super::kind::DOWNLOAD, sz)?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        }

        // Fail 64 novel placements after rename (rotating EIO across prefix/, blobs/, and data_dir)
        // so 64 unregistered .gz files sit on disk without any blobs rows.
        let blobs_root = d.path().join(super::BLOBS_DIR);
        let mut orphan_paths = Vec::with_capacity(64);
        for idx in 0..64usize {
            super::forget_durable(d.path());
            let body = format!("||orphan-novel-{idx}.example^\n");
            let mut f = stage(body.as_bytes());
            let b3 = f.blake3().to_string();
            let gz = super::gz_path(d.path(), &b3).unwrap();
            let prefix = gz.parent().unwrap().to_path_buf();
            let fail_dir = match idx % 3 {
                0 => prefix,
                1 => blobs_root.clone(),
                _ => d.path().to_path_buf(),
            };
            let plan = super::prepare_staged_text(d.path(), &mut f).unwrap();
            let _fail = super::fsync_hook::ScopedFail::new(fail_dir);
            assert!(
                super::adopt_prepared_staged(d.path(), &mut f, plan).is_err(),
                "novel placement {idx} must fail EIO"
            );
            assert!(gz.exists(), "rename placed orphan {idx} before fsync failed");
            orphan_paths.push(gz);
        }

        // Also place referenced recovery blobs whose `blobs` rows are missing (named only by
        // `manual_files`, `feed_runs`, and `feed_imports`), simulating EIO after repair rename
        // before restart: startup sweep must preserve all three while deleting all 64 orphans
        // without per-orphan scans of `manual_files` or `feed_imports`.
        let recovery = b"||keep-referenced-recovery.example^\n";
        let recovery_b3 = picket_api::ids::object_id(recovery);
        let recovery_gz = super::gz_path(d.path(), &recovery_b3).unwrap();
        let run_recovery = b"||keep-run-referenced.example^\n";
        let run_recovery_b3 = picket_api::ids::object_id(run_recovery);
        let run_recovery_gz = super::gz_path(d.path(), &run_recovery_b3).unwrap();
        let import_recovery = b"||keep-import-referenced.example^\n";
        let import_recovery_b3 = picket_api::ids::object_id(import_recovery);
        let import_recovery_gz = super::gz_path(d.path(), &import_recovery_b3).unwrap();
        {
            for (bytes, gz) in [
                (recovery.as_slice(), &recovery_gz),
                (run_recovery.as_slice(), &run_recovery_gz),
                (import_recovery.as_slice(), &import_recovery_gz),
            ] {
                let mut f = stage(bytes);
                let plan = super::prepare_staged_text(d.path(), &mut f).unwrap();
                let _fail = super::fsync_hook::ScopedFail::new(d.path().join(super::BLOBS_DIR));
                assert!(super::adopt_prepared_staged(d.path(), &mut f, plan).is_err());
                assert!(gz.exists());
            }
            let b = recovery_b3.clone();
            let v = picket_api::ids::short_id(&b).to_string();
            let rb = run_recovery_b3.clone();
            let rv = picket_api::ids::short_id(&rb).to_string();
            let ib = import_recovery_b3.clone();
            db.write(move |c| {
                let tx = c.transaction()?;
                tx.execute(
                    "INSERT INTO feeds(id, name, category, enabled, provider_id, file, format, format_options_json, modes_json, rule_policy_json, update_gates_json)
                     VALUES ('m-rec', 'MRec', 'mixed', 1, NULL, NULL, 'plain', '{}', '{}', '{}', '{}')",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO manual_files(feed_id, blob, version, saved_at)
                     VALUES ('m-rec', ?1, ?2, '2026-11-24T12:00:00Z')",
                    rusqlite::params![b, v],
                )?;
                tx.execute(
                    "INSERT INTO feed_runs(id, feed_id, version, blob, status, kind)
                     VALUES (1, 'm-rec', ?1, ?2, 'accepted', 'save')",
                    rusqlite::params![rv, rb],
                )?;
                tx.execute(
                    "INSERT INTO feed_imports(id, feed_id, blob, source_gen, params_json, at)
                     VALUES (1, 'm-rec', ?1, NULL, '{}', '2026-11-24T12:00:00Z')",
                    rusqlite::params![ib],
                )?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        }

        // Actual startup sweep removes all 64 orphan files while keeping both the registered
        // healthy blob and all live-referenced recovery blobs whose `blobs` rows are missing.
        let lock = std::sync::Arc::new(crate::instance::lock_data_dir(d.path()).unwrap());
        let removed = super::sweep_unregistered(&db, d.path(), lock).await.unwrap();
        assert_eq!(removed, 64);
        for p in &orphan_paths {
            assert!(!p.exists(), "orphan {} must be deleted by sweep", p.display());
        }
        assert!(super::gz_path(d.path(), &healthy_b3).unwrap().exists());
        assert!(
            recovery_gz.exists(),
            "manual_files recovery blob must survive startup sweep even with missing blobs row"
        );
        assert!(
            run_recovery_gz.exists(),
            "feed_runs recovery blob must survive startup sweep even with missing blobs row"
        );
        assert!(
            import_recovery_gz.exists(),
            "feed_imports recovery blob must survive startup sweep even with missing blobs row"
        );
        assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);

        // Repeat a sync sweep check with one more failed novel placement.
        super::forget_durable(d.path());
        let extra = b"||orphan-sync-sweep.example^\n";
        let mut f = stage(extra);
        let extra_b3 = f.blake3().to_string();
        let extra_gz = super::gz_path(d.path(), &extra_b3).unwrap();
        let plan = super::prepare_staged_text(d.path(), &mut f).unwrap();
        {
            let _fail = super::fsync_hook::ScopedFail::new(blobs_root.clone());
            assert!(super::adopt_prepared_staged(d.path(), &mut f, plan).is_err());
        }
        assert!(extra_gz.exists());
        let data_dir = d.path().to_path_buf();
        let sync_removed = db
            .read(move |c| super::sweep_unregistered_sync(c, &data_dir))
            .await
            .unwrap();
        assert_eq!(sync_removed, 1);
        assert!(!extra_gz.exists());
        assert!(super::gz_path(d.path(), &healthy_b3).unwrap().exists());
        assert!(recovery_gz.exists());
        assert!(run_recovery_gz.exists());
        assert!(import_recovery_gz.exists());
    }

    #[test]
    fn bounded_raw_latches_limit_error_and_verifies_exact_limit() {
        use std::io::Read;

        let d = tempfile::tempdir().unwrap();
        let b3 = blake3::hash(b"abc").to_hex().to_string();
        let plain = super::path(d.path(), &b3).unwrap();
        std::fs::create_dir_all(plain.parent().unwrap()).unwrap();

        // Exact limit verifies cleanly.
        std::fs::write(&plain, b"abc").unwrap();
        let mut exact = super::open_bounded_text(d.path(), &b3, 3).unwrap();
        let mut out = Vec::new();
        exact.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc");

        // One extra byte past the limit fails and stays latched across subsequent reads rather
        // than returning EOF that would falsely verify `abc`.
        std::fs::write(&plain, b"abcX").unwrap();
        let mut over = super::open_bounded_text(d.path(), &b3, 3).unwrap();
        let mut buf = [0u8; 3];
        assert_eq!(over.read(&mut buf).unwrap(), 3);
        assert_eq!(&buf, b"abc");
        assert!(over.read(&mut buf).is_err());
        assert!(
            over.read(&mut buf).is_err(),
            "subsequent read after raw-limit violation must stay an error, never verified EOF"
        );
    }

    #[test]
    fn inspect_text_plan_reclassifies_over_limit_gz_when_plain_verifies() {
        let d = tempfile::tempdir().unwrap();
        let body = b"valid-plain-rule.example\n";
        let b3 = blake3::hash(body).to_hex().to_string();
        let plain = super::path(d.path(), &b3).unwrap();
        let gz = super::gz_path(d.path(), &b3).unwrap();
        std::fs::create_dir_all(plain.parent().unwrap()).unwrap();
        std::fs::write(&plain, body).unwrap();
        // Oversized corrupt gzip exceeding raw_gzip_cap(1024) triggers heuristic OverLimit on first
        // pass, but must be re-inspected as Corrupt once plain proves the exact decoded size.
        let oversized = vec![0u8; usize::try_from(super::raw_gzip_cap(1024) + 16).unwrap()];
        std::fs::write(&gz, &oversized).unwrap();

        let plan = super::inspect_text_plan(d.path(), &b3, Some(1024)).unwrap();
        assert_eq!(plan.verified_size, Some(body.len() as u64));
        assert!(matches!(plan.plain, super::RepState::Valid(_)));
        assert!(matches!(plan.gz, super::RepState::Corrupt(_)));
        assert!(plan.needs_write());
    }
}
