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
    let kind = match std::fs::File::open(&gz) {
        Ok(f) => TextKind::Gz(Box::new(flate2::bufread::MultiGzDecoder::new(
            std::io::BufReader::with_capacity(64 * 1024, wrap(f)),
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => TextKind::Plain(wrap(std::fs::File::open(
            path(data_dir, b3).map_err(std::io::Error::other)?,
        )?)),
        Err(e) => return Err(e),
    };
    Ok(Text::new(kind, b3))
}

/// State of an existing text blob on disk for content id `b3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExistingText {
    /// Neither `<b3>.gz` nor `<b3>` exists.
    Missing,
    /// Preferred `<b3>.gz` exists and decodes cleanly with matching BLAKE3 digest.
    ValidGz,
    /// `<b3>.gz` is absent; legacy or shared plain `<b3>` exists and hashes to `b3`.
    ValidPlain,
    /// Preferred `<b3>.gz` exists but failed gzip decoding, size bound, or BLAKE3 verification.
    CorruptGz,
    /// `<b3>.gz` is absent; legacy or shared plain `<b3>` exists but failed size bound or BLAKE3 verification.
    CorruptPlain,
}

impl ExistingText {
    pub(crate) fn is_valid(self) -> bool {
        matches!(self, Self::ValidGz | Self::ValidPlain)
    }
}

fn is_text_corruption(e: &std::io::Error, gzip: bool) -> bool {
    if e.get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<DigestMismatch>)
    {
        return true;
    }
    gzip && matches!(
        e.kind(),
        std::io::ErrorKind::InvalidData
            | std::io::ErrorKind::InvalidInput
            | std::io::ErrorKind::UnexpectedEof
    )
}

fn verify_text_file(
    file: &mut std::fs::File,
    gzip: bool,
    b3: &str,
    max_decoded: Option<u64>,
) -> std::io::Result<()> {
    use std::io::Read;
    if !gzip && let Some(limit) = max_decoded {
        let meta = file.metadata()?;
        if meta.is_file() && meta.len() > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                DigestMismatch {
                    expected: b3.to_string(),
                    actual: String::new(),
                },
            ));
        }
    }
    let kind = if gzip {
        TextKind::Gz(Box::new(flate2::bufread::MultiGzDecoder::new(
            std::io::BufReader::with_capacity(64 * 1024, file),
        )))
    } else {
        TextKind::Plain(file)
    };
    let mut reader = Text::new(kind, b3);
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if max_decoded.is_some_and(|limit| total > limit) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        DigestMismatch {
                            expected: b3.to_string(),
                            actual: String::new(),
                        },
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Checks whether feed file `b3` already exists and verifies intact on disk, distinguishing
/// intact files, missing files, corrupt gzip/plain files, and non-corruption I/O errors.
pub(crate) fn inspect_text(data_dir: &Path, b3: &str, max_decoded: Option<u64>) -> Result<ExistingText> {
    let gz = gz_path(data_dir, b3)?;
    match std::fs::File::open(&gz) {
        Ok(mut f) => match verify_text_file(&mut f, true, b3, max_decoded) {
            Ok(()) => return Ok(ExistingText::ValidGz),
            Err(e) if is_text_corruption(&e, true) => return Ok(ExistingText::CorruptGz),
            Err(e) => return Err(e.into()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let plain = path(data_dir, b3)?;
    match std::fs::File::open(&plain) {
        Ok(mut f) => match verify_text_file(&mut f, false, b3, max_decoded) {
            Ok(()) => Ok(ExistingText::ValidPlain),
            Err(e) if is_text_corruption(&e, false) => Ok(ExistingText::CorruptPlain),
            Err(e) => Err(e.into()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ExistingText::Missing),
        Err(e) => Err(e.into()),
    }
}

fn inspect_plain(data_dir: &Path, b3: &str, max_decoded: Option<u64>) -> Result<bool> {
    let plain = path(data_dir, b3)?;
    match std::fs::File::open(&plain) {
        Ok(mut f) => match verify_text_file(&mut f, false, b3, max_decoded) {
            Ok(()) => Ok(true),
            Err(e) if is_text_corruption(&e, false) => Ok(false),
            Err(e) => Err(e.into()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Opens feed file `b3`, verifies its full decoded contents against its BLAKE3 object id (up to
/// `max_decoded` bytes) on that single opened file descriptor, rewinds it to offset 0, and
/// returns a verifying [`Text`] reader ready to stream.
pub fn open_verified_text(data_dir: &Path, b3: &str, max_decoded: u64) -> std::io::Result<Text> {
    use std::io::{Seek, SeekFrom};
    let gz = gz_path(data_dir, b3).map_err(std::io::Error::other)?;
    let (mut file, gzip) = match std::fs::File::open(&gz) {
        Ok(f) => (f, true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
            std::fs::File::open(path(data_dir, b3).map_err(std::io::Error::other)?)?,
            false,
        ),
        Err(e) => return Err(e),
    };
    verify_text_file(&mut file, gzip, b3, Some(max_decoded))?;
    file.seek(SeekFrom::Start(0))?;
    let kind = if gzip {
        TextKind::Gz(Box::new(flate2::bufread::MultiGzDecoder::new(
            std::io::BufReader::with_capacity(64 * 1024, file),
        )))
    } else {
        TextKind::Plain(file)
    };
    Ok(Text::new(kind, b3))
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

/// Moves the finished file `tmp` (under `staging/`, synced) into the store at `dst`.
fn place(tmp: &Path, dst: &Path) -> Result<()> {
    let dir = dst.parent().context("blob dir")?;
    crate::util::ensure_dir(dir)?;
    if let Err(e) = std::fs::rename(tmp, dst) {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(tmp);
        return Err(e).with_context(|| format!("move a blob into {}", dir.display()));
    }
    crate::util::fsync_dir(dir)?;
    Ok(())
}

/// Moves the gzip form `gz` of feed file `b3` (under `staging/`, synced) into the store. Called
/// in the writer's turn, in the transaction that registers the blob, so no collection comes
/// between the file and its row.
pub fn place_text(data_dir: &Path, b3: &str, gz: &Path) -> Result<()> {
    place(gz, &gz_path(data_dir, b3)?)
}

/// Stores `bytes` (if new or repairing a corrupted file), registers it and adds one reference.
/// Returns its BLAKE3.
pub fn put(tx: &Transaction<'_>, data_dir: &Path, kind: &str, bytes: &[u8]) -> Result<String> {
    let b3 = picket_api::ids::object_id(bytes);
    let expected_len = Some(bytes.len() as u64);
    let write_target = if is_text_kind(kind) {
        match inspect_text(data_dir, &b3, expected_len)? {
            ExistingText::ValidGz | ExistingText::ValidPlain => None,
            ExistingText::Missing | ExistingText::CorruptGz => Some((true, gz_path(data_dir, &b3)?)),
            ExistingText::CorruptPlain => Some((false, path(data_dir, &b3)?)),
        }
    } else if inspect_plain(data_dir, &b3, expected_len)? {
        None
    } else {
        Some((false, path(data_dir, &b3)?))
    };
    if let Some((gzip, dst)) = write_target {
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
        place(&tmp, &dst)?;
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
    let matches = || -> std::io::Result<bool> {
        let mut file = std::fs::File::open(&p)?;
        if file.metadata()?.len() != bytes.len() as u64 {
            return Ok(false);
        }
        let mut hash = blake3::Hasher::new();
        hash.update_reader(&mut file)?;
        Ok(hash.finalize().to_hex().as_str() == b3)
    };
    match matches() {
        Ok(true) => return Ok(b3),
        Ok(false) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) => {}
        Err(e) => return Err(e.into()),
    }
    let dir = p.parent().context("blob dir")?;
    crate::util::ensure_dir(dir)?;
    let staging = data_dir.join("staging");
    crate::util::ensure_dir(&staging)?;
    let tmp = staging.join(format!("blob-{}-{}.tmp", &b3[..16], crate::util::random_hex(8)));
    crate::util::write_private_new(&tmp, bytes)?;
    if let Err(e) = std::fs::rename(&tmp, &p) {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("move a blob into {}", dir.display()));
    }
    crate::util::fsync_dir(dir)?;
    Ok(b3)
}

/// Registers a blob [`write_file`] wrote, as `kind`, and adds one reference (one per version that
/// names it).
pub fn register_named(tx: &Transaction<'_>, b3: &str, kind: &str, size: u64) -> Result<()> {
    register(tx, b3, kind, size)
}

/// Streams the file at `src` into the blob store as `expected` (its BLAKE3), through
/// `staging/` (emptied at every start), checking the hash and the size bound before the rename,
/// so the store never holds a partial or different file. Filesystem only: register it with
/// [`register`]. Returns the size.
pub fn copy_in(data_dir: &Path, src: &Path, expected: &str, max: u64) -> Result<u64> {
    use std::io::{Read, Write};
    let dst = path(data_dir, expected)?;
    if let Ok(m) = std::fs::metadata(&dst) {
        return Ok(m.len());
    }
    let dir = dst.parent().context("blob dir")?;
    crate::util::ensure_dir(dir)?;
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
        std::fs::rename(&tmp, &dst).with_context(|| format!("move a blob into {}", dir.display()))?;
        crate::util::fsync_dir(dir)?;
        Ok(total)
    })();
    if result.is_err() {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// [`copy_in`] for a feed file: the store gets its gzip form, unless an intact text blob already
/// exists (a corrupted gzip or legacy plain blob is atomically replaced in place). Returns the
/// text's size.
pub fn copy_in_text(data_dir: &Path, src: &Path, expected: &str, max: u64) -> Result<u64> {
    use std::io::{Read, Write};
    enum Out {
        Skip,
        Gz(
            flate2::write::GzEncoder<std::io::BufWriter<std::fs::File>>,
            PathBuf,
        ),
        Plain(std::io::BufWriter<std::fs::File>, PathBuf),
    }
    let existing = inspect_text(data_dir, expected, Some(max))?;
    let staging = data_dir.join("staging");
    crate::util::ensure_dir(&staging)?;
    let tmp = staging.join(format!(
        "blob-{}-{}.tmp",
        &expected[..16],
        crate::util::random_hex(8)
    ));
    let result = (|| -> Result<u64> {
        let mut input = std::fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
        let mut out = match existing {
            ExistingText::ValidGz | ExistingText::ValidPlain => Out::Skip,
            ExistingText::Missing | ExistingText::CorruptGz => Out::Gz(
                flate2::write::GzEncoder::new(
                    std::io::BufWriter::with_capacity(64 * 1024, create_private(&tmp)?),
                    flate2::Compression::default(),
                ),
                gz_path(data_dir, expected)?,
            ),
            ExistingText::CorruptPlain => Out::Plain(
                std::io::BufWriter::with_capacity(64 * 1024, create_private(&tmp)?),
                path(data_dir, expected)?,
            ),
        };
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
            match &mut out {
                Out::Skip => {}
                Out::Gz(e, _) => e.write_all(&buf[..n])?,
                Out::Plain(w, _) => w.write_all(&buf[..n])?,
            }
        }
        if hasher.finalize().to_hex().as_str() != expected {
            bail!("{} changed while it was copied", src.display());
        }
        match out {
            Out::Skip => {}
            Out::Gz(e, dst) => {
                let f = e
                    .finish()?
                    .into_inner()
                    .map_err(std::io::IntoInnerError::into_error)?;
                f.sync_all()?;
                drop(f);
                place(&tmp, &dst)?;
            }
            Out::Plain(w, dst) => {
                let f = w.into_inner().map_err(std::io::IntoInnerError::into_error)?;
                f.sync_all()?;
                drop(f);
                place(&tmp, &dst)?;
            }
        }
        Ok(total)
    })();
    if result.is_err() {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(&tmp);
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

fn list_blob_files(root: &Path) -> Vec<(String, PathBuf)> {
    let Ok(dirs) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for d in dirs.flatten() {
        if !d.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Some(prefix) = d.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if prefix.len() != 2 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(d.path()) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            // Only what this store names `blobs/<b3[0:2]>/<b3>`, or a feed file's `<b3>.gz`.
            let b3 = name.strip_suffix(GZ).unwrap_or(name);
            if picket_api::ids::is_object_id(b3)
                && b3.starts_with(&prefix)
                && e.file_type().is_ok_and(|t| t.is_file())
            {
                out.push((b3.to_string(), e.path()));
            }
        }
    }
    out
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

/// Synchronous [`sweep_unregistered`] for tools. Run at startup before any blob writer starts.
#[doc(hidden)]
pub fn sweep_unregistered_sync(c: &rusqlite::Connection, data_dir: &Path) -> Result<usize> {
    let files = list_blob_files(&data_dir.join(BLOBS_DIR));
    if files.is_empty() {
        return Ok(0);
    }
    Ok(remove_unnamed(unnamed_files(c, files)?))
}

/// Removes the store's files that no `blobs` row names (module docs: at start); how many. Only
/// at start, before anything writes blobs: a writer puts a blob's file in place before the commit
/// that registers it, and reuses a file already there.
pub async fn sweep_unregistered(db: &crate::db::Db, data_dir: &Path) -> Result<usize> {
    let root = data_dir.join(BLOBS_DIR);
    let files = tokio::task::spawn_blocking(move || list_blob_files(&root)).await?;
    if files.is_empty() {
        return Ok(0);
    }
    let unnamed = db.read(move |c| unnamed_files(c, files)).await?;
    Ok(tokio::task::spawn_blocking(move || remove_unnamed(unnamed)).await?)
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

/// Adopt a verified feed file in the same writer turn that registers its blob, replacing any
/// existing gzip or legacy plain blob whose stored bytes fail validation.
pub fn store_staged(data_dir: &Path, file: &mut picket_download::StagedFile) -> Result<()> {
    if !file.is_staged() {
        return Ok(());
    }
    match inspect_text(data_dir, file.blake3(), Some(file.size()))? {
        ExistingText::ValidGz | ExistingText::ValidPlain => {
            file.discard();
            Ok(())
        }
        ExistingText::Missing | ExistingText::CorruptGz => {
            file.publish(|id, path| place_text(data_dir, id, path))
        }
        ExistingText::CorruptPlain => {
            let dst = path(data_dir, file.blake3())?;
            file.publish_plain(|plain| place(plain, &dst))
        }
    }
}
#[cfg(test)]
mod staging_tests {
    use picket_download::ctx::stage_sync_in;
    /// A staged feed file becomes the store's gzip form, compressed ahead or not, and leaves
    /// nothing in `staging/`; one that is dropped takes its gzip form along.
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

        // Not compressed ahead: the store does it.
        let mut g = stage("||b.example^\n");
        super::store_staged(d.path(), &mut g).unwrap();
        assert_eq!(read(g.blake3()), "||b.example^\n");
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
                    super::store_staged(&root, &mut f).unwrap();
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let mut out = String::new();
        super::open_verified_text(d.path(), &b3, 1 << 20)
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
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
        let mut reader = super::open_verified_text(d.path(), &gz_b3, 1024).unwrap();
        let mut out = String::new();
        reader.read_to_string(&mut out).unwrap();
        assert_eq!(out, content);
        assert!(reader.is_verified());

        // Decoded size exceeding max_decoded is rejected before returning a reader.
        let err = match super::open_verified_text(d.path(), &gz_b3, 4) {
            Ok(_) => panic!("expected max_decoded rejection"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // Digest mismatch on gzip fails before returning any reader.
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b"||wrong.example^\n").unwrap();
        std::fs::write(super::gz_path(d.path(), &gz_b3).unwrap(), enc.finish().unwrap()).unwrap();
        let err = match super::open_verified_text(d.path(), &gz_b3, 1024) {
            Ok(_) => panic!("expected digest mismatch"),
            Err(e) => e,
        };
        assert!(
            err.get_ref()
                .is_some_and(<dyn std::error::Error + Send + Sync>::is::<super::DigestMismatch>)
        );

        // Corrupt gzip fails before returning any reader.
        std::fs::write(super::gz_path(d.path(), &gz_b3).unwrap(), b"not-gzip").unwrap();
        assert!(super::open_verified_text(d.path(), &gz_b3, 1024).is_err());

        // Missing blob returns NotFound.
        super::remove(d.path(), &gz_b3);
        let err = match super::open_verified_text(d.path(), &gz_b3, 1024) {
            Ok(_) => panic!("expected NotFound"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);

        // Valid plain blob also verifies and rewinds cleanly; tampered plain fails before return.
        let plain_b3 = super::put(&tx, d.path(), super::kind::BUNDLE, b"plain.example\n").unwrap();
        let mut reader = super::open_verified_text(d.path(), &plain_b3, 1024).unwrap();
        let mut out = String::new();
        reader.read_to_string(&mut out).unwrap();
        assert_eq!(out, "plain.example\n");
        assert!(reader.is_verified());

        std::fs::write(super::path(d.path(), &plain_b3).unwrap(), b"wrong.example\n").unwrap();
        let err = match super::open_verified_text(d.path(), &plain_b3, 1024) {
            Ok(_) => panic!("expected plain digest mismatch"),
            Err(e) => e,
        };
        assert!(
            err.get_ref()
                .is_some_and(<dyn std::error::Error + Send + Sync>::is::<super::DigestMismatch>)
        );
    }
}
