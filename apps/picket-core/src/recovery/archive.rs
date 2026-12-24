//! The instance backup's file format (decision record 0240): a tar stream compressed as one zstd
//! frame (`.tar.zst`), written and read in bounded memory.
//!
//! | Entry | What |
//! |---|---|
//! | `manifest.json` | always first: [`Manifest`] (the format, the release and schema that wrote it, the instance, what the archive holds and leaves out, the size and BLAKE3 of every file but the bulk ones) |
//! | `data/core.db` | a consistent snapshot of `core.db` (`VACUUM INTO`) |
//! | `data/.picket-core-instance`, `data/secrets.key`, `data/identity/*`, `data/lanca/*` | the marker and the key material the recovery contract needs |
//! | `data/blobs/<xx>/<blake3>[.gz]` | every blob a `blobs` row names, in the forms the store holds it: the plain file, whose name is its hash, or a feed file's gzip form, whose text has that hash |
//! | `data/feeds/<dir>/<file>` | every feed segment a `feed_segments` row names, with its size and hash |
//! | `data/bundles/<dir>/<file>` | every key-set file a `bundle_store` row names, with its size and hash |
//!
//! Only regular files, each once, under the paths above ([`classify`]). The bulk files are
//! checked against the rows of the archive's own `core.db` that name them (`candidate`), every
//! other file against the manifest, and `core.db` itself by its hash and `integrity_check`.
//!
//! **Bounds** ([`Limits`]; README §2 Bounded): the compressed and unpacked bytes, the entries,
//! each entry's size, the manifest's size and the decoder's window are capped; a stream past any
//! cap is refused as soon as it passes it, before more is written. These are supported limits,
//! not measurements.

use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// What `manifest.json`'s `format` says.
pub const FORMAT: &str = "picket-core-backup";
/// This release's archive format version. A release reads the versions it lists in
/// [`READS`]; there is no conversion from others (README §2 Compatibility: core never migrates).
pub const FORMAT_VERSION: u32 = 1;
/// The archive format versions this release reads.
pub const READS: &[u32] = &[1];
/// The manifest's name, the archive's first entry.
pub const MANIFEST: &str = "manifest.json";
/// Where the instance's files are in the archive.
pub const DATA: &str = "data";

/// What the archive's reader allows (README §2 Bounded). Supported limits, not measurements:
/// [`Limits::default`] holds an instance of the sizes storage.md §1 plans for with a wide margin,
/// and tests lower them.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The archive file itself.
    pub compressed: u64,
    /// Every entry's bytes together, as unpacked.
    pub unpacked: u64,
    /// Entries, the manifest included.
    pub entries: u64,
    /// One entry (in practice `core.db`, the largest file).
    pub entry: u64,
    /// The zstd window the decoder accepts: what it keeps in memory besides its buffers.
    pub window: u64,
}

/// `manifest.json` past this is refused.
pub const MAX_MANIFEST: u64 = 1024 * 1024;
/// The room the validation's index takes per file ([`read_entries`]).
pub const INDEX_BYTES_PER_FILE: u64 = 2048;
/// A listed file other than `core.db` (the marker, a key, a certificate, `secrets.key`).
pub const MAX_LISTED: u64 = 1024 * 1024;

impl Default for Limits {
    fn default() -> Self {
        Self {
            compressed: 64 << 30,
            unpacked: 128 << 30,
            entries: 4_000_000,
            entry: 64 << 30,
            // The writer's window is far smaller ([`compress`]): this only bounds what a crafted
            // frame can make the decoder hold.
            window: 16 << 20,
        }
    }
}

/// `manifest.json` (module docs).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Manifest {
    /// Always [`FORMAT`].
    pub format: String,
    /// The archive format version ([`FORMAT_VERSION`]).
    pub format_version: u32,
    /// When the snapshot was taken.
    pub created_at: String,
    /// The release that wrote it.
    pub core_version: String,
    /// `core.db`'s schema version (`PRAGMA user_version`). A release restores only its own.
    pub core_schema: u32,
    /// The instance: its marker's id and core's identity fingerprint (`SHA256:…`, which edges pin).
    pub instance_id: String,
    pub fingerprint: String,
    /// The LAN CA root's fingerprint.
    pub lanca_fingerprint: String,
    /// Every entry under `data/` and their bytes together.
    pub entries: u64,
    pub bytes: u64,
    /// The bulk files, counted: blobs, feed segments, key-set files. Each is checked against
    /// the row of `core.db` that names it.
    pub blobs: u64,
    pub feed_segments: u64,
    pub key_set_files: u64,
    /// Every other file under `data/`, with its size and BLAKE3.
    pub files: Vec<FileSum>,
    /// What the instance has that the archive leaves out, in words.
    pub excluded: Vec<String>,
}

/// A file's size and BLAKE3 (hex).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FileSum {
    /// Under `data/`.
    pub path: String,
    pub size: u64,
    pub blake3: String,
}

/// What a path under `data/` is ([`classify`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `core.db`, the marker, `secrets.key`, `identity/*`, `lanca/*`: in the manifest's `files`.
    Listed,
    /// `blobs/<xx>/<blake3>`: its name is its hash.
    Blob(String),
    /// `blobs/<xx>/<blake3>.gz`: a feed file's gzip form; its text's hash is the name.
    BlobGz(String),
    /// `feeds/<dir>/<file>`.
    Segment(u64, String),
    /// `bundles/<dir>/<file>`.
    KeySetFile(u64, String),
}

/// The files of [`Kind::Listed`], the required first.
pub const REQUIRED: &[&str] = &[
    "core.db",
    crate::instance::MARKER,
    crate::config::secrets::SECRETS_KEY_FILE,
    "identity/core.key",
    "identity/core.crt",
    "lanca/ca.key",
    "lanca/ca.crt",
];
/// Listed files an archive may leave out: the managed web certificate, issued again at start
/// when missing (`web::managed_web_cert`).
pub const OPTIONAL: &[&str] = &["lanca/web.key", "lanca/web.crt"];

/// A file name the stores and blobs use: ASCII letters, digits, `.`, `_`, `-`, not starting with
/// a dot, at most 128 bytes.
pub(super) fn plain_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn dir_number(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 19
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    // A store row's directory is an i64: a larger number names none.
    s.parse::<i64>().ok().and_then(|d| u64::try_from(d).ok())
}

/// What `rel` (a path under `data/`) is, or `None` for a path the format doesn't have: anything
/// with an empty, `.` or `..` component, a leading `/`, or outside the patterns of the module
/// docs. The only way a name reaches the file system ([`unpack`]).
pub fn classify(rel: &str) -> Option<Kind> {
    if REQUIRED.contains(&rel) || OPTIONAL.contains(&rel) {
        return Some(Kind::Listed);
    }
    let parts: Vec<&str> = rel.split('/').collect();
    match parts.as_slice() {
        ["blobs", xx, name] if lower_hex(name, 64) && lower_hex(xx, 2) && name.starts_with(xx) => {
            Some(Kind::Blob((*name).to_string()))
        }
        ["blobs", xx, name]
            if name
                .strip_suffix(".gz")
                .is_some_and(|b| lower_hex(b, 64) && b.starts_with(xx))
                && lower_hex(xx, 2) =>
        {
            Some(Kind::BlobGz(name.trim_end_matches(".gz").to_string()))
        }
        ["feeds", dir, file] if plain_name(file) => {
            dir_number(dir).map(|d| Kind::Segment(d, (*file).to_string()))
        }
        ["bundles", dir, file] if plain_name(file) => {
            dir_number(dir).map(|d| Kind::KeySetFile(d, (*file).to_string()))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Writing

/// One file of an archive being written: where it is in the archive and where its bytes are.
#[derive(Clone, Debug)]
pub struct Source {
    /// Under `data/`.
    pub rel: String,
    pub path: PathBuf,
    pub size: u64,
    /// What a recovery compares the file with: checked as the file is written. `None` writes it
    /// unchecked.
    pub want: Option<Want>,
}

/// What a file holds by the row that names it: the size and BLAKE3 a recovery
/// finds ([`Unpacked`]), so for [`Kind::BlobGz`] its text's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Want {
    pub size: u64,
    pub blake3: [u8; 32],
}

/// A file of the instance that a recovery would refuse: missing bytes, unreadable, or not the
/// file its row names.
#[derive(Debug, thiserror::Error)]
#[error("{why}")]
pub struct Damaged {
    /// Under `data/`.
    pub rel: String,
    /// Names the file.
    pub why: String,
}

impl Damaged {
    pub fn new(rel: &str, why: String) -> Self {
        Self {
            rel: rel.to_string(),
            why,
        }
    }
}

/// A failed read of file `rel`: [`Damaged`] when its bytes are lost, else the moment's failure.
fn read_failure(rel: &str, e: io::Error) -> anyhow::Error {
    let why = format!("{rel} can't be read: {e}");
    if crate::store::io_lost(&e) {
        Damaged::new(rel, why).into()
    } else {
        anyhow::anyhow!(why)
    }
}

/// The tar stream of an archive, produced as it is read (no copy of it is ever written): the
/// manifest, then each source's header, bytes and padding, then the end-of-archive blocks.
///
/// [`compress`]'s encoder treats a read error as a panic, so this never returns one: it records
/// the error, ends the stream early and [`compress`] reports it. A source that is shorter or
/// longer than its size, changes size while it is read, or isn't what it should be
/// ([`Source::want`]) is such an error.
struct TarStream {
    sources: std::vec::IntoIter<Source>,
    queue: std::collections::VecDeque<Piece>,
    ended: bool,
    error: Option<anyhow::Error>,
    stop: Arc<AtomicBool>,
}

enum Piece {
    Bytes(io::Cursor<Vec<u8>>),
    File(Box<Reading>),
    Zeros(usize),
}

/// A source being written.
struct Reading {
    rel: String,
    f: fs::File,
    left: u64,
    check: Option<(Check, Want)>,
}

impl Reading {
    /// The file's next bytes; 0 once it ended where its size says and holds what it should.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let rel = &self.rel;
        if self.left == 0 {
            let mut one = [0u8; 1];
            if self.f.read(&mut one).map_err(|e| read_failure(rel, e))? != 0 {
                anyhow::bail!("{rel} grew while it was archived");
            }
            if let Some((check, want)) = self.check.take() {
                let (size, blake3) = check.finish().map_err(|e| Damaged::new(rel, e.to_string()))?;
                if (Want { size, blake3 }) != want {
                    return Err(Damaged::new(rel, format!("{rel} isn't the file its row names")).into());
                }
            }
            return Ok(0);
        }
        let most = usize::try_from(self.left).unwrap_or(usize::MAX).min(buf.len());
        let n = self.f.read(&mut buf[..most]).map_err(|e| read_failure(rel, e))?;
        if n == 0 {
            anyhow::bail!("{rel} shrank while it was archived");
        }
        if let Some((check, _)) = &mut self.check {
            check
                .update(&buf[..n])
                .map_err(|e| Damaged::new(rel, e.to_string()))?;
        }
        self.left -= n as u64;
        Ok(n)
    }
}

const USTAR_MAGIC: &[u8; 6] = b"ustar\0";
const USTAR_VERSION: &[u8; 2] = b"00";
/// Largest size that fits in an 11-digit USTAR octal field (`8 GiB - 1`).
const MAX_OCTAL_SIZE: u64 = (1u64 << 33) - 1;
const TYPE_REGULAR: u8 = b'0';
const TYPE_CONTINUOUS: u8 = b'7';

fn ustar_checksum(raw: &[u8; 512]) -> u64 {
    raw.iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                u64::from(b' ')
            } else {
                u64::from(*b)
            }
        })
        .sum()
}

fn write_octal(dst: &mut [u8], mut value: u64) -> io::Result<()> {
    let digits = dst
        .len()
        .checked_sub(1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "octal field too short"))?;
    dst[digits] = 0;
    for slot in dst[..digits].iter_mut().rev() {
        let digit = u8::try_from(value & 7).unwrap_or(0);
        *slot = b'0' + digit;
        value >>= 3;
    }
    if value != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "value overflows tar octal field",
        ));
    }
    Ok(())
}

fn write_size(dst: &mut [u8], size: u64) -> io::Result<()> {
    if size <= MAX_OCTAL_SIZE {
        return write_octal(dst, size);
    }
    if dst.len() != 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tar size field must be 12 bytes",
        ));
    }
    // GNU/star positive base-256 extension for entries >= 8 GiB (up to Limits::default().entry).
    dst[0] = 0x80;
    dst[1..4].fill(0);
    dst[4..12].copy_from_slice(&size.to_be_bytes());
    Ok(())
}

fn parse_octal(field: &[u8]) -> Result<u64, &'static str> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let mut slice = &field[..end];
    while let Some((&b' ', rest)) = slice.split_first() {
        slice = rest;
    }
    while let Some((&b' ', rest)) = slice.split_last() {
        slice = rest;
    }
    if slice.is_empty() {
        return Err("empty octal field");
    }
    let mut val = 0u64;
    for &b in slice {
        if !(b'0'..=b'7').contains(&b) {
            return Err("non-octal digit");
        }
        val = val
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or("octal overflow")?;
    }
    Ok(val)
}

fn parse_size(field: &[u8]) -> Result<u64, &'static str> {
    if field.len() != 12 {
        return Err("invalid size field length");
    }
    if field[0] & 0x80 != 0 {
        if field[0] != 0x80 || field[1..4] != [0, 0, 0] {
            return Err("unsupported base-256 size");
        }
        let bytes: [u8; 8] = field[4..12].try_into().map_err(|_| "invalid base-256 size")?;
        return Ok(u64::from_be_bytes(bytes));
    }
    parse_octal(field)
}

fn encode_ustar_path(raw: &mut [u8; 512], path: &str) -> io::Result<()> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tar path is empty or contains NUL",
        ));
    }
    if bytes.len() <= 100 {
        raw[..bytes.len()].copy_from_slice(bytes);
        return Ok(());
    }
    let max_prefix = bytes.len().saturating_sub(1).min(155);
    let split = bytes[..=max_prefix]
        .iter()
        .rposition(|&b| b == b'/')
        .filter(|&i| i > 0 && i + 1 < bytes.len() && bytes.len() - (i + 1) <= 100)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("tar path exceeds ustar bounds: {path}"),
            )
        })?;
    raw[345..345 + split].copy_from_slice(&bytes[..split]);
    let name = &bytes[split + 1..];
    raw[..name.len()].copy_from_slice(name);
    Ok(())
}

fn decode_ustar_path(raw: &[u8; 512]) -> Vec<u8> {
    fn cstr(s: &[u8]) -> &[u8] {
        &s[..s.iter().position(|&b| b == 0).unwrap_or(s.len())]
    }
    let name = cstr(&raw[0..100]);
    let prefix = cstr(&raw[345..500]);
    if prefix.is_empty() {
        name.to_vec()
    } else {
        let mut out = Vec::with_capacity(prefix.len() + 1 + name.len());
        out.extend_from_slice(prefix);
        out.push(b'/');
        out.extend_from_slice(name);
        out
    }
}

/// Builds a deterministic POSIX USTAR header block (uid/gid/mtime 0) for a regular file.
pub(crate) fn ustar_header(path: &str, size: u64, mode: u64) -> io::Result<[u8; 512]> {
    let mut raw = [0u8; 512];
    encode_ustar_path(&mut raw, path)?;
    write_octal(&mut raw[100..108], mode)?;
    write_octal(&mut raw[108..116], 0)?;
    write_octal(&mut raw[116..124], 0)?;
    write_size(&mut raw[124..136], size)?;
    write_octal(&mut raw[136..148], 0)?;
    raw[156] = TYPE_REGULAR;
    raw[257..263].copy_from_slice(USTAR_MAGIC);
    raw[263..265].copy_from_slice(USTAR_VERSION);
    let sum = ustar_checksum(&raw);
    write_octal(&mut raw[148..155], sum)?;
    raw[155] = b' ';
    Ok(raw)
}

/// Zero-padding bytes needed after a tar entry of `size` bytes to align to 512 bytes.
pub(crate) fn ustar_padding(size: u64) -> usize {
    // The remainder is below 512: it fits.
    usize::try_from((512 - size % 512) % 512).unwrap_or(0)
}

fn header(path: &str, size: u64) -> io::Result<Vec<u8>> {
    Ok(ustar_header(path, size, 0o600)?.to_vec())
}

fn padding(size: u64) -> usize {
    ustar_padding(size)
}

impl TarStream {
    fn new(manifest: &Manifest, sources: Vec<Source>, stop: Arc<AtomicBool>) -> Result<Self> {
        let body = serde_json::to_vec_pretty(manifest)?;
        let pad = padding(body.len() as u64);
        let mut queue = std::collections::VecDeque::new();
        queue.push_back(Piece::Bytes(io::Cursor::new(header(
            MANIFEST,
            body.len() as u64,
        )?)));
        queue.push_back(Piece::Bytes(io::Cursor::new(body)));
        queue.push_back(Piece::Zeros(pad));
        Ok(Self {
            sources: sources.into_iter(),
            queue,
            ended: false,
            error: None,
            stop,
        })
    }

    /// Queues the next source's pieces, or the end-of-archive blocks after the last.
    fn refill(&mut self) -> Result<()> {
        let Some(s) = self.sources.next() else {
            if !self.ended {
                self.ended = true;
                self.queue.push_back(Piece::Zeros(1024));
            }
            return Ok(());
        };
        let f = fs::File::open(&s.path).map_err(|e| read_failure(&s.rel, e))?;
        let len = f.metadata()?.len();
        if len != s.size {
            anyhow::bail!(
                "{} is {len} bytes, not the {} its snapshot recorded",
                s.rel,
                s.size
            );
        }
        let check = match (s.want, classify(&s.rel)) {
            (Some(want), Some(kind)) => {
                let check = Check::new(&s.rel, &kind, s.size, Limits::default().entry)
                    .map_err(|e| Damaged::new(&s.rel, e.to_string()))?;
                Some((check, want))
            }
            _ => None,
        };
        self.queue.push_back(Piece::Bytes(io::Cursor::new(header(
            &format!("{DATA}/{}", s.rel),
            s.size,
        )?)));
        self.queue.push_back(Piece::File(Box::new(Reading {
            rel: s.rel,
            f,
            left: s.size,
            check,
        })));
        self.queue.push_back(Piece::Zeros(padding(s.size)));
        Ok(())
    }

    fn read_inner(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.stop.load(Ordering::Relaxed) {
                anyhow::bail!("the archive's destination failed");
            }
            if self.queue.is_empty() {
                self.refill()?;
                if self.queue.is_empty() {
                    return Ok(0);
                }
            }
            let Some(piece) = self.queue.front_mut() else {
                continue;
            };
            let n = match piece {
                Piece::Bytes(c) => c.read(buf)?,
                Piece::Zeros(left) => {
                    let n = (*left).min(buf.len());
                    buf[..n].fill(0);
                    *left -= n;
                    n
                }
                Piece::File(r) => r.read(buf)?,
            };
            if n == 0 {
                self.queue.pop_front();
                continue;
            }
            return Ok(n);
        }
    }
}

impl Read for TarStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.error.is_some() {
            return Ok(0);
        }
        match self.read_inner(buf) {
            Ok(n) => Ok(n),
            Err(e) => {
                self.error = Some(e);
                Ok(0)
            }
        }
    }
}

/// The compressed bytes' destination: errors are kept, never returned (the encoder would panic
/// on them), and stop the [`TarStream`] at its next read.
struct Drain<W> {
    inner: W,
    error: Option<io::Error>,
    stop: Arc<AtomicBool>,
    written: u64,
    /// The compressed size a recovery reads ([`Limits::compressed`]).
    cap: u64,
}

impl<W: Write> Write for Drain<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.error.is_none() && self.written.saturating_add(buf.len() as u64) > self.cap {
            self.error = Some(io::Error::other(format!(
                "the backup is larger than the {} MiB a recovery reads",
                self.cap >> 20
            )));
            self.stop.store(true, Ordering::Relaxed);
        }
        if self.error.is_none() {
            match self.inner.write_all(buf) {
                Ok(()) => self.written += buf.len() as u64,
                Err(e) => {
                    self.error = Some(e);
                    self.stop.store(true, Ordering::Relaxed);
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.error.is_none()
            && let Err(e) = self.inner.flush()
        {
            self.error = Some(e);
            self.stop.store(true, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// A file of a backup being written, as a recovery bounds it ([`within_limits`]).
#[derive(Clone, Debug)]
pub struct Sized {
    /// Under `data/`.
    pub rel: String,
    pub size: u64,
    /// A feed file's gzip form: its text's size, which a recovery counts instead.
    pub text: Option<u64>,
}

impl Sized {
    pub fn plain(rel: &str, size: u64) -> Self {
        Self {
            rel: rel.to_string(),
            size,
            text: None,
        }
    }
}

/// Refuses files a recovery would refuse by `limits` ([`read_entries`]): too many, one past an
/// entry's bound (a gzip form's text too), a listed file other than `core.db` past
/// [`MAX_LISTED`], or more in all than [`Limits::unpacked`], counted as a recovery counts them.
pub fn within_limits(files: &[Sized], limits: &Limits) -> Result<()> {
    if files.len() as u64 >= limits.entries {
        anyhow::bail!(
            "the instance holds {} files; a backup holds at most {}",
            files.len(),
            limits.entries.saturating_sub(1)
        );
    }
    let mut stored = 0u64;
    let mut logical = 0u64;
    for f in files {
        let unpacked = f.text.unwrap_or(f.size);
        if f.size.max(unpacked) > limits.entry {
            anyhow::bail!(
                "{} is larger than the {} MiB a backup's file may be",
                f.rel,
                limits.entry >> 20
            );
        }
        if classify(&f.rel) == Some(Kind::Listed) && f.rel != "core.db" && f.size > MAX_LISTED {
            anyhow::bail!("{} is larger than a marker, key or certificate may be", f.rel);
        }
        stored = stored.saturating_add(f.size);
        logical = logical.saturating_add(unpacked);
    }
    if stored.max(logical) > limits.unpacked {
        anyhow::bail!(
            "the instance unpacks to {} MiB; a backup recovers at most {} MiB",
            stored.max(logical) >> 20,
            limits.unpacked >> 20
        );
    }
    Ok(())
}

/// Writes the archive of `manifest` and `sources` to `out` as one zstd frame; the compressed
/// bytes written. Fails, having written part of an archive, when a source can't be read whole
/// at its recorded size or `out` fails: the caller discards what was written.
pub fn compress<W: Write>(manifest: &Manifest, sources: Vec<Source>, out: W) -> Result<u64> {
    // Never a backup this release would refuse to recover (its own bounds, [`check_manifest`]).
    let limits = Limits::default();
    if manifest.entries >= limits.entries || manifest.bytes > limits.unpacked {
        anyhow::bail!(
            "the instance holds {} files of {} MiB; a backup holds at most {} files of {} MiB",
            manifest.entries,
            manifest.bytes >> 20,
            limits.entries.saturating_sub(1),
            limits.unpacked >> 20
        );
    }
    let stop = Arc::new(AtomicBool::new(false));
    let mut tar = TarStream::new(manifest, sources, stop.clone())?;
    let mut drain = Drain {
        inner: out,
        error: None,
        stop,
        written: 0,
        cap: limits.compressed,
    };
    {
        let mut enc = ruzstd::encoding::FrameCompressor::new(ruzstd::encoding::CompressionLevel::Fastest);
        enc.set_source(&mut tar);
        enc.set_drain(&mut drain);
        enc.compress();
    }
    drain.flush()?;
    if let Some(e) = drain.error {
        return Err(e).context("write the archive");
    }
    if let Some(e) = tar.error {
        return Err(e.context("read the instance's files"));
    }
    Ok(drain.written)
}

// ---------------------------------------------------------------------------------------------
// Reading

/// Why an archive is refused: shown to the operator as it is.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error("{0}")]
    Invalid(String),
    #[error("the data disk has too little free space to unpack the backup ({0} MiB more must stay free)")]
    Disk(u64),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

fn invalid(m: impl Into<String>) -> Refusal {
    Refusal::Invalid(super::bound_diagnostic(&m.into()))
}

/// Unvalidated identifiers can contain arbitrary text. Keep at most 128 escaped bytes
/// plus the ellipsis, without splitting a character or escape in stderr or recovery history.
pub(crate) fn diagnostic_id(id: &str) -> String {
    let mut text = String::new();
    for ch in id.chars() {
        let start = text.len();
        text.extend(ch.escape_debug());
        if text.len() > 128 {
            text.truncate(start);
            text.push_str("...");
            break;
        }
    }
    text
}

/// True when `s` matches the 32 lowercase hex digits `instance::init` writes for `instance_id`.
pub(super) fn valid_instance_id(s: &str) -> bool {
    lower_hex(s, 32)
}

/// True when `s` matches Core's canonical microsecond UTC RFC 3339 timestamp (`util::ts`).
pub(super) fn valid_timestamp(s: &str) -> bool {
    s.len() == 27 && crate::util::parse_ts(s).is_some_and(|t| crate::util::ts(&t) == s)
}

/// True when `s` matches Core's `X.Y.Z` numeric release version format.
pub(super) fn valid_core_version(s: &str) -> bool {
    s.len() <= 64 && picket_api::update::compare_versions(s, "0.0.0").is_some()
}

/// True when `s` matches Core's canonical `SHA256:<unpadded base64>` identity fingerprint.
pub(super) fn valid_identity_fingerprint(s: &str) -> bool {
    picket_api::ids::parse_fingerprint(s)
        .is_some_and(|hash| picket_api::ids::fingerprint_from_hash(&hash) == s)
}

impl From<io::Error> for Refusal {
    fn from(e: io::Error) -> Self {
        Refusal::Other(e.into())
    }
}

/// Counts what the decoder hands out and fails past `cap`: a frame that unpacks larger than the
/// manifest says, or than [`Limits::unpacked`], stops there.
struct Capped<R> {
    inner: R,
    n: u64,
    cap: u64,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.n += k as u64;
        if self.n > self.cap {
            return Err(io::Error::other(CAP_PASSED));
        }
        Ok(k)
    }
}

const CAP_PASSED: &str = "the backup unpacks larger than its bound";

/// One unpacked file under `data/` ([`unpack`]): its kind, size and BLAKE3.
#[derive(Clone, Debug)]
pub struct Unpacked {
    pub rel: String,
    pub kind: Kind,
    /// The file's size; for [`Kind::BlobGz`], its text's.
    pub size: u64,
    /// The file's BLAKE3; for [`Kind::BlobGz`], its text's; for a feed segment or a key-set
    /// file, which end with the BLAKE3 of what comes before (decision records 0003, 0060), that
    /// hash, checked against those bytes.
    pub blake3: [u8; 32],
}

/// A `Write` that hashes and counts what goes through it, and fails before it passes `cap` (a
/// feed file's gzip form unpacks to at most an entry's bound and what is left of the backup's).
struct HashCount {
    hasher: blake3::Hasher,
    n: u64,
    cap: u64,
}

const GZ_CAP_PASSED: &str = "the gzip form unpacks larger than its bound";

impl Write for HashCount {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.n.saturating_add(buf.len() as u64) > self.cap {
            return Err(io::Error::other(GZ_CAP_PASSED));
        }
        self.hasher.update(buf);
        self.n += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The free-space check while unpacking (`room(more)` fails when writing `more` bytes would leave
/// less than the job's margin free).
pub type Room<'a> = &'a mut dyn FnMut(u64) -> Result<(), Refusal>;

/// Unpacks the archive at `archive` into `out` (which must not exist), each file under
/// `out/data/<rel>` as a new private file. Every entry is checked before its bytes are written
/// ([`classify`], the bounds, duplicates), and `each` sees every unpacked file. Returns the
/// manifest. The manifest's own files are checked by the caller (`candidate`).
pub fn unpack(
    archive: &Path,
    out: &Path,
    limits: &Limits,
    room: Room<'_>,
    each: &mut dyn FnMut(&Unpacked) -> Result<(), Refusal>,
) -> Result<Manifest, Refusal> {
    let f = fs::File::open(archive).with_context(|| format!("open {}", archive.display()))?;
    let len = f.metadata()?.len();
    if len > limits.compressed {
        return Err(invalid(format!(
            "the backup is {} MiB; at most {} MiB is read",
            len >> 20,
            limits.compressed >> 20
        )));
    }
    let mut src = io::BufReader::with_capacity(256 * 1024, f);
    let dec = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(&mut src, limits.window)
        .map_err(|e| invalid(format!("not a backup (a .tar.zst file): {e}")))?;
    // Tar's own blocks on top of the files: a header per entry, padding and the end blocks.
    let overhead = limits.entries.saturating_mul(1024).saturating_add(64 * 1024);
    let mut capped = Capped {
        inner: dec,
        n: 0,
        cap: limits.unpacked.saturating_add(overhead),
    };
    fs::create_dir(out).with_context(|| format!("create {}", out.display()))?;
    let data = out.join(DATA);
    fs::create_dir(&data)?;
    let manifest = {
        let mut ar = Ustar {
            inner: &mut capped,
            left: 0,
        };
        read_entries(&mut ar, &data, limits, room, each)?
    };
    // After the first end-of-archive block: nothing but zeros up to the end of the frame, and
    // nothing after the frame.
    let mut rest = [0u8; 4096];
    let mut zeros = 0u64;
    loop {
        let n = capped.read(&mut rest).map_err(io_refusal)?;
        if n == 0 {
            break;
        }
        if rest[..n].iter().any(|b| *b != 0) || {
            zeros += n as u64;
            zeros > 64 * 1024
        } {
            return Err(invalid("the backup has data after its end"));
        }
    }
    let dec = capped.inner.into_frame_decoder();
    match (dec.get_checksum_from_data(), dec.get_calculated_checksum()) {
        (None, _) => {
            return Err(invalid("the backup's compressed frame has no content checksum"));
        }
        (Some(expected), Some(actual)) if expected == actual => {}
        (Some(_), _) => {
            return Err(invalid(
                "the backup is damaged: its compressed frame's checksum doesn't match",
            ));
        }
    }
    if !src.fill_buf()?.is_empty() {
        return Err(invalid("the backup has data after its compressed frame"));
    }
    // Each file was synced as it was written; its directory entries are too, before the caller
    // records the unpacked files as there.
    sync_dirs(out)?;
    if let Some(p) = out.parent() {
        crate::util::fsync_dir(p)?;
    }
    Ok(manifest)
}

/// Syncs `dir` and every directory under it.
fn sync_dirs(dir: &Path) -> Result<()> {
    for e in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let e = e?;
        if e.file_type()?.is_dir() {
            sync_dirs(&e.path())?;
        }
    }
    crate::util::fsync_dir(dir)
}

/// A read of the archive failed: past a bound, or not a well-formed frame or tar stream (a
/// damaged or cut-off file; the archive is a file core wrote itself, so its own read errors
/// show the same way).
fn io_refusal(e: io::Error) -> Refusal {
    if e.to_string().contains(CAP_PASSED) {
        invalid(CAP_PASSED)
    } else {
        invalid(format!("the backup is damaged or cut off: {e}"))
    }
}

fn read_entries<D: Read>(
    ar: &mut Ustar<&mut Capped<D>>,
    data: &Path,
    limits: &Limits,
    room: Room<'_>,
    each: &mut dyn FnMut(&Unpacked) -> Result<(), Refusal>,
) -> Result<Manifest, Refusal> {
    let mut manifest: Option<Manifest> = None;
    let mut count = 0u64;
    let mut bytes = 0u64;
    // What the files unpack to, together: each at its size, a feed file's gzip form at its
    // text's (which is hashed, never written).
    let mut logical = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    while let Some(UstarEntry { name, size }) = ar.next_entry()? {
        count += 1;
        let Some(m) = manifest.as_ref() else {
            let m = read_manifest(ar, &name, size, limits)?;
            // Room for everything it says it holds, before any of it is written, and for the
            // validation's index of the files (`candidate`: a row and its index entries, with a
            // path of at most 128 bytes, take well under 2 KiB).
            room(
                m.bytes
                    .saturating_add(m.entries.saturating_mul(INDEX_BYTES_PER_FILE)),
            )?;
            // Past the manifest, the stream unpacks to what it says, with tar's own blocks.
            let c = &mut *ar.inner;
            c.cap = c.cap.min(
                c.n.saturating_add(m.bytes)
                    .saturating_add(tar_overhead(m.entries)),
            );
            manifest = Some(m);
            continue;
        };
        if count > m.entries.saturating_add(1) || count > limits.entries {
            return Err(invalid("the backup holds more entries than its manifest says"));
        }
        let (rel, kind) = data_path(&name)?;
        // The marker, keys and certificates are read whole by validation: small, unlike core.db.
        if kind == Kind::Listed && rel != "core.db" && size > MAX_LISTED {
            return Err(invalid(format!(
                "{name} is larger than a marker, key or certificate is"
            )));
        }
        if size > limits.entry {
            return Err(invalid(format!(
                "{name} is larger than {} MiB",
                limits.entry >> 20
            )));
        }
        bytes = bytes.saturating_add(size);
        if bytes > m.bytes {
            return Err(invalid("the backup's files are larger than its manifest says"));
        }
        let f = create_file(&data.join(rel), &name)?;
        let left = limits.unpacked.saturating_sub(logical);
        if !matches!(kind, Kind::BlobGz(_)) && size > left {
            return Err(invalid(format!(
                "the backup unpacks larger than {} MiB",
                limits.unpacked >> 20
            )));
        }
        let text_cap = limits.entry.min(left);
        let e = DataEntry {
            name: &name,
            rel,
            kind,
            size,
        };
        let u = copy_entry(ar, f, e, text_cap, &mut buf)?;
        logical = logical.saturating_add(u.size);
        each(&u)?;
    }
    let m = manifest.ok_or_else(|| invalid("the backup is empty"))?;
    if count != m.entries.saturating_add(1) || bytes != m.bytes {
        return Err(invalid(format!(
            "the backup is incomplete: {} of {} files, {bytes} of {} bytes",
            count.saturating_sub(1),
            m.entries,
            m.bytes
        )));
    }
    Ok(m)
}

/// Tar's own blocks around `entries` files and the manifest: a header and at most a block of
/// padding each, and the end of the archive.
fn tar_overhead(entries: u64) -> u64 {
    entries
        .saturating_add(1)
        .saturating_mul(1024)
        .saturating_add(64 * 1024)
}

/// A tar stream as core writes it ([`header`]): ustar headers of regular files, nothing else.
/// Any other entry (a link, a directory, a PAX or GNU extension, a GNU or old-style header) is
/// refused from its header, before any of its payload is read: nothing in an archive makes this
/// reader hold more than a header in memory.
struct Ustar<R> {
    inner: R,
    /// The current entry's bytes not read yet, its padding included.
    left: u64,
}

/// An entry's header ([`Ustar`]).
struct UstarEntry {
    name: String,
    size: u64,
}

impl<R: Read> Ustar<R> {
    /// The next entry, its payload readable through `self`; `None` at the end of the archive.
    fn next_entry(&mut self) -> Result<Option<UstarEntry>, Refusal> {
        // What the caller left of the last entry (none in a valid archive), and its padding.
        io::copy(&mut (&mut self.inner).take(self.left), &mut io::sink()).map_err(io_refusal)?;
        self.left = 0;
        let mut raw = [0u8; 512];
        self.inner.read_exact(&mut raw).map_err(io_refusal)?;
        if raw.iter().all(|b| *b == 0) {
            return Ok(None);
        }
        let sum = ustar_checksum(&raw);
        if parse_octal(&raw[148..156]).ok() != Some(sum) {
            return Err(invalid(
                "the backup is damaged or cut off: a tar header's checksum doesn't match",
            ));
        }
        if &raw[257..263] != USTAR_MAGIC || &raw[263..265] != USTAR_VERSION {
            return Err(invalid("not a backup: an entry isn't a ustar header"));
        }
        let name =
            String::from_utf8(decode_ustar_path(&raw)).map_err(|_| invalid("an entry's name isn't UTF-8"))?;
        if !matches!(raw[156], TYPE_REGULAR | 0 | TYPE_CONTINUOUS) {
            return Err(invalid(format!(
                "{}: only regular files belong in a backup (links, directories, extensions and special files are refused)",
                diagnostic_id(&name)
            )));
        }
        let size = parse_size(&raw[124..136])
            .map_err(|e| invalid(format!("{}: its size is unreadable: {e}", diagnostic_id(&name))))?;
        self.left = size.saturating_add((512 - size % 512) % 512);
        Ok(Some(UstarEntry { name, size }))
    }
}

impl<R: Read> Read for Ustar<R> {
    /// The current entry's payload (then its padding, which the caller doesn't read).
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = usize::try_from(self.left).unwrap_or(usize::MAX).min(buf.len());
        let n = self.inner.read(&mut buf[..want])?;
        self.left -= n as u64;
        Ok(n)
    }
}

/// The first entry: the manifest, bounded and checked.
fn read_manifest<R: Read>(
    ar: &mut Ustar<R>,
    name: &str,
    size: u64,
    limits: &Limits,
) -> Result<Manifest, Refusal> {
    if name != MANIFEST {
        return Err(invalid(format!(
            "not a backup: its first entry is {}, not {MANIFEST}",
            diagnostic_id(name)
        )));
    }
    if size > MAX_MANIFEST {
        return Err(invalid("the backup's manifest is too large"));
    }
    let mut body = Vec::new();
    ar.take(size).read_to_end(&mut body).map_err(io_refusal)?;
    if body.len() as u64 != size {
        return Err(invalid("the backup's manifest is cut off"));
    }
    check_manifest(&body, limits)
}

/// An entry's path under `data/` and what it holds, when a backup holds that path.
fn data_path(name: &str) -> Result<(&str, Kind), Refusal> {
    let not_held = || invalid(format!("{}: not a path a backup holds", diagnostic_id(name)));
    let rel = name
        .strip_prefix(DATA)
        .and_then(|r| r.strip_prefix('/'))
        .ok_or_else(not_held)?;
    let kind = classify(rel).ok_or_else(not_held)?;
    Ok((rel, kind))
}

/// Creates the file an entry unpacks to: never one that exists (a name twice in the backup), and
/// never through a link.
fn create_file(dest: &Path, name: &str) -> Result<fs::File, Refusal> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(dest);
    if let Err(e) = &f
        && e.kind() == io::ErrorKind::AlreadyExists
    {
        return Err(invalid(format!("{name} is in the backup twice")));
    }
    f.with_context(|| format!("create {}", dest.display()))
        .map_err(Refusal::Other)
}

/// An entry of `data/` about to be unpacked ([`copy_entry`]).
struct DataEntry<'a> {
    name: &'a str,
    rel: &'a str,
    kind: Kind,
    size: u64,
}

/// The check of a file under `data/` as its bytes go by, the same for the writer and the reader
/// of an archive: its size and BLAKE3 as [`Unpacked`] has them, compared with what its name or its
/// own trailing hash says.
struct Check {
    name: String,
    /// The hash a blob's name says.
    named: Option<String>,
    size: u64,
    /// Bytes still to be hashed; what comes after them is the trailer.
    body: u64,
    self_hashed: bool,
    trailer: Vec<u8>,
    hasher: blake3::Hasher,
    /// A feed file's gzip form is checked by its text (bounded like any entry).
    text: Option<Box<flate2::write::GzDecoder<HashCount>>>,
    text_cap: u64,
}

impl Check {
    /// Of a file of `size` bytes, called `name` in a refusal; a gzip form may unpack to at most
    /// `text_cap`.
    fn new(name: &str, kind: &Kind, size: u64, text_cap: u64) -> Result<Self, Refusal> {
        let text = matches!(kind, Kind::BlobGz(_)).then(|| {
            Box::new(flate2::write::GzDecoder::new(HashCount {
                hasher: blake3::Hasher::new(),
                n: 0,
                cap: text_cap,
            }))
        });
        // A store file ends with the hash of its body: hashed up to there, the rest kept.
        let self_hashed = matches!(kind, Kind::Segment(..) | Kind::KeySetFile(..));
        if self_hashed && size < 32 {
            return Err(invalid(format!("{name} is too short to be a store file")));
        }
        Ok(Self {
            name: name.to_string(),
            named: match kind {
                Kind::Blob(b3) | Kind::BlobGz(b3) => Some(b3.clone()),
                _ => None,
            },
            size,
            body: if self_hashed { size - 32 } else { size },
            self_hashed,
            trailer: Vec::new(),
            hasher: blake3::Hasher::new(),
            text,
            text_cap,
        })
    }

    /// The file's next bytes.
    fn update(&mut self, bytes: &[u8]) -> Result<(), Refusal> {
        if let Some(t) = self.text.as_mut() {
            return t
                .write_all(bytes)
                .map_err(|e| gz_refusal(&self.name, &e, self.text_cap));
        }
        let in_body = usize::try_from(self.body).unwrap_or(usize::MAX).min(bytes.len());
        self.hasher.update(&bytes[..in_body]);
        self.trailer.extend_from_slice(&bytes[in_body..]);
        self.body -= in_body as u64;
        Ok(())
    }

    /// The size and BLAKE3, after the file's last bytes.
    fn finish(self) -> Result<(u64, [u8; 32]), Refusal> {
        let name = &self.name;
        let (size, blake3) = match self.text {
            Some(t) => {
                let h = t.finish().map_err(|e| gz_refusal(name, &e, self.text_cap))?;
                (h.n, *h.hasher.finalize().as_bytes())
            }
            None => (self.size, *self.hasher.finalize().as_bytes()),
        };
        if self.self_hashed && self.trailer.as_slice() != blake3.as_slice() {
            return Err(invalid(format!(
                "{name} is damaged: it doesn't match its own hash"
            )));
        }
        if self.named.is_some_and(|b3| hex::encode(blake3) != b3) {
            return Err(invalid(format!("{name} doesn't match its hash")));
        }
        Ok((size, blake3))
    }
}

/// Copies an entry's bytes to `f`, checking them as they go ([`Check`]; a feed file's gzip form
/// unpacks to at most `text_cap`).
fn copy_entry<R: Read>(
    src: &mut R,
    mut f: fs::File,
    e: DataEntry<'_>,
    text_cap: u64,
    buf: &mut [u8],
) -> Result<Unpacked, Refusal> {
    let DataEntry {
        name,
        rel,
        kind,
        size,
    } = e;
    let mut check = Check::new(name, &kind, size, text_cap)?;
    let mut at = 0u64;
    while at < size {
        let want = usize::try_from(size - at).unwrap_or(usize::MAX).min(buf.len());
        let n = src.read(&mut buf[..want]).map_err(io_refusal)?;
        if n == 0 {
            return Err(invalid(format!("{name} is cut off")));
        }
        at += n as u64;
        check.update(&buf[..n])?;
        f.write_all(&buf[..n])?;
    }
    f.sync_all()?;
    let (size, blake3) = check.finish()?;
    Ok(Unpacked {
        rel: rel.to_string(),
        kind,
        size,
        blake3,
    })
}

/// A gzip form that doesn't unpack, or unpacks past its bound.
fn gz_refusal(name: &str, e: &io::Error, cap: u64) -> Refusal {
    if e.to_string().contains(GZ_CAP_PASSED) {
        invalid(format!("{name} is larger than {} MiB unpacked", cap >> 20))
    } else {
        invalid(format!("{name} isn't gzip: {e}"))
    }
}

fn check_manifest(body: &[u8], limits: &Limits) -> Result<Manifest, Refusal> {
    let m: Manifest = serde_json::from_slice(body).map_err(|e| {
        invalid(format!(
            "the backup's manifest is unreadable: {}",
            super::json_error(&e)
        ))
    })?;
    if m.format != FORMAT {
        return Err(invalid(
            "not a picket-core backup (its manifest names another format)",
        ));
    }
    if !READS.contains(&m.format_version) {
        return Err(invalid(format!(
            "the backup's format version is {}; this picket-core ({}) reads version{} {}",
            m.format_version,
            picket_api::release_version(),
            if READS.len() > 1 { "s" } else { "" },
            READS.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
        )));
    }
    if m.core_schema != crate::db::schema::CORE.version {
        return Err(invalid(format!(
            "the backup was made by picket-core {} with core.db schema version {}; this picket-core ({}) \
             restores schema version {} only and never migrates a database. Restore it with the release that made it",
            diagnostic_id(&m.core_version),
            m.core_schema,
            picket_api::release_version(),
            crate::db::schema::CORE.version
        )));
    }
    if !valid_core_version(&m.core_version) {
        return Err(invalid("the backup's manifest has an invalid core_version"));
    }
    if !valid_instance_id(&m.instance_id) {
        return Err(invalid("the backup's manifest has an invalid instance_id"));
    }
    if !valid_timestamp(&m.created_at) {
        return Err(invalid(
            "the backup's manifest has an invalid created_at timestamp",
        ));
    }
    if !valid_identity_fingerprint(&m.fingerprint) {
        return Err(invalid(
            "the backup's manifest has an invalid identity fingerprint",
        ));
    }
    if !picket_api::ids::is_cert_fingerprint(&m.lanca_fingerprint) {
        return Err(invalid("the backup's manifest has an invalid LAN CA fingerprint"));
    }
    if m.bytes > limits.unpacked || m.entries >= limits.entries {
        return Err(invalid(format!(
            "the backup holds {} files of {} MiB; at most {} files of {} MiB are restored",
            m.entries,
            m.bytes >> 20,
            limits.entries.saturating_sub(1),
            limits.unpacked >> 20
        )));
    }
    let mut seen = std::collections::BTreeSet::new();
    for f in &m.files {
        if classify(&f.path) != Some(Kind::Listed) {
            return Err(invalid(format!(
                "the manifest lists {}, which a backup doesn't hold",
                diagnostic_id(&f.path)
            )));
        }
        if !seen.insert(f.path.as_str()) {
            return Err(invalid(format!("the manifest lists {} twice", f.path)));
        }
    }
    for r in REQUIRED {
        if !m.files.iter().any(|f| f.path == *r) {
            return Err(invalid(format!("the backup has no {r}")));
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(sources: &[Source]) -> Manifest {
        Manifest {
            format: FORMAT.into(),
            format_version: FORMAT_VERSION,
            created_at: "2026-01-01T00:00:00.000000Z".into(),
            core_version: picket_api::release_version().into(),
            core_schema: crate::db::schema::CORE.version,
            instance_id: "0123456789abcdef0123456789abcdef".into(),
            fingerprint: picket_api::ids::fingerprint_from_hash(&[0xab; 32]),
            lanca_fingerprint: format!("SHA256:{}", "cd".repeat(32)),
            entries: sources.len() as u64,
            bytes: sources.iter().map(|s| s.size).sum(),
            files: REQUIRED
                .iter()
                .map(|r| FileSum {
                    path: (*r).into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    fn sources(dir: &Path, files: &[(&str, &[u8])]) -> Vec<Source> {
        files
            .iter()
            .map(|(rel, bytes)| {
                let p = dir.join(rel.replace('/', "_"));
                fs::write(&p, bytes).unwrap();
                Source {
                    rel: (*rel).into(),
                    path: p,
                    size: bytes.len() as u64,
                    want: None,
                }
            })
            .collect()
    }

    fn no_room() -> impl FnMut(u64) -> Result<(), Refusal> {
        |_| Ok(())
    }

    #[test]
    fn paths_follow_the_format() {
        let b = "ab".to_string() + &"0".repeat(62);
        assert_eq!(classify("core.db"), Some(Kind::Listed));
        assert_eq!(classify(&format!("blobs/ab/{b}")), Some(Kind::Blob(b.clone())));
        assert_eq!(
            classify(&format!("blobs/cd/{b}")),
            None,
            "the prefix is the hash's"
        );
        assert_eq!(
            classify(&format!("blobs/ab/{b}.gz")),
            Some(Kind::BlobGz(b.clone()))
        );
        assert_eq!(classify(&format!("blobs/ab/{b}.zip")), None);
        assert_eq!(
            classify("feeds/12/3-b.seg"),
            Some(Kind::Segment(12, "3-b.seg".into()))
        );
        assert_eq!(
            classify("bundles/4/1-b.kv"),
            Some(Kind::KeySetFile(4, "1-b.kv".into()))
        );
        for bad in [
            "../core.db",
            "/core.db",
            "feeds/1/../x",
            "feeds/01/x",
            "feeds/1/.hidden",
            "feeds/1/a/b",
            "feeds/x/a",
            "logs/2026-01-01T00.db",
            "metrics.db",
            "identity/other",
            "lanca/next-ab/ca.key",
            "core.db/",
            "",
        ] {
            assert_eq!(classify(bad), None, "{bad}");
        }
    }

    #[test]
    fn round_trip() {
        let src = tempfile::tempdir().unwrap();
        let b = format!("{}", blake3::hash(b"blob bytes").to_hex());
        // A store file: its body, then the body's hash.
        let mut seg = vec![7u8; 1500];
        let h = *blake3::hash(&seg).as_bytes();
        seg.extend_from_slice(&h);
        let mut files: Vec<(&str, &[u8])> = vec![("core.db", b"db"), ("feeds/3/1-b.seg", &seg)];
        let blob_rel = format!("blobs/{}/{b}", &b[..2]);
        files.push((&blob_rel, b"blob bytes"));
        let s = sources(src.path(), &files);
        let m = manifest(&s);
        let mut out = Vec::new();
        let n = compress(&m, s, &mut out).unwrap();
        assert_eq!(n, out.len() as u64);
        let arc = src.path().join("a.tar.zst");
        fs::write(&arc, &out).unwrap();
        let dest = src.path().join("out");
        let mut seen = Vec::new();
        let got = unpack(&arc, &dest, &Limits::default(), &mut no_room(), &mut |u| {
            seen.push((u.rel.clone(), u.size));
            Ok(())
        })
        .unwrap();
        assert_eq!(got, m);
        assert_eq!(seen.len(), 3);
        assert_eq!(fs::read(dest.join("data/feeds/3/1-b.seg")).unwrap(), seg);
        assert_eq!(fs::read(dest.join("data/core.db")).unwrap(), b"db");
    }

    const TYPE_SYMLINK: u8 = b'2';
    const TYPE_XHEADER: u8 = b'x';
    const TYPE_GNU_LONG_NAME: u8 = b'L';

    fn raw_header(name: &str, size: u64, kind: u8, gnu: bool) -> [u8; 512] {
        let mut raw = [0u8; 512];
        // Write the raw name directly, `..` included, to construct crafted archives.
        raw[..name.len()].copy_from_slice(name.as_bytes());
        write_octal(&mut raw[100..108], 0o600).unwrap();
        write_octal(&mut raw[108..116], 0).unwrap();
        write_octal(&mut raw[116..124], 0).unwrap();
        write_size(&mut raw[124..136], size).unwrap();
        write_octal(&mut raw[136..148], 0).unwrap();
        raw[156] = kind;
        if kind == TYPE_SYMLINK {
            let link = b"/etc/passwd";
            raw[157..157 + link.len()].copy_from_slice(link);
        }
        if gnu {
            raw[257..263].copy_from_slice(b"ustar ");
            raw[263..265].copy_from_slice(b" \0");
        } else {
            raw[257..263].copy_from_slice(USTAR_MAGIC);
            raw[263..265].copy_from_slice(USTAR_VERSION);
        }
        let sum = ustar_checksum(&raw);
        write_octal(&mut raw[148..155], sum).unwrap();
        raw[155] = b' ';
        raw
    }

    fn archive_of(src: &Path, entries: &[(&str, &[u8], u8)]) -> PathBuf {
        let mut raw = Vec::new();
        for (name, bytes, kind) in entries {
            let h = raw_header(name, bytes.len() as u64, *kind, false);
            raw.extend_from_slice(&h);
            raw.extend_from_slice(bytes);
            raw.resize(raw.len() + padding(bytes.len() as u64), 0);
        }
        raw.resize(raw.len() + 1024, 0);
        let z = ruzstd::encoding::compress_to_vec(&raw[..], ruzstd::encoding::CompressionLevel::Fastest);
        let p = src.join(format!("x{}.tar.zst", crate::util::random_hex(4)));
        fs::write(&p, z).unwrap();
        p
    }

    fn refusal(src: &Path, entries: &[(&str, &[u8], u8)], limits: &Limits) -> String {
        let p = archive_of(src, entries);
        let dest = src.join(format!("o{}", crate::util::random_hex(4)));
        match unpack(&p, &dest, limits, &mut no_room(), &mut |_| Ok(())) {
            Err(Refusal::Invalid(m)) => m,
            other => panic!("not refused as invalid: {other:?}"),
        }
    }

    #[test]
    fn ustar_prefix_split_and_base256_sizes_round_trip() {
        // Path > 100 bytes splits across USTAR prefix (155 B) and name (100 B).
        let long_name = format!("data/feeds/1234567890123456789/{}.seg", "a".repeat(86));
        assert!(long_name.len() > 100);
        let raw_vec = header(&long_name, 42).unwrap();
        let raw: [u8; 512] = raw_vec.try_into().unwrap();
        assert_eq!(String::from_utf8(decode_ustar_path(&raw)).unwrap(), long_name);
        assert_eq!(parse_size(&raw[124..136]), Ok(42));

        // Sizes >= 8 GiB use GNU/star base-256 and round-trip cleanly up to the 64 GiB entry limit.
        for size in [MAX_OCTAL_SIZE, MAX_OCTAL_SIZE + 1, 64u64 << 30] {
            let h: [u8; 512] = header("data/core.db", size).unwrap().try_into().unwrap();
            assert_eq!(parse_octal(&h[148..156]), Ok(ustar_checksum(&h)));
            assert_eq!(parse_size(&h[124..136]), Ok(size));
        }

        // Negative or >64-bit base-256 size fields are refused.
        let mut neg = [0u8; 12];
        neg[0] = 0xff;
        assert!(parse_size(&neg).is_err());
        let mut wide = [0u8; 12];
        wide[0] = 0x80;
        wide[3] = 0x01;
        assert!(parse_size(&wide).is_err());
    }

    #[test]
    fn unsafe_or_unexpected_archives_are_refused() {
        let src = tempfile::tempdir().unwrap();
        let mut m = manifest(&[]);
        m.entries = 1;
        m.bytes = 2;
        let mj = serde_json::to_vec(&m).unwrap();
        let reg = TYPE_REGULAR;
        let l = Limits::default();
        assert!(refusal(src.path(), &[("data/core.db", b"db", reg)], &l).contains("first entry"));
        assert_eq!(
            refusal(src.path(), &[("bad\nentry", b"db", reg)], &l),
            "not a backup: its first entry is bad\\nentry, not manifest.json"
        );
        assert!(
            refusal(
                src.path(),
                &[(MANIFEST, &mj, reg), ("data/../escape", b"xx", reg)],
                &l
            )
            .contains("not a path")
        );
        assert!(
            refusal(
                src.path(),
                &[(MANIFEST, &mj, reg), ("data/core.db", b"", TYPE_SYMLINK)],
                &l
            )
            .contains("only regular files")
        );
        assert!(
            refusal(
                src.path(),
                &[(MANIFEST, &mj, reg), ("data/logs/x", b"xx", reg)],
                &l
            )
            .contains("not a path")
        );
        let mut two = m.clone();
        two.entries = 2;
        two.bytes = 4;
        let tj = serde_json::to_vec(&two).unwrap();
        assert!(
            refusal(
                src.path(),
                &[
                    (MANIFEST, &tj, reg),
                    ("data/core.db", b"db", reg),
                    ("data/core.db", b"db", reg)
                ],
                &l
            )
            .contains("twice")
        );
        assert!(
            refusal(
                src.path(),
                &[(MANIFEST, &mj, reg), ("data/core.db", b"too long", reg)],
                &l
            )
            .contains("larger than its manifest")
        );
        // Bounds: per entry, and the manifest's own claims.
        let small = Limits { entry: 1, ..l };
        assert!(
            refusal(
                src.path(),
                &[(MANIFEST, &mj, reg), ("data/core.db", b"db", reg)],
                &small
            )
            .contains("larger than")
        );
        let few = Limits { entries: 1, ..l };
        assert!(refusal(src.path(), &[(MANIFEST, &mj, reg)], &few).contains("at most"));
        // Another format version, another schema.
        let mut v = m.clone();
        v.format_version = 99;
        let vj = serde_json::to_vec(&v).unwrap();
        assert!(refusal(src.path(), &[(MANIFEST, &vj, reg)], &l).contains("format version is 99"));
        let mut s = m.clone();
        s.core_schema = 1;
        let sj = serde_json::to_vec(&s).unwrap();
        assert!(refusal(src.path(), &[(MANIFEST, &sj, reg)], &l).contains("schema version 1"));
        // Cut off: fewer files than the manifest says.
        assert!(refusal(src.path(), &[(MANIFEST, &mj, reg)], &l).contains("incomplete"));
        // Extensions are refused from their header, before their payload is read (one could
        // declare any size): PAX ones, GNU long names, and GNU headers.
        assert!(
            refusal(
                src.path(),
                &[(MANIFEST, &mj, reg), ("data/core.db", b"9 a=b\n", TYPE_XHEADER)],
                &l
            )
            .contains("only regular files")
        );
        assert!(
            refusal(src.path(), &[("././@LongLink", b"x", TYPE_GNU_LONG_NAME)], &l)
                .contains("only regular files")
        );
        let mut raw = Vec::new();
        raw.extend_from_slice(&raw_header(MANIFEST, mj.len() as u64, reg, true));
        raw.extend_from_slice(&mj);
        raw.resize(raw.len() + padding(mj.len() as u64) + 1024, 0);
        let z = ruzstd::encoding::compress_to_vec(&raw[..], ruzstd::encoding::CompressionLevel::Fastest);
        let p = src.path().join("gnu.tar.zst");
        fs::write(&p, z).unwrap();
        assert!(matches!(
            unpack(&p, &src.path().join("og"), &l, &mut no_room(), &mut |_| Ok(())),
            Err(Refusal::Invalid(m)) if m.contains("ustar")
        ));
    }

    /// A feed file's gzip form unpacks to at most an entry's bound: a small file that unpacks
    /// to much more stops there.
    #[test]
    fn a_gzip_bomb_is_refused() {
        let src = tempfile::tempdir().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&vec![0u8; 4 << 20]).unwrap();
        let gz = gz.finish().unwrap();
        let mut m = manifest(&[]);
        m.entries = 1;
        m.bytes = gz.len() as u64;
        let mj = serde_json::to_vec(&m).unwrap();
        let name = format!("data/blobs/ab/{}.gz", "ab".repeat(32));
        let small = Limits {
            entry: 1 << 20,
            ..Limits::default()
        };
        let reg = TYPE_REGULAR;
        assert!(refusal(src.path(), &[(MANIFEST, &mj, reg), (&name, &gz, reg)], &small).contains("unpacked"));
    }

    #[test]
    fn garbage_and_trailing_data_are_refused() {
        let src = tempfile::tempdir().unwrap();
        let p = src.path().join("junk");
        fs::write(&p, b"not zstd at all").unwrap();
        assert!(matches!(
            unpack(&p, &src.path().join("o1"), &Limits::default(), &mut no_room(), &mut |_| Ok(())),
            Err(Refusal::Invalid(m)) if m.contains("not a backup")
        ));
        let s = sources(src.path(), &[("core.db", b"db")]);
        let m = manifest(&s);
        let mut out = Vec::new();
        compress(&m, s, &mut out).unwrap();
        let mut trailing = out.clone();
        trailing.extend_from_slice(b"more");
        let p = src.path().join("t.tar.zst");
        fs::write(&p, &trailing).unwrap();
        assert!(matches!(
            unpack(&p, &src.path().join("o2"), &Limits::default(), &mut no_room(), &mut |_| Ok(())),
            Err(Refusal::Invalid(m)) if m.contains("after")
        ));
        // Cut short.
        let p = src.path().join("c.tar.zst");
        fs::write(&p, &out[..out.len() / 2]).unwrap();
        assert!(matches!(
            unpack(
                &p,
                &src.path().join("o3"),
                &Limits::default(),
                &mut no_room(),
                &mut |_| Ok(())
            ),
            Err(Refusal::Invalid(_))
        ));
    }

    #[test]
    fn bad_or_missing_frame_checksum_is_refused() {
        let src = tempfile::tempdir().unwrap();
        let s = sources(src.path(), &[("core.db", b"db")]);
        let m = manifest(&s);
        let mut out = Vec::new();
        compress(&m, s, &mut out).unwrap();

        // Flip a bit in the trailing 32-bit xxHash content checksum.
        let mut bad = out.clone();
        *bad.last_mut().unwrap() ^= 1;
        let p = src.path().join("bad-checksum.tar.zst");
        fs::write(&p, &bad).unwrap();
        assert!(matches!(
            unpack(
                &p,
                &src.path().join("o1"),
                &Limits::default(),
                &mut no_room(),
                &mut |_| Ok(())
            ),
            Err(Refusal::Invalid(msg)) if msg.contains("checksum doesn't match")
        ));

        // Clear the zstd Frame_Header_Descriptor Content_Checksum_flag (bit 2 of byte 4)
        // and strip the 4-byte checksum so the frame decodes cleanly without a checksum.
        let mut without = out;
        assert_ne!(without[4] & 0x04, 0);
        without[4] &= !0x04;
        without.truncate(without.len() - 4);
        let p = src.path().join("no-checksum.tar.zst");
        fs::write(&p, &without).unwrap();
        assert!(matches!(
            unpack(
                &p,
                &src.path().join("o2"),
                &Limits::default(),
                &mut no_room(),
                &mut |_| Ok(())
            ),
            Err(Refusal::Invalid(msg)) if msg.contains("no content checksum")
        ));
    }

    #[test]
    fn a_source_that_changes_fails_the_write() {
        let src = tempfile::tempdir().unwrap();
        let mut s = sources(src.path(), &[("core.db", b"db")]);
        s[0].size = 5;
        let m = manifest(&s);
        let e = compress(&m, s, Vec::new()).unwrap_err();
        assert!(format!("{e:#}").contains("not the 5"), "{e:#}");
    }

    /// A backup is written only within what a recovery takes, at each bound's edge.
    #[test]
    fn a_backup_is_written_within_what_a_recovery_takes() {
        let l = Limits {
            entries: 4,
            entry: 100,
            unpacked: 250,
            ..Limits::default()
        };
        let b3 = "ab".repeat(32);
        let gz = |text| Sized {
            rel: format!("blobs/ab/{b3}.gz"),
            size: 10,
            text: Some(text),
        };
        let ok = [
            Sized::plain("core.db", 100),
            Sized::plain("secrets.key", 32),
            gz(100),
        ];
        within_limits(&ok, &l).unwrap();
        // One file too many (the manifest is an entry too).
        let mut more = ok.to_vec();
        more.push(Sized::plain("identity/core.crt", 1));
        assert!(within_limits(&more, &l).is_err());
        // A file, or a gzip form's text, past an entry's bound.
        assert!(within_limits(&[Sized::plain("core.db", 101)], &l).is_err());
        assert!(within_limits(&[gz(101)], &l).is_err());
        // The whole, counted with the texts: 100 + 100 + 51 > 250, though stored it is 161.
        assert!(
            within_limits(
                &[
                    Sized::plain("core.db", 100),
                    gz(100),
                    Sized::plain("lanca/ca.crt", 51)
                ],
                &l
            )
            .is_err()
        );
        // A listed file other than core.db past its bound.
        let big = Limits {
            entry: MAX_LISTED * 2,
            unpacked: MAX_LISTED * 4,
            ..l
        };
        assert!(within_limits(&[Sized::plain("secrets.key", MAX_LISTED + 1)], &big).is_err());
        within_limits(&[Sized::plain("core.db", MAX_LISTED + 1)], &big).unwrap();
    }

    #[test]
    fn room_is_asked_before_anything_is_written() {
        let src = tempfile::tempdir().unwrap();
        let s = sources(src.path(), &[("core.db", b"db")]);
        let m = manifest(&s);
        let p = src.path().join("a.tar.zst");
        let mut out = Vec::new();
        compress(&m, s, &mut out).unwrap();
        fs::write(&p, out).unwrap();
        let dest = src.path().join("o");
        let r = unpack(
            &p,
            &dest,
            &Limits::default(),
            &mut |n| Err(Refusal::Disk(n)),
            &mut |_| Ok(()),
        );
        // Its 2 bytes, and room for the validation's index of its one file.
        assert!(
            matches!(r, Err(Refusal::Disk(n)) if n == 2 + INDEX_BYTES_PER_FILE),
            "{r:?}"
        );
        assert!(!dest.join("data/core.db").exists());
    }

    #[test]
    fn manifest_metadata_formats_and_json_errors_are_validated_and_bounded() {
        let src = tempfile::tempdir().unwrap();
        let l = Limits::default();
        let reg = TYPE_REGULAR;
        let base = manifest(&[]);

        // Malformed manifest JSON with a long raw value must not echo that value or span lines.
        let secret_like = format!("SYNTHETIC-RAW-VALUE\n{}", "é".repeat(512));
        let bad_json = serde_json::json!({
            "format": FORMAT,
            "format_version": secret_like,
        })
        .to_string();
        let msg = refusal(src.path(), &[(MANIFEST, bad_json.as_bytes(), reg)], &l);
        assert!(msg.contains("manifest is unreadable"), "{msg}");
        assert!(!msg.contains("SYNTHETIC-RAW-VALUE"), "{msg}");
        assert_eq!(msg.lines().count(), 1, "{msg}");
        assert!(msg.len() <= super::super::MAX_DIAGNOSTIC_BYTES + 3, "{msg}");

        // Invalid metadata fields in manifest.json are refused before unpacking any files.
        type Case = (&'static str, fn(&mut Manifest), &'static str);
        let bad_cases: [Case; 10] = [
            (
                "short instance_id",
                |m| m.instance_id = "i-short".into(),
                "invalid instance_id",
            ),
            (
                "uppercase instance_id",
                |m| m.instance_id = "0123456789ABCDEF0123456789abcdef".into(),
                "invalid instance_id",
            ),
            (
                "control-char instance_id",
                |m| m.instance_id = format!("0123456789abcdef\n{}", "a".repeat(64)),
                "invalid instance_id",
            ),
            (
                "non-micros created_at",
                |m| m.created_at = "2026-01-01T00:00:00Z".into(),
                "invalid created_at",
            ),
            (
                "offset created_at",
                |m| m.created_at = "2026-01-01T00:00:00.000000+00:00".into(),
                "invalid created_at",
            ),
            (
                "long fractional created_at",
                |m| m.created_at = format!("2026-01-01T00:00:00.{}Z", "0".repeat(200)),
                "invalid created_at",
            ),
            (
                "invalid core_version",
                |m| m.core_version = "0.1.0\nbad".into(),
                "invalid core_version",
            ),
            (
                "invalid fingerprint",
                |m| m.fingerprint = "SHA256:not-valid".into(),
                "invalid identity fingerprint",
            ),
            (
                "padded fingerprint",
                |m| m.fingerprint = format!("{}=", m.fingerprint),
                "invalid identity fingerprint",
            ),
            (
                "invalid lanca_fingerprint",
                |m| m.lanca_fingerprint = "SHA256:ZZZZ".into(),
                "invalid LAN CA fingerprint",
            ),
        ];
        for (label, mutate, want) in bad_cases {
            let mut m = base.clone();
            m.entries = 1;
            m.bytes = 2;
            mutate(&mut m);
            let mj = serde_json::to_vec(&m).unwrap();
            let p = archive_of(src.path(), &[(MANIFEST, &mj, reg), ("data/core.db", b"db", reg)]);
            let dest = src.path().join(format!("m-{}", crate::util::random_hex(4)));
            let err = match unpack(&p, &dest, &l, &mut no_room(), &mut |_| Ok(())) {
                Err(Refusal::Invalid(msg)) => msg,
                other => panic!("{label}: expected Invalid, got {other:?}"),
            };
            assert!(err.contains(want), "{label}: {err}");
            assert_eq!(err.lines().count(), 1, "{label}: {err}");
            assert!(!dest.join("data/core.db").exists(), "{label}: nothing unpacked");
        }
    }
}
