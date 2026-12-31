//! Bounded streaming archive readers and staged extraction helpers shared across download modules.
//! Member names are catalogue keys. Only the host's staging callback can open an output file.
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read};

use anyhow::{Result, bail, ensure};
use jiff::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ctx::{Ctx, NewFiles, Place, SourceFile, StagedFile, SyncStageWriter};
use super::http::{HttpError, Resp};
use super::{ChangeTime, CheckError, CheckOutcome, FileCheck, LastRun, OverDownloadLimit};
use crate::http::HttpError as Fault;

/// The catalogue file name used when a standalone gzip stream decompresses to a single file.
pub const SINGLE_FILE: &str = "response";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    #[default]
    Auto,
    None,
    Gzip,
    Tar,
    Zip,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub compressed_bytes: u64,
    pub expanded_bytes: u64,
    pub member_bytes: u64,
    pub members: usize,
    pub path_bytes: usize,
    pub seconds: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            compressed_bytes: 256 << 20,
            expanded_bytes: 256 << 20,
            member_bytes: 64 << 20,
            members: 1024,
            path_bytes: 512,
            seconds: 60,
        }
    }
}

impl Limits {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=1 << 30).contains(&self.compressed_bytes),
            "archive compressed_bytes outside bounds"
        );
        ensure!(
            (1..=4 << 30).contains(&self.expanded_bytes),
            "archive expanded_bytes outside bounds"
        );
        ensure!(
            (1..=1 << 30).contains(&self.member_bytes),
            "archive member_bytes outside bounds"
        );
        ensure!(
            (1..=4096).contains(&self.members),
            "archive members outside bounds"
        );
        ensure!(
            (1..=1024).contains(&self.path_bytes),
            "archive path_bytes outside bounds"
        );
        ensure!(
            (1..=300).contains(&self.seconds),
            "archive seconds outside bounds"
        );
        Ok(())
    }
}

/// Why the reader refused an archive, as a stable value the UI labels (`ui/src/lib/terms.ts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveRefusal {
    /// The download is larger than `compressed_bytes`.
    CompressedTooLarge,
    /// The decompressed stream is larger than `expanded_bytes`.
    ExpandedTooLarge,
    /// A file is larger than `member_bytes`.
    MemberTooLarge,
    /// More files and directories than `members`.
    TooManyMembers,
    /// A path is longer than `path_bytes`.
    PathTooLong,
    /// An absolute path, a `..` segment, a backslash, a colon, a control character or a name
    /// that is not UTF-8.
    UnsafePath,
    /// Two entries have the same path, or a file is also used as a directory.
    Conflict,
    /// A link, device, FIFO, sparse file or other entry that is not a file or directory.
    SpecialEntry,
    /// A selected file is itself a gzip, tar or ZIP archive.
    Nested,
    /// The stream ends early.
    Truncated,
    /// Data follows the end of the archive.
    TrailingData,
    /// A header is damaged or uses a feature the reader does not support.
    Malformed,
    /// The content does not match the provider's `archive` setting.
    FormatMismatch,
    /// A ZIP archive.
    ZipUnsupported,
    /// Reading took longer than `seconds`.
    TimedOut,
}

impl ArchiveRefusal {
    pub const ALL: [Self; 15] = [
        Self::CompressedTooLarge,
        Self::ExpandedTooLarge,
        Self::MemberTooLarge,
        Self::TooManyMembers,
        Self::PathTooLong,
        Self::UnsafePath,
        Self::Conflict,
        Self::SpecialEntry,
        Self::Nested,
        Self::Truncated,
        Self::TrailingData,
        Self::Malformed,
        Self::FormatMismatch,
        Self::ZipUnsupported,
        Self::TimedOut,
    ];

    /// The fixed words that start a refusal's text.
    pub fn lead(self) -> &'static str {
        match self {
            Self::CompressedTooLarge => "archive over its compressed size limit",
            Self::ExpandedTooLarge => "archive over its expanded size limit",
            Self::MemberTooLarge => "archive member too large",
            Self::TooManyMembers => "too many archive members",
            Self::PathTooLong => "archive member path too long",
            Self::UnsafePath => "unsafe archive member path",
            Self::Conflict => "conflicting archive member paths",
            Self::SpecialEntry => "archive link or special entry",
            Self::Nested => "nested archive",
            Self::Truncated => "incomplete archive",
            Self::TrailingData => "data after the end of the archive",
            Self::Malformed => "damaged or unsupported archive header",
            Self::FormatMismatch => "archive format mismatch",
            Self::ZipUnsupported => "ZIP archives are not supported",
            Self::TimedOut => "archive time limit reached",
        }
    }

    /// The refusal a stored check error reports. The text starts with a refusal's fixed words,
    /// or has them after a `": "` that joins context added in front.
    pub fn of_error(text: &str) -> Option<Self> {
        std::iter::once(0)
            .chain(text.match_indices(": ").map(|(i, _)| i + 2))
            .find_map(|at| {
                Self::ALL.into_iter().find(|r| {
                    text[at..]
                        .strip_prefix(r.lead())
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
                })
            })
    }
}

/// An archive refusal: what was refused and, in its detail, which member and limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveError {
    pub refusal: ArchiveRefusal,
    pub detail: String,
}

impl std::fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.detail.is_empty() {
            f.write_str(self.refusal.lead())
        } else {
            write!(f, "{}: {}", self.refusal.lead(), self.detail)
        }
    }
}

impl std::error::Error for ArchiveError {}

pub fn refuse(refusal: ArchiveRefusal, detail: impl Into<String>) -> ArchiveError {
    ArchiveError {
        refusal,
        detail: detail.into(),
    }
}

/// A member name for a message: quoted, control characters escaped, length capped.
fn shown(name: &str) -> String {
    format!("\"{}\"", crate::sanitize_for_message(name, 160))
}

fn describe(format: Format) -> &'static str {
    match format {
        Format::Auto => "auto",
        Format::None => "not an archive",
        Format::Gzip => "gzip",
        Format::Tar => "tar",
        Format::Zip => "ZIP",
    }
}

pub fn compressed_too_large(limit: u64) -> ArchiveError {
    refuse(
        ArchiveRefusal::CompressedTooLarge,
        format!("more than {limit} bytes"),
    )
}

pub fn timed_out(seconds: u32) -> ArchiveError {
    refuse(
        ArchiveRefusal::TimedOut,
        format!("reading took more than {seconds} seconds"),
    )
}

fn malformed(detail: impl Into<String>) -> ArchiveError {
    refuse(ArchiveRefusal::Malformed, detail)
}

fn truncated(detail: impl Into<String>) -> ArchiveError {
    refuse(ArchiveRefusal::Truncated, detail)
}

fn octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?.trim_matches([' ', '\0']);
    u64::from_str_radix(text, 8).ok()
}

fn decimal(field: &[u8]) -> Option<u64> {
    if field.is_empty() || !field.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(field).ok()?.parse().ok()
}

fn checksum(block: &[u8]) -> bool {
    block.len() >= 512
        && octal(&block[148..156])
            == Some(
                block[..148]
                    .iter()
                    .chain(&block[156..512])
                    .map(|b| u64::from(*b))
                    .sum::<u64>()
                    + 8 * 32,
            )
}

fn zero_block(bytes: &[u8]) -> bool {
    bytes.get(..512).is_some_and(|b| b.iter().all(|v| *v == 0))
}

/// The bytes that [`detect`] looks at.
pub const DETECT_BYTES: usize = 512;

/// The format of a stream from its first bytes. Tar needs a first header with a valid checksum:
/// `ustar` alone or a zero block is not evidence of tar.
pub fn detect(bytes: &[u8]) -> Format {
    if bytes.starts_with(&[0x1f, 0x8b, 0x08]) {
        Format::Gzip
    } else if [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"]
        .iter()
        .any(|sig| bytes.starts_with(*sig))
    {
        Format::Zip
    } else if checksum(bytes) {
        Format::Tar
    } else {
        Format::None
    }
}

/// [`detect`], where an explicit `tar` setting also takes a leading zero block (an empty archive;
/// the reader checks the end-of-archive blocks).
fn detect_for(format: Format, bytes: &[u8]) -> Format {
    match detect(bytes) {
        Format::None if format == Format::Tar && zero_block(bytes) => Format::Tar,
        found => found,
    }
}

fn field(bytes: &[u8]) -> Result<&str, ArchiveError> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    let unsafe_name = |why: &str| {
        refuse(
            ArchiveRefusal::UnsafePath,
            format!("{} {why}", shown(&String::from_utf8_lossy(bytes))),
        )
    };
    if !bytes[end..].iter().all(|b| *b == 0) {
        return Err(unsafe_name("has a NUL byte inside"));
    }
    std::str::from_utf8(&bytes[..end]).map_err(|_| unsafe_name("is not UTF-8"))
}

/// The segments of a relative path, without empty and `.` segments.
fn segments(raw: &str, limit: usize) -> Result<Vec<&str>, ArchiveError> {
    if raw.len() > limit {
        return Err(refuse(
            ArchiveRefusal::PathTooLong,
            format!("{} is over the {limit}-byte limit", shown(raw)),
        ));
    }
    let bad = |why: &str| refuse(ArchiveRefusal::UnsafePath, format!("{} {why}", shown(raw)));
    if raw.is_empty() {
        return Err(bad("is empty"));
    }
    if raw.starts_with('/') {
        return Err(bad("is absolute"));
    }
    if raw.contains(['\\', ':']) {
        return Err(bad("has a backslash or colon"));
    }
    if raw.chars().any(char::is_control) {
        return Err(bad("has a control character"));
    }
    let mut parts = Vec::new();
    for part in raw.split('/') {
        if part == ".." {
            return Err(bad("has a .. segment"));
        }
        if !matches!(part, "" | ".") {
            parts.push(part);
        }
    }
    Ok(parts)
}

/// A file's normalised path.
pub fn safe_path(raw: &str, limit: usize) -> Result<String, ArchiveError> {
    let parts = segments(raw, limit)?;
    if raw.ends_with('/') || parts.is_empty() {
        return Err(refuse(
            ArchiveRefusal::UnsafePath,
            format!("{} does not name a file", shown(raw)),
        ));
    }
    Ok(parts.join("/"))
}

/// Validates an archive member path or glob pattern for [`crate::download::DownloadModule::check_file`].
pub fn check_member_path(file: &str, pattern: bool) -> Result<(), String> {
    if pattern {
        super::glob::check(file)?;
    }
    let literal = if pattern {
        file.replace(r"\*", "*")
    } else {
        file.to_owned()
    };
    let path = safe_path(&literal, 1024).map_err(|e| e.to_string())?;
    if path == literal {
        Ok(())
    } else {
        Err("unsafe path".into())
    }
}

/// A directory's normalised path, `None` for the archive's top directory (`./`).
fn dir_path(raw: &str, limit: usize) -> Result<Option<String>, ArchiveError> {
    let parts = segments(raw, limit)?;
    Ok((!parts.is_empty()).then(|| parts.join("/")))
}

// Every decoder read, including skipped members, tar padding and trailing blocks,
// passes through the budget and the caller's cancellation/deadline checkpoint.
struct Budget<'a, R, C> {
    inner: R,
    left: Option<u64>,
    checkpoint: &'a C,
    refuse: &'a dyn Fn() -> ArchiveError,
}

impl<R: Read, C: Fn() -> io::Result<()>> Read for Budget<'_, R, C> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (self.checkpoint)()?;
        let exceeded = || io::Error::other((self.refuse)());
        let left = self.left.ok_or_else(exceeded)?;
        let cap = usize::try_from(left.saturating_add(1))
            .unwrap_or(usize::MAX)
            .min(buf.len())
            .min(32768);
        let n = self.inner.read(&mut buf[..cap])?;
        self.left = left.checked_sub(u64::try_from(n).map_err(io::Error::other)?);
        self.left.ok_or_else(exceeded)?;
        Ok(n)
    }
}

/// Names the gzip decoder's own failures. Errors of the input, the budgets and the checkpoint
/// are of another kind and pass unchanged.
struct Gzip<R>(R);

impl<R: Read> Read for Gzip<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => io::Error::other(truncated("the gzip stream ends early")),
            io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => {
                io::Error::other(malformed(format!("the gzip stream is damaged ({e})")))
            }
            _ => e,
        })
    }
}

/// A member that is itself an archive. A host that skips the member never reads it.
struct NestedMember<'a> {
    name: &'a str,
    kind: Format,
    read: bool,
}

fn nested(name: &str, kind: Format) -> ArchiveError {
    refuse(
        ArchiveRefusal::Nested,
        format!("{} is itself a {} archive", shown(name), describe(kind)),
    )
}

impl Read for NestedMember<'_> {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.read = true;
        Err(io::Error::other(nested(self.name, self.kind)))
    }
}

fn prefix(input: &mut dyn Read) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(512);
    input.take(512).read_to_end(&mut head)?;
    Ok(head)
}

/// `read_exact`, with a stream that ends early reported as `short`.
fn fill(input: &mut dyn Read, buf: &mut [u8], short: impl FnOnce() -> ArchiveError) -> Result<()> {
    match input.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(short().into()),
        Err(e) => Err(e.into()),
    }
}

/// Hands one member to the callback and drains what it leaves. Only a member the callback
/// reads is refused as a nested archive, so an archive can ship `x` and `x.gz` side by side.
fn deliver(
    name: &str,
    kind: Format,
    mut content: impl Read,
    member: &mut impl FnMut(&str, Format, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    if kind == Format::None {
        member(name, kind, &mut content)?;
    } else {
        let mut refused = NestedMember {
            name,
            kind,
            read: false,
        };
        member(name, kind, &mut refused)?;
        ensure!(!refused.read, nested(name, kind));
    }
    io::copy(&mut content, &mut io::sink())?;
    Ok(())
}

/// Validate a complete archive and stream each file to the callback. Callers must
/// keep output provisional until this function succeeds, including the gzip CRC.
/// Refusals are [`ArchiveError`]s in the error chain.
pub fn read<R: Read>(
    input: R,
    format: Format,
    limits: &Limits,
    checkpoint: impl Fn() -> io::Result<()>,
    mut member: impl FnMut(&str, &mut dyn Read) -> Result<()>,
) -> Result<bool> {
    read_kinds(input, format, limits, checkpoint, |name, _, content| {
        member(name, content)
    })
}

/// [`read`], with what each file is for the callback: one that is an archive itself
/// (not [`Format::None`]) can only be skipped.
fn read_kinds<R: Read>(
    input: R,
    format: Format,
    limits: &Limits,
    checkpoint: impl Fn() -> io::Result<()>,
    mut member: impl FnMut(&str, Format, &mut dyn Read) -> Result<()>,
) -> Result<bool> {
    limits.validate()?;
    let over_compressed = || compressed_too_large(limits.compressed_bytes);
    let mut input = Budget {
        inner: input,
        left: Some(limits.compressed_bytes),
        checkpoint: &checkpoint,
        refuse: &over_compressed,
    };
    // The member being read, which an expanded-size refusal names.
    let current = RefCell::new(None::<String>);
    let over_expanded = || {
        let limit = limits.expanded_bytes;
        refuse(
            ArchiveRefusal::ExpandedTooLarge,
            match current.borrow().as_deref() {
                Some(name) => format!("more than {limit} bytes, reached in {}", shown(name)),
                None => format!("more than {limit} bytes"),
            },
        )
    };
    let head = prefix(&mut input)?;
    let actual = detect_for(format, &head);
    ensure!(
        matches!((format, actual), (Format::Auto, _) | (Format::Tar, Format::Gzip)) || format == actual,
        refuse(
            ArchiveRefusal::FormatMismatch,
            format!(
                "the provider is set to {}, but the file is {}",
                describe(format),
                describe(actual)
            )
        )
    );
    let input = head.as_slice().chain(input);
    if actual == Format::Gzip {
        let mut compressed = BufReader::new(input);
        let gzip = Gzip(flate2::bufread::GzDecoder::new(&mut compressed));
        let mut expanded = Budget {
            inner: gzip,
            left: Some(limits.expanded_bytes),
            checkpoint: &checkpoint,
            refuse: &over_expanded,
        };
        let head = prefix(&mut expanded)?;
        let kind = detect_for(format, &head);
        let mut content = head.as_slice().chain(expanded);
        let tar = kind == Format::Tar;
        if tar {
            tar_members(&mut content, limits, &current, &mut member)?;
        } else {
            ensure!(
                format != Format::Tar,
                refuse(
                    ArchiveRefusal::FormatMismatch,
                    format!(
                        "the provider is set to tar, but the gzip stream holds {}",
                        if kind == Format::None {
                            "a single file".to_owned()
                        } else {
                            format!("a {} archive", describe(kind))
                        }
                    )
                )
            );
            let over_member = || {
                refuse(
                    ArchiveRefusal::MemberTooLarge,
                    format!(
                        "{} is over the {}-byte limit",
                        shown(SINGLE_FILE),
                        limits.member_bytes
                    ),
                )
            };
            let bounded = Budget {
                inner: content,
                left: Some(limits.member_bytes),
                checkpoint: &checkpoint,
                refuse: &over_member,
            };
            deliver(SINGLE_FILE, kind, bounded, &mut member)?;
        }
        ensure!(
            compressed.fill_buf()?.is_empty(),
            refuse(ArchiveRefusal::TrailingData, "more data follows the gzip stream")
        );
        Ok(tar)
    } else if actual == Format::Tar {
        let mut bounded = Budget {
            inner: input,
            left: Some(limits.expanded_bytes),
            checkpoint: &checkpoint,
            refuse: &over_expanded,
        };
        tar_members(&mut bounded, limits, &current, &mut member)?;
        Ok(true)
    } else {
        Err(if actual == Format::Zip {
            refuse(ArchiveRefusal::ZipUnsupported, "")
        } else {
            refuse(ArchiveRefusal::FormatMismatch, "the file is not an archive")
        }
        .into())
    }
}

/// The largest PAX or GNU extension record the reader accepts.
const MAX_EXTENSION: u64 = 1 << 20;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Entry {
    File,
    Dir,
}

/// What PAX `x` and GNU `L` records say about the next entry.
#[derive(Default)]
struct Next {
    path: Option<String>,
    size: Option<u64>,
}

/// Where a header sits, for a message: after the last entry read.
fn after(last: Option<&str>) -> String {
    last.map_or_else(
        || "at the start of the archive".to_owned(),
        |name| format!("after {}", shown(name)),
    )
}

/// Reads tar padding after `size` bytes of data. `what` names the data.
fn pad(input: &mut dyn Read, size: u64, what: &str) -> Result<()> {
    let mut block = [0u8; 512];
    let n = usize::try_from((512 - size % 512) % 512)?;
    fill(input, &mut block[..n], || {
        truncated(format!("the stream ends in the padding of {what}"))
    })
}

/// An extension record's data and padding.
fn record(input: &mut dyn Read, size: u64, last: Option<&str>) -> Result<Vec<u8>> {
    ensure!(
        size <= MAX_EXTENSION,
        malformed(format!(
            "an extension record {} is over {MAX_EXTENSION} bytes",
            after(last)
        ))
    );
    let mut data = Vec::new();
    input.take(size).read_to_end(&mut data)?;
    ensure!(
        u64::try_from(data.len())? == size,
        truncated(format!(
            "the stream ends inside an extension record {}",
            after(last)
        ))
    );
    pad(input, size, &format!("an extension record {}", after(last)))?;
    Ok(data)
}

/// Applies a PAX extended header (`len key=value\n` records). `path` and `size` describe the
/// next entry; a global header may not set them. Sparse-file keys are refused, other keys
/// (times, owners, extended attributes, comments) are ignored.
fn pax(data: &[u8], next: &mut Next, global: bool, last: Option<&str>) -> Result<()> {
    let damaged = || malformed(format!("a PAX header {} is damaged", after(last)));
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest.iter().position(|b| *b == b' ').ok_or_else(damaged)?;
        let len = decimal(&rest[..space])
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n > space + 1 && *n <= rest.len() && rest[*n - 1] == b'\n')
            .ok_or_else(damaged)?;
        let kv = &rest[space + 1..len - 1];
        let eq = kv.iter().position(|b| *b == b'=').ok_or_else(damaged)?;
        let (key, value) = (&kv[..eq], &kv[eq + 1..]);
        if key == b"path" {
            next.path = if value.is_empty() {
                None
            } else {
                Some(field(value)?.to_owned())
            };
        } else if key == b"size" {
            next.size = if value.is_empty() {
                None
            } else {
                Some(decimal(value).ok_or_else(damaged)?)
            };
        } else if key.starts_with(b"GNU.sparse.") {
            bail!(refuse(
                ArchiveRefusal::SpecialEntry,
                format!("a PAX header {} marks a sparse file", after(last))
            ));
        }
        rest = &rest[len..];
    }
    ensure!(
        !global || (next.path.is_none() && next.size.is_none()),
        malformed("a PAX global header sets a path or size for every entry")
    );
    Ok(())
}

fn special(kind: u8) -> String {
    match kind {
        b'1' => "a hard link".to_owned(),
        b'2' => "a symbolic link".to_owned(),
        b'3' => "a character device".to_owned(),
        b'4' => "a block device".to_owned(),
        b'6' => "a FIFO".to_owned(),
        b'7' => "a contiguous file".to_owned(),
        b'S' => "a GNU sparse file".to_owned(),
        b'D' => "a GNU incremental directory".to_owned(),
        b'M' => "a GNU multi-volume continuation".to_owned(),
        b'V' => "a GNU volume label".to_owned(),
        other => format!(
            "an entry of unsupported type '{}'",
            std::ascii::escape_default(other)
        ),
    }
}

/// Records a path. A path appears once, except a directory, which may repeat; no entry sits
/// below a file. Directories count toward `members`.
fn add(names: &mut BTreeMap<String, Entry>, path: &str, entry: Entry, limits: &Limits) -> Result<()> {
    let conflict = || {
        refuse(
            ArchiveRefusal::Conflict,
            format!("{} repeats or overlaps another entry", shown(path)),
        )
    };
    ensure!(
        !path
            .match_indices('/')
            .any(|(i, _)| names.get(&path[..i]) == Some(&Entry::File)),
        conflict()
    );
    match (names.get(path), entry) {
        (Some(Entry::Dir), Entry::Dir) => return Ok(()),
        (Some(_), _) => bail!(conflict()),
        (None, Entry::File) => {
            let subtree = format!("{path}/");
            ensure!(
                !names
                    .range(subtree.clone()..)
                    .next()
                    .is_some_and(|(s, _)| s.starts_with(&subtree)),
                conflict()
            );
        }
        (None, Entry::Dir) => {}
    }
    ensure!(
        names.len() < limits.members,
        refuse(
            ArchiveRefusal::TooManyMembers,
            format!("{} is past the {}-entry limit", shown(path), limits.members)
        )
    );
    names.insert(path.to_owned(), entry);
    Ok(())
}

/// Reads the rest of a tar stream after its first zero block: a second zero block, then only
/// zero padding.
fn end_of_archive(input: &mut dyn Read, block: &mut [u8; 512]) -> Result<()> {
    fill(input, block, || {
        truncated("the stream ends before the second end-of-archive block")
    })?;
    ensure!(*block == [0; 512], malformed("data follows a single zero block"));
    loop {
        let n = input.read(block)?;
        if n == 0 {
            return Ok(());
        }
        ensure!(
            block[..n].iter().all(|b| *b == 0),
            refuse(
                ArchiveRefusal::TrailingData,
                "non-zero bytes follow the end-of-archive blocks"
            )
        );
    }
}

fn tar_members(
    input: &mut dyn Read,
    limits: &Limits,
    current: &RefCell<Option<String>>,
    member: &mut impl FnMut(&str, Format, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    let mut names = BTreeMap::new();
    let mut next = Next::default();
    // The last entry read, which locates a damaged header in a message.
    let mut last: Option<String> = None;
    let mut block = [0u8; 512];
    loop {
        fill(input, &mut block, || {
            truncated(format!(
                "the stream ends inside a tar header {}",
                after(last.as_deref())
            ))
        })?;
        if block == [0; 512] {
            ensure!(
                next.path.is_none() && next.size.is_none(),
                malformed("the archive ends after an extension record")
            );
            return end_of_archive(input, &mut block);
        }
        let lastname = last.as_deref();
        ensure!(
            checksum(&block),
            malformed(format!("a tar header {} has a wrong checksum", after(lastname)))
        );
        let kind = block[156];
        let header_size = || {
            octal(&block[124..136])
                .ok_or_else(|| malformed(format!("a tar header {} has an invalid size", after(lastname))))
        };
        match kind {
            b'x' | b'g' | b'L' | b'K' => {
                let data = record(input, header_size()?, lastname)?;
                match kind {
                    b'x' => pax(&data, &mut next, false, lastname)?,
                    b'g' => pax(&data, &mut Next::default(), true, lastname)?,
                    b'L' => next.path = Some(field(&data)?.to_owned()),
                    // A link target, which only a link entry uses, and links are refused.
                    _ => {}
                }
                continue;
            }
            _ => {}
        }
        let raw = match next.path.take() {
            Some(path) => path,
            None => {
                let name = field(&block[..100])?;
                let name_prefix = if &block[257..263] == b"ustar\0" {
                    field(&block[345..500])?
                } else {
                    ""
                };
                if name_prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{name_prefix}/{name}")
                }
            }
        };
        let size = match next.size.take() {
            Some(size) => size,
            None => header_size()?,
        };
        // A pre-POSIX archive marks a directory as a file whose name ends in `/`.
        let regular = matches!(kind, 0 | b'0');
        match kind {
            _ if regular && !raw.ends_with('/') => {}
            _ if regular || kind == b'5' => {
                let dir = dir_path(&raw, limits.path_bytes)?;
                if let Some(dir) = &dir {
                    add(&mut names, dir, Entry::Dir, limits)?;
                }
                let shown_dir = dir.as_deref().unwrap_or(".");
                ensure!(
                    size <= limits.member_bytes,
                    refuse(
                        ArchiveRefusal::MemberTooLarge,
                        format!(
                            "the directory {} has {size} bytes of data, over the {}-byte limit",
                            shown(shown_dir),
                            limits.member_bytes
                        )
                    )
                );
                let mut data = input.take(size);
                io::copy(&mut data, &mut io::sink())?;
                ensure!(
                    data.limit() == 0,
                    truncated(format!("the stream ends inside {}", shown(shown_dir)))
                );
                pad(input, size, &shown(shown_dir))?;
                last = Some(shown_dir.to_owned());
                continue;
            }
            other => bail!(refuse(
                ArchiveRefusal::SpecialEntry,
                format!("{} is {}", shown(&raw), special(other))
            )),
        }
        let path = safe_path(&raw, limits.path_bytes)?;
        add(&mut names, &path, Entry::File, limits)?;
        ensure!(
            size <= limits.member_bytes,
            refuse(
                ArchiveRefusal::MemberTooLarge,
                format!(
                    "{} is {size} bytes, over the {}-byte limit",
                    shown(&path),
                    limits.member_bytes
                )
            )
        );
        current.replace(Some(path.clone()));
        let mut limited = input.take(size);
        let head = prefix(&mut limited)?;
        let content = head.as_slice().chain(&mut limited);
        deliver(&path, detect(&head), content, member)?;
        ensure!(
            limited.limit() == 0,
            truncated(format!("the stream ends inside {}", shown(&path)))
        );
        pad(input, size, &shown(&path))?;
        current.replace(None);
        last = Some(path);
    }
}

/// Extracted archive listing and staged contents of selected members.
#[derive(Debug)]
pub struct ExtractedArchive {
    /// Staged files for each requested member found in the archive, and for the new ones the host
    /// takes ([`Ctx::with_new_files`]).
    pub staged: BTreeMap<String, StagedFile>,
    /// Every regular file member path discovered in archive order.
    pub names: Vec<String>,
    /// True for multi-file tar archives, false for standalone single-file gzip streams.
    pub multi: bool,
}

/// Outcomes built from extracted archive members, ready for a `ProviderCheck` and state update.
#[derive(Debug)]
pub struct MemberOutcomes {
    pub files: Vec<(String, Result<CheckOutcome, CheckError>)>,
    pub versions: BTreeMap<String, String>,
    pub missing: BTreeSet<String>,
}

/// The content digest of a previous run: archive runs store the member SHA-256 directly as
/// `version` (with `state: null`), while plain HTTP runs keep it in `state.sha256`.
pub fn content_hash(last: &LastRun) -> Option<&str> {
    if last.state.is_null() {
        Some(&last.version)
    } else {
        last.state["sha256"].as_str()
    }
}

fn checkpoint(
    cancel: &tokio_util::sync::CancellationToken,
    deadline: tokio::time::Instant,
    seconds: u32,
) -> io::Result<()> {
    if cancel.is_cancelled() {
        return Err(io::Error::other("archive check cancelled"));
    }
    if tokio::time::Instant::now() >= deadline {
        return Err(io::Error::other(timed_out(seconds)));
    }
    Ok(())
}

/// The members an extraction stages.
struct Wanted {
    /// The files a check asks about.
    needed: BTreeSet<String>,
    /// Files without a feed that the host takes too.
    new: Option<NewFiles>,
}

/// Stages one member.
fn stage_member(place: &Place, reader: &mut dyn Read) -> Result<StagedFile> {
    let mut out = SyncStageWriter::create(place.clone())?;
    let mut buf = [0; 32768];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(out.finish()?);
        }
        out.write(&buf[..n])?;
    }
}

fn extract_sync(
    source: &std::path::Path,
    format: Format,
    limits: &Limits,
    wanted: &Wanted,
    place: &Place,
    check: impl Fn() -> io::Result<()>,
) -> anyhow::Result<ExtractedArchive> {
    let mut staged = BTreeMap::new();
    let mut names = Vec::new();
    let file = BufReader::new(std::fs::File::open(source)?);
    let mut room = wanted.new.as_ref().map_or(0, |new| new.most);
    let multi = read_kinds(file, format, limits, &check, |name, kind, reader| {
        names.push(name.to_owned());
        if wanted.needed.contains(name) {
            staged.insert(name.to_owned(), stage_member(place, reader)?);
        } else if room > 0
            && kind == Format::None
            && wanted.new.as_ref().is_some_and(|new| (new.wanted)(name))
        {
            match stage_member(place, reader) {
                Ok(file) => {
                    staged.insert(name.to_owned(), file);
                    room -= 1;
                }
                // Nothing asked for this file: it can't fail the others' check.
                Err(e) if OverDownloadLimit::in_chain(&e).is_some() => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })?;
    check()?;
    Ok(ExtractedArchive { staged, names, multi })
}

/// Downloads an archive for [`extract_staged`], calling `chunk` with each piece of it. Its limit is
/// `compressed_bytes`.
pub async fn download(
    ctx: &Ctx,
    resp: Resp,
    limits: &Limits,
    mut chunk: impl FnMut(&[u8]) + Send,
) -> Result<SourceFile, CheckError> {
    let each = |bytes: &[u8], _| {
        chunk(bytes);
        Ok(())
    };
    match ctx.download_checked(resp, limits.compressed_bytes, each).await {
        Err(HttpError::Http(Fault::TooLarge(limit))) => {
            Err(Fault::Refused(compressed_too_large(limit).to_string()).into())
        }
        other => Ok(other?),
    }
}

/// Extracts `source` on a blocking thread with deadline and cancellation enforcement, staging
/// every member named in `needed`, and the new files the host takes ([`Ctx::with_new_files`]) but for
/// those that are archives themselves or over the download limit. Failure or cancellation drops all provisional staged files.
pub async fn extract_staged(
    ctx: &Ctx,
    source: SourceFile,
    format: Format,
    limits: &Limits,
    needed: BTreeSet<String>,
) -> Result<ExtractedArchive, CheckError> {
    let limits = limits.clone();
    let wanted = Wanted {
        needed,
        new: ctx.new_files().cloned(),
    };
    let place = ctx.place();
    let cancel = ctx.cancel.child_token();
    let _guard = cancel.clone().drop_guard();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(u64::from(limits.seconds));
    let seconds = limits.seconds;
    let extracted = tokio::task::spawn_blocking(move || -> anyhow::Result<ExtractedArchive> {
        let check = || checkpoint(&cancel, deadline, seconds);
        extract_sync(source.path(), format, &limits, &wanted, &place, check)
    })
    .await
    .map_err(anyhow::Error::from)??;
    Ok(extracted)
}

/// Converts extracted archive members into per-file check outcomes, splitting `transfer_bytes`
/// evenly across the staged members and comparing each member's SHA-256 against `feeds[i].last`.
/// Staged members that `feeds` doesn't name follow as changed files.
pub fn build_outcomes(
    ctx: &Ctx,
    transfer_bytes: u64,
    last_modified: Option<Timestamp>,
    mut staged: BTreeMap<String, StagedFile>,
    feeds: &[FileCheck],
) -> Result<MemberOutcomes, CheckError> {
    let mut versions = BTreeMap::new();
    let mut missing = BTreeSet::new();
    let mut files = Vec::with_capacity(feeds.len().max(staged.len()));
    let count = u64::try_from(staged.len()).map_err(anyhow::Error::from)?.max(1);
    let share = transfer_bytes / count;
    let mut remainder = transfer_bytes % count;
    let mut members: Vec<_> = feeds
        .iter()
        .map(|f| (f.file.clone(), f.last.as_ref(), staged.remove(&f.file)))
        .collect();
    members.extend(staged.into_iter().map(|(name, file)| (name, None, Some(file))));
    for (name, last, file) in members {
        let Some(file) = file else {
            missing.insert(name.clone());
            files.push((name, Err(CheckError::Missing)));
            continue;
        };
        let version = file.sha256().to_owned();
        versions.insert(name.clone(), version.clone());
        let bytes = share + u64::from(remainder > 0);
        remainder = remainder.saturating_sub(1);
        let out = if last.and_then(content_hash) == Some(&version) {
            Ok(CheckOutcome::unchanged(bytes, "full"))
        } else {
            let change_times = last_modified
                .map(ChangeTime::Exact)
                .or_else(|| ctx.last_ok.map(|lo| ChangeTime::Interval { lo, hi: ctx.now }))
                .into_iter()
                .collect();
            Ok(CheckOutcome::Changed {
                version,
                state: Value::Null,
                file,
                bytes,
                method: "full",
                updated_at: last_modified.unwrap_or(ctx.now),
                change_times,
            })
        };
        files.push((name, out));
    }
    Ok(MemberOutcomes {
        files,
        versions,
        missing,
    })
}

#[cfg(test)]
mod tests {
    use super::super::ctx::stage_sync_in;
    use super::*;
    use std::io::Write;

    #[test]
    fn the_highest_limits() {
        type Set = fn(&mut Limits, u64);
        let sizes: [(u64, Set); 3] = [
            (1 << 30, |l, n| l.compressed_bytes = n),
            (4 << 30, |l, n| l.expanded_bytes = n),
            (1 << 30, |l, n| l.member_bytes = n),
        ];
        for (highest, set) in sizes {
            let valid = |bytes| {
                let mut limits = Limits::default();
                set(&mut limits, bytes);
                limits.validate().is_ok()
            };
            assert!(valid(highest) && !valid(highest + 1) && !valid(0), "{highest}");
        }
    }

    /// What names a member in a config must be the path the archive's members are kept under.
    #[test]
    fn a_configured_member_is_a_plain_path() {
        for file in ["list.txt", "a/b.txt", "a*b.txt"] {
            assert_eq!(check_member_path(file, false), Ok(()), "{file}");
        }
        assert_eq!(check_member_path("a/*.txt", true), Ok(()));
        for file in ["", "a/", "./a", "a//b", "../a", "a/../b", "/a"] {
            for pattern in [false, true] {
                assert!(check_member_path(file, pattern).is_err(), "{file:?} {pattern}");
            }
        }
    }

    fn gzip(input: &[u8]) -> Vec<u8> {
        let mut out = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        out.write_all(input).unwrap();
        out.finish().unwrap()
    }
    fn tar(entries: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, kind, bytes) in entries {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name);
            h[124..136].copy_from_slice(format!("{:011o}\0", bytes.len()).as_bytes());
            h[148..156].fill(b' ');
            h[156] = *kind;
            h[257..263].copy_from_slice(b"ustar\0");
            let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            out.extend(h);
            out.extend(*bytes);
            out.resize(out.len().next_multiple_of(512), 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn cancellation_drops_finished_and_partial_members() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 1 << 20;
        let mut source = stage_sync_in(dir.path(), "source", cap).unwrap();
        source
            .write(&tar(&[(b"first", 0, b"one"), (b"next", 0, &[b'x'; 4096])]))
            .unwrap();
        let cancel = tokio_util::sync::CancellationToken::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        let wanted = Wanted {
            needed: BTreeSet::from(["first".to_owned(), "next".to_owned()]),
            new: None,
        };
        let result = extract_sync(
            source.finish().unwrap().path(),
            Format::Tar,
            &Limits::default(),
            &wanted,
            &Place::outside(dir.path(), "member", cap),
            || {
                if std::fs::read_dir(dir.path())?.count() == 3 {
                    cancel.cancel();
                }
                checkpoint(&cancel, deadline, 60)
            },
        );
        assert!(format!("{:#}", result.unwrap_err()).contains("archive check cancelled"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
    /// The new files a host takes come along up to its limit. One that can't be taken, an archive
    /// or a file over the download limit, is only listed: no feed asked for it.
    #[test]
    fn new_files_come_along_without_failing_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let mut source = stage_sync_in(dir.path(), "source", 1 << 20).unwrap();
        source
            .write(&tar(&[
                (b"asked", 0, b"asked"),
                (b"new/nested.gz", 0, &gzip(b"x")),
                (b"new/big", 0, &[b'x'; 4096]),
                (b"other", 0, b"other"),
                (b"new/one", 0, b"one"),
                (b"new/two", 0, b"two"),
                (b"new/three", 0, b"three"),
            ]))
            .unwrap();
        let wanted = Wanted {
            needed: BTreeSet::from(["asked".to_owned()]),
            new: Some(NewFiles {
                wanted: std::sync::Arc::new(|name| name.starts_with("new/")),
                most: 2,
            }),
        };
        let limits = Limits::default();
        let source = source.finish().unwrap();
        let place = Place::outside(dir.path(), "member", 4095);
        let out = extract_sync(source.path(), Format::Tar, &limits, &wanted, &place, || Ok(())).unwrap();
        drop(source);
        assert_eq!(out.names.len(), 7);
        let staged: Vec<_> = out.staged.keys().map(String::as_str).collect();
        assert_eq!(staged, ["asked", "new/one", "new/two"]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    #[test]
    fn only_the_hosts_download_limit_is_reported_as_one() {
        let dir = tempfile::tempdir().unwrap();
        let run = |limits: &Limits, cap: u64| {
            let mut source = stage_sync_in(dir.path(), "source", 1 << 20).unwrap();
            source.write(&tar(&[(b"list", 0, &[b'x'; 4096])])).unwrap();
            let wanted = Wanted {
                needed: BTreeSet::from(["list".to_owned()]),
                new: None,
            };
            let source = source.finish().unwrap();
            let place = Place::outside(dir.path(), "member", cap);
            let e = extract_sync(source.path(), Format::Tar, limits, &wanted, &place, || Ok(())).unwrap_err();
            CheckError::from(e.context("cannot read the archive"))
        };
        let e = run(&Limits::default(), 4095);
        assert!(
            matches!(&e, CheckError::OverDownloadLimit(o) if o.0 == 4095),
            "{e}"
        );
        for limits in [
            Limits {
                member_bytes: 4095,
                ..Limits::default()
            },
            Limits {
                expanded_bytes: 4095,
                ..Limits::default()
            },
        ] {
            let e = run(&limits, 1 << 20);
            assert!(matches!(&e, CheckError::Failed(_)), "{e}");
            assert!(!e.to_string().contains("max_download_mib"), "{e}");
        }
    }
    fn extract(bytes: &[u8], limits: &Limits) -> Result<Vec<(String, Vec<u8>)>> {
        extract_as(bytes, Format::Auto, limits)
    }
    fn extract_as(bytes: &[u8], format: Format, limits: &Limits) -> Result<Vec<(String, Vec<u8>)>> {
        let mut files = Vec::new();
        read(
            bytes,
            format,
            limits,
            || Ok(()),
            |name, file| {
                let mut content = Vec::new();
                file.read_to_end(&mut content)?;
                files.push((name.to_owned(), content));
                Ok(())
            },
        )?;
        Ok(files)
    }
    /// The refusal and text of a failed read, as a check stores them.
    fn refusal(result: Result<Vec<(String, Vec<u8>)>>) -> (Option<ArchiveRefusal>, String) {
        let text = format!("{:#}", result.unwrap_err());
        (ArchiveRefusal::of_error(&text), text)
    }

    /// One tar header block as GNU tar 1.35 (`gnu` magic) or bsdtar (`ustar\0` magic) writes it.
    fn header(name: &[u8], kind: u8, size: usize, gnu: bool) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name);
        let mode: &[u8] = if kind == b'5' { b"0000755\0" } else { b"0000644\0" };
        h[100..108].copy_from_slice(mode);
        h[108..116].copy_from_slice(b"0001750\0");
        h[116..124].copy_from_slice(b"0001750\0");
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        h[136..148].copy_from_slice(b"15123456701\0");
        h[148..156].fill(b' ');
        h[156] = kind;
        if gnu {
            h[257..265].copy_from_slice(b"ustar  \0");
        } else {
            h[257..265].copy_from_slice(b"ustar\x0000");
        }
        h[265..269].copy_from_slice(b"user");
        h[297..302].copy_from_slice(b"staff");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    }
    fn push(out: &mut Vec<u8>, name: &[u8], kind: u8, data: &[u8], gnu: bool) {
        out.extend(header(name, kind, data.len(), gnu));
        out.extend(data);
        out.resize(out.len().next_multiple_of(512), 0);
    }
    /// The end-of-archive blocks and the 10240-byte record padding tar writes.
    fn finish(mut out: Vec<u8>) -> Vec<u8> {
        out.resize(out.len() + 1024, 0);
        out.resize(out.len().next_multiple_of(10240), 0);
        out
    }
    fn pax_record(key: &str, value: &[u8]) -> Vec<u8> {
        let body = 1 + key.len() + 1 + value.len() + 1;
        let mut len = body + 1;
        while len != body + len.to_string().len() {
            len = body + len.to_string().len();
        }
        let mut out = format!("{len} {key}=").into_bytes();
        out.extend(value);
        out.push(b'\n');
        out
    }

    #[test]
    fn streams_regular_members_and_single_gzip() {
        let t = tar(&[(b"./lists/a", b'0', b"hello"), (b"foo", 0, b"world")]);
        for bytes in [&t, &gzip(&t)] {
            assert_eq!(
                extract(bytes, &Limits::default()).unwrap(),
                vec![
                    ("lists/a".into(), b"hello".to_vec()),
                    ("foo".into(), b"world".to_vec())
                ]
            );
        }
        assert_eq!(
            extract(&gzip(b"hello"), &Limits::default()).unwrap(),
            vec![("response".into(), b"hello".to_vec())]
        );
    }
    #[test]
    fn reads_gnu_tar_output_with_directory_entries() {
        // `tar czf lists.tgz lists/` with GNU tar 1.35: the directory, then its files.
        let mut t = Vec::new();
        push(&mut t, b"lists/", b'5', b"", true);
        push(&mut t, b"lists/ads", b'0', b"||ads.example^\n", true);
        push(&mut t, b"lists/sub/", b'5', b"", true);
        push(&mut t, b"lists/sub/malware", b'0', b"bad.example\n", true);
        let t = finish(t);
        let want = vec![
            ("lists/ads".to_owned(), b"||ads.example^\n".to_vec()),
            ("lists/sub/malware".to_owned(), b"bad.example\n".to_vec()),
        ];
        for bytes in [&t, &gzip(&t)] {
            assert_eq!(extract(bytes, &Limits::default()).unwrap(), want);
        }
        // `tar czf lists.tgz -C lists .` names the top directory `./`.
        let mut t = Vec::new();
        push(&mut t, b"./", b'5', b"", true);
        push(&mut t, b"./ads", b'0', b"a\n", true);
        assert_eq!(
            extract(&gzip(&finish(t)), &Limits::default()).unwrap(),
            vec![("ads".to_owned(), b"a\n".to_vec())]
        );
        // A pre-POSIX directory is a file entry whose name ends in `/`.
        let t = tar(&[(b"old/", b'0', b""), (b"old/list", b'0', b"x")]);
        assert_eq!(
            extract(&t, &Limits::default()).unwrap(),
            vec![("old/list".to_owned(), b"x".to_vec())]
        );
    }
    #[test]
    fn reads_bsdtar_pax_headers_and_git_archive_comments() {
        // bsdtar on macOS adds extended attributes as PAX records, binary values included.
        let mut xattrs = pax_record("LIBARCHIVE.xattr.com.apple.provenance", b"AQAAgMb2Qx5o0n8=");
        xattrs.extend(pax_record(
            "SCHILY.xattr.com.apple.provenance",
            b"\x01\x00\x00\x80\xc6\xf6C\x1eh\xd2\x7f",
        ));
        xattrs.extend(pax_record("LIBARCHIVE.creationtime", b"1764000000"));
        let mut t = Vec::new();
        // `git archive` starts with a global header that carries the commit.
        push(
            &mut t,
            b"pax_global_header",
            b'g',
            &pax_record("comment", b"2f1c0d7e4b3a5968a7b6c5d4e3f2a1b0c9d8e7f6"),
            false,
        );
        push(&mut t, b"lists/PaxHeader", b'x', &xattrs, false);
        push(&mut t, b"lists/", b'5', b"", false);
        push(&mut t, b"lists/PaxHeader/ads", b'x', &xattrs, false);
        push(&mut t, b"lists/ads", b'0', b"ads.example\n", false);
        let t = finish(t);
        for bytes in [&t, &gzip(&t)] {
            assert_eq!(
                extract(bytes, &Limits::default()).unwrap(),
                vec![("lists/ads".to_owned(), b"ads.example\n".to_vec())]
            );
        }
    }
    #[test]
    fn pax_and_gnu_records_name_and_size_the_next_entry() {
        let long = format!("lists/{}/domains", "d".repeat(120));
        let mut t = Vec::new();
        // GNU tar's default format: a `././@LongLink` record, then the truncated header.
        let mut name = long.clone().into_bytes();
        name.push(0);
        push(&mut t, b"././@LongLink", b'L', &name, true);
        push(&mut t, &long.as_bytes()[..100], b'0', b"gnu", true);
        // PAX: `path` replaces the header name and `size` the header size.
        let mut records = pax_record("path", format!("{long}2").as_bytes());
        records.extend(pax_record("size", b"3"));
        push(&mut t, b"PaxHeader/x", b'x', &records, false);
        let mut entry = header(b"truncated", b'0', 0, false).to_vec();
        entry.extend(b"pax");
        entry.resize(1024, 0);
        t.extend(entry);
        assert_eq!(
            extract(&finish(t), &Limits::default()).unwrap(),
            vec![
                (long.clone(), b"gnu".to_vec()),
                (format!("{long}2"), b"pax".to_vec())
            ]
        );
        // The replaced name is checked as any other.
        for (kind, data) in [
            (b'x', pax_record("path", b"../escape")),
            (b'L', b"../escape\0".to_vec()),
        ] {
            let mut t = Vec::new();
            push(&mut t, b"ext", kind, &data, false);
            push(&mut t, b"fine", b'0', b"", false);
            let (r, text) = refusal(extract(&finish(t), &Limits::default()));
            assert_eq!(r, Some(ArchiveRefusal::UnsafePath), "{text}");
            assert!(text.contains("\"../escape\""), "{text}");
        }
        // A global header may not rename or resize every entry; sparse files stay refused.
        for (kind, records, want) in [
            (b'g', pax_record("path", b"all"), ArchiveRefusal::Malformed),
            (
                b'x',
                pax_record("GNU.sparse.major", b"1"),
                ArchiveRefusal::SpecialEntry,
            ),
            (b'x', b"12 path=x\n".to_vec(), ArchiveRefusal::Malformed),
            (b'x', b"5 path=x\n".to_vec(), ArchiveRefusal::Malformed),
        ] {
            let mut t = Vec::new();
            push(&mut t, b"ext", kind, &records, false);
            push(&mut t, b"fine", b'0', b"", false);
            assert_eq!(refusal(extract(&finish(t), &Limits::default())).0, Some(want));
        }
        // An extension record that no entry follows.
        let mut t = Vec::new();
        push(&mut t, b"ext", b'x', &pax_record("path", b"x"), false);
        assert_eq!(
            refusal(extract(&finish(t), &Limits::default())).0,
            Some(ArchiveRefusal::Malformed)
        );
    }
    #[test]
    fn directories_are_checked_and_conflict_with_files() {
        let ok = |entries: &[(&[u8], u8)]| {
            let entries: Vec<_> = entries.iter().map(|(n, k)| (*n, *k, b"".as_slice())).collect();
            extract(&tar(&entries), &Limits::default())
        };
        assert!(ok(&[(b"d/", b'5'), (b"d/", b'5'), (b"d/f", b'0'), (b"d/e/", b'5')]).is_ok());
        assert!(ok(&[(b"d/f", b'0'), (b"d", b'5')]).is_ok());
        for entries in [
            [(b"x".as_slice(), b'0'), (b"x/", b'5')],
            [(b"x/", b'5'), (b"x", b'0')],
            [(b"x", b'0'), (b"x/y/", b'5')],
        ] {
            let (r, text) = refusal(ok(&entries));
            assert_eq!(r, Some(ArchiveRefusal::Conflict), "{text}");
            assert!(text.contains("\"x"), "{text}");
        }
        for name in [b"../".as_slice(), b"/", b"/etc/", b"a/../", b"a\\b/"] {
            assert_eq!(refusal(ok(&[(name, b'5')])).0, Some(ArchiveRefusal::UnsafePath));
        }
        // Directories count toward `members`; the top directory does not.
        let limits = Limits {
            members: 2,
            ..Limits::default()
        };
        let t = tar(&[
            (b"./", b'5', b""),
            (b"a/", b'5', b""),
            (b"a/x", b'0', b""),
            (b"a/y", b'0', b""),
        ]);
        let (r, text) = refusal(extract(&t, &limits));
        assert_eq!(r, Some(ArchiveRefusal::TooManyMembers));
        assert!(text.contains("\"a/y\""), "{text}");
    }
    #[test]
    fn refuses_unsafe_names_special_entries_conflicts_and_nested_archives() {
        let err = |bytes: Vec<u8>| refusal(extract(&bytes, &Limits::default()));
        for name in [b"../x".as_slice(), b"/x", b"a\0b", b"C:\\x", b"a/../b", b"\xff"] {
            assert_eq!(err(tar(&[(name, b'0', b"")])).0, Some(ArchiveRefusal::UnsafePath));
        }
        for (kind, what) in [
            (b'1', "a hard link"),
            (b'2', "a symbolic link"),
            (b'3', "a character device"),
            (b'4', "a block device"),
            (b'6', "a FIFO"),
            (b'7', "a contiguous file"),
            (b'S', "a GNU sparse file"),
            (b'V', "a GNU volume label"),
            (b'Z', "an entry of unsupported type 'Z'"),
        ] {
            let (r, text) = err(tar(&[(b"lists/x", kind, b"")]));
            assert_eq!(r, Some(ArchiveRefusal::SpecialEntry));
            assert_eq!(
                text,
                format!("archive link or special entry: \"lists/x\" is {what}")
            );
        }
        for other in [b"./x".as_slice(), b"x/y"] {
            assert_eq!(
                err(tar(&[(b"x", b'0', b""), (other, b'0', b"")])).0,
                Some(ArchiveRefusal::Conflict)
            );
            assert_eq!(
                err(tar(&[(other, b'0', b""), (b"x", b'0', b"")])).0,
                Some(ArchiveRefusal::Conflict)
            );
        }
        for nested in [
            gzip(b"hello"),
            tar(&[(b"in", b'0', b"x")]),
            b"PK\x03\x04".to_vec(),
        ] {
            let (r, text) = err(tar(&[(b"x", b'0', &nested)]));
            assert_eq!(r, Some(ArchiveRefusal::Nested));
            assert!(text.contains("\"x\" is itself a"), "{text}");
        }
        assert_eq!(err(gzip(&gzip(b"hello"))).0, Some(ArchiveRefusal::Nested));
        assert_eq!(
            err(b"PK\x03\x04".to_vec()),
            (
                Some(ArchiveRefusal::ZipUnsupported),
                "ZIP archives are not supported".to_owned()
            )
        );
    }
    #[test]
    fn only_a_member_the_host_reads_is_refused_as_nested() {
        let t = tar(&[
            (b"domains.txt", b'0', b"a.example\n"),
            (b"domains.txt.gz", b'0', &gzip(b"a.example\n")),
        ]);
        let take = |wanted: &'static str, swallow: bool| {
            let mut got = Vec::new();
            let r = read(
                t.as_slice(),
                Format::Auto,
                &Limits::default(),
                || Ok(()),
                |name, file| {
                    if name == wanted {
                        let mut data = Vec::new();
                        match file.read_to_end(&mut data) {
                            Err(_) if swallow => {}
                            r => {
                                r?;
                            }
                        }
                        got.push((name.to_owned(), data));
                    }
                    Ok(())
                },
            );
            r.map(|_| got)
        };
        assert_eq!(
            take("domains.txt", false).unwrap(),
            vec![("domains.txt".to_owned(), b"a.example\n".to_vec())]
        );
        for swallow in [false, true] {
            let (r, text) = refusal(take("domains.txt.gz", swallow));
            assert_eq!(r, Some(ArchiveRefusal::Nested));
            assert_eq!(
                text,
                "nested archive: \"domains.txt.gz\" is itself a gzip archive"
            );
        }
    }
    #[test]
    fn tar_needs_a_valid_header_checksum() {
        // A plain list with `ustar` at offset 257 stays a list.
        let mut list = b"#".repeat(247);
        list.extend(b"\n0.0.0.0 mustard.example\n");
        list.resize(600, b'\n');
        assert_eq!(&list[257..262], b"ustar");
        assert_eq!(detect(&list), Format::None);
        assert_eq!(
            extract(&gzip(&list), &Limits::default()).unwrap(),
            vec![("response".to_owned(), list.clone())]
        );
        // Zero bytes alone are no evidence of tar.
        assert_eq!(detect(&[0; 512]), Format::None);
        assert_eq!(detect(&tar(&[])), Format::None);
        assert_eq!(
            refusal(extract(&[0; 1024], &Limits::default())).0,
            Some(ArchiveRefusal::FormatMismatch)
        );
        assert_eq!(
            extract(&gzip(&[0; 1024]), &Limits::default()).unwrap(),
            vec![("response".to_owned(), vec![0; 1024])]
        );
        // An explicit tar setting reads an empty archive, plain or compressed.
        for bytes in [tar(&[]), gzip(&tar(&[]))] {
            assert!(
                extract_as(&bytes, Format::Tar, &Limits::default())
                    .unwrap()
                    .is_empty()
            );
        }
        let mut damaged = tar(&[(b"a", b'0', b"x")]);
        damaged[0] ^= 1;
        assert_eq!(detect(&damaged), Format::None);
        assert_eq!(detect(&tar(&[(b"a", b'0', b"x")])), Format::Tar);
        assert_eq!(detect(b"\x1f\x8b"), Format::None);
        assert_eq!(detect(&gzip(b"x")), Format::Gzip);
    }
    #[test]
    fn every_refusal_reads_back_from_its_stored_text() {
        for r in ArchiveRefusal::ALL {
            for detail in ["", "\"lists/x\" is over the 4-byte limit"] {
                let text = refuse(r, detail).to_string();
                assert_eq!(ArchiveRefusal::of_error(&text), Some(r), "{text}");
                assert_eq!(
                    ArchiveRefusal::of_error(&format!("every file failed: {text}")),
                    Some(r)
                );
            }
        }
        for text in [
            "",
            "the check timed out",
            "archive member too largely",
            "nested archives: x",
        ] {
            assert_eq!(ArchiveRefusal::of_error(text), None, "{text}");
        }
        let values: Vec<_> = ArchiveRefusal::ALL
            .iter()
            .map(|r| serde_json::to_value(r).unwrap())
            .collect();
        assert_eq!(values[0], "compressed_too_large");
        assert_eq!(values.len(), 15);
    }
    #[test]
    fn enforces_every_budget_and_checks_cancellation() {
        let data = gzip(&tar(&[(b"one", b'0', b"1234"), (b"two", b'0', b"2")]));
        for (limits, want, member) in [
            (
                Limits {
                    member_bytes: 3,
                    ..Default::default()
                },
                ArchiveRefusal::MemberTooLarge,
                "\"one\" is 4 bytes, over the 3-byte limit",
            ),
            (
                Limits {
                    members: 1,
                    ..Default::default()
                },
                ArchiveRefusal::TooManyMembers,
                "\"two\" is past the 1-entry limit",
            ),
            (
                Limits {
                    path_bytes: 2,
                    ..Default::default()
                },
                ArchiveRefusal::PathTooLong,
                "\"one\" is over the 2-byte limit",
            ),
            (
                Limits {
                    expanded_bytes: 1000,
                    ..Default::default()
                },
                ArchiveRefusal::ExpandedTooLarge,
                "more than 1000 bytes, reached in \"one\"",
            ),
            (
                Limits {
                    compressed_bytes: 8,
                    ..Default::default()
                },
                ArchiveRefusal::CompressedTooLarge,
                "more than 8 bytes",
            ),
        ] {
            let (r, text) = refusal(extract(&data, &limits));
            assert_eq!(r, Some(want), "{text}");
            assert!(text.ends_with(member), "{text}");
        }
        for reason in ["archive processing timed out", "archive check cancelled"] {
            let calls = std::cell::Cell::new(0);
            let e = read(
                data.as_slice(),
                Format::Auto,
                &Limits::default(),
                || {
                    calls.set(calls.get() + 1);
                    if calls.get() >= 4 {
                        Err(io::Error::other(reason))
                    } else {
                        Ok(())
                    }
                },
                |_, _| Ok(()),
            )
            .unwrap_err();
            assert!(format!("{e:#}").contains(reason));
        }
        let e = read(
            data.as_slice(),
            Format::Auto,
            &Limits::default(),
            || Err(io::Error::other(timed_out(60))),
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(
            ArchiveRefusal::of_error(&format!("{e:#}")),
            Some(ArchiveRefusal::TimedOut)
        );
        assert!(
            Limits {
                seconds: 301,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            extract(
                &gzip(&[b'x'; 4097]),
                &Limits {
                    member_bytes: 4096,
                    ..Default::default()
                }
            )
            .is_err()
        );
    }
    #[test]
    fn an_expanded_size_refusal_names_the_member_being_read() {
        let big = vec![b'a'; 20000];
        let data = gzip(&tar(&[(b"small", b'0', b"1"), (b"lists/big", b'0', &big)]));
        let limits = Limits {
            expanded_bytes: 16384,
            ..Default::default()
        };
        assert!(data.len() < 1024);
        let (r, text) = refusal(extract(&data, &limits));
        assert_eq!(r, Some(ArchiveRefusal::ExpandedTooLarge));
        assert_eq!(
            text,
            "archive over its expanded size limit: more than 16384 bytes, reached in \"lists/big\""
        );
    }
    #[test]
    fn member_budget_remains_exhausted_during_the_final_drain() {
        let limits = Limits {
            member_bytes: 4,
            ..Limits::default()
        };
        for (bytes, valid) in [(b"four".as_slice(), true), (b"extra", false)] {
            let result = read(
                gzip(bytes).as_slice(),
                Format::Gzip,
                &limits,
                || Ok(()),
                |_, member| {
                    let mut data = Vec::new();
                    assert_eq!(member.read_to_end(&mut data).is_ok(), valid);
                    Ok(())
                },
            );
            assert_eq!(result.is_ok(), valid);
        }
    }
    #[test]
    fn refuses_damaged_or_partial_reads_even_after_a_complete_member() {
        let t = tar(&[(b"one", b'0', b"ok"), (b"two", b'0', b"more")]);
        for (len, want) in [
            (512, "incomplete archive: the stream ends inside \"one\""),
            (
                1024,
                "incomplete archive: the stream ends inside a tar header after \"one\"",
            ),
            (1537, "incomplete archive: the stream ends inside \"two\""),
            (
                t.len() - 1,
                "incomplete archive: the stream ends before the second end-of-archive block",
            ),
        ] {
            assert_eq!(refusal(extract(&t[..len], &Limits::default())).1, want);
        }
        let mut g = gzip(&t);
        let n = g.len();
        g[n - 8] ^= 1;
        assert_eq!(
            refusal(extract(&g, &Limits::default())).0,
            Some(ArchiveRefusal::Malformed)
        );
        assert_eq!(
            refusal(extract(&gzip(&t)[..n - 4], &Limits::default())).0,
            Some(ArchiveRefusal::Truncated)
        );
        let mut trailing = gzip(b"ok");
        trailing.extend(b"junk");
        assert_eq!(
            refusal(extract(&trailing, &Limits::default())).0,
            Some(ArchiveRefusal::TrailingData)
        );
        let mut damaged = t.clone();
        damaged[1024] ^= 1;
        assert_eq!(
            refusal(extract(&damaged, &Limits::default())).1,
            "damaged or unsupported archive header: a tar header after \"one\" has a wrong checksum"
        );
        assert_eq!(
            refusal(extract_as(&gzip(b"x"), Format::Tar, &Limits::default())).1,
            "archive format mismatch: the provider is set to tar, but the gzip stream holds a single file"
        );
    }
}
