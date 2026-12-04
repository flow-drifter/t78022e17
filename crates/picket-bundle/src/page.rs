//! Cold and verdict files share the checksummed header and sorted, front-coded pages.
//! See [`front`] for the page directory and restart groups.
//!
//! Layout, every integer little-endian:
//! - **Header page** (page 0): magic `PKTPAGE\0`, format `u32`, file kind `u32`, record page count
//!   `u32`, reserved `u32`, record count `u64`, identity `u128` (the set checksum at the base),
//!   `hash_seed` `u64`, a kind field `u64` (cold: the shard number; verdict set: the cache
//!   generation), zeros, and at bytes 4088..4096 `xxh3_64` of the first 4088 bytes.
//!
//! Reading checks the page's checksum, then searches it. A page failing its checksum is a failed
//! read ([`PageError::Checksum`]): the edge deletes the file, fetches it again and logs
//! `page_file_refetched` (api.md §5).

use xxhash_rust::xxh3::{xxh3_64, xxh3_64_with_seed};

pub mod front;

const FRONT_CODEC: u32 = 2;
use crate::bytes::ByteReader;

/// Page size.
pub const PAGE_SIZE: usize = 4096;
/// The file magic.
pub const MAGIC: [u8; 8] = *b"PKTPAGE\0";
/// Bytes of a record page usable for records (count and checksum excluded).
pub const PAGE_PAYLOAD: usize = PAGE_SIZE - 2 - 8;
/// The longest value a record may carry.
pub const MAX_VALUE_LEN: usize = 1024;
/// Most record pages a file may have (2³⁰ pages = 4 TiB: far beyond any shard).
pub const MAX_PAGES: u32 = 1 << 30;
const CHECKSUM_AT: usize = PAGE_SIZE - 8;

/// What a page file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PageFileKind {
    /// A cold shard base (`cold.pages`): values are one byte of plain-block flags.
    ColdShard,
    /// A verdict-set base: values are encoded verdicts ([`crate::verdict`]).
    VerdictSet,
}

impl PageFileKind {
    fn code(self) -> u32 {
        match self {
            PageFileKind::ColdShard => 1,
            PageFileKind::VerdictSet => 2,
        }
    }

    fn from_code(c: u32) -> Option<PageFileKind> {
        match c {
            1 => Some(PageFileKind::ColdShard),
            2 => Some(PageFileKind::VerdictSet),
            _ => None,
        }
    }
}

/// Why a page file or page is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PageError {
    #[error("not a page file")]
    Magic,
    #[error("page file format {0} is not supported")]
    Format(u32),
    #[error("page file kind doesn't match")]
    Kind,
    #[error("page {0} fails its checksum")]
    Checksum(u64),
    #[error("page {0} is malformed")]
    Malformed(u64),
    #[error("page read failed: {0}")]
    Io(String),
    #[error("page read failed: {}", std::io::Error::from_raw_os_error(*.0))]
    OsIo(i32),
    #[error("permission denied reading the page file")]
    AccessDenied,
    #[error("page file length doesn't match its header")]
    Length,
    /// The file isn't there, or ends before the page (#120).
    #[error("page file is missing or cut short")]
    Missing,
}

impl PageError {
    /// True when replacing the local copy can repair a missing, damaged or unreadable file.
    /// A transient I/O error can be retried against the same file.
    pub fn needs_refetch(&self) -> bool {
        !matches!(self, PageError::Io(_) | PageError::OsIo(_))
    }

    /// A missing or short file and a permission-denied read can be repaired by replacing the
    /// local copy. A reader holding a file back during refetch reports a transient I/O error.
    pub fn from_read(e: &std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::UnexpectedEof => PageError::Missing,
            std::io::ErrorKind::PermissionDenied => PageError::AccessDenied,
            _ => e
                .raw_os_error()
                .map_or_else(|| PageError::Io(e.to_string()), PageError::OsIo),
        }
    }
}

/// The header page's fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFileHeader {
    pub kind: PageFileKind,
    /// Record pages (the file has one more, the header).
    pub page_count: u32,
    pub record_count: u64,
    /// The set checksum at the base; seeds every page checksum.
    pub identity: u128,
    pub hash_seed: u64,
    /// Cold: the shard number. Verdict set: the cache generation.
    pub field: u64,
}

impl PageFileHeader {
    /// Encodes the header page.
    pub fn to_page(&self) -> [u8; PAGE_SIZE] {
        let mut p = [0u8; PAGE_SIZE];
        let mut w = PageWriter::new(&mut p);
        w.put(&MAGIC);
        w.put(&FRONT_CODEC.to_le_bytes());
        w.put(&self.kind.code().to_le_bytes());
        w.put(&self.page_count.to_le_bytes());
        w.put(&0u32.to_le_bytes());
        w.put(&self.record_count.to_le_bytes());
        w.put(&self.identity.to_le_bytes());
        w.put(&self.hash_seed.to_le_bytes());
        w.put(&self.field.to_le_bytes());
        seal_header_page(&mut p);
        p
    }

    /// Parses and checks the header page.
    pub fn parse(page: &[u8]) -> Result<PageFileHeader, PageError> {
        if page.len() != PAGE_SIZE {
            return Err(PageError::Magic);
        }
        let (body, sum) = page.split_at(CHECKSUM_AT);
        let mut r = ByteReader::new(body);
        let magic: [u8; 8] = r.array().map_err(|_| PageError::Magic)?;
        if magic != MAGIC {
            return Err(PageError::Magic);
        }
        let mut sb = [0u8; 8];
        sb.copy_from_slice(sum);
        if xxh3_64(body) != u64::from_le_bytes(sb) {
            return Err(PageError::Checksum(0));
        }
        let format = r.u32().map_err(|_| PageError::Malformed(0))?;
        let kind =
            PageFileKind::from_code(r.u32().map_err(|_| PageError::Malformed(0))?).ok_or(PageError::Kind)?;
        if format != FRONT_CODEC {
            return Err(PageError::Format(format));
        }
        let page_count = r.u32().map_err(|_| PageError::Malformed(0))?;
        let _ = r.u32().map_err(|_| PageError::Malformed(0))?;
        let record_count = r.u64().map_err(|_| PageError::Malformed(0))?;
        let identity = r.u128().map_err(|_| PageError::Malformed(0))?;
        let hash_seed = r.u64().map_err(|_| PageError::Malformed(0))?;
        let field = r.u64().map_err(|_| PageError::Malformed(0))?;
        if page_count > MAX_PAGES || record_count < u64::from(page_count) {
            return Err(PageError::Malformed(0));
        }
        // A strictly increasing key needs at least one suffix byte beyond the three row fields.
        let per_page = PAGE_PAYLOAD / 4;
        let max_records = u64::from(page_count).saturating_mul(per_page as u64);
        if record_count > max_records {
            return Err(PageError::Malformed(0));
        }
        Ok(PageFileHeader {
            kind,
            page_count,
            record_count,
            identity,
            hash_seed,
            field,
        })
    }

    /// The file's length in bytes.
    pub fn file_len(&self) -> u64 {
        u64::from(self.page_count)
            .saturating_add(1)
            .saturating_mul(PAGE_SIZE as u64)
    }
}

fn page_seed(identity: u128, page: u32) -> u64 {
    crate::hash::halves(identity).0
        ^ u64::from(page)
            .wrapping_add(1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// Writes record page `page`'s checksum into its last 8 bytes (the writer's last step; tests and
/// fuzzing use it to build pages that reach the record parser).
pub fn seal_record_page(data: &mut [u8; PAGE_SIZE], page: u32, identity: u128) {
    let sum = xxh3_64_with_seed(data.get(..CHECKSUM_AT).unwrap_or(&[]), page_seed(identity, page));
    if let Some(s) = data.get_mut(CHECKSUM_AT..) {
        s.copy_from_slice(&sum.to_le_bytes());
    }
}

/// Writes the header page's checksum into its last 8 bytes.
pub fn seal_header_page(data: &mut [u8; PAGE_SIZE]) {
    let sum = xxh3_64(data.get(..CHECKSUM_AT).unwrap_or(&[]));
    if let Some(s) = data.get_mut(CHECKSUM_AT..) {
        s.copy_from_slice(&sum.to_le_bytes());
    }
}

fn checked_body(data: &[u8], page: u32, identity: u128) -> Result<&[u8], PageError> {
    let file_page = u64::from(page).saturating_add(1);
    if data.len() != PAGE_SIZE {
        return Err(PageError::Malformed(file_page));
    }
    let (body, sum) = data.split_at(CHECKSUM_AT);
    let mut sb = [0u8; 8];
    sb.copy_from_slice(sum);
    if xxh3_64_with_seed(body, page_seed(identity, page)) != u64::from_le_bytes(sb) {
        return Err(PageError::Checksum(file_page));
    }
    Ok(body)
}

/// How the edge reads pages: open the file, `pread` one page, close, in a blocking thread
/// (bundles.md §6). `file` is the page file's BLAKE3 id; `file_page` counts from the header
/// (record page `p` is file page `p + 1`).
pub trait PageReader: Send + Sync {
    fn read_page(&self, file: &str, file_page: u64, buf: &mut [u8; PAGE_SIZE]) -> std::io::Result<()>;
}

/// A page file held in memory (core's checks, tests, and a reader over local bytes).
#[derive(Clone, Debug, Default)]
pub struct MemPages {
    pub files: std::collections::HashMap<String, Vec<u8>>,
}

impl PageReader for MemPages {
    fn read_page(&self, file: &str, file_page: u64, buf: &mut [u8; PAGE_SIZE]) -> std::io::Result<()> {
        let data = self
            .files
            .get(file)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such page file"))?;
        let start = usize::try_from(file_page)
            .ok()
            .and_then(|p| p.checked_mul(PAGE_SIZE))
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "page out of range"))?;
        let page = data
            .get(start..start.saturating_add(PAGE_SIZE))
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "page out of range"))?;
        buf.copy_from_slice(page);
        Ok(())
    }
}

struct PageWriter<'a> {
    p: &'a mut [u8; PAGE_SIZE],
    at: usize,
}

impl<'a> PageWriter<'a> {
    fn new(p: &'a mut [u8; PAGE_SIZE]) -> Self {
        Self { p, at: 0 }
    }

    fn put(&mut self, b: &[u8]) {
        let end = self.at.saturating_add(b.len());
        if let Some(dst) = self.p.get_mut(self.at..end) {
            dst.copy_from_slice(b);
            self.at = end;
        }
    }
}

/// Why a page file can't be written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PageWriteError {
    #[error("plain-block flags require a cold shard writer")]
    Kind,
    #[error("invalid or out-of-order front-coded row")]
    Row,
    #[error("invalid generated page file or directory: {0}")]
    Verification(#[from] PageError),
}
