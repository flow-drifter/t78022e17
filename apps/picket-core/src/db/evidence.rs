//! The committed state of a database file, read from its files without SQLite opening them
//! (the start checks, [`super::schema::check`]).
//!
//! Opening a file with SQLite is not a neutral read. A read-write connection rolls back a hot
//! journal and checkpoints and removes the WAL when it closes; one opened on a file of zero pages
//! deletes the WAL beside it, committed rows and all; a read-only connection creates a WAL and a
//! 32 KiB SHM beside a WAL-mode file, and can't read a file with a hot journal at all
//! (`SQLITE_READONLY_ROLLBACK`). So a file core may refuse is never opened: its schema version
//! is read from the bytes SQLite's recovery would read (file format §1.3, §4.1, §4.3), and only
//! a file of this release's version goes on to be opened, where SQLite's own recovery applies.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// The first bytes of every SQLite database file.
pub const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

/// The size of a database file's header.
pub const HEADER_LEN: u64 = 100;

/// The files SQLite keeps beside the database `path`: its WAL, SHM and rollback journal.
pub fn side_files(path: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|s| {
        let mut p = path.as_os_str().to_owned();
        p.push(s);
        p.into()
    })
}

/// What a database file's files say its last committed state is.
#[derive(Debug, PartialEq, Eq)]
pub enum Committed {
    /// Its schema version (`user_version`): from a hot journal's first page if it holds one,
    /// else the WAL's last committed first page, else the main file's header. An empty main
    /// file with nothing beside it is an empty database, version 0.
    Version(u32),
    /// The main file is missing or empty while a WAL or journal with content is beside it.
    /// Committed rows may be there, and SQLite would discard them on opening (a database of no
    /// pages deletes its WAL): nothing may open, replace or remove these files.
    Ambiguous(&'static str),
    /// Not a database: missing with nothing beside it, not a regular file, or no SQLite header.
    NotDatabase(&'static str),
}

/// Reads [`Committed`] for the database at `path`, writing nothing and creating no file.
pub fn committed(path: &Path) -> Result<Committed> {
    let [wal, _shm, journal] = side_files(path);
    let wal_len = side_len(&wal)?;
    let journal_len = side_len(&journal)?;
    let evidence = wal_len.is_some_and(|n| n > 0) || journal_len.is_some_and(|n| n > 0);
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(if evidence {
                Committed::Ambiguous("is missing but a WAL or journal with content is beside it")
            } else {
                Committed::NotDatabase("is missing")
            });
        }
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    };
    if !meta.is_file() {
        return Ok(Committed::NotDatabase("is not a regular file"));
    }
    if meta.len() == 0 {
        return Ok(if evidence {
            Committed::Ambiguous("is empty but a WAL or journal with content is beside it")
        } else {
            Committed::Version(0)
        });
    }
    if meta.len() < HEADER_LEN {
        return Ok(Committed::NotDatabase("is too short to be a database"));
    }
    let mut head = [0u8; 100];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .with_context(|| format!("read {}", path.display()))?;
    if &head[..16] != SQLITE_HEADER {
        return Ok(Committed::NotDatabase("is not an SQLite database"));
    }
    let Some(page_size) = page_size(u16::from_be_bytes([head[16], head[17]])) else {
        return Ok(Committed::NotDatabase("has an invalid page size"));
    };
    let mut version = header_version(&head);
    // SQLite rolls a hot journal back first, then reads through the WAL if one is there.
    if journal_len.is_some_and(|n| n > 0)
        && let Some(page1) = journal_page1(&journal)?
    {
        version = header_version(&page1);
    }
    if wal_len.is_some_and(|n| n > 0)
        && let Some(page1) = wal_page1(&wal, page_size)?
    {
        version = header_version(&page1);
    }
    Ok(Committed::Version(version))
}

/// The length of a file beside the database: `None` when missing; a side "file" that isn't a
/// regular file counts as content (`u64::MAX`), so it is never taken for empty.
fn side_len(p: &Path) -> Result<Option<u64>> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_file() => Ok(Some(m.len())),
        Ok(_) => Ok(Some(u64::MAX)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("stat {}", p.display())),
    }
}

/// A page size from its header field (1 stands for 65536), when SQLite could have written it.
pub fn page_size(field: u16) -> Option<u64> {
    match field {
        1 => Some(65536),
        n if n >= 512 && n.is_power_of_two() => Some(u64::from(n)),
        _ => None,
    }
}

/// The schema version (`user_version`) a first page's header holds.
pub fn header_version(page1: &[u8]) -> u32 {
    u32::from_be_bytes([page1[60], page1[61], page1[62], page1[63]])
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// The first page as the last committed transaction in the WAL at `path` left it, if that
/// transaction or an earlier one in the WAL wrote it (file format §4.3, as SQLite's WAL recovery
/// reads it): frames are valid while their salts match the header's and their running checksum
/// holds, and count once a commit frame closes them. `None` for a WAL SQLite would ignore (a
/// bad magic number, header checksum or page size other than the database's) or one with no
/// committed first page.
fn wal_page1(path: &Path, page_size: u64) -> Result<Option<Vec<u8>>> {
    let mut f = std::io::BufReader::with_capacity(
        256 * 1024,
        std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?,
    );
    let mut head = [0u8; 32];
    if read_full(&mut f, &mut head)? < head.len() {
        return Ok(None);
    }
    let big = match be32(&head, 0) {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return Ok(None),
    };
    if u64::from(be32(&head, 8)) != page_size {
        return Ok(None);
    }
    let (salt1, salt2) = (be32(&head, 16), be32(&head, 20));
    let mut sum = wal_checksum(big, &head[..24], (0, 0));
    if sum != (be32(&head, 24), be32(&head, 28)) {
        return Ok(None);
    }
    let size = usize::try_from(page_size).context("page size")?;
    let mut frame = [0u8; 24];
    let mut page = vec![0u8; size];
    let (mut pending, mut committed): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);
    loop {
        if read_full(&mut f, &mut frame)? < frame.len() || read_full(&mut f, &mut page)? < size {
            break;
        }
        if (be32(&frame, 8), be32(&frame, 12)) != (salt1, salt2) {
            break;
        }
        sum = wal_checksum(big, &frame[..8], sum);
        sum = wal_checksum(big, &page, sum);
        if sum != (be32(&frame, 16), be32(&frame, 20)) {
            break;
        }
        if be32(&frame, 0) == 1 {
            pending = Some(page.clone());
        }
        if be32(&frame, 4) != 0 && pending.is_some() {
            committed = pending.take();
        }
    }
    Ok(committed)
}

/// SQLite's WAL checksum over `data` (a multiple of 8 bytes), continuing from `sum`.
fn wal_checksum(big: bool, data: &[u8], sum: (u32, u32)) -> (u32, u32) {
    let (mut s0, mut s1) = sum;
    let word = |w: [u8; 4]| {
        if big {
            u32::from_be_bytes(w)
        } else {
            u32::from_le_bytes(w)
        }
    };
    for c in data.as_chunks::<8>().0 {
        s0 = s0.wrapping_add(word([c[0], c[1], c[2], c[3]])).wrapping_add(s1);
        s1 = s1.wrapping_add(word([c[4], c[5], c[6], c[7]])).wrapping_add(s0);
    }
    (s0, s1)
}

/// The rollback journal's magic number.
const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

/// The first page as it was before the transaction the hot journal at `path` belongs to, when
/// the journal holds it (file format §4.1, as SQLite's rollback reads it): segment after segment
/// while each header has the magic number, records counted by the header (or by the file's
/// length when it says `0xffffffff`), the first record of page 1 whose checksum holds; reading
/// stops at the first record whose checksum fails, where SQLite's rollback stops. `None` for a
/// journal that isn't hot (no magic number) or holds no first page.
fn journal_page1(path: &Path) -> Result<Option<Vec<u8>>> {
    let mut f = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let len = f.metadata()?.len();
    let mut offset = 0u64;
    loop {
        let mut head = [0u8; 28];
        f.seek(SeekFrom::Start(offset))?;
        if read_full(&mut f, &mut head)? < head.len() || head[..8] != JOURNAL_MAGIC {
            return Ok(None);
        }
        let (n_rec, nonce) = (be32(&head, 8), be32(&head, 12));
        let sector = u64::from(be32(&head, 20));
        let sector = if (512..=65536).contains(&sector) && sector.is_power_of_two() {
            sector
        } else {
            512
        };
        let psz = u64::from(be32(&head, 24));
        if !(512..=65536).contains(&psz) || !psz.is_power_of_two() {
            return Ok(None);
        }
        let start = offset + sector;
        let rec_len = psz + 8;
        let records = if n_rec == u32::MAX {
            len.saturating_sub(start) / rec_len
        } else {
            u64::from(n_rec)
        };
        f.seek(SeekFrom::Start(start))?;
        let mut rec = vec![0u8; usize::try_from(rec_len).context("page size")?];
        for _ in 0..records {
            if read_full(&mut f, &mut rec)? < rec.len() {
                return Ok(None);
            }
            let page = &rec[4..rec.len() - 4];
            let mut sum = nonce;
            let mut i = page.len().saturating_sub(200);
            while i > 0 {
                sum = sum.wrapping_add(u32::from(page[i]));
                i = i.saturating_sub(200);
            }
            if sum != be32(&rec, rec.len() - 4) {
                return Ok(None);
            }
            if be32(&rec, 0) == 1 {
                return Ok(Some(page.to_vec()));
            }
        }
        if records == 0 {
            return Ok(None);
        }
        offset = (start + records * rec_len).div_ceil(sector) * sector;
    }
}

/// Reads until `buf` is full or the file ends; how many bytes were read.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}
