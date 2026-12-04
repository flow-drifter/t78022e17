//! Codec 2. Each 4 KiB page starts with the row count and the end of the last row (both u16).
//! Restart offsets follow the padding, immediately before the checksum. The index blob holds
//! one u32 start offset per page followed by concatenated shortest byte separators. Page 0's
//! entry is empty. For each later page, last(previous) < separator <= first(current): the
//! first key's prefix through its first differing byte is a shortest separator. Separators
//! need not be complete names (or even valid UTF-8). The serialized directory is also its RAM
//! representation; size depends on adjacent keys' shared prefixes, not their complete lengths.

use super::{
    CHECKSUM_AT, PAGE_SIZE, PageError, PageFileHeader, PageFileKind, PageReader, PageWriteError,
    seal_record_page,
};
use crate::Value;
use crate::bytes::ByteReader;
use crate::domains::MAX_KEY_LEN;

const RESTART: usize = 16;
const ROWS_AT: usize = 4;

impl PageFileKind {
    fn max_key(self) -> usize {
        match self {
            Self::ColdShard => MAX_KEY_LEN,
            Self::VerdictSet => crate::verdict::MAX_NAME,
        }
    }

    fn valid_key(self, key: &[u8]) -> bool {
        match self {
            Self::ColdShard => crate::delta::valid_key(key),
            Self::VerdictSet => std::str::from_utf8(key).is_ok_and(crate::verdict::valid_name),
        }
    }
}

// All page lengths are below 4096, so their unsigned varints need at most two bytes.
fn put_length(out: &mut Vec<u8>, n: usize) -> Result<(), PageWriteError> {
    if n < 128 {
        out.push(u8::try_from(n).map_err(|_| PageWriteError::Row)?);
    } else {
        out.push(u8::try_from(n & 127).map_err(|_| PageWriteError::Row)? | 128);
        out.push(u8::try_from(n >> 7).map_err(|_| PageWriteError::Row)?);
    }
    Ok(())
}

fn length(r: &mut ByteReader<'_>) -> Option<usize> {
    let low = r.u8().ok()?;
    if low < 128 {
        return Some(usize::from(low));
    }
    let high = r.u8().ok()?;
    (high > 0 && high < 128).then_some(usize::from(low & 127) | (usize::from(high) << 7))
}

#[derive(Clone, Debug)]
pub struct Directory {
    kind: PageFileKind,
    table_bytes: usize,
    bytes: Box<[u8]>,
}

impl Directory {
    /// The on-disk little-endian offsets and separators are also the resident representation.
    /// An owned index transfers its buffer to the directory.
    pub fn parse<'a>(
        bytes: impl Into<std::borrow::Cow<'a, [u8]>>,
        pages: u32,
        kind: PageFileKind,
    ) -> Result<Self, PageError> {
        let invalid = PageError::Malformed(0);
        let bytes = bytes.into();
        let count = usize::try_from(pages).map_err(|_| invalid.clone())?;
        let table_bytes = count.checked_mul(4).ok_or_else(|| invalid.clone())?;
        let (table, arena) = bytes
            .split_at_checked(table_bytes)
            .ok_or_else(|| invalid.clone())?;
        if arena.len() > count.saturating_sub(1).saturating_mul(kind.max_key())
            || table.first_chunk::<4>().is_some_and(|first| *first != [0; 4])
        {
            return Err(invalid);
        }
        let dir = Self {
            kind,
            table_bytes,
            bytes: bytes.into_owned().into_boxed_slice(),
        };
        let mut prev: &[u8] = &[];
        for page in 0..count {
            let key = dir.entry(page).ok_or_else(|| invalid.clone())?;
            if key.len() > kind.max_key() || (page == 0 && !key.is_empty()) || (page > 0 && key <= prev) {
                return Err(invalid);
            }
            prev = key;
        }
        Ok(dir)
    }

    fn entry(&self, page: usize) -> Option<&[u8]> {
        let (table, keys) = self.bytes.split_at(self.table_bytes);
        let (offsets, _) = table.as_chunks::<4>();
        let offset = |b: &[u8; 4]| usize::try_from(u32::from_le_bytes(*b)).ok();
        let start = offset(offsets.get(page)?)?;
        let end = match offsets.get(page.checked_add(1)?) {
            Some(next) => offset(next)?,
            None => keys.len(),
        };
        keys.get(start..end)
    }

    pub(crate) fn page_count(&self) -> usize {
        self.table_bytes / 4
    }

    /// Verify the generated base once, before the publisher can expose its pages and directory.
    fn verify_pages(&self, file: &[u8]) -> Result<(), PageError> {
        let (pages, remainder) = file.as_chunks::<PAGE_SIZE>();
        let (header, records) = pages.split_first().ok_or(PageError::Length)?;
        let h = PageFileHeader::parse(header)?;
        if self.kind != h.kind {
            return Err(PageError::Kind);
        }
        if !remainder.is_empty()
            || records.len() != self.page_count()
            || usize::try_from(h.page_count).ok() != Some(records.len())
        {
            return Err(PageError::Length);
        }
        let mut total = 0u64;
        for (i, page) in records.iter().enumerate() {
            let number = u32::try_from(i).map_err(|_| PageError::Length)?;
            let malformed = PageError::Malformed(u64::from(number) + 1);
            let body = super::checked_body(page, number, h.identity)?;
            let first = self.entry(i).ok_or(PageError::Malformed(0))?;
            let scan = Scan::Verify {
                next_page: self.entry(i.saturating_add(1)),
            };
            let (rows, _) = scan_rows(body, first, h.kind, scan).ok_or(malformed)?;
            total = total.checked_add(u64::from(rows)).ok_or(PageError::Length)?;
        }
        if total != h.record_count {
            return Err(PageError::Malformed(0));
        }
        Ok(())
    }

    pub fn memory_usage(&self) -> usize {
        self.bytes.len()
    }

    /// Looks up the plain-block flags in a cold shard.
    pub fn lookup(
        &self,
        reader: &dyn PageReader,
        file: &str,
        identity: u128,
        key: &[u8],
    ) -> Result<Option<Value>, PageError> {
        if self.kind != PageFileKind::ColdShard {
            return Err(PageError::Kind);
        }
        self.read(reader, file, identity, key, |v| {
            v.first().copied().map(|b| Value(u64::from(b)))
        })
    }

    /// Looks up the encoded record in a verdict set.
    pub fn record(
        &self,
        reader: &dyn PageReader,
        file: &str,
        identity: u128,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, PageError> {
        self.decode_record(reader, file, identity, key, <[u8]>::to_vec)
    }

    /// Decodes a verdict record while its value is still borrowed from the page buffer.
    pub fn decode_record<T>(
        &self,
        reader: &dyn PageReader,
        file: &str,
        identity: u128,
        key: &[u8],
        decode: impl FnOnce(&[u8]) -> T,
    ) -> Result<Option<T>, PageError> {
        if self.kind != PageFileKind::VerdictSet {
            return Err(PageError::Kind);
        }
        self.read(reader, file, identity, key, |value| Some(decode(value)))
    }

    fn read<T>(
        &self,
        reader: &dyn PageReader,
        file: &str,
        identity: u128,
        key: &[u8],
        decode: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Result<Option<T>, PageError> {
        let count = self.page_count();
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo.midpoint(hi);
            if self.entry(mid).is_some_and(|entry| entry <= key) {
                lo = mid.saturating_add(1);
            } else {
                hi = mid;
            }
        }
        let Some(i) = lo.checked_sub(1) else {
            return Ok(None);
        };
        let page = u32::try_from(i).map_err(|_| PageError::Malformed(0))?;
        let mut buf = [0; PAGE_SIZE];
        reader
            .read_page(file, u64::from(page).saturating_add(1), &mut buf)
            .map_err(|e| PageError::from_read(&e))?;
        let first = self.entry(i).ok_or(PageError::Malformed(0))?;
        find_value(&buf, page, identity, first, key, self.kind)?
            .map(|value| decode(value).ok_or(PageError::Malformed(u64::from(page).saturating_add(1))))
            .transpose()
    }
}

pub struct Writer {
    kind: PageFileKind,
    pages: Vec<u8>,
    offsets: Vec<u32>,
    keys: Vec<u8>,
    last: Vec<u8>,
    rows: Vec<u8>,
    restarts: Vec<u16>,
    count: u16,
    total: u64,
}

impl Default for Writer {
    fn default() -> Self {
        Self {
            kind: PageFileKind::ColdShard,
            pages: vec![0; PAGE_SIZE],
            offsets: vec![],
            keys: vec![],
            last: vec![],
            rows: vec![],
            restarts: vec![],
            count: 0,
            total: 0,
        }
    }
}

impl Writer {
    pub fn verdict() -> Self {
        Self {
            kind: PageFileKind::VerdictSet,
            ..Self::default()
        }
    }

    pub fn insert(&mut self, key: &[u8], flags: u8) -> Result<(), PageWriteError> {
        if self.kind != PageFileKind::ColdShard {
            return Err(PageWriteError::Kind);
        }
        if !Value(u64::from(flags)).is_plain_block() {
            return Err(PageWriteError::Row);
        }
        self.insert_row(key, &[flags])
    }

    pub(crate) fn insert_row(&mut self, key: &[u8], value: &[u8]) -> Result<(), PageWriteError> {
        if !self.kind.valid_key(key) || key <= self.last.as_slice() || value.len() > super::MAX_VALUE_LEN {
            return Err(PageWriteError::Row);
        }
        let restart = usize::from(self.count).is_multiple_of(RESTART);
        let mut prefix = if restart {
            0
        } else {
            self.last.iter().zip(key).take_while(|(a, b)| a == b).count()
        };
        let tail_len = key.len().saturating_sub(prefix);
        let overhead = match self.kind {
            PageFileKind::ColdShard => 2usize,
            PageFileKind::VerdictSet => 3usize
                .saturating_add(usize::from(prefix >= 128))
                .saturating_add(usize::from(tail_len >= 128))
                .saturating_add(usize::from(value.len() >= 128)),
        };
        let end = ROWS_AT
            .saturating_add(self.rows.len())
            .saturating_add(overhead)
            .saturating_add(value.len())
            .saturating_add(tail_len)
            .saturating_add(
                self.restarts
                    .len()
                    .saturating_add(usize::from(restart))
                    .saturating_mul(2),
            );
        if end > CHECKSUM_AT {
            self.flush()?;
            prefix = 0;
        }
        if self.count == 0 {
            self.offsets
                .push(u32::try_from(self.keys.len()).map_err(|_| PageWriteError::Row)?);
            if !self.last.is_empty() {
                let shared = self.last.iter().zip(key).take_while(|(a, b)| a == b).count();
                let separator = key.get(..shared.saturating_add(1)).ok_or(PageWriteError::Row)?;
                self.keys.extend_from_slice(separator);
            }
        }
        if usize::from(self.count).is_multiple_of(RESTART) {
            self.restarts.push(
                u16::try_from(ROWS_AT.saturating_add(self.rows.len())).map_err(|_| PageWriteError::Row)?,
            );
        }
        let tail = key.get(prefix..).ok_or(PageWriteError::Row)?;
        match self.kind {
            PageFileKind::ColdShard => {
                self.rows.extend_from_slice(&[
                    u8::try_from(prefix).map_err(|_| PageWriteError::Row)?,
                    u8::try_from(tail.len()).map_err(|_| PageWriteError::Row)?,
                ]);
                self.rows.extend_from_slice(value);
                self.rows.extend_from_slice(tail);
            }
            PageFileKind::VerdictSet => {
                put_length(&mut self.rows, prefix)?;
                put_length(&mut self.rows, tail.len())?;
                self.rows.extend_from_slice(tail);
                put_length(&mut self.rows, value.len())?;
                self.rows.extend_from_slice(value);
            }
        }
        self.count = self.count.saturating_add(1);
        self.total = self.total.saturating_add(1);
        self.last.clear();
        self.last.extend_from_slice(key);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), PageWriteError> {
        if self.count == 0 {
            return Ok(());
        }
        let end = u16::try_from(ROWS_AT.saturating_add(self.rows.len())).map_err(|_| PageWriteError::Row)?;
        let start = self.pages.len();
        self.pages.extend_from_slice(&self.count.to_le_bytes());
        self.pages.extend_from_slice(&end.to_le_bytes());
        self.pages.append(&mut self.rows);
        self.pages.resize(
            start
                .saturating_add(CHECKSUM_AT)
                .saturating_sub(self.restarts.len().saturating_mul(2)),
            0,
        );
        for r in self.restarts.drain(..) {
            self.pages.extend_from_slice(&r.to_le_bytes());
        }
        self.pages.extend_from_slice(&[0; 8]);
        self.count = 0;
        Ok(())
    }

    pub fn finish(
        mut self,
        identity: u128,
        seed: u64,
        field: u64,
    ) -> Result<(Vec<u8>, Vec<u8>, u32), PageWriteError> {
        self.flush()?;
        let page_count = u32::try_from(self.offsets.len()).map_err(|_| PageWriteError::Row)?;
        let header = PageFileHeader {
            kind: self.kind,
            page_count,
            record_count: self.total,
            identity,
            hash_seed: seed,
            field,
        };
        let mut pages = self.pages.as_chunks_mut::<PAGE_SIZE>().0.iter_mut();
        *pages.next().ok_or(PageWriteError::Row)? = header.to_page();
        for (i, page) in pages.enumerate() {
            seal_record_page(page, u32::try_from(i).map_err(|_| PageWriteError::Row)?, identity);
        }
        let mut index = Vec::with_capacity(
            self.offsets
                .len()
                .saturating_mul(4)
                .saturating_add(self.keys.len()),
        );
        for offset in self.offsets {
            index.extend_from_slice(&offset.to_le_bytes());
        }
        index.extend_from_slice(&self.keys);
        let directory = Directory::parse(index, page_count, self.kind)?;
        directory.verify_pages(&self.pages)?;
        Ok((self.pages, directory.bytes.into_vec(), page_count))
    }
}

/// Search restart keys and reconstruct just the selected group, comparing complete keys.
/// `first` is the page's directory separator, which may precede its first key.
pub fn find(
    data: &[u8; PAGE_SIZE],
    page: u32,
    identity: u128,
    first: &[u8],
    key: &[u8],
) -> Result<Option<Value>, PageError> {
    Ok(
        find_value(data, page, identity, first, key, PageFileKind::ColdShard)?
            .and_then(|v| v.first().map(|b| Value(u64::from(*b)))),
    )
}

fn find_value<'a>(
    data: &'a [u8; PAGE_SIZE],
    page: u32,
    identity: u128,
    first: &[u8],
    key: &[u8],
    kind: PageFileKind,
) -> Result<Option<&'a [u8]>, PageError> {
    let body = super::checked_body(data, page, identity)?;
    scan_rows(body, first, kind, Scan::Find(key))
        .map(|(_, value)| value)
        .ok_or(PageError::Malformed(u64::from(page).saturating_add(1)))
}

struct Row<'a> {
    prefix: usize,
    tail: &'a [u8],
    value: &'a [u8],
}

fn row<'a>(r: &mut ByteReader<'a>, kind: PageFileKind) -> Option<Row<'a>> {
    match kind {
        PageFileKind::ColdShard => {
            let prefix = usize::from(r.u8().ok()?);
            let len = usize::from(r.u8().ok()?);
            let value = r.bytes(1).ok()?;
            if !Value(u64::from(*value.first()?)).is_plain_block() {
                return None;
            }
            Some(Row {
                prefix,
                tail: r.bytes(len).ok()?,
                value,
            })
        }
        PageFileKind::VerdictSet => {
            let prefix = length(r)?;
            let len = length(r)?;
            let tail = r.bytes(len).ok()?;
            let value_len = length(r)?;
            if value_len > super::MAX_VALUE_LEN {
                return None;
            }
            Some(Row {
                prefix,
                tail,
                value: r.bytes(value_len).ok()?,
            })
        }
    }
}

enum Scan<'a> {
    Find(&'a [u8]),
    Verify { next_page: Option<&'a [u8]> },
}

fn scan_rows<'a>(
    body: &'a [u8],
    first: &[u8],
    kind: PageFileKind,
    scan: Scan<'_>,
) -> Option<(u16, Option<&'a [u8]>)> {
    let mut header = ByteReader::new(body);
    let rows = header.u16().ok()?;
    let count = usize::from(rows);
    let end = usize::from(header.u16().ok()?);
    let groups = count.div_ceil(RESTART);
    let index = body.len().checked_sub(groups.checked_mul(2)?)?;
    let offsets = body.get(index..)?.as_chunks::<2>().0;
    if count == 0
        || end > index
        || offsets
            .last()
            .is_none_or(|b| usize::from(u16::from_le_bytes(*b)) >= end)
        || offsets.first().map(|o| usize::from(u16::from_le_bytes(*o))) != Some(ROWS_AT)
    {
        return None;
    }
    let group = |i: usize| {
        let start = usize::from(u16::from_le_bytes(*offsets.get(i)?));
        let next = offsets
            .get(i.checked_add(1)?)
            .map_or(end, |o| usize::from(u16::from_le_bytes(*o)));
        if next > end || next <= start {
            return None;
        }
        body.get(start..next)
    };
    let restart_key = |i| {
        let mut r = ByteReader::new(group(i)?);
        let row = row(&mut r, kind)?;
        (row.prefix == 0 && kind.valid_key(row.tail)).then_some(row.tail)
    };
    let first_key = restart_key(0)?;
    if first > first_key {
        return None;
    }
    // Reading each restart also checks the bounds and order of its offsets.
    let mut previous = first_key;
    for i in 1..groups {
        let current = restart_key(i)?;
        if current <= previous {
            return None;
        }
        previous = current;
    }
    let (selected, wanted, next_page) = match scan {
        Scan::Find(key) => {
            let mut lo = 0usize;
            let mut hi = groups;
            while lo < hi {
                let mid = lo.midpoint(hi);
                if restart_key(mid)? <= key {
                    lo = mid.checked_add(1)?;
                } else {
                    hi = mid;
                }
            }
            (lo.saturating_sub(1)..lo, Some(key), None)
        }
        Scan::Verify { next_page } => (0..groups, None, next_page),
    };
    let mut name = [0u8; crate::verdict::MAX_NAME];
    let mut result = None;
    for i in selected {
        let mut r = ByteReader::new(group(i)?);
        let mut len = 0usize;
        for _ in 0..count.checked_sub(i.checked_mul(RESTART)?)?.min(RESTART) {
            let row = row(&mut r, kind)?;
            if row.prefix > len {
                return None;
            }
            // The shared prefix is equal; compare the remaining bytes before overwriting them.
            if row.tail <= name.get(row.prefix..len)? {
                return None;
            }
            len = row.prefix.checked_add(row.tail.len())?;
            name.get_mut(row.prefix..len)?.copy_from_slice(row.tail);
            let full = name.get(..len)?;
            if !kind.valid_key(full) {
                return None;
            }
            if Some(full) == wanted {
                result = Some(row.value);
            }
        }
        let next_group = i.checked_add(1)?;
        let upper = if next_group < groups {
            Some(restart_key(next_group)?)
        } else {
            next_page
        };
        let last = name.get(..len)?;
        if r.remaining() != 0 || upper.is_some_and(|upper| last >= upper) {
            return None;
        }
    }
    Some((rows, result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page::MemPages;

    #[test]
    fn multi_page_directory_and_empty_base() {
        let mut writer = Writer::default();
        for i in 0..3_000 {
            writer
                .insert(format!("example.name{i:04}").as_bytes(), 1)
                .unwrap();
        }
        let (file, index, pages) = writer.finish(7, 3, 0).unwrap();
        assert!(pages > 1);
        let owned = index.clone().into_boxed_slice().into_vec();
        let original = owned.as_ptr();
        let packed = Directory::parse(owned, pages, PageFileKind::ColdShard).unwrap();
        assert_eq!(packed.bytes.as_ptr(), original);
        assert_eq!(packed.memory_usage(), index.len());
        let dir = Directory::parse(&index, pages, PageFileKind::ColdShard).unwrap();
        let reader = MemPages {
            files: [("p".into(), file)].into(),
        };
        for i in 0..3_000 {
            let key = format!("example.name{i:04}");
            assert_eq!(
                dir.lookup(&reader, "p", 7, key.as_bytes()).unwrap(),
                Some(Value(1))
            );
            assert_eq!(
                dir.lookup(&reader, "p", 7, format!("{key}x").as_bytes()).unwrap(),
                None
            );
        }
        assert!(Directory::parse(&index, pages.saturating_add(1), PageFileKind::ColdShard).is_err());
        // Page 0 is empty; the two later entries descend.
        let mut unordered = vec![0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0];
        unordered.extend_from_slice(b"b00a00");
        assert!(Directory::parse(unordered, 3, PageFileKind::ColdShard).is_err());
        let mut long = vec![0; 8];
        long.extend_from_slice(&[b'x'; 254]);
        assert!(Directory::parse(&long, 2, PageFileKind::ColdShard).is_err());
        assert_eq!(
            dir.lookup(&MemPages::default(), "p", 7, b"example.name0001"),
            Err(PageError::Missing)
        );
        let (empty, index, pages) = Writer::default().finish(0, 3, 0).unwrap();
        assert_eq!(PageFileHeader::parse(&empty).unwrap().page_count, 0);
        assert!(index.is_empty());
        assert_eq!(
            Directory::parse(&index, pages, PageFileKind::ColdShard)
                .unwrap()
                .lookup(&MemPages::default(), "p", 0, b"x"),
            Ok(None)
        );
    }

    #[test]
    fn wrong_directory_accessors_fail_before_page_io() {
        let index = &[0, 0, 0, 0][..];
        let reader = MemPages::default();
        let verdict = Directory::parse(index, 1, PageFileKind::VerdictSet).unwrap();
        assert_eq!(verdict.lookup(&reader, "absent", 1, b"a"), Err(PageError::Kind));
        let cold = Directory::parse(index, 1, PageFileKind::ColdShard).unwrap();
        assert_eq!(cold.record(&reader, "absent", 1, b"a"), Err(PageError::Kind));
    }

    #[test]
    fn post_write_check_rejects_misrouted_keys_in_checksummed_pages() {
        let mut w = Writer::default();
        for i in 0..33 {
            w.insert(format!("a{i:03}").as_bytes(), 1).unwrap();
        }
        w.flush().unwrap();
        w.insert(b"b000", 1).unwrap();
        let (file, index, pages) = w.finish(11, 0, 0).unwrap();
        let validate = |file: &[u8], index: Vec<u8>| {
            Directory::parse(index, pages, PageFileKind::ColdShard)?.verify_pages(file)
        };
        assert_eq!(validate(&file, index.clone()), Ok(()));
        let mut wrong_first = index.clone();
        *wrong_first.last_mut().unwrap() = b'c';
        assert_eq!(validate(&file, wrong_first), Err(PageError::Malformed(2)));

        // The second page is locally valid and above its separator. The first ends at a032.
        let mut interleaved = file.clone();
        let mut interleaved_index = index.clone();
        interleaved_index.splice(8.., b"a031".iter().copied());
        let page = &mut interleaved.as_chunks_mut::<PAGE_SIZE>().0[2];
        page[ROWS_AT + 3..ROWS_AT + 7].copy_from_slice(b"a031");
        seal_record_page(page, 1, 11);
        assert_eq!(
            validate(&interleaved, interleaved_index),
            Err(PageError::Malformed(1))
        );

        // The restart keys are ordered, but the preceding group ends at a015.
        let mut overlap = file;
        let page = &mut overlap.as_chunks_mut::<PAGE_SIZE>().0[1];
        let restart = usize::from(u16::from_le_bytes(
            page[CHECKSUM_AT - 4..CHECKSUM_AT - 2].try_into().unwrap(),
        ));
        page[restart + 3..restart + 7].copy_from_slice(b"a014");
        seal_record_page(page, 0, 11);
        assert_eq!(validate(&overlap, index), Err(PageError::Malformed(1)));
    }

    #[test]
    fn verdict_writer_refuses_a_directory_that_skips_the_first_name_on_a_page() {
        let mut writer = Writer::verdict();
        let block = crate::verdict::VerdictRecord {
            verdict: crate::verdict::VerdictKind::Block,
            obtained_at: picket_api::time::Timestamp::UNIX_EPOCH,
            score: None,
            reason: None,
        }
        .encode()
        .unwrap();
        writer.insert_row(b"a", &block).unwrap();
        writer.flush().unwrap();
        writer.insert_row(b"b", &block).unwrap();
        // The index stays sorted, and the page and its checksum still describe "b".
        *writer.keys.last_mut().unwrap() = b'c';
        assert_eq!(
            writer.finish(11, 0, 0),
            Err(PageWriteError::Verification(PageError::Malformed(2)))
        );
    }

    #[test]
    fn both_writers_refuse_separators_outside_the_page_boundary() {
        for kind in [PageFileKind::ColdShard, PageFileKind::VerdictSet] {
            for (entry, bad_page) in [(b'c', 2), (b'a', 1)] {
                let mut writer = Writer {
                    kind,
                    ..Writer::default()
                };
                writer.insert_row(b"a", &[1]).unwrap();
                writer.flush().unwrap();
                writer.insert_row(b"b", &[1]).unwrap();
                // Entries remain strictly increasing: empty, then a nonempty byte. Only the
                // relationship to the actual first/last page keys is invalid.
                *writer.keys.last_mut().unwrap() = entry;
                assert_eq!(
                    writer.finish(11, 0, 0),
                    Err(PageWriteError::Verification(PageError::Malformed(bad_page)))
                );
            }
        }
    }

    #[test]
    fn shortest_separators_route_prefixes_gaps_and_non_utf8_entries() {
        for kind in [PageFileKind::ColdShard, PageFileKind::VerdictSet] {
            let keys: &[&[u8]] = if kind == PageFileKind::ColdShard {
                &[
                    b"ab",
                    b"ab0long",
                    b"ab9last",
                    b"ad0first",
                    b"ae0last",
                    b"af0first",
                ]
            } else {
                &[
                    b"ab",
                    b"ab0long",
                    b"ab9last",
                    b"ad0first",
                    b"ae0last",
                    b"af0first",
                    "é".as_bytes(),
                ]
            };
            let mut w = Writer {
                kind,
                ..Writer::default()
            };
            for key in keys {
                w.insert_row(key, &[1]).unwrap();
                w.flush().unwrap();
            }
            let (file, index, pages) = w.finish(11, 0, 0).unwrap();
            let dir = Directory::parse(index, pages, kind).unwrap();
            assert_eq!(dir.entry(0), Some(&b""[..]));
            for p in 1..keys.len() {
                let entry = dir.entry(p).unwrap();
                assert!(keys[p - 1] < entry && entry <= keys[p]);
                // Every shorter prefix is <= the preceding page's last key. No shorter byte
                // string can separate the keys: it either shares that prefix or exceeds both.
                assert!(entry[..entry.len() - 1] <= *keys[p - 1]);
            }
            assert_eq!(dir.entry(1), Some(&b"ab0"[..]));
            assert_eq!(dir.entry(3), Some(&b"ad"[..]));
            if kind == PageFileKind::VerdictSet {
                assert_eq!(dir.entry(6), Some(&[0xc3][..]));
                assert!(std::str::from_utf8(dir.entry(6).unwrap()).is_err());
            }
            let reader = MemPages {
                files: [("p".into(), file)].into(),
            };
            for key in keys {
                assert_eq!(
                    dir.read(&reader, "p", 11, key, |v| Some(v.to_vec())).unwrap(),
                    Some(vec![1])
                );
            }
            for key in [
                b"".as_slice(),
                b"a",
                b"ab0",
                b"ab1gap",
                b"ac",
                b"ad",
                b"af1",
                b"z",
            ] {
                assert_eq!(
                    dir.read(&reader, "p", 11, key, |v| Some(v.to_vec())).unwrap(),
                    None,
                    "{key:?}"
                );
            }
            // An empty page-0 entry also routes below-first keys to that page, so a missing
            // file needs refetch instead of returning absent without I/O.
            assert_eq!(
                dir.lookup(&MemPages::default(), "p", 11, b"a"),
                if kind == PageFileKind::ColdShard {
                    Err(PageError::Missing)
                } else {
                    Err(PageError::Kind)
                }
            );
        }
    }

    #[test]
    fn reads_reject_a_separator_above_the_actual_first_key() {
        for kind in [PageFileKind::ColdShard, PageFileKind::VerdictSet] {
            let mut w = Writer {
                kind,
                ..Writer::default()
            };
            w.insert_row(b"a", &[1]).unwrap();
            w.flush().unwrap();
            w.insert_row(b"b", &[1]).unwrap();
            let (file, mut index, pages) = w.finish(11, 0, 0).unwrap();
            *index.last_mut().unwrap() = b'c';
            let dir = Directory::parse(index, pages, kind).unwrap();
            let reader = MemPages {
                files: [("p".into(), file)].into(),
            };
            assert_eq!(
                dir.read(&reader, "p", 11, b"c", |_| Some(())),
                Err(PageError::Malformed(2))
            );
        }
    }

    #[test]
    fn both_page_kinds_require_codec_two_and_a_possible_record_count() {
        assert_eq!(Writer::verdict().insert(b"a", 1), Err(PageWriteError::Kind));
        for kind in [PageFileKind::ColdShard, PageFileKind::VerdictSet] {
            let mut h = PageFileHeader {
                kind,
                page_count: 1,
                record_count: 1,
                identity: 0,
                hash_seed: 1,
                field: 1,
            };
            let mut header = h.to_page();
            assert_eq!(PageFileHeader::parse(&header), Ok(h));
            header[8..12].copy_from_slice(&1u32.to_le_bytes());
            super::super::seal_header_page(&mut header);
            assert_eq!(PageFileHeader::parse(&header), Err(PageError::Format(1)));
            h.record_count = 1100;
            assert_eq!(PageFileHeader::parse(&h.to_page()), Err(PageError::Malformed(0)));
        }
    }

    #[test]
    fn decoded_group_requires_strict_key_order() {
        // Two keys sharing their first byte. Look up the first so a result cannot hide an
        // invalid later row. Exercise both a repeated key and a descending key.
        for (last, want) in [(b'c', Some((2, Some(&[1u8][..])))), (b'b', None), (b'a', None)] {
            let body = [2, 0, 13, 0, 0, 2, 1, b'a', b'b', 1, 1, 1, last, 4, 0];
            assert_eq!(
                scan_rows(&body, b"ab", PageFileKind::ColdShard, Scan::Find(b"ab")),
                want
            );
        }
    }

    #[test]
    fn damaged_rows_and_restarts() {
        let mut w = Writer::default();
        for i in 0..33 {
            w.insert(format!("a{i:02}").as_bytes(), 1).unwrap();
        }
        let (bytes, _, count) = w.finish(11, 0, 0).unwrap();
        assert_eq!(count, 1);
        let good: [u8; PAGE_SIZE] = bytes[PAGE_SIZE..].try_into().unwrap();
        let mut bad = good;
        bad[10] ^= 1;
        assert_eq!(find(&bad, 0, 11, b"a00", b"a01"), Err(PageError::Checksum(1)));
        let second = usize::from(u16::from_le_bytes(
            good[CHECKSUM_AT - 4..CHECKSUM_AT - 2].try_into().unwrap(),
        ));
        // Both restart keys are ordered, but adjacent groups must also be disjoint.
        let mut adjacent = good;
        adjacent[second + 3..second + 6].copy_from_slice(b"a15");
        assert_eq!(
            scan_rows(
                &adjacent[..CHECKSUM_AT],
                b"a00",
                PageFileKind::ColdShard,
                Scan::Find(b"a00")
            ),
            None
        );
        let mut unordered = good;
        unordered[second + 3] = b'z';
        seal_record_page(&mut unordered, 0, 11);
        assert_eq!(
            find(&unordered, 0, 11, b"a00", b"a20"),
            Err(PageError::Malformed(1))
        );
        for (at, v) in [
            (ROWS_AT + 6, 254),
            (ROWS_AT + 2, 4),
            (CHECKSUM_AT - 4, 0),
            (CHECKSUM_AT - 1, 255),
        ] {
            let mut bad = good;
            bad[at] = v;
            seal_record_page(&mut bad, 0, 11);
            assert_eq!(
                find(&bad, 0, 11, b"a00", b"a01"),
                Err(PageError::Malformed(1)),
                "offset {at}"
            );
        }
    }
}
