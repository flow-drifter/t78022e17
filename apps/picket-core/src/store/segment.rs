//! The segment file (`PKSEG001`, decision 0003): an immutable, checksummed file of a feed's
//! entries.
//!
//! ```text
//! "PKSEG001"
//! blocks of the plain-name, other, address and browser sections, back to back;
//!                 each is a unit: its stored length (u32), then a part holding its section,
//!                 record count, feature bits and records
//! run table       the time of every run a record names; a unit too, marked as the run table
//! id index        chunks of 1024 (id → section, block), ids ascending
//! key filter      over the keys of the plain-name and other sections and the first addresses
//!                 of the address section
//! index block     per section and block: length, records, feature bits, first key or address;
//!                 the id chunks
//! run table       again, the same unit
//! footer          format, counts, id range, newest adding and closing run, where every part is
//! trailer         footer offset and length with their CRC, then BLAKE3 of everything before it
//! ```
//!
//! Every part is framed by [`codec::pack`]: nothing is read without its CRC check, and the
//! BLAKE3 at the end, which the control store also records, covers the whole file for the scrub.
//! A block carries its own length and section, and the run table is there twice, so that a
//! rebuild can still read the blocks of a file whose index, footer or one run table is damaged
//! ([`Salvage`]).
//!
//! A [`SegWriter`] takes records in file order (section by section, each in the section's order)
//! and writes the file to the path it is given, synced; moving it into place is the
//! publication's job. A [`Segment`] is an open file: its footer, run table and block index in
//! memory, everything else read on demand.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as Atomic};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use super::codec::{self, Reader, put_bytes, put_var};
use super::filter::{self, Filter};
use super::fs::{self, FileRead, FileWrite, FsRef};
use super::record::{self, Prev, Rec, RunRef, RunTable, Sect};
use super::sort::{Sorter, SpoolWriter, temp_name};
use super::{Result, StoreError, corrupt, io_lost, misuse};

/// Default memory budget of [`Gate`]'s shared block & ID-chunk cache.
pub const BLOCK_CACHE_BYTES: usize = 32 << 20;
/// Reads (ticks of the [`Gate`]'s clock) a key filter must go unused before another may take its
/// place, unless that one is smaller. A pass over many keys asks every segment for each key: were
/// a filter dropped as soon as another needs room, each key would read whole filters again.
const FILTER_IDLE_TICKS: u64 = 1 << 16;
/// Cache tag distinguishing ID-index chunks from section data blocks (`0..=3`).
const ID_CHUNK_TAG: u8 = 0xff;
/// Cap retained capacity of thread-local read scratch buffers.
const RAW_SCRATCH_RETAIN_CAP: usize = 256 << 10;

static NEXT_SEG_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Reusable compressed-read buffer for single-`pread` unit and part reads.
    static RAW_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn with_raw_scratch<T>(f: impl FnOnce(&mut Vec<u8>) -> T) -> T {
    RAW_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut buf) => {
            let out = f(&mut buf);
            if buf.capacity() > RAW_SCRATCH_RETAIN_CAP {
                *buf = Vec::new();
            } else {
                buf.clear();
            }
            out
        }
        Err(_) => {
            let mut buf = Vec::new();
            f(&mut buf)
        }
    })
}

const MAGIC: &[u8; 8] = b"PKSEG001";
/// Record bytes a block holds before it is cut.
const BLOCK_BYTES: usize = 8 * 1024;
/// Entries per id-index chunk.
const ID_CHUNK: usize = 1024;
/// Bytes after the footer: its offset, its length, the CRC of both, the file's BLAKE3.
const TRAILER: usize = 8 + 4 + 4 + 32;
/// Bytes before a unit's part: its stored length.
const UNIT_HEAD: u64 = 4;
/// The first payload byte of a run-table unit; a block's is its section (0 to 3).
const UNIT_RUNS: u8 = 0x10;
/// Memory of the id-index sort.
const ID_SORT_BYTES: usize = 8 << 20;
/// Filter hashes a writer holds before they go to a temporary file.
const HASHES_IN_MEMORY: usize = 1 << 20;
const FORMAT: u64 = 1;

/// What the control store records about a segment (`feed_segments`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegMeta {
    pub records: u64,
    /// Records not closed.
    pub open: u64,
    pub closed: u64,
    pub by_sect: [u64; 4],
    pub min_id: u64,
    pub max_id: u64,
    pub max_first_run: u64,
    pub max_removed_run: u64,
    /// The file's length.
    pub bytes: u64,
    pub blake3: [u8; 32],
}

#[derive(Clone, Debug)]
struct BlockRef {
    /// Where the block's length prefix is.
    off: u64,
    /// The stored length of its part.
    len: u32,
    records: u32,
    features: u8,
    /// The first record's key, or its first address in the address section.
    first: Box<[u8]>,
}

#[derive(Clone, Debug)]
struct ChunkRef {
    first_id: u64,
    off: u64,
    len: u32,
}

/// Where the parts of a file are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Layout {
    sect_off: [u64; 4],
    runs_off: u64,
    runs_len: u64,
    ids_off: u64,
    filter_off: u64,
    filter_len: u64,
    index_off: u64,
    index_len: u64,
    runs2_off: u64,
    runs2_len: u64,
}

// --- writer ------------------------------------------------------------------------------------

/// The order key of the last record added, kept in reused buffers.
#[derive(Default)]
struct Last {
    any: bool,
    addr: Option<record::Addr>,
    key: Vec<u8>,
    rule_type: u8,
    kind: u8,
    flags: u16,
    value: Vec<u8>,
    id: u64,
}

impl Last {
    fn ident(&self) -> record::Ident<'_> {
        record::Ident {
            addr: self.addr.as_ref(),
            key: &self.key,
            rule_type: self.rule_type,
            kind: self.kind,
            flags: self.flags,
            value: &self.value,
        }
    }

    fn set(&mut self, r: &Rec) {
        self.any = true;
        self.addr = r.addr;
        self.key.clear();
        self.key.extend_from_slice(r.key.as_bytes());
        self.rule_type = record::type_code(r.rule_type);
        self.kind = record::kind_code(r.kind);
        self.flags = r.flags;
        self.value.clear();
        self.value.extend_from_slice(r.value_json.as_bytes());
        self.id = r.id;
    }
}

/// Filter hashes of a file being written: in memory while they are few, then in a spool.
struct Hashes {
    mem: Vec<u64>,
    spill: Option<SpoolWriter>,
    count: u64,
}

fn id_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.cmp(b)
}

/// Writes one segment file.
pub struct SegWriter {
    fs: FsRef,
    staging: PathBuf,
    path: PathBuf,
    out: Option<Box<dyn FileWrite>>,
    hasher: blake3::Hasher,
    pos: u64,
    sect: Sect,
    layout: Layout,
    block: Vec<u8>,
    block_records: u32,
    block_features: u8,
    block_first: Vec<u8>,
    payload: Vec<u8>,
    packed: Vec<u8>,
    prev: Prev,
    last: Last,
    index: [Vec<BlockRef>; 4],
    runs: RunTable,
    ids: Sorter,
    hashes: Hashes,
    meta: SegMeta,
}

impl SegWriter {
    /// Starts a segment at `path` (a name under `staging/`); temporary files go to `staging`.
    pub fn create(fs: &FsRef, path: &Path, staging: &Path) -> Result<SegWriter> {
        let out = fs.create(path)?;
        let mut w = SegWriter {
            fs: fs.clone(),
            staging: staging.to_path_buf(),
            path: path.to_path_buf(),
            out: Some(out),
            hasher: blake3::Hasher::new(),
            pos: 0,
            sect: Sect::Plain,
            layout: Layout::default(),
            block: Vec::with_capacity(BLOCK_BYTES + 1024),
            block_records: 0,
            block_features: 0,
            block_first: Vec::new(),
            payload: Vec::new(),
            packed: Vec::new(),
            prev: Prev::default(),
            last: Last::default(),
            index: Default::default(),
            runs: RunTable::default(),
            ids: Sorter::new(fs, staging, "segids", ID_SORT_BYTES, id_cmp),
            hashes: Hashes {
                mem: Vec::new(),
                spill: None,
                count: 0,
            },
            meta: SegMeta {
                records: 0,
                open: 0,
                closed: 0,
                by_sect: [0; 4],
                min_id: u64::MAX,
                max_id: 0,
                max_first_run: 0,
                max_removed_run: 0,
                bytes: 0,
                blake3: [0; 32],
            },
        };
        w.emit(MAGIC)?;
        w.layout.sect_off[0] = w.pos;
        Ok(w)
    }

    /// Records added so far.
    pub fn records(&self) -> u64 {
        self.meta.records
    }

    fn emit(&mut self, b: &[u8]) -> Result<()> {
        if let Some(out) = self.out.as_mut() {
            out.write_all(b)?;
        }
        self.hasher.update(b);
        self.pos += b.len() as u64;
        Ok(())
    }

    /// Frames `raw` and writes it; returns the stored length.
    fn emit_part(&mut self, raw: &[u8], compress: bool) -> Result<u64> {
        let mut packed = std::mem::take(&mut self.packed);
        let r = codec::pack(raw, compress, &mut packed).and_then(|()| self.emit(&packed));
        let len = packed.len() as u64;
        self.packed = packed;
        r.map(|()| len)
    }

    /// Writes `payload` as a unit (its stored length, then the framed part); returns the
    /// stored length.
    fn emit_unit(&mut self, payload: &[u8]) -> Result<u32> {
        let mut packed = std::mem::take(&mut self.packed);
        let r = codec::pack(payload, true, &mut packed).and_then(|()| match u32::try_from(packed.len()) {
            Ok(len) => {
                self.emit(&len.to_le_bytes())?;
                self.emit(&packed)?;
                Ok(len)
            }
            Err(_) => misuse("segment unit too large"),
        });
        self.packed = packed;
        r
    }

    fn cut(&mut self) -> Result<()> {
        if self.block_records == 0 {
            return Ok(());
        }
        let off = self.pos;
        let mut payload = std::mem::take(&mut self.payload);
        payload.clear();
        payload.push(u8::try_from(self.sect.index()).unwrap_or(0));
        put_var(&mut payload, u64::from(self.block_records));
        payload.push(self.block_features);
        payload.extend_from_slice(&self.block);
        let r = self.emit_unit(&payload);
        self.payload = payload;
        let len = r?;
        self.index[self.sect.index()].push(BlockRef {
            off,
            len,
            records: self.block_records,
            features: self.block_features,
            first: std::mem::take(&mut self.block_first).into_boxed_slice(),
        });
        self.block.clear();
        self.block_records = 0;
        self.block_features = 0;
        self.prev.clear();
        Ok(())
    }

    /// Moves to section `to`: sections never go back.
    fn enter(&mut self, to: Sect) -> Result<()> {
        self.cut()?;
        for s in Sect::ALL {
            if s > self.sect && s <= to {
                self.layout.sect_off[s.index()] = self.pos;
            }
        }
        self.sect = to;
        self.last.any = false;
        Ok(())
    }

    fn add_hash(&mut self, h: u64) -> Result<()> {
        self.hashes.count += 1;
        if self.hashes.spill.is_none() && self.hashes.mem.len() >= HASHES_IN_MEMORY {
            let path = self.staging.join(temp_name("seghash"));
            let mut w = SpoolWriter::create(&self.fs, path, false)?;
            for h in self.hashes.mem.drain(..) {
                w.push(&h.to_le_bytes())?;
            }
            self.hashes.mem = Vec::new();
            self.hashes.spill = Some(w);
        }
        match self.hashes.spill.as_mut() {
            Some(w) => w.push(&h.to_le_bytes()),
            None => {
                self.hashes.mem.push(h);
                Ok(())
            }
        }
    }

    /// Adds the next record. Records come section by section, each section in its order
    /// ([`Rec::cmp_order`]), no two alike.
    pub fn add(&mut self, r: &Rec) -> Result<()> {
        let sect = r.sect();
        // Only the address section stores an address: elsewhere the record would read back
        // without it, and in another place of its section's order.
        if r.addr.is_some() && sect != Sect::Addr {
            return misuse("a record with an address outside the address section");
        }
        if sect < self.sect {
            return misuse("segment records out of section order");
        }
        if sect > self.sect {
            self.enter(sect)?;
        }
        if self.last.any
            && self.last.ident().order(&r.ident()).then(self.last.id.cmp(&r.id)) != Ordering::Less
        {
            return misuse("segment records out of order");
        }
        // What a reader looks this record up by: its key, or its first address.
        let lead: &[u8] = match (&r.addr, sect) {
            (Some((first, _)), Sect::Addr) => first,
            _ => r.key.as_bytes(),
        };
        let new_lead = !self.last.any
            || match (&self.last.addr, sect) {
                (Some((first, _)), Sect::Addr) => &first[..] != lead,
                _ => self.last.key != lead,
            };
        if self.block_records == 0 {
            self.block_first.clear();
            self.block_first.extend_from_slice(lead);
        }
        if new_lead && sect != Sect::Browser {
            self.add_hash(filter::key_hash(lead))?;
        }
        // A lookup by key finds an address rule through the address its key parses to.
        debug_assert!(
            r.addr.is_none()
                || picket_rules::ip::IpRange::parse(&r.key).map(|a| (a.first_bytes(), a.last_bytes()))
                    == r.addr,
            "an address rule whose address is not its key's"
        );
        record::encode(r, sect, &mut self.prev, &mut self.runs, &mut self.block);
        self.block_records += 1;
        self.block_features |= r.features();

        let block_no = self.index[sect.index()].len() as u64;
        let mut loc = [0u8; 16];
        loc[..8].copy_from_slice(&r.id.to_be_bytes());
        loc[8..].copy_from_slice(&(block_no * 4 + sect.index() as u64).to_be_bytes());
        self.ids.push(&loc)?;
        self.last.set(r);

        let m = &mut self.meta;
        m.records += 1;
        m.by_sect[sect.index()] += 1;
        m.min_id = m.min_id.min(r.id);
        m.max_id = m.max_id.max(r.id);
        m.max_first_run = m.max_first_run.max(r.first_run.id);
        match r.removed {
            Some(run) => {
                m.closed += 1;
                m.max_removed_run = m.max_removed_run.max(run.id);
            }
            None => m.open += 1,
        }
        if self.block.len() >= BLOCK_BYTES {
            self.cut()?;
        }
        Ok(())
    }

    fn write_ids(&mut self) -> Result<Vec<ChunkRef>> {
        let fresh = Sorter::new(&self.fs, &self.staging, "segids", ID_SORT_BYTES, id_cmp);
        let mut sorted = std::mem::replace(&mut self.ids, fresh).finish()?;
        let mut chunks = Vec::new();
        let mut part = Vec::new();
        let mut body = Vec::new();
        let (mut n, mut first, mut prev) = (0usize, 0u64, 0u64);
        let mut last: Option<u64> = None;
        loop {
            let next = match sorted.pull()? {
                Some(rec) => {
                    let mut r = Reader::new(rec);
                    let id = u64::from_be_bytes(r.array()?);
                    let loc = u64::from_be_bytes(r.array()?);
                    Some((id, loc))
                }
                None => None,
            };
            if n > 0 && (next.is_none() || n == ID_CHUNK) {
                let off = self.pos;
                part.clear();
                put_var(&mut part, n as u64);
                part.extend_from_slice(&body);
                let Ok(len) = u32::try_from(self.emit_part(&part, true)?) else {
                    return misuse("id chunk too large");
                };
                chunks.push(ChunkRef {
                    first_id: first,
                    off,
                    len,
                });
                body.clear();
                n = 0;
            }
            let Some((id, loc)) = next else { break };
            if last == Some(id) {
                return misuse("two segment records with one id");
            }
            last = Some(id);
            if n == 0 {
                first = id;
                prev = id;
            }
            put_var(&mut body, id - prev);
            put_var(&mut body, loc);
            prev = id;
            n += 1;
        }
        Ok(chunks)
    }

    fn write_filter(&mut self) -> Result<()> {
        let mut f = Filter::for_keys(self.hashes.count);
        for h in self.hashes.mem.drain(..) {
            f.insert(h);
        }
        if let Some(w) = self.hashes.spill.take() {
            let spool = w.finish()?;
            let mut rd = spool.reader()?;
            while let Some(rec) = rd.pull()? {
                f.insert(u64::from_le_bytes(Reader::new(rec).array()?));
            }
        }
        self.layout.filter_off = self.pos;
        self.layout.filter_len = self.emit_part(f.as_bytes(), false)?;
        Ok(())
    }

    /// Writes the rest of the file and syncs it. The file is complete at its path; it is not yet
    /// part of any feed.
    pub fn finish(mut self) -> Result<SegMeta> {
        self.enter(Sect::Browser)?;
        let mut runs = vec![UNIT_RUNS];
        self.runs.encode(&mut runs);
        self.layout.runs_off = self.pos;
        self.layout.runs_len = u64::from(self.emit_unit(&runs)?);

        self.layout.ids_off = self.pos;
        let chunks = self.write_ids()?;
        self.write_filter()?;

        let mut part = Vec::new();
        for blocks in &self.index {
            put_var(&mut part, blocks.len() as u64);
            for b in blocks {
                put_var(&mut part, u64::from(b.len));
                put_var(&mut part, u64::from(b.records));
                part.push(b.features);
                put_bytes(&mut part, &b.first);
            }
        }
        put_var(&mut part, chunks.len() as u64);
        for c in &chunks {
            put_var(&mut part, c.first_id);
            put_var(&mut part, u64::from(c.len));
        }
        self.layout.index_off = self.pos;
        self.layout.index_len = self.emit_part(&part, true)?;
        self.layout.runs2_off = self.pos;
        self.layout.runs2_len = u64::from(self.emit_unit(&runs)?);

        part.clear();
        let m = &self.meta;
        let l = &self.layout;
        for v in [
            FORMAT,
            m.records,
            m.open,
            m.closed,
            m.by_sect[0],
            m.by_sect[1],
            m.by_sect[2],
            m.by_sect[3],
            if m.records == 0 { 0 } else { m.min_id },
            m.max_id,
            m.max_first_run,
            m.max_removed_run,
            l.sect_off[0],
            l.sect_off[1],
            l.sect_off[2],
            l.sect_off[3],
            l.runs_off,
            l.runs_len,
            l.ids_off,
            l.filter_off,
            l.filter_len,
            l.index_off,
            l.index_len,
            l.runs2_off,
            l.runs2_len,
        ] {
            put_var(&mut part, v);
        }
        let footer_off = self.pos;
        let Ok(footer_len) = u32::try_from(self.emit_part(&part, false)?) else {
            return misuse("segment footer too large");
        };
        let mut tail = Vec::with_capacity(16);
        tail.extend_from_slice(&footer_off.to_le_bytes());
        tail.extend_from_slice(&footer_len.to_le_bytes());
        let crc = codec::crc32(&tail);
        tail.extend_from_slice(&crc.to_le_bytes());
        self.emit(&tail)?;
        let hash = *self.hasher.finalize().as_bytes();
        if let Some(out) = self.out.as_mut() {
            out.write_all(&hash)?;
            out.sync()?;
        }
        self.out = None;
        let mut meta = self.meta.clone();
        if meta.records == 0 {
            meta.min_id = 0;
        }
        meta.bytes = self.pos + 32;
        meta.blake3 = hash;
        Ok(meta)
    }
}

impl Drop for SegWriter {
    fn drop(&mut self) {
        // Not finished: the partial file goes with the writer.
        if self.out.take().is_some() {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = self.fs.unlink(&self.path);
        }
    }
}

// --- reader ------------------------------------------------------------------------------------

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// An inflated, index-validated data block shared across cursors and the gate's block cache.
#[derive(Debug)]
pub(crate) struct CachedBlock {
    pub(crate) bytes: Box<[u8]>,
    pub(crate) records: u32,
    pub(crate) start: usize,
}

type IdChunkEntries = Arc<[(u64, Sect, usize)]>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct BlockKey {
    seg_id: u64,
    tag: u8,
    idx: usize,
}

#[derive(Clone)]
enum CacheValue {
    Block(Arc<CachedBlock>),
    IdChunk(IdChunkEntries),
}

struct CacheSlot {
    key: BlockKey,
    value: CacheValue,
    bytes: usize,
    referenced: bool,
}

/// Bounded scan-resistant CLOCK cache of inflated segment data blocks and decoded ID chunks.
struct BlockCache {
    cap: usize,
    bytes: usize,
    hand: usize,
    slots: Vec<CacheSlot>,
    index: HashMap<BlockKey, usize>,
}

impl BlockCache {
    fn new(cap: usize) -> BlockCache {
        BlockCache {
            cap,
            bytes: 0,
            hand: 0,
            slots: Vec::new(),
            index: HashMap::new(),
        }
    }

    fn get(&mut self, key: BlockKey) -> Option<CacheValue> {
        let &i = self.index.get(&key)?;
        self.slots[i].referenced = true;
        Some(self.slots[i].value.clone())
    }

    fn remove_at(&mut self, idx: usize) {
        let evicted = self.slots.swap_remove(idx);
        self.index.remove(&evicted.key);
        self.bytes = self.bytes.saturating_sub(evicted.bytes);
        if idx < self.slots.len() {
            let moved_key = self.slots[idx].key;
            self.index.insert(moved_key, idx);
        }
        if self.slots.is_empty() || self.hand >= self.slots.len() {
            self.hand = 0;
        }
    }

    fn insert(&mut self, key: BlockKey, value: CacheValue, entry_bytes: usize) {
        if self.cap == 0 || entry_bytes > self.cap {
            if let Some(&i) = self.index.get(&key) {
                self.remove_at(i);
            }
            return;
        }
        if let Some(&i) = self.index.get(&key) {
            self.remove_at(i);
        }
        while self.bytes.saturating_add(entry_bytes) > self.cap && !self.slots.is_empty() {
            if self.hand >= self.slots.len() {
                self.hand = 0;
            }
            if self.slots[self.hand].referenced {
                self.slots[self.hand].referenced = false;
                self.hand = (self.hand + 1) % self.slots.len();
            } else {
                let evicted = self.slots.swap_remove(self.hand);
                self.index.remove(&evicted.key);
                self.bytes = self.bytes.saturating_sub(evicted.bytes);
                if self.slots.is_empty() {
                    self.hand = 0;
                } else if self.hand < self.slots.len() {
                    let moved_key = self.slots[self.hand].key;
                    self.index.insert(moved_key, self.hand);
                    // Step past the swapped-in tail slot so CLOCK sweeps every slot in turn.
                    self.hand = (self.hand + 1) % self.slots.len();
                } else {
                    self.hand = 0;
                }
            }
        }
        let idx = self.slots.len();
        self.slots.push(CacheSlot {
            key,
            value,
            bytes: entry_bytes,
            referenced: true,
        });
        self.index.insert(key, idx);
        self.bytes = self.bytes.saturating_add(entry_bytes);
    }
}

/// What the open segments of a process share (decision 0003, Views and readers): the memory
/// their key filters may take, the file handles they may keep open while nothing reads
/// them, and a bounded shared cache of inflated data blocks and ID chunks. The least recently
/// used idle handle goes first and comes back on demand. A filter that doesn't fit isn't loaded:
/// it only saves reads, so its segment is searched without it until filters nobody uses any more
/// ([`FILTER_IDLE_TICKS`]), or larger ones, make room.
pub struct Gate {
    filter_cap: usize,
    handle_cap: usize,
    tick: AtomicU64,
    /// Held while a filter is loaded, so that two loads don't both take the last room.
    loading: Mutex<()>,
    segs: Mutex<Vec<Weak<Segment>>>,
    blocks: Mutex<BlockCache>,
}

impl Gate {
    pub fn new(filter_cap: usize, handle_cap: usize) -> Arc<Gate> {
        Gate::with_block_cache(filter_cap, handle_cap, BLOCK_CACHE_BYTES)
    }

    /// [`Self::new`] with an explicit block-cache byte cap (tests).
    pub fn with_block_cache(filter_cap: usize, handle_cap: usize, block_cache_bytes: usize) -> Arc<Gate> {
        Arc::new(Gate {
            filter_cap,
            handle_cap,
            tick: AtomicU64::new(1),
            loading: Mutex::new(()),
            segs: Mutex::new(Vec::new()),
            blocks: Mutex::new(BlockCache::new(block_cache_bytes)),
        })
    }

    /// Bytes currently accounted in the shared block cache.
    pub fn block_cache_bytes(&self) -> usize {
        lock(&self.blocks).bytes
    }

    fn get_block(&self, key: BlockKey) -> Option<Arc<CachedBlock>> {
        match lock(&self.blocks).get(key)? {
            CacheValue::Block(b) => Some(b),
            CacheValue::IdChunk(_) => None,
        }
    }

    fn insert_block(&self, key: BlockKey, block: Arc<CachedBlock>) {
        let bytes = block
            .bytes
            .len()
            .saturating_add(size_of::<CachedBlock>())
            .saturating_add(size_of::<CacheSlot>());
        lock(&self.blocks).insert(key, CacheValue::Block(block), bytes);
    }

    fn get_id_chunk(&self, key: BlockKey) -> Option<IdChunkEntries> {
        match lock(&self.blocks).get(key)? {
            CacheValue::IdChunk(c) => Some(c),
            CacheValue::Block(_) => None,
        }
    }

    fn insert_id_chunk(&self, key: BlockKey, chunk: IdChunkEntries) {
        let bytes = chunk
            .len()
            .saturating_mul(size_of::<(u64, Sect, usize)>())
            .saturating_add(size_of::<CacheSlot>());
        lock(&self.blocks).insert(key, CacheValue::IdChunk(chunk), bytes);
    }

    fn touch(&self) -> u64 {
        self.tick.fetch_add(1, Atomic::Relaxed)
    }

    fn register(&self, seg: &Arc<Segment>) {
        let mut segs = lock(&self.segs);
        segs.retain(|w| w.strong_count() > 0);
        segs.push(Arc::downgrade(seg));
    }

    /// The segments other than `me` that `has` holds for, least recently used first, each with the
    /// tick of its last use. That is read once: another job may use the segment meanwhile, and a
    /// sort whose keys change can panic.
    fn others(&self, me: &Segment, has: impl Fn(&Segment) -> bool) -> Vec<(u64, Arc<Segment>)> {
        let mut found: Vec<(u64, Arc<Segment>)> = lock(&self.segs)
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|s| !std::ptr::eq(Arc::as_ptr(s), me) && has(s))
            .map(|s| (s.used.load(Atomic::Relaxed), s))
            .collect();
        found.sort_by_key(|(used, _)| *used);
        found
    }

    /// Makes room for the filter of `me`, dropping other segments' filters: those idle at tick
    /// `now`, the least recently used first, then larger ones than its own, the largest first. So
    /// it is the few largest segments that go without, however many small ones there are. False,
    /// with none dropped, when that isn't enough.
    fn make_room(&self, me: &Segment, now: u64) -> bool {
        let loaded = self.others(me, Segment::filter_loaded);
        let mut total: usize = loaded.iter().map(|(_, s)| s.filter_bytes()).sum();
        let (idle, mut larger): (Vec<_>, Vec<_>) = loaded
            .into_iter()
            .partition(|(used, _)| now.saturating_sub(*used) >= FILTER_IDLE_TICKS);
        larger.retain(|(_, s)| s.filter_bytes() > me.filter_bytes());
        larger.sort_by_key(|(_, s)| std::cmp::Reverse(s.filter_bytes()));
        let mut dropped = Vec::new();
        for (_, s) in idle.into_iter().chain(larger) {
            if total.saturating_add(me.filter_bytes()) <= self.filter_cap {
                break;
            }
            total = total.saturating_sub(s.filter_bytes());
            dropped.push(s);
        }
        if total.saturating_add(me.filter_bytes()) > self.filter_cap {
            return false;
        }
        for s in dropped {
            s.drop_filter();
        }
        true
    }

    /// Makes room for the handle of `me`: other segments' idle handles close until it fits.
    fn free_handle(&self, me: &Segment) {
        let open = self.others(me, Segment::handle_open);
        let mut count = open.len();
        for (_, s) in open {
            if count < self.handle_cap {
                break;
            }
            if s.close_if_idle() {
                count -= 1;
            }
        }
    }

    /// Bytes of key filters in memory now.
    pub fn filter_bytes(&self) -> usize {
        let segs: Vec<Arc<Segment>> = lock(&self.segs).iter().filter_map(Weak::upgrade).collect();
        segs.iter()
            .filter(|s| s.filter_loaded())
            .map(|s| s.filter_bytes())
            .sum()
    }

    /// File handles open now.
    pub fn open_handles(&self) -> usize {
        let segs: Vec<Arc<Segment>> = lock(&self.segs).iter().filter_map(Weak::upgrade).collect();
        segs.iter().filter(|s| s.handle_open()).count()
    }
}

/// An open segment.
pub struct Segment {
    /// Monotonic per-process identity (avoids pointer aliasing in caches without pinning).
    id: u64,
    fs: FsRef,
    /// The handle, while it is open: closed when idle beyond the gate's cap, opened on demand.
    file: Mutex<Option<Arc<dyn FileRead>>>,
    path: PathBuf,
    meta: SegMeta,
    layout: Layout,
    runs: Vec<RunRef>,
    index: [Vec<BlockRef>; 4],
    chunks: Vec<ChunkRef>,
    filter: Mutex<Option<Arc<Filter>>>,
    gate: Option<Arc<Gate>>,
    /// The gate's tick at the last read.
    used: AtomicU64,
    /// The gate's tick from which to try to load the filter again, after it didn't fit.
    filter_retry: AtomicU64,
    /// Set once a publication replaced the file: it is unlinked with its last reader.
    doomed: AtomicBool,
}

impl Drop for Segment {
    fn drop(&mut self) {
        if self.doomed.load(Atomic::Relaxed) {
            *lock(&self.file) = None;
            if let Err(e) = self.fs.unlink(&self.path) {
                tracing::warn!(path = %self.path.display(), error = %e, "cannot remove a replaced segment");
            }
        }
    }
}

impl std::fmt::Debug for Segment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Segment")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn read_part(file: &dyn FileRead, off: u64, len: u64, raw: &mut Vec<u8>, out: &mut Vec<u8>) -> Result<()> {
    let Ok(len) = usize::try_from(len) else {
        return corrupt("part length out of range");
    };
    if len > codec::MAX_PART {
        return corrupt("part length out of range");
    }
    fs::read_exact_at(file, off, len, raw)?;
    codec::unpack(raw, out)
}

/// Reads the unit at `off` whose part is `len` bytes long in a single `read_at` call; its own
/// length prefix must say the same.
fn read_unit(file: &dyn FileRead, off: u64, len: u64, raw: &mut Vec<u8>, out: &mut Vec<u8>) -> Result<()> {
    let Ok(len_usize) = usize::try_from(len) else {
        return corrupt("part length out of range");
    };
    if len_usize > codec::MAX_PART {
        return corrupt("part length out of range");
    }
    let Some(total) = len_usize.checked_add(4) else {
        return corrupt("part length out of range");
    };
    fs::read_exact_at(file, off, total, raw)?;
    let head = <[u8; 4]>::try_from(&raw[..4]).or_else(|_| corrupt("short unit header"))?;
    if u64::from(u32::from_le_bytes(head)) != len {
        return corrupt("unit length differs from what points at it");
    }
    codec::unpack(&raw[4..], out)
}

/// The runs of a run-table unit's payload.
fn runs_of(payload: &[u8]) -> Result<Vec<RunRef>> {
    match payload.split_first() {
        Some((&UNIT_RUNS, table)) => RunTable::decode(table),
        _ => corrupt("not a run table"),
    }
}

/// What the control store says a segment file is (`feed_segments`): an open that is given one
/// refuses a file that is not it.
#[derive(Clone, Copy, Debug)]
pub struct Expect<'a> {
    pub bytes: u64,
    pub records: u64,
    pub blake3: &'a [u8],
}

impl Segment {
    /// Opens a segment: its trailer, footer, run table and block index are read and checked
    /// against one another, and against `expect` when the caller has the file's row.
    pub fn open(fs: &FsRef, path: &Path, expect: Option<Expect<'_>>) -> Result<Arc<Segment>> {
        Segment::open_with(fs, path, expect, None)
    }

    /// [`Self::open`] for a segment whose filter and handle count against `gate`.
    pub fn open_with(
        fs: &FsRef,
        path: &Path,
        expect: Option<Expect<'_>>,
        gate: Option<&Arc<Gate>>,
    ) -> Result<Arc<Segment>> {
        let file = fs.open(path)?;
        let size = file.size()?;
        if expect.is_some_and(|e| e.bytes != size) {
            return corrupt("segment is not as long as its row says");
        }
        if size < (MAGIC.len() + TRAILER) as u64 {
            return corrupt("segment shorter than its trailer");
        }
        let mut magic = [0u8; 8];
        file.read_at(0, &mut magic)?;
        if &magic != MAGIC {
            // Another version of the format is not damage.
            if magic[..5] == MAGIC[..5] && magic[5..].iter().all(u8::is_ascii_digit) {
                return Err(StoreError::Unsupported(format!(
                    "segment magic {}",
                    String::from_utf8_lossy(&magic)
                )));
            }
            return corrupt("not a segment file");
        }
        let mut tail = [0u8; TRAILER];
        file.read_at(size - TRAILER as u64, &mut tail)?;
        let mut t = Reader::new(&tail);
        let footer_off = t.u64_le()?;
        let footer_len = u64::from(t.u32_le()?);
        if t.u32_le()? != codec::crc32(&tail[..12]) {
            return corrupt("segment trailer checksum mismatch");
        }
        let hash: [u8; 32] = t.array()?;
        if footer_off.checked_add(footer_len) != Some(size - TRAILER as u64) {
            return corrupt("segment footer is not where the trailer says");
        }
        if expect.is_some_and(|e| e.blake3 != hash) {
            return corrupt("segment is not the file its row names");
        }
        let (mut raw, mut part) = (Vec::new(), Vec::new());
        read_part(file.as_ref(), footer_off, footer_len, &mut raw, &mut part)?;
        let mut f = Reader::new(&part);
        let format = f.var()?;
        if format != FORMAT {
            return Err(StoreError::Unsupported(format!("segment format {format}")));
        }
        let meta = SegMeta {
            records: f.var()?,
            open: f.var()?,
            closed: f.var()?,
            by_sect: [f.var()?, f.var()?, f.var()?, f.var()?],
            min_id: f.var()?,
            max_id: f.var()?,
            max_first_run: f.var()?,
            max_removed_run: f.var()?,
            bytes: size,
            blake3: hash,
        };
        let layout = Layout {
            sect_off: [f.var()?, f.var()?, f.var()?, f.var()?],
            runs_off: f.var()?,
            runs_len: f.var()?,
            ids_off: f.var()?,
            filter_off: f.var()?,
            filter_len: f.var()?,
            index_off: f.var()?,
            index_len: f.var()?,
            runs2_off: f.var()?,
            runs2_len: f.var()?,
        };
        if !f.is_empty() {
            return corrupt("segment footer has trailing bytes");
        }
        // The parts tile the file from the magic to the footer, in the order the writer emits
        // them, and the counts add up.
        let l = &layout;
        let tiles = l.sect_off[0] == MAGIC.len() as u64
            && l.sect_off.windows(2).all(|w| w[0] <= w[1])
            && l.sect_off[3] <= l.runs_off
            && l.runs_off
                .checked_add(UNIT_HEAD)
                .and_then(|o| o.checked_add(l.runs_len))
                == Some(l.ids_off)
            && l.ids_off <= l.filter_off
            && l.filter_off.checked_add(l.filter_len) == Some(l.index_off)
            && l.index_off.checked_add(l.index_len) == Some(l.runs2_off)
            && l.runs2_off
                .checked_add(UNIT_HEAD)
                .and_then(|o| o.checked_add(l.runs2_len))
                == Some(footer_off);
        let counts = meta.by_sect.iter().try_fold(0u64, |a, b| a.checked_add(*b)) == Some(meta.records)
            && meta.open.checked_add(meta.closed) == Some(meta.records);
        if !tiles || !counts {
            return corrupt("segment footer contradicts itself");
        }
        if expect.is_some_and(|e| e.records != meta.records) {
            return corrupt("segment does not hold the records its row says");
        }

        read_unit(
            file.as_ref(),
            layout.runs_off,
            layout.runs_len,
            &mut raw,
            &mut part,
        )?;
        let runs = runs_of(&part)?;

        read_part(
            file.as_ref(),
            layout.index_off,
            layout.index_len,
            &mut raw,
            &mut part,
        )?;
        let mut r = Reader::new(&part);
        let mut index: [Vec<BlockRef>; 4] = Default::default();
        let ends = [
            layout.sect_off[1],
            layout.sect_off[2],
            layout.sect_off[3],
            layout.runs_off,
        ];
        for s in Sect::ALL {
            // Checked before the index is reserved: each block's entry takes 4 bytes at least
            // and the block a record at least.
            let n = r.var_usize()?;
            if n > r.remaining() / 4 || !u64::try_from(n).is_ok_and(|n| n <= meta.by_sect[s.index()]) {
                return corrupt("block index count past its bytes");
            }
            let mut off = layout.sect_off[s.index()];
            let mut records = 0u64;
            let blocks = &mut index[s.index()];
            blocks.reserve(n);
            for _ in 0..n {
                let len = r.var_u32()?;
                let recs = r.var_u32()?;
                let features = r.u8()?;
                let first = r.len_bytes()?;
                if s == Sect::Addr && first.len() != 16 {
                    return corrupt("address block without its first address");
                }
                // The writer cuts no empty block; an index of them would cost far more memory
                // than the file's bytes.
                if recs == 0 {
                    return corrupt("block index names an empty block");
                }
                blocks.push(BlockRef {
                    off,
                    len,
                    records: recs,
                    features,
                    first: first.into(),
                });
                off = off.saturating_add(UNIT_HEAD + u64::from(len));
                records = records.saturating_add(u64::from(recs));
            }
            if off != ends[s.index()] || records != meta.by_sect[s.index()] {
                return corrupt("block index does not cover its section");
            }
        }
        // Each chunk's entry takes 2 bytes at least.
        let n = r.var_usize()?;
        if n > r.remaining() / 2 {
            return corrupt("id index count past its bytes");
        }
        let mut chunks = Vec::with_capacity(n);
        let mut off = layout.ids_off;
        for _ in 0..n {
            let first_id = r.var()?;
            let len = r.var_u32()?;
            chunks.push(ChunkRef { first_id, off, len });
            off = off.saturating_add(u64::from(len));
        }
        if off != layout.filter_off
            || !r.is_empty()
            || chunks.windows(2).any(|w| w[0].first_id >= w[1].first_id)
        {
            return corrupt("id index does not cover its chunks");
        }
        let seg = Arc::new(Segment {
            id: NEXT_SEG_ID.fetch_add(1, Atomic::Relaxed),
            fs: fs.clone(),
            file: Mutex::new(Some(file)),
            path: path.to_path_buf(),
            meta,
            layout,
            runs,
            index,
            chunks,
            filter: Mutex::new(None),
            gate: gate.cloned(),
            used: AtomicU64::new(0),
            filter_retry: AtomicU64::new(0),
            doomed: AtomicBool::new(false),
        });
        if let Some(g) = gate {
            seg.used.store(g.touch(), Atomic::Relaxed);
            g.free_handle(&seg);
            g.register(&seg);
        }
        Ok(seg)
    }

    /// The file's handle, opened again when it was closed for being idle.
    fn file(&self) -> Result<Arc<dyn FileRead>> {
        if let Some(g) = &self.gate {
            self.used.store(g.touch(), Atomic::Relaxed);
        }
        if let Some(f) = lock(&self.file).as_ref() {
            return Ok(f.clone());
        }
        if let Some(g) = &self.gate {
            g.free_handle(self);
        }
        let f = self.fs.open(&self.path)?;
        Ok(lock(&self.file).get_or_insert(f).clone())
    }

    fn handle_open(&self) -> bool {
        lock(&self.file).is_some()
    }

    /// Closes the handle unless a read is using it.
    fn close_if_idle(&self) -> bool {
        let mut slot = lock(&self.file);
        match slot.as_ref() {
            Some(f) if Arc::strong_count(f) == 1 => {
                *slot = None;
                true
            }
            _ => false,
        }
    }

    /// Monotonic per-process identifier for this open segment.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Refreshes the segment's LRU tick in its gate (for lock-free cache/weak-filter hits).
    pub(crate) fn touch_used(&self) {
        if let Some(g) = &self.gate {
            self.used.store(g.touch(), Atomic::Relaxed);
        }
    }

    /// False when section `sect` is empty or starts strictly after `lead`, so no record in it
    /// can match `lead`.
    pub(crate) fn may_hold_lead(&self, sect: Sect, lead: &[u8]) -> bool {
        self.index[sect.index()]
            .first()
            .is_some_and(|b| lead >= &*b.first)
    }

    /// Marks the file replaced: it is unlinked when the last reader of this segment is gone.
    pub fn doom(&self) {
        self.doomed.store(true, Atomic::Relaxed);
    }

    pub fn meta(&self) -> &SegMeta {
        &self.meta
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The runs the file's records name.
    pub fn runs(&self) -> &[RunRef] {
        &self.runs
    }

    /// Bytes this open segment holds in memory for its block and id indexes.
    pub fn index_bytes(&self) -> usize {
        let blocks: usize = self
            .index
            .iter()
            .flatten()
            .map(|b| size_of::<BlockRef>() + b.first.len())
            .sum();
        blocks + self.chunks.len() * size_of::<ChunkRef>()
    }

    /// The key filter, loaded and checked on first use and kept until [`Self::drop_filter`];
    /// `None` while the gate has no room for it: any key may then be in the segment.
    pub fn filter(&self) -> Result<Option<Arc<Filter>>> {
        let now = self.gate.as_ref().map_or(0, |g| g.touch());
        self.used.store(now, Atomic::Relaxed);
        if let Some(f) = lock(&self.filter).as_ref() {
            return Ok(Some(f.clone()));
        }
        // No lock of this segment is held while the gate drops other segments' filters.
        let mut _loading = None;
        if let Some(g) = &self.gate {
            // Looking for room goes through every open segment, so not for each lookup.
            if now < self.filter_retry.load(Atomic::Relaxed) {
                return Ok(None);
            }
            _loading = Some(lock(&g.loading));
            if let Some(f) = lock(&self.filter).as_ref() {
                return Ok(Some(f.clone()));
            }
            if !g.make_room(self, now) {
                self.filter_retry
                    .store(now.saturating_add(FILTER_IDLE_TICKS), Atomic::Relaxed);
                return Ok(None);
            }
        }
        let (mut raw, mut part) = (Vec::new(), Vec::new());
        read_part(
            self.file()?.as_ref(),
            self.layout.filter_off,
            self.layout.filter_len,
            &mut raw,
            &mut part,
        )?;
        let Some(f) = Filter::from_bytes(part) else {
            return corrupt("key filter is not whole blocks");
        };
        Ok(Some(lock(&self.filter).get_or_insert(Arc::new(f)).clone()))
    }

    /// Bytes of the key filter when it is loaded.
    pub fn filter_bytes(&self) -> usize {
        self.layout.filter_len.try_into().unwrap_or(usize::MAX)
    }

    /// True while the key filter is in memory.
    pub fn filter_loaded(&self) -> bool {
        lock(&self.filter).is_some()
    }

    /// Lets the key filter go (the registry's memory cap); it loads again on demand.
    pub fn drop_filter(&self) {
        *lock(&self.filter) = None;
    }

    /// Reads and validates block `n` of section `sect`, consulting the gate's shared block cache.
    /// When `cache_blocks` is false (streaming scans), warm hits still return without I/O, while
    /// misses avoid churning hot random-access blocks out of the cache.
    fn read_block(&self, sect: Sect, n: usize, cache_blocks: bool) -> Result<Arc<CachedBlock>> {
        let Some(b) = self.index[sect.index()].get(n) else {
            return corrupt("block past its section");
        };
        let key = BlockKey {
            seg_id: self.id,
            tag: u8::try_from(sect.index()).unwrap_or(0),
            idx: n,
        };
        if let Some(g) = &self.gate
            && let Some(hit) = g.get_block(key)
        {
            self.touch_used();
            return Ok(hit);
        }
        let mut out = Vec::new();
        let file = self.file()?;
        with_raw_scratch(|raw| read_unit(file.as_ref(), b.off, u64::from(b.len), raw, &mut out))?;
        let mut r = Reader::new(&out);
        if usize::from(r.u8()?) != sect.index() || r.var()? != u64::from(b.records) || r.u8()? != b.features {
            return corrupt("block differs from the index");
        }
        let start = r.pos();
        let block = Arc::new(CachedBlock {
            bytes: out.into_boxed_slice(),
            records: b.records,
            start,
        });
        if cache_blocks && let Some(g) = &self.gate {
            g.insert_block(key, block.clone());
        }
        Ok(block)
    }

    /// The (id, section, block) entries of id chunk `n`, cached in the gate's shared block cache.
    fn read_chunk(&self, n: usize) -> Result<IdChunkEntries> {
        let Some(c) = self.chunks.get(n) else {
            return corrupt("id chunk past the index");
        };
        let key = BlockKey {
            seg_id: self.id,
            tag: ID_CHUNK_TAG,
            idx: n,
        };
        if let Some(g) = &self.gate
            && let Some(hit) = g.get_id_chunk(key)
        {
            self.touch_used();
            return Ok(hit);
        }
        let mut part = Vec::new();
        let file = self.file()?;
        with_raw_scratch(|raw| read_part(file.as_ref(), c.off, u64::from(c.len), raw, &mut part))?;
        let mut r = Reader::new(&part);
        let count = r.var_usize()?;
        if count > ID_CHUNK {
            return corrupt("id chunk too large");
        }
        let mut out = Vec::with_capacity(count);
        let mut id = c.first_id;
        for _ in 0..count {
            let Some(next) = id.checked_add(r.var()?) else {
                return corrupt("id overflows");
            };
            id = next;
            let loc = r.var()?;
            let Some(sect) = Sect::from_index(loc % 4) else {
                return corrupt("id names no section");
            };
            let block = usize::try_from(loc / 4).or_else(|_| corrupt("id names no block"))?;
            out.push((id, sect, block));
        }
        let entries: IdChunkEntries = Arc::from(out);
        if let Some(g) = &self.gate {
            g.insert_id_chunk(key, entries.clone());
        }
        Ok(entries)
    }

    /// The index of the chunk that may hold `id`.
    fn chunk_of(&self, id: u64) -> Option<usize> {
        self.chunks.partition_point(|c| c.first_id <= id).checked_sub(1)
    }

    /// The record with this id, if the segment has one.
    pub fn by_id(&self, id: u64) -> Result<Option<Rec>> {
        if self.meta.records == 0 || id < self.meta.min_id || id > self.meta.max_id {
            return Ok(None);
        }
        let Some(chunk) = self.chunk_of(id) else {
            return Ok(None);
        };
        let entries = self.read_chunk(chunk)?;
        let Ok(at) = entries.binary_search_by_key(&id, |e| e.0) else {
            return Ok(None);
        };
        let (_, sect, block) = entries[at];
        let blk = self.read_block(sect, block, true)?;
        let mut r = Reader::new(blk.bytes.get(blk.start..).unwrap_or(&[]));
        let mut prev = Prev::default();
        for _ in 0..blk.records {
            let rec = record::decode(&mut r, sect, &mut prev, &self.runs)?;
            if rec.id == id {
                return Ok(Some(rec));
            }
        }
        corrupt("id index names a block without the record")
    }

    /// Appends to `out` the ids greater than `after` (`None`: from the lowest), ascending, at
    /// most `max` of them.
    pub fn ids_after(&self, after: Option<u64>, max: usize, out: &mut Vec<u64>) -> Result<()> {
        let mut chunk = match after {
            Some(a) => self.chunk_of(a).unwrap_or(0),
            None => 0,
        };
        let mut taken = 0usize;
        while taken < max && chunk < self.chunks.len() {
            for &(id, _, _) in self.read_chunk(chunk)?.iter() {
                if after.is_none_or(|a| id > a) && taken < max {
                    out.push(id);
                    taken += 1;
                }
            }
            chunk += 1;
        }
        Ok(())
    }

    /// Reads the whole file and compares its BLAKE3 with `want` (the control store's row, so a
    /// file swapped whole is caught too).
    pub fn verify(self: &Arc<Self>, want: &[u8]) -> Result<()> {
        let mut scrub = Scrub::new(self.clone());
        while !scrub.step(u64::MAX, want)? {}
        Ok(())
    }

    /// A cursor before the first record of a section.
    pub fn cursor(self: &Arc<Self>, sect: Sect) -> Cursor {
        self.cursor_for(sect, 0)
    }

    /// A cursor that reads only the blocks holding a record with one of the `features` bits
    /// ([`record::feature`]); 0 reads every block. Records without the bits still come by, from
    /// the blocks that are read.
    pub fn cursor_for(self: &Arc<Self>, sect: Sect, features: u8) -> Cursor {
        self.cursor_with(sect, features, true)
    }

    /// Like [`Self::cursor_for`], for full sequential scans: hits warm cached blocks without
    /// inserting misses into the shared block cache.
    pub fn cursor_streaming(self: &Arc<Self>, sect: Sect, features: u8) -> Cursor {
        self.cursor_with(sect, features, false)
    }

    fn cursor_with(self: &Arc<Self>, sect: Sect, features: u8, cache_blocks: bool) -> Cursor {
        Cursor {
            seg: self.clone(),
            sect,
            features,
            cache_blocks,
            from_cache: false,
            next_block: 0,
            block: None,
            pos: 0,
            left: 0,
            prev: Prev::default(),
            rec: None,
            ended: false,
        }
    }
}

/// A forward cursor over one section of a segment.
pub struct Cursor {
    seg: Arc<Segment>,
    sect: Sect,
    features: u8,
    cache_blocks: bool,
    from_cache: bool,
    next_block: usize,
    block: Option<Arc<CachedBlock>>,
    pos: usize,
    left: u32,
    prev: Prev,
    rec: Option<Rec>,
    ended: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SeekKey {
    seg_id: u64,
    sect: Sect,
    features: u8,
}

struct SeekSlot {
    key: SeekKey,
    through: Vec<u8>,
    cursor: Cursor,
    bytes: usize,
    referenced: bool,
}

/// Default maximum cached cursors in a [`SeekCache`]: one for each section of each segment a pass
/// looks its keys up in. A pass over more of them than this finds none of its cursors again, so
/// it is far above what a store has; the bytes are what limits the cache.
const SEEK_CACHE_MAX_SLOTS: usize = 16 * 1024;
/// Default maximum retained bytes in a [`SeekCache`].
const SEEK_CACHE_MAX_BYTES: usize = 16 << 20;

/// Decoder positions shared by the ordered point and range reads of one entry source.
///
/// Indexed by `(segment_id, section, features)` in O(1) with a bounded CLOCK eviction policy
/// over both slot count and retained memory (including pinned `CachedBlock` payloads and `Rec`
/// string capacities). Short of memory, blocks go before places.
pub(crate) struct SeekCache {
    max_slots: usize,
    max_bytes: usize,
    bytes: usize,
    hand: usize,
    slots: Vec<SeekSlot>,
    /// Slots whose cursor holds a decoded block.
    with_block: usize,
    index: HashMap<SeekKey, usize>,
    /// Lookups that found a decoder to go on from, and those that didn't.
    #[cfg(feature = "testkit")]
    hits: u64,
    #[cfg(feature = "testkit")]
    misses: u64,
}

impl Default for SeekCache {
    fn default() -> SeekCache {
        SeekCache::with_limits(SEEK_CACHE_MAX_SLOTS, SEEK_CACHE_MAX_BYTES)
    }
}

impl SeekCache {
    pub(crate) fn with_limits(max_slots: usize, max_bytes: usize) -> SeekCache {
        SeekCache {
            max_slots,
            max_bytes,
            bytes: 0,
            hand: 0,
            slots: Vec::new(),
            with_block: 0,
            index: HashMap::new(),
            #[cfg(feature = "testkit")]
            hits: 0,
            #[cfg(feature = "testkit")]
            misses: 0,
        }
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn hits(&self) -> u64 {
        self.hits
    }

    #[cfg(feature = "testkit")]
    pub(crate) fn misses(&self) -> u64 {
        self.misses
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    fn key_of(c: &Cursor) -> SeekKey {
        SeekKey {
            seg_id: c.seg.id(),
            sect: c.sect,
            features: c.features,
        }
    }

    fn remove_at(&mut self, idx: usize) -> SeekSlot {
        let removed = self.slots.swap_remove(idx);
        self.with_block -= usize::from(removed.cursor.holds_block());
        self.index.remove(&removed.key);
        self.bytes = self.bytes.saturating_sub(removed.bytes);
        if idx < self.slots.len() {
            let moved_key = self.slots[idx].key;
            self.index.insert(moved_key, idx);
        }
        if self.slots.is_empty() || self.hand >= self.slots.len() {
            self.hand = 0;
        }
        removed
    }

    /// Take a saved decoder only for this immutable segment and the same section and filter.
    /// A repeated or backwards lookup must see all records at its target again.
    pub(crate) fn seek(&mut self, cursor: &mut Cursor, target: &[u8]) -> Result<()> {
        let key = Self::key_of(cursor);
        if let Some(&i) = self.index.get(&key) {
            let slot = self.remove_at(i);
            if slot.through.as_slice() < target {
                #[cfg(feature = "testkit")]
                {
                    self.hits += 1;
                }
                *cursor = slot.cursor;
                cursor.from_cache = true;
                cursor.seek_forward(target)?;
                return Ok(());
            }
        }
        #[cfg(feature = "testkit")]
        {
            self.misses += 1;
        }
        cursor.from_cache = false;
        cursor.seek(target)?;
        Ok(())
    }

    /// True when the decoder saved for section `sect` of `seg` shows that no record is at
    /// `target`: the last lookup was before it, and the next record is after it. The decoder
    /// stays where it is.
    pub(crate) fn lacks(&mut self, seg: &Segment, sect: Sect, target: &[u8]) -> bool {
        let key = SeekKey {
            seg_id: seg.id(),
            sect,
            features: 0,
        };
        let Some(slot) = self.index.get(&key).and_then(|&i| self.slots.get_mut(i)) else {
            return false;
        };
        let c = &slot.cursor;
        let past = c.rec().map_or(c.ended, |r| Cursor::lead(sect, r) > target);
        if !past || slot.through.as_slice() >= target {
            return false;
        }
        slot.referenced = true;
        #[cfg(feature = "testkit")]
        {
            self.hits += 1;
        }
        true
    }

    /// The caller consumed records through at most this key. The lookahead, if any, is
    /// still on the cursor.
    pub(crate) fn save(&mut self, mut cursor: Cursor, through: &[u8]) {
        let key = Self::key_of(&cursor);
        let was_present = if let Some(&i) = self.index.get(&key) {
            self.remove_at(i);
            true
        } else {
            false
        };
        if self.max_slots == 0 || self.max_bytes == 0 || through.len() > BLOCK_BYTES {
            return;
        }
        let mut entry_bytes = cursor.estimated_bytes().saturating_add(through.len());
        if entry_bytes > self.max_bytes {
            return;
        }
        let referenced = cursor.from_cache || was_present;
        cursor.from_cache = false;
        while (self.slots.len() >= self.max_slots || self.bytes.saturating_add(entry_bytes) > self.max_bytes)
            && !self.slots.is_empty()
        {
            if self.hand >= self.slots.len() {
                self.hand = 0;
            }
            // Too many bytes are no reason to lose a place while a block can go instead: a pass
            // over many segments asks each place about every key, but needs its block again only
            // to go beyond the record it stands on.
            let short_of_bytes = self.slots.len() < self.max_slots;
            if short_of_bytes && self.with_block == 0 && cursor.holds_block() {
                cursor.park();
                entry_bytes = cursor.estimated_bytes().saturating_add(through.len());
                continue;
            }
            let keep_places = short_of_bytes && self.with_block > 0;
            let slot = &mut self.slots[self.hand];
            if slot.referenced {
                slot.referenced = false;
            } else if keep_places {
                if slot.cursor.holds_block() {
                    slot.cursor.park();
                    let parked = slot.cursor.estimated_bytes().saturating_add(slot.through.len());
                    self.bytes = self.bytes.saturating_sub(slot.bytes.saturating_sub(parked));
                    slot.bytes = parked;
                    self.with_block -= 1;
                }
            } else {
                let at = self.hand;
                self.remove_at(at);
                if at >= self.slots.len() {
                    continue;
                }
            }
            self.hand = (self.hand + 1) % self.slots.len();
        }
        self.with_block += usize::from(cursor.holds_block());
        let idx = self.slots.len();
        self.slots.push(SeekSlot {
            key,
            through: through.to_vec(),
            cursor,
            bytes: entry_bytes,
            referenced,
        });
        self.index.insert(key, idx);
        self.bytes = self.bytes.saturating_add(entry_bytes);
    }
}

impl Cursor {
    /// Honest upper bound on bytes retained by this cursor if cached.
    pub(crate) fn estimated_bytes(&self) -> usize {
        let block_bytes = self
            .block
            .as_ref()
            .map_or(0, |b| b.bytes.len().saturating_add(size_of::<CachedBlock>()));
        let rec_bytes = self.rec.as_ref().map_or(0, |r| {
            r.key
                .capacity()
                .saturating_add(r.value_json.capacity())
                .saturating_add(r.raw.capacity())
        });
        size_of::<Cursor>()
            .saturating_add(block_bytes)
            .saturating_add(self.prev.capacity_bytes())
            .saturating_add(rec_bytes)
    }

    /// The record the cursor is on: `None` before the first [`Self::advance`] and at the end.
    pub fn rec(&self) -> Option<&Rec> {
        self.rec.as_ref()
    }

    /// Takes the current record and moves to the next one.
    pub fn pop(&mut self) -> Result<Option<Rec>> {
        let rec = self.rec.take();
        if rec.is_some() {
            self.advance()?;
        }
        Ok(rec)
    }

    /// Loads the next block matching `self.features`, releasing retained block/key state at EOF.
    fn load_next_block(&mut self) -> Result<bool> {
        let blocks = &self.seg.index[self.sect.index()];
        while blocks
            .get(self.next_block)
            .is_some_and(|b| self.features != 0 && b.features & self.features == 0)
        {
            self.next_block += 1;
        }
        if self.next_block >= blocks.len() {
            self.rec = None;
            self.block = None;
            self.pos = 0;
            self.left = 0;
            self.prev.shrink();
            self.ended = true;
            return Ok(false);
        }
        let block_idx = self.next_block;
        let blk = self.seg.read_block(self.sect, block_idx, self.cache_blocks)?;
        self.left = blk.records;
        self.pos = blk.start;
        self.block = Some(blk);
        self.next_block = block_idx + 1;
        self.prev.clear();
        Ok(true)
    }

    /// Lets go of the decoded block the cursor reads from, keeping its place in it: what it
    /// still holds is its current record and the key it decodes the next one against. The next
    /// [`Self::advance`] or [`Self::seek`] reads the block again (through the shared block cache,
    /// when the cursor caches blocks). A reader with many cursors standing idle parks them so
    /// they pin no blocks outside that cache.
    pub fn park(&mut self) {
        self.block = None;
    }

    /// True while the cursor holds a decoded block.
    pub(crate) fn holds_block(&self) -> bool {
        self.block.is_some()
    }

    /// Bytes of the decoded block the cursor holds (0 when parked or at its end).
    pub(crate) fn block_bytes(&self) -> usize {
        self.block.as_ref().map_or(0, |b| b.bytes.len())
    }

    /// Reads the block a parked cursor stands in again ([`Self::park`]); does nothing when the
    /// cursor holds its block or has no record left in it.
    fn unpark(&mut self) -> Result<()> {
        if self.block.is_none()
            && self.left > 0
            && let Some(idx) = self.next_block.checked_sub(1)
        {
            self.block = Some(self.seg.read_block(self.sect, idx, self.cache_blocks)?);
        }
        Ok(())
    }

    /// Moves to the next record; false at the end.
    pub fn advance(&mut self) -> Result<bool> {
        while self.left == 0 {
            if !self.load_next_block()? {
                return Ok(false);
            }
        }
        self.unpark()?;
        let Some(blk) = self.block.as_ref() else {
            return corrupt("cursor missing active block");
        };
        let mut r = Reader::new(blk.bytes.get(self.pos..).unwrap_or(&[]));
        let rec = record::decode(&mut r, self.sect, &mut self.prev, &self.seg.runs)?;
        self.pos += r.pos();
        self.left -= 1;
        if self.left == 0 && self.pos != blk.bytes.len() {
            return corrupt("block has bytes past its records");
        }
        self.rec = Some(rec);
        Ok(true)
    }

    /// The part of a record the block index orders by.
    fn lead(sect: Sect, r: &Rec) -> &[u8] {
        match (&r.addr, sect) {
            (Some((first, _)), Sect::Addr) => &first[..],
            _ => r.key.as_bytes(),
        }
    }

    /// Moves to the first record whose key (in the address section: first address) is at least
    /// `target`; false when there is none.
    pub fn seek(&mut self, target: &[u8]) -> Result<bool> {
        let blocks = &self.seg.index[self.sect.index()];
        // Going forward within reach: no index search, no block read again.
        let near = self
            .rec
            .as_ref()
            .is_some_and(|r| Self::lead(self.sect, r) < target)
            && blocks.get(self.next_block).is_none_or(|b| &*b.first >= target);
        if !near {
            // The last block that starts below the target may hold it, and so may the blocks
            // after it; none before it can.
            let start = blocks.partition_point(|b| &*b.first < target).saturating_sub(1);
            self.next_block = start;
            self.block = None;
            self.pos = 0;
            self.left = 0;
            self.prev.clear();
            self.rec = None;
            self.ended = false;
        }
        if self
            .rec
            .as_ref()
            .is_some_and(|r| Self::lead(self.sect, r) >= target)
        {
            return Ok(true);
        }
        self.rec = None;
        loop {
            while self.left == 0 {
                if !self.load_next_block()? {
                    return Ok(false);
                }
            }
            self.unpark()?;
            let Some(blk) = self.block.as_ref() else {
                return corrupt("cursor missing active block");
            };
            let mut r = Reader::new(blk.bytes.get(self.pos..).unwrap_or(&[]));
            let maybe = record::decode_if_ge(&mut r, self.sect, &mut self.prev, &self.seg.runs, target)?;
            self.pos += r.pos();
            self.left -= 1;
            if self.left == 0 && self.pos != blk.bytes.len() {
                return corrupt("block has bytes past its records");
            }
            if let Some(rec) = maybe {
                self.rec = Some(rec);
                return Ok(true);
            }
        }
    }

    /// [`Self::seek`] for a cursor that only ever moves forward: one already at or past the
    /// target stays where it is, and one at its end stays there.
    pub fn seek_forward(&mut self, target: &[u8]) -> Result<bool> {
        if self.ended {
            return Ok(false);
        }
        if self
            .rec
            .as_ref()
            .is_some_and(|r| Self::lead(self.sect, r) >= target)
        {
            return Ok(true);
        }
        self.seek(target)
    }
}

// --- scrub ---------------------------------------------------------------------------------------

/// Reads a segment through in bounded steps and compares its content with the hash its row
/// records (decision 0003, Scrub).
pub struct Scrub {
    seg: Arc<Segment>,
    hasher: blake3::Hasher,
    off: u64,
    buf: Vec<u8>,
}

impl Scrub {
    pub fn new(seg: Arc<Segment>) -> Scrub {
        Scrub {
            seg,
            hasher: blake3::Hasher::new(),
            off: 0,
            buf: vec![0u8; 256 * 1024],
        }
    }

    /// Reads up to `bytes` more. True once the whole file was read and is the file `want`
    /// names; a file that is not is an error.
    pub fn step(&mut self, bytes: u64, want: &[u8]) -> Result<bool> {
        let body = self.seg.meta.bytes - 32;
        let file = self.seg.file()?;
        let stop = self.off.saturating_add(bytes).min(body);
        while self.off < stop {
            let n = usize::try_from(stop - self.off)
                .unwrap_or(usize::MAX)
                .min(self.buf.len());
            file.read_at(self.off, &mut self.buf[..n])?;
            self.hasher.update(&self.buf[..n]);
            self.off += n as u64;
        }
        if self.off < body {
            return Ok(false);
        }
        let mut stored = [0u8; 32];
        file.read_at(body, &mut stored)?;
        if self.hasher.finalize().as_bytes() != &stored || &stored[..] != want {
            return corrupt("segment content does not match its hash");
        }
        Ok(true)
    }
}

// --- salvage -------------------------------------------------------------------------------------

/// The longest unit a salvage looks for once it has lost its place. A longer one is still read
/// when the unit before it is intact.
const SALVAGE_UNIT_MAX: u32 = 4 << 20;
/// Bytes a salvage reads at a time while it looks for units.
const SALVAGE_WINDOW: usize = 1 << 20;
/// The shortest stored part of a unit: codec tag, one payload byte, CRC.
const UNIT_MIN: u32 = 6;

/// What a damaged segment still gives, for a rebuild: the records of every block that passes
/// its checksum. It reads the file from the front by the units' own lengths, without the footer
/// or any index, finds its place again after a damaged stretch, and takes the run table from
/// whichever copy is intact. Bytes that are lost (the device cannot read them, the file ends
/// early: [`io_lost`]) count as damage; any other read error is a failure of the moment and
/// ends the salvage with it, so that a caller tries again instead of taking a whole file for a
/// lost one. Records come block by block, in no order across blocks a caller may rely on.
pub struct Salvage {
    file: Arc<dyn FileRead>,
    size: u64,
    pos: u64,
    in_sync: bool,
    done: bool,
    /// The window of the file the search reads units' heads from.
    win_off: u64,
    win: Vec<u8>,
    raw: Vec<u8>,
    part: Vec<u8>,
    /// The intact blocks found: where the unit starts, the stored length of its part.
    blocks: Vec<(u64, u32)>,
    runs: Option<Vec<RunRef>>,
    next: usize,
    records: u64,
    undecodable: u64,
}

impl Salvage {
    /// Opens the file for a salvage. A file that cannot be opened is an error: a caller
    /// keeps a lost file ([`StoreError::is_damage`]) apart from a failure of the moment.
    pub fn open(fs: &FsRef, path: &Path) -> Result<Salvage> {
        let file = fs.open(path)?;
        let size = file.size()?;
        Ok(Salvage {
            file,
            size,
            pos: MAGIC.len() as u64,
            in_sync: true,
            done: false,
            win_off: 0,
            win: Vec::new(),
            raw: Vec::new(),
            part: Vec::new(),
            blocks: Vec::new(),
            runs: None,
            next: 0,
            records: 0,
            undecodable: 0,
        })
    }

    /// Reads `len` bytes at `off` into `buf`; bytes that are lost are zeros, which no checksum
    /// accepts.
    fn read_lossy(file: &dyn FileRead, off: u64, len: usize, buf: &mut Vec<u8>) -> Result<()> {
        const PAGE: usize = 4096;
        buf.clear();
        buf.resize(len, 0);
        match file.read_at(off, buf) {
            Ok(()) => return Ok(()),
            Err(e) if io_lost(&e) => {}
            Err(e) => return Err(e.into()),
        }
        let mut at = off;
        for page in buf.chunks_mut(PAGE) {
            match file.read_at(at, page) {
                Ok(()) => {}
                Err(e) if io_lost(&e) => page.fill(0),
                Err(e) => return Err(e.into()),
            }
            at += page.len() as u64;
        }
        Ok(())
    }

    /// The stored length and codec tag a unit at `pos` would have.
    fn head_at(&mut self, pos: u64) -> Result<(u32, u8)> {
        const HEAD: usize = 5;
        let inside = pos >= self.win_off && pos + HEAD as u64 <= self.win_off + self.win.len() as u64;
        if !inside {
            let len = usize::try_from(self.size - pos)
                .unwrap_or(usize::MAX)
                .min(SALVAGE_WINDOW);
            // A window that failed to read is not kept as one that was read.
            self.win_off = u64::MAX;
            Self::read_lossy(self.file.as_ref(), pos, len, &mut self.win)?;
            self.win_off = pos;
        }
        let at = usize::try_from(pos - self.win_off).unwrap_or(usize::MAX);
        Ok(match self.win.get(at..).and_then(|w| w.first_chunk::<HEAD>()) {
            Some(h) => (u32::from_le_bytes([h[0], h[1], h[2], h[3]]), h[4]),
            None => (0, u8::MAX),
        })
    }

    /// Takes the unit at `pos` if it is one: a block is noted, a run table kept.
    fn take_unit(&mut self, pos: u64, len: u32) -> Result<bool> {
        let Ok(n) = usize::try_from(len) else {
            return Ok(false);
        };
        Self::read_lossy(self.file.as_ref(), pos + UNIT_HEAD, n, &mut self.raw)?;
        if codec::unpack(&self.raw, &mut self.part).is_err() {
            return Ok(false);
        }
        Ok(match self.part.first() {
            Some(&UNIT_RUNS) => match runs_of(&self.part) {
                Ok(runs) => {
                    self.runs.get_or_insert(runs);
                    true
                }
                Err(_) => false,
            },
            Some(&s) if Sect::from_index(u64::from(s)).is_some() => {
                self.blocks.push((pos, len));
                true
            }
            _ => false,
        })
    }

    /// Looks through up to `bytes` more of the file for units; true once all of it was seen.
    /// After an error the scan goes on where it was when it is called again.
    pub fn scan(&mut self, bytes: u64) -> Result<bool> {
        let stop = self.pos.saturating_add(bytes);
        while !self.done && self.pos < stop {
            if self.pos + UNIT_HEAD + u64::from(UNIT_MIN) > self.size {
                self.done = true;
                break;
            }
            let (len, tag) = self.head_at(self.pos)?;
            let end = self.pos + UNIT_HEAD + u64::from(len);
            // After a damaged stretch every byte may start a unit: only a length and a tag that
            // look like one are worth a checksum.
            let plausible = len >= UNIT_MIN
                && end <= self.size
                && codec::known_tag(tag)
                && usize::try_from(len).is_ok_and(|n| n <= codec::MAX_PART)
                && (self.in_sync || len <= SALVAGE_UNIT_MAX);
            if plausible && self.take_unit(self.pos, len)? {
                self.pos = end;
                self.in_sync = true;
            } else {
                self.pos += 1;
                self.in_sync = false;
            }
        }
        Ok(self.done)
    }

    /// True when a run table was found: without one no record can be read.
    pub fn has_runs(&self) -> bool {
        self.runs.is_some()
    }

    /// Appends the records of the next readable block to `out`; false after the last. Call it
    /// once [`Self::scan`] has returned true. After an error the same block is read again.
    pub fn next_block(&mut self, out: &mut Vec<Rec>) -> Result<bool> {
        let Some(runs) = self.runs.take() else {
            return Ok(false);
        };
        let mut got = false;
        while let Some(&(off, len)) = self.blocks.get(self.next) {
            let from = out.len();
            match self.decode_block(off, len, &runs, out) {
                Ok(()) => {
                    self.next += 1;
                    self.records += (out.len() - from) as u64;
                    got = true;
                    break;
                }
                Err(e) if !e.is_corrupt() => {
                    out.truncate(from);
                    self.runs = Some(runs);
                    return Err(e);
                }
                Err(_) => {
                    self.next += 1;
                    out.truncate(from);
                    self.undecodable += 1;
                }
            }
        }
        self.runs = Some(runs);
        Ok(got)
    }

    fn decode_block(&mut self, off: u64, len: u32, runs: &[RunRef], out: &mut Vec<Rec>) -> Result<()> {
        let n = usize::try_from(len).or_else(|_| corrupt("unit length out of range"))?;
        Self::read_lossy(self.file.as_ref(), off + UNIT_HEAD, n, &mut self.raw)?;
        codec::unpack(&self.raw, &mut self.part)?;
        let mut r = Reader::new(&self.part);
        let Some(sect) = Sect::from_index(u64::from(r.u8()?)) else {
            return corrupt("block names no section");
        };
        let records = r.var()?;
        let _features = r.u8()?;
        let mut prev = Prev::default();
        for _ in 0..records {
            let rec = record::decode(&mut r, sect, &mut prev, runs)?;
            // A record in a block of another section than its own was not written by this code.
            if rec.sect() != sect {
                return corrupt("record in a block of another section");
            }
            out.push(rec);
        }
        if !r.is_empty() {
            return corrupt("block has bytes past its records");
        }
        Ok(())
    }

    /// Records read so far.
    pub fn records(&self) -> u64 {
        self.records
    }

    /// Blocks that passed their checksum and still did not decode.
    pub fn undecodable(&self) -> u64 {
        self.undecodable
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use picket_rules::{Kind, RuleType};

    use super::super::fs::{Fs, MemFs, Op};
    use super::super::record::tests::{cidr, name, run};
    use super::super::record::{Seen, feature};
    use super::*;

    pub(crate) fn mem() -> (FsRef, MemFs) {
        let m = MemFs::new();
        m.create_dir_all(Path::new("/d/staging")).unwrap();
        (Arc::new(m.clone()), m)
    }

    pub(crate) fn file_order(a: &Rec, b: &Rec) -> Ordering {
        a.sect().cmp(&b.sect()).then_with(|| a.cmp_order(b))
    }

    /// Writes `recs` (sorted here into file order) as a segment.
    pub(crate) fn write(fs: &FsRef, path: &str, mut recs: Vec<Rec>) -> SegMeta {
        recs.sort_by(file_order);
        let mut w = SegWriter::create(fs, Path::new(path), Path::new("/d/staging")).unwrap();
        for r in &recs {
            w.add(r).unwrap();
        }
        w.finish().unwrap()
    }

    /// #64: a parked cursor lets its decoded block go and reads it again when it moves:
    /// advancing mid-block or across a block's end, and seeking within reach (no index search),
    /// it yields what a cursor that never parked yields.
    #[test]
    fn a_parked_cursor_resumes_where_it_stood() {
        let (fs, _m) = mem();
        write(&fs, "/d/staging/park.seg", sample(3000));
        let seg = Segment::open(&fs, Path::new("/d/staging/park.seg"), None).unwrap();
        assert!(seg.index[Sect::Plain.index()].len() > 3, "several blocks");
        let mut all = Vec::new();
        let mut c = seg.cursor(Sect::Plain);
        while c.advance().unwrap() {
            all.push(c.rec().unwrap().clone());
        }

        // Parked after every record: the same records, in the same order.
        let mut got = Vec::new();
        let mut c = seg.cursor(Sect::Plain);
        while c.advance().unwrap() {
            got.push(c.rec().unwrap().clone());
            c.park();
            assert!(!c.holds_block());
        }
        assert_eq!(got, all);

        // A seek within reach of a parked cursor, and one it already stands past.
        let mut c = seg.cursor(Sect::Plain);
        c.seek(all[100].key.as_bytes()).unwrap();
        c.park();
        assert!(c.seek(all[103].key.as_bytes()).unwrap());
        assert_eq!(c.rec(), Some(&all[103]));
        c.park();
        assert!(c.seek_forward(all[50].key.as_bytes()).unwrap());
        assert!(!c.holds_block(), "a seek it stands past moves nothing");
        assert_eq!(c.rec(), Some(&all[103]));
        assert!(c.advance().unwrap());
        assert_eq!(c.rec(), Some(&all[104]));
        // And one far ahead: an index search, as for any cursor.
        c.park();
        assert!(c.seek(all[2500].key.as_bytes()).unwrap());
        assert_eq!(c.rec(), Some(&all[2500]));
    }

    fn sample(n: u64) -> Vec<Rec> {
        let mut recs = Vec::new();
        for i in 0..n {
            let mut r = name(
                10_000 + i * 3,
                &format!("host{i:05}.example{}.com", i % 7),
                4 + i % 3,
            );
            if i % 11 == 0 {
                r.removed = Some(run(9));
            }
            if i % 5 == 0 {
                r.seen = Seen::Every;
            }
            recs.push(r);
        }
        for i in 0..n / 20 {
            let mut allow = name(900_000 + i, &format!("ok{i}.example.org"), 5);
            allow.flags = 4;
            allow.raw = format!("@@||ok{i}.example.org^");
            allow.value_json = format!("{{\"pattern\":\"{}\"}}", allow.raw);
            recs.push(allow);
            recs.push(cidr(800_000 + i, &format!("10.{}.{}.0/24", i / 250, i % 250), 5));
            recs.push(Rec {
                rule_type: RuleType::Browser,
                kind: Kind::Cosmetic,
                key: format!("site{i}.example##.ad"),
                raw: format!("site{i}.example##.ad"),
                flags: 0,
                value_json: "{}".to_string(),
                ..name(700_000 + i, "x", 5)
            });
        }
        recs
    }

    fn read_everything(seg: &Arc<Segment>) -> Vec<Rec> {
        let mut got = Vec::new();
        for s in Sect::ALL {
            let mut c = seg.cursor(s);
            while c.advance().unwrap() {
                got.push(c.rec().unwrap().clone());
            }
        }
        got
    }

    #[test]
    fn a_segment_reads_back_every_record_in_order() {
        let (fs, m) = mem();
        let recs = sample(6000);
        let meta = write(&fs, "/d/staging/a.seg", recs.clone());
        assert_eq!(meta.records, recs.len() as u64);
        assert_eq!(
            meta.closed,
            recs.iter().filter(|r| r.removed.is_some()).count() as u64
        );
        assert_eq!(
            meta.bytes,
            m.read(Path::new("/d/staging/a.seg")).unwrap().len() as u64
        );
        assert_eq!(m.files().len(), 1, "temporary files are gone");

        let seg = Segment::open(&fs, Path::new("/d/staging/a.seg"), None).unwrap();
        assert_eq!(seg.meta(), &meta);
        seg.verify(&meta.blake3).unwrap();
        let mut want = recs.clone();
        want.sort_by(file_order);
        assert_eq!(read_everything(&seg), want);
        // Far fewer bytes than the text: names here are about 27 bytes a line.
        assert!(meta.bytes < recs.len() as u64 * 16, "{} bytes", meta.bytes);
    }

    #[test]
    fn lookups_by_id_key_and_address() {
        let (fs, _m) = mem();
        let recs = sample(6000);
        write(&fs, "/d/staging/a.seg", recs.clone());
        let seg = Segment::open(&fs, Path::new("/d/staging/a.seg"), None).unwrap();

        for r in recs.iter().step_by(97) {
            assert_eq!(seg.by_id(r.id).unwrap().as_ref(), Some(r));
        }
        assert_eq!(seg.by_id(10_001).unwrap(), None);
        assert_eq!(seg.by_id(5).unwrap(), None);
        assert_eq!(seg.by_id(u64::MAX).unwrap(), None);

        let mut ids: Vec<u64> = recs.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        let mut got = Vec::new();
        seg.ids_after(None, 2500, &mut got).unwrap();
        assert_eq!(got, ids[..2500]);
        let mut next = Vec::new();
        seg.ids_after(got.last().copied(), usize::MAX, &mut next).unwrap();
        assert_eq!(next, ids[2500..]);

        // A key seek lands on the first record at or after the key, forward or backward.
        let mut c = seg.cursor(Sect::Plain);
        let mut keys: Vec<&str> = recs
            .iter()
            .filter(|r| r.sect() == Sect::Plain)
            .map(|r| r.key.as_str())
            .collect();
        keys.sort_unstable();
        for probe in [keys[4000], keys[10], keys[10], keys[5999], keys[0]] {
            assert!(c.seek(probe.as_bytes()).unwrap());
            assert_eq!(c.rec().unwrap().key, probe);
        }
        assert!(c.seek(b"com.example0.host00000!").unwrap());
        assert!(c.rec().unwrap().key.as_str() > "com.example0.host00000!");
        assert!(!c.seek(b"zzz").unwrap());
        assert!(c.rec().is_none());

        // The filter holds the keys of the two keyed sections and the first addresses of the
        // address section; browser rules are not looked up by key.
        let f = seg.filter().unwrap().unwrap();
        for r in &recs {
            match r.sect() {
                Sect::Plain | Sect::Other => assert!(f.may_contain(filter::key_hash(r.key.as_bytes()))),
                Sect::Addr => assert!(f.may_contain(filter::key_hash(&r.addr.unwrap().0))),
                Sect::Browser => {}
            }
        }
        let browser_hits = recs
            .iter()
            .filter(|r| r.sect() == Sect::Browser && f.may_contain(filter::key_hash(r.key.as_bytes())))
            .count();
        assert!(browser_hits < 30, "{browser_hits} browser keys in the filter");
        assert!(seg.filter_loaded());
        seg.drop_filter();
        assert!(!seg.filter_loaded());

        let net = picket_rules::ip::IpRange::parse("10.0.7.0/24").unwrap();
        let mut a = seg.cursor(Sect::Addr);
        assert!(a.seek(&net.first_bytes()).unwrap());
        assert_eq!(a.rec().unwrap().key, "10.0.7.0/24");
    }

    #[test]
    fn an_empty_segment_is_a_valid_file() {
        let (fs, _m) = mem();
        let meta = write(&fs, "/d/staging/e.seg", Vec::new());
        assert_eq!((meta.records, meta.min_id, meta.max_id), (0, 0, 0));
        let seg = Segment::open(&fs, Path::new("/d/staging/e.seg"), None).unwrap();
        seg.verify(&meta.blake3).unwrap();
        for s in Sect::ALL {
            assert!(!seg.cursor(s).advance().unwrap());
        }
        assert_eq!(seg.by_id(1).unwrap(), None);
        assert!(!seg.filter().unwrap().unwrap().may_contain(1));
    }

    /// A segment opened while other jobs use the open ones: their last uses change during the
    /// sort that puts the least recently used first (#2303).
    #[test]
    fn segments_in_use_can_be_put_in_order() {
        let (fs, _m) = mem();
        let gate = Gate::new(1 << 20, 1000);
        let segs: Vec<Arc<Segment>> = (0..200u64)
            .map(|i| {
                let path = format!("/d/staging/{i}.seg");
                write(&fs, &path, vec![name(i + 1, "h.example", 4)]);
                Segment::open_with(&fs, Path::new(&path), None, Some(&gate)).unwrap()
            })
            .collect();
        std::thread::scope(|scope| {
            // Ends by itself, whatever becomes of the sorts.
            let user = scope.spawn(|| {
                for i in 0..3_000_000usize {
                    segs[i * 7919 % segs.len()].touch_used();
                }
            });
            while !user.is_finished() {
                let others = gate.others(&segs[0], |_| true);
                assert_eq!(others.len(), segs.len() - 1);
                assert!(others.is_sorted_by_key(|(used, _)| *used));
            }
        });
    }

    /// A block holding no record is damage: the writer never cuts one, and each would cost a
    /// block reference in memory for a few bytes of file.
    #[test]
    fn an_empty_block_is_damage() {
        let (fs, _m) = mem();
        let mut w = SegWriter::create(&fs, Path::new("/d/staging/e.seg"), Path::new("/d/staging")).unwrap();
        // Two records, so the two blocks pass the count check and the empty one is reached.
        w.add(&name(1, "a.example", 1)).unwrap();
        w.add(&name(2, "b.example", 1)).unwrap();
        w.cut().unwrap();
        let off = w.pos;
        let mut payload = vec![u8::try_from(w.sect.index()).unwrap()];
        put_var(&mut payload, 0);
        payload.push(0);
        let len = w.emit_unit(&payload).unwrap();
        let sect = w.sect.index();
        w.index[sect].push(BlockRef {
            off,
            len,
            records: 0,
            features: 0,
            first: Box::default(),
        });
        w.finish().unwrap();
        let err = Segment::open(&fs, Path::new("/d/staging/e.seg"), None).unwrap_err();
        assert!(err.is_corrupt(), "{err}");
        assert!(err.to_string().contains("empty block"), "{err}");
    }

    #[test]
    fn the_writer_refuses_records_out_of_order() {
        let (fs, m) = mem();
        let mut w = SegWriter::create(&fs, Path::new("/d/staging/o.seg"), Path::new("/d/staging")).unwrap();
        w.add(&name(2, "b.example", 1)).unwrap();
        assert!(w.add(&name(1, "a.example", 1)).is_err());
        assert!(w.add(&name(2, "b.example", 1)).is_err());
        w.add(&cidr(3, "10.0.0.0/8", 1)).unwrap();
        assert!(w.add(&name(4, "c.example", 1)).is_err(), "sections never go back");
        drop(w);
        assert!(m.files().is_empty(), "an unfinished segment leaves no file");
    }

    #[test]
    fn the_writer_refuses_an_address_on_a_browser_rule() {
        let (fs, _m) = mem();
        let mut w = SegWriter::create(&fs, Path::new("/d/staging/a.seg"), Path::new("/d/staging")).unwrap();
        let odd = Rec {
            rule_type: RuleType::Browser,
            kind: Kind::Cosmetic,
            ..cidr(1, "10.0.0.0/8", 1)
        };
        assert_eq!(odd.sect(), Sect::Browser);
        assert!(w.add(&odd).is_err(), "it would read back without its address");
        w.add(&cidr(1, "10.0.0.0/8", 1)).unwrap();
    }

    #[test]
    fn an_open_checks_the_file_against_its_row() {
        let (fs, m) = mem();
        let path = Path::new("/d/staging/a.seg");
        let meta = write(&fs, "/d/staging/a.seg", sample(300));
        let row = Expect {
            bytes: meta.bytes,
            records: meta.records,
            blake3: &meta.blake3,
        };
        Segment::open(&fs, path, Some(row)).unwrap();
        for wrong in [
            Expect {
                bytes: meta.bytes + 1,
                ..row
            },
            Expect {
                records: meta.records - 1,
                ..row
            },
            Expect {
                blake3: &[7; 32],
                ..row
            },
            Expect { blake3: &[], ..row },
        ] {
            let err = Segment::open(&fs, path, Some(wrong)).unwrap_err();
            assert!(err.is_corrupt(), "{err}");
        }
        // Another feed's segment under this name is a whole, valid file: only the row tells.
        let other = write(&fs, "/d/staging/b.seg", sample(280));
        m.overwrite(path, &m.read(Path::new("/d/staging/b.seg")).unwrap());
        assert!(Segment::open(&fs, path, Some(row)).unwrap_err().is_corrupt());
        let seg = Segment::open(&fs, path, None).unwrap();
        assert!(seg.verify(&meta.blake3).unwrap_err().is_corrupt());
        seg.verify(&other.blake3).unwrap();
    }

    #[test]
    fn another_format_version_is_unsupported_not_damage() {
        let (fs, m) = mem();
        let path = Path::new("/d/staging/a.seg");
        write(&fs, "/d/staging/a.seg", sample(50));
        let good = m.read(path).unwrap();

        // A footer that says format 2, correctly framed.
        let tail = good.len() - TRAILER;
        let footer_off =
            usize::try_from(u64::from_le_bytes(good[tail..tail + 8].try_into().unwrap())).unwrap();
        let mut bad = good.clone();
        assert_eq!((bad[footer_off], bad[footer_off + 1]), (0, 1), "stored, format 1");
        bad[footer_off + 1] = 2;
        let crc = codec::crc32(&bad[footer_off..tail - 4]);
        bad[tail - 4..tail].copy_from_slice(&crc.to_le_bytes());
        m.overwrite(path, &bad);
        let err = Segment::open(&fs, path, None).unwrap_err();
        assert!(matches!(err, StoreError::Unsupported(_)), "{err}");
        assert!(!err.is_corrupt());

        let mut bad = good.clone();
        bad[..8].copy_from_slice(b"PKSEG002");
        m.overwrite(path, &bad);
        let err = Segment::open(&fs, path, None).unwrap_err();
        assert!(matches!(err, StoreError::Unsupported(_)), "{err}");

        let mut bad = good;
        bad[..8].copy_from_slice(b"PKKV0001");
        m.overwrite(path, &bad);
        assert!(Segment::open(&fs, path, None).unwrap_err().is_corrupt());
    }

    #[test]
    fn a_cursor_for_a_feature_reads_only_the_blocks_that_have_it() {
        let (fs, m) = mem();
        let mut recs = Vec::new();
        for i in 0..3000u64 {
            let mut allow = name(1 + i, &format!("ok{i:04}.example.org"), 5);
            allow.flags = 4;
            allow.raw = format!("@@||ok{i:04}.example.org^");
            allow.value_json = format!("{{\"pattern\":\"{}\"}}", allow.raw);
            recs.push(allow);
            recs.push(cidr(10_000 + i, &format!("10.{}.{}.0/24", i / 250, i % 250), 5));
        }
        // The patterns sort after every name: they share the section's last blocks.
        for i in 0..40u64 {
            recs.push(Rec {
                kind: Kind::Pattern,
                key: format!("~ads{i:02}*.example."),
                raw: format!("~ads{i:02}*.example."),
                value_json: "{}".to_string(),
                ..name(20_000 + i, "x", 5)
            });
        }
        write(&fs, "/d/staging/a.seg", recs.clone());
        let seg = Segment::open(&fs, Path::new("/d/staging/a.seg"), None).unwrap();
        let walk = |sect: Sect, features: u8| {
            let mut c = seg.cursor_for(sect, features);
            let mut got = Vec::new();
            while c.advance().unwrap() {
                got.push(c.rec().unwrap().clone());
            }
            got
        };
        let others = recs.iter().filter(|r| r.sect() == Sect::Other).count();
        let patterns = walk(Sect::Other, feature::PATTERN);
        assert_eq!(
            patterns.iter().filter(|r| r.kind == Kind::Pattern).count(),
            40,
            "every record with the feature comes by"
        );
        assert!(patterns.len() < others / 2, "{} of {others} read", patterns.len());
        assert_eq!(walk(Sect::Other, feature::ALLOW | feature::PATTERN).len(), others);
        assert_eq!(walk(Sect::Other, 0).len(), others);

        // An address section without exceptions costs a scan for them no read at all.
        m.count_only(&[Op::Read]);
        let before = m.calls();
        let special = feature::ALLOW | feature::BADFILTER | feature::CONDITION | feature::ENTITY;
        assert!(walk(Sect::Addr, special).is_empty());
        assert_eq!(m.calls(), before);
        assert_eq!(walk(Sect::Addr, feature::IP).len(), 3000);
    }

    fn read_all(fs: &FsRef, path: &Path, want: &[u8]) -> Result<()> {
        let seg = Segment::open(fs, path, None)?;
        for s in Sect::ALL {
            let mut c = seg.cursor(s);
            while c.advance()? {}
        }
        seg.filter()?;
        let mut ids = Vec::new();
        seg.ids_after(None, usize::MAX, &mut ids)?;
        for id in ids.iter().step_by(37) {
            seg.by_id(*id)?;
        }
        seg.verify(want)
    }

    #[test]
    fn damage_anywhere_is_an_error_never_a_panic() {
        let (fs, m) = mem();
        let meta = write(&fs, "/d/staging/a.seg", sample(400));
        let path = Path::new("/d/staging/a.seg");
        let good = m.read(path).unwrap();
        read_all(&fs, path, &meta.blake3).unwrap();
        // A flipped bit anywhere fails some check (every byte is under a CRC or the hash), and a
        // file cut anywhere does not open.
        for i in (0..good.len()).step_by(7) {
            let mut bad = good.clone();
            bad[i] ^= 0x04;
            m.overwrite(path, &bad);
            assert!(
                read_all(&fs, path, &meta.blake3).is_err(),
                "flip at {i} of {}",
                good.len()
            );
        }
        for n in (0..good.len()).step_by(13) {
            m.overwrite(path, &good[..n]);
            assert!(read_all(&fs, path, &meta.blake3).is_err(), "cut at {n}");
        }
    }

    fn salvage(fs: &FsRef, path: &Path) -> (Vec<Rec>, bool) {
        let mut s = Salvage::open(fs, path).unwrap();
        // Small steps: the search resumes where it stopped.
        while !s.scan(1000).unwrap() {}
        let mut out = Vec::new();
        while s.next_block(&mut out).unwrap() {}
        assert_eq!(s.records(), out.len() as u64);
        assert_eq!(s.undecodable(), 0);
        out.sort_by(file_order);
        (out, s.has_runs())
    }

    #[test]
    fn a_salvage_reads_every_intact_block_without_the_indexes() {
        let (fs, m) = mem();
        let path = Path::new("/d/staging/a.seg");
        let mut want = sample(6000);
        write(&fs, "/d/staging/a.seg", want.clone());
        want.sort_by(file_order);
        let good = m.read(path).unwrap();
        let seg = Segment::open(&fs, path, None).unwrap();
        let l = seg.layout.clone();
        let at = |off: u64| usize::try_from(off).unwrap();
        assert_eq!(salvage(&fs, path), (want.clone(), true));

        // The magic, the id index, the filter, the block index, the footer and the trailer gone:
        // every record is still there. So it is with either run table gone as well, not with
        // both.
        let mut bad = good.clone();
        bad[at(l.ids_off)..at(l.runs2_off)].fill(0);
        let footer = at(l.runs2_off + UNIT_HEAD + l.runs2_len);
        bad[footer..].fill(0xEE);
        bad[..8].fill(0);
        m.overwrite(path, &bad);
        assert!(Segment::open(&fs, path, None).is_err());
        assert_eq!(salvage(&fs, path), (want.clone(), true));
        let mut first_gone = bad.clone();
        first_gone[at(l.runs_off) + 9] ^= 1;
        m.overwrite(path, &first_gone);
        assert_eq!(salvage(&fs, path), (want.clone(), true));
        let mut second_gone = bad.clone();
        second_gone[at(l.runs2_off) + 9] ^= 1;
        m.overwrite(path, &second_gone);
        assert_eq!(salvage(&fs, path), (want.clone(), true));
        first_gone[at(l.runs2_off) + 9] ^= 1;
        m.overwrite(path, &first_gone);
        assert_eq!(salvage(&fs, path), (Vec::new(), false));

        // A damaged block costs its own records, whether the damage is in its bytes or in its
        // length: the search finds the next block again.
        let blocks = &seg.index[Sect::Plain.index()];
        assert!(blocks.len() > 4);
        let victim = &blocks[2];
        let lost: Vec<Rec> = {
            let mut c = seg.cursor(Sect::Plain);
            let mut all = Vec::new();
            while c.advance().unwrap() {
                all.push(c.rec().unwrap().clone());
            }
            let skip: usize = blocks[..2].iter().map(|b| b.records as usize).sum();
            all[skip..skip + victim.records as usize].to_vec()
        };
        let rest: Vec<Rec> = want.iter().filter(|r| !lost.contains(r)).cloned().collect();
        assert_eq!(rest.len() + lost.len(), want.len());
        for hit in [at(victim.off) + 40, at(victim.off) + 1, at(victim.off) + 3] {
            let mut bad = good.clone();
            bad[hit] ^= 0x20;
            m.overwrite(path, &bad);
            let (got, runs) = salvage(&fs, path);
            assert!(runs);
            assert_eq!(got.len(), rest.len(), "damage at {hit}");
            assert_eq!(got, rest);
        }

        // Anything at all in place of the file is no records, not a failure.
        for junk in [
            Vec::new(),
            vec![0u8; 5],
            vec![0xFF; 70_000],
            good[..good.len() / 2].to_vec(),
        ] {
            m.overwrite(path, &junk);
            let (got, runs) = salvage(&fs, path);
            assert!(got.is_empty() && !runs);
        }
    }

    #[test]
    fn a_salvage_keeps_lost_bytes_apart_from_a_read_that_failed() {
        use super::super::fs::Fault;
        let (fs, m) = mem();
        let path = Path::new("/d/staging/a.seg");
        let mut want = sample(3000);
        write(&fs, "/d/staging/a.seg", want.clone());
        want.sort_by(file_order);
        m.count_only(&[Op::Read]);
        let reads = {
            let before = m.calls();
            assert_eq!(salvage(&fs, path).0, want);
            m.calls() - before
        };
        assert!(reads > 4, "{reads}");
        for n in 0..reads {
            // Bytes the device cannot read are damage: the salvage goes on with the rest.
            let mut s = Salvage::open(&fs, path).unwrap();
            m.fail_at(n, Fault::Device);
            while !s.scan(1000).unwrap() {}
            let mut got = Vec::new();
            while s.next_block(&mut got).unwrap() {}
            m.heal();
            assert!(got.len() <= want.len(), "read {n}");

            // A read that failed for another reason ends the step with its error, and the
            // salvage goes on from there: no record is taken for lost.
            let mut s = Salvage::open(&fs, path).unwrap();
            m.fail_at(n, Fault::Error);
            let mut failed = 0;
            loop {
                match s.scan(1000) {
                    Ok(true) => break,
                    Ok(false) => {}
                    Err(e) => {
                        assert!(!e.is_damage(), "{e}");
                        failed += 1;
                    }
                }
            }
            let mut got = Vec::new();
            loop {
                match s.next_block(&mut got) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        assert!(!e.is_damage(), "{e}");
                        failed += 1;
                    }
                }
            }
            m.heal();
            assert_eq!(failed, 1, "read {n}");
            got.sort_by(file_order);
            assert_eq!(got, want, "read {n}");
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .map(|b| u8::try_from(char::from(b).to_digit(16).unwrap()).unwrap())
            .collect();
        digits.chunks(2).map(|p| p[0] * 16 + p[1]).collect()
    }

    /// One record of every shape the format tells apart, as the golden file holds them.
    fn golden_records() -> Vec<Rec> {
        let mut closed = name(11, "ads.example.com", 3);
        closed.removed = Some(run(7));
        closed.seen = Seen::Run(run(6));
        closed.first_seen = Some(run(3).at - 86_400_000_000);
        let mut hosts = name(12, "tracker.example.net", 3);
        hosts.raw = "0.0.0.0 tracker.example.net".to_string();
        hosts.value_json = "{}".to_string();
        hosts.seen = Seen::Every;
        hosts.dropped = Some(run(7));
        let mut bare = name(13, "xn--bcher-kva.example", 4);
        bare.raw = "xn--bcher-kva.example".to_string();
        bare.value_json = "{}".to_string();
        bare.line_no = None;
        let mut spelled = name(14, "mixed.example", 4);
        spelled.raw = "||MIXED.example^".to_string();
        spelled.value_json = "{\"pattern\":\"||MIXED.example^\"}".to_string();
        let mut allow = name(15, "ok.example.org", 4);
        allow.flags = 4;
        allow.raw = "@@||ok.example.org^".to_string();
        allow.value_json = "{\"pattern\":\"@@||ok.example.org^\"}".to_string();
        let mut rewrite = name(16, "re.example.org", 4);
        rewrite.raw = "||re.example.org^$dnsrewrite=1.2.3.4".to_string();
        rewrite.value_json =
            "{\"pattern\":\"||re.example.org^$dnsrewrite=1.2.3.4\",\"dnsrewrite\":{\"a\":\"1.2.3.4\"}}"
                .to_string();
        let pattern = Rec {
            kind: Kind::Pattern,
            key: "ads*.example.".to_string(),
            raw: "||ads*.example.^".to_string(),
            value_json: "{\"pattern\":\"||ads*.example.^\"}".to_string(),
            ..name(17, "x", 4)
        };
        let mut literal = cidr(18, "192.0.2.7", 4);
        literal.kind = Kind::IpLiteral;
        literal.raw = "||192.0.2.7^".to_string();
        literal.value_json = "{\"pattern\":\"||192.0.2.7^\"}".to_string();
        let cosmetic = Rec {
            rule_type: RuleType::Browser,
            kind: Kind::Cosmetic,
            key: "example.com##.ad".to_string(),
            raw: "example.com##.ad".to_string(),
            flags: 0,
            value_json: "{}".to_string(),
            ..name(21, "x", 5)
        };
        vec![
            closed,
            hosts,
            bare,
            spelled,
            allow,
            rewrite,
            pattern,
            literal,
            cidr(19, "10.0.0.0/8", 4),
            cidr(20, "2001:db8::/32", 5),
            cosmetic,
        ]
    }

    /// A segment file as this format version writes it. A build that no longer reads these
    /// bytes to these records reads no existing store: that is a new format, which takes a new
    /// schema version (there are no migrations), never a change to this constant. What the file
    /// holds depends on `picket-rules` for the reversed spelling of a name in the templates, the
    /// section of a rule, and the address a key parses to.
    const GOLDEN: &str = "\
        504b5345473030317d0000000181013dcc310ac2301487f1ffcb53104cacd073a4a7d0c1c1dd4988e903a5a64a2c92a1 \
        43a1b7ea5d7a96766ae78fef874d87cc7f4221c985ef5b0a57fec07b8d9ca66918fbad2205b3c4f04a52820f1903c7b6 \
        bd5e6ee7d372ded5cea4dada877f4ab4d5df810d188a90d7d2ac7e139daf2482b58126a61969e866988800000001c401 \
        8d8bcd0a82501046a73bd1aa9f6b8f30b88a18e86725f40cbd8170c141a252192f14787d8cde37372aee5c7ee73b6781 \
        3fd8b8ac3eb07cddbb7a091b8cf608604398e0d4c0b6d47cd8e513963b8bb0326ba30268a32e8a43501915cdd3382b6a \
        958f3ebcdc4e7ce60b5fe1de50e5bc172d28a139051d69849434e4bab0ffdaf60ff8a855395f00000001603d8cbd0e40 \
        301845efd712d2b05089d113f4cfa03a19f43d443ca4d19b556370ef76927318df444a02c008618dfaae7da45e7294d4 \
        3c6015a85e5de64e2d3b753d07314cd4de59fa77a075c6d8709d3e043dbb48722872e005f93018f42200000000030100 \
        00106578616d706c652e636f6d23232e616488001516040005014568677231000000012f1360656690916aed4d606360 \
        675893717f0290c1c6c0719503c4606138b036ba0fc86065487134ea0732008a99fd64000b0000010001000100010101 \
        0101010102010201020103ae3a48c200000860006008000102400000010000810600010000400084042400c440004020 \
        0080000001000000020e4a0000400008800000440064834030022800000000003999f8e201543d8c310e802014436970 \
        d2183980936c0e9cc19b18a26c124958584818b900e785bf4087a669da8738a5edf9ad32415bf719a55f8f0c5e560ae7 \
        6871f34bb0a15a67721c60a22f882125bdb1ec0de681073431000000012f1360656690916aed4d606360675893717f02 \
        90c1c6c0719503c4606138b036ba0fc86065487134ea0732008a99fd6400010b0a01040303010b1505070889019502f8 \
        029e0331d303ef0345b404548805316cf6ba1cbd020000000000002600000046d7a14c4d04d562b51230ab3330cc7099 \
        b9f0ea5002b60e3bcabdcf6afe1da6c01eb4c4";

    #[test]
    fn the_golden_file_still_reads() {
        let (fs, _m) = mem();
        let mut want = golden_records();
        want.sort_by(file_order);
        let path = Path::new("/d/staging/golden.seg");
        let mut file = fs.create(path).unwrap();
        file.write_all(&unhex(GOLDEN)).unwrap();
        file.sync().unwrap();
        let seg = Segment::open(&fs, path, None).unwrap();
        let hash = seg.meta().blake3;
        seg.verify(&hash).unwrap();
        assert_eq!(read_everything(&seg), want);
        assert_eq!(
            seg.meta().by_sect,
            [4, 3, 3, 1],
            "plain names, other rules, address rules, browser rules"
        );
        for r in &want {
            assert_eq!(seg.by_id(r.id).unwrap().as_ref(), Some(r));
        }
        let f = seg.filter().unwrap().unwrap();
        assert!(f.may_contain(filter::key_hash(b"com.example.ads")));
        let ten = picket_rules::ip::IpRange::parse("10.0.0.0/8").unwrap();
        assert!(f.may_contain(filter::key_hash(&ten.first_bytes())));
        assert_eq!(salvage(&fs, path).0, want);
    }

    #[test]
    fn seg_writer_finish_unlinks_partial_file_on_sync_failure() {
        use super::super::fs::Fault;
        let (fs, m) = mem();
        let path = Path::new("/d/staging/fail-sync.seg");
        let mut w = SegWriter::create(&fs, path, Path::new("/d/staging")).unwrap();
        w.add(&name(1, "ads.example.com", 1)).unwrap();
        m.count_only(&[Op::Sync]);
        m.fail_at(0, Fault::Error);
        assert!(w.finish().is_err());
        assert!(
            m.read(path).is_none(),
            "sync failure must unlink partial segment file"
        );
        assert!(
            m.files().is_empty(),
            "no leftover staging files after failed finish: {:?}",
            m.files()
        );
    }

    #[test]
    fn block_cache_evicts_past_cap_across_disjoint_working_sets() {
        let (fs, m) = mem();
        // Write enough records to span at least 8 blocks.
        let recs: Vec<Rec> = (0..5500u64)
            .map(|i| name(i + 1, &format!("b{i:04}.working-set.example"), 4))
            .collect();
        write(&fs, "/d/staging/bc.seg", recs);
        // First open with a large cache to measure one block's cached size.
        let probe_gate = Gate::with_block_cache(16 << 20, 64, 16 << 20);
        let probe_seg =
            Segment::open_with(&fs, Path::new("/d/staging/bc.seg"), None, Some(&probe_gate)).unwrap();
        let nblocks = probe_seg.index[Sect::Plain.index()].len();
        assert!(nblocks >= 8, "expected >= 8 blocks, got {nblocks}");
        probe_seg.read_block(Sect::Plain, 0, true).unwrap();
        let one_block = probe_gate.block_cache_bytes();
        assert!(one_block > 0);

        // Cap holds ~3 blocks: strictly smaller than each half (nblocks / 2 >= 4) or 3-block sets.
        let cap = one_block * 3 + one_block / 2;
        let gate = Gate::with_block_cache(16 << 20, 64, cap);
        let seg = Segment::open_with(&fs, Path::new("/d/staging/bc.seg"), None, Some(&gate)).unwrap();

        m.count_only(&[Op::Read]);
        // Warm working set A: blocks 0, 1, 2 (fits inside cap).
        for b in 0..3 {
            seg.read_block(Sect::Plain, b, true).unwrap();
        }
        assert!(gate.block_cache_bytes() <= cap);
        let before_a_hit = m.calls();
        for b in 0..3 {
            seg.read_block(Sect::Plain, b, true).unwrap();
        }
        assert_eq!(m.calls() - before_a_hit, 0, "working set A should be cached");

        // Streaming cursor hits warm block 0 without inserting cold block 7 into BlockCache.
        let bytes_before_stream = gate.block_cache_bytes();
        let mut sc = seg.cursor_streaming(Sect::Plain, 0);
        assert!(sc.seek(b"example.working-set.b0000").unwrap());
        assert_eq!(m.calls() - before_a_hit, 0, "streaming cursor hits warm block");
        assert!(sc.seek(b"example.working-set.b5499").unwrap());
        assert_eq!(
            gate.block_cache_bytes(),
            bytes_before_stream,
            "streaming cursor miss must not insert into BlockCache"
        );

        // Switch to disjoint working set B: blocks 3, 4, 5 (must evict A via CLOCK hand sweep).
        for b in 3..6 {
            seg.read_block(Sect::Plain, b, true).unwrap();
            assert!(
                gate.block_cache_bytes() <= cap,
                "cache bytes {} exceeded cap {cap}",
                gate.block_cache_bytes()
            );
        }
        let before_b_hit = m.calls();
        for b in 3..6 {
            seg.read_block(Sect::Plain, b, true).unwrap();
        }
        assert_eq!(m.calls() - before_b_hit, 0, "working set B should stay hot");

        // Reading block 0 again must miss (it was evicted) and evict one of B without exceeding cap.
        let before_a_miss = m.calls();
        seg.read_block(Sect::Plain, 0, true).unwrap();
        assert!(
            m.calls() > before_a_miss,
            "evicted block 0 must be re-read from disk"
        );
        assert!(gate.block_cache_bytes() <= cap);
    }

    #[test]
    fn seek_cache_clock_eviction_second_chance_replacement_and_eof_release() {
        let (fs, _m) = mem();
        let mut segs = Vec::new();
        for s in 0..6u64 {
            let recs: Vec<Rec> = (0..1200u64)
                .map(|i| {
                    let pad = if i > 600 {
                        "-very-long-hostname-padding-for-larger-cursor"
                    } else {
                        ""
                    };
                    name(s * 10_000 + i + 1, &format!("s{s}k{i:04}{pad}.example"), 4)
                })
                .collect();
            let path = format!("/d/staging/sc{s}.seg");
            write(&fs, &path, recs);
            segs.push(Segment::open(&fs, Path::new(&path), None).unwrap());
        }

        // 1. Slot eviction + `from_cache` second-chance protection.
        let mut cache = SeekCache::with_limits(4, 32 << 20);
        for (i, seg) in segs.iter().take(4).enumerate() {
            let mut c = seg.cursor(Sect::Plain);
            let target = format!("example.s{i}k0010");
            assert!(c.seek(target.as_bytes()).unwrap());
            cache.save(c, target.as_bytes());
        }
        assert_eq!(cache.len(), 4);
        // Touch segs 0, 1, and 3 via seek -> save so `from_cache == true` sets `referenced = true`,
        // leaving ONLY seg 2 unreferenced.
        for i in [0usize, 1, 3] {
            let mut c = segs[i].cursor(Sect::Plain);
            let target = format!("example.s{i}k0020");
            cache.seek(&mut c, target.as_bytes()).unwrap();
            assert!(c.from_cache);
            cache.save(c, target.as_bytes());
        }

        // Insert seg 4: CLOCK must skip referenced segs (giving them a second chance) and evict
        // the sole unreferenced slot (seg 2).
        let mut c4 = segs[4].cursor(Sect::Plain);
        assert!(c4.seek(b"example.s4k0010").unwrap());
        cache.save(c4, b"example.s4k0010");
        assert_eq!(cache.len(), 4);

        for i in [0usize, 1, 3] {
            let mut chk = segs[i].cursor(Sect::Plain);
            let target = format!("example.s{i}k0030");
            cache.seek(&mut chk, target.as_bytes()).unwrap();
            assert!(chk.from_cache, "seg {i} must survive via CLOCK second chance");
            cache.save(chk, target.as_bytes());
        }
        let mut check2 = segs[2].cursor(Sect::Plain);
        cache.seek(&mut check2, b"example.s2k0030").unwrap();
        assert!(!check2.from_cache, "unreferenced seg 2 must be evicted first");

        // 2. Enlarged in-place replacement respects `max_bytes`.
        let mut c_small = segs[0].cursor(Sect::Plain);
        // Before seeking, cursor holds no block (small).
        let small_bytes = c_small.estimated_bytes();
        assert!(c_small.seek(b"example.s0k0010").unwrap());
        let big_bytes = c_small.estimated_bytes();
        assert!(big_bytes > small_bytes);

        let tight_cap = big_bytes + small_bytes + 64;
        let mut bcache = SeekCache::with_limits(8, tight_cap);
        bcache.save(segs[0].cursor(Sect::Plain), b"a");
        bcache.save(segs[1].cursor(Sect::Plain), b"a");
        let mut c_grow = segs[0].cursor(Sect::Plain);
        bcache.seek(&mut c_grow, b"example.s0k0900").unwrap();
        bcache.save(c_grow, b"example.s0k0900");
        assert!(
            bcache.bytes() <= tight_cap,
            "enlarged replacement bytes {} exceeded cap {tight_cap}",
            bcache.bytes()
        );

        // Room for the blocks of three cursors, and for the places of all.
        let room = big_bytes * 3;
        let mut pcache = SeekCache::with_limits(8, room);
        for pass in [10u64, 20, 30] {
            for (i, seg) in segs.iter().enumerate() {
                let mut c = seg.cursor(Sect::Plain);
                let target = format!("example.s{i}k{pass:04}");
                pcache.seek(&mut c, target.as_bytes()).unwrap();
                assert_eq!(c.from_cache, pass > 10, "seg {i} at {pass}");
                assert_eq!(c.rec().unwrap().key, target);
                pcache.save(c, target.as_bytes());
            }
            assert!(pcache.bytes() <= room);
        }
        assert!(pcache.slots.iter().any(|s| !s.cursor.holds_block()));

        // 3. EOF block release reduces `estimated_bytes()`.
        let mut ceof = segs[0].cursor(Sect::Plain);
        assert!(ceof.seek(b"example.s0k0010").unwrap());
        let loaded_bytes = ceof.estimated_bytes();
        assert!(!ceof.seek(b"zzzzzz.past.end").unwrap());
        let eof_bytes = ceof.estimated_bytes();
        assert!(
            eof_bytes < loaded_bytes,
            "EOF cursor should release block/prev ({eof_bytes} vs {loaded_bytes})"
        );
    }
}
