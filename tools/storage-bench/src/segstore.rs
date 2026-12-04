//! Sorted, immutable segment files of feed entries, and the pieces the file layouts build from
//! them: a block-structured writer, a reader that seeks and scans with `pread` (no mmap, no
//! `unsafe`), a newest-wins merge over a feed's segments, and a spill sorter for staged entries.
//!
//! **File layout** (every integer little-endian or LEB128):
//!
//! ```text
//! "PKSEG001"
//! names section:   blocks of records, kind = name, in identity order then id
//! special section: blocks of records of every other kind, same order
//! id index:        chunks of (id, section, block) sorted by id, delta-coded
//! ip index:        40-byte records (first[16], last[16], id) sorted, for IP rules
//! key filter:      64-byte Bloom blocks over the distinct stored keys (≈ 10 bits per key)
//! index block:     per section the blocks' first keys, offsets and lengths; the id chunks
//! footer:          JSON (counts, run ranges, offsets) + its length (u32) + BLAKE3 of all before
//! ```
//!
//! **Block** as stored: a codec tag (0 = plain, 1 = raw DEFLATE with the inflated length), the
//! bytes, and the CRC-32 of both, checked by every read. The BLAKE3 at the end covers the whole
//! file and is checked by the maintenance scrub.
//!
//! **Record** (keys front-coded against the previous record of the block):
//! `shared`, `suffix_len`, suffix, `type<<4|kind`, flags, a meta byte, `raw_tpl<<4|value_tpl`,
//! id, line, first run, then only what the meta byte announces: the closing run, a first-seen time
//! that differs from the first run's, the dropped time, an explicit last-seen run, and the
//! verbatim raw text or value where no template reproduces them (`model::raw_template`). A plain
//! `||name^` entry takes about 9 bytes plus its key suffix.
//!
//! Memory: a reader holds the block index (one first key per ≈ 8 KiB block) and one block per
//! cursor, and reads one 64-byte filter block per key it is asked for. A writer holds one block
//! per section, the special section up to [`SPILL_BYTES`] before it spills, the id index entries
//! and key hashes up to 8 MiB each before they go to run files, and at the end the filter itself
//! (10 bits per distinct key, at most 16 MiB).

use std::cmp::Ordering;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::model::{self, Staged, TPL_VERBATIM, run_time_us};

const MAGIC: &[u8; 8] = b"PKSEG001";
/// Target size of a data block before it is cut.
pub const BLOCK_BYTES: usize = 8 * 1024;
/// Special-section bytes a writer holds before spilling to a temporary file.
pub const SPILL_BYTES: usize = 8 * 1024 * 1024;
const ID_CHUNK: usize = 1024;
const IP_REC: usize = 40;

const M_REMOVED: u8 = 0x01;
const M_FIRST_SEEN: u8 = 0x02;
const M_DROPPED: u8 = 0x04;
const M_LAST_SEEN: u8 = 0x08;
const M_SOURCE_REF: u8 = 0x10;

// --- varints ---------------------------------------------------------------------------------

pub fn put_var(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub fn get_var(b: &[u8], pos: &mut usize) -> Result<u64> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *b.get(*pos).ok_or_else(|| anyhow!("truncated varint"))?;
        *pos += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(v);
        }
        shift += 7;
        if shift > 63 {
            bail!("varint too long");
        }
    }
}

fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

fn unzigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_var(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn get_bytes<'a>(b: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let n = get_var(b, pos)? as usize;
    let s = b.get(*pos..*pos + n).ok_or_else(|| anyhow!("truncated bytes"))?;
    *pos += n;
    Ok(s)
}

// --- block codec -----------------------------------------------------------------------------

static COMPRESS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Turns DEFLATE compression of the blocks written from now on on or off (the `segments-z`
/// layout). Reading needs no switch: every stored block starts with its codec tag.
pub fn set_block_compression(on: bool) {
    COMPRESS.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn block_compression() -> bool {
    COMPRESS.load(std::sync::atomic::Ordering::Relaxed)
}

fn crc32(b: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(b);
    c.sum()
}

/// A block as stored: tag 0 and the bytes, or tag 1, the length and the raw DEFLATE stream; then
/// the CRC-32 of all that, checked by every read.
pub fn pack_block(raw: &[u8], out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    if block_compression() {
        out.push(1);
        put_var(out, raw.len() as u64);
        let mut enc = flate2::write::DeflateEncoder::new(std::mem::take(out), flate2::Compression::new(3));
        enc.write_all(raw)?;
        *out = enc.finish()?;
    } else {
        out.push(0);
        out.extend_from_slice(raw);
    }
    let crc = crc32(out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(())
}

/// Turns a stored block into its bytes, in place, after checking its CRC.
pub fn unpack_block(buf: &mut Vec<u8>) -> Result<()> {
    if buf.len() < 5 {
        bail!("block too short");
    }
    let body = buf.len() - 4;
    let want = u32::from_le_bytes([buf[body], buf[body + 1], buf[body + 2], buf[body + 3]]);
    if crc32(&buf[..body]) != want {
        bail!("block checksum mismatch");
    }
    buf.truncate(body);
    match buf.first().copied() {
        Some(0) => {
            buf.drain(..1);
            Ok(())
        }
        Some(1) => {
            let mut pos = 1usize;
            let n = get_var(buf, &mut pos)? as usize;
            let mut raw = Vec::with_capacity(n);
            flate2::read::DeflateDecoder::new(&buf[pos..]).read_to_end(&mut raw)?;
            if raw.len() != n {
                bail!("block inflates to {} bytes, not {n}", raw.len());
            }
            *buf = raw;
            Ok(())
        }
        _ => bail!("unknown block codec"),
    }
}

// --- records ---------------------------------------------------------------------------------

/// The line as written: a template number, the text itself, or its place in the run's source
/// file (the snapshot layout, which keeps each run's source).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Raw {
    #[default]
    None,
    Template(u8),
    Text(String),
    Source {
        off: u64,
        len: u32,
    },
}

/// One stored entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rec {
    pub key: String,
    pub rule_type: u8,
    pub kind: u8,
    pub flags: u16,
    /// Value template (1 `{}`, 2 pattern = raw) or [`TPL_VERBATIM`] with `value` holding it.
    pub value_tpl: u8,
    pub value: String,
    pub id: u64,
    pub line_no: u32,
    pub first_run: u32,
    /// 0 while open.
    pub removed_run: u32,
    pub first_seen: i64,
    /// 0 when not dropped (`aggregate` mode).
    pub dropped_at: i64,
    /// 0: the entry was in every applied run up to the feed's head (the sparse form of
    /// `last_seen_run`); else the last run that listed it.
    pub last_seen_run: u32,
    pub raw: Raw,
}

impl Rec {
    /// A new open entry from a staged rule (raw and value as templates where exact).
    pub fn from_staged(s: &Staged, id: u64, run: u32, source: Option<(u64, u32)>) -> Rec {
        let mut value_tpl = model::value_template(&s.raw, &s.value_json);
        let raw = match (model::raw_template(s.kind, &s.key, &s.raw), source) {
            (TPL_VERBATIM, Some((off, len))) => {
                // The value must render without the source file (identity comparisons).
                if value_tpl == 2 {
                    value_tpl = TPL_VERBATIM;
                }
                Raw::Source { off, len }
            }
            (TPL_VERBATIM, None) => Raw::Text(s.raw.clone()),
            (t, _) => Raw::Template(t),
        };
        Rec {
            key: s.key.clone(),
            rule_type: s.rule_type,
            kind: s.kind,
            flags: s.flags,
            value_tpl,
            value: if value_tpl == TPL_VERBATIM {
                s.value_json.clone()
            } else {
                String::new()
            },
            id,
            line_no: s.line_no,
            first_run: run,
            removed_run: 0,
            first_seen: s.first_seen,
            dropped_at: 0,
            last_seen_run: 0,
            raw,
        }
    }

    /// The line as written; `source` reads a source reference.
    pub fn raw_text(&self, source: Option<&File>) -> Result<String> {
        match &self.raw {
            Raw::Template(t) => model::render_template(*t, self.kind, &self.key)
                .ok_or_else(|| anyhow!("bad raw template {t}")),
            Raw::Text(s) => Ok(s.clone()),
            Raw::Source { off, len } => {
                let f = source.ok_or_else(|| anyhow!("a source reference without its source file"))?;
                let mut buf = vec![0u8; *len as usize];
                f.read_exact_at(&mut buf, *off)?;
                Ok(String::from_utf8_lossy(&buf).into_owned())
            }
            Raw::None => Ok(String::new()),
        }
    }

    /// The identity's `value_json` (`{}` for the empty spec). A pattern value is rendered from
    /// the raw text, which a template or the stored text gives without the source file.
    pub fn value_json(&self) -> Result<String> {
        match self.value_tpl {
            TPL_VERBATIM => Ok(self.value.clone()),
            1 => Ok("{}".to_string()),
            t => {
                let raw = self.raw_text(None)?;
                model::render_value(t, &raw).ok_or_else(|| anyhow!("bad value template {t}"))
            }
        }
    }

    pub fn is_open(&self) -> bool {
        self.removed_run == 0
    }

    /// Live at run `r`: `first_run ≤ r < removed_run` (storage.md §3 replay).
    pub fn live_at(&self, r: u32) -> bool {
        self.first_run <= r && (self.removed_run == 0 || self.removed_run > r)
    }

    /// Identity order, then id. Values compare as their JSON text; equal templates over the same
    /// key, kind and flags can only differ through their raw text, so they are rendered.
    pub fn cmp_ident(&self, o: &Rec) -> Ordering {
        self.key
            .as_bytes()
            .cmp(o.key.as_bytes())
            .then(self.rule_type.cmp(&o.rule_type))
            .then(self.kind.cmp(&o.kind))
            .then(self.flags.cmp(&o.flags))
            .then_with(|| {
                if self.value_tpl == 1 && o.value_tpl == 1 {
                    return Ordering::Equal;
                }
                let a = self.value_json().unwrap_or_default();
                let b = o.value_json().unwrap_or_default();
                a.as_bytes().cmp(b.as_bytes())
            })
    }

    pub fn cmp_full(&self, o: &Rec) -> Ordering {
        self.cmp_ident(o).then(self.id.cmp(&o.id))
    }

    /// Identity order against a staged rule.
    pub fn cmp_staged(&self, s: &Staged) -> Ordering {
        self.key
            .as_bytes()
            .cmp(s.key.as_bytes())
            .then(self.rule_type.cmp(&s.rule_type))
            .then(self.kind.cmp(&s.kind))
            .then(self.flags.cmp(&s.flags))
            .then_with(|| {
                if self.value_tpl == 1 && s.value_json == "{}" {
                    return Ordering::Equal;
                }
                let a = self.value_json().unwrap_or_default();
                a.as_bytes().cmp(s.value_json.as_bytes())
            })
    }

    fn encode(&self, prev_key: &[u8], out: &mut Vec<u8>) {
        let key = self.key.as_bytes();
        let shared = key.iter().zip(prev_key).take_while(|(a, b)| a == b).count();
        put_var(out, shared as u64);
        put_bytes(out, &key[shared..]);
        out.push((self.rule_type << 4) | self.kind);
        put_var(out, u64::from(self.flags));
        let base = run_time_us(i64::from(self.first_run));
        let mut meta = 0u8;
        if self.removed_run != 0 {
            meta |= M_REMOVED;
        }
        if self.first_seen != base {
            meta |= M_FIRST_SEEN;
        }
        if self.dropped_at != 0 {
            meta |= M_DROPPED;
        }
        if self.last_seen_run != 0 {
            meta |= M_LAST_SEEN;
        }
        let raw_tpl = match &self.raw {
            Raw::Template(t) => *t,
            Raw::Source { .. } => {
                meta |= M_SOURCE_REF;
                0
            }
            _ => 0,
        };
        out.push(meta);
        out.push((raw_tpl << 4) | self.value_tpl);
        put_var(out, self.id);
        put_var(out, u64::from(self.line_no));
        put_var(out, u64::from(self.first_run));
        if meta & M_REMOVED != 0 {
            put_var(out, u64::from(self.removed_run));
        }
        if meta & M_FIRST_SEEN != 0 {
            put_var(out, zigzag(self.first_seen - base));
        }
        if meta & M_DROPPED != 0 {
            put_var(out, zigzag(self.dropped_at - base));
        }
        if meta & M_LAST_SEEN != 0 {
            put_var(out, u64::from(self.last_seen_run));
        }
        match &self.raw {
            Raw::Source { off, len } => {
                put_var(out, *off);
                put_var(out, u64::from(*len));
            }
            Raw::Text(s) => put_bytes(out, s.as_bytes()),
            Raw::Template(_) => {}
            Raw::None => put_bytes(out, b""),
        }
        if self.value_tpl == TPL_VERBATIM {
            put_bytes(out, self.value.as_bytes());
        }
    }

    /// Decodes the record at `pos` into `self` (whose key is the previous record's).
    fn decode(&mut self, b: &[u8], pos: &mut usize) -> Result<()> {
        let shared = get_var(b, pos)? as usize;
        let suffix = get_bytes(b, pos)?;
        if shared > self.key.len() {
            bail!("front coding past the previous key");
        }
        self.key.truncate(shared);
        self.key
            .push_str(std::str::from_utf8(suffix).map_err(|_| anyhow!("key not UTF-8"))?);
        let tk = *b.get(*pos).ok_or_else(|| anyhow!("truncated record"))?;
        *pos += 1;
        self.rule_type = tk >> 4;
        self.kind = tk & 0x0f;
        self.flags = get_var(b, pos)? as u16;
        let meta = *b.get(*pos).ok_or_else(|| anyhow!("truncated record"))?;
        let tpl = *b.get(*pos + 1).ok_or_else(|| anyhow!("truncated record"))?;
        *pos += 2;
        self.value_tpl = tpl & 0x0f;
        let raw_tpl = tpl >> 4;
        self.id = get_var(b, pos)?;
        self.line_no = get_var(b, pos)? as u32;
        self.first_run = get_var(b, pos)? as u32;
        let base = run_time_us(i64::from(self.first_run));
        self.removed_run = if meta & M_REMOVED != 0 {
            get_var(b, pos)? as u32
        } else {
            0
        };
        self.first_seen = if meta & M_FIRST_SEEN != 0 {
            base + unzigzag(get_var(b, pos)?)
        } else {
            base
        };
        self.dropped_at = if meta & M_DROPPED != 0 {
            base + unzigzag(get_var(b, pos)?)
        } else {
            0
        };
        self.last_seen_run = if meta & M_LAST_SEEN != 0 {
            get_var(b, pos)? as u32
        } else {
            0
        };
        self.raw = if meta & M_SOURCE_REF != 0 {
            let off = get_var(b, pos)?;
            let len = get_var(b, pos)? as u32;
            Raw::Source { off, len }
        } else if raw_tpl != 0 {
            Raw::Template(raw_tpl)
        } else {
            Raw::Text(String::from_utf8_lossy(get_bytes(b, pos)?).into_owned())
        };
        self.value.clear();
        if self.value_tpl == TPL_VERBATIM {
            self.value
                .push_str(std::str::from_utf8(get_bytes(b, pos)?).map_err(|_| anyhow!("value not UTF-8"))?);
        }
        Ok(())
    }
}

// --- key filter ------------------------------------------------------------------------------

/// The filter is a blocked Bloom filter: 64-byte blocks, about ten bits per distinct stored key,
/// six bits set per key inside one block. A reader answers "is this key possibly in the segment"
/// with one 64-byte read and holds none of it in memory.
const FILTER_BLOCK: usize = 64;
const FILTER_PROBES: usize = 6;
const FILTER_BITS_PER_KEY: u64 = 10;
/// The largest filter (the writer holds it in memory while it finishes the file): past
/// 13 million distinct keys a segment's filter gets fewer bits per key rather than more memory.
const FILTER_MAX_BYTES: u64 = 16 << 20;

/// The filter hash of a stored key.
pub fn key_hash(key: &str) -> u64 {
    let h = blake3::hash(key.as_bytes());
    let b = h.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// The block of a hash among `blocks`, and its bit positions inside the block.
fn filter_slots(h: u64, blocks: u64) -> (u64, [usize; FILTER_PROBES]) {
    let block = ((h >> 32) * blocks) >> 32;
    let g = h.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut bits = [0usize; FILTER_PROBES];
    for (i, b) in bits.iter_mut().enumerate() {
        *b = ((g >> (9 * i)) & 511) as usize;
    }
    (block, bits)
}

/// u64 values held within a fixed buffer: past it they go to run files next to the file being
/// written (sorted runs, merged on the way out, when `sort`).
struct U64Runs {
    prefix: PathBuf,
    sort: bool,
    buf: Vec<u64>,
    runs: Vec<PathBuf>,
    count: u64,
}

const U64_BUF: usize = 1 << 20;

impl U64Runs {
    fn new(prefix: PathBuf, sort: bool) -> U64Runs {
        U64Runs {
            prefix,
            sort,
            buf: Vec::new(),
            runs: Vec::new(),
            count: 0,
        }
    }

    fn push(&mut self, v: u64) -> Result<()> {
        if self.buf.len() >= U64_BUF {
            if self.sort {
                self.buf.sort_unstable();
            }
            let mut name = self.prefix.as_os_str().to_owned();
            name.push(format!("-{}.run", self.runs.len()));
            let p = PathBuf::from(name);
            let mut w = BufWriter::with_capacity(256 * 1024, File::create(&p)?);
            for v in &self.buf {
                w.write_all(&v.to_le_bytes())?;
            }
            w.flush()?;
            self.runs.push(p);
            self.buf.clear();
        }
        self.buf.push(v);
        self.count += 1;
        Ok(())
    }

    /// Hands every value to `f` (ascending when sorted) and removes the run files.
    fn drain(mut self, mut f: impl FnMut(u64) -> Result<()>) -> Result<()> {
        fn read(r: &mut BufReader<File>) -> Result<Option<u64>> {
            let mut b = [0u8; 8];
            match r.read_exact(&mut b) {
                Ok(()) => Ok(Some(u64::from_le_bytes(b))),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
                Err(e) => Err(e.into()),
            }
        }
        if self.sort {
            self.buf.sort_unstable();
        }
        let mut readers = Vec::new();
        for p in &self.runs {
            readers.push(BufReader::with_capacity(256 * 1024, File::open(p)?));
        }
        if !self.sort || readers.is_empty() {
            for r in &mut readers {
                while let Some(v) = read(r)? {
                    f(v)?;
                }
            }
            for v in &self.buf {
                f(*v)?;
            }
            return Ok(());
        }
        // Source `readers.len()` is the buffer.
        let mut heap = std::collections::BinaryHeap::new();
        for (i, r) in readers.iter_mut().enumerate() {
            if let Some(v) = read(r)? {
                heap.push(std::cmp::Reverse((v, i)));
            }
        }
        let mem = readers.len();
        let mut pos = 0usize;
        if let Some(v) = self.buf.first() {
            heap.push(std::cmp::Reverse((*v, mem)));
        }
        while let Some(std::cmp::Reverse((v, i))) = heap.pop() {
            f(v)?;
            if i == mem {
                pos += 1;
                if let Some(n) = self.buf.get(pos) {
                    heap.push(std::cmp::Reverse((*n, mem)));
                }
            } else if let Some(n) = read(&mut readers[i])? {
                heap.push(std::cmp::Reverse((n, i)));
            }
        }
        Ok(())
    }
}

impl Drop for U64Runs {
    fn drop(&mut self) {
        for p in &self.runs {
            let _ = std::fs::remove_file(p);
        }
    }
}

// --- writer ----------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct BlockRef {
    first_key: String,
    off: u64,
    len: u32,
    recs: u32,
}

/// What a segment holds, kept in its footer and in the control store's manifest.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SegMeta {
    pub records: u64,
    pub open: u64,
    pub closed: u64,
    pub special: u64,
    pub ip_rules: u64,
    pub min_id: u64,
    pub max_id: u64,
    /// The newest run that added a record, and the newest that closed one: a reader looking for
    /// the changes of runs after `r` skips a segment whose both are ≤ `r`.
    pub max_first_run: u32,
    pub max_removed_run: u32,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Footer {
    meta: SegMeta,
    names_end: u64,
    special_off: u64,
    special_end: u64,
    id_off: u64,
    id_end: u64,
    ip_off: u64,
    ip_end: u64,
    index_off: u64,
    index_end: u64,
    #[serde(default)]
    filter_off: u64,
    #[serde(default)]
    filter_end: u64,
}

struct Section {
    block: Vec<u8>,
    recs: u32,
    first_key: String,
    prev_key: Vec<u8>,
    index: Vec<BlockRef>,
    /// Bytes of this section written so far (the next block's offset within the section).
    written: u64,
}

impl Section {
    fn new() -> Section {
        Section {
            block: Vec::with_capacity(BLOCK_BYTES + 512),
            recs: 0,
            first_key: String::new(),
            prev_key: Vec::new(),
            index: Vec::new(),
            written: 0,
        }
    }

    /// Adds a record; returns the block number it went to and whether the block is now full.
    fn add(&mut self, r: &Rec) -> (u32, bool) {
        if self.recs == 0 {
            self.first_key = r.key.clone();
            self.prev_key.clear();
        }
        r.encode(&self.prev_key, &mut self.block);
        self.prev_key.clear();
        self.prev_key.extend_from_slice(r.key.as_bytes());
        self.recs += 1;
        (self.index.len() as u32, self.block.len() >= BLOCK_BYTES)
    }

    /// Cuts the current block into `out`.
    fn cut(&mut self, out: &mut dyn Write) -> Result<()> {
        if self.recs == 0 {
            return Ok(());
        }
        let mut packed = Vec::new();
        pack_block(&self.block, &mut packed)?;
        out.write_all(&packed)?;
        self.index.push(BlockRef {
            first_key: std::mem::take(&mut self.first_key),
            off: self.written,
            len: packed.len() as u32,
            recs: self.recs,
        });
        self.written += packed.len() as u64;
        self.block.clear();
        self.recs = 0;
        Ok(())
    }
}

/// Writes a segment from records in (identity, id) order.
pub struct SegWriter {
    path: PathBuf,
    tmp: PathBuf,
    out: BufWriter<File>,
    names: Section,
    special: Section,
    /// The special section's finished blocks until the names section ends.
    special_buf: Vec<u8>,
    special_spill: Option<(PathBuf, BufWriter<File>)>,
    /// `id << 24 | block << 1 | section` per record, sorted for the id index at the end.
    ids: U64Runs,
    ips: ByteSorter,
    /// The filter hash of every distinct key.
    hashes: U64Runs,
    meta: SegMeta,
    last: Option<Rec>,
    hasher: blake3::Hasher,
    pos: u64,
}

impl SegWriter {
    /// Creates `path` (written as `path.tmp` and renamed by [`SegWriter::finish`]).
    pub fn create(path: &Path) -> Result<SegWriter> {
        let tmp = path.with_extension("tmp");
        let f = File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        let dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        let stem = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut w = SegWriter {
            path: path.to_path_buf(),
            tmp,
            out: BufWriter::with_capacity(256 * 1024, f),
            names: Section::new(),
            special: Section::new(),
            special_buf: Vec::new(),
            special_spill: None,
            ids: U64Runs::new(dir.join(format!("{stem}.ids")), true),
            ips: ByteSorter::new(&dir, &format!("{stem}.ips"), 4 << 20)?,
            hashes: U64Runs::new(dir.join(format!("{stem}.keys")), false),
            meta: SegMeta {
                min_id: u64::MAX,
                ..SegMeta::default()
            },
            last: None,
            hasher: blake3::Hasher::new(),
            pos: 0,
        };
        w.emit(MAGIC)?;
        Ok(w)
    }

    fn emit(&mut self, b: &[u8]) -> Result<()> {
        self.out.write_all(b)?;
        self.hasher.update(b);
        self.pos += b.len() as u64;
        Ok(())
    }

    pub fn add(&mut self, r: &Rec) -> Result<()> {
        if let Some(l) = &self.last
            && l.cmp_full(r) != Ordering::Less
        {
            bail!("segment records out of order at {:?} (id {})", r.key, r.id);
        }
        if r.id >= 1 << 40 {
            bail!("entry id {} past the id index's 40 bits", r.id);
        }
        let special = r.kind != model::KIND_NAME;
        let (block, full) = if special {
            self.special.add(r)
        } else {
            self.names.add(r)
        };
        self.ids
            .push((r.id << 24) | (u64::from(block) << 1) | u64::from(special))?;
        if self.last.as_ref().is_none_or(|l| l.key != r.key) {
            self.hashes.push(key_hash(&r.key))?;
        }
        if r.rule_type == 1
            && let Some((first, last)) =
                model::ip_bounds(r.rule_type, r.kind, &r.key, r.flags, &r.value_json()?)
        {
            let mut rec = [0u8; IP_REC];
            rec[..16].copy_from_slice(&first);
            rec[16..32].copy_from_slice(&last);
            rec[32..].copy_from_slice(&r.id.to_be_bytes());
            self.ips.push(&rec)?;
            self.meta.ip_rules += 1;
        }
        self.meta.records += 1;
        if r.is_open() {
            self.meta.open += 1;
        } else {
            self.meta.closed += 1;
            self.meta.max_removed_run = self.meta.max_removed_run.max(r.removed_run);
        }
        if special {
            self.meta.special += 1;
        }
        self.meta.min_id = self.meta.min_id.min(r.id);
        self.meta.max_id = self.meta.max_id.max(r.id);
        self.meta.max_first_run = self.meta.max_first_run.max(r.first_run);
        if full {
            if special {
                self.cut_special()?;
            } else {
                let mut block = Vec::new();
                self.names.cut(&mut block)?;
                self.emit(&block)?;
            }
        }
        match &mut self.last {
            Some(l) => l.clone_from(r),
            None => self.last = Some(r.clone()),
        }
        Ok(())
    }

    fn cut_special(&mut self) -> Result<()> {
        match &mut self.special_spill {
            Some((_, f)) => self.special.cut(f)?,
            None => {
                self.special.cut(&mut self.special_buf)?;
                if self.special_buf.len() >= SPILL_BYTES {
                    let p = self.path.with_extension("spill");
                    let mut f = BufWriter::new(File::create(&p)?);
                    f.write_all(&self.special_buf)?;
                    self.special_buf = Vec::new();
                    self.special_spill = Some((p, f));
                }
            }
        }
        Ok(())
    }

    /// Finishes the file, syncs it and renames it into place.
    pub fn finish(mut self) -> Result<SegMeta> {
        let mut block = Vec::new();
        self.names.cut(&mut block)?;
        self.emit(&block)?;
        let names_end = self.pos;
        // The special section follows the names.
        self.cut_special()?;
        let special_off = self.pos;
        if let Some((p, f)) = self.special_spill.take() {
            f.into_inner().map_err(|e| anyhow!("spill: {e}"))?.sync_data()?;
            let mut r = BufReader::new(File::open(&p)?);
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = r.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                self.emit(&buf[..n])?;
            }
            std::fs::remove_file(&p)?;
        } else {
            let buf = std::mem::take(&mut self.special_buf);
            self.emit(&buf)?;
        }
        let special_end = self.pos;
        // The id index: chunks sorted by id.
        let id_off = self.pos;
        let mut id_chunks: Vec<(u64, u64, u32)> = Vec::new();
        let ids = std::mem::replace(&mut self.ids, U64Runs::new(PathBuf::new(), true));
        let mut chunk: Vec<u64> = Vec::with_capacity(ID_CHUNK);
        let mut emit_chunk = |w: &mut SegWriter, chunk: &mut Vec<u64>| -> Result<()> {
            if chunk.is_empty() {
                return Ok(());
            }
            let mut b = Vec::with_capacity(chunk.len() * 4);
            put_var(&mut b, chunk.len() as u64);
            let mut prev = 0u64;
            for v in chunk.iter() {
                let id = v >> 24;
                put_var(&mut b, id - prev);
                put_var(&mut b, v & 0xff_ffff);
                prev = id;
            }
            id_chunks.push((chunk[0] >> 24, w.pos - id_off, b.len() as u32));
            chunk.clear();
            w.emit(&b)
        };
        ids.drain(|v| {
            chunk.push(v);
            if chunk.len() == ID_CHUNK {
                emit_chunk(&mut self, &mut chunk)?;
            }
            Ok(())
        })?;
        emit_chunk(&mut self, &mut chunk)?;
        let id_end = self.pos;
        // The IP index.
        let ip_off = self.pos;
        let dir = self.path.parent().unwrap_or(Path::new(".")).to_path_buf();
        let ips = std::mem::replace(&mut self.ips, ByteSorter::new(&dir, "none", 0)?);
        let mut sorted = ips.finish(false)?;
        while let Some(r) = sorted.next()? {
            self.emit(r)?;
        }
        drop(sorted);
        let ip_end = self.pos;
        // The key filter.
        let filter_off = self.pos;
        let hashes = std::mem::replace(&mut self.hashes, U64Runs::new(PathBuf::new(), false));
        if hashes.count > 0 {
            let want = (hashes.count * FILTER_BITS_PER_KEY)
                .div_ceil(8 * FILTER_BLOCK as u64)
                .max(1);
            let blocks = want.min(FILTER_MAX_BYTES / FILTER_BLOCK as u64);
            let mut bits = vec![0u8; blocks as usize * FILTER_BLOCK];
            hashes.drain(|h| {
                let (block, slots) = filter_slots(h, blocks);
                let base = block as usize * FILTER_BLOCK;
                for s in slots {
                    bits[base + s / 8] |= 1 << (s % 8);
                }
                Ok(())
            })?;
            self.emit(&bits)?;
        }
        let filter_end = self.pos;
        // The index block.
        let index_off = self.pos;
        let mut ib = Vec::new();
        for sect in [&self.names, &self.special] {
            put_var(&mut ib, sect.index.len() as u64);
            for b in &sect.index {
                put_bytes(&mut ib, b.first_key.as_bytes());
                put_var(&mut ib, b.off);
                put_var(&mut ib, u64::from(b.len));
                put_var(&mut ib, u64::from(b.recs));
            }
        }
        put_var(&mut ib, id_chunks.len() as u64);
        for (first, off, len) in &id_chunks {
            put_var(&mut ib, *first);
            put_var(&mut ib, *off);
            put_var(&mut ib, u64::from(*len));
        }
        self.emit(&ib)?;
        let index_end = self.pos;
        if self.meta.records == 0 {
            self.meta.min_id = 0;
        }
        let mut footer = Footer {
            meta: self.meta.clone(),
            names_end,
            special_off,
            special_end,
            id_off,
            id_end,
            ip_off,
            ip_end,
            index_off,
            index_end,
            filter_off,
            filter_end,
        };
        // The footer's own size is fixed-width padded so `bytes` can be final.
        let draft = serde_json::to_vec(&footer)?;
        footer.meta.bytes = self.pos + draft.len() as u64 + 24 + 4 + 32;
        let mut fb = serde_json::to_vec(&footer)?;
        fb.resize(draft.len() + 24, b' ');
        let len = fb.len() as u32;
        self.emit(&fb)?;
        self.emit(&len.to_le_bytes())?;
        let hash = *self.hasher.finalize().as_bytes();
        self.out.write_all(&hash)?;
        let f = self.out.into_inner().map_err(|e| anyhow!("flush: {e}"))?;
        f.sync_data()?;
        drop(f);
        std::fs::rename(&self.tmp, &self.path)?;
        Ok(footer.meta)
    }
}

// --- reader ----------------------------------------------------------------------------------

/// Which section a cursor reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sect {
    Names,
    Special,
}

/// Whether the file layouts read the way core's registry of open segments will
/// (`BENCH_REGISTRY=1`): every open segment holds its key filter in memory, and a feed's opened
/// segment list and a bundle version's record are looked up in memory, not in the control store,
/// once per explanation. Off by default so the matrix's results all come from the same code
/// path; the `registry` results measure it.
pub fn registry_modelled() -> bool {
    std::env::var("BENCH_REGISTRY").is_ok_and(|v| v == "1")
}

/// An open segment: its file, block index and id chunk index.
pub struct Segment {
    pub path: PathBuf,
    file: File,
    footer: Footer,
    names: Vec<BlockRef>,
    special: Vec<BlockRef>,
    id_chunks: Vec<(u64, u64, u32)>,
    /// The key filter, when it is held in memory ([`registry_modelled`]).
    filter: Option<Vec<u8>>,
}

impl Segment {
    pub fn open(path: &Path) -> Result<Arc<Segment>> {
        Segment::open_with(path, registry_modelled())
    }

    /// Opens a segment, holding its key filter in memory or leaving it in the file.
    pub fn open_with(path: &Path, filter_in_memory: bool) -> Result<Arc<Segment>> {
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let size = file.metadata()?.len();
        if size < 8 + 4 + 32 {
            bail!("{}: too short for a segment", path.display());
        }
        let mut tail = [0u8; 36];
        file.read_exact_at(&mut tail, size - 36)?;
        let flen = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]) as u64;
        if flen + 36 + 8 > size {
            bail!("{}: bad footer length", path.display());
        }
        let mut fb = vec![0u8; flen as usize];
        file.read_exact_at(&mut fb, size - 36 - flen)?;
        let footer: Footer =
            serde_json::from_slice(&fb).with_context(|| format!("{}: footer", path.display()))?;
        let mut magic = [0u8; 8];
        file.read_exact_at(&mut magic, 0)?;
        if &magic != MAGIC {
            bail!("{}: not a segment", path.display());
        }
        let mut ib = vec![0u8; (footer.index_end - footer.index_off) as usize];
        file.read_exact_at(&mut ib, footer.index_off)?;
        let mut pos = 0usize;
        let read_index = |pos: &mut usize| -> Result<Vec<BlockRef>> {
            let n = get_var(&ib, pos)? as usize;
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                let first_key = String::from_utf8_lossy(get_bytes(&ib, pos)?).into_owned();
                let off = get_var(&ib, pos)?;
                let len = get_var(&ib, pos)? as u32;
                let recs = get_var(&ib, pos)? as u32;
                v.push(BlockRef {
                    first_key,
                    off,
                    len,
                    recs,
                });
            }
            Ok(v)
        };
        let names = read_index(&mut pos)?;
        let special = read_index(&mut pos)?;
        let n = get_var(&ib, &mut pos)? as usize;
        let mut id_chunks = Vec::with_capacity(n);
        for _ in 0..n {
            let first = get_var(&ib, &mut pos)?;
            let off = get_var(&ib, &mut pos)?;
            let len = get_var(&ib, &mut pos)? as u32;
            id_chunks.push((first, off, len));
        }
        let filter = if filter_in_memory && footer.filter_end > footer.filter_off {
            let mut f = vec![0u8; (footer.filter_end - footer.filter_off) as usize];
            file.read_exact_at(&mut f, footer.filter_off)?;
            Some(f)
        } else {
            None
        };
        Ok(Arc::new(Segment {
            path: path.to_path_buf(),
            file,
            footer,
            names,
            special,
            id_chunks,
            filter,
        }))
    }

    pub fn meta(&self) -> &SegMeta {
        &self.footer.meta
    }

    /// Verifies the file's BLAKE3 (a full read): the scrub of the maintenance pass.
    pub fn verify(&self) -> Result<()> {
        let size = self.file.metadata()?.len();
        let mut h = blake3::Hasher::new();
        let mut off = 0u64;
        let mut buf = vec![0u8; 1 << 20];
        while off < size - 32 {
            let n = ((size - 32 - off) as usize).min(buf.len());
            self.file.read_exact_at(&mut buf[..n], off)?;
            h.update(&buf[..n]);
            off += n as u64;
        }
        let mut want = [0u8; 32];
        self.file.read_exact_at(&mut want, size - 32)?;
        if h.finalize().as_bytes() != &want {
            bail!("{}: checksum mismatch", self.path.display());
        }
        Ok(())
    }

    /// False when the filter rules the key (by its [`key_hash`]) out; one 64-byte read, or none
    /// when the filter is held in memory.
    pub fn may_contain(&self, h: u64) -> Result<bool> {
        let blocks = (self.footer.filter_end - self.footer.filter_off) / FILTER_BLOCK as u64;
        if blocks == 0 {
            return Ok(self.footer.meta.records > 0);
        }
        let (block, slots) = filter_slots(h, blocks);
        let at = block as usize * FILTER_BLOCK;
        if let Some(f) = &self.filter {
            let b = &f[at..at + FILTER_BLOCK];
            return Ok(slots.iter().all(|s| b[s / 8] & (1 << (s % 8)) != 0));
        }
        let mut b = [0u8; FILTER_BLOCK];
        self.file
            .read_exact_at(&mut b, self.footer.filter_off + at as u64)?;
        Ok(slots.iter().all(|s| b[s / 8] & (1 << (s % 8)) != 0))
    }

    /// Bytes of the key filter held in memory.
    pub fn filter_in_memory(&self) -> u64 {
        self.filter.as_ref().map_or(0, |f| f.len() as u64)
    }

    fn blocks(&self, s: Sect) -> (&[BlockRef], u64) {
        match s {
            Sect::Names => (&self.names, 8),
            Sect::Special => (&self.special, self.footer.special_off),
        }
    }

    fn read_block(&self, s: Sect, n: usize, buf: &mut Vec<u8>) -> Result<u32> {
        let (blocks, base) = self.blocks(s);
        let b = blocks.get(n).ok_or_else(|| anyhow!("block {n} out of range"))?;
        buf.resize(b.len as usize, 0);
        self.file.read_exact_at(buf, base + b.off)?;
        unpack_block(buf)?;
        Ok(b.recs)
    }

    /// The record with entry id `id`, if this segment holds one.
    pub fn by_id(&self, id: u64) -> Result<Option<Rec>> {
        if id < self.footer.meta.min_id || id > self.footer.meta.max_id || self.id_chunks.is_empty() {
            return Ok(None);
        }
        let c = self.id_chunks.partition_point(|(first, _, _)| *first <= id);
        if c == 0 {
            return Ok(None);
        }
        let (_, off, len) = self.id_chunks[c - 1];
        let mut b = vec![0u8; len as usize];
        self.file.read_exact_at(&mut b, self.footer.id_off + off)?;
        let mut pos = 0usize;
        let n = get_var(&b, &mut pos)?;
        let mut cur = 0u64;
        for _ in 0..n {
            cur += get_var(&b, &mut pos)?;
            let loc = get_var(&b, &mut pos)?;
            if cur == id {
                let sect = if loc & 1 == 1 { Sect::Special } else { Sect::Names };
                let mut buf = Vec::new();
                let recs = self.read_block(sect, (loc >> 1) as usize, &mut buf)?;
                let mut rec = Rec::default();
                let mut p = 0usize;
                for _ in 0..recs {
                    rec.decode(&buf, &mut p)?;
                    if rec.id == id {
                        return Ok(Some(rec));
                    }
                }
                return Ok(None);
            }
            if cur > id {
                break;
            }
        }
        Ok(None)
    }

    /// The ids of the IP rules whose first address is `first`, with each one's last address.
    pub fn ip_probe(&self, first: &[u8; 16], out: &mut Vec<([u8; 16], u64)>) -> Result<()> {
        let n = (self.footer.ip_end - self.footer.ip_off) / IP_REC as u64;
        if n == 0 {
            return Ok(());
        }
        let read = |i: u64| -> Result<[u8; IP_REC]> {
            let mut r = [0u8; IP_REC];
            self.file
                .read_exact_at(&mut r, self.footer.ip_off + i * IP_REC as u64)?;
            Ok(r)
        };
        let (mut lo, mut hi) = (0u64, n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if read(mid)?[..16] < first[..] {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut i = lo;
        while i < n {
            let r = read(i)?;
            if r[..16] != first[..] {
                break;
            }
            let mut last = [0u8; 16];
            last.copy_from_slice(&r[16..32]);
            let mut id = [0u8; 8];
            id.copy_from_slice(&r[32..]);
            out.push((last, u64::from_be_bytes(id)));
            i += 1;
        }
        Ok(())
    }

    pub fn cursor(self: &Arc<Self>, sect: Sect) -> Cursor {
        Cursor {
            seg: self.clone(),
            sect,
            block: usize::MAX,
            buf: Vec::new(),
            pos: 0,
            left: 0,
            rec: Rec::default(),
            valid: false,
            started: false,
        }
    }
}

/// A forward cursor over one section of a segment.
pub struct Cursor {
    seg: Arc<Segment>,
    sect: Sect,
    block: usize,
    buf: Vec<u8>,
    pos: usize,
    left: u32,
    rec: Rec,
    valid: bool,
    started: bool,
}

impl Cursor {
    fn load(&mut self, n: usize) -> Result<bool> {
        let (blocks, _) = self.seg.blocks(self.sect);
        if n >= blocks.len() {
            self.valid = false;
            self.block = blocks.len();
            return Ok(false);
        }
        self.left = self.seg.read_block(self.sect, n, &mut self.buf)?;
        self.block = n;
        self.pos = 0;
        self.rec.key.clear();
        Ok(true)
    }

    /// Moves to the next record; false at the end.
    pub fn advance(&mut self) -> Result<bool> {
        if !self.started {
            self.started = true;
            if !self.load(0)? {
                return Ok(false);
            }
        }
        while self.left == 0 {
            let next = self.block + 1;
            if !self.load(next)? {
                return Ok(false);
            }
        }
        self.rec.decode(&self.buf, &mut self.pos)?;
        self.left -= 1;
        self.valid = true;
        Ok(true)
    }

    /// Positions at the first record whose key is ≥ `key` (a forward or backward jump through the
    /// block index, then a scan within one block). False when there is none.
    pub fn seek(&mut self, key: &str) -> Result<bool> {
        if self.started && self.valid && self.rec.key.as_str() >= key {
            return Ok(true);
        }
        let (blocks, _) = self.seg.blocks(self.sect);
        // The last block whose first key is < key may still hold it; a block whose first key
        // equals the key may be preceded by one ending with the same key.
        let n = blocks
            .partition_point(|b| b.first_key.as_str() < key)
            .saturating_sub(1);
        self.started = true;
        // Stay in the current block when the target is in it and ahead.
        if !(self.valid && n == self.block) && !self.load(n)? {
            return Ok(false);
        }
        loop {
            if !self.advance()? {
                return Ok(false);
            }
            if self.rec.key.as_str() >= key {
                return Ok(true);
            }
        }
    }

    pub fn rec(&self) -> &Rec {
        &self.rec
    }

    pub fn valid(&self) -> bool {
        self.valid
    }
}

/// A feed's segments, oldest first: the newest record of each (identity, id) wins.
#[derive(Clone)]
pub struct View {
    pub segs: Vec<Arc<Segment>>,
}

impl View {
    #[cfg(test)]
    pub fn open(paths: &[PathBuf]) -> Result<View> {
        Ok(View {
            segs: paths.iter().map(|p| Segment::open(p)).collect::<Result<_>>()?,
        })
    }

    /// A merged iterator over one section, from the start.
    pub fn iter(&self, sect: Sect) -> Result<Merge> {
        self.iter_newer(sect, 0)
    }

    /// A merged iterator over the segments at index `from` and after.
    pub fn iter_newer(&self, sect: Sect, from: usize) -> Result<Merge> {
        let mut cursors: Vec<Cursor> = self.segs.iter().skip(from).map(|s| s.cursor(sect)).collect();
        for c in &mut cursors {
            c.advance()?;
        }
        Ok(Merge {
            cursors,
            out: Rec::default(),
        })
    }

    /// Every record at the stored key `key` (both sections), newest state of each. `hash` is the
    /// key's [`key_hash`]: segments whose filter rules the key out are not read.
    pub fn at_key(&self, key: &str, hash: u64, out: &mut Vec<Rec>) -> Result<()> {
        let mut hit: Vec<&Arc<Segment>> = Vec::new();
        for s in &self.segs {
            if s.may_contain(hash)? {
                hit.push(s);
            }
        }
        if hit.is_empty() {
            return Ok(());
        }
        for sect in [Sect::Names, Sect::Special] {
            if sect == Sect::Special && hit.iter().all(|s| s.meta().special == 0) {
                continue;
            }
            let mut cursors: Vec<Cursor> = hit.iter().map(|s| s.cursor(sect)).collect();
            for c in &mut cursors {
                c.seek(key)?;
            }
            let mut m = Merge {
                cursors,
                out: Rec::default(),
            };
            while let Some(r) = m.next()? {
                if r.key != key {
                    break;
                }
                out.push(r.clone());
            }
        }
        Ok(())
    }

    /// The newest record of entry `id`.
    pub fn by_id(&self, id: u64) -> Result<Option<Rec>> {
        for s in self.segs.iter().rev() {
            if let Some(r) = s.by_id(id)? {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }
}

/// A newest-wins merge of cursors (index order = age, last is newest).
pub struct Merge {
    cursors: Vec<Cursor>,
    out: Rec,
}

impl Merge {
    /// Moves every cursor to the first key ≥ `key` (cursors already there stay).
    pub fn seek(&mut self, key: &str) -> Result<()> {
        for c in &mut self.cursors {
            if c.valid() || !c.started {
                c.seek(key)?;
            }
        }
        Ok(())
    }

    /// The next record in (identity, id) order, the newest segment's state of it.
    pub fn next(&mut self) -> Result<Option<&Rec>> {
        let mut best: Option<usize> = None;
        for (i, c) in self.cursors.iter().enumerate() {
            if !c.valid() {
                continue;
            }
            best = match best {
                None => Some(i),
                Some(b) => match c.rec().cmp_full(self.cursors[b].rec()) {
                    Ordering::Less => Some(i),
                    // Equal: the later (newer) cursor wins.
                    Ordering::Equal => Some(i),
                    Ordering::Greater => Some(b),
                },
            };
        }
        let Some(b) = best else { return Ok(None) };
        self.out.clone_from(self.cursors[b].rec());
        // Advance every cursor holding the same (identity, id).
        for i in 0..self.cursors.len() {
            if self.cursors[i].valid() && self.cursors[i].rec().cmp_full(&self.out) == Ordering::Equal {
                let more = self.cursors[i].advance()?;
                if !more {
                    self.cursors[i].valid = false;
                }
            }
        }
        Ok(Some(&self.out))
    }
}

// --- staged spill sort -------------------------------------------------------------------------

fn write_staged(out: &mut Vec<u8>, s: &Staged) {
    put_bytes(out, s.key.as_bytes());
    out.push(s.rule_type);
    out.push(s.kind);
    put_var(out, u64::from(s.flags));
    // The line and the value as templates where exact, so a spilled run is a third of the text.
    let rt = model::raw_template(s.kind, &s.key, &s.raw);
    let vt = model::value_template(&s.raw, &s.value_json);
    out.push((rt << 4) | vt);
    if vt == TPL_VERBATIM {
        put_bytes(out, s.value_json.as_bytes());
    }
    if rt == TPL_VERBATIM {
        put_bytes(out, s.raw.as_bytes());
    }
    put_var(out, u64::from(s.line_no));
    put_var(out, zigzag(s.first_seen));
    put_var(out, u64::from(s.seq));
}

fn read_staged(r: &mut impl Read, buf: &mut Vec<u8>) -> Result<Option<Staged>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    buf.resize(u32::from_le_bytes(len) as usize, 0);
    r.read_exact(buf)?;
    let b = &buf[..];
    let mut pos = 0usize;
    let key = String::from_utf8_lossy(get_bytes(b, &mut pos)?).into_owned();
    let rule_type = b[pos];
    let kind = b[pos + 1];
    pos += 2;
    let flags = get_var(b, &mut pos)? as u16;
    let tpl = *b.get(pos).ok_or_else(|| anyhow!("truncated staged record"))?;
    pos += 1;
    let (rt, vt) = (tpl >> 4, tpl & 0x0f);
    let value_verbatim = if vt == TPL_VERBATIM {
        Some(String::from_utf8_lossy(get_bytes(b, &mut pos)?).into_owned())
    } else {
        None
    };
    let raw = if rt == TPL_VERBATIM {
        String::from_utf8_lossy(get_bytes(b, &mut pos)?).into_owned()
    } else {
        model::render_template(rt, kind, &key).ok_or_else(|| anyhow!("bad raw template {rt}"))?
    };
    let value_json = match value_verbatim {
        Some(v) => v,
        None => model::render_value(vt, &raw).ok_or_else(|| anyhow!("bad value template {vt}"))?,
    };
    let line_no = get_var(b, &mut pos)? as u32;
    let first_seen = unzigzag(get_var(b, &mut pos)?);
    let seq = get_var(b, &mut pos)? as u32;
    Ok(Some(Staged {
        rule_type,
        kind,
        flags,
        key,
        value_json,
        raw,
        line_no,
        first_seen,
        seq,
    }))
}

/// Sorts staged entries by identity within a memory budget, spilling sorted runs to `dir`.
/// Duplicate identities collapse to the first occurrence with the earliest first-seen time, as
/// core's staging table does.
///
/// With `BENCH_SORT_PACK=1` the runs are DEFLATE streams (level 1): sorted records share long
/// key prefixes, so a run shrinks to a fraction for a little CPU. Off by default so the matrix's
/// results all come from the same code path; the `large-feed-packed` results measure it.
pub struct StagedSorter {
    dir: PathBuf,
    budget: usize,
    pack: bool,
    buf: Vec<Staged>,
    buf_bytes: usize,
    runs: Vec<PathBuf>,
    pub spilled_bytes: u64,
}

/// Writes the buffered entries, in their order, as length-prefixed records.
fn write_run(w: &mut impl Write, buf: &mut Vec<Staged>) -> Result<()> {
    let mut rec = Vec::new();
    for s in buf.drain(..) {
        rec.clear();
        write_staged(&mut rec, &s);
        w.write_all(&(rec.len() as u32).to_le_bytes())?;
        w.write_all(&rec)?;
    }
    Ok(())
}

/// Whether sort runs are written compressed (`BENCH_SORT_PACK=1`).
pub fn sort_runs_packed() -> bool {
    std::env::var("BENCH_SORT_PACK").is_ok_and(|v| v == "1")
}

impl StagedSorter {
    pub fn new(dir: &Path, budget: usize) -> Result<StagedSorter> {
        StagedSorter::with_packing(dir, budget, sort_runs_packed())
    }

    pub fn with_packing(dir: &Path, budget: usize, pack: bool) -> Result<StagedSorter> {
        std::fs::create_dir_all(dir)?;
        Ok(StagedSorter {
            dir: dir.to_path_buf(),
            budget,
            pack,
            buf: Vec::new(),
            buf_bytes: 0,
            runs: Vec::new(),
            spilled_bytes: 0,
        })
    }

    pub fn push(&mut self, s: Staged) -> Result<()> {
        self.buf_bytes += std::mem::size_of::<Staged>() + s.key.len() + s.value_json.len() + s.raw.len();
        self.buf.push(s);
        if self.buf_bytes >= self.budget {
            self.spill()?;
        }
        Ok(())
    }

    fn sort_buf(&mut self) {
        self.buf.sort_by(|a, b| a.ident_cmp(b).then(a.seq.cmp(&b.seq)));
    }

    fn spill(&mut self) -> Result<()> {
        self.sort_buf();
        let p = self.dir.join(format!("sort-{}.run", self.runs.len()));
        let mut file = BufWriter::with_capacity(256 * 1024, File::create(&p)?);
        if self.pack {
            let mut w = flate2::write::DeflateEncoder::new(file, flate2::Compression::fast());
            write_run(&mut w, &mut self.buf)?;
            w.finish()?.flush()?;
        } else {
            write_run(&mut file, &mut self.buf)?;
            file.flush()?;
        }
        self.spilled_bytes += std::fs::metadata(&p)?.len();
        self.buf_bytes = 0;
        self.runs.push(p);
        Ok(())
    }

    /// The sorted, deduplicated stream.
    pub fn finish(mut self) -> Result<SortedStaged> {
        self.sort_buf();
        let mut readers: Vec<Box<dyn Read>> = Vec::new();
        for p in &self.runs {
            let file = BufReader::with_capacity(256 * 1024, File::open(p)?);
            readers.push(if self.pack {
                Box::new(BufReader::with_capacity(
                    64 * 1024,
                    flate2::read::DeflateDecoder::new(file),
                ))
            } else {
                Box::new(file)
            });
        }
        let mut s = SortedStaged {
            mem: std::mem::take(&mut self.buf).into_iter(),
            readers,
            heads: Vec::new(),
            scratch: Vec::new(),
            runs: std::mem::take(&mut self.runs),
            pending: None,
        };
        let mem_head = s.mem.next();
        s.heads.push(mem_head);
        for i in 0..s.readers.len() {
            let h = read_staged(&mut s.readers[i], &mut s.scratch)?;
            s.heads.push(h);
        }
        Ok(s)
    }
}

/// The merged output of a [`StagedSorter`].
pub struct SortedStaged {
    mem: std::vec::IntoIter<Staged>,
    readers: Vec<Box<dyn Read>>,
    /// The next entry of the in-memory run (index 0) and of each spilled run.
    heads: Vec<Option<Staged>>,
    scratch: Vec<u8>,
    runs: Vec<PathBuf>,
    pending: Option<Staged>,
}

impl SortedStaged {
    fn pop_min(&mut self) -> Result<Option<Staged>> {
        let mut best: Option<usize> = None;
        for (i, h) in self.heads.iter().enumerate() {
            let Some(h) = h else { continue };
            best = match best {
                None => Some(i),
                Some(b) => {
                    let o = self.heads[b]
                        .as_ref()
                        .map(|x| h.ident_cmp(x).then(h.seq.cmp(&x.seq)));
                    if o == Some(Ordering::Less) {
                        Some(i)
                    } else {
                        Some(b)
                    }
                }
            };
        }
        let Some(b) = best else { return Ok(None) };
        let next = if b == 0 {
            self.mem.next()
        } else {
            read_staged(&mut self.readers[b - 1], &mut self.scratch)?
        };
        Ok(std::mem::replace(&mut self.heads[b], next))
    }

    /// The next distinct identity: its first occurrence, with the earliest first-seen time.
    pub fn next(&mut self) -> Result<Option<Staged>> {
        let mut cur = match self.pending.take() {
            Some(s) => s,
            None => match self.pop_min()? {
                Some(s) => s,
                None => return Ok(None),
            },
        };
        loop {
            match self.pop_min()? {
                Some(n) if n.ident_cmp(&cur) == Ordering::Equal => {
                    cur.first_seen = cur.first_seen.min(n.first_seen);
                }
                Some(n) => {
                    self.pending = Some(n);
                    return Ok(Some(cur));
                }
                None => return Ok(Some(cur)),
            }
        }
    }
}

impl Drop for SortedStaged {
    fn drop(&mut self) {
        for p in &self.runs {
            let _ = std::fs::remove_file(p);
        }
    }
}

// --- id order, both sections, record spool, byte-record sort -----------------------------------

impl Segment {
    /// Appends up to `max` entry ids greater than `after`, ascending (the id index only).
    pub fn ids_after(&self, after: u64, max: usize, out: &mut Vec<u64>) -> Result<()> {
        if self.id_chunks.is_empty() || after >= self.footer.meta.max_id {
            return Ok(());
        }
        let mut c = self
            .id_chunks
            .partition_point(|(first, _, _)| *first <= after)
            .saturating_sub(1);
        let mut n = 0usize;
        let mut b = Vec::new();
        while c < self.id_chunks.len() && n < max {
            let (_, off, len) = self.id_chunks[c];
            b.resize(len as usize, 0);
            self.file.read_exact_at(&mut b, self.footer.id_off + off)?;
            let mut pos = 0usize;
            let count = get_var(&b, &mut pos)?;
            let mut cur = 0u64;
            for _ in 0..count {
                cur += get_var(&b, &mut pos)?;
                let _loc = get_var(&b, &mut pos)?;
                if cur > after {
                    out.push(cur);
                    n += 1;
                    if n >= max {
                        break;
                    }
                }
            }
            c += 1;
        }
        Ok(())
    }
}

/// Both sections of a view as one stream in (identity, id) order.
pub struct Both {
    names: Merge,
    special: Merge,
    n: Rec,
    s: Rec,
    n_ok: bool,
    s_ok: bool,
    out: Rec,
}

impl Both {
    /// Over the segments at index `from` and after.
    pub fn new(view: &View, from: usize) -> Result<Both> {
        let mut b = Both {
            names: view.iter_newer(Sect::Names, from)?,
            special: view.iter_newer(Sect::Special, from)?,
            n: Rec::default(),
            s: Rec::default(),
            n_ok: false,
            s_ok: false,
            out: Rec::default(),
        };
        b.n_ok = match b.names.next()? {
            Some(r) => {
                b.n.clone_from(r);
                true
            }
            None => false,
        };
        b.s_ok = match b.special.next()? {
            Some(r) => {
                b.s.clone_from(r);
                true
            }
            None => false,
        };
        Ok(b)
    }

    pub fn next(&mut self) -> Result<Option<&Rec>> {
        let take_names = match (self.n_ok, self.s_ok) {
            (false, false) => return Ok(None),
            (true, false) => true,
            (false, true) => false,
            (true, true) => self.n.cmp_full(&self.s) != Ordering::Greater,
        };
        if take_names {
            std::mem::swap(&mut self.out, &mut self.n);
            self.n_ok = match self.names.next()? {
                Some(r) => {
                    self.n.clone_from(r);
                    true
                }
                None => false,
            };
        } else {
            std::mem::swap(&mut self.out, &mut self.s);
            self.s_ok = match self.special.next()? {
                Some(r) => {
                    self.s.clone_from(r);
                    true
                }
                None => false,
            };
        }
        Ok(Some(&self.out))
    }
}

/// Records set aside in arrival order on disk (an ingest's changes before their ids are known).
pub struct RecSpool {
    path: PathBuf,
    w: BufWriter<File>,
    buf: Vec<u8>,
    pub records: u64,
    pub bytes: u64,
}

impl RecSpool {
    pub fn create(path: &Path) -> Result<RecSpool> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        Ok(RecSpool {
            path: path.to_path_buf(),
            w: BufWriter::with_capacity(256 * 1024, File::create(path)?),
            buf: Vec::new(),
            records: 0,
            bytes: 0,
        })
    }

    pub fn push(&mut self, r: &Rec) -> Result<()> {
        self.buf.clear();
        r.encode(&[], &mut self.buf);
        self.w.write_all(&(self.buf.len() as u32).to_le_bytes())?;
        self.w.write_all(&self.buf)?;
        self.records += 1;
        self.bytes += self.buf.len() as u64 + 4;
        Ok(())
    }

    pub fn finish(mut self) -> Result<RecSpoolReader> {
        self.w.flush()?;
        Ok(RecSpoolReader {
            r: BufReader::with_capacity(256 * 1024, File::open(&self.path)?),
            path: self.path.clone(),
            buf: Vec::new(),
            rec: Rec::default(),
            left: self.records,
        })
    }
}

pub struct RecSpoolReader {
    r: BufReader<File>,
    path: PathBuf,
    buf: Vec<u8>,
    rec: Rec,
    pub left: u64,
}

impl RecSpoolReader {
    pub fn next(&mut self) -> Result<Option<&mut Rec>> {
        if self.left == 0 {
            return Ok(None);
        }
        let mut len = [0u8; 4];
        self.r.read_exact(&mut len)?;
        self.buf.resize(u32::from_le_bytes(len) as usize, 0);
        self.r.read_exact(&mut self.buf)?;
        self.rec.key.clear();
        let mut pos = 0usize;
        self.rec.decode(&self.buf, &mut pos)?;
        self.left -= 1;
        Ok(Some(&mut self.rec))
    }
}

impl Drop for RecSpoolReader {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Sorts byte-string records (compared bytewise) within a memory budget, spilling sorted runs.
pub struct ByteSorter {
    dir: PathBuf,
    tag: String,
    budget: usize,
    arena: Vec<u8>,
    offs: Vec<(u32, u32)>,
    runs: Vec<PathBuf>,
    pub spilled_bytes: u64,
    pub records: u64,
}

impl ByteSorter {
    pub fn new(dir: &Path, tag: &str, budget: usize) -> Result<ByteSorter> {
        std::fs::create_dir_all(dir)?;
        Ok(ByteSorter {
            dir: dir.to_path_buf(),
            tag: tag.to_string(),
            budget,
            arena: Vec::new(),
            offs: Vec::new(),
            runs: Vec::new(),
            spilled_bytes: 0,
            records: 0,
        })
    }

    pub fn push(&mut self, rec: &[u8]) -> Result<()> {
        if !self.offs.is_empty() && self.arena.len() + rec.len() + self.offs.len() * 8 >= self.budget {
            self.spill()?;
        }
        self.offs.push((self.arena.len() as u32, rec.len() as u32));
        self.arena.extend_from_slice(rec);
        self.records += 1;
        Ok(())
    }

    fn sort(&mut self) {
        let a = &self.arena;
        self.offs.sort_unstable_by(|x, y| {
            a[x.0 as usize..(x.0 + x.1) as usize].cmp(&a[y.0 as usize..(y.0 + y.1) as usize])
        });
    }

    fn spill(&mut self) -> Result<()> {
        self.sort();
        let p = self.dir.join(format!(
            "{}-{}-{}.run",
            self.tag,
            std::process::id(),
            self.runs.len()
        ));
        let mut w = BufWriter::with_capacity(256 * 1024, File::create(&p)?);
        for (o, l) in &self.offs {
            w.write_all(&l.to_le_bytes())?;
            w.write_all(&self.arena[*o as usize..(*o + *l) as usize])?;
            self.spilled_bytes += u64::from(*l) + 4;
        }
        w.flush()?;
        self.arena.clear();
        self.offs.clear();
        self.runs.push(p);
        Ok(())
    }

    /// The sorted stream; with `dedup`, equal records come once.
    pub fn finish(mut self, dedup: bool) -> Result<SortedBytes> {
        self.sort();
        let mut readers = Vec::new();
        for p in &self.runs {
            readers.push(BufReader::with_capacity(256 * 1024, File::open(p)?));
        }
        let mut s = SortedBytes {
            arena: std::mem::take(&mut self.arena),
            offs: std::mem::take(&mut self.offs),
            mem_pos: 0,
            readers,
            heads: Vec::new(),
            runs: std::mem::take(&mut self.runs),
            cur: Vec::new(),
            nxt: Vec::new(),
            dedup,
            started: false,
        };
        for i in 0..s.readers.len() {
            let h = read_run_rec(&mut s.readers[i])?;
            s.heads.push(h);
        }
        Ok(s)
    }
}

fn read_run_rec(r: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let mut b = vec![0u8; u32::from_le_bytes(len) as usize];
    r.read_exact(&mut b)?;
    Ok(Some(b))
}

/// The merged output of a [`ByteSorter`].
pub struct SortedBytes {
    arena: Vec<u8>,
    offs: Vec<(u32, u32)>,
    mem_pos: usize,
    readers: Vec<BufReader<File>>,
    heads: Vec<Option<Vec<u8>>>,
    runs: Vec<PathBuf>,
    cur: Vec<u8>,
    nxt: Vec<u8>,
    dedup: bool,
    started: bool,
}

impl SortedBytes {
    fn mem_head(&self) -> Option<&[u8]> {
        self.offs
            .get(self.mem_pos)
            .map(|(o, l)| &self.arena[*o as usize..(*o + *l) as usize])
    }

    /// Moves the smallest pending record into `out`; false at the end.
    fn pop(&mut self, out: &mut Vec<u8>) -> Result<bool> {
        // 0 = the in-memory run, i + 1 = spilled run i.
        let mut best: Option<usize> = self.mem_head().map(|_| 0);
        for (i, h) in self.heads.iter().enumerate() {
            let Some(h) = h else { continue };
            let smaller = match best {
                None => true,
                Some(0) => self.mem_head().is_some_and(|m| h.as_slice() < m),
                Some(b) => self.heads[b - 1].as_ref().is_some_and(|x| h < x),
            };
            if smaller {
                best = Some(i + 1);
            }
        }
        match best {
            None => Ok(false),
            Some(0) => {
                out.clear();
                let (o, l) = self.offs[self.mem_pos];
                out.extend_from_slice(&self.arena[o as usize..(o + l) as usize]);
                self.mem_pos += 1;
                Ok(true)
            }
            Some(b) => {
                let next = read_run_rec(&mut self.readers[b - 1])?;
                let rec = std::mem::replace(&mut self.heads[b - 1], next);
                *out = rec.unwrap_or_default();
                Ok(true)
            }
        }
    }

    pub fn next(&mut self) -> Result<Option<&[u8]>> {
        let mut nxt = std::mem::take(&mut self.nxt);
        let found = loop {
            if !self.pop(&mut nxt)? {
                break false;
            }
            if self.dedup && self.started && nxt == self.cur {
                continue;
            }
            break true;
        };
        if found {
            std::mem::swap(&mut self.cur, &mut nxt);
            self.started = true;
        }
        self.nxt = nxt;
        Ok(if found { Some(&self.cur) } else { None })
    }
}

impl Drop for SortedBytes {
    fn drop(&mut self) {
        for p in &self.runs {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn staged(key: &str, raw: &str, seq: u32) -> Staged {
        Staged {
            rule_type: 0,
            kind: 0,
            flags: 3,
            key: key.to_string(),
            value_json: format!(r#"{{"pattern":"{raw}"}}"#),
            raw: raw.to_string(),
            line_no: seq + 1,
            first_seen: run_time_us(1),
            seq,
        }
    }

    #[test]
    fn segments_round_trip_seek_and_merge() {
        let dir = std::env::temp_dir().join(format!("pkseg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut recs: Vec<Rec> = (0..5000u32)
            .map(|i| {
                let key = format!("com.example{:05}", i * 7 % 5000);
                let raw = format!("||{}^", model::render_template(2, 0, &key).unwrap());
                Rec::from_staged(&staged(&key, &raw, i), u64::from(i) + 1, 1, None)
            })
            .collect();
        recs.push(Rec {
            kind: 5,
            rule_type: 1,
            flags: 1,
            ..Rec::from_staged(
                &Staged {
                    rule_type: 1,
                    kind: 5,
                    flags: 1,
                    key: "10.1.0.0/16".into(),
                    value_json: "{}".into(),
                    raw: "10.1.0.0/16".into(),
                    line_no: 9,
                    first_seen: run_time_us(1),
                    seq: 0,
                },
                9000,
                1,
                None,
            )
        });
        recs.sort_by(|a, b| a.cmp_full(b));
        let base = dir.join("base.seg");
        let mut w = SegWriter::create(&base).unwrap();
        for r in &recs {
            w.add(r).unwrap();
        }
        let meta = w.finish().unwrap();
        assert_eq!(meta.records, 5001);
        assert_eq!(meta.special, 1);
        assert_eq!(meta.ip_rules, 1);
        assert_eq!(meta.bytes, std::fs::metadata(&base).unwrap().len());
        let seg = Segment::open_with(&base, false).unwrap();
        seg.verify().unwrap();
        // The filter answers the same from memory as from the file, and never rules out a key
        // the segment holds.
        let held = Segment::open_with(&base, true).unwrap();
        assert_eq!(seg.filter_in_memory(), 0);
        assert!(held.filter_in_memory() > 0);
        for r in &recs {
            let h = key_hash(&r.key);
            assert!(seg.may_contain(h).unwrap() && held.may_contain(h).unwrap());
        }
        let mut ruled_out = 0;
        for i in 0..2000u32 {
            let h = key_hash(&format!("org.absent{i}"));
            let from_file = seg.may_contain(h).unwrap();
            assert_eq!(from_file, held.may_contain(h).unwrap());
            ruled_out += usize::from(!from_file);
        }
        assert!(ruled_out > 1900, "{ruled_out} of 2000 absent keys ruled out");
        // Sequential read gives the records back exactly.
        let mut c = seg.cursor(Sect::Names);
        let mut n = 0;
        while c.advance().unwrap() {
            assert_eq!(
                c.rec(),
                &recs.iter().filter(|r| r.kind == 0).nth(n).unwrap().clone()
            );
            assert_eq!(
                c.rec().raw_text(None).unwrap(),
                format!("||{}^", model::render_template(2, 0, &c.rec().key).unwrap())
            );
            n += 1;
        }
        assert_eq!(n, 5000);
        // Seeks, by id, and the IP index.
        let mut c = seg.cursor(Sect::Names);
        assert!(c.seek("com.example02500").unwrap());
        assert_eq!(c.rec().key, "com.example02500");
        assert!(c.seek("com.example02500x").unwrap());
        assert_eq!(c.rec().key, "com.example02501");
        assert!(!c.seek("com.zzz").unwrap());
        let r = seg.by_id(4321).unwrap().unwrap();
        assert_eq!(r.id, 4321);
        assert!(seg.by_id(7000).unwrap().is_none());
        let mut hits = Vec::new();
        let first = model::ip_bounds(1, 5, "10.1.0.0/16", 1, "{}").unwrap().0;
        seg.ip_probe(&first, &mut hits).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1, 9000);
        // A delta closing one record and adding one: the merged view shows the newest state.
        let mut closed = seg.by_id(10).unwrap().unwrap();
        closed.removed_run = 2;
        let added = Rec::from_staged(
            &staged("com.example00000a", "||a.example00000a.com^", 0),
            9001,
            2,
            None,
        );
        let mut d: Vec<Rec> = vec![closed.clone(), added.clone()];
        d.sort_by(|a, b| a.cmp_full(b));
        let delta = dir.join("delta.seg");
        let mut w = SegWriter::create(&delta).unwrap();
        for r in &d {
            w.add(r).unwrap();
        }
        let dm = w.finish().unwrap();
        assert_eq!((dm.max_first_run, dm.max_removed_run), (2, 2));
        let view = View::open(&[base.clone(), delta.clone()]).unwrap();
        let mut m = view.iter(Sect::Names).unwrap();
        let (mut total, mut open) = (0, 0);
        while let Some(r) = m.next().unwrap() {
            total += 1;
            open += usize::from(r.is_open());
        }
        assert_eq!((total, open), (5001, 5000));
        assert_eq!(view.by_id(10).unwrap().unwrap().removed_run, 2);
        let mut at = Vec::new();
        view.at_key(&closed.key, key_hash(&closed.key), &mut at).unwrap();
        let mut none = Vec::new();
        view.at_key("zz.absent.example", key_hash("zz.absent.example"), &mut none)
            .unwrap();
        assert!(none.is_empty());
        assert_eq!(at.len(), 1);
        assert!(!at[0].live_at(2) && at[0].live_at(1));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sorter_spills_and_collapses_duplicates() {
        sorter_case(false);
    }

    #[test]
    fn sorter_with_packed_runs_gives_the_same_stream() {
        sorter_case(true);
    }

    fn sorter_case(pack: bool) {
        let dir = std::env::temp_dir().join(format!("pksort-test-{}-{pack}", std::process::id()));
        let mut s = StagedSorter::with_packing(&dir, 4096, pack).unwrap();
        for i in 0..2000u32 {
            let key = format!("com.k{:04}", (i * 37) % 500);
            let mut e = staged(&key, &format!("||{key}^"), i);
            e.first_seen = run_time_us(1) - i64::from(i % 3);
            s.push(e).unwrap();
        }
        assert!(s.spilled_bytes > 0, "the budget forces runs to disk");
        let mut out = s.finish().unwrap();
        let mut n = 0;
        let mut last: Option<Staged> = None;
        while let Some(e) = out.next().unwrap() {
            if let Some(l) = &last {
                assert_eq!(l.ident_cmp(&e), Ordering::Less);
            }
            // The first occurrence of each of the 500 keys is among the first 500 lines.
            assert!(e.seq < 500, "{}", e.seq);
            assert_eq!(e.first_seen, run_time_us(1) - 2);
            last = Some(e);
            n += 1;
        }
        assert_eq!(n, 500);
        drop(out);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
