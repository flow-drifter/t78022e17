//! Sorted key → value files for a bundle's compiled set (what `bundle_keys` holds in the SQL
//! layouts): front-coded keys in ≈ 8 KiB blocks, a block index, newest-wins views with
//! tombstones for incremental builds.
//!
//! ```text
//! "PKKV0001"  blocks…  index (first key, offset, length per block)  index_off u64  keys u64  BLAKE3
//! record: shared, suffix_len, suffix, value + 1 (0 = deleted)
//! ```
//!
//! Blocks are stored as in the segment files: codec tag, bytes, CRC-32.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};

use crate::segstore::{BLOCK_BYTES, get_var, pack_block, put_var, unpack_block};

const MAGIC: &[u8; 8] = b"PKKV0001";

pub struct KvWriter {
    path: PathBuf,
    tmp: PathBuf,
    out: Option<BufWriter<File>>,
    hasher: blake3::Hasher,
    pos: u64,
    block: Vec<u8>,
    first_key: String,
    prev: Vec<u8>,
    index: Vec<(String, u64, u32)>,
    keys: u64,
    published: bool,
}

impl KvWriter {
    pub fn create(path: &Path) -> Result<KvWriter> {
        let tmp = path.with_extension("tmp");
        let f = File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        let mut w = KvWriter {
            path: path.to_path_buf(),
            tmp,
            out: Some(BufWriter::with_capacity(256 * 1024, f)),
            hasher: blake3::Hasher::new(),
            pos: 0,
            block: Vec::with_capacity(BLOCK_BYTES + 256),
            first_key: String::new(),
            prev: Vec::new(),
            index: Vec::new(),
            keys: 0,
            published: false,
        };
        w.emit(MAGIC)?;
        Ok(w)
    }

    fn emit(&mut self, b: &[u8]) -> Result<()> {
        let out = self.out.as_mut().ok_or_else(|| anyhow!("kv writer closed"))?;
        out.write_all(b)?;
        self.hasher.update(b);
        self.pos += b.len() as u64;
        Ok(())
    }

    /// Adds the next key (strictly increasing); `None` records a deletion.
    pub fn add(&mut self, key: &str, value: Option<u64>) -> Result<()> {
        let k = key.as_bytes();
        if self.keys > 0 && self.block.is_empty() && self.index.is_empty() {
            bail!("writer state");
        }
        if self.block.is_empty() {
            self.first_key = key.to_string();
            self.prev.clear();
        } else if k <= self.prev.as_slice() {
            bail!("compiled set keys out of order at {key:?}");
        }
        let shared = k.iter().zip(&self.prev).take_while(|(a, b)| a == b).count();
        put_var(&mut self.block, shared as u64);
        put_var(&mut self.block, (k.len() - shared) as u64);
        self.block.extend_from_slice(&k[shared..]);
        put_var(&mut self.block, value.map_or(0, |v| v + 1));
        self.prev.clear();
        self.prev.extend_from_slice(k);
        self.keys += 1;
        if self.block.len() >= BLOCK_BYTES {
            self.cut()?;
        }
        Ok(())
    }

    fn cut(&mut self) -> Result<()> {
        if self.block.is_empty() {
            return Ok(());
        }
        let mut packed = Vec::new();
        pack_block(&self.block, &mut packed)?;
        self.index
            .push((std::mem::take(&mut self.first_key), self.pos, packed.len() as u32));
        self.emit(&packed)?;
        self.block.clear();
        Ok(())
    }

    /// Finishes, syncs and renames the file into place; returns (keys, bytes).
    pub fn finish(mut self) -> Result<(u64, u64)> {
        self.cut()?;
        let index_off = self.pos;
        let mut ib = Vec::new();
        put_var(&mut ib, self.index.len() as u64);
        for (k, off, len) in &self.index {
            put_var(&mut ib, k.len() as u64);
            ib.extend_from_slice(k.as_bytes());
            put_var(&mut ib, *off);
            put_var(&mut ib, u64::from(*len));
        }
        self.emit(&ib)?;
        self.emit(&index_off.to_le_bytes())?;
        let keys = self.keys;
        self.emit(&keys.to_le_bytes())?;
        let hash = *self.hasher.finalize().as_bytes();
        let mut out = self.out.take().ok_or_else(|| anyhow!("kv writer closed"))?;
        out.write_all(&hash)?;
        let bytes = self.pos + 32;
        let f = out.into_inner().map_err(|e| anyhow!("flush: {e}"))?;
        f.sync_data()?;
        drop(f);
        std::fs::rename(&self.tmp, &self.path)?;
        self.published = true;
        Ok((keys, bytes))
    }
}

impl Drop for KvWriter {
    fn drop(&mut self) {
        self.out.take();
        if !self.published {
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

pub struct KvSeg {
    file: File,
    index: Vec<(String, u64, u32)>,
}

impl KvSeg {
    pub fn open(path: &Path) -> Result<Arc<KvSeg>> {
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let size = file.metadata()?.len();
        if size < 8 + 16 + 32 {
            bail!("{}: too short", path.display());
        }
        let mut tail = [0u8; 16];
        file.read_exact_at(&mut tail, size - 48)?;
        let index_off = u64::from_le_bytes(tail[..8].try_into()?);
        if index_off > size - 48 {
            bail!("{}: bad index offset", path.display());
        }
        let mut ib = vec![0u8; (size - 48 - index_off) as usize];
        file.read_exact_at(&mut ib, index_off)?;
        let mut pos = 0usize;
        let n = get_var(&ib, &mut pos)? as usize;
        let mut index = Vec::with_capacity(n);
        for _ in 0..n {
            let kl = get_var(&ib, &mut pos)? as usize;
            let k =
                String::from_utf8_lossy(ib.get(pos..pos + kl).ok_or_else(|| anyhow!("index"))?).into_owned();
            pos += kl;
            let off = get_var(&ib, &mut pos)?;
            let len = get_var(&ib, &mut pos)? as u32;
            index.push((k, off, len));
        }
        Ok(Arc::new(KvSeg { file, index }))
    }

    pub fn cursor(self: &Arc<Self>) -> KvCursor {
        KvCursor {
            seg: self.clone(),
            block: usize::MAX,
            buf: Vec::new(),
            pos: 0,
            key: String::new(),
            value: None,
            valid: false,
            started: false,
            held: None,
            passed: String::new(),
            has_passed: false,
        }
    }
}

pub struct KvCursor {
    seg: Arc<KvSeg>,
    block: usize,
    buf: Vec<u8>,
    pos: usize,
    key: String,
    value: Option<u64>,
    valid: bool,
    started: bool,
    /// The block `buf` holds (it stays held when the cursor runs off the end).
    held: Option<usize>,
    /// The key the cursor stepped over to reach the one it is on: no key lies between them.
    passed: String,
    has_passed: bool,
}

impl KvCursor {
    fn load(&mut self, n: usize) -> Result<bool> {
        let Some((_, off, len)) = self.seg.index.get(n) else {
            self.valid = false;
            self.block = self.seg.index.len();
            return Ok(false);
        };
        self.held = None;
        self.buf.resize(*len as usize, 0);
        self.seg.file.read_exact_at(&mut self.buf, *off)?;
        unpack_block(&mut self.buf)?;
        self.held = Some(n);
        self.block = n;
        self.pos = 0;
        self.key.clear();
        Ok(true)
    }

    pub fn advance(&mut self) -> Result<bool> {
        if !self.started {
            self.started = true;
            if !self.load(0)? {
                return Ok(false);
            }
        }
        self.has_passed = self.valid;
        if self.valid {
            self.passed.clear();
            self.passed.push_str(&self.key);
        }
        while self.pos >= self.buf.len() {
            let next = self.block + 1;
            if !self.load(next)? {
                return Ok(false);
            }
        }
        let shared = get_var(&self.buf, &mut self.pos)? as usize;
        let n = get_var(&self.buf, &mut self.pos)? as usize;
        let suffix = self
            .buf
            .get(self.pos..self.pos + n)
            .ok_or_else(|| anyhow!("truncated key"))?;
        self.key.truncate(shared);
        self.key
            .push_str(std::str::from_utf8(suffix).map_err(|_| anyhow!("key not UTF-8"))?);
        self.pos += n;
        let v = get_var(&self.buf, &mut self.pos)?;
        self.value = v.checked_sub(1);
        self.valid = true;
        Ok(true)
    }

    /// Positions at the first key ≥ `key`.
    pub fn seek(&mut self, key: &str) -> Result<bool> {
        if self.started && self.valid && self.key.as_str() >= key {
            return Ok(true);
        }
        let n = self
            .seg
            .index
            .partition_point(|(k, _, _)| k.as_str() <= key)
            .saturating_sub(1);
        self.started = true;
        if self.valid && n == self.block {
            // Ahead in the block the cursor is in.
        } else if self.held == Some(n) {
            // The block is held: scan it again from its start, without reading it again.
            self.block = n;
            self.pos = 0;
            self.key.clear();
            self.valid = false;
        } else {
            self.valid = false;
            if !self.load(n)? {
                return Ok(false);
            }
        }
        loop {
            if !self.advance()? {
                return Ok(false);
            }
            if self.key.as_str() >= key {
                return Ok(true);
            }
        }
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn valid(&self) -> bool {
        self.valid
    }
}

/// A compiled set: its segments oldest first; the newest state of a key wins.
#[derive(Clone)]
pub struct KvView {
    pub segs: Vec<Arc<KvSeg>>,
}

impl KvView {
    pub fn open(paths: &[PathBuf]) -> Result<KvView> {
        Ok(KvView {
            segs: paths.iter().map(|p| KvSeg::open(p)).collect::<Result<_>>()?,
        })
    }

    pub fn iter(&self) -> Result<KvMerge> {
        let mut cursors: Vec<KvCursor> = self.segs.iter().map(|s| s.cursor()).collect();
        for c in &mut cursors {
            c.advance()?;
        }
        Ok(KvMerge {
            cursors,
            key: String::new(),
        })
    }

    /// A reader for lookups in increasing key order (each segment's cursor only moves forward
    /// within a block, and jumps through the index otherwise).
    pub fn reader(&self) -> KvReader {
        KvReader {
            cursors: self.segs.iter().map(|s| s.cursor()).collect(),
        }
    }
}

pub struct KvReader {
    cursors: Vec<KvCursor>,
}

impl KvReader {
    /// The key's value, or `None` when it is absent or deleted.
    pub fn get(&mut self, key: &str) -> Result<Option<u64>> {
        for c in self.cursors.iter_mut().rev() {
            if c.started && c.valid && c.key.as_str() > key {
                // Behind the cursor. Past the key it stepped over, the key is not in this file;
                // otherwise the cursor goes back through the index.
                if c.has_passed && c.passed.as_str() < key {
                    continue;
                }
                c.valid = false;
            }
            if c.seek(key)? && c.key() == key {
                return Ok(c.value);
            }
        }
        Ok(None)
    }
}

/// A newest-wins merge that skips deleted keys.
pub struct KvMerge {
    cursors: Vec<KvCursor>,
    key: String,
}

impl KvMerge {
    pub fn next(&mut self) -> Result<Option<(&str, u64)>> {
        loop {
            let mut best: Option<usize> = None;
            for (i, c) in self.cursors.iter().enumerate() {
                if !c.valid() {
                    continue;
                }
                best = match best {
                    None => Some(i),
                    Some(b) if c.key() <= self.cursors[b].key() => Some(i),
                    b => b,
                };
            }
            let Some(b) = best else { return Ok(None) };
            self.key.clear();
            self.key.push_str(self.cursors[b].key());
            let value = self.cursors[b].value;
            for c in &mut self.cursors {
                if c.valid() && c.key() == self.key && !c.advance()? {
                    c.valid = false;
                }
            }
            if let Some(v) = value {
                return Ok(Some((&self.key, v)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kv_round_trip_overlay_and_deletes() {
        let dir = std::env::temp_dir().join(format!("pkkv-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let base = dir.join("base.kv");
        let mut w = KvWriter::create(&base).unwrap();
        for i in 0..20_000u64 {
            w.add(&format!("com.k{i:06}"), Some(i)).unwrap();
        }
        let (keys, bytes) = w.finish().unwrap();
        assert_eq!(keys, 20_000);
        assert_eq!(bytes, std::fs::metadata(&base).unwrap().len());
        let delta = dir.join("delta.kv");
        let mut w = KvWriter::create(&delta).unwrap();
        w.add("com.k000005", None).unwrap();
        w.add("com.k000007", Some(99)).unwrap();
        w.add("com.k999999", Some(1)).unwrap();
        w.finish().unwrap();
        let v = KvView::open(&[base, delta]).unwrap();
        let mut r = v.reader();
        assert_eq!(r.get("com.k000004").unwrap(), Some(4));
        assert_eq!(r.get("com.k000005").unwrap(), None);
        assert_eq!(r.get("com.k000007").unwrap(), Some(99));
        assert_eq!(r.get("com.k019999").unwrap(), Some(19_999));
        assert_eq!(r.get("com.k000100").unwrap(), Some(100));
        assert_eq!(r.get("com.zzz").unwrap(), None);
        // Lookups in any order, of present and absent keys, agree with the model.
        let mut x = 7u64;
        for _ in 0..50_000 {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let i = (x >> 33) % 20_010;
            let (key, want) = if x & 1 == 0 {
                let want = match i {
                    5 => None,
                    7 => Some(99),
                    i if i < 20_000 => Some(i),
                    _ => None,
                };
                (format!("com.k{i:06}"), want)
            } else {
                (format!("com.k{i:06}x"), None)
            };
            assert_eq!(r.get(&key).unwrap(), want, "{key}");
        }
        let mut m = v.iter().unwrap();
        let mut n = 0u64;
        let mut last = String::new();
        while let Some((k, val)) = m.next().unwrap() {
            assert!(k > last.as_str());
            if k == "com.k000007" {
                assert_eq!(val, 99);
            }
            last = k.to_string();
            n += 1;
        }
        assert_eq!(n, 20_000);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
