//! Spools and the external sorter: records as byte strings, in bounded memory.
//!
//! A [`SpoolWriter`] appends records to a temporary file and hands back a [`Spool`] that is read
//! from the start, any number of times. A [`Sorter`] holds records up to its budget, sorts them,
//! and spills the sorted run to a spool; [`Sorted`] merges the runs. The sort is stable: records
//! that compare equal come out in the order they went in.
//!
//! The files live under `staging/`, are never synced, and are unlinked when the value that owns
//! them is dropped. Nothing durable depends on them: start-up empties `staging/`.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use super::codec::{self, Reader};
use super::fs::{FileRead, FileWrite, FsRef};
use super::{Result, corrupt};

/// Record bytes a spool frame holds before it is written.
const FRAME: usize = 64 * 1024;
/// What one buffered record costs beyond its bytes (its place in the sort buffer).
const SLOT: usize = 2 * size_of::<usize>();
/// Maximum spilled runs merged in one pass (caps open file handles and merge heap/buffer RAM).
const MAX_MERGE_WAYS: usize = 64;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// A file name no other temporary file of this process has.
pub fn temp_name(tag: &str) -> String {
    let n = TEMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    format!("{tag}-{}-{n}.tmp", std::process::id())
}

/// An append-only temporary file of records.
pub struct SpoolWriter {
    fs: FsRef,
    path: PathBuf,
    out: Option<Box<dyn FileWrite>>,
    compress: bool,
    buf: Vec<u8>,
    packed: Vec<u8>,
    records: u64,
    bytes: u64,
}

impl SpoolWriter {
    /// Creates the file. `compress` stores its frames as DEFLATE (sort runs, where the disk they
    /// take matters more than the time).
    pub fn create(fs: &FsRef, path: PathBuf, compress: bool) -> Result<SpoolWriter> {
        let out = fs.create(&path)?;
        Ok(SpoolWriter {
            fs: fs.clone(),
            path,
            out: Some(out),
            compress,
            buf: Vec::with_capacity(FRAME + 1024),
            packed: Vec::new(),
            records: 0,
            bytes: 0,
        })
    }

    pub fn push(&mut self, rec: &[u8]) -> Result<()> {
        codec::put_bytes(&mut self.buf, rec);
        self.records += 1;
        if self.buf.len() >= FRAME {
            self.cut()?;
        }
        Ok(())
    }

    /// Records pushed so far.
    pub fn records(&self) -> u64 {
        self.records
    }

    fn cut(&mut self) -> Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        codec::pack(&self.buf, self.compress, &mut self.packed)?;
        self.buf.clear();
        let Ok(len) = u32::try_from(self.packed.len()) else {
            return super::misuse("spool frame too large");
        };
        if let Some(out) = self.out.as_mut() {
            out.write_all(&len.to_le_bytes())?;
            out.write_all(&self.packed)?;
        }
        self.bytes += 4 + u64::from(len);
        Ok(())
    }

    /// Ends the file and returns it for reading.
    pub fn finish(mut self) -> Result<Spool> {
        self.cut()?;
        if let Some(out) = self.out.as_mut() {
            out.flush()?;
        }
        self.out = None;
        Ok(Spool {
            fs: self.fs.clone(),
            path: std::mem::take(&mut self.path),
            bytes: self.bytes,
            records: self.records,
        })
    }
}

impl Drop for SpoolWriter {
    fn drop(&mut self) {
        // Not finished (an error on the way): the file goes with the writer.
        if self.out.take().is_some() {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = self.fs.unlink(&self.path);
        }
    }
}

/// A finished spool. The file is unlinked when this is dropped.
pub struct Spool {
    fs: FsRef,
    path: PathBuf,
    bytes: u64,
    records: u64,
}

impl Spool {
    pub fn records(&self) -> u64 {
        self.records
    }

    /// The file's size.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// A reader from the first record.
    pub fn reader(&self) -> Result<SpoolReader> {
        Ok(SpoolReader {
            file: self.fs.open(&self.path)?,
            pos: 0,
            len: self.bytes,
            raw: Vec::new(),
            frame: Vec::new(),
            at: 0,
        })
    }

    /// Best-effort early unlink once a run is exhausted; returns `true` when the path was unlinked
    /// so `Drop` need not retry, or `false` to keep the spool eligible for drop-time cleanup.
    fn try_unlink(&mut self) -> bool {
        if self.path.as_os_str().is_empty() {
            return true;
        }
        match self.fs.unlink(&self.path) {
            Ok(()) => {
                self.path.clear();
                true
            }
            Err(_) => false,
        }
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = self.fs.unlink(&self.path);
        }
    }
}

/// Reads a spool's records in the order they were pushed.
pub struct SpoolReader {
    file: Arc<dyn FileRead>,
    pos: u64,
    len: u64,
    raw: Vec<u8>,
    frame: Vec<u8>,
    at: usize,
}

impl SpoolReader {
    /// The next record, `None` at the end. The slice is valid until the next call.
    pub fn pull(&mut self) -> Result<Option<&[u8]>> {
        while self.at >= self.frame.len() {
            if self.pos >= self.len {
                return Ok(None);
            }
            let mut head = [0u8; 4];
            self.file.read_at(self.pos, &mut head)?;
            let n = u32::from_le_bytes(head);
            let end = self.pos + 4 + u64::from(n);
            if end > self.len {
                return corrupt("spool frame runs past the file");
            }
            let n = usize::try_from(n).or_else(|_| corrupt("spool frame too large"))?;
            super::fs::read_exact_at(self.file.as_ref(), self.pos + 4, n, &mut self.raw)?;
            codec::unpack(&self.raw, &mut self.frame)?;
            self.pos = end;
            self.at = 0;
        }
        let mut r = Reader::new(&self.frame[self.at..]);
        let rec_len = r.var_usize()?;
        let start = self.at + r.pos();
        let Some(end) = start.checked_add(rec_len).filter(|e| *e <= self.frame.len()) else {
            return corrupt("spool record runs past its frame");
        };
        self.at = end;
        Ok(Some(&self.frame[start..end]))
    }
}

/// How two records order.
pub type Cmp = fn(&[u8], &[u8]) -> Ordering;
/// Collapses adjacent sorted records inside a sort buffer before spilling (`keep` wins; returns
/// `true` when `next` was merged into `keep` and should be dropped).
pub type MergeDup = fn(&mut [u8], &[u8]) -> bool;

/// An external merge sort over byte records.
pub struct Sorter {
    fs: FsRef,
    dir: PathBuf,
    tag: String,
    budget: usize,
    cmp: Cmp,
    dedup: Option<MergeDup>,
    compress: bool,
    arena: Vec<u8>,
    slots: Vec<(usize, usize)>,
    runs: Vec<Spool>,
    pushed: u64,
    in_buf_dups: u64,
}

impl Sorter {
    /// A sorter that keeps at most `budget` bytes of records in memory and spills sorted runs to
    /// files named after `tag` in `dir`.
    pub fn new(fs: &FsRef, dir: &Path, tag: &str, budget: usize, cmp: Cmp) -> Sorter {
        Sorter {
            fs: fs.clone(),
            dir: dir.to_path_buf(),
            tag: tag.to_string(),
            budget: budget.max(FRAME),
            cmp,
            dedup: None,
            compress: true,
            arena: Vec::new(),
            slots: Vec::new(),
            runs: Vec::new(),
            pushed: 0,
            in_buf_dups: 0,
        }
    }

    /// Enables in-buffer deduplication before spilling sorted runs to disk.
    pub fn with_dedup(mut self, dedup: MergeDup) -> Sorter {
        self.dedup = Some(dedup);
        self
    }

    pub fn push(&mut self, rec: &[u8]) -> Result<()> {
        if self.arena.len() + rec.len() + (self.slots.len() + 1) * SLOT > self.budget
            && !self.slots.is_empty()
        {
            self.spill()?;
        }
        self.slots.push((self.arena.len(), rec.len()));
        self.arena.extend_from_slice(rec);
        self.pushed += 1;
        Ok(())
    }

    /// Records pushed so far.
    pub fn len(&self) -> u64 {
        self.pushed
    }

    pub fn is_empty(&self) -> bool {
        self.pushed == 0
    }

    /// Runs spilled so far (tests and measurements).
    pub fn spilled_runs(&self) -> usize {
        self.runs.len()
    }

    fn sort_buffer(&mut self) {
        let (arena, cmp) = (&self.arena, self.cmp);
        self.slots
            .sort_by(|a, b| cmp(&arena[a.0..a.0 + a.1], &arena[b.0..b.0 + b.1]));
    }

    fn spill(&mut self) -> Result<()> {
        self.sort_buffer();
        let path = self.dir.join(temp_name(&self.tag));
        let mut w = SpoolWriter::create(&self.fs, path, self.compress)?;
        if let Some(merge) = self.dedup {
            self.write_deduped_buffer(&mut w, merge)?;
        } else {
            for &(at, len) in &self.slots {
                w.push(&self.arena[at..at + len])?;
            }
        }
        self.runs.push(w.finish()?);
        self.arena.clear();
        self.slots.clear();
        Ok(())
    }

    fn write_deduped_buffer(&mut self, w: &mut SpoolWriter, merge: MergeDup) -> Result<()> {
        let mut cur: Option<Vec<u8>> = None;
        for &(at, len) in &self.slots {
            let rec = &self.arena[at..at + len];
            if let Some(prev) = cur.as_mut() {
                if merge(prev, rec) {
                    self.in_buf_dups += 1;
                } else {
                    w.push(prev)?;
                    prev.clear();
                    prev.extend_from_slice(rec);
                }
            } else {
                cur = Some(rec.to_vec());
            }
        }
        if let Some(prev) = cur.as_ref() {
            w.push(prev)?;
        }
        Ok(())
    }

    /// Converts this sorter into a resumable incremental merger so multi-pass merges over more
    /// than `MAX_MERGE_WAYS` runs can be bounded per scheduler step and cancelled cleanly.
    pub fn into_merge(mut self) -> Result<SorterMerge> {
        if self.runs.len() >= MAX_MERGE_WAYS && !self.slots.is_empty() {
            self.spill()?;
        }
        Ok(SorterMerge {
            fs: self.fs,
            dir: self.dir,
            tag: self.tag,
            compress: self.compress,
            cmp: self.cmp,
            arena: self.arena,
            slots: self.slots,
            runs: std::collections::VecDeque::from(self.runs),
            next_round: Vec::new(),
            pushed: self.pushed,
            in_buf_dups: self.in_buf_dups,
            active: None,
            failed: false,
            done: false,
        })
    }

    /// Ends the input and returns the records in order.
    pub fn finish(self) -> Result<Sorted> {
        let mut merge = self.into_merge()?;
        loop {
            if let Some(sorted) = merge.step(usize::MAX)? {
                return Ok(sorted);
            }
        }
    }
}

struct ActiveMerge {
    merged: Sorted,
    writer: SpoolWriter,
}

/// Resumable multi-pass merger produced by [`Sorter::into_merge`].
///
/// Merges disjoint adjacent batches in rounds (`O(N log_64 R)` intermediate I/O) while keeping
/// strict oldest-first tie-breaking across all runs and failing closed after any error.
pub struct SorterMerge {
    fs: FsRef,
    dir: PathBuf,
    tag: String,
    compress: bool,
    cmp: Cmp,
    arena: Vec<u8>,
    slots: Vec<(usize, usize)>,
    runs: std::collections::VecDeque<Spool>,
    next_round: Vec<Spool>,
    pushed: u64,
    in_buf_dups: u64,
    /// Wrapped in `Mutex` solely so `SorterMerge: Sync` (for `&Ctx` across `.await`); accessed
    /// lock-free via `into_inner` under `&mut self`.
    active: Option<std::sync::Mutex<ActiveMerge>>,
    failed: bool,
    done: bool,
}

impl SorterMerge {
    fn fail(&mut self) {
        self.failed = true;
        self.active = None;
        self.runs.clear();
        self.next_round.clear();
        self.arena.clear();
        self.slots.clear();
    }

    fn finish_final(&mut self) -> Result<Sorted> {
        let mut all_runs = std::mem::take(&mut self.next_round);
        all_runs.extend(self.runs.drain(..));
        let (arena, cmp) = (&self.arena, self.cmp);
        self.slots
            .sort_by(|a, b| cmp(&arena[a.0..a.0 + a.1], &arena[b.0..b.0 + b.1]));
        let mut readers = Vec::with_capacity(all_runs.len());
        for run in &all_runs {
            readers.push(run.reader()?);
        }
        Sorted::from_parts(
            self.cmp,
            std::mem::take(&mut self.arena),
            std::mem::take(&mut self.slots),
            readers,
            all_runs,
            self.pushed,
            self.in_buf_dups,
        )
    }

    fn start_next_batch(&mut self) -> Result<()> {
        if self.runs.len() < 2 {
            self.next_round.extend(self.runs.drain(..));
            self.runs = std::collections::VecDeque::from(std::mem::take(&mut self.next_round));
        }
        let excess = self.runs.len() + self.next_round.len() - MAX_MERGE_WAYS;
        let batch_len = (excess + 1).min(MAX_MERGE_WAYS).min(self.runs.len());
        let batch: Vec<Spool> = self.runs.drain(..batch_len).collect();
        let mut readers = Vec::with_capacity(batch.len());
        let mut total = 0u64;
        for run in &batch {
            total = total.saturating_add(run.records());
            readers.push(run.reader()?);
        }
        let merged = Sorted::from_parts(self.cmp, Vec::new(), Vec::new(), readers, batch, total, 0)?;
        let path = self.dir.join(temp_name(&self.tag));
        let writer = SpoolWriter::create(&self.fs, path, self.compress)?;
        self.active = Some(std::sync::Mutex::new(ActiveMerge { merged, writer }));
        Ok(())
    }

    /// Runs at most `max_records` of intermediate run merging. Returns `Ok(None)` while more
    /// intermediate merging remains, or `Ok(Some(sorted))` once the final merge stream is ready.
    pub fn step(&mut self, max_records: usize) -> Result<Option<Sorted>> {
        if self.failed {
            return super::misuse("sorter merge failed on an earlier step");
        }
        if self.done {
            return super::misuse("sorter merge already finished");
        }
        if self.active.is_none() {
            if self.runs.len() + self.next_round.len() <= MAX_MERGE_WAYS {
                return match self.finish_final() {
                    Ok(sorted) => {
                        self.done = true;
                        Ok(Some(sorted))
                    }
                    Err(e) => {
                        self.fail();
                        Err(e)
                    }
                };
            }
            if let Err(e) = self.start_next_batch() {
                self.fail();
                return Err(e);
            }
        }

        let Some(active_mtx) = self.active.take() else {
            self.fail();
            return super::misuse("active merge missing");
        };
        let mut act = active_mtx
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let budget = max_records.max(1);
        for _ in 0..budget {
            let next = match act.merged.pull() {
                Ok(n) => n,
                Err(e) => {
                    self.fail();
                    return Err(e);
                }
            };
            match next {
                Some(rec) => {
                    if let Err(e) = act.writer.push(rec) {
                        self.fail();
                        return Err(e);
                    }
                }
                None => {
                    let new_spool = match act.writer.finish() {
                        Ok(s) => s,
                        Err(e) => {
                            self.fail();
                            return Err(e);
                        }
                    };
                    self.next_round.push(new_spool);
                    return Ok(None);
                }
            }
        }
        self.active = Some(std::sync::Mutex::new(act));
        Ok(None)
    }
}

/// The merged output of a [`Sorter`].
pub struct Sorted {
    cmp: Cmp,
    /// The last buffer, sorted in memory: the newest way of the merge.
    arena: Vec<u8>,
    slots: Vec<(usize, usize)>,
    slot_at: usize,
    readers: Vec<Option<SpoolReader>>,
    runs: Vec<Option<Spool>>,
    /// The next record of each way (spilled runs oldest first, then the memory buffer).
    heads: Vec<Vec<u8>>,
    live: Vec<bool>,
    /// A binary min-heap of ways by their head, ties to the older way.
    heap: Vec<usize>,
    cur: Vec<u8>,
    total: u64,
    spilled_runs: usize,
    spilled_bytes: u64,
    in_buf_dups: u64,
}

impl Sorted {
    fn from_parts(
        cmp: Cmp,
        arena: Vec<u8>,
        slots: Vec<(usize, usize)>,
        readers: Vec<SpoolReader>,
        runs: Vec<Spool>,
        total: u64,
        in_buf_dups: u64,
    ) -> Result<Sorted> {
        let spilled_runs = runs.len();
        let spilled_bytes: u64 = runs.iter().map(Spool::bytes).sum();
        let ways = readers.len() + usize::from(!slots.is_empty());
        let mut s = Sorted {
            cmp,
            arena,
            slots,
            slot_at: 0,
            readers: readers.into_iter().map(Some).collect(),
            runs: runs.into_iter().map(Some).collect(),
            heads: vec![Vec::new(); ways],
            live: vec![false; ways],
            heap: Vec::with_capacity(ways),
            cur: Vec::new(),
            total,
            spilled_runs,
            spilled_bytes,
            in_buf_dups,
        };
        for way in 0..ways {
            if s.refill(way)? {
                s.heap.push(way);
            }
        }
        for i in (0..s.heap.len() / 2).rev() {
            s.sift_down(i);
        }
        Ok(s)
    }
    /// Records in all.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Number of spilled run files created before merging.
    pub fn spilled_runs(&self) -> usize {
        self.spilled_runs
    }

    /// Initial total bytes of spilled run files before merging.
    pub fn spilled_bytes(&self) -> u64 {
        self.spilled_bytes
    }

    /// Duplicates collapsed inside sort buffers before spilling.
    pub fn in_buf_dups(&self) -> u64 {
        self.in_buf_dups
    }

    /// Loads way `way`'s next record into its head; false at its end.
    fn refill(&mut self, way: usize) -> Result<bool> {
        let head = &mut self.heads[way];
        head.clear();
        let got = if let Some(slot) = self.readers.get_mut(way) {
            match slot.as_mut().map(SpoolReader::pull).transpose()?.flatten() {
                Some(rec) => {
                    head.extend_from_slice(rec);
                    true
                }
                None => {
                    *slot = None;
                    if let Some(run) = self.runs.get_mut(way)
                        && run.as_mut().is_some_and(Spool::try_unlink)
                    {
                        *run = None;
                    }
                    false
                }
            }
        } else if let Some((at, len)) = self.slots.get(self.slot_at) {
            head.extend_from_slice(&self.arena[*at..*at + *len]);
            self.slot_at += 1;
            true
        } else {
            self.arena = Vec::new();
            self.slots = Vec::new();
            false
        };
        self.live[way] = got;
        Ok(got)
    }

    fn less(&self, a: usize, b: usize) -> bool {
        (self.cmp)(&self.heads[a], &self.heads[b]).then(a.cmp(&b)) == Ordering::Less
    }

    fn sift_down(&mut self, mut i: usize) {
        loop {
            let (l, r) = (2 * i + 1, 2 * i + 2);
            let mut min = i;
            if l < self.heap.len() && self.less(self.heap[l], self.heap[min]) {
                min = l;
            }
            if r < self.heap.len() && self.less(self.heap[r], self.heap[min]) {
                min = r;
            }
            if min == i {
                return;
            }
            self.heap.swap(i, min);
            i = min;
        }
    }

    /// The next record in order, `None` at the end. The slice is valid until the next call.
    pub fn pull(&mut self) -> Result<Option<&[u8]>> {
        let Some(&way) = self.heap.first() else {
            return Ok(None);
        };
        std::mem::swap(&mut self.cur, &mut self.heads[way]);
        if !self.refill(way)? {
            let last = self.heap.len() - 1;
            self.heap.swap(0, last);
            self.heap.pop();
        }
        if !self.heap.is_empty() {
            self.sift_down(0);
        }
        Ok(Some(&self.cur))
    }
}

#[cfg(test)]
mod tests {
    use super::super::fs::{Fs, MemFs};
    use super::*;

    fn fs() -> (FsRef, MemFs, PathBuf) {
        let mem = MemFs::new();
        let dir = PathBuf::from("/staging");
        mem.create_dir_all(&dir).unwrap();
        (Arc::new(mem.clone()), mem, dir)
    }

    fn by_first_four(a: &[u8], b: &[u8]) -> Ordering {
        a[..4].cmp(&b[..4])
    }

    #[test]
    fn a_spool_reads_back_what_was_pushed_and_removes_its_file() {
        let (fs, mem, dir) = fs();
        let mut w = SpoolWriter::create(&fs, dir.join("a.tmp"), true).unwrap();
        let recs: Vec<Vec<u8>> = (0..20_000u32)
            .map(|i| format!("record number {i} {}", "x".repeat((i % 40) as usize)).into_bytes())
            .collect();
        for r in &recs {
            w.push(r).unwrap();
        }
        w.push(b"").unwrap();
        let spool = w.finish().unwrap();
        assert_eq!(spool.records(), 20_001);
        for _ in 0..2 {
            let mut rd = spool.reader().unwrap();
            for r in &recs {
                assert_eq!(rd.pull().unwrap().unwrap(), &r[..]);
            }
            assert_eq!(rd.pull().unwrap().unwrap(), b"");
            assert!(rd.pull().unwrap().is_none());
        }
        assert_eq!(mem.files().len(), 1);
        drop(spool);
        assert!(mem.files().is_empty());
    }

    #[test]
    fn an_unfinished_spool_leaves_no_file() {
        let (fs, mem, dir) = fs();
        let mut w = SpoolWriter::create(&fs, dir.join("b.tmp"), false).unwrap();
        w.push(b"abc").unwrap();
        drop(w);
        assert!(mem.files().is_empty());
    }

    #[test]
    fn the_sorter_orders_across_spilled_runs_and_is_stable() {
        let (fs, mem, dir) = fs();
        // A budget of one frame forces many runs.
        let mut s = Sorter::new(&fs, &dir, "t", 1, by_first_four);
        let n = 30_000u32;
        let mut want: Vec<(u32, u32)> = Vec::new();
        for i in 0..n {
            // Many equal keys: the payload after the key records the input order.
            let key = i.wrapping_mul(2_654_435_761) % 500;
            let mut rec = key.to_be_bytes().to_vec();
            rec.extend_from_slice(&i.to_be_bytes());
            s.push(&rec).unwrap();
            want.push((key, i));
        }
        assert!(s.spilled_runs() > 3, "{} runs", s.spilled_runs());
        want.sort();
        let mut out = s.finish().unwrap();
        assert_eq!(out.total(), u64::from(n));
        for (key, i) in want {
            let rec = out.pull().unwrap().unwrap();
            assert_eq!(rec[..4], key.to_be_bytes());
            assert_eq!(rec[4..], i.to_be_bytes());
        }
        assert!(out.pull().unwrap().is_none());
        drop(out);
        assert!(mem.files().is_empty(), "runs are unlinked with the output");
    }

    #[test]
    fn spool_writer_unlinks_staging_file_on_flush_failure() {
        struct FailFlushWrite;
        impl FileWrite for FailFlushWrite {
            fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
                Ok(())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("injected flush failure"))
            }
            fn sync(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let (fs, mem, dir) = fs();
        let path = dir.join("flush-fail.tmp");
        let mut w = SpoolWriter::create(&fs, path.clone(), false).unwrap();
        assert!(mem.files().contains(&path));
        // Replace the writer handle with one whose `write_all` succeeds and `flush` fails so
        // `finish()` passes `cut()` and specifically exercises the `out.flush()?` error path.
        w.out = Some(Box::new(FailFlushWrite));
        w.push(b"payload").unwrap();
        assert!(w.finish().is_err());
        assert!(
            mem.files().is_empty(),
            "SpoolWriter::finish must unlink staging file when out.flush() fails"
        );
    }

    #[test]
    fn sorter_resumable_merge_steps_and_drop_cleanup_over_64_runs() {
        let (fs, mem, dir) = fs();
        let mut s = Sorter::new(&fs, &dir, "resumable", 1, by_first_four);
        let mut i = 0u32;
        while s.spilled_runs() <= MAX_MERGE_WAYS + 3 {
            let mut rec = vec![(i & 0xff) as u8; 2048];
            rec[..4].copy_from_slice(&(i % 100).to_be_bytes());
            s.push(&rec).unwrap();
            i += 1;
        }
        let mut merge = s.into_merge().unwrap();
        // Step with a small record budget so merging yields mid-pass.
        assert!(merge.step(5).unwrap().is_none());
        assert!(!mem.files().is_empty());
        // Dropping mid-merge must unlink every input and in-progress staging spool.
        drop(merge);
        assert!(
            mem.files().is_empty(),
            "dropping SorterMerge mid-pass must leave zero staging files"
        );
    }

    #[test]
    fn sorter_multi_pass_merge_over_64_runs_is_stable_and_cleans_staging() {
        let (fs, mem, dir) = fs();
        // Budget of 1 byte forces one spilled run per ~64 KiB frame; push enough larger records
        // to exceed `MAX_MERGE_WAYS` (64) and exercise intermediate merge passes.
        let mut s = Sorter::new(&fs, &dir, "many", 1, by_first_four);
        let mut want: Vec<(u32, u32)> = Vec::new();
        let mut i = 0u32;
        while s.spilled_runs() <= MAX_MERGE_WAYS + 10 {
            let key = i.wrapping_mul(2_654_435_761) % 300;
            let mut rec = Vec::with_capacity(2048);
            rec.extend_from_slice(&key.to_be_bytes());
            rec.extend_from_slice(&i.to_be_bytes());
            rec.resize(2048, (i & 0xff) as u8);
            s.push(&rec).unwrap();
            want.push((key, i));
            i += 1;
        }
        assert!(
            s.spilled_runs() > MAX_MERGE_WAYS,
            "expected > {MAX_MERGE_WAYS} runs, got {}",
            s.spilled_runs()
        );
        want.sort();
        let mut out = s.finish().unwrap();
        assert_eq!(out.total(), want.len() as u64);
        for (key, idx) in want {
            let rec = out.pull().unwrap().unwrap();
            assert_eq!(rec[..4], key.to_be_bytes());
            assert_eq!(rec[4..8], idx.to_be_bytes());
        }
        assert!(out.pull().unwrap().is_none());
        drop(out);
        assert!(
            mem.files().is_empty(),
            "all initial and intermediate merge spools must be unlinked"
        );
    }

    #[test]
    fn a_small_input_never_touches_the_disk() {
        let (fs, mem, dir) = fs();
        let mut s = Sorter::new(&fs, &dir, "t", 1 << 20, by_first_four);
        for k in [5u32, 1, 3] {
            s.push(&k.to_be_bytes()).unwrap();
        }
        assert_eq!(mem.calls(), 1, "only the directory was created");
        let mut out = s.finish().unwrap();
        let mut got = Vec::new();
        while let Some(r) = out.pull().unwrap() {
            got.push(u32::from_be_bytes([r[0], r[1], r[2], r[3]]));
        }
        assert_eq!(got, vec![1, 3, 5]);
        let empty = Sorter::new(&fs, &dir, "t", 1 << 20, by_first_four);
        assert!(empty.is_empty());
        assert!(empty.finish().unwrap().pull().unwrap().is_none());
    }

    #[test]
    fn a_full_disk_fails_the_sort_and_leaves_no_file() {
        let (fs, mem, dir) = fs();
        mem.set_quota(Some(4096));
        let mut s = Sorter::new(&fs, &dir, "t", 1, by_first_four);
        let mut failed = false;
        for i in 0..200_000u32 {
            // Bytes that do not compress, so the runs really take the space.
            let mut rec = i.to_be_bytes().to_vec();
            rec.extend_from_slice(blake3::hash(&i.to_le_bytes()).as_bytes());
            if s.push(&rec).is_err() {
                failed = true;
                break;
            }
        }
        assert!(failed);
        drop(s);
        assert!(mem.files().is_empty());
    }

    #[test]
    fn a_damaged_run_is_an_error() {
        let (fs, mem, dir) = fs();
        let mut w = SpoolWriter::create(&fs, dir.join("c.tmp"), false).unwrap();
        for i in 0..100u32 {
            w.push(&i.to_be_bytes()).unwrap();
        }
        let spool = w.finish().unwrap();
        let path = dir.join("c.tmp");
        let mut bytes = mem.read(&path).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xff;
        mem.overwrite(&path, &bytes);
        let mut rd = spool.reader().unwrap();
        assert!(rd.pull().is_err());
    }

    #[test]
    fn failed_flush_unlinks_spool() {
        use super::super::fs::{FileRead, Fs};
        use std::io;

        struct FailFlushWriter(Box<dyn FileWrite>);
        impl FileWrite for FailFlushWriter {
            fn write_all(&mut self, b: &[u8]) -> io::Result<()> {
                self.0.write_all(b)
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::new(io::ErrorKind::StorageFull, "injected flush error"))
            }
            fn sync(&mut self) -> io::Result<()> {
                self.0.sync()
            }
        }
        #[derive(Debug)]
        struct FailFlushFs(MemFs);
        impl Fs for FailFlushFs {
            fn create(&self, path: &Path) -> io::Result<Box<dyn FileWrite>> {
                Ok(Box::new(FailFlushWriter(self.0.create(path)?)))
            }
            fn open(&self, path: &Path) -> io::Result<Arc<dyn FileRead>> {
                self.0.open(path)
            }
            fn file_len(&self, path: &Path) -> io::Result<Option<u64>> {
                self.0.file_len(path)
            }
            fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
                self.0.rename(from, to)
            }
            fn unlink(&self, path: &Path) -> io::Result<()> {
                self.0.unlink(path)
            }
            fn create_dir_all(&self, path: &Path) -> io::Result<()> {
                self.0.create_dir_all(path)
            }
            fn remove_dir(&self, path: &Path) -> io::Result<()> {
                self.0.remove_dir(path)
            }
            fn list(&self, path: &Path) -> io::Result<Vec<String>> {
                self.0.list(path)
            }
            fn sync_dir(&self, path: &Path) -> io::Result<()> {
                self.0.sync_dir(path)
            }
        }

        let mem = MemFs::new();
        let dir = PathBuf::from("/s");
        mem.create_dir_all(&dir).unwrap();
        let fs: FsRef = Arc::new(FailFlushFs(mem.clone()));
        let mut w = SpoolWriter::create(&fs, dir.join("fail.tmp"), false).unwrap();
        w.push(b"hello").unwrap();
        assert!(w.finish().is_err());
        assert!(
            mem.files().is_empty(),
            "partial spool must be unlinked on flush failure"
        );
    }

    #[test]
    fn sorted_unlinks_exhausted_runs_before_end() {
        let (fs, mem, dir) = fs();
        let mut s = Sorter::new(&fs, &dir, "t", 1, by_first_four);
        // Push three disjoint runs in increasing ranges; each run spills at 64 KiB budget.
        for batch in 0u32..3 {
            let base = batch * 4000;
            for j in 0..4000u32 {
                let mut rec = (base + j).to_be_bytes().to_vec();
                rec.extend_from_slice(&[0x55u8; 32]);
                s.push(&rec).unwrap();
            }
        }
        let runs_before = mem.files().len();
        assert!(
            runs_before >= 2,
            "expected multiple spilled runs, got {runs_before}"
        );
        let mut out = s.finish().unwrap();
        // Drain half the records: at least the earliest run must already be unlinked.
        for _ in 0..6000 {
            assert!(out.pull().unwrap().is_some());
        }
        assert!(
            mem.files().len() < runs_before,
            "exhausted runs should unlink early: before={runs_before}, now={}",
            mem.files().len()
        );
        while out.pull().unwrap().is_some() {}
        assert!(mem.files().is_empty());
    }

    #[test]
    fn sorted_retains_spool_for_drop_cleanup_after_transient_unlink_failure() {
        use super::super::fs::{Fault, Op as FsOp};

        let (fs, mem, dir) = fs();
        let mut s = Sorter::new(&fs, &dir, "t", 1, by_first_four);
        for batch in 0u32..3 {
            let base = batch * 4000;
            for j in 0..4000u32 {
                let mut rec = (base + j).to_be_bytes().to_vec();
                rec.extend_from_slice(&[0x55u8; 32]);
                s.push(&rec).unwrap();
            }
        }
        assert!(mem.files().len() >= 2);
        let mut out = s.finish().unwrap();
        // Fail the first early unlink at EOF transiently; subsequent unlinks succeed.
        mem.count_only(&[FsOp::Unlink]);
        mem.fail_at(0, Fault::Device);
        while out.pull().unwrap().is_some() {}
        assert_eq!(
            mem.files().len(),
            1,
            "failed early unlink leaves only the failed spool until drop"
        );
        mem.heal();
        drop(out);
        assert!(
            mem.files().is_empty(),
            "dropping Sorted must clean up the previously failed spool once FS recovers"
        );
    }

    #[test]
    fn sorter_merge_rejects_steps_after_completion() {
        let (fs, _mem, dir) = fs();
        let mut s = Sorter::new(&fs, &dir, "done", 1 << 20, by_first_four);
        s.push(&7u32.to_be_bytes()).unwrap();
        let mut merge = s.into_merge().unwrap();
        let mut sorted = merge.step(10).unwrap().expect("single-run merge finishes");
        assert_eq!(sorted.total(), 1);
        assert!(sorted.pull().unwrap().is_some());
        assert!(sorted.pull().unwrap().is_none());
        assert!(
            merge.step(10).is_err(),
            "subsequent step after completion must fail closed"
        );
    }
}
