//! Compact file-backed build working state (issue #16, decision 0003): replaces the key-scale
//! SQLite scratch tables (`bundle_build_keys`, `bundle_build_fresh`, `bundle_build_ops`,
//! `bundle_build_base`, `bundle_build_ip_runs`) with bounded-memory in-RAM buffers that spill to
//! front-coded, DEFLATE-compressed `PKKV0001` / spool files under `staging/` on the key registry's
//! filesystem.
//!
//! - Small routine incremental builds stay entirely in RAM (0 bytes of build scratch disk).
//! - Fresh builds stream compiled keys straight into a `PKKV0001` base file while tracking a
//!   per-part shard histogram and a bounded [`AncestorWindow`] (≤ 254 entries) in RAM. Shard
//!   planning updates an in-RAM 256-entry provisional map with zero disk I/O, and commit adopts
//!   the sealed file directly via atomic rename when the cold part is not dropped.
//! - A full build reads the head's keys from the head itself, beside the feeds' keys in the work
//!   files ([`ChangedKeys`]).
//! - Ops that come in key order go to one file, however many there are ([`OpStage`]).
//! - Full and dense incremental builds keep ops in compact binary form without `bundle_id` or
//!   redundant `hash128`, maintaining exact shard/touch/rich aggregates in RAM.
//! - Every temporary file uses the `keyset-scratch` prefix under `reg.staging()` so start-up
//!   sweeps any file left by a crash and dropping the build's work unlinks every file immediately.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result, anyhow, bail};
use picket_bundle::Value;
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::writer::KeyChange;
use picket_rules::compile::Part;

use super::super::build::PROVISIONAL;
use super::files::IT;
use super::scratch::WorkDb;
use super::{ChangedPage, Op, ShardOps, TouchedKeys};
use crate::store::codec::{Reader, put_bytes, put_var, unzigzag, zigzag};
use crate::store::control::Temp;
use crate::store::fs::FsRef;
use crate::store::keys::{Counts, KeyRec, KeySetView, KeyWalk, RICH, decode_rec, encode_rec};
use crate::store::kv::{KvCursor, KvFile, KvKind, KvMeta, KvWriter};
use crate::store::sort::{Sorted, Sorter, Spool, SpoolReader, SpoolWriter, temp_name};
use crate::store::{StoreError, corrupt};

/// Prefix shared by every disposable build scratch file (SQLite work DB and file-backed spills)
/// so start-up cleanup removes all of them uniformly.
pub(crate) const PREFIX: &str = "keyset-scratch";

/// What a build keeps in memory of each kind before it spills to compressed files.
#[derive(Clone, Copy, Debug)]
pub struct SpillLimits {
    /// Bytes of changed keys.
    pub changed_bytes: usize,
    /// Bytes of incremental and full ops.
    pub ops_bytes: usize,
    /// Staged IP runs, before a shard is spilled.
    pub ip_runs: usize,
    /// Bytes of a re-rank's ranks.
    pub rank_bytes: usize,
}

impl Default for SpillLimits {
    fn default() -> Self {
        Self {
            changed_bytes: 8 << 20,
            ops_bytes: 2 << 20,
            ip_runs: 65_536,
            rank_bytes: 8 << 20,
        }
    }
}
/// Keys of the head a page of changed keys passes over at most before it ends.
pub(super) const HEAD_SKIP_MAX: usize = 50_000;
/// Minimum equal-tier tail length before contiguous size-tiered compaction merges runs.
const TIER_MERGE_MIN: usize = 4;
/// Hard ceiling on unmerged runs; irregular sizes above this merge their smallest adjacent pair.
const MAX_OPEN_RUNS: usize = 12;
/// Maximum simultaneous per-shard spool writers for `FreshStage::shard_keys` / `OpStage::shard_changes`.
const MAX_SHARD_SPOOL_WRITERS: usize = 16;
/// Maximum simultaneous per-shard spool writers per walk in `BaseSpools::prefetch`.
const MAX_BASE_SPOOL_WRITERS: usize = 32;
/// Minimum total ops before `OpStage::shard_changes` builds windowed per-shard spools.
const OP_SHARD_SPOOL_MIN_ROWS: u64 = 4096;
/// Maximum distinct rich values tracked in RAM per stage before falling back to an external
/// sorted pass on query.
const DEFAULT_RICH_MAP_LIMIT: usize = 65_536;
/// External sorter RAM budget when rich-value tracking overflows `rich_limit`.
const RICH_SORT_BYTES: usize = 2 << 20;
/// Hard ceiling on resident Bloom filter bytes across spilled scratch runs per stage.
const DEFAULT_SCRATCH_FILTER_BUDGET: u64 = 4 << 20;

/// Picks a contiguous range `[start..end]` of runs to compact for O(log N) tiered write
/// amplification while strictly preserving oldest-to-newest order across all runs.
fn pick_tiered_merge_range(sizes: &[u64]) -> Option<(usize, usize)> {
    let n = sizes.len();
    if n >= TIER_MERGE_MIN {
        let start = n - TIER_MERGE_MIN;
        if sizes[start] <= sizes[n - 1].saturating_mul(2).max(1) {
            return Some((start, n));
        }
    }
    if n >= MAX_OPEN_RUNS {
        let mut best_i = 0usize;
        let mut best_sum = u64::MAX;
        for i in 0..(n - 1) {
            let sum = sizes[i].saturating_add(sizes[i + 1]);
            if sum < best_sum {
                best_sum = sum;
                best_i = i;
            }
        }
        return Some((best_i, best_i + 2));
    }
    None
}

const TIERS: [&str; 3] = ["hot", "cold", "auto"];

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn part_idx(p: Part) -> usize {
    match p {
        Part::Hot => 0,
        Part::Cold => 1,
    }
}

/// True when `ancestor` could still be a strict dotted ancestor of `key` or of any
/// lexicographically greater key. In ASCII, `'-'` (0x2D) sorts before `'.'` (0x2E), so
/// `"com.a-b"` lies between `"com.a"` and `"com.a.z"`; `"com.a"` can only be evicted once keys
/// reach `"com.a/"` (`0x2F`).
pub(crate) fn is_potential_ancestor(ancestor: &str, key: &str) -> bool {
    key.starts_with(ancestor) && key.as_bytes().get(ancestor.len()).is_none_or(|&b| b <= b'.')
}

/// Result of querying an [`AncestorWindow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WindowLookup<V> {
    Hit(V),
    Absent,
    OutOfWindow,
}

/// Bounded open-prefix window answering ancestor `kept()` queries in O(log depth) RAM during
/// strictly ascending key passes without touching disk. Every retained entry is a strict byte
/// prefix of the next entry above it, so length is bounded by the longest key (≤ 254 entries).
#[derive(Debug)]
pub(crate) struct AncestorWindow<V> {
    entries: Vec<(String, V)>,
    last_key: Option<String>,
    valid: bool,
}

impl<V: Copy> Default for AncestorWindow<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: Copy> AncestorWindow<V> {
    pub(crate) fn new() -> Self {
        AncestorWindow {
            entries: Vec::new(),
            last_key: None,
            valid: true,
        }
    }

    pub(crate) fn invalidate(&mut self) {
        self.valid = false;
        self.entries.clear();
        self.last_key = None;
    }

    pub(crate) fn advance(&mut self, key: &str) {
        if !self.valid {
            return;
        }
        if self.last_key.as_deref().is_some_and(|prev| key <= prev) {
            self.invalidate();
            return;
        }
        while let Some((top, _)) = self.entries.last() {
            if is_potential_ancestor(top, key) {
                break;
            }
            self.entries.pop();
        }
        self.last_key = Some(key.to_string());
    }

    pub(crate) fn push(&mut self, key: &str, val: V) {
        self.advance(key);
        if self.valid {
            self.entries.push((key.to_string(), val));
        }
    }

    pub(crate) fn lookup(&self, key: &str) -> WindowLookup<V> {
        if !self.valid {
            return WindowLookup::OutOfWindow;
        }
        let Some(last) = self.last_key.as_deref() else {
            return WindowLookup::Absent;
        };
        if key > last {
            return WindowLookup::Absent;
        }
        if !is_potential_ancestor(key, last) {
            return WindowLookup::OutOfWindow;
        }
        match self.entries.binary_search_by(|(k, _)| k.as_str().cmp(key)) {
            Ok(i) => WindowLookup::Hit(self.entries[i].1),
            Err(_) => WindowLookup::Absent,
        }
    }

    pub(crate) fn is_strictly_after_last(&self, key: &str) -> bool {
        self.valid && self.last_key.as_deref().is_none_or(|last| key > last)
    }
}

// --- TempKv ------------------------------------------------------------------------------------

/// An open temporary `PKKV0001` file under `staging/`. Field order guarantees the file handle is
/// closed before `Temp::drop` unlinks the path.
struct TempKv {
    file: Option<Arc<KvFile>>,
    meta: KvMeta,
    bounds: Option<(Vec<u8>, Vec<u8>)>,
    tmp: Temp,
}

impl TempKv {
    fn open(fs: &FsRef, tmp: Temp, meta: KvMeta, bounds: Option<(Vec<u8>, Vec<u8>)>) -> Result<TempKv> {
        let file = KvFile::open(fs, tmp.path(), None)?;
        Ok(TempKv {
            file: Some(file),
            meta,
            bounds,
            tmp,
        })
    }

    fn file(&self) -> Result<&Arc<KvFile>> {
        self.file
            .as_ref()
            .ok_or_else(|| anyhow!("temporary key-set file already taken"))
    }

    fn in_bounds(&self, key: &[u8]) -> bool {
        match &self.bounds {
            Some((lo, hi)) => key >= lo.as_slice() && key <= hi.as_slice(),
            None => self.meta.records > 0,
        }
    }

    fn into_temp(mut self) -> (Temp, KvMeta) {
        self.file = None;
        (self.tmp, self.meta)
    }
}

fn loaded_filter_bytes(runs: &[TempKv]) -> u64 {
    runs.iter()
        .filter_map(|r| r.file.as_ref())
        .filter(|f| f.has_filter_loaded())
        .map(|f| f.filter_ram_bytes())
        .sum()
}

/// Point-probes spilled runs with O(1) key-range pruning and at most `filter_budget` bytes of
/// resident Bloom filters. A run whose filter doesn't fit beside those already loaded is looked up
/// without it, through its few cached blocks. No filter is evicted for another: runs with
/// overlapping ranges would then reload their filters on almost every key (#1727).
fn probe_runs(
    runs: &[TempKv],
    key: &[u8],
    filter_budget: u64,
    newest_first: bool,
) -> Result<Option<Option<Vec<u8>>>> {
    let n = runs.len();
    for step in 0..n {
        let idx = if newest_first { n - 1 - step } else { step };
        let run = &runs[idx];
        if !run.in_bounds(key) {
            continue;
        }
        let f = run.file()?;
        let use_filter = f.has_filter_loaded()
            || loaded_filter_bytes(runs).saturating_add(f.filter_ram_bytes()) <= filter_budget;
        let hit = if use_filter {
            f.get(key)?
        } else {
            f.get_after_filter(key)?
        };
        if hit.is_some() {
            return Ok(hit);
        }
    }
    Ok(None)
}

fn scratch_temp(fs: &FsRef, staging: &Path, sub: &str) -> Result<Temp> {
    fs.create_dir_all(staging)?;
    let tag = format!("{PREFIX}-{sub}");
    Ok(Temp::at(fs, staging.join(temp_name(&tag))))
}

// --- ChangedKeys -------------------------------------------------------------------------------

struct ChangedScan {
    last_after: String,
    cursors: Vec<KvCursor>,
    head: Option<HeadScan>,
}

/// The head's keys that are changed keys: they are read from it, not copied.
struct HeadSeed {
    view: Arc<KeySetView>,
    /// Only its auto keys.
    auto_only: bool,
}

impl HeadSeed {
    fn takes(&self, rec: &KeyRec) -> bool {
        !self.auto_only || rec.tier.as_deref() == Some(IT)
    }
}

/// A walk over the head's keys, and the next one with whether it is a changed key.
struct HeadScan {
    walk: KeyWalk,
    next: Option<(String, bool)>,
}

impl HeadScan {
    /// The keys of `seed`'s head after `after`.
    fn after(seed: &HeadSeed, after: &str) -> crate::store::Result<HeadScan> {
        let mut scan = HeadScan {
            walk: seed.view.walk(after)?,
            next: None,
        };
        scan.advance(seed)?;
        if scan.key() == Some(after) {
            scan.advance(seed)?;
        }
        Ok(scan)
    }

    fn key(&self) -> Option<&str> {
        self.next.as_ref().map(|(k, _)| k.as_str())
    }

    /// Goes past the next key; returns whether it was a changed one.
    fn advance(&mut self, seed: &HeadSeed) -> crate::store::Result<bool> {
        let next = self.walk.pull()?.map(|(k, rec)| (k, seed.takes(&rec)));
        Ok(std::mem::replace(&mut self.next, next).is_some_and(|(_, changed)| changed))
    }
}

/// Makes a failed read of the head's files the build's error ([`super::files`]).
type HeadErr<'a> = &'a dyn Fn(StoreError) -> anyhow::Error;

/// Compact replacement for `bundle_build_keys`: holds up to `mem_limit` bytes in a `BTreeSet`
/// (zero disk for routine builds) and spills sorted runs to compressed `KvFile`s for large builds.
/// A key can be in several runs, and in memory again: merges and ordered reads give it once.
struct ChangedKeys {
    head: Option<HeadSeed>,
    mem: BTreeSet<String>,
    mem_bytes: usize,
    mem_limit: usize,
    filter_budget: u64,
    runs: Vec<TempKv>,
    scan_cache: Option<ChangedScan>,
    #[cfg(test)]
    compacted_bytes: u64,
}

impl ChangedKeys {
    fn new(mem_limit: usize) -> ChangedKeys {
        ChangedKeys {
            head: None,
            mem: BTreeSet::new(),
            mem_bytes: 0,
            mem_limit,
            filter_budget: DEFAULT_SCRATCH_FILTER_BUDGET,
            runs: Vec::new(),
            scan_cache: None,
            #[cfg(test)]
            compacted_bytes: 0,
        }
    }

    /// Makes every key of `view` a changed key, or (`auto_only`) every auto key.
    fn add_head(&mut self, view: Arc<KeySetView>, auto_only: bool) {
        self.scan_cache = None;
        // A re-rank can come to compare every key: that takes in the auto ones.
        let auto_only = auto_only && self.head.as_ref().is_none_or(|h| h.auto_only);
        self.head = Some(HeadSeed { view, auto_only });
    }

    fn in_runs(&self, key: &str) -> Result<bool> {
        Ok(probe_runs(&self.runs, key.as_bytes(), self.filter_budget, false)?.is_some())
    }

    /// Adds `keys`, returning how many were not in memory. The spilled runs aren't asked: that is a
    /// lookup in every overlapping run for every key, where a repeated key costs one merge step.
    fn add(&mut self, fs: &FsRef, staging: &Path, keys: &[String]) -> Result<usize> {
        let mut added = 0usize;
        for k in keys {
            if self.mem.contains(k) {
                continue;
            }
            self.scan_cache = None;
            self.mem_bytes = self.mem_bytes.saturating_add(k.len() + 32);
            self.mem.insert(k.clone());
            added += 1;
            if self.mem_bytes >= self.mem_limit {
                self.flush_mem(fs, staging)?;
            }
        }
        Ok(added)
    }

    fn flush_mem(&mut self, fs: &FsRef, staging: &Path) -> Result<()> {
        if self.mem.is_empty() {
            return Ok(());
        }
        self.scan_cache = None;
        let tmp = scratch_temp(fs, staging, "keys")?;
        let mut w =
            KvWriter::create_with_hint(fs, tmp.path(), staging, KvKind::Base, Some(self.mem.len() as u64))?;
        for k in &self.mem {
            w.add(k.as_bytes(), Some(&[]))?;
        }
        let bounds = self
            .mem
            .first()
            .zip(self.mem.last())
            .map(|(lo, hi)| (lo.as_bytes().to_vec(), hi.as_bytes().to_vec()));
        let meta = w.finish_scratch()?;
        let run = TempKv::open(fs, tmp, meta, bounds)?;
        self.mem.clear();
        self.mem_bytes = 0;
        self.runs.push(run);
        self.maybe_compact(fs, staging)?;
        Ok(())
    }

    fn maybe_compact(&mut self, fs: &FsRef, staging: &Path) -> Result<()> {
        loop {
            let sizes: Vec<u64> = self.runs.iter().map(|r| r.meta.records).collect();
            let Some((start, end)) = pick_tiered_merge_range(&sizes) else {
                break;
            };
            self.merge_range(fs, staging, start, end)?;
        }
        Ok(())
    }

    fn merge_range(&mut self, fs: &FsRef, staging: &Path, start: usize, end: usize) -> Result<()> {
        if end <= start + 1 {
            return Ok(());
        }
        self.scan_cache = None;
        let tmp = scratch_temp(fs, staging, "keys")?;
        let hint: u64 = self.runs[start..end].iter().map(|r| r.meta.records).sum();
        let mut w = KvWriter::create_with_hint(fs, tmp.path(), staging, KvKind::Base, Some(hint))?;
        let mut cursors: Vec<KvCursor> = Vec::with_capacity(end - start);
        for run in &self.runs[start..end] {
            let mut c = run.file()?.cursor();
            if c.advance()? {
                cursors.push(c);
            }
        }
        let mut first: Option<Vec<u8>> = None;
        let mut last: Vec<u8> = Vec::new();
        let mut any = false;
        while let Some(min_idx) = min_cursor(&cursors) {
            let key = cursors[min_idx].key().unwrap_or(&[]).to_vec();
            if !any || key.as_slice() != last.as_slice() {
                w.add(&key, Some(&[]))?;
                if first.is_none() {
                    first = Some(key.clone());
                }
                last = key;
                any = true;
            }
            if !cursors[min_idx].advance()? {
                cursors.swap_remove(min_idx);
            }
        }
        drop(cursors);
        let meta = w.finish_scratch()?;
        #[cfg(test)]
        {
            self.compacted_bytes = self.compacted_bytes.saturating_add(meta.bytes);
        }
        let bounds = first.map(|lo| (lo, last));
        let merged = TempKv::open(fs, tmp, meta, bounds)?;
        self.runs.splice(start..end, [merged]);
        Ok(())
    }

    fn is_changed(&self, key: &str, head_err: HeadErr<'_>) -> Result<bool> {
        if self.mem.contains(key) || self.in_runs(key)? {
            return Ok(true);
        }
        match &self.head {
            Some(head) => Ok(head
                .view
                .get(key)
                .map_err(head_err)?
                .is_some_and(|rec| head.takes(&rec))),
            None => Ok(false),
        }
    }

    fn open_cursors_after(&self, after: &str) -> Result<Vec<KvCursor>> {
        let mut cursors = Vec::with_capacity(self.runs.len());
        let after_b = after.as_bytes();
        for run in &self.runs {
            let mut c = run.file()?.cursor();
            let mut ok = c.seek(after_b)?;
            if ok && c.key() == Some(after_b) {
                ok = c.advance()?;
            }
            if ok {
                cursors.push(c);
            }
        }
        Ok(cursors)
    }

    fn changed_after(&mut self, after: &str, limit: usize, head_err: HeadErr<'_>) -> Result<ChangedPage> {
        if self.runs.is_empty() && self.head.is_none() {
            let keys: Vec<String> = self
                .mem
                .range::<str, _>((Bound::Excluded(after), Bound::Unbounded))
                .take(limit)
                .cloned()
                .collect();
            let next = keys.last().filter(|_| keys.len() == limit).cloned();
            return Ok(ChangedPage { keys, next });
        }
        let (mut cursors, mut head) = match self.scan_cache.take() {
            Some(sc) if sc.last_after == after => (sc.cursors, sc.head),
            _ => {
                let head = self.head.as_ref().map(|seed| HeadScan::after(seed, after));
                (
                    self.open_cursors_after(after)?,
                    head.transpose().map_err(head_err)?,
                )
            }
        };
        let mut mem_it = self
            .mem
            .range::<str, _>((Bound::Excluded(after), Bound::Unbounded))
            .peekable();
        let mut keys = Vec::with_capacity(limit.min(4096));
        let mut skipped = 0usize;
        let next = loop {
            let disk_k = min_cursor(&cursors).and_then(|i| cursors[i].key());
            let mem_k = mem_it.peek().map(|k| k.as_bytes());
            let head_k = head.as_ref().and_then(HeadScan::key).map(str::as_bytes);
            let Some(min) = [disk_k, mem_k, head_k].into_iter().flatten().min() else {
                break None;
            };
            let key = utf8_key(min)?;
            let mut changed = advance_matching(&mut cursors, key.as_bytes())?;
            changed |= mem_it.next_if(|k| **k == key).is_some();
            if let (Some(h), Some(seed)) = (&mut head, &self.head)
                && h.key() == Some(&key)
            {
                changed |= h.advance(seed).map_err(head_err)?;
            }
            if changed {
                keys.push(key.clone());
            } else {
                skipped += 1;
            }
            if keys.len() >= limit || skipped >= HEAD_SKIP_MAX {
                break Some(key);
            }
        };
        if let Some(next) = &next {
            self.scan_cache = Some(ChangedScan {
                last_after: next.clone(),
                cursors,
                head,
            });
        }
        Ok(ChangedPage { keys, next })
    }

    fn release(&mut self) {
        self.head = None;
        self.scan_cache = None;
        self.mem.clear();
        self.mem_bytes = 0;
        self.runs.clear();
    }
}

/// Advances the cursors at `key`; returns whether there was one.
fn advance_matching(cursors: &mut Vec<KvCursor>, key: &[u8]) -> Result<bool> {
    let (mut i, mut any) = (0, false);
    while i < cursors.len() {
        if cursors[i].key() == Some(key) {
            any = true;
            if !cursors[i].advance()? {
                cursors.swap_remove(i);
                continue;
            }
        }
        i += 1;
    }
    Ok(any)
}

fn min_cursor(cursors: &[KvCursor]) -> Option<usize> {
    let mut best: Option<(usize, &[u8])> = None;
    for (i, c) in cursors.iter().enumerate() {
        let Some(k) = c.key() else { continue };
        if best.is_none_or(|(_, bk)| k < bk) {
            best = Some((i, k));
        }
    }
    best.map(|(i, _)| i)
}

fn utf8_key(bytes: &[u8]) -> Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| anyhow!("scratch key is not UTF-8"))
}

// --- FreshStage --------------------------------------------------------------------------------

/// Streaming fresh-build staging (`bundle_build_fresh` replacement): writes surviving keys once
/// into a `PKKV0001` base file, keeps provisional shard counts and renumber mappings in RAM, and
/// lets commit place the finished file directly without copying.
struct FreshStage {
    seed: u64,
    writer: Option<(Temp, KvWriter)>,
    runs: Vec<TempKv>,
    filter_budget: u64,
    first_key: Option<Vec<u8>>,
    last_key: Option<String>,
    window: AncestorWindow<(Part, u64)>,
    staged_counts: [BTreeMap<u32, i64>; 2],
    uniform_provisional: bool,
    non_edge_zero: bool,
    provisional_map: [[u32; 256]; 2],
    renumber_log: [Vec<(i64, i64, u32)>; 2],
    shard_spools: [BTreeMap<u32, Spool>; 2],
    consumed: bool,
    counts: Counts,
    total_rows: u64,
    buf: Vec<u8>,
    #[cfg(test)]
    base_scans: u64,
}

impl FreshStage {
    fn new(seed: u64) -> FreshStage {
        let mut provisional = [0u32; 256];
        for (i, slot) in provisional.iter_mut().enumerate() {
            *slot = PROVISIONAL + u32::try_from(i).unwrap_or(0);
        }
        FreshStage {
            seed,
            writer: None,
            runs: Vec::new(),
            filter_budget: DEFAULT_SCRATCH_FILTER_BUDGET,
            first_key: None,
            last_key: None,
            window: AncestorWindow::new(),
            staged_counts: [BTreeMap::new(), BTreeMap::new()],
            uniform_provisional: true,
            non_edge_zero: true,
            provisional_map: [provisional, provisional],
            renumber_log: [Vec::new(), Vec::new()],
            shard_spools: [BTreeMap::new(), BTreeMap::new()],
            consumed: false,
            counts: Counts::default(),
            total_rows: 0,
            buf: Vec::with_capacity(64),
            #[cfg(test)]
            base_scans: 0,
        }
    }

    fn finish_writer(&mut self, fs: &FsRef, staging: &Path) -> Result<()> {
        let bounds = self
            .first_key
            .take()
            .zip(self.last_key.take().map(String::into_bytes));
        if let Some((tmp, w)) = self.writer.take() {
            let meta = w.finish()?;
            if meta.records > 0 {
                self.runs.push(TempKv::open(fs, tmp, meta, bounds)?);
                self.maybe_compact(fs, staging)?;
            }
        }
        Ok(())
    }

    fn maybe_compact(&mut self, fs: &FsRef, staging: &Path) -> Result<()> {
        loop {
            let sizes: Vec<u64> = self.runs.iter().map(|r| r.meta.records).collect();
            let Some((start, end)) = pick_tiered_merge_range(&sizes) else {
                break;
            };
            self.merge_range(fs, staging, start, end)?;
        }
        Ok(())
    }

    fn merge_range(&mut self, fs: &FsRef, staging: &Path, start: usize, end: usize) -> Result<()> {
        if end <= start + 1 {
            return Ok(());
        }
        let tmp = scratch_temp(fs, staging, "fresh")?;
        let hint: u64 = self.runs[start..end].iter().map(|r| r.meta.records).sum();
        let mut w = KvWriter::create_with_hint(fs, tmp.path(), staging, KvKind::Base, Some(hint))?;
        let mut cursors: Vec<(usize, KvCursor)> = Vec::with_capacity(end - start);
        for (i, run) in self.runs[start..end].iter().enumerate() {
            let mut c = run.file()?.cursor();
            if c.advance()? {
                cursors.push((i, c));
            }
        }
        let mut first: Option<Vec<u8>> = None;
        let mut last: Vec<u8> = Vec::new();
        while let Some(best_key) = min_indexed_key(&cursors) {
            let key = best_key.to_vec();
            let mut chosen: Option<(usize, Vec<u8>)> = None;
            let mut idx = 0;
            while idx < cursors.len() {
                if cursors[idx].1.key() == Some(key.as_slice()) {
                    let run_idx = cursors[idx].0;
                    let val = cursors[idx].1.value().unwrap_or(&[]).to_vec();
                    if chosen.as_ref().is_none_or(|(g, _)| run_idx > *g) {
                        chosen = Some((run_idx, val));
                    }
                    if !cursors[idx].1.advance()? {
                        cursors.swap_remove(idx);
                        continue;
                    }
                }
                idx += 1;
            }
            if let Some((_, val)) = chosen {
                w.add(&key, Some(&val))?;
                if first.is_none() {
                    first = Some(key.clone());
                }
                last = key;
            }
        }
        drop(cursors);
        let meta = w.finish()?;
        let bounds = first.map(|lo| (lo, last));
        let merged = TempKv::open(fs, tmp, meta, bounds)?;
        self.runs.splice(start..end, [merged]);
        Ok(())
    }

    fn seal(&mut self, fs: &FsRef, staging: &Path) -> Result<()> {
        self.finish_writer(fs, staging)?;
        if self.runs.len() <= 1 {
            return Ok(());
        }
        self.merge_range(fs, staging, 0, self.runs.len())
    }

    fn contains_in_runs(&self, key: &str) -> Result<bool> {
        Ok(probe_runs(&self.runs, key.as_bytes(), self.filter_budget, false)?.is_some())
    }

    fn write(&mut self, fs: &FsRef, staging: &Path, ops: &[Op]) -> Result<()> {
        if self.consumed {
            bail!("fresh build stage was already consumed for commit");
        }
        self.shard_spools = [BTreeMap::new(), BTreeMap::new()];
        for o in ops {
            let Some((part, shard, value)) = o.new else {
                self.window.advance(&o.key);
                continue;
            };
            let kh = KeyHash::of(self.seed, o.key.as_bytes());
            let expected_prov = PROVISIONAL + u32::from(kh.dir_index());
            if shard != expected_prov {
                self.uniform_provisional = false;
            }
            if shard != 0 {
                self.non_edge_zero = false;
            }
            if !self.uniform_provisional && !self.non_edge_zero {
                bail!(
                    "fresh build received unexpected shard {shard} (expected provisional {expected_prov} or 0)"
                );
            }
            if !self.window.is_strictly_after_last(&o.key) {
                if self.last_key.as_deref() == Some(o.key.as_str()) {
                    bail!("duplicate key in fresh build stage: {}", o.key);
                }
                if self
                    .last_key
                    .as_deref()
                    .is_some_and(|prev| o.key.as_str() <= prev)
                {
                    self.finish_writer(fs, staging)?;
                }
                self.window.invalidate();
                if self.contains_in_runs(&o.key)? {
                    bail!("duplicate key in fresh build stage: {}", o.key);
                }
            }
            if self.writer.is_none() {
                let tmp = scratch_temp(fs, staging, "fresh")?;
                let w = KvWriter::create(fs, tmp.path(), staging, KvKind::Base)?;
                self.writer = Some((tmp, w));
            }
            let rec = KeyRec {
                part,
                value,
                tier: o.tier.clone(),
                rank_at: o.rank_at.clone(),
            };
            self.buf.clear();
            encode_rec(&rec, &mut self.buf);
            if let Some((_, w)) = self.writer.as_mut() {
                w.add(o.key.as_bytes(), Some(&self.buf))?;
            }
            if self.first_key.is_none() {
                self.first_key = Some(o.key.as_bytes().to_vec());
            }
            self.last_key = Some(o.key.clone());
            self.window.push(&o.key, (part, value));
            *self.staged_counts[part_idx(part)].entry(shard).or_insert(0) += 1;
            self.counts.count(part, value, true);
            self.total_rows += 1;
        }
        Ok(())
    }

    fn kept(&mut self, fs: &FsRef, staging: &Path, key: &str) -> Result<Option<(Part, u64)>> {
        match self.window.lookup(key) {
            WindowLookup::Hit(v) => return Ok(Some(v)),
            WindowLookup::Absent => return Ok(None),
            WindowLookup::OutOfWindow => {}
        }
        // Fallback for non-ancestor or post-invalidation lookups: flush open writer if needed and
        // probe existing runs with bounded filter RAM without merging/rewriting the whole stage.
        self.finish_writer(fs, staging)?;
        if let Some(Some(val)) = probe_runs(&self.runs, key.as_bytes(), self.filter_budget, true)? {
            let rec = decode_rec(&val)?;
            return Ok(Some((rec.part, rec.value)));
        }
        Ok(None)
    }

    fn staged_counts(&self, part: Part) -> Vec<(i64, i64)> {
        self.staged_counts[part_idx(part)]
            .iter()
            .filter(|(_, n)| **n > 0)
            .map(|(&s, &n)| (i64::from(s), n))
            .collect()
    }

    fn renumber_staged(&mut self, part: Part, from: i64, to: i64, shard: u32) {
        let pi = part_idx(part);
        self.shard_spools[pi].clear();
        let mut moved = 0i64;
        let to_move: Vec<u32> = self.staged_counts[pi]
            .keys()
            .copied()
            .filter(|&s| i64::from(s) >= from && i64::from(s) < to && s != shard)
            .collect();
        for old in to_move {
            if let Some(n) = self.staged_counts[pi].remove(&old) {
                moved += n;
            }
        }
        if moved > 0 {
            *self.staged_counts[pi].entry(shard).or_insert(0) += moved;
        }
        for slot in &mut self.provisional_map[pi] {
            let cur = i64::from(*slot);
            if cur >= from && cur < to {
                *slot = shard;
            }
        }
        self.renumber_log[pi].push((from, to, shard));
    }

    fn shard_of_key(&self, part: Part, key: &str) -> u32 {
        let pi = part_idx(part);
        if self.uniform_provisional {
            let idx = usize::from(KeyHash::of(self.seed, key.as_bytes()).dir_index());
            self.provisional_map[pi][idx]
        } else {
            apply_renumber_log(0, &self.renumber_log[pi])
        }
    }

    /// Populates a bounded window of per-shard front-coded compressed spools in one pass over the
    /// sealed fresh base (at most [`MAX_SHARD_SPOOL_WRITERS`] simultaneous writers per pass).
    fn populate_shard_spools(
        &mut self,
        fs: &FsRef,
        staging: &Path,
        part: Part,
        want: &BTreeSet<u32>,
    ) -> Result<()> {
        let pi = part_idx(part);
        let Some(run) = self.runs.first() else {
            return Ok(());
        };
        let file = run.file()?.clone();
        // Drop the previous window so peak spool disk never exceeds one window of shards.
        self.shard_spools[pi].clear();
        let mut target: BTreeSet<u32> = want.clone();
        if target.len() < MAX_SHARD_SPOOL_WRITERS
            && let Some(&first_want) = want.iter().next()
        {
            for (&s, &n) in &self.staged_counts[pi] {
                if n > 0 && s >= first_want {
                    target.insert(s);
                    if target.len() >= MAX_SHARD_SPOOL_WRITERS {
                        break;
                    }
                }
            }
        }
        let target_vec: Vec<u32> = target.into_iter().collect();
        fs.create_dir_all(staging)
            .map_err(StoreError::from)
            .map_err(StoreError::scratch)?;
        let tag = format!("{PREFIX}-fshard");
        for batch in target_vec.chunks(MAX_SHARD_SPOOL_WRITERS) {
            let mut writers: BTreeMap<u32, (SpoolWriter, Vec<u8>)> = BTreeMap::new();
            for &s in batch {
                let path = staging.join(temp_name(&tag));
                let sw = SpoolWriter::create(fs, path, true).map_err(StoreError::scratch)?;
                writers.insert(s, (sw, Vec::new()));
            }
            #[cfg(test)]
            {
                self.base_scans += 1;
            }
            let mut c = file.cursor();
            let mut buf = Vec::with_capacity(128);
            while c.advance()? {
                let rec = decode_rec(c.value().unwrap_or(&[]))?;
                if rec.part != part {
                    continue;
                }
                let kb = c.key().unwrap_or(&[]);
                let key = std::str::from_utf8(kb).map_err(|_| anyhow!("fresh staged key is not UTF-8"))?;
                let s = self.shard_of_key(part, key);
                if let Some((sw, last_key)) = writers.get_mut(&s) {
                    let shared = last_key.iter().zip(kb).take_while(|(a, b)| a == b).count();
                    buf.clear();
                    put_var(&mut buf, shared as u64);
                    put_bytes(&mut buf, &kb[shared..]);
                    put_var(&mut buf, rec.value);
                    sw.push(&buf).map_err(StoreError::scratch)?;
                    last_key.clear();
                    last_key.extend_from_slice(kb);
                }
            }
            for (s, (sw, _)) in writers {
                self.shard_spools[pi].insert(s, sw.finish().map_err(StoreError::scratch)?);
            }
        }
        Ok(())
    }

    fn shard_keys(
        &mut self,
        fs: &FsRef,
        staging: &Path,
        part: Part,
        sources: &[u32],
        f: &mut dyn FnMut(&str, u64) -> Result<()>,
    ) -> Result<()> {
        if sources.is_empty() {
            return Ok(());
        }
        self.seal(fs, staging)?;
        let Some(run) = self.runs.first() else {
            return Ok(());
        };
        let pi = part_idx(part);
        // Only shards that hold keys: a read for an empty one would scan the whole base and drop
        // the spools of the shards still to come.
        let want: BTreeSet<u32> = sources
            .iter()
            .copied()
            .filter(|s| self.staged_counts[pi].get(s).is_some_and(|&n| n > 0))
            .collect();
        if want.is_empty() {
            return Ok(());
        }
        let live_shards = self.staged_counts[pi].values().filter(|&&n| n > 0).count();
        if live_shards <= 1 {
            #[cfg(test)]
            {
                self.base_scans += 1;
            }
            let mut c = run.file()?.cursor();
            while c.advance()? {
                let rec = decode_rec(c.value().unwrap_or(&[]))?;
                if rec.part != part {
                    continue;
                }
                let key = std::str::from_utf8(c.key().unwrap_or(&[]))
                    .map_err(|_| anyhow!("fresh staged key is not UTF-8"))?;
                if want.contains(&self.shard_of_key(part, key)) {
                    f(key, rec.value)?;
                }
            }
            return Ok(());
        }
        if !want.iter().all(|s| self.shard_spools[pi].contains_key(s)) {
            self.populate_shard_spools(fs, staging, part, &want)?;
        }
        let sp_refs: Vec<&Spool> = want.iter().filter_map(|s| self.shard_spools[pi].get(s)).collect();
        let mut rows = MergedSpools::new(&sp_refs)?;
        while let Some((k, v)) = rows.next()? {
            f(&k, v)?;
        }
        Ok(())
    }

    fn rich_values(&self) -> Vec<u64> {
        self.counts.rich.keys().copied().collect()
    }

    fn masked_changes(
        &mut self,
        fs: &FsRef,
        staging: &Path,
        mask: u64,
    ) -> Result<Vec<(String, Option<u64>)>> {
        self.seal(fs, staging)?;
        let Some(run) = self.runs.first() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut c = run.file()?.cursor();
        while c.advance()? {
            let rec = decode_rec(c.value().unwrap_or(&[]))?;
            if rec.value & mask != 0 {
                out.push((utf8_key(c.key().unwrap_or(&[]))?, Some(rec.value)));
            }
        }
        Ok(out)
    }

    /// Hands the sealed fresh base to commit. When `!drop_cold || counts.cold == 0`, returns the
    /// already-synced staged file directly with zero extra copy; otherwise streams out only hot
    /// keys into a new base file. Calling a second time after consumption returns an error rather
    /// than silently publishing an empty key set.
    fn take_for_commit(
        &mut self,
        fs: &FsRef,
        staging: &Path,
        drop_cold: bool,
    ) -> Result<(Option<(Temp, KvMeta)>, Counts)> {
        if self.consumed {
            bail!("fresh build stage was already consumed for commit");
        }
        // Reclaim any per-shard assembly spools before commit writes or renames.
        self.shard_spools = [BTreeMap::new(), BTreeMap::new()];
        self.seal(fs, staging)?;
        self.consumed = true;
        if self.runs.is_empty() {
            return Ok((None, Counts::default()));
        }
        if !drop_cold || self.counts.cold == 0 {
            let run = self.runs.remove(0);
            // Verify full-file BLAKE3 before adopting the staged file into the published head so a
            // corrupt scratch file fails the build cleanly instead of replacing a healthy head.
            run.file()?
                .verify(&run.meta.blake3)
                .map_err(StoreError::scratch)?;
            let counts = std::mem::take(&mut self.counts);
            return Ok((Some(run.into_temp()), counts));
        }
        let run = self.runs.remove(0);
        let expected_hot = self.counts.hot;
        let tmp = Temp::at(fs, staging.join(temp_name("kv")));
        let mut w = KvWriter::create_with_hint(fs, tmp.path(), staging, KvKind::Base, Some(expected_hot))?;
        let mut counts = Counts::default();
        let mut buf = Vec::with_capacity(64);
        let mut c = run.file()?.cursor();
        while c.advance()? {
            let rec = decode_rec(c.value().unwrap_or(&[]))?;
            if rec.part == Part::Cold {
                continue;
            }
            counts.count(rec.part, rec.value, true);
            buf.clear();
            encode_rec(&rec, &mut buf);
            w.add(c.key().unwrap_or(&[]), Some(&buf))?;
        }
        drop(c);
        drop(run);
        let meta = w.finish()?;
        Ok(((meta.records > 0).then_some((tmp, meta)), counts))
    }
}

fn apply_renumber_log(mut shard: u32, log: &[(i64, i64, u32)]) -> u32 {
    for &(from, to, target) in log {
        let cur = i64::from(shard);
        if cur >= from && cur < to {
            shard = target;
        }
    }
    shard
}

fn min_indexed_key(cursors: &[(usize, KvCursor)]) -> Option<&[u8]> {
    let mut best: Option<&[u8]> = None;
    for (_, c) in cursors {
        let Some(k) = c.key() else { continue };
        if best.is_none_or(|bk| k < bk) {
            best = Some(k);
        }
    }
    best
}

// --- OpStage -----------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompactOp {
    pub old: Option<(Part, u32, u64)>,
    pub new: Option<(Part, u32, u64)>,
    pub tier: Option<String>,
    pub rank_at: Option<String>,
}

const OP_HAS_OLD: u64 = 1 << 0;
const OP_OLD_COLD: u64 = 1 << 1;
const OP_HAS_NEW: u64 = 1 << 2;
const OP_NEW_COLD: u64 = 1 << 3;
const OP_TIER_SHIFT: u32 = 4;
const OP_TIER_MASK: u64 = 3 << OP_TIER_SHIFT;
const OP_TIER_TEXT: u64 = 1 << 6;
const OP_RANK: u64 = 1 << 7;
const OP_RANK_TEXT: u64 = 1 << 8;

fn rank_micros(s: &str) -> Option<i64> {
    let ts = picket_api::time::parse(s).ok()?;
    let us = ts.as_microsecond();
    let back = jiff::Timestamp::from_microsecond(us).ok()?;
    (picket_api::time::format_micros(&back) == s).then_some(us)
}

fn rank_text(us: i64) -> crate::store::Result<String> {
    match jiff::Timestamp::from_microsecond(us) {
        Ok(ts) => Ok(picket_api::time::format_micros(&ts)),
        Err(_) => corrupt("scratch rank time out of range"),
    }
}

fn encode_op(op: &CompactOp, out: &mut Vec<u8>) {
    let mut head = 0u64;
    if let Some((p, _, _)) = op.old {
        head |= OP_HAS_OLD;
        if p == Part::Cold {
            head |= OP_OLD_COLD;
        }
    }
    if let Some((p, _, _)) = op.new {
        head |= OP_HAS_NEW;
        if p == Part::Cold {
            head |= OP_NEW_COLD;
        }
    }
    let tier_code = op
        .tier
        .as_deref()
        .and_then(|t| TIERS.iter().position(|k| *k == t));
    match (&op.tier, tier_code) {
        (None, _) => {}
        (Some(_), Some(i)) => head |= (i as u64 + 1) << OP_TIER_SHIFT,
        (Some(_), None) => head |= OP_TIER_TEXT,
    }
    let micros = op.rank_at.as_deref().map(|s| (s, rank_micros(s)));
    match micros {
        None => {}
        Some((_, Some(_))) => head |= OP_RANK,
        Some((_, None)) => head |= OP_RANK | OP_RANK_TEXT,
    }
    put_var(out, head);
    if let Some((_, s, v)) = op.old {
        put_var(out, u64::from(s));
        put_var(out, v);
    }
    if let Some((_, s, v)) = op.new {
        put_var(out, u64::from(s));
        put_var(out, v);
    }
    if let (Some(t), None) = (&op.tier, tier_code) {
        put_bytes(out, t.as_bytes());
    }
    match micros {
        Some((_, Some(us))) => put_var(out, zigzag(us)),
        Some((s, None)) => put_bytes(out, s.as_bytes()),
        None => {}
    }
}

fn decode_op(bytes: &[u8]) -> crate::store::Result<CompactOp> {
    let mut r = Reader::new(bytes);
    let head = r.var()?;
    let old = if head & OP_HAS_OLD != 0 {
        let p = if head & OP_OLD_COLD != 0 {
            Part::Cold
        } else {
            Part::Hot
        };
        Some((p, r.var_u32()?, r.var()?))
    } else {
        None
    };
    let new = if head & OP_HAS_NEW != 0 {
        let p = if head & OP_NEW_COLD != 0 {
            Part::Cold
        } else {
            Part::Hot
        };
        Some((p, r.var_u32()?, r.var()?))
    } else {
        None
    };
    let tier_code = (head & OP_TIER_MASK) >> OP_TIER_SHIFT;
    let tier = if head & OP_TIER_TEXT != 0 {
        Some(
            std::str::from_utf8(r.len_bytes()?)
                .map_err(|_| StoreError::Corrupt("scratch op tier not UTF-8".into()))?
                .to_string(),
        )
    } else {
        match tier_code {
            0 => None,
            c => TIERS
                .get(usize::try_from(c - 1).unwrap_or(usize::MAX))
                .map(|t| (*t).to_string()),
        }
    };
    let rank_at = match (head & OP_RANK != 0, head & OP_RANK_TEXT != 0) {
        (false, false) => None,
        (false, true) => return corrupt("scratch op rank flags invalid"),
        (true, false) => Some(rank_text(unzigzag(r.var()?))?),
        (true, true) => Some(
            std::str::from_utf8(r.len_bytes()?)
                .map_err(|_| StoreError::Corrupt("scratch op rank not UTF-8".into()))?
                .to_string(),
        ),
    };
    if !r.is_empty() {
        return corrupt("scratch op trailing bytes");
    }
    Ok(CompactOp {
        old,
        new,
        tier,
        rank_at,
    })
}

fn op_mem_bytes(key: &str, op: &CompactOp) -> usize {
    key.len() + 96 + op.tier.as_ref().map_or(0, String::len) + op.rank_at.as_ref().map_or(0, String::len)
}

fn adjust_i64(map: &mut BTreeMap<u32, i64>, shard: u32, delta: i64) {
    let e = map.entry(shard).or_insert(0);
    *e += delta;
    if *e == 0 {
        map.remove(&shard);
    }
}

fn adjust_u64(map: &mut BTreeMap<u64, u64>, key: u64, sign: bool) {
    let e = map.entry(key).or_insert(0);
    *e = if sign {
        e.saturating_add(1)
    } else {
        e.saturating_sub(1)
    };
    if *e == 0 {
        map.remove(&key);
    }
}

fn adjust_touched(map: &mut HashMap<(Part, u32), TouchedKeys>, key: (Part, u32), len: u64, add: bool) {
    let e = map.entry(key).or_default();
    if add {
        e.entries = e.entries.saturating_add(1);
        e.key_bytes = e.key_bytes.saturating_add(len);
    } else {
        e.entries = e.entries.saturating_sub(1);
        e.key_bytes = e.key_bytes.saturating_sub(len);
        if e.entries == 0 {
            map.remove(&key);
        }
    }
}

/// The run [`OpStage`] is writing, with its first and last key.
struct OpWriter {
    w: KvWriter,
    tmp: Temp,
    first: Vec<u8>,
    last: Vec<u8>,
}

/// Compact replacement for `bundle_build_ops` and its two secondary indexes. Keeps up to
/// `mem_limit` bytes in RAM (zero disk on routine incremental builds) and spills to compressed
/// `KvFile` runs on large full/dense builds, maintaining exact shard/touch/rich aggregates in RAM.
/// The key pass writes its ops in key order, so each spill goes on in the file of the one before
/// it (`writer`); a read that needs the file, or an op before its end, ends it.
struct OpStage {
    mem: BTreeMap<String, CompactOp>,
    mem_bytes: usize,
    mem_limit: usize,
    filter_budget: u64,
    runs: Vec<TempKv>,
    /// The run being written; the reads that need it end it first ([`Self::seal`]).
    writer: Option<OpWriter>,
    window: AncestorWindow<Option<(Part, u64)>>,
    total_rows: u64,
    written: [BTreeMap<u32, i64>; 2],
    added: [BTreeMap<u32, i64>; 2],
    moved_in: [BTreeMap<u32, i64>; 2],
    left: [BTreeMap<u32, i64>; 2],
    touched: HashMap<(Part, u32), TouchedKeys>,
    old_rich: BTreeMap<u64, u64>,
    new_rich: BTreeMap<u64, u64>,
    rich_limit: usize,
    rich_overflowed: bool,
    change_spools: [BTreeMap<u32, Spool>; 2],
    #[cfg(test)]
    compacted_bytes: u64,
    #[cfg(test)]
    op_scans: u64,
}

impl OpStage {
    fn new(mem_limit: usize) -> OpStage {
        OpStage {
            mem: BTreeMap::new(),
            mem_bytes: 0,
            mem_limit,
            filter_budget: DEFAULT_SCRATCH_FILTER_BUDGET,
            runs: Vec::new(),
            writer: None,
            window: AncestorWindow::new(),
            total_rows: 0,
            written: [BTreeMap::new(), BTreeMap::new()],
            added: [BTreeMap::new(), BTreeMap::new()],
            moved_in: [BTreeMap::new(), BTreeMap::new()],
            left: [BTreeMap::new(), BTreeMap::new()],
            touched: HashMap::new(),
            old_rich: BTreeMap::new(),
            new_rich: BTreeMap::new(),
            rich_limit: DEFAULT_RICH_MAP_LIMIT,
            rich_overflowed: false,
            change_spools: [BTreeMap::new(), BTreeMap::new()],
            #[cfg(test)]
            compacted_bytes: 0,
            #[cfg(test)]
            op_scans: 0,
        }
    }

    fn record_rich(&mut self, is_new: bool, val: u64, add: bool) {
        if self.rich_overflowed || val & RICH == 0 {
            return;
        }
        let map = if is_new {
            &mut self.new_rich
        } else {
            &mut self.old_rich
        };
        if add && map.len() >= self.rich_limit && !map.contains_key(&val) {
            self.rich_overflowed = true;
            self.old_rich.clear();
            self.new_rich.clear();
        } else {
            adjust_u64(map, val, add);
        }
    }

    fn apply_aggregates(&mut self, key: &str, op: &CompactOp, add: bool) {
        let delta = if add { 1i64 } else { -1i64 };
        if let Some((np, ns, nv)) = op.new {
            let pi = part_idx(np);
            if op.old != Some((np, ns, nv)) {
                adjust_i64(&mut self.written[pi], ns, delta);
            }
            match op.old {
                None => adjust_i64(&mut self.added[pi], ns, delta),
                Some((op_p, op_s, _)) if op_p != np || op_s != ns => {
                    adjust_i64(&mut self.moved_in[pi], ns, delta);
                }
                Some(_) => {}
            }
            self.record_rich(true, nv, add);
        }
        if let Some((op_p, op_s, ov)) = op.old {
            let stays_same = op.new.is_some_and(|(np, ns, _)| np == op_p && ns == op_s);
            if !stays_same {
                adjust_i64(&mut self.left[part_idx(op_p)], op_s, delta);
            }
            self.record_rich(false, ov, add);
        }
        let klen = key.len() as u64;
        let old_ps = op.old.map(|(p, s, _)| (p, s));
        let new_ps = op.new.map(|(p, s, _)| (p, s));
        if let Some(ps) = old_ps {
            adjust_touched(&mut self.touched, ps, klen, add);
        }
        if let Some(ps) = new_ps
            && Some(ps) != old_ps
        {
            adjust_touched(&mut self.touched, ps, klen, add);
        }
    }

    /// True when no op was spilled.
    fn in_memory(&self) -> bool {
        self.runs.is_empty() && self.writer.is_none()
    }

    /// Ends the run being written, so that it can be read.
    fn seal(&mut self, fs: &FsRef, staging: &Path) -> Result<()> {
        if let Some(OpWriter { tmp, w, first, last }) = self.writer.take() {
            let meta = w.finish_scratch()?;
            self.runs.push(TempKv::open(fs, tmp, meta, Some((first, last)))?);
            self.maybe_compact(fs, staging)?;
        }
        Ok(())
    }

    fn lookup_runs(&mut self, fs: &FsRef, staging: &Path, key: &str) -> Result<Option<CompactOp>> {
        self.seal(fs, staging)?;
        if let Some(Some(val)) = probe_runs(&self.runs, key.as_bytes(), self.filter_budget, true)? {
            return Ok(Some(decode_op(&val)?));
        }
        Ok(None)
    }

    fn write(&mut self, fs: &FsRef, staging: &Path, ops: &[Op]) -> Result<()> {
        if !ops.is_empty() {
            self.change_spools = [BTreeMap::new(), BTreeMap::new()];
        }
        for o in ops {
            let incoming = CompactOp {
                old: o.old,
                new: o.new,
                tier: o.tier.clone(),
                rank_at: o.rank_at.clone(),
            };
            let existing = if self.in_memory() {
                self.mem.get(&o.key).cloned()
            } else if self.window.is_strictly_after_last(&o.key) {
                None
            } else if let Some(prev) = self.mem.get(&o.key) {
                Some(prev.clone())
            } else {
                self.lookup_runs(fs, staging, &o.key)?
            };
            if let Some(prev) = existing {
                self.apply_aggregates(&o.key, &prev, false);
                let merged = CompactOp {
                    old: prev.old,
                    new: incoming.new,
                    tier: incoming.tier,
                    rank_at: incoming.rank_at,
                };
                self.apply_aggregates(&o.key, &merged, true);
                let new_sz = op_mem_bytes(&o.key, &merged);
                if let Some(old_mem) = self.mem.insert(o.key.clone(), merged) {
                    let old_sz = op_mem_bytes(&o.key, &old_mem);
                    self.mem_bytes = self.mem_bytes.saturating_sub(old_sz).saturating_add(new_sz);
                } else {
                    self.mem_bytes = self.mem_bytes.saturating_add(new_sz);
                }
                self.window.invalidate();
            } else {
                self.apply_aggregates(&o.key, &incoming, true);
                self.total_rows += 1;
                self.window.push(&o.key, incoming.new.map(|(p, _, v)| (p, v)));
                self.mem_bytes = self.mem_bytes.saturating_add(op_mem_bytes(&o.key, &incoming));
                self.mem.insert(o.key.clone(), incoming);
            }
            if self.mem_bytes >= self.mem_limit {
                self.flush_mem(fs, staging)?;
            }
        }
        Ok(())
    }

    fn flush_mem(&mut self, fs: &FsRef, staging: &Path) -> Result<()> {
        let (Some((lo, _)), Some((hi, _))) = (self.mem.first_key_value(), self.mem.last_key_value()) else {
            return Ok(());
        };
        let (lo, hi) = (lo.as_bytes().to_vec(), hi.as_bytes().to_vec());
        if self.writer.as_ref().is_some_and(|w| lo <= w.last) {
            self.seal(fs, staging)?;
        }
        let out = match &mut self.writer {
            Some(out) => out,
            None => {
                let tmp = scratch_temp(fs, staging, "ops")?;
                let w = KvWriter::create(fs, tmp.path(), staging, KvKind::Base)?;
                self.writer.insert(OpWriter {
                    tmp,
                    w,
                    first: lo,
                    last: Vec::new(),
                })
            }
        };
        let mut buf = Vec::with_capacity(64);
        for (k, op) in &self.mem {
            buf.clear();
            encode_op(op, &mut buf);
            out.w.add(k.as_bytes(), Some(&buf))?;
        }
        out.last = hi;
        self.mem.clear();
        self.mem_bytes = 0;
        Ok(())
    }

    fn maybe_compact(&mut self, fs: &FsRef, staging: &Path) -> Result<()> {
        loop {
            let sizes: Vec<u64> = self.runs.iter().map(|r| r.meta.records).collect();
            let Some((start, end)) = pick_tiered_merge_range(&sizes) else {
                break;
            };
            self.merge_range(fs, staging, start, end)?;
        }
        Ok(())
    }

    fn merge_range(&mut self, fs: &FsRef, staging: &Path, start: usize, end: usize) -> Result<()> {
        if end <= start + 1 {
            return Ok(());
        }
        let tmp = scratch_temp(fs, staging, "ops")?;
        let hint: u64 = self.runs[start..end].iter().map(|r| r.meta.records).sum();
        let mut w = KvWriter::create_with_hint(fs, tmp.path(), staging, KvKind::Base, Some(hint))?;
        let mut cursors: Vec<(usize, KvCursor)> = Vec::with_capacity(end - start);
        for (i, run) in self.runs[start..end].iter().enumerate() {
            let mut c = run.file()?.cursor();
            if c.advance()? {
                cursors.push((i, c));
            }
        }
        let mut buf = Vec::with_capacity(64);
        let mut first: Option<Vec<u8>> = None;
        let mut last: Vec<u8> = Vec::new();
        while let Some(best_key) = min_indexed_key(&cursors) {
            let key = best_key.to_vec();
            let merged = pop_merged_op(&mut cursors, &key)?;
            buf.clear();
            encode_op(&merged, &mut buf);
            w.add(&key, Some(&buf))?;
            if first.is_none() {
                first = Some(key.clone());
            }
            last = key;
        }
        drop(cursors);
        let meta = w.finish_scratch()?;
        #[cfg(test)]
        {
            self.compacted_bytes = self.compacted_bytes.saturating_add(meta.bytes);
        }
        let bounds = first.map(|lo| (lo, last));
        let merged = TempKv::open(fs, tmp, meta, bounds)?;
        self.runs.splice(start..end, [merged]);
        Ok(())
    }

    /// Returns `Some(op.new)` when an op exists for `key`, else `None` (caller falls back to head).
    fn op_new(&mut self, fs: &FsRef, staging: &Path, key: &str) -> Result<Option<Option<(Part, u64)>>> {
        if self.in_memory() {
            return Ok(self.mem.get(key).map(|o| o.new.map(|(p, _, v)| (p, v))));
        }
        match self.window.lookup(key) {
            WindowLookup::Hit(v) => return Ok(Some(v)),
            WindowLookup::Absent => return Ok(None),
            WindowLookup::OutOfWindow => {}
        }
        if let Some(op) = self.mem.get(key) {
            return Ok(Some(op.new.map(|(p, _, v)| (p, v))));
        }
        Ok(self
            .lookup_runs(fs, staging, key)?
            .map(|o| o.new.map(|(p, _, v)| (p, v))))
    }

    fn op_counts(&self, part: Part) -> ShardOps {
        let pi = part_idx(part);
        ShardOps {
            written: self.written[pi].iter().map(|(&s, &n)| (s, n)).collect(),
            added: self.added[pi].iter().map(|(&s, &n)| (s, n)).collect(),
            moved_in: self.moved_in[pi].iter().map(|(&s, &n)| (s, n)).collect(),
            left: self.left[pi].iter().map(|(&s, &n)| (s, n)).collect(),
        }
    }

    fn touched(&self) -> HashMap<(Part, u32), TouchedKeys> {
        self.touched.clone()
    }

    fn rich_values(
        &mut self,
        fs: &FsRef,
        staging: &Path,
        head_rich: &BTreeMap<u64, u64>,
    ) -> Result<Vec<u64>> {
        if !self.rich_overflowed {
            let mut set: BTreeSet<u64> = head_rich
                .iter()
                .filter(|(v, n)| **n > self.old_rich.get(v).copied().unwrap_or(0))
                .map(|(&v, _)| v)
                .collect();
            set.extend(self.new_rich.keys().copied());
            return Ok(set.into_iter().collect());
        }
        // Bounded-RAM fallback when distinct rich values exceed `rich_limit`: externally sort
        // `(value_be, kind)` pairs across all ops and merge with `head_rich`.
        fs.create_dir_all(staging)
            .map_err(StoreError::from)
            .map_err(StoreError::scratch)?;
        let tag = format!("{PREFIX}-rich");
        let mut sorter = Sorter::new(fs, staging, &tag, RICH_SORT_BYTES, <[u8]>::cmp);
        let mut rec = [0u8; 9];
        self.for_each(fs, staging, |_, op| {
            if let Some((_, _, ov)) = op.old
                && ov & RICH != 0
            {
                rec[..8].copy_from_slice(&ov.to_be_bytes());
                rec[8] = 0;
                sorter.push(&rec).map_err(StoreError::scratch)?;
            }
            if let Some((_, _, nv)) = op.new
                && nv & RICH != 0
            {
                rec[..8].copy_from_slice(&nv.to_be_bytes());
                rec[8] = 1;
                sorter.push(&rec).map_err(StoreError::scratch)?;
            }
            Ok(true)
        })?;
        let mut sorted = sorter.finish().map_err(StoreError::scratch)?;
        let pull_rich = |s: &mut Sorted| -> Result<Option<(u64, u8)>> {
            let Some(bytes) = s.pull().map_err(StoreError::scratch)? else {
                return Ok(None);
            };
            if bytes.len() != 9 {
                return Err(StoreError::scratch(StoreError::Corrupt(
                    "corrupt rich-value sort record".into(),
                ))
                .into());
            }
            let val = u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            Ok(Some((val, bytes[8])))
        };
        let mut next_sorted = pull_rich(&mut sorted)?;
        let mut head_it = head_rich.iter().peekable();
        let mut out = Vec::new();
        loop {
            let next_val = match (head_it.peek().copied(), next_sorted) {
                (None, None) => break,
                (Some((&hv, _)), None) => hv,
                (None, Some((sv, _))) => sv,
                (Some((&hv, _)), Some((sv, _))) => hv.min(sv),
            };
            let head_n = match head_it.peek().copied() {
                Some((&hv, _)) if hv == next_val => head_it.next().map_or(0, |(_, &n)| n),
                _ => 0,
            };
            let mut old_n = 0u64;
            let mut new_n = 0u64;
            while let Some((sv, kind)) = next_sorted {
                if sv != next_val {
                    break;
                }
                if kind == 0 {
                    old_n = old_n.saturating_add(1);
                } else {
                    new_n = new_n.saturating_add(1);
                }
                next_sorted = pull_rich(&mut sorted)?;
            }
            if new_n > 0 || head_n > old_n {
                out.push(next_val);
            }
        }
        Ok(out)
    }

    /// Visits every distinct op in ascending key order, k-way merging spilled runs and in-memory
    /// ops without forcing compaction.
    fn for_each(
        &mut self,
        fs: &FsRef,
        staging: &Path,
        mut f: impl FnMut(&str, &CompactOp) -> Result<bool>,
    ) -> Result<()> {
        self.seal(fs, staging)?;
        #[cfg(test)]
        {
            self.op_scans += 1;
        }
        if self.runs.is_empty() {
            for (k, op) in &self.mem {
                if !f(k, op)? {
                    break;
                }
            }
            return Ok(());
        }
        let mut cursors: Vec<(usize, KvCursor)> = Vec::with_capacity(self.runs.len());
        for (i, run) in self.runs.iter().enumerate() {
            let mut c = run.file()?.cursor();
            if c.advance()? {
                cursors.push((i, c));
            }
        }
        let mut mem_it = self.mem.iter().peekable();
        loop {
            let disk_k = min_indexed_key(&cursors);
            let mem_entry = mem_it.peek().copied();
            let keep_going = match (disk_k, mem_entry) {
                (None, None) => break,
                (Some(dk), None) => {
                    let key_bytes = dk.to_vec();
                    let op = pop_merged_op(&mut cursors, &key_bytes)?;
                    f(&utf8_key(&key_bytes)?, &op)?
                }
                (None, Some((mk, mop))) => {
                    mem_it.next();
                    f(mk, mop)?
                }
                (Some(dk), Some((mk, mop))) => match dk.cmp(mk.as_bytes()) {
                    Ordering::Less => {
                        let key_bytes = dk.to_vec();
                        let op = pop_merged_op(&mut cursors, &key_bytes)?;
                        f(&utf8_key(&key_bytes)?, &op)?
                    }
                    Ordering::Greater => {
                        mem_it.next();
                        f(mk, mop)?
                    }
                    Ordering::Equal => {
                        let disk_op = pop_merged_op(&mut cursors, mk.as_bytes())?;
                        let merged = CompactOp {
                            old: disk_op.old,
                            new: mop.new,
                            tier: mop.tier.clone(),
                            rank_at: mop.rank_at.clone(),
                        };
                        mem_it.next();
                        f(mk, &merged)?
                    }
                },
            };
            if !keep_going {
                break;
            }
        }
        Ok(())
    }

    fn cursor(&mut self, fs: &FsRef, staging: &Path) -> Result<OpCursor> {
        self.seal(fs, staging)?;
        let mut cursors = Vec::with_capacity(self.runs.len());
        for (i, run) in self.runs.iter().enumerate() {
            let mut c = run.file()?.cursor();
            if c.advance()? {
                cursors.push((i, c));
            }
        }
        let mem: Vec<(String, CompactOp)> = self.mem.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        Ok(OpCursor {
            cursors,
            mem: mem.into_iter().peekable(),
        })
    }

    fn shard_changes_direct(
        &mut self,
        fs: &FsRef,
        staging: &Path,
        part: Part,
        shard: u32,
    ) -> Result<Vec<KeyChange>> {
        let mut out = Vec::new();
        self.for_each(fs, staging, |k, op| {
            let side = |st: Option<(Part, u32, u64)>| {
                st.filter(|(p, s, _)| *p == part && *s == shard)
                    .map(|(_, _, v)| Value::from_stored(v))
            };
            let old = side(op.old);
            let new = side(op.new);
            if old != new {
                out.push(KeyChange {
                    key: k.as_bytes().to_vec(),
                    old,
                    new,
                });
            }
            Ok(true)
        })?;
        Ok(out)
    }

    fn populate_change_spools(
        &mut self,
        fs: &FsRef,
        staging: &Path,
        part: Part,
        shard: u32,
        touched: &BTreeSet<u32>,
    ) -> Result<()> {
        let pi = part_idx(part);
        // Populate a bounded window of up to MAX_SHARD_SPOOL_WRITERS touched shards in one scan.
        self.change_spools[pi].clear();
        let window: Vec<u32> = touched
            .range(shard..)
            .copied()
            .take(MAX_SHARD_SPOOL_WRITERS)
            .collect();
        fs.create_dir_all(staging)
            .map_err(StoreError::from)
            .map_err(StoreError::scratch)?;
        let tag = format!("{PREFIX}-opshard");
        let mut writers: BTreeMap<u32, (SpoolWriter, Vec<u8>)> = BTreeMap::new();
        for &s in &window {
            let sw =
                SpoolWriter::create(fs, staging.join(temp_name(&tag)), true).map_err(StoreError::scratch)?;
            writers.insert(s, (sw, Vec::new()));
        }
        let mut buf = Vec::with_capacity(128);
        self.for_each(fs, staging, |k, op| {
            write_op_shard_change(&mut writers, &mut buf, k.as_bytes(), part, op)?;
            Ok(true)
        })?;
        for (s, (sw, _)) in writers {
            self.change_spools[pi].insert(s, sw.finish().map_err(StoreError::scratch)?);
        }
        Ok(())
    }

    fn shard_changes(
        &mut self,
        fs: &FsRef,
        staging: &Path,
        part: Part,
        shard: u32,
    ) -> Result<Vec<KeyChange>> {
        let pi = part_idx(part);
        let mut touched: BTreeSet<u32> = self.written[pi].keys().copied().collect();
        touched.extend(self.left[pi].keys().copied());
        if !touched.contains(&shard) {
            return Ok(Vec::new());
        }
        // Fast path for small in-RAM builds or a single touched shard: zero spool disk.
        if (self.in_memory() && self.total_rows < OP_SHARD_SPOOL_MIN_ROWS) || touched.len() <= 1 {
            return self.shard_changes_direct(fs, staging, part, shard);
        }
        if !self.change_spools[pi].contains_key(&shard) {
            self.populate_change_spools(fs, staging, part, shard, &touched)?;
        }
        let Some(sp) = self.change_spools[pi].get(&shard) else {
            return Ok(Vec::new());
        };
        read_change_spool(sp)
    }
}

fn write_op_shard_change(
    writers: &mut BTreeMap<u32, (SpoolWriter, Vec<u8>)>,
    buf: &mut Vec<u8>,
    kb: &[u8],
    part: Part,
    op: &CompactOp,
) -> Result<()> {
    let old_s = op.old.filter(|(p, _, _)| *p == part);
    let new_s = op.new.filter(|(p, _, _)| *p == part);
    let shards = [old_s.map(|(_, s, _)| s), new_s.map(|(_, s, _)| s)];
    for (idx, opt_s) in shards.into_iter().enumerate() {
        let Some(s) = opt_s else { continue };
        if idx == 1 && shards[0] == Some(s) {
            continue;
        }
        let old_v = old_s.filter(|(_, os, _)| *os == s).map(|(_, _, v)| v);
        let new_v = new_s.filter(|(_, ns, _)| *ns == s).map(|(_, _, v)| v);
        if old_v == new_v {
            continue;
        }
        let Some((sw, last_key)) = writers.get_mut(&s) else {
            continue;
        };
        encode_op_change_rec(buf, last_key, kb, old_v, new_v);
        sw.push(buf).map_err(StoreError::scratch)?;
        last_key.clear();
        last_key.extend_from_slice(kb);
    }
    Ok(())
}

fn encode_op_change_rec(
    buf: &mut Vec<u8>,
    last_key: &[u8],
    kb: &[u8],
    old_v: Option<u64>,
    new_v: Option<u64>,
) {
    let shared = last_key.iter().zip(kb).take_while(|(a, b)| a == b).count();
    buf.clear();
    put_var(buf, shared as u64);
    put_bytes(buf, &kb[shared..]);
    let mask = u8::from(old_v.is_some()) | (u8::from(new_v.is_some()) << 1);
    buf.push(mask);
    if let Some(v) = old_v {
        put_var(buf, v);
    }
    if let Some(v) = new_v {
        put_var(buf, v);
    }
}

fn read_change_spool(sp: &Spool) -> Result<Vec<KeyChange>> {
    let mut rd = sp.reader().map_err(StoreError::scratch)?;
    let mut out = Vec::new();
    let mut last_key = Vec::new();
    while let Some(rec) = rd.pull().map_err(StoreError::scratch)? {
        let mut r = Reader::new(rec);
        let shared = r.var_usize().map_err(StoreError::scratch)?;
        let suffix = r.len_bytes().map_err(StoreError::scratch)?;
        if shared > last_key.len() {
            return Err(StoreError::scratch(StoreError::Corrupt(
                "corrupt op shard spool front-coding".into(),
            ))
            .into());
        }
        last_key.truncate(shared);
        last_key.extend_from_slice(suffix);
        let mask = r.u8().map_err(StoreError::scratch)?;
        let old = if mask & 1 != 0 {
            Some(Value::from_stored(r.var().map_err(StoreError::scratch)?))
        } else {
            None
        };
        let new = if mask & 2 != 0 {
            Some(Value::from_stored(r.var().map_err(StoreError::scratch)?))
        } else {
            None
        };
        out.push(KeyChange {
            key: last_key.clone(),
            old,
            new,
        });
    }
    Ok(out)
}

/// Pops all disk cursors currently on `key` and combines oldest `old` with newest `new`/`tier`/`rank_at`.
fn pop_merged_op(cursors: &mut Vec<(usize, KvCursor)>, key: &[u8]) -> Result<CompactOp> {
    let mut oldest: Option<(usize, CompactOp)> = None;
    let mut newest: Option<(usize, CompactOp)> = None;
    let mut idx = 0;
    while idx < cursors.len() {
        if cursors[idx].1.key() == Some(key) {
            let run_idx = cursors[idx].0;
            let op = decode_op(cursors[idx].1.value().unwrap_or(&[]))?;
            if oldest.as_ref().is_none_or(|(g, _)| run_idx < *g) {
                oldest = Some((run_idx, op.clone()));
            }
            if newest.as_ref().is_none_or(|(g, _)| run_idx > *g) {
                newest = Some((run_idx, op));
            }
            if !cursors[idx].1.advance()? {
                cursors.swap_remove(idx);
                continue;
            }
        }
        idx += 1;
    }
    let (Some((_, old_op)), Some((_, new_op))) = (oldest, newest) else {
        return Err(anyhow!("missing merged scratch op"));
    };
    Ok(CompactOp {
        old: old_op.old,
        new: new_op.new,
        tier: new_op.tier,
        rank_at: new_op.rank_at,
    })
}

/// Owned streaming cursor over [`OpStage`] in ascending key order, used to k-way merge ops with
/// head walks or prefetched base spools without holding the `BuildWork` lock across head reads.
pub(crate) struct OpCursor {
    cursors: Vec<(usize, KvCursor)>,
    mem: std::iter::Peekable<std::vec::IntoIter<(String, CompactOp)>>,
}

impl OpCursor {
    pub(crate) fn next(&mut self) -> Result<Option<(String, CompactOp)>> {
        let disk_k = min_indexed_key(&self.cursors);
        let mem_k = self.mem.peek().map(|(k, _)| k.as_str());
        match (disk_k, mem_k) {
            (None, None) => Ok(None),
            (Some(dk), None) => {
                let key_bytes = dk.to_vec();
                let op = pop_merged_op(&mut self.cursors, &key_bytes)?;
                Ok(Some((utf8_key(&key_bytes)?, op)))
            }
            (None, Some(_)) => Ok(self.mem.next()),
            (Some(dk), Some(mk)) => match dk.cmp(mk.as_bytes()) {
                Ordering::Less => {
                    let key_bytes = dk.to_vec();
                    let op = pop_merged_op(&mut self.cursors, &key_bytes)?;
                    Ok(Some((utf8_key(&key_bytes)?, op)))
                }
                Ordering::Greater => Ok(self.mem.next()),
                Ordering::Equal => {
                    let disk_op = pop_merged_op(&mut self.cursors, mk.as_bytes())?;
                    let Some((key, mop)) = self.mem.next() else {
                        return Ok(None);
                    };
                    Ok(Some((
                        key,
                        CompactOp {
                            old: disk_op.old,
                            new: mop.new,
                            tier: mop.tier,
                            rank_at: mop.rank_at,
                        },
                    )))
                }
            },
        }
    }
}

// --- BaseSpools --------------------------------------------------------------------------------

/// Per-shard compressed front-coded head spools (replaces `bundle_build_base` / `bundle_build_based`).
/// Populated when `prefetch_bases` is called (multi-shard assembly in `build.rs`), bounded to
/// [`MAX_BASE_SPOOL_WRITERS`] simultaneous open writers per walk.
#[derive(Default)]
struct BaseSpools {
    spools: [BTreeMap<u32, Spool>; 2],
}

struct FrontSpoolReader {
    rd: SpoolReader,
    last_key: Vec<u8>,
}

impl FrontSpoolReader {
    fn new(spool: &Spool) -> Result<FrontSpoolReader> {
        Ok(FrontSpoolReader {
            rd: spool.reader().map_err(StoreError::scratch)?,
            last_key: Vec::new(),
        })
    }

    fn next(&mut self) -> Result<Option<(String, u64)>> {
        let Some(rec) = self.rd.pull().map_err(StoreError::scratch)? else {
            return Ok(None);
        };
        let mut r = Reader::new(rec);
        let shared = r.var_usize().map_err(StoreError::scratch)?;
        let suffix = r.len_bytes().map_err(StoreError::scratch)?;
        let val = r.var().map_err(StoreError::scratch)?;
        if shared > self.last_key.len() {
            return Err(
                StoreError::scratch(StoreError::Corrupt("corrupt base spool front-coding".into())).into(),
            );
        }
        self.last_key.truncate(shared);
        self.last_key.extend_from_slice(suffix);
        Ok(Some((utf8_key(&self.last_key)?, val)))
    }
}

#[derive(Eq, PartialEq)]
struct HeapItem {
    key: String,
    val: u64,
    idx: usize,
}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        other.key.cmp(&self.key).then_with(|| other.idx.cmp(&self.idx))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct MergedSpools {
    readers: Vec<FrontSpoolReader>,
    heap: BinaryHeap<HeapItem>,
}

impl MergedSpools {
    fn new(spools: &[&Spool]) -> Result<MergedSpools> {
        let mut readers = Vec::with_capacity(spools.len());
        let mut heap = BinaryHeap::with_capacity(spools.len());
        for (idx, sp) in spools.iter().enumerate() {
            let mut rd = FrontSpoolReader::new(sp)?;
            if let Some((key, val)) = rd.next()? {
                heap.push(HeapItem { key, val, idx });
            }
            readers.push(rd);
        }
        Ok(MergedSpools { readers, heap })
    }

    fn next(&mut self) -> Result<Option<(String, u64)>> {
        let Some(item) = self.heap.pop() else {
            return Ok(None);
        };
        if let Some((key, val)) = self.readers[item.idx].next()? {
            self.heap.push(HeapItem {
                key,
                val,
                idx: item.idx,
            });
        }
        Ok(Some((item.key, item.val)))
    }
}

impl BaseSpools {
    fn prefetch(
        &mut self,
        fs: &FsRef,
        staging: &Path,
        view: &KeySetView,
        part: Part,
        sources: &[u32],
        map_head_err: impl Fn(StoreError) -> anyhow::Error,
    ) -> Result<()> {
        let pi = part_idx(part);
        let missing: Vec<u32> = sources
            .iter()
            .copied()
            .filter(|s| !self.spools[pi].contains_key(s))
            .collect::<BTreeSet<u32>>()
            .into_iter()
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        fs.create_dir_all(staging)
            .map_err(StoreError::from)
            .map_err(StoreError::scratch)?;
        let tag = format!("{PREFIX}-base");
        // Bound simultaneous open spool writers per walk to cap FDs and buffer RAM on large
        // reshards while keeping head walks O(ceil(shards / MAX_BASE_SPOOL_WRITERS)).
        for batch in missing.chunks(MAX_BASE_SPOOL_WRITERS) {
            let mut writers: BTreeMap<u32, (SpoolWriter, Vec<u8>)> = BTreeMap::new();
            for &s in batch {
                let path = staging.join(temp_name(&tag));
                let sw = SpoolWriter::create(fs, path, true).map_err(StoreError::scratch)?;
                writers.insert(s, (sw, Vec::new()));
            }
            let mut w = view.walk("").map_err(&map_head_err)?;
            let mut buf = Vec::with_capacity(128);
            while let Some((k, rec)) = w.pull().map_err(&map_head_err)? {
                if rec.part != part {
                    continue;
                }
                let s = view.shard_of(part, view.hash(k.as_bytes()));
                if let Some((sw, last_key)) = writers.get_mut(&s) {
                    let kb = k.as_bytes();
                    let shared = last_key.iter().zip(kb).take_while(|(a, b)| a == b).count();
                    buf.clear();
                    put_var(&mut buf, shared as u64);
                    put_bytes(&mut buf, &kb[shared..]);
                    put_var(&mut buf, rec.value);
                    sw.push(&buf).map_err(StoreError::scratch)?;
                    last_key.clear();
                    last_key.extend_from_slice(kb);
                }
            }
            for (s, (sw, _)) in writers {
                self.spools[pi].insert(s, sw.finish().map_err(StoreError::scratch)?);
            }
        }
        Ok(())
    }

    fn has_all(&self, part: Part, want: &BTreeSet<u32>) -> bool {
        let pi = part_idx(part);
        !want.is_empty() && want.iter().all(|s| self.spools[pi].contains_key(s))
    }
}

// --- IpRunsStage -------------------------------------------------------------------------------

enum IpShardData {
    Mem(Vec<Run>),
    Spool(Spool, u64),
}

enum IpRunIter {
    Mem {
        runs: Vec<Run>,
        at: usize,
    },
    Spool {
        rd: SpoolReader,
        _spool: Spool,
        prev_first: u128,
        any: bool,
    },
}

impl IpRunIter {
    fn from_data(data: IpShardData) -> Result<IpRunIter> {
        match data {
            IpShardData::Mem(runs) => Ok(IpRunIter::Mem { runs, at: 0 }),
            IpShardData::Spool(sp, _) => {
                let rd = sp.reader().map_err(StoreError::scratch)?;
                Ok(IpRunIter::Spool {
                    rd,
                    _spool: sp,
                    prev_first: 0,
                    any: false,
                })
            }
        }
    }

    fn next(&mut self) -> Result<Option<Run>> {
        match self {
            IpRunIter::Mem { runs, at } => {
                let r = runs.get(*at).copied();
                if r.is_some() {
                    *at += 1;
                }
                Ok(r)
            }
            IpRunIter::Spool {
                rd, prev_first, any, ..
            } => {
                let Some(rec) = rd.pull().map_err(StoreError::scratch)? else {
                    return Ok(None);
                };
                let run = decode_ip_run(rec, *prev_first, *any)?;
                *prev_first = run.first;
                *any = true;
                Ok(Some(run))
            }
        }
    }
}

fn decode_ip_run(rec: &[u8], prev_first: u128, any: bool) -> Result<Run> {
    let mut r = Reader::new(rec);
    let first = if any {
        let hi = r.var().map_err(StoreError::scratch)?;
        let lo = r.var().map_err(StoreError::scratch)?;
        prev_first.wrapping_add((u128::from(hi) << 64) | u128::from(lo))
    } else {
        u128::from_be_bytes(r.array::<16>().map_err(StoreError::scratch)?)
    };
    let span_hi = r.var().map_err(StoreError::scratch)?;
    let span_lo = r.var().map_err(StoreError::scratch)?;
    let span = (u128::from(span_hi) << 64) | u128::from(span_lo);
    let value = Value::from_stored(r.var().map_err(StoreError::scratch)?);
    let last = first.wrapping_add(span);
    Ok(Run { first, last, value })
}

fn encode_ip_run(run: Run, prev_first: u128, any: bool, buf: &mut Vec<u8>) {
    buf.clear();
    if !any {
        buf.extend_from_slice(&run.first.to_be_bytes());
    } else {
        let delta = run.first.wrapping_sub(prev_first);
        let [hi, lo] = split_u128(delta);
        put_var(buf, hi);
        put_var(buf, lo);
    }
    let span = run.last.wrapping_sub(run.first);
    let [span_hi, span_lo] = split_u128(span);
    put_var(buf, span_hi);
    put_var(buf, span_lo);
    put_var(buf, run.value.0);
}

fn split_u128(v: u128) -> [u64; 2] {
    let b = v.to_be_bytes();
    let hi = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let lo = u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    [hi, lo]
}

impl IpShardData {
    fn len(&self) -> u64 {
        match self {
            IpShardData::Mem(v) => v.len() as u64,
            IpShardData::Spool(_, n) => *n,
        }
    }

    fn for_each(&self, mut f: impl FnMut(Run) -> Result<()>) -> Result<()> {
        match self {
            IpShardData::Mem(v) => {
                for r in v {
                    f(*r)?;
                }
                Ok(())
            }
            IpShardData::Spool(sp, _) => {
                let mut rd = sp.reader().map_err(StoreError::scratch)?;
                let mut prev_first = 0u128;
                let mut any = false;
                while let Some(rec) = rd.pull().map_err(StoreError::scratch)? {
                    let run = decode_ip_run(rec, prev_first, any)?;
                    prev_first = run.first;
                    any = true;
                    f(run)?;
                }
                Ok(())
            }
        }
    }

    fn to_vec(&self) -> Result<Vec<Run>> {
        let mut out = Vec::with_capacity(usize::try_from(self.len()).unwrap_or(0));
        self.for_each(|r| {
            out.push(r);
            Ok(())
        })?;
        Ok(out)
    }
}

enum IpRunSink {
    Mem(Vec<Run>),
    Spool {
        w: SpoolWriter,
        buf: Vec<u8>,
        prev_first: u128,
        count: u64,
    },
}

impl IpRunSink {
    fn new(fs: &FsRef, staging: &Path, spill: bool, cap: usize) -> Result<IpRunSink> {
        if spill {
            fs.create_dir_all(staging)
                .map_err(StoreError::from)
                .map_err(StoreError::scratch)?;
            let tag = format!("{PREFIX}-ip");
            let w =
                SpoolWriter::create(fs, staging.join(temp_name(&tag)), true).map_err(StoreError::scratch)?;
            Ok(IpRunSink::Spool {
                w,
                buf: Vec::with_capacity(48),
                prev_first: 0,
                count: 0,
            })
        } else {
            Ok(IpRunSink::Mem(Vec::with_capacity(cap)))
        }
    }

    fn push(&mut self, run: Run) -> Result<()> {
        match self {
            IpRunSink::Mem(v) => {
                v.push(run);
                Ok(())
            }
            IpRunSink::Spool {
                w,
                buf,
                prev_first,
                count,
            } => {
                encode_ip_run(run, *prev_first, *count > 0, buf);
                w.push(buf).map_err(StoreError::scratch)?;
                *prev_first = run.first;
                *count += 1;
                Ok(())
            }
        }
    }

    fn finish(self) -> Result<(IpShardData, usize)> {
        match self {
            IpRunSink::Mem(v) => {
                let mem = v.len();
                Ok((IpShardData::Mem(v), mem))
            }
            IpRunSink::Spool { w, count, .. } => {
                let sp = w.finish().map_err(StoreError::scratch)?;
                Ok((IpShardData::Spool(sp, count), 0))
            }
        }
    }
}

/// Compact replacement for `bundle_build_ip_runs`: keeps runs sorted by `first` per shard in RAM
/// up to `mem_limit` runs and streams delta-encoded compressed spools above that cap without
/// duplicating oversized shards into intermediate `BTreeMap`s or `Vec`s.
struct IpRunsStage {
    shards: BTreeMap<IpShardId, IpShardData>,
    mem_runs: usize,
    mem_limit: usize,
    total_runs: u64,
    rich: BTreeMap<u64, u64>,
    rich_limit: usize,
    rich_overflowed: bool,
}

fn record_bounded_rich(
    map: &mut BTreeMap<u64, u64>,
    overflowed: &mut bool,
    limit: usize,
    val: u64,
    add: bool,
) {
    if *overflowed || val & RICH == 0 {
        return;
    }
    if add && map.len() >= limit && !map.contains_key(&val) {
        *overflowed = true;
        map.clear();
    } else {
        adjust_u64(map, val, add);
    }
}

fn normalize_ip_runs(incoming: &[Run]) -> std::borrow::Cow<'_, [Run]> {
    // Fast check: production `ipfold` always passes strictly ascending runs.
    if incoming.windows(2).all(|w| w[0].first < w[1].first) {
        return std::borrow::Cow::Borrowed(incoming);
    }
    // Unsorted or duplicate `first`: preserve last-wins semantics (INSERT OR REPLACE).
    let mut indexed: Vec<(usize, Run)> = incoming.iter().copied().enumerate().collect();
    indexed.sort_by(|(i, a), (j, b)| a.first.cmp(&b.first).then_with(|| i.cmp(j)));
    let mut dedup: Vec<Run> = Vec::with_capacity(indexed.len());
    for (_, r) in indexed {
        if let Some(last) = dedup.last_mut()
            && last.first == r.first
        {
            *last = r;
        } else {
            dedup.push(r);
        }
    }
    std::borrow::Cow::Owned(dedup)
}

impl IpRunsStage {
    fn new(mem_limit: usize) -> IpRunsStage {
        IpRunsStage {
            shards: BTreeMap::new(),
            mem_runs: 0,
            mem_limit,
            total_runs: 0,
            rich: BTreeMap::new(),
            rich_limit: DEFAULT_RICH_MAP_LIMIT,
            rich_overflowed: false,
        }
    }

    fn stage(&mut self, fs: &FsRef, staging: &Path, shards: &[(IpShardId, Vec<Run>)]) -> Result<()> {
        for (id, incoming) in shards {
            if incoming.is_empty() {
                continue;
            }
            let inc = normalize_ip_runs(incoming);
            self.stage_shard(fs, staging, *id, &inc)?;
        }
        Ok(())
    }

    fn stage_shard(&mut self, fs: &FsRef, staging: &Path, id: IpShardId, inc_slice: &[Run]) -> Result<()> {
        let prev = self.shards.remove(&id);
        let prev_len = prev.as_ref().map_or(0, IpShardData::len);
        if let Some(IpShardData::Mem(v)) = &prev {
            self.mem_runs = self.mem_runs.saturating_sub(v.len());
        }
        self.total_runs = self.total_runs.saturating_sub(prev_len);

        let est_total = usize::try_from(prev_len)
            .unwrap_or(usize::MAX)
            .saturating_add(inc_slice.len());
        let spill = self.mem_runs.saturating_add(est_total) > self.mem_limit;
        let mut sink = IpRunSink::new(fs, staging, spill, if spill { 0 } else { est_total })?;

        let out_count = match prev {
            None => self.emit_fresh_runs(inc_slice, &mut sink)?,
            Some(prev_data) => self.merge_prev_runs(prev_data, inc_slice, &mut sink)?,
        };
        let (data, added_mem) = sink.finish()?;
        self.mem_runs = self.mem_runs.saturating_add(added_mem);
        self.total_runs = self.total_runs.saturating_add(out_count);
        self.shards.insert(id, data);
        Ok(())
    }

    fn emit_run(&mut self, r: Run, sink: &mut IpRunSink, out_count: &mut u64) -> Result<()> {
        record_bounded_rich(
            &mut self.rich,
            &mut self.rich_overflowed,
            self.rich_limit,
            r.value.0,
            true,
        );
        *out_count += 1;
        sink.push(r)
    }

    fn remove_prev_rich(&mut self, r: Run) {
        record_bounded_rich(
            &mut self.rich,
            &mut self.rich_overflowed,
            self.rich_limit,
            r.value.0,
            false,
        );
    }

    fn emit_fresh_runs(&mut self, inc_slice: &[Run], sink: &mut IpRunSink) -> Result<u64> {
        let mut out_count = 0u64;
        for &r in inc_slice {
            self.emit_run(r, sink, &mut out_count)?;
        }
        Ok(out_count)
    }

    /// 2-way streaming merge: incoming wins on equal `first` (`INSERT OR REPLACE`), subtracting
    /// `prev_data`'s rich counts as we stream so RAM stays O(1) extra.
    fn merge_prev_runs(
        &mut self,
        prev_data: IpShardData,
        inc_slice: &[Run],
        sink: &mut IpRunSink,
    ) -> Result<u64> {
        let mut out_count = 0u64;
        let mut pit = IpRunIter::from_data(prev_data)?;
        let mut p = pit.next()?;
        let mut i = 0usize;
        loop {
            match (p, inc_slice.get(i).copied()) {
                (None, None) => break,
                (Some(pr), None) => {
                    self.remove_prev_rich(pr);
                    self.emit_run(pr, sink, &mut out_count)?;
                    p = pit.next()?;
                }
                (None, Some(ir)) => {
                    self.emit_run(ir, sink, &mut out_count)?;
                    i += 1;
                }
                (Some(pr), Some(ir)) => match pr.first.cmp(&ir.first) {
                    Ordering::Less => {
                        self.remove_prev_rich(pr);
                        self.emit_run(pr, sink, &mut out_count)?;
                        p = pit.next()?;
                    }
                    Ordering::Greater => {
                        self.emit_run(ir, sink, &mut out_count)?;
                        i += 1;
                    }
                    Ordering::Equal => {
                        self.remove_prev_rich(pr);
                        self.emit_run(ir, sink, &mut out_count)?;
                        p = pit.next()?;
                        i += 1;
                    }
                },
            }
        }
        Ok(out_count)
    }

    fn runs_of(&self, shard: IpShardId) -> Result<Vec<Run>> {
        match self.shards.get(&shard) {
            Some(d) => d.to_vec(),
            None => Ok(Vec::new()),
        }
    }

    fn for_each(&self, shard: IpShardId, f: impl FnMut(Run) -> Result<()>) -> Result<()> {
        match self.shards.get(&shard) {
            Some(d) => d.for_each(f),
            None => Ok(()),
        }
    }

    fn rich_values(&self, fs: &FsRef, staging: &Path) -> Result<Vec<u64>> {
        if !self.rich_overflowed {
            return Ok(self.rich.keys().copied().collect());
        }
        fs.create_dir_all(staging)
            .map_err(StoreError::from)
            .map_err(StoreError::scratch)?;
        let tag = format!("{PREFIX}-rich");
        let mut sorter = Sorter::new(fs, staging, &tag, RICH_SORT_BYTES, <[u8]>::cmp);
        for data in self.shards.values() {
            data.for_each(|r| {
                if r.value.0 & RICH != 0 {
                    sorter
                        .push(&r.value.0.to_be_bytes())
                        .map_err(StoreError::scratch)?;
                }
                Ok(())
            })?;
        }
        let mut sorted = sorter.finish().map_err(StoreError::scratch)?;
        let mut out = Vec::new();
        let mut last: Option<u64> = None;
        while let Some(bytes) = sorted.pull().map_err(StoreError::scratch)? {
            if bytes.len() != 8 {
                return Err(StoreError::scratch(StoreError::Corrupt(
                    "corrupt IP rich-value sort record".into(),
                ))
                .into());
            }
            let val = u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            if last != Some(val) {
                out.push(val);
                last = Some(val);
            }
        }
        Ok(out)
    }
}

// --- BuildWork ---------------------------------------------------------------------------------

struct WorkInner {
    changed: ChangedKeys,
    fresh: FreshStage,
    ops: OpStage,
    bases: BaseSpools,
    ip_runs: IpRunsStage,
    sql: Option<Arc<WorkDb>>,
}

/// All disposable per-build state for one bundle: file-backed key/op/base/IP-run staging plus an
/// optional lazily created SQLite [`WorkDb`] for callers (`ipfold`, `tier`) that still use SQL.
///
/// Callback-accepting methods (`fresh_shard_keys`, `merged_shard_keys` on the prefetched path,
/// `for_each_op`, `for_each_ip_run`) hold `self.inner` across callback invocations; callbacks must
/// not re-enter `BuildWork`.
pub(crate) struct BuildWork {
    fs: FsRef,
    staging: PathBuf,
    work_dir: PathBuf,
    inner: Mutex<WorkInner>,
}

impl std::fmt::Debug for BuildWork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuildWork")
            .field("staging", &self.staging)
            .finish_non_exhaustive()
    }
}

impl BuildWork {
    pub(crate) fn new(
        bundle: &str,
        fs: FsRef,
        staging: PathBuf,
        work_dir: PathBuf,
        limits: SpillLimits,
    ) -> BuildWork {
        let seed = bundle_hash_seed(bundle);
        BuildWork {
            fs,
            staging,
            work_dir,
            inner: Mutex::new(WorkInner {
                changed: ChangedKeys::new(limits.changed_bytes),
                fresh: FreshStage::new(seed),
                ops: OpStage::new(limits.ops_bytes),
                bases: BaseSpools::default(),
                ip_runs: IpRunsStage::new(limits.ip_runs),
                sql: None,
            }),
        }
    }

    /// Returns the lazily created SQLite [`WorkDb`] (used by `ipfold` and `tier`).
    pub(crate) fn sql_db(&self) -> Result<Arc<WorkDb>> {
        let mut g = lock(&self.inner);
        if let Some(db) = g.sql.as_ref() {
            return Ok(db.clone());
        }
        std::fs::create_dir_all(&self.work_dir)
            .with_context(|| format!("creating {}", self.work_dir.display()))?;
        let db = Arc::new(WorkDb::create_at(self.work_dir.join(temp_name(PREFIX)))?);
        g.sql = Some(db.clone());
        Ok(db)
    }

    /// Returns the SQLite [`WorkDb`] only if it was already opened (never creates one).
    pub(crate) fn existing_sql_db(&self) -> Option<Arc<WorkDb>> {
        lock(&self.inner).sql.clone()
    }

    pub(crate) fn add_changed(&self, keys: &[String]) -> Result<usize> {
        lock(&self.inner).changed.add(&self.fs, &self.staging, keys)
    }

    /// Makes every key of `head` a changed key, or (`auto_only`) every auto key.
    pub(crate) fn add_changed_head(&self, head: Arc<KeySetView>, auto_only: bool) {
        lock(&self.inner).changed.add_head(head, auto_only);
    }

    pub(crate) fn changed_after(
        &self,
        after: &str,
        limit: usize,
        head_err: HeadErr<'_>,
    ) -> Result<ChangedPage> {
        lock(&self.inner).changed.changed_after(after, limit, head_err)
    }

    pub(crate) fn is_changed(&self, key: &str, head_err: HeadErr<'_>) -> Result<bool> {
        lock(&self.inner).changed.is_changed(key, head_err)
    }

    pub(crate) fn release_changed(&self) {
        lock(&self.inner).changed.release();
    }

    pub(crate) fn write(&self, fresh: bool, ops: &[Op]) -> Result<()> {
        let mut g = lock(&self.inner);
        if fresh {
            g.fresh.write(&self.fs, &self.staging, ops)
        } else {
            g.ops.write(&self.fs, &self.staging, ops)
        }
    }

    pub(crate) fn fresh_kept(&self, key: &str) -> Result<Option<(Part, u64)>> {
        lock(&self.inner).fresh.kept(&self.fs, &self.staging, key)
    }

    pub(crate) fn op_new(&self, key: &str) -> Result<Option<Option<(Part, u64)>>> {
        lock(&self.inner).ops.op_new(&self.fs, &self.staging, key)
    }

    pub(crate) fn changed_values(&self, limit: usize) -> Result<Vec<String>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        lock(&self.inner).ops.for_each(&self.fs, &self.staging, |k, op| {
            let old_pv = op.old.map(|(p, _, v)| (p, v));
            let new_pv = op.new.map(|(p, _, v)| (p, v));
            if old_pv != new_pv {
                out.push(k.to_string());
                if out.len() >= limit {
                    return Ok(false);
                }
            }
            Ok(true)
        })?;
        Ok(out)
    }

    pub(crate) fn staged_counts(&self, part: Part) -> Vec<(i64, i64)> {
        lock(&self.inner).fresh.staged_counts(part)
    }

    pub(crate) fn renumber_staged(&self, part: Part, from: i64, to: i64, shard: u32) {
        lock(&self.inner).fresh.renumber_staged(part, from, to, shard);
    }

    pub(crate) fn op_counts(&self, part: Part) -> ShardOps {
        lock(&self.inner).ops.op_counts(part)
    }

    pub(crate) fn touched(&self) -> HashMap<(Part, u32), TouchedKeys> {
        lock(&self.inner).ops.touched()
    }

    pub(crate) fn op_cursor(&self) -> Result<OpCursor> {
        lock(&self.inner).ops.cursor(&self.fs, &self.staging)
    }

    pub(crate) fn prefetch_bases(
        &self,
        view: &KeySetView,
        part: Part,
        sources: &[u32],
        map_head_err: impl Fn(StoreError) -> anyhow::Error,
    ) -> Result<()> {
        lock(&self.inner)
            .bases
            .prefetch(&self.fs, &self.staging, view, part, sources, map_head_err)
    }

    pub(crate) fn fresh_shard_keys(
        &self,
        part: Part,
        sources: &[u32],
        f: &mut dyn FnMut(&str, u64) -> Result<()>,
    ) -> Result<()> {
        lock(&self.inner)
            .fresh
            .shard_keys(&self.fs, &self.staging, part, sources, f)
    }

    /// Streams `(key, value)` for `sources` of `part` after applying ops. Uses prefetched base
    /// spools when available; otherwise streams a 2-way merge directly over `view.walk("")`.
    pub(crate) fn merged_shard_keys(
        &self,
        view: &KeySetView,
        part: Part,
        sources: &[u32],
        map_err: impl Fn(StoreError) -> anyhow::Error,
        f: &mut dyn FnMut(&str, u64) -> Result<()>,
    ) -> Result<()> {
        if sources.is_empty() {
            return Ok(());
        }
        let want: BTreeSet<u32> = sources.iter().copied().collect();
        let mut g = lock(&self.inner);
        let mut ops = g.ops.cursor(&self.fs, &self.staging)?;
        if g.bases.has_all(part, &want) {
            let pi = part_idx(part);
            let sp_refs: Vec<&Spool> = want.iter().filter_map(|s| g.bases.spools[pi].get(s)).collect();
            let mut rows = MergedSpools::new(&sp_refs)?;
            merge_rows_with_ops(&mut || rows.next(), &mut ops, part, &want, f)
        } else {
            drop(g);
            let mut walk = view.walk("").map_err(&map_err)?;
            merge_rows_with_ops(
                &mut || loop {
                    let Some((k, rec)) = walk.pull().map_err(&map_err)? else {
                        return Ok(None);
                    };
                    if rec.part == part && want.contains(&view.shard_of(part, view.hash(k.as_bytes()))) {
                        return Ok(Some((k, rec.value)));
                    }
                },
                &mut ops,
                part,
                &want,
                f,
            )
        }
    }

    pub(crate) fn shard_changes(&self, part: Part, shard: u32) -> Result<Vec<KeyChange>> {
        lock(&self.inner)
            .ops
            .shard_changes(&self.fs, &self.staging, part, shard)
    }

    pub(crate) fn fresh_rich_values(&self) -> Vec<u64> {
        lock(&self.inner).fresh.rich_values()
    }

    pub(crate) fn ops_rich_values(&self, head_rich: &BTreeMap<u64, u64>) -> Result<Vec<u64>> {
        lock(&self.inner)
            .ops
            .rich_values(&self.fs, &self.staging, head_rich)
    }

    pub(crate) fn stage_ip_runs(&self, shards: &[(IpShardId, Vec<Run>)]) -> Result<()> {
        lock(&self.inner).ip_runs.stage(&self.fs, &self.staging, shards)
    }

    pub(crate) fn new_ip_runs(&self, shard: IpShardId) -> Result<Vec<Run>> {
        lock(&self.inner).ip_runs.runs_of(shard)
    }

    pub(crate) fn for_each_ip_run(&self, shard: IpShardId, f: impl FnMut(Run) -> Result<()>) -> Result<()> {
        lock(&self.inner).ip_runs.for_each(shard, f)
    }

    pub(crate) fn new_ip_rich_values(&self) -> Result<Vec<u64>> {
        lock(&self.inner).ip_runs.rich_values(&self.fs, &self.staging)
    }

    /// Drops per-shard assembly spools (`BaseSpools` and `OpStage::change_spools`) once shard
    /// assembly is complete so commit does not hold them on disk alongside new base/delta files.
    pub(crate) fn release_assembly_spools(&self) {
        let mut g = lock(&self.inner);
        g.bases.spools = [BTreeMap::new(), BTreeMap::new()];
        g.ops.change_spools = [BTreeMap::new(), BTreeMap::new()];
    }

    pub(crate) fn masked_changes(&self, fresh: bool, mask: u64) -> Result<Vec<(String, Option<u64>)>> {
        let mut g = lock(&self.inner);
        if fresh {
            return g.fresh.masked_changes(&self.fs, &self.staging, mask);
        }
        let mut out = Vec::new();
        g.ops.for_each(&self.fs, &self.staging, |k, op| {
            let old_hit = op.old.is_some_and(|(_, _, v)| v & mask != 0);
            let new_val = op.new.map(|(_, _, v)| v).filter(|v| v & mask != 0);
            if old_hit || new_val.is_some() {
                out.push((k.to_string(), new_val));
            }
            Ok(true)
        })?;
        Ok(out)
    }

    pub(crate) fn take_fresh_for_commit(&self, drop_cold: bool) -> Result<(Option<(Temp, KvMeta)>, Counts)> {
        lock(&self.inner)
            .fresh
            .take_for_commit(&self.fs, &self.staging, drop_cold)
    }

    pub(crate) fn op_count(&self) -> u64 {
        lock(&self.inner).ops.total_rows
    }

    pub(crate) fn for_each_op(&self, f: impl FnMut(&str, &CompactOp) -> Result<bool>) -> Result<()> {
        lock(&self.inner).ops.for_each(&self.fs, &self.staging, f)
    }

    #[cfg(any(test, feature = "testkit"))]
    pub(crate) fn table_rows(&self, bundle: &str, table: &str) -> Result<i64> {
        let mut g = lock(&self.inner);
        match table {
            "bundle_build_keys" => {
                let (mut n, mut at) = (0, Some(String::new()));
                while let Some(after) = at {
                    let page = g.changed.changed_after(&after, usize::MAX, &anyhow::Error::new)?;
                    n += page.keys.len();
                    at = page.next;
                }
                Ok(crate::util::sat_i64(n))
            }
            "bundle_build_fresh" => Ok(crate::util::sat_i64(
                usize::try_from(g.fresh.total_rows).unwrap_or(usize::MAX),
            )),
            "bundle_build_ops" => Ok(crate::util::sat_i64(
                usize::try_from(g.ops.total_rows).unwrap_or(usize::MAX),
            )),
            "bundle_build_ip_runs" => Ok(crate::util::sat_i64(
                usize::try_from(g.ip_runs.total_runs).unwrap_or(usize::MAX),
            )),
            _ => match g.sql.as_ref() {
                Some(db) => db.with(|c| {
                    Ok(c.query_row(
                        &format!("SELECT count(*) FROM {table} WHERE bundle_id = ?1"),
                        [bundle],
                        |r| r.get(0),
                    )?)
                }),
                None => Ok(0),
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn has_sql_db(&self) -> bool {
        lock(&self.inner).sql.is_some()
    }

    #[cfg(test)]
    pub(crate) fn test_counters(&self) -> (u64, u64, u64, u64) {
        let g = lock(&self.inner);
        (
            g.changed.compacted_bytes,
            g.ops.compacted_bytes,
            g.fresh.base_scans,
            g.ops.op_scans,
        )
    }

    #[cfg(test)]
    pub(crate) fn fresh_run_count(&self) -> usize {
        lock(&self.inner).fresh.runs.len()
    }

    #[cfg(test)]
    pub(crate) fn set_rich_limit(&self, limit: usize) {
        let mut g = lock(&self.inner);
        g.ops.rich_limit = limit;
        g.ip_runs.rich_limit = limit;
    }

    #[cfg(test)]
    pub(crate) fn rich_overflowed(&self) -> (bool, bool) {
        let g = lock(&self.inner);
        (g.ops.rich_overflowed, g.ip_runs.rich_overflowed)
    }

    #[cfg(test)]
    pub(crate) fn set_filter_budget(&self, budget: u64) {
        let mut g = lock(&self.inner);
        g.changed.filter_budget = budget;
        g.fresh.filter_budget = budget;
        g.ops.filter_budget = budget;
    }

    #[cfg(test)]
    pub(crate) fn loaded_filter_bytes(&self) -> (u64, u64, u64) {
        let g = lock(&self.inner);
        (
            loaded_filter_bytes(&g.changed.runs),
            loaded_filter_bytes(&g.fresh.runs),
            loaded_filter_bytes(&g.ops.runs),
        )
    }
}

fn merge_rows_with_ops(
    next_row: &mut dyn FnMut() -> Result<Option<(String, u64)>>,
    ops: &mut OpCursor,
    part: Part,
    want: &BTreeSet<u32>,
    f: &mut dyn FnMut(&str, u64) -> Result<()>,
) -> Result<()> {
    let mut row = next_row()?;
    let mut op = ops.next()?;
    let stays = |o: &CompactOp| -> Option<u64> {
        o.new
            .filter(|(p, s, _)| *p == part && want.contains(s))
            .map(|(_, _, v)| v)
    };
    loop {
        match (&row, &op) {
            (None, None) => break,
            (Some((rk, rv)), None) => {
                f(rk, *rv)?;
                row = next_row()?;
            }
            (None, Some((ok, o))) => {
                if let Some(v) = stays(o) {
                    f(ok, v)?;
                }
                op = ops.next()?;
            }
            (Some((rk, rv)), Some((ok, o))) => match rk.cmp(ok) {
                Ordering::Less => {
                    f(rk, *rv)?;
                    row = next_row()?;
                }
                Ordering::Greater => {
                    if let Some(v) = stays(o) {
                        f(ok, v)?;
                    }
                    op = ops.next()?;
                }
                Ordering::Equal => {
                    if let Some(v) = stays(o) {
                        f(ok, v)?;
                    }
                    row = next_row()?;
                    op = ops.next()?;
                }
            },
        }
    }
    Ok(())
}
