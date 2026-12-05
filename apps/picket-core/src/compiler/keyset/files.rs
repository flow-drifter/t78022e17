//! The key set over key-set files ([`super`] module docs): the head's reads ([`KvHead`]), a
//! build's ([`KvBuild`]), and the files a commit writes ([`prepare`]).
//!
//! A read that joins the head with a build's work walks the head in key order once for the
//! whole set of shards it needs (the shard of a key follows from its hash and the view's shard
//! directories), and looks a key up in the work file, or reads the work in key order beside it.
//! Nothing walks the head per shard.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use picket_bundle::hash::KeyHash;
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::shard_dir::ShardDir;
use picket_bundle::writer::KeyChange;
use picket_rules::compile::Part;
use rusqlite::{Connection, OptionalExtension, params};

use super::super::store::{parse_part, part_text};
use super::sql::SqlKeys;
use super::{
    Assembled, BuildKeys, CommitPlan, KeySet, KeyState, Keys, Op, Prepared, Scanned, Seed, ShardOps,
};
use crate::store::StoreError;
use crate::store::control::{self, Placed, Temp};
use crate::store::keys::{
    self, Counts, Dirs, FileRow, KeyLookup, KeyRec, KeyRegistry, KeySetView, RICH, StoreRow, decode_run,
    encode_rec, run_key, run_value,
};
use crate::store::kv::{KvFile, KvKind, KvMeta, KvWriter};
use crate::store::sort::{Sorter, temp_name};

/// Deltas after a base before a commit merges them into a new base (decision 0003).
pub const MAX_DELTAS: usize = 8;
/// The auto tier's name.
const IT: &str = "auto";
/// Keys a seed adds to the work file at a time.
const SEED_BATCH: usize = 10_000;
/// Memory of the rank sort.
const RANK_SORT_BYTES: usize = 8 << 20;

/// A store error of a read of `view`: damage marks the bundle (its next build is a full one)
/// when `view` is still its current one.
fn store_err(reg: &KeyRegistry, view: &Arc<KeySetView>, e: StoreError) -> anyhow::Error {
    if e.is_damage() && Arc::ptr_eq(view, &reg.view(&view.bundle)) {
        reg.found_damage(&view.bundle, &e);
    }
    anyhow::Error::new(e).context(format!("key set of bundle {}", view.bundle))
}

/// The later of a key's last hit and its rank time, as the SQL `max(coalesce(…), coalesce(…))`.
fn rank_text(hit: Option<String>, rank_at: Option<&str>) -> String {
    let hit = hit.unwrap_or_default();
    let at = rank_at.unwrap_or("");
    if hit.as_str() >= at { hit } else { at.to_string() }
}

/// A rank time as a key that sorts most recent first (as the re-rank's `rank_key`), then the
/// key's hash.
fn rank_record(r: &str, hash: KeyHash) -> Vec<u8> {
    let mut v: Vec<u8> = r.bytes().map(|b| !b).collect();
    v.push(0xFF);
    v.extend_from_slice(&hash.0.to_be_bytes());
    v
}

fn rank_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.cmp(b)
}

/// The rank time and hash of a [`rank_record`].
fn from_rank_record(rec: &[u8]) -> Option<(String, Vec<u8>)> {
    let at = rec.len().checked_sub(17)?;
    let r: Vec<u8> = rec.get(..at)?.iter().map(|b| !b).collect();
    Some((String::from_utf8(r).ok()?, rec.get(at + 1..)?.to_vec()))
}

// --- head --------------------------------------------------------------------------------------

/// Lazily promotes [`KvHead`] point reads from one-shot [`KeySetView::get`] (zero cursor
/// allocation for browser-list / retention / single-key callers) to a persistent [`KeyLookup`]
/// once a strictly ascending second lookup is observed.
enum HeadReader {
    Direct { last_key: Option<String> },
    Cursor(KeyLookup),
}

/// The head's reads: one view of a bundle's key set, hits through `c`.
pub struct KvHead<'c> {
    c: &'c Connection,
    reg: KeyRegistry,
    view: Arc<KeySetView>,
    reader: RefCell<HeadReader>,
}

impl<'c> KvHead<'c> {
    pub fn new(c: &'c Connection, reg: KeyRegistry, view: Arc<KeySetView>) -> KvHead<'c> {
        KvHead {
            c,
            reg,
            view,
            reader: RefCell::new(HeadReader::Direct { last_key: None }),
        }
    }

    fn r<T>(&self, r: crate::store::Result<T>) -> Result<T> {
        r.map_err(|e| store_err(&self.reg, &self.view, e))
    }

    fn lookup_rec(&self, key: &str) -> Result<Option<KeyRec>> {
        let mut rd = self.reader.borrow_mut();
        match &mut *rd {
            HeadReader::Direct { last_key } => {
                if let Some(prev) = last_key.as_deref()
                    && key > prev
                {
                    let mut lk = self.view.lookup();
                    let res = self.r(lk.get(key));
                    *rd = HeadReader::Cursor(lk);
                    res
                } else {
                    *last_key = Some(key.to_owned());
                    self.r(self.view.get(key))
                }
            }
            HeadReader::Cursor(lk) => self.r(lk.get(key)),
        }
    }

    fn state(&self, key: &str, rec: KeyRec) -> KeyState {
        KeyState {
            part: rec.part,
            shard: self.view.shard_of(rec.part, self.view.hash(key.as_bytes())),
            value: rec.value,
            tier: rec.tier,
            rank_at: rec.rank_at,
        }
    }

    /// The key's last hit, when it is before `before` (`None`: any).
    fn hit(&self, hash: KeyHash, before: Option<&str>) -> Result<Option<String>> {
        let mut st = self.c.prepare_cached(
            "SELECT last_hit_at FROM bundle_key_hits WHERE bundle_id = ?1 AND hash128 = ?2",
        )?;
        let at: Option<String> = st
            .query_row(params![self.view.bundle, &hash.0.to_be_bytes()[..]], |r| r.get(0))
            .optional()?;
        Ok(at.filter(|a| before.is_none_or(|b| a.as_str() < b)))
    }

    /// Calls `f` with every cold auto key hit after `since`, until it says stop.
    /// The hits are read as they come, not held.
    fn cold_hits(&self, since: &str, f: &mut dyn FnMut(&str) -> Result<bool>) -> Result<()> {
        let mut st = self.c.prepare_cached(
            "SELECT hash128, key FROM bundle_key_hits WHERE bundle_id = ?1 AND last_hit_at > ?2",
        )?;
        let mut rows = st.query(params![self.view.bundle, since])?;
        let cold_it = |rec: &KeyRec| rec.part == Part::Cold && rec.tier.as_deref() == Some(IT);
        // A hit without its key: those are found by their hash in one pass over the head.
        let mut unnamed: HashSet<[u8; 16]> = HashSet::new();
        while let Some(row) = rows.next()? {
            let h: Vec<u8> = row.get(0)?;
            let key: Option<String> = row.get(1)?;
            match key {
                Some(k) => {
                    let named = self.r(self.view.get(&k))?;
                    if named.as_ref().is_some_and(cold_it)
                        && self.view.hash(k.as_bytes()).0.to_be_bytes()[..] == h[..]
                        && !f(&k)?
                    {
                        return Ok(());
                    }
                }
                None => {
                    if let Ok(h) = <[u8; 16]>::try_from(h.as_slice()) {
                        unnamed.insert(h);
                    }
                }
            }
        }
        if unnamed.is_empty() {
            return Ok(());
        }
        let mut w = self.r(self.view.walk(""))?;
        while let Some((k, rec)) = self.r(w.pull())? {
            if cold_it(&rec) && unnamed.contains(&self.view.hash(k.as_bytes()).0.to_be_bytes()) && !f(&k)? {
                return Ok(());
            }
        }
        Ok(())
    }
}

impl KeySet for KvHead<'_> {
    fn get(&self, key: &str) -> Result<Option<KeyState>> {
        Ok(self.lookup_rec(key)?.map(|r| self.state(key, r)))
    }

    fn has(&self, key: &str) -> Result<bool> {
        Ok(self.lookup_rec(key)?.is_some())
    }

    fn any_below(&self, key: &str, mask: u64) -> Result<bool> {
        let (lo, hi) = (format!("{key}."), format!("{key}/"));
        let mut w = self.r(self.view.walk(&lo))?;
        while let Some((k, rec)) = self.r(w.pull())? {
            if k >= hi {
                break;
            }
            if k != lo && rec.value & mask != 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn scan(&self, after: &str, limit: usize) -> Result<Vec<Scanned>> {
        let mut out = Vec::new();
        let mut w = self.r(self.view.walk(after))?;
        while out.len() < limit {
            let Some((k, rec)) = self.r(w.pull())? else { break };
            if k.as_str() == after && !after.is_empty() {
                continue;
            }
            let hash = self.view.hash(k.as_bytes());
            let rank = rank_text(self.hit(hash, None)?, rec.rank_at.as_deref());
            out.push(Scanned {
                key: k,
                part: rec.part,
                tier: rec.tier,
                hash128: hash.0.to_be_bytes().to_vec(),
                rank,
            });
        }
        Ok(out)
    }

    fn fixed_hot(&self) -> Result<i64> {
        let mut n = 0i64;
        let mut w = self.r(self.view.walk(""))?;
        while let Some((_, rec)) = self.r(w.pull())? {
            if rec.part == Part::Hot && rec.tier.as_deref() != Some(IT) {
                n += 1;
            }
        }
        Ok(n)
    }

    fn ranked_at(&self, before: &str, offset: i64) -> Result<Option<(String, Vec<u8>)>> {
        let mut sorter = Sorter::new(
            self.reg.fs(),
            &self.reg.staging(),
            "keyrank",
            RANK_SORT_BYTES,
            rank_cmp,
        );
        let mut w = self.r(self.view.walk(""))?;
        while let Some((k, rec)) = self.r(w.pull())? {
            if rec.tier.as_deref() != Some(IT) {
                continue;
            }
            let hash = self.view.hash(k.as_bytes());
            let r = rank_text(self.hit(hash, Some(before))?, rec.rank_at.as_deref());
            self.r(sorter.push(&rank_record(&r, hash)))?;
        }
        let mut sorted = self.r(sorter.finish())?;
        let mut left = u64::try_from(offset.max(0)).unwrap_or(0);
        while let Some(rec) = self.r(sorted.pull())? {
            if left == 0 {
                return from_rank_record(rec)
                    .map(Some)
                    .ok_or_else(|| anyhow!("a rank record does not decode"));
            }
            left -= 1;
        }
        Ok(None)
    }

    fn rank_of(&self, key: &str, before: &str) -> Result<Option<String>> {
        let Some(rec) = self.lookup_rec(key)? else {
            return Ok(None);
        };
        let hash = self.view.hash(key.as_bytes());
        Ok(Some(rank_text(
            self.hit(hash, Some(before))?,
            rec.rank_at.as_deref(),
        )))
    }

    fn cold_hit_after(&self, since: &str) -> Result<bool> {
        let mut found = false;
        self.cold_hits(since, &mut |_| {
            found = true;
            Ok(false)
        })?;
        Ok(found)
    }

    fn ip_runs(&self, shard: IpShardId) -> Result<Vec<Run>> {
        self.r(self.view.runs_of(shard))
    }

    fn ip_rich_values(&self) -> Result<Vec<(IpShardId, u64)>> {
        Ok(self
            .view
            .counts
            .ip_rich
            .iter()
            .filter_map(|(s, v)| Some((s.parse::<IpShardId>().ok()?, *v)))
            .collect())
    }
}

// --- build -------------------------------------------------------------------------------------

/// A build's reads and writes: the head's view when the build asked, the work in its work file.
pub struct KvBuild<'c> {
    c: &'c Connection,
    bundle: &'c str,
    fresh: bool,
    keys: Keys,
    view: Arc<KeySetView>,
}

impl<'c> KvBuild<'c> {
    pub fn new(c: &'c Connection, bundle: &'c str, fresh: bool, keys: Keys) -> KvBuild<'c> {
        let view = keys.reg.view(bundle);
        KvBuild {
            c,
            bundle,
            fresh,
            keys,
            view,
        }
    }

    fn head(&self) -> KvHead<'c> {
        KvHead::new(self.c, self.keys.reg.clone(), self.view.clone())
    }

    fn r<T>(&self, r: crate::store::Result<T>) -> Result<T> {
        r.map_err(|e| store_err(&self.keys.reg, &self.view, e))
    }

    /// Runs `f` with the work tables of the build's work file.
    fn with<T>(&self, f: impl FnOnce(&SqlKeys<'_>, &Connection) -> Result<T>) -> Result<T> {
        let work = self.keys.scratch.get(self.bundle)?;
        work.with(|wc| f(&SqlKeys::work(wc, self.bundle, self.fresh), wc))
    }

    /// Adds the keys of the head that `keep` takes to the changed keys, in one pass.
    fn seed_where(&self, keep: impl Fn(&KeyRec) -> bool) -> Result<usize> {
        let mut n = 0usize;
        let mut batch = Vec::with_capacity(SEED_BATCH);
        let mut w = self.r(self.view.walk(""))?;
        while let Some((k, rec)) = self.r(w.pull())? {
            if keep(&rec) {
                batch.push(k);
            }
            if batch.len() >= SEED_BATCH {
                n += self.add_changed(&batch)?;
                batch.clear();
            }
        }
        if !batch.is_empty() {
            n += self.add_changed(&batch)?;
        }
        Ok(n)
    }
}

impl BuildKeys for KvBuild<'_> {
    fn add_changed(&self, keys: &[String]) -> Result<usize> {
        self.with(|s, wc| {
            let tx = wc.unchecked_transaction()?;
            let added = s.add_changed(keys)?;
            tx.commit()?;
            Ok(added)
        })
    }

    fn seed(&self, what: Seed<'_>) -> Result<usize> {
        match what {
            Seed::All => self.seed_where(|_| true),
            Seed::Auto => self.seed_where(|r| r.tier.as_deref() == Some(IT)),
            Seed::ColdHitAfter(since) => {
                let (mut n, mut batch) = (0usize, Vec::with_capacity(SEED_BATCH));
                self.head().cold_hits(since, &mut |k| {
                    batch.push(k.to_string());
                    if batch.len() >= SEED_BATCH {
                        n += self.add_changed(&batch)?;
                        batch.clear();
                    }
                    Ok(true)
                })?;
                if !batch.is_empty() {
                    n += self.add_changed(&batch)?;
                }
                Ok(n)
            }
        }
    }

    fn changed_after(&self, after: &str, limit: usize) -> Result<Vec<String>> {
        self.with(|s, _| s.changed_after(after, limit))
    }

    fn is_changed(&self, key: &str) -> Result<bool> {
        self.with(|s, _| s.is_changed(key))
    }

    fn write(&self, ops: &[Op]) -> Result<()> {
        self.with(|s, wc| {
            let tx = wc.unchecked_transaction()?;
            s.write(ops)?;
            tx.commit()?;
            Ok(())
        })
    }

    fn kept(&self, key: &str) -> Result<Option<(Part, u64)>> {
        if self.fresh {
            return self.with(|s, _| {
                Ok(s.state_in("bundle_build_fresh", key)?
                    .map(|st| (st.part, st.value)))
            });
        }
        if let Some(op) = self.with(|s, _| s.op_new(key))? {
            return Ok(op);
        }
        Ok(self.r(self.view.get(key))?.map(|r| (r.part, r.value)))
    }

    fn changed_values(&self, limit: usize) -> Result<Vec<String>> {
        self.with(|s, _| s.changed_values(limit))
    }

    fn staged_counts(&self, part: Part) -> Result<Vec<(i64, i64)>> {
        self.with(|s, _| s.staged_counts(part))
    }

    fn renumber_staged(&self, part: Part, from: i64, to: i64, shard: u32) -> Result<()> {
        self.with(|s, _| s.renumber_staged(part, from, to, shard))
    }

    fn op_counts(&self, part: Part) -> Result<ShardOps> {
        self.with(|s, _| s.op_counts(part))
    }

    fn touched(&self) -> Result<std::collections::HashMap<(Part, u32), super::TouchedKeys>> {
        self.with(|s, _| s.touched())
    }

    fn shard_hashes(&self, part: Part, shards: &[u32], f: &mut dyn FnMut(u32, KeyHash)) -> Result<()> {
        if shards.is_empty() {
            return Ok(());
        }
        let want: BTreeSet<u32> = shards.iter().copied().collect();
        let view = self.view.clone();
        let reg = self.keys.reg.clone();
        let r = |e| store_err(&reg, &view, e);
        let bundle = self.bundle;
        self.with(|_, wc| {
            // Unchanged keys: the head's keys of the shards without an op.
            let mut has_op =
                wc.prepare_cached("SELECT 1 FROM bundle_build_ops WHERE bundle_id = ?1 AND key = ?2")?;
            let mut w = view.walk("").map_err(r)?;
            while let Some((k, rec)) = w.pull().map_err(r)? {
                if rec.part != part {
                    continue;
                }
                let hash = view.hash(k.as_bytes());
                let s = view.shard_of(part, hash);
                if want.contains(&s) && !has_op.exists(params![bundle, k])? {
                    f(s, hash);
                }
            }
            let mut st = wc.prepare_cached(
                "SELECT new_shard, hash128 FROM bundle_build_ops WHERE bundle_id = ?1 AND new_part = ?2",
            )?;
            let mut rows = st.query(params![bundle, part_text(part)])?;
            while let Some(row) = rows.next()? {
                let s = u32::try_from(row.get::<_, i64>(0)?).unwrap_or(0);
                if want.contains(&s) {
                    let h: Vec<u8> = row.get(1)?;
                    let h = <[u8; 16]>::try_from(h.as_slice()).map_or(0, u128::from_be_bytes);
                    f(s, KeyHash(h));
                }
            }
            Ok(())
        })
    }

    fn prefetch_bases(&self, part: Part, sources: &[u32]) -> Result<()> {
        if self.fresh || sources.is_empty() {
            return Ok(());
        }
        let view = self.view.clone();
        let reg = self.keys.reg.clone();
        let r = |e| store_err(&reg, &view, e);
        let (bundle, pt) = (self.bundle, part_text(part));
        self.with(|_, wc| {
            let mut missing: BTreeSet<u32> = BTreeSet::new();
            {
                let mut st = wc.prepare_cached(
                    "SELECT 1 FROM bundle_build_based WHERE bundle_id = ?1 AND part = ?2 AND shard = ?3",
                )?;
                for s in sources {
                    if !st.exists(params![bundle, pt, i64::from(*s)])? {
                        missing.insert(*s);
                    }
                }
            }
            if missing.is_empty() {
                return Ok(());
            }
            let tx = wc.unchecked_transaction()?;
            {
                let mut ins = tx.prepare_cached(
                    "INSERT OR REPLACE INTO bundle_build_base(bundle_id, part, shard, key, value) VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                let mut w = view.walk("").map_err(r)?;
                while let Some((k, rec)) = w.pull().map_err(r)? {
                    if rec.part != part {
                        continue;
                    }
                    let s = view.shard_of(part, view.hash(k.as_bytes()));
                    if missing.contains(&s) {
                        ins.execute(params![bundle, pt, i64::from(s), k, rec.value.cast_signed()])?;
                    }
                }
                let mut done =
                    tx.prepare_cached("INSERT OR IGNORE INTO bundle_build_based(bundle_id, part, shard) VALUES (?1, ?2, ?3)")?;
                for s in &missing {
                    done.execute(params![bundle, pt, i64::from(*s)])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    fn shard_keys(
        &self,
        part: Part,
        sources: &[u32],
        f: &mut dyn FnMut(&str, u64) -> Result<()>,
    ) -> Result<()> {
        self.prefetch_bases(part, sources)?;
        self.with(|s, _| s.shard_keys(part, sources, f))
    }

    fn shard_changes(&self, part: Part, shard: u32) -> Result<Vec<KeyChange>> {
        self.with(|s, _| s.shard_changes(part, shard))
    }

    fn rich_values(&self) -> Result<Vec<u64>> {
        if self.fresh {
            return self.with(|s, _| s.rich_values());
        }
        let mut counts = self.view.counts.rich.clone();
        let bundle = self.bundle;
        let news = self.with(|_, wc| {
            let mut st = wc.prepare_cached(
                "SELECT old_value FROM bundle_build_ops WHERE bundle_id = ?1 AND old_value IS NOT NULL
                   AND (old_value & 256) <> 0",
            )?;
            let mut rows = st.query([bundle])?;
            while let Some(r) = rows.next()? {
                let v = r.get::<_, i64>(0)?.cast_unsigned();
                if let Some(n) = counts.get_mut(&v) {
                    *n = n.saturating_sub(1);
                }
            }
            let mut st = wc.prepare_cached(
                "SELECT DISTINCT new_value FROM bundle_build_ops WHERE bundle_id = ?1 AND new_value IS NOT NULL
                   AND (new_value & 256) <> 0",
            )?;
            let v = st
                .query_map([bundle], |r| Ok(r.get::<_, i64>(0)?.cast_unsigned()))?
                .collect::<rusqlite::Result<Vec<u64>>>()?;
            Ok(v)
        })?;
        let mut out: Vec<u64> = counts
            .into_iter()
            .filter(|(_, n)| *n > 0)
            .map(|(v, _)| v)
            .collect();
        out.extend(news);
        Ok(out)
    }

    fn stage_ip_runs(&self, shards: &[(IpShardId, Vec<Run>)]) -> Result<()> {
        self.with(|s, wc| {
            let tx = wc.unchecked_transaction()?;
            s.stage_ip_runs(shards)?;
            tx.commit()?;
            Ok(())
        })
    }

    fn new_ip_runs(&self, shard: IpShardId) -> Result<Vec<Run>> {
        self.with(|s, _| s.runs_from("bundle_build_ip_runs", shard))
    }

    fn new_ip_rich_values(&self) -> Result<Vec<u64>> {
        self.with(|s, _| s.new_ip_rich_values())
    }

    fn masked_changes(&self, mask: u64) -> Result<Vec<(String, Option<u64>)>> {
        // Both kinds of build keep what this reads in the work file: a fresh build's staged
        // keys, another's ops.
        self.with(|s, _| s.masked_changes(mask))
    }
}

// --- commit ------------------------------------------------------------------------------------

/// A commit's swap, once its transaction committed ([`Prepared::commit`]).
pub struct Staged {
    pub(super) reg: KeyRegistry,
    pub(super) fresh: bool,
    pub(super) bundle: String,
    pub(super) view: KeySetView,
    pub(super) placed: Vec<Placed>,
    /// Files the row named before and names no more.
    pub(super) gone: Vec<std::path::PathBuf>,
}

impl Staged {
    /// Hands the files and the view swap to the publication whose transaction names them.
    pub fn into_swaps(self, swaps: &mut crate::store::publish::Swaps) {
        let Staged {
            reg,
            fresh,
            bundle,
            view,
            placed,
            gone,
        } = self;
        swaps.keep(placed);
        swaps.then(move || {
            // The files of the view replaced go with their last reader. A file the row named
            // that no view holds (one a start found damaged, and the rest of its set, which
            // was never opened) has no reader: it goes now.
            let held: Vec<std::path::PathBuf> = reg.view(&bundle).files().map(|f| f.path().to_path_buf()).collect();
            reg.install(view);
            for path in gone.iter().filter(|p| !held.contains(p)) {
                if let Err(e) = reg.fs().unlink(path) {
                    tracing::warn!(path = %path.display(), error = %e, "cannot remove a replaced key-set file");
                }
            }
            // A full build replaced whatever was damaged.
            if fresh {
                reg.clear_damaged(&bundle);
            }
        });
    }
}

/// The numbers a commit's files take: the key set's directory and the first of three file
/// numbers, with the row they replace. Committed before any file is placed, so a number is
/// never handed out twice.
fn numbers(c: &mut Connection, bundle: &str) -> Result<(u64, u64, Option<StoreRow>)> {
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let old = keys::row(&tx, bundle)?;
    let dir = match &old {
        Some(r) => r.dir,
        None => control::alloc_seq(&tx)?,
    };
    let seq = control::alloc_seqs(&tx, 3)?;
    tx.commit()?;
    Ok((dir, seq, old))
}

/// [`super::Keys::prepare`].
pub async fn prepare(keys: &Keys, db: &crate::db::Db, plan: CommitPlan) -> Result<Prepared> {
    let b = plan.bundle.clone();
    let (dir, seq, old) = db.write(move |c| numbers(c, &b)).await?;
    let keys = keys.clone();
    tokio::task::spawn_blocking(move || write_commit(&keys, plan, dir, seq, old.as_ref()))
        .await
        .context("writing a key set's files stopped")?
}

/// [`prepare`] on one connection, without the runtime (tests and tools).
pub(super) fn prepare_on(keys: &Keys, c: &mut Connection, plan: CommitPlan) -> Result<Prepared> {
    let (dir, seq, old) = numbers(c, &plan.bundle)?;
    write_commit(keys, plan, dir, seq, old.as_ref())
}

/// The shard directories a commit records: those of the head it assembled.
fn dirs_of(a: Option<&Assembled>) -> Option<Dirs> {
    let a = a?;
    let of = |p: Part| {
        a.renumber
            .iter()
            .find(|(pt, _, _)| *pt == p)
            .map(|(_, d, _)| d.entries().to_vec())
    };
    Some(Dirs {
        hot: of(Part::Hot).unwrap_or_else(|| ShardDir::single(0).entries().to_vec()),
        cold: of(Part::Cold),
    })
}

/// One file of a commit being written under `staging/`.
struct NewFile {
    tmp: Temp,
    w: Option<KvWriter>,
}

impl NewFile {
    fn create(reg: &KeyRegistry, kind: KvKind) -> Result<NewFile> {
        let tmp = Temp::at(reg.fs(), reg.staging().join(temp_name("kv")));
        let w = KvWriter::create(reg.fs(), tmp.path(), &reg.staging(), kind)?;
        Ok(NewFile { tmp, w: Some(w) })
    }

    fn add(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        match self.w.as_mut() {
            Some(w) => Ok(w.add(key, value)?),
            None => Err(anyhow!("a key-set file written after its end")),
        }
    }

    fn finish(&mut self) -> Result<KvMeta> {
        match self.w.take() {
            Some(w) => Ok(w.finish()?),
            None => Err(anyhow!("a key-set file finished twice")),
        }
    }
}

/// The files of a commit placed and opened, with their rows.
struct Written {
    placed: Vec<Placed>,
    rows: Vec<FileRow>,
}

impl Written {
    fn place(
        &mut self,
        reg: &KeyRegistry,
        dir: u64,
        f: NewFile,
        meta: &KvMeta,
        name: String,
    ) -> Result<Arc<KvFile>> {
        let mut placed =
            control::place_at(reg.fs(), &reg.bundles_root(), &reg.bundle_dir(dir), f.tmp, &name)?;
        // A commit that fails takes a directory it made with its last file.
        if let Some(first) = self.placed.first() {
            placed.share_dir(first);
        }
        let row = FileRow::of(name, meta);
        let file = reg.open(dir, &row)?;
        self.placed.push(placed);
        self.rows.push(row);
        Ok(file)
    }
}

/// Writes a base of the keys `next` gives (key order), without the cold ones when `drop_cold`;
/// counts them into `counts`. `None` when there is no key.
fn write_base(
    reg: &KeyRegistry,
    drop_cold: bool,
    counts: &mut Counts,
    next: &mut dyn FnMut() -> Result<Option<(String, KeyRec)>>,
) -> Result<Option<(NewFile, KvMeta)>> {
    let mut f = NewFile::create(reg, KvKind::Base)?;
    let mut buf = Vec::new();
    while let Some((k, rec)) = next()? {
        if drop_cold && rec.part == Part::Cold {
            continue;
        }
        counts.count(rec.part, rec.value, true);
        buf.clear();
        encode_rec(&rec, &mut buf);
        f.add(k.as_bytes(), Some(&buf))?;
    }
    let meta = f.finish()?;
    Ok((meta.records > 0).then_some((f, meta)))
}

fn rec_of(
    part: Option<String>,
    value: Option<i64>,
    tier: Option<String>,
    rank_at: Option<String>,
) -> Option<KeyRec> {
    Some(KeyRec {
        part: parse_part(part.as_deref()?)?,
        value: value?.cast_unsigned(),
        tier,
        rank_at,
    })
}

/// Writes a commit's files under `staging/`, places them in the key set's directory, and makes
/// its row and view (module docs of [`super`]).
fn write_commit(
    keys: &Keys,
    plan: CommitPlan,
    dir: u64,
    seq: u64,
    old: Option<&StoreRow>,
) -> Result<Prepared> {
    let reg = &keys.reg;
    let view = reg.view(&plan.bundle);
    let work = keys.scratch.get(&plan.bundle)?;
    let b = plan.bundle.as_str();
    let fresh = plan.fresh;
    let assembled = plan.assembled.as_ref();
    let drop_cold = assembled.is_some_and(|a| a.drop_cold);
    let r = |e| store_err(reg, &view, e);
    let mut out = Written {
        placed: Vec::new(),
        rows: Vec::new(),
    };
    // A file the new view keeps from the old one keeps its row (when the scrub read it).
    let kept_row = |f: &Arc<KvFile>| -> FileRow {
        let name = f
            .path()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        old.and_then(|o| o.files.iter().find(|r| r.file == name).cloned())
            .unwrap_or_else(|| FileRow::of(name, f.meta()))
    };
    let mut counts = if fresh {
        Counts::default()
    } else {
        view.counts.clone()
    };
    let mut new_keys: Vec<Arc<KvFile>> = Vec::new();
    let mut kept_keys: Vec<Arc<KvFile>> = Vec::new();

    if fresh {
        counts = Counts::default();
        let base = work.with(|wc| {
            let mut st = wc.prepare(
                "SELECT key, part, value, tier, rank_at FROM bundle_build_fresh WHERE bundle_id = ?1 ORDER BY key",
            )?;
            let mut rows = st.query([b])?;
            write_base(reg, drop_cold, &mut counts, &mut || {
                Ok(match rows.next()? {
                    Some(row) => {
                        let key: String = row.get(0)?;
                        rec_of(row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?).map(|r| (key, r))
                    }
                    None => None,
                })
            })
        })?;
        if let Some((f, meta)) = base {
            new_keys.push(out.place(reg, dir, f, &meta, KvKind::Base.file_name(seq))?);
        }
    } else {
        // The delta: every op's key, its new record or a tombstone.
        let delta = work.with(|wc| {
            let mut st = wc.prepare(
                "SELECT key, old_part, old_value, new_part, new_value, tier, rank_at FROM bundle_build_ops
                 WHERE bundle_id = ?1 ORDER BY key",
            )?;
            let mut rows = st.query([b])?;
            let mut f = NewFile::create(reg, KvKind::Delta)?;
            let mut buf = Vec::new();
            while let Some(row) = rows.next()? {
                let key: String = row.get(0)?;
                let old_part: Option<String> = row.get(1)?;
                let old_value: Option<i64> = row.get(2)?;
                if let (Some(p), Some(v)) = (old_part.as_deref().and_then(parse_part), old_value) {
                    counts.count(p, v.cast_unsigned(), false);
                }
                match rec_of(row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?) {
                    Some(rec) => {
                        counts.count(rec.part, rec.value, true);
                        buf.clear();
                        encode_rec(&rec, &mut buf);
                        f.add(key.as_bytes(), Some(&buf))?;
                    }
                    None => f.add(key.as_bytes(), None)?,
                }
            }
            let meta = f.finish()?;
            Ok((f, meta))
        })?;
        let (delta, delta_meta) = delta;
        let base_bytes = view.keys.first().map_or(0, |f| f.meta().bytes);
        let deltas = view.keys.len().saturating_sub(1) + usize::from(delta_meta.records > 0);
        let delta_bytes: u64 =
            view.keys.iter().skip(1).map(|f| f.meta().bytes).sum::<u64>() + delta_meta.bytes;
        let merge = (delta_meta.records > 0
            && (deltas > MAX_DELTAS || delta_bytes.saturating_mul(4) >= base_bytes))
            || (drop_cold && counts.cold > 0);
        if merge {
            // A base of the files and the delta, newest record first; tombstones go. A read of
            // the delta that fails is the commit's own: only the head's files are the head's
            // damage.
            let mut files = view.keys.clone();
            let delta_path = delta.tmp.path().to_path_buf();
            if delta_meta.records > 0 {
                files.push(KvFile::open(reg.fs(), &delta_path, None).context("a commit's new delta")?);
            }
            let merged = reg.view_of_files(&plan.bundle, files)?;
            let mut walk = merged.walk("")?;
            let mut fresh_counts = Counts {
                ip_rich: counts.ip_rich.clone(),
                ..Counts::default()
            };
            let base = write_base(reg, drop_cold, &mut fresh_counts, &mut || match walk.pull() {
                Ok(next) => Ok(next),
                Err(e) if walk.failed_in() == Some(delta_path.as_path()) => {
                    Err(anyhow::Error::new(e).context("a commit's new delta"))
                }
                Err(e) => Err(r(e)),
            })?;
            counts = fresh_counts;
            drop(delta);
            if let Some((f, meta)) = base {
                new_keys.push(out.place(reg, dir, f, &meta, KvKind::Base.file_name(seq + 1))?);
            }
        } else {
            kept_keys = view.keys.clone();
            if delta_meta.records > 0 {
                new_keys.push(out.place(reg, dir, delta, &delta_meta, KvKind::Delta.file_name(seq))?);
            }
        }
    }

    // The address runs: written whole when a shard of them changed (a fresh build drops the
    // head's).
    let ip_changed: Vec<IpShardId> = assembled.map(|a| a.ip_changed.clone()).unwrap_or_default();
    let runs = if fresh || !ip_changed.is_empty() {
        let changed: BTreeSet<String> = ip_changed.iter().map(ToString::to_string).collect();
        let (file, ip_rich) = write_runs(reg, &view, &work, b, fresh, &changed)?;
        counts.ip_rich = ip_rich;
        match file {
            Some((f, meta)) => Some(out.place(reg, dir, f, &meta, KvKind::Runs.file_name(seq + 2))?),
            None => None,
        }
    } else {
        view.runs.clone()
    };

    let mut rows: Vec<FileRow> = kept_keys.iter().map(kept_row).collect();
    let mut placed_rows = out.rows.into_iter();
    let mut all_keys = kept_keys;
    for f in new_keys {
        if let Some(row) = placed_rows.next() {
            rows.push(row);
        }
        all_keys.push(f);
    }
    match (&runs, placed_rows.next()) {
        (Some(_), Some(row)) => rows.push(row),
        (Some(f), None) => rows.push(kept_row(f)),
        (None, _) => {}
    }
    let dirs = dirs_of(assembled);
    let new_view = reg
        .assemble(
            &plan.bundle,
            Some(dir),
            all_keys,
            runs,
            dirs.clone(),
            counts.clone(),
        )
        .context("a commit's new key-set view")?;
    Ok(Prepared {
        reg: reg.clone(),
        fresh,
        row: StoreRow {
            bundle: plan.bundle.clone(),
            dir,
            files: rows,
            dirs,
            counts,
            damaged: None,
        },
        view: new_view,
        placed: out.placed,
        replaced: old
            .map(|o| o.files.iter().map(|f| f.file.clone()).collect())
            .unwrap_or_default(),
    })
}

/// Writes the address runs: the head's of the shards that did not change (none for a fresh
/// build) and the new runs of those that did. Returns the file (none without a run) and the
/// rich values among the runs, each once per shard.
///
/// It holds one run at a time: the changed shards' names are in key order (a run's key is its
/// shard's name, a zero byte and its first address), so the old file's cursor and one query of
/// the work file per changed shard, in name order, are merged as they are read.
#[expect(
    clippy::type_complexity,
    reason = "the file and what was counted while writing it"
)]
fn write_runs(
    reg: &KeyRegistry,
    view: &Arc<KeySetView>,
    work: &super::scratch::WorkDb,
    bundle: &str,
    fresh: bool,
    changed: &BTreeSet<String>,
) -> Result<(Option<(NewFile, KvMeta)>, Vec<(String, u64)>)> {
    let r = |e| store_err(reg, view, e);
    let mut f = NewFile::create(reg, KvKind::Runs)?;
    let mut rich: BTreeSet<(String, u64)> = BTreeSet::new();
    let note = |rich: &mut BTreeSet<(String, u64)>, shard: IpShardId, run: &Run| {
        if run.value.0 & RICH != 0 {
            rich.insert((shard.to_string(), run.value.0));
        }
    };
    let mut old = if fresh {
        None
    } else {
        view.runs.as_ref().map(|f| f.cursor())
    };
    if let Some(c) = old.as_mut() {
        c.advance().map_err(r)?;
    }
    // Copies the old file's runs of the shards that did not change, up to its first key that is
    // not below `below` (`None`: to its end).
    let mut copy_old =
        |f: &mut NewFile, rich: &mut BTreeSet<(String, u64)>, below: Option<&[u8]>| -> Result<()> {
            let Some(c) = old.as_mut() else {
                return Ok(());
            };
            while let Some(k) = c.key() {
                if below.is_some_and(|b| k >= b) {
                    break;
                }
                let shard = k
                    .iter()
                    .position(|b| *b == 0)
                    .and_then(|at| std::str::from_utf8(&k[..at]).ok());
                if !shard.is_some_and(|s| changed.contains(s)) {
                    let v = c.value().unwrap_or(&[]);
                    let (shard, run) = decode_run(k, v).map_err(r)?;
                    note(rich, shard, &run);
                    f.add(k, Some(v))?;
                }
                c.advance().map_err(r)?;
            }
            Ok(())
        };
    work.with(|wc| {
        let mut st = wc.prepare_cached(
            "SELECT \"first\", \"last\", value FROM bundle_build_ip_runs WHERE bundle_id = ?1 AND ip_shard = ?2
             ORDER BY \"first\"",
        )?;
        let mut val = Vec::with_capacity(24);
        for name in changed {
            // A shard's runs come after those of every shard whose name is before its own.
            let mut prefix = name.as_bytes().to_vec();
            prefix.push(0);
            copy_old(&mut f, &mut rich, Some(&prefix))?;
            let Ok(shard) = name.parse::<IpShardId>() else {
                return Err(anyhow!("address shard {name} does not parse"));
            };
            let mut rows = st.query(params![bundle, name])?;
            while let Some(row) = rows.next()? {
                let first: Vec<u8> = row.get(0)?;
                let last: Vec<u8> = row.get(1)?;
                let v: i64 = row.get(2)?;
                let (Ok(first), Ok(last)) = (<[u8; 16]>::try_from(first.as_slice()), <[u8; 16]>::try_from(last.as_slice()))
                else {
                    continue;
                };
                let run = Run {
                    first: u128::from_be_bytes(first),
                    last: u128::from_be_bytes(last),
                    value: picket_bundle::Value::from_stored(v.cast_unsigned()),
                };
                note(&mut rich, shard, &run);
                val.clear();
                run_value(run.last, run.value.0, &mut val);
                f.add(&run_key(name, run.first), Some(&val))?;
            }
        }
        Ok(())
    })?;
    copy_old(&mut f, &mut rich, None)?;
    let meta = f.finish()?;
    let file = (meta.records > 0).then_some((f, meta));
    Ok((file, rich.into_iter().collect()))
}

/// The counts of a view walked whole (tests: the counts a commit keeps are exact).
#[cfg(test)]
pub(crate) fn walked_counts(view: &KeySetView) -> Counts {
    let mut c = Counts {
        ip_rich: view.counts.ip_rich.clone(),
        ..Counts::default()
    };
    let mut w = view.walk("").unwrap_or_else(|e| panic!("{e}"));
    while let Some((_, rec)) = w.pull().unwrap_or_else(|e| panic!("{e}")) {
        c.count(rec.part, rec.value, true);
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Merge B review: a read's damage marks the bundle only when the view read is still its
    /// current one, and a failure of the moment marks nothing.
    #[test]
    fn a_read_of_a_replaced_view_marks_nobody() {
        let (fs, _m) = crate::store::segment::tests::mem();
        let reg = KeyRegistry::new(fs, std::path::Path::new("/d"));
        let empty = || {
            reg.assemble("b", None, Vec::new(), None, None, Counts::default())
                .unwrap()
        };
        let old = reg.install(empty());
        reg.install(empty());
        let damage = || StoreError::Corrupt("a test's damage".into());
        let _ = store_err(&reg, &old, damage());
        assert!(!reg.is_damaged("b"), "a replaced view");
        let now = reg.view("b");
        let _ = store_err(&reg, &now, StoreError::Io(std::io::Error::other("busy")));
        assert!(!reg.is_damaged("b"), "a failure of the moment");
        let _ = store_err(&reg, &now, damage());
        assert!(reg.is_damaged("b"));
    }
}
