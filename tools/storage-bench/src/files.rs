//! The file layouts: feed entries in immutable sorted segment files, the compiled set of each
//! bundle in sorted key → value files, and SQLite only as the control store (`control.rs`).
//!
//! * **Segments** (`segments`): per feed one base segment plus delta segments. A run writes only
//!   what it changed (new entries, closed entries, first-seen and dropped changes) as a delta;
//!   every record carries its lifecycle (`first_run`, `removed_run`), so the current files answer
//!   any retained historical run. Deltas are merged when there are eight of them and folded into
//!   a new base once they reach a quarter of it; the fold drops closed entries no retained bundle
//!   version can see.
//! * **Snapshots** (`snapshots`): every run writes a complete segment of the feed's open entries
//!   and keeps the run's source file; history is the retained snapshots, a build's changed keys
//!   the difference of two snapshots.
//!
//! Publication is the same in both: new files are written under their final names through a
//! temporary name, synced, and become visible in one small control-store transaction that swaps
//! the feed's manifest. A crash before that transaction leaves files nothing refers to; start-up
//! removes them. There is no undo journal.

use picket_core::instance::DataDirLock;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result, anyhow};
use picket_bundle::Head;
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::head::RICH;
use picket_bundle::rich::RichBuilder;
use picket_bundle::shard_dir::Histogram;
use picket_bundle::value::Value;
use picket_rules::Rule;
use picket_rules::formats::DomainsAs;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::compile::{
    BaseWriters, BlobStore, FullPass, IncrPass, KeyRow, base_head, delta_head, flags_changed, head_blobs,
    head_shard_of, key_change, plan_dir, put_head, sort_bundle_order, special,
};
use crate::control;
use crate::kvseg::{KvView, KvWriter};
use crate::measure::TxnLog;
use crate::model::{
    BuildMode, BundleSpec, FeedSpec, Staged, domain_key, ip_probe_firsts, name_keys, parse_source,
    run_time_us, stored_rule, ts_text,
};
use crate::segstore::{
    Both, ByteSorter, Merge, Rec, RecSpool, Sect, SegMeta, SegWriter, Segment, StagedSorter, View,
};
use crate::store::{
    AttrRow, Attribution, Browse, BrowseRow, BuildOut, CrashPoint, DigestAcc, FeedDigest, IngestOut, Store,
    crash_if,
};

/// Memory a sort may hold before it spills.
const SORT_BUDGET: usize = 32 << 20;
/// Shard bases written per pass over the compiled set.
const BASE_GROUP: usize = 4;
/// Deltas a feed or a compiled set may have before they are merged.
const MAX_DELTAS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Segments,
    Snapshots,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SegEntry {
    file: String,
    /// The run that wrote it (snapshots: the run it shows).
    run: i64,
    meta: SegMeta,
}

/// A feed's published files (the `manifest` column of its control row).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Manifest {
    /// Segments: the base, then deltas oldest first. Snapshots: one per retained run, oldest first.
    #[serde(default)]
    segs: Vec<SegEntry>,
    /// Segments: closed entries are held for runs from this one on.
    #[serde(default)]
    floor: i64,
    /// Retained source files: (run, file name).
    #[serde(default)]
    sources: Vec<(i64, String)>,
}

/// Which staged entries of a run are new, to number them in (rule type, file order).
#[derive(Default)]
struct NewMarks {
    bits: [Vec<u64>; 3],
    prefix: [Vec<u32>; 3],
    base: [u64; 3],
}

impl NewMarks {
    fn set(&mut self, t: u8, seq: u32) {
        let v = &mut self.bits[usize::from(t.min(2))];
        let w = (seq / 64) as usize;
        if v.len() <= w {
            v.resize(w + 1, 0);
        }
        v[w] |= 1u64 << (seq % 64);
    }

    fn seal(&mut self) {
        let mut before = 0u64;
        for t in 0..3 {
            let mut acc = 0u32;
            self.prefix[t] = self.bits[t]
                .iter()
                .map(|w| {
                    let p = acc;
                    acc += w.count_ones();
                    p
                })
                .collect();
            self.base[t] = before;
            before += u64::from(acc);
        }
    }

    fn rank(&self, t: u8, seq: u32) -> u64 {
        let t = usize::from(t.min(2));
        let w = (seq / 64) as usize;
        let below = self.bits[t][w] & ((1u64 << (seq % 64)) - 1);
        self.base[t] + u64::from(self.prefix[t][w]) + u64::from(below.count_ones())
    }
}

fn sync_dir(p: &Path) -> Result<()> {
    std::fs::File::open(p)?.sync_all()?;
    Ok(())
}

/// Under `BENCH_TRACE`, prints the time since `t`, the resident memory now and its peak since the
/// phase began (where a build spends its time and its memory).
fn trace(what: &str, t: &mut Instant) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("BENCH_TRACE").is_some()) {
        const MIB: f64 = 1_048_576.0;
        eprintln!(
            "    . {what}: {:.3}s, resident {:.0} MiB, peak {:.0} MiB",
            t.elapsed().as_secs_f64(),
            crate::measure::rss() as f64 / MIB,
            crate::measure::peak_rss() as f64 / MIB,
        );
    }
    *t = Instant::now();
}

fn copy_synced(from: &Path, to: &Path, gzip: bool) -> Result<u64> {
    let tmp = to.with_extension("tmp");
    let n = if gzip {
        let mut src = std::fs::File::open(from).with_context(|| format!("open {}", from.display()))?;
        let mut enc =
            flate2::write::GzEncoder::new(std::fs::File::create(&tmp)?, flate2::Compression::new(6));
        let n = std::io::copy(&mut src, &mut enc)?;
        enc.finish()?.sync_data()?;
        n
    } else {
        let n = std::fs::copy(from, &tmp).with_context(|| format!("copy {}", from.display()))?;
        std::fs::File::open(&tmp)?.sync_data()?;
        n
    };
    std::fs::rename(&tmp, to)?;
    Ok(n)
}

/// One member feed of a bundle at its head run.
struct Member {
    pos: u32,
    name: String,
    run: u32,
    view: View,
}

struct FeedCur {
    pos: u32,
    merge: Merge,
    rec: Rec,
    ok: bool,
}

impl FeedCur {
    /// Moves to the next open DNS name entry.
    fn advance(&mut self) -> Result<()> {
        loop {
            match self.merge.next()? {
                Some(r) => {
                    if r.is_open() && r.rule_type == 0 {
                        self.rec.clone_from(r);
                        self.ok = true;
                        return Ok(());
                    }
                }
                None => {
                    self.ok = false;
                    return Ok(());
                }
            }
        }
    }
}

/// The member feeds' name entries as one forward stream of domain keys with their rules, plus
/// the few domain-keyed rules of other kinds (host mappings, `$badfilter`), held in memory.
struct KeySource {
    feeds: Vec<FeedCur>,
    extra: Vec<(String, KeyRow)>,
    extra_pos: usize,
}

impl KeySource {
    fn new(members: &[Member], extra: Vec<(String, KeyRow)>) -> Result<KeySource> {
        let mut feeds = Vec::new();
        for m in members {
            let mut f = FeedCur {
                pos: m.pos,
                merge: m.view.iter(Sect::Names)?,
                rec: Rec::default(),
                ok: false,
            };
            f.advance()?;
            feeds.push(f);
        }
        Ok(KeySource {
            feeds,
            extra,
            extra_pos: 0,
        })
    }

    /// The smallest pending key.
    fn peek(&self) -> Option<&str> {
        let mut best: Option<&str> = self.extra.get(self.extra_pos).map(|(k, _)| k.as_str());
        for f in &self.feeds {
            if f.ok && best.is_none_or(|b| f.rec.key.as_str() < b) {
                best = Some(f.rec.key.as_str());
            }
        }
        best
    }

    /// Moves forward to the first key ≥ `key`.
    fn seek(&mut self, key: &str) -> Result<()> {
        for f in &mut self.feeds {
            if f.ok && f.rec.key.as_str() < key {
                f.merge.seek(key)?;
                f.advance()?;
            }
        }
        while self
            .extra
            .get(self.extra_pos)
            .is_some_and(|(k, _)| k.as_str() < key)
        {
            self.extra_pos += 1;
        }
        Ok(())
    }

    /// Takes every rule at `key` (the stream must be positioned on it).
    fn take(&mut self, key: &str, rows: &mut Vec<KeyRow>) -> Result<()> {
        for f in &mut self.feeds {
            while f.ok && f.rec.key == key {
                let value_json = f.rec.value_json()?;
                if let Some(rule) =
                    stored_rule(f.rec.rule_type, f.rec.kind, &f.rec.key, f.rec.flags, &value_json)
                    && domain_key(&rule).is_some()
                {
                    rows.push(KeyRow {
                        pos: f.pos,
                        line_no: f.rec.line_no,
                        rule_type: f.rec.rule_type,
                        kind: f.rec.kind,
                        flags: f.rec.flags,
                        key: f.rec.key.clone(),
                        value_json,
                        rule,
                    });
                }
                f.advance()?;
            }
        }
        while self.extra.get(self.extra_pos).is_some_and(|(k, _)| k == key) {
            rows.push(self.extra[self.extra_pos].1.clone());
            self.extra_pos += 1;
        }
        Ok(())
    }
}

/// The open rules of the members' special sections: the domain-keyed ones by domain key, the
/// rest (patterns, IP rules) in bundle order.
#[expect(
    clippy::type_complexity,
    reason = "the two halves are used once, by the caller"
)]
fn special_rows(members: &[Member]) -> Result<(Vec<(String, KeyRow)>, Vec<Rule>)> {
    let mut domain = Vec::new();
    let mut rest = Vec::new();
    for m in members {
        if m.view.segs.iter().all(|s| s.meta().special == 0) {
            continue;
        }
        let mut it = m.view.iter(Sect::Special)?;
        while let Some(r) = it.next()? {
            if !r.is_open() || r.rule_type == 2 {
                continue;
            }
            let value_json = r.value_json()?;
            let Some(rule) = stored_rule(r.rule_type, r.kind, &r.key, r.flags, &value_json) else {
                continue;
            };
            let dk = if r.rule_type == 0 { domain_key(&rule) } else { None };
            let row = KeyRow {
                pos: m.pos,
                line_no: r.line_no,
                rule_type: r.rule_type,
                kind: r.kind,
                flags: r.flags,
                key: r.key.clone(),
                value_json,
                rule,
            };
            match dk {
                Some(k) => domain.push((k, row)),
                None => rest.push(row),
            }
        }
    }
    domain.sort_by(|a, b| a.0.cmp(&b.0));
    sort_bundle_order(&mut rest);
    Ok((domain, rest.into_iter().map(|r| r.rule).collect()))
}

pub struct FileStore {
    root: PathBuf,
    mode: Mode,
    /// Blocks are DEFLATE-compressed and the kept source is gzip (`segments-z`).
    compress: bool,
    c: Connection,
    blobs: BlobStore,
    txns: TxnLog,
    open: HashMap<PathBuf, Arc<Segment>>,
    patterns: HashMap<(String, u64), u64>,
    /// With [`registry_modelled`]: the view that answers (feed, run), and bundle versions by
    /// head, as core's registry holds them; forgotten whenever the store is written.
    registry: bool,
    views: HashMap<(String, u64), Option<View>>,
    versions: HashMap<(String, String), Option<control::Version>>,
    /// The directory's lock ([`crate::scratch::prepare`]), released after everything above.
    _lock: DataDirLock,
}

impl FileStore {
    pub fn open(root: &Path, mode: Mode, compress: bool, lock: DataDirLock) -> Result<FileStore> {
        crate::segstore::set_block_compression(compress);
        std::fs::create_dir_all(root)?;
        for d in ["feeds", "sources", "bundles", "tmp"] {
            std::fs::create_dir_all(root.join(d))?;
        }
        let c = control::open(&root.join("control.db"), 2048, false)?;
        c.execute_batch(control::SCHEMA)?;
        Ok(FileStore {
            root: root.to_path_buf(),
            mode,
            compress,
            c,
            blobs: BlobStore::open(root)?,
            txns: TxnLog::default(),
            open: HashMap::new(),
            patterns: HashMap::new(),
            registry: crate::segstore::registry_modelled(),
            views: HashMap::new(),
            versions: HashMap::new(),
            _lock: lock,
        })
    }

    /// Forgets the in-memory views and versions: called by everything that publishes or removes.
    fn forget(&mut self) {
        self.views.clear();
        self.versions.clear();
    }

    /// The version of `bundle` with head `head_id`.
    fn version_of(&mut self, bundle: &str, head_id: &str) -> Result<Option<control::Version>> {
        if !self.registry {
            return control::version_by_head(&self.c, bundle, head_id);
        }
        let k = (bundle.to_string(), head_id.to_string());
        if let Some(v) = self.versions.get(&k) {
            return Ok(v.clone());
        }
        let v = control::version_by_head(&self.c, bundle, head_id)?;
        self.versions.insert(k, v.clone());
        Ok(v)
    }

    fn tmp(&self) -> PathBuf {
        self.root.join("tmp")
    }

    fn feed_dir(&self, id: i64) -> PathBuf {
        self.root.join("feeds").join(id.to_string())
    }

    fn source_dir(&self, id: i64) -> PathBuf {
        self.root.join("sources").join(id.to_string())
    }

    fn bundle_dir(&self, bundle: &str) -> PathBuf {
        self.root.join("bundles").join(bundle)
    }

    fn seg(&mut self, path: &Path) -> Result<Arc<Segment>> {
        if let Some(s) = self.open.get(path) {
            return Ok(s.clone());
        }
        let s = Segment::open(path)?;
        self.open.insert(path.to_path_buf(), s.clone());
        Ok(s)
    }

    fn remove_file(&mut self, path: &Path) {
        self.open.remove(path);
        let _ = std::fs::remove_file(path);
    }

    fn view_of(&mut self, feed_id: i64, entries: &[SegEntry]) -> Result<View> {
        let dir = self.feed_dir(feed_id);
        let mut segs = Vec::new();
        for e in entries {
            segs.push(self.seg(&dir.join(&e.file))?);
        }
        Ok(View { segs })
    }

    /// The feed's head view: every segment, or the newest snapshot.
    fn head_view(&mut self, name: &str) -> Result<Option<(control::Feed, Manifest, View)>> {
        let Some(f) = control::feed_opt(&self.c, name)? else {
            return Ok(None);
        };
        let man: Manifest = serde_json::from_str(&f.manifest).unwrap_or_default();
        if man.segs.is_empty() {
            return Ok(None);
        }
        let view = match self.mode {
            Mode::Segments => self.view_of(f.id, &man.segs)?,
            Mode::Snapshots => self.view_of(f.id, &man.segs[man.segs.len() - 1..])?,
        };
        Ok(Some((f, man, view)))
    }

    /// The view that answers run `run` of a feed, or `None` when that history is gone.
    fn view_at(&mut self, name: &str, run: u64) -> Result<Option<View>> {
        if !self.registry {
            return self.view_at_stored(name, run);
        }
        let k = (name.to_string(), run);
        if let Some(v) = self.views.get(&k) {
            return Ok(v.clone());
        }
        let v = self.view_at_stored(name, run)?;
        self.views.insert(k, v.clone());
        Ok(v)
    }

    fn view_at_stored(&mut self, name: &str, run: u64) -> Result<Option<View>> {
        let Some(f) = control::feed_opt(&self.c, name)? else {
            return Ok(None);
        };
        let man: Manifest = serde_json::from_str(&f.manifest).unwrap_or_default();
        match self.mode {
            Mode::Segments => {
                if (run as i64) < man.floor || man.segs.is_empty() {
                    return Ok(None);
                }
                Ok(Some(self.view_of(f.id, &man.segs)?))
            }
            Mode::Snapshots => match man.segs.iter().position(|s| s.run == run as i64) {
                Some(i) => Ok(Some(self.view_of(f.id, &man.segs[i..=i])?)),
                None => Ok(None),
            },
        }
    }

    fn live(&self, r: &Rec, run: u64) -> bool {
        match self.mode {
            Mode::Segments => r.live_at(run as u32),
            Mode::Snapshots => true,
        }
    }

    fn members(&mut self, bundle: &BundleSpec) -> Result<Vec<Member>> {
        let mut out = Vec::new();
        for (pos, name) in bundle.feeds.iter().enumerate() {
            if let Some((f, _, view)) = self.head_view(name)? {
                out.push(Member {
                    pos: pos as u32,
                    name: name.clone(),
                    run: f.head_run as u32,
                    view,
                });
            }
        }
        Ok(out)
    }

    /// The oldest run of the feed a retained bundle version was built from (its head when none).
    fn floor_of(&self, name: &str, head_run: i64) -> Result<i64> {
        let pins = control::pinned_runs(&self.c)?;
        Ok(pins
            .get(name)
            .and_then(|v| v.first().copied())
            .map_or(head_run, |r| (r as i64).min(head_run)))
    }

    /// Merges a feed's deltas, or folds everything into a new base, when the policy (or `force`)
    /// says so.
    fn compact(&mut self, name: &str, force: bool) -> Result<Option<serde_json::Value>> {
        if self.mode != Mode::Segments {
            return Ok(None);
        }
        let Some(f) = control::feed_opt(&self.c, name)? else {
            return Ok(None);
        };
        let mut man: Manifest = serde_json::from_str(&f.manifest).unwrap_or_default();
        if man.segs.is_empty() {
            return Ok(None);
        }
        let base = man.segs[0].meta.bytes;
        let deltas: u64 = man.segs[1..].iter().map(|s| s.meta.bytes).sum();
        let n = man.segs.len() - 1;
        let floor = self.floor_of(name, f.head_run)?;
        let closed: u64 = man.segs.iter().map(|s| s.meta.closed).sum();
        let from = if force {
            if n == 0 && !(closed > 0 && floor > man.floor) {
                return Ok(None);
            }
            0
        } else if n > 0 && deltas * 4 >= base {
            0
        } else if n >= MAX_DELTAS {
            1
        } else {
            return Ok(None);
        };
        let view = self.view_of(f.id, &man.segs)?;
        let seq = control::counter(&self.c, "file_seq")? + 1;
        let file = format!("{}-{}{seq}.seg", f.head_run, if from == 0 { "b" } else { "m" });
        let dir = self.feed_dir(f.id);
        let mut w = SegWriter::create(&dir.join(&file))?;
        let mut both = Both::new(&view, from)?;
        let mut dropped = 0u64;
        while let Some(r) = both.next()? {
            if from == 0 && !r.is_open() && i64::from(r.removed_run) <= floor {
                dropped += 1;
                continue;
            }
            w.add(r)?;
        }
        let meta = w.finish()?;
        sync_dir(&dir)?;
        let old: Vec<String> = man.segs[from..].iter().map(|s| s.file.clone()).collect();
        man.segs.truncate(from);
        let out = json!({ "feed": name, "from": from, "merged": old.len(), "bytes": meta.bytes, "dropped_closed": dropped });
        man.segs.push(SegEntry {
            file,
            run: f.head_run,
            meta,
        });
        if from == 0 {
            man.floor = floor;
        }
        let t = Instant::now();
        control::txn(&self.c, || {
            self.c.execute(
                "UPDATE feeds SET manifest = ?2 WHERE id = ?1",
                params![f.id, serde_json::to_string(&man)?],
            )?;
            control::set_counter(&self.c, "file_seq", seq)
        })?;
        self.txns.record(t);
        for o in old {
            self.remove_file(&dir.join(o));
        }
        Ok(Some(out))
    }

    /// The domain keys the feed's runs after `prev_run` changed.
    fn changed_keys(
        &mut self,
        m: &Member,
        prev_run: u32,
        sink: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<bool> {
        let emit = |r: &Rec, sink: &mut dyn FnMut(&str) -> Result<()>| -> Result<()> {
            if r.rule_type != 0 {
                return Ok(());
            }
            if r.kind == 0 {
                return sink(&r.key);
            }
            let vj = r.value_json()?;
            if let Some(rule) = stored_rule(r.rule_type, r.kind, &r.key, r.flags, &vj)
                && let Some(k) = domain_key(&rule)
            {
                sink(&k)?;
            }
            Ok(())
        };
        match self.mode {
            Mode::Segments => {
                for seg in &m.view.segs {
                    let meta = seg.meta();
                    if meta.max_first_run <= prev_run && meta.max_removed_run <= prev_run {
                        continue;
                    }
                    for sect in [Sect::Names, Sect::Special] {
                        let mut c = seg.cursor(sect);
                        while c.advance()? {
                            let r = c.rec();
                            if r.first_run > prev_run || r.removed_run > prev_run {
                                emit(r, sink)?;
                            }
                        }
                    }
                }
                Ok(true)
            }
            Mode::Snapshots => {
                // The difference of the snapshot the last build read and the head's.
                let Some(old) = self.view_at(&m.name, u64::from(prev_run))? else {
                    return Ok(prev_run == 0 && {
                        let mut b = Both::new(&m.view, 0)?;
                        while let Some(r) = b.next()? {
                            emit(r, sink)?;
                        }
                        true
                    });
                };
                let mut a = Both::new(&old, 0)?;
                let mut b = Both::new(&m.view, 0)?;
                let mut ra: Option<Rec> = a.next()?.cloned();
                let mut rb: Option<Rec> = b.next()?.cloned();
                loop {
                    let ord = match (&ra, &rb) {
                        (None, None) => break,
                        (Some(_), None) => Ordering::Less,
                        (None, Some(_)) => Ordering::Greater,
                        (Some(x), Some(y)) => x.cmp_full(y),
                    };
                    match ord {
                        Ordering::Less => {
                            emit(ra.as_ref().unwrap(), sink)?;
                            ra = a.next()?.cloned();
                        }
                        Ordering::Greater => {
                            emit(rb.as_ref().unwrap(), sink)?;
                            rb = b.next()?.cloned();
                        }
                        Ordering::Equal => {
                            ra = a.next()?.cloned();
                            rb = b.next()?.cloned();
                        }
                    }
                }
                Ok(true)
            }
        }
    }

    #[expect(clippy::too_many_arguments, reason = "one build's inputs")]
    fn build_full(
        &mut self,
        bundle: &BundleSpec,
        members: &[Member],
        feed_runs: &BTreeMap<String, u64>,
        version: i64,
        issued_at: &str,
        old_kv: &[String],
        mode: BuildMode,
    ) -> Result<BuildOut> {
        let dir = self.bundle_dir(&bundle.id);
        std::fs::create_dir_all(&dir)?;
        let mut tt = Instant::now();
        let (domain, rules) = special_rows(members)?;
        trace("full: special rows", &mut tt);
        let mut src = KeySource::new(members, domain)?;
        let kv_file = format!("{version}-b.kv");
        let kv_path = dir.join(&kv_file);
        let mut kvw = KvWriter::create(&kv_path)?;
        let seed = bundle_hash_seed(&bundle.id);
        let mut hist = Histogram::default();
        let mut pass = FullPass::default();
        let mut rich = RichBuilder::new();
        let mut rows: Vec<KeyRow> = Vec::new();
        let mut key = String::new();
        let mut keys = 0u64;
        let mut seen = 0u64;
        while let Some(k) = src.peek() {
            seen += 1;
            if seen.is_multiple_of(2048) {
                crate::progress::add_units(2048);
                crate::progress::checkpoint()?;
            }
            key.clear();
            key.push_str(k);
            rows.clear();
            src.take(&key, &mut rows)?;
            if rows.is_empty() {
                continue;
            }
            if let Some(v) = pass.compute(&key, &mut rows, &mut rich) {
                kvw.add(&key, Some(v))?;
                hist.add(KeyHash::of(seed, key.as_bytes()));
                keys += 1;
                if keys == 50_000 {
                    crash_if(CrashPoint::BuildMid);
                }
            }
        }
        drop(src);
        let (_, kv_bytes) = kvw.finish()?;
        trace("full: key pass", &mut tt);
        let (sdir, next) = plan_dir(&hist, bundle.max_shard_keys);
        let shards: Vec<u32> = sdir.entries().iter().map(|e| e.shard).collect();
        let mut ids = Vec::new();
        let mut refs = Vec::new();
        let kv = KvView::open(std::slice::from_ref(&kv_path))?;
        for group in shards.chunks(BASE_GROUP) {
            let mut bw = BaseWriters::new(&bundle.id, &sdir, Some(group));
            let mut it = kv.iter()?;
            while let Some((k, v)) = it.next()? {
                bw.insert(k, Value::from_stored(v))?;
            }
            refs.extend(bw.finish(&self.blobs, &mut ids)?);
        }
        drop(kv);
        trace("full: shard bases", &mut tt);
        let sp = special(&rules, seed, &mut rich, &self.blobs, &mut ids)?;
        trace("full: special parts", &mut tt);
        let head = base_head(
            &bundle.id,
            &sdir,
            next,
            refs,
            &sp,
            feed_runs,
            issued_at,
            bundle.max_shard_keys,
        );
        let head_id = put_head(&head, &self.blobs, &mut ids)?;
        let mut blobs = head_blobs(&head, &self.blobs)?;
        blobs.push(head_id.clone());
        sync_dir(&dir)?;
        crash_if(CrashPoint::BuildBeforePublish);
        let v = control::Version {
            version,
            head_id: head_id.clone(),
            issued_at: issued_at.to_string(),
            feed_runs: feed_runs.clone(),
            blobs,
            keys,
            extra: json!({ "kv": [kv_file], "kv_bytes": kv_bytes, "mode": mode }),
        };
        let t = Instant::now();
        control::txn(&self.c, || control::put_version(&self.c, &bundle.id, &v))?;
        self.txns.record(t);
        for f in old_kv {
            let _ = std::fs::remove_file(dir.join(f));
        }
        Ok(BuildOut {
            head_id,
            keys,
            recomputed: pass.recomputed,
            changed: keys,
            pruned: pass.pruned(),
        })
    }

    fn build_incr(
        &mut self,
        bundle: &BundleSpec,
        members: &[Member],
        feed_runs: &BTreeMap<String, u64>,
        prev: &control::Version,
        issued_at: &str,
    ) -> Result<Option<BuildOut>> {
        let dir = self.bundle_dir(&bundle.id);
        let tmp = self.tmp();
        let version = prev.version + 1;
        let prev_head =
            Head::from_bytes(&self.blobs.get(&prev.head_id)?).map_err(|e| anyhow!("head: {e}"))?;
        let rich_id = prev_head
            .segments
            .get(RICH)
            .ok_or_else(|| anyhow!("head without rich"))?;
        let mut rich =
            RichBuilder::from_previous(&self.blobs.get(rich_id)?).map_err(|e| anyhow!("rich: {e}"))?;
        let mut kv_files: Vec<String> = serde_json::from_value(prev.extra["kv"].clone()).unwrap_or_default();
        let kv_paths: Vec<PathBuf> = kv_files.iter().map(|f| dir.join(f)).collect();
        let kv = KvView::open(&kv_paths)?;
        let mut tt = Instant::now();
        // 1. The changed keys, sorted and distinct.
        let mut sorter = ByteSorter::new(&tmp, "chg", SORT_BUDGET / 2)?;
        for m in members {
            let prev_run = prev.feed_runs.get(&m.name).copied().unwrap_or(0) as u32;
            if prev_run == m.run {
                continue;
            }
            let ok = self.changed_keys(m, prev_run, &mut |k| sorter.push(k.as_bytes()))?;
            if !ok {
                return Ok(None);
            }
        }
        let mut changed = sorter.finish(true)?;
        trace("incr: changed keys", &mut tt);
        // 2. The key pass over the changed keys and the subtrees of keys whose kept flags moved.
        let (domain, rules) = special_rows(members)?;
        trace("incr: special rows", &mut tt);
        let mut src = KeySource::new(members, domain)?;
        trace("incr: key source", &mut tt);
        let mut pass = IncrPass::default();
        let mut old_reader = kv.reader();
        let mut ancestor_reader = kv.reader();
        let pdir = prev_head.dir().map_err(|e| anyhow!("head dir: {e}"))?;
        let mut ops = ByteSorter::new(&tmp, "ops", SORT_BUDGET / 2)?;
        let kv_file = format!("{version}-d.kv");
        let mut kvw = KvWriter::create(&dir.join(&kv_file))?;
        let mut next_changed: Option<String> =
            changed.next()?.map(|b| String::from_utf8_lossy(b).into_owned());
        // Pending subtree ranges [start, end), sorted by start.
        let mut ranges: Vec<(String, String)> = Vec::new();
        let mut rows: Vec<KeyRow> = Vec::new();
        let (mut n_ops, mut inserts, mut deletes) = (0u64, 0u64, 0u64);
        let mut rec = Vec::new();
        loop {
            // The next key: the smaller of the next changed key and the next existing key of the
            // first pending range.
            let key: String = loop {
                let Some((start, end)) = ranges.first().cloned() else {
                    match next_changed.take() {
                        Some(k) => break k,
                        None => break String::new(),
                    }
                };
                if let Some(c) = &next_changed
                    && c.as_str() < start.as_str()
                {
                    break next_changed.take().unwrap_or_default();
                }
                src.seek(&start)?;
                match src.peek() {
                    Some(k) if k < end.as_str() => {
                        if let Some(c) = &next_changed
                            && c.as_str() <= k
                        {
                            break next_changed.take().unwrap_or_default();
                        }
                        break k.to_string();
                    }
                    _ => {
                        // Nothing left in the range. A changed key inside it comes on its own.
                        ranges.remove(0);
                    }
                }
            };
            if key.is_empty() {
                break;
            }
            if pass.recomputed.is_multiple_of(1024) && pass.recomputed > 0 {
                crate::progress::add_units(1024);
                crate::progress::checkpoint()?;
            }
            if next_changed.is_none() {
                next_changed = changed.next()?.map(|b| String::from_utf8_lossy(b).into_owned());
            }
            if next_changed.as_deref() == Some(key.as_str()) {
                next_changed = changed.next()?.map(|b| String::from_utf8_lossy(b).into_owned());
            }
            src.seek(&key)?;
            rows.clear();
            if src.peek() == Some(key.as_str()) {
                src.take(&key, &mut rows)?;
            }
            let old = old_reader.get(&key)?;
            let new = pass.compute(&key, &mut rows, &mut rich, &mut |a| ancestor_reader.get(a))?;
            if old != new {
                n_ops += 1;
                match (old, new) {
                    (None, Some(_)) => inserts += 1,
                    (Some(_), None) => deletes += 1,
                    _ => {}
                }
                kvw.add(&key, new)?;
                rec.clear();
                rec.extend_from_slice(&head_shard_of(&prev_head, &pdir, &key).to_be_bytes());
                rec.extend_from_slice(key.as_bytes());
                rec.push(0);
                rec.push(u8::from(old.is_some()) | (u8::from(new.is_some()) << 1));
                rec.extend_from_slice(&old.unwrap_or(0).to_le_bytes());
                rec.extend_from_slice(&new.unwrap_or(0).to_le_bytes());
                ops.push(&rec)?;
                if n_ops == 1000 {
                    crash_if(CrashPoint::BuildMid);
                }
            }
            if flags_changed(old, new) {
                let start = format!("{key}.");
                let end = format!("{key}/");
                // A range inside a pending one adds nothing.
                if !ranges
                    .iter()
                    .any(|(s, e)| s.as_str() <= start.as_str() && end.as_str() <= e.as_str())
                {
                    let at = ranges.partition_point(|(s, _)| s.as_str() < start.as_str());
                    ranges.insert(at, (start, end));
                }
            }
        }
        drop(src);
        drop(old_reader);
        drop(ancestor_reader);
        let (_, kv_bytes) = kvw.finish()?;
        trace("incr: key pass", &mut tt);
        // 3. One delta per changed shard, the special parts, the head.
        let mut ids = Vec::new();
        let sp = special(
            &rules,
            bundle_hash_seed(&bundle.id),
            &mut rich,
            &self.blobs,
            &mut ids,
        )?;
        trace("incr: special parts", &mut tt);
        let mut sorted = ops.finish(false)?;
        let mut pending: Option<(u32, picket_bundle::writer::KeyChange)> = None;
        let mut done = false;
        let mut next_shard = || -> Result<Option<(u32, Vec<picket_bundle::writer::KeyChange>)>> {
            let mut cur: Option<(u32, Vec<picket_bundle::writer::KeyChange>)> =
                pending.take().map(|(s, c)| (s, vec![c]));
            while !done {
                let Some(b) = sorted.next()? else {
                    done = true;
                    break;
                };
                let shard = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                let end = 4 + b[4..]
                    .iter()
                    .position(|x| *x == 0)
                    .ok_or_else(|| anyhow!("op record"))?;
                let key = std::str::from_utf8(&b[4..end])?;
                let fl = b[end + 1];
                let mut o = [0u8; 8];
                let mut n = [0u8; 8];
                o.copy_from_slice(&b[end + 2..end + 10]);
                n.copy_from_slice(&b[end + 10..end + 18]);
                let ch = key_change(
                    key,
                    (fl & 1 != 0).then(|| u64::from_le_bytes(o)),
                    (fl & 2 != 0).then(|| u64::from_le_bytes(n)),
                );
                match &mut cur {
                    Some((s, v)) if *s == shard => v.push(ch),
                    Some(_) => {
                        pending = Some((shard, ch));
                        break;
                    }
                    None => cur = Some((shard, vec![ch])),
                }
            }
            Ok(cur)
        };
        let head = delta_head(
            &prev_head,
            &mut next_shard,
            &sp,
            feed_runs,
            issued_at,
            &self.blobs,
            &mut ids,
        )?;
        let head_id = put_head(&head, &self.blobs, &mut ids)?;
        let mut blobs = head_blobs(&head, &self.blobs)?;
        blobs.push(head_id.clone());
        trace("incr: shard deltas and head", &mut tt);
        // 4. The compiled set: the new delta, merged with the others when they pile up.
        let old_files = kv_files.clone();
        if n_ops > 0 {
            kv_files.push(kv_file.clone());
        } else {
            let _ = std::fs::remove_file(dir.join(&kv_file));
        }
        let base_bytes = std::fs::metadata(dir.join(&kv_files[0]))
            .map(|m| m.len())
            .unwrap_or(0);
        let delta_bytes: u64 = kv_files[1..]
            .iter()
            .map(|f| std::fs::metadata(dir.join(f)).map(|m| m.len()).unwrap_or(0))
            .sum();
        let mut total_kv = base_bytes + delta_bytes;
        if kv_files.len() > 1 && (kv_files.len() > MAX_DELTAS || delta_bytes * 4 >= base_bytes) {
            let merged = format!("{version}-b.kv");
            let paths: Vec<PathBuf> = kv_files.iter().map(|f| dir.join(f)).collect();
            let all = KvView::open(&paths)?;
            let mut w = KvWriter::create(&dir.join(&merged))?;
            let mut it = all.iter()?;
            while let Some((k, v)) = it.next()? {
                w.add(k, Some(v))?;
            }
            let (_, b) = w.finish()?;
            total_kv = b;
            kv_files = vec![merged];
        }
        drop(kv);
        let keys = prev.keys + inserts - deletes;
        sync_dir(&dir)?;
        trace("incr: compiled set", &mut tt);
        crash_if(CrashPoint::BuildBeforePublish);
        let v = control::Version {
            version,
            head_id: head_id.clone(),
            issued_at: issued_at.to_string(),
            feed_runs: feed_runs.clone(),
            blobs,
            keys,
            extra: json!({ "kv": kv_files, "kv_bytes": total_kv, "delta_bytes": kv_bytes, "mode": "incremental" }),
        };
        let t = Instant::now();
        control::txn(&self.c, || control::put_version(&self.c, &bundle.id, &v))?;
        self.txns.record(t);
        for f in old_files {
            if !kv_files.contains(&f) {
                let _ = std::fs::remove_file(dir.join(f));
            }
        }
        Ok(Some(BuildOut {
            head_id,
            keys,
            recomputed: pass.recomputed,
            changed: n_ops,
            pruned: pass.pruned,
        }))
    }

    fn attr_row(feed: &str, r: &Rec) -> Result<AttrRow> {
        Ok(AttrRow {
            feed: feed.to_string(),
            id: r.id,
            rule_type: r.rule_type,
            kind: r.kind,
            flags: r.flags,
            key: r.key.clone(),
            line_no: r.line_no,
            first_seen: r.first_seen,
            raw: r.raw_text(None)?,
        })
    }
}

impl Store for FileStore {
    fn probe_db(&self) -> PathBuf {
        self.root.join("control.db")
    }

    fn txns(&self) -> TxnLog {
        self.txns.clone()
    }

    fn head(&mut self, bundle: &str) -> Result<Option<String>> {
        Ok(control::head(&self.c, bundle)?.map(|v| v.head_id))
    }

    fn ingest(&mut self, feed: &FeedSpec, source: &Path) -> Result<IngestOut> {
        self.forget();
        let f = control::feed(&self.c, &feed.id)?;
        let t = Instant::now();
        let run = control::begin_run(&self.c, f.id)?;
        self.txns.record(t);
        let run_us = run_time_us(run);
        let run32 = run as u32;
        let head_run = f.head_run as u32;
        let mut man: Manifest = serde_json::from_str(&f.manifest).unwrap_or_default();
        let dir = self.feed_dir(f.id);
        let sdir = self.source_dir(f.id);
        std::fs::create_dir_all(&dir)?;
        std::fs::create_dir_all(&sdir)?;
        let tmp = self.tmp();
        // The source as downloaded.
        let src_name = if self.compress {
            format!("{run}.txt.gz")
        } else {
            format!("{run}.txt")
        };
        copy_synced(source, &sdir.join(&src_name), self.compress)?;
        // Parse and sort by identity.
        let mut sorter = StagedSorter::new(&tmp, SORT_BUDGET)?;
        let mut err: Option<anyhow::Error> = None;
        parse_source(
            source,
            feed.format.rules(),
            DomainsAs::Exact,
            run_us,
            |s: Staged| {
                if err.is_none()
                    && let Err(e) = sorter.push(s)
                {
                    err = Some(e);
                }
            },
        )?;
        if let Some(e) = err {
            return Err(e);
        }
        let mut staged = sorter.finish()?;
        // Join with the feed's entries.
        let old_view = if man.segs.is_empty() {
            None
        } else {
            Some(match self.mode {
                Mode::Segments => self.view_of(f.id, &man.segs)?,
                Mode::Snapshots => self.view_of(f.id, &man.segs[man.segs.len() - 1..])?,
            })
        };
        let mut both = match &old_view {
            Some(v) => Some(Both::new(v, 0)?),
            None => None,
        };
        let next_old = |both: &mut Option<Both>| -> Result<Option<Rec>> {
            match both {
                Some(b) => Ok(b.next()?.cloned()),
                None => Ok(None),
            }
        };
        let snapshots = self.mode == Mode::Snapshots;
        let mut spool = RecSpool::create(&tmp.join(format!("spool-{run}")))?;
        let mut marks = NewMarks::default();
        let (mut distinct, mut added, mut removed, mut dropped, mut open) = (0u64, 0u64, 0u64, 0u64, 0u64);
        let mut old = next_old(&mut both)?;
        let mut st = staged.next()?;
        loop {
            let ord = match (&old, &st) {
                (None, None) => break,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(o), Some(s)) => o.cmp_staged(s),
            };
            match ord {
                Ordering::Less => {
                    // An entry the run does not list.
                    if let Some(o) = old.as_mut()
                        && o.is_open()
                    {
                        if feed.aggregate {
                            if o.dropped_at == 0 {
                                o.dropped_at = run_us;
                                o.last_seen_run = head_run;
                                dropped += 1;
                                spool.push(o)?;
                            } else if snapshots {
                                spool.push(o)?;
                            }
                            open += 1;
                        } else {
                            removed += 1;
                            if !snapshots {
                                o.removed_run = run32;
                                spool.push(o)?;
                            }
                        }
                    }
                    old = next_old(&mut both)?;
                }
                Ordering::Greater => {
                    // A new entry; its id field carries the file order until ids are assigned.
                    if let Some(s) = &st {
                        let r = Rec::from_staged(s, u64::from(s.seq), run32, None);
                        marks.set(s.rule_type, s.seq);
                        spool.push(&r)?;
                        distinct += 1;
                        added += 1;
                        open += 1;
                    }
                    st = staged.next()?;
                }
                Ordering::Equal => {
                    let o = old.as_mut().ok_or_else(|| anyhow!("join"))?;
                    if o.is_open() {
                        let s = st.as_ref().ok_or_else(|| anyhow!("join"))?;
                        let mut changed = false;
                        if s.first_seen < o.first_seen {
                            o.first_seen = s.first_seen;
                            changed = true;
                        }
                        if o.dropped_at != 0 {
                            o.dropped_at = 0;
                            o.last_seen_run = 0;
                            changed = true;
                        }
                        if changed || snapshots {
                            spool.push(o)?;
                        }
                        distinct += 1;
                        open += 1;
                        st = staged.next()?;
                    }
                    old = next_old(&mut both)?;
                }
            }
        }
        drop(both);
        drop(staged);
        marks.seal();
        let last_id = control::counter(&self.c, "entry_id")?;
        // Write the run's segment: its changes (segments) or everything open (snapshots).
        let mut obsolete: Vec<PathBuf> = Vec::new();
        let records = spool.records;
        let mut rd = spool.finish()?;
        if records > 0 || snapshots {
            let file = match self.mode {
                Mode::Segments if man.segs.is_empty() => format!("{run}-b.seg"),
                Mode::Segments => format!("{run}-d.seg"),
                Mode::Snapshots => format!("{run}-s.seg"),
            };
            let mut w = SegWriter::create(&dir.join(&file))?;
            let half = (records / 2).max(1);
            let mut n = 0u64;
            while let Some(r) = rd.next()? {
                if r.first_run == run32 {
                    r.id = last_id as u64 + 1 + marks.rank(r.rule_type, r.id as u32);
                }
                w.add(r)?;
                n += 1;
                if n == half {
                    crash_if(CrashPoint::IngestMid);
                }
            }
            let meta = w.finish()?;
            sync_dir(&dir)?;
            man.segs.push(SegEntry { file, run, meta });
        }
        drop(rd);
        // The retained sources and snapshots.
        match self.mode {
            Mode::Segments => {
                for (_, old) in man.sources.drain(..) {
                    obsolete.push(sdir.join(old));
                }
                man.sources.push((run, src_name));
            }
            Mode::Snapshots => {
                man.sources.push((run, src_name));
                let pins = control::pinned_runs(&self.c)?;
                let keep: HashSet<i64> = pins
                    .get(&feed.id)
                    .map(|v| v.iter().map(|r| *r as i64).collect())
                    .unwrap_or_default();
                let newest = man.segs.last().map(|s| s.run);
                let (stay, go): (Vec<SegEntry>, Vec<SegEntry>) = man
                    .segs
                    .drain(..)
                    .partition(|s| Some(s.run) == newest || keep.contains(&s.run));
                for g in go {
                    obsolete.push(dir.join(g.file));
                }
                man.segs = stay;
                let runs: HashSet<i64> = man.segs.iter().map(|s| s.run).collect();
                let (stay, go): (Vec<_>, Vec<_>) = man.sources.drain(..).partition(|(r, _)| runs.contains(r));
                for (_, g) in go {
                    obsolete.push(sdir.join(g));
                }
                man.sources = stay;
            }
        }
        sync_dir(&sdir)?;
        crash_if(CrashPoint::IngestBeforePublish);
        let out = IngestOut {
            run,
            staged: distinct,
            added,
            removed,
            dropped,
            open,
        };
        let t = Instant::now();
        control::txn(&self.c, || {
            self.c.execute(
                "UPDATE feeds SET head_run = ?2, open = ?3, manifest = ?4 WHERE id = ?1",
                params![f.id, run, open as i64, serde_json::to_string(&man)?],
            )?;
            control::finish_run(&self.c, run, &serde_json::to_value(&out)?)?;
            control::set_counter(&self.c, "entry_id", last_id + added as i64)
        })?;
        self.txns.record(t);
        for p in obsolete {
            self.remove_file(&p);
        }
        self.compact(&feed.id, false)?;
        Ok(out)
    }

    fn build(&mut self, bundle: &BundleSpec, mode: BuildMode) -> Result<BuildOut> {
        self.forget();
        let prev = control::head(&self.c, &bundle.id)?;
        let members = self.members(bundle)?;
        let feed_runs: BTreeMap<String, u64> = members
            .iter()
            .map(|m| (m.name.clone(), u64::from(m.run)))
            .collect();
        let version = prev.as_ref().map_or(1, |p| p.version + 1);
        let max_run = members.iter().map(|m| i64::from(m.run)).max().unwrap_or(0);
        let issued_at = ts_text(run_time_us(max_run) + version);
        let old_kv: Vec<String> = prev
            .as_ref()
            .and_then(|p| serde_json::from_value(p.extra["kv"].clone()).ok())
            .unwrap_or_default();
        if mode == BuildMode::Incremental
            && let Some(p) = &prev
            && let Some(out) = self.build_incr(bundle, &members, &feed_runs, p, &issued_at)?
        {
            return Ok(out);
        }
        let mode = if prev.is_none() { BuildMode::Fresh } else { mode };
        self.build_full(bundle, &members, &feed_runs, version, &issued_at, &old_kv, mode)
    }

    fn attribute_name(&mut self, bundle: &BundleSpec, head_id: &str, name: &str) -> Result<Attribution> {
        let Some(ver) = self.version_of(&bundle.id, head_id)? else {
            return Ok(Attribution::default());
        };
        let keys: Vec<(String, u64)> = name_keys(name)
            .into_iter()
            .map(|k| {
                let h = crate::segstore::key_hash(&k);
                (k, h)
            })
            .collect();
        let mut out = Attribution {
            available: true,
            ..Attribution::default()
        };
        let mut recs = Vec::new();
        for (feed, run) in &ver.feed_runs {
            let Some(view) = self.view_at(feed, *run)? else {
                return Ok(Attribution::default());
            };
            for (k, h) in &keys {
                recs.clear();
                view.at_key(k, *h, &mut recs)?;
                for r in &recs {
                    if self.live(r, *run) {
                        out.rows.push(Self::attr_row(feed, r)?);
                    }
                }
            }
            let pk = (feed.clone(), *run);
            let n = match self.patterns.get(&pk) {
                Some(n) => *n,
                None => {
                    let mut n = 0u64;
                    if view.segs.iter().any(|s| s.meta().special > 0) {
                        let mut it = view.iter(Sect::Special)?;
                        while let Some(r) = it.next()? {
                            if (r.kind == 2 || r.kind == 3) && self.live(r, *run) {
                                n += 1;
                            }
                        }
                    }
                    self.patterns.insert(pk, n);
                    n
                }
            };
            out.patterns += n;
        }
        out.rows.sort();
        Ok(out)
    }

    fn attribute_ip(&mut self, bundle: &BundleSpec, head_id: &str, ip: IpAddr) -> Result<Attribution> {
        let Some(ver) = self.version_of(&bundle.id, head_id)? else {
            return Ok(Attribution::default());
        };
        let Some((addr, firsts)) = ip_probe_firsts(ip) else {
            return Ok(Attribution::default());
        };
        let mut out = Attribution {
            available: true,
            ..Attribution::default()
        };
        let mut hits: Vec<([u8; 16], u64)> = Vec::new();
        for (feed, run) in &ver.feed_runs {
            let Some(view) = self.view_at(feed, *run)? else {
                return Ok(Attribution::default());
            };
            let mut seen: HashSet<u64> = HashSet::new();
            for seg in &view.segs {
                if seg.meta().ip_rules == 0 {
                    continue;
                }
                hits.clear();
                for first in &firsts {
                    seg.ip_probe(first, &mut hits)?;
                }
                for (last, id) in &hits {
                    if *last >= addr
                        && seen.insert(*id)
                        && let Some(r) = view.by_id(*id)?
                        && self.live(&r, *run)
                    {
                        out.rows.push(Self::attr_row(feed, &r)?);
                    }
                }
            }
        }
        out.rows.sort();
        Ok(out)
    }

    fn browse(&mut self, feed: &str, page: Browse<'_>, limit: usize) -> Result<Vec<BrowseRow>> {
        let (after, q) = page.id_filter();
        let Some((_, _, view)) = self.head_view(feed)? else {
            return Ok(Vec::new());
        };
        let row = |r: &Rec| -> Result<BrowseRow> {
            Ok(BrowseRow {
                id: r.id,
                rule_type: r.rule_type,
                kind: r.kind,
                flags: r.flags,
                key: r.key.clone(),
                raw: r.raw_text(None)?,
                line_no: r.line_no,
                first_run: i64::from(r.first_run),
                first_seen: r.first_seen,
                dropped_at: r.dropped_at,
            })
        };
        let mut out = Vec::new();
        match q {
            None => {
                // The id indexes give the next ids; each is read from the newest segment holding it.
                let mut from = after;
                let mut ids: Vec<u64> = Vec::new();
                while out.len() < limit {
                    ids.clear();
                    for seg in &view.segs {
                        seg.ids_after(from, limit, &mut ids)?;
                    }
                    if ids.is_empty() {
                        break;
                    }
                    ids.sort_unstable();
                    ids.dedup();
                    // Past the smallest per-segment page end, a segment may hold ids not yet read.
                    ids.truncate(limit);
                    for id in &ids {
                        from = *id;
                        if let Some(r) = view.by_id(*id)?
                            && r.is_open()
                        {
                            out.push(row(&r)?);
                            if out.len() >= limit {
                                break;
                            }
                        }
                    }
                }
            }
            Some(q) => {
                // One pass over the feed, keeping the `limit` smallest matching ids.
                let needle = q.to_ascii_lowercase();
                let mut heap: BinaryHeap<(u64, usize)> = BinaryHeap::new();
                let mut held: Vec<Option<BrowseRow>> = Vec::new();
                let mut both = Both::new(&view, 0)?;
                while let Some(r) = both.next()? {
                    if !r.is_open() || r.id <= after {
                        continue;
                    }
                    if heap.len() >= limit && heap.peek().is_some_and(|(top, _)| r.id > *top) {
                        continue;
                    }
                    let raw = r.raw_text(None)?;
                    if !contains_ci(&raw, &needle) {
                        continue;
                    }
                    if heap.len() >= limit
                        && let Some((_, slot)) = heap.pop()
                    {
                        held[slot] = None;
                    }
                    held.push(Some(row(r)?));
                    heap.push((r.id, held.len() - 1));
                }
                out = held.into_iter().flatten().collect();
                out.sort_by_key(|r| r.id);
            }
        }
        Ok(out)
    }

    fn export(&mut self, feed: &str, out: &mut dyn Write) -> Result<u64> {
        let Some((_, _, view)) = self.head_view(feed)? else {
            return Ok(0);
        };
        let mut sorter = ByteSorter::new(&self.tmp(), "export", SORT_BUDGET)?;
        let mut both = Both::new(&view, 0)?;
        let mut rec = Vec::new();
        while let Some(r) = both.next()? {
            if !r.is_open() {
                continue;
            }
            rec.clear();
            rec.extend_from_slice(&((r.first_seen as u64) ^ (1 << 63)).to_be_bytes());
            rec.extend_from_slice(&r.line_no.to_be_bytes());
            rec.extend_from_slice(&r.id.to_be_bytes());
            rec.extend_from_slice(r.raw_text(None)?.as_bytes());
            sorter.push(&rec)?;
        }
        let mut sorted = sorter.finish(false)?;
        let mut n = 0u64;
        while let Some(b) = sorted.next()? {
            out.write_all(&b[20..])?;
            out.write_all(b"\n")?;
            n += 1;
        }
        Ok(n)
    }

    fn feed_digest(&mut self, feed: &str) -> Result<FeedDigest> {
        let mut acc = DigestAcc::default();
        let mut closed = 0u64;
        if let Some((_, _, view)) = self.head_view(feed)? {
            let mut both = Both::new(&view, 0)?;
            let mut pulled = 0u64;
            while let Some(r) = both.next()? {
                pulled += 1;
                if pulled.is_multiple_of(4096) {
                    crate::progress::checkpoint()?;
                }
                if !r.is_open() {
                    closed += 1;
                    continue;
                }
                acc.add(
                    r.id,
                    r.rule_type,
                    r.kind,
                    r.flags,
                    &r.key,
                    &r.value_json()?,
                    r.line_no,
                    r.first_seen,
                    r.dropped_at,
                    &r.raw_text(None)?,
                );
            }
        }
        Ok(acc.finish(closed))
    }

    fn retain(&mut self, bundles: &[BundleSpec], keep_versions: usize) -> Result<serde_json::Value> {
        self.forget();
        let t = Instant::now();
        let mut pruned = 0usize;
        control::txn(&self.c, || {
            for b in bundles {
                pruned += control::prune_versions(&self.c, &b.id, keep_versions)?;
            }
            Ok(())
        })?;
        self.txns.record(t);
        let freed_blobs = self.blobs.retain(&control::live_blobs(&self.c)?)?;
        self.patterns.clear();
        let mut files = 0u64;
        if self.mode == Mode::Snapshots {
            let pins = control::pinned_runs(&self.c)?;
            for (id, name) in control::feed_names(&self.c)? {
                let f = control::feed(&self.c, &name)?;
                let mut man: Manifest = serde_json::from_str(&f.manifest).unwrap_or_default();
                let keep: HashSet<i64> = pins
                    .get(&name)
                    .map(|v| v.iter().map(|r| *r as i64).collect())
                    .unwrap_or_default();
                let newest = man.segs.last().map(|s| s.run);
                let (stay, go): (Vec<SegEntry>, Vec<SegEntry>) = man
                    .segs
                    .drain(..)
                    .partition(|s| Some(s.run) == newest || keep.contains(&s.run));
                if go.is_empty() {
                    continue;
                }
                man.segs = stay;
                let runs: HashSet<i64> = man.segs.iter().map(|s| s.run).collect();
                let (stay, gone): (Vec<_>, Vec<_>) =
                    man.sources.drain(..).partition(|(r, _)| runs.contains(r));
                man.sources = stay;
                let t = Instant::now();
                self.c.execute(
                    "UPDATE feeds SET manifest = ?2 WHERE id = ?1",
                    params![id, serde_json::to_string(&man)?],
                )?;
                self.txns.record(t);
                let (dir, sdir) = (self.feed_dir(id), self.source_dir(id));
                for g in go {
                    self.remove_file(&dir.join(g.file));
                    files += 1;
                }
                for (_, g) in gone {
                    let _ = std::fs::remove_file(sdir.join(g));
                    files += 1;
                }
            }
        }
        Ok(json!({ "versions_pruned": pruned, "blob_bytes_freed": freed_blobs, "files_removed": files }))
    }

    fn maintain(&mut self) -> Result<serde_json::Value> {
        self.forget();
        let mut folded = Vec::new();
        for (_, name) in control::feed_names(&self.c)? {
            crate::progress::checkpoint()?;
            if let Some(v) = self.compact(&name, true)? {
                folded.push(v);
            }
        }
        // The scrub: every segment a manifest names is read through and checked against its
        // BLAKE3 (blocks are checked by CRC on every read; this covers the rest of the file).
        let (mut scrubbed, mut scrub_bytes) = (0u64, 0u64);
        let t = Instant::now();
        for (id, name) in control::feed_names(&self.c)? {
            crate::progress::checkpoint()?;
            let f = control::feed(&self.c, &name)?;
            let man: Manifest = serde_json::from_str(&f.manifest).unwrap_or_default();
            let dir = self.feed_dir(id);
            for e in &man.segs {
                let seg = self.seg(&dir.join(&e.file))?;
                seg.verify()?;
                scrubbed += 1;
                scrub_bytes += seg.meta().bytes;
            }
        }
        let scrub_ms = t.elapsed().as_millis() as u64;
        let (log, ckpt) = control::checkpoint(&self.c)?;
        Ok(json!({
            "folded": folded.len(), "wal_frames": log, "checkpointed": ckpt,
            "scrubbed_segments": scrubbed, "scrubbed_bytes": scrub_bytes, "scrub_ms": scrub_ms,
        }))
    }

    fn recover(&mut self) -> Result<serde_json::Value> {
        self.forget();
        let failed = control::running(&self.c)?;
        for (run, _, _) in &failed {
            control::fail_run(&self.c, *run)?;
        }
        // Everything the control store refers to; any other file is an unfinished write.
        let mut keep: HashSet<PathBuf> = HashSet::new();
        for (id, name) in control::feed_names(&self.c)? {
            crate::progress::checkpoint()?;
            let f = control::feed(&self.c, &name)?;
            let man: Manifest = serde_json::from_str(&f.manifest).unwrap_or_default();
            for s in &man.segs {
                keep.insert(self.feed_dir(id).join(&s.file));
            }
            for (_, s) in &man.sources {
                keep.insert(self.source_dir(id).join(s));
            }
        }
        let mut st = self.c.prepare(
            "SELECT bundle, extra FROM bundle_versions v WHERE version =
                (SELECT max(version) FROM bundle_versions WHERE bundle = v.bundle)",
        )?;
        let heads: Vec<(String, String)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        drop(st);
        for (bundle, extra) in heads {
            let extra: serde_json::Value = serde_json::from_str(&extra).unwrap_or_default();
            let files: Vec<String> = serde_json::from_value(extra["kv"].clone()).unwrap_or_default();
            for f in files {
                keep.insert(self.bundle_dir(&bundle).join(f));
            }
        }
        let mut removed = 0u64;
        let mut bytes = 0u64;
        for top in ["feeds", "sources", "bundles", "tmp"] {
            let mut stack = vec![self.root.join(top)];
            while let Some(d) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&d) else { continue };
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if !keep.contains(&p) {
                        bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
                        self.remove_file(&p);
                        removed += 1;
                    }
                }
            }
        }
        let blob_bytes = self.blobs.retain(&control::live_blobs(&self.c)?)?;
        Ok(json!({
            "failed_runs": failed.len(),
            "files_removed": removed,
            "bytes_removed": bytes,
            "blob_bytes_removed": blob_bytes,
        }))
    }

    fn stats(&mut self) -> Result<serde_json::Value> {
        let (mut base, mut deltas, mut segs, mut records, mut closed) = (0u64, 0u64, 0u64, 0u64, 0u64);
        for (_, name) in control::feed_names(&self.c)? {
            let f = control::feed(&self.c, &name)?;
            let man: Manifest = serde_json::from_str(&f.manifest).unwrap_or_default();
            for (i, s) in man.segs.iter().enumerate() {
                if i == 0 || self.mode == Mode::Snapshots {
                    base += s.meta.bytes;
                } else {
                    deltas += s.meta.bytes;
                }
                segs += 1;
                records += s.meta.records;
                closed += s.meta.closed;
            }
        }
        let mut kv = 0u64;
        let mut st = self.c.prepare(
            "SELECT extra FROM bundle_versions v WHERE version =
                (SELECT max(version) FROM bundle_versions WHERE bundle = v.bundle)",
        )?;
        let extras: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        for e in extras {
            let e: serde_json::Value = serde_json::from_str(&e).unwrap_or_default();
            kv += e["kv_bytes"].as_u64().unwrap_or(0);
        }
        Ok(json!({
            "segments": segs,
            "base_or_snapshot_bytes": base,
            "delta_bytes": deltas,
            "records": records,
            "closed_records": closed,
            "compiled_set_bytes": kv,
            "open_segments": self.open.len(),
            "filters_in_memory_bytes": self.open.values().map(|s| s.filter_in_memory()).sum::<u64>(),
        }))
    }

    fn long_reader(&mut self, feed: &str) -> Result<Box<dyn std::any::Any>> {
        match self.head_view(feed)? {
            Some((_, _, view)) => Ok(Box::new(view)),
            None => Ok(Box::new(())),
        }
    }
}

/// ASCII case-insensitive substring test (`needle` already lower case), as SQL `LIKE '%q%'`.
pub fn contains_ci(hay: &str, needle: &str) -> bool {
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    h.windows(n.len())
        .any(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b))
}
