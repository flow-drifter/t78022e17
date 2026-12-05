//! Storage layout driving `picket-core`'s shipped feed store, entry source, browse/export,
//! key-set files, blob store, retention and start-up recovery directly (issue #213).
//!
//! Unlike the standalone prototypes in `files.rs` and `sql_*.rs`, every persistent structure here
//! is `picket-core`'s own code: `core.db`'s real schema, `store::run` / `store::control` /
//! `store::publish` / `store::maintain` for feeds, `entries::Entries` and `feeds::browse` for
//! reads, `compiler::keyset::Keys` (with its disposable `WorkDb` under `staging/`) for bundle key
//! sets, `blobs` for gzipped downloads (`blobs/<aa>/<b3>.gz`) and bundle artifacts
//! (`blobs/<aa>/<b3>`), and `feeds::retention` for download retention.

use std::any::Any;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{BufReader, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use picket_bundle::Head;
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::head::RICH;
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::rich::RichBuilder;
use picket_bundle::shard_dir::Histogram;
use picket_bundle::value::Value;
use picket_core::blobs;
use picket_core::compiler::build::PROVISIONAL;
use picket_core::compiler::keyset::{Assembled, BuildKeys, CommitPlan, KeySet, Keys, Op};
use picket_core::db::{self, DbOptions};
use picket_core::entries::{self, Entries, Entry, EntrySource, Special};
use picket_core::feeds::browse::{self, Exported, Filter};
use picket_core::feeds::retention::{self, Recorded};
use picket_core::instance::{self, DataDirLock};
use picket_core::settings::Settings;
use picket_core::store::control::{self, Head as FeedHead, SegKind, SegRow, Temp};
use picket_core::store::feed::{FeedView, Registry as FeedRegistry};
use picket_core::store::fs::{FsRef, RealFs};
use picket_core::store::keys::{self as key_store, KeyRegistry};
use picket_core::store::kv::KvScrub;
use picket_core::store::maintain::{self, Due};
use picket_core::store::publish::{self, Decision};
use picket_core::store::record::{Rec, RunRef, Sect};
use picket_core::store::run::{DeltaWriter, Join, Listing, Mode, Plan, Stage, Staged};
use picket_core::store::segment::Scrub;
use picket_core::store::view::{Merge, Rewrite};
use picket_rules::compile::Part;
use picket_rules::formats::{DomainsAs, ParseConfig, parse_feed};
use picket_rules::name::reverse_dotted;
use picket_rules::{Kind, Rule, RuleType};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::json;

use crate::StoreMode;
use crate::compile::{
    BaseWriters, Blobs, FullPass, IncrPass, KeyRow, base_head, delta_head, flags_changed, head_blobs,
    head_shard_of, plan_dir, put_head, sort_bundle_order, special,
};
use crate::measure::TxnLog;
use crate::model::{
    BuildMode, BundleSpec, FeedSpec, domain_key, ip_probe_firsts, kind_idx, name_keys, rt_idx, run_time_us,
    ts_parse, ts_text,
};
use crate::store::{
    AttrRow, Attribution, Browse, BrowseRow, BuildOut, CrashPoint, DigestAcc, FeedDigest, IngestOut, Store,
    crash_if,
};

/// Shards written together in one pass over the staged keys during a fresh or full build.
const BASE_GROUP: usize = 4;
/// Ops flushed per transaction into the build's `WorkDb` (core's `KEYS_PER_STEP`).
const OPS_BATCH: usize = 10_000;
/// Entries fetched per page from `EntrySource::changed_page`.
const CHANGED_PAGE: usize = 4096;
/// Keys fetched per page from `EntrySource::keys_between`.
const SUBTREE_PAGE: usize = 256;

/// Adapter letting `compile.rs` write and read bundle artifacts through `picket-core`'s fanout
/// blob store (`blobs/<b3[0:2]>/<blake3>`).
struct CoreBlobs {
    root: PathBuf,
    written: RefCell<Vec<(String, u64)>>,
}

impl CoreBlobs {
    fn new(root: &Path) -> CoreBlobs {
        CoreBlobs {
            root: root.to_path_buf(),
            written: RefCell::new(Vec::new()),
        }
    }

    fn into_written(self) -> Vec<(String, u64)> {
        self.written.into_inner()
    }
}

impl Blobs for CoreBlobs {
    fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        let got = blobs::write_file(&self.root, bytes)?;
        if got != id {
            bail!("blob id mismatch: expected {id}, got {got}");
        }
        self.written.borrow_mut().push((got, u64::try_from(bytes.len())?));
        Ok(())
    }

    fn get(&self, id: &str) -> Result<Vec<u8>> {
        let p = blobs::path(&self.root, id)?;
        std::fs::read(&p).with_context(|| format!("blob {id}"))
    }
}

/// Removes a staged temporary file on drop unless disarmed (moved into place).
struct StagingFile {
    path: Option<PathBuf>,
}

impl StagingFile {
    fn new(path: PathBuf) -> StagingFile {
        StagingFile { path: Some(path) }
    }

    fn take(&mut self) -> Option<PathBuf> {
        self.path.take()
    }
}

impl Drop for StagingFile {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

struct Member {
    pos: u32,
    name: String,
    run: i64,
    view: Arc<FeedView>,
}

struct PrevBuild {
    version: i64,
    head_id: String,
    feed_runs: BTreeMap<String, u64>,
}

/// One member feed's cursor over `Sect::Plain` for a full-build k-way merge.
struct PlainFeed {
    pos: u32,
    run: i64,
    view: Arc<FeedView>,
    merge: Merge,
    cur: Option<Rec>,
}

impl PlainFeed {
    fn new(m: &Member) -> Result<PlainFeed> {
        let mut f = PlainFeed {
            pos: m.pos,
            run: m.run,
            view: m.view.clone(),
            merge: Merge::new(&m.view.segs, Sect::Plain),
            cur: None,
        };
        f.advance()?;
        Ok(f)
    }

    fn advance(&mut self) -> Result<()> {
        while let Some(r) = self.merge.pull()? {
            if self.view.live(&r, self.run) {
                self.cur = Some(r);
                return Ok(());
            }
        }
        self.cur = None;
        Ok(())
    }
}

/// K-way merge of every member feed's `Sect::Plain` records and the sorted domain-keyed rules
/// collected from `Sect::Other` and `Sect::Addr`.
struct FullKeySource {
    feeds: Vec<PlainFeed>,
    extra: Vec<(String, KeyRow)>,
    extra_pos: usize,
}

impl FullKeySource {
    fn new(members: &[Member], extra: Vec<(String, KeyRow)>) -> Result<FullKeySource> {
        let mut feeds = Vec::with_capacity(members.len());
        for m in members {
            feeds.push(PlainFeed::new(m)?);
        }
        Ok(FullKeySource {
            feeds,
            extra,
            extra_pos: 0,
        })
    }

    fn peek(&self) -> Option<&str> {
        let mut best: Option<&str> = self.extra.get(self.extra_pos).map(|(k, _)| k.as_str());
        for f in &self.feeds {
            if let Some(r) = &f.cur
                && best.is_none_or(|b| r.key.as_str() < b)
            {
                best = Some(r.key.as_str());
            }
        }
        best
    }

    fn take(&mut self, key: &str, rows: &mut Vec<KeyRow>) -> Result<()> {
        for f in &mut self.feeds {
            while f.cur.as_ref().is_some_and(|r| r.key == key) {
                if let Some(r) = f.cur.take()
                    && let Some(row) = rec_to_key_row(f.pos, &r)
                    && domain_key(&row.rule).is_some()
                {
                    rows.push(row);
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

fn rec_to_key_row(pos: u32, r: &Rec) -> Option<KeyRow> {
    let vj = if r.value_json.is_empty() {
        "{}"
    } else {
        r.value_json.as_str()
    };
    let rule = Rule::from_stored(r.rule_type.as_str(), r.kind.as_str(), &r.key, r.flags, vj).ok()?;
    Some(KeyRow {
        pos,
        line_no: u32::try_from(r.line_no.unwrap_or(0)).unwrap_or(u32::MAX),
        rule_type: rt_idx(r.rule_type),
        kind: kind_idx(r.kind),
        flags: r.flags,
        key: r.key.clone(),
        value_json: vj.to_string(),
        rule,
    })
}

fn entry_to_key_row(pos: u32, e: &Entry) -> Option<KeyRow> {
    let vj = if e.value_json.is_empty() {
        "{}"
    } else {
        e.value_json.as_str()
    };
    let rule = e.rule()?;
    Some(KeyRow {
        pos,
        line_no: u32::try_from(e.line_no.unwrap_or(0)).unwrap_or(u32::MAX),
        rule_type: rt_idx(e.rule_type),
        kind: kind_idx(e.kind),
        flags: e.flags,
        key: e.key.clone(),
        value_json: vj.to_string(),
        rule,
    })
}

fn attr_row_of(e: Entry) -> AttrRow {
    AttrRow {
        feed: e.feed,
        id: u64::try_from(e.id).unwrap_or(0),
        rule_type: rt_idx(e.rule_type),
        kind: kind_idx(e.kind),
        flags: e.flags,
        key: e.key,
        line_no: u32::try_from(e.line_no.unwrap_or(0)).unwrap_or(u32::MAX),
        first_seen: ts_parse(&e.first_seen_at),
        raw: e.raw.unwrap_or_default(),
    }
}

fn browse_row_of(r: &Rec) -> BrowseRow {
    BrowseRow {
        id: r.id,
        rule_type: rt_idx(r.rule_type),
        kind: kind_idx(r.kind),
        flags: r.flags,
        key: r.key.clone(),
        raw: r.raw.clone(),
        line_no: u32::try_from(r.line_no.unwrap_or(0)).unwrap_or(u32::MAX),
        first_run: i64::try_from(r.first_run.id).unwrap_or(i64::MAX),
        first_seen: r.first_seen_us(),
        dropped_at: r.dropped.map_or(0, |d| d.at),
    }
}

/// The stored key of IPv4 literal rules whose domain key is `key` (`4.3.2.1` → `1.2.3.4`), matching
/// `picket_core::compiler::source::ip_literal_text`.
fn ip_literal_text(key: &str) -> Option<String> {
    if !key.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let text = reverse_dotted(key);
    let ok = text.parse::<std::net::Ipv4Addr>().is_ok() && text != key;
    ok.then_some(text)
}

/// Visits domain-keyed rules for the caller and returns the remaining rules in bundle order.
fn special_rows(members: &[Member], mut domain: impl FnMut(Sect, String, KeyRow)) -> Result<Vec<Rule>> {
    let mut rest: Vec<KeyRow> = Vec::new();
    for m in members {
        for sect in [Sect::Other, Sect::Addr] {
            if m.view.segs.iter().all(|s| s.meta().by_sect[sect.index()] == 0) {
                continue;
            }
            let mut merge = Merge::new(&m.view.segs, sect);
            while let Some(r) = merge.pull()? {
                if !m.view.live(&r, m.run) || r.rule_type == RuleType::Browser {
                    continue;
                }
                let Some(row) = rec_to_key_row(m.pos, &r) else {
                    continue;
                };
                let dk = if r.rule_type == RuleType::Dns {
                    domain_key(&row.rule)
                } else {
                    None
                };
                match dk {
                    Some(k) => domain(sect, k, row),
                    None => rest.push(row),
                }
            }
        }
    }
    sort_bundle_order(&mut rest);
    Ok(rest.into_iter().map(|r| r.rule).collect())
}

fn hash_file(path: &Path) -> Result<(String, u64)> {
    let mut f = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut h = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        size += u64::try_from(n)?;
    }
    Ok((h.finalize().to_hex().to_string(), size))
}

/// Writes the gzip form of `src` to the new file `dst`, synced: what
/// `picket_download::StagedFile::compress` makes of a staged download before core places it with
/// `blobs::place_text` (same encoder and level, created private and new).
fn gzip_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut input = std::fs::File::open(src)?;
    let out = std::io::BufWriter::with_capacity(
        64 * 1024,
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dst)?,
    );
    let mut enc = flate2::write::GzEncoder::new(out, flate2::Compression::default());
    let done = std::io::copy(&mut input, &mut enc)
        .and_then(|_| enc.finish())
        .and_then(|out| out.into_inner().map_err(std::io::IntoInnerError::into_error))
        .and_then(|f| f.sync_all());
    if done.is_err() {
        let _ = std::fs::remove_file(dst);
    }
    done
}

fn empty_dir(dir: &Path) -> Result<(u64, u64)> {
    if !dir.symlink_metadata()?.is_dir() {
        bail!("expected staging directory at {}", dir.display());
    }
    let mut removed = 0;
    let mut bytes = 0;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            let (count, size) = empty_dir(&path)?;
            removed += count;
            bytes += size;
            std::fs::remove_dir(&path)?;
        } else {
            bytes += path.symlink_metadata()?.len();
            std::fs::remove_file(&path)?;
            removed += 1;
        }
    }
    Ok((removed, bytes))
}

// A zero-byte regular file identifies scratch created by this layout.
const BENCH_MARKER: &str = ".storage-bench-core";

fn prepare_directory(root: &Path, mode: StoreMode) -> Result<DataDirLock> {
    if mode == StoreMode::Fresh {
        std::fs::create_dir_all(root)?;
    }
    if !root.symlink_metadata()?.is_dir() {
        bail!("expected a benchmark directory at {}", root.display());
    }
    let lock = instance::lock_data_dir(root)?;
    let entries = std::fs::read_dir(root)?.collect::<std::io::Result<Vec<_>>>()?;
    if entries
        .iter()
        .any(|e| e.file_name() == instance::MARKER || e.file_name() == instance::INIT_FILE)
    {
        bail!(
            "{} holds a Core instance; choose a benchmark scratch directory",
            root.display()
        );
    }
    if mode == StoreMode::Fresh && entries.is_empty() {
        std::fs::File::create_new(root.join(BENCH_MARKER))?;
    } else {
        let owned = entries.iter().find(|e| e.file_name() == BENCH_MARKER);
        if !owned
            .map(|e| e.metadata())
            .transpose()?
            .is_some_and(|m| m.is_file() && m.len() == 0)
        {
            bail!("{} is not a core benchmark scratch directory", root.display());
        }
    }
    if mode == StoreMode::Fresh {
        // Keep the locked directory inode and its ownership marker throughout the reset.
        for entry in entries {
            if entry.file_name() == BENCH_MARKER {
                continue;
            }
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(entry.path())?;
            } else {
                std::fs::remove_file(entry.path())?;
            }
        }
    }
    Ok(lock)
}

/// Inspect directory entries under the store lock before opening any paths from an existing
/// benchmark. The shipped storage only uses directories and regular files.
fn validate_store_tree(root: &Path) -> Result<()> {
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                dirs.push(entry.path());
            } else if !kind.is_file() {
                bail!(
                    "unexpected file type in core benchmark store: {}",
                    entry.path().display()
                );
            }
        }
    }
    Ok(())
}

/// `Store` backed by `picket-core`'s shipped storage modules.
pub struct CoreStore {
    root: PathBuf,
    c: Connection,
    fs: FsRef,
    feeds: Arc<FeedRegistry>,
    entries: Entries,
    key_reg: KeyRegistry,
    keys: Option<Keys>,
    txns: TxnLog,
    patterns: HashMap<(String, i64), u64>,
    // Release the directory after the SQLite connections and storage handles close.
    _lock: DataDirLock,
}

impl CoreStore {
    pub fn open(root: &Path, mode: StoreMode) -> Result<CoreStore> {
        let lock = prepare_directory(root, mode)?;
        if mode != StoreMode::Fresh {
            validate_store_tree(root)?;
        }
        for d in ["feeds", "bundles", "blobs", "staging"] {
            std::fs::create_dir_all(root.join(d))?;
        }
        let mut opts = DbOptions::core(root);
        // The probe writer contends during long phases; match the other layouts' timeout.
        opts.busy_timeout = Duration::from_secs(120);
        if mode == StoreMode::Fresh {
            db::schema::create_fresh(&opts, &db::schema::CORE)?;
        } else if !opts.path.is_file() {
            bail!("missing benchmark database at {}", opts.path.display());
        }
        let c = db::open_connection(&opts, opts.writer_cache_kib)?;
        c.execute_batch("CREATE TABLE IF NOT EXISTS probe (n INTEGER) STRICT;")?;

        let fs: FsRef = Arc::new(RealFs);
        let feeds = FeedRegistry::new(fs.clone(), root);
        let key_reg = KeyRegistry::new(fs.clone(), root);

        // Ordinary steps inspect the committed state as the preceding process left it.
        // Recovery starts with empty registries and uses the damage-aware loaders in recover().
        if mode == StoreMode::Existing {
            for row in control::stores(&c)? {
                if row.damaged.is_some() {
                    continue;
                }
                let segs = control::segments(&c, row.dir)?;
                let mut opened = Vec::with_capacity(segs.len());
                for s in &segs {
                    opened.push(feeds.open_segment(row.dir, &s.file, s.expect())?);
                }
                feeds.install(row.view(opened));
            }
            for row in key_store::rows(&c)? {
                if row.damaged.is_some() {
                    continue;
                }
                key_reg.install(key_reg.view_of(&row, &[])?);
            }
        }

        let entries = Entries::new(feeds.clone());
        Ok(CoreStore {
            root: root.to_path_buf(),
            c,
            fs,
            feeds,
            entries,
            key_reg,
            keys: None,
            txns: TxnLog::default(),
            patterns: HashMap::new(),
            _lock: lock,
        })
    }

    // Constructing Keys sweeps abandoned build work files. A pre-recovery reader only
    // needs the committed registry and must leave those files for the timed recovery.
    fn build_keys(&mut self) -> Keys {
        self.keys
            .get_or_insert_with(|| Keys::new(self.key_reg.clone(), &self.feeds.staging()))
            .clone()
    }

    fn version_runs(&self, bundle: &str, head_id: &str) -> Result<Option<BTreeMap<String, i64>>> {
        let json: Option<String> = self
            .c
            .prepare_cached(
                "SELECT feed_runs_json FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2",
            )?
            .query_row(params![bundle, head_id], |r| r.get(0))
            .optional()?;
        let Some(json) = json else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_str(&json)?))
    }

    fn prev_build(&self, bundle: &str) -> Result<Option<PrevBuild>> {
        let row: Option<(Option<String>, String, Option<String>)> = self
            .c
            .query_row(
                "SELECT head_id, feed_runs_json, stats_json FROM bundle_builds WHERE bundle_id = ?1",
                [bundle],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((Some(head_id), runs_json, stats_json)) = row else {
            return Ok(None);
        };
        let feed_runs: BTreeMap<String, u64> = serde_json::from_str(&runs_json)?;
        let version = stats_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|v| v["version"].as_i64())
            .unwrap_or(1);
        Ok(Some(PrevBuild {
            version,
            head_id,
            feed_runs,
        }))
    }

    fn compact_feed(&mut self, dir: u64, force: bool) -> Result<Option<serde_json::Value>> {
        let Some(view) = self.feeds.view(dir) else {
            return Ok(None);
        };
        if view.segs.is_empty() {
            return Ok(None);
        }
        let recorded = Recorded::read(&self.c)?;
        let max_run: i64 = self
            .c
            .query_row("SELECT coalesce(max(id), 0) FROM feed_runs", [], |r| r.get(0))?;
        let window = Settings::default().retention.feed_entries.as_duration();
        let cutoff = run_time_us(max_run).saturating_sub(i64::try_from(window.as_micros())?);
        let floor =
            picket_core::feeds::maintain::floor_of(&view, &recorded, self.feeds.pinned_floor(dir), cutoff);
        let due = if force {
            if view.segs.len() == 1 && !(view.segs[0].meta().closed > 0 && floor > view.floor_run) {
                return Ok(None);
            }
            Due::Fold
        } else {
            let Some(d) = maintain::due(&view, floor) else {
                return Ok(None);
            };
            d
        };
        let (old, kind, new_floor): (Vec<_>, SegKind, Option<u64>) = match due {
            Due::Merge => (view.segs[1..].to_vec(), SegKind::Merged, None),
            Due::Fold => (view.segs.clone(), SegKind::Base, Some(floor)),
        };
        let old_names: Vec<String> = old
            .iter()
            .map(|s| {
                s.path()
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
            .collect();
        let file_seq = {
            let t = Instant::now();
            let tx = self.c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let seq = control::alloc_seq(&tx)?;
            tx.commit()?;
            self.txns.record(t);
            seq
        };
        let tmp = Temp::new(&self.feeds, "compact");
        let mut rw = Rewrite::start(&self.fs, old.clone(), tmp.path(), &self.feeds.staging())?;
        let mut keep_all = |_: &Rec| true;
        let mut keep_fold = maintain::kept_above(floor);
        let meta = loop {
            let done = match due {
                Due::Merge => rw.step(usize::MAX, &mut keep_all)?,
                Due::Fold => rw.step(usize::MAX, &mut keep_fold)?,
            };
            if let Some(m) = done {
                break m;
            }
        };
        let dropped = rw.dropped();
        let mut placed_files = Vec::new();
        let (seg_row, new_seg) = if meta.records > 0 {
            let file_name = kind.file_name(file_seq);
            let placed = control::place(&self.feeds, tmp, dir, &file_name)?;
            let row = SegRow::of(file_name, kind, view.head_run, &meta);
            let seg = self.feeds.open_segment(dir, &row.file, row.expect())?;
            placed_files.push(placed);
            (Some(row), Some(seg))
        } else {
            drop(tmp);
            (None, None)
        };
        let feeds_reg = self.feeds.clone();
        let t = Instant::now();
        let published = publish::publish(&mut self.c, placed_files, |tx, swaps| {
            let ok = control::replace_segments(tx, dir, &old_names, seg_row.as_ref(), new_floor)?;
            if !ok {
                return Ok(Decision::Drop(()));
            }
            swaps.then(move || {
                if let Some(cur) = feeds_reg.view(dir)
                    && let Some(next) = maintain::replaced(&cur, &old, new_seg, new_floor)
                {
                    feeds_reg.install(next);
                }
            });
            Ok(Decision::Publish(()))
        })?;
        self.txns.record(t);
        if !published.published {
            return Ok(None);
        }
        Ok(Some(json!({
            "feed": view.feed_id,
            "kind": match due { Due::Merge => "merge", Due::Fold => "fold" },
            "merged": old_names.len(),
            "bytes": meta.bytes,
            "dropped_closed": dropped,
        })))
    }

    fn build_full(
        &mut self,
        bundle: &BundleSpec,
        members: &[Member],
        feed_runs: &BTreeMap<String, u64>,
        version: i64,
        issued_at: &str,
    ) -> Result<BuildOut> {
        let keyset = self.build_keys();
        keyset.end_build(&bundle.id);
        let mut domain = Vec::new();
        let rules = special_rows(members, |_, key, row| domain.push((key, row)))?;
        domain.sort_by(|a, b| a.0.cmp(&b.0));
        let mut src = FullKeySource::new(members, domain)?;
        let seed = bundle_hash_seed(&bundle.id);
        let mut hist = Histogram::default();
        let mut pass = FullPass::default();
        let mut rich = RichBuilder::new();
        let mut rows: Vec<KeyRow> = Vec::new();
        let mut key = String::new();
        let mut keys = 0u64;
        let mut ops_batch: Vec<Op> = Vec::with_capacity(OPS_BATCH);

        {
            let build_keys = keyset.build(&self.c, &bundle.id, true);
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
                    let kh = KeyHash::of(seed, key.as_bytes());
                    hist.add(kh);
                    ops_batch.push(Op {
                        key: key.clone(),
                        hash128: kh.0.to_be_bytes(),
                        old: None,
                        new: Some((Part::Hot, PROVISIONAL + u32::from(kh.dir_index()), v)),
                        tier: Some("hot".to_string()),
                        rank_at: None,
                    });
                    if ops_batch.len() >= OPS_BATCH {
                        build_keys.write(&ops_batch)?;
                        ops_batch.clear();
                    }
                    keys += 1;
                    if keys == 50_000 {
                        crash_if(CrashPoint::BuildMid);
                    }
                }
            }
            if !ops_batch.is_empty() {
                build_keys.write(&ops_batch)?;
                ops_batch.clear();
            }
            // Done reading changed keys: release any spilled files before delta/commit peak.
            build_keys.release_changed();
        }
        drop(src);

        let (sdir, next) = plan_dir(&hist, bundle.max_shard_keys);
        let shards: Vec<u32> = sdir.entries().iter().map(|e| e.shard).collect();
        let blobs = CoreBlobs::new(&self.root);
        let mut ids = Vec::new();
        let mut refs = Vec::new();
        {
            let build_keys = keyset.build(&self.c, &bundle.id, true);
            for entry in sdir.entries() {
                let (lo, hi) = entry.index_range().context("invalid shard range")?;
                build_keys.renumber_staged(
                    Part::Hot,
                    i64::from(PROVISIONAL) + i64::try_from(lo)?,
                    i64::from(PROVISIONAL) + i64::try_from(hi)?,
                    entry.shard,
                )?;
            }
            for group in shards.chunks(BASE_GROUP) {
                let mut bw = BaseWriters::new(&bundle.id, &sdir, Some(group));
                build_keys.shard_keys(Part::Hot, group, &mut |k, v| bw.insert(k, Value::from_stored(v)))?;
                refs.extend(bw.finish(&blobs, &mut ids)?);
            }
        }

        let sp = special(&rules, seed, &mut rich, &blobs, &mut ids)?;
        let ip_changed: Vec<IpShardId> = sp.ip_runs.keys().copied().collect();
        if !sp.ip_runs.is_empty() {
            let staged_runs: Vec<(IpShardId, Vec<Run>)> =
                sp.ip_runs.iter().map(|(id, r)| (*id, r.clone())).collect();
            keyset
                .build(&self.c, &bundle.id, true)
                .stage_ip_runs(&staged_runs)?;
        }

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
        let head_id = put_head(&head, &blobs, &mut ids)?;
        let mut all_blobs = head_blobs(&head, &blobs)?;
        all_blobs.push(head_id.clone());
        let written = blobs.into_written();

        let plan = CommitPlan {
            bundle: bundle.id.clone(),
            fresh: true,
            assembled: Some(Assembled {
                renumber: vec![(Part::Hot, sdir, Vec::new())],
                drop_cold: true,
                ip_changed,
            }),
        };
        let prepared = keyset.prepare_sync(&mut self.c, plan)?;
        crash_if(CrashPoint::BuildBeforePublish);

        self.publish_build(
            &bundle.id, version, &head_id, issued_at, feed_runs, &all_blobs, &written, prepared,
        )?;
        keyset.end_build(&bundle.id);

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
        prev: &PrevBuild,
        issued_at: &str,
    ) -> Result<Option<BuildOut>> {
        let keyset = self.build_keys();
        keyset.end_build(&bundle.id);
        let version = prev.version + 1;
        let blobs = CoreBlobs::new(&self.root);
        let prev_head = Head::from_bytes(&blobs.get(&prev.head_id)?).map_err(|e| anyhow!("head: {e}"))?;
        let rich_id = prev_head
            .segments
            .get(RICH)
            .ok_or_else(|| anyhow!("head without rich"))?;
        let mut rich = RichBuilder::from_previous(&blobs.get(rich_id)?).map_err(|e| anyhow!("rich: {e}"))?;
        let pdir = prev_head.dir().map_err(|e| anyhow!("head dir: {e}"))?;
        let seed = bundle_hash_seed(&bundle.id);

        // 1. Collect changed domain keys since `prev.feed_runs` via core's EntrySource.
        let mut changed_count = 0usize;
        {
            let src = self.entries.open(&self.c);
            let build_keys = keyset.build(&self.c, &bundle.id, false);
            for m in members {
                let prev_run = i64::try_from(prev.feed_runs.get(&m.name).copied().unwrap_or(0)).unwrap_or(0);
                if prev_run >= m.run {
                    continue;
                }
                for by_removed in [false, true] {
                    let mut cursor = None;
                    loop {
                        let page = match src.changed_page(
                            &m.name,
                            prev_run,
                            m.run,
                            by_removed,
                            cursor.as_ref(),
                            CHANGED_PAGE,
                        ) {
                            Ok(p) => p,
                            Err(entries::Error::Unavailable { .. }) => {
                                keyset.end_build(&bundle.id);
                                return Ok(None);
                            }
                            Err(e) => return Err(e.into()),
                        };
                        let mut changed_keys = Vec::new();
                        for e in page.entries {
                            if e.rule_type != RuleType::Dns {
                                continue;
                            }
                            if e.kind == Kind::Name {
                                changed_keys.push(e.key);
                            } else if let Some(rule) = e.rule()
                                && let Some(dk) = domain_key(&rule)
                            {
                                changed_keys.push(dk);
                            }
                        }
                        changed_count += build_keys.add_changed(&changed_keys)?;
                        match page.next {
                            Some(c) => cursor = Some(c),
                            None => break,
                        }
                    }
                }
            }
        }
        let mid_crash = u64::try_from((changed_count / 2).clamp(1, 1000))?;

        // 2. Special rules and DNS IP-literal keys for subtree scans.
        let mut addr_dns = Vec::new();
        let rules = special_rows(members, |sect, key, _| {
            if sect == Sect::Addr {
                addr_dns.push(key);
            }
        })?;
        addr_dns.sort();
        addr_dns.dedup();

        // 3. Key pass over changed keys and subtrees of keys whose kept flags changed.
        let pairs: Vec<(&str, i64)> = members.iter().map(|m| (m.name.as_str(), m.run)).collect();
        let mut pass = IncrPass::default();
        let mut touched_shards: BTreeSet<u32> = BTreeSet::new();
        let mut ops_batch: Vec<Op> = Vec::with_capacity(OPS_BATCH);
        let mut rows: Vec<KeyRow> = Vec::new();
        let mut n_ops = 0u64;

        {
            let mut ordered = self.entries.open_ordered(&pairs)?;
            let dns_mask = vec![true; pairs.len()];
            let no_ip_mask = vec![false; pairs.len()];
            let head_keys = keyset.head(&self.c, &bundle.id);
            let build_keys = keyset.build(&self.c, &bundle.id, false);

            struct PendingRange {
                start: String,
                end: String,
                cursor: String,
                exhausted: bool,
                buf: VecDeque<String>,
            }

            let mut changed = VecDeque::new();
            let mut changed_cursor = String::new();
            let mut more_changed = true;
            let mut ranges: Vec<PendingRange> = Vec::new();
            let mut last_key = String::new();
            let mut processed = 0u64;

            loop {
                if changed.is_empty() && more_changed {
                    let page = build_keys.changed_after(&changed_cursor, CHANGED_PAGE)?;
                    more_changed = page.len() == CHANGED_PAGE;
                    if let Some(last) = page.last() {
                        changed_cursor.clone_from(last);
                    }
                    changed.extend(page);
                }
                // Drop ranges already behind `last_key`, and defer refilling `ranges[0]` while
                // `changed.front()` sorts at or before `ranges[0].start` (e.g. hyphenated siblings
                // like `com.ads-click` before `com.ads.`): every key in `ranges[0]` is strictly
                // greater than `ranges[0].start`, so refilling it early would only waste probes
                // and risk out-of-order range scans.
                let key = loop {
                    while let Some(front) = ranges.first() {
                        if !last_key.is_empty() && last_key.as_str() >= front.end.as_str() {
                            ranges.remove(0);
                        } else {
                            break;
                        }
                    }
                    // Defer refilling `ranges[0]` whenever `changed.front()` sorts at or before
                    // `ranges[0].start` (including after dropping an empty front range).
                    if ranges
                        .first()
                        .is_some_and(|r| changed.front().is_some_and(|c| c.as_str() <= r.start.as_str()))
                    {
                        break changed.pop_front().unwrap_or_default();
                    }
                    if let Some(front) = ranges.first_mut()
                        && front.buf.is_empty()
                    {
                        if front.exhausted {
                            ranges.remove(0);
                            continue;
                        }
                        let mut after = front.start.as_str();
                        if front.cursor.as_str() > after {
                            after = front.cursor.as_str();
                        }
                        if last_key.as_str() > after {
                            after = last_key.as_str();
                        }
                        if after >= front.end.as_str() {
                            ranges.remove(0);
                            continue;
                        }
                        let mut batch = ordered.keys_between_filtered(
                            &dns_mask,
                            Some(&no_ip_mask),
                            after,
                            &front.end,
                            SUBTREE_PAGE,
                        )?;
                        let full = batch.len() >= SUBTREE_PAGE;
                        // Include any DNS IP-literal keys in (after, hi) from Sect::Addr.
                        let hi_owned = if full { batch.last().cloned() } else { None };
                        let hi = hi_owned.as_deref().unwrap_or(front.end.as_str());
                        let lo_idx = addr_dns.partition_point(|k| k.as_str() <= after);
                        for k in &addr_dns[lo_idx..] {
                            if k.as_str() >= hi {
                                break;
                            }
                            batch.push(k.clone());
                        }
                        batch.sort();
                        batch.dedup();
                        if let Some(last) = batch.last() {
                            front.cursor = last.clone();
                        }
                        if !full {
                            front.exhausted = true;
                        }
                        if batch.is_empty() {
                            ranges.remove(0);
                            continue;
                        }
                        front.buf.extend(batch);
                    }

                    // Pick the smaller of the next changed key and the next buffered subtree key.
                    let range_front = ranges.first().and_then(|r| r.buf.front());
                    break match (changed.front(), range_front) {
                        (None, None) => String::new(),
                        (Some(_), None) => changed.pop_front().unwrap_or_default(),
                        (None, Some(_)) => ranges[0].buf.pop_front().unwrap_or_default(),
                        (Some(c), Some(r)) => match c.cmp(r) {
                            std::cmp::Ordering::Less => changed.pop_front().unwrap_or_default(),
                            std::cmp::Ordering::Greater => ranges[0].buf.pop_front().unwrap_or_default(),
                            std::cmp::Ordering::Equal => {
                                let _ = ranges[0].buf.pop_front();
                                changed.pop_front().unwrap_or_default()
                            }
                        },
                    };
                };
                if key.is_empty() {
                    break;
                }
                if !last_key.is_empty() && key <= last_key {
                    continue;
                }
                last_key.clone_from(&key);
                processed += 1;
                if processed.is_multiple_of(1024) {
                    crate::progress::add_units(1024);
                    crate::progress::checkpoint()?;
                }

                rows.clear();
                let alt = ip_literal_text(&key);
                for lookup_key in std::iter::once(key.as_str()).chain(alt.as_deref()) {
                    ordered.at_key(lookup_key, false, &mut |idx, e| {
                        if e.rule_type == RuleType::Dns
                            && let Some(row) = entry_to_key_row(members[idx].pos, &e)
                            && domain_key(&row.rule).as_deref() == Some(key.as_str())
                        {
                            rows.push(row);
                        }
                        std::ops::ControlFlow::Continue(())
                    })?;
                }

                let old = head_keys.get(&key)?.map(|st| st.value);
                let new = pass.compute(&key, &mut rows, &mut rich, &mut |a| {
                    Ok(head_keys.get(a)?.map(|st| st.value))
                })?;

                if old != new {
                    n_ops += 1;
                    let kh = KeyHash::of(seed, key.as_bytes());
                    let shard = head_shard_of(&prev_head, &pdir, &key);
                    touched_shards.insert(shard);
                    ops_batch.push(Op {
                        key: key.clone(),
                        hash128: kh.0.to_be_bytes(),
                        old: old.map(|v| (Part::Hot, shard, v)),
                        new: new.map(|v| (Part::Hot, shard, v)),
                        tier: new.map(|_| "hot".to_string()),
                        rank_at: None,
                    });
                    if ops_batch.len() >= OPS_BATCH {
                        build_keys.write(&ops_batch)?;
                        ops_batch.clear();
                    }
                }
                if pass.recomputed == mid_crash {
                    crash_if(CrashPoint::BuildMid);
                }
                if flags_changed(old, new) {
                    let start = format!("{key}.");
                    let end = format!("{key}/");
                    if !ranges
                        .iter()
                        .any(|r| r.start.as_str() <= start.as_str() && end.as_str() <= r.end.as_str())
                    {
                        let at = ranges.partition_point(|r| r.start.as_str() < start.as_str());
                        ranges.insert(
                            at,
                            PendingRange {
                                start,
                                end,
                                cursor: String::new(),
                                exhausted: false,
                                buf: VecDeque::new(),
                            },
                        );
                    }
                }
            }
            if !ops_batch.is_empty() {
                build_keys.write(&ops_batch)?;
                ops_batch.clear();
            }
            // Done reading changed keys: release any spilled files before delta/commit peak.
            build_keys.release_changed();
        }

        // 4. Special parts, IP-runs diff, shard deltas, and head.
        let mut ids = Vec::new();
        let sp = special(&rules, seed, &mut rich, &blobs, &mut ids)?;

        let mut ip_changed = Vec::new();
        {
            let head_keys = keyset.head(&self.c, &bundle.id);
            let build_keys = keyset.build(&self.c, &bundle.id, false);
            let mut ip_shards: BTreeSet<IpShardId> = sp.ip_runs.keys().copied().collect();
            for s in &prev_head.ip_shards {
                ip_shards.insert(s.ip_shard);
            }
            let mut staged_runs = Vec::new();
            for shard in ip_shards {
                let old_runs = head_keys.ip_runs(shard)?;
                let new_runs = sp.ip_runs.get(&shard).map_or(&[][..], Vec::as_slice);
                if old_runs.as_slice() != new_runs {
                    ip_changed.push(shard);
                    if !new_runs.is_empty() {
                        staged_runs.push((shard, new_runs.to_vec()));
                    }
                }
            }
            if !staged_runs.is_empty() {
                build_keys.stage_ip_runs(&staged_runs)?;
            }
        }

        // An IP-only or pattern-only update has no domain key pass to interrupt.
        if changed_count == 0 {
            crash_if(CrashPoint::BuildMid);
        }
        let head = {
            let build_keys = keyset.build(&self.c, &bundle.id, false);
            let mut shard_it = touched_shards.into_iter();
            let mut next_shard = || -> Result<Option<(u32, Vec<picket_bundle::writer::KeyChange>)>> {
                for shard in shard_it.by_ref() {
                    let changes = build_keys.shard_changes(Part::Hot, shard)?;
                    if !changes.is_empty() {
                        return Ok(Some((shard, changes)));
                    }
                }
                Ok(None)
            };
            delta_head(
                &prev_head,
                &mut next_shard,
                &sp,
                feed_runs,
                issued_at,
                &blobs,
                &mut ids,
            )?
        };
        let head_id = put_head(&head, &blobs, &mut ids)?;
        let mut all_blobs = head_blobs(&head, &blobs)?;
        all_blobs.push(head_id.clone());
        let written = blobs.into_written();

        let plan = CommitPlan {
            bundle: bundle.id.clone(),
            fresh: false,
            assembled: Some(Assembled {
                renumber: vec![(Part::Hot, pdir, Vec::new())],
                drop_cold: true,
                ip_changed,
            }),
        };
        let prepared = keyset.prepare_sync(&mut self.c, plan)?;
        crash_if(CrashPoint::BuildBeforePublish);

        self.publish_build(
            &bundle.id, version, &head_id, issued_at, feed_runs, &all_blobs, &written, prepared,
        )?;
        keyset.end_build(&bundle.id);

        let keys = self.key_reg.view(&bundle.id).counts.hot;
        Ok(Some(BuildOut {
            head_id,
            keys,
            recomputed: pass.recomputed,
            changed: n_ops,
            pruned: pass.pruned,
        }))
    }

    #[expect(clippy::too_many_arguments, reason = "one build publication's committed rows")]
    fn publish_build(
        &mut self,
        bundle_id: &str,
        version: i64,
        head_id: &str,
        issued_at: &str,
        feed_runs: &BTreeMap<String, u64>,
        all_blobs: &[String],
        written: &[(String, u64)],
        prepared: picket_core::compiler::keyset::Prepared,
    ) -> Result<()> {
        let feed_runs_json = serde_json::to_string(feed_runs)?;
        let stats_json = serde_json::to_string(&json!({ "version": version }))?;
        let heads_json = serde_json::to_string(&json!({ "head": head_id }))?;
        let t = Instant::now();
        publish::publish(&mut self.c, Vec::new(), |tx, swaps| {
            let staged = prepared.commit(tx)?;
            staged.into_swaps(swaps);
            for (b3, size) in written {
                blobs::register_named(tx, b3, blobs::kind::BUNDLE, *size)?;
            }
            tx.execute(
                "INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json,
                    definition_hash, published_at, stats_json, last_used_at)
                 VALUES (?1, ?2, ?3, ?4, '', ?5, ?6, ?5)
                 ON CONFLICT(bundle_id, head_id) DO UPDATE SET
                    feed_runs_json = excluded.feed_runs_json,
                    published_at = excluded.published_at,
                    stats_json = excluded.stats_json,
                    last_used_at = excluded.last_used_at",
                params![
                    bundle_id,
                    head_id,
                    heads_json,
                    feed_runs_json,
                    issued_at,
                    stats_json
                ],
            )?;
            let mut vb = tx.prepare_cached(
                "INSERT OR IGNORE INTO bundle_version_blobs(bundle_id, head_id, blake3) VALUES (?1, ?2, ?3)",
            )?;
            for b3 in all_blobs {
                vb.execute(params![bundle_id, head_id, b3])?;
            }
            drop(vb);
            tx.execute(
                "INSERT INTO bundle_builds(bundle_id, feed_runs_json, definition_hash, head_id, built_at, status, stats_json)
                 VALUES (?1, ?2, '', ?3, ?4, 'ok', ?5)
                 ON CONFLICT(bundle_id) DO UPDATE SET
                    feed_runs_json = excluded.feed_runs_json,
                    head_id = excluded.head_id,
                    built_at = excluded.built_at,
                    status = 'ok',
                    stats_json = excluded.stats_json",
                params![bundle_id, feed_runs_json, head_id, issued_at, stats_json],
            )?;
            Ok(Decision::Publish(()))
        })?;
        self.txns.record(t);
        Ok(())
    }
}

impl Store for CoreStore {
    fn probe_db(&self) -> PathBuf {
        self.root.join("core.db")
    }

    fn txns(&self) -> TxnLog {
        self.txns.clone()
    }

    fn search_in_key_order(&self) -> bool {
        true
    }

    fn head(&mut self, bundle: &str) -> Result<Option<String>> {
        Ok(self
            .c
            .query_row(
                "SELECT head_id FROM bundle_builds WHERE bundle_id = ?1",
                [bundle],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    fn ingest(&mut self, feed: &FeedSpec, source: &Path) -> Result<IngestOut> {
        self.patterns.clear();
        let (dir, run, run_us, run_ts) = {
            let t = Instant::now();
            let tx = self.c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT OR IGNORE INTO feeds(id, name, category, enabled, format, format_options_json,
                    modes_json, rule_policy_json, update_gates_json)
                 VALUES (?1, ?1, 'block', 1, ?2, '{}', '{}', '{}', '{}')",
                params![&feed.id, format!("{:?}", feed.format)],
            )?;
            let store_row = control::ensure_store(&tx, &feed.id)?;
            tx.execute(
                "INSERT INTO feed_run_ids(feed_id, at) VALUES (?1, '')",
                [&feed.id],
            )?;
            let run = tx.last_insert_rowid();
            let run_us = run_time_us(run);
            let run_ts = ts_text(run_us);
            tx.execute(
                "UPDATE feed_run_ids SET at = ?2 WHERE id = ?1",
                params![run, &run_ts],
            )?;
            tx.execute(
                "INSERT INTO feed_runs_open(run_id, feed_id, started_at) VALUES (?1, ?2, ?3)",
                params![run, &feed.id, &run_ts],
            )?;
            tx.commit()?;
            self.txns.record(t);
            (store_row.dir, run, run_us, run_ts)
        };
        let run_u64 = u64::try_from(run)?;

        // Hash and gzip the raw download under `staging/` (placed into `blobs/<aa>/<b3>.gz` on
        // publish, just as core does). The source stands for a download core has already
        // staged, so it is compressed directly.
        let (blob_b3, src_size) = hash_file(source)?;
        let mut gz_tmp = if blobs::has_text(&self.root, &blob_b3) {
            None
        } else {
            let p = self
                .feeds
                .staging()
                .join(format!("dl-{run}-{}.gz", &blob_b3[..12]));
            gzip_file(source, &p)?;
            Some(StagingFile::new(p))
        };

        // Parse and stage through core's `Stage` -> `Collapse`.
        let run_time = jiff::Timestamp::from_microsecond(run_us)?;
        let cfg = ParseConfig::new(feed.format.rules(), DomainsAs::Exact, run_time);
        let open = || -> std::io::Result<BufReader<std::fs::File>> {
            Ok(BufReader::with_capacity(64 * 1024, std::fs::File::open(source)?))
        };
        let mut stage = Stage::new(&self.fs, &self.feeds.staging());
        let mut stage_err: Option<anyhow::Error> = None;
        parse_feed(open, &cfg, |e: picket_rules::Entry| {
            if stage_err.is_some() {
                return;
            }
            let rule = &e.rule;
            let first_seen = e.first_seen.map_or(run_us, |t| t.min(run_time).as_microsecond());
            let staged = Staged {
                rule_type: rule.rule_type,
                kind: rule.kind,
                key: rule.key.clone(),
                flags: rule.flags.0,
                value_json: rule.value_json(),
                raw: e.raw,
                line_no: Some(e.line_no),
                first_seen,
                addr: rule.ip_range().map(|r| (r.first_bytes(), r.last_bytes())),
                redirect: false,
                seq: 0,
            };
            if let Err(err) = stage.push(&staged) {
                stage_err = Some(err.into());
            }
        })?;
        if let Some(err) = stage_err {
            return Err(err);
        }
        let collapse = stage.finish()?;
        // Join against the feed's current view.
        let cur_view = self
            .feeds
            .live(&feed.id)
            .unwrap_or_else(|| Arc::new(FeedView::empty(dir, &feed.id)));
        let read_head = cur_view.head_run;
        let mode = if feed.aggregate {
            Mode::Aggregate
        } else {
            Mode::Replace
        };
        let plan = Plan {
            run: RunRef {
                id: run_u64,
                at: run_us,
            },
            modes: [mode; 3],
            listing: Listing::Full { replace_all: false },
            replayed_replacement: None,
            replayed_listing: None,
            policy_drops: Box::new(|_| false),
        };
        // Stream Collapse -> Join without `staged-*.tmp` when dateless and bounded; fall back to
        // materialized collapse for MISP dates or duplicate-heavy replacements over a larger head.
        let existing_head_bytes: u64 = cur_view.segs.iter().map(|s| s.meta().bytes).sum();
        let can_stream = collapse.should_stream_for_head(existing_head_bytes);
        let (staged_set, mut join) = match if can_stream {
            collapse.try_into_stream()
        } else {
            Err(Box::new(collapse))
        } {
            Ok(stream) => (
                None,
                Join::start_streaming(&self.fs, &self.feeds.staging(), cur_view.clone(), stream, plan)?,
            ),
            Err(mut collapse) => {
                let set = loop {
                    crate::progress::checkpoint()?;
                    if let Some(s) = collapse.step(200_000)? {
                        break s;
                    }
                };
                let join = Join::start(
                    &self.fs,
                    &self.feeds.staging(),
                    cur_view.clone(),
                    Some(&set),
                    plan,
                )?;
                (Some(set), join)
            }
        };
        let joined = loop {
            crate::progress::checkpoint()?;
            if let Some(j) = join.step(200_000)? {
                break j;
            }
        };
        drop(staged_set);
        let staged_count: u64 = joined.staged_by_type.iter().sum();
        let ch = joined.changes.clone();
        let added: u64 = ch.added.iter().sum();
        let removed: u64 = ch.removed.iter().sum();
        let dropped: u64 = ch.dropped.iter().sum();
        let open_count: u64 = ch.open.iter().sum();

        // Reserve entry ids and file sequence before writing the segment.
        let (first_id, file_seq) = if added > 0 || ch.records > 0 {
            let t = Instant::now();
            let tx = self.c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let first_id = if added > 0 {
                control::reserve_ids(&tx, added)?
            } else {
                0
            };
            let file_seq = if ch.records > 0 {
                control::alloc_seq(&tx)?
            } else {
                0
            };
            tx.commit()?;
            self.txns.record(t);
            (first_id, file_seq)
        } else {
            (0, 0)
        };

        // Write the segment file and place it in `feeds/<dir>/`.
        let placed_and_seg = if ch.records > 0 {
            let kind = if cur_view.segs.is_empty() {
                SegKind::Base
            } else {
                SegKind::Delta
            };
            let file_name = kind.file_name(file_seq);
            let tmp = Temp::new(&self.feeds, "seg");
            let mut dw = DeltaWriter::start(&self.fs, joined, first_id, tmp.path(), &self.feeds.staging())?;
            let half = usize::try_from((ch.records / 2).max(1)).unwrap_or(usize::MAX);
            let meta = match dw.step(half)? {
                Some(m) => {
                    crash_if(CrashPoint::IngestMid);
                    m
                }
                None => {
                    crash_if(CrashPoint::IngestMid);
                    loop {
                        if let Some(m) = dw.step(usize::MAX)? {
                            break m;
                        }
                    }
                }
            };
            drop(dw);
            let placed = control::place(&self.feeds, tmp, dir, &file_name)?;
            let seg_row = SegRow::of(file_name, kind, run_u64, &meta);
            let seg = self.feeds.open_segment(dir, &seg_row.file, seg_row.expect())?;
            Some((placed, seg_row, seg))
        } else {
            crash_if(CrashPoint::IngestMid);
            drop(joined);
            None
        };

        crash_if(CrashPoint::IngestBeforePublish);

        // Publish atomically through core's `store::publish::publish`.
        let mut placed_files = Vec::new();
        let (seg_row, new_seg) = match placed_and_seg {
            Some((p, row, seg)) => {
                placed_files.push(p);
                (Some(row), Some(seg))
            }
            None => (None, None),
        };
        let head = FeedHead {
            run: run_u64,
            open: ch.open,
            listed: ch.listed,
            dropped_min: ch.dropped_min,
        };
        let feeds_reg = self.feeds.clone();
        let root = self.root.clone();
        let t = Instant::now();
        publish::publish(&mut self.c, placed_files, |tx, swaps| {
            if let Some(mut guard) = gz_tmp.take()
                && let Some(gz) = guard.take()
            {
                if !blobs::has_text(&root, &blob_b3) {
                    blobs::place_text(&root, &blob_b3, &gz)?;
                } else {
                    let _ = std::fs::remove_file(&gz);
                }
            }
            blobs::register(tx, &blob_b3, blobs::kind::DOWNLOAD, src_size)?;
            let row = control::publish_run(tx, dir, read_head, seg_row.as_ref(), &head)?;
            tx.execute(
                "INSERT INTO feed_runs(id, feed_id, version, updated_at, downloaded_at, confirmed_at,
                    blob, status, kind, first_id, id_count)
                 VALUES (?1, ?2, ?3, ?4, ?4, ?4, ?5, 'accepted', 'download', ?6, ?7)",
                params![
                    run,
                    &feed.id,
                    run.to_string(),
                    &run_ts,
                    &blob_b3,
                    (added > 0).then_some(i64::try_from(first_id).unwrap_or(i64::MAX)),
                    (added > 0).then_some(i64::try_from(added).unwrap_or(i64::MAX)),
                ],
            )?;
            tx.execute("DELETE FROM feed_runs_open WHERE run_id = ?1", [run])?;
            tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [run])?;
            let mut segs = cur_view.segs.clone();
            if let Some(seg) = new_seg {
                segs.push(seg);
            }
            let next_view = row.view(segs);
            swaps.then(move || {
                feeds_reg.install(next_view);
            });
            Ok(Decision::Publish(()))
        })?;
        self.txns.record(t);

        self.compact_feed(dir, false)?;

        Ok(IngestOut {
            run,
            staged: staged_count,
            added,
            removed,
            dropped,
            open: open_count,
        })
    }

    fn build(&mut self, bundle: &BundleSpec, mode: BuildMode) -> Result<BuildOut> {
        let prev = self.prev_build(&bundle.id)?;
        let (snap_runs, _pin) = self.feeds.snapshot(bundle.feeds.iter().map(String::as_str));
        let mut members = Vec::new();
        let mut feed_runs = BTreeMap::new();
        for (pos, name) in bundle.feeds.iter().enumerate() {
            let run = snap_runs.get(name).copied().unwrap_or(0);
            if run <= 0 {
                continue;
            }
            if let Some(view) = self.feeds.resolve(name, run) {
                feed_runs.insert(name.clone(), u64::try_from(run)?);
                members.push(Member {
                    pos: u32::try_from(pos)?,
                    name: name.clone(),
                    run,
                    view,
                });
            }
        }
        let version = prev.as_ref().map_or(1, |p| p.version + 1);
        let max_run = members.iter().map(|m| m.run).max().unwrap_or(0);
        let issued_at = ts_text(run_time_us(max_run) + version);

        if mode == BuildMode::Incremental
            && let Some(p) = &prev
            && let Some(out) = self.build_incr(bundle, &members, &feed_runs, p, &issued_at)?
        {
            return Ok(out);
        }
        self.build_full(bundle, &members, &feed_runs, version, &issued_at)
    }

    fn attribute_name(&mut self, bundle: &BundleSpec, head_id: &str, name: &str) -> Result<Attribution> {
        let Some(runs) = self.version_runs(&bundle.id, head_id)? else {
            return Ok(Attribution::default());
        };
        let keys = name_keys(name);
        let pairs: Vec<(&str, i64)> = runs.iter().map(|(f, r)| (f.as_str(), *r)).collect();
        let mut out = Attribution {
            available: true,
            ..Attribution::default()
        };
        let src = self.entries.open(&self.c);
        for k in &keys {
            match src.at_key(&pairs, k, true, &mut |_, e| {
                out.rows.push(attr_row_of(e));
                std::ops::ControlFlow::Continue(())
            }) {
                Ok(()) => {}
                Err(entries::Error::Unavailable { .. }) => return Ok(Attribution::default()),
                Err(e) => return Err(e.into()),
            }
        }
        for (feed, run) in &runs {
            let pk = (feed.clone(), *run);
            let n = match self.patterns.get(&pk) {
                Some(n) => *n,
                None => {
                    let mut n = 0u64;
                    match src.special((feed.as_str(), *run), Special::Patterns, &mut |e| {
                        if matches!(e.kind, Kind::Pattern | Kind::Regex) {
                            n += 1;
                        }
                        std::ops::ControlFlow::Continue(())
                    }) {
                        Ok(()) => {}
                        Err(entries::Error::Unavailable { .. }) => return Ok(Attribution::default()),
                        Err(e) => return Err(e.into()),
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
        let Some(runs) = self.version_runs(&bundle.id, head_id)? else {
            return Ok(Attribution::default());
        };
        let Some((addr, firsts)) = ip_probe_firsts(ip) else {
            return Ok(Attribution::default());
        };
        let pairs: Vec<(&str, i64)> = runs.iter().map(|(f, r)| (f.as_str(), *r)).collect();
        let mut out = Attribution {
            available: true,
            ..Attribution::default()
        };
        let mut seen: HashSet<(String, i64)> = HashSet::new();
        let src = self.entries.open(&self.c);
        for first in &firsts {
            match src.ip_at(&pairs, first, true, &mut |_, e| {
                if e.ip.is_some_and(|(_, last)| last >= addr) && seen.insert((e.feed.clone(), e.id)) {
                    out.rows.push(attr_row_of(e));
                }
                std::ops::ControlFlow::Continue(())
            }) {
                Ok(()) => {}
                Err(entries::Error::Unavailable { .. }) => return Ok(Attribution::default()),
                Err(e) => return Err(e.into()),
            }
        }
        out.rows.sort();
        Ok(out)
    }

    fn browse(&mut self, feed: &str, page: Browse<'_>, limit: usize) -> Result<Vec<BrowseRow>> {
        let Some(view) = self.feeds.live(feed) else {
            return Ok(Vec::new());
        };
        let recs = match page {
            Browse::After(after) => browse::by_id(&view, after, limit)?,
            Browse::Search(term) => {
                let filter = Filter {
                    rule_type: None,
                    text: Some(term.to_string()),
                };
                browse::filtered(&view, &filter, None, limit)?.0
            }
        };
        Ok(recs.iter().map(browse_row_of).collect())
    }

    fn export(&mut self, feed: &str, out: &mut dyn Write) -> Result<u64> {
        let Some(view) = self.feeds.live(feed) else {
            return Ok(0);
        };
        let exported = Exported::read(&self.feeds, &view)?;
        let mut lines = exported.lines()?;
        let mut n = 0u64;
        while let Some(line) = lines.pull()? {
            out.write_all(line.raw.as_bytes())?;
            out.write_all(b"\n")?;
            n += 1;
        }
        Ok(n)
    }

    fn feed_digest(&mut self, feed: &str) -> Result<FeedDigest> {
        let mut acc = DigestAcc::default();
        let mut closed = 0u64;
        if let Some(view) = self.feeds.live(feed) {
            let mut pulled = 0u64;
            for sect in Sect::ALL {
                let mut m = Merge::new(&view.segs, sect);
                while let Some(r) = m.pull()? {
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
                        rt_idx(r.rule_type),
                        kind_idx(r.kind),
                        r.flags,
                        &r.key,
                        &r.value_json,
                        u32::try_from(r.line_no.unwrap_or(0)).unwrap_or(u32::MAX),
                        r.first_seen_us(),
                        r.dropped.map_or(0, |d| d.at),
                        &r.raw,
                    );
                }
            }
        }
        Ok(acc.finish(closed))
    }

    fn retain(&mut self, bundles: &[BundleSpec], keep_versions: usize) -> Result<serde_json::Value> {
        self.patterns.clear();
        let retention_cfg = Settings::default().retention;
        let max_run: i64 = self
            .c
            .query_row("SELECT coalesce(max(id), 0) FROM feed_runs", [], |r| r.get(0))?;
        let window_us =
            i64::try_from(retention_cfg.raw_downloads.as_duration().as_micros()).unwrap_or(i64::MAX);
        let blobs_cut = ts_text(run_time_us(max_run).saturating_sub(window_us));

        let mut pruned = 0usize;
        let t = Instant::now();
        let tx = self.c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for b in bundles {
            let drop_heads: Vec<String> = {
                let mut st = tx.prepare(
                    "SELECT head_id FROM bundle_versions WHERE bundle_id = ?1
                     ORDER BY published_at DESC, head_id DESC LIMIT -1 OFFSET ?2",
                )?;
                st.query_map(params![&b.id, i64::try_from(keep_versions)?], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?
            };
            for h in &drop_heads {
                tx.execute(
                    "DELETE FROM bundle_version_blobs WHERE bundle_id = ?1 AND head_id = ?2",
                    params![&b.id, h],
                )?;
                pruned += tx.execute(
                    "DELETE FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2",
                    params![&b.id, h],
                )?;
            }
        }
        let released_downloads =
            retention::release_downloads(&tx, &blobs_cut, retention_cfg.raw_downloads_previous, i64::MAX)?;
        let unref = blobs::unreferenced(&tx, &[blobs::kind::DOWNLOAD, blobs::kind::BUNDLE], None, i64::MAX)?;
        for b3 in &unref {
            tx.execute("DELETE FROM blobs WHERE blake3 = ?1", [b3])?;
        }
        tx.commit()?;
        self.txns.record(t);

        let mut freed_bytes = 0u64;
        for b3 in &unref {
            for p in [blobs::path(&self.root, b3), blobs::gz_path(&self.root, b3)]
                .into_iter()
                .flatten()
            {
                if let Ok(md) = std::fs::metadata(&p) {
                    freed_bytes += md.len();
                }
            }
            blobs::remove(&self.root, b3);
        }

        Ok(json!({
            "versions_pruned": pruned,
            "downloads_released": released_downloads,
            "blobs_removed": unref.len(),
            "blob_bytes_freed": freed_bytes,
        }))
    }

    fn maintain(&mut self) -> Result<serde_json::Value> {
        self.patterns.clear();
        let dirs: Vec<u64> = self.feeds.views().into_iter().map(|v| v.dir).collect();
        let mut folded = Vec::new();
        for dir in dirs {
            crate::progress::checkpoint()?;
            if let Some(v) = self.compact_feed(dir, true)? {
                folded.push(v);
            }
        }

        let now_sec = {
            let max_run: i64 = self
                .c
                .query_row("SELECT coalesce(max(id), 0) FROM feed_runs", [], |r| r.get(0))?;
            (run_time_us(max_run) / 1_000_000).max(1)
        };

        // Scrub every feed segment and bundle key-set file against its recorded BLAKE3.
        let (mut scrubbed_segs, mut scrubbed_kv, mut scrub_bytes) = (0u64, 0u64, 0u64);
        let t_scrub = Instant::now();
        for view in self.feeds.views() {
            crate::progress::checkpoint()?;
            let seg_rows = control::segments(&self.c, view.dir)?;
            for row in &seg_rows {
                let Some(seg) = view.segs.iter().find(|s| {
                    s.path()
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy() == row.file.as_str())
                }) else {
                    continue;
                };
                let mut scrub = Scrub::new(seg.clone());
                while !scrub.step(u64::MAX, &row.blake3)? {}
                control::scrubbed(&self.c, view.dir, &row.file, now_sec)?;
                scrubbed_segs += 1;
                scrub_bytes += row.bytes;
            }
        }
        for row in key_store::rows(&self.c)? {
            crate::progress::checkpoint()?;
            let kv_view = self.key_reg.view(&row.bundle);
            for f_row in &row.files {
                let Some(kv) = kv_view.files().find(|f| {
                    f.path()
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy() == f_row.file.as_str())
                }) else {
                    continue;
                };
                let want = f_row.hash();
                let mut scrub = KvScrub::new(kv.clone());
                while !scrub.step(u64::MAX, &want)? {}
                key_store::scrubbed(&self.c, &row.bundle, &f_row.file, now_sec)?;
                scrubbed_kv += 1;
                scrub_bytes += f_row.bytes;
            }
        }
        let scrub_ms = u64::try_from(t_scrub.elapsed().as_millis())?;

        let freed_pages = db::incremental_vacuum(&self.c, 100_000)?;
        let (busy, log, ckpt): (bool, i64, i64) =
            self.c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
        if busy {
            bail!("WAL truncation incomplete: checkpoint busy ({ckpt} of {log} frames checkpointed)");
        }

        Ok(json!({
            "folded": folded.len(),
            "scrubbed_segments": scrubbed_segs,
            "scrubbed_key_files": scrubbed_kv,
            "scrubbed_bytes": scrub_bytes,
            "scrub_ms": scrub_ms,
            "freed_pages": freed_pages,
            "wal_frames": log,
            "checkpointed": ckpt,
        }))
    }

    fn recover(&mut self) -> Result<serde_json::Value> {
        self.patterns.clear();
        if let Some(keys) = self.keys.take() {
            keys.end_builds();
        }
        let failed_runs = {
            let t = Instant::now();
            let tx = self.c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let n = tx.execute("DELETE FROM feed_runs_open", [])?;
            tx.execute("DELETE FROM feed_run_ids", [])?;
            tx.commit()?;
            self.txns.record(t);
            n
        };
        let (staging_removed, staging_bytes) = empty_dir(&self.feeds.staging())?;
        // Fresh registries, matching core's start-up (`run.rs`): loading into an already-populated
        // registry would doom and unlink the previous `Arc<Segment>` / `Arc<KvFile>` handles
        // pointing to the same committed files.
        let feeds = FeedRegistry::new(self.fs.clone(), &self.root);
        let key_reg = KeyRegistry::new(self.fs.clone(), &self.root);
        let damaged_feeds = control::load(&feeds, &self.c)?;
        let damaged_bundles = key_store::load(&key_reg, &self.c)?;
        let blobs_removed = blobs::sweep_unregistered_sync(&self.c, &self.root)?;
        if !damaged_feeds.is_empty() || !damaged_bundles.is_empty() {
            bail!("recovery reported damaged stores: feeds={damaged_feeds:?}, bundles={damaged_bundles:?}");
        }
        self.feeds = feeds;
        self.entries = Entries::new(self.feeds.clone());
        self.key_reg = key_reg;
        Ok(json!({
            "failed_runs": failed_runs,
            "staging_removed": staging_removed,
            "staging_bytes_removed": staging_bytes,
            "blobs_removed": blobs_removed,
        }))
    }

    fn stats(&mut self) -> Result<serde_json::Value> {
        let (mut base, mut deltas, mut segs, mut records, mut closed) = (0u64, 0u64, 0u64, 0u64, 0u64);
        for view in self.feeds.views() {
            for (i, seg) in view.segs.iter().enumerate() {
                let m = seg.meta();
                if i == 0 {
                    base += m.bytes;
                } else {
                    deltas += m.bytes;
                }
                segs += 1;
                records += m.records;
                closed += m.closed;
            }
        }
        let (mut kv_bytes, mut kv_files) = (0u64, 0u64);
        for view in self.key_reg.views() {
            for f in view.files() {
                kv_bytes += f.meta().bytes;
                kv_files += 1;
            }
        }
        Ok(json!({
            "segments": segs,
            "base_or_snapshot_bytes": base,
            "delta_bytes": deltas,
            "records": records,
            "closed_records": closed,
            "compiled_set_bytes": kv_bytes,
            "compiled_set_files": kv_files,
            "open_handles": self.feeds.gate().open_handles(),
            "filters_in_memory_bytes": self.feeds.gate().filter_bytes(),
        }))
    }

    fn long_reader(&mut self, feed: &str) -> Result<Box<dyn Any>> {
        Ok(Box::new(self.feeds.live(feed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_owned_unlocked_directories_can_be_reused() -> Result<()> {
        let _serial = crate::progress::test_serial_lock();
        let root = std::env::temp_dir().join(picket_core::store::sort::temp_name("bench-core-ownership"));
        std::fs::create_dir(&root)?;
        let data = root.join("core.db");
        std::fs::write(&data, b"existing data")?;
        for mode in [StoreMode::Fresh, StoreMode::Existing] {
            assert!(CoreStore::open(&root, mode).is_err());
            assert_eq!(std::fs::read(&data)?, b"existing data");
        }
        std::fs::remove_file(&data)?;
        let store = CoreStore::open(&root, StoreMode::Fresh)?;
        let prior = root.join("staging/previous");
        std::fs::write(&prior, b"previous")?;
        assert!(instance::lock_data_dir(&root).is_err());
        assert!(CoreStore::open(&root, StoreMode::Fresh).is_err());
        assert!(prior.exists());
        drop(store);

        std::fs::write(root.join(instance::MARKER), b"instance")?;
        for mode in [StoreMode::Fresh, StoreMode::Existing] {
            assert!(CoreStore::open(&root, mode).is_err());
            assert!(prior.exists());
        }
        std::fs::remove_file(root.join(instance::MARKER))?;
        drop(CoreStore::open(&root, StoreMode::Fresh)?);
        assert!(!prior.exists());
        drop(CoreStore::open(&root, StoreMode::Existing)?);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn maintenance_reports_a_busy_wal_checkpoint() -> Result<()> {
        let _serial = crate::progress::test_serial_lock();
        let root = std::env::temp_dir().join(picket_core::store::sort::temp_name("bench-core-checkpoint"));
        let mut store = CoreStore::open(&root, StoreMode::Fresh)?;
        store.c.busy_timeout(Duration::ZERO)?;
        let reader = Connection::open(store.probe_db())?;
        reader.execute_batch("BEGIN; SELECT count(*) FROM probe")?;
        store.c.execute("INSERT INTO probe VALUES (1)", [])?;
        let error = store.maintain().unwrap_err();
        assert!(error.to_string().contains("WAL truncation incomplete"), "{error}");
        drop(reader);
        let result = store.maintain()?;
        assert_eq!(result["wal_frames"], 0);
        assert_eq!(result["checkpointed"], 0);
        drop(store);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn recovery_checks_paths_and_reports_a_missing_committed_segment() -> Result<()> {
        let _serial = crate::progress::test_serial_lock();
        let root = std::env::temp_dir().join(picket_core::store::sort::temp_name("bench-core-damage"));
        let mut store = CoreStore::open(&root, StoreMode::Fresh)?;
        let source = root.join("source.txt");
        std::fs::write(&source, b"example.org\n")?;
        store.ingest(
            &FeedSpec {
                id: "example".to_string(),
                format: crate::model::FeedFormat::Plain,
                aggregate: false,
            },
            &source,
        )?;
        let segment = store.feeds.live("example").unwrap().segs[0].path().to_owned();
        drop(store);

        let link = root.join("staging/unused");
        std::os::unix::fs::symlink("absent", &link)?;
        assert!(CoreStore::open(&root, StoreMode::Recover).is_err());
        std::fs::remove_file(link)?;
        std::fs::remove_file(segment)?;
        let abandoned = root.join("staging/interrupted");
        std::fs::write(&abandoned, b"work")?;
        let mut store = CoreStore::open(&root, StoreMode::Recover)?;
        let error = store.recover().unwrap_err();
        assert!(
            error.to_string().contains("recovery reported damaged stores"),
            "{error}"
        );
        assert!(control::stores(&store.c)?[0].damaged.is_some());
        assert!(!abandoned.exists());
        drop(store);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn state_reads_leave_build_scratch_for_recovery() -> Result<()> {
        let _serial = crate::progress::test_serial_lock();
        let root = std::env::temp_dir().join(picket_core::store::sort::temp_name("bench-core-recovery"));
        std::fs::create_dir(&root)?;
        drop(CoreStore::open(&root, StoreMode::Fresh)?);
        let file = root.join("staging/keyset-scratch-1-1.tmp");
        std::fs::write(&file, b"work")?;
        {
            let mut reader = CoreStore::open(&root, StoreMode::Existing)?;
            assert!(reader.head("bundle")?.is_none());
            assert_eq!(reader.feed_digest("feed")?.open, 0);
        }
        assert_eq!(std::fs::read(&file)?, b"work");
        let mut store = CoreStore::open(&root, StoreMode::Recover)?;
        let result = store.recover()?;
        assert_eq!(result["staging_removed"], 1);
        assert_eq!(result["staging_bytes_removed"], 4);
        assert!(!file.exists());
        drop(store);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn build_incr_handles_hyphenated_siblings_parity() -> Result<()> {
        let _serial = crate::progress::test_serial_lock();
        let root = std::env::temp_dir().join(picket_core::store::sort::temp_name("bench-core-hyphen"));
        let mut store = CoreStore::open(&root, StoreMode::Fresh)?;
        let f1 = FeedSpec {
            id: "f1".to_string(),
            format: crate::model::FeedFormat::Adblock,
            aggregate: false,
        };
        let f2 = FeedSpec {
            id: "f2".to_string(),
            format: crate::model::FeedFormat::Adblock,
            aggregate: false,
        };
        let bundle = BundleSpec {
            id: "b".to_string(),
            feeds: vec!["f1".to_string(), "f2".to_string()],
            max_shard_keys: 100_000,
        };

        // Include `ads.com` plus 24 hyphenated siblings (`ads-a.com`..`ads-x.com`, which sort
        // between `com.ads` and `com.ads.` because `'-' < '.'`) and > DESC_PAGE descendants under
        // `ads.com` so an unguarded range refill would fire on every hyphenated sibling!
        let mut s1_r0_text = String::from("||ads.com^\n||ads-keep.com^\n");
        let mut s2_r0_text = String::from("||sub.ads-keep.com^\n");
        for i in 0..24u8 {
            let ch = (b'a' + i) as char;
            s1_r0_text.push_str(&format!("||ads-{ch}.com^\n"));
            s2_r0_text.push_str(&format!("||sub.ads-{ch}.com^\n"));
        }
        for i in 0..(SUBTREE_PAGE + 50) {
            s2_r0_text.push_str(&format!("||sub{i:04}.ads.com^\n"));
        }

        let s1_r0 = root.join("f1-r0.txt");
        let s2_r0 = root.join("f2-r0.txt");
        std::fs::write(&s1_r0, &s1_r0_text)?;
        std::fs::write(&s2_r0, &s2_r0_text)?;
        store.ingest(&f1, &s1_r0)?;
        store.ingest(&f2, &s2_r0)?;
        let _ = store.build(&bundle, BuildMode::Fresh)?;

        // Drop `ads.com` and all 24 hyphenated siblings together so `com.ads-a`..`com.ads-x` are
        // popped from `changed` BEFORE `com.ads.` begins draining.
        let s1_r1 = root.join("f1-r1.txt");
        std::fs::write(&s1_r1, "||ads-keep.com^\n||extra.com^\n")?;
        store.ingest(&f1, &s1_r1)?;

        let dump_rows = |st: &CoreStore, bid: &str| -> Result<Vec<(String, u64)>> {
            let mut w = st.key_reg.view(bid).walk("")?;
            let mut out = Vec::new();
            while let Some((k, rec)) = w.pull()? {
                out.push((k, rec.value));
            }
            Ok(out)
        };
        let answers_digest = |dir: &Path, head_id: &str| -> Result<String> {
            let bytes = std::fs::read(picket_core::blobs::path(dir, head_id)?)?;
            Ok(Head::from_bytes(&bytes)?.answers_digest)
        };

        let stats_before = picket_core::store::stats::StoreStats::snapshot();
        let incr = store.build(&bundle, BuildMode::Incremental)?;
        let stats_delta = picket_core::store::stats::StoreStats::snapshot().since(stats_before);
        let incr_rows = dump_rows(&store, &bundle.id)?;
        let incr_digest = answers_digest(&root, &incr.head_id)?;

        let full = store.build(&bundle, BuildMode::Full)?;
        let full_rows = dump_rows(&store, &bundle.id)?;
        let full_digest = answers_digest(&root, &full.head_id)?;
        assert_eq!(incr.keys, full.keys);
        assert_eq!(full.changed, full.keys);
        assert_eq!(
            incr_rows, full_rows,
            "every compiled (key, value) must match full"
        );
        assert_eq!(incr_digest, full_digest, "answers_digest must match full");
        // Without deferred range refill, each of the 24 hyphenated siblings refilled the active
        // `com.ads.` range prematurely (48+ calls instead of 1 per sibling + 2 pages for `com.ads.`).
        // With deferral: 1 `com.ads.` initial + 1 `com.ads.` second page + 24 hyphen siblings + 1
        // `extra.com` = ~27 calls (definitely <= 35, never > 45).
        assert!(
            stats_delta.keys_between_calls <= 35,
            "deferred range refill must not repeatedly refill `com.ads.` for each hyphenated sibling (got {} calls)",
            stats_delta.keys_between_calls
        );

        // Verify incremental head agrees identically with a completely fresh bundle over the same feeds.
        let fresh_bundle = BundleSpec {
            id: "b".to_string(),
            feeds: vec!["f1".to_string(), "f2".to_string()],
            max_shard_keys: 100_000,
        };
        let fresh_root =
            std::env::temp_dir().join(picket_core::store::sort::temp_name("bench-core-hyphen-fresh"));
        let mut fresh_store = CoreStore::open(&fresh_root, StoreMode::Fresh)?;
        fresh_store.ingest(&f1, &s1_r1)?;
        fresh_store.ingest(&f2, &s2_r0)?;
        let fresh = fresh_store.build(&fresh_bundle, BuildMode::Fresh)?;
        let fresh_rows = dump_rows(&fresh_store, &fresh_bundle.id)?;
        let fresh_digest = answers_digest(&fresh_root, &fresh.head_id)?;
        assert_eq!(incr.keys, fresh.keys);
        assert_eq!(incr_rows, fresh_rows);
        assert_eq!(incr_digest, fresh_digest);

        drop(fresh_store);
        drop(store);
        std::fs::remove_dir_all(&fresh_root)?;
        std::fs::remove_dir_all(&root)?;
        Ok(())
    }
}
