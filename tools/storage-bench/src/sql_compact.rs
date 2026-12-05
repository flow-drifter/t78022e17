//! Options 2 and 3: SQLite with a compacted schema.
//!
//! **Option 2 (`sql-compact`)**: feeds and bundles are integers; rule type, kind and flags are
//! one packed integer; times are integer microseconds, `NULL` where the run's own time says it;
//! the raw line and the value are `NULL` where a lossless template gives them back
//! (`model::raw_template`); `last_seen` is sparse. One index on `(key, feed)` serves the open
//! match, the compiler's key lookups, explanations and subtree scans; partial indexes cover IP
//! rules, closed entries and the special kinds. A feed's rows are found through the id ranges
//! its runs inserted (`run_ids`), so browsing, export and the close pass need no per-feed index.
//! `bundle_keys` is `WITHOUT ROWID` on `(bundle, gen, key)` with only the value. Staging and
//! every build work table live in a scratch database (`tmp/scratch.db`, no journal, deleted at
//! start-up). A run is invisible until its feed's `head_run` moves in the final transaction, so
//! there is no undo journal: a crashed run's rows are deleted by id range and its closes reset.
//!
//! **Option 3 (`sql-gen`)** adds generation-based publication of the compiled set: a fresh or
//! full build writes its keys straight into `bundle_keys` under a new generation in bounded
//! transactions, publication flips the bundle's generation in one small transaction, and the old
//! generation is deleted in bounded batches afterwards. Option 2 instead stages the keys in the
//! scratch database and copies them in one transaction, as core does today.

use picket_core::instance::DataDirLock;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Result, anyhow};
use picket_bundle::Head;
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::head::RICH;
use picket_bundle::rich::RichBuilder;
use picket_bundle::shard_dir::Histogram;
use picket_bundle::value::Value;
use picket_bundle::writer::KeyChange;
use picket_rules::Rule;
use picket_rules::formats::DomainsAs;
use rusqlite::functions::FunctionFlags;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;

use crate::compile::{
    BaseWriters, BlobStore, FullPass, IncrPass, KeyRow, base_head, delta_head, flags_changed, head_blobs,
    key_change, plan_dir, put_head, sort_bundle_order, special,
};
use crate::control;
use crate::measure::TxnLog;
use crate::model::{
    BuildMode, BundleSpec, FeedSpec, domain_key, ip_probe_firsts, name_keys, parse_source, raw_template,
    render_template, render_value, run_time_us, stored_rule, ts_text, value_template,
};
use crate::store::{
    AttrRow, Attribution, Browse, BrowseRow, BuildOut, CrashPoint, DigestAcc, FeedDigest, IngestOut, Store,
    crash_if,
};

const KEYS_PER_STEP: usize = 10_000;

/// Rows per transaction of the chunked passes.
fn chunk_rows() -> i64 {
    control::chunk_rows()
}
const BASE_GROUP: usize = 4;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS feed_entries (
    id INTEGER PRIMARY KEY,
    feed INTEGER NOT NULL,
    tk INTEGER NOT NULL,
    key TEXT NOT NULL,
    value TEXT,
    raw TEXT,
    tpl INTEGER NOT NULL,
    line_no INTEGER,
    first_run INTEGER NOT NULL,
    removed_run INTEGER,
    first_seen INTEGER,
    dropped_at INTEGER,
    last_seen_run INTEGER,
    ip_first BLOB,
    ip_last BLOB
) STRICT;
CREATE INDEX IF NOT EXISTS fe_key ON feed_entries(key, feed);
CREATE INDEX IF NOT EXISTS fe_ip ON feed_entries(ip_first) WHERE ip_first IS NOT NULL;
CREATE INDEX IF NOT EXISTS fe_removed ON feed_entries(removed_run) WHERE removed_run IS NOT NULL;
CREATE INDEX IF NOT EXISTS fe_special ON feed_entries(feed) WHERE (tk >> 16 & 15) <> 0;
CREATE TABLE IF NOT EXISTS run_ids (
    run INTEGER PRIMARY KEY,
    feed INTEGER NOT NULL,
    first_id INTEGER NOT NULL,
    last_id INTEGER
) STRICT;
CREATE TABLE IF NOT EXISTS bundle_ids (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    gen INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE IF NOT EXISTS bundle_keys (
    bundle INTEGER NOT NULL,
    gen INTEGER NOT NULL,
    key TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (bundle, gen, key)
) STRICT, WITHOUT ROWID;
";

const SCRATCH: &str = "
DROP TABLE IF EXISTS stage.stage;
DROP TABLE IF EXISTS stage.pending;
CREATE TABLE stage.stage (
    id INTEGER PRIMARY KEY, key TEXT NOT NULL, tk INTEGER NOT NULL, value_json TEXT NOT NULL,
    vt INTEGER NOT NULL, value TEXT, rt INTEGER NOT NULL, raw TEXT, line_no INTEGER,
    first_seen INTEGER NOT NULL, ip_first BLOB, ip_last BLOB);
CREATE UNIQUE INDEX stage.stage_id ON stage(key, tk, value_json);
CREATE TABLE stage.pending (id INTEGER PRIMARY KEY, what INTEGER NOT NULL, first_seen INTEGER);
";

const WORK: &str = "
DROP TABLE IF EXISTS stage.build_keys;
DROP TABLE IF EXISTS stage.build_ops;
DROP TABLE IF EXISTS stage.build_fresh;
CREATE TABLE stage.build_keys (key TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE stage.build_ops (shard INTEGER NOT NULL, key TEXT NOT NULL, old INTEGER, new INTEGER,
    PRIMARY KEY (shard, key)) WITHOUT ROWID;
CREATE TABLE stage.build_fresh (key TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID;
";

/// A staged row `s` and an open entry `e` of feed `?1` are the same identity.
const MATCH: &str = "e.key = s.key AND e.feed = ?1 AND e.tk = s.tk AND e.removed_run IS NULL \
     AND (e.tpl & 15) = s.vt AND e.value IS s.value \
     AND ((e.tpl & 15) <> 2 OR ((e.tpl >> 4) = s.rt AND e.raw IS s.raw))";

fn raw_of(rt: u8, kind: u8, key: &str, raw: Option<&str>) -> String {
    if rt == 0 {
        raw.unwrap_or_default().to_string()
    } else {
        render_template(rt, kind, key).unwrap_or_default()
    }
}

fn value_of(vt: u8, raw: &str, value: Option<&str>) -> String {
    match vt {
        0 => value.unwrap_or_default().to_string(),
        t => render_value(t, raw).unwrap_or_else(|| "{}".to_string()),
    }
}

pub struct SqlCompact {
    root: PathBuf,
    c: Connection,
    blobs: BlobStore,
    txns: TxnLog,
    generations: bool,
    patterns: HashMap<(String, u64), u64>,
    /// The directory's lock ([`crate::scratch::prepare`]), released after everything above.
    _lock: DataDirLock,
}

struct Member {
    pos: u32,
    name: String,
    id: i64,
    run: i64,
}

/// One entry row as the queries read it.
struct Row {
    id: i64,
    tk: i64,
    key: String,
    raw: String,
    value_json: String,
    line_no: u32,
    first_run: i64,
    removed_run: Option<i64>,
    first_seen: i64,
    dropped_at: i64,
}

const ROW_COLS: &str = "e.id, e.feed, e.tk, e.key, e.value, e.raw, e.tpl, e.line_no, e.first_run, e.removed_run, e.first_seen, e.dropped_at";

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    let tk: i64 = r.get(2)?;
    let key: String = r.get(3)?;
    let tpl: i64 = r.get(6)?;
    let kind = ((tk >> 16) & 15) as u8;
    let raw = raw_of((tpl >> 4) as u8, kind, &key, r.get_ref(5)?.as_str_or_null()?);
    let value_json = value_of((tpl & 15) as u8, &raw, r.get_ref(4)?.as_str_or_null()?);
    let first_run: i64 = r.get(8)?;
    Ok(Row {
        id: r.get(0)?,
        tk,
        key,
        raw,
        value_json,
        line_no: r.get::<_, Option<u32>>(7)?.unwrap_or(0),
        first_run,
        removed_run: r.get(9)?,
        first_seen: r
            .get::<_, Option<i64>>(10)?
            .unwrap_or_else(|| run_time_us(first_run)),
        dropped_at: r.get::<_, Option<i64>>(11)?.unwrap_or(0),
    })
}

impl Row {
    fn rt(&self) -> u8 {
        (self.tk >> 20) as u8
    }
    fn kind(&self) -> u8 {
        ((self.tk >> 16) & 15) as u8
    }
    fn flags(&self) -> u16 {
        (self.tk & 0xffff) as u16
    }
    fn live_at(&self, run: i64) -> bool {
        self.first_run <= run && self.removed_run.is_none_or(|x| x > run)
    }
    fn key_row(&self, pos: u32) -> Option<KeyRow> {
        let rule = stored_rule(self.rt(), self.kind(), &self.key, self.flags(), &self.value_json)?;
        Some(KeyRow {
            pos,
            line_no: self.line_no,
            rule_type: self.rt(),
            kind: self.kind(),
            flags: self.flags(),
            key: self.key.clone(),
            value_json: self.value_json.clone(),
            rule,
        })
    }
}

impl SqlCompact {
    pub fn open(root: &Path, generations: bool, lock: DataDirLock) -> Result<SqlCompact> {
        std::fs::create_dir_all(root.join("tmp"))?;
        std::fs::create_dir_all(root.join("sources"))?;
        let c = control::open(&root.join("core.db"), 32 * 1024, true)?;
        c.execute_batch(control::SCHEMA)?;
        c.execute_batch(SCHEMA)?;
        control::attach_scratch(&c, &root.join("tmp").join("scratch.db"), "stage")?;
        // The line of an entry for `LIKE` searches: rendered where a template stands for it.
        c.create_scalar_function(
            "rawtext",
            4,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            |ctx| {
                let tpl: i64 = ctx.get(0)?;
                let tk: i64 = ctx.get(1)?;
                let key = ctx.get_raw(2).as_str_or_null()?.unwrap_or_default();
                let raw = ctx.get_raw(3).as_str_or_null()?;
                Ok(raw_of((tpl >> 4) as u8, ((tk >> 16) & 15) as u8, key, raw))
            },
        )?;
        Ok(SqlCompact {
            root: root.to_path_buf(),
            c,
            blobs: BlobStore::open(root)?,
            txns: TxnLog::default(),
            generations,
            patterns: HashMap::new(),
            _lock: lock,
        })
    }

    fn txn<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let t = Instant::now();
        let r = control::txn(&self.c, f);
        self.txns.record(t);
        r
    }

    /// Throws the scratch database away (its file with it) and attaches an empty one.
    fn reset_scratch(&self) -> Result<()> {
        self.c.flush_prepared_statement_cache();
        self.c.execute_batch("DETACH DATABASE stage")?;
        control::attach_scratch(&self.c, &self.root.join("tmp").join("scratch.db"), "stage")
    }

    fn bundle(&self, name: &str) -> Result<(i64, i64)> {
        self.c
            .execute("INSERT OR IGNORE INTO bundle_ids(name) VALUES (?1)", [name])?;
        Ok(self
            .c
            .query_row("SELECT id, gen FROM bundle_ids WHERE name = ?1", [name], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?)
    }

    fn members(&self, bundle: &BundleSpec) -> Result<Vec<Member>> {
        let mut out = Vec::new();
        for (pos, name) in bundle.feeds.iter().enumerate() {
            if let Some(f) = control::feed_opt(&self.c, name)?
                && f.head_run > 0
            {
                out.push(Member {
                    pos: pos as u32,
                    name: name.clone(),
                    id: f.id,
                    run: f.head_run,
                });
            }
        }
        Ok(out)
    }

    /// The id ranges the feed's published runs inserted, ascending.
    fn ranges(&self, feed: i64, head: i64) -> Result<Vec<(i64, i64)>> {
        let mut st = self.c.prepare_cached(
            "SELECT first_id, last_id FROM run_ids WHERE feed = ?1 AND run <= ?2 AND last_id >= first_id ORDER BY run",
        )?;
        let v = st
            .query_map(params![feed, head], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

    #[expect(
        clippy::type_complexity,
        reason = "the two halves are used once, by the caller"
    )]
    fn special_rows(&self, members: &[Member]) -> Result<(HashMap<String, Vec<KeyRow>>, Vec<Rule>)> {
        // A build's first reads: an expired deadline stops it before them, and a long scan in them.
        crate::progress::checkpoint()?;
        let mut domain: HashMap<String, Vec<KeyRow>> = HashMap::new();
        let mut rest = Vec::new();
        let mut st = self.c.prepare_cached(&format!(
            "SELECT {ROW_COLS} FROM feed_entries e INDEXED BY fe_special
             WHERE e.feed = ?1 AND (e.tk >> 16 & 15) <> 0 AND e.removed_run IS NULL"
        ))?;
        for m in members {
            let mut q = st.query([m.id])?;
            let mut seen = 0u64;
            while let Some(r) = q.next()? {
                crate::progress::checkpoint_every(&mut seen)?;
                let row = read_row(r)?;
                if row.rt() == 2 {
                    continue;
                }
                let Some(kr) = row.key_row(m.pos) else { continue };
                let dk = if row.rt() == 0 { domain_key(&kr.rule) } else { None };
                match dk {
                    Some(k) => domain.entry(k).or_default().push(kr),
                    None => rest.push(kr),
                }
            }
        }
        sort_bundle_order(&mut rest);
        Ok((domain, rest.into_iter().map(|r| r.rule).collect()))
    }

    fn key_rows(
        &self,
        key: &str,
        pos: &HashMap<i64, u32>,
        extra: &HashMap<String, Vec<KeyRow>>,
        rows: &mut Vec<KeyRow>,
    ) -> Result<()> {
        let mut st = self
            .c
            .prepare_cached(&format!("SELECT {ROW_COLS} FROM feed_entries e WHERE e.key = ?1"))?;
        let mut q = st.query([key])?;
        while let Some(r) = q.next()? {
            if r.get::<_, Option<i64>>(9)?.is_some() || (r.get::<_, i64>(2)? >> 16) != 0 {
                continue;
            }
            let Some(p) = pos.get(&r.get::<_, i64>(1)?) else {
                continue;
            };
            let row = read_row(r)?;
            if let Some(kr) = row.key_row(*p)
                && domain_key(&kr.rule).is_some()
            {
                rows.push(kr);
            }
        }
        if let Some(x) = extra.get(key) {
            rows.extend(x.iter().cloned());
        }
        Ok(())
    }

    fn next_keys(&self, cursor: &str, n: usize) -> Result<VecDeque<String>> {
        let mut st = self
            .c
            .prepare_cached("SELECT key FROM stage.build_keys WHERE key > ?1 ORDER BY key LIMIT ?2")?;
        let v = st
            .query_map(params![cursor, n as i64], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

    #[expect(clippy::too_many_arguments, reason = "one build's inputs")]
    fn build_full(
        &mut self,
        bundle: &BundleSpec,
        members: &[Member],
        feed_runs: &BTreeMap<String, u64>,
        version: i64,
        issued_at: &str,
        replace: bool,
        mode: BuildMode,
    ) -> Result<BuildOut> {
        let b = bundle.id.as_str();
        let (bid, gen_now) = self.bundle(b)?;
        self.c.execute_batch(WORK)?;
        let (extra, rules) = self.special_rows(members)?;
        let pos: HashMap<i64, u32> = members.iter().map(|m| (m.id, m.pos)).collect();
        // 1. Every domain key of the member feeds, read by the id ranges of their runs.
        for m in members {
            for (first, last) in self.ranges(m.id, m.run)? {
                let mut lo = first;
                while lo <= last {
                    crate::progress::checkpoint()?;
                    let hi = (lo + chunk_rows() - 1).min(last);
                    self.c.execute(
                        "INSERT OR IGNORE INTO stage.build_keys(key)
                         SELECT key FROM feed_entries WHERE id BETWEEN ?1 AND ?2 AND removed_run IS NULL AND (tk >> 16) = 0",
                        params![lo, hi],
                    )?;
                    lo = hi + 1;
                }
            }
        }
        {
            let mut st = self
                .c
                .prepare_cached("INSERT OR IGNORE INTO stage.build_keys(key) VALUES (?1)")?;
            for k in extra.keys() {
                st.execute([k])?;
            }
        }
        // 2. The key pass. With generations the keys go straight into the bundle's next
        //    generation (readers still see the current one); otherwise into the scratch table.
        let gen_new = if self.generations { gen_now + 1 } else { 0 };
        if self.generations {
            // A leftover of an interrupted build under this generation goes first.
            self.delete_gen(bid, gen_new)?;
        }
        let seed = bundle_hash_seed(b);
        let mut hist = Histogram::default();
        let mut pass = FullPass::default();
        let mut rich = RichBuilder::new();
        let mut rows: Vec<KeyRow> = Vec::new();
        let mut keys = 0u64;
        let mut cursor = String::new();
        loop {
            crate::progress::checkpoint()?;
            let chunk = self.next_keys(&cursor, KEYS_PER_STEP)?;
            let Some(last) = chunk.back().cloned() else { break };
            let mut step = || -> Result<()> {
                let mut ins = if self.generations {
                    self.c.prepare_cached(
                        "INSERT INTO bundle_keys(bundle, gen, key, value) VALUES (?1, ?2, ?3, ?4)",
                    )?
                } else {
                    self.c.prepare_cached(
                        "INSERT INTO stage.build_fresh(key, value) VALUES (?3, ?4 + 0 * (?1 + ?2))",
                    )?
                };
                for key in &chunk {
                    rows.clear();
                    self.key_rows(key, &pos, &extra, &mut rows)?;
                    if rows.is_empty() {
                        continue;
                    }
                    if let Some(v) = pass.compute(key, &mut rows, &mut rich) {
                        hist.add(KeyHash::of(seed, key.as_bytes()));
                        ins.execute(params![bid, gen_new, key, v as i64])?;
                        keys += 1;
                        if keys == 50_000 {
                            crash_if(CrashPoint::BuildMid);
                        }
                    }
                }
                Ok(())
            };
            if self.generations {
                self.txn(step)?;
            } else {
                step()?;
            }
            cursor = last;
        }
        // 3. The plan, then the bases: the compiled set in key order, a few shards per pass.
        let (sdir, next) = plan_dir(&hist, bundle.max_shard_keys);
        let shards: Vec<u32> = sdir.entries().iter().map(|e| e.shard).collect();
        let mut ids = Vec::new();
        let mut refs = Vec::new();
        for group in shards.chunks(BASE_GROUP) {
            crate::progress::checkpoint()?;
            let mut bw = BaseWriters::new(b, &sdir, Some(group));
            let mut st = if self.generations {
                self.c.prepare_cached(
                    "SELECT key, value FROM bundle_keys WHERE bundle = ?1 AND gen = ?2 ORDER BY key",
                )?
            } else {
                self.c.prepare_cached(
                    "SELECT key, value FROM stage.build_fresh WHERE ?1 + ?2 IS NOT NULL ORDER BY key",
                )?
            };
            let mut q = st.query(params![bid, gen_new])?;
            while let Some(r) = q.next()? {
                bw.insert(
                    r.get_ref(0)?.as_str()?,
                    Value::from_stored(r.get::<_, i64>(1)? as u64),
                )?;
            }
            refs.extend(bw.finish(&self.blobs, &mut ids)?);
        }
        let sp = special(&rules, seed, &mut rich, &self.blobs, &mut ids)?;
        let head = base_head(
            b,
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
        crash_if(CrashPoint::BuildBeforePublish);
        // A head past the deadline is never published (#64).
        crate::progress::checkpoint()?;
        let v = control::Version {
            version,
            head_id: head_id.clone(),
            issued_at: issued_at.to_string(),
            feed_runs: feed_runs.clone(),
            blobs,
            keys,
            extra: json!({ "mode": mode, "gen": gen_new }),
        };
        // 4. Publication: a generation flip, or the one-transaction copy.
        if self.generations {
            self.txn(|| {
                self.c.execute(
                    "UPDATE bundle_ids SET gen = ?2 WHERE id = ?1",
                    params![bid, gen_new],
                )?;
                control::put_version(&self.c, b, &v)?;
                // The last thing before the commit: past the deadline, this rolls the keys and the
                // head back together, and no head is published (#64).
                crate::progress::checkpoint()
            })?;
            self.delete_gen(bid, gen_now)?;
        } else {
            self.txn(|| {
                if replace {
                    self.c.execute("DELETE FROM bundle_keys WHERE bundle = ?1", [bid])?;
                }
                self.c.execute(
                    "INSERT INTO bundle_keys(bundle, gen, key, value) SELECT ?1, 0, key, value FROM stage.build_fresh ORDER BY key",
                    [bid],
                )?;
                control::put_version(&self.c, b, &v)?;
                // The last thing before the commit: past the deadline, this rolls the keys and the
                // head back together, and no head is published (#64).
                crate::progress::checkpoint()
            })?;
        }
        self.reset_scratch()?;
        Ok(BuildOut {
            head_id,
            keys,
            recomputed: pass.recomputed,
            changed: keys,
            pruned: pass.pruned(),
        })
    }

    /// Deletes a generation of a bundle's keys in bounded transactions.
    fn delete_gen(&self, bundle: i64, generation: i64) -> Result<u64> {
        let mut n = 0u64;
        loop {
            let k = self.txn(|| {
                Ok(self.c.execute(
                    "DELETE FROM bundle_keys WHERE bundle = ?1 AND gen = ?2 AND key IN
                        (SELECT key FROM bundle_keys WHERE bundle = ?1 AND gen = ?2 ORDER BY key LIMIT ?3)",
                    params![bundle, generation, chunk_rows()],
                )?)
            })?;
            n += k as u64;
            if k == 0 {
                return Ok(n);
            }
        }
    }

    fn build_incr(
        &mut self,
        bundle: &BundleSpec,
        members: &[Member],
        feed_runs: &BTreeMap<String, u64>,
        prev: &control::Version,
        issued_at: &str,
    ) -> Result<BuildOut> {
        let b = bundle.id.as_str();
        let (bid, generation) = self.bundle(b)?;
        self.c.execute_batch(WORK)?;
        let prev_head =
            Head::from_bytes(&self.blobs.get(&prev.head_id)?).map_err(|e| anyhow!("head: {e}"))?;
        let rich_id = prev_head
            .segments
            .get(RICH)
            .ok_or_else(|| anyhow!("head without rich"))?;
        let mut rich =
            RichBuilder::from_previous(&self.blobs.get(rich_id)?).map_err(|e| anyhow!("rich: {e}"))?;
        let pdir = prev_head.dir().map_err(|e| anyhow!("head dir: {e}"))?;
        let (extra, rules) = self.special_rows(members)?;
        let pos: HashMap<i64, u32> = members.iter().map(|m| (m.id, m.pos)).collect();
        // 1. The keys of the entries the members' runs since the last build added or closed.
        {
            let mut ins = self
                .c
                .prepare_cached("INSERT OR IGNORE INTO stage.build_keys(key) VALUES (?1)")?;
            let mut added = self.c.prepare_cached(&format!(
                "SELECT {ROW_COLS} FROM run_ids r JOIN feed_entries e ON e.id BETWEEN r.first_id AND r.last_id
                 WHERE r.run = ?1"
            ))?;
            let mut closed = self.c.prepare_cached(&format!(
                "SELECT {ROW_COLS} FROM feed_entries e WHERE e.removed_run = ?1"
            ))?;
            for m in members {
                let prev_run = prev.feed_runs.get(&m.name).copied().unwrap_or(0) as i64;
                for run in control::runs_after(&self.c, m.id, prev_run)? {
                    crate::progress::checkpoint()?;
                    for st in [&mut added, &mut closed] {
                        let mut q = st.query([run])?;
                        let mut seen = 0u64;
                        while let Some(r) = q.next()? {
                            crate::progress::checkpoint_every(&mut seen)?;
                            let row = read_row(r)?;
                            if row.rt() != 0 {
                                continue;
                            }
                            if row.kind() == 0 {
                                ins.execute([&row.key])?;
                            } else if let Some(kr) = row.key_row(0)
                                && let Some(k) = domain_key(&kr.rule)
                            {
                                ins.execute([k])?;
                            }
                        }
                    }
                }
            }
        }
        // 2. The key pass (reads only; the ops go to the scratch database).
        let seed = prev_head.hash_seed;
        let mut pass = IncrPass::default();
        let mut rows: Vec<KeyRow> = Vec::new();
        let (mut n_ops, mut inserts, mut deletes) = (0u64, 0u64, 0u64);
        let member_list = members
            .iter()
            .map(|m| m.id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let mut cursor = String::new();
        loop {
            crate::progress::checkpoint()?;
            let mut chunk = self.next_keys(&cursor, KEYS_PER_STEP)?;
            if chunk.is_empty() {
                break;
            }
            let mut old_st = self.c.prepare_cached(
                "SELECT value FROM bundle_keys WHERE bundle = ?1 AND gen = ?2 AND key = ?3",
            )?;
            let mut ancestor_st = self.c.prepare_cached(
                "SELECT value FROM bundle_keys WHERE bundle = ?1 AND gen = ?2 AND key = ?3 AND 1",
            )?;
            let mut op = self.c.prepare_cached(
                "INSERT INTO stage.build_ops(shard, key, old, new) VALUES (?1, ?2, ?3, ?4)",
            )?;
            while let Some(key) = chunk.pop_front() {
                rows.clear();
                self.key_rows(&key, &pos, &extra, &mut rows)?;
                let old: Option<u64> = old_st
                    .query_row(params![bid, generation, key], |r| r.get::<_, i64>(0))
                    .optional()?
                    .map(|v| v as u64);
                let new = pass.compute(&key, &mut rows, &mut rich, &mut |a| {
                    Ok(ancestor_st
                        .query_row(params![bid, generation, a], |r| r.get::<_, i64>(0))
                        .optional()?
                        .map(|v| v as u64))
                })?;
                if old != new {
                    let shard = i64::from(pdir.shard_of(KeyHash::of(seed, key.as_bytes())));
                    op.execute(params![shard, key, old.map(|v| v as i64), new.map(|v| v as i64)])?;
                    n_ops += 1;
                    match (old, new) {
                        (None, Some(_)) => inserts += 1,
                        (Some(_), None) => deletes += 1,
                        _ => {}
                    }
                    if n_ops == 1000 {
                        crash_if(CrashPoint::BuildMid);
                    }
                }
                cursor.clone_from(&key);
                if flags_changed(old, new) {
                    let added = self.c.execute(
                        &format!(
                            "INSERT OR IGNORE INTO stage.build_keys(key)
                             SELECT DISTINCT key FROM feed_entries WHERE key > ?1 AND key < ?2
                               AND feed IN ({member_list}) AND (tk >> 16) = 0 AND removed_run IS NULL"
                        ),
                        params![format!("{key}."), format!("{key}/")],
                    )?;
                    if added > 0 {
                        chunk.clear();
                    }
                }
            }
        }
        // 3. The deltas, shard by shard, then the head.
        let mut ids = Vec::new();
        let sp = special(&rules, seed, &mut rich, &self.blobs, &mut ids)?;
        let shards: Vec<i64> = {
            let mut st = self
                .c
                .prepare("SELECT DISTINCT shard FROM stage.build_ops ORDER BY shard")?;
            st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
        };
        let mut it = shards.into_iter();
        let c = &self.c;
        let mut next_shard = || -> Result<Option<(u32, Vec<KeyChange>)>> {
            let Some(shard) = it.next() else { return Ok(None) };
            crate::progress::checkpoint()?;
            let mut st =
                c.prepare_cached("SELECT key, old, new FROM stage.build_ops WHERE shard = ?1 ORDER BY key")?;
            let v = st
                .query_map([shard], |r| {
                    Ok(key_change(
                        r.get_ref(0)?.as_str()?,
                        r.get::<_, Option<i64>>(1)?.map(|v| v as u64),
                        r.get::<_, Option<i64>>(2)?.map(|v| v as u64),
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Some((shard as u32, v)))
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
        crash_if(CrashPoint::BuildBeforePublish);
        // A head past the deadline is never published (#64).
        crate::progress::checkpoint()?;
        let keys = prev.keys + inserts - deletes;
        let v = control::Version {
            version: prev.version + 1,
            head_id: head_id.clone(),
            issued_at: issued_at.to_string(),
            feed_runs: feed_runs.clone(),
            blobs,
            keys,
            extra: json!({ "mode": "incremental", "gen": generation }),
        };
        // 4. One transaction applies the ops and publishes.
        self.txn(|| {
            self.c.execute(
                "DELETE FROM bundle_keys WHERE bundle = ?1 AND gen = ?2 AND key IN
                    (SELECT key FROM stage.build_ops WHERE new IS NULL)",
                params![bid, generation],
            )?;
            self.c.execute(
                "INSERT OR REPLACE INTO bundle_keys(bundle, gen, key, value)
                 SELECT ?1, ?2, key, new FROM stage.build_ops WHERE new IS NOT NULL ORDER BY key",
                params![bid, generation],
            )?;
            control::put_version(&self.c, b, &v)?;
            // The last thing before the commit: past the deadline, this rolls the keys and the
            // head back together, and no head is published (#64).
            crate::progress::checkpoint()
        })?;
        self.reset_scratch()?;
        Ok(BuildOut {
            head_id,
            keys,
            recomputed: pass.recomputed,
            changed: n_ops,
            pruned: pass.pruned,
        })
    }

    fn attr_row(feed: &str, r: &Row) -> AttrRow {
        AttrRow {
            feed: feed.to_string(),
            id: r.id as u64,
            rule_type: r.rt(),
            kind: r.kind(),
            flags: r.flags(),
            key: r.key.clone(),
            line_no: r.line_no,
            first_seen: r.first_seen,
            raw: r.raw.clone(),
        }
    }

    /// Feed id → (name, the run a version read).
    fn version_feeds(&self, ver: &control::Version) -> Result<HashMap<i64, (String, i64)>> {
        let mut out = HashMap::new();
        for (name, run) in &ver.feed_runs {
            if let Some(f) = control::feed_opt(&self.c, name)? {
                out.insert(f.id, (name.clone(), *run as i64));
            }
        }
        Ok(out)
    }

    /// The feed's open entries at its head, as rows, range by range in id order.
    fn scan_feed(&self, feed: &str, mut f: impl FnMut(Row) -> Result<()>) -> Result<i64> {
        let Some(fd) = control::feed_opt(&self.c, feed)? else {
            return Ok(0);
        };
        let mut st = self.c.prepare_cached(&format!(
            "SELECT {ROW_COLS} FROM feed_entries e WHERE e.id BETWEEN ?1 AND ?2 AND e.feed = ?3
               AND e.first_run <= ?4 AND (e.removed_run IS NULL OR e.removed_run > ?4)"
        ))?;
        for (first, last) in self.ranges(fd.id, fd.head_run)? {
            let mut q = st.query(params![first, last, fd.id, fd.head_run])?;
            while let Some(r) = q.next()? {
                f(read_row(r)?)?;
            }
        }
        Ok(fd.id)
    }
}

impl Store for SqlCompact {
    fn probe_db(&self) -> PathBuf {
        self.root.join("core.db")
    }

    fn txns(&self) -> TxnLog {
        self.txns.clone()
    }

    fn head(&mut self, bundle: &str) -> Result<Option<String>> {
        Ok(control::head(&self.c, bundle)?.map(|v| v.head_id))
    }

    fn ingest(&mut self, feed: &FeedSpec, source: &Path) -> Result<IngestOut> {
        let f = control::feed(&self.c, &feed.id)?;
        // The run's row and the id its new entries start at, so a crash can be undone by range.
        let (run, first_id) = self.txn(|| {
            let run = control::begin_run(&self.c, f.id)?;
            let first_id: i64 =
                self.c
                    .query_row("SELECT coalesce(max(id), 0) + 1 FROM feed_entries", [], |r| {
                        r.get(0)
                    })?;
            self.c.execute(
                "INSERT INTO run_ids(run, feed, first_id) VALUES (?1, ?2, ?3)",
                params![run, f.id, first_id],
            )?;
            Ok((run, first_id))
        })?;
        let run_us = run_time_us(run);
        let sdir = self.root.join("sources").join(f.id.to_string());
        std::fs::create_dir_all(&sdir)?;
        let src = sdir.join(format!("{run}.txt"));
        std::fs::copy(source, &src)?;
        std::fs::File::open(&src)?.sync_data()?;
        // Stage in the scratch database.
        self.c.execute_batch(SCRATCH)?;
        self.c.execute_batch("BEGIN")?;
        {
            let mut ins = self.c.prepare_cached(
                "INSERT INTO stage.stage(key, tk, value_json, vt, value, rt, raw, line_no, first_seen, ip_first, ip_last)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(key, tk, value_json) DO UPDATE SET first_seen = min(first_seen, excluded.first_seen)",
            )?;
            let mut err: Option<rusqlite::Error> = None;
            parse_source(source, feed.format.rules(), DomainsAs::Exact, run_us, |s| {
                if err.is_some() {
                    return;
                }
                let ip = s.ip_bounds();
                let rt = raw_template(s.kind, &s.key, &s.raw);
                let vt = value_template(&s.raw, &s.value_json);
                let tk = (i64::from(s.rule_type) << 20) | (i64::from(s.kind) << 16) | i64::from(s.flags);
                if let Err(e) = ins.execute(params![
                    s.key,
                    tk,
                    s.value_json,
                    vt,
                    (vt == 0).then_some(&s.value_json),
                    rt,
                    (rt == 0).then_some(&s.raw),
                    s.line_no,
                    s.first_seen,
                    ip.map(|b| b.0.to_vec()),
                    ip.map(|b| b.1.to_vec()),
                ]) {
                    err = Some(e);
                }
            })?;
            if let Some(e) = err {
                let _ = self.c.execute_batch("ROLLBACK");
                return Err(e.into());
            }
        }
        self.c.execute_batch("COMMIT")?;
        let staged: i64 = self
            .c
            .query_row("SELECT coalesce(max(id), 0) FROM stage.stage", [], |r| r.get(0))?;
        // New entries, a chunk of staged rows per transaction, rule type by rule type. Changes
        // to existing rows (an earlier first-seen time, a dropped entry listed again) wait in
        // the scratch database for the publishing transaction.
        let (mut added, mut removed, mut dropped) = (0u64, 0u64, 0u64);
        let chunks = (staged + chunk_rows() - 1) / chunk_rows();
        for t in 0..3i64 {
            for ci in 0..chunks {
                let (lo, hi) = (ci * chunk_rows() + 1, (ci + 1) * chunk_rows());
                self.c.execute(
                    &format!(
                        "INSERT OR REPLACE INTO stage.pending(id, what, first_seen)
                         SELECT e.id, CASE WHEN e.dropped_at IS NOT NULL THEN 2 ELSE 3 END,
                                min(s.first_seen, coalesce(e.first_seen, {epoch} + e.first_run * 3600000000))
                         FROM stage.stage s JOIN feed_entries e ON {MATCH}
                         WHERE s.id BETWEEN ?2 AND ?3 AND (s.tk >> 20) = ?4
                           AND (e.dropped_at IS NOT NULL
                                OR s.first_seen < coalesce(e.first_seen, {epoch} + e.first_run * 3600000000))",
                        epoch = crate::model::EPOCH_US
                    ),
                    params![f.id, lo, hi, t],
                )?;
                self.txn(|| {
                    added += self.c.execute(
                        &format!(
                            "INSERT INTO feed_entries(feed, tk, key, value, raw, tpl, line_no, first_run, first_seen,
                                ip_first, ip_last)
                             SELECT ?1, s.tk, s.key, s.value, s.raw, (s.rt << 4) | s.vt, s.line_no, ?5,
                                CASE WHEN s.first_seen = ?6 THEN NULL ELSE s.first_seen END, s.ip_first, s.ip_last
                             FROM stage.stage s
                             WHERE s.id BETWEEN ?2 AND ?3 AND (s.tk >> 20) = ?4
                               AND NOT EXISTS (SELECT 1 FROM feed_entries e WHERE {MATCH})
                             ORDER BY s.id"
                        ),
                        params![f.id, lo, hi, t, run, run_us],
                    )? as u64;
                    Ok(())
                })?;
                if t == 0 && ci == chunks / 2 {
                    crash_if(CrashPoint::IngestMid);
                }
            }
        }
        // The close pass over the id ranges of the feed's earlier runs.
        let unlisted = "e.id BETWEEN ?1 AND ?2 AND e.feed = ?3 AND e.removed_run IS NULL
             AND NOT EXISTS (SELECT 1 FROM stage.stage s WHERE s.key = e.key AND s.tk = e.tk
                 AND s.vt = (e.tpl & 15) AND s.value IS e.value
                 AND ((e.tpl & 15) <> 2 OR (s.rt = (e.tpl >> 4) AND s.raw IS e.raw)))";
        for (first, last) in self.ranges(f.id, f.head_run)? {
            let mut lo = first;
            while lo <= last {
                let hi = (lo + chunk_rows() - 1).min(last);
                if feed.aggregate {
                    dropped += self.c.execute(
                        &format!(
                            "INSERT OR REPLACE INTO stage.pending(id, what)
                             SELECT e.id, 1 FROM feed_entries e WHERE {unlisted} AND e.dropped_at IS NULL"
                        ),
                        params![lo, hi, f.id],
                    )? as u64;
                } else {
                    self.txn(|| {
                        removed += self.c.execute(
                            &format!(
                                "UPDATE feed_entries SET removed_run = ?4 WHERE id IN
                                    (SELECT e.id FROM feed_entries e WHERE {unlisted})"
                            ),
                            params![lo, hi, f.id, run],
                        )? as u64;
                        Ok(())
                    })?;
                }
                lo = hi + 1;
            }
        }
        crash_if(CrashPoint::IngestBeforePublish);
        let open = f.open + added - removed;
        let out = IngestOut {
            run,
            staged: staged as u64,
            added,
            removed,
            dropped,
            open,
        };
        // Publication: the pending changes of existing rows and the head move in one transaction.
        self.txn(|| {
            self.c.execute(
                "UPDATE feed_entries SET dropped_at = ?1, last_seen_run = ?2
                 WHERE id IN (SELECT id FROM stage.pending WHERE what = 1)",
                params![run_us, f.head_run],
            )?;
            self.c.execute(
                "UPDATE feed_entries SET dropped_at = NULL, last_seen_run = NULL
                 WHERE id IN (SELECT id FROM stage.pending WHERE what = 2)",
                [],
            )?;
            self.c.execute(
                "UPDATE feed_entries SET first_seen = p.first_seen FROM stage.pending p
                 WHERE p.id = feed_entries.id AND p.what IN (2, 3)
                   AND p.first_seen < coalesce(feed_entries.first_seen, ?1 + feed_entries.first_run * 3600000000)",
                [crate::model::EPOCH_US],
            )?;
            self.c.execute(
                "UPDATE run_ids SET last_id = ?2 WHERE run = ?1",
                params![run, first_id + added as i64 - 1],
            )?;
            self.c.execute(
                "UPDATE feeds SET head_run = ?2, open = ?3 WHERE id = ?1",
                params![f.id, run, open as i64],
            )?;
            control::finish_run(&self.c, run, &serde_json::to_value(&out)?)
        })?;
        self.reset_scratch()?;
        control::checkpoint(&self.c)?;
        if let Ok(rd) = std::fs::read_dir(&sdir) {
            for e in rd.flatten() {
                if e.path() != src {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        Ok(out)
    }

    fn build(&mut self, bundle: &BundleSpec, mode: BuildMode) -> Result<BuildOut> {
        let prev = control::head(&self.c, &bundle.id)?;
        let members = self.members(bundle)?;
        let feed_runs: BTreeMap<String, u64> =
            members.iter().map(|m| (m.name.clone(), m.run as u64)).collect();
        let version = prev.as_ref().map_or(1, |p| p.version + 1);
        let max_run = members.iter().map(|m| m.run).max().unwrap_or(0);
        let issued_at = ts_text(run_time_us(max_run) + version);
        let out = match (&prev, mode) {
            (Some(p), BuildMode::Incremental) => self.build_incr(bundle, &members, &feed_runs, p, &issued_at),
            (Some(_), m) => self.build_full(bundle, &members, &feed_runs, version, &issued_at, true, m),
            (None, _) => self.build_full(
                bundle,
                &members,
                &feed_runs,
                version,
                &issued_at,
                false,
                BuildMode::Fresh,
            ),
        }?;
        control::checkpoint(&self.c)?;
        Ok(out)
    }

    fn attribute_name(&mut self, bundle: &BundleSpec, head_id: &str, name: &str) -> Result<Attribution> {
        let Some(ver) = control::version_by_head(&self.c, &bundle.id, head_id)? else {
            return Ok(Attribution::default());
        };
        let feeds = self.version_feeds(&ver)?;
        let mut out = Attribution {
            available: true,
            ..Attribution::default()
        };
        {
            let mut st = self
                .c
                .prepare_cached(&format!("SELECT {ROW_COLS} FROM feed_entries e WHERE e.key = ?1"))?;
            for k in name_keys(name) {
                let mut q = st.query([&k])?;
                while let Some(r) = q.next()? {
                    let Some((feed, run)) = feeds.get(&r.get::<_, i64>(1)?) else {
                        continue;
                    };
                    let row = read_row(r)?;
                    if row.live_at(*run) {
                        out.rows.push(Self::attr_row(feed, &row));
                    }
                }
            }
        }
        for (id, (feed, run)) in &feeds {
            let pk = (feed.clone(), *run as u64);
            let n = match self.patterns.get(&pk) {
                Some(n) => *n,
                None => {
                    let n: i64 = self.c.query_row(
                        "SELECT count(*) FROM feed_entries INDEXED BY fe_special
                         WHERE feed = ?1 AND (tk >> 16 & 15) <> 0 AND (tk >> 16 & 15) IN (2, 3)
                           AND first_run <= ?2 AND (removed_run IS NULL OR removed_run > ?2)",
                        params![id, run],
                        |r| r.get(0),
                    )?;
                    self.patterns.insert(pk, n as u64);
                    n as u64
                }
            };
            out.patterns += n;
        }
        out.rows.sort();
        Ok(out)
    }

    fn attribute_ip(&mut self, bundle: &BundleSpec, head_id: &str, ip: IpAddr) -> Result<Attribution> {
        let Some(ver) = control::version_by_head(&self.c, &bundle.id, head_id)? else {
            return Ok(Attribution::default());
        };
        let Some((addr, firsts)) = ip_probe_firsts(ip) else {
            return Ok(Attribution::default());
        };
        let feeds = self.version_feeds(&ver)?;
        let mut out = Attribution {
            available: true,
            ..Attribution::default()
        };
        let mut st = self.c.prepare_cached(&format!(
            "SELECT {ROW_COLS}, e.ip_last FROM feed_entries e WHERE e.ip_first = ?1"
        ))?;
        for first in &firsts {
            let mut q = st.query([&first[..]])?;
            while let Some(r) = q.next()? {
                let Some((feed, run)) = feeds.get(&r.get::<_, i64>(1)?) else {
                    continue;
                };
                if r.get_ref(12)?.as_blob()? < &addr[..] {
                    continue;
                }
                let row = read_row(r)?;
                if row.rt() == 1 && row.live_at(*run) {
                    out.rows.push(Self::attr_row(feed, &row));
                }
            }
        }
        out.rows.sort();
        Ok(out)
    }

    fn browse(&mut self, feed: &str, page: Browse<'_>, limit: usize) -> Result<Vec<BrowseRow>> {
        let (after, q) = page.id_filter();
        let Some(fd) = control::feed_opt(&self.c, feed)? else {
            return Ok(Vec::new());
        };
        let like = q.map(control::like_pattern);
        let sql = format!(
            "SELECT {ROW_COLS} FROM feed_entries e WHERE e.id BETWEEN ?1 AND ?2 AND e.feed = ?3
               AND e.first_run <= ?4 AND (e.removed_run IS NULL OR e.removed_run > ?4) {}
             ORDER BY e.id LIMIT ?5",
            if like.is_some() {
                "AND rawtext(e.tpl, e.tk, e.key, e.raw) LIKE ?6 ESCAPE '\\'"
            } else {
                "AND ?6 IS NULL"
            }
        );
        let mut st = self.c.prepare_cached(&sql)?;
        let mut out = Vec::new();
        for (first, last) in self.ranges(fd.id, fd.head_run)? {
            if last <= after as i64 {
                continue;
            }
            let lo = first.max(after as i64 + 1);
            let mut rows = st.query(params![
                lo,
                last,
                fd.id,
                fd.head_run,
                (limit - out.len()) as i64,
                like
            ])?;
            while let Some(r) = rows.next()? {
                let row = read_row(r)?;
                out.push(BrowseRow {
                    id: row.id as u64,
                    rule_type: row.rt(),
                    kind: row.kind(),
                    flags: row.flags(),
                    key: row.key.clone(),
                    raw: row.raw.clone(),
                    line_no: row.line_no,
                    first_run: row.first_run,
                    first_seen: row.first_seen,
                    dropped_at: row.dropped_at,
                });
            }
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    fn export(&mut self, feed: &str, out: &mut dyn Write) -> Result<u64> {
        let Some(fd) = control::feed_opt(&self.c, feed)? else {
            return Ok(0);
        };
        let mut st = self.c.prepare_cached(&format!(
            "SELECT e.tpl, e.tk, e.key, e.raw FROM run_ids r JOIN feed_entries e ON e.id BETWEEN r.first_id AND r.last_id
             WHERE r.feed = ?1 AND r.run <= ?2 AND e.feed = ?1
               AND e.first_run <= ?2 AND (e.removed_run IS NULL OR e.removed_run > ?2)
             ORDER BY coalesce(e.first_seen, {} + e.first_run * 3600000000), e.line_no, e.id",
            crate::model::EPOCH_US
        ))?;
        let mut q = st.query(params![fd.id, fd.head_run])?;
        let mut n = 0u64;
        while let Some(r) = q.next()? {
            let tpl: i64 = r.get(0)?;
            let tk: i64 = r.get(1)?;
            let raw = raw_of(
                (tpl >> 4) as u8,
                ((tk >> 16) & 15) as u8,
                r.get_ref(2)?.as_str()?,
                r.get_ref(3)?.as_str_or_null()?,
            );
            out.write_all(raw.as_bytes())?;
            out.write_all(b"\n")?;
            n += 1;
        }
        Ok(n)
    }

    fn feed_digest(&mut self, feed: &str) -> Result<FeedDigest> {
        let mut acc = DigestAcc::default();
        let mut pulled = 0u64;
        let id = self.scan_feed(feed, |r| {
            pulled += 1;
            if pulled.is_multiple_of(4096) {
                crate::progress::checkpoint()?;
            }
            acc.add(
                r.id as u64,
                r.rt(),
                r.kind(),
                r.flags(),
                &r.key,
                &r.value_json,
                r.line_no,
                r.first_seen,
                r.dropped_at,
                &r.raw,
            );
            Ok(())
        })?;
        let closed: i64 = self.c.query_row(
            "SELECT count(*) FROM feed_entries INDEXED BY fe_removed WHERE removed_run IS NOT NULL AND feed = ?1",
            [id],
            |r| r.get(0),
        )?;
        Ok(acc.finish(closed as u64))
    }

    fn retain(&mut self, bundles: &[BundleSpec], keep_versions: usize) -> Result<serde_json::Value> {
        let mut pruned = 0usize;
        self.txn(|| {
            for b in bundles {
                pruned += control::prune_versions(&self.c, &b.id, keep_versions)?;
            }
            Ok(())
        })?;
        let freed_blobs = self.blobs.retain(&control::live_blobs(&self.c)?)?;
        self.patterns.clear();
        let pins = control::pinned_runs(&self.c)?;
        let mut rows = 0u64;
        for (id, name) in control::feed_names(&self.c)? {
            let f = control::feed(&self.c, &name)?;
            let floor = pins
                .get(&name)
                .and_then(|v| v.first().copied())
                .map_or(f.head_run, |r| (r as i64).min(f.head_run));
            let done = control::counter(&self.c, &format!("purged:{id}"))?;
            for run in control::runs_after(&self.c, id, done)? {
                if run > floor {
                    break;
                }
                loop {
                    let k = self.txn(|| {
                        Ok(self.c.execute(
                            "DELETE FROM feed_entries WHERE id IN
                                (SELECT id FROM feed_entries WHERE removed_run = ?1 LIMIT ?2)",
                            params![run, chunk_rows()],
                        )?)
                    })?;
                    rows += k as u64;
                    if k == 0 {
                        break;
                    }
                }
            }
            control::set_counter(&self.c, &format!("purged:{id}"), floor)?;
        }
        Ok(json!({ "versions_pruned": pruned, "blob_bytes_freed": freed_blobs, "closed_rows_deleted": rows }))
    }

    fn maintain(&mut self) -> Result<serde_json::Value> {
        let (before, after) = control::incremental_vacuum(&self.c)?;
        let (log, ckpt) = control::checkpoint(&self.c)?;
        Ok(
            json!({ "freelist_before": before, "freelist_after": after, "wal_frames": log, "checkpointed": ckpt }),
        )
    }

    fn recover(&mut self) -> Result<serde_json::Value> {
        let failed = control::running(&self.c)?;
        let mut rows = 0u64;
        for (run, _, _) in &failed {
            // The run's new rows are the ids from its first on; its closes carry its number.
            let first_id: Option<i64> = self
                .c
                .query_row("SELECT first_id FROM run_ids WHERE run = ?1", [run], |r| r.get(0))
                .optional()?;
            if let Some(first_id) = first_id {
                loop {
                    let k = self.txn(|| {
                        Ok(self.c.execute(
                            "DELETE FROM feed_entries WHERE id IN
                                (SELECT id FROM feed_entries WHERE id >= ?1 AND first_run = ?2 LIMIT ?3)",
                            params![first_id, run, chunk_rows()],
                        )?)
                    })?;
                    rows += k as u64;
                    if k == 0 {
                        break;
                    }
                }
            }
            loop {
                let k = self.txn(|| {
                    Ok(self.c.execute(
                        "UPDATE feed_entries SET removed_run = NULL WHERE id IN
                            (SELECT id FROM feed_entries WHERE removed_run = ?1 LIMIT ?2)",
                        params![run, chunk_rows()],
                    )?)
                })?;
                rows += k as u64;
                if k == 0 {
                    break;
                }
            }
            self.txn(|| {
                self.c.execute("DELETE FROM run_ids WHERE run = ?1", [run])?;
                control::fail_run(&self.c, *run)
            })?;
        }
        // Keys of a generation that was never published.
        let mut stale = 0u64;
        let gens: Vec<(i64, i64)> = {
            let mut st = self.c.prepare("SELECT id, gen FROM bundle_ids")?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        for (bid, generation) in gens {
            let others: Vec<i64> = {
                let mut st = self
                    .c
                    .prepare("SELECT DISTINCT gen FROM bundle_keys WHERE bundle = ?1 AND gen <> ?2")?;
                st.query_map(params![bid, generation], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?
            };
            for g in others {
                stale += self.delete_gen(bid, g)?;
            }
        }
        let blob_bytes = self.blobs.retain(&control::live_blobs(&self.c)?)?;
        Ok(json!({
            "failed_runs": failed.len(), "rows_undone": rows, "stale_generation_keys": stale,
            "blob_bytes_removed": blob_bytes,
        }))
    }

    fn stats(&mut self) -> Result<serde_json::Value> {
        Ok(json!({ "dbstat": control::dbstat(&self.c) }))
    }

    fn long_reader(&mut self, feed: &str) -> Result<Box<dyn std::any::Any>> {
        let c = Connection::open(self.root.join("core.db"))?;
        c.execute_batch("BEGIN")?;
        let _: i64 = c.query_row(
            "SELECT count(*) FROM (SELECT 1 FROM feeds WHERE name = ?1 LIMIT 1)",
            [feed],
            |r| r.get(0),
        )?;
        Ok(Box::new(c))
    }
}
