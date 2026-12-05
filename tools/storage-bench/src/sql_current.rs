//! Option 1: the schema of `core.db` at 4b93300 for feed entries and compiled keys, with the
//! maintenance fixes (a vacuum that runs to completion and a truncating checkpoint) and nothing
//! else changed.
//!
//! The tables, their columns, types and every index are copied from
//! `apps/picket-core/src/db/schema.rs`; the statements follow `feeds/ingest.rs` and
//! `compiler/{build,source,commit}.rs`: a staging table with a unique identity index, per 50 000
//! staged rows an undo-journal insert, an update and an insert, a paged close pass over the open
//! index, the build's key list, ops and fresh rows in work tables of the same database, and one
//! transaction copying a fresh build into `bundle_keys`. What differs from core is listed in the
//! README ("Fidelity").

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
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;

use crate::compile::{
    BaseWriters, BlobStore, FullPass, IncrPass, KeyRow, base_head, delta_head, flags_changed, head_blobs,
    key_change, plan_dir, put_head, sort_bundle_order, special,
};
use crate::control;
use crate::measure::TxnLog;
use crate::model::{
    BuildMode, BundleSpec, FeedSpec, KIND_NAMES, RT_NAMES, domain_key, ip_probe_firsts, name_keys,
    parse_source, run_time_us, stored_rule, ts_parse, ts_text,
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

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS feed_entries (
    id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    key TEXT NOT NULL,
    kind TEXT NOT NULL,
    flags INTEGER NOT NULL DEFAULT 0,
    value_json TEXT NOT NULL DEFAULT '',
    raw TEXT NOT NULL,
    line_no INTEGER,
    first_run INTEGER NOT NULL,
    last_seen_run INTEGER NOT NULL,
    removed_run INTEGER,
    last_seen_at TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    dropped_at TEXT,
    ip_first BLOB,
    ip_last BLOB
) STRICT;
CREATE INDEX IF NOT EXISTS feed_entries_lookup ON feed_entries(feed_id, rule_type, key);
CREATE UNIQUE INDEX IF NOT EXISTS feed_entries_open
    ON feed_entries(feed_id, rule_type, key, kind, flags, value_json) WHERE removed_run IS NULL;
CREATE INDEX IF NOT EXISTS feed_entries_key ON feed_entries(key);
CREATE INDEX IF NOT EXISTS feed_entries_ip ON feed_entries(rule_type, ip_first);
CREATE INDEX IF NOT EXISTS feed_entries_removed ON feed_entries(removed_run) WHERE removed_run IS NOT NULL;
CREATE INDEX IF NOT EXISTS feed_entries_first_run ON feed_entries(first_run);
CREATE INDEX IF NOT EXISTS feed_entries_dropped ON feed_entries(feed_id, dropped_at)
    WHERE dropped_at IS NOT NULL AND removed_run IS NULL;
CREATE INDEX IF NOT EXISTS feed_entries_special ON feed_entries(feed_id, kind) WHERE kind <> 'name';
CREATE INDEX IF NOT EXISTS feed_entries_rewrite ON feed_entries(feed_id) WHERE instr(value_json, '"dnsrewrite"') > 0;
CREATE INDEX IF NOT EXISTS feed_entries_entity ON feed_entries(feed_id)
    WHERE instr(value_json, '"denyallow_entities"') > 0;
CREATE INDEX IF NOT EXISTS feed_entries_allow ON feed_entries(feed_id) WHERE (flags & 204) <> 0;

CREATE TABLE IF NOT EXISTS feed_entry_undo (
    run_id INTEGER NOT NULL,
    entry_id INTEGER NOT NULL,
    prior_json TEXT NOT NULL,
    PRIMARY KEY (run_id, entry_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS bundle_keys (
    bundle_id TEXT NOT NULL,
    part TEXT NOT NULL,
    shard INTEGER NOT NULL,
    hash128 BLOB NOT NULL,
    key TEXT NOT NULL,
    value ANY,
    tier TEXT,
    rank_at TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS bundle_keys_shard ON bundle_keys(bundle_id, part, shard, key);
CREATE INDEX IF NOT EXISTS bundle_keys_key ON bundle_keys(bundle_id, key);
CREATE INDEX IF NOT EXISTS bundle_keys_rich ON bundle_keys(bundle_id, value) WHERE (value & 256) <> 0;
CREATE INDEX IF NOT EXISTS bundle_keys_tier ON bundle_keys(bundle_id, tier) WHERE tier IS NOT NULL;
CREATE INDEX IF NOT EXISTS bundle_keys_hash_it ON bundle_keys(bundle_id, hash128) WHERE tier = 'auto';

CREATE TABLE IF NOT EXISTS bundle_build_keys (
    bundle_id TEXT NOT NULL,
    key TEXT NOT NULL,
    PRIMARY KEY (bundle_id, key)
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS bundle_build_ops (
    bundle_id TEXT NOT NULL,
    key TEXT NOT NULL,
    hash128 BLOB NOT NULL,
    old_part TEXT,
    old_shard INTEGER,
    old_value INTEGER,
    new_part TEXT,
    new_shard INTEGER,
    new_value INTEGER,
    tier TEXT,
    rank_at TEXT,
    PRIMARY KEY (bundle_id, key)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS bundle_build_ops_new ON bundle_build_ops(bundle_id, new_part, new_shard, key);
CREATE INDEX IF NOT EXISTS bundle_build_ops_old ON bundle_build_ops(bundle_id, old_part, old_shard, key);
CREATE TABLE IF NOT EXISTS bundle_build_fresh (
    bundle_id TEXT NOT NULL,
    part TEXT NOT NULL,
    shard INTEGER NOT NULL,
    hash128 BLOB NOT NULL,
    key TEXT NOT NULL,
    value INTEGER NOT NULL,
    tier TEXT,
    rank_at TEXT,
    PRIMARY KEY (bundle_id, key)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS bundle_build_fresh_shard ON bundle_build_fresh(bundle_id, part, shard, key);
"#;

const STAGE: &str = "
DROP TABLE IF EXISTS stage.stage;
CREATE TABLE stage.stage (
    id INTEGER PRIMARY KEY, rule_type TEXT NOT NULL, key TEXT NOT NULL, kind TEXT NOT NULL,
    flags INTEGER NOT NULL, value_json TEXT NOT NULL, raw TEXT NOT NULL, line_no INTEGER,
    first_seen_at TEXT NOT NULL, ip_first BLOB, ip_last BLOB);
CREATE UNIQUE INDEX stage.stage_id ON stage(rule_type, key, kind, flags, value_json);
";

/// The identity join of a staged row and an open entry of the feed (`?1`).
const OPEN_MATCH: &str = "e.feed_id = ?1 AND e.rule_type = s.rule_type AND e.key = s.key AND e.kind = s.kind \
     AND e.flags = s.flags AND e.value_json = s.value_json AND e.removed_run IS NULL";

fn rt_of(s: &str) -> u8 {
    RT_NAMES.iter().position(|n| *n == s).unwrap_or(0) as u8
}

fn kind_of(s: &str) -> u8 {
    KIND_NAMES.iter().position(|n| *n == s).unwrap_or(0) as u8
}

pub struct SqlCurrent {
    root: PathBuf,
    c: Connection,
    blobs: BlobStore,
    txns: TxnLog,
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

impl SqlCurrent {
    pub fn open(root: &Path, lock: DataDirLock) -> Result<SqlCurrent> {
        std::fs::create_dir_all(root.join("tmp"))?;
        std::fs::create_dir_all(root.join("sources"))?;
        let c = control::open(&root.join("core.db"), 32 * 1024, true)?;
        c.execute_batch(control::SCHEMA)?;
        c.execute_batch(SCHEMA)?;
        control::attach_scratch(&c, &root.join("tmp").join("stage.db"), "stage")?;
        Ok(SqlCurrent {
            root: root.to_path_buf(),
            c,
            blobs: BlobStore::open(root)?,
            txns: TxnLog::default(),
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

    /// The members' open rules of kinds other than `name`: the domain-keyed ones by key, the rest
    /// in bundle order.
    #[expect(
        clippy::type_complexity,
        reason = "the two halves are used once, by the caller"
    )]
    fn special_rows(&self, members: &[Member]) -> Result<(HashMap<String, Vec<KeyRow>>, Vec<Rule>)> {
        // A build's first reads: an expired deadline stops it before them, and a long scan in them.
        crate::progress::checkpoint()?;
        let mut domain: HashMap<String, Vec<KeyRow>> = HashMap::new();
        let mut rest = Vec::new();
        let mut st = self.c.prepare_cached(
            "SELECT rule_type, kind, key, flags, value_json, line_no FROM feed_entries
             WHERE feed_id = ?1 AND kind <> 'name' AND removed_run IS NULL",
        )?;
        for m in members {
            let mut rows = st.query([&m.name])?;
            let mut seen = 0u64;
            while let Some(r) = rows.next()? {
                crate::progress::checkpoint_every(&mut seen)?;
                let rt = rt_of(r.get_ref(0)?.as_str()?);
                if rt == 2 {
                    continue;
                }
                let kind = kind_of(r.get_ref(1)?.as_str()?);
                let key: String = r.get(2)?;
                let flags: u16 = r.get(3)?;
                let value_json: String = r.get(4)?;
                let Some(rule) = stored_rule(rt, kind, &key, flags, &value_json) else {
                    continue;
                };
                let dk = if rt == 0 { domain_key(&rule) } else { None };
                let row = KeyRow {
                    pos: m.pos,
                    line_no: r.get::<_, Option<u32>>(5)?.unwrap_or(0),
                    rule_type: rt,
                    kind,
                    flags,
                    key,
                    value_json,
                    rule,
                };
                match dk {
                    Some(k) => domain.entry(k).or_default().push(row),
                    None => rest.push(row),
                }
            }
        }
        sort_bundle_order(&mut rest);
        Ok((domain, rest.into_iter().map(|r| r.rule).collect()))
    }

    /// The open name rules at `key` of the member feeds (`compiler::source::key_rules`).
    fn key_rows(
        &self,
        key: &str,
        pos: &HashMap<String, u32>,
        extra: &HashMap<String, Vec<KeyRow>>,
        rows: &mut Vec<KeyRow>,
    ) -> Result<()> {
        let mut st = self.c.prepare_cached(
            "SELECT feed_id, rule_type, kind, flags, value_json, line_no, removed_run FROM feed_entries WHERE key = ?1",
        )?;
        let mut q = st.query([key])?;
        while let Some(r) = q.next()? {
            if r.get::<_, Option<i64>>(6)?.is_some() {
                continue;
            }
            let Some(p) = pos.get(r.get_ref(0)?.as_str()?) else {
                continue;
            };
            let rt = rt_of(r.get_ref(1)?.as_str()?);
            let kind = kind_of(r.get_ref(2)?.as_str()?);
            if rt != 0 || kind != 0 {
                continue;
            }
            let flags: u16 = r.get(3)?;
            let value_json: String = r.get(4)?;
            let Some(rule) = stored_rule(rt, kind, key, flags, &value_json) else {
                continue;
            };
            if domain_key(&rule).is_none() {
                continue;
            }
            rows.push(KeyRow {
                pos: *p,
                line_no: r.get::<_, Option<u32>>(5)?.unwrap_or(0),
                rule_type: rt,
                kind,
                flags,
                key: key.to_string(),
                value_json,
                rule,
            });
        }
        if let Some(x) = extra.get(key) {
            rows.extend(x.iter().cloned());
        }
        Ok(())
    }

    fn next_keys(&self, bundle: &str, cursor: &str, n: usize) -> Result<VecDeque<String>> {
        let mut st = self.c.prepare_cached(
            "SELECT key FROM bundle_build_keys WHERE bundle_id = ?1 AND key > ?2 ORDER BY key LIMIT ?3",
        )?;
        let v = st
            .query_map(params![bundle, cursor, n as i64], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

    fn clear_work(&self, bundle: &str) -> Result<()> {
        self.txn(|| {
            for t in ["bundle_build_keys", "bundle_build_ops", "bundle_build_fresh"] {
                self.c
                    .execute(&format!("DELETE FROM {t} WHERE bundle_id = ?1"), [bundle])?;
            }
            Ok(())
        })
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
        self.clear_work(b)?;
        let (extra, rules) = self.special_rows(members)?;
        let pos: HashMap<String, u32> = members.iter().map(|m| (m.name.clone(), m.pos)).collect();
        // 1. Every domain key of the member feeds.
        for m in members {
            let mut cursor = String::new();
            loop {
                crate::progress::checkpoint()?;
                let end: Option<String> = self
                    .c
                    .query_row(
                        "SELECT key FROM feed_entries INDEXED BY feed_entries_open
                         WHERE feed_id = ?1 AND rule_type = 'dns' AND removed_run IS NULL AND key > ?2
                         ORDER BY key LIMIT 1 OFFSET ?3",
                        params![m.name, cursor, chunk_rows() - 1],
                        |r| r.get(0),
                    )
                    .optional()?;
                let upper = end.clone().unwrap_or_else(|| "\u{10ffff}".to_string());
                self.txn(|| {
                    self.c.execute(
                        "INSERT OR IGNORE INTO bundle_build_keys(bundle_id, key)
                         SELECT DISTINCT ?1, key FROM feed_entries INDEXED BY feed_entries_open
                         WHERE feed_id = ?2 AND rule_type = 'dns' AND removed_run IS NULL AND kind = 'name'
                           AND key > ?3 AND key <= ?4",
                        params![b, m.name, cursor, upper],
                    )?;
                    Ok(())
                })?;
                match end {
                    Some(e) => cursor = e,
                    None => break,
                }
            }
        }
        self.txn(|| {
            let mut st = self
                .c
                .prepare_cached("INSERT OR IGNORE INTO bundle_build_keys(bundle_id, key) VALUES (?1, ?2)")?;
            for k in extra.keys() {
                st.execute(params![b, k])?;
            }
            Ok(())
        })?;
        // 2. The key pass: ten thousand keys per transaction into the fresh table.
        let seed = bundle_hash_seed(b);
        let mut hist = Histogram::default();
        let mut pass = FullPass::default();
        let mut rich = RichBuilder::new();
        let mut rows: Vec<KeyRow> = Vec::new();
        let mut keys = 0u64;
        let mut cursor = String::new();
        loop {
            crate::progress::checkpoint()?;
            let chunk = self.next_keys(b, &cursor, KEYS_PER_STEP)?;
            let Some(last) = chunk.back().cloned() else { break };
            self.txn(|| {
                let mut ins = self.c.prepare_cached(
                    "INSERT INTO bundle_build_fresh(bundle_id, part, shard, hash128, key, value)
                     VALUES (?1, 'hot', ?2, ?3, ?4, ?5)",
                )?;
                for key in &chunk {
                    rows.clear();
                    self.key_rows(key, &pos, &extra, &mut rows)?;
                    if rows.is_empty() {
                        continue;
                    }
                    if let Some(v) = pass.compute(key, &mut rows, &mut rich) {
                        let hash = KeyHash::of(seed, key.as_bytes());
                        hist.add(hash);
                        ins.execute(params![
                            b,
                            1000 + i64::from(hash.dir_index()),
                            &hash.0.to_be_bytes()[..],
                            key,
                            v as i64
                        ])?;
                        keys += 1;
                        if keys == 50_000 {
                            crash_if(CrashPoint::BuildMid);
                        }
                    }
                }
                Ok(())
            })?;
            cursor = last;
        }
        // 3. The plan gives every provisional shard its number.
        let (sdir, next) = plan_dir(&hist, bundle.max_shard_keys);
        for i in 0..=255u8 {
            crate::progress::checkpoint()?;
            let Some(e) = sdir.entry_for_index(i) else {
                continue;
            };
            let shard = i64::from(e.shard);
            self.txn(|| {
                self.c.execute(
                    "UPDATE bundle_build_fresh SET shard = ?3 WHERE bundle_id = ?1 AND part = 'hot' AND shard = ?2",
                    params![b, 1000 + i64::from(i), shard],
                )?;
                Ok(())
            })?;
        }
        // 4. One base per shard, read in key order.
        let mut ids = Vec::new();
        let mut refs = Vec::new();
        for e in sdir.entries() {
            crate::progress::checkpoint()?;
            let only = [e.shard];
            let mut bw = BaseWriters::new(b, &sdir, Some(&only));
            let mut st = self.c.prepare_cached(
                "SELECT key, value FROM bundle_build_fresh WHERE bundle_id = ?1 AND part = 'hot' AND shard = ?2 ORDER BY key",
            )?;
            let mut q = st.query(params![b, i64::from(e.shard)])?;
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
        // 5. The commit: the fresh rows become the bundle's keys in one transaction.
        let v = control::Version {
            version,
            head_id: head_id.clone(),
            issued_at: issued_at.to_string(),
            feed_runs: feed_runs.clone(),
            blobs,
            keys,
            extra: json!({ "mode": mode }),
        };
        self.txn(|| {
            if replace {
                self.c
                    .execute("DELETE FROM bundle_keys WHERE bundle_id = ?1", [b])?;
            }
            self.c.execute(
                "INSERT INTO bundle_keys(bundle_id, part, shard, hash128, key, value, tier, rank_at)
                 SELECT bundle_id, part, shard, hash128, key, value, tier, rank_at FROM bundle_build_fresh
                 WHERE bundle_id = ?1",
                [b],
            )?;
            control::put_version(&self.c, b, &v)?;
            // The last thing before the commit: past the deadline, this rolls the keys and the
            // head back together, and no head is published (#64).
            crate::progress::checkpoint()
        })?;
        self.clear_work(b)?;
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
    ) -> Result<BuildOut> {
        let b = bundle.id.as_str();
        self.clear_work(b)?;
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
        let pos: HashMap<String, u32> = members.iter().map(|m| (m.name.clone(), m.pos)).collect();
        // 1. The keys the members' runs since the last build added to or closed.
        for m in members {
            let prev_run = prev.feed_runs.get(&m.name).copied().unwrap_or(0) as i64;
            for run in control::runs_after(&self.c, m.id, prev_run)? {
                crate::progress::checkpoint()?;
                for col in ["first_run", "removed_run"] {
                    self.txn(|| {
                        let mut st = self.c.prepare_cached(&format!(
                            "SELECT rule_type, kind, key, flags, value_json FROM feed_entries WHERE {col} = ?1"
                        ))?;
                        let mut ins = self
                            .c
                            .prepare_cached("INSERT OR IGNORE INTO bundle_build_keys(bundle_id, key) VALUES (?1, ?2)")?;
                        let mut q = st.query([run])?;
                        let mut seen = 0u64;
                        while let Some(r) = q.next()? {
                            crate::progress::checkpoint_every(&mut seen)?;
                            let rt = rt_of(r.get_ref(0)?.as_str()?);
                            if rt != 0 {
                                continue;
                            }
                            let kind = kind_of(r.get_ref(1)?.as_str()?);
                            let key = r.get_ref(2)?.as_str()?;
                            if kind == 0 {
                                ins.execute(params![b, key])?;
                            } else if let Some(rule) =
                                stored_rule(rt, kind, key, r.get(3)?, r.get_ref(4)?.as_str()?)
                                && let Some(k) = domain_key(&rule)
                            {
                                ins.execute(params![b, k])?;
                            }
                        }
                        Ok(())
                    })?;
                }
            }
        }
        // 2. The key pass: ops for the keys whose compiled value changes; the subtree of a key
        //    whose kept flags moved joins the list.
        let seed = prev_head.hash_seed;
        let mut pass = IncrPass::default();
        let mut rows: Vec<KeyRow> = Vec::new();
        let (mut n_ops, mut inserts, mut deletes) = (0u64, 0u64, 0u64);
        let mut cursor = String::new();
        loop {
            crate::progress::checkpoint()?;
            let mut chunk = self.next_keys(b, &cursor, KEYS_PER_STEP)?;
            if chunk.is_empty() {
                break;
            }
            self.txn(|| {
                let mut old_st = self
                    .c
                    .prepare_cached("SELECT value FROM bundle_keys WHERE bundle_id = ?1 AND key = ?2")?;
                let mut ancestor_st = self
                    .c
                    .prepare_cached("SELECT value FROM bundle_keys WHERE bundle_id = ?1 AND key = ?2")?;
                let mut op = self.c.prepare_cached(
                    "INSERT INTO bundle_build_ops(bundle_id, key, hash128, old_part, old_shard, old_value,
                        new_part, new_shard, new_value) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )?;
                while let Some(key) = chunk.pop_front() {
                    rows.clear();
                    self.key_rows(&key, &pos, &extra, &mut rows)?;
                    let old: Option<u64> = old_st
                        .query_row(params![b, key], |r| r.get::<_, i64>(0))
                        .optional()?
                        .map(|v| v as u64);
                    let new = pass.compute(&key, &mut rows, &mut rich, &mut |a| {
                        Ok(ancestor_st
                            .query_row(params![b, a], |r| r.get::<_, i64>(0))
                            .optional()?
                            .map(|v| v as u64))
                    })?;
                    if old != new {
                        let hash = KeyHash::of(seed, key.as_bytes());
                        let shard = i64::from(pdir.shard_of(hash));
                        op.execute(params![
                            b,
                            key,
                            &hash.0.to_be_bytes()[..],
                            old.map(|_| "hot"),
                            old.map(|_| shard),
                            old.map(|v| v as i64),
                            new.map(|_| "hot"),
                            new.map(|_| shard),
                            new.map(|v| v as i64),
                        ])?;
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
                        let (start, end) = (format!("{key}."), format!("{key}/"));
                        let mut added = 0;
                        for m in members {
                            added += self.c.execute(
                                "INSERT OR IGNORE INTO bundle_build_keys(bundle_id, key)
                                 SELECT DISTINCT ?1, key FROM feed_entries INDEXED BY feed_entries_lookup
                                 WHERE feed_id = ?2 AND rule_type = 'dns' AND key > ?3 AND key < ?4
                                   AND removed_run IS NULL AND kind = 'name'",
                                params![b, m.name, start, end],
                            )?;
                        }
                        if added > 0 {
                            // The new keys sort right after this one: read the list again from here.
                            chunk.clear();
                        }
                    }
                }
                Ok(())
            })?;
        }
        // 3. The deltas, shard by shard, then the head.
        let mut ids = Vec::new();
        let sp = special(&rules, seed, &mut rich, &self.blobs, &mut ids)?;
        let shards: Vec<i64> = {
            let mut st = self.c.prepare(
                "SELECT DISTINCT coalesce(new_shard, old_shard) FROM bundle_build_ops WHERE bundle_id = ?1 ORDER BY 1",
            )?;
            st.query_map([b], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        let mut it = shards.into_iter();
        let c = &self.c;
        let mut next_shard = || -> Result<Option<(u32, Vec<KeyChange>)>> {
            let Some(shard) = it.next() else { return Ok(None) };
            crate::progress::checkpoint()?;
            let mut st = c.prepare_cached(
                "SELECT key, old_value, new_value FROM bundle_build_ops
                 WHERE bundle_id = ?1 AND coalesce(new_shard, old_shard) = ?2 ORDER BY key",
            )?;
            let v = st
                .query_map(params![b, shard], |r| {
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
            extra: json!({ "mode": "incremental" }),
        };
        // 4. The commit applies the ops to the bundle's keys.
        self.txn(|| {
            self.c.execute(
                "DELETE FROM bundle_keys WHERE bundle_id = ?1 AND key IN
                    (SELECT key FROM bundle_build_ops WHERE bundle_id = ?1 AND old_value IS NOT NULL)",
                [b],
            )?;
            self.c.execute(
                "INSERT INTO bundle_keys(bundle_id, part, shard, hash128, key, value)
                 SELECT bundle_id, new_part, new_shard, hash128, key, new_value FROM bundle_build_ops
                 WHERE bundle_id = ?1 AND new_value IS NOT NULL",
                [b],
            )?;
            control::put_version(&self.c, b, &v)?;
            // The last thing before the commit: past the deadline, this rolls the keys and the
            // head back together, and no head is published (#64).
            crate::progress::checkpoint()
        })?;
        self.clear_work(b)?;
        Ok(BuildOut {
            head_id,
            keys,
            recomputed: pass.recomputed,
            changed: n_ops,
            pruned: pass.pruned,
        })
    }

    /// Undoes an unfinished run (`feeds::undo`): its new rows go, its closes reopen, the
    /// journaled columns come back.
    fn undo_run(&self, run: i64) -> Result<u64> {
        let mut n = 0u64;
        loop {
            let k = self.txn(|| {
                Ok(self.c.execute(
                    "DELETE FROM feed_entries WHERE id IN (SELECT id FROM feed_entries WHERE first_run = ?1 LIMIT ?2)",
                    params![run, chunk_rows()],
                )?)
            })?;
            n += k as u64;
            if k == 0 {
                break;
            }
        }
        loop {
            let k = self.txn(|| {
                Ok(self.c.execute(
                    "UPDATE feed_entries SET removed_run = NULL
                     WHERE id IN (SELECT id FROM feed_entries WHERE removed_run = ?1 LIMIT ?2)",
                    params![run, chunk_rows()],
                )?)
            })?;
            n += k as u64;
            if k == 0 {
                break;
            }
        }
        self.txn(|| {
            n += self.c.execute(
                "UPDATE feed_entries SET
                    first_seen_at = coalesce(json_extract(u.prior_json, '$.first_seen_at'), first_seen_at),
                    last_seen_run = coalesce(json_extract(u.prior_json, '$.last_seen_run'), last_seen_run),
                    last_seen_at = coalesce(json_extract(u.prior_json, '$.last_seen_at'), last_seen_at),
                    dropped_at = CASE WHEN json_type(u.prior_json, '$.dropped') IS NULL THEN dropped_at
                                      ELSE json_extract(u.prior_json, '$.dropped_at') END
                 FROM feed_entry_undo u WHERE u.run_id = ?1 AND u.entry_id = feed_entries.id",
                [run],
            )? as u64;
            self.c
                .execute("DELETE FROM feed_entry_undo WHERE run_id = ?1", [run])?;
            control::fail_run(&self.c, run)
        })?;
        Ok(n)
    }

    #[expect(clippy::too_many_arguments, reason = "an entry's columns")]
    fn attr_row(
        feed: &str,
        id: i64,
        rt: &str,
        kind: &str,
        flags: u16,
        key: &str,
        line_no: Option<u32>,
        first_seen_at: &str,
        raw: &str,
    ) -> AttrRow {
        AttrRow {
            feed: feed.to_string(),
            id: id as u64,
            rule_type: rt_of(rt),
            kind: kind_of(kind),
            flags,
            key: key.to_string(),
            line_no: line_no.unwrap_or(0),
            first_seen: ts_parse(first_seen_at),
            raw: raw.to_string(),
        }
    }
}

impl Store for SqlCurrent {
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
        let run = self.txn(|| control::begin_run(&self.c, f.id))?;
        let run_us = run_time_us(run);
        let now = ts_text(run_us);
        let name = feed.id.as_str();
        // The source as downloaded (the previous one goes once this run is published).
        let sdir = self.root.join("sources").join(f.id.to_string());
        std::fs::create_dir_all(&sdir)?;
        let src = sdir.join(format!("{run}.txt"));
        std::fs::copy(source, &src)?;
        std::fs::File::open(&src)?.sync_data()?;
        // Stage: one row per distinct identity, in first-occurrence order.
        self.c.execute_batch(STAGE)?;
        self.c.execute_batch("BEGIN")?;
        {
            let mut ins = self.c.prepare_cached(
                "INSERT INTO stage.stage(rule_type, key, kind, flags, value_json, raw, line_no, first_seen_at, ip_first, ip_last)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(rule_type, key, kind, flags, value_json)
                 DO UPDATE SET first_seen_at = min(first_seen_at, excluded.first_seen_at)",
            )?;
            let mut err: Option<rusqlite::Error> = None;
            parse_source(source, feed.format.rules(), DomainsAs::Exact, run_us, |s| {
                if err.is_some() {
                    return;
                }
                let ip = s.ip_bounds();
                if let Err(e) = ins.execute(params![
                    RT_NAMES[usize::from(s.rule_type.min(2))],
                    s.key,
                    KIND_NAMES[usize::from(s.kind.min(12))],
                    s.flags,
                    s.value_json,
                    s.raw,
                    s.line_no,
                    ts_text(s.first_seen),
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
        // Upsert, a chunk of staged rows per transaction, rule type by rule type.
        let (mut added, mut removed, mut dropped) = (0u64, 0u64, 0u64);
        let chunks = (staged + chunk_rows() - 1) / chunk_rows();
        for t in RT_NAMES {
            for ci in 0..chunks {
                let (lo, hi) = (ci * chunk_rows() + 1, (ci + 1) * chunk_rows());
                self.txn(|| {
                    if feed.aggregate {
                        self.c.execute(
                            &format!(
                                "INSERT INTO feed_entry_undo(run_id, entry_id, prior_json)
                                 SELECT ?2, e.id, json_object('first_seen_at', e.first_seen_at, 'last_seen_run',
                                    e.last_seen_run, 'last_seen_at', e.last_seen_at, 'dropped', 1, 'dropped_at', e.dropped_at)
                                 FROM stage.stage s JOIN feed_entries e ON {OPEN_MATCH}
                                 WHERE s.id BETWEEN ?3 AND ?4 AND s.rule_type = ?5"
                            ),
                            params![name, run, lo, hi, t],
                        )?;
                        self.c.execute(
                            &format!(
                                "UPDATE feed_entries AS e SET last_seen_run = ?2, last_seen_at = ?6, dropped_at = NULL,
                                    first_seen_at = min(e.first_seen_at, s.first_seen_at)
                                 FROM stage.stage s WHERE s.id BETWEEN ?3 AND ?4 AND s.rule_type = ?5 AND {OPEN_MATCH}"
                            ),
                            params![name, run, lo, hi, t, now],
                        )?;
                    } else {
                        self.c.execute(
                            &format!(
                                "INSERT INTO feed_entry_undo(run_id, entry_id, prior_json)
                                 SELECT ?2, e.id, json_object('first_seen_at', e.first_seen_at)
                                 FROM stage.stage s JOIN feed_entries e ON {OPEN_MATCH}
                                 WHERE s.id BETWEEN ?3 AND ?4 AND s.rule_type = ?5 AND s.first_seen_at < e.first_seen_at"
                            ),
                            params![name, run, lo, hi, t],
                        )?;
                        self.c.execute(
                            &format!(
                                "UPDATE feed_entries AS e SET first_seen_at = s.first_seen_at
                                 FROM stage.stage s WHERE s.id BETWEEN ?3 AND ?4 AND s.rule_type = ?5 AND {OPEN_MATCH}
                                   AND s.first_seen_at < e.first_seen_at"
                            ),
                            params![name, run, lo, hi, t],
                        )?;
                    }
                    added += self.c.execute(
                        &format!(
                            "INSERT INTO feed_entries(feed_id, rule_type, key, kind, flags, value_json, raw, line_no,
                                first_run, last_seen_run, last_seen_at, first_seen_at, ip_first, ip_last)
                             SELECT ?1, s.rule_type, s.key, s.kind, s.flags, s.value_json, s.raw, s.line_no,
                                ?2, ?2, ?6, s.first_seen_at, s.ip_first, s.ip_last
                             FROM stage.stage s
                             WHERE s.id BETWEEN ?3 AND ?4 AND s.rule_type = ?5
                               AND NOT EXISTS (SELECT 1 FROM feed_entries e WHERE {OPEN_MATCH})
                             ORDER BY s.id"
                        ),
                        params![name, run, lo, hi, t, now],
                    )? as u64;
                    Ok(())
                })?;
                if t == "dns" && ci == chunks / 2 {
                    crash_if(CrashPoint::IngestMid);
                }
            }
        }
        // The close pass: pages of the feed's open entries in index order; the ones the run does
        // not list are closed (replace) or marked dropped (aggregate).
        {
            for t in RT_NAMES {
                let mut cur: (String, String, i64, String) =
                    (String::new(), String::new(), -1, String::new());
                loop {
                    let end: Option<(String, String, i64, String)> = self
                        .c
                        .query_row(
                            "SELECT key, kind, flags, value_json FROM feed_entries INDEXED BY feed_entries_open
                             WHERE feed_id = ?1 AND rule_type = ?2 AND removed_run IS NULL
                               AND (key, kind, flags, value_json) > (?3, ?4, ?5, ?6)
                             ORDER BY key, kind, flags, value_json LIMIT 1 OFFSET ?7",
                            params![name, t, cur.0, cur.1, cur.2, cur.3, chunk_rows() - 1],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                        )
                        .optional()?;
                    let hi = end
                        .clone()
                        .unwrap_or_else(|| ("\u{10ffff}".to_string(), String::new(), 0, String::new()));
                    let page = "e.feed_id = ?1 AND e.rule_type = ?2 AND e.removed_run IS NULL
                                AND (e.key, e.kind, e.flags, e.value_json) > (?3, ?4, ?5, ?6)
                                AND (e.key, e.kind, e.flags, e.value_json) <= (?7, ?8, ?9, ?10)
                                AND NOT EXISTS (SELECT 1 FROM stage.stage s WHERE s.rule_type = e.rule_type
                                    AND s.key = e.key AND s.kind = e.kind AND s.flags = e.flags
                                    AND s.value_json = e.value_json)";
                    self.txn(|| {
                        let with_run = params![name, t, cur.0, cur.1, cur.2, cur.3, hi.0, hi.1, hi.2, hi.3, run];
                        let with_now = params![name, t, cur.0, cur.1, cur.2, cur.3, hi.0, hi.1, hi.2, hi.3, now];
                        if feed.aggregate {
                            self.c.execute(
                                &format!(
                                    "INSERT OR IGNORE INTO feed_entry_undo(run_id, entry_id, prior_json)
                                     SELECT ?11, e.id, json_object('dropped', 1, 'dropped_at', e.dropped_at)
                                     FROM feed_entries e INDEXED BY feed_entries_open
                                     WHERE {page} AND e.dropped_at IS NULL"
                                ),
                                with_run,
                            )?;
                            dropped += self.c.execute(
                                &format!(
                                    "UPDATE feed_entries SET dropped_at = ?11 WHERE id IN
                                        (SELECT e.id FROM feed_entries e INDEXED BY feed_entries_open
                                         WHERE {page} AND e.dropped_at IS NULL)"
                                ),
                                with_now,
                            )? as u64;
                        } else {
                            removed += self.c.execute(
                                &format!(
                                    "UPDATE feed_entries SET removed_run = ?11 WHERE id IN
                                        (SELECT e.id FROM feed_entries e INDEXED BY feed_entries_open WHERE {page})"
                                ),
                                with_run,
                            )? as u64;
                        }
                        Ok(())
                    })?;
                    match end {
                        Some(e) => cur = e,
                        None => break,
                    }
                }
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
        self.txn(|| {
            self.c.execute(
                "UPDATE feeds SET head_run = ?2, open = ?3 WHERE id = ?1",
                params![f.id, run, open as i64],
            )?;
            self.c
                .execute("DELETE FROM feed_entry_undo WHERE run_id = ?1", [run])?;
            control::finish_run(&self.c, run, &serde_json::to_value(&out)?)
        })?;
        self.c.execute_batch("DROP TABLE IF EXISTS stage.stage")?;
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
        let mut out = Attribution {
            available: true,
            ..Attribution::default()
        };
        {
            let mut st = self.c.prepare_cached(
                "SELECT id, feed_id, rule_type, kind, flags, key, line_no, first_seen_at, raw, first_run, removed_run
                 FROM feed_entries WHERE key = ?1",
            )?;
            for k in name_keys(name) {
                let mut q = st.query([&k])?;
                while let Some(r) = q.next()? {
                    let feed = r.get_ref(1)?.as_str()?;
                    let Some(run) = ver.feed_runs.get(feed) else {
                        continue;
                    };
                    let run = *run as i64;
                    if r.get::<_, i64>(9)? > run || r.get::<_, Option<i64>>(10)?.is_some_and(|x| x <= run) {
                        continue;
                    }
                    out.rows.push(Self::attr_row(
                        feed,
                        r.get(0)?,
                        r.get_ref(2)?.as_str()?,
                        r.get_ref(3)?.as_str()?,
                        r.get(4)?,
                        r.get_ref(5)?.as_str()?,
                        r.get(6)?,
                        r.get_ref(7)?.as_str()?,
                        r.get_ref(8)?.as_str()?,
                    ));
                }
            }
        }
        for (feed, run) in &ver.feed_runs {
            let pk = (feed.clone(), *run);
            let n = match self.patterns.get(&pk) {
                Some(n) => *n,
                None => {
                    let n: i64 = self.c.query_row(
                        "SELECT count(*) FROM feed_entries WHERE feed_id = ?1 AND kind IN ('pattern', 'regex')
                           AND first_run <= ?2 AND (removed_run IS NULL OR removed_run > ?2)",
                        params![feed, *run as i64],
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
        let mut out = Attribution {
            available: true,
            ..Attribution::default()
        };
        let mut st = self.c.prepare_cached(
            "SELECT id, feed_id, rule_type, kind, flags, key, line_no, first_seen_at, raw, first_run, removed_run, ip_last
             FROM feed_entries WHERE rule_type = 'ip' AND ip_first = ?1",
        )?;
        for first in &firsts {
            let mut q = st.query([&first[..]])?;
            while let Some(r) = q.next()? {
                let feed = r.get_ref(1)?.as_str()?;
                let Some(run) = ver.feed_runs.get(feed) else {
                    continue;
                };
                let run = *run as i64;
                if r.get::<_, i64>(9)? > run || r.get::<_, Option<i64>>(10)?.is_some_and(|x| x <= run) {
                    continue;
                }
                if r.get_ref(11)?.as_blob()? < &addr[..] {
                    continue;
                }
                out.rows.push(Self::attr_row(
                    feed,
                    r.get(0)?,
                    r.get_ref(2)?.as_str()?,
                    r.get_ref(3)?.as_str()?,
                    r.get(4)?,
                    r.get_ref(5)?.as_str()?,
                    r.get(6)?,
                    r.get_ref(7)?.as_str()?,
                    r.get_ref(8)?.as_str()?,
                ));
            }
        }
        out.rows.sort();
        Ok(out)
    }

    fn browse(&mut self, feed: &str, page: Browse<'_>, limit: usize) -> Result<Vec<BrowseRow>> {
        let (after, q) = page.id_filter();
        let like = q.map(control::like_pattern);
        let sql = format!(
            "SELECT id, rule_type, kind, flags, key, raw, line_no, first_run, first_seen_at, dropped_at
             FROM feed_entries WHERE feed_id = ?1 AND removed_run IS NULL AND id > ?2 {}
             ORDER BY id LIMIT ?3",
            if like.is_some() {
                "AND raw LIKE ?4 ESCAPE '\\'"
            } else {
                "AND ?4 IS NULL"
            }
        );
        let mut st = self.c.prepare_cached(&sql)?;
        let rows = st
            .query_map(params![feed, after as i64, limit as i64, like], |r| {
                Ok(BrowseRow {
                    id: r.get::<_, i64>(0)? as u64,
                    rule_type: rt_of(r.get_ref(1)?.as_str()?),
                    kind: kind_of(r.get_ref(2)?.as_str()?),
                    flags: r.get(3)?,
                    key: r.get(4)?,
                    raw: r.get(5)?,
                    line_no: r.get::<_, Option<u32>>(6)?.unwrap_or(0),
                    first_run: r.get(7)?,
                    first_seen: ts_parse(r.get_ref(8)?.as_str()?),
                    dropped_at: r.get_ref(9)?.as_str_or_null()?.map_or(0, ts_parse),
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    fn export(&mut self, feed: &str, out: &mut dyn Write) -> Result<u64> {
        let mut st = self.c.prepare_cached(
            "SELECT raw FROM feed_entries WHERE feed_id = ?1 AND removed_run IS NULL ORDER BY first_seen_at, line_no, id",
        )?;
        let mut q = st.query([feed])?;
        let mut n = 0u64;
        while let Some(r) = q.next()? {
            out.write_all(r.get_ref(0)?.as_bytes()?)?;
            out.write_all(b"\n")?;
            n += 1;
        }
        Ok(n)
    }

    fn feed_digest(&mut self, feed: &str) -> Result<FeedDigest> {
        let mut acc = DigestAcc::default();
        let mut st = self.c.prepare_cached(
            "SELECT id, rule_type, kind, flags, key, value_json, line_no, first_seen_at, dropped_at, raw
             FROM feed_entries WHERE feed_id = ?1 AND removed_run IS NULL",
        )?;
        let mut q = st.query([feed])?;
        let mut pulled = 0u64;
        while let Some(r) = q.next()? {
            pulled += 1;
            if pulled.is_multiple_of(4096) {
                crate::progress::checkpoint()?;
            }
            acc.add(
                r.get::<_, i64>(0)? as u64,
                rt_of(r.get_ref(1)?.as_str()?),
                kind_of(r.get_ref(2)?.as_str()?),
                r.get(3)?,
                r.get_ref(4)?.as_str()?,
                r.get_ref(5)?.as_str()?,
                r.get::<_, Option<u32>>(6)?.unwrap_or(0),
                ts_parse(r.get_ref(7)?.as_str()?),
                r.get_ref(8)?.as_str_or_null()?.map_or(0, ts_parse),
                r.get_ref(9)?.as_str()?,
            );
        }
        let closed: i64 = self.c.query_row(
            "SELECT count(*) FROM feed_entries INDEXED BY feed_entries_lookup WHERE feed_id = ?1 AND removed_run IS NOT NULL",
            [feed],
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
        // History no retained version can see: closed entries of runs up to each feed's floor.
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
            rows += self.undo_run(*run)?;
        }
        self.txn(|| {
            for t in ["bundle_build_keys", "bundle_build_ops", "bundle_build_fresh"] {
                self.c.execute(&format!("DELETE FROM {t}"), [])?;
            }
            Ok(())
        })?;
        let blob_bytes = self.blobs.retain(&control::live_blobs(&self.c)?)?;
        Ok(json!({ "failed_runs": failed.len(), "rows_undone": rows, "blob_bytes_removed": blob_bytes }))
    }

    fn stats(&mut self) -> Result<serde_json::Value> {
        Ok(json!({ "dbstat": control::dbstat(&self.c) }))
    }

    fn long_reader(&mut self, feed: &str) -> Result<Box<dyn std::any::Any>> {
        let c = Connection::open(self.root.join("core.db"))?;
        c.execute_batch("BEGIN")?;
        let _: i64 = c.query_row(
            "SELECT count(*) FROM (SELECT 1 FROM feed_entries WHERE feed_id = ?1 LIMIT 10)",
            [feed],
            |r| r.get(0),
        )?;
        Ok(Box::new(c))
    }
}
