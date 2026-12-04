//! The key set as SQL tables, as it was before decision 0003's merge B. Two uses:
//!
//! - A build's work tables in its work file ([`super::scratch`]): [`SqlKeys::work`] answers the
//!   reads and writes that need only them (changed keys, ops, staged keys, new runs), and reads
//!   the head keys of the shards a build rebuilds from the rows staged beside them.
//! - The oracle the file-backed key set is compared with (tests): `SqlKeys::new` over
//!   `bundle_keys` and `bundle_ip_ranges` (`TABLES`) with the work tables in the same database.
//!   The same builds applied to both must read the same.

use std::collections::HashMap;

use anyhow::Result;
use picket_bundle::Value;
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::writer::KeyChange;
use picket_rules::compile::Part;
#[cfg(test)]
use rusqlite::Transaction;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};

use super::super::store::{parse_part, part_text};
#[cfg(test)]
use super::CommitPlan;
use super::{BuildKeys, KeySet, KeyState, Op, Scanned, Seed, ShardOps};

/// The oracle's head tables; the work tables are the work file's ([`super::scratch`]).
#[cfg(test)]
pub(crate) const TABLES: &str = r#"
CREATE TABLE bundle_keys (
    bundle_id TEXT NOT NULL,
    part TEXT NOT NULL,
    shard INTEGER NOT NULL,
    hash128 BLOB NOT NULL,
    key TEXT NOT NULL,
    value ANY,
    tier TEXT,
    rank_at TEXT
) STRICT;
CREATE INDEX bundle_keys_shard ON bundle_keys(bundle_id, part, shard, key);
CREATE INDEX bundle_keys_key ON bundle_keys(bundle_id, key);
CREATE TABLE bundle_ip_ranges (
    bundle_id TEXT NOT NULL,
    ip_shard TEXT NOT NULL,
    "first" BLOB NOT NULL,
    "last" BLOB NOT NULL,
    value ANY
) STRICT;
CREATE INDEX bundle_ip_ranges_first ON bundle_ip_ranges(bundle_id, ip_shard, "first");
"#;

#[cfg(test)]
/// A database for the oracle: the head tables, the work tables and `bundle_key_hits`.
pub(crate) fn oracle_db() -> Connection {
    let c = Connection::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
    c.execute_batch(TABLES).unwrap_or_else(|e| panic!("{e}"));
    c.execute_batch(super::scratch::SCHEMA)
        .unwrap_or_else(|e| panic!("{e}"));
    c.execute_batch(
        "CREATE TABLE bundle_key_hits (bundle_id TEXT NOT NULL, hash128 BLOB NOT NULL, last_hit_at TEXT NOT NULL,
           key TEXT, PRIMARY KEY (bundle_id, hash128)) STRICT, WITHOUT ROWID;",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    c
}

#[cfg(test)]
/// A build's commit over the tables: the build's keys become the head's.
pub(crate) fn commit(tx: &Transaction<'_>, plan: CommitPlan) -> Result<()> {
    let CommitPlan {
        bundle: b,
        fresh,
        assembled,
    } = plan;
    // Keys: a fresh build's staged keys replace the bundle's (README §2 Restarts: readers
    // never see a partial table); other builds apply their ops.
    if fresh {
        tx.execute("DELETE FROM bundle_keys WHERE bundle_id = ?1", [&b])?;
        tx.execute(
            "INSERT INTO bundle_keys(bundle_id, part, shard, hash128, key, value, tier, rank_at)
                 SELECT bundle_id, part, shard, hash128, key, value, tier, rank_at FROM bundle_build_fresh
                 WHERE bundle_id = ?1",
            [&b],
        )?;
        tx.execute("DELETE FROM bundle_ip_ranges WHERE bundle_id = ?1", [&b])?;
    } else {
        tx.execute(
                "DELETE FROM bundle_keys WHERE bundle_id = ?1 AND key IN (SELECT key FROM bundle_build_ops WHERE bundle_id = ?1)",
                [&b],
            )?;
        tx.execute(
                "INSERT INTO bundle_keys(bundle_id, part, shard, hash128, key, value, tier, rank_at)
                 SELECT bundle_id, new_part, new_shard, hash128, key, new_value, tier, rank_at FROM bundle_build_ops
                 WHERE bundle_id = ?1 AND new_part IS NOT NULL",
                [&b],
            )?;
    }
    let Some(a) = assembled else {
        return Ok(());
    };
    // Rows of split or merged shards take their new shard numbers.
    for (part, dir, shards) in &a.renumber {
        let pt = part_text(*part);
        for old in shards {
            let rows: Vec<(i64, Vec<u8>)> = {
                let mut st = tx.prepare_cached(
                        "SELECT rowid, hash128 FROM bundle_keys WHERE bundle_id = ?1 AND part = ?2 AND shard = ?3",
                    )?;
                st.query_map(params![b, pt, i64::from(*old)], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?
            };
            let mut up = tx.prepare_cached("UPDATE bundle_keys SET shard = ?1 WHERE rowid = ?2")?;
            for (rowid, h) in rows {
                up.execute(params![i64::from(dir.shard_of(hash_of(&h))), rowid])?;
            }
        }
    }
    // A part that is gone (an emptied cold part).
    if a.drop_cold {
        tx.execute(
            "DELETE FROM bundle_keys WHERE bundle_id = ?1 AND part = 'cold'",
            [&b],
        )?;
    }
    // Address runs of changed shards (the address pass left them in bundle_build_ip_runs).
    for id in &a.ip_changed {
        tx.execute(
            "DELETE FROM bundle_ip_ranges WHERE bundle_id = ?1 AND ip_shard = ?2",
            params![b, id.to_string()],
        )?;
        tx.execute(
            "INSERT INTO bundle_ip_ranges(bundle_id, ip_shard, \"first\", \"last\", value)
                 SELECT bundle_id, ip_shard, \"first\", \"last\", value FROM bundle_build_ip_runs
                 WHERE bundle_id = ?1 AND ip_shard = ?2",
            params![b, id.to_string()],
        )?;
    }
    Ok(())
}

/// The key set over `core.db`: one bundle's, through one connection.
pub(crate) struct SqlKeys<'c> {
    c: &'c Connection,
    bundle: &'c str,
    fresh: bool,
    /// The table of the head's keys: `bundle_keys` (the oracle), or a build's staged base keys.
    head: &'static str,
}

/// A stored hash (a hash of the wrong length reads as 0).
fn hash_of(b: &[u8]) -> KeyHash {
    KeyHash(<[u8; 16]>::try_from(b).map(u128::from_be_bytes).unwrap_or(0))
}

fn placeholders(n: usize, from: usize) -> String {
    (0..n)
        .map(|i| format!("?{}", from + i))
        .collect::<Vec<_>>()
        .join(", ")
}

fn stored_shard(s: i64) -> u32 {
    u32::try_from(s).unwrap_or(0)
}

/// (shard, count) rows of a GROUP BY.
fn shard_counts(st: &mut rusqlite::Statement<'_>, bundle: &str, part: &str) -> Result<Vec<(u32, i64)>> {
    let mut out = Vec::new();
    let mut rows = st.query(params![bundle, part])?;
    while let Some(r) = rows.next()? {
        out.push((stored_shard(r.get(0)?), r.get(1)?));
    }
    Ok(out)
}

/// The distinct stored values of a one-column statement.
fn values(st: &mut rusqlite::Statement<'_>, bundle: &str) -> Result<Vec<u64>> {
    let mut out = Vec::new();
    let mut rows = st.query([bundle])?;
    while let Some(r) = rows.next()? {
        out.push(r.get::<_, i64>(0)?.cast_unsigned());
    }
    Ok(out)
}

fn next_row(rows: &mut rusqlite::Rows<'_>) -> Result<Option<(String, u64)>> {
    Ok(match rows.next()? {
        Some(r) => Some((r.get(0)?, r.get::<_, i64>(1)?.cast_unsigned())),
        None => None,
    })
}

#[expect(
    clippy::type_complexity,
    reason = "one row's op, taken apart at once by its caller"
)]
fn next_op(rows: &mut rusqlite::Rows<'_>) -> Result<Option<(String, Option<(Part, u32, u64)>)>> {
    Ok(match rows.next()? {
        Some(r) => {
            let key: String = r.get(0)?;
            let p: Option<String> = r.get(1)?;
            let s: Option<i64> = r.get(2)?;
            let v: Option<i64> = r.get(3)?;
            let new = match (p.as_deref().and_then(parse_part), s, v) {
                (Some(p), Some(s), Some(v)) => Some((p, stored_shard(s), v.cast_unsigned())),
                _ => None,
            };
            Some((key, new))
        }
        None => None,
    })
}

impl<'c> SqlKeys<'c> {
    /// The oracle: the head in `bundle_keys`.
    #[cfg(test)]
    pub(crate) fn new(c: &'c Connection, bundle: &'c str, fresh: bool) -> SqlKeys<'c> {
        SqlKeys {
            c,
            bundle,
            fresh,
            head: "bundle_keys",
        }
    }

    /// A build's work tables in its work file `c`.
    pub(crate) fn work(c: &'c Connection, bundle: &'c str, fresh: bool) -> SqlKeys<'c> {
        SqlKeys {
            c,
            bundle,
            fresh,
            head: "bundle_build_base",
        }
    }
}

impl SqlKeys<'_> {
    /// The table a build's keys live in while it runs: a fresh build stages them in
    /// `bundle_build_fresh` until its commit swaps them in; other builds diff against
    /// `bundle_keys`.
    fn table(&self) -> &'static str {
        if self.fresh {
            "bundle_build_fresh"
        } else {
            self.head
        }
    }

    /// A key's state in `table` (`bundle_keys`, or a fresh build's staging table).
    pub(super) fn state_in(&self, table: &str, key: &str) -> Result<Option<KeyState>> {
        let mut st = self.c.prepare_cached(&format!(
            "SELECT part, shard, value, tier, rank_at FROM {table} WHERE bundle_id = ?1 AND key = ?2 LIMIT 1"
        ))?;
        let row = st
            .query_row(params![self.bundle, key], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })
            .optional()?;
        Ok(row.and_then(|(p, s, v, t, ra)| {
            Some(KeyState {
                part: parse_part(&p)?,
                shard: stored_shard(s),
                value: v.cast_unsigned(),
                tier: t,
                rank_at: ra,
            })
        }))
    }

    /// A key's new (part, value) the build computed, if any: `Some(None)` for a key that goes
    /// (or is pruned), `None` when the build has no op for it.
    pub(super) fn op_new(&self, key: &str) -> Result<Option<Option<(Part, u64)>>> {
        let mut st = self.c.prepare_cached(
            "SELECT new_part, new_value FROM bundle_build_ops WHERE bundle_id = ?1 AND key = ?2",
        )?;
        let row = st
            .query_row(params![self.bundle, key], |r| {
                Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<i64>>(1)?))
            })
            .optional()?;
        Ok(row.map(|(p, v)| match (p.as_deref().and_then(parse_part), v) {
            (Some(p), Some(v)) => Some((p, v.cast_unsigned())),
            _ => None,
        }))
    }

    /// The runs of one address shard in `table`, sorted.
    pub(super) fn runs_from(&self, table: &str, shard: IpShardId) -> Result<Vec<Run>> {
        let mut st = self.c.prepare_cached(&format!(
            "SELECT \"first\", \"last\", value FROM {table} WHERE bundle_id = ?1 AND ip_shard = ?2 ORDER BY \"first\""
        ))?;
        let mut out = Vec::new();
        let mut rows = st.query(params![self.bundle, shard.to_string()])?;
        while let Some(r) = rows.next()? {
            let f: Vec<u8> = r.get(0)?;
            let l: Vec<u8> = r.get(1)?;
            let v: i64 = r.get(2)?;
            let (Ok(f), Ok(l)) = (
                <[u8; 16]>::try_from(f.as_slice()),
                <[u8; 16]>::try_from(l.as_slice()),
            ) else {
                continue;
            };
            out.push(Run {
                first: u128::from_be_bytes(f),
                last: u128::from_be_bytes(l),
                value: Value::from_stored(v.cast_unsigned()),
            });
        }
        Ok(out)
    }
}

impl KeySet for SqlKeys<'_> {
    fn get(&self, key: &str) -> Result<Option<KeyState>> {
        self.state_in("bundle_keys", key)
    }

    fn has(&self, key: &str) -> Result<bool> {
        let mut st = self
            .c
            .prepare_cached("SELECT 1 FROM bundle_keys WHERE bundle_id = ?1 AND key = ?2 LIMIT 1")?;
        Ok(st.exists(params![self.bundle, key])?)
    }

    fn any_below(&self, key: &str, mask: u64) -> Result<bool> {
        let mut st = self.c.prepare_cached(
            "SELECT 1 FROM bundle_keys WHERE bundle_id = ?1 AND key > ?2 AND key < ?3 AND (value & ?4) <> 0 LIMIT 1",
        )?;
        Ok(st.exists(params![
            self.bundle,
            format!("{key}."),
            format!("{key}/"),
            mask.cast_signed()
        ])?)
    }

    fn scan(&self, after: &str, limit: usize) -> Result<Vec<Scanned>> {
        let mut st = self.c.prepare_cached(
            "SELECT k.key, k.part, k.tier, k.hash128,
                max(coalesce(h.last_hit_at, ''), coalesce(k.rank_at, ''))
             FROM bundle_keys k LEFT JOIN bundle_key_hits h ON h.bundle_id = k.bundle_id AND h.hash128 = k.hash128
             WHERE k.bundle_id = ?1 AND k.key > ?2 ORDER BY k.key LIMIT ?3",
        )?;
        let mut out = Vec::new();
        let mut rows = st.query(params![self.bundle, after, crate::util::sat_i64(limit)])?;
        while let Some(r) = rows.next()? {
            out.push(Scanned {
                key: r.get(0)?,
                // Every stored part is hot or cold.
                part: parse_part(&r.get::<_, String>(1)?).unwrap_or(Part::Cold),
                tier: r.get(2)?,
                hash128: r.get(3)?,
                rank: r.get(4)?,
            });
        }
        Ok(out)
    }

    fn fixed_hot(&self) -> Result<i64> {
        Ok(self.c.query_row(
            "SELECT count(*) FROM bundle_keys WHERE bundle_id = ?1 AND part = 'hot'
               AND coalesce(tier, 'hot') <> 'auto'",
            [self.bundle],
            |r| r.get(0),
        )?)
    }

    fn ranked_at(&self, before: &str, offset: i64) -> Result<Option<(String, Vec<u8>)>> {
        Ok(self
            .c
            .query_row(
                "SELECT max(coalesce(CASE WHEN h.last_hit_at < ?2 THEN h.last_hit_at END, ''), coalesce(k.rank_at, '')) AS r,
                        k.hash128
                 FROM bundle_keys k LEFT JOIN bundle_key_hits h ON h.bundle_id = k.bundle_id AND h.hash128 = k.hash128
                 WHERE k.bundle_id = ?1 AND k.tier = 'auto'
                 GROUP BY k.hash128
                 ORDER BY r DESC, k.hash128 LIMIT 1 OFFSET ?3",
                params![self.bundle, before, offset],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    fn rank_of(&self, key: &str, before: &str) -> Result<Option<String>> {
        let hash = KeyHash::of(bundle_hash_seed(self.bundle), key.as_bytes());
        Ok(self
            .c
            .query_row(
                "SELECT max(coalesce(CASE WHEN h.last_hit_at < ?3 THEN h.last_hit_at END, ''), coalesce(k.rank_at, ''))
                 FROM bundle_keys k LEFT JOIN bundle_key_hits h ON h.bundle_id = k.bundle_id AND h.hash128 = k.hash128
                 WHERE k.bundle_id = ?1 AND k.hash128 = ?2",
                params![self.bundle, &hash.0.to_be_bytes()[..], before],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    fn cold_hit_after(&self, since: &str) -> Result<bool> {
        Ok(self
            .c
            .query_row(
                "SELECT 1 FROM bundle_key_hits h JOIN bundle_keys k
                   ON k.bundle_id = h.bundle_id AND k.hash128 = h.hash128 AND k.tier = 'auto'
                 WHERE h.bundle_id = ?1 AND k.part = 'cold' AND h.last_hit_at > ?2 LIMIT 1",
                params![self.bundle, since],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    fn ip_runs(&self, shard: IpShardId) -> Result<Vec<Run>> {
        self.runs_from("bundle_ip_ranges", shard)
    }

    fn ip_rich_values(&self) -> Result<Vec<(IpShardId, u64)>> {
        let mut st = self.c.prepare(
            "SELECT DISTINCT value, ip_shard FROM bundle_ip_ranges WHERE bundle_id = ?1 AND (value & 256) <> 0",
        )?;
        let mut out = Vec::new();
        let mut rows = st.query([self.bundle])?;
        while let Some(r) = rows.next()? {
            if let Ok(shard) = r.get::<_, String>(1)?.parse::<IpShardId>() {
                out.push((shard, r.get::<_, i64>(0)?.cast_unsigned()));
            }
        }
        Ok(out)
    }
}

impl BuildKeys for SqlKeys<'_> {
    fn add_changed(&self, keys: &[String]) -> Result<usize> {
        let mut st = self
            .c
            .prepare_cached("INSERT OR IGNORE INTO bundle_build_keys(bundle_id, key) VALUES (?1, ?2)")?;
        let mut n = 0usize;
        for k in keys {
            n += st.execute(params![self.bundle, k])?;
        }
        Ok(n)
    }

    fn seed(&self, what: Seed<'_>) -> Result<usize> {
        Ok(match what {
            Seed::All => self.c.execute(
                "INSERT OR IGNORE INTO bundle_build_keys(bundle_id, key) SELECT bundle_id, key FROM bundle_keys WHERE bundle_id = ?1",
                [self.bundle],
            )?,
            Seed::Auto => self.c.execute(
                "INSERT OR IGNORE INTO bundle_build_keys(bundle_id, key)
                 SELECT bundle_id, key FROM bundle_keys WHERE bundle_id = ?1 AND tier = 'auto'",
                [self.bundle],
            )?,
            Seed::ColdHitAfter(since) => self.c.execute(
                "INSERT OR IGNORE INTO bundle_build_keys(bundle_id, key)
                 SELECT k.bundle_id, k.key FROM bundle_key_hits h JOIN bundle_keys k
                   ON k.bundle_id = h.bundle_id AND k.hash128 = h.hash128 AND k.tier = 'auto'
                 WHERE h.bundle_id = ?1 AND k.part = 'cold' AND h.last_hit_at > ?2",
                params![self.bundle, since],
            )?,
        })
    }

    fn changed_after(&self, after: &str, limit: usize) -> Result<Vec<String>> {
        let mut st = self.c.prepare_cached(
            "SELECT key FROM bundle_build_keys WHERE bundle_id = ?1 AND key > ?2 ORDER BY key LIMIT ?3",
        )?;
        let keys = st
            .query_map(params![self.bundle, after, crate::util::sat_i64(limit)], |r| {
                r.get(0)
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(keys)
    }

    fn is_changed(&self, key: &str) -> Result<bool> {
        let mut st = self
            .c
            .prepare_cached("SELECT 1 FROM bundle_build_keys WHERE bundle_id = ?1 AND key = ?2")?;
        Ok(st.exists(params![self.bundle, key])?)
    }

    fn write(&self, ops: &[Op]) -> Result<()> {
        if self.fresh {
            let mut st = self.c.prepare_cached(
                "INSERT INTO bundle_build_fresh(bundle_id, part, shard, hash128, key, value, tier, rank_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for o in ops {
                if let Some((p, s, v)) = o.new {
                    st.execute(params![
                        self.bundle,
                        part_text(p),
                        i64::from(s),
                        &o.hash128[..],
                        o.key,
                        v.cast_signed(),
                        o.tier,
                        o.rank_at
                    ])?;
                }
            }
            return Ok(());
        }
        let mut st = self.c.prepare_cached(
            "INSERT INTO bundle_build_ops(bundle_id, key, hash128, old_part, old_shard, old_value, new_part, new_shard,
                new_value, tier, rank_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(bundle_id, key) DO UPDATE SET new_part = excluded.new_part, new_shard = excluded.new_shard,
                new_value = excluded.new_value, tier = excluded.tier, rank_at = excluded.rank_at",
        )?;
        for o in ops {
            st.execute(params![
                self.bundle,
                o.key,
                &o.hash128[..],
                o.old.map(|x| part_text(x.0)),
                o.old.map(|x| i64::from(x.1)),
                o.old.map(|x| x.2.cast_signed()),
                o.new.map(|x| part_text(x.0)),
                o.new.map(|x| i64::from(x.1)),
                o.new.map(|x| x.2.cast_signed()),
                o.tier,
                o.rank_at,
            ])?;
        }
        Ok(())
    }

    fn kept(&self, key: &str) -> Result<Option<(Part, u64)>> {
        if !self.fresh
            && let Some(op) = self.op_new(key)?
        {
            return Ok(op);
        }
        Ok(self.state_in(self.table(), key)?.map(|s| (s.part, s.value)))
    }

    fn changed_values(&self, limit: usize) -> Result<Vec<String>> {
        let mut st = self.c.prepare(
            "SELECT key FROM bundle_build_ops WHERE bundle_id = ?1
               AND (old_part IS NOT new_part OR old_value IS NOT new_value) LIMIT ?2",
        )?;
        let keys = st
            .query_map(params![self.bundle, crate::util::sat_i64(limit)], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(keys)
    }

    fn staged_counts(&self, part: Part) -> Result<Vec<(i64, i64)>> {
        let mut st = self.c.prepare(
            "SELECT shard, count(*) FROM bundle_build_fresh WHERE bundle_id = ?1 AND part = ?2 GROUP BY shard",
        )?;
        let mut out = Vec::new();
        let mut rows = st.query(params![self.bundle, part_text(part)])?;
        while let Some(r) = rows.next()? {
            out.push((r.get(0)?, r.get(1)?));
        }
        Ok(out)
    }

    fn renumber_staged(&self, part: Part, from: i64, to: i64, shard: u32) -> Result<()> {
        self.c.execute(
            "UPDATE bundle_build_fresh SET shard = ?1 WHERE bundle_id = ?2 AND part = ?3 AND shard >= ?4 AND shard < ?5",
            params![i64::from(shard), self.bundle, part_text(part), from, to],
        )?;
        Ok(())
    }

    fn op_counts(&self, part: Part) -> Result<ShardOps> {
        let (b, pt) = (self.bundle, part_text(part));
        let mut st = self.c.prepare(
            "SELECT new_shard, count(*) FROM bundle_build_ops WHERE bundle_id = ?1 AND new_part = ?2
               AND NOT (old_part IS ?2 AND old_shard IS new_shard AND old_value IS new_value) GROUP BY new_shard",
        )?;
        let written = shard_counts(&mut st, b, pt)?;
        let mut st = self.c.prepare(
            "SELECT new_shard, count(*) FROM bundle_build_ops WHERE bundle_id = ?1 AND new_part = ?2
               AND old_part IS NULL GROUP BY new_shard",
        )?;
        let added = shard_counts(&mut st, b, pt)?;
        let mut st = self.c.prepare(
            "SELECT new_shard, count(*) FROM bundle_build_ops WHERE bundle_id = ?1 AND new_part = ?2
               AND old_part IS NOT NULL AND (old_part <> ?2 OR old_shard <> new_shard) GROUP BY new_shard",
        )?;
        let moved_in = shard_counts(&mut st, b, pt)?;
        let mut st = self.c.prepare(
            "SELECT old_shard, count(*) FROM bundle_build_ops WHERE bundle_id = ?1 AND old_part = ?2
               AND (new_part IS NULL OR new_part <> ?2 OR new_shard <> old_shard) GROUP BY old_shard",
        )?;
        let left = shard_counts(&mut st, b, pt)?;
        Ok(ShardOps {
            written,
            added,
            moved_in,
            left,
        })
    }

    fn touched(&self) -> Result<HashMap<(Part, u32), super::TouchedKeys>> {
        let mut st = self.c.prepare(
            "SELECT part, shard, count(*), sum(length(CAST(key AS BLOB))) FROM (
               SELECT old_part AS part, old_shard AS shard, key FROM bundle_build_ops WHERE bundle_id = ?1 AND old_part IS NOT NULL
               UNION SELECT new_part, new_shard, key FROM bundle_build_ops WHERE bundle_id = ?1 AND new_part IS NOT NULL)
             GROUP BY part, shard",
        )?;
        let mut out = HashMap::new();
        let mut rows = st.query([self.bundle])?;
        while let Some(r) = rows.next()? {
            if let Some(p) = parse_part(&r.get::<_, String>(0)?) {
                out.insert(
                    (p, stored_shard(r.get(1)?)),
                    super::TouchedKeys {
                        entries: crate::util::nonneg(r.get(2)?),
                        key_bytes: crate::util::nonneg(r.get(3)?),
                    },
                );
            }
        }
        Ok(out)
    }

    fn shard_hashes(&self, part: Part, shards: &[u32], f: &mut dyn FnMut(u32, KeyHash)) -> Result<()> {
        for &shard in shards {
            let (pt, s) = (part_text(part), i64::from(shard));
            let mut st = self.c.prepare_cached(
                "SELECT k.hash128 FROM bundle_keys k WHERE k.bundle_id = ?1 AND k.part = ?2 AND k.shard = ?3
                   AND NOT EXISTS (SELECT 1 FROM bundle_build_ops o WHERE o.bundle_id = k.bundle_id AND o.key = k.key)",
            )?;
            let mut rows = st.query(params![self.bundle, pt, s])?;
            while let Some(r) = rows.next()? {
                f(shard, hash_of(&r.get::<_, Vec<u8>>(0)?));
            }
            let mut st = self.c.prepare_cached(
                "SELECT hash128 FROM bundle_build_ops WHERE bundle_id = ?1 AND new_part = ?2 AND new_shard = ?3",
            )?;
            let mut rows = st.query(params![self.bundle, pt, s])?;
            while let Some(r) = rows.next()? {
                f(shard, hash_of(&r.get::<_, Vec<u8>>(0)?));
            }
        }
        Ok(())
    }

    fn prefetch_bases(&self, _part: Part, _sources: &[u32]) -> Result<()> {
        Ok(())
    }

    fn shard_keys(
        &self,
        part: Part,
        sources: &[u32],
        f: &mut dyn FnMut(&str, u64) -> Result<()>,
    ) -> Result<()> {
        let pt = part_text(part);
        let src: Vec<i64> = sources.iter().map(|s| i64::from(*s)).collect();
        let mut args: Vec<rusqlite::types::Value> =
            vec![self.bundle.to_string().into(), pt.to_string().into()];
        args.extend(src.iter().map(|s| rusqlite::types::Value::Integer(*s)));
        // A fresh build streams its staged keys (it has no ops).
        let mut st = self.c.prepare(&format!(
            "SELECT key, value FROM {} WHERE bundle_id = ?1 AND part = ?2 AND shard IN ({}) ORDER BY key",
            self.table(),
            placeholders(src.len(), 3)
        ))?;
        let mut ops_st = self.c.prepare(&format!(
            "SELECT key, new_part, new_shard, new_value FROM bundle_build_ops WHERE bundle_id = ?1
               AND ((old_part = ?2 AND old_shard IN ({p})) OR (new_part = ?2 AND new_shard IN ({p}))) ORDER BY key",
            p = placeholders(src.len(), 3)
        ))?;
        let mut rows = st.query(params_from_iter(args.iter()))?;
        let mut ops = ops_st.query(params_from_iter(args.iter()))?;
        let mut row = next_row(&mut rows)?;
        let mut op = next_op(&mut ops)?;
        // An op's key, when the op leaves it in one of the shards.
        let stays = |new: &Option<(Part, u32, u64)>| -> Option<u64> {
            new.filter(|(p, s, _)| *p == part && sources.contains(s))
                .map(|(_, _, v)| v)
        };
        loop {
            match (&row, &op) {
                (None, None) => break,
                (Some((rk, rv)), None) => {
                    f(rk, *rv)?;
                    row = next_row(&mut rows)?;
                }
                (None, Some((ok, onew))) => {
                    if let Some(v) = stays(onew) {
                        f(ok, v)?;
                    }
                    op = next_op(&mut ops)?;
                }
                (Some((rk, rv)), Some((ok, onew))) => {
                    if rk < ok {
                        f(rk, *rv)?;
                        row = next_row(&mut rows)?;
                    } else {
                        if let Some(v) = stays(onew) {
                            f(ok, v)?;
                        }
                        if rk == ok {
                            row = next_row(&mut rows)?;
                        }
                        op = next_op(&mut ops)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn shard_changes(&self, part: Part, shard: u32) -> Result<Vec<KeyChange>> {
        let pt = part_text(part);
        let mut st = self.c.prepare(
            "SELECT key, old_part, old_shard, old_value, new_part, new_shard, new_value FROM bundle_build_ops
             WHERE bundle_id = ?1 AND ((old_part = ?2 AND old_shard = ?3) OR (new_part = ?2 AND new_shard = ?3))
             ORDER BY key",
        )?;
        let mut out = Vec::new();
        let mut rows = st.query(params![self.bundle, pt, i64::from(shard)])?;
        while let Some(r) = rows.next()? {
            let key: String = r.get(0)?;
            let side = |p: Option<String>, sh: Option<i64>, v: Option<i64>| {
                (p.as_deref() == Some(pt) && sh == Some(i64::from(shard)))
                    .then(|| Value::from_stored(v.unwrap_or(0).cast_unsigned()))
            };
            let old = side(r.get(1)?, r.get(2)?, r.get(3)?);
            let new = side(r.get(4)?, r.get(5)?, r.get(6)?);
            if old != new {
                out.push(KeyChange {
                    key: key.into_bytes(),
                    old,
                    new,
                });
            }
        }
        Ok(out)
    }

    fn rich_values(&self) -> Result<Vec<u64>> {
        let mut st = self.c.prepare(&format!(
            "SELECT DISTINCT k.value FROM {} k WHERE k.bundle_id = ?1 AND (k.value & 256) <> 0
               AND NOT EXISTS (SELECT 1 FROM bundle_build_ops o WHERE o.bundle_id = k.bundle_id AND o.key = k.key)",
            self.table()
        ))?;
        let mut out = values(&mut st, self.bundle)?;
        let mut st = self.c.prepare(
            "SELECT DISTINCT new_value FROM bundle_build_ops WHERE bundle_id = ?1 AND new_value IS NOT NULL
               AND (new_value & 256) <> 0",
        )?;
        out.extend(values(&mut st, self.bundle)?);
        Ok(out)
    }

    fn stage_ip_runs(&self, shards: &[(IpShardId, Vec<Run>)]) -> Result<()> {
        let mut st = self.c.prepare_cached(
            "INSERT OR REPLACE INTO bundle_build_ip_runs(bundle_id, ip_shard, \"first\", \"last\", value)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for (id, runs) in shards {
            let sid = id.to_string();
            for r in runs {
                st.execute(params![
                    self.bundle,
                    sid,
                    &r.first.to_be_bytes()[..],
                    &r.last.to_be_bytes()[..],
                    r.value.0.cast_signed()
                ])?;
            }
        }
        Ok(())
    }

    fn new_ip_runs(&self, shard: IpShardId) -> Result<Vec<Run>> {
        self.runs_from("bundle_build_ip_runs", shard)
    }

    fn new_ip_rich_values(&self) -> Result<Vec<u64>> {
        let mut st = self.c.prepare(
            "SELECT DISTINCT value FROM bundle_build_ip_runs WHERE bundle_id = ?1 AND (value & 256) <> 0",
        )?;
        values(&mut st, self.bundle)
    }

    fn masked_changes(&self, mask: u64) -> Result<Vec<(String, Option<u64>)>> {
        let m = mask.cast_signed();
        let mut out = Vec::new();
        if self.fresh {
            let mut st = self.c.prepare(&format!(
                "SELECT key, value FROM {} WHERE bundle_id = ?1 AND (value & ?2) <> 0 ORDER BY key",
                self.table()
            ))?;
            let mut rows = st.query(params![self.bundle, m])?;
            while let Some(r) = rows.next()? {
                out.push((r.get(0)?, Some(r.get::<_, i64>(1)?.cast_unsigned())));
            }
            return Ok(out);
        }
        let mut st = self.c.prepare(
            "SELECT key, new_value FROM bundle_build_ops WHERE bundle_id = ?1
               AND ((coalesce(old_value, 0) & ?2) <> 0 OR (coalesce(new_value, 0) & ?2) <> 0) ORDER BY key",
        )?;
        let mut rows = st.query(params![self.bundle, m])?;
        while let Some(r) = rows.next()? {
            let new = r
                .get::<_, Option<i64>>(1)?
                .map(i64::cast_unsigned)
                .filter(|v| v & mask != 0);
            out.push((r.get(0)?, new));
        }
        Ok(out)
    }
}
