//! The file-backed key set against the SQL oracle (decision 0060 §8): random builds applied to
//! both, every read of the head and of each build compared, and the passes over the head that a
//! routine build makes counted.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use picket_bundle::Value;
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::shard_dir::{ShardDir, ShardEntry};
use picket_rules::compile::Part;
use rusqlite::{Connection, params};

use super::files::{prepare_on, walked_counts};
use super::sql::{self, SqlKeys};
use super::*;
use crate::compiler::build::PROVISIONAL;
use crate::store::fs::{Fs, FsRef, MemFs};
use crate::store::keys::KeyRegistry;
use crate::store::publish::{Decision, publish};

const B: &str = "bundle-x";
const IT: &str = "auto";
const IP_SHARDS: [&str; 4] = ["v4/1", "v4/10", "v4/200", "v6"];
const TIMES: [&str; 5] = [
    "2026-11-01T00:00:00.000000Z",
    "2026-11-05T10:00:00.123456Z",
    "2026-11-05T10:00:00Z",
    "2026-10-20T08:30:00.000001Z",
    "2026-11-09T23:59:59.999999Z",
];

/// A small deterministic generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn chance(&mut self, in_n: usize) -> bool {
        self.below(in_n) == 0
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

struct World {
    oracle: Connection,
    core: Connection,
    mem: MemFs,
    keys: Keys,
    _tmp: tempfile::TempDir,
    rng: Rng,
    hot: ShardDir,
    cold: ShardDir,
    next_shard: u32,
    seed: u64,
    universe: Vec<String>,
    /// Names only the builds of every key have, for a base much larger than a small build's delta.
    rest: Vec<String>,
    /// How often a fresh build splits the hot part (0: a few times).
    splits: usize,
    /// Commits that merged the deltas and kept the base.
    merges: usize,
    /// The hits stored so far.
    hits: u64,
    built: bool,
}

/// What a build does to its keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Fresh,
    Incremental,
    /// A few keys.
    Small,
    /// Every key compiled again (a definition change): the head's keys seeded.
    Full,
    /// Every cold key leaves the cold part.
    DropCold,
}

fn split(dir: &ShardDir, at: usize, next: &mut u32) -> (ShardDir, Option<u32>) {
    let mut entries: Vec<ShardEntry> = dir.entries().to_vec();
    let e = entries[at % entries.len()];
    if e.prefix_bits >= 8 {
        return (dir.clone(), None);
    }
    entries.retain(|x| *x != e);
    for bit in 0..2 {
        entries.push(ShardEntry {
            prefix: (e.prefix << 1) | bit,
            prefix_bits: e.prefix_bits + 1,
            shard: *next,
        });
        *next += 1;
    }
    (ShardDir::new(entries).unwrap(), Some(e.shard))
}

/// Limits that have a few keys spill.
fn small(bytes: usize, ip_runs: usize) -> SpillLimits {
    SpillLimits {
        changed_bytes: bytes,
        ops_bytes: bytes,
        ip_runs,
        rank_bytes: bytes,
    }
}

impl World {
    fn new(seed: u64) -> World {
        Self::with_limits(seed, SpillLimits::default())
    }

    fn with_limits(seed: u64, limits: SpillLimits) -> World {
        let mem = MemFs::new();
        mem.create_dir_all(Path::new("/d/staging")).unwrap();
        let fs: FsRef = Arc::new(mem.clone());
        let tmp = tempfile::tempdir().unwrap();
        let keys = Keys::new(KeyRegistry::new(fs, Path::new("/d")), tmp.path());
        keys.set_spill_limits(limits);
        let mut universe = Vec::new();
        for a in 0..12 {
            universe.push(format!("com.ex{a}"));
            for b in 0..6 {
                universe.push(format!("com.ex{a}.s{b}"));
                if b % 2 == 0 {
                    universe.push(format!("com.ex{a}.s{b}.deep"));
                }
            }
        }
        universe.push("org.other".into());
        universe.sort();
        World {
            oracle: sql::oracle_db(),
            core: crate::store::control::tests::db(),
            mem,
            keys,
            _tmp: tmp,
            rng: Rng(seed | 1),
            hot: ShardDir::single(0),
            cold: ShardDir::single(1),
            next_shard: 2,
            seed: bundle_hash_seed(B),
            universe,
            rest: Vec::new(),
            splits: 0,
            merges: 0,
            hits: 0,
            built: false,
        }
    }

    fn hash(&self, key: &str) -> KeyHash {
        KeyHash::of(self.seed, key.as_bytes())
    }

    fn sql_head(&self) -> SqlKeys<'_> {
        SqlKeys::new(&self.oracle, B, false)
    }

    /// Hits for some keys, in both databases alike; a few without their key.
    fn hit(&mut self) {
        for _ in 0..self.rng.below(6) {
            let key = self.rng.pick(&self.universe).clone();
            let at = *self.rng.pick(&TIMES);
            let named = !self.rng.chance(5);
            self.hits += 1;
            let h = self.hash(&key).0.to_be_bytes();
            for c in [&self.oracle, &self.core] {
                c.execute(
                    "INSERT OR REPLACE INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key, stored_seq)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![B, &h[..], at, named.then_some(key.as_str()), self.hits],
                )
                .unwrap();
            }
        }
    }

    fn random_rec(&mut self) -> (Part, u64, Option<String>, Option<String>) {
        let part = if self.rng.chance(3) { Part::Cold } else { Part::Hot };
        let value = *self
            .rng
            .pick(&[1u64, 2, 5, 256 | 3, 256 | 9, 256 | (7 << 20), 1 << 40]);
        let tier = match self.rng.below(5) {
            0 => None,
            1 => Some("hot".to_string()),
            2 => Some("cold".to_string()),
            3 => Some("lukewarm".to_string()),
            _ => Some(IT.to_string()),
        };
        let rank = (!self.rng.chance(3)).then(|| self.rng.pick(&TIMES).to_string());
        (part, value, tier, rank)
    }

    /// One build applied to both; every read compared before and after its commit.
    fn build(&mut self, kind: Kind) {
        let kind = if self.built { kind } else { Kind::Fresh };
        let fresh = kind == Kind::Fresh;
        self.hit();
        let prev_hot = self.hot.clone();
        let mut renumber_hot = Vec::new();
        if fresh {
            self.hot = ShardDir::single(0);
            self.next_shard = 2;
            let splits = match self.splits {
                0 => self.rng.below(4),
                n => n,
            };
            for _ in 0..splits {
                let at = self.rng.below(16.max(splits));
                self.hot = split(&self.hot, at, &mut self.next_shard).0;
            }
        } else if self.rng.chance(4) {
            let at = self.rng.below(16);
            let (dir, old) = split(&self.hot, at, &mut self.next_shard);
            self.hot = dir;
            renumber_hot.extend(old);
        }
        // The changed keys and their ops, as the key pass makes them.
        let changed: Vec<String> = match kind {
            Kind::Fresh | Kind::Full => {
                let all: BTreeSet<&String> = self.universe.iter().chain(&self.rest).collect();
                all.into_iter().cloned().collect()
            }
            Kind::DropCold => {
                let all = self.sql_head().scan("", 100_000).unwrap();
                all.into_iter()
                    .filter(|s| s.part == Part::Cold)
                    .map(|s| s.key)
                    .collect()
            }
            Kind::Incremental | Kind::Small => {
                let n = 1 + self.rng.below(if kind == Kind::Small { 3 } else { 25 });
                let mut v: BTreeSet<String> = BTreeSet::new();
                for _ in 0..n {
                    v.insert(self.rng.pick(&self.universe).clone());
                }
                v.into_iter().collect()
            }
        };
        let mut ops = Vec::new();
        for key in &changed {
            let old = if fresh {
                None
            } else {
                self.sql_head().get(key).unwrap()
            };
            let mut new = if self.rng.chance(4) {
                None
            } else {
                Some(self.random_rec())
            };
            if kind == Kind::DropCold
                && let Some(n) = new.as_mut()
            {
                n.0 = Part::Hot;
            }
            if fresh && new.is_none() && self.rng.chance(2) {
                new = Some(self.random_rec());
            }
            let hash = self.hash(key);
            let new_state = new.as_ref().map(|(part, value, _, _)| {
                let shard = if fresh {
                    PROVISIONAL + u32::from(hash.dir_index())
                } else {
                    match &old {
                        Some(o) if o.part == *part => o.shard,
                        _ => match part {
                            Part::Hot => prev_hot.shard_of(hash),
                            Part::Cold => self.cold.shard_of(hash),
                        },
                    }
                };
                (*part, shard, *value)
            });
            let old_state = old.as_ref().map(|o| (o.part, o.shard, o.value));
            let (tier, rank_at) = new
                .as_ref()
                .map(|n| (n.2.clone(), n.3.clone()))
                .unwrap_or((None, None));
            let meta_changed = old
                .as_ref()
                .is_some_and(|o| o.tier != tier || o.rank_at != rank_at);
            if old_state != new_state || meta_changed {
                ops.push(Op {
                    key: key.clone(),
                    hash128: hash.0.to_be_bytes(),
                    old: old_state,
                    new: new_state,
                    tier,
                    rank_at,
                });
            }
        }
        // Address runs of some shards.
        let mut staged: Vec<(IpShardId, Vec<Run>)> = Vec::new();
        let mut ip_changed = Vec::new();
        for s in IP_SHARDS {
            if !(fresh || self.rng.chance(3)) {
                continue;
            }
            let id: IpShardId = s.parse().unwrap();
            ip_changed.push(id);
            let mut runs = Vec::new();
            let mut at = 0u128;
            for _ in 0..self.rng.below(12) {
                at += 1 + self.rng.below(1000) as u128;
                let last = at + self.rng.below(50) as u128;
                runs.push(Run {
                    first: at,
                    last,
                    value: Value::from_stored(*self.rng.pick(&[1u64, 4, 256 | 2, 256 | 5])),
                });
                at = last + 1;
            }
            if !runs.is_empty() {
                staged.push((id, runs));
            }
        }

        let oracle = SqlKeys::new(&self.oracle, B, fresh);
        let kv = self.keys.build(&self.core, B, fresh);
        for (name, side) in [
            ("oracle", &oracle as &dyn BuildKeys),
            ("files", &kv as &dyn BuildKeys),
        ] {
            // A full build adds the feeds' keys and seeds the head's: here some are in both.
            let feeds: Vec<String> = if kind == Kind::Full {
                let head = self.sql_head();
                let listed = |(i, k): &(usize, &String)| i % 3 == 0 || !head.has(k).unwrap();
                let v = changed.iter().enumerate().filter(listed);
                v.map(|(_, k)| k.clone()).collect()
            } else {
                changed.clone()
            };
            side.add_changed(&feeds)
                .unwrap_or_else(|e| panic!("{name}: {e:#}"));
            side.write(&ops).unwrap();
            side.stage_ip_runs(&staged).unwrap();
        }
        // Seeds: the same keys join the changed keys on both sides (`compare_build` reads them).
        let seeds = match kind {
            Kind::Full => vec![Seed::All],
            Kind::Incremental if self.rng.chance(3) => {
                vec![Seed::Auto, Seed::ColdHitAfter(self.hits.saturating_sub(3))]
            }
            _ => Vec::new(),
        };
        for seed in seeds {
            oracle.seed(seed).unwrap();
            kv.seed(seed).unwrap();
        }
        if fresh {
            for part in [Part::Hot, Part::Cold] {
                let mut a = oracle.staged_counts(part).unwrap();
                let mut b = kv.staged_counts(part).unwrap();
                a.sort_unstable();
                b.sort_unstable();
                assert_eq!(a, b);
            }
            for (part, dir) in [(Part::Hot, self.hot.clone()), (Part::Cold, self.cold.clone())] {
                for e in dir.entries() {
                    let (lo, hi) = e.index_range().unwrap();
                    let (lo, hi) = (
                        i64::from(PROVISIONAL) + lo as i64,
                        i64::from(PROVISIONAL) + hi as i64,
                    );
                    oracle.renumber_staged(part, lo, hi, e.shard).unwrap();
                    kv.renumber_staged(part, lo, hi, e.shard).unwrap();
                }
            }
        }
        compare_build(&oracle, &kv, &self.universe, &prev_hot, &self.cold, &ip_changed);
        let cold_left = {
            let n: i64 = if fresh {
                self.oracle
                    .query_row(
                        "SELECT count(*) FROM bundle_build_fresh WHERE bundle_id = ?1 AND part = 'cold'",
                        [B],
                        |r| r.get(0),
                    )
                    .unwrap()
            } else {
                self.oracle
                    .query_row(
                        "SELECT (SELECT count(*) FROM bundle_keys k WHERE k.bundle_id = ?1 AND k.part = 'cold'
                           AND NOT EXISTS (SELECT 1 FROM bundle_build_ops o WHERE o.bundle_id = k.bundle_id AND o.key = k.key))
                         + (SELECT count(*) FROM bundle_build_ops WHERE bundle_id = ?1 AND new_part = 'cold')",
                        [B],
                        |r| r.get(0),
                    )
                    .unwrap()
            };
            n
        };
        // Its type may have a destructor: the borrow of `core` ends here.
        drop(kv);
        let drop_cold = cold_left == 0;
        let mut renumber = vec![(Part::Hot, self.hot.clone(), renumber_hot)];
        if !drop_cold {
            renumber.push((Part::Cold, self.cold.clone(), Vec::new()));
        }
        let plan = CommitPlan {
            bundle: B.into(),
            fresh,
            assembled: Some(Assembled {
                renumber,
                drop_cold,
                ip_changed,
            }),
        };
        let tx = self.oracle.transaction().unwrap();
        sql::commit(&tx, plan.clone()).unwrap();
        for t in [
            "bundle_build_keys",
            "bundle_build_ops",
            "bundle_build_fresh",
            "bundle_build_ip_runs",
        ] {
            tx.execute(&format!("DELETE FROM {t} WHERE bundle_id = ?1"), [B])
                .unwrap();
        }
        tx.commit().unwrap();
        let before = self.keys.registry().view(B);
        let prepared = prepare_on(&self.keys, &mut self.core, plan).unwrap();
        publish(&mut self.core, Vec::new(), |tx, swaps| {
            prepared.commit(tx)?.into_swaps(swaps);
            Ok(Decision::Publish(()))
        })
        .unwrap();
        let after = self.keys.registry().view(B);
        let base = |v: &KeySetView| v.keys.first().map(|f| f.path().to_path_buf());
        if base(&before) == base(&after) && after.keys.len() < before.keys.len() {
            assert_eq!((before.keys.len(), after.keys.len()), (files::MAX_DELTAS + 1, 2));
            self.merges += 1;
        }
        drop((before, after));
        assert!(
            self.keys.scratch.existing_work(B).is_none_or(|w| !w.has_sql_db()),
            "routine domain/IP builds must not open a SQLite WorkDb"
        );
        self.keys.end_build(B);
        self.built = true;
        self.compare_head();
    }

    fn compare_head(&self) {
        let oracle = self.sql_head();
        let kv = self.keys.head(&self.core, B);
        let view = self.keys.registry().view(B);
        assert_eq!(
            view.counts.hot + view.counts.cold,
            walked_counts(&view).hot + walked_counts(&view).cold
        );
        assert_eq!(
            view.counts.rich,
            walked_counts(&view).rich,
            "the rich counts are exact"
        );
        let row = crate::store::keys::row(&self.core, B).unwrap().unwrap();
        assert_eq!(row.counts, view.counts);
        assert!(view.keys.len() <= files::MAX_DELTAS + 1);
        for k in &self.universe {
            assert_eq!(oracle.get(k).unwrap(), kv.get(k).unwrap(), "get {k}");
            assert_eq!(oracle.has(k).unwrap(), kv.has(k).unwrap());
            for mask in [1u64, 256, u64::MAX] {
                assert_eq!(
                    oracle.any_below(k, mask).unwrap(),
                    kv.any_below(k, mask).unwrap(),
                    "below {k} {mask}"
                );
            }
        }
        assert_eq!(oracle.scan("", 100_000).unwrap(), kv.scan("", 100_000).unwrap());
        for (after, limit) in [("", 100_000), ("com.ex3", 7)] {
            assert_eq!(
                oracle.hashes(after, limit).unwrap(),
                kv.hashes(after, limit).unwrap()
            );
        }
        for after in ["com.ex3", "com.ex5.s2", "zzz", "a"] {
            assert_eq!(
                oracle.scan(after, 7).unwrap(),
                kv.scan(after, 7).unwrap(),
                "scan after {after}"
            );
        }
        for since in [0, self.hits.saturating_sub(3), self.hits] {
            assert_eq!(
                oracle.cold_hit_after(since).unwrap(),
                kv.cold_hit_after(since).unwrap()
            );
        }
        for s in IP_SHARDS {
            let id: IpShardId = s.parse().unwrap();
            assert_eq!(
                oracle.ip_runs(id).unwrap(),
                kv.ip_runs(id).unwrap(),
                "runs of {s}"
            );
        }
        let set = |v: Vec<(IpShardId, u64)>| -> BTreeSet<(String, u64)> {
            v.into_iter().map(|(s, v)| (s.to_string(), v)).collect()
        };
        assert_eq!(
            set(oracle.ip_rich_values().unwrap()),
            set(kv.ip_rich_values().unwrap())
        );
    }
}

fn sorted<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort();
    v
}

fn compare_build(
    oracle: &dyn BuildKeys,
    kv: &dyn BuildKeys,
    universe: &[String],
    prev_hot: &ShardDir,
    cold: &ShardDir,
    ip_changed: &[IpShardId],
) {
    assert_eq!(
        oracle.changed_after("", 100_000).unwrap(),
        kv.changed_after("", 100_000).unwrap()
    );
    assert_eq!(
        oracle.changed_after("com.ex4", 5).unwrap(),
        kv.changed_after("com.ex4", 5).unwrap()
    );
    for k in universe {
        assert_eq!(oracle.is_changed(k).unwrap(), kv.is_changed(k).unwrap());
        assert_eq!(oracle.kept(k).unwrap(), kv.kept(k).unwrap(), "kept {k}");
    }
    assert_eq!(
        sorted(oracle.changed_values(100_000).unwrap()),
        sorted(kv.changed_values(100_000).unwrap())
    );
    assert_eq!(oracle.touched().unwrap(), kv.touched().unwrap());
    let set = |v: Vec<u64>| -> BTreeSet<u64> { v.into_iter().collect() };
    assert_eq!(set(oracle.rich_values().unwrap()), set(kv.rich_values().unwrap()));
    assert_eq!(
        set(oracle.new_ip_rich_values().unwrap()),
        set(kv.new_ip_rich_values().unwrap())
    );
    for id in ip_changed {
        assert_eq!(oracle.new_ip_runs(*id).unwrap(), kv.new_ip_runs(*id).unwrap());
    }
    for mask in [1u64, 256, 256 | 3, u64::MAX] {
        assert_eq!(
            oracle.masked_changes(mask).unwrap(),
            kv.masked_changes(mask).unwrap(),
            "masked_changes {mask}"
        );
    }
    for (part, dir) in [(Part::Hot, prev_hot), (Part::Cold, cold)] {
        let a = oracle.op_counts(part).unwrap();
        let b = kv.op_counts(part).unwrap();
        assert_eq!(sorted(a.written), sorted(b.written));
        assert_eq!(sorted(a.added), sorted(b.added));
        assert_eq!(sorted(a.moved_in), sorted(b.moved_in));
        assert_eq!(sorted(a.left), sorted(b.left));
        let mut shards: Vec<u32> = dir.entries().iter().map(|e| e.shard).collect();
        shards.extend((0..256u32).map(|i| PROVISIONAL + i));
        let hashes = |side: &dyn BuildKeys| {
            let mut v = Vec::new();
            side.shard_hashes(part, &shards, &mut |s, h| v.push((s, h.0)))
                .unwrap();
            sorted(v)
        };
        assert_eq!(hashes(oracle), hashes(kv), "shard hashes of {part:?}");
        let keys_of = |side: &dyn BuildKeys, src: &[u32]| {
            let mut v: Vec<(String, u64)> = Vec::new();
            side.shard_keys(part, src, &mut |k, val| {
                v.push((k.to_string(), val));
                Ok(())
            })
            .unwrap();
            v
        };
        for e in dir.entries() {
            assert_eq!(
                keys_of(oracle, &[e.shard]),
                keys_of(kv, &[e.shard]),
                "keys of {part:?} {}",
                e.shard
            );
            assert_eq!(
                oracle.shard_changes(part, e.shard).unwrap(),
                kv.shard_changes(part, e.shard).unwrap()
            );
        }
        let all: Vec<u32> = dir.entries().iter().map(|e| e.shard).collect();
        // Exercise direct-walk path before prefetching, then prefetched spool path (including
        // duplicate source IDs to confirm deduplication).
        assert_eq!(keys_of(oracle, &all), keys_of(kv, &all));
        if !all.is_empty() {
            let mut dup_all = all.clone();
            dup_all.push(all[0]);
            kv.prefetch_bases(part, &dup_all).unwrap();
            assert_eq!(keys_of(oracle, &all), keys_of(kv, &dup_all));
            for s in &all {
                assert_eq!(
                    keys_of(oracle, &[*s]),
                    keys_of(kv, &[*s]),
                    "sorted keys of {part:?} {s}"
                );
            }
        }
    }
}

/// More rebuilt shards than one walk sorts, with names that move between the parts, go and come.
#[test]
fn many_rebuilt_shards_read_what_the_tables_read() {
    for seed in [5u64, 77] {
        let mut w = World::with_limits(seed, small(4096, 8));
        w.splits = 90;
        w.rest = (0..1200u64)
            .map(|i| format!("net.{:x}", i.wrapping_mul(0x9E37_79B9_7F4A_7C15)))
            .collect();
        w.build(Kind::Fresh);
        assert!(w.hot.entries().len() > 40, "{}", w.hot.entries().len());
        for kind in [Kind::Full, Kind::Incremental, Kind::DropCold, Kind::Full] {
            w.build(kind);
        }
    }
}

/// Many small builds over a large base: their deltas are merged and the base stays, and every read
/// gives what the tables give, for deleted names too, also from the files opened again.
#[test]
fn small_builds_merge_their_deltas_and_keep_the_base() {
    for seed in [11u64, 4_242] {
        let mut w = World::new(seed);
        w.rest = (0..1500u64)
            .map(|i| format!("net.{:x}", i.wrapping_mul(0x9E37_79B9_7F4A_7C15)))
            .collect();
        for i in 0..60 {
            w.build(match i {
                30 => Kind::DropCold,
                45 => Kind::Full,
                _ => Kind::Small,
            });
            let opened = KeyRegistry::new(w.keys.registry().fs().clone(), Path::new("/d"));
            assert!(crate::store::keys::load(&opened, &w.core).unwrap().is_empty());
            let opened = Keys::new(opened, w._tmp.path());
            assert_eq!(opened.head_rows(B).unwrap(), w.keys.head_rows(B).unwrap());
        }
        assert!(w.merges >= 4, "seed {seed}: {} merges", w.merges);
    }
}

/// A key's part and value.
type Placed = (Part, u64);

/// Small builds of one bundle beside a model of the names they leave.
struct Small {
    mem: MemFs,
    fs: FsRef,
    work_dir: tempfile::TempDir,
    core: Connection,
    keys: Keys,
    model: BTreeMap<String, Placed>,
}

/// The names [`a_merged_delta_keeps_its_deletions`] deletes and adds; the last isn't in the base.
const COMING_AND_GOING: [&str; 3] = ["com.cold", "com.hot", "com.late"];

impl Small {
    /// A base of `all`, whose file system counts its writes.
    fn new(all: &[(String, Option<Placed>)]) -> Small {
        use crate::store::fs::Op as FsOp;

        let mem = MemFs::new();
        mem.create_dir_all(Path::new("/d/staging")).unwrap();
        mem.count_only(&[
            FsOp::Create,
            FsOp::Write,
            FsOp::Sync,
            FsOp::Rename,
            FsOp::SyncDir,
            FsOp::Unlink,
        ]);
        let fs: FsRef = Arc::new(mem.clone());
        let work_dir = tempfile::tempdir().unwrap();
        let keys = Keys::new(KeyRegistry::new(fs.clone(), Path::new("/d")), work_dir.path());
        let mut s = Small {
            mem,
            fs,
            work_dir,
            core: crate::store::control::tests::db(),
            keys,
            model: BTreeMap::new(),
        };
        s.stage(true, all);
        for (part, to) in [(Part::Hot, 0), (Part::Cold, 1)] {
            s.keys
                .build(&s.core, B, true)
                .renumber_staged(part, i64::from(PROVISIONAL), i64::from(PROVISIONAL) + 256, to)
                .unwrap();
        }
        s.commit(true, false);
        s
    }

    fn plan(fresh: bool, drop_cold: bool) -> CommitPlan {
        CommitPlan {
            bundle: B.into(),
            fresh,
            assembled: Some(Assembled {
                renumber: vec![
                    (Part::Hot, ShardDir::single(0), Vec::new()),
                    (Part::Cold, ShardDir::single(1), Vec::new()),
                ],
                drop_cold,
                ip_changed: Vec::new(),
            }),
        }
    }

    /// Stages the changes, for a commit to follow.
    fn stage(&mut self, fresh: bool, changes: &[(String, Option<Placed>)]) {
        let mut ops = Vec::new();
        for (key, new) in changes {
            let h = KeyHash::of(bundle_hash_seed(B), key.as_bytes());
            let old = match new {
                Some(n) => self.model.insert(key.clone(), *n),
                None => self.model.remove(key),
            };
            let shard = |p: Part| match fresh {
                true => PROVISIONAL + u32::from(h.dir_index()),
                false => u32::from(p == Part::Cold),
            };
            ops.push(Op {
                key: key.clone(),
                hash128: h.0.to_be_bytes(),
                old: old.map(|(p, v)| (p, shard(p), v)),
                new: new.map(|(p, v)| (p, shard(p), v)),
                tier: Some("auto".into()),
                rank_at: None,
            });
        }
        ops.sort_by(|a, b| a.key.cmp(&b.key));
        self.keys.build(&self.core, B, fresh).write(&ops).unwrap();
    }

    fn commit(&mut self, fresh: bool, drop_cold: bool) {
        let prepared = prepare_on(&self.keys, &mut self.core, Self::plan(fresh, drop_cold)).unwrap();
        publish(&mut self.core, Vec::new(), |tx, swaps| {
            prepared.commit(tx)?.into_swaps(swaps);
            Ok(Decision::Publish(()))
        })
        .unwrap();
        self.keys.end_build(B);
    }

    fn view(&self) -> Arc<KeySetView> {
        self.keys.registry().view(B)
    }

    /// The base's row.
    fn base_row(&self) -> crate::store::keys::FileRow {
        let row = crate::store::keys::row(&self.core, B).unwrap().unwrap();
        row.files[0].clone()
    }

    /// Compares every name with the model, from the open files and from those a start opens.
    fn check(&self) {
        let opened = KeyRegistry::new(self.fs.clone(), Path::new("/d"));
        assert!(crate::store::keys::load(&opened, &self.core).unwrap().is_empty());
        for reg in [self.keys.registry().clone(), opened] {
            let view = reg.view(B);
            let rows = Keys::new(reg, self.work_dir.path()).head_rows(B).unwrap();
            let rows: BTreeMap<String, Placed> = rows.into_iter().map(|r| (r.0, (r.1, r.2))).collect();
            assert_eq!(rows, self.model);
            assert_eq!(view.counts, walked_counts(&view));
            let mut lookup = view.lookup();
            for n in COMING_AND_GOING {
                let want = self.model.get(n).copied();
                assert_eq!(view.get(n).unwrap().map(|r| (r.part, r.value)), want, "{n}");
                assert_eq!(lookup.get(n).unwrap().map(|r| (r.part, r.value)), want, "{n}");
            }
        }
    }

    /// Fails each write of the staged commit in turn: every one leaves the files as they were. So
    /// does a commit written whole that never comes.
    fn fail_every_write(&mut self) {
        let on_disk = self.mem.files();
        for n in 0.. {
            self.mem.fail_at(n, crate::store::fs::Fault::Error);
            let done = prepare_on(&self.keys, &mut self.core, Self::plan(false, false)).map(drop);
            self.mem.heal();
            if done.is_ok() {
                // Also when the call was the removal of a temporary file, which a start sweeps.
                assert!(n > 5, "{n} calls");
                break;
            }
            let kept = |p: &&std::path::PathBuf| !p.to_string_lossy().contains("keyset-scratch");
            let files = self.mem.files();
            assert!(
                files.iter().filter(kept).eq(on_disk.iter().filter(kept)),
                "call {n}: {files:?}"
            );
        }
        let before = self.mem.files();
        drop(prepare_on(&self.keys, &mut self.core, Self::plan(false, false)).unwrap());
        assert_eq!(self.mem.files(), before);
        let placed = |p: &&std::path::PathBuf| p.starts_with("/d/bundles");
        assert!(before.iter().filter(placed).eq(on_disk.iter().filter(placed)));
    }

    /// Commits the staged build, which writes a new base alone.
    fn commit_new_base(&mut self, drop_cold: bool) {
        let base = self.base_row().file;
        self.commit(false, drop_cold);
        assert_eq!(self.view().keys.len(), 1);
        assert_ne!(self.base_row().file, base);
        self.check();
    }
}

/// A name deleted in one of the small deltas stays deleted once they are merged, can come back, and
/// can go again; hot and cold names, read from the files as they are and as a start opens them. A
/// merge that fails at any of its writes leaves the files as they were. A build that drops the cold names,
/// and one of many changes, write a new base.
#[test]
fn a_merged_delta_keeps_its_deletions() {
    let there = |p: Part, v: u64| Some((p, v));
    let name = |i: u64| format!("net.{:x}", i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let part = |i: u64| {
        if i.is_multiple_of(3) {
            Part::Cold
        } else {
            Part::Hot
        }
    };
    let mut all: Vec<_> = (0..3000).map(|i| (name(i), there(part(i), 1))).collect();
    all.push(("com.cold".into(), there(Part::Cold, 1)));
    all.push(("com.hot".into(), there(Part::Hot, 1)));
    let mut s = Small::new(&all);

    // What the small builds make of the three names; every build changes one more name.
    let gone = [None, None, None];
    let steps: BTreeMap<usize, [Option<Placed>; 3]> = [
        (0, [None, None, there(Part::Hot, 7)]),
        (3, gone),
        // After the first merge they come back, and change part.
        (
            10,
            [there(Part::Cold, 2), there(Part::Cold, 3), there(Part::Hot, 8)],
        ),
        (12, gone),
        // Two merges after they went, and the last time.
        (
            30,
            [there(Part::Hot, 4), there(Part::Hot, 5), there(Part::Cold, 6)],
        ),
        (33, gone),
    ]
    .into();
    // The base keeps its row, with the time the scrub read it.
    crate::store::keys::scrubbed(&s.core, B, &s.base_row().file, 1_234).unwrap();
    let base = s.base_row();
    assert_eq!(base.checked_at, Some(1_234));
    let mut merges = 0;
    for i in 0..44 {
        let mut changes = vec![(format!("org.n{i:02}"), there(Part::Hot, 1))];
        let step = COMING_AND_GOING.iter().zip(steps.get(&i).into_iter().flatten());
        let changed = step.filter(|(name, new)| new.is_some() || s.model.contains_key(**name));
        changes.extend(changed.map(|(name, new)| ((*name).to_string(), *new)));
        let files = s.view().keys.len();
        s.stage(false, &changes);
        if i == files::MAX_DELTAS {
            s.fail_every_write();
        }
        s.commit(false, false);
        assert_eq!(s.base_row(), base, "build {i}: the base stays");
        let view = s.view();
        if view.keys.len() < files {
            assert_eq!((files, view.keys.len()), (files::MAX_DELTAS + 1, 2));
            // In the fourth merge the names are back.
            assert_eq!(view.keys[1].meta().tombstones >= 2, merges != 3, "build {i}");
            merges += 1;
        }
        s.check();
    }
    assert_eq!(merges, 5);

    s.model.retain(|_, (p, _)| *p == Part::Hot);
    s.stage(false, &[("org.n00".into(), None)]);
    s.commit_new_base(true);

    let many = all.iter().filter(|a| a.1 == there(Part::Hot, 1)).take(800);
    let many: Vec<_> = many.map(|(k, _)| (k.clone(), there(Part::Hot, 2))).collect();
    s.stage(false, &many);
    s.commit_new_base(false);
}

/// The same random builds read the same from the files as from the tables, and the head ids the
/// edges get are what they were (tests/compiler/builds.rs keeps those).
#[test]
fn the_files_read_what_the_tables_read_after_every_build() {
    for seed in [7u64, 99, 1234, 80_001] {
        let mut w = World::new(seed);
        for i in 0..40 {
            let kind = match w.rng.below(10) {
                0 => Kind::Fresh,
                1 => Kind::Full,
                2 => Kind::DropCold,
                _ => Kind::Incremental,
            };
            w.build(kind);
            let _ = i;
        }
        // Every file a view does not name is gone (replaced files went with their last reader).
        let view = w.keys.registry().view(B);
        let named: BTreeSet<String> = view.files().map(|f| f.path().display().to_string()).collect();
        let on_disk: BTreeSet<String> = w
            .mem
            .files()
            .into_iter()
            .map(|p| p.display().to_string())
            .filter(|p| p.starts_with("/d/bundles/"))
            .collect();
        assert_eq!(named, on_disk, "seed {seed}");
        assert!(
            w.mem.files().iter().all(|p| !p.starts_with("/d/staging")),
            "staging is empty"
        );
        assert_eq!(w.keys.work_files(), 0);
    }
}

/// Lead review note 3: a routine incremental build reads the head through the files without
/// walking it, but for the merge that folds the deltas into a base now and then.
#[test]
fn a_routine_build_walks_the_head_a_bounded_number_of_times() {
    let mut w = World::new(5);
    w.build(Kind::Fresh);
    let reg = w.keys.registry().clone();
    let mut walks: BTreeMap<usize, u64> = BTreeMap::new();
    for i in 0..30 {
        // A routine build: a few keys, one shard, no split.
        let before = reg.passes();
        let key = w.universe[i % w.universe.len()].clone();
        let fresh = false;
        let ops = {
            let old = w.sql_head().get(&key).unwrap();
            let hash = w.hash(&key);
            vec![Op {
                key: key.clone(),
                hash128: hash.0.to_be_bytes(),
                old: old.as_ref().map(|o| (o.part, o.shard, o.value)),
                new: Some((Part::Hot, w.hot.shard_of(hash), 1 + i as u64)),
                tier: None,
                rank_at: None,
            }]
        };
        let shard = ops[0].new.map(|n| n.1).unwrap_or(0);
        {
            let kv = w.keys.build(&w.core, B, fresh);
            kv.add_changed(std::slice::from_ref(&key)).unwrap();
            kv.seed(Seed::ColdHitAfter(w.hits)).unwrap();
            kv.kept(&key).unwrap();
            kv.write(&ops).unwrap();
            kv.op_counts(Part::Hot).unwrap();
            kv.touched().unwrap();
            kv.shard_changes(Part::Hot, shard).unwrap();
            kv.rich_values().unwrap();
            kv.changed_values(100).unwrap();
            assert!(
                w.mem.files().iter().all(|p| !p.starts_with("/d/staging")),
                "routine incremental build {i} touched no scratch disk"
            );
            assert!(
                !w.keys.scratch.work_of(B).has_sql_db(),
                "routine incremental build {i} never opens WorkDb"
            );
        }
        let prepared = prepare_on(
            &w.keys,
            &mut w.core,
            CommitPlan {
                bundle: B.into(),
                fresh,
                // As the commit makes it: the cold part stays while it has keys.
                assembled: Some(Assembled {
                    renumber: vec![
                        (Part::Hot, w.hot.clone(), Vec::new()),
                        (Part::Cold, w.cold.clone(), Vec::new()),
                    ],
                    drop_cold: false,
                    ip_changed: Vec::new(),
                }),
            },
        )
        .unwrap();
        publish(&mut w.core, Vec::new(), |tx, swaps| {
            prepared.commit(tx)?.into_swaps(swaps);
            Ok(Decision::Publish(()))
        })
        .unwrap();
        w.keys.end_build(B);
        // The oracle follows, so the next op's old state is right.
        let o = SqlKeys::new(&w.oracle, B, false);
        o.write(&ops).unwrap();
        let tx = w.oracle.transaction().unwrap();
        sql::commit(
            &tx,
            CommitPlan {
                bundle: B.into(),
                fresh: false,
                assembled: None,
            },
        )
        .unwrap();
        tx.execute("DELETE FROM bundle_build_ops", []).unwrap();
        tx.commit().unwrap();
        // No walk, but for the merge that folds the deltas into a base.
        let merged = reg.view(B).keys.len() == 1;
        let n = reg.passes() - before;
        assert!(n <= u64::from(merged), "build {i}: {n} walks, merged {merged}");
        *walks.entry(usize::from(merged)).or_default() += 1;
    }
    assert!(walks.get(&0).copied().unwrap_or(0) > 0, "{walks:?}");
    w.compare_head();
}

/// Forced-spill differential test: tiny in-memory limits spill `ChangedKeys` and `OpStage` on
/// every build and exercise multi-shard `BaseSpools` prefetching, `masked_changes`, and zero
/// SQLite `WorkDb` creation across all build kinds.
#[test]
fn the_files_read_what_the_tables_read_when_scratch_spills() {
    for seed in [17u64, 4242] {
        let mut w = World::with_limits(seed, small(512, SpillLimits::default().ip_runs));
        // Split hot into ≥ 3 shards so `prefetch_bases` exercises compressed `BaseSpools`.
        for i in 0..25 {
            let kind = match i {
                0 => Kind::Fresh,
                1 => Kind::Full,
                2 => Kind::DropCold,
                _ => match w.rng.below(6) {
                    0 => Kind::Fresh,
                    1 => Kind::Full,
                    2 => Kind::DropCold,
                    _ => Kind::Incremental,
                },
            };
            w.build(kind);
        }
        assert!(
            w.mem.files().iter().all(|p| !p.starts_with("/d/staging")),
            "staging is empty after spilled builds"
        );
        assert_eq!(w.keys.work_files(), 0);
    }
}

/// ASCII ordering regression for `AncestorWindow`: `'-'` (0x2D) sorts before `'.'` (0x2E), so
/// `"com.a-b"` lies between `"com.a"` and `"com.a.sub"`. Verifies exact `kept()` parity against
/// `SqlKeys` across chunk boundaries during both fresh streaming writes and spilled op writes
/// (including tombstones suppressing old-head fallback).
#[test]
fn ancestor_window_matches_oracle_across_hyphen_and_chunk_boundaries() {
    let mem = MemFs::new();
    mem.create_dir_all(Path::new("/d/staging")).unwrap();
    let fs: FsRef = Arc::new(mem.clone());
    let tmp = tempfile::tempdir().unwrap();
    let keys = Keys::new(KeyRegistry::new(fs, Path::new("/d")), tmp.path());
    keys.set_spill_limits(small(256, SpillLimits::default().ip_runs));
    let mut oracle_conn = sql::oracle_db();
    let mut core = crate::store::control::tests::db();
    let seed = bundle_hash_seed(B);
    let deep = (0..18).map(|i| format!("l{i:02}")).collect::<Vec<_>>().join(".");
    let mut names = vec![
        "com.a".to_string(),
        "com.a-0".to_string(),
        "com.a-b".to_string(),
        "com.a-b-c".to_string(),
        "com.a-z".to_string(),
        "com.a.sub".to_string(),
        "com.a.sub-x".to_string(),
        "com.a.sub.deep".to_string(),
        "com.ab".to_string(),
        "com.b".to_string(),
        deep.clone(),
        format!("{deep}-dash"),
        format!("{deep}.leaf"),
    ];
    names.sort();

    // 1. Fresh build: stream key by key and check strict ancestors BEFORE sealing.
    let dir = ShardDir::single(0);
    {
        let oracle = SqlKeys::new(&oracle_conn, B, true);
        let kv = keys.build(&core, B, true);
        for (idx, k) in names.iter().enumerate() {
            let mut s = k.as_str();
            while let Some(dot) = s.rfind('.') {
                s = &s[..dot];
                assert_eq!(
                    oracle.kept(s).unwrap(),
                    kv.kept(s).unwrap(),
                    "fresh ancestor {s} of {k}"
                );
            }
            let h = KeyHash::of(seed, k.as_bytes());
            let op = Op {
                key: k.clone(),
                hash128: h.0.to_be_bytes(),
                old: None,
                // Leave `com.a-0` absent (pruned) to exercise negative window lookups.
                new: (k != "com.a-0").then_some((
                    Part::Hot,
                    PROVISIONAL + u32::from(h.dir_index()),
                    1 + idx as u64,
                )),
                tier: Some("hot".into()),
                rank_at: None,
            };
            oracle.write(std::slice::from_ref(&op)).unwrap();
            kv.write(std::slice::from_ref(&op)).unwrap();
        }
        oracle
            .renumber_staged(Part::Hot, i64::from(PROVISIONAL), i64::from(PROVISIONAL) + 256, 0)
            .unwrap();
        kv.renumber_staged(Part::Hot, i64::from(PROVISIONAL), i64::from(PROVISIONAL) + 256, 0)
            .unwrap();
    }
    let plan = CommitPlan {
        bundle: B.into(),
        fresh: true,
        assembled: Some(Assembled {
            renumber: vec![(Part::Hot, dir.clone(), Vec::new())],
            drop_cold: true,
            ip_changed: Vec::new(),
        }),
    };
    let tx = oracle_conn.transaction().unwrap();
    sql::commit(&tx, plan.clone()).unwrap();
    tx.execute("DELETE FROM bundle_build_fresh WHERE bundle_id = ?1", [B])
        .unwrap();
    tx.commit().unwrap();
    let prepared = prepare_on(&keys, &mut core, plan).unwrap();
    publish(&mut core, Vec::new(), |tx, swaps| {
        prepared.commit(tx)?.into_swaps(swaps);
        Ok(Decision::Publish(()))
    })
    .unwrap();
    keys.end_build(B);

    // 2. Non-fresh spilled op build: delete `com.a` (must suppress old-head fallback on `com.a.sub`
    //    even after intervening `com.a-b` spills `OpStage`), update `com.a-b`, leave `deep` untouched.
    {
        let oracle = SqlKeys::new(&oracle_conn, B, false);
        let kv = keys.build(&core, B, false);
        for (idx, k) in names.iter().enumerate() {
            let mut s = k.as_str();
            while let Some(dot) = s.rfind('.') {
                s = &s[..dot];
                assert_eq!(
                    oracle.kept(s).unwrap(),
                    kv.kept(s).unwrap(),
                    "op-stage ancestor {s} of {k}"
                );
            }
            let old = oracle.get(k).unwrap().map(|st| (st.part, st.shard, st.value));
            let new = if k == "com.a" {
                None // Tombstone: must hide old head for `com.a.sub`
            } else if k == &deep {
                continue; // Unchanged: must fall back to old head for `{deep}.leaf`
            } else {
                Some((Part::Hot, 0, 100 + idx as u64))
            };
            let h = KeyHash::of(seed, k.as_bytes());
            let op = Op {
                key: k.clone(),
                hash128: h.0.to_be_bytes(),
                old,
                new,
                tier: Some("hot".into()),
                rank_at: None,
            };
            oracle.write(std::slice::from_ref(&op)).unwrap();
            kv.write(std::slice::from_ref(&op)).unwrap();
        }
        // Arbitrary out-of-window lookups after writes must still match the oracle.
        for k in &names {
            assert_eq!(
                oracle.kept(k).unwrap(),
                kv.kept(k).unwrap(),
                "post-write kept {k}"
            );
        }
    }
    keys.end_build(B);
    assert!(
        mem.files().iter().all(|p| !p.starts_with("/d/staging")),
        "staging clean after end_build"
    );
}

/// Verifies `OpStage` upserts (`ON CONFLICT DO UPDATE` preserving original `old` while updating
/// `new`/`tier`/`rank_at`) across spilled runs, `release_changed` unlinking spilled changed-key
/// files early, `FreshStage` filtered commit when `drop_cold = true` with cold keys present, and
/// `IpRunsStage` delta-encoded spool spilling.
#[test]
fn op_upserts_release_changed_cold_drop_and_ip_spills_match_oracle() {
    let mem = MemFs::new();
    mem.create_dir_all(Path::new("/d/staging")).unwrap();
    let fs: FsRef = Arc::new(mem.clone());
    let tmp = tempfile::tempdir().unwrap();
    let keys = Keys::new(KeyRegistry::new(fs, Path::new("/d")), tmp.path());
    keys.set_spill_limits(small(256, SpillLimits::default().ip_runs));
    let mut oracle_conn = sql::oracle_db();
    let mut core = crate::store::control::tests::db();
    let seed = bundle_hash_seed(B);
    let dir = ShardDir::single(0);

    // 1. Fresh build with both hot and cold keys, committed with `drop_cold = true` (filtered path)
    //    and spilled `ChangedKeys` released via `release_changed`.
    let changed: Vec<String> = (0..40).map(|i| format!("com.k{i:03}")).collect();
    {
        let oracle = SqlKeys::new(&oracle_conn, B, true);
        let kv = keys.build(&core, B, true);
        assert_eq!(
            oracle.add_changed(&changed).unwrap(),
            kv.add_changed(&changed).unwrap()
        );
        assert!(
            mem.files()
                .iter()
                .any(|p| p.to_string_lossy().contains("keyset-scratch-keys")),
            "expected changed keys to spill under 256-byte cap"
        );
        let ops: Vec<Op> = changed
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let h = KeyHash::of(seed, k.as_bytes());
                let part = if i % 2 == 0 { Part::Hot } else { Part::Cold };
                Op {
                    key: k.clone(),
                    hash128: h.0.to_be_bytes(),
                    old: None,
                    new: Some((part, PROVISIONAL + u32::from(h.dir_index()), 1 + i as u64)),
                    tier: Some("hot".into()),
                    rank_at: None,
                }
            })
            .collect();
        oracle.write(&ops).unwrap();
        kv.write(&ops).unwrap();
        for p in [Part::Hot, Part::Cold] {
            oracle
                .renumber_staged(p, i64::from(PROVISIONAL), i64::from(PROVISIONAL) + 256, 0)
                .unwrap();
            kv.renumber_staged(p, i64::from(PROVISIONAL), i64::from(PROVISIONAL) + 256, 0)
                .unwrap();
        }
        kv.release_changed();
        assert!(
            mem.files()
                .iter()
                .all(|p| !p.to_string_lossy().contains("keyset-scratch-keys")),
            "release_changed must unlink spilled changed-key files immediately"
        );
    }
    let plan = CommitPlan {
        bundle: B.into(),
        fresh: true,
        assembled: Some(Assembled {
            renumber: vec![(Part::Hot, dir.clone(), Vec::new())],
            drop_cold: true,
            ip_changed: Vec::new(),
        }),
    };
    let tx = oracle_conn.transaction().unwrap();
    sql::commit(&tx, plan.clone()).unwrap();
    for t in ["bundle_build_keys", "bundle_build_fresh"] {
        tx.execute(&format!("DELETE FROM {t} WHERE bundle_id = ?1"), [B])
            .unwrap();
    }
    tx.commit().unwrap();
    let prepared = prepare_on(&keys, &mut core, plan).unwrap();
    publish(&mut core, Vec::new(), |tx, swaps| {
        prepared.commit(tx)?.into_swaps(swaps);
        Ok(Decision::Publish(()))
    })
    .unwrap();
    keys.end_build(B);
    assert_eq!(
        keys.head(&core, B).scan("", 100).unwrap().len(),
        20,
        "cold keys dropped on commit"
    );

    // 2. Non-fresh build with duplicate-key upserts spanning spilled OpStage runs.
    {
        let oracle = SqlKeys::new(&oracle_conn, B, false);
        let kv = keys.build(&core, B, false);
        let first_pass: Vec<Op> = changed
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let h = KeyHash::of(seed, k.as_bytes());
                let old = oracle.get(k).unwrap().map(|st| (st.part, st.shard, st.value));
                Op {
                    key: k.clone(),
                    hash128: h.0.to_be_bytes(),
                    old,
                    new: Some((Part::Hot, 0, 256 | (10 + i as u64))),
                    tier: Some("auto".into()),
                    rank_at: Some(TIMES[0].into()),
                }
            })
            .collect();
        oracle.write(&first_pass).unwrap();
        kv.write(&first_pass).unwrap();
        // Second write upserts several already-spilled keys (some deleted, some updated).
        let upserts: Vec<Op> = [0usize, 5, 10, 20, 39]
            .into_iter()
            .map(|i| {
                let k = &changed[i];
                let h = KeyHash::of(seed, k.as_bytes());
                Op {
                    key: k.clone(),
                    hash128: h.0.to_be_bytes(),
                    // Deliberately different `old`: SQL ON CONFLICT keeps the first write's `old`.
                    old: Some((Part::Cold, 99, 999)),
                    new: (i != 10).then_some((Part::Hot, 0, 500 + i as u64)),
                    tier: Some("hot".into()),
                    rank_at: None,
                }
            })
            .collect();
        oracle.write(&upserts).unwrap();
        kv.write(&upserts).unwrap();
        compare_build(&oracle, &kv, &changed, &dir, &dir, &[]);
    }
    // Commit the spilled upsert build on both sides and compare full KeyState (including `tier`
    // and `rank_at`) to ensure stale metadata never survives an upsert across spilled runs.
    let upsert_plan = CommitPlan {
        bundle: B.into(),
        fresh: false,
        assembled: None,
    };
    let tx = oracle_conn.transaction().unwrap();
    sql::commit(&tx, upsert_plan.clone()).unwrap();
    tx.execute("DELETE FROM bundle_build_ops WHERE bundle_id = ?1", [B])
        .unwrap();
    tx.commit().unwrap();
    let prepared = prepare_on(&keys, &mut core, upsert_plan).unwrap();
    publish(&mut core, Vec::new(), |tx, swaps| {
        prepared.commit(tx)?.into_swaps(swaps);
        Ok(Decision::Publish(()))
    })
    .unwrap();
    keys.end_build(B);
    {
        let oracle_head = SqlKeys::new(&oracle_conn, B, false);
        let kv_head = keys.head(&core, B);
        for k in &changed {
            assert_eq!(
                oracle_head.get(k).unwrap(),
                kv_head.get(k).unwrap(),
                "committed KeyState mismatch after spilled upsert for {k}"
            );
        }
        let k0 = kv_head.get(&changed[0]).unwrap().unwrap();
        assert_eq!(k0.tier.as_deref(), Some("hot"));
        assert_eq!(k0.rank_at, None);
        let k1 = kv_head.get(&changed[1]).unwrap().unwrap();
        assert_eq!(k1.tier.as_deref(), Some("auto"));
        assert_eq!(k1.rank_at.as_deref(), Some(TIMES[0]));
        assert!(kv_head.get(&changed[10]).unwrap().is_none());
    }

    // 3. Large IP shard stage (> 65,536 runs) exercises delta-encoded compressed IP run spooling.
    let v6_shard: IpShardId = "v6".parse().unwrap();
    let big_runs: Vec<Run> = (0u128..70_000)
        .map(|i| {
            let first = (0x2001_0db8u128 << 96) + (i * 100);
            Run {
                first,
                last: first + (i % 17),
                value: Value::from_stored(if i % 1000 == 0 { 256 | 7 } else { 1 }),
            }
        })
        .collect();
    {
        let kv = keys.build(&core, B, true);
        kv.stage_ip_runs(&[(v6_shard, big_runs.clone())]).unwrap();
        assert!(
            mem.files()
                .iter()
                .any(|p| p.to_string_lossy().contains("keyset-scratch-ip")),
            "expected >65,536 IP runs to spill to compressed spool"
        );
        assert_eq!(kv.new_ip_runs(v6_shard).unwrap(), big_runs);
        assert_eq!(kv.new_ip_rich_values().unwrap(), vec![256 | 7]);
    }
    keys.end_build(B);
    assert!(
        mem.files().iter().all(|p| !p.starts_with("/d/staging")),
        "staging clean after IP run spill cleanup"
    );
}

/// A fresh build reads the staged names once a window of shards that hold names. Empty shards,
/// which a bundle of names that start alike has, cost no read and don't drop the window.
#[test]
fn empty_shards_cost_a_fresh_build_no_scan() {
    let mem = MemFs::new();
    mem.create_dir_all(Path::new("/d/staging")).unwrap();
    let fs: FsRef = Arc::new(mem);
    let work_dir = tempfile::tempdir().unwrap();
    let core = crate::store::control::tests::db();
    let keys = Keys::new(KeyRegistry::new(fs, Path::new("/d")), work_dir.path());
    let seed = bundle_hash_seed(B);
    let dir = ShardDir::new(
        (0..=255u32)
            .map(|i| ShardEntry {
                prefix: i,
                prefix_bits: 8,
                shard: i + 1,
            })
            .collect(),
    )
    .unwrap();
    let kv = keys.build(&core, B, true);
    // One start a part: at most eight of its 256 shards hold names.
    let parts = [(Part::Cold, "com.cold"), (Part::Hot, "com.hot")];
    let mut want: BTreeMap<(usize, u32), Vec<String>> = BTreeMap::new();
    let mut ops = Vec::new();
    for (p, (part, start)) in parts.into_iter().enumerate() {
        for i in 0..200 {
            let key = format!("{start}{i:04}");
            let hash = KeyHash::of(seed, key.as_bytes());
            want.entry((p, dir.shard_of(hash))).or_default().push(key.clone());
            ops.push(Op {
                key,
                hash128: hash.0.to_be_bytes(),
                old: None,
                new: Some((part, PROVISIONAL + u32::from(hash.dir_index()), 1)),
                tier: None,
                rank_at: None,
            });
        }
    }
    kv.write(&ops).unwrap();
    assert!(want.len() >= 10, "names in several shards: {}", want.len());
    let mut got: BTreeMap<(usize, u32), Vec<String>> = BTreeMap::new();
    for (p, (part, _)) in parts.into_iter().enumerate() {
        for e in dir.entries() {
            let at = i64::from(PROVISIONAL) + i64::from(e.prefix);
            kv.renumber_staged(part, at, at + 1, e.shard).unwrap();
        }
        for e in dir.entries() {
            kv.shard_keys(part, &[e.shard], &mut |k, _| {
                got.entry((p, e.shard)).or_default().push(k.to_owned());
                Ok(())
            })
            .unwrap();
        }
    }
    assert_eq!(got, want);
    let (_, _, scans, _) = keys.scratch.work_of(B).test_counters();
    assert_eq!(scans, 2, "one scan a part");
}

#[test]
fn tiered_compaction_scan_counts_and_safety_guards() {
    use crate::store::fs::{Fault, Op as FsOp};

    let mem = MemFs::new();
    mem.create_dir_all(Path::new("/d/staging")).unwrap();
    let fs: FsRef = Arc::new(mem.clone());
    let work_dir = tempfile::tempdir().unwrap();
    let mut core = crate::store::control::tests::db();
    let reg = KeyRegistry::new(fs, Path::new("/d"));
    let keys = Keys::new(reg.clone(), work_dir.path());
    keys.set_spill_limits(small(512, 16));
    let seed = bundle_hash_seed(B);

    // 1. Tiered compaction write amplification stays sub-quadratic across 32 distinct flushes,
    // and sequential changed_after(cursor, 1) (like descendant expansion) matches every key.
    {
        let kv = keys.build(&core, B, false);
        let all_keys: Vec<String> = (0..1024usize).map(|i| format!("com.tier.k{i:04}")).collect();
        for chunk in all_keys.chunks(16) {
            kv.add_changed(chunk).unwrap();
        }
        // Step 1-by-1 using the cached forward cursor across spilled runs.
        let mut cursor = String::new();
        let mut stepped = Vec::new();
        loop {
            let batch = kv.changed_after(&cursor, 1).unwrap();
            let Some(k) = batch.keys.into_iter().next() else {
                break;
            };
            cursor = k.clone();
            stepped.push(k);
        }
        assert_eq!(stepped, all_keys);
        // Empty-string edge case: changed_after("", 1) must skip "" if ever stored.
        kv.add_changed(&[String::new()]).unwrap();
        assert_eq!(kv.changed_after("", 1).unwrap().keys, vec![all_keys[0].clone()]);

        let (changed_compacted, _, _, _) = keys.scratch.work_of(B).test_counters();
        assert!(changed_compacted > 0, "expected tiered compaction to run");
        // 1,024 keys is ~10-15 KiB compressed; O(log_4) compaction stays well under 80 KiB
        // (whereas quadratic rewrite of 32 flushes would exceed 180+ KiB).
        assert!(
            changed_compacted < 80 * 1024,
            "compaction wrote too many bytes ({changed_compacted}), possible quadratic rewrite"
        );
    }
    keys.end_build(B);

    // 2. FreshStage: rejects duplicate keys, scans in O(ceil(S/16)) passes across 32 shards,
    // and rejects a second prepare_on after fresh base consumption.
    let dir20 = ShardDir::new(
        (0..32u32)
            .map(|i| ShardEntry {
                prefix: i,
                prefix_bits: 5,
                shard: i,
            })
            .collect(),
    )
    .unwrap();
    {
        let kv = keys.build(&core, B, true);
        let ops: Vec<Op> = (0..400usize)
            .map(|i| {
                let k = format!("com.{i:04}.fresh20");
                let h = KeyHash::of(seed, k.as_bytes());
                Op {
                    key: k,
                    hash128: h.0.to_be_bytes(),
                    old: None,
                    new: Some((Part::Hot, PROVISIONAL + u32::from(h.dir_index()), 1)),
                    tier: None,
                    rank_at: None,
                }
            })
            .collect();
        kv.write(&ops).unwrap();
        // Duplicate fresh key must fail cleanly.
        assert!(
            kv.write(&ops[..1]).is_err(),
            "duplicate fresh key must be rejected"
        );
        for e in dir20.entries() {
            let (lo, hi) = e.index_range().unwrap();
            kv.renumber_staged(
                Part::Hot,
                i64::from(PROVISIONAL) + i64::try_from(lo).unwrap(),
                i64::from(PROVISIONAL) + i64::try_from(hi).unwrap(),
                e.shard,
            )
            .unwrap();
        }
        let mut total = 0usize;
        for e in dir20.entries() {
            kv.shard_keys(Part::Hot, &[e.shard], &mut |_, _| {
                total += 1;
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(total, 400);
        let (_, _, fresh_scans, _) = keys.scratch.work_of(B).test_counters();
        assert!(
            fresh_scans <= 3,
            "20 fresh shards must scan in O(ceil(20/16))=2 passes, took {fresh_scans}"
        );
    }
    let plan = CommitPlan {
        bundle: B.into(),
        fresh: true,
        assembled: Some(Assembled {
            renumber: vec![(Part::Hot, dir20.clone(), Vec::new())],
            drop_cold: true,
            ip_changed: Vec::new(),
        }),
    };
    let prepared = prepare_on(&keys, &mut core, plan.clone()).unwrap();
    // A second prepare on the same consumed FreshStage must error rather than publish empty.
    assert!(
        prepare_on(&keys, &mut core, plan).is_err(),
        "retrying prepare on consumed FreshStage must fail"
    );
    publish(&mut core, Vec::new(), |tx, swaps| {
        prepared.commit(tx)?.into_swaps(swaps);
        Ok(Decision::Publish(()))
    })
    .unwrap();
    keys.end_build(B);

    // 3. OpStage: 20 touched shards scan in O(ceil(20/16)) passes (not 20), rich_values handles
    // 2,000 distinct rich values cleanly, and BaseSpools EIO on staging never marks bundle damaged.
    {
        let kv = keys.build(&core, B, false);
        let mut ops = Vec::new();
        for i in 0..2000usize {
            let k = format!("com.{i:04}.op20");
            let h = KeyHash::of(seed, k.as_bytes());
            let s = dir20.shard_of(h);
            ops.push(Op {
                key: k,
                hash128: h.0.to_be_bytes(),
                old: None,
                new: Some((Part::Hot, s, 256 | ((i as u64 + 1) << 9))),
                tier: None,
                rank_at: None,
            });
        }
        let touched: BTreeSet<u32> = ops.iter().filter_map(|o| o.new).map(|n| n.1).collect();
        assert!(
            touched.len() > 16,
            "more than one window of shards: {}",
            touched.len()
        );
        kv.write(&ops).unwrap();
        assert_eq!(kv.rich_values().unwrap().len(), 2000);
        let mut changes_total = 0usize;
        for e in dir20.entries() {
            changes_total += kv.shard_changes(Part::Hot, e.shard).unwrap().len();
        }
        assert_eq!(changes_total, 2000);
        let (_, _, _, op_scans) = keys.scratch.work_of(B).test_counters();
        assert!(
            op_scans <= 3,
            "20 delta shards must scan OpStage in O(ceil(20/16))=2 passes, took {op_scans}"
        );

        // Inject EIO on staging spool creation during prefetch_bases: build fails WITHOUT
        // marking the healthy bundle key set damaged!
        mem.count_only(&[FsOp::Create]);
        mem.fail_at(0, Fault::Device);
        let err = kv.prefetch_bases(Part::Hot, &[0, 1, 2]).unwrap_err();
        mem.heal();
        assert!(
            !reg.is_damaged(B),
            "staging EIO in prefetch_bases must never mark healthy bundle damaged: {err:#}"
        );

        // Sorted once, the bases read their own shards' files alone, not the ops again.
        let shards: Vec<u32> = dir20.entries().iter().map(|e| e.shard).collect();
        kv.prefetch_bases(Part::Hot, &shards).unwrap();
        let held = |shards: &[u32]| {
            let mut n = 0;
            kv.shard_keys(Part::Hot, shards, &mut |_, _| {
                n += 1;
                Ok(())
            })
            .map(|()| n)
        };
        let in_all = held(&shards).unwrap();
        // An op written after the sorting shows.
        let mut later = ops[0].clone();
        later.new = later.new.map(|(part, shard, _)| (part, shard, 7));
        kv.write(&[later]).unwrap();
        let mut value = None;
        kv.shard_keys(Part::Hot, &shards, &mut |k, v| {
            value = value.or((k == ops[0].key).then_some(v));
            Ok(())
        })
        .unwrap();
        assert_eq!(value, Some(7));
        kv.prefetch_bases(Part::Hot, &shards).unwrap();
        for p in mem.files() {
            if p.to_string_lossy().contains("keyset-scratch-ops") {
                // Every block: a lookup above keeps one in memory.
                let mut bytes = mem.read(&p).unwrap();
                bytes[8..].iter_mut().step_by(256).for_each(|b| *b ^= 0xff);
                mem.overwrite(&p, &bytes);
            }
        }
        let one_by_one: usize = shards.iter().map(|s| held(&[*s]).unwrap()).sum();
        assert_eq!(one_by_one, in_all);
        assert!(one_by_one >= 2000, "{one_by_one}");
        // Ops written after it are not left out: the keys are merged again.
        kv.write(&ops[..1]).unwrap_or(());
        assert!(held(&shards).is_err(), "the damaged ops are read again");
    }
    keys.end_build(B);

    // 4. IpRunsStage streaming spill + merge across ::/0 (0..=u128::MAX) and overwriting batch.
    {
        let kv = keys.build(&core, B, false);
        let v6: IpShardId = "v6".parse().unwrap();
        let mut batch1: Vec<Run> = (0u128..30)
            .map(|i| Run {
                first: i * 10,
                last: i * 10 + 5,
                value: Value::from_stored(if i == 0 { 256 | 3 } else { 1 }),
            })
            .collect();
        batch1.push(Run {
            first: 1000,
            last: u128::MAX,
            value: Value::from_stored(256 | 9),
        });
        kv.stage_ip_runs(&[(v6, batch1)]).unwrap();
        assert!(
            mem.files()
                .iter()
                .any(|p| p.to_string_lossy().contains("keyset-scratch-ip")),
            "expected IP runs above test limit 16 to spill"
        );
        // Second batch overwrites first=0 (replacing rich 256|3 with plain 2) and inserts first=5.
        let batch2 = vec![
            Run {
                first: 0,
                last: 2,
                value: Value::from_stored(2),
            },
            Run {
                first: 5,
                last: 7,
                value: Value::from_stored(256 | 11),
            },
        ];
        kv.stage_ip_runs(&[(v6, batch2)]).unwrap();
        let got = kv.new_ip_runs(v6).unwrap();
        assert_eq!(got.len(), 32);
        assert_eq!(
            got[0],
            Run {
                first: 0,
                last: 2,
                value: Value::from_stored(2)
            }
        );
        assert_eq!(
            got[1],
            Run {
                first: 5,
                last: 7,
                value: Value::from_stored(256 | 11)
            }
        );
        assert_eq!(got.last().unwrap().last, u128::MAX);
        assert_eq!(kv.new_ip_rich_values().unwrap(), vec![256 | 9, 256 | 11]);
    }
    keys.end_build(B);
}

/// Regression tests for Stage 3 edge cases:
/// 1. `FreshStage::kept` flushing the open writer must preserve duplicate rejection and keep open
///    runs bounded under alternating writes + out-of-window lookups.
/// 2. Zero-copy adoption of a sealed `FreshStage` base must verify its BLAKE3 before publishing so
///    a corrupt scratch file fails cleanly without marking or replacing the healthy head.
/// 3. `OpStage` and `IpRunsStage` rich-value tracking stays bounded in RAM and produces exact
///    sorted results via external sorting once `rich_limit` overflows.
#[test]
fn stage3_fresh_dup_after_flush_verify_and_rich_overflow() {
    let mem = MemFs::new();
    mem.create_dir_all(Path::new("/d/staging")).unwrap();
    let fs: FsRef = Arc::new(mem.clone());
    let work_dir = tempfile::tempdir().unwrap();
    let mut core = crate::store::control::tests::db();
    let reg = KeyRegistry::new(fs, Path::new("/d"));
    let keys = Keys::new(reg.clone(), work_dir.path());
    keys.set_spill_limits(small(512, 8));
    let seed = bundle_hash_seed(B);
    let dir = ShardDir::single(0);

    let make_fresh_op = |key: &str, value: u64| -> Op {
        let h = KeyHash::of(seed, key.as_bytes());
        Op {
            key: key.to_string(),
            hash128: h.0.to_be_bytes(),
            old: None,
            new: Some((Part::Hot, PROVISIONAL + u32::from(h.dir_index()), value)),
            tier: Some("hot".into()),
            rank_at: None,
        }
    };

    // 1. FreshStage: write -> out-of-window kept() flush -> duplicate write must fail;
    //    alternating writes + flushes must keep open runs capped (< MAX_OPEN_RUNS = 12).
    {
        let kv = keys.build(&core, B, true);
        kv.write(&[make_fresh_op("com.a", 1)]).unwrap();
        assert_eq!(kv.kept("aaa").unwrap(), None);
        assert!(
            kv.write(&[make_fresh_op("com.a", 2)]).is_err(),
            "duplicate fresh key after kept() flush must be rejected"
        );
        for i in 0..20u64 {
            let k = format!("com.b{i:02}");
            kv.write(&[make_fresh_op(&k, 10 + i)]).unwrap();
            assert_eq!(kv.kept("aaa").unwrap(), None);
            assert!(
                keys.scratch.work_of(B).fresh_run_count() < 12,
                "open fresh runs must stay capped by tiered compaction"
            );
        }
        assert_eq!(kv.kept("com.a").unwrap(), Some((Part::Hot, 1)));
        assert_eq!(kv.kept("com.b19").unwrap(), Some((Part::Hot, 29)));
    }
    keys.end_build(B);

    // 2. Commit a healthy initial head with rich values (for both corrupt-adopt & rich-overflow).
    let r0 = 256 | (1 << 9);
    let r1 = 256 | (2 << 9);
    let r2 = 256 | (3 << 9);
    {
        let kv = keys.build(&core, B, true);
        let init = vec![
            make_fresh_op("com.h0", r0),
            make_fresh_op("com.h1", r0),
            make_fresh_op("com.h2", r1),
            make_fresh_op("com.h3", r2),
        ];
        kv.write(&init).unwrap();
        kv.renumber_staged(Part::Hot, i64::from(PROVISIONAL), i64::from(PROVISIONAL) + 256, 0)
            .unwrap();
    }
    let commit_plan = CommitPlan {
        bundle: B.into(),
        fresh: true,
        assembled: Some(Assembled {
            renumber: vec![(Part::Hot, dir.clone(), Vec::new())],
            drop_cold: true,
            ip_changed: Vec::new(),
        }),
    };
    let prepared = prepare_on(&keys, &mut core, commit_plan.clone()).unwrap();
    publish(&mut core, Vec::new(), |tx, swaps| {
        prepared.commit(tx)?.into_swaps(swaps);
        Ok(Decision::Publish(()))
    })
    .unwrap();
    keys.end_build(B);

    // 3. Corrupt a byte in a sealed FreshStage file before zero-copy prepare_on:
    //    verify() must reject it without damaging or replacing the published head.
    {
        let kv = keys.build(&core, B, true);
        let ops: Vec<Op> = (0..20u64)
            .map(|i| make_fresh_op(&format!("com.corrupt.k{i:03}"), 1 + i))
            .collect();
        kv.write(&ops).unwrap();
        // Flush writer into a single sealed scratch base file under /d/staging.
        assert_eq!(kv.kept("aaa").unwrap(), None);
        let fresh_file = mem
            .files()
            .into_iter()
            .find(|p| p.to_string_lossy().contains("keyset-scratch-fresh"))
            .expect("expected sealed fresh scratch file");
        let mut bytes = mem.read(&fresh_file).unwrap();
        assert!(bytes.len() > 64);
        bytes[32] ^= 0xff;
        mem.overwrite(&fresh_file, &bytes);
    }
    let err = prepare_on(&keys, &mut core, commit_plan).unwrap_err();
    assert!(
        !reg.is_damaged(B),
        "corrupt fresh scratch file must never mark published head damaged: {err:#}"
    );
    keys.end_build(B);
    // Original head must still be completely intact.
    assert_eq!(keys.head(&core, B).scan("", 10).unwrap().len(), 4);

    // 4. OpStage & IpRunsStage rich-value overflow fallback with tiny rich_limit = 2.
    {
        let kv = keys.build(&core, B, false);
        keys.scratch.work_of(B).set_rich_limit(2);
        let make_inc = |key: &str, old: Option<u64>, new: Option<u64>| -> Op {
            let h = KeyHash::of(seed, key.as_bytes());
            Op {
                key: key.to_string(),
                hash128: h.0.to_be_bytes(),
                old: old.map(|v| (Part::Hot, 0, v)),
                new: new.map(|v| (Part::Hot, 0, v)),
                tier: Some("hot".into()),
                rank_at: None,
            }
        };
        // Delete 1 of 2 keys holding r0 (r0 survives), delete sole key holding r1 (r1 dropped),
        // leave r2 untouched (r2 survives), add 10 new rich values (r10..r19), and upsert r19->r20.
        let mut ops = vec![
            make_inc("com.h0", Some(r0), None),
            make_inc("com.h2", Some(r1), None),
        ];
        for i in 10u64..20 {
            ops.push(make_inc(&format!("com.new{i:02}"), None, Some(256 | (i << 9))));
        }
        kv.write(&ops).unwrap();
        kv.write(&[make_inc(
            "com.new19",
            Some(256 | (19 << 9)),
            Some(256 | (20 << 9)),
        )])
        .unwrap();
        assert!(
            keys.scratch.work_of(B).rich_overflowed().0,
            "expected OpStage rich tracking to overflow limit 2"
        );
        let mut expected = vec![r0, r2];
        for i in 10u64..19 {
            expected.push(256 | (i << 9));
        }
        expected.push(256 | (20 << 9));
        expected.sort_unstable();
        assert_eq!(kv.rich_values().unwrap(), expected);

        // IpRunsStage overflow across spilled runs + overwrite replacing one rich value with plain.
        let v6: IpShardId = "v6".parse().unwrap();
        let batch1: Vec<Run> = (0u128..12)
            .map(|i| Run {
                first: i * 10,
                last: i * 10 + 4,
                value: Value::from_stored(256 | (((i as u64) + 1) << 9)),
            })
            .collect();
        kv.stage_ip_runs(&[(v6, batch1)]).unwrap();
        // Replace first=0 (rich 1<<9) with plain value 1, and add duplicate of rich 2<<9.
        kv.stage_ip_runs(&[(
            v6,
            vec![
                Run {
                    first: 0,
                    last: 2,
                    value: Value::from_stored(1),
                },
                Run {
                    first: 200,
                    last: 205,
                    value: Value::from_stored(256 | (2 << 9)),
                },
            ],
        )])
        .unwrap();
        assert!(
            keys.scratch.work_of(B).rich_overflowed().1,
            "expected IpRunsStage rich tracking to overflow limit 2"
        );
        let expected_ip: Vec<u64> = (2u64..=12).map(|i| 256 | (i << 9)).collect();
        assert_eq!(kv.new_ip_rich_values().unwrap(), expected_ip);
    }
    keys.end_build(B);
}

/// A full build whose ops change most of the head: they go to one work file, and its commit
/// writes the new base without a delta before it. The base holds what the ops leave. A damaged work
/// file and a full disk fail the commit and leave the head as it was, not marked damaged.
#[test]
fn a_build_that_changes_most_keys_writes_one_work_file_and_one_base() {
    use crate::store::fs::Op as FsOp;

    let mem = MemFs::new();
    mem.create_dir_all(Path::new("/d/staging")).unwrap();
    let fs: FsRef = Arc::new(mem.clone());
    let work_dir = tempfile::tempdir().unwrap();
    let mut core = crate::store::control::tests::db();
    let reg = KeyRegistry::new(fs, Path::new("/d"));
    let keys = Keys::new(reg.clone(), work_dir.path());
    keys.set_spill_limits(small(512, 8));
    let names: Vec<String> = (0..300).map(|i| format!("com.k{i:04}")).collect();
    let head: Vec<(&str, u64)> = names[..200].iter().map(|k| (k.as_str(), 1)).collect();
    keys.put_head(B, &head).unwrap();
    let before = keys.head_rows(B).unwrap();
    let plan = CommitPlan {
        bundle: B.into(),
        fresh: false,
        assembled: Some(Assembled::default()),
    };
    // Every second key of the head goes or changes, and 100 keys are new.
    let ops: Vec<Op> = names
        .iter()
        .enumerate()
        .filter(|(i, _)| *i >= 200 || i % 2 == 0)
        .map(|(i, k)| Op {
            key: k.clone(),
            hash128: KeyHash::of(bundle_hash_seed(B), k.as_bytes()).0.to_be_bytes(),
            old: (i < 200).then_some((Part::Hot, 0, 1)),
            new: (i >= 200 || i % 4 == 0).then_some((Part::Hot, 0, 2)),
            tier: None,
            rank_at: None,
        })
        .collect();
    let work_files = |tag: &str| -> Vec<std::path::PathBuf> {
        let named = |p: &std::path::PathBuf| p.to_string_lossy().contains(tag);
        mem.files().into_iter().filter(named).collect()
    };
    let stage = |core: &rusqlite::Connection| {
        let kv = keys.build(core, B, false);
        kv.seed(Seed::All).unwrap();
        assert_eq!(kv.changed_after("", 1000).unwrap().keys, names[..200]);
        assert!(
            work_files("keyset-scratch-keys").is_empty(),
            "the head's keys stay there"
        );
        for chunk in ops.chunks(7) {
            kv.write(chunk).unwrap();
        }
        assert_eq!(work_files("keyset-scratch-ops").len(), 1);
        assert_eq!(kv.op_counts(Part::Hot).unwrap().written.len(), 1);
    };

    stage(&core);
    // A read ends the file, which is then damaged.
    let mut seen = 0;
    let work = keys.scratch.work_of(B);
    work.for_each_op(|_, _| {
        seen += 1;
        Ok(true)
    })
    .unwrap();
    assert_eq!(seen, ops.len());
    drop(work);
    let file = work_files("keyset-scratch-ops").remove(0);
    let mut bytes = mem.read(&file).unwrap();
    bytes[64] ^= 0xff;
    mem.overwrite(&file, &bytes);
    assert!(prepare_on(&keys, &mut core, plan.clone()).is_err());
    keys.end_build(B);

    // The disk is full once the work file is written: the base stops at its first block.
    stage(&core);
    keys.scratch.work_of(B).for_each_op(|_, _| Ok(false)).unwrap();
    mem.set_quota(Some(mem.used_bytes() + 64));
    assert!(prepare_on(&keys, &mut core, plan.clone()).is_err());
    let full: Vec<String> = mem
        .quota_failures()
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    assert!(full.iter().any(|p| p.starts_with("/d/staging/kv-")), "{full:?}");
    assert!(work_files("/staging/kv-").is_empty());
    mem.set_quota(None);
    keys.end_build(B);
    assert!(!reg.is_damaged(B));
    assert_eq!(keys.head_rows(B).unwrap(), before);
    assert!(work_files("keyset-scratch").is_empty());

    stage(&core);
    mem.count_only(&[FsOp::Create]);
    let creates = mem.calls();
    let prepared = prepare_on(&keys, &mut core, plan).unwrap();
    assert_eq!(mem.calls() - creates, 1, "the base alone");
    publish(&mut core, Vec::new(), |tx, swaps| {
        prepared.commit(tx)?.into_swaps(swaps);
        Ok(Decision::Publish(()))
    })
    .unwrap();
    keys.end_build(B);
    let want: Vec<(String, u64)> = names
        .iter()
        .enumerate()
        .filter(|(i, _)| *i >= 200 || i % 2 == 1 || i % 4 == 0)
        .map(|(i, k)| (k.clone(), if i < 200 && i % 2 == 1 { 1 } else { 2 }))
        .collect();
    let got: Vec<(String, u64)> = keys
        .head_rows(B)
        .unwrap()
        .into_iter()
        .map(|r| (r.0, r.2))
        .collect();
    assert_eq!(got, want);
    let view = reg.view(B);
    assert_eq!(view.counts, super::files::walked_counts(&view));
}

/// Verifies spilled-run key-range pruning and bounded resident Bloom filter RAM:
/// 1. `add_changed` across spilled runs loads zero Bloom filters.
/// 2. Probes under a tight filter budget keep resident filter RAM within the budget, and a zero
///    budget falls back to unfiltered index lookups with exact answers.
#[test]
fn spilled_runs_bound_resident_filter_memory() {
    let mem = MemFs::new();
    mem.create_dir_all(Path::new("/d/staging")).unwrap();
    let fs: FsRef = Arc::new(mem);
    let work_dir = tempfile::tempdir().unwrap();
    let core = crate::store::control::tests::db();
    let reg = KeyRegistry::new(fs, Path::new("/d"));
    let keys = Keys::new(reg, work_dir.path());
    keys.set_spill_limits(small(256, SpillLimits::default().ip_runs));
    let seed = bundle_hash_seed(B);

    // 1. Changed keys across spilled runs never load a single Bloom filter.
    {
        let kv = keys.build(&core, B, false);
        let sorted: Vec<String> = (0..400usize).map(|i| format!("com.sorted.{i:04}")).collect();
        for chunk in sorted.chunks(10) {
            kv.add_changed(chunk).unwrap();
        }
        assert_eq!(
            keys.scratch.work_of(B).loaded_filter_bytes().0,
            0,
            "add_changed must not load filters"
        );
        // Tight filter budget (128 bytes = 2 filter blocks): probing every key across all runs
        // must stay <= 128 bytes and still answer every lookup accurately.
        keys.scratch.work_of(B).set_filter_budget(128);
        for k in &sorted {
            assert!(kv.is_changed(k).unwrap());
            assert!(
                keys.scratch.work_of(B).loaded_filter_bytes().0 <= 128,
                "resident changed-run filters exceeded 128-byte cap"
            );
        }
        assert!(!kv.is_changed("com.sorted.9999").unwrap());

        // Zero filter budget forces unfiltered index lookups on OpStage without loading filters.
        keys.scratch.work_of(B).set_filter_budget(0);
        let ops: Vec<Op> = (0..200usize)
            .map(|i| {
                let k = format!("com.op.k{i:04}");
                let h = KeyHash::of(seed, k.as_bytes());
                Op {
                    key: k,
                    hash128: h.0.to_be_bytes(),
                    old: None,
                    new: Some((Part::Hot, 0, 1 + i as u64)),
                    tier: Some("hot".into()),
                    rank_at: None,
                }
            })
            .collect();
        kv.write(&ops).unwrap();
        for i in [0usize, 50, 125, 199] {
            let k = format!("com.op.k{i:04}");
            assert_eq!(kv.kept(&k).unwrap(), Some((Part::Hot, 1 + i as u64)));
        }
        assert_eq!(kv.kept("com.op.missing").unwrap(), None);
        assert_eq!(
            keys.scratch.work_of(B).loaded_filter_bytes().2,
            0,
            "zero filter budget must never load OpStage filters"
        );
    }
    keys.end_build(B);
}

/// Changed keys repeated across spilled runs whose key ranges overlap (#1727): every read gives each
/// key once, as the tables do, whether the runs' filters fit the budget together, only one does, or
/// none does. Asking for the same keys again reads nothing from disk: no run's filter is evicted
/// and reloaded for another's. Keys added between two pages, spilled ones among them, come in the
/// pages after.
#[test]
fn changed_keys_repeated_across_overlapping_runs_match_the_tables() {
    use crate::store::fs::Op as FsOp;

    let all: Vec<String> = (0..600usize).map(|i| format!("com.over.{i:04}")).collect();
    let absent: Vec<String> = all.iter().map(|k| format!("{k}-")).collect();
    // Lists of 200 keys that each span the whole range and share half with the next one.
    let list = |l: usize| -> Vec<String> {
        let of = |(i, k): (usize, &String)| (i % 6 == l % 6 || i % 6 == (l + 1) % 6).then(|| k.clone());
        all.iter().enumerate().filter_map(of).collect()
    };
    // Three runs of one list each (45 bytes a key), then runs merged from lists that come twice.
    for (lists, changed_bytes) in [(3usize, 200 * 45), (12, 5_000)] {
        // A list's filter is 256 bytes: the second budget holds one of the three.
        for budget in [0u64, 400, 4 << 20] {
            let mem = MemFs::new();
            mem.create_dir_all(Path::new("/d/staging")).unwrap();
            mem.count_only(&[FsOp::Read]);
            let fs: FsRef = Arc::new(mem.clone());
            let work_dir = tempfile::tempdir().unwrap();
            let core = crate::store::control::tests::db();
            let keys = Keys::new(KeyRegistry::new(fs, Path::new("/d")), work_dir.path());
            keys.set_spill_limits(small(changed_bytes, SpillLimits::default().ip_runs));
            let work = keys.scratch.work_of(B);
            work.set_filter_budget(budget);
            let oracle_conn = sql::oracle_db();
            let oracle = SqlKeys::new(&oracle_conn, B, false);
            // The head shares every third key with the lists and has keys of its own.
            let head: Vec<String> = all
                .iter()
                .enumerate()
                .flat_map(|(i, k)| {
                    (i % 3 == 0)
                        .then(|| k.clone())
                        .into_iter()
                        .chain([format!("{k}_")])
                })
                .collect();
            let recs: Vec<(&str, u64)> = head.iter().map(|k| (k.as_str(), 1)).collect();
            keys.put_head(B, &recs).unwrap();
            let kv = keys.build(&core, B, false);
            let add = |new: &[String]| {
                oracle.add_changed(new).unwrap();
                kv.add_changed(new).unwrap();
            };
            // Pages through the changed keys, adding `new` after the third page.
            let read = |page: usize, new: &[String]| {
                let mut after = String::new();
                for n in 0.. {
                    if n == 3 {
                        add(new);
                    }
                    let got = kv.changed_after(&after, page).unwrap();
                    assert_eq!(got, oracle.changed_after(&after, page).unwrap());
                    let Some(next) = got.next else { break };
                    after = next;
                }
            };
            for l in 0..lists {
                add(&list(l));
            }
            assert_eq!(work.loaded_filter_bytes().0, 0, "adding keys looks nothing up");
            for page in [1, 7, 10_000] {
                read(page, &[]);
            }
            assert_eq!(
                keys.work_rows(B, "bundle_build_keys").unwrap(),
                oracle.changed_after("", 10_000).unwrap().keys.len() as i64
            );

            let probe = |k: &String| {
                assert_eq!(kv.is_changed(k).unwrap(), oracle.is_changed(k).unwrap(), "{k}");
                assert!(work.loaded_filter_bytes().0 <= budget);
            };
            let unread = mem.calls();
            all.iter().chain(&absent).for_each(probe);
            assert_eq!(work.loaded_filter_bytes().0 > 0, budget > 0);
            let read_once = mem.calls();
            assert!(read_once > unread, "budget {budget}: the runs are on disk");
            all.iter().chain(&absent).for_each(probe);
            assert_eq!(
                mem.calls(),
                read_once,
                "budget {budget}: the runs were read again"
            );

            // New keys and spilled ones, enough to spill while the pages are read.
            let more: Vec<String> = all.iter().chain(&absent).cloned().collect();
            read(7, &more);
            assert_eq!(kv.changed_after("", 10_000).unwrap().keys, sorted(more));

            // The head's keys join, and a key is added between two pages.
            oracle.add_changed(&head).unwrap();
            kv.seed(Seed::All).unwrap();
            for page in [1, 7, 10_000] {
                read(page, &[format!("com.over.0500.{page}")]);
            }
            for k in all.iter().chain(&absent).chain(&head) {
                assert_eq!(kv.is_changed(k).unwrap(), oracle.is_changed(k).unwrap(), "{k}");
            }
            drop(kv);
            keys.end_build(B);
        }
    }
}

/// A re-rank's seed reads the head's auto keys in place: nothing is copied to a work file, the keys of
/// other tiers are no changed keys, and a page stops within a long stretch of them, to go on in the
/// next one. Keys added beside the seed come in order, and seeding every key takes in the others.
#[test]
fn a_seed_of_the_auto_keys_reads_them_in_place() {
    use super::work::HEAD_SKIP_MAX;

    let mem = MemFs::new();
    mem.create_dir_all(Path::new("/d/staging")).unwrap();
    let fs: FsRef = Arc::new(mem.clone());
    let work_dir = tempfile::tempdir().unwrap();
    let mut core = crate::store::control::tests::db();
    let keys = Keys::new(KeyRegistry::new(fs, Path::new("/d")), work_dir.path());
    // Room for the three keys added below, but not for a copy of the auto ones.
    keys.set_spill_limits(small(200, 8));
    let names: Vec<String> = (0..2 * HEAD_SKIP_MAX + 100)
        .map(|i| format!("com.k{i:06}"))
        .collect();
    let autos: Vec<usize> = (3..13).chain([2 * HEAD_SKIP_MAX + 50]).collect();
    let ops: Vec<Op> = names
        .iter()
        .enumerate()
        .map(|(i, k)| Op {
            key: k.clone(),
            hash128: KeyHash::of(bundle_hash_seed(B), k.as_bytes()).0.to_be_bytes(),
            old: None,
            new: Some((Part::Hot, 0, 1)),
            tier: match i {
                _ if autos.contains(&i) => Some(IT.into()),
                _ if i % 2 == 0 => Some("hot".into()),
                _ => None,
            },
            rank_at: None,
        })
        .collect();
    keys.build(&core, B, true).write(&ops).unwrap();
    let plan = CommitPlan {
        bundle: B.into(),
        fresh: true,
        assembled: Some(Assembled::default()),
    };
    let prepared = prepare_on(&keys, &mut core, plan).unwrap();
    publish(&mut core, Vec::new(), |tx, swaps| {
        prepared.commit(tx)?.into_swaps(swaps);
        Ok(Decision::Publish(()))
    })
    .unwrap();
    keys.end_build(B);

    let kv = keys.build(&core, B, false);
    // One key of the head that isn't auto, one that is, and one the head lacks.
    let added = [&names[20], &names[4], &format!("{}.new", names[30])].map(Clone::clone);
    kv.add_changed(&added).unwrap();
    kv.seed(Seed::Auto).unwrap();
    let auto_names = autos.iter().map(|i| names[*i].clone());
    let want = sorted(auto_names.chain([added[0].clone(), added[2].clone()]).collect());
    for limit in [1, 2, 1000] {
        let (mut got, mut after, mut empty) = (Vec::new(), Some(String::new()), 0);
        while let Some(at) = after {
            let page = kv.changed_after(&at, limit).unwrap();
            assert!(page.keys.len() <= limit);
            if let Some(next) = &page.next {
                let walked = names.iter().filter(|k| **k > at && *k <= next).count();
                assert!(walked <= HEAD_SKIP_MAX + limit, "{walked} keys in one page");
            }
            empty += usize::from(page.keys.is_empty());
            got.extend(page.keys);
            after = page.next;
        }
        assert_eq!(got, want, "pages of {limit}");
        assert!(empty > 0, "a page without a changed key isn't the last one");
    }
    for k in [&names[3], &names[4], &names[20], &added[2]] {
        assert!(kv.is_changed(k).unwrap(), "{k}");
    }
    for k in [&names[0], &names[13], &format!("{}.new", names[3])] {
        assert!(!kv.is_changed(k).unwrap(), "{k}");
    }
    assert_eq!(keys.work_rows(B, "bundle_build_keys").unwrap(), want.len() as i64);

    for seed in [Seed::All, Seed::Auto] {
        kv.seed(seed).unwrap();
        assert!(kv.is_changed(&names[0]).unwrap());
        assert_eq!(
            keys.work_rows(B, "bundle_build_keys").unwrap(),
            names.len() as i64 + 1
        );
    }
    assert!(mem.files().iter().all(|p| !p.starts_with("/d/staging")));
    drop(kv);
    keys.end_build(B);
}
