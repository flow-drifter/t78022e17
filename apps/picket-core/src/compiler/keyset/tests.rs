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
    built: bool,
}

/// What a build does to its keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Fresh,
    Incremental,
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

impl World {
    fn new(seed: u64) -> World {
        let mem = MemFs::new();
        mem.create_dir_all(Path::new("/d/staging")).unwrap();
        let fs: FsRef = Arc::new(mem.clone());
        let tmp = tempfile::tempdir().unwrap();
        let keys = Keys::new(KeyRegistry::new(fs, Path::new("/d")), tmp.path());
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
            let h = self.hash(&key).0.to_be_bytes();
            for c in [&self.oracle, &self.core] {
                c.execute(
                    "INSERT OR REPLACE INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key) VALUES (?1, ?2, ?3, ?4)",
                    params![B, &h[..], at, named.then_some(key.as_str())],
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
            for _ in 0..self.rng.below(4) {
                let at = self.rng.below(16);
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
            Kind::Fresh | Kind::Full => self.universe.clone(),
            Kind::DropCold => {
                let all = self.sql_head().scan("", 100_000).unwrap();
                all.into_iter()
                    .filter(|s| s.part == Part::Cold)
                    .map(|s| s.key)
                    .collect()
            }
            Kind::Incremental => {
                let n = 1 + self.rng.below(25);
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
            side.add_changed(&changed)
                .unwrap_or_else(|e| panic!("{name}: {e:#}"));
            side.write(&ops).unwrap();
            side.stage_ip_runs(&staged).unwrap();
        }
        // Seeds: the same keys join the changed keys on both sides.
        match kind {
            Kind::Full => assert_eq!(oracle.seed(Seed::All).unwrap(), kv.seed(Seed::All).unwrap()),
            Kind::Incremental if self.rng.chance(3) => {
                assert_eq!(oracle.seed(Seed::Auto).unwrap(), kv.seed(Seed::Auto).unwrap());
                let since = *self.rng.pick(&TIMES);
                assert_eq!(
                    oracle.seed(Seed::ColdHitAfter(since)).unwrap(),
                    kv.seed(Seed::ColdHitAfter(since)).unwrap()
                );
            }
            _ => {}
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
        let prepared = prepare_on(&self.keys, &mut self.core, plan).unwrap();
        publish(&mut self.core, Vec::new(), |tx, swaps| {
            prepared.commit(tx)?.into_swaps(swaps);
            Ok(Decision::Publish(()))
        })
        .unwrap();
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
            for before in ["2026-11-03T00:00:00.000000Z", "z"] {
                assert_eq!(
                    oracle.rank_of(k, before).unwrap(),
                    kv.rank_of(k, before).unwrap(),
                    "rank of {k}"
                );
            }
            for mask in [1u64, 256, u64::MAX] {
                assert_eq!(
                    oracle.any_below(k, mask).unwrap(),
                    kv.any_below(k, mask).unwrap(),
                    "below {k} {mask}"
                );
            }
        }
        assert_eq!(oracle.scan("", 100_000).unwrap(), kv.scan("", 100_000).unwrap());
        for after in ["com.ex3", "com.ex5.s2", "zzz", "a"] {
            assert_eq!(
                oracle.scan(after, 7).unwrap(),
                kv.scan(after, 7).unwrap(),
                "scan after {after}"
            );
        }
        assert_eq!(oracle.fixed_hot().unwrap(), kv.fixed_hot().unwrap());
        let its = oracle
            .scan("", 100_000)
            .unwrap()
            .iter()
            .filter(|s| s.tier.as_deref() == Some(IT))
            .count() as i64;
        for before in ["2026-11-03T00:00:00.000000Z", "z", ""] {
            for off in 0..=its {
                assert_eq!(
                    oracle.ranked_at(before, off).unwrap(),
                    kv.ranked_at(before, off).unwrap(),
                    "ranked {off} before {before}"
                );
            }
        }
        for since in ["", "2026-11-03T00:00:00.000000Z", "z"] {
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
        assert_eq!(keys_of(oracle, &all), keys_of(kv, &all));
    }
}

/// The same random builds read the same from the files as from the tables, and the head ids the
/// edges get are what they were (tests/compiler.rs keeps those).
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
            kv.seed(Seed::ColdHitAfter("2026-11-03T00:00:00.000000Z"))
                .unwrap();
            kv.kept(&key).unwrap();
            kv.write(&ops).unwrap();
            kv.op_counts(Part::Hot).unwrap();
            kv.touched().unwrap();
            kv.shard_changes(Part::Hot, shard).unwrap();
            kv.rich_values().unwrap();
            kv.changed_values(100).unwrap();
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
