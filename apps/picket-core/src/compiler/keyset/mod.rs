//! The key set (#161; decision 0003, and 0060 §2 and §8): the compiled keys of each bundle's
//! head with its address runs, and what a build keeps beside them while it runs. Everything that
//! reads or writes them asks here.
//!
//! | Part | What it is |
//! |---|---|
//! | [`KeySet`] | the head's compiled keys, addressed by key, and its address runs |
//! | [`BuildKeys`] | the head plus one build's operations: its changed keys, its ops (or a fresh build's staged keys) and the new runs of the address shards it changes |
//! | [`CommitPlan`], [`Prepared`] | the two-phase write that makes a build's keys the head's |
//!
//! The head is in key-set files ([`crate::store::keys`], merge B): a base, the deltas after it
//! and the address runs, named by the bundle's `bundle_store` row, read through the view the
//! registry holds. A build's work lives in its per-build [`work::BuildWork`] ([`scratch`]), with
//! bounded-RAM file-backed staging and a lazily opened SQLite work file for `ipfold` and `tier`;
//! the reads that join the head with the work walk the head in key order beside an ordered read of
//! the work, once for every shard they need ([`files`]).
//!
//! The reads that rank keys join the head with the hits (`bundle_key_hits`, which stays in
//! `core.db`): they need no build, so they are [`KeySet`]'s and read through the connection of
//! the step that asks.
//!
//! [`Keys::prepare`] writes a commit's files before its transaction: a delta of the ops (or a
//! fresh build's base, or a base merged from the files and the ops once the deltas are more than
//! [`files::MAX_DELTAS`] or a quarter of the base), and the address runs when a shard of them
//! changed. [`Prepared::commit`] names them in the transaction, and [`Staged::into_swaps`] hands
//! the publication the view to swap once it committed.

mod files;
pub mod scratch;
#[cfg(test)]
pub(crate) mod sql;
#[cfg(test)]
mod tests;
mod work;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use picket_bundle::hash::KeyHash;
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::shard_dir::ShardDir;
use picket_bundle::writer::KeyChange;
use picket_rules::compile::Part;
use rusqlite::{Connection, Transaction};

use crate::store::control::Placed;
use crate::store::keys::{KeyRegistry, KeySetView, StoreRow};

pub use files::Staged;
use scratch::{Scratch, WorkDb};

/// A key's compiled state in the head: where it is, its value, and the placement kept beside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyState {
    pub part: Part,
    pub shard: u32,
    pub value: u64,
    pub tier: Option<String>,
    pub rank_at: Option<String>,
}

/// One key of a [`KeySet::scan`]: its placement and its rank.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scanned {
    pub key: String,
    pub part: Part,
    pub tier: Option<String>,
    /// The key's 128-bit hash, big-endian (hits are stored by it).
    pub hash128: Vec<u8>,
    /// The later of the key's last hit and its rank time (empty with neither).
    pub rank: String,
}

/// The compiled keys of one bundle's head, addressed by key, and its address runs.
pub trait KeySet {
    /// A key's compiled state; `None` for a key the head doesn't have.
    fn get(&self, key: &str) -> Result<Option<KeyState>>;

    /// True when the head has `key`.
    fn has(&self, key: &str) -> Result<bool>;

    /// True when a key below `key` (one of its subdomains) has a value with a bit of `mask`.
    fn any_below(&self, key: &str, mask: u64) -> Result<bool>;

    /// Up to `limit` keys after `after`, in key order.
    fn scan(&self, after: &str, limit: usize) -> Result<Vec<Scanned>>;

    /// The hot keys that aren't auto (they stay hot whatever the cutoffs).
    fn fixed_hot(&self) -> Result<i64>;

    /// The auto key at `offset` in rank order (most recent first, ties by hash),
    /// by its rank as of `before` (later hits don't count): that rank and the key's hash.
    fn ranked_at(&self, before: &str, offset: i64) -> Result<Option<(String, Vec<u8>)>>;

    /// The rank as of `before` of `key`; `None` for a key the head doesn't have.
    fn rank_of(&self, key: &str, before: &str) -> Result<Option<String>>;

    /// True when a cold auto key was hit after `since`.
    fn cold_hit_after(&self, since: &str) -> Result<bool>;

    /// The runs of one address shard, sorted.
    fn ip_runs(&self, shard: IpShardId) -> Result<Vec<Run>>;

    /// The values with a rich rule among the runs, each once per shard that has it.
    fn ip_rich_values(&self) -> Result<Vec<(IpShardId, u64)>>;
}

/// The head's keys a build adds to its changed keys ([`BuildKeys::seed`]).
#[derive(Clone, Copy, Debug)]
pub enum Seed<'a> {
    /// Every key (a full build compiles each again).
    All,
    /// The auto keys (new cutoffs: each may change part).
    Auto,
    /// The cold auto keys hit after this time (promotions).
    ColdHitAfter(&'a str),
}

/// One op of a build: a key whose compiled (part, shard, value), tier or rank changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    pub key: String,
    pub hash128: [u8; 16],
    pub old: Option<(Part, u32, u64)>,
    pub new: Option<(Part, u32, u64)>,
    pub tier: Option<String>,
    pub rank_at: Option<String>,
}

/// How many of a build's ops touch each shard of a part ([`BuildKeys::op_counts`]), as
/// (shard, ops).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShardOps {
    /// Ops that leave a key in the shard, other than those that change neither its place nor
    /// its value.
    pub written: Vec<(u32, i64)>,
    /// Keys new to the bundle.
    pub added: Vec<(u32, i64)>,
    /// Keys that come from another part or shard.
    pub moved_in: Vec<(u32, i64)>,
    /// Keys that go, or move to another part or shard (by the shard they leave).
    pub left: Vec<(u32, i64)>,
}

/// Ops touching a domain shard in this build, counting a move once on each side.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TouchedKeys {
    pub entries: u64,
    pub key_bytes: u64,
}

/// The head plus one build's operations (module docs). A fresh build has no ops: its keys are
/// staged apart from the head until its commit swaps them in, so a reader never sees a partial
/// key set.
pub trait BuildKeys {
    /// Adds keys to the build's changed keys; returns how many were new.
    fn add_changed(&self, keys: &[String]) -> Result<usize>;

    /// Adds keys of the head to the changed keys; returns how many were new.
    fn seed(&self, what: Seed<'_>) -> Result<usize>;

    /// Up to `limit` changed keys after `after`, in key order.
    fn changed_after(&self, after: &str, limit: usize) -> Result<Vec<String>>;

    /// True when `key` is a changed key.
    fn is_changed(&self, key: &str) -> Result<bool>;

    /// Releases the changed-key set once compilation, cancellations and warning checks have
    /// finished reading it, freeing scratch disk before base assembly and commit.
    fn release_changed(&self) {}

    /// Records the key pass's ops (a fresh build: stages the keys they leave).
    fn write(&self, ops: &[Op]) -> Result<()>;

    /// A key's kept (part, value) after the ops so far: the build's op for it, else its
    /// unchanged state (a fresh build: its staged state). `None` for a key that is gone.
    fn kept(&self, key: &str) -> Result<Option<(Part, u64)>>;

    /// Up to `limit` of the keys whose part or value the build changes.
    fn changed_values(&self, limit: usize) -> Result<Vec<String>>;

    /// A fresh build's staged keys of `part`, counted per provisional shard.
    fn staged_counts(&self, part: Part) -> Result<Vec<(i64, i64)>>;

    /// Moves a fresh build's staged keys of the provisional shards `from..to` to `shard`.
    fn renumber_staged(&self, part: Part, from: i64, to: i64, shard: u32) -> Result<()>;

    /// The ops that touch each shard of `part`.
    fn op_counts(&self, part: Part) -> Result<ShardOps>;

    /// The keys each shard's delta would touch: every op counts for the shard its key leaves
    /// and for the one it ends in.
    fn touched(&self) -> Result<HashMap<(Part, u32), TouchedKeys>>;

    /// Calls `f` with the shard and hash of every key the shards `shards` of `part` hold after
    /// the build: their unchanged keys and those the ops leave in them. One pass over the head
    /// for the whole set.
    fn shard_hashes(&self, part: Part, shards: &[u32], f: &mut dyn FnMut(u32, KeyHash)) -> Result<()>;

    /// Makes ready the head keys of the old shards `sources` of `part` that the build's bases
    /// read ([`Self::shard_keys`]): one pass over the head for every shard the build rebuilds,
    /// not one per base. A shard asked for later is read then.
    fn prefetch_bases(&self, part: Part, sources: &[u32]) -> Result<()>;

    /// Calls `f` with every key (and its value) the old shards `sources` of `part` hold after
    /// the build, in key order: their rows merged with the ops.
    fn shard_keys(
        &self,
        part: Part,
        sources: &[u32],
        f: &mut dyn FnMut(&str, u64) -> Result<()>,
    ) -> Result<()>;

    /// One shard's changes, in key order: each key whose value in the shard the build changes.
    fn shard_changes(&self, part: Part, shard: u32) -> Result<Vec<KeyChange>>;

    /// The values with a rich rule among the keys after the build: the unchanged keys' and the
    /// ops' new ones.
    fn rich_values(&self) -> Result<Vec<u64>>;

    /// Keeps the new runs of address shards the build changes, for its later steps and its
    /// commit.
    fn stage_ip_runs(&self, shards: &[(IpShardId, Vec<Run>)]) -> Result<()>;

    /// The new runs kept for an address shard, sorted.
    fn new_ip_runs(&self, shard: IpShardId) -> Result<Vec<Run>>;

    /// The values with a rich rule among the new runs.
    fn new_ip_rich_values(&self) -> Result<Vec<u64>>;

    /// What the build changes among the keys whose value has a bit of `mask`, in key order
    /// (the side index's changes, [`crate::compiler::side_index`]): each op whose old or new
    /// value has one, with its new value when that has one, else `None` (the key goes or
    /// leaves the mask). A fresh build: every staged key whose value has one.
    fn masked_changes(&self, mask: u64) -> Result<Vec<(String, Option<u64>)>>;
}

/// What a build's commit does to the key set.
#[derive(Clone, Debug)]
pub struct CommitPlan {
    pub bundle: String,
    /// A fresh build: its staged keys replace the head's, and the head's runs go.
    pub fresh: bool,
    /// What follows from the head the build assembled; `None` when it assembled none.
    pub assembled: Option<Assembled>,
}

/// The part of a [`CommitPlan`] that follows from the assembled head.
#[derive(Clone, Debug, Default)]
pub struct Assembled {
    /// Per part: its new directory and its old shards that were split or merged, whose keys
    /// take their new shard numbers.
    pub renumber: Vec<(Part, ShardDir, Vec<u32>)>,
    /// The head has no cold part (any more): its keys go.
    pub drop_cold: bool,
    /// The address shards whose runs the build replaces with those it kept.
    pub ip_changed: Vec<IpShardId>,
}

/// The handle to the key sets: cheap to clone, and sent into the database closures that read
/// or write them.
#[derive(Clone, Debug)]
pub struct Keys {
    reg: KeyRegistry,
    scratch: Scratch,
}

impl Keys {
    /// The key sets of `reg`; builds' work files under `work_dir` (`<data dir>/staging`).
    pub fn new(reg: KeyRegistry, work_dir: &Path) -> Keys {
        let scratch = Scratch::new_on(work_dir, reg.fs().clone(), reg.staging());
        Keys { reg, scratch }
    }

    #[cfg(test)]
    pub(crate) fn with_test_limits(reg: KeyRegistry, work_dir: &Path, changed: usize, ops: usize) -> Keys {
        let scratch = Scratch::new_on(work_dir, reg.fs().clone(), reg.staging());
        scratch.set_test_limits(changed, ops);
        Keys { reg, scratch }
    }

    #[cfg(any(test, feature = "testkit"))]
    pub fn set_test_limits(&self, changed: usize, ops: usize) {
        self.scratch.set_test_limits(changed, ops);
    }

    #[cfg(any(test, feature = "testkit"))]
    pub fn set_ip_runs_limit(&self, ip_runs: usize) {
        self.scratch.set_ip_runs_limit(ip_runs);
    }

    pub fn registry(&self) -> &KeyRegistry {
        &self.reg
    }

    /// The compiled keys of `bundle`'s head (its view now); hits are read through `c`.
    pub fn head<'c>(&self, c: &'c Connection, bundle: &'c str) -> impl KeySet + 'c {
        files::KvHead::new(c, self.reg.clone(), self.reg.view(bundle))
    }

    /// The keys of `bundle`'s build in progress: the head's view now, the work in the build's
    /// work file. `fresh`: the build stages its keys apart from the head.
    pub fn build<'c>(&self, c: &'c Connection, bundle: &'c str, fresh: bool) -> impl BuildKeys + 'c {
        files::KvBuild::new(c, bundle, fresh, self.clone())
    }

    /// The work file of `bundle`'s build (the IP rules and the re-rank keep their own tables in
    /// it).
    pub fn work(&self, bundle: &str) -> Result<Arc<WorkDb>> {
        self.scratch.get(bundle)
    }

    /// Runs `f` with the work file of `bundle`'s build, on a blocking thread.
    pub async fn with_work<T, F>(&self, bundle: &str, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let work = self.work(bundle)?;
        tokio::task::spawn_blocking(move || work.with(f))
            .await
            .map_err(|e| anyhow::anyhow!("a step on a build's work file stopped: {e}"))?
    }

    /// `bundle`'s build ended (or starts over): its work file goes.
    pub fn end_build(&self, bundle: &str) {
        self.scratch.end(bundle);
    }

    /// Every build's work file goes (start).
    pub fn end_builds(&self) {
        self.scratch.end_all();
    }

    /// Builds with a work file now.
    pub fn work_files(&self) -> usize {
        self.scratch.len()
    }

    /// Why `bundle`'s key set is damaged (its next build is a full one).
    pub fn damage(&self, bundle: &str) -> Option<String> {
        self.reg.damage(bundle)
    }

    /// The first phase of a build's commit: its files written and placed, durable before the
    /// transaction that names them.
    pub async fn prepare(&self, db: &crate::db::Db, plan: CommitPlan) -> Result<Prepared> {
        files::prepare(self, db, plan).await
    }

    /// Synchronous [`Self::prepare`] on one connection, without a runtime (benchmarks and tools).
    #[doc(hidden)]
    pub fn prepare_sync(&self, c: &mut Connection, plan: CommitPlan) -> Result<Prepared> {
        files::prepare_on(self, c, plan)
    }

    /// A deleted bundle's key set goes: its row in `tx`, its view and files once `tx`
    /// committed ([`Retired::install`]).
    pub fn retire(&self, tx: &Transaction<'_>, bundle: &str) -> Result<Retired> {
        let files = match crate::store::keys::row(tx, bundle)? {
            Some(r) => {
                let dir = self.reg.bundle_dir(r.dir);
                r.files.iter().map(|f| dir.join(&f.file)).collect()
            }
            None => Vec::new(),
        };
        crate::store::keys::delete_row(tx, bundle)?;
        Ok(Retired {
            reg: self.reg.clone(),
            bundle: bundle.to_string(),
            files,
        })
    }
}

/// A key of a head as the integration tests read it: (key, part, value, tier).
#[cfg(any(test, feature = "testkit"))]
pub type HeadRow = (String, Part, u64, Option<String>);

/// What the integration tests read of the key sets.
#[cfg(any(test, feature = "testkit"))]
impl Keys {
    /// The head's keys of `bundle` in key order.
    pub fn head_rows(&self, bundle: &str) -> Result<Vec<HeadRow>> {
        let view = self.reg.view(bundle);
        let mut out = Vec::new();
        let mut w = view.walk("")?;
        while let Some((k, r)) = w.pull()? {
            out.push((k, r.part, r.value, r.tier));
        }
        Ok(out)
    }

    /// Makes `keys` (key order) the whole head of `bundle`, hot and without tier, as a view
    /// with no row behind it: for a test that needs a key in a bundle without building it.
    pub fn put_head(&self, bundle: &str, keys: &[(&str, u64)]) -> Result<()> {
        use crate::store::keys::{Counts, KeyRec, encode_rec};
        use crate::store::kv::{KvFile, KvKind, KvWriter};
        let fs = self.reg.fs();
        fs.create_dir_all(&self.reg.staging())?;
        let path = self
            .reg
            .staging()
            .join(crate::store::sort::temp_name("testkit-head"));
        let mut w = KvWriter::create(fs, &path, &self.reg.staging(), KvKind::Base)?;
        let mut counts = Counts::default();
        for (k, v) in keys {
            let rec = KeyRec {
                part: Part::Hot,
                value: *v,
                tier: None,
                rank_at: None,
            };
            counts.count(Part::Hot, *v, true);
            let mut b = Vec::new();
            encode_rec(&rec, &mut b);
            w.add(k.as_bytes(), Some(&b))?;
        }
        w.finish()?;
        let file = KvFile::open(fs, &path, None)?;
        self.reg
            .install(self.reg.assemble(bundle, None, vec![file], None, None, counts)?);
        Ok(())
    }

    /// The rows of work table `table` in the work state of `bundle`'s build (0 without one).
    pub fn work_rows(&self, bundle: &str, table: &str) -> Result<i64> {
        let Some(work) = self.scratch.existing_work(bundle) else {
            return Ok(0);
        };
        work.table_rows(bundle, table)
    }
}

/// A commit ready to apply ([`Keys::prepare`]): its files placed, its row and view made.
pub struct Prepared {
    reg: KeyRegistry,
    fresh: bool,
    row: StoreRow,
    view: KeySetView,
    placed: Vec<Placed>,
    /// The files the row named before this commit.
    replaced: Vec<String>,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("row", &self.row)
            .finish_non_exhaustive()
    }
}

impl Prepared {
    /// The second phase, inside the build's commit transaction: the row names the build's
    /// files. Once the transaction committed, the swap [`Staged::into_swaps`] registers makes
    /// them the head's.
    pub fn commit(self, tx: &Transaction<'_>) -> Result<Staged> {
        let mut row = self.row;
        // A full build replaced whatever was damaged; another keeps the mark.
        row.damaged = if self.fresh {
            None
        } else {
            self.reg.damage(&row.bundle)
        };
        crate::store::keys::put_row(tx, &row)?;
        let dir = self.reg.bundle_dir(row.dir);
        let gone = self
            .replaced
            .iter()
            .filter(|f| !row.files.iter().any(|n| &n.file == *f))
            .map(|f| dir.join(f))
            .collect();
        Ok(Staged {
            reg: self.reg,
            fresh: self.fresh,
            bundle: row.bundle,
            view: self.view,
            placed: self.placed,
            gone,
        })
    }

    /// The bytes the commit wrote (its new files).
    pub fn written(&self) -> u64 {
        self.placed
            .iter()
            .filter_map(|p| self.view.files().find(|f| f.path() == p.path()))
            .map(|f| f.meta().bytes)
            .sum()
    }
}

/// A retired key set's swap ([`Keys::retire`]).
pub struct Retired {
    reg: KeyRegistry,
    bundle: String,
    /// The files its row named.
    files: Vec<std::path::PathBuf>,
}

impl Retired {
    /// Its view goes; its files with their last reader (one no view holds, of a key set a start
    /// found damaged, at once), its directory once empty.
    pub fn install(self) {
        let view = self.reg.remove(&self.bundle);
        let held: Vec<&Path> = view.iter().flat_map(|v| v.files()).map(|f| f.path()).collect();
        for path in self.files.iter().filter(|p| !held.contains(&p.as_path())) {
            if let Err(e) = self.reg.fs().unlink(path) {
                tracing::warn!(path = %path.display(), error = %e, "cannot remove a retired key-set file");
            }
        }
        let dir = self.files.first().and_then(|p| p.parent()).map(Path::to_path_buf);
        drop(held);
        drop(view);
        if let Some(dir) = dir {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = self.reg.fs().remove_dir(&dir);
        }
    }
}
