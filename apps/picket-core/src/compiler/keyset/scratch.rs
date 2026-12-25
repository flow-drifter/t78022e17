//! A build's work (decision 0060 §8): what a build keeps while it runs (its changed keys, its ops
//! or a fresh build's staged keys, the head keys of the shards it rebuilds, its new address runs)
//! never grows `core.db`. It is in memory and, past [`SpillLimits`], in files under `staging/`.
//! Nothing in them is durable: they go when the build ends (committed, failed,
//! cancelled, or its bundle retired), and every one left by a stop is removed at start. Two builds
//! never share one. The files of a [`Sorter`] ([`Scratch::sorter`]) go with it instead.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Result, anyhow};

use super::work::{BuildWork, PREFIX, SpillLimits};
use crate::store::fs::FsRef;
use crate::store::sort::{Cmp, Sorter};

/// The work tables the `SqlKeys` oracle reads and writes (tests: [`super::sql`]).
#[cfg(test)]
pub(crate) const SCHEMA: &str = r#"
CREATE TABLE bundle_build_keys (
    bundle_id TEXT NOT NULL,
    key TEXT NOT NULL,
    PRIMARY KEY (bundle_id, key)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_build_ops (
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
CREATE INDEX bundle_build_ops_new ON bundle_build_ops(bundle_id, new_part, new_shard, key);
CREATE INDEX bundle_build_ops_old ON bundle_build_ops(bundle_id, old_part, old_shard, key);

CREATE TABLE bundle_build_fresh (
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
CREATE INDEX bundle_build_fresh_shard ON bundle_build_fresh(bundle_id, part, shard, key);

CREATE TABLE bundle_build_ip_runs (
    bundle_id TEXT NOT NULL,
    ip_shard TEXT NOT NULL,
    "first" BLOB NOT NULL,
    "last" BLOB NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (bundle_id, ip_shard, "first")
) STRICT, WITHOUT ROWID;
"#;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Runs `f`, which reads or writes a sorter's files, on a blocking thread.
pub(crate) async fn on_files<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| anyhow!("a build's step on its files stopped: {e}"))?
}

/// The work state of the builds running now, by bundle.
#[derive(Clone, Debug)]
pub struct Scratch {
    fs: FsRef,
    staging: PathBuf,
    open: Arc<Mutex<HashMap<String, Arc<BuildWork>>>>,
    limits: Arc<Mutex<SpillLimits>>,
}

impl Scratch {
    /// The work files under `staging` on `fs`; those a stop left are removed.
    pub fn new(fs: FsRef, staging: PathBuf) -> Scratch {
        if let Ok(names) = fs.list(&staging) {
            for name in names {
                if name.starts_with(PREFIX) {
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                    let _ = fs.unlink(&staging.join(name));
                }
            }
        }
        Scratch {
            fs,
            staging,
            open: Arc::default(),
            limits: Arc::default(),
        }
    }

    /// Has the builds begun from now on spill past `limits`.
    pub fn set_spill_limits(&self, limits: SpillLimits) {
        *lock(&self.limits) = limits;
    }

    /// The file-backed build work of `bundle`'s build, created on first use.
    pub(crate) fn work_of(&self, bundle: &str) -> Arc<BuildWork> {
        let mut open = lock(&self.open);
        if let Some(w) = open.get(bundle) {
            return w.clone();
        }
        let w = Arc::new(BuildWork::new(
            bundle,
            self.fs.clone(),
            self.staging.clone(),
            *lock(&self.limits),
        ));
        open.insert(bundle.to_string(), w.clone());
        w
    }

    /// The file-backed build work of `bundle`'s build if it has one.
    pub(crate) fn existing_work(&self, bundle: &str) -> Option<Arc<BuildWork>> {
        lock(&self.open).get(bundle).cloned()
    }

    /// A sorter for a build's records, by `cmp`. Its files are named after `tag`.
    pub(crate) fn sorter(&self, tag: &str, cmp: Cmp) -> Result<Sorter> {
        self.fs.create_dir_all(&self.staging)?;
        let budget = lock(&self.limits).sort_bytes;
        Ok(Sorter::new(
            &self.fs,
            &self.staging,
            &format!("{PREFIX}-{tag}"),
            budget,
            cmp,
        ))
    }

    /// The build of `bundle` ended: its work goes (once nothing uses it).
    pub fn end(&self, bundle: &str) {
        lock(&self.open).remove(bundle);
    }

    /// Active builds with work state now.
    pub fn len(&self) -> usize {
        lock(&self.open).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_build_has_work_of_its_own_until_it_ends() {
        use crate::store::fs::MemFs;
        let s = Scratch::new(Arc::new(MemFs::new()), PathBuf::from("/d/staging"));
        let changed = |w: &BuildWork| w.is_changed("com.a", &|e| e.into()).unwrap();
        assert!(s.existing_work("a").is_none());
        let a = s.work_of("a");
        a.add_changed(&["com.a".to_string()]).unwrap();
        assert!(!changed(&s.work_of("b")));
        assert!(changed(&s.work_of("a")));
        s.end("a");
        assert!(changed(&a), "a step still using it keeps it");
        assert!(!changed(&s.work_of("a")), "a new build starts empty");
        s.end("a");
        s.end("b");
        assert!(s.is_empty());
    }

    #[test]
    fn startup_sweeps_leftover_scratch_on_registry_fs() {
        use crate::store::fs::{Fs, MemFs};
        let mem = MemFs::new();
        let staging = PathBuf::from("/d/staging");
        mem.create_dir_all(&staging).unwrap();
        let leftover = staging.join("keyset-scratch-fresh-99-0.tmp");
        let mut f = mem.create(&leftover).unwrap();
        f.write_all(b"partial").unwrap();
        f.sync().unwrap();
        let keep = staging.join("unrelated.tmp");
        let mut f2 = mem.create(&keep).unwrap();
        f2.write_all(b"keep").unwrap();
        f2.sync().unwrap();
        let fs: FsRef = Arc::new(mem.clone());
        let _s = Scratch::new(fs, staging);
        assert!(mem.read(&leftover).is_none(), "scratch file swept on startup");
        assert!(mem.read(&keep).is_some(), "unrelated staging file untouched");
    }
}
