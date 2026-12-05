//! A build's work tables (decision 0060 §8): a disposable SQLite file per build under
//! `staging/`, so that what a build keeps while it runs (its changed keys, its ops or a fresh
//! build's staged keys, the head keys of the shards it rebuilds, its IP rules and new runs, a
//! re-rank's order) never grows `core.db`. Nothing in it is durable: it is opened with neither a
//! journal nor syncs, removed when the build ends (committed, failed, cancelled, ended by a
//! restore, or its bundle retired), and every one left by a stop is removed at start. Each build
//! has a file of its own, named once per process: two builds of different bundles never share
//! one.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result};
use rusqlite::Connection;

/// The prefix of a work file's name.
const PREFIX: &str = "keyset-scratch";

/// The work tables. They keep `bundle_id` so that their statements read as they did in `core.db`,
/// and are `STRICT` as the tables there are.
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

-- The head keys of the shards the build rebuilds as bases, staged in one pass over the head
-- (bundle_build_based: which shards are), so that each base step reads its own.
CREATE TABLE bundle_build_base (
    bundle_id TEXT NOT NULL,
    part TEXT NOT NULL,
    shard INTEGER NOT NULL,
    key TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (bundle_id, part, shard, key)
) STRICT, WITHOUT ROWID;
CREATE TABLE bundle_build_based (
    bundle_id TEXT NOT NULL,
    part TEXT NOT NULL,
    shard INTEGER NOT NULL,
    PRIMARY KEY (bundle_id, part, shard)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_build_ip_rules (
    bundle_id TEXT NOT NULL,
    fam INTEGER NOT NULL,
    "first" BLOB NOT NULL,
    "last" BLOB NOT NULL,
    entry_id INTEGER NOT NULL,
    feed_id TEXT NOT NULL,
    position INTEGER NOT NULL,
    line_no INTEGER NOT NULL,
    rule_type TEXT NOT NULL,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    flags INTEGER NOT NULL,
    value_json TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    PRIMARY KEY (bundle_id, fam, "first", "last", entry_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_build_ip_runs (
    bundle_id TEXT NOT NULL,
    ip_shard TEXT NOT NULL,
    "first" BLOB NOT NULL,
    "last" BLOB NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (bundle_id, ip_shard, "first")
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_build_rank (
    bundle_id TEXT NOT NULL,
    rkey BLOB NOT NULL,
    hash128 BLOB NOT NULL,
    r TEXT NOT NULL,
    PRIMARY KEY (bundle_id, rkey, hash128)
) STRICT, WITHOUT ROWID;
"#;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One build's work file.
pub struct WorkDb {
    conn: Mutex<Option<Connection>>,
    path: PathBuf,
}

impl std::fmt::Debug for WorkDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkDb")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl WorkDb {
    fn create(path: PathBuf) -> Result<WorkDb> {
        let conn = match Connection::open(&path) {
            Ok(c) => c,
            Err(e) => {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                let _ = std::fs::remove_file(&path);
                return Err(e).with_context(|| format!("creating {}", path.display()));
            }
        };
        // From here the file goes with the `WorkDb`, also when its setup fails (a full disk):
        // a retry does not leave one more behind.
        let w = WorkDb {
            conn: Mutex::new(Some(conn)),
            path,
        };
        w.with(|conn| {
            // Only this build opens the file. Keep its lock between changed-key and ancestor
            // lookups so SQLite need not lock and reread the header for every query.
            let _: String = conn.query_row("PRAGMA locking_mode = EXCLUSIVE", [], |r| r.get(0))?;
            // A pragma that sets a value answers with it.
            let _: String = conn.query_row("PRAGMA journal_mode = OFF", [], |r| r.get(0))?;
            conn.execute_batch(
                "PRAGMA synchronous = OFF; PRAGMA temp_store = FILE; PRAGMA cache_size = -8192;",
            )?;
            conn.execute_batch(SCHEMA)?;
            Ok(())
        })?;
        Ok(w)
    }

    /// Runs `f` with the work file's connection (one caller at a time).
    pub fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let g = lock(&self.conn);
        match g.as_ref() {
            Some(c) => {
                crate::store::stats::inc_workdb_query();
                f(c)
            }
            None => anyhow::bail!("a build's work file is closed"),
        }
    }

    /// The file's size.
    pub fn bytes(&self) -> u64 {
        std::fs::metadata(&self.path).map_or(0, |m| m.len())
    }
}

impl Drop for WorkDb {
    fn drop(&mut self) {
        *lock(&self.conn) = None;
        if let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %self.path.display(), error = %e, "cannot remove a build's work file");
        }
    }
}

/// The work files of the builds running now, by bundle.
#[derive(Clone, Debug)]
pub struct Scratch {
    dir: PathBuf,
    open: Arc<Mutex<HashMap<String, Arc<WorkDb>>>>,
}

impl Scratch {
    /// The work files under `dir` (`<data dir>/staging`); those a stop left are removed.
    pub fn new(dir: &Path) -> Scratch {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with(PREFIX) {
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        Scratch {
            dir: dir.to_path_buf(),
            open: Arc::default(),
        }
    }

    /// The work file of `bundle`'s build, created on first use.
    pub fn get(&self, bundle: &str) -> Result<Arc<WorkDb>> {
        let mut open = lock(&self.open);
        if let Some(w) = open.get(bundle) {
            return Ok(w.clone());
        }
        std::fs::create_dir_all(&self.dir).with_context(|| format!("creating {}", self.dir.display()))?;
        let w = Arc::new(WorkDb::create(
            self.dir.join(crate::store::sort::temp_name(PREFIX)),
        )?);
        open.insert(bundle.to_string(), w.clone());
        Ok(w)
    }

    /// The work file of `bundle`'s build if it has one.
    pub fn existing(&self, bundle: &str) -> Option<Arc<WorkDb>> {
        lock(&self.open).get(bundle).cloned()
    }

    /// The build of `bundle` ended: its work file goes (once nothing uses it).
    pub fn end(&self, bundle: &str) {
        lock(&self.open).remove(bundle);
    }

    /// Every work file goes.
    pub fn end_all(&self) {
        lock(&self.open).clear();
    }

    /// Work files open now.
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
    fn each_build_has_a_work_file_of_its_own_until_it_ends() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("keyset-scratch-1-1.tmp"), b"left by a stop").unwrap();
        let s = Scratch::new(tmp.path());
        assert!(!tmp.path().join("keyset-scratch-1-1.tmp").exists());
        let a = s.get("a").unwrap();
        let b = s.get("b").unwrap();
        assert_ne!(a.path, b.path);
        assert_eq!(s.get("a").unwrap().path, a.path);
        a.with(|c| {
            c.execute("INSERT INTO bundle_build_keys VALUES ('a', 'k')", [])?;
            Ok(())
        })
        .unwrap();
        let path = a.path.clone();
        s.end("a");
        assert!(path.exists(), "a step still using it keeps it");
        drop(a);
        assert!(!path.exists());
        // A new build starts empty.
        let n: i64 = s
            .get("a")
            .unwrap()
            .with(|c| Ok(c.query_row("SELECT count(*) FROM bundle_build_keys", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(n, 0);
        drop(b);
        s.end_all();
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }
}
