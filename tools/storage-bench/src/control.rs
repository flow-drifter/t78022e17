//! The small transactional tables every layout keeps: feeds and their head runs, the run
//! register, published bundle versions (with the feed runs each was built from and the blobs it
//! names), counters, and the table the probe writer inserts into. The SQL layouts keep them in
//! `core.db` next to the entry tables; the file layouts keep nothing else in SQLite.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS feeds (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    head_run INTEGER NOT NULL DEFAULT 0,
    open INTEGER NOT NULL DEFAULT 0,
    manifest TEXT NOT NULL DEFAULT '{}'
) STRICT;
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    feed INTEGER NOT NULL,
    status TEXT NOT NULL,
    stats TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS bundle_versions (
    bundle TEXT NOT NULL,
    version INTEGER NOT NULL,
    head_id TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    feed_runs TEXT NOT NULL,
    blobs TEXT NOT NULL,
    keys INTEGER NOT NULL,
    extra TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (bundle, version)
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS counters (
    name TEXT PRIMARY KEY,
    value INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS probe (n INTEGER) STRICT;
";

/// Opens a durable database as core opens `core.db`: WAL, `synchronous = FULL`.
pub fn open(path: &Path, cache_kib: i64, auto_vacuum: bool) -> Result<Connection> {
    let c = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
    c.busy_timeout(Duration::from_secs(120))?;
    if auto_vacuum {
        c.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
    }
    c.execute_batch(&format!(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA cache_size = -{cache_kib}; \
         PRAGMA wal_autocheckpoint = 1000; PRAGMA journal_size_limit = {WAL_LIMIT};"
    ))?;
    c.set_prepared_statement_cache_capacity(128);
    Ok(c)
}

pub struct Feed {
    pub id: i64,
    pub head_run: i64,
    pub open: u64,
    pub manifest: String,
}

/// The feed's row, created on first use.
pub fn feed(c: &Connection, name: &str) -> Result<Feed> {
    c.execute("INSERT OR IGNORE INTO feeds(name) VALUES (?1)", [name])?;
    Ok(c.query_row(
        "SELECT id, head_run, open, manifest FROM feeds WHERE name = ?1",
        [name],
        |r| {
            Ok(Feed {
                id: r.get(0)?,
                head_run: r.get(1)?,
                open: r.get::<_, i64>(2)? as u64,
                manifest: r.get(3)?,
            })
        },
    )?)
}

pub fn feed_opt(c: &Connection, name: &str) -> Result<Option<Feed>> {
    Ok(c.query_row(
        "SELECT id, head_run, open, manifest FROM feeds WHERE name = ?1",
        [name],
        |r| {
            Ok(Feed {
                id: r.get(0)?,
                head_run: r.get(1)?,
                open: r.get::<_, i64>(2)? as u64,
                manifest: r.get(3)?,
            })
        },
    )
    .optional()?)
}

pub fn feed_names(c: &Connection) -> Result<Vec<(i64, String)>> {
    let mut st = c.prepare("SELECT id, name FROM feeds ORDER BY id")?;
    let v = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

/// Registers a run as running and returns its number (global across feeds; its time is
/// `model::run_time_us`). A run left `running` by a crash is what recovery looks for.
pub fn begin_run(c: &Connection, feed: i64) -> Result<i64> {
    c.execute("INSERT INTO runs(feed, status) VALUES (?1, 'running')", [feed])?;
    Ok(c.last_insert_rowid())
}

pub fn finish_run(c: &Connection, run: i64, stats: &serde_json::Value) -> Result<()> {
    c.execute(
        "UPDATE runs SET status = 'done', stats = ?2 WHERE id = ?1",
        params![run, stats.to_string()],
    )?;
    Ok(())
}

/// Runs a crash left unfinished: (run, feed id, feed name).
pub fn running(c: &Connection) -> Result<Vec<(i64, i64, String)>> {
    let mut st = c.prepare(
        "SELECT r.id, r.feed, f.name FROM runs r JOIN feeds f ON f.id = r.feed WHERE r.status = 'running' ORDER BY r.id",
    )?;
    let v = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

pub fn fail_run(c: &Connection, run: i64) -> Result<()> {
    c.execute("UPDATE runs SET status = 'failed' WHERE id = ?1", [run])?;
    Ok(())
}

/// The runs of a feed that completed after `after`, ascending.
pub fn runs_after(c: &Connection, feed: i64, after: i64) -> Result<Vec<i64>> {
    let mut st =
        c.prepare_cached("SELECT id FROM runs WHERE feed = ?1 AND id > ?2 AND status = 'done' ORDER BY id")?;
    let v = st
        .query_map(params![feed, after], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

pub fn counter(c: &Connection, name: &str) -> Result<i64> {
    Ok(
        c.query_row("SELECT value FROM counters WHERE name = ?1", [name], |r| r.get(0))
            .optional()?
            .unwrap_or(0),
    )
}

pub fn set_counter(c: &Connection, name: &str, v: i64) -> Result<()> {
    c.execute(
        "INSERT INTO counters(name, value) VALUES (?1, ?2) ON CONFLICT(name) DO UPDATE SET value = excluded.value",
        params![name, v],
    )?;
    Ok(())
}

/// One published version of a bundle.
#[derive(Clone, Debug)]
pub struct Version {
    pub version: i64,
    pub head_id: String,
    pub issued_at: String,
    /// Feed name → the run the version was built from.
    pub feed_runs: BTreeMap<String, u64>,
    /// Every blob the version's head names, and the head itself.
    pub blobs: Vec<String>,
    /// Keys in the compiled set.
    pub keys: u64,
    /// Layout-specific (the file layouts' compiled-set manifest).
    pub extra: serde_json::Value,
}

fn version_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Version> {
    let feed_runs: String = r.get(3)?;
    let blobs: String = r.get(4)?;
    let extra: String = r.get(6)?;
    Ok(Version {
        version: r.get(0)?,
        head_id: r.get(1)?,
        issued_at: r.get(2)?,
        feed_runs: serde_json::from_str(&feed_runs).unwrap_or_default(),
        blobs: serde_json::from_str(&blobs).unwrap_or_default(),
        keys: r.get::<_, i64>(5)? as u64,
        extra: serde_json::from_str(&extra).unwrap_or_default(),
    })
}

const VERSION_COLS: &str = "version, head_id, issued_at, feed_runs, blobs, keys, extra";

/// The bundle's newest version.
pub fn head(c: &Connection, bundle: &str) -> Result<Option<Version>> {
    Ok(c.query_row(
        &format!(
            "SELECT {VERSION_COLS} FROM bundle_versions WHERE bundle = ?1 ORDER BY version DESC LIMIT 1"
        ),
        [bundle],
        version_row,
    )
    .optional()?)
}

pub fn version_by_head(c: &Connection, bundle: &str, head_id: &str) -> Result<Option<Version>> {
    Ok(c.query_row(
        &format!("SELECT {VERSION_COLS} FROM bundle_versions WHERE bundle = ?1 AND head_id = ?2 ORDER BY version DESC LIMIT 1"),
        params![bundle, head_id],
        version_row,
    )
    .optional()?)
}

pub fn put_version(c: &Connection, bundle: &str, v: &Version) -> Result<()> {
    c.execute(
        "INSERT INTO bundle_versions(bundle, version, head_id, issued_at, feed_runs, blobs, keys, extra)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            bundle,
            v.version,
            v.head_id,
            v.issued_at,
            serde_json::to_string(&v.feed_runs)?,
            serde_json::to_string(&v.blobs)?,
            v.keys as i64,
            v.extra.to_string()
        ],
    )?;
    Ok(())
}

/// Removes all but the newest `keep` versions of a bundle. Returns how many went.
pub fn prune_versions(c: &Connection, bundle: &str, keep: usize) -> Result<usize> {
    Ok(c.execute(
        "DELETE FROM bundle_versions WHERE bundle = ?1 AND version NOT IN
            (SELECT version FROM bundle_versions WHERE bundle = ?1 ORDER BY version DESC LIMIT ?2)",
        params![bundle, keep as i64],
    )?)
}

/// Every blob a retained version names.
pub fn live_blobs(c: &Connection) -> Result<HashSet<String>> {
    let mut st = c.prepare("SELECT blobs FROM bundle_versions")?;
    let mut out = HashSet::new();
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let s: String = r.get(0)?;
        let v: Vec<String> = serde_json::from_str(&s).unwrap_or_default();
        out.extend(v);
    }
    Ok(out)
}

/// Per feed, the runs the retained versions were built from (the history that must stay).
pub fn pinned_runs(c: &Connection) -> Result<HashMap<String, Vec<u64>>> {
    let mut st = c.prepare("SELECT feed_runs FROM bundle_versions")?;
    let mut out: HashMap<String, Vec<u64>> = HashMap::new();
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let s: String = r.get(0)?;
        let m: BTreeMap<String, u64> = serde_json::from_str(&s).unwrap_or_default();
        for (f, run) in m {
            let v = out.entry(f).or_default();
            if !v.contains(&run) {
                v.push(run);
            }
        }
    }
    for v in out.values_mut() {
        v.sort_unstable();
    }
    Ok(out)
}

/// The write-ahead log budget of every layout's durable database. With a second writer on the
/// file the automatic (passive) checkpoints never find the moment to restart the log, and it
/// grows to hundreds of MiB during a large run; past this size the writer checkpoints with
/// `RESTART` between its transactions, and the file is cut back to the limit.
pub const WAL_LIMIT: u64 = 64 << 20;

fn wal_budget(c: &Connection) -> Result<()> {
    let Some(db) = c.path() else { return Ok(()) };
    let wal = std::fs::metadata(format!("{db}-wal"))
        .map(|m| m.len())
        .unwrap_or(0);
    if wal > WAL_LIMIT {
        c.query_row("PRAGMA wal_checkpoint(RESTART)", [], |_| Ok(()))?;
    }
    Ok(())
}

/// Rows per transaction of the SQL layouts' chunked passes: core's 50,000, or `BENCH_SQL_CHUNK`
/// for the chunk-size sensitivity runs.
pub fn chunk_rows() -> i64 {
    static ROWS: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *ROWS.get_or_init(|| {
        std::env::var("BENCH_SQL_CHUNK")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(50_000)
    })
}

/// Runs `f` in an immediate transaction on `c`, committing when it succeeds.
pub fn txn<T>(c: &Connection, f: impl FnOnce() -> Result<T>) -> Result<T> {
    c.execute_batch("BEGIN IMMEDIATE")?;
    match f() {
        Ok(v) => {
            c.execute_batch("COMMIT")?;
            wal_budget(c)?;
            Ok(v)
        }
        Err(e) => {
            let _ = c.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// `PRAGMA incremental_vacuum` run to completion (the pragma frees pages only as it is stepped).
/// Returns the freelist pages before and after.
pub fn incremental_vacuum(c: &Connection) -> Result<(i64, i64)> {
    let before: i64 = c.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    {
        let mut st = c.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = st.query([])?;
        while rows.next()?.is_some() {}
    }
    let after: i64 = c.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    Ok((before, after))
}

/// Bytes per table and index of the main database (`dbstat`), largest first.
pub fn dbstat(c: &Connection) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    let Ok(mut st) = c.prepare("SELECT name, sum(pgsize) FROM dbstat GROUP BY name ORDER BY 2 DESC") else {
        return serde_json::Value::Object(out);
    };
    if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
        for (name, bytes) in rows.flatten() {
            out.insert(name, serde_json::json!(bytes));
        }
    }
    serde_json::Value::Object(out)
}

/// A `LIKE` pattern matching `term` anywhere (escape character `\`).
pub fn like_pattern(term: &str) -> String {
    let mut p = String::from("%");
    for ch in term.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            p.push('\\');
        }
        p.push(ch);
    }
    p.push('%');
    p
}

/// Attaches the disposable scratch database of a SQL layout (no journal, no sync: it is
/// deleted at start-up, never recovered).
pub fn attach_scratch(c: &Connection, path: &Path, name: &str) -> Result<()> {
    let _ = std::fs::remove_file(path);
    c.execute(&format!("ATTACH DATABASE ?1 AS {name}"), [path.to_string_lossy()])?;
    c.execute_batch(&format!(
        "PRAGMA {name}.journal_mode = OFF; PRAGMA {name}.synchronous = OFF; PRAGMA {name}.cache_size = -8192;"
    ))?;
    Ok(())
}

/// Truncating checkpoint; returns (log frames, checkpointed frames).
pub fn checkpoint(c: &Connection) -> Result<(i64, i64)> {
    Ok(c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        Ok((r.get(1)?, r.get(2)?))
    })?)
}
