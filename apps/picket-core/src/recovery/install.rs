//! Installing an accepted candidate, and rolling one back (decision record 0240), at start under
//! the data directory's lock, before any database is open.
//!
//! An instance's state is the set of [`ITEMS`] in the data directory. An install moves the
//! current ones into `recovery/previous/<op>` ([`Step::Park`]), then the candidate's into the
//! data directory ([`Step::Place`]); a rollback moves the installed ones into
//! `recovery/failed/<op>` ([`Step::Unplace`]), then the parked ones back ([`Step::Unpark`]).
//! Every move is a rename within the data directory's file system, and the step is recorded in
//! `state.json` before it starts. A step that stops part-way is run again at the next start: an
//! item already moved isn't there to move again, so the sets never mix. The marker never leaves
//! the data directory (every start needs one): it is rewritten in place, its previous content
//! kept beside the parked state.
//!
//! Before anything moves, [`carry`] writes into the candidate what stays with the instance being
//! replaced (decision record 0240, What stays local), and gives it a new dataset id.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use rusqlite::OptionalExtension;

use super::{
    Operation, Phase, Step, archive, candidate_dir, ensure_private_dir, exists, failed_dir, previous_dir,
    remove_any,
};
use crate::instance::MARKER;

/// What a recovery swaps: everything of an instance's state in the data directory but the marker
/// (rewritten in place). A candidate holds the first ones; the logs, `metrics.db` and the
/// browser lists start empty after an install (decision record 0240, What a backup holds).
pub const ITEMS: &[&str] = &[
    "core.db",
    "core.db-wal",
    "core.db-shm",
    "core.db-journal",
    crate::config::secrets::SECRETS_KEY_FILE,
    crate::identity::IDENTITY_DIR,
    crate::lanca::LANCA_DIR,
    crate::blobs::BLOBS_DIR,
    "feeds",
    "bundles",
    "metrics.db",
    "metrics.db-wal",
    "metrics.db-shm",
    "metrics.db-journal",
    "lists",
    "logs",
];

/// The edges' own state: what each edge reported or was asked to do, which the edge itself still
/// holds whatever the backup says (decision record 0240, Edges). Carried for every edge both
/// instances have, with the same id and key.
pub const EDGE_TABLES: &[&str] = &[
    "edge_status",
    "edge_external_health",
    "edge_nat_unverified",
    "edge_keys",
    "edge_boots",
    "edge_requests",
    "temp_allows",
    "edge_grants",
];

/// Moves every item of `from` that exists into `to` (a directory that exists: the data
/// directory, which may be reached through a symlink, or one [`durable_dir`] made). An item at
/// both ends is an error: only a step this module didn't run could have put it there.
fn move_items(from: &Path, to: &Path) -> Result<()> {
    for item in ITEMS {
        let a = from.join(item);
        if !exists(&a)? {
            continue;
        }
        let b = to.join(item);
        if exists(&b)? {
            bail!("{} and {} both exist", a.display(), b.display());
        }
        fs::rename(&a, &b).with_context(|| format!("move {} to {}", a.display(), b.display()))?;
    }
    crate::util::fsync_dir(from)?;
    crate::util::fsync_dir(to)?;
    Ok(())
}

/// Creates a parked or failed instance's directory (`recovery/previous/<op>`,
/// `recovery/failed/<op>`) and makes its name durable up to the data directory, also when an
/// interrupted step had made it: the step recorded next depends on it.
pub(super) fn durable_dir(data_dir: &Path, dir: &Path) -> Result<()> {
    ensure_private_dir(dir)?;
    if let Some(kind) = dir.parent() {
        crate::util::fsync_dir(kind)?;
    }
    crate::util::fsync_dir(&super::dir(data_dir))?;
    crate::util::fsync_dir(data_dir)
}

/// Rewrites the data directory's marker with the one in `from` (a copy: `from` keeps it).
fn put_marker(from: &Path, data_dir: &Path) -> Result<()> {
    let bytes =
        fs::read(from.join(MARKER)).with_context(|| format!("read {}", from.join(MARKER).display()))?;
    serde_json::from_slice::<crate::instance::Marker>(&bytes).context("the marker is unreadable")?;
    crate::util::write_atomic(&data_dir.join(MARKER), &bytes, 0o640)
}

fn keep_marker(data_dir: &Path, to: &Path) -> Result<()> {
    let bytes = fs::read(data_dir.join(MARKER)).context("read the marker")?;
    crate::util::write_atomic(&to.join(MARKER), &bytes, 0o600)
}

/// The instance to protect before resuming recovery. During placement the
/// live marker may already belong to the trial, even before Starting is recorded.
pub(super) fn source_dir(data_dir: &Path, current: Option<&Operation>) -> Result<std::path::PathBuf> {
    let Some(op) = current else {
        return Ok(data_dir.to_owned());
    };
    let prev = previous_dir(data_dir, &op.id);
    let parked = match (op.phase, op.step) {
        (Phase::Installing, Some(Step::Place))
        | (Phase::Starting, _)
        | (Phase::RollingBack, Some(Step::Unplace)) => true,
        // A failed Park can reach Unpark before it copied the marker or moved any files.
        (Phase::RollingBack, Some(Step::Unpark)) => exists(&prev.join(MARKER))?,
        _ => false,
    };
    Ok(if parked { prev } else { data_dir.to_owned() })
}

/// Installs `op`'s candidate (module docs), persisting each step through `persist`; `op` ends
/// `starting`. On an error before [`Step::Park`] began, nothing moved.
pub fn install(
    data_dir: &Path,
    op: &mut Operation,
    persist: &mut dyn FnMut(&Operation) -> Result<()>,
) -> Result<()> {
    let cand = candidate_dir(data_dir, &op.id).join(archive::DATA);
    let prev = previous_dir(data_dir, &op.id);
    if op.phase == Phase::Accepted {
        let dataset = carry(data_dir, &cand.join("core.db"))?;
        op.dataset = Some(dataset);
        // An earlier recovery's parked state stays until this one is confirmed
        // (`confirm_start`): a failed install never loses it.
        op.set(Phase::Installing);
        op.step = Some(Step::Park);
        persist(op)?;
    }
    if op.step == Some(Step::Park) {
        durable_dir(data_dir, &prev)?;
        keep_marker(data_dir, &prev)?;
        move_items(data_dir, &prev)?;
        op.step = Some(Step::Place);
        persist(op)?;
    }
    if op.step == Some(Step::Place) {
        move_items(&cand, data_dir)?;
        put_marker(&cand, data_dir)?;
        op.step = None;
        op.installed_at = Some(crate::clock::host_now_ts());
        op.set(Phase::Starting);
        persist(op)?;
        if let Err(e) = remove_any(&candidate_dir(data_dir, &op.id)) {
            tracing::warn!(error = %format!("{e:#}"), "cannot remove the installed candidate's leftovers");
        }
    }
    Ok(())
}

/// Swaps the installed state of `op` back for the parked one (module docs); `op` ends `failed`.
pub fn roll_back(
    data_dir: &Path,
    op: &mut Operation,
    persist: &mut dyn FnMut(&Operation) -> Result<()>,
) -> Result<()> {
    let failed = failed_dir(data_dir, &op.id);
    let prev = previous_dir(data_dir, &op.id);
    if op.phase == Phase::Starting {
        op.set(Phase::RollingBack);
        op.step = Some(Step::Unplace);
        persist(op)?;
    }
    if op.step == Some(Step::Unplace) {
        durable_dir(data_dir, &failed)?;
        // An interrupted Place can leave a partial candidate beside the
        // original marker. Only a completed placement has a trial identity.
        if op.installed_at.is_some() {
            keep_marker(data_dir, &failed)?;
        }
        move_items(data_dir, &failed)?;
        op.step = Some(Step::Unpark);
        persist(op)?;
    }
    // A park that failed before it made its directory moved nothing, and one that stopped before
    // it kept the marker left the live marker: either way only what was parked comes back.
    if op.step == Some(Step::Unpark) {
        if exists(&prev)? {
            move_items(&prev, data_dir)?;
            if exists(&prev.join(MARKER))? {
                put_marker(&prev, data_dir)?;
            }
        }
        op.step = None;
        op.dataset = None;
        op.set(Phase::Failed);
        persist(op)?;
        if let Err(e) = remove_any(&prev) {
            tracing::warn!(error = %format!("{e:#}"), "cannot remove the emptied parked state");
        }
    }
    Ok(())
}

/// A table's rows, each value in column order.
type Rows = Vec<Vec<rusqlite::types::Value>>;

/// What stays local, as read from the current database: its admin account, its edges'
/// ids and keys, and each of [`EDGE_TABLES`] (each row led by its `edge_id`).
struct Local {
    account: Rows,
    edges: Rows,
    tables: Vec<(&'static str, Rows)>,
}

fn rows(c: &rusqlite::Connection, sql: &str) -> rusqlite::Result<Rows> {
    let mut st = c.prepare(sql)?;
    let n = st.column_count();
    st.query_map([], |r| (0..n).map(|i| r.get(i)).collect())?
        .collect()
}

/// Refuses to begin a restore that an earlier release accepted: core.db has that release's schema, in the
/// backup or in the instance it replaces, and the password and the edges' state couldn't be carried over.
/// Whatever else is wrong with either is the install's to judge.
pub(super) fn same_schemas(
    data_dir: &Path,
    candidate: &Path,
    core: &crate::db::schema::Schema,
) -> Result<(), crate::error::ExitError> {
    for dir in [data_dir, candidate] {
        if crate::db::schema::is_earlier(dir, core)? {
            return Err(crate::error::ExitError::config(format!(
                "{} has the schema of an earlier release. Finish the accepted restore with the release that \
                 accepted it, then install this one",
                dir.join("core.db").display()
            )));
        }
    }
    Ok(())
}

/// Into memory: the edges' own state is a few rows per edge. `None` for another schema version.
fn read_local(current: &Path) -> rusqlite::Result<Option<Local>> {
    use rusqlite::OpenFlags;
    // Never created here: it is there, or it says so.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let c = rusqlite::Connection::open_with_flags(current, flags)?;
    c.busy_timeout(std::time::Duration::from_secs(5))?;
    let v: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if v != i64::from(crate::db::schema::CORE.version) {
        return Ok(None);
    }
    Ok(Some(Local {
        account: rows(&c, "SELECT * FROM ui_account")?,
        edges: rows(&c, "SELECT id, key_sha256 FROM edges")?,
        tables: EDGE_TABLES
            .iter()
            .map(|t| Ok((*t, rows(&c, &format!("SELECT edge_id, * FROM \"{t}\""))?)))
            .collect::<rusqlite::Result<_>>()?,
    }))
}

/// Whether SQLite takes the database for damaged, or it isn't core's: a recovery may be the remedy for
/// it. Any other failure (no free file descriptor, a full disk) says nothing about it.
///
/// Nor does this alone: a read that fails with `EIO` past the first page is "malformed" to SQLite as
/// well ([`reads_whole`]).
fn seems_damaged(e: &rusqlite::Error) -> bool {
    use rusqlite::ffi;
    let rusqlite::Error::SqliteFailure(f, _) = e else {
        // A row that isn't what its table says.
        return true;
    };
    match f.extended_code.get() {
        // Shorter than its header says, or what SQLite makes of a read error.
        ffi::SQLITE_IOERR_SHORT_READ | ffi::SQLITE_IOERR_CORRUPTFS | ffi::SQLITE_IOERR_DATA => true,
        code => matches!(
            code & 0xff,
            // `SQLITE_ERROR`: a table or column is missing.
            ffi::SQLITE_CORRUPT | ffi::SQLITE_NOTADB | ffi::SQLITE_ERROR | ffi::SQLITE_TOOBIG
        ),
    }
}

/// Reads the database's files to their end: what SQLite takes for damage is damage only if they can be
/// read at all.
fn reads_whole(db: &Path) -> std::io::Result<()> {
    for file in [db.to_owned(), db.with_extension("db-wal")] {
        match fs::File::open(&file) {
            Ok(mut f) => std::io::copy(&mut f, &mut std::io::sink())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
    }
    Ok(())
}

/// What stays local from the data directory's `core.db`; `None` when there is none, or a damaged one.
/// One that can't be read is an error, after two more tries: it may be whole, and going on would
/// silently give up its admin password.
fn current_local(data_dir: &Path) -> Result<Option<Local>> {
    let current = data_dir.join("core.db");
    let mut waits = [50, 200].into_iter();
    loop {
        let (mut why, damaged) = match exists(&current) {
            Ok(false) => return Ok(None),
            Err(e) => (format!("{e:#}"), false),
            Ok(true) => match read_local(&current) {
                Ok(Some(local)) => return Ok(Some(local)),
                Ok(None) => {
                    tracing::warn!(
                        "the current core.db has another schema version; nothing is carried into the recovered instance"
                    );
                    return Ok(None);
                }
                Err(e) => (e.to_string(), seems_damaged(&e)),
            },
        };
        if let Some(ms) = waits.next() {
            tracing::warn!(error = %why, "cannot read the current core.db; trying again");
            std::thread::sleep(std::time::Duration::from_millis(ms));
            continue;
        }
        if damaged {
            match reads_whole(&current) {
                Ok(()) => {
                    tracing::warn!(error = %why, "the current core.db is damaged; nothing is carried into the recovered instance");
                    return Ok(None);
                }
                Err(e) => why = e.to_string(),
            }
        }
        bail!(
            "core.db can't be read, so its admin password and the edges' state can't be taken over. \
             Nothing was changed. If this stays so, stop core, move core.db, core.db-wal and \
             core.db-shm out of {} and run `picket-core recover` again: the backup's admin password \
             applies afterwards. Do both as core's user. Reason: {why}",
            data_dir.display()
        );
    }
}

fn insert(c: &rusqlite::Connection, table: &str, row: &[rusqlite::types::Value]) -> rusqlite::Result<()> {
    let marks = vec!["?"; row.len()].join(", ");
    c.execute(
        &format!("INSERT INTO main.\"{table}\" VALUES ({marks})"),
        rusqlite::params_from_iter(row),
    )?;
    Ok(())
}

/// Copies `local` into the candidate: the admin account, when there is one, and the edges' own state for
/// edges whose id and key match (module docs). Any error fails the install (nothing moved yet).
fn carry_local(c: &rusqlite::Connection, local: &Local) -> Result<()> {
    if !local.account.is_empty() {
        c.execute("DELETE FROM main.ui_account", [])
            .context("carry the admin account into the candidate")?;
        for row in &local.account {
            insert(c, "ui_account", row).context("carry the admin account into the candidate")?;
        }
    }
    // Edges are few: compared as SQLite values.
    let mut same = Vec::new();
    for e in &local.edges {
        let found = c
            .query_row(
                "SELECT 1 FROM main.edges WHERE id = ?1 AND key_sha256 = ?2",
                rusqlite::params_from_iter(e),
                |_| Ok(()),
            )
            .optional()
            .context("read the candidate's edges")?;
        if found.is_some() {
            same.push(e[0].clone());
        }
    }
    for (t, rows) in &local.tables {
        for id in &same {
            c.execute(&format!("DELETE FROM main.\"{t}\" WHERE edge_id = ?1"), [id])
                .with_context(|| format!("carry {t} into the candidate"))?;
        }
        for row in rows.iter().filter(|r| same.contains(&r[0])) {
            insert(c, t, &row[1..]).with_context(|| format!("carry {t} into the candidate"))?;
        }
    }
    // The alerts come from the backup, so a carried grant's alert id may be missing there or be
    // (or later become) another alert's. It keeps only its own refusal's alert, found by its key
    // (`edges::grants::refusal_key`); without one, the start raises and links it again.
    for id in &same {
        c.execute(
            "UPDATE main.edge_grants AS g SET alert_id = (
                 SELECT a.id FROM main.alerts a
                 WHERE a.dedupe_key = 'temporary_allow_refused:' || g.edge_id || ':' || g.grant_id)
             WHERE g.edge_id = ?1 AND g.alert_id IS NOT NULL",
            [id],
        )
        .context("link the carried grants to the candidate's alerts")?;
    }
    Ok(())
}

/// Writes into the candidate's `core.db` at `cand_db` what stays with the instance being
/// replaced (decision record 0240, What stays local), from the data directory's `core.db` when
/// there is one, and a new dataset id; returns that id. Run again after an interruption, it
/// writes the same rows: each table is replaced, not added to.
///
/// - The admin password (`ui_account`): whoever recovers is signed in with it. Sessions live in
///   memory only, so none survives the restart either way.
/// - The edges' own state ([`EDGE_TABLES`]) of every edge both have with the same id and key; a
///   grant's alert id is set anew, since the alerts come from the backup.
/// - No named version shows when it was applied until the edge reports it again: every
///   `edge_named` row is named anew, with no activation.
///
/// A damaged current `core.db` (the recovery is its remedy) carries nothing, with a warning. One that
/// can't be read is an error ([`current_local`]).
pub fn carry(data_dir: &Path, cand_db: &Path) -> Result<String> {
    let local = current_local(data_dir)?;
    let mut c = rusqlite::Connection::open(cand_db).with_context(|| format!("open {}", cand_db.display()))?;
    c.busy_timeout(std::time::Duration::from_secs(5))?;
    let now = crate::clock::host_now_ts();
    let dataset = super::new_dataset_id();
    let tx = c.transaction()?;
    if let Some(local) = &local {
        carry_local(&tx, local)?;
    }
    tx.execute("UPDATE edge_named SET active_at = NULL, named_at = ?1", [&now])?;
    tx.execute("DELETE FROM dataset", [])?;
    tx.execute(
        "INSERT INTO dataset(id, since, source) VALUES (?1, ?2, 'recovery')",
        rusqlite::params![dataset, now],
    )?;
    tx.commit()?;
    Ok(dataset)
}
