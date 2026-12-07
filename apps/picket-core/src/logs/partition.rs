//! Hourly query-log partitions `logs/YYYY-MM-DDTHH.db` (storage.md §2, §3, §5).
//!
//! Partitions are never migrated: each keeps the log schema it was created with, and a new one
//! gets the running release's ([`LOG_SCHEMA`]). Log schema changes only add tables and nullable
//! or defaulted columns, so any release reads and writes any partition by the columns both know:
//! a table or column the partition lacks reads as empty or its default, and writes leave it out
//! ([`Partition::insert`], [`Partition::select_list`]). A newer partition is never a reason to
//! exit.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use jiff::tz::Offset;
use jiff::{Timestamp, civil};
use rusqlite::{Connection, ToSql};

pub const LOGS_DIR: &str = "logs";

/// The log schema version of partitions this release creates (`PRAGMA user_version`).
pub const LOG_SCHEMA_VERSION: u32 = 8;

/// The table of `q` records only core's transition replay takes (decision record 0043): the
/// profile's `query_log` doesn't keep them. Nothing but the replay reads it; its rows go once
/// their activation window is checked, or with the partition.
pub const TRANSITION_ONLY: &str = "transition_only";

/// The log schema, version 7: version 1, plus `events.reason_json` and `events.edns_json` (v2:
/// the whole `reason`, with the deciding value and `cold`, and the client's OPT; api.md §5), plus
/// `events.cold_check` (v3: the result of core's check of the record's unchecked cold lookups,
/// core.md §6) and the index on `bundle` the tiering dry run reads a bundle's blocks by
/// (bundles.md §2; a partition without it is scanned), plus `events.selected` (v4: how the edge
/// chose the record's profile, UI need A-4; NULL in older partitions and from older edges, which
/// reads as "not recorded"), plus `events.attempt_id`, `events.publication_id` and
/// `events.temp_allowed` (v5: snapshot ids and response-stage temporary-allow marker for #153 §4
/// transition replay check, with partial index `events_attempt`), and `events.trace_json` (v6:
/// the optional waterfall, read only for a query's detail), and the table [`TRANSITION_ONLY`] (v7:
/// records the query log doesn't keep, held for the transition replay only, with the `events`
/// columns the replay reads and the answer's wire inline, so dropping a row drops its answer, and
/// `transition_only_seen`, the key of every such record, kept or not, which outlives the rows for
/// dedupe, and `transition_only_totals`, its counts per attempt, for the window's; decision record
/// 0043). Core's progress through a
/// partition (the analysis, retro-match) is kept in core.db, never here, so it works on
/// partitions of every version. Later versions only add tables and nullable or defaulted columns.
pub const LOG_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS events (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    version_set INTEGER,
    listener TEXT,
    proto TEXT,
    client_ip TEXT,
    device TEXT,
    profile TEXT,
    qname TEXT,
    qtype TEXT,
    rcode TEXT,
    decision TEXT,
    step INTEGER,
    bundle TEXT,
    rule_key TEXT,
    match_kind TEXT,
    stage TEXT,
    block_id TEXT,
    answers_json TEXT,
    targets_json TEXT,
    truncated INTEGER NOT NULL DEFAULT 0,
    response BLOB,
    tc INTEGER NOT NULL DEFAULT 0,
    answer_id TEXT,
    received_at TEXT,
    age_s INTEGER,
    answer_missing INTEGER NOT NULL DEFAULT 0,
    wire_check TEXT,
    trial_check TEXT,
    client_do INTEGER,
    cname_json TEXT,
    lookups_json TEXT,
    cold_unchecked_json TEXT,
    upstream_json TEXT,
    fw_json TEXT,
    timings_json TEXT,
    reason_json TEXT,
    edns_json TEXT,
    cold_check TEXT,
    selected TEXT,
    attempt_id TEXT,
    publication_id INTEGER,
    temp_allowed INTEGER NOT NULL DEFAULT 0,
    trace_json TEXT,
    PRIMARY KEY (edge_id, boot, seq)
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_qname ON events(qname);
CREATE INDEX IF NOT EXISTS events_client_ip ON events(client_ip);
CREATE INDEX IF NOT EXISTS events_device ON events(device);
CREATE INDEX IF NOT EXISTS events_decision ON events(decision);
CREATE INDEX IF NOT EXISTS events_bundle ON events(bundle) WHERE bundle IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_attempt ON events(edge_id, attempt_id) WHERE attempt_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS answers (
    id TEXT PRIMARY KEY,
    wire BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS answered_names (
    qname TEXT NOT NULL,
    profile TEXT NOT NULL,
    PRIMARY KEY (qname, profile)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS answered_ips (
    ip TEXT NOT NULL,
    profile TEXT NOT NULL,
    PRIMARY KEY (ip, profile)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS attribution (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    matches_json TEXT,
    status TEXT NOT NULL,
    PRIMARY KEY (edge_id, boot, seq)
);

CREATE TABLE IF NOT EXISTS would_blocks (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    bundle_id TEXT NOT NULL,
    head_id TEXT NOT NULL,
    key TEXT,
    stage TEXT,
    matches_json TEXT,
    status TEXT,
    PRIMARY KEY (edge_id, boot, seq, bundle_id)
);
CREATE INDEX IF NOT EXISTS would_blocks_bundle ON would_blocks(bundle_id);

CREATE TABLE IF NOT EXISTS version_sets (
    id INTEGER PRIMARY KEY,
    blake3 TEXT NOT NULL UNIQUE,
    versions_json TEXT NOT NULL
);

-- `id` is the rowid the replay's cursor follows: AUTOINCREMENT, so a row inserted after the
-- replay dropped the rows it checked never takes a rowid at or below the cursor.
CREATE TABLE IF NOT EXISTS transition_only (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    version_set INTEGER,
    listener TEXT,
    proto TEXT,
    client_ip TEXT,
    device TEXT,
    profile TEXT,
    qname TEXT,
    qtype TEXT,
    rcode TEXT,
    decision TEXT,
    step INTEGER,
    bundle TEXT,
    rule_key TEXT,
    match_kind TEXT,
    stage TEXT,
    block_id TEXT,
    answers_json TEXT,
    targets_json TEXT,
    truncated INTEGER NOT NULL DEFAULT 0,
    response BLOB,
    tc INTEGER NOT NULL DEFAULT 0,
    answer_id TEXT,
    answer_wire BLOB,
    received_at TEXT,
    age_s INTEGER,
    answer_missing INTEGER NOT NULL DEFAULT 0,
    client_do INTEGER,
    cname_json TEXT,
    lookups_json TEXT,
    cold_unchecked_json TEXT,
    upstream_json TEXT,
    fw_json TEXT,
    timings_json TEXT,
    reason_json TEXT,
    edns_json TEXT,
    selected TEXT,
    attempt_id TEXT NOT NULL,
    publication_id INTEGER,
    temp_allowed INTEGER NOT NULL DEFAULT 0,
    UNIQUE (edge_id, boot, seq)
);
CREATE INDEX IF NOT EXISTS transition_only_attempt ON transition_only(edge_id, attempt_id);

-- The key of every transition-only record that reached the partition, kept when its row goes: a
-- batch the edge sends again after the window was checked (its ack lost) is still a duplicate.
-- `kept` 0: past its window's bound.
CREATE TABLE IF NOT EXISTS transition_only_seen (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    attempt_id TEXT NOT NULL,
    kept INTEGER NOT NULL,
    PRIMARY KEY (edge_id, boot, seq)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS transition_only_seen_attempt ON transition_only_seen(edge_id, attempt_id);

-- Per attempt, how many keys transition_only_seen holds, kept and not: kept with each new key in
-- its transaction, so reading a window's totals costs one row, however many records it had.
-- `kept_deduct` / `not_kept_deduct` (against preceding partition) and `next_not_kept_deduct`
-- (against following partition) persist directional pre-epoch overlap deductions so counts stay
-- accurate after retention deletes adjacent partitions and across Core reopen.
CREATE TABLE IF NOT EXISTS transition_only_totals (
    edge_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    kept INTEGER NOT NULL,
    not_kept INTEGER NOT NULL,
    kept_deduct INTEGER NOT NULL DEFAULT 0,
    not_kept_deduct INTEGER NOT NULL DEFAULT 0,
    next_not_kept_deduct INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (edge_id, attempt_id)
) WITHOUT ROWID;
"#;

/// The file name of the partition holding `t`'s hour (UTC).
pub fn partition_file_name(t: &Timestamp) -> String {
    format!("{}.db", t.strftime("%Y-%m-%dT%H"))
}

/// The key of `t`'s hour in core.db's per-partition tables (`log_progress.hour`): the
/// partition's file stem, `YYYY-MM-DDTHH` (UTC).
pub fn hour_key(t: &Timestamp) -> String {
    t.strftime("%Y-%m-%dT%H").to_string()
}

/// The hour a `log_progress.hour` key stands for.
pub fn parse_hour_key(key: &str) -> Option<Timestamp> {
    parse_partition_name(&format!("{key}.db"))
}

/// The hour a partition file name stands for, if it is one.
pub fn parse_partition_name(name: &str) -> Option<Timestamp> {
    let stem = name.strip_suffix(".db")?;
    if !(13..=14).contains(&stem.len()) {
        return None;
    }
    let dt = civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", format!("{stem}:00:00")).ok()?;
    // The first representable hour starts partway through the hour named on disk.
    let hour = Offset::UTC.to_timestamp(dt).unwrap_or(Timestamp::MIN);
    (hour_key(&hour) == stem).then_some(hour)
}

/// The start of `t`'s hour.
pub fn hour_start(t: &Timestamp) -> Timestamp {
    // Floor in whole seconds toward -infinity: `Timestamp::as_second` truncates toward zero (so a
    // pre-epoch timestamp like `XX:59:59.999999Z` has the next whole second with a negative
    // `subsec_nanosecond`), and `Timestamp::round` would round half up (11:42 → 12:00).
    let s = t.as_second() - i64::from(t.subsec_nanosecond() < 0);
    Timestamp::from_second(s - s.rem_euclid(3600)).unwrap_or(Timestamp::MIN)
}

/// The exclusive end of `t`'s hour (the next whole-hour boundary, saturating at `Timestamp::MAX`).
pub(crate) fn hour_end(t: &Timestamp) -> Timestamp {
    let s = t.as_second() - i64::from(t.subsec_nanosecond() < 0);
    let secs_left = 3600 - s.rem_euclid(3600);
    let floor = Timestamp::from_second(s).unwrap_or(Timestamp::MIN);
    picket_api::time::saturating_add(floor, jiff::SignedDuration::from_secs(secs_left))
}

/// The next partition may contain a legacy record from the final second of a pre-epoch
/// hour. Storage truncates nanoseconds to microseconds, so even a stored whole second can
/// represent a formerly misfiled fractional instant.
pub(crate) fn possible_legacy_hour(t: &Timestamp) -> Option<Timestamp> {
    let second = t.as_second() - i64::from(t.subsec_nanosecond() < 0);
    if second < 0 && second.rem_euclid(3600) == 3599 {
        Timestamp::from_second(second + 1).ok()
    } else {
        None
    }
}

/// The directory of partitions.
#[derive(Clone, Debug)]
pub struct LogStore {
    dir: PathBuf,
}

impl LogStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.join(LOGS_DIR),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path_for(&self, hour: &Timestamp) -> PathBuf {
        self.dir.join(partition_file_name(hour))
    }

    /// Opens the partition for `hour`, creating it with this release's schema when `create` is
    /// set and it doesn't exist. `None` when it doesn't exist and `create` is off.
    pub fn open(&self, hour: &Timestamp, create: bool) -> Result<Option<Partition>> {
        let path = self.path_for(hour);
        if !create {
            if !path.try_exists()? {
                return Ok(None);
            }
            return Partition::open_existing(&path);
        }
        crate::util::ensure_dir(&self.dir)?;
        Partition::open(&path).map(Some)
    }

    /// Every partition file, oldest first.
    pub fn list(&self) -> Result<Vec<(Timestamp, PathBuf)>> {
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        for ent in rd {
            let ent = ent?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if let Some(h) = parse_partition_name(&name) {
                out.push((h, ent.path()));
            }
        }
        out.sort();
        Ok(out)
    }

    /// Deletes a whole partition with its WAL and SHM (retention, storage.md §4).
    pub fn delete(&self, hour: &Timestamp) -> Result<()> {
        let path = self.path_for(hour);
        for p in [
            path.clone(),
            PathBuf::from(format!("{}-wal", path.display())),
            PathBuf::from(format!("{}-shm", path.display())),
        ] {
            match std::fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("remove {}", p.display())),
            }
        }
        Ok(())
    }
}

/// One open partition with its column map.
pub struct Partition {
    pub conn: Connection,
    /// The partition's log schema version (any; newer is fine).
    pub schema_version: u32,
    columns: HashMap<String, BTreeSet<String>>,
}

impl Partition {
    /// Opens (or creates) a partition file: WAL, `synchronous=FULL` (a batch is durable before
    /// it is acked, storage.md §2). A new file gets [`LOG_SCHEMA`].
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
        Self::finish_open(path, conn, true)
    }

    /// Opens an existing initialized partition file without `SQLITE_OPEN_CREATE` so a concurrent
    /// retention delete cannot be defeated by recreating an empty partition file on disk, and an
    /// interrupted zero-table creation is treated as absent by read-only paths until the creating
    /// open path initializes `LOG_SCHEMA`.
    pub fn open_existing(path: &Path) -> Result<Option<Self>> {
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = match Connection::open_with_flags(path, flags) {
            Ok(c) => c,
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::CannotOpen && !path.try_exists().unwrap_or(true) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
        };
        let p = Self::finish_open(path, conn, false)?;
        if !p.has_table("events") {
            return Ok(None);
        }
        Ok(Some(p))
    }

    fn finish_open(path: &Path, conn: Connection, init_if_empty: bool) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            bail!("{} refused WAL mode", path.display());
        }
        conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA cache_size = -4096;")?;
        if init_if_empty {
            let tables: i64 = conn.query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table'",
                [],
                |r| r.get(0),
            )?;
            if tables == 0 {
                let tx = conn.unchecked_transaction()?;
                tx.execute_batch(LOG_SCHEMA)?;
                tx.pragma_update(None, "user_version", LOG_SCHEMA_VERSION)?;
                tx.commit()?;
            }
        }
        let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let mut p = Self {
            conn,
            schema_version: u32::try_from(v).unwrap_or(0),
            columns: HashMap::new(),
        };
        p.refresh_columns()?;
        Ok(p)
    }

    /// Re-reads the partition's tables and columns.
    pub fn refresh_columns(&mut self) -> Result<()> {
        self.columns.clear();
        let tables: Vec<String> = {
            let mut st = self
                .conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
            st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
        };
        for t in tables {
            let cols = table_columns(&self.conn, &t)?;
            self.columns.insert(t, cols);
        }
        Ok(())
    }

    pub fn has_table(&self, table: &str) -> bool {
        self.columns.contains_key(table)
    }

    pub fn has_column(&self, table: &str, column: &str) -> bool {
        self.columns.get(table).is_some_and(|c| c.contains(column))
    }

    /// Migrates an existing schema-7 `transition_only_totals` table in place to add persistent
    /// directional cross-partition overlap deduction columns (`kept_deduct`, `not_kept_deduct`,
    /// `next_not_kept_deduct`). No-op if the table is absent (schema <= 6) or already migrated;
    /// safe across concurrent connections.
    pub fn ensure_transition_deduct_columns(&mut self) -> Result<()> {
        if !self.has_table("transition_only_totals")
            || (self.has_column("transition_only_totals", "kept_deduct")
                && self.has_column("transition_only_totals", "not_kept_deduct")
                && self.has_column("transition_only_totals", "next_not_kept_deduct"))
        {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let cols = table_columns(&tx, "transition_only_totals")?;
        for col in ["kept_deduct", "not_kept_deduct", "next_not_kept_deduct"] {
            if !cols.contains(col) {
                tx.execute_batch(&format!(
                    "ALTER TABLE transition_only_totals ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0;"
                ))?;
            }
        }
        let cur_ver: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let cur_u32 = u32::try_from(cur_ver).unwrap_or(0);
        if cur_u32 < LOG_SCHEMA_VERSION {
            tx.pragma_update(None, "user_version", LOG_SCHEMA_VERSION)?;
        }
        tx.commit()?;
        self.schema_version = cur_u32.max(LOG_SCHEMA_VERSION);
        self.refresh_columns()?;
        Ok(())
    }

    /// The columns of `table` this partition holds.
    pub fn columns(&self, table: &str) -> Option<&BTreeSet<String>> {
        self.columns.get(table)
    }

    /// Inserts a row, writing only the columns the partition knows; the others are left out
    /// (storage.md §5). Returns `Ok(false)` when the partition lacks the table.
    pub fn insert(
        &self,
        table: &str,
        values: &[(&str, &dyn ToSql)],
        or_ignore: bool,
    ) -> rusqlite::Result<bool> {
        let Some(cols) = self.columns.get(table) else {
            return Ok(false);
        };
        let known: Vec<&(&str, &dyn ToSql)> = values.iter().filter(|(c, _)| cols.contains(*c)).collect();
        if known.is_empty() {
            return Ok(false);
        }
        let names: Vec<String> = known.iter().map(|(c, _)| quote_ident(c)).collect();
        let marks: Vec<String> = (1..=known.len()).map(|i| format!("?{i}")).collect();
        let sql = format!(
            "INSERT {}INTO {} ({}) VALUES ({})",
            if or_ignore { "OR IGNORE " } else { "" },
            quote_ident(table),
            names.join(", "),
            marks.join(", ")
        );
        let params: Vec<&dyn ToSql> = known.iter().map(|(_, v)| *v).collect();
        self.conn.prepare_cached(&sql)?.execute(params.as_slice())?;
        Ok(true)
    }

    /// A SELECT list for `wanted` columns of `table`: each column the partition lacks is
    /// replaced by its default (`NULL` unless given) under its own name, so callers read every
    /// partition alike.
    pub fn select_list(&self, table: &str, wanted: &[(&str, &str)]) -> String {
        wanted
            .iter()
            .map(|(col, default)| {
                if self.has_column(table, col) {
                    quote_ident(col)
                } else {
                    format!("{} AS {}", default, quote_ident(col))
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The column names of `table` (`PRAGMA table_info`).
pub fn table_columns(conn: &Connection, table: &str) -> Result<BTreeSet<String>> {
    let mut st = conn.prepare(&format!("PRAGMA table_info({})", quote_ident(table)))?;
    let cols = st
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(cols)
}

fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let t = "2026-11-13T10:22:01Z".parse::<Timestamp>().unwrap();
        assert_eq!(partition_file_name(&t), "2026-11-13T10.db");
        assert_eq!(parse_partition_name("2026-11-13T10.db").unwrap(), hour_start(&t));
        assert!(parse_partition_name("2026-11-13T10.db-wal").is_none());
        assert!(parse_partition_name("core.db").is_none());
    }

    #[test]
    fn signed_year_partitions_reopen_in_chronological_order() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let hours = [
            Timestamp::MIN,
            "-001000-06-01T03:00:00Z".parse().unwrap(),
            "-000999-06-01T03:00:00Z".parse().unwrap(),
            "-000001-12-31T23:00:00Z".parse().unwrap(),
            "0000-01-01T00:00:00Z".parse().unwrap(),
        ];
        for hour in hours.iter().rev() {
            store.open(hour, true).unwrap().unwrap();
            assert_eq!(parse_hour_key(&hour_key(hour)), Some(*hour));
        }
        let expected: Vec<_> = hours.iter().map(|t| (*t, store.path_for(t))).collect();
        assert_eq!(store.list().unwrap(), expected);
        for (hour, _) in expected {
            assert!(store.open(&hour, false).unwrap().is_some());
        }
        assert!(parse_partition_name("-0001-12-31T23.db").is_none());
    }

    /// Golden (F5: partition file names and `log_progress.hour` keys; plan §5 step 1, unchanged
    /// after the move to jiff).
    #[test]
    fn golden_partition_names() {
        use picket_api::time::golden::{ROWS, ts_from_nanos};
        let f1 = picket_api::time::format_micros;
        for r in ROWS {
            let t = ts_from_nanos(r.nanos);
            let name = format!("{}.db", r.hour);
            assert_eq!(partition_file_name(&t), name, "{}", r.name);
            assert_eq!(hour_key(&t), r.hour, "{}", r.name);
            assert_eq!(f1(&hour_start(&t)), r.hour_start, "{}", r.name);
            assert_eq!(
                parse_partition_name(&name).as_ref().map(f1).as_deref(),
                Some(r.hour_start),
                "{}",
                r.name
            );
            assert_eq!(
                parse_hour_key(r.hour).as_ref().map(f1).as_deref(),
                Some(r.hour_start),
                "{}",
                r.name
            );
        }
        for name in [
            "2026-11-13T10",
            "2026-11-13T10.DB",
            "2026-11-13T10.db.db",
            "2026-11-13T1.db",
            "2026-11-13T100.db",
            "2026-11-13T24.db",
            "2026-02-30T00.db",
            "2026-11-13 10.db",
            "2026-11-13t10.db",
            "2026-11-13T+1.db",
            "2026_11_13T10.db",
            "x026-11-13T10.db",
            "20261-1-13T10.db",
        ] {
            assert_eq!(parse_partition_name(name), None, "{name}");
        }
    }

    #[test]
    fn create_insert_and_tolerate_other_schemas() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let hour = hour_start(&Timestamp::now());
        let p = store.open(&hour, true).unwrap().unwrap();
        assert_eq!(p.schema_version, LOG_SCHEMA_VERSION);
        assert!(p.has_column("events", "trial_check"));
        // A column a future release added is left out on write.
        let wrote = p
            .insert(
                "events",
                &[
                    ("edge_id", &"e-01"),
                    ("boot", &"b1"),
                    ("seq", &1i64),
                    ("ts", &"2026-11-13T10:22:01.000000Z"),
                    ("future_column", &"x"),
                ],
                false,
            )
            .unwrap();
        assert!(wrote);
        assert!(!p.insert("future_table", &[("a", &1i64)], false).unwrap());

        // An older partition without `trial_check` reads it as its default.
        let old = d.path().join("old.db");
        {
            let c = Connection::open(&old).unwrap();
            c.execute_batch(
                "CREATE TABLE events (edge_id TEXT, boot TEXT, seq INTEGER, ts TEXT); PRAGMA user_version = 0;",
            )
            .unwrap();
            c.execute("INSERT INTO events VALUES ('e', 'b', 1, 't')", [])
                .unwrap();
        }
        let op = Partition::open(&old).unwrap();
        assert!(!op.has_column("events", "trial_check"));
        let list = op.select_list("events", &[("seq", "0"), ("trial_check", "NULL")]);
        let (seq, tc): (i64, Option<String>) = op
            .conn
            .query_row(&format!("SELECT {list} FROM events"), [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(seq, 1);
        assert!(tc.is_none());
        // A newer partition is fine too.
        op.conn.execute_batch("PRAGMA user_version = 99").unwrap();
        assert_eq!(Partition::open(&old).unwrap().schema_version, 99);

        assert_eq!(store.list().unwrap().len(), 1);
        store.delete(&hour).unwrap();
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn hour_start_and_hour_end_handle_pre_epoch_subseconds_and_extremes() {
        let us = jiff::SignedDuration::from_micros(1);
        let cases = [
            Timestamp::MIN,
            "-000006-12-31T23:00:00Z".parse().unwrap(),
            "-000001-12-31T23:00:00Z".parse().unwrap(),
            "0000-01-01T00:00:00Z".parse().unwrap(),
            "1969-12-31T23:00:00Z".parse().unwrap(),
            "1970-01-01T00:00:00Z".parse().unwrap(),
            "2026-12-06T15:00:00Z".parse().unwrap(),
        ];
        for hour in cases {
            assert_eq!(hour_start(&hour), hour, "hour_start({hour})");
            let first_after = picket_api::time::saturating_add(hour, us);
            assert_eq!(hour_start(&first_after), hour, "hour_start({first_after})");
            let end = hour_end(&hour);
            assert!(end > hour, "hour_end({hour}) = {end}");
            let last_micro = picket_api::time::saturating_sub(end, us);
            assert_eq!(
                hour_start(&last_micro),
                hour,
                "last microsecond {last_micro} must remain in hour {hour}"
            );
            assert_eq!(hour_start(&end), end, "next hour boundary {end}");
        }
        // `Timestamp::MIN`'s partial first hour ends at `-009999-01-02T02:00:00Z`.
        assert_eq!(
            hour_end(&Timestamp::MIN),
            "-009999-01-02T02:00:00Z".parse::<Timestamp>().unwrap()
        );
        // `Timestamp::MAX` saturates cleanly without panicking.
        let max_hour = hour_start(&Timestamp::MAX);
        assert_eq!(hour_end(&max_hour), Timestamp::MAX);

        // Include the ambiguous stored whole second and exclude the following hour boundary.
        let legacy_cases = [
            ("-009999-01-02T01:59:59.500000Z", Some("-009999-01-02T02:00:00Z")),
            ("-000006-12-31T23:59:59.500000Z", Some("-000005-01-01T00:00:00Z")),
            ("-000001-12-31T23:59:59.500000Z", Some("0000-01-01T00:00:00Z")),
            ("0000-01-01T00:59:59.500000Z", Some("0000-01-01T01:00:00Z")),
            ("1969-12-31T23:59:59.500000Z", Some("1970-01-01T00:00:00Z")),
            ("1969-12-31T23:59:59.000000100Z", Some("1970-01-01T00:00:00Z")),
            ("1969-12-31T23:59:59.000000Z", Some("1970-01-01T00:00:00Z")),
            ("1969-12-31T23:00:00Z", None),
            ("1969-12-31T23:59:58.500000Z", None),
            ("1970-01-01T00:59:59.500000Z", None),
            ("2026-12-06T15:59:59.500000Z", None),
        ];
        for (input, want) in legacy_cases {
            let t: Timestamp = input.parse().unwrap();
            let want = want.map(|s| s.parse::<Timestamp>().unwrap());
            assert_eq!(possible_legacy_hour(&t), want, "possible_legacy_hour({input})");
        }
    }

    #[test]
    fn open_existing_treats_uninitialized_zero_table_file_as_absent_until_created() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let hour: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
        let path = store.path_for(&hour);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // Simulate a process crash after SQLite created the file but before LOG_SCHEMA committed.
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch("PRAGMA journal_mode = WAL;").unwrap();
        drop(raw);

        assert!(
            store.open(&hour, false).unwrap().is_none(),
            "non-creating open must treat an uninitialized zero-table partition as absent"
        );
        let initialized = store
            .open(&hour, true)
            .unwrap()
            .expect("creating open must still initialize LOG_SCHEMA on an empty file");
        assert!(initialized.has_table("events"));
        drop(initialized);
        assert!(
            store.open(&hour, false).unwrap().is_some(),
            "once initialized, non-creating open must return the partition"
        );
    }
}
