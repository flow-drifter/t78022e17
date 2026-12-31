//! Hourly query-log partitions `logs/YYYY-MM-DDTHH.db` (storage.md §2, §3, §5).
//!
//! Partitions are never migrated: each keeps the log schema it was created with, and a new one
//! gets the running release's ([`LOG_SCHEMA`]). Log schema changes only add tables and nullable
//! or defaulted columns, so any release reads and writes any partition by the columns both know:
//! a table or column the partition lacks reads as empty or its default, and writes leave it out
//! ([`Partition::insert`], [`super::record::select_sql_from`]). A newer partition is never a
//! reason to exit. An instance keeps those of every release it has run for as long as its logs are
//! kept, so old forms stay readable whatever the upgrade floor is.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use jiff::tz::Offset;
use jiff::{Timestamp, civil};
use picket_api::files::MissingFile as _;
use rusqlite::{Connection, OpenFlags, ToSql};

pub const LOGS_DIR: &str = "logs";

/// What the name of a damaged partition set aside ends in ([`LogStore::set_aside`]), before the
/// `-wal` or `-shm` of the files beside it.
const DAMAGED: &str = ".damaged";

/// The log schema version of partitions this release creates (`PRAGMA user_version`).
pub const LOG_SCHEMA_VERSION: u32 = 15;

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
/// 0043), and the UniFi evidence of an edge's record (v8, #729): `events.mac`,
/// `events.network`, `events.assignment`, `events.refusal` and `events.device_key`.
/// Temporary transition checks (v9) use the assignment, refusal and device key for policy
/// replay. v10 drops `events.ctags`: a query's `$ctag` follows from its profile. v11 adds
/// `events.link` for the ingress link index recorded on kept queries. v13 adds `events.ttl_cap`,
/// for the TTLs of an answer passed by a temporary allow. v14 leaves [`CLOSED_INDEXES`] to the
/// hour's close. v15 drops `block_id` and `cold_unchecked_json` from [`TRANSITION_ONLY`]: a query
/// with either is always in `events`. Core's progress through a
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
    mac TEXT,
    network TEXT,
    assignment TEXT,
    refusal TEXT,
    device_key TEXT,
    link INTEGER,
    trial_only INTEGER NOT NULL DEFAULT 0,
    trials_json TEXT,
    ttl_cap INTEGER,
    PRIMARY KEY (edge_id, boot, seq)
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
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
    upstream_json TEXT,
    fw_json TEXT,
    timings_json TEXT,
    reason_json TEXT,
    edns_json TEXT,
    assignment TEXT,
    refusal TEXT,
    device_key TEXT,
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
CREATE TABLE IF NOT EXISTS transition_only_totals (
    edge_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    kept INTEGER NOT NULL,
    not_kept INTEGER NOT NULL,
    PRIMARY KEY (edge_id, attempt_id)
) WITHOUT ROWID;
"#;

/// The columns of `events` a partition gets an index of once its hour has closed
/// ([`super::retro`]). Every batch would dirty a page of each for nearly every record: kept from the
/// start they are three fifths of what an hour's records write
/// (`docs/benchmarks/log-and-metric-writes.md`). Until then a search by one of these columns reads
/// the hour by another index.
pub(super) const CLOSED_INDEXES: [&str; 3] = ["qname", "client_ip", "device"];

/// The statement that builds the index of one of [`CLOSED_INDEXES`].
pub(super) fn closed_index(column: &str) -> String {
    format!("CREATE INDEX IF NOT EXISTS events_{column} ON events({column})")
}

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
    if stem.len() != 13 {
        return None;
    }
    let dt = civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", format!("{stem}:00:00")).ok()?;
    Offset::UTC.to_timestamp(dt).ok()
}

/// The hour a file of a partition stands for, if it is one: the partition, its `-wal` or `-shm`
/// file, or any of the three set aside.
fn parse_file_name(name: &str) -> Option<Timestamp> {
    let main = name
        .strip_suffix("-wal")
        .or_else(|| name.strip_suffix("-shm"))
        .unwrap_or(name);
    parse_partition_name(main.strip_suffix(DAMAGED).unwrap_or(main))
}

/// Whether SQLite reported a file's content as damaged. A busy or unreadable file or a full disk
/// is not that.
pub(super) fn is_damage(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<rusqlite::Error>()
            .is_some_and(crate::db::evidence::is_corruption)
    })
}

/// Removes `p`, if it exists.
fn remove_if_exists(p: &Path) -> Result<()> {
    match std::fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("remove {}", p.display()))
        }
        _ => Ok(()),
    }
}

/// The start of `t`'s hour.
pub fn hour_start(t: &Timestamp) -> Timestamp {
    // Truncated in whole seconds: `Timestamp::round` would round half up (11:42 → 12:00).
    let s = t.as_second();
    Timestamp::from_second(s - s.rem_euclid(3600)).unwrap_or(*t)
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
            return Partition::open_if_exists(&path);
        }
        crate::util::ensure_dir(&self.dir)?;
        Partition::open(&path).map(Some)
    }

    /// Every partition file, oldest first.
    pub fn list(&self) -> Result<Vec<(Timestamp, PathBuf)>> {
        let mut out = Vec::new();
        let Some(rd) = std::fs::read_dir(&self.dir).missing_as_none()? else {
            return Ok(out);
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

    /// Every hour with a file on disk, oldest first: its partition, or a `-wal` or `-shm` file
    /// that a crash, or a reader opening the partition as [`Self::delete`] removed it, left
    /// without one, or a damaged partition set aside.
    pub fn hours_on_disk(&self) -> Result<Vec<Timestamp>> {
        let mut out = BTreeSet::new();
        let Some(rd) = std::fs::read_dir(&self.dir).missing_as_none()? else {
            return Ok(Vec::new());
        };
        for ent in rd {
            let name = ent?.file_name().to_string_lossy().into_owned();
            if let Some(h) = parse_file_name(&name) {
                out.insert(h);
            }
        }
        Ok(out.into_iter().collect())
    }

    /// The partition file of `hour`, its WAL and its SHM, each with the name it has when set aside.
    fn files(&self, hour: &Timestamp) -> [(PathBuf, PathBuf); 3] {
        let path = self.path_for(hour);
        ["", "-wal", "-shm"].map(|side| {
            (
                PathBuf::from(format!("{}{side}", path.display())),
                PathBuf::from(format!("{}{DAMAGED}{side}", path.display())),
            )
        })
    }

    /// Deletes a whole partition with its WAL and SHM, and a damaged one set aside for its hour
    /// (retention).
    pub fn delete(&self, hour: &Timestamp) -> Result<()> {
        for (file, aside) in self.files(hour) {
            remove_if_exists(&file)?;
            remove_if_exists(&aside)?;
        }
        Ok(())
    }

    /// Whether the partition of `hour` is damaged: reads all of it. A file that can't be opened
    /// or read says nothing about its content: an error.
    pub fn damaged(&self, hour: &Timestamp) -> Result<bool> {
        let check = || -> Result<Option<String>> {
            let Some(p) = self.open(hour, false)? else {
                return Ok(None);
            };
            let found = p.conn.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
            Ok(Some(found))
        };
        let found = match check() {
            Ok(Some(found)) if found != "ok" => found,
            Ok(_) => return Ok(false),
            Err(e) if is_damage(&e) => return Ok(true),
            Err(e) => return Err(e),
        };
        // The check reports a page the disk didn't give as a finding too, with SQLite's code.
        let unread = found
            .rsplit_once("error code=")
            .and_then(|(_, code)| code.trim().parse::<i32>().ok())
            .is_some_and(|code| code & 0xff != rusqlite::ffi::SQLITE_CORRUPT);
        if unread {
            bail!("check {}: {found}", self.path_for(hour).display());
        }
        Ok(true)
    }

    /// Renames the damaged partition of `hour`, its WAL and its SHM, so that the next record of
    /// the hour starts a new partition. Retention deletes them with the hour; an earlier one set
    /// aside for the same hour goes now.
    pub fn set_aside(&self, hour: &Timestamp) -> Result<()> {
        for (file, aside) in self.files(hour) {
            remove_if_exists(&aside)?;
            match std::fs::rename(&file, &aside) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(e).with_context(|| format!("set {} aside", file.display()));
                }
                _ => {}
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
    indexes: BTreeSet<String>,
}

impl Partition {
    /// Opens (or creates) a partition file: WAL, `synchronous=FULL` (a batch is durable before
    /// it is acked). A new file gets [`LOG_SCHEMA`].
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
        Self::configure(&conn)?;
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            bail!("{} refused WAL mode", path.display());
        }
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
        Self::load(conn)
    }

    /// Opens an existing partition file without creating it, changing its journal mode or
    /// writing a schema. Returns `Ok(None)` when the file does not exist (including when
    /// retention deletes it concurrently) or has no tables yet.
    fn open_if_exists(path: &Path) -> Result<Option<Self>> {
        if !path.try_exists()? {
            return Ok(None);
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = match Connection::open_with_flags(path, flags) {
            Ok(c) => c,
            Err(_) if !path.try_exists()? => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
        };
        let loaded = (|| -> Result<Self> {
            Self::configure(&conn)?;
            Self::load(conn)
        })();
        match loaded {
            Ok(p) if p.columns.is_empty() => Ok(None),
            Ok(p) => Ok(Some(p)),
            Err(_) if !path.try_exists()? => Ok(None),
            Err(e) => Err(e).with_context(|| format!("open {}", path.display())),
        }
    }

    fn configure(conn: &Connection) -> rusqlite::Result<()> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA cache_size = -4096;")
    }

    fn load(conn: Connection) -> Result<Self> {
        let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let mut p = Self {
            conn,
            schema_version: u32::try_from(v).unwrap_or(0),
            columns: HashMap::new(),
            indexes: BTreeSet::new(),
        };
        p.refresh_columns()?;
        Ok(p)
    }

    /// Re-reads the partition's tables, columns and indexes.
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
        let mut st = self
            .conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")?;
        self.indexes = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(())
    }

    /// Whether `events` has the index of this one of [`CLOSED_INDEXES`].
    pub(super) fn has_closed_index(&self, column: &str) -> bool {
        self.indexes.contains(&format!("events_{column}"))
    }

    pub fn has_table(&self, table: &str) -> bool {
        self.columns.contains_key(table)
    }

    pub fn has_column(&self, table: &str, column: &str) -> bool {
        self.columns.get(table).is_some_and(|c| c.contains(column))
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
        let recs = crate::logs::record::load(&op, "", &[]).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].seq, 1);
        assert!(recs[0].trial_check.is_none());
        // A newer partition is fine too.
        op.conn.execute_batch("PRAGMA user_version = 99").unwrap();
        assert_eq!(Partition::open(&old).unwrap().schema_version, 99);

        assert_eq!(store.list().unwrap().len(), 1);
        store.delete(&hour).unwrap();
        assert!(store.list().unwrap().is_empty());
    }

    /// Damage inside a partition that still opens is found, and the hour starts anew; retention
    /// finds what was set aside. A path that can't be opened isn't called damaged.
    #[test]
    fn a_damaged_partition_is_told_from_one_that_cannot_be_opened() {
        use std::io::{Seek, SeekFrom, Write};

        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let hour = hour_start(&"2026-11-13T10:22:01Z".parse::<Timestamp>().unwrap());
        assert!(!store.damaged(&hour).unwrap(), "no partition");
        let p = store.open(&hour, true).unwrap().unwrap();
        p.conn
            .execute_batch(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
                 INSERT INTO events(edge_id, boot, seq, ts) SELECT 'e', 'b', i, 't' FROM n",
            )
            .unwrap();
        // The last connection to close moves the WAL into the file.
        drop(p);
        assert!(!store.damaged(&hour).unwrap());

        let path = store.path_for(&hour);
        let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.seek(SeekFrom::End(-4096)).unwrap();
        f.write_all(&[0xff; 4096]).unwrap();
        drop(f);
        assert!(store.open(&hour, false).unwrap().is_some());
        assert!(store.damaged(&hour).unwrap());

        store.set_aside(&hour).unwrap();
        assert!(store.open(&hour, false).unwrap().is_none());
        assert!(store.list().unwrap().is_empty());
        assert_eq!(store.hours_on_disk().unwrap(), [hour]);
        drop(store.open(&hour, true).unwrap().unwrap());
        assert!(!store.damaged(&hour).unwrap());
        store.delete(&hour).unwrap();
        assert!(store.hours_on_disk().unwrap().is_empty());

        std::fs::create_dir(&path).unwrap();
        assert!(store.damaged(&hour).is_err());
    }

    #[test]
    fn open_without_create_handles_missing_empty_and_unopenable_paths() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let base = hour_start(&Timestamp::now());
        let hour = |offset: i64| base - jiff::SignedDuration::from_hours(offset);

        // Missing partition (and missing logs dir): returns None without creating either.
        assert!(store.open(&hour(0), false).unwrap().is_none());
        assert!(!store.dir().exists());

        // An empty 0-byte file (e.g. a partition being created or left by a crash) returns None
        // without writing a schema to it.
        std::fs::create_dir_all(store.dir()).unwrap();
        let empty_path = store.path_for(&hour(1));
        std::fs::write(&empty_path, b"").unwrap();
        assert!(store.open(&hour(1), false).unwrap().is_none());
        assert_eq!(std::fs::metadata(&empty_path).unwrap().len(), 0);

        // A valid SQLite file with no tables also returns None without writing a schema.
        let schemaless_path = store.path_for(&hour(2));
        {
            let c = Connection::open(&schemaless_path).unwrap();
            c.pragma_update(None, "user_version", 0).unwrap();
        }
        assert!(store.open(&hour(2), false).unwrap().is_none());
        let tables: i64 = Connection::open(&schemaless_path)
            .unwrap()
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0);

        // A directory or corrupt file at an existing path still reports an error.
        std::fs::create_dir(store.path_for(&hour(3))).unwrap();
        assert!(store.open(&hour(3), false).is_err());
        std::fs::write(store.path_for(&hour(4)), b"not a sqlite database").unwrap();
        assert!(store.open(&hour(4), false).is_err());

        // An initialized partition opens normally.
        let initialized = hour(5);
        drop(store.open(&initialized, true).unwrap().unwrap());
        let p = store.open(&initialized, false).unwrap().unwrap();
        assert!(p.has_table("events"));
    }

    #[test]
    fn open_without_create_never_recreates_a_deleted_partition() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let base = hour_start(&Timestamp::now());

        const ROUNDS: i64 = 10;
        let hours: Arc<Vec<Timestamp>> = Arc::new(
            (0..ROUNDS)
                .map(|i| base - jiff::SignedDuration::from_hours(i))
                .collect(),
        );
        let current = Arc::new(AtomicUsize::new(usize::MAX));
        let opened = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (0..2)
            .map(|_| {
                let store = store.clone();
                let hours = Arc::clone(&hours);
                let current = Arc::clone(&current);
                let opened = Arc::clone(&opened);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let i = current.load(Ordering::Acquire);
                        if i >= hours.len() {
                            std::thread::yield_now();
                            continue;
                        }
                        if store.open(&hours[i], false).unwrap().is_some() {
                            opened.fetch_add(1, Ordering::Release);
                        }
                    }
                })
            })
            .collect();

        for (i, &hour) in hours.iter().enumerate() {
            drop(store.open(&hour, true).unwrap().unwrap());
            let before = opened.load(Ordering::Acquire);
            current.store(i, Ordering::Release);
            while opened.load(Ordering::Acquire) == before {
                if readers.iter().any(|h| h.is_finished()) {
                    break;
                }
                std::thread::yield_now();
            }
            if readers.iter().any(|h| h.is_finished()) {
                break;
            }
            store.delete(&hour).unwrap();
            for _ in 0..20 {
                std::thread::yield_now();
                assert!(
                    !store.path_for(&hour).exists(),
                    "store.open(_, false) recreated the deleted partition"
                );
            }
        }

        stop.store(true, Ordering::Relaxed);
        for h in readers {
            h.join().unwrap();
        }
        for &hour in hours.iter() {
            assert!(
                !store.path_for(&hour).exists(),
                "store.open(_, false) left a recreated partition behind"
            );
        }
        assert!(
            store.list().unwrap().is_empty(),
            "deleted partition must not reappear in listing"
        );
    }
}
