//! The SQLite file `collect` keeps (README "The SQLite file"): every line a provider listed, with
//! when it was first and last seen; each check's outcome; and the module's state, so conditional
//! requests carry on after a restart. Times are `YYYY-MM-DDTHH:MM:SS.ffffffZ` (UTC, fixed width,
//! so they compare as text).
//!
//! - `provider`: the module the file collects for, its location (`epoch_key`) and its state.
//! - `files`: each file's format, the module's last run of it (`LastRun`) and when its current
//!   list was last confirmed (`seen_at`: its lines carry that `last_seen_at`).
//! - `runs`: one row per file per check.
//! - `records`: one row per distinct line per file, and per what a Suricata line gives.
//! - `provider_secrets`, `provider_tasks`: the provider's own secrets and maintenance tasks, as
//!   core keeps them (`crate::store`).

use std::collections::VecDeque;
use std::io::BufRead;
use std::path::Path;

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use picket_core::feeds::sqs as sqs_rows;
use picket_download::{FeedFormat, LastRun, SqsDelivery, SqsMessage};
use picket_provider_sdk::time::{format_micros, parse};
use picket_rules::formats::{Directive, Gives, parse_directive};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::Value;

/// Synthetic provider id used in the shared `feed_provider_sqs_messages` tables (`picket-provider-run`
/// holds one provider per SQLite file).
const RUNNER_PROVIDER: &str = "provider";

/// `PRAGMA user_version` of the schema below (and core's provider store tables). A file of
/// another version is refused, so a change needs an upgrade: the file holds what a provider listed before,
/// which can't be fetched again.
const SCHEMA_VERSION: i64 = 7;

const SCHEMA: &str = "
CREATE TABLE provider (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    module TEXT NOT NULL,
    location TEXT NOT NULL,
    state TEXT,
    patterns TEXT,
    last_ok_at TEXT,
    last_check_at TEXT,
    cooldown_until TEXT,
    failures INTEGER NOT NULL DEFAULT 0,
    nudged_at TEXT,
    nudge_seq INTEGER NOT NULL DEFAULT 0,
    sqs_overflow_seq INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE files (
    name TEXT PRIMARY KEY,
    format TEXT NOT NULL,
    seen_at TEXT,
    updated_at TEXT,
    version TEXT,
    state TEXT,
    current INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE runs (
    id INTEGER PRIMARY KEY,
    file TEXT NOT NULL REFERENCES files(name),
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    route TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (
        outcome IN ('changed', 'unchanged', 'missing', 'rate-limited', 'route-unavailable', 'failed')
    ),
    version TEXT,
    bytes INTEGER NOT NULL,
    lines INTEGER,
    error TEXT
);
CREATE TABLE records (
    file TEXT NOT NULL REFERENCES files(name),
    line TEXT NOT NULL,
    gives TEXT NOT NULL CHECK (gives IN ('both', 'rules', 'signature')),
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    PRIMARY KEY (file, line, gives)
) WITHOUT ROWID;
CREATE INDEX records_first_seen ON records(file, first_seen_at);
CREATE TABLE sqs_recent_ids (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    queue_url TEXT NOT NULL,
    message_id TEXT NOT NULL,
    UNIQUE (queue_url, message_id)
);
";

pub fn ts(t: Timestamp) -> String {
    format_micros(&t)
}

fn read_ts(s: Option<String>) -> Result<Option<Timestamp>> {
    s.map(|s| parse(&s).with_context(|| format!("bad time {s:?} in the database")))
        .transpose()
}

/// Starts a write transaction with `BEGIN IMMEDIATE` so concurrent WAL connections wait for
/// `busy_timeout` instead of failing immediately on read-to-write lock upgrades.
pub fn write_tx(c: &mut Connection) -> rusqlite::Result<Transaction<'_>> {
    c.transaction_with_behavior(TransactionBehavior::Immediate)
}

/// Opens (creating it when new) the database at `path`.
pub fn open(path: &Path) -> Result<Connection> {
    let mut c = Connection::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    c.busy_timeout(std::time::Duration::from_secs(10))?;
    c.pragma_update(None, "journal_mode", "WAL")?;
    c.pragma_update(None, "foreign_keys", true)?;
    let tx = write_tx(&mut c)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    match version {
        0 => {
            tx.execute_batch(SCHEMA)?;
            tx.execute_batch(picket_core::feeds::provider_store::TABLES)?;
            tx.execute_batch(sqs_rows::PENDING_TABLES)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        SCHEMA_VERSION => {}
        v => bail!(
            "{} has schema version {v}, this runner writes {SCHEMA_VERSION}: use a new file",
            path.display()
        ),
    }
    tx.commit()?;
    Ok(c)
}

/// Binds the database to `module` at `location`; true when the location moved. A database of
/// another module is refused; a new location (core's new epoch: the provider's config points at
/// other files) drops the state, every file's last run and the provider's maintenance tasks,
/// keeping the records and the provider's secrets.
pub fn bind_provider(tx: &Transaction<'_>, module: &str, location: &str) -> Result<bool> {
    let row: Option<(String, String)> = tx
        .query_row("SELECT module, location FROM provider WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let moved = match row {
        None => {
            tx.execute(
                "INSERT INTO provider(id, module, location) VALUES (1, ?1, ?2)",
                params![module, location],
            )?;
            false
        }
        Some((m, _)) if m != module => {
            bail!("the database collects for module {m:?}, not {module:?}: use another file")
        }
        Some((_, l)) if l != location => {
            tx.execute(
                "UPDATE provider
                 SET location = ?1, state = NULL, last_ok_at = NULL, last_check_at = NULL,
                     cooldown_until = NULL, failures = 0, nudged_at = NULL, sqs_overflow_seq = 0
                 WHERE id = 1",
                [location],
            )?;
            sqs_rows::delete_pending_rows(tx, RUNNER_PROVIDER)?;
            tx.execute(
                "UPDATE files SET updated_at = NULL, version = NULL, state = NULL, current = 0",
                [],
            )?;
            // The provider's maintenance tasks were for the old location, as core cancels them
            // when a provider's config changes; its own secrets stay.
            tx.execute("DELETE FROM provider_tasks", [])?;
            true
        }
        Some(_) => false,
    };
    Ok(moved)
}

/// Snapshot of the `provider` row read before starting a check.
pub struct ProviderState {
    pub state: Option<Value>,
    /// The patterns of the check that left `state`.
    pub patterns: Option<String>,
    pub last_ok_at: Option<Timestamp>,
    pub nudge_seq: i64,
    pub sqs_overflow_seq: i64,
}

/// The provider's state, its last successful check, and the current SQS nudge sequence.
pub fn provider_state(c: &Connection) -> Result<ProviderState> {
    type Row = (Option<String>, Option<String>, Option<String>, i64, i64);
    let (state, patterns, last_ok, nudge_seq, sqs_overflow_seq): Row = c.query_row(
        "SELECT state, patterns, last_ok_at, nudge_seq, sqs_overflow_seq FROM provider WHERE id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    Ok(ProviderState {
        state: state.map(|s| serde_json::from_str(&s)).transpose()?,
        patterns,
        last_ok_at: read_ts(last_ok)?,
        nudge_seq,
        sqs_overflow_seq,
    })
}

/// Durable scheduling state stored on the singleton `provider` row.
pub struct ScheduleState {
    pub last_check_at: Option<Timestamp>,
    pub nudged_at: Option<Timestamp>,
    pub cooldown_until: Option<Timestamp>,
    pub failures: u32,
}

/// The provider's last check time, pending SQS trigger, active cooldown, and consecutive failure
/// count, for scheduling the next check across restarts.
pub fn schedule_state(c: &Connection) -> Result<ScheduleState> {
    let (last_check, nudged, cooldown, failures): (Option<String>, Option<String>, Option<String>, i64) = c
        .query_row(
        "SELECT last_check_at, nudged_at, cooldown_until, failures FROM provider WHERE id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    Ok(ScheduleState {
        last_check_at: read_ts(last_check)?,
        nudged_at: read_ts(nudged)?,
        cooldown_until: read_ts(cooldown)?,
        failures: u32::try_from(failures.max(0)).unwrap_or(u32::MAX),
    })
}

pub fn set_provider(tx: &Transaction<'_>, state: &Value, patterns: &str, ok_at: Timestamp) -> Result<()> {
    tx.execute(
        "UPDATE provider SET state = ?1, patterns = ?2, last_ok_at = ?3 WHERE id = 1",
        params![serde_json::to_string(state)?, patterns, ts(ok_at)],
    )?;
    Ok(())
}

/// Records that a check starting at `started` finished, persisting its cooldown and failure
/// streak. When `consume_sqs` is true, deletes pending SQS payloads up to `seen_nudge_seq` and
/// clears `nudged_at` / `sqs_overflow_seq` unless a newer message arrived mid-check (`nudge_seq >
/// seen_nudge_seq`).
pub fn finish_check(
    tx: &Transaction<'_>,
    started: Timestamp,
    seen_nudge_seq: i64,
    consume_sqs: bool,
    failed: bool,
    cooldown_until: Option<Timestamp>,
) -> Result<()> {
    if consume_sqs {
        sqs_rows::consume_pending_rows(tx, RUNNER_PROVIDER, seen_nudge_seq)?;
    }
    tx.execute(
        "UPDATE provider
         SET last_check_at = ?1,
             cooldown_until = ?5,
             failures = CASE WHEN ?4 THEN min(failures + 1, 1000) ELSE 0 END,
             sqs_overflow_seq = CASE WHEN ?3 AND sqs_overflow_seq <= ?2 THEN 0 ELSE sqs_overflow_seq END,
             nudged_at = CASE WHEN ?3 AND nudge_seq <= ?2 THEN NULL ELSE nudged_at END
         WHERE id = 1",
        params![
            ts(started),
            seen_nudge_seq,
            consume_sqs,
            failed,
            cooldown_until.map(ts)
        ],
    )?;
    Ok(())
}

/// Drops any pending SQS payloads stored for a different `queue_url` so retargeting `sqs.queue_url`
/// never delivers messages from an old queue.
pub fn purge_other_queue_pending(c: &mut Connection, queue_url: &str) -> Result<()> {
    let tx = write_tx(c)?;
    let (removed, empty) = sqs_rows::delete_other_queue_pending_rows(&tx, RUNNER_PROVIDER, queue_url)?;
    if removed && empty {
        tx.execute(
            "UPDATE provider SET nudged_at = NULL, sqs_overflow_seq = 0 WHERE id = 1",
            [],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Loads pending SQS messages up to `max_seq`, returning `None` when neither pending messages nor
/// an overflow marker exist at or before `max_seq`.
pub fn load_pending_sqs_delivery(
    c: &Connection,
    max_seq: i64,
    overflow_seq: i64,
) -> Result<Option<SqsDelivery>> {
    Ok(sqs_rows::load_pending_delivery(
        c,
        RUNNER_PROVIDER,
        max_seq,
        overflow_seq,
    )?)
}

/// Reads whether a pending SQS nudge is already stored and, if not, the recent message ids for
/// `queue_url` (oldest first).
pub fn sqs_poll_state(c: &Connection, queue_url: &str) -> Result<(VecDeque<String>, bool)> {
    let nudged: bool = c.query_row(
        "SELECT nudged_at IS NOT NULL FROM provider WHERE id = 1",
        [],
        |r| r.get(0),
    )?;
    if nudged {
        return Ok((VecDeque::new(), true));
    }
    let mut st =
        c.prepare_cached("SELECT message_id FROM sqs_recent_ids WHERE queue_url = ?1 ORDER BY seq ASC")?;
    let ids = st
        .query_map([queue_url], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<VecDeque<_>>>()?;
    Ok((ids, false))
}

fn record_recent_ids(tx: &Transaction<'_>, queue_url: &str, message_ids: &[String]) -> Result<()> {
    if message_ids.is_empty() {
        return Ok(());
    }
    {
        let mut insert =
            tx.prepare_cached("INSERT OR IGNORE INTO sqs_recent_ids(queue_url, message_id) VALUES (?1, ?2)")?;
        for id in message_ids {
            insert.execute(params![queue_url, id])?;
        }
    }
    let limit = i64::try_from(sqs_rows::RECENT_IDS).unwrap_or(i64::MAX);
    tx.execute(
        "DELETE FROM sqs_recent_ids
         WHERE queue_url = ?1 AND seq NOT IN (
             SELECT seq FROM sqs_recent_ids WHERE queue_url = ?1 ORDER BY seq DESC LIMIT ?2
         )",
        params![queue_url, limit],
    )?;
    Ok(())
}

fn record_matched_nudge(
    tx: &Transaction<'_>,
    queue_url: &str,
    at: Timestamp,
    matched_messages: &[SqsMessage],
) -> Result<()> {
    if matched_messages.is_empty() {
        tx.execute(
            "UPDATE provider SET nudged_at = ?1, nudge_seq = nudge_seq + 1 WHERE id = 1",
            params![ts(at)],
        )?;
        return Ok(());
    }
    let (seq, overflow_seq): (i64, i64) = tx.query_row(
        "SELECT nudge_seq, sqs_overflow_seq FROM provider WHERE id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (seq, overflow_seq) = sqs_rows::insert_pending_messages(
        tx,
        RUNNER_PROVIDER,
        queue_url,
        matched_messages,
        seq,
        overflow_seq,
    )?;
    tx.execute(
        "UPDATE provider
         SET nudged_at = ?1, nudge_seq = ?2, sqs_overflow_seq = ?3
         WHERE id = 1",
        params![ts(at), seq, overflow_seq],
    )?;
    Ok(())
}

/// Atomically records newly received SQS message ids (bounded to Core's `RECENT_IDS`), persists
/// matched message payloads when the module opts into `DownloadModule::receives_sqs_messages()`,
/// and marks a durable pending trigger in `provider.nudged_at` before the caller deletes the batch
/// from SQS.
pub fn record_sqs_messages(
    c: &mut Connection,
    queue_url: &str,
    message_ids: &[String],
    matched_at: Option<Timestamp>,
    matched_messages: &[SqsMessage],
) -> Result<()> {
    let tx = write_tx(c)?;
    record_recent_ids(&tx, queue_url, message_ids)?;
    if let Some(at) = matched_at {
        record_matched_nudge(&tx, queue_url, at, matched_messages)?;
    }
    tx.commit()?;
    Ok(())
}

/// Adds file `name` read as `format`, or checks that it already is.
pub fn ensure_file(tx: &Transaction<'_>, name: &str, format: FeedFormat) -> Result<()> {
    let had: Option<String> = tx
        .query_row("SELECT format FROM files WHERE name = ?1", [name], |r| r.get(0))
        .optional()?;
    match had {
        None => {
            tx.execute(
                "INSERT INTO files(name, format) VALUES (?1, ?2)",
                params![name, format.as_str()],
            )?;
        }
        Some(f) if f != format.as_str() => {
            bail!(
                "file {name:?} is kept as {f} in the database, not {}",
                format.as_str()
            )
        }
        Some(_) => {}
    }
    Ok(())
}

/// Notes that file `name` is of the provider's present location: a check asked for it or found it.
pub fn set_current(tx: &Transaction<'_>, name: &str) -> Result<()> {
    tx.execute("UPDATE files SET current = 1 WHERE name = ?1", [name])?;
    Ok(())
}

/// The files known of the provider's present location, by name.
pub fn file_names(c: &Connection) -> Result<Vec<String>> {
    let mut st = c.prepare("SELECT name FROM files WHERE current ORDER BY name")?;
    let names = st.query_map([], |r| r.get(0))?;
    Ok(names.collect::<rusqlite::Result<_>>()?)
}

/// File `name`'s format, if the database has it.
pub fn file_format(c: &Connection, name: &str) -> Result<Option<FeedFormat>> {
    let f: Option<String> = c
        .query_row("SELECT format FROM files WHERE name = ?1", [name], |r| r.get(0))
        .optional()?;
    f.map(|f| serde_json::from_value(Value::String(f.clone())).with_context(|| format!("bad format {f:?}")))
        .transpose()
}

/// The module's last run of `name`.
pub fn last_run(c: &Connection, name: &str) -> Result<Option<LastRun>> {
    let row: Option<(Option<String>, Option<String>, Option<String>)> = c
        .query_row(
            "SELECT updated_at, version, state FROM files WHERE name = ?1",
            [name],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((Some(updated_at), Some(version), state)) = row else {
        return Ok(None);
    };
    Ok(Some(LastRun {
        updated_at: parse(&updated_at)?,
        version,
        state: state
            .map(|s| serde_json::from_str(&s))
            .transpose()?
            .unwrap_or(Value::Null),
    }))
}

pub fn set_last_run(tx: &Transaction<'_>, name: &str, last: &LastRun) -> Result<()> {
    tx.execute(
        "UPDATE files SET updated_at = ?2, version = ?3, state = ?4 WHERE name = ?1",
        params![
            name,
            ts(last.updated_at),
            last.version,
            serde_json::to_string(&last.state)?
        ],
    )?;
    Ok(())
}

/// One row of `runs`.
pub struct Run<'a> {
    pub file: &'a str,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub route: &'a str,
    pub outcome: &'static str,
    pub version: Option<&'a str>,
    pub bytes: u64,
    pub lines: Option<u64>,
    pub error: Option<&'a str>,
}

pub fn add_run(tx: &Transaction<'_>, r: &Run<'_>) -> Result<()> {
    tx.execute(
        "INSERT INTO runs(file, started_at, finished_at, route, outcome, version, bytes, lines, error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            r.file,
            ts(r.started_at),
            ts(r.finished_at),
            r.route,
            r.outcome,
            r.version,
            i64::try_from(r.bytes).unwrap_or(i64::MAX),
            r.lines.map(|n| i64::try_from(n).unwrap_or(i64::MAX)),
            r.error
        ],
    )?;
    Ok(())
}

/// Records `line` of `file` as first seen at `first` (the earliest wins) and, from a download,
/// last seen at `last`, the check's time, which marks it as on the current list. An import (`last: None`) dates a line's history only: a new line is last
/// seen at `first`, and a known line's `last_seen_at`, which says whether it is on the current
/// list ([`record_unchanged`]), stays as it was. True when the line is new.
pub fn put_record(
    tx: &Transaction<'_>,
    file: &str,
    line: &str,
    gives: Gives,
    first: &str,
    last: Option<&str>,
) -> Result<bool> {
    let mut add = tx.prepare_cached(
        "INSERT INTO records(file, line, gives, first_seen_at, last_seen_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(file, line, gives) DO NOTHING",
    )?;
    if add.execute(params![file, line, gives.as_str(), first, last.unwrap_or(first)])? == 1 {
        return Ok(true);
    }
    let mut seen = tx.prepare_cached(
        "UPDATE records SET first_seen_at = min(first_seen_at, ?4),
            last_seen_at = coalesce(?5, last_seen_at)
         WHERE file = ?1 AND line = ?2 AND gives = ?3",
    )?;
    seen.execute(params![file, line, gives.as_str(), first, last])?;
    Ok(false)
}

/// Records a new download of `file` (its lines, those of `format` that aren't comments, read
/// from `path`) as seen at `now`, and makes it the file's current list. A line is first seen at
/// `now`, or, under a `picket-first-seen` directive, at the directive's date clamped to `now`,
/// as core reads a download (an unreadable directive or `none` goes back to `now`); the earliest
/// date wins. Returns how many lines it holds and how many were new.
pub fn record_download(
    tx: &Transaction<'_>,
    file: &str,
    format: FeedFormat,
    path: &Path,
    now: Timestamp,
) -> Result<(u64, u64)> {
    let seen = ts(now);
    let mut first: Option<String> = None;
    let mut lines = 0u64;
    let mut new = 0u64;
    let reader = std::io::BufReader::new(
        std::fs::File::open(path).with_context(|| format!("cannot read the staged file of {file}"))?,
    );
    for_each_line(reader, format, |line| {
        match line {
            Line::Entry(l, gives) => {
                lines += 1;
                if put_record(tx, file, l, gives, first.as_deref().unwrap_or(&seen), Some(&seen))? {
                    new += 1;
                }
            }
            Line::Comment(body) => match parse_directive(body, now) {
                Some(Directive::Date(t)) => first = Some(ts(t)),
                Some(Directive::Reset | Directive::Invalid) => first = None,
                None => {}
            },
        }
        Ok(())
    })?;
    tx.execute(
        "UPDATE files SET seen_at = ?2 WHERE name = ?1",
        params![file, seen],
    )?;
    Ok((lines, new))
}

/// An unchanged check of `file` at `now`: its current list is seen again.
pub fn record_unchanged(tx: &Transaction<'_>, file: &str, now: Timestamp) -> Result<()> {
    let now = ts(now);
    tx.execute(
        "UPDATE records SET last_seen_at = ?2
         WHERE file = ?1 AND last_seen_at = (SELECT seen_at FROM files WHERE name = ?1)",
        params![file, now],
    )?;
    tx.execute(
        "UPDATE files SET seen_at = ?2 WHERE name = ?1 AND seen_at IS NOT NULL",
        params![file, now],
    )?;
    Ok(())
}

/// A line of a list file.
pub enum Line<'a> {
    /// A line kept as a record (trimmed), and what it gives in a `suricata` file. A rule there that its
    /// publisher ships commented out is one too: core keeps it as a disabled signature.
    Entry(&'a str, Gives),
    /// A comment's text after its marker.
    Comment(&'a str),
}

/// Calls `f` for each line of `r` that isn't blank: an entry, or a comment as `format` reads one
/// (picket-rules' reading). Bytes that aren't UTF-8 are replaced. An adblock list's entries inside
/// `!#if` … `!#endif` are left out: a rule kept without its condition would apply everywhere
/// once imported.
pub fn for_each_line<R: BufRead>(
    mut r: R,
    format: FeedFormat,
    mut f: impl FnMut(Line<'_>) -> Result<()>,
) -> Result<()> {
    let rules = rules_format(format)?;
    let mut buf = Vec::with_capacity(256);
    let mut if_depth = 0u32;
    let mut gives = Gives::Both;
    loop {
        buf.clear();
        if r.read_until(b'\n', &mut buf)? == 0 {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&buf);
        let text = text.trim_start_matches('\u{feff}').trim();
        if text.is_empty() {
            continue;
        }
        match picket_rules::formats::comment_body(rules, text) {
            Some(body)
                if format == FeedFormat::Suricata
                    && picket_rules::suricata::parse_disabled_signature(body).is_some() =>
            {
                f(Line::Entry(text, gives))?;
            }
            Some(body) => {
                // As picket-rules counts an adblock list's conditionals.
                if format == FeedFormat::Adblock && text.starts_with('!') {
                    let d = body.trim_start();
                    if d.starts_with("#if") {
                        if_depth = if_depth.saturating_add(1);
                    } else if d.starts_with("#endif") {
                        if_depth = if_depth.saturating_sub(1);
                    }
                }
                if format == FeedFormat::Suricata
                    && let Some(g) = Gives::parse(body)
                {
                    gives = g;
                }
                f(Line::Comment(body))?;
            }
            None if if_depth > 0 => {}
            None => f(Line::Entry(text, gives))?,
        }
    }
}

/// picket-rules' name for a line format; a MISP warninglist isn't one.
pub fn rules_format(f: FeedFormat) -> Result<picket_rules::formats::Format> {
    use picket_rules::formats::Format;
    Ok(match f {
        FeedFormat::Adblock => Format::Adblock,
        FeedFormat::Hosts => Format::Hosts,
        FeedFormat::Plain => Format::Plain,
        FeedFormat::Suricata => Format::Suricata,
        FeedFormat::MispWarninglist => {
            bail!("misp-warninglist files aren't line-based: the runner doesn't keep or move them")
        }
    })
}

/// The records of `file` for an export, in order of first sighting.
pub fn export_records(
    c: &Connection,
    file: &str,
    since: Option<Timestamp>,
    until: Option<Timestamp>,
    seen_since: Option<Timestamp>,
    mut f: impl FnMut(&str, Gives, &str) -> Result<()>,
) -> Result<()> {
    let mut st = c.prepare(
        "SELECT line, gives, first_seen_at FROM records
         WHERE file = ?1
           AND (?2 IS NULL OR first_seen_at >= ?2)
           AND (?3 IS NULL OR first_seen_at < ?3)
           AND (?4 IS NULL OR last_seen_at >= ?4)
         ORDER BY first_seen_at, gives, line",
    )?;
    let mut rows = st.query(params![file, since.map(ts), until.map(ts), seen_since.map(ts)])?;
    while let Some(r) = rows.next()? {
        let line: String = r.get(0)?;
        let gives: String = r.get(1)?;
        let first: String = r.get(2)?;
        f(&line, Gives::from_value(&gives), &first)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A runner pointed at another queue delivers nothing it stored from the old one.
    #[test]
    fn only_the_configured_queues_messages_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = open(&dir.path().join("run.db")).unwrap();
        let tx = write_tx(&mut c).unwrap();
        bind_provider(&tx, "module", "place").unwrap();
        tx.commit().unwrap();
        let at = Timestamp::UNIX_EPOCH;
        for queue in ["old", "new"] {
            let m = SqsMessage::new(queue, "{}", at).with_string_attr("from", queue);
            record_sqs_messages(&mut c, queue, &[queue.into()], Some(at), &[m]).unwrap();
        }
        purge_other_queue_pending(&mut c, "new").unwrap();
        let left = load_pending_sqs_delivery(&c, i64::MAX, 0).unwrap().unwrap();
        assert_eq!(left.messages.len(), 1);
        assert_eq!(
            (left.messages[0].id.as_str(), left.messages[0].attributes.len()),
            ("new", 1)
        );

        // With nothing left to deliver, the check they asked for isn't due either.
        purge_other_queue_pending(&mut c, "third").unwrap();
        assert!(load_pending_sqs_delivery(&c, i64::MAX, 0).unwrap().is_none());
        let due: Option<String> = c
            .query_row("SELECT nudged_at FROM provider", [], |r| r.get(0))
            .unwrap();
        assert_eq!(due, None);
    }
}
