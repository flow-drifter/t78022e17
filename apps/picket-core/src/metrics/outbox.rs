//! Metric increments committed with the effects that produced them (README §2 Restarts;
//! build-and-test.md §5: "a restart mid-batch loses nothing and duplicates nothing").
//!
//! Log analysis and retro-match commit their alert effects and progress in one `core.db`
//! transaction; their metric increments (`feed_hits`, `trial_would_block`, `wire_mismatch`,
//! `cold_missed_blocks`, `retro_hits`, core.md §10) go into `core.db`'s `metric_outbox` in that
//! same transaction ([`queue_in`]). [`flush`] then moves them to `metrics.db` in id order: one
//! `metrics.db` transaction writes the points and the last outbox id applied (`outbox_applied`).
//! The moved rows stay in `core.db` until the next [`queue_in`], whose commit takes them along, so
//! a flush writes nothing to `core.db` unless it works off a backlog; [`clear_moved`] deletes what
//! an idle core leaves. A flush reads only rows past the last id applied ([`Moved`]), after a
//! restart too, so each increment counts once.
//!
//! - **Bounded** (README §2): a row holds one batch's increments summed per series and
//!   `metrics.db` bin; while `metrics.db` can't take them the outbox keeps at most
//!   [`MAX_ROWS`] rows and [`MAX_BYTES`] bytes, none older than [`MAX_AGE_MS`]: past that the
//!   oldest go, counted (`analysis_skipped{work="metric_outbox"}`, itself queued, and logged).
//!   Age is a wall-clock decision (README §2 Clocks): a row queued before the clock is
//!   synchronised has no queue time (0) and the age bound waits for the clock; the first queue
//!   after it stamps those rows, so their age counts from then (a boot clock far behind never
//!   makes them look a week old, nor one far ahead new).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::{OptionalExtension, Transaction, params};

use super::Labels;
use crate::clock::Clock;
use crate::state::AppState;

/// One increment: (series, labels, event time in Unix ms, n).
pub type Item = (String, Labels, i64, f64);

// A null bin counts a queue drop in process totals only. Previously persisted numeric bins
// deserialize as Some, including log-derived events with timestamps supplied by their source.
type QueuedItem = (String, Labels, Option<i64>, f64);

/// Outbox rows one flush moves (each holds one batch's increments).
const FLUSH_ROWS: i64 = 256;
/// The `outbox_applied.source` of core.db's outbox.
const SOURCE: &str = "core";
/// Rows the outbox keeps at most (README §2 Bounded). A policy choice: about five hours of a
/// busy instance's batches with `metrics.db` refusing every write.
pub const MAX_ROWS: i64 = 10_000;
/// Bytes of increments the outbox keeps at most.
pub const MAX_BYTES: i64 = 32 * 1024 * 1024;
/// The oldest row the outbox keeps: an outbox that hasn't moved for a week means `metrics.db`
/// can't take writes; its oldest increments give way.
pub const MAX_AGE_MS: i64 = 7 * 24 * 3600 * 1000;

/// The last outbox id whose increments are in `metrics.db` (its `outbox_applied`): rows up to it
/// are only waiting to be deleted.
#[derive(Debug, Default)]
pub struct Moved(AtomicI64);

impl Moved {
    pub fn get(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }

    pub fn advance(&self, id: i64) {
        self.0.fetch_max(id, Ordering::SeqCst);
    }

    /// Takes the id `metrics_db` holds. At start, before anything is queued: rows an earlier
    /// process moved never count as dropped.
    pub async fn load(&self, metrics_db: &crate::db::Db) -> anyhow::Result<()> {
        let id = metrics_db.read(|c| Ok::<_, anyhow::Error>(applied(c)?)).await?;
        self.advance(id);
        Ok(())
    }
}

/// `metrics.db`'s last outbox id applied (0: none).
fn applied(c: &rusqlite::Connection) -> rusqlite::Result<i64> {
    c.query_row(
        "SELECT coalesce((SELECT last_id FROM outbox_applied WHERE source = ?1), 0)",
        [SOURCE],
        |r| r.get(0),
    )
}

fn delete_moved(c: &rusqlite::Connection, moved: i64) -> rusqlite::Result<usize> {
    c.prepare_cached("DELETE FROM metric_outbox WHERE id <= ?1")?
        .execute([moved])
}

/// Deletes the rows already moved that no later [`queue_in`] took along (an idle core's last ones).
pub async fn clear_moved(state: &AppState) -> anyhow::Result<()> {
    let moved = state.metrics.outbox.get();
    state
        .db
        .write(move |c| {
            delete_moved(c, moved)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
}

/// Queues `items` in core.db transaction `tx`, with the effects that produced them: summed per
/// series and `metrics.db` bin (as the flush bins them), then the outbox's bounds kept (the age
/// bound only once `clock` is synchronised, module docs). Rows up to `moved` ([`Moved`]) go
/// first, read here and not before the wait for the writer, so the bounds count and drop only
/// increments still waiting.
pub fn queue_in(tx: &Transaction<'_>, items: &[Item], clock: &Clock, moved: &Moved) -> rusqlite::Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    delete_moved(tx, moved.get())?;
    let now = clock.synced().then(|| clock.now().as_millisecond());
    let mut summed = BTreeMap::<(String, String, Option<i64>), (Labels, f64)>::new();
    for (name, l, ts, v) in items {
        let at = if name == "queue_dropped" { now } else { Some(*ts) };
        let bin = at.map(|ms| ms - ms.rem_euclid(super::store::CORE_BIN_MS));
        let lk = serde_json::to_string(l).unwrap_or_default();
        summed
            .entry((name.clone(), lk, bin))
            .or_insert_with(|| (l.clone(), 0.0))
            .1 += v;
    }
    let rows: Vec<QueuedItem> = summed
        .into_iter()
        .map(|((name, _, bin), (l, v))| (name, l, bin, v))
        .collect();
    let j = serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into());
    tx.prepare_cached("INSERT INTO metric_outbox(bytes, queued_at, items_json) VALUES (?1, ?2, ?3)")?
        .execute(params![j.len(), now.unwrap_or(0), j])?;
    // Nothing is too old right after a step.
    bound_in(tx, now.filter(|_| !clock.just_stepped()), clock)
}

/// Keeps the outbox within [`MAX_ROWS`], [`MAX_BYTES`] and [`MAX_AGE_MS`], dropping the oldest
/// rows and counting them in one more row (room for which is kept). Every queue checks all three
/// bounds, however few rows the outbox holds (one aggregate over at most [`MAX_ROWS`] rows, a
/// single row while `metrics.db` takes the increments); rows go only when one is passed. `now`:
/// the wall-clock time once synchronised (README §2 Clocks), else none: then rows have no age, and
/// the first call with a time stamps the rows queued without one.
fn bound_in(tx: &Transaction<'_>, now: Option<i64>, clock: &Clock) -> rusqlite::Result<()> {
    let (n, bytes, lo, oldest_at, unstamped): (i64, i64, Option<i64>, Option<i64>, i64) = tx
        .prepare_cached(
            "SELECT count(*), coalesce(sum(bytes), 0), min(id), min(CASE WHEN queued_at > 0 THEN queued_at END),
                    count(CASE WHEN queued_at <= 0 THEN 1 END)
             FROM metric_outbox",
        )?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
    let Some(lo) = lo else {
        return Ok(());
    };
    if let Some(now) = now
        && unstamped > 0
    {
        // Queued before the clock was synchronised: their age counts from now.
        tx.prepare_cached("UPDATE metric_outbox SET queued_at = ?1 WHERE queued_at <= 0")?
            .execute([now])?;
    }
    // Without a synchronised clock no row is too old (`i64::MIN`: none queued before it).
    let stale = now.map_or(i64::MIN, |now| now.saturating_sub(MAX_AGE_MS));
    if n <= MAX_ROWS && bytes <= MAX_BYTES && oldest_at.is_none_or(|t| t >= stale) {
        return Ok(());
    }
    // Rows go: the newest that fit every bound stay, leaving room for the row that counts them.
    let counted = |dropped: usize| {
        let item = crate::logs::analysis::skipped_item("metric_outbox", dropped, clock.now());
        serde_json::to_string(&[item]).unwrap_or_else(|_| "[]".into())
    };
    let reserve = crate::util::sat_i64(counted(usize::MAX).len());
    // Rows: the newest MAX_ROWS − 1.
    let mut cut: i64 = tx
        .prepare_cached("SELECT id FROM metric_outbox ORDER BY id DESC LIMIT 1 OFFSET ?1")?
        .query_row([MAX_ROWS - 2], |r| r.get(0))
        .optional()?
        .unwrap_or(lo);
    // Age: none queued before `stale`.
    let old: Option<i64> = tx
        .prepare_cached(
            "SELECT id FROM metric_outbox WHERE id >= ?1 AND queued_at > 0 AND queued_at < ?2 ORDER BY id DESC LIMIT 1",
        )?
        .query_row(params![cut, stale], |r| r.get(0))
        .optional()?;
    if let Some(id) = old {
        cut = cut.max(id + 1);
    }
    {
        // Bytes: the newest rows that fit MAX_BYTES with the counting row.
        let mut st =
            tx.prepare_cached("SELECT id, bytes FROM metric_outbox WHERE id >= ?1 ORDER BY id DESC")?;
        let mut rows = st.query([cut])?;
        let mut total = reserve;
        while let Some(r) = rows.next()? {
            let (id, b): (i64, i64) = (r.get(0)?, r.get(1)?);
            total = total.saturating_add(b);
            if total > MAX_BYTES {
                cut = cut.max(id + 1);
                break;
            }
        }
    }
    if cut <= lo {
        return Ok(());
    }
    let dropped = tx.execute("DELETE FROM metric_outbox WHERE id < ?1", [cut])?;
    if dropped > 0 {
        tracing::warn!(
            rows = dropped,
            "queued metric increments dropped: metrics.db hasn't taken them"
        );
        let j = counted(dropped);
        tx.prepare_cached("INSERT INTO metric_outbox(bytes, queued_at, items_json) VALUES (?1, ?2, ?3)")?
            .execute(params![j.len(), now.unwrap_or(0), j])?;
    }
    Ok(())
}

/// Moves queued increments to metrics.db, oldest first, until none is left to move (each round
/// at most [`FLUSH_ROWS`] rows). Returns the rows moved.
pub async fn flush(state: &AppState) -> anyhow::Result<usize> {
    let mut moved = 0usize;
    loop {
        let after = state.metrics.outbox.get();
        let rows: Vec<(i64, String)> = state
            .db
            .read(move |c| {
                let mut st = c.prepare_cached(
                    "SELECT id, items_json FROM metric_outbox WHERE id > ?1 ORDER BY id LIMIT ?2",
                )?;
                let v = st
                    .query_map([after, FLUSH_ROWS], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok::<_, anyhow::Error>(v)
            })
            .await?;
        let Some(last) = rows.last().map(|r| r.0) else {
            return Ok(moved);
        };
        let n = rows.len();
        let metrics = state.metrics.clone();
        state
            .metrics_db
            .write(move |c| apply(c, &rows, last, &metrics))
            .await?;
        #[cfg(feature = "testkit")]
        if state
            .analysis
            .failing(crate::logs::analysis::FailPoint::OutboxAfterMetrics)
        {
            anyhow::bail!("stopped between the metrics and the outbox (test)");
        }
        state.metrics.outbox.advance(last);
        moved += n;
        if crate::util::sat_i64(n) < FLUSH_ROWS {
            return Ok(moved);
        }
        // A backlog goes here, round by round, not in one large delete of the next transaction.
        clear_moved(state).await?;
    }
}

/// Writes outbox `rows` (up to id `last`) to metrics.db in one transaction, skipping those
/// already applied, then adds what it applied to the export's totals. Runs as one metrics.db
/// writer job, so the totals are in place before any later flush can see these rows applied.
fn apply(
    c: &mut rusqlite::Connection,
    rows: &[(i64, String)],
    last: i64,
    metrics: &super::Metrics,
) -> anyhow::Result<()> {
    let tx = c.transaction()?;
    let done = applied(&tx)?;
    let mut binned: std::collections::HashMap<(String, Labels, i64), f64> = std::collections::HashMap::new();
    let mut applied = Vec::new();
    for (id, j) in rows {
        if *id <= done {
            continue;
        }
        let items: Vec<QueuedItem> = serde_json::from_str(j).unwrap_or_default();
        for (name, l, ts, v) in items {
            if let Some(ts) = ts {
                let bin = ts - ts.rem_euclid(super::store::CORE_BIN_MS);
                *binned.entry((name.clone(), l.clone(), bin)).or_insert(0.0) += v;
            }
            applied.push((name, l, v));
        }
    }
    let mut pending = super::store::Pending::default();
    for ((name, l, ts), v) in &binned {
        if let Some(id) = metrics.series.resolve(&tx, name, l, false, &mut pending)? {
            tx.prepare_cached("INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, ?3)")?
                .execute(params![id, ts, v])?;
        }
    }
    tx.execute(
        "INSERT INTO outbox_applied(source, last_id) VALUES (?1, ?2)
     ON CONFLICT(source) DO UPDATE SET last_id = max(last_id, excluded.last_id)",
        params![SOURCE, last],
    )?;
    tx.commit()?;
    metrics.series.publish(pending);
    // The export's totals count what this process applied. Added before the writer
    // takes its next job, so a concurrent flush that finds these rows applied
    // returns only once their totals are visible.
    for (name, l, v) in applied {
        metrics.counters.add(&name, l, v);
    }
    Ok(())
}

/// Expedite delivery after a queue transaction commits. Undelivered rows remain in the outbox.
pub(crate) async fn flush_committed(state: &AppState) {
    if let Err(error) = flush(state).await {
        tracing::warn!(%error, "queue metrics remain in the outbox");
    }
}
