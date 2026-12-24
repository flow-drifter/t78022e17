//! Original Suricata signature storage (`feed_suricata_signatures`): Replace, Aggregate (by
//! `(gid, sid)` with `rev` comparison and `expire_after`), and Ignore (`Mode::Drop`), kept
//! distinct from extracted DNS and IP entries.

use std::collections::{BTreeMap, HashMap};
use std::io::BufRead;

use jiff::Timestamp;
use picket_rules::formats::{Directive, Gives, parse_directive};
use picket_rules::suricata::{OriginalSignature, parse_original_signature};
use rusqlite::{Connection, Transaction, params};

use crate::config::model::Mode;

/// One parsed original Suricata signature together with any explicit `picket-first-seen`
/// timestamp (clamped to the run time).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedSig {
    pub sig: OriginalSignature,
    pub first_seen: Option<Timestamp>,
}

/// Diff counts for a feed's original Suricata signatures.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigDiff {
    pub added: u64,
    pub removed: u64,
    pub total: u64,
    pub prev_total: u64,
}

/// One stored original Suricata signature row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSig {
    pub gid: u32,
    pub sid: u32,
    pub rev: u32,
    pub raw: String,
    pub action: String,
    pub msg: Option<String>,
    pub first_run: i64,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub dropped_at: Option<String>,
}

/// Parses and deduplicates all valid original Suricata signatures from `reader`, using the normal
/// bounded line reader (`DEFAULT_MAX_LINE_LEN`) and skipping overlong or invalid UTF-8 lines just
/// like `picket_rules::formats::parse_lines`.
///
/// Tracks `picket-first-seen` comment directives (clamped to `run_time`). Within one file,
/// duplicate `(gid, sid)` entries keep the higher `rev` (or the later line when `rev` is equal)
/// and the earliest `first_seen` timestamp. Lines that a Picket export marks as giving rules only
/// ([`Gives::Rules`]) are no signatures. Comments, blank lines, and malformed rules are skipped
/// (malformed rules are already counted as syntax errors by `picket_rules::formats::parse_feed`).
pub fn parse_from_reader<R: BufRead>(
    reader: R,
    run_time: Timestamp,
) -> std::io::Result<BTreeMap<(u32, u32), StagedSig>> {
    parse_from_reader_with_limit(reader, picket_rules::formats::DEFAULT_MAX_LINE_LEN, run_time)
}

/// Variant of [`parse_from_reader`] enforcing an explicit maximum line length in bytes.
pub fn parse_from_reader_with_limit<R: BufRead>(
    mut reader: R,
    max_line_len: usize,
    run_time: Timestamp,
) -> std::io::Result<BTreeMap<(u32, u32), StagedSig>> {
    use picket_rules::formats::{ReadLine, read_bounded_line};

    let mut out: BTreeMap<(u32, u32), StagedSig> = BTreeMap::new();
    let mut buf = Vec::with_capacity(256);
    let mut current_first_seen: Option<Timestamp> = None;
    let mut gives = Gives::Both;
    loop {
        match read_bounded_line(&mut reader, &mut buf, max_line_len)? {
            ReadLine::Eof => break,
            ReadLine::TooLong => continue,
            ReadLine::Line => {}
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            continue;
        };
        let text = text.trim_start_matches('\u{feff}');
        let trimmed = text.trim();
        if let Some(comment) =
            picket_rules::formats::comment_body(picket_rules::formats::Format::Suricata, trimmed)
        {
            match parse_directive(comment, run_time) {
                Some(Directive::Date(t)) => current_first_seen = Some(t),
                Some(Directive::Reset | Directive::Invalid) => current_first_seen = None,
                None => {}
            }
            if let Some(g) = Gives::parse(comment) {
                gives = g;
            }
            continue;
        }
        if gives == Gives::Rules {
            continue;
        }
        let Some(sig) = parse_original_signature(text) else {
            continue;
        };
        let key = (sig.gid, sig.sid);
        match out.get_mut(&key) {
            Some(prev) => {
                let earliest = prev
                    .first_seen
                    .unwrap_or(run_time)
                    .min(current_first_seen.unwrap_or(run_time));
                prev.first_seen = (earliest < run_time).then_some(earliest);
                if prev.sig.rev <= sig.rev {
                    prev.sig = sig;
                }
            }
            None => {
                out.insert(
                    key,
                    StagedSig {
                        sig,
                        first_seen: current_first_seen.filter(|t| *t < run_time),
                    },
                );
            }
        }
    }
    Ok(out)
}

/// Active original signature count for one feed.
pub fn active_count(c: &Connection, feed: &str) -> rusqlite::Result<u64> {
    let n: i64 = c.query_row(
        "SELECT count(*) FROM feed_suricata_signatures WHERE feed_id = ?1",
        [feed],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Active original signature counts by feed id.
pub fn active_counts_by_feed(c: &Connection) -> rusqlite::Result<BTreeMap<String, u64>> {
    let mut st = c.prepare("SELECT feed_id, count(*) FROM feed_suricata_signatures GROUP BY feed_id")?;
    let rows = st.query_map([], |r| {
        let id: String = r.get(0)?;
        let n: i64 = r.get(1)?;
        Ok((id, u64::try_from(n).unwrap_or(0)))
    })?;
    rows.collect()
}

/// Deduplicated active original signature count (distinct `(gid, sid)`) across `feeds`.
pub fn distinct_count_for_feeds(c: &Connection, feeds: &[&str]) -> rusqlite::Result<u64> {
    if feeds.is_empty() {
        return Ok(0);
    }
    if feeds.len() == 1 {
        return active_count(c, feeds[0]);
    }
    let placeholders = std::iter::repeat_n("?", feeds.len())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT count(*) FROM (SELECT DISTINCT gid, sid FROM feed_suricata_signatures WHERE feed_id IN ({placeholders}))"
    );
    let mut st = c.prepare(&sql)?;
    let n: i64 = st.query_row(rusqlite::params_from_iter(feeds.iter().copied()), |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// True when `feed` has at least one dropped signature old enough to expire at `cutoff_ts`.
pub fn has_expired(c: &Connection, feed: &str, cutoff_ts: &str) -> rusqlite::Result<bool> {
    c.prepare_cached(
        "SELECT 1 FROM feed_suricata_signatures WHERE feed_id = ?1 AND dropped_at IS NOT NULL AND dropped_at <= ?2 LIMIT 1",
    )?
    .exists(params![feed, cutoff_ts])
}

/// Computes `(added, removed, total, prev_total)` against `feed`'s current active signatures
/// without mutating the database, taking only the staged `(gid, sid)` keys so raw signature text
/// is never cloned.
pub fn compute_diff(
    c: &Connection,
    feed: &str,
    mode: Mode,
    staged_keys: &[(u32, u32)],
) -> rusqlite::Result<SigDiff> {
    let existing = existing_key_set(c, feed)?;
    let prev_total = existing.len() as u64;
    match mode {
        Mode::Drop => Ok(SigDiff {
            added: 0,
            removed: prev_total,
            total: 0,
            prev_total,
        }),
        Mode::Replace => {
            let staged_set: std::collections::HashSet<(u32, u32)> = staged_keys.iter().copied().collect();
            let added = staged_set.iter().filter(|k| !existing.contains(*k)).count() as u64;
            let removed = existing.iter().filter(|k| !staged_set.contains(*k)).count() as u64;
            Ok(SigDiff {
                added,
                removed,
                total: staged_set.len() as u64,
                prev_total,
            })
        }
        Mode::Aggregate => {
            let staged_set: std::collections::HashSet<(u32, u32)> = staged_keys.iter().copied().collect();
            let added = staged_set.iter().filter(|k| !existing.contains(*k)).count() as u64;
            Ok(SigDiff {
                added,
                removed: 0,
                total: prev_total.saturating_add(added),
                prev_total,
            })
        }
    }
}

/// Computes `(added, removed)` comparing `ours` against a held run's `held` signature map.
pub fn diff_staged(
    mode: Mode,
    ours: &BTreeMap<(u32, u32), StagedSig>,
    held: &BTreeMap<(u32, u32), StagedSig>,
) -> (u64, u64) {
    match mode {
        Mode::Drop => (0, 0),
        Mode::Replace => {
            let added = ours.keys().filter(|k| !held.contains_key(*k)).count() as u64;
            let removed = held.keys().filter(|k| !ours.contains_key(*k)).count() as u64;
            (added, removed)
        }
        Mode::Aggregate => {
            let added = ours.keys().filter(|k| !held.contains_key(*k)).count() as u64;
            (added, 0)
        }
    }
}

fn earliest_first_seen<'a>(
    existing: &'a str,
    staged: Option<Timestamp>,
    buf: &'a mut Option<String>,
) -> &'a str {
    let Some(t) = staged else {
        return existing;
    };
    let use_staged = crate::util::parse_ts(existing).is_none_or(|old| t < old);
    if use_staged {
        *buf = Some(crate::util::ts(&t));
        buf.as_deref().unwrap_or(existing)
    } else {
        existing
    }
}

struct ExistingSig {
    rev: u32,
    raw: String,
    first_seen_at: String,
}

fn upsert_staged_signatures(
    tx: &Transaction<'_>,
    feed: &str,
    run_id: i64,
    run_ts: &str,
    mode: Mode,
    existing: &HashMap<(u32, u32), ExistingSig>,
    staged: &BTreeMap<(u32, u32), StagedSig>,
) -> rusqlite::Result<(u64, bool)> {
    let mut insert = tx.prepare_cached(
        "INSERT INTO feed_suricata_signatures(
            feed_id, gid, sid, rev, raw, action, msg, first_run, first_seen_at, last_seen_at, dropped_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)",
    )?;
    let mut update_full = tx.prepare_cached(
        "UPDATE feed_suricata_signatures
         SET rev = ?4, raw = ?5, action = ?6, msg = ?7, first_seen_at = ?8, last_seen_at = ?9, dropped_at = NULL
         WHERE feed_id = ?1 AND gid = ?2 AND sid = ?3",
    )?;
    let mut touch_seen = tx.prepare_cached(
        "UPDATE feed_suricata_signatures
         SET first_seen_at = ?4, last_seen_at = ?5, dropped_at = NULL
         WHERE feed_id = ?1 AND gid = ?2 AND sid = ?3",
    )?;
    let mut added = 0u64;
    let mut content_changed = false;
    for (&(gid, sid), entry) in staged {
        let sig = &entry.sig;
        let gid_i = i64::from(gid);
        let sid_i = i64::from(sid);
        let rev_i = i64::from(sig.rev);
        let Some(old) = existing.get(&(gid, sid)) else {
            let fs_buf = entry.first_seen.map(|t| crate::util::ts(&t));
            let first_seen_at = fs_buf.as_deref().unwrap_or(run_ts);
            insert.execute(params![
                feed,
                gid_i,
                sid_i,
                rev_i,
                &sig.raw,
                &sig.action,
                sig.msg.as_deref(),
                run_id,
                first_seen_at,
                run_ts,
            ])?;
            added = added.saturating_add(1);
            content_changed = true;
            continue;
        };
        let mut fs_buf = None;
        let first_seen_at = earliest_first_seen(&old.first_seen_at, entry.first_seen, &mut fs_buf);
        let should_replace = match mode {
            Mode::Replace => true,
            Mode::Aggregate => sig.rev >= old.rev,
            Mode::Drop => false,
        };
        if should_replace {
            content_changed |= sig.rev != old.rev || sig.raw != old.raw;
            update_full.execute(params![
                feed,
                gid_i,
                sid_i,
                rev_i,
                &sig.raw,
                &sig.action,
                sig.msg.as_deref(),
                first_seen_at,
                run_ts,
            ])?;
        } else {
            touch_seen.execute(params![feed, gid_i, sid_i, first_seen_at, run_ts])?;
        }
    }
    Ok((added, content_changed))
}

fn reconcile_missing_signatures(
    tx: &Transaction<'_>,
    feed: &str,
    run_ts: &str,
    mode: Mode,
    existing: &HashMap<(u32, u32), ExistingSig>,
    staged: &BTreeMap<(u32, u32), StagedSig>,
) -> rusqlite::Result<(u64, bool)> {
    let mut removed = 0u64;
    let mut content_changed = false;
    match mode {
        Mode::Replace => {
            let mut del = tx.prepare_cached(
                "DELETE FROM feed_suricata_signatures WHERE feed_id = ?1 AND gid = ?2 AND sid = ?3",
            )?;
            for &(gid, sid) in existing.keys().filter(|k| !staged.contains_key(*k)) {
                del.execute(params![feed, i64::from(gid), i64::from(sid)])?;
                removed = removed.saturating_add(1);
                content_changed = true;
            }
        }
        Mode::Aggregate => {
            let mut mark_dropped = tx.prepare_cached(
                "UPDATE feed_suricata_signatures
                 SET dropped_at = coalesce(dropped_at, ?4)
                 WHERE feed_id = ?1 AND gid = ?2 AND sid = ?3",
            )?;
            for &(gid, sid) in existing.keys().filter(|k| !staged.contains_key(*k)) {
                mark_dropped.execute(params![feed, i64::from(gid), i64::from(sid), run_ts])?;
            }
        }
        Mode::Drop => {}
    }
    Ok((removed, content_changed))
}

/// Applies `staged` original Suricata signatures inside an open transaction.
/// Returns `(diff, content_changed)` where `content_changed` is also true when an existing
/// `(gid, sid)`'s revision or raw text was updated.
pub fn apply_in(
    tx: &Transaction<'_>,
    feed: &str,
    run_id: i64,
    run_ts: &str,
    mode: Mode,
    staged: &BTreeMap<(u32, u32), StagedSig>,
) -> rusqlite::Result<(SigDiff, bool)> {
    let existing = existing_keys(tx, feed)?;
    let prev_total = existing.len() as u64;
    if mode == Mode::Drop {
        if prev_total > 0 {
            tx.execute("DELETE FROM feed_suricata_signatures WHERE feed_id = ?1", [feed])?;
            refresh_meta_in(tx, feed)?;
        }
        return Ok((
            SigDiff {
                added: 0,
                removed: prev_total,
                total: 0,
                prev_total,
            },
            prev_total > 0,
        ));
    }

    let (added, upsert_changed) =
        upsert_staged_signatures(tx, feed, run_id, run_ts, mode, &existing, staged)?;
    let (removed, missing_changed) = reconcile_missing_signatures(tx, feed, run_ts, mode, &existing, staged)?;
    let content_changed = upsert_changed || missing_changed;

    let total = match mode {
        Mode::Replace => staged.len() as u64,
        Mode::Aggregate => prev_total.saturating_add(added),
        Mode::Drop => 0,
    };
    if content_changed || (total > 0 && feed_meta(tx, feed)?.1.is_none()) {
        refresh_meta_in(tx, feed)?;
    }
    Ok((
        SigDiff {
            added,
            removed,
            total,
            prev_total,
        },
        content_changed,
    ))
}

/// Adds the signatures of `staged` the feed does not have, seen at `seen_ts`, and leaves the ones
/// it has as they are: an accepted file read again (`super::replay`) lists nothing anew.
pub fn add_missing_in(
    tx: &Transaction<'_>,
    feed: &str,
    run_id: i64,
    seen_ts: &str,
    staged: &BTreeMap<(u32, u32), StagedSig>,
) -> rusqlite::Result<(SigDiff, bool)> {
    let existing = existing_keys(tx, feed)?;
    let missing = staged
        .iter()
        .filter(|(k, _)| !existing.contains_key(*k))
        .map(|(k, s)| (*k, s.clone()))
        .collect();
    apply_import_in(tx, feed, run_id, seen_ts, &missing)
}

/// Applies `staged` original Suricata signatures additively for a provider-feed merge
/// (`Work::Import` with `modes.suricata == aggregate`). Preserves unrelated signatures and
/// their `dropped_at` timestamps untouched while respecting `(gid, sid)` identity, `rev`
/// precedence, and earliest `first_seen_at`.
pub fn apply_import_in(
    tx: &Transaction<'_>,
    feed: &str,
    run_id: i64,
    run_ts: &str,
    staged: &BTreeMap<(u32, u32), StagedSig>,
) -> rusqlite::Result<(SigDiff, bool)> {
    let existing = existing_keys(tx, feed)?;
    let prev_total = existing.len() as u64;
    let (added, content_changed) =
        upsert_staged_signatures(tx, feed, run_id, run_ts, Mode::Aggregate, &existing, staged)?;
    let total = prev_total.saturating_add(added);
    if content_changed || (total > 0 && feed_meta(tx, feed)?.1.is_none()) {
        refresh_meta_in(tx, feed)?;
    }
    Ok((
        SigDiff {
            added,
            removed: 0,
            total,
            prev_total,
        },
        content_changed,
    ))
}

/// Expires dropped aggregate signatures whose `dropped_at <= cutoff_ts`.
/// Returns `(removed, remaining_total)`.
pub fn expire_in(tx: &Transaction<'_>, feed: &str, cutoff_ts: &str) -> rusqlite::Result<(u64, u64)> {
    let removed = tx.execute(
        "DELETE FROM feed_suricata_signatures
         WHERE feed_id = ?1 AND dropped_at IS NOT NULL AND dropped_at <= ?2",
        params![feed, cutoff_ts],
    )? as u64;
    let remaining = if removed > 0 {
        refresh_meta_in(tx, feed)?.0
    } else {
        active_count(tx, feed)?
    };
    Ok((removed, remaining))
}

/// Removes all stored original Suricata signatures for `feed`. Returns how many were removed.
pub fn clear_in(tx: &Transaction<'_>, feed: &str) -> rusqlite::Result<u64> {
    let n = tx.execute("DELETE FROM feed_suricata_signatures WHERE feed_id = ?1", [feed])? as u64;
    if n > 0 {
        refresh_meta_in(tx, feed)?;
    }
    Ok(n)
}

/// Recomputes and caches `(sig_count, sig_digest)` in `feed_state` for `feed` in one streaming
/// pass over `feed_suricata_signatures`, so `/lists/<bundle>.rules` can compute ETags and answer
/// `304 Not Modified` without loading raw signature text.
pub fn refresh_meta_in(tx: &Transaction<'_>, feed: &str) -> rusqlite::Result<(u64, Option<String>)> {
    let mut h = blake3::Hasher::new();
    let mut count = 0u64;
    {
        let mut st = tx.prepare_cached(
            "SELECT gid, sid, rev, raw FROM feed_suricata_signatures
             WHERE feed_id = ?1 ORDER BY gid ASC, sid ASC",
        )?;
        let mut rows = st.query([feed])?;
        while let Some(r) = rows.next()? {
            let gid = u32::try_from(r.get::<_, i64>(0)?).unwrap_or(1);
            let sid = u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0);
            let rev = u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0);
            let raw: String = r.get(3)?;
            h.update(&gid.to_le_bytes());
            h.update(&sid.to_le_bytes());
            h.update(&rev.to_le_bytes());
            h.update(raw.as_bytes());
            h.update(b"\n");
            count = count.saturating_add(1);
        }
    }
    let digest = (count > 0).then(|| h.finalize().to_hex().to_string());
    tx.execute(
        "INSERT INTO feed_state(feed_id, sig_count, sig_digest) VALUES (?1, ?2, ?3)
         ON CONFLICT(feed_id) DO UPDATE SET sig_count = excluded.sig_count, sig_digest = excluded.sig_digest",
        params![feed, i64::try_from(count).unwrap_or(i64::MAX), digest],
    )?;
    Ok((count, digest))
}

/// Reads cached `(sig_count, sig_digest)` for `feed` in O(1).
pub fn feed_meta(c: &Connection, feed: &str) -> rusqlite::Result<(u64, Option<String>)> {
    use rusqlite::OptionalExtension;
    let row: Option<(i64, Option<String>)> = c
        .prepare_cached("SELECT sig_count, sig_digest FROM feed_state WHERE feed_id = ?1")?
        .query_row([feed], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(match row {
        Some((n, d)) => (u64::try_from(n).unwrap_or(0), d),
        None => (0, None),
    })
}

/// Reads only `(gid, sid, rev)` integers for `feed` (no raw text) for bounded cross-feed SID
/// deduplication when a bundle has multiple Suricata feeds.
pub fn feed_sids_revs(c: &Connection, feed: &str) -> rusqlite::Result<Vec<(u32, u32, u32)>> {
    let mut st = c.prepare_cached(
        "SELECT gid, sid, rev FROM feed_suricata_signatures
         WHERE feed_id = ?1 ORDER BY gid ASC, sid ASC",
    )?;
    let rows = st.query_map([feed], |r| {
        Ok((
            u32::try_from(r.get::<_, i64>(0)?).unwrap_or(1),
            u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
            u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
        ))
    })?;
    rows.collect()
}

/// Reads one bounded page of `(gid, sid, raw)` rows for `feed` after `(after_gid, after_sid)`.
pub fn feed_signatures_page(
    c: &Connection,
    feed: &str,
    after: Option<(u32, u32)>,
    limit: usize,
) -> rusqlite::Result<Vec<(u32, u32, String)>> {
    let (ag, asid) = after.map_or((-1i64, -1i64), |(g, s)| (i64::from(g), i64::from(s)));
    let mut st = c.prepare_cached(
        "SELECT gid, sid, raw FROM feed_suricata_signatures
         WHERE feed_id = ?1 AND (gid > ?2 OR (gid = ?2 AND sid > ?3))
         ORDER BY gid ASC, sid ASC LIMIT ?4",
    )?;
    let rows = st.query_map(
        params![feed, ag, asid, i64::try_from(limit).unwrap_or(500)],
        |r| {
            Ok((
                u32::try_from(r.get::<_, i64>(0)?).unwrap_or(1),
                u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                r.get::<_, String>(2)?,
            ))
        },
    )?;
    rows.collect()
}

/// A page of active signatures and the `(gid, sid)` cursor for the next page.
pub type SigPage = (Vec<StoredSig>, Option<(u32, u32)>);

/// Returns active signatures for `feed` after `(gid, sid)` cursor, matching an optional case-insensitive
/// literal/defanged query string.
pub fn browse_signatures(
    c: &Connection,
    feed: &str,
    needle: Option<&str>,
    after: Option<(u32, u32)>,
    limit: usize,
) -> rusqlite::Result<SigPage> {
    let (ag, asid) = after.map_or((-1i64, -1i64), |(g, s)| (i64::from(g), i64::from(s)));
    let mut st = c.prepare_cached(
        "SELECT gid, sid, rev, raw, action, msg, first_run, first_seen_at, last_seen_at, dropped_at
         FROM feed_suricata_signatures
         WHERE feed_id = ?1 AND (gid > ?2 OR (gid = ?2 AND sid > ?3))
         ORDER BY gid ASC, sid ASC",
    )?;
    let mut rows = st.query(params![feed, ag, asid])?;
    let mut out = Vec::with_capacity(limit.min(256));
    let mut next_cursor = None;
    while let Some(r) = rows.next()? {
        let raw: String = r.get(3)?;
        if let Some(q) = needle
            && !matches_query(&raw, q)
        {
            continue;
        }
        let gid = u32::try_from(r.get::<_, i64>(0)?).unwrap_or(1);
        let sid = u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0);
        if out.len() == limit {
            next_cursor = out.last().map(|s: &StoredSig| (s.gid, s.sid));
            break;
        }
        out.push(StoredSig {
            gid,
            sid,
            rev: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
            raw,
            action: r.get(4)?,
            msg: r.get(5)?,
            first_run: r.get(6)?,
            first_seen_at: r.get(7)?,
            last_seen_at: r.get(8)?,
            dropped_at: r.get(9)?,
        });
    }
    Ok((out, next_cursor))
}

fn matches_query(raw: &str, needle: &str) -> bool {
    picket_rules::detect::matches_literal_or_defanged(raw, needle)
}

fn existing_key_set(c: &Connection, feed: &str) -> rusqlite::Result<std::collections::HashSet<(u32, u32)>> {
    let mut st = c.prepare_cached("SELECT gid, sid FROM feed_suricata_signatures WHERE feed_id = ?1")?;
    let mut set = std::collections::HashSet::new();
    let mut rows = st.query([feed])?;
    while let Some(r) = rows.next()? {
        let gid = u32::try_from(r.get::<_, i64>(0)?).unwrap_or(1);
        let sid = u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0);
        set.insert((gid, sid));
    }
    Ok(set)
}

fn existing_keys(c: &Connection, feed: &str) -> rusqlite::Result<HashMap<(u32, u32), ExistingSig>> {
    let mut st = c.prepare_cached(
        "SELECT gid, sid, rev, raw, first_seen_at FROM feed_suricata_signatures WHERE feed_id = ?1",
    )?;
    let mut map = HashMap::new();
    let mut rows = st.query([feed])?;
    while let Some(r) = rows.next()? {
        let gid = u32::try_from(r.get::<_, i64>(0)?).unwrap_or(1);
        let sid = u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0);
        let rev = u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0);
        let raw: String = r.get(3)?;
        let first_seen_at: String = r.get(4)?;
        map.insert(
            (gid, sid),
            ExistingSig {
                rev,
                raw,
                first_seen_at,
            },
        );
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn skips_invalid_utf8_and_overlong_lines_without_aborting() {
        let run_time: Timestamp = "2026-06-01T00:00:00Z".parse().unwrap();
        let valid1 = b"alert dns any any -> any any (msg:\"ok1\"; dns.query; content:\"a.example\"; sid:1001; rev:1;)\n";
        let bad_utf8 = b"alert dns any any -> any any (msg:\"\xff\xfe\"; dns.query; content:\"bad.example\"; sid:1002; rev:1;)\n";
        let pad = "a".repeat(200);
        let overlong = format!(
            "alert dns any any -> any any (msg:\"{pad}\"; dns.query; content:\"long.example\"; sid:1003; rev:1;)\n"
        );
        let valid2 = b"alert dns any any -> any any (msg:\"ok2\"; dns.query; content:\"b.example\"; sid:1004; rev:2;)\n";

        let mut data = Vec::new();
        data.extend_from_slice(valid1);
        data.extend_from_slice(bad_utf8);
        data.extend_from_slice(overlong.as_bytes());
        data.extend_from_slice(valid2);

        let parsed = parse_from_reader_with_limit(Cursor::new(data), 160, run_time).unwrap();
        assert_eq!(parsed.len(), 2, "{parsed:?}");
        assert!(parsed.contains_key(&(1, 1001)));
        assert!(parsed.contains_key(&(1, 1004)));
        assert!(!parsed.contains_key(&(1, 1002)));
        assert!(!parsed.contains_key(&(1, 1003)));
    }

    #[test]
    fn parses_first_seen_directives_and_keeps_earliest_with_highest_rev() {
        let run_time: Timestamp = "2026-06-01T00:00:00Z".parse().unwrap();
        let data = concat!(
            "# picket-first-seen: 2020-02-03T00:00:00Z\n",
            "alert http any any -> any any (msg:\"old\"; http.uri; content:\"/a\"; sid:3001; rev:1;)\n",
            "# picket-first-seen: 2024-01-01T00:00:00Z\n",
            "alert http any any -> any any (msg:\"newer\"; http.uri; content:\"/a2\"; sid:3001; rev:2;)\n",
            "# picket-first-seen: 2099-01-01T00:00:00Z\n",
            "alert http any any -> any any (msg:\"clamped\"; http.uri; content:\"/b\"; sid:3002; rev:1;)\n",
            "# picket-first-seen: none\n",
            "alert http any any -> any any (msg:\"reset\"; http.uri; content:\"/c\"; sid:3003; rev:1;)\n",
        );
        let parsed = parse_from_reader(Cursor::new(data.as_bytes()), run_time).unwrap();
        assert_eq!(parsed.len(), 3);
        let s1 = &parsed[&(1, 3001)];
        assert_eq!(s1.sig.rev, 2);
        assert_eq!(s1.sig.msg.as_deref(), Some("newer"));
        assert_eq!(s1.first_seen, Some("2020-02-03T00:00:00Z".parse().unwrap()));
        assert_eq!(
            parsed[&(1, 3002)].first_seen,
            None,
            "future timestamp clamped to run_time"
        );
        assert_eq!(
            parsed[&(1, 3003)].first_seen,
            None,
            "picket-first-seen: none resets date"
        );
    }
}
