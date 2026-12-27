//! Original Suricata signature storage (`feed_suricata_signatures`): Replace, Aggregate (by
//! `(gid, sid)` with `rev` comparison and `expire_after`), and Ignore (`Mode::Drop`), kept
//! distinct from extracted DNS and IP entries.
//!
//! A rule its publisher ships commented out is kept as a disabled signature: `suricata-update`
//! enables some of them, for the flowbits that enabled rules check. It is served as a comment,
//! gives no DNS or IP entries and isn't in the counts, which are of enabled signatures. Only the
//! gates on a file's entries (`min_entries`, `max_entries`) count it, since it is stored too.

use std::collections::{BTreeMap, HashMap};
use std::io::BufRead;

use jiff::Timestamp;
use picket_rules::formats::{Directive, Gives, parse_directive};
use picket_rules::suricata::{OriginalSignature, parse_disabled_signature, parse_original_signature};
use rusqlite::{Connection, Transaction, params};

use crate::config::model::Mode;

/// One parsed original Suricata signature together with any explicit `picket-first-seen`
/// timestamp (clamped to the run time).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedSig {
    pub sig: OriginalSignature,
    /// Commented out in the file.
    pub disabled: bool,
    pub first_seen: Option<Timestamp>,
}

/// Which signature `(gid, sid)` names.
pub type SigKey = (u32, u32);

/// What decides whether a signature is enabled after a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigState {
    pub rev: u32,
    pub disabled: bool,
}

/// The state of each signature of a file.
pub fn states(staged: &BTreeMap<SigKey, StagedSig>) -> HashMap<SigKey, SigState> {
    let state = |s: &StagedSig| SigState {
        rev: s.sig.rev,
        disabled: s.disabled,
    };
    staged.iter().map(|(k, s)| (*k, state(s))).collect()
}

/// Diff counts for a feed's enabled original Suricata signatures: one that its publisher disables
/// is removed, and one it enables again is added.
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
    /// Commented out by its publisher.
    pub disabled: bool,
    /// The rule as written, without the `#` of a disabled one.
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
/// duplicate `(gid, sid)` entries keep the higher `rev` (when it is equal an enabled one before a
/// commented-out copy, then the later line) and the earliest `first_seen` timestamp. Lines that a
/// Picket export marks as giving rules only ([`Gives::Rules`]) are no signatures. A commented-out
/// rule is a disabled one. Other comments, blank lines, and malformed rules are skipped
/// (malformed rules are already counted as syntax errors by `picket_rules::formats::parse_feed`).
///
/// Reading stops at `max_signatures`: one more is taken, for the caller to see that there are more.
pub fn parse_from_reader<R: BufRead>(
    mut reader: R,
    max_line_len: usize,
    max_signatures: u64,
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
        let comment = picket_rules::formats::comment_body(picket_rules::formats::Format::Suricata, trimmed);
        if let Some(comment) = comment {
            match parse_directive(comment, run_time) {
                Some(Directive::Date(t)) => current_first_seen = Some(t),
                Some(Directive::Reset | Directive::Invalid) => current_first_seen = None,
                None => {}
            }
            if let Some(g) = Gives::parse(comment) {
                gives = g;
            }
        }
        if gives == Gives::Rules {
            continue;
        }
        let Some(sig) = comment.map_or_else(|| parse_original_signature(text), parse_disabled_signature)
        else {
            continue;
        };
        let disabled = comment.is_some();
        let key = (sig.gid, sig.sid);
        match out.get_mut(&key) {
            Some(prev) => {
                let earliest = prev
                    .first_seen
                    .unwrap_or(run_time)
                    .min(current_first_seen.unwrap_or(run_time));
                prev.first_seen = (earliest < run_time).then_some(earliest);
                if (prev.sig.rev, !prev.disabled) <= (sig.rev, !disabled) {
                    prev.sig = sig;
                    prev.disabled = disabled;
                }
            }
            None => {
                out.insert(
                    key,
                    StagedSig {
                        sig,
                        disabled,
                        first_seen: current_first_seen.filter(|t| *t < run_time),
                    },
                );
                if out.len() as u64 > max_signatures {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// How many signatures, disabled ones included, a feed that keeps what it has would have with
/// `listed` too.
pub fn count_with(c: &Connection, feed: &str, listed: &BTreeMap<SigKey, StagedSig>) -> rusqlite::Result<u64> {
    let mut st = c.prepare_cached("SELECT gid, sid FROM feed_suricata_signatures WHERE feed_id = ?1")?;
    let mut n = listed.len() as u64;
    let mut rows = st.query([feed])?;
    while let Some(r) = rows.next()? {
        n += u64::from(!listed.contains_key(&(r.get(0)?, r.get(1)?)));
    }
    Ok(n)
}

/// How many enabled original signatures a feed has.
pub fn active_count(c: &Connection, feed: &str) -> rusqlite::Result<u64> {
    let n: i64 = c.query_row(
        "SELECT count(*) FROM feed_suricata_signatures WHERE feed_id = ?1 AND disabled = 0",
        [feed],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// How many enabled original signatures each feed has that stores any, disabled ones included.
pub fn active_counts_by_feed(c: &Connection) -> rusqlite::Result<BTreeMap<String, u64>> {
    let mut st = c.prepare("SELECT feed_id, sig_count FROM feed_state WHERE sig_digest IS NOT NULL")?;
    let rows = st.query_map([], |r| {
        let n: i64 = r.get(1)?;
        Ok((r.get(0)?, u64::try_from(n).unwrap_or(0)))
    })?;
    rows.collect()
}

/// How many enabled signatures a rules file of `feeds` has: of each `(gid, sid)`, the one with the
/// highest revision counts, then the first feed's (`lists::rules`).
pub fn distinct_count_for_feeds(c: &Connection, feeds: &[&str]) -> rusqlite::Result<u64> {
    if let [feed] = feeds {
        return active_count(c, feed);
    }
    // SQLite takes `disabled` from the row with the maximum.
    let n: i64 = c.query_row(
        "SELECT count(*) FROM (
           SELECT s.disabled, max(s.rev * 65536 - f.key)
           FROM json_each(?1) f CROSS JOIN feed_suricata_signatures s ON s.feed_id = f.value
           GROUP BY s.gid, s.sid)
         WHERE disabled = 0",
        [serde_json::json!(feeds).to_string()],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// True when `feed` has at least one dropped signature old enough to expire at `cutoff_ts`, or marked
/// dropped after `wrong_after` ([`expire_in`]).
pub fn has_expired(c: &Connection, feed: &str, cutoff_ts: &str, wrong_after: &str) -> rusqlite::Result<bool> {
    c.prepare_cached(
        "SELECT 1 FROM feed_suricata_signatures WHERE feed_id = ?1 AND dropped_at IS NOT NULL
            AND (dropped_at <= ?2 OR dropped_at > ?3) LIMIT 1",
    )?
    .exists(params![feed, cutoff_ts, wrong_after])
}

/// True when a signature is enabled after a run in `mode` that lists it as `new`.
fn enabled_after(mode: Mode, old: Option<SigState>, new: Option<SigState>) -> bool {
    let kept = match (mode, old, new) {
        (Mode::Drop, ..) => None,
        (Mode::Replace, _, new) => new,
        (Mode::Aggregate, Some(o), Some(n)) if n.rev < o.rev => Some(o),
        (Mode::Aggregate, old, new) => new.or(old),
    };
    kept.is_some_and(|s| !s.disabled)
}

/// What a run in `mode` that lists `new` changes of the signatures `old`.
pub fn diff(mode: Mode, old: &HashMap<SigKey, SigState>, new: &HashMap<SigKey, SigState>) -> SigDiff {
    let mut d = SigDiff::default();
    let known = old.iter().map(|(k, o)| (Some(*o), new.get(k).copied()));
    let unknown = new
        .iter()
        .filter(|(k, _)| !old.contains_key(*k))
        .map(|(_, n)| (None, Some(*n)));
    for (o, n) in known.chain(unknown) {
        let before = o.is_some_and(|s| !s.disabled);
        let after = enabled_after(mode, o, n);
        d.prev_total += u64::from(before);
        d.total += u64::from(after);
        d.added += u64::from(after && !before);
        d.removed += u64::from(before && !after);
    }
    d
}

/// How a file differs from the one of a held run. The held one isn't applied, so its revisions don't
/// decide: a signature that only one of the two disables differs.
pub fn diff_held(
    mode: Mode,
    held: &BTreeMap<SigKey, StagedSig>,
    ours: &BTreeMap<SigKey, StagedSig>,
) -> SigDiff {
    let mut held = states(held);
    held.values_mut().for_each(|s| s.rev = 0);
    diff(mode, &held, &states(ours))
}

/// What a run in `mode` that lists `new` would change of `feed`'s signatures.
pub fn compute_diff(
    c: &Connection,
    feed: &str,
    mode: Mode,
    new: &HashMap<SigKey, SigState>,
) -> rusqlite::Result<SigDiff> {
    let mut st =
        c.prepare_cached("SELECT gid, sid, rev, disabled FROM feed_suricata_signatures WHERE feed_id = ?1")?;
    let old = st
        .query_map([feed], |r| {
            let state = SigState {
                rev: r.get(2)?,
                disabled: r.get(3)?,
            };
            Ok(((r.get(0)?, r.get(1)?), state))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(diff(mode, &old, new))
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
    state: SigState,
    /// Of its text: a feed that keeps adding can store far more text than one file has.
    raw: blake3::Hash,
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
) -> rusqlite::Result<bool> {
    let mut insert = tx.prepare_cached(
        "INSERT INTO feed_suricata_signatures(
            feed_id, gid, sid, rev, raw, action, msg, first_run, first_seen_at, last_seen_at, dropped_at, disabled
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11)",
    )?;
    let mut update_full = tx.prepare_cached(
        "UPDATE feed_suricata_signatures
         SET rev = ?4, raw = ?5, action = ?6, msg = ?7, first_seen_at = ?8, last_seen_at = ?9, dropped_at = NULL,
             disabled = ?10
         WHERE feed_id = ?1 AND gid = ?2 AND sid = ?3",
    )?;
    let mut touch_seen = tx.prepare_cached(
        "UPDATE feed_suricata_signatures
         SET first_seen_at = ?4, last_seen_at = ?5, dropped_at = NULL
         WHERE feed_id = ?1 AND gid = ?2 AND sid = ?3",
    )?;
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
                entry.disabled,
            ])?;
            content_changed = true;
            continue;
        };
        let mut fs_buf = None;
        let first_seen_at = earliest_first_seen(&old.first_seen_at, entry.first_seen, &mut fs_buf);
        let should_replace = match mode {
            Mode::Replace => true,
            Mode::Aggregate => sig.rev >= old.state.rev,
            Mode::Drop => false,
        };
        if should_replace {
            content_changed |= sig.rev != old.state.rev
                || blake3::hash(sig.raw.as_bytes()) != old.raw
                || entry.disabled != old.state.disabled;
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
                entry.disabled,
            ])?;
        } else {
            touch_seen.execute(params![feed, gid_i, sid_i, first_seen_at, run_ts])?;
        }
    }
    Ok(content_changed)
}

fn reconcile_missing_signatures(
    tx: &Transaction<'_>,
    feed: &str,
    (run_ts, wrong_after): (&str, &str),
    mode: Mode,
    existing: &HashMap<(u32, u32), ExistingSig>,
    staged: &BTreeMap<(u32, u32), StagedSig>,
) -> rusqlite::Result<bool> {
    let mut content_changed = false;
    match mode {
        Mode::Replace => {
            let mut del = tx.prepare_cached(
                "DELETE FROM feed_suricata_signatures WHERE feed_id = ?1 AND gid = ?2 AND sid = ?3",
            )?;
            for &(gid, sid) in existing.keys().filter(|k| !staged.contains_key(*k)) {
                del.execute(params![feed, i64::from(gid), i64::from(sid)])?;
                content_changed = true;
            }
        }
        Mode::Aggregate => {
            let mut mark_dropped = tx.prepare_cached(
                "UPDATE feed_suricata_signatures
                 SET dropped_at = CASE WHEN dropped_at <= ?5 THEN dropped_at ELSE ?4 END
                 WHERE feed_id = ?1 AND gid = ?2 AND sid = ?3",
            )?;
            for &(gid, sid) in existing.keys().filter(|k| !staged.contains_key(*k)) {
                mark_dropped.execute(params![feed, i64::from(gid), i64::from(sid), run_ts, wrong_after])?;
            }
        }
        Mode::Drop => {}
    }
    Ok(content_changed)
}

/// Applies `staged` original Suricata signatures inside an open transaction.
/// Returns `(diff, content_changed)` where `content_changed` is also true when an existing
/// `(gid, sid)`'s revision or raw text was updated.
pub fn apply_in(
    tx: &Transaction<'_>,
    feed: &str,
    run_id: i64,
    (run_ts, wrong_after): (&str, &str),
    mode: Mode,
    staged: &BTreeMap<(u32, u32), StagedSig>,
) -> rusqlite::Result<(SigDiff, bool)> {
    let existing = existing_keys(tx, feed)?;
    let old = existing.iter().map(|(k, e)| (*k, e.state)).collect();
    let diff = diff(mode, &old, &states(staged));
    if mode == Mode::Drop {
        let (_, changed) = clear_in(tx, feed)?;
        return Ok((diff, changed));
    }
    let upsert_changed = upsert_staged_signatures(tx, feed, run_id, run_ts, mode, &existing, staged)?;
    let missing_changed =
        reconcile_missing_signatures(tx, feed, (run_ts, wrong_after), mode, &existing, staged)?;
    let content_changed = upsert_changed || missing_changed;
    refresh_meta_if(tx, feed, content_changed)?;
    Ok((diff, content_changed))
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
    let old = existing.iter().map(|(k, e)| (*k, e.state)).collect();
    let diff = diff(Mode::Aggregate, &old, &states(staged));
    let content_changed =
        upsert_staged_signatures(tx, feed, run_id, run_ts, Mode::Aggregate, &existing, staged)?;
    refresh_meta_if(tx, feed, content_changed)?;
    Ok((diff, content_changed))
}

/// Runs a `DELETE … RETURNING disabled` of signatures of `feed`. Returns how many enabled ones went,
/// and whether any did.
fn delete_in(
    tx: &Transaction<'_>,
    feed: &str,
    sql: &str,
    params: impl rusqlite::Params,
) -> rusqlite::Result<(u64, bool)> {
    let gone: Vec<bool> = tx
        .prepare_cached(sql)?
        .query_map(params, |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if !gone.is_empty() {
        refresh_meta_in(tx, feed)?;
    }
    Ok((
        gone.iter().filter(|disabled| !**disabled).count() as u64,
        !gone.is_empty(),
    ))
}

/// Expires dropped aggregate signatures whose `dropped_at <= cutoff_ts`. Returns how many enabled
/// ones went, and whether any did. One marked dropped after `wrong_after`, while the clock ran ahead
/// ([`crate::clock::Clock::wrong_after`]), is marked again with `run_ts`.
pub fn expire_in(
    tx: &Transaction<'_>,
    feed: &str,
    cutoff_ts: &str,
    (run_ts, wrong_after): (&str, &str),
) -> rusqlite::Result<(u64, bool)> {
    tx.execute(
        "UPDATE feed_suricata_signatures SET dropped_at = ?2 WHERE feed_id = ?1 AND dropped_at > ?3",
        params![feed, run_ts, wrong_after],
    )?;
    delete_in(
        tx,
        feed,
        "DELETE FROM feed_suricata_signatures
         WHERE feed_id = ?1 AND dropped_at IS NOT NULL AND dropped_at <= ?2 RETURNING disabled",
        params![feed, cutoff_ts],
    )
}

/// Removes all stored original Suricata signatures of `feed`. Returns how many enabled ones went,
/// and whether any did.
pub fn clear_in(tx: &Transaction<'_>, feed: &str) -> rusqlite::Result<(u64, bool)> {
    delete_in(
        tx,
        feed,
        "DELETE FROM feed_suricata_signatures WHERE feed_id = ?1 RETURNING disabled",
        [feed],
    )
}

/// [`refresh_meta_in`] when the signatures `changed` or have no digest yet.
fn refresh_meta_if(tx: &Transaction<'_>, feed: &str, changed: bool) -> rusqlite::Result<()> {
    if changed || feed_meta(tx, feed)?.1.is_none() {
        refresh_meta_in(tx, feed)?;
    }
    Ok(())
}

/// Recomputes and caches `(sig_count, sig_digest)` in `feed_state` for `feed`, the number of enabled
/// signatures and a digest of all of them (none when there are none), in one streaming
/// pass over `feed_suricata_signatures`, so `/lists/<bundle>.rules` can compute ETags and answer
/// `304 Not Modified` without loading raw signature text.
pub fn refresh_meta_in(tx: &Transaction<'_>, feed: &str) -> rusqlite::Result<(u64, Option<String>)> {
    let mut h = blake3::Hasher::new();
    let mut count = 0u64;
    let mut any = false;
    {
        let mut st = tx.prepare_cached(
            "SELECT gid, sid, rev, raw, disabled FROM feed_suricata_signatures
             WHERE feed_id = ?1 ORDER BY gid ASC, sid ASC",
        )?;
        let mut rows = st.query([feed])?;
        while let Some(r) = rows.next()? {
            let gid = u32::try_from(r.get::<_, i64>(0)?).unwrap_or(1);
            let sid = u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0);
            let rev = u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0);
            let raw: String = r.get(3)?;
            let disabled: bool = r.get(4)?;
            h.update(&gid.to_le_bytes());
            h.update(&sid.to_le_bytes());
            h.update(&rev.to_le_bytes());
            h.update(&[u8::from(disabled)]);
            h.update(raw.as_bytes());
            h.update(b"\n");
            any = true;
            count = count.saturating_add(u64::from(!disabled));
        }
    }
    let digest = any.then(|| h.finalize().to_hex().to_string());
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

/// Reads one bounded page of `(gid, sid, raw, disabled)` rows for `feed` after
/// `(after_gid, after_sid)`.
pub fn feed_signatures_page(
    c: &Connection,
    feed: &str,
    after: Option<(u32, u32)>,
    limit: usize,
) -> rusqlite::Result<Vec<(u32, u32, String, bool)>> {
    let (ag, asid) = after.map_or((-1i64, -1i64), |(g, s)| (i64::from(g), i64::from(s)));
    let mut st = c.prepare_cached(
        "SELECT gid, sid, raw, disabled FROM feed_suricata_signatures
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
                r.get(3)?,
            ))
        },
    )?;
    rows.collect()
}

/// A page of active signatures and the `(gid, sid)` cursor for the next page.
pub type SigPage = (Vec<StoredSig>, Option<(u32, u32)>);

/// Returns the signatures of `feed`, disabled ones included, after `(gid, sid)` cursor, matching an optional case-insensitive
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
        "SELECT gid, sid, rev, raw, action, msg, first_run, first_seen_at, last_seen_at, dropped_at, disabled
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
            disabled: r.get(10)?,
        });
    }
    Ok((out, next_cursor))
}

fn matches_query(raw: &str, needle: &str) -> bool {
    picket_rules::detect::matches_literal_or_defanged(raw, needle)
}

fn existing_keys(c: &Connection, feed: &str) -> rusqlite::Result<HashMap<(u32, u32), ExistingSig>> {
    let mut st = c.prepare_cached(
        "SELECT gid, sid, rev, raw, first_seen_at, disabled FROM feed_suricata_signatures WHERE feed_id = ?1",
    )?;
    let mut map = HashMap::new();
    let mut rows = st.query([feed])?;
    while let Some(r) = rows.next()? {
        let gid = u32::try_from(r.get::<_, i64>(0)?).unwrap_or(1);
        let sid = u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0);
        let rev = u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0);
        let raw = blake3::hash(r.get_ref(3)?.as_str()?.as_bytes());
        let first_seen_at: String = r.get(4)?;
        map.insert(
            (gid, sid),
            ExistingSig {
                state: SigState {
                    rev,
                    disabled: r.get(5)?,
                },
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

    fn parse(text: impl AsRef<[u8]>, run_time: Timestamp) -> std::io::Result<BTreeMap<SigKey, StagedSig>> {
        let max = picket_rules::formats::DEFAULT_MAX_LINE_LEN;
        parse_from_reader(text.as_ref(), max, u64::MAX, run_time)
    }

    /// A feed that keeps adding has its stored signatures and the listed ones, each once, disabled
    /// ones too.
    #[test]
    fn stored_and_listed_signatures_count_once() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        let rule = |sid, off: &str| format!("{off}alert ip any any -> any any (sid:{sid}; rev:1;)\n");
        let at = Timestamp::UNIX_EPOCH;
        let stored = parse(rule(1, "") + &rule(2, "") + &rule(3, "#"), at).unwrap();
        let listed = parse(rule(2, "") + &rule(4, "#"), at).unwrap();
        assert_eq!(count_with(&c, "f", &listed).unwrap(), 2);
        let tx = c.transaction().unwrap();
        for feed in ["f", "other"] {
            let times = ("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z");
            apply_in(&tx, feed, 1, times, Mode::Aggregate, &stored).unwrap();
        }
        assert_eq!(count_with(&tx, "f", &listed).unwrap(), 4);
    }

    /// A file with more signatures than a feed may have is read as far as it takes to know that;
    /// a signature listed twice counts once.
    #[test]
    fn reading_stops_past_the_most_signatures() {
        let rule = |sid| format!("alert ip any any -> any any (sid:{sid}; rev:1;)\n");
        let file: String = [1, 2, 2, 3, 3].into_iter().map(rule).collect();
        let read = |max| {
            let left = &mut file.as_bytes();
            let n = parse_from_reader(&mut *left, 1000, max, Timestamp::UNIX_EPOCH)
                .unwrap()
                .len();
            (n, left.is_empty())
        };
        assert_eq!(read(3), (3, true));
        assert_eq!(read(2), (3, false), "one more, and no further");
    }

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

        let parsed = parse_from_reader(Cursor::new(data), 160, u64::MAX, run_time).unwrap();
        assert_eq!(parsed.len(), 2, "{parsed:?}");
        assert!(parsed.contains_key(&(1, 1001)));
        assert!(parsed.contains_key(&(1, 1004)));
        assert!(!parsed.contains_key(&(1, 1002)));
        assert!(!parsed.contains_key(&(1, 1003)));
    }

    /// A signature marked dropped while the clock ran ahead is kept for the time that is set from when this
    /// is known, not until its date.
    #[test]
    fn a_signature_dropped_at_a_date_ahead_still_expires() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        let at = |day: u8| format!("2026-06-{day:02}T00:00:00.000000Z");
        c.execute(
            "INSERT INTO feed_suricata_signatures(feed_id, gid, sid, rev, raw, disabled, action, dropped_at,
                 first_run, first_seen_at, last_seen_at)
             VALUES ('f', 1, 1001, 1, 'alert', 0, 'alert', '2099-01-01T00:00:00.000000Z', 1, ?1, ?1)",
            [at(1)],
        )
        .unwrap();
        let mut sweep = |cutoff: u8, now: u8, wrong_after: &str| {
            let due = has_expired(&c, "f", &at(cutoff), wrong_after).unwrap();
            let tx = c.transaction().unwrap();
            let removed = expire_in(&tx, "f", &at(cutoff), (&at(now), wrong_after))
                .unwrap()
                .0;
            tx.commit().unwrap();
            (due, removed)
        };
        assert_eq!(
            sweep(1, 2, &crate::util::ts(&Timestamp::MAX)),
            (false, 0),
            "it may be the clock that is wrong"
        );
        assert_eq!(sweep(2, 3, &at(3)), (true, 0));
        assert_eq!(sweep(2, 3, &at(3)), (false, 0));
        assert_eq!(sweep(3, 4, &at(4)), (true, 1));
    }

    #[test]
    fn a_commented_out_rule_is_a_disabled_signature() {
        let rule = |sid: u32, rev: u32| {
            format!("alert ip 192.0.2.{sid} any -> any any (msg:\"m\"; sid:{sid}; rev:{rev};)")
        };
        let text = [
            "# a heading (with brackets)".into(),
            format!("#{}", rule(1, 1)),
            format!("## # {}", rule(2, 1)),
            // The higher revision wins, then the enabled one.
            rule(3, 1),
            format!("# {}", rule(3, 2)),
            format!("# {}", rule(4, 1)),
            rule(4, 1),
            format!("# {}", rule(4, 1)),
            "# picket-gives: rules".into(),
            format!("# {}", rule(5, 1)),
        ]
        .join("\n");
        let parsed = parse(text, Timestamp::UNIX_EPOCH).unwrap();
        let got: Vec<_> = parsed
            .values()
            .map(|s| (s.sig.sid, s.sig.rev, s.disabled))
            .collect();
        assert_eq!(got, [(1, 1, true), (2, 1, true), (3, 2, true), (4, 1, false)]);
        assert_eq!(parsed[&(1, 2)].sig.raw, rule(2, 1));
    }

    #[test]
    fn a_diff_counts_enabled_signatures() {
        let sigs = |list: &[(u32, u32, bool)]| -> HashMap<SigKey, SigState> {
            let state = |&(sid, rev, disabled): &_| ((1, sid), SigState { rev, disabled });
            list.iter().map(state).collect()
        };
        // Goes, is disabled, is enabled, is disabled by an older revision, stays disabled.
        let old = sigs(&[
            (1, 1, false),
            (2, 1, false),
            (3, 1, true),
            (4, 2, false),
            (5, 1, true),
        ]);
        let new = sigs(&[
            (2, 1, true),
            (3, 1, false),
            (4, 1, true),
            (5, 1, true),
            (6, 1, false),
            (7, 1, true),
        ]);
        for (mode, added, removed, total) in [
            (Mode::Replace, 2, 3, 2),
            (Mode::Aggregate, 2, 1, 4),
            (Mode::Drop, 0, 3, 0),
        ] {
            let want = SigDiff {
                added,
                removed,
                total,
                prev_total: 3,
            };
            assert_eq!(diff(mode, &old, &new), want, "{mode:?}");
        }
        // Another rule disabled than in the held run, at a lower revision: two changes.
        let file = |a: &str, b: &str| {
            let rule = |sid, rest| format!("alert ip any any -> any any (sid:{sid}; {rest})\n");
            let text = format!("{a}{}{b}{}", rule(1, "rev:2;"), rule(2, "rev:2;"));
            parse(text, Timestamp::UNIX_EPOCH).unwrap()
        };
        let (mut held, ours) = (file("#", ""), file("", "#"));
        held.values_mut().for_each(|s| s.sig.rev = 3);
        let d = diff_held(Mode::Aggregate, &held, &ours);
        assert_eq!((d.added, d.removed, d.prev_total), (1, 1, 1));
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
        let parsed = parse(data, run_time).unwrap();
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
