//! Trial bundles: each logged query its profile allowed, or rewrote with records, at ladder step
//! 3 or later (not forwarded, not let through by a temporary allow or an allow bundle, per the
//! record's `reason`) is checked against:
//! - every trial bundle the edge recorded on the query (`r.trials`, query-time membership), and
//! - for ordinary (`!r.trial_only`) records, any active bundle in the profile's `trial_bundles`
//!   whose current trial started at or before the query's timestamp (`profile_trials.started_at`).
//!
//! Queries from before a trial started are never matched retroactively. Once checked, a record's
//! `trial_check` is set and stored would-blocks stand across restarts.
//!
//! - **Values:** the query name, and the CNAME targets, addresses and HTTPS/SVCB targets of the
//!   complete logged answer (the answer `answer_id` names, else `response`, else the preview),
//!   each at every stage the edge checks it, with that stage's record type.
//! - **Matching:** each trial bundle on its own, at its current head, as a block bundle is matched
//!   (its exceptions and `$badfilter` cancel its own blocks; rich rules as in attribution). Core
//!   replays the head's feed runs ([`super::replay`]), which decides as the head's compiled keys,
//!   IP runs and segments do (bundles.md §2 "Determinism": a build equals the reference
//!   semantics).
//! - **Would-block:** a BLOCK, or a REWRITE on the query name (a `$dnsrewrite` answer or a
//!   host-IP mapping, which also rewrites the answer, api.md §5; response checks ignore
//!   rewrites): one `would_blocks` row per record and trial bundle, with the head and the key and
//!   stage of the first hit (`query`, else `cname`, `answer_ip`, `svcb_hint` or `svcb`), counted in
//!   `trial_would_block{edge, profile, bundle}` at the record's event time (the edge label lets a
//!   trial view chart one edge; `edge=all` sums them).
//! - **No head yet:** a trial bundle with no built head when core first checks a record leaves
//!   the record waiting for that bundle (`trial_pending` in core.db, one row per record and
//!   bundle, at most [`MAX_PENDING`], counted once per batch): [`retry_pending`] checks it once
//!   the bundle has a head (found through the rows' `bundle` index from the bundles that have
//!   one, so waiting rows cost nothing while no head comes), until its hour leaves the window. A row is
//!   dropped unchecked when the bundle is a later one with the same id, or its trial wasn't running at
//!   the record's time;
//!   `trial_check` is set once every bundle of the record is checked. A head that can't be read any
//!   more (a rebuild of a feed's store ended its runs, or another compiler version built it) counts
//!   as none until the next build. A failing hour or record
//!   holds up only itself: the hour backs off, the record is given up (counted) after its
//!   attempts.
//! - **Checked once, across restarts** (README §2 Restarts): a would-block is stored in the
//!   partition before the `core.db` transaction that counts it (and moves the progress or the
//!   waiting rows) commits. A pass that repeats a record (a stop between the two) takes the
//!   would-blocks already stored for it as its results for those bundles and counts them then,
//!   rather than checking those bundles again at a head that may have changed; only bundles with
//!   no stored result are checked.
//! - **Attribution:** every rule of the bundle's feeds that matched the name or the answer, once
//!   per value, with role `would_block`, `let_through` for an exception that decided,
//!   `overridden` when an exception or `$badfilter` cancels it, or `also_matched` when it neither
//!   blocks nor decides; no self-check and no alert. Would-blocks raise no `category_blocked` or other
//!   alert. A rule that matched a value at several stages shows one that isn't `overridden`,
//!   if any: the one where it decided the block, else one where another rule did, else the first (a
//!   stage that ignored a rewrite blocks nothing).

use std::collections::BTreeMap;

use picket_api::logs::{MatchKind, Stage};
use picket_rules::Rule;
use picket_rules::matcher::{MatchHow, MatchResult, Outcome, Role, RuleMatch};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use super::attribution::{Env, Match, MatchRole, Status, dedup_matches, matches_of, stage_str};
use super::record::Rec;
use super::replay::{self, BundleAt, CandKey, ClientCtx};
use crate::state::SharedState;

/// Trial bundles one profile may run at once: [`check`] checks a record against at most this
/// many, and [`crate::config::validate`] refuses more.
pub const MAX_TRIAL_BUNDLES: usize = 64;
/// Waiting (record, bundle) rows, at most. A policy choice: one hour of a
/// busy network's allowed queries for one bundle; past it a record is checked without the
/// bundles that have no head yet, and counted (`analysis_skipped{work="trial_pending"}`).
pub const MAX_PENDING: i64 = 100_000;
/// Waiting records one [`retry_pending`] round reads.
const RETRY_ROWS: i64 = 512;

/// What core.db says of a trial's coverage over a range: the analysis progress of each hour, the
/// records waiting for the bundle's first build, whether the bundle has a build, and the relevant
/// observation period (`observing_since` .. `observing_until`, with `None` upper bound while active).
#[derive(Clone, Debug, Default)]
pub struct CoverageRows {
    /// `(hour key, highest analysed rowid)` of each hour in the range.
    pub progress: Vec<(String, i64)>,
    /// Pending `(hour key, rowid_)` rows for this bundle in the covered hours, filtered against
    /// partition events by profile and observation window before counting.
    pub pending_rows: BTreeMap<String, Vec<i64>>,
    pub has_build: bool,
    pub has_cold_keys: bool,
    pub observing_since: Option<String>,
    pub observing_until: Option<String>,
}

/// Journal rows read at most, of those that name a profile's trial bundles, to find when a bundle joined or
/// left them.
const JOURNAL_ROWS: i64 = 1_000;

/// Loads active trial start timestamps (`bundle_id -> started_at`) for `profile` from
/// `profile_trials`.
fn active_trial_starts(
    c: &rusqlite::Connection,
    profile: &str,
) -> rusqlite::Result<BTreeMap<String, jiff::Timestamp>> {
    let mut st =
        c.prepare_cached("SELECT bundle_id, started_at FROM profile_trials WHERE profile_id = ?1")?;
    let mut rows = st.query([profile])?;
    let mut out = BTreeMap::new();
    while let Some(r) = rows.next()? {
        let bundle: String = r.get(0)?;
        let started: String = r.get(1)?;
        if let Ok(ts) = started.parse::<jiff::Timestamp>() {
            out.insert(bundle, ts);
        }
    }
    Ok(out)
}

/// Finds the most recent ended observation window `(joined_at, left_at)` for `(profile, bundle)`
/// from `config_changes`.
fn ended_trial_window(
    c: &rusqlite::Connection,
    profile: &str,
    bundle: &str,
) -> rusqlite::Result<(Option<String>, Option<String>)> {
    let mut observing_since: Option<String> = None;
    let mut observing_until: Option<String> = None;
    let mut st = c.prepare_cached(
        "SELECT at, diff_json FROM config_changes WHERE entity = 'profile' AND entity_id = ?1
           AND instr(diff_json, '\"trial_bundles\"') > 0 ORDER BY id DESC LIMIT ?2",
    )?;
    let mut rows = st.query(params![profile, JOURNAL_ROWS])?;
    while let Some(r) = rows.next()? {
        let at: String = r.get(0)?;
        let diff: serde_json::Value = serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default();
        if observing_until.is_none() && left_trial(&diff, bundle) {
            observing_until = Some(at.clone());
        }
        if joined_trial(&diff, bundle) {
            observing_since = Some(at);
            break;
        }
    }
    Ok((observing_since, observing_until))
}

/// Reads [`CoverageRows`] for `profile` and `bundle` over the hours `[from, to)` cover, clamping
/// progress and pending counts to the active (or most recent ended) observation period.
pub fn coverage_rows(
    c: &rusqlite::Connection,
    profile: &str,
    bundle: &str,
    from: jiff::Timestamp,
    to: jiff::Timestamp,
) -> rusqlite::Result<CoverageRows> {
    // Prefer durable `profile_trials` (never ages out with config_changes retention); fall back to
    // the config journal for ended trials, capturing both start and stop of the latest period.
    let mut observing_since: Option<String> = c
        .query_row(
            "SELECT started_at FROM profile_trials WHERE profile_id = ?1 AND bundle_id = ?2",
            params![profile, bundle],
            |r| r.get(0),
        )
        .optional()?;
    let mut observing_until: Option<String> = None;
    if observing_since.is_none() {
        let (since, until) = ended_trial_window(c, profile, bundle)?;
        observing_since = since;
        observing_until = until;
    }
    // An active trial runs the bundle's current head, if it has one. An ended one goes by the newest
    // version kept: the bundle may be gone.
    let stats_of = if observing_since.is_some() && observing_until.is_none() {
        "SELECT v.stats_json FROM bundle_heads h
         JOIN bundle_versions v ON v.bundle_id = h.bundle_id AND v.head_id = h.head_id WHERE h.bundle_id = ?1"
    } else {
        "SELECT stats_json FROM bundle_versions WHERE bundle_id = ?1 ORDER BY published_at DESC LIMIT 1"
    };
    let latest_stats: Option<Option<String>> = c.query_row(stats_of, [bundle], |r| r.get(0)).optional()?;
    let has_build = latest_stats.is_some();
    let has_cold_keys = latest_stats
        .flatten()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("cold_keys").and_then(serde_json::Value::as_u64))
        .unwrap_or(0)
        > 0;
    let obs_from = observing_since
        .as_deref()
        .and_then(|s| s.parse::<jiff::Timestamp>().ok())
        .map_or(from, |s| from.max(s));
    let obs_to = observing_until
        .as_deref()
        .and_then(|s| s.parse::<jiff::Timestamp>().ok())
        .map_or(to, |u| to.min(u));
    if obs_from >= obs_to {
        return Ok(CoverageRows {
            progress: Vec::new(),
            pending_rows: BTreeMap::new(),
            has_build,
            has_cold_keys,
            observing_since,
            observing_until,
        });
    }
    let (lo, hi) = (
        super::partition::hour_key(&obs_from),
        super::partition::hour_key(&obs_to),
    );
    let mut st =
        c.prepare("SELECT hour, value FROM log_progress WHERE kind = ?1 AND hour >= ?2 AND hour <= ?3")?;
    let progress = st
        .query_map(params![super::analysis::PROGRESS, lo, hi], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut pending_rows: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    {
        let mut st = c.prepare(
            "SELECT hour, rowid_ FROM trial_pending WHERE bundle = ?1 AND hour >= ?2 AND hour <= ?3",
        )?;
        let mut rows = st.query(params![bundle, lo, hi])?;
        while let Some(r) = rows.next()? {
            pending_rows
                .entry(r.get::<_, String>(0)?)
                .or_default()
                .push(r.get::<_, i64>(1)?);
        }
    }
    Ok(CoverageRows {
        progress,
        pending_rows,
        has_build,
        has_cold_keys,
        observing_since,
        observing_until,
    })
}

/// Counts pending `trial_pending` rows belonging to `profile` inside `[from, to)`, and to `edge`
/// when given, by checking their partition `events` rows, avoiding cross-profile, cross-gateway or
/// cross-restart inflation in the same hour.
pub fn waiting_for_build_in_window(
    store: &super::LogStore,
    profile: &str,
    edge: Option<&str>,
    pending_rows: &BTreeMap<String, Vec<i64>>,
    from: jiff::Timestamp,
    to: jiff::Timestamp,
) -> anyhow::Result<i64> {
    if pending_rows.is_empty() || from >= to {
        return Ok(0);
    }
    let (f, t) = (crate::util::ts(&from), crate::util::ts(&to));
    let mut n = 0i64;
    for (hour, _) in store.list()? {
        if hour < super::partition::hour_start(&from) || hour >= to {
            continue;
        }
        let key = super::partition::hour_key(&hour);
        let Some(rowids) = pending_rows.get(&key) else {
            continue;
        };
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        for chunk in rowids.chunks(500) {
            let ids_json = serde_json::to_string(chunk)?;
            n += p.conn.query_row(
                "SELECT count(*) FROM events
                 WHERE rowid IN (SELECT value FROM json_each(?1))
                   AND profile = ?2 AND ts >= ?3 AND ts < ?4 AND (?5 IS NULL OR edge_id = ?5)",
                params![ids_json, profile, f, t, edge],
                |r| r.get::<_, i64>(0),
            )?;
        }
    }
    Ok(n)
}

/// Returns `(had_before, has_after)` for `bundle` in a `config_changes` profile diff, or `None`
/// when the diff does not change `trial_bundles`.
fn trial_bundles_transition(diff: &serde_json::Value, bundle: &str) -> Option<(bool, bool)> {
    let has = |v: Option<&serde_json::Value>| {
        v.and_then(serde_json::Value::as_array)
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(bundle)))
    };
    match diff.get("op").and_then(serde_json::Value::as_str) {
        Some("update") => {
            let change = diff.get("changes")?.get("trial_bundles")?;
            Some((has(change.get("before")), has(change.get("after"))))
        }
        Some("create") => Some((false, has(diff.get("after")?.get("trial_bundles")))),
        Some("delete") => Some((has(diff.get("before")?.get("trial_bundles")), false)),
        _ => None,
    }
}

/// True when a journal diff of a profile removes `bundle` from its trial list (or deletes a
/// profile that carried it).
fn left_trial(diff: &serde_json::Value, bundle: &str) -> bool {
    matches!(trial_bundles_transition(diff, bundle), Some((true, false)))
}

/// True when a journal diff of a profile puts `bundle` on its trial list.
fn joined_trial(diff: &serde_json::Value, bundle: &str) -> bool {
    matches!(trial_bundles_transition(diff, bundle), Some((false, true)))
}

/// Records of `profile` in `[from, to)`, and of `edge` when given, that the analysis hasn't
/// reached yet, per the hours' progress (`progress`): rowids above it, in each partition the range
/// covers.
pub fn unanalysed(
    store: &super::LogStore,
    profile: &str,
    edge: Option<&str>,
    progress: &[(String, i64)],
    from: jiff::Timestamp,
    to: jiff::Timestamp,
) -> anyhow::Result<i64> {
    let done: std::collections::HashMap<&str, i64> = progress.iter().map(|(h, v)| (h.as_str(), *v)).collect();
    let (f, t) = (crate::util::ts(&from), crate::util::ts(&to));
    let mut n = 0;
    for (hour, _) in store.list()? {
        if hour < super::partition::hour_start(&from) || hour >= to {
            continue;
        }
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        let after = done
            .get(super::partition::hour_key(&hour).as_str())
            .copied()
            .unwrap_or(0);
        n += p.conn.query_row(
            "SELECT count(*) FROM events
             WHERE rowid > ?1 AND profile = ?2 AND ts >= ?3 AND ts < ?4 AND (?5 IS NULL OR edge_id = ?5)",
            params![after, profile, f, t, edge],
            |r| r.get::<_, i64>(0),
        )?;
    }
    Ok(n)
}

/// One would-block (a `would_blocks` row).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct WouldBlock {
    pub bundle: String,
    pub head: String,
    pub key: String,
    pub stage: String,
    pub matches: Vec<Match>,
    pub status: Status,
    /// Read back from the partition (an earlier pass stored it): kept as stored, not written
    /// again.
    #[serde(skip)]
    pub stored: bool,
}

/// The would-blocks stored for record (`edge`, `boot`, `seq`) in partition `p` (none when the
/// partition has no `would_blocks`).
pub fn stored_would_blocks(
    p: &super::Partition,
    edge: &str,
    boot: &str,
    seq: i64,
) -> rusqlite::Result<Vec<WouldBlock>> {
    if !p.has_table("would_blocks") {
        return Ok(Vec::new());
    }
    let mut st = p.conn.prepare_cached(
        "SELECT bundle_id, head_id, coalesce(key, ''), coalesce(stage, ''), matches_json, status
         FROM would_blocks WHERE edge_id = ?1 AND boot = ?2 AND seq = ?3",
    )?;
    let rows = st.query_map(params![edge, boot, seq], |r| {
        let matches: Option<String> = r.get(4)?;
        let status: Option<String> = r.get(5)?;
        Ok(WouldBlock {
            bundle: r.get(0)?,
            head: r.get(1)?,
            key: r.get(2)?,
            stage: r.get(3)?,
            matches: matches
                .and_then(|j| serde_json::from_str(&j).ok())
                .unwrap_or_default(),
            status: if status.as_deref() == Some("complete") {
                Status::Complete
            } else {
                Status::Incomplete
            },
            stored: true,
        })
    })?;
    rows.collect()
}

/// What checking one record found.
#[derive(Clone, Debug, Default)]
pub struct TrialOutcome {
    /// The record was eligible and checked (`trial_check` is set once nothing is pending).
    pub checked: bool,
    pub would_blocks: Vec<WouldBlock>,
    /// Trial bundles with no built head yet, or one that can't be read: the record waits for their
    /// next build.
    /// Each with its incarnation.
    pub pending: Vec<(String, i64)>,
}

impl TrialOutcome {
    /// The outcome of a record whose check finished before a stop cut its batch off
    /// (`trial_check` set): its stored would-blocks.
    pub fn stored(would_blocks: Vec<WouldBlock>) -> TrialOutcome {
        TrialOutcome {
            checked: true,
            would_blocks,
            pending: Vec::new(),
        }
    }
}

/// True when a block bundle could have blocked the record's answer: it is then checked against trial
/// bundles (see the module docs) and by retro-match.
pub fn eligible(r: &Rec) -> bool {
    if !r.answered() {
        return false;
    }
    match &r.reason {
        None => true,
        Some(reason) => {
            reason.step >= 3
                && !matches!(
                    reason.kind,
                    MatchKind::TempAllow | MatchKind::Forward | MatchKind::Local
                )
        }
    }
}

/// Whether a trial bundle's outcome for a value at `stage` would block it. A host-IP mapping on the
/// query name rewrites the answer; on a response value the edge's response check blocks on it, as
/// on a hosts block line, while a `$dnsrewrite` there is ignored.
pub(crate) fn blocks(outcome: &Outcome, stage: Stage) -> bool {
    match outcome {
        Outcome::Block | Outcome::HostMapping(_) => true,
        Outcome::Rewrite(_) => stage == Stage::Query,
        _ => false,
    }
}

/// Whether `rule` alone would block `value` at `stage`. A rewrite only answers a query, and one of a
/// name to itself is skipped.
fn blocks_alone(rule: &Rule, value: &str, stage: Stage) -> bool {
    !rule.is_exception()
        && match &rule.spec.dnsrewrite {
            None => true,
            Some(rewrite) => stage == Stage::Query && rewrite.cname.as_deref() != Some(value),
        }
}

/// What one matching rule did for `value`, checked at `stage` against a trial bundle whose rules
/// `rule` gives by index. The rule that decided a block is `Decisive` here, which ranks above its
/// matches of the value at other stages until they are deduplicated; it is then stored as
/// `WouldBlock`.
fn trial_role<'a>(
    res: &MatchResult,
    m: &RuleMatch,
    stage: Stage,
    value: &str,
    rule: impl Fn(usize) -> Option<&'a Rule>,
) -> MatchRole {
    let hit = blocks(&res.outcome, stage);
    let blocking = |i: usize| rule(i).is_some_and(|r| blocks_alone(r, value, stage));
    let exception = rule(m.rule).is_some_and(Rule::is_exception);
    match m.role {
        Role::Overridden(_) => MatchRole::Overridden,
        Role::Decisive if hit => MatchRole::Decisive,
        Role::Decisive if exception => MatchRole::LetThrough,
        Role::AlsoMatched if hit && blocking(m.rule) => MatchRole::WouldBlock,
        // Only one exception decides, and a rewrite exception never does: each that cancelled a
        // rule that would have blocked let the value through too.
        Role::AlsoMatched
            if !hit
                && exception
                && res
                    .matches
                    .iter()
                    .any(|o| o.by == Some(m.rule) && blocking(o.rule)) =>
        {
            MatchRole::LetThrough
        }
        Role::Decisive | Role::AlsoMatched => MatchRole::AlsoMatched,
    }
}

/// The key a decisive rule shows: a keyed rule's name, a pattern's source, an IP rule's text.
fn shown_key(row: &crate::compiler::source::Row) -> String {
    match row.rule.key_kind() {
        picket_rules::Kind::Name | picket_rules::Kind::HostMapping => {
            let mut l: Vec<&str> = row.rule.key.split('.').collect();
            l.reverse();
            l.join(".")
        }
        _ => row.rule.key.clone(),
    }
}

/// The observation window of `bundle`'s trial in the profile: the one that runs, else the last one that
/// ended. The history read may not reach back to when that one began: it then covers all before its
/// end. `None` without any.
fn trial_window(
    c: &rusqlite::Connection,
    profile_id: &str,
    profile: Option<&crate::config::model::ProfileDef>,
    bundle: &str,
    started: &BTreeMap<String, jiff::Timestamp>,
) -> anyhow::Result<Option<TrialWindow>> {
    if let Some(start) = started.get(bundle) {
        let runs = profile.is_some_and(|p| p.trial_bundles.iter().any(|b| b == bundle));
        return Ok(runs.then_some((*start, None)));
    }
    let (since, until) = ended_trial_window(c, profile_id, bundle)?;
    let at = |s: Option<String>| s.and_then(|s| s.parse::<jiff::Timestamp>().ok());
    Ok(at(until).map(|until| (at(since).unwrap_or(jiff::Timestamp::MIN), Some(until))))
}

/// From when, and until when if it ended.
type TrialWindow = (jiff::Timestamp, Option<jiff::Timestamp>);

fn within(window: Option<TrialWindow>, at: jiff::Timestamp) -> bool {
    window.is_some_and(|(since, until)| at >= since && until.is_none_or(|u| at < u))
}

fn collect_trial_bundles_for_record(env: &Env<'_>, r: &Rec) -> anyhow::Result<Vec<String>> {
    let mut bundles: Vec<String> = Vec::new();
    let (Some(profile_id), Ok(rec_ts)) = (r.profile.as_deref(), r.ts.parse::<jiff::Timestamp>()) else {
        return Ok(bundles);
    };
    let profile = env.model.profiles.get(profile_id);
    let needs_active =
        !r.trials.is_empty() || (!r.trial_only && profile.is_some_and(|p| !p.trial_bundles.is_empty()));
    let started = if needs_active {
        active_trial_starts(env.c, profile_id)?
    } else {
        BTreeMap::new()
    };
    for tm in r.trials.iter().take(MAX_TRIAL_BUNDLES) {
        if !bundles.contains(&tm.bundle)
            && within(
                trial_window(env.c, profile_id, profile, &tm.bundle, &started)?,
                rec_ts,
            )
        {
            bundles.push(tm.bundle.clone());
        }
    }
    if !r.trial_only
        && let Some(profile) = profile
    {
        for b in profile.trial_bundles.iter().take(MAX_TRIAL_BUNDLES) {
            if bundles.len() >= MAX_TRIAL_BUNDLES {
                break;
            }
            if !bundles.contains(b) && started.get(b.as_str()).is_some_and(|start| rec_ts >= *start) {
                bundles.push(b.clone());
            }
        }
    }
    Ok(bundles)
}

/// Checks one record against the trial bundles active for its query: edge-recorded query-time
/// trial matches (`r.trials`), plus for ordinary records any currently active trial bundle whose
/// observation period started at or before the query's timestamp (`profile_trials.started_at`).
/// `stored` are the would-blocks an earlier pass stored for it, taken as they are.
pub fn check(env: &Env<'_>, r: &Rec, stored: &[WouldBlock]) -> anyhow::Result<TrialOutcome> {
    let mut out = TrialOutcome::default();
    if !eligible(r) {
        return Ok(out);
    }
    // One view of the bundles: whose trial it is, and its head.
    let tx = env.c.unchecked_transaction()?;
    let env = &Env { c: &tx, ..*env };
    let mut bundles = collect_trial_bundles_for_record(env, r)?;
    // A stored result stands even when its bundle left the list since (checked once).
    for wb in stored {
        if !bundles.contains(&wb.bundle) {
            bundles.push(wb.bundle.clone());
        }
    }
    if bundles.is_empty() {
        out.checked = true;
        return Ok(out);
    }
    check_bundles(env, r, &bundles, stored)
}

/// Whether the edge matched `t` with the head of a deleted bundle whose id another has now: an edge
/// whose config is held goes on with the old one. A match whose version isn't stored any more counts
/// as the bundle's own.
fn of_a_deleted_bundle(c: &rusqlite::Connection, t: &picket_api::logs::TrialMatch) -> rusqlite::Result<bool> {
    c.prepare_cached(
        "SELECT 1 FROM bundle_versions v
         JOIN bundles b ON b.id = v.bundle_id AND b.incarnation <> v.incarnation
         WHERE v.bundle_id = ?1 AND v.head_id = ?2",
    )?
    .exists(params![t.bundle, t.head])
}

/// Whether `bundle`'s trial runs in the profile.
fn runs(c: &rusqlite::Connection, profile: Option<&str>, bundle: &str) -> rusqlite::Result<bool> {
    c.prepare_cached("SELECT 1 FROM profile_trials WHERE profile_id = ?1 AND bundle_id = ?2")?
        .exists(params![profile, bundle])
}

/// Checks one record against `bundles` (each on its own, at its current head); a bundle with no
/// head yet goes into `pending`; a bundle with a would-block in `stored` keeps it, unchecked.
pub fn check_bundles(
    env: &Env<'_>,
    r: &Rec,
    bundles: &[String],
    stored: &[WouldBlock],
) -> anyhow::Result<TrialOutcome> {
    let mut out = TrialOutcome {
        checked: true,
        ..Default::default()
    };
    if bundles.is_empty() {
        return Ok(out);
    }
    let qtype = r.qtype_num();
    let values = r.checked_values(true);
    let client = ClientCtx::of(r);
    for bundle in bundles {
        if let Some(wb) = stored.iter().find(|wb| wb.bundle == *bundle) {
            out.would_blocks.push(wb.clone());
            continue;
        }
        let edge_match = match r.trials.iter().find(|t| t.bundle == *bundle) {
            Some(t) if of_a_deleted_bundle(env.c, t)? => {
                // The trial that runs is the bundle's own. Of one that ended it isn't known whether it
                // was, so the match counts for neither.
                if !runs(env.c, r.profile.as_deref(), bundle)? {
                    continue;
                }
                None
            }
            t => t,
        };
        let fallback_edge = |em: &picket_api::logs::TrialMatch| WouldBlock {
            bundle: bundle.clone(),
            head: em.head.clone(),
            key: em.key.clone(),
            stage: stage_str(em.stage).to_string(),
            matches: Vec::new(),
            status: Status::Incomplete,
            stored: false,
        };
        let (head, at) = if let Some(em) = edge_match {
            // Replay strictly against the head the edge actually matched; if that head is no
            // longer available, preserve the edge-recorded match with incomplete attribution
            // rather than substituting a newer head's rules.
            let at = BundleAt::resolve(
                env.caches,
                env.c,
                bundle,
                &picket_api::logs::BundleVersion::Plain(em.head.clone()),
            )?;
            if at.unavailable().is_some() {
                out.would_blocks.push(fallback_edge(em));
                continue;
            }
            (em.head.clone(), at)
        } else {
            match crate::compiler::store::published_head(env.c, bundle)? {
                Some(head) => {
                    let at = BundleAt::resolve(
                        env.caches,
                        env.c,
                        bundle,
                        &picket_api::logs::BundleVersion::Plain(head.clone()),
                    )?;
                    if at.unavailable().is_some() {
                        wait(env.c, bundle, &mut out)?;
                        continue;
                    }
                    (head, at)
                }
                None => {
                    wait(env.c, bundle, &mut out)?;
                    continue;
                }
            }
        };
        let mut first: Option<(usize, String, Stage)> = None;
        // The matches of the values that would block, and of the others.
        let mut matches = Vec::new();
        let mut passed = Vec::new();
        let mut partial = false;
        for (vi, (stage, v, vt)) in values.iter().enumerate() {
            let key = CandKey {
                versions: format!("trial:{head}"),
                value: v.clone(),
                qtype,
                profile: r.profile.clone().unwrap_or_default(),
                bundle: bundle.clone(),
                retained: false,
            };
            let cands = replay::candidates(env.c, env.caches, &at, key)?;
            partial |= cands.partial;
            // A rule that turns on who the client was, which the record doesn't keep: unchecked.
            if client.undetermined(&cands) {
                partial = true;
                continue;
            }
            let res = client.eval(&cands, v, *vt);
            let hit = blocks(&res.outcome, *stage);
            if hit && first.as_ref().is_none_or(|(i, _, _)| vi < *i) {
                let k = res
                    .decisive()
                    .next()
                    .and_then(|m| cands.rows.get(m.rule))
                    .map(shown_key)
                    .or_else(|| {
                        res.matches
                            .iter()
                            .find(|m| {
                                !matches!(m.role, Role::Overridden(_)) && !matches!(m.how, MatchHow::Pattern)
                            })
                            .and_then(|m| cands.rows.get(m.rule))
                            .map(shown_key)
                    })
                    .unwrap_or_else(|| v.text());
                first = Some((vi, k, *stage));
            }
            partial |= !matches_of(
                env,
                bundle,
                &cands,
                &res,
                *stage,
                v,
                |m| {
                    trial_role(&res, m, *stage, &v.text(), |i| {
                        cands.rows.get(i).map(|row| &row.rule)
                    })
                },
                if hit { &mut matches } else { &mut passed },
            )?;
        }
        // Of equal roles the first is kept: the one at a stage that would block.
        matches.append(&mut passed);
        let mut matches = dedup_matches(matches);
        for m in matches.iter_mut().filter(|m| m.role == MatchRole::Decisive) {
            m.role = MatchRole::WouldBlock;
        }
        if let Some((_, key, stage)) = first {
            // A cut preview can leave out the hint the edge matched but hold a target, checked after
            // every hint: the edge's match came first.
            let (key, stage) = match edge_match {
                Some(em) if r.incomplete() && (em.stage, stage) == (Stage::SvcbHint, Stage::Svcb) => {
                    (em.key.clone(), em.stage)
                }
                _ => (key, stage),
            };
            out.would_blocks.push(WouldBlock {
                bundle: bundle.clone(),
                head: head.clone(),
                key,
                stage: stage_str(stage).to_string(),
                matches,
                status: if r.incomplete() || partial {
                    Status::Incomplete
                } else {
                    Status::Complete
                },
                stored: false,
            });
        } else if let Some(em) = edge_match {
            out.would_blocks.push(WouldBlock {
                bundle: bundle.clone(),
                head: em.head.clone(),
                key: em.key.clone(),
                stage: stage_str(em.stage).to_string(),
                matches,
                status: Status::Incomplete,
                stored: false,
            });
        }
    }
    Ok(out)
}

/// Has the record wait for `bundle`'s next head, unless the bundle is deleted.
fn wait(c: &rusqlite::Connection, bundle: &str, out: &mut TrialOutcome) -> rusqlite::Result<()> {
    let incarnation = crate::compiler::store::incarnation(c, bundle)?;
    out.pending.extend(incarnation.map(|i| (bundle.to_owned(), i)));
    Ok(())
}

/// The waiting rows the analysis transaction `tx` may still add ([`MAX_PENDING`] less those
/// there): counted once per batch, then kept by [`pend_in`].
pub fn pending_room(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<i64> {
    let n: i64 = tx.query_row("SELECT count(*) FROM trial_pending", [], |r| r.get(0))?;
    Ok(MAX_PENDING.saturating_sub(n))
}

/// Records that record `rowid` of partition `hour_key` waits for `bundles`' first heads, in the
/// analysis transaction `tx`, within `room` ([`pending_room`]). True when it waits; a record past
/// the room doesn't: the batch counts it, and it is checked without them.
pub fn pend_in(
    tx: &rusqlite::Transaction<'_>,
    hour_key: &str,
    rowid: i64,
    bundles: &[(String, i64)],
    room: &mut i64,
) -> rusqlite::Result<bool> {
    let need = i64::try_from(bundles.len()).unwrap_or(i64::MAX);
    if need > *room {
        return Ok(false);
    }
    for (b, incarnation) in bundles {
        *room -= tx
            .prepare_cached(
                "INSERT OR IGNORE INTO trial_pending(hour, rowid_, bundle, incarnation) VALUES (?1, ?2, ?3, ?4)",
            )?
            .execute(params![hour_key, rowid, b, incarnation])?
            .try_into()
            .unwrap_or(i64::MAX);
    }
    Ok(true)
}

/// The waiting records [`retry_pending`] takes in one round: those waiting for a bundle that has
/// a head now, read from the bundles with a head through `trial_pending`'s `bundle` index (a
/// round where no waiting bundle has a head reads no waiting row), leaving out the hours that back
/// off after failing as a whole (`?2`, a JSON array of hour keys) or of the bundles whose head can't
/// be read (`?3`, a JSON array), so they never take a round's
/// rows from the other hours (README §2: a bad item never stalls the receiver).
pub const READY_SQL: &str = "SELECT DISTINCT p.hour, p.rowid_ FROM bundle_heads b CROSS JOIN trial_pending p
     ON p.bundle = b.bundle_id WHERE p.hour NOT IN (SELECT value FROM json_each(?2))
       AND b.bundle_id NOT IN (SELECT value FROM json_each(?3))
     LIMIT ?1";

/// The bundles with waiting records whose head can't be read.
fn unreadable(c: &rusqlite::Connection, caches: &replay::ReplayCaches) -> anyhow::Result<Vec<String>> {
    let bundles = c
        .prepare_cached(
            "SELECT bundle_id FROM bundle_heads
              WHERE EXISTS (SELECT 1 FROM trial_pending WHERE bundle = bundle_id)",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    let mut out = Vec::new();
    for bundle in bundles {
        if let Some(head) = crate::compiler::store::published_head(c, &bundle)? {
            let version = picket_api::logs::BundleVersion::Plain(head);
            if BundleAt::resolve(caches, c, &bundle, &version)?
                .unavailable()
                .is_some()
            {
                out.push(bundle);
            }
        }
    }
    Ok(out)
}

/// Checks the records waiting for trial bundles that have a head now (see the module docs),
/// hour by hour: the partition's results first (idempotent; a would-block an earlier, interrupted
/// retry stored is taken as it is), then, in one core.db transaction, each checked bundle's
/// waiting row goes with its would-block's metric (counted only when this transaction deletes the
/// row, so a repeat never counts it twice). Rows of a record or partition that is gone are
/// dropped.
///
/// Failures stay local (README §2: a bad item never stalls the receiver; core.md §6: a waiting
/// record is checked before its hour leaves the window): an hour whose work fails as a whole (its
/// partition can't be opened or written, its transaction fails) backs off while the other hours
/// go on, and is left out of the rounds while it waits ([`READY_SQL`]); a record whose own load or
/// check fails waits for the next round, and after [`super::analysis::MAX_ATTEMPTS`] its waiting
/// rows go, counted (`analysis_skipped{work="trial_pending"}`). Returns the records checked, or
/// the first hour's failure once every hour of the round was tried.
pub async fn retry_pending(state: &SharedState) -> anyhow::Result<usize> {
    if super::room::rests(state).await? {
        return Ok(0);
    }
    let an = state.analysis.clone();
    let waiting: Vec<String> = an
        .trial_backoff
        .waiting()
        .keys()
        .map(super::partition::hour_key)
        .collect();
    let waiting = serde_json::to_string(&waiting)?;
    let caches = an.clone();
    // (hour, rowid) → the bundles it waits for.
    let rows: BTreeMap<(String, i64), Awaited> = state
        .db
        .read(move |c| {
            let unread = serde_json::to_string(&unreadable(c, &caches.caches)?)?;
            let mut st = c.prepare_cached(READY_SQL)?;
            let ready = st
                .query_map(params![RETRY_ROWS, waiting, unread], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut each = c.prepare_cached(
                "SELECT bundle, incarnation FROM trial_pending WHERE hour = ?1 AND rowid_ = ?2",
            )?;
            let mut out = BTreeMap::new();
            for (h, id) in ready {
                let b = each
                    .query_map(params![h, id], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                out.insert((h, id), b);
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await?;
    if rows.is_empty() {
        return Ok(0);
    }
    let mut by_hour: BTreeMap<String, Vec<Waiting>> = BTreeMap::new();
    for ((h, rowid), b) in rows {
        by_hour.entry(h).or_default().push((rowid, b));
    }
    let model = an.model(state).await?;
    let mut done = 0;
    let mut failure: Option<anyhow::Error> = None;
    for (hk, list) in by_hour {
        let Some(hour) = super::partition::parse_hour_key(&hk) else {
            continue;
        };
        match retry_hour(state, &model, hour, hk, list).await {
            Ok(n) => {
                an.trial_backoff.ok(hour);
                done += n;
            }
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), hour = %hour,
                    "trial checks awaiting a head failed in a partition; it backs off");
                an.trial_backoff.failed(hour);
                failure.get_or_insert(e);
            }
        }
    }
    match failure {
        Some(e) => Err(e.context("trial checks awaiting a head failed in a partition")),
        None => Ok(done),
    }
}

/// What became of one waiting record in a round of [`retry_pending`].
enum Fate {
    /// Checked against the bundles that have a head (the others still in `pending`).
    Checked(Box<(Rec, TrialOutcome)>),
    /// The record (or its partition) is gone: its waiting rows go.
    Gone,
    /// Its load or check failed: it waits for the next round.
    Retry,
    /// Its load or check kept failing: its waiting rows go, counted.
    GivenUp,
}

/// The bundles a record waits for, with their incarnations.
type Awaited = Vec<(String, i64)>;
/// A waiting record: its rowid, and what it waits for.
type Waiting = (i64, Awaited);

/// Those of the bundles `r` waits for that it may be checked against: the one it waits for, not a
/// later one with its id, for a trial that was running at the record's time. And those it was checked
/// against by a pass that stopped before it was counted (`stored`). `windows` holds what was read so
/// far, by profile and bundle.
fn still_waited_for(
    env: &Env<'_>,
    r: &Rec,
    bundles: &[(String, i64)],
    stored: &[WouldBlock],
    windows: &mut BTreeMap<(String, String), Option<TrialWindow>>,
) -> anyhow::Result<Vec<String>> {
    let (Some(profile_id), Ok(at)) = (r.profile.as_deref(), r.ts.parse::<jiff::Timestamp>()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (bundle, incarnation) in bundles {
        if stored.iter().any(|wb| wb.bundle == *bundle) {
            out.push(bundle.clone());
            continue;
        }
        if crate::compiler::store::incarnation(env.c, bundle)? != Some(*incarnation) {
            continue;
        }
        let key = (profile_id.to_owned(), bundle.clone());
        let window = match windows.get(&key) {
            Some(w) => *w,
            None => {
                let started = active_trial_starts(env.c, profile_id)?;
                let profile = env.model.profiles.get(profile_id);
                let w = trial_window(env.c, profile_id, profile, bundle, &started)?;
                windows.insert(key, w);
                w
            }
        };
        if within(window, at) {
            out.push(bundle.clone());
        }
    }
    Ok(out)
}

/// One hour's waiting records (`list`: rowid and the bundles it waits for) in a round of
/// [`retry_pending`]; returns the records checked. An error is the hour's as a whole.
async fn retry_hour(
    state: &SharedState,
    model: &std::sync::Arc<crate::config::model::Model>,
    hour: jiff::Timestamp,
    hk: String,
    list: Vec<Waiting>,
) -> anyhow::Result<usize> {
    let store = state.logs.writer().store().clone();
    let wanted = list.clone();
    // Each waiting record with the would-blocks stored for its waiting bundles; a record whose
    // load fails holds up only itself. None: the partition is gone.
    type Loaded = BTreeMap<i64, Result<(Rec, Vec<WouldBlock>), String>>;
    let loaded: Option<Loaded> = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<Loaded>> {
        let Some(p) = store.open(&hour, false)? else {
            return Ok(None);
        };
        let mut out = BTreeMap::new();
        for (id, bundles) in wanted {
            let one = (|| -> anyhow::Result<Option<(Rec, Vec<WouldBlock>)>> {
                let Some(r) = super::record::load(&p, "WHERE e.rowid = ?1", &[&id])?
                    .into_iter()
                    .next()
                else {
                    return Ok(None);
                };
                let stored: Vec<WouldBlock> = stored_would_blocks(&p, &r.edge, &r.boot, r.seq)?
                    .into_iter()
                    .filter(|wb| bundles.iter().any(|(b, _)| *b == wb.bundle))
                    .collect();
                Ok(Some((r, stored)))
            })();
            match one {
                Ok(Some(x)) => {
                    out.insert(id, Ok(x));
                }
                Ok(None) => {}
                Err(e) => {
                    out.insert(id, Err(format!("{e:#}")));
                }
            }
        }
        Ok(Some(out))
    })
    .await??;
    let mut loaded = loaded.unwrap_or_default();
    // Check each waiting record against its bundles, each on its own; those still without a
    // head wait on.
    type Work = (i64, Option<Result<(Rec, Vec<WouldBlock>), String>>, Awaited);
    let work: Vec<Work> = list
        .into_iter()
        .map(|(id, b)| (id, loaded.remove(&id), b))
        .collect();
    let an = state.analysis.clone();
    let model2 = model.clone();
    let checked: Vec<(i64, Awaited, Fate)> = state
        .db
        .read(move |c| {
            let env = Env {
                c,
                caches: &an.caches,
                model: &model2,
            };
            let mut windows = BTreeMap::new();
            let mut out = Vec::with_capacity(work.len());
            for (id, x, bundles) in work {
                let res: Result<(Rec, TrialOutcome), String> = match x {
                    None => {
                        out.push((id, bundles, Fate::Gone));
                        continue;
                    }
                    Some(Err(e)) => Err(e),
                    Some(Ok((mut r, stored))) => {
                        // It waits for the bundle's own head: a match of the edge's was a deleted one's.
                        r.trials.clear();
                        let one = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            #[cfg(feature = "testkit")]
                            if an.poisoned_in("trial", &r.qname) {
                                anyhow::bail!("a poisoned record (test)");
                            }
                            // The rows of the others go with this check, which says nothing of them.
                            // One view of the bundles: whose head it waits for, and the head.
                            let tx = env.c.unchecked_transaction()?;
                            let env = Env { c: &tx, ..env };
                            let bundles = still_waited_for(&env, &r, &bundles, &stored, &mut windows)?;
                            check_bundles(&env, &r, &bundles, &stored)
                        }));
                        match one {
                            Ok(Ok(o)) => Ok((r, o)),
                            Ok(Err(e)) => Err(format!("{e:#}")),
                            Err(_) => Err("the trial check panicked".to_string()),
                        }
                    }
                };
                let fate = match res {
                    Ok(x) => Fate::Checked(Box::new(x)),
                    Err(e) => {
                        if an.failed_item_attempt(hour, &format!("t:{id}")) {
                            tracing::warn!(error = %e, hour = %hour, rowid = id,
                                "record awaiting a trial head given up: its check keeps failing");
                            Fate::GivenUp
                        } else {
                            tracing::warn!(error = %e, hour = %hour, rowid = id,
                                "trial check of a record awaiting a head failed; retried later");
                            Fate::Retry
                        }
                    }
                };
                out.push((id, bundles, fate));
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await?;
    let now = state.clock.now_ts();
    let results: Vec<(Rec, TrialOutcome)> = checked
        .iter()
        .filter_map(|(_, _, f)| match f {
            Fate::Checked(x) => Some((x.0.clone(), x.1.clone())),
            _ => None,
        })
        .collect();
    if !results.is_empty() {
        state
            .logs
            .writer()
            .with_partition(hour, move |p| {
                let tx = p.conn.unchecked_transaction()?;
                let has_wb = p.has_table("would_blocks");
                let has_tc = p.has_column("events", "trial_check");
                for (r, o) in &results {
                    if has_wb {
                        for wb in o.would_blocks.iter().filter(|wb| !wb.stored) {
                            let j = serde_json::to_string(&wb.matches)?;
                            tx.prepare_cached(
                                "INSERT OR REPLACE INTO would_blocks(edge_id, boot, seq, bundle_id, head_id, key, stage, matches_json, status)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                            )?
                            .execute(params![r.edge, r.boot, r.seq, wb.bundle, wb.head, wb.key, wb.stage, j, wb.status.as_str()])?;
                        }
                    }
                    if has_tc && o.pending.is_empty() {
                        tx.execute(
                            "UPDATE events SET trial_check = coalesce(trial_check, ?4) WHERE edge_id = ?1 AND boot = ?2 AND seq = ?3",
                            params![r.edge, r.boot, r.seq, now],
                        )?;
                    }
                }
                tx.commit()?;
                Ok(())
            })
            .await?;
    }
    let moved = state.metrics.outbox.clone();
    let clock = state.clock.clone();
    state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut items = Vec::new();
            let mut n = 0;
            let mut given_up = 0usize;
            let mut del = tx.prepare_cached(
                "DELETE FROM trial_pending WHERE hour = ?1 AND rowid_ = ?2 AND bundle = ?3",
            )?;
            for (id, bundles, fate) in &checked {
                match fate {
                    Fate::Retry => {}
                    Fate::Gone => {
                        for (b, _) in bundles {
                            del.execute(params![hk, id, b])?;
                        }
                    }
                    Fate::GivenUp => {
                        // Counted once: a repeat finds the rows gone.
                        let mut gone = 0;
                        for (b, _) in bundles {
                            gone += del.execute(params![hk, id, b])?;
                        }
                        if gone > 0 {
                            given_up += 1;
                        }
                    }
                    Fate::Checked(x) => {
                        let (r, o) = &**x;
                        let ms = r.time().map(|t| t.as_millisecond()).unwrap_or(0);
                        for (b, _) in bundles.iter().filter(|b| !o.pending.contains(b)) {
                            // The row as read: a repeat that finds it gone counts nothing.
                            if del.execute(params![hk, id, b])? == 0 {
                                continue;
                            }
                            if o.would_blocks.iter().any(|wb| wb.bundle == *b) {
                                // Per edge (core.md §10: per-edge charts), summed for all edges.
                                items.push((
                                    "trial_would_block".to_string(),
                                    crate::metrics::labels(
                                        &r.edge,
                                        &[("profile", r.profile.as_deref().unwrap_or("")), ("bundle", b)],
                                    ),
                                    ms,
                                    1.0,
                                ));
                            }
                        }
                        n += 1;
                    }
                }
            }
            drop(del);
            if given_up > 0 {
                items.push(super::analysis::skipped_item(
                    "trial_pending",
                    given_up,
                    clock.now(),
                ));
            }
            crate::metrics::outbox::queue_in(&tx, &items, &clock, &moved)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(n)
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::logs::Reason;
    use picket_rules::classify::{Item, Line, classify_adblock_line};
    use picket_rules::{BundleMatcher, BundlePurpose, QueryCtx};

    #[test]
    fn a_trial_match_says_what_its_rule_did() {
        // Each rule's role for `name` checked at `stage`, in the order of `lines`: the rules of one
        // feed, or each of the feed `feeds` names, which keeps its exceptions to itself.
        let roles_by =
            |lines: &[&str], feeds: Option<&[&str]>, name: &str, stage: Stage| -> Vec<&'static str> {
                let rules: Vec<Rule> = lines
                    .iter()
                    .flat_map(|l| match classify_adblock_line(l, false) {
                        Line::Items(items) => items,
                        Line::Skipped => panic!("{l} is no rule"),
                    })
                    .filter_map(|i| if let Item::Rule(r) = i { Some(r) } else { None })
                    .collect();
                assert_eq!(rules.len(), lines.len());
                let matcher = match feeds {
                    Some(feeds) => BundleMatcher::by_feed(BundlePurpose::Block, rules.clone(), feeds),
                    None => BundleMatcher::new(BundlePurpose::Block, rules.clone()),
                };
                let ctx = QueryCtx {
                    qtype: 1,
                    ..Default::default()
                };
                let res = matcher.match_dotted(name, &ctx);
                (0..rules.len())
                    .map(|i| {
                        let m = res
                            .matches
                            .iter()
                            .find(|m| m.rule == i)
                            .expect("every rule matches");
                        trial_role(&res, m, stage, name, |i| rules.get(i)).as_str()
                    })
                    .collect()
            };
        let roles = |lines: &[&str], name: &str, stage: Stage| roles_by(lines, None, name, stage);
        let (block, sub, allow) = ("||x.example^", "||a.x.example^", "@@||a.x.example^");
        let (rewrite, unrewrite) = ("||x.example^$dnsrewrite=192.0.2.1", "@@||a.x.example^$dnsrewrite");
        let name = "a.x.example";
        for stage in [Stage::Query, Stage::Cname] {
            // Two rules that block: either would have.
            let mut both = roles(&[block, sub], name, stage);
            both.sort_unstable();
            assert_eq!(both, ["decisive", "would_block"]);
            assert_eq!(roles(&[block, allow], name, stage), ["overridden", "let_through"]);
        }
        assert_eq!(roles(&[rewrite], name, Stage::Query), ["decisive"]);
        assert_eq!(
            roles(&[rewrite], name, Stage::Cname),
            ["also_matched"],
            "a response check ignores rewrites"
        );
        assert_eq!(
            roles(&[rewrite, unrewrite], name, Stage::Query),
            ["overridden", "let_through"]
        );
        // The exception to the rewrite doesn't stop the block.
        assert_eq!(
            roles(&[rewrite, unrewrite, block], name, Stage::Query),
            ["overridden", "also_matched", "decisive"]
        );
        // A rewrite of a name to itself is skipped: only the other rule blocks.
        assert_eq!(
            roles(
                &["||a.x.example^$dnsrewrite=a.x.example", block],
                name,
                Stage::Query
            ),
            ["also_matched", "decisive"]
        );
        let (to, to_itself) = (
            "||a.x.example^$dnsrewrite=b.example",
            "||a.x.example^$dnsrewrite=a.x.example",
        );
        assert_eq!(
            roles(&[to, to_itself], name, Stage::Query),
            ["decisive", "also_matched"]
        );
        // Listed twice for a name that holds its text twice, the exception still isn't overridden.
        assert_eq!(
            roles(
                &[unrewrite, "||a.x.example^$dnsrewrite=192.0.2.1"],
                "a.x.example.a.x.example",
                Stage::Query
            ),
            ["let_through", "overridden"]
        );
        // An exception that cancels only another exception let nothing through.
        assert_eq!(
            roles(
                &["@@||a.x.example^$dnsrewrite=192.0.2.9", unrewrite],
                name,
                Stage::Query
            )[1],
            "also_matched"
        );
        // Two feeds that each block the name and exempt it: it passes because of both exceptions.
        for stage in [Stage::Query, Stage::Cname] {
            assert_eq!(
                roles_by(
                    &[block, allow, sub, allow],
                    Some(&["a", "a", "b", "b"]),
                    name,
                    stage
                ),
                ["overridden", "let_through", "overridden", "let_through"]
            );
        }
    }

    #[test]
    fn eligibility_follows_the_ladder_step() {
        let mut r = Rec {
            decision: "allow".into(),
            ..Default::default()
        };
        assert!(eligible(&r), "a default allow (no reason) is checked");
        r.reason = Some(Reason {
            step: 2,
            bundle: Some("allow-common".into()),
            ..Default::default()
        });
        assert!(!eligible(&r), "an allow bundle let it through");
        r.reason = Some(Reason {
            step: 1,
            kind: MatchKind::TempAllow,
            ..Default::default()
        });
        assert!(!eligible(&r));
        r.reason = Some(Reason {
            step: 0,
            kind: MatchKind::Forward,
            ..Default::default()
        });
        assert!(!eligible(&r), "forwarded");
        r.reason = Some(Reason {
            step: 4,
            kind: MatchKind::Lookup,
            ..Default::default()
        });
        assert!(eligible(&r), "a clean lookup at step 4");
        r.decision = "block".into();
        assert!(!eligible(&r));
    }

    #[test]
    fn journal_diff_detects_trial_bundle_transitions() {
        use crate::config::journal;
        use serde_json::json;

        let empty = json!({"id": "p1", "name": "P1", "trial_bundles": []});
        let with_a = json!({"id": "p1", "name": "P1", "trial_bundles": ["tb-a"]});
        let with_ab = json!({"id": "p1", "name": "P1", "trial_bundles": ["tb-a", "tb-b"]});
        let renamed_with_a = json!({"id": "p1", "name": "P1 renamed", "trial_bundles": ["tb-a"]});

        // Create with/without trial bundle.
        let created_empty = journal::diff(None, Some(&empty));
        assert!(!joined_trial(&created_empty, "tb-a"));
        assert!(!left_trial(&created_empty, "tb-a"));

        let created_with_a = journal::diff(None, Some(&with_a));
        assert!(joined_trial(&created_with_a, "tb-a"));
        assert!(!left_trial(&created_with_a, "tb-a"));
        assert!(!joined_trial(&created_with_a, "tb-b"));

        // Update adding and removing trial bundles writes under `changes.trial_bundles`.
        let added_a = journal::diff(Some(&empty), Some(&with_a));
        assert!(joined_trial(&added_a, "tb-a"));
        assert!(!left_trial(&added_a, "tb-a"));

        let added_b = journal::diff(Some(&with_a), Some(&with_ab));
        assert!(!joined_trial(&added_b, "tb-a"));
        assert!(!left_trial(&added_b, "tb-a"));
        assert!(joined_trial(&added_b, "tb-b"));
        assert!(!left_trial(&added_b, "tb-b"));

        let removed_a = journal::diff(Some(&with_a), Some(&empty));
        assert!(!joined_trial(&removed_a, "tb-a"));
        assert!(left_trial(&removed_a, "tb-a"));

        // Unrelated update does not touch `trial_bundles`.
        let unrelated = journal::diff(Some(&with_a), Some(&renamed_with_a));
        assert!(!joined_trial(&unrelated, "tb-a"));
        assert!(!left_trial(&unrelated, "tb-a"));

        // Delete with/without trial bundle.
        let deleted_with_a = journal::diff(Some(&with_a), None);
        assert!(!joined_trial(&deleted_with_a, "tb-a"));
        assert!(left_trial(&deleted_with_a, "tb-a"));

        let deleted_empty = journal::diff(Some(&empty), None);
        assert!(!joined_trial(&deleted_empty, "tb-a"));
        assert!(!left_trial(&deleted_empty, "tb-a"));

        // Empty/none diff.
        let none = journal::diff(None, None);
        assert!(!joined_trial(&none, "tb-a"));
        assert!(!left_trial(&none, "tb-a"));
    }

    #[test]
    fn ended_trial_window_recovers_latest_window_and_tiebreaks_by_id() {
        use crate::config::journal;
        use crate::config::model::EntityKind;
        use serde_json::json;

        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();

        let ts = |secs: i64| jiff::Timestamp::from_second(1_700_000_000 + secs).unwrap();
        let record_diff =
            |c: &mut rusqlite::Connection, at: jiff::Timestamp, id: &str, diff: &serde_json::Value| {
                let tx = c.transaction().unwrap();
                journal::record(&tx, at, None, "ui", EntityKind::Profile, id, diff).unwrap();
                tx.commit().unwrap();
            };

        let empty = json!({"id": "p1", "name": "P1", "trial_bundles": []});
        let with_tb = json!({"id": "p1", "name": "P1", "trial_bundles": ["tb"]});
        let renamed = json!({"id": "p1", "name": "P1b", "trial_bundles": []});

        // Never trialled -> (None, None).
        record_diff(&mut c, ts(0), "p1", &journal::diff(None, Some(&empty)));
        assert_eq!(ended_trial_window(&c, "p1", "tb").unwrap(), (None, None));

        // Window 1: update add at t=10, update remove at t=20, unrelated edit at t=25.
        record_diff(&mut c, ts(10), "p1", &journal::diff(Some(&empty), Some(&with_tb)));
        record_diff(&mut c, ts(20), "p1", &journal::diff(Some(&with_tb), Some(&empty)));
        record_diff(&mut c, ts(25), "p1", &journal::diff(Some(&empty), Some(&renamed)));
        assert_eq!(
            ended_trial_window(&c, "p1", "tb").unwrap(),
            (Some(crate::util::ts(&ts(10))), Some(crate::util::ts(&ts(20))))
        );

        // Window 2 restarted at the exact same timestamp as a stop (t=20 -> t=30): `ORDER BY id DESC`
        // resolves the latest window deterministically.
        record_diff(&mut c, ts(20), "p1", &journal::diff(Some(&empty), Some(&with_tb)));
        record_diff(&mut c, ts(30), "p1", &journal::diff(Some(&with_tb), Some(&empty)));
        assert_eq!(
            ended_trial_window(&c, "p1", "tb").unwrap(),
            (Some(crate::util::ts(&ts(20))), Some(crate::util::ts(&ts(30))))
        );

        // Same-timestamp start+stop resolves to [t=40, t=40) (empty half-open interval).
        record_diff(&mut c, ts(40), "p1", &journal::diff(Some(&empty), Some(&with_tb)));
        record_diff(&mut c, ts(40), "p1", &journal::diff(Some(&with_tb), Some(&empty)));
        assert_eq!(
            ended_trial_window(&c, "p1", "tb").unwrap(),
            (Some(crate::util::ts(&ts(40))), Some(crate::util::ts(&ts(40))))
        );

        // Create with trial -> delete profile preserves creation and deletion semantics.
        let p2_tb = json!({"id": "p2", "name": "P2", "trial_bundles": ["tb"]});
        record_diff(&mut c, ts(50), "p2", &journal::diff(None, Some(&p2_tb)));
        record_diff(&mut c, ts(60), "p2", &journal::diff(Some(&p2_tb), None));
        assert_eq!(
            ended_trial_window(&c, "p2", "tb").unwrap(),
            (Some(crate::util::ts(&ts(50))), Some(crate::util::ts(&ts(60))))
        );
    }
}
