//! The compiler's tables (storage.md §3): `bundle_builds` (each bundle's build state),
//! `bundle_shards` / `bundle_ip_shards` (per-shard bookkeeping), `bundle_versions`, and the
//! emptying of a build's work tables. The compiled keys and address runs, and a build's work on
//! them, are the key set's ([`super::keyset`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use picket_bundle::Head;
use picket_bundle::head::PartKind;
use picket_bundle::ips::IpShardId;
use picket_rules::compile::Part;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

/// The text of a part, as the tables store it.
pub fn part_text(p: Part) -> &'static str {
    match p {
        Part::Hot => "hot",
        Part::Cold => "cold",
    }
}

pub fn parse_part(s: &str) -> Option<Part> {
    match s {
        "hot" => Some(Part::Hot),
        "cold" => Some(Part::Cold),
        _ => None,
    }
}

pub fn part_kind(p: Part) -> PartKind {
    match p {
        Part::Hot => PartKind::Hot,
        Part::Cold => PartKind::Cold,
    }
}

/// Maximum number of recent completed explicit `Build now` attempt outcomes retained per live
/// bundle incarnation in `bundle_builds.state_json`.
pub const MAX_REQUEST_OUTCOMES: usize = 64;

/// The terminal outcome of one completed build attempt that served a contiguous range of
/// coalesced explicit `Build now` requests (`from_seq..=to_seq`) of one bundle incarnation
/// (`bundle_builds.state_json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BuildRequestOutcome {
    /// Bundle incarnation as a decimal string (preserves full 64-bit precision in JSON).
    pub incarnation: String,
    /// First accepted `Build now` sequence number served by this attempt (inclusive).
    pub from_seq: u64,
    /// Last accepted `Build now` sequence number served by this attempt (inclusive).
    pub to_seq: u64,
    /// Durable monotonic attempt number of the build that served these requests.
    pub attempt: u64,
    /// `ok` or `failed`: the outcome of the attempt that served these requests.
    pub outcome: String,
    /// Elapsed milliseconds since attempt setup, including waits between build steps.
    /// A successful rebuild samples after shard writes and before version registration and transaction commit.
    /// A failed or already-current attempt samples before recording its outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Formats a restart-safe build request identity from the bundle incarnation and sequence.
pub fn format_request_id(incarnation: i64, seq: u64) -> String {
    format!("{incarnation}:{seq}")
}

/// What a build continues from besides the head (`bundle_builds.state_json`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BuildState {
    /// BLAKE3 of the last patterns segment's inputs, and that segment and its edge memory (a
    /// build whose inputs are the same reuses it).
    pub patterns_digest: Option<String>,
    pub patterns_blob: Option<String>,
    pub patterns_edge_memory: u64,
    /// Intelligent-tiering cutoffs (bundles.md §2 Tiering): a key enters the hot part when its
    /// rank is at or above `enter`, and stays while at or above `stay`. `None`: not ranked yet
    /// (every auto key hot).
    pub tier: Option<TierCutoffs>,
    /// When the build that set the cutoffs ran (hit promotions after it join the next build).
    pub last_build_at: Option<String>,
    /// The head's side index ([`super::side_index`]): the blob its next build applies its
    /// changes to. `None`: none yet (the next build of an edge bundle is a fresh one).
    pub override_index: Option<String>,
    /// Bundle incarnation (`bundles.incarnation`) that owns this persisted state.
    pub incarnation: Option<i64>,
    /// Durable monotonic count of completed build attempts for this bundle incarnation.
    pub attempt: u64,
    /// The effective definition hash targeted by the most recent completed build attempt.
    pub attempt_definition_hash: Option<String>,
    /// The saved originating definition hash (`Spec::of`) that triggered the most recent
    /// completed build attempt (differs from `attempt_definition_hash` while a tiering dry-run
    /// hold applies the previous split).
    pub attempt_saved_definition_hash: Option<String>,
    /// Highest `Build now` request sequence accepted for this bundle incarnation.
    pub next_request_id: u64,
    /// Highest `Build now` request sequence durably served by a completed attempt for this
    /// incarnation. Any sequence in `(served_request_id + 1)..=next_request_id` is still pending
    /// (O(1) durable watermark recovered on startup and on automatic retries).
    pub served_request_id: u64,
    /// Bounded recent terminal outcomes of explicit `Build now` attempts for this incarnation.
    pub request_outcomes: Vec<BuildRequestOutcome>,
    /// Monotonic per-incarnation revision bumped atomically in SQLite whenever a configuration
    /// save changes this bundle's compiler view (`Spec::of`). Survives restarts and retention.
    pub config_seq: u64,
    /// Highest `config_seq` actually observed when reading this bundle's model in `BuildJob::setup`
    /// for a completed build attempt (`ok`, `failed`, or up-to-date verification).
    pub attempt_config_seq: u64,
    /// Highest `config_seq` durably satisfied by a committed or verified up-to-date `status = "ok"`
    /// build whose effective definition matched the saved originating definition (not bumped while
    /// a tiering dry-run hold builds an older split).
    pub built_config_seq: u64,
    /// Saved definition hash paired with [`Self::built_config_seq`] for the currently retained
    /// build, cleared if a held build replaces the retained artifact with a different effective
    /// split so `built_config_seq` and `definition_hash` can never describe different builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub built_saved_definition_hash: Option<String>,
    /// Monotonic per-incarnation sequence bumped atomically in SQLite whenever a configuration
    /// save changes a block bundle's tiering proposal (`hot_max_mib` or feed tiers), distinguishing
    /// repeated equal proposals (e.g. `1 MiB -> 2 MiB -> 1 MiB`) even at equal timestamps and
    /// across restarts.
    pub tier_proposal_seq: u64,
    /// True when this live incarnation took over an unstamped pre-upgrade `bundle_builds` row
    /// that had a built head (via `Build now`, config save, or a failed startup rebuild) and has
    /// not yet committed an owned head. Allows existing edges to keep serving their restored
    /// manifest's pre-upgrade head from `bundle_versions` until an owned head commits or the
    /// bundle is deleted/recreated; cleared on owned commit and on delete sealing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy_continuity: bool,
}

/// Follow-up work discovered inside a completed build attempt's transaction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AttemptPending {
    /// Newer explicit `Build now` requests arrived during this attempt.
    pub more_requests: bool,
    /// A newer configuration save (`config_seq`) committed after the snapshot this attempt read.
    pub unseen_config: bool,
}

/// True when `st` is durably owned by a live `bundles.incarnation`.
/// Returns `false` when the bundle no longer exists (`live_inc == None`), when the row is unowned
/// (`st.incarnation == None`, e.g. legacy `c3df720` rows with no durable ownership proof), or when
/// it belongs to an older incarnation.
pub fn row_matches_incarnation(st: &BuildState, live_inc: Option<i64>) -> bool {
    live_inc.is_some_and(|live| st.incarnation == Some(live))
}

/// Resets `st` to a clean state owned by `live_inc` when an existing `bundle_builds` row does not
/// carry `Some(live_inc)` (either an older incarnation or an unowned legacy row).
/// Returns `true` when stale state was discarded.
pub fn reset_if_stale_incarnation(st: &mut BuildState, live_inc: i64, existed: bool) -> bool {
    if existed && st.incarnation != Some(live_inc) {
        *st = BuildState {
            incarnation: Some(live_inc),
            ..BuildState::default()
        };
        return true;
    }
    st.incarnation = Some(live_inc);
    false
}

/// Like [`reset_if_stale_incarnation`], while preserving pre-upgrade per-edge manifest continuity
/// (`legacy_continuity = true`) when taking over an untouched unstamped row (`incarnation: None`)
/// that already had a built head (`prev_head.is_some()`). A sealed/older incarnation row
/// (`incarnation: Some(old) != Some(live_inc)`) never inherits legacy continuity.
fn takeover_row(st: &mut BuildState, live_inc: i64, existed: bool, prev_head: Option<&str>) -> bool {
    let preserve_legacy = existed && st.incarnation.is_none() && prev_head.is_some();
    let reset = reset_if_stale_incarnation(st, live_inc, existed);
    if reset && preserve_legacy {
        st.legacy_continuity = true;
    }
    reset
}

/// Retires orphan `bundle_shards` and `bundle_ip_shards` rows on bundles whose compiled
/// [`super::spec::Spec::has_edge_bundle`] is `false` (headless `reference` / browser-only bundles
/// or orphaned rows), while leaving DNS `lookup_scope` and other edge bundles intact.
///
/// Legacy `c3df720` `bundle_builds` rows carry neither `state.incarnation` nor an independent
/// durable lifecycle sequence proof (wall-clock `config_changes.at` and prunable journal prefixes
/// cannot prove ownership across clock rollbacks or retention). They are left unowned without
/// inventing synthetic owners so startup conservatively rebuilds them while gating heads, status,
/// overlays, metrics, trial coverage, and retention.
pub fn retire_headless_orphans(
    tx: &Transaction<'_>,
    edge_bundles: &HashSet<String>,
) -> rusqlite::Result<usize> {
    let mut st = tx.prepare(
        "SELECT DISTINCT bundle_id FROM bundle_shards
         UNION
         SELECT DISTINCT bundle_id FROM bundle_ip_shards",
    )?;
    let shard_bundles: Vec<String> = st
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(st);

    let mut clear_shards = tx.prepare_cached("DELETE FROM bundle_shards WHERE bundle_id = ?1")?;
    let mut clear_ip_shards = tx.prepare_cached("DELETE FROM bundle_ip_shards WHERE bundle_id = ?1")?;
    let mut cleared = 0usize;
    for id in shard_bundles {
        if !edge_bundles.contains(&id) {
            let n = clear_shards.execute([&id])? + clear_ip_shards.execute([&id])?;
            if n > 0 {
                cleared += 1;
            }
        }
    }
    Ok(cleared)
}

/// Seals a bundle's deleting incarnation onto any unowned `bundle_builds` row (`incarnation: None`)
/// right before the `bundles` row is deleted, so a recreated bundle with the same id cannot claim
/// the deleted bundle's build state or shards.
pub fn seal_incarnation_before_delete(tx: &Transaction<'_>, bundle: &str) -> rusqlite::Result<()> {
    let Some(old_inc) = incarnation(tx, bundle)? else {
        return Ok(());
    };
    let Some(mut st) = build_state(tx, bundle)? else {
        return Ok(());
    };
    if st.incarnation.is_none() || st.legacy_continuity {
        if st.incarnation.is_none() {
            st.incarnation = Some(old_inc);
        }
        st.legacy_continuity = false;
        let state_s = serde_json::to_string(&st).unwrap_or_else(|_| "{}".into());
        tx.execute(
            "UPDATE bundle_builds SET state_json = ?2 WHERE bundle_id = ?1",
            params![bundle, state_s],
        )?;
    }
    Ok(())
}

/// Records the terminal outcome of one completed attempt (`st.attempt`) for the contiguous
/// unserved range `(st.served_request_id + 1)..=target_seq` that it covered, advancing
/// `st.served_request_id` in O(1) space while preserving outcomes of earlier separate attempts.
pub fn apply_request_outcome(
    st: &mut BuildState,
    inc: i64,
    target_seq: u64,
    outcome: &str,
    duration_ms: Option<u64>,
) {
    if target_seq <= st.served_request_id {
        return;
    }
    let from_seq = st.served_request_id.saturating_add(1);
    let to_seq = target_seq;
    st.served_request_id = to_seq;
    st.next_request_id = st.next_request_id.max(to_seq);
    st.request_outcomes.push(BuildRequestOutcome {
        incarnation: inc.to_string(),
        from_seq,
        to_seq,
        attempt: st.attempt,
        outcome: outcome.to_string(),
        duration_ms,
    });
    if st.request_outcomes.len() > MAX_REQUEST_OUTCOMES {
        let excess = st.request_outcomes.len() - MAX_REQUEST_OUTCOMES;
        st.request_outcomes.drain(..excess);
    }
}

/// A rank: the later of a key's last hit and first seen (RFC 3339), then its hash (hex), most
/// recent first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rank {
    pub at: String,
    pub hash: String,
}

impl Rank {
    /// True when `self` ranks at or above `other` (more recent, or as recent with a smaller hash).
    pub fn at_or_above(&self, other: &Rank) -> bool {
        match self.at.cmp(&other.at) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => self.hash <= other.hash,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierCutoffs {
    /// `None`: nothing fits (every auto key cold).
    pub enter: Option<Rank>,
    pub stay: Option<Rank>,
    /// The hot-tier keys alone exceed `hot_max_mib` (`bundle_over_budget`).
    #[serde(default)]
    pub hot_tier_over: bool,
}

/// A bundle's `bundle_builds` row.
#[derive(Clone, Debug, Default)]
pub struct BuildRow {
    pub feed_runs: super::spec::Runs,
    pub definition_hash: String,
    pub head_id: Option<String>,
    pub built_at: Option<String>,
    pub status: String,
    pub error: Option<String>,
    pub failed_at: Option<String>,
    pub stats: Option<serde_json::Value>,
    pub state: BuildState,
}

fn decode_build_row(r: &rusqlite::Row<'_>, offset: usize) -> rusqlite::Result<BuildRow> {
    Ok(BuildRow {
        feed_runs: super::spec::parse_runs(&r.get::<_, String>(offset)?),
        definition_hash: r.get(offset + 1)?,
        head_id: r.get(offset + 2)?,
        built_at: r.get(offset + 3)?,
        status: r.get(offset + 4)?,
        error: r.get(offset + 5)?,
        failed_at: r.get(offset + 6)?,
        stats: r
            .get::<_, Option<String>>(offset + 7)?
            .and_then(|s| serde_json::from_str(&s).ok()),
        state: r
            .get::<_, Option<String>>(offset + 8)?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
    })
}

pub fn build_row(c: &Connection, bundle: &str) -> rusqlite::Result<Option<BuildRow>> {
    c.query_row(
        "SELECT feed_runs_json, definition_hash, head_id, built_at, status, error, failed_at, stats_json, state_json
         FROM bundle_builds WHERE bundle_id = ?1",
        [bundle],
        |r| decode_build_row(r, 0),
    )
    .optional()
}

/// Reads only a bundle's persisted [`BuildState`] (`state_json`).
pub fn build_state(c: &Connection, bundle: &str) -> rusqlite::Result<Option<BuildState>> {
    c.query_row(
        "SELECT state_json FROM bundle_builds WHERE bundle_id = ?1",
        [bundle],
        |r| {
            Ok(r.get::<_, Option<String>>(0)?
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default())
        },
    )
    .optional()
}

fn build_head_and_state(
    c: &Connection,
    bundle: &str,
) -> rusqlite::Result<Option<(Option<String>, BuildState)>> {
    c.query_row(
        "SELECT head_id, state_json FROM bundle_builds WHERE bundle_id = ?1",
        [bundle],
        |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, Option<String>>(1)?
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default(),
            ))
        },
    )
    .optional()
}

/// Every bundle's build row in a single query.
pub fn build_rows(c: &Connection) -> rusqlite::Result<BTreeMap<String, BuildRow>> {
    let mut st = c.prepare(
        "SELECT bundle_id, feed_runs_json, definition_hash, head_id, built_at, status, error, failed_at, stats_json, state_json
         FROM bundle_builds",
    )?;
    let mut out = BTreeMap::new();
    for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, decode_build_row(r, 1)?)))? {
        let (id, b) = row?;
        out.insert(id, b);
    }
    Ok(out)
}

fn upsert_state_row(
    tx: &Transaction<'_>,
    bundle: &str,
    st: &BuildState,
    inc: i64,
    is_new_row: bool,
    reset: bool,
) -> rusqlite::Result<()> {
    let state_s = serde_json::to_string(st).unwrap_or_else(|_| "{}".into());
    if reset || is_new_row {
        tx.execute("DELETE FROM bundle_shards WHERE bundle_id = ?1", [bundle])?;
        tx.execute("DELETE FROM bundle_ip_shards WHERE bundle_id = ?1", [bundle])?;
        super::tier::purge_unowned_row(tx, bundle, inc)?;
    }
    if reset {
        tx.execute(
            "INSERT INTO bundle_builds(bundle_id, feed_runs_json, definition_hash, head_id, built_at, status, error, failed_at, stats_json, state_json)
             VALUES (?1, '{}', '', NULL, NULL, 'never', NULL, NULL, NULL, ?2)
             ON CONFLICT(bundle_id) DO UPDATE SET feed_runs_json = '{}', definition_hash = '', head_id = NULL,
                 built_at = NULL, status = 'never', error = NULL, failed_at = NULL, stats_json = NULL, state_json = ?2",
            params![bundle, state_s],
        )?;
    } else {
        tx.execute(
            "INSERT INTO bundle_builds(bundle_id, status, state_json) VALUES (?1, 'never', ?2)
             ON CONFLICT(bundle_id) DO UPDATE SET state_json = ?2",
            params![bundle, state_s],
        )?;
    }
    Ok(())
}

/// Durably allocates the next restart-safe `Build now` request identity `(incarnation, seq)`
/// for a live bundle, returning `None` if the bundle does not exist.
///
/// When taking over a stale or absent `bundle_builds` row for a new never-built incarnation,
/// also clears any unretired shard bookkeeping (`bundle_shards`, `bundle_ip_shards`) in the
/// same transaction so stale shards from an older incarnation never surface under the new one.
pub fn accept_build_request(tx: &Transaction<'_>, bundle: &str) -> rusqlite::Result<Option<(i64, u64)>> {
    let Some(inc) = incarnation(tx, bundle)? else {
        return Ok(None);
    };
    let existing = build_head_and_state(tx, bundle)?;
    let is_new_row = existing.is_none();
    let (prev_head, mut st) = existing.unwrap_or_default();
    let reset = takeover_row(&mut st, inc, !is_new_row, prev_head.as_deref());
    st.next_request_id = st.next_request_id.saturating_add(1);
    let seq = st.next_request_id;
    upsert_state_row(tx, bundle, &st, inc, is_new_row, reset)?;
    Ok(Some((inc, seq)))
}

/// Durably bumps this live bundle incarnation's monotonic `config_seq` inside a configuration
/// save transaction, returning `(incarnation, config_seq)` so the write's `Effects` can carry
/// causal proof (`<incarnation>:<config_seq>`) that survives restarts, retention, and reusable
/// definition hashes.
///
/// When taking over a stale or absent `bundle_builds` row for a new incarnation, also clears any
/// unretired shard bookkeeping (`bundle_shards`, `bundle_ip_shards`) in the same transaction.
pub fn record_config_change(tx: &Transaction<'_>, bundle: &str) -> rusqlite::Result<Option<(i64, u64)>> {
    record_config_change_with_tier(tx, bundle, false)
}

/// [`record_config_change`] that also bumps `tier_proposal_seq` atomically when a block bundle's
/// tiering proposal changed in the same save transaction.
pub fn record_config_change_with_tier(
    tx: &Transaction<'_>,
    bundle: &str,
    tier_proposal_changed: bool,
) -> rusqlite::Result<Option<(i64, u64)>> {
    let Some(inc) = incarnation(tx, bundle)? else {
        return Ok(None);
    };
    let existing = build_head_and_state(tx, bundle)?;
    let is_new_row = existing.is_none();
    let (prev_head, mut st) = existing.unwrap_or_default();
    let reset = takeover_row(&mut st, inc, !is_new_row, prev_head.as_deref());
    st.config_seq = st.config_seq.saturating_add(1);
    if tier_proposal_changed {
        st.tier_proposal_seq = st.tier_proposal_seq.saturating_add(1);
    }
    let seq = st.config_seq;
    upsert_state_row(tx, bundle, &st, inc, is_new_row, reset)?;
    Ok(Some((inc, seq)))
}

/// Records a failed build: the previous version stays (bundles.md §2; core.md §9
/// `bundle_build_failed`).
pub fn record_failure(tx: &Transaction<'_>, bundle: &str, error: &str, now: &str) -> rusqlite::Result<()> {
    let _ = record_failure_attempt(tx, bundle, error, now, None, None, None, None, None, None)?;
    Ok(())
}

/// Records a failed build attempt together with its durable attempt count, effective and saved
/// definition hashes, observed `config_seq`, and explicit `Build now` request outcomes.
///
/// Returns `Ok(None)` without mutating `bundle_builds` when `expected_incarnation` does not
/// match the bundle's live incarnation (a stale in-flight failure after delete or recreate).
/// Otherwise returns `Ok(Some(pending))` describing newer `Build now` requests or config saves
/// that arrived after the snapshot this attempt read.
#[expect(
    clippy::too_many_arguments,
    reason = "single transaction write combining attempt metadata and request outcomes"
)]
pub fn record_failure_attempt(
    tx: &Transaction<'_>,
    bundle: &str,
    error: &str,
    now: &str,
    expected_incarnation: Option<i64>,
    definition_hash: Option<String>,
    saved_definition_hash: Option<String>,
    observed_config_seq: Option<u64>,
    target_request_seq: Option<u64>,
    duration_ms: Option<u64>,
) -> rusqlite::Result<Option<AttemptPending>> {
    let current_inc = incarnation(tx, bundle)?;
    if let Some(expected) = expected_incarnation
        && current_inc != Some(expected)
    {
        return Ok(None);
    }
    let existing = build_head_and_state(tx, bundle)?;
    let is_new_row = existing.is_none();
    let (prev_head, mut st) = existing.unwrap_or_default();
    let reset = current_inc.is_some_and(|inc| takeover_row(&mut st, inc, !is_new_row, prev_head.as_deref()));
    st.attempt = st.attempt.saturating_add(1);
    st.attempt_definition_hash = definition_hash;
    st.attempt_saved_definition_hash = saved_definition_hash;
    if let Some(seq) = observed_config_seq {
        st.attempt_config_seq = st.attempt_config_seq.max(seq);
    }
    if let (Some(inc), Some(target_seq)) = (current_inc, target_request_seq) {
        apply_request_outcome(&mut st, inc, target_seq, "failed", duration_ms);
    }
    let pending = AttemptPending {
        more_requests: current_inc.is_some() && st.next_request_id > st.served_request_id,
        unseen_config: current_inc.is_some()
            && observed_config_seq.is_some()
            && st.config_seq > st.attempt_config_seq,
    };
    let state_s = serde_json::to_string(&st).unwrap_or_else(|_| "{}".into());
    if reset || is_new_row {
        tx.execute("DELETE FROM bundle_shards WHERE bundle_id = ?1", [bundle])?;
        tx.execute("DELETE FROM bundle_ip_shards WHERE bundle_id = ?1", [bundle])?;
        if let Some(inc) = current_inc {
            super::tier::purge_unowned_row(tx, bundle, inc)?;
        }
    }
    if reset {
        tx.execute(
            "INSERT INTO bundle_builds(bundle_id, feed_runs_json, definition_hash, head_id, built_at, status, error, failed_at, stats_json, state_json)
             VALUES (?1, '{}', '', NULL, NULL, 'failed', ?2, ?3, NULL, ?4)
             ON CONFLICT(bundle_id) DO UPDATE SET feed_runs_json = '{}', definition_hash = '', head_id = NULL,
                 built_at = NULL, status = 'failed', error = ?2, failed_at = ?3, stats_json = NULL, state_json = ?4",
            params![bundle, error, now, state_s],
        )?;
    } else {
        tx.execute(
            "INSERT INTO bundle_builds(bundle_id, status, error, failed_at, state_json) VALUES (?1, 'failed', ?2, ?3, ?4)
             ON CONFLICT(bundle_id) DO UPDATE SET status = 'failed', error = ?2, failed_at = ?3, state_json = ?4",
            params![bundle, error, now, state_s],
        )?;
    }
    Ok(Some(pending))
}

/// Records an up-to-date check attempt durably in `state_json` for the live incarnation.
///
/// Returns `Ok(None)` without mutating `bundle_builds` when `expected_incarnation` no longer
/// matches the bundle's live incarnation (deleted or recreated before the write ran).
#[expect(
    clippy::too_many_arguments,
    reason = "single transaction write combining up-to-date causal progress and request outcomes"
)]
pub fn record_up_to_date(
    tx: &Transaction<'_>,
    bundle: &str,
    expected_incarnation: i64,
    definition_hash: &str,
    saved_definition_hash: &str,
    observed_config_seq: u64,
    target_request_seq: Option<u64>,
    duration_ms: Option<u64>,
) -> rusqlite::Result<Option<AttemptPending>> {
    if incarnation(tx, bundle)? != Some(expected_incarnation) {
        return Ok(None);
    }
    let existing = build_state(tx, bundle)?;
    let existed = existing.is_some();
    let mut st = existing.unwrap_or_default();
    let _ = reset_if_stale_incarnation(&mut st, expected_incarnation, existed);
    st.attempt = st.attempt.saturating_add(1);
    st.attempt_definition_hash = Some(definition_hash.to_string());
    st.attempt_saved_definition_hash = Some(saved_definition_hash.to_string());
    st.attempt_config_seq = st.attempt_config_seq.max(observed_config_seq);
    if definition_hash == saved_definition_hash {
        st.built_config_seq = st.built_config_seq.max(observed_config_seq);
        st.built_saved_definition_hash = Some(saved_definition_hash.to_string());
    }
    if let Some(target_seq) = target_request_seq {
        apply_request_outcome(&mut st, expected_incarnation, target_seq, "ok", duration_ms);
    }
    let pending = AttemptPending {
        more_requests: st.next_request_id > st.served_request_id,
        unseen_config: st.config_seq > st.attempt_config_seq,
    };
    let state_s = serde_json::to_string(&st).unwrap_or_else(|_| "{}".into());
    tx.execute(
        "UPDATE bundle_builds SET state_json = ?2 WHERE bundle_id = ?1",
        params![bundle, state_s],
    )?;
    Ok(Some(pending))
}

/// Every live bundle's incarnation in a single query.
pub fn incarnations(c: &Connection) -> rusqlite::Result<BTreeMap<String, i64>> {
    let mut st = c.prepare("SELECT id, incarnation FROM bundles")?;
    let mut out = BTreeMap::new();
    for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
        let (id, inc) = row?;
        out.insert(id, inc);
    }
    Ok(out)
}

/// The incarnation of the bundle defined as `bundle` now (`bundles.incarnation`: drawn when its
/// row is created, kept while it is edited); `None` when there is none. A bundle deleted and
/// created again with the same id is another incarnation (#168).
pub fn incarnation(c: &Connection, bundle: &str) -> rusqlite::Result<Option<i64>> {
    c.query_row("SELECT incarnation FROM bundles WHERE id = ?1", [bundle], |r| {
        r.get(0)
    })
    .optional()
}

/// The work tables of a build in progress in `core.db` (scratch: emptied when a build ends and at
/// start). The rest of a build's work is in its work file ([`super::keyset::scratch`]).
pub const WORK_TABLES: &[&str] = &["bundle_build_blobs"];

/// Empties a bundle's work tables in `core.db` and returns the pages that released to the
/// freelist: the build's working set there, which sizes the free pages retention keeps for the
/// next build (`retention::reserve_pages`, #149). The blobs it registered as pending lose their
/// protection: retention collects those no version names (storage.md §4). The build's work file
/// goes with [`super::keyset::Keys::end_build`].
pub fn clear_work(c: &Connection, bundle: &str) -> rusqlite::Result<i64> {
    let free = || c.query_row("PRAGMA freelist_count", [], |r| r.get::<_, i64>(0));
    let before = free()?;
    for t in WORK_TABLES {
        c.execute(&format!("DELETE FROM {t} WHERE bundle_id = ?1"), [bundle])?;
    }
    Ok((free()? - before).max(0))
}

/// Registers blobs a build is about to write (`kind` bundle, no reference yet) and marks them as
/// the build's, before their files move into the store: a file is never in the store without a
/// row retention can collect, and retention never collects a blob a build in progress names
/// (storage.md §4; README §2 Restarts).
pub fn pending_blobs(tx: &Transaction<'_>, bundle: &str, blobs: &[(String, u64)]) -> rusqlite::Result<()> {
    let now = crate::util::now_ts();
    let mut reg = tx.prepare_cached(
        "INSERT INTO blobs(blake3, kind, size, created_at, refcount) VALUES (?1, 'bundle', ?2, ?3, 0)
         ON CONFLICT(blake3) DO NOTHING",
    )?;
    let mut mark =
        tx.prepare_cached("INSERT OR IGNORE INTO bundle_build_blobs(bundle_id, blake3) VALUES (?1, ?2)")?;
    for (id, size) in blobs {
        reg.execute(params![id, *size, now])?;
        mark.execute(params![bundle, id])?;
    }
    Ok(())
}

/// Marks blobs a build's head names but didn't write (unchanged bases, earlier deltas) as the
/// build's, so retention keeps them until its commit names them in the version.
pub fn protect_blobs<'a>(
    tx: &Transaction<'_>,
    bundle: &str,
    ids: impl Iterator<Item = &'a String>,
) -> rusqlite::Result<()> {
    let mut mark =
        tx.prepare_cached("INSERT OR IGNORE INTO bundle_build_blobs(bundle_id, blake3) VALUES (?1, ?2)")?;
    for id in ids {
        mark.execute(params![bundle, id])?;
    }
    Ok(())
}

/// Per-shard bookkeeping (`bundle_shards`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShardRow {
    pub keys: u64,
    pub mem_bytes: u64,
    pub disk_bytes: u64,
    pub overlay_entries: u64,
    pub overlay_key_bytes: u64,
    pub deltas: u64,
    pub created_at: String,
}

impl ShardRow {
    /// Cumulative op counts bound the resident overlay even when a chain repeats a key.
    pub fn overlay_bytes(&self) -> u64 {
        let entries = usize::try_from(self.overlay_entries).unwrap_or(usize::MAX);
        let bytes = usize::try_from(self.overlay_key_bytes).unwrap_or(usize::MAX);
        picket_bundle::overlay::table_bytes(entries, bytes) as u64
    }
}

pub fn shard_rows(
    c: &Connection,
    bundle: &str,
) -> rusqlite::Result<std::collections::HashMap<(Part, u32), ShardRow>> {
    let mut st = c.prepare(
        "SELECT part, shard, keys, mem_bytes, disk_bytes, overlay_entries, deltas, coalesce(created_at, ''), overlay_key_bytes
         FROM bundle_shards WHERE bundle_id = ?1",
    )?;
    let mut out = std::collections::HashMap::new();
    let mut rows = st.query([bundle])?;
    while let Some(r) = rows.next()? {
        let Some(p) = parse_part(&r.get::<_, String>(0)?) else {
            continue;
        };
        out.insert(
            (p, u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0)),
            ShardRow {
                keys: crate::util::nonneg(r.get(2)?),
                mem_bytes: crate::util::nonneg(r.get(3)?),
                disk_bytes: crate::util::nonneg(r.get(4)?),
                overlay_entries: crate::util::nonneg(r.get(5)?),
                deltas: crate::util::nonneg(r.get(6)?),
                created_at: r.get(7)?,
                overlay_key_bytes: crate::util::nonneg(r.get(8)?),
            },
        );
    }
    Ok(out)
}

/// Per-IP-shard bookkeeping (`bundle_ip_shards`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpShardRow {
    pub runs: u64,
    pub mem_bytes: u64,
    pub overlay_entries: u64,
    pub deltas: u64,
    pub created_at: String,
}

pub fn ip_shard_rows(c: &Connection, bundle: &str) -> rusqlite::Result<BTreeMap<IpShardId, IpShardRow>> {
    let mut st = c.prepare(
        "SELECT ip_shard, runs, mem_bytes, overlay_entries, deltas, coalesce(created_at, '')
         FROM bundle_ip_shards WHERE bundle_id = ?1",
    )?;
    let mut out = BTreeMap::new();
    let mut rows = st.query([bundle])?;
    while let Some(r) = rows.next()? {
        let Ok(id) = r.get::<_, String>(0)?.parse::<IpShardId>() else {
            continue;
        };
        out.insert(
            id,
            IpShardRow {
                runs: crate::util::nonneg(r.get(1)?),
                mem_bytes: crate::util::nonneg(r.get(2)?),
                overlay_entries: crate::util::nonneg(r.get(3)?),
                deltas: crate::util::nonneg(r.get(4)?),
                created_at: r.get(5)?,
            },
        );
    }
    Ok(out)
}

/// The head a bundle's build row names, read from the blob store and checked.
pub fn read_head(
    c: &Connection,
    data_dir: &std::path::Path,
    head_id: &str,
) -> anyhow::Result<Option<(Head, Vec<u8>)>> {
    let Some(bytes) = crate::blobs::read(c, data_dir, head_id)? else {
        return Ok(None);
    };
    let head = Head::from_bytes(&bytes).map_err(|e| anyhow::anyhow!("head {head_id}: {e}"))?;
    Ok(Some((head, bytes)))
}

/// The newest `limit` heads `bundle_versions` keeps for a bundle, newest first.
pub fn kept_heads(c: &Connection, bundle: &str, limit: usize) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare_cached(
        "SELECT head_id FROM bundle_versions WHERE bundle_id = ?1
         ORDER BY published_at DESC, head_id DESC LIMIT ?2",
    )?;
    st.query_map(params![bundle, crate::util::sat_i64(limit)], |r| r.get(0))?
        .collect()
}

/// One live bundle's current head (`bundle_builds.head_id`), scoped to its current
/// `bundles.incarnation` (`None` when never built for this incarnation or stale).
pub fn current_head(c: &Connection, bundle: &str) -> rusqlite::Result<Option<String>> {
    let row = c
        .query_row(
            "SELECT b.head_id, b.state_json, bn.incarnation
             FROM bundle_builds b
             JOIN bundles bn ON bn.id = b.bundle_id
             WHERE b.bundle_id = ?1 AND b.head_id IS NOT NULL",
            [bundle],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    Ok(row.and_then(|(head_id, state_json, live_inc)| {
        let state: BuildState = state_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        row_matches_incarnation(&state, Some(live_inc)).then_some(head_id)
    }))
}

fn query_bundle_heads(
    c: &Connection,
    include: impl Fn(&BuildState, i64) -> bool,
) -> rusqlite::Result<BTreeMap<String, String>> {
    let mut st = c.prepare(
        "SELECT b.bundle_id, b.head_id, b.state_json, bn.incarnation
         FROM bundle_builds b
         JOIN bundles bn ON bn.id = b.bundle_id
         JOIN bundle_versions v ON v.bundle_id = b.bundle_id AND v.head_id = b.head_id
         WHERE b.head_id IS NOT NULL",
    )?;
    let mut out = BTreeMap::new();
    for row in st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, i64>(3)?,
        ))
    })? {
        let (id, head_id, state_json, live_inc) = row?;
        let state: BuildState = state_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        if include(&state, live_inc) {
            out.insert(id, head_id);
        }
    }
    Ok(out)
}

/// Every live bundle's current head (`bundle_builds.head_id`), scoped to its current
/// `bundles.incarnation`: what core names for each bundle before per-edge budgets (bundles.md §7).
pub fn current_heads(c: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    query_bundle_heads(c, |state, live_inc| {
        row_matches_incarnation(state, Some(live_inc))
    })
}

/// Pre-upgrade per-edge continuity heads still present in `bundle_versions` for live configured
/// bundles whose `bundle_builds` row is either an untouched unstamped pre-upgrade row
/// (`state.incarnation IS NULL AND head_id IS NOT NULL`) or a taken-over pre-upgrade row waiting
/// for its first owned commit (`state.incarnation == live_inc AND state.legacy_continuity AND
/// head_id IS NULL`).
///
/// Retains both the bundle's pre-upgrade current head and any older budget-held head named by an
/// existing edge's restored manifest, provided `bundle_versions` still stores that version with a
/// compatible purpose. Never exposes unstamped heads to new edges, never-built bundles, or
/// post-upgrade deleted/recreated bundles.
pub fn legacy_continuity_heads(
    c: &Connection,
    named: &[(String, String)],
) -> rusqlite::Result<BTreeMap<String, BTreeSet<String>>> {
    if named.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut st = c.prepare(
        "SELECT b.bundle_id, b.head_id, b.state_json, bn.incarnation, bn.purpose
         FROM bundle_builds b
         JOIN bundles bn ON bn.id = b.bundle_id",
    )?;
    let mut eligible: HashMap<String, String> = HashMap::new();
    for row in st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, String>(4)?,
        ))
    })? {
        let (id, head_id, state_json, live_inc, purpose) = row?;
        let state: BuildState = state_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let untouched_legacy = state.incarnation.is_none() && head_id.is_some();
        let pending_legacy =
            state.incarnation == Some(live_inc) && state.legacy_continuity && head_id.is_none();
        if untouched_legacy || pending_legacy {
            eligible.insert(id, purpose);
        }
    }
    if eligible.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut ver = c.prepare_cached(
        "SELECT definition_json FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2",
    )?;
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (b, h) in named {
        let Some(live_purpose) = eligible.get(b) else {
            continue;
        };
        let Some(def_json) = ver
            .query_row(params![b, h], |r| r.get::<_, Option<String>>(0))
            .optional()?
        else {
            continue;
        };
        let purpose_matches = def_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<crate::logs::replay::StoredDefinition>(s).ok())
            .is_none_or(|d| d.purpose.is_empty() || d.purpose == *live_purpose);
        if purpose_matches {
            out.entry(b.clone()).or_default().insert(h.clone());
        }
    }
    Ok(out)
}

/// A version's in-memory size on an edge and its overlays (edge.md §17), from its stats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadSize {
    /// The hot part (filters, FSTs, IP shards, segments) plus cold filters and separator directories, without overlays.
    pub mem_bytes: u64,
    pub overlay_bytes: u64,
}

impl HeadSize {
    pub fn total(&self) -> u64 {
        self.mem_bytes.saturating_add(self.overlay_bytes)
    }
}

/// The parts of the bundles' current heads with an overlay (`bundle_shards`, `bundle_ip_shards`):
/// bundle → (part id as [`super::assemble::part_id`] writes it, overlay bytes). Scoped to bundles
/// that have a live committed head for their current `bundles.incarnation`.
pub fn overlay_parts<'a>(
    c: &Connection,
    bundles: impl Iterator<Item = &'a String>,
) -> rusqlite::Result<BTreeMap<String, Vec<(String, u64)>>> {
    let mut st = c.prepare_cached(
        "SELECT part, shard, overlay_bytes FROM bundle_shards WHERE bundle_id = ?1 AND overlay_bytes > 0",
    )?;
    let mut ip = c.prepare_cached(
        "SELECT ip_shard, overlay_bytes FROM bundle_ip_shards WHERE bundle_id = ?1 AND overlay_bytes > 0",
    )?;
    let mut out = BTreeMap::new();
    for b in bundles {
        if current_head(c, b)?.is_none() {
            continue;
        }
        let mut v = Vec::new();
        let mut rows = st.query([b])?;
        while let Some(r) = rows.next()? {
            v.push((
                format!("{}/{}", r.get::<_, String>(0)?, r.get::<_, i64>(1)?),
                crate::util::nonneg(r.get(2)?),
            ));
        }
        let mut rows = ip.query([b])?;
        while let Some(r) = rows.next()? {
            v.push((
                format!("ip/{}", r.get::<_, String>(0)?),
                crate::util::nonneg(r.get(1)?),
            ));
        }
        if !v.is_empty() {
            out.insert(b.clone(), v);
        }
    }
    Ok(out)
}

/// The sizes of the given heads (`bundle_versions.stats_json`).
pub fn head_sizes(
    c: &Connection,
    heads: &[(String, String)],
) -> rusqlite::Result<BTreeMap<String, HeadSize>> {
    let mut st =
        c.prepare_cached("SELECT stats_json FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2")?;
    let mut out = BTreeMap::new();
    for (b, h) in heads {
        let s: Option<Option<String>> = st.query_row(params![b, h], |r| r.get(0)).optional()?;
        let size = s
            .flatten()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .map(|v| HeadSize {
                mem_bytes: v["edge_mem_bytes"].as_u64().unwrap_or(0),
                overlay_bytes: v["overlay_bytes"].as_u64().unwrap_or(0),
            })
            .unwrap_or_default();
        out.insert(h.clone(), size);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_order_most_recent_first_then_hash() {
        let a = Rank {
            at: "2026-11-21T10:00:00Z".into(),
            hash: "aa".into(),
        };
        let b = Rank {
            at: "2026-11-20T10:00:00Z".into(),
            hash: "00".into(),
        };
        assert!(a.at_or_above(&b) && !b.at_or_above(&a));
        let c = Rank {
            at: a.at.clone(),
            hash: "ab".into(),
        };
        assert!(a.at_or_above(&c) && !c.at_or_above(&a) && a.at_or_above(&a));
    }

    #[test]
    fn stale_incarnation_failure_does_not_overwrite_replacement_and_request_outcomes_keep_separate_attempts()
    {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE bundles (id TEXT PRIMARY KEY, incarnation INTEGER NOT NULL);
             CREATE TABLE bundle_builds (
                 bundle_id TEXT PRIMARY KEY,
                 feed_runs_json TEXT NOT NULL DEFAULT '{}',
                 definition_hash TEXT NOT NULL DEFAULT '',
                 head_id TEXT,
                 built_at TEXT,
                 status TEXT NOT NULL DEFAULT 'never',
                 error TEXT,
                 failed_at TEXT,
                 stats_json TEXT,
                 state_json TEXT
             );
             CREATE TABLE bundle_shards (
                 bundle_id TEXT NOT NULL,
                 part TEXT NOT NULL,
                 shard INTEGER NOT NULL,
                 keys INTEGER NOT NULL DEFAULT 0,
                 mem_bytes INTEGER NOT NULL DEFAULT 0,
                 disk_bytes INTEGER NOT NULL DEFAULT 0,
                 overlay_entries INTEGER NOT NULL DEFAULT 0,
                 overlay_key_bytes INTEGER NOT NULL DEFAULT 0,
                 deltas INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT
             );
             CREATE TABLE bundle_ip_shards (
                 bundle_id TEXT NOT NULL,
                 ip_shard TEXT NOT NULL,
                 runs INTEGER NOT NULL DEFAULT 0,
                 mem_bytes INTEGER NOT NULL DEFAULT 0,
                 overlay_entries INTEGER NOT NULL DEFAULT 0,
                 deltas INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT
             );
             CREATE TABLE tier_dry_runs (
                 bundle_id TEXT PRIMARY KEY,
                 definition_hash TEXT NOT NULL,
                 proposed_json TEXT NOT NULL,
                 status TEXT NOT NULL,
                 started_at TEXT NOT NULL,
                 finished_at TEXT,
                 window_from TEXT,
                 window_to TEXT,
                 blocks INTEGER,
                 cold_blocks INTEGER,
                 detail_json TEXT,
                 error TEXT,
                 progress_json TEXT,
                 released_json TEXT
             );",
        )
        .unwrap();
        conn.execute("INSERT INTO bundles(id, incarnation) VALUES ('b', 100)", [])
            .unwrap();

        // Coalesced requests [1..=2] fail in attempt 1 while seq 3 arrives mid-flight (`more_requests = true`);
        // separate request [3..=3] then succeeds in attempt 2.
        let tx = conn.transaction().unwrap();
        assert_eq!(record_config_change(&tx, "b").unwrap(), Some((100, 1)));
        assert_eq!(accept_build_request(&tx, "b").unwrap(), Some((100, 1)));
        assert_eq!(accept_build_request(&tx, "b").unwrap(), Some((100, 2)));
        assert_eq!(accept_build_request(&tx, "b").unwrap(), Some((100, 3)));
        assert_eq!(
            record_failure_attempt(
                &tx,
                "b",
                "boom",
                "2026-12-06T00:00:00Z",
                Some(100),
                Some("eff1".into()),
                Some("saved1".into()),
                Some(1),
                Some(2),
                Some(1234),
            )
            .unwrap(),
            Some(AttemptPending {
                more_requests: true,
                unseen_config: false,
            }),
            "seq 3 arrived after attempt 1's watermark"
        );
        // Up-to-date while a tier hold is active (`eff1 != saved1`): advances attempt_config_seq
        // without falsely advancing built_config_seq.
        assert_eq!(
            record_up_to_date(&tx, "b", 100, "eff1", "saved1", 1, Some(3), Some(567)).unwrap(),
            Some(AttemptPending {
                more_requests: false,
                unseen_config: false,
            })
        );
        // A newer save (`config_seq = 2`) arrives while an older snapshot (`observed = 1`) finishes:
        // unseen_config reports true and built_config_seq stays at 1 until seq 2 is observed.
        assert_eq!(record_config_change(&tx, "b").unwrap(), Some((100, 2)));
        assert_eq!(
            record_up_to_date(&tx, "b", 100, "saved1", "saved1", 1, None, Some(10)).unwrap(),
            Some(AttemptPending {
                more_requests: false,
                unseen_config: true,
            })
        );
        let mid = build_state(&tx, "b").unwrap().unwrap();
        assert_eq!(mid.config_seq, 2);
        assert_eq!(mid.attempt_config_seq, 1);
        assert_eq!(mid.built_config_seq, 1);
        assert_eq!(
            record_up_to_date(&tx, "b", 100, "saved2", "saved2", 2, None, Some(20)).unwrap(),
            Some(AttemptPending {
                more_requests: false,
                unseen_config: false,
            })
        );
        // Seed old incarnation shard bookkeeping to verify atomic takeover cleanup.
        tx.execute(
            "INSERT INTO bundle_shards(bundle_id, part, shard, keys) VALUES ('b', 'hot', 0, 42)",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO bundle_ip_shards(bundle_id, ip_shard, runs) VALUES ('b', 'v4/10', 7)",
            [],
        )
        .unwrap();
        tx.commit().unwrap();

        let st = build_state(&conn, "b").unwrap().unwrap();
        assert_eq!(st.config_seq, 2);
        assert_eq!(st.attempt_config_seq, 2);
        assert_eq!(st.built_config_seq, 2);
        assert_eq!(st.next_request_id, 3);
        assert_eq!(st.served_request_id, 3);
        assert_eq!(st.request_outcomes.len(), 2);
        assert_eq!(
            st.request_outcomes[0],
            BuildRequestOutcome {
                incarnation: "100".into(),
                from_seq: 1,
                to_seq: 2,
                attempt: 1,
                outcome: "failed".into(),
                duration_ms: Some(1234),
            }
        );
        assert_eq!(
            st.request_outcomes[1],
            BuildRequestOutcome {
                incarnation: "100".into(),
                from_seq: 3,
                to_seq: 3,
                attempt: 2,
                outcome: "ok".into(),
                duration_ms: Some(567),
            }
        );

        // Replace bundle with new incarnation 200.
        conn.execute("UPDATE bundles SET incarnation = 200 WHERE id = 'b'", [])
            .unwrap();

        // A rolled-back `accept_build_request` leaves prior shards and row intact (atomicity).
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(accept_build_request(&tx, "b").unwrap(), Some((200, 1)));
            assert!(shard_rows(&tx, "b").unwrap().is_empty());
            assert!(ip_shard_rows(&tx, "b").unwrap().is_empty());
            tx.rollback().unwrap();
        }
        assert_eq!(shard_rows(&conn, "b").unwrap().len(), 1);
        assert_eq!(ip_shard_rows(&conn, "b").unwrap().len(), 1);

        // Committing `accept_build_request` on incarnation 200 resets state and clears old shards
        // and any stale `tier_dry_runs` row atomically.
        conn.execute(
            "INSERT INTO tier_dry_runs(bundle_id, definition_hash, proposed_json, status, started_at, finished_at, released_json)
             VALUES ('b', 'd1', '{\"hot_max_mib\":null,\"tiers\":{\"f\":\"cold\"}}', 'done', '2026-12-06T00:00:00Z', '2026-12-06T00:00:10Z', '{\"hot_max_mib\":null,\"tiers\":{\"f\":\"cold\"}}')",
            [],
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(accept_build_request(&tx, "b").unwrap(), Some((200, 1)));
        let dry_left: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM tier_dry_runs WHERE bundle_id = 'b'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(dry_left, 0, "stale tier_dry_runs cleared on incarnation reset");
        // A stale in-flight failure or up-to-date verification from incarnation 100 must be
        // rejected with `None` without mutating incarnation 200.
        assert_eq!(
            record_failure_attempt(
                &tx,
                "b",
                "stale fail",
                "2026-12-06T00:01:00Z",
                Some(100),
                Some("eff1".into()),
                Some("saved1".into()),
                Some(2),
                Some(2),
                Some(999),
            )
            .unwrap(),
            None
        );
        assert_eq!(
            record_up_to_date(&tx, "b", 100, "saved2", "saved2", 2, Some(1), Some(15)).unwrap(),
            None
        );
        tx.commit().unwrap();

        let row = build_row(&conn, "b").unwrap().unwrap();
        assert_eq!(row.status, "never");
        assert_eq!(row.error, None);
        assert_eq!(row.state.incarnation, Some(200));
        assert_eq!(row.state.next_request_id, 1);
        assert_eq!(row.state.served_request_id, 0);
        assert!(row.state.request_outcomes.is_empty());
        assert!(shard_rows(&conn, "b").unwrap().is_empty());
        assert!(ip_shard_rows(&conn, "b").unwrap().is_empty());
    }

    #[test]
    fn legacy_unowned_rows_stay_gated_and_headless_orphans_retire() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE bundles (
                 id TEXT PRIMARY KEY,
                 \"purpose\" TEXT NOT NULL DEFAULT 'block',
                 incarnation INTEGER NOT NULL
             );
             CREATE TABLE bundle_builds (
                 bundle_id TEXT PRIMARY KEY,
                 feed_runs_json TEXT NOT NULL DEFAULT '{}',
                 definition_hash TEXT NOT NULL DEFAULT '',
                 head_id TEXT,
                 built_at TEXT,
                 status TEXT NOT NULL DEFAULT 'never',
                 error TEXT,
                 failed_at TEXT,
                 stats_json TEXT,
                 state_json TEXT
             );
             CREATE TABLE bundle_versions (
                 bundle_id TEXT NOT NULL,
                 head_id TEXT NOT NULL,
                 definition_json TEXT,
                 PRIMARY KEY (bundle_id, head_id)
             );
             CREATE TABLE bundle_shards (
                 bundle_id TEXT NOT NULL,
                 part TEXT NOT NULL,
                 shard INTEGER NOT NULL,
                 keys INTEGER NOT NULL DEFAULT 0,
                 mem_bytes INTEGER NOT NULL DEFAULT 0,
                 disk_bytes INTEGER NOT NULL DEFAULT 0,
                 overlay_entries INTEGER NOT NULL DEFAULT 0,
                 overlay_key_bytes INTEGER NOT NULL DEFAULT 0,
                 overlay_bytes INTEGER NOT NULL DEFAULT 0,
                 deltas INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT
             );
             CREATE TABLE bundle_ip_shards (
                 bundle_id TEXT NOT NULL,
                 ip_shard TEXT NOT NULL,
                 runs INTEGER NOT NULL DEFAULT 0,
                 mem_bytes INTEGER NOT NULL DEFAULT 0,
                 overlay_entries INTEGER NOT NULL DEFAULT 0,
                 overlay_bytes INTEGER NOT NULL DEFAULT 0,
                 deltas INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT
             );
             CREATE TABLE tier_dry_runs (
                 bundle_id TEXT PRIMARY KEY,
                 definition_hash TEXT NOT NULL,
                 proposed_json TEXT NOT NULL,
                 status TEXT NOT NULL,
                 started_at TEXT NOT NULL,
                 finished_at TEXT,
                 window_from TEXT,
                 window_to TEXT,
                 blocks INTEGER,
                 cold_blocks INTEGER,
                 detail_json TEXT,
                 error TEXT,
                 progress_json TEXT,
                 released_json TEXT
             );",
        )
        .unwrap();

        // 1. Owned block bundle (`state.incarnation == bundles.incarnation`).
        conn.execute(
            "INSERT INTO bundles(id, \"purpose\", incarnation) VALUES ('b-owned', 'block', 100)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_builds(bundle_id, definition_hash, head_id, built_at, status, state_json)
             VALUES ('b-owned', 'd1', 'h-owned', '2026-12-01T00:01:00Z', 'ok', '{\"incarnation\":100,\"patterns_digest\":\"p1\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_versions(bundle_id, head_id) VALUES ('b-owned', 'h-owned')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_shards(bundle_id, part, shard, keys, overlay_bytes) VALUES ('b-owned', 'hot', 0, 10, 64)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_ip_shards(bundle_id, ip_shard, runs, overlay_bytes) VALUES ('b-owned', 'v4/10', 2, 32)",
            [],
        )
        .unwrap();

        // 2. Owned DNS `lookup_scope` bundle (in `edge_bundles`, carries legitimate edge head).
        conn.execute(
            "INSERT INTO bundles(id, \"purpose\", incarnation) VALUES ('b-scope', 'lookup_scope', 120)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_builds(bundle_id, definition_hash, head_id, built_at, status, state_json)
             VALUES ('b-scope', 'd-scope', 'h-scope', '2026-12-01T00:01:00Z', 'ok', '{\"incarnation\":120}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_versions(bundle_id, head_id) VALUES ('b-scope', 'h-scope')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_shards(bundle_id, part, shard, keys, overlay_bytes) VALUES ('b-scope', 'hot', 0, 4, 16)",
            [],
        )
        .unwrap();

        // 3. Headless `reference` bundle with orphan shards: `retire_headless_orphans` clears them.
        conn.execute(
            "INSERT INTO bundles(id, \"purpose\", incarnation) VALUES ('b-ref', 'reference', 140)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_builds(bundle_id, definition_hash, head_id, built_at, status, state_json)
             VALUES ('b-ref', 'd-ref', NULL, '2026-12-01T00:01:00Z', 'ok', '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_shards(bundle_id, part, shard, keys) VALUES ('b-ref', 'hot', 0, 5)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_ip_shards(bundle_id, ip_shard, runs) VALUES ('b-ref', 'v4/10', 1)",
            [],
        )
        .unwrap();

        // 4. Legacy unowned `c3df720` row (`state.incarnation == None`): stays unowned & gated.
        conn.execute(
            "INSERT INTO bundles(id, \"purpose\", incarnation) VALUES ('b-legacy', 'block', 160)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_builds(bundle_id, definition_hash, head_id, built_at, status, state_json)
             VALUES ('b-legacy', 'd-same', 'h-legacy', '2026-12-01T00:01:00Z', 'ok', '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_versions(bundle_id, head_id, definition_json)
             VALUES ('b-legacy', 'h-legacy', '{\"purpose\":\"block\",\"members\":[]}'),
                    ('b-legacy', 'h-held', '{\"purpose\":\"block\",\"members\":[]}'),
                    ('b-legacy', 'h-wrong-purpose', '{\"purpose\":\"allow\",\"members\":[]}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_shards(bundle_id, part, shard, keys, overlay_bytes) VALUES ('b-legacy', 'hot', 0, 5, 128)",
            [],
        )
        .unwrap();

        let edge_bundles: HashSet<String> = ["b-owned", "b-scope", "b-legacy"]
            .into_iter()
            .map(String::from)
            .collect();
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(retire_headless_orphans(&tx, &edge_bundles).unwrap(), 1);
            tx.commit().unwrap();
        }

        // Headless orphan shards cleared; DNS lookup_scope and owned block shards preserved.
        assert!(shard_rows(&conn, "b-ref").unwrap().is_empty());
        assert!(ip_shard_rows(&conn, "b-ref").unwrap().is_empty());
        assert_eq!(shard_rows(&conn, "b-scope").unwrap().len(), 1);
        assert_eq!(shard_rows(&conn, "b-owned").unwrap().len(), 1);
        assert_eq!(ip_shard_rows(&conn, "b-owned").unwrap().len(), 1);

        // Legacy unowned rows stay unowned (no synthetic owner).
        assert_eq!(build_state(&conn, "b-legacy").unwrap().unwrap().incarnation, None);
        assert_eq!(build_state(&conn, "b-ref").unwrap().unwrap().incarnation, None);

        // `row_matches_incarnation` rejects `None` live incarnation (e.g. deletion race) and unowned rows.
        let owned_st = build_state(&conn, "b-owned").unwrap().unwrap();
        let legacy_st = build_state(&conn, "b-legacy").unwrap().unwrap();
        assert!(row_matches_incarnation(&owned_st, Some(100)));
        assert!(!row_matches_incarnation(&owned_st, None));
        assert!(!row_matches_incarnation(&legacy_st, Some(160)));
        assert!(!row_matches_incarnation(&legacy_st, None));

        // `current_heads`, `current_head`, and `overlay_parts` expose ONLY durably owned live rows.
        let heads = current_heads(&conn).unwrap();
        assert_eq!(
            heads,
            BTreeMap::from([
                ("b-owned".into(), "h-owned".into()),
                ("b-scope".into(), "h-scope".into()),
            ])
        );
        assert_eq!(current_head(&conn, "b-legacy").unwrap(), None);
        let check_ids = [
            "b-owned".to_string(),
            "b-scope".to_string(),
            "b-legacy".to_string(),
        ];
        let parts = overlay_parts(&conn, check_ids.iter()).unwrap();
        assert!(parts.contains_key("b-owned"));
        assert!(parts.contains_key("b-scope"));
        assert!(!parts.contains_key("b-legacy"));

        // Accepting Build now on owned `b-owned` preserves its valid head and shards.
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(accept_build_request(&tx, "b-owned").unwrap(), Some((100, 1)));
            tx.commit().unwrap();
        }
        assert_eq!(
            build_row(&conn, "b-owned").unwrap().unwrap().head_id.as_deref(),
            Some("h-owned")
        );
        assert_eq!(shard_rows(&conn, "b-owned").unwrap().len(), 1);

        // Pre-upgrade continuity preserves BOTH the current pre-upgrade head (`h-legacy`) and an
        // older budget-held head (`h-held`) still in `bundle_versions` with matching purpose,
        // while rejecting heads with incompatible purpose (`h-wrong-purpose`).
        let legacy_named = vec![
            ("b-legacy".into(), "h-legacy".into()),
            ("b-legacy".into(), "h-held".into()),
            ("b-legacy".into(), "h-wrong-purpose".into()),
            ("b-legacy".into(), "h-pruned".into()),
        ];
        assert_eq!(
            legacy_continuity_heads(&conn, &legacy_named).unwrap(),
            BTreeMap::from([(
                "b-legacy".into(),
                BTreeSet::from(["h-held".into(), "h-legacy".into()]),
            )])
        );

        // Unowned legacy rows: test each writer (`accept_build_request`, `record_config_change`,
        // and `record_failure_attempt`) independently against its own unstamped fixture. Each
        // first takeover resets `head_id` and shards, preserves live-incarnation-owned
        // `tier_dry_runs` rows while purging unowned ones, and initializes `legacy_continuity`
        // so restored pre-upgrade heads stay protected until an owned head commits.
        let seed_unstamped = |conn: &Connection, id: &str, inc: i64, owned_dry_run: bool| {
            conn.execute(
                "INSERT INTO bundles(id, \"purpose\", incarnation) VALUES (?1, 'block', ?2)",
                params![id, inc],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO bundle_builds(bundle_id, definition_hash, head_id, built_at, status, state_json)
                 VALUES (?1, 'd-same', 'h-legacy', '2026-12-01T00:01:00Z', 'ok', '{}')",
                [id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO bundle_versions(bundle_id, head_id, definition_json)
                 VALUES (?1, 'h-legacy', '{\"purpose\":\"block\",\"members\":[]}'),
                        (?1, 'h-held', '{\"purpose\":\"block\",\"members\":[]}')",
                [id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO bundle_shards(bundle_id, part, shard, keys, overlay_bytes) VALUES (?1, 'hot', 0, 5, 128)",
                [id],
            )
            .unwrap();
            let detail = if owned_dry_run {
                format!(
                    "{{\"_picket_owner\":{{\"incarnation\":{inc},\"proposal_seq\":0,\"token\":\"t-{inc}\"}}}}"
                )
            } else {
                "{}".into()
            };
            conn.execute(
                "INSERT INTO tier_dry_runs(bundle_id, definition_hash, proposed_json, status, started_at, detail_json)
                 VALUES (?1, 'd-same', '{\"cold\":[]}', 'ok', '2026-12-06T00:00:00Z', ?2)",
                params![id, detail],
            )
            .unwrap();
        };
        let dry_run_exists = |conn: &Connection, id: &str| -> bool {
            conn.query_row("SELECT 1 FROM tier_dry_runs WHERE bundle_id = ?1", [id], |_| {
                Ok(())
            })
            .optional()
            .unwrap()
            .is_some()
        };

        // Case A: `accept_build_request` takes over `b-legacy` with a live-owned `tier_dry_runs` row.
        conn.execute(
            "INSERT INTO tier_dry_runs(bundle_id, definition_hash, proposed_json, status, started_at, detail_json)
             VALUES ('b-legacy', 'd-same', '{\"cold\":[]}', 'ok', '2026-12-06T00:00:00Z', '{\"_picket_owner\":{\"incarnation\":160,\"proposal_seq\":0,\"token\":\"t-160\"}}')",
            [],
        )
        .unwrap();
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(accept_build_request(&tx, "b-legacy").unwrap(), Some((160, 1)));
            tx.commit().unwrap();
        }
        let build_now_row = build_row(&conn, "b-legacy").unwrap().unwrap();
        assert_eq!(build_now_row.status, "never");
        assert_eq!(build_now_row.head_id, None);
        assert_eq!(build_now_row.state.incarnation, Some(160));
        assert!(build_now_row.state.legacy_continuity);
        assert!(shard_rows(&conn, "b-legacy").unwrap().is_empty());
        assert!(
            dry_run_exists(&conn, "b-legacy"),
            "accept_build_request takeover must preserve a dry run owned by the live incarnation"
        );
        assert_eq!(
            legacy_continuity_heads(&conn, &legacy_named).unwrap(),
            BTreeMap::from([(
                "b-legacy".into(),
                BTreeSet::from(["h-held".into(), "h-legacy".into()]),
            )]),
            "legacy continuity survives Build now takeover"
        );

        // Case B: `record_config_change` takes over its own unstamped fixture (`b-legacy-cfg`)
        // while preserving a live-owned dry run and purging an unowned one (`b-legacy-cfg-stale`).
        seed_unstamped(&conn, "b-legacy-cfg", 162, true);
        seed_unstamped(&conn, "b-legacy-cfg-stale", 163, false);
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(record_config_change(&tx, "b-legacy-cfg").unwrap(), Some((162, 1)));
            assert_eq!(
                record_config_change(&tx, "b-legacy-cfg-stale").unwrap(),
                Some((163, 1))
            );
            tx.commit().unwrap();
        }
        let cfg_row = build_row(&conn, "b-legacy-cfg").unwrap().unwrap();
        assert_eq!(cfg_row.status, "never");
        assert_eq!(cfg_row.head_id, None);
        assert_eq!(cfg_row.state.incarnation, Some(162));
        assert!(cfg_row.state.legacy_continuity);
        assert!(shard_rows(&conn, "b-legacy-cfg").unwrap().is_empty());
        assert!(
            dry_run_exists(&conn, "b-legacy-cfg"),
            "record_config_change takeover must preserve live-owned dry run"
        );
        assert!(
            !dry_run_exists(&conn, "b-legacy-cfg-stale"),
            "record_config_change takeover must purge unowned dry run"
        );
        assert_eq!(
            legacy_continuity_heads(
                &conn,
                &[
                    ("b-legacy-cfg".into(), "h-legacy".into()),
                    ("b-legacy-cfg".into(), "h-held".into()),
                ]
            )
            .unwrap(),
            BTreeMap::from([(
                "b-legacy-cfg".into(),
                BTreeSet::from(["h-held".into(), "h-legacy".into()]),
            )]),
            "legacy continuity survives independent config save takeover"
        );

        // Case C: `record_failure_attempt` takes over its own unstamped fixture (`b-legacy-fail`)
        // while preserving a live-owned dry run and purging an unowned one (`b-legacy-fail-stale`).
        seed_unstamped(&conn, "b-legacy-fail", 164, true);
        seed_unstamped(&conn, "b-legacy-fail-stale", 165, false);
        {
            let tx = conn.transaction().unwrap();
            assert!(
                record_failure_attempt(
                    &tx,
                    "b-legacy-fail",
                    "startup fail",
                    "2026-12-06T00:00:00Z",
                    Some(164),
                    Some("d1".into()),
                    Some("d1".into()),
                    Some(1),
                    Some(1),
                    Some(50),
                )
                .unwrap()
                .is_some()
            );
            assert!(
                record_failure_attempt(
                    &tx,
                    "b-legacy-fail-stale",
                    "startup fail",
                    "2026-12-06T00:00:00Z",
                    Some(165),
                    Some("d1".into()),
                    Some("d1".into()),
                    Some(1),
                    Some(1),
                    Some(50),
                )
                .unwrap()
                .is_some()
            );
            tx.commit().unwrap();
        }
        let fail_row = build_row(&conn, "b-legacy-fail").unwrap().unwrap();
        assert_eq!(fail_row.status, "failed");
        assert_eq!(fail_row.head_id, None);
        assert_eq!(fail_row.state.incarnation, Some(164));
        assert!(fail_row.state.legacy_continuity);
        assert!(shard_rows(&conn, "b-legacy-fail").unwrap().is_empty());
        assert!(
            dry_run_exists(&conn, "b-legacy-fail"),
            "record_failure_attempt takeover must preserve live-owned dry run"
        );
        assert!(
            !dry_run_exists(&conn, "b-legacy-fail-stale"),
            "record_failure_attempt takeover must purge unowned dry run"
        );
        assert_eq!(
            legacy_continuity_heads(
                &conn,
                &[
                    ("b-legacy-fail".into(), "h-legacy".into()),
                    ("b-legacy-fail".into(), "h-held".into()),
                ]
            )
            .unwrap(),
            BTreeMap::from([(
                "b-legacy-fail".into(),
                BTreeSet::from(["h-held".into(), "h-legacy".into()]),
            )]),
            "legacy continuity survives independent failed rebuild takeover"
        );

        // Delete sealing clears `legacy_continuity` and stamps the deleting incarnation so a
        // recreated bundle with the same id never inherits the predecessor's continuity.
        {
            let tx = conn.transaction().unwrap();
            seal_incarnation_before_delete(&tx, "b-legacy").unwrap();
            tx.commit().unwrap();
        }
        assert!(!build_state(&conn, "b-legacy").unwrap().unwrap().legacy_continuity);
        conn.execute("UPDATE bundles SET incarnation = 161 WHERE id = 'b-legacy'", [])
            .unwrap();
        assert!(
            legacy_continuity_heads(&conn, &legacy_named).unwrap().is_empty(),
            "recreated incarnation must never inherit sealed legacy continuity"
        );
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(accept_build_request(&tx, "b-legacy").unwrap(), Some((161, 1)));
            tx.commit().unwrap();
        }
        assert!(!build_state(&conn, "b-legacy").unwrap().unwrap().legacy_continuity);

        // Delete sealing stamps the real deleting incarnation (`100`) without fabricating owners.
        conn.execute(
            "UPDATE bundle_builds SET state_json = '{}' WHERE bundle_id = 'b-owned'",
            [],
        )
        .unwrap();
        {
            let tx = conn.transaction().unwrap();
            seal_incarnation_before_delete(&tx, "b-owned").unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            build_state(&conn, "b-owned").unwrap().unwrap().incarnation,
            Some(100)
        );
    }
}
