//! The compiler's tables (storage.md §3): `bundle_builds` (each bundle's build state),
//! `bundle_shards` / `bundle_ip_shards` (per-shard bookkeeping), `bundle_versions`, and the
//! emptying of a build's work tables. The compiled keys and address runs, and a build's work on
//! them, are the key set's ([`super::keyset`]).

use std::collections::{BTreeMap, HashSet};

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
}

/// True when `st` is owned by `live_inc`. An unowned legacy row without `incarnation` does not
/// match a known live incarnation (startup recovery backfills valid base rows before serving).
pub fn row_matches_incarnation(st: &BuildState, live_inc: Option<i64>) -> bool {
    live_inc.is_none_or(|live| st.incarnation == Some(live))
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

/// Backfills missing `state.incarnation` on valid pre-upgrade (`c3df720`) `bundle_builds` rows at
/// startup, binding each live bundle's existing build state to its current `bundles.incarnation`
/// ONLY when:
/// - the bundle's edge-bundle shape (`edge_bundles.contains(id)`, from `Spec::has_edge_bundle`)
///   matches `head_id.is_some()` (so surviving DNS `lookup_scope` bundles keep their head while
///   headless `reference` / browser-only bundles do not), and
/// - `config_changes` retains lifecycle evidence proving this build committed for the current
///   incarnation (a retained `"create"` record for `id` with no later `"delete"`, and `built_at`
///   at/after creation — strictly after when any `"delete"` or earlier `"create"` exists).
///
/// Ambiguous legacy rows (pruned/missing journal history, pre-upgrade delete/recreate whose
/// replacement has not rebuilt yet, failed rows, or edge-shape mismatches) are left unowned so
/// `derive_pending` rebuilds them cleanly even when `definition_hash` is identical.
///
/// For verified headless bundles, any orphan `bundle_shards` / `bundle_ip_shards` rows are cleared
/// atomically in the same transaction.
pub fn backfill_missing_incarnations(
    tx: &Transaction<'_>,
    edge_bundles: &HashSet<String>,
) -> rusqlite::Result<usize> {
    struct Candidate {
        id: String,
        inc: i64,
        status: String,
        head_id: Option<String>,
        built_at: Option<String>,
        state_json: Option<String>,
    }
    let mut st = tx.prepare(
        "SELECT b.id, b.incarnation, bb.status, bb.head_id, bb.built_at, bb.state_json
         FROM bundles b
         JOIN bundle_builds bb ON bb.bundle_id = b.id",
    )?;
    let candidates: Vec<Candidate> = st
        .query_map([], |r| {
            Ok(Candidate {
                id: r.get(0)?,
                inc: r.get(1)?,
                status: r.get(2)?,
                head_id: r.get(3)?,
                built_at: r.get(4)?,
                state_json: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(st);

    let mut journal_st = tx.prepare_cached(
        "SELECT id, at, json_extract(diff_json, '$.op')
         FROM config_changes
         WHERE entity = 'bundle' AND entity_id = ?1
         ORDER BY id ASC",
    )?;
    let mut upd = tx.prepare_cached("UPDATE bundle_builds SET state_json = ?2 WHERE bundle_id = ?1")?;
    let mut clear_shards = tx.prepare_cached("DELETE FROM bundle_shards WHERE bundle_id = ?1")?;
    let mut clear_ip_shards = tx.prepare_cached("DELETE FROM bundle_ip_shards WHERE bundle_id = ?1")?;

    let mut updated = 0usize;
    for Candidate {
        id,
        inc,
        status,
        head_id,
        built_at,
        state_json,
    } in candidates
    {
        let mut state: BuildState = state_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        if state.incarnation.is_some() {
            continue;
        }
        let expects_edge = edge_bundles.contains(&id);
        if status != "ok" || expects_edge != head_id.is_some() {
            continue;
        }
        let Some(built_ts) = built_at.as_deref().and_then(crate::util::parse_ts) else {
            continue;
        };

        let mut create_count = 0usize;
        let mut delete_count = 0usize;
        let mut last_create: Option<(i64, jiff::Timestamp)> = None;
        let mut last_delete_id: Option<i64> = None;
        let mut rows = journal_st.query([&id])?;
        while let Some(r) = rows.next()? {
            let row_id: i64 = r.get(0)?;
            let at: String = r.get(1)?;
            let op: Option<String> = r.get(2)?;
            match op.as_deref() {
                Some("create") => {
                    create_count += 1;
                    if let Some(ts) = crate::util::parse_ts(&at) {
                        last_create = Some((row_id, ts));
                    } else {
                        last_create = None;
                    }
                }
                Some("delete") => {
                    delete_count += 1;
                    last_delete_id = Some(row_id);
                }
                _ => {}
            }
        }
        drop(rows);

        let Some((create_id, create_ts)) = last_create else {
            continue;
        };
        if last_delete_id.is_some_and(|del_id| del_id > create_id) {
            continue;
        }
        let proven = if delete_count == 0 && create_count == 1 {
            built_ts >= create_ts
        } else {
            built_ts > create_ts
        };
        if !proven {
            continue;
        }

        state.incarnation = Some(inc);
        let encoded = serde_json::to_string(&state).unwrap_or_else(|_| "{}".into());
        upd.execute(params![&id, encoded])?;
        if !expects_edge {
            clear_shards.execute([&id])?;
            clear_ip_shards.execute([&id])?;
        }
        updated += 1;
    }
    Ok(updated)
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
    if st.incarnation.is_none() {
        st.incarnation = Some(old_inc);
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
    let existing = build_state(tx, bundle)?;
    let is_new_row = existing.is_none();
    let mut st = existing.unwrap_or_default();
    let reset = reset_if_stale_incarnation(&mut st, inc, !is_new_row);
    st.next_request_id = st.next_request_id.saturating_add(1);
    let seq = st.next_request_id;
    let state_s = serde_json::to_string(&st).unwrap_or_else(|_| "{}".into());
    if reset || is_new_row {
        tx.execute("DELETE FROM bundle_shards WHERE bundle_id = ?1", [bundle])?;
        tx.execute("DELETE FROM bundle_ip_shards WHERE bundle_id = ?1", [bundle])?;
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
    Ok(Some((inc, seq)))
}

/// Records a failed build: the previous version stays (bundles.md §2; core.md §9
/// `bundle_build_failed`).
pub fn record_failure(tx: &Transaction<'_>, bundle: &str, error: &str, now: &str) -> rusqlite::Result<()> {
    let _ = record_failure_attempt(tx, bundle, error, now, None, None, None, None, None)?;
    Ok(())
}

/// Records a failed build attempt together with its durable attempt count, effective and saved
/// definition hashes, and explicit `Build now` request outcomes.
///
/// Returns `Ok(None)` without mutating `bundle_builds` when `expected_incarnation` does not
/// match the bundle's live incarnation (a stale in-flight failure after delete or recreate).
/// Otherwise returns `Ok(Some(has_more_pending))` where `has_more_pending` is true if newer
/// explicit `Build now` requests arrived during this attempt.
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
    target_request_seq: Option<u64>,
    duration_ms: Option<u64>,
) -> rusqlite::Result<Option<bool>> {
    let current_inc = incarnation(tx, bundle)?;
    if let Some(expected) = expected_incarnation
        && current_inc != Some(expected)
    {
        return Ok(None);
    }
    let existing = build_state(tx, bundle)?;
    let is_new_row = existing.is_none();
    let mut st = existing.unwrap_or_default();
    let reset = current_inc.is_some_and(|inc| reset_if_stale_incarnation(&mut st, inc, !is_new_row));
    st.attempt = st.attempt.saturating_add(1);
    st.attempt_definition_hash = definition_hash;
    st.attempt_saved_definition_hash = saved_definition_hash;
    if let (Some(inc), Some(target_seq)) = (current_inc, target_request_seq) {
        apply_request_outcome(&mut st, inc, target_seq, "failed", duration_ms);
    }
    let has_more_pending = current_inc.is_some() && st.next_request_id > st.served_request_id;
    let state_s = serde_json::to_string(&st).unwrap_or_else(|_| "{}".into());
    if reset || is_new_row {
        tx.execute("DELETE FROM bundle_shards WHERE bundle_id = ?1", [bundle])?;
        tx.execute("DELETE FROM bundle_ip_shards WHERE bundle_id = ?1", [bundle])?;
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
    Ok(Some(has_more_pending))
}

/// Records an up-to-date check attempt durably in `state_json` for the live incarnation.
pub fn record_up_to_date(
    tx: &Transaction<'_>,
    bundle: &str,
    expected_incarnation: i64,
    definition_hash: &str,
    saved_definition_hash: &str,
    target_request_seq: Option<u64>,
    duration_ms: Option<u64>,
) -> rusqlite::Result<()> {
    if incarnation(tx, bundle)? != Some(expected_incarnation) {
        return Ok(());
    }
    let existing = build_state(tx, bundle)?;
    let existed = existing.is_some();
    let mut st = existing.unwrap_or_default();
    let _ = reset_if_stale_incarnation(&mut st, expected_incarnation, existed);
    st.attempt = st.attempt.saturating_add(1);
    st.attempt_definition_hash = Some(definition_hash.to_string());
    st.attempt_saved_definition_hash = Some(saved_definition_hash.to_string());
    if let Some(target_seq) = target_request_seq {
        apply_request_outcome(&mut st, expected_incarnation, target_seq, "ok", duration_ms);
    }
    let state_s = serde_json::to_string(&st).unwrap_or_else(|_| "{}".into());
    tx.execute(
        "UPDATE bundle_builds SET state_json = ?2 WHERE bundle_id = ?1",
        params![bundle, state_s],
    )?;
    Ok(())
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

/// Every live bundle's current head (`bundle_builds.head_id`), scoped to its current
/// `bundles.incarnation`: what core names for each bundle before per-edge budgets (bundles.md §7).
pub fn current_heads(c: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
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
        if row_matches_incarnation(&state, Some(live_inc)) {
            out.insert(id, head_id);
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
             );",
        )
        .unwrap();
        conn.execute("INSERT INTO bundles(id, incarnation) VALUES ('b', 100)", [])
            .unwrap();

        // Coalesced requests [1..=2] fail in attempt 1 while seq 3 arrives mid-flight (`has_more_pending = true`);
        // separate request [3..=3] then succeeds in attempt 2.
        let tx = conn.transaction().unwrap();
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
                Some(2),
                Some(1234),
            )
            .unwrap(),
            Some(true),
            "seq 3 arrived after attempt 1's watermark"
        );
        record_up_to_date(&tx, "b", 100, "eff1", "saved1", Some(3), Some(567)).unwrap();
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

        // Committing `accept_build_request` on incarnation 200 resets state and clears old shards atomically.
        let tx = conn.transaction().unwrap();
        assert_eq!(accept_build_request(&tx, "b").unwrap(), Some((200, 1)));
        // A stale in-flight failure from incarnation 100 must be rejected without mutating 200.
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
                Some(999),
            )
            .unwrap(),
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
    fn legacy_base_rows_backfill_safely_and_unowned_rows_conservatively_reset() {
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
             CREATE TABLE config_changes (
                 id INTEGER PRIMARY KEY,
                 at TEXT NOT NULL,
                 entity TEXT NOT NULL,
                 entity_id TEXT NOT NULL,
                 diff_json TEXT NOT NULL
             );",
        )
        .unwrap();

        // 1. Valid pre-upgrade base row with retained lifecycle evidence (created T1, built T2 >= T1).
        conn.execute(
            "INSERT INTO bundles(id, \"purpose\", incarnation) VALUES ('b-valid', 'block', 100)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO config_changes(at, entity, entity_id, diff_json)
             VALUES ('2026-12-01T00:00:00Z', 'bundle', 'b-valid', '{\"op\":\"create\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_builds(bundle_id, definition_hash, head_id, built_at, status, state_json)
             VALUES ('b-valid', 'd1', 'h-valid', '2026-12-01T00:01:00Z', 'ok', '{\"patterns_digest\":\"p1\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_versions(bundle_id, head_id) VALUES ('b-valid', 'h-valid')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_shards(bundle_id, part, shard, keys, overlay_bytes) VALUES ('b-valid', 'hot', 0, 10, 64)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_ip_shards(bundle_id, ip_shard, runs, overlay_bytes) VALUES ('b-valid', 'v4/10', 2, 32)",
            [],
        )
        .unwrap();

        // 2. Surviving DNS `lookup_scope` bundle (in `edge_bundles`, carries legitimate edge head).
        conn.execute(
            "INSERT INTO bundles(id, \"purpose\", incarnation) VALUES ('b-scope', 'lookup_scope', 120)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO config_changes(at, entity, entity_id, diff_json)
             VALUES ('2026-12-01T00:00:00Z', 'bundle', 'b-scope', '{\"op\":\"create\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_builds(bundle_id, definition_hash, head_id, built_at, status, state_json)
             VALUES ('b-scope', 'd-scope', 'h-scope', '2026-12-01T00:01:00Z', 'ok', '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_versions(bundle_id, head_id) VALUES ('b-scope', 'h-scope')",
            [],
        )
        .unwrap();

        // 3. Valid headless `reference` bundle with retained lifecycle evidence AND orphan shards:
        //    backfill binds it and atomically clears its orphan domain/IP shards.
        conn.execute(
            "INSERT INTO bundles(id, \"purpose\", incarnation) VALUES ('b-ref-ok', 'reference', 140)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO config_changes(at, entity, entity_id, diff_json)
             VALUES ('2026-12-01T00:00:00Z', 'bundle', 'b-ref-ok', '{\"op\":\"create\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_builds(bundle_id, definition_hash, head_id, built_at, status, state_json)
             VALUES ('b-ref-ok', 'd-ref', NULL, '2026-12-01T00:01:00Z', 'ok', '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_shards(bundle_id, part, shard, keys) VALUES ('b-ref-ok', 'hot', 0, 5)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_ip_shards(bundle_id, ip_shard, runs) VALUES ('b-ref-ok', 'v4/10', 1)",
            [],
        )
        .unwrap();

        // 4. Pre-upgrade delete+recreate (built at T2, deleted at T3, recreated at T4): MUST NOT backfill.
        conn.execute(
            "INSERT INTO bundles(id, \"purpose\", incarnation) VALUES ('b-recreated', 'block', 160)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO config_changes(at, entity, entity_id, diff_json) VALUES
             ('2026-12-01T00:00:00Z', 'bundle', 'b-recreated', '{\"op\":\"create\"}'),
             ('2026-12-01T00:02:00Z', 'bundle', 'b-recreated', '{\"op\":\"delete\"}'),
             ('2026-12-01T00:03:00Z', 'bundle', 'b-recreated', '{\"op\":\"create\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_builds(bundle_id, definition_hash, head_id, built_at, status, state_json)
             VALUES ('b-recreated', 'd-same', 'h-old-rec', '2026-12-01T00:01:00Z', 'ok', '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_versions(bundle_id, head_id) VALUES ('b-recreated', 'h-old-rec')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_shards(bundle_id, part, shard, keys, overlay_bytes) VALUES ('b-recreated', 'hot', 0, 5, 128)",
            [],
        )
        .unwrap();

        // 5. Ambiguous / pruned lifecycle evidence (no `config_changes` create row): MUST NOT backfill.
        conn.execute(
            "INSERT INTO bundles(id, \"purpose\", incarnation) VALUES ('b-pruned', 'block', 180)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_builds(bundle_id, definition_hash, head_id, built_at, status, state_json)
             VALUES ('b-pruned', 'd-pruned', 'h-pruned', '2026-12-01T00:01:00Z', 'ok', '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_versions(bundle_id, head_id) VALUES ('b-pruned', 'h-pruned')",
            [],
        )
        .unwrap();

        // 6. Headless reference bundle with a mismatched pre-upgrade edge head_id: MUST NOT backfill.
        conn.execute(
            "INSERT INTO bundles(id, \"purpose\", incarnation) VALUES ('b-ref-bad', 'reference', 150)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO config_changes(at, entity, entity_id, diff_json)
             VALUES ('2026-12-01T00:00:00Z', 'bundle', 'b-ref-bad', '{\"op\":\"create\"}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_builds(bundle_id, definition_hash, head_id, built_at, status, state_json)
             VALUES ('b-ref-bad', 'd-old', 'h-stale', '2026-12-01T00:01:00Z', 'ok', '{}')",
            [],
        )
        .unwrap();

        let edge_bundles: HashSet<String> = ["b-valid", "b-scope", "b-recreated", "b-pruned"]
            .into_iter()
            .map(String::from)
            .collect();
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(backfill_missing_incarnations(&tx, &edge_bundles).unwrap(), 3);
            tx.commit().unwrap();
        }

        // Valid block + surviving DNS lookup_scope + valid headless reference backfilled cleanly.
        let valid_row = build_row(&conn, "b-valid").unwrap().unwrap();
        assert_eq!(valid_row.head_id.as_deref(), Some("h-valid"));
        assert_eq!(valid_row.state.incarnation, Some(100));
        assert_eq!(valid_row.state.patterns_digest.as_deref(), Some("p1"));
        assert_eq!(shard_rows(&conn, "b-valid").unwrap().len(), 1);
        assert_eq!(ip_shard_rows(&conn, "b-valid").unwrap().len(), 1);

        let scope_row = build_row(&conn, "b-scope").unwrap().unwrap();
        assert_eq!(scope_row.head_id.as_deref(), Some("h-scope"));
        assert_eq!(scope_row.state.incarnation, Some(120));

        let ref_ok_row = build_row(&conn, "b-ref-ok").unwrap().unwrap();
        assert_eq!(ref_ok_row.state.incarnation, Some(140));
        assert!(shard_rows(&conn, "b-ref-ok").unwrap().is_empty());
        assert!(ip_shard_rows(&conn, "b-ref-ok").unwrap().is_empty());

        // Recreated, pruned/ambiguous, and shape-mismatched rows stay unowned (not backfilled).
        assert_eq!(
            build_state(&conn, "b-recreated").unwrap().unwrap().incarnation,
            None
        );
        assert_eq!(build_state(&conn, "b-pruned").unwrap().unwrap().incarnation, None);
        assert_eq!(
            build_state(&conn, "b-ref-bad").unwrap().unwrap().incarnation,
            None
        );

        // `current_heads`, `current_head`, and `overlay_parts` expose ONLY live-incarnation rows.
        let heads = current_heads(&conn).unwrap();
        assert_eq!(
            heads,
            BTreeMap::from([
                ("b-scope".into(), "h-scope".into()),
                ("b-valid".into(), "h-valid".into()),
            ])
        );
        assert_eq!(current_head(&conn, "b-recreated").unwrap(), None);
        assert_eq!(current_head(&conn, "b-pruned").unwrap(), None);
        let check_ids = ["b-valid".to_string(), "b-recreated".to_string()];
        let parts = overlay_parts(&conn, check_ids.iter()).unwrap();
        assert!(parts.contains_key("b-valid"));
        assert!(!parts.contains_key("b-recreated"));

        // Accepting a Build now on backfilled `b-valid` preserves its valid head and shards.
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(accept_build_request(&tx, "b-valid").unwrap(), Some((100, 1)));
            tx.commit().unwrap();
        }
        assert_eq!(
            build_row(&conn, "b-valid").unwrap().unwrap().head_id.as_deref(),
            Some("h-valid")
        );
        assert_eq!(shard_rows(&conn, "b-valid").unwrap().len(), 1);

        // Unowned legacy row (`b-recreated`): accepting a Build now conservatively resets the
        // stale head and shards rather than stamping `160` onto them.
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(accept_build_request(&tx, "b-recreated").unwrap(), Some((160, 1)));
            tx.commit().unwrap();
        }
        let rec_row = build_row(&conn, "b-recreated").unwrap().unwrap();
        assert_eq!(rec_row.status, "never");
        assert_eq!(rec_row.head_id, None);
        assert_eq!(rec_row.state.incarnation, Some(160));
        assert!(shard_rows(&conn, "b-recreated").unwrap().is_empty());

        // Delete sealing stamps the real deleting incarnation (`100`) without fabricating owners.
        conn.execute(
            "UPDATE bundle_builds SET state_json = '{}' WHERE bundle_id = 'b-valid'",
            [],
        )
        .unwrap();
        {
            let tx = conn.transaction().unwrap();
            seal_incarnation_before_delete(&tx, "b-valid").unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            build_state(&conn, "b-valid").unwrap().unwrap().incarnation,
            Some(100)
        );
    }
}
