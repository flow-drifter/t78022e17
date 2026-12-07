//! Activation transition replay check (#153 §4, step 6b).
//!
//! Core checks every activation window by replaying the window's queries from the activating
//! edge against the attempt's previous complete revision `O` and target revision `T` (and any
//! leftover revisions for `after_degraded` and `start_from_disk` windows). It gets every query the
//! edge served during the attempt whatever the profile's `query_log` keeps (decision record 0043):
//!
//! - **Windows** live in `activation_windows` in `core.db`, driven by edge boundary events
//!   (`activation_started`, `activation_completed`, `activation_failed`, `activation_reverted`,
//!   `activation_unstaged` with `reason = "start_from_disk"`) and new boots (`edge_boots`).
//! - **Selection** matches query records by `(edge_id, attempt_id)` across retained log
//!   partitions, so held queries logged in the next window's seq range and spooled/late logs after
//!   a restart still land in their own attempt. Each partition has two sources: its `events`
//!   (records the query log keeps; cursor key the hour) and its
//!   [`super::partition::TRANSITION_ONLY`] table (records it doesn't, `transition_only` on the
//!   wire; cursor key the hour with [`TRANSITION_KEY_SUFFIX`]).
//! - **Transition-only records** are read by nothing but this check: not the query log, device
//!   views, trials, search or an evidence rule. Ingest keeps at most
//!   [`MAX_TRANSITION_ONLY_PER_WINDOW`] per window; past it only a record's key is kept, and it is
//!   counted (`transition_only_not_kept`) and reported apart from what was checked (`not_kept`).
//!   Once a closed window is `checked` and final (its start seen, its endpoints known, so no later
//!   event can reset its scan), the rows its cursor passed are deleted: recorded in the same
//!   transaction (`transition_drop_json`) and retried until done ([`drop_pending_transition_only`]).
//!   Otherwise they go with their partition under `query_logs` retention.
//! - **Retention pins** ([`pinned_revisions`]) hold every open/pending window's `O`, `T` and
//!   leftover manifests, configs, bundle heads (`bundle_versions`, and transitively `feed_runs`)
//!   and verdict-set heads until the window is checked or its boundary and latest query age past
//!   `query_logs` retention (so a dropped close event cannot pin revisions forever). Pins release
//!   once a closed window reaches `checked`; if a late record arrives after an older non-current
//!   revision has aged past retention, replay marks the window `unavailable` rather than raising a
//!   false alert.
//! - **Results per query:**
//!   - determined and equal: nothing raised;
//!   - edge blocked while both `O` and `T` leave unblocked: operational alert
//!     `transition_false_block` (with `mixed_state` and leftover revision ids when a leftover
//!     revision explains the block);
//!   - edge allowed, rewrote or mapped when both `O` and `T` block, or answered with a rewrite
//!     neither gives: security alert `transition_false_allow`;
//!   - indeterminate: never alerted, counted separately.
//! - **Evidence:** one-shot snapshot into `alert_evidence` via [`super::evidence::Capture::snapshot_in`]
//!   (no standing `alert_evidence_rules` row).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
use ipnet::{IpNet, Ipv4Net};
use jiff::Timestamp;
use picket_api::edge_config::{
    BlockResponseType, Client, FailMode, LookupAttachment, LookupTiming, Manifest, PrivateReverse, Profile,
    ResponseChecks,
};
use picket_api::logs::{
    BundleVersion, Decision, EventRecord, LookupItem, LookupVerdict, MatchKind, Stage, Versions, event_kind,
};
use picket_bundle::page::PageReader;
use picket_bundle::verdict::{VerdictHead, VerdictKind, VerdictSet};
use picket_rules::matcher::{Outcome, host_mapping_rewrites};
use picket_rules::rewrite::{RewriteAnswer, RewriteValue};
use picket_wire::name::WireName;
use picket_wire::types::rtype;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value as JsonValue, json};

use super::attribution::{self, Env};
use super::cold;
use super::decode;
use super::evidence::Touched;
use super::record::{self, Rec};
use super::replay::{
    BundleAt, CandKey, ClientCtx, PublishedConfig, PublishedRevision, ReplayCaches, Value, load_revision,
};
use crate::alerts::{Alerts, Changes, RaiseSpec, Severity};
use crate::config::model::Model;
use crate::lookups::verdict_sets::BlobPages;
use crate::state::AppState;

/// Most windows processed in one analysis turn (bounded).
const TURN_WINDOWS: usize = 32;
/// Most records evaluated per paginated step of one window (README §2 Bounded; persisted progress
/// in `cursor_json` resumes across steps until every record in the window is exhausted).
pub const PAGE_LIMIT: usize = 2_000;
/// Most leftover object ids kept on one window (README §2 Bounded).
const MAX_LEFTOVERS: usize = 32;
/// Most verdict sets cached across transition replay turns.
const MAX_SET_CACHE: usize = 64;
/// Most hourly log partition SQLite connections held open concurrently in [`PartitionCache`].
const MAX_PARTITION_CACHE: usize = 32;
/// Most hourly log partitions scanned in one paginated window step so sparse multi-day windows
/// persist forward progress without exhausting file descriptors or stalling a turn.
const MAX_PARTITIONS_PER_PAGE: usize = 48;
/// Extra hour slack on each side of a window's time bounds when scanning log partitions (covers
/// minor clock skew, boundary alignment, and held queries that arrive ahead of their boundary).
const PARTITION_SCAN_SLACK: jiff::SignedDuration = jiff::SignedDuration::from_hours(1);
/// Initial backoff when checking one activation window fails with an unexpected error.
const WINDOW_ERROR_BACKOFF_BASE_SECS: i64 = 30;
/// Maximum backoff for a persistently failing window (15 minutes).
const WINDOW_ERROR_BACKOFF_MAX_SECS: i64 = 900;

/// Most transition-only records (decision record 0043) ingest keeps for one window, so a long or
/// stuck window can't grow without limit; past it only their keys are kept, and they are counted
/// (`activation_windows.transition_only_not_kept`) and reported apart from what was checked.
/// About a day of a busy home network's queries: an attempt normally lasts seconds.
pub const MAX_TRANSITION_ONLY_PER_WINDOW: i64 = 100_000;
/// Appended to an hour key for the cursor of that partition's transition-only rows.
pub const TRANSITION_KEY_SUFFIX: &str = "+t";

/// Window kind values stored in `activation_windows.kind`.
pub const KIND_ATTEMPT: &str = "attempt";
pub const KIND_RESUME: &str = "resume";
pub const KIND_AFTER_DEGRADED: &str = "after_degraded";
pub const KIND_START_FROM_DISK: &str = "start_from_disk";

/// Window status values stored in `activation_windows.status`.
pub const STATUS_OPEN: &str = "open";
pub const STATUS_PENDING: &str = "pending";
pub const STATUS_CHECKED: &str = "checked";
pub const STATUS_UNAVAILABLE: &str = "unavailable";

/// Revisions pinned by open or pending activation windows within the log retention window.
#[derive(Clone, Debug, Default)]
pub struct PinnedRevisions {
    pub manifests: BTreeSet<String>,
    pub configs: BTreeSet<String>,
    pub bundles: BTreeSet<(String, String)>,
    pub verdict_sets: BTreeSet<(String, String)>,
    pub boots: BTreeSet<(String, String)>,
}

/// One persisted row of `activation_windows`.
#[derive(Clone, Debug)]
struct WindowRow {
    edge_id: String,
    attempt_id: String,
    boot: String,
    kind: String,
    prev_object_id: Option<String>,
    target_object_id: Option<String>,
    leftover_objects_json: String,
    leftover_objects: Vec<String>,
    start_seq: i64,
    end_seq: Option<i64>,
    started_at: String,
    start_seen: bool,
    closed_at: Option<String>,
    first_query_at: Option<String>,
    last_query_at: Option<String>,
    close_reason: Option<String>,
    status: String,
    dirty: i64,
    cursor_json: String,
    cursor: BTreeMap<String, i64>,
    scan_hour: Option<String>,
    leftover_cursor_json: Option<String>,
    leftover_cursor: Option<BTreeMap<String, i64>>,
    leftover_unavailable: bool,
    reset_alerts: bool,
    checked_count: i64,
    determined_count: i64,
    indeterminate_count: i64,
    false_block_count: i64,
    false_allow_count: i64,
    mixed_state: bool,
    mixed_state_revisions: BTreeSet<String>,
    /// Transition-only records ingest didn't keep (`transition_only_not_kept`).
    not_kept: i64,
    /// Snapshot of `transition_counts_json` loaded at the start of the replay turn.
    transition_counts_json: String,
}

struct PinnedRow {
    edge_id: String,
    boot: String,
    prev: Option<String>,
    target: Option<String>,
    leftover_json: String,
}

fn query_pinned_window_rows(
    c: &Connection,
    log_cutoff: &str,
    inflight_json: &str,
) -> rusqlite::Result<Vec<PinnedRow>> {
    const BOUNDARY_EXPR: &str = "coalesce(closed_at, started_at)";
    const QUERY_EXPR: &str = "coalesce(last_query_at, started_at)";
    let map_row = |r: &rusqlite::Row<'_>| {
        Ok(PinnedRow {
            edge_id: r.get(0)?,
            boot: r.get(1)?,
            prev: r.get(2)?,
            target: r.get(3)?,
            leftover_json: r.get(4)?,
        })
    };
    if let Some((year, rest)) = crate::blobs::parse_negative_year_ts(log_cutoff) {
        let mut st = c.prepare_cached(&format!(
            "SELECT edge_id, boot, prev_object_id, target_object_id, leftover_objects_json
             FROM activation_windows
             WHERE (status IN ('open', 'pending')
                    AND ({} OR {} OR (first_query_at IS NOT NULL AND {})))
                OR {}
                OR EXISTS (
                    SELECT 1 FROM json_each(?3) j
                    WHERE json_extract(j.value, '$[0]') = edge_id
                      AND json_extract(j.value, '$[1]') = attempt_id
                )",
            crate::blobs::negative_year_at_or_after_sql(BOUNDARY_EXPR, "?1", "?2"),
            crate::blobs::negative_year_at_or_after_sql(QUERY_EXPR, "?1", "?2"),
            crate::blobs::negative_year_at_or_after_sql("first_query_at", "?1", "?2"),
            crate::blobs::negative_year_reversed_sql("first_query_at", "last_query_at"),
        ))?;
        st.query_map(params![year, rest, inflight_json], map_row)?
            .collect::<rusqlite::Result<_>>()
    } else {
        // Protect every unresolved reversed negative-year candidate and every attempt with an
        // in-flight ingest batch at any non-negative cutoff (including >= UNIX_EPOCH) regardless
        // of replay status until repair and ingest bounds merge complete.
        let mut st = c.prepare_cached(&format!(
            "SELECT edge_id, boot, prev_object_id, target_object_id, leftover_objects_json
             FROM activation_windows
             WHERE (status IN ('open', 'pending')
                    AND (coalesce(closed_at, started_at) >= ?1
                         OR coalesce(last_query_at, started_at) >= ?1
                         OR (first_query_at IS NOT NULL AND first_query_at >= ?1)))
                OR {}
                OR EXISTS (
                    SELECT 1 FROM json_each(?2) j
                    WHERE json_extract(j.value, '$[0]') = edge_id
                      AND json_extract(j.value, '$[1]') = attempt_id
                )",
            crate::blobs::negative_year_reversed_sql("first_query_at", "last_query_at"),
        ))?;
        st.query_map(params![log_cutoff, inflight_json], map_row)?
            .collect::<rusqlite::Result<_>>()
    }
}

fn collect_window_objects(prev: Option<String>, target: Option<String>, leftover_json: &str) -> Vec<String> {
    let mut objs = Vec::new();
    if let Some(p) = prev.filter(|s| !s.is_empty()) {
        objs.push(p);
    }
    if let Some(t) = target.filter(|s| !s.is_empty()) {
        objs.push(t);
    }
    if let Ok(extra) = serde_json::from_str::<Vec<String>>(leftover_json) {
        for id in extra.into_iter().take(MAX_LEFTOVERS) {
            if !id.is_empty() {
                objs.push(id);
            }
        }
    }
    objs
}

fn add_manifest_pins(manifest: Manifest, out: &mut PinnedRevisions) {
    if !manifest.config.is_empty() {
        out.configs.insert(manifest.config);
    }
    for (b, h) in manifest.bundles {
        out.bundles.insert((b, h));
    }
    for (p, h) in manifest.verdict_sets {
        out.verdict_sets.insert((p, h));
    }
}

/// Collects every manifest, config, bundle head, verdict-set head and boot referenced by an open
/// or pending activation window whose boundary (`closed_at`, or `started_at` while open) or
/// latest retained query has not yet passed `log_cutoff`. Open windows with no activity past
/// `log_cutoff` (e.g. a dropped close event) release their pins once logs age out. Pins also
/// release once a closed window moves to `checked` (a late record arriving after an older
/// non-current revision ages past `log_cutoff` moves the window to `unavailable` without raising
/// a false alert).
pub fn pinned_revisions(c: &Connection, log_cutoff: &str) -> rusqlite::Result<PinnedRevisions> {
    let inflight_json = serde_json::to_string(&inflight_attempts()).unwrap_or_else(|_| "[]".into());
    pinned_revisions_with_inflight(c, log_cutoff, &inflight_json)
}

/// Same as [`pinned_revisions`], using a caller-provided serialized snapshot of in-flight attempts
/// so window deletion and revision pin collection evaluate against one consistent snapshot.
pub(crate) fn pinned_revisions_with_inflight(
    c: &Connection,
    log_cutoff: &str,
    inflight_json: &str,
) -> rusqlite::Result<PinnedRevisions> {
    let mut out = PinnedRevisions::default();
    let rows = query_pinned_window_rows(c, log_cutoff, inflight_json)?;
    let mut lookup = c.prepare_cached(
        "SELECT manifest_id, body_json FROM edge_manifests
         WHERE manifest_id >= ?1 AND manifest_id < ?1 || 'g' AND edge_id = ?2
         ORDER BY pub_seq DESC LIMIT 1",
    )?;
    for row in rows {
        out.boots.insert((row.edge_id.clone(), row.boot));
        for obj in collect_window_objects(row.prev, row.target, &row.leftover_json) {
            if !is_hex_prefix(&obj) {
                continue;
            }
            let key = obj.to_ascii_lowercase();
            let found: Option<(String, String)> = lookup
                .query_row(params![key, row.edge_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            let Some((manifest_id, body)) = found else {
                continue;
            };
            out.manifests.insert(manifest_id);
            if let Ok(manifest) = serde_json::from_str::<Manifest>(&body) {
                add_manifest_pins(manifest, &mut out);
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Window lifecycle mutations (called inside ingest and hello transactions)

fn is_hex_prefix(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn event_id_field(e: &EventRecord, key: &str) -> Option<String> {
    decode::event_str(e, key)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .map(str::to_string)
}

/// Pre-upgrade lexical `min`/`max` on multi-event negative-year bounds (`first_query_at` in a
/// later negative year than `last_query_at`) could drop intermediate or later timestamps within
/// `first_query_at`'s year. These helpers recover the true `(first_query_at, last_query_at)` pair
/// from retained query-log partitions using the existing `(edge_id, attempt_id)` indexes.
#[derive(Clone, Copy)]
enum LegacyBoundsTable {
    Windows,
    QueryBounds,
}

/// Maximum retained hourly partitions opened by one step of legacy reversed-bounds repair.
const LEGACY_REPAIR_PARTITIONS_PER_STEP: usize = 16;
/// Maximum matching index entries read per `(partition, candidate, table)` probe before falling
/// back conservatively to that partition's hour bucket.
const LEGACY_REPAIR_ROWS_PER_PROBE: usize = 64;
/// Maximum total matching rows scanned across all candidates and partitions in one repair step.
const LEGACY_REPAIR_ROWS_PER_STEP: usize = 2048;

struct LegacyBoundsCandidate {
    table: LegacyBoundsTable,
    edge_id: String,
    attempt_id: String,
    stored_first: String,
    stored_last: String,
    transition_counts: BTreeMap<Timestamp, (i64, i64)>,
}

struct LegacyRepairBatch {
    candidates: Vec<LegacyBoundsCandidate>,
    bounds: Vec<(String, String)>,
    merged_counts: Vec<BTreeMap<Timestamp, (i64, i64)>>,
    /// `Some(n)` when every `transition_only` row for the candidate in that hour was read;
    /// `None` when the probe truncated at [`LEGACY_REPAIR_ROWS_PER_PROBE`] (hour bucket already folded).
    found_t_only_rows: Vec<BTreeMap<Timestamp, Option<i64>>>,
    hours: Vec<Timestamp>,
    next_hour: usize,
    next_cand: usize,
}

/// Resumable bounded state for [`repair_legacy_reversed_bounds_step`]. Candidates remain reversed
/// in `core.db` until every retained partition in the batch has been scanned, so pins stay
/// protected across intermediate retention steps and restarts.
#[derive(Default)]
pub(crate) struct LegacyRepairState {
    active: Option<LegacyRepairBatch>,
}

fn parse_transition_counts_hours(json: &str) -> BTreeMap<Timestamp, (i64, i64)> {
    let raw: BTreeMap<String, (i64, i64)> = serde_json::from_str(json).unwrap_or_default();
    let mut out: BTreeMap<Timestamp, (i64, i64)> = BTreeMap::new();
    for (key, (kept, not_kept)) in raw {
        if kept <= 0 && not_kept <= 0 {
            continue;
        }
        if let Some(hour) = super::partition::parse_hour_key(&key) {
            let entry = out.entry(hour).or_insert((0, 0));
            *entry = (entry.0.max(kept), entry.1.max(not_kept));
        }
    }
    out
}

fn fold_ts_bounds(pair: &mut (String, String), ts: &str) {
    if crate::blobs::cmp_ts(ts, &pair.0).is_lt() {
        pair.0 = ts.to_string();
    }
    if crate::blobs::cmp_ts(ts, &pair.1).is_gt() {
        pair.1 = ts.to_string();
    }
}

fn fold_hour_bucket(pair: &mut (String, String), hour: &Timestamp) {
    let hour_lo = crate::util::ts(hour);
    let hour_hi = crate::util::ts(&picket_api::time::saturating_sub(
        super::partition::hour_end(hour),
        jiff::SignedDuration::from_micros(1),
    ));
    fold_ts_bounds(pair, &hour_lo);
    fold_ts_bounds(pair, &hour_hi);
}

fn fold_partition_bucket(pair: &mut (String, String), hour: &Timestamp) {
    if *hour <= Timestamp::UNIX_EPOCH {
        let prev_sec = picket_api::time::saturating_sub(*hour, jiff::SignedDuration::from_secs(1));
        fold_ts_bounds(pair, &crate::util::ts(&prev_sec));
    }
    fold_hour_bucket(pair, hour);
}

fn legacy_candidate(
    table: LegacyBoundsTable,
    edge_id: String,
    attempt_id: String,
    stored_first: String,
    stored_last: String,
    transition_counts_json: &str,
) -> Option<LegacyBoundsCandidate> {
    let (fy, fr) = crate::blobs::parse_negative_year_ts(&stored_first)?;
    let (ly, lr) = crate::blobs::parse_negative_year_ts(&stored_last)?;
    if (fy, fr) <= (ly, lr) {
        return None;
    }
    let transition_counts = parse_transition_counts_hours(transition_counts_json);
    Some(LegacyBoundsCandidate {
        table,
        edge_id,
        attempt_id,
        stored_first,
        stored_last,
        transition_counts,
    })
}

#[derive(Clone, Copy)]
struct PartitionRepairCaps {
    events: bool,
    t_only: bool,
    t_totals: bool,
    t_seen: bool,
}

fn probe_candidate_in_partition(
    part: &super::Partition,
    hour: Timestamp,
    caps: PartitionRepairCaps,
    batch: &mut LegacyRepairBatch,
    idx: usize,
) -> Result<usize> {
    let probe_lim = i64::try_from(LEGACY_REPAIR_ROWS_PER_PROBE).unwrap_or(64);
    let cand = &batch.candidates[idx];
    let bounds = &mut batch.bounds[idx];
    let merged_counts = &mut batch.merged_counts[idx];
    let found_t_only = &mut batch.found_t_only_rows[idx];
    let mut rows_read = 0usize;
    if caps.events {
        let mut st = part.conn.prepare_cached(
            "SELECT ts FROM events
             WHERE edge_id = ?1 AND attempt_id = ?2
             LIMIT ?3",
        )?;
        let mut rows = st.query(params![cand.edge_id, cand.attempt_id, probe_lim])?;
        let mut seen = 0usize;
        while let Some(r) = rows.next()? {
            seen += 1;
            let ts: String = r.get(0)?;
            fold_ts_bounds(bounds, &ts);
        }
        rows_read += seen;
        if seen >= LEGACY_REPAIR_ROWS_PER_PROBE {
            fold_partition_bucket(bounds, &hour);
        }
    }
    let mut t_only_rows = 0usize;
    let mut t_only_truncated = false;
    if caps.t_only {
        let mut st = part.conn.prepare_cached(&format!(
            "SELECT ts FROM {}
             WHERE edge_id = ?1 AND attempt_id = ?2
             LIMIT ?3",
            super::partition::TRANSITION_ONLY
        ))?;
        let mut rows = st.query(params![cand.edge_id, cand.attempt_id, probe_lim])?;
        while let Some(r) = rows.next()? {
            t_only_rows += 1;
            let ts: String = r.get(0)?;
            fold_ts_bounds(bounds, &ts);
        }
        rows_read += t_only_rows;
        if t_only_rows >= LEGACY_REPAIR_ROWS_PER_PROBE {
            t_only_truncated = true;
            fold_partition_bucket(bounds, &hour);
            found_t_only.insert(hour, None);
        } else if t_only_rows > 0 {
            found_t_only.insert(hour, Some(i64::try_from(t_only_rows).unwrap_or(i64::MAX)));
        }
    }
    let mut totals_found = false;
    if caps.t_totals {
        rows_read += 1;
        if let Some((kept, not_kept)) = part
            .conn
            .prepare_cached(
                "SELECT kept, not_kept FROM transition_only_totals
                 WHERE edge_id = ?1 AND attempt_id = ?2",
            )?
            .query_row(params![cand.edge_id, cand.attempt_id], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })
            .optional()?
            && (kept > 0 || not_kept > 0)
        {
            totals_found = true;
            let entry = merged_counts.entry(hour).or_insert((0, 0));
            *entry = (entry.0.max(kept), entry.1.max(not_kept));
        }
    }
    // Only probe `transition_only_seen` when `transition_only_totals` did not report counts (e.g.
    // schema-6 / manually seeded tables) and no `transition_only` rows were found; an unfiltered
    // `LIMIT 1` lookup via `transition_only_seen_attempt` is O(1) regardless of kept row count.
    if caps.t_seen && !totals_found && !t_only_truncated && t_only_rows == 0 {
        rows_read += 1;
        let seen_any = part
            .conn
            .prepare_cached(
                "SELECT 1 FROM transition_only_seen INDEXED BY transition_only_seen_attempt
                 WHERE edge_id = ?1 AND attempt_id = ?2
                 LIMIT 1",
            )?
            .exists(params![cand.edge_id, cand.attempt_id])?;
        if seen_any {
            fold_partition_bucket(bounds, &hour);
        }
    }
    Ok(rows_read)
}

fn finalize_repair_batch(
    mut batch: LegacyRepairBatch,
) -> Vec<(LegacyBoundsTable, String, String, String, String)> {
    // Fold durable hourly transition-only count evidence (from `transition_counts_json` on
    // schema-6 / missing partitions and `transition_only_totals` on schema-7): keep precise row
    // timestamps when every kept row was read (`not_kept == 0` and all `kept` rows were present
    // without truncation), and conservatively expand to the hour bucket otherwise.
    for (idx, counts) in batch.merged_counts.iter().enumerate() {
        for (&hour, &(kept, not_kept)) in counts {
            if kept <= 0 && not_kept <= 0 {
                continue;
            }
            let all_kept_read = match batch.found_t_only_rows[idx].get(&hour) {
                Some(Some(found)) => *found >= kept,
                _ => false,
            };
            if not_kept > 0 || !all_kept_read {
                fold_hour_bucket(&mut batch.bounds[idx], &hour);
            }
        }
    }
    batch
        .candidates
        .into_iter()
        .zip(batch.bounds)
        .map(|(c, (lo, hi))| (c.table, c.edge_id, c.attempt_id, lo, hi))
        .collect()
}

/// Extrema of queries accepted by ingest into a still-reversed negative-year row while a
/// multi-step background repair batch may be scanning a stale partition snapshot. Stored under the
/// same `INFLIGHT_ATTEMPTS` lock so the final in-flight check, accepted-extrema read, and SQLite
/// commit clearing the reversal marker execute atomically with attempt registration and drop.
type ReversedExtremaMap = HashMap<(String, String), (String, String)>;
type InflightAttemptCounts = HashMap<(String, String), usize>;

#[derive(Default)]
struct InflightTracker {
    counts: InflightAttemptCounts,
    active_expiry_txs: usize,
    seen_during_expiry: HashSet<(String, String)>,
    reversed_accepted_extrema: ReversedExtremaMap,
}

/// Active ingest batches between starting partition writes and committing `core.db` window bounds.
/// Background repair defers clearing reversal markers, `pinned_revisions` keeps their revisions
/// pinned, and retention expiry rolls back if a batch registered after its snapshot touches a
/// deleted window or unpinned revision.
static INFLIGHT_ATTEMPTS: std::sync::LazyLock<std::sync::Mutex<InflightTracker>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(InflightTracker::default()));

pub(crate) struct ExpiryTxGuard;

impl Drop for ExpiryTxGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = INFLIGHT_ATTEMPTS.lock() {
            g.active_expiry_txs = g.active_expiry_txs.saturating_sub(1);
            if g.active_expiry_txs == 0 {
                g.seen_during_expiry.clear();
            }
        }
    }
}

pub(crate) fn begin_expiry_tx() -> (ExpiryTxGuard, Vec<(String, String)>) {
    let inflight = match INFLIGHT_ATTEMPTS.lock() {
        Ok(mut g) => {
            g.active_expiry_txs = g.active_expiry_txs.saturating_add(1);
            g.counts.keys().cloned().collect()
        }
        Err(_) => Vec::new(),
    };
    (ExpiryTxGuard, inflight)
}

fn tracker_raced(
    g: &InflightTracker,
    deleted_attempts: &[(String, String)],
    snapshot: &HashSet<(String, String)>,
    deleted_revisions: bool,
) -> bool {
    if deleted_attempts
        .iter()
        .any(|k| g.counts.contains_key(k) || g.seen_during_expiry.contains(k))
    {
        return true;
    }
    if deleted_revisions
        && (g.counts.keys().any(|k| !snapshot.contains(k))
            || g.seen_during_expiry.iter().any(|k| !snapshot.contains(k)))
    {
        return true;
    }
    false
}

/// Atomically checks for post-snapshot collisions and commits `tx` while holding the in-flight
/// tracker lock so late attempt registration cannot race between the final check and commit.
/// Returns `Ok(true)` when committed, or `Ok(false)` after rolling back `tx` on collision.
pub(crate) fn commit_expiry_tx_if_unraced(
    tx: rusqlite::Transaction<'_>,
    deleted_attempts: &[(String, String)],
    snapshot: &HashSet<(String, String)>,
    deleted_revisions: bool,
) -> rusqlite::Result<bool> {
    let Ok(g) = INFLIGHT_ATTEMPTS.lock() else {
        drop(tx);
        return Ok(false);
    };
    if tracker_raced(&g, deleted_attempts, snapshot, deleted_revisions) {
        drop(g);
        drop(tx);
        return Ok(false);
    }
    let res = tx.commit();
    drop(g);
    res?;
    Ok(true)
}

pub(crate) struct InflightAttemptGuard {
    edge: String,
    entries: Vec<(String, String, String)>,
    committed: bool,
}

impl InflightAttemptGuard {
    pub(crate) fn mark_committed(&mut self) {
        self.committed = true;
    }

    pub(crate) fn attempt_ids(&self) -> BTreeSet<String> {
        self.entries.iter().map(|(aid, _, _)| aid.clone()).collect()
    }
}

impl Drop for InflightAttemptGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = INFLIGHT_ATTEMPTS.lock() {
            for (aid, first, last) in &self.entries {
                let key = (self.edge.clone(), aid.clone());
                if let Some(n) = g.counts.get_mut(&key) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        g.counts.remove(&key);
                    }
                }
                if !self.committed {
                    record_reversed_extrema_in(&mut g.reversed_accepted_extrema, key, first, last);
                }
            }
        }
    }
}

pub(crate) fn begin_inflight_attempts(
    edge: &str,
    bounds: BTreeMap<String, (String, String)>,
) -> InflightAttemptGuard {
    let entries: Vec<(String, String, String)> = bounds
        .into_iter()
        .map(|(aid, (first, last))| (aid, first, last))
        .collect();
    if !entries.is_empty()
        && let Ok(mut g) = INFLIGHT_ATTEMPTS.lock()
    {
        for (aid, _, _) in &entries {
            let key = (edge.to_string(), aid.clone());
            *g.counts.entry(key.clone()).or_insert(0) += 1;
            if g.active_expiry_txs > 0 {
                g.seen_during_expiry.insert(key);
            }
        }
    }
    InflightAttemptGuard {
        edge: edge.to_string(),
        entries,
        committed: false,
    }
}

pub(crate) fn inflight_attempts() -> Vec<(String, String)> {
    INFLIGHT_ATTEMPTS
        .lock()
        .map(|g| g.counts.keys().cloned().collect())
        .unwrap_or_default()
}

fn record_reversed_extrema(edge: &str, attempt_id: &str, first: &str, last: &str) {
    if let Ok(mut g) = INFLIGHT_ATTEMPTS.lock() {
        record_reversed_extrema_in(
            &mut g.reversed_accepted_extrema,
            (edge.to_string(), attempt_id.to_string()),
            first,
            last,
        );
    }
}

fn record_reversed_extrema_in(map: &mut ReversedExtremaMap, key: (String, String), first: &str, last: &str) {
    map.entry(key)
        .and_modify(|(lo, hi)| {
            if crate::blobs::cmp_ts(first, lo).is_lt() {
                *lo = first.to_string();
            }
            if crate::blobs::cmp_ts(last, hi).is_gt() {
                *hi = last.to_string();
            }
        })
        .or_insert_with(|| (first.to_string(), last.to_string()));
}

fn widen_from_extrema_map(
    map: &ReversedExtremaMap,
    edge: &str,
    attempt_id: &str,
    lo: &str,
    hi: &str,
) -> (String, String, bool) {
    let mut eff_lo = lo.to_string();
    let mut eff_hi = hi.to_string();
    let Some((acc_lo, acc_hi)) = map.get(&(edge.to_string(), attempt_id.to_string())) else {
        return (eff_lo, eff_hi, false);
    };
    if crate::blobs::cmp_ts(acc_lo, &eff_lo).is_lt() {
        eff_lo = acc_lo.clone();
    }
    if crate::blobs::cmp_ts(acc_hi, &eff_hi).is_gt() {
        eff_hi = acc_hi.clone();
    }
    (eff_lo, eff_hi, true)
}

fn apply_repaired_bounds_locked(
    c: &mut Connection,
    recovered: &[(LegacyBoundsTable, String, String, String, String)],
    self_exempt: Option<&(String, BTreeSet<String>)>,
) -> Result<(bool, bool)> {
    static UPDATE_WIN_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "UPDATE activation_windows
             SET first_query_at = {},
                 last_query_at = {},
                 scan_hour = NULL,
                 dirty = dirty + 1,
                 status = CASE WHEN status IN ('checked', 'unavailable') THEN 'pending' ELSE status END
             WHERE edge_id = ?1 AND attempt_id = ?2",
            crate::blobs::ts_bounds_min_sql("first_query_at", "last_query_at", "?3"),
            crate::blobs::ts_bounds_max_sql("first_query_at", "last_query_at", "?4"),
        )
    });
    static UPDATE_BOUNDS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "UPDATE activation_query_bounds
             SET first_query_at = {},
                 last_query_at = {}
             WHERE edge_id = ?1 AND attempt_id = ?2",
            crate::blobs::ts_bounds_min_sql("first_query_at", "last_query_at", "?3"),
            crate::blobs::ts_bounds_max_sql("first_query_at", "last_query_at", "?4"),
        )
    });
    // Hold the tracker lock continuously from the final in-flight check and accepted-extrema read
    // through `tx.commit()` so a late ingest cannot register, write to a partition, and drop
    // between checking counts and clearing the reversal marker.
    let Ok(mut tracker) = INFLIGHT_ATTEMPTS.lock() else {
        return Ok((false, true));
    };
    let tx = c.transaction()?;
    let mut windows_updated = 0usize;
    let mut deferred = false;
    let mut consumed_extrema: Vec<(String, String)> = Vec::new();
    {
        let mut upd_win = tx.prepare_cached(&UPDATE_WIN_SQL)?;
        let mut upd_bounds = tx.prepare_cached(&UPDATE_BOUNDS_SQL)?;
        let mut requeue_win = tx.prepare_cached(
            "UPDATE activation_windows
             SET scan_hour = NULL,
                 dirty = dirty + 1,
                 status = CASE WHEN status IN ('checked', 'unavailable') THEN 'pending' ELSE status END
             WHERE edge_id = ?1 AND attempt_id = ?2",
        )?;
        for (table, edge_id, attempt_id, lo, hi) in recovered {
            let allowed_inflight =
                usize::from(self_exempt.is_some_and(|(e, aids)| e == edge_id && aids.contains(attempt_id)));
            let active = tracker
                .counts
                .get(&(edge_id.clone(), attempt_id.clone()))
                .copied()
                .unwrap_or(0);
            if active > allowed_inflight {
                deferred = true;
                continue;
            }
            let (eff_lo, eff_hi, had_extrema) =
                widen_from_extrema_map(&tracker.reversed_accepted_extrema, edge_id, attempt_id, lo, hi);
            if had_extrema {
                consumed_extrema.push((edge_id.clone(), attempt_id.clone()));
            }
            match table {
                LegacyBoundsTable::Windows => {
                    windows_updated += upd_win.execute(params![edge_id, attempt_id, eff_lo, eff_hi])?;
                }
                LegacyBoundsTable::QueryBounds => {
                    let bounds_rows = upd_bounds.execute(params![edge_id, attempt_id, eff_lo, eff_hi])?;
                    if bounds_rows == 0 {
                        // Pending bound moved into `activation_windows` while this batch was
                        // scanning: apply the recovered extrema directly to the destination
                        // window so its reversal marker is cleared rather than left behind.
                        windows_updated += upd_win.execute(params![edge_id, attempt_id, eff_lo, eff_hi])?;
                    } else {
                        windows_updated += requeue_win.execute(params![edge_id, attempt_id])?;
                    }
                }
            }
        }
    }
    tx.commit()?;
    for key in consumed_extrema {
        tracker.reversed_accepted_extrema.remove(&key);
    }
    drop(tracker);
    Ok((windows_updated > 0, deferred))
}

async fn commit_repaired_bounds(
    db: &crate::db::Db,
    recovered: Vec<(LegacyBoundsTable, String, String, String, String)>,
    exempt_inflight: Option<(&str, &BTreeSet<String>)>,
) -> Result<(usize, bool, bool)> {
    let count = recovered.len();
    if count == 0 {
        return Ok((0, false, false));
    }
    let self_exempt = exempt_inflight.map(|(e, aids)| (e.to_string(), aids.clone()));
    let (requeued, any_deferred) = db
        .write(move |c| apply_repaired_bounds_locked(c, &recovered, self_exempt.as_ref()))
        .await?;
    Ok((count, requeued, any_deferred))
}

fn new_repair_batch(candidates: Vec<LegacyBoundsCandidate>, hours: Vec<Timestamp>) -> LegacyRepairBatch {
    let bounds = candidates
        .iter()
        .map(|c| (c.stored_last.clone(), c.stored_first.clone()))
        .collect();
    let merged_counts = candidates.iter().map(|c| c.transition_counts.clone()).collect();
    let found_t_only_rows = vec![BTreeMap::new(); candidates.len()];
    LegacyRepairBatch {
        candidates,
        bounds,
        merged_counts,
        found_t_only_rows,
        hours,
        next_hour: 0,
        next_cand: 0,
    }
}

fn advance_repair_batch(
    store: &super::LogStore,
    batch: &mut LegacyRepairBatch,
    max_partitions: usize,
    max_rows: usize,
) -> Result<usize> {
    let mut parts_opened = 0usize;
    let mut rows_read = 0usize;
    while batch.next_hour < batch.hours.len() {
        if parts_opened >= max_partitions || rows_read >= max_rows {
            break;
        }
        let hour = batch.hours[batch.next_hour];
        let Some(part) = store.open(&hour, false)? else {
            batch.next_hour += 1;
            batch.next_cand = 0;
            continue;
        };
        parts_opened += 1;
        let caps = PartitionRepairCaps {
            events: part.has_column("events", "attempt_id"),
            t_only: part.has_table(super::partition::TRANSITION_ONLY)
                && part.has_column(super::partition::TRANSITION_ONLY, "attempt_id"),
            t_totals: part.has_table("transition_only_totals"),
            t_seen: part.has_table("transition_only_seen"),
        };
        let probe_tables = usize::from(caps.events) + usize::from(caps.t_only);
        let probe_cost = (probe_tables * LEGACY_REPAIR_ROWS_PER_PROBE
            + usize::from(caps.t_totals)
            + usize::from(caps.t_seen))
        .max(1);
        while batch.next_cand < batch.candidates.len() {
            if rows_read > 0 && rows_read.saturating_add(probe_cost) > max_rows {
                break;
            }
            let idx = batch.next_cand;
            let n = probe_candidate_in_partition(&part, hour, caps, batch, idx)?;
            rows_read += n;
            batch.next_cand += 1;
            if rows_read >= max_rows {
                break;
            }
        }
        if batch.next_cand >= batch.candidates.len() {
            batch.next_hour += 1;
            batch.next_cand = 0;
        } else {
            break;
        }
    }
    Ok(rows_read)
}

async fn repair_legacy_candidates(
    db: &crate::db::Db,
    logs: &super::LogStore,
    candidates: Vec<LegacyBoundsCandidate>,
    exempt_inflight: Option<(&str, &BTreeSet<String>)>,
) -> Result<usize> {
    if candidates.is_empty() {
        return Ok(0);
    }
    let store = logs.clone();
    // Bound foreground targeted repair to the same per-step partition and row budgets as
    // retention; if more partitions or rows remain, leave the reversal markers intact for
    // resumable background retention repair rather than committing partial bounds or stalling.
    let recovered = tokio::task::spawn_blocking(move || -> Result<_> {
        let hours: Vec<Timestamp> = store.list()?.into_iter().map(|(h, _)| h).collect();
        let mut batch = new_repair_batch(candidates, hours);
        advance_repair_batch(
            &store,
            &mut batch,
            LEGACY_REPAIR_PARTITIONS_PER_STEP,
            LEGACY_REPAIR_ROWS_PER_STEP,
        )?;
        if batch.next_hour < batch.hours.len() {
            return Ok(Vec::new());
        }
        Ok(finalize_repair_batch(batch))
    })
    .await??;
    commit_repaired_bounds(db, recovered, exempt_inflight)
        .await
        .map(|(n, _, _)| n)
}

fn load_legacy_repair_candidates_in(c: &Connection, lim: i64) -> Result<Vec<LegacyBoundsCandidate>> {
    static FIND_WIN_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "SELECT edge_id, attempt_id, first_query_at, last_query_at, transition_counts_json
             FROM activation_windows
             WHERE {}
             ORDER BY edge_id, attempt_id
             LIMIT ?1",
            crate::blobs::negative_year_reversed_sql("first_query_at", "last_query_at"),
        )
    });
    static FIND_BOUNDS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "SELECT edge_id, attempt_id, first_query_at, last_query_at, transition_counts_json
             FROM activation_query_bounds
             WHERE {}
             ORDER BY edge_id, attempt_id
             LIMIT ?1",
            crate::blobs::negative_year_reversed_sql("first_query_at", "last_query_at"),
        )
    });
    let mut out = Vec::new();
    for (table, sql, take) in [
        (LegacyBoundsTable::Windows, &*FIND_WIN_SQL, lim),
        (LegacyBoundsTable::QueryBounds, &*FIND_BOUNDS_SQL, lim),
    ] {
        let remaining = take.saturating_sub(i64::try_from(out.len()).unwrap_or(take));
        if remaining <= 0 {
            break;
        }
        let mut st = c.prepare_cached(sql)?;
        let mut rows = st.query([remaining])?;
        while let Some(r) = rows.next()? {
            let counts_json: String = r.get(4)?;
            if let Some(cand) =
                legacy_candidate(table, r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, &counts_json)
            {
                out.push(cand);
            }
        }
    }
    Ok(out)
}

fn append_new_partition_hours(store: &super::LogStore, batch: &mut LegacyRepairBatch) -> Result<()> {
    if batch.next_hour < batch.hours.len() {
        return Ok(());
    }
    let known: HashSet<Timestamp> = batch.hours.iter().copied().collect();
    let mut extra: Vec<Timestamp> = store
        .list()?
        .into_iter()
        .map(|(h, _)| h)
        .filter(|h| !known.contains(h))
        .collect();
    if !extra.is_empty() {
        batch.hours.append(&mut extra);
    }
    Ok(())
}

/// Runs one bounded, resumable step repairing up to `limit` legacy reversed negative-year rows
/// across `activation_windows` and `activation_query_bounds` over all retained partitions on disk.
/// Returns `(more, windows_requeued)`: `more` is `true` when more repair work still needs another
/// step, and `windows_requeued` is `true` when committed repairs reopened live windows for replay.
pub(crate) async fn repair_legacy_reversed_bounds_step(
    db: &crate::db::Db,
    logs: &super::LogStore,
    state: &std::sync::Mutex<LegacyRepairState>,
    limit: usize,
) -> Result<(bool, bool)> {
    if limit == 0 {
        return Ok((false, false));
    }
    let existing = state.lock().ok().and_then(|mut g| g.active.take());
    let batch = match existing {
        Some(batch) => batch,
        None => {
            let lim = i64::try_from(limit).unwrap_or(64);
            let candidates = db.read(move |c| load_legacy_repair_candidates_in(c, lim)).await?;
            if candidates.is_empty() {
                return Ok((false, false));
            }
            let store = logs.clone();
            let hours: Vec<Timestamp> = tokio::task::spawn_blocking(move || {
                Ok::<_, anyhow::Error>(store.list()?.into_iter().map(|(h, _)| h).collect())
            })
            .await??;
            new_repair_batch(candidates, hours)
        }
    };
    let store = logs.clone();
    let (batch, step_res) = tokio::task::spawn_blocking(move || -> (LegacyRepairBatch, Result<()>) {
        let mut batch = batch;
        let res = advance_repair_batch(
            &store,
            &mut batch,
            LEGACY_REPAIR_PARTITIONS_PER_STEP,
            LEGACY_REPAIR_ROWS_PER_STEP,
        )
        .and_then(|_| {
            // Before committing a finished batch, check whether any new partition hours appeared on
            // disk since `batch.hours` was snapshotted; if so, append and scan them before clearing
            // reversal markers so a newly accepted query in a fresh partition is never dropped.
            append_new_partition_hours(&store, &mut batch)
        });
        (batch, res)
    })
    .await?;
    if let Err(e) = step_res {
        if let Ok(mut g) = state.lock() {
            g.active = Some(batch);
        }
        return Err(e);
    }
    if batch.next_hour < batch.hours.len() {
        if let Ok(mut g) = state.lock() {
            g.active = Some(batch);
        }
        return Ok((true, false));
    }
    let recovered = finalize_repair_batch(batch);
    let (count, requeued, any_deferred) = commit_repaired_bounds(db, recovered, None).await?;
    Ok((count >= limit || any_deferred, requeued))
}

/// Repairs any legacy reversed negative-year rows for `(edge, attempts)` before a batch mutates or
/// transfers their bounds so an omitted later timestamp in `first_query_at`'s year is recovered
/// before normalization removes the reversal marker. Pass `exempt_inflight = Some(aids)` ONLY from
/// ingest preflight after its partition writes have finished (never from background replay).
pub(crate) async fn repair_legacy_reversed_attempts(
    db: &crate::db::Db,
    logs: &super::LogStore,
    edge: &str,
    attempts: &[String],
    exempt_inflight: Option<&BTreeSet<String>>,
) -> Result<usize> {
    if attempts.is_empty() {
        return Ok(0);
    }
    let edge_s = edge.to_string();
    let attempts = attempts.to_vec();
    let candidates: Vec<LegacyBoundsCandidate> = db
        .read(move |c| {
            let mut out = Vec::new();
            let mut q_win = c.prepare_cached(
                "SELECT first_query_at, last_query_at, transition_counts_json FROM activation_windows
                 WHERE edge_id = ?1 AND attempt_id = ?2
                   AND first_query_at >= '-' AND first_query_at < '.'
                   AND last_query_at >= '-' AND last_query_at < '.'",
            )?;
            let mut q_bounds = c.prepare_cached(
                "SELECT first_query_at, last_query_at, transition_counts_json FROM activation_query_bounds
                 WHERE edge_id = ?1 AND attempt_id = ?2
                   AND first_query_at >= '-' AND first_query_at < '.'
                   AND last_query_at >= '-' AND last_query_at < '.'",
            )?;
            for aid in &attempts {
                if let Some((f, l, counts_json)) = q_win
                    .query_row(params![edge_s, aid], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    })
                    .optional()?
                    && let Some(cand) = legacy_candidate(
                        LegacyBoundsTable::Windows,
                        edge_s.clone(),
                        aid.clone(),
                        f,
                        l,
                        &counts_json,
                    )
                {
                    out.push(cand);
                }
                if let Some((f, l, counts_json)) = q_bounds
                    .query_row(params![edge_s, aid], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    })
                    .optional()?
                    && let Some(cand) = legacy_candidate(
                        LegacyBoundsTable::QueryBounds,
                        edge_s.clone(),
                        aid.clone(),
                        f,
                        l,
                        &counts_json,
                    )
                {
                    out.push(cand);
                }
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await?;
    repair_legacy_candidates(db, logs, candidates, exempt_inflight.map(|aids| (edge, aids))).await
}

/// Checks if `e` carries a valid activation `attempt_id`.
pub(crate) fn event_attempt_id(e: &EventRecord) -> Option<String> {
    decode::event_str(e, "attempt_id")
        .filter(|s| decode::is_boot_id(s))
        .map(str::to_string)
}

/// Resolves the attempt ID that `record_event_in` will touch for `e` (including `start_from_disk`
/// `ACTIVATION_UNSTAGED` events that fall back to `event_id` when `attempt_id` is absent).
pub(crate) fn event_attempt_id_for_repair(e: &EventRecord) -> Option<String> {
    if let Some(aid) = event_attempt_id(e) {
        return Some(aid);
    }
    if e.kind == event_kind::ACTIVATION_UNSTAGED && decode::event_str(e, "reason") == Some("start_from_disk")
    {
        return decode::event_str(e, "event_id")
            .filter(|s| decode::is_boot_id(s))
            .map(str::to_string);
    }
    None
}

fn event_seq_field(e: &EventRecord, key: &str) -> Option<i64> {
    e.fields
        .get(key)
        .and_then(JsonValue::as_u64)
        .and_then(|v| i64::try_from(v).ok())
}

fn event_string_list(e: &EventRecord, key: &str) -> Vec<String> {
    e.fields
        .get(key)
        .and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_LEFTOVERS)
                .filter_map(JsonValue::as_str)
                .filter(|s| is_hex_prefix(s))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn boot_is_superseded(tx: &Transaction<'_>, edge: &str, boot: &str) -> rusqlite::Result<bool> {
    tx.prepare_cached(
        "SELECT 1 FROM edge_boots WHERE edge_id = ?1 AND boot = ?2 AND superseded_at IS NOT NULL LIMIT 1",
    )?
    .exists(params![edge, boot])
}

/// Closes every open activation window of `edge` from boots other than `current_boot` (called on
/// `hello` when a new boot becomes current), and reopens the latest live window of `current_boot`
/// if it had been prematurely closed with `new_boot` because its start arrived ahead of `hello`.
/// Returns the number of windows changed.
pub fn close_other_boots_in(
    tx: &Transaction<'_>,
    edge: &str,
    current_boot: &str,
    now_s: &str,
) -> rusqlite::Result<usize> {
    let closed = tx.execute(
        "UPDATE activation_windows
         SET status = 'pending',
             close_reason = coalesce(close_reason, 'new_boot'),
             closed_at = coalesce(closed_at, ?3),
             dirty = dirty + 1
         WHERE edge_id = ?1 AND boot <> ?2 AND status = 'open'",
        params![edge, current_boot, now_s],
    )?;
    // If `current_boot`'s start arrived before its `hello` while the previous boot was still
    // current, `register_boots` marked it superseded and its latest window was created closed
    // with `close_reason = 'new_boot'` (or `unpublished = 1` while carrying leftovers).
    // Now that `hello` confirmed `current_boot`, reopen that live window unless a newer attempt
    // on `current_boot` already superseded it.
    let reopened = tx.execute(
        "UPDATE activation_windows
         SET status = 'open',
             closed_at = NULL,
             close_reason = CASE WHEN close_reason = 'new_boot' THEN NULL ELSE close_reason END,
             dirty = dirty + 1
         WHERE edge_id = ?1
           AND boot = ?2
           AND status <> 'open'
           AND (
               close_reason = 'new_boot'
               OR (unpublished = 1
                   AND coalesce(close_reason, '') IN ('failed_before_publish', 'new_boot')
                   AND (kind = 'after_degraded' OR leftover_objects_json <> '[]'))
           )
           AND NOT EXISTS (
               SELECT 1 FROM activation_windows w2
               WHERE w2.edge_id = activation_windows.edge_id
                 AND w2.boot = activation_windows.boot
                 AND w2.start_seq > activation_windows.start_seq
           )",
        params![edge, current_boot],
    )?;
    Ok(closed.saturating_add(reopened))
}

/// Closes open windows of earlier boots when a log batch brings records from a newer unsuperseded
/// boot (covers scripted tests and log batches arriving ahead of `hello`).
pub fn close_older_boots_from_batch_in(
    tx: &Transaction<'_>,
    edge: &str,
    batch_boots: &BTreeMap<String, String>,
) -> rusqlite::Result<usize> {
    // Only consider boots in this batch that are NOT already marked superseded in `edge_boots`.
    // Pick the unique boot with the strictly latest record timestamp so spooled old-boot records
    // or tied timestamps never close another boot's open window based on boot-id ordering.
    let mut latest: Option<(&str, &str)> = None;
    let mut tied = false;
    for (boot, max_ts) in batch_boots {
        if boot_is_superseded(tx, edge, boot)? {
            continue;
        }
        match latest {
            None => {
                latest = Some((boot.as_str(), max_ts.as_str()));
                tied = false;
            }
            Some((_, prev_ts)) => match crate::blobs::cmp_ts(max_ts.as_str(), prev_ts) {
                std::cmp::Ordering::Greater => {
                    latest = Some((boot.as_str(), max_ts.as_str()));
                    tied = false;
                }
                std::cmp::Ordering::Equal => {
                    tied = true;
                }
                std::cmp::Ordering::Less => {}
            },
        }
    }
    let Some((boot, max_ts)) = latest.filter(|_| !tied) else {
        return Ok(0);
    };
    if let Some((year, rest)) = crate::blobs::parse_negative_year_ts(max_ts) {
        static CLOSE_OLDER_BOOTS_NEG_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            format!(
                "UPDATE activation_windows
                 SET status = 'pending',
                     close_reason = coalesce(close_reason, 'new_boot'),
                     closed_at = coalesce(closed_at, ?3),
                     dirty = dirty + 1
                 WHERE edge_id = ?1 AND boot <> ?2 AND status = 'open' AND {}",
                crate::blobs::negative_year_at_or_before_sql("started_at", "?4", "?5"),
            )
        });
        tx.prepare_cached(&CLOSE_OLDER_BOOTS_NEG_SQL)?
            .execute(params![edge, boot, max_ts, year, rest])
    } else {
        tx.prepare_cached(
            "UPDATE activation_windows
             SET status = 'pending',
                 close_reason = coalesce(close_reason, 'new_boot'),
                 closed_at = coalesce(closed_at, ?3),
                 dirty = dirty + 1
             WHERE edge_id = ?1 AND boot <> ?2 AND status = 'open' AND started_at <= ?3",
        )?
        .execute(params![edge, boot, max_ts])
    }
}

/// What one batch brought of an attempt's queries (#153 §4; decision record 0043).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttemptQueries {
    /// The earliest and latest query timestamps.
    pub first: String,
    pub last: String,
    /// Per partition hour (its key) the batch wrote transition-only records to: how many of the
    /// attempt's records that partition holds, kept and not kept (past
    /// [`MAX_TRANSITION_ONLY_PER_WINDOW`], or in a partition from before log schema 7). Totals,
    /// not what the batch added, so applying them again changes nothing.
    pub hours: BTreeMap<String, (i64, i64)>,
    /// Pre-epoch hours whose disk-verified counts were reduced by canonical-neighbour overlap and
    /// must replace any stale inflated hour counts already stored in `core.db`. Always empty on
    /// ordinary post-epoch batches.
    pub authoritative_hours: BTreeMap<String, (i64, i64)>,
}

/// Merges per-hour transition-only counts (`transition_counts_json`, hour key → `[kept,
/// not_kept]`) with `add` (monotonically keeping the larger count per hour) and optional
/// `authoritative` overrides (for pre-epoch hours whose stale count included cross-partition
/// duplicates now deducted against disk). Returns the merged JSON and its sums.
fn merge_transition_counts_with_overrides(
    json: &str,
    add: &BTreeMap<String, (i64, i64)>,
    authoritative: &BTreeMap<String, (i64, i64)>,
) -> (String, i64, i64) {
    let mut m: BTreeMap<String, (i64, i64)> = serde_json::from_str(json).unwrap_or_default();
    for (hour, &(kept, not_kept)) in add {
        let e = m.entry(hour.clone()).or_insert((0, 0));
        *e = (e.0.max(kept), e.1.max(not_kept));
    }
    for (hour, &(kept, not_kept)) in authoritative {
        if kept <= 0 && not_kept <= 0 {
            m.remove(hour);
        } else {
            m.insert(hour.clone(), (kept, not_kept));
        }
    }
    let kept = m.values().map(|v| v.0).sum();
    let not_kept = m.values().map(|v| v.1).sum();
    (
        serde_json::to_string(&m).unwrap_or_else(|_| "{}".into()),
        kept,
        not_kept,
    )
}

/// Convenience wrapper for [`merge_transition_counts_with_overrides`] with no overrides.
fn merge_transition_counts(json: &str, add: &BTreeMap<String, (i64, i64)>) -> (String, i64, i64) {
    merge_transition_counts_with_overrides(json, add, &BTreeMap::new())
}

/// Outcome of [`reconcile_transition_only_totals`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReconcileOutcome {
    /// Partition hours that could not be opened/read (or whose pre-epoch predecessor failed to
    /// open), so durable counts for those hours remain unverified.
    pub unreadable_hours: BTreeSet<Timestamp>,
    /// True if any authoritative overwrite was skipped due to a concurrent ingest increment.
    pub stale: bool,
}

impl ReconcileOutcome {
    pub(crate) fn incomplete(&self) -> bool {
        !self.unreadable_hours.is_empty() || self.stale
    }
}

#[derive(Clone)]
struct RecoveredAttempt {
    hours: BTreeMap<String, (i64, i64)>,
    authoritative: BTreeMap<String, (i64, i64)>,
    first_hour: Timestamp,
    last_hour: Timestamp,
}

fn scan_partition_transition_totals(
    part: &mut super::Partition,
    prev_match: Option<(Timestamp, &mut super::Partition)>,
    hour: Timestamp,
    suppress_prev_override: bool,
    out: &mut BTreeMap<(String, String), RecoveredAttempt>,
) -> Result<()> {
    scan_partition_transition_totals_mode(part, prev_match, hour, suppress_prev_override, true, None, out)
}

fn scan_partition_transition_totals_mode(
    part: &mut super::Partition,
    mut prev_match: Option<(Timestamp, &mut super::Partition)>,
    hour: Timestamp,
    suppress_prev_override: bool,
    persist_deduct: bool,
    prev_deduct_caps: Option<&HashMap<(String, String), i64>>,
    out: &mut BTreeMap<(String, String), RecoveredAttempt>,
) -> Result<()> {
    if !part.has_table("transition_only_totals") {
        return Ok(());
    }
    let hk = super::partition::hour_key(&hour);
    let prev_hk = prev_match.as_ref().map(|(ph, _)| super::partition::hour_key(ph));
    let rows_vec: Vec<(String, String, (i64, i64))> = {
        let mut st = part.conn.prepare_cached(
            "SELECT edge_id, attempt_id, kept, not_kept FROM transition_only_totals
             WHERE kept > 0 OR not_kept > 0",
        )?;
        st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                (r.get::<_, i64>(2)?, r.get::<_, i64>(3)?),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    for (edge, aid, raw) in rows_vec {
        let prev_opt = prev_match.as_mut().map(|(_, pp)| &mut **pp);
        let (eff, prev_override) = if persist_deduct {
            super::writer::effective_totals_with_overlap(part, prev_opt, &edge, &aid, raw)?
        } else {
            let cap = prev_deduct_caps.map(|m| m.get(&(edge.clone(), aid.clone())).copied().unwrap_or(0));
            super::writer::effective_totals_with_overlap_readonly(part, prev_opt, &edge, &aid, raw, cap)?
        };
        let entry = out.entry((edge, aid)).or_insert_with(|| RecoveredAttempt {
            hours: BTreeMap::new(),
            authoritative: BTreeMap::new(),
            first_hour: hour,
            last_hour: hour,
        });
        entry.first_hour = entry.first_hour.min(hour);
        entry.last_hour = entry.last_hour.max(hour);
        if !suppress_prev_override
            && let Some(prev_eff) = prev_override
            && let Some(phk) = prev_hk.as_ref()
        {
            entry.hours.insert(phk.clone(), prev_eff);
            entry.authoritative.insert(phk.clone(), prev_eff);
        }
        if eff != raw {
            entry.authoritative.insert(hk.clone(), eff);
        }
        if eff.0 > 0 || eff.1 > 0 {
            entry.hours.insert(hk.clone(), eff);
        }
    }
    Ok(())
}

fn filter_stale_authoritative(
    cur_json: &str,
    snap_json: Option<&str>,
    auth: &BTreeMap<String, (i64, i64)>,
) -> (BTreeMap<String, (i64, i64)>, bool) {
    if auth.is_empty() {
        return (BTreeMap::new(), false);
    }
    let cur_map: BTreeMap<String, (i64, i64)> = serde_json::from_str(cur_json).unwrap_or_default();
    let snap_map: BTreeMap<String, (i64, i64)> = snap_json
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    let mut kept_auth = BTreeMap::new();
    let mut stale = false;
    for (hk, &v) in auth {
        if cur_map.get(hk) == snap_map.get(hk) {
            kept_auth.insert(hk.clone(), v);
        } else {
            stale = true;
        }
    }
    (kept_auth, stale)
}

fn apply_recovered_attempt_in(
    tx: &Transaction<'_>,
    edge: &str,
    aid: &str,
    rec: &RecoveredAttempt,
    snap_json: Option<&str>,
) -> rusqlite::Result<bool> {
    if let Some(cur) = tx
        .prepare_cached(
            "SELECT transition_counts_json FROM activation_windows
             WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .query_row(params![edge, aid], |r| r.get::<_, String>(0))
        .optional()?
    {
        let (auth, stale) = filter_stale_authoritative(&cur, snap_json, &rec.authoritative);
        let (json, kept, not_kept) = merge_transition_counts_with_overrides(&cur, &rec.hours, &auth);
        tx.prepare_cached(
            "UPDATE activation_windows
             SET transition_counts_json = ?3, transition_only_count = ?4,
                 transition_only_not_kept = ?5
             WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .execute(params![edge, aid, json, kept, not_kept])?;
        Ok(stale)
    } else if let Some(cur) = tx
        .prepare_cached(
            "SELECT transition_counts_json FROM activation_query_bounds
             WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .query_row(params![edge, aid], |r| r.get::<_, String>(0))
        .optional()?
    {
        let (auth, stale) = filter_stale_authoritative(&cur, snap_json, &rec.authoritative);
        let (json, kept, not_kept) = merge_transition_counts_with_overrides(&cur, &rec.hours, &auth);
        tx.prepare_cached(
            "UPDATE activation_query_bounds
             SET transition_counts_json = ?3, transition_only_count = ?4,
                 transition_only_not_kept = ?5
             WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .execute(params![edge, aid, json, kept, not_kept])?;
        Ok(stale)
    } else {
        let (json, kept, not_kept) =
            merge_transition_counts_with_overrides("", &rec.hours, &rec.authoritative);
        if kept > 0 || not_kept > 0 {
            let first_ts = crate::util::ts(&rec.first_hour);
            let last_ts = crate::util::ts(&picket_api::time::saturating_sub(
                super::partition::hour_end(&rec.last_hour),
                jiff::SignedDuration::from_micros(1),
            ));
            tx.prepare_cached(
                "INSERT INTO activation_query_bounds(
                     edge_id, attempt_id, first_query_at, last_query_at,
                     transition_counts_json, transition_only_count, transition_only_not_kept
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?
            .execute(params![edge, aid, first_ts, last_ts, json, kept, not_kept])?;
        }
        Ok(false)
    }
}

fn snapshot_transition_counts_in(c: &Connection) -> rusqlite::Result<BTreeMap<(String, String), String>> {
    let mut snap = BTreeMap::new();
    for sql in [
        "SELECT edge_id, attempt_id, transition_counts_json FROM activation_query_bounds",
        "SELECT edge_id, attempt_id, transition_counts_json FROM activation_windows",
    ] {
        let mut st = c.prepare_cached(sql)?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            snap.insert((r.get(0)?, r.get(1)?), r.get(2)?);
        }
    }
    Ok(snap)
}

async fn apply_pre_delete_recovered(
    db: &crate::db::Db,
    recovered: BTreeMap<(String, String), RecoveredAttempt>,
    snap: BTreeMap<(String, String), String>,
) -> Result<()> {
    if recovered.is_empty() {
        return Ok(());
    }
    db.write(move |c| {
        let tx = c.transaction()?;
        for ((edge, aid), rec) in &recovered {
            let snap_json = snap.get(&(edge.clone(), aid.clone())).map(String::as_str);
            if apply_recovered_attempt_in(&tx, edge, aid, rec, snap_json)? {
                anyhow::bail!("stale transition-only snapshot; defer partition delete and retry");
            }
        }
        tx.commit()?;
        Ok::<_, anyhow::Error>(())
    })
    .await?;
    Ok(())
}

/// Outcome of [`reconcile_partition_before_delete`].
pub(crate) enum PreDeleteHandoff {
    /// The expiring partition was readable (or already absent) and its durable counts are committed
    /// in `core.db`; retention may persist overlap deductions onto readable neighbors and unlink.
    Reconciled,
    /// The expiring partition itself has a persistent unreadable/corrupt file error: retention
    /// should clamp any unbacked overlap deductions on a readable following partition down to the
    /// durable `core.db` kept counts in this map, then unlink without trying to open the file.
    UnreadableExpired(HashMap<(String, String), i64>),
}

fn core_kept_for_hour(
    snap: &BTreeMap<(String, String), String>,
    hour_key: &str,
) -> HashMap<(String, String), i64> {
    let mut out = HashMap::new();
    for (key, json) in snap {
        let m: BTreeMap<String, (i64, i64)> = serde_json::from_str(json).unwrap_or_default();
        if let Some(&(kept, _)) = m.get(hour_key)
            && kept > 0
        {
            out.insert(key.clone(), kept);
        }
    }
    out
}

enum NeighborOpen {
    Present(super::Partition),
    Missing,
    Unreadable,
}

fn open_neighbor_for_pre_delete(
    store: &super::LogStore,
    hour: Timestamp,
    neighbor: Timestamp,
) -> Result<NeighborOpen> {
    let neighbor_path = store.path_for(&neighbor);
    match store.open(&neighbor, false) {
        Ok(Some(part)) => Ok(NeighborOpen::Present(part)),
        Ok(None) => Ok(NeighborOpen::Missing),
        Err(e) if super::writer::is_unreadable_partition_err(&neighbor_path, &e) => {
            tracing::warn!(
                hour = %super::partition::hour_key(&hour),
                neighbor = %super::partition::hour_key(&neighbor),
                error = %format!("{e:#}"),
                "unreadable adjacent pre-epoch partition during pre-delete reconciliation; falling back conservatively"
            );
            Ok(NeighborOpen::Unreadable)
        }
        Err(e) => Err(e),
    }
}

fn try_scan_following_for_pre_delete(
    store: &super::LogStore,
    hour: Timestamp,
    part: &mut super::Partition,
    out: &mut BTreeMap<(String, String), RecoveredAttempt>,
) -> Result<()> {
    if hour >= Timestamp::UNIX_EPOCH {
        return Ok(());
    }
    let next_h = super::partition::hour_end(&hour);
    let NeighborOpen::Present(mut next_part) = open_neighbor_for_pre_delete(store, hour, next_h)? else {
        return Ok(());
    };
    let next_path = store.path_for(&next_h);
    let mut next_out = out.clone();
    match scan_partition_transition_totals_mode(
        &mut next_part,
        Some((hour, part)),
        next_h,
        false,
        false,
        None,
        &mut next_out,
    ) {
        Ok(()) => {
            *out = next_out;
            for rec in out.values_mut() {
                rec.last_hour = rec.last_hour.max(next_h);
            }
            Ok(())
        }
        Err(e) if super::writer::is_unreadable_partition_err(&next_path, &e) => {
            tracing::warn!(
                hour = %super::partition::hour_key(&hour),
                neighbor = %super::partition::hour_key(&next_h),
                error = %format!("{e:#}"),
                "unreadable following pre-epoch partition during pre-delete reverse scan; keeping conservative raw counts"
            );
            Ok(())
        }
        Err(e) => Err(e),
    }
}

enum PreDeleteScan {
    Recovered(BTreeMap<(String, String), RecoveredAttempt>),
    UnreadableExpiring,
}

fn scan_partition_for_pre_delete(
    store: &super::LogStore,
    hour: Timestamp,
    prev_core_kept: Option<&HashMap<(String, String), i64>>,
) -> Result<PreDeleteScan> {
    let hour_path = store.path_for(&hour);
    let mut part = match store.open(&hour, false) {
        Ok(Some(p)) => p,
        Ok(None) => return Ok(PreDeleteScan::Recovered(BTreeMap::new())),
        Err(e) if super::writer::is_unreadable_partition_err(&hour_path, &e) => {
            tracing::warn!(
                hour = %super::partition::hour_key(&hour),
                error = %format!("{e:#}"),
                "expiring log partition itself is persistently unreadable; falling back to terminal unlink"
            );
            return Ok(PreDeleteScan::UnreadableExpiring);
        }
        Err(e) => return Err(e),
    };
    let (mut prev_part, prev_unreadable) = match record::prev_pre_epoch_hour(hour) {
        Some(ph) => match open_neighbor_for_pre_delete(store, hour, ph)? {
            NeighborOpen::Present(p) => (Some((ph, p)), false),
            NeighborOpen::Missing => (None, false),
            NeighborOpen::Unreadable => (None, true),
        },
        None => (None, false),
    };
    let mut out: BTreeMap<(String, String), RecoveredAttempt> = BTreeMap::new();
    let initial_caps = if prev_unreadable { prev_core_kept } else { None };
    let scan_res = scan_partition_transition_totals_mode(
        &mut part,
        prev_part.as_mut().map(|(ph, p)| (*ph, p)),
        hour,
        false,
        false,
        initial_caps,
        &mut out,
    );
    if let Err(e) = scan_res {
        if let Some((ph, _)) = prev_part.as_ref()
            && super::writer::is_unreadable_partition_err(&store.path_for(ph), &e)
        {
            tracing::warn!(
                hour = %super::partition::hour_key(&hour),
                neighbor = %super::partition::hour_key(ph),
                error = %format!("{e:#}"),
                "preceding pre-epoch partition failed during pre-delete scan; retrying with core.db-backed deduction cap"
            );
            out.clear();
            scan_partition_transition_totals_mode(
                &mut part,
                None,
                hour,
                false,
                false,
                prev_core_kept,
                &mut out,
            )?;
        } else if super::writer::is_unreadable_partition_err(&hour_path, &e) {
            tracing::warn!(
                hour = %super::partition::hour_key(&hour),
                error = %format!("{e:#}"),
                "expiring log partition failed to read during pre-delete scan; falling back to terminal unlink"
            );
            return Ok(PreDeleteScan::UnreadableExpiring);
        } else {
            return Err(e);
        }
    }
    try_scan_following_for_pre_delete(store, hour, &mut part, &mut out)?;
    Ok(PreDeleteScan::Recovered(out))
}

/// Reconciles durable `transition_only_totals` of one expiring partition into `core.db` before
/// retention persists overlap deductions onto any surviving neighbor and unlinks the file,
/// ensuring unmerged kept keys are never lost from admission counts (whether neighbored or
/// isolated). Scans partitions read-only before `core.db` commits, caps predecessor deductions at
/// `core.db`'s durable count when the predecessor is unreadable, and returns
/// [`PreDeleteHandoff::UnreadableExpired`] when the expiring file itself is persistently unreadable.
pub(crate) async fn reconcile_partition_before_delete(
    db: &crate::db::Db,
    logs: &super::LogStore,
    hour: Timestamp,
) -> Result<PreDeleteHandoff> {
    let snap = db
        .read(|c| Ok::<_, anyhow::Error>(snapshot_transition_counts_in(c)?))
        .await?;
    let prev_core_kept = record::prev_pre_epoch_hour(hour)
        .map(|ph| core_kept_for_hour(&snap, &super::partition::hour_key(&ph)));
    let hour_core_kept = core_kept_for_hour(&snap, &super::partition::hour_key(&hour));
    let store = logs.clone();
    let scan = tokio::task::spawn_blocking(move || {
        scan_partition_for_pre_delete(&store, hour, prev_core_kept.as_ref())
    })
    .await??;
    match scan {
        PreDeleteScan::Recovered(recovered) => {
            apply_pre_delete_recovered(db, recovered, snap).await?;
            Ok(PreDeleteHandoff::Reconciled)
        }
        PreDeleteScan::UnreadableExpiring => Ok(PreDeleteHandoff::UnreadableExpired(hour_core_kept)),
    }
}

/// Reconciles durable `transition_only_totals` across all retained partitions on disk into
/// `core.db` (`activation_windows` / `activation_query_bounds`), deducting cross-partition key
/// overlap on adjacent pre-epoch pairs `(hour - 1h, hour)`. Called once on the first
/// transition-only ingest after startup/reopen and after any failed `core.db` update following a
/// partition commit so the per-window cap holds even when later batches arrive hours afterwards.
pub(crate) async fn reconcile_transition_only_totals(
    db: &crate::db::Db,
    logs: &super::LogStore,
) -> Result<ReconcileOutcome> {
    let snap = db
        .read(|c| Ok::<_, anyhow::Error>(snapshot_transition_counts_in(c)?))
        .await?;
    let store = logs.clone();
    let (recovered, unreadable_hours): (BTreeMap<(String, String), RecoveredAttempt>, BTreeSet<Timestamp>) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            let mut hours: Vec<Timestamp> = store.list()?.into_iter().map(|(h, _)| h).collect();
            hours.sort();
            let mut out: BTreeMap<(String, String), RecoveredAttempt> = BTreeMap::new();
            let mut prev: Option<(Timestamp, super::Partition)> = None;
            let mut failed_hour: Option<Timestamp> = None;
            let mut unreadable_hours: BTreeSet<Timestamp> = BTreeSet::new();
            for hour in hours {
                let mut part = match store.open(&hour, false) {
                    Ok(Some(part)) => part,
                    Ok(None) => {
                        prev = None;
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(
                            hour = %super::partition::hour_key(&hour),
                            error = %format!("{e:#}"),
                            "skipping unreadable partition during transition-only totals reconciliation"
                        );
                        prev = None;
                        failed_hour = Some(hour);
                        unreadable_hours.insert(hour);
                        continue;
                    }
                };
                let prev_h = record::prev_pre_epoch_hour(hour);
                // If this pre-epoch/epoch hour's canonical predecessor failed to open, skip
                // committing raw counts for it so we never inflate counts without overlap dedup.
                if prev_h.is_some() && prev_h == failed_hour {
                    unreadable_hours.insert(hour);
                    prev = (hour < Timestamp::UNIX_EPOCH).then_some((hour, part));
                    continue;
                }
                let prev_skipped = prev_h.is_some_and(|ph| unreadable_hours.contains(&ph));
                let prev_match =
                    prev_h.and_then(|ph| prev.as_mut().and_then(|(h, p)| (*h == ph).then_some((*h, p))));
                if let Err(e) =
                    scan_partition_transition_totals(&mut part, prev_match, hour, prev_skipped, &mut out)
                {
                    tracing::warn!(
                        hour = %super::partition::hour_key(&hour),
                        error = %format!("{e:#}"),
                        "failed reading transition_only_totals during reconciliation; continuing"
                    );
                    failed_hour = Some(hour);
                    unreadable_hours.insert(hour);
                }
                prev = (hour < Timestamp::UNIX_EPOCH).then_some((hour, part));
            }
            Ok((out, unreadable_hours))
        })
        .await??;
    if recovered.is_empty() {
        return Ok(ReconcileOutcome {
            unreadable_hours,
            stale: false,
        });
    }
    let stale = db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut stale_any = false;
            for ((edge, aid), rec) in &recovered {
                let snap_json = snap.get(&(edge.clone(), aid.clone())).map(String::as_str);
                if apply_recovered_attempt_in(&tx, edge, aid, rec, snap_json)? {
                    stale_any = true;
                }
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(stale_any)
        })
        .await?;
    Ok(ReconcileOutcome {
        unreadable_hours,
        stale,
    })
}

impl AttemptQueries {
    /// A query at `ts` (RFC 3339, as stored).
    pub fn note(&mut self, ts: &str) {
        if self.first.is_empty() || crate::blobs::cmp_ts(ts, &self.first).is_lt() {
            self.first = ts.to_string();
        }
        if self.last.is_empty() || crate::blobs::cmp_ts(ts, &self.last).is_gt() {
            self.last = ts.to_string();
        }
    }
}

/// Transition-only records ingest kept so far for each of `attempts` on `edge`, from its window
/// or, before the window exists, its `activation_query_bounds` row (decision record 0043): what
/// [`MAX_TRANSITION_ONLY_PER_WINDOW`] is checked against. An edge's batches are stored one at a
/// time, so the count can't move between this read and the batch's own update.
pub fn transition_only_counts<'a>(
    c: &Connection,
    edge: &str,
    attempts: impl IntoIterator<Item = &'a str>,
) -> rusqlite::Result<BTreeMap<String, i64>> {
    let mut st = c.prepare_cached(
        "SELECT coalesce((SELECT transition_only_count FROM activation_windows
                          WHERE edge_id = ?1 AND attempt_id = ?2), 0)
              + coalesce((SELECT transition_only_count FROM activation_query_bounds
                          WHERE edge_id = ?1 AND attempt_id = ?2), 0)",
    )?;
    let mut out = BTreeMap::new();
    for aid in attempts {
        let n: i64 = st.query_row(params![edge, aid], |r| r.get(0))?;
        out.insert(aid.to_string(), n);
    }
    Ok(out)
}

/// Persisted kept total and per-hour `(kept, not_kept)` map for one attempt.
pub(crate) type AttemptTransitionHours = (i64, BTreeMap<String, (i64, i64)>);

/// Like [`transition_only_counts`], also returning each attempt's persisted per-hour
/// `transition_counts_json` map so pre-epoch ingest can reconcile durable counts from legacy
/// neighbour partitions without double-counting hours `core.db` already recorded.
pub(crate) fn transition_only_hour_counts<'a>(
    c: &Connection,
    edge: &str,
    attempts: impl IntoIterator<Item = &'a str>,
) -> rusqlite::Result<BTreeMap<String, AttemptTransitionHours>> {
    let mut st_win = c.prepare_cached(
        "SELECT transition_only_count, transition_counts_json
         FROM activation_windows WHERE edge_id = ?1 AND attempt_id = ?2",
    )?;
    let mut st_bounds = c.prepare_cached(
        "SELECT transition_only_count, transition_counts_json
         FROM activation_query_bounds WHERE edge_id = ?1 AND attempt_id = ?2",
    )?;
    let mut out = BTreeMap::new();
    for aid in attempts {
        let mut total = 0i64;
        let mut hours: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        for row in [
            st_win
                .query_row(params![edge, aid], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })
                .optional()?,
            st_bounds
                .query_row(params![edge, aid], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })
                .optional()?,
        ]
        .into_iter()
        .flatten()
        {
            total = total.saturating_add(row.0);
            if let Ok(parsed) = serde_json::from_str::<BTreeMap<String, (i64, i64)>>(&row.1) {
                for (hk, (kept, not_kept)) in parsed {
                    let e = hours.entry(hk).or_insert((0, 0));
                    *e = (e.0.max(kept), e.1.max(not_kept));
                }
            }
        }
        out.insert(aid.to_string(), (total, hours));
    }
    Ok(out)
}

/// Marks windows for any newly stored query `attempt_id`s dirty, advances their `first_query_at`
/// and `last_query_at` bounds, adds the transition-only records stored and dropped past the bound,
/// and returns closed windows to `'pending'` so late, spooled, or held queries trigger a re-check.
/// For attempt IDs whose window row does not exist yet (e.g. a query ingested before its boundary
/// event or after a dropped `activation_started`), persists them in `activation_query_bounds` so
/// they are attached when the window is created.
pub fn mark_attempts_dirty_in(
    tx: &Transaction<'_>,
    edge: &str,
    attempts: &BTreeMap<String, AttemptQueries>,
) -> rusqlite::Result<usize> {
    if attempts.is_empty() {
        return Ok(0);
    }
    static MARK_WINDOW_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let rev = crate::blobs::negative_year_reversed_sql("first_query_at", "last_query_at");
        format!(
            "UPDATE activation_windows
             SET dirty = dirty + 1,
                 first_query_at = CASE WHEN {rev} THEN first_query_at ELSE {} END,
                 last_query_at = CASE WHEN {rev} THEN last_query_at ELSE {} END,
                 scan_hour = CASE
                     WHEN scan_hour IS NOT NULL AND (?5 IS NULL OR {}) THEN NULL
                     ELSE scan_hour
                 END,
                 status = CASE WHEN status IN ('checked', 'unavailable') THEN 'pending' ELSE status END
             WHERE edge_id = ?1 AND attempt_id = ?2
             RETURNING first_query_at, last_query_at",
            crate::blobs::ts_bounds_min_sql("first_query_at", "last_query_at", "?3"),
            crate::blobs::ts_bounds_max_sql("first_query_at", "last_query_at", "?4"),
            crate::blobs::ts_ge_sql("scan_hour", "?5"),
        )
    });
    static UPSERT_BOUNDS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let rev = crate::blobs::negative_year_reversed_sql(
            "activation_query_bounds.first_query_at",
            "activation_query_bounds.last_query_at",
        );
        format!(
            "INSERT INTO activation_query_bounds(
                 edge_id, attempt_id, first_query_at, last_query_at,
                 transition_counts_json, transition_only_count, transition_only_not_kept
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(edge_id, attempt_id) DO UPDATE SET
                 first_query_at = CASE WHEN {rev} THEN activation_query_bounds.first_query_at ELSE {} END,
                 last_query_at = CASE WHEN {rev} THEN activation_query_bounds.last_query_at ELSE {} END,
                 transition_counts_json = excluded.transition_counts_json,
                 transition_only_count = excluded.transition_only_count,
                 transition_only_not_kept = excluded.transition_only_not_kept
             RETURNING first_query_at, last_query_at",
            crate::blobs::ts_bounds_min_sql(
                "activation_query_bounds.first_query_at",
                "activation_query_bounds.last_query_at",
                "excluded.first_query_at",
            ),
            crate::blobs::ts_bounds_max_sql(
                "activation_query_bounds.first_query_at",
                "activation_query_bounds.last_query_at",
                "excluded.last_query_at",
            ),
        )
    });
    let mut upd = tx.prepare_cached(&MARK_WINDOW_SQL)?;
    let counts_of = |table: &str, aid: &str| -> rusqlite::Result<Option<String>> {
        tx.prepare_cached(&format!(
            "SELECT transition_counts_json FROM {table} WHERE edge_id = ?1 AND attempt_id = ?2"
        ))?
        .query_row(params![edge, aid], |r| r.get(0))
        .optional()
    };
    let mut changed = 0usize;
    for (aid, a) in attempts {
        let min_hour_key = a
            .first
            .parse::<Timestamp>()
            .ok()
            .map(|t| super::partition::hour_key(&super::partition::hour_start(&t)));
        let win_pair: Option<(Option<String>, Option<String>)> = upd
            .query_row(params![edge, aid, a.first, a.last, min_hour_key], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if let Some((cur_first, cur_last)) = win_pair {
            if let (Some(f), Some(l)) = (cur_first.as_deref(), cur_last.as_deref())
                && crate::blobs::is_reversed_negative_pair(f, l)
            {
                record_reversed_extrema(edge, aid, &a.first, &a.last);
            }
            if !a.hours.is_empty() || !a.authoritative_hours.is_empty() {
                let (json, kept, not_kept) = merge_transition_counts_with_overrides(
                    &counts_of("activation_windows", aid)?.unwrap_or_default(),
                    &a.hours,
                    &a.authoritative_hours,
                );
                tx.prepare_cached(
                    "UPDATE activation_windows
                     SET transition_counts_json = ?3, transition_only_count = ?4,
                         transition_only_not_kept = ?5
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                )?
                .execute(params![edge, aid, json, kept, not_kept])?;
            }
            changed = changed.saturating_add(1);
        } else {
            let (json, kept, not_kept) = merge_transition_counts_with_overrides(
                &counts_of("activation_query_bounds", aid)?.unwrap_or_default(),
                &a.hours,
                &a.authoritative_hours,
            );
            let (cur_first, cur_last): (String, String) = tx
                .prepare_cached(&UPSERT_BOUNDS_SQL)?
                .query_row(params![edge, aid, a.first, a.last, json, kept, not_kept], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            if crate::blobs::is_reversed_negative_pair(&cur_first, &cur_last) {
                record_reversed_extrema(edge, aid, &a.first, &a.last);
            }
        }
    }
    Ok(changed)
}

/// Transfers any pre-window query timestamp bounds recorded in `activation_query_bounds` onto
/// `(edge, attempt_id)`'s row in `activation_windows` and removes the pending row.
fn consume_pending_query_bounds_in(
    tx: &Transaction<'_>,
    edge: &str,
    attempt_id: &str,
) -> rusqlite::Result<()> {
    let found: Option<(String, String, String)> = tx
        .prepare_cached(
            "SELECT first_query_at, last_query_at, transition_counts_json
             FROM activation_query_bounds
             WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .query_row(params![edge, attempt_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let Some((first_ts, last_ts, bounds_counts)) = found else {
        return Ok(());
    };
    // If preflight targeted repair could not finish (e.g. unreadable partition or per-step
    // budget), preserve the reversed negative-year pair verbatim onto `activation_windows` so
    // `pinned_revisions` and background `EdgesRetention` keep protecting and repairing it.
    let still_reversed = crate::blobs::is_reversed_negative_pair(&first_ts, &last_ts);
    let window_counts: String = tx
        .prepare_cached(
            "SELECT transition_counts_json FROM activation_windows WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .query_row(params![edge, attempt_id], |r| r.get(0))
        .optional()?
        .unwrap_or_default();
    let add: BTreeMap<String, (i64, i64)> = serde_json::from_str(&bounds_counts).unwrap_or_default();
    let (counts, transition_only, not_kept) = merge_transition_counts(&window_counts, &add);
    tx.prepare_cached("DELETE FROM activation_query_bounds WHERE edge_id = ?1 AND attempt_id = ?2")?
        .execute(params![edge, attempt_id])?;
    if still_reversed {
        tx.prepare_cached(
            "UPDATE activation_windows
             SET first_query_at = ?3,
                 last_query_at = ?4,
                 scan_hour = NULL,
                 transition_counts_json = ?5,
                 transition_only_count = ?6,
                 transition_only_not_kept = ?7
             WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .execute(params![
            edge,
            attempt_id,
            first_ts,
            last_ts,
            counts,
            transition_only,
            not_kept
        ])?;
        return Ok(());
    }
    static CONSUME_BOUNDS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let rev = crate::blobs::negative_year_reversed_sql("first_query_at", "last_query_at");
        format!(
            "UPDATE activation_windows
             SET first_query_at = CASE WHEN {rev} THEN first_query_at ELSE {} END,
                 last_query_at = CASE WHEN {rev} THEN last_query_at ELSE {} END,
                 scan_hour = NULL,
                 transition_counts_json = ?5,
                 transition_only_count = ?6,
                 transition_only_not_kept = ?7
             WHERE edge_id = ?1 AND attempt_id = ?2",
            crate::blobs::ts_bounds_min_sql("first_query_at", "last_query_at", "?3"),
            crate::blobs::ts_bounds_max_sql("first_query_at", "last_query_at", "?4"),
        )
    });
    tx.prepare_cached(&CONSUME_BOUNDS_SQL)?.execute(params![
        edge,
        attempt_id,
        first_ts,
        last_ts,
        counts,
        transition_only,
        not_kept
    ])?;
    Ok(())
}

/// Finds the earliest window on `(edge, boot)` whose `start_seq` is strictly greater than
/// `start_seq`: if one already exists when an out-of-order start/failure arrives, the arriving
/// predecessor was already superseded on the edge.
fn newer_window_on_boot(
    tx: &Transaction<'_>,
    edge: &str,
    boot: &str,
    attempt_id: &str,
    start_seq: i64,
) -> rusqlite::Result<Option<(i64, String, String, String)>> {
    tx.prepare_cached(
        "SELECT start_seq, started_at, attempt_id, kind
         FROM activation_windows
         WHERE edge_id = ?1 AND boot = ?2 AND attempt_id <> ?3 AND start_seq > ?4
         ORDER BY start_seq ASC
         LIMIT 1",
    )?
    .query_row(params![edge, boot, attempt_id, start_seq], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    })
    .optional()
}

/// Provenance map for a window's leftover object IDs (`object_id -> set of source tags`), where
/// each tag is `"explicit:<attempt_id>"` (from `activation_started.leftover_objects` /
/// `activation_unstaged`), `"inherited"` (carried without per-attempt provenance), or
/// `"attempt:<attempt_id>"` (inferred from a predecessor window whose `published: false` failure
/// has not yet arrived).
type LeftoverSources = BTreeMap<String, BTreeSet<String>>;

const SOURCE_INHERITED: &str = "inherited";

fn attempt_source_tag(attempt_id: &str) -> String {
    format!("attempt:{attempt_id}")
}

fn explicit_source_tag(attempt_id: &str) -> String {
    format!("explicit:{attempt_id}")
}

fn parse_leftover_sources(sources_json: &str, objects: &[String]) -> LeftoverSources {
    let mut sources: LeftoverSources = serde_json::from_str(sources_json).unwrap_or_default();
    for id in objects {
        if is_hex_prefix(id) {
            let entry = sources.entry(id.clone()).or_default();
            if entry.is_empty() {
                entry.insert(SOURCE_INHERITED.into());
            }
        }
    }
    sources
}

fn add_leftover_tag(sources: &mut LeftoverSources, id: &str, tag: &str) {
    if is_hex_prefix(id) {
        sources.entry(id.to_string()).or_default().insert(tag.to_string());
    }
}

fn add_leftover_tags(sources: &mut LeftoverSources, id: &str, tags: &BTreeSet<String>) {
    if is_hex_prefix(id) {
        let entry = sources.entry(id.to_string()).or_default();
        if tags.is_empty() {
            entry.insert(SOURCE_INHERITED.into());
        } else {
            entry.extend(tags.iter().cloned());
        }
    }
}

fn is_clean_close(reason: Option<&str>) -> bool {
    matches!(reason, Some("completed" | "reverted"))
}

/// Existing metadata of a window row read before applying an out-of-order lifecycle event.
struct ExistingWindowMeta {
    kind: String,
    prev_object_id: Option<String>,
    target_object_id: Option<String>,
    leftover_objects: Vec<String>,
    leftover_sources: LeftoverSources,
    close_reason: Option<String>,
    unpublished: bool,
    cursor_json: String,
    false_block_count: i64,
}

fn existing_window_meta(
    tx: &Transaction<'_>,
    edge: &str,
    attempt_id: &str,
) -> rusqlite::Result<Option<ExistingWindowMeta>> {
    tx.prepare_cached(
        "SELECT kind, prev_object_id, target_object_id, leftover_objects_json,
                leftover_sources_json, close_reason, unpublished, cursor_json, false_block_count
         FROM activation_windows
         WHERE edge_id = ?1 AND attempt_id = ?2",
    )?
    .query_row(params![edge, attempt_id], |r| {
        let leftover_json: String = r.get(3)?;
        let leftover_objects: Vec<String> = serde_json::from_str(&leftover_json).unwrap_or_default();
        let sources_json: String = r.get(4)?;
        let leftover_sources = parse_leftover_sources(&sources_json, &leftover_objects);
        Ok(ExistingWindowMeta {
            kind: r.get(0)?,
            prev_object_id: r.get(1)?,
            target_object_id: r.get(2)?,
            leftover_objects,
            leftover_sources,
            close_reason: r.get(5)?,
            unpublished: r.get::<_, i64>(6)? != 0,
            cursor_json: r.get(7)?,
            false_block_count: r.get(8)?,
        })
    })
    .optional()
}

/// Merges `incoming` leftover sources into `existing`, excluding `prev` and `target`,
/// deduplicating, and capping at `MAX_LEFTOVERS`. Returns `(merged_objects, merged_sources, grew)`.
fn merge_leftover_sources(
    existing_objects: &[String],
    existing_sources: &LeftoverSources,
    incoming_sources: &LeftoverSources,
    prev: Option<&str>,
    target: Option<&str>,
) -> (Vec<String>, LeftoverSources, bool) {
    let mut sources: LeftoverSources = BTreeMap::new();
    let mut merged: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for id in existing_objects {
        if is_hex_prefix(id)
            && Some(id.as_str()) != prev
            && Some(id.as_str()) != target
            && seen.insert(id.clone())
        {
            merged.push(id.clone());
            if let Some(tags) = existing_sources.get(id) {
                add_leftover_tags(&mut sources, id, tags);
            } else {
                add_leftover_tag(&mut sources, id, SOURCE_INHERITED);
            }
        }
    }
    let before_len = merged.len();
    for (id, tags) in incoming_sources {
        if !is_hex_prefix(id) || Some(id.as_str()) == prev || Some(id.as_str()) == target {
            continue;
        }
        if seen.contains(id) {
            add_leftover_tags(&mut sources, id, tags);
        } else if merged.len() < MAX_LEFTOVERS {
            seen.insert(id.clone());
            merged.push(id.clone());
            add_leftover_tags(&mut sources, id, tags);
        }
    }
    merged.truncate(MAX_LEFTOVERS);
    let kept: BTreeSet<&str> = merged.iter().map(String::as_str).collect();
    sources.retain(|k, _| kept.contains(k.as_str()));
    let grew = merged.len() > before_len;
    (merged, sources, grew)
}

/// Resets persisted replay cursor and accumulated counters when out-of-order events fill in a
/// previously missing `prev_object_id`/`target_object_id` or change `start_from_disk` semantics
/// on an already-scanned window. Not once the window's transition-only rows were set to go
/// (`transition_dropped`, decision record 0043): a replay from the start would miss them, so the
/// verdicts the window reached while final stand.
fn reset_window_scan_in(tx: &Transaction<'_>, edge: &str, attempt_id: &str) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE activation_windows
         SET cursor_json = '{}',
             scan_hour = NULL,
             leftover_cursor_json = NULL,
             leftover_unavailable = 0,
             reset_alerts = 1,
             error_count = 0,
             retry_after = NULL,
             checked_count = 0,
             determined_count = 0,
             indeterminate_count = 0,
             false_block_count = 0,
             false_allow_count = 0,
             mixed_state = 0,
             mixed_state_revisions_json = '[]',
             transition_drop_json = NULL
         WHERE edge_id = ?1 AND attempt_id = ?2 AND transition_dropped = 0",
        params![edge, attempt_id],
    )?;
    Ok(())
}

/// When an out-of-order predecessor arrives after newer `after_degraded` windows were already
/// recorded on the same `(edge, boot)`, transitively merges the predecessor's leftover sources
/// into every consecutive `after_degraded` successor (`start_seq > pred_start_seq`, stopping at
/// the first non-`after_degraded` window or after any `completed`/`reverted` steady-state
/// boundary) so provenance is invariant to delivery order.
fn propagate_leftovers_to_after_degraded(
    tx: &Transaction<'_>,
    edge: &str,
    boot: &str,
    pred_start_seq: i64,
    candidates: &LeftoverSources,
) -> rusqlite::Result<()> {
    if candidates.is_empty() {
        return Ok(());
    }
    let successors: Vec<(String, String, Option<String>)> = {
        let mut st = tx.prepare_cached(
            "SELECT attempt_id, kind, close_reason
             FROM activation_windows
             WHERE edge_id = ?1 AND boot = ?2 AND start_seq > ?3
             ORDER BY start_seq ASC",
        )?;
        st.query_map(params![edge, boot, pred_start_seq], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    let mut forwarded = candidates.clone();
    for (succ_aid, succ_kind, succ_close_reason) in successors {
        if succ_kind != KIND_AFTER_DEGRADED || forwarded.is_empty() {
            break;
        }
        let cleanly_closed = is_clean_close(succ_close_reason.as_deref());
        let Some(existing) = existing_window_meta(tx, edge, &succ_aid)? else {
            if cleanly_closed {
                break;
            }
            continue;
        };
        let (merged, merged_sources, grew) = merge_leftover_sources(
            &existing.leftover_objects,
            &existing.leftover_sources,
            &forwarded,
            existing.prev_object_id.as_deref(),
            existing.target_object_id.as_deref(),
        );
        let sources_changed = merged_sources != existing.leftover_sources;
        if grew || sources_changed {
            let new_json = serde_json::to_string(&merged).unwrap_or_else(|_| "[]".into());
            let new_sources_json = serde_json::to_string(&merged_sources).unwrap_or_else(|_| "{}".into());
            tx.execute(
                "UPDATE activation_windows
                 SET leftover_objects_json = ?3,
                     leftover_sources_json = ?4,
                     leftover_cursor_json = CASE
                         WHEN ?5 AND cursor_json <> '{}' AND false_block_count > 0 THEN '{}'
                         ELSE leftover_cursor_json
                     END,
                     leftover_unavailable = CASE
                         WHEN ?5 THEN 0
                         ELSE leftover_unavailable
                     END,
                     status = CASE WHEN ?5 AND status IN ('checked', 'unavailable') THEN 'pending' ELSE status END,
                     dirty = CASE WHEN ?5 THEN dirty + 1 ELSE dirty END
                 WHERE edge_id = ?1 AND attempt_id = ?2",
                params![edge, succ_aid, new_json, new_sources_json, grew],
            )?;
        }
        if cleanly_closed {
            break;
        }
        // Apply this successor's inheritance filter before forwarding candidates to later
        // `after_degraded` successors so late delivery matches in-order inheritance.
        forwarded.retain(|id, _| {
            Some(id.as_str()) != existing.prev_object_id.as_deref()
                && Some(id.as_str()) != existing.target_object_id.as_deref()
        });
    }
    Ok(())
}

/// Removes `removed_tags` from every newer `after_degraded` window (`start_seq > start_seq`) on
/// the same `(edge, boot)`, dropping any leftover object whose provenance set becomes empty and
/// scheduling mixed-state recomputation when the leftover list shrinks while preserving explicit
/// leftovers and contributions from other attempts.
fn reconcile_removed_sources_in(
    tx: &Transaction<'_>,
    edge: &str,
    boot: &str,
    attempt_id: &str,
    start_seq: i64,
    removed_tags: &BTreeSet<String>,
) -> rusqlite::Result<()> {
    if removed_tags.is_empty() {
        return Ok(());
    }
    struct SuccessorRow {
        attempt_id: String,
        leftover_json: String,
        sources_json: String,
        cursor_json: String,
        false_block_count: i64,
        mixed_state: bool,
    }
    let rows: Vec<SuccessorRow> = {
        let mut st = tx.prepare_cached(
            "SELECT attempt_id, leftover_objects_json, leftover_sources_json,
                    cursor_json, false_block_count, mixed_state
             FROM activation_windows
             WHERE edge_id = ?1 AND boot = ?2 AND kind = 'after_degraded'
               AND attempt_id <> ?3 AND start_seq > ?4",
        )?;
        st.query_map(params![edge, boot, attempt_id, start_seq], |r| {
            Ok(SuccessorRow {
                attempt_id: r.get(0)?,
                leftover_json: r.get(1)?,
                sources_json: r.get(2)?,
                cursor_json: r.get(3)?,
                false_block_count: r.get(4)?,
                mixed_state: r.get::<_, i64>(5)? != 0,
            })
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    for row in rows {
        let mut objects: Vec<String> = serde_json::from_str(&row.leftover_json).unwrap_or_default();
        let mut sources = parse_leftover_sources(&row.sources_json, &objects);
        let mut sources_changed = false;
        for tags in sources.values_mut() {
            for tag in removed_tags {
                if tags.remove(tag) {
                    sources_changed = true;
                }
            }
        }
        if !sources_changed {
            continue;
        }
        sources.retain(|_, tags| !tags.is_empty());
        let before_len = objects.len();
        objects.retain(|id| sources.contains_key(id));
        let shrank = objects.len() < before_len;
        let new_objects_json = serde_json::to_string(&objects).unwrap_or_else(|_| "[]".into());
        let new_sources_json = serde_json::to_string(&sources).unwrap_or_else(|_| "{}".into());
        let need_recompute =
            shrank && (row.mixed_state || (row.cursor_json != "{}" && row.false_block_count > 0));
        tx.execute(
            "UPDATE activation_windows
             SET leftover_objects_json = ?3,
                 leftover_sources_json = ?4,
                 mixed_state = CASE WHEN ?5 THEN 0 ELSE mixed_state END,
                 mixed_state_revisions_json = CASE WHEN ?5 THEN '[]' ELSE mixed_state_revisions_json END,
                 leftover_cursor_json = CASE
                     WHEN ?5 THEN '{}'
                     ELSE leftover_cursor_json
                 END,
                 leftover_unavailable = CASE
                     WHEN ?6 THEN 0
                     ELSE leftover_unavailable
                 END,
                 status = CASE
                     WHEN ?6 AND status IN ('checked', 'unavailable') THEN 'pending'
                     ELSE status
                 END,
                 dirty = CASE WHEN ?6 THEN dirty + 1 ELSE dirty END
             WHERE edge_id = ?1 AND attempt_id = ?2",
            params![
                edge,
                row.attempt_id,
                new_objects_json,
                new_sources_json,
                need_recompute,
                shrank,
            ],
        )?;
    }
    Ok(())
}

/// When a late `activation_failed { published: false }` arrives for `attempt_id`, removes any
/// unproven leftover target attributed solely to `attempt_id` from newer `after_degraded` windows
/// on the same `(edge, boot)`.
fn reconcile_unpublished_predecessor_in(
    tx: &Transaction<'_>,
    edge: &str,
    boot: &str,
    attempt_id: &str,
    start_seq: i64,
) -> rusqlite::Result<()> {
    let removed = BTreeSet::from([attempt_source_tag(attempt_id)]);
    reconcile_removed_sources_in(tx, edge, boot, attempt_id, start_seq, &removed)
}

/// When a late `activation_completed` or `activation_reverted` closes `attempt_id`, steady state
/// was restored at `attempt_id`; removes contributions tagged to `attempt_id` or any earlier
/// window (`start_seq <= start_seq`) from newer `after_degraded` successors on the same
/// `(edge, boot)` while preserving explicit leftovers and later-attempt contributions.
fn reconcile_clean_close_in(
    tx: &Transaction<'_>,
    edge: &str,
    boot: &str,
    attempt_id: &str,
    start_seq: i64,
) -> rusqlite::Result<()> {
    let mut removed: BTreeSet<String> = BTreeSet::new();
    removed.insert(attempt_source_tag(attempt_id));
    removed.insert(explicit_source_tag(attempt_id));
    let prior_ids: Vec<String> = {
        let mut st = tx.prepare_cached(
            "SELECT attempt_id
             FROM activation_windows
             WHERE edge_id = ?1 AND boot = ?2 AND start_seq <= ?3",
        )?;
        st.query_map(params![edge, boot, start_seq], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    for pid in prior_ids {
        removed.insert(attempt_source_tag(&pid));
        removed.insert(explicit_source_tag(&pid));
    }
    reconcile_removed_sources_in(tx, edge, boot, attempt_id, start_seq, &removed)
}

/// Applies one ingested edge event to `activation_windows`. Returns `true` if a window row was
/// inserted or updated.
pub fn record_event_in(tx: &Transaction<'_>, edge: &str, e: &EventRecord) -> rusqlite::Result<bool> {
    let ts = crate::util::ts(&e.h.ts);
    let seq = i64::try_from(e.h.seq).unwrap_or(i64::MAX);
    match e.kind.as_str() {
        event_kind::ACTIVATION_STARTED => {
            let Some(attempt_id) = event_attempt_id(e) else {
                return Ok(false);
            };
            let target = event_id_field(e, "target_object").filter(|s| is_hex_prefix(s));
            let Some(target) = target else {
                return Ok(false);
            };
            let prev = event_id_field(e, "previous_object").filter(|s| is_hex_prefix(s));
            let start_seq = event_seq_field(e, "seq_start").unwrap_or(seq);
            let mode = decode::event_str(e, "mode").unwrap_or(KIND_ATTEMPT);
            let kind = match mode {
                KIND_RESUME => KIND_RESUME,
                KIND_AFTER_DEGRADED => KIND_AFTER_DEGRADED,
                _ => KIND_ATTEMPT,
            };

            let existing = existing_window_meta(tx, edge, &attempt_id)?;

            // Walk strictly earlier windows on this `(edge, boot)` in reverse `start_seq` order
            // before superseding them, stopping at any clean steady-state close (`completed` or
            // `reverted`) or after the first non-`after_degraded` predecessor. Walking backwards
            // also recovers a predecessor that was already marked `superseded_start` when this
            // window was initially created provisionally by an out-of-order `activation_failed`.
            let mut incoming_sources: LeftoverSources = BTreeMap::new();
            if kind == KIND_AFTER_DEGRADED {
                struct PredRow {
                    attempt_id: String,
                    kind: String,
                    prev_object_id: Option<String>,
                    target_object_id: Option<String>,
                    leftover_objects_json: String,
                    leftover_sources_json: String,
                    close_reason: Option<String>,
                    unpublished: bool,
                }
                let pred_rows: Vec<PredRow> = {
                    let mut st = tx.prepare_cached(
                        "SELECT attempt_id, kind, prev_object_id, target_object_id,
                                leftover_objects_json, leftover_sources_json, close_reason,
                                unpublished
                         FROM activation_windows
                         WHERE edge_id = ?1 AND boot = ?2
                           AND attempt_id <> ?3 AND start_seq < ?4
                         ORDER BY start_seq DESC",
                    )?;
                    st.query_map(params![edge, e.h.boot, attempt_id, start_seq], |r| {
                        Ok(PredRow {
                            attempt_id: r.get(0)?,
                            kind: r.get(1)?,
                            prev_object_id: r.get(2)?,
                            target_object_id: r.get(3)?,
                            leftover_objects_json: r.get(4)?,
                            leftover_sources_json: r.get(5)?,
                            close_reason: r.get(6)?,
                            unpublished: r.get::<_, i64>(7)? != 0,
                        })
                    })?
                    .collect::<rusqlite::Result<_>>()?
                };
                // Track `prev`/`target` of intermediate `after_degraded` windows walked past so
                // older predecessors' targets rejected by an intermediate window do not bypass it.
                let mut excluded_by_intermediate: BTreeSet<String> = BTreeSet::new();
                for prior in pred_rows {
                    if is_clean_close(prior.close_reason.as_deref()) {
                        break;
                    }
                    // Only promote a predecessor's target into leftovers when it has not already
                    // reported `published: false`, tagging it with `attempt:<prior_aid>` so a
                    // late `published: false` can reconcile it.
                    if !prior.unpublished
                        && let Some(pt) = prior.target_object_id.as_deref().filter(|s| is_hex_prefix(s))
                        && !excluded_by_intermediate.contains(pt)
                    {
                        add_leftover_tag(&mut incoming_sources, pt, &attempt_source_tag(&prior.attempt_id));
                    }
                    let prior_list: Vec<String> =
                        serde_json::from_str(&prior.leftover_objects_json).unwrap_or_default();
                    let prior_sources = parse_leftover_sources(&prior.leftover_sources_json, &prior_list);
                    for id in prior_list {
                        if excluded_by_intermediate.contains(&id) {
                            continue;
                        }
                        if let Some(tags) = prior_sources.get(&id) {
                            add_leftover_tags(&mut incoming_sources, &id, tags);
                        } else {
                            add_leftover_tag(&mut incoming_sources, &id, SOURCE_INHERITED);
                        }
                    }
                    if prior.kind != KIND_AFTER_DEGRADED {
                        break;
                    }
                    if let Some(p) = prior.prev_object_id {
                        excluded_by_intermediate.insert(p);
                    }
                    if let Some(t) = prior.target_object_id {
                        excluded_by_intermediate.insert(t);
                    }
                }
                for id in event_string_list(e, "leftover_objects") {
                    add_leftover_tag(&mut incoming_sources, &id, &explicit_source_tag(&attempt_id));
                }
            }

            let eff_prev = existing
                .as_ref()
                .and_then(|ex| ex.prev_object_id.as_deref())
                .or(prev.as_deref());
            let eff_target = existing
                .as_ref()
                .and_then(|ex| ex.target_object_id.as_deref())
                .unwrap_or(target.as_str());
            let existing_leftovers = existing
                .as_ref()
                .map(|ex| ex.leftover_objects.as_slice())
                .unwrap_or(&[]);
            let empty_sources = LeftoverSources::new();
            let existing_sources = existing
                .as_ref()
                .map(|ex| &ex.leftover_sources)
                .unwrap_or(&empty_sources);
            let (merged_leftovers, merged_sources, leftovers_grew) = merge_leftover_sources(
                existing_leftovers,
                existing_sources,
                &incoming_sources,
                eff_prev,
                Some(eff_target),
            );
            let leftover_json = serde_json::to_string(&merged_leftovers).unwrap_or_else(|_| "[]".into());
            let leftover_sources_json =
                serde_json::to_string(&merged_sources).unwrap_or_else(|_| "{}".into());

            // Close only strictly earlier open windows on this boot (a late predecessor never
            // closes a newer window), and convert any pre-hello `new_boot` close on an earlier
            // window into `superseded_start` so a later `hello` never reopens it.
            tx.execute(
                "UPDATE activation_windows
                 SET status = CASE WHEN status = 'open' THEN 'pending' ELSE status END,
                     close_reason = CASE
                         WHEN close_reason IS NULL OR close_reason = 'new_boot' THEN 'superseded_start'
                         ELSE close_reason
                     END,
                     closed_at = coalesce(closed_at, ?4),
                     end_seq = coalesce(end_seq, ?5),
                     dirty = dirty + 1
                 WHERE edge_id = ?1 AND boot = ?2
                   AND (status = 'open' OR close_reason = 'new_boot')
                   AND attempt_id <> ?3 AND start_seq < ?5",
                params![edge, e.h.boot, attempt_id, ts, start_seq],
            )?;

            // If a newer start already exists on this boot, this late predecessor is already
            // superseded at that newer window's start_seq.
            let newer = newer_window_on_boot(tx, edge, &e.h.boot, &attempt_id, start_seq)?;
            let superseded_boot = boot_is_superseded(tx, edge, &e.h.boot)?;
            let failed_before_pub = existing.as_ref().is_some_and(|ex| ex.unpublished);
            let already_cleanly_closed = existing
                .as_ref()
                .is_some_and(|ex| is_clean_close(ex.close_reason.as_deref()));
            let (init_status, init_close_reason, init_closed_at, init_end_seq) =
                if let Some((next_seq, ref next_ts, _, ref next_kind)) = newer {
                    if next_kind == KIND_AFTER_DEGRADED && !already_cleanly_closed {
                        let mut cands = merged_sources.clone();
                        if !failed_before_pub {
                            add_leftover_tag(&mut cands, &target, &attempt_source_tag(&attempt_id));
                        }
                        propagate_leftovers_to_after_degraded(tx, edge, &e.h.boot, start_seq, &cands)?;
                    }
                    (
                        STATUS_PENDING,
                        Some("superseded_start"),
                        Some(next_ts.as_str()),
                        Some(next_seq),
                    )
                } else if superseded_boot {
                    (STATUS_PENDING, Some("new_boot"), Some(ts.as_str()), None)
                } else {
                    (STATUS_OPEN, None, None, None)
                };

            let endpoints_changed = existing.as_ref().is_some_and(|ex| {
                ex.cursor_json != "{}"
                    && ((ex.prev_object_id.is_none() && prev.is_some())
                        || ex.target_object_id.is_none()
                        || (ex.kind == KIND_START_FROM_DISK) != (kind == KIND_START_FROM_DISK))
            });
            let need_leftover_reclass = !endpoints_changed
                && leftovers_grew
                && existing
                    .as_ref()
                    .is_some_and(|ex| ex.cursor_json != "{}" && ex.false_block_count > 0);
            let reopen_for_leftovers = failed_before_pub
                && !already_cleanly_closed
                && (kind == KIND_AFTER_DEGRADED || !merged_leftovers.is_empty())
                && init_status == STATUS_OPEN;

            static START_UPSERT_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
                format!(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind, prev_object_id, target_object_id,
                         leftover_objects_json, leftover_sources_json, start_seq, end_seq, started_at,
                         start_seen, closed_at, close_reason, status, dirty
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, ?13, ?14, 1)
                     ON CONFLICT(edge_id, attempt_id) DO UPDATE SET
                         kind = excluded.kind,
                         prev_object_id = coalesce(activation_windows.prev_object_id, excluded.prev_object_id),
                         target_object_id = coalesce(activation_windows.target_object_id, excluded.target_object_id),
                         leftover_objects_json = excluded.leftover_objects_json,
                         leftover_sources_json = excluded.leftover_sources_json,
                         scan_hour = NULL,
                         leftover_cursor_json = CASE
                             WHEN ?15 THEN '{{}}'
                             ELSE activation_windows.leftover_cursor_json
                         END,
                         leftover_unavailable = CASE
                             WHEN ?15 THEN 0
                             ELSE activation_windows.leftover_unavailable
                         END,
                         start_seq = min(activation_windows.start_seq, excluded.start_seq),
                         end_seq = coalesce(activation_windows.end_seq, excluded.end_seq),
                         started_at = {},
                         start_seen = 1,
                         closed_at = CASE
                             WHEN ?16 THEN NULL
                             ELSE coalesce(activation_windows.closed_at, excluded.closed_at)
                         END,
                         close_reason = coalesce(activation_windows.close_reason, excluded.close_reason),
                         status = CASE
                             WHEN ?16 THEN 'open'
                             WHEN activation_windows.status = 'open' AND excluded.status = 'pending' THEN 'pending'
                             WHEN activation_windows.status IN ('checked', 'unavailable') THEN 'pending'
                             ELSE activation_windows.status
                         END,
                         dirty = activation_windows.dirty + 1",
                    crate::blobs::ts_min_sql("activation_windows.started_at", "excluded.started_at"),
                )
            });
            tx.prepare_cached(&START_UPSERT_SQL)?.execute(params![
                edge,
                attempt_id,
                e.h.boot,
                kind,
                prev,
                target,
                leftover_json,
                leftover_sources_json,
                start_seq,
                init_end_seq,
                ts,
                init_closed_at,
                init_close_reason,
                init_status,
                need_leftover_reclass,
                reopen_for_leftovers,
            ])?;
            consume_pending_query_bounds_in(tx, edge, &attempt_id)?;
            if endpoints_changed {
                reset_window_scan_in(tx, edge, &attempt_id)?;
            }
            Ok(true)
        }
        event_kind::ACTIVATION_COMPLETED | event_kind::ACTIVATION_REVERTED => {
            let Some(attempt_id) = event_attempt_id(e) else {
                return Ok(false);
            };
            let prev = event_id_field(e, "previous_object").filter(|s| is_hex_prefix(s));
            let target = event_id_field(e, "target_object").filter(|s| is_hex_prefix(s));
            let end_seq = event_seq_field(e, "seq_end").unwrap_or(seq);
            let start_seq = event_seq_field(e, "seq_start").unwrap_or(end_seq);
            let reason = if e.kind == event_kind::ACTIVATION_COMPLETED {
                "completed"
            } else {
                "reverted"
            };
            let existing = existing_window_meta(tx, edge, &attempt_id)?;
            let endpoints_changed = existing.as_ref().is_some_and(|ex| {
                ex.cursor_json != "{}"
                    && ((ex.prev_object_id.is_none() && prev.is_some())
                        || (ex.target_object_id.is_none() && target.is_some()))
            });
            tx.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, prev_object_id, target_object_id,
                     leftover_objects_json, start_seq, end_seq, started_at, closed_at,
                     close_reason, status, dirty
                 ) VALUES (?1, ?2, ?3, 'attempt', ?4, ?5, '[]', ?6, ?7, ?8, ?8, ?9, 'pending', 1)
                 ON CONFLICT(edge_id, attempt_id) DO UPDATE SET
                     prev_object_id = coalesce(activation_windows.prev_object_id, excluded.prev_object_id),
                     target_object_id = coalesce(activation_windows.target_object_id, excluded.target_object_id),
                     start_seq = min(activation_windows.start_seq, excluded.start_seq),
                     end_seq = max(coalesce(activation_windows.end_seq, excluded.end_seq), excluded.end_seq),
                     closed_at = coalesce(activation_windows.closed_at, excluded.closed_at),
                     close_reason = excluded.close_reason,
                     scan_hour = NULL,
                     status = 'pending',
                     dirty = activation_windows.dirty + 1",
                params![edge, attempt_id, e.h.boot, prev, target, start_seq, end_seq, ts, reason],
            )?;
            consume_pending_query_bounds_in(tx, edge, &attempt_id)?;
            let eff_start_seq: i64 = tx.query_row(
                "SELECT start_seq FROM activation_windows WHERE edge_id = ?1 AND attempt_id = ?2",
                params![edge, attempt_id],
                |r| r.get(0),
            )?;
            reconcile_clean_close_in(tx, edge, &e.h.boot, &attempt_id, eff_start_seq)?;
            if endpoints_changed {
                reset_window_scan_in(tx, edge, &attempt_id)?;
            }
            Ok(true)
        }
        event_kind::ACTIVATION_FAILED => {
            let Some(attempt_id) = event_attempt_id(e) else {
                return Ok(false);
            };
            let prev = event_id_field(e, "previous_object").filter(|s| is_hex_prefix(s));
            let target = event_id_field(e, "target_object").filter(|s| is_hex_prefix(s));
            let end_seq = event_seq_field(e, "seq_end").unwrap_or(seq);
            let start_seq = event_seq_field(e, "seq_start").unwrap_or(end_seq);
            let published = e.fields.get("published").and_then(JsonValue::as_bool);
            let existing = existing_window_meta(tx, edge, &attempt_id)?;
            let already_cleanly_closed = existing
                .as_ref()
                .is_some_and(|ex| is_clean_close(ex.close_reason.as_deref()));
            let endpoints_changed = existing.as_ref().is_some_and(|ex| {
                ex.cursor_json != "{}"
                    && ((ex.prev_object_id.is_none() && prev.is_some())
                        || (ex.target_object_id.is_none() && target.is_some()))
            });
            if published == Some(false) {
                // If an `after_degraded` successor already started and speculatively promoted this
                // predecessor's target before this `published: false` arrived, remove the unproven
                // contribution and schedule mixed-state recomputation.
                reconcile_unpublished_predecessor_in(tx, edge, &e.h.boot, &attempt_id, start_seq)?;

                // Failed before the first publication: closes normal windows immediately, but
                // keeps `after_degraded` / leftover-carrying windows open (recording
                // `close_reason = 'failed_before_publish'`) until a later attempt or new boot
                // supersedes them so inherited leftovers stay pinned and propagate to retries.
                let holds_leftovers = existing
                    .as_ref()
                    .is_some_and(|ex| ex.kind == KIND_AFTER_DEGRADED || !ex.leftover_objects.is_empty());
                let (next_status, next_closed_at, next_end_seq) = if holds_leftovers {
                    let newer = newer_window_on_boot(tx, edge, &e.h.boot, &attempt_id, start_seq)?;
                    let superseded_boot = boot_is_superseded(tx, edge, &e.h.boot)?;
                    if let Some((next_seq, ref next_ts, _, ref next_kind)) = newer {
                        if next_kind == KIND_AFTER_DEGRADED
                            && !already_cleanly_closed
                            && let Some(ref ex) = existing
                        {
                            // Do not promote `target` since this attempt never published.
                            propagate_leftovers_to_after_degraded(
                                tx,
                                edge,
                                &e.h.boot,
                                start_seq,
                                &ex.leftover_sources,
                            )?;
                        }
                        (STATUS_PENDING, Some(next_ts.clone()), Some(next_seq))
                    } else if superseded_boot {
                        (STATUS_PENDING, Some(ts.clone()), Some(end_seq))
                    } else {
                        (STATUS_OPEN, None, Some(end_seq))
                    }
                } else {
                    (STATUS_PENDING, Some(ts.clone()), Some(end_seq))
                };
                tx.execute(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind, prev_object_id, target_object_id,
                         leftover_objects_json, start_seq, end_seq, started_at, closed_at,
                         close_reason, unpublished, status, dirty
                     ) VALUES (?1, ?2, ?3, 'attempt', ?4, ?5, '[]', ?6, ?7, ?8, ?9, 'failed_before_publish', 1, ?10, 1)
                     ON CONFLICT(edge_id, attempt_id) DO UPDATE SET
                         prev_object_id = coalesce(activation_windows.prev_object_id, excluded.prev_object_id),
                         target_object_id = coalesce(activation_windows.target_object_id, excluded.target_object_id),
                         start_seq = min(activation_windows.start_seq, excluded.start_seq),
                         end_seq = max(coalesce(activation_windows.end_seq, excluded.end_seq), excluded.end_seq),
                         closed_at = coalesce(activation_windows.closed_at, excluded.closed_at),
                         close_reason = coalesce(activation_windows.close_reason, excluded.close_reason),
                         unpublished = 1,
                         scan_hour = NULL,
                         status = CASE
                             WHEN excluded.status = 'open' AND activation_windows.status = 'open' THEN 'open'
                             ELSE 'pending'
                         END,
                         dirty = activation_windows.dirty + 1",
                    params![
                        edge,
                        attempt_id,
                        e.h.boot,
                        prev,
                        target,
                        start_seq,
                        next_end_seq,
                        ts,
                        next_closed_at,
                        next_status,
                    ],
                )?;
            } else {
                // Failed after at least one publication (or unknown): window stays open through
                // revert / until next `activation_started` or new boot (unless a newer start or
                // boot already superseded it).
                let newer = newer_window_on_boot(tx, edge, &e.h.boot, &attempt_id, start_seq)?;
                let superseded_boot = boot_is_superseded(tx, edge, &e.h.boot)?;
                let (init_status, init_close_reason, init_closed_at, init_end_seq) =
                    if let Some((next_seq, ref next_ts, _, ref next_kind)) = newer {
                        if next_kind == KIND_AFTER_DEGRADED && !already_cleanly_closed {
                            let mut cands = existing
                                .as_ref()
                                .map(|ex| ex.leftover_sources.clone())
                                .unwrap_or_default();
                            if let Some(ref t) = target {
                                add_leftover_tag(&mut cands, t, &attempt_source_tag(&attempt_id));
                            }
                            propagate_leftovers_to_after_degraded(tx, edge, &e.h.boot, start_seq, &cands)?;
                        }
                        (
                            STATUS_PENDING,
                            Some("superseded_start"),
                            Some(next_ts.as_str()),
                            Some(next_seq),
                        )
                    } else if superseded_boot {
                        (STATUS_PENDING, Some("new_boot"), Some(ts.as_str()), None)
                    } else {
                        (STATUS_OPEN, None, None, None)
                    };
                tx.execute(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind, prev_object_id, target_object_id,
                         leftover_objects_json, start_seq, end_seq, started_at, closed_at, close_reason,
                         status, dirty
                     ) VALUES (?1, ?2, ?3, 'attempt', ?4, ?5, '[]', ?6, ?7, ?8, ?9, ?10, ?11, 1)
                     ON CONFLICT(edge_id, attempt_id) DO UPDATE SET
                         prev_object_id = coalesce(activation_windows.prev_object_id, excluded.prev_object_id),
                         target_object_id = coalesce(activation_windows.target_object_id, excluded.target_object_id),
                         start_seq = min(activation_windows.start_seq, excluded.start_seq),
                         end_seq = coalesce(activation_windows.end_seq, excluded.end_seq),
                         closed_at = coalesce(activation_windows.closed_at, excluded.closed_at),
                         close_reason = coalesce(activation_windows.close_reason, excluded.close_reason),
                         scan_hour = NULL,
                         status = CASE
                             WHEN activation_windows.status = 'open' AND excluded.status = 'pending' THEN 'pending'
                             WHEN activation_windows.status IN ('checked', 'unavailable') THEN 'pending'
                             ELSE activation_windows.status
                         END,
                         dirty = activation_windows.dirty + 1",
                    params![
                        edge,
                        attempt_id,
                        e.h.boot,
                        prev,
                        target,
                        start_seq,
                        init_end_seq,
                        ts,
                        init_closed_at,
                        init_close_reason,
                        init_status,
                    ],
                )?;
            }
            consume_pending_query_bounds_in(tx, edge, &attempt_id)?;
            if endpoints_changed {
                reset_window_scan_in(tx, edge, &attempt_id)?;
            }
            Ok(true)
        }
        event_kind::ACTIVATION_UNSTAGED => {
            if decode::event_str(e, "reason") != Some("start_from_disk") {
                return Ok(false);
            }
            let attempt_id = event_attempt_id(e)
                .or_else(|| {
                    decode::event_str(e, "event_id")
                        .filter(|s| decode::is_boot_id(s))
                        .map(str::to_string)
                })
                .unwrap_or_else(|| format!("{}-{}", e.h.boot, e.h.seq));
            let prev = event_id_field(e, "previous_object")
                .or_else(|| event_id_field(e, "object_id"))
                .filter(|s| is_hex_prefix(s));
            let existing = existing_window_meta(tx, edge, &attempt_id)?;
            let eff_prev = existing
                .as_ref()
                .and_then(|ex| ex.prev_object_id.as_deref())
                .or(prev.as_deref());
            let mut incoming_sources: LeftoverSources = BTreeMap::new();
            for id in event_string_list(e, "leftover_objects") {
                add_leftover_tag(&mut incoming_sources, &id, &explicit_source_tag(&attempt_id));
            }
            let existing_leftovers = existing
                .as_ref()
                .map(|ex| ex.leftover_objects.as_slice())
                .unwrap_or(&[]);
            let empty_sources = LeftoverSources::new();
            let existing_sources = existing
                .as_ref()
                .map(|ex| &ex.leftover_sources)
                .unwrap_or(&empty_sources);
            let (merged_leftovers, merged_sources, leftovers_grew) = merge_leftover_sources(
                existing_leftovers,
                existing_sources,
                &incoming_sources,
                eff_prev,
                None,
            );
            let leftover_json = serde_json::to_string(&merged_leftovers).unwrap_or_else(|_| "[]".into());
            let leftover_sources_json =
                serde_json::to_string(&merged_sources).unwrap_or_else(|_| "{}".into());
            let start_seq = event_seq_field(e, "seq_start").unwrap_or(seq);

            // Supersede only strictly earlier open (or pre-hello `new_boot`) windows on this boot.
            tx.execute(
                "UPDATE activation_windows
                 SET status = CASE WHEN status = 'open' THEN 'pending' ELSE status END,
                     close_reason = CASE
                         WHEN close_reason IS NULL OR close_reason = 'new_boot' THEN 'superseded_start'
                         ELSE close_reason
                     END,
                     closed_at = coalesce(closed_at, ?4),
                     end_seq = coalesce(end_seq, ?5),
                     dirty = dirty + 1
                 WHERE edge_id = ?1 AND boot = ?2
                   AND (status = 'open' OR close_reason = 'new_boot')
                   AND attempt_id <> ?3 AND start_seq < ?5",
                params![edge, e.h.boot, attempt_id, ts, start_seq],
            )?;

            let newer = newer_window_on_boot(tx, edge, &e.h.boot, &attempt_id, start_seq)?;
            let superseded_boot = boot_is_superseded(tx, edge, &e.h.boot)?;
            let (init_status, init_close_reason, init_closed_at, init_end_seq) =
                if let Some((next_seq, ref next_ts, _, ref next_kind)) = newer {
                    if next_kind == KIND_AFTER_DEGRADED {
                        propagate_leftovers_to_after_degraded(
                            tx,
                            edge,
                            &e.h.boot,
                            start_seq,
                            &merged_sources,
                        )?;
                    }
                    (
                        STATUS_PENDING,
                        Some("superseded_start"),
                        Some(next_ts.as_str()),
                        Some(next_seq),
                    )
                } else if superseded_boot {
                    (STATUS_PENDING, Some("new_boot"), Some(ts.as_str()), None)
                } else {
                    (STATUS_OPEN, None, None, None)
                };
            let endpoints_changed = existing.as_ref().is_some_and(|ex| {
                ex.cursor_json != "{}"
                    && ((ex.prev_object_id.is_none() && prev.is_some()) || ex.kind != KIND_START_FROM_DISK)
            });
            let need_leftover_reclass = !endpoints_changed
                && leftovers_grew
                && existing
                    .as_ref()
                    .is_some_and(|ex| ex.cursor_json != "{}" && ex.false_block_count > 0);
            static UNSTAGED_UPSERT_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
                format!(
                    "INSERT INTO activation_windows(
                         edge_id, attempt_id, boot, kind, prev_object_id, target_object_id,
                         leftover_objects_json, leftover_sources_json, start_seq, end_seq, started_at,
                         start_seen, closed_at, close_reason, status, dirty
                     ) VALUES (?1, ?2, ?3, 'start_from_disk', ?4, NULL, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?11, ?12, 1)
                     ON CONFLICT(edge_id, attempt_id) DO UPDATE SET
                         kind = 'start_from_disk',
                         prev_object_id = coalesce(activation_windows.prev_object_id, excluded.prev_object_id),
                         leftover_objects_json = excluded.leftover_objects_json,
                         leftover_sources_json = excluded.leftover_sources_json,
                         scan_hour = NULL,
                         leftover_cursor_json = CASE
                             WHEN ?13 THEN '{{}}'
                             ELSE activation_windows.leftover_cursor_json
                         END,
                         leftover_unavailable = CASE
                             WHEN ?13 THEN 0
                             ELSE activation_windows.leftover_unavailable
                         END,
                         start_seq = min(activation_windows.start_seq, excluded.start_seq),
                         end_seq = coalesce(activation_windows.end_seq, excluded.end_seq),
                         started_at = {},
                         start_seen = 1,
                         closed_at = coalesce(activation_windows.closed_at, excluded.closed_at),
                         close_reason = coalesce(activation_windows.close_reason, excluded.close_reason),
                         status = CASE
                             WHEN activation_windows.status = 'open' AND excluded.status = 'pending' THEN 'pending'
                             WHEN activation_windows.status IN ('checked', 'unavailable') THEN 'pending'
                             ELSE activation_windows.status
                         END,
                         dirty = activation_windows.dirty + 1",
                    crate::blobs::ts_min_sql("activation_windows.started_at", "excluded.started_at"),
                )
            });
            tx.prepare_cached(&UNSTAGED_UPSERT_SQL)?.execute(params![
                edge,
                attempt_id,
                e.h.boot,
                prev,
                leftover_json,
                leftover_sources_json,
                start_seq,
                init_end_seq,
                ts,
                init_closed_at,
                init_close_reason,
                init_status,
                need_leftover_reclass,
            ])?;
            consume_pending_query_bounds_in(tx, edge, &attempt_id)?;
            if endpoints_changed {
                reset_window_scan_in(tx, edge, &attempt_id)?;
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

// ---------------------------------------------------------------------------------------------
// Background runner & drain

/// Bounded per-turn LRU cache of opened hourly log partitions so a turn processing up to
/// [`TURN_WINDOWS`] windows reuses recently accessed partitions while keeping at most
/// [`MAX_PARTITION_CACHE`] SQLite file descriptors open concurrently.
struct PartitionCache {
    store: super::partition::LogStore,
    hours: Vec<(Timestamp, PathBuf)>,
    opened: HashMap<Timestamp, super::partition::Partition>,
    missing: HashSet<Timestamp>,
    lru: VecDeque<Timestamp>,
}

impl PartitionCache {
    fn new(store: super::partition::LogStore) -> Result<Self> {
        let mut hours = store.list()?;
        hours.sort_by_key(|(h, _)| *h);
        Ok(Self {
            store,
            hours,
            opened: HashMap::new(),
            missing: HashSet::new(),
            lru: VecDeque::new(),
        })
    }

    fn open(&mut self, hour: Timestamp) -> Result<Option<&super::partition::Partition>> {
        Ok(self.open_mut(hour)?.map(|p| &*p))
    }

    fn open_mut(&mut self, hour: Timestamp) -> Result<Option<&mut super::partition::Partition>> {
        if self.missing.contains(&hour) {
            return Ok(None);
        }
        if self.opened.contains_key(&hour) {
            if let Some(pos) = self.lru.iter().position(|h| *h == hour) {
                self.lru.remove(pos);
            }
            self.lru.push_back(hour);
            return Ok(self.opened.get_mut(&hour));
        }
        let Some(part) = self.store.open(&hour, false)? else {
            self.missing.insert(hour);
            return Ok(None);
        };
        while self.opened.len() >= MAX_PARTITION_CACHE {
            let Some(evict) = self.lru.pop_front() else {
                break;
            };
            self.opened.remove(&evict);
        }
        self.opened.insert(hour, part);
        self.lru.push_back(hour);
        Ok(self.opened.get_mut(&hour))
    }
}

/// Checks up to [`TURN_WINDOWS`] pending or dirty activation windows (each stepping up to
/// [`PAGE_LIMIT`] unevaluated records); returns how many window steps succeeded. Errors on one
/// window are isolated, logged and backed off so later windows still run in the same turn.
pub async fn run_pending(state: &AppState) -> Result<usize> {
    // Deletions a failure or a restart left (decision record 0043).
    drop_pending_transition_only(state, None).await;
    let now_s = crate::util::ts(&state.clock.now());
    let windows: Vec<WindowRow> = state
        .db
        .read(move |c| {
            let mut st = c.prepare_cached(
                "SELECT edge_id, attempt_id, boot, kind, prev_object_id, target_object_id,
                        leftover_objects_json, start_seq, end_seq, started_at, start_seen, closed_at,
                        first_query_at, last_query_at,
                        close_reason, status, dirty, cursor_json, scan_hour, leftover_cursor_json,
                        leftover_unavailable, reset_alerts, checked_count, determined_count,
                        indeterminate_count, false_block_count, false_allow_count,
                        mixed_state, mixed_state_revisions_json, transition_only_not_kept,
                        transition_counts_json
                 FROM activation_windows
                 WHERE (status = 'pending'
                        OR (status = 'open' AND (dirty > 0 OR leftover_cursor_json IS NOT NULL)))
                   AND (retry_after IS NULL OR retry_after <= ?2)
                 ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END,
                          error_count ASC, started_at, attempt_id
                 LIMIT ?1",
            )?;
            let limit = i64::try_from(TURN_WINDOWS).unwrap_or(32);
            let rows = st
                .query_map(params![limit, now_s], |r| {
                    let leftover_objects_json: String = r.get(6)?;
                    let leftover_objects = serde_json::from_str(&leftover_objects_json).unwrap_or_default();
                    let cursor_json: String = r.get(17)?;
                    let cursor = serde_json::from_str(&cursor_json).unwrap_or_default();
                    let scan_hour: Option<String> = r.get(18)?;
                    let leftover_cursor_json: Option<String> = r.get(19)?;
                    let leftover_cursor = leftover_cursor_json
                        .as_deref()
                        .map(|s| serde_json::from_str(s).unwrap_or_default());
                    let mixed_revs_json: String = r.get(28)?;
                    let mixed_state_revisions = serde_json::from_str(&mixed_revs_json).unwrap_or_default();
                    Ok(WindowRow {
                        edge_id: r.get(0)?,
                        attempt_id: r.get(1)?,
                        boot: r.get(2)?,
                        kind: r.get(3)?,
                        prev_object_id: r.get(4)?,
                        target_object_id: r.get(5)?,
                        leftover_objects_json,
                        leftover_objects,
                        start_seq: r.get(7)?,
                        end_seq: r.get(8)?,
                        started_at: r.get(9)?,
                        start_seen: r.get::<_, i64>(10)? != 0,
                        closed_at: r.get(11)?,
                        first_query_at: r.get(12)?,
                        last_query_at: r.get(13)?,
                        close_reason: r.get(14)?,
                        status: r.get(15)?,
                        dirty: r.get(16)?,
                        cursor_json,
                        cursor,
                        scan_hour,
                        leftover_cursor_json,
                        leftover_cursor,
                        leftover_unavailable: r.get::<_, i64>(20)? != 0,
                        reset_alerts: r.get::<_, i64>(21)? != 0,
                        checked_count: r.get(22)?,
                        determined_count: r.get(23)?,
                        indeterminate_count: r.get(24)?,
                        false_block_count: r.get(25)?,
                        false_allow_count: r.get(26)?,
                        mixed_state: r.get::<_, i64>(27)? != 0,
                        mixed_state_revisions,
                        not_kept: r.get(29)?,
                        transition_counts_json: r.get(30)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(rows)
        })
        .await?;
    if windows.is_empty() {
        return Ok(0);
    }
    let store = state.logs.writer().store().clone();
    let mut cache: Option<PartitionCache> = None;
    let mut done = 0usize;
    for mut w in windows {
        if let (Some(f), Some(l)) = (w.first_query_at.as_deref(), w.last_query_at.as_deref())
            && crate::blobs::is_reversed_negative_pair(f, l)
        {
            if let Err(e) = repair_legacy_reversed_attempts(
                &state.db,
                &store,
                &w.edge_id,
                std::slice::from_ref(&w.attempt_id),
                None,
            )
            .await
            {
                tracing::warn!(
                    edge = %w.edge_id,
                    attempt = %w.attempt_id,
                    error = %format!("{e:#}"),
                    "legacy reversed bounds recovery failed before transition replay; keeping open bounds"
                );
            }
            let (e_id, a_id) = (w.edge_id.clone(), w.attempt_id.clone());
            if let Ok(Some((nf, nl))) = state
                .db
                .read(move |c| {
                    Ok::<_, anyhow::Error>(
                        c.query_row(
                            "SELECT first_query_at, last_query_at FROM activation_windows
                             WHERE edge_id = ?1 AND attempt_id = ?2",
                            params![e_id, a_id],
                            |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?)),
                        )
                        .optional()?,
                    )
                })
                .await
            {
                w.first_query_at = nf;
                w.last_query_at = nl;
            }
        }
        let current_cache = match cache.take() {
            Some(c) => c,
            None => {
                let s = store.clone();
                tokio::task::spawn_blocking(move || PartitionCache::new(s)).await??
            }
        };
        let edge_id = w.edge_id.clone();
        let attempt_id = w.attempt_id.clone();
        let (next_cache, res) = check_window(state, current_cache, w).await;
        cache = next_cache;
        match res {
            Ok(()) => {
                done += 1;
            }
            Err(e) => {
                tracing::warn!(
                    edge = %edge_id,
                    attempt = %attempt_id,
                    error = %format!("{e:#}"),
                    "transition replay check failed for window; backing off"
                );
                record_window_error(state, &edge_id, &attempt_id).await;
            }
        }
    }
    Ok(done)
}

async fn record_window_error(state: &AppState, edge_id: &str, attempt_id: &str) {
    let edge_id = edge_id.to_string();
    let attempt_id = attempt_id.to_string();
    let now = state.clock.now();
    let res = state
        .db
        .write(move |c| {
            let prev_errors: i64 = c
                .query_row(
                    "SELECT error_count FROM activation_windows WHERE edge_id = ?1 AND attempt_id = ?2",
                    params![edge_id, attempt_id],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(0);
            let shift = u32::try_from(prev_errors.clamp(0, 5)).unwrap_or(5);
            let delay_s = WINDOW_ERROR_BACKOFF_BASE_SECS
                .saturating_mul(1i64 << shift)
                .min(WINDOW_ERROR_BACKOFF_MAX_SECS);
            let retry_after = crate::util::ts(
                &now.checked_add(jiff::SignedDuration::from_secs(delay_s))
                    .unwrap_or(now),
            );
            c.execute(
                "UPDATE activation_windows
                 SET error_count = error_count + 1,
                     retry_after = ?3
                 WHERE edge_id = ?1 AND attempt_id = ?2",
                params![edge_id, attempt_id, retry_after],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await;
    if let Err(e) = res {
        tracing::warn!(error = %format!("{e:#}"), "failed to record transition window backoff");
    }
}

/// Runs until every pending or dirty activation window is checked (tests and `analysis::drain`).
pub async fn drain(state: &AppState) -> Result<usize> {
    let mut total = 0usize;
    loop {
        let n = run_pending(state).await?;
        total += n;
        if n == 0 {
            break;
        }
    }
    Ok(total)
}

/// Summary of checking one page of records for a window.
struct CheckOutcome {
    unavailable: Option<String>,
    checked: usize,
    determined: usize,
    indeterminate: usize,
    false_blocks: Vec<Rec>,
    false_allows: Vec<Rec>,
    mixed_state: bool,
    mixed_state_revisions: BTreeSet<String>,
    next_cursor: BTreeMap<String, i64>,
    min_query_ts: Option<String>,
    max_query_ts: Option<String>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "formats every summary field of a transition_false_block alert"
)]
fn false_block_summary(
    edge_name: &str,
    w: &WindowRow,
    total_checked: i64,
    total_determined: i64,
    total_indeterminate: i64,
    total_false_blocks: i64,
    mixed_state: bool,
    leftovers: &[String],
) -> (String, JsonValue) {
    let title = if mixed_state {
        let revs: Vec<&str> = leftovers.iter().map(|s| picket_api::ids::short_id(s)).collect();
        format!(
            "Edge {edge_name}: {total_false_blocks} false block(s) during mixed-state activation ({total_checked} checked{}; leftover revision(s): {})",
            not_kept_note(w.not_kept),
            revs.join(", ")
        )
    } else {
        format!(
            "Edge {edge_name}: {total_false_blocks} false block(s) during activation transition ({total_checked} checked{})",
            not_kept_note(w.not_kept)
        )
    };
    let details = json!({
        "edge": w.edge_id,
        "attempt_id": w.attempt_id,
        "boot": w.boot,
        "window_kind": w.kind,
        "close_reason": w.close_reason,
        "seq_start": w.start_seq,
        "seq_end": w.end_seq,
        "started_at": w.started_at,
        "closed_at": w.closed_at,
        "previous_object": w.prev_object_id,
        "target_object": w.target_object_id,
        "leftover_objects": w.leftover_objects,
        "mixed_state": mixed_state,
        "leftover_revisions": leftovers,
        "checked": total_checked,
        "determined": total_determined,
        "indeterminate": total_indeterminate,
        "false_blocks": total_false_blocks,
        "not_kept": w.not_kept,
    });
    (title, details)
}

/// The title's note of a window's records core didn't keep to check (decision record 0043).
fn not_kept_note(not_kept: i64) -> String {
    if not_kept > 0 {
        format!(", {not_kept} not kept")
    } else {
        String::new()
    }
}

fn false_allow_summary(
    edge_name: &str,
    w: &WindowRow,
    total_checked: i64,
    total_determined: i64,
    total_indeterminate: i64,
    total_false_allows: i64,
) -> (String, JsonValue) {
    let title = format!(
        "Edge {edge_name}: {total_false_allows} false allow(s) during activation transition ({total_checked} checked{})",
        not_kept_note(w.not_kept)
    );
    let details = json!({
        "edge": w.edge_id,
        "attempt_id": w.attempt_id,
        "boot": w.boot,
        "window_kind": w.kind,
        "close_reason": w.close_reason,
        "seq_start": w.start_seq,
        "seq_end": w.end_seq,
        "started_at": w.started_at,
        "closed_at": w.closed_at,
        "previous_object": w.prev_object_id,
        "target_object": w.target_object_id,
        "checked": total_checked,
        "determined": total_determined,
        "indeterminate": total_indeterminate,
        "false_allows": total_false_allows,
        "not_kept": w.not_kept,
    });
    (title, details)
}

/// Returns `true` if `activation_windows`'s replay-relevant revision and cursor columns still
/// match the snapshot `w` loaded before replay began. Any concurrent change (deletion, cursor
/// reset, leftover addition, or late-arriving `prev`/`target`/`kind`) rejects the stale page so
/// the next turn evaluates against the up-to-date metadata.
fn window_snapshot_unchanged(tx: &Transaction<'_>, w: &WindowRow) -> rusqlite::Result<bool> {
    struct Snapshot {
        kind: String,
        prev: Option<String>,
        target: Option<String>,
        leftover_objects_json: String,
        start_seen: bool,
        cursor_json: String,
        scan_hour: Option<String>,
        leftover_cursor_json: Option<String>,
        leftover_unavailable: bool,
        reset_alerts: bool,
        transition_counts_json: String,
    }
    let current: Option<Snapshot> = tx
        .prepare_cached(
            "SELECT kind, prev_object_id, target_object_id, leftover_objects_json,
                    start_seen, cursor_json, scan_hour, leftover_cursor_json,
                    leftover_unavailable, reset_alerts, transition_counts_json
             FROM activation_windows
             WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .query_row(params![w.edge_id, w.attempt_id], |r| {
            Ok(Snapshot {
                kind: r.get(0)?,
                prev: r.get(1)?,
                target: r.get(2)?,
                leftover_objects_json: r.get(3)?,
                start_seen: r.get::<_, i64>(4)? != 0,
                cursor_json: r.get(5)?,
                scan_hour: r.get(6)?,
                leftover_cursor_json: r.get(7)?,
                leftover_unavailable: r.get::<_, i64>(8)? != 0,
                reset_alerts: r.get::<_, i64>(9)? != 0,
                transition_counts_json: r.get(10)?,
            })
        })
        .optional()?;
    Ok(current.is_some_and(|c| {
        c.kind == w.kind
            && c.prev == w.prev_object_id
            && c.target == w.target_object_id
            && c.leftover_objects_json == w.leftover_objects_json
            && c.start_seen == w.start_seen
            && c.cursor_json == w.cursor_json
            && c.scan_hour == w.scan_hour
            && c.leftover_cursor_json == w.leftover_cursor_json
            && c.leftover_unavailable == w.leftover_unavailable
            && c.reset_alerts == w.reset_alerts
            && c.transition_counts_json == w.transition_counts_json
    }))
}

async fn check_window(
    state: &AppState,
    cache: PartitionCache,
    w: WindowRow,
) -> (Option<PartitionCache>, Result<()>) {
    if let Some(lcursor) = w.leftover_cursor.clone() {
        return reclassify_window_leftovers(state, cache, w, lcursor).await;
    }
    let model = match state.config.model().await {
        Ok(m) => m,
        Err(e) => return (Some(cache), Err(e.into())),
    };
    let w_load = w.clone();

    // 1. Load the next bounded page of unevaluated query records for `(edge_id, attempt_id)`.
    let (cache, page_res) = match tokio::task::spawn_blocking(move || {
        let mut cache = cache;
        let res = load_window_page(&mut cache, &w_load, PAGE_LIMIT, MAX_PARTITIONS_PER_PAGE);
        (cache, res)
    })
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            // Return `None` so `run_pending` rebuilds a fresh `PartitionCache` (with real hours)
            // rather than running later windows against a poisoned empty hours list.
            return (None, Err(e.into()));
        }
    };
    let page = match page_res {
        Ok(x) => x,
        Err(e) => return (Some(cache), Err(e)),
    };

    let res = check_window_records(state, model, w, page).await;
    (Some(cache), res)
}

async fn check_window_records(state: &AppState, model: Model, w: WindowRow, page: WindowPage) -> Result<()> {
    let WindowPage {
        records,
        cursor_advance,
        has_more,
        next_scan_hour,
        totals,
        authoritative_totals,
    } = page;
    // 2. Replay on a read connection against O, T (and leftover revisions).
    let an = state.analysis.clone();
    let data_dir = state.data_dir.clone();
    let w_read = w.clone();
    let mut outcome = state
        .db
        .read(move |c| {
            evaluate_window(
                c,
                &an.caches,
                &an.cold,
                &an.verdict_sets,
                &model,
                &data_dir,
                &w_read,
                records,
            )
        })
        .await?;
    for (k, rid) in cursor_advance {
        outcome
            .next_cursor
            .entry(k)
            .and_modify(|v| *v = (*v).max(rid))
            .or_insert(rid);
    }

    // 3. Commit paginated window progress, alerts and one-shot evidence in one core.db transaction.
    let settings = state.settings();
    let edge_name = state
        .edges
        .hub
        .name_of(&w.edge_id)
        .unwrap_or_else(|| w.edge_id.clone());
    let alerts = state.alerts.clone();
    let an = state.analysis.clone();
    let now_s = crate::util::now_ts();
    let per_alert = settings.alerts.evidence_per_alert;
    let total_bytes = u64::from(settings.alerts.evidence_total_mib) * 1024 * 1024;

    let edge_id = w.edge_id.clone();
    let attempt_id = w.attempt_id.clone();
    let (ch, drop_after) = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            // Guard against concurrent deletion, cursor reset, or revision/leftover metadata
            // updates while we were replaying.
            if !window_snapshot_unchanged(&tx, &w)? {
                return Ok((Changes::default(), false));
            }
            // The partitions' transition-only totals for the hours this page visited: counts an
            // earlier batch's core.db write lost come back here (decision record 0043).
            let mut w = w;
            if !totals.is_empty() || !authoritative_totals.is_empty() {
                w.not_kept = merge_page_totals(&tx, &w, &totals, &authoritative_totals)?;
            }
            if outcome.unavailable.is_some() {
                let mut ch = Changes::default();
                let deleted_any = mark_unavailable(&tx, &alerts, &w, &outcome, &now_s, &mut ch)?;
                tx.commit()?;
                if deleted_any {
                    an.capture.forget_count();
                }
                alerts.committed(&ch);
                return Ok((ch, false));
            }
            let cx = PageCtx {
                alerts: &alerts,
                capture: &an.capture,
                edge_name: &edge_name,
                per_alert,
                total_bytes,
                now_s: &now_s,
                has_more,
                next_scan_hour: next_scan_hour.as_deref(),
            };
            let mut p = PageCommit::default();
            let res = commit_page(&tx, &cx, &w, &outcome, &mut p).and_then(|()| Ok(tx.commit()?));
            if let Err(e) = res {
                if p.snapshot_attempted {
                    an.capture.forget_count();
                }
                return Err(e);
            }
            if p.freed > 0 {
                an.capture.release(p.freed);
            }
            alerts.committed(&p.ch);
            if !p.touched.is_empty() {
                alerts.evidence_changed(c, &p.touched);
            }
            Ok((p.ch, p.drop_after))
        })
        .await?;

    state.alerts.announce(ch);
    if drop_after {
        drop_pending_transition_only(state, Some((&edge_id, &attempt_id))).await;
    }
    Ok(())
}

/// Merges a page's transition-only totals into its window's counts; the window's records not kept.
/// Applies an authoritative override for hour `hk` only when `hk`'s stored count in `core.db` still
/// matches the snapshot loaded at the start of the replay turn so concurrent ingest increments are
/// never overwritten.
fn merge_page_totals(
    tx: &Transaction<'_>,
    w: &WindowRow,
    totals: &BTreeMap<String, (i64, i64)>,
    authoritative: &BTreeMap<String, (i64, i64)>,
) -> Result<i64> {
    let cur: String = tx.query_row(
        "SELECT transition_counts_json FROM activation_windows WHERE edge_id = ?1 AND attempt_id = ?2",
        params![w.edge_id, w.attempt_id],
        |r| r.get(0),
    )?;
    let filtered_auth: BTreeMap<String, (i64, i64)> = if authoritative.is_empty() {
        BTreeMap::new()
    } else {
        let cur_map: BTreeMap<String, (i64, i64)> = serde_json::from_str(&cur).unwrap_or_default();
        let snap_map: BTreeMap<String, (i64, i64)> =
            serde_json::from_str(&w.transition_counts_json).unwrap_or_default();
        authoritative
            .iter()
            .filter(|(hk, _)| cur_map.get(*hk) == snap_map.get(*hk))
            .map(|(hk, &v)| (hk.clone(), v))
            .collect()
    };
    let (json, kept, not_kept) = merge_transition_counts_with_overrides(&cur, totals, &filtered_auth);
    tx.execute(
        "UPDATE activation_windows
         SET transition_counts_json = ?3, transition_only_count = ?4,
             transition_only_not_kept = ?5
         WHERE edge_id = ?1 AND attempt_id = ?2",
        params![w.edge_id, w.attempt_id, json, kept, not_kept],
    )?;
    Ok(not_kept)
}

/// Deletes a window's transition alerts (a reset scan raises them again from the corrected
/// replay); whether one was deleted.
fn delete_window_alerts(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    w: &WindowRow,
    ch: &mut Changes,
) -> Result<bool> {
    let mut deleted_any = false;
    for kind in ["transition_false_block", "transition_false_allow"] {
        let key = format!("{kind}:{}:{}", w.edge_id, w.attempt_id);
        if alerts.delete_by_key_in(tx, &key, ch)? {
            deleted_any = true;
        }
    }
    Ok(deleted_any)
}

/// A page whose replay found a revision unavailable: the window waits (an open one stays open),
/// its stale alerts go when its scan was reset; whether one went.
fn mark_unavailable(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    w: &WindowRow,
    outcome: &CheckOutcome,
    now_s: &str,
    ch: &mut Changes,
) -> Result<bool> {
    let new_status = if w.status == STATUS_OPEN {
        STATUS_OPEN
    } else {
        STATUS_UNAVAILABLE
    };
    // Reconcile stale alerts and evidence produced before late-arriving endpoints reset the scan,
    // even when the newly supplied revision is unavailable.
    let deleted_any = w.reset_alerts && delete_window_alerts(tx, alerts, w, ch)?;
    static COMMIT_UNAVAILABLE_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let rev = crate::blobs::negative_year_reversed_sql("first_query_at", "last_query_at");
        format!(
            "UPDATE activation_windows
             SET status = CASE WHEN dirty = ?3 THEN ?4 ELSE status END,
                 dirty = CASE WHEN dirty = ?3 THEN 0 ELSE dirty END,
                 scan_hour = NULL,
                 first_query_at = CASE WHEN {rev} THEN first_query_at ELSE {} END,
                 last_query_at = CASE WHEN {rev} THEN last_query_at ELSE {} END,
                 reset_alerts = 0,
                 error_count = 0,
                 retry_after = NULL,
                 checked_at = ?5
             WHERE edge_id = ?1 AND attempt_id = ?2",
            crate::blobs::ts_bounds_min_sql("first_query_at", "last_query_at", "?6"),
            crate::blobs::ts_bounds_max_sql("first_query_at", "last_query_at", "?7"),
        )
    });
    tx.prepare_cached(&COMMIT_UNAVAILABLE_SQL)?.execute(params![
        w.edge_id,
        w.attempt_id,
        w.dirty,
        new_status,
        now_s,
        outcome.min_query_ts,
        outcome.max_query_ts,
    ])?;
    Ok(deleted_any)
}

/// What a replayed page is committed with ([`commit_page`]).
struct PageCtx<'a> {
    alerts: &'a Alerts,
    capture: &'a super::evidence::Capture,
    edge_name: &'a str,
    per_alert: u32,
    total_bytes: u64,
    now_s: &'a str,
    has_more: bool,
    next_scan_hour: Option<&'a str>,
}

/// What committing a replayed page did ([`commit_page`]).
#[derive(Default)]
struct PageCommit {
    ch: Changes,
    touched: Touched,
    /// Evidence bytes freed.
    freed: u64,
    /// Whether evidence was snapshotted (its count is forgotten when the commit fails).
    snapshot_attempted: bool,
    /// Whether the window's transition-only rows are to be dropped after the commit.
    drop_after: bool,
}

/// A window's totals once a replayed page is added.
struct PageTotals {
    checked: i64,
    determined: i64,
    indeterminate: i64,
    false_blocks: i64,
    false_allows: i64,
    mixed_state: bool,
    mixed_revs: Vec<String>,
    mixed_changed: bool,
    /// The page exhausted every retained partition.
    finished: bool,
}

impl PageTotals {
    fn of(w: &WindowRow, outcome: &CheckOutcome, has_more: bool) -> Self {
        let add = |n: i64, more: usize| n.saturating_add(i64::try_from(more).unwrap_or(i64::MAX));
        let mixed_state = w.mixed_state || outcome.mixed_state;
        let mut mixed_revs = w.mixed_state_revisions.clone();
        mixed_revs.extend(outcome.mixed_state_revisions.iter().cloned());
        let mixed_changed = mixed_state != w.mixed_state || mixed_revs != w.mixed_state_revisions;
        Self {
            checked: add(w.checked_count, outcome.checked),
            determined: add(w.determined_count, outcome.determined),
            indeterminate: add(w.indeterminate_count, outcome.indeterminate),
            false_blocks: add(w.false_block_count, outcome.false_blocks.len()),
            false_allows: add(w.false_allow_count, outcome.false_allows.len()),
            mixed_state,
            mixed_revs: mixed_revs.into_iter().collect(),
            mixed_changed,
            finished: !has_more,
        }
    }
}

/// Commits a replayed page: the window's progress, the drop of the transition-only rows it is
/// done with, and its alerts with their evidence.
fn commit_page(
    tx: &Transaction<'_>,
    cx: &PageCtx<'_>,
    w: &WindowRow,
    outcome: &CheckOutcome,
    p: &mut PageCommit,
) -> Result<()> {
    let t = PageTotals::of(w, outcome, cx.has_more);
    write_progress(tx, cx, w, outcome, &t)?;
    p.drop_after = mark_transition_drop(tx, w, outcome, t.false_blocks)?;
    // Reconcile stale alerts and evidence produced before late-arriving endpoints reset the scan;
    // any genuine violations in the corrected replay are raised below.
    if w.reset_alerts && delete_window_alerts(tx, cx.alerts, w, &mut p.ch)? {
        cx.capture.forget_count();
    }
    raise_false_blocks(tx, cx, w, outcome, &t, p)?;
    raise_false_allows(tx, cx, w, outcome, &t, p)
}

/// Writes a window's progress after a page. Only clears `dirty` and finalizes a closed window when
/// the page exhausted every retained partition and no concurrent event/log bumped `dirty`. If an
/// earlier leftover reclassification hit an unavailable leftover revision, a closed window stays
/// `unavailable` rather than being promoted to `checked`.
fn write_progress(
    tx: &Transaction<'_>,
    cx: &PageCtx<'_>,
    w: &WindowRow,
    outcome: &CheckOutcome,
    t: &PageTotals,
) -> Result<()> {
    let next_cursor_json = serde_json::to_string(&outcome.next_cursor).unwrap_or_else(|_| "{}".into());
    let mixed_revs_json = serde_json::to_string(&t.mixed_revs).unwrap_or_else(|_| "[]".into());
    let next_status = if w.status == STATUS_OPEN {
        STATUS_OPEN
    } else if !t.finished {
        STATUS_PENDING
    } else if w.leftover_unavailable {
        STATUS_UNAVAILABLE
    } else {
        STATUS_CHECKED
    };
    static WRITE_PROGRESS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let rev = crate::blobs::negative_year_reversed_sql("first_query_at", "last_query_at");
        format!(
            "UPDATE activation_windows
             SET status = CASE WHEN ?14 AND dirty = ?3 AND leftover_cursor_json IS NULL THEN ?4 ELSE status END,
                 dirty = CASE WHEN ?14 AND dirty = ?3 AND leftover_cursor_json IS NULL THEN 0 ELSE dirty END,
                 cursor_json = ?5,
                 scan_hour = CASE WHEN dirty = ?3 THEN ?17 ELSE NULL END,
                 first_query_at = CASE WHEN {rev} THEN first_query_at ELSE {} END,
                 last_query_at = CASE WHEN {rev} THEN last_query_at ELSE {} END,
                 reset_alerts = 0,
                 error_count = 0,
                 retry_after = NULL,
                 checked_count = ?6,
                 determined_count = ?7,
                 indeterminate_count = ?8,
                 false_block_count = ?9,
                 false_allow_count = ?10,
                 mixed_state = ?11,
                 mixed_state_revisions_json = ?12,
                 checked_at = ?13
             WHERE edge_id = ?1 AND attempt_id = ?2",
            crate::blobs::ts_bounds_min_sql("first_query_at", "last_query_at", "?15"),
            crate::blobs::ts_bounds_max_sql("first_query_at", "last_query_at", "?16"),
        )
    });
    tx.prepare_cached(&WRITE_PROGRESS_SQL)?.execute(params![
        w.edge_id,
        w.attempt_id,
        w.dirty,
        next_status,
        next_cursor_json,
        t.checked,
        t.determined,
        t.indeterminate,
        t.false_blocks,
        t.false_allows,
        i64::from(t.mixed_state),
        mixed_revs_json,
        cx.now_s,
        t.finished,
        outcome.min_query_ts,
        outcome.max_query_ts,
        cx.next_scan_hour,
    ])?;
    Ok(())
}

/// The transition-only rows the replay is done with go once the closed window is checked and
/// final (decision record 0043). The status is read here, in the same transaction, so a late
/// record that re-dirtied the window keeps them; and what to delete is recorded with it, so a
/// failure or a restart can't forget it. Whether they are to go.
fn mark_transition_drop(
    tx: &Transaction<'_>,
    w: &WindowRow,
    outcome: &CheckOutcome,
    false_blocks: i64,
) -> Result<bool> {
    let checked = tx
        .query_row(
            "SELECT status FROM activation_windows WHERE edge_id = ?1 AND attempt_id = ?2",
            params![w.edge_id, w.attempt_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .is_some_and(|st| st == STATUS_CHECKED);
    let to_drop: BTreeMap<&String, &i64> = outcome
        .next_cursor
        .iter()
        .filter(|(k, _)| k.ends_with(TRANSITION_KEY_SUFFIX))
        .collect();
    if !checked || !window_is_final(w) || to_drop.is_empty() {
        return Ok(false);
    }
    // A window with false blocks keeps its blocked records: a late predecessor's leftover
    // revision re-reads them to tell a mixed state ([`reclassify_window_leftovers`]), whenever it
    // arrives.
    tx.execute(
        "UPDATE activation_windows
         SET transition_drop_json = ?3, transition_dropped = 1,
             transition_keep_blocks = ?4
         WHERE edge_id = ?1 AND attempt_id = ?2",
        params![
            w.edge_id,
            w.attempt_id,
            serde_json::to_string(&to_drop).unwrap_or_else(|_| "{}".into()),
            i64::from(false_blocks > 0)
        ],
    )?;
    Ok(true)
}

/// Raises the window's false-block alert with the page's new ones and their evidence, or, with
/// none new, refreshes its summary in place (`closed_at`, `close_reason`) without incrementing
/// `count`, reopening a resolved alert, or recounting evidence.
fn raise_false_blocks(
    tx: &Transaction<'_>,
    cx: &PageCtx<'_>,
    w: &WindowRow,
    outcome: &CheckOutcome,
    t: &PageTotals,
    p: &mut PageCommit,
) -> Result<()> {
    let refresh = t.false_blocks > 0 && (outcome.checked > 0 || t.mixed_changed || t.finished);
    if outcome.false_blocks.is_empty() && !refresh {
        return Ok(());
    }
    let (title, details) = false_block_summary(
        cx.edge_name,
        w,
        t.checked,
        t.determined,
        t.indeterminate,
        t.false_blocks,
        t.mixed_state,
        &t.mixed_revs,
    );
    let key = format!("transition_false_block:{}:{}", w.edge_id, w.attempt_id);
    if outcome.false_blocks.is_empty() {
        cx.alerts
            .update_summary_in(tx, &key, &title, &details, &mut p.ch)?;
        return Ok(());
    }
    let spec =
        RaiseSpec::new("transition_false_block", Severity::Warning, key, title, details).edge(&w.edge_id);
    raise_with_evidence(tx, cx, &spec, t.false_blocks, &outcome.false_blocks, p)
}

/// The false-allow alert, as [`raise_false_blocks`] does it.
fn raise_false_allows(
    tx: &Transaction<'_>,
    cx: &PageCtx<'_>,
    w: &WindowRow,
    outcome: &CheckOutcome,
    t: &PageTotals,
    p: &mut PageCommit,
) -> Result<()> {
    let refresh = t.false_allows > 0 && (outcome.checked > 0 || t.finished);
    if outcome.false_allows.is_empty() && !refresh {
        return Ok(());
    }
    let (title, details) = false_allow_summary(
        cx.edge_name,
        w,
        t.checked,
        t.determined,
        t.indeterminate,
        t.false_allows,
    );
    let key = format!("transition_false_allow:{}:{}", w.edge_id, w.attempt_id);
    if outcome.false_allows.is_empty() {
        cx.alerts
            .update_summary_in(tx, &key, &title, &details, &mut p.ch)?;
        return Ok(());
    }
    let spec =
        RaiseSpec::new("transition_false_allow", Severity::Warning, key, title, details).edge(&w.edge_id);
    raise_with_evidence(tx, cx, &spec, t.false_allows, &outcome.false_allows, p)
}

/// Raises an alert at its exact count and snapshots the page's records as its evidence.
fn raise_with_evidence(
    tx: &Transaction<'_>,
    cx: &PageCtx<'_>,
    spec: &RaiseSpec,
    count: i64,
    records: &[Rec],
    p: &mut PageCommit,
) -> Result<()> {
    if let Some(alert) = cx.alerts.raise_exact_count_in(tx, spec, count, &mut p.ch)? {
        p.snapshot_attempted = true;
        p.freed = p.freed.saturating_add(cx.capture.snapshot_in(
            tx,
            alert.id,
            records,
            cx.per_alert,
            cx.total_bytes,
            &mut p.touched,
        )?);
    }
    Ok(())
}

/// True when the transition-only rows `w` checked can go: its start was seen and its previous and
/// target revisions are known, so no expected event resets its scan. An event that fills in a
/// missing endpoint, or that changes the kind, resets the scan and replays every record from the
/// start ([`reset_window_scan_in`]), so a window short of these keeps its rows until retention: a
/// `start_from_disk` window too, which has no target. Once its rows are set to go, the window
/// takes no reset at all (`transition_dropped`), so an unexpected one can't replay without them.
fn window_is_final(w: &WindowRow) -> bool {
    w.start_seen
        && w.prev_object_id.is_some()
        && w.target_object_id.is_some()
        && w.kind != KIND_START_FROM_DISK
}

/// Most windows whose transition-only rows one call deletes.
const DROP_WINDOWS: i64 = 32;

/// Deletes the transition-only rows (decision record 0043) checked windows recorded to delete
/// (`transition_drop_json`: per partition, up to the rowid the replay evaluated), for `only` or for
/// up to [`DROP_WINDOWS`] windows picked at random (so windows whose deletes keep failing can't
/// hold back the others), and clears the record once every partition is done. A row a late
/// record added past the cursor stays for the re-check it dirtied; a partition retention already
/// deleted holds none. On a failure the record stays and the next turn tries again; nothing else
/// reads the rows meanwhile. Each delete runs on the log writer.
pub async fn drop_pending_transition_only(state: &AppState, only: Option<(&str, &str)>) {
    let only = only.map(|(e, a)| (e.to_string(), a.to_string()));
    let pending: Vec<(String, String, String, bool)> = match state
        .db
        .read(move |c| {
            let mut st = c.prepare_cached(
                "SELECT edge_id, attempt_id, transition_drop_json, transition_keep_blocks
                 FROM activation_windows
                 WHERE transition_drop_json IS NOT NULL
                   AND (?1 IS NULL OR (edge_id = ?1 AND attempt_id = ?2))
                 ORDER BY random()
                 LIMIT ?3",
            )?;
            let (e, a) = only.unzip();
            let rows = st
                .query_map(params![e, a, DROP_WINDOWS], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? != 0))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(rows)
        })
        .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "could not read the transition-only rows to drop");
            return;
        }
    };
    for (edge_id, attempt_id, json, keep_blocks) in pending {
        let cursor: BTreeMap<String, i64> = serde_json::from_str(&json).unwrap_or_default();
        let mut done = true;
        for (key, &max_rowid) in &cursor {
            let Some(hour) = key
                .strip_suffix(TRANSITION_KEY_SUFFIX)
                .and_then(super::partition::parse_hour_key)
            else {
                continue;
            };
            let (edge, attempt) = (edge_id.clone(), attempt_id.clone());
            let res = state
                .logs
                .writer()
                .with_partition(hour, move |p| {
                    if p.has_table(super::partition::TRANSITION_ONLY) {
                        p.conn.execute(
                            "DELETE FROM transition_only
                             WHERE edge_id = ?1 AND attempt_id = ?2 AND rowid <= ?3
                               AND (NOT ?4 OR decision IS NOT 'block')",
                            params![edge, attempt, max_rowid, keep_blocks],
                        )?;
                    }
                    Ok(true)
                })
                .await;
            match res {
                Ok(Some(true) | None) => {}
                Ok(Some(false)) => done = false,
                Err(e) => {
                    done = false;
                    tracing::warn!(
                        edge = %edge_id,
                        attempt = %attempt_id,
                        partition = %key,
                        error = %format!("{e:#}"),
                        "could not drop a checked window's transition-only records; retrying later"
                    );
                }
            }
        }
        if !done {
            continue;
        }
        let res = state
            .db
            .write(move |c| {
                c.execute(
                    "UPDATE activation_windows SET transition_drop_json = NULL
                     WHERE edge_id = ?1 AND attempt_id = ?2 AND transition_drop_json = ?3",
                    params![edge_id, attempt_id, json],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await;
        if let Err(e) = res {
            tracing::warn!(error = %format!("{e:#}"), "could not record dropped transition-only records");
        }
    }
}

/// Summary of reclassifying one page of already-processed block records against newly discovered
/// leftover revisions (does not recount occurrences or evidence).
struct ReclassifyOutcome {
    unavailable: Option<String>,
    mixed_state: bool,
    mixed_state_revisions: BTreeSet<String>,
    next_leftover_cursor: BTreeMap<String, i64>,
}

/// Re-checks already-evaluated block records (`rowid <= w.cursor[hour]`) in bounded pages when a
/// late predecessor adds leftover revisions to an already-evaluated window, updating mixed-state
/// classification and the existing alert summary without recounting occurrences or evidence.
async fn reclassify_window_leftovers(
    state: &AppState,
    cache: PartitionCache,
    w: WindowRow,
    lcursor: BTreeMap<String, i64>,
) -> (Option<PartitionCache>, Result<()>) {
    let model = match state.config.model().await {
        Ok(m) => m,
        Err(e) => return (Some(cache), Err(e.into())),
    };
    let edge_id = w.edge_id.clone();
    let attempt_id = w.attempt_id.clone();
    let max_cursor = w.cursor.clone();
    let lcursor_load = lcursor.clone();

    let (cache, page_res) = match tokio::task::spawn_blocking(move || {
        let mut cache = cache;
        let res = load_window_reclassify_page(
            &mut cache,
            &edge_id,
            &attempt_id,
            &lcursor_load,
            &max_cursor,
            PAGE_LIMIT,
            MAX_PARTITIONS_PER_PAGE,
        );
        (cache, res)
    })
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            return (None, Err(e.into()));
        }
    };
    let page = match page_res {
        Ok(p) => p,
        Err(e) => return (Some(cache), Err(e)),
    };
    let res = reclassify_window_records(state, model, w, lcursor, page).await;
    (Some(cache), res)
}

async fn reclassify_window_records(
    state: &AppState,
    model: Model,
    w: WindowRow,
    lcursor: BTreeMap<String, i64>,
    page: ReclassifyPage,
) -> Result<()> {
    let has_more = page.has_more;

    let an = state.analysis.clone();
    let data_dir = state.data_dir.clone();
    let w_read = w.clone();
    let outcome = state
        .db
        .read(move |c| {
            evaluate_leftover_reclassify(
                c,
                &an.caches,
                &an.cold,
                &an.verdict_sets,
                &model,
                &data_dir,
                &w_read,
                &lcursor,
                page.records,
                page.completed_hours,
            )
        })
        .await?;

    let edge_name = state
        .edges
        .hub
        .name_of(&w.edge_id)
        .unwrap_or_else(|| w.edge_id.clone());
    let alerts = state.alerts.clone();
    let now_s = crate::util::now_ts();

    let ch = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if !window_snapshot_unchanged(&tx, &w)? {
                return Ok::<_, anyhow::Error>(Changes::default());
            }
            let mut ch = Changes::default();

            if outcome.unavailable.is_some() {
                // Only clear `leftover_cursor_json` here and record `leftover_unavailable = 1`;
                // leave `status` and `dirty` untouched so normal `check_window` still runs for
                // any stored queries past `w.cursor`, and then marks a closed window
                // `unavailable` rather than promoting it to `checked`.
                tx.execute(
                    "UPDATE activation_windows
                     SET leftover_cursor_json = NULL,
                         leftover_unavailable = 1,
                         error_count = 0,
                         retry_after = NULL,
                         checked_at = ?3
                     WHERE edge_id = ?1 AND attempt_id = ?2",
                    params![w.edge_id, w.attempt_id, now_s],
                )?;
                if w.false_block_count > 0 {
                    // Keep the existing alert summary consistent with the window's cleared
                    // mixed-state fields even when a remaining leftover revision is unavailable.
                    let mixed_revs_vec: Vec<String> = w.mixed_state_revisions.iter().cloned().collect();
                    let (title, details) = false_block_summary(
                        &edge_name,
                        &w,
                        w.checked_count,
                        w.determined_count,
                        w.indeterminate_count,
                        w.false_block_count,
                        w.mixed_state,
                        &mixed_revs_vec,
                    );
                    let key = format!("transition_false_block:{}:{}", w.edge_id, w.attempt_id);
                    alerts.update_summary_in(&tx, &key, &title, &details, &mut ch)?;
                }
                tx.commit()?;
                alerts.committed(&ch);
                return Ok(ch);
            }

            let next_leftover_cursor_json = has_more.then(|| {
                serde_json::to_string(&outcome.next_leftover_cursor).unwrap_or_else(|_| "{}".into())
            });
            let mixed_state = w.mixed_state || outcome.mixed_state;
            let mut mixed_revs = w.mixed_state_revisions.clone();
            mixed_revs.extend(outcome.mixed_state_revisions.iter().cloned());
            let mixed_changed = mixed_state != w.mixed_state || mixed_revs != w.mixed_state_revisions;
            let mixed_revs_vec: Vec<String> = mixed_revs.into_iter().collect();
            let mixed_revs_json = serde_json::to_string(&mixed_revs_vec).unwrap_or_else(|_| "[]".into());

            tx.execute(
                "UPDATE activation_windows
                 SET leftover_cursor_json = ?3,
                     leftover_unavailable = CASE WHEN ?7 THEN leftover_unavailable ELSE 0 END,
                     mixed_state = ?4,
                     mixed_state_revisions_json = ?5,
                     error_count = 0,
                     retry_after = NULL,
                     checked_at = ?6
                 WHERE edge_id = ?1 AND attempt_id = ?2",
                params![
                    w.edge_id,
                    w.attempt_id,
                    next_leftover_cursor_json,
                    i64::from(mixed_state),
                    mixed_revs_json,
                    now_s,
                    has_more,
                ],
            )?;

            if w.false_block_count > 0 && (mixed_changed || !has_more) {
                let (title, details) = false_block_summary(
                    &edge_name,
                    &w,
                    w.checked_count,
                    w.determined_count,
                    w.indeterminate_count,
                    w.false_block_count,
                    mixed_state,
                    &mixed_revs_vec,
                );
                let key = format!("transition_false_block:{}:{}", w.edge_id, w.attempt_id);
                alerts.update_summary_in(&tx, &key, &title, &details, &mut ch)?;
            }

            tx.commit()?;
            alerts.committed(&ch);
            Ok(ch)
        })
        .await?;

    state.alerts.announce(ch);
    Ok(())
}

/// One bounded page of already-processed block records for leftover mixed-state reclassification.
struct ReclassifyPage {
    records: Vec<(String, Rec)>,
    completed_hours: Vec<(String, i64)>,
    has_more: bool,
}

#[expect(clippy::too_many_arguments, reason = "bounded leftover source scan state")]
fn load_reclassify_source_rows(
    part: &super::Partition,
    shadow: &mut record::LegacyShadowCheck<'_>,
    edge_id: &str,
    attempt_id: &str,
    table: &str,
    key: &str,
    mut after_rowid: i64,
    max_rowid: i64,
    limit: usize,
    raw_budget: &mut usize,
    records: &mut Vec<(String, Rec)>,
    completed_hours: &mut Vec<(String, i64)>,
) -> Result<bool> {
    loop {
        if *raw_budget == 0 {
            completed_hours.push((key.to_string(), after_rowid));
            return Ok(true);
        }
        let remaining = limit.saturating_sub(records.len());
        let fetch_usize = remaining.saturating_add(1).min(*raw_budget);
        let fetch = i64::try_from(fetch_usize).unwrap_or(i64::MAX);
        let rows = record::load_from(
            part,
            table,
            "WHERE e.edge_id = ?1 AND e.attempt_id = ?2 AND e.decision = 'block'
               AND e.rowid > ?3 AND e.rowid <= ?4
             ORDER BY e.rowid LIMIT ?5",
            params![edge_id, attempt_id, after_rowid, max_rowid, fetch],
        )?;
        let got_len = rows.len();
        *raw_budget = raw_budget.saturating_sub(got_len);
        for r in rows {
            if shadow.is_shadowed_transition(&r.edge, &r.boot, r.seq, &r.ts)? {
                after_rowid = r.rowid;
                continue;
            }
            if records.len() >= limit {
                completed_hours.push((key.to_string(), after_rowid));
                return Ok(true);
            }
            after_rowid = r.rowid;
            records.push((key.to_string(), r));
        }
        if got_len < fetch_usize {
            completed_hours.push((key.to_string(), max_rowid));
            return Ok(false);
        }
    }
}

/// Loads up to `limit` already-processed block records (`leftover_cursor < rowid <= max_cursor`)
/// across at most `max_partitions` hourly partitions for leftover mixed-state reclassification,
/// reusing `cache`'s bounded LRU of opened partitions and skipping canonical-shadowed legacy rows.
fn load_window_reclassify_page(
    cache: &mut PartitionCache,
    edge_id: &str,
    attempt_id: &str,
    leftover_cursor: &BTreeMap<String, i64>,
    max_cursor: &BTreeMap<String, i64>,
    limit: usize,
    max_partitions: usize,
) -> Result<ReclassifyPage> {
    let mut records = Vec::new();
    let mut completed_hours = Vec::new();
    let mut has_more = false;
    let mut visited = 0usize;
    let mut raw_budget = limit.saturating_mul(2).max(1);
    let store = cache.store.clone();
    let hours: Vec<Timestamp> = cache.hours.iter().map(|(h, _)| *h).collect();
    'hours: for hour in hours {
        let hour_key = super::partition::hour_key(&hour);
        // Each source of the partition with block records past the leftover cursor.
        let sources: Vec<(&str, String, i64, i64)> = SOURCES
            .iter()
            .filter_map(|&(table, transition)| {
                let key = cursor_key(&hour_key, transition);
                let max_rowid = max_cursor.get(&key).copied().filter(|&id| id > 0)?;
                let after_rowid = leftover_cursor.get(&key).copied().unwrap_or(0);
                (after_rowid < max_rowid).then_some((table, key, after_rowid, max_rowid))
            })
            .collect();
        if sources.is_empty() {
            continue;
        }
        if visited >= max_partitions {
            has_more = true;
            break;
        }
        visited += 1;
        let Some(part) = cache.open(hour)? else {
            completed_hours.extend(sources.into_iter().map(|(_, key, _, max)| (key, max)));
            continue;
        };
        let mut shadow = record::LegacyShadowCheck::new(&store, hour);
        for (table, key, after_rowid, max_rowid) in sources {
            if !part.has_column(table, "attempt_id") {
                completed_hours.push((key, max_rowid));
                continue;
            }
            if load_reclassify_source_rows(
                part,
                &mut shadow,
                edge_id,
                attempt_id,
                table,
                &key,
                after_rowid,
                max_rowid,
                limit,
                &mut raw_budget,
                &mut records,
                &mut completed_hours,
            )? {
                has_more = true;
                break 'hours;
            }
        }
    }
    Ok(ReclassifyPage {
        records,
        completed_hours,
        has_more,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "shares the replay context and bounded page inputs with evaluate_window"
)]
fn evaluate_leftover_reclassify(
    c: &Connection,
    caches: &ReplayCaches,
    cold_cache: &cold::ColdCache,
    set_cache: &SetCache,
    model: &Model,
    data_dir: &Path,
    w: &WindowRow,
    lcursor: &BTreeMap<String, i64>,
    records: Vec<(String, Rec)>,
    completed_hours: Vec<(String, i64)>,
) -> Result<ReclassifyOutcome> {
    let mut out = ReclassifyOutcome {
        unavailable: None,
        mixed_state: false,
        mixed_state_revisions: BTreeSet::new(),
        next_leftover_cursor: lcursor.clone(),
    };
    let prev_rev = match w.prev_object_id.as_deref() {
        Some(id) => match load_revision(c, &w.edge_id, id)? {
            Some(rev) => Some(rev),
            None => {
                out.unavailable = Some(format!("previous manifest {}", picket_api::ids::short_id(id)));
                return Ok(out);
            }
        },
        None => None,
    };
    let target_rev = match w.target_object_id.as_deref() {
        Some(id) => match load_revision(c, &w.edge_id, id)? {
            Some(rev) => Some(rev),
            None => {
                out.unavailable = Some(format!("target manifest {}", picket_api::ids::short_id(id)));
                return Ok(out);
            }
        },
        None => None,
    };
    let mut leftover_revs: Vec<PublishedRevision> = Vec::new();
    for id in &w.leftover_objects {
        match load_revision(c, &w.edge_id, id)? {
            Some(rev) => leftover_revs.push(rev),
            None => {
                out.unavailable = Some(format!("leftover manifest {}", picket_api::ids::short_id(id)));
                return Ok(out);
            }
        }
    }

    let env = Env { c, caches, model };
    let cold_access = cold::Access {
        data_dir,
        cache: cold_cache,
    };
    let set_pages = BlobPages {
        data_dir: data_dir.to_path_buf(),
    };

    for (hour_key, r) in records {
        let rowid = r.rowid;
        match check_record(
            &env,
            &cold_access,
            set_cache,
            &set_pages,
            data_dir,
            prev_rev.as_ref(),
            target_rev.as_ref(),
            &r,
        )? {
            QueryVerdict::Unavailable(why) => {
                out.unavailable = Some(why);
                return Ok(out);
            }
            QueryVerdict::FalseBlock => {
                for lrev in &leftover_revs {
                    match replay_endpoint(
                        &env,
                        &cold_access,
                        set_cache,
                        &set_pages,
                        data_dir,
                        lrev,
                        None,
                        &r,
                    )? {
                        EndpointOutcome::Block => {
                            out.mixed_state = true;
                            out.mixed_state_revisions.insert(lrev.object_id.clone());
                        }
                        EndpointOutcome::Unavailable(why) => {
                            out.unavailable = Some(why);
                            return Ok(out);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        let e = out.next_leftover_cursor.entry(hour_key).or_insert(0);
        if rowid > *e {
            *e = rowid;
        }
    }
    for (hour_key, max_rowid) in completed_hours {
        let e = out.next_leftover_cursor.entry(hour_key).or_insert(0);
        if max_rowid > *e {
            *e = max_rowid;
        }
    }
    Ok(out)
}

/// The tables of a partition the replay reads, each with whether its rows are transition-only:
/// `events` (the query log's records) and [`super::partition::TRANSITION_ONLY`] (decision record
/// 0043). The window's cursor keeps a rowid per hour and table ([`cursor_key`]).
const SOURCES: &[(&str, bool)] = &[("events", false), (super::partition::TRANSITION_ONLY, true)];

/// The cursor key of an hour's `events` (the hour key) or transition-only rows (the hour key and
/// [`TRANSITION_KEY_SUFFIX`], which sorts right after its hour).
fn cursor_key(hour_key: &str, transition: bool) -> String {
    if transition {
        format!("{hour_key}{TRANSITION_KEY_SUFFIX}")
    } else {
        hour_key.to_string()
    }
}

/// One bounded page of unevaluated query records for a window.
struct WindowPage {
    records: Vec<(String, Rec)>,
    /// Cursor advancements for rows skipped as canonical-shadowed pre-epoch legacy duplicates.
    cursor_advance: BTreeMap<String, i64>,
    has_more: bool,
    /// Latest hourly partition fully drained in this scan pass when `has_more` is true, persisted
    /// into `activation_windows.scan_hour` so sparse multi-day windows make forward progress across
    /// empty partitions without rescanning them on the next page.
    next_scan_hour: Option<String>,
    /// Per partition hour visited, the window's transition-only totals there
    /// (`transition_only_totals`, decision record 0043): merged into the window's counts with the
    /// page, so an hour whose counts core.db failed to record is reconciled by the next check.
    totals: BTreeMap<String, (i64, i64)>,
    /// Pre-epoch hours whose totals had canonical-neighbour key overlap deducted.
    authoritative_totals: BTreeMap<String, (i64, i64)>,
}

/// Computes the inclusive `[lo_hour, hi_hour]` partition bounds for `w` from its boundary and
/// ingested query timestamps, with [`PARTITION_SCAN_SLACK`] on each side for clock skew and
/// held/late logs. Windows created without seeing their start event (`!w.start_seen`) leave the
/// lower bound open so pre-boundary queries are never skipped; open windows leave the upper bound
/// open.
fn window_hour_bounds(w: &WindowRow) -> (Option<Timestamp>, Option<Timestamp>) {
    // An unrecovered legacy reversed negative-year bound pair may have omitted earlier events in
    // `last_query_at`'s year or later events in `first_query_at`'s year; leave scan bounds open so
    // retained partitions are not skipped.
    if let (Some(f), Some(l)) = (w.first_query_at.as_deref(), w.last_query_at.as_deref())
        && crate::blobs::is_reversed_negative_pair(f, l)
    {
        return (None, None);
    }
    let started = w.started_at.parse::<Timestamp>().ok();
    let closed = w.closed_at.as_deref().and_then(|s| s.parse::<Timestamp>().ok());
    let first_q = w
        .first_query_at
        .as_deref()
        .and_then(|s| s.parse::<Timestamp>().ok());
    let last_q = w
        .last_query_at
        .as_deref()
        .and_then(|s| s.parse::<Timestamp>().ok());
    let lo = if !w.start_seen {
        None
    } else {
        // Include `closed` and both query bounds alongside `started` so a backward clock step
        // or a pre-existing reversed negative-year bound pair never skips a retained partition.
        [started, closed, first_q, last_q]
            .into_iter()
            .flatten()
            .min()
            .map(|t| super::partition::hour_start(&picket_api::time::saturating_sub(t, PARTITION_SCAN_SLACK)))
    };

    if w.status == STATUS_OPEN || w.closed_at.is_none() {
        return (lo, None);
    }
    let hi = [started, closed, first_q, last_q]
        .into_iter()
        .flatten()
        .max()
        .map(|t| super::partition::hour_start(&t.checked_add(PARTITION_SCAN_SLACK).unwrap_or(t)));
    (lo, hi)
}

fn record_partition_transition_totals(
    part: &mut super::Partition,
    store: &super::LogStore,
    hour: Timestamp,
    hour_key: &str,
    w: &WindowRow,
    totals: &mut BTreeMap<String, (i64, i64)>,
    authoritative_totals: &mut BTreeMap<String, (i64, i64)>,
) -> Result<()> {
    if !part.has_table("transition_only_totals") {
        return Ok(());
    }
    let Some(raw) = part
        .conn
        .prepare_cached(
            "SELECT kept, not_kept FROM transition_only_totals WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .query_row(params![w.edge_id, w.attempt_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })
        .optional()?
    else {
        return Ok(());
    };
    let prev_h = record::prev_pre_epoch_hour(hour);
    let mut prev_part = match prev_h {
        Some(ph) => store.open(&ph, false)?,
        None => None,
    };
    let (eff, prev_override) = super::writer::effective_totals_with_overlap(
        part,
        prev_part.as_mut(),
        &w.edge_id,
        &w.attempt_id,
        raw,
    )?;
    if let Some(prev_eff) = prev_override
        && let Some(ph) = prev_h
    {
        let phk = super::partition::hour_key(&ph);
        authoritative_totals.insert(phk.clone(), prev_eff);
        totals.insert(phk, prev_eff);
    }
    if eff != raw {
        authoritative_totals.insert(hour_key.to_string(), eff);
    }
    if eff.0 > 0 || eff.1 > 0 {
        totals.insert(hour_key.to_string(), eff);
    }
    Ok(())
}

/// Loads rows from `table` in `part` after `w.cursor[key]`, skipping canonical-shadowed pre-epoch
/// duplicates while advancing `cursor_advance` and enforcing a separate `raw_budget` so
/// shadowed-only partitions yield bounded pages. Returns `true` when either `out` reached `limit`
/// or `raw_budget` expired.
#[expect(clippy::too_many_arguments, reason = "per-source paginated scan state")]
fn load_partition_source_rows(
    part: &super::Partition,
    shadow: &mut record::LegacyShadowCheck<'_>,
    w: &WindowRow,
    table: &str,
    key: &str,
    limit: usize,
    raw_budget: &mut usize,
    out: &mut Vec<(String, Rec)>,
    cursor_advance: &mut BTreeMap<String, i64>,
) -> Result<bool> {
    let mut after_rowid = w.cursor.get(key).copied().unwrap_or(0);
    loop {
        if *raw_budget == 0 {
            return Ok(true);
        }
        let remaining = limit.saturating_sub(out.len());
        let fetch_usize = remaining.saturating_add(1).min(*raw_budget);
        let fetch = i64::try_from(fetch_usize).unwrap_or(i64::MAX);
        let rows = record::load_from(
            part,
            table,
            "WHERE e.edge_id = ?1 AND e.attempt_id = ?2 AND e.rowid > ?3 ORDER BY e.rowid LIMIT ?4",
            params![w.edge_id, w.attempt_id, after_rowid, fetch],
        )?;
        let got_len = rows.len();
        *raw_budget = raw_budget.saturating_sub(got_len);
        for r in rows {
            if shadow.is_shadowed_transition(&r.edge, &r.boot, r.seq, &r.ts)? {
                after_rowid = r.rowid;
                cursor_advance
                    .entry(key.to_string())
                    .and_modify(|v| *v = (*v).max(after_rowid))
                    .or_insert(after_rowid);
                continue;
            }
            if out.len() >= limit {
                return Ok(true);
            }
            after_rowid = r.rowid;
            out.push((key.to_string(), r));
        }
        if got_len < fetch_usize {
            return Ok(false);
        }
    }
}

/// Loads up to `limit` unevaluated query records tagged with `(w.edge_id, w.attempt_id)` across
/// at most `max_partitions` retained hourly partitions bounded by `w`'s time window (plus any hour
/// already in `w.cursor`), reusing `cache`'s bounded LRU of opened partitions.
fn load_window_page(
    cache: &mut PartitionCache,
    w: &WindowRow,
    limit: usize,
    max_partitions: usize,
) -> Result<WindowPage> {
    let mut out = Vec::new();
    let mut cursor_advance: BTreeMap<String, i64> = BTreeMap::new();
    let mut has_more = false;
    let mut visited = 0usize;
    let mut raw_budget = limit.saturating_mul(2).max(1);
    let mut last_completed_hour = w.scan_hour.clone();
    let mut totals = BTreeMap::new();
    let mut authoritative_totals = BTreeMap::new();
    let (lo_hour, hi_hour) = window_hour_bounds(w);
    let store = cache.store.clone();
    let hours: Vec<Timestamp> = cache.hours.iter().map(|(h, _)| *h).collect();
    'hours: for hour in hours {
        let hour_key = super::partition::hour_key(&hour);
        if w.scan_hour
            .as_deref()
            .is_some_and(|sh| crate::blobs::cmp_ts(&hour_key, sh).is_le())
        {
            continue;
        }
        let in_bounds = lo_hour.is_none_or(|lo| hour >= lo) && hi_hour.is_none_or(|hi| hour <= hi);
        let in_cursor = SOURCES
            .iter()
            .any(|&(_, transition)| w.cursor.contains_key(&cursor_key(&hour_key, transition)));
        if !in_bounds && !in_cursor {
            continue;
        }
        if visited >= max_partitions {
            has_more = true;
            break;
        }
        visited += 1;
        let Some(part) = cache.open_mut(hour)? else {
            last_completed_hour = Some(hour_key);
            continue;
        };
        record_partition_transition_totals(
            part,
            &store,
            hour,
            &hour_key,
            w,
            &mut totals,
            &mut authoritative_totals,
        )?;
        let mut shadow = record::LegacyShadowCheck::new(&store, hour);
        // The query log's records, then those only the replay takes (decision record 0043),
        // each after its own cursor.
        for &(table, transition) in SOURCES {
            if !part.has_column(table, "attempt_id") {
                continue;
            }
            let key = cursor_key(&hour_key, transition);
            if load_partition_source_rows(
                part,
                &mut shadow,
                w,
                table,
                &key,
                limit,
                &mut raw_budget,
                &mut out,
                &mut cursor_advance,
            )? {
                has_more = true;
                break 'hours;
            }
        }
        last_completed_hour = Some(hour_key);
    }
    let next_scan_hour = if has_more { last_completed_hour } else { None };
    Ok(WindowPage {
        records: out,
        cursor_advance,
        has_more,
        next_scan_hour,
        totals,
        authoritative_totals,
    })
}

// ---------------------------------------------------------------------------------------------
// Window replay engine

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReplayedRewrite {
    DnsRewrite(RewriteAnswer),
    HostMapping(Vec<IpAddr>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EndpointOutcome {
    Allow,
    Block,
    Rewrite(ReplayedRewrite),
    /// Could not fix the decision before step 4 (profile/special/step 2-3).
    IndeterminateEarly(&'static str),
    /// Steps 1-3 completed cleanly with no block or rewrite, but step 4 or 5 could not be fixed.
    IndeterminateLate(&'static str),
    /// A manifest, config, bundle head or verdict-set head is missing from storage.
    Unavailable(String),
}

enum QueryVerdict {
    Equal,
    FalseBlock,
    FalseAllow,
    Indeterminate,
    Unavailable(String),
}

/// Bounded cache of loaded verdict sets shared across pages and turns of transition replay.
/// Validates the head blob's existence on disk before returning a cached set so retention
/// deletions are observed immediately.
#[derive(Default)]
pub struct SetCache {
    sets: Mutex<HashMap<(String, String), Arc<VerdictSet>>>,
}

impl SetCache {
    fn get(
        &self,
        data_dir: &Path,
        pages: &BlobPages,
        provider: &str,
        head_id: &str,
    ) -> Option<Arc<VerdictSet>> {
        let head_path = crate::blobs::path(data_dir, head_id).ok()?;
        let key = (provider.to_string(), head_id.to_string());
        match head_path.try_exists() {
            Ok(true) => {}
            Ok(false) => {
                if let Ok(mut g) = self.sets.lock() {
                    g.remove(&key);
                }
                return None;
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    path = %head_path.display(),
                    "cannot inspect verdict-set head; treating verdict set as unavailable"
                );
                if let Ok(mut g) = self.sets.lock() {
                    g.remove(&key);
                }
                return None;
            }
        }
        if let Ok(g) = self.sets.lock()
            && let Some(cached) = g.get(&key)
        {
            return Some(Arc::clone(cached));
        }
        let loaded = Arc::new(load_verdict_set_from_blobs(data_dir, pages, head_id)?);
        if let Ok(mut g) = self.sets.lock() {
            if g.len() >= MAX_SET_CACHE {
                g.clear();
            }
            g.insert(key, Arc::clone(&loaded));
        }
        Some(loaded)
    }
}

fn load_verdict_set_from_blobs(data_dir: &Path, pages: &BlobPages, head_id: &str) -> Option<VerdictSet> {
    let head_path = crate::blobs::path(data_dir, head_id).ok()?;
    let head_bytes = std::fs::read(head_path).ok()?;
    let head = VerdictHead::from_bytes(&head_bytes).ok()?;
    let mut header_page = [0u8; picket_bundle::page::PAGE_SIZE];
    pages.read_page(&head.base, 0, &mut header_page).ok()?;
    let idx_path = crate::blobs::path(data_dir, &head.manifest.base_idx.blake3).ok()?;
    let idx_bytes = std::fs::read(idx_path).ok()?;
    let mut set = VerdictSet::load(Arc::from(head_id), &head, &header_page, idx_bytes).ok()?;
    if !head.deltas.is_empty() {
        let mut delta_bufs = Vec::with_capacity(head.deltas.len());
        for d in &head.deltas {
            let dp = crate::blobs::path(data_dir, &d.blake3).ok()?;
            delta_bufs.push(std::fs::read(dp).ok()?);
        }
        let slices: Vec<&[u8]> = delta_bufs.iter().map(Vec::as_slice).collect();
        set = set.apply_deltas(&slices, pages).ok()?;
    }
    (set.checksum() == head.checksum).then_some(set)
}

#[expect(
    clippy::too_many_arguments,
    reason = "replays one bounded page of a window against its revisions and shared caches"
)]
fn evaluate_window(
    c: &Connection,
    caches: &ReplayCaches,
    cold_cache: &cold::ColdCache,
    set_cache: &SetCache,
    model: &Model,
    data_dir: &Path,
    w: &WindowRow,
    records: Vec<(String, Rec)>,
) -> Result<CheckOutcome> {
    let min_query_ts = records
        .iter()
        .map(|(_, r)| r.ts.as_str())
        .min_by(|a, b| crate::blobs::cmp_ts(a, b))
        .map(str::to_string);
    let max_query_ts = records
        .iter()
        .map(|(_, r)| r.ts.as_str())
        .max_by(|a, b| crate::blobs::cmp_ts(a, b))
        .map(str::to_string);
    let mut out = CheckOutcome {
        unavailable: None,
        checked: 0,
        determined: 0,
        indeterminate: 0,
        false_blocks: Vec::new(),
        false_allows: Vec::new(),
        mixed_state: false,
        mixed_state_revisions: BTreeSet::new(),
        next_cursor: w.cursor.clone(),
        min_query_ts,
        max_query_ts,
    };

    // Load required revisions (O, T, and any leftover revisions).
    let prev_rev = match w.prev_object_id.as_deref() {
        Some(id) => match load_revision(c, &w.edge_id, id)? {
            Some(rev) => Some(rev),
            None => {
                out.unavailable = Some(format!("previous manifest {}", picket_api::ids::short_id(id)));
                return Ok(out);
            }
        },
        None => None,
    };
    let target_rev = match w.target_object_id.as_deref() {
        Some(id) => match load_revision(c, &w.edge_id, id)? {
            Some(rev) => Some(rev),
            None => {
                out.unavailable = Some(format!("target manifest {}", picket_api::ids::short_id(id)));
                return Ok(out);
            }
        },
        None => None,
    };
    let mut leftover_revs: Vec<PublishedRevision> = Vec::new();
    for id in &w.leftover_objects {
        match load_revision(c, &w.edge_id, id)? {
            Some(rev) => leftover_revs.push(rev),
            None => {
                out.unavailable = Some(format!("leftover manifest {}", picket_api::ids::short_id(id)));
                return Ok(out);
            }
        }
    }

    // For `start_from_disk`, the single revision is `O`; for normal/resume/after_degraded attempts,
    // the pair is `(O, T)`.
    if w.kind == KIND_START_FROM_DISK && prev_rev.is_none() {
        out.unavailable = Some("start_from_disk window lacks previous manifest".into());
        return Ok(out);
    }
    if w.kind != KIND_START_FROM_DISK && target_rev.is_none() {
        out.unavailable = Some("activation window lacks target manifest".into());
        return Ok(out);
    }

    let env = Env { c, caches, model };
    let cold_access = cold::Access {
        data_dir,
        cache: cold_cache,
    };
    let set_pages = BlobPages {
        data_dir: data_dir.to_path_buf(),
    };

    for (hour_key, r) in records {
        let rowid = r.rowid;
        out.checked += 1;
        let verdict = check_record(
            &env,
            &cold_access,
            set_cache,
            &set_pages,
            data_dir,
            prev_rev.as_ref(),
            target_rev.as_ref(),
            &r,
        )?;
        match verdict {
            QueryVerdict::Equal => {
                out.determined += 1;
            }
            QueryVerdict::Indeterminate => {
                out.indeterminate += 1;
            }
            QueryVerdict::Unavailable(why) => {
                out.unavailable = Some(why);
                return Ok(out);
            }
            QueryVerdict::FalseBlock => {
                out.determined += 1;
                // Mixed-state classification for `after_degraded` and `start_from_disk` windows:
                // check whether any leftover revision blocks this query.
                for lrev in &leftover_revs {
                    match replay_endpoint(
                        &env,
                        &cold_access,
                        set_cache,
                        &set_pages,
                        data_dir,
                        lrev,
                        None,
                        &r,
                    )? {
                        EndpointOutcome::Block => {
                            out.mixed_state = true;
                            out.mixed_state_revisions.insert(lrev.object_id.clone());
                        }
                        EndpointOutcome::Unavailable(why) => {
                            out.unavailable = Some(why);
                            return Ok(out);
                        }
                        _ => {}
                    }
                }
                out.false_blocks.push(r);
            }
            QueryVerdict::FalseAllow => {
                out.determined += 1;
                out.false_allows.push(r);
            }
        }
        let e = out.next_cursor.entry(hour_key).or_insert(0);
        if rowid > *e {
            *e = rowid;
        }
    }

    Ok(out)
}

#[expect(
    clippy::too_many_arguments,
    reason = "evaluates one query record against O and T using shared caches"
)]
fn check_record(
    env: &Env<'_>,
    cold_access: &cold::Access<'_>,
    set_cache: &SetCache,
    set_pages: &BlobPages,
    data_dir: &Path,
    prev_rev: Option<&PublishedRevision>,
    target_rev: Option<&PublishedRevision>,
    r: &Rec,
) -> Result<QueryVerdict> {
    if r.truncated || r.answer_missing || r.temp_allowed {
        return Ok(QueryVerdict::Indeterminate);
    }
    let Some(decision) = r.decision() else {
        return Ok(QueryVerdict::Indeterminate);
    };
    if matches!(decision, Decision::Servfail | Decision::Refused) {
        return Ok(QueryVerdict::Indeterminate);
    }
    if r.reason.as_ref().is_some_and(|x| {
        matches!(
            x.kind,
            MatchKind::Forward | MatchKind::Local | MatchKind::TempAllow
        )
    }) {
        return Ok(QueryVerdict::Indeterminate);
    }
    if r.fw_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<picket_api::logs::FwInfo>(s).ok())
        .is_some_and(|f| f.servfail.is_some())
    {
        return Ok(QueryVerdict::Indeterminate);
    }
    let qtype = r.qtype_num();
    if qtype == 0 || qtype == rtype::ANY {
        return Ok(QueryVerdict::Indeterminate);
    }

    // Evaluate against endpoint O and endpoint T.
    // - `start_from_disk` has `prev_rev = Some(O), target_rev = None`: judge against O alone.
    // - Initial activation with no previous manifest has `prev_rev = None, target_rev = Some(T)`:
    //   an unconfigured edge has no blocks or rewrites (`Allow`), so compare against `(Allow, T)`.
    let o_out = match prev_rev {
        Some(rev) => replay_endpoint(
            env,
            cold_access,
            set_cache,
            set_pages,
            data_dir,
            rev,
            target_rev,
            r,
        )?,
        None => EndpointOutcome::Allow,
    };
    if let EndpointOutcome::Unavailable(why) = o_out {
        return Ok(QueryVerdict::Unavailable(why));
    }
    let t_out = match target_rev {
        Some(rev) => replay_endpoint(env, cold_access, set_cache, set_pages, data_dir, rev, prev_rev, r)?,
        None => o_out.clone(),
    };
    if let EndpointOutcome::Unavailable(why) = t_out {
        return Ok(QueryVerdict::Unavailable(why));
    }

    Ok(compare_outcomes(decision, r, qtype, &o_out, &t_out))
}

fn compare_outcomes(
    decision: Decision,
    r: &Rec,
    qtype: u16,
    o: &EndpointOutcome,
    t: &EndpointOutcome,
) -> QueryVerdict {
    let any_indet = matches!(
        o,
        EndpointOutcome::IndeterminateEarly(_) | EndpointOutcome::IndeterminateLate(_)
    ) || matches!(
        t,
        EndpointOutcome::IndeterminateEarly(_) | EndpointOutcome::IndeterminateLate(_)
    );
    match decision {
        Decision::Block => {
            if matches!(o, EndpointOutcome::Block) || matches!(t, EndpointOutcome::Block) {
                QueryVerdict::Equal
            } else if any_indet {
                QueryVerdict::Indeterminate
            } else {
                QueryVerdict::FalseBlock
            }
        }
        Decision::Allow => {
            if matches!(o, EndpointOutcome::Allow) || matches!(t, EndpointOutcome::Allow) {
                QueryVerdict::Equal
            } else if any_indet {
                QueryVerdict::Indeterminate
            } else {
                QueryVerdict::FalseAllow
            }
        }
        Decision::Rewrite => {
            let mo = match o {
                EndpointOutcome::Rewrite(rw) => rewrite_matches_record(r, qtype, rw),
                EndpointOutcome::IndeterminateEarly(_) => RewriteMatch::Indeterminate,
                _ => RewriteMatch::Differs,
            };
            let mt = match t {
                EndpointOutcome::Rewrite(rw) => rewrite_matches_record(r, qtype, rw),
                EndpointOutcome::IndeterminateEarly(_) => RewriteMatch::Indeterminate,
                _ => RewriteMatch::Differs,
            };
            match (mo, mt) {
                (RewriteMatch::Matches, _) | (_, RewriteMatch::Matches) => QueryVerdict::Equal,
                (RewriteMatch::Indeterminate, _) | (_, RewriteMatch::Indeterminate) => {
                    QueryVerdict::Indeterminate
                }
                (RewriteMatch::Differs, RewriteMatch::Differs) => QueryVerdict::FalseAllow,
            }
        }
        Decision::Refused | Decision::Servfail => QueryVerdict::Indeterminate,
    }
}

/// Returns `true` when the edge's serving pipeline actually reached step 4 (sync lookups) for
/// `r`, rather than returning earlier at steps 0–3 (`Forward`, `Local`, `TempAllow`, step-2
/// `Allow`, step-3 query-stage `Block`/`Rewrite`/`HostMapping`).
fn step4_ran_on_edge(r: &Rec) -> bool {
    if r.temp_allowed {
        return false;
    }
    match r.decision() {
        Some(Decision::Allow) => r.reason.as_ref().is_none_or(|x| x.step >= 3),
        Some(Decision::Block) => r.reason.as_ref().is_some_and(|x| x.step >= 4),
        Some(Decision::Rewrite) => r.reason.as_ref().is_some_and(|x| x.step >= 5),
        _ => false,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "replays one endpoint revision against a query record using shared caches"
)]
fn replay_endpoint(
    env: &Env<'_>,
    cold_access: &cold::Access<'_>,
    set_cache: &SetCache,
    set_pages: &BlobPages,
    data_dir: &Path,
    rev: &PublishedRevision,
    other_rev: Option<&PublishedRevision>,
    r: &Rec,
) -> Result<EndpointOutcome> {
    let Some(qval) = r.qname_value() else {
        return Ok(EndpointOutcome::IndeterminateEarly("bad_qname"));
    };
    let qtype = r.qtype_num();
    let Some(client_ip) = r.client_ip.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()) else {
        return Ok(EndpointOutcome::IndeterminateEarly("bad_client_ip"));
    };

    // 1. Choose profile in this revision (respecting admitted_sources, clients, default_profile).
    let (profile_id, profile, matched_client) = match choose_profile(&rev.config, r, client_ip) {
        ProfileChoice::Chosen(pid, prof, client) => (pid, prof, client),
        ProfileChoice::Refused => return Ok(EndpointOutcome::IndeterminateEarly("profile_refused")),
        ProfileChoice::Indeterminate(why) => return Ok(EndpointOutcome::IndeterminateEarly(why)),
    };

    // 2. Non-bundle special names and forward zones in this revision.
    let qlabels = match &qval {
        Value::Name(l) => l,
        Value::Ip(_) => return Ok(EndpointOutcome::IndeterminateEarly("bad_qname")),
    };
    let Ok(qwire) = WireName::from_labels(qlabels.iter().map(Vec::as_slice)) else {
        return Ok(EndpointOutcome::IndeterminateEarly("bad_qname"));
    };
    let qn = qwire.as_name();
    let special = picket_wire::special::SpecialName::of(qn);
    if special.fixed().is_some() {
        return Ok(EndpointOutcome::IndeterminateEarly("local_zone"));
    }
    if is_managed_listener_name(&rev.config, qn) {
        return Ok(EndpointOutcome::IndeterminateEarly("managed_name"));
    }
    let covered_by_zone = is_covered_by_forward_zone(&rev.config, profile, qn);
    if covered_by_zone {
        return Ok(EndpointOutcome::IndeterminateEarly("forward_zone"));
    }
    if special.private_route(
        qn,
        picket_wire::types::class::IN,
        profile.private_reverse == PrivateReverse::Nxdomain,
    ) {
        return Ok(EndpointOutcome::IndeterminateEarly(
            if picket_wire::reverse::is_private_reverse(qn) {
                "private_reverse"
            } else {
                "local_zone"
            },
        ));
    }

    // Build client context for rich rules ($client, $ctag) strictly from this revision's matched
    // client (mirroring the edge's `who_names()`).
    let client_ctx = build_client_ctx(client_ip, matched_client);

    // Resolve all allow & block bundles named by this profile at this revision's heads. A bundle
    // omitted from `manifest.bundles` (`missing_heads` in `edges/render.rs`) is skipped as no
    // match, matching `filter::ladder` on the edge; a head named in the manifest that cannot be
    // loaded from storage remains `Unavailable`.
    let mut allow_bundles: Vec<(String, BundleAt)> = Vec::with_capacity(profile.allow.len());
    for bid in &profile.allow {
        let Some(head_id) = rev.config.bundles.get(bid) else {
            continue;
        };
        let at = BundleAt::resolve(
            env.caches,
            env.c,
            env.model,
            bid,
            &BundleVersion::Plain(head_id.clone()),
        )?;
        if let Some(u) = at.unavailable() {
            return Ok(EndpointOutcome::Unavailable(format!(
                "bundle {} head {}: {}",
                u.bundle, u.head, u.reason
            )));
        }
        allow_bundles.push((head_id.clone(), at));
    }

    let mut block_bundles: Vec<(String, BundleAt)> = Vec::with_capacity(profile.block.len());
    for bid in &profile.block {
        let Some(head_id) = rev.config.bundles.get(bid) else {
            continue;
        };
        let at = BundleAt::resolve(
            env.caches,
            env.c,
            env.model,
            bid,
            &BundleVersion::Plain(head_id.clone()),
        )?;
        if let Some(u) = at.unavailable() {
            return Ok(EndpointOutcome::Unavailable(format!(
                "bundle {} head {}: {}",
                u.bundle, u.head, u.reason
            )));
        }
        block_bundles.push((head_id.clone(), at));
    }

    // 3. Step 2: allow bundles (query stage).
    let mut allowed = false;
    for (_head_id, at) in &allow_bundles {
        let cands = gather_for_bundle(env, at, profile_id, &qval, qtype)?;
        if cands.partial {
            return Ok(EndpointOutcome::IndeterminateEarly("partial_candidates"));
        }
        let res = client_ctx.eval(&cands, &qval, qtype);
        if res.outcome == Outcome::Allow {
            allowed = true;
            break;
        }
    }

    // 4. Step 3: block bundles (query stage), if not allowed at step 2.
    let mut exception = false;
    if !allowed {
        let mut step3_indet: Option<&'static str> = None;
        for (head_id, at) in &block_bundles {
            let cands = gather_for_bundle(env, at, profile_id, &qval, qtype)?;
            if cands.partial {
                step3_indet = Some("partial_candidates");
                break;
            }
            let res = client_ctx.eval(&cands, &qval, qtype);
            let mut entry = (cands, res);
            if r.cold_unchecked.iter().any(|b| b == &at.bundle) {
                let logged_cold_read = r.reason.as_ref().is_some_and(|x| {
                    x.cold == Some(true)
                        && x.stage == Stage::Query
                        && x.bundle.as_deref() == Some(at.bundle.as_str())
                });
                if !logged_cold_read {
                    if !at.spec().is_some_and(attribution::may_have_cold) {
                        step3_indet = Some("cold_unchecked");
                        break;
                    }
                    let before = entry.1.outcome.clone();
                    let synth = single_bundle_versions(&at.bundle, head_id);
                    if let Some(why) = attribution::edge_view_for_bundle(
                        env,
                        cold_access,
                        &synth,
                        at,
                        &qval,
                        &client_ctx,
                        qtype,
                        &mut entry,
                    )? {
                        step3_indet = Some(why);
                        break;
                    }
                    if entry.1.outcome != before {
                        step3_indet = Some("cold_unchecked");
                        break;
                    }
                }
            }
            match entry.1.outcome {
                Outcome::Block => return Ok(EndpointOutcome::Block),
                Outcome::Rewrite(ans) => {
                    return Ok(EndpointOutcome::Rewrite(ReplayedRewrite::DnsRewrite(ans)));
                }
                Outcome::HostMapping(ips) => {
                    let null_ip = profile.block_response.kind == BlockResponseType::NullIp;
                    if host_mapping_rewrites(qtype, &ips, null_ip) {
                        return Ok(EndpointOutcome::Rewrite(ReplayedRewrite::HostMapping(ips)));
                    }
                    return Ok(EndpointOutcome::Block);
                }
                Outcome::Exception => {
                    exception = true;
                }
                Outcome::None | Outcome::Allow | Outcome::InScope => {}
            }
        }
        if let Some(why) = step3_indet {
            return Ok(EndpointOutcome::IndeterminateEarly(why));
        }
    }

    // 5. Step 4: before_answer lookup providers (if not allowed at step 2).
    // Uncertainty at step 4 (where an unlogged/conflicting provider could either Block or continue)
    // is carried into step 5: if step 5 proves a determined Block, this endpoint blocks regardless
    // of step 4; otherwise the endpoint remains IndeterminateLate.
    let mut step4_indet: Option<&'static str> = None;
    if !allowed {
        let q_ts = r.time().unwrap_or_else(Timestamp::now);
        let logged_lookups: Vec<LookupItem> = r
            .lookups_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let not_loaded_sets: Vec<String> = serde_json::from_str::<Versions>(&r.versions_json)
            .map(|v| v.not_loaded.verdict_sets)
            .unwrap_or_default();
        let qname_lower = r.qname.to_ascii_lowercase();

        for att in &profile.lookup_providers {
            if att.timing != LookupTiming::BeforeAnswer {
                continue;
            }
            let Some(pcfg) = rev.config.lookup_providers.get(&att.provider) else {
                continue;
            };
            match provider_in_scope(env, rev, profile_id, pcfg, att, &qval, &client_ctx, qtype)? {
                ScopeResult::OutOfScope => continue,
                ScopeResult::InScope => {}
                ScopeResult::Indeterminate(why) => {
                    step4_indet.get_or_insert(why);
                    continue;
                }
                ScopeResult::Unavailable(why) => return Ok(EndpointOutcome::Unavailable(why)),
            }

            let calls_live = qtype != rtype::ANY
                && pcfg
                    .settings
                    .scope
                    .qtypes
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case(&r.qtype));
            let logged = logged_lookups
                .iter()
                .find(|l| l.provider == att.provider && l.generation == pcfg.cache_generation);

            // Look up this endpoint's verdict-set head, if the manifest names one and the edge
            // did not report the set as not loaded (SSD-less edge, `unload_sets`, pending SSD
            // load, or headroom-detached set).
            let set_not_loaded = not_loaded_sets.iter().any(|p| p == &att.provider);
            let set_rec = if set_not_loaded {
                None
            } else if let Some(set_head) = rev.config.verdict_sets.get(&att.provider) {
                let Some(set) = set_cache.get(data_dir, set_pages, &att.provider, set_head) else {
                    return Ok(EndpointOutcome::Unavailable(format!(
                        "verdict_set {} head {}",
                        att.provider,
                        picket_api::ids::short_id(set_head)
                    )));
                };
                match set.lookup(&qname_lower, set_pages) {
                    Ok(Some(vrec))
                        if crate::lookups::store::is_live(
                            &pcfg.settings.cache,
                            vrec.verdict,
                            vrec.obtained_at,
                            q_ts,
                        ) =>
                    {
                        Some(vrec)
                    }
                    Ok(_) => None,
                    Err(_) => {
                        return Ok(EndpointOutcome::Unavailable(format!(
                            "verdict_set {} head {} unreadable",
                            att.provider,
                            picket_api::ids::short_id(set_head)
                        )));
                    }
                }
            } else {
                None
            };

            let provider_ran_on_edge = || -> Result<bool> {
                if !step4_ran_on_edge(r)
                    || r.profile.as_deref().is_some_and(|p| p != profile_id)
                    || logged_lookups
                        .iter()
                        .any(|l| l.provider == att.provider && l.generation != pcfg.cache_generation)
                {
                    return Ok(false);
                }
                let Some(other) = other_rev else {
                    return Ok(true);
                };
                // Corroborate with the paired revision using its own resolved profile and client
                // context; missing data in this probe leaves execution unconfirmed rather than
                // aborting replay before the paired endpoint runs.
                Ok(match choose_profile(&other.config, r, client_ip) {
                    ProfileChoice::Chosen(other_pid, other_prof, other_client) if other_pid == profile_id => {
                        let other_att = other_prof.lookup_providers.iter().find(|oa| {
                            oa.provider == att.provider && oa.timing == LookupTiming::BeforeAnswer
                        });
                        let other_pcfg = other
                            .config
                            .lookup_providers
                            .get(&att.provider)
                            .filter(|opc| opc.cache_generation == pcfg.cache_generation);
                        match (other_att, other_pcfg) {
                            (Some(oa), Some(opc)) => {
                                let other_client_ctx = build_client_ctx(client_ip, other_client);
                                matches!(
                                    provider_in_scope(
                                        env,
                                        other,
                                        other_pid,
                                        opc,
                                        oa,
                                        &qval,
                                        &other_client_ctx,
                                        qtype,
                                    )?,
                                    ScopeResult::InScope
                                )
                            }
                            _ => false,
                        }
                    }
                    _ => false,
                })
            };

            if let Some(vrec) = set_rec {
                // `LookupClient::lookup_sync` checks `check_name` before RAM and the verdict set,
                // and an uncached live item (`!item.cached`) alongside a live set record proves
                // the edge did not consult the set (e.g. SSD-less edge or unattached set), so
                // decide from the logged item. For cached items, `sync_attempt` checks RAM before
                // the verdict set while `activate_set_base` retains RAM entries strictly newer
                // than the set's `obtained_at`.
                if let Some(item) = logged {
                    if !item.cached {
                        if logged_item_blocks(item, calls_live, pcfg.settings.fail_mode) {
                            return Ok(EndpointOutcome::Block);
                        }
                        continue;
                    }
                    if let Some(logged_vk) = lookup_verdict_kind(item.verdict) {
                        let ram_could_win = match item.obtained_at {
                            Some(at) => {
                                at > vrec.obtained_at
                                    && crate::lookups::store::is_live(
                                        &pcfg.settings.cache,
                                        logged_vk,
                                        at,
                                        q_ts,
                                    )
                            }
                            None => true,
                        };
                        let set_blocks =
                            set_verdict_blocks(vrec.verdict, calls_live, pcfg.settings.fail_mode);
                        if ram_could_win {
                            let logged_blocks = logged_item_blocks(item, calls_live, pcfg.settings.fail_mode);
                            if logged_blocks != set_blocks {
                                step4_indet.get_or_insert("ram_vs_set_verdict_conflict");
                                continue;
                            }
                        }
                        if set_blocks {
                            return Ok(EndpointOutcome::Block);
                        }
                        continue;
                    }
                } else if !provider_ran_on_edge()? {
                    // The lookup never executed for this provider/generation on the edge (e.g.
                    // step-3 block or step-2 allow), so an unobserved RAM entry strictly newer
                    // than `vrec.obtained_at` could override the set verdict.
                    step4_indet.get_or_insert("unlogged_provider_verdict");
                    continue;
                } else if !calls_live && set_verdict_blocks(vrec.verdict, calls_live, pcfg.settings.fail_mode)
                {
                    // For a cache-only qtype (`!calls_live`), a strictly newer RAM `Clean`/`Unknown`
                    // overriding a set `Block` turns into an unlogged `SyncResult::Miss`; treat as
                    // indeterminate rather than raising a spurious false allow.
                    step4_indet.get_or_insert("ram_vs_set_verdict_conflict");
                    continue;
                }
                if set_verdict_blocks(vrec.verdict, calls_live, pcfg.settings.fail_mode) {
                    return Ok(EndpointOutcome::Block);
                }
                continue;
            }

            // Verdict-set miss (or no set): check logged sync lookup for this provider and cache
            // generation. For a cache-only qtype (`!calls_live`), a missing lookup item confirms a
            // RAM+set miss only when step 4 actually executed for this provider and generation on
            // the edge; otherwise RAM could hold a live Block verdict that `cache_only` applies.
            if let Some(item) = logged {
                if logged_item_blocks(item, calls_live, pcfg.settings.fail_mode) {
                    return Ok(EndpointOutcome::Block);
                }
            } else if calls_live || !provider_ran_on_edge()? {
                step4_indet.get_or_insert("unlogged_provider_verdict");
            }
        }
    }

    // 6. Step 5: response checks.
    let run_step5 = match profile.response_checks {
        ResponseChecks::All => true,
        ResponseChecks::SkipAfterAllow => !allowed && !exception,
    };
    if !run_step5 || block_bundles.is_empty() {
        if let Some(why) = step4_indet {
            return Ok(EndpointOutcome::IndeterminateLate(why));
        }
        return Ok(EndpointOutcome::Allow);
    }

    // A query-stage block returned before contacting upstream, so there is no upstream answer to
    // run step 5 on.
    let has_upstream =
        r.answer_wire.is_some() || r.upstream_json.is_some() || r.decision() == Some(Decision::Allow);
    if !has_upstream {
        return Ok(EndpointOutcome::IndeterminateLate(
            step4_indet.unwrap_or("query_stage_block_no_upstream"),
        ));
    }

    let av = r.answer_values();
    let staged = av.staged_with_qtype(qtype);
    let mut step5_indet: Option<&'static str> = None;

    for (stage, val, vt) in staged {
        let mut val_allowed = false;
        for (_head_id, at) in &allow_bundles {
            let cands = gather_for_bundle(env, at, profile_id, val, vt)?;
            if cands.partial {
                step5_indet.get_or_insert("partial_candidates");
                val_allowed = true; // stop checking this value's blocks, indeterminate wins
                break;
            }
            let res = client_ctx.eval(&cands, val, vt);
            if res.outcome == Outcome::Allow {
                val_allowed = true;
                break;
            }
        }
        if val_allowed {
            continue;
        }
        for (head_id, at) in &block_bundles {
            let cands = gather_for_bundle(env, at, profile_id, val, vt)?;
            if cands.partial {
                step5_indet.get_or_insert("partial_candidates");
                break;
            }
            let res = client_ctx.eval(&cands, val, vt);
            let mut entry = (cands, res);
            if r.cold_unchecked.iter().any(|b| b == &at.bundle) {
                let logged_cold_read = r.reason.as_ref().is_some_and(|x| {
                    x.cold == Some(true)
                        && x.stage == stage
                        && x.bundle.as_deref() == Some(at.bundle.as_str())
                        && x.value.as_deref().is_some_and(|lv| value_matches_text(val, lv))
                });
                if !logged_cold_read {
                    if !at.spec().is_some_and(attribution::may_have_cold) {
                        step5_indet.get_or_insert("cold_unchecked");
                        break;
                    }
                    let before = entry.1.outcome.clone();
                    let synth = single_bundle_versions(&at.bundle, head_id);
                    if let Some(why) = attribution::edge_view_for_bundle(
                        env,
                        cold_access,
                        &synth,
                        at,
                        val,
                        &client_ctx,
                        vt,
                        &mut entry,
                    )? {
                        step5_indet.get_or_insert(why);
                        break;
                    }
                    if entry.1.outcome != before {
                        step5_indet.get_or_insert("cold_unchecked");
                        break;
                    }
                }
            }
            match entry.1.outcome {
                Outcome::Block | Outcome::HostMapping(_) => return Ok(EndpointOutcome::Block),
                // `filter::ladder` stops scanning block bundles on a winning rewrite, and
                // `response_checks` ignores a rewrite verdict for that value while continuing to
                // check subsequent response values.
                Outcome::Rewrite(_) => break,
                Outcome::Exception | Outcome::None | Outcome::Allow | Outcome::InScope => {}
            }
        }
    }

    if let Some(why) = step4_indet.or(step5_indet) {
        return Ok(EndpointOutcome::IndeterminateLate(why));
    }
    Ok(EndpointOutcome::Allow)
}

/// True when `item` represents `Source::NameCheck` (an uncached `Unknown` with no `obtained_at`),
/// which `LookupClient::lookup_sync` returns before checking RAM, the verdict set, or `cache_only`.
fn is_name_check_unknown(item: &LookupItem) -> bool {
    item.verdict == LookupVerdict::Unknown && !item.cached && item.obtained_at.is_none()
}

fn lookup_verdict_kind(v: LookupVerdict) -> Option<VerdictKind> {
    match v {
        LookupVerdict::Block => Some(VerdictKind::Block),
        LookupVerdict::Clean => Some(VerdictKind::Clean),
        LookupVerdict::Unknown => Some(VerdictKind::Unknown),
        LookupVerdict::Timeout | LookupVerdict::Error | LookupVerdict::Rejected => None,
    }
}

/// Matches `cache_only(calls_live, ...)` + `SyncOutcome::blocks(fail_mode)` for a verdict-set hit:
/// `Block` always blocks, `Clean` never blocks, and `Unknown` blocks only when live calls are
/// enabled and `fail_mode == FailMode::Closed`.
fn set_verdict_blocks(v: VerdictKind, calls_live: bool, fail_mode: FailMode) -> bool {
    match v {
        VerdictKind::Block => true,
        VerdictKind::Clean => false,
        VerdictKind::Unknown => calls_live && fail_mode == FailMode::Closed,
    }
}

/// Matches `SyncOutcome::blocks(fail_mode)` for a logged sync lookup item.
fn logged_item_blocks(item: &LookupItem, calls_live: bool, fail_mode: FailMode) -> bool {
    match item.verdict {
        LookupVerdict::Block => true,
        LookupVerdict::Clean => false,
        LookupVerdict::Unknown => {
            (calls_live || is_name_check_unknown(item)) && fail_mode == FailMode::Closed
        }
        LookupVerdict::Timeout | LookupVerdict::Error | LookupVerdict::Rejected => {
            calls_live && fail_mode == FailMode::Closed
        }
    }
}

enum ScopeResult {
    InScope,
    OutOfScope,
    Indeterminate(&'static str),
    Unavailable(String),
}

#[expect(
    clippy::too_many_arguments,
    reason = "replays one provider attachment's scope bundles"
)]
fn provider_in_scope(
    env: &Env<'_>,
    rev: &PublishedRevision,
    profile_id: &str,
    pcfg: &picket_api::edge_config::LookupProviderConfig,
    att: &LookupAttachment,
    qval: &Value,
    client_ctx: &ClientCtx,
    qtype: u16,
) -> Result<ScopeResult> {
    for bid in pcfg
        .settings
        .scope
        .exclude_bundles
        .iter()
        .chain(att.exclude_bundles.iter())
    {
        match in_scope_bundle(env, rev, profile_id, bid, qval, client_ctx, qtype)? {
            ScopeBundleMatch::Hit => return Ok(ScopeResult::OutOfScope),
            ScopeBundleMatch::Miss => {}
            ScopeBundleMatch::Partial => return Ok(ScopeResult::Indeterminate("partial_scope")),
            ScopeBundleMatch::Unavailable(why) => return Ok(ScopeResult::Unavailable(why)),
        }
    }
    for list in [&pcfg.settings.scope.include_bundles, &att.include_bundles] {
        if list.is_empty() {
            continue;
        }
        let mut any = false;
        let mut partial = false;
        for bid in list {
            match in_scope_bundle(env, rev, profile_id, bid, qval, client_ctx, qtype)? {
                ScopeBundleMatch::Hit => {
                    any = true;
                    break;
                }
                ScopeBundleMatch::Miss => {}
                ScopeBundleMatch::Partial => partial = true,
                ScopeBundleMatch::Unavailable(why) => return Ok(ScopeResult::Unavailable(why)),
            }
        }
        if !any {
            return Ok(if partial {
                ScopeResult::Indeterminate("partial_scope")
            } else {
                ScopeResult::OutOfScope
            });
        }
    }
    Ok(ScopeResult::InScope)
}

enum ScopeBundleMatch {
    Hit,
    Miss,
    Partial,
    Unavailable(String),
}

fn in_scope_bundle(
    env: &Env<'_>,
    rev: &PublishedRevision,
    profile_id: &str,
    bid: &str,
    qval: &Value,
    client_ctx: &ClientCtx,
    qtype: u16,
) -> Result<ScopeBundleMatch> {
    let Some(head_id) = rev.config.bundles.get(bid) else {
        return Ok(ScopeBundleMatch::Miss);
    };
    let at = BundleAt::resolve(
        env.caches,
        env.c,
        env.model,
        bid,
        &BundleVersion::Plain(head_id.clone()),
    )?;
    if let Some(u) = at.unavailable() {
        return Ok(ScopeBundleMatch::Unavailable(format!(
            "scope bundle {} head {}: {}",
            u.bundle, u.head, u.reason
        )));
    }
    let cands = gather_for_bundle(env, &at, profile_id, qval, qtype)?;
    if cands.partial {
        return Ok(ScopeBundleMatch::Partial);
    }
    let res = client_ctx.eval(&cands, qval, qtype);
    if matches!(res.outcome, Outcome::None | Outcome::Exception) {
        Ok(ScopeBundleMatch::Miss)
    } else {
        Ok(ScopeBundleMatch::Hit)
    }
}

fn gather_for_bundle(
    env: &Env<'_>,
    at: &BundleAt,
    profile_id: &str,
    val: &Value,
    qtype: u16,
) -> Result<Arc<super::replay::Candidates>> {
    let mut canonical = val.clone();
    canonical.canonicalize();
    let key = CandKey {
        versions: at.head_id().unwrap_or("").to_string(),
        bundle: at.bundle.clone(),
        profile: profile_id.to_string(),
        value: canonical,
        qtype,
        retained: false,
    };
    super::replay::candidates(env.c, env.caches, at, key)
}

fn single_bundle_versions(bundle: &str, head_id: &str) -> Versions {
    let mut v = Versions::default();
    v.bundles
        .insert(bundle.to_string(), BundleVersion::Plain(head_id.to_string()));
    v
}

fn value_matches_text(val: &Value, text: &str) -> bool {
    match val {
        Value::Ip(ip) => text
            .parse::<IpAddr>()
            .ok()
            .is_some_and(|t| t.to_canonical() == ip.to_canonical()),
        Value::Name(_) => Value::name_from_log(text).is_some_and(|other| {
            let mut a = val.clone();
            let mut b = other;
            a.canonicalize();
            b.canonicalize();
            a == b
        }),
    }
}

// ---------------------------------------------------------------------------------------------
// Profile choice, special names, forward zones, and rewrite comparison

fn is_mac(s: &str) -> bool {
    s.len() == 17
        && s.split(':').count() == 6
        && s.split(':').all(|p| {
            p.len() == 2
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn parse_range(s: &str) -> Option<IpNet> {
    let s = s.trim();
    if let Ok(n) = s.parse::<IpNet>() {
        return Some(canonical_net(n.trunc()));
    }
    s.parse::<IpAddr>().ok().map(|ip| IpNet::from(ip.to_canonical()))
}

fn canonical_net(n: IpNet) -> IpNet {
    match n {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => match v6.addr().to_ipv4_mapped() {
            Some(v4) => Ipv4Net::new(v4, v6.prefix_len() - 96).map(IpNet::V4).unwrap_or(n),
            None => n,
        },
        _ => n,
    }
}

fn net_contains(n: IpNet, ip: IpAddr) -> bool {
    match (n, ip.to_canonical()) {
        (IpNet::V4(net), IpAddr::V4(v4)) => net.contains(&v4),
        (IpNet::V6(net), IpAddr::V6(v6)) => net.contains(&v6),
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admit {
    Yes,
    No,
    /// Admission depends on a MAC entry (raw MAC or client MACs) while the record does not carry
    /// the device's raw MAC.
    UnknownMac,
}

enum ProfileChoice<'a> {
    Chosen(&'a str, &'a Profile, Option<&'a Client>),
    Refused,
    Indeterminate(&'static str),
}

/// Evaluates `profile.admitted_sources` exactly like the edge's `Clients::admission` (ranges, raw
/// MACs, and named clients expanded to their `source_ips` and `macs`). Returns `Admit::UnknownMac`
/// when `mac` is unavailable (`None`), no IP range admitted `ip`, and at least one MAC-based
/// admission entry exists on `profile`.
fn profile_admits(cfg: &PublishedConfig, profile: &Profile, ip: IpAddr, mac: Option<&str>) -> Admit {
    let ip = ip.to_canonical();
    let mut has_mac_entry = false;
    for entry in &profile.admitted_sources {
        if let Some(net) = parse_range(entry) {
            if net_contains(net, ip) {
                return Admit::Yes;
            }
        } else if is_mac(&entry.to_ascii_lowercase()) {
            has_mac_entry = true;
            if mac.is_some_and(|m| m.eq_ignore_ascii_case(entry)) {
                return Admit::Yes;
            }
        } else if let Some(c) = cfg.clients.iter().find(|c| c.name == *entry) {
            if !c.macs.is_empty() {
                has_mac_entry = true;
            }
            if mac.is_some_and(|m| c.macs.iter().any(|cm| cm.eq_ignore_ascii_case(m))) {
                return Admit::Yes;
            }
            if c.source_ips
                .iter()
                .filter_map(|s| parse_range(s))
                .any(|n| net_contains(n, ip))
            {
                return Admit::Yes;
            }
        }
    }
    if mac.is_none() && has_mac_entry {
        Admit::UnknownMac
    } else {
        Admit::No
    }
}

/// Chooses the profile and matching client entry in `cfg` for `r` (edge.md §5 "Profile choice").
/// Returns `ProfileChoice::Indeterminate` whenever profile selection or admission depends on a
/// device MAC that the log record does not carry (the edge logs a known client's name instead of
/// its raw MAC).
fn choose_profile<'a>(cfg: &'a PublishedConfig, r: &Rec, client_ip: IpAddr) -> ProfileChoice<'a> {
    let dev_mac = r.device.as_deref().filter(|d| is_mac(&d.to_ascii_lowercase()));

    // First-client-per-prefix mapping matching `Clients::build` + `Clients::range_clients` in
    // `apps/picket-edge/src/dns/profiles.rs`: each normalized CIDR belongs solely to the first
    // client that lists it, and `range_matches` iterates every matching prefix in that map,
    // sorted most specific first (ties: first listed client).
    let mut prefix_owner: HashMap<IpNet, (usize, &Client)> = HashMap::new();
    for (idx, c) in cfg
        .clients
        .iter()
        .take(picket_api::edge_limits::CLIENTS)
        .enumerate()
    {
        for s in c.source_ips.iter().take(picket_api::edge_limits::CLIENT_SOURCES) {
            if let Some(net) = parse_range(s) {
                prefix_owner.entry(net).or_insert((idx, c));
            }
        }
    }
    let mut range_matches: Vec<(u8, usize, &Client)> = prefix_owner
        .into_iter()
        .filter(|(net, _)| net_contains(*net, client_ip))
        .map(|(net, (idx, c))| {
            let plen = match net {
                IpNet::V4(v4) => v4.prefix_len(),
                IpNet::V6(v6) => v6.prefix_len(),
            };
            (plen, idx, c)
        })
        .collect();
    range_matches.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));

    let mac_client = dev_mac.and_then(|m| {
        cfg.clients
            .iter()
            .take(picket_api::edge_limits::CLIENTS)
            .find(|c| {
                c.macs
                    .iter()
                    .take(picket_api::edge_limits::CLIENT_SOURCES)
                    .any(|cm| cm.eq_ignore_ascii_case(m))
            })
    });
    let naming_client = mac_client.or_else(|| range_matches.first().map(|(_, _, c)| *c));

    // Helper: check admission of `pid`, surfacing `UnknownMac` as indeterminate rather than
    // silently rejecting and falling through to another profile.
    enum TryProfile<'a> {
        Admitted(&'a str, &'a Profile),
        Rejected,
        UnknownMac,
    }
    let try_profile = |pid: &str| -> TryProfile<'a> {
        let Some((k, p)) = cfg.profiles.get_key_value(pid) else {
            return TryProfile::Rejected;
        };
        match profile_admits(cfg, p, client_ip, dev_mac) {
            Admit::Yes => TryProfile::Admitted(k.as_str(), p),
            Admit::No => TryProfile::Rejected,
            Admit::UnknownMac => TryProfile::UnknownMac,
        }
    };

    // When the record lacks a raw MAC, any client with configured MACs (with or without a profile,
    // since MAC-matched clients also supply `$client`/`$ctag` names and tags even on
    // `listener_endpoint`) could match the packet if a client name hid the MAC (or
    // `selected == client_mac`). If `r.device` is `None`, the edge's `log_name` saw neither a
    // naming client nor a MAC.
    if dev_mac.is_none()
        && (r.selected.as_deref() == Some("client_mac") || r.device.is_some())
        && cfg.clients.iter().any(|c| !c.macs.is_empty())
    {
        return ProfileChoice::Indeterminate("mac_identity_unavailable");
    }

    // 1. Named listener endpoint (DoH path or DoT SNI).
    if r.selected.as_deref() == Some("listener_endpoint") {
        let Some(pid) = r.profile.as_deref() else {
            return ProfileChoice::Refused;
        };
        return match try_profile(pid) {
            TryProfile::Admitted(k, p) => ProfileChoice::Chosen(k, p, naming_client),
            TryProfile::Rejected => ProfileChoice::Refused,
            TryProfile::UnknownMac => ProfileChoice::Indeterminate("mac_admission_unavailable"),
        };
    }

    // 2. Client by MAC.
    if let Some(c) = mac_client
        && let Some(pid) = c.profile.as_deref()
    {
        match try_profile(pid) {
            TryProfile::Admitted(k, p) => return ProfileChoice::Chosen(k, p, Some(c)),
            TryProfile::UnknownMac => return ProfileChoice::Indeterminate("mac_admission_unavailable"),
            TryProfile::Rejected => {}
        }
    }

    // 3. Clients by source IP range (most specific first).
    for (_, _, c) in &range_matches {
        if let Some(pid) = c.profile.as_deref() {
            match try_profile(pid) {
                TryProfile::Admitted(k, p) => {
                    return ProfileChoice::Chosen(k, p, naming_client.or(Some(*c)));
                }
                TryProfile::UnknownMac => {
                    return ProfileChoice::Indeterminate("mac_admission_unavailable");
                }
                TryProfile::Rejected => {}
            }
        }
    }

    // 4. Default profile.
    if let Some(dp) = cfg.default_profile.as_deref() {
        match try_profile(dp) {
            TryProfile::Admitted(k, p) => return ProfileChoice::Chosen(k, p, naming_client),
            TryProfile::UnknownMac => return ProfileChoice::Indeterminate("mac_admission_unavailable"),
            TryProfile::Rejected => {}
        }
    }

    // Fallback for minimal scripted records/configs that omit `selected` and `default_profile`:
    // use the record's logged profile if present and admitted in this config.
    if r.selected.is_none()
        && let Some(pid) = r.profile.as_deref()
    {
        match try_profile(pid) {
            TryProfile::Admitted(k, p) => {
                return ProfileChoice::Chosen(
                    k,
                    p,
                    naming_client.or_else(|| cfg.client(r.device.as_deref())),
                );
            }
            TryProfile::UnknownMac => return ProfileChoice::Indeterminate("mac_admission_unavailable"),
            TryProfile::Rejected => {}
        }
    }

    ProfileChoice::Refused
}

fn build_client_ctx(ip: IpAddr, client: Option<&Client>) -> ClientCtx {
    let mut names = Vec::new();
    let mut tags = Vec::new();
    if let Some(c) = client {
        names.push(c.name.clone());
        tags.extend(c.tags.iter().cloned());
    }
    ClientCtx {
        ip: Some(ip),
        names,
        tags,
    }
}

fn is_managed_listener_name(cfg: &PublishedConfig, name: picket_wire::name::NameRef<'_>) -> bool {
    for l in &cfg.listeners {
        let Some(m) = l.tls.as_ref().and_then(|t| t.managed.as_deref()) else {
            continue;
        };
        let Ok(m_wire) = WireName::from_text(m) else {
            continue;
        };
        let m_name = m_wire.as_name();
        if name == m_name || name.parent().is_some_and(|p| p == m_name) {
            return true;
        }
    }
    false
}

fn is_covered_by_forward_zone(
    cfg: &PublishedConfig,
    profile: &Profile,
    name: picket_wire::name::NameRef<'_>,
) -> bool {
    for zid in &profile.forward_zones {
        let Some(fz) = cfg.forward_zones.get(zid) else {
            continue;
        };
        let Ok(zwire) = WireName::from_text(&fz.zone) else {
            continue;
        };
        let zname = zwire.as_name();
        let mut cur = Some(name);
        while let Some(c) = cur {
            if c == zname {
                return true;
            }
            cur = c.parent();
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RewriteMatch {
    Matches,
    Differs,
    Indeterminate,
}

/// Normalized DNS resource record data used to compare replayed rewrites against wire answers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CanonicalRr {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Txt(Vec<u8>),
    Ptr(String),
    Mx(u16, String),
    Srv(u16, u16, u16, String),
    /// `(rrtype, priority, canonical_target, sorted_params_(key, value_bytes))`.
    Svcb(u16, u16, String, Vec<(u16, Vec<u8>)>),
    /// Any other RR type/data (never matches an expected rewrite RR).
    Other(u16, Vec<u8>),
}

fn hickory_name_canonical(name: &hickory_proto::rr::Name) -> String {
    if name.is_root() {
        return ".".into();
    }
    let text = name.to_ascii();
    WireName::from_text(&text)
        .map(|w| w.log_text())
        .unwrap_or_else(|_| text.trim_end_matches('.').to_ascii_lowercase())
}

/// Parses raw SVCB/HTTPS RDATA (RFC 9460 §2.2: 2-byte priority, uncompressed target name, sorted
/// `(key, value)` params) into a canonical form for exact comparison.
fn parse_canonical_svcb(rrtype: u16, rdata: &[u8]) -> Option<CanonicalRr> {
    if rdata.len() < 3 {
        return None;
    }
    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
    let mut pos = 2usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = usize::from(*rdata.get(pos)?);
        pos += 1;
        if len == 0 {
            break;
        }
        if len >= 64 {
            return None; // compression pointers are forbidden in SVCB target
        }
        let end = pos.checked_add(len)?;
        let raw = rdata.get(pos..end)?;
        labels.push(String::from_utf8_lossy(raw).to_ascii_lowercase());
        pos = end;
    }
    let target = if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    };
    let mut params = Vec::new();
    while pos < rdata.len() {
        let key = u16::from_be_bytes([*rdata.get(pos)?, *rdata.get(pos + 1)?]);
        let vlen = usize::from(u16::from_be_bytes([*rdata.get(pos + 2)?, *rdata.get(pos + 3)?]));
        pos += 4;
        let end = pos.checked_add(vlen)?;
        let val = rdata.get(pos..end)?.to_vec();
        pos = end;
        params.push((key, val));
    }
    params.sort();
    Some(CanonicalRr::Svcb(rrtype, priority, target, params))
}

fn expected_rewrite_rrs(values: &[(u16, RewriteValue)], qtype: u16) -> Option<Vec<CanonicalRr>> {
    let mut out = Vec::new();
    for (t, v) in values {
        if *t != qtype {
            continue;
        }
        let rr = match v {
            RewriteValue::Ip(IpAddr::V4(a)) if *t == rtype::A => Some(CanonicalRr::A(*a)),
            RewriteValue::Ip(IpAddr::V6(a)) if *t == rtype::AAAA => Some(CanonicalRr::Aaaa(*a)),
            RewriteValue::Ip(IpAddr::V4(a)) if *t == rtype::AAAA => {
                Some(CanonicalRr::Aaaa(a.to_ipv6_mapped()))
            }
            RewriteValue::Ip(_) => None,
            RewriteValue::Text(s) => Some(CanonicalRr::Txt(s.as_bytes().to_vec())),
            RewriteValue::Ptr(n) => WireName::from_text(n)
                .ok()
                .map(|w| CanonicalRr::Ptr(w.log_text())),
            RewriteValue::Mx { preference, exchange } => WireName::from_text(exchange)
                .ok()
                .map(|w| CanonicalRr::Mx(*preference, w.log_text())),
            RewriteValue::Srv {
                priority,
                weight,
                port,
                target,
            } => WireName::from_text(target)
                .ok()
                .map(|w| CanonicalRr::Srv(*priority, *weight, *port, w.log_text())),
            RewriteValue::Svcb {
                priority,
                target,
                params,
            } => picket_wire::svcb::rewrite_rdata(*priority, target, params)
                .and_then(|bytes| parse_canonical_svcb(*t, &bytes)),
        };
        if let Some(rr) = rr {
            out.push(rr);
        }
    }
    out.sort();
    Some(out)
}

fn wire_answer_rrs(wire: &[u8]) -> Option<(u16, Vec<CanonicalRr>, Option<String>)> {
    let msg = Message::from_vec(wire).ok()?;
    let rcode = u16::from(msg.response_code);
    let mut out = Vec::with_capacity(msg.answers.len());
    let mut first_cname = None;
    for rec in &msg.answers {
        let rt = u16::from(rec.record_type());
        let rr = match &rec.data {
            RData::A(a) => CanonicalRr::A(a.0),
            RData::AAAA(a) => CanonicalRr::Aaaa(a.0),
            RData::TXT(t) => CanonicalRr::Txt(t.txt_data.iter().flat_map(|b| b.iter().copied()).collect()),
            RData::PTR(p) => CanonicalRr::Ptr(hickory_name_canonical(&p.0)),
            RData::MX(mx) => CanonicalRr::Mx(mx.preference, hickory_name_canonical(&mx.exchange)),
            RData::SRV(srv) => CanonicalRr::Srv(
                srv.priority,
                srv.weight,
                srv.port,
                hickory_name_canonical(&srv.target),
            ),
            RData::CNAME(c) => {
                let target = hickory_name_canonical(&c.0);
                if first_cname.is_none() {
                    first_cname = Some(target.clone());
                }
                CanonicalRr::Other(rt, target.into_bytes())
            }
            RData::SVCB(s) => {
                let mut buf = Vec::new();
                let mut enc = BinEncoder::new(&mut buf);
                s.emit(&mut enc).ok()?;
                parse_canonical_svcb(rt, &buf)?
            }
            RData::HTTPS(h) => {
                let mut buf = Vec::new();
                let mut enc = BinEncoder::new(&mut buf);
                h.0.emit(&mut enc).ok()?;
                parse_canonical_svcb(rt, &buf)?
            }
            RData::Unknown { rdata, .. } if rt == rtype::SVCB || rt == rtype::HTTPS => {
                parse_canonical_svcb(rt, &rdata.anything)?
            }
            other => {
                let mut buf = Vec::new();
                let mut enc = BinEncoder::new(&mut buf);
                other.emit(&mut enc).ok()?;
                CanonicalRr::Other(rt, buf)
            }
        };
        out.push(rr);
    }
    out.sort();
    Some((rcode, out, first_cname))
}

fn rewrite_matches_record(r: &Rec, qtype: u16, rw: &ReplayedRewrite) -> RewriteMatch {
    // Only `r.response` carries an edge-synthesized reply; `r.answer_wire` holds upstream answer
    // bytes (e.g. a CNAME rewrite target's upstream answer, which omits the synthesized CNAME RR).
    let wire = r.response.as_deref();
    match rw {
        ReplayedRewrite::DnsRewrite(RewriteAnswer::Rcode(rc)) => {
            let expected = picket_wire::types::RcodeText(*rc).to_string();
            if !expected.eq_ignore_ascii_case(&r.rcode) {
                return RewriteMatch::Differs;
            }
            if let Some(w) = wire {
                let Some((w_rc, rrs, _)) = wire_answer_rrs(w) else {
                    return RewriteMatch::Indeterminate;
                };
                if w_rc == *rc && rrs.is_empty() {
                    RewriteMatch::Matches
                } else {
                    RewriteMatch::Differs
                }
            } else if r.answers.is_empty() && r.cname.is_empty() && r.targets.is_empty() {
                RewriteMatch::Matches
            } else {
                RewriteMatch::Differs
            }
        }
        ReplayedRewrite::DnsRewrite(RewriteAnswer::Cname(target)) => {
            let Ok(tw) = WireName::from_text(target) else {
                return RewriteMatch::Differs;
            };
            let expected = tw.log_text();
            if let Some(w) = wire {
                let Some((_, _, first_cname)) = wire_answer_rrs(w) else {
                    return RewriteMatch::Indeterminate;
                };
                return if first_cname.is_some_and(|c| c.eq_ignore_ascii_case(&expected)) {
                    RewriteMatch::Matches
                } else {
                    RewriteMatch::Differs
                };
            }
            if r.cname.first().is_some_and(|c| c.eq_ignore_ascii_case(&expected)) {
                RewriteMatch::Matches
            } else {
                RewriteMatch::Differs
            }
        }
        ReplayedRewrite::DnsRewrite(RewriteAnswer::Records(values)) => {
            if !r.rcode.eq_ignore_ascii_case("NOERROR") {
                return RewriteMatch::Differs;
            }
            let Some(expected) = expected_rewrite_rrs(values, qtype) else {
                return RewriteMatch::Indeterminate;
            };
            if let Some(w) = wire {
                let Some((w_rc, actual, _)) = wire_answer_rrs(w) else {
                    return RewriteMatch::Indeterminate;
                };
                return if w_rc == 0 && actual == expected {
                    RewriteMatch::Matches
                } else {
                    RewriteMatch::Differs
                };
            }
            // No complete wire available: compare what the preview carries, and return
            // Indeterminate when non-IP contents (TXT/MX/SRV/PTR/SVCB params) cannot be proved
            // equal from preview fields alone.
            if expected.is_empty() {
                return if r.answers.is_empty() && r.targets.is_empty() && r.cname.is_empty() {
                    RewriteMatch::Matches
                } else {
                    RewriteMatch::Differs
                };
            }
            if matches!(qtype, rtype::A | rtype::AAAA) {
                let mut exp_ips: Vec<IpAddr> = expected
                    .iter()
                    .filter_map(|rr| match rr {
                        CanonicalRr::A(ip) => Some(IpAddr::V4(*ip)),
                        CanonicalRr::Aaaa(ip) => Some(IpAddr::V6(*ip).to_canonical()),
                        _ => None,
                    })
                    .collect();
                let logged_ips: Option<Vec<IpAddr>> = r
                    .answers
                    .iter()
                    .map(|a| a.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
                    .collect();
                let Some(mut logged_ips) = logged_ips else {
                    return RewriteMatch::Differs;
                };
                exp_ips.sort();
                logged_ips.sort();
                if exp_ips.len() <= picket_api::logs::MAX_PREVIEW {
                    return if logged_ips == exp_ips {
                        RewriteMatch::Matches
                    } else {
                        RewriteMatch::Differs
                    };
                }
                return if logged_ips.iter().all(|ip| exp_ips.contains(ip)) {
                    RewriteMatch::Indeterminate
                } else {
                    RewriteMatch::Differs
                };
            }
            // Non-IP types without wire: check SVCB/HTTPS target contradictions when present,
            // otherwise cannot verify RDATA/params from preview alone.
            if matches!(qtype, rtype::SVCB | rtype::HTTPS) && !r.targets.is_empty() {
                let expected_targets: BTreeSet<String> = expected
                    .iter()
                    .filter_map(|rr| match rr {
                        CanonicalRr::Svcb(_, _, t, _) if t != "." => Some(t.clone()),
                        _ => None,
                    })
                    .collect();
                if !r
                    .targets
                    .iter()
                    .all(|t| expected_targets.contains(&t.to_ascii_lowercase()))
                {
                    return RewriteMatch::Differs;
                }
            }
            RewriteMatch::Indeterminate
        }
        ReplayedRewrite::HostMapping(ips) => {
            if !r.rcode.eq_ignore_ascii_case("NOERROR") {
                return RewriteMatch::Differs;
            }
            let v4 = qtype == rtype::A;
            // Preserve each mapped address's original family to match `Ctx::host_mapping` and
            // `write_mapped` (an IPv4-mapped IPv6 entry like `::ffff:192.0.2.1` answers AAAA, not A).
            let mut exp: Vec<CanonicalRr> = ips
                .iter()
                .filter_map(|ip| match *ip {
                    IpAddr::V4(a) if v4 => Some(CanonicalRr::A(a)),
                    IpAddr::V6(a) if !v4 && qtype == rtype::AAAA => Some(CanonicalRr::Aaaa(a)),
                    _ => None,
                })
                .collect();
            exp.sort();
            if let Some(w) = wire {
                let Some((w_rc, actual, _)) = wire_answer_rrs(w) else {
                    return RewriteMatch::Indeterminate;
                };
                return if w_rc == 0 && actual == exp {
                    RewriteMatch::Matches
                } else {
                    RewriteMatch::Differs
                };
            }
            // Preview strings come from `picket_wire::log::ip_text`, which canonicalizes
            // IPv4-mapped IPv6 addresses to IPv4 text.
            let mut exp_ips: Vec<IpAddr> = exp
                .iter()
                .filter_map(|rr| match rr {
                    CanonicalRr::A(a) => Some(IpAddr::V4(*a)),
                    CanonicalRr::Aaaa(a) => Some(IpAddr::V6(*a).to_canonical()),
                    _ => None,
                })
                .collect();
            let logged: Option<Vec<IpAddr>> = r
                .answers
                .iter()
                .map(|a| a.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
                .collect();
            let Some(mut logged) = logged else {
                return RewriteMatch::Differs;
            };
            exp_ips.sort();
            logged.sort();
            if exp_ips.len() <= picket_api::logs::MAX_PREVIEW {
                if logged == exp_ips {
                    RewriteMatch::Matches
                } else {
                    RewriteMatch::Differs
                }
            } else if logged.iter().all(|ip| exp_ips.contains(ip)) {
                RewriteMatch::Indeterminate
            } else {
                RewriteMatch::Differs
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_cache_bounds_open_connections_with_lru_eviction() {
        let dir = tempfile::tempdir().unwrap();
        let store = super::super::partition::LogStore::new(dir.path());
        let base: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
        let total = MAX_PARTITION_CACHE + 12;
        let mut hours = Vec::with_capacity(total);
        for i in 0..total {
            let h = base
                .checked_add(jiff::SignedDuration::from_hours(i64::try_from(i).unwrap()))
                .unwrap();
            let _ = store.open(&h, true).unwrap().unwrap();
            hours.push(h);
        }
        let missing = base
            .checked_add(jiff::SignedDuration::from_hours(
                i64::try_from(total + 5).unwrap(),
            ))
            .unwrap();

        let mut cache = PartitionCache::new(store).unwrap();
        for (idx, &h) in hours.iter().enumerate() {
            assert!(cache.open(h).unwrap().is_some());
            assert!(
                cache.opened.len() <= MAX_PARTITION_CACHE,
                "open partitions ({}) exceeded cap {MAX_PARTITION_CACHE} at step {idx}",
                cache.opened.len()
            );
            assert_eq!(cache.opened.len(), cache.lru.len());
            if idx == 10 {
                // Touch the oldest hour so it becomes MRU and survives the next eviction.
                assert!(cache.open(hours[0]).unwrap().is_some());
            }
        }
        assert_eq!(cache.opened.len(), MAX_PARTITION_CACHE);
        assert!(cache.open(missing).unwrap().is_none());
        assert!(cache.missing.contains(&missing));
        assert_eq!(cache.opened.len(), MAX_PARTITION_CACHE);
    }

    #[test]
    fn window_hour_bounds_handles_backward_clock_step_and_missing_start() {
        let mut w = WindowRow {
            edge_id: "e1".into(),
            attempt_id: "a1".into(),
            boot: "b1".into(),
            kind: KIND_ATTEMPT.into(),
            prev_object_id: None,
            target_object_id: None,
            leftover_objects_json: "[]".into(),
            leftover_objects: Vec::new(),
            start_seq: 1,
            end_seq: Some(2),
            started_at: "2026-12-01T12:15:00Z".into(),
            start_seen: true,
            closed_at: Some("2026-12-01T09:15:00Z".into()),
            first_query_at: None,
            last_query_at: None,
            close_reason: Some("completed".into()),
            status: STATUS_PENDING.into(),
            dirty: 1,
            cursor_json: "{}".into(),
            cursor: BTreeMap::new(),
            scan_hour: None,
            leftover_cursor_json: None,
            leftover_cursor: None,
            leftover_unavailable: false,
            reset_alerts: false,
            checked_count: 0,
            determined_count: 0,
            indeterminate_count: 0,
            false_block_count: 0,
            false_allow_count: 0,
            mixed_state: false,
            mixed_state_revisions: BTreeSet::new(),
            not_kept: 0,
            transition_counts_json: "{}".into(),
        };
        let (lo, hi) = window_hour_bounds(&w);
        assert_eq!(lo, Some("2026-12-01T08:00:00Z".parse().unwrap()));
        assert_eq!(hi, Some("2026-12-01T13:00:00Z".parse().unwrap()));

        w.start_seen = false;
        let (lo2, hi2) = window_hour_bounds(&w);
        assert_eq!(lo2, None);
        assert_eq!(hi2, Some("2026-12-01T13:00:00Z".parse().unwrap()));
    }

    #[test]
    fn host_mapping_preserves_mapped_ipv6_family_in_wire_and_preview() {
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        let rw = ReplayedRewrite::HostMapping(vec![mapped]);

        let build_reply = |qtype: u16, addrs: &[IpAddr]| -> Vec<u8> {
            let wn = WireName::from_text("example.test").unwrap();
            let mut question = wn.wire().to_vec();
            question.extend_from_slice(&qtype.to_be_bytes());
            question.extend_from_slice(&1u16.to_be_bytes());
            let to = picket_wire::reply::ReplyTo::logged(
                &question,
                false,
                picket_api::logs::Proto::Udp,
                false,
                None,
                1232,
            );
            let mut buf = [0u8; 512];
            let rep = picket_wire::reply::write_mapped(&mut buf, &to, addrs, 60).unwrap();
            buf[..rep.len].to_vec()
        };

        let aaaa_wire = build_reply(rtype::AAAA, &[mapped]);
        let r_wire = Rec {
            rcode: "NOERROR".into(),
            response: Some(aaaa_wire),
            answers: vec![picket_wire::log::ip_text(mapped)],
            ..Default::default()
        };
        assert_eq!(
            rewrite_matches_record(&r_wire, rtype::AAAA, &rw),
            RewriteMatch::Matches
        );

        let r_preview = Rec {
            rcode: "NOERROR".into(),
            response: None,
            answers: vec![picket_wire::log::ip_text(mapped)],
            ..Default::default()
        };
        assert_eq!(
            rewrite_matches_record(&r_preview, rtype::AAAA, &rw),
            RewriteMatch::Matches
        );

        let other: IpAddr = "::ffff:192.0.2.2".parse().unwrap();
        let wrong_wire = build_reply(rtype::AAAA, &[other]);
        let r_wrong = Rec {
            rcode: "NOERROR".into(),
            response: Some(wrong_wire),
            answers: vec![picket_wire::log::ip_text(other)],
            ..Default::default()
        };
        assert_eq!(
            rewrite_matches_record(&r_wrong, rtype::AAAA, &rw),
            RewriteMatch::Differs
        );

        // An IPv4-mapped IPv6 entry must not be treated as an IPv4 mapping for an A query.
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let a_wire = build_reply(rtype::A, &[v4]);
        let r_a = Rec {
            rcode: "NOERROR".into(),
            response: Some(a_wire),
            answers: vec!["192.0.2.1".into()],
            ..Default::default()
        };
        assert_eq!(rewrite_matches_record(&r_a, rtype::A, &rw), RewriteMatch::Differs);
    }

    #[test]
    fn post_epoch_pins_and_progress_preserve_reversed_negative_year_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts.clone()).unwrap();
        let mut conn = crate::db::open_connection(&opts, opts.writer_cache_kib).unwrap();
        let neg2 = "-000002-12-31T23:00:00.000000Z";
        conn.execute(
            "INSERT INTO edges(id, name, key_sha256, platform, settings_json, created_at)
             VALUES ('e1', 'e1', 'fp1', 'debian', '{}', ?1)",
            [neg2],
        )
        .unwrap();
        let neg1 = "-000001-12-31T22:00:00.000000Z";
        let close = "-000001-12-31T22:30:00.000000Z";
        let mid = "deadbeef01234567";
        let m_body = serde_json::json!({
            "schema": 1,
            "id": mid,
            "published_at": neg2,
            "pub_seq": 1,
            "config_id": "cfg1",
            "bundles": {},
            "verdict_sets": {},
            "edge": {"id": "e1", "name": "e1"}
        })
        .to_string();
        conn.execute(
            "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
             VALUES (?1, 'e1', 1, ?2, ?3)",
            params![mid, neg2, m_body],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO activation_windows(
                 edge_id, attempt_id, boot, kind, target_object_id,
                 start_seq, end_seq, started_at, closed_at,
                 first_query_at, last_query_at, status, dirty,
                 transition_counts_json, transition_only_count, transition_only_not_kept
             ) VALUES ('e1', 'a-rev', 'b1', 'attempt', ?1, 1, 1, ?2, ?3, ?4, ?2, 'pending', 1,
                       '{\"1970-01-01T00\":[1,0]}', 1, 0)",
            params![mid, neg2, close, neg1],
        )
        .unwrap();

        // 1. Even at a post-epoch cutoff (`1970-01-01T01:00:00Z`), an unmigrated reversed
        // negative-year window stays pinned until repair finishes.
        let pins = pinned_revisions(&conn, "1970-01-01T01:00:00.000000Z").unwrap();
        assert!(
            pins.manifests.contains(mid),
            "post-epoch cutoff must keep unmigrated reversed negative-year manifest pinned"
        );

        // 2. `write_progress` and `mark_unavailable` must never clobber reversed negative-year
        // bounds before legacy repair completes, and `merge_page_totals` must not overwrite an
        // hour bucket modified concurrently since `WindowRow` was loaded.
        let w = WindowRow {
            edge_id: "e1".into(),
            attempt_id: "a-rev".into(),
            boot: "b1".into(),
            kind: KIND_ATTEMPT.into(),
            prev_object_id: None,
            target_object_id: Some(mid.into()),
            leftover_objects_json: "[]".into(),
            leftover_objects: Vec::new(),
            start_seq: 1,
            end_seq: Some(1),
            started_at: neg2.into(),
            start_seen: true,
            closed_at: Some(close.into()),
            first_query_at: Some(neg1.into()),
            last_query_at: Some(neg2.into()),
            close_reason: Some("completed".into()),
            status: STATUS_PENDING.into(),
            dirty: 1,
            cursor_json: "{}".into(),
            cursor: BTreeMap::new(),
            scan_hour: None,
            leftover_cursor_json: None,
            leftover_cursor: None,
            leftover_unavailable: false,
            reset_alerts: false,
            checked_count: 0,
            determined_count: 0,
            indeterminate_count: 0,
            false_block_count: 0,
            false_allow_count: 0,
            mixed_state: false,
            mixed_state_revisions: BTreeSet::new(),
            not_kept: 0,
            transition_counts_json: "{\"1970-01-01T00\":[1,0]}".into(),
        };
        // Simulate a concurrent ingest increment on `1970-01-01T00` after `w` was loaded.
        conn.execute(
            "UPDATE activation_windows
             SET transition_counts_json = '{\"1970-01-01T00\":[2,0]}', transition_only_count = 2
             WHERE edge_id = 'e1' AND attempt_id = 'a-rev'",
            [],
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        let auth = BTreeMap::from([("1970-01-01T00".to_string(), (1i64, 0i64))]);
        let totals = BTreeMap::new();
        merge_page_totals(&tx, &w, &totals, &auth).unwrap();
        let kept_after_merge: i64 = tx
            .query_row(
                "SELECT transition_only_count FROM activation_windows
                 WHERE edge_id = 'e1' AND attempt_id = 'a-rev'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            kept_after_merge, 2,
            "stale authoritative replay snapshot must not overwrite concurrent ingest increment"
        );

        let outcome = CheckOutcome {
            unavailable: None,
            checked: 0,
            determined: 0,
            indeterminate: 0,
            false_blocks: Vec::new(),
            false_allows: Vec::new(),
            mixed_state: false,
            mixed_state_revisions: BTreeSet::new(),
            next_cursor: BTreeMap::new(),
            min_query_ts: Some("-000001-12-31T21:00:00.000000Z".into()),
            max_query_ts: Some("-000001-12-31T21:30:00.000000Z".into()),
        };
        let alerts = Alerts::new(db, crate::state::UiEvents::default());
        let capture = super::super::evidence::Capture::default();
        let cx = PageCtx {
            alerts: &alerts,
            capture: &capture,
            edge_name: "e1",
            per_alert: 0,
            total_bytes: 0,
            now_s: "1970-01-01T01:00:00.000000Z",
            has_more: false,
            next_scan_hour: None,
        };
        let t = PageTotals::of(&w, &outcome, false);
        write_progress(&tx, &cx, &w, &outcome, &t).unwrap();
        let pair_after_prog: (String, String) = tx
            .query_row(
                "SELECT first_query_at, last_query_at FROM activation_windows
                 WHERE edge_id = 'e1' AND attempt_id = 'a-rev'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            pair_after_prog,
            (neg1.to_string(), neg2.to_string()),
            "write_progress must preserve reversed negative-year bounds intact"
        );
        // Reset `status = 'pending', dirty = 1` before calling `mark_unavailable` so its
        // `WHERE dirty = ?` guard fires and actually transitions the row to `'unavailable'`.
        tx.execute(
            "UPDATE activation_windows SET status = 'pending', dirty = 1
             WHERE edge_id = 'e1' AND attempt_id = 'a-rev'",
            [],
        )
        .unwrap();
        let mut ch = Changes::default();
        mark_unavailable(&tx, &alerts, &w, &outcome, "1970-01-01T01:00:00.000000Z", &mut ch).unwrap();
        let (status_after_unavail, f_unavail, l_unavail): (String, String, String) = tx
            .query_row(
                "SELECT status, first_query_at, last_query_at FROM activation_windows
                 WHERE edge_id = 'e1' AND attempt_id = 'a-rev'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            status_after_unavail, STATUS_UNAVAILABLE,
            "mark_unavailable must transition the dirty window to unavailable"
        );
        assert_eq!(
            (f_unavail, l_unavail),
            (neg1.to_string(), neg2.to_string()),
            "mark_unavailable must preserve reversed negative-year bounds intact"
        );
        // 3. Even after `mark_unavailable` sets `status = 'unavailable'`, the still-reversed
        // negative-year window must stay pinned until repair finishes.
        let pins_unavail = pinned_revisions(&tx, "1970-01-01T01:00:00.000000Z").unwrap();
        assert!(
            pins_unavail.manifests.contains(mid),
            "unresolved reversed window must remain pinned even when marked unavailable"
        );
        // 4. Repairing bounds must clear `scan_hour`, requeue a `checked` window to `pending` with
        // `dirty > 0`, preserve `cursor_json`, and incorporate any query extrema accepted while
        // the window stayed reversed.
        tx.execute(
            "UPDATE activation_windows
             SET status = 'checked', dirty = 0, scan_hour = ?1, cursor_json = '{\"b1\":5}'
             WHERE edge_id = 'e1' AND attempt_id = 'a-rev'",
            [neg1],
        )
        .unwrap();
        record_reversed_extrema("e1", "a-rev", neg2, "1970-01-01T03:00:00.000000Z");
        tx.commit().unwrap();
        let db2 = crate::db::Db::open(opts).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (repaired_n, requeued, deferred) = rt
            .block_on(commit_repaired_bounds(
                &db2,
                vec![(
                    LegacyBoundsTable::Windows,
                    "e1".into(),
                    "a-rev".into(),
                    neg2.into(),
                    "0000-01-01T01:20:00.000000Z".into(),
                )],
                None,
            ))
            .unwrap();
        assert_eq!((repaired_n, requeued, deferred), (1, true, false));
        let (repaired_status, repaired_dirty, repaired_scan_hour, repaired_cursor, repaired_last): (
            String,
            i64,
            Option<String>,
            String,
            String,
        ) = conn
            .query_row(
                "SELECT status, dirty, scan_hour, cursor_json, last_query_at FROM activation_windows
                 WHERE edge_id = 'e1' AND attempt_id = 'a-rev'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(
            repaired_status, STATUS_PENDING,
            "commit_repaired_bounds must requeue checked windows for replay"
        );
        assert!(
            repaired_dirty > 0,
            "commit_repaired_bounds must increment dirty so run_pending selects the window"
        );
        assert_eq!(
            repaired_scan_hour, None,
            "commit_repaired_bounds must clear scan_hour so replay visits newly uncovered earlier hours"
        );
        assert_eq!(
            repaired_cursor, "{\"b1\":5}",
            "commit_repaired_bounds must preserve cursor_json progress"
        );
        assert_eq!(
            repaired_last, "1970-01-01T03:00:00.000000Z",
            "commit_repaired_bounds must preserve late accepted query extrema before clearing reversal state"
        );
    }

    #[test]
    fn advance_repair_batch_respects_row_budget_before_starting_probe() {
        let dir = tempfile::tempdir().unwrap();
        let store = super::super::LogStore::new(dir.path());
        let h0: Timestamp = "-000001-12-31T22:00:00Z".parse().unwrap();
        let h1: Timestamp = "0000-01-01T01:00:00Z".parse().unwrap();
        {
            let p0 = store.open(&h0, true).unwrap().unwrap();
            let tx = p0.conn.unchecked_transaction().unwrap();
            let mut seq = 1i64;
            for c_idx in 1..=32u32 {
                let aid = format!("ff0000000000{c_idx:04x}");
                for s in 1..=65i64 {
                    let ts = crate::util::ts(&(h0 + jiff::SignedDuration::from_secs(s)));
                    tx.execute(
                        "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, attempt_id)
                         VALUES ('e1', 'b1', ?1, ?2, 'cap.example', 'allow', ?3)",
                        params![seq, ts, aid],
                    )
                    .unwrap();
                    seq += 1;
                }
            }
            tx.commit().unwrap();
            let p1 = store.open(&h1, true).unwrap().unwrap();
            p1.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, attempt_id)
                     VALUES ('e1', 'b1', 9999, '0000-01-01T01:20:00.000000Z', 'live.example', 'allow', 'ff00000000000020')",
                    [],
                )
                .unwrap();
        }
        let candidates: Vec<LegacyBoundsCandidate> = (1..=32u32)
            .map(|c_idx| LegacyBoundsCandidate {
                table: LegacyBoundsTable::Windows,
                edge_id: "e1".into(),
                attempt_id: format!("ff0000000000{c_idx:04x}"),
                stored_first: "-000001-12-31T22:00:00.000000Z".into(),
                stored_last: "-000002-12-31T23:00:00.000000Z".into(),
                transition_counts: BTreeMap::new(),
            })
            .collect();
        let mut batch = new_repair_batch(candidates, vec![h0, h1]);
        let step1_rows = advance_repair_batch(
            &store,
            &mut batch,
            LEGACY_REPAIR_PARTITIONS_PER_STEP,
            LEGACY_REPAIR_ROWS_PER_STEP,
        )
        .unwrap();
        assert!(
            step1_rows <= LEGACY_REPAIR_ROWS_PER_STEP && step1_rows > 0,
            "step 1 must enforce row budget before starting a probe (read {step1_rows} > {LEGACY_REPAIR_ROWS_PER_STEP})"
        );
        assert_eq!(batch.next_hour, 0, "step 1 must pause within partition 0");
        assert!(
            batch.next_cand < 32,
            "step 1 must leave remaining candidates for follow-up steps"
        );
        while batch.next_hour < batch.hours.len() {
            let rows = advance_repair_batch(
                &store,
                &mut batch,
                LEGACY_REPAIR_PARTITIONS_PER_STEP,
                LEGACY_REPAIR_ROWS_PER_STEP,
            )
            .unwrap();
            assert!(
                rows <= LEGACY_REPAIR_ROWS_PER_STEP,
                "every repair step must respect the shared row budget (read {rows} > {LEGACY_REPAIR_ROWS_PER_STEP})"
            );
        }
        assert_eq!(batch.next_hour, 2, "resumed steps finish both partitions");
        let recovered = finalize_repair_batch(batch);
        let last = recovered
            .iter()
            .find(|(_, _, aid, _, _)| aid == "ff00000000000020")
            .unwrap();
        assert_eq!(last.4, "0000-01-01T01:20:00.000000Z");
    }

    #[tokio::test]
    async fn inflight_guard_defers_clear_and_moved_pending_bound_repairs_window_and_snapshot_guards_counts() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let neg2 = "-000002-12-31T23:00:00.000000Z";
        let neg1 = "-000001-12-31T22:00:00.000000Z";
        let late = "0000-01-01T01:20:00.000000Z";

        // Seed a window whose reversed pending bound moved from `activation_query_bounds` into
        // `activation_windows` (so `activation_query_bounds` no longer holds it).
        db.write(move |c| {
            c.execute(
                "INSERT INTO edges(id, name, key_sha256, platform, settings_json, created_at)
                 VALUES ('e1', 'e1', 'fp1', 'debian', '{}', ?1)",
                [neg2],
            )?;
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, start_seq, started_at, closed_at,
                     first_query_at, last_query_at, status, dirty, transition_counts_json
                 ) VALUES ('e1', 'a-move', 'b1', 'attempt', 1, ?1, ?2, ?2, ?1, 'checked', 0, '{\"h1\":[1,2]}')",
                params![neg2, neg1],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        // 1. Holding an in-flight guard defers clearing the reversal marker.
        let guard = begin_inflight_attempts(
            "e1",
            BTreeMap::from([("a-move".to_string(), (neg2.to_string(), late.to_string()))]),
        );
        let recovered = vec![(
            LegacyBoundsTable::QueryBounds,
            "e1".to_string(),
            "a-move".to_string(),
            neg2.to_string(),
            neg1.to_string(),
        )];
        let (_, requeued, deferred) = commit_repaired_bounds(&db, recovered.clone(), None)
            .await
            .unwrap();
        assert!(!requeued);
        assert!(
            deferred,
            "active in-flight guard must defer clearing reversal marker"
        );

        // 2. Dropping the uncommitted guard widens accepted extrema; committing `QueryBounds`
        //    after the pending row moved must repair `activation_windows` directly with `late`.
        drop(guard);
        let (_, requeued, deferred) = commit_repaired_bounds(&db, recovered, None).await.unwrap();
        assert!(
            requeued,
            "moved pending bound must repair and requeue destination window"
        );
        assert!(!deferred);
        let (first_at, last_at, status): (String, String, String) = db
            .read(|c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT first_query_at, last_query_at, status FROM activation_windows
                     WHERE edge_id = 'e1' AND attempt_id = 'a-move'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(
            (first_at.as_str(), last_at.as_str(), status.as_str()),
            (neg2, late, "pending")
        );

        // 3. `window_snapshot_unchanged` must reject a commit when `transition_counts_json` moved.
        let changed = db
            .write(move |c| {
                let mut w = WindowRow {
                    edge_id: "e1".into(),
                    attempt_id: "a-move".into(),
                    boot: "b1".into(),
                    kind: KIND_ATTEMPT.into(),
                    prev_object_id: None,
                    target_object_id: None,
                    leftover_objects_json: "[]".into(),
                    leftover_objects: Vec::new(),
                    start_seq: 1,
                    end_seq: None,
                    started_at: neg2.into(),
                    start_seen: false,
                    closed_at: Some(neg1.into()),
                    first_query_at: Some(neg2.into()),
                    last_query_at: Some(late.into()),
                    close_reason: None,
                    status: STATUS_PENDING.into(),
                    dirty: 1,
                    cursor_json: "{}".into(),
                    cursor: BTreeMap::new(),
                    scan_hour: None,
                    leftover_cursor_json: None,
                    leftover_cursor: None,
                    leftover_unavailable: false,
                    reset_alerts: false,
                    checked_count: 0,
                    determined_count: 0,
                    indeterminate_count: 0,
                    false_block_count: 0,
                    false_allow_count: 0,
                    mixed_state: false,
                    mixed_state_revisions: BTreeSet::new(),
                    not_kept: 0,
                    transition_counts_json: "{\"h1\":[1,2]}".into(),
                };
                let tx = c.transaction()?;
                assert!(window_snapshot_unchanged(&tx, &w)?);
                tx.execute(
                    "UPDATE activation_windows SET transition_counts_json = '{\"h1\":[1,1]}'
                     WHERE edge_id = 'e1' AND attempt_id = 'a-move'",
                    [],
                )?;
                let still_same = window_snapshot_unchanged(&tx, &w)?;
                w.transition_counts_json = "{\"h1\":[1,1]}".into();
                let updated_same = window_snapshot_unchanged(&tx, &w)?;
                tx.commit()?;
                Ok::<_, anyhow::Error>((still_same, updated_same))
            })
            .await
            .unwrap();
        assert_eq!(
            changed,
            (false, true),
            "window_snapshot_unchanged must detect concurrent transition_counts_json changes"
        );
    }

    #[tokio::test]
    async fn inflight_pins_replay_exemption_and_pre_delete_reverse_and_skipped_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let store = super::super::LogStore::new(&dir.path().join("logs"));
        let t_old = "1970-01-01T00:10:00.000000Z";
        let t_cutoff = "1970-01-01T05:00:00.000000Z";
        let neg2 = "-000002-12-31T23:00:00.000000Z";
        let neg1 = "-000001-12-31T22:00:00.000000Z";
        let mid = "feedface01234567";
        let mut manifest = Manifest {
            config: "cfg-inflight".into(),
            ..Default::default()
        };
        manifest
            .bundles
            .insert("b-inflight".into(), "head-inflight".into());
        manifest
            .verdict_sets
            .insert("vp-inflight".into(), "vs-inflight".into());
        let m_body = serde_json::to_string(&manifest).unwrap();
        db.write(move |c| {
            c.execute(
                "INSERT INTO edges(id, name, key_sha256, platform, settings_json, created_at)
                 VALUES ('e1', 'e1', 'fp1', 'debian', '{}', ?1)",
                [t_old],
            )?;
            c.execute(
                "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
                 VALUES (?1, 'e1', 1, ?2, ?3)",
                params![mid, t_old, m_body],
            )?;
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, target_object_id, start_seq, started_at,
                     closed_at, first_query_at, last_query_at, status, dirty
                 ) VALUES ('e1', 'a-pin', 'b1', 'attempt', ?1, 1, ?2, ?2, ?2, ?2, 'checked', 0)",
                params![mid, t_old],
            )?;
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, start_seq, started_at, closed_at,
                     first_query_at, last_query_at, status, dirty
                 ) VALUES ('e1', 'a-rev', 'b1', 'attempt', 2, ?1, ?2, ?2, ?1, 'pending', 1)",
                params![neg2, neg1],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        // T2: Without an in-flight guard, the old checked window is not pinned; with an active
        // guard, `pinned_revisions` keeps its manifest, config, bundle, and verdict-set pins.
        let unpinned = db
            .read(move |c| Ok::<_, anyhow::Error>(pinned_revisions(c, t_cutoff)?))
            .await
            .unwrap();
        assert!(!unpinned.manifests.contains(mid));
        assert!(!unpinned.configs.contains("cfg-inflight"));
        assert!(
            !unpinned
                .bundles
                .contains(&("b-inflight".into(), "head-inflight".into()))
        );
        assert!(
            !unpinned
                .verdict_sets
                .contains(&("vp-inflight".into(), "vs-inflight".into()))
        );
        let guard_pin = begin_inflight_attempts(
            "e1",
            BTreeMap::from([("a-pin".into(), (t_old.into(), t_cutoff.into()))]),
        );
        let pinned = db
            .read(move |c| Ok::<_, anyhow::Error>(pinned_revisions(c, t_cutoff)?))
            .await
            .unwrap();
        assert!(pinned.manifests.contains(mid));
        assert!(pinned.configs.contains("cfg-inflight"));
        assert!(
            pinned
                .bundles
                .contains(&("b-inflight".into(), "head-inflight".into()))
        );
        assert!(
            pinned
                .verdict_sets
                .contains(&("vp-inflight".into(), "vs-inflight".into()))
        );
        drop(guard_pin);

        // T8: Replay (`exempt_inflight = None`) must NOT clear a reversed window while ingest holds
        // an active guard; ingest (`Some(&guard.attempt_ids())`) exempts only its own guard.
        let mut guard_rev = begin_inflight_attempts(
            "e1",
            BTreeMap::from([("a-rev".into(), (neg2.into(), neg1.into()))]),
        );
        let _ = repair_legacy_reversed_attempts(&db, &store, "e1", &["a-rev".into()], None)
            .await
            .unwrap();
        let still_rev: (String, String) = db
            .read(|c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_windows
                     WHERE edge_id = 'e1' AND attempt_id = 'a-rev'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(still_rev, (neg1.to_string(), neg2.to_string()));
        let self_aids = guard_rev.attempt_ids();
        let _ = repair_legacy_reversed_attempts(&db, &store, "e1", &["a-rev".into()], Some(&self_aids))
            .await
            .unwrap();
        guard_rev.mark_committed();
        drop(guard_rev);
        let cleared: (String, String) = db
            .read(|c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_windows
                     WHERE edge_id = 'e1' AND attempt_id = 'a-rev'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(cleared, (neg2.to_string(), neg1.to_string()));

        // T9 & T10: T23 has `not_kept = 1` (seq 1) and T00 has `kept = 1` (same seq 1).
        // First (T10): with corrupt T22 on disk, `reconcile_transition_only_totals` skips T23 and
        // suppresses T23's reverse override during T00's scan while still publishing T00 = (1, 0).
        let h22: Timestamp = "1969-12-31T22:00:00Z".parse().unwrap();
        let h23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
        let h00: Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();
        {
            let p23 = store.open(&h23, true).unwrap().unwrap();
            p23.conn
                .execute(
                    "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                     VALUES ('e1', 'b1', 1, 'a-rev', 0)",
                    [],
                )
                .unwrap();
            p23.conn
                .execute(
                    "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                     VALUES ('e1', 'a-rev', 2, 1)",
                    [],
                )
                .unwrap();
            let p00 = store.open(&h00, true).unwrap().unwrap();
            p00.conn
                .execute(
                    "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                     VALUES ('e1', 'b1', 1, 'a-rev', 1)",
                    [],
                )
                .unwrap();
            p00.conn
                .execute(
                    "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                     VALUES ('e1', 'a-rev', 1, 0)",
                    [],
                )
                .unwrap();
        }
        let p22_path = store.path_for(&h22);
        std::fs::write(&p22_path, b"corrupt-t22").unwrap();
        let out_t10 = reconcile_transition_only_totals(&db, &store).await.unwrap();
        assert!(out_t10.unreadable_hours.contains(&h22));
        assert!(out_t10.unreadable_hours.contains(&h23));
        let (k10, nk10): (i64, i64) = db
            .read(|c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT transition_only_count, transition_only_not_kept FROM activation_windows
                     WHERE edge_id = 'e1' AND attempt_id = 'a-rev'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(
            (k10, nk10),
            (1, 0),
            "T10: skipped T23's unverified kept count must NOT be published via T00 reverse override"
        );
        std::fs::remove_file(&p22_path).unwrap();

        // Now test T9 on a clean attempt `a-pin`: T23 has `(0, 1)` (seq 5 not_kept), T00 has
        // `(1, 0)` (seq 5 kept). `reconcile_partition_before_delete(h23)` must apply T00's reverse
        // deduction to T23 in `core.db` so counts are `(1, 0)`, never `(1, 1)`.
        {
            let p23 = store.open(&h23, false).unwrap().unwrap();
            p23.conn
                .execute(
                    "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                     VALUES ('e1', 'b1', 5, 'a-pin', 0)",
                    [],
                )
                .unwrap();
            p23.conn
                .execute(
                    "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                     VALUES ('e1', 'a-pin', 0, 1)",
                    [],
                )
                .unwrap();
            let p00 = store.open(&h00, false).unwrap().unwrap();
            p00.conn
                .execute(
                    "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                     VALUES ('e1', 'b1', 5, 'a-pin', 1)",
                    [],
                )
                .unwrap();
            p00.conn
                .execute(
                    "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                     VALUES ('e1', 'a-pin', 1, 0)",
                    [],
                )
                .unwrap();
        }
        reconcile_partition_before_delete(&db, &store, h23).await.unwrap();
        let (k9, nk9): (i64, i64) = db
            .read(|c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT transition_only_count, transition_only_not_kept FROM activation_windows
                     WHERE edge_id = 'e1' AND attempt_id = 'a-pin'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(
            (k9, nk9),
            (1, 0),
            "T9: reconcile_partition_before_delete must apply following T00 reverse deduction before T23 unlink"
        );
    }

    #[tokio::test]
    async fn commit_expiry_tx_if_unraced_rolls_back_on_race_and_commits_cleanly_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let t_old = "1970-01-01T00:10:00.000000Z";
        db.write(move |c| {
            c.execute(
                "INSERT INTO edges(id, name, key_sha256, platform, settings_json, created_at)
                 VALUES ('e-atomic', 'e-atomic', 'fp-atomic', 'debian', '{}', ?1)",
                [t_old],
            )?;
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, start_seq, started_at, closed_at,
                     first_query_at, last_query_at, status, dirty
                 ) VALUES ('e-atomic', 'a-atomic', 'b1', 'attempt', 1, ?1, ?1, ?1, ?1, 'checked', 0)",
                [t_old],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        // 1. Registration wins before final check+commit: transaction must roll back and keep row.
        let committed_on_race = db
            .write(move |c| {
                let (_expiry_guard, inflight) = begin_expiry_tx();
                let snap: HashSet<(String, String)> = inflight.into_iter().collect();
                let tx = c.transaction()?;
                tx.execute(
                    "DELETE FROM activation_windows WHERE edge_id = 'e-atomic' AND attempt_id = 'a-atomic'",
                    [],
                )?;
                let mut g = begin_inflight_attempts(
                    "e-atomic",
                    BTreeMap::from([("a-atomic".into(), (t_old.into(), t_old.into()))]),
                );
                g.mark_committed();
                drop(g);
                Ok::<_, anyhow::Error>(commit_expiry_tx_if_unraced(
                    tx,
                    &[("e-atomic".into(), "a-atomic".into())],
                    &snap,
                    false,
                )?)
            })
            .await
            .unwrap();
        assert!(!committed_on_race, "raced expiry commit must roll back");
        let kept_after_race: i64 = db
            .read(|c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT count(*) FROM activation_windows WHERE edge_id = 'e-atomic' AND attempt_id = 'a-atomic'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(kept_after_race, 1, "rolled-back window must remain intact");

        // 2. Expiry wins without collision: commit succeeds and releases lock cleanly afterwards.
        let committed_clean = db
            .write(move |c| {
                let (_expiry_guard, inflight) = begin_expiry_tx();
                let snap: HashSet<(String, String)> = inflight.into_iter().collect();
                let tx = c.transaction()?;
                tx.execute(
                    "DELETE FROM activation_windows WHERE edge_id = 'e-atomic' AND attempt_id = 'a-atomic'",
                    [],
                )?;
                Ok::<_, anyhow::Error>(commit_expiry_tx_if_unraced(
                    tx,
                    &[("e-atomic".into(), "a-atomic".into())],
                    &snap,
                    false,
                )?)
            })
            .await
            .unwrap();
        assert!(committed_clean, "unraced expiry must commit");
        let after_commit: i64 = db
            .read(|c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT count(*) FROM activation_windows WHERE edge_id = 'e-atomic' AND attempt_id = 'a-atomic'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(after_commit, 0, "committed expiry must delete the window");
        let mut post_guard = begin_inflight_attempts(
            "e-atomic",
            BTreeMap::from([("a-post".into(), (t_old.into(), t_old.into()))]),
        );
        post_guard.mark_committed();
        drop(post_guard);
    }

    #[tokio::test]
    async fn pre_delete_handoff_fails_and_rolls_back_on_stale_authoritative_bucket() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let t_old = "1969-12-31T23:10:00.000000Z";
        let h23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
        let hk23 = super::super::partition::hour_key(&h23);
        let cur_json = format!("{{\"{hk23}\":[2,1]}}");
        let stale_snap_json = format!("{{\"{hk23}\":[1,1]}}");
        let cur_json_db = cur_json.clone();
        db.write(move |c| {
            c.execute(
                "INSERT INTO edges(id, name, key_sha256, platform, settings_json, created_at)
                 VALUES ('e-stale', 'e-stale', 'fp-stale', 'debian', '{}', ?1)",
                [t_old],
            )?;
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, start_seq, started_at, closed_at,
                     first_query_at, last_query_at, status, dirty,
                     transition_counts_json, transition_only_count, transition_only_not_kept
                 ) VALUES ('e-stale', 'a-clean', 'b1', 'attempt', 1, ?1, ?1, ?1, ?1, 'open', 0, '{}', 0, 0)",
                [t_old],
            )?;
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, start_seq, started_at, closed_at,
                     first_query_at, last_query_at, status, dirty,
                     transition_counts_json, transition_only_count, transition_only_not_kept
                 ) VALUES ('e-stale', 'a-stale', 'b1', 'attempt', 2, ?1, ?1, ?1, ?1, 'open', 0, ?2, 2, 1)",
                params![t_old, cur_json_db],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        let mut recovered = BTreeMap::new();
        recovered.insert(
            ("e-stale".into(), "a-clean".into()),
            RecoveredAttempt {
                hours: BTreeMap::from([(hk23.clone(), (1, 0))]),
                authoritative: BTreeMap::new(),
                first_hour: h23,
                last_hour: h23,
            },
        );
        recovered.insert(
            ("e-stale".into(), "a-stale".into()),
            RecoveredAttempt {
                hours: BTreeMap::from([(hk23.clone(), (1, 0))]),
                authoritative: BTreeMap::from([(hk23.clone(), (1, 0))]),
                first_hour: h23,
                last_hour: h23,
            },
        );
        let snap = BTreeMap::from([
            (("e-stale".into(), "a-clean".into()), "{}".into()),
            (("e-stale".into(), "a-stale".into()), stale_snap_json),
        ]);

        let err = apply_pre_delete_recovered(&db, recovered, snap)
            .await
            .expect_err("stale authoritative bucket must fail pre-delete handoff before commit");
        assert!(
            err.to_string().contains("stale transition-only snapshot"),
            "unexpected error: {err:#}"
        );

        let (clean_counts, stale_row): ((i64, i64), (String, i64, i64)) = db
            .read(|c| {
                let c1 = c.query_row(
                    "SELECT transition_only_count, transition_only_not_kept FROM activation_windows
                     WHERE edge_id = 'e-stale' AND attempt_id = 'a-clean'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let c2 = c.query_row(
                    "SELECT transition_counts_json, transition_only_count, transition_only_not_kept
                     FROM activation_windows WHERE edge_id = 'e-stale' AND attempt_id = 'a-stale'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                Ok::<_, anyhow::Error>((c1, c2))
            })
            .await
            .unwrap();
        assert_eq!(
            clean_counts,
            (0, 0),
            "earlier updates in the same handoff transaction must roll back on stale bucket"
        );
        assert_eq!(
            stale_row,
            (cur_json, 2, 1),
            "stale row must remain untouched after rollback so retention keeps the partition for retry"
        );
    }

    #[tokio::test]
    async fn pinned_revisions_with_inflight_uses_shared_snapshot_after_guard_drop() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let t_old = "1970-01-01T00:10:00.000000Z";
        let t_cutoff = "1970-01-01T05:00:00.000000Z";
        let mid = "cafebabe01234567";
        let mut manifest = Manifest {
            config: "cfg-snap".into(),
            ..Default::default()
        };
        manifest.bundles.insert("b-snap".into(), "head-snap".into());
        manifest.verdict_sets.insert("vp-snap".into(), "vs-snap".into());
        let m_body = serde_json::to_string(&manifest).unwrap();
        db.write(move |c| {
            c.execute(
                "INSERT INTO edges(id, name, key_sha256, platform, settings_json, created_at)
                 VALUES ('e-snap', 'e-snap', 'fp-snap', 'debian', '{}', ?1)",
                [t_old],
            )?;
            c.execute(
                "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
                 VALUES (?1, 'e-snap', 1, ?2, ?3)",
                params![mid, t_old, m_body],
            )?;
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, target_object_id, start_seq, started_at,
                     closed_at, first_query_at, last_query_at, status, dirty
                 ) VALUES ('e-snap', 'a-snap', 'b1', 'attempt', ?1, 1, ?2, ?2, ?2, ?2, 'checked', 0)",
                params![mid, t_old],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        let guard_a = begin_inflight_attempts(
            "e-snap",
            BTreeMap::from([("a-snap".into(), (t_old.into(), t_cutoff.into()))]),
        );
        let (_expiry_guard, inflight) = begin_expiry_tx();
        let inflight_json = serde_json::to_string(&inflight).unwrap();
        // Batch A drops before pin collection; pins must still reflect the shared initial snapshot.
        drop(guard_a);
        let pins = db
            .read(move |c| {
                Ok::<_, anyhow::Error>(pinned_revisions_with_inflight(c, t_cutoff, &inflight_json)?)
            })
            .await
            .unwrap();
        assert!(pins.manifests.contains(mid));
        assert!(pins.configs.contains("cfg-snap"));
        assert!(pins.bundles.contains(&("b-snap".into(), "head-snap".into())));
        assert!(pins.verdict_sets.contains(&("vp-snap".into(), "vs-snap".into())));
    }

    #[tokio::test]
    async fn commit_repaired_bounds_preserves_extrema_on_rollback_and_widens_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let neg2 = "-000002-12-31T23:00:00.000000Z";
        let neg1 = "-000001-12-31T22:00:00.000000Z";
        let later = "0000-01-01T02:00:00.000000Z";
        db.write(move |c| {
            c.execute(
                "INSERT INTO edges(id, name, key_sha256, platform, settings_json, created_at)
                 VALUES ('e-rep', 'e-rep', 'fp-rep', 'debian', '{}', ?1)",
                [neg2],
            )?;
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, start_seq, started_at, closed_at,
                     first_query_at, last_query_at, status, dirty
                 ) VALUES ('e-rep', 'a-first', 'b1', 'attempt', 1, ?1, ?2, ?2, ?1, 'pending', 1)",
                params![neg2, neg1],
            )?;
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, start_seq, started_at, closed_at,
                     first_query_at, last_query_at, status, dirty
                 ) VALUES ('e-rep', 'a-rep', 'b1', 'attempt', 2, ?1, ?2, ?2, ?1, 'pending', 1)",
                params![neg2, neg1],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        // Simulate a cancelled ingest dropping uncommitted with a later timestamp in `later`.
        let guard = begin_inflight_attempts(
            "e-rep",
            BTreeMap::from([("a-rep".into(), (neg2.into(), later.into()))]),
        );
        // While active, non-exempt repair must defer without clearing the reversal marker.
        let (_, _, deferred) = commit_repaired_bounds(
            &db,
            vec![(
                LegacyBoundsTable::Windows,
                "e-rep".into(),
                "a-rep".into(),
                neg2.into(),
                neg1.into(),
            )],
            None,
        )
        .await
        .unwrap();
        assert!(deferred);
        drop(guard);

        // Inject a failure on the second candidate (`a-rep`) AFTER `a-first` succeeds inside the
        // same transaction: both `a-first`'s update AND `a-rep`'s extrema must survive rollback.
        db.write(|c| {
            c.execute_batch(
                "CREATE TRIGGER fail_repair_commit BEFORE UPDATE ON activation_windows
                 WHEN NEW.attempt_id = 'a-rep'
                 BEGIN SELECT RAISE(ABORT, 'inject repair update failure'); END;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
        let batch = vec![
            (
                LegacyBoundsTable::Windows,
                "e-rep".into(),
                "a-first".into(),
                neg2.into(),
                neg1.into(),
            ),
            (
                LegacyBoundsTable::Windows,
                "e-rep".into(),
                "a-rep".into(),
                neg2.into(),
                neg1.into(),
            ),
        ];
        assert!(commit_repaired_bounds(&db, batch.clone(), None).await.is_err());
        let first_after_abort: (String, String) = db
            .read(|c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_windows
                     WHERE edge_id = 'e-rep' AND attempt_id = 'a-first'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(
            first_after_abort,
            (neg1.to_string(), neg2.to_string()),
            "earlier candidate in the same batch must roll back and stay reversed when a later update aborts"
        );
        db.write(|c| {
            c.execute_batch("DROP TRIGGER fail_repair_commit;")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        // After the fault clears, repair commits both candidates atomically and widens `a-rep` to `later`.
        let (_, requeued, deferred_after) = commit_repaired_bounds(&db, batch, None).await.unwrap();
        assert!(requeued && !deferred_after);
        let (first_pair, rep_pair): ((String, String), (String, String)) = db
            .read(|c| {
                let p1 = c.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_windows
                     WHERE edge_id = 'e-rep' AND attempt_id = 'a-first'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let p2 = c.query_row(
                    "SELECT first_query_at, last_query_at FROM activation_windows
                     WHERE edge_id = 'e-rep' AND attempt_id = 'a-rep'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                Ok::<_, anyhow::Error>((p1, p2))
            })
            .await
            .unwrap();
        assert_eq!(first_pair, (neg2.to_string(), neg1.to_string()));
        assert_eq!(rep_pair, (neg2.to_string(), later.to_string()));
    }

    #[tokio::test]
    async fn pre_delete_handoff_caps_stored_deduction_at_core_db_when_predecessor_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let store = super::super::LogStore::new(&dir.path().join("logs"));
        let h23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
        let h00: Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();
        let hk23 = super::super::partition::hour_key(&h23);
        let t_old = "1969-12-31T23:10:00.000000Z";
        let backed_json = format!("{{\"{hk23}\":[1,0]}}");
        let backed_json_db = backed_json.clone();
        db.write(move |c| {
            c.execute(
                "INSERT INTO edges(id, name, key_sha256, platform, settings_json, created_at)
                 VALUES ('e-ded', 'e-ded', 'fp-ded', 'debian', '{}', ?1)",
                [t_old],
            )?;
            // `a-unbacked`: T23's count never reached core.db (`{}`), even though T00 holds kept_deduct = 1.
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, start_seq, started_at, closed_at,
                     first_query_at, last_query_at, status, dirty,
                     transition_counts_json, transition_only_count, transition_only_not_kept
                 ) VALUES ('e-ded', 'a-unbacked', 'b1', 'attempt', 1, ?1, ?1, ?1, ?1, 'open', 0, '{}', 0, 0)",
                [t_old],
            )?;
            // `a-backed`: core.db already durably accounts for T23's kept = 1.
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, start_seq, started_at, closed_at,
                     first_query_at, last_query_at, status, dirty,
                     transition_counts_json, transition_only_count, transition_only_not_kept
                 ) VALUES ('e-ded', 'a-backed', 'b1', 'attempt', 2, ?1, ?1, ?1, ?1, 'open', 0, ?2, 1, 0)",
                params![t_old, backed_json_db],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        {
            let p00 = store.open(&h00, true).unwrap().unwrap();
            for aid in ["a-unbacked", "a-backed"] {
                p00.conn
                    .execute(
                        "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept, kept_deduct)
                         VALUES ('e-ded', ?1, 1, 0, 1)",
                        [aid],
                    )
                    .unwrap();
            }
            std::fs::write(store.path_for(&h23), b"corrupt-t23").unwrap();
        }

        let handoff = reconcile_partition_before_delete(&db, &store, h00).await.unwrap();
        assert!(matches!(handoff, PreDeleteHandoff::Reconciled));
        let (unbacked, backed): ((i64, i64), (i64, i64)) = db
            .read(|c| {
                let u = c.query_row(
                    "SELECT transition_only_count, transition_only_not_kept FROM activation_windows
                     WHERE edge_id = 'e-ded' AND attempt_id = 'a-unbacked'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let b = c.query_row(
                    "SELECT transition_only_count, transition_only_not_kept FROM activation_windows
                     WHERE edge_id = 'e-ded' AND attempt_id = 'a-backed'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                Ok::<_, anyhow::Error>((u, b))
            })
            .await
            .unwrap();
        assert_eq!(
            unbacked,
            (1, 0),
            "unpersisted predecessor count must NOT be subtracted when predecessor is unreadable"
        );
        assert_eq!(
            backed,
            (1, 0),
            "predecessor count already durable in core.db must retain exact deduction"
        );
    }
}
