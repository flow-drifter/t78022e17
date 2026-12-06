//! The compiler's tables (storage.md §3): `bundle_builds` (each bundle's build state),
//! `bundle_shards` / `bundle_ip_shards` (per-shard bookkeeping), `bundle_versions`, and the
//! emptying of a build's work tables. The compiled keys and address runs, and a build's work on
//! them, are the key set's ([`super::keyset`]).

use std::collections::BTreeMap;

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

/// The terminal outcome of an explicit `Build now` request (`bundle_builds.state_json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BuildRequestOutcome {
    /// Restart-safe identity `<incarnation>:<seq>` returned by `POST /bundles/{id}/build`.
    pub id: String,
    /// `ok` or `failed`: the outcome of the attempt that ran this request.
    pub outcome: String,
}

/// Formats a restart-safe build request identity from the bundle incarnation and sequence.
pub fn format_request_id(incarnation: i64, seq: u64) -> String {
    format!("{incarnation}:{seq}")
}

/// Parses `<incarnation>:<seq>` back into `(incarnation, seq)`.
pub fn parse_request_id(id: &str) -> Option<(i64, u64)> {
    let (inc, seq) = id.split_once(':')?;
    Some((inc.parse().ok()?, seq.parse().ok()?))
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
    /// Durable monotonic count of completed build attempts for this bundle incarnation.
    pub attempt: u64,
    /// The effective definition hash targeted by the most recent completed build attempt.
    pub attempt_definition_hash: Option<String>,
    /// Highest `Build now` request sequence accepted for this bundle incarnation.
    pub next_request_id: u64,
    /// Most recently completed explicit `Build now` request and its terminal outcome.
    pub last_request: Option<BuildRequestOutcome>,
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
pub fn accept_build_request(tx: &Transaction<'_>, bundle: &str) -> rusqlite::Result<Option<(i64, u64)>> {
    let Some(inc) = incarnation(tx, bundle)? else {
        return Ok(None);
    };
    let mut st = build_state(tx, bundle)?.unwrap_or_default();
    st.next_request_id = st.next_request_id.saturating_add(1);
    let seq = st.next_request_id;
    let state_s = serde_json::to_string(&st).unwrap_or_else(|_| "{}".into());
    tx.execute(
        "INSERT INTO bundle_builds(bundle_id, status, state_json) VALUES (?1, 'never', ?2)
         ON CONFLICT(bundle_id) DO UPDATE SET state_json = ?2",
        params![bundle, state_s],
    )?;
    Ok(Some((inc, seq)))
}

/// Records a failed build: the previous version stays (bundles.md §2; core.md §9
/// `bundle_build_failed`).
pub fn record_failure(tx: &Transaction<'_>, bundle: &str, error: &str, now: &str) -> rusqlite::Result<()> {
    record_failure_attempt(tx, bundle, error, now, None, None)
}

/// Records a failed build attempt together with its durable attempt count, definition hash, and
/// optional explicit `Build now` request outcome.
pub fn record_failure_attempt(
    tx: &Transaction<'_>,
    bundle: &str,
    error: &str,
    now: &str,
    definition_hash: Option<String>,
    request_seq: Option<(i64, u64)>,
) -> rusqlite::Result<()> {
    let current_inc = incarnation(tx, bundle)?;
    let mut st = build_state(tx, bundle)?.unwrap_or_default();
    st.attempt = st.attempt.saturating_add(1);
    st.attempt_definition_hash = definition_hash;
    if let Some((req_inc, seq)) = request_seq
        && current_inc == Some(req_inc)
    {
        st.next_request_id = st.next_request_id.max(seq);
        st.last_request = Some(BuildRequestOutcome {
            id: format_request_id(req_inc, seq),
            outcome: "failed".into(),
        });
    }
    let state_s = serde_json::to_string(&st).unwrap_or_else(|_| "{}".into());
    tx.execute(
        "INSERT INTO bundle_builds(bundle_id, status, error, failed_at, state_json) VALUES (?1, 'failed', ?2, ?3, ?4)
         ON CONFLICT(bundle_id) DO UPDATE SET status = 'failed', error = ?2, failed_at = ?3, state_json = ?4",
        params![bundle, error, now, state_s],
    )?;
    Ok(())
}

/// Records an up-to-date check attempt durably in `state_json` for the live incarnation.
pub fn record_up_to_date(
    tx: &Transaction<'_>,
    bundle: &str,
    expected_incarnation: i64,
    definition_hash: &str,
    request_seq: Option<(i64, u64)>,
) -> rusqlite::Result<()> {
    if incarnation(tx, bundle)? != Some(expected_incarnation) {
        return Ok(());
    }
    let mut st = build_state(tx, bundle)?.unwrap_or_default();
    st.attempt = st.attempt.saturating_add(1);
    st.attempt_definition_hash = Some(definition_hash.to_string());
    if let Some((req_inc, seq)) = request_seq
        && req_inc == expected_incarnation
    {
        st.next_request_id = st.next_request_id.max(seq);
        st.last_request = Some(BuildRequestOutcome {
            id: format_request_id(req_inc, seq),
            outcome: "ok".into(),
        });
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

/// Every bundle's current head (`bundle_builds.head_id`): what core names for each bundle before
/// per-edge budgets (bundles.md §7).
pub fn current_heads(c: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    let mut st = c.prepare(
        "SELECT b.bundle_id, b.head_id FROM bundle_builds b
         JOIN bundle_versions v ON v.bundle_id = b.bundle_id AND v.head_id = b.head_id
         WHERE b.head_id IS NOT NULL",
    )?;
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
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
/// bundle → (part id as [`super::assemble::part_id`] writes it, overlay bytes).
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
}
