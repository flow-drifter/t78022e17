//! The compiler's tables (storage.md §3): `bundle_builds` (each bundle's build state),
//! `bundle_shards` / `bundle_ip_shards` (per-shard bookkeeping), `bundle_versions`, and the
//! emptying of a build's work tables. The compiled keys and address runs, and a build's work on
//! them, are the key set's ([`super::keyset`]).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Context as _;
use picket_bundle::Head;
use picket_bundle::head::{HeadError, PartKind};
use picket_bundle::ips::IpShardId;
use picket_rules::compile::Part;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::config::model::Tier;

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

/// What a build continues from besides the head (`bundle_builds.state_json`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BuildState {
    /// BLAKE3 of the last patterns segment's inputs, and that segment and its edge memory (a
    /// build whose inputs are the same reuses it).
    pub patterns_digest: Option<String>,
    pub patterns_blob: Option<String>,
    pub patterns_edge_memory: u64,
    /// Intelligent-tiering cutoffs: an auto key is hot when its rank is at or above `last_hot`. `None`: not
    /// ranked yet (every auto key hot).
    pub tier: Option<TierCutoffs>,
    /// The feeds none of whose exceptions apply, for their number
    /// ([`super::source::LeftOutExceptions::feeds`]).
    pub exceptions_left_out: Vec<String>,
    /// Where the build started leaving out rules with conditions ([`super::rich_cut::find`]), as text.
    pub rich_cut: Option<String>,
    /// The last scan for cancelling rules was skipped, for their number
    /// ([`super::guard::MAX_CANCELLERS`]): the next one is due for every feed.
    pub exceptions_unscanned: bool,
    /// The head's side index ([`super::side_index`]): the blob its next build applies its
    /// changes to. `None`: none yet (the next build of an edge bundle is a fresh one).
    pub override_index: Option<String>,
    /// The feeds whose entries the build left out as ignored ([`super::spec::Spec::ignores`]).
    pub ignores: Vec<String>,
    /// How the build read their entries ([`super::ignore::READING`]): 0 for a build of 1.0.7 and before.
    pub ignored_as: u32,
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
    /// The `hot_max_mib` they were worked out for.
    pub hot_max_mib: u32,
    /// The feeds' tiers the ranked keys had. Empty when the keys have got others since, or when
    /// they aren't known to be those of the definition ranked for.
    pub tiers: BTreeMap<String, Tier>,
    /// The lowest rank that is hot. `None`: nothing fits (every auto key cold).
    pub last_hot: Option<Rank>,
    /// Every ranked key fit within the limit.
    pub all_fit: bool,
    /// What the re-rank counted a name for.
    pub cost: super::tier::HotCost,
    /// The keys it would leave hot when not all fit ([`super::tier::HotBudget::fill`]), and those the
    /// build that applied it left, or this many when that wasn't the last re-rank.
    pub fill: u64,
    pub left: Option<u64>,
}

impl TierCutoffs {
    /// What a name counts for at least until the bundle's feeds or their tiers change. Without this,
    /// cheap names left hot would make all seem to fit, and re-ranks would bring the others back and
    /// forth. A changed limit keeps it: the names it brings back are those that went cold.
    pub fn least_cost(&self) -> Option<super::tier::HotCost> {
        (!self.all_fit && self.cost.tells()).then_some(self.cost)
    }

    /// True when they were worked out for the limit and the feed tiers of `spec`.
    pub fn hold_for(&self, spec: &super::spec::Spec) -> bool {
        Some(self.hot_max_mib) == spec.hot_max_mib && self.tiers == spec.tiers()
    }
}

/// A bundle's `bundle_builds` row.
#[derive(Clone, Debug, Default)]
pub struct BuildRow {
    /// The bundle's incarnation the row belongs to (`bundles.incarnation`).
    pub incarnation: i64,
    /// The builds of that incarnation that ended with a version or a failure.
    pub attempt: i64,
    pub feed_runs: super::spec::Runs,
    pub definition_hash: String,
    pub head_id: Option<String>,
    pub built_at: Option<String>,
    pub status: String,
    pub error: Option<String>,
    pub failed_at: Option<String>,
    pub stats: Option<serde_json::Value>,
    /// The hits the last successful build saw: those with a higher `bundle_key_hits.stored_seq` join
    /// the next build.
    pub hits_read: u64,
    /// How many builds went ahead of a re-rank that is still due ([`super::build::MAX_PUT_OFF`]).
    pub reranks_put_off: u32,
    pub state: BuildState,
}

pub fn build_row(c: &Connection, bundle: &str) -> rusqlite::Result<Option<BuildRow>> {
    c.query_row(
        "SELECT feed_runs_json, definition_hash, head_id, built_at, status, error, stats_json, state_json,
                incarnation, attempt, failed_at, hits_read, reranks_put_off
         FROM bundle_builds WHERE bundle_id = ?1",
        [bundle],
        |r| {
            Ok(BuildRow {
                incarnation: r.get(8)?,
                attempt: r.get(9)?,
                failed_at: r.get(10)?,
                hits_read: crate::util::nonneg(r.get(11)?),
                reranks_put_off: r.get(12)?,
                feed_runs: super::spec::parse_runs(&r.get::<_, String>(0)?),
                definition_hash: r.get(1)?,
                head_id: r.get(2)?,
                built_at: r.get(3)?,
                status: r.get(4)?,
                error: r.get(5)?,
                stats: r
                    .get::<_, Option<String>>(6)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                state: r
                    .get::<_, Option<String>>(7)?
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default(),
            })
        },
    )
    .optional()
}

/// The build row of the bundle defined as `bundle` now: `None` when there is none, or when the
/// row belongs to another incarnation (the bundle was deleted and created again since, #168).
pub fn live_build_row(c: &Connection, bundle: &str) -> rusqlite::Result<Option<BuildRow>> {
    let Some(inc) = incarnation(c, bundle)? else {
        return Ok(None);
    };
    Ok(build_row(c, bundle)?.filter(|r| r.incarnation == inc))
}

/// The head of the version `bundle` publishes, as defined now ([`live_build_row`]).
pub fn published_head(c: &Connection, bundle: &str) -> rusqlite::Result<Option<String>> {
    c.prepare_cached("SELECT head_id FROM bundle_heads WHERE bundle_id = ?1")?
        .query_row([bundle], |r| r.get(0))
        .optional()
}

/// Every bundle's build row.
pub fn build_rows(c: &Connection) -> rusqlite::Result<BTreeMap<String, BuildRow>> {
    let ids: Vec<String> = {
        let mut st = c.prepare("SELECT bundle_id FROM bundle_builds")?;
        st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
    };
    let mut out = BTreeMap::new();
    for id in ids {
        if let Some(r) = build_row(c, &id)? {
            out.insert(id, r);
        }
    }
    Ok(out)
}

/// Every bundle's incarnation (`bundles.incarnation`).
pub fn incarnations(c: &Connection) -> rusqlite::Result<BTreeMap<String, i64>> {
    let mut st = c.prepare("SELECT id, incarnation FROM bundles")?;
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
}

/// Makes `bundle`'s build row one of `incarnation`: a row another incarnation left goes, so a
/// build of this one never continues from it.
pub fn claim_row(tx: &Transaction<'_>, bundle: &str, incarnation: i64) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM bundle_builds WHERE bundle_id = ?1 AND incarnation <> ?2",
        params![bundle, incarnation],
    )?;
    Ok(())
}

/// What a failed build leaves of the bundle's earlier builds (`bundle_build_failed`'s
/// `previous`, and the bundle's status). Core keeps no publication history: `version` says a
/// built head is retained, not that any edge runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Previous {
    /// A built head is retained.
    Version,
    /// An earlier build of a bundle that has no edge version.
    Build,
    /// Nothing: no build of the bundle succeeded yet.
    None,
}

impl BuildRow {
    /// What a failure of the bundle's next build would leave: the row keeps the last
    /// successful build's head and time through a failure.
    pub fn previous(&self) -> Previous {
        if self.head_id.is_some() {
            Previous::Version
        } else if self.built_at.is_some() {
            Previous::Build
        } else {
            Previous::None
        }
    }
}

/// Records a failed build of the bundle defined as `bundle` now, one more attempt: the previous
/// version stays (bundles.md §2; core.md §9 `bundle_build_failed`). `None`, with nothing written,
/// when the bundle is gone, or is no longer the incarnation the build set up for (`built`;
/// `None`: it failed before it read one).
pub fn record_failure(
    tx: &Transaction<'_>,
    bundle: &str,
    built: Option<i64>,
    error: &str,
    now: &str,
) -> rusqlite::Result<Option<Previous>> {
    let Some(inc) = incarnation(tx, bundle)? else {
        return Ok(None);
    };
    if built.is_some_and(|b| b != inc) {
        return Ok(None);
    }
    claim_row(tx, bundle, inc)?;
    let previous = build_row(tx, bundle)?.map_or(Previous::None, |r| r.previous());
    tx.execute(
        "INSERT INTO bundle_builds(bundle_id, incarnation, attempt, status, error, failed_at)
         VALUES (?1, ?2, 1, 'failed', ?3, ?4)
         ON CONFLICT(bundle_id) DO UPDATE SET attempt = attempt + 1, status = 'failed', error = ?3,
            failed_at = ?4",
        params![bundle, inc, error, now],
    )?;
    Ok(Some(previous))
}

/// Records that builds went ahead of a re-rank `times` times, before anything can stop or fail the last
/// of them. A build that ranks sets it back to 0 when it ends.
pub fn put_rerank_off(c: &Connection, bundle: &str, incarnation: i64, times: u32) -> rusqlite::Result<()> {
    c.execute(
        "UPDATE bundle_builds SET reranks_put_off = ?3 WHERE bundle_id = ?1 AND incarnation = ?2",
        params![bundle, incarnation, times],
    )?;
    Ok(())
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
/// start). The rest of a build's work is in its work files ([`super::keyset::scratch`]).
pub const WORK_TABLES: &[&str] = &["bundle_build_blobs"];

/// Empties a bundle's work tables in `core.db` and returns the pages that released to the
/// freelist: the build's working set there, which sizes the free pages retention keeps for the
/// next build (`retention::reserve_pages`, #149). The blobs it registered as pending lose their
/// protection: retention collects those no version names (storage.md §4). The build's work files
/// go with [`super::keyset::Keys::end_build`].
pub fn clear_work(c: &Connection, bundle: &str) -> rusqlite::Result<i64> {
    let free = || c.query_row("PRAGMA freelist_count", [], |r| r.get::<_, i64>(0));
    let before = free()?;
    for t in WORK_TABLES {
        c.execute(&format!("DELETE FROM {t} WHERE bundle_id = ?1"), [bundle])?;
    }
    Ok((free()? - before).max(0))
}

/// Registers blobs a build is about to write (`kind` bundle) and marks them as the build's, before
/// their files move into the store: a file is never in the store without a row retention can
/// collect, and retention never collects a blob a build in progress names.
pub fn pending_blobs(
    tx: &Transaction<'_>,
    bundle: &str,
    blobs: &[(String, u64)],
    now: &str,
) -> rusqlite::Result<()> {
    let mut reg = tx.prepare_cached(
        "INSERT INTO blobs(blake3, kind, size, created_at) VALUES (?1, 'bundle', ?2, ?3)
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

/// Marks the blobs a build's head names as the build's, so retention keeps them until its commit names
/// them in the version. Those of the bundle's published version need no mark: retention keeps it, and
/// only the build's own commit or the bundle's deletion, after which it commits nothing, ends that.
pub fn protect_blobs(tx: &Transaction<'_>, bundle: &str, named: &BTreeSet<String>) -> rusqlite::Result<()> {
    let kept: BTreeSet<String> = match published_head(tx, bundle)? {
        Some(head) => version_blobs(tx, bundle, &head)?.into_iter().collect(),
        None => BTreeSet::new(),
    };
    let mut mark =
        tx.prepare_cached("INSERT OR IGNORE INTO bundle_build_blobs(bundle_id, blake3) VALUES (?1, ?2)")?;
    for id in named.difference(&kept) {
        mark.execute(params![bundle, id])?;
    }
    Ok(())
}

/// The blobs the version `head` of `bundle` names, while it is retained.
pub fn version_blobs(c: &Connection, bundle: &str, head: &str) -> rusqlite::Result<Vec<String>> {
    c.prepare_cached(
        "SELECT b.blake3 FROM bundle_versions v JOIN bundle_version_blobs b ON b.bundle_id = v.bundle_id
           AND b.first <= v.number AND (b.until IS NULL OR b.until > v.number)
         WHERE v.bundle_id = ?1 AND v.head_id = ?2",
    )?
    .query_map([bundle, head], |r| r.get(0))?
    .collect()
}

/// Records the blobs `named` by the version `number` of `bundle`, just added and so its newest one,
/// and registers those the version before it didn't name (`sizes`: of the blobs the build wrote).
/// Compared with the open rows, which are the newest version's: the published head can be an older
/// one, built again.
pub fn name_blobs(
    tx: &Transaction<'_>,
    bundle: &str,
    number: i64,
    named: &BTreeSet<String>,
    sizes: &BTreeMap<&str, u64>,
    now: &str,
) -> anyhow::Result<()> {
    let open: BTreeSet<String> = tx
        .prepare_cached("SELECT blake3 FROM bundle_version_blobs WHERE bundle_id = ?1 AND until IS NULL")?
        .query_map([bundle], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut end = tx.prepare_cached(
        "UPDATE bundle_version_blobs SET until = ?3 WHERE blake3 = ?1 AND bundle_id = ?2 AND until IS NULL",
    )?;
    for id in open.difference(named) {
        end.execute(params![id, bundle, number])?;
    }
    let mut begin =
        tx.prepare_cached("INSERT INTO bundle_version_blobs(blake3, bundle_id, first) VALUES (?1, ?2, ?3)")?;
    for id in named.difference(&open) {
        let size = sizes.get(id.as_str()).copied().unwrap_or(0);
        crate::blobs::register_named(tx, id, crate::blobs::kind::BUNDLE, size, now)?;
        begin.execute(params![id, bundle, number])?;
    }
    Ok(())
}

/// Deletes versions (bundle, head), and the rows of blobs no retained version names any more.
pub fn drop_versions(tx: &Transaction<'_>, gone: &[(String, String)]) -> rusqlite::Result<()> {
    if gone.is_empty() {
        return Ok(());
    }
    let mut del = tx.prepare_cached("DELETE FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2")?;
    for (b, h) in gone {
        del.execute([b, h])?;
    }
    tx.execute(
        "DELETE FROM bundle_version_blobs AS b WHERE NOT EXISTS (
           SELECT 1 FROM bundle_versions v WHERE v.bundle_id = b.bundle_id
             AND v.number >= b.first AND (b.until IS NULL OR v.number < b.until))",
        [],
    )?;
    Ok(())
}

/// Per-shard bookkeeping (`bundle_shards`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShardRow {
    pub keys: u64,
    /// The keys in its base, which takes `mem_bytes`.
    pub base_keys: u64,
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

/// What a name takes in `bundle`'s hot shards.
pub fn hot_cost(c: &Connection, bundle: &str) -> rusqlite::Result<super::tier::HotCost> {
    c.query_row(
        "SELECT coalesce(sum(mem_bytes), 0), coalesce(sum(base_keys), 0) FROM bundle_shards
         WHERE bundle_id = ?1 AND part = ?2",
        params![bundle, part_text(Part::Hot)],
        |r| {
            let (bytes, keys) = (crate::util::nonneg(r.get(0)?), crate::util::nonneg(r.get(1)?));
            Ok(super::tier::HotCost::new(bytes, keys))
        },
    )
}

pub fn shard_rows(
    c: &Connection,
    bundle: &str,
) -> rusqlite::Result<std::collections::HashMap<(Part, u32), ShardRow>> {
    let mut st = c.prepare(
        "SELECT part, shard, keys, mem_bytes, disk_bytes, overlay_entries, deltas, coalesce(created_at, ''), overlay_key_bytes,
                base_keys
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
                base_keys: crate::util::nonneg(r.get(9)?),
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

impl IpShardRow {
    /// What the overlay of the address shard `id` takes on an edge.
    pub fn overlay_bytes(&self, id: IpShardId) -> u64 {
        picket_bundle::alloc::ip_overlay_bytes(id.is_v4(), self.overlay_entries)
    }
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

/// A file the version `row` runs needs that the blob store no longer has, if any.
pub fn missing_file(
    c: &Connection,
    data_dir: &std::path::Path,
    bundle: &str,
    row: &BuildRow,
) -> anyhow::Result<Option<String>> {
    let Some(head) = &row.head_id else {
        return Ok(None);
    };
    let mut files = version_blobs(c, bundle, head)?;
    files.extend(row.state.override_index.clone());
    for b3 in files {
        if !crate::blobs::path(data_dir, &b3)?.try_exists()? {
            return Ok(Some(b3));
        }
    }
    Ok(None)
}

/// The head `head_id` a build of `bundle` starts from. With a file of the version lost, which may
/// be the head's, it is the copy the version's row keeps. `None` for one this release can't read, which an
/// earlier release's is when the format has changed: the build then starts afresh.
pub fn previous_head(
    c: &Connection,
    data_dir: &std::path::Path,
    bundle: &str,
    head_id: &str,
    lost_file: bool,
) -> anyhow::Result<Option<Head>> {
    let afresh = |e: HeadError| {
        tracing::info!(bundle, head = head_id, error = %e, "can't build on the last version; starting afresh");
        None
    };
    if !lost_file {
        return match read_head(c, data_dir, head_id) {
            Ok(read) => Ok(read.map(|(head, _)| head)),
            Err(e) => e.downcast::<HeadError>().map(afresh),
        };
    }
    let bytes: Option<String> = c
        .query_row(
            "SELECT heads_json FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2",
            [bundle, head_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(bytes.and_then(|b| Head::from_bytes(b.as_bytes()).map_or_else(afresh, Some)))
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
    let head = Head::from_bytes(&bytes).with_context(|| format!("head {head_id}"))?;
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

/// Every bundle's current head ([`published_head`]): what core names for each bundle before
/// per-edge budgets (bundles.md §7).
pub fn current_heads(c: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    let mut st = c.prepare(
        "SELECT h.bundle_id, h.head_id FROM bundle_heads h
         JOIN bundle_versions v ON v.bundle_id = h.bundle_id AND v.head_id = h.head_id",
    )?;
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
}

/// Those of `heads` (bundle, head) that are versions of their bundle as it is defined now, not of a
/// deleted one that had its id. A version that isn't stored any more isn't among them.
pub fn own_heads(
    c: &Connection,
    heads: &BTreeSet<(String, String)>,
) -> rusqlite::Result<BTreeSet<(String, String)>> {
    let mut st = c.prepare_cached(
        "SELECT 1 FROM bundle_versions v JOIN bundles b ON b.id = v.bundle_id AND b.incarnation = v.incarnation
          WHERE v.bundle_id = ?1 AND v.head_id = ?2",
    )?;
    let mut own = BTreeSet::new();
    for (bundle, head) in heads {
        if st.exists(params![bundle, head])? {
            own.insert((bundle.clone(), head.clone()));
        }
    }
    Ok(own)
}

/// A version's in-memory size on an edge and its overlays, from its stats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadSize {
    /// What the edge holds for the version, against `bundle_budget_mib`: the hot part (filters,
    /// names, IP shards, segments), cold filters and separator directories, overlays included.
    pub mem_bytes: u64,
    /// The overlays' share of `mem_bytes`, which `overlay_budget_mib` limits as well.
    pub overlay_bytes: u64,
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
