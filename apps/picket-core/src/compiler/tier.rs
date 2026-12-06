//! Hot/cold tiering (bundles.md §1 Tiers, §2 Tiering).
//!
//! - **Placement** ([`place`]): only plain block keys (`B_EXACT` and/or `B_SUBS` alone, no rich
//!   rules) may go cold; the key takes the hottest tier of the feeds listing it (hot >
//!   auto > cold). An auto key is hot without `hot_max_mib`;
//!   with it, the last re-rank's cutoffs decide: a cold key becomes hot when it ranks within
//!   `hot_max_mib` less 5 % (`enter`), a hot one stays while it ranks within `hot_max_mib`
//!   (`stay`). Until the first re-rank every auto key is hot.
//! - **Rank:** the later of the key's `last_hit_at` (`bundle_key_hits`, keyed by the key's
//!   128-bit hash, big-endian, as the key set keeps it) and its `first_seen` (the earliest
//!   `first_seen_at` among its auto feeds), most recent first; ties by hash.
//! - **Re-rank** ([`Rerank`], bounded steps): the hot-tier keys (and the keys that always stay hot) count first,
//!   then auto keys fill the hot part in rank order up to `hot_max_mib`; if the
//!   hot-tier keys alone exceed it every auto key goes cold and
//!   `bundle_over_budget` reports it (the version is still published). The build that applies new
//!   cutoffs recomputes every auto key, so moves (both sides in one head) and their
//!   descendants follow.
//! - **Promotions:** a hit on a cold auto key after the last build makes it a
//!   changed key of the next build, which ranks it at the top
//!   ([`super::keyset::Seed::ColdHitAfter`]).
//!
//! - **Dry run** ([`DryRunJob`], [`dry_runs_due`]): before the first split, and whenever
//!   `hot_max_mib` or a feed's `tier` changes, core replays the last 72 h of logs (or the log
//!   window, if shorter) against the proposed split and reports how many of the bundle's blocks
//!   would have come from cold (`tier_dry_runs`, shown with the bundle's status). Each block
//!   logged from a key (`reason.key`) is placed as the proposed definition would place that key:
//!   only a plain block key may go cold, it takes the hottest proposed tier of the member feeds
//!   that list it, and an `auto` key is ranked against the proposed `hot_max_mib`
//!   by the same rank the re-rank uses (most recent first, ties by hash: [`Cutoff`]), as it stood
//!   when the window began (hits inside the window don't count for the key itself). The keys that
//!   always stay hot are counted from the bundle's current keys.
//!   - **When:** a proposal is dry run as soon as core sees it (a configuration change, a start;
//!     the analysis loop re-checks every minute as a backstop), on the heavy lane at P2 in bounded
//!     steps (a partition's block total, then its logged keys a page at a time, read through the
//!     partition's `bundle` index where it has one) that persist their position and counts, so a
//!     P0 delta runs between steps and a restart resumes.
//!   - **The split waits for the report** ([`effective_spec`]): until the dry run of a proposal has
//!     finished, or [`DRY_RUN_HOLD`] has passed since core first saw it, builds apply the split the
//!     bundle's builds last applied (none: every key hot), so feed updates keep going out; the
//!     report (or the end of the hold) builds the split. A proposal that moves every feed back to
//!     hot waits too when the split last applied had cold keys (it is a tier change). Rows of
//!     bundles no longer configured go ([`submit_dry_runs`]).
//!
//! `last_hit_at` is written by attribution and core's check of unchecked cold lookups
//! (`logs::analysis`).

use std::collections::HashMap;

use anyhow::Result;
use picket_bundle::hash::KeyHash;
use picket_rules::compile::{KeyValue, Part};
use rusqlite::{Connection, OptionalExtension, params};

use super::BuildCx;
use super::keyset::{KeySet, KeyState};
use super::source::Row;
use super::spec::Spec;
use super::store::{BuildState, Rank, TierCutoffs};
use crate::config::model::Tier;

/// Bytes one hot key costs on the edge (filter 1.13 B + FST 12–14 B, edge.md §17), for
/// `hot_max_mib` accounting.
pub const HOT_BYTES_PER_KEY: u64 = 15;

/// The hex a rank compares hashes by.
pub fn hash_hex(h: KeyHash) -> String {
    format!("{:032X}", h.0)
}

fn tier_rank(t: Tier) -> u8 {
    match t {
        Tier::Cold => 0,
        Tier::Auto => 1,
        Tier::Hot => 2,
    }
}

/// A key's part, its tier (for cold-eligible keys) and its rank time (auto).
#[expect(
    clippy::too_many_arguments,
    reason = "one key's placement over the caller's tier state"
)]
pub fn place(
    c: &Connection,
    bundle: &str,
    spec: &Spec,
    cutoffs: Option<&TierCutoffs>,
    kv: &KeyValue,
    rows: &[Row],
    tiers: &HashMap<&str, Tier>,
    old: Option<&KeyState>,
    hash: KeyHash,
) -> Result<(Part, Option<String>, Option<String>)> {
    if !spec.cold_capable() || !kv.flags.is_plain_block() || !kv.rich.is_empty() {
        return Ok((Part::Hot, None, None));
    }
    let hottest = rows
        .iter()
        .filter_map(|r| tiers.get(r.feed.as_str()).copied())
        .max_by_key(|t| tier_rank(*t))
        .unwrap_or(Tier::Hot);
    match hottest {
        Tier::Hot => Ok((Part::Hot, Some(Tier::Hot.as_str().into()), None)),
        Tier::Cold => Ok((Part::Cold, Some(Tier::Cold.as_str().into()), None)),
        Tier::Auto => {
            let rank_at = rows
                .iter()
                .filter(|r| tiers.get(r.feed.as_str()) == Some(&Tier::Auto))
                .map(|r| r.first_seen_at.clone())
                .min();
            let name = Some(Tier::Auto.as_str().to_string());
            if spec.hot_max_mib.is_none() {
                return Ok((Part::Hot, name, rank_at));
            }
            let Some(cut) = cutoffs else {
                return Ok((Part::Hot, name, rank_at));
            };
            if cut.hot_tier_over {
                return Ok((Part::Cold, name, rank_at));
            }
            let hit: Option<String> = c
                .prepare_cached(
                    "SELECT last_hit_at FROM bundle_key_hits WHERE bundle_id = ?1 AND hash128 = ?2",
                )?
                .query_row(params![bundle, &hash.0.to_be_bytes()[..]], |r| r.get(0))
                .optional()?;
            let at = match (rank_at.as_deref(), hit.as_deref()) {
                (Some(a), Some(b)) => a.max(b).to_string(),
                (Some(a), None) => a.to_string(),
                (None, Some(b)) => b.to_string(),
                (None, None) => String::new(),
            };
            let rank = Rank {
                at,
                hash: hash_hex(hash),
            };
            let within = |r: &Option<Rank>| r.as_ref().is_some_and(|cut| rank.at_or_above(cut));
            let hot = match old {
                Some(o) if o.part == Part::Hot => within(&cut.stay),
                _ => within(&cut.enter),
            };
            Ok((if hot { Part::Hot } else { Part::Cold }, name, rank_at))
        }
    }
}

/// True when a cold auto key of the bundle was hit after the last build.
pub async fn pending_promotions(cx: &BuildCx, bundle: &str, st: &BuildState) -> Result<bool> {
    let (b, last) = (bundle.to_string(), st.last_build_at.clone().unwrap_or_default());
    let keys = cx.keys.clone();
    cx.db.read(move |c| keys.head(c, &b).cold_hit_after(&last)).await
}

/// Keys one re-rank step reads (core.md §3: bounded steps).
pub const RANK_ROWS_PER_STEP: usize = 50_000;

/// The re-rank (bundles.md §2 Tiering) in bounded steps: a pass over the bundle's keys counts the
/// keys that are always hot and files each auto key in `bundle_build_rank` (the build's work file) by its
/// rank (most recent first, ties by hash), a page per step; then a walk in rank order fills the
/// hot part up to `hot_max_mib`, a page per step. The cutoffs equal a sort of every key at once.
pub struct Rerank {
    budget: u64,
    cursor: String,
    /// Hot keys that aren't auto (they count first).
    base: u64,
    filled: bool,
    after: Option<(Vec<u8>, Vec<u8>)>,
    bytes: u64,
    enter: Option<Rank>,
    stay: Option<Rank>,
    ranked: u64,
}

impl Rerank {
    /// A re-rank of a bundle with `hot_max_mib` (`None`: nothing to rank).
    pub fn new(spec: &Spec) -> Option<Rerank> {
        let mib = spec.hot_max_mib?;
        Some(Rerank {
            budget: u64::from(mib).saturating_mul(1024 * 1024),
            cursor: String::new(),
            base: 0,
            filled: false,
            after: None,
            bytes: 0,
            enter: None,
            stay: None,
            ranked: 0,
        })
    }
}

/// A rank time as a key that sorts most recent first: every byte inverted, then 0xFF (so a
/// shorter time that is a prefix of a longer one sorts after it).
fn rank_key(r: &str) -> Vec<u8> {
    let mut v: Vec<u8> = r.bytes().map(|b| !b).collect();
    v.push(0xFF);
    v
}

/// The re-rank's first phase, one step: the head's `auto` keys go to the work file by rank, and
/// the hot keys that aren't `auto` count toward the budget. `Some(cutoffs)` when those alone
/// exceed it.
async fn rerank_fill(
    cx: &BuildCx,
    bundle: &str,
    rr: &mut Rerank,
    per_step: usize,
) -> Result<Option<Option<TierCutoffs>>> {
    let b = bundle.to_string();
    let cursor = rr.cursor.clone();
    let keys = cx.keys.clone();
    let (rows, base, last) = cx
        .db
        .read(move |c| {
            let scanned = keys.head(c, &b).scan(&cursor, per_step)?;
            let n = scanned.len();
            let (mut out, mut base, mut last) = (Vec::new(), 0u64, None);
            for s in scanned {
                let it = s.tier.as_deref() == Some(Tier::Auto.as_str());
                if it {
                    out.push((rank_key(&s.rank), s.hash128, s.rank));
                } else if s.part == Part::Hot {
                    base += 1;
                }
                last = Some(s.key);
            }
            let last = if n >= per_step { last } else { None };
            Ok::<_, anyhow::Error>((out, base, last))
        })
        .await?;
    rr.base += base;
    if !rows.is_empty() {
        let b = bundle.to_string();
        cx
            .keys
            .with_work(bundle, move |c| {
                let tx = c.unchecked_transaction()?;
                {
                    let mut st = tx.prepare_cached(
                        "INSERT OR REPLACE INTO bundle_build_rank(bundle_id, rkey, hash128, r) VALUES (?1, ?2, ?3, ?4)",
                    )?;
                    for (k, h, r) in &rows {
                        st.execute(params![b, k, h, r])?;
                    }
                }
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await?;
    }
    match last {
        Some(k) => rr.cursor = k,
        None => {
            rr.filled = true;
            rr.bytes = rr.base.saturating_mul(HOT_BYTES_PER_KEY);
            if rr.bytes >= rr.budget {
                return Ok(Some(Some(TierCutoffs {
                    enter: None,
                    stay: None,
                    hot_tier_over: true,
                })));
            }
        }
    }
    Ok(None)
}

/// One re-rank step; `Some(cutoffs)` when done (`None` inside: nothing to rank yet, every key
/// starts hot).
pub async fn rerank_step(cx: &BuildCx, bundle: &str, rr: &mut Rerank) -> Result<Option<Option<TierCutoffs>>> {
    let b = bundle.to_string();
    let per_step = cx.compiler.step_rows(RANK_ROWS_PER_STEP);
    if !rr.filled {
        return rerank_fill(cx, bundle, rr, per_step).await;
    }
    let after = rr.after.clone();
    let rows: Vec<(Vec<u8>, Vec<u8>, String)> = cx
        .keys
        .with_work(bundle, move |c| {
            let (k, h) = after.unwrap_or_default();
            let mut st = c.prepare_cached(
                "SELECT rkey, hash128, r FROM bundle_build_rank WHERE bundle_id = ?1 AND (rkey, hash128) > (?2, ?3)
                 ORDER BY rkey, hash128 LIMIT ?4",
            )?;
            let v = st
                .query_map(params![b, k, h, per_step], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await?;
    let enter_budget = rr.budget.saturating_sub(rr.budget / 20);
    let n = rows.len();
    let mut over = false;
    for (k, h, at) in rows {
        rr.ranked += 1;
        rr.bytes = rr.bytes.saturating_add(HOT_BYTES_PER_KEY);
        if rr.bytes > rr.budget {
            over = true;
            break;
        }
        let rank = Rank {
            at,
            hash: hash_hex(KeyHash(
                <[u8; 16]>::try_from(h.as_slice())
                    .map(u128::from_be_bytes)
                    .unwrap_or(0),
            )),
        };
        if rr.bytes <= enter_budget {
            rr.enter = Some(rank.clone());
        }
        rr.stay = Some(rank);
        rr.after = Some((k, h));
    }
    if !over && n >= per_step {
        return Ok(None);
    }
    if rr.ranked == 0 {
        // Nothing to rank yet (a bundle's first build): every key starts hot.
        return Ok(Some(None));
    }
    Ok(Some(Some(TierCutoffs {
        enter: rr.enter.take(),
        stay: rr.stay.take(),
        hot_tier_over: false,
    })))
}

/// How long a proposed split waits for its dry run (bundles.md §2 Tiering: the dry run reports
/// "before the first split, and whenever `hot_max_mib` or a feed's `tier` changes"). Policy
/// choice: a dry run that hasn't reported this long after core first saw the proposal (a busy
/// heavy lane, a failing partition) no longer holds the split, so a tier change always takes
/// effect within this bound.
pub const DRY_RUN_HOLD: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// The dry run's heavy-lane job kind (coalesced per bundle).
pub const DRY_RUN_JOB: &str = "tier_dry_run";
/// Distinct logged keys one dry-run step places (core.md §3: bounded steps).
pub const DRY_RUN_KEYS_PER_STEP: usize = 5_000;
/// Cold keys a dry run keeps counts for; the report shows the top 20.
const TOP_COLD_KEEP: usize = 1_000;

/// What a dry run reports (`tier_dry_runs`).
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct DryRun {
    /// The definition hash the proposed split was taken from.
    pub definition_hash: String,
    /// `hot_max_mib` and each member feed's tier, as proposed.
    pub proposed: serde_json::Value,
    /// `running`, `done` or `failed`.
    pub status: String,
    /// When core first saw the proposal (the split waits for the report until then plus
    /// 30 minutes).
    // The hold: DRY_RUN_HOLD (a test checks the number above).
    pub started_at: String,
    pub finished_at: Option<String>,
    /// The log window replayed.
    pub window_from: Option<String>,
    pub window_to: Option<String>,
    /// Blocks the bundle answered in the window (from any key, pattern or rule).
    pub blocks: Option<i64>,
    /// Of those, blocks from keys the proposed split would place cold.
    pub cold_blocks: Option<i64>,
    /// Per proposed tier, the blocks from keys of that tier; the most-blocked cold keys.
    pub detail: Option<serde_json::Value>,
    pub error: Option<String>,
}

/// The proposed split of a block bundle: `hot_max_mib` and each member feed's tier.
pub fn proposed(spec: &Spec) -> serde_json::Value {
    serde_json::json!({
        "hot_max_mib": spec.hot_max_mib,
        "tiers": spec.members.iter().map(|m| (m.feed.clone(), m.tier.as_str())).collect::<std::collections::BTreeMap<_, _>>(),
    })
}

/// True when two bundle definitions declare the exact same tiering proposal (`hot_max_mib` and
/// each member feed's effective tier on a block bundle).
pub(crate) fn same_proposal(
    old: &crate::config::model::BundleDef,
    now: &crate::config::model::BundleDef,
) -> bool {
    if old.purpose != now.purpose {
        return false;
    }
    if old.purpose != crate::config::model::BundlePurpose::Block {
        return true;
    }
    if old.hot_max_mib != now.hot_max_mib || old.feeds.len() != now.feeds.len() {
        return false;
    }
    fn map_of(b: &crate::config::model::BundleDef) -> std::collections::BTreeMap<&str, Tier> {
        b.feeds
            .iter()
            .map(|f| (f.feed.as_str(), f.tier.unwrap_or(Tier::Hot)))
            .collect()
    }
    map_of(old) == map_of(now)
}

/// Internal ownership envelope stored inside `tier_dry_runs.detail_json` (stripped before exposing
/// `DryRun.detail` in the API) so every persisted dry-run row carries durable per-proposal
/// ownership across restarts, `recovery/backup.rs` (`progress_json = NULL`), equal inputs, equal
/// timestamps, different bundle incarnations, and absent `bundle_builds` rows without modifying
/// `db/schema.rs`.
const OWNER_KEY: &str = "_picket_owner";

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct DryRunOwner {
    pub incarnation: i64,
    pub proposal_seq: u64,
    pub token: String,
}

fn parse_owner(detail_json: Option<&str>) -> Option<DryRunOwner> {
    let raw = detail_json?;
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let owner = val.get(OWNER_KEY)?.clone();
    serde_json::from_value(owner).ok()
}

fn public_detail(detail_json: Option<&str>) -> Option<serde_json::Value> {
    let raw = detail_json?;
    let mut val: serde_json::Value = serde_json::from_str(raw).ok()?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove(OWNER_KEY);
        if obj.is_empty() {
            return None;
        }
    }
    Some(val)
}

fn encode_detail(public: Option<&serde_json::Value>, owner: &DryRunOwner) -> Result<String> {
    let mut obj = match public {
        Some(serde_json::Value::Object(m)) => m.clone(),
        _ => serde_json::Map::new(),
    };
    obj.insert(OWNER_KEY.into(), serde_json::to_value(owner)?);
    Ok(serde_json::Value::Object(obj).to_string())
}

fn new_token(c: &Connection) -> rusqlite::Result<String> {
    c.query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))
}

#[derive(Clone, Copy, Debug)]
struct LiveBuildOwnership {
    has_owned_build: bool,
    proposal_seq: u64,
}

fn live_build_ownership(c: &Connection, bundle: &str, live_inc: i64) -> rusqlite::Result<LiveBuildOwnership> {
    match super::store::build_state(c, bundle)? {
        Some(st) if super::store::row_matches_incarnation(&st, Some(live_inc)) => Ok(LiveBuildOwnership {
            has_owned_build: true,
            proposal_seq: st.tier_proposal_seq,
        }),
        _ => Ok(LiveBuildOwnership {
            has_owned_build: false,
            proposal_seq: 0,
        }),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RowOwnership {
    /// Row has no proven ownership for the live bundle incarnation (deleted/recreated bundle,
    /// wrong embedded incarnation, or predecessor/ambiguous row with no proof).
    Unowned,
    /// Row is proven owned by `live_inc` (so `released_json` still reflects `live_inc`'s last
    /// applied split), but belongs to an earlier `tier_proposal_seq`.
    SameIncarnationOlderProposal,
    /// Row is proven owned by the current `(live_inc, proposal_seq)` (or bare unit-test DB with no
    /// `bundles` row, or raw-SQL test row with `detail_json IS NULL` paired with an owned build row).
    CurrentProposal(Option<DryRunOwner>),
}

fn classify_row_ownership(
    c: &Connection,
    bundle: &str,
    detail_json: Option<&str>,
    expected_inc: Option<i64>,
) -> rusqlite::Result<RowOwnership> {
    let live_inc = super::store::incarnation(c, bundle)?;
    if let Some(exp) = expected_inc
        && live_inc != Some(exp)
    {
        return Ok(RowOwnership::Unowned);
    }
    let Some(live) = live_inc else {
        // Bare unit-test SQLite DB with empty `bundles` and `expected_inc == None`.
        return Ok(RowOwnership::CurrentProposal(parse_owner(detail_json)));
    };
    let build = live_build_ownership(c, bundle, live)?;
    Ok(classify_with_build(live, build, detail_json))
}

fn classify_with_build(live_inc: i64, build: LiveBuildOwnership, detail_json: Option<&str>) -> RowOwnership {
    if let Some(owner) = parse_owner(detail_json) {
        if owner.incarnation != live_inc {
            return RowOwnership::Unowned;
        }
        if owner.proposal_seq != build.proposal_seq {
            return RowOwnership::SameIncarnationOlderProposal;
        }
        return RowOwnership::CurrentProposal(Some(owner));
    }
    // No embedded `_picket_owner` in `detail_json`: only an already-owned `bundle_builds` row
    // paired with a raw-SQL test row (`detail_json IS NULL`) is accepted. Predecessor completed
    // rows carrying `detail_json` without `_picket_owner` and rows with no owned `bundle_builds`
    // row are treated as ambiguous (`Unowned`) and recomputed.
    if build.has_owned_build && detail_json.is_none() {
        return RowOwnership::CurrentProposal(None);
    }
    RowOwnership::Unowned
}

/// Removes any `tier_dry_runs` row for `bundle` that does not already carry durable ownership for
/// `live_inc` before inserting a brand-new `bundle_builds` row, so creating a fresh `bundle_builds`
/// row can never launder a pre-existing predecessor/ambiguous `tier_dry_runs` row while preserving
/// any legitimate fresh first dry run that already persisted ownership for `live_inc`.
pub(crate) fn purge_unowned_row(
    tx: &rusqlite::Transaction<'_>,
    bundle: &str,
    live_inc: i64,
) -> rusqlite::Result<()> {
    let detail: Option<Option<String>> = tx
        .query_row(
            "SELECT detail_json FROM tier_dry_runs WHERE bundle_id = ?1",
            [bundle],
            |r| r.get(0),
        )
        .optional()?;
    let Some(detail_json) = detail else {
        return Ok(());
    };
    let owned = parse_owner(detail_json.as_deref()).is_some_and(|o| o.incarnation == live_inc);
    if !owned {
        tx.execute("DELETE FROM tier_dry_runs WHERE bundle_id = ?1", [bundle])?;
    }
    Ok(())
}

fn parse_tier(s: &str) -> Tier {
    match s {
        "cold" => Tier::Cold,
        "auto" => Tier::Auto,
        _ => Tier::Hot,
    }
}

/// A bundle's `tier_dry_runs` row, as the hold reads it.
struct HoldRow {
    proposed: String,
    status: String,
    started_at: String,
    released: Option<String>,
    /// True only when this row's report belongs to the live incarnation's current proposal.
    report_current: bool,
    owner: Option<DryRunOwner>,
}

fn hold_row(c: &Connection, bundle: &str, expected_inc: Option<i64>) -> rusqlite::Result<Option<HoldRow>> {
    struct RawHold {
        proposed: String,
        status: String,
        started_at: String,
        released: Option<String>,
        detail_json: Option<String>,
    }
    let raw: Option<RawHold> = c
        .query_row(
            "SELECT proposed_json, status, started_at, released_json, detail_json FROM tier_dry_runs WHERE bundle_id = ?1",
            [bundle],
            |r| {
                Ok(RawHold {
                    proposed: r.get(0)?,
                    status: r.get(1)?,
                    started_at: r.get(2)?,
                    released: r.get(3)?,
                    detail_json: r.get(4)?,
                })
            },
        )
        .optional()?;
    let Some(RawHold {
        proposed,
        status,
        started_at,
        released,
        detail_json,
    }) = raw
    else {
        return Ok(None);
    };
    match classify_row_ownership(c, bundle, detail_json.as_deref(), expected_inc)? {
        RowOwnership::Unowned => Ok(None),
        RowOwnership::SameIncarnationOlderProposal => Ok(Some(HoldRow {
            proposed,
            status,
            started_at,
            released,
            report_current: false,
            owner: None,
        })),
        RowOwnership::CurrentProposal(owner) => Ok(Some(HoldRow {
            proposed,
            status,
            started_at,
            released,
            report_current: true,
            owner,
        })),
    }
}

impl HoldRow {
    /// The dry run of `proposal` reported, or stopped holding it ([`DRY_RUN_HOLD`]).
    fn releases(&self, proposal: &str, now: jiff::Timestamp) -> bool {
        self.report_current
            && self.proposed == proposal
            && (self.status == "done"
                || self.status == "failed"
                || crate::util::parse_ts(&self.started_at).is_none_or(|t| {
                    let hold = jiff::SignedDuration::try_from(DRY_RUN_HOLD)
                        .unwrap_or(jiff::SignedDuration::from_mins(30));
                    picket_api::time::saturating_add(t, hold) <= now
                }))
    }
}

/// True when split `released` (a `released_json`) places anything cold: a cold feed, or an
/// auto one under a `hot_max_mib`.
fn released_cold(released: Option<&str>) -> bool {
    let Some(rel) = released.and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok()) else {
        return false;
    };
    let hot_max = rel.get("hot_max_mib").is_some_and(|v| !v.is_null());
    rel.get("tiers").and_then(|t| t.as_object()).is_some_and(|t| {
        t.values().any(|v| match v.as_str().map(parse_tier) {
            Some(Tier::Cold) => true,
            Some(Tier::Auto) => hot_max,
            _ => false,
        })
    })
}

/// True when a build of `spec` may change what goes cold: `spec` can place keys cold, or the
/// split its builds last applied did (moving the last cold feed back to hot is a tier change too,
/// bundles.md §2 Tiering).
fn splits(spec: &Spec, released: Option<&str>) -> bool {
    spec.cold_capable() || released_cold(released)
}

/// `spec` with the split its bundle's builds last applied (`released`; none: never split, every
/// feed hot).
fn held(spec: &Spec, released: Option<&str>) -> Spec {
    let rel: Option<serde_json::Value> = released.and_then(|s| serde_json::from_str(s).ok());
    let tiers = rel
        .as_ref()
        .and_then(|r| r.get("tiers"))
        .and_then(|t| t.as_object());
    let hot_max = rel
        .as_ref()
        .and_then(|r| r.get("hot_max_mib"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    spec.with_tiering(
        |feed| {
            tiers
                .and_then(|t| t.get(feed))
                .and_then(|v| v.as_str())
                .map_or(Tier::Hot, parse_tier)
        },
        hot_max,
    )
}

/// The spec a build of `spec` applies at `now` (bundles.md §2 Tiering: the dry run reports before
/// the split): `spec` itself once the dry run of its proposed split has reported (or
/// [`DRY_RUN_HOLD`] has passed since core first saw the proposal), or when nothing in it can go
/// cold; until then `spec` with the split the bundle's builds last applied, so feed updates keep
/// going out while the proposal waits. The flag is true when `spec`'s proposal becomes the one
/// applied (`released_json`).
pub fn effective_in(c: &Connection, spec: &Spec, now: jiff::Timestamp) -> Result<(Spec, bool)> {
    effective_in_for(c, spec, now, None)
}

/// [`effective_in`] scoped to a specific live bundle incarnation (`expected_inc`), ignoring any
/// leftover `tier_dry_runs` row from a deleted, recreated, or unowned incarnation.
pub fn effective_in_for(
    c: &Connection,
    spec: &Spec,
    now: jiff::Timestamp,
    expected_inc: Option<i64>,
) -> Result<(Spec, bool)> {
    let (eff, release, _) = effective_in_with_owner(c, spec, now, expected_inc)?;
    Ok((eff, release))
}

fn effective_in_with_owner(
    c: &Connection,
    spec: &Spec,
    now: jiff::Timestamp,
    expected_inc: Option<i64>,
) -> Result<(Spec, bool, Option<DryRunOwner>)> {
    if spec.purpose != crate::config::model::BundlePurpose::Block {
        return Ok((spec.clone(), false, None));
    }
    let p = proposed(spec).to_string();
    let row = hold_row(c, &spec.id, expected_inc)?;
    let released_already = row
        .as_ref()
        .is_some_and(|r| r.released.as_deref() == Some(p.as_str()));
    if released_already {
        return Ok((spec.clone(), false, None));
    }
    if !splits(spec, row.as_ref().and_then(|r| r.released.as_deref())) {
        // Every key hot, as the split last applied: nothing to hold. Remembered only when the
        // current proposal's row exists.
        let release = row.as_ref().is_some_and(|r| r.report_current);
        let owner = row.and_then(|r| r.owner);
        return Ok((spec.clone(), release, owner));
    }
    match row {
        Some(r) if r.releases(&p, now) => Ok((spec.clone(), true, r.owner)),
        r => Ok((
            held(spec, r.as_ref().and_then(|r| r.released.as_deref())),
            false,
            None,
        )),
    }
}

/// [`effective_in`] for a build that starts now; records a proposal it applies.
pub async fn effective_spec(cx: &BuildCx, spec: Spec) -> Result<Spec> {
    effective_spec_inner(cx, spec, None).await
}

/// [`effective_spec`] strictly scoped to `expected_inc`, ensuring a build for an older incarnation
/// or earlier proposal registration never releases or updates `tier_dry_runs.released_json` on a
/// newer registration or recreated incarnation.
pub(crate) async fn effective_spec_for(cx: &BuildCx, spec: Spec, expected_inc: i64) -> Result<Spec> {
    effective_spec_inner(cx, spec, Some(expected_inc)).await
}

async fn effective_spec_inner(cx: &BuildCx, spec: Spec, expected_inc: Option<i64>) -> Result<Spec> {
    let s = spec.clone();
    let now = cx.clock.now();
    let (live_inc, observed_seq, observed_owner, eff, release) = cx
        .db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            let live = super::store::incarnation(&tx, &s.id)?;
            let target = expected_inc.or(live);
            let seq = target
                .map(|inc| live_build_ownership(&tx, &s.id, inc))
                .transpose()?
                .map_or(0, |b| b.proposal_seq);
            let (eff, release, owner) = effective_in_with_owner(&tx, &s, now, target)?;
            Ok::<_, anyhow::Error>((target, seq, owner, eff, release))
        })
        .await?;
    if release {
        let (b, p) = (spec.id.clone(), proposed(&spec).to_string());
        cx.db
            .write(move |c| {
                let tx = c.transaction()?;
                if let Some(inc) = live_inc {
                    if super::store::incarnation(&tx, &b)? != Some(inc) {
                        return Ok::<_, anyhow::Error>(());
                    }
                    let build = live_build_ownership(&tx, &b, inc)?;
                    if build.proposal_seq != observed_seq {
                        return Ok(());
                    }
                    let detail: Option<Option<String>> = tx
                        .query_row(
                            "SELECT detail_json FROM tier_dry_runs WHERE bundle_id = ?1",
                            [&b],
                            |r| r.get(0),
                        )
                        .optional()?;
                    let Some(detail_json) = detail else {
                        return Ok(());
                    };
                    match classify_with_build(inc, build, detail_json.as_deref()) {
                        RowOwnership::CurrentProposal(cur_owner) if cur_owner == observed_owner => {}
                        _ => return Ok(()),
                    }
                }
                tx.execute(
                    "UPDATE tier_dry_runs SET released_json = ?2 WHERE bundle_id = ?1",
                    params![b, p],
                )?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await?;
    }
    if eff.def_hash != spec.def_hash {
        tracing::info!(bundle = %spec.id, "a proposed split waits for its tiering dry run");
    }
    Ok(eff)
}

/// The block bundles whose proposed split has no finished dry run: a cold-capable bundle never dry
/// run (before the first split), one whose `hot_max_mib` or tiers differ from its last dry run,
/// and one whose dry run a stop interrupted (it resumes).
pub async fn dry_runs_due(cx: &BuildCx) -> Result<Vec<Spec>> {
    Ok(dry_runs_due_with_incarnation(cx)
        .await?
        .into_iter()
        .map(|(spec, _)| spec)
        .collect())
}

#[derive(Clone, Copy, Debug)]
struct TargetProposal {
    incarnation: i64,
    proposal_seq: u64,
}

struct DryRunSummary {
    proposed: String,
    status: String,
    detail: Option<String>,
    released: Option<String>,
}

async fn dry_runs_due_with_incarnation(cx: &BuildCx) -> Result<Vec<(Spec, TargetProposal)>> {
    cx.db
        .read(|c| {
            let tx = c.unchecked_transaction()?;
            let model = crate::config::store::load_model(&tx)?;
            let incs = super::store::incarnations(&tx)?;
            let mut st = tx.prepare(
                "SELECT bundle_id, proposed_json, status, detail_json, released_json FROM tier_dry_runs",
            )?;
            let last: HashMap<String, DryRunSummary> = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        DryRunSummary {
                            proposed: r.get(1)?,
                            status: r.get(2)?,
                            detail: r.get(3)?,
                            released: r.get(4)?,
                        },
                    ))
                })?
                .collect::<rusqlite::Result<HashMap<_, _>>>()?;
            let mut due = Vec::new();
            for def in model.bundles.values() {
                if def.purpose != crate::config::model::BundlePurpose::Block {
                    continue;
                }
                let Some(live_inc) = incs.get(&def.id).copied() else {
                    continue;
                };
                let existing = last.get(&def.id);
                let maybe_cold = def.feeds.iter().any(|f| {
                    matches!(f.tier, Some(Tier::Cold))
                        || (matches!(f.tier, Some(Tier::Auto)) && def.hot_max_mib.is_some())
                });
                if existing.is_none() && !maybe_cold {
                    continue;
                }
                let build = live_build_ownership(&tx, &def.id, live_inc)?;
                let spec = Spec::of(def, &model);
                let p = proposed(&spec).to_string();
                let is_due = match existing {
                    Some(row) => match classify_with_build(live_inc, build, row.detail.as_deref()) {
                        RowOwnership::CurrentProposal(_) => row.proposed != p || row.status == "running",
                        RowOwnership::SameIncarnationOlderProposal => {
                            spec.cold_capable() || released_cold(row.released.as_deref())
                        }
                        RowOwnership::Unowned => spec.cold_capable(),
                    },
                    None => spec.cold_capable(),
                };
                if is_due {
                    due.push((
                        spec,
                        TargetProposal {
                            incarnation: live_inc,
                            proposal_seq: build.proposal_seq,
                        },
                    ));
                }
            }
            Ok::<_, anyhow::Error>(due)
        })
        .await
}

enum RegisterOutcome {
    Registered(DryRunOwner),
    Paused,
    Stale,
}

/// Submits the dry runs due ([`dry_runs_due`]) to the heavy lane at P2, beside the re-rank they
/// inform, and asks for the build that applies a proposal whose dry run has reported or no longer
/// holds it ([`DRY_RUN_HOLD`]).
pub async fn submit_dry_runs(cx: &BuildCx) {
    if cx.compiler.dry_runs_paused() {
        return;
    }
    if let Err(e) = forget_unconfigured(cx).await {
        tracing::warn!(error = %format!("{e:#}"), "cannot drop dry runs of removed bundles");
    }
    match dry_runs_due_with_incarnation(cx).await {
        // Paused while it read what's due (tests): nothing is registered, run or released. A
        // call already past the check above at the pause would otherwise act on rows written
        // after it.
        Ok(_) if cx.compiler.dry_runs_paused() => return,
        Ok(due) => {
            for (spec, target) in due {
                if let Some(p) = cx.compiler.take_dry_run_register_pause() {
                    p.await;
                }
                // Seen now: the split's wait counts from here, not from when the lane gets to it.
                let owner = match register(cx, &spec, target).await {
                    Ok(RegisterOutcome::Registered(owner)) => owner,
                    // Paused (tests): nothing more is registered or submitted.
                    Ok(RegisterOutcome::Paused) => return,
                    // Bundle deleted, recreated, or superseded by a newer proposal since `dry_runs_due`.
                    Ok(RegisterOutcome::Stale) => continue,
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), bundle = %spec.id, "cannot record a proposed split");
                        continue;
                    }
                };
                if cx.compiler.dry_runs_paused() {
                    return;
                }
                cx.heavy.submit(
                    crate::scheduler::Priority::P2,
                    Box::new(DryRunJob::new_for_owner(cx.clone(), spec, owner)),
                );
            }
        }
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "cannot check tiering dry runs"),
    }
    if cx.compiler.dry_runs_paused() {
        return;
    }
    if let Err(e) = release_reported(cx).await {
        tracing::warn!(error = %format!("{e:#}"), "cannot check held tier splits");
    }
}

const FORGET_UNCONFIGURED_SQL: &str = "SELECT d.bundle_id, d.detail_json, b.incarnation FROM tier_dry_runs d
     LEFT JOIN bundles b ON b.id = d.bundle_id AND b.purpose = 'block'";

const RELEASE_REPORTED_SQL: &str =
    "SELECT d.bundle_id, d.proposed_json, d.status, d.started_at, d.released_json,
            d.detail_json, b.incarnation
     FROM tier_dry_runs d
     CROSS JOIN bundles b ON b.id = d.bundle_id AND b.purpose = 'block'";

/// Drops the `tier_dry_runs` rows of bundles the configuration no longer has as block bundles
/// (deleted, or gone in an instance recovery) or whose persisted row lacks proven ownership for
/// the live bundle incarnation. Reads only retained `tier_dry_runs` rows (no bundle scan when empty).
async fn forget_unconfigured(cx: &BuildCx) -> Result<()> {
    cx.db
        .write(|c| {
            let tx = c.transaction()?;
            let candidates = {
                let mut st = tx.prepare(FORGET_UNCONFIGURED_SQL)?;
                st.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            for (id, detail_json, live_inc) in candidates {
                let keep = match live_inc {
                    Some(inc) => {
                        let build = live_build_ownership(&tx, &id, inc)?;
                        !matches!(
                            classify_with_build(inc, build, detail_json.as_deref()),
                            RowOwnership::Unowned
                        )
                    }
                    None => false,
                };
                if !keep {
                    tx.execute("DELETE FROM tier_dry_runs WHERE bundle_id = ?1", [&id])?;
                }
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
}

/// Records `spec`'s proposal as seen (a `running` row from now) for `(expected_inc, expected_seq)`,
/// minting a fresh durable [`DryRunOwner`] token whenever a new proposal replaces an earlier one
/// (even with identical inputs or timestamps); the split last applied for `expected_inc` stays.
/// Returns `Paused` with nothing written while dry runs are paused, or `Stale` if the bundle was
/// deleted, recreated, or already advanced to a newer proposal sequence.
async fn register(cx: &BuildCx, spec: &Spec, target: TargetProposal) -> Result<RegisterOutcome> {
    let expected_inc = target.incarnation;
    let expected_seq = target.proposal_seq;
    let (id, hash, p, now) = (
        spec.id.clone(),
        spec.def_hash.clone(),
        proposed(spec).to_string(),
        cx.clock.now_ts(),
    );
    let compiler = std::sync::Arc::clone(&cx.compiler);
    // The write may run after this future is gone (a stop): it holds the directory's lock.
    let lock = std::sync::Arc::clone(&cx.lock);
    cx.db
        .write(move |c| {
            let _held = &lock;
            if compiler.dry_runs_paused() {
                return Ok::<_, anyhow::Error>(RegisterOutcome::Paused);
            }
            let tx = c.transaction()?;
            if super::store::incarnation(&tx, &id)? != Some(expected_inc) {
                return Ok(RegisterOutcome::Stale);
            }
            let build = live_build_ownership(&tx, &id, expected_inc)?;
            if build.proposal_seq != expected_seq {
                return Ok(RegisterOutcome::Stale);
            }
            let existing: Option<(String, String, Option<String>)> = tx
                .query_row(
                    "SELECT proposed_json, status, detail_json FROM tier_dry_runs WHERE bundle_id = ?1",
                    [&id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let existing_class = existing.as_ref().map(|(prev_p, status, detail_json)| {
                (
                    prev_p.as_str(),
                    status.as_str(),
                    classify_with_build(expected_inc, build, detail_json.as_deref()),
                )
            });
            let owner = match existing_class {
                Some((prev_p, _, RowOwnership::CurrentProposal(Some(existing_owner)))) if prev_p == p => {
                    // Already registered for this exact `(incarnation, proposal_seq, proposed)`:
                    // keep its original `started_at`, `progress_json`, and token so restarts resume.
                    existing_owner
                }
                Some((prev_p, "running", RowOwnership::CurrentProposal(None))) if prev_p == p => {
                    // Raw-SQL `running` row for the same proposal: attach durable ownership in-place
                    // while preserving its `started_at` and `released_json`.
                    let owner = DryRunOwner {
                        incarnation: expected_inc,
                        proposal_seq: expected_seq,
                        token: new_token(&tx)?,
                    };
                    let detail = encode_detail(None, &owner)?;
                    tx.execute(
                        "UPDATE tier_dry_runs SET definition_hash = ?2, detail_json = ?3 WHERE bundle_id = ?1",
                        params![id, hash, detail],
                    )?;
                    owner
                }
                Some((_, _, RowOwnership::SameIncarnationOlderProposal | RowOwnership::CurrentProposal(_))) => {
                    // Same live incarnation, new proposal (or repeated proposal under a newer
                    // `proposal_seq`): replace the row with fresh `started_at` and fresh token,
                    // preserving `released_json` (this incarnation's last applied split).
                    let owner = DryRunOwner {
                        incarnation: expected_inc,
                        proposal_seq: expected_seq,
                        token: new_token(&tx)?,
                    };
                    let detail = encode_detail(None, &owner)?;
                    tx.execute(
                        "UPDATE tier_dry_runs SET definition_hash = ?2, proposed_json = ?3, status = 'running',
                            started_at = ?4, finished_at = NULL, window_from = NULL, window_to = NULL,
                            blocks = NULL, cold_blocks = NULL, detail_json = ?5, error = NULL, progress_json = NULL
                         WHERE bundle_id = ?1",
                        params![id, hash, p, now, detail],
                    )?;
                    owner
                }
                Some((_, _, RowOwnership::Unowned)) | None => {
                    // Absent or unowned/stale row (different incarnation or predecessor ambiguous
                    // row): delete any leftover row (including stale `released_json`) and insert fresh.
                    tx.execute("DELETE FROM tier_dry_runs WHERE bundle_id = ?1", [&id])?;
                    let owner = DryRunOwner {
                        incarnation: expected_inc,
                        proposal_seq: expected_seq,
                        token: new_token(&tx)?,
                    };
                    let detail = encode_detail(None, &owner)?;
                    tx.execute(
                        "INSERT INTO tier_dry_runs(bundle_id, definition_hash, proposed_json, status, started_at, detail_json)
                         VALUES (?1, ?2, ?3, 'running', ?4, ?5)",
                        params![id, hash, p, now, detail],
                    )?;
                    owner
                }
            };
            tx.commit()?;
            Ok(RegisterOutcome::Registered(owner))
        })
        .await
}

struct ReleaseCandidate {
    id: String,
    proposed: String,
    status: String,
    started_at: String,
    released: Option<String>,
    detail: Option<String>,
    live_inc: i64,
}

/// Asks for a build of every bundle whose current proposal waits no more but isn't applied yet.
/// Reads only retained `tier_dry_runs` rows first so empty tables perform no model load or bundle scan.
async fn release_reported(cx: &BuildCx) -> Result<()> {
    let now = cx.clock.now();
    let ready: Vec<Spec> = cx
        .db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            let candidates = {
                let mut st = tx.prepare(RELEASE_REPORTED_SQL)?;
                st.query_map([], |r| {
                    Ok(ReleaseCandidate {
                        id: r.get(0)?,
                        proposed: r.get(1)?,
                        status: r.get(2)?,
                        started_at: r.get(3)?,
                        released: r.get(4)?,
                        detail: r.get(5)?,
                        live_inc: r.get(6)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            if candidates.is_empty() {
                return Ok::<_, anyhow::Error>(Vec::new());
            }
            let model = crate::config::store::load_model(&tx)?;
            let mut out = Vec::new();
            for cand in candidates {
                let Some(def) = model.bundles.get(&cand.id) else {
                    continue;
                };
                if def.purpose != crate::config::model::BundlePurpose::Block {
                    continue;
                }
                let build = live_build_ownership(&tx, &cand.id, cand.live_inc)?;
                let RowOwnership::CurrentProposal(owner) =
                    classify_with_build(cand.live_inc, build, cand.detail.as_deref())
                else {
                    continue;
                };
                let r = HoldRow {
                    proposed: cand.proposed,
                    status: cand.status,
                    started_at: cand.started_at,
                    released: cand.released,
                    report_current: true,
                    owner,
                };
                let s = Spec::of(def, &model);
                let p = proposed(&s).to_string();
                if r.released.as_deref() != Some(p.as_str())
                    && splits(&s, r.released.as_deref())
                    && r.releases(&p, now)
                {
                    out.push(s);
                }
            }
            Ok(out)
        })
        .await?;
    for s in ready {
        request_split(cx, &s);
    }
    Ok(())
}

/// [`splits`] for `spec` and the split its builds last applied, scoped to `expected_owner`.
async fn needs_split(cx: &BuildCx, spec: &Spec, expected_owner: &DryRunOwner) -> bool {
    let id = spec.id.clone();
    let cold_capable = spec.cold_capable();
    let expected = expected_owner.clone();
    cx.db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            if super::store::incarnation(&tx, &id)? != Some(expected.incarnation) {
                return Ok::<_, anyhow::Error>(false);
            }
            let build = live_build_ownership(&tx, &id, expected.incarnation)?;
            if build.proposal_seq != expected.proposal_seq {
                return Ok(false);
            }
            let Some(r) = hold_row(&tx, &id, Some(expected.incarnation))? else {
                return Ok(false);
            };
            if !r.report_current || r.owner.as_ref() != Some(&expected) {
                return Ok(false);
            }
            if cold_capable {
                return Ok(true);
            }
            Ok(released_cold(r.released.as_deref()))
        })
        .await
        .unwrap_or(false)
}

/// The build that applies `spec`'s split (its definition changed, so it recomputes every key; a
/// hot part it pushes past `hot_max_mib` re-ranks, as any build's does).
fn request_split(cx: &BuildCx, spec: &Spec) {
    // Paused (tests): no build is asked for, whichever caller got here.
    if cx.compiler.dry_runs_paused() {
        return;
    }
    cx.compiler.request(
        cx,
        &spec.id,
        super::Request {
            reasons: ["tiering dry run reported".to_string()].into(),
            ..super::Request::default()
        },
        crate::scheduler::Priority::P0,
    );
}

/// Bytes a 1 MiB of `hot_max_mib` holds in hot keys.
fn hot_keys_for(mib: u32) -> i64 {
    i64::try_from(u64::from(mib).saturating_mul(1024 * 1024) / HOT_BYTES_PER_KEY).unwrap_or(i64::MAX)
}

/// Where an auto key goes under a proposed `hot_max_mib`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cutoff {
    /// No `hot_max_mib`, or every such key fits.
    AllHot,
    /// The keys that always stay hot fill it.
    AllCold,
    /// Hot when the key ranks at or above this one, the last that fits (most recent first, ties
    /// by hash, as the re-rank's [`Rank::at_or_above`]).
    Rank(Rank),
}

impl Cutoff {
    /// True when a key of rank time `at` and hash `hash` goes cold.
    pub fn cold(&self, at: &str, hash: KeyHash) -> bool {
        match self {
            Cutoff::AllHot => false,
            Cutoff::AllCold => true,
            Cutoff::Rank(cut) => !Rank {
                at: at.to_string(),
                hash: hash_hex(hash),
            }
            .at_or_above(cut),
        }
    }
}

/// The auto cutoff of a bundle (its head's keys, `head`) under `hot_max_mib`, by
/// rank as of `from` (hits inside the dry run's window don't count for the key itself): after the
/// keys that always stay hot (the bundle's current hot keys of other tiers), as many keys as fit,
/// in the re-rank's order (most recent first, ties by hash).
pub fn it_cutoff(head: &impl KeySet, hot_max_mib: Option<u32>, from: &str) -> Result<Cutoff> {
    let Some(mib) = hot_max_mib else {
        return Ok(Cutoff::AllHot);
    };
    let base = head.fixed_hot()?;
    let room = hot_keys_for(mib).saturating_sub(base);
    if room <= 0 {
        return Ok(Cutoff::AllCold);
    }
    let last = head.ranked_at(from, room - 1)?;
    // Fewer keys than fit: every one is hot.
    let Some((at, h)) = last else {
        return Ok(Cutoff::AllHot);
    };
    let hash = KeyHash(
        <[u8; 16]>::try_from(h.as_slice())
            .map(u128::from_be_bytes)
            .unwrap_or(0),
    );
    Ok(Cutoff::Rank(Rank {
        at,
        hash: hash_hex(hash),
    }))
}

/// A running dry run's position and counts (`tier_dry_runs.progress_json`), so a restart resumes.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct Progress {
    /// The last partition (hour key) fully replayed.
    #[serde(default)]
    done_through: Option<String>,
    /// The partition being replayed, and the last key placed in it.
    #[serde(default)]
    hour: Option<String>,
    #[serde(default)]
    key_after: Option<String>,
    #[serde(default)]
    blocks: i64,
    #[serde(default)]
    cold: i64,
    #[serde(default)]
    by_tier: BTreeMapCounts,
    /// Blocks per cold key (at most [`TOP_COLD_KEEP`]; past it the least blocked go).
    #[serde(default)]
    top_cold: BTreeMapCounts,
    cutoff: Option<Cutoff>,
}

/// One dry run of a proposed split on the heavy lane (bundles.md §2 Tiering; core.md §3): a step
/// replays at most [`DRY_RUN_KEYS_PER_STEP`] of one partition's logged block keys (read through
/// the partition's `bundle` index where it has one) and persists its position and counts, so a P0
/// delta runs between steps and a restart resumes. A newer proposal replaces a queued or running
/// one between steps.
pub struct DryRunJob {
    cx: BuildCx,
    spec: Spec,
    owner: Option<DryRunOwner>,
    started: bool,
}

impl DryRunJob {
    pub fn new(cx: BuildCx, spec: Spec) -> Self {
        Self {
            cx,
            spec,
            owner: None,
            started: false,
        }
    }

    pub(crate) fn new_for_owner(cx: BuildCx, spec: Spec, owner: DryRunOwner) -> Self {
        Self {
            cx,
            spec,
            owner: Some(owner),
            started: false,
        }
    }
}

impl crate::scheduler::HeavyJob for DryRunJob {
    fn kind(&self) -> &str {
        DRY_RUN_JOB
    }

    fn target(&self) -> &str {
        &self.spec.id
    }

    fn step(&mut self) -> crate::scheduler::BoxFuture<'_, Result<crate::scheduler::Step>> {
        Box::pin(async move {
            let first = !self.started;
            self.started = true;
            let b = self.spec.id.clone();
            let want = proposed(&self.spec);
            let pinned_owner = self.owner.clone();
            let live = self
                .cx
                .db
                .read(move |c| {
                    let tx = c.unchecked_transaction()?;
                    let Some(inc) = super::store::incarnation(&tx, &b)? else {
                        return Ok::<_, anyhow::Error>(None);
                    };
                    let build = live_build_ownership(&tx, &b, inc)?;
                    if let Some(pin) = &pinned_owner {
                        if pin.incarnation != inc || pin.proposal_seq != build.proposal_seq {
                            return Ok(None);
                        }
                        let detail: Option<Option<String>> = tx
                            .query_row(
                                "SELECT detail_json FROM tier_dry_runs WHERE bundle_id = ?1",
                                [&b],
                                |r| r.get(0),
                            )
                            .optional()?;
                        let cur_owner = detail.flatten().and_then(|d| parse_owner(Some(&d)));
                        if cur_owner.as_ref() != Some(pin) {
                            return Ok(None);
                        }
                    }
                    let model = crate::config::store::load_model(&tx)?;
                    let current = model
                        .bundles
                        .get(&b)
                        .filter(|d| d.purpose == crate::config::model::BundlePurpose::Block)
                        .map(|d| proposed(&Spec::of(d, &model)));
                    if current.as_ref() != Some(&want) {
                        return Ok(None);
                    }
                    Ok(Some(TargetProposal {
                        incarnation: inc,
                        proposal_seq: build.proposal_seq,
                    }))
                })
                .await?;
            let Some(target) = live else {
                // Bundle deleted, recreated as another incarnation, or proposal superseded: stop.
                return Ok(crate::scheduler::Step::Done);
            };
            match dry_run_step(
                &self.cx,
                &self.spec,
                target,
                self.owner.as_ref(),
                self.cx.clock.now(),
                first,
            )
            .await?
            {
                DryRunStepOutcome::Done(_) => Ok(crate::scheduler::Step::Done),
                DryRunStepOutcome::More(owner) => {
                    self.owner = Some(owner);
                    Ok(crate::scheduler::Step::More)
                }
            }
        })
    }

    fn supersedable(&self) -> bool {
        true
    }
}

enum DryRunStepOutcome {
    Done(Box<DryRun>),
    More(DryRunOwner),
}

/// Runs the dry run of `spec`'s proposed split over the log window ending `now` to its end (or
/// returns the finished one), and stores it.
pub async fn dry_run(cx: &BuildCx, spec: &Spec, now: jiff::Timestamp) -> Result<DryRun> {
    let id = spec.id.clone();
    let Some(target) = cx
        .db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            let Some(inc) = super::store::incarnation(&tx, &id)? else {
                return Ok::<_, anyhow::Error>(None);
            };
            let seq = live_build_ownership(&tx, &id, inc)?.proposal_seq;
            Ok(Some(TargetProposal {
                incarnation: inc,
                proposal_seq: seq,
            }))
        })
        .await?
    else {
        return Ok(DryRun::default());
    };
    let mut first = true;
    let mut owner: Option<DryRunOwner> = None;
    loop {
        match dry_run_step(cx, spec, target, owner.as_ref(), now, first).await? {
            DryRunStepOutcome::Done(r) => return Ok(*r),
            DryRunStepOutcome::More(o) => {
                owner = Some(o);
                first = false;
            }
        }
    }
}

struct LiveRow {
    run: Box<DryRun>,
    owner: Option<DryRunOwner>,
    progress: Option<String>,
}

/// One step of `spec`'s dry run for `target` (and `pinned_owner` once registered/started).
/// A first step that finds a finished dry run for the same proposal ownership returns it; one
/// that finds a running one resumes it; otherwise it starts a new one over the window ending `now`.
async fn dry_run_step(
    cx: &BuildCx,
    spec: &Spec,
    target: TargetProposal,
    pinned_owner: Option<&DryRunOwner>,
    now: jiff::Timestamp,
    first: bool,
) -> Result<DryRunStepOutcome> {
    let expected_inc = target.incarnation;
    let expected_seq = target.proposal_seq;
    let lock = cx.compiler.dry_run_lock(&spec.id);
    let _g = lock.lock().await;
    let id = spec.id.clone();
    let p = proposed(spec).to_string();
    let pinned = pinned_owner.cloned();
    // The run's row, strictly scoped to `(expected_inc, expected_seq)` and `pinned_owner`.
    enum LiveDryRun {
        Stale,
        Live(Option<LiveRow>),
    }
    let row = {
        let id = id.clone();
        let pinned = pinned.clone();
        cx.db
            .read(move |c| {
                let tx = c.unchecked_transaction()?;
                if super::store::incarnation(&tx, &id)? != Some(expected_inc) {
                    return Ok::<_, anyhow::Error>(LiveDryRun::Stale);
                }
                let build = live_build_ownership(&tx, &id, expected_inc)?;
                if build.proposal_seq != expected_seq {
                    return Ok(LiveDryRun::Stale);
                }
                let raw: Option<(DryRun, Option<String>, Option<String>)> = tx
                    .query_row(
                        "SELECT definition_hash, proposed_json, status, started_at, finished_at, window_from,
                                window_to, blocks, cold_blocks, detail_json, error, progress_json
                         FROM tier_dry_runs WHERE bundle_id = ?1",
                        [&id],
                        |r| {
                            let detail_json: Option<String> = r.get(9)?;
                            let d = DryRun {
                                definition_hash: r.get(0)?,
                                proposed: serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default(),
                                status: r.get(2)?,
                                started_at: r.get(3)?,
                                finished_at: r.get(4)?,
                                window_from: r.get(5)?,
                                window_to: r.get(6)?,
                                blocks: r.get(7)?,
                                cold_blocks: r.get(8)?,
                                detail: public_detail(detail_json.as_deref()),
                                error: r.get(10)?,
                            };
                            Ok((d, detail_json, r.get(11)?))
                        },
                    )
                    .optional()?;
                let Some((d, detail_json, prog)) = raw else {
                    return Ok(if pinned.is_some() {
                        LiveDryRun::Stale
                    } else {
                        LiveDryRun::Live(None)
                    });
                };
                match classify_with_build(expected_inc, build, detail_json.as_deref()) {
                    RowOwnership::CurrentProposal(cur_owner) => {
                        if let Some(pin) = &pinned
                            && cur_owner.as_ref() != Some(pin)
                        {
                            return Ok(LiveDryRun::Stale);
                        }
                        Ok(LiveDryRun::Live(Some(LiveRow {
                            run: Box::new(d),
                            owner: cur_owner,
                            progress: prog,
                        })))
                    }
                    RowOwnership::SameIncarnationOlderProposal | RowOwnership::Unowned => {
                        if pinned.is_some() {
                            Ok(LiveDryRun::Stale)
                        } else {
                            Ok(LiveDryRun::Live(None))
                        }
                    }
                }
            })
            .await?
    };
    let LiveDryRun::Live(row) = row else {
        // Bundle deleted, recreated under another incarnation, or proposal superseded.
        return Ok(DryRunStepOutcome::Done(Box::default()));
    };
    let running = row
        .as_ref()
        .filter(|r| r.run.proposed == proposed(spec))
        .map(|r| ((*r.run).clone(), r.owner.clone(), r.progress.clone()));
    let (run, active_owner, mut prog) = match running {
        Some((d, _, _)) if d.status == "done" || d.status == "failed" => {
            return Ok(DryRunStepOutcome::Done(Box::new(d)));
        }
        Some((d, Some(owner), Some(prog))) => (
            d,
            owner,
            serde_json::from_str::<Progress>(&prog).unwrap_or_default(),
        ),
        other => {
            if !first && other.is_none() {
                // Replaced by a newer proposal's run: this one stops.
                return Ok(DryRunStepOutcome::Done(Box::default()));
            }
            let same = other.map(|(d, o, _)| (d, o));
            let Some(started) = start_run(cx, spec, target, pinned.as_ref(), now, same).await? else {
                return Ok(DryRunStepOutcome::Done(Box::default()));
            };
            started
        }
    };
    let from = run
        .window_from
        .as_deref()
        .and_then(crate::util::parse_ts)
        .unwrap_or(now);
    let to = run
        .window_to
        .as_deref()
        .and_then(crate::util::parse_ts)
        .unwrap_or(now);
    let finished = match replay_chunk(cx, spec, &mut prog, from, to).await {
        Ok(f) => f,
        Err(e) => {
            let mut out = run.clone();
            out.status = "failed".into();
            out.error = Some(format!("{e:#}"));
            out.finished_at = Some(cx.clock.now_ts());
            if !store_completed_run(cx, &id, &active_owner, &out).await? {
                return Ok(DryRunStepOutcome::Done(Box::default()));
            }
            // A failed dry run holds the split no longer.
            if needs_split(cx, spec, &active_owner).await {
                request_split(cx, spec);
            }
            return Ok(DryRunStepOutcome::Done(Box::new(out)));
        }
    };
    #[cfg(feature = "testkit")]
    if let Some(pause) = cx.compiler.take_dry_run_store_pause() {
        pause.await;
    }
    if !finished {
        if !store_progress(cx, &id, &active_owner, &p, &prog).await? {
            return Ok(DryRunStepOutcome::Done(Box::default()));
        }
        return Ok(DryRunStepOutcome::More(active_owner));
    }
    let mut out = run;
    out.status = "done".into();
    out.blocks = Some(prog.blocks);
    out.cold_blocks = Some(prog.cold);
    let mut top: Vec<(String, i64)> = prog.top_cold.iter().map(|(k, n)| (k.clone(), *n)).collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    top.truncate(20);
    out.detail = Some(serde_json::json!({
        "by_tier": prog.by_tier,
        "top_cold_keys": top.iter().map(|(k, n)| serde_json::json!({"key": k, "blocks": n})).collect::<Vec<_>>(),
    }));
    out.finished_at = Some(cx.clock.now_ts());
    if !store_completed_run(cx, &id, &active_owner, &out).await? {
        return Ok(DryRunStepOutcome::Done(Box::default()));
    }
    tracing::info!(bundle = %id, blocks = ?out.blocks, cold = ?out.cold_blocks, "tiering dry run");
    // The split waited for this report: build it now.
    if needs_split(cx, spec, &active_owner).await {
        request_split(cx, spec);
    }
    Ok(DryRunStepOutcome::Done(Box::new(out)))
}

/// Starts a dry run of `spec`'s proposal for `(expected_inc, expected_seq)`: the window, the
/// cutoff, a `running` row with durable [`DryRunOwner`] ownership (keeping when core first saw
/// this exact proposal registration, and the split last applied for `expected_inc`). Returns
/// `Ok(None)` without writing if deleted, recreated, or superseded by a newer registration.
async fn start_run(
    cx: &BuildCx,
    spec: &Spec,
    target: TargetProposal,
    pinned_owner: Option<&DryRunOwner>,
    now: jiff::Timestamp,
    same: Option<(DryRun, Option<DryRunOwner>)>,
) -> Result<Option<(DryRun, DryRunOwner, Progress)>> {
    let expected_inc = target.incarnation;
    let expected_seq = target.proposal_seq;
    let window = cx
        .settings()
        .retention
        .query_logs
        .as_duration()
        .min(std::time::Duration::from_secs(72 * 3600));
    let from = crate::util::window_start(now, window);
    let (id, mib, from_s) = (spec.id.clone(), spec.hot_max_mib, crate::util::ts(&from));
    let keys = cx.keys.clone();
    let cutoff = cx
        .db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            if super::store::incarnation(&tx, &id)? != Some(expected_inc) {
                return Ok::<_, anyhow::Error>(None);
            }
            if live_build_ownership(&tx, &id, expected_inc)?.proposal_seq != expected_seq {
                return Ok(None);
            }
            Ok(Some(it_cutoff(&keys.head(&tx, &id), mib, &from_s)?))
        })
        .await?;
    let Some(cutoff) = cutoff else {
        return Ok(None);
    };
    let same_started_at = same.as_ref().map(|(d, _)| d.started_at.clone());
    let fallback_started_at = cx.clock.now_ts();
    let mut run = DryRun {
        definition_hash: spec.def_hash.clone(),
        proposed: proposed(spec),
        status: "running".into(),
        started_at: same_started_at.unwrap_or_else(|| fallback_started_at.clone()),
        window_from: Some(crate::util::ts(&from)),
        window_to: Some(crate::util::ts(&now)),
        ..Default::default()
    };
    let prog = Progress {
        cutoff: Some(cutoff),
        ..Default::default()
    };
    let id = spec.id.clone();
    let p = run.proposed.to_string();
    let prog_json = serde_json::to_string(&prog)?;
    let pinned = pinned_owner.cloned();
    let run_write = run.clone();
    let stored = cx
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if super::store::incarnation(&tx, &id)? != Some(expected_inc) {
                return Ok::<_, anyhow::Error>(None);
            }
            let build = live_build_ownership(&tx, &id, expected_inc)?;
            if build.proposal_seq != expected_seq {
                return Ok(None);
            }
            let existing: Option<(String, String, Option<String>)> = tx
                .query_row(
                    "SELECT proposed_json, started_at, detail_json FROM tier_dry_runs WHERE bundle_id = ?1",
                    [&id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let existing_class = existing.as_ref().map(|(prev_p, prev_started, detail_json)| {
                (
                    prev_p.as_str(),
                    prev_started.as_str(),
                    classify_with_build(expected_inc, build, detail_json.as_deref()),
                )
            });
            let (owner, started_at) = if let Some(pin) = pinned {
                // Must still match the exact registered row; never overwrite a newer registration.
                match existing_class {
                    Some((prev_p, prev_started, RowOwnership::CurrentProposal(Some(cur))))
                        if prev_p == p && cur == pin =>
                    {
                        (pin, prev_started.to_string())
                    }
                    _ => return Ok(None),
                }
            } else {
                match existing_class {
                    Some((prev_p, prev_started, RowOwnership::CurrentProposal(Some(cur)))) if prev_p == p => {
                        (cur, prev_started.to_string())
                    }
                    Some((prev_p, prev_started, RowOwnership::CurrentProposal(None))) if prev_p == p => (
                        DryRunOwner {
                            incarnation: expected_inc,
                            proposal_seq: expected_seq,
                            token: new_token(&tx)?,
                        },
                        prev_started.to_string(),
                    ),
                    Some((_, _, RowOwnership::SameIncarnationOlderProposal | RowOwnership::CurrentProposal(_))) => (
                        DryRunOwner {
                            incarnation: expected_inc,
                            proposal_seq: expected_seq,
                            token: new_token(&tx)?,
                        },
                        fallback_started_at.clone(),
                    ),
                    Some((_, _, RowOwnership::Unowned)) | None => {
                        tx.execute("DELETE FROM tier_dry_runs WHERE bundle_id = ?1", [&id])?;
                        (
                            DryRunOwner {
                                incarnation: expected_inc,
                                proposal_seq: expected_seq,
                                token: new_token(&tx)?,
                            },
                            fallback_started_at.clone(),
                        )
                    }
                }
            };
            let detail = encode_detail(None, &owner)?;
            tx.execute(
                "INSERT INTO tier_dry_runs(bundle_id, definition_hash, proposed_json, status, started_at, finished_at,
                    window_from, window_to, blocks, cold_blocks, detail_json, error, progress_json)
                 VALUES (?1, ?2, ?3, 'running', ?4, NULL, ?5, ?6, NULL, NULL, ?7, NULL, ?8)
                 ON CONFLICT(bundle_id) DO UPDATE SET definition_hash = excluded.definition_hash,
                    proposed_json = excluded.proposed_json, status = 'running', started_at = excluded.started_at,
                    finished_at = NULL, window_from = excluded.window_from, window_to = excluded.window_to,
                    blocks = NULL, cold_blocks = NULL, detail_json = excluded.detail_json,
                    error = NULL, progress_json = excluded.progress_json",
                params![
                    id,
                    run_write.definition_hash,
                    p,
                    started_at,
                    run_write.window_from,
                    run_write.window_to,
                    detail,
                    prog_json
                ],
            )?;
            tx.commit()?;
            Ok(Some((owner, started_at)))
        })
        .await?;
    let Some((owner, started_at)) = stored else {
        return Ok(None);
    };
    run.started_at = started_at;
    Ok(Some((run, owner, prog)))
}

async fn store_completed_run(
    cx: &BuildCx,
    bundle: &str,
    expected_owner: &DryRunOwner,
    o: &DryRun,
) -> Result<bool> {
    let o = o.clone();
    let id = bundle.to_string();
    let expected = expected_owner.clone();
    let detail = encode_detail(o.detail.as_ref(), &expected)?;
    cx.db
        .write(move |c| {
            let tx = c.transaction()?;
            if super::store::incarnation(&tx, &id)? != Some(expected.incarnation) {
                return Ok::<_, anyhow::Error>(false);
            }
            let build = live_build_ownership(&tx, &id, expected.incarnation)?;
            if build.proposal_seq != expected.proposal_seq {
                return Ok(false);
            }
            let cur_detail: Option<Option<String>> = tx
                .query_row(
                    "SELECT detail_json FROM tier_dry_runs WHERE bundle_id = ?1",
                    [&id],
                    |r| r.get(0),
                )
                .optional()?;
            let cur_owner = cur_detail.flatten().and_then(|d| parse_owner(Some(&d)));
            if cur_owner.as_ref() != Some(&expected) {
                return Ok(false);
            }
            let updated = tx.execute(
                "UPDATE tier_dry_runs SET definition_hash = ?2, proposed_json = ?3, status = ?4,
                    started_at = ?5, finished_at = ?6, window_from = ?7, window_to = ?8,
                    blocks = ?9, cold_blocks = ?10, detail_json = ?11, error = ?12, progress_json = NULL
                 WHERE bundle_id = ?1",
                params![
                    id,
                    o.definition_hash,
                    o.proposed.to_string(),
                    o.status,
                    o.started_at,
                    o.finished_at,
                    o.window_from,
                    o.window_to,
                    o.blocks,
                    o.cold_blocks,
                    detail,
                    o.error
                ],
            )?;
            tx.commit()?;
            Ok(updated > 0)
        })
        .await
}

async fn store_progress(
    cx: &BuildCx,
    bundle: &str,
    expected_owner: &DryRunOwner,
    proposal: &str,
    prog: &Progress,
) -> Result<bool> {
    let (id, p, j) = (
        bundle.to_string(),
        proposal.to_string(),
        serde_json::to_string(prog)?,
    );
    let expected = expected_owner.clone();
    cx.db
        .write(move |c| {
            let tx = c.transaction()?;
            if super::store::incarnation(&tx, &id)? != Some(expected.incarnation) {
                return Ok::<_, anyhow::Error>(false);
            }
            let build = live_build_ownership(&tx, &id, expected.incarnation)?;
            if build.proposal_seq != expected.proposal_seq {
                return Ok(false);
            }
            let cur_detail: Option<Option<String>> = tx
                .query_row(
                    "SELECT detail_json FROM tier_dry_runs WHERE bundle_id = ?1",
                    [&id],
                    |r| r.get(0),
                )
                .optional()?;
            let cur_owner = cur_detail.flatten().and_then(|d| parse_owner(Some(&d)));
            if cur_owner.as_ref() != Some(&expected) {
                return Ok(false);
            }
            let updated = tx.execute(
                "UPDATE tier_dry_runs SET progress_json = ?3 WHERE bundle_id = ?1 AND proposed_json = ?2 AND status = 'running'",
                params![id, p, j],
            )?;
            tx.commit()?;
            Ok(updated > 0)
        })
        .await
}

/// Replays the next chunk of the window's logged blocks: the next partition's block total, then up
/// to [`DRY_RUN_KEYS_PER_STEP`] of its keys, each placed as the proposed definition would place it
/// (only a plain block key may go cold, it takes the hottest proposed tier of the member feeds that
/// list it, an `auto` key goes by [`Cutoff`]). True when the window is done.
async fn replay_chunk(
    cx: &BuildCx,
    spec: &Spec,
    prog: &mut Progress,
    from: jiff::Timestamp,
    to: jiff::Timestamp,
) -> Result<bool> {
    let per_step = cx.compiler.step_rows(DRY_RUN_KEYS_PER_STEP);
    let store = cx.logs.clone();
    let bundle = spec.id.clone();
    let (from_s, to_s) = (crate::util::ts(&from), crate::util::ts(&to));
    let cur = prog.clone();
    // The partition and its next keys.
    type Chunk = Option<(String, Option<i64>, Vec<(String, i64)>, bool)>;
    let chunk: Chunk = tokio::task::spawn_blocking(move || -> Result<Chunk> {
        let lo = crate::logs::partition::hour_key(&crate::logs::partition::hour_start(&from));
        let mut hour = cur.hour.clone();
        let mut total = None;
        let list = store.list()?;
        let open_hour = |key: &str| -> Result<Option<crate::logs::Partition>> {
            match crate::logs::partition::parse_hour_key(key) {
                Some(h) => store.open(&h, false),
                None => Ok(None),
            }
        };
        if hour.is_none() {
            // The next partition in the window after the last one done.
            let next = list
                .iter()
                .map(|(h, _)| crate::logs::partition::hour_key(h))
                .filter(|k| *k >= lo && *k <= to_s && cur.done_through.as_ref().is_none_or(|d| k > d))
                .min();
            let Some(next) = next else {
                return Ok(None);
            };
            let n: i64 = match open_hour(&next)? {
                Some(p) if p.has_column("events", "bundle") => p.conn.query_row(
                    "SELECT count(*) FROM events WHERE bundle = ?1 AND decision = 'block' AND ts >= ?2 AND ts <= ?3",
                    params![bundle, from_s, to_s],
                    |r| r.get(0),
                )?,
                _ => 0,
            };
            total = Some(n);
            hour = Some(next);
        }
        let Some(h) = hour else { return Ok(None) };
        let mut keys = Vec::new();
        let mut more = false;
        if let Some(p) = open_hour(&h)?
            && p.has_column("events", "rule_key")
            && p.has_column("events", "bundle")
        {
            let kind_ok = if p.has_column("events", "match_kind") {
                "AND match_kind IN ('exact', 'subs')"
            } else {
                "AND 0"
            };
            let mut st = p.conn.prepare(&format!(
                "SELECT rule_key, count(*) FROM events
                 WHERE bundle = ?1 AND decision = 'block' AND ts >= ?2 AND ts <= ?3 {kind_ok}
                   AND rule_key IS NOT NULL AND rule_key > ?4
                 GROUP BY rule_key ORDER BY rule_key LIMIT ?5"
            ))?;
            let after = cur.key_after.clone().unwrap_or_default();
            let mut rows = st.query(params![bundle, from_s, to_s, after, per_step + 1])?;
            while let Some(r) = rows.next()? {
                if keys.len() >= per_step {
                    more = true;
                    break;
                }
                keys.push((r.get::<_, String>(0)?, r.get::<_, i64>(1)?));
            }
        }
        Ok(Some((h, total, keys, more)))
    })
    .await??;
    let Some((hour, total, keys, more)) = chunk else {
        return Ok(true);
    };
    if let Some(n) = total {
        prog.blocks = prog.blocks.saturating_add(n);
        prog.hour = Some(hour.clone());
        prog.key_after = None;
    }
    let last_key = keys.last().map(|(k, _)| k.clone());
    // Place the keys.
    let spec2 = spec.clone();
    let cutoff = prog.cutoff.clone().unwrap_or(Cutoff::AllHot);
    let from_s = crate::util::ts(&from);
    // (key, blocks, its proposed tier (none: no member feed lists it now), cold).
    type Placed = Vec<(String, i64, Option<Tier>, bool)>;
    let entries = cx.entries.clone();
    let keyset = cx.keys.clone();
    let placed: Placed = cx
        .db
        .read(move |c| -> Result<Placed> {
            let head = keyset.head(c, &spec2.id);
            let tiers: HashMap<&str, Tier> =
                spec2.members.iter().map(|m| (m.feed.as_str(), m.tier)).collect();
            let crate::entries::Snapshot { runs, pin: _pin } = super::spec::snapshot(&entries, &spec2);
            let seed = picket_bundle::hash::bundle_hash_seed(&spec2.id);
            let view = super::source::View::new(&entries, &spec2, &runs);
            let mut out = Vec::with_capacity(keys.len());
            for (name, n) in keys {
                let mut labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
                labels.reverse();
                let rev = labels.join(".");
                let mut bad = 0u64;
                let rows = view.key_rules(c, &rev, &mut bad)?;
                if rows.is_empty() {
                    out.push((name, n, None, false));
                    continue;
                }
                let plain = rows.iter().all(|r| {
                    r.rule.flags.is_plain_block() && r.rule.rich().is_none() && !r.rule.is_badfilter()
                });
                let hottest = rows
                    .iter()
                    .filter_map(|r| tiers.get(r.feed.as_str()).copied())
                    .max_by_key(|t| tier_rank(*t))
                    .unwrap_or(Tier::Hot);
                let tier = if plain { hottest } else { Tier::Hot };
                let is_cold = match tier {
                    Tier::Hot => false,
                    Tier::Cold => true,
                    Tier::Auto => {
                        let h = KeyHash::of(seed, rev.as_bytes());
                        let rank = head.rank_of(&rev, &from_s)?.unwrap_or_default();
                        cutoff.cold(&rank, h)
                    }
                };
                out.push((name, n, Some(tier), is_cold));
            }
            Ok(out)
        })
        .await?;
    for (name, n, tier, is_cold) in placed {
        let t = tier.map_or("unknown", Tier::as_str);
        *prog.by_tier.entry(t.into()).or_insert(0) += n;
        if is_cold {
            prog.cold = prog.cold.saturating_add(n);
            *prog.top_cold.entry(name).or_insert(0) += n;
        }
    }
    while prog.top_cold.len() > TOP_COLD_KEEP {
        let Some(min) = prog
            .top_cold
            .iter()
            .min_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        prog.top_cold.remove(&min);
    }
    if more {
        prog.key_after = last_key;
    } else {
        prog.done_through = prog.hour.take();
        prog.key_after = None;
    }
    Ok(false)
}

type BTreeMapCounts = std::collections::BTreeMap<String, i64>;

/// The last dry run of a bundle.
pub fn last_dry_run(c: &Connection, bundle: &str) -> rusqlite::Result<Option<DryRun>> {
    last_dry_run_inner(c, bundle, None)
}

/// The last dry run of a bundle, strictly scoped to `expected_inc`.
pub fn last_dry_run_for(c: &Connection, bundle: &str, expected_inc: i64) -> rusqlite::Result<Option<DryRun>> {
    last_dry_run_inner(c, bundle, Some(expected_inc))
}

fn last_dry_run_inner(
    c: &Connection,
    bundle: &str,
    expected_inc: Option<i64>,
) -> rusqlite::Result<Option<DryRun>> {
    let raw: Option<(DryRun, Option<String>)> = c
        .query_row(
            "SELECT definition_hash, proposed_json, status, started_at, finished_at, window_from, window_to, blocks,
                    cold_blocks, detail_json, error FROM tier_dry_runs WHERE bundle_id = ?1",
            [bundle],
            |r| {
                let detail_json: Option<String> = r.get(9)?;
                Ok((
                    DryRun {
                        definition_hash: r.get(0)?,
                        proposed: serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default(),
                        status: r.get(2)?,
                        started_at: r.get(3)?,
                        finished_at: r.get(4)?,
                        window_from: r.get(5)?,
                        window_to: r.get(6)?,
                        blocks: r.get(7)?,
                        cold_blocks: r.get(8)?,
                        detail: public_detail(detail_json.as_deref()),
                        error: r.get(10)?,
                    },
                    detail_json,
                ))
            },
        )
        .optional()?;
    let Some((dry_run, detail_json)) = raw else {
        return Ok(None);
    };
    match classify_row_ownership(c, bundle, detail_json.as_deref(), expected_inc)? {
        RowOwnership::CurrentProposal(_) => Ok(Some(dry_run)),
        RowOwnership::SameIncarnationOlderProposal | RowOwnership::Unowned => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys_db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE bundle_keys(bundle_id TEXT, part TEXT, shard INTEGER, hash128 BLOB, key TEXT, value ANY,
                                      tier TEXT, rank_at TEXT);
             CREATE TABLE bundle_key_hits(bundle_id TEXT, hash128 BLOB, last_hit_at TEXT,
                                          PRIMARY KEY (bundle_id, hash128));",
        )
        .unwrap();
        c
    }

    /// bundles.md §2 Tiering: ranks tie by key hash. With room for one auto key
    /// and three of the same rank, only the smallest hash is hot, as the re-rank decides.
    #[test]
    fn the_dry_run_cutoff_breaks_rank_ties_by_hash() {
        let mut c = keys_db();
        let room_for_one = hot_keys_for(1) - 1;
        let tx = c.transaction().unwrap();
        for i in 0..room_for_one {
            tx.execute(
                "INSERT INTO bundle_keys VALUES ('b', 'hot', 0, ?1, ?2, 1, 'hot', NULL)",
                params![&(u128::MAX - i as u128).to_be_bytes()[..], format!("h{i}")],
            )
            .unwrap();
        }
        let at = "2026-11-01T00:00:00.000000Z";
        for h in [3u128, 1, 2] {
            tx.execute(
                "INSERT INTO bundle_keys VALUES ('b', 'hot', 0, ?1, ?2, 1, 'auto', ?3)",
                params![&h.to_be_bytes()[..], format!("it{h}"), at],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        // The SQL key set (the oracle the key-set files are compared with) takes any hash.
        fn head(c: &Connection) -> super::super::keyset::sql::SqlKeys<'_> {
            super::super::keyset::sql::SqlKeys::new(c, "b", false)
        }
        let cut = it_cutoff(&head(&c), Some(1), "2026-11-20T00:00:00Z").unwrap();
        assert_eq!(
            cut,
            Cutoff::Rank(Rank {
                at: at.into(),
                hash: hash_hex(KeyHash(1)),
            })
        );
        assert!(!cut.cold(at, KeyHash(1)), "the smallest hash fits");
        assert!(cut.cold(at, KeyHash(2)), "a tie with a larger hash doesn't");
        assert!(cut.cold(at, KeyHash(3)));
        assert!(
            !cut.cold("2026-11-02T00:00:00.000000Z", KeyHash(9)),
            "more recent"
        );
        assert!(cut.cold("2026-10-31T00:00:00.000000Z", KeyHash(0)), "older");
        // Room for all three: every one is hot; none at all: every one is cold.
        assert_eq!(it_cutoff(&head(&c), Some(2), "z").unwrap(), Cutoff::AllHot);
        assert_eq!(it_cutoff(&head(&c), None, "z").unwrap(), Cutoff::AllHot);
        c.execute(
            "INSERT INTO bundle_keys VALUES ('b', 'hot', 0, x'00', 'extra', 1, NULL, NULL)",
            [],
        )
        .unwrap();
        assert_eq!(it_cutoff(&head(&c), Some(1), "z").unwrap(), Cutoff::AllCold);
    }

    fn ownership_db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE bundles(
                 id TEXT PRIMARY KEY,
                 purpose TEXT NOT NULL DEFAULT 'block',
                 incarnation INTEGER NOT NULL
             );
             CREATE TABLE bundle_builds(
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
             CREATE TABLE tier_dry_runs(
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
        c
    }

    /// Blocker (3): a predecessor/ambiguous `tier_dry_runs` row without a matching `bundle_builds`
    /// row must NEVER inherit old start/release evidence, whereas a legitimate fresh first run
    /// (also with no `bundle_builds` row yet) persists `_picket_owner` in `detail_json`, passes
    /// every ownership check, strips `_picket_owner` from public `DryRun.detail`, and survives
    /// `purge_unowned_row` for its live incarnation.
    #[test]
    fn predecessor_recovery_unowned_row_is_rejected_and_fresh_first_run_persists_ownership() {
        let mut c = ownership_db();
        c.execute(
            "INSERT INTO bundles(id, purpose, incarnation) VALUES ('b', 'block', 42)",
            [],
        )
        .unwrap();
        // 1. Predecessor completed row with NO `_picket_owner` and NO `bundle_builds` row.
        c.execute(
            "INSERT INTO tier_dry_runs(bundle_id, definition_hash, proposed_json, status, started_at,
                 finished_at, blocks, cold_blocks, detail_json, released_json)
             VALUES ('b', 'd-old', '{\"hot_max_mib\":1,\"tiers\":{\"f\":\"auto\"}}', 'done',
                 '2026-11-01T00:00:00Z', '2026-11-01T00:01:00Z', 10, 4,
                 '{\"by_tier\":{\"auto\":10},\"top_cold\":[]}',
                 '{\"hot_max_mib\":1,\"tiers\":{\"f\":\"auto\"}}')",
            [],
        )
        .unwrap();
        assert_eq!(
            classify_row_ownership(
                &c,
                "b",
                Some("{\"by_tier\":{\"auto\":10},\"top_cold\":[]}"),
                Some(42),
            )
            .unwrap(),
            RowOwnership::Unowned
        );
        assert!(hold_row(&c, "b", Some(42)).unwrap().is_none());
        assert!(last_dry_run_for(&c, "b", 42).unwrap().is_none());
        assert!(last_dry_run(&c, "b").unwrap().is_none());

        // 2. Even a `detail_json IS NULL` row with NO `bundle_builds` row is rejected as Unowned.
        c.execute(
            "UPDATE tier_dry_runs SET status = 'running', detail_json = NULL WHERE bundle_id = 'b'",
            [],
        )
        .unwrap();
        assert_eq!(
            classify_row_ownership(&c, "b", None, Some(42)).unwrap(),
            RowOwnership::Unowned
        );
        assert!(hold_row(&c, "b", Some(42)).unwrap().is_none());
        assert!(last_dry_run_for(&c, "b", 42).unwrap().is_none());

        // 3. `purge_unowned_row` removes the unowned predecessor row.
        {
            let tx = c.transaction().unwrap();
            purge_unowned_row(&tx, "b", 42).unwrap();
            tx.commit().unwrap();
        }
        let remaining: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM tier_dry_runs WHERE bundle_id = 'b'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);

        // 4. Legitimate fresh first run (STILL with NO `bundle_builds` row) persists `_picket_owner`
        //    for `(incarnation = 42, proposal_seq = 0)` and passes all read/release checks while
        //    stripping `_picket_owner` from public `DryRun.detail`.
        let owner = DryRunOwner {
            incarnation: 42,
            proposal_seq: 0,
            token: new_token(&c).unwrap(),
        };
        let running_detail = encode_detail(None, &owner).unwrap();
        assert!(public_detail(Some(&running_detail)).is_none());
        let done_public = serde_json::json!({"by_tier": {"auto": 7}, "top_cold": []});
        let done_detail = encode_detail(Some(&done_public), &owner).unwrap();
        assert_eq!(public_detail(Some(&done_detail)), Some(done_public.clone()));
        c.execute(
            "INSERT INTO tier_dry_runs(bundle_id, definition_hash, proposed_json, status, started_at,
                 finished_at, blocks, cold_blocks, detail_json)
             VALUES ('b', 'd-fresh', '{\"hot_max_mib\":1,\"tiers\":{\"f\":\"auto\"}}', 'done',
                 '2026-12-06T00:00:00Z', '2026-12-06T00:00:05Z', 7, 2, ?1)",
            [&done_detail],
        )
        .unwrap();
        assert_eq!(
            classify_row_ownership(&c, "b", Some(&done_detail), Some(42)).unwrap(),
            RowOwnership::CurrentProposal(Some(owner.clone()))
        );
        let hr = hold_row(&c, "b", Some(42)).unwrap().expect("owned fresh run");
        assert!(hr.report_current);
        assert_eq!(hr.owner, Some(owner));
        let dr = last_dry_run_for(&c, "b", 42).unwrap().expect("visible dry run");
        assert_eq!(dr.detail, Some(done_public));
        assert!(
            !dr.detail
                .as_ref()
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key(OWNER_KEY),
            "internal owner envelope must never leak into API DryRun.detail"
        );

        // `purge_unowned_row` keeps the fresh run for its live incarnation (42) and drops it for another (99).
        {
            let tx = c.transaction().unwrap();
            purge_unowned_row(&tx, "b", 42).unwrap();
            tx.commit().unwrap();
        }
        assert!(last_dry_run_for(&c, "b", 42).unwrap().is_some());
        {
            let tx = c.transaction().unwrap();
            purge_unowned_row(&tx, "b", 99).unwrap();
            tx.commit().unwrap();
        }
        assert!(last_dry_run_for(&c, "b", 42).unwrap().is_none());
    }

    /// Preserves `6433bc99`'s non-scanning 256-bundle property: both `forget_unconfigured` and
    /// `release_reported` drive from `tier_dry_runs` and probe `bundles` by primary key, so with
    /// 256 configured bundles and an empty `tier_dry_runs` table neither query scans `bundles` or
    /// decodes `bundle_builds`.
    #[test]
    fn forget_unconfigured_and_release_queries_drive_from_dry_runs_on_256_bundles() {
        let mut c = ownership_db();
        {
            let tx = c.transaction().unwrap();
            for i in 0..256i64 {
                tx.execute(
                    "INSERT INTO bundles(id, purpose, incarnation) VALUES (?1, 'block', ?2)",
                    params![format!("b-{i:03}"), i + 1],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO bundle_builds(bundle_id, status, state_json) VALUES (?1, 'ok', ?2)",
                    params![format!("b-{i:03}"), format!("{{\"incarnation\":{}}}", i + 1)],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }

        let plan_of = |sql: &str| -> Vec<String> {
            let mut st = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            st.query_map([], |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };

        for (name, sql) in [
            ("forget_unconfigured", FORGET_UNCONFIGURED_SQL),
            ("release_reported", RELEASE_REPORTED_SQL),
        ] {
            let plan = plan_of(sql);
            assert!(
                plan.iter()
                    .any(|p| p.contains("SCAN d") || p.contains("SCAN tier_dry_runs")),
                "{name} must drive from tier_dry_runs, got plan: {plan:?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|p| p.contains("SCAN b") || p.contains("SCAN bundles")),
                "{name} must NOT scan bundles on 256-bundle installs, got plan: {plan:?}"
            );
            assert!(
                plan.iter()
                    .any(|p| p.contains("SEARCH b") || p.contains("SEARCH bundles")),
                "{name} must probe bundles by primary key, got plan: {plan:?}"
            );
            let mut st = c.prepare(sql).unwrap();
            let count = st.query_map([], |_| Ok(())).unwrap().count();
            assert_eq!(count, 0, "{name} returns 0 rows when tier_dry_runs is empty");
        }
    }
}
