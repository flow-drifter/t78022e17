//! Hot/cold tiering (bundles.md §1 Tiers, §2 Tiering).
//!
//! - **Placement** ([`place`]): only plain block keys (`B_EXACT` and/or `B_SUBS` alone, no rich
//!   rules) may go cold; the key takes the hottest tier of the feeds whose rules stand there
//!   once `$badfilter` is resolved ([`super::compile::standing`]; hot > auto > cold). An auto key is hot without `hot_max_mib`;
//!   with it, it is hot when it ranks within the last re-rank's cutoff. Until the first
//!   cutoffs every auto key is hot. A public suffix (`com`, `co.uk`) and any other name of one label
//!   always stay hot: an edge that can't read its cold files goes on without asking them about one
//!   ([`is_public_suffix`]).
//! - **Rank:** the later of the key's `last_hit_at` (`bundle_key_hits`, keyed by the key's
//!   128-bit hash, big-endian, as the key set keeps it) and its `first_seen` (the earliest
//!   `first_seen_at` among its auto feeds), most recent first; ties by hash.
//! - **Re-rank** ([`Rerank`], bounded steps): the hot-tier keys (and the keys that always stay hot) count first,
//!   then the auto keys: all of them are hot when they fit within `hot_max_mib`. Otherwise they fill
//!   the hot part in rank order up to 5 % less, so that a few new names don't push it past the limit
//!   and ask for the next re-rank ([`HotCost::budget`]). A name counts as what it takes on an edge in
//!   the bundle's own last build ([`HotCost`]), or took when the last re-rank left names cold, if that
//!   was more ([`TierCutoffs::cost`]): the names left hot can be cheaper than the others. If the
//!   hot-tier keys alone exceed it every auto key goes cold and
//!   `bundle_over_budget` reports it (the version is still published). The build that applies new
//!   cutoffs recomputes every auto key, so moves (both sides in one head) and their
//!   descendants follow. Cutoffs hold for the `hot_max_mib` and the feed tiers they were worked out
//!   for ([`TierCutoffs::hold_for`]). A build that applies another limit re-ranks first. One that
//!   applies other tiers can't: a re-rank goes by the tiers the version's keys have, and they get
//!   the new ones in this build, whose commit then asks for the re-rank. A build without a limit
//!   drops the cutoffs.
//! - **First split:** its build has no re-rank's cutoffs and goes by those of its dry run
//!   ([`first_cutoffs`]).
//! - **Promotions:** a hit on a cold auto key makes it a changed key of the next build, which ranks
//!   it by the hit's time ([`super::keyset::Seed::ColdHitAfter`]). Which hits a build has seen goes by
//!   the order core stored them in (`bundle_key_hits.stored_seq`), not by their time: a hit during a
//!   build, or one whose log arrives after it, is older than the build's version.
//!
//! - **Dry run** ([`DryRunJob`], [`dry_runs_due`]): before the first split, and whenever
//!   `hot_max_mib` or a feed's `tier` changes, core replays the last 72 h of logs (or the log
//!   window, if shorter) against the proposed split and reports how many of the bundle's blocks
//!   would have come from cold (`tier_dry_runs`, shown with the bundle's status). Each block
//!   logged from a key (`reason.key`) is placed as the proposed definition would place that key:
//!   only a plain block key may go cold, it takes the hottest proposed tier of the member feeds
//!   that list it, and an `auto` key is ranked against the proposed `hot_max_mib`
//!   by the same rank the re-rank uses (most recent first, ties by hash: [`Cutoff`]), as it stood
//!   when the window began (hits inside the window don't count for the key itself). The keys are
//!   the version's, with the tiers the proposal gives them; a large bundle's are sampled.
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

use std::collections::{BTreeMap, HashMap};

use anyhow::{Result, anyhow};
use picket_bundle::hash::KeyHash;
use picket_rules::compile::{KeyValue, Part};
use rusqlite::{Connection, OptionalExtension, params};

use super::BuildCx;
use super::keyset::{KeySet, on_files};
use super::source::Row;
use super::spec::Spec;
use super::store::{Rank, TierCutoffs};
use crate::config::model::Tier;
use crate::store::sort::{Sorted, Sorter, SorterMerge};

/// What the names of a bundle's hot shards take on an edge, by the shards its last build left.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HotCost {
    bytes: u64,
    names: u64,
}

impl HotCost {
    /// Fewer names don't tell what more would take: each shard has some 7 KB of its own.
    pub const TELLING: u64 = 10_000;
    /// What a name counts for at least while they don't.
    const ESTIMATE: HotCost = HotCost { bytes: 15, names: 1 };

    /// Hot shards whose bases take `bytes` and hold `names`.
    pub fn new(bytes: u64, names: u64) -> HotCost {
        let cost = HotCost { bytes, names };
        // The shards' own bytes would count most. So few names fit in any limit.
        if names < 1_000 || bytes == 0 {
            Self::ESTIMATE
        } else if cost.tells() {
            cost
        } else {
            cost.at_least(Some(Self::ESTIMATE))
        }
    }

    /// What one shard's names take, when its base holds at least half of the `now` it has.
    pub fn of_shard(bytes: u64, names: u64, now: u64) -> Option<HotCost> {
        (names > 0 && names >= now / 2).then_some(HotCost { bytes, names })
    }

    /// What a re-rank for `spec` counts a name for, after the one that left the cutoffs `last`
    /// ([`TierCutoffs::least_cost`]).
    pub fn for_rank(self, last: Option<&TierCutoffs>, spec: &Spec) -> HotCost {
        let last = last.filter(|t| t.tiers == spec.tiers());
        self.at_least(last.and_then(TierCutoffs::least_cost))
    }

    /// True when the shards hold enough names to go by.
    pub fn tells(self) -> bool {
        self.names >= Self::TELLING
    }

    /// This, or `other` when a name takes more by that.
    pub fn at_least(self, other: Option<HotCost>) -> HotCost {
        let per_name = |a: HotCost, b: HotCost| u128::from(a.bytes).saturating_mul(b.names.into());
        other
            .filter(|o| per_name(*o, self) > per_name(self, *o))
            .unwrap_or(self)
    }

    /// The names that fit in `bytes`.
    pub fn names_in(self, bytes: u64) -> u64 {
        let names = u128::from(bytes).saturating_mul(self.names.into()) / u128::from(self.bytes);
        u64::try_from(names).unwrap_or(u64::MAX)
    }

    /// What `names` take once their shards are rebuilt.
    pub fn bytes_of(self, names: u64) -> u64 {
        let bytes = u128::from(names)
            .saturating_mul(self.bytes.into())
            .div_ceil(self.names.into());
        u64::try_from(bytes).unwrap_or(u64::MAX)
    }

    /// The most names a re-rank leaves in the hot part under a limit of `mib`.
    pub fn budget(self, mib: u32) -> HotBudget {
        let max = limit_bytes(mib);
        HotBudget {
            all: self.names_in(max.saturating_sub(max / 100)),
            fill: self.names_in(max.saturating_sub(max / 20)),
        }
    }
}

/// The names that may be hot ([`HotCost::budget`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HotBudget {
    /// When that is all of them: 1 % below the limit, as the shards' names differ a little in size.
    pub all: u64,
    /// Else: 5 % below it, which leaves room for new names.
    pub fill: u64,
}

/// `hot_max_mib` in bytes.
pub fn limit_bytes(mib: u32) -> u64 {
    u64::from(mib).saturating_mul(1024 * 1024)
}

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

/// Whether `key` (labels from the right, as the key set has it) is a public suffix, or a name of one
/// label. The edge asks the same list (`picket_bundle::matcher`): a cold filter passes a few names
/// that aren't there, and refusing every name below such a suffix for one would take out `.com`.
pub fn is_public_suffix(key: &str) -> bool {
    let labels: Vec<&[u8]> = key.rsplit('.').map(str::as_bytes).collect();
    labels.len() <= crate::psl::rules_list().trie().public_suffix_labels(&labels).0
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
    local: Option<&super::source::LocalByFeed>,
    hash: KeyHash,
) -> Result<(Part, Option<String>, Option<String>)> {
    if !spec.cold_capable() || !kv.flags.is_plain_block() || !kv.rich.is_empty() {
        return Ok((Part::Hot, None, None));
    }
    let rows = super::compile::standing(local, rows).rows;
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
            let hot = match &cut.last_hot {
                Some(last) => {
                    let hit = last_hit(c, bundle, hash)?;
                    rank(rank_at.as_deref(), hit.as_deref(), hash).at_or_above(last)
                }
                None => false,
            };
            Ok((if hot { Part::Hot } else { Part::Cold }, name, rank_at))
        }
    }
}

/// How many names look up their hits in one read transaction. One for each name costs more than its
/// lookup. One for a whole step would leave a checkpoint hardly a moment without a reader, and the WAL
/// would grow for as long as the re-rank takes.
pub const HITS_PER_READ: usize = 100;

/// When the key with `hash` was last hit.
fn last_hit(c: &Connection, bundle: &str, hash: KeyHash) -> Result<Option<String>> {
    Ok(
        c.prepare_cached("SELECT last_hit_at FROM bundle_key_hits WHERE bundle_id = ?1 AND hash128 = ?2")?
            .query_row(params![bundle, &hash.0.to_be_bytes()[..]], |r| r.get(0))
            .optional()?,
    )
}

/// The rank of an auto key first seen at `first_seen` and last hit at `hit`.
fn rank(first_seen: Option<&str>, hit: Option<&str>, hash: KeyHash) -> Rank {
    Rank {
        at: first_seen.max(hit).unwrap_or_default().to_string(),
        hash: hash_hex(hash),
    }
}

/// True when a cold auto key of the bundle has a hit stored after the last build read them
/// (`hits_read`).
pub async fn pending_promotions(cx: &BuildCx, bundle: &str, hits_read: u64) -> Result<bool> {
    let b = bundle.to_string();
    let keys = cx.keys.clone();
    cx.db
        .read(move |c| keys.head(c, &b).cold_hit_after(hits_read))
        .await
}

/// Keys one re-rank step reads (core.md §3: bounded steps).
pub const RANK_ROWS_PER_STEP: usize = 50_000;

/// The re-rank in bounded steps: a pass over the bundle's keys counts the keys that are always hot
/// and gives each auto key's rank to an external sorter; its runs are merged until one merge can
/// read them all; then a walk in rank order (most recent first, ties by hash) fills the hot part.
/// The cutoffs equal a sort of every key at once. The sorter's files go with this value.
pub struct Rerank {
    hot_max_mib: u32,
    tiers: BTreeMap<String, Tier>,
    cost: HotCost,
    budget: HotBudget,
    cursor: String,
    ranks: Ranks,
    /// Hot keys that aren't auto (they count first).
    base: u64,
    /// The version's hot keys.
    hot: u64,
    /// The names that would be hot so far.
    names: u64,
    /// The last key within the share a re-rank fills, and within the whole limit (as [`rank_rec`]).
    filled_to: Option<Vec<u8>>,
    fits_to: Option<Vec<u8>>,
    ranked: u64,
}

/// The auto keys' ranks ([`rank_rec`]) on their way into order.
enum Ranks {
    /// Taking them; no sorter before the first step.
    Filing(Option<Sorter>),
    /// Merging the sorter's runs while there are too many to read at once.
    Merging(Box<SorterMerge>),
    /// Reading them in order.
    Walking(Box<Sorted>),
}

impl Default for Ranks {
    fn default() -> Self {
        Ranks::Filing(None)
    }
}

impl Rerank {
    /// A re-rank of a bundle with `hot_max_mib` (`None`: nothing to rank), whose version's keys were
    /// placed by the feed tiers `tiers` and take `cost`.
    pub fn new(spec: &Spec, tiers: BTreeMap<String, Tier>, cost: HotCost) -> Option<Rerank> {
        let mib = spec.hot_max_mib?;
        Some(Rerank {
            hot_max_mib: mib,
            tiers,
            cost,
            budget: cost.budget(mib),
            cursor: String::new(),
            ranks: Ranks::default(),
            base: 0,
            hot: 0,
            names: 0,
            filled_to: None,
            fits_to: None,
            ranked: 0,
        })
    }
}

/// A rank as bytes that sort most recent first, ties by hash: every byte of the time inverted, then
/// 0xFF (so a shorter time that is a prefix of a longer one sorts after it), then the hash.
fn rank_rec(at: &str, hash128: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(at.len() + 1 + hash128.len());
    v.extend(at.bytes().map(|b| !b));
    v.push(0xFF);
    v.extend_from_slice(hash128);
    v
}

/// The rank [`rank_rec`] wrote.
fn rank_of_rec(rec: &[u8]) -> Result<Rank> {
    let (rest, hash) = rec
        .split_last_chunk::<16>()
        .ok_or_else(|| anyhow!("a sorted rank is too short"))?;
    let at = rest
        .split_last()
        .map(|(_, at)| at.iter().map(|b| !b).collect())
        .unwrap_or_default();
    Ok(Rank {
        at: String::from_utf8(at)?,
        hash: hash_hex(KeyHash(u128::from_be_bytes(*hash))),
    })
}

/// The re-rank's first phase, one step: the ranks of the head's `auto` keys go to `sorter`, and
/// the hot keys that aren't `auto` count toward the budget. `Some(cutoffs)` when those alone
/// fill it.
async fn rerank_fill(
    cx: &BuildCx,
    bundle: &str,
    rr: &mut Rerank,
    sorter: Option<Sorter>,
    per_step: usize,
) -> Result<Option<Option<TierCutoffs>>> {
    let b = bundle.to_string();
    let cursor = rr.cursor.clone();
    let keys = cx.keys.clone();
    let (sorter, base, hot, last) = cx
        .db
        .read(move |c| {
            let scanned = keys.head(c, &b).scan(&cursor, per_step)?;
            let n = scanned.len();
            let mut sorter = match sorter {
                Some(s) => s,
                None => keys.sorter("rank", <[u8]>::cmp)?,
            };
            let (mut base, mut hot, mut last) = (0u64, 0u64, None);
            for s in scanned {
                hot += u64::from(s.part == Part::Hot);
                let it = s.tier.as_deref() == Some(Tier::Auto.as_str());
                if it {
                    sorter.push(&rank_rec(&s.rank, &s.hash128))?;
                } else if s.part == Part::Hot {
                    base += 1;
                }
                last = Some(s.key);
            }
            let last = if n >= per_step { last } else { None };
            Ok::<_, anyhow::Error>((sorter, base, hot, last))
        })
        .await?;
    rr.base += base;
    rr.hot += hot;
    match last {
        Some(k) => {
            rr.cursor = k;
            rr.ranks = Ranks::Filing(Some(sorter));
        }
        None => {
            rr.names = rr.base;
            // What a name takes differs a little from build to build. A hot part that is already near
            // the share stays as large as it is, so a re-rank moves names by their rank alone.
            let HotBudget { all, fill } = rr.budget;
            if (fill..=u64::midpoint(fill, all)).contains(&rr.hot) {
                rr.budget.fill = rr.hot;
            }
            if rr.names >= rr.budget.all {
                return Ok(Some(Some(TierCutoffs {
                    hot_max_mib: rr.hot_max_mib,
                    tiers: std::mem::take(&mut rr.tiers),
                    last_hot: None,
                    all_fit: false,
                    cost: rr.cost,
                    fill: rr.budget.fill,
                    left: None,
                })));
            }
            let merge = on_files(move || Ok(sorter.into_merge()?)).await?;
            rr.ranks = Ranks::Merging(Box::new(merge));
        }
    }
    Ok(None)
}

/// One re-rank step; `Some(cutoffs)` when done (`None` inside: nothing to rank yet, every key
/// starts hot).
pub async fn rerank_step(cx: &BuildCx, bundle: &str, rr: &mut Rerank) -> Result<Option<Option<TierCutoffs>>> {
    let per_step = cx.compiler.step_rows(RANK_ROWS_PER_STEP);
    // A step that fails or is cancelled drops what it took, and the files with it.
    let mut sorted = match std::mem::take(&mut rr.ranks) {
        Ranks::Filing(sorter) => return rerank_fill(cx, bundle, rr, sorter, per_step).await,
        Ranks::Merging(mut merge) => {
            rr.ranks = on_files(move || {
                Ok(match merge.step(per_step)? {
                    Some(sorted) => Ranks::Walking(Box::new(sorted)),
                    None => Ranks::Merging(merge),
                })
            })
            .await?;
            return Ok(None);
        }
        Ranks::Walking(sorted) => sorted,
    };
    let (sorted, recs) = on_files(move || {
        let mut recs = Vec::new();
        while recs.len() < per_step {
            let Some(rec) = sorted.pull()? else { break };
            recs.push(rec.to_vec());
        }
        Ok((sorted, recs))
    })
    .await?;
    let n = recs.len();
    let mut over = false;
    for rec in recs {
        rr.ranked += 1;
        rr.names = rr.names.saturating_add(1);
        if rr.names > rr.budget.all {
            over = true;
            break;
        }
        if rr.names <= rr.budget.fill {
            rr.filled_to = Some(rec.clone());
        }
        rr.fits_to = Some(rec);
    }
    if !over && n >= per_step {
        rr.ranks = Ranks::Walking(sorted);
        return Ok(None);
    }
    if rr.ranked == 0 {
        // Nothing to rank yet (a bundle's first build): every key starts hot.
        return Ok(Some(None));
    }
    let last = if over { &rr.filled_to } else { &rr.fits_to };
    Ok(Some(Some(TierCutoffs {
        hot_max_mib: rr.hot_max_mib,
        tiers: std::mem::take(&mut rr.tiers),
        // Also when they all fit, the last one ranked: the version leaves out cold names below a
        // cold parent, so there can be more than were counted.
        last_hot: last.as_deref().map(rank_of_rec).transpose()?,
        all_fit: !over,
        cost: rr.cost,
        fill: rr.budget.fill,
        left: None,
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

fn parse_tier(s: &str) -> Tier {
    match s {
        "cold" => Tier::Cold,
        "auto" => Tier::Auto,
        _ => Tier::Hot,
    }
}

/// Which `tier_dry_runs` row a dry run or a release acts on: the bundle's incarnation and the run
/// (`incarnation`, `run_id`). A write made for another one changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunKey {
    pub incarnation: i64,
    pub run_id: i64,
}

/// A bundle's `tier_dry_runs` row, as the hold reads it.
struct HoldRow {
    key: RunKey,
    proposed: String,
    status: String,
    started_at: String,
    released: Option<String>,
}

fn hold_row(c: &Connection, bundle: &str) -> rusqlite::Result<Option<HoldRow>> {
    c.query_row(
        "SELECT proposed_json, status, started_at, released_json, incarnation, run_id FROM tier_dry_runs
         WHERE bundle_id = ?1",
        [bundle],
        |r| {
            Ok(HoldRow {
                proposed: r.get(0)?,
                status: r.get(1)?,
                started_at: r.get(2)?,
                released: r.get(3)?,
                key: RunKey {
                    incarnation: r.get(4)?,
                    run_id: r.get(5)?,
                },
            })
        },
    )
    .optional()
}

impl HoldRow {
    /// The dry run of `proposal` reported, or stopped holding it ([`DRY_RUN_HOLD`]).
    fn releases(&self, proposal: &str, now: jiff::Timestamp) -> bool {
        self.proposed == proposal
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
/// going out while the proposal waits. When `spec`'s proposal becomes the one applied
/// (`released_json`), the row that said so.
pub fn effective_in(c: &Connection, spec: &Spec, now: jiff::Timestamp) -> Result<(Spec, Option<RunKey>)> {
    if spec.purpose != crate::config::model::BundlePurpose::Block {
        return Ok((spec.clone(), None));
    }
    let p = proposed(spec).to_string();
    let row = hold_row(c, &spec.id)?;
    let released_already = row
        .as_ref()
        .is_some_and(|r| r.released.as_deref() == Some(p.as_str()));
    if released_already {
        return Ok((spec.clone(), None));
    }
    if !splits(spec, row.as_ref().and_then(|r| r.released.as_deref())) {
        // Every key hot, as the split last applied: nothing to hold. Remembered, so a later
        // proposal waits on this split.
        return Ok((spec.clone(), row.map(|r| r.key)));
    }
    match row {
        Some(r) if r.releases(&p, now) => Ok((spec.clone(), Some(r.key))),
        r => Ok((held(spec, r.as_ref().and_then(|r| r.released.as_deref())), None)),
    }
}

/// [`effective_in`] for a build that starts now; records a proposal it applies, in the same
/// writer transaction as the read that released it, on the row that released it.
pub async fn effective_spec(cx: &BuildCx, spec: Spec) -> Result<Spec> {
    let s = spec.clone();
    let now = cx.clock.now();
    let eff = cx
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let (eff, release) = effective_in(&tx, &s, now)?;
            if let Some(key) = release {
                tx.execute(
                    "UPDATE tier_dry_runs SET released_json = ?2
                     WHERE bundle_id = ?1 AND incarnation = ?3 AND run_id = ?4",
                    params![s.id, proposed(&s).to_string(), key.incarnation, key.run_id],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(eff)
        })
        .await?;
    if eff.def_hash != spec.def_hash {
        tracing::info!(bundle = %spec.id, "a proposed split waits for its tiering dry run");
    }
    Ok(eff)
}

/// The block bundles whose proposed split has no finished dry run: a cold-capable bundle never dry
/// run (before the first split), one whose `hot_max_mib` or tiers differ from its last dry run,
/// and one whose dry run a stop interrupted (it resumes).
pub async fn dry_runs_due(cx: &BuildCx) -> Result<Vec<Spec>> {
    let model = cx.config.model().await?;
    let mut due = Vec::new();
    let last: HashMap<String, (String, String)> = cx
        .db
        .read(|c| {
            let mut st = c.prepare("SELECT bundle_id, proposed_json, status FROM tier_dry_runs")?;
            let rows = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        (r.get::<_, String>(1)?, r.get::<_, String>(2)?),
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(rows.into_iter().collect())
        })
        .await?;
    for def in model.bundles.values() {
        if def.purpose != crate::config::model::BundlePurpose::Block {
            continue;
        }
        let spec = Spec::of(def, &model);
        let p = proposed(&spec).to_string();
        match last.get(&spec.id) {
            Some((prev, status)) if *prev == p && status != "running" => {}
            Some(_) => due.push(spec),
            None if spec.cold_capable() => due.push(spec),
            None => {}
        }
    }
    Ok(due)
}

/// Submits the dry runs due ([`dry_runs_due`]) to the heavy lane at P2, beside the re-rank they
/// inform, and asks for the build that applies a proposal whose dry run has reported or no longer
/// holds it ([`DRY_RUN_HOLD`]).
pub async fn submit_dry_runs(cx: &BuildCx) {
    #[cfg(feature = "testkit")]
    if cx.compiler.dry_runs_paused() {
        return;
    }
    if let Err(e) = forget_unconfigured(cx).await {
        tracing::warn!(error = %format!("{e:#}"), "cannot drop dry runs of removed bundles");
    }
    match dry_runs_due(cx).await {
        // Paused while it read what's due (tests): nothing is registered, run or released. A
        // call already past the check above at the pause would otherwise act on rows written
        // after it.
        #[cfg(feature = "testkit")]
        Ok(_) if cx.compiler.dry_runs_paused() => return,
        Ok(due) => {
            for spec in due {
                #[cfg(feature = "testkit")]
                if let Some(p) = cx.compiler.take_dry_run_register_pause() {
                    p.await;
                }
                // Seen now: the split's wait counts from here, not from when the lane gets to it.
                if let Err(e) = register(cx, &spec).await {
                    tracing::warn!(error = %format!("{e:#}"), bundle = %spec.id, "cannot record a proposed split");
                    continue;
                }
                // Paused (tests): nothing more is registered or submitted.
                #[cfg(feature = "testkit")]
                if cx.compiler.dry_runs_paused() {
                    return;
                }
                cx.heavy.submit(
                    crate::scheduler::Priority::P2,
                    Box::new(DryRunJob::new(cx.clone(), spec)),
                );
            }
        }
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "cannot check tiering dry runs"),
    }
    #[cfg(feature = "testkit")]
    if cx.compiler.dry_runs_paused() {
        return;
    }
    if let Err(e) = release_reported(cx).await {
        tracing::warn!(error = %format!("{e:#}"), "cannot check held tier splits");
    }
}

/// Drops the `tier_dry_runs` rows of bundles the configuration no longer has as block bundles
/// (deleted, or gone in an instance recovery).
async fn forget_unconfigured(cx: &BuildCx) -> Result<()> {
    let model = cx.config.model().await?;
    let keep: std::collections::HashSet<String> = model
        .bundles
        .values()
        .filter(|d| d.purpose == crate::config::model::BundlePurpose::Block)
        .map(|d| d.id.clone())
        .collect();
    cx.db
        .write(move |c| {
            let ids: Vec<String> = {
                let mut st = c.prepare("SELECT bundle_id FROM tier_dry_runs")?;
                st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
            };
            for id in ids.iter().filter(|id| !keep.contains(*id)) {
                c.execute("DELETE FROM tier_dry_runs WHERE bundle_id = ?1", [id])?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
}

/// Records `spec`'s proposal as seen (a `running` row from now, a new run), unless its dry run is
/// already recorded; the split last applied stays, unless the row is another incarnation's. Nothing
/// is written for a bundle that is gone, nor while a test pauses dry runs (checked on the writer,
/// right before the write).
async fn register(cx: &BuildCx, spec: &Spec) -> Result<()> {
    let (id, hash, p, now) = (
        spec.id.clone(),
        spec.def_hash.clone(),
        proposed(spec).to_string(),
        cx.clock.now_ts(),
    );
    #[cfg(feature = "testkit")]
    let compiler = std::sync::Arc::clone(&cx.compiler);
    // The write may run after this future is gone (a stop): it holds the directory's lock.
    let lock = std::sync::Arc::clone(&cx.lock);
    cx
        .db
        .write(move |c| {
            let _held = &lock;
            #[cfg(feature = "testkit")]
            if compiler.dry_runs_paused() {
                return Ok(());
            }
            let Some(inc) = super::store::incarnation(c, &id)? else {
                return Ok::<_, anyhow::Error>(());
            };
            c.execute(
                "INSERT INTO tier_dry_runs(bundle_id, incarnation, run_id, definition_hash, proposed_json, status,
                    started_at)
                 VALUES (?1, ?5, 1, ?2, ?3, 'running', ?4)
                 ON CONFLICT(bundle_id) DO UPDATE SET run_id = tier_dry_runs.run_id + 1,
                    definition_hash = excluded.definition_hash, proposed_json = excluded.proposed_json,
                    status = 'running', started_at = excluded.started_at, finished_at = NULL, window_from = NULL,
                    window_to = NULL, blocks = NULL, cold_blocks = NULL, detail_json = NULL, error = NULL,
                    progress_json = NULL, cutoff_at = NULL, cutoff_hash = NULL, incarnation = excluded.incarnation,
                    released_json = CASE WHEN tier_dry_runs.incarnation = excluded.incarnation
                        THEN tier_dry_runs.released_json END
                 WHERE tier_dry_runs.proposed_json <> excluded.proposed_json
                    OR tier_dry_runs.incarnation <> excluded.incarnation",
                params![id, hash, p, now, inc],
            )?;
            Ok(())
        })
        .await
}

/// Asks for a build of every bundle whose current proposal waits no more but isn't applied yet.
async fn release_reported(cx: &BuildCx) -> Result<()> {
    let model = cx.config.model().await?;
    let specs: Vec<Spec> = model
        .bundles
        .values()
        .filter(|d| d.purpose == crate::config::model::BundlePurpose::Block)
        .map(|d| Spec::of(d, &model))
        .collect();
    let now = cx.clock.now();
    let ready: Vec<Spec> = cx
        .db
        .read(move |c| {
            let mut out = Vec::new();
            for s in specs {
                let p = proposed(&s).to_string();
                if let Some(r) = hold_row(c, &s.id)?
                    && r.released.as_deref() != Some(p.as_str())
                    && splits(&s, r.released.as_deref())
                    && r.releases(&p, now)
                {
                    out.push(s);
                }
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await?;
    for s in ready {
        request_split(cx, &s);
    }
    Ok(())
}

/// [`splits`] for `spec` and the split its builds last applied.
async fn needs_split(cx: &BuildCx, spec: &Spec) -> bool {
    if spec.cold_capable() {
        return true;
    }
    let id = spec.id.clone();
    let released = cx
        .db
        .read(move |c| Ok::<_, anyhow::Error>(hold_row(c, &id)?.and_then(|r| r.released)))
        .await
        .ok()
        .flatten();
    released_cold(released.as_deref())
}

/// The build that applies `spec`'s split (its definition changed, so it recomputes every key; a
/// hot part it pushes past `hot_max_mib` re-ranks, as any build's does).
fn request_split(cx: &BuildCx, spec: &Spec) {
    // Paused (tests): no build is asked for, whichever caller got here.
    #[cfg(feature = "testkit")]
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
    /// True when a key of rank `rank` goes cold.
    fn cold(&self, rank: &Rank) -> bool {
        match self {
            Cutoff::AllHot => false,
            Cutoff::AllCold => true,
            Cutoff::Rank(cut) => !rank.at_or_above(cut),
        }
    }
}

/// The most keys a dry run looks at to find its cutoff. A bundle with more is sampled evenly by hash,
/// which puts the cutoff off by well under 1 % of the keys.
const DRY_RUN_SAMPLE: usize = 50_000;

/// The number of keys in `bundle`'s version, and those whose hash is a multiple of the smallest power
/// of two that leaves at most [`DRY_RUN_SAMPLE`].
async fn sample_keys(cx: &BuildCx, bundle: &str) -> Result<(usize, Vec<String>)> {
    let per_step = cx.compiler.step_rows(RANK_ROWS_PER_STEP);
    let (mut every, mut total) = (1u128, 0usize);
    let (mut sample, mut after) = (Vec::new(), String::new());
    loop {
        let (b, cursor, keys) = (bundle.to_string(), after, cx.keys.clone());
        let page = cx
            .db
            .read(move |c| keys.head(c, &b).hashes(&cursor, per_step))
            .await?;
        let n = page.len();
        total = total.saturating_add(n);
        after = page.last().map(|(k, _)| k.clone()).unwrap_or_default();
        for (key, hash) in page {
            // The low bits: a rank ties by the high ones.
            if hash.0.is_multiple_of(every) {
                sample.push((hash.0, key));
            }
            while sample.len() > DRY_RUN_SAMPLE {
                every = every.saturating_mul(2);
                sample.retain(|(h, _)| h.is_multiple_of(every));
            }
        }
        if n < per_step {
            return Ok((total, sample.into_iter().map(|(_, k)| k).collect()));
        }
    }
}

/// Places keys as a proposed definition would.
struct Placer<'a> {
    c: &'a Connection,
    view: super::source::View<'a>,
    tiers: HashMap<&'a str, Tier>,
    local: Option<super::source::LocalByFeed>,
    left_out: super::compile::LeftOutRules,
    seed: u64,
    /// Hits from then on don't count.
    before: &'a str,
}

impl<'a> Placer<'a> {
    fn new(
        c: &'a Connection,
        entries: &'a crate::entries::Entries,
        spec: &'a Spec,
        runs: &'a super::spec::Runs,
        before: &'a str,
    ) -> Result<Placer<'a>> {
        let view = super::source::View::new(entries, spec, runs)?;
        let local = view.local_exceptions(c, &mut 0)?.map(|(l, _)| l);
        let left_out = super::compile::LeftOutRules::of(&view, c, local.as_ref())?;
        Ok(Placer {
            c,
            tiers: spec.members.iter().map(|m| (m.feed.as_str(), m.tier)).collect(),
            seed: picket_bundle::hash::bundle_hash_seed(&spec.id),
            view,
            local,
            left_out,
            before,
        })
    }

    /// The tier `key` (reversed) takes, and its rank as an `auto` key; `None` when no member feed
    /// lists it.
    fn place(&self, key: &str) -> Result<Option<(Tier, Rank)>> {
        let rows = self.view.key_rules(self.c, key, &mut 0)?;
        let standing = super::compile::standing(self.local.as_ref(), &rows);
        // What the build compiles of them: not the rules past the cap on entities, though their
        // feeds' tiers count.
        let past = self.left_out.left_out(self.view.spec.purpose, &rows);
        let kept: Vec<Row> = rows
            .iter()
            .enumerate()
            .filter(|(i, _)| !past.contains(i))
            .map(|(_, r)| r.clone())
            .collect();
        let kept = super::compile::standing(self.local.as_ref(), &kept);
        if kept.rows.is_empty() {
            return Ok(None);
        }
        let tier_of = |r: &&Row| self.tiers.get(r.feed.as_str()).copied();
        let hottest = standing
            .rows
            .iter()
            .filter_map(tier_of)
            .max_by_key(|t| tier_rank(*t));
        let may_go = kept.plain && !is_public_suffix(key);
        let tier = hottest.filter(|_| may_go).unwrap_or(Tier::Hot);
        let auto = standing.rows.iter().filter(|r| tier_of(r) == Some(Tier::Auto));
        let first_seen = auto.map(|r| r.first_seen_at.as_str()).min();
        let hash = KeyHash::of(self.seed, key.as_bytes());
        // Only an `auto` key goes by its rank.
        let hit = match tier {
            Tier::Auto => last_hit(self.c, &self.view.spec.id, hash)?.filter(|h| h.as_str() < self.before),
            Tier::Hot | Tier::Cold => None,
        };
        Ok(Some((tier, rank(first_seen, hit.as_deref(), hash))))
    }
}

/// The auto cutoff of the bundle `spec` proposes, under its `hot_max_mib`: the version's keys with the
/// tiers `spec` gives them, by rank as of `from` (hits inside the dry run's window don't count for the
/// key itself).
async fn proposed_cutoff(cx: &BuildCx, spec: &Spec, from: &str) -> Result<Cutoff> {
    let Some(mib) = spec.hot_max_mib else {
        return Ok(Cutoff::AllHot);
    };
    let (total, sample) = sample_keys(cx, &spec.id).await?;
    let sampled = sample.len();
    let (entries, spec, from) = (cx.entries.clone(), spec.clone(), from.to_string());
    cx.db
        .read(move |c| {
            let crate::entries::Snapshot { runs, pin: _pin, .. } = super::spec::snapshot(&entries, &spec);
            let placer = Placer::new(c, &entries, &spec, &runs, &from)?;
            let (mut fixed, mut auto) = (0usize, Vec::new());
            for key in sample {
                match placer.place(&key)? {
                    Some((Tier::Hot, _)) => fixed += 1,
                    Some((Tier::Auto, rank)) => auto.push(rank),
                    Some((Tier::Cold, _)) | None => {}
                }
            }
            let last = super::store::live_build_row(c, &spec.id)?.and_then(|r| r.state.tier);
            let cost = super::store::hot_cost(c, &spec.id)?.for_rank(last.as_ref(), &spec);
            let budget = cost.budget(mib);
            Ok(cutoff_among(fixed, auto, (total, sampled), budget))
        })
        .await
}

/// A dry run's cutoff places the names for this long, as a re-rank's does until the next daily one.
const CUTOFF_KEPT: std::time::Duration = std::time::Duration::from_secs(86_400);

/// The cutoffs a bundle's first split goes by: those its dry run found for `spec`'s proposal, so that
/// the build that gives the names their tiers also moves them. They come from a sample, and leave out
/// the hits in the dry run's window; the next re-rank corrects them. `None` when there are none, or
/// they are too old, or `cost` doesn't tell what a name takes. Nor does it when a feed goes cold: the
/// names left to compete for the hot part are then others than the version's. Without cutoffs every
/// `auto` name stays hot, and the commit asks for a re-rank if they don't fit.
pub fn first_cutoffs(
    c: &Connection,
    spec: &Spec,
    incarnation: i64,
    cost: HotCost,
    now: jiff::Timestamp,
) -> Result<Option<TierCutoffs>> {
    let tells = cost.tells() && spec.members.iter().all(|m| m.tier != Tier::Cold);
    let Some(mib) = spec.hot_max_mib.filter(|_| tells) else {
        return Ok(None);
    };
    let last_hot = c
        .query_row(
            "SELECT cutoff_at, cutoff_hash FROM tier_dry_runs
             WHERE bundle_id = ?1 AND incarnation = ?2 AND proposed_json = ?3 AND window_to >= ?4
               AND cutoff_at IS NOT NULL",
            params![
                spec.id,
                incarnation,
                proposed(spec).to_string(),
                crate::util::ts(&crate::util::window_start(now, CUTOFF_KEPT))
            ],
            |r| {
                Ok(Rank {
                    at: r.get(0)?,
                    hash: r.get(1)?,
                })
            },
        )
        .optional()?;
    Ok(last_hot.map(|last| TierCutoffs {
        hot_max_mib: mib,
        tiers: spec.tiers(),
        last_hot: Some(last),
        all_fit: false,
        cost,
        fill: cost.budget(mib).fill,
        left: None,
    }))
}

/// Where a re-rank within `budget` cuts, with `fixed` always hot keys and the `auto` ones among the
/// `sampled` of `total` keys.
fn cutoff_among(
    fixed: usize,
    mut auto: Vec<Rank>,
    (total, sampled): (usize, usize),
    budget: HotBudget,
) -> Cutoff {
    let listed = (fixed.saturating_add(auto.len()) as u128).saturating_mul(total as u128);
    if listed <= u128::from(budget.all).saturating_mul(sampled as u128) {
        return Cutoff::AllHot;
    }
    // The sampled keys that stand for those a re-rank fills, rounded up.
    let fill = u128::from(budget.fill).saturating_mul(sampled as u128);
    let fill = usize::try_from(fill.div_ceil(total.max(1) as u128)).unwrap_or(usize::MAX);
    let room = fill.saturating_sub(fixed);
    if room == 0 {
        return Cutoff::AllCold;
    }
    auto.sort_unstable_by(|a, b| b.at.cmp(&a.at).then_with(|| a.hash.cmp(&b.hash)));
    match auto.into_iter().nth(room - 1) {
        Some(rank) => Cutoff::Rank(rank),
        None => Cutoff::AllHot,
    }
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
    started: bool,
    /// The run this job writes, once its first step started or resumed it.
    run: Option<RunKey>,
}

impl DryRunJob {
    pub fn new(cx: BuildCx, spec: Spec) -> Self {
        Self {
            cx,
            spec,
            started: false,
            run: None,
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
            if first {
                // A proposal changed again since this job was queued: the newer one's job runs.
                let model = self.cx.config.model().await?;
                let current = model
                    .bundles
                    .get(&self.spec.id)
                    .map(|d| proposed(&Spec::of(d, &model)));
                if current.as_ref() != Some(&proposed(&self.spec)) {
                    return Ok(crate::scheduler::Step::Done);
                }
            }
            let done = dry_run_step(&self.cx, &self.spec, self.cx.clock.now(), &mut self.run).await?;
            Ok(if done.is_some() {
                crate::scheduler::Step::Done
            } else {
                crate::scheduler::Step::More
            })
        })
    }

    fn supersedable(&self) -> bool {
        true
    }
}

/// Runs the dry run of `spec`'s proposed split over the log window ending `now` to its end (or
/// returns the finished one), and stores it.
pub async fn dry_run(cx: &BuildCx, spec: &Spec, now: jiff::Timestamp) -> Result<DryRun> {
    let mut key = None;
    loop {
        if let Some(r) = dry_run_step(cx, spec, now, &mut key).await? {
            return Ok(r);
        }
    }
}

/// One step of `spec`'s dry run, the run `key` names (`None`: none yet); `Some(report)` once it
/// has finished. A first step that finds a finished dry run of the same proposal returns it; one
/// that finds a running one resumes it; otherwise it starts a new one over the window ending
/// `now` (when core first saw the proposal stays as recorded). A later step whose run was
/// replaced (a newer proposal's or run's, or the bundle's next incarnation's) stops.
async fn dry_run_step(
    cx: &BuildCx,
    spec: &Spec,
    now: jiff::Timestamp,
    key: &mut Option<RunKey>,
) -> Result<Option<DryRun>> {
    let lock = cx.compiler.dry_run_lock(&spec.id);
    let _g = lock.lock().await;
    let id = spec.id.clone();
    // The run's row, and the bundle's incarnation.
    let (row, live) = {
        let id = id.clone();
        cx.db
            .read(move |c| {
                let d = last_dry_run(c, &id)?;
                let more: Option<(Option<String>, i64, i64)> = c
                    .query_row(
                        "SELECT progress_json, incarnation, run_id FROM tier_dry_runs WHERE bundle_id = ?1",
                        [&id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let row = d
                    .zip(more)
                    .map(|(d, (prog, incarnation, run_id))| (d, prog, RunKey { incarnation, run_id }));
                Ok::<_, anyhow::Error>((row, super::store::incarnation(c, &id)?))
            })
            .await?
    };
    let Some(live) = live else {
        // Deleted: nothing to dry run.
        return Ok(Some(DryRun::default()));
    };
    let row = row.filter(|(_, _, k)| k.incarnation == live);
    if let Some(mine) = *key
        && row.as_ref().is_none_or(|(_, _, k)| *k != mine)
    {
        // Replaced by a newer proposal's or run's: this one stops.
        return Ok(Some(DryRun::default()));
    }
    let running = row.filter(|(d, _, _)| d.proposed == proposed(spec));
    let (run, mut prog, mine) = match running {
        Some((d, _, _)) if d.status == "done" || d.status == "failed" => return Ok(Some(d)),
        Some((d, Some(prog), k)) => (d, serde_json::from_str::<Progress>(&prog).unwrap_or_default(), k),
        other => {
            let Some(started) = start_run(cx, spec, now, live, other.map(|(d, _, _)| d)).await? else {
                // The bundle was created again meanwhile: its own dry run follows.
                return Ok(Some(DryRun::default()));
            };
            started
        }
    };
    *key = Some(mine);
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
            if !store_run(cx, &id, mine, &out, None).await? {
                return Ok(Some(DryRun::default()));
            }
            // A failed dry run holds the split no longer.
            if needs_split(cx, spec).await {
                request_split(cx, spec);
            }
            return Ok(Some(out));
        }
    };
    if !finished {
        if !store_progress(cx, &id, mine, &prog).await? {
            return Ok(Some(DryRun::default()));
        }
        return Ok(None);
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
    if !store_run(cx, &id, mine, &out, None).await? {
        return Ok(Some(DryRun::default()));
    }
    tracing::info!(bundle = %id, blocks = ?out.blocks, cold = ?out.cold_blocks, "tiering dry run");
    // The split waited for this report: build it now.
    if needs_split(cx, spec).await {
        request_split(cx, spec);
    }
    Ok(Some(out))
}

/// Starts a dry run of `spec`'s proposal for the bundle's incarnation `incarnation`: the window,
/// the cutoff, a `running` row of a new run (keeping when core first saw this proposal, and the
/// split last applied). `None`, with nothing written, when the bundle's incarnation is no longer
/// `incarnation`.
async fn start_run(
    cx: &BuildCx,
    spec: &Spec,
    now: jiff::Timestamp,
    incarnation: i64,
    same: Option<DryRun>,
) -> Result<Option<(DryRun, Progress, RunKey)>> {
    let window = cx
        .settings()
        .retention
        .short_term
        .as_duration()
        .min(std::time::Duration::from_secs(72 * 3600));
    let from = crate::util::window_start(now, window);
    let cutoff = proposed_cutoff(cx, spec, &crate::util::ts(&from)).await?;
    let run = DryRun {
        definition_hash: spec.def_hash.clone(),
        proposed: proposed(spec),
        status: "running".into(),
        started_at: same.map(|d| d.started_at).unwrap_or_else(|| cx.clock.now_ts()),
        window_from: Some(crate::util::ts(&from)),
        window_to: Some(crate::util::ts(&now)),
        ..Default::default()
    };
    let last_hot = match &cutoff {
        Cutoff::Rank(r) => Some(r.clone()),
        Cutoff::AllHot | Cutoff::AllCold => None,
    };
    let prog = Progress {
        cutoff: Some(cutoff),
        ..Default::default()
    };
    let (id, j) = (spec.id.clone(), serde_json::to_string(&prog)?);
    let o = run.clone();
    let key = cx
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if super::store::incarnation(&tx, &id)? != Some(incarnation) {
                return Ok::<_, anyhow::Error>(None);
            }
            // The row's next run; a row another incarnation left starts over, its split with it.
            let run_id: i64 = tx
                .query_row(
                    "SELECT run_id + 1 FROM tier_dry_runs WHERE bundle_id = ?1 AND incarnation = ?2",
                    params![id, incarnation],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(1);
            tx.execute(
                "INSERT INTO tier_dry_runs(bundle_id, incarnation, run_id, definition_hash, proposed_json, status,
                    started_at, window_from, window_to, progress_json, cutoff_at, cutoff_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(bundle_id) DO UPDATE SET definition_hash = excluded.definition_hash,
                    proposed_json = excluded.proposed_json, status = excluded.status, started_at = excluded.started_at,
                    finished_at = NULL, window_from = excluded.window_from, window_to = excluded.window_to,
                    blocks = NULL, cold_blocks = NULL, detail_json = NULL, error = NULL,
                    progress_json = excluded.progress_json, run_id = excluded.run_id,
                    cutoff_at = excluded.cutoff_at, cutoff_hash = excluded.cutoff_hash,
                    released_json = CASE WHEN tier_dry_runs.incarnation = excluded.incarnation
                        THEN tier_dry_runs.released_json END,
                    incarnation = excluded.incarnation",
                params![
                    id,
                    incarnation,
                    run_id,
                    o.definition_hash,
                    o.proposed.to_string(),
                    o.status,
                    o.started_at,
                    o.window_from,
                    o.window_to,
                    j,
                    last_hot.as_ref().map(|r| &r.at),
                    last_hot.as_ref().map(|r| &r.hash)
                ],
            )?;
            tx.commit()?;
            Ok(Some(RunKey { incarnation, run_id }))
        })
        .await?;
    Ok(key.map(|k| (run, prog, k)))
}

/// Stores the report of run `key`: false, with nothing written, once another run replaced it.
async fn store_run(
    cx: &BuildCx,
    bundle: &str,
    key: RunKey,
    o: &DryRun,
    prog: Option<&Progress>,
) -> Result<bool> {
    let o = o.clone();
    let id = bundle.to_string();
    let prog = prog.map(serde_json::to_string).transpose()?;
    cx.db
        .write(move |c| {
            let n = c.execute(
                "UPDATE tier_dry_runs SET status = ?4, finished_at = ?5, blocks = ?6, cold_blocks = ?7,
                    detail_json = ?8, error = ?9, progress_json = ?10
                 WHERE bundle_id = ?1 AND incarnation = ?2 AND run_id = ?3",
                params![
                    id,
                    key.incarnation,
                    key.run_id,
                    o.status,
                    o.finished_at,
                    o.blocks,
                    o.cold_blocks,
                    o.detail.as_ref().map(|d| d.to_string()),
                    o.error,
                    prog
                ],
            )?;
            Ok::<_, anyhow::Error>(n > 0)
        })
        .await
}

/// Stores run `key`'s position: false, with nothing written, once another run replaced it.
async fn store_progress(cx: &BuildCx, bundle: &str, key: RunKey, prog: &Progress) -> Result<bool> {
    let (id, j) = (bundle.to_string(), serde_json::to_string(prog)?);
    cx.db
        .write(move |c| {
            let n = c.execute(
                "UPDATE tier_dry_runs SET progress_json = ?4
                 WHERE bundle_id = ?1 AND incarnation = ?2 AND run_id = ?3 AND status = 'running'",
                params![id, key.incarnation, key.run_id, j],
            )?;
            Ok::<_, anyhow::Error>(n > 0)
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
    let placed: Placed = cx
        .db
        .read(move |c| -> Result<Placed> {
            let crate::entries::Snapshot { runs, pin: _pin, .. } = super::spec::snapshot(&entries, &spec2);
            let placer = Placer::new(c, &entries, &spec2, &runs, &from_s)?;
            let mut out = Vec::with_capacity(keys.len());
            for (name, n) in keys {
                let mut labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
                labels.reverse();
                let placed = placer.place(&labels.join("."))?;
                let is_cold = match &placed {
                    Some((Tier::Cold, _)) => true,
                    Some((Tier::Auto, rank)) => cutoff.cold(rank),
                    Some((Tier::Hot, _)) | None => false,
                };
                out.push((name, n, placed.map(|(tier, _)| tier), is_cold));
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
    c.query_row(
        "SELECT definition_hash, proposed_json, status, started_at, finished_at, window_from, window_to, blocks,
                cold_blocks, detail_json, error FROM tier_dry_runs WHERE bundle_id = ?1",
        [bundle],
        |r| {
            Ok(DryRun {
                definition_hash: r.get(0)?,
                proposed: serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default(),
                status: r.get(2)?,
                started_at: r.get(3)?,
                finished_at: r.get(4)?,
                window_from: r.get(5)?,
                window_to: r.get(6)?,
                blocks: r.get(7)?,
                cold_blocks: r.get(8)?,
                detail: r.get::<_, Option<String>>(9)?.and_then(|s| serde_json::from_str(&s).ok()),
                error: r.get(10)?,
            })
        },
    )
    .optional()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ranks tie by key hash. With room for one auto key and three of the same rank, only the smallest
    /// hash is hot, as the re-rank decides.
    #[test]
    fn the_dry_run_cutoff_breaks_rank_ties_by_hash() {
        let at = "2026-11-01T00:00:00.000000Z";
        let of = |at: &str, hash: u128| rank(Some(at), None, KeyHash(hash));
        // Older ones, enough that they don't all fit in the limit.
        let older = (10..5_000u128).map(|h| of("2026-10-01T00:00:00.000000Z", h));
        let auto: Vec<Rank> = [3, 1, 2].map(|h| of(at, h)).into_iter().chain(older).collect();
        let budget = HotBudget {
            all: 69_205,
            fill: 66_409,
        };
        let all = (1, 1);
        let cut = cutoff_among(66_408, auto.clone(), all, budget);
        assert_eq!(cut, Cutoff::Rank(of(at, 1)));
        assert!(!cut.cold(&of(at, 1)), "the smallest hash fits");
        assert!(cut.cold(&of(at, 2)), "a tie with a larger hash doesn't");
        assert!(!cut.cold(&of("2026-11-02T00:00:00.000000Z", 9)), "more recent");
        assert!(cut.cold(&of("2026-10-31T00:00:00.000000Z", 0)), "older");
        // Room for all of them: every one is hot; none at all: every one is cold.
        assert_eq!(cutoff_among(60_000, auto.clone(), all, budget), Cutoff::AllHot);
        assert_eq!(cutoff_among(66_409, auto.clone(), all, budget), Cutoff::AllCold);
        // A sample stands for the keys there are, not for a round multiple: 34,610 of 70,000 are more
        // than the 69,205 that fit.
        let sample: Vec<Rank> = (0..34_610).map(|h| of(at, h)).collect();
        let cut = cutoff_among(0, sample, (70_000, 34_610), budget);
        assert_eq!(cut, Cutoff::Rank(of(at, 32834)));
    }

    /// A name counts as what it takes in the bundle's hot shards, and as the estimate when they hold
    /// too few to tell.
    #[test]
    fn a_hot_name_counts_as_what_it_takes() {
        let cost = HotCost::new(600_000, 100_000);
        assert_eq!(
            cost.budget(1),
            HotBudget {
                all: 173015,
                fill: 166024
            }
        );
        assert_eq!((cost.names_in(1_000), cost.bytes_of(100_001)), (166, 600_006));
        // Too few names to tell: at least the estimate. Far too few: only that.
        let few = |bytes, names| {
            let cost = HotCost::new(bytes, names);
            (cost.names_in(1_000), cost.tells())
        };
        assert_eq!(few(60_000, 9_999), (66, false));
        assert_eq!(few(999_900, 9_999), (10, false));
        assert_eq!((few(999_900, 999), few(0, 0)), ((66, false), (66, false)));
        let more = HotCost::new(1_000_000, 100_000);
        assert_eq!(
            (cost.at_least(Some(more)), more.at_least(Some(cost))),
            (more, more)
        );
        assert_eq!(cost.at_least(None), cost);
    }
}
