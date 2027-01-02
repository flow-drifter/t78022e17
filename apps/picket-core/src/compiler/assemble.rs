//! Turning a build's computed state into a bundle version (bundles.md §2 steps 4–6, §4, §5):
//! IP runs, the patterns segment, shard plans (splits, merges, compaction), bases, deltas, the
//! segments and `head.json`, and the blobs written before the commit.
//!
//! - **IP shards** ([`ips`]): every IP rule is read and folded into runs ([`fold_runs`]) when IP
//!   rules may have changed; a shard whose runs' set checksum equals its head's is unchanged, the
//!   others get a delta of the runs that changed ([`diff_runs`]) or a new base.
//! - **Shard plans** (stage `Plan`): each part's directory is planned with picket-bundle's
//!   [`plan`] from per-shard key counts (an over-cap shard's hashes read in detail), so shards
//!   split past `max_shard_keys` and siblings merge below 75 % of it; new shards take numbers the
//!   bundle never used.
//! - **Compaction** (bundles.md §5): a touched shard (hot, cold or IP) gets a new base instead of a
//!   delta when its chain would pass 1,000 deltas, its overlay the reader's entry cap, the delta
//!   the reader's op cap, or its base is 30 days old; and, before publishing, while the overlays on
//!   an edge carrying the bundle would pass its `overlay_budget_mib` after this build, the part
//!   with the largest overlay is rebuilt first ([`overlay_compaction`]: this bundle's parts in the
//!   build, another bundle's as its compaction build, `Request::compact`). While the head would name
//!   more deltas than fit in the size a reader accepts, or its longest chains would all reach their
//!   limit together, the parts with the longest ones are rebuilt ([`head_compaction`]); a head that
//!   is too large all the same fails the build. The rebuilds by age are spread too, a share in
//!   one build a day ([`age_compaction`]); the daily compaction build sees that there is one.
//! - **Bases** (stage `Base`, one per step): streamed from the shard's state, sorted by reversed
//!   name: the materialised rows merged with the build's ops, or a fresh build's staged keys
//!   (bundles.md §2 "Full shard build"). Its files go to the blob store in the same step; only
//!   their ids stay in RAM ([`BaseMeta`]).
//! - **Deltas** (stage `Delta`, one per step), then **Finish**: IP shards, segments (`rich.json`
//!   keeps every live index stable, [`RichBuilder::retain_sets`] reclaims the rest;
//!   `patterns.bin` is rebuilt only when its inputs changed), `overrides.bin` with the head's
//!   `answers_digest` and `has_answers` (#153 §6.6) from the side index ([`super::side_index`],
//!   the previous head's with the build's changes applied), the head.
//! - **Blobs** ([`store_blobs`]): registered as pending, as the build's (`bundle_build_blobs`),
//!   those of several shards in one transaction ([`keep_blob`]), before their files move into the
//!   store; the head's other blobs are marked too, but for those of the published version, so
//!   retention never collects what a build in progress names.
//!
//! [`ips`]: picket_bundle::ips
//! [`fold_runs`]: picket_bundle::runs::fold_runs
//! [`RichBuilder::retain_sets`]: picket_bundle::rich::RichBuilder::retain_sets

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context, Result, anyhow, bail};
use picket_bundle::alloc::{Cost, KeyLive, RangeLive};
use picket_bundle::checksum::SetChecksum;
use picket_bundle::compile::CompiledPattern;
use picket_bundle::delta::DeltaInput;
use picket_bundle::hash::KeyHash;
use picket_bundle::head::{
    COLD_PAGES, DeltaRef, Head, Hint, IpPatternClass, IpShardRef, MAX_HEAD_BYTES, PATTERNS, RICH, ShardRef,
};
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::overrides::OverridesRef;
use picket_bundle::patterns::{PatternAdmit, PatternInput};
use picket_bundle::runs::diff_runs;
use picket_bundle::shard_dir::{Histogram, ShardDir, ShardEntry, plan};
use picket_bundle::writer::{
    Blob, ColdBaseWriter, DeltaTarget, HotBaseWriter, KeyChange, ShardBase, ip_base, ip_delta, key_delta,
};
use picket_bundle::{FORMAT, Value};
use picket_rules::admission::{Decision, WorkLimit, is_limited};
use picket_rules::compile::Part;
use picket_rules::exclusion::is_local_exception;
use picket_rules::matcher::PatternPlaces;
use picket_rules::rule::PatternForm;
use serde_json::json;

use super::BuildCx;
use super::build::{Ctx, MAX_PATTERN_RULES, Mode, PROVISIONAL};
use super::chains::Chain;
use super::keyset::{BuildKeys, KeySet};
use super::side_index::{self, SideIndex};
use super::source::{Row, View};
use super::store::{self, IpShardRow, ShardRow, parse_part, part_kind, part_text};
use super::tier::HotCost;
use crate::alerts::names;

/// Deltas a shard's chain may hold before its base is rebuilt (bundles.md §5).
pub const MAX_CHAIN_DELTAS: u64 = 1000;
/// A base this old is rebuilt (bundles.md §5).
pub const MAX_BASE_AGE_DAYS: i64 = 30;
/// The age at which the oldest base is rebuilt while builds run every day. The days up to
/// [`MAX_BASE_AGE_DAYS`] are for daily compactions that are missed, up to four in a row.
pub const AGED_DAYS: i64 = 24;
/// The days over which the rebuilds of bases of one age are spread ([`age_compaction`]).
pub const AGE_SPREAD_DAYS: i64 = 20;
/// The most bytes a delta reference takes in a head, with its comma.
const DELTA_REF_BYTES: usize = 144;
/// Bytes a head keeps for all but its delta references and feed runs: its parts' bases (at most 769,
/// under 400 bytes each), directories and segments.
const HEAD_REST_BYTES: usize = 1 << 20;

/// What the IP pass computed ([`super::ipfold`]).
#[derive(Clone, Debug, Default)]
pub struct IpOutcome {
    /// How many runs each IP shard whose runs changed holds now (0: the shard goes); the runs
    /// themselves are kept with the build's keys ([`BuildKeys::stage_ip_runs`]).
    pub changed: BTreeMap<IpShardId, u64>,
    /// IP rules folded (when recomputed).
    pub rules: u64,
    pub recomputed: bool,
    /// The ops a delta of each changed IP shard with a previous chain would hold (its overlay
    /// growth on the edge, bundles.md §5).
    pub ops: BTreeMap<IpShardId, u64>,
}

/// What the patterns pass computed.
#[derive(Clone, Debug, Default)]
pub struct PatternOutcome {
    pub notice: Option<super::PatternNotice>,
    pub inputs: Vec<PatternInput>,
    pub digest: String,
    pub classes: Vec<IpPatternClass>,
    pub count: usize,
    /// Those that no lookup finds, for whatever limit, though nothing in their feed cancels them.
    pub(super) left_out: LeftOut,
}

/// Where assembly stands.
#[derive(Clone, Debug)]
pub enum Stage {
    Plan,
    /// One rebuilt base per step.
    Base(usize),
    /// One shard's delta per step.
    Delta(usize),
    /// One IP shard's base or delta per step.
    Ip(usize),
    /// `rich.json` and `patterns.bin`.
    Segments,
    /// The head.
    Finish,
}

/// One part's plan.
#[derive(Clone, Debug)]
pub struct PartPlan {
    pub part: Part,
    pub dir: ShardDir,
    pub next: u32,
    /// New shard → the old shard numbers its base streams from.
    pub bases: BTreeMap<u32, Vec<u32>>,
    /// Shards keeping their base that get a delta.
    pub deltas: BTreeSet<u32>,
    /// Key counts per shard after the build.
    pub counts: BTreeMap<u32, u64>,
    pub cant_split: Vec<u32>,
    /// Old shard → its rows' new shard numbers come from `dir` (split or merged; renumbered at
    /// commit).
    pub renumber: Vec<u32>,
}

/// A rebuilt base whose files are already in the blob store: only its metadata stays in RAM, so a
/// build holds one shard's files at a time (bundles.md §2 "Full shard build"; core.md §3).
#[derive(Clone, Debug)]
pub struct BaseMeta {
    /// The base id (BLAKE3 of its manifest).
    pub id: String,
    pub checksum: SetChecksum,
    pub keys: u64,
    /// Its files: (name, BLAKE3, size).
    pub files: Vec<(String, String, u64)>,
    /// What it costs an edge with no deltas (#153 §5.1).
    pub cost: Cost,
}

/// The assembled version.
#[derive(Default)]
pub struct Assembly {
    pub hot: Option<PartPlan>,
    pub cold: Option<PartPlan>,
    /// Bases to build, one per step.
    pub tasks: Vec<(Part, u32)>,
    /// Shards keeping their base that may get a delta, one per step.
    pub delta_tasks: Vec<(Part, u32)>,
    pub bases: HashMap<(Part, u32), BaseMeta>,
    /// Refs of the shards the delta steps handled.
    pub delta_refs: HashMap<(Part, u32), ShardRef>,
    /// IP shards whose base is rebuilt (no previous chain, a backstop, the overlay budget or a
    /// compaction request); the other changed ones get a delta.
    pub ip_bases: BTreeSet<IpShardId>,
    /// The version's seq (one past the previous head's highest).
    pub seq: u64,
    pub prev_rows: HashMap<(Part, u32), ShardRow>,
    pub prev_ip_rows: BTreeMap<IpShardId, IpShardRow>,
    /// Other bundles' parts the overlay budget wants rebuilt (bundle → part ids), requested as
    /// their compaction builds after this build's commit.
    pub compact_requests: BTreeMap<String, BTreeSet<String>>,
    pub head: Option<Head>,
    pub head_blob: Option<Blob>,
    /// Blobs this build wrote.
    pub written: Vec<(String, u64)>,
    /// The deltas and address bases still to write ([`keep_blob`]).
    pub kept: Vec<Blob>,
    /// Every blob the new head names.
    pub named: BTreeSet<String>,
    pub shard_rows: HashMap<(Part, u32), ShardRow>,
    pub ip_rows: BTreeMap<IpShardId, IpShardRow>,
    /// Keys moved between parts or values changed, for stats.
    pub delta_bytes: u64,
    pub base_bytes: u64,
    pub edge_mem_bytes: u64,
    pub overlay_bytes: u64,
    pub patterns_blob: Option<String>,
    pub patterns_edge_memory: u64,
    /// Each segment's cost on the edge (#153 §5.1).
    pub segment_hints: BTreeMap<String, Hint>,
    pub rich_rules: usize,
    /// The IP shards' refs as the IP steps leave them (from the previous head's).
    pub ip_refs: BTreeMap<IpShardId, IpShardRef>,
    /// The IP shards to write, one per step: changed ones (their new runs kept by the IP pass)
    /// and unchanged ones whose base is rebuilt (a backstop, the overlay budget or a compaction
    /// request).
    pub ip_work: Vec<(IpShardId, bool)>,
    /// `rich.json`'s id and size.
    pub rich_blob: Option<(String, u64)>,
    /// The head's `overrides` entry (`None` for an allow bundle), `answers_digest` and
    /// `has_answers` (#153 §6.6).
    pub overrides: Option<OverridesRef>,
    pub answers_digest: String,
    pub has_answers: bool,
    /// The side index's blob ([`super::side_index`]), named with the version.
    pub override_index: Option<String>,
}

/// True when the build must recompute its IP runs: a full or fresh build, changed IP rules, or
/// changed bundle-wide inputs (rewrite orders, entities).
pub fn ips_needed(ctx: &Ctx) -> bool {
    ctx.spec.has_edge_bundle() && (ctx.mode != Mode::Incremental || ctx.touched.ip || ctx.wide_changed)
}

/// The set checksum of an IP shard's runs.
pub fn runs_checksum(id: IpShardId, runs: &[Run]) -> SetChecksum {
    runs.iter().fold(SetChecksum::ZERO, |cs, r| {
        cs.plus(SetChecksum::ip_entry(id.is_v4(), r.first, r.last, r.value.0))
    })
}

/// Patterns one admission step costs (each compiles its regex; core.md §3).
pub const ADMIT_PER_STEP: usize = 256;

/// Bound the extra compilation work after the first omission. Later patterns
/// never change admission, even when cheaper than the first one that did not fit.
const ESTIMATE_TAIL: usize = 4096;

#[derive(Clone)]
pub(crate) struct CostedAdmission {
    admission: picket_rules::matcher::PatternAdmission,
    estimated_bytes: Option<u64>,
}

impl CostedAdmission {
    /// What `admitting` decided, once it has looked at every rule.
    pub(crate) fn of(admitting: Admitting, copies: &HashMap<usize, usize>) -> CostedAdmission {
        CostedAdmission {
            estimated_bytes: admitting.estimated_bytes,
            admission: admitting.finish(copies),
        }
    }

    pub(crate) fn admission(&self) -> &picket_rules::matcher::PatternAdmission {
        &self.admission
    }
}

/// The patterns pass while it runs: the rules read ([`View::patterns`]), the digest of
/// what decides their admission, and the admission as it is computed a few patterns per step
/// when the cached one doesn't match ([`Admitting`]).
pub struct PatternPass {
    rows: Vec<super::source::Row>,
    places: PatternPlaces,
    digest: String,
    admission: Option<CostedAdmission>,
    admitting: Option<Admitting>,
}

/// Follow the reference matcher's admission order in bounded steps, exceptions first.
/// After the first overflow, further costing is diagnostic only. Report known
/// unbuildable patterns separately since more budget cannot restore them.
pub struct Admitting {
    purpose: picket_rules::BundlePurpose,
    decisions: picket_rules::admission::Admission,
    /// Past the budget: what a larger one would keep.
    unbounded: Option<picket_rules::admission::Admission>,
    /// The round: exceptions (`false`), then the other patterns (`true`).
    blocks: bool,
    next: usize,
    estimated_bytes: Option<u64>,
    remaining_tail: usize,
    adm: picket_rules::matcher::PatternAdmission,
}

impl Admitting {
    pub fn new(purpose: picket_rules::BundlePurpose, budget: usize) -> Admitting {
        Admitting {
            purpose,
            decisions: picket_rules::admission::Admission::new(budget),
            unbounded: None,
            blocks: false,
            next: 0,
            estimated_bytes: Some(0),
            remaining_tail: ESTIMATE_TAIL,
            adm: Default::default(),
        }
    }

    /// Admits up to `n` more patterns of `rules`, but for those that repeat another
    /// ([`picket_rules::matcher::pattern_places`]); `true` when every rule is looked at.
    pub fn step(&mut self, rules: &[picket_rules::Rule], places: &PatternPlaces, n: usize) -> bool {
        self.step_by(rules.len(), |i| &rules[i], places, n)
    }

    /// [`Self::step`] over `len` rules that `get` reads.
    pub fn step_by<'r>(
        &mut self,
        len: usize,
        get: impl Fn(usize) -> &'r picket_rules::Rule,
        places: &PatternPlaces,
        n: usize,
    ) -> bool {
        use picket_rules::matcher::is_pattern;
        let mut costed = 0usize;
        while costed < n {
            if self.next >= len {
                if self.blocks {
                    return true;
                }
                self.blocks = true;
                self.next = 0;
                continue;
            }
            let r = get(self.next);
            let i = self.next;
            self.next += 1;
            if r.is_exception() == self.blocks {
                continue;
            }
            if places.copies.contains_key(&i) || !is_pattern(self.purpose, false, r) {
                continue;
            }
            let Some(spec) = r.pattern_spec() else { continue };
            if !spec.takes_place() {
                continue;
            }
            // Past the budget only what a larger one would keep is still of interest.
            if self.decisions.is_full() && !matches!(spec.form, PatternForm::All) {
                if self.remaining_tail == 0 {
                    self.estimated_bytes = None;
                    self.adm.over_budget.push(i);
                    continue;
                }
                self.remaining_tail -= 1;
            }
            costed += 1;
            let cost = || picket_rules::matcher::pattern_cost(&spec);
            let (limited, held) = (is_limited(self.purpose, r), !places.removed.contains(&i));
            let mut decision = self.decisions.decide(&spec, limited, held, cost);
            let mut needs = decision;
            if decision == Decision::OverBudget {
                let unbounded = self
                    .unbounded
                    .get_or_insert_with(|| self.decisions.without_budget());
                needs = unbounded.decide(&spec, limited, held, cost);
                if needs == Decision::TooLarge {
                    decision = needs;
                }
            }
            if let Decision::Kept(cost) = needs {
                self.estimated_bytes = self.estimated_bytes.and_then(|n| n.checked_add(cost as u64));
            }
            match decision {
                Decision::Kept(cost) => self.adm.resident.push((i, cost)),
                Decision::OverBudget => self.adm.over_budget.push(i),
                Decision::TooLarge => self.adm.too_large.push(i),
                Decision::PastLimit(limit) => self.adm.past_limits.push((i, limit)),
            }
        }
        self.blocks && self.next >= len
    }

    /// The admission, each list in bundle order, with the patterns of `copies`.
    pub fn finish(mut self, copies: &HashMap<usize, usize>) -> picket_rules::matcher::PatternAdmission {
        self.adm.resident.sort_by_key(|r| r.0);
        self.adm.over_budget.sort_unstable();
        self.adm.too_large.sort_unstable();
        self.adm.past_limits.sort_unstable();
        self.adm.with_copies(copies)
    }
}

/// One step of the patterns pass; `true` when it is done: the first reads the rules and looks up
/// the cached admission, the next ones admit a few patterns each when it misses, the last
/// compiles them with the pattern guardrails and the IP-text classes.
pub async fn patterns_step(cx: &BuildCx, ctx: &mut Ctx) -> Result<bool> {
    if !ctx.spec.compiles() {
        // No patterns pass: the warnings an earlier definition's pass raised clear.
        for what in super::guard::PATTERN_AGGREGATES {
            let key = super::guard::aggregate_key(&ctx.spec.id, what);
            ctx.findings.condition(key, None);
        }
        return Ok(true);
    }
    let budget = ctx.spec.pattern_budget;
    let Some(mut pass) = ctx.pattern_pass.take() else {
        let (spec, runs, purpose) = (ctx.spec.clone(), ctx.runs.clone(), ctx.wide.purpose.0);
        let entries = cx.entries.clone();
        let (rows, places, digest, bad) = cx
            .db
            .read(move |c| {
                let view = View::new(&entries, &spec, &runs)?;
                let mut bad = 0u64;
                let rows = view
                    .patterns(c, view.pattern_cap(), &mut bad)?
                    .map_err(|n| anyhow!("more than {n} pattern rules; the build is refused"))?;
                let isolates = spec.isolates_feeds();
                let effects = super::source::badfilter_effects(isolates, &rows);
                let rules = rows.iter().map(|r| &r.rule);
                let places = picket_rules::matcher::pattern_places(purpose, isolates, rules, &effects);
                let digest = super::compile::admission_digest(purpose, isolates, &rows, budget);
                Ok::<_, anyhow::Error>((rows, places, digest, bad))
            })
            .await?;
        ctx.bad_rows += bad;
        let admission = cx.compiler.admission(&ctx.spec.id, &digest);
        let admitting = admission.is_none().then(|| Admitting::new(purpose, budget));
        ctx.pattern_pass = Some(PatternPass {
            rows,
            places,
            digest,
            admission,
            admitting,
        });
        return Ok(false);
    };
    if let Some(mut a) = pass.admitting.take() {
        let rows = &pass.rows;
        if a.step_by(
            rows.len(),
            |i| &rows[i].rule,
            &pass.places,
            cx.compiler.step_rows(ADMIT_PER_STEP),
        ) {
            pass.admission = Some(CostedAdmission::of(a, &pass.places.copies));
        } else {
            pass.admitting = Some(a);
        }
        ctx.pattern_pass = Some(pass);
        return Ok(false);
    }
    patterns_finish(cx, ctx, pass).await?;
    Ok(true)
}

/// The patterns pass's last step: every pattern compiled with its admission, the pattern
/// guardrails, the IP-text classes.
async fn patterns_finish(cx: &BuildCx, ctx: &mut Ctx, pass: PatternPass) -> Result<()> {
    let (spec, runs, wide) = (ctx.spec.clone(), ctx.runs.clone(), ctx.wide.clone());
    let suppressors = ctx.counts.suppressors;
    let mut rich = ctx.rich.take().ok_or_else(|| anyhow!("rich builder missing"))?;
    let entries = cx.entries.clone();
    let bundle = ctx.spec.id.clone();
    let PatternPass {
        rows,
        digest: adm_digest,
        admission,
        ..
    } = pass;
    let cached = admission.ok_or_else(|| anyhow!("missing pattern admission"))?;
    let used: usize = cached.admission.resident.iter().map(|(_, cost)| *cost).sum();
    let estimate = cached.estimated_bytes;
    cx.compiler
        .remember_admission(&bundle, adm_digest, cached.clone());
    let (res, rich) = cx
        .db
        .read(move |c| {
            let r = (|| -> Result<_> {
                let view = View::new(&entries, &spec, &runs)?;
                let mut bad = 0u64;
                let budget = spec.pattern_budget;
                // More numeric keys than the cap: every class counts (over-approximating only
                // turns the edge's IPv4 fast path off).
                let numeric = view.numeric_keys(c, MAX_PATTERN_RULES, &mut bad)?;
                let acts = |r: &&Row| !(wide.isolates() && is_local_exception(&r.rule));
                let mut classes = super::compile::ip_pattern_classes(
                    rows.iter().chain(numeric.iter().flatten().filter(acts)),
                );
                if numeric.is_err() {
                    classes = super::compile::all_ip_pattern_classes();
                }
                let mut counts = super::compile::CompileCounts {
                    suppressors,
                    ..Default::default()
                };
                let compiled = super::compile::compile_patterns(
                    &wide,
                    rows,
                    budget,
                    &mut counts,
                    Some(cached.admission),
                )?;
                // There can be far more past a limit than the bundle holds.
                let held = compiled
                    .patterns
                    .iter()
                    .filter(|p| p.admit != PatternAdmit::PastLimit);
                let inputs: Vec<PatternInput> = held
                    .map(|p| PatternInput {
                        rich_set: p.spec.rich.as_ref().map(|r| rich.set(std::slice::from_ref(r))),
                        spec: p.spec.clone(),
                        admit: p.admit,
                    })
                    .collect();
                let mappings = crate::util::sat_i64(view.host_mappings(c)?);
                // Without those that a rule of their own feed cancels, which the admission lists too.
                let mut adm = compiled.admission;
                adm.over_budget.retain(|i| compiled.taking_part.contains(i));
                adm.past_limits.retain(|p| compiled.taking_part.contains(&p.0));
                adm.too_large.retain(|i| compiled.taking_part.contains(i));
                let past: Vec<usize> = adm.past_limits.iter().map(|p| p.0).collect();
                // Rules past the number of patterns are why the alert is critical, so it is about their feed.
                let is_past_count = |p: &&(usize, WorkLimit)| p.1 == WorkLimit::Count;
                let past_count: Vec<usize> = adm
                    .past_limits
                    .iter()
                    .filter(is_past_count)
                    .map(|p| p.0)
                    .collect();
                let is_lost = |p: &&CompiledPattern| {
                    use PatternAdmit::{OverBudget, PastLimit, TooLarge};
                    matches!(p.admit, OverBudget | PastLimit | TooLarge)
                };
                let lost: Vec<usize> = compiled.patterns.iter().filter(is_lost).map(|p| p.rule).collect();
                let left_out = (
                    LeftOut::of(&compiled.rows, &adm.over_budget, &[]),
                    LeftOut::of(&compiled.rows, &past, &past_count),
                    LeftOut::of(&compiled.rows, &lost, &[]),
                );
                let advice = Advice::of(&adm);
                let large: Vec<String> = adm
                    .too_large
                    .iter()
                    .filter_map(|i| compiled.rows.get(*i))
                    .take(5)
                    .map(|r| r.order.key.clone())
                    .collect();
                Ok((
                    inputs,
                    classes,
                    counts,
                    bad,
                    mappings,
                    left_out,
                    advice,
                    (adm.too_large.len(), large),
                ))
            })();
            Ok::<_, anyhow::Error>((r, rich))
        })
        .await?;
    ctx.rich = Some(rich);
    if ctx.spec.isolates_feeds() && cx.config.model().await?.settings.safety_checks.major_sites {
        let (entries, spec, runs) = (cx.entries.clone(), ctx.spec.clone(), ctx.runs.clone());
        let (compiler, local) = (cx.compiler.clone(), ctx.wide.local.clone());
        let found = cx
            .db
            .read(move |c| {
                let view = View::new(&entries, &spec, &runs)?;
                super::major::check(&view, c, &compiler, local.as_deref())
            })
            .await?;
        ctx.findings.major_sites = found.unwrap_or_default();
    }
    let (inputs, classes, counts, bad, mappings, (over, past, left_out), advice, large) = res?;
    let count = inputs.len();
    ctx.counts.badfiltered += counts.badfiltered;
    ctx.counts.entity_refused += counts.entity_refused;
    ctx.counts.suppressors = counts.suppressors;
    ctx.bad_rows += bad;
    let digest = {
        let mut s = String::new();
        for p in &inputs {
            s.push_str(&serde_json::to_string(&p.spec).unwrap_or_default());
            s.push_str(&format!("|{:?}|{:?}\n", p.rich_set, p.admit));
        }
        picket_api::ids::object_id(s.as_bytes())
    };
    let b = ctx.spec.id.clone();
    let named = names::bundle(&b);
    let f = &mut ctx.findings;
    let (k, s) = super::guard::aggregate(
        &b,
        "too_many_patterns",
        count > super::guard::MANY,
        format!(
            "Bundle {named} has {count} patterns (more than {})",
            super::guard::MANY
        ),
        json!({"patterns": count}),
    );
    f.condition(k, s);
    let (k, s) = super::guard::aggregate(
        &b,
        "too_many_mappings",
        crate::util::nonneg_usize(mappings) > super::guard::MANY,
        format!(
            "Bundle {named} has {mappings} host-IP mappings (more than {})",
            super::guard::MANY
        ),
        json!({"mappings": mappings}),
    );
    f.condition(k, s);
    let notice = pattern_condition(f, &b, ctx.spec.pattern_budget, used, estimate, over);
    let (k, mut s) = super::guard::aggregate(
        &b,
        "patterns_past_limits",
        past.count > 0,
        past.without_effect(&b),
        past.details(json!({
            "count": past.count, "sample": past.sample, "why": advice.why, "help": advice.help,
        })),
    );
    if let Some(s) = s.as_mut().filter(|_| advice.critical) {
        s.severity = crate::alerts::Severity::Critical;
    }
    f.condition(k, s);
    let (k, s) = super::guard::aggregate(
        &b,
        "patterns_too_large",
        large.0 > 0,
        format!(
            "Bundle {named}: {} pattern(s) too large to build are dropped",
            large.0
        ),
        json!({"count": large.0, "sample": large.1}),
    );
    f.condition(k, s);
    let refused = ctx.wide.refused.len();
    let (k, s) = super::guard::aggregate(
        &b,
        "entities",
        refused > 0,
        format!("Bundle {named}: {refused} rule(s) left out, their $denyallow entities past the cap"),
        json!({"count": refused, "cap": picket_rules::entity::MAX_ENTITIES_PER_BUNDLE}),
    );
    f.condition(k, s);
    let past: u64 = ctx.wide.past_rich.values().sum();
    let feeds: Vec<String> = ctx
        .wide
        .past_rich
        .keys()
        .map(|f| names::feed(f).to_string())
        .collect();
    let (k, s) = super::guard::aggregate(
        &b,
        "too_many_conditions",
        past > 0,
        format!(
            "Bundle {named} has more rules with conditions than it can hold: {past} rule(s) of feed(s) {} left out, or without their exceptions",
            feeds.join(", ")
        ),
        json!({"count": past, "feeds": ctx.wide.past_rich}),
    );
    f.condition(k, s);
    ctx.patterns = Some(PatternOutcome {
        notice,
        inputs,
        digest,
        classes,
        count,
        left_out,
    });
    Ok(())
}

/// The patterns that a build leaves out for one reason.
#[derive(Clone, Debug, Default)]
pub(super) struct LeftOut {
    pub count: usize,
    /// The first few of that feed.
    pub sample: Vec<String>,
    /// The feed that has most of them, how many, and how many patterns it has in all.
    most: Option<(String, usize, usize)>,
}

impl LeftOut {
    /// `ids`: their places in `rows`, the bundle's patterns. The feed is the one with most of those in
    /// `first`, when there are any.
    fn of(rows: &[Row], ids: &[usize], first: &[usize]) -> LeftOut {
        let first = if first.is_empty() { ids } else { first };
        let mut feeds: BTreeMap<&str, usize> = BTreeMap::new();
        for r in first.iter().filter_map(|i| rows.get(*i)) {
            *feeds.entry(&r.feed).or_default() += 1;
        }
        let most = feeds.into_iter().max_by_key(|(_, n)| *n).map(|(feed, _)| {
            let n = ids
                .iter()
                .filter(|i| rows.get(**i).is_some_and(|r| r.feed == feed));
            let own = |r: &&Row| r.feed == feed && (!r.rule.is_badfilter() || r.rule.is_rewrite());
            (feed.to_string(), n.count(), rows.iter().filter(own).count())
        });
        LeftOut {
            count: ids.len(),
            sample: first
                .iter()
                .filter_map(|i| rows.get(*i))
                .filter(|r| most.as_ref().is_some_and(|m| m.0 == r.feed))
                .take(5)
                .map(|r| crate::util::sanitize_for_message(&r.order.key, 1024))
                .collect(),
            most,
        }
    }

    /// For the end of an alert's title.
    pub fn whose(&self) -> String {
        self.most.as_ref().map_or(String::new(), |(feed, n, all)| {
            format!(", {n} of the {all} of feed {}", names::feed(feed))
        })
    }

    /// The title of an alert about rules that a limit leaves out.
    fn without_effect(&self, bundle: &str) -> String {
        let Some((feed, n, all)) = &self.most else {
            return String::new();
        };
        let others = match self.count - n {
            0 => String::new(),
            others => format!(", and {others} of other feeds"),
        };
        let has = if *n == 1 { "has" } else { "have" };
        let (feed, bundle) = (names::feed(feed), names::bundle(bundle));
        format!("{n} of the {all} pattern rules of feed {feed} {has} no effect in bundle {bundle}{others}")
    }

    /// An alert's details with the feed.
    fn details(&self, mut details: serde_json::Value) -> serde_json::Value {
        if let Some((feed, n, all)) = &self.most {
            details["feed"] = json!(feed);
            details["feed_count"] = json!(n);
            details["feed_patterns"] = json!(all);
        }
        details
    }
}

/// Why a limit leaves rules out, and what can be done, in words.
#[derive(Default)]
struct Advice {
    why: String,
    help: String,
    /// The bundle is full, as with a pattern budget used up: any rule can be left out, exceptions too.
    critical: bool,
}

impl Advice {
    fn of(admission: &picket_rules::matcher::PatternAdmission) -> Advice {
        use picket_rules::admission::{MAX_ALIKE, MAX_PATTERNS, MAX_SEPARATORS};
        let mut counts: BTreeMap<WorkLimit, usize> = BTreeMap::new();
        for (_, limit) in &admission.past_limits {
            *counts.entry(*limit).or_default() += 1;
        }
        let why = counts.iter().map(|(limit, n)| match limit {
            WorkLimit::Separators => format!(
                "{n} rule(s) with the sign ^ more than {MAX_SEPARATORS} times. It stands for a character such as / or :, \
                 and so many in one rule make lookups slow."
            ),
            WorkLimit::Unfiltered => format!(
                "{n} rule(s) so general, like a*b*c^, that every lookup would have to try them. A bundle takes \
                 {MAX_ALIKE} of those."
            ),
            WorkLimit::Count => format!("{n} rule(s) past the {MAX_PATTERNS} with wildcards, regular expressions or parts of names that a bundle can hold."),
            WorkLimit::Alike => format!(
                "{n} rule(s) like many others: the longest part of their text starts with the same characters. A \
                 lookup of a name with these characters would have to try them all, so a bundle takes {MAX_ALIKE}."
            ),
        });
        let why = why.collect::<Vec<_>>().join(" ");

        // Which feeds have the places can differ for each group of rules, so it names none.
        let mut help = Vec::new();
        if counts.keys().any(|limit| *limit != WorkLimit::Separators) {
            help.push(
                "Move a feed whose rules have no effect further up in the bundle, take out a list \
                 with many rules of this kind, or split the bundle.",
            );
        }
        if counts.contains_key(&WorkLimit::Separators) {
            help.push("A rule with too many ^ has to be shortened.");
        }
        Advice {
            why,
            help: help.join(" "),
            critical: counts.contains_key(&WorkLimit::Count),
        }
    }
}

/// Report the matcher's admission cost, independent of the loaded segment's RAM.
fn pattern_condition(
    findings: &mut super::guard::Findings,
    bundle: &str,
    budget: usize,
    used: usize,
    estimate: Option<u64>,
    left_out: LeftOut,
) -> Option<super::PatternNotice> {
    use picket_rules::matcher::pattern_admission_limit;
    let dropped = left_out.count;
    let limit = pattern_admission_limit(budget);
    let key = super::guard::aggregate_key(bundle, "patterns_over_budget");
    if dropped == 0 && (used as u64) * 5 < (limit as u64) * 4 {
        findings.condition(key, None);
        return None;
    }
    // Budgets are whole MiB. Count the reserve once, including in the
    // recommendation, which is strictly below the warning threshold.
    let per_mib = pattern_admission_limit(1 << 20) as u64;
    let minimum = estimate.map(|n| n.div_ceil(per_mib));
    let recommended_mib = estimate
        .map(|n| n * 5 / (per_mib * 4) + 1)
        .filter(|&n| n <= (picket_bundle::patterns::MAX_BUDGET >> 20) as u64);
    let used_percent = used as f64 * 100.0 / limit as f64;
    let budget_mib = budget >> 20;
    let named = names::bundle(bundle);
    let (severity, title) = if dropped > 0 {
        (
            crate::alerts::Severity::Critical,
            format!(
                "Bundle {named} omitted {dropped} pattern(s) over its pattern budget{}",
                left_out.whose()
            ),
        )
    } else {
        (
            crate::alerts::Severity::Warning,
            format!("Bundle {named} used {used_percent:.1}% of its pattern allowance"),
        )
    };
    let details = left_out.details(json!({
        "bundle": bundle, "warning": "patterns_over_budget", "count": dropped, "sample": left_out.sample,
        "budget_mib": budget_mib, "allowance_bytes": limit, "admitted_bytes": used,
        "used_percent": used_percent, "minimum_mib": minimum, "recommended_mib": recommended_mib,
    }));
    let alert = crate::alerts::RaiseSpec::new("bundle_guardrail", severity, key.clone(), title, details)
        .bundle(bundle.to_owned());
    findings.condition(key, Some(alert));
    Some(super::PatternNotice {
        dropped,
        used_percent,
        budget_mib,
        recommended_mib,
    })
}

/// One assembly step.
pub async fn step(cx: &BuildCx, ctx: &mut Ctx, stage: Stage) -> Result<Option<Stage>> {
    match stage {
        Stage::Ip(usize::MAX) => Ok(Some(ip_start(ctx)?)),
        Stage::Plan => {
            plan_parts(cx, ctx).await?;
            let a = ctx.assembly.as_ref().ok_or_else(|| anyhow!("no plan"))?;
            Ok(Some(if a.tasks.is_empty() {
                after_bases(a)
            } else {
                Stage::Base(0)
            }))
        }
        Stage::Base(i) => {
            let a = ctx.assembly.as_ref().ok_or_else(|| anyhow!("no plan"))?;
            let Some(&(part, shard)) = a.tasks.get(i) else {
                return Ok(Some(after_bases(a)));
            };
            let pp = match part {
                Part::Hot => a.hot.as_ref(),
                Part::Cold => a.cold.as_ref(),
            }
            .ok_or_else(|| anyhow!("no plan for the part"))?;
            let sources = pp.bases.get(&shard).cloned().unwrap_or_default();
            store_shard_base(cx, ctx, part, shard, &sources).await?;
            let a = ctx.assembly.as_ref().ok_or_else(|| anyhow!("no plan"))?;
            Ok(Some(if i + 1 < a.tasks.len() {
                Stage::Base(i + 1)
            } else {
                after_bases(a)
            }))
        }
        Stage::Delta(i) => {
            delta_step(cx, ctx, i).await?;
            let a = ctx.assembly.as_ref().ok_or_else(|| anyhow!("no plan"))?;
            Ok(Some(if i + 1 < a.delta_tasks.len() {
                Stage::Delta(i + 1)
            } else {
                ip_start(ctx)?
            }))
        }
        Stage::Ip(i) => {
            ip_step(cx, ctx, i).await?;
            let a = ctx.assembly.as_ref().ok_or_else(|| anyhow!("no plan"))?;
            Ok(Some(if i + 1 < a.ip_work.len() {
                Stage::Ip(i + 1)
            } else {
                Stage::Segments
            }))
        }
        Stage::Segments => {
            segments(cx, ctx).await?;
            Ok(Some(Stage::Finish))
        }
        Stage::Finish => {
            finish(cx, ctx).await?;
            Ok(None)
        }
    }
}

/// The stage after the bases: the deltas, if any.
fn after_bases(a: &Assembly) -> Stage {
    if a.delta_tasks.is_empty() {
        Stage::Ip(usize::MAX)
    } else {
        Stage::Delta(0)
    }
}

/// Sets up the IP steps (the previous head's IP shard refs, the shards to write) and returns
/// the first stage after the deltas.
fn ip_start(ctx: &mut Ctx) -> Result<Stage> {
    let prev_head = ctx
        .prev
        .as_ref()
        .filter(|_| ctx.mode != Mode::Fresh)
        .map(|p| p.head.clone());
    let ip = ctx.ips.clone().unwrap_or_default();
    let a = ctx.assembly.as_mut().ok_or_else(|| anyhow!("no plan"))?;
    if let Some(h) = &prev_head {
        for r in &h.ip_shards {
            a.ip_refs.insert(r.ip_shard, r.clone());
            a.ip_rows.insert(
                r.ip_shard,
                a.prev_ip_rows.get(&r.ip_shard).cloned().unwrap_or_default(),
            );
        }
    }
    let mut work: Vec<(IpShardId, bool)> = ip.changed.keys().map(|id| (*id, true)).collect();
    work.extend(
        a.ip_bases
            .iter()
            .filter(|id| !ip.changed.contains_key(id) && a.ip_refs.contains_key(id))
            .map(|id| (*id, false)),
    );
    a.ip_work = work;
    Ok(if a.ip_work.is_empty() {
        Stage::Segments
    } else {
        Stage::Ip(0)
    })
}

/// Batches of blob bytes a build writes per transaction while finishing.
const BLOB_BATCH_BYTES: u64 = 16 * 1024 * 1024;

/// Writes blobs into the store for `bundle`'s build: each is registered (pending, as the build's)
/// before its file moves into place (bundles.md §2 step 6; storage.md §4; README §2 Restarts: a
/// file the build leaves behind has a row retention collects, and retention never collects a blob
/// a build in progress names). Returns their ids and sizes.
pub(crate) async fn store_blobs(cx: &BuildCx, bundle: &str, blobs: Vec<Blob>) -> Result<Vec<(String, u64)>> {
    if blobs.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<(String, u64)> = blobs.iter().map(|b| (b.id.clone(), b.size())).collect();
    let (b, r2, now) = (bundle.to_string(), rows.clone(), cx.clock.now_ts());
    cx.db
        .write(move |c| {
            let tx = c.transaction()?;
            store::pending_blobs(&tx, &b, &r2, &now)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await?;
    let dd = cx.data_dir.clone();
    // Held until the last file is there, also when a stop drops the build that waits for them.
    let lock = std::sync::Arc::clone(&cx.lock);
    tokio::task::spawn_blocking(move || {
        let _lock = lock;
        let mut seen = BTreeSet::new();
        for b in &blobs {
            if seen.insert(b.id.as_str()) {
                crate::blobs::write_file(&dd, &b.bytes)?;
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .map_err(|e| anyhow!("blob writer: {e}"))??;
    Ok(rows)
}

/// Keeps a small blob for the segments' [`store_blobs`], so that the shards a build changes don't
/// each take a transaction to register one. Writes those kept so far once they reach
/// [`BLOB_BATCH_BYTES`].
async fn keep_blob(cx: &BuildCx, ctx: &mut Ctx, blob: Blob) -> Result<()> {
    let bundle = ctx.spec.id.clone();
    let a = ctx.assembly.as_mut().ok_or_else(|| anyhow!("no plan"))?;
    a.kept.push(blob);
    if a.kept.iter().map(Blob::size).sum::<u64>() >= BLOB_BATCH_BYTES {
        let written = store_blobs(cx, &bundle, std::mem::take(&mut a.kept)).await?;
        a.written.extend(written);
    }
    Ok(())
}

/// Blobs a finishing build produces, written in batches.
struct BlobSink {
    bundle: String,
    pending: Vec<Blob>,
    bytes: u64,
    written: Vec<(String, u64)>,
}

impl BlobSink {
    fn new(bundle: &str) -> Self {
        Self {
            bundle: bundle.to_string(),
            pending: Vec::new(),
            bytes: 0,
            written: Vec::new(),
        }
    }

    async fn push(&mut self, cx: &BuildCx, b: Blob) -> Result<()> {
        self.bytes += b.size();
        self.pending.push(b);
        if self.bytes >= BLOB_BATCH_BYTES {
            self.flush(cx).await?;
        }
        Ok(())
    }

    async fn flush(&mut self, cx: &BuildCx) -> Result<()> {
        let blobs = std::mem::take(&mut self.pending);
        self.bytes = 0;
        let w = store_blobs(cx, &self.bundle, blobs).await?;
        self.written.extend(w);
        Ok(())
    }
}

/// The effective per-shard cap (picket-bundle's planning rule).
fn effective_cap(max: u64, total: u64) -> u64 {
    let reader = picket_bundle::domains::MAX_SHARD_KEYS;
    match max {
        0 if total > reader => reader,
        0 => u64::MAX,
        m => m.min(reader),
    }
}

/// Plans both parts.
async fn plan_parts(cx: &BuildCx, ctx: &mut Ctx) -> Result<()> {
    let mut a = Assembly::default();
    let bundle = ctx.spec.id.clone();
    let fresh = ctx.mode == Mode::Fresh;
    let prev_rows = {
        let b = bundle.clone();
        cx.db
            .read(move |c| Ok::<_, anyhow::Error>(store::shard_rows(c, &b)?))
            .await?
    };
    // A base's age is counted on the build's own clock, the one that stamped its `created_at`
    // (a pinned build time in tests, the time of the build otherwise): measured against another
    // clock, every base of a build stamped with a fixed time turns old on a calendar date.
    let now = crate::util::parse_ts(&ctx.now).unwrap_or_else(|| cx.clock.now());
    let oldest = crate::util::ts(&(now - jiff::SignedDuration::from_hours(24 * (MAX_BASE_AGE_DAYS))));
    // One dated ahead wouldn't age until that date.
    let newest = crate::util::ts(&cx.clock.wrong_after());
    let in_date = oldest.as_str()..=newest.as_str();
    for part in [Part::Hot, Part::Cold] {
        let Some(pp) = plan_part(cx, ctx, part, &prev_rows, &in_date).await? else {
            continue;
        };
        match part {
            Part::Hot => a.hot = Some(pp),
            Part::Cold => a.cold = Some(pp),
        }
    }
    // One warning for both parts, whose shards are numbered apart.
    let over = |p: &Option<PartPlan>| p.as_ref().map(|p| p.cant_split.clone()).unwrap_or_default();
    let (hot, cold) = (over(&a.hot), over(&a.cold));
    let (k, s) = super::guard::aggregate(
        &bundle,
        "cant_split",
        !(hot.is_empty() && cold.is_empty()),
        format!(
            "Bundle {}: a shard holds more than max_shard_keys and can't split again",
            names::bundle(&bundle)
        ),
        json!({"hot_shards": hot, "cold_shards": cold}),
    );
    ctx.findings.condition(k, s);
    let prev_ip_rows = {
        let b = bundle.clone();
        cx.db
            .read(move |c| Ok::<_, anyhow::Error>(store::ip_shard_rows(c, &b)?))
            .await?
    };
    let prev_head = ctx.prev.as_ref().filter(|_| !fresh).map(|p| p.head.clone());
    // A full build over a damaged key set still numbers its parts after the head edges hold, so
    // every part reads to them as a new one.
    a.seq = ctx
        .prev
        .as_ref()
        .map_or(1, |p| max_seq(&p.head).saturating_add(1));
    let ip = ctx.ips.clone().unwrap_or_default();
    plan_ip_bases(&mut a, &ip, prev_head.as_ref(), &prev_ip_rows, &in_date);
    plan_requested_compaction(&mut a, &ctx.request.compact, &ip, prev_head.as_ref());
    a.prev_rows = prev_rows;
    a.prev_ip_rows = prev_ip_rows;
    // The overlay budget of the edges that carry the bundle (bundles.md §5).
    if !fresh {
        overlay_compaction(cx, ctx, &mut a, prev_head.as_ref()).await?;
        hot_limit_compaction(cx, ctx, &mut a).await?;
        if let Some(head) = &prev_head {
            head_compaction(&mut a, &ip, head, max_head_deltas(&ctx.runs));
            age_compaction(&mut a, &ip, head, now);
        }
    }
    queue_tasks(&mut a);
    if !fresh {
        prefetch_bases(cx, &bundle, &a).await?;
    }
    ctx.assembly = Some(a);
    Ok(())
}

/// The plan of one part, or none (no cold part, or none any more: its shards leave the head).
async fn plan_part(
    cx: &BuildCx,
    ctx: &mut Ctx,
    part: Part,
    prev_rows: &HashMap<(Part, u32), ShardRow>,
    in_date: &InDate<'_>,
) -> Result<Option<PartPlan>> {
    let bundle = ctx.spec.id.clone();
    let max = ctx.spec.max_shard_keys;
    let fresh = ctx.mode == Mode::Fresh;
    // A fresh build plans from the previous head's directory and counter too (#153 step 0):
    // `ctx` holds those of the head the build plans from, else one shard numbered 0 and the
    // counter at 1.
    let (old_dir, next0) = match part {
        Part::Hot => (ctx.hot_dir.clone(), ctx.next_shard),
        Part::Cold => match &ctx.cold_dir {
            Some(d) => (d.clone(), ctx.next_cold_shard),
            None => return Ok(None),
        },
    };
    // Counts per shard after the build, and the detailed histogram of over-cap shards.
    let counted = {
        let (b, keyset, rows, od) = (
            bundle.clone(),
            cx.keys.clone(),
            prev_rows.clone(),
            old_dir.clone(),
        );
        cx.db
            .read(move |c| count_part(&keyset.build(c, &b, fresh), part, fresh, &rows, &od, max))
            .await?
    };
    let total: u64 = counted.hist.0.iter().sum();
    if part == Part::Cold && total == 0 {
        return Ok(None);
    }
    let p = plan(&old_dir, &counted.hist, max, next0).map_err(|e| anyhow!("shard plan: {e}"))?;
    let mut pp = PartPlan {
        part,
        dir: p.dir.clone(),
        next: p.next,
        bases: BTreeMap::new(),
        deltas: BTreeSet::new(),
        counts: BTreeMap::new(),
        cant_split: p.cant_split.clone(),
        renumber: Vec::new(),
    };
    for e in p.dir.entries() {
        pp.counts.insert(e.shard, counted.hist.count(e));
    }
    // Planned numbers stay below the provisional ones in every mode, so a later fresh build
    // can stage under them (renumbering a range would take rows already moved).
    if p.dir.max_shard() >= PROVISIONAL {
        bail!("{} shard numbers are exhausted", part_text(part));
    }
    if fresh {
        renumber_fresh(cx, &bundle, part, &p.dir).await?;
        for e in p.dir.entries() {
            pp.bases.insert(e.shard, vec![e.shard]);
        }
    } else {
        reshard_bases(&mut pp, &p, &old_dir);
        let prev_head = ctx.prev.as_ref().map(|p| &p.head);
        let seen = Seen {
            part,
            prev_head,
            prev_rows,
            counted: &counted,
            in_date,
        };
        shard_actions(&mut pp, &p.dir, &seen);
        new_cold_bases(&mut pp, &p.dir, part, prev_head);
    }
    Ok(Some(pp))
}

/// A part's key counts after the build ([`count_part`]).
struct Counted {
    /// The detailed histogram: over-cap shards in detail, the others at their first index.
    hist: Histogram,
    /// Shards the build writes.
    touched: BTreeSet<u32>,
    /// The ops each shard's delta would hold.
    ops: BTreeMap<u32, u64>,
}

/// Counts `part`'s keys per shard after the build `build` stages, over the previous rows
/// `prev_rows` and directory `old_dir`.
fn count_part(
    build: &impl BuildKeys,
    part: Part,
    fresh: bool,
    prev_rows: &HashMap<(Part, u32), ShardRow>,
    old_dir: &ShardDir,
    max: u64,
) -> Result<Counted> {
    let mut hist = Histogram::default();
    if fresh {
        for (s, n) in build.staged_counts(part)? {
            let idx = crate::util::nonneg_usize((s - i64::from(PROVISIONAL)).clamp(0, 255));
            if let Some(h) = hist.0.get_mut(idx) {
                *h = h.saturating_add(crate::util::nonneg(n));
            }
        }
        return Ok(Counted {
            hist,
            touched: BTreeSet::new(),
            ops: BTreeMap::new(),
        });
    }
    let (counts, touched, ops) = shard_counts(build, part, prev_rows, old_dir)?;
    let total: i64 = counts.values().copied().map(|v| v.max(0)).sum();
    let cap = effective_cap(max, crate::util::nonneg(total));
    // Totals at each shard's first index; over-cap shards in detail, all of them in one pass
    // over the head.
    let mut over: Vec<u32> = Vec::new();
    for e in old_dir.entries() {
        let n = crate::util::nonneg(counts.get(&e.shard).copied().unwrap_or(0));
        if n > cap {
            over.push(e.shard);
        } else if let Some((lo, _)) = e.index_range()
            && let Some(h) = hist.0.get_mut(lo)
        {
            *h = h.saturating_add(n);
        }
    }
    build.shard_hashes(part, &over, &mut |_, h| {
        hist.add(h);
    })?;
    Ok(Counted { hist, touched, ops })
}

/// The previous counts per shard of `old_dir` with the build's changes, the shards it writes, and
/// the ops each shard's delta would hold.
#[expect(clippy::type_complexity, reason = "three maps, named where they are used")]
fn shard_counts(
    build: &impl BuildKeys,
    part: Part,
    prev_rows: &HashMap<(Part, u32), ShardRow>,
    old_dir: &ShardDir,
) -> Result<(BTreeMap<u32, i64>, BTreeSet<u32>, BTreeMap<u32, u64>)> {
    let pt = part_text(part);
    let mut counts: BTreeMap<u32, i64> = BTreeMap::new();
    let mut touched: BTreeSet<u32> = BTreeSet::new();
    let mut ops: BTreeMap<u32, u64> = BTreeMap::new();
    for ((p, s), row) in prev_rows {
        if part_text(*p) == pt && old_dir.entry(*s).is_some() {
            counts.insert(*s, crate::util::sat_i64(row.keys));
        }
    }
    for e in old_dir.entries() {
        counts.entry(e.shard).or_insert(0);
    }
    let by_shard = build.op_counts(part)?;
    for (s, n) in by_shard.written {
        *ops.entry(s).or_default() += crate::util::nonneg(n);
        touched.insert(s);
    }
    for (s, n) in by_shard.added {
        *counts.entry(s).or_default() += n;
    }
    for (s, n) in by_shard.moved_in {
        *counts.entry(s).or_default() += n;
    }
    for (s, n) in by_shard.left {
        *counts.entry(s).or_default() -= n;
        *ops.entry(s).or_default() += crate::util::nonneg(n);
        touched.insert(s);
    }
    Ok((counts, touched, ops))
}

/// A fresh build's rows move from provisional numbers to the shards of `dir` (every shard is
/// new).
async fn renumber_fresh(cx: &BuildCx, bundle: &str, part: Part, dir: &ShardDir) -> Result<()> {
    let entries: Vec<ShardEntry> = dir.entries().to_vec();
    let b = bundle.to_string();
    let keyset = cx.keys.clone();
    // Only the build's work files are written: this holds no writer of `core.db`.
    cx.db
        .read(move |c| {
            let build = keyset.build(c, &b, true);
            for e in &entries {
                if let Some((lo, hi)) = e.index_range() {
                    build.renumber_staged(
                        part,
                        i64::from(PROVISIONAL) + crate::util::sat_i64(lo),
                        i64::from(PROVISIONAL) + crate::util::sat_i64(hi),
                        e.shard,
                    )?;
                }
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
}

/// The new shards of plan `p` (those any step made) get a base from the old shards of `old_dir`
/// whose ranges overlap them; old shards `p` no longer has are renumbered.
fn reshard_bases(pp: &mut PartPlan, p: &picket_bundle::shard_dir::Plan, old_dir: &ShardDir) {
    let resharded: BTreeSet<u32> = p
        .steps
        .iter()
        .flat_map(|step| step.remove.iter().copied())
        .collect();
    // Old shards whose rows move: those any step removed (ultimately).
    let old_shards: BTreeSet<u32> = old_dir.entries().iter().map(|e| e.shard).collect();
    for e in p.dir.entries() {
        if old_shards.contains(&e.shard) && !resharded.contains(&e.shard) {
            continue;
        }
        // A new shard: its sources are the old shards whose ranges overlap it.
        let (lo, hi) = e.index_range().unwrap_or((0, 0));
        let src: Vec<u32> = old_dir
            .entries()
            .iter()
            .filter(|o| o.index_range().is_some_and(|(a, b)| a < hi && lo < b))
            .map(|o| o.shard)
            .collect();
        pp.bases.insert(e.shard, src);
    }
    pp.renumber = old_shards
        .iter()
        .copied()
        .filter(|s| p.dir.entry(*s).is_none())
        .collect();
}

/// What a shard's base or delta is decided from ([`shard_actions`]).
struct Seen<'a> {
    part: Part,
    prev_head: Option<&'a Head>,
    prev_rows: &'a HashMap<(Part, u32), ShardRow>,
    counted: &'a Counted,
    /// Bases created before this are rebuilt (the age backstop).
    in_date: &'a InDate<'a>,
}

/// Whether the previous head has a reference for shard `s` of `part`.
fn has_ref(head: Option<&Head>, part: Part, s: u32) -> bool {
    head.is_some_and(|h| match part {
        Part::Hot => h.shard(s).is_some(),
        Part::Cold => h.cold_shard(s).is_some(),
    })
}

/// The stored creation times of the bases that aren't rebuilt for their age.
type InDate<'a> = std::ops::RangeInclusive<&'a str>;

/// Whether a stored base creation timestamp is non-empty and out of date: past the age backstop, or
/// ahead of any time it can have been made at ([`crate::clock::Clock::wrong_after`]).
fn is_old_base(created_at: &str, in_date: &InDate<'_>) -> bool {
    !created_at.is_empty() && !in_date.contains(&created_at)
}

/// Each shard of `dir` without a base yet: nothing when untouched and no backstop applies
/// (bundles.md §5), else a base when its chain or overlay would pass a bound, else a delta.
fn shard_actions(pp: &mut PartPlan, dir: &ShardDir, seen: &Seen<'_>) {
    let shards: Vec<u32> = dir.entries().iter().map(|e| e.shard).collect();
    for s in &shards {
        if pp.bases.contains_key(s) {
            continue;
        }
        let row = seen.prev_rows.get(&(seen.part, *s)).cloned().unwrap_or_default();
        let ops = seen.counted.ops.get(s).copied().unwrap_or(0);
        let old_base = is_old_base(&row.created_at, seen.in_date);
        if !seen.counted.touched.contains(s) && !old_base && row.deltas < MAX_CHAIN_DELTAS {
            continue;
        }
        let compact = !has_ref(seen.prev_head, seen.part, *s)
            || row.deltas.saturating_add(1) > MAX_CHAIN_DELTAS
            || ops > picket_bundle::delta::MAX_OPS as u64
            || row.overlay_entries.saturating_add(ops) > picket_bundle::overlay::MAX_OVERLAY_ENTRIES as u64
            || old_base;
        if compact {
            pp.bases.insert(*s, vec![*s]);
        } else {
            pp.deltas.insert(*s);
        }
    }
}

/// Shards of `dir` the previous head has no reference for (a fresh cold part) get a base.
fn new_cold_bases(pp: &mut PartPlan, dir: &ShardDir, part: Part, prev_head: Option<&Head>) {
    for e in dir.entries() {
        if !has_ref(prev_head, part, e.shard) && !pp.bases.contains_key(&e.shard) {
            pp.bases.insert(e.shard, vec![e.shard]);
            pp.deltas.remove(&e.shard);
        }
    }
}

/// Whether a changed IP shard needs a fresh base instead of a delta (bundles.md §5).
fn ip_change_needs_base(has_prev: bool, row: &IpShardRow, ops: u64, in_date: &InDate<'_>) -> bool {
    !has_prev
        || row.deltas.saturating_add(1) > MAX_CHAIN_DELTAS
        || ops > picket_bundle::delta::MAX_OPS as u64
        || row.overlay_entries.saturating_add(ops) > picket_bundle::overlay::MAX_OVERLAY_ENTRIES as u64
        || is_old_base(&row.created_at, in_date)
}

/// IP shards: a changed shard without a previous chain or past a backstop, and any untouched live
/// shard past the base-age or chain-length backstop, gets a base (bundles.md §5).
fn plan_ip_bases(
    a: &mut Assembly,
    ip: &IpOutcome,
    prev_head: Option<&Head>,
    prev_ip_rows: &BTreeMap<IpShardId, IpShardRow>,
    in_date: &InDate<'_>,
) {
    for (id, runs) in &ip.changed {
        if *runs == 0 {
            continue;
        }
        let has_prev = prev_head.is_some_and(|h| h.ip_shards.iter().any(|r| r.ip_shard == *id));
        let row = prev_ip_rows.get(id).cloned().unwrap_or_default();
        let ops = ip.ops.get(id).copied().unwrap_or(0);
        if ip_change_needs_base(has_prev, &row, ops, in_date) {
            a.ip_bases.insert(*id);
        }
    }
    let Some(head) = prev_head else {
        return;
    };
    for r in &head.ip_shards {
        let id = r.ip_shard;
        if ip.changed.contains_key(&id) {
            continue;
        }
        let row = prev_ip_rows.get(&id).cloned().unwrap_or_default();
        if is_old_base(&row.created_at, in_date) || row.deltas >= MAX_CHAIN_DELTAS {
            a.ip_bases.insert(id);
        }
    }
}

/// Parts another bundle's build asked this one to rebuild (the overlay budget,
/// [`overlay_compaction`]).
fn plan_requested_compaction(
    a: &mut Assembly,
    compact: &BTreeSet<String>,
    ip: &IpOutcome,
    prev_head: Option<&Head>,
) {
    for target in compact {
        match parse_part_id(target) {
            Some(PartId::Shard(part, s)) => {
                let pp = match part {
                    Part::Hot => a.hot.as_mut(),
                    Part::Cold => a.cold.as_mut(),
                };
                if let Some(pp) = pp
                    && pp.dir.entry(s).is_some()
                    && !pp.bases.contains_key(&s)
                {
                    pp.deltas.remove(&s);
                    pp.bases.insert(s, vec![s]);
                }
            }
            Some(PartId::Ip(id)) => {
                let live = prev_head.is_some_and(|h| h.ip_shards.iter().any(|r| r.ip_shard == id))
                    && ip.changed.get(&id).is_none_or(|r| *r > 0);
                if live {
                    a.ip_bases.insert(id);
                }
            }
            None => {}
        }
    }
}

/// The base and delta steps, in the parts' order.
fn queue_tasks(a: &mut Assembly) {
    for pp in [a.hot.as_ref(), a.cold.as_ref()].into_iter().flatten() {
        for s in pp.bases.keys() {
            a.tasks.push((pp.part, *s));
        }
        for s in &pp.deltas {
            if !pp.bases.contains_key(s) {
                a.delta_tasks.push((pp.part, *s));
            }
        }
    }
}

/// The keys every base reads, in one pass over the head and the ops per part rather than one per
/// base (decision 0060 §8). Skip prefetching when a part has only one base task (single direct walk,
/// zero spool disk).
async fn prefetch_bases(cx: &BuildCx, bundle: &str, a: &Assembly) -> Result<()> {
    let wanted: Vec<(Part, Vec<u32>)> = [a.hot.as_ref(), a.cold.as_ref()]
        .into_iter()
        .flatten()
        .filter(|pp| pp.bases.len() >= 2)
        .map(|pp| {
            let src: BTreeSet<u32> = pp.bases.values().flatten().copied().collect();
            (pp.part, src.into_iter().collect())
        })
        .filter(|(_, src): &(Part, Vec<u32>)| !src.is_empty())
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let (b, keyset) = (bundle.to_string(), cx.keys.clone());
    cx.db
        .read(move |c| {
            let build = keyset.build(c, &b, false);
            for (part, src) in &wanted {
                build.prefetch_bases(*part, src)?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
}

/// A part of a bundle as overlay compaction names it: `hot/<shard>`, `cold/<shard>` or
/// `ip/<ip shard>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PartId {
    Shard(Part, u32),
    Ip(IpShardId),
}

pub fn part_id(p: &PartId) -> String {
    match p {
        PartId::Shard(part, s) => format!("{}/{s}", part_text(*part)),
        PartId::Ip(id) => format!("ip/{id}"),
    }
}

pub fn parse_part_id(s: &str) -> Option<PartId> {
    let (kind, rest) = s.split_once('/')?;
    match kind {
        "hot" | "cold" => Some(PartId::Shard(parse_part(kind)?, rest.parse().ok()?)),
        "ip" => rest.parse().ok().map(PartId::Ip),
        _ => None,
    }
}

/// Keeps the hot part within `hot_max_mib` while its names fit: a changed name takes far more in an
/// overlay than in a base, and one that left still takes its bytes of the base. The shards that would
/// save most are rebuilt first, until the rest fits. Names that leave no room for changes are a
/// re-rank's to move, unless all that are left are always hot. While the bases hold too few names to
/// tell what one takes, every changed shard is rebuilt.
async fn hot_limit_compaction(cx: &BuildCx, ctx: &Ctx, a: &mut Assembly) -> Result<()> {
    let Some(mib) = ctx.spec.hot_max_mib else {
        return Ok(());
    };
    let Some(pp) = a.hot.as_mut().filter(|_| ctx.spec.cold_capable()) else {
        return Ok(());
    };
    let (b, keyset) = (ctx.spec.id.clone(), cx.keys.clone());
    let (cost, ops) = cx
        .db
        .read(move |c| {
            let ops = keyset.build(c, &b, false).touched()?;
            Ok::<_, anyhow::Error>((store::hot_cost(c, &b)?, ops))
        })
        .await?;
    let (mut names, mut total, mut spare) = (0u64, 0u64, Vec::new());
    for e in pp.dir.entries() {
        let mut row = a
            .prev_rows
            .get(&(Part::Hot, e.shard))
            .cloned()
            .unwrap_or_default();
        let keys = pp.counts.get(&e.shard).copied().unwrap_or(row.keys);
        names = names.saturating_add(keys);
        // By the shard's own names, unless most are new.
        let own = HotCost::of_shard(row.mem_bytes, row.base_keys, keys);
        let rebuilt = own.unwrap_or(cost).bytes_of(keys);
        if pp.bases.contains_key(&e.shard) {
            total = total.saturating_add(rebuilt);
            continue;
        }
        if let Some(growth) = ops.get(&(Part::Hot, e.shard)) {
            row.overlay_entries = row.overlay_entries.saturating_add(growth.entries);
            row.overlay_key_bytes = row.overlay_key_bytes.saturating_add(growth.key_bytes);
        }
        let bytes = row.mem_bytes.saturating_add(row.overlay_bytes());
        total = total.saturating_add(bytes);
        spare.push((bytes.saturating_sub(rebuilt), e.shard));
    }
    let limit = super::tier::limit_bytes(mib);
    let cut = ctx.state.tier.as_ref();
    // This build moves names by new cutoffs: what they took is counted in the cost still.
    let ranked = cut.is_some_and(|t| t.left.is_none());
    let most = if cut.is_some_and(|t| t.last_hot.is_none()) {
        cost.names_in(limit)
    } else {
        cost.for_rank(cut, &ctx.spec).budget(mib).all
    };
    let limit = if !cost.tells() && names >= HotCost::TELLING {
        0
    } else if names > most && !ranked {
        return Ok(());
    } else {
        limit
    };
    spare.sort_unstable_by(|x, y| y.cmp(x));
    for (bytes, s) in spare {
        if total <= limit || bytes == 0 {
            break;
        }
        pp.deltas.remove(&s);
        pp.bases.insert(s, vec![s]);
        total = total.saturating_sub(bytes);
    }
    Ok(())
}

/// Gives a part that would keep its base a new one in this build.
fn rebuild_part(a: &mut Assembly, id: &PartId) {
    let (pp, s) = match id {
        PartId::Shard(Part::Hot, s) => (a.hot.as_mut(), *s),
        PartId::Shard(Part::Cold, s) => (a.cold.as_mut(), *s),
        PartId::Ip(id) => {
            a.ip_bases.insert(*id);
            return;
        }
    };
    if let Some(pp) = pp {
        pp.deltas.remove(&s);
        pp.bases.insert(s, vec![s]);
    }
}

/// How many delta references a head naming the feed runs `runs` may hold: at that many it is still
/// within the size a reader accepts.
fn max_head_deltas(runs: &super::spec::Runs) -> u64 {
    let rest = HEAD_REST_BYTES + super::spec::runs_json(runs).len();
    (MAX_HEAD_BYTES.saturating_sub(rest) / DELTA_REF_BYTES) as u64
}

/// Keeps the head within `max` delta references ([`max_head_deltas`]). A chain's own limit doesn't:
/// a head has up to 769 parts (256 hot, 256 cold and 257 address shards). The longest chains are
/// rebuilt first, the smaller part of two as long, and no more of them than needed.
///
/// Chains that grow together would also reach their own limit together, and all be rebuilt in one
/// build. So the longest one is rebuilt early when the chains no longer leave room to take them one
/// per build: one as long as [`MAX_CHAIN_DELTAS`], one a delta shorter, and so on.
fn head_compaction(a: &mut Assembly, ip: &IpOutcome, prev_head: &Head, max: u64) {
    let mut kept = kept_bases(a, ip, prev_head);
    let mut total = kept.iter().fold(0u64, |n, k| n.saturating_add(k.deltas));
    kept.sort_by_key(|k| (std::cmp::Reverse(k.deltas), k.size));
    let due = (0u64..)
        .zip(&kept)
        .map(|(i, k)| k.deltas.saturating_add(i).saturating_sub(MAX_CHAIN_DELTAS))
        .max()
        .unwrap_or(0);
    for (i, k) in (0u64..).zip(kept) {
        if total <= max && i >= due {
            break;
        }
        rebuild_part(a, &k.id);
        total = total.saturating_sub(k.deltas);
    }
}

/// Spreads the rebuilds by age. Bases made in one build would all pass [`MAX_BASE_AGE_DAYS`] in one
/// build too, which would write every name again and have each edge download the parts that changed
/// since. A base made for any other reason counts by its new age. The hot, cold and address parts each
/// have their own turns, since a part of names costs far more than one of a few addresses.
fn age_compaction(a: &mut Assembly, ip: &IpOutcome, prev_head: &Head, now: jiff::Timestamp) {
    let new = |pp: &Option<PartPlan>| pp.as_ref().map_or(0, |pp| pp.bases.len());
    // The new head's hot, cold and address parts: those with a new base, then the others.
    let mut parts = [new(&a.hot), new(&a.cold), a.ip_bases.len()];
    let mut kinds: [Vec<(i64, PartId)>; 3] = Default::default();
    for k in kept_bases(a, ip, prev_head) {
        let kind = match k.id {
            PartId::Shard(Part::Hot, _) => 0,
            PartId::Shard(Part::Cold, _) => 1,
            PartId::Ip(_) => 2,
        };
        parts[kind] += 1;
        if let Some(made) = crate::util::parse_ts(&k.created_at) {
            kinds[kind].push((now.duration_since(made).as_secs(), k.id));
        }
    }
    for (mut kept, parts) in kinds.into_iter().zip(parts) {
        kept.sort_by_key(|(age, _)| std::cmp::Reverse(*age));
        let ages: Vec<i64> = kept.iter().map(|(age, _)| *age).collect();
        for (_, id) in kept.iter().take(aged_bases(&ages, parts)) {
            rebuild_part(a, id);
        }
    }
}

/// How many of the oldest bases to rebuild now, by their ages in seconds, oldest first. The others of
/// the `parts` parts of their kind get a new base anyway. The oldest may
/// be [`AGED_DAYS`] old, the next one an even share of [`AGE_SPREAD_DAYS`] less, and so on. When one is
/// past that, those that would be within a day are rebuilt too: building a base reads every name of the
/// bundle, and one pass serves several, so the next pass is a day away however many builds there are.
fn aged_bases(ages: &[i64], parts: usize) -> usize {
    const DAY: i64 = 24 * 3600;
    let share = (AGE_SPREAD_DAYS * DAY / crate::util::sat_i64(parts).max(1)).max(1);
    // Once the `n` oldest are new, each of the others may be `n` shares older than before.
    let due_after = |wait: i64| {
        let due = (0i64..).zip(ages).map(|(i, age)| {
            let over = age.saturating_add(wait + i * share) - AGED_DAYS * DAY;
            ((over.max(0) + share - 1) / share).min(i + 1)
        });
        crate::util::nonneg_usize(due.max().unwrap_or(0))
    };
    if due_after(0) == 0 { 0 } else { due_after(DAY) }
}

/// A part that keeps its base in this build.
struct KeptBase {
    id: PartId,
    /// The deltas its chain has after the build.
    deltas: u64,
    /// Its names or address runs.
    size: u64,
    /// When its base was made.
    created_at: String,
}

/// The parts of the new head that keep their base, by the plan so far.
fn kept_bases(a: &Assembly, ip: &IpOutcome, prev_head: &Head) -> Vec<KeptBase> {
    let mut kept = Vec::new();
    for pp in [a.hot.as_ref(), a.cold.as_ref()].into_iter().flatten() {
        for e in pp
            .dir
            .entries()
            .iter()
            .filter(|e| !pp.bases.contains_key(&e.shard))
        {
            let row = a.prev_rows.get(&(pp.part, e.shard)).cloned().unwrap_or_default();
            kept.push(KeptBase {
                id: PartId::Shard(pp.part, e.shard),
                deltas: row.deltas.saturating_add(u64::from(pp.deltas.contains(&e.shard))),
                size: row.keys,
                created_at: row.created_at,
            });
        }
    }
    for id in prev_head.ip_shards.iter().map(|r| r.ip_shard) {
        let changed = ip.changed.get(&id);
        if a.ip_bases.contains(&id) || changed == Some(&0) {
            continue;
        }
        let row = a.prev_ip_rows.get(&id).cloned().unwrap_or_default();
        kept.push(KeptBase {
            id: PartId::Ip(id),
            deltas: row.deltas.saturating_add(u64::from(changed.is_some())),
            size: row.runs,
            created_at: row.created_at,
        });
    }
    kept
}

/// The head's blob. A head larger than a reader accepts is an error: published, no edge would take it
/// and no later build could start from it.
fn head_blob(head: &Head) -> Result<Blob> {
    let (bytes, _) = head.to_blob();
    if bytes.len() > MAX_HEAD_BYTES {
        bail!(
            "the bundle's head would take {} bytes, more than the {MAX_HEAD_BYTES} an edge accepts",
            bytes.len()
        );
    }
    Ok(Blob::new(bytes))
}

/// Keeps this build's head within the `overlay_budget_mib` of every edge carrying the bundle
/// (bundles.md §5): while the edge's overlays after this build (the other heads its config names,
/// verdict sets as far as core knows them, and this bundle's hot, cold and IP shards after their
/// deltas) would pass its budget, the part with the largest overlay is rebuilt first. A part of
/// this bundle becomes a base in this build; a larger part of another bundle is requested as that
/// bundle's compaction build (a build can only publish its own bundle), and a larger verdict set
/// as a new base of that set (core.md §7), and this build goes on rebuilding its own parts until
/// the edge fits, so it never publishes a head that pushes an edge past its budget. With every
/// part of this bundle rebuilt it adds no overlay at all.
async fn overlay_compaction(
    cx: &BuildCx,
    ctx: &mut Ctx,
    a: &mut Assembly,
    prev_head: Option<&Head>,
) -> Result<()> {
    let edges = super::budget::overlay_edges(cx, &ctx.spec.id).await?;
    if edges.is_empty() {
        return Ok(());
    }
    // Keys each shard's delta would touch (an upper bound of its overlay growth).
    let b = ctx.spec.id.clone();
    let keyset = cx.keys.clone();
    let fresh = ctx.mode == Mode::Fresh;
    let ops = cx.db.read(move |c| keyset.build(c, &b, fresh).touched()).await?;
    // This bundle's parts and their overlays after the build.
    let ip = ctx.ips.clone().unwrap_or_default();
    let mut mine: BTreeMap<String, u64> = BTreeMap::new();
    for pp in [a.hot.as_ref(), a.cold.as_ref()].into_iter().flatten() {
        for e in pp.dir.entries() {
            if pp.bases.contains_key(&e.shard) {
                continue;
            }
            let mut row = a.prev_rows.get(&(pp.part, e.shard)).cloned().unwrap_or_default();
            if pp.deltas.contains(&e.shard)
                && let Some(growth) = ops.get(&(pp.part, e.shard))
            {
                row.overlay_entries = row.overlay_entries.saturating_add(growth.entries);
                row.overlay_key_bytes = row.overlay_key_bytes.saturating_add(growth.key_bytes);
            }
            let bytes = row.overlay_bytes();
            if bytes > 0 {
                mine.insert(part_id(&PartId::Shard(pp.part, e.shard)), bytes);
            }
        }
    }
    for r in prev_head.map(|h| h.ip_shards.as_slice()).unwrap_or_default() {
        let id = r.ip_shard;
        if a.ip_bases.contains(&id) || ip.changed.get(&id).is_some_and(|runs| *runs == 0) {
            continue;
        }
        let mut row = a.prev_ip_rows.get(&id).cloned().unwrap_or_default();
        let grow = ip.ops.get(&id).copied().unwrap_or(0);
        row.overlay_entries = row.overlay_entries.saturating_add(grow);
        let bytes = row.overlay_bytes(id);
        if bytes > 0 {
            mine.insert(part_id(&PartId::Ip(id)), bytes);
        }
    }
    // The tightest edge first.
    let mut edges = edges;
    edges.sort_by_key(|e| {
        e.budget.saturating_sub(
            e.fixed + e.parts.iter().map(|p| p.2).sum::<u64>() + e.sets.iter().map(|s| s.1).sum::<u64>(),
        )
    });
    for e in &edges {
        let others: u64 =
            e.fixed + e.parts.iter().map(|p| p.2).sum::<u64>() + e.sets.iter().map(|s| s.1).sum::<u64>();
        let mut total = others + mine.values().sum::<u64>();
        if total <= e.budget {
            continue;
        }
        // Largest overlay first, this bundle's and the other bundles' parts and the verdict sets
        // alike (a set's owner is `None` with an empty part id: its provider is the part).
        let mut cands: Vec<(u64, Option<String>, String)> =
            mine.iter().map(|(p, b)| (*b, None, p.clone())).collect();
        cands.extend(e.parts.iter().map(|(b, p, n)| (*n, Some(b.clone()), p.clone())));
        let sets: BTreeMap<String, u64> = e.sets.iter().cloned().collect();
        cands.extend(e.sets.iter().map(|(p, n)| (*n, Some(String::new()), p.clone())));
        cands.sort_by(|x, y| {
            y.0.cmp(&x.0)
                .then_with(|| x.1.cmp(&y.1))
                .then_with(|| x.2.cmp(&y.2))
        });
        for (bytes, owner, pid) in cands {
            if total <= e.budget {
                break;
            }
            match owner {
                None => {
                    let Some(id) = parse_part_id(&pid) else { continue };
                    rebuild_part(a, &id);
                    mine.remove(&pid);
                    total = total.saturating_sub(bytes);
                }
                Some(other) if other.is_empty() && sets.contains_key(&pid) => {
                    // A verdict set: its publisher rebuilds the base (P2), as for another bundle.
                    if let Some(p) = cx.compiler.publication() {
                        p.compact_verdict_set(&pid);
                    }
                }
                Some(other) => {
                    a.compact_requests.entry(other).or_default().insert(pid);
                }
            }
        }
        if total > e.budget {
            tracing::warn!(bundle = %ctx.spec.id, edge = %e.edge, total, budget = e.budget,
                "the other heads' overlays alone pass the edge's overlay budget; their compaction is requested");
        }
    }
    Ok(())
}

/// Streams one new shard's keys (sorted by reversed name) from the old shards `sources`: the
/// keys those hold after the build ([`BuildKeys::shard_keys`]), routed to `shard` by the new
/// directory.
fn shard_stream(
    build: &impl BuildKeys,
    part: Part,
    shard: u32,
    dir: &ShardDir,
    seed: u64,
    sources: &[u32],
    mut f: impl FnMut(&str, Value) -> Result<()>,
) -> Result<()> {
    build.shard_keys(part, sources, &mut |key, v| {
        if dir.shard_of(KeyHash::of(seed, key.as_bytes())) == shard {
            f(key, Value::from_stored(v))?;
        }
        Ok(())
    })
}

/// Builds one shard's base (bundles.md §2 "Full shard build").
async fn build_base(
    cx: &BuildCx,
    ctx: &Ctx,
    part: Part,
    shard: u32,
    dir: &ShardDir,
    sources: &[u32],
) -> Result<ShardBase> {
    let (bundle, seed, dir, sources) = (ctx.spec.id.clone(), ctx.seed, dir.clone(), sources.to_vec());
    let fresh = ctx.mode == Mode::Fresh;
    let keyset = cx.keys.clone();
    cx.db
        .read(move |c| {
            let build = keyset.build(c, &bundle, fresh);
            let base = match part {
                Part::Hot => {
                    let mut w = HotBaseWriter::new(&bundle, shard, seed);
                    shard_stream(&build, part, shard, &dir, seed, &sources, |k, v| {
                        w.insert(k.as_bytes(), v).map_err(|e| anyhow!("{e}"))
                    })?;
                    w.finish().map_err(|e| anyhow!("hot shard {shard}: {e}"))?
                }
                Part::Cold => {
                    let mut w = ColdBaseWriter::new(&bundle, shard, seed);
                    shard_stream(&build, part, shard, &dir, seed, &sources, |k, v| {
                        w.insert(k.as_bytes(), v).map_err(|e| anyhow!("{e}"))
                    })?;
                    w.finish().map_err(|e| anyhow!("cold shard {shard}: {e}"))?
                }
            };
            Ok::<_, anyhow::Error>(base)
        })
        .await
}

/// A hot or cold shard base's cost and the live overlay of its chain so far (#153 §5.1): the
/// manifest and each delta read from the blob store one at a time.
async fn key_chain_live(cx: &BuildCx, base: &str, deltas: &[DeltaRef]) -> Result<(Cost, KeyLive)> {
    let dd = cx.data_dir.clone();
    let base = base.to_owned();
    let deltas = deltas.to_vec();
    cx.db
        .read(move |c| {
            let manifest =
                crate::blobs::read(c, &dd, &base)?.ok_or_else(|| anyhow!("missing manifest {base}"))?;
            let m = picket_bundle::Manifest::from_bytes(&manifest)
                .map_err(|e| anyhow!("manifest {base}: {e}"))?;
            let cost = picket_bundle::alloc::base_cost(
                manifest.len() as u64,
                m.files.iter().map(|(n, f)| (n.as_str(), f.size)),
            );
            let mut live = KeyLive::default();
            for d in &deltas {
                let id = &d.blake3;
                let b = crate::blobs::read(c, &dd, id)?.ok_or_else(|| anyhow!("missing delta {id}"))?;
                live.add_delta(DeltaInput::listed(&b, d))
                    .map_err(|e| anyhow!("delta {id}: {e}"))?;
            }
            Ok::<_, anyhow::Error>((cost, live))
        })
        .await
}

/// An IP shard base's cost and the live runs of its chain so far (#153 §5.1).
async fn ip_chain_live(cx: &BuildCx, base: &str, deltas: &[DeltaRef]) -> Result<(Cost, RangeLive)> {
    let dd = cx.data_dir.clone();
    let base = base.to_owned();
    let deltas = deltas.to_vec();
    cx.db
        .read(move |c| {
            let bytes =
                crate::blobs::read(c, &dd, &base)?.ok_or_else(|| anyhow!("missing IP base {base}"))?;
            let cost =
                picket_bundle::alloc::ip_base_cost(&bytes).map_err(|e| anyhow!("IP base {base}: {e}"))?;
            drop(bytes);
            let mut live = RangeLive::default();
            for d in &deltas {
                let id = &d.blake3;
                let b = crate::blobs::read(c, &dd, id)?.ok_or_else(|| anyhow!("missing delta {id}"))?;
                live.add_delta(DeltaInput::listed(&b, d))
                    .map_err(|e| anyhow!("delta {id}: {e}"))?;
            }
            Ok::<_, anyhow::Error>((cost, live))
        })
        .await
}

/// Streams a base to storage and retains only the metadata used to assemble the head.
async fn store_shard_base(
    cx: &BuildCx,
    ctx: &mut Ctx,
    part: Part,
    shard: u32,
    sources: &[u32],
) -> Result<()> {
    let a = ctx.assembly.as_ref().ok_or_else(|| anyhow!("no plan"))?;
    let pp = match part {
        Part::Hot => a.hot.as_ref(),
        Part::Cold => a.cold.as_ref(),
    }
    .ok_or_else(|| anyhow!("no plan for the part"))?;
    let base = build_base(cx, ctx, part, shard, &pp.dir, sources).await?;
    // Its files go to the blob store now; only the metadata stays (CP7).
    let mut blobs = vec![base.manifest.clone()];
    blobs.extend(base.files.iter().map(|(_, f)| f.clone()));
    let meta = BaseMeta {
        id: base.id().to_string(),
        checksum: base.checksum,
        keys: base.keys,
        cost: base.cost(),
        files: base
            .files
            .iter()
            .map(|(n, f)| (n.clone(), f.id.clone(), f.size()))
            .collect(),
    };
    drop(base);
    let written = store_blobs(cx, &ctx.spec.id, blobs).await?;
    let a = ctx.assembly.as_mut().ok_or_else(|| anyhow!("no plan"))?;
    a.written.extend(written);
    a.bases.insert((part, shard), meta);
    Ok(())
}

/// One shard's delta (bundles.md §2 step 6): the ops that touch it, against its previous chain.
async fn delta_step(cx: &BuildCx, ctx: &mut Ctx, i: usize) -> Result<()> {
    let bundle = ctx.spec.id.clone();
    let now = ctx.now.clone();
    let prev_head = ctx
        .prev
        .as_ref()
        .filter(|_| ctx.mode != Mode::Fresh)
        .map(|p| &p.head);
    let a = ctx.assembly.as_ref().ok_or_else(|| anyhow!("no plan"))?;
    let Some(&(part, s)) = a.delta_tasks.get(i) else {
        return Ok(());
    };
    let seq = a.seq;
    let Some(mut r) = prev_head.and_then(|h| match part {
        Part::Hot => h.shard(s).cloned(),
        Part::Cold => h.cold_shard(s).cloned(),
    }) else {
        bail!(
            "{} shard {s} has neither a base nor a previous chain",
            part_text(part)
        );
    };
    let mut row = a.prev_rows.get(&(part, s)).cloned().unwrap_or_default();
    let b2 = bundle.clone();
    let keyset = cx.keys.clone();
    let fresh = ctx.mode == Mode::Fresh;
    let changes: Vec<KeyChange> = cx
        .db
        .read(move |c| keyset.build(c, &b2, fresh).shard_changes(part, s))
        .await?;
    let mut delta_bytes = 0;
    if !changes.is_empty() {
        let d = match key_delta(
            &DeltaTarget {
                bundle: &bundle,
                base: &r.base,
                seq,
                prev: r.checksum,
                created_at: &now,
            },
            part_kind(part),
            s,
            &changes,
        ) {
            Ok(d) => d,
            Err(
                picket_bundle::delta::DeltaError::TooLarge | picket_bundle::delta::DeltaError::TooManyOps,
            ) => return store_shard_base(cx, ctx, part, s, &[s]).await,
            Err(e) => return Err(e.into()),
        };
        drop(changes);
        delta_bytes = d.blob.size();
        let listed = d.reference();
        // The live overlay after the chain (#153 §5.1): one entry per key the chain touches,
        // however later deltas overwrite or delete it, so `ram` equals what the edge builds.
        let id = PartId::Shard(part, s);
        let kept = cx.compiler.chains().take(&bundle, &id, &r.base, &r.deltas);
        let (base, mut live) = match kept {
            Some(Chain::Keys(base, live)) => (base, live),
            _ => key_chain_live(cx, &r.base, &r.deltas).await?,
        };
        live.add_delta(DeltaInput::listed(&d.blob.bytes, &listed))
            .map_err(|e| anyhow!("{} shard {s}: {e}", part_text(part)))?;
        r.deltas.push(listed);
        r.seq = seq;
        r.checksum = d.header.new_checksum;
        let cost = picket_bundle::alloc::key_chain_cost(base, &live);
        r.ram = cost.ram;
        r.scratch = cost.scratch;
        row.mem_bytes = base.ram;
        row.deltas += 1;
        row.overlay_entries = live.entries();
        row.overlay_key_bytes = live.key_bytes();
        let chain = Chain::Keys(base, live);
        cx.compiler
            .chains()
            .keep(&bundle, id, &now, &r.base, &r.deltas, chain);
        keep_blob(cx, ctx, d.blob).await?;
    }
    let a = ctx.assembly.as_mut().ok_or_else(|| anyhow!("no plan"))?;
    let pp = match part {
        Part::Hot => a.hot.as_ref(),
        Part::Cold => a.cold.as_ref(),
    };
    row.keys = pp.and_then(|pp| pp.counts.get(&s).copied()).unwrap_or(row.keys);
    a.delta_bytes += delta_bytes;
    a.shard_rows.insert((part, s), row);
    a.delta_refs.insert((part, s), r);
    Ok(())
}

/// One IP shard's base or delta (bundles.md §2 step 4, §5): a changed shard's new runs
/// ([`BuildKeys::new_ip_runs`]), or an unchanged shard's stored runs for a rebuilt base.
async fn ip_step(cx: &BuildCx, ctx: &mut Ctx, i: usize) -> Result<()> {
    let bundle = ctx.spec.id.clone();
    let now = ctx.now.clone();
    let a = ctx.assembly.as_ref().ok_or_else(|| anyhow!("no plan"))?;
    let Some(&(id, changed)) = a.ip_work.get(i) else {
        return Ok(());
    };
    let seq = a.seq;
    let prev_ref = a.ip_refs.get(&id).cloned();
    let row = a.ip_rows.get(&id).cloned().unwrap_or_default();
    let delta = prev_ref.is_some() && !a.ip_bases.contains(&id);
    let b2 = bundle.clone();
    let keyset = cx.keys.clone();
    let fresh = ctx.mode == Mode::Fresh;
    let (runs, old_runs) = cx
        .db
        .read(move |c| {
            let head = keyset.head(c, &b2);
            let runs = if changed {
                keyset.build(c, &b2, fresh).new_ip_runs(id)?
            } else {
                head.ip_runs(id)?
            };
            let old = if delta { head.ip_runs(id)? } else { Vec::new() };
            Ok::<_, anyhow::Error>((runs, old))
        })
        .await?;
    let a = ctx.assembly.as_mut().ok_or_else(|| anyhow!("no plan"))?;
    if runs.is_empty() {
        a.ip_refs.remove(&id);
        a.ip_rows.remove(&id);
        return Ok(());
    }
    let encoded = if let Some(r) = prev_ref.filter(|_| delta) {
        let (dels, ups) = diff_runs(&old_runs, &runs);

        match ip_delta(
            &DeltaTarget {
                bundle: &bundle,
                base: &r.base,
                seq,
                prev: r.checksum,
                created_at: &now,
            },
            id,
            &dels,
            &ups,
        ) {
            Ok(d) => Some((r, d)),
            Err(
                picket_bundle::delta::DeltaError::TooLarge | picket_bundle::delta::DeltaError::TooManyOps,
            ) => None,
            Err(e) => return Err(e.into()),
        }
    } else {
        None
    };
    let blob = match encoded {
        Some((mut r, d)) => {
            a.delta_bytes += d.blob.size();
            let listed = d.reference();
            // The live runs after the chain (#153 §5.1), painted as the edge's stage paints them.
            let part = PartId::Ip(id);
            let kept = cx.compiler.chains().take(&bundle, &part, &r.base, &r.deltas);
            let (base, mut live) = match kept {
                Some(Chain::Runs(base, live)) => (base, live),
                _ => ip_chain_live(cx, &r.base, &r.deltas).await?,
            };
            live.add_delta(DeltaInput::listed(&d.blob.bytes, &listed))
                .map_err(|e| anyhow!("IP shard {id}: {e}"))?;
            r.deltas.push(listed);
            r.seq = seq;
            r.checksum = d.header.new_checksum;
            let cost = picket_bundle::alloc::ip_chain_cost(base, id.is_v4(), &live);
            r.ram = cost.ram;
            r.scratch = cost.scratch;
            let a = ctx.assembly.as_mut().ok_or_else(|| anyhow!("no plan"))?;
            let mut row = row;
            row.runs = runs.len() as u64;
            row.deltas += 1;
            row.mem_bytes = base.ram;
            row.overlay_entries = live.runs();
            let chain = Chain::Runs(base, live);
            cx.compiler
                .chains()
                .keep(&bundle, part, &now, &r.base, &r.deltas, chain);
            a.ip_rows.insert(id, row);
            a.ip_refs.insert(id, r);
            d.blob
        }
        _ => {
            let b = ip_base(id, &runs).map_err(|e| anyhow!("IP shard {id}: {e}"))?;
            let cost = picket_bundle::alloc::ip_base_cost(&b.blob.bytes)
                .map_err(|e| anyhow!("IP shard {id}: {e}"))?;
            a.base_bytes += b.blob.size();
            a.ip_refs.insert(
                id,
                IpShardRef {
                    ip_shard: id,
                    base: b.blob.id.clone(),
                    seq,
                    checksum: b.checksum,
                    deltas: Vec::new(),
                    base_seq: seq,
                    ram: cost.ram,
                    scratch: cost.scratch,
                },
            );
            a.ip_rows.insert(
                id,
                IpShardRow {
                    runs: runs.len() as u64,
                    mem_bytes: cost.ram,
                    overlay_entries: 0,
                    deltas: 0,
                    created_at: now.clone(),
                },
            );
            b.blob
        }
    };
    keep_blob(cx, ctx, blob).await
}

/// Reuse unchanged segments. Building whole automata can take seconds at a
/// large budget, so leave that work to the blocking pool.
async fn segments(cx: &BuildCx, ctx: &mut Ctx) -> Result<()> {
    let bundle = ctx.spec.id.clone();
    let ip = ctx.ips.clone().unwrap_or_default();
    let pats = ctx.patterns.clone().unwrap_or_default();
    let live = live_sets(cx, &bundle, ctx.mode == Mode::Fresh, &ip, &pats).await?;
    let index = new_side_index(cx, ctx, &ip).await?;
    let mut rich = ctx.rich.take().ok_or_else(|| anyhow!("rich builder missing"))?;
    rich.retain_sets(&live);
    let rich_bytes = rich.to_bytes().context("rich.json")?;
    let rich_rules = rich.rule_count();
    let (purpose, seed, budget) = (ctx.spec.rules_action(), ctx.seed, ctx.spec.pattern_budget);
    let (overrides, inputs, index_blob) = tokio::task::spawn_blocking(move || {
        let overrides = picket_bundle::overrides::overrides_of(
            purpose,
            seed,
            &rich,
            index.key_values(),
            &pats.inputs,
            &index.runs,
        )
        .map_err(|e| anyhow!("overrides.bin: {e}"))?;
        Ok::<_, anyhow::Error>((overrides, pats.inputs, Blob::new(index.to_bytes())))
    })
    .await??;
    let rich_cost = picket_bundle::alloc::rich_cost(&rich_bytes).map_err(|e| anyhow!("rich.json: {e}"))?;
    let rich_blob = Blob::new(rich_bytes);
    let reuse = ctx.mode != Mode::Fresh
        && ctx.state.patterns_digest.as_deref() == Some(pats.digest.as_str())
        && ctx.state.patterns_blob.is_some();
    let mut blobs = Vec::new();
    let (patterns_id, patterns_mem, patterns_cost) = if reuse {
        let id = ctx.state.patterns_blob.clone().unwrap_or_default();
        // The previous head's hint when it names the same segment under the same budget; else from
        // its bytes. The reader picks its shortcut index by the budget, so the same bytes can take
        // more or less memory under another one.
        let prev = ctx
            .prev
            .as_ref()
            .filter(|p| p.head.segment(PATTERNS) == Some(id.as_str()) && p.head.pattern_budget == budget)
            .and_then(|p| p.head.segment_hints.get(PATTERNS).copied());
        let cost = match prev {
            Some(h) => Cost {
                ram: h.ram,
                scratch: h.scratch,
            },
            None => {
                let dd = cx.data_dir.clone();
                let id2 = id.clone();
                cx.db
                    .read(move |c| {
                        let bytes = crate::blobs::read(c, &dd, &id2)?
                            .ok_or_else(|| anyhow!("missing patterns.bin {id2}"))?;
                        picket_bundle::alloc::patterns_cost(&bytes, budget)
                            .map_err(|e| anyhow!("patterns.bin: {e}"))
                    })
                    .await?
            }
        };
        (id, ctx.state.patterns_edge_memory, cost)
    } else {
        let (built, cost) = tokio::task::spawn_blocking(move || {
            let built = picket_bundle::patterns::build(&inputs, budget)?;
            let cost = picket_bundle::alloc::patterns_cost(&built.bytes, budget)?;
            Ok::<_, picket_bundle::patterns::PatternsError>((built, cost))
        })
        .await?
        .map_err(|e| anyhow!("patterns.bin: {e}"))?;
        let b = Blob::new(built.bytes);
        let id = b.id.clone();
        blobs.push(b);
        (id, built.edge_memory as u64, cost)
    };
    let rich_meta = (rich_blob.id.clone(), rich_blob.size());
    blobs.push(rich_blob);
    let overrides_entry = match overrides.file {
        Some((b, entry)) => {
            blobs.push(b);
            Some(entry)
        }
        None => None,
    };
    let index_id = index_blob.id.clone();
    blobs.push(index_blob);
    let a = ctx.assembly.as_mut().ok_or_else(|| anyhow!("no plan"))?;
    blobs.append(&mut a.kept);
    let written = store_blobs(cx, &bundle, blobs).await?;
    let a = ctx.assembly.as_mut().ok_or_else(|| anyhow!("no plan"))?;
    a.written.extend(written);
    a.overrides = overrides_entry;
    a.answers_digest = overrides.answers_digest;
    a.has_answers = overrides.has_answers;
    a.override_index = Some(index_id);
    a.rich_rules = rich_rules;
    a.patterns_blob = Some(patterns_id);
    a.patterns_edge_memory = patterns_mem;
    a.rich_blob = Some(rich_meta);
    a.segment_hints = [
        (
            PATTERNS.to_string(),
            Hint {
                ram: patterns_cost.ram,
                scratch: patterns_cost.scratch,
            },
        ),
        (
            RICH.to_string(),
            Hint {
                ram: rich_cost.ram,
                scratch: rich_cost.scratch,
            },
        ),
    ]
    .into_iter()
    .collect();
    Ok(())
}

/// The side index of the new head ([`super::side_index`]): the previous head's (none for a fresh
/// build) with the build's changes among the indexed keys applied, and the indexed runs of the
/// address shards whose runs changed (every shard with runs, for a fresh build).
async fn new_side_index(cx: &BuildCx, ctx: &Ctx, ip: &IpOutcome) -> Result<SideIndex> {
    let fresh = ctx.mode == Mode::Fresh;
    let index = match ctx.prev.as_ref().filter(|_| !fresh) {
        Some(p) => match &p.override_index {
            Some(b) => SideIndex::from_bytes(b)?,
            None => bail!("the previous head has no side index"),
        },
        None => SideIndex::default(),
    };
    let (b, keyset) = (ctx.spec.id.clone(), cx.keys.clone());
    let changed: Vec<IpShardId> = ip.changed.keys().copied().collect();
    cx.db
        .read(move |c| {
            let mut index = index;
            let build = keyset.build(c, &b, fresh);
            index.apply_keys(build.masked_changes(side_index::MASK)?);
            // One shard's runs at a time: those of all can take hundreds of MiB.
            for id in changed {
                index.set_runs(id, &build.new_ip_runs(id)?);
            }
            Ok::<_, anyhow::Error>(index)
        })
        .await
}

/// The head, every blob it names, and the sizes on the edge.
async fn finish(cx: &BuildCx, ctx: &mut Ctx) -> Result<()> {
    let bundle = ctx.spec.id.clone();
    let mut a = ctx.assembly.take().ok_or_else(|| anyhow!("no plan"))?;
    let prev_head = ctx
        .prev
        .as_ref()
        .filter(|_| ctx.mode != Mode::Fresh)
        .map(|p| p.head.clone());
    let seq = a.seq;
    let now = ctx.now.clone();
    let mut sink = BlobSink::new(&bundle);
    let shard_refs = shard_refs(&mut a, prev_head.as_ref(), seq, &now)?;
    let ip_refs = std::mem::take(&mut a.ip_refs);
    let patterns_id = a.patterns_blob.clone().unwrap_or_default();
    let (rich_id, _) = a.rich_blob.clone().ok_or_else(|| anyhow!("no rich.json"))?;
    let pats = ctx.patterns.clone().unwrap_or_default();
    // Two versions can hold the same and differ in which feed's rule was left out. With nothing ignored the head
    // is what it would be without an ignore bundle.
    let ignores = !super::ignore::at(&cx.entries, &ctx.spec.ignores, &ctx.runs)?.is_empty();
    // The head.
    let hot = a.hot.clone().ok_or_else(|| anyhow!("no hot part"))?;
    let cold = a.cold.clone();
    let head = Head {
        bundle: bundle.clone(),
        format: FORMAT,
        hash_seed: ctx.seed,
        shard_dir: hot.dir.entries().to_vec(),
        shards: hot
            .dir
            .entries()
            .iter()
            .filter_map(|e| shard_refs.get(&(Part::Hot, e.shard)).cloned())
            .collect(),
        cold_shard_dir: cold
            .as_ref()
            .map(|c| c.dir.entries().to_vec())
            .unwrap_or_default(),
        cold_shards: cold
            .as_ref()
            .map(|c| {
                c.dir
                    .entries()
                    .iter()
                    .filter_map(|e| shard_refs.get(&(Part::Cold, e.shard)).cloned())
                    .collect()
            })
            .unwrap_or_default(),
        ip_shards: ip_refs.values().cloned().collect(),
        segments: [
            (PATTERNS.to_string(), patterns_id.clone()),
            (RICH.to_string(), rich_id.clone()),
        ]
        .into_iter()
        .collect(),
        pattern_budget: ctx.spec.pattern_budget,
        segment_hints: a.segment_hints.clone(),
        ip_pattern_classes: pats.classes.clone(),
        feed_runs: ctx
            .runs
            .iter()
            .filter(|(f, _)| ignores || ctx.spec.member(f).is_some())
            .map(|(f, r)| (f.clone(), u64::try_from(*r).unwrap_or(0)))
            .collect(),
        issued_at: now.clone(),
        purpose: ctx.spec.rules_action(),
        max_shard_keys: ctx.spec.max_shard_keys,
        next_shard: hot.next,
        // A cold shard number is used only by a cold part: without one, the counter of the head
        // the build planned from stands (numbers are never reused), so a rebuild of identical
        // inputs and feed runs gives the previous head back.
        next_cold_shard: match &cold {
            Some(c) => c.next.max(ctx.next_cold_shard),
            None => ctx.kept_cold_shard,
        },
        overrides: a.overrides.clone(),
        answers_digest: a.answers_digest.clone(),
        has_answers: a.has_answers,
    };
    // Nothing changed but the time: the previous head stands (no new version to publish).
    let head = match &prev_head {
        Some(p) if same_but_time(p, &head) => p.clone(),
        _ => head,
    };
    let head_blob = head_blob(&head)?;
    // Every blob the head names (unchanged bases' files from their manifests).
    let (mut named, manifests) = named_blobs(&a, &head, &head_blob.id, patterns_id, rich_id);
    named.extend(manifest_files(cx, manifests).await?);
    (a.edge_mem_bytes, a.overlay_bytes) = edge_sizes(&head, &a);
    // The rest of the files, and the blobs the head names marked as this build's until its commit
    // names them in the version ([`store::protect_blobs`]).
    sink.push(cx, head_blob.clone()).await?;
    sink.flush(cx).await?;
    a.written.extend(std::mem::take(&mut sink.written));
    let (b2, ids) = (bundle.clone(), named.clone());
    cx.db
        .write(move |c| {
            let tx = c.transaction()?;
            store::protect_blobs(&tx, &b2, &ids)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await?;
    a.named = named;
    a.head = Some(head);
    a.head_blob = Some(head_blob);
    ctx.assembly = Some(a);
    Ok(())
}

/// The hot and cold shard refs of the head: rebuilt bases, the delta steps' chains, untouched
/// chains (with their rows in `a`).
fn shard_refs(
    a: &mut Assembly,
    prev_head: Option<&Head>,
    seq: u64,
    now: &str,
) -> Result<HashMap<(Part, u32), ShardRef>> {
    let mut refs: HashMap<(Part, u32), ShardRef> = HashMap::new();
    for pp in [a.hot.clone(), a.cold.clone()].into_iter().flatten() {
        for e in pp.dir.entries() {
            let key = (pp.part, e.shard);
            if let Some(base) = a.bases.get(&key) {
                let (r, row, bytes) = base_ref(base, e.shard, seq, now);
                a.base_bytes += bytes;
                a.shard_rows.insert(key, row);
                refs.insert(key, r);
            } else if let Some(r) = a.delta_refs.get(&key) {
                refs.insert(key, r.clone());
            } else {
                let (r, row) = kept_chain(a, &pp, e.shard, prev_head)?;
                a.shard_rows.insert(key, row);
                refs.insert(key, r);
            }
        }
    }
    Ok(refs)
}

/// A rebuilt base's ref, its row, and its files' bytes.
fn base_ref(base: &BaseMeta, s: u32, seq: u64, now: &str) -> (ShardRef, ShardRow, u64) {
    // In RAM on the edge: what the reader builds from the files (#153 §5.1).
    let mem = base.cost.ram;
    let mut disk = 0u64;
    let mut bytes = 0u64;
    for (name, _, size) in &base.files {
        if name == COLD_PAGES {
            disk += size;
        }
        bytes += size;
    }
    let r = ShardRef {
        shard: s,
        base: base.id.clone(),
        seq,
        checksum: base.checksum,
        deltas: Vec::new(),
        base_seq: seq,
        ram: base.cost.ram,
        scratch: base.cost.scratch,
    };
    let row = ShardRow {
        keys: base.keys,
        base_keys: base.keys,
        mem_bytes: mem,
        disk_bytes: disk,
        overlay_entries: 0,
        overlay_key_bytes: 0,
        deltas: 0,
        created_at: now.to_string(),
    };
    (r, row, bytes)
}

/// An untouched shard's chain from the previous head, with its row at the build's count.
fn kept_chain(a: &Assembly, pp: &PartPlan, s: u32, prev_head: Option<&Head>) -> Result<(ShardRef, ShardRow)> {
    let Some(r) = prev_head.and_then(|h| match pp.part {
        Part::Hot => h.shard(s).cloned(),
        Part::Cold => h.cold_shard(s).cloned(),
    }) else {
        bail!(
            "{} shard {s} has neither a base nor a previous chain",
            part_text(pp.part)
        );
    };
    let mut row = a.prev_rows.get(&(pp.part, s)).cloned().unwrap_or_default();
    row.keys = pp.counts.get(&s).copied().unwrap_or(row.keys);
    Ok((r, row))
}

/// Every blob `head` names (its blob `head_blob`, its segments, its overrides, every shard's base
/// and deltas, rebuilt bases' files) and the side index its version keeps, with the manifests of
/// unchanged bases whose files are named from them ([`manifest_files`]).
fn named_blobs(
    a: &Assembly,
    head: &Head,
    head_blob: &str,
    patterns_id: String,
    rich_id: String,
) -> (BTreeSet<String>, Vec<String>) {
    let mut named: BTreeSet<String> = BTreeSet::new();
    named.insert(head_blob.to_string());
    named.insert(patterns_id);
    named.insert(rich_id);
    if let Some(o) = &head.overrides {
        named.insert(o.blob.clone());
    }
    // The side index isn't the head's, but its version keeps it for the next build.
    if let Some(ix) = &a.override_index {
        named.insert(ix.clone());
    }
    let fresh_files: BTreeMap<String, Vec<String>> = a
        .bases
        .values()
        .map(|b| {
            (
                b.id.clone(),
                b.files.iter().map(|(_, id, _)| id.clone()).collect(),
            )
        })
        .collect();
    let mut manifests: Vec<String> = Vec::new();
    for r in head.shards.iter().chain(head.cold_shards.iter()) {
        named.insert(r.base.clone());
        named.extend(r.deltas.iter().map(|d| d.blake3.clone()));
        match fresh_files.get(&r.base) {
            Some(files) => named.extend(files.iter().cloned()),
            None => manifests.push(r.base.clone()),
        }
    }
    for r in &head.ip_shards {
        named.insert(r.base.clone());
        named.extend(r.deltas.iter().map(|d| d.blake3.clone()));
    }
    (named, manifests)
}

/// The files the base manifests `manifests` name.
async fn manifest_files(cx: &BuildCx, manifests: Vec<String>) -> Result<Vec<String>> {
    let dd = cx.data_dir.clone();
    cx.db
        .read(move |c| {
            let mut out = Vec::new();
            for m in manifests {
                let bytes = crate::blobs::read(c, &dd, &m)?.ok_or_else(|| anyhow!("missing manifest {m}"))?;
                let man =
                    picket_bundle::Manifest::from_bytes(&bytes).map_err(|e| anyhow!("manifest {m}: {e}"))?;
                out.extend(man.files.values().map(|f| f.blake3.clone()));
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await
}

/// Sizes on the edge: every part's `ram`, overlays included, and the overlays' share of it, which
/// has a budget of its own.
fn edge_sizes(head: &Head, a: &Assembly) -> (u64, u64) {
    let mut mem = head
        .segment_hints
        .values()
        .fold(0u64, |n, h| n.saturating_add(h.ram));
    for r in head.shards.iter().chain(&head.cold_shards) {
        mem = mem.saturating_add(r.ram);
    }
    for r in &head.ip_shards {
        mem = mem.saturating_add(r.ram);
    }
    let mut overlay = 0u64;
    for row in a.shard_rows.values() {
        overlay = overlay.saturating_add(row.overlay_bytes());
    }
    for (id, row) in &a.ip_rows {
        overlay = overlay.saturating_add(row.overlay_bytes(*id));
    }
    (mem, overlay)
}

/// True when two heads differ only in `issued_at`.
fn same_but_time(a: &Head, b: &Head) -> bool {
    let mut b2 = b.clone();
    b2.issued_at = a.issued_at.clone();
    *a == b2
}

/// The highest seq in a head.
fn max_seq(h: &Head) -> u64 {
    h.shards
        .iter()
        .chain(h.cold_shards.iter())
        .map(|s| s.seq)
        .chain(h.ip_shards.iter().map(|s| s.seq))
        .max()
        .unwrap_or(0)
}

/// Every rich set the new head references: keys (unchanged and changed), runs and patterns.
async fn live_sets(
    cx: &BuildCx,
    bundle: &str,
    fresh: bool,
    ip: &IpOutcome,
    pats: &PatternOutcome,
) -> Result<BTreeSet<u32>> {
    let b = bundle.to_string();
    let changed: BTreeSet<IpShardId> = ip.changed.keys().copied().collect();
    let keyset = cx.keys.clone();
    let mut live: BTreeSet<u32> = cx
        .db
        .read(move |c| {
            let build = keyset.build(c, &b, fresh);
            let rich = |v: u64| Value::from_stored(v).rich_idx();
            // The keys: the unchanged ones' values and the ops' new ones.
            let mut out: BTreeSet<u32> = build.rich_values()?.into_iter().filter_map(rich).collect();
            // The unchanged shards' runs. A fresh build's runs are all in `changed`; the head's
            // are the old format's.
            if !fresh {
                let head = keyset.head(c, &b);
                out.extend(
                    head.ip_rich_values()?
                        .into_iter()
                        .filter(|(shard, _)| !changed.contains(shard))
                        .filter_map(|(_, v)| rich(v)),
                );
            }
            // The changed shards' new runs.
            out.extend(build.new_ip_rich_values()?.into_iter().filter_map(rich));
            Ok::<_, anyhow::Error>(out)
        })
        .await?;
    live.extend(pats.inputs.iter().filter_map(|p| p.rich_set));
    Ok(live)
}

#[cfg(test)]
mod tests {
    use picket_bundle::shard_dir::ShardEntry;

    use super::*;

    #[test]
    fn pattern_estimate_counts_the_tail_without_admitting_it() {
        use picket_rules::classify::{Item, Line, classify_adblock_line};
        let Line::Items(items) = classify_adblock_line("||ad*.example^", false) else {
            panic!("expected a pattern");
        };
        let Item::Rule(rule) = &items[0] else {
            panic!("expected a rule")
        };
        let cost = picket_rules::matcher::pattern_cost(&rule.pattern_spec().unwrap()).unwrap();
        let mut pass = Admitting::new(picket_rules::BundlePurpose::Block, 1);
        pass.remaining_tail = 2;
        // As four different patterns.
        let places = PatternPlaces::default();
        assert!(!pass.step_by(4, |_| rule, &places, 3));
        assert_eq!(pass.estimated_bytes, Some(cost as u64 * 3));
        assert!(pass.step_by(4, |_| rule, &places, 1));
        assert!(pass.estimated_bytes.is_none());
        let admission = pass.finish(&places.copies);
        assert!(admission.resident.is_empty());
        assert_eq!(admission.over_budget, [0, 1, 2, 3]);
    }

    #[test]
    fn pattern_notice_threshold_and_incomplete_estimate() {
        use crate::alerts::Severity;
        let mut findings = super::super::guard::Findings::default();
        let key = super::super::guard::aggregate_key("b", "patterns_over_budget");
        let mib = 1 << 20;
        let budget = 5 * mib;
        let threshold = 3 * mib;
        assert!(
            pattern_condition(
                &mut findings,
                "b",
                budget,
                threshold - 1,
                None,
                LeftOut::default()
            )
            .is_none()
        );
        let warning = pattern_condition(
            &mut findings,
            "b",
            budget,
            threshold,
            Some(threshold as u64),
            LeftOut::default(),
        )
        .unwrap();
        assert_eq!(warning.used_percent, 80.0);
        assert_eq!(warning.recommended_mib, Some(6));
        let alert = findings.conditions[&key].as_ref().unwrap();
        assert_eq!(alert.severity, Severity::Warning);
        assert_eq!(alert.details["minimum_mib"], 4);
        let over = LeftOut {
            count: 1,
            sample: vec!["example".into()],
            most: Some(("list".into(), 1, 3)),
        };
        let critical = pattern_condition(&mut findings, "b", budget, 0, None, over).unwrap();
        assert_eq!(critical.recommended_mib, None);
        let alert = findings.conditions[&key].as_ref().unwrap();
        assert_eq!(alert.severity, Severity::Critical);
        assert!(alert.details["minimum_mib"].is_null());
        assert!(
            alert
                .title
                .ends_with(&format!("budget, 1 of the 3 of feed {}", names::feed("list"))),
            "{}",
            alert.title
        );
    }

    fn prev_head_with(shards: &[IpShardId]) -> Head {
        Head {
            bundle: "b".into(),
            format: FORMAT,
            hash_seed: 0,
            shard_dir: Vec::new(),
            shards: Vec::new(),
            cold_shard_dir: Vec::new(),
            cold_shards: Vec::new(),
            ip_shards: shards
                .iter()
                .map(|&ip_shard| IpShardRef {
                    ip_shard,
                    base: format!("base-{ip_shard}"),
                    seq: 2,
                    checksum: SetChecksum::ZERO,
                    deltas: Vec::new(),
                    base_seq: 1,
                    ram: 0,
                    scratch: 0,
                })
                .collect(),
            segments: BTreeMap::new(),
            pattern_budget: picket_bundle::patterns::DEFAULT_BUDGET,
            segment_hints: BTreeMap::new(),
            ip_pattern_classes: Vec::new(),
            feed_runs: BTreeMap::new(),
            issued_at: "2026-11-21T00:00:00.000000Z".into(),
            purpose: picket_rules::BundlePurpose::Block,
            max_shard_keys: 0,
            next_shard: 1,
            next_cold_shard: 1,
            overrides: None,
            answers_digest: String::new(),
            has_answers: false,
        }
    }

    fn ip_row(created_at: &str, deltas: u64) -> IpShardRow {
        IpShardRow {
            runs: 1,
            mem_bytes: 0,
            overlay_entries: deltas,
            deltas,
            created_at: created_at.into(),
        }
    }

    #[test]
    fn plan_ip_bases_checks_age_for_changed_and_untouched_shards() {
        let cutoff = "2026-10-22T00:00:00.000000Z";
        let old = "2026-10-21T23:59:59.999999Z";
        let exact = cutoff;
        let young = "2026-11-01T00:00:00.000000Z";
        let newest = "2026-11-21T00:01:00.000000Z";
        let ahead = "2027-11-21T00:00:00.000000Z";

        let changed_old = IpShardId::V4(10);
        let changed_exact = IpShardId::V4(11);
        let changed_empty_ts = IpShardId::V4(12);
        let changed_young = IpShardId::V4(13);
        let removed_old = IpShardId::V4(14);
        let untouched_old = IpShardId::V4(20);
        let untouched_exact = IpShardId::V4(21);
        let untouched_empty_ts = IpShardId::V4(22);
        let untouched_young = IpShardId::V4(23);
        let untouched_long_chain = IpShardId::V4(24);
        let untouched_old_v6 = IpShardId::V6;
        let brand_new = IpShardId::V4(30);
        let changed_ahead = IpShardId::V4(15);
        let untouched_ahead = IpShardId::V4(25);
        let untouched_newest = IpShardId::V4(26);

        let head = prev_head_with(&[
            changed_old,
            changed_exact,
            changed_empty_ts,
            changed_young,
            removed_old,
            untouched_old,
            untouched_exact,
            untouched_empty_ts,
            untouched_young,
            untouched_long_chain,
            untouched_old_v6,
            changed_ahead,
            untouched_ahead,
            untouched_newest,
        ]);
        let prev_rows = BTreeMap::from([
            (changed_ahead, ip_row(ahead, 1)),
            (untouched_ahead, ip_row(ahead, 1)),
            (untouched_newest, ip_row(newest, 1)),
            (changed_old, ip_row(old, 1)),
            (changed_exact, ip_row(exact, 1)),
            (changed_empty_ts, ip_row("", 1)),
            (changed_young, ip_row(young, 1)),
            (removed_old, ip_row(old, 1)),
            (untouched_old, ip_row(old, 1)),
            (untouched_exact, ip_row(exact, 1)),
            (untouched_empty_ts, ip_row("", 1)),
            (untouched_young, ip_row(young, 1)),
            (untouched_long_chain, ip_row(young, MAX_CHAIN_DELTAS)),
            (untouched_old_v6, ip_row(old, 2)),
        ]);
        let ip = IpOutcome {
            changed: BTreeMap::from([
                (changed_old, 2),
                (changed_exact, 2),
                (changed_empty_ts, 2),
                (changed_young, 2),
                (changed_ahead, 2),
                (removed_old, 0),
                (brand_new, 1),
            ]),
            ops: BTreeMap::from([
                (changed_old, 1),
                (changed_exact, 1),
                (changed_empty_ts, 1),
                (changed_young, 1),
            ]),
            rules: 10,
            recomputed: true,
        };

        let mut a = Assembly::default();
        plan_ip_bases(&mut a, &ip, Some(&head), &prev_rows, &(cutoff..=newest));

        let expected = BTreeSet::from([
            changed_old,
            brand_new,
            untouched_old,
            untouched_long_chain,
            untouched_old_v6,
            changed_ahead,
            untouched_ahead,
        ]);
        assert_eq!(a.ip_bases, expected);
    }

    /// A directory of as many shards as there can be, numbered from `from`.
    fn full_dir(from: u32) -> ShardDir {
        let entries = (0u32..256)
            .map(|i| ShardEntry {
                prefix: i,
                prefix_bits: 8,
                shard: from + i,
            })
            .collect();
        ShardDir::new(entries).unwrap()
    }

    /// The plan of a part with that directory, whose shards all get a delta when `touched`.
    fn full_part(part: Part, from: u32, touched: bool) -> PartPlan {
        PartPlan {
            part,
            dir: full_dir(from),
            next: from + 256,
            bases: BTreeMap::new(),
            deltas: if touched {
                (from..from + 256).collect()
            } else {
                BTreeSet::new()
            },
            counts: BTreeMap::new(),
            cant_split: Vec::new(),
            renumber: Vec::new(),
        }
    }

    /// Bases of about one age are rebuilt about a day's share at a time, in builds at least a day apart,
    /// and none gets to the age limit, also with four daily compactions missed in a row or when parts go.
    #[test]
    fn bases_of_one_age_are_not_rebuilt_together() {
        const HOUR: i64 = 3600;
        for (parts, per_day) in [1usize, 5, 64, 220, 257]
            .iter()
            .flat_map(|n| [(*n, 1i64), (*n, 24)])
        {
            // Days without a build, and the day a quarter of the parts goes.
            for (missed, gone) in [(0, 0), (3, 0), (21, 0), (40, 0), (0, 20)] {
                // Made within the first day.
                let mut made: Vec<i64> = (0..parts as i64).map(|i| i % 24 * HOUR).collect();
                let share = parts.div_ceil(AGE_SPREAD_DAYS as usize);
                let (mut all, mut last, mut pass) = (0, 24 * HOUR, 0);
                for build in per_day + 1..=120 * per_day {
                    let (now, day) = (build * 24 / per_day * HOUR, build / per_day);
                    if missed > 0 && (missed..missed + 4).contains(&day) {
                        continue;
                    }
                    if gone == day {
                        made.truncate(parts - parts / 4);
                    }
                    made.sort_unstable();
                    let ages: Vec<i64> = made.iter().map(|m| now - m).collect();
                    assert!(
                        ages[0] < MAX_BASE_AGE_DAYS * 24 * HOUR,
                        "{parts} parts, day {day}"
                    );
                    let n = aged_bases(&ages, ages.len());
                    // The shares of the days since the last build, of the day ahead and of a started day,
                    // and one more when parts went, as the ages of the rest were spread for more parts.
                    let days = usize::try_from((now - last) / (24 * HOUR)).unwrap().max(1);
                    let most = share * (days + 2 + usize::from(gone > 0));
                    assert!(n <= most, "{n} of {parts} parts on day {day}");
                    last = now;
                    if n > 0 {
                        assert!(gone > 0 || now - pass >= 24 * HOUR, "{parts} parts, day {day}");
                        pass = now;
                    }
                    made[..n].fill(now);
                    all += n;
                }
                assert!(all <= parts * 7, "{all} bases for {parts} parts");
            }
        }
    }

    /// Many new parts beside an old one don't get another base with it.
    #[test]
    fn new_bases_are_not_rebuilt_with_an_old_one() {
        const DAY: i64 = 24 * 3600;
        let mut ages = vec![3600; 256];
        ages[0] = AGED_DAYS * DAY;
        assert_eq!(aged_bases(&ages, 256), 0);
        ages[0] += 3600;
        assert_eq!(aged_bases(&ages, 256), 1);
    }

    /// Bases that the build makes anyway count, as new ones: without them the others would seem too close
    /// in age. Here address parts that come back in this build, and parts another compaction rebuilds.
    #[test]
    fn bases_made_for_another_reason_count_as_new() {
        let now: jiff::Timestamp = "2026-02-01T00:00:00Z".parse().unwrap();
        // 32 parts as old as they may be among 64, one after the other.
        let made = |i: i64| {
            let age = AGED_DAYS * 24 * 3600 - i * AGE_SPREAD_DAYS * 24 * 3600 / 64;
            crate::util::ts(&(now - jiff::SignedDuration::from_secs(age)))
        };
        let ids: Vec<IpShardId> = (0..64).map(IpShardId::V4).collect();
        let rows = (0i64..)
            .zip(&ids[..32])
            .map(|(i, id)| (*id, ip_row(&made(i), 0)))
            .collect();
        for before in [&ids[..32], &ids[..]] {
            let mut a = Assembly {
                prev_ip_rows: BTreeMap::clone(&rows),
                ip_bases: ids[32..].iter().copied().collect(),
                ..Assembly::default()
            };
            age_compaction(&mut a, &IpOutcome::default(), &prev_head_with(before), now);
            assert_eq!(a.ip_bases.len(), 32, "{} parts before", before.len());
        }
    }

    /// The hot, cold and address parts each have their own turns, and a base that is made anyway or has
    /// no date is left alone.
    #[test]
    fn each_kind_of_part_ages_on_its_own() {
        let now: jiff::Timestamp = "2026-02-01T00:00:00Z".parse().unwrap();
        let days_old = |d: i64| crate::util::ts(&(now - jiff::SignedDuration::from_hours(24 * d)));
        let ids: Vec<IpShardId> = (1..=40).map(IpShardId::V4).collect();
        let row = |d| ShardRow {
            created_at: days_old(d),
            ..ShardRow::default()
        };
        let mut a = Assembly {
            hot: Some(full_part(Part::Hot, 0, true)),
            cold: Some(full_part(Part::Cold, 1_000, true)),
            prev_rows: (0..256)
                .flat_map(|s| [((Part::Hot, s), row(1)), ((Part::Cold, 1_000 + s), row(5))])
                .collect(),
            prev_ip_rows: ids.iter().map(|id| (*id, ip_row(&days_old(26), 0))).collect(),
            ..Assembly::default()
        };
        a.ip_bases.insert(ids[0]);
        a.prev_ip_rows.insert(ids[1], ip_row("", 0));
        age_compaction(&mut a, &IpOutcome::default(), &prev_head_with(&ids), now);
        let (hot, cold) = (a.hot.unwrap(), a.cold.unwrap());
        assert_eq!(hot.bases.len(), 0);
        // 5 days old when the last one may be 4: what came due since, and what does within a day.
        assert_eq!((cold.bases.len(), cold.deltas.len()), (25, 231));
        assert!(!a.ip_bases.contains(&ids[1]));
        assert!(
            a.ip_bases.len() >= 38,
            "26 days old together, all but a few are past their turn"
        );
    }

    /// Parts that every update changes get their new bases one after the other, not all in the build in
    /// which their chains reach the limit, whether or not the head's size limits them too.
    #[test]
    fn chains_that_grow_together_are_not_rebuilt_together() {
        let max = max_head_deltas(&super::super::spec::Runs::new());
        for n in [64u8, 110, 220] {
            let ids: Vec<IpShardId> = (1..=n).map(IpShardId::V4).collect();
            let prev = prev_head_with(&ids);
            // Parts of different sizes: the smaller of two chains as long goes first.
            let row = |id: &IpShardId| IpShardRow {
                runs: u64::from(id.code()),
                ..ip_row("", 0)
            };
            let mut rows: BTreeMap<IpShardId, IpShardRow> = ids.iter().map(|id| (*id, row(id))).collect();
            let ip = IpOutcome {
                changed: ids.iter().map(|id| (*id, 1)).collect(),
                ..IpOutcome::default()
            };
            let mut rebuilt = 0;
            for _ in 0..3_000 {
                let mut a = Assembly {
                    prev_ip_rows: rows,
                    ..Assembly::default()
                };
                head_compaction(&mut a, &ip, &prev, max);
                rows = a.prev_ip_rows;
                for (id, row) in &mut rows {
                    row.deltas = if a.ip_bases.contains(id) {
                        0
                    } else {
                        row.deltas + 1
                    };
                    assert!(row.deltas <= MAX_CHAIN_DELTAS);
                }
                assert!(
                    a.ip_bases.len() <= 1,
                    "{} of {n} parts in one build",
                    a.ip_bases.len()
                );
                rebuilt += a.ip_bases.len();
            }
            // Early, but not much: a chain still gets to about its limit or its share of the head.
            assert!(rebuilt < usize::from(n) * 5, "{rebuilt} bases for {n} parts");
        }
    }

    /// A bundle with every part a head can have, each changed by every update, at the longest values a
    /// delta reference takes: the head always loads, no update rebuilds more than a few parts, and
    /// one that touches a single part never more than one.
    #[test]
    fn a_head_of_many_long_chains_stays_readable() {
        let delta = |seq: u64| DeltaRef {
            seq: u64::from(u32::MAX) + seq,
            blake3: "a".repeat(64),
            size: picket_bundle::delta::MAX_DELTA_BYTES,
            ops: u32::try_from(picket_bundle::delta::MAX_OPS).unwrap(),
            raw: picket_bundle::delta::MAX_DELTA_BYTES,
        };
        let one = serde_json::to_vec(&delta(0)).unwrap().len() + 1;
        assert!(one <= DELTA_REF_BYTES, "{one}");
        let runs: super::super::spec::Runs = (0..200).map(|i| (format!("feed-{i}"), i64::MAX)).collect();
        let max = max_head_deltas(&runs);

        let ids: Vec<IpShardId> = (0..=255).map(IpShardId::V4).chain([IpShardId::V6]).collect();
        let ip_of = |changed: &[IpShardId]| IpOutcome {
            changed: changed.iter().map(|id| (*id, 1)).collect(),
            ..IpOutcome::default()
        };
        let prev = prev_head_with(&ids);
        let (mut rows, mut ip_rows) = (HashMap::new(), BTreeMap::new());
        let mut plan = |touched: bool, ip: &IpOutcome| {
            let mut a = Assembly {
                hot: Some(full_part(Part::Hot, 1_000_000, touched)),
                cold: Some(full_part(Part::Cold, 2_000_000, touched)),
                prev_rows: std::mem::take(&mut rows),
                prev_ip_rows: std::mem::take(&mut ip_rows),
                ..Assembly::default()
            };
            head_compaction(&mut a, ip, &prev, max);
            let mut rebuilt = a.ip_bases.len();
            for pp in [&a.hot, &a.cold].into_iter().flatten() {
                rebuilt += pp.bases.len();
                for e in pp.dir.entries() {
                    let row: &mut ShardRow = a.prev_rows.entry((pp.part, e.shard)).or_default();
                    row.deltas += u64::from(pp.deltas.contains(&e.shard));
                    if pp.bases.contains_key(&e.shard) {
                        row.deltas = 0;
                    }
                }
            }
            for id in &ids {
                let row = a.prev_ip_rows.entry(*id).or_default();
                row.deltas += u64::from(ip.changed.contains_key(id));
                if a.ip_bases.contains(id) {
                    row.deltas = 0;
                }
            }
            (rows, ip_rows) = (a.prev_rows, a.prev_ip_rows);
            (rebuilt, rows.clone(), ip_rows.clone())
        };

        let every = ip_of(&ids);
        let (mut most, mut full) = (0, 0u64);
        for _ in 0..1_000 {
            let (rebuilt, rows, ip_rows) = plan(true, &every);
            most = most.max(rebuilt);
            let total = rows.values().map(|r| r.deltas).sum::<u64>()
                + ip_rows.values().map(|r| r.deltas).sum::<u64>();
            full = full.max(total);
            assert!(total <= max, "{total} references");
        }
        // About as many as fit, and an update of all 769 parts rebuilt at most 1 % of them.
        assert!(full > max - 1_000, "{full} of {max}");
        assert!((1..=7).contains(&most), "{most} parts in one build");
        let mut last = plan(true, &every);
        for _ in 0..1_000 {
            last = plan(false, &ip_of(&ids[..1]));
            assert!(last.0 <= 1, "{} parts for one changed", last.0);
        }

        // The head those chains make, every other field as long as it gets.
        let (_, rows, ip_rows) = last;
        let chain = |n: u64| (1..=n).map(delta).collect::<Vec<_>>();
        let end = |n: u64| u64::from(u32::MAX) + n;
        let shards = |part: Part, from: u32| -> Vec<ShardRef> {
            (from..from + 256)
                .map(|shard| {
                    let n = rows.get(&(part, shard)).map_or(0, |r| r.deltas);
                    ShardRef {
                        shard,
                        base: "b".repeat(64),
                        seq: end(n),
                        checksum: SetChecksum(u128::MAX),
                        deltas: chain(n),
                        base_seq: end(0),
                        ram: u64::MAX,
                        scratch: u64::MAX,
                    }
                })
                .collect()
        };
        let mut head = Head {
            shard_dir: full_dir(1_000_000).entries().to_vec(),
            shards: shards(Part::Hot, 1_000_000),
            cold_shard_dir: full_dir(2_000_000).entries().to_vec(),
            cold_shards: shards(Part::Cold, 2_000_000),
            feed_runs: runs.keys().map(|f| (f.clone(), u64::MAX)).collect(),
            answers_digest: "c".repeat(64),
            overrides: Some(OverridesRef {
                blob: "d".repeat(64),
                size: 1,
                ram: 0,
                scratch: 0,
                pattern_cost: 0,
                entities: 0,
            }),
            ..prev
        };
        for r in &mut head.ip_shards {
            let n = ip_rows.get(&r.ip_shard).map_or(0, |r| r.deltas);
            (r.base, r.base_seq, r.seq, r.deltas) = ("e".repeat(64), end(0), end(n), chain(n));
        }
        let blob = head_blob(&head).unwrap();
        assert!(blob.bytes.len() > MAX_HEAD_BYTES / 10 * 9, "{}", blob.bytes.len());
        Head::from_bytes(&blob.bytes).unwrap();

        // One that is too large all the same is refused before anything is stored.
        head.shards[0].deltas = chain(max);
        assert!(
            head_blob(&head)
                .unwrap_err()
                .to_string()
                .contains("head would take")
        );
    }
}
