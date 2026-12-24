//! Rules → a compiled bundle, mirroring what core's compiler does (bundles.md §2 "Every build
//! applies"), and a from-scratch build of every blob of a bundle version.
//!
//! [`compile_rules`] takes a bundle's rules in bundle order (feed order, then line order; browser
//! rules included, since they take slots in urlfilter's matched-rule order) and applies, with
//! picket-rules' helpers:
//! - `$badfilter`, within each feed of a block bundle ([`CompileOptions::feeds`]): removed rules
//!   are left out; conditionally removed ones become rich rules carrying their suppressors;
//! - exceptions, within each feed of a block bundle: they narrow, remove or put exclusions on that
//!   feed's blocks and are not in the bundle themselves ([`picket_rules::exclusion`]);
//! - folding rule forms into key flags ([`picket_rules::compile::KeyValue`]); rules with
//!   conditions or answers become rich rules, `$dnsrewrite` ones with urlfilter's matched-rule
//!   order ([`picket_rules::order::urlfilter_order`]);
//! - `$denyallow` entities, expanded once per bundle within the entity cap
//!   ([`picket_rules::entity::EntityExpander`]); a rule past the cap is refused (core counts it and
//!   raises `bundle_guardrail`);
//! - the limits of `rich.json`: past them, rules with conditions are left out from one place in bundle
//!   order on, and a block that would carry exclusions keeps whole ([`crate::rich::RichAdmission`]);
//! - the IP-text pattern classes (`ip_pattern_classes`, [`picket_rules::compile::can_match_ip_text`]);
//! - pattern admission: the reference matcher's ([`picket_rules::matcher::pattern_admission`]),
//!   so the bundle drops exactly the patterns core's reference drops (past the budget, or over the
//!   NFA limit), listed for `bundle_guardrail` (review round 1, B3). Equal patterns, whatever feeds
//!   list them, are one entry and are charged once ([`picket_rules::matcher::pattern_copies`]).
//!
//! [`build`] then assigns parts (only plain blocks may go cold), prunes subsumed keys
//! ([`picket_rules::compile::is_subsumed`], a hot parent covering hot and cold keys, a cold parent
//! only cold ones), shards the keys ([`crate::shard_dir::plan`]), folds IP rules into runs and
//! writes every base, the segments and `head.json`. Core's incremental build uses the same pieces
//! through [`crate::writer`]; this path is its from-scratch equivalent (and the parity tests').

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use picket_rules::Flags;
use picket_rules::badfilter::{
    BadfilterEffect, SuppressorCopies, TooManySuppressors, effective_rich, resolve, resolve_by_feed,
};
use picket_rules::compile::{KeyValue, Part, can_match_ip_text, covering_subs, is_subsumed};
use picket_rules::entity::{EntityExpander, EntityTable, MAX_ENTITIES_PER_BUNDLE};
use picket_rules::exclusion::{LocalExceptions, is_local_exception, next_left};
use picket_rules::flags::Level;
use picket_rules::matcher::{BundlePurpose, PatternAdmission, pattern_admission_of};
use picket_rules::name::reverse_dotted;
use picket_rules::order::{MatchOrder, urlfilter_order};
use picket_rules::psl::PublicSuffixList;
use picket_rules::rule::{Folded, Kind, PatternSpec, RichRule, Rule, RuleType};

use crate::FORMAT;
use crate::hash::{KeyHash, bundle_hash_seed};
use crate::head::{DeltaRef, Head, IpPatternClass, IpShardRef, PATTERNS, RICH, ShardRef};
use crate::ips::{IpShardId, Run};
use crate::matcher::{Bundle, Cold, ColdPart, LoadedParts};
use crate::page::{PAGE_SIZE, PageReader};
use crate::patterns::{PatternAdmit, PatternFate, PatternInput};
use crate::reader::{
    ColdBaseBlobs, ColdShard, HotBaseBlobs, HotShard, IpShard, LoadError, PatternsPart, load_rich,
};
use crate::rich::{RichAdmission, RichBuilder, is_conditional, names_entity};
use crate::runs::{IpRuleInput, fold_runs};
use crate::shard_dir::{Histogram, ShardDir, plan};
use crate::value::Value;
use crate::writer::{Blob, ColdBaseWriter, HotBaseWriter, Segments, WriteError, ip_base, segments};

/// How [`compile_rules`] runs.
#[derive(Clone, Copy, Debug)]
pub struct CompileOptions<'a> {
    pub purpose: BundlePurpose,
    /// The public suffix list `$denyallow` entities expand against; without it a block or rewrite
    /// naming an entity applies to nothing (fail safe).
    pub psl: Option<&'a PublicSuffixList>,
    pub max_entities: usize,
    /// The pattern budget: the reference matcher's ([`crate::patterns::DEFAULT_BUDGET`]); the edge
    /// loads `patterns.bin` with the same budget.
    pub pattern_budget: usize,
    /// Each rule's feed, for a block bundle: a `$badfilter` rule or an exception cancels only rules
    /// of its own feed. `None`: the rules are one list.
    pub feeds: Option<&'a [&'a str]>,
}

impl<'a> CompileOptions<'a> {
    pub fn new(purpose: BundlePurpose, psl: Option<&'a PublicSuffixList>) -> Self {
        CompileOptions {
            purpose,
            psl,
            max_entities: MAX_ENTITIES_PER_BUNDLE,
            pattern_budget: crate::patterns::DEFAULT_BUDGET,
            feeds: None,
        }
    }
}

/// A compiled pattern: the rule it came from, its spec and the reference's admission of it.
#[derive(Clone, Debug)]
pub struct CompiledPattern {
    pub rule: usize,
    pub spec: PatternSpec,
    pub admit: PatternAdmit,
}

/// A bundle's rules, compiled.
#[derive(Clone, Debug)]
pub struct Compiled {
    /// Reversed name → merged value (rich rules with entities expanded and orders set).
    pub keys: BTreeMap<String, KeyValue>,
    /// Patterns in bundle order, each once, with the first rule it came from and its admission.
    pub patterns: Vec<CompiledPattern>,
    /// The reference matcher's pattern admission over the bundle's rules (rule indices): what
    /// core raises `bundle_guardrail` for.
    pub pattern_admission: PatternAdmission,
    /// The pattern budget the admission used (the edge loads with the same).
    pub pattern_budget: usize,
    /// IP rules with the index of the rule each came from.
    pub ip_rules: Vec<(usize, IpRuleInput)>,
    /// The expanded entities `rich.json` carries.
    pub entities: EntityTable,
    pub ip_pattern_classes: Vec<IpPatternClass>,
    /// Rules refused because their entities didn't fit the cap.
    pub refused: Vec<usize>,
    /// Rules with conditions left out because `rich.json` holds no more.
    pub past_rich: Vec<usize>,
    /// Blocks with more exclusions than they carry ([`picket_rules::exclusion::Restricted::cut`]), and
    /// those that carry none because `rich.json` holds no more.
    pub cuts: HashMap<usize, String>,
}

impl Default for Compiled {
    fn default() -> Self {
        Compiled {
            keys: BTreeMap::new(),
            patterns: Vec::new(),
            pattern_admission: PatternAdmission::default(),
            pattern_budget: crate::patterns::DEFAULT_BUDGET,
            ip_rules: Vec::new(),
            entities: EntityTable::default(),
            ip_pattern_classes: Vec::new(),
            refused: Vec::new(),
            past_rich: Vec::new(),
            cuts: HashMap::new(),
        }
    }
}

fn class_of(r: &Rule) -> IpPatternClass {
    if r.is_rewrite() {
        return IpPatternClass::Rewrite;
    }
    if r.is_mapping() {
        return IpPatternClass::Mapping;
    }
    match r.level() {
        Some(Level::ImportantAllow) => IpPatternClass::ImportantAllow,
        Some(Level::ImportantBlock) => IpPatternClass::Important,
        Some(Level::Allow) => IpPatternClass::Allow,
        _ => IpPatternClass::Block,
    }
}

/// True for a rule of a `purpose` bundle that compiles to something of its own. A feed-local exception
/// acts through the blocks of its feed, and a `$badfilter` rule takes part only as a rewrite (AdGuard
/// computes rewrites without it).
pub fn takes_part(purpose: BundlePurpose, isolate_feeds: bool, r: &Rule) -> bool {
    !r.kind.is_browser()
        && r.rule_type != RuleType::Browser
        && (purpose != BundlePurpose::LookupScope || r.rule_type == RuleType::Dns)
        && !(isolate_feeds && is_local_exception(r))
        && (!r.is_badfilter() || r.is_rewrite())
}

/// What `effect` leaves of the conditions of `r`, a rule that [`takes_part`]: `None` when nothing is
/// left of the rule, `Some(None)` for one without conditions.
pub fn conditions(
    r: &Rule,
    effect: &BadfilterEffect,
    copies: &mut SuppressorCopies,
) -> Result<Option<Option<RichRule>>, TooManySuppressors> {
    if r.is_badfilter() {
        return Ok(Some(r.rich()));
    }
    effective_rich(r, effect, copies)
}

/// The name whose rules with conditions make one set of `rich.json` with those of `r`: its key, or an
/// address's text reversed as one. `None` for a pattern, which has a set to itself.
pub fn set_name(r: &Rule) -> Option<String> {
    match r.key_kind() {
        Kind::Name | Kind::HostMapping => Some(r.key.clone()),
        Kind::IpLiteral | Kind::IpRange => Some(reverse_dotted(&r.key)),
        _ => None,
    }
}

/// Calls `f` with each rule of `rich.json` that `r` compiles to, given its conditions after
/// `$badfilter` and its feed's exceptions, and whether it is for the rule's address range. What
/// [`RichAdmission`] counts, before the cap on `$denyallow` entities leaves any out.
pub fn rich_forms(
    r: &Rule,
    rich: Option<RichRule>,
    exceptions: Option<&LocalExceptions>,
    mut f: impl FnMut(bool, &RichRule),
) {
    let exact = r.flags.exact().union(r.flags.subs_as_exact());
    let whole = |rich: Option<RichRule>| rich.map(|rr| RichRule { flags: exact, ..rr });
    // An address or range that the feed exempts whole has no rule.
    let has_range = || match (exceptions, r.level(), r.ip_range()) {
        (Some(e), Some(level), Some(range)) if !r.is_rewrite() => next_left(e.exempt(level), range).is_some(),
        (_, _, range) => range.is_some(),
    };
    match r.key_kind() {
        Kind::Name | Kind::HostMapping | Kind::IpLiteral => {
            let literal = r.key_kind() == Kind::IpLiteral;
            let ranged = whole(rich.clone().filter(|_| literal && has_range()));
            let key = if literal {
                reverse_dotted(&r.key)
            } else {
                r.key.clone()
            };
            let left = match exceptions {
                Some(e) => e.apply(r, &key, rich).and_then(|(_, rich, _)| rich),
                None => rich,
            };
            left.iter().for_each(|rr| f(false, rr));
            ranged.iter().for_each(|rr| f(true, rr));
        }
        Kind::IpRange => whole(rich.filter(|_| has_range()))
            .iter()
            .for_each(|rr| f(true, rr)),
        Kind::Pattern | Kind::Regex if !exceptions.is_some_and(|e| e.cancels_pattern(r)) => {
            let held = rich.filter(|_| r.pattern_spec().is_some());
            whole(held).iter().for_each(|rr| f(false, rr));
        }
        _ => {}
    }
}

/// The most different blocks one feed has at a name that are rules only for their exclusions: ordinary
/// and important ones, for the name, the names below it or both.
pub const MAX_EXCLUSIONS_AT: usize = 6;

/// Those of `rules`, all at one name (reversed, `key`), that are rules of `rich.json` only for their
/// exclusions, by their index: blocks without conditions that carry their feed's exceptions, but for
/// those that a plain block there covers ([`KeyValue::settle`]). Each rule comes with what `$badfilter`
/// does to it and its feed's exceptions.
pub fn exclusions_at<'a>(
    key: &str,
    rules: impl Iterator<Item = (&'a Rule, &'a BadfilterEffect, Option<&'a LocalExceptions>)>,
) -> Vec<(usize, RichRule)> {
    let mut plain = Flags::NONE;
    let mut out = Vec::new();
    for (i, (r, effect, exceptions)) in rules.enumerate() {
        if !takes_part(BundlePurpose::Block, true, r)
            || *effect != BadfilterEffect::Kept
            || r.rich().is_some()
        {
            continue;
        }
        match exceptions.map(|e| e.apply(r, key, None)) {
            None => plain |= r.flags.and(Flags::ALL_LEVELS),
            Some(Some((_, Some(rich), _))) => out.push((i, rich)),
            Some(Some((flags, None, _))) => plain |= flags,
            Some(None) => {}
        }
    }
    out.retain(|(_, rich)| !plain.contains(rich.flags));
    out
}

/// The rules at each name ([`set_name`]).
fn by_name(rules: &[Rule]) -> BTreeMap<String, Vec<usize>> {
    let mut at: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, r) in rules.iter().enumerate() {
        if let Some(name) = set_name(r) {
            at.entry(name).or_default().push(i);
        }
    }
    at
}

/// Notes the sets of blocks with exclusions alone, one for each name. Returns the places of those in sets
/// of several.
fn note_alone(
    admission: &mut RichAdmission<usize>,
    names: impl Iterator<Item = Vec<(usize, RichRule)>>,
) -> Vec<usize> {
    let mut several = Vec::new();
    for found in names.filter(|found| !found.is_empty()) {
        admission.note_set(found.iter().map(|(_, rich)| rich));
        if found
            .iter()
            .any(|(_, rich)| found.first().is_some_and(|(_, first)| rich != first))
        {
            several.extend(found.iter().map(|(i, _)| *i));
        }
    }
    several
}

/// The first rule that `rich.json` has no room for ([`RichAdmission`]).
fn rich_cut(
    rules: &[Rule],
    opts: &CompileOptions<'_>,
    effects: &[BadfilterEffect],
    local: &HashMap<&str, LocalExceptions>,
    orders: &BTreeMap<usize, MatchOrder>,
) -> Option<usize> {
    let mut admission = RichAdmission::default();
    // The rules with conditions of their own, by name.
    let mut named: Vec<(usize, String, bool)> = Vec::new();
    let mut copies = UNCAPPED;
    for (i, (r, effect)) in rules.iter().zip(effects).enumerate() {
        if !takes_part(opts.purpose, opts.feeds.is_some(), r) {
            continue;
        }
        let Ok(Some(mut rich)) = conditions(r, effect, &mut copies) else {
            continue;
        };
        if let Some(rr) = rich.as_mut()
            && r.is_rewrite()
        {
            rr.order = orders.get(&i).copied();
        }
        let exceptions = opts.feeds.and_then(|f| f.get(i)).and_then(|f| local.get(f));
        if rich.as_ref().is_some_and(names_entity) {
            admission.offer_entity(&i);
        }
        let name = set_name(r);
        rich_forms(r, rich, exceptions, |by_address, rr| {
            admission.offer(&i, by_address, rr);
            if let Some(name) = name.as_ref().filter(|_| is_conditional(rr)) {
                admission.note(name, by_address, rr);
                named.push((i, name.clone(), by_address));
            }
        });
    }
    if admission.needs_shared() {
        for (i, name, by_address) in &named {
            admission.offer_shared(i, name, *by_address);
        }
    }
    if admission.is_cut() {
        return admission.cut();
    }
    // Blocks with exclusions are in sets too: first those with rules with conditions at the same name, then
    // those alone. Each leaves out rules only where the bundle can't be written and nothing else is left out.
    let mut at = if local.is_empty() {
        BTreeMap::new()
    } else {
        by_name(rules)
    };
    let exclusions = |name: &str, own: &[usize]| -> Vec<(usize, RichRule)> {
        let own: Vec<_> = own
            .iter()
            .filter_map(|&i| Some((i, rules.get(i)?, effects.get(i)?)))
            .collect();
        let exceptions = |i: usize| opts.feeds.and_then(|f| f.get(i)).and_then(|f| local.get(f));
        let rows = own.iter().map(|&(i, r, effect)| (r, effect, exceptions(i)));
        let found = exclusions_at(name, rows).into_iter();
        found
            .filter_map(|(n, rich)| Some((own.get(n)?.0, rich)))
            .collect()
    };
    let conditional: BTreeSet<String> = named
        .iter()
        .filter(|(.., by_address)| !by_address)
        .map(|(_, name, _)| name.clone())
        .collect();
    for name in conditional {
        for (i, rich) in exclusions(&name, &at.remove(&name).unwrap_or_default()) {
            admission.note(&name, false, &rich);
            named.push((i, name.clone(), false));
        }
    }
    let share = |admission: &mut RichAdmission<usize>| {
        for (i, name, by_address) in &named {
            admission.offer_shared(i, name, *by_address);
        }
    };
    if admission.needs_shared() && admission.is_refused() {
        share(&mut admission);
    }
    if admission.is_cut() {
        return admission.cut();
    }
    let alone = at.iter().map(|(name, own)| exclusions(name, own));
    let several = note_alone(&mut admission, alone);
    if admission.needs_shared() && admission.is_refused() {
        share(&mut admission);
        several.iter().for_each(|i| admission.offer_several(i, false));
    }
    admission.cut()
}

/// Not capped: this is the reference build of a rule list the caller holds; core refuses a build past
/// `picket_rules::badfilter::MAX_SUPPRESSOR_COPIES`.
const UNCAPPED: SuppressorCopies = SuppressorCopies {
    made: 0,
    cap: u64::MAX,
};

/// Compiles a bundle's rules (see the module docs).
pub fn compile_rules(rules: &[Rule], opts: &CompileOptions<'_>) -> Compiled {
    let effects = match opts.feeds {
        Some(feeds) => resolve_by_feed(rules, feeds),
        None => resolve(rules),
    };
    // Each feed's exceptions, when the feeds keep them to themselves.
    let mut by_feed: HashMap<&str, Vec<(&Rule, &BadfilterEffect)>> = HashMap::new();
    for ((r, effect), feed) in rules.iter().zip(&effects).zip(opts.feeds.unwrap_or(&[])) {
        if is_local_exception(r) {
            by_feed.entry(feed).or_default().push((r, effect));
        }
    }
    let local: HashMap<&str, LocalExceptions> = by_feed
        .into_iter()
        .map(|(f, v)| (f, LocalExceptions::of(v)))
        .collect();
    let orders = answer_orders(rules);
    let rich_cut = rich_cut(rules, opts, &effects, &local, &orders);
    let mut expander = opts.psl.map(|l| EntityExpander::new(l, opts.max_entities));
    let mut out = Compiled::default();
    let mut classes: BTreeSet<IpPatternClass> = BTreeSet::new();
    let mut copies = UNCAPPED;
    for (i, r) in rules.iter().enumerate() {
        if !takes_part(opts.purpose, opts.feeds.is_some(), r) {
            continue;
        }
        let exceptions = opts.feeds.and_then(|f| f.get(i)).and_then(|f| local.get(f));
        let effect = effects.get(i).unwrap_or(&BadfilterEffect::Kept);
        let Ok(Some(mut rich)) = conditions(r, effect, &mut copies) else {
            continue;
        };
        let past = rich_cut.is_some_and(|cut| i >= cut);
        if past && rich.is_some() {
            out.past_rich.push(i);
            continue;
        }
        if let Some(rr) = rich.as_mut()
            && r.is_rewrite()
        {
            rr.order = orders.get(&i).copied();
        }
        if let Some(rr) = rich.as_mut()
            && names_entity(rr)
            && let Some(x) = expander.as_mut()
            && !x.expand(rr)
        {
            out.refused.push(i);
            continue;
        }
        if can_match_ip_text(r) {
            classes.insert(class_of(r));
        }
        match r.key_kind() {
            Kind::Name | Kind::HostMapping | Kind::IpLiteral => {
                let key = if r.key_kind() == Kind::IpLiteral {
                    reverse_dotted(&r.key)
                } else {
                    r.key.clone()
                };
                let left = match exceptions {
                    Some(e) => e.apply(r, &key, rich.clone()),
                    None => Some((r.flags.and(Flags::ALL_LEVELS), rich.clone(), None)),
                };
                if let Some((mut flags, mut rich, mut cut)) = left {
                    if past && rich.is_some() {
                        (flags, rich, cut) = (r.flags.and(Flags::ALL_LEVELS), None, Some(String::new()));
                    }
                    out.cuts.extend(cut.map(|c| (i, c)));
                    out.keys.entry(key.clone()).or_default().add(Folded {
                        key,
                        flags: if rich.is_some() { Flags::HAS_RICH } else { flags },
                        rich,
                    });
                }
                if r.key_kind() == Kind::IpLiteral {
                    push_ip(&mut out, i, r, rich.as_ref(), exceptions);
                }
            }
            Kind::IpRange => push_ip(&mut out, i, r, rich.as_ref(), exceptions),
            Kind::Pattern | Kind::Regex => {
                if exceptions.is_some_and(|e| e.cancels_pattern(r)) {
                    continue;
                }
                let Some(mut spec) = r.pattern_spec() else {
                    continue;
                };
                let exact = r.flags.exact().union(r.flags.subs_as_exact());
                match rich {
                    Some(mut rr) => {
                        rr.flags = exact;
                        spec.flags = Flags::HAS_RICH;
                        spec.rich = Some(rr);
                    }
                    None => {
                        spec.flags = exact;
                        spec.rich = None;
                    }
                }
                out.patterns.push(CompiledPattern {
                    rule: i,
                    spec,
                    admit: PatternAdmit::Free,
                });
            }
            _ => {}
        }
    }
    out.keys.values_mut().for_each(KeyValue::settle);
    if let Some(x) = &expander {
        out.entities = x.table();
    }
    out.ip_pattern_classes = classes.into_iter().collect();
    // The reference's admission, over its own pattern list (badfiltered and entity-refused rules
    // included, as it holds them), applied to the patterns kept here.
    let adm = pattern_admission_of(opts.purpose, rules, opts.feeds, opts.pattern_budget);
    out.patterns = admit_once(std::mem::take(&mut out.patterns), &adm);
    out.pattern_admission = adm;
    out.pattern_budget = opts.pattern_budget;
    out
}

/// Merges equal `patterns`, those that `$badfilter` rules and exceptions leave in bundle order, and
/// sets what `adm` decided for each. The first of them left is kept. It may repeat one that its own
/// feed cancelled, whose cost it then has.
pub fn admit_once(patterns: Vec<CompiledPattern>, adm: &PatternAdmission) -> Vec<CompiledPattern> {
    let resident: HashMap<usize, usize> = adm.resident.iter().copied().collect();
    let first: HashMap<usize, usize> = adm.copies.iter().copied().collect();
    let over: HashSet<usize> = adm.over_budget.iter().copied().collect();
    let large: HashSet<usize> = adm.too_large.iter().copied().collect();
    let mut seen: HashSet<PatternSpec> = HashSet::new();
    patterns
        .into_iter()
        .filter(|p| seen.insert(p.spec.clone()))
        .map(|p| {
            let held = first.get(&p.rule).unwrap_or(&p.rule);
            let admit = if let Some(&cost) = resident.get(held) {
                PatternAdmit::Resident { cost }
            } else if over.contains(&p.rule) {
                PatternAdmit::OverBudget
            } else if large.contains(&p.rule) {
                PatternAdmit::TooLarge
            } else {
                PatternAdmit::Free
            };
            CompiledPattern { admit, ..p }
        })
        .collect()
}

/// Each `$dnsrewrite` rule's stored order (#153 §6.6): urlfilter's filing, its `seq` the rule's
/// rank among the bundle's rewrite rules in bundle order ([`picket_rules::order::ranked`]), so a
/// block-only edit leaves every order key as it was. Core's order pass stores the same.
pub fn answer_orders(rules: &[Rule]) -> BTreeMap<usize, MatchOrder> {
    let filed = urlfilter_order(rules);
    let rewrites: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.is_rewrite())
        .map(|(i, _)| i)
        .collect();
    let orders: Vec<Option<MatchOrder>> = rewrites
        .iter()
        .map(|&i| filed.get(i).copied().flatten())
        .collect();
    rewrites
        .into_iter()
        .zip(picket_rules::order::ranked(&orders))
        .collect()
}

fn push_ip(
    out: &mut Compiled,
    i: usize,
    r: &Rule,
    rich: Option<&RichRule>,
    exceptions: Option<&LocalExceptions>,
) {
    let Some(range) = r.ip_range() else { return };
    let ranges = match (exceptions, r.level()) {
        (Some(e), Some(level)) if !r.is_rewrite() => e.ranges_left(range, level),
        _ => vec![range],
    };
    let exact = r.flags.exact().union(r.flags.subs_as_exact());
    let (flags, rich) = match rich {
        Some(rr) => {
            let mut rr = rr.clone();
            rr.flags = exact;
            (Flags::NONE, Some(rr))
        }
        None => (exact, None),
    };
    out.ip_rules.extend(ranges.into_iter().map(|range| {
        let rich = rich.clone();
        (i, IpRuleInput { range, flags, rich })
    }));
}

/// Which part a key goes in, given its reversed name and flags (core's tiering).
pub type PartOf<'a> = &'a dyn Fn(&str, Flags) -> Part;

/// How [`build`] writes a bundle version.
pub struct BuildOptions<'a> {
    pub bundle: &'a str,
    pub purpose: BundlePurpose,
    /// 0 = one shard.
    pub max_shard_keys: u64,
    /// Which part a key goes in (block bundles; only plain blocks may go cold). `None`: all hot.
    pub part_of: Option<PartOf<'a>>,
    /// Subsumption pruning (default on).
    pub prune: bool,
    pub issued_at: &'a str,
    pub feed_runs: BTreeMap<String, u64>,
}

impl<'a> BuildOptions<'a> {
    pub fn new(bundle: &'a str, purpose: BundlePurpose) -> Self {
        BuildOptions {
            bundle,
            purpose,
            max_shard_keys: 1_000_000,
            part_of: None,
            prune: true,
            issued_at: "2026-11-21T00:00:00Z",
            feed_runs: BTreeMap::new(),
        }
    }
}

/// A from-scratch bundle version: its head and every blob it names.
#[derive(Clone, Debug)]
pub struct BuiltBundle {
    pub head: Head,
    pub head_blob: Blob,
    /// Every blob by id (manifests, tables of names, filters, page files, `ips.bin`, segments).
    pub blobs: BTreeMap<String, Vec<u8>>,
    /// The keys by part after pruning (reversed name → value).
    pub hot_keys: BTreeMap<String, Value>,
    pub cold_keys: BTreeMap<String, Value>,
    pub runs: BTreeMap<IpShardId, Vec<Run>>,
    pub pattern_fates: Vec<PatternFate>,
    /// Keys left out by subsumption pruning.
    pub pruned: usize,
}

/// Assigns parts and prunes subsumed keys (bundles.md §1 Tiers, §2).
pub fn place_and_prune(
    keys: &BTreeMap<String, KeyValue>,
    part_of: Option<PartOf<'_>>,
    prune: bool,
) -> (BTreeMap<String, (Part, KeyValue)>, usize) {
    let placed: BTreeMap<&str, (Part, &KeyValue)> = keys
        .iter()
        .map(|(k, v)| {
            let part = match part_of {
                Some(f) if v.flags.is_plain_block() && v.rich.is_empty() => f(k, v.flags),
                _ => Part::Hot,
            };
            (k.as_str(), (part, v))
        })
        .collect();
    let mut out = BTreeMap::new();
    let mut pruned = 0usize;
    for (k, (part, v)) in &placed {
        if prune && !v.flags.contains(Flags::HAS_RICH) {
            let mut ancestors: Vec<(Flags, Part)> = Vec::new();
            let mut s: &str = k;
            while let Some(i) = s.rfind('.') {
                s = s.get(..i).unwrap_or("");
                if let Some((p, a)) = placed.get(s) {
                    ancestors.push((a.flags, *p));
                }
            }
            if is_subsumed(v.flags, covering_subs(*part, &ancestors)) {
                pruned = pruned.saturating_add(1);
                continue;
            }
        }
        out.insert((*k).to_string(), (*part, (*v).clone()));
    }
    (out, pruned)
}

/// Builds every blob of a bundle version from compiled rules.
pub fn build(c: &Compiled, opts: &BuildOptions<'_>) -> Result<BuiltBundle, WriteError> {
    let seed = bundle_hash_seed(opts.bundle);
    let part_of = if opts.purpose == BundlePurpose::Block {
        opts.part_of
    } else {
        None
    };
    let (placed, pruned) = place_and_prune(&c.keys, part_of, opts.prune);
    let mut rich = RichBuilder::new();
    rich.set_entities(c.entities.clone());
    let mut hot_keys: BTreeMap<String, Value> = BTreeMap::new();
    let mut cold_keys: BTreeMap<String, Value> = BTreeMap::new();
    for (k, (part, v)) in &placed {
        let value = if v.rich.is_empty() {
            Value::flags_only(v.flags)
        } else {
            let set = rich.set(&v.rich);
            Value::new(v.flags | Flags::HAS_RICH, set)
        };
        match part {
            Part::Hot => hot_keys.insert(k.clone(), value),
            Part::Cold => cold_keys.insert(k.clone(), value),
        };
    }
    let mut blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let put = |b: &Blob, blobs: &mut BTreeMap<String, Vec<u8>>| {
        blobs.insert(b.id.clone(), b.bytes.clone());
    };
    // Hot shards.
    let (hot_dir, next_shard) = shard_dir_for(hot_keys.keys(), seed, opts.max_shard_keys);
    let mut shards = Vec::new();
    {
        let mut writers: BTreeMap<u32, HotBaseWriter> = hot_dir
            .entries()
            .iter()
            .map(|e| (e.shard, HotBaseWriter::new(opts.bundle, e.shard, seed)))
            .collect();
        for (k, v) in &hot_keys {
            let s = hot_dir.shard_of(KeyHash::of(seed, k.as_bytes()));
            if let Some(w) = writers.get_mut(&s) {
                w.insert(k.as_bytes(), *v)?;
            }
        }
        for (n, w) in writers {
            let base = w.finish()?;
            put(&base.manifest, &mut blobs);
            for (_, f) in &base.files {
                put(f, &mut blobs);
            }
            let cost = base.cost();
            shards.push(ShardRef {
                shard: n,
                base: base.id().to_string(),
                seq: 0,
                checksum: base.checksum,
                deltas: Vec::<DeltaRef>::new(),
                base_seq: 0,
                ram: cost.ram,
                scratch: cost.scratch,
            });
        }
    }
    // Cold shards.
    let mut cold_shards = Vec::new();
    let mut cold_dir_entries = Vec::new();
    let mut next_cold_shard = 0;
    if !cold_keys.is_empty() {
        let (cold_dir, next) = shard_dir_for(cold_keys.keys(), seed, opts.max_shard_keys);
        next_cold_shard = next;
        cold_dir_entries = cold_dir.entries().to_vec();
        let mut writers: BTreeMap<u32, ColdBaseWriter> = cold_dir
            .entries()
            .iter()
            .map(|e| (e.shard, ColdBaseWriter::new(opts.bundle, e.shard, seed)))
            .collect();
        for (k, v) in &cold_keys {
            let s = cold_dir.shard_of(KeyHash::of(seed, k.as_bytes()));
            if let Some(w) = writers.get_mut(&s) {
                w.insert(k.as_bytes(), *v)?;
            }
        }
        for (n, w) in writers {
            let base = w.finish()?;
            put(&base.manifest, &mut blobs);
            for (_, f) in &base.files {
                put(f, &mut blobs);
            }
            let cost = base.cost();
            cold_shards.push(ShardRef {
                shard: n,
                base: base.id().to_string(),
                seq: 0,
                checksum: base.checksum,
                deltas: Vec::new(),
                base_seq: 0,
                ram: cost.ram,
                scratch: cost.scratch,
            });
        }
    }
    // IP shards.
    let ip_inputs: Vec<IpRuleInput> = c.ip_rules.iter().map(|(_, r)| r.clone()).collect();
    let runs = fold_runs(&ip_inputs, &mut rich);
    let mut ip_shards = Vec::new();
    for (id, rs) in &runs {
        let b = ip_base(*id, rs)?;
        put(&b.blob, &mut blobs);
        let cost = crate::alloc::ip_base_cost(&b.blob.bytes)?;
        ip_shards.push(IpShardRef {
            ip_shard: *id,
            base: b.blob.id.clone(),
            seq: 0,
            checksum: b.checksum,
            deltas: Vec::new(),
            base_seq: 0,
            ram: cost.ram,
            scratch: cost.scratch,
        });
    }
    // Segments (patterns intern their rich rules first, so rich.json holds every set).
    let inputs: Vec<PatternInput> = c
        .patterns
        .iter()
        .map(|p| PatternInput {
            rich_set: p.spec.rich.as_ref().map(|r| rich.set(std::slice::from_ref(r))),
            spec: p.spec.clone(),
            admit: p.admit,
        })
        .collect();
    let Segments {
        patterns,
        rich: rich_blob,
        fates,
        ..
    } = segments(&inputs, c.pattern_budget, &rich)?;
    put(&patterns, &mut blobs);
    put(&rich_blob, &mut blobs);
    // The head's allow items and answers (#153 §6.6), over what the head holds: every key after
    // pruning, the patterns as admitted, the runs.
    let keys: BTreeMap<&str, Value> = hot_keys
        .iter()
        .chain(cold_keys.iter())
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    let built_overrides = crate::overrides::overrides_of(
        opts.purpose,
        seed,
        &rich,
        keys.iter().map(|(k, v)| (k.as_bytes(), *v)),
        &inputs,
        &runs,
    )?;
    if let Some((b, _)) = &built_overrides.file {
        put(b, &mut blobs);
    }
    let head = Head {
        bundle: opts.bundle.to_string(),
        format: FORMAT,
        hash_seed: seed,
        shard_dir: hot_dir.entries().to_vec(),
        shards,
        cold_shard_dir: cold_dir_entries,
        cold_shards,
        ip_shards,
        segments: [
            (PATTERNS.to_string(), patterns.id.clone()),
            (RICH.to_string(), rich_blob.id.clone()),
        ]
        .into_iter()
        .collect(),
        pattern_budget: c.pattern_budget,
        segment_hints: segment_hints(&patterns.bytes, &rich_blob.bytes, c.pattern_budget)?,
        ip_pattern_classes: c.ip_pattern_classes.clone(),
        feed_runs: opts.feed_runs.clone(),
        issued_at: opts.issued_at.to_string(),
        purpose: opts.purpose,
        max_shard_keys: opts.max_shard_keys,
        next_shard,
        next_cold_shard,
        overrides: built_overrides.file.map(|(_, e)| e),
        answers_digest: built_overrides.answers_digest,
        has_answers: built_overrides.has_answers,
    };
    let (hb, _) = head.to_blob();
    Ok(BuiltBundle {
        head,
        head_blob: Blob::new(hb),
        blobs,
        hot_keys,
        cold_keys,
        runs,
        pattern_fates: fates,
        pruned,
    })
}

/// The segments' costs (#153 §5.1), from their written bytes.
pub fn segment_hints(
    patterns: &[u8],
    rich: &[u8],
    budget: usize,
) -> Result<BTreeMap<String, crate::head::Hint>, WriteError> {
    let p = crate::alloc::patterns_cost(patterns, budget)?;
    let r = crate::alloc::rich_cost(rich)?;
    Ok([
        (
            PATTERNS.to_string(),
            crate::head::Hint {
                ram: p.ram,
                scratch: p.scratch,
            },
        ),
        (
            RICH.to_string(),
            crate::head::Hint {
                ram: r.ram,
                scratch: r.scratch,
            },
        ),
    ]
    .into_iter()
    .collect())
}

/// A directory sized for these keys, and the next unused shard number.
pub fn shard_dir_for<'k>(
    keys: impl Iterator<Item = &'k String>,
    seed: u64,
    max_shard_keys: u64,
) -> (ShardDir, u32) {
    let mut hist = Histogram::default();
    for k in keys {
        hist.add(KeyHash::of(seed, k.as_bytes()));
    }
    let start = ShardDir::single(0);
    match plan(&start, &hist, max_shard_keys, 1) {
        Ok(p) => (p.dir, p.next),
        Err(_) => (start, 1),
    }
}

/// Where blobs come from when loading a whole head.
pub trait BlobSource {
    /// The verified-or-not bytes of blob `id` (the loader verifies them).
    fn blob(&self, id: &str) -> Option<Vec<u8>>;
}

impl BlobSource for BTreeMap<String, Vec<u8>> {
    fn blob(&self, id: &str) -> Option<Vec<u8>> {
        self.get(id).cloned()
    }
}

fn need(store: &dyn BlobSource, id: &str) -> Result<Vec<u8>, LoadError> {
    store
        .blob(id)
        .ok_or_else(|| LoadError::Mismatch(format!("missing blob {id}")))
}

/// A shard's delta blobs, verified, in chain order.
fn chain(store: &dyn BlobSource, deltas: &[DeltaRef]) -> Result<Vec<Vec<u8>>, LoadError> {
    let mut out = Vec::with_capacity(deltas.len());
    for d in deltas {
        let bytes = need(store, &d.blake3)?;
        crate::head::verify_blob(&bytes, &d.blake3)?;
        out.push(bytes);
    }
    Ok(out)
}

fn refs<'a>(v: &'a [Vec<u8>], deltas: &'a [DeltaRef]) -> Vec<crate::delta::DeltaInput<'a>> {
    v.iter()
        .zip(deltas)
        .map(|(b, d)| crate::delta::DeltaInput::listed(b, d))
        .collect()
}

/// Loads a whole head: every shard (base plus its delta chain), cold part (when `pages` reads its
/// page files; otherwise not loaded), IP shard and segment. The edge's boot path: each shard's chain
/// is applied with one overlay rebuild. Activation of a later head swaps parts one at a time
/// instead ([`Bundle::with_hot`] and friends).
pub fn load_bundle(
    head_bytes: &[u8],
    store: &dyn BlobSource,
    pages: Option<&dyn PageReader>,
    pattern_budget: usize,
) -> Result<Bundle, LoadError> {
    let head = Head::from_bytes(head_bytes)?;
    let head_id: Arc<str> = crate::bytes::object_id(head_bytes).into();
    let rich_id = head
        .segment(RICH)
        .ok_or_else(|| LoadError::Mismatch("no rich.json".into()))?;
    let rich = load_rich(rich_id, &need(store, rich_id)?)?;
    let pat_id = head
        .segment(PATTERNS)
        .ok_or_else(|| LoadError::Mismatch("no patterns.bin".into()))?;
    let patterns = PatternsPart::load(
        head_id.clone(),
        pat_id,
        &need(store, pat_id)?,
        pattern_budget.min(head.pattern_budget),
        rich.clone(),
    )?;
    let mut hot = Vec::new();
    for s in &head.shards {
        let manifest = need(store, &s.base)?;
        let m = crate::head::Manifest::from_bytes(&manifest)?;
        let names = need(
            store,
            &m.file(crate::head::DOMAINS_NAMES)
                .map(|f| f.blake3.clone())
                .unwrap_or_default(),
        )?;
        let bf8 = need(
            store,
            &m.file(crate::head::DOMAINS_BF8)
                .map(|f| f.blake3.clone())
                .unwrap_or_default(),
        )?;
        let mut shard = HotShard::load(
            &head.bundle,
            head_id.clone(),
            head.hash_seed,
            s.base_seq,
            HotBaseBlobs {
                base_id: &s.base,
                manifest: &manifest,
                names,
                bf8: &bf8,
            },
            rich.clone(),
        )?;
        let chain = chain(store, &s.deltas)?;
        if !chain.is_empty() {
            // The deltas' rich indices name sets of this head's segment.
            shard = shard.apply_deltas(&refs(&chain, &s.deltas), head_id.clone(), rich.clone())?;
        }
        if shard.checksum() != s.checksum {
            return Err(LoadError::NeedBase(format!("shard {} checksum", s.shard)));
        }
        hot.push(Arc::new(shard));
    }
    let cold = match (head.has_cold(), pages) {
        (false, _) => Cold::None,
        (true, None) => Cold::NotLoaded,
        (true, Some(reader)) => {
            let mut shards = Vec::new();
            for s in &head.cold_shards {
                let manifest = need(store, &s.base)?;
                let m = crate::head::Manifest::from_bytes(&manifest)?;
                let bf8 = need(
                    store,
                    &m.file(crate::head::COLD_BF8)
                        .map(|f| f.blake3.clone())
                        .unwrap_or_default(),
                )?;
                let index = need(
                    store,
                    &m.file(crate::head::COLD_IDX)
                        .map(|f| f.blake3.clone())
                        .unwrap_or_default(),
                )?;
                let pages_id = m
                    .file(crate::head::COLD_PAGES)
                    .map(|f| f.blake3.clone())
                    .unwrap_or_default();
                let mut hdr = [0u8; PAGE_SIZE];
                reader
                    .read_page(&pages_id, 0, &mut hdr)
                    .map_err(|e| LoadError::Page(crate::page::PageError::from_read(&e)))?;
                let mut shard = ColdShard::load(
                    &head.bundle,
                    head_id.clone(),
                    head.hash_seed,
                    s.base_seq,
                    ColdBaseBlobs {
                        base_id: &s.base,
                        manifest: &manifest,
                        bf8: &bf8,
                        index,
                    },
                    &hdr,
                )?;
                let chain = chain(store, &s.deltas)?;
                if !chain.is_empty() {
                    shard = shard.apply_deltas(&refs(&chain, &s.deltas), reader)?;
                }
                if shard.checksum() != s.checksum {
                    return Err(LoadError::NeedBase(format!("cold shard {} checksum", s.shard)));
                }
                shards.push(Arc::new(shard));
            }
            Cold::Loaded(Arc::new(ColdPart::new(&head.cold_shard_dir, shards, None)?))
        }
    };
    let mut ip = Vec::new();
    for s in &head.ip_shards {
        let bytes = need(store, &s.base)?;
        let mut shard = IpShard::load(
            &head.bundle,
            head_id.clone(),
            &s.base,
            s.base_seq,
            &bytes,
            rich.clone(),
        )?;
        if shard.id != s.ip_shard {
            return Err(LoadError::Mismatch("ips.bin is for another shard".into()));
        }
        let chain = chain(store, &s.deltas)?;
        if !chain.is_empty() {
            shard = shard.apply_deltas(&refs(&chain, &s.deltas), head_id.clone(), rich.clone())?;
        }
        if shard.checksum() != s.checksum {
            return Err(LoadError::NeedBase(format!("ip shard {} checksum", s.ip_shard)));
        }
        ip.push(Arc::new(shard));
    }
    Bundle::assemble(
        &head,
        head_id,
        LoadedParts {
            hot,
            cold,
            ip,
            patterns,
        },
    )
}
