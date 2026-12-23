//! Compiling a bundle's rules (bundles.md §2 "Every build applies"; rules.md §3–§4), the way
//! picket-bundle's [`picket_bundle::compile::compile_rules`] does for a whole rule list, but per
//! part so a build holds only what it needs:
//!
//! - **One key** ([`compile_key`]): the rules folding into a domain key, with `$badfilter`
//!   resolved among them (a `$badfilter` targets rules with its own pattern text, which name the
//!   same key; in a block bundle only those of its own feed, [`super::source::badfilter_effects`]),
//!   and in a block bundle narrowed by their own feed's exceptions ([`BundleWide::local`]), folded into flags and rich rules ([`KeyValue`]).
//! - **Patterns** ([`compile_patterns`]) and **IP rules** ([`compile_ips_ordered`]): every one of the
//!   bundle's, read in full each build that needs them; the pattern admission is the reference
//!   matcher's ([`pattern_admission_of`]), so the edge drops exactly what core's reference drops.
//! - **Bundle-wide inputs** ([`BundleWide`]): urlfilter's matched-rule order of `$dnsrewrite`
//!   rules ([`rank_orders`]) and the `$denyallow` entity table within the per-bundle cap
//!   ([`expand_entities`]), both functions of the current rules alone, so an incremental build
//!   and a build from scratch agree. Readers that match some of a bundle's rules learn which the
//!   cap leaves out from the same functions ([`LeftOutRules`]).
//!
//! **Rewrite order.** urlfilter orders a query's matching rewrites by where it files each rule,
//! which depends on every network rule before it in the bundle. When no two of the bundle's
//! rewrite rules can match one query, the order can't change a decision, and each rewrite takes
//! its rank among the rewrites (cheap: no bundle-wide pass). Otherwise the compiler streams the
//! whole bundle in bundle order through [`picket_rules::order::OrderFiler`] and takes urlfilter's
//! exact filing, each rewrite keeping its filing slice with its rank among the rewrites as its
//! `seq` ([`picket_rules::order::ranked`], #153 §6.6): a raw place counts every rule, so a
//! block-only edit would shift it and change the head's `answers_digest`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::Arc;

use picket_bundle::compile::CompiledPattern;
use picket_bundle::head::IpPatternClass;
use picket_bundle::patterns::PatternAdmit;
use picket_bundle::runs::IpRuleInput;
use picket_rules::badfilter::{BadfilterEffect, SuppressorCopies, TooManySuppressors, effective_rich};
use picket_rules::compile::{KeyValue, can_match_ip_text};
use picket_rules::entity::{EntityExpander, EntityTable, MAX_ENTITIES_PER_BUNDLE, needed};
use picket_rules::exclusion::{LocalExceptions, is_local_exception};
use picket_rules::flags::Level;
use picket_rules::matcher::{BundlePurpose, PatternAdmission, pattern_admission_of};
use picket_rules::order::MatchOrder;
use picket_rules::rule::{Folded, RichRule};
use picket_rules::{Flags, Kind, Rule, RuleType};

use super::ipfold::Input;
use super::source::{LeftOutExceptions, LocalByFeed, OrderKey, Row, View, badfilter_effects, domain_key};
use crate::entries::EntrySource;

/// What every part of one build compiles against.
#[derive(Clone, Debug, Default)]
pub struct BundleWide {
    pub purpose: Action,
    /// Each feed's exceptions, which act on its own blocks; `None`: the feeds act as one list
    /// ([`super::spec::Spec::isolates_feeds`]).
    pub local: Option<Arc<LocalByFeed>>,
    /// The exceptions left out for their number.
    pub too_many: LeftOutExceptions,
    /// The `$dnsrewrite` rules' orders, by their place in bundle order.
    pub orders: HashMap<OrderKey, MatchOrder>,
    /// True when the orders are urlfilter's exact filing (two rewrites can match one query).
    pub exact_orders: bool,
    /// The expanded entities `rich.json` carries.
    pub entities: EntityTable,
    /// Rules whose entities didn't fit the cap: left out (core counts them and raises
    /// `bundle_guardrail`).
    pub refused: HashSet<OrderKey>,
    /// Where rules with conditions start being left out: `rich.json` holds no more
    /// ([`super::rich_cut::find`]).
    pub rich_cut: Option<OrderKey>,
    /// How many each feed loses so ([`super::rich_cut::left_out`]).
    pub past_rich: BTreeMap<String, u64>,
    /// The domain keys of the entity rules (recomputed by every build).
    pub entity_keys: Vec<String>,
}

impl BundleWide {
    /// True when each feed's `$badfilter` rules and exceptions cancel only its own rules.
    pub fn isolates(&self) -> bool {
        self.local.is_some()
    }

    /// True when `rich.json` has no room for a rule of `row`'s.
    fn is_past_rich(&self, row: &Row) -> bool {
        self.rich_cut.as_ref().is_some_and(|cut| row.order >= *cut)
    }

    /// The exceptions of `row`'s feed.
    fn exceptions(&self, row: &Row) -> Option<&LocalExceptions> {
        self.local.as_ref()?.get(&row.feed)
    }
}

/// picket-rules' purpose, wrapped so [`BundleWide`] can default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Action(pub BundlePurpose);

impl Default for Action {
    fn default() -> Self {
        Action(BundlePurpose::Block)
    }
}

/// Counters a compile adds to a build's stats.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompileCounts {
    /// Rules removed by `$badfilter`.
    pub badfiltered: u64,
    /// Rules left out because their entities didn't fit.
    pub entity_refused: u64,
    /// Rich rules naming an entity the table lacks (they apply to nothing).
    pub unlinked: u64,
    /// Suppressors copied into conditionally removed rules. Each step of a build starts from the
    /// build's count so far, so the cap holds across the whole build.
    pub suppressors: SuppressorCopies,
}

fn has_entities(r: &RichRule) -> bool {
    !r.denyallow_entities.is_empty() || r.unless.iter().any(|s| !s.denyallow_entities.is_empty())
}

/// True for a rule of a `purpose` bundle that compiles to something of its own. A feed-local exception
/// acts through the blocks of its feed, and a `$badfilter` rule takes part only as a rewrite (AdGuard
/// computes rewrites without it).
pub(super) fn takes_part(purpose: BundlePurpose, isolate_feeds: bool, r: &Rule) -> bool {
    !r.kind.is_browser()
        && r.rule_type != RuleType::Browser
        && (purpose != BundlePurpose::LookupScope || r.rule_type == RuleType::Dns)
        && !(isolate_feeds && is_local_exception(r))
        && (!r.is_badfilter() || r.is_rewrite())
}

/// What `effect` leaves of the conditions of `r`, a rule that [`takes_part`]: `None` when nothing is
/// left of the rule, `Some(None)` for one without conditions.
pub(super) fn conditions(
    r: &Rule,
    effect: &BadfilterEffect,
    copies: &mut SuppressorCopies,
) -> Result<Option<Option<RichRule>>, TooManySuppressors> {
    if r.is_badfilter() {
        return Ok(Some(r.rich()));
    }
    effective_rich(r, effect, copies)
}

/// A rule's effective rich rule after `$badfilter`, rewrite order and entities: `None` when it
/// doesn't take part, `Some(None)` for a plain rule, `Some(Some(rich))` for a rich one. Refused
/// past the build's cap on suppressor copies.
fn effective(
    wide: &BundleWide,
    row: &Row,
    effect: &BadfilterEffect,
    counts: &mut CompileCounts,
) -> Result<Option<Option<RichRule>>, TooManySuppressors> {
    let r = &row.rule;
    if !takes_part(wide.purpose.0, wide.isolates(), r) {
        return Ok(None);
    }
    let Some(mut rich) = conditions(r, effect, &mut counts.suppressors)? else {
        counts.badfiltered += 1;
        return Ok(None);
    };
    if rich.is_some() && wide.is_past_rich(row) {
        return Ok(None);
    }
    if let Some(rr) = rich.as_mut() {
        if r.is_rewrite() {
            rr.order = Some(wide.orders.get(&row.order).copied().unwrap_or(MatchOrder {
                gram: None,
                seq: u32::MAX,
            }));
        }
        if has_entities(rr) {
            if wide.refused.contains(&row.order) {
                counts.entity_refused += 1;
                return Ok(None);
            }
            if !wide.entities.link(rr) {
                counts.unlinked += 1;
            }
        }
    }
    Ok(Some(rich))
}

/// Folds one domain key's rules (in bundle order) into its value; `None` when no rule takes
/// part (every one removed or none left).
pub fn compile_key(
    wide: &BundleWide,
    rows: &[Row],
    counts: &mut CompileCounts,
) -> Result<Option<KeyValue>, TooManySuppressors> {
    let effects = badfilter_effects(wide.isolates(), rows);
    let mut kv = KeyValue::default();
    let mut any = false;
    for (i, row) in rows.iter().enumerate() {
        let effect = effects.get(i).cloned().unwrap_or(BadfilterEffect::Kept);
        let Some(rich) = effective(wide, row, &effect, counts)? else {
            continue;
        };
        let Some(key) = domain_key(&row.rule) else {
            continue;
        };
        let left = match &wide.local {
            Some(l) => l.apply(row, &key, rich),
            None => Some((row.rule.flags.and(Flags::ALL_LEVELS), rich, None)),
        };
        let Some((flags, rich, _)) = left else { continue };
        kv.add(Folded {
            key,
            flags: if rich.is_some() { Flags::HAS_RICH } else { flags },
            rich,
        });
        any = true;
    }
    kv.settle();
    Ok(any.then_some(kv))
}

/// The rules at one key that decide its part.
pub struct Standing<'a> {
    /// Those `$badfilter` rules and feed-local exceptions leave, for some queries at least: neither a
    /// removed rule nor the rule that removes it lists the key for its feed.
    pub rows: Vec<&'a Row>,
    /// They merge into a plain block, the only value a cold part holds.
    pub plain: bool,
    /// What they merge into.
    pub value: KeyValue,
}

/// The [`Standing`] rules among one key's `rows`; `local`: [`BundleWide::local`].
pub fn standing<'a>(local: Option<&LocalByFeed>, rows: &'a [Row]) -> Standing<'a> {
    let mut left = Vec::with_capacity(rows.len());
    let mut kv = KeyValue::default();
    let mut conditional = false;
    for (row, effect) in rows.iter().zip(badfilter_effects(local.is_some(), rows)) {
        if matches!(effect, BadfilterEffect::Removed { .. })
            || local.is_some() && is_local_exception(&row.rule)
        {
            continue;
        }
        let Some(f) = row.rule.fold() else { continue };
        let f = match local {
            Some(l) => match l.apply(row, &f.key, f.rich) {
                Some((flags, rich, _)) => Folded {
                    key: f.key,
                    flags: if rich.is_some() { Flags::HAS_RICH } else { flags },
                    rich,
                },
                None => continue,
            },
            None => f,
        };
        conditional |= matches!(effect, BadfilterEffect::Suppressed { .. });
        kv.add(f);
        left.push(row);
    }
    kv.settle();
    Standing {
        plain: !conditional && kv.flags.is_plain_block() && kv.rich.is_empty(),
        value: kv,
        rows: left,
    }
}

/// The bundle's patterns, compiled with the reference's admission.
pub struct Patterns {
    pub patterns: Vec<CompiledPattern>,
    pub admission: PatternAdmission,
    /// Indices into the rows given (for alerts).
    pub rows: Vec<Row>,
}

/// The digest a pattern admission is cached under: the pattern rows in bundle order, the purpose
/// and the budget.
pub fn admission_digest(purpose: BundlePurpose, rows: &[Row], budget: usize) -> String {
    let mut s = format!("{purpose:?}|{budget}\n");
    for r in rows {
        s.push_str(&format!("{:?}\n", r.order));
    }
    picket_api::ids::object_id(s.as_bytes())
}

/// Compiles every pattern rule (rows in bundle order) as picket-bundle's compiler does; `cached`
/// is the reference's admission of exactly these rows, if known.
pub fn compile_patterns(
    wide: &BundleWide,
    rows: Vec<Row>,
    budget: usize,
    counts: &mut CompileCounts,
    cached: Option<PatternAdmission>,
) -> Result<Patterns, TooManySuppressors> {
    let effects = badfilter_effects(wide.isolates(), &rows);
    let mut patterns = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let effect = effects.get(i).cloned().unwrap_or(BadfilterEffect::Kept);
        let Some(rich) = effective(wide, row, &effect, counts)? else {
            continue;
        };
        let r = &row.rule;
        if !matches!(r.key_kind(), Kind::Pattern | Kind::Regex)
            || wide.exceptions(row).is_some_and(|e| e.cancels_pattern(r))
        {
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
        patterns.push(CompiledPattern {
            rule: i,
            spec,
            admit: PatternAdmit::Free,
        });
    }
    // The reference's admission over its own pattern list (badfiltered and entity-refused rules
    // included, as it holds them).
    let adm = cached.unwrap_or_else(|| {
        let rules: Vec<Rule> = rows.iter().map(|r| r.rule.clone()).collect();
        pattern_admission_of(wide.purpose.0, &rules, wide.isolates(), budget)
    });
    let resident: HashMap<usize, usize> = adm.resident.iter().copied().collect();
    let over: HashSet<usize> = adm.over_budget.iter().copied().collect();
    let large: HashSet<usize> = adm.too_large.iter().copied().collect();
    for p in patterns.iter_mut() {
        p.admit = if let Some(&cost) = resident.get(&p.rule) {
            PatternAdmit::Resident { cost }
        } else if over.contains(&p.rule) {
            PatternAdmit::OverBudget
        } else if large.contains(&p.rule) {
            PatternAdmit::TooLarge
        } else {
            PatternAdmit::Free
        };
    }
    Ok(Patterns {
        patterns,
        admission: adm,
        rows,
    })
}

/// Compiles every IP rule (rows in bundle order) into the inputs runs fold from, each with its
/// place in bundle order. `$badfilter` only relates rules with
/// one identity (one range), so a group holding every rule of its ranges compiles as the whole
/// bundle would ([`super::ipfold`] compiles one range group at a time). The sweep cuts out what the
/// feed's own exceptions exempt.
pub fn compile_ips_ordered(
    wide: &BundleWide,
    rows: &[Row],
    counts: &mut CompileCounts,
) -> Result<Vec<Input>, TooManySuppressors> {
    let effects = badfilter_effects(wide.isolates(), rows);
    let mut out = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let effect = effects.get(i).cloned().unwrap_or(BadfilterEffect::Kept);
        let Some(rich) = effective(wide, row, &effect, counts)? else {
            continue;
        };
        let r = &row.rule;
        if !matches!(r.key_kind(), Kind::IpLiteral | Kind::IpRange) {
            continue;
        }
        let Some(range) = r.ip_range() else { continue };
        let exact = r.flags.exact().union(r.flags.subs_as_exact());
        let (flags, rich) = match rich {
            Some(mut rr) => {
                rr.flags = exact;
                (Flags::NONE, Some(rr))
            }
            None => (exact, None),
        };
        let exempt = match (wide.exceptions(row), r.level()) {
            (Some(e), Some(level)) if !r.is_rewrite() => e.exempt(level).clone(),
            _ => Arc::default(),
        };
        let rule = IpRuleInput { range, flags, rich };
        out.extend(Input::new(row.order.clone(), rule, exempt));
    }
    Ok(out)
}

/// The IP-text pattern classes of the rules given (rules.md §6; bundles.md §6
/// `ip_pattern_classes`). Over-approximating (a removed rule may still count) only turns the
/// edge's IPv4 fast path off.
pub fn ip_pattern_classes<'a>(rows: impl Iterator<Item = &'a Row>) -> Vec<IpPatternClass> {
    let mut classes = BTreeSet::new();
    for row in rows {
        let r = &row.rule;
        if r.kind.is_browser() || (r.is_badfilter() && !r.is_rewrite()) {
            continue;
        }
        if !can_match_ip_text(r) {
            continue;
        }
        classes.insert(if r.is_rewrite() {
            IpPatternClass::Rewrite
        } else if r.is_mapping() {
            IpPatternClass::Mapping
        } else {
            match r.level() {
                Some(Level::ImportantAllow) => IpPatternClass::ImportantAllow,
                Some(Level::ImportantBlock) => IpPatternClass::Important,
                Some(Level::Allow) => IpPatternClass::Allow,
                _ => IpPatternClass::Block,
            }
        });
    }
    classes.into_iter().collect()
}

/// Every IP-text pattern class (over-approximating: the edge's IPv4 fast path stays off).
pub fn all_ip_pattern_classes() -> Vec<IpPatternClass> {
    vec![
        IpPatternClass::ImportantAllow,
        IpPatternClass::Important,
        IpPatternClass::Allow,
        IpPatternClass::Block,
        IpPatternClass::Rewrite,
        IpPatternClass::Mapping,
    ]
}

/// True when two of the bundle's rewrite rules may match one query, so their order can change a
/// decision: two at one key, one at a key and one below it with a subdomain flag, or any pattern
/// or IP rewrite next to another rewrite (not analysed: assumed to overlap).
pub fn rewrites_may_overlap(rewrites: &[Row]) -> bool {
    if rewrites.len() < 2 {
        return false;
    }
    let mut keyed: Vec<(String, bool)> = Vec::new();
    for r in rewrites {
        match r.rule.key_kind() {
            Kind::Name | Kind::HostMapping => {
                keyed.push((r.rule.key.clone(), r.rule.flags.intersects(Flags::ALL_SUBS)))
            }
            _ => return true,
        }
    }
    keyed.sort();
    let subs: HashSet<&str> = keyed
        .iter()
        .filter(|(_, s)| *s)
        .map(|(k, _)| k.as_str())
        .collect();
    let mut seen: HashSet<&str> = HashSet::new();
    for (k, _) in &keyed {
        if !seen.insert(k.as_str()) {
            return true;
        }
        let mut s: &str = k;
        while let Some(i) = s.rfind('.') {
            s = &s[..i];
            if subs.contains(s) {
                return true;
            }
        }
    }
    false
}

/// The rank orders: each rewrite rule's place among the bundle's rewrites, unindexed (used when
/// no two can match one query, [`rewrites_may_overlap`]).
pub fn rank_orders(rewrites: &[Row]) -> HashMap<OrderKey, MatchOrder> {
    rewrites
        .iter()
        .enumerate()
        .map(|(i, r)| {
            (
                r.order.clone(),
                MatchOrder {
                    gram: None,
                    seq: u32::try_from(i).unwrap_or(u32::MAX),
                },
            )
        })
        .collect()
}

/// Expands the `$denyallow` entities of `candidates` (the rules whose effective rich rule names
/// one, in bundle order) within the per-bundle cap: the table and the refused rules.
pub fn expand_entities(
    psl: &picket_rules::psl::PublicSuffixList,
    candidates: &mut [(OrderKey, RichRule)],
) -> (EntityTable, HashSet<OrderKey>) {
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    let mut x = EntityExpander::new(psl, MAX_ENTITIES_PER_BUNDLE);
    let mut refused = HashSet::new();
    for (k, rr) in candidates.iter_mut() {
        if !x.expand(rr) {
            refused.insert(k.clone());
        }
    }
    (x.table(), refused)
}

/// The rules of a group with conditions, and those (with orders not yet set). `copies` counts the bundle-wide pass's suppressor copies on
/// their own: the key, pattern and IP passes make the same copies again.
fn conditional_rules(
    purpose: BundlePurpose,
    isolate_feeds: bool,
    rows: &[Row],
    copies: &mut SuppressorCopies,
) -> Result<Vec<(OrderKey, RichRule)>, TooManySuppressors> {
    let effects = badfilter_effects(isolate_feeds, rows);
    let mut out = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        if !takes_part(purpose, isolate_feeds, &row.rule) {
            continue;
        }
        let effect = effects.get(i).unwrap_or(&BadfilterEffect::Kept);
        if let Some(Some(rr)) = conditions(&row.rule, effect, copies)? {
            out.push((row.order.clone(), rr));
        }
    }
    Ok(out)
}

/// The rules that name an entity in their conditions, among those stored under `keys`. With the stored key of every rule
/// that names an entity ([`View::entity_rules`]), those are the bundle's: a `$badfilter` rule and the
/// rules it cancels share a key. Takes one from `work` per entry read; `None` when it runs out.
pub fn entity_candidates_at<'k>(
    view: &View<'_>,
    c: &rusqlite::Connection,
    keys: impl IntoIterator<Item = &'k String>,
    copies: &mut SuppressorCopies,
    work: &mut usize,
    bad: &mut u64,
) -> anyhow::Result<Option<Vec<(OrderKey, RichRule)>>> {
    let (purpose, isolate) = (view.spec.rules_action(), view.spec.isolates_feeds());
    let feeds: Vec<_> = view.feeds().collect();
    let src = view.entries().open(c);
    let mut out = Vec::new();
    for key in keys {
        let mut rows = Vec::new();
        let mut over = false;
        src.at_key_stream(&feeds, key, false, &mut |_, e| {
            if *work == 0 {
                over = true;
                return ControlFlow::Break(());
            }
            *work -= 1;
            rows.extend(view.row_of(e, bad));
            ControlFlow::Continue(())
        })?;
        if over {
            return Ok(None);
        }
        let found = conditional_rules(purpose, isolate, &rows, copies)?;
        out.extend(found.into_iter().filter(|(_, rich)| has_entities(rich)));
    }
    Ok(Some(out))
}

/// The rules a bundle's build leaves out for what the rest of the bundle holds: those that need a
/// `$denyallow` entity past the cap, and those with conditions that `rich.json` has no room for.
/// Whoever matches some of a bundle's rules asks here which of them the edge doesn't have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeftOutRules {
    /// The entities expanded, when the rules name more than fit; `None`: they all do.
    entities: Option<BTreeSet<String>>,
    /// [`super::rich_cut::find`].
    rich_cut: Option<OrderKey>,
}

impl LeftOutRules {
    /// What a build of `view`'s bundle leaves out, by the build's own functions. A bundle past the
    /// limits of a build has no version, and leaves out nothing. `local`: its feeds' own exceptions,
    /// when the caller has them.
    pub fn of(
        view: &View<'_>,
        c: &rusqlite::Connection,
        local: Option<&LocalByFeed>,
    ) -> anyhow::Result<LeftOutRules> {
        let mut work = usize::MAX;
        Ok(LeftOutRules::within(view, c, local, &mut work)?.unwrap_or_default())
    }

    /// [`LeftOutRules::of`], taking one from `work` per entry read for the entities; `None` when it
    /// runs out.
    pub fn within(
        view: &View<'_>,
        c: &rusqlite::Connection,
        local: Option<&LocalByFeed>,
        work: &mut usize,
    ) -> anyhow::Result<Option<LeftOutRules>> {
        let Some(entities) = entities_within(view, c, work)? else {
            return Ok(None);
        };
        let rich_cut = match local {
            Some(l) => l.rich_cut.clone(),
            None if view.spec.isolates_feeds() => {
                view.local_exceptions(c, &mut 0)?.and_then(|(l, _)| l.rich_cut)
            }
            None => super::rich_cut::find(view, c, &LocalByFeed::default(), &mut 0)?,
        };
        Ok(Some(LeftOutRules { entities, rich_cut }))
    }

    /// False when no rule is left out.
    pub fn cuts(&self) -> bool {
        self.entities.is_some() || self.rich_cut.is_some()
    }

    /// The indices of the rules among `rows` that a build of a `purpose` bundle leaves out. `rows`
    /// holds, with a rule, the `$badfilter` rules on it.
    pub fn left_out(&self, purpose: crate::config::model::BundlePurpose, rows: &[Row]) -> HashSet<usize> {
        if !self.cuts() {
            return HashSet::new();
        }
        let (action, isolate) = (
            super::spec::rules_action(purpose),
            super::spec::isolates_feeds(purpose),
        );
        let out: HashSet<OrderKey> =
            conditional_rules(action, isolate, rows, &mut SuppressorCopies::default())
                .unwrap_or_default()
                .into_iter()
                .filter(|(order, rich)| {
                    let no_room = self.rich_cut.as_ref().is_some_and(|cut| order >= cut);
                    let lacks = |fit: &BTreeSet<String>| needed(rich).iter().any(|e| !fit.contains(*e));
                    no_room || self.entities.as_ref().is_some_and(lacks)
                })
                .map(|(order, _)| order)
                .collect();
        (0..rows.len())
            .filter(|i| rows.get(*i).is_some_and(|r| out.contains(&r.order)))
            .collect()
    }
}

/// The entities a bundle expands when its rules name more than fit, by the build's own admission
/// ([`expand_entities`]), and `None` within when all do. Takes one from `work` per entry read; `None`
/// when it runs out.
fn entities_within(
    view: &View<'_>,
    c: &rusqlite::Connection,
    work: &mut usize,
) -> anyhow::Result<Option<Option<BTreeSet<String>>>> {
    let mut bad = 0u64;
    let cap = super::build::MAX_WIDE_RULES.min(*work);
    let Ok(rules) = view.entity_rules(c, cap, &mut bad)? else {
        let past_work = cap == *work;
        *work = work.saturating_sub(cap);
        return Ok((!past_work).then_some(None));
    };
    *work = work.saturating_sub(rules.len());
    let named: HashSet<&str> = rules
        .iter()
        .flat_map(|r| &r.rule.spec.denyallow_entities)
        .map(String::as_str)
        .collect();
    if named.len() <= MAX_ENTITIES_PER_BUNDLE {
        return Ok(Some(None));
    }
    let keys: BTreeSet<&String> = rules.iter().map(|r| &r.order.key).collect();
    let mut copies = SuppressorCopies::default();
    let mut candidates = match entity_candidates_at(view, c, keys, &mut copies, work, &mut bad) {
        Ok(Some(v)) => v,
        Ok(None) => return Ok(None),
        Err(e) if e.is::<TooManySuppressors>() => return Ok(Some(None)),
        Err(e) => return Err(e),
    };
    let (table, refused) = expand_entities(crate::psl::rules_list(), &mut candidates);
    let cut = (!refused.is_empty()).then(|| table.prefixes().map(str::to_owned).collect());
    Ok(Some(cut))
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_rules::classify::{Item, Line, classify_adblock_line};
    use picket_rules::matcher::pattern_admission;

    fn rows(lines: &[&str]) -> Vec<Row> {
        let mut out = Vec::new();
        for (n, l) in lines.iter().enumerate() {
            if let Line::Items(v) = classify_adblock_line(l, false) {
                for it in v {
                    if let Item::Rule(r) = it {
                        out.push(Row {
                            order: OrderKey {
                                position: 0,
                                line_no: n as i64 + 1,
                                rule_type: r.rule_type.as_str(),
                                kind: r.kind.as_str(),
                                key: r.key.clone(),
                                flags: r.flags.bits(),
                                value_json: r.value_json(),
                            },
                            feed: "f".into(),
                            rule: r,
                            first_seen_at: String::new(),
                            entry_id: n as i64,
                        });
                    }
                }
            }
        }
        out
    }

    #[test]
    fn key_folds_forms_and_resolves_badfilter() {
        let wide = BundleWide::default();
        let mut c = CompileCounts::default();
        let kv = compile_key(
            &wide,
            &rows(&["||example.org^", "|example.org^$important"]),
            &mut c,
        )
        .unwrap()
        .unwrap();
        assert!(
            kv.flags
                .contains(Flags::B_EXACT | Flags::B_SUBS | Flags::IMP_B_EXACT)
        );
        assert!(
            compile_key(
                &wide,
                &rows(&["||example.org^", "||example.org^$badfilter"]),
                &mut c
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(c.badfiltered, 1);
        let kv = compile_key(&wide, &rows(&["||rw.example^$dnsrewrite=1.2.3.4"]), &mut c)
            .unwrap()
            .unwrap();
        assert!(kv.flags.contains(Flags::HAS_RICH));
    }

    /// A `$badfilter` with a condition takes an exception out of force, and says nothing of the
    /// block: that stays plain, and can be cold.
    #[test]
    fn a_conditional_badfilter_on_an_exception_leaves_the_block_plain() {
        let block = "||p.test^";
        let exempt = ["@@||p.test^", "@@||p.test^$badfilter,dnstype=A"];
        let local = LocalByFeed::from([("f".to_string(), LocalExceptions::default())]);
        let of = |lines: &[&str]| {
            let rows = rows(lines);
            let s = standing(Some(&local), &rows);
            (s.plain, s.rows.len())
        };
        assert_eq!(of(&[block, exempt[0], exempt[1]]), (true, 1));
        assert_eq!(of(&[block, "||p.test^$badfilter,dnstype=A"]), (false, 1));
    }

    /// The stepped admission (`super::assemble::Admitting`) gives the reference's
    /// `pattern_admission`, a few patterns per step, past the budget too (CR2).
    #[test]
    fn stepped_admission_equals_the_reference() {
        let mut lines: Vec<String> = vec![
            "||ads*.example^".into(),
            "/track[0-9]+/".into(),
            "||*^".into(),
            "||x*.example^$badfilter".into(),
            "@@||ok*.example^".into(),
            "||plain.example^".into(),
            "/(a|b|c|d|e|f|g){5,40}z{2,30}/".into(),
        ];
        for i in 0..300 {
            lines.push(format!("/[a-z]{{{}}}x[0-9]{{1,{}}}/", 3 + i % 50, 2 + i % 40));
            lines.push(format!("||ad{i}*.example^"));
            // Exceptions late in the bundle: admitted before every block pattern (#153 §6.7).
            if i % 7 == 6 {
                lines.push(format!("@@/[a-z]{{{}}}y[0-9]{{1,{}}}/", 2 + i % 30, 1 + i % 20));
            }
        }
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let r = rows(&refs);
        let rules: Vec<Rule> = r.iter().map(|x| x.rule.clone()).collect();
        for (budget, per) in [(1 << 20, 3usize), (64 << 10, 7), (32 << 20, 1000), (4 << 10, 1)] {
            let want = pattern_admission(BundlePurpose::Block, &rules, budget);
            let mut a = super::super::assemble::Admitting::new(BundlePurpose::Block, budget);
            while !a.step(&rules, per) {}
            let got = a.finish();
            assert_eq!(got.resident, want.resident, "budget {budget}");
            assert_eq!(got.over_budget, want.over_budget, "budget {budget}");
            assert_eq!(got.too_large, want.too_large, "budget {budget}");
            // No exception is over the budget while a block pattern is resident.
            let over_allow = got.over_budget.iter().any(|&i| rules[i].is_exception());
            let resident_block = got.resident.iter().any(|&(i, _)| !rules[i].is_exception());
            assert!(!(over_allow && resident_block), "budget {budget}");
        }
    }

    #[test]
    fn rewrite_overlap() {
        assert!(!rewrites_may_overlap(&rows(&[
            "||use-application-dns.net^$dnsrewrite=NXDOMAIN;;",
            "||mask.icloud.com^$dnsrewrite=NXDOMAIN;;",
            "||mask-h2.icloud.com^$dnsrewrite=NXDOMAIN;;",
        ])));
        assert!(rewrites_may_overlap(&rows(&[
            "||example.org^$dnsrewrite=1.2.3.4",
            "||a.example.org^$dnsrewrite=NXDOMAIN;;",
        ])));
        assert!(rewrites_may_overlap(&rows(&[
            "|example.org^$dnsrewrite=1.2.3.4",
            "|example.org^$dnsrewrite=1.2.3.5",
        ])));
        assert!(!rewrites_may_overlap(&rows(&[
            "|example.org^$dnsrewrite=1.2.3.4",
            "|a.example.org^$dnsrewrite=1.2.3.5",
        ])));
    }
}
