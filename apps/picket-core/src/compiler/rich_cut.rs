//! Which of a bundle's rules with conditions its build leaves out because `rich.json` holds no more.
//!
//! The build and everything that decides from the feeds' rules ask here, so they leave out the same
//! ones: every rule with conditions from one place in bundle order on ([`RichAdmission`]). A block past
//! that place that would carry its feed's exceptions as exclusions keeps whole
//! ([`super::source::LocalByFeed::apply`]).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;

use picket_bundle::compile::{
    MAX_EXCLUSIONS_AT, conditions, exclusions_at, rich_forms, set_name, takes_part,
};
use picket_bundle::rich::{MoreSets, RichAdmission, is_conditional, names_entity};
use picket_rules::RuleType;
use picket_rules::badfilter::{BadfilterEffect, SuppressorCopies};
use picket_rules::exclusion::LocalExceptions;
use picket_rules::order::MatchOrder;
use picket_rules::rule::RichRule;
use rusqlite::Connection;

use super::source::{LocalByFeed, OrderKey, Row, View, badfilter_effects};
use crate::entries::{self, EntrySource, KeyFilter, Special};

/// Blocks one page of [`Scan::blocks`] reads.
const PAGE: usize = 4096;

/// The first rule of `view`'s bundle that `rich.json` has no room for; `None` when it holds them all,
/// or the bundle has none. `local`: the feeds' own exceptions, when they keep them to themselves.
pub fn find(
    view: &View<'_>,
    c: &Connection,
    local: &LocalByFeed,
    bad: &mut u64,
) -> entries::Result<Option<OrderKey>> {
    if !view.spec.has_edge_bundle() {
        return Ok(None);
    }
    let scan = Scan::new(view, c, local, bad)?;
    let FirstScan {
        mut admission,
        mixed,
        mut alone,
    } = first_scan(&scan, bad)?;
    // Any other block shares its exclusions with those below the same exception. Which come first
    // matters only when they may not all fit.
    let below = || {
        local
            .feeds()
            .flat_map(|(_, e)| e.carried_below().map(|(_, rule)| rule))
    };
    let mut read_blocks = |admission: &mut RichAdmission<OrderKey>| {
        scan.blocks(bad, &mut |r, found| {
            if let Found::Rule(by_address, rule) = found {
                admission.offer(&r.order, by_address, rule);
            }
        })
    };
    let all_read = !admission.has_room_for(below(), MoreSets::default());
    if all_read {
        read_blocks(&mut admission)?;
    }
    let share = |admission: &mut RichAdmission<OrderKey>| {
        scan.conditions(&mut 0, &mut |r, found| {
            if let Found::Rule(by_address, rule) = found
                && let Some(name) = set_name(&r.rule).filter(|_| is_conditional(rule))
            {
                admission.offer_shared(&r.order, &name, by_address);
            }
        })
    };
    if admission.needs_shared() {
        share(&mut admission)?;
    }
    if admission.is_cut() {
        return Ok(admission.cut());
    }
    // Blocks with exclusions are in sets too: at `mixed` with rules with conditions, elsewhere alone. They are
    // read only when those sets may not fit. Each kind leaves out rules only where the bundle can't be
    // written and nothing else is left out.
    alone.retain(|name| !mixed.contains(name));
    let each = local.feeds().count().saturating_mul(MAX_EXCLUSIONS_AT);
    // The exclusions carried below exceptions fit here, so they can all be held.
    let elsewhere = (!all_read).then(|| sets_below(local));
    if let Some(elsewhere) = elsewhere {
        let found = admission
            .grown(mixed.iter(), each)
            .and(MoreSets::of(alone.len(), each));
        if admission.has_room_for(below(), found.and(elsewhere)) {
            return Ok(None);
        }
    }
    scan.exclusions(&mixed, &mut |name, rules| {
        rules
            .iter()
            .for_each(|(_, rule)| admission.note(name, false, rule));
    })?;
    let mut blocks_read = all_read;
    if !blocks_read && !admission.has_room_for(below(), MoreSets::default()) {
        read_blocks(&mut admission)?;
        blocks_read = true;
    }
    let share_mixed = |admission: &mut RichAdmission<OrderKey>| {
        share(admission)?;
        scan.exclusions(&mixed, &mut |name, rules| {
            for (row, _) in rules {
                admission.offer_shared(&row.order, name, false);
            }
        })
    };
    if admission.needs_shared() && admission.is_refused() {
        share_mixed(&mut admission)?;
    }
    if admission.is_cut() {
        return Ok(admission.cut());
    }
    scan.exclusions(&alone, &mut |_, rules| {
        admission.note_set(rules.iter().map(|(_, rule)| rule));
    })?;
    if elsewhere.is_some_and(|elsewhere| admission.has_room_for(below(), elsewhere)) {
        return Ok(None);
    }
    if !blocks_read {
        read_blocks(&mut admission)?;
    }
    scan.exclusions_elsewhere(&mixed, &mut |_, rules| {
        admission.note_set(rules.iter().map(|(_, rule)| rule));
    })?;
    if admission.needs_shared() && admission.is_refused() {
        share_mixed(&mut admission)?;
        let mut offer = |_: &str, rules: &[(&Row, RichRule)]| {
            if are_several(rules) {
                rules
                    .iter()
                    .for_each(|(row, _)| admission.offer_several(&row.order, false));
            }
        };
        scan.exclusions(&alone, &mut offer)?;
        scan.exclusions_elsewhere(&mixed, &mut offer)?;
    }
    Ok(admission.cut())
}

/// What the scans that every bundle needs find.
struct FirstScan {
    admission: RichAdmission<OrderKey>,
    /// The names of rules with conditions where a block can carry exclusions.
    mixed: BTreeSet<String>,
    /// The names of the blocks with exclusions alone.
    alone: BTreeSet<String>,
}

/// Offers the rules with conditions, and the blocks at the names of exceptions and above them.
fn first_scan(scan: &Scan<'_, '_>, bad: &mut u64) -> entries::Result<FirstScan> {
    let mut admission = RichAdmission::default();
    let near = Near::of(scan.local);
    let mut mixed: BTreeSet<String> = BTreeSet::new();
    let mut alone: BTreeSet<String> = BTreeSet::new();
    let mut take = |admission: &mut RichAdmission<OrderKey>, row: &Row, by_address: bool, rule: &RichRule| {
        admission.offer(&row.order, by_address, rule);
        let Some(name) = set_name(&row.rule) else { return };
        if !is_conditional(rule) {
            alone.insert(name);
            return;
        }
        admission.note(&name, by_address, rule);
        if !by_address && near.may_carry(&name) {
            mixed.insert(name);
        }
    };
    let mut rewrites = 0u32;
    let mut last: Option<OrderKey> = None;
    let mut offer = |admission: &mut RichAdmission<OrderKey>, row: &Row, found: Found<'_>| {
        let Found::Rule(by_address, rule) = found else {
            return admission.offer_entity(&row.order);
        };
        if rule.dnsrewrite.is_none() {
            return take(admission, row, by_address, rule);
        }
        // The build gives each rewrite an order of its own. One on an address comes twice in a row.
        if last.as_ref() != Some(&row.order) {
            rewrites = rewrites.saturating_add(1);
            last = Some(row.order.clone());
        }
        let order = Some(MatchOrder {
            gram: None,
            seq: rewrites,
        });
        let rule = RichRule {
            order,
            ..rule.clone()
        };
        take(admission, row, by_address, &rule);
    };
    scan.conditions(bad, &mut |r, found| offer(&mut admission, r, found))?;
    scan.near_exceptions(&near, bad, &mut |r, found| offer(&mut admission, r, found))?;
    Ok(FirstScan {
        admission,
        mixed,
        alone,
    })
}

/// What a bundle loses past its limit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lost {
    /// How many rules of each feed are left out, or are blocks that keep whole.
    pub by_feed: BTreeMap<String, u64>,
    /// Some block keeps whole, and so blocks names that its feed alone doesn't.
    pub exclusions: bool,
}

/// What the build of `view`'s bundle loses from `cut` on.
pub fn lost(
    view: &View<'_>,
    c: &Connection,
    local: &LocalByFeed,
    cut: &OrderKey,
    bad: &mut u64,
) -> entries::Result<Lost> {
    let mut out = Lost::default();
    let mut last: Option<(OrderKey, i64)> = None;
    let mut count = |row: &Row, found: Found<'_>| {
        let Found::Rule(_, rule) = found else { return };
        let id = Some((row.order.clone(), row.entry_id));
        // A rule on an address comes twice in a row, as its name and as its range.
        if row.order >= *cut && last != id {
            let n = out.by_feed.entry(row.feed.clone()).or_default();
            *n = n.saturating_add(1);
            last = id;
            out.exclusions |= !is_conditional(rule);
        }
    };
    let scan = Scan::new(view, c, local, bad)?;
    scan.conditions(bad, &mut count)?;
    scan.blocks(bad, &mut count)?;
    Ok(out)
}

/// True when not all of `rules` are the same.
fn are_several(rules: &[(&Row, RichRule)]) -> bool {
    rules
        .iter()
        .any(|(_, rule)| rules.first().is_some_and(|(_, first)| rule != first))
}

/// The most sets that blocks with exclusions make alone at the names below exceptions, but for those at a
/// name of an exception or above one. Below the same exceptions each feed's blocks carry the same.
fn sets_below(local: &LocalByFeed) -> MoreSets {
    let mut at: HashMap<&str, Vec<(&str, RichRule)>> = HashMap::new();
    for (feed, exceptions) in local.feeds() {
        for (name, rule) in exceptions.carried_below() {
            at.entry(name).or_default().push((feed, rule));
        }
    }
    let most = |name: &&str| {
        let (mut feeds, mut rules) = (HashSet::new(), HashSet::new());
        let above = name.rmatch_indices('.').filter_map(|(i, _)| name.get(..i));
        for own in std::iter::once(*name).chain(above).filter_map(|n| at.get(n)) {
            // What a feed's blocks carry below its nearest exception has those above it too.
            let new = own.iter().filter(|(feed, _)| !feeds.contains(feed));
            rules.extend(new.map(|(_, rule)| rule));
            feeds.extend(own.iter().map(|(feed, _)| *feed));
        }
        let sets = u32::try_from(rules.len())
            .ok()
            .and_then(|n| 1usize.checked_shl(n));
        MoreSets::of(sets.unwrap_or(usize::MAX), rules.len())
    };
    at.keys().map(most).fold(MoreSets::default(), MoreSets::and)
}

/// Where the blocks of a bundle can carry exclusions, as reversed names.
struct Near<'a> {
    /// The names of the feeds' exceptions and those above them.
    at: BTreeSet<&'a str>,
    /// The names whose exceptions the blocks below them carry.
    above: HashSet<&'a str>,
}

impl<'a> Near<'a> {
    fn of(local: &'a LocalByFeed) -> Self {
        let feeds = || local.feeds().map(|(_, e)| e);
        Near {
            at: feeds().flat_map(LocalExceptions::names_and_above).collect(),
            above: feeds().flat_map(LocalExceptions::carried_from).collect(),
        }
    }

    fn may_carry(&self, name: &str) -> bool {
        let mut above = name.match_indices('.').filter_map(|(i, _)| name.get(..i));
        self.at.contains(name) || above.any(|n| self.above.contains(n))
    }
}

/// What a [`Scan`] finds of a rule.
enum Found<'r> {
    /// It names a `$denyallow` entity.
    Entity,
    /// A rule of `rich.json` it compiles to, and whether that is for its address range.
    Rule(bool, &'r RichRule),
}

type OnFound<'f> = dyn FnMut(&Row, Found<'_>) + 'f;

/// Takes a name, and the blocks there that are rules of `rich.json` only for their exclusions.
type OnExclusions<'f> = dyn FnMut(&str, &[(&Row, RichRule)]) + 'f;

/// Reads the rules of a bundle that compile to one of `rich.json`.
struct Scan<'s, 'v> {
    view: &'s View<'v>,
    c: &'s Connection,
    local: &'s LocalByFeed,
    /// The stored keys of the `$badfilter` rules, whose rules are read together.
    cancelled: BTreeSet<String>,
    /// The conditions copied from `$badfilter` rules. A bundle past the cap has no build, so what is
    /// found after that doesn't count.
    copies: Cell<SuppressorCopies>,
}

impl<'s, 'v> Scan<'s, 'v> {
    fn new(
        view: &'s View<'v>,
        c: &'s Connection,
        local: &'s LocalByFeed,
        bad: &mut u64,
    ) -> entries::Result<Self> {
        let mut cancelled = BTreeSet::new();
        let src = view.entries().open(c);
        for feed in view.feeds() {
            src.special(feed, Special::Badfilters, &mut |e| {
                if !cancelled.contains(&e.key)
                    && let Some(row) = view.row_of(e, bad)
                {
                    cancelled.insert(row.order.key);
                }
                ControlFlow::Continue(())
            })?;
        }
        Ok(Scan {
            view,
            c,
            local,
            cancelled,
            copies: Cell::default(),
        })
    }

    fn found(&self, row: &Row, effect: &BadfilterEffect, f: &mut OnFound<'_>) {
        let (purpose, isolates) = (self.view.spec.rules_action(), self.view.spec.isolates_feeds());
        if !takes_part(purpose, isolates, &row.rule) {
            return;
        }
        let mut copies = self.copies.get();
        let left = conditions(&row.rule, effect, &mut copies);
        self.copies.set(copies);
        if let Ok(Some(rich)) = left {
            if rich.as_ref().is_some_and(names_entity) {
                f(row, Found::Entity);
            }
            let exceptions = self.local.get(&row.feed);
            rich_forms(&row.rule, rich, exceptions, |by_address, rule| {
                f(row, Found::Rule(by_address, rule));
            });
        }
    }

    /// The rules with conditions, their own or those of a `$badfilter` rule on them.
    fn conditions(&self, bad: &mut u64, f: &mut OnFound<'_>) -> entries::Result<()> {
        self.copies.set(SuppressorCopies::default());
        let src = self.view.entries().open(self.c);
        for feed in self.view.feeds() {
            src.special(feed, Special::Conditions, &mut |e| {
                if !self.cancelled.contains(&e.key)
                    && let Some(row) = self.view.row_of(e, bad)
                {
                    self.found(&row, &BadfilterEffect::Kept, f);
                }
                ControlFlow::Continue(())
            })?;
        }
        for key in &self.cancelled {
            let mut rows = self.view.stored_at(self.c, key, None, bad)?;
            // A rule keeps the conditions of several `$badfilter` rules in bundle order.
            rows.sort_by(|a, b| a.order.cmp(&b.order));
            let effects = badfilter_effects(self.view.spec.isolates_feeds(), &rows);
            for (row, effect) in rows.iter().zip(&effects) {
                self.found(row, effect, f);
            }
        }
        Ok(())
    }

    /// `row` when [`Self::conditions`] doesn't read it.
    fn plain(&self, row: &Row, f: &mut OnFound<'_>) {
        if !row.rule.spec.is_rich() && !self.cancelled.contains(&row.order.key) {
            self.found(row, &BadfilterEffect::Kept, f);
        }
    }

    /// The other blocks at the names of their feed's exceptions and above them.
    fn near_exceptions(&self, near: &Near<'_>, bad: &mut u64, f: &mut OnFound<'_>) -> entries::Result<()> {
        let src = self.view.entries().open(self.c);
        for key in &near.at {
            for row in &self.view.key_rules_from(&src, key, bad)? {
                self.plain(row, f);
            }
        }
        Ok(())
    }

    /// The blocks at each of `names` that are rules of `rich.json` only for their exclusions.
    fn exclusions(&self, names: &BTreeSet<String>, f: &mut OnExclusions<'_>) -> entries::Result<()> {
        let src = self.view.entries().open(self.c);
        names
            .iter()
            .try_for_each(|name| self.exclusions_of(&src, name, f))
    }

    fn exclusions_of(
        &self,
        src: &impl EntrySource,
        name: &str,
        f: &mut OnExclusions<'_>,
    ) -> entries::Result<()> {
        let rows = self.view.key_rules_from(src, name, &mut 0)?;
        let effects = badfilter_effects(self.view.spec.isolates_feeds(), &rows);
        let rules = rows.iter().zip(&effects);
        let rules = rules.map(|(row, effect)| (&row.rule, effect, self.local.get(&row.feed)));
        let found: Vec<(&Row, RichRule)> = exclusions_at(name, rules)
            .into_iter()
            .filter_map(|(i, rule)| Some((rows.get(i)?, rule)))
            .collect();
        if !found.is_empty() {
            f(name, &found);
        }
        Ok(())
    }

    /// [`Self::exclusions`] at the name of every block that [`Self::blocks`] finds, but for `skip`.
    fn exclusions_elsewhere(&self, skip: &BTreeSet<String>, f: &mut OnExclusions<'_>) -> entries::Result<()> {
        let src = self.view.entries().open(self.c);
        let (mut last, mut done) = (String::new(), Ok(()));
        self.blocks(&mut 0, &mut |row, _| {
            let name = set_name(&row.rule).filter(|name| *name != last && !skip.contains(name));
            if let (Ok(()), Some(name)) = (&done, name) {
                done = self.exclusions_of(&src, &name, f);
                last = name;
            }
        })?;
        done
    }

    /// Every other block of the feeds that have exceptions.
    fn blocks(&self, bad: &mut u64, f: &mut OnFound<'_>) -> entries::Result<()> {
        let src = self.view.entries().open(self.c);
        let feeds = self.view.feeds().filter(|(id, _)| self.local.get(id).is_some());
        // An address has a key too, below those of its last octets.
        for (feed, rule_type) in feeds.flat_map(|f| [(f, RuleType::Dns), (f, RuleType::Ip)]) {
            let mut cursor = None;
            loop {
                let page = src.feed_keys(
                    feed,
                    rule_type,
                    None,
                    KeyFilter::KeyedBlocks,
                    cursor.as_ref(),
                    PAGE,
                )?;
                for e in page.entries {
                    if let Some(row) = self.view.row_of(e, bad) {
                        self.plain(&row, f);
                    }
                }
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
        }
        Ok(())
    }
}
