//! Reading a bundle's rules from the entry source ([`crate::entries`]) at a build's snapshot
//! (bundles.md §2; storage.md §3), for the parts a build reads: one key's rules (the key pass),
//! every pattern, every IP rule, the `$dnsrewrite` and `$denyallow` entity rules, the exceptions
//! and `$badfilter` rules, the changed entries, every key, and the whole bundle in bundle order
//! (urlfilter's rewrite order).
//!
//! Entries are rebuilt with [`Rule::from_stored`] (no re-parsing); one that doesn't make a rule is
//! skipped and counted. Every read is at the member feed's snapshot run, and keeps the rule types
//! the bundle takes from that feed.
//! **Bundle order** is (feed position, line number, then the entry's identity), the same in every
//! build, so outputs are deterministic (bundles.md §2 "Determinism").

use std::collections::HashMap;
use std::hash::Hash;
use std::ops::ControlFlow;
use std::sync::Arc;

use picket_rules::badfilter::{BadfilterEffect, resolve, resolve_by_feed};
use picket_rules::exclusion::{LocalExceptions, Reach, address_patterns, is_local_exception};
use picket_rules::flags::{Flags, Level};
use picket_rules::matcher::pattern_places;
use picket_rules::name::reverse_dotted;
use picket_rules::rule::RichRule;
use picket_rules::{BundleMatcher, Kind, Rule, RuleType};
use rusqlite::Connection;

use super::ignore::{self, Ignored, Target};
use super::spec::{Member, Runs, Spec};
use crate::config::model::BundlePurpose;
use crate::entries::{self, Entries, Entry, EntrySource, FeedRun, KeyFilter, RawLine, Special};

pub use crate::entries::{KeyCursor, OrderCursor};

/// A rule's place in bundle order.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OrderKey {
    pub position: u32,
    pub line_no: i64,
    pub rule_type: &'static str,
    pub kind: &'static str,
    pub key: String,
    pub flags: u16,
    pub value_json: String,
}

/// One rule of the bundle as a build reads it.
#[derive(Clone, Debug)]
pub struct Row {
    pub order: OrderKey,
    pub feed: String,
    pub rule: Rule,
    /// When the feed first listed the entry (auto rank).
    pub first_seen_at: String,
    /// The entry's id (to fetch its line for alerts).
    pub entry_id: i64,
    #[expect(dead_code, reason = "keeps other modules from making a row")]
    read: Read,
}

/// Only this module makes a [`Row`], from an entry that its bundle takes and doesn't ignore.
#[derive(Clone, Copy, Debug)]
struct Read;

impl Row {
    /// A row that a [`View`] gave, as a build's work file has it.
    pub(super) fn staged(
        order: OrderKey,
        feed: String,
        rule: Rule,
        first_seen_at: String,
        entry_id: i64,
    ) -> Row {
        Row {
            order,
            feed,
            rule,
            first_seen_at,
            entry_id,
            read: Read,
        }
    }

    /// `rule` as the only rule of its bundle (a one-rule matcher's row).
    pub fn alone(feed: String, rule: Rule, entry_id: i64) -> Row {
        Row {
            read: Read,
            order: OrderKey {
                position: 0,
                line_no: 0,
                rule_type: rule.rule_type.as_str(),
                kind: rule.kind.as_str(),
                key: rule.key.clone(),
                flags: rule.flags.bits(),
                value_json: String::new(),
            },
            feed,
            rule,
            first_seen_at: String::new(),
            entry_id,
        }
    }
}

/// The member feeds a build reads, with their snapshot runs and the types it takes.
pub struct View<'a> {
    pub spec: &'a Spec,
    pub runs: &'a Runs,
    entries: Entries,
    /// Each feed's position, the types taken, and whether its rules can be ignored.
    members: HashMap<&'a str, (u32, Vec<RuleType>, bool)>,
    /// The feeds read and their runs, in definition order.
    pairs: Vec<FeedRun<'a>>,
    ignored: Arc<Ignored>,
    /// Ignored too, in a preview.
    also: Option<Target>,
}

/// Blocks one page of [`View::cut_below`] reads.
const ORDER_PAGE: usize = 4096;

/// Stored records [`View::keyed_blocks_page`] examines per row it may return.
pub const KEYED_BLOCKS_SCAN_FACTOR: usize = 4;

/// Bundle-wide rows reused across every stage of a proposed query preview.
#[derive(Default)]
pub struct PreviewSpecials {
    patterns: Option<Vec<Row>>,
    ips: Option<Vec<Row>>,
}

impl<'a> View<'a> {
    pub fn new(entries: &Entries, spec: &'a Spec, runs: &'a Runs) -> entries::Result<View<'a>> {
        View::of(entries, spec, runs, false)
    }

    /// A view that also takes `browser` rules (the whole bundle in bundle order, for urlfilter's
    /// order, which counts host-level browser network rules).
    pub fn with_browser(entries: &Entries, spec: &'a Spec, runs: &'a Runs) -> entries::Result<View<'a>> {
        View::of(entries, spec, runs, true)
    }

    fn of(entries: &Entries, spec: &'a Spec, runs: &'a Runs, browser: bool) -> entries::Result<View<'a>> {
        let members: HashMap<&'a str, (u32, Vec<RuleType>, bool)> = spec
            .members
            .iter()
            .map(|m| {
                let mut t = spec.compiled_types(m);
                if browser && m.takes(RuleType::Browser) {
                    t.push(RuleType::Browser);
                }
                (m.feed.as_str(), (m.position, t, m.downloaded))
            })
            .collect();
        let pairs = spec
            .members
            .iter()
            .filter(|m| {
                members
                    .get(m.feed.as_str())
                    .is_some_and(|(_, t, _)| !t.is_empty())
            })
            .map(|m| (m.feed.as_str(), runs.get(&m.feed).copied().unwrap_or(0)))
            .collect();
        Ok(View {
            ignored: ignore::at(entries, &spec.ignores, runs)?,
            also: None,
            spec,
            runs,
            entries: entries.clone(),
            members,
            pairs,
        })
    }

    /// The view if the ignore bundle had `target` too.
    pub fn without(mut self, target: Option<Target>) -> View<'a> {
        self.also = target;
        self
    }

    /// The feeds read and their runs, in definition order.
    pub fn feeds(&self) -> impl Iterator<Item = (&'a str, i64)> + '_ {
        self.pairs.iter().copied()
    }

    /// What this view reads, as text: views with the same find the same rules in the same order.
    pub fn content(&self) -> entries::Result<String> {
        let mut out = format!("{:?}", self.spec.purpose);
        for (feed, run) in self.feeds() {
            let content = self.entries.content_of(feed, run)?;
            out.push_str(&format!(" {content:?}:{:?}", self.members.get(feed)));
        }
        for feed in &self.spec.ignores {
            let content = self.entries.content_of(feed, self.run_of(feed))?;
            out.push_str(&format!(" less {content:?}"));
        }
        if let Some(target) = &self.also {
            out.push_str(&format!(" and {target:?}"));
        }
        Ok(out)
    }

    /// Opens a persistent `OrderedEntries` reader across this view's feeds.
    pub fn open_ordered(&self) -> entries::Result<crate::entries::seg::OrderedEntries> {
        self.entries.open_ordered(&self.pairs)
    }

    /// Mask aligned with `self.pairs`: true for member feeds whose `dns` rules this view compiles.
    pub fn dns_mask(&self) -> Vec<bool> {
        self.pairs
            .iter()
            .map(|(feed, _)| {
                self.members
                    .get(feed)
                    .is_some_and(|(_, types, _)| types.contains(&RuleType::Dns))
            })
            .collect()
    }

    /// Mask aligned with `self.pairs`: true for member feeds whose `ip` rules this view compiles.
    pub fn ip_mask(&self) -> Vec<bool> {
        self.pairs
            .iter()
            .map(|(feed, _)| {
                self.members
                    .get(feed)
                    .is_some_and(|(_, types, _)| types.contains(&RuleType::Ip))
            })
            .collect()
    }

    /// Opens a single-pass bounded-RAM [`crate::entries::seg::OrderStream`] for `feed` at its
    /// snapshot run.
    pub fn order_stream(&self, feed: &str) -> entries::Result<Option<crate::entries::seg::OrderStream>> {
        self.entries.order_stream((feed, self.run_of(feed)))
    }

    /// Converts a live entry into a [`Row`] if this view takes its feed and rule type.
    pub(crate) fn row_of(&self, e: Entry, bad: &mut u64) -> Option<Row> {
        self.row(e, bad)
    }

    /// True when the bundle leaves `rule` of `feed` out as ignored.
    pub fn ignores(&self, feed: &str, rule: &Rule) -> bool {
        self.members.get(feed).is_some_and(|(.., imported)| *imported) && self.has_ignored(rule)
    }

    fn has_ignored(&self, rule: &Rule) -> bool {
        self.ignored.has(rule) || self.also.is_some() && Target::of(rule) == self.also
    }

    /// The `dns` and `ip` rules that an entry for `target` takes, whether or not the ignore bundle has one, with
    /// their members.
    pub fn taken_by(&self, c: &Connection, target: &Target) -> entries::Result<Vec<(&'a Member, Entry)>> {
        let imported = |f: &str| self.members.get(f).is_some_and(|(.., imported)| *imported);
        let feeds: Vec<FeedRun<'a>> = self.pairs.iter().copied().filter(|(f, _)| imported(f)).collect();
        let mut out = Vec::new();
        let mut take = |i: usize, e: Entry| {
            let member = feeds.get(i).and_then(|(feed, _)| self.spec.member(feed));
            if let Some(m) = member.filter(|m| self.spec.compiled_types(m).contains(&e.rule_type))
                && e.rule().and_then(|r| Target::of(&r)).as_ref() == Some(target)
            {
                out.push((m, e));
            }
            ControlFlow::Continue(())
        };
        let src = self.entries.open(c);
        match target {
            Target::Name(key) | Target::Below(key) => src.at_key(&feeds, key, false, &mut take)?,
            Target::Range(r) => src.ip_at(&feeds, &first_bytes(r), false, &mut take)?,
        }
        // One address is the name of a hosts row too, and a pattern.
        if let Some(ip) = target.address() {
            // An address can read the same backwards: its IP rules are there already.
            let mut other = |i: usize, e: Entry| match e.kind {
                Kind::IpLiteral | Kind::IpRange => ControlFlow::Continue(()),
                _ => take(i, e),
            };
            for key in target.domain_key().into_iter().chain(address_patterns(ip)) {
                src.at_key(&feeds, &key, false, &mut other)?;
            }
        }
        Ok(out)
    }

    /// The entry store the view reads.
    pub fn entries(&self) -> &Entries {
        &self.entries
    }

    fn run_of(&self, feed: &str) -> i64 {
        self.runs.get(feed).copied().unwrap_or(0)
    }

    /// An entry (live at its feed's run) as a row, when the view takes its feed and type and it
    /// makes a rule.
    fn row(&self, e: Entry, bad: &mut u64) -> Option<Row> {
        let (position, types, imported) = self.members.get(e.feed.as_str())?;
        if !types.contains(&e.rule_type) {
            return None;
        }
        let Some(rule) = e.rule() else {
            *bad += 1;
            return None;
        };
        if *imported && self.has_ignored(&rule) {
            return None;
        }
        Some(Row {
            read: Read,
            order: OrderKey {
                position: *position,
                line_no: e.line_no.unwrap_or(0),
                rule_type: rule.rule_type.as_str(),
                kind: rule.kind.as_str(),
                key: e.key,
                flags: e.flags,
                value_json: e.value_json,
            },
            feed: e.feed,
            rule,
            first_seen_at: e.first_seen_at,
            entry_id: e.id,
        })
    }

    /// One domain key's rules (bundles.md §2 step 1): name and host-mapping rules at the key, IP
    /// literal rules whose address is the key, and the `$badfilter` rules targeting either, in
    /// bundle order.
    pub fn key_rules(&self, c: &Connection, key: &str, bad: &mut u64) -> entries::Result<Vec<Row>> {
        self.key_rules_from(&self.entries.open(c), key, bad)
    }

    /// The rules the view takes stored under exactly `key` (an address rule under its text), with
    /// the `$badfilter` rules targeting one: of every feed, or of `only`.
    pub fn stored_at(
        &self,
        c: &Connection,
        key: &str,
        only: Option<&str>,
        bad: &mut u64,
    ) -> entries::Result<Vec<Row>> {
        let feeds: Vec<FeedRun<'_>> = self
            .pairs
            .iter()
            .copied()
            .filter(|(f, _)| only.is_none_or(|o| o == *f))
            .collect();
        let mut out = Vec::new();
        self.entries.open(c).at_key(&feeds, key, false, &mut |_, e| {
            out.extend(self.row(e, bad));
            ControlFlow::Continue(())
        })?;
        Ok(out)
    }

    /// Preview candidates with a cumulative budget of live entries read, enforced before parsing,
    /// accumulating or sorting. `None` means the decision inputs are incomplete.
    pub fn preview_rules(
        &self,
        c: &Connection,
        keys: &[String],
        include_ips: bool,
        specials: &mut PreviewSpecials,
        work_left: &mut usize,
        bad: &mut u64,
    ) -> entries::Result<Option<Vec<Row>>> {
        let src = self.entries.open(c);
        let mut out = Vec::new();
        for key in keys {
            let alt = ip_literal_text(key);
            for k in std::iter::once(key.as_str()).chain(alt.as_deref()) {
                let mut exhausted = false;
                src.at_key_stream(&self.pairs, k, false, &mut |_, e| {
                    if *work_left == 0 {
                        exhausted = true;
                        return ControlFlow::Break(());
                    }
                    *work_left -= 1;
                    if let Some(row) = self.row(e, bad)
                        && domain_key(&row.rule).as_deref() == Some(key)
                    {
                        out.push(row);
                    }
                    ControlFlow::Continue(())
                })?;
                if exhausted {
                    return Ok(None);
                }
            }
        }
        for sel in std::iter::once(Special::Patterns).chain(include_ips.then_some(Special::IpRules)) {
            let cached = match sel {
                Special::IpRules => &mut specials.ips,
                _ => &mut specials.patterns,
            };
            if let Some(rows) = cached {
                out.extend_from_slice(rows);
                continue;
            }
            let mut rows = Vec::new();
            for &feed in &self.pairs {
                let mut exhausted = false;
                src.special(feed, sel, &mut |e| {
                    if *work_left == 0 {
                        exhausted = true;
                        return ControlFlow::Break(());
                    }
                    *work_left -= 1;
                    if let Some(row) = self.row(e, bad)
                        && match sel {
                            Special::Patterns => row.rule.key_kind().is_pattern(),
                            Special::IpRules => {
                                matches!(row.rule.key_kind(), Kind::IpLiteral | Kind::IpRange)
                            }
                            _ => false,
                        }
                    {
                        rows.push(row);
                    }
                    ControlFlow::Continue(())
                })?;
                if exhausted {
                    return Ok(None);
                }
            }
            out.extend_from_slice(&rows);
            *cached = Some(rows);
        }
        out.sort_by(|a, b| a.order.cmp(&b.order));
        out.dedup_by(|a, b| a.order == b.order);
        Ok(Some(out))
    }

    pub(super) fn key_rules_from(
        &self,
        src: &impl EntrySource,
        key: &str,
        bad: &mut u64,
    ) -> entries::Result<Vec<Row>> {
        self.key_rules_by(key, bad, |k, f| src.at_key(&self.pairs, k, false, f))
    }

    /// [`Self::key_rules`] using a persistent [`crate::entries::seg::OrderedEntries`] reader.
    pub fn key_rules_ordered(
        &self,
        src: &mut crate::entries::seg::OrderedEntries,
        key: &str,
        bad: &mut u64,
    ) -> entries::Result<Vec<Row>> {
        self.key_rules_by(key, bad, |k, f| src.at_key(k, false, f))
    }

    /// [`Self::key_rules`] with `at_key` reading the entries at one stored key.
    fn key_rules_by(
        &self,
        key: &str,
        bad: &mut u64,
        mut at_key: impl FnMut(&str, &mut dyn FnMut(usize, Entry) -> ControlFlow<()>) -> entries::Result<()>,
    ) -> entries::Result<Vec<Row>> {
        let mut out = Vec::new();
        let alt = ip_literal_text(key);
        for k in std::iter::once(key).chain(alt.as_deref()) {
            at_key(k, &mut |_, e| {
                if let Some(row) = self.row(e, bad)
                    && domain_key(&row.rule).as_deref() == Some(key)
                {
                    out.push(row);
                }
                ControlFlow::Continue(())
            })?;
        }
        out.sort_by(|a, b| a.order.cmp(&b.order));
        Ok(out)
    }

    /// The members' `$badfilter` rules, or the cap when there are more.
    pub fn badfilters(
        &self,
        c: &Connection,
        cap: usize,
        bad: &mut u64,
    ) -> entries::Result<Result<Vec<Row>, usize>> {
        self.select(c, Special::Badfilters, cap, bad, |r| r.rule.is_badfilter())
    }

    /// The entries `sel` takes, of every feed, as the rows `keep` accepts, in bundle order;
    /// `Err(cap)` when there are more than `cap`.
    fn select(
        &self,
        c: &Connection,
        sel: Special,
        cap: usize,
        bad: &mut u64,
        keep: impl Fn(&Row) -> bool,
    ) -> entries::Result<Result<Vec<Row>, usize>> {
        let placed = self.select_placed(c, sel, cap, bad, keep)?;
        Ok(placed.map(|v| {
            let mut out: Vec<Row> = v.into_iter().map(|(_, row)| row).collect();
            out.sort_by(|a, b| a.order.cmp(&b.order));
            out
        }))
    }

    /// The rows of [`Self::select`], each with its place in its feed ([`Entry::place`]), unsorted.
    fn select_placed(
        &self,
        c: &Connection,
        sel: Special,
        cap: usize,
        bad: &mut u64,
        keep: impl Fn(&Row) -> bool,
    ) -> entries::Result<Result<Vec<(i64, Row)>, usize>> {
        let src = self.entries.open(c);
        let mut out = Vec::new();
        for &feed in &self.pairs {
            let mut over = false;
            src.special(feed, sel, &mut |e| {
                let place = e.place;
                if let Some(row) = self.row(e, bad)
                    && keep(&row)
                {
                    if out.len() >= cap {
                        over = true;
                        return ControlFlow::Break(());
                    }
                    out.push((place, row));
                }
                ControlFlow::Continue(())
            })?;
            if over {
                return Ok(Err(cap));
            }
        }
        Ok(Ok(out))
    }

    /// The `cap` of a build for [`Self::patterns`]. Past [`super::build::MAX_PATTERN_RULES`] the build of an
    /// allow bundle or a lookup scope is refused, since a name whose rule were left out would be blocked, or sent
    /// to a lookup provider that mustn't have it. Other bundles leave out the rest ([`picket_rules::admission`]), of as many as are read.
    pub fn pattern_cap(&self) -> usize {
        match self.spec.purpose {
            BundlePurpose::Allow | BundlePurpose::LookupScope => super::build::MAX_PATTERN_RULES,
            _ => MAX_PATTERN_ROWS,
        }
    }

    /// Every pattern and regex rule that `patterns.bin` can hold, and the `$badfilter` rules targeting
    /// one. `Err(cap)` when there are more than `cap` or [`MAX_PATTERN_ROWS`]; `cap` counts what the bundle
    /// can hold ([`Self::are_within`]). A feed-local exception is none of them, as blocks carry it, nor is
    /// a `$badfilter` rule on one.
    pub fn patterns(
        &self,
        c: &Connection,
        cap: usize,
        bad: &mut u64,
    ) -> entries::Result<Result<Vec<Row>, usize>> {
        let rows = self.select(c, Special::Patterns, cap.max(MAX_PATTERN_ROWS), bad, |r| {
            r.rule.key_kind().is_pattern() && !self.is_carried(r)
        })?;
        Ok(rows.ok().filter(|rows| self.are_within(rows, cap)).ok_or(cap))
    }

    /// True when the bundle holds at most `cap` patterns of `rows`, in bundle order: one that several feeds
    /// list once, and none that `$badfilter` rules remove, nor those rules but for the ones that rewrite.
    fn are_within(&self, rows: &[Row], cap: usize) -> bool {
        rows.len() <= cap || {
            let isolates = self.spec.isolates_feeds();
            let effects = badfilter_effects(isolates, rows);
            let rules = rows.iter().map(|r| &r.rule).zip(effects);
            let (left, effects): (Vec<&Rule>, Vec<_>) = rules
                .filter(|(r, effect)| match r.is_badfilter() {
                    true => r.is_rewrite(),
                    false => !matches!(effect, BadfilterEffect::Removed { .. }),
                })
                .unzip();
            let places = pattern_places(self.spec.rules_action(), isolates, left.iter().copied(), &effects);
            left.len().saturating_sub(places.copies.len()) <= cap
        }
    }

    /// [`Self::patterns`], with the feed-local exceptions written as a pattern and the `$badfilter`
    /// rules on them, for what decides from the rules as the feeds write them. `cap` doesn't count
    /// those. A feed with more of them than [`MAX_LOCAL_EXCEPTIONS`] applies no exception, so none of
    /// its own is among them.
    pub fn patterns_and_exceptions(
        &self,
        c: &Connection,
        cap: usize,
        bad: &mut u64,
    ) -> entries::Result<Result<Vec<Row>, usize>> {
        let src = self.entries.open(c);
        let (mut out, mut exceptions): (Vec<Row>, Vec<Row>) = (Vec::new(), Vec::new());
        for &feed in &self.pairs {
            let (before, mut over) = (exceptions.len(), false);
            let mut carried = 0usize;
            src.special(feed, Special::Patterns, &mut |e| {
                let Some(row) = self.row(e, bad) else {
                    return ControlFlow::Continue(());
                };
                if !row.rule.key_kind().is_pattern() {
                    return ControlFlow::Continue(());
                }
                if self.is_carried(&row) {
                    carried = carried.saturating_add(1);
                    if carried <= MAX_LOCAL_EXCEPTIONS {
                        exceptions.push(row);
                    }
                } else if out.len() >= cap.max(MAX_PATTERN_ROWS) {
                    over = true;
                    return ControlFlow::Break(());
                } else {
                    out.push(row);
                }
                ControlFlow::Continue(())
            })?;
            if over {
                return Ok(Err(cap));
            }
            if carried > MAX_LOCAL_EXCEPTIONS {
                exceptions.truncate(before);
            }
        }
        out.sort_by(|a, b| a.order.cmp(&b.order));
        if !self.are_within(&out, cap) {
            return Ok(Err(cap));
        }
        out.append(&mut exceptions);
        out.sort_by(|a, b| a.order.cmp(&b.order));
        Ok(Ok(out))
    }

    /// True for an exception written as a pattern that acts through the blocks of its feed, and a
    /// `$badfilter` rule on one.
    pub fn is_carried(&self, row: &Row) -> bool {
        let r = &row.rule;
        self.spec.isolates_feeds()
            && r.key_kind().is_pattern()
            && (is_local_exception(r) || r.is_badfilter() && r.is_exception() && !r.is_rewrite())
    }

    /// Every IP rule (IP literals and ranges) and the `$badfilter` rules targeting one.
    pub fn ip_rules(
        &self,
        c: &Connection,
        cap: usize,
        bad: &mut u64,
    ) -> entries::Result<Result<Vec<Row>, usize>> {
        self.select(c, Special::IpRules, cap, bad, |r| {
            matches!(r.rule.key_kind(), Kind::IpLiteral | Kind::IpRange)
        })
    }

    /// One page of feed `feed`'s IP rules (IP literals, ranges, and the `$badfilter` rules
    /// targeting one) after `cursor` (`None`: from the start), in the source's own order (core.md
    /// §3: a bounded step). Every entry read moves the cursor; only the view's rows are returned.
    /// The next cursor is `None` at the end.
    pub fn ip_page(
        &self,
        c: &Connection,
        feed: &str,
        cursor: Option<&entries::Cursor>,
        limit: usize,
        bad: &mut u64,
    ) -> entries::Result<(Vec<Row>, Option<entries::Cursor>)> {
        let page = self
            .entries
            .open(c)
            .ip_scan((feed, self.run_of(feed)), cursor, limit)?;
        let rows = page
            .entries
            .into_iter()
            .filter_map(|e| self.row(e, bad))
            .filter(|r| matches!(r.rule.key_kind(), Kind::IpLiteral | Kind::IpRange))
            .collect();
        Ok((rows, page.next))
    }

    /// Every `$dnsrewrite` rule (rewrites, `@@…$dnsrewrite` and `$badfilter` rules carrying one)
    /// before `cut`, where the build starts leaving out rules with conditions. They come in the order
    /// their feeds' files have them now ([`Entry::place`]), as [`Self::order_page`] has it.
    pub fn rewrites(
        &self,
        c: &Connection,
        cut: Option<&OrderKey>,
        cap: usize,
        bad: &mut u64,
    ) -> entries::Result<Result<Vec<Row>, usize>> {
        let placed = self.select_placed(c, Special::Rewrites, cap, bad, |r| {
            r.rule.is_rewrite() && cut.is_none_or(|cut| r.order < *cut)
        })?;
        Ok(placed.map(|mut v| {
            v.sort_by(|(p, a), (q, b)| {
                let at = |place: &i64, o: &OrderKey| (o.position, *place, o.rule_type, o.kind);
                at(p, &a.order)
                    .cmp(&at(q, &b.order))
                    .then_with(|| a.order.key.cmp(&b.order.key))
                    .then(a.order.flags.cmp(&b.order.flags))
                    .then_with(|| a.order.value_json.cmp(&b.order.value_json))
            });
            v.into_iter().map(|(_, row)| row).collect()
        }))
    }

    /// Calls `f` with every rule naming a `$denyallow` entity (`$badfilter` rules too, whose
    /// suppressors carry it to their targets) before `cut`, as for [`Self::rewrites`], until it breaks.
    pub fn entity_rules(
        &self,
        c: &Connection,
        cut: Option<&OrderKey>,
        bad: &mut u64,
        mut f: impl FnMut(Row) -> ControlFlow<()>,
    ) -> entries::Result<()> {
        let src = self.entries.open(c);
        for &feed in &self.pairs {
            let mut flow = ControlFlow::Continue(());
            src.special(feed, Special::Entities, &mut |e| {
                if let Some(row) = self.row(e, bad)
                    && !row.rule.spec.denyallow_entities.is_empty()
                    && (row.rule.is_badfilter() || cut.is_none_or(|cut| row.order < *cut))
                {
                    flow = f(row);
                }
                flow
            })?;
            if flow.is_break() {
                break;
            }
        }
        Ok(())
    }

    /// The rules the cancellation guardrail scans: every exception (any `@@` level) and
    /// `$badfilter` rule; in a bundle that isolates its feeds ([`Spec::isolates_feeds`]), the
    /// exceptions its feeds' `$badfilter` rules leave, for some queries at least. The
    /// `@@…$dnsrewrite` rules aren't among them ([`super::guard::rewrite_cancellations`]).
    pub fn cancellers(
        &self,
        c: &Connection,
        cap: usize,
        bad: &mut u64,
    ) -> entries::Result<Result<Vec<Row>, usize>> {
        let isolated = self.spec.isolates_feeds();
        let mut a = match self.select(c, Special::Exceptions, cap, bad, |Row { rule: r, .. }| {
            !r.kind.is_browser()
                && (r.is_badfilter() || !r.is_rewrite() && (!isolated || is_local_exception(r)))
        })? {
            Ok(v) if isolated => {
                let mut v = standing_rows(true, v);
                v.retain(|r| is_local_exception(&r.rule));
                return Ok(Ok(v));
            }
            Ok(v) => v,
            Err(n) => return Ok(Err(n)),
        };
        let b = match self.badfilters(c, cap, bad)? {
            Ok(v) => v,
            Err(n) => return Ok(Err(n)),
        };
        a.extend(b);
        a.sort_by(|x, y| x.order.cmp(&y.order));
        a.dedup_by(|x, y| x.order == y.order);
        if a.len() > cap {
            return Ok(Err(cap));
        }
        Ok(Ok(a))
    }

    /// The exceptions that act on their feed's own blocks, and the `$badfilter` rules on exceptions.
    pub fn exceptions(
        &self,
        c: &Connection,
        cap: usize,
        bad: &mut u64,
    ) -> entries::Result<Result<Vec<Row>, usize>> {
        self.select(c, Special::Exceptions, cap, bad, |Row { rule: r, .. }| {
            is_local_exception(r) || r.is_badfilter()
        })
    }

    /// The exceptions of each member feed that has any, and what of them is left out for their
    /// number. `None` for a bundle whose feeds act as one list.
    pub fn local_exceptions(
        &self,
        c: &Connection,
        bad: &mut u64,
    ) -> entries::Result<Option<(LocalByFeed, LeftOutExceptions)>> {
        if !self.spec.isolates_feeds() {
            return Ok(None);
        }
        let src = self.entries.open(c);
        let (mut out, mut too_many) = (LocalByFeed::default(), LeftOutExceptions::default());
        let mut read = 0usize;
        for &feed in &self.pairs {
            let mut rows: Vec<Row> = Vec::new();
            let mut past = false;
            // The `$badfilter` rules on exceptions are among them.
            src.special(feed, Special::Exceptions, &mut |e| {
                if let Some(row) = self.row(e, bad)
                    && (is_local_exception(&row.rule) || row.rule.is_badfilter())
                {
                    if rows.len() >= MAX_LOCAL_EXCEPTIONS {
                        past = true;
                        return ControlFlow::Break(());
                    }
                    rows.push(row);
                }
                ControlFlow::Continue(())
            })?;
            if past {
                too_many.feeds.push(feed.0.to_string());
            } else if !rows.is_empty() {
                let effects = badfilter_effects(false, &rows);
                read = read.saturating_add(rows.len());
                for (r, e) in rows.iter().zip(&effects) {
                    // The scan reports one of a kind no block carries.
                    if matches!(e, BadfilterEffect::Suppressed { .. })
                        && let Ok(Some(reach)) = Reach::of(&r.rule)
                    {
                        let at = reach.anchor().reversed();
                        too_many.conditional.push((r.feed.clone(), at));
                    }
                }
                let own = rows.iter().map(|r| &r.rule).zip(&effects);
                out.feeds.insert(feed.0.to_string(), LocalExceptions::of(own));
            }
        }
        for (feed, e) in out.feeds() {
            for key in e.crowded() {
                // A name that has too many itself leaves any block below it only part of them.
                let below = format!("{key}.x");
                // An ordinary exception above can exempt every ordinary block there, but no important one.
                let cuts_below = |level| e.cut(&below, level, Flags::B_SUBS).is_some();
                if self.is_cut(&src, feed, key, &out, bad)?
                    || [Level::Block, Level::ImportantBlock].into_iter().any(cuts_below)
                        && self.cut_below(&src, feed, key, &out, bad)?
                {
                    too_many.blocks.push((feed.to_string(), key.to_string()));
                }
            }
        }
        too_many.blocks.sort();
        too_many.unchecked = read > super::guard::MAX_CANCELLERS;
        out.rich_cut = super::rich_cut::find(self, c, &out, bad)?;
        Ok(Some((out, too_many)))
    }

    /// True when a block of `feed` at `key` that no `$badfilter` rule removes carries only part of the
    /// feed's exceptions.
    fn is_cut(
        &self,
        src: &impl EntrySource,
        feed: &str,
        key: &str,
        local: &LocalByFeed,
        bad: &mut u64,
    ) -> entries::Result<bool> {
        let mut own = self.key_rules_from(src, key, bad)?;
        own.retain(|r| r.feed == feed);
        Ok(!cuts(local, &standing_rows(true, own)).is_empty())
    }

    /// [`Self::is_cut`] for some key below `key`. An address isn't stored below the key of its last
    /// octets; the scan reports each exception that meets one there.
    fn cut_below(
        &self,
        src: &impl EntrySource,
        feed: &str,
        key: &str,
        local: &LocalByFeed,
        bad: &mut u64,
    ) -> entries::Result<bool> {
        let run = (feed, self.run_of(feed));
        let (lo, hi) = (format!("{key}."), format!("{key}/"));
        let mut cursor = None;
        loop {
            let page = src.feed_keys(
                run,
                RuleType::Dns,
                Some((&lo, &hi)),
                KeyFilter::KeyedBlocks,
                cursor.as_ref(),
                ORDER_PAGE,
            )?;
            let rows: Vec<Row> = page
                .entries
                .into_iter()
                .filter_map(|e| self.row(e, bad))
                .collect();
            for i in cuts(local, &rows).into_keys() {
                if let Some(k) = rows.get(i).and_then(|r| domain_key(&r.rule))
                    && self.is_cut(src, feed, &k, local, bad)?
                {
                    return Ok(true);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                return Ok(false);
            }
        }
    }

    /// Keyed rules whose key starts with a digit: the ones that may match an address's text
    /// (`ip_pattern_classes`, rules.md §6).
    pub fn numeric_keys(
        &self,
        c: &Connection,
        cap: usize,
        bad: &mut u64,
    ) -> entries::Result<Result<Vec<Row>, usize>> {
        self.select(c, Special::NumericKeys, cap, bad, |r| {
            matches!(r.rule.key_kind(), Kind::Name | Kind::HostMapping)
        })
    }

    /// How many host-mapping entries the view's feeds hold.
    pub fn host_mappings(&self, c: &Connection) -> entries::Result<u64> {
        let src = self.entries.open(c);
        let mut n = 0u64;
        for &feed in &self.pairs {
            src.special(feed, Special::HostMappings, &mut |_| {
                n += 1;
                ControlFlow::Continue(())
            })?;
        }
        Ok(n)
    }

    /// The rules at the keys strictly below `key` (with `limit`), for the cross-feed scan of a
    /// keyed exception with a subdomain flag. Only member feeds taking `RuleType::Dns` are scanned
    /// (in bundle-member order).
    pub fn below(&self, c: &Connection, key: &str, limit: usize, bad: &mut u64) -> entries::Result<Vec<Row>> {
        let lo = format!("{key}.");
        let hi = format!("{key}/");
        let src = self.entries.open(c);
        let mut out = Vec::new();
        for &feed in &self.pairs {
            if !self
                .members
                .get(feed.0)
                .is_some_and(|(_, types, _)| types.contains(&RuleType::Dns))
            {
                continue;
            }
            let page = src.feed_keys(feed, RuleType::Dns, Some((&lo, &hi)), KeyFilter::All, None, limit)?;
            for e in page.entries {
                if e.key == lo {
                    continue;
                }
                if let Some(row) = self.row(e, bad) {
                    out.push(row);
                }
                if out.len() >= limit {
                    break;
                }
            }
            if out.len() >= limit {
                break;
            }
        }
        out.sort_by(|a, b| a.order.cmp(&b.order));
        Ok(out)
    }

    /// [`Self::below`] accelerated with a persistent [`crate::entries::seg::OrderedEntries`]
    /// reader. Strictly DNS-only (matching [`Self::below`]'s `RuleType::Dns` feed-key scan),
    /// keeps O(1) empty-subtree returns for uncapped cancellers, and falls back to member-priority
    /// [`Self::below`] only when the cap `limit` is reached so an earlier member's later-sorting
    /// descendants cannot be crowded out by another feed's earlier-sorting subtree.
    pub fn below_ordered(
        &self,
        c: &Connection,
        src: &mut crate::entries::seg::OrderedEntries,
        key: &str,
        limit: usize,
        bad: &mut u64,
    ) -> entries::Result<Vec<Row>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let lo = format!("{key}.");
        let hi = format!("{key}/");
        let dns_mask = self.dns_mask();
        let keys = src.keys_between_filtered(&dns_mask, None, &lo, &hi, limit)?;
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        if keys.len() >= limit {
            return self.below(c, key, limit, bad);
        }
        let mut out = Vec::new();
        let mut local_bad = 0u64;
        let mut hit_cap = false;
        for k in &keys {
            src.at_key(k, false, &mut |_, e| {
                if e.rule_type == RuleType::Dns
                    && e.ip.is_none()
                    && let Some(row) = self.row(e, &mut local_bad)
                {
                    out.push(row);
                    if out.len() >= limit {
                        hit_cap = true;
                        return ControlFlow::Break(());
                    }
                }
                ControlFlow::Continue(())
            })?;
            if hit_cap {
                return self.below(c, key, limit, bad);
            }
        }
        *bad += local_bad;
        out.sort_by(|a, b| a.order.cmp(&b.order));
        Ok(out)
    }

    /// One page of feed `feed`'s keyed blocks of type `rule_type` (name, host-mapping and IP
    /// literal rules that aren't exceptions), after `cursor` (`None`: from the start) in the
    /// order of [`EntrySource::feed_keys`]: the cross-feed scan's sweep of every key (core.md §3:
    /// a bounded step). Every entry read moves the cursor; only the view's rows are returned. The
    /// read stops once it has examined [`KEYED_BLOCKS_SCAN_FACTOR`] stored records per row of
    /// `limit` ([`EntrySource::feed_keys_bounded`], at the end of the key's or address's group
    /// that reaches it), so a page can be short, or empty, with a cursor: an `ip` feed of plain
    /// addresses holds no keyed block. The next cursor is `None` at the end.
    pub fn keyed_blocks_page(
        &self,
        c: &Connection,
        feed: &str,
        rule_type: RuleType,
        cursor: Option<&KeyCursor>,
        limit: usize,
        bad: &mut u64,
    ) -> entries::Result<(Vec<Row>, Option<KeyCursor>)> {
        let page = self.entries.open(c).feed_keys_bounded(
            (feed, self.run_of(feed)),
            rule_type,
            None,
            KeyFilter::KeyedBlocks,
            cursor,
            limit,
            limit.saturating_mul(KEYED_BLOCKS_SCAN_FACTOR),
        )?;
        let rows = page
            .entries
            .into_iter()
            .filter_map(|e| self.row(e, bad))
            .collect();
        Ok((rows, page.next))
    }

    /// One page of feed `feed`'s rules in bundle order (its places ([`Entry::place`]), then identity,
    /// then entry id), after `cursor` (`None`: from the start): every entry read, whether the view takes it
    /// or not, moves the cursor, and only taken rows are returned. Returns the rows and the next
    /// cursor (`None` at the feed's end). Each page reads the feed's live entries again (nothing
    /// orders them by line), sorting only those after the cursor. A build reads
    /// [`Self::order_stream`] instead.
    pub fn order_page(
        &self,
        c: &Connection,
        feed: &str,
        cursor: Option<&OrderCursor>,
        limit: usize,
        bad: &mut u64,
    ) -> entries::Result<(Vec<Row>, Option<OrderCursor>)> {
        let page = self
            .entries
            .open(c)
            .order_page((feed, self.run_of(feed)), cursor, limit)?;
        let rows = page
            .entries
            .into_iter()
            .filter_map(|e| self.row(e, bad))
            .collect();
        Ok((rows, page.next))
    }

    /// The line as written and the line number of `row`'s entry (alert details); `None` when the
    /// feed no longer keeps the entry.
    pub fn raw_of(&self, c: &Connection, row: &Row) -> entries::Result<Option<RawLine>> {
        self.entries
            .open(c)
            .raw_of((&row.feed, self.run_of(&row.feed)), row.entry_id)
    }
}

/// The first address of `r` as an entry keeps it ([`Entry::ip`]).
fn first_bytes(r: &picket_rules::ip::IpRange) -> [u8; 16] {
    let mapped = if r.v4 { 0xffff_0000_0000 } else { 0 };
    (r.first | mapped).to_be_bytes()
}

/// Each member feed's exceptions, for a bundle whose feeds keep them to themselves.
#[derive(Clone, Debug, Default)]
pub struct LocalByFeed {
    feeds: HashMap<String, LocalExceptions>,
    /// Where the build starts leaving out rules with conditions ([`super::rich_cut::find`]).
    pub rich_cut: Option<OrderKey>,
}

impl LocalByFeed {
    pub fn get(&self, feed: &str) -> Option<&LocalExceptions> {
        self.feeds.get(feed)
    }

    pub fn feeds(&self) -> impl Iterator<Item = (&str, &LocalExceptions)> {
        self.feeds.iter().map(|(f, e)| (f.as_str(), e))
    }

    /// The bytes the exceptions take, approximately.
    pub fn bytes(&self) -> usize {
        self.feeds.values().map(LocalExceptions::bytes).sum()
    }

    /// What the exceptions of its feed leave of `row`, a rule at `key` with conditions `rich`
    /// ([`LocalExceptions::apply`]). Past [`Self::rich_cut`] a block that would carry exclusions keeps
    /// whole, with an empty cut.
    pub fn apply(
        &self,
        row: &Row,
        key: &str,
        rich: Option<RichRule>,
    ) -> Option<(Flags, Option<RichRule>, Option<String>)> {
        let whole = row.rule.flags.and(Flags::ALL_LEVELS);
        let Some(e) = self.get(&row.feed) else {
            return Some((whole, rich, None));
        };
        let left = e.apply(&row.rule, key, rich)?;
        let carries = left.1.as_ref().is_some_and(|r| !r.except.is_empty());
        if carries && self.rich_cut.as_ref().is_some_and(|cut| row.order >= *cut) {
            return Some((whole, None, Some(String::new())));
        }
        Some(left)
    }
}

impl<const N: usize> From<[(String, LocalExceptions); N]> for LocalByFeed {
    fn from(feeds: [(String, LocalExceptions); N]) -> Self {
        LocalByFeed {
            feeds: feeds.into(),
            rich_cut: None,
        }
    }
}

/// The most pattern rules read for a bundle, the copies of those that several feeds list included: they are
/// all held at once.
pub const MAX_PATTERN_ROWS: usize = 200_000;

/// The most exceptions one feed's index holds. None of a feed with more apply: its blocks stay
/// whole, and the build reports it.
pub const MAX_LOCAL_EXCEPTIONS: usize = 100_000;

/// The exceptions of a bundle left out for their number or a `$badfilter`, which its build reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeftOutExceptions {
    /// Feeds with more than [`MAX_LOCAL_EXCEPTIONS`]: none of theirs applies.
    pub feeds: Vec<String>,
    /// Blocks (feed, reversed name) with more than [`picket_rules::exclusion::MAX_EXCLUSIONS`].
    pub blocks: Vec<(String, String)>,
    /// Exceptions (feed, reversed name) a conditional `$badfilter` cancels for some queries: they
    /// apply to none.
    pub conditional: Vec<(String, String)>,
    /// More exceptions than the scan for unsupported ones takes: some may be.
    pub unchecked: bool,
    /// Some blocks past [`LocalByFeed::rich_cut`] keep whole. The build finds out
    /// ([`super::rich_cut::lost`]).
    pub past_rich: bool,
}

impl LeftOutExceptions {
    pub fn count(&self) -> usize {
        self.feeds
            .len()
            .saturating_add(self.blocks.len())
            .saturating_add(self.conditional.len())
            .saturating_add(usize::from(self.unchecked))
            .saturating_add(usize::from(self.past_rich))
    }
}

/// What is left of each block among `rows` that carries only part of its feed's exceptions
/// ([`picket_rules::exclusion::Restricted::cut`]), for [`BundleMatcher::with_cuts`].
pub fn cuts(local: &LocalByFeed, rows: &[Row]) -> HashMap<usize, String> {
    let mut out = HashMap::new();
    for (i, row) in rows.iter().enumerate() {
        if is_local_exception(&row.rule) || row.rule.is_badfilter() {
            continue;
        }
        if local.get(&row.feed).is_none() {
            // Its feed has no exception, or too many: none applies.
            out.insert(i, String::new());
            continue;
        }
        if let Some(key) = domain_key(&row.rule)
            && let Some((_, _, Some(cut))) = local.apply(row, &key, None)
        {
            out.insert(i, cut);
        }
    }
    out
}

/// What the `$badfilter` rules among `rows` do to each row, `isolate_feeds` as
/// [`Spec::isolates_feeds`] gives it: only those of a row's own feed, or any member's.
pub fn badfilter_effects(isolate_feeds: bool, rows: &[Row]) -> Vec<BadfilterEffect> {
    // Most keys have no `$badfilter` rule.
    if !rows.iter().any(|r| r.rule.is_badfilter()) {
        return vec![BadfilterEffect::Kept; rows.len()];
    }
    let rules: Vec<Rule> = rows.iter().map(|r| r.rule.clone()).collect();
    if isolate_feeds {
        resolve_by_feed(&rules, &row_feeds(rows))
    } else {
        resolve(&rules)
    }
}

/// `rows` without those `$badfilter` rules among them remove for every query.
pub fn standing_rows(isolate_feeds: bool, rows: Vec<Row>) -> Vec<Row> {
    let effects = badfilter_effects(isolate_feeds, &rows);
    rows.into_iter()
        .zip(effects)
        .filter(|(_, e)| !matches!(e, BadfilterEffect::Removed { .. }))
        .map(|(r, _)| r)
        .collect()
}

fn row_feeds(rows: &[Row]) -> Vec<&str> {
    rows.iter().map(|r| r.feed.as_str()).collect()
}

/// The reference matcher over `rows` (in bundle order) of a bundle of `purpose`, cancelling as
/// the compiler does.
pub fn reference_matcher(purpose: BundlePurpose, rows: &[Row]) -> BundleMatcher {
    let rules = rows.iter().map(|r| r.rule.clone()).collect();
    matcher_by_feed(purpose, rules, &row_feeds(rows))
}

/// True when the order of the `$dnsrewrite` rules that `r` applied can change its answer. `m`, which
/// gave it, has the bundle's order only with [`BundleMatcher::with_rewrite_orders`].
pub(crate) fn rewrite_order_decides(m: &BundleMatcher, r: &picket_rules::MatchResult) -> bool {
    use picket_rules::matcher::{OverriddenBy, Role};
    let applied = r
        .matches
        .iter()
        .filter(|m| m.role != Role::Overridden(OverriddenBy::Badfilter));
    m.rewrite_order_matters(applied.map(|m| m.rule))
}

/// [`reference_matcher`] over bare rules, `feeds[i]` telling `rules[i]`'s feed from the others'.
pub fn matcher_by_feed<F: Copy + Eq + Hash>(
    purpose: BundlePurpose,
    rules: Vec<Rule>,
    feeds: &[F],
) -> BundleMatcher {
    let action = super::spec::rules_action(purpose);
    if super::spec::isolates_feeds(purpose) {
        BundleMatcher::by_feed(action, rules, feeds)
    } else {
        BundleMatcher::new(action, rules)
    }
}

/// The domain key a keyed rule folds into (its reversed name; an IPv4 literal's address
/// reversed), or `None` for patterns, ranges and browser rules.
pub fn domain_key(r: &Rule) -> Option<String> {
    if r.kind.is_browser() {
        return None;
    }
    match r.key_kind() {
        Kind::Name | Kind::HostMapping => Some(r.key.clone()),
        Kind::IpLiteral => Some(reverse_dotted(&r.key)),
        _ => None,
    }
}

/// The stored key of the IPv4 literal rules whose domain key is `key` (`4.3.2.1` → `1.2.3.4`).
fn ip_literal_text(key: &str) -> Option<String> {
    let text = reverse_dotted(key);
    let ok = text.parse::<std::net::Ipv4Addr>().is_ok() && text != key;
    ok.then_some(text)
}

/// What one changed entry touches.
#[derive(Clone, Debug, Default)]
pub struct Touch {
    /// The domain key, for keyed rules.
    pub key: Option<String>,
    pub pattern: bool,
    pub ip: bool,
    pub browser: bool,
}

/// Classifies a stored entry by what it touches, without building the whole rule unless its
/// kind needs it (`$badfilter` rows name their target's kind in `value_json`).
pub fn touch(kind: &str, key: &str, rule_type: &str, flags: u16, value_json: &str) -> Touch {
    let k = match Kind::parse(kind) {
        Some(Kind::Badfilter) => match Rule::from_stored(rule_type, kind, key, flags, value_json) {
            Ok(r) => r.key_kind(),
            Err(_) => return Touch::default(),
        },
        Some(k) => k,
        None => return Touch::default(),
    };
    match k {
        Kind::Name | Kind::HostMapping => Touch {
            key: Some(key.to_string()),
            ..Touch::default()
        },
        Kind::IpLiteral => Touch {
            key: Some(reverse_dotted(key)),
            ip: true,
            ..Touch::default()
        },
        Kind::IpRange => Touch {
            ip: true,
            ..Touch::default()
        },
        Kind::Pattern | Kind::Regex => Touch {
            pattern: true,
            ..Touch::default()
        },
        k if k.is_browser() => Touch {
            browser: true,
            ..Touch::default()
        },
        _ => Touch::default(),
    }
}

/// One changed entry (bundles.md §2 "Changed entries").
#[derive(Clone, Debug)]
pub struct Changed {
    pub entry_id: i64,
    pub feed: String,
    pub rule_type: String,
    pub kind: String,
    pub key: String,
    pub flags: u16,
    pub value_json: String,
    /// Open at the snapshot (added in the range), else closed in it (removed).
    pub added: bool,
    /// Open at the range's start: what the last build read.
    pub built: bool,
}

/// A page of changed entries and the cursor after it.
pub type ChangedPage = (Vec<Changed>, Option<entries::Cursor>);

/// A page of the entries a feed's runs in `(from, to]` added or closed: by `first_run` (`by_removed`
/// false) or `removed_run` (true), after `cursor` (`None`: from the start). Returns the page and
/// the next cursor (`None` at the end).
pub fn changed_page(
    src: &impl EntrySource,
    feed: &str,
    from: i64,
    to: i64,
    by_removed: bool,
    cursor: Option<&entries::Cursor>,
    limit: usize,
) -> entries::Result<ChangedPage> {
    let page = src.changed_page(feed, from, to, by_removed, cursor, limit)?;
    let out = page
        .entries
        .into_iter()
        .map(|e| Changed {
            added: e.live_at(to),
            built: e.live_at(from),
            entry_id: e.id,
            feed: e.feed,
            rule_type: e.rule_type.as_str().to_string(),
            kind: e.kind.as_str().to_string(),
            key: e.key,
            flags: e.flags,
            value_json: e.value_json,
        })
        .collect();
    Ok((out, page.next))
}

/// A stored row read back as a rule, with its flags; `None` when it doesn't parse (flags out of
/// range included: they were written from a u16).
pub(crate) fn stored_rule(
    rule_type: &str,
    kind: &str,
    key: &str,
    flags: i64,
    value_json: &str,
) -> Option<(u16, Rule)> {
    let flags = u16::try_from(flags).ok()?;
    Rule::from_stored(rule_type, kind, key, flags, value_json)
        .ok()
        .map(|r| (flags, r))
}

/// A page of every entry a feed holds at `run` in one rule type, after `cursor` (`None`: from the
/// start) in the order of [`EntrySource::feed_keys`]: the entries of a full recompute, each one
/// once. Returns `(stored key, kind, flags, value_json)` rows and the next cursor.
#[expect(
    clippy::type_complexity,
    reason = "the row tuple is described above; a named type would be used once"
)]
pub fn keys_page(
    src: &impl EntrySource,
    feed: &str,
    run: i64,
    rule_type: RuleType,
    cursor: Option<&KeyCursor>,
    limit: usize,
) -> entries::Result<(Vec<(String, String, u16, String)>, Option<KeyCursor>)> {
    let page = src.feed_keys((feed, run), rule_type, None, KeyFilter::All, cursor, limit)?;
    let out = page
        .entries
        .into_iter()
        .map(|e| (e.key, e.kind.as_str().to_string(), e.flags, e.value_json))
        .collect();
    Ok((out, page.next))
}

/// The keys strictly below `key` that some member feed lists at the snapshot (bundles.md §2
/// "listed descendants": a prefix scan on the reversed name), at most `limit` after `cursor`,
/// accelerated with a persistent [`crate::entries::seg::OrderedEntries`] reader.
pub fn descendants_page_ordered(
    src: &mut crate::entries::seg::OrderedEntries,
    view: &View<'_>,
    key: &str,
    cursor: &str,
    limit: usize,
) -> entries::Result<(Vec<String>, Option<String>)> {
    let lo = format!("{key}.");
    let hi = format!("{key}/");
    let start = if cursor.is_empty() || cursor < lo.as_str() {
        lo.as_str()
    } else {
        cursor
    };
    let dns_mask = view.dns_mask();
    let ip_mask = view.ip_mask();
    let all = src.keys_between_filtered(&dns_mask, Some(&ip_mask), start, &hi, limit)?;
    let next = if all.len() >= limit {
        all.last().cloned()
    } else {
        None
    };
    Ok((all, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touches() {
        let t = touch("name", "org.example", "dns", 3, "{}");
        assert_eq!(t.key.as_deref(), Some("org.example"));
        let t = touch("ip_literal", "1.2.3.4", "ip", 1, "{}");
        assert_eq!(t.key.as_deref(), Some("4.3.2.1"));
        assert!(t.ip);
        assert!(touch("pattern", "ads*", "dns", 1, "{}").pattern);
        assert!(touch("cosmetic", "##.ad", "browser", 0, "{}").browser);
        assert_eq!(ip_literal_text("4.3.2.1").as_deref(), Some("1.2.3.4"));
        assert_eq!(ip_literal_text("org.example"), None);
    }
}
