//! The broad blocks an edit would make effective, for the operator to review before saving it: a
//! bundle's new members or rule types (`PUT bundles/{id}?review_broad=true`), and a manual feed's
//! file, where dropping a `$badfilter` line or an exception restores the rule it cancelled, and
//! dropping an entry of an ignore list those it took (`PUT feeds/{id}/file?review_broad=true`). The
//! save is then refused with what it found, and goes through when sent without the parameter. Builds
//! nobody is watching raise the [`super::guard`] alerts for the same rules instead.
//!
//! A pattern is listed whether or not the bundle's pattern budget admits it, as the alerts do.
//!
//! Only what block bundles block is reviewed. Their feeds' cancellations stay in the feed
//! ([`Spec::isolates_feeds`]), so a member that the edit doesn't touch gains a rule only where less is ignored.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::OnceLock;

use anyhow::Result;
use picket_rules::badfilter::{BadfilterEffect, resolve};
use picket_rules::exclusion::{LocalExceptions, anchor, is_local_exception};
use picket_rules::flags::Flags;
use picket_rules::ip::is_broad_range;
use picket_rules::name::reverse_dotted;
use picket_rules::rule::Suppressor;
use picket_rules::{Kind, Rule, RuleType};
use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Serialize;

use super::guard::{Breadth, Identity, breadth, exempted, may_be_broad, public_suffix_names};
use super::ignore::{self, Ignored, Target};
use super::source::{LocalByFeed, MAX_LOCAL_EXCEPTIONS, Row, View, badfilter_effects, standing_rows};
use super::spec::{self, Member, Runs, Spec};
use crate::config::model::{BundlePurpose, Mode, Tier};
use crate::config::{EntityKind, Model, Op, Proposed, SaveOpts};
use crate::entries::Entries;
use crate::entries::seg::OrderedEntries;
use crate::feeds::types::IngestParams;
use crate::logs::replay::row_bytes;
use crate::state::AppState;

/// Rules a review lists; its total counts them all.
pub const REVIEW_RULES: usize = 50;
/// Bytes of rules a review holds beside the exceptions, approximately: about 85,000 without conditions. A list made for it can have
/// millions of broad blocks, or long conditions on each.
const REVIEW_BYTES: usize = 64 << 20;
/// IP rules one read of the scan takes.
const IP_PAGE: usize = 20_000;

/// One broad block an edit would make effective.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct BroadBlock {
    pub feed: String,
    /// Its line as the feed has it.
    pub rule: String,
    pub line: Option<i64>,
    pub breadth: Breadth,
}

/// The broad blocks an edit would make effective, as `error.details` of `409
/// broad_blocks_review` gives them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct BroadReview {
    pub total: usize,
    /// There are more rules than a review holds: there may be more broad blocks, and some of these may be
    /// cancelled.
    pub more: bool,
    /// The first [`REVIEW_RULES`] of them.
    pub rules: Vec<BroadBlock>,
}

/// The rules among `rows` that block broadly and that neither a `$badfilter` nor the exceptions
/// `local` holds of their feed cancel whole.
fn in_force(local: Option<&LocalByFeed>, rows: Vec<Row>) -> Vec<Row> {
    let effects = badfilter_effects(true, &rows);
    rows.into_iter()
        .zip(effects)
        .filter(|(r, e)| {
            !matches!(e, BadfilterEffect::Removed { .. })
                && breadth(&r.rule).is_some()
                && !exempted(local, &r.feed, &r.rule)
        })
        .map(|(r, _)| r)
        .collect()
}

/// True for a broad block and a rule that may cancel one for every query. A `$badfilter` rule has
/// the key and pattern of what it cancels, so one of a narrow rule never does: a list can have
/// millions of those.
fn matters(rule: &Rule) -> bool {
    if !rule.is_badfilter() {
        return breadth(rule).is_some();
    }
    let target = || Rule {
        kind: rule.key_kind(),
        ..rule.clone()
    };
    Suppressor::of(rule).is_unconditional() && breadth(&target()).is_some()
}

/// Calls `f` with the rules at each name that can be broad alone, until it breaks: the top-level
/// ones and the public suffixes, so a feed's size hardly counts. Under a wildcard of the public suffix list
/// (`*.ck`) every name is one, so a feed can have any number of them.
fn named(view: &View<'_>, f: &mut dyn FnMut(Vec<Row>) -> Result<ControlFlow<()>>) -> Result<()> {
    let dns = view.dns_mask();
    if !dns.contains(&true) {
        return Ok(());
    }
    let mut src = view.open_ordered()?;
    let mut at = |src: &mut OrderedEntries, key: &str| -> Result<ControlFlow<()>> {
        f(view.key_rules_ordered(src, key, &mut 0)?)
    };
    let (names, wildcards) = public_suffix_names();
    let listed: BTreeSet<String> = names.iter().chain(wildcards).map(|n| reverse_dotted(n)).collect();
    for key in &listed {
        if at(&mut src, key)?.is_break() {
            return Ok(());
        }
    }
    let parents: BTreeSet<String> = wildcards.iter().map(|n| reverse_dotted(n)).collect();
    for parent in std::iter::once(String::new()).chain(parents) {
        // Each key one label below `parent`, skipping over what is below it.
        let (base, end) = if parent.is_empty() {
            (String::new(), char::MAX.to_string())
        } else {
            // `/` follows `.` in byte order: the end of what is below `parent`.
            (format!("{parent}."), format!("{parent}/"))
        };
        let mut after = base.clone();
        while let Some(key) = src.keys_between_filtered(&dns, None, &after, &end, 1)?.pop() {
            let label = key.get(base.len()..).and_then(|r| r.split('.').next());
            let child = format!("{base}{}", label.unwrap_or_default());
            // The feed's rules at `child` come before those below it.
            if key == child && !listed.contains(&child) && at(&mut src, &child)?.is_break() {
                return Ok(());
            }
            after = if key == child { key } else { format!("{child}/") };
        }
    }
    Ok(())
}

/// What a review still holds of the rules that matter ([`REVIEW_BYTES`]).
struct Room {
    left: usize,
    /// Some didn't fit.
    full: bool,
}

impl Room {
    fn new() -> Room {
        Room {
            left: REVIEW_BYTES,
            full: false,
        }
    }

    /// True when `row` fits, with its line's text `raw`.
    fn holds(&mut self, row: &Row, raw: &str) -> bool {
        let left = self.left.checked_sub(row_bytes(row).saturating_add(raw.len()));
        self.full |= left.is_none();
        self.left = left.unwrap_or(0);
        left.is_some()
    }
}

/// The rules of `view` that matter to a review, as many as there is `room` for.
fn candidates(c: &Connection, view: &View<'_>, room: &mut Room) -> Result<Vec<Row>> {
    let mut bad = 0u64;
    let mut rows: Vec<Row> = Vec::new();
    let mut take = |rows: &mut Vec<Row>, found: Vec<Row>| {
        for r in found.into_iter().filter(|r| matters(&r.rule)) {
            if !room.holds(&r, "") {
                return ControlFlow::Break(());
            }
            rows.push(r);
        }
        ControlFlow::Continue(())
    };
    named(view, &mut |found| Ok(take(&mut rows, found)))?;
    // Past the cap no build takes them.
    if let Ok(patterns) = view.patterns(c, view.pattern_cap(), &mut bad)?
        && take(&mut rows, patterns).is_break()
    {
        return Ok(rows);
    }
    for (feed, _) in view.feeds() {
        let mut cursor = None;
        loop {
            let (page, next) = view.ip_page(c, feed, cursor.as_ref(), IP_PAGE, &mut bad)?;
            if take(&mut rows, page).is_break() {
                return Ok(rows);
            }
            match next {
                Some(n) => cursor = Some(n),
                None => break,
            }
        }
    }
    Ok(rows)
}

/// The exceptions of `view`'s feeds, as its build applies them.
fn exceptions_of(c: &Connection, view: &View<'_>) -> Result<Option<LocalByFeed>> {
    Ok(view.local_exceptions(c, &mut 0)?.map(|(local, _)| local))
}

/// The broad blocks of `after` that aren't in force in `before`, whose feeds have the exceptions `local`.
fn gained<'a>(
    c: &Connection,
    before: &View<'_>,
    local: Option<&LocalByFeed>,
    after: &'a [Row],
) -> Result<Vec<&'a Row>> {
    let place = |r: &'a Row| (r.feed.as_str(), r.order.key.as_str());
    let mut rows: Vec<&Row> = after.iter().collect();
    rows.sort_by_key(|r| place(r));
    let mut out = Vec::new();
    for at in rows.chunk_by(|a, b| place(a) == place(b)) {
        let Some((feed, key)) = at.first().map(|r| place(r)) else {
            continue;
        };
        let stored = before.stored_at(c, key, Some(feed), &mut 0)?;
        let old: HashSet<Identity> = in_force(local, stored).iter().map(Identity::from_row).collect();
        out.extend(
            at.iter()
                .copied()
                .filter(|r| !old.contains(&Identity::from_row(r))),
        );
    }
    out.sort_by(|a, b| a.order.cmp(&b.order));
    Ok(out)
}

/// True when a change of `rule`, an exception or a `$badfilter` rule on one, may put a broad block
/// back in force: only an exception at or above a block's name cancels all of it, and one more
/// there may crowd out the one that did ([`picket_rules::exclusion::MAX_EXCLUSIONS`]). A pattern
/// counts as in force whatever its exceptions, and one address is little of a broad range.
pub(super) fn may_lift(rule: &Rule) -> bool {
    static ABOVE_SUFFIXES: OnceLock<HashSet<&str>> = OnceLock::new();
    let (names, wildcards) = public_suffix_names();
    let above = ABOVE_SUFFIXES.get_or_init(|| {
        let up = |n: &'static String| {
            std::iter::successors(Some(n.as_str()), |n| n.split_once('.').map(|(_, up)| up))
        };
        names.iter().chain(wildcards).flat_map(up).collect()
    });
    anchor(rule).is_some_and(|n| {
        let parent = n.as_str().split_once('.').map(|(_, up)| up);
        above.contains(n.as_str()) || parent.is_none_or(|p| wildcards.contains(p))
    })
}

/// Calls `f` with each broad block with a name of member `m` that its exceptions cancelled whole at the runs
/// `old` and that is in force at `new`. One that the feed or a `$badfilter` rule brings back is a changed rule,
/// which the build reads.
pub(super) fn lifted(
    c: &Connection,
    entries: &Entries,
    spec: &Spec,
    m: &Member,
    (old, new): (&Runs, &Runs),
    f: &mut dyn FnMut(&Row),
) -> Result<()> {
    let alone = Spec {
        members: vec![m.clone()],
        ..spec.clone()
    };
    let (before, after) = (View::new(entries, &alone, old)?, View::new(entries, &alone, new)?);
    let (was, now) = (exceptions_of(c, &before)?, exceptions_of(c, &after)?);
    let mut old_rules = before.open_ordered()?;
    named(&after, &mut |rows| {
        let mut rows = in_force(now.as_ref(), rows);
        rows.retain(|r| exempted(was.as_ref(), &r.feed, &r.rule));
        if let Some(key) = rows.first().map(|r| &r.order.key) {
            let stored = before.key_rules_ordered(&mut old_rules, key, &mut 0)?;
            let cancelled: HashSet<Identity> = standing_rows(true, stored)
                .iter()
                .map(Identity::from_row)
                .collect();
            rows.retain(|r| cancelled.contains(&Identity::from_row(r)));
        }
        rows.iter().for_each(&mut *f);
        Ok(ControlFlow::Continue(()))
    })
}

/// The review of `gained`, `text` giving a rule's line. `more`: [`BroadReview::more`].
fn review(
    gained: &[&Row],
    more: bool,
    mut text: impl FnMut(&Row) -> Result<(String, Option<i64>)>,
) -> Result<Option<BroadReview>> {
    let mut rules = Vec::new();
    for row in gained.iter().take(REVIEW_RULES) {
        if let Some(breadth) = breadth(&row.rule) {
            let (rule, line) = text(row)?;
            rules.push(BroadBlock {
                feed: row.feed.clone(),
                rule,
                line,
                breadth,
            });
        }
    }
    let total = gained.len();
    Ok((total > 0 || more).then_some(BroadReview { total, more, rules }))
}

/// The broad blocks bundle `id` would gain by `body`, its proposed definition: those of the
/// members it adds or takes more rule types from, and those that it no longer ignores. Of an ignore
/// bundle, those that the block bundles get back. `None`: none, or a bundle of another purpose. What a
/// save of `body` with `opts` is refused for refuses this too.
pub async fn review_bundle(
    state: &AppState,
    id: &str,
    body: serde_json::Value,
    opts: SaveOpts,
) -> crate::error::CoreResult<Option<BroadReview>> {
    let change = Proposed::Entity(EntityKind::Bundle, Op::Update(id.to_string(), body));
    let proposed = state.config.preview(change, opts).await?;
    let current = state.config.model().await?;
    if proposed
        .bundles
        .get(id)
        .is_some_and(|b| b.purpose == BundlePurpose::Ignore)
    {
        return Ok(review_fewer_lists(state, &current, &proposed).await?);
    }
    let of = |m: &Model| {
        let spec = m.bundles.get(id).map(|d| Spec::of(d, m));
        spec.filter(Spec::isolates_feeds)
    };
    let Some(mut new) = of(&proposed) else {
        return Ok(None);
    };
    let mut old = of(&current).unwrap_or_else(|| Spec {
        members: Vec::new(),
        ..new.clone()
    });
    // Other ignores can bring rules back of every feed from a provider.
    let ignores_changed = new.ignores != old.ignores;
    new.members.retain(|m| {
        ignores_changed && m.downloaded
            || !old
                .member(&m.feed)
                .is_some_and(|o| m.types.iter().all(|t| o.takes(*t)))
    });
    if new.members.is_empty() {
        return Ok(None);
    }
    old.members.retain(|m| new.member(&m.feed).is_some());
    let entries = state.entries.clone();
    let found = state
        .db
        .read(move |c| {
            let snapshot = entries.snapshot(new.feeds().chain(old.ignores.iter().map(String::as_str)));
            let view = View::new(&entries, &new, &snapshot.runs)?;
            let mut room = Room::new();
            let rows = candidates(c, &view, &mut room)?;
            let after = in_force(exceptions_of(c, &view)?.as_ref(), rows);
            let before = View::new(&entries, &old, &snapshot.runs)?;
            let gained = gained(c, &before, exceptions_of(c, &before)?.as_ref(), &after)?;
            review(&gained, room.full, |r| Ok(view.raw_of(c, r)?.unwrap_or_default()))
        })
        .await;
    Ok(unless_too_many(found)?)
}

/// The broad blocks manual feed `id` would gain by the staged text at `file`, as the feed is
/// defined now and in the rule types the block bundles listing it take; of an ignore list, those that
/// it would bring back ([`review_ignored`]). `None`: none, or no block bundle lists or ignores it. A
/// disabled feed's too: nothing asks when it is enabled.
pub(crate) async fn review_feed(
    state: &AppState,
    id: &str,
    file: std::path::PathBuf,
) -> Result<Option<BroadReview>> {
    let model = state.config.model().await?;
    if let Some(def) = model.feeds.get(id) {
        let ignoring: Vec<Spec> = model
            .bundles
            .values()
            .map(|b| Spec::of(b, &model))
            .filter(|s| s.isolates_feeds() && s.ignores.iter().any(|f| f == id))
            .collect();
        // Such a list is in no block bundle.
        if !ignoring.is_empty() {
            return review_ignored(state, ignoring, id, IngestParams::of(def), file).await;
        }
    }
    let mut types = BTreeSet::new();
    for b in model.bundles.values() {
        let spec = Spec::of(b, &model);
        if spec.isolates_feeds()
            && let Some(m) = spec.member(id)
        {
            types.extend(spec.compiled_types(m));
        }
    }
    let Some(def) = model.feeds.get(id).filter(|_| !types.is_empty()) else {
        return Ok(None);
    };
    let spec = Spec {
        id: String::new(),
        purpose: BundlePurpose::Block,
        members: vec![Member {
            feed: id.to_string(),
            position: 0,
            types: types.iter().copied().collect(),
            tier: Tier::Hot,
            downloaded: false,
        }],
        ignores: Vec::new(),
        max_shard_keys: 0,
        hot_max_mib: None,
        pattern_budget: 0,
        def_hash: String::new(),
    };
    let params = IngestParams::of(def);
    let aggregates: Vec<RuleType> = types
        .iter()
        .copied()
        .filter(|t| params.mode(*t) == Mode::Aggregate)
        .collect();
    let (feed, now, p) = (id.to_string(), state.clock.now(), params.clone());
    let (parsed, room) = tokio::task::spawn_blocking(move || -> Result<(ByIdentity, Room)> {
        // One per rule, at its first line, as the feed stores it.
        let mut out = ByIdentity::default();
        let mut room = Room::new();
        let mut exceptions = 0usize;
        let open = || std::fs::File::open(&file).map(std::io::BufReader::new);
        crate::feeds::ingest::kept_rules(open, &p, now, |e| {
            let exception = acts_on_exceptions(&e.rule);
            // Past the limit none applies, however many more there are.
            if exception && exceptions > MAX_LOCAL_EXCEPTIONS {
                return;
            }
            if types.contains(&e.rule.rule_type) && (exception || matters(&e.rule)) {
                let line = i64::try_from(e.line_no).unwrap_or(i64::MAX);
                let mut row = Row::alone(feed.clone(), e.rule, line);
                row.order.line_no = line;
                row.order.value_json = row.rule.value_json();
                let raw = if exception { String::new() } else { e.raw };
                if let Entry::Vacant(new) = out.entry(Identity::from_row(&row))
                    && (exception || room.holds(&row, &raw))
                {
                    new.insert((row, Some((raw, line))));
                    exceptions += usize::from(exception);
                }
            }
        })?;
        Ok((out, room))
    })
    .await??;
    if aggregates.is_empty() && !room.full && !parsed.values().any(|(r, ..)| breadth(&r.rule).is_some()) {
        return Ok(None);
    }
    let (entries, feed) = (state.entries.clone(), id.to_string());
    state
        .db
        .read(move |c| review_rules(c, &entries, &spec, &feed, &params, &aggregates, parsed, room))
        .await
}

/// The broad blocks that come back when an ignore bundle of `current` has fewer lists in `proposed`.
async fn review_fewer_lists(
    state: &AppState,
    current: &Model,
    proposed: &Model,
) -> Result<Option<BroadReview>> {
    let (mut lists, mut ignoring) = (BTreeSet::new(), Vec::new());
    for (id, b) in &proposed.bundles {
        let new = Spec::of(b, proposed);
        let Some(old) = current.bundles.get(id).filter(|_| new.isolates_feeds()) else {
            continue;
        };
        let mut less = Spec::of(old, current).ignores;
        less.retain(|f| !new.ignores.contains(f));
        if !less.is_empty() {
            lists.extend(less);
            ignoring.push(new);
        }
    }
    if ignoring.is_empty() {
        return Ok(None);
    }
    let (entries, lists) = (state.entries.clone(), Vec::from_iter(lists));
    let found = state.db.read(move |c| {
        let feeds = ignoring.iter().flat_map(Spec::feeds);
        let snapshot = entries.snapshot(feeds.chain(lists.iter().map(String::as_str)));
        let gone = ignore::at(&entries, &lists, &snapshot.runs)?;
        let gone = gone.iter().filter(|t| takes_broad(t)).cloned().collect();
        brought_back(c, &entries, &ignoring, &snapshot.runs, &gone)
    });
    unless_too_many(found.await)
}

/// The broad blocks that bundles `ignoring` take again when the text at `file` replaces what ignore list `id` has.
/// None while the list has too many entries to hold: such a bundle keeps its last version until a build works,
/// whose alerts name them.
async fn review_ignored(
    state: &AppState,
    mut ignoring: Vec<Spec>,
    id: &str,
    params: IngestParams,
    file: std::path::PathBuf,
) -> Result<Option<BroadReview>> {
    let (entries, feed, now) = (state.entries.clone(), id.to_string(), state.clock.now());
    let found = state.db.read(move |c| {
        let snapshot = entries.snapshot(ignoring.iter().flat_map(Spec::feeds));
        let listed = ignore::at(&entries, std::slice::from_ref(&feed), &snapshot.runs)?;
        let gone = gone_with(c, &feed, &params, &listed, &file, now)?;
        if gone.is_empty() {
            return Ok(None);
        }
        for spec in &mut ignoring {
            spec.ignores.retain(|f| *f != feed);
        }
        brought_back(c, &entries, &ignoring, &snapshot.runs, &gone)
    });
    unless_too_many(found.await)
}

/// What `feed` ignores now (`listed`) and no longer with the text at `file`, where it can be a broad block.
fn gone_with(
    c: &Connection,
    feed: &str,
    params: &IngestParams,
    listed: &Ignored,
    file: &std::path::Path,
    now: jiff::Timestamp,
) -> Result<BTreeSet<Target>> {
    let replaced = crate::feeds::ingest::replaces_all(c, feed, params)?;
    // An aggregating rule type keeps the entries that the file no longer has.
    let goes = |t: &Target| {
        let rule_type = match t {
            Target::Range(_) => RuleType::Ip,
            Target::Name(_) | Target::Below(_) => RuleType::Dns,
        };
        replaced || params.mode(rule_type) != Mode::Aggregate
    };
    let broad = listed.iter().filter(|t| takes_broad(t) && goes(t));
    let mut gone: BTreeSet<Target> = broad.cloned().collect();
    if gone.is_empty() {
        return Ok(gone);
    }
    let open = || std::fs::File::open(file).map(std::io::BufReader::new);
    crate::feeds::ingest::kept_rules(open, params, now, |e| {
        if let Some(t) = Target::of_entry(&e.rule) {
            gone.remove(&t);
        }
    })?;
    Ok(gone)
}

/// True when an entry for `target` can take a broad block.
fn takes_broad(target: &Target) -> bool {
    match target {
        Target::Range(r) => is_broad_range(r),
        Target::Name(key) | Target::Below(key) => may_be_broad(Kind::Name, key, Flags::B_SUBS, true),
    }
}

/// The broad blocks that bundles `specs`, which ignored `gone`, take again with the ignore lists they have left.
fn brought_back(
    c: &Connection,
    entries: &Entries,
    specs: &[Spec],
    runs: &Runs,
    gone: &BTreeSet<Target>,
) -> Result<Option<BroadReview>> {
    let (mut total, mut rules) = (0usize, Vec::new());
    let (mut seen, mut room) = (HashSet::new(), Room::new());
    'specs: for spec in specs {
        let view = match View::new(entries, spec, runs) {
            // Its next build fails too.
            Err(crate::entries::Error::TooManyIgnored { .. }) => continue,
            view => view?,
        };
        let mut local = None;
        for target in gone {
            for row in broad_of(c, &view, &mut local, target)? {
                let identity = Identity::from_row(&row);
                if seen.contains(&identity) {
                    continue;
                }
                if !room.holds(&row, "") {
                    break 'specs;
                }
                seen.insert(identity);
                total += 1;
                if rules.len() < REVIEW_RULES
                    && let Some(breadth) = breadth(&row.rule)
                {
                    let (rule, line) = view.raw_of(c, &row)?.unwrap_or_default();
                    rules.push(BroadBlock {
                        feed: row.feed,
                        rule,
                        line,
                        breadth,
                    });
                }
            }
        }
    }
    let more = room.full;
    Ok((total > 0 || more).then_some(BroadReview { total, more, rules }))
}

/// The broad blocks for exactly `target` in force in `view`. `local`: its feeds' exceptions, once read.
fn broad_of(
    c: &Connection,
    view: &View<'_>,
    local: &mut Option<Option<LocalByFeed>>,
    target: &Target,
) -> Result<Vec<Row>> {
    let taken = view.taken_by(c, target)?.into_iter();
    let at: BTreeSet<(&str, String)> = taken.map(|(m, e)| (m.feed.as_str(), e.key)).collect();
    if local.is_none() && !at.is_empty() {
        *local = Some(exceptions_of(c, view)?);
    }
    let local = local.as_ref().and_then(Option::as_ref);
    let mut out = Vec::new();
    for (feed, key) in at {
        let rows = in_force(local, view.stored_at(c, &key, Some(feed), &mut 0)?);
        out.extend(
            rows.into_iter()
                .filter(|r| Target::of(&r.rule).as_ref() == Some(target)),
        );
    }
    Ok(out)
}

/// What a review found, or nothing where a bundle has more ignored entries than a build takes: no review may
/// stand in the way of taking some out or choosing another ignore bundle.
fn unless_too_many(found: Result<Option<BroadReview>>) -> Result<Option<BroadReview>> {
    found.or_else(|e| match e.downcast_ref() {
        Some(crate::entries::Error::TooManyIgnored { .. }) => Ok(None),
        _ => Err(e),
    })
}

/// The review of a file of `feed`, the one member of `spec`, whose rules that matter are `parsed`;
/// `aggregates`: the rule types whose earlier rules the feed keeps. `room`: what is left beside `parsed`.
#[expect(clippy::too_many_arguments, reason = "one file's feed, rules and reading")]
fn review_rules(
    c: &Connection,
    entries: &Entries,
    spec: &Spec,
    feed: &str,
    params: &IngestParams,
    aggregates: &[RuleType],
    parsed: ByIdentity,
    mut room: Room,
) -> Result<Option<BroadReview>> {
    let snapshot = spec::snapshot(entries, spec);
    let view = View::new(entries, spec, &snapshot.runs)?;
    let mut dns = spec.clone();
    for m in &mut dns.members {
        m.types.retain(|t| *t == RuleType::Dns);
    }
    let exceptions = View::new(entries, &dns, &snapshot.runs)?.exceptions(c, MAX_LOCAL_EXCEPTIONS, &mut 0)?;
    let applied = exceptions.as_ref().ok().map(|e| local_of(feed, e));
    // An aggregating rule type keeps the rules the file no longer has, unless the file
    // replaces everything.
    let (mut after, mut past) = (parsed, false);
    if !aggregates.is_empty() && !crate::feeds::ingest::replaces_all(c, feed, params)? {
        // With more exceptions than a feed applies, none does.
        past = exceptions.is_err() && aggregates.contains(&RuleType::Dns);
        let mut stored = candidates(c, &view, &mut room)?;
        stored.extend(exceptions.unwrap_or_default());
        for row in stored {
            if aggregates.contains(&row.rule.rule_type)
                && let Entry::Vacant(e) = after.entry(Identity::from_row(&row))
            {
                // Its line was in an older file.
                e.insert((row, None));
            }
        }
    }
    let (exceptions, rows): (Vec<Row>, Vec<Row>) = after
        .values()
        .map(|(r, ..)| r.clone())
        .partition(|r| acts_on_exceptions(&r.rule));
    let local = (!past).then(|| local_of(feed, &exceptions));
    let rows = in_force(local.as_ref(), rows);
    let gained = gained(c, &view, applied.as_ref(), &rows)?;
    review(&gained, room.full, |r| {
        if let Some((_, Some((raw, line)))) = after.get(&Identity::from_row(r)) {
            return Ok((raw.clone(), Some(*line)));
        }
        Ok((view.raw_of(c, r)?.unwrap_or_default().0, None))
    })
}

/// Rules by identity, each with its text and line in the file, when it is there.
type ByIdentity = HashMap<Identity, (Row, Option<(String, i64)>)>;

/// True for an exception that acts on its feed's own blocks of names, and a `$badfilter` rule on one:
/// not for one address, which cancels no broad block. So a bundle that takes only one of the rule
/// types counts as many of them.
fn acts_on_exceptions(rule: &Rule) -> bool {
    rule.rule_type == RuleType::Dns
        && (is_local_exception(rule) || rule.is_exception() && rule.is_badfilter())
}

/// The index of feed `feed`'s `exceptions`, with the `$badfilter` rules on them, as the compiler
/// makes it ([`View::local_exceptions`]).
fn local_of(feed: &str, exceptions: &[Row]) -> LocalByFeed {
    if exceptions.len() > MAX_LOCAL_EXCEPTIONS {
        return LocalByFeed::default();
    }
    let rules: Vec<Rule> = exceptions.iter().map(|r| r.rule.clone()).collect();
    let effects = resolve(&rules);
    LocalByFeed::from([(feed.to_string(), LocalExceptions::of(rules.iter().zip(&effects)))])
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_rules::classify::{Item, Line};
    use picket_rules::formats::{Format, ReadOptions, parse_line_with};

    fn rule(line: &str) -> Rule {
        let Line::Items(items) = parse_line_with(Format::Adblock, ReadOptions::default(), line, false) else {
            panic!("{line}")
        };
        items
            .into_iter()
            .find_map(|i| match i {
                Item::Rule(r) if r.rule_type != RuleType::Browser => Some(r),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{line}"))
    }

    /// Of a list's `$badfilter` rules a review holds those that can cancel a broad block.
    #[test]
    fn a_badfilter_rule_matters_as_what_it_cancels() {
        for (line, broad) in [
            ("||com^", true),
            ("||co.uk^$important", true),
            ("||github.io^", true),
            ("||*^$dnstype=AAAA", true),
            ("||*.*^", true),
            ("||ads.example.com^", false),
            ("||192.0.2.1^", false),
            ("8.0.0.0/8", true),
            ("192.0.2.1", false),
            ("/ads[0-9]+\\./", false),
        ] {
            let block = rule(line);
            assert_eq!(matters(&block), broad, "{line}");
            let badfilter = if line.contains('$') {
                format!("{line},badfilter").replace("dnstype=AAAA,", "")
            } else {
                format!("{line}$badfilter")
            };
            let badfilter = rule(&badfilter);
            assert!(picket_rules::badfilter::cancels(&badfilter, &block), "{line}");
            assert_eq!(matters(&badfilter), broad, "{line}");
        }
        // One with conditions leaves the block in force for other queries.
        assert!(!matters(&rule("||com^$badfilter,dnstype=A")));
    }
}
