//! The broad blocks an edit would make effective, for the operator to review before saving it: a
//! bundle's new members or rule types (`PUT bundles/{id}?review_broad=true`), and a manual feed's
//! file, where dropping a `$badfilter` line or an exception restores the rule it cancelled
//! (`PUT feeds/{id}/file?review_broad=true`). The save is then refused with what it found, and
//! goes through when sent without the parameter. Builds nobody is watching raise the
//! [`super::guard`] alerts for the same rules instead.
//!
//! A pattern is listed whether or not the bundle's pattern budget admits it, as the alerts do.
//!
//! Only block bundles are reviewed, whose feeds' cancellations stay in the feed
//! ([`Spec::isolates_feeds`]), so a member the edit doesn't touch can't gain a rule.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use anyhow::Result;
use picket_rules::badfilter::{BadfilterEffect, resolve};
use picket_rules::exclusion::{LocalExceptions, anchor, is_local_exception};
use picket_rules::name::reverse_dotted;
use picket_rules::rule::Suppressor;
use picket_rules::{Rule, RuleType};
use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Serialize;

use super::guard::{Breadth, Identity, breadth, exempted, public_suffix_names};
use super::source::{LocalByFeed, MAX_LOCAL_EXCEPTIONS, Row, View, badfilter_effects};
use super::spec::{self, Member, Runs, Spec};
use crate::config::model::{BundlePurpose, Mode, Tier};
use crate::config::{EntityKind, Op, Proposed, SaveOpts};
use crate::entries::Entries;
use crate::entries::seg::OrderedEntries;
use crate::feeds::types::IngestParams;
use crate::state::AppState;

/// Rules a review lists; its total counts them all.
pub const REVIEW_RULES: usize = 50;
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
    /// The first [`REVIEW_RULES`] of them.
    pub rules: Vec<BroadBlock>,
}

/// The keys one label below `parent` (every top-level key when empty) that a feed lists something
/// at or below, skipping over what is below each.
fn children(
    src: &mut OrderedEntries,
    dns: &[bool],
    parent: &str,
    out: &mut BTreeSet<String>,
) -> crate::entries::Result<()> {
    let (base, end) = if parent.is_empty() {
        (String::new(), char::MAX.to_string())
    } else {
        // `/` follows `.` in byte order: the end of what is below `parent`.
        (format!("{parent}."), format!("{parent}/"))
    };
    let mut after = base.clone();
    while let Some(key) = src.keys_between_filtered(dns, None, &after, &end, 1)?.pop() {
        let label = key.get(base.len()..).and_then(|r| r.split('.').next());
        let child = format!("{base}{}", label.unwrap_or_default());
        after = if key == child { key } else { format!("{child}/") };
        out.insert(child);
    }
    Ok(())
}

/// The rules among `rows` that block broadly and that neither a `$badfilter` nor the exceptions
/// `local` holds of their feed cancel whole.
fn in_force(isolate_feeds: bool, local: Option<&LocalByFeed>, rows: Vec<Row>) -> Vec<Row> {
    let effects = badfilter_effects(isolate_feeds, &rows);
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

/// The rules with a name that matter, read at the keys that can be broad alone (the top-level ones
/// and the public suffixes), so a feed's size hardly counts.
fn named(view: &View<'_>) -> Result<Vec<Row>> {
    let mut bad = 0u64;
    let mut rows: Vec<Row> = Vec::new();
    let dns = view.dns_mask();
    if dns.contains(&true) {
        let mut src = view.open_ordered()?;
        let (names, wildcards) = public_suffix_names();
        let mut keys: BTreeSet<String> = names.iter().chain(wildcards).map(|n| reverse_dotted(n)).collect();
        children(&mut src, &dns, "", &mut keys)?;
        for parent in wildcards {
            children(&mut src, &dns, &reverse_dotted(parent), &mut keys)?;
        }
        for key in &keys {
            rows.extend(
                view.key_rules_ordered(&mut src, key, &mut bad)?
                    .into_iter()
                    .filter(|r| matters(&r.rule)),
            );
        }
    }
    Ok(rows)
}

/// The rules of `view` that matter to a review.
fn candidates(c: &Connection, view: &View<'_>) -> Result<Vec<Row>> {
    let mut bad = 0u64;
    let mut rows = named(view)?;
    // Past the cap no build takes them.
    if let Ok(patterns) = view.patterns(c, super::build::MAX_PATTERN_RULES, &mut bad)? {
        rows.extend(patterns.into_iter().filter(|r| matters(&r.rule)));
    }
    for (feed, _) in view.feeds() {
        let mut cursor = None;
        loop {
            let (page, next) = view.ip_page(c, feed, cursor.as_ref(), IP_PAGE, &mut bad)?;
            rows.extend(page.into_iter().filter(|r| matters(&r.rule)));
            match next {
                Some(n) => cursor = Some(n),
                None => break,
            }
        }
    }
    // An address rule is read at its key too.
    rows.sort_by(|a, b| a.order.cmp(&b.order));
    rows.dedup_by(|a, b| a.order == b.order);
    Ok(rows)
}

/// The broad blocks among `rows`, rules of `view`, in force there.
fn broad_blocks(c: &Connection, view: &View<'_>, rows: Vec<Row>) -> Result<Vec<Row>> {
    if !rows.iter().any(|r| breadth(&r.rule).is_some()) {
        return Ok(Vec::new());
    }
    let local = view.local_exceptions(c, &mut 0)?.map(|(local, _)| local);
    Ok(in_force(view.spec.isolates_feeds(), local.as_ref(), rows))
}

/// The blocks of `after` that `before` doesn't have.
fn gained<'a>(before: &[Row], after: &'a [Row]) -> Vec<&'a Row> {
    let before: HashSet<Identity> = before.iter().map(Identity::from_row).collect();
    let new = |r: &&Row| !before.contains(&Identity::from_row(r));
    after.iter().filter(new).collect()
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

/// The broad blocks with a name of member `m` in force at the runs `new` that weren't at `old`.
pub(super) fn lifted(
    c: &Connection,
    entries: &Entries,
    spec: &Spec,
    m: &Member,
    (old, new): (&Runs, &Runs),
) -> Result<Vec<Row>> {
    let alone = Spec {
        members: vec![m.clone()],
        ..spec.clone()
    };
    let at = |runs: &Runs| {
        let view = View::new(entries, &alone, runs);
        broad_blocks(c, &view, named(&view)?)
    };
    let after = at(new)?;
    if after.is_empty() {
        return Ok(after);
    }
    Ok(gained(&at(old)?, &after).into_iter().cloned().collect())
}

/// The blocks of `after` that `before` doesn't have, `text` giving a rule's line.
fn review(
    before: &[Row],
    after: &[Row],
    mut text: impl FnMut(&Row) -> Result<(String, Option<i64>)>,
) -> Result<Option<BroadReview>> {
    let mut out = BroadReview {
        total: 0,
        rules: Vec::new(),
    };
    for row in gained(before, after) {
        let Some(breadth) = breadth(&row.rule) else {
            continue;
        };
        out.total += 1;
        if out.rules.len() < REVIEW_RULES {
            let (rule, line) = text(row)?;
            out.rules.push(BroadBlock {
                feed: row.feed.clone(),
                rule,
                line,
                breadth,
            });
        }
    }
    Ok((out.total > 0).then_some(out))
}

/// The broad blocks bundle `id` would gain by `body`, its proposed definition: those of the
/// members it adds or takes more rule types from. `None`: none, or not a block bundle. What
/// a save of `body` with `opts` is refused for refuses this too.
pub async fn review_bundle(
    state: &AppState,
    id: &str,
    body: serde_json::Value,
    opts: SaveOpts,
) -> crate::error::CoreResult<Option<BroadReview>> {
    let change = Proposed::Entity(EntityKind::Bundle, Op::Update(id.to_string(), body));
    let proposed = state.config.preview(change, opts).await?;
    let current = state.config.model().await?;
    let of = |m: &crate::config::Model| {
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
    new.members.retain(|m| {
        !old.member(&m.feed)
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
            let snapshot = spec::snapshot(&entries, &new);
            let view = View::new(&entries, &new, &snapshot.runs);
            let after = broad_blocks(c, &view, candidates(c, &view)?)?;
            let view_before = View::new(&entries, &old, &snapshot.runs);
            let before = broad_blocks(c, &view_before, candidates(c, &view_before)?)?;
            review(&before, &after, |r| Ok(view.raw_of(c, r)?.unwrap_or_default()))
        })
        .await?;
    Ok(found)
}

/// The broad blocks manual feed `id` would gain by the staged text at `file`, as the feed is
/// defined now and in the rule types the block bundles listing it take. `None`: none, or no block
/// bundle lists it. A disabled feed's too: nothing asks when it is enabled.
pub(crate) async fn review_feed(
    state: &AppState,
    id: &str,
    file: std::path::PathBuf,
) -> Result<Option<BroadReview>> {
    let model = state.config.model().await?;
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
    let parsed = tokio::task::spawn_blocking(move || -> Result<ByIdentity> {
        // One per rule, at its first line, as the feed stores it.
        let mut out = ByIdentity::default();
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
                if let Entry::Vacant(new) = out.entry(Identity::from_row(&row)) {
                    new.insert((row, raw, Some(line)));
                    exceptions += usize::from(exception);
                }
            }
        })?;
        Ok(out)
    })
    .await??;
    if aggregates.is_empty() && !parsed.values().any(|(r, ..)| breadth(&r.rule).is_some()) {
        return Ok(None);
    }
    let (entries, feed) = (state.entries.clone(), id.to_string());
    state
        .db
        .read(move |c| review_rules(c, &entries, &spec, &feed, &params, &aggregates, parsed))
        .await
}

/// The review of a file of `feed`, the one member of `spec`, whose rules that matter are `parsed`;
/// `aggregates`: the rule types whose earlier rules the feed keeps.
fn review_rules(
    c: &Connection,
    entries: &Entries,
    spec: &Spec,
    feed: &str,
    params: &IngestParams,
    aggregates: &[RuleType],
    parsed: ByIdentity,
) -> Result<Option<BroadReview>> {
    let snapshot = spec::snapshot(entries, spec);
    let view = View::new(entries, spec, &snapshot.runs);
    let mut stored = candidates(c, &view)?;
    let mut dns = spec.clone();
    for m in &mut dns.members {
        m.types.retain(|t| *t == RuleType::Dns);
    }
    let exceptions = View::new(entries, &dns, &snapshot.runs).exceptions(c, MAX_LOCAL_EXCEPTIONS, &mut 0)?;
    let before = {
        let local = exceptions.as_ref().ok().map(|e| local_of(feed, e));
        in_force(true, local.as_ref(), stored.clone())
    };
    // An aggregating rule type keeps the rules the file no longer has, unless the file
    // replaces everything.
    let (mut after, mut past) = (parsed, false);
    if !aggregates.is_empty() && !crate::feeds::ingest::replaces_all(c, feed, params)? {
        // With more exceptions than a feed applies, none does.
        past = exceptions.is_err() && aggregates.contains(&RuleType::Dns);
        stored.extend(exceptions.unwrap_or_default());
        for row in stored {
            if aggregates.contains(&row.rule.rule_type)
                && let Entry::Vacant(e) = after.entry(Identity::from_row(&row))
            {
                let broad = breadth(&row.rule).is_some();
                let text = if broad { view.raw_of(c, &row)? } else { None };
                // Its line was in an older file.
                e.insert((row, text.unwrap_or_default().0, None));
            }
        }
    }
    let (exceptions, mut rows): (Vec<Row>, Vec<Row>) = after
        .values()
        .map(|(r, ..)| r.clone())
        .partition(|r| acts_on_exceptions(&r.rule));
    rows.sort_by(|a, b| a.order.cmp(&b.order));
    let local = (!past).then(|| local_of(feed, &exceptions));
    review(&before, &in_force(true, local.as_ref(), rows), |r| {
        let text = after.get(&Identity::from_row(r));
        Ok(text
            .map(|(_, raw, line)| (raw.clone(), *line))
            .unwrap_or_default())
    })
}

/// Rules by identity, each with its text and line.
type ByIdentity = HashMap<Identity, (Row, String, Option<i64>)>;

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
