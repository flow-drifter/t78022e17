//! The broad blocks an edit would make effective, for the operator to review before saving it: a
//! bundle's new members or rule types (`PUT bundles/{id}?review_broad=true`), and a manual feed's
//! file, where dropping a `$badfilter` line restores the rule it cancelled
//! (`PUT feeds/{id}/file?review_broad=true`). The save is then refused with what it found, and
//! goes through when sent without the parameter. Builds nobody is watching raise the
//! [`super::guard`] alerts for the same rules instead.
//!
//! A pattern is listed whether or not the bundle's pattern budget admits it, as the alerts do.
//!
//! Only block bundles are reviewed, whose feeds' cancellations stay in the feed
//! ([`Spec::isolates_feeds`]), so a member the edit doesn't touch can't gain a rule.

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::Result;
use picket_rules::badfilter::BadfilterEffect;
use picket_rules::name::reverse_dotted;
use picket_rules::rule::Suppressor;
use picket_rules::{Rule, RuleType};
use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Serialize;

use super::guard::{Breadth, Identity, breadth, public_suffix_names};
use super::source::{Row, View, badfilter_effects};
use super::spec::{self, Member, Spec};
use crate::config::model::{BundlePurpose, Mode, Tier};
use crate::config::{EntityKind, Op, Proposed, SaveOpts};
use crate::entries::seg::OrderedEntries;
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

/// The rules among `rows` that no `$badfilter` removes and that block broadly.
fn in_force(isolate_feeds: bool, rows: Vec<Row>) -> Vec<Row> {
    let effects = badfilter_effects(isolate_feeds, &rows);
    rows.into_iter()
        .zip(effects)
        .filter(|(r, e)| !matches!(e, BadfilterEffect::Removed { .. }) && breadth(&r.rule).is_some())
        .map(|(r, _)| r)
        .collect()
}

/// True for a broad block and a rule that may cancel one for every query.
fn matters(rule: &Rule) -> bool {
    breadth(rule).is_some() || rule.is_badfilter() && Suppressor::of(rule).is_unconditional()
}

/// The rules of `view` that matter to a review. Names are read at the keys that can be broad alone
/// (the top-level ones and the public suffixes), so a feed's size hardly counts.
fn candidates(c: &Connection, view: &View<'_>) -> Result<Vec<Row>> {
    let mut bad = 0u64;
    let mut rows: Vec<Row> = Vec::new();
    let dns = view.dns_mask();
    if dns.contains(&true) {
        let mut src = view.open_ordered()?;
        let (names, wildcards) = public_suffix_names();
        let mut keys: BTreeSet<String> = names.iter().map(|n| reverse_dotted(n)).collect();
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

/// The broad blocks in force in `view`.
fn broad_blocks(c: &Connection, view: &View<'_>) -> Result<Vec<Row>> {
    Ok(in_force(view.spec.isolates_feeds(), candidates(c, view)?))
}

/// The blocks of `after` that `before` doesn't have, `text` giving a rule's line.
fn review(
    before: &[Row],
    after: &[Row],
    mut text: impl FnMut(&Row) -> Result<(String, Option<i64>)>,
) -> Result<Option<BroadReview>> {
    let before: HashSet<Identity> = before.iter().map(Identity::from_row).collect();
    let mut out = BroadReview {
        total: 0,
        rules: Vec::new(),
    };
    for row in after {
        let Some(breadth) = breadth(&row.rule).filter(|_| !before.contains(&Identity::from_row(row))) else {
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
            let after = broad_blocks(c, &view)?;
            let before = broad_blocks(c, &View::new(&entries, &old, &snapshot.runs))?;
            review(&before, &after, |r| Ok(view.raw_of(c, r)?.unwrap_or_default()))
        })
        .await?;
    Ok(found)
}

/// The broad blocks manual feed `id` would gain by the staged text at `file`, as the feed is
/// defined now and in the rule types the block bundles listing it take. `None`: none, or no block
/// bundle lists it.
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
    let Some(def) = model.feeds.get(id).filter(|d| d.enabled && !types.is_empty()) else {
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
    let params = crate::feeds::types::IngestParams::of(def);
    let aggregates: Vec<RuleType> = types
        .iter()
        .copied()
        .filter(|t| params.mode(*t) == Mode::Aggregate)
        .collect();
    let (feed, now, p) = (id.to_string(), state.clock.now(), params.clone());
    let parsed = tokio::task::spawn_blocking(move || -> Result<HashMap<Identity, (Row, String)>> {
        // One per rule, at its first line, as the feed stores it.
        let mut rows = HashMap::new();
        let open = || std::fs::File::open(&file).map(std::io::BufReader::new);
        crate::feeds::ingest::kept_rules(open, &p, now, |e| {
            if types.contains(&e.rule.rule_type) && matters(&e.rule) {
                let line = i64::try_from(e.line_no).unwrap_or(i64::MAX);
                let mut row = Row::alone(feed.clone(), e.rule, line);
                row.order.line_no = line;
                row.order.value_json = row.rule.value_json();
                rows.entry(Identity::from_row(&row)).or_insert((row, e.raw));
            }
        })?;
        Ok(rows)
    })
    .await??;
    if !parsed.values().any(|(r, _)| breadth(&r.rule).is_some()) {
        return Ok(None);
    }
    let (entries, feed) = (state.entries.clone(), id.to_string());
    let (stored, replaces) = state
        .db
        .read(move |c| {
            let snapshot = spec::snapshot(&entries, &spec);
            let stored = candidates(c, &View::new(&entries, &spec, &snapshot.runs))?;
            Ok::<_, anyhow::Error>((stored, crate::feeds::ingest::replaces_all(c, &feed, &params)?))
        })
        .await?;
    // An aggregating rule type keeps the cancellations the file no longer has, unless the file
    // replaces everything.
    let keeps = |r: &&Row| r.rule.is_badfilter() && !replaces && aggregates.contains(&r.rule.rule_type);
    let mut after: Vec<Row> = parsed.values().map(|(r, _)| r.clone()).collect();
    after.extend(stored.iter().filter(keeps).cloned());
    after.sort_by(|a, b| a.order.cmp(&b.order));
    review(&in_force(true, stored), &in_force(true, after), |r| {
        let text = parsed.get(&Identity::from_row(r)).map(|(_, raw)| raw.clone());
        Ok((text.unwrap_or_default(), Some(r.order.line_no)))
    })
}
