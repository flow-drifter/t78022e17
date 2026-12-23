//! Atomic omitted/narrowed coverage storage, build-state tracking, and server-side filtered
//! paginated API for generated Suricata rulesets (`GET /api/ui/v1/bundles/{id}/suricata-coverage`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::ControlFlow;
use std::sync::Arc;

use anyhow::Result;
use picket_bundle::compile::takes_part;
use picket_bundle::patterns::PatternSegment;
use picket_rules::badfilter::BadfilterEffect;
use picket_rules::exclusion::is_local_exception;
use picket_rules::ip::{IpRange, go_ip_string};
use picket_rules::{Flags, Kind, Rule, RuleName};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::compiler::compile::LeftOutRules;
use crate::compiler::source::{Row, View, badfilter_effects};
use crate::config::model::{BundlePurpose, Model};
use crate::entries::{EntrySource, Special};

/// Maximum coverage detail rows stored per bundle revision so pathological bundles (e.g. 500k
/// domains narrowed by one overriding pattern) stay bounded in memory and SQLite write time.
/// Uncapped totals and explicit truncation metadata are always tracked separately.
pub const MAX_COVERAGE_ROWS: usize = 50_000;
const MAX_PATTERN_SCAN: usize = 50_000;
const IP_PAGE_SIZE: usize = 10_000;
const DEFAULT_PAGE_LIMIT: usize = 50;
const MAX_PAGE_LIMIT: usize = crate::web::api::MAX_LIMIT;

/// Build state of a bundle's generated Suricata ruleset archive (surfaced on `BundleStatus`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SuricataBuildState {
    /// `pending`, `building`, `ready`, or `failed`.
    pub status: String,
    /// Published revision covering the archive and its coverage evidence, present once published.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// Published bundle head id behind the archive, when built.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_id: Option<String>,
    /// When the published archive was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written_at: Option<String>,
    /// Last build error when `status == "failed"`. A previous published archive stays available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One omitted or narrowed rule collected during a generated Suricata build.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CoverageRow {
    pub kind: String,
    pub reason: String,
    pub feed_id: String,
    pub feed_name: String,
    pub rule: String,
    pub remaining_scope: Option<String>,
    pub narrowing_exception: Option<String>,
    pub narrowing_feed_id: Option<String>,
    pub narrowing_feed_name: Option<String>,
    pub affected_subdomains: Option<String>,
}

/// Why a domain+subdomains entry was narrowed to exact-only in Suricata output.
#[derive(Clone, Debug)]
pub enum NarrowCause {
    Descendants(Vec<String>),
    /// Optional source pattern key (`Pattern::source()`) that matched this name/subtree.
    OverridingPattern(Option<String>),
}

/// Raw candidates gathered during the streaming keyset and IP walks before source attribution.
///
/// Candidate sample lists are capped at [`MAX_COVERAGE_ROWS`], while `*_dropped` counters record
/// every item past the cap so totals are never silently undercounted.
#[derive(Default)]
pub struct CoverageCandidates {
    /// The bundle's patterns.
    pub patterns: Option<Arc<PatternSegment>>,
    pub omitted_rich_keys: Vec<String>,
    pub omitted_rich_dropped: u64,
    pub omitted_by_pattern_keys: Vec<(String, Option<String>)>,
    pub omitted_by_pattern_dropped: u64,
    pub narrowed_keys: Vec<(String, bool, NarrowCause)>,
    pub narrowed_overriding_dropped: u64,
    pub narrowed_descendant_dropped: u64,
    pub omitted_rich_ip_ranges: Vec<String>,
    pub omitted_rich_ip_dropped: u64,
    pub omitted_pattern_ip_ranges: Vec<String>,
    pub omitted_pattern_ip_dropped: u64,
    pub omitted_sid_cap_cidrs: Vec<String>,
    pub omitted_sid_cap_dropped: u64,
}

impl CoverageCandidates {
    pub fn push_rich_key(&mut self, rev_key: String) {
        if self.omitted_rich_keys.len() < MAX_COVERAGE_ROWS {
            self.omitted_rich_keys.push(rev_key);
        } else {
            self.omitted_rich_dropped = self.omitted_rich_dropped.saturating_add(1);
        }
    }

    pub fn push_omitted_by_pattern(&mut self, rev_key: String, pattern_key: Option<String>) {
        if self.omitted_by_pattern_keys.len() < MAX_COVERAGE_ROWS {
            self.omitted_by_pattern_keys.push((rev_key, pattern_key));
        } else {
            self.omitted_by_pattern_dropped = self.omitted_by_pattern_dropped.saturating_add(1);
        }
    }

    pub fn push_narrowed(&mut self, rev_key: String, exact_remained: bool, cause: NarrowCause) {
        if self.narrowed_keys.len() < MAX_COVERAGE_ROWS {
            self.narrowed_keys.push((rev_key, exact_remained, cause));
        } else {
            match cause {
                NarrowCause::OverridingPattern(_) => {
                    self.narrowed_overriding_dropped = self.narrowed_overriding_dropped.saturating_add(1);
                }
                NarrowCause::Descendants(_) => {
                    self.narrowed_descendant_dropped = self.narrowed_descendant_dropped.saturating_add(1);
                }
            }
        }
    }

    pub fn push_rich_ip(&mut self, range: String) {
        if self.omitted_rich_ip_ranges.len() < MAX_COVERAGE_ROWS {
            self.omitted_rich_ip_ranges.push(range);
        } else {
            self.omitted_rich_ip_dropped = self.omitted_rich_ip_dropped.saturating_add(1);
        }
    }

    pub fn push_pattern_ip(&mut self, range: String) {
        if self.omitted_pattern_ip_ranges.len() < MAX_COVERAGE_ROWS {
            self.omitted_pattern_ip_ranges.push(range);
        } else {
            self.omitted_pattern_ip_dropped = self.omitted_pattern_ip_dropped.saturating_add(1);
        }
    }

    pub fn push_sid_cap_cidr(&mut self, cidr: String) {
        if self.omitted_sid_cap_cidrs.len() < MAX_COVERAGE_ROWS {
            self.omitted_sid_cap_cidrs.push(cidr);
        } else {
            self.omitted_sid_cap_dropped = self.omitted_sid_cap_dropped.saturating_add(1);
        }
    }

    pub fn has_any(&self) -> bool {
        !self.omitted_rich_keys.is_empty()
            || !self.omitted_by_pattern_keys.is_empty()
            || !self.narrowed_keys.is_empty()
            || !self.omitted_rich_ip_ranges.is_empty()
            || !self.omitted_pattern_ip_ranges.is_empty()
            || !self.omitted_sid_cap_cidrs.is_empty()
            || self.omitted_rich_dropped > 0
            || self.omitted_by_pattern_dropped > 0
            || self.narrowed_overriding_dropped > 0
            || self.narrowed_descendant_dropped > 0
            || self.omitted_rich_ip_dropped > 0
            || self.omitted_pattern_ip_dropped > 0
            || self.omitted_sid_cap_dropped > 0
    }
}

/// Complete resolved coverage payload for one generated Suricata publication.
pub struct ResolvedCoverage {
    pub rows: Vec<CoverageRow>,
    pub totals: SuricataCoverageTotals,
    pub revision: String,
}

/// Formats a compiled IP run as an address or inclusive range string.
pub fn ip_range_from_run(v4: bool, first: u128, last: u128) -> Option<String> {
    if v4 {
        let a = Ipv4Addr::from(u32::try_from(first).ok()?);
        let b = Ipv4Addr::from(u32::try_from(last).ok()?);
        Some(if a == b { a.to_string() } else { format!("{a}-{b}") })
    } else {
        let a = Ipv6Addr::from(first);
        let b = Ipv6Addr::from(last);
        Some(if a == b { a.to_string() } else { format!("{a}-{b}") })
    }
}

fn feed_display_name(names: &HashMap<String, String>, feed_id: &str) -> String {
    names
        .get(feed_id)
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| feed_id.to_string())
}

fn raw_text(view: &View<'_>, c: &Connection, row: &Row) -> String {
    view.raw_of(c, row)
        .ok()
        .flatten()
        .map(|l| l.0)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| row.rule.key.clone())
}

fn pattern_reason(rule: &Rule) -> &'static str {
    if rule.is_rewrite() {
        "rewrite_pattern"
    } else if rule.kind == Kind::Regex {
        "regex"
    } else {
        "wildcard_pattern"
    }
}

fn is_override_pattern_rule(rule: &Rule) -> bool {
    rule.flags.intersects(Flags::ALL_ALLOW) || rule.rich().is_some()
}

/// Computes a deterministic revision digest covering the archive blake3, uncapped coverage totals,
/// and all stored coverage rows. Identical rebuilds yield the same revision; any change in archive
/// bytes, coverage rows, feed attribution, or totals yields a new revision.
pub fn compute_coverage_revision(
    archive_blake3: &str,
    totals: &SuricataCoverageTotals,
    rows: &[CoverageRow],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(archive_blake3.as_bytes());
    hasher.update(b"\0");
    if let Ok(tj) = serde_json::to_vec(totals) {
        hasher.update(&tj);
    }
    for r in rows {
        hasher.update(b"\n");
        for part in [
            r.kind.as_str(),
            r.reason.as_str(),
            r.feed_id.as_str(),
            r.feed_name.as_str(),
            r.rule.as_str(),
            r.remaining_scope.as_deref().unwrap_or(""),
            r.narrowing_exception.as_deref().unwrap_or(""),
            r.narrowing_feed_id.as_deref().unwrap_or(""),
            r.narrowing_feed_name.as_deref().unwrap_or(""),
            r.affected_subdomains.as_deref().unwrap_or(""),
        ] {
            hasher.update(part.as_bytes());
            hasher.update(b"\0");
        }
    }
    hasher.finalize().to_hex().to_string()
}

/// Builds an empty [`ResolvedCoverage`] for a build with zero omitted or narrowed rules.
pub fn empty_resolved_coverage(archive_blake3: &str) -> ResolvedCoverage {
    let totals = SuricataCoverageTotals {
        detail_limit: MAX_COVERAGE_ROWS as u64,
        ..Default::default()
    };
    let revision = compute_coverage_revision(archive_blake3, &totals, &[]);
    ResolvedCoverage {
        rows: Vec::new(),
        totals,
        revision,
    }
}

/// Those of `rows` that the bundle holds, each with whether `$badfilter` cancels it for some queries
/// only, and the exceptions its feeds keep to themselves: they are the reason a block is narrowed.
/// `rows` and `badfilters` hold, with a rule, the `$badfilter` rules on it. A block that its own feed
/// exempts whole is among them, though the bundle doesn't hold it.
fn held(
    view: &View<'_>,
    left_out: &LeftOutRules,
    mut rows: Vec<Row>,
    badfilters: Vec<Row>,
) -> impl Iterator<Item = (Row, bool)> {
    let (action, isolates, len) = (view.spec.rules_action(), view.spec.isolates_feeds(), rows.len());
    rows.extend(badfilters);
    let effects = badfilter_effects(isolates, &rows);
    let refused = left_out.left_out(view.spec.purpose, &rows);
    let rules = rows.into_iter().zip(effects).take(len).enumerate();
    rules.filter_map(move |(i, (row, effect))| {
        let held = (takes_part(action, isolates, &row.rule) || is_local_exception(&row.rule))
            && !matches!(effect, BadfilterEffect::Removed { .. })
            && !refused.contains(&i);
        held.then_some((row, matches!(effect, BadfilterEffect::Suppressed { .. })))
    })
}

/// The rules at `rev_key` that the bundle holds ([`held`]).
fn active_key_rows(ctx: &mut CoverageCtx<'_, '_>, view: &View<'_>, rev_key: &str) -> Vec<Row> {
    let Ok(rows) = view.key_rules(ctx.c, rev_key, &mut ctx.bad) else {
        return Vec::new();
    };
    held(view, &ctx.left_out, rows, Vec::new())
        .map(|(row, _)| row)
        .collect()
}

struct CoverageAccumulator {
    rows: BTreeSet<CoverageRow>,
    extra: BTreeMap<&'static str, (bool, u64)>,
    truncated: bool,
}

impl CoverageAccumulator {
    fn new() -> Self {
        Self {
            rows: BTreeSet::new(),
            extra: BTreeMap::new(),
            truncated: false,
        }
    }

    fn push_row(&mut self, row: CoverageRow, reason_key: &'static str, is_narrowed: bool) {
        if self.rows.contains(&row) {
            return;
        }
        if self.rows.len() < MAX_COVERAGE_ROWS {
            self.rows.insert(row);
        } else {
            self.add_extra(reason_key, is_narrowed, 1);
        }
    }

    fn add_extra(&mut self, reason_key: &'static str, is_narrowed: bool, count: u64) {
        if count == 0 {
            return;
        }
        self.truncated = true;
        let entry = self.extra.entry(reason_key).or_insert((is_narrowed, 0));
        entry.1 = entry.1.saturating_add(count);
    }

    fn finish(self, archive_blake3: &str) -> ResolvedCoverage {
        let rows: Vec<CoverageRow> = self.rows.into_iter().collect();
        let mut totals = SuricataCoverageTotals {
            stored_details: rows.len() as u64,
            truncated: self.truncated,
            detail_limit: MAX_COVERAGE_ROWS as u64,
            ..Default::default()
        };
        for r in &rows {
            totals.total = totals.total.saturating_add(1);
            if r.kind == "narrowed" {
                totals.narrowed = totals.narrowed.saturating_add(1);
            } else {
                totals.omitted = totals.omitted.saturating_add(1);
            }
            *totals.by_reason.entry(r.reason.clone()).or_insert(0) += 1;
        }
        for (reason, (is_narrowed, count)) in self.extra {
            totals.total = totals.total.saturating_add(count);
            if is_narrowed {
                totals.narrowed = totals.narrowed.saturating_add(count);
            } else {
                totals.omitted = totals.omitted.saturating_add(count);
            }
            *totals.by_reason.entry(reason.to_string()).or_insert(0) += count;
        }
        let revision = compute_coverage_revision(archive_blake3, &totals, &rows);
        ResolvedCoverage {
            rows,
            totals,
            revision,
        }
    }
}

struct CoverageCtx<'a, 'v> {
    c: &'a Connection,
    view: Option<&'a View<'v>>,
    feed_names: &'a HashMap<String, String>,
    purpose: BundlePurpose,
    /// The rules that the build left out.
    left_out: LeftOutRules,
    /// The rewrites on patterns, as [`OverridePatterns`].
    rewrites: OverridePatterns,
    bad: u64,
}

type OverridePatterns = HashMap<String, (String, String, String)>;
type OverrideInfo = (Option<String>, Option<String>, Option<String>);

fn resolve_override(overrides: &OverridePatterns, pattern_key: Option<&str>) -> OverrideInfo {
    if let Some(k) = pattern_key
        && let Some((r, f, n)) = overrides.get(k)
    {
        return (Some(r.clone()), Some(f.clone()), Some(n.clone()));
    }
    if overrides.len() == 1
        && let Some((r, f, n)) = overrides.values().next()
    {
        return (Some(r.clone()), Some(f.clone()), Some(n.clone()));
    }
    (None, None, None)
}

/// The pattern to name as the cause that the addresses of `range` are omitted: a rewrite, as no other
/// pattern of a block bundle omits them, that matches, and so of a single address only. The cause may
/// also be a rewrite on a numeric name, which is not named.
fn address_override(
    rewrites: &OverridePatterns,
    patterns: Option<&PatternSegment>,
    range: Option<IpRange>,
) -> OverrideInfo {
    let mut found = None;
    if let (Some(pats), Some(r)) = (patterns, range.filter(|r| r.first == r.last)) {
        let text = go_ip_string(r.first_ip());
        let url = format!("http://{text}");
        pats.for_each_match(text.as_bytes(), url.as_bytes(), |_, p| {
            found = found.or_else(|| rewrites.get(p.source()));
        });
    }
    let Some((rule, feed, name)) = found.cloned() else {
        return (None, None, None);
    };
    (Some(rule), Some(feed), Some(name))
}

fn plain_omitted_row(reason: &str, feed_id: String, feed_name: String, rule: String) -> CoverageRow {
    CoverageRow {
        kind: "omitted".into(),
        reason: reason.into(),
        feed_id,
        feed_name,
        rule,
        remaining_scope: None,
        narrowing_exception: None,
        narrowing_feed_id: None,
        narrowing_feed_name: None,
        affected_subdomains: None,
    }
}

fn collect_pattern_rows(
    ctx: &mut CoverageCtx<'_, '_>,
    acc: &mut CoverageAccumulator,
    omitted_patterns: u64,
    overrides: &mut OverridePatterns,
) {
    if omitted_patterns == 0 {
        return;
    }
    let Some(v) = ctx.view else {
        acc.add_extra("wildcard_pattern", false, omitted_patterns);
        return;
    };
    let Ok(Ok(pat_rows)) = v.patterns(ctx.c, MAX_PATTERN_SCAN, &mut ctx.bad) else {
        acc.add_extra("wildcard_pattern", false, omitted_patterns);
        return;
    };
    for (row, _) in &held(v, &ctx.left_out, pat_rows, Vec::new()).collect::<Vec<_>>() {
        let raw = raw_text(v, ctx.c, row);
        let fname = feed_display_name(ctx.feed_names, &row.feed);
        if is_override_pattern_rule(&row.rule) {
            overrides
                .entry(row.rule.key.clone())
                .or_insert_with(|| (raw.clone(), row.feed.clone(), fname.clone()));
        }
        if row.rule.is_rewrite() {
            ctx.rewrites
                .entry(row.rule.key.clone())
                .or_insert_with(|| (raw.clone(), row.feed.clone(), fname.clone()));
        }
        let reason = pattern_reason(&row.rule);
        acc.push_row(
            plain_omitted_row(reason, row.feed.clone(), fname, raw),
            reason,
            false,
        );
    }
}

fn collect_rich_domain_rows(
    ctx: &mut CoverageCtx<'_, '_>,
    acc: &mut CoverageAccumulator,
    candidates: &CoverageCandidates,
) {
    for rev_key in &candidates.omitted_rich_keys {
        let domain = RuleName::from_reversed(rev_key)
            .map(|r| r.as_str().to_string())
            .unwrap_or_else(|_| rev_key.clone());
        let matching: Vec<Row> = ctx.view.map_or_else(Vec::new, |v| {
            active_key_rows(ctx, v, rev_key)
                .into_iter()
                .filter(|r| {
                    r.rule.rich().is_some()
                        || r.rule.flags.contains(Flags::HAS_RICH)
                        || ctx.purpose != BundlePurpose::Block
                        || !r.rule.flags.intersects(Flags::ALL_ALLOW)
                })
                .collect()
        });
        if acc.rows.len() >= MAX_COVERAGE_ROWS {
            acc.add_extra("rich_domain", false, matching.len().max(1) as u64);
            continue;
        }
        if matching.is_empty() {
            acc.push_row(
                plain_omitted_row("rich_domain", String::new(), "Unknown feed".into(), domain),
                "rich_domain",
                false,
            );
        } else if let Some(v) = ctx.view {
            for row in &matching {
                let fname = feed_display_name(ctx.feed_names, &row.feed);
                let raw = raw_text(v, ctx.c, row);
                acc.push_row(
                    plain_omitted_row("rich_domain", row.feed.clone(), fname, raw),
                    "rich_domain",
                    false,
                );
            }
        }
    }
    acc.add_extra("rich_domain", false, candidates.omitted_rich_dropped);
}

fn collect_pattern_override_rows(
    ctx: &mut CoverageCtx<'_, '_>,
    acc: &mut CoverageAccumulator,
    candidates: &CoverageCandidates,
    overrides: &OverridePatterns,
) {
    for (rev_key, pattern_key) in &candidates.omitted_by_pattern_keys {
        let domain = RuleName::from_reversed(rev_key)
            .map(|r| r.as_str().to_string())
            .unwrap_or_else(|_| rev_key.clone());
        let matching: Vec<Row> = ctx.view.map_or_else(Vec::new, |v| {
            active_key_rows(ctx, v, rev_key)
                .into_iter()
                .filter(|r| !r.rule.flags.intersects(Flags::ALL_ALLOW))
                .collect()
        });
        if acc.rows.len() >= MAX_COVERAGE_ROWS {
            acc.add_extra("overridden_by_pattern", false, matching.len().max(1) as u64);
            continue;
        }
        let (exc, exc_fid, exc_fname) = resolve_override(overrides, pattern_key.as_deref());
        if matching.is_empty() {
            acc.push_row(
                CoverageRow {
                    kind: "omitted".into(),
                    reason: "overridden_by_pattern".into(),
                    feed_id: String::new(),
                    feed_name: "Unknown feed".into(),
                    rule: domain.clone(),
                    remaining_scope: Some("none".into()),
                    narrowing_exception: exc,
                    narrowing_feed_id: exc_fid,
                    narrowing_feed_name: exc_fname,
                    affected_subdomains: Some(domain),
                },
                "overridden_by_pattern",
                false,
            );
        } else if let Some(v) = ctx.view {
            for row in &matching {
                acc.push_row(
                    CoverageRow {
                        kind: "omitted".into(),
                        reason: "overridden_by_pattern".into(),
                        feed_id: row.feed.clone(),
                        feed_name: feed_display_name(ctx.feed_names, &row.feed),
                        rule: raw_text(v, ctx.c, row),
                        remaining_scope: Some("none".into()),
                        narrowing_exception: exc.clone(),
                        narrowing_feed_id: exc_fid.clone(),
                        narrowing_feed_name: exc_fname.clone(),
                        affected_subdomains: Some(domain.clone()),
                    },
                    "overridden_by_pattern",
                    false,
                );
            }
        }
    }
    acc.add_extra(
        "overridden_by_pattern",
        false,
        candidates.omitted_by_pattern_dropped,
    );
}

fn resolve_narrow_cause(
    ctx: &mut CoverageCtx<'_, '_>,
    cause: &NarrowCause,
    domain: &str,
    overrides: &OverridePatterns,
) -> (&'static str, OverrideInfo, Option<String>) {
    match cause {
        NarrowCause::OverridingPattern(pat_key) => (
            "overriding_pattern",
            resolve_override(overrides, pat_key.as_deref()),
            Some(format!("*.{domain}")),
        ),
        NarrowCause::Descendants(descs) => {
            let mut sub_names = Vec::new();
            let mut exc_rule = None;
            let mut exc_feed_id = None;
            let mut exc_feed_name = None;
            for dk in descs {
                if let Ok(rn) = RuleName::from_reversed(dk) {
                    sub_names.push(rn.as_str().to_string());
                }
                if exc_rule.is_none()
                    && let Some(v) = ctx.view
                {
                    let drows = active_key_rows(ctx, v, dk);
                    if let Some(r) = drows
                        .iter()
                        .find(|r| r.rule.flags.intersects(Flags::ALL_ALLOW) || r.rule.rich().is_some())
                    {
                        exc_rule = Some(raw_text(v, ctx.c, r));
                        exc_feed_id = Some(r.feed.clone());
                        exc_feed_name = Some(feed_display_name(ctx.feed_names, &r.feed));
                    }
                }
            }
            sub_names.sort();
            sub_names.dedup();
            if exc_rule.is_none() && !sub_names.is_empty() {
                exc_rule = Some(sub_names.join(", "));
            }
            // Narrowing drops the entire `*.<domain>` wildcard scope from Suricata output,
            // not just the interfering descendant(s), so report the full affected wildcard.
            (
                "descendant_exception",
                (exc_rule, exc_feed_id, exc_feed_name),
                Some(format!("*.{domain}")),
            )
        }
    }
}

fn collect_narrowed_rows(
    ctx: &mut CoverageCtx<'_, '_>,
    acc: &mut CoverageAccumulator,
    candidates: &CoverageCandidates,
    overrides: &OverridePatterns,
) {
    for (rev_key, exact_remained, cause) in &candidates.narrowed_keys {
        let reason_key = match cause {
            NarrowCause::OverridingPattern(_) => "overriding_pattern",
            NarrowCause::Descendants(_) => "descendant_exception",
        };
        let domain = RuleName::from_reversed(rev_key)
            .map(|r| r.as_str().to_string())
            .unwrap_or_else(|_| rev_key.clone());
        let matching: Vec<Row> = ctx.view.map_or_else(Vec::new, |v| {
            active_key_rows(ctx, v, rev_key)
                .into_iter()
                .filter(|r| match ctx.purpose {
                    BundlePurpose::Block => {
                        !r.rule.flags.intersects(Flags::ALL_ALLOW)
                            && r.rule.flags.intersects(Flags::B_SUBS | Flags::IMP_B_SUBS)
                    }
                    _ => r
                        .rule
                        .flags
                        .intersects(Flags::B_SUBS | Flags::IMP_B_SUBS | Flags::A_SUBS | Flags::IMP_A_SUBS),
                })
                .collect()
        });
        if acc.rows.len() >= MAX_COVERAGE_ROWS {
            acc.add_extra(reason_key, true, matching.len().max(1) as u64);
            continue;
        }
        let remaining = if *exact_remained { "exact_only" } else { "none" };
        let (reason, (exc, exc_fid, exc_fname), affected) =
            resolve_narrow_cause(ctx, cause, &domain, overrides);

        if matching.is_empty() {
            acc.push_row(
                CoverageRow {
                    kind: "narrowed".into(),
                    reason: reason.into(),
                    feed_id: String::new(),
                    feed_name: "Unknown feed".into(),
                    rule: domain,
                    remaining_scope: Some(remaining.into()),
                    narrowing_exception: exc,
                    narrowing_feed_id: exc_fid,
                    narrowing_feed_name: exc_fname,
                    affected_subdomains: affected,
                },
                reason_key,
                true,
            );
        } else if let Some(v) = ctx.view {
            for row in &matching {
                acc.push_row(
                    CoverageRow {
                        kind: "narrowed".into(),
                        reason: reason.into(),
                        feed_id: row.feed.clone(),
                        feed_name: feed_display_name(ctx.feed_names, &row.feed),
                        rule: raw_text(v, ctx.c, row),
                        remaining_scope: Some(remaining.into()),
                        narrowing_exception: exc.clone(),
                        narrowing_feed_id: exc_fid.clone(),
                        narrowing_feed_name: exc_fname.clone(),
                        affected_subdomains: affected.clone(),
                    },
                    reason_key,
                    true,
                );
            }
        }
    }
    acc.add_extra("overriding_pattern", true, candidates.narrowed_overriding_dropped);
    acc.add_extra(
        "descendant_exception",
        true,
        candidates.narrowed_descendant_dropped,
    );
}

struct SidTarget {
    cidr: String,
    first: u128,
    last: u128,
    matched: Option<(String, String, String)>,
}

struct SidTargetIndex {
    v4: Vec<SidTarget>,
    v4_max: Vec<u128>,
    v6: Vec<SidTarget>,
    v6_max: Vec<u128>,
    unparsed: Vec<String>,
    unmatched: usize,
}

impl SidTargetIndex {
    fn build(cidrs: &[String]) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut unparsed = Vec::new();
        for cidr in cidrs {
            match IpRange::parse(cidr) {
                Some(r) if r.v4 => v4.push(SidTarget {
                    cidr: cidr.clone(),
                    first: r.first,
                    last: r.last,
                    matched: None,
                }),
                Some(r) => v6.push(SidTarget {
                    cidr: cidr.clone(),
                    first: r.first,
                    last: r.last,
                    matched: None,
                }),
                None => unparsed.push(cidr.clone()),
            }
        }
        let prep = |list: &mut Vec<SidTarget>| -> Vec<u128> {
            list.sort_by_key(|t| (t.first, t.last));
            let mut max_last = Vec::with_capacity(list.len());
            let mut best = 0u128;
            for t in list.iter() {
                best = best.max(t.last);
                max_last.push(best);
            }
            max_last
        };
        let v4_max = prep(&mut v4);
        let v6_max = prep(&mut v6);
        let unmatched = v4.len() + v6.len();
        Self {
            v4,
            v4_max,
            v6,
            v6_max,
            unparsed,
            unmatched,
        }
    }

    fn match_row(&mut self, ctx: &CoverageCtx<'_, '_>, v: &View<'_>, row: &Row) {
        if self.unmatched == 0 {
            return;
        }
        let Some(rr) = row.rule.ip_range() else {
            return;
        };
        let (targets, max_last) = if rr.v4 {
            (&mut self.v4, &self.v4_max)
        } else {
            (&mut self.v6, &self.v6_max)
        };
        // Every target overlapping `rr` has `t.first <= rr.last` and `t.last >= rr.first`.
        let mut idx = targets.partition_point(|t| t.first <= rr.last);
        let mut raw_cache: Option<String> = None;
        while idx > 0 {
            idx -= 1;
            if max_last[idx] < rr.first {
                break;
            }
            let target = &mut targets[idx];
            if target.matched.is_none() && target.last >= rr.first {
                let rule_txt = raw_cache.get_or_insert_with(|| raw_text(v, ctx.c, row)).clone();
                target.matched = Some((
                    row.feed.clone(),
                    feed_display_name(ctx.feed_names, &row.feed),
                    rule_txt,
                ));
                self.unmatched = self.unmatched.saturating_sub(1);
            }
        }
    }
}

struct IpScanFlags {
    need_rich_ip: bool,
    need_pattern_ip: bool,
    rich_ip_found: bool,
    pattern_ip_found: bool,
}

fn process_ip_row(
    ctx: &CoverageCtx<'_, '_>,
    v: &View<'_>,
    (row, cancelled_for_some): &(Row, bool),
    flags: &mut IpScanFlags,
    pat_override: &dyn Fn(Option<IpRange>) -> OverrideInfo,
    sid_index: &mut SidTargetIndex,
    acc: &mut CoverageAccumulator,
) {
    if v.spec.isolates_feeds() && is_local_exception(&row.rule) {
        return;
    }
    // A rule cancelled for some queries only is in the bundle with that condition.
    let is_rich =
        row.rule.rich().is_some() || row.rule.flags.contains(Flags::HAS_RICH) || *cancelled_for_some;
    if flags.need_rich_ip && is_rich {
        flags.rich_ip_found = true;
        if acc.rows.len() < MAX_COVERAGE_ROWS {
            let fname = feed_display_name(ctx.feed_names, &row.feed);
            let raw = raw_text(v, ctx.c, row);
            acc.push_row(
                plain_omitted_row("rich_ip", row.feed.clone(), fname, raw),
                "rich_ip",
                false,
            );
        } else {
            acc.add_extra("rich_ip", false, 1);
        }
    }
    if flags.need_pattern_ip && !is_rich {
        flags.pattern_ip_found = true;
        if acc.rows.len() < MAX_COVERAGE_ROWS {
            let (exc, exc_fid, exc_fname) = pat_override(row.rule.ip_range());
            acc.push_row(
                CoverageRow {
                    kind: "omitted".into(),
                    reason: "ip_pattern_override".into(),
                    feed_id: row.feed.clone(),
                    feed_name: feed_display_name(ctx.feed_names, &row.feed),
                    rule: raw_text(v, ctx.c, row),
                    remaining_scope: None,
                    narrowing_exception: exc,
                    narrowing_feed_id: exc_fid,
                    narrowing_feed_name: exc_fname,
                    affected_subdomains: None,
                },
                "ip_pattern_override",
                false,
            );
        } else {
            acc.add_extra("ip_pattern_override", false, 1);
        }
    }
    sid_index.match_row(ctx, v, row);
}

/// The `$badfilter` rules on addresses, by stored key.
fn address_badfilters(ctx: &mut CoverageCtx<'_, '_>, v: &View<'_>) -> HashMap<String, Vec<Row>> {
    let mut out: HashMap<String, Vec<Row>> = HashMap::new();
    let src = v.entries().open(ctx.c);
    for feed in v.feeds() {
        let read = src.special(feed, Special::Badfilters, &mut |e| {
            if let Some(row) = v.row_of(e, &mut ctx.bad)
                && row.rule.ip_range().is_some()
            {
                out.entry(row.order.key.clone()).or_default().push(row);
            }
            ControlFlow::Continue(())
        });
        if read.is_err() {
            break;
        }
    }
    out
}

fn scan_ip_pages(
    ctx: &mut CoverageCtx<'_, '_>,
    flags: &mut IpScanFlags,
    pat_override: &dyn Fn(Option<IpRange>) -> OverrideInfo,
    sid_index: &mut SidTargetIndex,
    acc: &mut CoverageAccumulator,
) {
    let skip_ip_scan = !flags.need_rich_ip && !flags.need_pattern_ip && acc.rows.len() >= MAX_COVERAGE_ROWS;
    let Some(v) = ctx.view.filter(|_| !skip_ip_scan) else {
        return;
    };
    let badfilters = address_badfilters(ctx, v);
    let ip_mask = v.ip_mask();
    for ((feed_id, _), takes_ip) in v.feeds().zip(ip_mask) {
        if !takes_ip {
            continue;
        }
        let mut cursor: Option<crate::entries::Cursor> = None;
        loop {
            let Ok((page_rows, next)) =
                v.ip_page(ctx.c, feed_id, cursor.as_ref(), IP_PAGE_SIZE, &mut ctx.bad)
            else {
                break;
            };
            // The `$badfilter` rules on a page's rules may be on another page or in another feed.
            let keys: BTreeSet<&String> = page_rows.iter().map(|r| &r.order.key).collect();
            let on_page = keys
                .into_iter()
                .filter_map(|k| badfilters.get(k))
                .flatten()
                .cloned()
                .collect();
            for rule in &held(v, &ctx.left_out, page_rows, on_page).collect::<Vec<_>>() {
                process_ip_row(ctx, v, rule, flags, pat_override, sid_index, acc);
            }
            if !flags.need_rich_ip && !flags.need_pattern_ip && sid_index.unmatched == 0 {
                return;
            }
            let Some(n) = next else { break };
            cursor = Some(n);
        }
    }
}

fn collect_ip_rows(
    ctx: &mut CoverageCtx<'_, '_>,
    acc: &mut CoverageAccumulator,
    candidates: &CoverageCandidates,
) {
    let need_rich_ip =
        !candidates.omitted_rich_ip_ranges.is_empty() || candidates.omitted_rich_ip_dropped > 0;
    let need_pattern_ip =
        !candidates.omitted_pattern_ip_ranges.is_empty() || candidates.omitted_pattern_ip_dropped > 0;
    let need_sid_cap = !candidates.omitted_sid_cap_cidrs.is_empty() || candidates.omitted_sid_cap_dropped > 0;
    if !need_rich_ip && !need_pattern_ip && !need_sid_cap {
        return;
    }

    let rewrites = std::mem::take(&mut ctx.rewrites);
    let pat_override = |range| address_override(&rewrites, candidates.patterns.as_deref(), range);
    let mut sid_index = SidTargetIndex::build(&candidates.omitted_sid_cap_cidrs);
    let mut flags = IpScanFlags {
        need_rich_ip,
        need_pattern_ip,
        rich_ip_found: false,
        pattern_ip_found: false,
    };
    scan_ip_pages(ctx, &mut flags, &pat_override, &mut sid_index, acc);

    if flags.need_rich_ip && !flags.rich_ip_found {
        for range in &candidates.omitted_rich_ip_ranges {
            acc.push_row(
                plain_omitted_row("rich_ip", String::new(), "Unknown feed".into(), range.clone()),
                "rich_ip",
                false,
            );
        }
        acc.add_extra("rich_ip", false, candidates.omitted_rich_ip_dropped);
    }
    if flags.need_pattern_ip && !flags.pattern_ip_found {
        for range in &candidates.omitted_pattern_ip_ranges {
            let (pat_exc, pat_exc_fid, pat_exc_fname) = pat_override(IpRange::parse(range));
            acc.push_row(
                CoverageRow {
                    kind: "omitted".into(),
                    reason: "ip_pattern_override".into(),
                    feed_id: String::new(),
                    feed_name: "Unknown feed".into(),
                    rule: range.clone(),
                    remaining_scope: None,
                    narrowing_exception: pat_exc,
                    narrowing_feed_id: pat_exc_fid,
                    narrowing_feed_name: pat_exc_fname,
                    affected_subdomains: None,
                },
                "ip_pattern_override",
                false,
            );
        }
        acc.add_extra(
            "ip_pattern_override",
            false,
            candidates.omitted_pattern_ip_dropped,
        );
    }
    for target in sid_index.v4.into_iter().chain(sid_index.v6) {
        let (feed_id, feed_name, rule) = target
            .matched
            .unwrap_or_else(|| (String::new(), "Compiled CIDR".into(), target.cidr));
        acc.push_row(
            plain_omitted_row("ip_sid_cap", feed_id, feed_name, rule),
            "ip_sid_cap",
            false,
        );
    }
    for cidr in sid_index.unparsed {
        acc.push_row(
            plain_omitted_row("ip_sid_cap", String::new(), "Compiled CIDR".into(), cidr),
            "ip_sid_cap",
            false,
        );
    }
    acc.add_extra("ip_sid_cap", false, candidates.omitted_sid_cap_dropped);
}

/// Resolves collected omitted/narrowed candidates into attributed, deterministically sorted
/// [`CoverageRow`]s and accurate uncapped [`SuricataCoverageTotals`] using the bundle version's
/// pinned entry view (paging IP rules in bounded chunks so large IP bundles never lose attribution).
pub fn resolve_coverage(
    c: &Connection,
    view: Option<&View<'_>>,
    feed_names: &HashMap<String, String>,
    purpose: BundlePurpose,
    candidates: &CoverageCandidates,
    omitted_patterns: u64,
    archive_blake3: &str,
) -> ResolvedCoverage {
    let mut ctx = CoverageCtx {
        c,
        view,
        feed_names,
        purpose,
        left_out: view
            .and_then(|v| LeftOutRules::of(v, c, None).ok())
            .unwrap_or_default(),
        rewrites: HashMap::new(),
        bad: 0,
    };
    let mut acc = CoverageAccumulator::new();
    // Map `row.rule.key` (`Pattern::source()`) -> `(raw_rule, feed_id, feed_name)` for every
    // active overriding pattern so each omitted/narrowed domain points at its exact matching rule.
    let mut overrides: OverridePatterns = HashMap::new();

    collect_pattern_rows(&mut ctx, &mut acc, omitted_patterns, &mut overrides);
    collect_rich_domain_rows(&mut ctx, &mut acc, candidates);
    collect_pattern_override_rows(&mut ctx, &mut acc, candidates, &overrides);
    collect_narrowed_rows(&mut ctx, &mut acc, candidates, &overrides);
    collect_ip_rows(&mut ctx, &mut acc, candidates);

    acc.finish(archive_blake3)
}

/// Replaces `bundle`'s coverage rows atomically inside the archive publication transaction using
/// deterministic `1..=N` ordinals so pagination stays stable across identical rebuilds.
pub fn write_coverage_in(
    tx: &Transaction<'_>,
    bundle: &str,
    incarnation: i64,
    coverage_revision: &str,
    rows: &[CoverageRow],
) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM suricata_coverage WHERE bundle_id = ?1", [bundle])?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut st = tx.prepare_cached(
        "INSERT INTO suricata_coverage(
            bundle_id, incarnation, coverage_revision, ordinal, kind, reason, feed_id, feed_name,
            rule, remaining_scope, narrowing_exception, narrowing_feed_id, narrowing_feed_name,
            affected_subdomains
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )?;
    for (idx, r) in rows.iter().enumerate() {
        let ordinal = i64::try_from(idx + 1).unwrap_or(i64::MAX);
        st.execute(params![
            bundle,
            incarnation,
            coverage_revision,
            ordinal,
            &r.kind,
            &r.reason,
            &r.feed_id,
            &r.feed_name,
            &r.rule,
            r.remaining_scope.as_deref(),
            r.narrowing_exception.as_deref(),
            r.narrowing_feed_id.as_deref(),
            r.narrowing_feed_name.as_deref(),
            r.affected_subdomains.as_deref(),
        ])?;
    }
    Ok(())
}

/// Updates `suricata_build_state` inside an open transaction.
pub fn set_build_state_in(
    tx: &Transaction<'_>,
    bundle: &str,
    incarnation: i64,
    purpose: &str,
    status: &str,
    error: Option<&str>,
    updated_at: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO suricata_build_state(bundle_id, incarnation, purpose, status, error, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(bundle_id) DO UPDATE SET
            incarnation = excluded.incarnation,
            purpose = excluded.purpose,
            status = excluded.status,
            error = excluded.error,
            updated_at = excluded.updated_at",
        params![bundle, incarnation, purpose, status, error, updated_at],
    )?;
    Ok(())
}

/// Deletes a bundle's coverage rows and build state inside an open transaction.
pub fn clear_bundle_in(tx: &Transaction<'_>, bundle: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM suricata_coverage WHERE bundle_id = ?1", [bundle])?;
    tx.execute("DELETE FROM suricata_build_state WHERE bundle_id = ?1", [bundle])?;
    Ok(())
}

/// Loads live `SuricataBuildState` per opted-in bundle (combining `suricata_lists`,
/// `suricata_build_state`, and currently active jobs in `building`).
pub fn states_by_bundle(
    c: &Connection,
    model: &Model,
    building: &std::collections::HashSet<String>,
) -> Result<HashMap<String, SuricataBuildState>> {
    let mut published: HashMap<String, (String, Option<String>, String)> = HashMap::new();
    {
        let mut st = c.prepare(
            "SELECT s.bundle_id, s.coverage_revision, s.head_id, s.written_at
             FROM suricata_lists s
             JOIN bundles b ON b.id = s.bundle_id
             WHERE b.incarnation = s.incarnation
               AND b.purpose = s.purpose
               AND b.suricata_rules != 0",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                ),
            ))
        })?;
        for r in rows {
            let (id, val) = r?;
            published.insert(id, val);
        }
    }

    let mut build_states: HashMap<String, (String, Option<String>)> = HashMap::new();
    {
        let mut st = c.prepare(
            "SELECT s.bundle_id, s.status, s.error
             FROM suricata_build_state s
             JOIN bundles b ON b.id = s.bundle_id
             WHERE b.incarnation = s.incarnation
               AND b.purpose = s.purpose
               AND b.suricata_rules != 0",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?),
            ))
        })?;
        for r in rows {
            let (id, val) = r?;
            build_states.insert(id, val);
        }
    }

    let mut failed_first_builds: HashMap<String, Option<String>> = HashMap::new();
    {
        let mut st = c.prepare(
            "SELECT bb.bundle_id, bb.error
             FROM bundle_builds bb
             JOIN bundles b ON b.id = bb.bundle_id
             WHERE b.incarnation = bb.incarnation
               AND b.suricata_rules != 0
               AND bb.head_id IS NULL
               AND bb.status = 'failed'",
        )?;
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?;
        for r in rows {
            let (id, err) = r?;
            failed_first_builds.insert(id, err);
        }
    }

    let mut out = HashMap::new();
    for def in model.bundles.values() {
        if !super::suricata::enabled(def) {
            continue;
        }
        let pub_row = published.get(&def.id);
        let state_row = build_states.get(&def.id);
        let is_building = building.contains(&def.id);
        let (status, error) = if is_building {
            ("building".to_string(), None)
        } else if let Some((st, err)) = state_row {
            if st == "pending"
                && pub_row.is_none()
                && let Some(build_err) = failed_first_builds.get(&def.id)
            {
                (
                    "failed".to_string(),
                    build_err.clone().or_else(|| {
                        Some("bundle build failed before a Suricata ruleset could be generated".into())
                    }),
                )
            } else {
                (st.clone(), err.clone())
            }
        } else if pub_row.is_some() {
            ("ready".to_string(), None)
        } else if let Some(build_err) = failed_first_builds.get(&def.id) {
            (
                "failed".to_string(),
                build_err.clone().or_else(|| {
                    Some("bundle build failed before a Suricata ruleset could be generated".into())
                }),
            )
        } else {
            ("pending".to_string(), None)
        };
        out.insert(
            def.id.clone(),
            SuricataBuildState {
                status,
                revision: pub_row.map(|p| p.0.clone()),
                head_id: pub_row.and_then(|p| p.1.clone()),
                written_at: pub_row.map(|p| p.2.clone()),
                error,
            },
        );
    }
    Ok(out)
}

/// The coverage kinds a query can ask for.
const COVERAGE_KINDS: [&str; 2] = ["omitted", "narrowed"];

/// Query string for `GET /api/ui/v1/bundles/{id}/suricata-coverage`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SuricataCoverageQuery {
    /// Filter by coverage kind: `omitted` or `narrowed`.
    #[schemars(extend("enum" = COVERAGE_KINDS))]
    pub kind: Option<String>,
    /// Filter by exact reason code (e.g. `regex`, `rich_domain`, `descendant_exception`).
    pub reason: Option<String>,
    /// Filter by source feed id.
    pub feed: Option<String>,
    /// Case-insensitive substring filter over rule text, feed id/name, reason, exception, or subdomains.
    pub q: Option<String>,
    /// Optional coverage revision to pin pagination against; returns `410` if replaced.
    pub revision: Option<String>,
    /// Opaque pagination cursor from the previous page's `next_cursor`.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Page size (default 50, 1 to 500; else 400).
    #[schemars(range(min = 1, max = MAX_PAGE_LIMIT))]
    pub limit: Option<usize>,
}

/// Server-side totals for a published Suricata archive's coverage details.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SuricataCoverageTotals {
    /// Uncapped total of omitted and narrowed rules in this revision.
    pub total: u64,
    /// Uncapped omitted rule count in this revision.
    pub omitted: u64,
    /// Uncapped narrowed rule count in this revision.
    pub narrowed: u64,
    /// Matching stored detail rows for the current filter parameters.
    pub filtered_total: u64,
    /// Uncapped counts grouped by reason code.
    pub by_reason: BTreeMap<String, u64>,
    /// Number of stored detail rows retained for this revision (`<= detail_limit`).
    pub stored_details: u64,
    /// True when the revision exceeded `detail_limit` and stored detail rows were capped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// Maximum detail rows stored per revision.
    pub detail_limit: u64,
}

/// One omitted or narrowed rule item returned by `GET /api/ui/v1/bundles/{id}/suricata-coverage`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SuricataCoverageItem {
    /// Stable 1-based ordinal within this coverage revision.
    pub id: i64,
    /// `omitted` or `narrowed`.
    pub kind: String,
    pub reason: String,
    pub feed_id: String,
    pub feed_name: String,
    pub rule: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub narrowing_exception: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub narrowing_feed_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub narrowing_feed_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affected_subdomains: Option<String>,
}

/// Server-side filtered and paginated coverage report for one bundle's published Suricata archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SuricataCoveragePage {
    pub bundle_id: String,
    pub purpose: String,
    pub revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_id: Option<String>,
    pub written_at: String,
    pub totals: SuricataCoverageTotals,
    pub items: Vec<SuricataCoverageItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Outcome of querying a bundle's published Suricata coverage.
pub enum CoverageQueryResult {
    Found(Box<SuricataCoveragePage>),
    NotFound,
    RevisionReplaced { current: String },
    BadQuery(String),
}

fn escape_like(needle: &str) -> String {
    let mut out = String::with_capacity(needle.len() + 4);
    out.push('%');
    for ch in needle.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out.push('%');
    out
}

/// Displayed reason labels matched alongside raw snake_case reason codes during coverage search.
const REASON_LABELS: &[(&str, &str)] = &[
    ("regex", "regex"),
    ("wildcard_pattern", "wildcard pattern"),
    ("rewrite_pattern", "rewrite pattern"),
    ("rich_domain", "rich dns rule"),
    ("overridden_by_pattern", "overridden by pattern"),
    ("descendant_exception", "exact only"),
    ("overriding_pattern", "narrowed by pattern"),
    ("rich_ip", "rich ip rule"),
    ("ip_pattern_override", "ip overridden by pattern"),
    ("ip_sid_cap", "ip sid limit"),
];

/// Reads a SQL-filtered, ordinal-paginated coverage page for `bundle` from `suricata_coverage`,
/// validating the live `bundles` join so disabled, deleted, recreated, or repurposed bundles
/// return `NotFound`.
pub fn query_coverage(
    c: &Connection,
    bundle: &str,
    q: &SuricataCoverageQuery,
) -> Result<CoverageQueryResult> {
    if let Some(kind) = q.kind.as_deref()
        && !COVERAGE_KINDS.contains(&kind)
    {
        return Ok(CoverageQueryResult::BadQuery(
            "kind must be 'omitted' or 'narrowed'".into(),
        ));
    }
    let after_ordinal: i64 = match q.cursor.as_deref() {
        None => 0,
        Some("") => return Ok(CoverageQueryResult::BadQuery("invalid cursor".into())),
        Some(raw) => match raw.parse::<i64>() {
            Ok(ord) if ord >= 0 => ord,
            _ => return Ok(CoverageQueryResult::BadQuery("invalid cursor".into())),
        },
    };
    let limit = match q.limit {
        None => DEFAULT_PAGE_LIMIT,
        Some(n) if (1..=MAX_PAGE_LIMIT).contains(&n) => n,
        Some(_) => {
            return Ok(CoverageQueryResult::BadQuery(format!(
                "limit: 1 to {MAX_PAGE_LIMIT}"
            )));
        }
    };

    // Hold one DEFERRED SQLite read snapshot across metadata, filtered count, and paged rows so
    // a concurrent Suricata publication cannot mix totals from one revision with rows from another.
    let _snap = c.unchecked_transaction()?;

    let archive: Option<(i64, String, String, String, Option<String>, String)> = c
        .query_row(
            "SELECT s.incarnation, s.purpose, s.coverage_revision,
                    s.coverage_totals_json, s.head_id, s.written_at
             FROM suricata_lists s
             JOIN bundles b ON b.id = s.bundle_id
             WHERE s.bundle_id = ?1
               AND b.incarnation = s.incarnation
               AND b.purpose = s.purpose
               AND b.suricata_rules != 0",
            [bundle],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((incarnation, purpose, revision, totals_json, head_id, written_at)) = archive else {
        return Ok(CoverageQueryResult::NotFound);
    };
    if let Some(want_rev) = q.revision.as_deref().filter(|s| !s.is_empty())
        && want_rev != revision
    {
        return Ok(CoverageQueryResult::RevisionReplaced { current: revision });
    }

    let mut totals: SuricataCoverageTotals =
        serde_json::from_str(&totals_json).unwrap_or_else(|_| SuricataCoverageTotals {
            detail_limit: MAX_COVERAGE_ROWS as u64,
            ..Default::default()
        });
    if totals.detail_limit == 0 {
        totals.detail_limit = MAX_COVERAGE_ROWS as u64;
    }

    let mut where_sql = String::from("bundle_id = ? AND incarnation = ? AND coverage_revision = ?");
    let mut filter_params: Vec<rusqlite::types::Value> = vec![
        bundle.to_string().into(),
        incarnation.into(),
        revision.clone().into(),
    ];
    let mut has_filter = false;

    if let Some(kind) = q.kind.as_deref() {
        where_sql.push_str(" AND kind = ?");
        filter_params.push(kind.to_string().into());
        has_filter = true;
    }
    if let Some(reason) = q.reason.as_deref().filter(|s| !s.is_empty()) {
        where_sql.push_str(" AND reason = ?");
        filter_params.push(reason.to_string().into());
        has_filter = true;
    }
    if let Some(feed) = q.feed.as_deref().filter(|s| !s.is_empty()) {
        where_sql.push_str(" AND feed_id = ?");
        filter_params.push(feed.to_string().into());
        has_filter = true;
    }
    if let Some(needle) = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let lower = needle.to_ascii_lowercase();
        let like = escape_like(&lower);
        let matched_reasons: Vec<&'static str> = REASON_LABELS
            .iter()
            .filter(|(_, label)| label.contains(&lower))
            .map(|(code, _)| *code)
            .collect();
        where_sql.push_str(
            " AND (lower(rule) LIKE ? ESCAPE '\\'
                   OR lower(feed_id) LIKE ? ESCAPE '\\'
                   OR lower(feed_name) LIKE ? ESCAPE '\\'
                   OR lower(reason) LIKE ? ESCAPE '\\'
                   OR lower(coalesce(narrowing_exception, '')) LIKE ? ESCAPE '\\'
                   OR lower(coalesce(affected_subdomains, '')) LIKE ? ESCAPE '\\'",
        );
        for _ in 0..6 {
            filter_params.push(like.clone().into());
        }
        if !matched_reasons.is_empty() {
            let placeholders = std::iter::repeat_n("?", matched_reasons.len())
                .collect::<Vec<_>>()
                .join(", ");
            where_sql.push_str(&format!(" OR reason IN ({placeholders})"));
            for code in matched_reasons {
                filter_params.push(code.to_string().into());
            }
        }
        where_sql.push(')');
        has_filter = true;
    }

    totals.filtered_total = if has_filter {
        let count_sql = format!("SELECT count(*) FROM suricata_coverage WHERE {where_sql}");
        let n: i64 = c.query_row(
            &count_sql,
            rusqlite::params_from_iter(filter_params.iter()),
            |r| r.get(0),
        )?;
        u64::try_from(n).unwrap_or(0)
    } else {
        totals.stored_details
    };

    let page_sql = format!(
        "SELECT ordinal, kind, reason, feed_id, feed_name, rule, remaining_scope,
                narrowing_exception, narrowing_feed_id, narrowing_feed_name, affected_subdomains
         FROM suricata_coverage
         WHERE {where_sql} AND ordinal > ?
         ORDER BY ordinal ASC
         LIMIT ?"
    );
    let mut page_params = filter_params;
    page_params.push(after_ordinal.into());
    page_params.push(i64::try_from(limit + 1).unwrap_or(i64::MAX).into());

    let mut st = c.prepare(&page_sql)?;
    let mut rows = st.query(rusqlite::params_from_iter(page_params.iter()))?;
    let mut items = Vec::with_capacity(limit + 1);
    while let Some(r) = rows.next()? {
        items.push(SuricataCoverageItem {
            id: r.get(0)?,
            kind: r.get(1)?,
            reason: r.get(2)?,
            feed_id: r.get(3)?,
            feed_name: r.get(4)?,
            rule: r.get(5)?,
            remaining_scope: r.get(6)?,
            narrowing_exception: r.get(7)?,
            narrowing_feed_id: r.get(8)?,
            narrowing_feed_name: r.get(9)?,
            affected_subdomains: r.get(10)?,
        });
    }
    let has_more = items.len() > limit;
    if has_more {
        items.truncate(limit);
    }
    let next_cursor = if has_more {
        items.last().map(|it| it.id.to_string())
    } else {
        None
    };

    Ok(CoverageQueryResult::Found(Box::new(SuricataCoveragePage {
        bundle_id: bundle.to_string(),
        purpose,
        revision,
        head_id,
        written_at,
        totals,
        items,
        next_cursor,
    })))
}
