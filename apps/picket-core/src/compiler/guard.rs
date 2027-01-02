//! Compile-time guardrails and alerts (bundles.md §2 "Guardrails", "Broad blocks", "Broad
//! allows"; core.md §9). Nothing is held: each finding raises an alert when new.
//!
//! - **`broad_block`** (once per rule naming its feed, rule and line): a block of a whole TLD, a
//!   pattern matching most of the probe set, or an IP range of a public /8 or IPv6 /16 or more
//!   ([`picket_rules::compile::is_broad`]). Critical, except a manual feed's block restricted to a
//!   selected audience ([`picket_rules::compile::has_scoped_audience`]: a positive `$client` or
//!   `$ctag` alternative and no `$client` range wider than 16 addresses), a warning: a deliberate
//!   parental or device rule stays visible without taking the critical tier
//!   ([`broad_block_severity`]). Exclusion-only selectors, broad source ranges, `$dnstype` or
//!   `$denyallow` alone, and every downloaded feed's broad block (even under `client_rules: keep`)
//!   stay critical. **`broad_allow`** (critical) the same breadth for an exception in a block
//!   bundle, or any rule of an allow bundle, from a downloaded feed. Both resolve when the rule
//!   leaves the bundle. An open finding whose severity the policy now puts elsewhere (an older
//!   release's, or a re-evaluation) is reclassified in place at the next commit: one alert, its
//!   count and history kept, the change noted in its history.
//! - **Cancelled rules** raise none of the above: a rule a `$badfilter` removes for every query, or
//!   that its own feed's exceptions cancel whole, isn't in force ([`in_force`]). Its alert resolves
//!   when the cancellation enters, and is raised, reopened if need be, when the last one leaves.
//!   [`super::broad`] shows an operator the same rules before an edit makes them effective.
//! - **`bundle_guardrail`** for public suffixes (#49): one per (bundle, feed) whose rules block a
//!   public suffix below the top level (private-section wildcards excluded), keyed
//!   `bundle_guardrail:{bundle}:public_suffix:{feed}` whatever the suffixes are. The affected rules
//!   are kept in `bundle_psl_hits` (added as builds read them, removed when their rule leaves the
//!   bundle), and the alert shows the distinct suffix count, the rule count and the first
//!   [`PSL_PREVIEW`] suffixes; `GET bundles/{id}/public-suffixes` lists them all. It is raised
//!   with the first affected suffix, its summary follows the set while open, and it resolves when
//!   the set empties (the feed leaving the bundle, or the bundle's deletion, included), clearing
//!   any hand resolution so it can no longer be reopened. Once resolved by hand it stays resolved
//!   while the set is unchanged or shrinks, and reopens when a suffix the alert hasn't shown enters
//!   (one that left and came back included), recording which.
//! - **`bundle_guardrail`** for cross-feed cancellations (#1345): one per (bundle, feed) whose
//!   `@@` / `$badfilter` rules cancel rules of other feeds of the bundle, keyed
//!   `bundle_guardrail:{bundle}:cross_feed_cancellation:{feed}`. Each build finds the
//!   `@@…$dnsrewrite` rules that do anew, among all of the bundle's rewrites
//!   ([`rewrite_cancellations`]). In a block bundle only these do: its other exceptions and its `$badfilter` rules act on
//!   their own feed alone, and there the scan lists, with an alert of its own
//!   (`unsupported_exception:{feed}`), the exceptions that leave a block of their feed whole because
//!   no compiled block can carry them ([`picket_rules::exclusion::carries`]). Each such rule is kept in
//!   `bundle_cancellers` with what it was found to cancel ("at least" that when the scan's
//!   candidates were cut), or as "may cancel" when the bounded scan couldn't prove it
//!   ([`picket_rules::badfilter::cross_feed_cancellations_within`]). An exception that the
//!   scan of a block bundle takes depends on its own feed alone, so an incremental build scans the
//!   feeds that changed, as a fresh one would, and what it finds replaces their rows ([`Coverage::Feeds`]). The alert shows how many
//!   rules cancel, how many rules they cancel and the first [`CANCEL_PREVIEW`] of them;
//!   `GET bundles/{id}/cancellations` lists them all. A scan of the whole bundle that checked
//!   everything replaces the rows; any other scan only adds and updates them, so what it didn't
//!   check never reads as gone. A row goes when its rule leaves the bundle. The alert follows its
//!   rows while open and resolves when they empty; resolved by hand, it stays resolved until a
//!   rule it hasn't shown enters.
//! - **`bundle_guardrail`**, each when new: a cross-feed scan that left something unchecked
//!   (`cancel_scan_incomplete`, with its reasons); more than 10k patterns or host-IP mappings;
//!   patterns past the reference's budget or too large to build; rules whose `$denyallow`
//!   entities didn't fit the cap; a shard that can't split; exceptions left out. Each resolves when
//!   its condition clears. Its text follows the builds while it is open, but for
//!   `cancel_scan_incomplete`: a scan of the changed feeds alone knows only its own gaps.
//!
//! Checks run on the entries a build reads as changed (all of them in a fresh or full build), with
//! cheap filters first so a 10M-entry feed costs little: a key is a public-suffix candidate only
//! when its name is listed in the PSL (or under one of its wildcards).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::{Arc, OnceLock};

use anyhow::Result;
use picket_rules::badfilter::{
    BadfilterEffect, CANCELLATION_SAMPLE, CrossFeedReport, DEFAULT_OWN_NAMES, ScanLimits, cancels,
    cross_feed_cancellations_within, is_pattern_exception, keyed_equivalent_key, left_out_exceptions_within,
    meets_ip_ranges, rewrite_cancellations_within, spelled_key,
};
use picket_rules::compile::{has_scoped_audience, is_broad, public_suffix_below_tld_section};
use picket_rules::exclusion::{Reach, Unsupported, unsupported_cause};
use picket_rules::name::reverse_dotted;
use picket_rules::rule::Suppressor;
use picket_rules::{Flags, Kind, Rule, RuleType};
use rusqlite::OptionalExtension;
use serde_json::{Value, json};

use super::BuildCx;
use super::build::Ctx;
use super::keyset::{BuildKeys, ChangedPage};
use super::source::{KeyCursor, LocalByFeed, OrderKey, Row, View, badfilter_effects, domain_key};
use super::spec::{Member, Runs, Spec, isolates_feeds};
use crate::alerts::{Changes, RaiseSpec, Severity, names};
use crate::config::model::BundlePurpose;
use crate::entries::seg::OrderedEntries;
use crate::entries::{Entry, EntrySource, HEAD, Ident, Special};

/// Findings kept per build (README §2 Bounded); past it they are counted.
pub const MAX_FINDINGS: usize = 1000;
/// Cancellers the cross-feed scan takes; past it the scan is skipped and a warning says so.
pub const MAX_CANCELLERS: usize = 20_000;
/// Rules the cross-feed scan reads besides the cancellers.
pub const MAX_RELATED: usize = 200_000;
/// Descendants read per keyed canceller with a subdomain flag.
pub const BELOW_PER_CANCELLER: usize = 1000;
/// Keys (or keyed blocks, sweeping every key) one step of the key sweep reads, at most: a page
/// that doesn't fit [`SCAN_WORK_PER_STEP`] is read again at half the size, down to
/// [`SWEEP_KEYS_MIN`].
pub const SWEEP_KEYS_PER_STEP: usize = 10_000;
/// The fewest keys a sweep step reads.
pub const SWEEP_KEYS_MIN: usize = 64;
/// The scan's work cap for the whole bundle. The 114 public lists of
/// `docs/benchmarks/feed-local-exceptions.md` need 0.2 billion.
pub const SCAN_WORK: u64 = 3_500_000_000;
/// The scan's work in one heavy step (core.md §3: bounded steps; about a second of CPU).
pub const SCAN_WORK_PER_STEP: u64 = 50_000_000;
/// Block patterns the first step takes that meets the exceptions with them. Later ones take more or
/// fewer, by what they cost.
pub const PATTERNS_PER_STEP: usize = 128;
/// Cancellers one step scans.
pub const CANCELLERS_PER_STEP: usize = 1000;
/// Patterns or host-IP mappings past which a bundle warns (bundles.md §2).
pub const MANY: usize = 10_000;

/// A rule's identity (what makes two lines of a feed the same entry), carried in per-rule alerts
/// so the stale pass can tell whether it left the bundle.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Identity {
    pub feed: String,
    pub rule_type: String,
    pub kind: String,
    pub key: String,
    pub flags: u16,
    pub value_json: String,
}

impl Identity {
    fn of(feed: &str, rule_type: &str, kind: &str, key: &str, flags: u16, value_json: &str) -> Identity {
        Identity {
            feed: feed.into(),
            rule_type: rule_type.into(),
            kind: kind.into(),
            key: key.into(),
            flags,
            value_json: value_json.into(),
        }
    }

    pub(crate) fn from_row(r: &Row) -> Identity {
        Identity::of(
            &r.feed,
            r.order.rule_type,
            r.order.kind,
            &r.order.key,
            r.order.flags,
            &r.order.value_json,
        )
    }

    /// The rule itself.
    pub(crate) fn rule(&self) -> Option<Rule> {
        Rule::from_stored(
            &self.rule_type,
            &self.kind,
            &self.key,
            self.flags,
            &self.value_json,
        )
        .ok()
    }

    /// The identity as the entry source looks it up in the feed.
    pub fn ident(&self) -> Ident<'_> {
        Ident {
            rule_type: &self.rule_type,
            kind: &self.kind,
            key: &self.key,
            flags: self.flags,
            value_json: &self.value_json,
        }
    }

    /// A short stable id for dedupe keys.
    pub fn short(&self) -> String {
        let s = serde_json::to_string(self).unwrap_or_default();
        picket_api::ids::object_id(s.as_bytes())[..16].to_string()
    }
}

/// The longest pattern an alert's details carry: escaped, it still fits beside the rest.
const MAX_PLACE_KEY: usize = 16 * 1024;

/// Where to find the rule of a per-rule alert, as its details carry it. The rule's conditions and a long pattern can
/// take more bytes than the details may have. The alert's dedupe key tells the rule ([`rule_key`]).
#[derive(serde::Serialize, serde::Deserialize)]
struct Place {
    feed: String,
    /// `None`: a pattern longer than [`MAX_PLACE_KEY`].
    key: Option<String>,
}

impl Place {
    fn of(i: &Identity) -> Place {
        Place {
            feed: i.feed.clone(),
            key: (i.key.len() <= MAX_PLACE_KEY).then(|| i.key.clone()),
        }
    }

    /// The rule `is` tells, when the feed lists it at the run the build read it at. A read that fails is an
    /// error, not a rule that left.
    fn listed(
        &self,
        src: &impl EntrySource,
        runs: &Runs,
        is: impl Fn(&Identity) -> bool,
    ) -> Result<Option<Identity>> {
        let at = (self.feed.as_str(), read_at(runs, &self.feed));
        let mut found = None;
        let mut look = |e: Entry| {
            if self.key.is_none() && e.key.len() <= MAX_PLACE_KEY {
                return ControlFlow::Continue(());
            }
            let i = Identity::of(
                &e.feed,
                e.rule_type.as_str(),
                e.kind.as_str(),
                &e.key,
                e.flags,
                &e.value_json,
            );
            if is(&i) {
                found = Some(i);
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        };
        match &self.key {
            Some(key) => src.at_key(&[at], key, false, &mut |_, e| look(e))?,
            None => src.special(at, Special::Patterns, &mut look)?,
        }
        Ok(found)
    }
}

/// The dedupe key of the `kind` alert on rule `i` in `bundle`.
fn rule_key(kind: &str, bundle: &str, i: &Identity) -> String {
    format!("{kind}:{bundle}:{}", i.short())
}

/// One per-rule finding: raised at commit unless its alert is open, or was resolved by hand while the
/// rule stays in force.
#[derive(Clone, Debug)]
pub struct Finding {
    pub kind: &'static str,
    pub severity: Severity,
    pub dedupe_key: String,
    pub title: String,
    pub identity: Identity,
    pub detail: Value,
}

/// A rule blocking a public suffix below the top level (#49): kept in `bundle_psl_hits` at
/// commit, behind its (bundle, feed, section) grouped alert.
#[derive(Clone, Debug)]
pub struct PslHit {
    pub suffix: String,
    /// `true` for ICANN public suffixes (Warning), `false` for PSL private-section suffixes (Info).
    pub icann: bool,
    pub identity: Identity,
}

/// Suffixes a grouped public-suffix warning previews (the full list: the API).
pub const PSL_PREVIEW: usize = 10;

/// The most rules on public suffixes that a bundle keeps for a feed in each section, more than the public
/// suffix list has suffixes. Under its wildcards (`*.ck`) every name is one, so a list can have any number.
/// The warning then says that there may be more, and the bundle's next build reads all rules again
/// ([`psl_full`]): one that was left out may stay when others go.
const MAX_PSL_HITS: usize = 20_000;

/// True when `bundle` keeps [`MAX_PSL_HITS`] rules of a feed and section.
pub(super) fn psl_full(c: &rusqlite::Connection, bundle: &str) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM bundle_psl_hits WHERE bundle_id = ?1
                        GROUP BY feed_id, icann HAVING count(*) >= ?2)",
        rusqlite::params![bundle, i64::try_from(MAX_PSL_HITS).unwrap_or(i64::MAX)],
        |r| r.get(0),
    )
}

/// The grouped ICANN public-suffix warning of `feed` in `bundle` (#49).
pub fn psl_key(bundle: &str, feed: &str) -> String {
    format!("bundle_guardrail:{bundle}:public_suffix:{feed}")
}

/// The grouped PSL private-section public-suffix info alert of `feed` in `bundle`.
pub fn psl_private_key(bundle: &str, feed: &str) -> String {
    format!("bundle_guardrail:{bundle}:public_suffix_private:{feed}")
}

/// Cancelling rules a grouped cross-feed cancellation warning previews (the full list: the API).
pub const CANCEL_PREVIEW: usize = 5;

/// Bytes of a rule's text that a warning or a scan's sample keeps: a line can be 64 KiB long.
pub(crate) const PREVIEW_RULE_BYTES: usize = 512;
/// The length a refused build's message gives each of [`left_out_sample`]'s rules: the message has
/// 1,000 bytes for all of it.
const LEFT_OUT_RULE_BYTES: usize = 80;

/// The grouped cross-feed cancellation warning of `feed`'s rules in `bundle` (#1345).
pub fn cancel_key(bundle: &str, feed: &str) -> String {
    format!("bundle_guardrail:{bundle}:cross_feed_cancellation:{feed}")
}

/// The grouped warning of `feed`'s exceptions that block bundle `bundle` can't carry.
pub fn unsupported_key(bundle: &str, feed: &str) -> String {
    format!("bundle_guardrail:{bundle}:unsupported_exception:{feed}")
}

/// The limits of a scan with this much work that takes no step for own names: its blocks all have one, or
/// it is taken again ([`Page::own_names`]).
fn within(work: u64) -> ScanLimits {
    ScanLimits {
        work,
        own_names: 0,
        ..ScanLimits::default()
    }
}

/// The scan of a bundle's exceptions: in one that isolates its feeds, for those left out within
/// their feed; else for cancellations across feeds.
fn scan(isolated: bool, rules: &[Rule], feeds: &[&str], limits: ScanLimits) -> CrossFeedReport {
    if isolated {
        left_out_exceptions_within(rules, feeds, limits)
    } else {
        cross_feed_cancellations_within(rules, feeds, limits)
    }
}

/// How much of the bundle a build's cross-feed scan covered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Coverage {
    /// No scan: nothing a cancellation depends on changed, so the stored rows stand as they are.
    #[default]
    Unchanged,
    /// A scan that left something unchecked or met only the changed keys: a stored row it didn't
    /// check stays, its count no longer exact.
    Partial,
    /// Every exception of these feeds of a block bundle, those it couldn't check in full reported
    /// as such: their stored rows it didn't find go, and those of the other feeds stand as they are.
    Feeds(BTreeSet<String>),
    /// The whole bundle with everything checked (or nothing that could cancel, or a block bundle,
    /// as for [`Coverage::Feeds`]): the stored rows it didn't find go.
    Whole,
}

/// What a build found; applied in its commit.
#[derive(Clone, Debug, Default)]
pub struct Findings {
    pub items: Vec<Finding>,
    pub dropped: u64,
    /// Public-suffix blocks the build read, at most [`MAX_PSL_HITS`] of each feed and section: each is one
    /// stored row behind its feed's grouped warnings.
    pub psl: Vec<PslHit>,
    /// Those `psl` has of each feed and section (ICANN: true), by [`Identity::short`].
    psl_of: HashMap<(String, bool), HashSet<String>>,
    /// The cancelling rules the cross-feed scan found (or couldn't check), at most
    /// [`MAX_CANCELLERS`]: each is one stored row behind its feed's grouped warning.
    pub cancellers: Vec<Found>,
    /// The `@@…$dnsrewrite` rules that cancel rewrites of other feeds, all of them
    /// in every build ([`rewrite_cancellations`]).
    pub rewrite_cancellers: Vec<Found>,
    /// Cancelling rules the scan checked against every rule they can cancel and found
    /// cancelling nothing: their rows go, whether or not the scan was complete.
    pub cleared: Vec<Identity>,
    /// Exception patterns that met only the changed keys and found nothing there while rules of
    /// other feeds left the bundle: what a listed one counted may have left, so it reads unproven.
    pub unproven: Vec<Identity>,
    /// How much of the bundle the scan covered.
    pub cancel_coverage: Coverage,
    /// Aggregate conditions: dedupe key → the alert to raise (`None`: resolve).
    pub conditions: BTreeMap<String, Option<RaiseSpec>>,
    /// The major sites each feed blocks ([`super::major`]).
    pub major_sites: super::major::Found,
}

impl Findings {
    fn push(&mut self, f: Finding) {
        if self.items.len() >= MAX_FINDINGS {
            self.dropped += 1;
        } else if !self.items.iter().any(|x| x.dedupe_key == f.dedupe_key) {
            self.items.push(f);
        }
    }

    /// Adds the cancellers the scan is done with, but for the keys of an incremental build's sweep.
    fn finish(&mut self, done: Vec<Pending>) {
        for p in done {
            let ident = Identity::from_row(&p.row);
            match p.into_found(true) {
                Some(f) => self.cancellers.push(f),
                None => self.cleared.push(ident),
            }
        }
    }

    fn push_psl(&mut self, p: PslHit) {
        let of = self.psl_of.entry((p.identity.feed.clone(), p.icann)).or_default();
        if of.len() < MAX_PSL_HITS && of.insert(p.identity.short()) {
            self.psl.push(p);
        }
    }

    /// Adds what a build found in force.
    pub fn take(&mut self, hits: impl IntoIterator<Item = Hit>) {
        for h in hits {
            h.broad.into_iter().for_each(|f| self.push(f));
            h.psl.into_iter().for_each(|p| self.push_psl(p));
        }
    }

    /// Adds the rules `found` has.
    pub(super) fn add(&mut self, found: Findings) {
        self.dropped = self.dropped.saturating_add(found.dropped);
        found.items.into_iter().for_each(|f| self.push(f));
        found.psl.into_iter().for_each(|p| self.push_psl(p));
    }

    /// Sets an aggregate condition for `bundle`: raised when `spec` is `Some`, resolved when not.
    pub fn condition(&mut self, key: String, spec: Option<RaiseSpec>) {
        self.conditions.insert(key, spec);
    }
}

/// Names the PSL lists explicitly, and the parents of its wildcard rules.
pub(super) fn public_suffix_names() -> &'static (HashSet<String>, HashSet<String>) {
    static SETS: OnceLock<(HashSet<String>, HashSet<String>)> = OnceLock::new();
    SETS.get_or_init(|| {
        let mut names = HashSet::new();
        let mut wild = HashSet::new();
        for r in crate::psl::rules_list().rules() {
            if let Some(p) = r.rule.strip_prefix("*.") {
                wild.insert(p.to_string());
            } else if !r.rule.starts_with('!') {
                names.insert(r.rule.clone());
            }
        }
        (names, wild)
    })
}

fn is_public_suffix_candidate(dotted: &str) -> bool {
    let (names, wild) = public_suffix_names();
    names.contains(dotted)
        || wild.contains(dotted)
        || dotted.split_once('.').is_some_and(|(_, p)| wild.contains(p))
}

/// Why a block is worth an operator's look.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Breadth {
    /// A top-level domain, a pattern matching most names, or a very large address range.
    Broad,
    /// A public suffix such as `co.uk`.
    PublicSuffix,
    /// A suffix a provider gives out names under, such as `github.io`.
    PrivateSuffix,
}

/// True when a rule of this kind, key and flags may be broad or block a public suffix (`blocks`:
/// it isn't an allow), told without building it.
pub(super) fn may_be_broad(kind: Kind, key: &str, f: Flags, blocks: bool) -> bool {
    match kind {
        Kind::Name => {
            let tld = !key.contains('.') && f.intersects(Flags::ALL_SUBS);
            let psl = blocks
                && f.intersects(Flags::ALL_BLOCK)
                && f.intersects(Flags::ALL_SUBS)
                && key.contains('.')
                && is_public_suffix_candidate(&reverse_dotted(key));
            tld || psl
        }
        Kind::Pattern | Kind::Regex | Kind::IpLiteral | Kind::IpRange => true,
        _ => false,
    }
}

/// The section of the public suffix below the top level `rule` blocks, if it does (ICANN: true). The
/// parent of an ICANN wildcard counts: `||sch.uk^` blocks all that `*.sch.uk` lists.
fn blocked_suffix(rule: &Rule) -> Option<bool> {
    public_suffix_below_tld_section(rule, |n| {
        let list = crate::psl::rules_list();
        if list.is_icann_wildcard_parent(n.as_str()) {
            return Some(true);
        }
        list.public_suffix_section(n.as_str())
    })
}

/// The [`Breadth`] of a block bundle's rule; `None` for a narrow one, an exception or a
/// `$badfilter`.
pub(super) fn breadth(rule: &Rule) -> Option<Breadth> {
    if rule.is_exception() || rule.is_badfilter() || !may_be_broad(rule.kind, &rule.key, rule.flags, true) {
        return None;
    }
    if is_broad(rule) {
        return Some(Breadth::Broad);
    }
    blocked_suffix(rule).map(|icann| {
        if icann {
            Breadth::PublicSuffix
        } else {
            Breadth::PrivateSuffix
        }
    })
}

/// True when the exceptions `local` holds of a block's feed leave nothing of it.
pub(super) fn exempted(local: Option<&LocalByFeed>, feed: &str, rule: &Rule) -> bool {
    let Some(exceptions) = local.and_then(|l| l.get(feed)) else {
        return false;
    };
    !rule.is_exception()
        && !rule.is_badfilter()
        && domain_key(rule).is_some_and(|key| exceptions.apply(rule, &key, None).is_none())
}

/// The rules the bundle doesn't apply: those `$badfilter` removes for every query, resolved once
/// per key as they are asked for, the blocks their feed's exceptions cancel whole, and the ignored ones.
struct Cancelled<'v, 'a> {
    view: &'v View<'a>,
    /// [`super::compile::BundleWide::local`].
    local: Option<&'v LocalByFeed>,
    /// By stored key and, where feeds are isolated, feed.
    removed: HashMap<(String, Option<String>), HashSet<Identity>>,
}

impl<'v, 'a> Cancelled<'v, 'a> {
    fn new(view: &'v View<'a>, local: Option<&'v LocalByFeed>) -> Self {
        Cancelled {
            view,
            local,
            removed: HashMap::new(),
        }
    }

    fn has(&mut self, c: &rusqlite::Connection, ident: &Identity) -> Result<bool> {
        if ident.rule().is_some_and(|r| self.view.ignores(&ident.feed, &r)) {
            return Ok(true);
        }
        if self.local.is_some_and(|l| l.get(&ident.feed).is_some())
            && ident
                .rule()
                .is_some_and(|r| exempted(self.local, &ident.feed, &r))
        {
            return Ok(true);
        }
        let isolated = self.view.spec.isolates_feeds();
        let at = (ident.key.clone(), isolated.then(|| ident.feed.clone()));
        if let Some(removed) = self.removed.get(&at) {
            return Ok(removed.contains(ident));
        }
        let mut bad = 0u64;
        let rows = self.view.stored_at(c, &at.0, at.1.as_deref(), &mut bad)?;
        let effects = badfilter_effects(isolated, &rows);
        let removed: HashSet<Identity> = rows
            .iter()
            .zip(effects)
            .filter(|(_, e)| matches!(e, BadfilterEffect::Removed { .. }))
            .map(|(r, _)| Identity::from_row(r))
            .collect();
        let has = removed.contains(ident);
        self.removed.insert(at, removed);
        Ok(has)
    }
}

/// The hits among `hits` that are in force, and those of the rules in force again because the
/// `$badfilter` rules `lifted` left `feed`, of the feeds the cancellations reached. A `$badfilter`
/// with conditions kept no rule out of force.
pub(super) fn in_force(
    c: &rusqlite::Connection,
    view: &View<'_>,
    local: Option<&LocalByFeed>,
    feed: &str,
    lifted: &[Rule],
    mut hits: Vec<Hit>,
) -> Result<Vec<Hit>> {
    let mut by_key: BTreeMap<&str, Vec<&Rule>> = BTreeMap::new();
    for b in lifted {
        if Suppressor::of(b).is_unconditional()
            && may_be_broad(b.key_kind(), &b.key, b.flags, !b.is_exception())
        {
            by_key.entry(&b.key).or_default().push(b);
        }
    }
    let mut bad = 0u64;
    let only = view.spec.isolates_feeds().then_some(feed);
    for (key, lifted) in by_key {
        for r in view.stored_at(c, key, only, &mut bad)? {
            if let Some(m) = view.spec.member(&r.feed)
                && lifted.iter().any(|b| cancels(b, &r.rule))
            {
                let o = &r.order;
                let rt = r.rule.rule_type;
                hits.extend(check_entry(
                    view.spec,
                    m,
                    rt,
                    o.kind,
                    &o.key,
                    o.flags,
                    &o.value_json,
                ));
            }
        }
    }
    let mut cancelled = Cancelled::new(view, local);
    let mut out = Vec::with_capacity(hits.len());
    for h in hits {
        if !cancelled.has(c, &h.identity)? {
            out.push(h);
        }
    }
    Ok(out)
}

/// What member `m`'s blocks give that are in force again because its exceptions no longer cancel
/// them ([`super::broad::lifted`]).
pub(super) fn lifted_by_exceptions(
    c: &rusqlite::Connection,
    entries: &crate::entries::Entries,
    spec: &Spec,
    m: &Member,
    runs: (&Runs, &Runs),
) -> Result<Findings> {
    let mut found = Findings::default();
    super::broad::lifted(c, entries, spec, m, runs, &mut |r| {
        let o = &r.order;
        found.take(check_entry(
            spec,
            m,
            r.rule.rule_type,
            o.kind,
            &o.key,
            o.flags,
            &o.value_json,
        ));
    })?;
    Ok(found)
}

/// A broad rule or a blocked public suffix [`check_entry`] found.
pub struct Hit {
    identity: Identity,
    broad: Option<Finding>,
    psl: Option<PslHit>,
}

/// Checks one entry a build reads as added, or in force again ([`in_force`]).
pub fn check_entry(
    spec: &Spec,
    m: &Member,
    rt: RuleType,
    kind: &str,
    key: &str,
    flags: u16,
    value_json: &str,
) -> Option<Hit> {
    let f = Flags(flags);
    let broad = broad_kind(spec.purpose, m, f)?;
    let is_allow = broad == "broad_allow";
    // Cheap filters before building the rule.
    if !Kind::parse(kind).is_some_and(|k| may_be_broad(k, key, f, !is_allow)) {
        return None;
    }
    let rule = Rule::from_stored(rt.as_str(), kind, key, flags, value_json).ok()?;
    let identity = Identity::of(&m.feed, rt.as_str(), kind, key, flags, value_json);
    let broad = is_broad(&rule).then(|| {
        let (kind, severity) = if is_allow {
            ("broad_allow", Severity::Critical)
        } else {
            ("broad_block", broad_block_severity(&rule, m.downloaded))
        };
        let (title, detail) = broad_text(kind, severity, &spec.id, &m.feed);
        Finding {
            kind,
            severity,
            dedupe_key: rule_key(kind, &spec.id, &identity),
            title,
            identity: identity.clone(),
            detail,
        }
    });
    let psl = (!is_allow)
        .then(|| blocked_suffix(&rule).zip(rule.name()))
        .flatten()
        .map(|(icann, name)| PslHit {
            suffix: name.as_str().to_string(),
            icann,
            identity: identity.clone(),
        });
    (broad.is_some() || psl.is_some()).then_some(Hit { identity, broad, psl })
}

/// The broad finding a rule with `flags` from member `m` raises, when it is broad, in a bundle
/// of `purpose`: `broad_allow` for an exception in a block bundle or any rule of an allow bundle,
/// from a downloaded feed only; `broad_block` for a block bundle's other rules. `None`: neither.
fn broad_kind(purpose: BundlePurpose, m: &Member, flags: Flags) -> Option<&'static str> {
    if !matches!(purpose, BundlePurpose::Block | BundlePurpose::Allow) {
        return None;
    }
    if purpose == BundlePurpose::Allow || flags.intersects(Flags::ALL_ALLOW) {
        m.downloaded.then_some("broad_allow")
    } else {
        Some("broad_block")
    }
}

/// A broad block's severity (#67): a warning for a manual feed's rule restricted to a selected
/// audience ([`has_scoped_audience`]), critical otherwise (an unscoped rule, exclusion-only
/// selectors, a broad source range, and every downloaded feed's rule, whatever its feed policy
/// keeps). Breadth itself is [`is_broad`]'s, shared with `broad_allow`.
pub fn broad_block_severity(rule: &Rule, downloaded: bool) -> Severity {
    if !downloaded && has_scoped_audience(rule) {
        Severity::Warning
    } else {
        Severity::Critical
    }
}

/// A broad finding's title and extra detail: a scoped warning says the breadth concerns the
/// audience its `$client` / `$ctag` conditions select.
fn broad_text(kind: &str, severity: Severity, bundle: &str, feed: &str) -> (String, Value) {
    let (bundle, feed) = (names::bundle(bundle), names::feed(feed));
    match (kind, severity) {
        ("broad_allow", _) => (
            format!("A broad allow in bundle {bundle} from feed {feed}"),
            json!({}),
        ),
        (_, Severity::Critical) => (
            format!("A broad block in bundle {bundle} from feed {feed}"),
            // `note: null` drops a scoped warning's note on a reclassification.
            json!({"scope": "everyone", "note": null}),
        ),
        _ => (
            format!("A broad block for a selected audience in bundle {bundle} from feed {feed}"),
            json!({
                "scope": "selected_audience",
                "note": "The rule blocks broadly for the clients its $client / $ctag conditions select; a name or tag can stand for many devices.",
            }),
        ),
    }
}

/// What the cross-feed scan couldn't check, by reason (the incomplete-scan warning's `reasons`).
pub mod gap {
    /// A chunk's related rules passed [`super::MAX_RELATED`].
    pub const RELATED: &str = "related_cap";
    /// A keyed exception with a subdomain flag has more than [`super::BELOW_PER_CANCELLER`] keys
    /// below it.
    pub const BELOW: &str = "below_cap";
    /// More patterns than the scan reads.
    pub const PATTERNS: &str = "patterns_cap";
    /// More IP rules than the scan reads.
    pub const IPS: &str = "ip_cap";
    /// The scan's work budget ran out.
    pub const WORK: &str = "work";
    /// More `$badfilter` rules than the scan reads: it takes blocks they remove for blocks in force.
    pub const BADFILTERS: &str = "badfilter_cap";

    /// The reason in words (the warning's title).
    pub fn describe(reason: &str) -> String {
        match reason {
            RELATED => format!("more than {} related rules", super::MAX_RELATED),
            BELOW => format!(
                "more than {} keys below a subdomain-wide exception",
                super::BELOW_PER_CANCELLER
            ),
            PATTERNS => "more patterns than the scan reads".into(),
            IPS => "more IP rules than the scan reads".into(),
            WORK => "the scan's work budget ran out".into(),
            BADFILTERS => format!(
                "more than {} $badfilter rules, so what they remove may be reported too",
                super::MAX_CANCELLERS
            ),
            other => other.into(),
        }
    }
}

/// The incomplete-scan warning of `bundle`.
pub fn incomplete_key(bundle: &str) -> String {
    format!("bundle_guardrail:{bundle}:cancel_scan_incomplete")
}

/// The cross-feed scan of a build in progress: the bundle's cancellers (exceptions and
/// `$badfilter` rules), scanned a chunk per step, then the exceptions against the block patterns and
/// the exception patterns against the keys, a page per step, and the work left of the scan's total
/// budget.
pub struct CancelScan {
    cancellers: Vec<Row>,
    next: usize,
    work_left: u64,
    /// The steps left of [`ScanLimits::own_names`], which all pages share.
    own_names_left: u64,
    /// The exceptions of the chunks scanned: what they were found to cancel so far, completed by the
    /// block patterns and, for an exception pattern ([`is_pattern_exception`]), the key sweep.
    pending: Vec<Pending>,
    /// The next page of block patterns and exceptions; `None`: every pattern was met.
    pages: Option<Page>,
    /// The key sweep, once the block patterns are done.
    sweep: Option<Sweep>,
    /// The sweep reads every keyed block of the bundle, not only the changed keys: an exception
    /// pattern was added in an incremental build, or the scan before it was skipped (the keys
    /// they may cancel needn't have changed). Always so in a block bundle, where it reads only the
    /// feeds with exception patterns.
    all_keys: bool,
    /// The feeds of a block bundle whose exceptions the scan takes; `None`: every feed.
    feeds: Option<BTreeSet<String>>,
    /// The bundle as the scan reads it: of a block bundle, whose exceptions meet the rules of their
    /// own feed alone, only the members with some.
    spec: Spec,
    /// The keys the scan meets cover the whole bundle (fresh and full builds; an incremental
    /// build sweeping every key, or without exception patterns): a complete scan then resolves
    /// the incomplete-scan warning, where one covering only the changed keys leaves it standing.
    covers_all: bool,
    /// What the scan couldn't check ([`gap`]).
    gaps: BTreeSet<&'static str>,
    /// A step met blocks without the `$badfilter` rules ([`gap::BADFILTERS`]).
    badfilters_unread: bool,
    /// Persistent ordered reader reused across chunk scans and `SweepAt::Changed` steps.
    ordered: Option<OrderedEntries>,
    /// Bundle patterns loaded once per scan (`None` = not loaded yet; `Some(None)` = over
    /// [`View::pattern_cap`]; `Some(Some(pats))` = loaded).
    patterns: Option<Option<Arc<Vec<Row>>>>,
    /// Bundle IP rules loaded once per scan when a canceller that meets them or an exception
    /// pattern is encountered (`None` = not loaded yet; `Some(None)` = over `MAX_RELATED` cap;
    /// `Some(Some(ips))` = loaded).
    ip_rules: Option<Option<Arc<Vec<Row>>>>,
}

/// What a step found one exception to cancel: how many rules, whether at an own name, and
/// the first of them.
type Hits = (u64, bool, Vec<String>);

/// A canceller while the scan runs.
#[derive(Clone, Debug)]
struct Pending {
    row: Row,
    count: u64,
    /// Every rule it may cancel was checked so far (among the keys the sweep reads).
    complete: bool,
    /// [`Found::cut`].
    cut: bool,
    /// [`picket_rules::badfilter::CancellerReport::own_name`].
    own_name: bool,
    sample: Vec<String>,
    /// A keyed block at the name it spells out or above it, for a sweep that stops before that key.
    own_key: Option<String>,
}

impl Pending {
    fn asked(&self) -> Asked {
        Asked {
            rule: self.row.rule.clone(),
            feed: self.row.feed.clone(),
            full: self.sample.len() >= CANCELLATION_SAMPLE,
            own_name: self.own_name,
        }
    }

    /// The scan stopped before it met every rule it may cancel.
    fn cut(&mut self) {
        self.complete = false;
        self.cut = true;
    }

    /// Adds what a page found. The samples come out as from one page of all blocks: the first met at an
    /// own name, then the others as they were met.
    fn add(&mut self, (count, own_name, mut sample): Hits) {
        self.count = self.count.saturating_add(count);
        if own_name && !self.own_name && !sample.is_empty() {
            self.sample.insert(0, sample.remove(0));
        }
        self.sample.append(&mut sample);
        self.sample.truncate(CANCELLATION_SAMPLE);
        self.own_name |= own_name;
    }

    /// What the scan reports for it: nothing when it was found to cancel nothing in a complete
    /// scan. Its count is exact only when the sweep read every key (`whole`): a sweep of the
    /// changed keys finds what they add, so its count is a lower bound.
    fn into_found(mut self, whole: bool) -> Option<Found> {
        // A sweep that stopped early may not have met it; one that did set `own_name`.
        if !self.complete
            && !self.own_name
            && let Some(block) = self.own_key.take()
        {
            self.add((1, true, vec![block]));
        }
        if self.count == 0 && self.complete {
            return None;
        }
        Some(Found {
            ident: Identity::from_row(&self.row),
            count: self.count,
            proven: self.count > 0,
            exhaustive: self.complete && whole,
            cut: self.cut,
            merge: false,
            own_name: self.own_name,
            sample: self.sample,
        })
    }
}

/// An exception as a page of blocks meets it.
struct Asked {
    rule: Rule,
    feed: String,
    /// It has the samples it reports.
    full: bool,
    own_name: bool,
}

/// Where the key sweep stands.
#[derive(Clone, Debug)]
enum SweepAt {
    /// The build's changed keys after this one: every key in a fresh or full build.
    Changed(String),
    /// Every keyed block: the member feed (index into the view's feeds), the rule type (index
    /// into [`SWEEP_TYPES`]) and the place in its keys (`None`: at their start).
    All {
        feed: usize,
        rule_type: usize,
        cursor: Option<KeyCursor>,
    },
}

/// The key sweep: where it stands and the keys (or rows) its next step reads.
#[derive(Clone, Debug)]
struct Sweep {
    at: SweepAt,
    page: usize,
}

/// The rule types whose keyed blocks the sweep of every key reads.
const SWEEP_TYPES: [RuleType; 2] = [RuleType::Dns, RuleType::Ip];

/// One step of the cross-feed guardrail: each `@@` / `$badfilter` rule that cancels rules of
/// another feed of the bundle is listed behind its feed's grouped warning. The first step reads
/// the cancellers; each later step scans [`CANCELLERS_PER_STEP`] of them against the rules they can
/// cancel by key (their keys, the keys above and, with a subdomain flag, below them, and the IP rules
/// when one is an IP rule). Then the exceptions meet the block patterns, a page of these per step:
/// preparing a pattern costs most of the work, however few exceptions meet it. An exception pattern can
/// cancel a keyed block at any key, so it meets every changed key too (every key in a fresh or full
/// build, or in an incremental build that added one) in a sweep of [`SWEEP_KEYS_PER_STEP`] keys a step.
/// In a block bundle it meets every key of its own feed, and an incremental build scans the exceptions
/// of the feeds that changed ([`Coverage::Feeds`]). A step stays within [`SCAN_WORK_PER_STEP`], out of
/// [`SCAN_WORK`] for the whole scan: a page that doesn't fit is taken again at half the size.
///
/// What the scan couldn't check is never shown as an absence: a canceller left unchecked is
/// reported as "may cancel", one whose candidates were cut as cancelling "at least" what was
/// found, and the bundle's `cancel_scan_incomplete` warning names the reasons ([`gap`]). It
/// resolves once a scan covering the whole bundle is complete. `Ok(true)` when done.
pub async fn cancellations_step(cx: &BuildCx, ctx: &mut Ctx) -> Result<bool> {
    let bundle = ctx.spec.id.clone();
    let skip_key = aggregate_key(&bundle, "cancel_scan");
    let Some(mut scan) = ctx.cancel.take() else {
        // The first step: what to scan.
        let isolated = ctx.spec.isolates_feeds();
        left_out_condition(ctx);
        if (ctx.spec.members.len() < 2 && !isolated) || !ctx.spec.compiles() {
            ctx.findings.condition(skip_key, None);
            ctx.findings.condition(incomplete_key(&bundle), None);
            ctx.findings.cancel_coverage = Coverage::Whole;
            return Ok(true);
        }
        // Nothing a cancellation depends on changed: the warnings stand as they are.
        let incremental = ctx.mode == super::build::Mode::Incremental;
        let unchanged = if isolated {
            ctx.touched.feeds.is_empty()
        } else {
            ctx.stats.changed_keys == 0 && !ctx.touched.pattern && !ctx.touched.ip
        };
        if incremental && unchanged {
            return Ok(true);
        }
        let (spec, runs) = (ctx.spec.clone(), ctx.runs.clone());
        let entries = cx.entries.clone();
        let b2 = bundle.clone();
        let (read, cut_feeds) = cx
            .db
            .read(move |c| {
                let view = View::new(&entries, &spec, &runs)?;
                let mut bad = 0u64;
                let cancellers = view.cancellers(c, MAX_CANCELLERS, &mut bad)?;
                let cut_feeds = c
                    .prepare_cached(
                        "SELECT DISTINCT feed_id FROM bundle_cancellers WHERE bundle_id = ?1 AND scan_cut = 1",
                    )?
                    .query_map([&b2], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()?;
                Ok::<_, anyhow::Error>((cancellers, cut_feeds))
            })
            .await?;
        let was_skipped = std::mem::replace(&mut ctx.state.exceptions_unscanned, read.is_err());
        match read {
            Err(n) => {
                // A skipped scan says so in its own warning.
                ctx.findings.cancel_coverage = Coverage::Partial;
                ctx.findings.condition(incomplete_key(&bundle), None);
                ctx.findings.condition(
                    skip_key.clone(),
                    Some(
                        RaiseSpec::new(
                            "bundle_guardrail",
                            Severity::Warning,
                            skip_key,
                            format!(
                                "Bundle {}: exceptions not checked (more than {n})",
                                names::bundle(&bundle)
                            ),
                            json!({"bundle": bundle, "warning": "cancel_scan_skipped", "limit": n}),
                        )
                        .bundle(bundle.clone()),
                    ),
                );
                return Ok(true);
            }
            Ok(mut cancellers) => {
                ctx.findings.condition(skip_key, None);
                // After a skipped scan every feed is due.
                let feeds =
                    (isolated && incremental && !was_skipped).then(|| std::mem::take(&mut ctx.touched.feeds));
                // What the scans before left unchecked in the other feeds stands.
                let rest_cut = feeds
                    .as_ref()
                    .is_some_and(|feeds| cut_feeds.iter().any(|f| !feeds.contains(f)));
                if let Some(feeds) = &feeds {
                    cancellers.retain(|r| feeds.contains(&r.feed));
                }
                if cancellers.is_empty() {
                    if !rest_cut {
                        ctx.findings.condition(incomplete_key(&bundle), None);
                    }
                    ctx.findings.cancel_coverage = feeds.map_or(Coverage::Whole, Coverage::Feeds);
                    return Ok(true);
                }
                // An exception pattern added, or a skipped scan before (no unchanged key was
                // met by its exception patterns): the keys they may cancel needn't have changed.
                let all_keys = isolated || incremental && (ctx.touched.pattern_exception || was_skipped);
                let any_pattern = cancellers.iter().any(|r| is_pattern_exception(&r.rule));
                // Sort cancellers deterministically by their primary lookup key (tie-broken by
                // bundle order) so chunks walk feed segments in ascending key order. When the scan
                // runs to completion every canceller is checked regardless of order; this ordering
                // only determines which subset runs before `cancel_scan_incomplete` (`gap::WORK` /
                // `gap::RELATED`) fires.
                let mut keyed_cancellers: Vec<(Option<String>, Row)> = cancellers
                    .into_iter()
                    .map(|r| {
                        let k = super::source::domain_key(&r.rule)
                            .or_else(|| keyed_equivalent_key(&r.rule).map(|(k, _)| k));
                        (k, r)
                    })
                    .collect();
                keyed_cancellers.sort_by(|(ka, a), (kb, b)| ka.cmp(kb).then_with(|| a.order.cmp(&b.order)));
                let cancellers: Vec<Row> = keyed_cancellers.into_iter().map(|(_, r)| r).collect();
                let mut spec = ctx.spec.clone();
                if isolated {
                    let with: HashSet<&str> = cancellers.iter().map(|r| r.feed.as_str()).collect();
                    spec.members.retain(|m| with.contains(m.feed.as_str()));
                }
                ctx.cancel = Some(CancelScan {
                    cancellers,
                    next: 0,
                    work_left: SCAN_WORK,
                    own_names_left: DEFAULT_OWN_NAMES,
                    pending: Vec::new(),
                    pages: Some(Page::FIRST),
                    sweep: None,
                    all_keys,
                    feeds,
                    spec,
                    covers_all: !rest_cut && (!incremental || all_keys || !any_pattern),
                    gaps: BTreeSet::new(),
                    badfilters_unread: false,
                    ordered: None,
                    patterns: None,
                    ip_rules: None,
                });
                return Ok(false);
            }
        }
    };
    if scan.next < scan.cancellers.len() {
        let end = (scan.next + CANCELLERS_PER_STEP).min(scan.cancellers.len());
        let chunk: Vec<Row> = scan.cancellers[scan.next..end].to_vec();
        scan.next = end;
        let (spec, runs) = (scan.spec.clone(), ctx.runs.clone());
        let entries = cx.entries.clone();
        let work = scan.work_left.min(SCAN_WORK_PER_STEP);
        let own_names = scan.own_names_left;
        let mut ordered = scan.ordered.take();
        let mut ip_rules = scan.ip_rules.take();
        let (out, ordered_back, ip_rules_back) = cx
            .db
            .read(move |c| {
                let view = View::new(&entries, &spec, &runs)?;
                let out = scan_chunk(c, &view, &mut ordered, &mut ip_rules, chunk, work, own_names)?;
                Ok::<_, anyhow::Error>((out, ordered, ip_rules))
            })
            .await?;
        scan.ordered = ordered_back;
        scan.ip_rules = ip_rules_back;
        scan.work_left = scan.work_left.saturating_sub(out.spent);
        scan.own_names_left = out.own_names_left;
        scan.gaps.extend(out.gaps);
        let (exceptions, others): (Vec<Pending>, Vec<Pending>) =
            out.met.into_iter().partition(|p| !p.row.rule.is_badfilter());
        scan.pending.extend(exceptions);
        ctx.findings.finish(others);
        if scan.next < scan.cancellers.len() || !scan.pending.is_empty() {
            ctx.cancel = Some(scan);
            return Ok(false);
        }
    } else if !scan.pending.is_empty() && scan.pages.is_some() {
        blocks_step(cx, ctx, &mut scan).await?;
        if scan.pages.is_none() {
            // Only the exception patterns meet the keys. One an indexed block can carry leaves no
            // key of its feed whole, but for the addresses it names by their last octets.
            let isolated = ctx.spec.isolates_feeds();
            let octets = |r: &Reach| r.anchor().labels().all(|l| l.parse::<u8>().is_ok());
            let (done, pending): (Vec<Pending>, Vec<Pending>) =
                std::mem::take(&mut scan.pending).into_iter().partition(|p| {
                    !is_pattern_exception(&p.row.rule)
                        || isolated && matches!(Reach::of(&p.row.rule), Ok(Some(r)) if !octets(&r))
                });
            scan.pending = pending;
            ctx.findings.finish(done);
        }
        ctx.cancel = Some(scan);
        return Ok(false);
    } else if !scan.pending.is_empty() {
        // The key sweep, a page per step.
        let sweep = scan.sweep.take().unwrap_or_else(|| Sweep {
            at: if scan.all_keys {
                SweepAt::All {
                    feed: 0,
                    rule_type: 0,
                    cursor: None,
                }
            } else {
                SweepAt::Changed(String::new())
            },
            page: SWEEP_KEYS_PER_STEP,
        });
        if scan.work_left == 0 {
            scan.gaps.insert(gap::WORK);
            for p in &mut scan.pending {
                p.cut();
            }
        } else {
            let (spec, runs, b2) = (scan.spec.clone(), ctx.runs.clone(), bundle.clone());
            let work = scan.work_left.min(SCAN_WORK_PER_STEP);
            let pats: Vec<Asked> = scan.pending.iter().map(Pending::asked).collect();
            let input = sweep.clone();
            let entries = cx.entries.clone();
            let keyset = cx.keys.clone();
            let fresh = ctx.mode == super::build::Mode::Fresh;
            let mut ordered = scan.ordered.take();
            let (out, ordered_back) = cx
                .db
                .read(move |c| {
                    let view = View::new(&entries, &spec, &runs)?;
                    let out = sweep_step(
                        c,
                        &view,
                        &mut ordered,
                        &keyset.build(c, &b2, fresh),
                        &pats,
                        &input,
                        work,
                    )?;
                    Ok::<_, anyhow::Error>((out, ordered))
                })
                .await?;
            scan.ordered = ordered_back;
            scan.work_left = scan.work_left.saturating_sub(out.spent);
            scan.badfilters_unread |= out.badfilters_unread;
            let retry_from = match &out.outcome {
                SweepOutcome::Retry { fetched, .. } => *fetched,
                SweepOutcome::Done { .. } => sweep.page,
            };
            let outcome = match out.outcome {
                // Read again, smaller, while the budget allows; else keep what it proved.
                SweepOutcome::Retry { .. } if scan.work_left > 0 => None,
                SweepOutcome::Retry { hits, .. } => Some(SweepOutcome::Done {
                    hits,
                    capped: true,
                    next: None,
                }),
                done @ SweepOutcome::Done { .. } => Some(done),
            };
            let next = match outcome {
                None => Some(Sweep {
                    at: sweep.at,
                    page: (retry_from / 2).max(SWEEP_KEYS_MIN),
                }),
                Some(SweepOutcome::Retry { .. }) => None,
                Some(SweepOutcome::Done { hits, capped, next }) => {
                    if capped {
                        scan.gaps.insert(gap::WORK);
                        for p in &mut scan.pending {
                            p.cut();
                        }
                    }
                    for (p, found) in scan.pending.iter_mut().zip(hits) {
                        p.add(found);
                    }
                    next.map(|at| Sweep {
                        at,
                        page: if capped {
                            sweep.page
                        } else {
                            (sweep.page * 2).min(SWEEP_KEYS_PER_STEP)
                        },
                    })
                }
            };
            if let Some(next) = next {
                scan.sweep = Some(next);
                ctx.cancel = Some(scan);
                return Ok(false);
            }
        }
    }
    // Done: the exception patterns' findings, and whether the scan was complete.
    let isolated = ctx.spec.isolates_feeds();
    let whole = isolated || scan.covers_all;
    // Without them only what was found can be wrong. `cut` keeps the warning while later builds scan
    // other feeds only.
    for p in scan
        .pending
        .iter_mut()
        .filter(|p| p.count > 0 && scan.badfilters_unread)
    {
        scan.gaps.insert(gap::BADFILTERS);
        p.cut = true;
    }
    for p in std::mem::take(&mut scan.pending) {
        let ident = Identity::from_row(&p.row);
        // Met only the changed keys: added rules can't lower what it was counted to cancel
        // before, but ones of other feeds that left may have been what it counted.
        let left = ctx.touched.removed_from.iter().any(|f| *f != ident.feed);
        match p.into_found(whole) {
            Some(f) => ctx.findings.cancellers.push(Found {
                merge: !whole && !left,
                ..f
            }),
            None if whole => ctx.findings.cleared.push(ident),
            None if left => ctx.findings.unproven.push(ident),
            None => {}
        }
    }
    ctx.findings.cancel_coverage = if let Some(feeds) = scan.feeds.take() {
        Coverage::Feeds(feeds)
    } else if isolated || scan.covers_all && scan.gaps.is_empty() {
        Coverage::Whole
    } else {
        Coverage::Partial
    };
    if let Some(spec) = incomplete_condition(&bundle, &scan.gaps, scan.covers_all) {
        ctx.findings.condition(incomplete_key(&bundle), spec);
    }
    Ok(true)
}

/// Meets the scan's next page of block patterns and exceptions; `scan.pages` is `None` after the last.
/// With the scan's work spent, one step looks at the own names alone, over all the patterns left.
async fn blocks_step(cx: &BuildCx, ctx: &Ctx, scan: &mut CancelScan) -> Result<()> {
    let Some(page) = scan.pages.take() else {
        return Ok(());
    };
    let spent_all = scan.work_left == 0;
    let work = scan.work_left.min(SCAN_WORK_PER_STEP);
    let page = if spent_all { page.rest() } else { page };
    let exceptions = scan.pending.len();
    let who = page.exceptions(exceptions);
    let asked: Vec<Asked> = scan
        .pending
        .get(who.clone())
        .unwrap_or(&[])
        .iter()
        .map(Pending::asked)
        .collect();
    let (spec, runs, entries) = (scan.spec.clone(), ctx.runs.clone(), cx.entries.clone());
    let mut patterns = scan.patterns.take();
    let (own_names, work_after) = (scan.own_names_left, scan.work_left.saturating_sub(work));
    let (met, patterns) = cx
        .db
        .read(move |c| {
            let view = View::new(&entries, &spec, &runs)?;
            let met = match patterns_of(c, &view, &mut patterns)? {
                Some(all) => {
                    let blocks = all.get(page.patterns(all.len())).unwrap_or(&[]);
                    let limits = ScanLimits {
                        own_names: page.own_names(own_names, work_after, exceptions, all.len()),
                        ..within(work)
                    };
                    Some((meet(c, &view, &asked, blocks, limits)?, all.len()))
                }
                None => None,
            };
            Ok::<_, anyhow::Error>((met, patterns))
        })
        .await?;
    scan.patterns = patterns;
    let Some((met, total)) = met else {
        scan.gaps.insert(gap::PATTERNS);
        scan.pending.iter_mut().for_each(Pending::cut);
        return Ok(());
    };
    scan.work_left = scan.work_left.saturating_sub(met.spent);
    scan.own_names_left = scan.own_names_left.saturating_sub(met.own_names_steps);
    if met.capped && scan.work_left > 0 {
        scan.pages = page.smaller(scan.pending.len(), total);
        if scan.pages.is_some() {
            return Ok(());
        }
    }
    if met.capped {
        scan.gaps.insert(gap::WORK);
    }
    for (p, found) in scan
        .pending
        .get_mut(who)
        .unwrap_or(&mut [])
        .iter_mut()
        .zip(met.hits)
    {
        if met.capped {
            p.cut();
        }
        // The look at own names finds again what an exception already has.
        if !(spent_all && p.own_name) {
            p.add(found);
        }
    }
    scan.pages = page.next(scan.pending.len(), total, met.spent < SCAN_WORK_PER_STEP / 4);
    Ok(())
}

/// A page of the scan's block patterns, and the group of its exceptions that meets it. All of them do,
/// a group after the other, before the next patterns are taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Page {
    pattern: usize,
    patterns: usize,
    exception: usize,
    exceptions: usize,
}

impl Page {
    const FIRST: Page = Page {
        pattern: 0,
        patterns: PATTERNS_PER_STEP,
        exception: 0,
        exceptions: MAX_CANCELLERS,
    };

    fn patterns(self, total: usize) -> std::ops::Range<usize> {
        self.pattern.min(total)..self.pattern.saturating_add(self.patterns).min(total)
    }

    fn exceptions(self, total: usize) -> std::ops::Range<usize> {
        self.exception.min(total)..self.exception.saturating_add(self.exceptions).min(total)
    }

    /// Every pattern left, with every exception.
    fn rest(self) -> Page {
        Page {
            pattern: self.pattern,
            patterns: usize::MAX,
            exception: 0,
            exceptions: usize::MAX,
        }
    }

    /// The steps of the `left` ones that the look at own names may take for this page: none where the page
    /// is taken again in smaller ones if its work runs out, since the scan has `work_after` it.
    fn own_names(self, left: u64, work_after: u64, exceptions: usize, patterns: usize) -> u64 {
        if work_after > 0 && self.smaller(exceptions, patterns).is_some() {
            0
        } else {
            left
        }
    }

    /// The page at half the size, after one that didn't fit a step: fewer patterns, since preparing one
    /// costs the same for any number of exceptions, then fewer exceptions. `None`: it can't be less.
    fn smaller(self, exceptions: usize, patterns: usize) -> Option<Page> {
        let (took, met) = (self.patterns(patterns).len(), self.exceptions(exceptions).len());
        // The exceptions before this group have met all these patterns.
        if took > 1 && self.exception == 0 {
            Some(Page {
                patterns: took / 2,
                ..self
            })
        } else {
            (met > 1).then_some(Page {
                exceptions: met / 2,
                ..self
            })
        }
    }

    /// The page after this one, larger after a `cheap` one. `None`: this was the last.
    fn next(self, exceptions: usize, patterns: usize, cheap: bool) -> Option<Page> {
        let mut next = self;
        next.exception = self.exceptions(exceptions).end;
        if cheap && self.exceptions < exceptions {
            next.exceptions = self.exceptions.saturating_mul(2);
        }
        if next.exception >= exceptions {
            next.exception = 0;
            next.pattern = self.patterns(patterns).end;
            if cheap && self.exceptions >= exceptions {
                next.patterns = self.patterns.saturating_mul(2).min(SWEEP_KEYS_PER_STEP);
            }
        }
        (next.pattern < patterns).then_some(next)
    }
}

/// Raises or clears the warning on exceptions left out for their number or a `$badfilter`.
fn left_out_condition(ctx: &mut Ctx) {
    let bundle = ctx.spec.id.clone();
    let many = &ctx.wide.too_many;
    let mut parts = Vec::new();
    if !many.feeds.is_empty() {
        parts.push(format!(
            "none apply in {} feed(s) with more than {}",
            many.feeds.len(),
            super::source::MAX_LOCAL_EXCEPTIONS
        ));
    }
    if !many.blocks.is_empty() {
        parts.push(format!(
            "blocks at or below {} name(s) have more than the {} one takes, and stay for names that later ones exempt",
            many.blocks.len(),
            picket_rules::exclusion::MAX_EXCLUSIONS
        ));
    }
    if !many.conditional.is_empty() {
        parts.push(format!(
            "{} that a conditional $badfilter cancels for some queries apply to none",
            many.conditional.len()
        ));
    }
    if many.past_rich {
        parts.push(
            "blocks past the bundle's limit of rules with conditions don't carry those for names below them"
                .into(),
        );
    }
    let sample: Vec<String> = many
        .blocks
        .iter()
        .chain(&many.conditional)
        .take(CANCEL_PREVIEW)
        .map(|(feed, key)| format!("{} ({feed})", reverse_dotted(key)))
        .collect();
    let (key, spec) = aggregate(
        &bundle,
        "too_many_exceptions",
        !parts.is_empty(),
        format!(
            "Bundle {} leaves out exceptions: {}",
            names::bundle(&bundle),
            parts.join("; ")
        ),
        json!({"feeds": many.feeds, "blocks": many.blocks.len(), "conditional": many.conditional.len(), "sample": sample}),
    );
    ctx.findings.condition(key, spec);
}

/// The incomplete-scan warning after a scan: raised when something went unchecked, resolved when
/// a scan covering the whole bundle was complete (`Some(None)`), else left as it stands (`None`:
/// the keys it didn't meet may still hide what an earlier scan couldn't check).
fn incomplete_condition(
    bundle: &str,
    gaps: &BTreeSet<&'static str>,
    covers_all: bool,
) -> Option<Option<RaiseSpec>> {
    if gaps.is_empty() {
        return covers_all.then_some(None);
    }
    let key = incomplete_key(bundle);
    let words: Vec<String> = gaps.iter().map(|g| gap::describe(g)).collect();
    Some(Some(
        RaiseSpec::new(
            "bundle_guardrail",
            Severity::Warning,
            key,
            format!(
                "Bundle {}: exceptions only partly checked, so some may be unreported ({})",
                names::bundle(bundle),
                words.join("; ")
            ),
            json!({"bundle": bundle, "warning": "cancel_scan_incomplete", "reasons": gaps}),
        )
        .bundle(bundle.to_string()),
    ))
}

/// What the scan found for one cancelling rule: whether it was found cancelling rules of other
/// feeds (`proven`; else it may, unchecked), how many (all of them when `exhaustive`, else at
/// least these), and a sample of what it cancels. What an exception pattern that met only the
/// changed keys found replaces what its row said, as a lower bound, when what it counted before
/// may have left with them; `merge`: nothing of other feeds left, so its row keeps the larger
/// count.
#[derive(Clone, Debug)]
pub struct Found {
    ident: Identity,
    count: u64,
    proven: bool,
    exhaustive: bool,
    /// The scan stopped, or left candidates out, before it met every rule this one may cancel: a
    /// cause of the incomplete-scan warning ([`gap`]).
    cut: bool,
    merge: bool,
    /// [`picket_rules::badfilter::CancellerReport::own_name`].
    own_name: bool,
    sample: Vec<String>,
}

/// The `@@…$dnsrewrite` rules that cancel rewrites of other feeds, out of `rewrites`: every
/// `$dnsrewrite` rule the bundle takes, in bundle order. Such a pair depends on two feeds, so every
/// build looks at all of them; it reads the rewrites anyway.
pub(super) fn rewrite_cancellations(
    c: &rusqlite::Connection,
    view: &View<'_>,
    rewrites: &[Row],
) -> Result<Vec<Found>> {
    if !rewrites.iter().any(|r| r.rule.is_exception()) {
        return Ok(Vec::new());
    }
    let rules: Vec<Rule> = rewrites.iter().map(|r| r.rule.clone()).collect();
    let feeds: Vec<&str> = rewrites.iter().map(|r| r.feed.as_str()).collect();
    let limits = ScanLimits {
        work: SCAN_WORK_PER_STEP,
        ..ScanLimits::default()
    };
    let report = rewrite_cancellations_within(&rules, &feeds, limits);
    report
        .cancellers
        .iter()
        .filter_map(|rep| Some((rep, rewrites.get(rep.canceller)?)))
        .map(|(rep, row)| {
            let sample: Vec<&Row> = rep.sample.iter().filter_map(|i| rewrites.get(*i)).collect();
            Ok(Found {
                ident: Identity::from_row(row),
                count: rep.count,
                proven: rep.proven,
                exhaustive: rep.proven && !report.capped,
                cut: false,
                merge: false,
                own_name: rep.own_name,
                sample: render_sample(c, view, &sample)?,
            })
        })
        .collect()
}

/// Resolves unique `(feed, entry_id)` raw lines in ascending `(feed, id)` order for better
/// `IdChunkCache` and `BlockCache` locality, returning a lookup table for callers to populate
/// findings and samples in their original order.
fn resolve_raw_batch(
    c: &rusqlite::Connection,
    view: &View<'_>,
    rows: &[&Row],
) -> Result<std::collections::HashMap<(String, i64), Option<crate::entries::RawLine>>> {
    let mut todo: Vec<(&str, i64, &Row)> = Vec::with_capacity(rows.len());
    for &r in rows {
        todo.push((r.feed.as_str(), r.entry_id, r));
    }
    todo.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));
    todo.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    let mut out = std::collections::HashMap::with_capacity(todo.len());
    for (feed, id, row) in todo {
        out.insert((feed.to_string(), id), view.raw_of(c, row)?);
    }
    Ok(out)
}

/// The rules a report names, as alert samples: `raw (feed)`.
fn render_sample(c: &rusqlite::Connection, view: &View<'_>, rows: &[&Row]) -> Result<Vec<String>> {
    let resolved = resolve_raw_batch(c, view, rows)?;
    Ok(rows
        .iter()
        .map(|r| {
            let raw = resolved
                .get(&(r.feed.clone(), r.entry_id))
                .and_then(Option::as_ref)
                .map(|x| x.0.as_str())
                .unwrap_or("");
            format!(
                "{} ({})",
                crate::util::sanitize_for_message(raw, PREVIEW_RULE_BYTES),
                r.feed
            )
        })
        .collect())
}

/// Adds rows to the related set, up to [`MAX_RELATED`]; false when some didn't fit.
fn add_related(rows: &mut BTreeMap<OrderKey, Row>, v: Vec<Row>) -> bool {
    for r in v {
        if rows.len() >= MAX_RELATED && !rows.contains_key(&r.order) {
            return false;
        }
        rows.entry(r.order.clone()).or_insert(r);
    }
    true
}

/// Like [`add_related`], borrowing `slice` and cloning only rows that actually get inserted.
fn add_related_slice(rows: &mut BTreeMap<OrderKey, Row>, slice: &[Row]) -> bool {
    for r in slice {
        if rows.len() >= MAX_RELATED && !rows.contains_key(&r.order) {
            return false;
        }
        rows.entry(r.order.clone()).or_insert_with(|| r.clone());
    }
    true
}

/// What one chunk's scan found for each of its cancellers, what it couldn't check, and the work spent.
#[derive(Default)]
struct ChunkOut {
    met: Vec<Pending>,
    gaps: BTreeSet<&'static str>,
    spent: u64,
    /// [`CancelScan::own_names_left`].
    own_names_left: u64,
}

/// The bundle's block patterns, or `None` past the cap: of a bundle that isolates its feeds, those no
/// `$badfilter` rule of their feed removes.
fn patterns_of(
    c: &rusqlite::Connection,
    view: &View<'_>,
    cached: &mut Option<Option<Arc<Vec<Row>>>>,
) -> Result<Option<Arc<Vec<Row>>>> {
    if let Some(p) = cached {
        return Ok(p.clone());
    }
    let read = view.patterns(c, view.pattern_cap(), &mut 0)?;
    let blocks = read.ok().map(|mut rows| {
        rows.retain(|r| !r.rule.is_exception());
        if view.spec.isolates_feeds() {
            rows = super::source::standing_rows(true, rows);
        }
        rows.retain(|r| !r.rule.is_badfilter());
        // The scan meets the patterns a key stands for first, whatever the page holds.
        rows.sort_by_key(|r| keyed_equivalent_key(&r.rule).is_none());
        Arc::new(rows)
    });
    *cached = Some(blocks.clone());
    Ok(blocks)
}

/// The bundle's IP rules, or `None` past [`MAX_RELATED`]. A block bundle's come without those that a
/// `$badfilter` rule of their feed removes, so that no removed one is taken as a sample
/// ([`range_samples`]).
fn ip_rules_of(
    c: &rusqlite::Connection,
    view: &View<'_>,
    cached: &mut Option<Option<Arc<Vec<Row>>>>,
) -> Result<Option<Arc<Vec<Row>>>> {
    if cached.is_none() {
        let rows = view.ip_rules(c, MAX_RELATED, &mut 0)?.ok();
        let rows = rows.map(|rows| match view.spec.isolates_feeds() {
            true => super::source::standing_rows(true, rows),
            false => rows,
        });
        *cached = Some(rows.map(Arc::new));
    }
    Ok(cached.clone().flatten())
}

/// Scans one chunk of cancellers within `work` against the rules they can cancel by key or address.
/// Exceptions meet the block patterns later ([`blocks_step`]); a `$badfilter` rule written as a pattern meets here the
/// patterns with its own text, the only ones it concerns.
fn scan_chunk(
    c: &rusqlite::Connection,
    view: &View<'_>,
    ordered: &mut Option<OrderedEntries>,
    ip_rules: &mut Option<Option<Arc<Vec<Row>>>>,
    cancellers: Vec<Row>,
    work: u64,
    own_names_left: u64,
) -> Result<ChunkOut> {
    let (own_key, exceptions): (Vec<Row>, Vec<Row>) =
        cancellers.into_iter().partition(|r| r.rule.is_badfilter());
    let (patterns, keyed): (Vec<Row>, Vec<Row>) = exceptions
        .into_iter()
        .partition(|r| is_pattern_exception(&r.rule));
    let mut out = ChunkOut {
        own_names_left,
        ..ChunkOut::default()
    };
    scan_own_keys(c, view, own_key, work, &mut out)?;
    scan_keyed(c, view, ordered, ip_rules, keyed, work, &mut out)?;
    scan_ranges(c, view, ip_rules, patterns, work, &mut out)?;
    Ok(out)
}

/// Scans `$badfilter` rules against the rules at their own key, or for a
/// pattern or a range, those stored as they are.
fn scan_own_keys(
    c: &rusqlite::Connection,
    view: &View<'_>,
    cancellers: Vec<Row>,
    work: u64,
    out: &mut ChunkOut,
) -> Result<()> {
    // An address can be stored as more than one text (`192.0.2.1.`), all at one key.
    let keys: BTreeSet<(bool, String)> = cancellers
        .iter()
        .map(|r| match domain_key(&r.rule) {
            Some(key) => (true, key),
            None => (false, r.order.key.clone()),
        })
        .collect();
    let mut rows: BTreeMap<OrderKey, Row> = BTreeMap::new();
    let mut fits = true;
    for (by_name, key) in keys {
        let found = if by_name {
            view.key_rules(c, &key, &mut 0)?
        } else {
            view.stored_at(c, &key, None, &mut 0)?
        };
        fits &= add_related(&mut rows, found);
    }
    if !fits {
        out.gaps.insert(gap::RELATED);
    }
    report_chunk(c, view, rows, cancellers, |_| !fits, work, out)
}

/// Scans keyed exceptions against the keyed blocks and the IP rules they can cancel.
fn scan_keyed(
    c: &rusqlite::Connection,
    view: &View<'_>,
    ordered: &mut Option<OrderedEntries>,
    ip_rules: &mut Option<Option<Arc<Vec<Row>>>>,
    cancellers: Vec<Row>,
    work: u64,
    out: &mut ChunkOut,
) -> Result<()> {
    if cancellers.is_empty() {
        return Ok(());
    }
    let mut bad = 0u64;
    let mut rows: BTreeMap<OrderKey, Row> = BTreeMap::new();
    let mut fits = true;
    // Cancellers whose candidates were cut.
    let mut cut: HashSet<OrderKey> = HashSet::new();
    let mut ip_cancellers: Vec<OrderKey> = Vec::new();
    let mut lookup_keys: BTreeSet<String> = BTreeSet::new();
    let mut below_keys: BTreeMap<String, Vec<OrderKey>> = BTreeMap::new();
    for r in &cancellers {
        let key = super::source::domain_key(&r.rule)
            .map(|k| (k, r.rule.flags))
            .or_else(|| keyed_equivalent_key(&r.rule));
        if let Some((k, flags)) = key {
            let mut s: &str = &k;
            while let Some(i) = s.rfind('.') {
                s = &s[..i];
                lookup_keys.insert(s.to_string());
            }
            if flags.intersects(Flags::ALL_SUBS) {
                below_keys.entry(k.clone()).or_default().push(r.order.clone());
            }
            lookup_keys.insert(k);
        }
        if matches!(r.rule.key_kind(), Kind::IpLiteral | Kind::IpRange) || meets_ip_ranges(&r.rule) {
            ip_cancellers.push(r.order.clone());
        }
    }
    let ord = match ordered {
        Some(o) => o,
        None => ordered.insert(view.open_ordered()?),
    };
    for k in &lookup_keys {
        fits &= add_related(&mut rows, view.key_rules_ordered(ord, k, &mut bad)?);
    }
    if !ip_cancellers.is_empty() {
        match ip_rules_of(c, view, ip_rules)? {
            Some(ips) => fits &= add_related_slice(&mut rows, ips.as_ref()),
            None => {
                out.gaps.insert(gap::IPS);
                cut.extend(ip_cancellers);
            }
        }
    }
    // Last: they may be many, and must not take the place of what can block a canceller's own name.
    for (k, orders) in &below_keys {
        // One more than it keeps tells a full page from an omission.
        let mut below = view.below_ordered(c, ord, k, BELOW_PER_CANCELLER + 1, &mut bad)?;
        if below.len() > BELOW_PER_CANCELLER {
            below.truncate(BELOW_PER_CANCELLER);
            out.gaps.insert(gap::BELOW);
            cut.extend(orders.iter().cloned());
        }
        // A pattern's text can read as a key below (`com.example.com^`): the pages meet it.
        below.retain(|r| domain_key(&r.rule).is_some());
        fits &= add_related(&mut rows, below);
    }
    if !fits {
        out.gaps.insert(gap::RELATED);
    }
    report_chunk(c, view, rows, cancellers, |o| !fits || cut.contains(o), work, out)
}

/// Scans `cancellers` against `rows` within `work`, and adds what each was found to cancel to `out`.
/// `cut` tells those whose candidates `rows` doesn't all hold.
fn report_chunk(
    c: &rusqlite::Connection,
    view: &View<'_>,
    mut rows: BTreeMap<OrderKey, Row>,
    cancellers: Vec<Row>,
    cut: impl Fn(&OrderKey) -> bool,
    work: u64,
    out: &mut ChunkOut,
) -> Result<()> {
    if cancellers.is_empty() {
        return Ok(());
    }
    let isolated = view.spec.isolates_feeds();
    let mine: BTreeSet<OrderKey> = cancellers.iter().map(|r| r.order.clone()).collect();
    for r in cancellers {
        rows.insert(r.order.clone(), r);
    }
    let mut rows: Vec<Row> = rows.into_values().collect();
    if isolated {
        rows = super::source::standing_rows(true, rows);
    }
    let rules: Vec<Rule> = rows.iter().map(|r| r.rule.clone()).collect();
    let feeds: Vec<&str> = rows.iter().map(|r| r.feed.as_str()).collect();
    // For the address ranges: the block patterns are met later.
    let limits = ScanLimits {
        own_names: out.own_names_left,
        ..within(work.saturating_sub(out.spent))
    };
    let report = scan(isolated, &rules, &feeds, limits);
    out.spent = out.spent.saturating_add(report.work);
    out.own_names_left = out.own_names_left.saturating_sub(report.own_names_steps);
    if report.capped {
        out.gaps.insert(gap::WORK);
    }
    // Other cancellers among the related rules are their own chunk's.
    for (i, row) in rows.iter().enumerate().filter(|(_, r)| mine.contains(&r.order)) {
        let rep = report.get(i);
        let sample: Vec<&Row> = rep
            .iter()
            .flat_map(|r| &r.sample)
            .filter_map(|j| rows.get(*j))
            .collect();
        // A scan that stopped lists each canceller it didn't get to.
        let cut = report.capped && rep.is_some() || cut(&row.order);
        out.met.push(Pending {
            row: row.clone(),
            count: rep.map_or(0, |r| r.count),
            complete: !cut && rep.is_none_or(|r| r.proven),
            cut,
            own_name: rep.is_some_and(|r| r.own_name),
            sample: render_sample(c, view, &sample)?,
            own_key: None,
        });
    }
    Ok(())
}

/// Scans exception patterns against a sample of the IP ranges ([`range_samples`]).
fn scan_ranges(
    c: &rusqlite::Connection,
    view: &View<'_>,
    ip_rules: &mut Option<Option<Arc<Vec<Row>>>>,
    patterns: Vec<Row>,
    work: u64,
    out: &mut ChunkOut,
) -> Result<()> {
    if patterns.is_empty() {
        return Ok(());
    }
    let ips = ip_rules_of(c, view, ip_rules)?;
    // Past the cap the ranges weren't met: those that may meet one may cancel more.
    let unmet: HashSet<OrderKey> = patterns
        .iter()
        .filter(|r| ips.is_none() && meets_ip_ranges(&r.rule))
        .map(|r| r.order.clone())
        .collect();
    if !unmet.is_empty() {
        out.gaps.insert(gap::IPS);
    }
    let ranges = ips.map(|ips| range_samples(ips.as_slice())).unwrap_or_default();
    let ranges = ranges.into_iter().map(|r| (r.order.clone(), r)).collect();
    let from = out.met.len();
    report_chunk(c, view, ranges, patterns, |o| unmet.contains(o), work, out)?;
    own_keys(c, view, out.met.get_mut(from..).unwrap_or(&mut []))
}

/// What a page of blocks came to.
struct Met {
    /// What each exception was found to cancel in it.
    hits: Vec<Hits>,
    /// The work ran out in it.
    capped: bool,
    spent: u64,
    /// [`CrossFeedReport::own_names_steps`].
    own_names_steps: u64,
}

/// Meets `exceptions` with `blocks` within `limits`.
fn meet(
    c: &rusqlite::Connection,
    view: &View<'_>,
    exceptions: &[Asked],
    blocks: &[Row],
    limits: ScanLimits,
) -> Result<Met> {
    let n = exceptions.len();
    let mut met = Met {
        hits: vec![(0u64, false, Vec::new()); n],
        capped: false,
        spent: 0,
        own_names_steps: 0,
    };
    if blocks.is_empty() {
        return Ok(met);
    }
    let of_blocks = blocks.iter().map(|r| (&r.rule, r.feed.as_str()));
    let (rules, feeds): (Vec<Rule>, Vec<&str>) = exceptions
        .iter()
        .map(|e| (&e.rule, e.feed.as_str()))
        .chain(of_blocks)
        .map(|(rule, feed)| (rule.clone(), feed))
        .unzip();
    let report = scan(view.spec.isolates_feeds(), &rules, &feeds, limits);
    (met.capped, met.spent) = (report.capped, report.work);
    met.own_names_steps = report.own_names_steps;
    for rep in &report.cancellers {
        let (Some(h), Some(e)) = (met.hits.get_mut(rep.canceller), exceptions.get(rep.canceller)) else {
            continue;
        };
        let sample: Vec<&Row> = rep
            .sample
            .iter()
            .filter(|_| !e.full || rep.own_name && !e.own_name)
            .filter_map(|i| i.checked_sub(n).and_then(|b| blocks.get(b)))
            .collect();
        *h = (rep.count, rep.own_name, render_sample(c, view, &sample)?);
    }
    Ok(met)
}

/// Finds the keyed blocks at the names that `pending` exception patterns spell out, and above them.
fn own_keys(c: &rusqlite::Connection, view: &View<'_>, pending: &mut [Pending]) -> Result<()> {
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for p in pending.iter() {
        let mut key = spelled_key(&p.row.rule);
        while let Some(k) = key {
            key = k.rsplit_once('.').map(|(up, _)| up.to_string());
            keys.insert(k);
        }
    }
    if keys.is_empty() {
        return Ok(());
    }
    let (isolated, mut bad) = (view.spec.isolates_feeds(), 0u64);
    let mut blocks = Vec::new();
    for k in &keys {
        blocks.extend(view.key_rules(c, k, &mut bad)?);
    }
    if isolated {
        blocks = super::source::standing_rows(true, blocks);
    }
    blocks.retain(is_keyed_block);
    let rows: Vec<&Row> = pending.iter().map(|p| &p.row).chain(&blocks).collect();
    let rules: Vec<Rule> = rows.iter().map(|r| r.rule.clone()).collect();
    let feeds: Vec<&str> = rows.iter().map(|r| r.feed.as_str()).collect();
    // With no work the scan looks at own names alone.
    let report = scan(isolated, &rules, &feeds, within(0));
    let found: Vec<Option<String>> = (0..pending.len())
        .map(|i| {
            let first = report
                .get(i)
                .filter(|r| r.own_name)
                .and_then(|r| r.sample.first());
            let Some(block) = first.and_then(|b| rows.get(*b)) else {
                return Ok(None);
            };
            Ok(render_sample(c, view, &[*block])?.pop())
        })
        .collect::<Result<_>>()?;
    for (p, own_key) in pending.iter_mut().zip(found) {
        p.own_key = own_key;
    }
    Ok(())
}

/// The IP ranges (`Kind::IpRange` blocks) an exception pattern step meets: one per feed, address
/// family and level. The scan doesn't prove which addresses a pattern matches, only that a range
/// it is concerned with lies below it, which these show.
fn range_samples(ips: &[Row]) -> Vec<Row> {
    let mut seen = HashSet::new();
    ips.iter()
        .filter(|r| r.rule.kind == Kind::IpRange && !r.rule.is_exception() && !r.rule.is_rewrite())
        .filter(|r| {
            let class = r.rule.ip_range().map(|g| g.v4).zip(r.rule.level());
            class.is_some_and(|c| seen.insert((r.feed.as_str(), c)))
        })
        .cloned()
        .collect()
}

/// A block the matcher meets through a key.
fn is_keyed_block(r: &Row) -> bool {
    matches!(r.rule.kind, Kind::Name | Kind::HostMapping | Kind::IpLiteral)
        && !r.rule.is_exception()
        && !r.rule.is_badfilter()
}

/// What a sweep step came to.
enum SweepOutcome {
    /// The page didn't fit the step's work: read it again at half what it held (`fetched` keys or
    /// rows), no smaller than [`SWEEP_KEYS_MIN`] (what it proved before running out, per
    /// exception pattern, stands only when no retry can run).
    Retry { hits: Vec<Hits>, fetched: usize },
    /// The page was scanned: per exception pattern, the blocks found and a sample of them;
    /// whether the work ran out in it (at the smallest page); and where the sweep goes on
    /// (`None`: done).
    Done {
        hits: Vec<Hits>,
        capped: bool,
        next: Option<SweepAt>,
    },
}

struct SweepOut {
    outcome: SweepOutcome,
    spent: u64,
    /// [`gap::BADFILTERS`].
    badfilters_unread: bool,
}

/// One step of the key sweep: a page of keyed blocks against the exception patterns `pats`
/// (rule, feed), within `work`.
fn sweep_step(
    c: &rusqlite::Connection,
    view: &View<'_>,
    ordered: &mut Option<OrderedEntries>,
    build: &impl BuildKeys,
    pats: &[Asked],
    sweep: &Sweep,
    work: u64,
) -> Result<SweepOut> {
    let mut bad = 0u64;
    let (blocks, next, fetched): (Vec<Row>, Option<SweepAt>, usize) = match &sweep.at {
        SweepAt::Changed(after) => {
            let ChangedPage { keys, next } = build.changed_after(after, sweep.page)?;
            let mut blocks = Vec::new();
            if !keys.is_empty() {
                let ord = match ordered {
                    Some(o) => o,
                    None => ordered.insert(view.open_ordered()?),
                };
                for k in &keys {
                    blocks.extend(
                        view.key_rules_ordered(ord, k, &mut bad)?
                            .into_iter()
                            .filter(is_keyed_block),
                    );
                }
            }
            (blocks, next.map(SweepAt::Changed), keys.len())
        }
        SweepAt::All {
            feed,
            rule_type,
            cursor,
        } => {
            let feeds: Vec<(&str, i64)> = view.feeds().collect();
            // The feeds whose blocks no exception pattern can meet: across feeds, the only one with
            // any; within each feed, those without.
            let isolated = view.spec.isolates_feeds();
            let skip = |f: &str| pats.iter().all(|p| (p.feed == f) != isolated);
            let (mut fi, mut ti, mut cur) = (*feed, *rule_type, cursor.clone());
            loop {
                let Some(&(f, _)) = feeds.get(fi) else {
                    break (Vec::new(), None, 0);
                };
                let Some(rt) = SWEEP_TYPES.get(ti) else {
                    (fi, ti, cur) = (fi + 1, 0, None);
                    continue;
                };
                if skip(f) {
                    (fi, ti, cur) = (fi + 1, 0, None);
                    continue;
                }
                let (rows, after) = view.keyed_blocks_page(c, f, *rt, cur.as_ref(), sweep.page, &mut bad)?;
                let next = match after {
                    Some(after) => SweepAt::All {
                        feed: fi,
                        rule_type: ti,
                        cursor: Some(after),
                    },
                    None => SweepAt::All {
                        feed: fi,
                        rule_type: ti + 1,
                        cursor: None,
                    },
                };
                let fetched = rows.len();
                break (
                    rows.into_iter().filter(is_keyed_block).collect(),
                    Some(next),
                    fetched,
                );
            }
        }
    };
    let mut blocks = blocks;
    let mut badfilters_unread = false;
    if view.spec.isolates_feeds() && !blocks.is_empty() {
        // A block its own feed cancels isn't left whole.
        match view.badfilters(c, MAX_CANCELLERS, &mut bad)? {
            Ok(cancels) => {
                blocks.extend(cancels);
                blocks = super::source::standing_rows(true, blocks);
                blocks.retain(is_keyed_block);
            }
            Err(_) => badfilters_unread = true,
        }
    }
    let Met {
        hits, capped, spent, ..
    } = meet(c, view, pats, &blocks, within(work))?;
    // A smaller read of a page that held fewer than the page asked for must hold fewer still.
    if capped && fetched > SWEEP_KEYS_MIN {
        return Ok(SweepOut {
            outcome: SweepOutcome::Retry { hits, fetched },
            spent,
            badfilters_unread,
        });
    }
    Ok(SweepOut {
        outcome: SweepOutcome::Done { hits, capped, next },
        spent,
        badfilters_unread,
    })
}

/// Applies a build's findings in its commit transaction: new per-rule findings and aggregate
/// conditions raise (when not open), cleared conditions resolve, and per-rule alerts of the bundle
/// whose rule left it resolve.
/// Per member feed, the rule types (`dns`, `ip`) the bundle compiles from it as blocks; empty
/// for a bundle that doesn't block.
pub type PslMembers = Vec<(String, Vec<String>)>;

#[expect(
    clippy::too_many_arguments,
    reason = "one commit's transaction, view, exceptions, bundle and findings"
)]
pub fn apply(
    tx: &rusqlite::Transaction<'_>,
    view: &View<'_>,
    local: Option<&LocalByFeed>,
    alerts: &crate::alerts::Alerts,
    bundle: &str,
    compiled: &[(String, Vec<String>)],
    psl_members: &[(String, Vec<String>)],
    findings: &Findings,
    now: &str,
    ch: &mut Changes,
) -> Result<()> {
    let src = view.entries().open(tx);
    let (purpose, members, runs) = (view.spec.purpose, &view.spec.members, view.runs);
    let mut cancelled = Cancelled::new(view, local);
    for f in &findings.items {
        if let Some(open) = crate::alerts::Alerts::open_severity_in(tx, &f.dedupe_key)? {
            // Already open: no new occurrence; only a broad block's severity the policy now puts
            // elsewhere changes, in place (its finding's detail carries the scope wording).
            if f.kind == "broad_block" && open != f.severity {
                alerts.reclassify_in(tx, &f.dedupe_key, f.severity, &f.title, &f.detail, ch)?;
            }
            continue;
        }
        // Resolved by hand, it stays so: a full build finds again the rules that were in force all
        // along. Once the rule leaves or is cancelled, the pass below clears that.
        if crate::alerts::Alerts::unsettled_in(tx, &f.dedupe_key)? == Some(false) {
            continue;
        }
        // As the feed lists the rule at the run the build read; a read that fails is not a
        // rule that left.
        let (raw, line): (String, Option<i64>) = src
            .identity_at(
                (&f.identity.feed, read_at(runs, &f.identity.feed)),
                &f.identity.ident(),
            )?
            .unwrap_or_default();
        let raw = crate::util::sanitize_for_message(&raw, PREVIEW_RULE_BYTES);
        let mut detail = json!({
            "bundle": bundle, "feed": f.identity.feed, "rule": raw, "line": line, "identity": Place::of(&f.identity),
        });
        if let (Some(d), Some(extra)) = (detail.as_object_mut(), f.detail.as_object()) {
            for (k, v) in extra {
                if !(v.is_null() || k == "rule" && v.as_str().is_some_and(str::is_empty)) {
                    d.insert(k.clone(), v.clone());
                }
            }
        }
        let spec = RaiseSpec::new(f.kind, f.severity, f.dedupe_key.clone(), f.title.clone(), detail)
            .bundle(bundle.to_string())
            .feed(f.identity.feed.clone());
        alerts.raise_in(tx, &spec, ch)?;
    }
    for (key, spec) in &findings.conditions {
        match spec {
            Some(s) => {
                // Update the evidence on each build without repeating an unchanged alert. A
                // severity transition belongs in history.
                if crate::alerts::Alerts::open_severity_in(tx, key)? != Some(s.severity) {
                    alerts.raise_in(tx, s, ch)?;
                } else if *key != incomplete_key(bundle) {
                    // A scan of the changed feeds alone knows only its own gaps, so the
                    // incomplete-scan warning keeps the reasons it has.
                    alerts.refresh_open_in(tx, s, ch)?;
                }
            }
            None => {
                alerts.resolve_in(tx, key, Some(&json!({"cleared": now})), ch)?;
            }
        }
    }
    super::major::apply(tx, alerts, bundle, &findings.major_sites, now, ch)?;
    apply_public_suffix(
        tx,
        &mut cancelled,
        &src,
        alerts,
        bundle,
        psl_members,
        &findings.psl,
        ch,
    )?;
    apply_cancellations(tx, &src, alerts, bundle, purpose, compiled, runs, findings, ch)?;
    // Per-rule alerts whose rule left the bundle or is cancelled in it, or that the bundle as
    // defined now doesn't raise for it (its rule type no longer taken from the feed, or a purpose
    // that gives it the other kind or none), open or resolved by hand; open broad blocks of rules
    // still in it take the severity the policy gives them now. The severity is read for open ones
    // only.
    let unsettled: Vec<(String, String, String, Option<String>)> = {
        let mut st = tx.prepare(
            "SELECT dedupe_key, details_json, kind, CASE WHEN state = 'open' THEN severity END FROM alerts
             WHERE bundle_id = ?1 AND (state = 'open' OR resolved_by_hand = 1)
               AND kind IN ('broad_block', 'broad_allow')",
        )?;
        st.query_map([bundle], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    for (key, details, kind, severity) in unsettled {
        let Ok(d) = serde_json::from_str::<Value>(&details) else {
            continue;
        };
        let Some(place) = d
            .get("identity")
            .and_then(|i| serde_json::from_value::<Place>(i.clone()).ok())
        else {
            continue;
        };
        let member = members.iter().find(|m| m.feed == place.feed);
        let listed = member
            .map(|_| place.listed(&src, runs, |i| rule_key(&kind, bundle, i) == key))
            .transpose()?
            .flatten();
        let (Some(m), Some(ident)) = (member, listed) else {
            alerts.resolve_in(tx, &key, Some(&json!({"rule_left_bundle": true})), ch)?;
            continue;
        };
        let takes = compiled
            .iter()
            .any(|(feed, types)| *feed == m.feed && types.contains(&ident.rule_type));
        if !takes || broad_kind(purpose, m, Flags(ident.flags)) != Some(kind.as_str()) {
            alerts.resolve_in(tx, &key, Some(&json!({"no_longer_raised": true})), ch)?;
            continue;
        }
        if cancelled.has(tx, &ident)? {
            alerts.resolve_in(tx, &key, Some(&json!({"cancelled": true})), ch)?;
            continue;
        }
        let Some(severity) = severity else {
            continue;
        };
        if kind != "broad_block" || findings.items.iter().any(|f| f.dedupe_key == key) {
            continue;
        }
        let Ok(rule) = Rule::from_stored(
            &ident.rule_type,
            &ident.kind,
            &ident.key,
            ident.flags,
            &ident.value_json,
        ) else {
            continue;
        };
        let want = broad_block_severity(&rule, m.downloaded);
        if serde_json::from_value::<Severity>(Value::String(severity)).ok() != Some(want) {
            let (title, detail) = broad_text("broad_block", want, bundle, &ident.feed);
            alerts.reclassify_in(tx, &key, want, &title, &detail, ch)?;
        }
    }
    Ok(())
}

/// The run a commit reads `feed` at: the one the build's snapshot pinned, so the commit judges
/// what the build compiled and not a listing published since (0060 §1). A feed the build did
/// not read is read at its head.
fn read_at(runs: &Runs, feed: &str) -> i64 {
    runs.get(feed).copied().unwrap_or(HEAD)
}

/// True when the feed lists the rule at the run the build read it at. A read that fails is an
/// error, not a rule that left.
fn entry_present(src: &impl EntrySource, runs: &Runs, ident: &Identity) -> Result<bool> {
    Ok(src
        .identity_at((&ident.feed, read_at(runs, &ident.feed)), &ident.ident())?
        .is_some())
}

/// `bundle_id`'s open or hand-resolved `bundle_guardrail` alerts whose dedupe key starts with
/// `prefix`: (dedupe key, feed). Including those resolved by hand lets
/// [`crate::alerts::Alerts::resolve_in`] clear `resolved_by_hand` once their cause is gone, so
/// they can't be reopened.
fn open_or_by_hand_with_prefix(
    tx: &rusqlite::Transaction<'_>,
    bundle: &str,
    prefix: &str,
) -> rusqlite::Result<Vec<(String, Option<String>)>> {
    let n = i64::try_from(prefix.chars().count()).unwrap_or(i64::MAX);
    let mut st = tx.prepare(
        "SELECT dedupe_key, feed_id FROM alerts WHERE bundle_id = ?1 AND kind = 'bundle_guardrail'
           AND (state = 'open' OR resolved_by_hand = 1) AND substr(dedupe_key, 1, ?3) = ?2",
    )?;
    st.query_map(rusqlite::params![bundle, prefix, n], |r| {
        Ok((r.get(0)?, r.get(1)?))
    })?
    .collect()
}

/// The public-suffix step of a build's commit (#49): the rules it read go into
/// `bundle_psl_hits`, rows whose rule left the bundle and new ones past [`MAX_PSL_HITS`] go, and each
/// (bundle, feed) pair's grouped warning is brought in line with its current set
/// ([`psl_summarise_section`]).
#[expect(
    clippy::too_many_arguments,
    reason = "one commit's transaction, cancellations, entry store, bundle and hits"
)]
fn apply_public_suffix(
    tx: &rusqlite::Transaction<'_>,
    cancelled: &mut Cancelled<'_, '_>,
    src: &impl EntrySource,
    alerts: &crate::alerts::Alerts,
    bundle: &str,
    members: &[(String, Vec<String>)],
    hits: &[PslHit],
    ch: &mut Changes,
) -> Result<()> {
    for h in hits {
        tx.execute(
            "INSERT OR IGNORE INTO bundle_psl_hits(bundle_id, feed_id, rule_hash, suffix, icann, identity_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                bundle,
                h.identity.feed,
                h.identity.short(),
                h.suffix,
                i64::from(h.icann),
                serde_json::to_string(&h.identity).unwrap_or_default()
            ],
        )?;
    }
    let rows: Vec<(String, bool, String, String)> = {
        // Those a warning has shown come first, so the limit doesn't replace them.
        let mut st = tx.prepare(
            "SELECT feed_id, icann, rule_hash, identity_json FROM bundle_psl_hits WHERE bundle_id = ?1
             ORDER BY alerted DESC",
        )?;
        st.query_map([bundle], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    // A rule replacing another for the same suffix in this build (`||co.uk^` becoming
    // `||co.uk^$important`) inherits its acknowledgement: the suffix never left, so it isn't new.
    // A list of the suffixes shown, not an `EXISTS` for each row: SQLite takes the primary key for that
    // while `ANALYZE` has no statistics of the table, and may read all rows of the feed for each row.
    tx.execute(
        "UPDATE bundle_psl_hits SET alerted = 1 WHERE bundle_id = ?1 AND alerted = 0
           AND (feed_id, icann, suffix) IN (
             SELECT feed_id, icann, suffix FROM bundle_psl_hits WHERE bundle_id = ?1 AND alerted = 1)",
        [bundle],
    )?;
    let mut kept: BTreeMap<String, [usize; 2]> = BTreeMap::new();
    for (feed, icann, hash, ij) in rows {
        // Kept while the bundle still blocks with the rule: its feed is a member whose rule type
        // the bundle compiles as blocks, and the rule is still in the feed, not cancelled.
        let present = match serde_json::from_str::<Identity>(&ij) {
            Ok(i) => {
                members
                    .iter()
                    .any(|(f, types)| *f == feed && types.contains(&i.rule_type))
                    && entry_present(src, cancelled.view.runs, &i)?
                    && !cancelled.has(tx, &i)?
            }
            Err(_) => false,
        };
        let n = &mut kept.entry(feed.clone()).or_default()[usize::from(icann)];
        if present && *n < MAX_PSL_HITS {
            *n += 1;
        } else {
            tx.execute(
                "DELETE FROM bundle_psl_hits WHERE bundle_id = ?1 AND feed_id = ?2 AND rule_hash = ?3",
                rusqlite::params![bundle, feed, hash],
            )?;
        }
    }
    for prefix in [psl_key(bundle, ""), psl_private_key(bundle, "")] {
        for (_, feed) in open_or_by_hand_with_prefix(tx, bundle, &prefix)? {
            if let Some(f) = feed {
                kept.entry(f).or_default();
            }
        }
    }
    for feed in kept.into_keys() {
        psl_summarise_section(tx, alerts, bundle, &feed, true, ch)?;
        psl_summarise_section(tx, alerts, bundle, &feed, false, ch)?;
    }
    Ok(())
}

/// Brings one `(bundle, feed, icann)` grouped public-suffix alert in line with its rows: ICANN
/// suffixes alert as `Warning` under `public_suffix`, while PSL private-section suffixes record
/// as `Info` under `public_suffix_private`.
fn psl_summarise_section(
    tx: &rusqlite::Transaction<'_>,
    alerts: &crate::alerts::Alerts,
    bundle: &str,
    feed: &str,
    icann: bool,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    let key = if icann {
        psl_key(bundle, feed)
    } else {
        psl_private_key(bundle, feed)
    };
    let section = if icann { "icann" } else { "private" };
    let severity = if icann { Severity::Warning } else { Severity::Info };
    // suffix, rules, shown by the alert already
    let rows: Vec<(String, i64, bool)> = {
        let mut st = tx.prepare(
            "SELECT suffix, count(*), max(alerted) FROM bundle_psl_hits
              WHERE bundle_id = ?1 AND feed_id = ?2 AND icann = ?3
              GROUP BY suffix ORDER BY suffix",
        )?;
        st.query_map(rusqlite::params![bundle, feed, i64::from(icann)], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    if rows.is_empty() {
        alerts.resolve_in(tx, &key, Some(&json!({"suffixes": 0})), ch)?;
        return Ok(());
    }
    let total = rows.len();
    let rules: i64 = rows.iter().map(|r| r.1).sum();
    let at_least = usize::try_from(rules).is_ok_and(|n| n >= MAX_PSL_HITS);
    let added: Vec<&str> = rows.iter().filter(|r| !r.2).map(|r| r.0.as_str()).collect();
    let all: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    let digest = picket_api::ids::object_id(all.join("\n").as_bytes())[..16].to_string();
    let detail = json!({
        "warning": "public_suffix",
        "section": section,
        "bundle": bundle,
        "feed": feed,
        "suffixes": total,
        "rules": rules,
        "at_least": at_least,
        "preview": all.iter().take(PSL_PREVIEW).collect::<Vec<_>>(),
        "more": total.saturating_sub(PSL_PREVIEW),
        "added": added.iter().take(PSL_PREVIEW).collect::<Vec<_>>(),
        "added_count": added.len(),
        "suffix_digest": digest,
    });
    let or_more = if at_least { "at least " } else { "" };
    let (named, by) = (names::bundle(bundle), names::feed(feed));
    let title = if icann {
        format!(
            "Bundle {named} blocks {or_more}{total} public suffix{} (feed {by})",
            if total == 1 { "" } else { "es" }
        )
    } else {
        format!(
            "Bundle {named} blocks {or_more}{total} private public suffix{} (feed {by})",
            if total == 1 { "" } else { "es" }
        )
    };
    let current: Option<(String, Option<String>, Option<i64>)> = tx
        .query_row(
            "SELECT state, json_extract(details_json, '$.suffix_digest'), json_extract(details_json, '$.rules')
             FROM alerts WHERE dedupe_key = ?1",
            [&key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let shown = match current {
        Some((state, old, old_rules)) if state == "open" || added.is_empty() => {
            // Open: the summary follows the set. Resolved by hand with nothing new: it stays
            // resolved (its summary still follows, so reading it shows the current set). A rule
            // added or removed for a suffix already listed changes only the rule count.
            if old.as_deref() != Some(digest.as_str()) || old_rules != Some(rules) {
                alerts.update_summary_in(tx, &key, &title, &detail, ch)?;
            }
            state == "open"
        }
        // New, or resolved and a suffix it hasn't shown entered: raised (reopened).
        _ => {
            let spec = RaiseSpec::new("bundle_guardrail", severity, key.clone(), title, detail)
                .bundle(bundle.to_string())
                .feed(feed.to_string());
            alerts.raise_in(tx, &spec, ch)?.is_some()
        }
    };
    if shown && !added.is_empty() {
        tx.execute(
            "UPDATE bundle_psl_hits SET alerted = 1
              WHERE bundle_id = ?1 AND feed_id = ?2 AND icann = ?3 AND alerted = 0",
            rusqlite::params![bundle, feed, i64::from(icann)],
        )?;
    }
    Ok(())
}

/// A deleted bundle's public-suffix rows go and its grouped warnings resolve (#49).
pub fn retire_public_suffix(
    tx: &rusqlite::Transaction<'_>,
    alerts: &crate::alerts::Alerts,
    bundle: &str,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM bundle_psl_hits WHERE bundle_id = ?1", [bundle])?;
    for prefix in [psl_key(bundle, ""), psl_private_key(bundle, "")] {
        for (key, _) in open_or_by_hand_with_prefix(tx, bundle, &prefix)? {
            alerts.resolve_in(tx, &key, Some(&json!({"bundle_deleted": true})), ch)?;
        }
    }
    Ok(())
}

/// Stores a cancelling rule the scan found, replacing what its row said.
const CANCELLER_UPSERT: &str = "INSERT INTO bundle_cancellers(bundle_id, feed_id, rule_hash, identity_json,
       cancelled, proven, exhaustive, sample_json, own_name, scan_cut, unsupported)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
     ON CONFLICT (bundle_id, feed_id, rule_hash) DO UPDATE SET cancelled = excluded.cancelled,
       alerted = alerted AND unsupported = excluded.unsupported, unsupported = excluded.unsupported,
       own_name = excluded.own_name, proven = excluded.proven, exhaustive = excluded.exhaustive,
       sample_json = excluded.sample_json, scan_cut = excluded.scan_cut";

/// Adds what a sweep of the changed keys found to a row whose count still holds (no rule of
/// another feed left): the larger count, as a lower bound, proven once either read proved it.
const CANCELLER_MERGE: &str = "INSERT INTO bundle_cancellers(bundle_id, feed_id, rule_hash, identity_json,
       cancelled, proven, exhaustive, sample_json, own_name, scan_cut, unsupported)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
     ON CONFLICT (bundle_id, feed_id, rule_hash) DO UPDATE SET exhaustive = 0,
       proven = proven OR excluded.proven, cancelled = max(cancelled, excluded.cancelled),
       own_name = own_name OR excluded.own_name, scan_cut = scan_cut OR excluded.scan_cut,
       sample_json = CASE WHEN proven = 0 OR sample_json = '[]' OR excluded.own_name > own_name THEN excluded.sample_json
                     ELSE sample_json END";

/// The cross-feed cancellation step of a build's commit (#1345): the cancelling rules the scan
/// found go into `bundle_cancellers`, replacing every row when the scan covered the whole bundle
/// ([`Coverage::Whole`]) and adding to them otherwise: a rule the scan didn't check isn't gone,
/// but its count is no longer exact. The rewrite exceptions are all in every build's
/// findings, whatever the scan covered: a row of one that isn't found goes. Rows of rules it checked
/// in full and found cancelling nothing, and of rules that left the bundle, go; and each (bundle, feed) pair's grouped warning
/// is brought in line with its rows ([`cancel_summarise`]). `compiled`: per member feed, the rule types the bundle
/// compiles from it.
#[expect(
    clippy::too_many_arguments,
    reason = "one commit's transaction, entry store, bundle, runs and findings"
)]
fn apply_cancellations(
    tx: &rusqlite::Transaction<'_>,
    src: &impl EntrySource,
    alerts: &crate::alerts::Alerts,
    bundle: &str,
    purpose: BundlePurpose,
    compiled: &[(String, Vec<String>)],
    runs: &Runs,
    findings: &Findings,
    ch: &mut Changes,
) -> Result<()> {
    let isolated = isolates_feeds(purpose);
    let mut feeds: BTreeSet<String> = BTreeSet::new();
    for i in &findings.cleared {
        tx.prepare_cached(
            "DELETE FROM bundle_cancellers WHERE bundle_id = ?1 AND feed_id = ?2 AND rule_hash = ?3",
        )?
        .execute(rusqlite::params![bundle, i.feed, i.short()])?;
        feeds.insert(i.feed.clone());
    }
    for i in &findings.unproven {
        tx.prepare_cached(
            "UPDATE bundle_cancellers SET proven = 0, cancelled = 0, exhaustive = 0, own_name = 0, sample_json = '[]'
              WHERE bundle_id = ?1 AND feed_id = ?2 AND rule_hash = ?3",
        )?
        .execute(rusqlite::params![bundle, i.feed, i.short()])?;
    }
    let mut found: HashSet<(String, String)> = HashSet::new();
    let rewrites = findings.rewrite_cancellers.iter().map(|f| (f, false));
    for (f, unsupported) in findings.cancellers.iter().map(|f| (f, isolated)).chain(rewrites) {
        let hash = f.ident.short();
        let sql = if f.merge {
            CANCELLER_MERGE
        } else {
            CANCELLER_UPSERT
        };
        tx.prepare_cached(sql)?.execute(rusqlite::params![
            bundle,
            f.ident.feed,
            hash,
            serde_json::to_string(&f.ident).unwrap_or_default(),
            i64::try_from(f.count).unwrap_or(i64::MAX),
            f.proven,
            f.exhaustive,
            serde_json::to_string(&f.sample).unwrap_or_else(|_| "[]".into()),
            f.own_name,
            f.cut,
            unsupported,
        ])?;
        found.insert((f.ident.feed.clone(), hash));
    }
    let rows: Vec<(String, String, String, bool)> = {
        let mut st = tx.prepare(
            "SELECT feed_id, rule_hash, identity_json, unsupported FROM bundle_cancellers WHERE bundle_id = ?1",
        )?;
        st.query_map([bundle], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    let rewrite = |ij: &str| {
        let ident = serde_json::from_str::<Identity>(ij).ok();
        ident
            .and_then(|i| i.rule())
            .is_some_and(|r| r.is_rewrite() && !r.is_badfilter())
    };
    for (feed, hash, ij, unsupported) in rows {
        let checked = found.contains(&(feed.clone(), hash.clone()));
        let keep = match &findings.cancel_coverage {
            // Also what an earlier purpose of the bundle left.
            _ if isolated != unsupported || rewrite(&ij) => checked,
            Coverage::Whole => checked,
            Coverage::Feeds(scanned) if scanned.contains(&feed) => checked,
            // Kept while the bundle still compiles the rule: its feed is a member the bundle
            // compiles the rule's type from, and the rule is still in the feed.
            _ => match serde_json::from_str::<Identity>(&ij) {
                Ok(i) => {
                    compiled
                        .iter()
                        .any(|(f, types)| *f == feed && types.contains(&i.rule_type))
                        && entry_present(src, runs, &i)?
                }
                Err(_) => false,
            },
        };
        if !keep {
            tx.execute(
                "DELETE FROM bundle_cancellers WHERE bundle_id = ?1 AND feed_id = ?2 AND rule_hash = ?3",
                rusqlite::params![bundle, feed, hash],
            )?;
        } else if !checked && findings.cancel_coverage == Coverage::Partial {
            // Kept without this scan checking it: the bundle changed since its count was exact.
            tx.prepare_cached(
                "UPDATE bundle_cancellers SET exhaustive = 0
                  WHERE bundle_id = ?1 AND feed_id = ?2 AND rule_hash = ?3 AND exhaustive = 1",
            )?
            .execute(rusqlite::params![bundle, feed, hash])?;
        }
        feeds.insert(feed);
    }
    for prefix in [cancel_key(bundle, ""), unsupported_key(bundle, "")] {
        for (_, feed) in open_or_by_hand_with_prefix(tx, bundle, &prefix)? {
            feeds.extend(feed);
        }
    }
    for feed in feeds {
        for unsupported in [false, true] {
            cancel_summarise(tx, src, alerts, bundle, unsupported, &feed, runs, ch)?;
        }
    }
    Ok(())
}

/// Brings one (bundle, feed) grouped warning, on the rules that cancel rules of other feeds or on the
/// `unsupported` exceptions, in line with its rows, as
/// the public-suffix warnings are ([`psl_summarise_section`]): open, its summary follows them;
/// resolved by hand, it stays resolved until a rule it hasn't shown enters, which reopens it; no
/// rows left, it resolves.
#[expect(
    clippy::too_many_arguments,
    reason = "one commit's transaction, entry store, bundle, feed and runs"
)]
fn cancel_summarise(
    tx: &rusqlite::Transaction<'_>,
    src: &impl EntrySource,
    alerts: &crate::alerts::Alerts,
    bundle: &str,
    unsupported: bool,
    feed: &str,
    runs: &Runs,
    ch: &mut Changes,
) -> Result<()> {
    let key = if unsupported {
        unsupported_key(bundle, feed)
    } else {
        cancel_key(bundle, feed)
    };
    // identity, cancelled, proven, exhaustive, shown by the alert already, at an own name; those at
    // an own name first, then most cancelled
    let rows: Vec<(String, i64, bool, bool, bool, bool)> = {
        let mut st = tx.prepare(
            "SELECT identity_json, cancelled, proven, exhaustive, alerted, own_name FROM bundle_cancellers
              WHERE bundle_id = ?1 AND feed_id = ?2 AND unsupported = ?3
              ORDER BY own_name DESC, cancelled DESC, rule_hash",
        )?;
        st.query_map(rusqlite::params![bundle, feed, unsupported], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    if rows.is_empty() {
        alerts.resolve_in(tx, &key, Some(&json!({"cancellers": 0})), ch)?;
        return Ok(());
    }
    let total = rows.len();
    let unproven = rows.iter().filter(|r| !r.2).count();
    // Summed over the rules: two rules cancelling one rule make two cancellations.
    let cancellations = rows.iter().fold(0i64, |n, r| n.saturating_add(r.1));
    let exhaustive = rows.iter().all(|r| r.2 && r.3);
    let added = rows.iter().any(|r| !r.4);
    let mut preview = Vec::new();
    for (ij, n, proven, exh, ..) in rows.iter().take(CANCEL_PREVIEW) {
        let listed = match serde_json::from_str::<Identity>(ij) {
            Ok(i) => src.identity_at((&i.feed, read_at(runs, &i.feed)), &i.ident())?,
            Err(_) => None,
        };
        // Bounded, so the details stay within an alert's: a feed's line can be long.
        let (rule, line) = listed.map_or((None, None), |(r, l)| {
            (Some(crate::util::sanitize_for_message(&r, PREVIEW_RULE_BYTES)), l)
        });
        preview
            .push(json!({"rule": rule, "line": line, "cancelled": n, "proven": proven, "exhaustive": exh}));
    }
    let detail = json!({
        "warning": if unsupported { "unsupported_exception" } else { "cross_feed_cancellation" },
        "bundle": bundle,
        "feed": feed,
        "cancellers": total,
        "cancellations": cancellations,
        "exhaustive": exhaustive,
        "unproven": unproven,
        "own_name": rows.iter().filter(|r| r.5).count(),
        "preview": preview,
        "more": total.saturating_sub(CANCEL_PREVIEW),
    });
    // An exception that misses only names nothing in the feed names is worth no warning.
    let own = rows.iter().filter(|r| r.5 || !r.2).count();
    let (title, severity) = if unsupported {
        let severity = if own > 0 {
            Severity::Warning
        } else {
            Severity::Info
        };
        (unsupported_title(bundle, feed, own, total), severity)
    } else {
        let title = cancel_title(bundle, feed, total, unproven, cancellations, exhaustive);
        (title, Severity::Warning)
    };
    let current: Option<(String, String)> = tx
        .query_row(
            "SELECT state, details_json FROM alerts WHERE dedupe_key = ?1",
            [&key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let shown = match current {
        Some((state, old)) if state == "open" || !added => {
            if serde_json::from_str::<Value>(&old).ok().as_ref() != Some(&detail) {
                if crate::alerts::Alerts::open_severity_in(tx, &key)?.is_some_and(|s| s != severity) {
                    alerts.reclassify_in(tx, &key, severity, &title, &detail, ch)?;
                } else {
                    alerts.update_summary_in(tx, &key, &title, &detail, ch)?;
                }
            }
            state == "open"
        }
        // New, or resolved and a rule it hasn't shown entered: raised (reopened).
        _ => {
            let spec = RaiseSpec::new("bundle_guardrail", severity, key.clone(), title, detail)
                .bundle(bundle.to_string())
                .feed(feed.to_string());
            alerts.raise_in(tx, &spec, ch)?.is_some()
        }
    };
    if shown && added {
        tx.execute(
            "UPDATE bundle_cancellers SET alerted = 1
              WHERE bundle_id = ?1 AND feed_id = ?2 AND unsupported = ?3 AND alerted = 0",
            rusqlite::params![bundle, feed, unsupported],
        )?;
    }
    Ok(())
}

/// The exceptions a build of block bundle `bundle` couldn't fully apply, once its findings are in.
pub fn left_out(
    c: &rusqlite::Connection,
    bundle: &str,
    purpose: BundlePurpose,
    too_many: &super::source::LeftOutExceptions,
) -> rusqlite::Result<i64> {
    if !isolates_feeds(purpose) {
        return Ok(0);
    }
    let rows: i64 = c.query_row(
        "SELECT count(*) FROM bundle_cancellers WHERE bundle_id = ?1 AND unsupported = 1",
        [bundle],
        |r| r.get(0),
    )?;
    Ok(rows.saturating_add(i64::try_from(too_many.count()).unwrap_or(i64::MAX)))
}

/// The first [`CANCEL_PREVIEW`] things [`left_out`] counts: too many exceptions to check, then, each
/// with its feed, the exceptions as their feeds write them and what the other caps leave out. For
/// [`names::written`].
pub fn left_out_sample(
    tx: &rusqlite::Connection,
    view: &View<'_>,
    too_many: &super::source::LeftOutExceptions,
) -> Result<Vec<String>> {
    let src = view.entries().open(tx);
    let mut out = Vec::new();
    if too_many.unchecked {
        out.push(format!(
            "its feeds together have more than {MAX_CANCELLERS} exceptions, too many to check"
        ));
    }
    if too_many.past_rich {
        out.push("its feeds have more rules with conditions than a bundle holds".into());
    }
    let mut st = tx.prepare(
        "SELECT identity_json FROM bundle_cancellers
          WHERE bundle_id = ?1 AND unsupported = 1
          ORDER BY own_name DESC, cancelled DESC, feed_id, rule_hash LIMIT ?2",
    )?;
    let rows = st.query_map(rusqlite::params![view.spec.id, CANCEL_PREVIEW], |r| {
        r.get::<_, String>(0)
    })?;
    for ij in rows {
        let i: Identity = serde_json::from_str(&ij?)?;
        let line = src.identity_at((&i.feed, read_at(view.runs, &i.feed)), &i.ident())?;
        let rule = line.map_or(i.key, |(rule, _)| rule);
        out.push(format!(
            "{} (feed {})",
            crate::util::sanitize_for_message(&rule, LEFT_OUT_RULE_BYTES),
            names::feed(&i.feed)
        ));
    }
    let under = |what: &str, (feed, key): &(String, String)| {
        let name = crate::util::sanitize_for_message(&reverse_dotted(key), LEFT_OUT_RULE_BYTES);
        format!("{what} {name} (feed {})", names::feed(feed))
    };
    out.extend(too_many.conditional.iter().map(|b| under("the exception for", b)));
    out.extend(
        too_many
            .blocks
            .iter()
            .map(|b| under("exceptions to the block of", b)),
    );
    out.extend(
        too_many
            .feeds
            .iter()
            .map(|f| format!("every exception of feed {}", names::feed(f))),
    );
    out.truncate(CANCEL_PREVIEW);
    Ok(out)
}

/// Why the exception of a stored row leaves blocks of its feed whole.
pub fn cause_of(identity_json: &str) -> Option<Unsupported> {
    let i: Identity = serde_json::from_str(identity_json).ok()?;
    Some(unsupported_cause(&i.rule()?))
}

/// A grouped unsupported-exception alert's title: `own` of the feed's `total` such exceptions leave
/// a block of a name one of the rules names, or may; the others miss only names below theirs that a
/// wildcard or regular expression also reaches.
fn unsupported_title(bundle: &str, feed: &str, own: usize, total: usize) -> String {
    let (bundle, feed) = (names::bundle(bundle), names::feed(feed));
    let count = |n: usize| format!("{n} exception{}", if n == 1 { "" } else { "s" });
    let rest = total.saturating_sub(own);
    let some = "every name they match";
    match (own, rest) {
        (0, _) => format!(
            "{} in feed {feed} can't exempt {some} in bundle {bundle}",
            count(rest)
        ),
        (_, 0) => format!(
            "{} in feed {feed} can't fully apply in bundle {bundle}: the blocks stay",
            count(own)
        ),
        _ => format!(
            "{} in feed {feed} can't fully apply in bundle {bundle}: the blocks stay; {rest} more can't exempt {some}",
            count(own)
        ),
    }
}

/// A grouped cross-feed cancellation warning's title: how many of `feed`'s rules cancel rules of
/// other feeds, how many cancellations they make ("at least" when the count is a lower bound; a
/// rule two of them cancel counts twice), and how many more may.
fn cancel_title(
    bundle: &str,
    feed: &str,
    total: usize,
    unproven: usize,
    cancellations: i64,
    exhaustive: bool,
) -> String {
    let rules = |n: usize| format!("{n} rule{}", if n == 1 { "" } else { "s" });
    let proven = total.saturating_sub(unproven);
    let may = "may cancel rules of other feeds";
    let why = "not proven within the scan's limits";
    let (bundle, feed) = (names::bundle(bundle), names::feed(feed));
    if proven == 0 {
        return format!(
            "{} in feed {feed} {may} in bundle {bundle} ({why})",
            rules(unproven)
        );
    }
    let count = format!(
        "{}{cancellations} cancellation{}",
        if exhaustive { "" } else { "at least " },
        if cancellations == 1 { "" } else { "s" }
    );
    let cancel = if proven == 1 { "cancels" } else { "cancel" };
    let title = format!(
        "{} in feed {feed} {cancel} rules of other feeds in bundle {bundle}",
        rules(proven)
    );
    if unproven > 0 {
        format!("{title} ({count}); {unproven} more {may} ({why})")
    } else if !exhaustive {
        format!("{title} ({count}; the scan couldn't check them all)")
    } else {
        format!("{title} ({count})")
    }
}

/// A deleted bundle's cancelling-rule rows go and its grouped cancellation warnings resolve.
pub fn retire_cancellations(
    tx: &rusqlite::Transaction<'_>,
    alerts: &crate::alerts::Alerts,
    bundle: &str,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM bundle_cancellers WHERE bundle_id = ?1", [bundle])?;
    for prefix in [cancel_key(bundle, ""), unsupported_key(bundle, "")] {
        for (key, _) in open_or_by_hand_with_prefix(tx, bundle, &prefix)? {
            alerts.resolve_in(tx, &key, Some(&json!({"bundle_deleted": true})), ch)?;
        }
    }
    Ok(())
}

/// The dedupe key of `bundle`'s aggregate `bundle_guardrail` warning `what`.
pub fn aggregate_key(bundle: &str, what: &str) -> String {
    format!("bundle_guardrail:{bundle}:{what}")
}

/// The aggregate warnings of the patterns pass ([`super::assemble::patterns_step`]).
pub const PATTERN_AGGREGATES: [&str; 7] = [
    "too_many_patterns",
    "too_many_mappings",
    "patterns_over_budget",
    "patterns_past_limits",
    "patterns_too_large",
    "entities",
    "too_many_conditions",
];

/// The aggregate warnings of a build's other passes, but for [`incomplete_key`]'s.
pub const OTHER_AGGREGATES: [&str; 3] = ["cancel_scan", "cant_split", "too_many_exceptions"];

/// A deleted bundle's broad-rule alerts (those resolved by hand too, so they can't be reopened),
/// aggregate `bundle_guardrail` warnings and hot-tier over-budget warning resolve. The aggregate
/// keys are listed, not matched by prefix: the browser lists' `bundle_guardrail:list:` keys would
/// match a bundle named `list`.
pub fn retire_build_warnings(
    tx: &rusqlite::Transaction<'_>,
    alerts: &crate::alerts::Alerts,
    bundle: &str,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    let broad: Vec<String> = {
        let mut st = tx.prepare(
            "SELECT dedupe_key FROM alerts WHERE bundle_id = ?1 AND kind IN ('broad_block', 'broad_allow')
               AND (state = 'open' OR resolved_by_hand = 1)",
        )?;
        st.query_map([bundle], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let aggregates = OTHER_AGGREGATES
        .into_iter()
        .chain(PATTERN_AGGREGATES)
        .map(|what| aggregate_key(bundle, what));
    let others = [
        incomplete_key(bundle),
        super::commit::large_overrides_key(bundle),
        super::commit::hot_over_budget_key(bundle),
    ];
    let detail = json!({"bundle_deleted": true});
    for key in broad.into_iter().chain(aggregates).chain(others) {
        alerts.resolve_in(tx, &key, Some(&detail), ch)?;
    }
    super::major::retire(tx, alerts, bundle, &detail, ch)
}

/// An aggregate `bundle_guardrail` condition for `bundle` (raised with `detail` when `on`).
pub fn aggregate(
    bundle: &str,
    what: &str,
    on: bool,
    title: String,
    detail: Value,
) -> (String, Option<RaiseSpec>) {
    debug_assert!(
        OTHER_AGGREGATES.contains(&what) || PATTERN_AGGREGATES.contains(&what),
        "a deleted bundle's {what} warning would stay open"
    );
    let key = aggregate_key(bundle, what);
    let spec = on.then(|| {
        RaiseSpec::new("bundle_guardrail", Severity::Warning, key.clone(), title, {
            let mut d = detail;
            if let Some(o) = d.as_object_mut() {
                o.insert("bundle".into(), json!(bundle));
                o.insert("warning".into(), json!(what));
            }
            d
        })
        .bundle(bundle.to_string())
    });
    (key, spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psl_candidates_include_listed_names_and_wildcard_children() {
        assert!(is_public_suffix_candidate("co.uk"));
        assert!(is_public_suffix_candidate("github.io"));
        assert!(!is_public_suffix_candidate("example.com"));
        for (line, want) in [
            ("||sch.uk^", Some(Breadth::PublicSuffix)),
            ("||a.sch.uk^", Some(Breadth::PublicSuffix)),
            ("||b.a.sch.uk^", None),
            ("||city.kawasaki.jp^", None),
            ("||compute.amazonaws.com^", None),
            ("|sch.uk^", None),
        ] {
            assert_eq!(breadth(&rule(line)), want, "{line}");
        }
        let a = Identity::of("f", "dns", "name", "org.example", 3, "{}");
        assert_eq!(a.short(), a.clone().short());
        assert_eq!(a.short().len(), 16);
    }

    fn rule(line: &str) -> Rule {
        match picket_rules::classify::classify_adblock_line(line, false) {
            picket_rules::classify::Line::Items(v) => match v.into_iter().next() {
                Some(picket_rules::classify::Item::Rule(r)) => r,
                o => panic!("{line}: {o:?}"),
            },
            o => panic!("{line}: {o:?}"),
        }
    }

    fn row(line: &str, feed: &str) -> Row {
        let rule = rule(line);
        Row::staged(
            OrderKey {
                position: 0,
                line_no: 1,
                rule_type: rule.rule_type.as_str(),
                kind: rule.kind.as_str(),
                key: rule.key.clone(),
                flags: rule.flags.bits(),
                value_json: String::new(),
            },
            feed.into(),
            rule,
            String::new(),
            0,
        )
    }

    #[test]
    fn broad_block_severity_follows_the_feed_and_the_audience() {
        for l in [
            "$client=kids-tablet",
            "||com^$ctag=kids",
            "/./$client=kids-tablet,dnstype=A",
        ] {
            assert!(is_broad(&rule(l)), "{l}");
            assert_eq!(broad_block_severity(&rule(l), false), Severity::Warning, "{l}");
            // A downloaded feed's (kept by `client_rules: keep`) stays critical.
            assert_eq!(broad_block_severity(&rule(l), true), Severity::Critical, "{l}");
        }
        for l in [
            "$client=~kids-tablet",
            "$client=10.0.0.0/8",
            "$dnstype=A",
            "||com^",
        ] {
            assert_eq!(broad_block_severity(&rule(l), false), Severity::Critical, "{l}");
        }
    }

    /// The samples of a report don't depend on where its pages end.
    #[test]
    fn samples_are_those_of_one_page() {
        for own in [None, Some(0), Some(3), Some(8)] {
            // As the scan samples blocks `from..to`.
            let page = |from: usize, to: usize| -> Hits {
                let met = (from..to).filter(|b| Some(*b) != own);
                let first = own.filter(|b| (from..to).contains(b));
                let sample = first.into_iter().chain(met).take(CANCELLATION_SAMPLE);
                let sample = sample.map(|b| b.to_string()).collect();
                ((to - from) as u64, first.is_some(), sample)
            };
            let of = |pages: &[(usize, usize)]| {
                let mut p = Pending {
                    row: row("@@/^ads\\./", "b"),
                    count: 0,
                    complete: true,
                    cut: false,
                    own_name: false,
                    sample: Vec::new(),
                    own_key: None,
                };
                pages.iter().for_each(|(from, to)| p.add(page(*from, *to)));
                (p.count, p.own_name, p.sample)
            };
            for a in 0..=9 {
                for b in a..=9 {
                    assert_eq!(of(&[(0, a), (a, b), (b, 9)]), of(&[(0, 9)]), "{own:?} {a} {b}");
                }
            }
        }
    }

    /// Whatever the pairs cost, the pages of a scan end, and each exception meets each block pattern once;
    /// only a pair that alone doesn't fit a step is given up.
    #[test]
    fn pages_meet_every_pair_once() {
        let fit = SCAN_WORK_PER_STEP;
        for (exceptions, patterns) in [(1, 1), (3, 700), (700, 3), (90, 130), (1, 0)] {
            for (prepare, pair) in [
                (0, 0),
                (fit / 100, 1),
                (fit / 100, fit / 50),
                (0, fit / 2),
                (fit, fit),
            ] {
                let mut met = vec![0; exceptions * patterns];
                let (mut page, mut steps, mut given_up) = (Some(Page::FIRST), 0, 0);
                while let Some(p) = page {
                    steps += 1;
                    let (who, what) = (p.exceptions(exceptions), p.patterns(patterns));
                    let pairs = who.len() as u64 * what.len() as u64;
                    let cost = what.len() as u64 * prepare + pairs * pair;
                    if cost > fit {
                        if let Some(smaller) = p.smaller(exceptions, patterns) {
                            page = Some(smaller);
                            continue;
                        }
                        given_up += pairs;
                    }
                    for e in who {
                        for b in what.clone() {
                            met[e * patterns + b] += 1;
                        }
                    }
                    page = p.next(exceptions, patterns, cost < fit / 4);
                }
                let case = (exceptions, patterns, prepare, pair, steps);
                assert!(met.iter().all(|n| *n == 1), "{case:?}");
                let alone = if prepare + pair > fit { met.len() as u64 } else { 0 };
                assert_eq!(given_up, alone, "{case:?}");
                assert!(steps <= 4 * met.len() + 60, "{case:?}");
            }
        }
        // With no work left, one page takes the rest.
        let rest = Page {
            pattern: 5,
            exception: 7,
            ..Page::FIRST
        }
        .rest();
        assert_eq!((rest.exceptions(9), rest.patterns(8)), (0..9, 5..8));
        assert_eq!(rest.next(9, 8, true), None);
        // Only a page that isn't taken again spends steps on own names.
        assert_eq!(rest.own_names(7, 0, 9, 8), 7);
        assert_eq!(Page::FIRST.own_names(7, 0, 9, 8), 7);
        assert_eq!(Page::FIRST.own_names(7, 1, 9, 8), 0);
        assert_eq!(Page::FIRST.own_names(7, 1, 1, 1), 7);
    }

    /// Past the limit of the look at own names a build goes on: it finds what the scan can say without it and
    /// lists the other exceptions as unchecked.
    #[test]
    fn exceptions_whose_names_were_not_looked_at_are_unchecked() {
        let mut rules: Vec<Rule> = (0..20).map(|i| rule(&format!("||a{i}*.example.com^"))).collect();
        rules.push(rule("||own.lan^|"));
        rules.extend((0..10).map(|i| rule(&format!("@@||a{i}x.example.com^"))));
        rules.push(rule("@@||a.own.lan^"));
        let feeds = vec!["f"; rules.len()];
        let own = |own_names| {
            let limits = ScanLimits {
                work: 0,
                own_names,
                ..ScanLimits::default()
            };
            let report = scan(true, &rules, &feeds, limits);
            assert!(report.capped, "the warning on an incomplete scan is raised");
            assert_eq!(report.cancellers.len(), 11, "each exception is listed");
            assert!(report.cancellers.iter().all(|c| c.proven == c.own_name));
            let own = report.cancellers.iter().filter(|c| c.own_name).count();
            (own, report.own_names_cut.is_some())
        };
        assert_eq!(own(10_000), (11, false));
        assert_eq!(own(0), (1, true));
    }

    #[test]
    fn exception_patterns_report_only_what_the_scan_proved() {
        let pending = |count, complete| Pending {
            row: row("@@/^ads\\./", "b"),
            count,
            complete,
            cut: !complete,
            own_key: None,
            own_name: false,
            sample: Vec::new(),
        };
        assert!(pending(0, true).into_found(true).is_none(), "a complete negative");
        assert!(
            pending(0, true).into_found(false).is_none(),
            "nothing new among the changed keys"
        );
        let f = pending(0, false).into_found(true).expect("unchecked: may cancel");
        assert!(!f.proven && !f.exhaustive);
        let f = pending(3, true).into_found(false).unwrap();
        assert!(
            f.proven && !f.exhaustive,
            "the changed keys' count is a lower bound"
        );
        let f = pending(3, false).into_found(true).unwrap();
        assert!(
            f.proven && !f.exhaustive,
            "a count of a cut scan is a lower bound"
        );
        let f = pending(3, true).into_found(true).unwrap();
        assert!(f.proven && f.exhaustive);
        // Samples gather across sweep pages, bounded.
        let mut p = pending(0, true);
        for _ in 0..3 {
            p.add((2, false, vec!["x (a)".into(), "y (a)".into()]));
        }
        assert_eq!(p.count, 6);
        assert_eq!(p.sample.len(), CANCELLATION_SAMPLE);
        // What it meets at an own name leads the sample.
        p.add((1, true, vec!["own (a)".into()]));
        assert_eq!(
            (p.sample.len(), p.sample[0].as_str()),
            (CANCELLATION_SAMPLE, "own (a)")
        );
    }

    #[test]
    fn the_incomplete_warning_names_its_reasons_and_resolves_only_on_whole_coverage() {
        let gaps: BTreeSet<&'static str> = [gap::BELOW, gap::WORK].into();
        let Some(Some(spec)) = incomplete_condition("b1", &gaps, false) else {
            panic!("a gap raises the warning, whatever the coverage");
        };
        assert_eq!(spec.dedupe_key, incomplete_key("b1"));
        assert_eq!(spec.details["reasons"], json!(["below_cap", "work"]));
        assert!(spec.title.contains("work budget"), "{}", spec.title);
        let none = BTreeSet::new();
        assert!(
            matches!(incomplete_condition("b1", &none, true), Some(None)),
            "a complete scan of the whole bundle resolves it"
        );
        assert!(
            incomplete_condition("b1", &none, false).is_none(),
            "a complete scan of the changed keys only leaves it standing"
        );
    }

    #[test]
    fn the_unsupported_title_leads_with_the_exceptions_whose_own_name_stays() {
        let some = "every name they match";
        let (b, f) = (names::bundle("b"), names::feed("f"));
        assert_eq!(
            unsupported_title("b", "f", 1, 1),
            format!("1 exception in feed {f} can't fully apply in bundle {b}: the blocks stay")
        );
        assert_eq!(
            unsupported_title("b", "f", 2, 195),
            format!(
                "2 exceptions in feed {f} can't fully apply in bundle {b}: the blocks stay; 193 more can't exempt {some}"
            )
        );
        assert_eq!(
            unsupported_title("b", "f", 0, 4),
            format!("4 exceptions in feed {f} can't exempt {some} in bundle {b}")
        );
    }

    #[test]
    fn the_grouped_cancellation_title_says_how_many_and_when_a_count_is_a_lower_bound() {
        let (b, f) = (names::bundle("b"), names::feed("f"));
        assert_eq!(
            cancel_title("b", "f", 1, 0, 1, true),
            format!("1 rule in feed {f} cancels rules of other feeds in bundle {b} (1 cancellation)")
        );
        assert_eq!(
            cancel_title("b", "f", 3, 0, 40, false),
            format!(
                "3 rules in feed {f} cancel rules of other feeds in bundle {b} (at least 40 cancellations; the scan couldn't check them all)"
            )
        );
        assert_eq!(
            cancel_title("b", "f", 3, 1, 7, false),
            format!(
                "2 rules in feed {f} cancel rules of other feeds in bundle {b} (at least 7 cancellations); 1 more may cancel rules of other feeds (not proven within the scan's limits)"
            )
        );
        assert_eq!(
            cancel_title("b", "f", 2, 2, 0, false),
            format!(
                "2 rules in feed {f} may cancel rules of other feeds in bundle {b} (not proven within the scan's limits)"
            )
        );
    }
}
