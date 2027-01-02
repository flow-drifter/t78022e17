//! Compile-time safety checks and allow-override warnings.
//!
//! A block-bundle key (or unassigned feed entry) gets a **warning** for each reference bundle
//! configured in `settings.safety_checks` for the feed's category (kind `warn`), and for each
//! allow bundle a profile lists with the block bundle whose downloaded feeds match it (kind
//! `allow`). A reference or allow bundle matches a key as it would a query for the key's name
//! (its rule at the name, or a subdomain rule above it, or one of its patterns), and an IP rule
//! when its range overlaps one of the bundle's IPs or CIDRs (in a reference bundle one that blocks,
//! not an exception); it takes from each member only the rule types the member selects.
//! The key keeps blocking. A warning is keyed on (reference or allow bundle, value, feed) **per
//! block bundle** (or unassigned `""` when the feed is in no block bundle); a new one raises
//! `safety_finding` (per reference bundle and feed) or `allow_override` (per allow and block
//! bundle). It resolves on its own once any of these stops holding ([`holds`]): its block bundle
//! exists and holds the feed taking the entry's rule type (or the feed remains unassigned);
//! the feed lists the entry, and the build compiles it ([`Compiled`]); `settings.safety_checks`
//! selects the reference bundle for the feed's category (or some profile pairs the allow bundle
//! with the block bundle); some feed of the reference or allow bundle matches it.
//!
//! **When:** a block bundle's build checks every key it changed and, when IP rules may have
//! changed, its IP rules ([`WarnCheck`], build steps before assembly); after the build, a build
//! that changed its definition or its IP rules re-checks its open warnings ([`ResolveJob`]: the
//! feed left, an IP rule went), and so does its deletion. A build of a reference bundle or of an
//! allow bundle (with a downloaded feed, or warnings to resolve), and a configuration change of
//! `settings.safety_checks`, feed categories, unassigned status, or allow/block profile pairings,
//! re-check ([`RecheckJob`], heavy lane P2): for each rule of the reference or allow bundle, the
//! keys at (and below, for a subdomain rule) its name; when it has patterns, every key of the
//! block bundle; its IP rules against the block bundle's; then its open warnings that no longer
//! hold. These checks add or resolve warnings only: no bundle is rebuilt.
//!
//! **Restarts:** every re-check is recorded in `warning_rechecks` before it is queued and dropped
//! when it finishes with no newer request; at start each recorded one runs again, and a pairing
//! digest other than the stored one re-checks everything ([`resume`]).
//!
//! **Bounded steps** (core.md §3): matchers load a page of keyed rules or IP rules per step
//! ([`MatcherLoad`], names only counted, IP ranges merged in sorted pages), checks take a page of keys or IP rules
//! per step, and every step applies the warning changes it found in its own transaction, so no
//! check drops or caps keys (a warning reflects the feeds, not a version: a build that fails later
//! leaves correct warnings).
//!
//! Matching looks the warn or allow bundle's names up in its feeds' stored entries ([`Names`]), whatever
//! their number, and reads its patterns through the reference matcher and its IP rules as a range index
//! (at most [`View::pattern_cap`] and [`MAX_MATCHER_IPS`]; past either the check is skipped
//! and logged). `$badfilter` inside such a bundle applies
//! to its patterns only, not to its keyed rules and addresses: a warninglist only warns.
//!
//! **Whether a check ran** (UI need A-42; core.db `safety_checks`): a build's check, once it has
//! checked every changed key, and a re-check, once it has checked a warn or allow bundle against
//! its block bundles, record per pair how it ended: checked (with the names the warn or allow
//! bundle held) or skipped as too large to load (what passed which limit). [`safety_checks`]
//! serves them per pair the configuration makes, a pair with no row or a recorded re-check being
//! pending.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Result, anyhow};
use picket_rules::badfilter::BadfilterEffect;
use picket_rules::exclusion::next_left;
use picket_rules::ip::IpRange;
use picket_rules::name::reverse_dotted;
use picket_rules::{BundleMatcher, Flags, Rule};
use rusqlite::{Connection, OptionalExtension as _, params};
use serde_json::json;

use super::BuildCx;
use super::compile::LeftOutRules;
use super::keyset::{BuildKeys, ChangedPage};
use super::source::{LocalByFeed, Row, View, badfilter_effects};
use super::spec::{self, Member, Runs, Spec};
use super::warn_names::{Count, Names};
use crate::alerts::{Changes, RaiseSpec, Severity, names};
use crate::config::model::{BundlePurpose, FeedFormat, Model, Tier};
use crate::entries::seg::{NUMERIC_PREPARE_PER_STEP, OrderedEntries};
use crate::entries::{self, Entries, EntrySource, KeyCursor, KeyFilter};
use crate::scheduler::{BoxFuture, HeavyJob, Priority, Step};

/// IP rules one warn or allow bundle may hold in memory for matching.
pub const MAX_MATCHER_IPS: usize = 2_000_000;
/// Names one step counts while loading a matcher.
pub const MATCHER_ROWS_PER_STEP: usize = 100_000;
/// Keys (or candidates) one check step looks at.
pub const KEYS_PER_STEP: usize = 2_000;
/// Feed entries one step of a pattern re-check reads.
pub const SCAN_ROWS_PER_STEP: usize = 50_000;
/// Stored records one step of a pattern re-check examines, taken or not: a feed whose records
/// the step skips (the plain addresses of an IP feed) is read in bounded steps too.
pub const SCAN_RECORDS_PER_STEP: usize = 4 * SCAN_ROWS_PER_STEP;
/// Open warnings one resolve step re-checks.
pub const OPEN_PER_STEP: usize = 2_000;
/// IP rules one step reads: a matcher's while loading, or a block bundle's while checking them.
pub const IP_ROWS_PER_STEP: usize = 50_000;

/// One indexed range: first, last, feed index.
type Ranged = (u128, u128, u32);

/// A warn or allow bundle's IP rules, indexed for overlap queries.
#[derive(Default)]
struct IpIndex {
    feeds: Vec<String>,
    /// Per family (IPv4, IPv6): ranges sorted by first address, and for each position the range
    /// with the highest last address so far.
    v4: (Vec<Ranged>, Vec<usize>),
    v6: (Vec<Ranged>, Vec<usize>),
}

impl IpIndex {
    /// From ranges sorted by (first, last), equal ones in bundle order (linear: no sort here).
    fn from_sorted(feeds: Vec<String>, v4: Vec<Ranged>, v6: Vec<Ranged>) -> IpIndex {
        let index = |v: Vec<Ranged>| {
            let mut best: Vec<usize> = Vec::with_capacity(v.len());
            for i in 0..v.len() {
                let keep = match best.last() {
                    Some(&j) if v[j].1 >= v[i].1 => j,
                    _ => i,
                };
                best.push(keep);
            }
            (v, best)
        };
        IpIndex {
            feeds,
            v4: index(v4),
            v6: index(v6),
        }
    }

    fn is_empty(&self) -> bool {
        self.v4.0.is_empty() && self.v6.0.is_empty()
    }

    /// The feed of a range overlapping `r`, if any: among the ranges starting at or before `r`'s
    /// end, the one reaching furthest.
    fn find(&self, r: &IpRange) -> Option<&str> {
        let (v, best) = if r.v4 { &self.v4 } else { &self.v6 };
        let n = v.partition_point(|x| x.0 <= r.last);
        let j = *best.get(n.checked_sub(1)?)?;
        let (_, last, feed) = v.get(j)?;
        (*last >= r.first)
            .then(|| self.feeds.get(*feed as usize).map(String::as_str))
            .flatten()
    }
}

/// IP ranges gathered a page at a time (core.md §3: no step sorts the whole set): each page is
/// sorted and merged into the sorted ranges so far in linear time; on equal ranges the earlier
/// page stays first, so the order among them is bundle order (feeds in definition order).
#[derive(Default)]
struct IpAcc {
    feeds: Vec<String>,
    v4: Vec<Ranged>,
    v6: Vec<Ranged>,
}

impl IpAcc {
    fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    fn add_page(&mut self, page: Vec<(IpRange, &str)>) {
        let (mut p4, mut p6): (Vec<Ranged>, Vec<Ranged>) = (Vec::new(), Vec::new());
        for (r, f) in page {
            let fi = match self.feeds.iter().position(|x| x == f) {
                Some(i) => i,
                None => {
                    self.feeds.push(f.to_string());
                    self.feeds.len() - 1
                }
            };
            let fi = u32::try_from(fi).unwrap_or(u32::MAX);
            if r.v4 {
                p4.push((r.first, r.last, fi));
            } else {
                p6.push((r.first, r.last, fi));
            }
        }
        for (acc, mut p) in [(&mut self.v4, p4), (&mut self.v6, p6)] {
            if p.is_empty() {
                continue;
            }
            p.sort_by_key(|a| (a.0, a.1));
            let old = std::mem::take(acc);
            let mut out = Vec::with_capacity(old.len() + p.len());
            let (mut i, mut j) = (0usize, 0usize);
            while i < old.len() || j < p.len() {
                let take_old = match (old.get(i), p.get(j)) {
                    (Some(a), Some(b)) => (a.0, a.1) <= (b.0, b.1),
                    (Some(_), None) => true,
                    _ => false,
                };
                if take_old {
                    out.push(old[i]);
                    i += 1;
                } else {
                    out.push(p[j]);
                    j += 1;
                }
            }
            *acc = out;
        }
    }

    fn finish(self) -> IpIndex {
        IpIndex::from_sorted(self.feeds, self.v4, self.v6)
    }
}

/// Why a warn or allow bundle was not loaded to check against: what passed its limit, how many it
/// had read when it did, and the limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLarge {
    /// `patterns` or `ip_rules`.
    pub over: &'static str,
    pub count: u64,
    pub limit: u64,
}

/// What matches for one warn or allow bundle.
pub struct Matcher {
    pub bundle: String,
    /// `warn` or `allow`.
    pub kind: &'static str,
    /// Its keyed rules, looked up where they are stored.
    names: Mutex<Names>,
    count: u64,
    /// Keeps its feeds readable at the runs `names` reads.
    _pin: entries::Pin,
    patterns: Option<BundleMatcher>,
    pattern_feeds: Vec<String>,
    ips: IpIndex,
}

impl Matcher {
    /// Reads `spec`'s rules at its current snapshot in one go (an allow bundle: its downloaded
    /// feeds only). Tests and small bundles; checks load through [`MatcherLoad`].
    pub fn load(entries: &Entries, c: &Connection, spec: &Spec) -> Result<Matcher> {
        let mut l = MatcherLoad::of(entries, spec);
        loop {
            if let Some(m) = l.step(c)? {
                return m.map_err(|t| anyhow!("more than {} {}", t.limit, t.over));
            }
        }
    }

    fn names(&self) -> Result<MutexGuard<'_, Names>> {
        self.names.lock().map_err(|_| anyhow!("a warning check stopped"))
    }

    /// The feed of this bundle that matches the key's name, if any.
    pub fn matches_key(&self, key: &str) -> Result<Option<String>> {
        let mut names = self.names()?;
        let (mut above, mut own) = ((Flags::NONE, None), None);
        for (at, named) in names.path(key)? {
            let Some((flags, feed)) = *named else { continue };
            if at == key {
                own = (!flags.exact().is_empty()).then_some((flags.exact(), feed));
            } else if !flags.subs().is_empty() {
                // The nearest name above comes last.
                above = (above.0.union(flags.subs_as_exact()), Some(feed));
            }
        }
        let applying = own.map_or(above.0, |(flags, _)| above.0.union(flags));
        let keyed = match applying.top_level() {
            None => false,
            Some(level) => self.kind == "allow" || !level.is_allow(),
        };
        if keyed {
            let feed = own.map(|(_, feed)| feed).or(above.1);
            return Ok(feed.and_then(|f| names.feed(f)).map(str::to_string));
        }
        drop(names);
        Ok(self.matches_pattern(key))
    }

    /// The feed of this bundle whose pattern matches the key's name, if any.
    fn matches_pattern(&self, key: &str) -> Option<String> {
        let p = self.patterns.as_ref()?;
        let name = picket_rules::RuleName::from_reversed(key).ok()?;
        let r = p.match_key_any(&name);
        let decided = match self.kind {
            "allow" => r.decisive().next().is_some(),
            _ => r.outcome == picket_rules::Outcome::Block,
        };
        if !decided {
            return None;
        }
        r.decisive()
            .next()
            .and_then(|m| self.pattern_feeds.get(m.rule).cloned())
    }

    /// The feed of this bundle whose IP rule overlaps `range`, if any.
    pub fn matches_ip(&self, range: &IpRange) -> Option<String> {
        self.ips.find(range).map(str::to_string)
    }

    /// How many names it holds.
    pub fn count(&self) -> u64 {
        self.count
    }

    fn has_patterns(&self) -> bool {
        self.patterns.is_some()
    }
}

/// Where a [`MatcherLoad`] stands.
enum LoadStage {
    /// The cut at the cap on `$denyallow` entities, over every member.
    Entities,
    /// Counting the names, unless their number is known.
    Names(Box<(Names, Count)>),
    /// The patterns, in one step (at most [`View::pattern_cap`]).
    Patterns,
    /// IP rules of the members taking `ip` rules: member index and the place in its IP rules.
    Ips {
        feed: usize,
        cursor: Option<entries::Cursor>,
    },
}

/// The members of a warn or allow bundle and the runs that last changed their feeds.
pub(crate) type Source = (Spec, Runs);

/// A [`Matcher`] read a page of keyed rules or IP rules per step (core.md §3), at one snapshot.
pub struct MatcherLoad {
    id: String,
    kind: &'static str,
    entries: Entries,
    /// The bundle with the members it checks.
    spec: Spec,
    /// Every member: what a build leaves out depends on them all.
    whole: Spec,
    runs: Runs,
    /// The runs that last changed the feeds, up to `runs`.
    changed_runs: Runs,
    /// Keeps the feeds readable at `runs`.
    pin: entries::Pin,
    stage: LoadStage,
    left_out: LeftOutRules,
    /// How many names it holds, once known.
    count: Option<u64>,
    patterns: Option<BundleMatcher>,
    pattern_feeds: Vec<String>,
    ips: IpAcc,
}

impl MatcherLoad {
    /// Starts loading bundle `id` (`None` when it is gone).
    pub fn new(entries: &Entries, model: &Model, id: &str) -> Option<MatcherLoad> {
        let def = model.bundles.get(id)?;
        Some(MatcherLoad::of(entries, &Spec::of(def, model)))
    }

    fn of(entries: &Entries, spec: &Spec) -> MatcherLoad {
        let kind = if spec.purpose == BundlePurpose::Allow {
            "allow"
        } else {
            "warn"
        };
        let mut s = spec.clone();
        if kind == "allow" {
            s.members.retain(|m| m.downloaded);
        }
        let entries::Snapshot {
            runs,
            changed_runs,
            pin,
        } = spec::snapshot(entries, spec);
        MatcherLoad {
            id: spec.id.clone(),
            kind,
            entries: entries.clone(),
            spec: s,
            runs,
            changed_runs,
            pin,
            whole: spec.clone(),
            stage: LoadStage::Entities,
            left_out: LeftOutRules::default(),
            count: None,
            patterns: None,
            pattern_feeds: Vec::new(),
            ips: IpAcc::default(),
        }
    }

    /// The names of the members whose `dns` rules the bundle takes (bundles.md §1 rule_types): one
    /// selected only for its IP rules contributes none.
    fn names(&self) -> Result<Names> {
        let view = View::new(&self.entries, &self.spec, &self.runs)?;
        let feeds = feeds_taking(&self.spec, &view, picket_rules::RuleType::Dns);
        Names::open(
            &self.entries,
            &self.spec,
            &self.runs,
            &feeds,
            self.left_out.clone(),
        )
    }

    /// What it reads. A listing read from another source is out of date.
    fn source(&self) -> Source {
        (self.spec.clone(), self.changed_runs.clone())
    }

    /// Takes the number of names from the last check that read the same.
    fn counted(mut self, compiler: &super::Compiler) -> Self {
        self.count = compiler.names_of(&self.id, &self.source());
        self
    }

    /// What it read, and has the number of names kept for the next check.
    fn remember(&self, compiler: &super::Compiler) -> Source {
        if let Some(n) = self.count {
            compiler.remember_names(&self.id, self.source(), n);
        }
        self.source()
    }

    /// One step: `Some(Ok(m))` when loaded, `Some(Err(_))` when the bundle is too large to check,
    /// `None` while there is more to read.
    pub fn step(&mut self, c: &Connection) -> Result<Option<std::result::Result<Matcher, TooLarge>>> {
        let view = View::new(&self.entries, &self.spec, &self.runs)?;
        let whole = View::new(&self.entries, &self.whole, &self.runs)?;
        let mut bad = 0u64;
        match &mut self.stage {
            LoadStage::Entities => {
                self.left_out = LeftOutRules::of(&whole, c, None)?;
                self.stage = match self.count {
                    Some(_) => LoadStage::Patterns,
                    None => LoadStage::Names(Box::new((self.names()?, Count::default()))),
                };
                Ok(None)
            }
            LoadStage::Names(at) => {
                let (names, count) = &mut **at;
                if names.count_step(c, count, MATCHER_ROWS_PER_STEP)? {
                    self.count = Some(count.names);
                    self.stage = LoadStage::Patterns;
                }
                Ok(None)
            }
            LoadStage::Patterns => {
                let pats = match whole.patterns(c, whole.pattern_cap(), &mut bad)? {
                    Ok(p) => p,
                    Err(n) => {
                        tracing::warn!(bundle = %self.id, limit = n, "warn/allow bundle has too many patterns to check");
                        return Ok(Some(Err(TooLarge {
                            over: "patterns",
                            count: n as u64 + 1,
                            limit: n as u64,
                        })));
                    }
                };
                // The others only take their place in the budget.
                let mut left_out = self.left_out.left_out(self.spec.purpose, &pats);
                let others = pats
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| self.spec.member(&r.feed).is_none());
                left_out.extend(others.map(|(i, _)| i));
                self.pattern_feeds = pats.iter().map(|r| r.feed.clone()).collect();
                self.patterns = (left_out.len() < pats.len()).then(|| {
                    BundleMatcher::new(
                        super::spec::rules_action(if self.kind == "allow" {
                            BundlePurpose::Allow
                        } else {
                            BundlePurpose::Block
                        }),
                        pats.into_iter().map(|r| r.rule).collect(),
                    )
                    .with_regex_budget(self.spec.pattern_budget)
                    .with_rules_left_out(left_out)
                    .with_public_suffix_list(crate::psl::rules_list())
                });
                self.stage = LoadStage::Ips {
                    feed: 0,
                    cursor: None,
                };
                Ok(None)
            }
            LoadStage::Ips { feed, cursor } => {
                let feeds = feeds_taking(&self.spec, &view, picket_rules::RuleType::Ip);
                let Some((f, _)) = feeds.get(*feed) else {
                    return Ok(Some(Ok(Matcher {
                        bundle: self.id.clone(),
                        kind: self.kind,
                        names: Mutex::new(self.names()?),
                        count: self.count.unwrap_or_default(),
                        _pin: self.pin.clone(),
                        patterns: self.patterns.take(),
                        pattern_feeds: std::mem::take(&mut self.pattern_feeds),
                        ips: std::mem::take(&mut self.ips).finish(),
                    })));
                };
                let (rows, next) = view.ip_page(c, f, cursor.as_ref(), IP_ROWS_PER_STEP, &mut bad)?;
                let left_out = self.left_out.left_out(self.spec.purpose, &rows);
                // As for names, an exception in a reference bundle is no address it warns about.
                let blocks_only = self.kind == "warn";
                let page: Vec<(IpRange, &str)> = rows
                    .iter()
                    .enumerate()
                    .filter(|(i, r)| {
                        !(r.rule.is_badfilter()
                            || blocks_only && r.rule.is_exception()
                            || left_out.contains(i))
                    })
                    .filter_map(|(_, r)| r.rule.ip_range().map(|ip| (ip, r.feed.as_str())))
                    .collect();
                if self.ips.len() + page.len() > MAX_MATCHER_IPS {
                    tracing::warn!(bundle = %self.id, limit = MAX_MATCHER_IPS, "warn/allow bundle has too many IP rules to check");
                    return Ok(Some(Err(TooLarge {
                        over: "ip_rules",
                        count: (self.ips.len() + page.len()) as u64,
                        limit: MAX_MATCHER_IPS as u64,
                    })));
                }
                self.ips.add_page(page);
                if next.is_none() {
                    *feed += 1;
                }
                *cursor = next;
                Ok(None)
            }
        }
    }
}

/// The view's member feeds whose `rt` rules the bundle compiles, with their snapshot runs.
fn feeds_taking(spec: &Spec, view: &View<'_>, rt: picket_rules::RuleType) -> Vec<(String, i64)> {
    view.feeds()
        .filter(|(f, _)| {
            spec.member(f)
                .is_some_and(|m| spec.compiled_types(m).contains(&rt))
        })
        .map(|(f, r)| (f.to_string(), r))
        .collect()
}

/// One warning change, applied in a transaction. Every warning belongs to one block bundle
/// (`bundle`): its identity is (kind, warn or allow bundle, value, feed, block bundle).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WarnOp {
    /// The warning holds (inserted when new, else `last_seen` refreshed).
    Hold {
        kind: &'static str,
        by_bundle: String,
        by_feed: String,
        value: String,
        feed: String,
        raw: String,
        bundle: String,
    },
    /// The warning no longer holds.
    Clear {
        kind: &'static str,
        by_bundle: String,
        value: String,
        feed: String,
        bundle: String,
    },
}

/// Synthetic `warnings.bundle_id` / `safety_checks.bundle_id` for enabled feeds that are not
/// assigned to any bundle (never a valid user bundle id; mapped to `None` / `unassigned: true`
/// at API boundaries).
pub const UNASSIGNED_TARGET: &str = "#unassigned";

/// Feeds that are not assigned to any bundle and should be safety-checked against `ref_bundle`
/// via global category settings (excluding `misp-warninglist` feeds, which cannot block).
pub fn eligible_unassigned_warn_feeds(model: &Model, ref_bundle: &str) -> BTreeSet<String> {
    if !model
        .bundles
        .get(ref_bundle)
        .is_some_and(|b| b.purpose == BundlePurpose::Reference)
    {
        return BTreeSet::new();
    }
    let assigned: BTreeSet<&str> = model
        .bundles
        .values()
        .flat_map(|b| b.feeds.iter().map(|bf| bf.feed.as_str()))
        .collect();
    model
        .feeds
        .values()
        .filter(|f| {
            !assigned.contains(f.id.as_str())
                && f.format != FeedFormat::MispWarninglist
                && model
                    .settings
                    .safety_checks
                    .for_category(f.category)
                    .iter()
                    .any(|w| w == ref_bundle)
        })
        .map(|f| f.id.clone())
        .collect()
}

/// Every feed eligible to be safety-checked against reference bundle `ref_bundle`: feeds in any
/// block bundle plus unassigned feeds, governed by global category settings, skipping
/// self-comparisons (feeds that belong to `ref_bundle` itself) and feeds assigned only to
/// non-block bundles.
pub fn eligible_warn_feeds(model: &Model, ref_bundle: &str) -> BTreeSet<String> {
    let Some(ref_def) = model
        .bundles
        .get(ref_bundle)
        .filter(|b| b.purpose == BundlePurpose::Reference)
    else {
        return BTreeSet::new();
    };
    let ref_members: BTreeSet<&str> = ref_def.feeds.iter().map(|bf| bf.feed.as_str()).collect();
    let mut in_any: BTreeSet<&str> = BTreeSet::new();
    let mut in_block: BTreeSet<&str> = BTreeSet::new();
    for b in model.bundles.values() {
        for bf in &b.feeds {
            in_any.insert(bf.feed.as_str());
            if b.purpose == BundlePurpose::Block {
                in_block.insert(bf.feed.as_str());
            }
        }
    }
    model
        .feeds
        .values()
        .filter(|f| {
            !ref_members.contains(f.id.as_str())
                && model
                    .settings
                    .safety_checks
                    .for_category(f.category)
                    .iter()
                    .any(|w| w == ref_bundle)
                && (in_block.contains(f.id.as_str())
                    || (!in_any.contains(f.id.as_str()) && f.format != FeedFormat::MispWarninglist))
        })
        .map(|f| f.id.clone())
        .collect()
}

fn unassigned_warn_map(model: &Model) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    for b in model
        .bundles
        .values()
        .filter(|b| b.purpose == BundlePurpose::Reference)
    {
        let feeds = eligible_unassigned_warn_feeds(model, &b.id);
        if !feeds.is_empty() {
            out.insert(b.id.clone(), feeds);
        }
    }
    out
}

fn unassigned_spec(model: &Model, feeds: &BTreeSet<String>) -> Spec {
    use crate::config::model::Mode;
    let members = feeds
        .iter()
        .enumerate()
        .map(|(i, feed)| {
            let mut types = Vec::new();
            let downloaded = model.feeds.get(feed).is_some_and(|f| {
                if f.modes.dns.mode != Mode::Drop {
                    types.push(picket_rules::RuleType::Dns);
                }
                if f.modes.ip.mode != Mode::Drop {
                    types.push(picket_rules::RuleType::Ip);
                }
                !f.is_manual()
            });
            Member {
                feed: feed.clone(),
                position: u32::try_from(i).unwrap_or(u32::MAX),
                types,
                tier: Tier::Hot,
                downloaded,
            }
        })
        .collect();
    Spec {
        id: UNASSIGNED_TARGET.to_string(),
        purpose: BundlePurpose::Block,
        members,
        ignores: Vec::new(),
        max_shard_keys: 0,
        hot_max_mib: None,
        pattern_budget: picket_bundle::patterns::DEFAULT_BUDGET,
        def_hash: String::new(),
    }
}

fn concerned_for(model: &Model, target: &str) -> (BTreeMap<String, BTreeSet<String>>, BTreeSet<String>) {
    if target == UNASSIGNED_TARGET {
        (unassigned_warn_map(model), BTreeSet::new())
    } else {
        concerned(model, target)
    }
}

/// The reference bundles and allow bundles concerned with block bundle `bundle`: reference bundles
/// configured for each member feed's category (skipping self-comparisons where the feed is also a
/// member of that reference bundle), and the allow bundles a profile pairs with `bundle`.
pub fn concerned(model: &Model, bundle: &str) -> (BTreeMap<String, BTreeSet<String>>, BTreeSet<String>) {
    let mut warn: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let Some(def) = model.bundles.get(bundle) else {
        return (warn, BTreeSet::new());
    };
    if def.purpose != BundlePurpose::Block {
        return (warn, BTreeSet::new());
    }
    for f in &def.feeds {
        if let Some(fd) = model.feeds.get(&f.feed) {
            for w in model.settings.safety_checks.for_category(fd.category) {
                if let Some(ref_def) = model
                    .bundles
                    .get(w)
                    .filter(|b| b.purpose == BundlePurpose::Reference)
                    && !ref_def.feeds.iter().any(|bf| bf.feed == f.feed)
                {
                    warn.entry(w.clone()).or_default().insert(f.feed.clone());
                }
            }
        }
    }
    let mut allow = BTreeSet::new();
    for p in model.profiles.values() {
        if p.edge.block.iter().any(|b| b == bundle) || p.trial_bundles.iter().any(|b| b == bundle) {
            for a in &p.edge.allow {
                if model
                    .bundles
                    .get(a)
                    .is_some_and(|b| b.purpose == BundlePurpose::Allow)
                {
                    allow.insert(a.clone());
                }
            }
        }
    }
    (warn, allow)
}

/// Which of a block bundle's rules its build compiles: not a rule that a `$badfilter` rule or an
/// exception of its feed cancels whole, nor one past a limit ([`LeftOutRules`]).
struct Compiled {
    local: Option<Arc<LocalByFeed>>,
    left_out: LeftOutRules,
}

impl Compiled {
    fn of(view: &View<'_>, c: &Connection) -> Result<Compiled> {
        let mut compiled = Compiled {
            local: view.local_exceptions(c, &mut 0)?.map(|(l, _)| Arc::new(l)),
            left_out: LeftOutRules::default(),
        };
        // Feeds in no bundle share no cap.
        if view.spec.id != UNASSIGNED_TARGET {
            compiled.left_out = LeftOutRules::of(view, c, compiled.local.as_deref())?;
        }
        Ok(compiled)
    }

    /// The blocks of names or of addresses (`by`) the build compiles, for some queries at least, of
    /// `rows`: every rule of the feeds it is asked about at one key. A rule for one address is both,
    /// and an exception can lift one and leave the other.
    fn blocks(&self, spec: &Spec, by: By, rows: Vec<Row>) -> Vec<Row> {
        let past = self.left_out.left_out(spec.purpose, &rows);
        let effects = badfilter_effects(spec.isolates_feeds(), &rows);
        rows.into_iter()
            .zip(effects)
            .enumerate()
            .filter(|(i, (r, effect))| {
                !(r.rule.is_badfilter()
                    || r.rule.is_exception()
                    || past.contains(i)
                    || matches!(effect, BadfilterEffect::Removed { .. }))
                    && self.stands(&r.rule, &r.feed, by)
            })
            .map(|(_, (r, _))| r)
            .collect()
    }

    /// True when `rule` blocks a name or an address (`by`) that no exception of its feed exempts.
    fn stands(&self, rule: &Rule, feed: &str, by: By) -> bool {
        let own = self.local.as_ref().and_then(|l| l.get(feed));
        match by {
            By::Name => rule
                .fold()
                .is_some_and(|f| own.is_none_or(|e| e.apply(rule, &f.key, f.rich).is_some())),
            By::Address => rule.ip_range().is_some_and(|range| {
                own.zip(rule.level())
                    .is_none_or(|(e, level)| rule.is_rewrite() || next_left(e.exempt(level), range).is_some())
            }),
        }
    }
}

/// How a reference or allow bundle meets a block.
#[derive(Clone, Copy)]
enum By {
    Name,
    Address,
}

/// A block bundle as a check reads it.
#[derive(Clone)]
struct Held {
    spec: Spec,
    /// Its feeds' current runs, kept readable.
    snapshot: entries::Snapshot,
    compiled: Arc<Compiled>,
}

impl Held {
    fn of(c: &Connection, entries: &Entries, spec: Spec) -> Result<Held> {
        let snapshot = spec::snapshot(entries, &spec);
        let compiled = Arc::new(Compiled::of(&View::new(entries, &spec, &snapshot.runs)?, c)?);
        Ok(Held {
            spec,
            snapshot,
            compiled,
        })
    }

    fn view(&self, entries: &Entries) -> entries::Result<View<'_>> {
        View::new(entries, &self.spec, &self.snapshot.runs)
    }
}

/// Where a block bundle's IP rules are being read: member index (among those taking `ip`
/// rules) and the place in its IP rules.
#[derive(Clone, Debug)]
struct IpAt {
    feed: usize,
    cursor: Option<entries::Cursor>,
}

impl IpAt {
    const START: IpAt = IpAt {
        feed: 0,
        cursor: None,
    };
}

/// One page of `view`'s IP rules from `at`; returns the rows and where to go on (`None`: done).
fn ip_rules_page(
    c: &Connection,
    view: &View<'_>,
    at: IpAt,
) -> Result<(Vec<super::source::Row>, Option<IpAt>)> {
    let feeds = feeds_taking(view.spec, view, picket_rules::RuleType::Ip);
    let Some((f, _)) = feeds.get(at.feed) else {
        return Ok((Vec::new(), None));
    };
    let mut bad = 0u64;
    let (rows, next) = view.ip_page(c, f, at.cursor.as_ref(), IP_ROWS_PER_STEP, &mut bad)?;
    let next = match next {
        Some(n) => IpAt {
            feed: at.feed,
            cursor: Some(n),
        },
        None => IpAt {
            feed: at.feed + 1,
            cursor: None,
        },
    };
    Ok((rows, Some(next)))
}

/// A block bundle's open warnings, as 64-bit hashes: a bundle can have very many. Two that collide
/// cost an update that changes nothing.
#[derive(Clone, Debug, Default)]
struct OpenWarnings(HashSet<u64>);

impl OpenWarnings {
    fn add(&mut self, o: &OpenWarning) {
        let of_value = self.0.hasher().hash_one(&o.value);
        let whole = self.hash(&o.kind, &o.by_bundle, &o.value, &o.feed);
        self.0.extend([of_value, whole]);
    }

    fn hash(&self, kind: &str, by_bundle: &str, value: &str, feed: &str) -> u64 {
        self.0.hasher().hash_one((kind, by_bundle, value, feed))
    }

    /// True when `value` has an open warning.
    fn any(&self, value: &str) -> bool {
        !self.0.is_empty() && self.0.contains(&self.0.hasher().hash_one(value))
    }

    /// True when `value` has an open warning of `m` for `feed`.
    fn has(&self, m: &Matcher, value: &str, feed: &str) -> bool {
        !self.0.is_empty() && self.0.contains(&self.hash(m.kind, &m.bundle, value, feed))
    }
}

/// A block bundle build's warning check, a bounded step at a time: the matchers of the warn and
/// allow bundles concerned load page by page, then the bundle's open warnings, then every changed
/// key is checked a page per step, then (when IP rules may have changed) its IP rules a page per
/// step. Each step applies what it found: a warning that holds, and the end of an open one that
/// doesn't. Most keys match nothing and have no warning, so they need no write.
pub struct WarnCheck {
    warn: BTreeMap<String, BTreeSet<String>>,
    ids: Vec<String>,
    next: usize,
    loading: Option<MatcherLoad>,
    loaded: BTreeMap<String, Option<Matcher>>,
    matchers: Option<Arc<BTreeMap<String, Option<Matcher>>>>,
    /// The open warnings read so far, up to id `open_at` (`None`: all of them).
    open: Arc<OpenWarnings>,
    open_at: Option<i64>,
    /// How loading each warn or allow bundle ended, recorded once the check is done.
    outcomes: Vec<(String, Checked)>,
    /// What each was read from (`None`: it was gone).
    sources: Vec<(String, Option<Source>)>,
    cursor: String,
    keys_done: bool,
    ip_too: bool,
    ip_at: IpAt,
    model: Arc<Model>,
    ordered: Option<OrderedEntries>,
    compiled: Arc<Compiled>,
}

impl WarnCheck {
    /// The check for a build of `ctx`'s bundle (`None`: nothing concerns it).
    pub async fn new(cx: &BuildCx, ctx: &super::build::Ctx) -> Result<Option<WarnCheck>> {
        if ctx.spec.purpose != BundlePurpose::Block {
            return Ok(None);
        }
        let model = cx.config.model().await?;
        let (warn, allow) = concerned(&model, &ctx.spec.id);
        if warn.is_empty() && allow.is_empty() {
            return Ok(None);
        }
        let (entries, spec, runs) = (cx.entries.clone(), ctx.spec.clone(), ctx.runs.clone());
        let (local, own) = (ctx.wide.local.clone(), ctx.wide.local.clone());
        let left_out = cx
            .db
            .read(move |c| LeftOutRules::of(&View::new(&entries, &spec, &runs)?, c, own.as_deref()))
            .await?;
        let compiled = Compiled { local, left_out };
        let mut ids: Vec<String> = warn.keys().cloned().collect();
        ids.extend(allow.into_iter().filter(|a| !warn.contains_key(a)));
        Ok(Some(WarnCheck {
            warn,
            ids,
            next: 0,
            loading: None,
            loaded: BTreeMap::new(),
            matchers: None,
            open: Arc::default(),
            open_at: Some(0),
            outcomes: Vec::new(),
            sources: Vec::new(),
            cursor: String::new(),
            keys_done: false,
            // As the build's own IP pass: another entity cut can add or remove an address rule.
            ip_too: ctx.touched.ip || ctx.wide_changed || ctx.mode != super::build::Mode::Incremental,
            ip_at: IpAt::START,
            model: Arc::new(model),
            ordered: None,
            compiled: Arc::new(compiled),
        }))
    }
}

async fn load_next_matcher(cx: &BuildCx, w: &mut WarnCheck) -> Result<()> {
    let id = w.ids[w.next].clone();
    let model = w.model.clone();
    let loading = w.loading.take();
    let (entries, compiler) = (cx.entries.clone(), cx.compiler.clone());
    let (loading, source, done) = cx
        .db
        .read(move |c| {
            let mut l = match loading {
                Some(l) => l,
                None => match MatcherLoad::new(&entries, &model, &id) {
                    Some(l) => l.counted(&compiler),
                    None => return Ok::<_, anyhow::Error>((None, None, Some(None))),
                },
            };
            let r = l.step(c)?;
            Ok(match r {
                Some(m) => (None, Some(l.remember(&compiler)), Some(Some(m))),
                None => (Some(l), None, None),
            })
        })
        .await?;
    w.loading = loading;
    if let Some(m) = done {
        let id = w.ids[w.next].clone();
        w.sources.push((id.clone(), source));
        w.outcomes.push((id.clone(), Checked::of(&m)));
        w.loaded.insert(id, m.and_then(Result::ok));
        w.next += 1;
    }
    Ok(())
}

/// Reads the next page of `bundle`'s open warnings.
async fn load_open_step(cx: &BuildCx, bundle: &str, w: &mut WarnCheck, cursor: i64) -> Result<()> {
    let bundle = bundle.to_string();
    let page = cx
        .db
        .read(move |c| Ok::<_, anyhow::Error>(open_page(c, "bundle_id", Some(&bundle), cursor)?))
        .await?;
    w.open_at = (page.len() >= OPEN_PER_STEP)
        .then(|| page.last().map(|o| o.id))
        .flatten();
    let open = Arc::make_mut(&mut w.open);
    for o in &page {
        open.add(o);
    }
    Ok(())
}

async fn check_keys_step(
    cx: &BuildCx,
    ctx: &super::build::Ctx,
    w: &mut WarnCheck,
    matchers: Arc<BTreeMap<String, Option<Matcher>>>,
    no_ips: bool,
) -> Result<bool> {
    let (spec, runs, bundle) = (ctx.spec.clone(), ctx.runs.clone(), ctx.spec.id.clone());
    let entries = cx.entries.clone();
    let warn = w.warn.clone();
    let cursor = w.cursor.clone();
    let keyset = cx.keys.clone();
    let fresh = ctx.mode == super::build::Mode::Fresh;
    let ordered_in = w.ordered.take();
    let (open, compiled) = (w.open.clone(), w.compiled.clone());
    let (ops, last, ordered_back) = cx
        .db
        .read(move |c| {
            let view = View::new(&entries, &spec, &runs)?;
            let ChangedPage { keys, next } = keyset
                .build(c, &bundle, fresh)
                .changed_after(&cursor, KEYS_PER_STEP)?;
            let mut ops = Vec::new();
            let mut ordered = ordered_in;
            if !keys.is_empty() {
                let ord = match &mut ordered {
                    Some(o) => o,
                    None => ordered.insert(view.open_ordered()?),
                };
                for k in &keys {
                    check_key_ordered(c, ord, &view, &compiled, &matchers, &warn, &open, k, &mut ops)?;
                }
            }
            Ok::<_, anyhow::Error>((ops, next, ordered))
        })
        .await?;
    apply_ops(cx, ops).await?;
    match last {
        Some(k) => {
            w.cursor = k;
            w.ordered = ordered_back;
        }
        None => {
            w.keys_done = true;
            w.ordered = None;
        }
    }
    let done = w.keys_done && (!w.ip_too || no_ips);
    if done {
        record_checks(cx, pairs(&ctx.spec.id, &w.outcomes), &w.outcomes).await?;
    }
    Ok(done)
}

async fn check_ips_step(
    cx: &BuildCx,
    ctx: &super::build::Ctx,
    w: &mut WarnCheck,
    matchers: Arc<BTreeMap<String, Option<Matcher>>>,
) -> Result<bool> {
    let (spec, runs) = (ctx.spec.clone(), ctx.runs.clone());
    let entries = cx.entries.clone();
    let warn = w.warn.clone();
    let at = w.ip_at.clone();
    let (open, compiled) = (w.open.clone(), w.compiled.clone());
    let (ops, next) = cx
        .db
        .read(move |c| {
            let view = View::new(&entries, &spec, &runs)?;
            let (rows, next) = ip_rules_page(c, &view, at)?;
            let ms: Vec<&Matcher> = matchers.values().flatten().collect();
            let mut ops = Vec::new();
            check_ip_rows(c, &view, &compiled, &ms, &warn, &open, &rows, &mut ops)?;
            Ok::<_, anyhow::Error>((ops, next))
        })
        .await?;
    apply_ops(cx, ops).await?;
    match next {
        Some(n) => {
            w.ip_at = n;
            Ok(false)
        }
        None => {
            record_checks(cx, pairs(&ctx.spec.id, &w.outcomes), &w.outcomes).await?;
            Ok(true)
        }
    }
}

/// Asks for a re-check of each warn or allow bundle that changed since `w` read it, and of block bundle
/// `bundle`'s open warnings when one no longer concerns the same feeds of it: a re-check may have run
/// meanwhile, and the build then judged its keys as things were.
async fn recheck_changed(cx: &BuildCx, bundle: &str, w: &WarnCheck) -> Result<()> {
    let model = cx.config.model().await?;
    let (warn, allow) = concerned(&model, bundle);
    let mut unpaired = false;
    for (id, source) in &w.sources {
        let paired = warn.contains_key(id) || allow.contains(id);
        unpaired |= !paired || warn.get(id) != w.warn.get(id);
        if paired && *source != MatcherLoad::new(&cx.entries, &model, id).map(|l| l.source()) {
            request(cx, Target::By(id.clone())).await;
        }
    }
    if unpaired {
        request(cx, Target::Block(bundle.to_string())).await;
    }
    Ok(())
}

/// One step of a build's warning check; `Ok(true)` when it is done.
pub async fn check_step(cx: &BuildCx, ctx: &mut super::build::Ctx) -> Result<bool> {
    let Some(mut w) = ctx.warn.take() else {
        return Ok(true);
    };
    // Load the matchers, a page per step.
    if w.matchers.is_none() {
        if w.next < w.ids.len() {
            load_next_matcher(cx, &mut w).await?;
            ctx.warn = Some(w);
            return Ok(false);
        }
        w.matchers = Some(Arc::new(std::mem::take(&mut w.loaded)));
    }
    if let Some(cursor) = w.open_at {
        load_open_step(cx, &ctx.spec.id, &mut w, cursor).await?;
        ctx.warn = Some(w);
        return Ok(false);
    }
    let matchers = w.matchers.clone().unwrap_or_default();
    let no_ips = matchers.values().flatten().all(|m| m.ips.is_empty());
    let done = if !w.keys_done {
        check_keys_step(cx, ctx, &mut w, matchers, no_ips).await?
    } else {
        check_ips_step(cx, ctx, &mut w, matchers).await?
    };
    if done {
        recheck_changed(cx, &ctx.spec.id, &w).await?;
    } else {
        ctx.warn = Some(w);
    }
    Ok(done)
}

/// How loading a warn or allow bundle to check against ended (A-42).
#[derive(Clone, Copy, Debug)]
enum Checked {
    /// Loaded: the names it held.
    Names(u64),
    TooLarge(TooLarge),
    /// It no longer exists.
    Gone,
}

impl Checked {
    fn of(m: &Option<std::result::Result<Matcher, TooLarge>>) -> Checked {
        match m {
            Some(Ok(m)) => Checked::Names(m.count()),
            Some(Err(t)) => Checked::TooLarge(*t),
            None => Checked::Gone,
        }
    }
}

/// `(block bundle, reference bundle, outcome)` for block bundle `bundle`'s outcomes.
fn pairs(bundle: &str, outcomes: &[(String, Checked)]) -> Vec<(String, String, Checked)> {
    outcomes
        .iter()
        .map(|(r, o)| (bundle.to_string(), r.clone(), *o))
        .collect()
}

/// Where a pair's safety check stands (A-42).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SafetyState {
    /// The newest check compared them.
    Checked,
    /// A check is still to run: see `pending`.
    Pending,
    /// The newest check could not load the reference bundle (`reason`).
    Skipped,
}

/// One pair of block bundle and warn or allow bundle, and whether its safety check ran.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct SafetyCheck {
    /// The block bundle whose feeds are checked; null when `unassigned` is true.
    pub bundle: Option<String>,
    /// True when this check covers feeds that are not assigned to any bundle.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unassigned: bool,
    /// The reference or allow bundle they are checked against.
    pub reference: String,
    /// `warn` or `allow`.
    pub kind: String,
    pub state: SafetyState,
    /// Pending: `recheck_waiting` (a re-check of the reference bundle is recorded),
    /// `build_waiting` (the block bundle's build, which checks what it changes, runs or waits) or
    /// `not_checked_yet`. Null otherwise.
    pub pending: Option<String>,
    /// `reference_too_large` when the newest recorded check was skipped (with `pending` too: how
    /// the check before the waiting one ended); null otherwise.
    pub reason: Option<String>,
    /// With `reason`: what passed its limit, `patterns` or `ip_rules`.
    pub over: Option<String>,
    /// The names the reference bundle held at the newest recorded check, of any number; null when never
    /// checked or skipped.
    pub names: Option<u64>,
    /// The limit of `over` when skipped; null otherwise.
    pub limit: Option<u64>,
    /// When the newest recorded check ended; null when the pair was never checked.
    pub checked_at: Option<String>,
    /// The feeds compared with the reference bundle: against a reference bundle, those eligible
    /// under global category settings; against an allow bundle, every feed of the block bundle.
    pub feeds: Vec<String>,
}

fn safety_check_pairs(
    model: &Model,
    def: &crate::config::model::BundleDef,
    bundle: &str,
) -> Vec<(String, String, &'static str, Vec<String>)> {
    let mut pairs = Vec::new();
    let all_feeds = |b: &str| -> Vec<String> {
        model
            .bundles
            .get(b)
            .map(|d| d.feeds.iter().map(|f| f.feed.clone()).collect())
            .unwrap_or_default()
    };
    let mut add = |block: &str, only: Option<&str>| {
        let (warn, allow) = concerned(model, block);
        for (w, feeds) in warn {
            if only.is_none_or(|o| o == w) {
                pairs.push((block.to_string(), w, "warn", feeds.into_iter().collect()));
            }
        }
        for a in allow {
            if only.is_none_or(|o| o == a) {
                pairs.push((block.to_string(), a, "allow", all_feeds(block)));
            }
        }
    };
    if def.purpose == BundlePurpose::Block {
        add(bundle, None);
        return pairs;
    }
    for b in model
        .bundles
        .values()
        .filter(|b| b.purpose == BundlePurpose::Block)
    {
        add(&b.id, Some(bundle));
    }
    if def.purpose == BundlePurpose::Reference {
        let unassigned = eligible_unassigned_warn_feeds(model, bundle);
        if !unassigned.is_empty() {
            pairs.push((
                UNASSIGNED_TARGET.to_string(),
                bundle.to_string(),
                "warn",
                unassigned.into_iter().collect(),
            ));
        }
    }
    pairs
}

/// The safety checks of `bundle` (a block bundle: against each warn and allow bundle concerned;
/// a warn or allow bundle: of each block bundle it concerns), with the newest recorded outcome of
/// each. `building`: the block bundles whose build runs or waits.
pub fn safety_checks(
    c: &Connection,
    model: &Model,
    bundle: &str,
    building: &BTreeSet<String>,
) -> Result<Vec<SafetyCheck>> {
    let Some(def) = model.bundles.get(bundle) else {
        return Ok(Vec::new());
    };
    let pairs = safety_check_pairs(model, def, bundle);
    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    let col = if def.purpose == BundlePurpose::Block {
        "bundle_id"
    } else {
        "reference_id"
    };
    type Row = (String, Option<String>, i64, i64, String);
    let mut st = c.prepare(&format!(
        "SELECT bundle_id, reference_id, state, over, count, max, checked_at FROM safety_checks WHERE {col} = ?1"
    ))?;
    let rows: BTreeMap<(String, String), Row> = st
        .query_map([bundle], |r| {
            Ok((
                (r.get::<_, String>(0)?, r.get::<_, String>(1)?),
                (r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut st = c.prepare("SELECT target FROM warning_rechecks")?;
    let rechecks: BTreeSet<String> = st
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(pairs
        .into_iter()
        .map(|(block, reference, kind, feeds)| {
            let row = rows.get(&(block.clone(), reference.clone()));
            let pending = if rechecks.contains("*") || rechecks.contains(&Target::By(reference.clone()).key())
            {
                Some("recheck_waiting")
            } else if building.contains(&block) {
                Some("build_waiting")
            } else if row.is_none() {
                Some("not_checked_yet")
            } else {
                None
            };
            let skipped = row.is_some_and(|r| r.0 == "skipped");
            let state = match (pending, skipped) {
                (Some(_), _) => SafetyState::Pending,
                (None, true) => SafetyState::Skipped,
                (None, false) => SafetyState::Checked,
            };
            let over = row.and_then(|r| r.1.clone()).filter(|_| skipped);
            let names = row.filter(|_| !skipped).map(|r| crate::util::nonneg(r.2));
            let unassigned = block == UNASSIGNED_TARGET;
            SafetyCheck {
                bundle: (!unassigned).then_some(block),
                unassigned,
                reference,
                kind: kind.to_string(),
                state,
                pending: pending.map(str::to_string),
                reason: skipped.then(|| "reference_too_large".to_string()),
                over,
                names,
                limit: row.filter(|_| skipped).map(|r| crate::util::nonneg(r.3)),
                checked_at: row.map(|r| r.4.clone()),
                feeds,
            }
        })
        .collect())
}

/// Returns the reference bundle IDs that currently have at least one active eligible target pair
/// (block bundle or unassigned feeds) whose newest recorded safety check is `skipped`.
pub fn incomplete_references(c: &Connection, model: &Model) -> Result<BTreeSet<String>> {
    let mut st = c.prepare("SELECT bundle_id, reference_id FROM safety_checks WHERE state = 'skipped'")?;
    let skipped_pairs: BTreeSet<(String, String)> = st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    if skipped_pairs.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut out = BTreeSet::new();
    for b in model
        .bundles
        .values()
        .filter(|b| b.purpose == BundlePurpose::Block)
    {
        let (warn, _) = concerned(model, &b.id);
        for reference in warn.into_keys() {
            if skipped_pairs.contains(&(b.id.clone(), reference.clone())) {
                out.insert(reference);
            }
        }
    }
    for r in model
        .bundles
        .values()
        .filter(|b| b.purpose == BundlePurpose::Reference)
    {
        if !eligible_unassigned_warn_feeds(model, &r.id).is_empty()
            && skipped_pairs.contains(&(UNASSIGNED_TARGET.to_string(), r.id.clone()))
        {
            out.insert(r.id.clone());
        }
    }
    Ok(out)
}

/// Records how the safety checks of `rows` ended (core.db `safety_checks`), raising or resolving
/// `safety_check_incomplete` operational alerts when a reference or allow bundle exceeds the
/// matcher limit or recovers.
async fn record_checks(
    cx: &BuildCx,
    rows: Vec<(String, String, Checked)>,
    ref_outcomes: &[(String, Checked)],
) -> Result<()> {
    if rows.is_empty() && ref_outcomes.is_empty() {
        return Ok(());
    }
    let at = cx.clock.now_ts();
    let alerts = cx.alerts.clone();
    let outcomes: Vec<(String, Checked)> = ref_outcomes.to_vec();
    let ch = cx
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut ch = Changes::default();
            for (bundle, reference, o) in rows {
                let (st, over, count, max) = match o {
                    Checked::Gone => {
                        tx.execute("DELETE FROM safety_checks WHERE reference_id = ?1", [&reference])?;
                        continue;
                    }
                    Checked::Names(n) => ("checked", None, n, 0),
                    Checked::TooLarge(t) => ("skipped", Some(t.over), t.count, t.limit),
                };
                tx.execute(
                    "INSERT INTO safety_checks(bundle_id, reference_id, state, over, count, max, checked_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(bundle_id, reference_id) DO UPDATE SET state = ?3, over = ?4,
                       count = ?5, max = ?6, checked_at = ?7",
                    params![
                        bundle,
                        reference,
                        st,
                        over,
                        crate::util::sat_i64(count),
                        crate::util::sat_i64(max),
                        at
                    ],
                )?;
            }
            for (reference, o) in outcomes {
                let key = format!("safety_check_incomplete:{reference}");
                match o {
                    Checked::TooLarge(t) => {
                        let spec = RaiseSpec::new(
                            "safety_check_incomplete",
                            Severity::Warning,
                            key,
                            format!("Safety check against {} could not run", names::bundle(&reference)),
                            json!({
                                "reference": reference,
                                "reason": "reference_too_large",
                                "over": t.over,
                                "count": t.count,
                                "limit": t.limit,
                            }),
                        )
                        .bundle(reference);
                        alerts.raise_or_refresh_in(&tx, &spec, &mut ch)?;
                    }
                    Checked::Names(n) => {
                        tx.execute(
                            "DELETE FROM safety_checks WHERE reference_id = ?1 AND state = 'skipped'",
                            [&reference],
                        )?;
                        alerts.resolve_in(&tx, &key, Some(&json!({"names": n})), &mut ch)?;
                    }
                    Checked::Gone => {
                        tx.execute("DELETE FROM safety_checks WHERE reference_id = ?1", [&reference])?;
                        alerts.resolve_in(&tx, &key, Some(&json!({"gone": true})), &mut ch)?;
                    }
                }
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await?;
    cx.alerts.announce(ch);
    Ok(())
}

/// Resolves any open `safety_check_incomplete` alerts whose reference/allow bundle is no longer in
/// `active` (called when a full safety re-check finishes).
async fn resolve_orphan_incomplete(cx: &BuildCx, active: &BTreeSet<String>) -> Result<()> {
    let active = active.clone();
    let alerts = cx.alerts.clone();
    let ch = cx
        .db
        .write(move |c| {
            let open_keys: Vec<(String, Option<String>)> = {
                let mut st = c.prepare(
                    "SELECT dedupe_key, bundle_id FROM alerts WHERE kind = 'safety_check_incomplete'
                       AND (state = 'open' OR resolved_by_hand = 1)",
                )?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?
            };
            if open_keys.is_empty() {
                return Ok::<_, anyhow::Error>(Changes::default());
            }
            let tx = c.transaction()?;
            let mut ch = Changes::default();
            for (key, bundle_id) in open_keys {
                let reference = bundle_id
                    .as_deref()
                    .or_else(|| key.strip_prefix("safety_check_incomplete:"));
                if reference.is_none_or(|r| !active.contains(r)) {
                    alerts.resolve_in(&tx, &key, Some(&json!({"unused": true})), &mut ch)?;
                }
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await?;
    cx.alerts.announce(ch);
    Ok(())
}

/// Applies warning changes in their own transaction.
async fn apply_ops(cx: &BuildCx, ops: Vec<WarnOp>) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    let (alerts, clock) = (cx.alerts.clone(), cx.clock.clone());
    let ch = cx
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut ch = Changes::default();
            apply(&tx, &alerts, &ops, &clock.now_ts(), &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await?;
    cx.alerts.announce(ch);
    Ok(())
}

/// The blocks of an address or range among the rules stored as `value` that the build compiles, one
/// per feed.
fn ip_rows_for_value(
    c: &Connection,
    view: &View<'_>,
    compiled: &Compiled,
    value: &str,
) -> Result<BTreeMap<String, Row>> {
    let rows = compiled.blocks(view.spec, By::Address, view.stored_at(c, value, None, &mut 0)?);
    let mut out: BTreeMap<String, Row> = BTreeMap::new();
    for row in rows {
        out.entry(row.feed.clone()).or_insert(row);
    }
    Ok(out)
}

/// One block key against the matchers, using a persistent [`OrderedEntries`] reader. `open`: the
/// bundle's open warnings, of which those that no longer hold end.
#[expect(
    clippy::too_many_arguments,
    reason = "check step's connection, persistent reader, view, matchers, open warnings and ops"
)]
fn check_key_ordered(
    c: &Connection,
    src: &mut OrderedEntries,
    view: &View<'_>,
    compiled: &Compiled,
    matchers: &BTreeMap<String, Option<Matcher>>,
    warn: &BTreeMap<String, BTreeSet<String>>,
    open: &OpenWarnings,
    key: &str,
    ops: &mut Vec<WarnOp>,
) -> Result<()> {
    let value = reverse_dotted(key);
    let ip_range = IpRange::from_text(&value);
    let hits: Vec<(&String, &Matcher, Option<String>, Option<String>)> = matchers
        .iter()
        .filter_map(|(id, m)| m.as_ref().map(|m| (id, m)))
        .map(|(id, m)| {
            let ip_hit = ip_range.as_ref().and_then(|r| m.matches_ip(r));
            Ok((id, m, m.matches_key(key)?, ip_hit))
        })
        .collect::<Result<_>>()?;
    if !open.any(&value) && hits.iter().all(|(_, _, k, ip)| k.is_none() && ip.is_none()) {
        return Ok(());
    }
    let mut bad = 0u64;
    let rows = compiled.blocks(view.spec, By::Name, view.key_rules_ordered(src, key, &mut bad)?);
    // Feeds with a keyed block of the key.
    let mut listing: BTreeMap<String, &Row> = BTreeMap::new();
    for r in &rows {
        listing.entry(r.feed.clone()).or_insert(r);
    }
    let ip_listing = if hits.iter().any(|(_, _, _, ip)| ip.is_some()) {
        ip_rows_for_value(c, view, compiled, &value)?
    } else {
        BTreeMap::new()
    };
    for (id, m, key_hit, ip_hit) in hits {
        let feeds: Vec<&String> = match m.kind {
            "warn" => warn.get(id).map(|fs| fs.iter().collect()).unwrap_or_default(),
            _ => view.spec.members.iter().map(|x| &x.feed).collect(),
        };
        for f in feeds {
            let matched = listing
                .get(f)
                .copied()
                .zip(key_hit.as_ref())
                .or_else(|| ip_listing.get(f).zip(ip_hit.as_ref()));
            match matched {
                Some((row, by_feed)) => {
                    let raw = view.raw_of(c, row)?.map(|x| x.0).unwrap_or_default();
                    ops.push(WarnOp::Hold {
                        kind: m.kind,
                        by_bundle: id.clone(),
                        by_feed: by_feed.clone(),
                        value: value.clone(),
                        feed: f.clone(),
                        raw,
                        bundle: view.spec.id.clone(),
                    });
                }
                None if open.has(m, &value, f) => ops.push(WarnOp::Clear {
                    kind: m.kind,
                    by_bundle: id.clone(),
                    value: value.clone(),
                    feed: f.clone(),
                    bundle: view.spec.id.clone(),
                }),
                None => {}
            }
        }
    }
    Ok(())
}

/// One feed's rules for one address or range: those the build compiles, by entry id.
struct AddressGroup {
    feed: String,
    /// The key they are stored under.
    key: String,
    modes: ListedModes,
    names: HashSet<i64>,
    addresses: HashSet<i64>,
}

impl AddressGroup {
    /// The group of row `r`, whose range is written `value`.
    fn of(
        c: &Connection,
        view: &View<'_>,
        compiled: &Compiled,
        r: &Row,
        value: &str,
    ) -> Result<AddressGroup> {
        let rows = view.stored_at(c, &r.order.key, Some(&r.feed), &mut 0)?;
        let ids = |by, rows| {
            let blocks = compiled.blocks(view.spec, by, rows);
            blocks.into_iter().map(|b| b.entry_id).collect()
        };
        Ok(AddressGroup {
            feed: r.feed.clone(),
            key: r.order.key.clone(),
            modes: listed_modes(c, view, compiled, &r.feed, value)?,
            names: ids(By::Name, rows.clone()),
            addresses: ids(By::Address, rows),
        })
    }
}

/// A page of the block bundle's IP rules against the matchers' ranges. A rule that left its feed
/// isn't among them: [`ResolveJob`] resolves its warning after the build. `open`: as in
/// [`check_key_ordered`].
#[expect(
    clippy::too_many_arguments,
    reason = "check step's connection, view, matchers, open warnings, rows and ops"
)]
fn check_ip_rows(
    c: &Connection,
    view: &View<'_>,
    compiled: &Compiled,
    matchers: &[&Matcher],
    warn: &BTreeMap<String, BTreeSet<String>>,
    open: &OpenWarnings,
    rows: &[Row],
    ops: &mut Vec<WarnOp>,
) -> Result<()> {
    if matchers.iter().all(|m| m.ips.is_empty()) {
        return Ok(());
    }
    let mut group: Option<AddressGroup> = None;
    for r in rows {
        if r.rule.is_badfilter() || r.rule.is_exception() {
            continue;
        }
        let Some(range) = r.rule.ip_range() else { continue };
        for m in matchers {
            let id = &m.bundle;
            if m.kind == "warn" && !warn.get(id).is_some_and(|fs| fs.contains(&r.feed)) {
                continue;
            }
            let value = range.to_text();
            // A keyed match comes first, then an address match: the precedence of
            // [`check_key_ordered`], so a recheck and an incremental build of either rule type
            // name the same feed of the warn or allow bundle (#64).
            let by_name = value_key(&value).map_or(Ok(None), |k| m.matches_key(&k))?;
            let by_address = m.matches_ip(&range);
            if by_name.is_none() && by_address.is_none() && !open.has(m, &value, &r.feed) {
                continue;
            }
            // Rules for one address follow one another, and a page can part them: read whole, once.
            let at = match &group {
                Some(g) if g.feed == r.feed && g.key == r.order.key => g,
                _ => group.insert(AddressGroup::of(c, view, compiled, r, &value)?),
            };
            let (hit, stands) = match by_name {
                Some(f) if at.modes.keyed => (Some(f), &at.names),
                _ => (by_address.filter(|_| at.modes.ip), &at.addresses),
            };
            if hit.is_some() && !stands.contains(&r.entry_id) {
                // Another rule of the feed holds the warning.
                continue;
            }
            match hit {
                Some(by_feed) => {
                    let raw = view.raw_of(c, r)?.map(|x| x.0).unwrap_or_default();
                    ops.push(WarnOp::Hold {
                        kind: m.kind,
                        by_bundle: id.clone(),
                        by_feed,
                        value,
                        feed: r.feed.clone(),
                        raw,
                        bundle: view.spec.id.clone(),
                    });
                }
                None if open.has(m, &value, &r.feed) => ops.push(WarnOp::Clear {
                    kind: m.kind,
                    by_bundle: id.clone(),
                    value,
                    feed: r.feed.clone(),
                    bundle: view.spec.id.clone(),
                }),
                None => {}
            }
        }
    }
    Ok(())
}

/// The names an alert about warnings gives as examples.
const ALERT_SAMPLE: usize = 5;

/// Builds the operational alert dedupe key for a warning row's `(kind, by_bundle_id, pair)`.
pub(crate) fn alert_dedupe_key(kind: &str, by_bundle: &str, pair: &str) -> Option<String> {
    let alert_kind = match kind {
        "warn" => "safety_finding",
        "allow" => "allow_override",
        _ => return None,
    };
    Some(format!("{alert_kind}:{by_bundle}:{pair}"))
}

/// Applies warning changes in a transaction, raising `safety_finding` / `allow_override` for new
/// warnings and resolving them when a pair has none open. When some of a pair's end and none is new,
/// its open alert follows.
pub fn apply(
    tx: &rusqlite::Transaction<'_>,
    alerts: &crate::alerts::Alerts,
    ops: &[WarnOp],
    now: &str,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    // New warnings per alert pair.
    let mut new: BTreeMap<(String, &'static str, String), Vec<String>> = BTreeMap::new();
    let mut touched: BTreeSet<(String, &'static str, String)> = BTreeSet::new();
    // The alert pair: the block feed for warn bundles, the block bundle for allow bundles.
    let pair_of = |kind: &str, feed: &str, bundle: &str| {
        if kind == "warn" {
            feed.to_string()
        } else {
            bundle.to_string()
        }
    };
    for op in ops {
        match op {
            WarnOp::Hold {
                kind,
                by_bundle,
                by_feed,
                value,
                feed,
                raw,
                bundle,
            } => {
                let pair = pair_of(kind, feed, bundle);
                let existing: Option<(i64, String)> = tx
                    .query_row(
                        "SELECT id, status FROM warnings WHERE value = ?3 AND by_bundle_id = ?2 AND feed_id = ?4 AND kind = ?1
                           AND bundle_id = ?5",
                        params![kind, by_bundle, value, feed, bundle],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                match existing {
                    Some((id, status)) => {
                        tx.execute(
                            "UPDATE warnings SET last_seen = ?2, status = 'open', raw = ?3, by_feed_id = ?4 WHERE id = ?1",
                            params![id, now, raw, by_feed],
                        )?;
                        if status != "open" {
                            new.entry((by_bundle.clone(), kind, pair.clone()))
                                .or_default()
                                .push(value.clone());
                        }
                    }
                    None => {
                        tx.execute(
                            "INSERT INTO warnings(kind, by_bundle_id, by_feed_id, value, feed_id, raw, bundle_id, first_seen,
                                last_seen, status) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, 'open')",
                            params![kind, by_bundle, by_feed, value, feed, raw, bundle, now],
                        )?;
                        new.entry((by_bundle.clone(), kind, pair.clone()))
                            .or_default()
                            .push(value.clone());
                    }
                }
                touched.insert((by_bundle.clone(), kind, pair));
            }
            WarnOp::Clear {
                kind,
                by_bundle,
                value,
                feed,
                bundle,
            } => {
                let n = tx.execute(
                    "UPDATE warnings SET status = 'resolved', last_seen = ?5 WHERE value = ?3 AND by_bundle_id = ?2
                       AND feed_id = ?4 AND kind = ?1 AND bundle_id = ?6 AND status = 'open'",
                    params![kind, by_bundle, value, feed, now, bundle],
                )?;
                if n > 0 {
                    touched.insert((by_bundle.clone(), kind, pair_of(kind, feed, bundle)));
                }
            }
        }
    }
    for (by, kind, pair) in touched {
        let (alert_kind, col) = if kind == "warn" {
            ("safety_finding", "feed_id")
        } else {
            ("allow_override", "bundle_id")
        };
        let Some(key) = alert_dedupe_key(kind, &by, &pair) else {
            continue;
        };
        let open_ones =
            format!("FROM warnings WHERE kind = ?1 AND by_bundle_id = ?2 AND {col} = ?3 AND status = 'open'");
        let open: i64 = tx.query_row(
            &format!("SELECT count(*) {open_ones}"),
            params![kind, by, pair],
            |r| r.get(0),
        )?;
        if open == 0 {
            alerts.resolve_in(tx, &key, Some(&json!({"open_findings": 0})), ch)?;
            continue;
        }
        // Each name once: a feed can list it against several block bundles.
        if let Some(values) = new.get(&(by.clone(), kind, pair.clone())) {
            let mut sample: Vec<&String> = Vec::new();
            for value in values {
                if sample.len() < ALERT_SAMPLE && !sample.contains(&value) {
                    sample.push(value);
                }
            }
            let title = if kind == "warn" {
                format!(
                    "Feed {} lists names warn bundle {} warns about",
                    names::feed(&pair),
                    names::bundle(&by)
                )
            } else {
                format!(
                    "Allow bundle {} overrides blocks of bundle {}",
                    names::bundle(&by),
                    names::bundle(&pair)
                )
            };
            let mut spec = RaiseSpec::new(
                alert_kind,
                Severity::Info,
                key,
                title,
                json!({"by_bundle": by, "pair": pair, "new": values.len(), "sample": sample, "open_findings": open}),
            );
            spec = if kind == "warn" {
                spec.feed(pair.clone())
            } else {
                spec.bundle(pair.clone())
            };
            alerts.raise_in(tx, &spec, ch)?;
            continue;
        }
        let said: Option<Option<i64>> = tx
            .query_row(
                "SELECT details_json ->> 'open_findings' FROM alerts WHERE dedupe_key = ?1 AND state = 'open'",
                [&key],
                |r| r.get(0),
            )
            .optional()?;
        if said.is_some_and(|n| n != Some(open)) {
            let sample: Vec<String> = tx
                .prepare(&format!(
                    "SELECT value {open_ones} GROUP BY value ORDER BY max(id) DESC LIMIT {ALERT_SAMPLE}"
                ))?
                .query_map(params![kind, by, pair], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let details = json!({"by_bundle": by, "pair": pair, "sample": sample, "open_findings": open});
            alerts.update_details_in(tx, &key, &details, &[], ch)?;
        }
    }
    Ok(())
}

/// After a build: a warn bundle re-checks the block bundles concerned; so does an allow bundle
/// with a downloaded feed, or with warnings of its own to resolve (its last downloaded feed went);
/// a block bundle whose definition or IP rules changed re-checks its open warnings
/// (`structural`: a feed left it, an IP rule went; bundles.md §3 "When").
pub async fn bundle_built(cx: &BuildCx, bundle: &str, structural: bool) {
    let Ok(model) = cx.config.model().await else {
        return;
    };
    let Some(def) = model.bundles.get(bundle) else {
        return;
    };
    let target = match def.purpose {
        BundlePurpose::Reference => Some(Target::By(bundle.to_string())),
        BundlePurpose::Allow => {
            let downloaded = def
                .feeds
                .iter()
                .any(|f| model.feeds.get(&f.feed).is_some_and(|fd| !fd.is_manual()));
            (downloaded || has_open(cx, "by_bundle_id", bundle).await).then(|| Target::By(bundle.to_string()))
        }
        BundlePurpose::Block if structural && has_open(cx, "bundle_id", bundle).await => {
            Some(Target::Block(bundle.to_string()))
        }
        _ => None,
    };
    if let Some(t) = target {
        request(cx, t).await;
    }
}

/// An unassigned feed's entries changed: re-check against every reference bundle configured for
/// its category, or resolve any stale unassigned warnings when no reference bundle applies.
pub async fn unassigned_feed_updated(cx: &BuildCx, feed: &str) {
    let Ok(model) = cx.config.model().await else {
        return;
    };
    let Some(fd) = model.feeds.get(feed) else {
        return;
    };
    if fd.format == FeedFormat::MispWarninglist {
        return;
    }
    let assigned = model
        .bundles
        .values()
        .any(|b| b.feeds.iter().any(|bf| bf.feed == feed));
    if assigned {
        return;
    }
    let mut requested = false;
    for r in model.settings.safety_checks.for_category(fd.category) {
        if model
            .bundles
            .get(r)
            .is_some_and(|b| b.purpose == BundlePurpose::Reference)
        {
            request(cx, Target::By(r.clone())).await;
            requested = true;
        }
    }
    if !requested && has_open(cx, "feed_id", feed).await {
        request(cx, Target::Block(UNASSIGNED_TARGET.to_string())).await;
    }
}

/// A deleted bundle: its open warnings (as the block bundle or as the warn or allow bundle)
/// resolve.
pub async fn bundle_retired(cx: &BuildCx, bundle: &str) {
    if has_open(cx, "bundle_id", bundle).await {
        request(cx, Target::Block(bundle.to_string())).await;
    }
    if has_open(cx, "by_bundle_id", bundle).await {
        request(cx, Target::By(bundle.to_string())).await;
    }
}

/// True when a warning with `col` = `id` is open.
async fn has_open(cx: &BuildCx, col: &'static str, id: &str) -> bool {
    let id = id.to_string();
    cx.db
        .read(move |c| {
            Ok::<_, anyhow::Error>(
                c.query_row(
                    &format!("SELECT 1 FROM warnings WHERE {col} = ?1 AND status = 'open' LIMIT 1"),
                    [id],
                    |_| Ok(()),
                )
                .optional()?
                .is_some(),
            )
        })
        .await
        .unwrap_or(true)
}

/// What a re-check covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// Every warn and allow bundle against every block bundle, and every open warning.
    All,
    /// One warn or allow bundle against the block bundles it concerns, and its open warnings.
    By(String),
    /// One block bundle's open warnings whose bundle, feed, pairing or entry went, and the major sites
    /// it blocks.
    Block(String),
}

impl Target {
    /// The `warning_rechecks` row (and the heavy job's target).
    pub fn key(&self) -> String {
        match self {
            Target::All => "*".into(),
            Target::By(b) => format!("by:{b}"),
            Target::Block(b) => format!("block:{b}"),
        }
    }

    fn parse(s: &str) -> Option<Target> {
        if s == "*" {
            return Some(Target::All);
        }
        match s.split_once(':') {
            Some(("by", b)) => Some(Target::By(b.to_string())),
            Some(("block", b)) => Some(Target::Block(b.to_string())),
            _ => None,
        }
    }
}

/// Records a re-check (README §2 Restarts: it survives a stop) and queues it.
pub async fn request(cx: &BuildCx, target: Target) {
    let key = target.key();
    let r = cx
        .db
        .write(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "INSERT INTO warning_rechecks(target, seq) VALUES (?1, 1)
                 ON CONFLICT(target) DO UPDATE SET seq = seq + 1 RETURNING seq",
                [key],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .await;
    match r {
        Ok(seq) => submit(cx, target, seq),
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "cannot record a warning re-check; it runs now");
            submit(cx, target, 0);
        }
    }
}

fn submit(cx: &BuildCx, target: Target, seq: i64) {
    let job: Box<dyn HeavyJob> = match target {
        Target::Block(b) => Box::new(ResolveJob::new(cx.clone(), b, seq)),
        Target::All => Box::new(RecheckJob::new(cx.clone(), None).with_seq(seq)),
        Target::By(b) => Box::new(RecheckJob::new(cx.clone(), Some(b)).with_seq(seq)),
    };
    if cx.heavy.submit(Priority::P2, job) == crate::scheduler::Submitted::Dropped {
        tracing::warn!("the heavy queue refused a warning re-check; it runs at the next start");
    }
}

/// Drops a finished re-check's row unless a newer request came meanwhile.
async fn finished(cx: &BuildCx, key: String, seq: i64) {
    let r = cx
        .db
        .write(move |c| {
            c.execute(
                "DELETE FROM warning_rechecks WHERE target = ?1 AND seq = ?2",
                params![key, seq],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await;
    if let Err(e) = r {
        tracing::warn!(error = %format!("{e:#}"), "cannot drop a finished warning re-check");
    }
}

/// At start (README §2 Restarts): runs every recorded re-check again, and re-checks everything
/// when the `safety_check_against` / pairing digest isn't the one the warnings were last checked against.
/// Returns the digest now in force.
pub async fn resume(cx: &BuildCx, model: &Model) -> Result<String> {
    let digest = pairing_digest(model);
    let d = digest.clone();
    let (pending, changed) = cx
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let stored: Option<String> = tx
                .query_row("SELECT digest FROM warning_pairing WHERE id = 1", [], |r| r.get(0))
                .optional()?;
            let changed = stored.as_deref().is_some_and(|s| s != d);
            tx.execute(
                "INSERT INTO warning_pairing(id, digest) VALUES (1, ?1) ON CONFLICT(id) DO UPDATE SET digest = ?1",
                [&d],
            )?;
            if changed {
                tx.execute(
                    "INSERT INTO warning_rechecks(target, seq) VALUES ('*', 1)
                     ON CONFLICT(target) DO UPDATE SET seq = seq + 1",
                    [],
                )?;
            }
            let pending: Vec<(String, i64)> = {
                let mut st = tx.prepare("SELECT target, seq FROM warning_rechecks ORDER BY target")?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?
            };
            tx.commit()?;
            Ok::<_, anyhow::Error>((pending, changed))
        })
        .await?;
    if changed {
        tracing::info!(
            "safety_check_against or allow/block pairings changed while core was stopped; every warning is re-checked"
        );
    }
    for (key, seq) in pending {
        match Target::parse(&key) {
            Some(t) => submit(cx, t, seq),
            None => finished(cx, key, seq).await,
        }
    }
    Ok(digest)
}

/// A configuration change of a `safety_check_against` or of which allow bundles a profile pairs with which
/// block bundles: the new digest is stored with a full re-check, in one transaction. Without
/// `major_sites` that check's alerts resolve at once.
pub async fn pairing_changed(cx: &BuildCx, digest: String, major_sites: bool) {
    let (alerts, clock) = (cx.alerts.clone(), cx.clock.clone());
    let r = cx
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut ch = Changes::default();
            if !major_sites {
                super::major::turned_off(&tx, &alerts, &clock.now_ts(), &mut ch)?;
            }
            tx.execute(
                "INSERT INTO warning_pairing(id, digest) VALUES (1, ?1) ON CONFLICT(id) DO UPDATE SET digest = ?1",
                [&digest],
            )?;
            let seq: i64 = tx.query_row(
                "INSERT INTO warning_rechecks(target, seq) VALUES ('*', 1)
                 ON CONFLICT(target) DO UPDATE SET seq = seq + 1 RETURNING seq",
                [],
                |r| r.get(0),
            )?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>((seq, ch))
        })
        .await;
    match r {
        Ok((seq, ch)) => {
            cx.alerts.announce(ch);
            submit(cx, Target::All, seq);
        }
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "cannot record a warning re-check; it runs now");
            submit(cx, Target::All, 0);
        }
    }
}

/// Re-checks warnings against warn/allow bundle `by` (all of them with `None`) in one go
/// (tests).
pub async fn recheck(cx: &BuildCx, by: Option<&str>) -> Result<()> {
    let mut job = RecheckJob::new(cx.clone(), by.map(str::to_string));
    while job.run_step().await? == Step::More {}
    Ok(())
}

/// Where a re-check stands.
enum RStage {
    Start,
    /// Loading matcher `m` (index into `ids`).
    Load {
        m: usize,
    },
    /// Its keyed rules against block bundle `b` (index into its blocks): the keyed rules after
    /// `after` are still to check, and `below` pages through the descendants of `after` (a
    /// subdomain rule).
    Keyed {
        m: usize,
        b: usize,
        after: String,
        below: Option<String>,
    },
    /// Its patterns against every key of block bundle `b`: member feed and cursor.
    Patterns {
        m: usize,
        b: usize,
        feed: usize,
        cursor: Option<KeyCursor>,
    },
    /// Its IP rules against block bundle `b`'s, a page at a time.
    Ips {
        m: usize,
        b: usize,
        at: IpAt,
    },
    /// Its open warnings that no longer hold, after warning id `cursor`.
    Resolve {
        m: usize,
        cursor: i64,
    },
    /// Open warnings of warn or allow bundles no longer checked (a full re-check only).
    Orphans {
        cursor: i64,
    },
    Done,
}

/// A re-check of warnings (bundles.md §3 "When"), a heavy-lane P2 job in bounded steps: one
/// warn or allow bundle at a time (its matcher in memory), each block bundle it concerns in
/// pages of candidates, then its open warnings in pages.
pub struct RecheckJob {
    cx: BuildCx,
    by: Option<String>,
    target: String,
    /// The `warning_rechecks` request this job carries out (0: none recorded).
    seq: i64,
    stage: RStage,
    model: Option<Arc<Model>>,
    /// The warn and allow bundles to check, with the block bundles each concerns.
    ids: Vec<(String, Vec<String>)>,
    loading: Option<MatcherLoad>,
    matcher: Option<Arc<Matcher>>,
    /// What the matcher was read from, or what was too large to load; `None`: the bundle was gone.
    source: Option<Source>,
    /// How loading the current warn or allow bundle ended, recorded for its block bundles once
    /// they are checked (A-42).
    outcome: Option<Checked>,
    /// The block bundle being checked.
    block: Option<Held>,
    /// Persistent ordered reader reused across `RStage::Keyed` steps for the active block bundle.
    keyed_src: Option<OrderedEntries>,
}

type KeyedBatchResult = (
    Vec<WarnOp>,
    Option<(String, Option<String>)>,
    Option<OrderedEntries>,
);
type PatternBatchResult = (Vec<WarnOp>, Option<(usize, Option<KeyCursor>)>);

impl RecheckJob {
    pub fn new(cx: BuildCx, by: Option<String>) -> Self {
        let target = match &by {
            Some(b) => Target::By(b.clone()).key(),
            None => Target::All.key(),
        };
        Self {
            cx,
            by,
            target,
            seq: 0,
            stage: RStage::Start,
            model: None,
            ids: Vec::new(),
            loading: None,
            matcher: None,
            source: None,
            outcome: None,
            block: None,
            keyed_src: None,
        }
    }

    fn with_seq(mut self, seq: i64) -> Self {
        self.seq = seq;
        self
    }

    fn model(&self) -> Result<Arc<Model>> {
        self.model
            .clone()
            .ok_or_else(|| anyhow!("re-check without a model"))
    }

    /// The block bundle `b` of matcher `m`, with its snapshot taken when it starts.
    async fn block(&mut self, m: usize, b: usize) -> Result<Option<Held>> {
        let Some((by, bs)) = self.ids.get(m) else {
            return Ok(None);
        };
        let Some(id) = bs.get(b).cloned() else {
            return Ok(None);
        };
        if self.block.as_ref().is_none_or(|h| h.spec.id != id) {
            let model = self.model()?;
            let spec = if id == UNASSIGNED_TARGET {
                let feeds = eligible_unassigned_warn_feeds(&model, by);
                if feeds.is_empty() {
                    return Ok(None);
                }
                unassigned_spec(&model, &feeds)
            } else {
                let Some(def) = model.bundles.get(&id) else {
                    return Ok(None);
                };
                Spec::of(def, &model)
            };
            let entries = self.cx.entries.clone();
            self.block = Some(self.cx.db.read(move |c| Held::of(c, &entries, spec)).await?);
        }
        Ok(self.block.clone())
    }

    /// The stage after block bundle `b` of matcher `m`.
    fn next_block(&mut self, m: usize, b: usize) -> RStage {
        self.block = None;
        self.keyed_src = None;
        if self.ids.get(m).is_some_and(|(_, bs)| b + 1 < bs.len()) {
            RStage::Keyed {
                m,
                b: b + 1,
                after: String::new(),
                below: None,
            }
        } else {
            RStage::Resolve { m, cursor: 0 }
        }
    }

    fn recheck_keyed_batch(
        c: &Connection,
        view: &View<'_>,
        compiled: &Compiled,
        matcher: &Matcher,
        warn: &BTreeMap<String, BTreeSet<String>>,
        mut ordered: Option<OrderedEntries>,
        (mut after, mut below): (String, Option<String>),
    ) -> Result<KeyedBatchResult> {
        let mut ops = Vec::new();
        let mut checked = 0usize;
        loop {
            if checked >= KEYS_PER_STEP {
                return Ok((ops, Some((after, below)), ordered));
            }
            if let Some(cursor) = below.take() {
                let ord = match ordered.as_mut() {
                    Some(o) => o,
                    None => ordered.insert(view.open_ordered()?),
                };
                let hi = format!("{after}/");
                let ip_mask = view.ip_mask();
                if OrderedEntries::needs_numeric_index(&hi, &ip_mask)
                    && !ord.prepare_numeric_step(&ip_mask, NUMERIC_PREPARE_PER_STEP)?
                {
                    return Ok((ops, Some((after, Some(cursor))), ordered));
                }
                // Every descendant of a subdomain rule, a page at a time (CP9).
                let (page, next) = super::source::descendants_page_ordered(
                    ord,
                    view,
                    &after,
                    &cursor,
                    KEYS_PER_STEP - checked,
                )?;
                for d in &page {
                    check_key_one(
                        c,
                        view,
                        compiled,
                        matcher,
                        warn,
                        d,
                        |bad| view.key_rules_ordered(ord, d, bad),
                        &mut ops,
                    )?;
                }
                checked += page.len();
                below = next;
                continue;
            }
            let next = matcher.names()?.after(&after)?;
            let Some((k, f)) = next else {
                return Ok((ops, None, ordered));
            };
            checked += 1;
            after = k;
            let Some(f) = f else { continue };
            if matcher.matches_key(&after)?.is_some() {
                let ord = match ordered.as_mut() {
                    Some(o) => o,
                    None => ordered.insert(view.open_ordered()?),
                };
                check_key_one(
                    c,
                    view,
                    compiled,
                    matcher,
                    warn,
                    &after,
                    |bad| view.key_rules_ordered(ord, &after, bad),
                    &mut ops,
                )?;
            }
            if !f.subs().is_empty() {
                below = Some(String::new());
            }
        }
    }

    fn recheck_patterns_batch(
        c: &Connection,
        view: &View<'_>,
        compiled: &Compiled,
        matcher: &Matcher,
        warn: &BTreeMap<String, BTreeSet<String>>,
        (feed, cursor): (usize, Option<KeyCursor>),
    ) -> Result<PatternBatchResult> {
        let mut targets: Vec<(String, i64, picket_rules::RuleType)> =
            feeds_taking(view.spec, view, picket_rules::RuleType::Dns)
                .into_iter()
                .map(|(f, run)| (f, run, picket_rules::RuleType::Dns))
                .collect();
        targets.extend(
            feeds_taking(view.spec, view, picket_rules::RuleType::Ip)
                .into_iter()
                .map(|(f, run)| (f, run, picket_rules::RuleType::Ip)),
        );
        let Some((f, run, rt)) = targets.get(feed) else {
            return Ok((Vec::new(), None));
        };
        let rt = *rt;
        let filter = if rt == picket_rules::RuleType::Ip {
            KeyFilter::KeyedBlocks
        } else {
            KeyFilter::All
        };
        let page = view.entries().open(c).feed_keys_bounded(
            (f.as_str(), *run),
            rt,
            None,
            filter,
            cursor.as_ref(),
            SCAN_ROWS_PER_STEP,
            SCAN_RECORDS_PER_STEP,
        )?;
        let mut ops = Vec::new();
        let mut prev_key = String::new();
        for e in page.entries {
            let key = if rt == picket_rules::RuleType::Ip {
                reverse_dotted(&e.key)
            } else {
                e.key
            };
            if key == prev_key {
                continue;
            }
            check_key_one(
                c,
                view,
                compiled,
                matcher,
                warn,
                &key,
                |bad| view.key_rules(c, &key, bad),
                &mut ops,
            )?;
            prev_key = key;
        }
        let next = match page.next {
            Some(n) => Some((feed, Some(n))),
            None => Some((feed + 1, None)),
        };
        Ok((ops, next))
    }

    pub async fn run_step(&mut self) -> Result<Step> {
        let stage = std::mem::replace(&mut self.stage, RStage::Done);
        self.stage = match stage {
            RStage::Start => {
                let model = self.cx.config.model().await?;
                let mut by_matcher: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for b in model
                    .bundles
                    .values()
                    .filter(|b| b.purpose == BundlePurpose::Block)
                {
                    let (warn, allow) = concerned(&model, &b.id);
                    for id in warn.keys().chain(allow.iter()) {
                        if self.by.as_deref().is_none_or(|x| x == id) {
                            let v = by_matcher.entry(id.clone()).or_default();
                            if !v.contains(&b.id) {
                                v.push(b.id.clone());
                            }
                        }
                    }
                }
                for id in unassigned_warn_map(&model).into_keys() {
                    if self.by.as_deref().is_none_or(|x| x == id) {
                        let v = by_matcher.entry(id).or_default();
                        if !v.iter().any(|x| x == UNASSIGNED_TARGET) {
                            v.push(UNASSIGNED_TARGET.to_string());
                        }
                    }
                }
                if let Some(by) = &self.by {
                    by_matcher.entry(by.clone()).or_default();
                }
                self.ids = by_matcher.into_iter().collect();
                self.model = Some(Arc::new(model));
                if self.ids.is_empty() {
                    RStage::Orphans { cursor: 0 }
                } else {
                    RStage::Load { m: 0 }
                }
            }
            RStage::Load { m } => {
                let Some((id, _)) = self.ids.get(m).cloned() else {
                    return Ok(self.finish_matchers());
                };
                let model = self.model()?;
                let loading = self.loading.take();
                let (entries, compiler) = (self.cx.entries.clone(), self.cx.compiler.clone());
                let (loading, source, done) = self
                    .cx
                    .db
                    .read(move |c| {
                        let mut l = match loading {
                            Some(l) => l,
                            None => match MatcherLoad::new(&entries, &model, &id) {
                                Some(l) => l.counted(&compiler),
                                None => return Ok::<_, anyhow::Error>((None, None, Some(None))),
                            },
                        };
                        Ok(match l.step(c)? {
                            Some(r) => (None, Some(l.remember(&compiler)), Some(Some(r))),
                            None => (Some(l), None, None),
                        })
                    })
                    .await?;
                self.loading = loading;
                self.source = source;
                if let Some(d) = &done {
                    self.outcome = Some(Checked::of(d));
                }
                match done {
                    None => RStage::Load { m },
                    Some(Some(Ok(matcher))) => {
                        self.matcher = Some(Arc::new(matcher));
                        if self.ids[m].1.is_empty() {
                            RStage::Resolve { m, cursor: 0 }
                        } else {
                            RStage::Keyed {
                                m,
                                b: 0,
                                after: String::new(),
                                below: None,
                            }
                        }
                    }
                    // Gone, or too large to check: its open warnings are resolved on what can
                    // be checked (a deleted bundle's all go; a too-large one's stay while
                    // paired).
                    Some(None) | Some(Some(Err(_))) => {
                        self.matcher = None;
                        RStage::Resolve { m, cursor: 0 }
                    }
                }
            }
            RStage::Keyed { m, b, after, below } => {
                let Some(held) = self.block(m, b).await? else {
                    let next = self.next_block(m, b);
                    return Ok(self.set(next));
                };
                let matcher = self.matcher.clone().ok_or_else(|| anyhow!("no matcher"))?;
                let model = self.model()?;
                let entries = self.cx.entries.clone();
                let ordered_in = self.keyed_src.take();
                let (ops, next, ordered_back) = self
                    .cx
                    .db
                    .read(move |c| {
                        let view = held.view(&entries)?;
                        let (warn, _) = concerned_for(&model, &held.spec.id);
                        Self::recheck_keyed_batch(
                            c,
                            &view,
                            &held.compiled,
                            &matcher,
                            &warn,
                            ordered_in,
                            (after, below),
                        )
                    })
                    .await?;
                apply_ops(
                    &self.cx,
                    ops.into_iter()
                        .filter(|o| matches!(o, WarnOp::Hold { .. }))
                        .collect(),
                )
                .await?;
                match next {
                    Some((after, below)) => {
                        self.keyed_src = ordered_back;
                        RStage::Keyed { m, b, after, below }
                    }
                    None if matcher_has_patterns(&self.matcher) => RStage::Patterns {
                        m,
                        b,
                        feed: 0,
                        cursor: None,
                    },
                    None => RStage::Ips {
                        m,
                        b,
                        at: IpAt::START,
                    },
                }
            }
            RStage::Patterns { m, b, feed, cursor } => {
                let Some(held) = self.block(m, b).await? else {
                    let next = self.next_block(m, b);
                    return Ok(self.set(next));
                };
                let matcher = self.matcher.clone().ok_or_else(|| anyhow!("no matcher"))?;
                let model = self.model()?;
                let entries = self.cx.entries.clone();
                let (ops, next) = self
                    .cx
                    .db
                    .read(move |c| {
                        let view = held.view(&entries)?;
                        let (warn, _) = concerned_for(&model, &held.spec.id);
                        Self::recheck_patterns_batch(
                            c,
                            &view,
                            &held.compiled,
                            &matcher,
                            &warn,
                            (feed, cursor),
                        )
                    })
                    .await?;
                apply_ops(
                    &self.cx,
                    ops.into_iter()
                        .filter(|o| matches!(o, WarnOp::Hold { .. }))
                        .collect(),
                )
                .await?;
                match next {
                    Some((feed, cursor)) => RStage::Patterns { m, b, feed, cursor },
                    None => RStage::Ips {
                        m,
                        b,
                        at: IpAt::START,
                    },
                }
            }
            RStage::Ips { m, b, at } => {
                let Some(held) = self.block(m, b).await? else {
                    let next = self.next_block(m, b);
                    return Ok(self.set(next));
                };
                let matcher = self.matcher.clone().ok_or_else(|| anyhow!("no matcher"))?;
                if matcher.ips.is_empty() {
                    let next = self.next_block(m, b);
                    return Ok(self.set(next));
                }
                let model = self.model()?;
                let entries = self.cx.entries.clone();
                let (ops, next) = self
                    .cx
                    .db
                    .read(move |c| {
                        let view = held.view(&entries)?;
                        let (warn, _) = concerned_for(&model, &held.spec.id);
                        let (rows, next) = ip_rules_page(c, &view, at)?;
                        let mut ops = Vec::new();
                        // Holds only: the resolve stage ends the open warnings that went.
                        let none = OpenWarnings::default();
                        check_ip_rows(
                            c,
                            &view,
                            &held.compiled,
                            &[&*matcher],
                            &warn,
                            &none,
                            &rows,
                            &mut ops,
                        )?;
                        Ok::<_, anyhow::Error>((ops, next))
                    })
                    .await?;
                apply_ops(&self.cx, ops).await?;
                match next {
                    Some(at) => RStage::Ips { m, b, at },
                    None => self.next_block(m, b),
                }
            }
            RStage::Resolve { m, cursor } => {
                let Some((by, blocks)) = self.ids.get(m).cloned() else {
                    return Ok(self.finish_matchers());
                };
                // A re-check of this bundle alone may have run since the matcher was loaded, and the
                // pages checked with it then opened ended warnings again, or named a feed that no
                // longer lists the entry: the bundle is checked again as it is now.
                let now = Arc::new(self.cx.config.model().await?);
                self.model = Some(now.clone());
                if self.source.is_some()
                    && self.source != MatcherLoad::new(&self.cx.entries, &now, &by).map(|l| l.source())
                {
                    self.matcher = None;
                    return Ok(self.set(RStage::Load { m }));
                }
                if let Some(o) = self.outcome.take() {
                    // Every target it concerns was checked against it (or it was skipped).
                    let model = self.model()?;
                    let rows = match o {
                        Checked::Gone => vec![(String::new(), by.clone(), o)],
                        _ => blocks
                            .iter()
                            .filter(|b| *b == UNASSIGNED_TARGET || model.bundles.contains_key(*b))
                            .map(|b| (b.clone(), by.clone(), o))
                            .collect(),
                    };
                    record_checks(&self.cx, rows, &[(by.clone(), o)]).await?;
                }
                let matcher = self.matcher.clone();
                let model = self.model()?;
                let entries = self.cx.entries.clone();
                let (ops, last) = self
                    .cx
                    .db
                    .read(move |c| {
                        let open: Vec<OpenWarning> = open_page(c, "by_bundle_id", Some(&by), cursor)?;
                        let last = (open.len() >= OPEN_PER_STEP)
                            .then(|| open.last().map(|o| o.id))
                            .flatten();
                        let ops = ended(c, &entries, &model, Some(matcher.as_deref()), open)?;
                        Ok::<_, anyhow::Error>((ops, last))
                    })
                    .await?;
                apply_ops(&self.cx, ops).await?;
                match last {
                    Some(cursor) => RStage::Resolve { m, cursor },
                    None => self.after_matcher(m),
                }
            }
            RStage::Orphans { cursor } => {
                if self.by.is_some() {
                    RStage::Done
                } else {
                    let checked: BTreeSet<String> = self.ids.iter().map(|(id, _)| id.clone()).collect();
                    let checked_for_alerts = checked.clone();
                    let model = self.model()?;
                    let entries = self.cx.entries.clone();
                    let (ops, last) = self
                        .cx
                        .db
                        .read(move |c| {
                            let mut open = open_page(c, "by_bundle_id", None, cursor)?;
                            let last = (open.len() >= OPEN_PER_STEP)
                                .then(|| open.last().map(|o| o.id))
                                .flatten();
                            open.retain(|o| !checked.contains(&o.by_bundle));
                            let ops = ended(c, &entries, &model, None, open)?;
                            Ok::<_, anyhow::Error>((ops, last))
                        })
                        .await?;
                    apply_ops(&self.cx, ops).await?;
                    match last {
                        Some(cursor) => RStage::Orphans { cursor },
                        None => {
                            resolve_orphan_incomplete(&self.cx, &checked_for_alerts).await?;
                            // `safety_checks.major_sites` may have changed.
                            for b in self.model()?.bundles.values() {
                                if b.purpose == BundlePurpose::Block {
                                    request(&self.cx, Target::Block(b.id.clone())).await;
                                }
                            }
                            RStage::Done
                        }
                    }
                }
            }
            RStage::Done => RStage::Done,
        };
        if matches!(self.stage, RStage::Done) {
            self.done().await;
            return Ok(Step::Done);
        }
        Ok(Step::More)
    }

    fn set(&mut self, stage: RStage) -> Step {
        self.stage = stage;
        if matches!(self.stage, RStage::Done) {
            Step::Done
        } else {
            Step::More
        }
    }

    /// The re-check ran to its end: its record goes unless a newer request came.
    async fn done(&mut self) {
        if self.seq > 0 {
            finished(&self.cx, self.target.clone(), self.seq).await;
            self.seq = 0;
        }
    }

    /// The stage after matcher `m`: the next matcher, or the orphans.
    fn after_matcher(&mut self, m: usize) -> RStage {
        self.matcher = None;
        self.source = None;
        self.outcome = None;
        self.block = None;
        self.keyed_src = None;
        if m + 1 < self.ids.len() {
            RStage::Load { m: m + 1 }
        } else {
            RStage::Orphans { cursor: 0 }
        }
    }

    fn finish_matchers(&mut self) -> Step {
        self.set(RStage::Orphans { cursor: 0 })
    }
}

fn matcher_has_patterns(m: &Option<Arc<Matcher>>) -> bool {
    m.as_ref().is_some_and(|m| m.has_patterns())
}

impl HeavyJob for RecheckJob {
    fn kind(&self) -> &str {
        "warnings_recheck"
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn step(&mut self) -> BoxFuture<'_, Result<Step>> {
        Box::pin(async move {
            let s = self.run_step().await?;
            if s == Step::Done {
                self.done().await;
            }
            Ok(s)
        })
    }

    /// A newer re-check of the same target checks everything again.
    fn supersedable(&self) -> bool {
        true
    }
}

/// One block bundle's major sites ([`super::major`]) and open warnings re-checked after its definition or IP rules changed, or after
/// it was deleted (bundles.md §3): each goes once its block bundle, its feed's place in it, its
/// pairing or its entry is gone ([`holds`] without the matcher: the warn or allow bundle's own
/// changes re-check through [`RecheckJob`]). A heavy-lane P2 job, a page of warnings per step.
pub struct ResolveJob {
    cx: BuildCx,
    bundle: String,
    target: String,
    seq: i64,
    cursor: i64,
    model: Option<Arc<Model>>,
}

impl ResolveJob {
    pub fn new(cx: BuildCx, bundle: String, seq: i64) -> Self {
        let target = Target::Block(bundle.clone()).key();
        Self {
            cx,
            bundle,
            target,
            seq,
            cursor: 0,
            model: None,
        }
    }

    async fn run_step(&mut self) -> Result<Step> {
        let model = match &self.model {
            Some(m) => m.clone(),
            None => {
                let m = Arc::new(self.cx.config.model().await?);
                self.model = Some(m.clone());
                m
            }
        };
        let (bundle, cursor) = (self.bundle.clone(), self.cursor);
        let entries = self.cx.entries.clone();
        let (ops, last) = self
            .cx
            .db
            .read(move |c| {
                let open = open_page(c, "bundle_id", Some(&bundle), cursor)?;
                let last = (open.len() >= OPEN_PER_STEP)
                    .then(|| open.last().map(|o| o.id))
                    .flatten();
                let ops = ended(c, &entries, &model, None, open)?;
                Ok::<_, anyhow::Error>((ops, last))
            })
            .await?;
        apply_ops(&self.cx, ops).await?;
        match last {
            Some(c) => {
                self.cursor = c;
                Ok(Step::More)
            }
            None => {
                if self.bundle != UNASSIGNED_TARGET {
                    super::major::recheck(&self.cx, &self.bundle).await?;
                }
                if self.seq > 0 {
                    finished(&self.cx, self.target.clone(), self.seq).await;
                    self.seq = 0;
                }
                Ok(Step::Done)
            }
        }
    }
}

impl HeavyJob for ResolveJob {
    fn kind(&self) -> &str {
        "warnings_resolve"
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn step(&mut self) -> BoxFuture<'_, Result<Step>> {
        Box::pin(self.run_step())
    }

    fn supersedable(&self) -> bool {
        true
    }
}

/// An open warning, as the resolve passes read it.
struct OpenWarning {
    id: i64,
    kind: String,
    by_bundle: String,
    value: String,
    feed: String,
    bundle: Option<String>,
}

impl OpenWarning {
    fn clear(self) -> WarnOp {
        WarnOp::Clear {
            kind: if self.kind == "warn" { "warn" } else { "allow" },
            by_bundle: self.by_bundle,
            value: self.value,
            feed: self.feed,
            bundle: self.bundle.unwrap_or_default(),
        }
    }
}

/// A page of open warnings (with `col` = `id`, or all) after id `cursor`, in id order: for one
/// bundle through its `(col, status)` index, so a page never scans other bundles' warnings.
fn open_page(
    c: &Connection,
    col: &'static str,
    id: Option<&str>,
    cursor: i64,
) -> rusqlite::Result<Vec<OpenWarning>> {
    let map = |r: &rusqlite::Row<'_>| {
        Ok(OpenWarning {
            id: r.get(0)?,
            kind: r.get(1)?,
            by_bundle: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            value: r.get(3)?,
            feed: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            bundle: r.get(5)?,
        })
    };
    match id {
        Some(id) => {
            let mut st = c.prepare_cached(&format!(
                "SELECT id, kind, by_bundle_id, value, feed_id, bundle_id FROM warnings
                 WHERE {col} = ?2 AND status = 'open' AND id > ?1 ORDER BY id LIMIT ?3"
            ))?;
            st.query_map(params![cursor, id, OPEN_PER_STEP], map)?.collect()
        }
        None => {
            // In id order from the cursor (`+status` keeps the planner on the rowid range).
            let mut st = c.prepare_cached(
                "SELECT id, kind, by_bundle_id, value, feed_id, bundle_id FROM warnings
                 WHERE id > ?1 AND +status = 'open' ORDER BY id LIMIT ?2",
            )?;
            st.query_map(params![cursor, OPEN_PER_STEP], map)?.collect()
        }
    }
}

/// The ends of those among the `open` warnings that no longer hold; `m`: as [`holds`] takes it. One
/// block bundle's rules are held at a time.
fn ended(
    c: &Connection,
    entries: &Entries,
    model: &Model,
    m: Option<Option<&Matcher>>,
    mut open: Vec<OpenWarning>,
) -> Result<Vec<WarnOp>> {
    open.sort_by(|a, b| (&a.bundle, &a.feed).cmp(&(&b.bundle, &b.feed)));
    let (mut ops, mut read) = (Vec::new(), None);
    for o in open {
        if !holds(c, entries, model, m, &o, &mut read)? {
            ops.push(o.clear());
        }
    }
    Ok(ops)
}

/// True while an open warning still holds: its block bundle exists and holds the feed with the
/// entry's rule type, the feed lists the entry and the build compiles it, the settings check the
/// feed's category against the warn bundle (or some profile pairs the allow bundle with the block
/// bundle), and the warn or allow bundle matches it. `m`: `None` skips the match (a structural
/// re-check); `Some(None)` when the bundle is gone or too large to load; `Some(Some(m))` its matcher.
/// `read`: the last block bundle read.
fn holds(
    c: &Connection,
    entries: &Entries,
    model: &Model,
    m: Option<Option<&Matcher>>,
    o: &OpenWarning,
    read: &mut Option<(String, Held)>,
) -> Result<bool> {
    let Some(bundle) = o.bundle.as_deref() else {
        return Ok(false);
    };
    let by_action = if o.kind == "warn" {
        BundlePurpose::Reference
    } else {
        BundlePurpose::Allow
    };
    if !model
        .bundles
        .get(&o.by_bundle)
        .is_some_and(|b| b.purpose == by_action)
    {
        return Ok(false);
    }
    let spec = if bundle == UNASSIGNED_TARGET {
        if o.kind != "warn" {
            return Ok(false);
        }
        if !eligible_unassigned_warn_feeds(model, &o.by_bundle).contains(&o.feed) {
            return Ok(false);
        }
        unassigned_spec(model, &BTreeSet::from([o.feed.clone()]))
    } else {
        let Some(def) = model
            .bundles
            .get(bundle)
            .filter(|d| d.purpose == BundlePurpose::Block)
        else {
            return Ok(false);
        };
        let (warn, allow) = concerned(model, bundle);
        let paired = if o.kind == "warn" {
            warn.get(&o.by_bundle).is_some_and(|fs| fs.contains(&o.feed))
        } else {
            allow.contains(&o.by_bundle)
        };
        if !paired {
            return Ok(false);
        }
        // The block bundle holds the feed, with the rule types it takes from it.
        Spec::of(def, model)
    };
    if spec.member(&o.feed).is_none() {
        return Ok(false);
    }
    // Each unassigned feed is read alone.
    let alone = (bundle == UNASSIGNED_TARGET).then_some(o.feed.as_str());
    let id = format!("{bundle}/{}", alone.unwrap_or_default());
    let held = match read {
        Some((read_id, held)) if *read_id == id => held,
        _ => &mut read.insert((id, Held::of(c, entries, spec)?)).1,
    };
    let modes = listed_modes(c, &held.view(entries)?, &held.compiled, &o.feed, &o.value)?;
    if !modes.any() {
        return Ok(false);
    }
    let matcher = match m {
        None => return Ok(true),
        Some(m) => m,
    };
    let Some(m) = matcher.filter(|m| m.bundle == o.by_bundle) else {
        // Paired, but not checked here (too large to load): it stays.
        return Ok(true);
    };
    let ip_match = modes.ip && IpRange::from_text(&o.value).is_some_and(|r| m.matches_ip(&r).is_some());
    let key_match = match value_key(&o.value).filter(|_| modes.keyed) {
        Some(k) => m.matches_key(&k)?.is_some(),
        None => false,
    };
    Ok(ip_match || key_match)
}

/// [`check_key_ordered`] against one matcher (holds only). `rows` reads the key's rules, only
/// once the matcher takes the key.
#[expect(
    clippy::too_many_arguments,
    reason = "re-check step's connection, row reader, view, matcher and ops"
)]
fn check_key_one(
    c: &Connection,
    view: &View<'_>,
    compiled: &Compiled,
    m: &Matcher,
    warn: &BTreeMap<String, BTreeSet<String>>,
    key: &str,
    rows: impl FnOnce(&mut u64) -> entries::Result<Vec<Row>>,
    ops: &mut Vec<WarnOp>,
) -> Result<()> {
    let Some(by_feed) = m.matches_key(key)? else {
        return Ok(());
    };
    let mut bad = 0u64;
    let rows = compiled.blocks(view.spec, By::Name, rows(&mut bad)?);
    let value = reverse_dotted(key);
    let mut seen = BTreeSet::new();
    for r in &rows {
        if !seen.insert(r.feed.clone()) {
            continue;
        }
        if m.kind == "warn" && !warn.get(&m.bundle).is_some_and(|fs| fs.contains(&r.feed)) {
            continue;
        }
        let raw = view.raw_of(c, r)?.map(|x| x.0).unwrap_or_default();
        ops.push(WarnOp::Hold {
            kind: m.kind,
            by_bundle: m.bundle.clone(),
            by_feed: by_feed.clone(),
            value: value.clone(),
            feed: r.feed.clone(),
            raw,
            bundle: view.spec.id.clone(),
        });
    }
    Ok(())
}

#[derive(Clone, Copy, Default)]
struct ListedModes {
    keyed: bool,
    ip: bool,
}

impl ListedModes {
    fn any(self) -> bool {
        self.keyed || self.ip
    }
}

/// The key a warning's value has as a name: a name's, or an IPv4 address's text. A name's value is its
/// stored key turned round, so it isn't read as rule text, which refuses a name that `literal_punycode`
/// keeps.
fn value_key(value: &str) -> Option<String> {
    let key = reverse_dotted(value);
    picket_rules::RuleName::from_reversed(&key).is_ok().then_some(key)
}

/// Which match modes `feed` supports for `value` with a block the build compiles: `keyed` (`Name` /
/// `HostMapping` / `IpLiteral`) and/or `ip` (`IpLiteral` / `IpRange`).
fn listed_modes(
    c: &Connection,
    view: &View<'_>,
    compiled: &Compiled,
    feed: &str,
    value: &str,
) -> Result<ListedModes> {
    let mut modes = ListedModes::default();
    if IpRange::from_text(value).is_some() {
        let rows = view.stored_at(c, value, Some(feed), &mut 0)?;
        modes.ip = !compiled.blocks(view.spec, By::Address, rows).is_empty();
    }
    if let Some(key) = value_key(value) {
        let rows = view.key_rules(c, &key, &mut 0)?;
        let blocks = compiled.blocks(view.spec, By::Name, rows);
        modes.keyed = blocks.iter().any(|r| r.feed == feed);
    }
    Ok(modes)
}

/// A digest of what decides which safety checks apply globally: category reference settings,
/// feed categories/formats and whether each feed is unassigned (not in any bundle), bundle
/// purposes, and each profile's allow/block/trial pairing. Per-bundle feed membership changes are
/// already checked by that bundle's own build and resolve pass without triggering a global recheck.
pub fn pairing_digest(model: &Model) -> String {
    let assigned: BTreeSet<&str> = model
        .bundles
        .values()
        .flat_map(|b| b.feeds.iter().map(|bf| bf.feed.as_str()))
        .collect();
    let feeds: BTreeMap<&str, (&str, FeedFormat, bool)> = model
        .feeds
        .values()
        .map(|f| {
            (
                f.id.as_str(),
                (f.category.as_str(), f.format, !assigned.contains(f.id.as_str())),
            )
        })
        .collect();
    let bundles: BTreeMap<&str, &str> = model
        .bundles
        .values()
        .map(|b| (b.id.as_str(), b.purpose.as_str()))
        .collect();
    type Pairing = (Vec<String>, Vec<String>, Vec<String>);
    let pairs: BTreeMap<&str, Pairing> = model
        .profiles
        .values()
        .map(|p| {
            (
                p.id.as_str(),
                (
                    p.edge.allow.clone(),
                    p.edge.block.clone(),
                    p.trial_bundles.clone(),
                ),
            )
        })
        .collect();
    let s =
        serde_json::to_string(&(&model.settings.safety_checks, feeds, bundles, pairs)).unwrap_or_default();
    picket_api::ids::object_id(s.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A read error of the stored warning is an error, never "no such warning": that would store
    /// the warning twice.
    #[tokio::test]
    async fn an_unreadable_warning_is_not_taken_for_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::Db::open(crate::db::DbOptions::core(dir.path())).unwrap();
        db.write(|c| crate::db::schema::create(c, &crate::db::schema::CORE))
            .await
            .unwrap();
        let alerts = crate::alerts::Alerts::new(db.clone(), crate::state::UiEvents::new(), Arc::default());
        db.write(move |c| {
            // A table of this connection's own hides the real one and takes a status no text can hold.
            c.execute_batch(
                "CREATE TEMP TABLE warnings AS SELECT * FROM main.warnings;
                 INSERT INTO warnings(id, kind, by_bundle_id, value, feed_id, bundle_id, first_seen, last_seen, status)
                 VALUES (1, 'warn', 'wr', 'a.example', 'f', 'b', '', '', x'00');",
            )?;
            let hold = WarnOp::Hold {
                kind: "warn",
                by_bundle: "wr".into(),
                by_feed: "ref".into(),
                value: "a.example".into(),
                feed: "f".into(),
                raw: String::new(),
                bundle: "b".into(),
            };
            let tx = c.transaction()?;
            let done = apply(&tx, &alerts, &[hold], "2026-12-01T00:00:00.000000Z", &mut Changes::default());
            assert!(
                matches!(done, Err(rusqlite::Error::InvalidColumnType(..))),
                "{done:?}"
            );
            let n: i64 = tx.query_row("SELECT count(*) FROM warnings", [], |r| r.get(0))?;
            assert_eq!(n, 1);
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    }

    /// The checks of a build end only the open warnings that no longer hold: with none open, what
    /// matches nothing gives no change at all, however many feeds and allow bundles there are.
    #[test]
    fn only_open_warnings_that_no_longer_hold_are_ended() {
        use crate::feeds::testkit;
        use crate::store::record::tests::run;
        use picket_rules::RuleType;
        use picket_rules::classify::{Item, Line};
        use picket_rules::formats::{DomainsAs, Format, parse_line};

        let c = crate::store::control::tests::db();
        let entries = testkit::memory(&c).unwrap();
        let put = |feed: &str, lines: &[&str]| {
            let recs = lines.iter().zip(1u64..).map(|(l, id)| {
                let Line::Items(items) = parse_line(Format::Plain, DomainsAs::Subdomains, l, false) else {
                    panic!("skipped {l}")
                };
                let [Item::Rule(r)] = items.as_slice() else {
                    panic!("{l}: {items:?}")
                };
                testkit::rule(id, r, l, run(1))
            });
            testkit::seed(&c, entries.registry(), feed, Some(1), recs.collect()).unwrap();
        };
        put(
            "f1",
            &["hit.example", "miss.example", "10.1.0.0/16", "192.0.2.0/24"],
        );
        put("f2", &["miss.example"]);
        put("ref", &["hit.example", "10.0.0.0/8"]);
        let spec = |id: &str, purpose, feeds: &[&str]| Spec {
            id: id.into(),
            purpose,
            members: feeds
                .iter()
                .zip(0u32..)
                .map(|(f, position)| Member {
                    feed: (*f).into(),
                    position,
                    types: vec![RuleType::Dns, RuleType::Ip],
                    tier: Tier::Hot,
                    downloaded: true,
                })
                .collect(),
            ignores: Vec::new(),
            max_shard_keys: 0,
            hot_max_mib: None,
            pattern_budget: picket_bundle::patterns::DEFAULT_BUDGET,
            def_hash: String::new(),
        };
        let matcher = |id: &str, purpose| Matcher::load(&entries, &c, &spec(id, purpose, &["ref"])).unwrap();
        let matchers = BTreeMap::from([
            ("al".to_string(), Some(matcher("al", BundlePurpose::Allow))),
            ("wr".to_string(), Some(matcher("wr", BundlePurpose::Reference))),
        ]);
        // The reference bundle is checked for f1 only.
        let warn = BTreeMap::from([("wr".to_string(), BTreeSet::from(["f1".to_string()]))]);
        let block = spec("b", BundlePurpose::Block, &["f1", "f2"]);
        let runs = Runs::from([("f1".into(), 1), ("f2".into(), 1)]);
        let view = View::new(&entries, &block, &runs).unwrap();
        let compiled = Compiled::of(&view, &c).unwrap();

        let check = |open: &OpenWarnings| {
            let mut ops = Vec::new();
            let mut src = view.open_ordered().unwrap();
            for key in ["example.gone", "example.hit", "example.miss"] {
                check_key_ordered(
                    &c, &mut src, &view, &compiled, &matchers, &warn, open, key, &mut ops,
                )
                .unwrap();
            }
            let (rows, _) = ip_rules_page(&c, &view, IpAt::START).unwrap();
            assert_eq!(rows.len(), 2);
            let ms: Vec<&Matcher> = matchers.values().flatten().collect();
            check_ip_rows(&c, &view, &compiled, &ms, &warn, open, &rows, &mut ops).unwrap();
            let mut holds = Vec::new();
            let mut clears = Vec::new();
            for op in ops {
                match op {
                    WarnOp::Hold {
                        by_bundle,
                        value,
                        feed,
                        ..
                    } => holds.push((by_bundle, value, feed)),
                    WarnOp::Clear {
                        by_bundle,
                        value,
                        feed,
                        ..
                    } => clears.push((by_bundle, value, feed)),
                }
            }
            (holds, clears)
        };
        let of = |v: &[(&str, &str, &str)]| -> Vec<(String, String, String)> {
            v.iter()
                .map(|(by, value, feed)| ((*by).into(), (*value).into(), (*feed).into()))
                .collect()
        };
        let held = of(&[
            ("al", "hit.example", "f1"),
            ("wr", "hit.example", "f1"),
            ("al", "10.1.0.0/16", "f1"),
            ("wr", "10.1.0.0/16", "f1"),
        ]);
        assert_eq!(check(&OpenWarnings::default()), (held.clone(), Vec::new()));

        let gone = of(&[
            ("al", "gone.example", "f2"),
            ("al", "miss.example", "f1"),
            ("wr", "miss.example", "f1"),
            ("al", "192.0.2.0/24", "f1"),
        ]);
        let mut open = OpenWarnings::default();
        for (by_bundle, value, feed) in held.iter().chain(&gone) {
            open.add(&OpenWarning {
                id: 0,
                kind: if by_bundle == "wr" { "warn" } else { "allow" }.into(),
                by_bundle: by_bundle.clone(),
                value: value.clone(),
                feed: feed.clone(),
                bundle: Some("b".into()),
            });
        }
        assert_eq!(check(&open), (held, gone));
    }

    fn index(ranges: Vec<(IpRange, &str)>) -> IpIndex {
        let mut acc = IpAcc::default();
        // Two pages, so the merge runs.
        let (a, b) = ranges.split_at(ranges.len() / 2);
        acc.add_page(a.to_vec());
        acc.add_page(b.to_vec());
        acc.finish()
    }

    #[test]
    fn ip_index_finds_an_overlapping_range() {
        let r = |s: &str| IpRange::from_text(s).unwrap();
        let idx = index(vec![
            (r("10.0.0.0/8"), "a"),
            (r("192.168.1.0/24"), "b"),
            (r("192.168.0.5"), "c"),
            (r("2001:db8::/32"), "d"),
        ]);
        assert_eq!(idx.find(&r("10.1.2.3")), Some("a"));
        assert_eq!(idx.find(&r("192.168.1.200")), Some("b"));
        assert_eq!(idx.find(&r("192.168.0.5")), Some("c"));
        assert!(idx.find(&r("192.168.0.0/16")).is_some());
        assert_eq!(idx.find(&r("11.0.0.1")), None);
        assert_eq!(idx.find(&r("192.168.2.1")), None);
        assert_eq!(idx.find(&r("2001:db8::1")), Some("d"));
        assert_eq!(idx.find(&r("2001:db9::1")), None);
        // A long range before a short one still covers what follows it.
        let idx = index(vec![(r("1.0.0.0/8"), "long"), (r("1.2.3.4"), "short")]);
        assert_eq!(idx.find(&r("1.200.0.1")), Some("long"));
    }

    /// Pages merged one at a time give the order one sort of everything gives (equal ranges in
    /// page order), so the index answers as if built at once.
    #[test]
    fn paged_merges_equal_one_sort() {
        let mut all: Vec<(IpRange, String)> = Vec::new();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for i in 0..2000 {
            let a = (next() % 5000) as u128;
            let len = (next() % 300) as u128;
            all.push((
                IpRange {
                    v4: next() % 3 != 0,
                    first: a,
                    last: a + len,
                },
                format!("f{}", i % 7),
            ));
        }
        let mut acc = IpAcc::default();
        for chunk in all.chunks(137) {
            acc.add_page(chunk.iter().map(|(r, f)| (*r, f.as_str())).collect());
        }
        let idx = acc.finish();
        let mut v4: Vec<(u128, u128, &str)> = all
            .iter()
            .filter(|(r, _)| r.v4)
            .map(|(r, f)| (r.first, r.last, f.as_str()))
            .collect();
        v4.sort_by_key(|a| (a.0, a.1));
        let got: Vec<(u128, u128, &str)> = idx
            .v4
            .0
            .iter()
            .map(|(a, b, f)| (*a, *b, idx.feeds[*f as usize].as_str()))
            .collect();
        assert_eq!(got, v4);
        for _ in 0..500 {
            let a = (next() % 5600) as u128;
            let q = IpRange {
                v4: true,
                first: a,
                last: a + (next() % 50) as u128,
            };
            let brute = all
                .iter()
                .any(|(r, _)| r.v4 && r.first <= q.last && r.last >= q.first);
            assert_eq!(idx.find(&q).is_some(), brute);
        }
    }
}
