//! `$badfilter` (resolved at compile time, removing only the rules it targets) and the cross-feed
//! cancellations core reports as `bundle_guardrail`.
//!
//! **Scope.** In a block bundle's compiled `dns` and `ip` rules a `$badfilter` cancels rules of its own feed only: one provider's
//! correction of its own list must not remove the same rule from another provider's
//! ([`resolve_by_feed`]). Every other bundle is one list, whichever feed a rule came from
//! ([`resolve`]).
//!
//! A `$badfilter` rule targets rules as urlfilter's `negatesBadfilter` does: same exception-ness,
//! same pattern text (as urlfilter keeps it), same negated request types, same `$important`, `$all`
//! on both or neither, and equal `$client` and `$ctag` sets. urlfilter doesn't compare `$dnstype`, `$denyallow` or
//! `$dnsrewrite`, so `||d^$badfilter` also removes `||d^$dnstype=A`. Host rules, hosts lines and
//! `plain` names are never targets (they aren't network rules), and neither are `$dnsrewrite`
//! rules: AdGuard computes rewrites without `$badfilter`. An address by itself is a target in any list.
//!
//! urlfilter applies a `$badfilter` only to requests it matches itself. Its pattern, `$client` and
//! `$ctag` equal the target's, so the only difference is its own `$dnstype` and `$denyallow`: a
//! `$badfilter` with neither removes its targets; one with them suppresses its targets only for
//! the queries it matches ([`crate::rule::Suppressor`]).
//!
//! Deliberate difference: with two or more `$badfilter` rules matching one request, urlfilter's
//! `filterNegatedRules` keeps a rule unless *every* one of them negates it (a quirk that depends on
//! unrelated rules). Picket resolves each `$badfilter` on its own, as the spec says.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use crate::analysis::{
    Budget, Exhausted, IPV4_TEXT, IPV6_TEXT, KeyMatcher, Overlap, may_match, patterns_overlap,
};
use crate::exclusion::{
    address_text, carries_at, exempt_addresses, is_below, is_local_exception, misses_address, related,
    reversed_name,
};
use crate::flags::{Flags, Level};
use crate::ip::{IpRange, go_ip_string};
use crate::matcher::{BundleMatcher, BundlePurpose, IpIndex, REGEX_CACHE_BUDGET};
use crate::modifiers::{ClientCond, DnsTypeCond, OnlyClient, TagCond};
use crate::rewrite::{RewriteCandidate, exception_cancels};
use crate::rrtype::TypeSet;
use crate::rule::{Kind, PatternSpec, Rule, SourceOption, Suppressor};
use crate::scan_regex::ScanRegexes;

/// What `$badfilter` does to one rule. The lists are shared by every target of one identity
/// group, so resolving costs the rules' count, not targets × `$badfilter` rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BadfilterEffect {
    /// Untouched.
    Kept,
    /// Removed by these `$badfilter` rules (indices).
    Removed { by: Arc<[usize]> },
    /// Removed only for queries one of `unless` matches.
    Suppressed {
        by: Arc<[usize]>,
        unless: Arc<[Suppressor]>,
    },
}

#[derive(Hash, PartialEq, Eq)]
struct Identity<'a> {
    /// A hostname by itself (`*.name`, `ad*.name`) has another key than the same text with options,
    /// and the compiler meets only rules of one key.
    key: &'a str,
    exception: bool,
    important: bool,
    pattern: &'a str,
    not_types: &'a [String],
    from_options: &'a BTreeSet<SourceOption>,
    client: Option<&'a ClientCond>,
    ctag: Option<&'a TagCond>,
}

/// The text of `r` that a `$badfilter` has too. An address or a CIDR block by itself has none kept: its key
/// says it all.
fn target_text(r: &Rule) -> Option<&str> {
    r.adguard_pattern()
        .or_else(|| (r.key_kind() == Kind::IpRange).then_some(""))
}

fn identity(r: &Rule) -> Option<Identity<'_>> {
    Some(Identity {
        key: &r.key,
        exception: r.is_exception(),
        important: r.is_important(),
        pattern: target_text(r)?,
        not_types: &r.spec.not_types,
        from_options: &r.spec.from_options,
        client: r.spec.client.as_ref(),
        ctag: r.spec.ctag.as_ref(),
    })
}

/// True when `rule` can be a `$badfilter` target.
pub fn is_target(rule: &Rule) -> bool {
    !rule.is_badfilter()
        && !rule.is_rewrite()
        && !rule.kind.is_browser()
        && !rule.spec.matches_nothing
        && !rule.spec.host_rule
        && target_text(rule).is_some()
}

/// True when the `$badfilter` rule `badfilter` cancels `rule`, at least for some queries, if both
/// are in one scope (one feed of a block bundle; any feeds of another bundle).
pub fn cancels(badfilter: &Rule, rule: &Rule) -> bool {
    badfilter.is_badfilter()
        && !badfilter.spec.matches_nothing
        && is_target(rule)
        && identity(badfilter).is_some_and(|b| identity(rule) == Some(b))
}

/// Resolves every `$badfilter` rule of a list against the others, all as one feed. Index i of the
/// result is the effect on `rules[i]` (`Kept` for the `$badfilter` rules themselves).
pub fn resolve(rules: &[Rule]) -> Vec<BadfilterEffect> {
    resolve_scoped(rules, |_| Some(()))
}

/// [`resolve`] for a block bundle: `feeds[i]` is the feed of `rules[i]`, and a `$badfilter` rule
/// cancels only rules of its own feed. A rule without a feed (`feeds` too short) is left as it is.
pub fn resolve_by_feed<F: Copy + Eq + Hash>(rules: &[Rule], feeds: &[F]) -> Vec<BadfilterEffect> {
    resolve_scoped(rules, |i| feeds.get(i).copied())
}

fn resolve_scoped<F: Copy + Eq + Hash>(
    rules: &[Rule],
    scope: impl Fn(usize) -> Option<F>,
) -> Vec<BadfilterEffect> {
    let mut by_identity: HashMap<(F, Identity<'_>), Vec<usize>> = HashMap::new();
    for (i, r) in rules.iter().enumerate() {
        // A `$badfilter` applies only to requests it matches itself; a bare `^` never does.
        if r.is_badfilter()
            && !r.spec.matches_nothing
            && let Some(id) = scope(i).zip(identity(r))
        {
            by_identity.entry(id).or_default().push(i);
        }
    }
    // One effect per identity group, shared by its targets.
    let groups: HashMap<(F, Identity<'_>), BadfilterEffect> = by_identity
        .into_iter()
        .map(|(id, bs)| {
            let sups: Vec<Suppressor> = bs
                .iter()
                .filter_map(|&b| rules.get(b))
                .map(Suppressor::of)
                .collect();
            let effect = if sups.iter().any(Suppressor::is_unconditional) {
                BadfilterEffect::Removed { by: bs.into() }
            } else {
                BadfilterEffect::Suppressed {
                    by: bs.into(),
                    unless: sups.into(),
                }
            };
            (id, effect)
        })
        .collect();
    rules
        .iter()
        .enumerate()
        .map(|(i, r)| {
            if !is_target(r) {
                return BadfilterEffect::Kept;
            }
            scope(i)
                .zip(identity(r))
                .and_then(|id| groups.get(&id))
                .cloned()
                .unwrap_or(BadfilterEffect::Kept)
        })
        .collect()
}

/// The most suppressor copies one build may make into the rich rules of conditionally removed
/// rules, each copy weighted by its condition's size ([`suppressor_weight`]). Every target of a
/// conditional `$badfilter` carries all the suppressors of its identity group, so N targets that
/// differ only in `$dnstype` or `$denyallow` and M conditional `$badfilter` rules make N×M copies;
/// a feed of a few hundred KB could exhaust core's memory before the bundle's own limits apply.
/// Real lists stay far below it.
pub const MAX_SUPPRESSOR_COPIES: u64 = 100_000;

/// What one copy of `s` costs against [`MAX_SUPPRESSOR_COPIES`]: one, plus each name, entity and
/// query type of its condition.
pub fn suppressor_weight(s: &Suppressor) -> u64 {
    let types = s
        .dnstype
        .as_ref()
        .map_or(0, |c| c.permitted.len().saturating_add(c.restricted.len()));
    let n = 1usize
        .saturating_add(s.denyallow.len())
        .saturating_add(s.denyallow_entities.len())
        .saturating_add(types);
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The suppressor copies a build has made, against its cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuppressorCopies {
    /// Weighted copies made so far.
    pub made: u64,
    pub cap: u64,
}

impl Default for SuppressorCopies {
    fn default() -> Self {
        SuppressorCopies {
            made: 0,
            cap: MAX_SUPPRESSOR_COPIES,
        }
    }
}

/// A build's conditional `$badfilter` rules would copy more suppressors than its cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "conditional $badfilter rules would copy more than {cap} suppressor conditions into the rules \
     they target (many rules differing only in $dnstype or $denyallow, and many $badfilter rules \
     with $dnstype or $denyallow for them): the build is refused"
)]
pub struct TooManySuppressors {
    pub cap: u64,
}

/// Applies a resolution for the compiler: `None` for a removed rule; a rule whose removal is
/// conditional comes back with its [`crate::rule::RichRule`] carrying the suppressors (it then
/// folds as a rich rule). The copied suppressors are charged to `copies` first; past its cap
/// nothing is copied and the build is refused.
pub fn effective_rich(
    rule: &Rule,
    effect: &BadfilterEffect,
    copies: &mut SuppressorCopies,
) -> Result<Option<Option<crate::rule::RichRule>>, TooManySuppressors> {
    Ok(match effect {
        BadfilterEffect::Kept => Some(rule.rich()),
        BadfilterEffect::Removed { .. } => None,
        BadfilterEffect::Suppressed { unless, .. } => {
            let cost = unless
                .iter()
                .fold(0u64, |n, s| n.saturating_add(suppressor_weight(s)));
            let made = copies.made.saturating_add(cost);
            if made > copies.cap {
                return Err(TooManySuppressors { cap: copies.cap });
            }
            copies.made = made;
            let mut rich = rule.rich().unwrap_or_else(|| crate::rule::RichRule {
                flags: rule.flags.and(Flags::ALL_LEVELS),
                ..crate::rule::RichRule::default()
            });
            rich.unless = unless.to_vec();
            Some(Some(rich))
        }
    })
}

/// How one rule cancels another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CancelKind {
    /// A `$badfilter` removes (or suppresses) the rule.
    Badfilter,
    /// An exception overrides the block for some name.
    Exception,
    /// `@@…$dnsrewrite` cancels the rewrite.
    RewriteException,
}

/// Cancelled rules a report names per canceller.
pub const CANCELLATION_SAMPLE: usize = 5;

/// The default work cap of one scan, in [`Budget`] units: a second or two of CPU for ordinary lists, and up
/// to about 20 for one made to be slow.
pub const DEFAULT_SCAN_WORK: u64 = 2_000_000_000;

/// The default bytes of pattern automata a scan keeps at once.
pub const DEFAULT_KEPT_BYTES: usize = 32 * 1024 * 1024;

/// The default of [`ScanLimits::own_names`].
pub const DEFAULT_OWN_NAMES: u64 = 40_000_000;

/// Bounds of one cross-feed scan (README §2 "Bounded"; review round 2, CC3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanLimits {
    /// Work for the whole scan; past it the scan stops and reports what it couldn't check. The names
    /// the rules themselves give are looked at even then, so with no work the scan does only that.
    pub work: u64,
    /// The steps that look may take for the blocks with a wildcard or a regular expression: one for each
    /// pair of an exception's name and such a block, unless the matcher's index tells that they don't
    /// match, and what building and running regular expressions and matching long wildcards costs. The address
    /// ranges it meets take steps too ([`Budget`]). All else it does is in proportion to the rules.
    pub own_names: u64,
    /// Bytes of pattern automata (lazy DFAs, each at most its NFA plus
    /// [`crate::analysis::OVERLAP_CACHE_BYTES`]) kept at once; patterns past it are taken in
    /// further passes.
    pub kept_bytes: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        ScanLimits {
            work: DEFAULT_SCAN_WORK,
            own_names: DEFAULT_OWN_NAMES,
            kept_bytes: DEFAULT_KEPT_BYTES,
        }
    }
}

/// One rule that cancels rules of other feeds of its bundle, aggregated (one `bundle_guardrail`
/// each, bundles.md §2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancellerReport {
    pub kind: CancelKind,
    /// Index of the exception or `$badfilter` rule.
    pub canceller: usize,
    /// Rules of other feeds it was found to cancel (all of them unless the report is `capped`).
    pub count: u64,
    /// The first of them found, at most [`CANCELLATION_SAMPLE`]; those met at an own name first.
    pub sample: Vec<usize>,
    /// It meets one of them at a name one of the two rules names itself, and not only at other
    /// names both patterns reach: `@@||ok.example^` meets `/^ads\./` only at names like
    /// `ads.ok.example`.
    pub own_name: bool,
    /// False when the scan couldn't decide everything it may cancel: the work cap stopped the scan
    /// before this rule was checked, or it is an exception pattern that may match addresses of an
    /// IP range of another feed. It may cancel rules of other feeds (more than `count`), so it is
    /// reported rather than missed.
    pub proven: bool,
}

/// What the look at own names had too much of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnNamesCut {
    /// The exceptions among the rules.
    pub exceptions: usize,
    /// The blocks with a wildcard or a regular expression, or a name open at an end, and the address ranges
    /// if it didn't get past those.
    pub blocks: usize,
}

/// What a scan found: at most one entry per exception or `$badfilter` rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrossFeedReport {
    /// By canceller index.
    pub cancellers: Vec<CancellerReport>,
    /// The work cap stopped the scan: counts may be low, and the exceptions and `$badfilter`
    /// rules it didn't get to are listed unproven.
    pub capped: bool,
    /// Set when a `capped` scan also came to the end of [`ScanLimits::own_names`]: an exception listed
    /// unproven can then be one whose own name stays blocked.
    pub own_names_cut: Option<OwnNamesCut>,
    /// The steps taken of [`ScanLimits::own_names`].
    pub own_names_steps: u64,
    /// Work spent.
    pub work: u64,
}

impl CrossFeedReport {
    /// The entry for `canceller`.
    pub fn get(&self, canceller: usize) -> Option<&CancellerReport> {
        self.cancellers
            .binary_search_by_key(&canceller, |c| c.canceller)
            .ok()
            .and_then(|i| self.cancellers.get(i))
    }

    /// True when `canceller` was found cancelling `cancelled` (as one of its sampled rules).
    pub fn sampled(&self, canceller: usize, cancelled: usize) -> bool {
        self.get(canceller).is_some_and(|c| c.sample.contains(&cancelled))
    }
}

#[derive(Default)]
struct Collector {
    by: BTreeMap<usize, CancellerReport>,
}

impl Collector {
    fn add(&mut self, kind: CancelKind, canceller: usize, cancelled: usize, own_name: bool) {
        let e = self.by.entry(canceller).or_insert(CancellerReport {
            kind,
            canceller,
            count: 0,
            sample: Vec::new(),
            own_name: false,
            proven: true,
        });
        e.count = e.count.saturating_add(1);
        if own_name && !e.own_name {
            e.sample.insert(0, cancelled);
            e.sample.truncate(CANCELLATION_SAMPLE);
        } else if e.sample.len() < CANCELLATION_SAMPLE {
            e.sample.push(cancelled);
        }
        e.own_name |= own_name;
    }

    /// `canceller` may cancel rules the scan couldn't decide.
    fn unproven(&mut self, kind: CancelKind, canceller: usize) {
        let e = self.by.entry(canceller).or_insert(CancellerReport {
            kind,
            canceller,
            count: 0,
            sample: Vec::new(),
            own_name: false,
            proven: false,
        });
        e.proven = false;
    }
}

/// Finds cancellations across feeds in one bundle, aggregated per canceller (count and sample:
/// the output is bounded by the number of exception and `$badfilter` rules, not by keys ×
/// exceptions; review round 2, CC3).
///
/// Reported: every `$badfilter` target in another feed; keyed exceptions whose scope (the key, and
/// below it with a `_SUBS` flag) overlaps a lower-level block of another feed; a keyed exception
/// and a block pattern, or an exception pattern and a keyed block, of different feeds when the
/// pattern matches the key's name (`_EXACT`) or some name below it (`_SUBS`); an exception pattern
/// and a block pattern of different feeds that can both match one name; an exception with an address
/// and the lower-level IP ranges of other feeds holding it, and (unproven) an exception pattern
/// that may match the text of an address in such a range's family. `$dnsrewrite` rules are passed
/// over ([`rewrite_cancellations_within`]).
///
/// The pattern tests are sound over ordinary names (rules.md §3 lists names with other bytes as an
/// exception): "the key's name" is decided without the patterns' conditions (a `$dnstype` or
/// `$client` exception cancels the block for the queries it matches; review round 2, CC6), "some
/// name below the key" and "one name" on the patterns' lazy automata over every ordinary text,
/// and a proof over its limits counts as an overlap. So nothing is missed, and a reported
/// cancellation may apply only to some names or queries (`@@/^foo\./` reaches every subtree:
/// `foo.<key>` is below any key).
///
/// Bounded: work is capped by `limits.work` (past it the scan stops, sets `capped` and lists the
/// rest of the exceptions and `$badfilter` rules unproven, but for those that meet a block at a
/// name they give: [`own_names`]), and at most `limits.kept_bytes` of
/// pattern automata are held at once.
pub fn cross_feed_cancellations_within<F: PartialEq>(
    rules: &[Rule],
    feeds: &[F],
    limits: ScanLimits,
) -> CrossFeedReport {
    scan_within(rules, feeds, Relation::OtherFeeds, limits)
}

/// Finds the `@@…$dnsrewrite` rules that cancel a `$dnsrewrite` rule of another feed, in any bundle.
///
/// The two are met by their names and patterns as [`cross_feed_cancellations_within`] meets an
/// exception and a block, and [`exception_cancels`], which the matcher merges rewrites with, tells
/// whether the values agree. Every exception that cancels a rewrite is reported for it, however many
/// do. A rewrite that an exception of its own feed cancels for every query it matches is passed over:
/// no other feed takes it out of force. Rules for query types that don't meet cancel nothing. Other
/// conditions are left out, so a reported cancellation may apply only to some queries. A `$badfilter`
/// rule with a `$dnsrewrite` acts as a rewrite, and one with `@@` as its exception: that is not
/// reported, since no list is known to have one.
pub fn rewrite_cancellations_within<F: PartialEq>(
    rules: &[Rule],
    feeds: &[F],
    limits: ScanLimits,
) -> CrossFeedReport {
    if !rules.iter().any(|r| r.is_rewrite() && r.is_exception()) {
        return CrossFeedReport::default();
    }
    // Each as the block or the exception it would be without its value.
    let mut plain: Vec<(usize, Rule)> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.is_rewrite() && !r.kind.is_browser() && !r.spec.matches_nothing)
        .filter(|(_, r)| !(r.is_badfilter() && r.is_exception()))
        .map(|(i, r)| {
            let mut p = r.clone();
            p.kind = r.key_kind();
            p.spec.dnsrewrite = None;
            (i, p)
        })
        .collect();
    let mut budget = Budget::new(limits.work);
    // The scan can compare the values of a pattern with those of every rule it may meet.
    let count = |exceptions: bool, patterns: bool| {
        let of = |r: &&(usize, Rule)| {
            r.1.is_exception() == exceptions
                && (!patterns || r.1.kind.is_pattern() && keyed_equivalent(&r.1).is_none())
        };
        u64::try_from(plain.iter().filter(of).count()).unwrap_or(u64::MAX)
    };
    let pairs = count(true, true)
        .saturating_mul(count(false, false))
        .saturating_add(count(true, false).saturating_mul(count(false, true)));
    let removed = budget
        .spend(pairs)
        .and_then(|()| removed_at_home(rules, feeds, &plain, &mut budget));
    if let Ok(removed) = &removed {
        plain.retain(|(i, _)| !removed.contains(i));
    }
    let limits = ScanLimits {
        work: limits.work.saturating_sub(budget.spent()),
        ..limits
    };
    let (at, plain): (Vec<usize>, Vec<Rule>) = plain.into_iter().unzip();
    let rewrites: Vec<Option<RewriteCandidate<'_>>> =
        at.iter().map(|&i| rules.get(i).and_then(candidate)).collect();
    let feeds: Vec<Option<&F>> = at.iter().map(|&i| feeds.get(i)).collect();
    let mut report = scan_within(&plain, &feeds, Relation::Rewrites(&rewrites), limits);
    report.work = report.work.saturating_add(budget.spent());
    report.capped |= removed.is_err();
    for c in &mut report.cancellers {
        // A rewrite it meets may be out of force already.
        c.proven &= removed.is_ok();
        c.kind = CancelKind::RewriteException;
        for i in std::iter::once(&mut c.canceller).chain(&mut c.sample) {
            *i = at.get(*i).copied().unwrap_or(*i);
        }
    }
    report
}

fn candidate(r: &Rule) -> Option<RewriteCandidate<'_>> {
    r.spec.dnsrewrite.as_ref().map(|rewrite| RewriteCandidate {
        rewrite,
        important: r.is_important(),
        exception: r.is_exception(),
    })
}

/// The rewrites among `plain` (rules of `rules` by index, without their values) that exceptions of
/// their own feed cancel for every query ([`AtHome::removes`]).
fn removed_at_home<F: PartialEq>(
    rules: &[Rule],
    feeds: &[F],
    plain: &[(usize, Rule)],
    budget: &mut Budget,
) -> Result<HashSet<usize>, Exhausted> {
    let home = AtHome::of(rules, feeds, plain);
    let mut removed = HashSet::new();
    for (i, r) in plain.iter().filter(|(_, r)| !r.is_exception()) {
        if home.removes(*i, r, budget)? {
            removed.insert(*i);
        }
    }
    Ok(removed)
}

/// The reversed name of a rule that a key stands for, with its forms.
fn named(r: &Rule) -> Option<(String, Flags)> {
    own_name(r)
        .filter(|n| n.2)
        .map(|(name, flags, _)| (name.reversed(), flags))
}

/// The rewrite exceptions of a bundle, as the rewrites of their own feeds meet them.
struct AtHome<'a, F> {
    rules: &'a [Rule],
    feeds: &'a [F],
    /// By reversed name (true) or, for a pattern no key stands for, by its text (false).
    exceptions: HashMap<(bool, String), Vec<(usize, Flags)>>,
    /// Those patterns.
    patterns: Vec<usize>,
}

impl<'a, F: PartialEq> AtHome<'a, F> {
    fn of(rules: &'a [Rule], feeds: &'a [F], plain: &[(usize, Rule)]) -> Self {
        let mut home = AtHome {
            rules,
            feeds,
            exceptions: HashMap::new(),
            patterns: Vec::new(),
        };
        for (i, r) in plain.iter().filter(|(_, r)| r.is_exception()) {
            let (at, flags) = match named(r) {
                Some((name, flags)) => ((true, name), flags),
                None => {
                    home.patterns.push(*i);
                    ((false, r.key.clone()), Flags::NONE)
                }
            };
            home.exceptions.entry(at).or_default().push((*i, flags));
        }
        home
    }

    fn at(&self, by_name: bool, key: &str) -> &[(usize, Flags)] {
        self.exceptions
            .get(&(by_name, key.to_string()))
            .map_or(&[], Vec::as_slice)
    }

    fn of_feed(&self, e: usize, i: usize) -> bool {
        self.feeds.get(e) == self.feeds.get(i)
    }

    /// True when exception `e` cancels the value of rewrite `i`.
    fn cancels_value(&self, e: usize, i: usize) -> bool {
        let value = |i: usize| self.rules.get(i).and_then(candidate);
        value(i)
            .zip(value(e))
            .is_some_and(|(rw, exc)| exception_cancels(&rw, &exc))
    }

    /// True when exception `e` has no other conditions than rewrite `i`.
    fn always(&self, e: usize, i: usize) -> bool {
        self.rules.get(e).zip(self.rules.get(i)).is_some_and(|(e, r)| {
            let (es, rs) = (&e.spec, &r.spec);
            !es.has_restriction()
                || es.dnstype == rs.dnstype
                    && es.client == rs.client
                    && es.ctag == rs.ctag
                    && es.denyallow == rs.denyallow
                    && es.denyallow_entities == rs.denyallow_entities
        })
    }

    /// True when exceptions of the feed of rewrite `i` (`r` without its value) cancel it for every query:
    /// those with no other conditions that have the same pattern, or whose names and forms together
    /// cover the rewrite's. The merge of the rewrites that match a query can skip an exception after one
    /// that removed another rewrite, so a rewrite stays when the feed has an exception at its name, above
    /// it or written as a pattern that doesn't cancel it.
    fn removes(&self, i: usize, r: &Rule, budget: &mut Budget) -> Result<bool, Exhausted> {
        budget.spend(u64::try_from(self.patterns.len()).unwrap_or(u64::MAX))?;
        let other = |e: usize| self.of_feed(e, i) && !self.cancels_value(e, i);
        if self.patterns.iter().any(|&e| other(e)) {
            return Ok(false);
        }
        let Some((name, flags)) = named(r) else {
            let same = self.at(false, &r.key);
            budget.spend(u64::try_from(same.len()).unwrap_or(u64::MAX))?;
            if same.iter().any(|&(e, _)| self.of_feed(e, i) && self.always(e, i)) {
                return Ok(true);
            }
            // The name that all the pattern matches lies below.
            let above = end_literal(r).and_then(|l| {
                let (_, above) = l.split_once('.')?;
                Some(crate::name::reverse_dotted(above))
            });
            return match above {
                Some(name) => self.covers(i, &name, Flags::ALL_SUBS, budget),
                None => Ok(false),
            };
        };
        self.covers(i, &name, flags, budget)
    }

    /// [`Self::removes`] for a rewrite of the reversed name `name` with `flags`.
    fn covers(&self, i: usize, name: &str, flags: Flags, budget: &mut Budget) -> Result<bool, Exhausted> {
        // What the exceptions leave of the rewrite: its name, and the names below it.
        let mut exact = flags.intersects(Flags::ALL_EXACT);
        let mut subs = flags.intersects(Flags::ALL_SUBS);
        for key in std::iter::once(name).chain(names_above(name)) {
            let found = self.at(true, key);
            budget.spend(u64::try_from(found.len()).unwrap_or(u64::MAX).saturating_add(1))?;
            for &(e, flags) in found.iter().filter(|(e, _)| self.of_feed(*e, i)) {
                if !self.cancels_value(e, i) {
                    return Ok(false);
                }
                if self.always(e, i) {
                    let all = flags.intersects(Flags::ALL_SUBS);
                    let own = key == name && flags.intersects(Flags::ALL_EXACT);
                    exact &= !(own || key != name && all);
                    subs &= !all;
                }
            }
        }
        Ok(!exact && !subs)
    }
}

/// Finds the exceptions of a block bundle that leave some block of their own feed whole because
/// the bundle can't carry them ([`crate::exclusion::carries`]), as
/// [`cross_feed_cancellations_within`] finds cancellations: a report's `sample` holds blocks that
/// stay, and `$badfilter` rules and rewrites are passed over.
pub fn left_out_exceptions_within<F: PartialEq>(
    rules: &[Rule],
    feeds: &[F],
    limits: ScanLimits,
) -> CrossFeedReport {
    scan_within(rules, feeds, Relation::LeftOut, limits)
}

/// Which exceptions and blocks a scan pairs.
#[derive(Clone, Copy, Debug)]
enum Relation<'a> {
    /// Those of different feeds.
    OtherFeeds,
    /// Those of one feed that the compiled bundle doesn't take together.
    LeftOut,
    /// Those of different feeds that stand for rewrites, whose values are these by rule.
    Rewrites(&'a [Option<RewriteCandidate<'a>>]),
}

/// The rules of a scan, their feeds and the pairs it looks for.
struct Pairs<'a, F> {
    rules: &'a [Rule],
    feeds: &'a [F],
    relation: Relation<'a>,
    /// The client of each rule that is for one client only, where it decides whether a pair
    /// [`Self::counts`]; else empty.
    clients: Vec<Option<ClientId>>,
    /// The query types of each rule, where they decide whether a pair [`Self::counts`]; else empty.
    types: Vec<TypeSet>,
    /// The [`reversed_name`] of each rule, where a bundle's blocks can carry exceptions; else empty.
    names: Vec<Option<String>>,
    /// Whether each rule has [`exempt_addresses`], likewise.
    exempts: Vec<bool>,
}

/// A client that a rule names, by its place among those of the scan.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ClientId {
    id: usize,
    is_address: bool,
}

/// False when no query is from both. A name and an address can be those of one device.
fn clients_meet(a: Option<ClientId>, b: Option<ClientId>) -> bool {
    a.zip(b)
        .is_none_or(|(a, b)| a.is_address != b.is_address || a.id == b.id)
}

impl<'a, F: PartialEq> Pairs<'a, F> {
    fn new(rules: &'a [Rule], feeds: &'a [F], relation: Relation<'a>) -> Self {
        let mut ids = HashMap::new();
        let mut id_of = |r: &'a Rule| {
            let client = r.spec.client.as_ref()?.only_client()?;
            let next = ids.len();
            Some(ClientId {
                id: *ids.entry(client).or_insert(next),
                is_address: matches!(client, OnlyClient::Address(_)),
            })
        };
        let clients = match relation {
            Relation::LeftOut => rules.iter().map(&mut id_of).collect(),
            Relation::OtherFeeds | Relation::Rewrites(_) => Vec::new(),
        };
        // One without `$dnstype` meets every condition, even one that no type does (`$dnstype=A|~A`).
        let types = |r: &Rule| r.spec.dnstype.as_ref().map_or(TypeSet::MAX, DnsTypeCond::types);
        let types = match relation {
            Relation::LeftOut | Relation::Rewrites(_) => rules.iter().map(types).collect(),
            Relation::OtherFeeds => Vec::new(),
        };
        let (names, exempts) = match relation {
            Relation::LeftOut => rules
                .iter()
                .map(|r| (reversed_name(r), exempt_addresses(r).is_some()))
                .unzip(),
            Relation::OtherFeeds | Relation::Rewrites(_) => Default::default(),
        };
        Pairs {
            rules,
            feeds,
            relation,
            clients,
            types,
            names,
            exempts,
        }
    }

    fn client(&self, i: usize) -> Option<ClientId> {
        self.clients.get(i).copied().flatten()
    }

    fn types_of(&self, i: usize) -> TypeSet {
        self.types.get(i).copied().unwrap_or(TypeSet::MAX)
    }

    /// The kind and level of a rule.
    fn sort(&self, i: usize) -> Option<(Kind, Option<Level>)> {
        self.rules.get(i).map(|r| (r.kind, r.level()))
    }

    /// True for blocks of one feed, kind and level.
    fn are_alike(&self, a: usize, b: usize) -> bool {
        self.sort(a) == self.sort(b) && self.feeds.get(a) == self.feeds.get(b)
    }

    /// True when a pair of these two rules can count by their feeds ([`Self::counts`]).
    fn feeds_count(&self, a: usize, b: usize) -> bool {
        (self.feeds.get(a) == self.feeds.get(b)) == matches!(self.relation, Relation::LeftOut)
    }

    /// True when block `b` has a lower level than exception `e`.
    fn is_lower(&self, e: usize, b: usize) -> bool {
        let level = |i: usize| self.rules.get(i).and_then(Rule::level);
        level(e).zip(level(b)).is_some_and(|(e, b)| b > e)
    }

    /// True when exception `e` cancelling block `b`, of a lower level, counts, if their clients meet: `b` can
    /// be kept for blocks for other clients ([`Alike`]).
    fn meets(&self, e: usize, b: usize) -> bool {
        self.is_lower(e, b) && self.counts_for_a_client(e, b, false)
    }

    /// False when exception `e` meets none of these blocks, whatever names both match.
    fn may_meet(&self, e: usize, alike: &Alike) -> bool {
        types_meet(self.types_of(e), alike.types)
            && alike
                .kept
                .first()
                .is_some_and(|&(b, _)| self.feeds_count(e, b) && self.is_lower(e, b))
    }

    /// True when `a`, an exception or a `$badfilter` rule, cancelling `b` counts; `by_address`: `b`
    /// is met as an address range.
    fn counts(&self, a: usize, b: usize, by_address: bool) -> bool {
        clients_meet(self.client(a), self.client(b)) && self.counts_for_a_client(a, b, by_address)
    }

    /// True when exception `e` cancelling block `b`, of a lower level, counts ([`Self::counts`]).
    fn cancels(&self, e: usize, b: usize, by_address: bool) -> bool {
        self.is_lower(e, b) && self.counts(e, b, by_address)
    }

    /// [`Self::counts`] if the clients of the two meet.
    fn counts_for_a_client(&self, a: usize, b: usize, by_address: bool) -> bool {
        types_meet(self.types_of(a), self.types_of(b)) && self.counts_for_a_query(a, b, by_address)
    }

    /// [`Self::counts`] if the clients and the query types of the two meet.
    fn counts_for_a_query(&self, a: usize, b: usize, by_address: bool) -> bool {
        let same = self.feeds.get(a) == self.feeds.get(b);
        let name = |i: usize| self.names.get(i).and_then(Option::as_deref);
        let names = name(a).zip(name(b));
        let names_meet = || names.is_some_and(|(e, b)| related(e, b));
        let exempts = || self.exempts.get(a) == Some(&true);
        match self.relation {
            Relation::OtherFeeds => !same,
            Relation::LeftOut => {
                same && self.rules.get(a).zip(self.rules.get(b)).is_some_and(|(e, b)| {
                    is_local_exception(e)
                        && !b.is_rewrite()
                        && (!carries_at(e, b, by_address, exempts, names_meet)
                            || names.is_some_and(|(at, key)| misses_address(b, at, key)))
                })
            }
            Relation::Rewrites(values) => {
                let value = |i: usize| values.get(i).and_then(Option::as_ref);
                !same
                    && value(b)
                        .zip(value(a))
                        .is_some_and(|(b, e)| exception_cancels(b, e))
            }
        }
    }
}

fn scan_within<F: PartialEq>(
    rules: &[Rule],
    feeds: &[F],
    relation: Relation<'_>,
    limits: ScanLimits,
) -> CrossFeedReport {
    let pairs = Pairs::new(rules, feeds, relation);
    let mut c = Collector::default();
    let mut budget = Budget::new(limits.work);
    let mut done = Done::default();
    let capped = scan(&pairs, &limits, &mut c, &mut budget, &mut done).is_err();
    let mut own_names_cut = None;
    let mut steps = Budget::new(limits.own_names);
    if capped {
        if !matches!(relation, Relation::Rewrites(_)) {
            own_names_cut = own_names(&pairs, done.ranges, &mut steps, &mut c).err();
        }
        let any_pair = match relation {
            Relation::OtherFeeds | Relation::Rewrites(_) => {
                feeds.first().is_some_and(|f0| feeds.iter().any(|f| f != f0))
            }
            Relation::LeftOut => true,
        };
        for (i, r) in rules.iter().enumerate() {
            if !any_pair
                || r.kind.is_browser()
                || r.is_rewrite() && !r.is_badfilter()
                || !(r.is_exception() || r.is_badfilter())
            {
                continue;
            }
            if matches!(relation, Relation::LeftOut) && !is_local_exception(r) {
                continue;
            }
            // Checked in full.
            if r.is_badfilter() && done.badfilter {
                continue;
            }
            c.by.entry(i).or_insert(CancellerReport {
                kind: if r.is_badfilter() {
                    CancelKind::Badfilter
                } else {
                    CancelKind::Exception
                },
                canceller: i,
                count: 0,
                sample: Vec::new(),
                own_name: false,
                proven: false,
            });
        }
    }
    CrossFeedReport {
        cancellers: c.by.into_values().collect(),
        capped,
        own_names_cut,
        own_names_steps: steps.spent(),
        work: budget.spent(),
    }
}

/// True for the rules a scan meets with each other.
fn in_scan(r: &Rule) -> bool {
    !r.is_badfilter() && !r.is_rewrite() && !r.kind.is_browser()
}

/// A rule's name with its forms, and whether a key stands for the rule; else the name a pattern spells
/// out ([`spelled_name`]).
fn own_name(r: &Rule) -> Option<(crate::name::RuleName, Flags, bool)> {
    match (keyed_equivalent(r), r.kind) {
        (Some((name, flags)), _) => Some((name, flags, true)),
        (None, Kind::Name | Kind::HostMapping | Kind::IpLiteral) => Some((r.name()?, r.flags, true)),
        _ => Some((spelled_name(r)?, r.flags.and(Flags::ALL_EXACT), false)),
    }
}

fn types_meet(a: TypeSet, b: TypeSet) -> bool {
    a == TypeSet::MAX || b == TypeSet::MAX || a & b != 0
}

/// How a block with a name matches: that name, the names below it, and whether a key stands for it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Form {
    exact: bool,
    subs: bool,
    keyed: bool,
}

impl Form {
    /// Where the forms make no difference.
    const ANY: Form = Form {
        exact: true,
        subs: true,
        keyed: true,
    };
}

/// Blocks at one place that are alike in feed, kind, level and [`Form`]. Whether an exception meets one of
/// them there depends on its query types alone, but for a pattern exception, which doesn't meet the block
/// of its own text. Patterns of one form that a key stands for have one text; the others are met again by
/// [`own_name_patterns`].
struct Alike {
    form: Form,
    /// The query types of all of them.
    types: TypeSet,
    /// Those that add a type to the ones before them: no more than there are types, however many blocks
    /// there are.
    kept: Vec<(usize, TypeSet)>,
}

/// The blocks of a scan, as [`own_names`] looks them up.
struct BlocksByName<'a, F> {
    pairs: &'a Pairs<'a, F>,
    /// Those with a name ([`own_name`]), by reversed name.
    named: BTreeMap<String, Vec<Alike>>,
    patterns: Vec<usize>,
}

impl<F: PartialEq> BlocksByName<'_, F> {
    fn add(&mut self, i: usize, r: &Rule) {
        let name = own_name(r);
        if !name.as_ref().is_some_and(|n| n.2) {
            if !r.kind.is_pattern() {
                return;
            }
            self.patterns.push(i);
        }
        if let Some((name, flags, keyed)) = name {
            let form = Form {
                exact: flags.intersects(Flags::ALL_EXACT),
                subs: flags.intersects(Flags::ALL_SUBS),
                keyed,
            };
            let at = self.named.entry(name.reversed()).or_default();
            keep(self.pairs, at, i, form);
        }
    }

    /// A block that exception `e` meets at its name `key` with `flags`, above it or below it. `below`: the
    /// name asked for last and the blocks below it, so that exceptions of one name share them.
    fn met(&self, e: usize, key: String, flags: Flags, below: &mut (String, Vec<Alike>)) -> Option<usize> {
        let exact = flags.intersects(Flags::ALL_EXACT);
        let subs = flags.intersects(Flags::ALL_SUBS);
        let named = |k: &str| self.named.get(k).into_iter().flatten();
        let mut same = named(&key).filter(|a| exact && a.form.exact || subs && a.form.subs);
        let above = names_above(&key).flat_map(named).filter(|a| a.form.subs);
        let found = same
            .find_map(|a| self.met_among(e, a))
            .or_else(|| self.met_elsewhere(e, above));
        if found.is_some() || !subs {
            return found;
        }
        if below.0 != key {
            *below = (key.clone(), self.below(&key));
        }
        self.met_elsewhere(e, below.1.iter())
    }

    /// [`Self::met_among`] for the blocks of names above the exception's, or below it: what one block
    /// answers there, all of its kind and level do whose feed and query types can count.
    fn met_elsewhere<'b>(&self, e: usize, mut places: impl Iterator<Item = &'b Alike>) -> Option<usize> {
        let types = self.pairs.types_of(e);
        let mut unmet = Vec::new();
        places.find_map(|a| {
            let (first, _) = *a.kept.first()?;
            let sort = self.pairs.sort(first);
            if !self.pairs.feeds_count(e, first) || !types_meet(types, a.types) || unmet.contains(&sort) {
                return None;
            }
            let found = self.met_among(e, a);
            if found.is_none() {
                unmet.push(sort);
            }
            found
        })
    }

    /// One of these blocks that exception `e` meets.
    fn met_among(&self, e: usize, alike: &Alike) -> Option<usize> {
        let types = self.pairs.types_of(e);
        if !types_meet(types, alike.types) {
            return None;
        }
        let (b, _) = *alike.kept.iter().find(|(_, t)| types_meet(types, *t))?;
        self.pairs.meets(e, b).then_some(b)
    }

    /// The blocks named below `key`, whatever their forms.
    fn below(&self, key: &str) -> Vec<Alike> {
        let prefix = format!("{key}.");
        let mut found = Vec::new();
        let names = self.named.range(prefix.clone()..);
        for (_, at) in names.take_while(|(name, _)| name.starts_with(&prefix)) {
            for &(b, _) in at.iter().flat_map(|a| &a.kept) {
                keep(self.pairs, &mut found, b, Form::ANY);
            }
        }
        found
    }
}

/// Adds block `b` to those of its place, unless one kept there does for it.
fn keep<F: PartialEq>(pairs: &Pairs<'_, F>, place: &mut Vec<Alike>, b: usize, form: Form) {
    let types = pairs.types_of(b);
    let is_alike = |a: &Alike| a.kept.first().is_some_and(|&(f, _)| pairs.are_alike(f, b));
    let alike = place.iter_mut().find(|a| a.form == form && is_alike(a));
    let Some(alike) = alike else {
        // Most names have one block: no room for more.
        place.reserve_exact(1);
        place.push(Alike {
            form,
            types,
            kept: vec![(b, types)],
        });
        return;
    };
    if types & !alike.types != 0 {
        alike.types |= types;
        alike.kept.push((b, types));
    }
}

/// Finds, for each exception the scan has not met with a block at an own name
/// ([`CancellerReport::own_name`]), one such block: a keyed one at the exception's name or above it,
/// a pattern that matches its name, or one with a name of its own that the exception covers. A few
/// lookups for each rule and one pass over the blocks below each exception's name, so it runs in full when
/// the scan's work runs out. Only what it does for patterns has a limit, `steps`
/// ([`ScanLimits::own_names`]), and for address ranges, which it meets unless `ranges_done`.
fn own_names<F: PartialEq>(
    pairs: &Pairs<'_, F>,
    ranges_done: bool,
    steps: &mut Budget,
    c: &mut Collector,
) -> Result<(), OwnNamesCut> {
    let rules = pairs.rules;
    let addresses = if ranges_done {
        Ok(())
    } else {
        own_addresses(pairs, steps, c)
    };
    let mut exceptions: Vec<usize> = Vec::new();
    let mut blocks = BlocksByName {
        pairs,
        named: BTreeMap::new(),
        patterns: Vec::new(),
    };
    for (i, r) in rules.iter().enumerate() {
        if !in_scan(r) || r.spec.matches_nothing {
            continue;
        }
        if !r.is_exception() {
            blocks.add(i, r);
        } else if !c.by.get(&i).is_some_and(|e| e.own_name) {
            exceptions.push(i);
        }
    }
    // Many exceptions can have one name, and many blocks be below it. Those of one name come together.
    let name_of = |e: &usize| rules.get(*e).and_then(own_name).map(|n| n.0.reversed());
    exceptions.sort_by_cached_key(name_of);
    let mut below = (String::new(), Vec::new());
    // The exceptions that no key or spelled-out name blocks, for the patterns.
    let mut left: Vec<Unmet> = Vec::new();
    for e in exceptions {
        let Some(rule) = rules.get(e) else { continue };
        let address = address_text(&rule.key).filter(|_| is_pattern_exception(rule));
        let Some((name, flags, _)) = own_name(rule) else {
            left.extend(address.map(|_| Unmet {
                exception: e,
                name: None,
                address,
            }));
            continue;
        };
        match blocks.met(e, name.reversed(), flags, &mut below) {
            Some(b) => c.add(CancelKind::Exception, e, b, true),
            None if flags.intersects(Flags::ALL_EXACT) => left.push(Unmet {
                exception: e,
                name: Some(name),
                address,
            }),
            None => {}
        }
    }
    let ranges = match addresses {
        Ok(()) => 0,
        Err(Exhausted) => rules.iter().filter(|r| is_range_block(r)).count(),
    };
    let cut = OwnNamesCut {
        exceptions: rules.iter().filter(|r| is_local_exception(r)).count(),
        blocks: ranges.saturating_add(blocks.patterns.len()),
    };
    own_name_patterns(pairs, blocks.patterns, left, steps, c)
        .and(addresses)
        .map_err(|Exhausted| cut)
}

/// Finds, as [`own_names`], a block for each exception that is met by its address or its last octets:
/// an address range ([`ip_range_cancellations`]).
fn own_addresses<F: PartialEq>(
    pairs: &Pairs<'_, F>,
    steps: &mut Budget,
    c: &mut Collector,
) -> Result<(), Exhausted> {
    if !pairs.rules.iter().any(is_range_block) || !pairs.rules.iter().any(ip_exception) {
        return Ok(());
    }
    let eff: Vec<_> = pairs.rules.iter().map(keyed_equivalent).collect();
    // The scan may have found some of them before it stopped.
    let mut met = Collector::default();
    let done = ip_range_cancellations(pairs, &eff, &mut met, steps).map(|_| ());
    for (e, found) in met.by {
        if let Some(&b) = found.sample.first()
            && !c.by.get(&e).is_some_and(|e| e.own_name)
        {
            c.add(CancelKind::Exception, e, b, true);
        }
    }
    done
}

fn is_range_block(r: &Rule) -> bool {
    r.kind == Kind::IpRange && !r.is_exception()
}

/// An exception [`own_names`] has found no block for, with the name and the address it gives.
struct Unmet {
    exception: usize,
    name: Option<crate::name::RuleName>,
    address: Option<IpAddr>,
}

/// The wildcards and the regexes [`own_name_patterns`] gives one matcher: few regexes, since the largest
/// take up to 3 MiB each.
const WILDCARDS_TOGETHER: usize = 1_024;
const REGEXES_TOGETHER: usize = 8;
/// The work of a regex that is worth one step ([`crate::analysis::running_work`]).
const STEP_WORK: u64 = 35;
/// The work of looking at one pattern that a matcher's index gives for a name, besides what its text costs
/// ([`wildcard_work`]) or running its regex.
const LOOK_WORK: u64 = 20;

/// The most work of matching wildcards of `length` together on `text`: each of their pieces can be tried at
/// every place.
fn wildcard_work(text: &str, length: usize) -> u64 {
    u64::try_from(text.len().saturating_mul(length) / 64).unwrap_or(u64::MAX)
}

/// The steps of looking up one name or address in a matcher's index.
const LOOKUP_STEPS: usize = 10;

/// Finds a block among `patterns` that matches what each exception of `left` gives, of those it
/// [`Pairs::meets`]. The exceptions that `steps` don't last for stay unchecked.
fn own_name_patterns<F: PartialEq>(
    pairs: &Pairs<'_, F>,
    patterns: Vec<usize>,
    mut left: Vec<Unmet>,
    steps: &mut Budget,
    c: &mut Collector,
) -> Result<(), Exhausted> {
    let rules = pairs.rules;
    // Patterns of one text match the same names, and exceptions that none of them all can count for need
    // no look.
    let mut texts: HashMap<(Kind, &str), Vec<Alike>> = HashMap::new();
    let mut sorts = Vec::new();
    for p in patterns {
        let Some(r) = rules.get(p) else { continue };
        let same_text = texts.entry((r.kind, r.key.as_str())).or_default();
        keep(pairs, same_text, p, Form::ANY);
        keep(pairs, &mut sorts, p, Form::ANY);
    }
    let kept = texts.into_values().flatten().flat_map(|a| a.kept);
    let mut patterns: Vec<usize> = kept.map(|(p, _)| p).collect();
    patterns.sort_unstable();
    left.retain(|u| sorts.iter().any(|a| pairs.may_meet(u.exception, a)));
    let is_regex = |p: &usize| {
        rules
            .get(*p)
            .is_some_and(|r| crate::adguard::is_regex_pattern(&r.key))
    };
    let (regexes, wildcards): (Vec<usize>, Vec<usize>) = patterns.into_iter().partition(is_regex);
    let groups = wildcards
        .chunks(WILDCARDS_TOGETHER)
        .chain(regexes.chunks(REGEXES_TOGETHER));
    for group in groups {
        if left.is_empty() {
            break;
        }
        steps.spend(1)?;
        let of_group = group.iter().filter_map(|&i| rules.get(i));
        let of_group: Vec<Rule> = of_group.map(unconditional).collect();
        // Those that are too large match nothing.
        let (regexes, _) = ScanRegexes::of(&of_group, usize::MAX, |work| steps.spend(steps_of(work)))?;
        let regexes = Arc::new(regexes);
        let matcher = BundleMatcher::new(BundlePurpose::Block, of_group).with_regex_provider(regexes.clone());
        left = own_names_among(pairs, (&matcher, &regexes), group, left, steps, c)?;
    }
    Ok(())
}

fn steps_of(work: u64) -> u64 {
    work.div_ceil(STEP_WORK)
}

/// [`own_name_patterns`] for the `patterns` of one matcher. Returns the exceptions that meet none.
fn own_names_among<F: PartialEq>(
    pairs: &Pairs<'_, F>,
    (matcher, regexes): (&BundleMatcher, &ScanRegexes),
    patterns: &[usize],
    exceptions: Vec<Unmet>,
    steps: &mut Budget,
    c: &mut Collector,
) -> Result<Vec<Unmet>, Exhausted> {
    let ctx = crate::modifiers::QueryCtx::default();
    let mut left = Vec::new();
    for u in exceptions {
        let name = u.name.as_ref().map(|n| n.as_str().to_string());
        let address = u.address.map(go_ip_string);
        for text in name.iter().chain(&address) {
            let (looks, length) = matcher.looked_at(text);
            steps.spend(u64::try_from(looks.saturating_add(LOOKUP_STEPS)).unwrap_or(u64::MAX))?;
            steps.spend(steps_of(wildcard_work(text, length)))?;
        }
        let by_name = u.name.iter().flat_map(|n| matcher.match_key_any(n).matches);
        let by_address = u
            .address
            .iter()
            .flat_map(|ip| matcher.match_ip(*ip, &ctx).matches);
        let mut blocks = by_name
            .chain(by_address)
            .filter_map(|h| patterns.get(h.rule).copied());
        match blocks.find(|&b| pairs.meets(u.exception, b)) {
            Some(b) => c.add(CancelKind::Exception, u.exception, b, true),
            None => left.push(u),
        }
        steps.spend(steps_of(regexes.take_work()))?;
    }
    Ok(left)
}

/// The names above `key` (a reversed name).
fn names_above(key: &str) -> impl Iterator<Item = &str> {
    key.match_indices('.').filter_map(|(i, _)| key.get(..i))
}

/// The scan's phases that finished.
#[derive(Default)]
struct Done {
    badfilter: bool,
    ranges: bool,
}

fn scan<F: PartialEq>(
    pairs: &Pairs<'_, F>,
    limits: &ScanLimits,
    c: &mut Collector,
    budget: &mut Budget,
    done: &mut Done,
) -> Result<(), Exhausted> {
    let rules = pairs.rules;
    for (i, eff) in resolve(rules).iter().enumerate() {
        budget.spend(1)?;
        let by = match eff {
            BadfilterEffect::Removed { by } | BadfilterEffect::Suppressed { by, .. } => by,
            BadfilterEffect::Kept => continue,
        };
        // Each target meets every `$badfilter` rule of its group.
        budget.spend(u64::try_from(by.len()).unwrap_or(u64::MAX))?;
        for &b in by.iter() {
            if pairs.counts(b, i, false) {
                c.add(CancelKind::Badfilter, b, i, true);
            }
        }
    }
    done.badfilter = true;
    // Patterns that stand for a key on ordinary names.
    let eff: Vec<Option<(crate::name::RuleName, Flags)>> = rules.iter().map(keyed_equivalent).collect();
    // An IP literal's key is its address in forward order; it meets names under the reversed
    // key, as the matcher indexes it.
    let eff_keys: Vec<Option<String>> = rules
        .iter()
        .zip(&eff)
        .map(|(r, e)| match e {
            Some((n, _)) => Some(n.reversed()),
            None if r.kind == Kind::IpLiteral => Some(crate::name::reverse_dotted(&r.key)),
            None => None,
        })
        .collect();
    let flags_of = |i: usize| match eff.get(i) {
        Some(Some((_, f))) => *f,
        _ => rules.get(i).map_or(Flags::NONE, |r| r.flags),
    };
    // Keyed exceptions and blocks, by reversed key. Patterns meet keys and other patterns in
    // `keyed_pattern_cancellations`.
    let mut exceptions: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut keyed: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, r) in rules.iter().enumerate() {
        if !in_scan(r) {
            continue;
        }
        let key = match (eff_keys.get(i), r.kind) {
            (Some(Some(k)), _) => k.as_str(),
            (_, Kind::Name | Kind::HostMapping) => r.key.as_str(),
            _ => continue,
        };
        if r.is_exception() {
            exceptions.entry(key).or_default().push(i);
        } else {
            keyed.entry(key).or_default().push(i);
        }
    }
    for (key, eidx) in &exceptions {
        for &e in eidx {
            let ef = flags_of(e);
            let mut check = |bidx: &Vec<usize>, overlap: &dyn Fn(Flags) -> bool| -> Result<(), Exhausted> {
                budget.spend(u64::try_from(bidx.len()).unwrap_or(u64::MAX))?;
                for &b in bidx {
                    if pairs.cancels(e, b, false) && overlap(flags_of(b)) {
                        c.add(CancelKind::Exception, e, b, true);
                    }
                }
                Ok(())
            };
            // Same key.
            if let Some(bidx) = keyed.get(key) {
                let same = move |bf: Flags| {
                    (ef.intersects(Flags::ALL_EXACT) && bf.intersects(Flags::ALL_EXACT))
                        || (ef.intersects(Flags::ALL_SUBS) && bf.intersects(Flags::ALL_SUBS))
                };
                check(bidx, &same)?;
            }
            // Blocks at a parent with a subdomain flag cover the exception's key.
            let mut parent = *key;
            while let Some(i) = parent.rfind('.') {
                parent = parent.get(..i).unwrap_or("");
                if let Some(bidx) = keyed.get(parent) {
                    check(bidx, &|bf: Flags| bf.intersects(Flags::ALL_SUBS))?;
                }
            }
            // Blocks below the key, when the exception covers subdomains.
            if ef.intersects(Flags::ALL_SUBS) {
                let prefix = format!("{key}.");
                for (_, bidx) in keyed
                    .range::<str, _>((
                        std::ops::Bound::Excluded(prefix.as_str()),
                        std::ops::Bound::Unbounded,
                    ))
                    .take_while(|(k, _)| k.starts_with(&prefix))
                {
                    check(bidx, &|_| true)?;
                }
            }
        }
    }
    let left = ip_range_cancellations(pairs, &eff, c, budget)?;
    done.ranges = true;
    unproven_patterns(pairs, &left, c, budget)?;
    // Keyed rules against patterns, and patterns against patterns.
    keyed_pattern_cancellations(pairs, &eff, limits, c, budget)
}

/// The addresses exception `r` (its keyed-equivalent form `eff`) applies to when the matcher meets
/// an answer's address ([`crate::matcher::BundleMatcher::match_ip`]): an IP literal's or IP
/// range's, or the IPv4 address a name exception or keyed-equivalent pattern names exactly
/// (`@@||192.0.2.1^|`: that address's text, and no other address's).
fn exception_addresses(r: &Rule, eff: Option<&(crate::name::RuleName, Flags)>) -> Option<IpRange> {
    let ipv4 = |name: &str| -> Option<IpRange> {
        let ip = IpAddr::V4(name.parse::<Ipv4Addr>().ok()?);
        (go_ip_string(ip) == name).then(|| IpRange::single(ip))
    };
    match (r.kind, eff) {
        (Kind::IpLiteral | Kind::IpRange, _) => r.ip_range(),
        (_, Some((name, flags))) if flags.intersects(Flags::ALL_EXACT) => ipv4(name.as_str()),
        (Kind::Name, None) if r.flags.intersects(Flags::ALL_EXACT) => ipv4(r.name()?.as_str()),
        _ => None,
    }
}

/// The last octets of the IPv4 addresses a name exception or keyed-equivalent pattern with a
/// `_SUBS` form meets: the matcher takes an address's text as labels and meets each suffix of them
/// as a key ([`crate::matcher::BundleMatcher::match_ip`]), so `@@||0.2.1^` applies to every address
/// ending in `.0.2.1`. One to three octets as Go writes them, as (bits, value): `(24, 0x000201)`.
fn exception_suffix(r: &Rule, eff: Option<&(crate::name::RuleName, Flags)>) -> Option<(u32, u32)> {
    let (name, flags) = match (r.kind, eff) {
        (_, Some((name, flags))) => (name.clone(), *flags),
        (Kind::Name, None) => (r.name()?, r.flags),
        _ => return None,
    };
    if !flags.intersects(Flags::ALL_SUBS) {
        return None;
    }
    let (mut bits, mut value) = (0u32, 0u32);
    for label in name.labels() {
        // Decimal digits without a leading zero.
        let canonical =
            label.bytes().all(|b| b.is_ascii_digit()) && (label == "0" || !label.starts_with('0'));
        let octet: u8 = label.parse().ok().filter(|_| canonical)?;
        if bits == 24 {
            return None;
        }
        bits = bits.saturating_add(8);
        value = (value << 8) | u32::from(octet);
    }
    Some((bits, value))
}

/// True when pattern rule `r` may match the text of some address of a family asked for (`v4`:
/// dotted IPv4; `v6`: IPv6 as Go writes it, lowercase hex digits and `:`), as the matcher meets an
/// answer's address. One automaton for both, charged to `budget`; undecided counts as a match.
fn may_match_address_text(r: &Rule, v4: bool, v6: bool, budget: &mut Budget) -> Result<bool, Exhausted> {
    let Some(spec) = r.pattern_spec().filter(|_| v4 || v6) else {
        return Ok(false);
    };
    let asked = [(v4, IPV4_TEXT), (v6, IPV6_TEXT)];
    let alphabets: Vec<&[u8]> = asked.iter().filter(|a| a.0).map(|a| a.1).collect();
    may_match(&spec, &alphabets, budget)
}

/// True when exception `r` may apply to an answer's address: not with `$denyallow`, which keeps a
/// rule off every address's text (urlfilter skips IP text,
/// [`crate::modifiers::denyallow_permits`]).
fn ip_exception(r: &Rule) -> bool {
    r.is_exception() && in_scan(r) && !r.spec.matches_nothing && !r.spec.has_denyallow()
}

/// True when the cross-feed scan meets exception `r` with the IP ranges (`Kind::IpRange` blocks)
/// of other feeds: it may apply to an address ([`ip_exception`]) and has one (an IP literal or
/// range, or a name or keyed-equivalent pattern naming an IPv4 address exactly or the last octets
/// of IPv4 addresses, [`exception_suffix`]), or it is an exception pattern
/// ([`is_pattern_exception`]) that may match an address's text (an automaton proof within
/// [`ADDRESS_CHECK_WORK`]; a pattern it can't decide within that may). It meets a
/// range only when the range is among the rules scanned, so a caller scanning part of a bundle must
/// give it every IP range (or say that it couldn't).
pub fn meets_ip_ranges(r: &Rule) -> bool {
    if !ip_exception(r) {
        return false;
    }
    let eff = keyed_equivalent(r);
    if exception_addresses(r, eff.as_ref()).is_some() || exception_suffix(r, eff.as_ref()).is_some() {
        return true;
    }
    let mut budget = Budget::new(ADDRESS_CHECK_WORK);
    is_pattern_exception(r) && may_match_address_text(r, true, true, &mut budget) != Ok(false)
}

/// The work [`meets_ip_ranges`] may spend on one pattern's automaton.
pub const ADDRESS_CHECK_WORK: u64 = 10_000_000;

/// The IP ranges of a scan, and its exception patterns, which name no address.
#[derive(Default)]
struct RangesAndPatterns {
    ranges: Vec<(usize, IpRange)>,
    patterns: Vec<usize>,
}

/// Exceptions against the IP ranges (`Kind::IpRange` blocks: `plain`, MISP and Suricata addresses
/// and CIDR blocks) of other feeds, which the matcher meets on an answer's address. An exception
/// with an address ([`exception_addresses`]) cancels the lower-level ranges that hold it, and one
/// with the last octets of addresses ([`exception_suffix`]) those holding an address ending in
/// them. The exception patterns are left for [`unproven_patterns`]. Work: one pass over the rules, one
/// index search per range and one unit per address found, three searches per IPv4 range for octets and
/// one unit per exception found.
fn ip_range_cancellations<F: PartialEq>(
    pairs: &Pairs<'_, F>,
    eff: &[Option<(crate::name::RuleName, Flags)>],
    c: &mut Collector,
    budget: &mut Budget,
) -> Result<RangesAndPatterns, Exhausted> {
    let rules = pairs.rules;
    let ranges: Vec<(usize, IpRange)> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| is_range_block(r) && in_scan(r))
        .filter_map(|(i, r)| r.ip_range().map(|range| (i, range)))
        .collect();
    if ranges.is_empty() {
        return Ok(RangesAndPatterns::default());
    }
    budget.spend(u64::try_from(rules.len()).unwrap_or(u64::MAX))?;
    let mut addressed = Vec::new();
    // Exceptions by the last octets of the addresses they meet ([`exception_suffix`]).
    let mut suffixed: BTreeMap<(u32, u32), Vec<usize>> = BTreeMap::new();
    let mut patterns = Vec::new();
    for (i, r) in rules.iter().enumerate().filter(|(_, r)| ip_exception(r)) {
        let e = eff.get(i).and_then(Option::as_ref);
        match exception_addresses(r, e) {
            Some(range) => addressed.push((range, i)),
            None => match exception_suffix(r, e) {
                Some(suffix) => suffixed.entry(suffix).or_default().push(i),
                None if e.is_none() && r.kind.is_pattern() => patterns.push(i),
                None => {}
            },
        }
    }
    suffix_cancellations(pairs, &ranges, &suffixed, c, budget)?;
    if !addressed.is_empty() {
        // The exceptions' addresses held by each range: one search per range.
        let index = IpIndex::of(addressed);
        for &(b, range) in &ranges {
            budget.spend(1)?;
            for e in index.overlapping(&range) {
                budget.spend(1)?;
                if pairs.cancels(e, b, true) {
                    c.add(CancelKind::Exception, e, b, true);
                }
            }
        }
    }
    Ok(RangesAndPatterns { ranges, patterns })
}

/// The exceptions of `suffixed` (by the last octets of the addresses they meet,
/// [`exception_suffix`]) against the IPv4 `ranges` holding an address ending in them
/// ([`ip_range_cancellations`]).
fn suffix_cancellations<F: PartialEq>(
    pairs: &Pairs<'_, F>,
    ranges: &[(usize, IpRange)],
    suffixed: &BTreeMap<(u32, u32), Vec<usize>>,
    c: &mut Collector,
    budget: &mut Budget,
) -> Result<(), Exhausted> {
    if suffixed.is_empty() {
        return Ok(());
    }
    for &(b, range) in ranges.iter().filter(|(_, range)| range.v4) {
        budget.spend(3)?;
        for bits in [8u32, 16, 24] {
            for (from, to) in suffix_spans(&range, bits) {
                for (_, idx) in suffixed.range((bits, from)..=(bits, to)) {
                    budget.spend(u64::try_from(idx.len()).unwrap_or(u64::MAX))?;
                    for &e in idx {
                        if pairs.cancels(e, b, true) {
                            c.add(CancelKind::Exception, e, b, true);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// The values the last `bits` bits of the addresses of IPv4 `range` take, as inclusive spans: every
/// value when the range spans as many addresses, else those from its first address's to its
/// last's, wrapping around.
fn suffix_spans(range: &IpRange, bits: u32) -> Vec<(u32, u32)> {
    let all = (1u128 << bits).saturating_sub(1);
    let (from, to) = (range.first & all, range.last & all);
    let spans = if range.last.saturating_sub(range.first) >= all {
        vec![(0, all)]
    } else if from <= to {
        vec![(from, to)]
    } else {
        vec![(from, all), (0, to)]
    };
    spans
        .into_iter()
        .filter_map(|(from, to)| Some((u32::try_from(from).ok()?, u32::try_from(to).ok()?)))
        .collect()
}

/// The exception `patterns` that may match an address's text of a family with a lower-level range
/// in another feed, reported unproven: it cancels that range for addresses the scan doesn't enumerate.
/// Work: one automaton for each.
fn unproven_patterns<F: PartialEq>(
    pairs: &Pairs<'_, F>,
    RangesAndPatterns { ranges, patterns }: &RangesAndPatterns,
    c: &mut Collector,
    budget: &mut Budget,
) -> Result<(), Exhausted> {
    if patterns.is_empty() {
        return Ok(());
    }
    let (rules, feeds) = (pairs.rules, pairs.feeds);
    // Per address family and level, one range of each feed that has some. It stands for those for other
    // clients and query types too.
    let mut feeds_at: BTreeMap<(bool, Level), Vec<usize>> = BTreeMap::new();
    for &(b, range) in ranges {
        let Some(bl) = rules.get(b).and_then(Rule::level) else {
            continue;
        };
        let of = feeds_at.entry((range.v4, bl)).or_default();
        if !of.iter().any(|&f| feeds.get(f) == feeds.get(b)) {
            of.push(b);
        }
    }
    for &e in patterns {
        let Some(er) = rules.get(e) else { continue };
        let Some(el) = er.level() else { continue };
        let (mut v4, mut v6) = (false, false);
        for (&(fam, bl), of) in &feeds_at {
            if bl > el && of.iter().any(|&b| pairs.counts_for_a_query(e, b, true)) {
                v4 |= fam;
                v6 |= !fam;
            }
        }
        if may_match_address_text(er, v4, v6, budget)? {
            c.unproven(CancelKind::Exception, e);
        }
    }
    Ok(())
}

/// True when the cross-feed scan takes `r` as an exception pattern: an exception no key stands
/// for ([`keyed_equivalent_key`]), which cancels a keyed block of another feed by matching the
/// block's name or some name below it. It meets a keyed block only when the block is among the
/// rules scanned, so a caller scanning part of a bundle must give it every keyed block (or say
/// that it couldn't).
pub fn is_pattern_exception(r: &Rule) -> bool {
    r.is_exception() && in_scan(r) && r.kind.is_pattern() && keyed_equivalent(r).is_none()
}

/// The reversed key a pattern rule stands for on ordinary names, with its forms (see
/// [`keyed_equivalent`]): the scan decides such a pattern as that key, so it meets the rules at
/// the key, above it and (with a `_SUBS` form) below it.
pub fn keyed_equivalent_key(r: &Rule) -> Option<(String, Flags)> {
    keyed_equivalent(r).map(|(n, f)| (n.reversed(), f))
}

/// The key a pattern rule stands for on ordinary names, with its forms: `||name^` and
/// `||name^|` match the name and its subdomains, `|name^` and `|name^|` the name alone (a
/// separator can't be an ordinary name byte). The scan takes such a pattern as that key (AdGuard
/// DNS filter writes most of its exceptions as `@@||name^|`), which is exact for its proofs and
/// spares an automaton walk over every key: the `||` prefix's `([a-z0-9-_.]+\.)?` never lets a
/// walk die before a key's end (review round 2, CC3).
pub(crate) fn keyed_equivalent(r: &Rule) -> Option<(crate::name::RuleName, Flags)> {
    if r.kind != Kind::Pattern || r.is_rewrite() || r.is_mapping() || r.spec.matches_nothing {
        return None;
    }
    let t = r.key.as_str();
    let (body, subs) = match t.strip_prefix("||") {
        Some(b) => (b, true),
        None => (t.strip_prefix('|')?, false),
    };
    let body = body.strip_suffix("^|").or_else(|| body.strip_suffix('^'))?;
    let name = crate::name::RuleName::parse_kept(body).ok()?;
    if name.as_str() != body
        || name
            .labels()
            .any(|l| !picket_api::names::is_ordinary_label(l.as_bytes()))
    {
        return None;
    }
    let exact = r.flags.and(Flags::ALL_EXACT);
    // Each level's `_SUBS` bit is its `_EXACT` bit shifted by one (crate::flags).
    let flags = if subs {
        exact.union(Flags(exact.bits() << 1))
    } else {
        exact
    };
    Some((name, flags))
}

/// The literal every ordinary name a pattern matches ends with: the trailing `[a-z0-9._-]` run of
/// a pattern ending in `^`, `|` or `^|` (a separator can't be an ordinary name byte, so the match
/// ends at the name's end). A prefilter for the walks below a key: `w.K` can end with it only if
/// `K` does, or it ends with `.K`.
fn end_literal(r: &Rule) -> Option<String> {
    if r.kind != Kind::Pattern {
        return None;
    }
    let t = r.key.as_str();
    let body = t
        .strip_suffix("^|")
        .or_else(|| t.strip_suffix('^'))
        .or_else(|| t.strip_suffix('|'))?;
    let ordinary = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-');
    let start = body
        .bytes()
        .rposition(|b| !ordinary(b))
        .map_or(0, |i| i.saturating_add(1));
    let lit = body.get(start..)?;
    (!lit.is_empty()).then(|| lit.to_string())
}

/// The reversed name an exception pattern spells out, where it does ([`CancellerReport::own_name`]).
pub fn spelled_key(r: &Rule) -> Option<String> {
    is_pattern_exception(r)
        .then(|| spelled_name(r).map(|n| n.reversed()))
        .flatten()
}

/// The name a pattern no key stands for spells out, open at its end: `||name`, `|name`.
fn spelled_name(r: &Rule) -> Option<crate::name::RuleName> {
    if r.kind != Kind::Pattern || r.key.len() > crate::wildcard::MAX_PATTERN_LEN {
        return None;
    }
    // One that is too long matches nothing. Any other `|` is a character, which no name has.
    let body = r
        .key
        .strip_prefix("||")
        .or_else(|| r.key.strip_prefix('|'))
        .unwrap_or(&r.key);
    let body = body.strip_suffix('|').unwrap_or(body).trim_end_matches('^');
    crate::name::RuleName::parse_kept(body)
        .ok()
        .filter(|n| n.as_str() == body)
}

/// A pattern rule without its conditions: the exact-name check asks whether it matches the name
/// for some query (CC6), so `$dnstype`, `$client`, `$ctag` and `$denyallow` are left out
/// (over-approximating `$denyallow`, which only raises a warning).
fn unconditional(r: &Rule) -> Rule {
    let mut r = r.clone();
    r.spec.dnstype = None;
    r.spec.client = None;
    r.spec.ctag = None;
    r.spec.denyallow.clear();
    r.spec.denyallow_entities.clear();
    r
}

/// The patterns of `pats` in passes whose automata fit in `kept_bytes` (at least one per pass).
fn passes(
    rules: &[Rule],
    pats: &[usize],
    kept_bytes: usize,
    anchored: bool,
    budget: &mut Budget,
    mut f: impl FnMut(&[usize], &mut Vec<Overlap>, &mut Budget) -> Result<(), Exhausted>,
) -> Result<(), Exhausted> {
    let mut start = 0;
    while start < pats.len() {
        let mut chunk = Vec::new();
        let mut auto = Vec::new();
        let mut bytes = 0usize;
        while let Some(&p) = pats.get(start) {
            let o = match rules.get(p).and_then(Rule::pattern_spec) {
                Some(spec) if anchored => Overlap::anchored(&spec, budget)?,
                Some(spec) => Overlap::of(&spec, budget)?,
                None => Overlap::Never,
            };
            if !chunk.is_empty() && bytes.saturating_add(o.bytes()) > kept_bytes {
                break;
            }
            bytes = bytes.saturating_add(o.bytes());
            chunk.push(p);
            auto.push(o);
            start = start.saturating_add(1);
        }
        f(&chunk, &mut auto, budget)?;
    }
    Ok(())
}

fn keyed_pattern_cancellations<F: PartialEq>(
    pairs: &Pairs<'_, F>,
    eff: &[Option<(crate::name::RuleName, Flags)>],
    limits: &ScanLimits,
    c: &mut Collector,
    budget: &mut Budget,
) -> Result<(), Exhausted> {
    let rules = pairs.rules;
    let as_key = |i: usize| eff.get(i).and_then(Option::as_ref);
    let is_keyed = |i: usize, r: &Rule| {
        as_key(i).is_some() || matches!(r.kind, Kind::Name | Kind::HostMapping | Kind::IpLiteral)
    };
    // A key's name and forms (a keyed-equivalent pattern's own).
    let key_of = |i: usize| -> Option<(crate::name::RuleName, Flags)> {
        match as_key(i) {
            Some((n, f)) => Some((n.clone(), *f)),
            None => rules.get(i).and_then(|r| r.name().map(|n| (n, r.flags))),
        }
    };
    let mut keyed_exc = Vec::new();
    let mut keyed_block = Vec::new();
    let mut pat_exc = Vec::new();
    let mut pat_block = Vec::new();
    for (i, r) in rules.iter().enumerate() {
        if !in_scan(r) {
            continue;
        }
        match (is_keyed(i, r), r.kind.is_pattern(), r.is_exception()) {
            (true, _, true) => keyed_exc.push(i),
            (true, _, false) => keyed_block.push(i),
            (_, true, true) => pat_exc.push(i),
            (_, true, false) => pat_block.push(i),
            _ => {}
        }
    }
    // `keys` are the keyed side, `patterns` the other polarity, taken in passes.
    let scan = |keys: &[usize],
                patterns: &[usize],
                keys_are_exceptions: bool,
                c: &mut Collector,
                budget: &mut Budget| {
        if keys.is_empty() || patterns.is_empty() {
            return Ok(());
        }
        // The keys' names (ordinary text) and forms.
        let names: Vec<Option<(crate::name::RuleName, Flags)>> = keys.iter().map(|&k| key_of(k)).collect();
        passes(
            rules,
            patterns,
            limits.kept_bytes,
            true,
            budget,
            |chunk, auto, budget| {
                // Exact names, conditions left out, through the matcher's shortcut index.
                let sub: Vec<Rule> = chunk
                    .iter()
                    .filter_map(|&i| rules.get(i))
                    .map(unconditional)
                    .collect();
                // A regex that isn't built may match any name.
                let (regexes, unrun) = ScanRegexes::of(&sub, REGEX_CACHE_BUDGET, |work| budget.spend(work))?;
                let regexes = Arc::new(regexes);
                let m = BundleMatcher::new(BundlePurpose::Block, sub).with_regex_provider(regexes.clone());
                let lits: Vec<Option<String>> = chunk
                    .iter()
                    .map(|&i| rules.get(i).and_then(end_literal))
                    .collect();
                // Below a key, a match starting inside it: one multi-pattern search over `.K`.
                let specs: Vec<Option<PatternSpec>> = chunk
                    .iter()
                    .map(|&i| rules.get(i).and_then(Rule::pattern_spec))
                    .collect();
                let mut inside = KeyMatcher::new(&specs, budget)?;
                // Below a key, a match starting before it: each pattern's entry into a subtree, and
                // the first bytes it survives.
                let mut entries = Vec::with_capacity(chunk.len());
                let mut by_byte: Vec<Vec<usize>> = vec![Vec::new(); 256];
                for (ci, o) in auto.iter_mut().enumerate() {
                    let entry = o.subtree_entry(budget)?;
                    for b in o.live_first_bytes(&entry, budget)? {
                        if let Some(v) = by_byte.get_mut(usize::from(b)) {
                            v.push(ci);
                        }
                    }
                    entries.push(entry);
                }
                for (ki, &k) in keys.iter().enumerate() {
                    let Some(Some((name, kflags))) = names.get(ki) else {
                        continue;
                    };
                    budget.spend(1)?;
                    let mut hits: Vec<usize> = Vec::new();
                    if kflags.intersects(Flags::ALL_EXACT) {
                        let (looks, length) = m.looked_at(name.as_str());
                        budget.spend(u64::try_from(looks).unwrap_or(u64::MAX).saturating_mul(LOOK_WORK))?;
                        budget.spend(wildcard_work(name.as_str(), length))?;
                        let letters = u64::try_from(name.as_str().len()).unwrap_or(u64::MAX);
                        budget.spend(letters.saturating_mul(2))?;
                        let r = m.match_key_any(name);
                        budget.spend(u64::try_from(r.matches.len()).unwrap_or(u64::MAX))?;
                        budget.spend(regexes.take_work())?;
                        hits.extend(r.matches.iter().map(|h| h.rule));
                    }
                    let own: HashSet<usize> = hits.iter().copied().collect();
                    if kflags.intersects(Flags::ALL_EXACT) {
                        hits.extend(&unrun);
                    }
                    if kflags.intersects(Flags::ALL_SUBS) {
                        hits.extend(inside.starting_inside(&format!(".{}", name.as_str()), budget)?);
                        let text = name.as_str().as_bytes();
                        let first = text.first().copied().unwrap_or(b'.');
                        let started = by_byte.get(usize::from(first)).map_or(&[][..], Vec::as_slice);
                        budget.spend(u64::try_from(started.len()).unwrap_or(u64::MAX))?;
                        for &ci in started {
                            let (Some(o), Some(e)) = (auto.get_mut(ci), entries.get(ci)) else {
                                continue;
                            };
                            if let Some(Some(lit)) = lits.get(ci) {
                                let k = name.as_str();
                                let fits = k.ends_with(lit.as_str())
                                    || lit.strip_suffix(k).is_some_and(|before| before.ends_with('.'));
                                if !fits {
                                    continue;
                                }
                            }
                            if o.matches_below(e, text, budget)? {
                                hits.push(ci);
                            }
                        }
                    }
                    hits.sort_unstable();
                    hits.dedup();
                    for ci in hits {
                        let Some(&p) = chunk.get(ci) else { continue };
                        let Some(pr) = rules.get(p) else { continue };
                        let (canceller, cancelled) = if keys_are_exceptions { (k, p) } else { (p, k) };
                        if pairs.cancels(canceller, cancelled, false) {
                            // The name the pattern spells out, at the key or below it.
                            let spelled = || {
                                spelled_name(pr).is_some_and(|n| {
                                    let labels: Vec<&[u8]> = n.labels().map(str::as_bytes).collect();
                                    (kflags.intersects(Flags::ALL_EXACT) && n == *name)
                                        || (kflags.intersects(Flags::ALL_SUBS)
                                            && is_below(&labels, name.as_str()))
                                })
                            };
                            // An exception for an address meets longer texts than its own.
                            let at = own.contains(&ci)
                                && !(pr.is_exception() && address_text(&pr.key).is_some())
                                || spelled();
                            c.add(CancelKind::Exception, canceller, cancelled, at);
                        }
                    }
                }
                Ok(())
            },
        )
    };
    scan(&keyed_exc, &pat_block, true, c, budget)?;
    scan(&keyed_block, &pat_exc, false, c, budget)?;
    // Exception patterns against block patterns of other feeds: both can match one name. The
    // exception side is kept in passes; each block pattern is built once per pass.
    let spelled: HashMap<usize, crate::name::RuleName> = pat_exc
        .iter()
        .filter_map(|&e| Some((e, spelled_name(rules.get(e)?)?)))
        .collect();
    // A pair costs two units each time it is looked at, also one that the rules' levels, clients or query types rule out.
    let pairs_with = |some: &[usize]| u64::try_from(some.len()).unwrap_or(u64::MAX).saturating_mul(2);
    let mut any = false;
    for &b in &pat_block {
        budget.spend(pairs_with(&pat_exc))?;
        any = pat_exc.iter().any(|&e| pairs.cancels(e, b, false));
        if any {
            break;
        }
    }
    if any {
        passes(
            rules,
            &pat_exc,
            limits.kept_bytes,
            false,
            budget,
            |chunk, auto, budget| {
                for &b in &pat_block {
                    budget.spend(pairs_with(chunk))?;
                    let Some(first) = chunk.iter().position(|&e| pairs.cancels(e, b, false)) else {
                        continue;
                    };
                    let mut ob = match rules.get(b).and_then(Rule::pattern_spec) {
                        Some(spec) => Overlap::of(&spec, budget)?,
                        None => Overlap::Never,
                    };
                    let mut block: Option<(BundleMatcher, Arc<ScanRegexes>)> = None;
                    for (ci, &e) in chunk.iter().enumerate().skip(first) {
                        if !pairs.cancels(e, b, false) {
                            continue;
                        }
                        let Some(oe) = auto.get_mut(ci) else { continue };
                        if patterns_overlap(oe, &mut ob, budget)? {
                            let name = spelled.get(&e);
                            let address = rules.get(e).and_then(|r| address_text(&r.key));
                            let own = match rules.get(b) {
                                Some(br) if name.is_some() || address.is_some() => {
                                    if block.is_none() {
                                        let of_block = vec![unconditional(br)];
                                        let spend = |work| budget.spend(work);
                                        let (regexes, _) = ScanRegexes::of(&of_block, usize::MAX, spend)?;
                                        let regexes = Arc::new(regexes);
                                        let m = BundleMatcher::new(BundlePurpose::Block, of_block);
                                        block = Some((m.with_regex_provider(regexes.clone()), regexes));
                                    }
                                    budget.spend(LOOK_WORK)?;
                                    budget
                                        .spend(name.map_or(0, |n| wildcard_work(n.as_str(), br.key.len())))?;
                                    let ctx = crate::modifiers::QueryCtx::default();
                                    let met = block.as_ref().is_some_and(|(m, _)| {
                                        name.is_some_and(|n| !m.match_key_any(n).matches.is_empty())
                                            || address
                                                .is_some_and(|ip| !m.match_ip(ip, &ctx).matches.is_empty())
                                    });
                                    budget.spend(block.as_ref().map_or(0, |b| b.1.take_work()))?;
                                    met
                                }
                                _ => false,
                            };
                            c.add(CancelKind::Exception, e, b, own);
                        }
                    }
                }
                Ok(())
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::{Item, Line, classify_adblock_line};

    /// Both scans of a bundle whose feeds act as one list.
    fn cross_feed_cancellations<F: PartialEq>(rules: &[Rule], feeds: &[F]) -> CrossFeedReport {
        let mut report = cross_feed_cancellations_within(rules, feeds, ScanLimits::default());
        let rewrites = rewrite_cancellations_within(rules, feeds, ScanLimits::default());
        report.cancellers.extend(rewrites.cancellers);
        report.cancellers.sort_by_key(|c| c.canceller);
        report.capped |= rewrites.capped;
        report.work = report.work.saturating_add(rewrites.work);
        report
    }

    fn rules(lines: &[&str]) -> Vec<Rule> {
        lines
            .iter()
            .flat_map(|l| match classify_adblock_line(l, false) {
                Line::Items(v) => v
                    .into_iter()
                    .filter_map(|i| match i {
                        Item::Rule(r) if !r.kind.is_browser() => Some(r),
                        _ => None,
                    })
                    .collect::<Vec<_>>(),
                Line::Skipped => vec![],
            })
            .collect()
    }

    #[test]
    fn targets_as_urlfilter() {
        let r = rules(&[
            "||d.example^",                                 // 0 removed
            "||d.example^$dnstype=A",                       // 1 removed (dnstype not compared)
            "||d.example^$important",                       // 2 kept (important differs)
            "@@||d.example^",                               // 3 kept (exception differs)
            "d.example",                                    // 4 kept (host rule)
            "||d.example^$dnsrewrite=1.2.3.4",              // 5 kept (rewrites are immune)
            "||d.example^$client=kid",                      // 6 kept (client differs)
            "||d.example^$badfilter",                       // 7
            "||e.example^$client=kid|10.0.0.0/8",           // 8 removed by 9 (sets equal)
            "||e.example^$client=10.1.2.3/8|kid,badfilter", // 9
            "||f.example^",                                 // 10 suppressed
            "||f.example^$badfilter,dnstype=AAAA",          // 11
            "||g.example^$~image",                          // 12 kept (request types differ)
            "||g.example^$badfilter",                       // 13
        ]);
        let eff = resolve(&r);
        assert_eq!(eff[0], BadfilterEffect::Removed { by: [7].into() });
        assert_eq!(eff[1], BadfilterEffect::Removed { by: [7].into() });
        for i in [2, 3, 4, 5, 6, 12] {
            assert_eq!(eff[i], BadfilterEffect::Kept, "{i}");
        }
        assert_eq!(eff[8], BadfilterEffect::Removed { by: [9].into() });
        assert!(
            matches!(&eff[10], BadfilterEffect::Suppressed { by, unless } if **by == [11] && unless.len() == 1)
        );
        let mut copies = SuppressorCopies::default();
        let rich = effective_rich(&r[10], &eff[10], &mut copies)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(rich.unless.len(), 1);
        assert_eq!(copies.made, 2, "one suppressor, one query type");
        assert!(effective_rich(&r[0], &eff[0], &mut copies).unwrap().is_none());
    }

    /// Each feed's `$badfilter` rules resolve as they do in that feed alone, wherever the feeds'
    /// rules stand in the list; [`resolve`] takes them as one list.
    #[test]
    fn a_feeds_badfilters_leave_other_feeds_alone() {
        let a = [
            "||pl.ua^",
            "||pl.ua^$badfilter",
            "||both.example^",
            "||both.example^$badfilter",
            "||cond.example^",
            "||cond.example^$badfilter,dnstype=AAAA",
            "@@||exc.example^",
            "@@||exc.example^$badfilter",
            "||ad*.example^",
            "||ad*.example^$badfilter",
            "||192.0.2.1^",
            "||192.0.2.1^$badfilter",
        ];
        let b = [
            "||pl.ua^",
            "||both.example^",
            "||both.example^$badfilter",
            "||cond.example^",
            "@@||exc.example^",
            "||ad*.example^",
            "||192.0.2.1^",
        ];
        let (ra, rb) = (rules(&a), rules(&b));
        assert_eq!((ra.len(), rb.len()), (a.len(), b.len()));
        // A rule's effect without the indices, which depend on its place.
        let shape = |e: &BadfilterEffect| match e {
            BadfilterEffect::Kept => "kept".to_string(),
            BadfilterEffect::Removed { by } => format!("removed by {}", by.len()),
            BadfilterEffect::Suppressed { unless, .. } => format!("unless {unless:?}"),
        };
        let alone = |r: &[Rule]| resolve(r).iter().map(shape).collect::<Vec<_>>();
        let interleaved: Vec<(usize, &Rule)> = (0..ra.len())
            .flat_map(|i| [ra.get(i).map(|r| (0, r)), rb.get(i).map(|r| (1, r))])
            .flatten()
            .collect();
        let one = |feed: usize, r: &'_ [Rule]| r.iter().map(|x| (feed, x.clone())).collect::<Vec<_>>();
        for order in [
            [one(0, &ra), one(1, &rb)].concat(),
            [one(1, &rb), one(0, &ra)].concat(),
            interleaved.into_iter().map(|(f, r)| (f, r.clone())).collect(),
        ] {
            let (feeds, all): (Vec<usize>, Vec<Rule>) = order.into_iter().unzip();
            let eff = resolve_by_feed(&all, &feeds);
            for (feed, own) in [(0, &ra), (1, &rb)] {
                let got: Vec<String> = eff
                    .iter()
                    .zip(&feeds)
                    .filter(|(_, f)| **f == feed)
                    .map(|(e, _)| shape(e))
                    .collect();
                assert_eq!(got, alone(own), "feed {feed}");
            }
            // As one list, both feeds' `||pl.ua^` go.
            let kept = resolve(&all)
                .iter()
                .zip(&all)
                .filter(|(e, r)| **e == BadfilterEffect::Kept && !r.is_badfilter())
                .count();
            assert_eq!(kept, 0);
        }
    }

    /// `groups` identity groups, each `targets` rules differing only in `$denyallow` and
    /// `badfilters` conditional `$badfilter` rules for them.
    fn pairs(groups: usize, targets: usize, badfilters: usize) -> Vec<Rule> {
        let mut lines = Vec::new();
        for g in 0..groups {
            lines.extend((0..targets).map(|t| format!("||g{g}.example^$denyallow=t{t}.example")));
            lines
                .extend((0..badfilters).map(|b| format!("||g{g}.example^$badfilter,denyallow=b{b}.example")));
        }
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let r = rules(&refs);
        assert_eq!(r.len(), groups * (targets + badfilters));
        r
    }

    #[test]
    fn suppressor_copies_are_capped_across_groups() {
        // A million target × `$badfilter` pairs, in one identity group or split across a hundred
        // that each stay below the cap: the lists are shared per group, and the copies stop at
        // the cap, whatever the grouping.
        for (groups, targets, badfilters) in [(1, 1_000, 1_000), (100, 100, 100)] {
            let r = pairs(groups, targets, badfilters);
            let eff = resolve(&r);
            let first = eff.iter().find(|e| **e != BadfilterEffect::Kept).unwrap();
            let BadfilterEffect::Suppressed { by, unless } = first else {
                panic!("{first:?}");
            };
            assert_eq!((by.len(), unless.len()), (badfilters, badfilters));
            // Every target of the group holds the same lists.
            let shared = eff.iter().filter(|e| match e {
                BadfilterEffect::Suppressed { unless: u, .. } => Arc::ptr_eq(u, unless),
                _ => false,
            });
            assert_eq!(shared.count(), targets);
            let mut copies = SuppressorCopies::default();
            let refused = r
                .iter()
                .zip(&eff)
                .map(|(rule, e)| effective_rich(rule, e, &mut copies))
                .find_map(Result::err);
            assert_eq!(
                refused,
                Some(TooManySuppressors {
                    cap: MAX_SUPPRESSOR_COPIES
                })
            );
            assert!(copies.made <= MAX_SUPPRESSOR_COPIES, "{groups}: {}", copies.made);
        }
        // Below the cap, every target carries every suppressor of its group.
        let r = pairs(2, 3, 4);
        let eff = resolve(&r);
        let mut copies = SuppressorCopies::default();
        for (rule, e) in r.iter().zip(&eff).filter(|(rule, _)| !rule.is_badfilter()) {
            let rich = effective_rich(rule, e, &mut copies).unwrap().unwrap().unwrap();
            assert_eq!(rich.unless.len(), 4);
        }
        // Each copy weighs one plus its one `$denyallow` name.
        assert_eq!(copies.made, 2 * 3 * 4 * 2);
    }

    #[test]
    fn the_scan_charges_its_work_for_badfilter_pairs() {
        // A million pairs in two feeds: the scan stays within its work, lists every `$badfilter`
        // rule, and its counts stop at the cap.
        let r = pairs(1, 1_000, 1_000);
        let feeds: Vec<usize> = (0..r.len()).map(|i| usize::from(i >= 1_000)).collect();
        let limits = ScanLimits {
            work: 100_000,
            ..ScanLimits::default()
        };
        let c = cross_feed_cancellations_within(&r, &feeds, limits);
        assert!(c.capped && c.work <= limits.work, "{}", c.work);
        assert_eq!(c.cancellers.len(), 1_000);
        assert!(c.cancellers.iter().all(|x| x.count < 1_000));
        // With the work for it, every pair is counted.
        let full = cross_feed_cancellations(&r, &feeds);
        assert!(!full.capped);
        assert!(full.cancellers.iter().all(|x| x.proven && x.count == 1_000));
    }

    #[test]
    fn rewrite_patterns_are_charged_for_the_names_they_may_meet() {
        let mut r: Vec<Rule> = Vec::new();
        for i in 0..100 {
            r.extend(rules(&[
                &format!(".host{i}.example^$dnsrewrite=NXDOMAIN;;"),
                &format!("@@*$dnsrewrite,client=10.0.0.{i}"),
            ]));
        }
        let feeds: Vec<bool> = r.iter().map(Rule::is_exception).collect();
        let limits = ScanLimits {
            work: 9_999,
            ..ScanLimits::default()
        };
        let c = rewrite_cancellations_within(&r, &feeds, limits);
        assert!(c.capped && c.work <= 9_999);
        assert_eq!(c.cancellers.len(), 100);
        assert!(c.cancellers.iter().all(|c| !c.proven));
        // A `$badfilter` rule with a value still counts as one where the plain scan stops.
        let r = rules(&["||x.example^$badfilter,dnsrewrite=NXDOMAIN;;", "||x.example^"]);
        let limits = ScanLimits {
            work: 0,
            ..ScanLimits::default()
        };
        let c = cross_feed_cancellations_within(&r, &[1, 2], limits);
        assert!(c.capped && c.get(0).is_some_and(|c| !c.proven));
    }

    #[test]
    fn rewrite_exceptions_meet_the_rewrites_they_cancel() {
        use crate::matcher::{BundleMatcher, BundlePurpose, Outcome};
        // The feeds' rules, those of the first feed first, and which exceptions are reported. The first
        // rule is a rewrite.
        let nx = "||www.x.example^$dnsrewrite=NXDOMAIN;;";
        let cases: &[(&[&str], &[usize], &[usize])] = &[
            (&[nx, "@@||www.x.example^$dnsrewrite"], &[0, 1], &[1]),
            (&[nx, "@@||www.x.example^$dnsrewrite"], &[0, 0], &[]),
            // At a parent name, for its subdomains only, and for itself only.
            (&[nx, "@@||x.example^$dnsrewrite"], &[0, 1], &[1]),
            (&[nx, "@@||x.example^|$dnsrewrite=NXDOMAIN;;"], &[0, 1], &[1]),
            (&[nx, "@@|x.example^$dnsrewrite"], &[0, 1], &[]),
            (&[nx, "@@||ww.x.example^$dnsrewrite"], &[0, 1], &[]),
            (
                &["|x.example^$dnsrewrite=NXDOMAIN;;", "@@.x.example^$dnsrewrite"],
                &[0, 1],
                &[],
            ),
            // Values and `$important` as the matcher compares them.
            (&[nx, "@@||x.example^$dnsrewrite=REFUSED;;"], &[0, 1], &[]),
            (
                &[
                    "||x.example^$dnsrewrite=1.2.3.4,important",
                    "@@||x.example^$dnsrewrite",
                ],
                &[0, 1],
                &[],
            ),
            (
                &[
                    "||x.example^$dnsrewrite=1.2.3.4,important",
                    "@@||x.example^$dnsrewrite,important",
                ],
                &[0, 1],
                &[1],
            ),
            // The own feed's exception acts for some queries or other names only.
            (
                &[
                    nx,
                    "@@||www.x.example^$dnsrewrite,client=10.0.0.1",
                    "@@||www.x.example^$dnsrewrite",
                ],
                &[0, 0, 1],
                &[2],
            ),
            (
                &[
                    "|x.example^$dnsrewrite=NXDOMAIN;;",
                    "@@.x.example^$dnsrewrite",
                    "@@|x.example^$dnsrewrite",
                ],
                &[0, 0, 1],
                &[2],
            ),
            // It takes the rewrite out itself.
            (
                &[nx, "@@||x.example^$dnsrewrite", "@@||www.x.example^$dnsrewrite"],
                &[0, 0, 1],
                &[],
            ),
            // Each that cancels it, and none for cancelling an exception.
            (
                &[
                    nx,
                    "@@||www.x.example^$dnsrewrite=NXDOMAIN;;",
                    "@@||www.x.example^$dnsrewrite",
                ],
                &[0, 1, 2],
                &[1, 2],
            ),
            (
                &[
                    "||y.example^$dnsrewrite=NXDOMAIN;;",
                    "@@||x.example^$dnsrewrite",
                    "@@||x.example^$dnsrewrite",
                ],
                &[0, 1, 2],
                &[],
            ),
            // Query types that don't meet.
            (
                &[
                    "||x.example^$dnsrewrite=1.2.3.4,dnstype=A",
                    "@@||x.example^$dnsrewrite,dnstype=AAAA",
                ],
                &[0, 1],
                &[],
            ),
            // Under the rewrite's own conditions, for a pattern's names, and in two parts.
            (
                &[
                    "||x.example^$dnsrewrite=1.2.3.4,dnstype=A",
                    "@@||x.example^$dnsrewrite,dnstype=A",
                    "@@||x.example^$dnsrewrite",
                ],
                &[0, 0, 1],
                &[],
            ),
            (
                &[
                    "||ads*.x.example^$dnsrewrite=NXDOMAIN;;",
                    "@@||x.example^$dnsrewrite",
                    "@@||ads1.x.example^$dnsrewrite",
                ],
                &[0, 0, 1],
                &[],
            ),
            (
                &[
                    "||x.example^$dnsrewrite=NXDOMAIN;;",
                    "@@|x.example^$dnsrewrite",
                    "@@.x.example^$dnsrewrite",
                    "@@||x.example^$dnsrewrite",
                ],
                &[0, 0, 0, 1],
                &[],
            ),
            // The matcher skips the second exception of the first feed, so `REFUSED` answers without
            // the other feed.
            (
                &[
                    "||x.example^$dnsrewrite=REFUSED",
                    "||x.example^$dnsrewrite=NXDOMAIN",
                    "@@||x.example^$dnsrewrite=NXDOMAIN",
                    "@@||x.example^$dnsrewrite=REFUSED",
                    "@@||x.example^$dnsrewrite",
                ],
                &[0, 0, 0, 0, 1],
                &[4],
            ),
            // So it does after a pattern of that feed, but a pattern that cancels the rewrite, or one of
            // a third feed, changes nothing.
            (
                &[
                    "||x.example^$dnsrewrite=REFUSED",
                    "||x.example^$dnsrewrite=NXDOMAIN",
                    "@@||w*.x.example^$dnsrewrite=NXDOMAIN",
                    "@@||x.example^$dnsrewrite=REFUSED",
                    "@@||x.example^$dnsrewrite",
                ],
                &[0, 0, 0, 0, 1],
                &[4],
            ),
            (
                &[
                    nx,
                    "@@||x.example^$dnsrewrite",
                    "@@||w*.x.example^$dnsrewrite",
                    "@@||x.example^$dnsrewrite",
                ],
                &[0, 0, 0, 1],
                &[],
            ),
            (
                &[
                    nx,
                    "@@||x.example^$dnsrewrite",
                    "@@||w*.y.example^$dnsrewrite=REFUSED;;",
                    "@@||x.example^$dnsrewrite",
                ],
                &[0, 0, 2, 1],
                &[],
            ),
            // A `$badfilter` rule with a rewrite acts as one.
            (
                &[
                    "||x.example^$badfilter,dnsrewrite=1.2.3.4",
                    "@@||x.example^$dnsrewrite",
                ],
                &[0, 1],
                &[1],
            ),
            // Patterns, on either side.
            (
                &[
                    "||ads*.x.example^$dnsrewrite=NXDOMAIN;;",
                    "@@||x.example^$dnsrewrite",
                ],
                &[0, 1],
                &[1],
            ),
            (&[nx, "@@||w*.x.example^$dnsrewrite"], &[0, 1], &[1]),
            (
                &[
                    "||ads*.x.example^$dnsrewrite=NXDOMAIN;;",
                    "@@||y.example^$dnsrewrite",
                ],
                &[0, 1],
                &[],
            ),
        ];
        let names = ["x.example", "www.x.example", "ads1.x.example", "y.example"];
        for (lines, feeds, want) in cases {
            let r = rules(lines);
            assert_eq!(r.len(), lines.len(), "{lines:?}");
            let c = rewrite_cancellations_within(&r, feeds, ScanLimits::default());
            let found: Vec<usize> = c.cancellers.iter().map(|c| c.canceller).collect();
            assert_eq!(&found, want, "{lines:?}");
            assert!(c.cancellers.iter().all(|c| c.sample.contains(&0) && c.proven));
            // The matcher agrees: a reported exception stops the answer for some name, one that isn't
            // stops none its own feed leaves.
            let answers = |keep: &dyn Fn(usize) -> bool| {
                let some = r
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| keep(*i))
                    .map(|(_, r)| r.clone());
                let m = BundleMatcher::new(BundlePurpose::Block, some.collect());
                let ctx = crate::modifiers::QueryCtx {
                    qtype: 1,
                    ..Default::default()
                };
                names.map(|n| matches!(m.match_dotted(n, &ctx).outcome, Outcome::Rewrite(_)))
            };
            let home = |i: usize| feeds[i] == feeds[0];
            for i in (0..r.len()).filter(|&i| !home(i)) {
                let stops = answers(&|j| home(j) || i == j) != answers(&home);
                assert_eq!(stops, want.contains(&i), "{lines:?}: {i}");
            }
        }
    }

    #[test]
    fn the_scan_charges_for_rewrite_comparisons_even_when_nothing_cancels() {
        // Two feeds, one key. Each exception compares against the surviving rewrites.
        let r: Vec<_> = (1..=32)
            .flat_map(|i| {
                let prefix = if i > 16 { "@@" } else { "" };
                rules(&[&format!("{prefix}||a.example^$dnsrewrite=10.1.0.{i}")])
            })
            .collect();
        let feeds: Vec<_> = r.iter().map(Rule::is_exception).collect();
        let scan = |work| {
            rewrite_cancellations_within(
                &r,
                &feeds,
                ScanLimits {
                    work,
                    ..ScanLimits::default()
                },
            )
        };
        let limited = scan(128);
        assert!(limited.capped && limited.work <= 128);
        assert_eq!(limited.cancellers.len(), 16);
        assert!(
            limited
                .cancellers
                .iter()
                .all(|c| !c.proven && c.kind == CancelKind::RewriteException)
        );

        let full = scan(8192);
        assert!(!full.capped && full.cancellers.is_empty());

        // So does the look for a rewrite's own exceptions, and nothing is certain without it.
        let mut one_name = r.clone();
        one_name.extend(rules(&["@@||a.example^$dnsrewrite"]));
        let own: Vec<_> = vec![0; r.len()].into_iter().chain([1]).collect();
        let limits = ScanLimits {
            work: 100,
            ..ScanLimits::default()
        };
        let c = rewrite_cancellations_within(&one_name, &own, limits);
        assert!(c.capped && c.get(r.len()).is_some());
        assert!(c.cancellers.iter().all(|c| !c.proven));

        // Wherever it stops, it says so, and proves only what it has found.
        let r = rules(&["||x.example^$dnsrewrite=NXDOMAIN;;", "@@||x.example^$dnsrewrite"]);
        let scan = |work| {
            let limits = ScanLimits {
                work,
                ..ScanLimits::default()
            };
            rewrite_cancellations_within(&r, &[0, 1], limits)
        };
        let full = scan(DEFAULT_SCAN_WORK);
        assert!(!full.capped && full.work > 0);
        for work in 0..full.work {
            let c = scan(work);
            assert!(c.capped, "{work}");
            assert!(
                c.cancellers.iter().all(|c| !c.proven || c.count > 0),
                "{work}: {c:?}"
            );
        }
    }

    #[test]
    fn cross_feed() {
        let r = rules(&[
            "||a.example^",
            "||a.example^$badfilter",
            "@@||sub.a.example^",
            "||b.example^",
            "@@|b.example^",
            "||c.example^$dnsrewrite=1.2.3.4",
            "@@||c.example^$dnsrewrite",
            "@@||ads*.x^",
            "||ads*.x^",
        ]);
        let feeds = [1, 2, 2, 1, 1, 1, 2, 1, 2];
        let c = cross_feed_cancellations(&r, &feeds);
        let kind = |i: usize| c.get(i).map(|x| x.kind);
        assert!(c.sampled(1, 0) && kind(1) == Some(CancelKind::Badfilter));
        assert!(c.sampled(2, 0) && kind(2) == Some(CancelKind::Exception));
        assert!(c.get(4).is_none(), "same feed");
        assert!(c.sampled(6, 5) && kind(6) == Some(CancelKind::RewriteException));
        assert!(c.sampled(7, 8) && kind(7) == Some(CancelKind::Exception));
        assert!(!c.capped && c.cancellers.iter().all(|x| x.proven && x.count >= 1));
    }

    #[test]
    fn keyed_equivalent_patterns_decide_as_their_keys() {
        // CC3: the scan takes `||name^|`-style patterns as keys; on ordinary names the matcher
        // decides them as it decides the keyed rule.
        use crate::matcher::{BundleMatcher, BundlePurpose};
        let names = [
            "a.example",
            "x.a.example",
            "y.x.a.example",
            "a.example.com",
            "xa.example",
            "example",
            "b.example",
            "a-example",
        ];
        let ctx = crate::modifiers::QueryCtx {
            qtype: 1,
            ..Default::default()
        };
        for (pattern, keyed) in [
            ("||a.example^|", "||a.example^"),
            ("|a.example^|", "|a.example^"),
            ("@@||a.example^|", "@@||a.example^"),
            ("||a.example^|$important", "||a.example^$important"),
        ] {
            let p = rules(&[pattern]);
            let k = rules(&[keyed]);
            let (n, f) = keyed_equivalent(&p[0]).unwrap_or_else(|| panic!("{pattern}"));
            assert_eq!((n.reversed(), f), (k[0].key.clone(), k[0].flags), "{pattern}");
            let mp = BundleMatcher::new(BundlePurpose::Block, p);
            let mk = BundleMatcher::new(BundlePurpose::Block, k);
            for name in names {
                assert_eq!(
                    mp.match_dotted(name, &ctx).outcome,
                    mk.match_dotted(name, &ctx).outcome,
                    "{pattern} {name}"
                );
            }
        }
        for not in [
            "||a*.example^|",
            "||A.example^|",
            "||a.example^x",
            "/a.example/",
            "||a.example/",
        ] {
            let r = rules(&[not]);
            assert!(r.first().is_none_or(|r| keyed_equivalent(r).is_none()), "{not}");
        }
        // AdGuard DNS filter's form against a keyed block of another feed: one entry, as keys.
        let r = rules(&[
            "||ad.example.com^",
            "||x.ad.example.com^",
            "@@||ad.example.com^|",
            "||other.com^",
        ]);
        let c = cross_feed_cancellations(&r, &[1, 1, 2, 1]);
        let e = c.get(2).unwrap();
        assert_eq!((e.count, e.sample.clone()), (2, vec![0, 1]));
    }

    #[test]
    fn ip_literals_meet_names_under_reversed_keys() {
        // An IP literal's key is its address; the scan meets it with names and keyed patterns
        // under the reversed key, as the matcher does.
        for (exception, block) in [
            ("@@||192.0.2.1^|", "||192.0.2.1^"),
            ("@@||192.0.2.1^", "||192.0.2.1^|"),
            ("@@||192.0.2.1^", "0.0.0.0 192.0.2.1"),
        ] {
            let r = rules(&[block, exception]);
            assert_eq!(r.len(), 2, "{block} {exception}");
            let c = cross_feed_cancellations(&r, &[1, 2]);
            assert!(c.sampled(1, 0), "{exception} cancels {block}: {:?}", c.cancellers);
            assert_eq!(c.get(1).map(|x| x.kind), Some(CancelKind::Exception));
        }
        // The forward address's labels are not a name's key.
        let r = rules(&["||2.0.192^", "@@||192.0.2.1^"]);
        assert_eq!(r.len(), 2);
        let c = cross_feed_cancellations(&r, &[1, 2]);
        assert!(c.cancellers.is_empty(), "{:?}", c.cancellers);
    }

    #[test]
    fn pattern_texts_meet_no_reversed_key() {
        use crate::matcher::{BundleMatcher, BundlePurpose, Outcome};
        let ctx = crate::modifiers::QueryCtx {
            qtype: 1,
            ..Default::default()
        };
        let outcome = |r: &[Rule], name: &str| {
            BundleMatcher::new(BundlePurpose::Block, r.to_vec())
                .match_dotted(name, &ctx)
                .outcome
        };
        // A pattern whose text equals another rule's reversed key matches other names: the
        // matcher keeps the block, and the scan reports nothing.
        for block in ["0.0.0.0 192.0.2.1", "|192.0.2.1^"] {
            let r = rules(&[block, "@@1.2.0.192"]);
            assert_eq!(r.len(), 2, "{block}");
            assert_eq!(r[1].kind, Kind::Pattern, "{block}");
            assert_eq!(outcome(&r, "192.0.2.1"), Outcome::Block, "{block}");
            assert_eq!(ip_outcome(&r, "192.0.2.1"), Outcome::Block, "{block}");
            let c = cross_feed_cancellations(&r, &[1, 2]);
            assert!(c.cancellers.is_empty(), "{block}: {:?}", c.cancellers);
            // A pattern that matches the name still cancels it.
            let r = rules(&[block, "@@192.0.2"]);
            assert_eq!(r.len(), 2, "{block}");
            assert_eq!(outcome(&r, "192.0.2.1"), Outcome::Exception, "{block}");
            let c = cross_feed_cancellations(&r, &[1, 2]);
            assert!(c.sampled(1, 0), "{block}: {:?}", c.cancellers);
        }
        // Nor the other way round: a block pattern and an exception at its text reversed.
        let r = rules(&["1.2.0.192^", "@@|192.0.2.1^"]);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].kind, Kind::Pattern);
        assert_eq!(outcome(&r, "1.2.0.192"), Outcome::Block);
        let c = cross_feed_cancellations(&r, &[1, 2]);
        assert!(c.cancellers.is_empty(), "{:?}", c.cancellers);
        // Identical patterns still meet as the same pattern.
        let r = rules(&["/ads/", "@@/ads/"]);
        assert_eq!(r.len(), 2);
        assert_eq!(outcome(&r[..1], "ads.example"), Outcome::Block);
        assert_eq!(outcome(&r, "ads.example"), Outcome::Exception);
        let c = cross_feed_cancellations(&r, &[1, 2]);
        let e = c.get(1).map(|x| (x.count, x.sample.clone()));
        assert_eq!(e, Some((1, vec![0])), "{:?}", c.cancellers);
        // Rewrites likewise: a pattern rewrite and an exception at the reversed key are disjoint.
        let r = rules(&["1.2.0.192$dnsrewrite=10.0.0.1", "@@|192.0.2.1^$dnsrewrite"]);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].kind, Kind::Pattern);
        assert!(matches!(outcome(&r, "1.2.0.192"), Outcome::Rewrite(_)));
        let c = cross_feed_cancellations(&r, &[1, 2]);
        assert!(c.cancellers.is_empty(), "{:?}", c.cancellers);
        let r = rules(&["ads*.x$dnsrewrite=10.0.0.1", "@@ads*.x$dnsrewrite"]);
        assert_eq!(r.len(), 2);
        assert!(matches!(outcome(&r[..1], "ads1.x"), Outcome::Rewrite(_)));
        assert!(!matches!(outcome(&r, "ads1.x"), Outcome::Rewrite(_)));
        let c = cross_feed_cancellations(&r, &[1, 2]);
        assert!(c.sampled(1, 0), "{:?}", c.cancellers);
        assert_eq!(c.get(1).map(|x| x.kind), Some(CancelKind::RewriteException));
    }

    /// `plain` feed lines, as a `plain` feed parses them.
    fn plain(lines: &[&str]) -> Vec<Rule> {
        use crate::formats::{DomainsAs, Format, parse_line};
        let mut out = Vec::new();
        for l in lines {
            let Line::Items(items) = parse_line(Format::Plain, DomainsAs::Exact, l, false) else {
                continue;
            };
            for i in items {
                if let Item::Rule(r) = i {
                    out.push(r);
                }
            }
        }
        out
    }

    /// What the reference matcher decides for an answer's address.
    fn ip_outcome(r: &[Rule], ip: &str) -> crate::matcher::Outcome {
        let m = crate::matcher::BundleMatcher::new(crate::matcher::BundlePurpose::Block, r.to_vec());
        let ctx = crate::modifiers::QueryCtx::default();
        m.match_ip(ip.parse().unwrap(), &ctx).outcome
    }

    #[test]
    fn address_exceptions_cancel_ip_ranges_of_other_feeds() {
        use crate::matcher::Outcome;
        // `plain` addresses and CIDR blocks are IP ranges, which the matcher meets on an answer's
        // address: an exception naming an address they hold allows it there.
        for exception in ["@@||192.0.2.1^", "@@||192.0.2.1^|", "@@|192.0.2.1^"] {
            let mut r = plain(&["192.0.2.0/24", "192.0.2.1", "198.51.100.0/24"]);
            r.extend(rules(&[exception]));
            assert_eq!(r.len(), 4, "{exception}");
            assert!(r[..3].iter().all(|x| x.kind == Kind::IpRange), "{r:?}");
            assert_eq!(ip_outcome(&r, "192.0.2.1"), Outcome::Exception, "{exception}");
            assert_eq!(ip_outcome(&r, "192.0.2.2"), Outcome::Block, "{exception}");
            let c = cross_feed_cancellations(&r, &[1, 1, 1, 2]);
            let e = c
                .get(3)
                .unwrap_or_else(|| panic!("{exception}: {:?}", c.cancellers));
            assert_eq!(
                (e.kind, e.count, e.sample.clone(), e.proven),
                (CancelKind::Exception, 2, vec![0, 1], true),
                "{exception}"
            );
            // Within one feed it cancels nothing of another.
            let same = cross_feed_cancellations(&r, &[1, 1, 1, 1]);
            assert!(same.cancellers.is_empty(), "{exception}: {:?}", same.cancellers);
            // A range that doesn't hold the address isn't cancelled.
            let other = [r[2].clone(), r[3].clone()];
            let c = cross_feed_cancellations(&other, &[1, 2]);
            assert!(c.cancellers.is_empty(), "{exception}: {:?}", c.cancellers);
        }
    }

    #[test]
    fn partial_octet_exceptions_cancel_ip_ranges_of_other_feeds() {
        use crate::matcher::Outcome;
        // The matcher meets an address's text as labels, and each suffix of them as a key: a name
        // exception of one to three octets with a subdomain form allows every address ending in
        // them.
        for (exception, cancelled) in [
            ("@@||0.2.1^", &[0][..]),
            ("@@*.0.2.1^", &[0]),
            ("@@||0.2.1^|", &[0]),
            ("@@||2.1^", &[0]),
            ("@@||1^", &[0, 1]),
        ] {
            let mut r = plain(&["192.0.2.0/24", "198.51.100.0/24"]);
            r.extend(rules(&[exception]));
            assert_eq!(r.len(), 3, "{exception}");
            assert!(meets_ip_ranges(&r[2]), "{exception}");
            assert_eq!(ip_outcome(&r, "192.0.2.1"), Outcome::Exception, "{exception}");
            assert_eq!(ip_outcome(&r, "192.0.2.2"), Outcome::Block, "{exception}");
            let other = if cancelled.len() == 2 {
                Outcome::Exception
            } else {
                Outcome::Block
            };
            assert_eq!(ip_outcome(&r, "198.51.100.1"), other, "{exception}");
            let c = cross_feed_cancellations(&r, &[1, 1, 2]);
            let e = c
                .get(2)
                .unwrap_or_else(|| panic!("{exception}: {:?}", c.cancellers));
            let count = cancelled.len() as u64;
            assert_eq!(
                (e.kind, e.count, e.sample.clone(), e.proven),
                (CancelKind::Exception, count, cancelled.to_vec(), true),
                "{exception}"
            );
            let same = cross_feed_cancellations(&r, &[1, 1, 1]);
            assert!(same.cancellers.is_empty(), "{exception}: {:?}", same.cancellers);
        }
        // Not the exact form alone (no address's text is three octets), a subdomain of a whole
        // address, octets no address in the range ends with, or a zero before one: the matcher keeps
        // the range.
        for exception in [
            "@@|0.2.1^",
            "@@*.192.0.2.1^",
            "@@||0.3.1^",
            "@@||5^",
            "@@||0.2.01^",
        ] {
            let mut r = plain(&["192.0.2.0/30"]);
            r.extend(rules(&[exception]));
            assert_eq!(r.len(), 2, "{exception}");
            for ip in ["192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3"] {
                assert_eq!(ip_outcome(&r, ip), Outcome::Block, "{exception} {ip}");
            }
            let c = cross_feed_cancellations(&r, &[1, 2]);
            assert!(c.cancellers.is_empty(), "{exception}: {:?}", c.cancellers);
        }
        assert!(!meets_ip_ranges(&rules(&["@@|0.2.1^"])[0]));
        assert!(!meets_ip_ranges(&rules(&["@@*.192.0.2.1^"])[0]));
    }

    #[test]
    fn ip_range_cancellations_follow_precedence() {
        use crate::matcher::Outcome;
        // An `$important` range outranks a plain exception, not an `@@…$important` one.
        let mut r = plain(&["192.0.2.0/24"]);
        r[0].flags = Flags::B_EXACT.with_important();
        r.extend(rules(&["@@||192.0.2.1^", "@@||192.0.2.1^$important"]));
        assert_eq!(r.len(), 3);
        assert_eq!(ip_outcome(&r[..2], "192.0.2.1"), Outcome::Block);
        assert_eq!(ip_outcome(&r, "192.0.2.1"), Outcome::Exception);
        let c = cross_feed_cancellations(&r, &[1, 2, 2]);
        assert!(c.get(1).is_none(), "{:?}", c.cancellers);
        assert!(c.sampled(2, 0), "{:?}", c.cancellers);
        // Nor does a pattern below it meet it.
        let mut r = plain(&["2001:db8::/32"]);
        r[0].flags = Flags::B_EXACT.with_important();
        r.extend(rules(&["@@||2001:db8::1^"]));
        let c = cross_feed_cancellations(&r, &[1, 2]);
        assert!(c.cancellers.is_empty(), "{:?}", c.cancellers);
    }

    #[test]
    fn patterns_that_may_match_addresses_meet_ip_ranges_unproven() {
        use crate::matcher::Outcome;
        // An IPv6 literal stays a pattern, and a regex is one: the scan doesn't enumerate a
        // range's addresses, so such an exception is reported unproven when a range of its
        // address family in another feed is below it.
        for (exception, range, ip) in [
            ("@@||2001:db8::1^", "2001:db8::/32", "2001:db8::1"),
            ("@@/^192\\.0\\.2\\.[0-9]+$/", "192.0.2.0/24", "192.0.2.7"),
        ] {
            let mut r = plain(&[range]);
            r.extend(rules(&[exception]));
            assert_eq!(r.len(), 2, "{exception}");
            assert!(r[1].kind.is_pattern(), "{exception}");
            assert!(meets_ip_ranges(&r[1]), "{exception}");
            assert_eq!(ip_outcome(&r, ip), Outcome::Exception, "{exception}");
            let c = cross_feed_cancellations(&r, &[1, 2]);
            assert!(!c.capped, "{exception}");
            let e = c
                .get(1)
                .unwrap_or_else(|| panic!("{exception}: {:?}", c.cancellers));
            assert_eq!((e.count, e.proven), (0, false), "{exception}");
            let same = cross_feed_cancellations(&r, &[1, 1]);
            assert!(same.cancellers.is_empty(), "{exception}: {:?}", same.cancellers);
        }
        // Not against the other address family's ranges, and not for a pattern no address's text
        // can match.
        for exception in ["@@||2001:db8::1^", "@@||ads*.example^", "@@/ads[0-9]/"] {
            let mut r = plain(&["192.0.2.0/24"]);
            r.extend(rules(&[exception]));
            assert_eq!(r.len(), 2, "{exception}");
            let c = cross_feed_cancellations(&r, &[1, 2]);
            assert!(c.cancellers.is_empty(), "{exception}: {:?}", c.cancellers);
        }
        assert!(!meets_ip_ranges(&rules(&["@@||ads*.example^"])[0]));
        // An exception found cancelling a name of another feed is still unproven: it may cancel
        // more.
        let mut r = plain(&["2001:db8::/32"]);
        r.extend(rules(&["||ads1.example^", "@@/^(ads1\\.example|2001:db8::1)$/"]));
        assert_eq!(r.len(), 3);
        let c = cross_feed_cancellations(&r, &[1, 1, 2]);
        let e = c.get(2).unwrap_or_else(|| panic!("{:?}", c.cancellers));
        assert_eq!((e.count, e.sample.clone(), e.proven), (1, vec![1], false));
    }

    #[test]
    fn denyallow_exceptions_meet_no_ip_range() {
        use crate::matcher::Outcome;
        // `$denyallow` keeps a rule off every address's text: these allow no address, so they
        // cancel no range, proven or not.
        for exception in [
            "@@||192.0.2.1^$denyallow=example.com",
            "@@*$denyallow=example.com",
        ] {
            let mut r = plain(&["192.0.2.0/24", "2001:db8::/32"]);
            r.extend(rules(&[exception]));
            assert_eq!(r.len(), 3, "{exception}");
            assert!(r[2].spec.has_denyallow(), "{exception}");
            assert_eq!(ip_outcome(&r, "192.0.2.1"), Outcome::Block, "{exception}");
            assert_eq!(ip_outcome(&r, "2001:db8::1"), Outcome::Block, "{exception}");
            assert!(!meets_ip_ranges(&r[2]), "{exception}");
            let c = cross_feed_cancellations(&r, &[1, 1, 2]);
            assert!(c.cancellers.is_empty(), "{exception}: {:?}", c.cancellers);
        }
    }

    #[test]
    fn pattern_exceptions_meet_ranges_of_any_other_feed() {
        // Two ranges of one family and level: the pattern meets them unless both are its own
        // feed's, whichever comes first.
        let mut r = plain(&["2001:db8::/32", "2001:db8:1::/48"]);
        r.extend(rules(&["@@||2001:db8::1^"]));
        assert_eq!(r.len(), 3);
        for feeds in [[1, 2, 2], [2, 1, 2], [1, 3, 2], [1, 1, 2]] {
            let c = cross_feed_cancellations(&r, &feeds);
            let e = c.get(2).map(|e| (e.count, e.proven));
            assert_eq!(e, Some((0, false)), "{feeds:?}: {:?}", c.cancellers);
        }
        let c = cross_feed_cancellations(&r, &[2, 2, 2]);
        assert!(c.cancellers.is_empty(), "{:?}", c.cancellers);
        // Deciding it builds the pattern's automaton, charged to the scan's work.
        let without = cross_feed_cancellations(&r[2..], &[2]);
        let with = cross_feed_cancellations(&r, &[1, 2, 2]);
        assert!(with.work > without.work + 50, "{}, {}", with.work, without.work);
        let capped = cross_feed_cancellations_within(
            &r,
            &[1, 2, 2],
            ScanLimits {
                work: with.work - 1,
                ..ScanLimits::default()
            },
        );
        let e = capped.get(2).map(|e| e.proven);
        assert_eq!((capped.capped, e), (true, Some(false)), "{:?}", capped.cancellers);
    }

    #[test]
    fn end_literals_prefilter_only_what_cannot_match() {
        let lit = |l: &str| end_literal(&rules(&[l])[0]);
        assert_eq!(lit("||ad*.example.com^|").as_deref(), Some(".example.com"));
        assert_eq!(lit("||ad*.example.com^").as_deref(), Some(".example.com"));
        assert_eq!(lit("ads*tracker|").as_deref(), Some("tracker"));
        assert_eq!(lit("||ad*.example.com"), None, "not end-anchored");
        assert_eq!(lit("/ads$/"), None, "a regex");
        assert_eq!(lit("||ad*^|"), None);
        // The walks it skips can't match: a wildcard exception still finds its keys.
        let r = rules(&[
            "||example.com^",
            "||tracker.example.com^",
            "||x.org^",
            "@@||ad*.example.com^|",
            "@@||ad*.tracker.example.com^|",
        ]);
        let c = cross_feed_cancellations(&r, &[1, 1, 1, 2, 2]);
        assert_eq!(c.get(3).map(|x| x.sample.clone()), Some(vec![0, 1]));
        assert_eq!(c.get(4).map(|x| x.sample.clone()), Some(vec![0, 1]));
    }

    #[test]
    fn output_is_one_entry_per_canceller() {
        // CC3: one exception reaching 20,000 keys of another feed is one entry with a count
        // and a sample, not 20,000 cancellations.
        let mut lines: Vec<String> = (0..20_000).map(|i| format!("||host{i}.example^")).collect();
        lines.push("@@/^foo\\./".to_string());
        lines.push("@@||com^".to_string());
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let r = rules(&refs);
        let feeds: Vec<usize> = (0..r.len()).map(|i| usize::from(i >= 20_000)).collect();
        let c = cross_feed_cancellations(&r, &feeds);
        assert_eq!(c.cancellers.len(), 1, "{:?}", c.cancellers);
        let e = c.get(20_000).unwrap();
        assert_eq!(
            (e.count, e.sample.len(), e.proven),
            (20_000, CANCELLATION_SAMPLE, true)
        );
        assert!(c.get(20_001).is_none(), "||com^ covers none of the .example keys");
    }

    #[test]
    fn patterns_only_unusual_names_trigger_cancel_nothing() {
        // CC3: the proofs run over ordinary-name bytes (unusual names are rules.md §3's listed
        // exception), so AdGuard DNS filter's `@@/\.(gif|jpe?g|png|webp)#(\/?.+)?(\/(ad)s?\/|\/ad-)/`
        // isn't a canceller of every key.
        let mut lines: Vec<String> = (0..2_000).map(|i| format!("||a{i}.com^")).collect();
        for i in 0..3 {
            lines.push(format!("||b{i}.com^"));
        }
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let mut r = rules(&refs);
        assert_eq!(r.len(), 2_003);
        // An Adblock list gives such regexes to browsers; other formats have them still.
        for (i, regex, flags) in [
            (
                2_000,
                "/\\.(gif|jpe?g|png|webp)#(\\/?.+)?(\\/(ad)s?\\/|\\/ad-)/",
                Flags::A_EXACT,
            ),
            (2_001, "/x[#!]z/", Flags::B_EXACT),
            (2_002, "/x[#!]y/", Flags::A_EXACT),
        ] {
            r[i] = Rule::from_stored("dns", "regex", regex, flags.bits(), "{}").unwrap();
        }
        let feeds: Vec<usize> = (0..r.len())
            .map(|i| usize::from(i == 2_000 || i == 2_002))
            .collect();
        let c = cross_feed_cancellations(&r, &feeds);
        assert!(c.cancellers.is_empty(), "{:?}", c.cancellers);
    }

    #[test]
    fn conditional_exception_patterns_cancel_exact_keys() {
        // CC6: `@@/^example\.com$/$dnstype=A` (or `$client=…`) cancels another feed's
        // `example.com` for the queries it matches: a warning, though match_key_any leaves
        // conditional rules out.
        for exc in [
            "@@/^example\\.com$/$dnstype=A",
            "@@/^example\\.com$/$client=10.0.0.1",
            "@@/^example\\.com$/$ctag=device_phone",
            "@@/^example\\.com$/$denyallow=x.org",
            "@@/^example\\.com$/",
        ] {
            let r = rules(&["example.com", exc]);
            assert_eq!(r.len(), 2, "{exc}");
            let c = cross_feed_cancellations(&r, &[1, 2]);
            assert!(c.sampled(1, 0), "{exc}: {:?}", c.cancellers);
        }
        // A conditional keyed exception against a block pattern, likewise.
        let r = rules(&["/^example\\.com$/", "@@||example.com^$dnstype=AAAA"]);
        assert!(cross_feed_cancellations(&r, &[1, 2]).sampled(1, 0));
    }

    #[test]
    fn the_work_cap_reports_what_it_could_not_check() {
        // CC3: past its work cap the scan stops; exceptions it didn't get to are listed
        // unproven (sound: reported rather than missed).
        let mut lines: Vec<String> = (0..1_000).map(|i| format!("||k{i}.example^")).collect();
        lines.extend((0..50).map(|i| format!("@@/^z{i}\\.k[0-9]+\\.example$/")));
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let r = rules(&refs);
        let feeds: Vec<usize> = (0..r.len()).map(|i| usize::from(i >= 1_000)).collect();
        let full = cross_feed_cancellations(&r, &feeds);
        assert!(!full.capped);
        assert_eq!(full.cancellers.len(), 50);
        let limits = ScanLimits {
            work: full.work / 4,
            ..ScanLimits::default()
        };
        let part = cross_feed_cancellations_within(&r, &feeds, limits);
        assert!(part.capped && part.work <= full.work / 4);
        assert_eq!(part.cancellers.len(), 50, "every exception is listed");
        let total = |c: &CrossFeedReport| c.cancellers.iter().map(|x| x.count).sum::<u64>();
        assert!(total(&part) < total(&full), "counts stop at the cap");
        // Stopped before any proof: all listed, unproven.
        let none = cross_feed_cancellations_within(
            &r,
            &feeds,
            ScanLimits {
                work: 10,
                ..ScanLimits::default()
            },
        );
        assert!(none.capped);
        assert_eq!(none.cancellers.len(), 50);
        assert!(none.cancellers.iter().all(|x| !x.proven && x.count == 0));
    }

    /// Whatever stops the scan, an exception whose own name a block meets says so, and only where the
    /// full scan does.
    #[test]
    fn a_scan_without_work_still_checks_own_names() {
        let report = |lines: &[&str], work: u64| {
            let r = rules(lines);
            let limits = ScanLimits {
                work,
                ..ScanLimits::default()
            };
            left_out_exceptions_within(&r, &vec![(); r.len()], limits)
        };
        let other = "/^other[0-9]/";
        for (block, exception, own) in [
            ("/smartpixel.", "@@||smartpixel.tv", true),
            ("*ad.durasite.net^", "@@||proto2ad.durasite.net^|", true),
            ("||a.example^", "@@||a.example", true),
            ("||example^", "@@||a.example", true),
            ("||example.com^", "@@||xn--a.example.com|", true),
            ("||a.example^", "@@||a.example^$dnstype=A", true),
            ("||example.com^", "@@|a.example.com^$client=kid", true),
            ("||ads.example.lan", "@@||example.lan^", true),
            ("||ads.example.lan", "@@||example.lan^|", true),
            ("||ads.example.lan", "@@|example.lan^", false),
            ("/^ads\\./", "@@||ok.example^", false),
            ("/smartpixel.", "@@||smartpixel.tv$important", true),
            ("/smartpixel.$important", "@@||smartpixel.tv", false),
            ("/^b\\.a\\.example/", "@@||a.example", false),
            // One is for the name alone, the other for those below it.
            ("*.a.example^", "@@|a.example^$dnstype=A", false),
            ("|a.example^", "@@*.a.example^$dnstype=A", false),
            // Any `|` but one or two at the start and one at the end is a character, so the block matches
            // no name.
            ("||a.example||", "@@|a.example", false),
            ("||a.example||", "@@||a.example^", false),
            ("|||a.example", "@@||a.example^", false),
            ("||x.a.example|^", "@@||a.example^", false),
            // A block below the exception's name, where the exception can't narrow it.
            ("||ads.corp.lan^|", "@@||corp.lan^", true),
            ("||ads.other.lan^|", "@@||corp.lan^", false),
            ("||ads.example.com^", "@@||example.com^$client=kid", true),
            ("||ads.example.com^", "@@||example.com^", false),
            ("||ads.example.com^", "@@|example.com^$client=kid", false),
            ("||2001:db8::1^|", "@@||2001:db8::1^", true),
            ("/^2001:/", "@@2001:db8::1", true),
            ("/^2002:/", "@@2001:db8::1", false),
        ] {
            let lines = [other, block, exception];
            let full = report(&lines, DEFAULT_SCAN_WORK);
            assert_eq!(
                full.get(2).is_some_and(|c| c.own_name),
                own,
                "{block} {exception}"
            );
            let none = report(&lines, 0);
            assert!(none.capped);
            let c = none.get(2).unwrap();
            assert_eq!((c.own_name, c.proven), (own, own), "{block} {exception}: {c:?}");
            assert_eq!(
                c.sample,
                if own { vec![1] } else { vec![] },
                "{block} {exception}"
            );
        }
        // A pattern past what one matcher holds is met too.
        let mut lines: Vec<String> = (0..1_024).map(|i| format!("/^[ab]{{900}}x{i}$/")).collect();
        lines.extend(["/smartpixel.".to_string(), "@@||smartpixel.tv".to_string()]);
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        let m = crate::matcher::BundleMatcher::new(crate::matcher::BundlePurpose::Block, rules(&lines));
        assert!(m.patterns_over_budget().contains(&1_024));
        assert_eq!(report(&lines, 0).get(1_025).unwrap().sample, [1_024]);
        // Of the blocks below an exception's name, only some may meet it, and others at that name others.
        let lines = [
            "||a.corp.lan^",
            "||b.corp.lan^|$important",
            "||c.corp.lan^|$dnstype=AAAA",
            "||d.corp.lan^|$dnstype=A",
            "||e.corp.lan^|",
            "@@||corp.lan^",
            "@@||corp.lan^$dnstype=A",
            "@@||corp.lan^$important",
        ];
        let c = report(&lines, 0);
        let samples = [5, 6, 7].map(|e| c.get(e).unwrap().sample.clone());
        assert_eq!(samples, [[2], [0], [1]]);
        let c = report(&[lines[1], lines[2], lines[4], "@@||corp.lan^$dnstype=A"], 0);
        assert_eq!(c.get(3).unwrap().sample, [2]);
        let c = report(&[lines[0], lines[4], "@@||corp.lan^"], 0);
        assert_eq!(c.get(2).unwrap().sample, [1]);
        let r = rules(&["||a.corp.lan^", "||b.corp.lan^", "||c.corp.lan^", "@@||corp.lan^"]);
        let limits = ScanLimits {
            work: 0,
            ..ScanLimits::default()
        };
        let c = cross_feed_cancellations_within(&r, &[1, 1, 2, 1], limits);
        assert_eq!(c.get(3).unwrap().sample, [2]);
        // A pattern that is too long matches nothing.
        let long = format!("||a.example{}", "^".repeat(crate::wildcard::MAX_PATTERN_LEN));
        for exception in ["@@|a.example", "@@||a.example^"] {
            for work in [0, DEFAULT_SCAN_WORK] {
                let [exception] = <[Rule; 1]>::try_from(rules(&[exception])).unwrap();
                let bits = Flags::B_EXACT.bits();
                let long = Rule::from_stored("dns", "pattern", &long, bits, "{}").unwrap();
                let limits = ScanLimits {
                    work,
                    ..ScanLimits::default()
                };
                let c = cross_feed_cancellations_within(&[long, exception.clone()], &[0, 1], limits);
                assert!(c.get(1).is_none_or(|c| !c.own_name), "{work} {}", exception.key);
            }
        }
        // One the compiled bundle takes into account leaves nothing whole.
        let c = report(&["||a.example^", "@@||ok.a.example^"], 0);
        assert!(!c.get(1).unwrap().own_name);
    }

    /// An exception can meet a block at names that neither of them spells out. One written as a regex is
    /// refused for that in a manual file.
    #[test]
    fn exceptions_meet_only_the_blocks_they_share_a_name_with() {
        for (block, exception, meets) in [
            // A match that starts inside the key, of a block for subdomains alone.
            ("*.tracker.example^", r"@@/tracker\.example$/", true),
            ("*.q^", "@@/q$/", true),
            // Two patterns: both must match, and a match of one doesn't end the search for the other's.
            ("/ads.", r"@@/^ok\./", false),
            (r"/\.tracker\./", "@@/^ads/", true),
            // Open at its end, the block also meets names like `ads.lan.ok.example`.
            ("||ads.lan", "@@||ok.example^", true),
        ] {
            let r = rules(&[block, exception]);
            assert_eq!(r.len(), 2, "{block} {exception}");
            let c = left_out_exceptions_within(&r, &[(), ()], ScanLimits::default());
            let want = meets.then_some((true, false));
            assert_eq!(
                c.get(1).map(|c| (c.proven, c.own_name)),
                want,
                "{block} {exception}"
            );
        }
    }

    /// Of alike blocks at a name only a few are kept, and an exception meets one of them exactly where it
    /// meets one of all.
    #[test]
    fn the_blocks_kept_at_a_name_stand_for_all() {
        let blocks = [
            "||a.corp.lan^|",
            "|a.corp.lan^|",
            "||a.corp.lan",
            "|a.corp.lan",
            "||a.example.com^",
            "*.a.example.com^",
            "|a.example.com^",
            "||x.a.corp.lan^|",
            "||corp.lan^|",
            "||example.com^",
        ];
        let block_options = [
            "",
            "$dnstype=A",
            "$dnstype=~A",
            "$dnstype=A|AAAA",
            "$dnstype=~A|~MX",
            "$dnstype=A|~A",
            "$important",
            "$important,dnstype=MX",
        ];
        let exceptions = [
            "@@||a.corp.lan^|",
            "@@||a.corp.lan^",
            "@@|a.corp.lan",
            "@@||a.example.com^",
            "@@*.a.example.com^",
            "@@|a.example.com^",
            "@@||corp.lan^|",
        ];
        let exception_options = [
            "",
            "$client=kid",
            "$dnstype=A",
            "$dnstype=~A",
            "$dnstype=MX|AAAA",
            "$dnstype=A|~A",
            "$important",
        ];
        let all = |texts: &[&str], options: &[&str]| -> Vec<Rule> {
            let lines = texts
                .iter()
                .flat_map(|t| options.iter().map(move |o| format!("{t}{o}")));
            let lines: Vec<String> = lines.collect();
            let r = rules(&lines.iter().map(String::as_str).collect::<Vec<_>>());
            assert_eq!(r.len(), lines.len());
            r
        };
        let blocks = all(&blocks, &block_options);
        let exceptions = all(&exceptions, &exception_options);
        // Whether each exception, of feed 0, is met at an own name by one of these blocks, of three feeds:
        // by those of its feed or, for `other`, of the others.
        let own = |some: &[usize], other: bool, work: u64| -> Vec<bool> {
            let of_blocks = some.iter().map(|&b| (blocks[b].clone(), b % 3));
            let all = of_blocks.chain(exceptions.iter().map(|e| (e.clone(), 0)));
            let (r, feeds): (Vec<Rule>, Vec<usize>) = all.unzip();
            let limits = ScanLimits {
                work,
                ..ScanLimits::default()
            };
            let c = if other {
                cross_feed_cancellations_within(&r, &feeds, limits)
            } else {
                left_out_exceptions_within(&r, &feeds, limits)
            };
            let of = |e: usize| c.get(some.len() + e).is_some_and(|c| c.own_name);
            (0..exceptions.len()).map(of).collect()
        };
        for other in [false, true] {
            // The full scan says what each block does alone.
            let alone: Vec<Vec<bool>> = (0..blocks.len())
                .map(|b| own(&[b], other, DEFAULT_SCAN_WORK))
                .collect();
            let check = |some: &[usize]| {
                let want: Vec<bool> = (0..exceptions.len())
                    .map(|e| some.iter().any(|&b| alone[b][e]))
                    .collect();
                assert_eq!(own(some, other, 0), want, "{other} {some:?}");
            };
            for a in 0..blocks.len() {
                for b in 0..blocks.len() {
                    check(&[a, b]);
                }
            }
            for step in 1..6 {
                let some: Vec<usize> = (0..blocks.len()).step_by(step).collect();
                check(&some);
                check(&some.into_iter().rev().collect::<Vec<_>>());
            }
        }
    }

    /// What the look at own names finds with `most` steps and no work: the exceptions met, what it had too
    /// much of, and the steps it took.
    fn own_names_with(lines: &[String], most: u64) -> (Vec<usize>, Option<OwnNamesCut>, u64) {
        let r = rules(&lines.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(r.len(), lines.len());
        let limits = ScanLimits {
            work: 0,
            own_names: most,
            ..ScanLimits::default()
        };
        let c = left_out_exceptions_within(&r, &vec![(); r.len()], limits);
        let exceptions = r.iter().filter(|r| r.is_exception()).count();
        assert!(c.capped);
        assert_eq!(c.cancellers.len(), exceptions, "each is listed");
        assert!(c.cancellers.iter().all(|c| c.proven == c.own_name));
        let own = c.cancellers.iter().filter(|c| c.own_name);
        assert!(c.own_names_steps <= most);
        (
            own.map(|c| c.canceller).collect(),
            c.own_names_cut,
            c.own_names_steps,
        )
    }

    fn steps_for(lines: &[String]) -> u64 {
        let (_, cut, steps) = own_names_with(lines, DEFAULT_OWN_NAMES);
        assert_eq!(cut, None);
        steps
    }

    #[test]
    fn the_look_at_patterns_has_a_limit() {
        let mut lines: Vec<String> = (0..200).map(|i| format!("||a{i}*.example.com^")).collect();
        lines.extend((0..10).map(|i| format!("@@||n{i}.example.com^$dnstype=A")));
        lines.push("@@||z.corp.lan^".to_string());
        lines.extend(["||corp.lan^|".to_string(), "@@||a1x.example.com^".to_string()]);
        let steps = steps_for(&lines);
        // 11 names, each on 200 patterns, and a few lookups.
        assert!((11 * 200..13 * 200).contains(&steps), "{steps}");
        let cut = OwnNamesCut {
            exceptions: 12,
            blocks: 200,
        };
        assert_eq!(own_names_with(&lines, steps), (vec![210, 212], None, steps));
        assert_eq!(own_names_with(&lines, steps - 1).1, Some(cut));
        // What needs no pattern is found without a step.
        assert_eq!(own_names_with(&lines, 0), (vec![210], Some(cut), 0));

        // Neither a text that is there already nor one that holds another name takes a step for each name.
        let mut more = lines.clone();
        more.extend((0..200).map(|i| format!("||a{i}*.example.com^$client=kid")));
        more.extend((0..200).map(|i| format!("||a{i}*.example.org^")));
        assert!(steps_for(&more) < steps + 500);
        // One that differs from the names only where the index doesn't look does.
        let long = "a".repeat(40);
        let mut same_start: Vec<String> = (0..200).map(|i| format!("||{long}{i}*.example.com^")).collect();
        same_start.extend((0..10).map(|i| format!("@@||{long}-{i}.example.com^")));
        assert!(steps_for(&same_start) >= 10 * 200);
        // So does building a regular expression: by its size, and most for one that is too large.
        let regex = |block: String| steps_for(&[block, "@@||n.example.com^".to_string()]);
        let (small, large) = (regex("/x[a-z]{0,1}y/".into()), regex("/x[a-z]{0,1000}y/".into()));
        assert!(small > 500 && large > 2 * small, "{small} {large}");
        let too_large = regex(format!("/^z{}$/", "([a-z]{40}[0-9a-z]{40}){12}".repeat(40)));
        assert!(too_large > 20_000, "{too_large}");
        // And running it, by its size and the length of the name.
        let run = |name: &str| {
            let block = "/([a-m]|[a-z.][a-z.]){1,60}[0-9]?x/".to_string();
            steps_for(&[block, format!("@@||{name}.example.com^")])
        };
        let (short, long) = (run("n"), run(&["n"; 100].join(".")));
        assert!(long > short + 1_000, "{short} {long}");
        // Not a wildcard, which has nothing to build, long or not.
        let long = format!("||z*{}.net^", "x".repeat(1_100));
        assert!(steps_for(&[long, "@@||n.example.com^".to_string()]) < 100);
        // And an address.
        let mut addresses: Vec<String> = (0..200).map(|i| format!("/^2001:dc?{i}:/")).collect();
        let few = steps_for(&[&addresses[..], &["@@||n.example.com^".into()]].concat());
        addresses.extend((1..=10).map(|i| format!("@@2001:db8::{i:x}")));
        let more = steps_for(&addresses);
        assert!(more >= few + 9 * 200, "{few} {more}");
    }

    /// No exception takes a step that no pattern can count for.
    #[test]
    fn a_look_that_finds_nothing_is_spared() {
        let r = rules(&["||n*.example.com^$dnstype=AAAA", "@@||n1.example.com^$dnstype=A"]);
        let none = ScanLimits {
            work: 0,
            own_names: 0,
            ..ScanLimits::default()
        };
        let feeds = |feeds: [u8; 2]| cross_feed_cancellations_within(&r, &feeds, none).own_names_cut;
        assert_eq!(
            left_out_exceptions_within(&r, &[(), ()], none).own_names_cut,
            None
        );
        assert!(feeds([1, 2]).is_some());
        assert_eq!(feeds([1, 1]), None);
        // Nor does a scan with work enough.
        let r = rules(&["||n*.example.com^", "@@||n1.example.com^"]);
        let full = ScanLimits {
            own_names: 0,
            ..ScanLimits::default()
        };
        assert_eq!(
            left_out_exceptions_within(&r, &[(), ()], full).own_names_cut,
            None
        );
    }

    /// `/*` is kept as the text `^`, but matches every name, and `^` none.
    #[test]
    fn a_pattern_that_matches_nothing_stands_for_no_other() {
        let lines = ["^$dnstype=A", "/*$dnstype=A", "@@||n.example.com^$client=kid"].map(String::from);
        assert_eq!(own_names_with(&lines, DEFAULT_OWN_NAMES).0, [2]);
    }

    /// Two patterns that no name or address matches both don't meet. Nor do rules for different clients.
    #[test]
    fn what_no_query_can_match_does_not_meet() {
        for (block, exception, meets) in [
            ("||track*.example.com^", "@@||ads*.example.net^$dnstype=A", false),
            ("||track*.example.com^", "@@|ads*.example.net^", false),
            ("||track*.example.com^", r"@@/^ads.*\.example\.net$/", false),
            ("||track*.example.com^", "@@|track*.com^", true),
            ("/^2001:db8:/", r"@@/::1$/", true),
            ("||2001:db8:*^", "@@|2001:*:1|", true),
            (r"/^192\.0\./", r"@@/\.2\.1$/", true),
            (
                "||a.example.com^$client=192.0.2.1",
                "@@||a.example.com^$client=192.0.2.2",
                false,
            ),
            (
                "||a.example.com^$client=192.0.2.1",
                "@@||a.example.com^$client=192.0.2.1",
                true,
            ),
            (
                "||a.example.com^$client=192.0.2.1",
                "@@||a.example.com^$client=2001:db8::1",
                false,
            ),
            (
                "||a.example.com^$client=2001:db8::/32",
                "@@||a.example.com^$client=2001:db8::1",
                true,
            ),
            (
                "||a.example.com^$client=192.0.2.0/24",
                "@@||a.example.com^$client=198.51.100.1",
                true,
            ),
            (
                "||a.example.com^$client=pc",
                "@@||a.example.com^$client=tv",
                false,
            ),
            // They can be the name and the address of one device.
            (
                "||a.example.com^$client=pc",
                "@@||a.example.com^$client=192.0.2.1",
                true,
            ),
            (
                "||a.example.com^$client=~pc",
                "@@||a.example.com^$client=tv",
                true,
            ),
            (
                "||a.example.com^$client=pc|tv",
                "@@||a.example.com^$client=kid",
                true,
            ),
            ("||a.example.com^", "@@||a.example.com^$client=tv", true),
            ("||192.0.2.1^$client=pc", "@@||192.0.2.1^$client=tv", false),
            ("||192.0.2.1^$client=pc", "@@||192.0.2.1^$client=pc", true),
            (
                "||a*.example.com^$client=pc",
                "@@||a1.example.com^$client=tv",
                false,
            ),
            (
                "||a*.example.com^$client=pc",
                "@@||a1.example.com^$client=pc",
                true,
            ),
        ] {
            let r = rules(&[block, exception]);
            assert_eq!(r.len(), 2, "{block} {exception}");
            let c = left_out_exceptions_within(&r, &[(), ()], ScanLimits::default());
            assert_eq!(!c.cancellers.is_empty(), meets, "{block} {exception}");
        }
    }

    /// An exception meets the block for its client among those for others, also where one block stands for
    /// all of them.
    #[test]
    fn an_exception_meets_the_block_for_its_client() {
        let mut lines: Vec<String> = (0..50).map(|i| format!("||a.example.com^$client=c{i}")).collect();
        for (client, meets) in [("c49", true), ("other", false)] {
            lines.push(format!("@@||a.example.com^$client={client}"));
            let r = rules(&lines.iter().map(String::as_str).collect::<Vec<_>>());
            let c = left_out_exceptions_within(&r, &vec![(); r.len()], ScanLimits::default());
            assert_eq!(!c.cancellers.is_empty(), meets, "{client}");
            // The look at own names doesn't tell clients apart.
            assert_eq!(own_names_with(&lines, DEFAULT_OWN_NAMES).0, [50]);
            lines.pop();
        }
    }

    /// An address pattern beside ranges is reported whichever range comes first.
    #[test]
    fn a_range_stands_for_those_of_other_queries() {
        for [one, other] in [
            ["$dnstype=A", "$dnstype=AAAA"],
            ["$client=192.0.2.1", "$client=192.0.2.2"],
        ] {
            let mut lines = [
                format!("||[2001:db8::1]^{one}"),
                format!("||[2001:db8::2]^{other}"),
                format!("@@||2001:db8::2^{other}"),
            ];
            for _ in 0..2 {
                let r = rules(&lines.each_ref().map(String::as_str));
                assert_eq!(r.iter().filter(|r| is_range_block(r)).count(), 2);
                let c = left_out_exceptions_within(&r, &[(); 3], ScanLimits::default());
                assert_eq!(c.cancellers.len(), 1, "{lines:?}");
                lines.swap(0, 1);
            }
        }
    }

    /// Exceptions and blocks that can't meet cost work for each pair, also beside a block that all of the
    /// exceptions meet.
    #[test]
    fn the_scan_charges_pairs_of_patterns() {
        for (block, exception) in [
            ("$important", ""),
            ("$dnstype=A", "$dnstype=AAAA"),
            ("$client=pc", "$client=tv"),
        ] {
            let work = |first: &str, n: usize| {
                let blocks = (0..n).map(|i| format!("||b{i}*.example.com^{block}"));
                let exceptions = (0..200).map(|i| format!("@@||e{i}*.example.com^{exception}"));
                let lines: Vec<String> = [first.to_string()]
                    .into_iter()
                    .chain(blocks)
                    .chain(exceptions)
                    .collect();
                let r = rules(&lines.iter().map(String::as_str).collect::<Vec<_>>());
                assert_eq!(r.len(), 201 + n);
                let c = left_out_exceptions_within(&r, &vec![(); r.len()], ScanLimits::default());
                assert_eq!(
                    (c.cancellers.is_empty(), c.capped),
                    (first.starts_with("||x."), false)
                );
                c.work
            };
            for first in ["||x.example.org^", "||e*.example.com^"] {
                let of_pairs = work(first, 200) - work(first, 100);
                assert!((40_000..42_000).contains(&of_pairs), "{first} {block} {of_pairs}");
            }
        }
    }

    /// Running a small regex costs little, so that many exceptions and regexes stay within the limits.
    #[test]
    fn the_scan_charges_little_for_a_small_regex() {
        let mut lines: Vec<String> = (0..20)
            .map(|i| format!("/^ad[sv]?{i}[0-9]{{1,3}}[.-]/"))
            .collect();
        lines.extend((0..500).map(|i| format!("@@||host{i}.example.net^")));
        let pairs = 20 * 500;
        let steps = steps_for(&lines);
        assert!(steps < 50 * pairs, "{steps}");
        let r = rules(&lines.iter().map(String::as_str).collect::<Vec<_>>());
        let work = left_out_exceptions_within(&r, &vec![(); r.len()], ScanLimits::default()).work;
        assert!(work < 1_500 * pairs, "{work}");
    }

    /// A look at wildcards costs what their text and the name's come to.
    #[test]
    fn the_scan_charges_wildcards_for_their_length() {
        let steps = |letters: usize| {
            let start = "k".repeat(40);
            let mut lines: Vec<String> = (0..50)
                .map(|i| format!("{start}*{}z{i}^", "a".repeat(letters)))
                .collect();
            lines.push(format!(
                "@@||{start}.{}.example^",
                vec!["a".repeat(60); 3].join(".")
            ));
            steps_for(&lines)
        };
        let (short, long) = (steps(1), steps(200));
        assert!(
            long > short + 50 * 200 * 200 / 64 / STEP_WORK / 2,
            "{short} {long}"
        );
    }

    /// Many names cost little beside patterns that can't start in them, and more where the index gives many
    /// patterns to look at.
    #[test]
    fn the_scan_charges_a_name_for_the_patterns_it_looks_at() {
        let work_for = |blocks: usize, exceptions: usize, ending: &str| {
            let blocks = (0..blocks).map(|i| format!("|host{i}.{ending}^"));
            let exceptions = (0..exceptions).map(|i| format!("@@||ads{i}*.example^"));
            let lines: Vec<String> = blocks.chain(exceptions).collect();
            let r = rules(&lines.iter().map(String::as_str).collect::<Vec<_>>());
            left_out_exceptions_within(&r, &vec![(); r.len()], ScanLimits::default()).work
        };
        let for_names = |exceptions: usize, ending: &str| {
            work_for(2_000, exceptions, ending) - work_for(1_000, exceptions, ending)
        };
        let (other, same) = (for_names(20, "test"), for_names(20, "example"));
        assert!(other < 200 * 1_000, "{other}");
        assert!(same - other >= 20 * LOOK_WORK * 1_000, "{same} {other}");
        // Names below the blocks' own, where the search starts and ends at once.
        let mut lines: Vec<String> = (0..1_000).map(|i| format!("||host{i}.test^")).collect();
        lines.extend((0..20).map(|i| format!("@@||ads{i}*.example^")));
        let r = rules(&lines.iter().map(String::as_str).collect::<Vec<_>>());
        let few = left_out_exceptions_within(&r[900..], &[(); 120], ScanLimits::default()).work;
        let all = left_out_exceptions_within(&r, &[(); 1_020], ScanLimits::default()).work;
        assert!(all - few < 100 * 900, "{all} {few}");
    }

    /// However many blocks one name has, an exception is compared with a few.
    #[test]
    fn few_blocks_are_kept_at_a_name() {
        let names = ["A", "NS", "MX", "TXT", "AAAA", "SRV", "SOA", "PTR", "CAA", "DS"];
        let lines: Vec<String> = (1..1u32 << names.len())
            .map(|set| {
                let of: Vec<&str> = (0..names.len())
                    .filter(|i| set >> i & 1 == 1)
                    .map(|i| names[i])
                    .collect();
                format!("||a.example.com^$dnstype={}", of.join("|"))
            })
            .collect();
        let r = rules(&lines.iter().map(String::as_str).collect::<Vec<_>>());
        let feeds = vec![(); r.len()];
        let pairs = Pairs::new(&r, &feeds, Relation::LeftOut);
        let mut place = Vec::new();
        for i in 0..r.len() {
            keep(&pairs, &mut place, i, Form::ANY);
        }
        assert_eq!(place.len(), 1);
        assert_eq!(place[0].kept.len(), names.len());
    }

    /// So does one that stopped before the address ranges.
    #[test]
    fn a_scan_without_work_still_meets_address_ranges() {
        for (range, exception, own) in [
            ("192.0.2.0/24", "@@||192.0.2.1^$dnstype=A", true),
            ("192.0.2.0/24", "@@||192.0.2.1^|$dnstype=A", true),
            ("192.0.2.1", "@@||192.0.2.1^$client=kid", true),
            ("192.0.2.0/24", "@@||2.1^", true),
            ("2001:db8::/32", "@@||2001:db8::1^$client=kid", false),
            // The compiled bundle exempts the address.
            ("192.0.2.0/24", "@@||192.0.2.1^", false),
            ("192.0.2.0/24", "@@||198.51.100.1^$dnstype=A", false),
            ("192.0.2.0/24", "@@||3.1^", false),
            // An exception pattern has no address of its own.
            ("192.0.2.0/24", "@@|192.0.2.1|$dnstype=A", false),
            ("192.0.2.0/24", r"@@/^192\.0\.2\./", false),
        ] {
            let mut r = plain(&[range]);
            r.extend(rules(&[exception]));
            assert_eq!(r.len(), 2, "{range} {exception}");
            for work in [0, DEFAULT_SCAN_WORK] {
                let limits = ScanLimits {
                    work,
                    ..ScanLimits::default()
                };
                let c = left_out_exceptions_within(&r, &[(), ()], limits);
                let c = c.get(1);
                assert_eq!(c.is_some_and(|c| c.own_name), own, "{work}: {range} {exception}");
                if own {
                    assert_eq!(
                        c.map(|c| (c.count, c.proven)),
                        Some((1, true)),
                        "{work}: {range} {exception}"
                    );
                }
            }
        }
        // Wherever the scan stops, an exception meets each range once.
        let mut r = plain(&["192.0.2.0/24", "192.0.0.0/16"]);
        r.extend(rules(&["@@||192.0.2.1^$dnstype=A", "@@||2.1^$client=kid"]));
        let scan = |work| {
            let limits = ScanLimits {
                work,
                ..ScanLimits::default()
            };
            left_out_exceptions_within(&r, &[(); 4], limits)
        };
        let full = scan(DEFAULT_SCAN_WORK);
        assert!(!full.capped && full.cancellers.iter().all(|c| c.count == 2));
        for work in 0..full.work {
            let c = scan(work);
            assert!(c.capped && c.cancellers.len() == 2, "{work}");
            assert!(
                c.cancellers.iter().all(|c| c.own_name && c.count <= 2),
                "{work}: {c:?}"
            );
        }
        // Ranges that the scan got past are not gone through again.
        r.extend(rules(&["@@/^example$/"]));
        let last = |work| {
            let limits = ScanLimits {
                work,
                own_names: 0,
                ..ScanLimits::default()
            };
            left_out_exceptions_within(&r, &[(); 5], limits)
        };
        let c = last(last(DEFAULT_SCAN_WORK).work - 1);
        assert!(c.capped);
        assert_eq!((c.own_names_cut, c.own_names_steps), (None, 0));
        // Within the steps of the look at own names.
        let lines: Vec<String> = (0..50).map(|i| format!("192.0.{i}.0/24")).collect();
        let mut r = plain(&lines.iter().map(String::as_str).collect::<Vec<_>>());
        r.extend(rules(&["@@||192.0.49.1^$dnstype=A"]));
        let with = |r: &[Rule], own_names| {
            let limits = ScanLimits {
                work: 0,
                own_names,
                ..ScanLimits::default()
            };
            left_out_exceptions_within(r, &vec![(); r.len()], limits)
        };
        let enough = with(&r, DEFAULT_OWN_NAMES);
        assert_eq!(
            (enough.own_names_cut, enough.get(50).unwrap().own_name),
            (None, true)
        );
        let cut = OwnNamesCut {
            exceptions: 1,
            blocks: 50,
        };
        assert_eq!(with(&r, enough.own_names_steps).own_names_cut, None);
        assert_eq!(with(&r, enough.own_names_steps - 1).own_names_cut, Some(cut));
        // Ranges that were no trouble are not to blame.
        r.extend(rules(&["||a*.example.com^", "@@||n.example.com^$client=kid"]));
        let cut = OwnNamesCut {
            exceptions: 2,
            blocks: 1,
        };
        let steps = with(&r, DEFAULT_OWN_NAMES).own_names_steps;
        assert_eq!(with(&r, steps - 1).own_names_cut, Some(cut));
    }

    #[test]
    fn automata_stay_within_their_bytes() {
        // CC3: 1,024 heavy block patterns and one keyed exception of another feed: the scan
        // keeps at most `kept_bytes` of automata at once.
        let mut lines: Vec<String> = (0..1_024).map(|i| format!("/^[ab]{{900}}x{i}$/")).collect();
        lines.push("@@||ab.example^".to_string());
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let r = rules(&refs);
        let feeds: Vec<usize> = (0..r.len()).map(|i| usize::from(i >= 1_024)).collect();
        let limits = ScanLimits {
            // A third more than it takes (4.6 billion).
            work: 6_000_000_000,
            kept_bytes: 4 * 1024 * 1024,
            ..ScanLimits::default()
        };
        let c = cross_feed_cancellations_within(&r, &feeds, limits);
        assert!(!c.capped);
        assert!(c.cancellers.is_empty(), "{:?}", c.cancellers);
    }

    #[test]
    fn cross_feed_keys_and_patterns() {
        let r = rules(&[
            "||ads.example^",           // 0 feed 1: cancelled by 3
            "/^ads\\./",                // 1 feed 1: cancelled by 2 (pattern matches the key)
            "@@||ads.example^",         // 2 feed 2
            "@@/ads/",                  // 3 feed 2
            "|tracker.example^",        // 4 feed 1: an exact key; @@/x\.tracker/ needs a subdomain
            "@@/x\\.tracker/",          // 5 feed 2
            "@@|y.example^",            // 6 feed 2: exact exception
            "/^sub\\.y\\.example$/",    // 7 feed 1: matches only below y.example
            "||imp.example^$important", // 8 feed 1: $important beats a plain exception
            "@@/imp/",                  // 9 feed 2
            "/same-feed/",              // 10 feed 2
            "@@||same-feed.example^",   // 11 feed 2
        ]);
        let feeds = [1, 1, 2, 2, 1, 2, 2, 1, 1, 2, 2, 2];
        let c = cross_feed_cancellations(&r, &feeds);
        let has = |canceller, cancelled| c.sampled(canceller, cancelled);
        assert!(has(3, 0), "an exception pattern matching a key of another feed");
        assert!(has(2, 1), "a keyed exception whose name a block pattern matches");
        assert!(!has(5, 4), "the pattern matches no name an exact key blocks");
        assert!(!has(6, 7), "an exact exception doesn't reach sub.y.example");
        assert!(!has(9, 8), "@@ doesn't beat $important");
        assert!(
            c.cancellers
                .iter()
                .all(|x| x.sample.iter().all(|&b| feeds[x.canceller] != feeds[b])),
            "same feed"
        );
        assert!(!c.cancellers.iter().any(|x| x.sample.contains(&10)), "same feed");
        assert!(
            has(11, 1),
            "ads.same-feed.example is below the key and matches /^ads\\./"
        );
    }

    #[test]
    fn pattern_exceptions_are_those_no_key_stands_for() {
        let r = rules(&[
            "@@/^ads\\./",              // 0 an exception pattern
            "@@||ads*.example^",        // 1 a wildcard: no key
            "@@||ads.example^|",        // 2 stands for its key
            "/^ads\\./",                // 3 a block pattern
            "@@||ads.example^",         // 4 a keyed exception
            "@@||x.example^$badfilter", // 5 a $badfilter
        ]);
        let got: Vec<bool> = r.iter().map(is_pattern_exception).collect();
        assert_eq!(got, [true, true, false, false, false, false], "{r:#?}");
        let (key, flags) = keyed_equivalent_key(&r[2]).expect("||name^ stands for its key");
        assert_eq!(key, "example.ads");
        assert!(flags.intersects(Flags::ALL_SUBS));
        assert!(keyed_equivalent_key(&r[0]).is_none());
    }

    #[test]
    fn cross_feed_patterns_below_keys_are_found() {
        // Review round 1, R11: an exception pattern matching some name below a key cancels the
        // key's block there, whatever the name; and two patterns that share a name.
        let r = rules(&[
            "||example.com^",            // 0 feed 1
            "@@/^foo\\.example\\.com/",  // 1 feed 2: foo.example.com
            "||other.net^",              // 2 feed 1
            "@@/\\.org$/",               // 3 feed 2: names ending in .org only
            "/^ads\\./",                 // 4 feed 1
            "@@/^ads\\.tracker/",        // 5 feed 2: overlaps 4 (ads.tracker…)
            "/\\.de$/",                  // 6 feed 1
            "@@||x.example.com^",        // 7 feed 2: a keyed exception below a key
            "/^a\\.x\\.example\\.com$/", // 8 feed 1: a name below 7's key
        ]);
        let feeds = [1, 2, 1, 2, 1, 2, 1, 2, 1];
        let c = cross_feed_cancellations(&r, &feeds);
        let has = |canceller, cancelled| c.sampled(canceller, cancelled);
        assert!(has(1, 0), "foo.example.com is below example.com");
        assert!(has(1, 2), "foo.example.com.other.net is below other.net");
        assert!(!has(3, 0), "nothing below example.com ends in .org");
        assert!(has(5, 4), "two patterns matching ads.tracker…");
        assert!(!has(3, 6), ".org and .de never end one name");
        assert!(
            has(7, 8),
            "a block pattern matching a name below a keyed exception"
        );
    }

    #[test]
    fn a_bare_form_is_cancelled_as_it_is_written() {
        use crate::classify::{Item, Line, classify_adblock_line};
        let rule = |line: &str| match classify_adblock_line(line, false) {
            Line::Items(items) => match &items[..] {
                [Item::Rule(r)] => r.clone(),
                other => panic!("{line}: {other:?}"),
            },
            Line::Skipped => panic!("{line}"),
        };
        for prefix in ["", "@@"] {
            let line = format!(r"{prefix}(^|\.)gvgmall\.com$");
            let cancel = rule(&format!("{line}$badfilter"));
            assert!(cancels(&cancel, &rule(&line)), "{line}");
            assert_eq!(rule(&format!("{line}$badfilter # note")), cancel, "{line}");
        }
        for line in ["ad*.bigmir.net", "*.exaapi.com", "192.0.2.1", "2001:db8::1"] {
            let (block, cancel) = (rule(line), rule(&format!("{line}$badfilter")));
            // The compiler meets a rule and its `$badfilter` under one key.
            assert_eq!(
                (&cancel.key, cancel.key_kind()),
                (&block.key, block.kind),
                "{line}"
            );
            assert!(cancels(&cancel, &block), "{line}");
            assert!(!cancels(&cancel, &rule("||bigmir.net^")), "{line}");
            // With other options the text is a pattern, which only a `$badfilter` with options meets.
            let (narrow, both) = (
                rule(&format!("{line}$dnstype=A")),
                rule(&format!("{line}$dnstype=A,badfilter")),
            );
            assert!(cancels(&both, &narrow), "{line}");
            assert!(!cancels(&cancel, &narrow) && !cancels(&both, &block), "{line}");
            let stored = Rule::from_stored(
                cancel.rule_type.as_str(),
                "badfilter",
                &cancel.key,
                cancel.flags.bits(),
                &cancel.value_json(),
            );
            assert_eq!(stored, Ok(cancel));
        }
        for (line, cancel, hit) in [
            ("192.0.2.0/24", "192.0.2.0/24$badfilter", true),
            ("[2001:db8::1]", "[2001:db8::1]$badfilter", true),
            ("192.0.2.0/24", "192.0.2.0/25$badfilter", false),
            ("192.0.2.1", "192.0.2.0/24$badfilter", false),
            ("192.0.2.1", "192.0.2.1$badfilter,important", false),
            ("192.0.2.1", "||192.0.2.1^$badfilter", false),
            ("||192.0.2.1^", "192.0.2.1$badfilter", false),
            ("||[2001:db8::1]^", "[2001:db8::1]$badfilter", false),
        ] {
            assert_eq!(cancels(&rule(cancel), &rule(line)), hit, "{cancel} {line}");
        }
    }

    /// What a conditional `$badfilter` leaves of a rule keeps the rule's forms, and its suppressors
    /// count against the cap.
    #[test]
    fn a_rule_removed_for_some_queries_keeps_its_forms() {
        let r = rules(&["||f.example^", "||f.example^$badfilter,dnstype=AAAA"]);
        let eff = resolve(&r);
        let left = |cap| effective_rich(&r[0], &eff[0], &mut SuppressorCopies { made: 0, cap });
        let rich = left(2).unwrap().unwrap().unwrap();
        assert_eq!(rich.flags, Flags::B_EXACT | Flags::B_SUBS);
        assert_eq!(left(1), Err(TooManySuppressors { cap: 1 }));
    }
}
