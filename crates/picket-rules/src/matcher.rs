//! The reference matcher for one bundle (rules.md §4, §6; bundles.md §6), over parsed rules rather
//! than the compiled format. Core uses it for attribution replay, trial checks and warnings
//! (core.md §6); picket-bundle's tests use it as their oracle.
//!
//! Names are wire labels (most specific first). Keyed rules match whole labels; patterns run on
//! AdGuard's text form (rules.md §3). An address is matched as AdGuard Home matches answer
//! addresses: its Go text as a name, plus Picket's IP rules by range (IPv4-mapped IPv6 as IPv4).
//!
//! Order for one name (AdGuard Home `matchHost`):
//! 1. `$dnsrewrite` rules left after `@@…$dnsrewrite` cancellations → REWRITE (the first CNAME or
//!    rcode rewrite in bundle order answers alone, otherwise values merge; a CNAME to the name
//!    itself is ignored, as in AdGuard Home);
//! 2. the top remaining network rule by level (`@@…$important` > `$important` > `@@` > block) →
//!    BLOCK, or no result for an exception;
//! 3. host-IP mappings → their addresses;
//! 4. nothing.
//!
//! Rule order matters only where AdGuard's does (rewrites): pass rules in bundle order (feed
//! order, then line order). Rewrites and `@@…$dnsrewrite` exceptions are taken in urlfilter's
//! matched-rule order ([`crate::order`]), not list order; the compiler stores each rewrite rule's
//! [`crate::order::MatchOrder`] in `rich.json`.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};

use crate::adguard::{MatchTarget, URL_PREFIX, shortcut_present};
use crate::analysis::build_regex;
use crate::badfilter::{BadfilterEffect, resolve, resolve_by_feed};
use crate::entity::EntityExpansion;
use crate::exclusion::{
    Reach, address_text, carries, exempt_addresses, is_local_exception, lifted_patterns, same_pattern,
};
use crate::flags::{Flags, Level};
use crate::ip::{canonical_ip, go_ip_string};
use crate::modifiers::{NameSemantics, QueryCtx};
use crate::name::reverse_dotted;
use crate::order::{MatchOrder, sequence, urlfilter_order};
use crate::psl::PublicSuffixList;
use crate::rewrite::{RewriteAnswer, RewriteCandidate, apply_rewrite_exceptions_by, merge_rewrites};
use crate::rule::{Kind, PatternForm, PatternSpec, RichRule, Rule, RuleType, Suppressor};
use crate::wildcard::{indexed, shortcut_index};

/// A bundle's purpose (bundles.md §1); `warn` bundles match as `allow` bundles do (bundles.md §3:
/// "matches a key as it would a query for the key's name").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundlePurpose {
    Block,
    /// Every rule allows, `@@` or not (rules.md §4).
    Allow,
    /// A match puts the name in scope; exceptions and `$badfilter` cancel; only `dns` rules count.
    LookupScope,
}

/// The result for one name or address.
#[derive(schemars::JsonSchema, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[schemars(rename = "MatcherOutcome")]
pub enum Outcome {
    /// No rule decided.
    None,
    /// Block bundle: the winning rule is an exception (no result; the next bundle is checked).
    Exception,
    /// Block bundle: BLOCK.
    Block,
    /// Block bundle: REWRITE with these values.
    Rewrite(RewriteAnswer),
    /// Block bundle: host-IP mapping answer with these addresses (sorted).
    HostMapping(Vec<IpAddr>),
    /// Allow bundle: ALLOW.
    Allow,
    /// Scope bundle: the name is in scope.
    InScope,
}

/// How a host-IP mapping ([`Outcome::HostMapping`]) is answered at the query stage (edge.md §4
/// "Host-IP mappings"): with the mapped addresses, a rewrite, only when the profile's block
/// response is the null IP (`null_ip_response`) and the query is A with an IPv4 mapping or AAAA
/// with an IPv6 one; any other answer is a block. A response check (rules.md §5 step 5) always
/// blocks on a mapping. Core's attribution self-check classifies with this; the edge's pipeline
/// makes the same choice when it writes the answer.
pub fn host_mapping_rewrites(qtype: u16, ips: &[IpAddr], null_ip_response: bool) -> bool {
    null_ip_response
        && match qtype {
            1 => ips.iter().any(IpAddr::is_ipv4),
            28 => ips.iter().any(IpAddr::is_ipv6),
            _ => false,
        }
}

/// The step of rules.md §4 that decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Rewrite,
    Network,
    Hosts,
}

/// Why a rule that matched didn't count (role `overridden`).
#[derive(schemars::JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverriddenBy {
    /// A higher-level exception won.
    Exception,
    /// A `$badfilter` removed it.
    Badfilter,
    /// `@@…$dnsrewrite` cancelled the rewrite.
    RewriteException,
}

/// A matching rule's role.
#[derive(schemars::JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// It decided (every rewrite that shaped a merged answer, and every mapping that answered).
    Decisive,
    /// It matched and didn't decide.
    AlsoMatched,
    /// Cancelled.
    Overridden(OverriddenBy),
}

/// How a rule met the name.
#[derive(schemars::JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchHow {
    /// A key with this many labels: the name itself (`_EXACT` flags) or a parent (`_SUBS`).
    Key { labels: u8, at_name: bool },
    /// A wildcard or regex pattern on the text form.
    Pattern,
    /// An IP rule's range.
    IpRange,
}

/// One matching rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMatch {
    /// Index into the rules the matcher was built from.
    pub rule: usize,
    pub role: Role,
    /// The level its applying flags give (rules.md §4).
    pub level: Option<Level>,
    /// Ranks rules within a level for attribution (rules.md §4 "the more specific rule wins"):
    /// 1000 × urlfilter's specifier count + labels of the matched key (or prefix bits of a range).
    pub specificity: u32,
    pub how: MatchHow,
    /// For [`Role::Overridden`]: the rule that cancelled it (the deciding exception, the
    /// `$badfilter` rule, or the `@@…$dnsrewrite` rule), so attribution can name it too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<usize>,
}

/// The outcome and every matching rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchResult {
    pub outcome: Outcome,
    pub step: Option<Step>,
    /// The deciding level for a network-rule decision.
    pub level: Option<Level>,
    pub matches: Vec<RuleMatch>,
}

impl MatchResult {
    /// The decisive rules.
    pub fn decisive(&self) -> impl Iterator<Item = &RuleMatch> {
        self.matches.iter().filter(|m| m.role == Role::Decisive)
    }
}

struct PatternEntry {
    rule: usize,
    spec: PatternSpec,
    /// An exception (`@@`): admitted before every block pattern (#153 §6.7).
    allow: bool,
    /// The entry this one repeats ([`pattern_copies`]).
    copy_of: Option<usize>,
}

/// The default memory budget for compiled pattern regexes (core.md §6: patterns compiled lazily,
/// cached, 32 MB cap).
pub const REGEX_CACHE_BUDGET: usize = 32 * 1024 * 1024;

/// The share of the budget (1/n) kept for lazy-DFA caches growing past their fresh size; the
/// rest holds the resident regexes with fresh caches.
const CACHE_GROWTH_SHARE: usize = 4;

/// The part of a pattern budget that holds resident patterns ([`pattern_cost`] each): the budget
/// less the share kept for cache growth. Shared with picket-bundle, whose compiler and edge reader
/// admit patterns by the same rule (bundles.md §4, §6; review round 1, B3).
pub fn pattern_admission_limit(budget: usize) -> usize {
    budget.saturating_sub(budget / CACHE_GROWTH_SHARE)
}

/// A pattern regex's resident cost: its compiled regex's heap plus a fresh search cache. The one
/// cost model for pattern admission, here and in picket-bundle's compiler and edge reader.
pub fn regex_cost(regex: &regex_automata::meta::Regex, cache: &regex_automata::meta::Cache) -> usize {
    regex.memory_usage().saturating_add(cache.memory_usage())
}

/// What a pattern costs against a bundle's budget: a text rule from its text alone
/// ([`crate::wildcard::TextPattern::cost`]), a regex by [`regex_source_cost`]. `None` when it is too large to hold.
pub fn pattern_cost(spec: &PatternSpec) -> Option<usize> {
    match &spec.form {
        PatternForm::Text(text) => text.cost(&spec.source, spec.shortcut.as_deref()),
        PatternForm::Regex(regex) => regex_source_cost(regex),
        PatternForm::All | PatternForm::Nothing => Some(0),
    }
}

/// [`regex_cost`] of the regex `source`, building it as the reference matcher does
/// ([`crate::analysis::build_regex`]); `None` when it doesn't build (over the NFA limit).
pub fn regex_source_cost(source: &str) -> Option<usize> {
    let re = build_regex(source).ok()?;
    let cache = re.create_cache();
    Some(regex_cost(&re, &cache))
}

/// Which of a bundle's patterns its reference matcher holds, under `budget` (the resident set of
/// [`BundleMatcher`]'s regex cache, without keeping the regexes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PatternAdmission {
    /// Resident patterns, in bundle order: (rule index, [`pattern_cost`]). Of equal ones the first.
    pub resident: Vec<(usize, usize)>,
    /// The other resident ones and the first each repeats ([`pattern_copies`]), in bundle order.
    pub copies: Vec<(usize, usize)>,
    /// Patterns past the budget: they match nothing (rule indices, bundle order).
    pub over_budget: Vec<usize>,
    /// Patterns whose regex doesn't build (over the NFA limit), among those tried: they match
    /// nothing (rule indices, bundle order).
    pub too_large: Vec<usize>,
}

impl PatternAdmission {
    /// Adds the patterns of `copies` ([`pattern_copies`]), each decided as the first it repeats.
    pub fn with_copies(mut self, copies: &HashMap<usize, usize>) -> PatternAdmission {
        let resident: HashSet<usize> = self.resident.iter().map(|r| r.0).collect();
        self.copies = copies
            .iter()
            .filter(|(_, first)| resident.contains(first))
            .map(|(i, first)| (*i, *first))
            .collect();
        self.copies.sort_unstable();
        for left_out in [&mut self.over_budget, &mut self.too_large] {
            let firsts: HashSet<usize> = left_out.iter().copied().collect();
            left_out.extend(copies.iter().filter(|c| firsts.contains(c.1)).map(|c| *c.0));
            left_out.sort_unstable();
        }
        self
    }
}

/// Everything that makes a pattern the same entry of the bundle as another.
#[derive(PartialEq, Eq, Hash)]
struct PatternIdentity<'a> {
    kind: Kind,
    source: &'a str,
    /// A hostname glob's may differ from that of its regex written out.
    shortcut: Option<String>,
    matches_nothing: bool,
    flags: Flags,
    conditions: Option<RichRule>,
    /// The number of its list of suppressors; 0 for none.
    unless: usize,
}

/// The patterns among `rules` (in bundle order) that repeat an earlier one: the same text, flags and
/// conditions, those `$badfilter` rules add included (`effects`). The bundle holds such a pattern once
/// and charges it once, for the first. A pattern that a `$badfilter` rule or an exception of its own
/// feed cancels takes its place in the order too, so a copy in another feed is decided as if both
/// stood. A rewrite has an order of its own and repeats none. `by_feed` as for
/// [`pattern_admission_of`].
pub fn pattern_copies<'a>(
    purpose: BundlePurpose,
    by_feed: bool,
    rules: impl IntoIterator<Item = &'a Rule>,
    effects: &'a [BadfilterEffect],
) -> HashMap<usize, usize> {
    // The targets of one `$badfilter` rule share a list, which can be long: each is compared once.
    let mut lists: HashMap<&[Suppressor], usize> = HashMap::new();
    let mut known: HashMap<*const Suppressor, usize> = HashMap::new();
    let mut firsts: HashMap<PatternIdentity<'_>, usize> = HashMap::new();
    let mut copies = HashMap::new();
    for (i, r) in rules.into_iter().enumerate() {
        if !is_pattern(purpose, by_feed, r) || r.is_rewrite() {
            continue;
        }
        let id = PatternIdentity {
            kind: r.kind,
            source: &r.key,
            shortcut: r.shortcut(),
            matches_nothing: r.spec.matches_nothing,
            flags: r.flags.exact().union(r.flags.subs_as_exact()),
            conditions: r.rich(),
            unless: match effects.get(i) {
                Some(BadfilterEffect::Suppressed { unless, .. }) => {
                    *known.entry(unless.as_ptr()).or_insert_with(|| {
                        let next = lists.len().saturating_add(1);
                        *lists.entry(unless).or_insert(next)
                    })
                }
                _ => 0,
            },
        };
        match firsts.entry(id) {
            Entry::Occupied(first) => {
                copies.insert(i, *first.get());
            }
            Entry::Vacant(first) => {
                first.insert(i);
            }
        }
    }
    copies
}

/// The reference matcher's pattern admission for `rules` (in bundle order) under `budget`: what
/// [`BundleMatcher::patterns_over_budget`] and [`BundleMatcher::patterns_too_large`] report, plus
/// each resident pattern's cost. picket-bundle's compiler drops exactly the patterns this drops,
/// so the edge never holds a pattern core doesn't run, nor the reverse.
pub fn pattern_admission(purpose: BundlePurpose, rules: &[Rule], budget: usize) -> PatternAdmission {
    pattern_admission_of::<()>(purpose, rules, None, budget)
}

/// [`pattern_admission`]; `feeds`: of a block bundle's rules as [`BundleMatcher::by_feed`] takes
/// them, whose exceptions are not among its patterns.
pub fn pattern_admission_of<F: Copy + Eq + std::hash::Hash>(
    purpose: BundlePurpose,
    rules: &[Rule],
    feeds: Option<&[F]>,
    budget: usize,
) -> PatternAdmission {
    let effects = match feeds {
        Some(feeds) => resolve_by_feed(rules, feeds),
        None => resolve(rules),
    };
    let copies = pattern_copies(purpose, feeds.is_some(), rules, &effects);
    let patterns: Vec<PatternEntry> = rules
        .iter()
        .enumerate()
        .filter(|(i, r)| is_pattern(purpose, feeds.is_some(), r) && !copies.contains_key(i))
        .filter_map(|(i, r)| pattern_entry(i, r))
        .collect();
    let mut failed = HashSet::new();
    let (resident, over) = admit_in_order(
        &patterns,
        pattern_admission_limit(budget),
        &mut failed,
        |_, spec| pattern_cost(spec).map(|c| ((), c)),
    );
    let rule = |pi: usize| patterns.get(pi).map(|p| p.rule);
    let mut too_large: Vec<usize> = failed.into_iter().filter_map(rule).collect();
    too_large.sort_unstable();
    PatternAdmission {
        resident: resident
            .into_iter()
            .filter_map(|(pi, (), c)| rule(pi).map(|r| (r, c)))
            .collect(),
        copies: Vec::new(),
        over_budget: over.into_iter().filter_map(rule).collect(),
        too_large,
    }
    .with_copies(&copies)
}

/// True for a rule that is a pattern of the reference matcher (the filter [`BundleMatcher::new`]
/// applies). `by_feed` as for [`pattern_admission_of`]: a block carries a feed-local exception.
pub fn is_pattern(purpose: BundlePurpose, by_feed: bool, r: &Rule) -> bool {
    !r.kind.is_browser()
        && r.rule_type != RuleType::Browser
        && (purpose != BundlePurpose::LookupScope || r.rule_type == RuleType::Dns)
        && (!r.is_badfilter() || r.is_rewrite())
        && r.key_kind().is_pattern()
        && !(by_feed && is_local_exception(r))
}

/// The entry of rule `i`, one that [`is_pattern`].
fn pattern_entry(i: usize, r: &Rule) -> Option<PatternEntry> {
    r.pattern_spec().map(|spec| PatternEntry {
        rule: i,
        spec,
        allow: r.is_exception(),
        copy_of: None,
    })
}

/// The resident-set rule ([`RegexCache`]): in admission order (the exceptions in bundle order,
/// then every other pattern in bundle order, so a block pattern added to a bundle can never push
/// an exception out of it: #153 §6.7), patterns that match everything or nothing, or failed to
/// build, cost nothing and are skipped; each other one is built (`build` gives it and its cost, or
/// `None` when it doesn't build, which records it in `failed`) and kept while the total fits
/// `limit`; at the first that doesn't, it and every later pattern in that order are over the
/// budget (not built). One that repeats an earlier one is passed over. Returns the resident patterns
/// (index, built value, cost) and those over the budget, each in bundle order.
fn admit_in_order<T>(
    patterns: &[PatternEntry],
    limit: usize,
    failed: &mut HashSet<usize>,
    mut build: impl FnMut(usize, &PatternSpec) -> Option<(T, usize)>,
) -> (Vec<(usize, T, usize)>, Vec<usize>) {
    let mut resident = Vec::new();
    let mut over = Vec::new();
    let mut used = 0usize;
    let mut full = false;
    let order = patterns
        .iter()
        .enumerate()
        .filter(|(_, p)| p.allow)
        .chain(patterns.iter().enumerate().filter(|(_, p)| !p.allow));
    for (pi, p) in order {
        if !p.spec.is_charged() || p.copy_of.is_some() || failed.contains(&pi) {
            continue;
        }
        if full {
            over.push(pi);
            continue;
        }
        let Some((t, cost)) = build(pi, &p.spec) else {
            failed.insert(pi);
            continue;
        };
        if used.saturating_add(cost) > limit {
            full = true;
            over.push(pi);
            continue;
        }
        used = used.saturating_add(cost);
        resident.push((pi, t, cost));
    }
    resident.sort_by_key(|r| r.0);
    over.sort_unstable();
    (resident, over)
}

/// The growth a [`PatternRegex`]'s lazy-DFA cache may take past its fresh size before it is
/// reset, so its memory stays within [`PatternRegex::cost`].
pub const PATTERN_CACHE_GROWTH: usize = 64 * 1024;

/// One pattern regex, built as the reference matcher builds it, with its own lazy-DFA cache whose
/// growth is capped ([`PATTERN_CACHE_GROWTH`]): its memory never passes [`PatternRegex::cost`].
/// For a caller that keeps compiled patterns under one budget of its own ([`RegexProvider`]).
pub struct PatternRegex {
    regex: regex_automata::meta::Regex,
    cache: Mutex<regex_automata::meta::Cache>,
    heap: usize,
    fresh: usize,
    /// The cache's growth past `fresh` as last measured (at most [`PATTERN_CACHE_GROWTH`]).
    growth: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Debug for PatternRegex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PatternRegex")
            .field("heap", &self.heap)
            .field("fresh", &self.fresh)
            .finish()
    }
}

impl PatternRegex {
    /// Builds `source` ([`crate::analysis::build_regex`]); `None` when it doesn't build (over the
    /// NFA limit): such a pattern matches nothing.
    pub fn build(source: &str) -> Option<PatternRegex> {
        let regex = build_regex(source).ok()?;
        let cache = regex.create_cache();
        Some(PatternRegex {
            heap: regex.memory_usage(),
            fresh: cache.memory_usage(),
            cache: Mutex::new(cache),
            regex,
            growth: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// The most memory it takes: the regex's heap, a fresh cache and the growth allowed past it.
    pub fn cost(&self) -> usize {
        self.heap
            .saturating_add(self.fresh)
            .saturating_add(PATTERN_CACHE_GROWTH)
    }

    /// Its resident cost: the regex's heap and a fresh cache, [`pattern_cost`]'s measure (the one
    /// pattern admission uses). A caller keeping many under one budget charges this per regex and
    /// bounds their caches' growth ([`PatternRegex::growth`]) in a pool of its own.
    pub fn resident_cost(&self) -> usize {
        self.heap.saturating_add(self.fresh)
    }

    /// Its cache's growth past a fresh cache, as measured after the last search (at most
    /// [`PATTERN_CACHE_GROWTH`]).
    pub fn growth(&self) -> usize {
        self.growth.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Resets its cache to a fresh one (its growth goes to 0); returns the growth given back.
    pub fn reset_cache(&self) -> usize {
        let Ok(mut c) = self.cache.lock() else {
            return 0;
        };
        *c = self.regex.create_cache();
        self.growth.swap(0, std::sync::atomic::Ordering::Relaxed)
    }

    /// True when the regex matches `haystack` (searching with the earliest match, as the matcher
    /// does); a cache grown past its allowance is reset afterwards.
    pub fn is_match(&self, haystack: &str) -> bool {
        let Ok(mut c) = self.cache.lock() else {
            return self.regex.is_match(haystack);
        };
        let hit = self
            .regex
            .search_with(&mut c, &regex_automata::Input::new(haystack).earliest(true))
            .is_some();
        if c.memory_usage() > self.fresh.saturating_add(PATTERN_CACHE_GROWTH) {
            *c = self.regex.create_cache();
        }
        self.growth.store(
            c.memory_usage().saturating_sub(self.fresh),
            std::sync::atomic::Ordering::Relaxed,
        );
        hit
    }
}

/// A shared source of compiled pattern regexes: a matcher given one
/// ([`BundleMatcher::with_regex_provider`]) compiles nothing itself and asks it instead, so a
/// caller building many matchers (core's replay, core.md §6: "compiled lazily, LRU-cached …, 32 MB
/// cap") keeps every compiled pattern under one budget.
pub trait RegexProvider: Send + Sync {
    /// True when the regex built from `source` ([`crate::analysis::build_regex`]) matches
    /// `haystack`; false when it doesn't build.
    fn is_match(&self, source: &str, haystack: &str) -> bool;
}

/// One compiled regex and the lazy-DFA cache it searches with.
struct CompiledPattern {
    regex: Arc<regex_automata::meta::Regex>,
    cache: Arc<Mutex<regex_automata::meta::Cache>>,
    /// The regex's heap.
    heap: usize,
    /// A fresh cache's size.
    fresh: usize,
    /// The cache's size as last measured.
    cache_bytes: usize,
    last_use: u64,
}

impl CompiledPattern {
    fn growth(&self) -> usize {
        self.cache_bytes.saturating_sub(self.fresh)
    }
}

/// Compiled pattern regexes under a memory budget (README §2 "Bounded"; core.md §6; review
/// rounds 1–2, R7 and CC5). A fixed resident set: on first use, patterns are built in admission
/// order (exceptions first, each kind in bundle order: [`admit_in_order`]) and kept while their
/// regexes with fresh caches fit in 3/4 of the budget; at the first one that doesn't fit, it and
/// every later pattern are dropped (they match nothing, and
/// [`BundleMatcher::patterns_over_budget`] lists them so the compiler drops them from the bundle
/// with a counted `bundle_guardrail`, as for a regex over the NFA limit, rules.md §3). Stopping
/// there bounds the build work by the budget too. Resident regexes are never evicted, so a cyclic
/// scan can't make every query rebuild every pattern (an LRU over a scan misses every time). The
/// last quarter bounds the lazy-DFA caches' growth past their fresh size: past it, the least
/// recently used caches are reset (their regexes stay). The admission depends only on the
/// patterns and the budget, never on query order, so a compile and a replay agree.
#[derive(Default)]
struct RegexCache {
    budget: usize,
    admitted: bool,
    /// Resident regexes plus fresh caches, and resident text rules.
    resident: usize,
    /// Cache growth past fresh sizes.
    growth: usize,
    tick: u64,
    entries: HashMap<usize, CompiledPattern>,
    /// Patterns whose regex didn't build (over the NFA limit): they match nothing.
    failed: HashSet<usize>,
    /// Patterns past the budget, in bundle order: they match nothing.
    over_budget: Vec<usize>,
    builds: u64,
    resets: u64,
}

impl RegexCache {
    fn growth_budget(&self) -> usize {
        self.budget / CACHE_GROWTH_SHARE
    }

    /// Decides the resident set (once, or again after a budget change); see the type's docs.
    fn admit(&mut self, patterns: &[PatternEntry]) {
        if self.admitted {
            return;
        }
        self.admitted = true;
        let limit = pattern_admission_limit(self.budget);
        let mut old = std::mem::take(&mut self.entries);
        let mut builds = 0u64;
        let (resident, over) = admit_in_order(patterns, limit, &mut self.failed, |pi, spec| {
            let PatternForm::Regex(source) = &spec.form else {
                return pattern_cost(spec).map(|cost| (None, cost));
            };
            if let Some(e) = old.remove(&pi) {
                let cost = e.heap.saturating_add(e.fresh);
                return Some((Some(e), cost));
            }
            let regex = build_regex(source).ok()?;
            builds = builds.saturating_add(1);
            let cache = regex.create_cache();
            let cost = regex_cost(&regex, &cache);
            let fresh = cache.memory_usage();
            let compiled = CompiledPattern {
                heap: regex.memory_usage(),
                regex: Arc::new(regex),
                cache: Arc::new(Mutex::new(cache)),
                fresh,
                cache_bytes: fresh,
                last_use: 0,
            };
            Some((Some(compiled), cost))
        });
        self.builds = self.builds.saturating_add(builds);
        self.over_budget = over;
        let mut used = 0usize;
        for (pi, e, cost) in resident {
            used = used.saturating_add(cost);
            if let Some(e) = e {
                self.entries.insert(pi, e);
            }
        }
        self.resident = used;
        self.growth = self.entries.values().map(CompiledPattern::growth).sum();
        self.trim(usize::MAX);
    }

    /// True when text rule `pi` is resident.
    fn holds_text(&mut self, pi: usize, patterns: &[PatternEntry]) -> bool {
        self.admit(patterns);
        self.over_budget.binary_search(&pi).is_err()
    }

    /// The regex and cache for resident pattern `pi`; `None` when it isn't resident (over the
    /// NFA limit or past the budget: it matches nothing).
    fn get(
        &mut self,
        pi: usize,
        patterns: &[PatternEntry],
    ) -> Option<(
        Arc<regex_automata::meta::Regex>,
        Arc<Mutex<regex_automata::meta::Cache>>,
    )> {
        self.admit(patterns);
        self.tick = self.tick.saturating_add(1);
        let e = self.entries.get_mut(&pi)?;
        e.last_use = self.tick;
        Some((e.regex.clone(), e.cache.clone()))
    }

    /// Records a cache's size after a search and resets caches past the growth budget.
    fn measured(&mut self, pi: usize, cache_bytes: usize) {
        if let Some(e) = self.entries.get_mut(&pi) {
            self.growth = self.growth.saturating_sub(e.growth());
            e.cache_bytes = cache_bytes;
            self.growth = self.growth.saturating_add(e.growth());
        }
        self.trim(pi);
    }

    /// Resets least recently used caches that grew (`keep`'s last) until the growth fits.
    fn trim(&mut self, keep: usize) {
        while self.growth > self.growth_budget() {
            let victim = self
                .entries
                .iter()
                .filter(|(_, e)| e.growth() > 0)
                .min_by_key(|(k, e)| (**k == keep, e.last_use))
                .map(|(k, _)| *k);
            let Some(v) = victim else { break };
            let Some(e) = self.entries.get_mut(&v) else { break };
            if let Ok(mut c) = e.cache.lock() {
                *c = e.regex.create_cache();
                e.fresh = c.memory_usage();
            }
            self.growth = self.growth.saturating_sub(e.growth());
            e.cache_bytes = e.fresh;
            self.resets = self.resets.saturating_add(1);
        }
    }

    fn used(&self) -> usize {
        self.resident.saturating_add(self.growth)
    }
}

/// The regexes of a [`BundleMatcher`]: how many it built, how many were too large to, and the bytes of
/// those it keeps.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Built {
    pub regexes: usize,
    pub too_large: usize,
    pub bytes: usize,
}

/// The reference matcher over one bundle's rules.
pub struct BundleMatcher {
    purpose: BundlePurpose,
    rules: Vec<Rule>,
    effects: Vec<BadfilterEffect>,
    orders: Vec<Option<MatchOrder>>,
    /// Each rule's conditions and answer (entities expanded when a public suffix list is given).
    rich: Vec<Option<RichRule>>,
    /// Each `$badfilter` rule's own conditions.
    suppressors: Vec<Option<Suppressor>>,
    keyed: HashMap<String, Vec<usize>>,
    patterns: Vec<PatternEntry>,
    ip_rules: IpIndex,
    /// A block bundle whose feeds keep their exceptions to themselves ([`BundleMatcher::by_feed`]).
    local: Option<Local>,
    ac: Option<AhoCorasick>,
    ac_targets: Vec<Vec<usize>>,
    unshortcut: Vec<usize>,
    regexes: Mutex<RegexCache>,
    /// Compiled patterns come from here instead of `regexes` when set.
    provider: Option<Arc<dyn RegexProvider>>,
    /// Rules (indices) that match nothing here: a compile of the whole bundle left them out
    /// ([`BundleMatcher::with_rules_left_out`]).
    left_out: HashSet<usize>,
}

/// What [`BundleMatcher::by_feed`] knows of the feeds.
struct Local {
    /// Each rule's feed, numbered by first appearance.
    feeds: Vec<usize>,
    /// The exception patterns an indexed block can carry, by the reversed name they are held at.
    patterns: HashMap<String, Vec<(usize, Reach)>>,
    /// Every exception pattern, by its kind and text: it cancels a block of the same text.
    texts: HashMap<(Kind, String), Vec<usize>>,
    /// The exception patterns that spell out an address ([`address_text`]).
    addresses: HashMap<IpAddr, Vec<usize>>,
    /// Blocks past [`crate::exclusion::MAX_EXCLUSIONS`] ([`BundleMatcher::with_cuts`]).
    cuts: HashMap<usize, String>,
}

impl Local {
    /// Takes in rule `i`, the exception pattern `r`.
    fn add_pattern(&mut self, i: usize, r: &Rule) {
        for (kind, key) in lifted_patterns(r) {
            self.texts.entry((kind, key.to_string())).or_default().push(i);
        }
        if let Some(ip) = address_text(&r.key) {
            self.addresses.entry(ip).or_default().push(i);
        }
        if let Ok(Some(reach)) = Reach::of(r) {
            self.patterns
                .entry(reach.anchor().reversed())
                .or_default()
                .push((i, reach));
        }
    }
}

/// A candidate before roles.
#[derive(Clone, Copy)]
struct Cand {
    rule: usize,
    applying: Flags,
    how: MatchHow,
    depth: u32,
    /// The `$badfilter` rule that removes it for this query.
    removed: Option<usize>,
}

/// How rule conditions are evaluated.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// For this query.
    Query,
    /// For some query of any type from any client (bundles.md §3, [`BundleMatcher::match_key_any`]).
    AnyQuery,
}

impl BundleMatcher {
    /// Builds a matcher over one feed's rules, or a bundle's whose feeds act as one list. `rules`
    /// are in bundle order. Browser rules are ignored; a scope bundle keeps only `dns` rules.
    pub fn new(purpose: BundlePurpose, rules: Vec<Rule>) -> BundleMatcher {
        let effects = resolve(&rules);
        BundleMatcher::with_effects(purpose, rules, effects, None)
    }

    /// [`BundleMatcher::new`] over a block bundle's rules: `feeds[i]` is the feed of `rules[i]`,
    /// and a `$badfilter` rule or an exception cancels only rules of its own feed. Of the
    /// exceptions, those the compiled bundle can carry count ([`crate::exclusion::carries`]): a
    /// block another one would cancel in its feed alone still blocks here, as it does on an edge.
    /// [`Outcome::Exception`] says an exception cancelled a block and nothing else decided.
    pub fn by_feed<F: Copy + Eq + std::hash::Hash>(
        purpose: BundlePurpose,
        rules: Vec<Rule>,
        feeds: &[F],
    ) -> BundleMatcher {
        let effects = resolve_by_feed(&rules, feeds);
        let mut numbers: HashMap<F, usize> = HashMap::new();
        let local = Local {
            feeds: feeds
                .iter()
                .map(|f| {
                    let next = numbers.len();
                    *numbers.entry(*f).or_insert(next)
                })
                .collect(),
            patterns: HashMap::new(),
            texts: HashMap::new(),
            addresses: HashMap::new(),
            cuts: HashMap::new(),
        };
        BundleMatcher::with_effects(purpose, rules, effects, Some(local))
    }

    /// Leaves out the exceptions of block `i` whose reversed name sorts at or after `cuts[i]`
    /// ([`crate::exclusion::Restricted::cut`]); an empty cut leaves out all of them.
    pub fn with_cuts(mut self, cuts: HashMap<usize, String>) -> BundleMatcher {
        if let Some(l) = self.local.as_mut() {
            l.cuts = cuts;
        }
        self
    }

    fn with_effects(
        purpose: BundlePurpose,
        rules: Vec<Rule>,
        effects: Vec<BadfilterEffect>,
        mut local: Option<Local>,
    ) -> BundleMatcher {
        let orders = urlfilter_order(&rules);
        let rich: Vec<Option<RichRule>> = rules.iter().map(Rule::rich).collect();
        let suppressors: Vec<Option<Suppressor>> = rules
            .iter()
            .map(|r| r.is_badfilter().then(|| Suppressor::of(r)))
            .collect();
        let mut keyed: HashMap<String, Vec<usize>> = HashMap::new();
        let mut patterns: Vec<PatternEntry> = Vec::new();
        let copies = pattern_copies(purpose, local.is_some(), &rules, &effects);
        // Each pattern's entry, by its rule.
        let mut entry_of: HashMap<usize, usize> = HashMap::new();
        let mut ip_rules = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            if r.kind.is_browser() || r.rule_type == RuleType::Browser {
                continue;
            }
            if purpose == BundlePurpose::LookupScope && r.rule_type != RuleType::Dns {
                continue;
            }
            // A `$badfilter` rule takes part only as a rewrite (AdGuard).
            if r.is_badfilter() && !r.is_rewrite() {
                continue;
            }
            match r.key_kind() {
                Kind::Name | Kind::HostMapping => keyed.entry(r.key.clone()).or_default().push(i),
                Kind::IpLiteral => {
                    keyed.entry(reverse_dotted(&r.key)).or_default().push(i);
                    ip_rules.push(i);
                }
                Kind::IpRange => ip_rules.push(i),
                Kind::Pattern | Kind::Regex => {
                    // A feed-local exception takes no place among the patterns: a block carries it.
                    if let Some(l) = local.as_mut()
                        && is_local_exception(r)
                    {
                        l.add_pattern(i, r);
                        continue;
                    }
                    // The same filter as `pattern_admission`, so both see one pattern list.
                    if let Some(mut p) = pattern_entry(i, r) {
                        p.copy_of = copies.get(&i).and_then(|first| entry_of.get(first)).copied();
                        entry_of.insert(i, patterns.len());
                        patterns.push(p);
                    }
                }
                _ => {}
            }
        }
        let mut by_shortcut: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
        let mut unshortcut = Vec::new();
        for (pi, p) in patterns.iter().enumerate() {
            match &p.spec.shortcut {
                Some(s) => by_shortcut.entry(indexed(s)).or_default().push(pi),
                None => unshortcut.push(pi),
            }
        }
        let (shortcuts, ac_targets): (Vec<&[u8]>, Vec<Vec<usize>>) = by_shortcut.into_iter().unzip();
        let ac = if shortcuts.is_empty() {
            None
        } else {
            shortcut_index(&shortcuts, usize::MAX)
        };
        // Without an automaton (build failure), every pattern is checked directly.
        if ac.is_none() {
            unshortcut = (0..patterns.len()).collect();
        }
        let ip_rules = IpIndex::new(&rules, ip_rules);
        BundleMatcher {
            purpose,
            rules,
            effects,
            orders,
            rich,
            suppressors,
            keyed,
            patterns,
            ip_rules,
            local,
            ac,
            ac_targets,
            unshortcut,
            regexes: Mutex::new(RegexCache {
                budget: REGEX_CACHE_BUDGET,
                ..RegexCache::default()
            }),
            provider: None,
            left_out: HashSet::new(),
        }
    }

    /// Takes compiled patterns from `provider` instead of compiling its own: every pattern whose
    /// regex builds matches as its regex says (no resident set of its own, so
    /// [`BundleMatcher::patterns_over_budget`] and [`BundleMatcher::patterns_too_large`] report
    /// nothing, and [`BundleMatcher::regex_cache_stats`] stays at zero). The provider owns the
    /// memory budget.
    pub fn with_regex_provider(mut self, provider: Arc<dyn RegexProvider>) -> BundleMatcher {
        self.provider = Some(provider);
        self
    }

    /// Makes `rules` (indices into this matcher's rules) match nothing, as the rules a compile
    /// leaves out do: patterns past the budget or over the NFA limit, and rules whose `$denyallow`
    /// entities don't fit the bundle ([`crate::entity::EntityExpander`]). Which ones depends on the
    /// whole bundle, and a matcher may hold part of it. A `$badfilter` rule among them still
    /// cancels what it names.
    pub fn with_rules_left_out(mut self, rules: impl IntoIterator<Item = usize>) -> BundleMatcher {
        self.left_out.extend(rules);
        self
    }

    /// Takes the order of its `$dnsrewrite` rules (by index) from `orders`, stored when the whole
    /// bundle was compiled: filing this matcher's rules alone gives another when it holds part of a
    /// bundle ([`crate::order`]).
    pub fn with_rewrite_orders(mut self, orders: &HashMap<usize, MatchOrder>) -> BundleMatcher {
        self.orders = (0..self.rules.len()).map(|i| orders.get(&i).copied()).collect();
        self
    }

    /// True when the order of the `$dnsrewrite` rules among `rules` (indices) can change what they
    /// answer: two of them answer alone, or two are exceptions, of which one can cancel the other
    /// first. Rewrites that give records merge, and give way to one that answers alone; a single
    /// exception cancels the same ones wherever it comes.
    pub fn rewrite_order_matters(&self, rules: impl IntoIterator<Item = usize>) -> bool {
        if self.purpose == BundlePurpose::Allow {
            return false;
        }
        let (mut alone, mut exceptions) = (0usize, 0usize);
        for i in rules {
            let removed = matches!(self.effects.get(i), Some(BadfilterEffect::Removed { .. }));
            let Some(r) = self
                .rules
                .get(i)
                .filter(|_| !removed && !self.left_out.contains(&i))
            else {
                continue;
            };
            match &r.spec.dnsrewrite {
                Some(_) if r.is_exception() => exceptions = exceptions.saturating_add(1),
                Some(rw) if rw.answers_alone() => alone = alone.saturating_add(1),
                _ => {}
            }
        }
        alone > 1 || exceptions > 1
    }

    /// Sets the memory budget for compiled pattern regexes (default [`REGEX_CACHE_BUDGET`]); the
    /// resident set is decided again on next use.
    pub fn with_regex_budget(self, bytes: usize) -> BundleMatcher {
        if let Ok(mut c) = self.regexes.lock() {
            c.budget = bytes;
            c.admitted = false;
        }
        self
    }

    /// The rules (indices into the matcher's rules, in bundle order) whose pattern doesn't fit in
    /// the regex memory budget: they match nothing here. The compiler drops them from the bundle
    /// and raises a counted `bundle_guardrail` (rules.md §3 "regex too large", bundles.md §2), so
    /// the edge never has a pattern core doesn't run. Deterministic: bundle order and sizes only.
    pub fn patterns_over_budget(&self) -> Vec<usize> {
        self.dropped(|c| c.over_budget.clone())
    }

    /// The rules whose regex is over the NFA limit ([`crate::analysis::NFA_SIZE_LIMIT`]) among
    /// those built (patterns past the budget aren't built): they match nothing either.
    pub fn patterns_too_large(&self) -> Vec<usize> {
        self.dropped(|c| c.failed.iter().copied().collect())
    }

    fn dropped(&self, f: impl Fn(&RegexCache) -> Vec<usize>) -> Vec<usize> {
        if self.provider.is_some() {
            return Vec::new();
        }
        let Ok(mut c) = self.regexes.lock() else {
            return Vec::new();
        };
        c.admit(&self.patterns);
        let dropped: HashSet<usize> = f(&c).into_iter().collect();
        self.patterns
            .iter()
            .enumerate()
            .filter(|(pi, p)| dropped.contains(&p.copy_of.unwrap_or(*pi)))
            .map(|(_, p)| p.rule)
            .collect()
    }

    /// The compiled regexes' memory now (regex heaps plus lazy-DFA caches, at most the budget
    /// once caches are trimmed), and how many regexes have been built so far.
    pub fn regex_cache_stats(&self) -> (usize, u64) {
        self.regexes
            .lock()
            .map(|c| (c.used(), c.builds))
            .unwrap_or((0, 0))
    }

    /// Gives the matcher the public suffix list, so `$denyallow` entities (`tracker.*`) decide as
    /// in urlfilter ([`crate::entity`]); each entity is expanded once, as the compiler expands it
    /// for the edge, and shared by every rule naming it; those already left out
    /// ([`BundleMatcher::with_rules_left_out`]) don't need theirs. Without it a block or rewrite rule naming
    /// an entity doesn't apply. Core passes its bundled list.
    pub fn with_public_suffix_list(mut self, list: &PublicSuffixList) -> BundleMatcher {
        let mut cache: HashMap<String, EntityExpansion> = HashMap::new();
        let mut expand = |ents: &mut Vec<EntityExpansion>| {
            for e in ents.iter_mut() {
                let x = cache
                    .entry(e.prefix.clone())
                    .or_insert_with(|| EntityExpansion::expand(&e.prefix, list));
                *e = x.clone();
            }
        };
        for (i, r) in self.rich.iter_mut().enumerate() {
            // One left out matches nothing, and there may be any number of them.
            if let Some(r) = r.as_mut().filter(|_| !self.left_out.contains(&i)) {
                expand(&mut r.denyallow_entities);
            }
        }
        for s in self.suppressors.iter_mut().flatten() {
            expand(&mut s.denyallow_entities);
        }
        self
    }

    /// The rules naming a `$denyallow` entity that isn't expanded (no public suffix list given):
    /// a block or rewrite among them doesn't apply rather than block every name (fail safe,
    /// review round 2, CC4).
    #[cfg(test)]
    pub fn rules_with_unexpanded_entities(&self) -> Vec<usize> {
        let own = self
            .rich
            .iter()
            .enumerate()
            .filter(|(_, r)| r.as_ref().is_some_and(RichRule::has_unexpanded_entity))
            .map(|(i, _)| i);
        let suppressors = self
            .suppressors
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.as_ref()
                    .is_some_and(|s| s.denyallow_entities.iter().any(|e| !e.is_expanded()))
            })
            .map(|(i, _)| i);
        let mut v: Vec<usize> = own.chain(suppressors).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// The rules the matcher was built from.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Matches a query or response-target name given as wire labels, most specific first.
    pub fn match_name(&self, labels: &[&[u8]], ctx: &QueryCtx<'_>) -> MatchResult {
        self.match_labels(labels, ctx, Mode::Query)
    }

    fn match_labels(&self, labels: &[&[u8]], ctx: &QueryCtx<'_>, mode: Mode) -> MatchResult {
        // The root: urlfilter's DNS engine matches nothing for an empty hostname.
        if labels.is_empty() {
            return MatchResult {
                outcome: Outcome::None,
                step: None,
                level: None,
                matches: Vec::new(),
            };
        }
        let text = picket_api::names::adguard_text(labels.iter().copied());
        let mut cands = Vec::new();
        self.keyed_cands(labels, &text, &mut cands);
        self.pattern_cands(&text, &mut cands);
        self.decide(labels, &text, cands, ctx, mode)
    }

    /// Matches ordinary dotted text (convenience for names without `.` bytes in labels).
    pub fn match_dotted(&self, name: &str, ctx: &QueryCtx<'_>) -> MatchResult {
        let owned = crate::name::OwnedName::from_dotted(name);
        self.match_name(&owned.as_labels(), ctx)
    }

    /// Matches a compiled key's name, as a warn or allow bundle checks a block-bundle key
    /// (bundles.md §3: "as it would a query for the key's name").
    pub fn match_key(&self, name: &crate::name::RuleName, ctx: &QueryCtx<'_>) -> MatchResult {
        let labels: Vec<&[u8]> = name.labels().map(str::as_bytes).collect();
        self.match_name(&labels, ctx)
    }

    /// Matches a compiled key's name as some query for it would, of any type and from any client
    /// (bundles.md §3), the check warn and allow bundles make where no single query is meant:
    /// `$dnstype`, `$client` and `$ctag` are taken as met, so a rule limited by them still counts;
    /// an exception limited by them doesn't cancel (in a block or scope bundle), nor does a
    /// `$badfilter` limited by `$dnstype`. `$denyallow` depends only on the name and is exact.
    pub fn match_key_any(&self, name: &crate::name::RuleName) -> MatchResult {
        let labels: Vec<&[u8]> = name.labels().map(str::as_bytes).collect();
        self.match_labels(&labels, &QueryCtx::default(), Mode::AnyQuery)
    }

    /// Matches an address (an answer IP or HTTPS/SVCB hint, rules.md §6): IP rules by range, plus
    /// every rule that matches its Go text as AdGuard matches it.
    pub fn match_ip(&self, ip: IpAddr, ctx: &QueryCtx<'_>) -> MatchResult {
        as_ip_text(ip, |ip, text, labels| {
            self.decide(labels, text, self.ip_cands(ip, text, labels), ctx, Mode::Query)
        })
    }

    /// The rules among a name's candidates whose `$client` address condition could decide this
    /// query while its address is unknown (`ctx.client_ip` is `None`): each applies to the query
    /// apart from that condition, which some address could change
    /// ([`crate::modifiers::ClientCond::depends_on_unknown_address`]). In rule order; empty with an
    /// address. Conservative: such a rule can still leave the outcome the same at every address.
    pub fn address_dependent_name(&self, labels: &[&[u8]], ctx: &QueryCtx<'_>) -> Vec<usize> {
        if ctx.client_ip.is_some() || labels.is_empty() {
            return Vec::new();
        }
        let text = picket_api::names::adguard_text(labels.iter().copied());
        let mut cands = Vec::new();
        self.keyed_cands(labels, &text, &mut cands);
        self.pattern_cands(&text, &mut cands);
        self.address_dependent(labels, &text, &cands, ctx)
    }

    /// [`BundleMatcher::address_dependent_name`] for an address, with [`BundleMatcher::match_ip`]'s
    /// candidates.
    pub fn address_dependent_ip(&self, ip: IpAddr, ctx: &QueryCtx<'_>) -> Vec<usize> {
        if ctx.client_ip.is_some() {
            return Vec::new();
        }
        as_ip_text(ip, |ip, text, labels| {
            self.address_dependent(labels, text, &self.ip_cands(ip, text, labels), ctx)
        })
    }

    fn address_dependent(
        &self,
        labels: &[&[u8]],
        text: &str,
        cands: &[Cand],
        ctx: &QueryCtx<'_>,
    ) -> Vec<usize> {
        let mut out: Vec<usize> = cands
            .iter()
            .filter(|c| !self.left_out.contains(&c.rule))
            .filter(|c| {
                let Some(Some(rich)) = self.rich.get(c.rule) else {
                    return false;
                };
                let sem = semantics(c.how);
                rich.client
                    .as_ref()
                    .is_some_and(|client| client.depends_on_unknown_address(ctx))
                    && rich.conditions_match_any_client(labels, text, ctx, sem)
                    && self
                        .removed_by(c.rule, labels, text, ctx, sem, Mode::Query)
                        .is_none()
            })
            .map(|c| c.rule)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// An address's candidates: IP rules by range, then keys and patterns over its text.
    fn ip_cands(&self, ip: IpAddr, text: &str, labels: &[&[u8]]) -> Vec<Cand> {
        let mut cands = Vec::new();
        let mut covering: Vec<(usize, crate::ip::IpRange)> = self
            .ip_rules
            .overlapping_entries(&crate::ip::IpRange::single(ip))
            .collect();
        covering.sort_unstable_by_key(|&(i, _)| i);
        for (i, range) in covering {
            let Some(r) = self.rules.get(i) else { continue };
            let applying = r.flags.exact().union(r.flags.subs_as_exact());
            let depth = u32::from(range.prefix_len().unwrap_or(0));
            cands.push(Cand {
                rule: i,
                applying,
                how: MatchHow::IpRange,
                depth,
                removed: None,
            });
        }
        let mut keyed = Vec::new();
        self.keyed_cands(labels, text, &mut keyed);
        for c in keyed {
            if !cands.iter().any(|x| x.rule == c.rule) {
                cands.push(c);
            }
        }
        let exempt = self.local.as_ref().and_then(|l| l.addresses.get(&ip));
        self.push_patterns(exempt, &mut cands);
        self.pattern_cands(text, &mut cands);
        cands
    }

    /// Adds these exception patterns, found by their text.
    fn push_patterns(&self, rules: Option<&Vec<usize>>, out: &mut Vec<Cand>) {
        for &rule in rules.into_iter().flatten() {
            let Some(r) = self.rules.get(rule) else { continue };
            out.push(Cand {
                rule,
                applying: r.flags.exact().union(r.flags.subs_as_exact()),
                how: MatchHow::Pattern,
                depth: 0,
                removed: None,
            });
        }
    }

    fn keyed_cands(&self, labels: &[&[u8]], text: &str, out: &mut Vec<Cand>) {
        let local = self.local.as_ref().map(|l| &l.patterns);
        if labels.is_empty() || self.keyed.is_empty() && local.is_none_or(HashMap::is_empty) {
            return;
        }
        // Suffixes that include a label holding a `.` byte match no key (rules.md §3).
        let first_ok = labels
            .iter()
            .rposition(|l| l.contains(&b'.'))
            .map_or(0, |j| j.saturating_add(1));
        let n = labels.len();
        let mut key = String::new();
        for start in first_ok..n {
            key.clear();
            for (k, l) in labels.get(start..).unwrap_or(&[]).iter().rev().enumerate() {
                if k > 0 {
                    key.push('.');
                }
                for &b in l.iter() {
                    key.push(char::from(b.to_ascii_lowercase()));
                }
            }
            // A feed-local exception pattern counts where a key can carry it.
            for (i, reach) in local.and_then(|l| l.get(&key)).into_iter().flatten() {
                if let Some(r) = self.rules.get(*i).filter(|_| reach.covers(labels, text)) {
                    out.push(Cand {
                        rule: *i,
                        applying: r.flags.exact().union(r.flags.subs_as_exact()),
                        how: MatchHow::Pattern,
                        depth: 0,
                        removed: None,
                    });
                }
            }
            let Some(ids) = self.keyed.get(&key) else { continue };
            let at_name = start == 0;
            let depth = u32::try_from(n.saturating_sub(start)).unwrap_or(u32::MAX);
            for &i in ids {
                let Some(r) = self.rules.get(i) else { continue };
                let applying = r.flags.applying(at_name);
                if applying.is_empty() {
                    continue;
                }
                let how = MatchHow::Key {
                    labels: u8::try_from(depth).unwrap_or(u8::MAX),
                    at_name,
                };
                out.push(Cand {
                    rule: i,
                    applying,
                    how,
                    depth,
                    removed: None,
                });
            }
        }
    }

    /// The patterns that may match `text`, by what the index tells of its `url`: the start of their
    /// shortcuts, for those that have one.
    fn indexed_patterns(&self, url: &str) -> Vec<usize> {
        let mut todo: HashSet<usize> = self.unshortcut.iter().copied().collect();
        if let Some(ac) = &self.ac {
            // One can occur many times, and have many patterns.
            let found: HashSet<usize> = ac
                .find_overlapping_iter(url)
                .map(|m| m.pattern().as_usize())
                .collect();
            let targets = found.into_iter().filter_map(|m| self.ac_targets.get(m));
            todo.extend(targets.flatten());
        }
        let mut todo: Vec<usize> = todo.into_iter().collect();
        todo.sort_unstable();
        todo
    }

    /// The rules whose patterns a match of the name or address `text` looks at.
    pub(crate) fn looked_at(&self, text: &str) -> impl Iterator<Item = usize> + '_ {
        let patterns = self.indexed_patterns(&format!("{URL_PREFIX}{text}"));
        patterns
            .into_iter()
            .filter_map(|pi| self.patterns.get(pi).map(|p| p.rule))
    }

    /// What its regexes took to build.
    pub(crate) fn built(&self) -> Built {
        let Ok(mut c) = self.regexes.lock() else {
            return Built::default();
        };
        c.admit(&self.patterns);
        let bytes = c.entries.values().map(|e| e.heap.saturating_add(e.fresh));
        let is_regex = |pi: &&usize| {
            let form = self.patterns.get(**pi).map(|p| &p.spec.form);
            matches!(form, Some(PatternForm::Regex(_)))
        };
        Built {
            regexes: usize::try_from(c.builds).unwrap_or(usize::MAX),
            too_large: c.failed.iter().filter(|pi| is_regex(pi)).count(),
            bytes: bytes.fold(0, usize::saturating_add),
        }
    }

    fn pattern_cands(&self, text: &str, out: &mut Vec<Cand>) {
        if self.patterns.is_empty() {
            return;
        }
        let mut url = String::with_capacity(URL_PREFIX.len().saturating_add(text.len()));
        url.push_str(URL_PREFIX);
        url.push_str(text);
        for pi in self.indexed_patterns(&url) {
            let Some(p) = self.patterns.get(pi) else { continue };
            if !shortcut_present(p.spec.shortcut.as_deref(), text) || self.left_out.contains(&p.rule) {
                continue;
            }
            // Equal patterns share one regex.
            let held = p.copy_of.unwrap_or(pi);
            let hay = match p.spec.target {
                MatchTarget::Host => text,
                MatchTarget::HttpHost => url.as_str(),
            };
            let source = match &p.spec.form {
                PatternForm::Text(t) => Err(t.is_match(hay.as_bytes())
                    && (self.provider.is_some()
                        || self
                            .regexes
                            .lock()
                            .is_ok_and(|mut c| c.holds_text(held, &self.patterns)))),
                PatternForm::Regex(source) => Ok(source),
                PatternForm::All => Err(true),
                PatternForm::Nothing => Err(false),
            };
            let hit = if let Err(hit) = source {
                hit
            } else if let (Some(provider), Ok(source)) = (&self.provider, source) {
                provider.is_match(source, hay)
            } else {
                let compiled = match self.regexes.lock() {
                    Ok(mut c) => c.get(held, &self.patterns),
                    Err(_) => None,
                };
                match compiled {
                    Some((re, cache)) => {
                        let (hit, bytes) = match cache.lock() {
                            Ok(mut c) => {
                                let hit = re
                                    .search_with(&mut c, &regex_automata::Input::new(hay).earliest(true))
                                    .is_some();
                                (hit, c.memory_usage())
                            }
                            Err(_) => (re.is_match(hay), 0),
                        };
                        if let Ok(mut c) = self.regexes.lock() {
                            c.measured(held, bytes);
                        }
                        hit
                    }
                    None => false,
                }
            };
            if hit {
                let Some(r) = self.rules.get(p.rule) else { continue };
                if let Some(l) = &self.local {
                    self.push_patterns(l.texts.get(&(r.kind, r.key.clone())), out);
                }
                let applying = r.flags.exact().union(r.flags.subs_as_exact());
                out.push(Cand {
                    rule: p.rule,
                    applying,
                    how: MatchHow::Pattern,
                    depth: 0,
                    removed: None,
                });
            }
        }
    }

    /// The `$badfilter` rule (if any) that removes `rule` for this query.
    fn removed_by(
        &self,
        rule: usize,
        labels: &[&[u8]],
        text: &str,
        ctx: &QueryCtx<'_>,
        sem: NameSemantics,
        mode: Mode,
    ) -> Option<usize> {
        let by = match self.effects.get(rule) {
            Some(BadfilterEffect::Removed { by } | BadfilterEffect::Suppressed { by, .. }) => by,
            _ => return None,
        };
        by.iter().copied().find(|&b| {
            let Some(Some(s)) = self.suppressors.get(b) else {
                return false;
            };
            match mode {
                Mode::Query => s.suppresses(labels, text, ctx, sem),
                // Some query of another type keeps the rule: only a context-free one removes it.
                Mode::AnyQuery => s.dnstype.is_none() && s.suppresses(labels, text, ctx, sem),
            }
        })
    }

    fn decide(
        &self,
        labels: &[&[u8]],
        text: &str,
        cands: Vec<Cand>,
        ctx: &QueryCtx<'_>,
        mode: Mode,
    ) -> MatchResult {
        // Conditions, then `$badfilter`.
        let mut live: Vec<Cand> = Vec::new();
        for mut c in cands {
            let Some(r) = self
                .rules
                .get(c.rule)
                .filter(|_| !self.left_out.contains(&c.rule))
            else {
                continue;
            };
            let sem = semantics(c.how);
            if let Some(Some(rich)) = self.rich.get(c.rule) {
                let ok = match mode {
                    Mode::Query => rich.conditions_match(labels, text, ctx, sem),
                    Mode::AnyQuery => {
                        let cancels_only_some = rich.depends_on_query()
                            && r.is_exception()
                            && self.purpose != BundlePurpose::Allow;
                        !cancels_only_some && rich.conditions_match_any_query(labels, text, sem)
                    }
                };
                if !ok {
                    continue;
                }
            }
            c.removed = self.removed_by(c.rule, labels, text, ctx, sem, mode);
            live.push(c);
        }
        live.sort_by_key(|c| c.rule);
        live.dedup_by_key(|c| c.rule);
        let rules = &self.rules;
        let spec_of = |c: &Cand| -> u32 {
            let n = rules.get(c.rule).map_or(0, |r| r.spec.specifier_count(r.flags));
            n.saturating_mul(1000).saturating_add(c.depth)
        };
        let rank_of = |c: &Cand| -> (u8, u32) {
            let host = rules
                .get(c.rule)
                .is_some_and(|r| (r.kind == Kind::Name && r.spec.pattern.is_none()) || r.spec.host_rule);
            (u8::from(host), spec_of(c))
        };
        let mk_by = |c: &Cand, role: Role, by: Option<usize>| RuleMatch {
            rule: c.rule,
            role,
            level: c.applying.top_level(),
            specificity: spec_of(c),
            how: c.how,
            by,
        };
        let mk = |c: &Cand, role: Role| mk_by(c, role, None);
        let mut matches: Vec<RuleMatch> = live
            .iter()
            .filter(|c| c.removed.is_some())
            .map(|c| mk_by(c, Role::Overridden(OverriddenBy::Badfilter), c.removed))
            .collect();
        let mut active: Vec<Cand> = live.into_iter().filter(|c| c.removed.is_none()).collect();
        // The exception that decides when nothing else does.
        let mut exempted: Option<Cand> = None;
        if let Some(local) = &self.local {
            let (exceptions, others): (Vec<Cand>, Vec<Cand>) = active.into_iter().partition(|c| {
                rules
                    .get(c.rule)
                    .is_some_and(|r| r.is_exception() && !r.is_rewrite())
            });
            active = Vec::with_capacity(others.len());
            for b in others {
                let by = exceptions
                    .iter()
                    .filter(|e| self.exempts(local, e, &b, labels, text))
                    .collect::<Vec<_>>();
                match best_of_refs(&by, &rank_of) {
                    None => active.push(b),
                    Some(e) => {
                        matches.push(mk_by(&b, Role::Overridden(OverriddenBy::Exception), Some(e.rule)));
                        let best = exempted.as_ref().into_iter().chain([e]).collect::<Vec<_>>();
                        exempted = best_of_refs(&best, &rank_of).copied();
                    }
                }
            }
            matches.extend(exceptions.iter().map(|e| mk(e, Role::AlsoMatched)));
        }
        let is_rewrite = |c: &Cand| rules.get(c.rule).is_some_and(Rule::is_rewrite);
        let is_mapping = |c: &Cand| rules.get(c.rule).is_some_and(Rule::is_mapping);

        if self.purpose == BundlePurpose::Allow {
            if active.is_empty() {
                return MatchResult {
                    outcome: Outcome::None,
                    step: None,
                    level: None,
                    matches,
                };
            }
            let best = best_of(&active, &rank_of);
            for c in &active {
                matches.push(mk(
                    c,
                    if Some(c.rule) == best.map(|b| b.rule) {
                        Role::Decisive
                    } else {
                        Role::AlsoMatched
                    },
                ));
            }
            return MatchResult {
                outcome: Outcome::Allow,
                step: Some(Step::Network),
                level: best.and_then(|b| b.applying.top_level()),
                matches,
            };
        }

        // 1. Rewrites, in urlfilter's matched-rule order (a rule once per listing).
        let rw_matched: Vec<&Cand> = active.iter().filter(|c| is_rewrite(c)).collect();
        let orders: Vec<MatchOrder> = rw_matched
            .iter()
            .map(|c| {
                self.orders.get(c.rule).copied().flatten().unwrap_or(MatchOrder {
                    gram: None,
                    seq: u32::try_from(c.rule).unwrap_or(u32::MAX),
                })
            })
            .collect();
        let rw: Vec<&Cand> = sequence(text, &orders)
            .into_iter()
            .filter_map(|k| rw_matched.get(k).copied())
            .collect();
        let mut handled: HashSet<usize> = HashSet::new();
        if !rw.is_empty() {
            let cands: Vec<RewriteCandidate<'_>> = rw
                .iter()
                .filter_map(|c| {
                    let r = rules.get(c.rule)?;
                    Some(RewriteCandidate {
                        rewrite: r.spec.dnsrewrite.as_ref()?,
                        important: r.is_important(),
                        exception: r.is_exception(),
                    })
                })
                .collect();
            let (left, removed) = apply_rewrite_exceptions_by(&cands);
            // A rule listed twice can be removed once and still answer or, an exception, be applied.
            let removed_at: HashSet<usize> = removed.iter().map(|r| r.0).collect();
            let effective: HashSet<usize> = rw
                .iter()
                .enumerate()
                .filter(|(i, _)| !removed_at.contains(i))
                .map(|(_, c)| c.rule)
                .collect();
            for &(ri, by) in &removed {
                if let Some(c) = rw.get(ri) {
                    if effective.contains(&c.rule) || !handled.insert(c.rule) {
                        continue;
                    }
                    let by = rw.get(by).map(|e| e.rule);
                    matches.push(mk_by(c, Role::Overridden(OverriddenBy::RewriteException), by));
                }
            }
            let left_rw: Vec<&crate::rewrite::DnsRewrite> = left
                .iter()
                .filter_map(|&i| cands.get(i).map(|c| c.rewrite))
                .collect();
            if let Some((answer, used)) = merge_rewrites(&left_rw) {
                let self_cname = matches!(&answer, RewriteAnswer::Cname(c) if c.as_str() == text);
                if !self_cname {
                    let used_rules: HashSet<usize> = used
                        .iter()
                        .filter_map(|&u| left.get(u))
                        .filter_map(|&i| rw.get(i))
                        .map(|c| c.rule)
                        .collect();
                    for c in &active {
                        if handled.contains(&c.rule) {
                            continue;
                        }
                        matches.push(mk(
                            c,
                            if used_rules.contains(&c.rule) {
                                Role::Decisive
                            } else {
                                Role::AlsoMatched
                            },
                        ));
                    }
                    return MatchResult {
                        outcome: self.finish(Outcome::Rewrite(answer)),
                        step: Some(Step::Rewrite),
                        level: None,
                        matches,
                    };
                }
            }
        }

        // 2. Network rules (host rules fold in as level-4 blocks; they rank last within it).
        let basic: Vec<&Cand> = active
            .iter()
            .filter(|c| !is_rewrite(c) && !is_mapping(c))
            .collect();
        if let Some(best) = best_of_refs(&basic, &rank_of) {
            let level = best.applying.top_level();
            let exception = level.is_some_and(Level::is_allow);
            for c in &active {
                if handled.contains(&c.rule) {
                    continue;
                }
                let role = if c.rule == best.rule {
                    Role::Decisive
                } else if exception
                    && (is_mapping(c)
                        || is_rewrite(c)
                        || c.applying
                            .top_level()
                            .zip(level)
                            .is_some_and(|(cl, bl)| cl > bl && !cl.is_allow()))
                {
                    if is_rewrite(c) {
                        Role::AlsoMatched
                    } else {
                        Role::Overridden(OverriddenBy::Exception)
                    }
                } else {
                    Role::AlsoMatched
                };
                let by = matches!(role, Role::Overridden(_)).then_some(best.rule);
                matches.push(mk_by(c, role, by));
            }
            let outcome = if exception {
                Outcome::Exception
            } else {
                Outcome::Block
            };
            return MatchResult {
                outcome: self.finish(outcome),
                step: Some(Step::Network),
                level,
                matches,
            };
        }

        // 3. Host-IP mappings.
        let maps: Vec<&Cand> = active.iter().filter(|c| is_mapping(c)).collect();
        for c in &active {
            if handled.contains(&c.rule) {
                continue;
            }
            matches.push(mk(
                c,
                if is_mapping(c) {
                    Role::Decisive
                } else {
                    Role::AlsoMatched
                },
            ));
        }
        if !maps.is_empty() {
            let mut ips: Vec<IpAddr> = maps
                .iter()
                .filter_map(|c| rules.get(c.rule))
                .filter_map(|r| r.spec.hosts_ip)
                .collect();
            ips.sort();
            ips.dedup();
            return MatchResult {
                outcome: self.finish(Outcome::HostMapping(ips)),
                step: Some(Step::Hosts),
                level: Some(Level::Block),
                matches,
            };
        }
        if let Some(e) = exempted {
            for m in matches.iter_mut().filter(|m| m.rule == e.rule) {
                m.role = Role::Decisive;
            }
            return MatchResult {
                outcome: Outcome::Exception,
                step: Some(Step::Network),
                level: e.applying.top_level(),
                matches,
            };
        }
        MatchResult {
            outcome: Outcome::None,
            step: None,
            level: None,
            matches,
        }
    }

    /// True when exception `e` cancels `b`, a rule of the same feed that met this value. An exception
    /// pattern can have met it by its text alone, which counts for a block of that text only.
    fn exempts(&self, local: &Local, e: &Cand, b: &Cand, labels: &[&[u8]], text: &str) -> bool {
        let (Some(er), Some(br)) = (self.rules.get(e.rule), self.rules.get(b.rule)) else {
            return false;
        };
        local
            .feeds
            .get(e.rule)
            .is_some_and(|f| local.feeds.get(b.rule) == Some(f))
            && !br.is_rewrite()
            && self.effects.get(e.rule) == Some(&BadfilterEffect::Kept)
            && carries(er, br, b.how == MatchHow::IpRange)
            && if b.how == MatchHow::IpRange {
                let ip = text.parse::<IpAddr>().ok();
                exempt_addresses(er).zip(ip).is_some_and(|(r, ip)| r.contains(ip))
            } else {
                same_pattern(er, br)
                    || Reach::of(er)
                        .ok()
                        .flatten()
                        .is_some_and(|r| r.covers(labels, text))
            }
            && local.cuts.get(&b.rule).is_none_or(|cut| {
                // An address range is cut by every exception there is.
                !cut.is_empty()
                    && (b.how == MatchHow::IpRange
                        || Reach::of(er)
                            .ok()
                            .flatten()
                            .is_some_and(|r| r.anchor().reversed() < *cut))
            })
    }

    /// Maps a block-bundle outcome to a scope bundle's.
    fn finish(&self, o: Outcome) -> Outcome {
        if self.purpose != BundlePurpose::LookupScope {
            return o;
        }
        match o {
            Outcome::Block | Outcome::Rewrite(_) | Outcome::HostMapping(_) => Outcome::InScope,
            _ => Outcome::None,
        }
    }
}

/// The bundle's IP rules sorted by family and first address, with the running maximum of their
/// last addresses, so the rules covering an address (or overlapping a range) are found by a binary
/// search and a walk back over the ones that can still reach it, not a scan of every rule.
pub(crate) struct IpIndex {
    /// (range, rule index), IPv4 first, then by first address.
    entries: Vec<(crate::ip::IpRange, usize)>,
    /// `max_last[i]`: the greatest `last` among `entries[family start..=i]`.
    max_last: Vec<u128>,
    /// Where the IPv6 entries start.
    v6_start: usize,
}

impl IpIndex {
    fn new(rules: &[Rule], ids: Vec<usize>) -> IpIndex {
        let entries: Vec<(crate::ip::IpRange, usize)> = ids
            .into_iter()
            .filter_map(|i| rules.get(i).and_then(Rule::ip_range).map(|r| (r, i)))
            .collect();
        IpIndex::of(entries)
    }

    /// An index of these (range, rule index) entries.
    pub(crate) fn of(mut entries: Vec<(crate::ip::IpRange, usize)>) -> IpIndex {
        entries.sort_unstable_by_key(|(r, i)| (!r.v4, r.first, r.last, *i));
        let v6_start = entries.partition_point(|(r, _)| r.v4);
        let mut max_last = Vec::with_capacity(entries.len());
        let mut max = 0u128;
        for (k, (r, _)) in entries.iter().enumerate() {
            if k == v6_start {
                max = 0;
            }
            max = max.max(r.last);
            max_last.push(max);
        }
        IpIndex {
            entries,
            max_last,
            v6_start,
        }
    }

    /// The entries whose range overlaps `range`, in no particular order.
    fn overlapping_entries<'a>(
        &'a self,
        range: &'a crate::ip::IpRange,
    ) -> impl Iterator<Item = (usize, crate::ip::IpRange)> + 'a {
        let (lo, hi) = if range.v4 {
            (0, self.v6_start)
        } else {
            (self.v6_start, self.entries.len())
        };
        let family = self.entries.get(lo..hi).unwrap_or(&[]);
        let end = lo.saturating_add(family.partition_point(|(r, _)| r.first <= range.last));
        (lo..end)
            .rev()
            .take_while(move |&k| self.max_last.get(k).is_some_and(|&m| m >= range.first))
            .filter_map(move |k| self.entries.get(k))
            .filter(move |(r, _)| r.last >= range.first)
            .map(|&(r, i)| (i, r))
    }

    /// The rule indices whose range overlaps `range`.
    pub(crate) fn overlapping<'a>(
        &'a self,
        range: &'a crate::ip::IpRange,
    ) -> impl Iterator<Item = usize> + 'a {
        self.overlapping_entries(range).map(|(i, _)| i)
    }
}

/// How a candidate's conditions compare names: a pattern sees the text, the rest see labels.
fn semantics(how: MatchHow) -> NameSemantics {
    match how {
        MatchHow::Pattern => NameSemantics::Text,
        _ => NameSemantics::Labels,
    }
}

/// An address as [`BundleMatcher::match_ip`] checks it, passed to `f`: canonical, its Go text, and
/// that text's labels (dotted IPv4, or the whole IPv6 text as one label).
fn as_ip_text<T>(ip: IpAddr, f: impl FnOnce(IpAddr, &str, &[&[u8]]) -> T) -> T {
    let ip = canonical_ip(ip);
    let text = go_ip_string(ip);
    let label_strs: Vec<&str> = if ip.is_ipv4() {
        text.split('.').collect()
    } else {
        vec![text.as_str()]
    };
    let labels: Vec<&[u8]> = label_strs.iter().map(|s| s.as_bytes()).collect();
    f(ip, &text, &labels)
}

/// The top candidate: highest level, then network rules before host rules (AdGuard Home consults
/// host rules only when no network rule matched), then most specific, then first in bundle order.
/// `spec` gives (host-rule rank, specificity).
fn best_of<'a>(cands: &'a [Cand], spec: &dyn Fn(&Cand) -> (u8, u32)) -> Option<&'a Cand> {
    let refs: Vec<&Cand> = cands.iter().collect();
    best_of_refs(&refs, spec)
}

fn best_of_refs<'a>(cands: &[&'a Cand], spec: &dyn Fn(&Cand) -> (u8, u32)) -> Option<&'a Cand> {
    cands
        .iter()
        .filter(|c| c.applying.top_level().is_some())
        .min_by_key(|c| {
            let (host, sp) = spec(c);
            (
                c.applying.top_level().map_or(u8::MAX, Level::number),
                host,
                std::cmp::Reverse(sp),
                c.rule,
            )
        })
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::{Item, Line, classify_adblock_line};
    use crate::name::OwnedName;
    use crate::rewrite::RewriteValue;
    use crate::rrtype::types;

    fn rules(lines: &[&str]) -> Vec<Rule> {
        lines
            .iter()
            .flat_map(|l| match classify_adblock_line(l, false) {
                Line::Items(v) => v
                    .into_iter()
                    .filter_map(|i| if let Item::Rule(r) = i { Some(r) } else { None })
                    .collect::<Vec<_>>(),
                Line::Skipped => vec![],
            })
            .collect()
    }

    fn m(lines: &[&str]) -> BundleMatcher {
        BundleMatcher::new(BundlePurpose::Block, rules(lines))
    }

    const A: QueryCtx<'static> = QueryCtx {
        qtype: types::A,
        client_ip: None,
        client_names: &[],
        client_tags: &[],
    };

    fn out(mm: &BundleMatcher, name: &str) -> Outcome {
        mm.match_dotted(name, &A).outcome
    }

    #[test]
    fn dropped_patterns_match_nothing_and_badfilters_still_apply() {
        // Core's replay of part of a bundle drops the patterns the whole bundle's compile left out
        // (bundles.md §2 Determinism), with or without a provider.
        let lines = ["/block\\.example/", "@@/block\\.example/"];
        assert_eq!(out(&m(&lines), "block.example"), Outcome::Exception);
        let dropped = m(&lines).with_rules_left_out([1]);
        assert_eq!(out(&dropped, "block.example"), Outcome::Block);
        assert_eq!(
            out(&m(&lines).with_rules_left_out([0, 1]), "block.example"),
            Outcome::None
        );
        // A `$badfilter` among the rules still cancels what it names.
        let bf = ["/block\\.example/", "/block\\.example/$badfilter"];
        assert_eq!(
            out(&m(&bf).with_rules_left_out([1]), "block.example"),
            Outcome::None
        );
    }

    fn bundled_psl() -> PublicSuffixList {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../apps/picket-core/data/public_suffix_list.dat"
        );
        PublicSuffixList::parse(&std::fs::read_to_string(path).expect("bundled PSL"))
    }

    #[test]
    fn entity_expansions_are_shared_and_fail_safe() {
        // CC4: every rule naming `tracker.*` shares one expansion (7k suffix rules each before),
        // and a rule whose entity wasn't expanded (no public suffix list) never blocks: it is
        // listed, not turned into a block of every name.
        let lines: Vec<String> = (0..200)
            .map(|i| format!("||a{i}.com^$denyallow=tracker.*"))
            .chain([
                "*$denyallow=tracker.*".to_string(),
                "@@||x.a1.com^$denyallow=tracker.*".to_string(),
            ])
            .collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let bare = m(&refs);
        assert_eq!(out(&bare, "example.com"), Outcome::None, "unexpanded: fail safe");
        assert_eq!(out(&bare, "a5.com"), Outcome::None);
        assert_eq!(bare.rules_with_unexpanded_entities().len(), 202);
        let psl = bundled_psl();
        let full = m(&refs).with_public_suffix_list(&psl);
        assert!(full.rules_with_unexpanded_entities().is_empty());
        assert_eq!(out(&full, "example.com"), Outcome::Block);
        assert_eq!(out(&full, "tracker.co.uk"), Outcome::None);
        assert_eq!(out(&full, "tracker.a5.com"), Outcome::Block);
        assert_eq!(out(&full, "x.a1.com"), Outcome::Exception);
        let first = full.rich[0].as_ref().unwrap().denyallow_entities[0].clone();
        for r in full.rich.iter().flatten() {
            for e in &r.denyallow_entities {
                assert!(e.shares_expansion_with(&first), "one shared expansion");
            }
        }
    }

    #[test]
    fn parity_examples() {
        // build-and-test.md §5 "AdGuard parity".
        let b = m(&["||d.example^", "|d.example^$important", "@@||d.example^"]);
        assert_eq!(out(&b, "d.example"), Outcome::Block);
        assert_eq!(out(&b, "sub.d.example"), Outcome::Exception);
        let b = m(&["||d.example^$important", "|d.example^", "@@||d.example^"]);
        assert_eq!(out(&b, "d.example"), Outcome::Block);
        assert_eq!(out(&b, "sub.d.example"), Outcome::Block);
        let b = m(&["192.0.2.10 d.example", "@@||d.example^"]);
        assert_eq!(out(&b, "d.example"), Outcome::Exception);
        let b = m(&["192.0.2.10 d.example"]);
        assert_eq!(
            out(&b, "d.example"),
            Outcome::HostMapping(vec!["192.0.2.10".parse().unwrap()])
        );
    }

    #[test]
    fn unusual_bytes() {
        // rules.md §3.
        let b = m(&["||evil.example^"]);
        let n = |l: Vec<&[u8]>| b.match_name(&l, &A).outcome;
        assert_eq!(n(vec![b"a!b", b"evil", b"example"]), Outcome::Block);
        assert_eq!(n(vec![b"evil", b"example!x"]), Outcome::None);
        assert_eq!(n(vec![b"evil", b"example!x", b"attacker", b"net"]), Outcome::None);
        assert_eq!(
            n(vec![b"x", b"evil.example"]),
            Outcome::None,
            "a suffix with a `.` byte label matches no key"
        );
        assert_eq!(n(vec![b"evil.example"]), Outcome::None);
        assert_eq!(
            n(vec![b"a.b", b"evil", b"example"]),
            Outcome::Block,
            "the label with a dot is below the key"
        );
        let p = m(&["/[!]|^z/"]);
        assert_eq!(p.match_name(&[b"a!b", b"example"], &A).outcome, Outcome::Block);
        assert_eq!(p.match_name(&[b"ab", b"example"], &A).outcome, Outcome::None);
        let d = m(&["||example^$denyallow=evil.example"]);
        assert_eq!(
            d.match_name(&[b"a!b", b"evil", b"example"], &A).outcome,
            Outcome::None,
            "denyallow by whole labels"
        );
        assert_eq!(d.match_name(&[b"x", b"example"], &A).outcome, Outcome::Block);
        assert_eq!(
            d.match_name(&[b"evil", b"example!x", b"example"], &A).outcome,
            Outcome::Block
        );
        // A pattern keeps AdGuard's text form: `.` inside a label is `\.`.
        let t = m(&["/(a\\\\\\.b|^x)\\.example/"]);
        assert_eq!(t.match_name(&[b"a.b", b"example"], &A).outcome, Outcome::Block);
        let o = OwnedName::from_labels(vec![b"A.B".to_vec(), b"example".to_vec()]);
        assert_eq!(t.match_name(&o.as_labels(), &A).outcome, Outcome::Block);
    }

    /// urlfilter lists a rule once per occurrence of its slice, so an exception can meet itself.
    #[test]
    fn a_rewrite_exception_listed_twice_does_not_override_itself() {
        let roles = |lines: &[&str], name: &str| -> (Outcome, Vec<(Role, Option<usize>)>) {
            let res = m(lines).match_dotted(name, &A);
            let roles = (0..lines.len())
                .map(|i| {
                    let of: Vec<_> = res.matches.iter().filter(|m| m.rule == i).collect();
                    assert_eq!(of.len(), 1, "rule {i} of {lines:?} is reported once");
                    (of[0].role, of[0].by)
                })
                .collect();
            (res.outcome, roles)
        };
        let removed_by = |rule| (Role::Overridden(OverriddenBy::RewriteException), Some(rule));
        let (all, one) = (
            "@@||example.com^$dnsrewrite",
            "@@||example.com^$dnsrewrite=192.0.2.1",
        );
        let rewrite = "||example.com^$dnsrewrite=192.0.2.1";
        for exception in [all, one] {
            // Once and twice: the slice `example` is in the second name two times.
            for name in ["example.com", "example.example.com"] {
                assert_eq!(
                    roles(&[exception, rewrite], name),
                    (Outcome::None, vec![(Role::AlsoMatched, None), removed_by(0)]),
                    "{exception} on {name}"
                );
            }
        }
        // Another exception really cancels one that hasn't been applied yet.
        assert_eq!(
            roles(&[all, one, rewrite], "example.example.com"),
            (
                Outcome::None,
                vec![(Role::AlsoMatched, None), removed_by(0), removed_by(0)]
            )
        );
    }

    #[test]
    fn rewrites() {
        let b = m(&[
            "||r.example^$dnsrewrite=1.2.3.4",
            "||r.example^$dnsrewrite=1.2.3.5",
            "@@||r.example^$dnsrewrite=1.2.3.4",
            "||r.example^",
        ]);
        let res = b.match_dotted("r.example", &A);
        assert_eq!(
            res.outcome,
            Outcome::Rewrite(RewriteAnswer::Records(vec![(
                1,
                RewriteValue::Ip("1.2.3.5".parse().unwrap())
            )]))
        );
        let cancelled: Vec<(usize, Option<usize>)> = res
            .matches
            .iter()
            .filter(|m| m.role == Role::Overridden(OverriddenBy::RewriteException))
            .map(|m| (m.rule, m.by))
            .collect();
        assert_eq!(cancelled, vec![(0, Some(2))], "the @@…$dnsrewrite rule is named");
        let b = m(&[
            "||c.example^$dnsrewrite=1.2.3.4",
            "||c.example^$dnsrewrite=target.example",
        ]);
        assert_eq!(
            out(&b, "c.example"),
            Outcome::Rewrite(RewriteAnswer::Cname("target.example".into()))
        );
        let b = m(&["||n.example^$dnsrewrite=NXDOMAIN;;"]);
        assert_eq!(out(&b, "n.example"), Outcome::Rewrite(RewriteAnswer::Rcode(3)));
        let b = m(&[
            "||s.example^$dnsrewrite=s.example",
            "||s.example^$dnsrewrite=1.2.3.4",
            "||s.example^",
        ]);
        assert_eq!(
            out(&b, "s.example"),
            Outcome::Block,
            "a CNAME to itself is ignored"
        );
        let b = m(&[
            "||x.example^$dnsrewrite=1.2.3.4",
            "@@||x.example^$dnsrewrite",
            "||x.example^",
        ]);
        assert_eq!(
            out(&b, "x.example"),
            Outcome::Block,
            "@@…$dnsrewrite cancels rewrites only"
        );
        let b = m(&[
            "192.0.2.1 h.example",
            "||h.example^$dnsrewrite=1.2.3.4",
            "@@||h.example^$dnsrewrite",
        ]);
        assert_eq!(
            out(&b, "h.example"),
            Outcome::HostMapping(vec!["192.0.2.1".parse().unwrap()]),
            "@@…$dnsrewrite doesn't stop a mapping"
        );
        let b = m(&[
            "||b.example^$dnsrewrite=1.2.3.4",
            "||b.example^$dnsrewrite=1.2.3.4,badfilter",
        ]);
        assert!(
            matches!(out(&b, "b.example"), Outcome::Rewrite(_)),
            "AdGuard: $badfilter doesn't touch rewrites"
        );
    }

    #[test]
    fn modifiers() {
        let b = m(&[
            "||t.example^$dnstype=AAAA",
            "||c.example^$client=192.168.1.0/24",
            "||g.example^$ctag=device_phone",
            "||k.example^$client='Frank\\'s laptop'",
        ]);
        assert_eq!(b.match_dotted("t.example", &A).outcome, Outcome::None);
        assert_eq!(
            b.match_dotted(
                "t.example",
                &QueryCtx {
                    qtype: types::AAAA,
                    ..A
                }
            )
            .outcome,
            Outcome::Block
        );
        let ip: IpAddr = "192.168.1.9".parse().unwrap();
        assert_eq!(
            b.match_dotted(
                "c.example",
                &QueryCtx {
                    client_ip: Some(ip),
                    ..A
                }
            )
            .outcome,
            Outcome::Block
        );
        assert_eq!(b.match_dotted("c.example", &A).outcome, Outcome::None);
        assert_eq!(
            b.match_dotted(
                "g.example",
                &QueryCtx {
                    client_tags: &["device_phone"],
                    ..A
                }
            )
            .outcome,
            Outcome::Block
        );
        assert_eq!(
            b.match_dotted(
                "k.example",
                &QueryCtx {
                    client_names: &["Frank's laptop"],
                    ..A
                }
            )
            .outcome,
            Outcome::Block
        );
    }

    #[test]
    fn rules_an_unknown_client_address_could_decide() {
        let b = m(&[
            "||client.example^$client=192.0.2.0/24",
            "||notclient.example^$client=~192.0.2.0/24",
            "||named.example^$client=laptop|192.0.2.0/24",
            "||excluded.example^$client=~laptop|~192.0.2.0/24",
            "||typed.example^$client=192.0.2.0/24,dnstype=AAAA",
            "||onlyname.example^$client=laptop",
            "||mapped.example^$client=::ffff:192.0.2.0/120",
            "||removed.example^$client=192.0.2.0/24",
            "||removed.example^$client=192.0.2.0/24,badfilter",
            "||plain.example^",
            "||198.51.100.7^$client=192.0.2.0/24",
        ]);
        let deps = |name: &str, ctx: &QueryCtx<'_>| {
            let owned = OwnedName::from_dotted(name);
            b.address_dependent_name(&owned.as_labels(), ctx)
        };
        let laptop = QueryCtx {
            client_names: &["laptop"],
            ..A
        };
        let at = QueryCtx {
            client_ip: "192.0.2.10".parse().ok(),
            ..A
        };
        // A permitted or a restricted range decides; a known address never leaves it open.
        assert_eq!(deps("client.example", &A), vec![0]);
        assert_eq!(deps("www.client.example", &A), vec![0]);
        assert_eq!(deps("notclient.example", &A), vec![1]);
        assert_eq!(deps("client.example", &at), Vec::<usize>::new());
        assert_eq!(deps("notclient.example", &at), Vec::<usize>::new());
        // A name that already satisfies (or excludes) the client leaves no range to decide.
        assert_eq!(deps("named.example", &A), vec![2]);
        assert_eq!(deps("named.example", &laptop), Vec::<usize>::new());
        assert_eq!(deps("excluded.example", &A), vec![3]);
        assert_eq!(deps("excluded.example", &laptop), Vec::<usize>::new());
        // Other conditions, name-only clients, never-matching ranges and $badfilter still count.
        assert_eq!(deps("typed.example", &A), Vec::<usize>::new());
        assert_eq!(
            deps(
                "typed.example",
                &QueryCtx {
                    qtype: types::AAAA,
                    ..A
                }
            ),
            vec![4]
        );
        assert_eq!(deps("onlyname.example", &A), Vec::<usize>::new());
        assert_eq!(deps("mapped.example", &A), Vec::<usize>::new());
        assert_eq!(deps("removed.example", &A), Vec::<usize>::new());
        assert_eq!(deps("plain.example", &A), Vec::<usize>::new());
        assert_eq!(deps("other.example", &A), Vec::<usize>::new());
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(b.address_dependent_ip(ip, &A), vec![10]);
        assert_eq!(b.address_dependent_ip(ip, &at), Vec::<usize>::new());
        assert_eq!(b.match_ip(ip, &A).outcome, Outcome::None);
        assert_eq!(b.match_ip(ip, &at).outcome, Outcome::Block);
        let other: IpAddr = "198.51.100.8".parse().unwrap();
        assert_eq!(b.address_dependent_ip(other, &A), Vec::<usize>::new());
    }

    #[test]
    fn badfilter_conditional() {
        let b = m(&["||f.example^", "||f.example^$badfilter,dnstype=AAAA"]);
        assert_eq!(b.match_dotted("f.example", &A).outcome, Outcome::Block);
        let r = b.match_dotted(
            "f.example",
            &QueryCtx {
                qtype: types::AAAA,
                ..A
            },
        );
        assert_eq!(r.outcome, Outcome::None);
        assert_eq!(r.matches[0].role, Role::Overridden(OverriddenBy::Badfilter));
        assert_eq!(r.matches[0].by, Some(1), "the $badfilter rule is named");
        let b = m(&[
            "||g.example^",
            "||g.example^$badfilter,dnstype=AAAA",
            "||g.example^$badfilter",
        ]);
        let r = b.match_dotted("g.example", &A);
        assert_eq!(
            (r.outcome, r.matches[0].by),
            (Outcome::None, Some(2)),
            "the $badfilter that applies to this query"
        );
    }

    #[test]
    fn any_query_key_matching() {
        // bundles.md §3: a warn or allow bundle matches a key "as it would a query for the key's
        // name", whatever its type or client.
        let key = |mm: &BundleMatcher, n: &str| {
            mm.match_key_any(&crate::name::RuleName::parse(n).unwrap())
                .outcome
        };
        let warn = BundleMatcher::new(
            BundlePurpose::Allow,
            rules(&[
                "||cond.example^$dnstype=AAAA",
                "||kid.example^$client=kid",
                "@@||tagged.example^$ctag=device_tv",
                "||d.example^$denyallow=ok.d.example",
            ]),
        );
        for n in ["cond.example", "x.kid.example", "tagged.example", "d.example"] {
            assert_eq!(key(&warn, n), Outcome::Allow, "{n}");
        }
        assert_eq!(key(&warn, "ok.d.example"), Outcome::None, "$denyallow is exact");
        assert_eq!(
            warn.match_key(&crate::name::RuleName::parse("cond.example").unwrap(), &A)
                .outcome,
            Outcome::None,
            "a single A query doesn't meet $dnstype=AAAA"
        );
        let block = m(&[
            "||x.example^",
            "@@||x.example^$client=kid",
            "||y.example^",
            "@@||y.example^",
            "||f.example^",
            "||f.example^$badfilter,dnstype=AAAA",
            "||g.example^",
            "||g.example^$badfilter",
        ]);
        assert_eq!(
            key(&block, "x.example"),
            Outcome::Block,
            "a conditional exception doesn't cancel"
        );
        assert_eq!(key(&block, "y.example"), Outcome::Exception);
        assert_eq!(
            key(&block, "f.example"),
            Outcome::Block,
            "nor does a conditional $badfilter"
        );
        assert_eq!(key(&block, "g.example"), Outcome::None);
        let scope = BundleMatcher::new(
            BundlePurpose::LookupScope,
            rules(&["||s.example^", "@@||s.example^$dnstype=A"]),
        );
        assert_eq!(key(&scope, "s.example"), Outcome::InScope);
    }

    #[test]
    fn ip_matching() {
        let b = m(&["||1.2.3.4^", "||10.0.0^", "0.0.0.0 5.6.7.8"]);
        let ip = |s: &str| b.match_ip(s.parse().unwrap(), &A).outcome;
        assert_eq!(ip("1.2.3.4"), Outcome::Block);
        assert_eq!(ip("::ffff:1.2.3.4"), Outcome::Block);
        assert_eq!(ip("1.2.3.5"), Outcome::None);
        // A partial-IP key matches the address text's last labels, as AdGuard's regex does.
        assert_eq!(ip("1.10.0.0"), Outcome::Block, "partial-IP key");
        assert_eq!(
            ip("10.0.0.7"),
            Outcome::None,
            "`.7` follows: no separator in AdGuard either"
        );
        assert_eq!(ip("5.6.7.8"), Outcome::Block, "hosts line naming an address");
        // The name `1.2.3.4` is decided exactly as urlfilter does.
        assert_eq!(out(&b, "1.2.3.4"), Outcome::Block);
        assert_eq!(out(&b, "x.1.2.3.4"), Outcome::Block);
        let b = m(&["|1.2.3.4^", "@@||1.2.3.4^$important", "||2001:db8::1^"]);
        assert_eq!(
            b.match_ip("1.2.3.4".parse().unwrap(), &A).outcome,
            Outcome::Exception
        );
        assert_eq!(
            b.match_ip("2001:db8::1".parse().unwrap(), &A).outcome,
            Outcome::Block
        );
        assert_eq!(
            b.match_ip("2001:db8::2".parse().unwrap(), &A).outcome,
            Outcome::None
        );
        let ranges = BundleMatcher::new(
            BundlePurpose::Block,
            vec![crate::formats::ip_indicator(
                crate::ip::IpRange::parse("10.0.0.0/8").unwrap(),
            )],
        );
        assert_eq!(
            ranges.match_ip("10.9.9.9".parse().unwrap(), &A).outcome,
            Outcome::Block
        );
        assert_eq!(
            ranges.match_dotted("10.9.9.9", &A).outcome,
            Outcome::None,
            "an indicator is never a pattern"
        );
        // The IP index finds every covering rule, nested and overlapping ranges included.
        let nested = BundleMatcher::new(
            BundlePurpose::Block,
            [
                "10.0.0.0/8",
                "10.1.0.0/16",
                "10.1.2.0/24",
                "11.0.0.0/8",
                "10.200.0.0/16",
                "2001:db8::/32",
            ]
            .iter()
            .map(|s| crate::formats::ip_indicator(crate::ip::IpRange::parse(s).unwrap()))
            .collect(),
        );
        let hits = |s: &str| {
            let mut v: Vec<usize> = nested
                .match_ip(s.parse().unwrap(), &A)
                .matches
                .iter()
                .map(|mm| mm.rule)
                .collect();
            v.sort_unstable();
            v
        };
        assert_eq!(hits("10.1.2.3"), vec![0, 1, 2]);
        assert_eq!(hits("10.200.1.1"), vec![0, 4]);
        assert_eq!(hits("10.2.0.1"), vec![0]);
        assert_eq!(hits("12.0.0.1"), Vec::<usize>::new());
        assert_eq!(hits("2001:db8::5"), vec![5]);
        assert_eq!(hits("::ffff:10.1.2.3"), vec![0, 1, 2]);
        let overlapping = |s: &str| {
            let range = crate::ip::IpRange::parse(s).unwrap();
            let mut v: Vec<usize> = nested.ip_rules.overlapping(&range).collect();
            v.sort_unstable();
            v
        };
        assert_eq!(overlapping("10.1.0.0/20"), vec![0, 1, 2]);
        assert_eq!(overlapping("0.0.0.0/0"), vec![0, 1, 2, 3, 4]);
        let da = m(&["||10.0.0^$denyallow=example.com"]);
        assert_eq!(
            da.match_ip("1.10.0.0".parse().unwrap(), &A).outcome,
            Outcome::None,
            "$denyallow never matches IP text"
        );
    }

    #[test]
    fn allow_and_scope_bundles() {
        let a = BundleMatcher::new(
            BundlePurpose::Allow,
            rules(&[
                "||a.example^",
                "||r.example^$dnsrewrite=1.2.3.4",
                "192.0.2.1 h.example",
                "@@||e.example^",
            ]),
        );
        for n in ["a.example", "x.a.example", "r.example", "h.example", "e.example"] {
            assert_eq!(a.match_dotted(n, &A).outcome, Outcome::Allow, "{n}");
        }
        assert_eq!(a.match_dotted("z.example", &A).outcome, Outcome::None);
        let all = BundleMatcher::new(BundlePurpose::Block, rules(&["||*^"]));
        assert_eq!(
            all.match_name(&[], &A).outcome,
            Outcome::None,
            "the root matches nothing"
        );
        let s = BundleMatcher::new(
            BundlePurpose::LookupScope,
            rules(&["||s.example^", "@@||ok.s.example^", "||1.2.3.4^"]),
        );
        assert_eq!(s.match_dotted("x.s.example", &A).outcome, Outcome::InScope);
        assert_eq!(s.match_dotted("ok.s.example", &A).outcome, Outcome::None);
        assert_eq!(
            s.match_dotted("1.2.3.4", &A).outcome,
            Outcome::None,
            "only dns rules count"
        );
    }

    #[test]
    fn roles() {
        let b = m(&[
            "||d.example^",
            "|d.example^$important",
            "@@||d.example^",
            "d.example",
        ]);
        let r = b.match_dotted("sub.d.example", &A);
        let role = |i: usize| r.matches.iter().find(|m| m.rule == i).map(|m| m.role);
        assert_eq!(role(2), Some(Role::Decisive));
        assert_eq!(role(0), Some(Role::Overridden(OverriddenBy::Exception)));
        assert_eq!(r.matches.iter().find(|m| m.rule == 0).and_then(|m| m.by), Some(2));
        assert_eq!(role(1), None);
        let r = b.match_dotted("d.example", &A);
        let role = |i: usize| r.matches.iter().find(|m| m.rule == i).map(|m| m.role);
        assert_eq!(role(1), Some(Role::Decisive));
        assert_eq!(role(0), Some(Role::AlsoMatched));
        assert_eq!(role(2), Some(Role::AlsoMatched));
        assert_eq!(role(3), Some(Role::AlsoMatched));
        assert_eq!(r.level, Some(Level::ImportantBlock));
    }

    /// edge.md §4 "Host-IP mappings": a mapping answers A with its IPv4 addresses and AAAA with
    /// its IPv6 ones under the null-IP block response; anything else is a block.
    #[test]
    fn host_mappings_rewrite_only_with_an_address_of_the_querys_family() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert!(host_mapping_rewrites(1, &[v4], true));
        assert!(host_mapping_rewrites(28, &[v4, v6], true));
        assert!(
            !host_mapping_rewrites(28, &[v4], true),
            "AAAA without an IPv6 mapping"
        );
        assert!(
            !host_mapping_rewrites(1, &[mapped], true),
            "an IPv4-mapped address is IPv6"
        );
        assert!(!host_mapping_rewrites(16, &[v4, v6], true), "TXT");
        assert!(!host_mapping_rewrites(1, &[v4], false), "another block response");
    }

    /// A bundle matches patterns on addresses too; a lookup scope takes DNS rules only.
    #[test]
    fn address_patterns_are_patterns_outside_lookup_scopes() {
        let [dns, address] = rules(&["||ads*.example^", "1.2.3.4^"]).try_into().unwrap();
        assert_eq!((dns.rule_type, address.rule_type), (RuleType::Dns, RuleType::Ip));
        for purpose in [BundlePurpose::Block, BundlePurpose::Allow] {
            assert!(is_pattern(purpose, false, &dns) && is_pattern(purpose, false, &address));
        }
        assert!(is_pattern(BundlePurpose::LookupScope, false, &dns));
        assert!(!is_pattern(BundlePurpose::LookupScope, false, &address));
    }
}
