//! Building browser list text (bundles.md §8), pure functions over rule texts in order, so they
//! are tested (and fuzzed) without storage.
//!
//! - **Bundle lists** ([`bundle_list`]): the bundle's `browser` rules, deduplicated, an allow
//!   bundle's written as exceptions ([`allow_conversion`]: `$redirect` / `$redirect-rule` rules
//!   dropped and counted).
//! - **Profile lists** ([`profile_lists`]): the allow bundles' rules as exceptions, then the block
//!   bundles' rules in profile order (a rule two bundles share under the first); blocks an allow
//!   cancels exactly left out (the exception stays); in the **pruned** list, the rules DNS makes
//!   useless left out ([`DnsOracle`]): network rules anchored on a DNS-blocked host (`$redirect`
//!   kept; an anchored `$redirect-rule=X` kept as `$redirect=X`), network rules whose `$domain=`
//!   names are all DNS-blocked, cosmetic rules whose domains all are; `$popup` and `$all` never.
//! - **Warnings** ([`ListWarning`]): an exception or `$badfilter` from one feed exactly cancelling
//!   a rule of another feed of the bundle; in a profile list, one block bundle's cancelling
//!   another's; an allow-bundle rule whose host or every `$domain=` name DNS blocks.
//! - **Exact cancellation** goes by key ([`CancelKey`]): a rule is cancelled exactly by the
//!   exceptions and `$badfilter` rules whose key is one of its own, so no exception compares
//!   itself with its selector group ([`cancellations`] equals the plain scan,
//!   [`cancellations_naive`], which the fuzz target checks). A profile's blocks look up the keys
//!   of its allows; a warning reads a bounded sample of each key's rules (`WarnIndex`).
//! - **Steps** (core.md §3): both lists build through resumable builders ([`BundleListBuild`],
//!   [`ProfileListBuild`]) that do at most a given amount of work per step (a DNS-oracle call
//!   counts [`ORACLE_WORK`]), so a list job is a bounded step at a time.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use picket_rules::browser::{
    AllowConversion, CancelKey, allow_conversion, exactly_cancels, redirect_rule_to_redirect,
};
pub use picket_rules::browser::{BrowserRule, parse_browser};

/// Work one builder step does (rules converted, filed or scanned; candidates compared).
pub const STEP_WORK: usize = 20_000;
/// What one DNS-oracle call counts as (it may read storage).
pub const ORACLE_WORK: usize = 10;

/// One `browser` rule as a list reads it. A profile can have a million: the names are shared
/// between a feed's rules, and a rule's text between the lists and sets that hold it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub bundle: Arc<str>,
    pub feed: Arc<str>,
    pub text: Arc<str>,
}

/// A browser-list warning (bundles.md §8 "Browser list warnings").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListWarning {
    /// `between_feeds`, `between_bundles` or `allow_defeated`.
    pub kind: &'static str,
    /// The cancelling (or defeated allow) rule in full, and its bundle and feed.
    pub rule: String,
    pub bundle: String,
    pub feed: String,
    /// What it cancels (a sample, each rule [`cut`] before its feed or bundle) or the block bundle that defeats it.
    pub detail: Vec<String>,
}

/// The warnings a list gives, each an alert of its own. The rest are only counted: a feed can cancel
/// any number of rules, and a kind of alert has a limit that others need too.
pub const MAX_WARNINGS: usize = 100;

/// A rule's text as a warning shows it: a line can be 64 KiB long.
pub(super) fn cut(rule: &str) -> String {
    crate::util::sanitize_for_message(rule, crate::compiler::guard::PREVIEW_RULE_BYTES)
}

/// Adds a warning to a list's `warnings`, or counts it in `more` past [`MAX_WARNINGS`].
fn warn(warnings: &mut Vec<ListWarning>, more: &mut u64, w: impl FnOnce() -> ListWarning) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(w());
    } else {
        *more += 1;
    }
}

/// What a bundle list holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BundleList {
    pub lines: Vec<Arc<str>>,
    /// `$redirect` rules an allow bundle dropped.
    pub dropped: u64,
    /// The first [`MAX_WARNINGS`].
    pub warnings: Vec<ListWarning>,
    /// Warnings past those.
    pub more_warnings: u64,
}

/// Rules a cancellation group keys on: exactly cancelling rules share it.
fn group_key(r: &BrowserRule) -> String {
    match r {
        BrowserRule::Network(n) => format!("n\u{0}{}", n.pattern),
        BrowserRule::Cosmetic(c) => {
            let body = match c.scriptlet() {
                Some((name, _)) => format!("+js\u{0}{}", name.strip_suffix(".js").unwrap_or(&name)),
                None => c.body.clone(),
            };
            format!("c\u{0}{:?}\u{0}{body}", c.kind)
        }
    }
}

/// The rules (indices) each canceller exactly cancels, among those `scope` admits: the plain scan
/// of each canceller's group (the reference [`cancellations`] must equal; fuzz target and tests).
pub fn cancellations_naive(
    rules: &[BrowserRule],
    mut scope: impl FnMut(usize, usize) -> bool,
) -> Vec<(usize, Vec<usize>)> {
    let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, r) in rules.iter().enumerate() {
        groups.entry(group_key(r)).or_default().push(i);
    }
    let mut out = Vec::new();
    for (i, c) in rules.iter().enumerate() {
        if !c.is_exception_or_badfilter() {
            continue;
        }
        let Some(g) = groups.get(&group_key(c)) else {
            continue;
        };
        let hit: Vec<usize> = g
            .iter()
            .copied()
            .filter(|&j| j != i && scope(i, j) && exactly_cancels(c, &rules[j]))
            .collect();
        if !hit.is_empty() {
            out.push((i, hit));
        }
    }
    out
}

/// The rules (indices) each canceller exactly cancels, among those `scope` admits, found by
/// [`CancelKey`]; the same result as [`cancellations_naive`].
pub fn cancellations(
    rules: &[BrowserRule],
    mut scope: impl FnMut(usize, usize) -> bool,
) -> Vec<(usize, Vec<usize>)> {
    let mut index: HashMap<CancelKey, Vec<usize>> = HashMap::new();
    for (j, r) in rules.iter().enumerate() {
        for key in r.cancelled_by() {
            index.entry(key).or_default().push(j);
        }
    }
    let mut out = Vec::new();
    for (i, c) in rules.iter().enumerate() {
        let Some(key) = c.cancel_key() else {
            continue;
        };
        let hit: Vec<usize> = index
            .get(&key)
            .into_iter()
            .flatten()
            .copied()
            .filter(|&j| j != i && scope(i, j))
            .collect();
        if !hit.is_empty() {
            out.push((i, hit));
        }
    }
    out
}

/// How many cancelled rules a warning names.
const SHOWN: usize = 5;

/// Rules filed by the keys of what cancels them ([`CancelKey`]), for warnings about cancellers
/// from another source (feed or bundle). Of each key it keeps the first [`SHOWN`] rules of each of
/// the first `SHOWN + 1` sources to have one, in order. That sample holds the first [`SHOWN`] rules
/// of the key from sources other than any one source: a rule of a later source has [`SHOWN`]
/// rules of other sources before it. So a warning names what the plain scan names, and no key's
/// rules are read whole. Only the keys of cancellers are filed ([`WarnIndex::want`]), which few
/// rules are.
#[derive(Default)]
struct WarnIndex {
    /// Source names by number.
    sources: HashMap<String, usize>,
    /// The sample of each key: rule and source number.
    by_key: HashMap<CancelKey, Vec<(usize, usize)>>,
}

impl WarnIndex {
    /// Rules with `key` are filed from now on.
    fn want(&mut self, key: CancelKey) {
        self.by_key.entry(key).or_default();
    }

    /// Files rule `j` of `source` under those of `keys` (its [`BrowserRule::cancelled_by`]) that
    /// are wanted.
    fn add(&mut self, keys: &[CancelKey], j: usize, source: &str) {
        let s = match self.sources.get(source) {
            Some(&s) => s,
            None => {
                let s = self.sources.len();
                self.sources.insert(source.to_string(), s);
                s
            }
        };
        for key in keys {
            let Some(sample) = self.by_key.get_mut(key) else {
                continue;
            };
            let keep = match sample.iter().filter(|e| e.1 == s).count() {
                // A source new to the key: kept while it is one of the first `SHOWN + 1`.
                0 => {
                    let mut sources: Vec<usize> = sample.iter().map(|e| e.1).collect();
                    sources.sort_unstable();
                    sources.dedup();
                    sources.len() <= SHOWN
                }
                n => n < SHOWN,
            };
            if keep {
                sample.push((j, s));
            }
        }
    }

    /// The first [`SHOWN`] rules `c` cancels exactly from sources other than `source`, in order.
    fn first_others(&self, c: &BrowserRule, source: &str) -> Vec<usize> {
        let Some(key) = c.cancel_key() else {
            return Vec::new();
        };
        let s = self.sources.get(source).copied();
        self.by_key
            .get(&key)
            .into_iter()
            .flatten()
            .filter(|e| Some(e.1) != s)
            .map(|e| e.0)
            .take(SHOWN)
            .collect()
    }
}

/// A bundle's list (see the module docs).
pub fn bundle_list(allow: bool, sources: &[Source]) -> BundleList {
    let mut b = BundleListBuild::new(allow, sources.to_vec());
    while !b.step(usize::MAX) {}
    b.finish()
}

/// A bundle's list built a bounded step at a time ([`BundleListBuild::step`]).
pub struct BundleListBuild {
    allow: bool,
    sources: Vec<Source>,
    stage: u8,
    at: usize,
    seen: HashSet<Arc<str>>,
    /// The source of each kept rule, whose text is the line of the same place.
    kept: Vec<usize>,
    /// The kept rules that may cancel others.
    cancellers: Vec<usize>,
    /// Kept rules by feed.
    index: WarnIndex,
    out: BundleList,
}

impl BundleListBuild {
    pub fn new(allow: bool, sources: Vec<Source>) -> Self {
        Self {
            allow,
            sources,
            stage: 0,
            at: 0,
            seen: HashSet::new(),
            kept: Vec::new(),
            cancellers: Vec::new(),
            index: WarnIndex::default(),
            out: BundleList::default(),
        }
    }

    /// Does up to `work` of the build; `true` when it is done.
    pub fn step(&mut self, work: usize) -> bool {
        let mut done = 0usize;
        while done < work {
            match self.stage {
                // Convert (allow bundles) and deduplicate.
                0 => {
                    let Some(s) = self.sources.get(self.at) else {
                        // Between feeds (allow bundles' rules all allow: only block bundles can
                        // cancel their own).
                        self.stage = if self.allow { 3 } else { 1 };
                        self.at = 0;
                        self.seen = HashSet::new();
                        continue;
                    };
                    let text = if self.allow {
                        match allow_conversion(&parse_browser(&s.text)) {
                            AllowConversion::Written(t) | AllowConversion::Unchanged(t) => t.into(),
                            AllowConversion::Dropped => {
                                self.out.dropped += 1;
                                self.at += 1;
                                done += 1;
                                continue;
                            }
                        }
                    } else {
                        s.text.clone()
                    };
                    if self.seen.insert(text.clone()) {
                        if !self.allow
                            && let Some(key) = parse_browser(&text).cancel_key()
                        {
                            self.index.want(key);
                            self.cancellers.push(self.kept.len());
                        }
                        self.kept.push(self.at);
                        self.out.lines.push(text);
                    }
                    self.at += 1;
                    done += 1;
                }
                1 => {
                    let Some(si) = self.kept.get(self.at) else {
                        self.stage = 2;
                        self.at = 0;
                        continue;
                    };
                    let keys = parse_browser(&self.out.lines[self.at]).cancelled_by();
                    self.index.add(&keys, self.at, &self.sources[*si].feed);
                    self.at += 1;
                    done += 1;
                }
                2 => {
                    let Some(&i) = self.cancellers.get(self.at) else {
                        self.stage = 3;
                        continue;
                    };
                    let src = &self.sources[self.kept[i]];
                    let hit = self
                        .index
                        .first_others(&parse_browser(&self.out.lines[i]), &src.feed);
                    done += 1 + hit.len();
                    if !hit.is_empty() {
                        warn(&mut self.out.warnings, &mut self.out.more_warnings, || {
                            ListWarning {
                                kind: "between_feeds",
                                rule: src.text.to_string(),
                                bundle: src.bundle.to_string(),
                                feed: src.feed.to_string(),
                                detail: hit
                                    .iter()
                                    .map(|j| {
                                        let s = &self.sources[self.kept[*j]];
                                        format!("{} ({})", cut(&s.text), s.feed)
                                    })
                                    .collect(),
                            }
                        });
                    }
                    self.at += 1;
                }
                _ => return true,
            }
        }
        self.stage >= 3
    }

    pub fn finish(self) -> BundleList {
        self.out
    }
}

/// Whether DNS blocks a name's scope in a profile (bundles.md §8 "DNS-blocked names").
pub trait DnsOracle {
    /// The block bundle that blocks the whole scope of `name` (conditions 1–4), if any.
    fn scope_blocked(&mut self, name: &str) -> Option<String>;
    /// The block bundle that blocks `name` itself (condition 1 alone), if any.
    fn name_blocked(&mut self, name: &str) -> Option<String>;
}

/// No DNS information: nothing is left out.
pub struct NoDns;

impl DnsOracle for NoDns {
    fn scope_blocked(&mut self, _: &str) -> Option<String> {
        None
    }
    fn name_blocked(&mut self, _: &str) -> Option<String> {
        None
    }
}

/// Both profile lists and what building them found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileLists {
    pub full: Vec<Arc<str>>,
    pub pruned: Vec<Arc<str>>,
    /// Blocks left out because an allow cancels them exactly.
    pub cancelled: u64,
    /// Rules dropped in the allow conversion.
    pub dropped: u64,
    /// Rules the pruned list leaves out as DNS-blocked.
    pub dns_blocked: u64,
    /// The first [`MAX_WARNINGS`].
    pub warnings: Vec<ListWarning>,
    /// Warnings past those.
    pub more_warnings: u64,
    /// The names the rules refer to (hosts, `$domain=` entries, cosmetic domains), for tracking
    /// DNS changes (bundles.md §8 Builds).
    pub names: BTreeSet<String>,
}

/// The names a rule refers to, and whether its whole scope must be DNS-blocked for it to go.
enum Prunable {
    /// Never left out (`$popup`, `$all`, generic, negated or entity domains, unanchored).
    Never,
    /// Left out when this host's scope is DNS-blocked; `redirect` when kept as `$redirect=X`.
    Host {
        host: String,
        redirect: Option<String>,
        keep: bool,
    },
    /// Left out when every one of these names has a DNS-blocked scope.
    All(Vec<String>),
}

fn prunable(r: &BrowserRule) -> Prunable {
    match r {
        BrowserRule::Network(n) => {
            if n.is_popup_or_all() {
                return Prunable::Never;
            }
            if let Some(host) = n.host_anchor() {
                // `$redirect` rules stay; an anchored `$redirect-rule=X` becomes `$redirect=X`.
                let keep = n.option("redirect").is_some();
                return Prunable::Host {
                    host,
                    redirect: redirect_rule_to_redirect(n),
                    keep,
                };
            }
            match n.page_domains() {
                Some(names) => Prunable::All(names),
                None => Prunable::Never,
            }
        }
        BrowserRule::Cosmetic(c) => match c.plain_domains() {
            Some(names) => Prunable::All(names),
            None => Prunable::Never,
        },
    }
}

fn names_of(r: &BrowserRule) -> Vec<String> {
    match r {
        BrowserRule::Network(n) => {
            let mut v: Vec<String> = n.host_anchor().into_iter().collect();
            v.extend(n.page_domains().unwrap_or_default());
            v
        }
        BrowserRule::Cosmetic(c) => c.plain_domains().unwrap_or_default(),
    }
}

/// The names a rule's allow-defeated check looks at (its host, or every `$domain=` name, or its
/// cosmetic domains).
fn defeat_names(rule: &BrowserRule) -> Vec<String> {
    match rule {
        BrowserRule::Network(n) => match n.host_anchor() {
            Some(h) => vec![h],
            None => n.page_domains().unwrap_or_default(),
        },
        BrowserRule::Cosmetic(c) => c.plain_domains().unwrap_or_default(),
    }
}

/// A profile's lists (see the module docs). `allow` and `block` are the allow bundles' and the
/// block bundles' rules, each in the profile's bundle order.
pub fn profile_lists(allow: &[Source], block: &[Source], dns: &mut dyn DnsOracle) -> ProfileLists {
    let mut b = ProfileListBuild::new(allow.to_vec(), block.to_vec());
    while !b.step(dns, usize::MAX) {}
    b.finish()
}

/// Where a [`ProfileListBuild`] stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PStage {
    /// The allow bundles' rules as exceptions, deduplicated, and their keys.
    Allows,
    /// The block bundles' rules, a rule two bundles share under the first.
    Blocks,
    /// Each block checked against the allows' keys (an allow cancelling it exactly leaves it out)
    /// and filed by bundle.
    Index,
    /// One block bundle's exception cancelling another's (warnings).
    BetweenBundles,
    /// Allows that DNS defeats.
    Defeated,
    /// The allows written to both lists.
    WriteAllows,
    /// The blocks written to both lists.
    WriteBlocks,
    Done,
}

/// Which profile browser lists [`ProfileListBuild`] populates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProfileBuildMode {
    /// Populate both the DNS-pruned list and the full list.
    #[default]
    Both,
    /// Populate only the DNS-pruned list while still computing warnings, tracked names, and
    /// cancellation/drop counters identically to [`Self::Both`].
    PrunedOnly,
}

/// A profile's lists built a bounded step at a time ([`ProfileListBuild::step`]); the DNS oracle
/// is handed in at each step (it may read storage).
pub struct ProfileListBuild {
    allow_src: Vec<Source>,
    block_src: Vec<Source>,
    mode: ProfileBuildMode,
    stage: PStage,
    at: usize,
    seen: HashSet<Arc<str>>,
    /// Kept allows: the source and the text as written (an exception).
    allows: Vec<(usize, Arc<str>)>,
    /// Kept blocks: the source.
    blocks: Vec<usize>,
    /// The kept blocks that may cancel others.
    cancellers: Vec<usize>,
    /// The keys of what the allows cancel exactly.
    allow_keys: HashSet<CancelKey>,
    /// Blocks by bundle.
    index: WarnIndex,
    cancelled: Vec<bool>,
    pruned_seen: HashSet<Arc<str>>,
    out: ProfileLists,
}

impl ProfileListBuild {
    pub fn new(allow: Vec<Source>, block: Vec<Source>) -> Self {
        Self::with_mode(allow, block, ProfileBuildMode::Both)
    }

    pub fn with_mode(allow: Vec<Source>, block: Vec<Source>, mode: ProfileBuildMode) -> Self {
        Self {
            allow_src: allow,
            block_src: block,
            mode,
            stage: PStage::Allows,
            at: 0,
            seen: HashSet::new(),
            allows: Vec::new(),
            blocks: Vec::new(),
            cancellers: Vec::new(),
            allow_keys: HashSet::new(),
            index: WarnIndex::default(),
            cancelled: Vec::new(),
            pruned_seen: HashSet::new(),
            out: ProfileLists::default(),
        }
    }

    fn next(&mut self, stage: PStage) {
        self.stage = stage;
        self.at = 0;
    }

    fn keep_pruned(&mut self, line: Arc<str>) {
        // A `$redirect-rule` written as `$redirect` may equal a rule already kept: each line once.
        if self.pruned_seen.insert(line.clone()) {
            self.out.pruned.push(line);
        }
    }

    /// Does up to `work` of the build (an oracle call counts [`ORACLE_WORK`]); `true` when done.
    pub fn step(&mut self, dns: &mut dyn DnsOracle, work: usize) -> bool {
        let mut done = 0usize;
        while done < work {
            match self.stage {
                PStage::Allows => {
                    let Some(s) = self.allow_src.get(self.at) else {
                        self.next(PStage::Blocks);
                        continue;
                    };
                    match allow_conversion(&parse_browser(&s.text)) {
                        AllowConversion::Written(t) | AllowConversion::Unchanged(t) => {
                            let t: Arc<str> = t.into();
                            if self.seen.insert(t.clone()) {
                                if !self.block_src.is_empty() {
                                    self.allow_keys.extend(parse_browser(&t).cancel_key());
                                }
                                self.allows.push((self.at, t));
                            }
                        }
                        AllowConversion::Dropped => self.out.dropped += 1,
                    }
                    self.at += 1;
                    done += 1;
                }
                PStage::Blocks => {
                    let Some(s) = self.block_src.get(self.at) else {
                        self.seen = HashSet::new();
                        self.next(PStage::Index);
                        continue;
                    };
                    if self.seen.insert(s.text.clone()) {
                        if let Some(key) = parse_browser(&s.text).cancel_key() {
                            self.index.want(key);
                            self.cancellers.push(self.blocks.len());
                        }
                        self.blocks.push(self.at);
                    }
                    self.at += 1;
                    done += 1;
                }
                PStage::Index => {
                    let j = self.at;
                    let Some(si) = self.blocks.get(j) else {
                        self.allow_keys = HashSet::new();
                        self.next(PStage::BetweenBundles);
                        continue;
                    };
                    let src = &self.block_src[*si];
                    let keys = parse_browser(&src.text).cancelled_by();
                    self.cancelled
                        .push(keys.iter().any(|k| self.allow_keys.contains(k)));
                    self.index.add(&keys, j, &src.bundle);
                    self.at += 1;
                    done += 1;
                }
                PStage::BetweenBundles => {
                    // Between block bundles (an exception applies to every list in the browser).
                    let Some(&i) = self.cancellers.get(self.at) else {
                        self.index = WarnIndex::default();
                        self.next(PStage::Defeated);
                        continue;
                    };
                    let src = &self.block_src[self.blocks[i]];
                    let hit = self.index.first_others(&parse_browser(&src.text), &src.bundle);
                    done += 1 + hit.len();
                    if !hit.is_empty() {
                        warn(&mut self.out.warnings, &mut self.out.more_warnings, || {
                            ListWarning {
                                kind: "between_bundles",
                                rule: src.text.to_string(),
                                bundle: src.bundle.to_string(),
                                feed: src.feed.to_string(),
                                detail: hit
                                    .iter()
                                    .map(|k| {
                                        let s = &self.block_src[self.blocks[*k]];
                                        format!("{} ({})", cut(&s.text), s.bundle)
                                    })
                                    .collect(),
                            }
                        });
                    }
                    self.at += 1;
                }
                PStage::Defeated => {
                    // Allows that DNS defeats (condition 1 on the host or every $domain= name).
                    let Some((si, text)) = self.allows.get(self.at) else {
                        self.next(PStage::WriteAllows);
                        continue;
                    };
                    let names = defeat_names(&parse_browser(text));
                    done += 1 + names.len() * ORACLE_WORK;
                    if !names.is_empty() {
                        let by: Vec<Option<String>> = names.iter().map(|n| dns.name_blocked(n)).collect();
                        if by.iter().all(Option::is_some) {
                            let src = &self.allow_src[*si];
                            warn(&mut self.out.warnings, &mut self.out.more_warnings, || {
                                ListWarning {
                                    kind: "allow_defeated",
                                    rule: src.text.to_string(),
                                    bundle: src.bundle.to_string(),
                                    feed: src.feed.to_string(),
                                    detail: by
                                        .into_iter()
                                        .flatten()
                                        .collect::<BTreeSet<_>>()
                                        .into_iter()
                                        .collect(),
                                }
                            });
                        }
                    }
                    self.at += 1;
                }
                PStage::WriteAllows => {
                    let Some((_, text)) = self.allows.get(self.at) else {
                        self.next(PStage::WriteBlocks);
                        continue;
                    };
                    let (text, rule) = (text.clone(), parse_browser(text));
                    let (names, p) = (names_of(&rule), prunable(&rule));
                    if self.mode == ProfileBuildMode::Both {
                        self.out.full.push(text.clone());
                    }
                    self.out.names.extend(names);
                    let keep = match p {
                        Prunable::Never => true,
                        Prunable::Host { host, keep, .. } => {
                            done += ORACLE_WORK;
                            keep || dns.scope_blocked(&host).is_none()
                        }
                        Prunable::All(names) => {
                            done += names.len() * ORACLE_WORK;
                            !names.iter().all(|n| dns.scope_blocked(n).is_some())
                        }
                    };
                    if keep {
                        self.keep_pruned(text);
                    } else {
                        self.out.dns_blocked += 1;
                    }
                    self.at += 1;
                    done += 1;
                }
                PStage::WriteBlocks => {
                    let i = self.at;
                    let Some(si) = self.blocks.get(i) else {
                        self.next(PStage::Done);
                        continue;
                    };
                    self.at += 1;
                    done += 1;
                    if self.cancelled.get(i).copied().unwrap_or(false) {
                        self.out.cancelled += 1;
                        continue;
                    }
                    let text = self.block_src[*si].text.clone();
                    let rule = parse_browser(&text);
                    let (names, p) = (names_of(&rule), prunable(&rule));
                    if self.mode == ProfileBuildMode::Both {
                        self.out.full.push(text.clone());
                    }
                    self.out.names.extend(names);
                    match p {
                        Prunable::Never => self.keep_pruned(text),
                        Prunable::Host { host, redirect, keep } => {
                            done += ORACLE_WORK;
                            if keep || dns.scope_blocked(&host).is_none() {
                                self.keep_pruned(text);
                            } else if let Some(r) = redirect {
                                // The blockers are left out; the redirect fires on its own.
                                self.keep_pruned(r.into());
                            } else {
                                self.out.dns_blocked += 1;
                            }
                        }
                        Prunable::All(names) => {
                            done += names.len() * ORACLE_WORK;
                            if names.iter().all(|n| dns.scope_blocked(n).is_some()) {
                                self.out.dns_blocked += 1;
                            } else {
                                self.keep_pruned(text);
                            }
                        }
                    }
                }
                PStage::Done => return true,
            }
        }
        self.stage == PStage::Done
    }

    pub fn finish(self) -> ProfileLists {
        self.out
    }
}

/// A list's version (bundles.md §8): its build time as `YYYYMMDDHHMM` UTC.
pub fn version(at: &jiff::Timestamp) -> String {
    at.strftime("%Y%m%d%H%M").to_string()
}

/// A list's header (bundles.md §8): title, version ([`version`]), last modified, expires.
pub fn header(title: &str, at: jiff::Timestamp) -> String {
    format!(
        "! Title: {title}\n! Version: {}\n! Last modified: {}\n! Expires: 1 hours\n",
        version(&at),
        at.strftime("%d %b %Y %H:%M UTC"),
    )
}

/// True when a rule's text would be more than one line of a list. A feed's line can hold U+2028 or
/// U+2029, which end a line for a browser's regular expressions: a blocker could read what
/// follows as a directive of its own.
pub fn breaks_line(rule: &str) -> bool {
    rule.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
}

/// How many of a list's `lines` its text `before` doesn't have, and how many of that text's rules
/// are gone. A list has no line twice.
pub fn changed(before: &str, lines: &[Arc<str>]) -> (usize, usize) {
    let mut before: HashSet<&str> = before.lines().filter(|l| !l.starts_with('!')).collect();
    let added = lines.iter().filter(|l| !before.remove(&***l)).count();
    (added, before.len())
}

/// The whole list text.
pub fn text(title: &str, at: jiff::Timestamp, lines: &[Arc<str>]) -> String {
    let mut s = header(title, at);
    for l in lines {
        // Such rules aren't read into a list; guard anyway.
        if breaks_line(l) {
            continue;
        }
        s.push_str(l);
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Golden (F7, F8: a list's version and `Last modified`; plan §5 step 1, unchanged after the
    /// move to jiff).
    #[test]
    fn golden_header() {
        use picket_api::time::golden::{ROWS, ts_from_nanos};
        for r in ROWS {
            let t = ts_from_nanos(r.nanos);
            assert_eq!(version(&t), r.list_version, "{}", r.name);
            let want = format!(
                "! Title: T\n! Version: {}\n! Last modified: {}\n! Expires: 1 hours\n",
                r.list_version, r.list_date
            );
            assert_eq!(header("T", t), want, "{}", r.name);
        }
    }

    fn src(bundle: &str, feed: &str, text: &str) -> Source {
        Source {
            bundle: bundle.into(),
            feed: feed.into(),
            text: text.into(),
        }
    }

    /// Every row of the allow-bundle conversion table (bundles.md §8; build-and-test.md §5
    /// "Browser lists": one fixture per row, fixtures/rules/browser-allow-conversion.tsv).
    #[test]
    fn allow_conversion_table() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/rules/browser-allow-conversion.tsv"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let mut n = 0;
        for line in text.lines() {
            if line.starts_with("//") || line.trim().is_empty() {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            let (rule, want) = (cols[0], cols[1]);
            let out = bundle_list(true, &[src("a", "f", rule)]);
            if want == "DROPPED" {
                assert!(out.lines.is_empty(), "{rule}");
                assert_eq!(out.dropped, 1, "{rule}");
            } else {
                assert_eq!(out.lines, vec![want.into()], "{rule}");
            }
            n += 1;
        }
        assert!(n >= 7, "one fixture per conversion row");
    }

    #[test]
    fn bundle_lists_dedupe_and_warn_between_feeds() {
        let out = bundle_list(
            false,
            &[
                src("b", "f1", "||ads.example/x.js"),
                src("b", "f1", "example.com##.ad"),
                src("b", "f2", "||ads.example/x.js"),
                src("b", "f2", "@@||ads.example/x.js"),
                src("b", "f2", "example.com#@#.ad"),
            ],
        );
        assert_eq!(out.lines.len(), 4, "the shared rule once");
        let kinds: Vec<&str> = out.warnings.iter().map(|w| w.kind).collect();
        assert_eq!(kinds, vec!["between_feeds", "between_feeds"]);
        // Same feed: no warning.
        let out = bundle_list(
            false,
            &[src("b", "f1", "||x.example/a"), src("b", "f1", "@@||x.example/a")],
        );
        assert!(out.warnings.is_empty());
    }

    #[test]
    fn a_rebuilt_list_counts_what_came_and_went() {
        let lines = |rules: &[&str]| -> Vec<Arc<str>> { rules.iter().map(|r| (*r).into()).collect() };
        let before = text(
            "T",
            jiff::Timestamp::UNIX_EPOCH,
            &lines(&["||a^", "||b^", "||c^"]),
        );
        assert_eq!(changed("", &lines(&["||a^", "||b^"])), (2, 0));
        assert_eq!(changed(&before, &lines(&["||c^", "||a^", "||b^"])), (0, 0));
        assert_eq!(
            changed(&before, &lines(&["||b^", "||d^", "||e^", "||f^"])),
            (3, 2)
        );
        assert_eq!(changed(&before, &[]), (0, 3));
    }

    #[test]
    fn warnings_past_the_limit_are_counted() {
        let rules = |f: &str, n: usize| -> Vec<Source> {
            (0..n)
                .map(|i| {
                    src(
                        "b",
                        f,
                        &format!("{}||n{i}.example/x.js", if f == "f2" { "@@" } else { "" }),
                    )
                })
                .collect()
        };
        for (n, more) in [(MAX_WARNINGS, 0), (MAX_WARNINGS + 200, 200)] {
            let out = bundle_list(false, &[rules("f1", n), rules("f2", n)].concat());
            assert_eq!((out.warnings.len(), out.more_warnings), (MAX_WARNINGS, more));
            assert_eq!(out.lines.len(), 2 * n);
        }
    }

    /// A browser's regular expressions take U+2028 and U+2029 as the end of a line.
    #[test]
    fn a_line_with_a_line_break_isnt_written() {
        let line = |c: char| Arc::from(format!("a.example##.ad{c}!#if false"));
        let lines = ['\n', '\r', '\u{2028}', '\u{2029}'].map(line);
        let lines = [&lines[..], &["b.example##.ad".into()]].concat();
        let t = text("T", jiff::Timestamp::UNIX_EPOCH, &lines);
        assert!(t.ends_with("hours\nb.example##.ad\n"), "{t}");
    }

    struct Fake {
        blocked: Vec<&'static str>,
        exact_only: Vec<&'static str>,
    }

    impl DnsOracle for Fake {
        fn scope_blocked(&mut self, n: &str) -> Option<String> {
            self.blocked.contains(&n).then(|| "block-common".to_string())
        }
        fn name_blocked(&mut self, n: &str) -> Option<String> {
            (self.blocked.contains(&n) || self.exact_only.contains(&n)).then(|| "block-common".to_string())
        }
    }

    #[test]
    fn profile_lists_prune_cancel_and_keep_redirects_and_popups() {
        let allow = [
            src("allow-common", "ma", "||good.example/ads.js"),
            src("allow-common", "ma", "||tracker.example^$redirect=noop.js"),
        ];
        let block = [
            src("block-common", "f", "||good.example/ads.js"),
            src("block-common", "f", "||tracker.example/pixel.gif"),
            src("block-common", "f", "||tracker.example^$redirect=noopjs"),
            src("block-common", "f", "||tracker.example^$redirect-rule=noopjs"),
            src("block-common", "f", "||tracker.example^$popup"),
            src("block-common", "f", "*$script,domain=tracker.example"),
            src("block-common", "f", "tracker.example##.banner"),
            src("block-common", "f", "other.example##.banner"),
            src("block-common", "f", "##.generic"),
            src("block-common", "f", "||cdn.example/x.js"),
            src("other", "g", "@@||cdn.example/x.js"),
        ];
        let mut dns = Fake {
            blocked: vec!["tracker.example"],
            exact_only: vec![],
        };
        let out = profile_lists(&allow, &block, &mut dns);
        // The allow's exception is written; the block it cancels exactly isn't.
        assert!(out.full.contains(&"@@||good.example/ads.js".into()));
        assert!(!out.full.contains(&"||good.example/ads.js".into()));
        assert_eq!(out.cancelled, 1);
        assert_eq!(out.dropped, 1, "an allow's $redirect is dropped");
        // Pruned: DNS-blocked host rules go, $redirect stays, $redirect-rule becomes $redirect,
        // $popup stays, $domain= and cosmetic rules on blocked names go, others stay.
        let p = &out.pruned;
        assert!(!p.contains(&"||tracker.example/pixel.gif".into()));
        assert!(p.contains(&"||tracker.example^$redirect=noopjs".into()));
        assert!(
            p.contains(&"||tracker.example^$redirect=noopjs".into())
                && !p.iter().any(|l| l.contains("redirect-rule"))
        );
        assert!(p.contains(&"||tracker.example^$popup".into()));
        assert!(!p.contains(&"*$script,domain=tracker.example".into()));
        assert!(!p.contains(&"tracker.example##.banner".into()));
        assert!(p.contains(&"other.example##.banner".into()));
        assert!(p.contains(&"##.generic".into()));
        // The full list keeps them all, the $redirect-rule as written.
        assert!(
            out.full
                .contains(&"||tracker.example^$redirect-rule=noopjs".into())
        );
        assert!(out.full.contains(&"tracker.example##.banner".into()));
        assert!(out.dns_blocked >= 3);
        // Between bundles: `other`'s exception cancels block-common's rule.
        assert!(
            out.warnings
                .iter()
                .any(|w| w.kind == "between_bundles" && w.bundle == "other")
        );
        assert!(out.names.contains("tracker.example"));
    }

    /// A `$redirect-rule=X` written as `$redirect=X` beside the same `$redirect=X` rule: the
    /// pruned list holds the line once (review round 1, CP14).
    #[test]
    fn a_converted_redirect_rule_is_written_once() {
        let block = [
            src("block-common", "f", "||tracker.example^$redirect=noopjs"),
            src("block-common", "f", "||tracker.example^$redirect-rule=noopjs"),
        ];
        let mut dns = Fake {
            blocked: vec!["tracker.example"],
            exact_only: vec![],
        };
        let out = profile_lists(&[], &block, &mut dns);
        assert_eq!(out.pruned, vec!["||tracker.example^$redirect=noopjs".into()]);
        assert_eq!(out.full.len(), 2);
    }

    /// `$` ends the text in a regex and `\$` is a dollar sign: an allow cancels only the block with
    /// its own spelling, and every rule keeps the one it has.
    #[test]
    fn a_dollar_in_a_regex_stays_as_written() {
        let (end, sign) = (r"domain=/^a\.example$/", r"domain=/^a\.example\$/");
        for (allowed, other) in [(end, sign), (sign, end)] {
            let rule = |d: &str| format!("||good.example/ads.js$script,{d}");
            let allow = [src("allow-common", "ma", &rule(allowed))];
            let block = [
                src("block-common", "bl", &rule(allowed)),
                src("block-common", "bl", &rule(other)),
                src(
                    "block-common",
                    "bl",
                    &format!("||tracker.example^$redirect-rule=noopjs,{allowed}"),
                ),
            ];
            let mut dns = Fake {
                blocked: vec!["tracker.example"],
                exact_only: vec![],
            };
            let out = profile_lists(&allow, &block, &mut dns);
            assert_eq!(out.cancelled, 1, "{allowed}");
            assert_eq!(
                out.pruned.iter().map(|l| &**l).collect::<Vec<_>>(),
                [
                    format!("@@||good.example/ads.js$script,{allowed}"),
                    rule(other),
                    format!("||tracker.example^$redirect=noopjs,{allowed}"),
                ]
            );
        }
    }

    #[test]
    fn an_allow_dns_defeats_warns() {
        let allow = [src("allow-common", "ma", "||blocked.example/a.js")];
        let mut dns = Fake {
            blocked: vec![],
            exact_only: vec!["blocked.example"],
        };
        let out = profile_lists(&allow, &[], &mut dns);
        assert_eq!(out.warnings.len(), 1);
        assert_eq!(out.warnings[0].kind, "allow_defeated");
        assert_eq!(out.warnings[0].detail, vec!["block-common".to_string()]);
    }

    /// The index gives the plain scan's result (review round 2, CR3), on rules that differ in
    /// option order and case, aliases, `important`, `$badfilter`, generic and listed cosmetic
    /// domains, and scriptlet arguments.
    #[test]
    fn indexed_cancellation_equals_the_plain_scan() {
        let texts = [
            "||a.example/x.js$script,domain=B.com|a.com",
            "@@||a.example/x.js$domain=a.com|b.com,script",
            "@@||a.example/x.js$domain=a.com|b.com,script,important",
            "||a.example/x.js$script,domain=a.com|b.com$badfilter",
            "||a.example/x.js$xhr",
            "@@||a.example/x.js$xmlhttprequest",
            "||a.example/x.js$script,domain=a.com|b.com,badfilter",
            "@@||a.example/x.js$script,domain=a.com|b.com,badfilter",
            "a.com,b.com##.ad",
            "a.com,b.com#@#.ad",
            "b.com,a.com#@#.ad",
            "#@#.ad",
            "~a.com#@#.ad",
            "x.com##+js(set, a, 1)",
            "x.com#@#+js(set.js, a, 1)",
            "#@#+js(set, a, 2)",
            "#@#+js(set)",
            "x.com#?#.ad:has(b)",
            "x.com#@?#.ad:has(b)",
            "x.com##^script",
            "x.com#@#^script",
        ];
        let rules: Vec<BrowserRule> = texts.iter().map(|t| parse_browser(t)).collect();
        for scope in [0, 1, 2] {
            let f = |i: usize, j: usize| match scope {
                0 => true,
                1 => i % 2 != j % 2,
                _ => i < j,
            };
            assert_eq!(
                cancellations(&rules, f),
                cancellations_naive(&rules, f),
                "scope {scope}"
            );
        }
        assert!(!cancellations(&rules, |_, _| true).is_empty());
    }

    /// `badfilter` and `important` may be written with a value (`$badfilter=`), which exact
    /// cancellation ignores: the index finds those cancellations too (fuzz crash, issue #708).
    #[test]
    fn index_ignores_values_on_badfilter_and_important() {
        let texts = ["", "$badfilter=", "||a.example^", "@@||a.example^$important=x"];
        let rules: Vec<BrowserRule> = texts.iter().map(|t| parse_browser(t)).collect();
        let naive = cancellations_naive(&rules, |_, _| true);
        assert_eq!(naive, vec![(1, vec![0]), (3, vec![2])]);
        assert_eq!(cancellations(&rules, |_, _| true), naive);
    }

    /// The bundle list the plain scan gives: the lines, and a between-feeds warning naming the
    /// first five rules each canceller cancels.
    fn bundle_by_plain_scan(sources: &[Source]) -> BundleList {
        let mut seen = HashSet::new();
        let kept: Vec<&Source> = sources.iter().filter(|s| seen.insert(s.text.clone())).collect();
        let rules: Vec<BrowserRule> = kept.iter().map(|s| parse_browser(&s.text)).collect();
        let mut warnings: Vec<ListWarning> = cancellations_naive(&rules, |i, j| kept[i].feed != kept[j].feed)
            .into_iter()
            .map(|(i, hit)| ListWarning {
                kind: "between_feeds",
                rule: kept[i].text.to_string(),
                bundle: kept[i].bundle.to_string(),
                feed: kept[i].feed.to_string(),
                detail: hit
                    .iter()
                    .take(5)
                    .map(|&j| format!("{} ({})", kept[j].text, kept[j].feed))
                    .collect(),
            })
            .collect();
        let more_warnings = warnings.len().saturating_sub(MAX_WARNINGS) as u64;
        warnings.truncate(MAX_WARNINGS);
        BundleList {
            lines: kept.iter().map(|s| s.text.clone()).collect(),
            dropped: 0,
            warnings,
            more_warnings,
        }
    }

    /// A profile's full list, cancelled count and warnings as the plain scan gives them.
    fn profile_by_plain_scan(allow: &[Source], block: &[Source]) -> (Vec<Arc<str>>, u64, Vec<ListWarning>) {
        let mut seen = HashSet::new();
        let mut allows = Vec::new();
        for s in allow {
            if let AllowConversion::Written(t) | AllowConversion::Unchanged(t) =
                allow_conversion(&parse_browser(&s.text))
            {
                let t: Arc<str> = t.into();
                if seen.insert(t.clone()) {
                    allows.push(t);
                }
            }
        }
        let blocks: Vec<&Source> = block.iter().filter(|s| seen.insert(s.text.clone())).collect();
        let na = allows.len();
        let rules: Vec<BrowserRule> = allows
            .iter()
            .map(|t| parse_browser(t))
            .chain(blocks.iter().map(|s| parse_browser(&s.text)))
            .collect();
        let mut cancelled = vec![false; blocks.len()];
        for (_, hit) in cancellations_naive(&rules, |i, j| i < na && j >= na) {
            for j in hit {
                cancelled[j - na] = true;
            }
        }
        let warnings = cancellations_naive(&rules[na..], |i, j| blocks[i].bundle != blocks[j].bundle)
            .into_iter()
            .map(|(i, hit)| ListWarning {
                kind: "between_bundles",
                rule: blocks[i].text.to_string(),
                bundle: blocks[i].bundle.to_string(),
                feed: blocks[i].feed.to_string(),
                detail: hit
                    .iter()
                    .take(5)
                    .map(|&k| format!("{} ({})", blocks[k].text, blocks[k].bundle))
                    .collect(),
            })
            .collect();
        let full = allows
            .into_iter()
            .chain(
                blocks
                    .iter()
                    .zip(&cancelled)
                    .filter(|(_, c)| !**c)
                    .map(|(s, _)| s.text.clone()),
            )
            .collect();
        (full, cancelled.iter().filter(|c| **c).count() as u64, warnings)
    }

    /// `abcdefghijklmnop.example` with the letters `i`'s bits pick in upper case: one name in
    /// many spellings, which exact cancellation compares as one.
    fn spell(i: usize) -> String {
        let name: String = "abcdefghijklmnop"
            .chars()
            .enumerate()
            .map(|(k, c)| {
                if i >> k & 1 == 1 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
        format!("{name}.example")
    }

    /// Rule `i` of a mix that shares few cancellation keys among many texts: valueless options
    /// that differ, equivalent spellings (option order, aliases, case), `important`,
    /// `$badfilter`, and cosmetic rules with generic and listed-domain exceptions.
    fn mixed(i: usize) -> String {
        let (d, v) = (spell(i / 13), i / 13);
        match i % 13 {
            0 => format!("||a.example^$script,domain={d}"),
            1 => format!("||a.example^$image,domain={d}"),
            2 => format!("||a.example^$3p,domain={d},script"),
            3 => format!("@@||a.example^$domain={d},script,third-party"),
            4 => format!("@@||a.example^$image,domain={d},important"),
            5 => format!("@@||a.example^$domain={d},script"),
            6 => format!("||a.example^$script,domain={d},badfilter"),
            7 => format!("@@||a.example^$domain={d},script,badfilter"),
            8 => format!("d{v}.example##.ad"),
            9 => format!("#@#+js(set{}, a, 1)", " ".repeat(v % 8)),
            10 => format!("d{v}.example##+js(set.js, a, 1)"),
            11 => format!("d{}.example#@#.ad", v % 3),
            _ => "#@#.ad".to_string(),
        }
    }

    /// Both builders give the plain scan's lists, cancellations and first five warning details:
    /// one source, interleaved sources, more sources than a warning names, and sources in runs.
    #[test]
    fn lists_match_the_plain_scan() {
        let mut seed = 7u64;
        let mut next = move || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) as usize
        };
        for round in 0..24 {
            let sources = [1, 2, 3, 9][round % 4];
            let n = 300 + next() % 300;
            let v: Vec<Source> = (0..n)
                .map(|k| {
                    let i = if round < 4 { k } else { next() % 400 };
                    // Interleaved, or in runs of one source.
                    let s = if round % 2 == 0 {
                        k % sources
                    } else {
                        k * sources / n
                    };
                    src(&format!("b{s}"), &format!("f{s}"), &mixed(i))
                })
                .collect();
            let b = bundle_list(false, &v);
            assert_eq!(b, bundle_by_plain_scan(&v), "round {round}");
            if sources > 1 {
                assert!(b.warnings.iter().any(|w| w.detail.len() == 5), "round {round}");
            }
            let allow: Vec<Source> = v.iter().step_by(5).cloned().collect();
            let block: Vec<Source> = v
                .iter()
                .enumerate()
                .filter(|(k, _)| k % 5 != 0)
                .map(|(_, s)| s.clone())
                .collect();
            let p = profile_lists(&allow, &block, &mut NoDns);
            let (full, cancelled, warnings) = profile_by_plain_scan(&allow, &block);
            assert_eq!(p.full, full, "round {round}");
            assert_eq!(p.cancelled, cancelled, "round {round}");
            assert!(cancelled > 0, "round {round}");
            let (first, more) = warnings.split_at(warnings.len().min(MAX_WARNINGS));
            assert_eq!(
                (p.warnings.as_slice(), p.more_warnings),
                (first, more.len() as u64)
            );
        }
    }

    /// Steps of 2,048 work a bundle list and a profile list take, with 20 keys that each have
    /// `m` blocks and `m` exceptions, from `sources` interleaved feeds (bundle list) or block
    /// bundles (profile list, which also has `m` allows of each key, cancelling every block). A
    /// step holds more than one rule's plain scan of its group, so the step count follows the
    /// total work.
    fn steps(m: usize, sources: usize) -> (usize, usize) {
        let work = 2_048;
        let (mut rules, mut allow) = (Vec::new(), Vec::new());
        for key in 0..20 {
            for i in 0..m {
                let s = format!("s{}", i % sources);
                let d = spell(i);
                rules.push(src(&s, &s, &format!("||k{key}.example^$script,domain={d}")));
                rules.push(src(&s, &s, &format!("@@||k{key}.example^$domain={d},script")));
                allow.push(src(
                    "allow",
                    "allow",
                    &format!("||k{key}.example^$script,domain={d}"),
                ));
            }
        }
        let mut b = BundleListBuild::new(false, rules.clone());
        let mut bundle_steps = 1;
        while !b.step(work) {
            bundle_steps += 1;
        }
        let mut p = ProfileListBuild::new(allow, rules);
        let mut profile_steps = 1;
        while !p.step(&mut NoDns, work) {
            profile_steps += 1;
        }
        assert_eq!(p.finish().cancelled, 20 * m as u64);
        (bundle_steps, profile_steps)
    }

    /// Twice the exceptions against twice the rules of their key is twice the work, not four
    /// times, in one source and in interleaved ones.
    #[test]
    fn doubling_both_sides_doubles_the_work() {
        for sources in [1, 4] {
            let (b1, p1) = steps(400, sources);
            let (b2, p2) = steps(800, sources);
            assert!(
                b2 <= 2 * b1 + 2,
                "bundle list, {sources} sources: {b1} then {b2} steps"
            );
            assert!(
                p2 <= 2 * p1 + 2,
                "profile list, {sources} sources: {p1} then {p2} steps"
            );
        }
    }

    /// A list with a million rules must fit in memory: a rule is filed only under a key that some
    /// exception has, and its text isn't copied.
    #[test]
    fn only_what_a_canceller_asks_for_is_filed() {
        let mut rules: Vec<Source> = (0..100)
            .map(|i| src("b1", "f1", &format!("||n{i}.example/x.js")))
            .collect();
        rules.push(src("b2", "f2", "@@||n7.example/x.js"));
        let mut b = BundleListBuild::new(false, rules.clone());
        while b.stage < 2 {
            b.step(1);
        }
        assert_eq!(b.index.by_key.len(), 1);
        assert!(Arc::ptr_eq(&b.out.lines[7], &rules[7].text));
        let mut p = ProfileListBuild::new(Vec::new(), rules.clone());
        while p.stage != PStage::BetweenBundles {
            p.step(&mut NoDns, 1);
        }
        assert_eq!(p.index.by_key.len(), 1);
        while !p.step(&mut NoDns, 1) {}
        let p = p.finish();
        assert_eq!(p.warnings.len(), 1);
        for list in [&p.full, &p.pruned] {
            assert!(Arc::ptr_eq(&list[7], &rules[7].text));
        }
    }

    /// An exception whose key has thousands of rules, in its own feed or bundle and in others,
    /// costs a step no more than any rule: every step of the warning passes moves past at least
    /// two exceptions, however large the key's group.
    #[test]
    fn a_large_group_does_not_hold_a_step() {
        let work = 2 * (1 + SHOWN);
        let mut rules: Vec<Source> = (0..4_000)
            .map(|i| {
                let s = if i % 2 == 0 { "s1" } else { "s2" };
                src(s, s, &format!("||a.example^$script,domain={}", spell(i)))
            })
            .collect();
        rules.extend(
            (0..1_000).map(|i| src("s1", "s1", &format!("@@||a.example^$domain={},script", spell(i)))),
        );
        let mut b = BundleListBuild::new(false, rules.clone());
        let mut checked = 0;
        loop {
            let (stage, at) = (b.stage, b.at);
            if b.step(work) {
                break;
            }
            if stage == 2 {
                assert!(b.at >= at + 2, "bundle list: a step moved from {at} to {}", b.at);
                checked += 1;
            }
        }
        let mut p = ProfileListBuild::new(Vec::new(), rules);
        loop {
            let (stage, at) = (p.stage, p.at);
            if p.step(&mut NoDns, work) {
                break;
            }
            if stage == PStage::BetweenBundles && p.stage == PStage::BetweenBundles {
                assert!(p.at >= at + 2, "profile list: a step moved from {at} to {}", p.at);
                checked += 1;
            }
        }
        assert!(checked > 600, "{checked}");
    }

    /// An exception meets only its candidates: 20,000 cosmetic rules and as many exceptions on
    /// other domains are linear work (the plain scan was quadratic, CR3).
    #[test]
    fn many_exceptions_of_one_selector_are_linear() {
        let mut v = Vec::new();
        for i in 0..20_000 {
            v.push(src("b", "f1", &format!("d{i}.example##.ad")));
        }
        for i in 0..20_000 {
            v.push(src("b", "f2", &format!("e{i}.example#@#.ad")));
        }
        let t = std::time::Instant::now();
        let out = bundle_list(false, &v);
        let p = profile_lists(&[], &v, &mut NoDns);
        assert!(out.warnings.is_empty() && p.full.len() == 40_000);
        assert!(
            t.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            t.elapsed()
        );
    }

    /// Building a step at a time gives what one go gives.
    #[test]
    fn steps_give_the_same_lists() {
        let allow = [
            src("allow-common", "ma", "||good.example/ads.js"),
            src("allow-common", "ma", "||blocked.example/a.js"),
        ];
        let block = [
            src("block-common", "f", "||good.example/ads.js"),
            src("block-common", "f", "||tracker.example/pixel.gif"),
            src("block-common", "f", "||tracker.example^$redirect-rule=noopjs"),
            src("block-common", "f", "tracker.example##.banner"),
            src("other", "g", "@@||tracker.example/pixel.gif"),
        ];
        let mut dns = Fake {
            blocked: vec!["tracker.example"],
            exact_only: vec!["blocked.example"],
        };
        let whole = profile_lists(&allow, &block, &mut dns);
        let mut b = ProfileListBuild::new(allow.to_vec(), block.to_vec());
        let mut steps = 0;
        while !b.step(&mut dns, 1) {
            steps += 1;
        }
        assert!(steps > 10);
        assert_eq!(b.finish(), whole);
        let mut po =
            ProfileListBuild::with_mode(allow.to_vec(), block.to_vec(), ProfileBuildMode::PrunedOnly);
        while !po.step(&mut dns, 1) {}
        let po = po.finish();
        assert!(po.full.is_empty());
        assert_eq!(po.pruned, whole.pruned);
        assert_eq!(po.cancelled, whole.cancelled);
        assert_eq!(po.dropped, whole.dropped);
        assert_eq!(po.dns_blocked, whole.dns_blocked);
        assert_eq!(po.warnings, whole.warnings);
        assert_eq!(po.names, whole.names);
        let whole = bundle_list(false, &block);
        let mut b = BundleListBuild::new(false, block.to_vec());
        while !b.step(1) {}
        assert_eq!(b.finish(), whole);
    }

    #[test]
    fn headers() {
        let at = "2026-11-21T09:05:00Z".parse::<jiff::Timestamp>().unwrap();
        let t = text(
            "Picket block-common",
            at,
            &["||a.example/x".into(), "bad\nline".into()],
        );
        assert!(t.starts_with("! Title: Picket block-common\n! Version: 202611210905\n"));
        assert!(t.contains("! Expires: 1 hours\n"));
        assert!(t.ends_with("||a.example/x\n"));
    }
}
