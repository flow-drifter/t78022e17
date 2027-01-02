//! Feed-local exceptions of a block bundle (`docs/decisions/0310-feed-local-exceptions.md`).
//!
//! An exception (`@@`) of a block bundle cancels blocks of its own feed only. The compiler doesn't
//! publish it as an allow, which every feed's blocks would meet: it narrows or removes the blocks
//! of its feed that it cancels, and a block above the exempt names carries them as [`Exclusions`].
//!
//! - [`Reach`] is what one exception exempts, when an indexed block can carry it.
//! - [`LocalExceptions`] indexes one feed's exceptions, and gives what is left of a block of that
//!   feed: [`LocalExceptions::restrict`] for a key, [`LocalExceptions::ranges_left`] for addresses,
//!   [`LocalExceptions::cancels_pattern`] for a wildcard or regular expression.
//!
//! Anything else is [`Unsupported`]: the block stays whole, so the bundle may block more than the
//! feed alone would, never less. Which pairs of an exception and a block are supported depends on
//! the two rules alone ([`carries`]), so a matcher over a few candidate rules decides as the
//! compiled bundle does. The one exception is a block with more than [`MAX_EXCLUSIONS`]
//! ([`Restricted::cut`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::ops::Bound;
use std::sync::{Arc, Mutex, PoisonError};

use picket_api::names::is_ordinary_label;
use serde::{Deserialize, Serialize};

use crate::badfilter::{BadfilterEffect, keyed_equivalent};
use crate::flags::{Flags, Level};
use crate::ip::{IpRange, go_ip_string};
use crate::name::{RuleName, is_key_byte, labels_within, labels_within_str, reverse_dotted};
use crate::rule::{Kind, RichRule, Rule};

/// The most exclusions one block carries. They are compared one by one when a query meets the
/// block's key. Past it the block keeps those that sort first ([`Restricted::cut`]).
pub const MAX_EXCLUSIONS: usize = 1024;

/// The names a block doesn't apply to, by how each is compared. Names are compared by whole labels
/// and never read as address text, unlike `$denyallow`'s.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Exclusions {
    /// The name itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact: Vec<RuleName>,
    /// Every name below it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub below: Vec<RuleName>,
    /// The name and every name below it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subtree: Vec<RuleName>,
    /// The name, and the names below it whose further labels hold only letters, digits, `-` and
    /// `_` (`@@||name^|`: urlfilter's `||` accepts no other byte before the name).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ordinary: Vec<RuleName>,
    /// The names a wildcard matches ([`glob_matches`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub globs: Vec<String>,
}

impl Exclusions {
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.exact
            .len()
            .saturating_add(self.below.len())
            .saturating_add(self.subtree.len())
            .saturating_add(self.ordinary.len())
            .saturating_add(self.globs.len())
    }

    /// True when the block doesn't apply to this name (`text`: its AdGuard text form).
    pub fn covers(&self, labels: &[&[u8]], text: &str) -> bool {
        self.exact.iter().any(|n| is_name(labels, n.as_str()))
            || self.below.iter().any(|n| is_below(labels, n.as_str()))
            || self.subtree.iter().any(|n| labels_within(labels, n))
            || self
                .ordinary
                .iter()
                .any(|n| is_ordinary_within(labels, n.as_str()))
            || self.globs.iter().any(|g| is_glob_match(g, labels, text))
    }

    fn push(&mut self, r: &Reach) {
        match r {
            Reach::Exact(n) => self.exact.push(n.clone()),
            Reach::Below(n) => self.below.push(n.clone()),
            Reach::Subtree(n) => self.subtree.push(n.clone()),
            Reach::Ordinary(n) => self.ordinary.push(n.clone()),
            Reach::Glob { glob, .. } => self.globs.push(glob.clone()),
        }
    }

    /// Sorts each list, so equal sets are equal values whatever order the rules came in.
    fn normalise(&mut self) {
        for v in [
            &mut self.exact,
            &mut self.below,
            &mut self.subtree,
            &mut self.ordinary,
        ] {
            v.sort();
            v.dedup();
        }
        self.globs.sort();
        self.globs.dedup();
    }
}

fn label_count(name: &str) -> usize {
    name.split('.').count()
}

/// True when `labels` are exactly `name`.
pub fn is_name(labels: &[&[u8]], name: &str) -> bool {
    labels.len() == label_count(name) && labels_within_str(labels, name)
}

/// True when `labels` are strictly below `name`.
pub fn is_below(labels: &[&[u8]], name: &str) -> bool {
    labels.len() > label_count(name) && labels_within_str(labels, name)
}

/// True when `labels` are `name`, or below it with only ordinary labels before it.
pub fn is_ordinary_within(labels: &[&[u8]], name: &str) -> bool {
    labels_within_str(labels, name)
        && labels
            .get(..labels.len().saturating_sub(label_count(name)))
            .unwrap_or(&[])
            .iter()
            .all(|l| is_ordinary_label(l))
}

/// The fixed name a glob ends with (`example.com` of `api-v*.example.com`).
fn glob_ending(glob: &str) -> Option<&str> {
    Some(glob.rsplit_once('*')?.1.split_once('.')?.1)
}

/// True when `glob` matches the name `labels` (`text`: its AdGuard text form) and the name is, by
/// whole labels, at or below the glob's ending: the keys at, above and below that ending are the
/// ones that carry it, and a dot inside a label can look like more.
pub fn is_glob_match(glob: &str, labels: &[&[u8]], text: &str) -> bool {
    glob_ending(glob).is_some_and(|end| labels_within_str(labels, end)) && glob_matches(glob, text)
}

/// True when `glob` (literals with `*` between them, `api-v*.example.com`) matches the whole of
/// `text`, a name in AdGuard's text form, as urlfilter's regex for `||<glob>^|` does. A `*` takes
/// any bytes, dots included, or none; before the first literal only ordinary labels may stand.
/// Linear in the text for each literal, with nothing to compile or allocate.
///
/// urlfilter's `^` also takes one separator byte: the regex matches `api-v1.example.com!` too, and
/// without the `|` any text holding one there. No name ending in the glob's own last label is the
/// former; the latter holds such a byte inside a label, and stays blocked.
pub fn glob_matches(glob: &str, text: &str) -> bool {
    let t = text.as_bytes();
    let mut parts = glob.split('*').map(str::as_bytes);
    let (Some(first), Some(last)) = (parts.next(), parts.next_back()) else {
        return false;
    };
    // The leftmost place the first literal fits leaves the most text for the rest, which a `*`
    // precedes.
    let mut at = 0usize;
    let mut pos = loop {
        let Some(rest) = t.get(at..) else { return false };
        if rest.starts_with(first) {
            break at.saturating_add(first.len());
        }
        let Some(dot) = rest.iter().position(|&b| b == b'.') else {
            return false;
        };
        if !is_ordinary_label(rest.get(..dot).unwrap_or(&[])) {
            return false;
        }
        at = at.saturating_add(dot).saturating_add(1);
    };
    for p in parts {
        let Some(i) = find(t, p, pos) else { return false };
        pos = i.saturating_add(p.len());
    }
    t.len() >= pos.saturating_add(last.len()) && t.ends_with(last)
}

/// The first place `needle` occurs in `t` from `from` on.
fn find(t: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() {
        return (from <= t.len()).then_some(from);
    }
    t.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| from.saturating_add(i))
}

/// The glob, with one star for each run of them, of a wildcard pattern written `||…*….name^|` or `||…*….name^`, and the name its matches
/// end with, by whole labels: `trbo.com` for `||api-v*.trbo.com^|`. That name bounds the keys the
/// exception can meet, so one of a single label (`||ads*.com^`) doesn't count.
fn glob_of(pattern: &str) -> Option<(RuleName, String)> {
    let body = pattern.strip_prefix("||")?;
    let glob = body.strip_suffix("^|").or_else(|| body.strip_suffix('^'))?;
    if !glob.bytes().all(|b| is_key_byte(b) || b == b'.' || b == b'*') {
        return None;
    }
    let name = glob_ending(glob)?;
    let name = RuleName::parse(name).ok().filter(|n| n.as_str() == name)?;
    if name.label_count() < 2 {
        return None;
    }
    let mut text = String::with_capacity(glob.len());
    for c in glob.chars() {
        if c != '*' || !text.ends_with('*') {
            text.push(c);
        }
    }
    Some((name, text))
}

/// Why no indexed block can carry an exception, or a block can't carry it.
#[derive(
    schemars::JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Unsupported {
    /// It has `$dnstype`, `$client`, `$ctag` or `$denyallow`, or a `$badfilter` with one of them
    /// cancels it for some queries.
    Conditional,
    /// A regular expression.
    Regex,
    /// A wildcard pattern that isn't `||…*….name^` with a fixed ending of at least two labels.
    Wildcard,
    /// The block is a wildcard or a regular expression.
    PatternBlock,
    /// The block is an IP rule and the exception matches the address's text.
    AddressText,
    /// The block has more exceptions than one block can carry.
    TooMany,
}

/// What an exception exempts, for the blocks at, above and below its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    Exact(RuleName),
    Below(RuleName),
    Subtree(RuleName),
    /// [`Exclusions::ordinary`].
    Ordinary(RuleName),
    /// [`Exclusions::globs`], with the name every match ends with.
    Glob {
        anchor: RuleName,
        glob: String,
    },
}

impl Reach {
    /// What `rule`, an exception with a name or a pattern, exempts. `Ok(None)`: no names (it isn't an
    /// exception a block can meet, or is an address range).
    pub fn of(rule: &Rule) -> Result<Option<Reach>, Unsupported> {
        if !is_local_exception(rule) {
            return Ok(None);
        }
        if rule.kind == Kind::Regex {
            return Err(match rule.spec.glob {
                Some(_) => Unsupported::Wildcard,
                None => Unsupported::Regex,
            });
        }
        if rule.spec.has_restriction() {
            return Err(Unsupported::Conditional);
        }
        let (name, flags) = match rule.kind {
            Kind::Name | Kind::IpLiteral => match rule.name() {
                Some(n) => (n, rule.flags),
                None => return Ok(None),
            },
            Kind::Pattern => match keyed_equivalent(rule) {
                Some((n, f)) if f.intersects(Flags::ALL_SUBS) => return Ok(Some(Reach::Ordinary(n))),
                Some((n, f)) => (n, f),
                None => {
                    if let Some(name) = ipv4_name(&rule.key) {
                        return Ok(Some(Reach::Exact(name)));
                    }
                    return glob_of(&rule.key)
                        .map(|(anchor, glob)| Some(Reach::Glob { anchor, glob }))
                        .ok_or(Unsupported::Wildcard);
                }
            },
            _ => return Ok(None),
        };
        Ok(
            match (
                flags.intersects(Flags::ALL_EXACT),
                flags.intersects(Flags::ALL_SUBS),
            ) {
                (true, true) => Some(Reach::Subtree(name)),
                (true, false) => Some(Reach::Exact(name)),
                (false, true) => Some(Reach::Below(name)),
                (false, false) => None,
            },
        )
    }

    /// The name every exempt name is at or below.
    pub fn anchor(&self) -> &RuleName {
        match self {
            Reach::Exact(n) | Reach::Below(n) | Reach::Subtree(n) | Reach::Ordinary(n) => n,
            Reach::Glob { anchor, .. } => anchor,
        }
    }

    pub fn covers(&self, labels: &[&[u8]], text: &str) -> bool {
        match self {
            Reach::Exact(n) => is_name(labels, n.as_str()),
            Reach::Below(n) => is_below(labels, n.as_str()),
            Reach::Subtree(n) => labels_within(labels, n),
            Reach::Ordinary(n) => is_ordinary_within(labels, n.as_str()),
            Reach::Glob { glob, .. } => is_glob_match(glob, labels, text),
        }
    }
}

/// True for the exceptions that cancel blocks: not a `$badfilter` rule, nor `@@…$dnsrewrite`, which
/// cancels rewrites of the whole bundle.
pub fn is_local_exception(rule: &Rule) -> bool {
    rule.is_exception()
        && !rule.is_badfilter()
        && !rule.is_rewrite()
        && !rule.kind.is_browser()
        && !rule.spec.matches_nothing
}

/// The address a pattern spells out as the matcher writes it, anchored or not (`||2001:db8::1^`,
/// `192.0.2.1`). Without anchors the pattern also matches longer texts (`192.0.2.10`), and after an
/// IPv6 address `^` matches a `:`; an exception exempts the address it names and no other.
pub fn address_text(pattern: &str) -> Option<IpAddr> {
    let body = pattern.strip_prefix('|').unwrap_or(pattern);
    let body = body.strip_prefix('|').unwrap_or(body);
    let body = body.strip_suffix('|').unwrap_or(body);
    let body = body.strip_suffix('^').unwrap_or(body);
    let ip = body.parse().ok()?;
    go_ip_string(ip).eq_ignore_ascii_case(body).then_some(ip)
}

/// The patterns that [`address_text`] reads as `ip`, in lowercase, and in uppercase where that differs.
pub fn address_patterns(ip: IpAddr) -> Vec<String> {
    let text = go_ip_string(ip);
    let mut out = Vec::new();
    for start in ["", "|", "||"] {
        for end in ["", "^", "|", "^|"] {
            out.push(format!("{start}{text}{end}"));
        }
    }
    let upper = out.iter().map(|p| p.to_ascii_uppercase());
    let upper: Vec<String> = upper.filter(|p| !out.contains(p)).collect();
    out.extend(upper);
    out
}

/// The IPv4 address of [`address_text`], as the name that reads as it.
fn ipv4_name(pattern: &str) -> Option<RuleName> {
    let ip = address_text(pattern).filter(IpAddr::is_ipv4)?;
    RuleName::parse(&ip.to_string()).ok()
}

/// The name that every name a supported exception exempts ends with ([`Reach::anchor`]), of an
/// exception or of a `$badfilter` rule on one. When either comes or goes, the blocks that change
/// are its feed's at that name, above it and below it. A rule no block can carry may have an
/// anchor too: its conditions aren't looked at, since a `$badfilter` with some cancels an
/// exception without them.
pub fn anchor(rule: &Rule) -> Option<RuleName> {
    if !rule.is_exception() || rule.kind.is_browser() {
        return None;
    }
    match rule.key_kind() {
        Kind::Name | Kind::IpLiteral => rule.name(),
        Kind::Pattern => {
            if let Some(name) = glob_of(&rule.key).map(|g| g.0).or_else(|| ipv4_name(&rule.key)) {
                return Some(name);
            }
            let body = rule.key.strip_prefix('|')?;
            let body = body.strip_prefix('|').unwrap_or(body);
            let body = body.strip_suffix("^|").or_else(|| body.strip_suffix('^'))?;
            RuleName::parse_kept(body).ok().filter(|n| n.as_str() == body)
        }
        _ => None,
    }
}

/// The addresses an exception exempts as an IP rule or as one address's text (`@@||192.0.2.1^|`,
/// `@@||2001:db8::1^`).
pub fn exempt_addresses(rule: &Rule) -> Option<IpRange> {
    (is_local_exception(rule) && !rule.spec.has_restriction())
        .then(|| address_of(rule))
        .flatten()
}

/// The addresses that `rule` is written for, whatever it does with them: those of an IP rule, or one as the name of
/// a hosts row (`0.0.0.0 192.0.2.1`) or as a pattern ([`address_text`]).
pub fn address_of(rule: &Rule) -> Option<IpRange> {
    let one = |name: &RuleName| {
        let ip = IpAddr::V4(name.as_str().parse::<Ipv4Addr>().ok()?);
        (go_ip_string(ip) == name.as_str()).then(|| IpRange::single(ip))
    };
    match rule.kind {
        Kind::IpLiteral | Kind::IpRange => rule.ip_range(),
        Kind::Name if rule.flags.intersects(Flags::ALL_EXACT) => one(&rule.name()?),
        Kind::Pattern => address_text(&rule.key).map(IpRange::single),
        _ => None,
    }
}

/// True for the exceptions that can cancel a wildcard or regular expression of the same text.
fn is_pattern_exception(rule: &Rule) -> bool {
    rule.kind.is_pattern() && is_local_exception(rule) && !rule.spec.has_restriction()
}

/// True when exception `e` has the text of `b`, a wildcard or regular expression: one matches
/// whatever the other does.
pub fn same_pattern(e: &Rule, b: &Rule) -> bool {
    is_pattern_exception(e) && lifted_patterns(e).any(|(kind, key)| kind == b.kind && key == b.key)
}

/// The kinds and keys of the patterns that exception `e` has the text of. `@@ads*.example.com` is an
/// exception of a hostname glob, and the same text with options (`ads*.example.com$dnstype=A`) is AdGuard's
/// wildcard.
pub(crate) fn lifted_patterns(e: &Rule) -> impl Iterator<Item = (Kind, &str)> {
    let wildcard = e.spec.glob.as_ref().and(e.spec.pattern.as_deref());
    std::iter::once((e.kind, e.key.as_str())).chain(wildcard.map(|text| (Kind::Pattern, text)))
}

/// Why exception `e` leaves a block of its feed whole, for a report on one that does.
pub fn unsupported_cause(e: &Rule) -> Unsupported {
    match Reach::of(e) {
        // An IPv6 address, which is taken out of every IP rule.
        Err(Unsupported::Wildcard) if address_text(&e.key).is_some() => Unsupported::PatternBlock,
        Err(cause) => cause,
        // Only an IP rule's range is met through a name's last octets.
        Ok(Some(r)) if r.anchor().labels().all(|l| l.parse::<u8>().is_ok()) => Unsupported::AddressText,
        Ok(_) => Unsupported::PatternBlock,
    }
}

/// True when `a` and `b` (reversed names) are one name or one is below the other.
pub(crate) fn related(a: &str, b: &str) -> bool {
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    long.strip_prefix(short)
        .is_some_and(|r| r.is_empty() || r.starts_with('.'))
}

/// True when the compiled bundle takes exception `e` into account at block `b`, met through its
/// key or as an address range (`by_address`): both of one feed, `e` without a `$badfilter` that
/// touches it. The caller checks that both match the name or address.
pub fn carries(e: &Rule, b: &Rule, by_address: bool) -> bool {
    let exempts = || exempt_addresses(e).is_some();
    carries_at(e, b, by_address, exempts, || {
        let (at, key) = (reversed_name(e), reversed_name(b));
        at.zip(key).is_some_and(|(at, key)| related(&at, &key))
    })
}

/// The reversed name by which [`carries`] and [`misses_address`] compare a rule: the anchor of an
/// exception that a block can carry, and the name of a block's key.
pub(crate) fn reversed_name(r: &Rule) -> Option<String> {
    if r.is_exception() {
        return Some(Reach::of(r).ok()??.anchor().reversed());
    }
    matches!(r.key_kind(), Kind::Name | Kind::HostMapping | Kind::IpLiteral)
        .then(|| r.name())?
        .map(|n| n.reversed())
}

/// [`carries`] for a caller that compares many pairs: `exempts` tells whether `e` has
/// [`exempt_addresses`], and `names_meet` whether the [`reversed_name`]s of the two are [`related`].
pub(crate) fn carries_at(
    e: &Rule,
    b: &Rule,
    by_address: bool,
    exempts: impl FnOnce() -> bool,
    names_meet: impl FnOnce() -> bool,
) -> bool {
    let outranks = e
        .level()
        .zip(b.level())
        .is_some_and(|(el, bl)| el.is_allow() && !bl.is_allow() && el < bl);
    outranks
        && if by_address {
            exempts()
        } else {
            same_pattern(e, b) || names_meet()
        }
}

/// True when `b` blocks one address, which exception `e` names by its last octets: `@@||3.4^`
/// exempts the name `1.2.3.4`, but the address stays blocked.
///
/// `at` and `key`: the [`reversed_name`]s of the two.
pub(crate) fn misses_address(b: &Rule, at: &str, key: &str) -> bool {
    b.kind == Kind::IpLiteral && at.len() < key.len() && related(at, key)
}

/// What the exceptions leave of one block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Restricted {
    /// The forms left, empty when nothing of the block is.
    pub flags: Flags,
    pub except: Exclusions,
    /// The block has more than [`MAX_EXCLUSIONS`], or is of one name that only globs could exempt and has
    /// more of them above it: the exceptions whose reversed name sorts at or after this one don't apply to it.
    pub cut: Option<String>,
}

#[derive(Clone, Debug)]
struct Named {
    level: Level,
    reach: Reach,
}

fn is_glob(n: &Named) -> bool {
    matches!(n.reach, Reach::Glob { .. })
}

/// One feed's exceptions, by reversed name.
#[derive(Clone, Debug, Default)]
pub struct LocalExceptions {
    by_name: BTreeMap<String, Vec<Named>>,
    /// The addresses exempt from ordinary blocks, and those exempt from `$important` ones too: each in
    /// address order, IPv4 first, with ranges that meet joined.
    exempt: Arc<[IpRange]>,
    exempt_important: Arc<[IpRange]>,
    /// The highest of each pattern's exceptions, by its kind and text.
    patterns: HashMap<(Kind, String), Level>,
    /// What [`Self::apply`] found last.
    last: Arc<Mutex<LastRestricted>>,
}

/// What is left of the blocks of one key, by level and forms. A list can have many blocks there, and many
/// exceptions below it that each would have to look at.
#[derive(Debug, Default)]
struct LastRestricted {
    key: String,
    left: Vec<((Level, Flags), Restricted)>,
}

impl LocalExceptions {
    /// The index of the exceptions among `rules`, one feed's, each with what the feed's
    /// `$badfilter` rules do to it. Rules of other kinds are passed over.
    pub fn of<'a>(rules: impl IntoIterator<Item = (&'a Rule, &'a BadfilterEffect)>) -> LocalExceptions {
        let mut out = LocalExceptions::default();
        let mut addresses: Vec<(IpRange, Level)> = Vec::new();
        for (r, effect) in rules {
            let Some(level) = r.level().filter(|_| *effect == BadfilterEffect::Kept) else {
                continue;
            };
            if let Ok(Some(reach)) = Reach::of(r) {
                out.by_name
                    .entry(reach.anchor().reversed())
                    .or_default()
                    .push(Named { level, reach });
            }
            if let Some(range) = exempt_addresses(r) {
                addresses.push((range, level));
            }
            if is_pattern_exception(r) {
                for (kind, key) in lifted_patterns(r) {
                    let at = out.patterns.entry((kind, key.to_string())).or_insert(level);
                    *at = level.min(*at);
                }
            }
        }
        // Wider scopes first, so what they cover isn't kept twice.
        for v in out.by_name.values_mut() {
            v.sort_by_key(|n| match n.reach {
                Reach::Subtree(_) => 0u8,
                Reach::Ordinary(_) => 1,
                Reach::Below(_) => 2,
                Reach::Exact(_) => 3,
                Reach::Glob { .. } => 4,
            });
        }
        addresses.sort_unstable_by_key(|(r, _)| (!r.v4, r.first));
        let of = |block: Level| joined(addresses.iter().filter(|(_, l)| *l < block).map(|(r, _)| *r));
        out.exempt = of(Level::Block);
        out.exempt_important = of(Level::ImportantBlock);
        out
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty() && self.exempt.is_empty() && self.patterns.is_empty()
    }

    /// The bytes the index takes, approximately.
    pub fn bytes(&self) -> usize {
        let named = |n: &Named| {
            let glob = match &n.reach {
                Reach::Glob { glob, .. } => glob.len(),
                _ => 0,
            };
            n.reach.anchor().as_str().len().saturating_add(glob)
        };
        let names = self.by_name.iter().map(|(k, v)| {
            v.iter()
                .map(named)
                .sum::<usize>()
                .saturating_add(v.capacity().saturating_mul(size_of::<Named>()))
                .saturating_add(size_of::<(String, Vec<Named>)>())
                .saturating_add(k.len())
        });
        let patterns = self
            .patterns
            .keys()
            .map(|(_, text)| size_of::<((Kind, String), Level)>().saturating_add(text.len()));
        let ranges = self.exempt.len().saturating_add(self.exempt_important.len());
        names
            .chain(patterns)
            .sum::<usize>()
            .saturating_add(ranges.saturating_mul(size_of::<IpRange>()))
    }

    /// True when an exception with the text of `rule`, a wildcard or regular expression, cancels it
    /// ([`same_pattern`]).
    pub fn cancels_pattern(&self, rule: &Rule) -> bool {
        !rule.is_rewrite()
            && rule.level().is_some_and(|level| {
                self.patterns
                    .get(&(rule.kind, rule.key.clone()))
                    .is_some_and(|e| *e < level)
            })
    }

    /// The keys whose blocks, or the blocks below them, may have more than [`MAX_EXCLUSIONS`]: every
    /// other block carries all of its feed's exceptions.
    pub fn crowded(&self) -> Vec<&str> {
        if self.by_name.values().map(Vec::len).sum::<usize>() <= MAX_EXCLUSIONS {
            return Vec::new();
        }
        // Per key, the exceptions at or below it, those above it added at the end.
        let mut near: BTreeMap<&str, usize> = BTreeMap::new();
        for (at, named) in &self.by_name {
            for k in ancestors(at) {
                let n = near.entry(k).or_default();
                *n = n.saturating_add(named.len());
            }
        }
        near.into_iter()
            .filter(|(k, n)| {
                let above = ancestors(k)
                    .filter(|a| a.len() < k.len())
                    .filter_map(|a| self.by_name.get(a))
                    .map(Vec::len)
                    .sum::<usize>();
                n.saturating_add(above) > MAX_EXCLUSIONS
            })
            .map(|(k, _)| k)
            .collect()
    }

    /// The keys whose blocks may carry exclusions of their own: every exception's name and those
    /// above it. A block anywhere else carries one of [`Self::carried_below`].
    pub fn names_and_above(&self) -> impl Iterator<Item = &str> {
        self.by_name.keys().flat_map(|k| ancestors(k))
    }

    /// The names whose exceptions the blocks below them carry.
    pub fn carried_from(&self) -> impl Iterator<Item = &str> {
        let carries = |n: &Named| matches!(n.reach, Reach::Ordinary(_) | Reach::Glob { .. });
        let names = self.by_name.iter().filter(move |(_, v)| v.iter().any(carries));
        names.map(|(k, _)| k.as_str())
    }

    /// The conditions of the blocks that carry exclusions only from exceptions above them, which all
    /// the blocks below one exception's name share, with that name.
    pub fn carried_below(&self) -> impl Iterator<Item = (&str, RichRule)> + '_ {
        self.carried_from().flat_map(move |k| {
            // No name has this label, so no exception is at it or below it.
            let below = format!("{k}.\0");
            [
                (Level::Block, Flags::B_SUBS, Flags::B_EXACT),
                (
                    Level::ImportantBlock,
                    Flags::B_SUBS.union(Flags::IMP_B_SUBS),
                    Flags::B_EXACT.union(Flags::IMP_B_EXACT),
                ),
            ]
            .into_iter()
            .flat_map(move |(level, subs, exact)| {
                // An ordinary exception leaves no block for the name itself.
                let left = self.restrict(&below, level, subs.union(exact));
                let both = Some(left.flags).filter(|flags| *flags != subs);
                [Some(subs), both]
                    .into_iter()
                    .flatten()
                    .filter(|_| !left.except.is_empty())
                    .map(|flags| {
                        let rule = RichRule {
                            flags,
                            except: left.except.clone(),
                            ..RichRule::default()
                        };
                        (k, rule)
                    })
                    .collect::<Vec<_>>()
            })
        })
    }

    /// What is left of a block at `key` (a reversed name) with `flags`, given at `level`.
    pub fn restrict(&self, key: &str, level: Level, flags: Flags) -> Restricted {
        let (flags, kept, cut) = self.kept(key, level, flags);
        let mut except = Exclusions::default();
        for r in kept {
            except.push(r);
        }
        except.normalise();
        Restricted {
            flags,
            except,
            cut: cut.map(str::to_owned),
        }
    }

    /// [`Restricted::cut`] of such a block alone, which copies no exception.
    pub fn cut(&self, key: &str, level: Level, flags: Flags) -> Option<&str> {
        self.kept(key, level, flags).2
    }

    /// The forms left of such a block, the exceptions it carries and its cut.
    fn kept(&self, key: &str, level: Level, mut left: Flags) -> (Flags, Vec<&Reach>, Option<&str>) {
        if !left.intersects(Flags::ALL_SUBS) {
            let (left, cut) = self.left_of_one_name(key, level, left);
            return (left, Vec::new(), cut);
        }
        let above = ancestors(key).filter_map(|k| self.by_name.get_key_value(k));
        let (lo, hi) = (format!("{key}."), format!("{key}/"));
        let below = self
            .by_name
            .range::<str, _>((Bound::Included(lo.as_str()), Bound::Excluded(hi.as_str())));
        // Subtrees and ordinary subtrees kept, by reversed name.
        let mut subtrees: HashSet<&str> = HashSet::new();
        let mut ordinary: HashSet<&str> = HashSet::new();
        let mut kept: Vec<&Reach> = Vec::new();
        for (at, named) in above.chain(below) {
            let mut flags = left;
            let before = kept.len();
            for n in named.iter().filter(|n| n.level < level) {
                // Nothing more can change that these don't fit, or that nothing of the block is left.
                if kept.len() > MAX_EXCLUSIONS || flags.is_empty() {
                    break;
                }
                if at.len() <= key.len() {
                    // Any ordinary subtree the key is in exempts the same names of the block.
                    if !matches!(n.reach, Reach::Ordinary(_)) || ordinary.insert(key) {
                        narrow(&n.reach, at == key, key, &mut flags, &mut kept);
                    }
                    continue;
                }
                if !flags.intersects(Flags::ALL_SUBS) || under(at, &subtrees) {
                    continue;
                }
                match n.reach {
                    Reach::Subtree(_) => {
                        subtrees.insert(at);
                    }
                    Reach::Ordinary(_) if under(at, &ordinary) => continue,
                    Reach::Ordinary(_) => {
                        ordinary.insert(at);
                    }
                    Reach::Exact(_) if under(at, &ordinary) => continue,
                    _ => {}
                }
                kept.push(&n.reach);
            }
            if kept.len() > MAX_EXCLUSIONS {
                kept.truncate(before);
                return (left, kept, Some(at));
            }
            left = flags;
            if left.is_empty() {
                return (left, Vec::new(), None);
            }
        }
        (left, kept, None)
    }

    /// [`Self::kept`] for a block of one name, which carries no exception.
    fn left_of_one_name(&self, key: &str, level: Level, mut left: Flags) -> (Flags, Option<&str>) {
        let above = || ancestors(key).filter_map(|k| self.by_name.get_key_value(k));
        // Whether another exception exempts it doesn't depend on how many globs there are.
        for (at, named) in above() {
            let plain = named.iter().take_while(|n| !is_glob(n));
            for n in plain.filter(|n| n.level < level) {
                narrow(&n.reach, at == key, key, &mut left, &mut Vec::new());
            }
        }
        let mut tried = 0usize;
        // No glob at its own name can match it.
        for (at, named) in above().filter(|(at, _)| at.len() < key.len()) {
            let globs = named.iter().rev().take_while(|n| is_glob(n));
            let globs = globs.filter(|n| n.level < level).take(MAX_EXCLUSIONS + 1);
            let globs: Vec<&Named> = globs.collect();
            tried = tried.saturating_add(globs.len());
            if left.is_empty() {
                break;
            }
            if tried > MAX_EXCLUSIONS {
                return (left, Some(at));
            }
            for n in globs {
                narrow(&n.reach, false, key, &mut left, &mut Vec::new());
            }
        }
        (left, None)
    }

    /// What is left of `rule`, a block or a mapping at `key`, whose conditions so far are `rich`:
    /// its forms and conditions, and the block's cut ([`Restricted::cut`]). `None`: nothing.
    pub fn apply(
        &self,
        rule: &Rule,
        key: &str,
        rich: Option<RichRule>,
    ) -> Option<(Flags, Option<RichRule>, Option<String>)> {
        let flags = rule.flags.and(Flags::ALL_LEVELS);
        let Some(level) = rule.level().filter(|_| !rule.is_rewrite()) else {
            return Some((flags, rich, None));
        };
        let left = self.restricted(key, level, flags);
        if left.flags.is_empty() {
            return None;
        }
        let rich = match rich {
            None if left.except.is_empty() => None,
            r => Some(RichRule {
                flags: left.flags,
                except: left.except,
                ..r.unwrap_or_default()
            }),
        };
        Some((left.flags, rich, left.cut))
    }

    /// [`Self::restrict`], which blocks of one key, level and forms share.
    fn restricted(&self, key: &str, level: Level, flags: Flags) -> Restricted {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.key != key {
            *last = LastRestricted {
                key: key.to_owned(),
                left: Vec::new(),
            };
        }
        if let Some((_, left)) = last.left.iter().find(|(of, _)| *of == (level, flags)) {
            return left.clone();
        }
        let left = self.restrict(key, level, flags);
        last.left.push(((level, flags), left.clone()));
        left
    }

    /// The addresses exempt from a block at `level`, for [`next_left`].
    pub fn exempt(&self, level: Level) -> &Arc<[IpRange]> {
        if level == Level::ImportantBlock {
            &self.exempt_important
        } else {
            &self.exempt
        }
    }

    /// The parts of `range`, blocked at `level`, that no exception exempts, by address.
    pub fn ranges_left(&self, range: IpRange, level: Level) -> Vec<IpRange> {
        let exempt = self.exempt(level);
        let after = |part: &IpRange| {
            let first = part.last.checked_add(1).filter(|&f| f <= range.last)?;
            next_left(exempt, IpRange { first, ..range })
        };
        std::iter::successors(next_left(exempt, range), after).collect()
    }
}

/// These ranges, sorted by family and first address, with those that meet joined.
fn joined(ranges: impl Iterator<Item = IpRange>) -> Arc<[IpRange]> {
    let mut out: Vec<IpRange> = Vec::new();
    for r in ranges {
        match out.last_mut() {
            Some(l) if l.v4 == r.v4 && r.first <= l.last.saturating_add(1) => l.last = l.last.max(r.last),
            _ => out.push(r),
        }
    }
    out.into()
}

/// The first part of `range` outside `exempt` ([`LocalExceptions::exempt`]).
pub fn next_left(exempt: &[IpRange], range: IpRange) -> Option<IpRange> {
    let mut first = range.first;
    let at = exempt.partition_point(|e| (!e.v4, e.last) < (!range.v4, first));
    let mut ahead = exempt
        .get(at..)?
        .iter()
        .take_while(|e| e.v4 == range.v4)
        .peekable();
    if let Some(e) = ahead.next_if(|e| e.first <= first) {
        first = e.last.checked_add(1).filter(|&f| f <= range.last)?;
    }
    let last = ahead
        .next()
        .map_or(range.last, |e| e.first.saturating_sub(1).min(range.last));
    Some(IpRange { first, last, ..range })
}

/// The names above `key` (a reversed name), shortest first, then `key`.
fn ancestors(key: &str) -> impl Iterator<Item = &str> {
    key.match_indices('.')
        .map(|(i, _)| i)
        .chain(std::iter::once(key.len()))
        .filter_map(|i| key.get(..i))
}

/// True when `at` (a reversed name) is at or below one of `names`.
fn under(at: &str, names: &HashSet<&str>) -> bool {
    !names.is_empty() && ancestors(at).any(|a| names.contains(a))
}

/// Applies an exception at a block's own key (`same`) or above it.
fn narrow<'a>(reach: &'a Reach, same: bool, key: &str, flags: &mut Flags, kept: &mut Vec<&'a Reach>) {
    match reach {
        Reach::Subtree(_) => *flags = Flags::NONE,
        Reach::Below(_) if same => *flags = flags.without(Flags::ALL_SUBS),
        Reach::Below(_) => *flags = Flags::NONE,
        Reach::Exact(_) if same => *flags = flags.without(Flags::ALL_EXACT),
        Reach::Exact(_) => {}
        // A key's labels are ordinary, so the key is exempt, and a name below it is when its
        // labels below the key are. The block carries the exception's own name, not the key's: every
        // block below one exception then shares one rule.
        Reach::Ordinary(_) => {
            *flags = flags.without(Flags::ALL_EXACT);
            if flags.intersects(Flags::ALL_SUBS) {
                kept.push(reach);
            }
        }
        Reach::Glob { glob, .. } => {
            if flags.intersects(Flags::ALL_EXACT) && glob_matches(glob, &reverse_dotted(key)) {
                *flags = flags.without(Flags::ALL_EXACT);
            }
            if flags.intersects(Flags::ALL_SUBS) {
                kept.push(reach);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::{Item, Line, classify_adblock_line};
    use crate::formats::{DomainsAs, Format, ParseConfig, parse_lines};
    use crate::matcher::{BundleMatcher, BundlePurpose, Outcome};
    use crate::modifiers::QueryCtx;

    fn rule(line: &str) -> Rule {
        match classify_adblock_line(line, false) {
            Line::Items(v) => match v.into_iter().next() {
                Some(Item::Rule(r)) => r,
                o => panic!("{line}: {o:?}"),
            },
            o => panic!("{line}: {o:?}"),
        }
    }

    /// What a block below an exception carries, also where another exception cancels some of them.
    #[test]
    fn blocks_below_an_exception_carry_what_is_foreseen() {
        for lines in [
            &["@@||a.test^|", "@@||x.a.test^"][..],
            &["@@||a.test^|", "@@||v*.a.test^|", "@@||b.a.test^|"],
            &["@@||v*.a.test^|", "@@||a.test^|$important"],
        ] {
            let rules: Vec<Rule> = lines.iter().map(|l| rule(l)).collect();
            let kept = BadfilterEffect::Kept;
            let e = LocalExceptions::of(rules.iter().map(|r| (r, &kept)));
            let foreseen: Vec<RichRule> = e.carried_below().map(|(_, r)| r).collect();
            for block in ["||c.a.test^", "||d.c.a.test^$important"] {
                let r = rule(block);
                let key = r.name().unwrap().reversed();
                let (_, rich, _) = e.apply(&r, &key, None).unwrap();
                if let Some(rich) = rich {
                    assert!(foreseen.contains(&rich), "{lines:?} {block}: {rich:?}");
                }
            }
            assert!(!foreseen.is_empty(), "{lines:?}");
        }
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }

        fn pick<'a, T: ?Sized>(&mut self, v: &[&'a T]) -> &'a T {
            v[self.below(v.len())]
        }
    }

    /// A name of up to five labels, some with bytes no key holds.
    fn name(r: &mut Rng) -> Vec<Vec<u8>> {
        let labels = [
            "a", "ab", "b", "x", "api-v", "api-v1", "x!", "a.b", "a b", "!", "x\\y", "\u{7f}", "1", "4",
        ];
        let mut v: Vec<Vec<u8>> = (0..r.below(4))
            .map(|_| r.pick(&labels).as_bytes().to_vec())
            .collect();
        v.push(r.pick(&["b", "ab", "3"]).as_bytes().to_vec());
        v.push(r.pick(&["c", "4"]).as_bytes().to_vec());
        v
    }

    #[test]
    fn globs_match_as_their_regex() {
        let mut r = Rng(0x1709);
        let parts = ["a", "b", "x", "*", "*", ".", "-v", "api", "1"];
        let mut hits = 0;
        for _ in 0..400 {
            let body: String = (0..1 + r.below(5)).map(|_| r.pick(&parts)).collect();
            let pattern = format!("||{body}*{}.b.c^|", r.pick(&["", "a", "x"]));
            let (_, glob) = glob_of(&pattern).unwrap();
            let re = regex_automata::meta::Regex::new(&crate::adguard::pattern_rust_regex(&pattern).unwrap())
                .unwrap();
            for _ in 0..200 {
                let mut n = name(&mut r);
                if r.below(2) == 0 {
                    n.truncate(n.len() - 2);
                    n.extend([b"b".to_vec(), b"c".to_vec()]);
                }
                let text = picket_api::names::adguard_text(n.iter().map(Vec::as_slice));
                let want = re.is_match(format!("http://{text}").as_str());
                assert_eq!(glob_matches(&glob, &text), want, "{pattern} {text}");
                hits += usize::from(want);
            }
        }
        assert!(hits > 1500, "{hits}");
    }

    #[test]
    fn the_wildcards_adguard_writes_over_indexed_blocks() {
        let glob = |p: &str| glob_of(p).unwrap();
        for (p, anchor, yes, no) in [
            (
                "||api-v*.trbo.com^|",
                "trbo.com",
                &[
                    "api-v1.trbo.com",
                    "api-v.trbo.com",
                    "api-vfoo.bar.trbo.com",
                    "api-v!.trbo.com",
                    "x.api-v1.trbo.com",
                ][..],
                &[
                    "x!.api-v1.trbo.com",
                    "ad.trbo.com",
                    "trbo.com",
                    "xapi-v1.trbo.com",
                ][..],
            ),
            (
                "||bcicl.*.evergage.com^|",
                "evergage.com",
                &["bcicl.x.evergage.com", "bcicl.x.y.evergage.com"],
                &["bcicl.evergage.com"],
            ),
            (
                "||clk*.tradedoubler.com^|",
                "tradedoubler.com",
                &["clk1.tradedoubler.com", "clk.tradedoubler.com"],
                &["aclk.tradedoubler.com"],
            ),
        ] {
            let (name, g) = glob(p);
            assert_eq!(name.as_str(), anchor);
            yes.iter().for_each(|t| assert!(glob_matches(&g, t), "{p} {t}"));
            no.iter().for_each(|t| assert!(!glob_matches(&g, t), "{p} {t}"));
        }
        for p in [
            "||ads*.com^|",
            "||ads*b.com^|",
            "||ads*",
            "||ads*.b.com",
            "ads*.b.com^",
            "||a^b*.c.com^|",
        ] {
            assert_eq!(glob_of(p), None, "{p}");
        }
    }

    /// Each star of a run would cost every query a step.
    #[test]
    fn a_run_of_stars_is_one() {
        for (written, one) in [
            ("||a***b.c.com^", "||a*b.c.com^"),
            ("||**ads**x*.c.com^|", "||*ads*x*.c.com^|"),
            ("||a**.c.com^", "||a*.c.com^"),
        ] {
            assert_eq!(glob_of(written), glob_of(one), "{written}");
        }
        // A block carries it once, however it is written.
        let e = ["@@||n*.b.c^", "@@||n**.b.c^", "@@||n****.b.c^|"].map(rule);
        let index = LocalExceptions::of(e.iter().map(|r| (r, &BadfilterEffect::Kept)));
        let r = index.restrict("c.b", Level::Block, Flags::B_EXACT | Flags::B_SUBS);
        assert_eq!(r.except.globs, ["n*.b.c"]);
        // The pattern is compared as it is written, as AdGuard compares it.
        assert!(same_pattern(&rule("@@||a**b.c.com^"), &rule("||a**b.c.com^")));
        assert!(!same_pattern(&rule("@@||a**b.c.com^"), &rule("||a*b.c.com^")));
    }

    #[test]
    fn reaches() {
        let reach =
            |l: &str| Reach::of(&rule(l)).map(|r| r.map(|r| (format!("{r:?}"), r.anchor().to_string())));
        for (l, kind) in [
            ("@@||n.b.c^", "Subtree"),
            ("@@|n.b.c^", "Exact"),
            ("@@|n.b.c^|", "Exact"),
            ("@@.n.b.c^", "Below"),
            ("@@||n.b.c^|", "Ordinary"),
        ] {
            let (r, anchor) = reach(l).unwrap().unwrap();
            assert!(r.starts_with(kind) && anchor == "n.b.c", "{l}: {r}");
        }
        assert_eq!(reach("@@||n.b.c^$dnstype=A"), Err(Unsupported::Conditional));
        assert_eq!(
            reach("@@||n.b.c^$denyallow=x.example.com"),
            Err(Unsupported::Conditional)
        );
        assert_eq!(reach("@@/^n\\./"), Err(Unsupported::Regex));
        assert_eq!(reach("@@||n*"), Err(Unsupported::Wildcard));
        assert_eq!(reach("||n.b.c^"), Ok(None));
        assert_eq!(reach("@@||n.b.c^$dnsrewrite"), Ok(None));
    }

    /// Every exception a block can carry has its reach's anchor, and so has a `$badfilter` on it.
    #[test]
    fn anchors_are_those_of_the_reach_and_its_badfilter() {
        for l in [
            "@@||n.b.c^",
            "@@|n.b.c^",
            "@@|n.b.c^|",
            "@@.n.b.c^",
            "@@||n.b.c^|",
            "@@||api-v*.n.b.c^|",
            "@@||x.*.n.b.c^",
            "@@||192.0.2.1^",
            "@@|192.0.2.1^|",
            "@@||2.1^",
            "@@192.0.2.1",
        ] {
            let r = rule(l);
            let want = Reach::of(&r).unwrap().unwrap().anchor().clone();
            assert_eq!(anchor(&r).as_ref(), Some(&want), "{l}");
            for m in ["$badfilter", "$badfilter,dnstype=A", "$important,badfilter"] {
                assert_eq!(anchor(&rule(&format!("{l}{m}"))).as_ref(), Some(&want), "{l}{m}");
            }
        }
        for l in [
            "||n.b.c^",
            "||n.b.c^$badfilter",
            "@@/^n\\./",
            "@@||n*",
            "@@||192.0.2.0/24^",
        ] {
            assert_eq!(anchor(&rule(l)), None, "{l}");
        }
    }

    /// The index and the reference matcher against each feed's own matcher, which knows nothing of
    /// either: names of every shape, two feeds, every scope and both priorities.
    #[test]
    fn exceptions_decide_as_in_their_feed_alone() {
        let mut r = Rng(0x2709);
        let names = [
            "b.c",
            "a.b.c",
            "x.a.b.c",
            "ab.c",
            "api-v1.b.c",
            "x.api-v1.b.c",
            "3.4",
            "1.3.4",
        ];
        let globs = ["api-v*.b.c", "a*.b.c", "x.*.b.c", "*.a.b.c", "1*.1.3.4"];
        let (mut exempt, mut blocked) = (0, 0);
        for _ in 0..3000 {
            let mut lines = Vec::new();
            for _ in 0..2 + r.below(6) {
                let n = r.pick(&names);
                let important = r.pick(&["", "", "$important"]);
                let line = match r.below(9) {
                    0 | 1 => format!("||{n}^{important}"),
                    2 => format!("|{n}^{important}"),
                    3 => format!(".{n}^{important}"),
                    4 => format!("@@||{n}^{important}"),
                    5 => format!("@@|{n}^{}{important}", r.pick(&["", "|"])),
                    6 => format!("@@.{n}^{important}"),
                    7 => format!("@@||{n}^|{important}"),
                    _ => format!("@@||{}^|{important}", r.pick(&globs)),
                };
                lines.push((r.below(2), line));
            }
            let feeds: Vec<usize> = lines.iter().map(|l| l.0).collect();
            let rules: Vec<Rule> = lines.iter().map(|l| rule(&l.1)).collect();
            let shared = BundleMatcher::by_feed(BundlePurpose::Block, rules.clone(), &feeds);
            let of = |f: usize| -> Vec<Rule> {
                rules
                    .iter()
                    .zip(&feeds)
                    .filter(|(_, g)| **g == f)
                    .map(|(r, _)| r.clone())
                    .collect()
            };
            let alone = [0, 1].map(|f| BundleMatcher::new(BundlePurpose::Block, of(f)));
            let index = [0, 1].map(|f| {
                let own = of(f);
                LocalExceptions::of(own.iter().map(|r| (r, &BadfilterEffect::Kept)))
            });
            let left: Vec<(String, Restricted)> = rules
                .iter()
                .zip(&feeds)
                .filter(|(r, _)| !r.is_exception())
                .map(|(r, f)| {
                    (
                        r.key.clone(),
                        index[*f].restrict(&r.key, r.level().unwrap(), r.flags),
                    )
                })
                .collect();
            for _ in 0..40 {
                let n = name(&mut r);
                let labels: Vec<&[u8]> = n.iter().map(Vec::as_slice).collect();
                let text = picket_api::names::adguard_text(labels.iter().copied());
                let ctx = QueryCtx {
                    qtype: 1,
                    ..QueryCtx::default()
                };
                let each = [0, 1].map(|f: usize| alone[f].match_name(&labels, &ctx).outcome);
                let want = each.contains(&Outcome::Block);
                let got = shared.match_name(&labels, &ctx).outcome;
                assert_eq!(got == Outcome::Block, want, "{lines:?} {text}: {got:?} {each:?}");
                let compiled = left.iter().any(|(key, l)| {
                    let key = reverse_dotted(key);
                    labels_within_str(&labels, &key)
                        && !l.flags.applying(is_name(&labels, &key)).is_empty()
                        && !l.except.covers(&labels, &text)
                });
                assert_eq!(compiled, want, "{lines:?} {text}: {left:?}");
                exempt += usize::from(got == Outcome::Exception);
                blocked += usize::from(want);
            }
        }
        assert!(exempt > 500 && blocked > 9000, "{exempt} {blocked}");
    }

    #[test]
    fn a_block_keeps_only_what_it_needs() {
        let e: Vec<Rule> = [
            "@@||a.b.c^",
            "@@||a.b.c^|",
            "@@|x.a.b.c^",
            "@@||d.b.c^|",
            "@@|x.d.b.c^",
            "@@||other.c^",
            "@@|i.b.c^$important",
        ]
        .iter()
        .map(|l| rule(l))
        .collect();
        let index = LocalExceptions::of(e.iter().map(|r| (r, &BadfilterEffect::Kept)));
        let both = Flags::B_EXACT | Flags::B_SUBS;
        let r = index.restrict("c.b", Level::Block, both);
        assert_eq!(
            serde_json::to_string(&r.except).unwrap(),
            r#"{"exact":["i.b.c"],"subtree":["a.b.c"],"ordinary":["d.b.c"]}"#
        );
        assert_eq!((r.flags, r.cut), (both, None));
        // Only the important exception meets an important block, and an exact block carries none.
        let r = index.restrict("c.b", Level::ImportantBlock, both);
        assert_eq!(
            serde_json::to_string(&r.except).unwrap(),
            r#"{"exact":["i.b.c"]}"#
        );
        assert!(
            index
                .restrict("c.b", Level::Block, Flags::B_EXACT)
                .except
                .is_empty()
        );
        assert_eq!(index.restrict("c.b.a.x", Level::Block, both).flags, Flags::NONE);
        // An exception for ordinary names leaves the unusual ones below blocked.
        let r = index.restrict("c.b.d", Level::Block, both);
        assert_eq!((r.flags, r.except.len()), (Flags::B_SUBS, 1));
        // A cancelled exception exempts nothing.
        let gone = BadfilterEffect::Removed { by: [0].into() };
        assert!(LocalExceptions::of(e.iter().map(|r| (r, &gone))).is_empty());
    }

    #[test]
    fn a_block_past_the_cap_keeps_the_first_names() {
        let e: Vec<Rule> = (0..MAX_EXCLUSIONS + 5)
            .map(|i| rule(&format!("@@||n{i:05}.b.c^")))
            .collect();
        let index = LocalExceptions::of(e.iter().map(|r| (r, &BadfilterEffect::Kept)));
        let r = index.restrict("c.b", Level::Block, Flags::B_EXACT | Flags::B_SUBS);
        assert_eq!(r.except.len(), MAX_EXCLUSIONS);
        assert_eq!(r.cut.as_deref(), Some("c.b.n01024"));
        assert_eq!(index.crowded(), ["c", "c.b"]);
        let mut rules = e.clone();
        rules.push(rule("||b.c^"));
        let block = rules.len() - 1;
        let m = BundleMatcher::by_feed(BundlePurpose::Block, rules.clone(), &vec![0; rules.len()])
            .with_cuts([(block, r.cut.unwrap())].into());
        let out = |n: &str| m.match_dotted(n, &QueryCtx::default()).outcome;
        assert_eq!(out("n01023.b.c"), Outcome::Exception);
        assert_eq!(out("n01024.b.c"), Outcome::Block);
    }

    /// Blocks of one key share an answer only if their level and forms are the same.
    #[test]
    fn blocks_of_one_key_get_what_is_left_of_each() {
        let e = ["@@||x.b.c^", "@@|b.c^", "@@.y.b.c^$important"].map(rule);
        let index = LocalExceptions::of(e.iter().map(|r| (r, &BadfilterEffect::Kept)));
        let blocks = [
            "||b.c^",
            "|b.c^",
            "||b.c^$important",
            "||x.b.c^",
            "||b.c^",
            "||y.b.c^$important",
        ]
        .map(rule);
        for block in blocks.iter().chain(&blocks) {
            let (level, key) = (block.level().unwrap(), block.name().unwrap().reversed());
            let left = index.restrict(&key, level, block.flags.and(Flags::ALL_LEVELS));
            let got = index.apply(block, &key, None);
            assert_eq!(got.is_none(), left.flags.is_empty(), "{block:?}");
            if let Some((flags, rich, cut)) = got {
                assert_eq!((flags, cut), (left.flags, left.cut), "{block:?}");
                assert_eq!(
                    rich.map(|r| r.except).unwrap_or_default(),
                    left.except,
                    "{block:?}"
                );
            }
        }
    }

    /// A block of one name tries no more globs than a block carries, whatever their order.
    #[test]
    fn a_block_of_one_name_tries_no_more_globs_than_the_cap() {
        let left = |n: usize, first: bool| {
            let mut lines: Vec<String> = (1..n).map(|i| format!("@@||n{i}*.b.c^")).collect();
            lines.insert(if first { 0 } else { n - 1 }, "@@||x*.b.c^".to_string());
            let e: Vec<Rule> = lines.iter().map(|l| rule(l)).collect();
            let index = LocalExceptions::of(e.iter().map(|r| (r, &BadfilterEffect::Kept)));
            index.restrict("c.b.x1", Level::Block, Flags::B_EXACT)
        };
        for first in [true, false] {
            assert_eq!(left(MAX_EXCLUSIONS, first), Restricted::default(), "exempt");
            let r = left(MAX_EXCLUSIONS + 1, first);
            assert_eq!((r.flags, r.cut.as_deref()), (Flags::B_EXACT, Some("c.b")));
        }
        // Any other exception that exempts it still does.
        for plain in ["@@|x1.b.c^", "@@||x1.b.c^", "@@||b.c^|", "@@.b.c^"] {
            let globs = (0..=MAX_EXCLUSIONS).map(|i| format!("@@||n{i}*.b.c^"));
            let e: Vec<Rule> = globs.chain([plain.to_string()]).map(|l| rule(&l)).collect();
            let index = LocalExceptions::of(e.iter().map(|r| (r, &BadfilterEffect::Kept)));
            assert_eq!(
                index.restrict("c.b.x1", Level::Block, Flags::B_EXACT),
                Restricted::default(),
                "{plain}"
            );
        }
        // Those at its own name can't match it, and don't count.
        let globs = (0..=MAX_EXCLUSIONS).map(|i| format!("@@||n{i}*.a.b.c^"));
        let lines: Vec<String> = ["@@.a.b.c^".to_string()].into_iter().chain(globs).collect();
        let e: Vec<Rule> = lines.iter().map(|l| rule(l)).collect();
        for (e, flags) in [
            (&e[..], Flags::B_EXACT | Flags::B_SUBS),
            (&e[1..], Flags::B_EXACT),
        ] {
            let index = LocalExceptions::of(e.iter().map(|r| (r, &BadfilterEffect::Kept)));
            let left = index.restrict("c.b.a", Level::Block, flags);
            assert_eq!((left.flags, left.cut), (Flags::B_EXACT, None));
        }
    }

    #[test]
    fn address_ranges_lose_their_exempt_parts() {
        let range = |s: &str| IpRange::parse(s).unwrap();
        let block = rule("||192.0.2.7^");
        let e: Vec<Rule> = [
            "@@||192.0.2.0^",
            "@@||192.0.2.7^",
            "@@|192.0.2.9^|",
            "@@||192.0.2.8^$important",
        ]
        .iter()
        .map(|l| rule(l))
        .collect();
        let index = LocalExceptions::of(e.iter().map(|r| (r, &BadfilterEffect::Kept)));
        assert!(
            index
                .ranges_left(block.ip_range().unwrap(), Level::Block)
                .is_empty()
        );
        let left = |r: &str, l| -> Vec<(u128, u128)> {
            let r = range(r);
            index
                .ranges_left(r, l)
                .iter()
                .map(|x| (x.first - r.first, x.last - r.first))
                .collect()
        };
        assert_eq!(left("192.0.2.0/24", Level::Block), [(1, 6), (10, 255)]);
        assert_eq!(left("192.0.2.0/24", Level::ImportantBlock), [(0, 7), (9, 255)]);
        assert_eq!(left("192.0.2.128/25", Level::Block), [(0, 127)]);
        assert_eq!(left("::/0", Level::Block), [(0, u128::MAX)]);
        // Exceptions that overlap and meet, and one at each end of a family.
        let ranges = [
            "0.0.0.0/8",
            "9.0.0.0/8",
            "9.1.0.0/16",
            "10.0.0.0/8",
            "255.255.255.255/32",
        ];
        let sorted = joined(ranges.into_iter().map(range));
        assert_eq!(sorted.len(), 3);
        let parts = |r: &str| {
            next_left(&sorted, range(r))
                .map(|p| go_ip_string(IpAddr::V4(Ipv4Addr::from(u32::try_from(p.first).unwrap()))))
        };
        assert_eq!(parts("0.0.0.0/0").as_deref(), Some("1.0.0.0"));
        assert_eq!(parts("9.0.0.0/8"), None);
        assert_eq!(parts("8.0.0.0/7").as_deref(), Some("8.0.0.0"));
        assert_eq!(parts("255.255.255.255/32"), None);
    }

    #[test]
    fn other_feeds_priorities_and_pattern_blocks_are_untouched() {
        let out = |lines: &[(usize, &str)], n: &str| {
            let feeds: Vec<usize> = lines.iter().map(|l| l.0).collect();
            let rules = lines.iter().map(|l| rule(l.1)).collect();
            BundleMatcher::by_feed(BundlePurpose::Block, rules, &feeds)
                .match_dotted(n, &QueryCtx::default())
                .outcome
        };
        let a = [(0, "||nero.com^"), (0, "@@||webstatic.nero.com^")];
        assert_eq!(out(&a, "webstatic.nero.com"), Outcome::Exception);
        assert_eq!(out(&a, "www.nero.com"), Outcome::Block);
        // Authored `$denyallow` reads this name as a zoned address; a local exception doesn't.
        assert_eq!(out(&a, "::1%x.other.nero.com"), Outcome::Block);
        for b in ["||webstatic.nero.com^", "||nero.com^", "|webstatic.nero.com^"] {
            assert_eq!(out(&[a[0], a[1], (1, b)], "webstatic.nero.com"), Outcome::Block);
            assert_eq!(out(&[(1, b), a[1], a[0]], "webstatic.nero.com"), Outcome::Block);
        }
        // With no block of its own an exception contributes nothing.
        assert_eq!(out(&a[1..], "webstatic.nero.com"), Outcome::None);
        // A wildcard block isn't narrowed: the names AdGuard exempts stay blocked.
        let w = [(0, "*ad.durasite.net^"), (0, "@@||proto2ad.durasite.net^|")];
        for n in [
            "proto2ad.durasite.net",
            "proto2ad.durasite.net!",
            "proto2ad.durasite.net!x",
        ] {
            assert_eq!(out(&w, n), Outcome::Block, "{n}");
        }
        // A hosts mapping is exempt in its own feed only.
        let m = [(0, "192.0.2.1 m.example.com"), (0, "@@||example.com^")];
        assert_eq!(out(&m, "m.example.com"), Outcome::Exception);
        assert!(matches!(
            out(&[m[0], (1, m[1].1)], "m.example.com"),
            Outcome::HostMapping(_)
        ));
    }

    #[test]
    fn an_exception_cancels_a_pattern_of_its_text_only_without_conditions() {
        for text in ["||ads*.example^", r"/^ads\d+\.example$/"] {
            for (exception, block, cancels) in [
                ("", "", true),
                ("", "$dnstype=A", true),
                ("$important", "$important", true),
                ("", "$important", false),
                ("$dnstype=A", "", false),
                ("$client=192.0.2.1", "", false),
                ("$badfilter", "", false),
                ("", "$dnsrewrite=192.0.2.1", false),
            ] {
                let e = rule(&format!("@@{text}{exception}"));
                let index = LocalExceptions::of([(&e, &BadfilterEffect::Kept)]);
                let b = rule(&format!("{text}{block}"));
                assert_eq!(
                    index.cancels_pattern(&b),
                    cancels,
                    "@@{text}{exception} {text}{block}"
                );
            }
        }
    }

    /// An exception written like a hostname glob lifts it, whatever its case and script. The regex written
    /// out lifts it too.
    #[test]
    fn an_exception_cancels_a_hostname_glob_of_its_text() {
        for domains_as in [DomainsAs::Exact, DomainsAs::Subdomains] {
            let read = |line: &str| {
                let cfg = ParseConfig::new(Format::Adblock, domains_as, jiff::Timestamp::UNIX_EPOCH);
                let mut rules = Vec::new();
                parse_lines(line.as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
                rules.swap_remove(0)
            };
            let exact = domains_as == DomainsAs::Exact;
            for (block, exception, want) in [
                ("ads*.example.com", "@@ads*.example.com", true),
                ("Ads*.Example.com", "@@ads*.example.COM", true),
                ("ads*.bücher.de", "@@ads*.bücher.de", true),
                ("ads*.bücher.de", "@@ads*.xn--bcher-kva.de", true),
                ("a.*.example.com", "@@a.*.example.com", true),
                (r"/^ads[^\\.]*\.example\.com$/", "@@ads*.example.com", exact),
                ("ads*.example.com", r"@@/^ads[^\\.]*\.example\.com$/", exact),
                ("ads*.example.com$dnstype=A", "@@ads*.example.com", true),
                ("ads*.example.com", "@@ad*.example.com", false),
                ("ads*.example.com", "@@||ads*.example.com^", false),
                ("||ads*.example.com^", "@@ads*.example.com", false),
                ("ads*.example.com", "@@ads*.example.com$dnstype=A", false),
                ("ads*.example.com", "@@ads*.example.com$badfilter", false),
            ] {
                let (b, e) = (read(block), read(exception));
                let index = LocalExceptions::of([(&e, &BadfilterEffect::Kept)]);
                assert_eq!(index.cancels_pattern(&b), want, "{block} {exception}");
                assert_eq!(same_pattern(&e, &b), want, "{block} {exception}");
            }
        }
    }

    #[test]
    fn names_above_exceptions_are_visited_and_counted() {
        use std::collections::BTreeSet;
        let index = |lines: &[String]| {
            let rules: Vec<Rule> = lines.iter().map(|l| rule(l)).collect();
            LocalExceptions::of(rules.iter().map(|r| (r, &BadfilterEffect::Kept)))
        };
        let one = index(&["@@||b.a.test^".into()]);
        let above = BTreeSet::from(["test", "test.a", "test.a.b"]);
        assert_eq!(one.names_and_above().collect::<BTreeSet<_>>(), above);
        // Two above `b.a.test` and 1,023 below it: more than its block carries.
        let mut lines = vec!["@@||v*.a.test^|".to_string(), "@@||w*.a.test^|".into()];
        lines.extend((1..MAX_EXCLUSIONS).map(|i| format!("@@||x{i}.b.a.test^")));
        let all = index(&lines);
        let crowded = all.crowded();
        assert_eq!(crowded.into_iter().collect::<BTreeSet<_>>(), above);
        assert!(index(&lines[1..]).crowded().is_empty());
    }

    #[test]
    fn an_exception_below_an_address_text_exempts_no_address() {
        assert!(exempt_addresses(&rule("@@||192.0.2.1^")).is_some());
        assert!(exempt_addresses(&rule("@@*.192.0.2.1^")).is_none());
    }
}
