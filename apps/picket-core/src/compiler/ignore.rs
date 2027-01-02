//! What a block bundle leaves out of its feeds from a provider: the entries of its ignore bundle
//! (`BundleDef::ignore`, docs/decisions/0460-ignored-rules.md).
//!
//! An ignored rule is as if its list didn't have it, for all that is built from the bundle and all that explains
//! it. So [`super::source::View`] leaves it out where a stored entry becomes a rule, before the feeds' rules meet.
//! An entry takes the rules written for exactly its name, address or range ([`Target`]), whatever their form and
//! options. Rules of manual feeds and of Picket's own lists always count.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use picket_rules::browser::{BrowserRule, parse_browser};
use picket_rules::exclusion::address_of;
use picket_rules::flags::Flags;
use picket_rules::ip::IpRange;
use picket_rules::name::{RuleName, reverse_dotted};
use picket_rules::{Kind, Rule};

use super::store::BuildState;
use crate::entries::seg::OrderStep;
use crate::entries::{self, Entries, Entry, FeedRun, Runs};
use crate::logs::replay::Lru;

/// The most entries that the ignore bundle of one block bundle may have: they are held in memory.
pub const MAX_IGNORED: usize = 100_000;

/// How entries are read. It rises when one takes more rules than before: a build looks up only entries that came
/// or went, so a bundle whose last build read them another way looks all of them up once more.
// until-floor: 1.0.8 (while this is 1, with `read_otherwise` and `BuildState::ignored_as`)
pub const READING: u32 = 1;

/// Entries one step of a read takes.
const PAGE: usize = 10_000;
/// The sets kept, and their bytes.
const KEPT: (usize, usize) = (64, 64 << 20);

/// What a block is written for.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Target {
    /// A name, with or without those below it: its key ([`RuleName::reversed`]).
    Name(String),
    /// Only the names below one (`*.example.com`).
    Below(String),
    Range(IpRange),
}

impl Target {
    /// What `rule` blocks by name or address; `None` for an exception, a `$badfilter`, a rewrite, a host mapping
    /// and a pattern that isn't one address.
    pub fn of(rule: &Rule) -> Option<Target> {
        if rule.is_exception() || rule.is_badfilter() || rule.is_rewrite() || rule.is_mapping() {
            return None;
        }
        if let Some(range) = address_of(rule) {
            return Some(Target::Range(range));
        }
        match rule.kind {
            Kind::Name if rule.flags.intersects(Flags::ALL_EXACT) => Some(Target::Name(rule.key.clone())),
            Kind::Name => Some(Target::Below(rule.key.clone())),
            _ => None,
        }
    }

    /// What `rule` ignores as an entry. One with conditions ignores nothing: the rules it would take block for
    /// others too.
    pub fn of_entry(rule: &Rule) -> Option<Target> {
        Target::of(rule).filter(|_| !rule.spec.has_restriction())
    }

    /// [`Self::of`] a browser rule's text.
    pub fn of_browser(text: &str) -> Option<Target> {
        let BrowserRule::Network(rule) = parse_browser(text) else {
            return None;
        };
        let host = rule.blocked_host()?;
        Some(match host.parse() {
            Ok(ip) => Target::Range(IpRange::single(ip)),
            Err(_) => Target::Name(RuleName::parse_kept(&host).ok()?.reversed()),
        })
    }

    /// The key that a build compiles what it blocks under.
    pub fn domain_key(&self) -> Option<String> {
        match self {
            Target::Name(key) | Target::Below(key) => Some(key.clone()),
            Target::Range(_) => match self.address()? {
                ip @ IpAddr::V4(_) => Some(reverse_dotted(&ip.to_string())),
                IpAddr::V6(_) => None,
            },
        }
    }

    /// The one address that it is, if it is one.
    pub fn address(&self) -> Option<IpAddr> {
        match self {
            Target::Range(r) => (r.first == r.last).then(|| r.first_ip()),
            Target::Name(_) | Target::Below(_) => None,
        }
    }
}

/// The entries of a block bundle's ignore bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ignored(HashSet<Target>);

impl Ignored {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// True when `rule`, of a feed from a provider, is left out.
    pub fn has(&self, rule: &Rule) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let target = match rule.kind.is_browser() {
            true => Target::of_browser(&rule.key),
            false => Target::of(rule),
        };
        target.is_some_and(|t| self.0.contains(&t))
    }

    /// [`Self::has`] of a browser rule's text.
    pub fn has_browser(&self, text: &str) -> bool {
        !self.0.is_empty() && Target::of_browser(text).is_some_and(|t| self.0.contains(&t))
    }

    /// What only one of the two has, in order.
    pub fn changed(&self, other: &Ignored) -> Vec<Target> {
        let mut out: Vec<Target> = self.0.symmetric_difference(&other.0).cloned().collect();
        out.sort();
        out
    }

    pub fn contains(&self, target: &Target) -> bool {
        self.0.contains(target)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Target> {
        self.0.iter()
    }

    fn add(&mut self, e: &Entry) {
        self.0.extend(e.rule().as_ref().and_then(Target::of_entry));
    }

    fn bytes(&self) -> usize {
        let text = |t: &Target| match t {
            Target::Name(k) | Target::Below(k) => k.len(),
            Target::Range(_) => 0,
        };
        let own = std::mem::size_of::<Target>() + 16;
        self.0.iter().map(|t| text(t) + own).sum()
    }
}

/// The sets read last, by what the feeds had then. Most builds and questions read the same one.
pub struct Known(Mutex<Lru<String, Arc<Ignored>>>);

impl Default for Known {
    fn default() -> Self {
        Known(Mutex::new(Lru::new(KEPT.0, KEPT.1)))
    }
}

impl std::fmt::Debug for Known {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Known").finish_non_exhaustive()
    }
}

/// What `feeds`, the feeds of an ignore bundle, hold at `runs`. A build from before one was there read none of it.
pub fn at(entries: &Entries, feeds: &[String], runs: &Runs) -> entries::Result<Arc<Ignored>> {
    let feeds = feeds.iter().filter_map(|f| Some((f.as_str(), *runs.get(f)?)));
    read(entries, &feeds.collect::<Vec<_>>())
}

/// Whether the last build, with the state `last`, read what `feeds` hold at `runs` another way ([`READING`]). So it
/// may have where they can't be read: the build then says why, and core starts all the same.
pub fn read_otherwise(entries: &Entries, feeds: &[String], runs: &Runs, last: &BuildState) -> bool {
    last.ignored_as != READING && at(entries, feeds, runs).map_or(true, |now| !now.is_empty())
}

/// What `feeds` hold, at most [`MAX_IGNORED`] entries.
fn read(entries: &Entries, feeds: &[FeedRun<'_>]) -> entries::Result<Arc<Ignored>> {
    if feeds.is_empty() {
        return Ok(Arc::default());
    }
    let mut content = String::new();
    for (feed, run) in feeds {
        content.push_str(&format!("{:?} ", entries.content_of(feed, *run)?));
    }
    let known = || entries.ignored.0.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = known().get(&content) {
        return Ok(found);
    }
    let mut out = Ignored::default();
    for feed in feeds {
        let Some(mut stream) = entries.order_stream(*feed)? else {
            continue;
        };
        loop {
            let OrderStep::Rows { entries: page, done } = stream.step(PAGE, PAGE)? else {
                continue;
            };
            page.iter().for_each(|e| out.add(e));
            if out.0.len() > MAX_IGNORED {
                return Err(entries::Error::TooManyIgnored { max: MAX_IGNORED });
            }
            if done {
                break;
            }
        }
    }
    let (out, bytes) = (Arc::new(out), content.len());
    let bytes = bytes.saturating_add(out.bytes());
    known().insert(content, Arc::clone(&out), bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_rules::classify::{Item, Line, classify_adblock_line};

    fn target(line: &str) -> Option<Target> {
        let Line::Items(items) = classify_adblock_line(line, false) else {
            return None;
        };
        items.iter().find_map(|i| match i {
            Item::Rule(r) if !r.kind.is_browser() => Target::of(r),
            _ => None,
        })
    }

    #[test]
    fn a_block_is_for_its_name_or_address() {
        let site = || Some(Target::Name("example.site".into()));
        for line in [
            "||site.example^",
            "|site.example^",
            "site.example",
            "0.0.0.0 site.example",
            "||site.example^$important",
            "||site.example^$dnstype=AAAA",
        ] {
            assert_eq!(target(line), site(), "{line}");
        }
        assert_eq!(
            target("*.site.example^"),
            Some(Target::Below("example.site".into()))
        );
        let ip = |text| IpRange::parse(text).map(Target::Range);
        for line in ["||192.0.2.1^", "0.0.0.0 192.0.2.1", "192.0.2.1"] {
            assert_eq!(target(line), ip("192.0.2.1"), "{line}");
        }
        for line in ["||2001:db8::1^", "||2001:DB8::1^", "2001:db8::1"] {
            assert_eq!(target(line), ip("2001:db8::1"), "{line}");
        }
        assert_eq!(target("||192.0.2.*^"), None);
        for line in [
            "@@||site.example^",
            "||site.example^$badfilter",
            "||site.example^$dnsrewrite=NXDOMAIN;;",
            "192.0.2.5 site.example",
            "192.0.2.5 2001:db8::1",
            "192.0.2.5 198.51.100.7",
            "||si*e.example^",
            "/site/",
        ] {
            assert_eq!(target(line), None, "{line}");
        }
    }

    #[test]
    fn a_browser_rule_is_for_its_host_alone() {
        let site = || Some(Target::Name("example.site".into()));
        for text in [
            "||site.example^$third-party",
            "||site.example^",
            "||SITE.example^$document,popup",
            "|https://site.example^$all",
            "||site.example^$script,redirect=noopjs",
            "||site.example^$domain=a.example|b.example",
            "||site.example/$third-party",
            "||site.example/*$all",
        ] {
            assert_eq!(Target::of_browser(text), site(), "{text}");
        }
        // The DNS rules read the root of a site alike.
        for pattern in ["||site.example/", "||site.example/*", "||site.example^"] {
            assert_eq!(target(pattern), site(), "{pattern}");
        }
        for (text, ip) in [
            ("||192.0.2.1/$script", "192.0.2.1"),
            ("||192.0.2.1/*$script", "192.0.2.1"),
            ("||[2001:db8::1]/$script", "2001:db8::1"),
        ] {
            let ip = IpRange::parse(ip).map(Target::Range);
            assert_eq!(Target::of_browser(text), ip, "{text}");
        }
        for pattern in [
            "||site.example/|",
            "||site.example^/",
            "||site.example//",
            "||site.example/a",
            "||site.example/a/*",
        ] {
            assert_eq!(target(pattern), None, "{pattern}");
            assert_eq!(
                Target::of_browser(&format!("{pattern}$third-party")),
                None,
                "{pattern}"
            );
        }
        for text in [
            "@@||site.example^$image",
            "||site.example^$third-party,badfilter",
            "||site.example/ads/",
            "||192.0.2.999/$script",
            "||192.0.2./$script",
            "||site.example^ads",
            "||site.*^$script",
            "||site.example^$removeparam=x",
            "||site.example^$csp=default-src 'self'",
            "||site.example^$redirect-rule=noopjs",
            "site.example##.ad",
            "site.example##+js(nowebrtc)",
            "site.example^$script",
        ] {
            assert_eq!(Target::of_browser(text), None, "{text}");
        }
        for (text, ip) in [
            ("||192.0.2.1^$script", "192.0.2.1"),
            ("||[2001:db8::1]^$script", "2001:db8::1"),
        ] {
            assert_eq!(
                Target::of_browser(text),
                IpRange::parse(ip).map(Target::Range),
                "{text}"
            );
        }
    }
}
