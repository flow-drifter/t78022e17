//! Which of a bundle's patterns it holds. Core's build, its reference matcher and its log replay all
//! ask [`Admission`], pattern by pattern in the same order, so that they leave out the same ones. The
//! edge gets only what the build kept.
//!
//! The pattern budget bounds memory, which says little about time: 60,000 short texts that nothing
//! filters take 16 MiB and cost every lookup milliseconds. So what one lookup may have to run is counted
//! too. The limits are about ten times what public lists hold (`docs/benchmarks/pattern-work.md`).
//!
//! They are only for the blocks of a block bundle ([`is_limited`]). Without an exception its block would stand,
//! so an allowed name would be blocked. Without a rule of a lookup scope its name could be sent to a provider
//! that mustn't have it. Those that cancel rewrites run in every bundle, so Core refuses the update
//! of a feed with too many ([`feed_group`]).
//!
//! The number of patterns is limited too ([`MAX_PATTERNS`]), exceptions included. They take their places
//! first.

use std::collections::HashMap;
use std::net::Ipv6Addr;

use crate::matcher::{BundlePurpose, pattern_admission_limit};
use crate::rule::{PatternForm, PatternSpec, Rule};

/// The most patterns whose shortcuts start alike, with the same [`START`] bytes, and the most that nearly
/// every name runs ([`group`]). This bounds what an ordinary name runs. One that a list is made for can
/// hold many starts, each with its own patterns.
pub const MAX_ALIKE: usize = 1000;
/// Names written so that they are patterns (`||www.name`) start alike in thousands with fewer bytes. With more, a
/// list made for one name has more starts to use.
const START: usize = 8;
/// The shortest shortcut that keeps a pattern from running for most names.
const SHORTEST: usize = 3;
/// What shortcuts are looked for in begins so, for many names.
const COMMON: &[u8] = b"http://www.";
/// The most separators (`^`) in a text rule. A name of separators can nearly match a long run of them at
/// each of its places.
pub const MAX_SEPARATORS: usize = 8;

/// The most patterns that a bundle holds. Core doesn't build an allow bundle or a lookup scope with more, since a
/// name whose rule were left out would be blocked, or sent to a lookup provider that mustn't have it.
pub const MAX_PATTERNS: usize = 64 * 1024;

/// The limit, besides the budget, that leaves a pattern out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WorkLimit {
    /// [`MAX_SEPARATORS`].
    Separators,
    /// [`MAX_ALIKE`] that nearly every name runs.
    Unfiltered,
    /// [`MAX_ALIKE`] whose shortcuts start alike.
    Alike,
    /// [`MAX_PATTERNS`].
    Count,
}

/// What [`Admission::decide`] says of a pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The bundle holds it, at this cost.
    Kept(usize),
    /// The budget is used up.
    OverBudget,
    PastLimit(WorkLimit),
    /// Its regex doesn't build.
    TooLarge,
}

/// Decides one pattern after the other.
#[derive(Clone, Debug)]
pub struct Admission {
    limit: usize,
    used: usize,
    /// How many patterns are kept.
    kept: usize,
    /// A pattern didn't fit the budget: every later one is over it too.
    full: bool,
    /// The limited patterns kept, by their [`group`].
    alike: HashMap<Option<Box<[u8]>>, usize>,
}

/// True for a rule that the limits on a lookup's work count and may leave out: neither an exception nor a rule
/// of an allow bundle or a lookup scope.
pub fn is_limited(purpose: BundlePurpose, rule: &Rule) -> bool {
    purpose == BundlePurpose::Block && !rule.is_exception()
}

/// The start of a pattern's shortcut, by which patterns are counted together; `None` where it has none, or one that most names hold. Of an IPv6
/// address the whole, which only its own text holds: a list can have thousands in one network.
pub fn group(spec: &PatternSpec) -> Option<&[u8]> {
    let shortcut = spec.shortcut.as_deref()?;
    let is_address = shortcut.parse::<Ipv6Addr>().is_ok();
    let shortcut = shortcut.as_bytes();
    if is_address {
        return Some(shortcut);
    }
    let start = shortcut.get(..START).unwrap_or(shortcut);
    let common = COMMON.windows(start.len().max(1)).any(|w| w == start);
    (start.len() >= SHORTEST && !common).then_some(start)
}

/// The [`group`] by which a feed's patterns are counted; with those that nearly every name runs, one with more
/// than [`MAX_SEPARATORS`].
pub fn feed_group(spec: &PatternSpec) -> Option<&[u8]> {
    group(spec).filter(|_| !has_many_separators(spec))
}

fn has_many_separators(spec: &PatternSpec) -> bool {
    matches!(spec.form, PatternForm::Text(_))
        && spec.source.bytes().filter(|b| *b == b'^').count() > MAX_SEPARATORS
}

impl Admission {
    /// For a bundle with this pattern budget.
    pub fn new(budget: usize) -> Admission {
        Admission {
            limit: pattern_admission_limit(budget),
            used: 0,
            kept: 0,
            full: false,
            alike: HashMap::new(),
        }
    }

    /// The same with room for any cost: what a larger budget would keep of the patterns still to come.
    pub fn without_budget(&self) -> Admission {
        Admission {
            limit: usize::MAX,
            full: false,
            ..self.clone()
        }
    }

    /// True once the budget is used up.
    pub fn is_full(&self) -> bool {
        self.full
    }

    /// Decides `spec`, one that takes a place ([`PatternSpec::takes_place`]). `cost` works out what it costs,
    /// `None` when it doesn't build; it isn't asked for a pattern that is left out anyway. One that matches
    /// every name is never over the budget. `limited`: [`is_limited`]. `held`: false for one that `$badfilter`
    /// rules remove, which takes its place in the budget but isn't counted among those the bundle holds.
    pub fn decide(
        &mut self,
        spec: &PatternSpec,
        limited: bool,
        held: bool,
        cost: impl FnOnce() -> Option<usize>,
    ) -> Decision {
        if self.full && !matches!(spec.form, PatternForm::All) {
            return Decision::OverBudget;
        }
        if limited && has_many_separators(spec) {
            return Decision::PastLimit(WorkLimit::Separators);
        }
        let group = group(spec).map(Box::from);
        let alike = self.alike.get(&group).copied().unwrap_or(0);
        if limited && alike >= MAX_ALIKE {
            return Decision::PastLimit(match group {
                Some(_) => WorkLimit::Alike,
                None => WorkLimit::Unfiltered,
            });
        }
        if held && self.kept >= MAX_PATTERNS {
            return Decision::PastLimit(WorkLimit::Count);
        }
        let Some(cost) = cost() else {
            return Decision::TooLarge;
        };
        if self.used.saturating_add(cost) > self.limit {
            self.full = true;
            return Decision::OverBudget;
        }
        self.used = self.used.saturating_add(cost);
        self.kept = self.kept.saturating_add(usize::from(held));
        if limited {
            self.alike.insert(group, alike.saturating_add(1));
        }
        Decision::Kept(cost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QueryCtx;
    use crate::flags::Flags;
    use crate::matcher::{BundleMatcher, Outcome, pattern_admission, pattern_cost};

    fn rule(kind: &str, text: &str, flags: Flags) -> Rule {
        Rule::from_stored("dns", kind, text, flags.bits(), "{}").unwrap()
    }

    fn read(line: &str) -> Rule {
        use crate::classify::{Item, Line, classify_adblock_line};
        match classify_adblock_line(line, false) {
            Line::Items(items) => match items.into_iter().next() {
                Some(Item::Rule(rule)) => rule,
                other => panic!("{line}: {other:?}"),
            },
            Line::Skipped => panic!("{line}"),
        }
    }

    fn block(text: &str) -> Rule {
        rule("pattern", text, Flags::B_EXACT)
    }

    /// `n` texts without two bytes in a row to search for.
    fn unfiltered(n: usize) -> Vec<Rule> {
        let letter = |i: usize| char::from(b'a' + u8::try_from(i % 26).unwrap());
        (0..n)
            .map(|i| block(&format!("{}*{}*{}^", letter(i), letter(i / 26), letter(i / 676))))
            .collect()
    }

    fn past(rules: &[Rule]) -> Vec<(usize, WorkLimit)> {
        let budget = 224 << 20;
        let admission = pattern_admission(BundlePurpose::Block, rules, budget);
        assert!(admission.over_budget.is_empty() && admission.too_large.is_empty());
        // The matcher leaves out the same.
        let matcher = BundleMatcher::new(BundlePurpose::Block, rules.to_vec()).with_regex_budget(budget);
        let places: Vec<usize> = admission.past_limits.iter().map(|p| p.0).collect();
        assert_eq!(matcher.patterns_past_limits(), places);
        admission.past_limits
    }

    #[test]
    fn patterns_that_one_text_runs_are_counted() {
        let mut rules = unfiltered(MAX_ALIKE);
        // A regex without a shortcut counts too, one with a shortcut has a group of its own.
        rules.push(block("||tracker*.example^"));
        assert_eq!(past(&rules), []);
        rules.push(rule("regex", "/^[a-z]?x$/", Flags::B_EXACT));
        rules.push(block("z*z*z*z^"));
        // A shortcut that most names hold keeps none of them out.
        rules.extend(["co*z^", "||www.*z^", "http*z^"].map(block));
        // One that repeats a pattern left out is left out with it, and one that repeats a kept one kept.
        rules.push(block("z*z*z*z^"));
        rules.push(rules[0].clone());
        let n = MAX_ALIKE;
        let left_out: Vec<_> = (n + 1..n + 7).map(|i| (i, WorkLimit::Unfiltered)).collect();
        assert_eq!(past(&rules), left_out);

        // Those whose shortcuts have eight bytes at their start in common, whatever follows.
        let mut rules: Vec<Rule> = (0..=n)
            .map(|i| block(&format!("||trackers{i:04}*.example^")))
            .collect();
        rules.push(block("||tracing-ads*.example^"));
        rules.push(rule("regex", "/^trackers\\./", Flags::B_EXACT));
        assert_eq!(past(&rules), [(n, WorkLimit::Alike), (n + 2, WorkLimit::Alike)]);

        // Names written as patterns differ within them.
        let names: Vec<Rule> = (0..3 * n)
            .map(|i| block(&format!("||www.a{i:04}.example")))
            .collect();
        assert_eq!(past(&names), []);

        // Addresses of one network start alike too, but none runs for another.
        let addresses: Vec<Rule> = (0..n + 500)
            .map(|i| block(&format!("||2001:db8::{i:x}^")))
            .collect();
        assert_eq!(past(&addresses), []);
    }

    /// Exceptions take their places first. Only with more of them than a bundle holds is one left out.
    #[test]
    fn a_bundle_holds_a_number_of_patterns() {
        let texts = |prefix: &str, n: usize| -> Vec<Rule> {
            (0..n)
                .map(|i| read(&format!("{prefix}||{i:05}ads*.example^")))
                .collect()
        };
        let mut rules = texts("", MAX_PATTERNS);
        assert_eq!(past(&rules), []);
        // One that doesn't match anything takes no place, and one that repeats another has the other's.
        rules.push(read("^$dnstype=A"));
        rules.push(rules[7].clone());
        assert_eq!(past(&rules), []);
        rules.push(read("@@||ok*.example^"));
        let last = (MAX_PATTERNS - 1, WorkLimit::Count);
        assert_eq!(past(&rules), [last]);
        rules.push(rules[MAX_PATTERNS - 1].clone());
        assert_eq!(past(&rules), [last, (rules.len() - 1, WorkLimit::Count)]);

        // One that a `$badfilter` rule removes isn't in the bundle, and neither is what repeats it.
        let mut rules = texts("", MAX_PATTERNS + 1);
        for i in [3, 900] {
            rules.push(rules[i].clone());
            rules.push(read(&format!("||{i:05}ads*.example^$badfilter")));
        }
        rules.push(read("||other-shop*.example^"));
        assert_eq!(past(&rules), []);
        rules.push(read("||third-shop*.example^"));
        assert_eq!(past(&rules), [(rules.len() - 1, WorkLimit::Count)]);

        let mut rules = vec![block("||shop*.example^")];
        rules.extend(texts("@@", MAX_PATTERNS + 1));
        assert_eq!(
            past(&rules),
            [(0, WorkLimit::Count), (MAX_PATTERNS + 1, WorkLimit::Count)]
        );

        // One for every name lifts nothing either when it is left out.
        rules.truncate(MAX_PATTERNS + 1);
        let outcome = |rules: &[Rule]| {
            let matcher =
                BundleMatcher::new(BundlePurpose::Block, rules.to_vec()).with_regex_budget(224 << 20);
            let query = QueryCtx {
                qtype: 1,
                ..QueryCtx::default()
            };
            matcher.match_dotted("shop.test", &query).outcome
        };
        rules[0] = read("||shop.test^");
        let every = read("@@*$dnstype=A");
        rules.push(every.clone());
        assert_eq!(outcome(&rules), Outcome::Block);
        rules[1] = every;
        assert_eq!(outcome(&rules), Outcome::Exception);
    }

    #[test]
    fn a_text_has_a_most_separators() {
        let of = |n: usize| block(&format!("{}ads", "^001".repeat(n)));
        assert_eq!(
            past(&[of(MAX_SEPARATORS), of(MAX_SEPARATORS + 1)]),
            [(1, WorkLimit::Separators)]
        );
        // In a regex that byte is an anchor or part of a class.
        let regex = rule("regex", &format!("/^{}x/", "[^a]".repeat(20)), Flags::B_EXACT);
        assert_eq!(past(&[regex]), []);
    }

    /// Without an exception its block would stand, so the limits leave out none, nor any rule of an allow
    /// bundle or a lookup scope, and none takes the place of a block.
    #[test]
    fn only_blocks_are_limited() {
        let n = MAX_ALIKE + 1;
        let of = |purpose, rules: &[Rule], name: &str, ctx: &QueryCtx<'_>| {
            assert_eq!(pattern_admission(purpose, rules, 224 << 20).past_limits, []);
            let matcher = BundleMatcher::new(purpose, rules.to_vec());
            assert!(matcher.patterns_past_limits().is_empty());
            matcher.match_dotted(name, ctx).outcome
        };
        let any = QueryCtx::default();

        // For every name, with a client each. The last keeps its answer.
        let lines = (0..n).map(|i| format!("@@*$dnsrewrite,client=192.0.{}.{}", 2 + i / 250, 1 + i % 250));
        let lines = std::iter::once("||x.example^$dnsrewrite=NXDOMAIN;;".to_string()).chain(lines);
        let rules: Vec<Rule> = lines.map(|l| read(&l)).collect();
        assert_eq!(rules.len(), n + 1);
        let last = QueryCtx {
            client_ip: Some(
                format!("192.0.{}.{}", 2 + (n - 1) / 250, 1 + (n - 1) % 250)
                    .parse()
                    .unwrap(),
            ),
            ..QueryCtx::default()
        };
        assert_eq!(
            of(BundlePurpose::Block, &rules, "x.example", &last),
            Outcome::None
        );
        assert_ne!(of(BundlePurpose::Block, &rules, "x.example", &any), Outcome::None);

        // Names left out of a scope, by texts that start alike.
        let alike = |prefix: &str| -> Vec<Rule> {
            (0..n)
                .map(|i| read(&format!("{prefix}||track{i:04}*.shop.example^")))
                .collect()
        };
        let mut rules = vec![read("||shop.example^")];
        rules.extend(alike("@@"));
        let name = format!("track{:04}x.shop.example", n - 1);
        assert_eq!(of(BundlePurpose::LookupScope, &rules, &name, &any), Outcome::None);
        assert_eq!(
            of(BundlePurpose::LookupScope, &rules, "shop.example", &any),
            Outcome::InScope
        );

        // Names in a scope, which a provider gets only then, or never.
        assert_eq!(
            of(BundlePurpose::LookupScope, &alike(""), &name, &any),
            Outcome::InScope
        );

        // Names an allow bundle allows, by a rule with `@@` and without.
        for prefix in ["", "@@"] {
            assert_eq!(
                of(BundlePurpose::Allow, &alike(prefix), &name, &any),
                Outcome::Allow
            );
        }

        // Any number of exceptions leaves the blocks their places.
        let mut rules = alike("@@");
        rules.extend(alike("").drain(..MAX_ALIKE));
        assert_eq!(past(&rules), []);
        rules.push(read("||trackers*.shop.example^"));
        assert_eq!(past(&rules), [(n + MAX_ALIKE, WorkLimit::Alike)]);
        let separators = read(&format!("@@{}ads", "^001".repeat(MAX_SEPARATORS + 1)));
        assert_eq!(past(&[separators]), []);
    }

    #[test]
    fn a_feeds_patterns_are_counted_with_those_that_run_together() {
        let of = |line: &str| feed_group(&read(line).pattern_spec().unwrap()).map(<[u8]>::to_vec);
        for line in [
            "@@*$client=192.0.2.1",
            "@@||a*b*c^",
            "@@||www.*z^",
            "@@/^[a-z]?x$/",
            "@@^001^002^003^004^005^006^007^008^009",
            "@@||a*b*c^$badfilter,dnsrewrite=NXDOMAIN;;",
        ] {
            assert_eq!(of(line), None, "{line}");
        }
        assert_eq!(of("@@||cdn7*.shop.example^"), Some(b".shop.ex".to_vec()));
        assert_eq!(of("@@||2001:db8::1*2^"), Some(b"2001:db8::1".to_vec()));
    }

    /// A rule for every name, of which a list can have any number with other conditions, runs for each. It has
    /// a place after the budget has run out too.
    #[test]
    fn rules_for_every_name_are_counted() {
        let every = |i: usize| {
            let (kind, text) = [("pattern", "*"), ("regex", "/.*/")][i % 2];
            let conditions = format!(r#"{{"denyallow":["n{i}.test"]}}"#);
            Rule::from_stored("dns", kind, text, Flags::B_EXACT.bits(), &conditions).unwrap()
        };
        let mut rules: Vec<Rule> = (0..=MAX_ALIKE).map(every).collect();
        assert_eq!(past(&rules), [(MAX_ALIKE, WorkLimit::Unfiltered)]);
        rules.insert(0, block("||tracker*.example^"));
        let admission = pattern_admission(BundlePurpose::Block, &rules, 1);
        assert_eq!(admission.over_budget, [0]);
        assert_eq!(admission.past_limits, [(MAX_ALIKE + 1, WorkLimit::Unfiltered)]);
    }

    /// What is left out by a limit takes nothing of the budget, and past the budget all is over it.
    #[test]
    fn a_pattern_left_out_costs_nothing() {
        let specs: Vec<PatternSpec> = unfiltered(MAX_ALIKE + 1)
            .iter()
            .filter_map(Rule::pattern_spec)
            .collect();
        let cost = |s: &PatternSpec| pattern_cost(s).unwrap();
        let all: usize = specs[..MAX_ALIKE].iter().map(cost).sum();
        let other = block("||tracker*.example^").pattern_spec().unwrap();
        // The budget whose usable part holds just these and one more.
        let budget = (all + cost(&other)).div_ceil(3) * 4;
        let mut admission = Admission::new(budget);
        for s in &specs[..MAX_ALIKE] {
            assert_eq!(
                admission.decide(s, true, true, || Some(cost(s))),
                Decision::Kept(cost(s))
            );
        }
        let asked = || panic!("its cost isn't needed");
        assert_eq!(
            admission.decide(&specs[MAX_ALIKE], true, true, asked),
            Decision::PastLimit(WorkLimit::Unfiltered)
        );
        assert_eq!(admission.decide(&other, true, true, || None), Decision::TooLarge);
        assert_eq!(
            admission.decide(&other, true, true, || Some(cost(&other))),
            Decision::Kept(cost(&other))
        );
        assert!(!admission.is_full());
        let more = block("||banner*.example^").pattern_spec().unwrap();
        assert_eq!(
            admission.decide(&more, true, true, || Some(cost(&more))),
            Decision::OverBudget
        );
        assert!(admission.is_full());
        assert_eq!(
            admission.decide(&specs[MAX_ALIKE], true, true, || None),
            Decision::OverBudget
        );
    }
}
