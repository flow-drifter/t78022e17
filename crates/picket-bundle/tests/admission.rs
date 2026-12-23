//! Pattern admission (review round 1, B3; bundles.md §2 "Determinism", §6; rules.md §3–§4): the
//! compiler, the edge reader and picket-rules' reference matcher keep the same patterns under the
//! same budget, with one cost model, so a name is never blocked on the edge by a pattern the
//! reference dropped, nor the reverse.

use crate::common::*;
use picket_bundle::compile::{BuildOptions, CompileOptions, build, compile_rules, load_bundle};
use picket_bundle::page::MemPages;
use picket_bundle::patterns::{DEFAULT_BUDGET, PatternFate};
use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};

fn lines(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("/^ad{i:05}[a-z]+\\./")).collect()
}

/// Compiles and loads with one budget for compiler, reader and reference; returns the loaded
/// bundle, the reference and the compile.
fn at_budget(
    lines: &[String],
    budget: usize,
) -> (
    picket_bundle::Bundle,
    BundleMatcher,
    picket_bundle::compile::Compiled,
) {
    let rules = parse_rules(lines);
    let mut co = CompileOptions::new(BundlePurpose::Block, Some(psl()));
    co.pattern_budget = budget;
    let c = compile_rules(&rules, &co);
    let built = build(&c, &BuildOptions::new("adm", BundlePurpose::Block)).unwrap();
    let b = load_bundle(
        &built.head_blob.bytes,
        &built.blobs,
        Some(&MemPages::default()),
        budget,
    )
    .unwrap();
    let r = reference(BundlePurpose::Block, rules).with_regex_budget(budget);
    (b, r, c)
}

fn outcome_both(b: &picket_bundle::Bundle, r: &BundleMatcher, name: &str) -> (Outcome, Outcome) {
    let q = Query::name(name);
    (
        bundle_decision(b, &MemPages::default(), &q).outcome,
        reference_outcome(r, &q),
    )
}

/// The reviewers' case at the default budget: 18,000 small regexes. The reference keeps the first
/// few thousand; the bundle must keep exactly those, so `ad10000x.example` is no result on both.
#[test]
fn many_patterns_at_the_default_budget() {
    let ls = lines(18_000);
    let (b, r, c) = at_budget(&ls, DEFAULT_BUDGET);
    let dropped = r.patterns_over_budget();
    assert!(
        !dropped.is_empty() && dropped.len() < 18_000,
        "{} dropped",
        dropped.len()
    );
    assert_eq!(c.pattern_admission.over_budget, dropped);
    let kept = 18_000 - dropped.len();
    assert_eq!(
        b.patterns().patterns.len(),
        kept,
        "the edge holds the reference's set"
    );
    assert_eq!(
        b.patterns().patterns.over_budget(),
        0,
        "nothing more is cut on the edge"
    );
    for name in ["ad00000x.example", "ad10000x.example", "ad17999x.example"] {
        let (got, want) = outcome_both(&b, &r, name);
        assert_eq!(got, want, "{name}");
    }
    let last = format!("ad{:05}x.example", kept - 1);
    assert_eq!(outcome_both(&b, &r, &last), (Outcome::Block, Outcome::Block));
    let first_dropped = format!("ad{:05}x.example", kept);
    assert_eq!(
        outcome_both(&b, &r, &first_dropped),
        (Outcome::None, Outcome::None)
    );
}

/// Budgets that cut at assorted points, with badfiltered and catch-all patterns in the list (they
/// take places in the reference's order): every path agrees on every name, and the fates list
/// what was dropped.
#[test]
fn agreement_across_budgets() {
    let mut ls = lines(120);
    ls.insert(10, "/^ad00011[a-z]+\\./$badfilter".to_string());
    ls.insert(20, "||*^$dnstype=MX".to_string());
    ls.insert(30, "/(?:a|b)*a(?:a|b){12}/".to_string());
    // Text rules take their places in the same order, at a small part of a regex's cost.
    for i in 0..60 {
        ls.insert(i * 3, format!("||txt{i:02}*.example^"));
    }
    ls.push("@@||txt07*.example^".to_string());
    let one = picket_rules::matcher::regex_source_cost("^ad00000[a-z]+\\.").unwrap();
    for budget in [1, one * 2, one * 30, one * 61, one * 100, DEFAULT_BUDGET] {
        let (b, r, c) = at_budget(&ls, budget);
        assert_eq!(
            c.pattern_admission.over_budget,
            r.patterns_over_budget(),
            "budget {budget}"
        );
        assert_eq!(b.patterns().patterns.over_budget(), 0, "budget {budget}");
        let over = c
            .patterns
            .iter()
            .filter(|p| p.admit == picket_bundle::patterns::PatternAdmit::OverBudget)
            .count();
        assert!(over <= c.pattern_admission.over_budget.len());
        for i in (0..120).step_by(7).chain([11, 119]) {
            let name = format!("ad{i:05}q.example");
            let (got, want) = outcome_both(&b, &r, &name);
            assert_eq!(got, want, "budget {budget}: {name}");
        }
        for i in 0..60 {
            let name = format!("www.txt{i:02}a.example");
            let (got, want) = outcome_both(&b, &r, &name);
            assert_eq!(got, want, "budget {budget}: {name}");
        }
        let (got, want) = outcome_both(&b, &r, "abbbbbbbbbbbb.example");
        assert_eq!(got, want, "budget {budget}: the lazy pattern");
    }
    // The fates of a cut compile list the drops for core's bundle_guardrail.
    let rules = parse_rules(&ls);
    let mut co = CompileOptions::new(BundlePurpose::Block, Some(psl()));
    co.pattern_budget = one * 30;
    let c = compile_rules(&rules, &co);
    let built = build(&c, &BuildOptions::new("adm", BundlePurpose::Block)).unwrap();
    assert!(built.pattern_fates.contains(&PatternFate::OverBudget));
    assert_eq!(built.pattern_fates.len(), c.patterns.len());
}

/// Compiles two feeds' rules as a block bundle at `budget` and loads it, with its reference.
fn feeds_at_budget(
    feeds: [&[String]; 2],
    budget: usize,
) -> (
    picket_bundle::Bundle,
    BundleMatcher,
    picket_bundle::compile::Compiled,
) {
    let [a, b] = feeds.map(parse_rules);
    let names: Vec<&str> = a.iter().map(|_| "a").chain(b.iter().map(|_| "b")).collect();
    let rules: Vec<_> = a.into_iter().chain(b).collect();
    let mut co = CompileOptions::new(BundlePurpose::Block, Some(psl()));
    co.pattern_budget = budget;
    co.feeds = Some(&names);
    let c = compile_rules(&rules, &co);
    let built = build(&c, &BuildOptions::new("adm", BundlePurpose::Block)).unwrap();
    let pages = MemPages::default();
    let b = load_bundle(&built.head_blob.bytes, &built.blobs, Some(&pages), budget).unwrap();
    let r = BundleMatcher::by_feed(BundlePurpose::Block, rules, &names)
        .with_public_suffix_list(psl())
        .with_regex_budget(budget);
    (b, r, c)
}

/// The outcome on both sides, which must be one: an edge finds nothing where the reference names the
/// exception that cancelled a block.
fn agreed(b: &picket_bundle::Bundle, r: &BundleMatcher, name: &str) -> Outcome {
    let (got, want) = outcome_both(b, r, name);
    let want = if want == Outcome::Exception {
        Outcome::None
    } else {
        want
    };
    assert_eq!(got, want, "{name}");
    got
}

/// What each of [`lines`] costs.
fn cost_of_one() -> usize {
    let spec = parse_rules(&lines(1))[0].pattern_spec().unwrap();
    picket_rules::matcher::pattern_cost(&spec).unwrap()
}

/// A list that two feeds have takes the room of one. What the second adds has the rest of the budget.
#[test]
fn a_pattern_two_feeds_list_is_charged_once() {
    let ls = lines(40);
    let one = cost_of_one();
    // Room for 30 patterns: the 20 both list, the second feed's own ten.
    let budget = (one * 30).div_ceil(3) * 4 + 4;
    let second: Vec<String> = ls[..32].to_vec();
    let (b, r, c) = feeds_at_budget([&ls[..20], &second], budget);
    assert_eq!(b.patterns().patterns.len(), 30);
    assert_eq!(b.patterns().patterns.over_budget(), 0);
    assert_eq!(c.pattern_admission.resident.len(), 30);
    assert_eq!(c.pattern_admission.copies.len(), 20);
    assert_eq!(c.pattern_admission.over_budget, [50, 51]);
    assert_eq!(r.patterns_over_budget(), [50, 51]);
    for (i, want) in [(0, Outcome::Block), (29, Outcome::Block), (30, Outcome::None)] {
        assert_eq!(agreed(&b, &r, &format!("ad{i:05}x.example")), want);
    }
    // Both feeds' rules are named for a name they block.
    let m = r.match_dotted("ad00000x.example", &Default::default());
    assert_eq!(m.matches.iter().map(|m| m.rule).collect::<Vec<_>>(), [0, 20]);
}

/// A feed's `$badfilter` rules and exceptions cancel its own copy of a pattern. The other feed's stays,
/// also where the cancelled one comes first.
#[test]
fn cancelling_one_copy_leaves_the_other() {
    let pattern = "/^ad00000[a-z]+\\./".to_string();
    let plain = vec![pattern.clone()];
    for cancel in [format!("{pattern}$badfilter"), format!("@@{pattern}")] {
        let cancelled = vec![pattern.clone(), cancel.clone()];
        for feeds in [[&cancelled[..], &plain[..]], [&plain[..], &cancelled[..]]] {
            let (b, r, _) = feeds_at_budget(feeds, DEFAULT_BUDGET);
            assert_eq!(b.patterns().patterns.len(), 1, "{cancel}");
            assert_eq!(agreed(&b, &r, "ad00000x.example"), Outcome::Block, "{cancel}");
        }
        let (b, r, _) = feeds_at_budget([&cancelled, &cancelled], DEFAULT_BUDGET);
        assert_eq!(b.patterns().patterns.len(), 0, "{cancel}");
        assert_eq!(agreed(&b, &r, "ad00000x.example"), Outcome::None, "{cancel}");
    }
    // Cancelled for some queries only, a copy is another pattern.
    let some = vec![pattern.clone(), format!("{pattern}$badfilter,dnstype=A")];
    let (b, r, c) = feeds_at_budget([&some, &plain], DEFAULT_BUDGET);
    assert_eq!(b.patterns().patterns.len(), 2);
    assert_eq!(c.pattern_admission.resident.len(), 2);
    assert_eq!(agreed(&b, &r, "ad00000x.example"), Outcome::Block);
}

/// Lists that share patterns with other flags and conditions, cancel some, and pass the budget at any
/// place: compile, edge and reference keep the same.
#[test]
fn shared_patterns_agree_at_any_budget() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let one = cost_of_one();
    for round in 0..150 {
        let mut feed = || -> Vec<String> {
            (0..12)
                .map(|_| {
                    let text = format!("/^ad{:05}[a-z]+\\./", below(8));
                    match below(12) {
                        0 => format!("{text}$badfilter"),
                        1 => format!("{text}$badfilter,dnstype=A"),
                        2 => format!("@@{text}"),
                        3 => format!("{text}$important"),
                        4 => format!("{text}$dnstype=A"),
                        5 => format!("{text}$dnstype=AAAA"),
                        6 => format!("{text}$dnsrewrite=192.0.2.1"),
                        _ => text,
                    }
                })
                .collect()
        };
        let (x, y) = (feed(), feed());
        let budget = usize::try_from(1 + below(14)).unwrap() * one * 4 / 3 + 4;
        let (b, r, c) = feeds_at_budget([&x, &y], budget);
        assert_eq!(b.patterns().patterns.over_budget(), 0, "round {round}");
        assert_eq!(
            c.pattern_admission.over_budget,
            r.patterns_over_budget(),
            "round {round}"
        );
        for i in 0..8 {
            agreed(&b, &r, &format!("ad{i:05}q.example"));
        }
    }
}
