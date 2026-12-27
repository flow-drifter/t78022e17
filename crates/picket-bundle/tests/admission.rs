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

/// A list of 20,000 regexes that are only a text, as Pi-hole users have them, fits: each is charged as a text.
#[test]
fn regexes_that_are_a_text_are_charged_as_one() {
    let ls: Vec<String> = (0..20_000)
        .map(|i| format!("/^ads{i:05}\\.example$/"))
        .chain(["/tracker\\.example$/".to_string(), "/^metrics-/".to_string()])
        .collect();
    let (b, r, c) = at_budget(&ls, DEFAULT_BUDGET);
    assert!(r.patterns_over_budget().is_empty());
    assert!(c.pattern_admission.over_budget.is_empty());
    assert_eq!(b.patterns().patterns.len(), ls.len());
    for (name, blocked) in [
        ("ads00000.example", true),
        ("ads19999.example", true),
        ("x.ads19999.example", false),
        ("ads19999.example.org", false),
        ("x.tracker.example", true),
        ("trackerxexample", false),
        ("metrics-1.example", true),
        ("x.metrics-1.example", false),
    ] {
        let want = if blocked { Outcome::Block } else { Outcome::None };
        assert_eq!(outcome_both(&b, &r, name), (want.clone(), want), "{name}");
    }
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

/// A hostname glob and its regex written out are two patterns, each at its own cost, where they are looked
/// for by different texts, and otherwise one. In either order both sides decide the same, and an exception written like the
/// glob lifts its own feed's only.
#[test]
fn a_glob_and_its_regex_written_out_are_charged_as_they_are_held() {
    let same = ["adserver*.de", r"/^adserver[^\\.]*\.de$/"].map(|l| [l.to_string()]);
    let (b, _, c) = feeds_at_budget([&same[0], &same[1]], DEFAULT_BUDGET);
    let admitted = &c.pattern_admission;
    assert_eq!((admitted.resident.len(), admitted.copies.len()), (1, 1));
    assert_eq!(b.patterns().patterns.len(), 1);

    let glob = ["ads*.bücher.de".to_string(), "Ads*.Example.com".to_string()];
    let regex = [
        r"/^ads[^\\.]*\.xn--bcher-kva\.de$/",
        r"/^ads[^\\.]*\.example\.com$/",
    ]
    .map(String::from);
    let lifted = [&glob[..], &["@@ads*.example.com".to_string()]].concat();
    let cost: usize = parse_rules(&[&glob[..], &regex[..]].concat())
        .iter()
        .filter_map(|r| picket_rules::matcher::pattern_cost(&r.pattern_spec()?))
        .sum();
    // Just enough room for the four, then too little for the last.
    let budget = cost.div_ceil(3) * 4;
    let (idn, com) = ("ads1.xn--bcher-kva.de", "ads1.example.com");
    for feeds in [[&glob[..], &regex[..]], [&regex[..], &glob[..]]] {
        let (b, r, c) = feeds_at_budget(feeds, budget);
        assert_eq!(
            (b.patterns().patterns.len(), c.pattern_admission.copies.len()),
            (4, 0)
        );
        for (name, want) in [
            (idn, Outcome::Block),
            (com, Outcome::Block),
            ("x.ads1.example.com", Outcome::None),
            ("ads1.example.de", Outcome::None),
        ] {
            assert_eq!(agreed(&b, &r, name), want, "{name}");
        }
        let (b, r, _) = feeds_at_budget(feeds, budget - 4);
        assert_eq!(b.patterns().patterns.len(), 3);
        assert_eq!(r.patterns_over_budget(), [3]);
        assert_eq!(agreed(&b, &r, com), Outcome::Block);
    }
    let options = ["ads*.example.com$denyallow=q.example.com", "@@ads*.example.com"].map(String::from);
    let (b, r, _) = feeds_at_budget([&options, &[]], DEFAULT_BUDGET);
    assert_eq!(agreed(&b, &r, com), Outcome::None);
    for (feeds, want) in [
        ([&lifted[..], &regex[..]], Outcome::Block),
        ([&regex[..], &lifted[..]], Outcome::Block),
        ([&lifted[..], &lifted[..]], Outcome::None),
    ] {
        let (b, r, _) = feeds_at_budget(feeds, DEFAULT_BUDGET);
        assert_eq!(agreed(&b, &r, com), want);
        assert_eq!(agreed(&b, &r, idn), Outcome::Block);
    }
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

/// The blocks counted for their exclusions at a name are those its compiled value holds.
#[test]
fn exclusions_at_a_name_are_those_it_compiles_to() {
    use picket_bundle::compile::exclusions_at;
    use picket_bundle::rich::is_conditional;
    use picket_rules::badfilter::resolve_by_feed;
    use picket_rules::exclusion::{LocalExceptions, is_local_exception};

    let parts: [&[&str]; 2] = [
        &[
            "||a.test^",
            "||a.test^$important",
            "||a.test^$dnstype=A",
            "||a.test^$badfilter",
            "||a.test^$badfilter,dnstype=A",
            "@@||test^|",
            "@@||test^|$important",
            "@@||a.test^|",
            "@@||x.a.test^",
        ],
        &["||a.test^$important", "|a.test^", "@@||y.a.test^"],
    ];
    let mut held = 0;
    for chosen in 0..1u32 << (parts[0].len() + parts[1].len()) {
        let all = parts[0]
            .iter()
            .map(|l| ("x", *l))
            .chain(parts[1].iter().map(|l| ("y", *l)));
        let own = all.enumerate().filter(|(i, _)| chosen >> i & 1 == 1);
        let (feeds, lines): (Vec<&str>, Vec<String>) = own.map(|(_, (f, l))| (f, l.to_string())).unzip();
        let rules = parse_rules(&lines);
        assert_eq!(rules.len(), lines.len());
        let mut co = CompileOptions::new(BundlePurpose::Block, Some(psl()));
        co.feeds = Some(&feeds);
        let compiled = compile_rules(&rules, &co);
        let want: Vec<_> = compiled
            .keys
            .get("test.a")
            .map(|kv| kv.rich.iter().filter(|r| !is_conditional(r)).cloned().collect())
            .unwrap_or_default();
        let effects = resolve_by_feed(&rules, &feeds);
        let of = |feed: &str| {
            let own = rules.iter().zip(&effects).zip(&feeds);
            LocalExceptions::of(
                own.filter(|((r, _), f)| **f == feed && is_local_exception(r))
                    .map(|(r, _)| r),
            )
        };
        let local = [("x", of("x")), ("y", of("y"))];
        let exceptions = |f: &str| {
            local
                .iter()
                .find(|(l, e)| *l == f && !e.is_empty())
                .map(|(_, e)| e)
        };
        let at_name = (0..rules.len()).filter(|&i| rules[i].name().is_some_and(|n| n.reversed() == "test.a"));
        let mut got = Vec::new();
        for (_, r) in exclusions_at(
            "test.a",
            at_name.map(|i| (&rules[i], &effects[i], exceptions(feeds[i]))),
        ) {
            if !got.contains(&r) {
                got.push(r);
            }
        }
        assert_eq!(got, want, "{lines:?}");
        held += got.len();
    }
    assert!(held > 500, "{held}");
}

/// One feed whose blocks carry an exclusion each, below as many names as it has conditions: each name
/// has another two. What is left of them can be written. Combinations of exclusions alone, which take no
/// more room, move the cut no further.
#[test]
fn combinations_of_an_exclusion_and_a_condition_can_be_written() {
    const N: usize = 513;
    let past = |alone: usize| {
        let mut lines = vec!["@@||p.test^|$important".to_string()];
        for i in 0..alone {
            lines.push(format!("||x{i}.p.test^"));
            lines.push(format!("||x{i}.p.test^$important"));
        }
        lines.extend((0..N).map(|j| format!("@@||d{j}.test^|")));
        for (i, j) in (0..N * N).map(|n| (n / N, n % N)) {
            lines.push(format!("||c{i}.d{j}.test^"));
            lines.push(format!("||c{i}.d{j}.test^$important,denyallow=a{i}.aa"));
        }
        let rules = parse_rules(&lines);
        let feeds = vec!["x"; rules.len()];
        let mut co = CompileOptions::new(BundlePurpose::Block, Some(psl()));
        co.feeds = Some(&feeds);
        let c = compile_rules(&rules, &co);
        build(&c, &BuildOptions::new("adm", BundlePurpose::Block)).unwrap();
        c.past_rich.len()
    };
    let none = past(0);
    assert!((1..N * N).contains(&none), "{none}");
    assert!(past(5_000).abs_diff(none) < 10);
}

/// Beside other rules that nearly fill the segment, the same combinations leave out nothing while the
/// bundle can still be written with them.
#[test]
fn combinations_that_can_still_be_written_are_all_kept() {
    let names: String = (0..500).map(|i| format!("|k{i}.aa")).collect();
    let mut lines: Vec<String> = (0..1_015)
        .map(|i| format!("||r{i}.example^$denyallow=z{i}.aa{names},dnsrewrite=10.0.0.1"))
        .collect();
    lines.extend((0..120).map(|j| format!("@@||d{j}.test^|")));
    for (i, j) in (0..14_400).map(|n| (n / 120, n % 120)) {
        lines.push(format!("||c{i}.d{j}.test^"));
        lines.push(format!("||c{i}.d{j}.test^$important,denyallow=a{i}.aa"));
    }
    let rules = parse_rules(&lines);
    let feeds = vec!["x"; rules.len()];
    let mut co = CompileOptions::new(BundlePurpose::Block, Some(psl()));
    co.feeds = Some(&feeds);
    let c = compile_rules(&rules, &co);
    assert!(c.past_rich.is_empty() && c.cuts.is_empty());
    build(&c, &BuildOptions::new("adm", BundlePurpose::Block)).unwrap();
}

/// One feed whose blocks carry exclusions and nothing else. At each of `groups` names it has an exception
/// of its own beside an important one that all share, and below it twelve names, each with another subset
/// of four blocks that has an ordinary one.
fn exclusions_alone(groups: usize) -> Vec<String> {
    let mut lines = vec!["@@||ad*.p.test^$important".to_string()];
    for k in 0..groups {
        lines.push(format!("@@||zz*.g{k}.p.test^"));
        for m in (1..16usize).filter(|m| m & 3 != 0) {
            let name = format!("x{m}.g{k}.p.test^");
            let blocks = [
                format!("||{name}"),
                format!("*.{name}"),
                format!("||{name}$important"),
                format!("*.{name}$important"),
            ];
            lines.extend(
                blocks
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| m >> i & 1 == 1)
                    .map(|b| b.1),
            );
        }
    }
    lines
}

/// How many blocks of `exclusions_alone(groups)` keep whole in its compile, which can be written.
fn kept_whole(groups: usize) -> usize {
    let rules = parse_rules(&exclusions_alone(groups));
    let feeds = vec!["x"; rules.len()];
    let mut co = CompileOptions::new(BundlePurpose::Block, Some(psl()));
    co.feeds = Some(&feeds);
    let c = compile_rules(&rules, &co);
    build(&c, &BuildOptions::new("adm", BundlePurpose::Block)).unwrap();
    c.cuts.values().filter(|cut| cut.is_empty()).count()
}

#[test]
fn combinations_of_exclusions_alone_can_be_written() {
    assert!((1..560_000).contains(&kept_whole(20_000)));
}

/// A little below the writer's limit no exclusion is lost.
#[test]
fn combinations_of_exclusions_that_fit_are_all_kept() {
    assert_eq!(kept_whole(19_000), 0);
}
