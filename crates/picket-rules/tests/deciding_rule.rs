//! Which rule decides, and which others are said to match.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

use std::net::{IpAddr, Ipv4Addr};

use jiff::Timestamp;
use picket_rules::admission::MAX_ALIKE;
use picket_rules::badfilter::{ScanLimits, left_out_exceptions_within};
use picket_rules::flags::Level;
use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines};
use picket_rules::matcher::{BundleMatcher, BundlePurpose, MatchResult, Outcome, OverriddenBy, Role};
use picket_rules::rewrite::RewriteAnswer;
use picket_rules::rule::Rule;
use picket_rules::{QueryCtx, RuleName};

/// The lines' rules, one for each line, so that a rule has its line's place.
fn adblock<S: AsRef<str>>(lines: &[S]) -> Vec<Rule> {
    let text = lines.iter().map(AsRef::as_ref).collect::<Vec<_>>().join("\n");
    let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, Timestamp::UNIX_EPOCH);
    let mut rules = Vec::new();
    parse_lines(text.as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
    assert_eq!(rules.len(), lines.len(), "{text}");
    rules
}

fn matcher<S: AsRef<str>>(purpose: BundlePurpose, lines: &[S]) -> BundleMatcher {
    BundleMatcher::new(purpose, adblock(lines))
}

/// A query of type A from a client.
const A: QueryCtx<'static> = QueryCtx {
    qtype: 1,
    client_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
    client_names: &[],
    client_tags: &[],
};

/// What a block bundle of these lines answers.
fn answer<S: AsRef<str>>(lines: &[S], name: &str) -> Outcome {
    matcher(BundlePurpose::Block, lines)
        .match_dotted(name, &A)
        .outcome
}

fn cname(target: &str) -> Outcome {
    Outcome::Rewrite(RewriteAnswer::Cname(target.to_string()))
}

/// Each match's rule and role, in rule order.
fn roles(r: &MatchResult) -> Vec<(usize, Role)> {
    let mut v: Vec<(usize, Role)> = r.matches.iter().map(|m| (m.rule, m.role)).collect();
    v.sort_by_key(|m| m.0);
    v
}

/// Which of two rewrites answers, by the browser rules above them. Verdicts from AdGuard's own
/// filter library.
#[test]
fn browser_rules_move_the_rewrites_below_them() {
    let options = |o: &str| vec![format!("||example/ads${o}")];
    let urls = |scheme: &str, n: usize| (0..n).map(|i| format!("{scheme}://example/{i}")).collect();
    for (above, want) in [
        (options("script"), "two.example"),
        (options(""), "two.example"),
        (options("dnstype=A,script"), "two.example"),
        // AdGuard refuses these values, and so the whole line.
        (options("dnstype=XX,script"), "one.example"),
        (options("dnsrewrite=bad_host,script"), "one.example"),
        (options("client=,script"), "one.example"),
        (options("ctag=,script"), "one.example"),
        (options("denyallow=,script"), "one.example"),
        (options("denyallow=~a.com,script"), "one.example"),
        // Each URL is filed under the next five bytes of its text that are free. The last one takes
        // `examp`, so the first rewrite moves behind the second.
        (urls("ws", 6), "two.example"),
        (urls("wss", 7), "two.example"),
    ] {
        let mut lines: Vec<String> = above;
        lines.extend(["one", "two"].map(|t| format!("||example^$dnsrewrite={t}.example")));
        assert_eq!(answer(&lines, "example"), cname(want), "{lines:?}");
    }
}

/// The rule reported as the one that decided, and what became of the others.
#[test]
fn the_deciding_rule_and_the_others() {
    use Role::{AlsoMatched, Decisive};
    let excepted = Role::Overridden(OverriddenBy::Exception);
    let unrewritten = Role::Overridden(OverriddenBy::RewriteException);
    for (lines, name, want) in [
        // AdGuard asks host rules only when no other rule matches.
        (
            &["a.example", "||a.example^"][..],
            "a.example",
            &[AlsoMatched, Decisive][..],
        ),
        (
            &["||a.example^", "a.example"],
            "a.example",
            &[Decisive, AlsoMatched],
        ),
        // A pattern goes before a name, and of two patterns the first decides: the compiled bundle
        // doesn't tell a hosts line's pattern, or a line's browser options.
        (
            &["a.example", "||a*.example^"],
            "a.example",
            &[AlsoMatched, Decisive],
        ),
        (
            &["0.0.0.0 2001:db8::1", "|2001:db8::1*|"],
            "2001:db8::1",
            &[Decisive, AlsoMatched],
        ),
        (
            &["||a*.example^", "||a.e*^$~image"],
            "a.example",
            &[Decisive, AlsoMatched],
        ),
        // Conditions come first.
        (
            &["||a*.example^", "||a.example^$dnstype=A"],
            "a.example",
            &[AlsoMatched, Decisive],
        ),
        // Of two names the longer one decides, from a hosts line too.
        (
            &["||example^", "0.0.0.0 a.example"],
            "a.example",
            &[AlsoMatched, Decisive],
        ),
        // An exception overrides blocks, not other exceptions.
        (
            &["||a.example^", "@@||a.example^", "@@||a.example^$important"],
            "a.example",
            &[excepted, AlsoMatched, Decisive],
        ),
        // Each rewrite is reported once.
        (
            &[
                "||a.example^$dnsrewrite=192.0.2.1",
                "||a.example^$dnsrewrite=192.0.2.2",
                "@@||a.example^$dnsrewrite=192.0.2.1",
            ],
            "a.example",
            &[unrewritten, Decisive, AlsoMatched],
        ),
    ] {
        let r = matcher(BundlePurpose::Block, lines).match_dotted(name, &A);
        let want: Vec<(usize, Role)> = want.iter().copied().enumerate().collect();
        assert_eq!(roles(&r), want, "{lines:?}");
    }
}

/// Of rules with as many options the one for the longer name decides, in an allow bundle too.
#[test]
fn the_deciding_rule_of_an_allow_bundle() {
    let m = matcher(BundlePurpose::Allow, &["||example^", "||a.example^"]);
    let r = m.match_dotted("a.example", &A);
    assert_eq!(roles(&r), [(0, Role::AlsoMatched), (1, Role::Decisive)]);
    assert_eq!(r.level, Some(Level::Block));
}

/// Where nothing else decides, the exception that cancelled a feed's block is the rule that decided.
#[test]
fn the_deciding_exception_of_a_feed() {
    let rules = adblock(&["||a.example^", "@@||a.example^"]);
    let r = BundleMatcher::by_feed(BundlePurpose::Block, rules, &[0, 0]).match_dotted("a.example", &A);
    let excepted = Role::Overridden(OverriddenBy::Exception);
    assert_eq!(roles(&r), [(0, excepted), (1, Role::Decisive)]);
}

/// Many blocks and exceptions of a feed at one name: each block has the exception it would have if it met
/// them one at a time.
#[test]
fn each_block_has_its_exception_among_many() {
    let lines = [
        "||a.example^",
        "||A.example^",
        "||a.example^$~script",
        "||a.example^$dnstype=A",
        "||a.example^$denyallow=x.test",
        "||a.example^$important",
        "||example^$denyallow=y.test",
        "|a.example^",
        "a.example",
        "||a*.example^",
        "||a*.example^$~script",
        "||a*.example^$dnstype=A",
        "||a*e^",
        "/^a\\.ex/",
        "/^a\\.ex/$dnstype=A",
        "@@||a.example^$dnstype=A",
        "@@||A.example^$~script",
        "@@||a.example^",
        "@@||example^",
        "@@|a.example^",
        "@@||a.example^|",
        "@@||a*.example^$~script",
        "@@||a*.example^",
        "@@||a*e^",
        "@@/^a\\.ex/",
        "@@/^a\\.ex/$important",
        "@@||a.example^$important",
        "@@||a.example^$~image",
        "@@||a.example^$~image,badfilter",
    ];
    let all = adblock(&lines);
    let exceptions = lines.iter().position(|l| l.starts_with("@@")).unwrap();
    assert_eq!(all.len(), lines.len());
    // The block `b`, given the exceptions `with`: the one that cancels it.
    let by = |feeds: &dyn Fn(usize) -> usize, b: usize, with: &[usize]| {
        // The last cancels an exception, whichever others there are.
        let ids: Vec<usize> = [b].iter().chain(with).copied().chain([all.len() - 1]).collect();
        let rules = ids.iter().map(|&i| all[i].clone()).collect();
        let feeds: Vec<usize> = ids.iter().map(|&i| feeds(i)).collect();
        let r = BundleMatcher::by_feed(BundlePurpose::Block, rules, &feeds).match_dotted("a.example", &A);
        let m = *r.matches.iter().find(|m| m.rule == 0).unwrap();
        m.by.map(|e| ids[e])
    };
    let one = |_: usize| 0usize;
    let two = |i: usize| i % 2;
    for feeds in [&one as &dyn Fn(usize) -> usize, &two] {
        let numbers: Vec<usize> = (0..all.len()).map(feeds).collect();
        let m = BundleMatcher::by_feed(BundlePurpose::Block, all.clone(), &numbers);
        let r = m.match_dotted("a.example", &A);
        let mut cancelled = 0;
        for (b, line) in lines.iter().enumerate().take(exceptions) {
            let want = (exceptions..all.len() - 1).fold(None, |best: Option<usize>, e| {
                let with: Vec<usize> = best.into_iter().chain([e]).collect();
                by(feeds, b, &with)
            });
            let got = r.matches.iter().find(|m| m.rule == b).unwrap();
            assert_eq!(got.by, want, "{line}");
            cancelled += usize::from(want.is_some());
        }
        assert!(cancelled > 5, "{cancelled}");
    }
}

/// Tens of thousands of blocks and exceptions of one name, each with a condition of its own: a pair of
/// them each would be a billion. A bundle holds fewer of one wildcard.
#[test]
fn many_blocks_and_exceptions_of_one_text() {
    for (text, blocks) in [("||a.example^", 30_000), ("||a*.example^", MAX_ALIKE)] {
        let numbered = |prefix: &str, n: usize| -> Vec<String> {
            (0..n)
                .map(|i| format!("{prefix}{text}$denyallow=n{i}.test"))
                .collect()
        };
        let lines = [
            numbered("", blocks),
            numbered("@@", 30_000),
            vec![format!("@@{text}")],
        ]
        .concat();
        let rules = adblock(&lines);
        let feeds = vec![0; rules.len()];
        let r = BundleMatcher::by_feed(BundlePurpose::Block, rules, &feeds).match_dotted("a.example", &A);
        assert_eq!(r.outcome, Outcome::Exception);
        let last = Some(lines.len() - 1);
        assert_eq!(
            r.matches.iter().filter(|m| m.by == last).count(),
            blocks,
            "{text}"
        );
    }
}

/// A `$badfilter` rule may list the clients in another order.
#[test]
fn a_badfilter_rule_lists_its_clients_in_any_order() {
    let lines = [
        "||a.example^$client=192.0.2.1|::ffff:192.0.2.1",
        "||a.example^$client=::ffff:192.0.2.1|192.0.2.1,badfilter",
    ];
    assert_eq!(answer(&lines[..1], "a.example"), Outcome::Block);
    assert_eq!(answer(&lines, "a.example"), Outcome::None);
}

/// A check of a name stands for queries of every type, so a `$badfilter` rule with `$dnstype` doesn't
/// cancel there. One with `$denyallow` cancels except for the names it lists.
#[test]
fn a_badfilter_rule_with_conditions_in_a_check_of_a_name() {
    let block = "||a.example^";
    for (badfilter, name, want) in [
        (
            "||a.example^$badfilter,denyallow=ok.test",
            "a.example",
            Outcome::None,
        ),
        (
            "||a.example^$badfilter,denyallow=x.a.example",
            "x.a.example",
            Outcome::Block,
        ),
        ("||a.example^$badfilter,dnstype=~A", "a.example", Outcome::Block),
    ] {
        let m = matcher(BundlePurpose::Block, &[block, badfilter]);
        let got = m.match_key_any(&RuleName::parse(name).unwrap()).outcome;
        assert_eq!(got, want, "{badfilter} {name}");
    }
}

/// `$denyallow` of a wildcard reads the name as AdGuard writes it, a dot inside a label included.
#[test]
fn denyallow_of_a_wildcard_reads_the_text() {
    let m = matcher(BundlePurpose::Block, &["||ads*^$denyallow=ok.example"]);
    let out = |labels: &[&[u8]]| m.match_name(labels, &A).outcome;
    assert_eq!(out(&[b"adsx", b"ok", b"example"]), Outcome::None);
    assert_eq!(out(&[b"adsx.ok", b"example"]), Outcome::None);
    assert_eq!(out(&[b"adsx", b"no", b"example"]), Outcome::Block);
}

/// An exception that can't apply is reported where a query type meets both it and the block.
#[test]
fn a_left_out_exception_is_one_for_the_types_of_the_block() {
    for (block, exception, reported) in [("A", "A", true), ("A", "AAAA", false)] {
        let lines = [
            format!("||a.example^$dnstype={block}"),
            format!("@@||a.example^$dnstype={exception}"),
        ];
        let rules = adblock(&lines);
        let report = left_out_exceptions_within(&rules, &[(), ()], ScanLimits::default());
        assert_eq!(report.cancellers.len(), usize::from(reported), "{lines:?}");
    }
}
