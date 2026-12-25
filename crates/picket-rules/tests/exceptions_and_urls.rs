//! URLs of a host, exceptions that a block of their feed leaves without effect, and rules that only
//! differ in their options.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

use jiff::Timestamp;
use picket_rules::badfilter::{ScanLimits, left_out_exceptions_within};
use picket_rules::compile::{KeyValue, can_match_ip_text};
use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines};
use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};
use picket_rules::rewrite::RewriteAnswer;
use picket_rules::rule::Folded;
use picket_rules::{Flags, QueryCtx, Rule};

fn adblock(lines: &[&str]) -> Vec<Rule> {
    let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, Timestamp::UNIX_EPOCH);
    let mut rules = Vec::new();
    parse_lines(lines.join("\n").as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
    rules
}

fn outcome(lines: &[&str], name: &str) -> Outcome {
    BundleMatcher::new(BundlePurpose::Block, adblock(lines))
        .match_dotted(name, &QueryCtx::default())
        .outcome
}

/// What a scan with `work` says of an exception beside a block of its feed: `None` when they share no
/// name, otherwise whether that is proven, and whether they meet at a name one of them spells out.
fn left_out(block: &str, exception: &str, work: u64) -> Option<(bool, bool)> {
    let rules = adblock(&[block, exception]);
    assert_eq!(rules.len(), 2, "{block} {exception}");
    let limits = ScanLimits {
        work,
        ..ScanLimits::default()
    };
    left_out_exceptions_within(&rules, &[(), ()], limits)
        .get(1)
        .map(|c| (c.proven, c.own_name))
}

/// `||evil.test^` blocks that name and those below it, so an exception for the names a regex matches
/// meets it only if one of them is there.
#[test]
fn a_regex_exception_meets_a_block_only_at_names_it_blocks() {
    let work = ScanLimits::default().work;
    for (exception, meets) in [
        (r"@@/^ads\.evil\.test$/", true),
        (r"@@/^ads\d?evil\.test$/", false),
        (r"@@/^ok\.example$/", false),
        (r"@@/^ads\.evil\.test\.other$/", false),
    ] {
        let want = meets.then_some((true, false));
        assert_eq!(left_out("||evil.test^", exception, work), want, "{exception}");
    }
}

/// Without work a scan looks only at the names the rules spell out. `/^ok\./` blocks `ok.example`,
/// which `@@||ok.example^` exempts; `@@*.ok.example^` only exempts the names below it, so the scan
/// can't tell whether the two meet.
#[test]
fn a_stopped_scan_takes_no_name_that_an_exception_leaves_out() {
    for (exception, own_name) in [("@@||ok.example^", true), ("@@*.ok.example^", false)] {
        let want = Some((own_name, own_name));
        assert_eq!(left_out(r"/^ok\./", exception, 0), want, "{exception}");
    }
}

/// `|http://host^` blocks a complete name, which AdGuard doesn't do (`PARITY.md`). A single label, a
/// public suffix or a name with a dot at its end is blocked no more than in AdGuard.
#[test]
fn a_url_blocks_only_a_complete_name() {
    for (line, name, want) in [
        ("|http://ads.example.com^", "ads.example.com", Outcome::Block),
        ("|http://ads.example.com.^", "ads.example.com", Outcome::None),
        ("http://ads.example.com./", "ads.example.com", Outcome::None),
        ("|http://tracker^", "tracker", Outcome::None),
        ("|http://co.uk^", "co.uk", Outcome::None),
    ] {
        assert_eq!(outcome(&[line], name), want, "{line}");
    }
}

/// Which of two rewrites answers depends on the rules above them, as AdGuard's index files each rule by
/// a piece of its text that is still free. A rule for a site's URLs counts there although it can't match
/// a name, an exception too. The answers are those of AdGuard's own filter library.
#[test]
fn rules_for_urls_move_the_rewrites_below_them() {
    for (above, want) in [
        ("||example/ads^", "two.test"),
        ("@@||example/ads^", "two.test"),
        ("||other.test^", "one.test"),
    ] {
        let lines = [
            above,
            "||example^$dnsrewrite=one.test",
            "||example^$dnsrewrite=two.test",
        ];
        let want = Outcome::Rewrite(RewriteAnswer::Cname(want.to_string()));
        assert_eq!(outcome(&lines, "example"), want, "{above}");
    }
}

/// Two blocks of one name that leave out different names are two rules: the second blocks what the
/// first leaves out.
#[test]
fn blocks_that_leave_out_other_names_are_kept_apart() {
    let mut value = KeyValue::default();
    for rule in adblock(&["||com^$denyallow=example.*", "||com^$denyallow=tracker.*"]) {
        value.add(Folded {
            key: rule.key.clone(),
            flags: Flags::HAS_RICH,
            rich: rule.rich(),
        });
    }
    assert_eq!(value.rich.len(), 2, "{:?}", value.rich);
}

/// A `$badfilter` rule matches nothing, but one with a `$dnsrewrite` rewrites, an address too, as in
/// AdGuard.
#[test]
fn a_badfilter_with_a_rewrite_can_match_an_address() {
    for (line, want) in [
        (r"/^192\.0\.2\./$badfilter,dnsrewrite=REFUSED;;", true),
        (r"/^192\.0\.2\./$badfilter", false),
    ] {
        assert_eq!(can_match_ip_text(&adblock(&[line])[0]), want, "{line}");
    }
}
