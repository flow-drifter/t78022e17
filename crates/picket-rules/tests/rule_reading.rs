//! How lines of an Adblock list are read: as DNS rules, browser rules, both or neither
//! (`docs/hostname-policy.md`, "Which rules go where"). The cases are in
//! `fixtures/rules/rule-reading-cases.tsv`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

use jiff::Timestamp;
use picket_rules::classify::{Item, Line, WarnReason, classify_adblock_line};
use picket_rules::formats::{DomainsAs, Format, ParseConfig, ParseStats, parse_lines};
use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};
use picket_rules::name::reverse_dotted;
use picket_rules::rewrite::RewriteAnswer;
use picket_rules::rule::{Kind, Rule, RuleType};
use picket_rules::{Flags, QueryCtx, badfilter};

/// One case: its row, its line and the reading wanted.
struct Case {
    row: u32,
    line: &'static str,
    want: &'static str,
}

fn cases() -> Vec<Case> {
    include_str!("../../../fixtures/rules/rule-reading-cases.tsv")
        .lines()
        .filter(|l| !l.starts_with("# "))
        .map(|l| {
            let mut fields = l.split('\t');
            let mut next = || fields.next().unwrap();
            let row = next().trim_end_matches(" keep").parse().unwrap();
            Case {
                row,
                line: next(),
                want: next(),
            }
        })
        .collect()
}

/// Which `$all` options a feed has on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum All {
    None,
    Plain,
    Important,
}

fn read(line: &str, all: All) -> (Vec<Rule>, ParseStats) {
    let mut cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, Timestamp::UNIX_EPOCH);
    cfg.read.all_as_dns = all == All::Plain;
    cfg.read.important_all_as_dns = all == All::Important;
    let mut rules = Vec::new();
    let stats = parse_lines(line.as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
    (rules, stats)
}

/// A reading in the words of the cases.
fn describe(line: &str, all: All) -> String {
    let (rules, stats) = read(line, all);
    assert_eq!(stats.errors, 0, "{line}");
    let mut words: Vec<String> = rules
        .iter()
        .map(|r| match r.key_kind() {
            Kind::Name => {
                let reach = if r.flags.intersects(Flags::ALL_SUBS) {
                    " and below"
                } else {
                    ", exact"
                };
                format!("name {}{reach}", reverse_dotted(&r.key))
            }
            Kind::IpLiteral | Kind::IpRange => format!("ip {}", r.key),
            Kind::Cosmetic => "cosmetic".to_string(),
            k if k.is_browser() => "browser".to_string(),
            _ => format!("dns {}", r.key),
        })
        .collect();
    words.sort_by_key(|w| w == "browser");
    if !words.is_empty() {
        words.join(" + ")
    } else if stats.warning_reasons.contains_key("Unusable") {
        "unusable".to_string()
    } else if stats.warnings.total() > 0 {
        "dropped".to_string()
    } else {
        "skipped".to_string()
    }
}

#[test]
fn every_case_is_read_as_wanted() {
    let cases = cases();
    assert_eq!(cases.len(), 201);
    let mut wrong = Vec::new();
    for case in &cases {
        let (want, all) = if let Some(want) = case.want.strip_suffix(", with all_as_dns") {
            (want, All::Plain)
        } else if let Some(want) = case.want.strip_suffix(", with important_all_as_dns") {
            (want, All::Important)
        } else {
            (case.want, All::None)
        };
        let want = want
            .strip_prefix("bare address ")
            .map_or(want.to_string(), |ip| format!("ip {ip}"));
        let want = if want == "comment" { "skipped" } else { &want };
        let mut check = |all, want: &str| {
            let got = describe(case.line, all);
            if got != want {
                wrong.push(format!(
                    "row {} {}: wanted {want}, got {got}",
                    case.row, case.line
                ));
            }
        };
        check(all, want);
        if all != All::None {
            // Without its option it is a browser rule only.
            check(All::None, "browser");
            // The other option turns on blocks of the other kind only.
            let other = if all == All::Plain {
                All::Important
            } else {
                All::Plain
            };
            check(other, "browser");
        } else if case.row == 9 {
            check(All::Plain, want);
            check(All::Important, want);
        }
    }
    assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong.join("\n"));
}

/// A rule, its `$badfilter` and its exception are read alike, whatever the row makes of the text.
#[test]
fn a_rule_its_exception_and_its_cancellation_are_read_alike() {
    for case in cases() {
        // Rows 13 and 15 don't apply to exceptions, 9 has its own test, and 14's `[…]` alone, 16 and 17
        // are no rules with options.
        if case.line.contains('$') || case.line.contains(" #") || case.line.starts_with("@@") {
            continue;
        }
        if matches!(case.row, 9 | 13 | 16 | 17) || case.line.starts_with('[') || case.want == "unusable" {
            continue;
        }
        let dns = |line: &str| -> Vec<Rule> {
            let (rules, _) = read(line, All::None);
            rules.into_iter().filter(|r| !r.kind.is_browser()).collect()
        };
        let block = dns(case.line);
        let cancel = dns(&format!("{}$badfilter", case.line));
        assert_eq!(block.len(), cancel.len(), "{}", case.line);
        // A host rule (`foo.com`) is no target.
        if !block.iter().all(badfilter::is_target) {
            continue;
        }
        for (b, c) in block.iter().zip(&cancel) {
            assert!(badfilter::cancels(c, b), "{}: {b:?} {c:?}", case.line);
        }
        if case.row != 15 {
            let allow = dns(&format!("@@{}", case.line));
            let keys = |rules: &[Rule]| rules.iter().map(|r| r.key.clone()).collect::<Vec<_>>();
            assert_eq!(keys(&block), keys(&allow), "{}", case.line);
        }
    }
}

fn dns_rule(line: &str, all: All) -> Rule {
    let (rules, _) = read(line, all);
    let mut dns = rules.into_iter().filter(|r| !r.kind.is_browser());
    let rule = dns.next().unwrap_or_else(|| panic!("{line}: no DNS rule"));
    assert!(dns.next().is_none(), "{line}");
    rule
}

/// What the rules of `lines` decide for `name`.
fn outcome(purpose: BundlePurpose, lines: &[&str], name: &str) -> Outcome {
    let (rules, _) = read(&lines.join("\n"), All::None);
    BundleMatcher::new(purpose, rules)
        .match_dotted(name, &QueryCtx::default())
        .outcome
}

/// A `$badfilter` takes back the DNS rule of the same options, however they are written, and no other.
#[test]
fn a_cancellation_needs_the_options_of_its_rule() {
    let block = |options: &str| dns_rule(&format!("||x.com^{options}"), All::Plain);
    let options = [
        "",
        "$all",
        "$popup",
        "$document",
        "$popup,document",
        "$popup,all",
        "$popup,document,all",
    ];
    for (i, rule) in options.iter().enumerate() {
        for (j, cancel) in options.iter().enumerate() {
            let separator = if cancel.is_empty() { "$" } else { "," };
            let cancel = block(&format!("{cancel}{separator}badfilter"));
            assert_eq!(
                badfilter::cancels(&cancel, &block(rule)),
                i == j,
                "{rule} {cancel:?}"
            );
        }
    }
    let cancel = block("$badfilter,DOC,reason=x,__,popup");
    assert!(badfilter::cancels(&cancel, &block("$popup,document")));
    let network = dns_rule("1.2.3.4$network", All::None);
    let cancel = dns_rule("1.2.3.4$network,badfilter", All::None);
    assert!(badfilter::cancels(&cancel, &network));
    let cancel = dns_rule("1.2.3.4^$badfilter", All::None);
    assert!(!badfilter::cancels(&cancel, &network));
}

/// An exception with an invalid `xn--` label is taken only for the whole name: anything shorter would
/// let every internationalized name through.
#[test]
fn an_open_ended_exception_takes_no_invalid_punycode() {
    for line in ["@@||xn--999999999999.com^", "@@||xn--999999999999.com^|"] {
        let (rules, _) = read(line, All::None);
        assert_eq!(rules.len(), 1, "{line}");
        assert_eq!(rules[0].key, "com.xn--999999999999", "{line}");
    }
    for line in [
        "@@||xn--999999999999.com",
        "@@xn--999999999999.com^",
        "@@://xn--999999999999.com",
        "@@://xn--999999999999.com^",
    ] {
        let (rules, stats) = read(line, All::None);
        assert!(rules.is_empty() && stats.errors == 1, "{line}: {rules:?}");
    }
}

/// A block of a whole site takes a name with an invalid `xn--` label where the feed does, in whatever
/// form it is written, and else is counted as skipped for that name.
#[test]
fn page_blocks_take_invalid_punycode_as_other_blocks_do() {
    for options in ["", "$all", "$document", "$popup,important"] {
        let line = format!("||xn--999999999999.com^{options}");
        assert_eq!(
            classify_adblock_line(&line, false),
            Line::Items(vec![Item::Warning {
                rule_type: Some(RuleType::Dns),
                reason: WarnReason::InvalidPunycode
            }]),
            "{line}"
        );
        let mut cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, Timestamp::UNIX_EPOCH);
        cfg.read.literal_punycode = true;
        cfg.read.important_all_as_dns = true;
        cfg.read.all_as_dns = true;
        let mut rules = Vec::new();
        parse_lines(line.as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
        let dns = rules.iter().filter(|r| r.rule_type == RuleType::Dns);
        let keys: Vec<&str> = dns.map(|r| r.key.as_str()).collect();
        assert_eq!(keys, ["com.xn--999999999999"], "{line}");
        assert_eq!(rules.len(), 1 + usize::from(!options.is_empty()), "{line}");
    }
}

/// An exception for the URLs of a host (`@@|http://host^`, `@@http://host/`) lifts no DNS block, and
/// `@@*.name` lifts whatever holds `.name`, as in AdGuard's DNS engine.
#[test]
fn an_exception_reaches_as_far_as_its_text() {
    for (exception, name, blocked) in [
        ("@@|http://ads.example.com^", "ads.example.com", true),
        ("@@|http://ads.example.com/", "ads.example.com", true),
        ("@@http://ads.example.com/", "ads.example.com", true),
        ("@@||ads.example.com^", "ads.example.com", false),
        ("@@*.example.com", "ads.example.com", false),
        ("@@*.example.com", "ads.example.com.other.test", false),
        ("@@*.example.com", "example.com.other.test", true),
    ] {
        let lines = ["||ads.example.com^", "||other.test^", exception];
        let got = outcome(BundlePurpose::Block, &lines, name);
        let want = if blocked {
            Outcome::Block
        } else {
            Outcome::Exception
        };
        assert_eq!(got, want, "{exception} on {name}");
    }
}

/// `://text` is a pattern for names, so a lookup scope takes it.
#[test]
fn a_host_start_is_a_rule_for_names() {
    let rule = dns_rule("://ad-api-", All::None);
    assert_eq!((rule.rule_type, rule.kind), (RuleType::Dns, Kind::Pattern));
    let got = outcome(BundlePurpose::LookupScope, &["://ad-api-"], "ad-api-1.example");
    assert_eq!(got, Outcome::InScope);
}

/// A line takes one slice of AdGuard's index: once when Picket reads it as a DNS and a browser rule,
/// and also when only browsers get it. Which slices are taken decides which rewrite answers.
#[test]
fn a_line_is_filed_once_whoever_reads_it() {
    for (line, kept) in [("example-ad-", 2), ("example&ad=", 1)] {
        assert_eq!(read(line, All::None).0.len(), kept, "{line}");
        let lines = [
            line,
            "||example^$dnsrewrite=one.test",
            "||example^$dnsrewrite=two.test",
        ];
        assert_eq!(
            outcome(BundlePurpose::Block, &lines, "example"),
            Outcome::Rewrite(RewriteAnswer::Cname("two.test".into())),
            "{line}"
        );
    }
}

/// Text read as another rule keeps what was written beside it, on the rule and on its `$badfilter`.
#[test]
fn a_moved_text_is_kept_as_written() {
    for (line, key, written) in [
        ("://ads.", "||ads.", Some("://ads.")),
        ("||rebill.me", "me.rebill", Some("||rebill.me")),
        (
            r"/^https:\/\/anon1.gt\d{6}.com/",
            r"/^anon1.gt\d{6}.com/",
            Some(r"/^https:\/\/anon1.gt\d{6}.com/"),
        ),
        ("||ads.", "||ads.", None),
    ] {
        let rule = dns_rule(line, All::None);
        assert_eq!((rule.key.as_str(), rule.spec.pattern.as_deref()), (key, written));
        let cancel = dns_rule(&format!("{line}$badfilter"), All::None);
        assert_eq!(cancel.key, key);
        assert_eq!(cancel.spec.pattern.as_deref(), Some(line));
        // The stored columns give the same rule.
        for r in [rule, cancel] {
            let kind = r.kind.as_str();
            let stored = Rule::from_stored(
                r.rule_type.as_str(),
                kind,
                &r.key,
                r.flags.bits(),
                &r.value_json(),
            );
            assert_eq!(stored.as_ref(), Ok(&r), "{line}");
        }
    }
}

/// A comment follows a tab as it does a space, `##` at its start or not.
#[test]
fn a_comment_may_follow_a_tab() {
    for (line, want) in [
        ("||ads.example^ ## note", "name ads.example and below"),
        ("||ads.example^\t## note", "name ads.example and below"),
        ("||ads.example^\t# note", "name ads.example and below"),
        ("0.0.0.0\tads.example\t## note", "name ads.example, exact"),
        ("192.0.2.1\t## note", "ip 192.0.2.1"),
        ("ads.example##.ad\t## note", "cosmetic"),
    ] {
        assert_eq!(describe(line, All::None), want, "{line}");
    }
}

/// A list of plain names is read alike when one Adblock rule is in it, notes included.
#[test]
fn a_plain_line_with_a_note_is_read_as_without_it() {
    for line in [
        "ads.example",
        "*.ads.example.com",
        "ad*.example.com",
        "192.0.2.1",
        "127.0.0.2",
        "0.0.0.0",
        "192.0.2.0/24",
        "2001:db8::1",
        "[2001:db8::1]",
    ] {
        let (alone, stats) = read(line, All::None);
        for note in [
            "; note",
            "; [note]",
            ";note",
            "! note",
            "!-- note",
            "# note",
            ";",
            "! ##.ad",
            "; $script",
        ] {
            for space in [" ", "\t", "  ", "\u{a0}"] {
                let line = format!("{line}{space}{note}");
                let (rules, noted) = read(&line, All::None);
                assert_eq!(rules, alone, "{line}");
                assert_eq!(noted.bare_ips, stats.bare_ips, "{line}");
                assert_eq!(noted.bare_names, stats.bare_names, "{line}");
                assert_eq!(
                    picket_rules::classify::portable_line(Format::Adblock, &line),
                    line
                );
            }
        }
    }
}

/// An exception of a range is a rule for browsers, and the run says that it exempts no address.
#[test]
fn an_exception_of_a_range_is_noticed() {
    for (line, noticed) in [
        ("@@192.0.2.0/24", true),
        ("@@192.0.2.0/24 # note", true),
        ("@@||192.0.2.0/24^", true),
        ("@@2001:db8::/32$important", true),
        ("@@192.0.2.0/24$dnstype=A", true),
        ("@@192.0.2.0/24$badfilter", false),
        ("@@192.0.2.1", false),
        ("@@||192.0.2.0/24$script", false),
        ("@@||example.com/24", false),
        ("@@||example.com^", false),
        ("192.0.2.0/24", false),
    ] {
        let (rules, stats) = read(line, All::None);
        assert!(!rules.is_empty(), "{line}");
        assert_eq!(stats.notices.contains_key("RangeException"), noticed, "{line}");
        if noticed {
            assert_eq!(describe(line, All::None), "browser", "{line}");
        }
    }
}

/// What starts like a note after an Adblock rule or a hosts row, or without a space, is part of the line.
#[test]
fn a_note_is_taken_off_a_plain_value_only() {
    for (line, want) in [
        ("||ads.example^ ; note", "unusable"),
        ("||ads.example^ ! note", "unusable"),
        ("/ads/ ; note", "browser"),
        ("ads.example note ; more", "unusable"),
        ("ads.example;note", "browser"),
        ("example.com##.ad ; .b", "cosmetic"),
        ("example.com##.ad ! .b", "cosmetic"),
        ("0.0.0.0 ads.example # ; note", "name ads.example, exact"),
    ] {
        assert_eq!(describe(line, All::None), want, "{line}");
    }
}

/// In an `!#if` block only DNS takes the text; the browser rule is for some browsers alone.
#[test]
fn a_conditional_block_gives_no_browser_rule() {
    let (rules, stats) = read("!#if env_mobile\n_728x60.\n&ad=\n!#endif", All::None);
    assert_eq!(
        rules.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(),
        ["_728x60."]
    );
    assert_eq!(stats.warning_reasons.get("Conditional"), Some(&1));
}

/// An address in brackets is one with a note after it too, and counts as a bare one.
#[test]
fn a_bracketed_address_is_a_bare_address() {
    for line in ["[2001:db8::1]", "[2001:db8::1] # note"] {
        let (rules, stats) = read(line, All::None);
        assert_eq!(rules.len(), 1, "{line}");
        assert_eq!(
            (rules[0].kind, rules[0].key.as_str()),
            (Kind::IpRange, "2001:db8::1")
        );
        assert_eq!(stats.bare_ips, 1, "{line}");
    }
    for line in ["[fe80::1%eth0]", "[192.0.2.1]"] {
        let (rules, _) = read(line, All::None);
        assert!(
            rules.iter().all(|r| r.rule_type != picket_rules::RuleType::Ip),
            "{line}"
        );
    }
}

/// An unfinished name is no page: `$popup` takes only what row 10 reads as a whole name.
#[test]
fn a_page_rule_needs_a_complete_name() {
    for (line, dns) in [
        ("||x.com$popup", 1),
        ("||x.com^|$document", 1),
        ("||x.exam$popup", 0),
        ("||printer.lan$popup", 0),
        ("||x.$popup", 0),
        ("||x.com$all", 0),
    ] {
        let (rules, _) = read(line, All::Plain);
        assert_eq!(
            rules.iter().filter(|r| !r.kind.is_browser()).count(),
            dns,
            "{line}"
        );
    }
}
