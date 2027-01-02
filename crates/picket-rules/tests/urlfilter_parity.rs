//! The urlfilter differential test (build-and-test.md §4–§5 "AdGuard parity", rules.md §3):
//! ≥ 99.99 % decision agreement with AdGuard Home's use of urlfilter v0.23 on a deterministic
//! rules × names corpus, with every `rule_policy` option at `keep`.
//!
//! Only rules.md §3's deliberate exceptions leave the metric, decided per decision: a disagreement
//! is excluded as the protocol/port extension's when the case without its extension rules agrees,
//! and as unusual bytes' when the name has unusual bytes and the case with its keyed rules read as
//! AdGuard's text patterns agrees. Response-check differences don't arise here (each query is one
//! name or address decision; tests/response_parity.rs compares response phases) and `rule_policy`
//! is all `keep`. Everything else counts.
//!
//! Three deviations wait for the owner (PARITY.md): rules.md §1's normalisation, several
//! `$badfilter` rules on one request, and browser path rules on names holding `/` bytes (review
//! round 1, R10). Each is reported in its own group and asserted against the explicit list of
//! expected deviations below, so a new deviation fails the test.
//!
//! Runs when `PICKET_URLFILTER_ORACLE` names the built `tools/urlfilter-oracle` binary; skipped
//! with a message otherwise. See PARITY.md.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use common::{
    Case, Group, Query, block_matcher, build, decision, evaluate, normalise_oracle, parse_rules, run_oracle,
};
use picket_rules::Rule;

const MAIN: &str = "main (the metric)";
const NORMALISATION: &str = "normalisation (rules.md §1; owner decision)";
const MULTI_BADFILTER: &str = "several $badfilter rules on one request (owner decision)";
const PATH_NAMES: &str = "browser path rules × names with `/` bytes (R10; owner decision)";

/// The deviations the owner decides on: (group, case id, host text, qtype).
const EXPECTED_DEVIATIONS: &[(&str, &str, &str, u16)] = &[
    // rules.md §1: rule names are normalised (ASCII lowercase, IDN → A-labels, trailing dot
    // stripped); AdGuard compares host rules as written and keeps a key's trailing dot.
    (NORMALISATION, "n0", "example.com", 1),
    (NORMALISATION, "n0", "example.com", 28),
    (NORMALISATION, "n1", "example.com", 1),
    (NORMALISATION, "n1", "example.com", 28),
    (NORMALISATION, "n2", "xn--e1afmkfd.xn--p1ai", 1),
    (NORMALISATION, "n2", "xn--e1afmkfd.xn--p1ai", 28),
    (NORMALISATION, "n4", "example.com", 1),
    (NORMALISATION, "n4", "example.com", 28),
    (NORMALISATION, "n4", "ads.example.com", 1),
    (NORMALISATION, "n4", "ads.example.com", 28),
    (NORMALISATION, "n5", "xn--e1afmkfd.xn--p1ai", 1),
    (NORMALISATION, "n5", "xn--e1afmkfd.xn--p1ai", 28),
    (NORMALISATION, "n5", "sub.xn--e1afmkfd.xn--p1ai", 1),
    (NORMALISATION, "n5", "sub.xn--e1afmkfd.xn--p1ai", 28),
    (NORMALISATION, "n6", "ads.example.com", 1),
    (NORMALISATION, "n6", "ads.example.com", 28),
    (NORMALISATION, "n7", "tracker.de", 1),
    (NORMALISATION, "n7", "tracker.de", 28),
    // The corpus's `(picket)` groups (IDN rules, a key's trailing dot).
    (NORMALISATION, "c41", "xn--e1afmkfd.xn--p1ai", 1),
    (NORMALISATION, "c41", "sub.xn--e1afmkfd.xn--p1ai", 1),
    (NORMALISATION, "c42", "dotted.example", 1),
    // Short valid A-labels are exact host rules. Invalid literal anchors are dropped.
    (NORMALISATION, "c116", "child.xn--9ca.com", 1),
    (NORMALISATION, "c116", "prefixxn--9ca.com", 1),
    (NORMALISATION, "c117", "xn--999999999999.com", 1),
    (NORMALISATION, "c117", "child.xn--999999999999.com", 1),
    // A network rule may end with a ` #` comment. urlfilter drops `$badfilter # note` and the
    // `$`-bearing regex with `# see a/b` (unknown modifier) and reads the remaining lines as
    // patterns holding the comment.
    (NORMALISATION, "c118", "comment.example", 1),
    (NORMALISATION, "c118", "ads.comment.test", 1),
    (NORMALISATION, "c118", "ok.ads.comment.test", 1),
    (NORMALISATION, "c118", "ad1.comment.test", 1),
    (NORMALISATION, "c118", "banner.comment.test", 1),
    // So may `||host^` with a `!--` note, which urlfilter reads as part of the pattern too.
    (NORMALISATION, "c118", "ads.note.test", 1),
    (NORMALISATION, "c118", "www.ads.note.test", 1),
    (NORMALISATION, "c118", "ok.ads.note.test", 1),
    // An address or a CIDR block by itself is those addresses, which urlfilter finds as text.
    (NORMALISATION, "c119", "177.83.39.188", 1),
    (NORMALISATION, "c119", "77.83.39.188.example.com", 1),
    (NORMALISATION, "c119", "x.77.83.39.188.example.com", 1),
    (NORMALISATION, "c119", "198.51.100.7", 1),
    (NORMALISATION, "c119", "2001:db8:1::10", 28),
    // So is a DNS name its host-name check refuses.
    (NORMALISATION, "c120", "x-access-logs-1.net.daraz.com", 1),
    (NORMALISATION, "c120", "-access-logs-1.net.daraz.com.evil.net", 1),
    (NORMALISATION, "c120", "bad_server.example.com", 1),
    (NORMALISATION, "c120", "ad_server.example.com.evil.net", 1),
    // A hostname with stars by itself matches whole names and keeps a star inside a label there.
    (NORMALISATION, "c122", "bad1.bigmir.net", 1),
    (NORMALISATION, "c122", "www.ad1.bigmir.net", 1),
    (NORMALISATION, "c122", "ad.x.bigmir.net", 1),
    (NORMALISATION, "c122", "ad1.bigmir.net.evil.net", 1),
    (
        NORMALISATION,
        "c122",
        "tags.eu.x.greylabeldelivery.com.evil.net",
        1,
    ),
    // `*.name` by itself ends with the name.
    (NORMALISATION, "c123", "a.exaapi.com.evil.net", 1),
    // A domain's regex without its slashes is that domain; urlfilter reads it as text.
    (NORMALISATION, "c124", "gvgmall.com", 1),
    (NORMALISATION, "c124", "www.gameforge.com", 1),
    // `||host/` and a hosts token `host/` are the host; urlfilter looks for the slash in names.
    (NORMALISATION, "c126", "root.test", 1),
    (NORMALISATION, "c126", "www.root.test", 1),
    (NORMALISATION, "c126", "ok.root.test", 1),
    (NORMALISATION, "c126", "cdn.test", 1),
    (NORMALISATION, "c126", "row.test", 1),
    // `0` is an address in hosts rows; urlfilter reads the line as text to find.
    (NORMALISATION, "c127", "zero.test", 1),
    (NORMALISATION, "c127", "other.test", 1),
    // Text with an open end is found at every label, not only where the name starts, and a complete
    // name is that name and what is below it.
    (NORMALISATION, "c128", "sub.example.org", 1),
    (NORMALISATION, "c129", "example.com.evil.net", 1),
    (NORMALISATION, "c129", "example.org.uk", 1),
    (NORMALISATION, "c129", "example.organic.com", 1),
    (NORMALISATION, "c129", "sub.example.com", 1),
    // An exception or a `$badfilter` of such a form is read as its block, a CIDR block and a regex without
    // slashes too, which are text to urlfilter.
    (NORMALISATION, "c130", "2001:db8:1::1", 28),
    (NORMALISATION, "c130", "2001:db8:1::2", 28),
    (NORMALISATION, "c130", "ok.gvgmall.com", 1),
    (NORMALISATION, "c130", "a.ok.gvgmall.com", 1),
    (NORMALISATION, "c131", "203.0.113.7", 1),
    // urlfilter's filterNegatedRules keeps a rule unless every $badfilter matching the request
    // negates it; Picket resolves each $badfilter on its own (rules.md §4).
    (MULTI_BADFILTER, "b0", "www.example.com", 1),
    (MULTI_BADFILTER, "b0", "www.example.com", 28),
    (MULTI_BADFILTER, "b0", "a.www.example.com", 1),
    (MULTI_BADFILTER, "b0", "a.www.example.com", 28),
    (MULTI_BADFILTER, "b1", "example.com", 1),
    (MULTI_BADFILTER, "b1", "example.com", 28),
    (MULTI_BADFILTER, "b1", "www.example.com", 1),
    (MULTI_BADFILTER, "b1", "www.example.com", 28),
    (MULTI_BADFILTER, "b1", "a.www.example.com", 1),
    (MULTI_BADFILTER, "b1", "a.www.example.com", 28),
];

#[derive(Default)]
struct Tally {
    total: u64,
    agree: u64,
    excluded_extension: u64,
    excluded_unusual: u64,
    excluded_reading: u64,
    unusual_total: u64,
    unusual_agree: u64,
    classes: BTreeMap<String, Vec<String>>,
    mix: BTreeMap<String, u64>,
}

#[test]
fn urlfilter_differential() {
    let Some(bin) = common::oracle_bin("urlfilter_differential") else {
        return;
    };
    let cases = build();
    let oracle = run_oracle(&bin, &cases);
    // The hand-written corpus's expectations must be urlfilter's own (parity_corpus.rs checks
    // Picket against them without Go); `(picket)` groups check spec'd deviations instead.
    let mut corpus_wrong = Vec::new();
    for g in common::corpus().iter().filter(|g| !g.picket) {
        let ci = cases.iter().position(|c| c.id == g.case.id).expect("corpus case");
        for (qi, (q, e)) in g.case.queries.iter().zip(&g.expects).enumerate() {
            let theirs = normalise_oracle(&oracle[ci][qi]);
            if !common::meets(&theirs, &e.want, q.qtype) {
                corpus_wrong.push(format!(
                    "parity-corpus.txt line {} [{}] {}: written {}, urlfilter {theirs}",
                    e.line,
                    g.title,
                    q.host_text(),
                    e.want
                ));
            }
        }
    }
    assert!(
        corpus_wrong.is_empty(),
        "{} corpus expectations aren't urlfilter's:\n{}",
        corpus_wrong.len(),
        corpus_wrong.join("\n")
    );
    let mut tallies: BTreeMap<&'static str, Tally> = BTreeMap::new();
    let mut deviations: BTreeSet<(&'static str, String, String, u16)> = BTreeSet::new();
    for (ci, case) in cases.iter().enumerate() {
        let m = block_matcher(parse_rules(&case.rules));
        let mut alt: Option<common::Alternatives> = None;
        let group = match case.group {
            Group::Main => MAIN,
            Group::Normalisation => NORMALISATION,
            Group::MultiBadfilter => MULTI_BADFILTER,
        };
        for (qi, q) in case.queries.iter().enumerate() {
            let ours = decision(&evaluate(&m, q).outcome);
            let theirs = normalise_oracle(&oracle[ci][qi]);
            let agree = ours == theirs;
            let mut target = group;
            let mut exclusion = None;
            if !agree && group == MAIN {
                let a = alt.get_or_insert_with(|| common::Alternatives::new(&case.rules));
                match a.explain(q, &theirs) {
                    common::Explained::Extension => exclusion = Some("extension"),
                    common::Explained::UnusualBytes => exclusion = Some("unusual"),
                    common::Explained::PathNames => target = PATH_NAMES,
                    common::Explained::Reading => exclusion = Some("reading"),
                    common::Explained::No => {}
                }
            }
            let t = tallies.entry(target).or_default();
            if q.unusual() {
                t.unusual_total += 1;
                if agree {
                    t.unusual_agree += 1;
                }
            }
            match exclusion {
                Some("extension") => {
                    t.excluded_extension += 1;
                    continue;
                }
                Some("reading") => {
                    t.excluded_reading += 1;
                    record(t, "excluded: text read as another rule", case, q, &ours, &theirs);
                    continue;
                }
                Some(_) => {
                    t.excluded_unusual += 1;
                    record(
                        t,
                        "excluded: unusual bytes (keyed rules match whole labels)",
                        case,
                        q,
                        &ours,
                        &theirs,
                    );
                    continue;
                }
                None => {}
            }
            t.total += 1;
            let kind = if theirs.starts_with("hosts") {
                "hosts".to_string()
            } else {
                theirs.split(' ').take(2).collect::<Vec<_>>().join(" ")
            };
            *t.mix.entry(kind).or_default() += 1;
            if agree {
                t.agree += 1;
            } else {
                if target != MAIN {
                    deviations.insert((target, case.id.clone(), q.host_text(), q.qtype));
                }
                record(t, "disagreement", case, q, &ours, &theirs);
            }
        }
    }
    let mut report = String::new();
    for (group, t) in &tallies {
        let pct = if t.total == 0 {
            100.0
        } else {
            t.agree as f64 * 100.0 / t.total as f64
        };
        writeln!(
            report,
            "[{group}] {}/{} decisions agree ({pct:.4} %); excluded: {} extension-rule decisions, {} unusual-name decisions, {} of text read as another rule; unusual-name queries {} ({} agree)",
            t.agree, t.total, t.excluded_extension, t.excluded_unusual, t.excluded_reading, t.unusual_total, t.unusual_agree
        ).unwrap();
        writeln!(report, "  decision mix (adguard): {:?}", t.mix).unwrap();
        for (class, examples) in &t.classes {
            writeln!(report, "  {class}: {}", examples.len()).unwrap();
            let shown = if *group == MAIN { 8 } else { 40 };
            for e in examples.iter().take(shown) {
                writeln!(report, "    {e}").unwrap();
            }
        }
    }
    eprintln!("{report}");
    // Cargo sets CARGO_TARGET_TMPDIR for integration tests at compile time, not at run time.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort test report file write"
    )]
    let _ = std::fs::write(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("urlfilter-parity-report.txt"),
        &report,
    );
    // The owner's groups: exactly the expected deviations, no new ones and no stale entries.
    let expected: BTreeSet<(&'static str, String, String, u16)> = EXPECTED_DEVIATIONS
        .iter()
        .map(|(g, c, h, t)| (*g, c.to_string(), h.to_string(), *t))
        .collect();
    let path_expected = path_deviations(&cases);
    let mut all_expected = expected.clone();
    all_expected.extend(path_expected);
    let new: Vec<_> = deviations.difference(&all_expected).collect();
    let stale: Vec<_> = all_expected.difference(&deviations).collect();
    assert!(new.is_empty(), "new deviations:\n{new:#?}\n{report}");
    assert!(
        stale.is_empty(),
        "expected deviations that no longer occur:\n{stale:#?}"
    );
    let main = &tallies[MAIN];
    let pct = main.agree as f64 * 100.0 / main.total as f64;
    assert!(main.total > 50_000, "corpus too small: {}", main.total);
    assert!(pct >= 99.99, "agreement {pct:.4} % below 99.99 %\n{report}");
    for kind in [
        "none",
        "allow",
        "block",
        "hosts",
        "rewrite cname",
        "rewrite rcode",
        "rewrite records",
    ] {
        assert!(
            main.mix.get(kind).copied().unwrap_or(0) > 50,
            "the corpus has too few `{kind}` decisions\n{report}"
        );
    }
}

/// Every decision on a name with other bytes than hostnames have that a rule only browsers get makes
/// in AdGuard. Listed from the corpus definition, not from the run: such a rule (one
/// [`common::path_rule_as_pattern`] reads) matching the name's text.
fn path_deviations(cases: &[Case]) -> BTreeSet<(&'static str, String, String, u16)> {
    let mut out = BTreeSet::new();
    for case in cases.iter().filter(|c| c.group == Group::Main) {
        let paths: Vec<Rule> = case
            .rules
            .iter()
            .filter_map(|l| common::path_rule_as_pattern(l.trim()))
            .collect();
        if paths.is_empty() {
            continue;
        }
        let base = block_matcher(parse_rules(&case.rules));
        let mut with = parse_rules(&case.rules);
        with.extend(paths);
        let with = block_matcher(with);
        for q in case.queries.iter().filter(|q| q.unusual()) {
            let a = decision(&evaluate(&base, q).outcome);
            let b = decision(&evaluate(&with, q).outcome);
            if a != b {
                out.insert((PATH_NAMES, case.id.clone(), q.host_text(), q.qtype));
            }
        }
    }
    out
}

fn record(t: &mut Tally, class: &str, case: &Case, q: &Query, ours: &str, theirs: &str) {
    let rules: Vec<&str> = case.rules.iter().map(String::as_str).take(4).collect();
    let e = format!(
        "{} {:?} qtype={} host={:?}: picket={ours:?} adguard={theirs:?}",
        case.id,
        rules,
        q.qtype,
        q.host_text()
    );
    t.classes.entry(class.to_string()).or_default().push(e);
}

/// Which of two rewrites answers depends on how many rules before them AdGuard files: one for
/// `@@||name/`, which Picket keeps as a browser and as a DNS rule, and none for a `$all` rule, which
/// `all_as_dns` makes a DNS rule too. Nor is it changed by a `!#if` around a line.
#[test]
fn rewrites_answer_in_adguards_order_beside_rules_read_twice() {
    use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines};
    let Ok(bin) = std::env::var("PICKET_URLFILTER_ORACLE") else {
        eprintln!("PICKET_URLFILTER_ORACLE isn't set: skipped (crates/picket-rules/PARITY.md)");
        return;
    };
    let before = [
        "@@||abc.company/",
        "@@||abc.company/$important",
        "@@||abc.company/$badfilter",
        "@@||abc.company/$dnstype=A",
        "@@||abc.company/$third-party",
        "@@||abc.company/$dnsrewrite",
        "@@||abc.company/ads",
        "@@||abc.company^",
        "@@||abc.company^$all",
        "@@||abc.company^$important,all",
        "@@||abc.company/$all",
        "@@||abc.company^$all,badfilter",
        "abc-.",
        "abc-.$badfilter",
        "&abc=",
        "||abc.company",
        "||abc.company^$popup",
        "||abc.company/",
        "||abc.company^$all",
        "||abc.company^$important,all",
        "||abc.company/$third-party",
    ];
    let pairs = before
        .iter()
        .flat_map(|a| before.iter().map(move |b| vec![*a, *b]));
    let mut cases = Vec::new();
    for lines in before.iter().map(|l| vec![*l]).chain(pairs) {
        for conditional in [false, true] {
            // A browser rule there is not kept, so not counted (crates/picket-rules/PARITY.md).
            if conditional
                && lines
                    .iter()
                    .any(|l| l.ends_with("$dnsrewrite") || l.ends_with("/ads"))
            {
                continue;
            }
            let (open, close) = if conditional {
                ("!#if env_mobile", "!#endif")
            } else {
                ("!", "!")
            };
            let mut rules: Vec<String> = vec![open.into()];
            rules.extend(lines.iter().map(ToString::to_string));
            rules.push(close.into());
            for answer in ["NXDOMAIN;;", "REFUSED;;"] {
                rules.push(format!("||abc.com^$dnsrewrite={answer}"));
            }
            cases.push(Case {
                id: format!("o{}", cases.len()),
                group: Group::Main,
                rules,
                queries: vec![Query {
                    target: common::Target::Name(vec![b"abc".to_vec(), b"com".to_vec()]),
                    qtype: 1,
                    client_ip: None,
                    client_name: None,
                    tags: Vec::new(),
                }],
            });
        }
    }
    let oracle = run_oracle(&bin, &cases);
    let mut cfg = ParseConfig::new(
        Format::Adblock,
        DomainsAs::Exact,
        picket_api::time::Timestamp::UNIX_EPOCH,
    );
    let mut wrong = Vec::new();
    let mut answers = BTreeSet::new();
    for (case, want) in cases.iter().zip(&oracle) {
        for on in [false, true] {
            cfg.read.all_as_dns = on;
            cfg.read.important_all_as_dns = on;
            let mut rules = Vec::new();
            parse_lines(case.rules.join("\n").as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
            let got = decision(&evaluate(&block_matcher(rules), &case.queries[0]).outcome);
            if got != want[0] {
                wrong.push(format!(
                    "{:?} options {on}: {got}, AdGuard {}",
                    case.rules, want[0]
                ));
            }
        }
        answers.insert(want[0].clone());
    }
    assert_eq!(answers.len(), 2, "both answers come first somewhere: {answers:?}");
    assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong.join("\n"));
}
