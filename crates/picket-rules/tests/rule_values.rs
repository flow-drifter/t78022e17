//! Rules, rewrites and Suricata signatures at the edges of what they mean.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::panic,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

use std::io::{self, BufRead, Read};

use jiff::Timestamp;
use picket_rules::RuleName;
use picket_rules::classify::{Item, Line, WarnReason};
use picket_rules::flags::Flags;
use picket_rules::formats::{
    DomainsAs, Format, ParseConfig, ReadLine, is_comment, parse_line, parse_lines, read_bounded_line,
};
use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome, pattern_admission};
use picket_rules::rewrite::{RewriteCandidate, exception_cancels, parse_dnsrewrite};
use picket_rules::rule::{Rule, StoredRuleError};
use picket_rules::suricata::parse_original_signature;

fn signature(options: &str) -> Vec<Item> {
    let text = format!("alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:\"x\"; {options} sid:1; rev:1;)");
    match parse_line(Format::Suricata, DomainsAs::Exact, &text, false) {
        Line::Items(items) => items,
        Line::Skipped => panic!("{options}: skipped"),
    }
}

/// A word that isn't a domain, and a regex wider than the content beside it, would block names that the
/// signature doesn't match.
#[test]
fn a_signature_that_a_name_rule_would_widen_is_not_converted() {
    for options in [
        // A word anywhere in a certificate's subject: as a name it would be a whole TLD.
        r#"tls.cert_subject; content:"online";"#,
        // The regex also matches names that don't end in the content.
        r#"tls.sni; content:".example"; endswith; pcre:"/bad\.example[a-z.]*$/";"#,
    ] {
        let items = signature(options);
        let unconverted = |i: &Item| {
            matches!(
                i,
                Item::Warning {
                    reason: WarnReason::Unconverted,
                    ..
                }
            )
        };
        assert!(
            items.len() == 1 && items.iter().all(unconverted),
            "{options}: {items:?}"
        );
    }
}

/// Options that don't narrow a signature don't keep it from giving its rule.
#[test]
fn a_signature_keeps_its_rule_beside_options_that_do_not_narrow_it() {
    for (options, key) in [
        (
            r#"flowbits:unset,ET.seen; tls.sni; content:"bad.example"; startswith; endswith;"#,
            "example.bad",
        ),
        (
            r#"flowbits:toggle,ET.seen; tls.sni; content:"bad.example"; startswith; endswith;"#,
            "example.bad",
        ),
        // The content is a prefilter: every match of the regex starts with it.
        (
            r#"tls.sni; content:"bad"; depth:3; pcre:"/^bad[a-z]*\.example$/";"#,
            r"/^bad[a-z]*\.example$/",
        ),
    ] {
        let items = signature(options);
        assert!(
            matches!(&items[..], [Item::Rule(r)] if r.key == key),
            "{options}: {items:?}"
        );
    }
}

/// A signature may lack a message; then no other option's value stands in for it.
#[test]
fn a_signatures_message_is_the_value_of_its_msg() {
    for (options, message) in [
        (
            r#"flow:established; msg:"one\; two"; classtype:misc-attack; sid:1;"#,
            Some("one; two"),
        ),
        ("flow:established; sid:1;", None),
    ] {
        let text = format!("alert tls any any -> any any ({options})");
        let signature = parse_original_signature(&text).unwrap();
        assert_eq!(signature.msg.as_deref(), message, "{options}");
    }
}

/// What AdGuard refuses in a `$dnsrewrite` value isn't read as another value.
#[test]
fn a_rewrite_value_that_adguard_refuses_is_refused() {
    for value in [
        // Taken as the empty value, the first two would answer with no records, and as an exception
        // cancel every rewrite of the name.
        "NOERROR;A;",
        "NOERROR;;192.0.2.1",
        "NOERROR;MX;+10 mail.example",
        "NOERROR;MX; mail.example",
        "NOERROR;SRV;1 +2 3 a.example",
        "NOERROR;HTTPS;+1 a.example",
    ] {
        assert_eq!(parse_dnsrewrite(value), None, "{value}");
    }
    // A TXT record may be empty. It is still a record, unlike the empty value.
    let empty_text = parse_dnsrewrite("NOERROR;TXT;").unwrap();
    assert!(!empty_text.is_empty(), "{empty_text:?}");
}

/// `@@…$dnsrewrite` with a TXT or PTR value lifts the rewrites with that value, and no others of its type.
#[test]
fn a_rewrite_exception_lifts_its_own_value() {
    for (rewrite, exception, lifted) in [
        ("NOERROR;TXT;hello", "NOERROR;TXT;hello", true),
        ("NOERROR;TXT;hello", "NOERROR;TXT;other", false),
        ("NOERROR;TXT;hello", "NOERROR;TXT;", false),
        ("NOERROR;PTR;a.example", "NOERROR;PTR;a.example", true),
        ("NOERROR;PTR;a.example", "NOERROR;PTR;b.example", false),
    ] {
        let (rw, exc) = (
            parse_dnsrewrite(rewrite).unwrap(),
            parse_dnsrewrite(exception).unwrap(),
        );
        let candidate = |rewrite, exception| RewriteCandidate {
            rewrite,
            important: false,
            exception,
        };
        assert_eq!(
            exception_cancels(&candidate(&rw, false), &candidate(&exc, true)),
            lifted,
            "{rewrite} {exception}"
        );
    }
}

/// A `$badfilter` row that takes back a browser rule, or another `$badfilter`, makes no rule.
#[test]
fn a_stored_badfilter_needs_a_target_that_dns_knows() {
    let stored = |rule_type: &str, target: &str| {
        let value = format!(r#"{{"target":"{target}"}}"#);
        Rule::from_stored(
            rule_type,
            "badfilter",
            "||x*.example^",
            Flags::B_EXACT.bits(),
            &value,
        )
    };
    assert!(stored("dns", "pattern").is_ok(), "{:?}", stored("dns", "pattern"));
    for (rule_type, target) in [
        ("browser", "network"),
        ("browser", "cosmetic"),
        ("dns", "badfilter"),
    ] {
        let got = stored(rule_type, target);
        assert!(
            matches!(got, Err(StoredRuleError::Inconsistent(_))),
            "{target}: {got:?}"
        );
    }
}

/// An exception that applies to every query for a name lifts its block, whatever else it says; one for
/// some queries doesn't.
#[test]
fn an_exception_for_every_query_lifts_the_block_of_a_name() {
    for (exception, outcome) in [
        ("@@||a.example^$denyallow=ok.a.example", Outcome::Exception),
        ("@@||a.example^$dnstype=A", Outcome::Block),
        ("@@||a.example^$client=192.0.2.9", Outcome::Block),
    ] {
        let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, Timestamp::UNIX_EPOCH);
        let mut rules = Vec::new();
        let text = format!("||a.example^\n{exception}\n");
        parse_lines(text.as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
        assert_eq!(rules.len(), 2, "{exception}");
        let m = BundleMatcher::new(BundlePurpose::Block, rules);
        let got = m.match_key_any(&RuleName::parse("a.example").unwrap()).outcome;
        assert_eq!(got, outcome, "{exception}");
    }
}

/// A rule for every name (`*` with a condition) takes nothing of the pattern budget, so a full one
/// doesn't leave it out.
#[test]
fn a_rule_for_every_name_needs_no_budget() {
    let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, Timestamp::UNIX_EPOCH);
    let mut rules = Vec::new();
    let text = "/^ads[0-9]+x/\n*$dnstype=AAAA\n/.*/$dnstype=AAAA\n";
    parse_lines(text.as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(
        pattern_admission(BundlePurpose::Block, &rules, 1).over_budget,
        [0]
    );
    let m = BundleMatcher::new(BundlePurpose::Block, rules).with_regex_budget(1);
    assert_eq!(m.patterns_over_budget(), [0]);
}

/// A star at one end of a word is markup in a comment. One inside a label belongs to a rule.
#[test]
fn a_starred_word_after_two_slashes_is_a_comment() {
    for (text, comment) in [
        ("//*note* sites below", true),
        ("//note* sites below", true),
        ("//ad*server.example", false),
    ] {
        for format in [Format::Adblock, Format::Hosts, Format::Plain] {
            assert_eq!(is_comment(format, text), comment, "{format:?} {text}");
        }
    }
}

/// Gives the pieces and errors of `steps` in order, and ends the test when read past the last.
struct Pieces {
    steps: Vec<Result<&'static [u8], io::ErrorKind>>,
    at: usize,
}

impl Read for Pieces {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        unimplemented!("only read as BufRead")
    }
}

impl BufRead for Pieces {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self.steps.get(self.at).copied().expect("read past an error") {
            Ok(bytes) => Ok(bytes),
            Err(kind) => {
                self.at += 1;
                Err(kind.into())
            }
        }
    }

    fn consume(&mut self, n: usize) {
        if let Some(Ok(bytes)) = self.steps.get_mut(self.at) {
            *bytes = &bytes[n..];
            if bytes.is_empty() {
                self.at += 1;
            }
        }
    }
}

/// An interrupted read is tried again, and any other error ends the file with that error.
#[test]
fn a_read_error_ends_the_file_and_an_interruption_does_not() {
    let mut reader = Pieces {
        steps: vec![
            Ok(b"a.ex"),
            Err(io::ErrorKind::Interrupted),
            Ok(b"ample\nb.ex"),
            Err(io::ErrorKind::InvalidData),
        ],
        at: 0,
    };
    let mut line = Vec::new();
    assert_eq!(
        read_bounded_line(&mut reader, &mut line, 64).unwrap(),
        ReadLine::Line
    );
    assert_eq!(line, b"a.example");
    let error = read_bounded_line(&mut reader, &mut line, 64).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

/// The limit counts a line's bytes without its `\n`, however the reads cut it.
#[test]
fn the_line_limit_is_exact() {
    for (len, want) in [
        (15, ReadLine::Line),
        (16, ReadLine::Line),
        (17, ReadLine::TooLong),
        (40, ReadLine::TooLong),
    ] {
        for buffer in [1, 7, 64] {
            let text = format!("{}\nnext\n", "a".repeat(len));
            let mut reader = io::BufReader::with_capacity(buffer, text.as_bytes());
            let mut line = Vec::new();
            let got = read_bounded_line(&mut reader, &mut line, 16).unwrap();
            assert_eq!(got, want, "{len} bytes, {buffer} at a time");
            assert!(line.len() <= 16, "{len} bytes, {buffer} at a time");
            read_bounded_line(&mut reader, &mut line, 16).unwrap();
            assert_eq!(line, b"next");
        }
    }
}
