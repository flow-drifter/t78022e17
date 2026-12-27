//! Text and wildcard rules decide as AdGuard's regex for the same rule does: every rule of the
//! fixtures and generated ones, on generated names, address texts and names at the length limits.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

mod common;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use picket_rules::adguard::{MatchTarget, URL_PREFIX, match_target, matches_all, pattern_rust_regex};
use picket_rules::analysis::build_regex;
use picket_rules::rule::Kind;
use picket_rules::wildcard::TextPattern;

/// A fixed sequence of numbers (xorshift).
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(n).unwrap()).unwrap()
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }

    fn text(&mut self, from: &[&str], longest: usize) -> String {
        let n = self.below(longest + 1);
        (0..n).map(|_| self.pick(from)).collect()
    }
}

fn text_form(labels: &[Vec<u8>]) -> String {
    picket_api::names::adguard_text(labels.iter().map(Vec::as_slice))
}

/// Compares the two on every text; returns how many matched.
fn compare(pattern: &str, texts: &[String]) -> usize {
    let regex = build_regex(&pattern_rust_regex(pattern).unwrap()).unwrap();
    let text_pattern = TextPattern::new(pattern).unwrap();
    let url = match_target(pattern) == MatchTarget::HttpHost;
    let mut hits = 0;
    for text in texts {
        let hay = if url {
            format!("{URL_PREFIX}{text}")
        } else {
            text.clone()
        };
        let want = regex.is_match(&hay);
        assert_eq!(
            text_pattern.is_match(hay.as_bytes()),
            want,
            "{pattern:?} on {hay:?}"
        );
        hits += usize::from(want);
    }
    hits
}

/// The text and wildcard rules of the fixtures and the parity corpus.
fn fixture_patterns() -> BTreeSet<String> {
    let mut lines: Vec<String> = common::fixture_lists()
        .iter()
        .flat_map(|(_, text)| text.lines().map(str::to_string))
        .collect();
    lines.extend(common::build().into_iter().flat_map(|c| c.rules));
    lines.extend(common::corpus().into_iter().flat_map(|c| c.case.rules));
    common::parse_rules(&lines)
        .into_iter()
        .filter(|r| r.key_kind() == Kind::Pattern && !matches_all(&r.key))
        .map(|r| r.key)
        .collect()
}

#[test]
fn fixture_rules_decide_as_their_regexes() {
    let patterns = fixture_patterns();
    assert!(patterns.len() > 50, "{}", patterns.len());
    let mut texts: Vec<String> = common::unusual_names().iter().map(|n| text_form(n)).collect();
    texts.extend(common::IP_CHECKS.iter().map(|ip| (*ip).to_string()));
    // Names made of each rule's own text: as it is, and with something before, after or for a star.
    for p in &patterns {
        let core = p.trim_matches('|').to_ascii_lowercase();
        for (star, caret) in [("", ""), ("x", "!"), (".a-1.", ".")] {
            let name = core.replace('*', star).replace('^', caret);
            for name in [name.clone(), format!("www.{name}"), format!("x{name}com")] {
                texts.push(common_text(&name));
            }
        }
    }
    let hits: usize = patterns.iter().map(|p| compare(p, &texts)).sum();
    assert!(hits > patterns.len(), "{hits}");
}

/// The text form of a dotted name.
fn common_text(name: &str) -> String {
    picket_api::names::adguard_text(picket_rules::OwnedName::from_dotted(name).as_labels())
}

#[test]
fn generated_rules_decide_as_their_regexes() {
    const RULE: &[&str] = &[
        "a", "b", "ab", "A", ".", "-", "_", "1", "*", "*", "^", "^", "|", "/", "!", ":", "%", " ", "\\", "?",
        "[", "ſ", "\u{212a}", "é", "http://",
    ];
    const NAME: &[&str] = &[
        "a", "b", "ab", "ab", ".", ".", "-", "_", "1", "!", "/", "%", "|", "s", "k", ":",
    ];
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    let mut hits = 0;
    let mut rules = 0;
    while rules < 6_000 {
        let start = numbers.pick(&["", "|", "||", "||", "://", "http://", "*"]);
        let end = numbers.pick(&["", "", "^", "|", "^|", "*", "*|"]);
        let pattern = format!("{start}{}{end}", numbers.text(RULE, 7));
        if TextPattern::new(&pattern).is_none() {
            continue;
        }
        rules += 1;
        let mut texts = vec![
            String::new(),
            "a".to_string(),
            "::1".to_string(),
            "10.0.0.1".to_string(),
        ];
        texts.extend((0..40).map(|_| numbers.text(NAME, 12)));
        hits += compare(&pattern, &texts);
    }
    assert!(hits > 10_000, "{hits}");
}

/// A regex rule that is only a text, anchored or not, is read as one. Any other stays a regex.
#[test]
fn regexes_that_are_a_text_decide_as_their_regexes() {
    const RULE: &[&str] = &["a", "b", "ab", "A", "K", "s", "\\.", "\\.", "-", "\\-", "_", "1"];
    const OTHER: &[&str] = &[
        ".", "^", "$", "|", "*", "a+", "b?", "(a)", "[ab]", "\\\\", "\\d", "\\b", "\\$", "/", " ", "é",
        "\u{212a}", "a{2}", "(?i)",
    ];
    const NAME: &[&str] = &["a", "b", "ab", ".", ".", "-", "_", "1", "s", "k", "!", "|"];
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    let mut hits = 0;
    for _ in 0..3_000 {
        let start = numbers.pick(&["", "^"]);
        let end = numbers.pick(&["", "$", "$"]);
        let body = format!("a{}", numbers.text(RULE, 5));
        let mut texts = vec![String::new(), body.replace('\\', "").to_lowercase()];
        texts.extend((0..40).map(|_| numbers.text(NAME, 12)));
        hits += compare(&format!("/{start}{body}{end}/"), &texts);
        let other = numbers.pick(OTHER);
        let rest = numbers.text(RULE, 5);
        assert!(
            TextPattern::new(&format!("/{start}{body}{other}{rest}a{end}/")).is_none(),
            "{body}{other}{rest}"
        );
    }
    assert!(hits > 3_000, "{hits}");
    for regex in ["//", "/^/", "/$/", "/^$/", "/a\\/", "/$a/", "/a^/"] {
        assert!(TextPattern::new(regex).is_none(), "{regex}");
    }
}

/// The regexes of a Pi-hole user's list are of these two forms. On names as a query can have them.
#[test]
fn regexes_of_a_name_decide_as_their_regexes() {
    let long = format!("{}example.com", "a.".repeat(121));
    assert_eq!(long.len(), 253);
    let names = [
        "Example.COM",
        "example.com",
        "example.com.",
        "www.example.com",
        "notexample.com",
        "example.com.org",
        "examplexcom",
        "xn--mnchen-3ya.example",
        "m\u{fc}nchen.example",
        "xn--mnchen-3ya.example.",
        "a b.example.com",
        "example\\.com",
        "com",
        "",
        ".",
        "192.0.2.1",
        "2001:db8::1",
        &long,
    ];
    let texts: Vec<String> = names.iter().map(|n| common_text(n)).collect();
    let mut hits = 0;
    for name in names
        .iter()
        .filter(|n| n.is_ascii() && !n.contains([' ', '\\', ':']))
    {
        let text = name.replace('.', "\\.");
        for regex in [
            format!("/{text}$/"),
            format!("/^{text}/"),
            format!("/^{text}$/"),
            format!("/{text}/"),
        ] {
            if TextPattern::new(&regex).is_some() {
                hits += compare(&regex, &texts);
            }
        }
    }
    assert!(hits > 60, "{hits}");
}

/// The longest names: 253 bytes, of ordinary bytes, of dots and of bytes written `\DDD`.
fn longest_names() -> Vec<String> {
    let labels = |b: u8, len: usize| -> Vec<Vec<u8>> {
        let mut left = 253;
        let mut out = Vec::new();
        while left > 0 {
            let n = len.min(left);
            out.push(vec![b; n]);
            left = left.saturating_sub(n + 1);
        }
        out
    };
    [(b'a', 63), (b'a', 1), (b'!', 63), (0, 63), (b'.', 63)]
        .iter()
        .map(|&(b, len)| text_form(&labels(b, len)))
        .collect()
}

#[test]
fn rules_and_names_at_the_limits() {
    let names = longest_names();
    assert!(names.iter().any(|n| n.len() == 253));
    assert!(names.iter().any(|n| n.len() > 1_000));
    let mut patterns = vec![
        format!("||{}^", "a".repeat(63)),
        format!("||{}", "a*".repeat(100)),
        format!("||{}b", "a*".repeat(100)),
        format!("{}|", "a.".repeat(120)),
        format!("{}|", "^".repeat(300)),
        format!("/{}$/", "a\\.".repeat(120)),
        format!("|{}a", "^".repeat(300)),
        format!("\\000{}\\000|", "*".repeat(50)),
        "||a|".to_string(),
        "||!*!|".to_string(),
    ];
    // A rule as long as a name, and one byte longer.
    for name in &names {
        patterns.extend([format!("|{name}|"), format!("|{name}^|"), format!("|{name}a")]);
    }
    let hits: usize = patterns.iter().map(|p| compare(p, &names)).sum();
    assert!(hits > names.len(), "{hits}");
}

#[test]
fn a_crafted_rule_has_a_time_bound() {
    const LONG: usize = 60_000;
    let names: Vec<String> = longest_names()
        .iter()
        .map(|n| format!("{URL_PREFIX}{n}"))
        .collect();
    let patterns = [
        "a".repeat(LONG),
        "*a".repeat(LONG / 2),
        "*^".repeat(LONG / 2),
        "*".repeat(LONG),
        format!("{}|", "^".repeat(LONG)),
        format!("||{}b", "^".repeat(LONG)),
        format!("||{}*b", "a.".repeat(100)),
        format!("||{}b|", "a*".repeat(120)),
        format!("*{}b*c", "a".repeat(120)),
    ];
    // flaky-ok: the time taken is what this test is about, with a wide margin
    let start = Instant::now();
    for p in &patterns {
        let p = TextPattern::new(p).unwrap();
        for n in &names {
            std::hint::black_box(p.is_match(n.as_bytes()));
        }
    }
    // At most name x rule: 45 searches of some milliseconds in a debug build.
    assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
}
