//! Names, lists and limits at their edges: the longest names, letters that strict host names allow,
//! MISP files that are damaged or can't be read, public suffixes, and how much a list may hold.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

use std::io::{self, BufRead, ErrorKind, Read};

use jiff::Timestamp;
use picket_rules::badfilter::resolve;
use picket_rules::entity::EntityExpansion;
use picket_rules::exclusion::{LocalExceptions, MAX_EXCLUSIONS};
use picket_rules::flags::Level;
use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines};
use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};
use picket_rules::misp::{is_valid_warninglist, parse_misp};
use picket_rules::name::NameError;
use picket_rules::psl::{PslTrieBuilder, PublicSuffixTrie, SuffixRule};
use picket_rules::rewrite::RewriteAnswer;
use picket_rules::rule::Rule;
use picket_rules::{QueryCtx, RuleName};

fn config(format: Format, domains_as: DomainsAs) -> ParseConfig {
    ParseConfig::new(format, domains_as, Timestamp::UNIX_EPOCH)
}

/// The rules of `text`.
fn read(cfg: &ParseConfig, text: &str) -> Vec<Rule> {
    let mut rules = Vec::new();
    parse_lines(text.as_bytes(), cfg, |e| rules.push(e.rule)).unwrap();
    rules
}

fn adblock(text: &str) -> Vec<Rule> {
    read(&config(Format::Adblock, DomainsAs::Exact), text)
}

/// What a list of `rules` decides for an A query for `name`.
fn decide(rules: Vec<Rule>, name: &str) -> Outcome {
    let ctx = QueryCtx {
        qtype: 1,
        ..QueryCtx::default()
    };
    BundleMatcher::new(BundlePurpose::Block, rules)
        .match_dotted(name, &ctx)
        .outcome
}

/// Letters that RFC 5892 allows, among them the first and the last of a range of its table.
#[test]
fn strict_host_names_take_international_letters() {
    let mut strict = config(Format::Plain, DomainsAs::Exact);
    strict.read.strict_hostnames = true;
    for (name, ace) in [
        ("ßa.example", "xn--a-pfa.example"),
        ("köln.example", "xn--kln-sna.example"),
        ("zürich.example", "xn--zrich-kva.example"),
        ("łódź.example", "xn--d-uga0v4h.example"),
    ] {
        let names: Vec<_> = read(&strict, name)
            .iter()
            .map(|r| r.name().unwrap().to_string())
            .collect();
        assert_eq!(names, [ace], "{name}");
    }
}

/// `first`, two labels of 63 bytes and one of `last`: 253 bytes in all where they have 63 and 61.
fn long_name(first: &str, last: usize) -> String {
    let label = "a".repeat(63);
    format!("{first}.{label}.{label}.{}", "b".repeat(last))
}

/// A name has at most 253 bytes, without the dot that may end it.
#[test]
fn a_name_may_have_253_bytes() {
    let label = "a".repeat(63);
    let longest = long_name(&label, 61);
    assert_eq!(longest.len(), 253);
    let too_long = long_name(&label, 62);
    for (name, want) in [
        (longest.clone(), Ok(longest.clone())),
        (format!("{longest}."), Ok(longest)),
        (too_long.clone(), Err(NameError::TooLong)),
        (format!("{too_long}."), Err(NameError::TooLong)),
    ] {
        assert_eq!(RuleName::parse_kept(&name).map(String::from), want, "{name}");
        assert_eq!(RuleName::parse_cow(&name).map(String::from), want, "{name}");
    }
}

/// The limits of 63 and 253 bytes count an international rewrite target as DNS carries it, encoded.
#[test]
fn a_rewrite_target_may_be_as_long_as_a_name() {
    // `ü` and 55 letters make an encoded label of 63 bytes: `xn--`, the letters and `-oxf`.
    let label = format!("ü{}", "a".repeat(55));
    let encoded = format!("xn--{}-oxf", "a".repeat(55));
    assert_eq!(encoded.len(), 63);
    for (target, want) in [
        (format!("{label}.example"), Some(format!("{encoded}.example"))),
        (format!("{encoded}.example"), Some(format!("{encoded}.example"))),
        (format!("{label}a.example"), None),
        (long_name(&label, 61), Some(long_name(&encoded, 61))),
        (long_name(&label, 62), None),
    ] {
        let got = decide(adblock(&format!("||a.example^$dnsrewrite={target}")), "a.example");
        let want = want.map_or(Outcome::None, |t| Outcome::Rewrite(RewriteAnswer::Cname(t)));
        assert_eq!(got, want, "{target}");
    }
}

/// The default budget holds every pattern of a list with a few hundred regexes.
#[test]
fn the_patterns_of_an_ordinary_list_fit_the_default_budget() {
    let lines: Vec<_> = (0..500)
        .map(|i| format!(r"/^ads{i:03}[a-z]+\.example$/"))
        .collect();
    let rules = adblock(&lines.join("\n"));
    assert_eq!(rules.len(), 500);
    let matcher = BundleMatcher::new(BundlePurpose::Block, rules.clone());
    assert_eq!(matcher.patterns_over_budget(), [0; 0]);
    assert_eq!(decide(rules, "ads499x.example"), Outcome::Block);
}

/// The number of rules in a MISP warninglist, that of its errors, and their share.
fn misp(json: &str) -> (usize, u64, f64) {
    let cfg = config(Format::MispWarninglist, DomainsAs::Exact);
    let mut rules = 0;
    let stats = parse_misp(|| Ok(json.as_bytes()), &cfg, |_| rules += 1).unwrap();
    (rules, stats.errors, stats.error_ratio())
}

/// A file that isn't valid JSON is one error and holds no rule, even where a bad `list` goes on like
/// an array.
#[test]
fn a_misp_file_must_be_valid_json() {
    for open in ['{', '('] {
        let json = format!(r#"{{"type":"hostname","list":{open}"ads.example"]}}"#);
        assert_eq!(misp(&json), (0, 1, 1.0), "{json}");
        assert!(!is_valid_warninglist(json.as_bytes(), 100).unwrap(), "{json}");
    }
}

/// Characters from U+40000 to U+FFFFF, an icon font's among them: their first byte is F1 to F3.
#[test]
fn a_misp_file_may_hold_characters_of_the_high_planes() {
    for c in ['\u{40000}', '\u{f0001}', '\u{ffffd}'] {
        let json = format!(r#"{{"name":"{c}","type":"hostname","list":["ads.example"]}}"#);
        assert_eq!(misp(&json), (1, 0, 0.0), "{c:?}");
    }
}

/// Fails once with `error`, after `at` bytes.
struct FailsOnce<'a> {
    data: &'a [u8],
    at: usize,
    error: Option<ErrorKind>,
}

impl Read for FailsOnce<'_> {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        unreachable!("read through its buffer")
    }
}

impl BufRead for FailsOnce<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self.error.take_if(|_| self.at == 0) {
            Some(e) => Err(e.into()),
            None => Ok(self.data),
        }
    }

    fn consume(&mut self, n: usize) {
        self.data = &self.data[n..];
        self.at = self.at.saturating_sub(n);
    }
}

/// A MISP file that can't be read to its end is an error of its own, not a bad list; an interrupted
/// read goes on.
#[test]
fn a_misp_read_error_is_not_a_bad_file() {
    let open = |error| FailsOnce {
        data: br#"{"type":"hostname","list":["ads.example"]}"#,
        at: 30,
        error: Some(error),
    };
    for (error, rules, valid) in [
        (ErrorKind::Interrupted, Ok(1), Ok(true)),
        (
            ErrorKind::TimedOut,
            Err(ErrorKind::TimedOut),
            Err(ErrorKind::TimedOut),
        ),
        (
            ErrorKind::UnexpectedEof,
            Err(ErrorKind::UnexpectedEof),
            Err(ErrorKind::UnexpectedEof),
        ),
    ] {
        let cfg = config(Format::MispWarninglist, DomainsAs::Exact);
        let mut n = 0;
        let parsed = parse_misp(|| Ok(open(error)), &cfg, |_| n += 1);
        assert_eq!(parsed.map(|_| n).map_err(|e| e.kind()), rules, "{error:?}");
        let checked = is_valid_warninglist(open(error), 100);
        assert_eq!(checked.map_err(|e| e.kind()), valid, "{error:?}");
    }
}

/// A glob with a star for a whole label, which is one label or more, covers the names below those it
/// matches when none of them can be a public suffix.
#[test]
fn a_glob_with_a_star_for_a_label_covers_what_is_below() {
    let rules = read(&config(Format::Plain, DomainsAs::Subdomains), "tags.*.org");
    for (name, want) in [
        ("tags.a.org", Outcome::Block),
        ("www.tags.a.org", Outcome::Block),
        ("www.tags.a.b.org", Outcome::Block),
        ("tags.org", Outcome::None),
    ] {
        assert_eq!(decide(rules.clone(), name), want, "{name}");
    }
}

/// A name above a public suffix isn't one itself: the list has `app.render.com` and not `render.com`. A
/// glob that matches such a name covers what is below it, as the name alone does.
#[test]
fn a_glob_covers_what_is_below_a_name_above_a_suffix() {
    let cfg = config(Format::Plain, DomainsAs::Subdomains);
    for line in ["render.com", "rend*.com"] {
        for name in ["render.com", "www.render.com"] {
            assert_eq!(decide(read(&cfg, line), name), Outcome::Block, "{line} {name}");
        }
    }
    // A listed suffix keeps both to the name.
    for line in ["app.render.com", "ap*.render.com"] {
        assert_eq!(
            decide(read(&cfg, line), "app.render.com"),
            Outcome::Block,
            "{line}"
        );
        assert_eq!(
            decide(read(&cfg, line), "site.app.render.com"),
            Outcome::None,
            "{line}"
        );
    }
}

/// One builder makes the suffix lists of all of a bundle's entities, each of its own rules only.
#[test]
fn a_suffix_list_holds_nothing_of_the_one_built_before() {
    let mut builder = PslTrieBuilder::new();
    for rules in [&["test", "co.test"][..], &["test"], &["*.test", "!www.test"], &[]] {
        for rule in rules {
            builder.push(rule, true);
        }
        let alone = PublicSuffixTrie::from_rules(rules.iter().map(|rule| (*rule, true)));
        assert_eq!(builder.finish(), alone, "{rules:?}");
        assert_eq!(alone.len(), rules.len(), "{rules:?}");
    }
}

/// Entities with the same name and other suffixes, or suffixes of another kind, differ.
#[test]
fn entities_with_other_suffixes_differ() {
    let entity = |second: &[(&str, bool)]| {
        let rules = [("test", true)].iter().chain(second);
        let rules = rules.map(|&(rule, icann)| SuffixRule {
            rule: rule.to_string(),
            icann,
        });
        EntityExpansion::from_parts("tracker".to_string(), rules.collect())
    };
    let base = entity(&[("co.test", true)]);
    assert_eq!(base, entity(&[("co.test", true)]));
    for other in [
        &[("co.test", false)][..],
        &[("!co.test", true)],
        &[("ab.test", true)],
        &[],
    ] {
        assert_ne!(base, entity(other), "{other:?}");
    }
}

/// Exceptions that another one covers take none of the places a block has for them.
#[test]
fn covered_exceptions_take_no_places_of_a_block() {
    let covered: String = (0..=MAX_EXCLUSIONS)
        .map(|i| format!("@@||n{i}.a.example^|\n"))
        .collect();
    let rules = adblock(&format!("@@||a.example^|\n{covered}@@||z.example^"));
    assert_eq!(rules.len(), MAX_EXCLUSIONS + 3);
    let effects = resolve(&rules);
    let exceptions = LocalExceptions::of(rules.iter().zip(&effects));
    let block = &adblock("||example^")[0];
    let left = exceptions.restrict(&block.key, Level::Block, block.flags);
    let names = |v: &[RuleName]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(names(&left.except.ordinary), ["a.example"]);
    assert_eq!(names(&left.except.subtree), ["z.example"]);
    assert_eq!(left.cut, None);
}
