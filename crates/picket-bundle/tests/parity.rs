//! Parity (build-and-test.md §5 "AdGuard parity", "Bundles"; bundles.md §6): rules compiled with
//! the writer, loaded with the reader and matched by [`picket_bundle::Bundle`] decide exactly as
//! picket-rules' reference [`picket_rules::matcher::BundleMatcher`], for every group of
//! `fixtures/rules/parity-corpus.txt`, for randomized rule sets, and for urlfilter's recorded
//! decisions in `fixtures/rules/urlfilter-expectations.tsv`. Each case runs all hot in one shard,
//! and again with plain blocks spread over hot and cold parts in many small shards, so the cold
//! stage, sharding and pruning across parts are exercised too.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::common::*;
use picket_bundle::matcher::ReasonKey;
use picket_rules::matcher::{BundleMatcher, BundlePurpose, MatchHow, MatchResult, Outcome};

fn corpus_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in s.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn corpus_query(target: &str, is_ip: bool, opts: &[String]) -> Query {
    let mut q = if is_ip {
        Query::ip(target.parse().unwrap())
    } else {
        Query::name(target)
    };
    for o in opts {
        let (k, v) = o.split_once('=').unwrap();
        match k {
            "qtype" => q.qtype = picket_rules::rrtype::parse_rr_type(v).unwrap(),
            "ip" => q.client_ip = Some(v.parse().unwrap()),
            "client" => q.client_name = Some(v.to_string()),
            "tags" => q.tags = v.split(',').map(String::from).collect(),
            _ => {}
        }
    }
    q
}

struct Group {
    title: String,
    rules: Vec<String>,
    queries: Vec<Query>,
}

fn corpus() -> Vec<Group> {
    let text = std::fs::read_to_string(format!("{FIXTURES}/rules/parity-corpus.txt")).unwrap();
    let mut out: Vec<Group> = Vec::new();
    for raw in text.lines() {
        if raw.trim().is_empty() || raw.starts_with('#') {
            continue;
        }
        if let Some(t) = raw.strip_prefix("= ") {
            out.push(Group {
                title: t.to_string(),
                rules: vec![],
                queries: vec![],
            });
            continue;
        }
        if let Some(m) = raw.strip_prefix("m ") {
            let parts: Vec<&str> = m.split(" ~~").collect();
            let mut g = Group {
                title: format!("matrix {}", parts[0].trim()),
                rules: vec![parts[0].trim().to_string()],
                queries: vec![],
            };
            for names in &parts[1..] {
                for t in names.split_whitespace() {
                    let is_ip = t.parse::<IpAddr>().is_ok();
                    g.queries.push(corpus_query(t, is_ip, &[]));
                }
            }
            out.push(g);
            continue;
        }
        let g = out.last_mut().unwrap();
        if let Some(r) = raw.strip_prefix("r ") {
            g.rules.push(r.to_string());
            continue;
        }
        let (is_ip, rest) = match (raw.strip_prefix("e "), raw.strip_prefix("i ")) {
            (Some(r), _) => (false, r),
            (_, Some(r)) => (true, r),
            _ => panic!("unknown corpus line {raw:?}"),
        };
        let toks = corpus_tokens(rest);
        g.queries.push(corpus_query(&toks[0], is_ip, &toks[2..]));
    }
    out
}

/// More names around each query name: its parent, a child, and the name under another type.
fn widen(queries: &[Query]) -> Vec<Query> {
    let mut out = queries.to_vec();
    for q in queries {
        if let Target::Name(l) = &q.target {
            if l.len() > 1 {
                let mut p = q.clone();
                p.target = Target::Name(l[1..].to_vec());
                out.push(p);
            }
            let mut c = q.clone();
            let mut ll = vec![b"zz".to_vec()];
            ll.extend(l.iter().cloned());
            c.target = Target::Name(ll);
            out.push(c);
            let mut t = q.clone();
            t.qtype = if q.qtype == 28 { 1 } else { 28 };
            out.push(t);
        }
    }
    out
}

/// What the cases exercised, so a test that silently matches nothing fails.
#[derive(Default, Debug)]
struct Coverage {
    decisions: std::collections::BTreeMap<String, usize>,
    cold_matches: usize,
    multi_shard: usize,
    cold_parts: usize,
    ip_shards: usize,
    patterns: usize,
}

impl Coverage {
    fn kind(&self, word: &str) -> usize {
        self.decisions
            .iter()
            .filter(|(k, _)| k.as_str() == word)
            .map(|(_, v)| v)
            .sum()
    }
}

thread_local! {
    static COVERAGE: std::cell::RefCell<Coverage> = std::cell::RefCell::new(Coverage::default());
}

fn take_coverage() -> Coverage {
    COVERAGE.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

fn check_case(
    title: &str,
    purpose: BundlePurpose,
    rules: &[String],
    queries: &[Query],
    failures: &mut Vec<String>,
) {
    check_rules(
        title,
        purpose,
        rules,
        &parse_rules(rules),
        None,
        queries,
        failures,
    );
}

/// How the compiled bundle's reason for a name names another rule than the reference: a pattern where
/// it has a name or another pattern, or another name. A shorter name may stand for the names below it,
/// if a rule of the same level holds it.
fn other_rule(
    loaded: &Loaded,
    q: &Query,
    d: &picket_bundle::Decision,
    result: &MatchResult,
    parsed: &[picket_rules::Rule],
) -> Option<String> {
    let (Target::Name(labels), Some(reason)) = (&q.target, &d.reason) else {
        return None;
    };
    // Of rewrites and host mappings, several can decide together.
    if !matches!(
        d.outcome,
        Outcome::Block | Outcome::Allow | Outcome::Exception | Outcome::InScope
    ) {
        return None;
    }
    let decisive = result.decisive().next()?;
    let labels: Vec<&[u8]> = labels.iter().map(Vec::as_slice).collect();
    let key = reason.key_text(&loaded.bundle, &labels);
    let same = match (decisive.how, reason.key) {
        (MatchHow::Pattern, ReasonKey::Pattern { .. }) => parsed[decisive.rule].key == key,
        (MatchHow::Key { .. }, ReasonKey::Suffix { labels: n }) => result.matches.iter().any(|m| {
            m.level == decisive.level && matches!(m.how, MatchHow::Key { labels, .. } if labels == n)
        }),
        _ => false,
    };
    (!same).then(|| format!("compiled names {key}, reference {:?}", parsed[decisive.rule].key))
}

/// [`check_case`] over parsed rules; with `feeds` (each rule's), the feeds are isolated.
fn check_rules(
    title: &str,
    purpose: BundlePurpose,
    rules: &[String],
    parsed: &[picket_rules::Rule],
    feeds: Option<&[&str]>,
    queries: &[Query],
    failures: &mut Vec<String>,
) {
    let reference = match feeds {
        Some(f) => BundleMatcher::by_feed(purpose, parsed.to_vec(), f).with_public_suffix_list(psl()),
        None => reference(purpose, parsed.to_vec()),
    };
    for (tiering, cap) in [
        (Tiering::AllHot, 0u64),
        (Tiering::Mixed, 1),
        (Tiering::AllCold, 3),
    ] {
        let loaded = compile_and_load_feeds(purpose, parsed, feeds, cap, tiering);
        COVERAGE.with(|c| {
            let mut c = c.borrow_mut();
            c.multi_shard += usize::from(loaded.built.head.shards.len() > 1);
            c.cold_parts += usize::from(!loaded.built.head.cold_shards.is_empty());
            c.ip_shards += loaded.built.head.ip_shards.len();
            c.patterns += loaded.bundle.patterns().patterns.len();
        });
        for q in queries {
            let result = reference_result(&reference, q);
            let want = match result.outcome.clone() {
                // The edge has no exception to name: the blocks it cancels aren't there.
                Outcome::Exception if feeds.is_some() => decision(&Outcome::None),
                o => decision(&o),
            };
            let d = compiled_decision(&loaded, q);
            let got = decision(&d.outcome);
            if let Some(differs) = other_rule(&loaded, q, &d, &result, parsed) {
                failures.push(format!(
                    "[{title}] {purpose:?} {tiering:?} rules={rules:?} query={:?}: {differs}",
                    q.target
                ));
            }
            COVERAGE.with(|c| {
                let mut c = c.borrow_mut();
                *c.decisions
                    .entry(got.split(' ').next().unwrap_or("").to_string())
                    .or_default() += 1;
                c.cold_matches += usize::from(d.cold == picket_bundle::ColdCheck::Matched);
            });
            if want != got {
                failures.push(format!(
                    "[{title}] {purpose:?} {tiering:?} rules={rules:?} query={:?} qtype={} client={:?}/{:?} tags={:?}: compiled={got} reference={want}",
                    q.target, q.qtype, q.client_ip, q.client_name, q.tags
                ));
            }
        }
    }
}

#[test]
fn parity_corpus() {
    let groups = corpus();
    assert!(groups.len() > 50, "corpus too small: {}", groups.len());
    let mut failures = Vec::new();
    let mut n = 0usize;
    for g in &groups {
        let qs = widen(&g.queries);
        n += qs.len();
        check_case(&g.title, BundlePurpose::Block, &g.rules, &qs, &mut failures);
    }
    assert!(n > 1000, "too few queries: {n}");
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures.join("\n")
    );
    let c = take_coverage();
    eprintln!("corpus coverage: {c:?}");
    for k in ["block", "allow", "none", "rewrite", "hosts"] {
        assert!(c.kind(k) > 10, "too few {k} decisions: {c:?}");
    }
    assert!(
        c.cold_matches > 50 && c.multi_shard > 10 && c.cold_parts > 30 && c.ip_shards > 10 && c.patterns > 50,
        "{c:?}"
    );
}

#[test]
fn parity_corpus_allow_and_scope() {
    let mut failures = Vec::new();
    for g in corpus() {
        for purpose in [BundlePurpose::Allow, BundlePurpose::LookupScope] {
            check_case(&g.title, purpose, &g.rules, &g.queries, &mut failures);
        }
    }
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures.join("\n")
    );
    // Both sides of each comparison: matches and misses, so a lookup answering `none` for a match
    // (or a match for a miss) fails above.
    let c = take_coverage();
    for k in ["allowed", "in-scope", "none"] {
        assert!(c.kind(k) > 100, "too few {k} decisions: {c:?}");
    }
}

const DOMAINS: &[&str] = &[
    "example.com",
    "ads.example.com",
    "a.ads.example.com",
    "example.net",
    "tracker.co.uk",
    "x.tracker.net",
    "evil.example",
];

const FORMS: &[&str] = &[
    "||D^",
    "|D^",
    "@@||D^",
    "@@|D^",
    "||D^$important",
    "@@||D^$important",
    "|D^$important",
    "*.D^",
    ".D^",
    "@@*.D^",
    "D",
    "0.0.0.0 D",
    "192.0.2.1 D",
    "2001:db8::7 D",
    "||D^$dnstype=AAAA",
    "||D^$dnstype=~A",
    "@@||D^$dnstype=AAAA",
    "||D^$client=192.168.1.0/24",
    "||D^$client=kid",
    "@@||D^$client=~kid",
    "||D^$ctag=device_phone",
    "||D^$denyallow=E",
    "||D^$denyallow=tracker.*",
    "||D^$dnsrewrite=1.2.3.4",
    "||D^$dnsrewrite=1.2.3.5",
    "||D^$dnsrewrite=NXDOMAIN;;",
    "||D^$dnsrewrite=cname.example",
    "||D^$dnsrewrite=D",
    "@@||D^$dnsrewrite",
    "@@||D^$dnsrewrite=1.2.3.4",
    "||D^$important,dnsrewrite=::1",
    "||D^$badfilter",
    "@@||D^$badfilter",
    "||D^$important,badfilter",
    "||D^$dnstype=AAAA,badfilter",
    "https://D",
    "||D:8443^",
];

const PATTERNS: &[&str] = &[
    "||ads*^",
    "/^ad[0-9a-z]*\\./",
    "*tracker*",
    "||ex*le.com^",
    "/example\\.(com|net)$/",
    "@@/^a\\./",
    "||*^$dnstype=AAAA",
    "*$denyallow=example.net|tracker.co.uk",
    "/[!]/",
    "-ad-",
    "||ads*^$dnsrewrite=9.9.9.9",
    "@@||ads*^$important",
    "/^10\\./",
    "||*.example^",
];

const IP_RULES: &[&str] = &[
    "||1.2.3.4^",
    "|1.2.3.5^",
    "@@||1.2.3.4^",
    "||1.2.3.4^$important",
    "||10.0.0^",
    "||1.2.3.4^$dnsrewrite=5.6.7.8",
    "||1.2.3.4^$dnstype=AAAA",
    "0.0.0.0 1.2.3.6",
    "||2001:db8::1^",
    "@@||10.0.0.1^",
    "@@||3.4^",
    "10.0.0.0/30",
    "2001:db8::/126",
    "@@||2001:db8::1^",
    "@@2001:db8::2",
    "@@1.2.3.4",
    "1.2.3.0/24",
    "@@[2001:db8::1]",
    "@@||[::ffff:1.2.3.4]^",
    "10.0.0.0/30$badfilter",
    "1.2.3.4",
    "1.2.3.4$badfilter",
    "@@/^10\\./",
    "@@||ads*^",
];

const NAMES: &[&str] = &[
    "1.2.3.4",
    "example.com",
    "www.example.com",
    "ads.example.com",
    "a.ads.example.com",
    "b.a.ads.example.com",
    "example.net",
    "ads1.example.net",
    "ad7.example.org",
    "tracker.co.uk",
    "x.tracker.co.uk",
    "x.tracker.net",
    "mytracker.org",
    "evil.example",
    "a.evil.example",
    "exammple.com",
    "1.2.3.4",
    "a.1.2.3.4",
    "my-ad-server.com",
];

const IPS: &[&str] = &[
    "1.2.3.4",
    "1.2.3.5",
    "1.2.3.6",
    "10.0.0.1",
    "10.0.0.2",
    "1.10.0.0",
    "::ffff:1.2.3.4",
    "2001:db8::1",
    "2001:db8::2",
];

fn random_rules(rng: &mut Rng) -> Vec<String> {
    let n = 1 + rng.below(10);
    (0..n)
        .map(|_| match rng.below(10) {
            0..=5 => {
                let d = rng.pick(DOMAINS);
                let e = rng.pick(DOMAINS);
                rng.pick(FORMS).replace('D', d).replace('E', e)
            }
            6..=7 => rng.pick(PATTERNS).to_string(),
            _ => rng.pick(IP_RULES).to_string(),
        })
        .collect()
}

fn random_queries(rng: &mut Rng) -> Vec<Query> {
    let mut out = Vec::new();
    for n in NAMES {
        let mut q = Query::name(n);
        match rng.below(4) {
            0 => {}
            1 => q.qtype = 28,
            2 => {
                q.client_ip = Some("192.168.1.7".parse().unwrap());
                q.client_name = Some("kid".into());
            }
            _ => {
                q.qtype = 65;
                q.tags = vec!["device_phone".into()];
            }
        }
        out.push(q);
    }
    // Names with unusual bytes (rules.md §3).
    let mut q = Query::name("x");
    q.target = Target::Name(vec![b"a.b".to_vec(), b"evil".to_vec(), b"example".to_vec()]);
    out.push(q.clone());
    q.target = Target::Name(vec![
        b"a!b".to_vec(),
        b"ads".to_vec(),
        b"example".to_vec(),
        b"com".to_vec(),
    ]);
    out.push(q.clone());
    q.target = Target::Name(vec![b"x".to_vec(), b"example.com".to_vec()]);
    out.push(q);
    for ip in IPS {
        let mut q = Query::ip(ip.parse().unwrap());
        if rng.below(2) == 1 {
            q.qtype = 28;
        }
        out.push(q);
    }
    out
}

#[test]
fn parity_randomized() {
    let mut rng = Rng(0x5eed_2026_1121);
    let mut failures = Vec::new();
    for i in 0..300 {
        let rules = random_rules(&mut rng);
        let queries = random_queries(&mut rng);
        let purpose = match i % 10 {
            8 => BundlePurpose::Allow,
            9 => BundlePurpose::LookupScope,
            _ => BundlePurpose::Block,
        };
        check_case(&format!("random {i}"), purpose, &rules, &queries, &mut failures);
        if failures.len() > 40 {
            break;
        }
    }
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures.join("\n")
    );
    let c = take_coverage();
    eprintln!("random coverage: {c:?}");
    for k in [
        "block", "allow", "none", "rewrite", "hosts", "allowed", "in-scope",
    ] {
        assert!(c.kind(k) > 50, "too few {k} decisions: {c:?}");
    }
    assert!(
        c.cold_matches > 100 && c.multi_shard > 100 && c.ip_shards > 100 && c.patterns > 100,
        "{c:?}"
    );
}

/// An exception for an address's last octets reaches the name that reads as the address, and not
/// the address: the compiled bundle and the reference agree, and the scan reports it.
#[test]
fn part_of_an_address_exempts_only_the_name() {
    let rules = ["||1.2.3.4^".to_string(), "@@||3.4^".to_string()];
    let (parsed, feeds) = (parse_rules(&rules), ["a", "a"]);
    let queries = [Query::name("1.2.3.4"), Query::ip("1.2.3.4".parse().unwrap())];
    let mut failures = Vec::new();
    let purpose = BundlePurpose::Block;
    check_rules(
        "octets",
        purpose,
        &rules,
        &parsed,
        Some(&feeds),
        &queries,
        &mut failures,
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let m = BundleMatcher::by_feed(purpose, parsed.clone(), &feeds);
    let got = queries.map(|q| reference_outcome(&m, &q));
    assert_eq!(got, [Outcome::Exception, Outcome::Block]);
    let limits = picket_rules::badfilter::ScanLimits::default();
    let report = picket_rules::badfilter::left_out_exceptions_within(&parsed, &feeds, limits);
    assert_eq!(report.cancellers.len(), 1);
}

/// A dot inside a label is not a label boundary: a wildcard exception's fixed ending is met by whole
/// labels, by the compiled bundle and the reference alike.
#[test]
fn a_glob_ends_at_whole_labels() {
    let rules = [
        "||foo.test^".to_string(),
        "@@||api*.example.foo.test^|".to_string(),
    ];
    let (parsed, feeds) = (parse_rules(&rules), ["a", "a"]);
    let mut dotted = Query::name("x");
    dotted.target = Target::Name(vec![b"api.example".to_vec(), b"foo".to_vec(), b"test".to_vec()]);
    let queries = [Query::name("api1.example.foo.test"), dotted];
    let mut failures = Vec::new();
    let purpose = BundlePurpose::Block;
    check_rules(
        "dots",
        purpose,
        &rules,
        &parsed,
        Some(&feeds),
        &queries,
        &mut failures,
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let m = BundleMatcher::by_feed(purpose, parsed, &feeds);
    let got = queries.map(|q| reference_outcome(&m, &q));
    assert_eq!(got, [Outcome::Exception, Outcome::Block]);
}

/// `@@||name^|` over more blocks than `rich.json` holds rules, and over a name only
/// `literal_punycode` takes: the bundle builds, and below each block only the names with unusual
/// bytes stay blocked.
#[test]
fn an_ordinary_exception_covers_any_number_of_blocks() {
    let ace = "xn--2022kirazhesapavantajlari-1p5o.example.lan";
    let n = picket_bundle::rich::MAX_RULES + 1000;
    let mut lines: Vec<String> = (0..n).map(|i| format!("||n{i}.com^")).collect();
    lines.extend([
        format!("||{ace}^"),
        "@@||com^|".into(),
        "@@||example.lan^|".into(),
    ]);
    let mut cfg = picket_rules::formats::ParseConfig::new(
        picket_rules::formats::Format::Adblock,
        picket_rules::formats::DomainsAs::Exact,
        picket_api::time::Timestamp::now(),
    );
    cfg.read.literal_punycode = true;
    let mut rules = Vec::new();
    picket_rules::formats::parse_lines(lines.join("\n").as_bytes(), &cfg, |e| rules.push(e.rule)).unwrap();
    assert_eq!(rules.len(), lines.len());
    let mut feeds = vec!["a"; rules.len()];
    rules.extend(parse_rules(&["||n7.com^".into(), "||other.example^".into()]));
    feeds.extend(["b", "b"]);
    let below = |label: &str, name: &str| {
        let mut q = Query::name(name);
        if let Target::Name(l) = &mut q.target {
            l.insert(0, label.as_bytes().to_vec());
        }
        q
    };
    let queries = [
        (Query::name("n1.com"), false),
        (below("www", "n1.com"), false),
        (below("x!", "n1.com"), true),
        (below("x!", "www.n1.com"), true),
        (below("a.b", "n1.com"), true),
        (below("x!", "unlisted.com"), false),
        (Query::name(ace), false),
        (below("www", ace), false),
        (below("x!", ace), true),
        // The other feed's blocks.
        (Query::name("n7.com"), true),
        (Query::name("other.example"), true),
    ];
    let m = BundleMatcher::by_feed(BundlePurpose::Block, rules.clone(), &feeds);
    let l = compile_and_load_feeds(BundlePurpose::Block, &rules, Some(&feeds), 0, Tiering::AllHot);
    for (q, blocked) in queries {
        let got = compiled_outcome(&l, &q);
        assert_eq!(got == Outcome::Block, blocked, "{:?}: {got:?}", q.target);
        let want = reference_outcome(&m, &q);
        assert_eq!(want == Outcome::Block, blocked, "{:?}: {want:?}", q.target);
    }
}

/// An exception for an address counts in a bundle with no keyed rule.
#[test]
fn an_address_exception_with_no_keyed_rule() {
    let purpose = BundlePurpose::Block;
    let queries = ["192.0.2.7", "192.0.2.8"].map(|ip| Query::ip(ip.parse().unwrap()));
    let mut failures = Vec::new();
    for block in ["192.0.2.0/24", "192.0.2.6/31"] {
        for exception in ["@@||192.0.2.7^|", "@@|192.0.2.7^|", "@@||192.0.2.7^"] {
            let rules = [block.to_string(), exception.to_string()];
            let parsed = parse_rules(&rules);
            for (feeds, want) in [(["a", "a"], Outcome::Exception), (["a", "b"], Outcome::Block)] {
                let m = BundleMatcher::by_feed(purpose, parsed.clone(), &feeds);
                assert_eq!(reference_outcome(&m, &queries[0]), want, "{rules:?} {feeds:?}");
                check_rules(
                    "range",
                    purpose,
                    &rules,
                    &parsed,
                    Some(&feeds),
                    &queries,
                    &mut failures,
                );
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// An address spelled out in an exception, anchored or not, is exempt from every form of its feed's
/// block of it, by priority. Of a pattern block only an exception of the same text is taken.
#[test]
fn an_address_exception_lifts_every_form_of_its_block() {
    let purpose = BundlePurpose::Block;
    let mut failures = Vec::new();
    let (v4, v6) = (["192.0.2.1", "192.0.2.9"], ["2001:db8::1", "2001:db8::2"]);
    for (rules, addresses, want) in [
        (["2001:db8::/32", "@@||2001:db8::1^"], v6, [false, true]),
        (["2001:db8::1", "@@||2001:db8::1^"], v6, [false, false]),
        (["||2001:db8::1^", "@@||2001:db8::1^"], v6, [false, false]),
        (["192.0.2.0/24", "@@||192.0.2.1^"], v4, [false, true]),
        (["192.0.2.1", "@@192.0.2.1"], v4, [false, false]),
        (["||192.0.2.1^", "@@192.0.2.1"], v4, [false, false]),
        (["192.0.2.0/24", "@@192.0.2.1"], v4, [false, true]),
        (["2001:db8::/32", "@@2001:db8::1"], v6, [false, true]),
        (["2001:db8::/32", "@@|2001:DB8::1^|"], v6, [false, true]),
        (["2001:db8::/32", "@@||2001:db8::1^$important"], v6, [false, true]),
        (["2001:db8::/32", "@@[2001:db8::1]"], v6, [false, true]),
        (["||192.0.2.1^", "@@||[::ffff:192.0.2.1]^"], v4, [false, false]),
        (["192.0.2.0/24", "@@||[::ffff:192.0.2.1]^"], v4, [false, true]),
        (["192.0.2.1", "192.0.2.1$badfilter"], v4, [false, false]),
        (["192.0.2.0/24", "192.0.2.0/24$badfilter"], v4, [false, false]),
        (["192.0.2.0/24", "192.0.2.1$badfilter"], v4, [true, true]),
        (
            ["||2001:db8::1^$important", "@@||2001:db8::1^"],
            v6,
            [true, false],
        ),
        (["||192.0.2.1^$important", "@@192.0.2.1"], v4, [true, false]),
        (
            ["||2001:db8::1^$important", "@@||2001:db8::1^$important"],
            v6,
            [false, false],
        ),
        // Not the text the address has, a condition, and a pattern block of another text.
        (["2001:db8::/32", "@@||2001:0db8::1^"], v6, [true, true]),
        (["2001:db8::/32", "@@||2001:db8::1^$dnstype=A"], v6, [true, true]),
        (["||2001:db8::1^", "@@||2001:db8::1^|"], v6, [true, false]),
    ] {
        let rules = rules.map(String::from);
        let mut parsed = parse_rules(&rules);
        parsed.retain(|r| !r.kind.is_browser());
        assert_eq!(parsed.len(), 2, "{rules:?}");
        let mut queries = addresses.map(|ip| Query::ip(ip.parse().unwrap())).to_vec();
        for (feeds, mine) in [(["a", "a"], true), (["a", "b"], false)] {
            let m = BundleMatcher::by_feed(purpose, parsed.clone(), &feeds);
            let got: Vec<bool> = queries[..2]
                .iter()
                .map(|q| reference_outcome(&m, q) == Outcome::Block)
                .collect();
            if mine {
                assert_eq!(got, want, "{rules:?}");
            } else {
                assert!(got[0], "{rules:?}: another feed's exception");
            }
            // The address as a name's text too.
            queries.push(Query::name(addresses[0]));
            queries.push(Query::name(&format!("x.{}", addresses[0])));
            check_rules(
                "address",
                purpose,
                &rules,
                &parsed,
                Some(&feeds),
                &queries,
                &mut failures,
            );
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// An exception with a pattern block's text cancels that block, and any other rule only for what it
/// exempts by itself.
#[test]
fn an_exception_of_a_blocks_text_leaves_its_other_blocks() {
    let mut dotted = Query::name("x");
    dotted.target = Target::Name(vec![b"api1.b".to_vec(), b"c".to_vec()]);
    let ip = |s: &str| Query::ip(s.parse().unwrap());
    for (other, text, q, exempt) in [
        ("2001:db8::/32", "||2001:db8::1^", ip("2001:db8::1:2"), false),
        ("2001:db8::/32", "||2001:db8::1^", ip("2001:db8::1"), true),
        ("192.0.2.0/24", "||192.0.2.1", ip("192.0.2.10"), false),
        ("||192.0.2.10^", "||192.0.2.1", ip("192.0.2.10"), false),
        ("192.0.2.0/24", "||192.0.2.1", ip("192.0.2.1"), true),
        ("||c^", "||api*.b.c^", dotted.clone(), false),
        ("||c^", "||api*.b.c^", Query::name("api1.b.c"), true),
        ("||b.c^", "/^api/", Query::name("api1.b.c"), false),
    ] {
        let rules = [other.to_string(), text.to_string(), format!("@@{text}")];
        let (parsed, feeds) = (parse_rules(&rules), ["a"; 3]);
        assert_eq!(parsed.len(), 3, "{rules:?}");
        let purpose = BundlePurpose::Block;
        let mut failures = Vec::new();
        let queries = [q];
        check_rules(
            "text",
            purpose,
            &rules,
            &parsed,
            Some(&feeds),
            &queries,
            &mut failures,
        );
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        let m = BundleMatcher::by_feed(purpose, parsed, &feeds);
        let blocked = reference_outcome(&m, &queries[0]) == Outcome::Block;
        assert_eq!(blocked, !exempt, "{rules:?}");
    }
}

/// Rules of two feeds with cancellations isolated: the compiled bundle decides as the reference,
/// and some decisions differ from the same rules as one list.
#[test]
fn parity_randomized_by_feed() {
    let mut rng = Rng(0x5eed_2026_1222);
    let mut failures = Vec::new();
    let mut differ = 0usize;
    for i in 0..300 {
        let mut rules = random_rules(&mut rng);
        // A cancellation of one of its rules, in either feed.
        if let Some(r) = rules.iter().find(|r| r.starts_with("||") && !r.contains('$')) {
            rules.push(format!("{r}$badfilter"));
        }
        let parsed = parse_rules(&rules);
        let feeds: Vec<&str> = parsed.iter().map(|_| *rng.pick(&["a", "b"])).collect();
        let queries = random_queries(&mut rng);
        check_rules(
            &format!("feeds {i} {feeds:?}"),
            BundlePurpose::Block,
            &rules,
            &parsed,
            Some(&feeds),
            &queries,
            &mut failures,
        );
        let isolated = BundleMatcher::by_feed(BundlePurpose::Block, parsed.clone(), &feeds)
            .with_public_suffix_list(psl());
        // What a feed blocks alone, the bundle blocks or rewrites.
        let alone: Vec<BundleMatcher> = ["a", "b"]
            .iter()
            .map(|f| {
                let own = parsed.iter().zip(&feeds).filter(|(_, g)| *g == f);
                reference(BundlePurpose::Block, own.map(|(r, _)| r.clone()).collect())
            })
            .collect();
        for q in &queries {
            let blocks = alone.iter().any(|m| reference_outcome(m, q) == Outcome::Block);
            let got = reference_outcome(&isolated, q);
            if blocks && !matches!(got, Outcome::Block | Outcome::Rewrite(_)) {
                failures.push(format!("feeds {i} {feeds:?} {rules:?} {:?}: {got:?}", q.target));
            }
        }
        let one_list = reference(BundlePurpose::Block, parsed);
        differ += queries
            .iter()
            .filter(|q| reference_outcome(&isolated, q) != reference_outcome(&one_list, q))
            .count();
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(differ > 50, "isolation changed only {differ} decisions");
}

#[test]
fn urlfilter_expectations_replay() {
    let text = std::fs::read_to_string(format!("{FIXTURES}/rules/urlfilter-expectations.tsv")).unwrap();
    let mut cache: HashMap<String, Loaded> = HashMap::new();
    let mut rows = 0usize;
    let mut failures = Vec::new();
    for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        let [rules, host, qtype, ip, name, tags, expected] = f.as_slice() else {
            panic!("bad row {line}")
        };
        let loaded = cache.entry(rules.to_string()).or_insert_with(|| {
            let lines: Vec<String> = rules.split(" ⏎ ").map(String::from).collect();
            compile_and_load(BundlePurpose::Block, &parse_rules(&lines), 0, Tiering::Mixed)
        });
        let target = if let Some(n) = host.strip_prefix("name:") {
            Target::Name(picket_api::names::decode_labels(n).unwrap())
        } else {
            Target::Ip(host.strip_prefix("ip:").unwrap().parse().unwrap())
        };
        let q = Query {
            target,
            qtype: qtype.parse().unwrap(),
            client_ip: (*ip != "-").then(|| ip.parse().unwrap()),
            client_name: (*name != "-").then(|| name.to_string()),
            tags: if *tags == "-" {
                vec![]
            } else {
                tags.split(',').map(String::from).collect()
            },
        };
        let got = decision(&compiled_outcome(loaded, &q));
        rows += 1;
        if got != *expected {
            failures.push(format!(
                "{rules} | {host} qtype={qtype}: compiled={got} urlfilter={expected}"
            ));
        }
    }
    assert!(rows > 1000, "table too small: {rows}");
    assert!(
        failures.is_empty(),
        "{} of {rows} rows differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn build_and_test_examples() {
    // build-and-test.md §5 "AdGuard parity" and "Bundles" rows.
    let cases: &[(&[&str], &str, &str)] = &[
        (
            &["||d.example^", "|d.example^$important", "@@||d.example^"],
            "d.example",
            "block",
        ),
        (
            &["||d.example^", "|d.example^$important", "@@||d.example^"],
            "sub.d.example",
            "allow",
        ),
        (
            &["||d.example^$important", "|d.example^", "@@||d.example^"],
            "d.example",
            "block",
        ),
        (
            &["||d.example^$important", "|d.example^", "@@||d.example^"],
            "sub.d.example",
            "block",
        ),
        (&["192.0.2.10 d.example", "@@||d.example^"], "d.example", "allow"),
        (&["||d.example^", "||sub.d.example^"], "sub.d.example", "block"),
        (&["||sub.d.example^"], "sub.d.example", "block"),
        (
            &[
                "||d.example^",
                "@@|d.example^",
                "||sub.d.example^",
                "@@|sub.d.example^",
            ],
            "sub.d.example",
            "allow",
        ),
    ];
    for (rules, name, want) in cases {
        let rules: Vec<String> = rules.iter().map(|s| s.to_string()).collect();
        for tiering in [Tiering::AllHot, Tiering::Mixed, Tiering::AllCold] {
            let l = compile_and_load(BundlePurpose::Block, &parse_rules(&rules), 0, tiering);
            let got = decision(&compiled_outcome(&l, &Query::name(name)));
            assert_eq!(&got, want, "{rules:?} {name} {tiering:?}");
        }
    }
}

/// An IP-literal `$dnsrewrite` rule matches an address both by its reversed name key and by its
/// IP run. The compiled matcher must take it once, as the reference does: a second copy moves
/// urlfilter's exception cursor past a later `@@…$dnsrewrite`, so a cancelled rewrite answers and
/// a blocked answer address escapes its block.
#[test]
fn ip_literal_rewrite_counts_once() {
    let rules: Vec<String> = [
        "||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
        "/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4",
        "@@/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4",
        "||192.0.2.1^",
        "@@||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let q = Query::ip("192.0.2.1".parse().unwrap());
    let reference = reference(BundlePurpose::Block, parse_rules(&rules));
    assert_eq!(decision(&reference_outcome(&reference, &q)), "block");
    for tiering in [Tiering::AllHot, Tiering::Mixed, Tiering::AllCold] {
        let l = compile_and_load(BundlePurpose::Block, &parse_rules(&rules), 0, tiering);
        assert_eq!(decision(&compiled_outcome(&l, &q)), "block", "{tiering:?}");
    }
}

/// Answer-address queries for the IP-literal rewrite cases below.
fn rewrite_ip_queries() -> Vec<Query> {
    let mut out = Vec::new();
    for ip in [
        "192.0.2.1",
        "::ffff:192.0.2.1",
        "192.0.2.2",
        "2001:db8::1",
        "2001:db8::2",
    ] {
        let q = Query::ip(ip.parse().unwrap());
        let mut aaaa = q.clone();
        aaaa.qtype = 28;
        let mut client = q.clone();
        client.client_ip = Some("192.168.1.7".parse().unwrap());
        out.extend([q, aaaa, client]);
    }
    out
}

/// Distinct source rules stay distinct while one rule's two copies count once: `|` beside `||`
/// (equal flags at an address), one line listed twice (as two feeds would), and one address with
/// different modifiers.
#[test]
fn ip_literal_rewrite_variants() {
    let cases: &[(&str, &[&str])] = &[
        (
            "| and ||",
            &[
                "|192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
                "||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
                "/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4",
                "@@/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4",
                "||192.0.2.1^",
                "@@||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
            ],
        ),
        (
            "| and || cancelled by |",
            &[
                "||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
                "|192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
                "@@|192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
                "||192.0.2.1^",
            ],
        ),
        (
            "one line twice",
            &[
                "||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
                "/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4",
                "||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
                "@@/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4",
                "||192.0.2.1^",
                "@@||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
            ],
        ),
        (
            "exception twice",
            &[
                "||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
                "@@||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
                "||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.2",
                "@@||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
                "||192.0.2.1^",
            ],
        ),
        (
            "modifiers",
            &[
                "||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
                "||192.0.2.1^$important,dnsrewrite=NOERROR;A;198.51.100.1",
                "||192.0.2.1^$dnstype=A,dnsrewrite=NOERROR;A;198.51.100.1",
                "||192.0.2.1^$client=192.168.1.0/24,dnsrewrite=NOERROR;A;198.51.100.1",
                "/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4",
                "@@/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4",
                "||192.0.2.1^",
                "@@||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
            ],
        ),
        (
            "IPv6",
            &[
                "||2001:db8::1^$dnsrewrite=NOERROR;AAAA;2001:db8::99",
                "/2001:db8::1/$dnsrewrite=NOERROR;AAAA;2001:db8::98",
                "@@/2001:db8::1/$dnsrewrite=NOERROR;AAAA;2001:db8::98",
                "||2001:db8::1^",
                "@@||2001:db8::1^$dnsrewrite=NOERROR;AAAA;2001:db8::99",
            ],
        ),
    ];
    let queries = rewrite_ip_queries();
    let mut failures = Vec::new();
    for (title, rules) in cases {
        let rules: Vec<String> = rules.iter().map(|s| s.to_string()).collect();
        for purpose in [BundlePurpose::Block, BundlePurpose::LookupScope] {
            check_case(title, purpose, &rules, &queries, &mut failures);
        }
    }
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// IP-literal and IP-text rewrites, their exceptions and blocks, all at one address, so most sets
/// hold several rewrites an address matches twice.
const IP_REWRITES: &[&str] = &[
    "||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
    "|192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
    "||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.2",
    "||192.0.2.1^$important,dnsrewrite=NOERROR;A;198.51.100.3",
    "||192.0.2.1^$dnstype=A,dnsrewrite=NOERROR;A;198.51.100.5",
    "||192.0.2.1^$client=192.168.1.0/24,dnsrewrite=NOERROR;A;198.51.100.6",
    "||192.0.2.1^$dnsrewrite=NXDOMAIN;;",
    "/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4",
    "*192.0.2*$dnsrewrite=NOERROR;A;198.51.100.7",
    "@@/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4",
    "@@||192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.1",
    "@@|192.0.2.1^$dnsrewrite=NOERROR;A;198.51.100.2",
    "@@||192.0.2.1^$important,dnsrewrite=NOERROR;A;198.51.100.3",
    "@@||192.0.2.1^$dnsrewrite",
    "||192.0.2.1^",
    "@@||192.0.2.1^",
    "||2001:db8::1^$dnsrewrite=NOERROR;AAAA;2001:db8::99",
    "@@||2001:db8::1^$dnsrewrite=NOERROR;AAAA;2001:db8::99",
    "||2001:db8::1^",
];

#[test]
fn parity_randomized_ip_rewrites() {
    let mut rng = Rng(0x5eed_2026_1474);
    let queries = rewrite_ip_queries();
    let mut failures = Vec::new();
    for i in 0..400 {
        // Picked with repeats, so one line can stand twice as two feeds would list it.
        let n = 2 + rng.below(7);
        let rules: Vec<String> = (0..n).map(|_| rng.pick(IP_REWRITES).to_string()).collect();
        let purpose = if i % 10 == 9 {
            BundlePurpose::LookupScope
        } else {
            BundlePurpose::Block
        };
        check_case(&format!("ip {i}"), purpose, &rules, &queries, &mut failures);
        if failures.len() > 40 {
            break;
        }
    }
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures.join("\n")
    );
    let c = take_coverage();
    for k in ["block", "rewrite"] {
        assert!(c.kind(k) > 50, "too few {k} decisions: {c:?}");
    }
}

/// Which address patterns can keep an address from being blocked is told by their class: the edge
/// blocks at once where the bundle has none that can.
#[test]
fn address_patterns_are_classed_by_what_they_decide() {
    use picket_bundle::head::IpPatternClass as C;
    for (line, class) in [
        ("/^192\\.0\\.2\\.[0-9]+$/", C::Block),
        ("/^192\\.0\\.2\\.[0-9]+$/$important", C::Important),
        ("@@/^192\\.0\\.2\\.[0-9]+$/", C::Allow),
        ("@@/^192\\.0\\.2\\.[0-9]+$/$important", C::ImportantAllow),
        ("/^192\\.0\\.2\\.[0-9]+$/$dnsrewrite=NXDOMAIN;;", C::Rewrite),
    ] {
        let rules = parse_rules(&[line.to_string()]);
        let l = compile_and_load(BundlePurpose::Block, &rules, 1000, Tiering::AllHot);
        assert_eq!(l.built.head.ip_pattern_classes, vec![class], "{line}");
    }
}
