//! Allocation budgets, with this file as their source of truth: on the baseline query fixtures,
//! a cache hit and a block reply, query decoding included, make at most 2 heap allocation
//! operations, and serving after decoding makes none. Other query shapes and the upstream-answer
//! pipeline have the committed per-fixture budgets in the tables below; a change that needs more
//! changes the table in the same commit, reviewed like code.
//!
//! **Metric:** allocation operations, allocations plus reallocations (a buffer that grows counts
//! each time it moves), as `picket-edge`'s `alloc` and `picket-bundle`'s `alloc` count. Counted
//! with a counting global allocator, which counts every thread: the usual test harness's main
//! thread allocates now and then while a test runs, so this file has its own `main` and one thread.
//!
//! The same measurement checks the weight the cache counts for each recorded answer against the
//! heap bytes its value really holds.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

use std::hint::black_box;
use std::time::{Instant, SystemTime};

use picket_api::edge_config::{BlockResponse, TtlClamp};
use picket_wire::answer::{AnswerLimits, SentQuery, check_answer};
use picket_wire::cache::{CacheValue, ServeParams, serve_hit};
use picket_wire::ede::EdeOption;
use picket_wire::query::check_query;
use picket_wire::reply::{Transport, write_block};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<std::alloc::System> = &INSTRUMENTED_SYSTEM;

/// The baseline query fixtures: at most 2 allocation operations for decode + serve or decode +
/// block.
const BASELINE: &[&str] = &["a-no-opt", "a-opt", "aaaa-opt-do", "https-opt-padded"];
const BASELINE_MAX: usize = 2;

/// Committed budgets for decoding the other query shapes.
const QUERY_BUDGETS: &[(&str, usize)] = &[
    ("a-opt-cookie", 0),
    // A 40-byte name is over hickory's 32 inline label bytes: its label buffer spills, then grows.
    ("a-long-name", 2),
    ("ptr-private", 0),
];

/// Committed budgets for checking, scrubbing and encoding each recorded upstream answer and
/// building its cache value (both copies, TTL offsets, facts).
const ANSWER_BUDGETS: &[(&str, usize)] = &[
    ("plain-a", 18),
    ("cname-chain", 37),
    ("signed-nsec3-nxdomain", 147),
    ("nxdomain-soa", 28),
    ("https-hints", 35),
    // The DO=0 copy keeps the DNAME (RFC 6672 §3.1, issue #192): its owner and data are cloned.
    ("dname", 94),
    ("dot-padded-a", 35),
    ("nodata-signed", 74),
];

fn fixtures_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/wire")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn queries() -> Vec<(String, Vec<u8>)> {
    std::fs::read_to_string(fixtures_dir().join("queries.txt"))
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (n, h) = l.split_once(' ').unwrap();
            (n.to_string(), hex(h.trim()))
        })
        .collect()
}

fn recorded(name: &str) -> (Vec<u8>, Vec<u8>) {
    let text = std::fs::read_to_string(fixtures_dir().join(format!("{name}.txt"))).unwrap();
    let get = |p: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(p))
            .map(|h| hex(h.trim()))
            .unwrap()
    };
    (get("query "), get("answer "))
}

/// An upstream answer to `query` with one record of its type (A, AAAA or a ServiceMode HTTPS).
fn answer_for(query: &[u8], id: u16) -> Vec<u8> {
    let q = check_query(query).unwrap();
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 1]);
    m.extend_from_slice(q.qname().wire());
    m.extend_from_slice(&q.qtype.to_be_bytes());
    m.extend_from_slice(&q.qclass.to_be_bytes());
    m.extend_from_slice(&[0xC0, 0x0C]);
    m.extend_from_slice(&q.qtype.to_be_bytes());
    m.extend_from_slice(&[0, 1, 0, 0, 1, 0x2C]);
    let rdata: Vec<u8> = match q.qtype {
        1 => vec![192, 0, 2, 1],
        28 => vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        _ => vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2'],
    };
    m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    m.extend_from_slice(&rdata);
    m.extend_from_slice(&[0, 0, 0x29, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0]);
    m
}

fn value_for(query: &[u8]) -> CacheValue {
    let q = check_query(query).unwrap();
    let answer = answer_for(query, 0x4444);
    let sent = SentQuery {
        id: 0x4444,
        qname: q.qname().as_name(),
        qtype: q.qtype,
        qclass: q.qclass,
    };
    let a = check_answer(&answer, &sent, &AnswerLimits::default()).unwrap();
    CacheValue::new(a, SystemTime::now(), Instant::now())
}

/// What `f` returns, the allocation operations it made, and the heap bytes its result holds.
fn measure<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    let region = Region::new(GLOBAL);
    let result = black_box(f());
    let s = region.change();
    (
        result,
        s.allocations + s.reallocations,
        s.bytes_allocated - s.bytes_deallocated,
    )
}

fn count<R>(f: impl FnOnce() -> R) -> usize {
    measure(f).1
}

/// Answers `cargo nextest`, which first asks for the names of the tests, then runs each by name.
fn main() {
    let has = |arg: &str| std::env::args().any(|a| a == arg);
    if !has("--list") {
        allocation_budgets();
    } else if !has("--ignored") {
        println!("allocation_budgets: test");
    }
}

fn allocation_budgets() {
    let queries = queries();
    let mut out = vec![0u8; 65_535];
    let block = BlockResponse::default();
    let clamp = TtlClamp::default();
    let mut report = Vec::new();
    let mut failures: Vec<String> = Vec::new();

    for (name, msg) in &queries {
        if BASELINE.contains(&name.as_str()) {
            let value = value_for(msg);
            let p = ServeParams {
                age_s: 5,
                clamp,
                stale: None,
            };
            // Serving after decoding: none.
            let q = check_query(msg).unwrap();
            let serve = count(|| {
                serve_hit(
                    &mut out,
                    &q.reply_to(Transport::Udp, picket_wire::EDGE_UDP_PAYLOAD),
                    &value,
                    &p,
                )
                .unwrap()
            });
            assert_eq!(serve, 0, "{name}: serving a hit allocated");
            // Over DoT/DoH, where a padded query's reply is padded (RFC 7830 §4): none either.
            let padded = count(|| {
                serve_hit(
                    &mut out,
                    &q.reply_to(Transport::Encrypted, picket_wire::EDGE_UDP_PAYLOAD),
                    &value,
                    &p,
                )
                .unwrap()
            });
            assert_eq!(padded, 0, "{name}: serving a hit over DoT/DoH allocated");
            let blk = count(|| {
                let ede = EdeOption::blocked_by_bundle("block-common", "c02f7a9e1b4d6e83", "k3j9q2");
                write_block(
                    &mut out,
                    &q.reply_to(Transport::Udp, picket_wire::EDGE_UDP_PAYLOAD),
                    &block,
                    ede,
                )
                .unwrap()
            });
            assert_eq!(blk, 0, "{name}: writing a block reply allocated");
            let blk = count(|| {
                let ede = EdeOption::blocked_by_bundle("block-common", "c02f7a9e1b4d6e83", "k3j9q2");
                write_block(
                    &mut out,
                    &q.reply_to(Transport::Encrypted, picket_wire::EDGE_UDP_PAYLOAD),
                    &block,
                    ede,
                )
                .unwrap()
            });
            assert_eq!(blk, 0, "{name}: writing a block reply over DoT/DoH allocated");
            // Decode + serve, decode + block.
            let hit = count(|| {
                let q = check_query(black_box(msg)).unwrap();
                serve_hit(
                    &mut out,
                    &q.reply_to(Transport::Udp, picket_wire::EDGE_UDP_PAYLOAD),
                    &value,
                    &p,
                )
                .unwrap()
            });
            let blocked = count(|| {
                let q = check_query(black_box(msg)).unwrap();
                let ede = EdeOption::blocked_by_bundle("block-common", "c02f7a9e1b4d6e83", "k3j9q2");
                write_block(
                    &mut out,
                    &q.reply_to(Transport::Udp, picket_wire::EDGE_UDP_PAYLOAD),
                    &block,
                    ede,
                )
                .unwrap()
            });
            report.push(format!("{name}: hit {hit}, block {blocked}"));
            assert!(hit <= BASELINE_MAX, "{name}: cache hit made {hit} allocations");
            assert!(
                blocked <= BASELINE_MAX,
                "{name}: block reply made {blocked} allocations"
            );
        } else {
            let budget = QUERY_BUDGETS
                .iter()
                .find(|(n, _)| n == name)
                .unwrap_or_else(|| panic!("no committed budget for query fixture {name}"))
                .1;
            let n = count(|| check_query(black_box(msg)).unwrap());
            report.push(format!("{name}: decode {n} (budget {budget})"));
            failures.extend(
                (n > budget).then(|| format!("{name}: decode made {n} allocations, budget {budget}")),
            );
        }
    }

    // A header claiming 65,535 questions, or an answer claiming 65 records in a section, is
    // refused from the header alone: nothing is decoded, nothing allocated.
    let mut many = vec![0xAB, 0xCD, 0x01, 0x00, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0];
    many.extend_from_slice(&[0xC0; 64]);
    let n = count(|| check_query(black_box(&many)).unwrap_err());
    assert_eq!(n, 0, "65,535-question header");
    // A query of 61 KB with seven records whose type bitmaps each name all 65,536 types: checked
    // before the first limit, so its cost must not grow with what the bitmaps name.
    let bitmap: Vec<u8> = (0..=255u8)
        .flat_map(|window| [&[window, 32][..], &[0xFF; 32]].concat())
        .collect();
    for (what, rtype, head) in [
        ("NSEC", 47u8, &b"\x01z\x00"[..]),
        ("NSEC3", 50, &[1, 0, 0, 0, 0, 1, 7]),
        ("CSYNC", 62, &[0, 0, 0, 1, 0, 3]),
    ] {
        let mut full = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 7];
        full.extend_from_slice(b"\x07example\x03com\0\0\x01\0\x01");
        for _ in 0..7 {
            full.extend_from_slice(&[0xC0, 0x0C, 0, rtype, 0, 1, 0, 0, 0, 60]);
            full.extend_from_slice(&u16::try_from(head.len() + bitmap.len()).unwrap().to_be_bytes());
            full.extend_from_slice(head);
            full.extend_from_slice(&bitmap);
        }
        let n = count(|| check_query(black_box(&full)).unwrap());
        report.push(format!("7 full {what} bitmaps: decode {n}"));
        assert!(n <= 7 * 4, "7 full {what} bitmaps: {n} allocations");
    }
    let mut answer = vec![0xAB, 0xCD, 0x81, 0x80, 0, 1, 0x04, 0x01, 0, 0, 0, 0];
    answer.extend_from_slice(&[0xC0; 64]);
    let name = picket_wire::name::QName::from_text("example.com").unwrap();
    let sent = SentQuery {
        id: 0xABCD,
        qname: name.as_name(),
        qtype: 1,
        qclass: 1,
    };
    let n = count(|| check_answer(black_box(&answer), &sent, &AnswerLimits::default()).unwrap_err());
    assert_eq!(n, 0, "1,025-record answer header");

    for (name, budget) in ANSWER_BUDGETS {
        let (query, answer) = recorded(name);
        let q = check_query(&query).unwrap();
        let sent = SentQuery {
            id: q.id,
            qname: q.qname().as_name(),
            qtype: q.qtype,
            qclass: q.qclass,
        };
        let (value, n, held) = measure(|| {
            let a = check_answer(black_box(&answer), &sent, &AnswerLimits::default()).unwrap();
            CacheValue::new(a, SystemTime::UNIX_EPOCH, Instant::now())
        });
        // The cache's size limit holds only if an entry's weight is all the memory it takes.
        assert_eq!(value.weight(), size_of::<CacheValue>() + held, "{name}: weight");
        report.push(format!("{name}: answer pipeline {n} (budget {budget})"));
        failures.extend(
            (n > *budget).then(|| format!("{name}: answer pipeline made {n} allocations, budget {budget}")),
        );
    }
    // The lists no recorded answer has: a target name and an EDE.
    let mut answer = vec![0xAB, 0xCD, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 1];
    answer.extend_from_slice(b"\x07example\x03com\0\0\x41\0\x01");
    // HTTPS 1 pool.example.
    answer.extend_from_slice(b"\xC0\x0C\0\x41\0\x01\0\0\x01\x2C\0\x10\0\x01\x04pool\x07example\0");
    // OPT with EDE 0 "abc".
    answer.extend_from_slice(b"\0\0\x29\x04\xD0\0\0\0\0\0\x09\0\x0F\0\x05\0\0abc");
    let sent = SentQuery { qtype: 65, ..sent };
    let (value, _, held) = measure(|| {
        let a = check_answer(&answer, &sent, &AnswerLimits::default()).unwrap();
        CacheValue::new(a, SystemTime::UNIX_EPOCH, Instant::now())
    });
    assert_eq!((value.facts().targets.len(), value.facts().ede.len()), (1, 1));
    assert_eq!(
        value.weight(),
        size_of::<CacheValue>() + held,
        "target and EDE: weight"
    );
    println!("{}", report.join("\n"));
    assert!(failures.is_empty(), "over budget:\n{}", failures.join("\n"));
}
