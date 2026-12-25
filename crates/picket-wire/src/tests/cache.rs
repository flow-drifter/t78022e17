//! Cache values and hit serving (edge.md §8), the DO=0 copy (§7 step 4) and core's rebuild
//! (core.md §6).

use std::net::Ipv4Addr;
use std::time::{Instant, SystemTime};

use hickory_proto::rr::{RData, RecordType};
use picket_api::edge_config::TtlClamp;

use super::decode;
use crate::answer::{AnswerLimits, check_answer};
use crate::cache::{CacheValue, ServeParams, StaleServe, rebuild_reply, serve_hit, write_cname_rewrite};
use crate::name::QName;
use crate::query::{Query, check_query};
use crate::reply::{ReplyTo, Transport};
use crate::testutil::{Msg, Sent, a, fixture, n, nsec, ptr, rrsig, sent_for};
use crate::types::{edns_code, rtype};
use crate::wire::WriteError;
use picket_api::logs::Proto;

const ID: u16 = 0x7777;
const WIDE: TtlClamp = TtlClamp {
    min: 0,
    max: u32::MAX,
};

/// The whole encoded message of the copy a client with or without DO gets.
pub(crate) fn copy_message(v: &CacheValue, do_bit: bool) -> Vec<u8> {
    v.copy_message(do_bit).to_vec()
}

fn value(m: &Msg, name: &str, qtype: u16) -> CacheValue {
    let s = sent_for(ID, name, qtype);
    let a = check_answer(&m.build(), &s.sent(), &AnswerLimits::default()).unwrap();
    CacheValue::new(a, SystemTime::now(), Instant::now())
}

fn client(name: &str, qtype: u16, opt: Option<bool>) -> Query {
    let mut m = Msg::query(0x0B0B, name, qtype);
    if let Some(do_bit) = opt {
        m.opt(1232, 0, 0, do_bit, &[]);
    }
    check_query(&m.build()).unwrap()
}

fn params(age_s: u32, clamp: TtlClamp) -> ServeParams<'static> {
    ServeParams {
        age_s,
        clamp,
        stale: None,
    }
}

#[test]
fn serve_ages_and_clamps_ttls() {
    let mut m = Msg::response(ID, "www.example.com", rtype::A, 0);
    m.rr(1, &ptr(12), rtype::CNAME, 600, &n("cdn.example.net"));
    m.rr(1, &n("cdn.example.net"), rtype::A, 100, &a("192.0.2.1"));
    let v = value(&m, "www.example.com", rtype::A);
    let q = client("WWW.example.com", rtype::A, Some(false));
    let mut buf = [0u8; 1232];

    let r = serve_hit(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        &v,
        &params(30, WIDE),
    )
    .unwrap();
    let d = decode(&buf[..r.len]);
    assert_eq!(d.metadata.id, 0x0B0B);
    assert_eq!(d.answers.iter().map(|r| r.ttl).collect::<Vec<_>>(), vec![570, 70]);
    // The client's question bytes, case and all; owners point at them.
    assert_eq!(&buf[12..12 + q.question().len()], q.question());
    assert_eq!(d.answers[0].name.to_ascii(), "WWW.example.com.");
    assert!(d.edns.is_some());
    assert!(!d.authentic_data);

    // Age past a TTL: 0, then the profile clamp.
    let r = serve_hit(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        &v,
        &params(150, WIDE),
    )
    .unwrap();
    assert_eq!(
        decode(&buf[..r.len])
            .answers
            .iter()
            .map(|r| r.ttl)
            .collect::<Vec<_>>(),
        vec![450, 0]
    );
    let clamp = TtlClamp { min: 5, max: 300 };
    let r = serve_hit(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        &v,
        &params(150, clamp),
    )
    .unwrap();
    assert_eq!(
        decode(&buf[..r.len])
            .answers
            .iter()
            .map(|r| r.ttl)
            .collect::<Vec<_>>(),
        vec![300, 5]
    );

    // No OPT in the query: none in the reply.
    let q = client("www.example.com", rtype::A, None);
    let r = serve_hit(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        &v,
        &params(0, WIDE),
    )
    .unwrap();
    assert!(decode(&buf[..r.len]).edns.is_none());
}

#[test]
fn stale_variant() {
    let mut m = Msg::response(ID, "www.example.com", rtype::A, 0);
    m.rr(1, &ptr(12), rtype::A, 100, &a("192.0.2.1"));
    let v = value(&m, "www.example.com", rtype::A);
    let q = client("www.example.com", rtype::A, Some(false));
    let mut buf = [0u8; 1232];
    let p = ServeParams {
        age_s: 5000,
        clamp: WIDE,
        stale: Some(StaleServe {
            ttl: 30,
            cause: "optimistic",
        }),
    };
    let r = serve_hit(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        &v,
        &p,
    )
    .unwrap();
    let d = decode(&buf[..r.len]);
    assert_eq!(d.answers[0].ttl, 30);
    let opts = &d.edns.as_ref().unwrap().options().options;
    let (code, opt) = &opts[0];
    assert_eq!(u16::from(*code), edns_code::EDE);
    let bytes: Vec<u8> = opt.try_into().unwrap();
    assert_eq!(&bytes, b"\x00\x03cause=optimistic");
}

/// build-and-test.md §5 "Edge pipeline": DO=1 to upstream groups, with DNSSEC records stripped
/// for DO=0 clients and kept for DO=1 clients.
#[test]
fn signed_answer_by_client_do() {
    let mut m = Msg::response(ID, "www.example.com", rtype::A, 0);
    m.rr(1, &ptr(12), rtype::A, 300, &a("192.0.2.1"));
    m.rr(
        1,
        &ptr(12),
        rtype::RRSIG,
        300,
        &rrsig(rtype::A, 3, 300, "example.com"),
    );
    m.opt(1232, 0, 0, true, &[]);
    let v = value(&m, "www.example.com", rtype::A);
    assert!(v.has_stripped_copy());
    let mut buf = [0u8; 1232];
    for (do_bit, expect) in [(Some(true), 2usize), (Some(false), 1), (None, 1)] {
        let q = client("www.example.com", rtype::A, do_bit);
        let r = serve_hit(
            &mut buf,
            &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
            &v,
            &params(0, WIDE),
        )
        .unwrap();
        let d = decode(&buf[..r.len]);
        assert_eq!(d.answers.len(), expect, "client DO {do_bit:?}");
        if let Some(e) = &d.edns {
            assert_eq!(e.flags().dnssec_ok, do_bit == Some(true));
        }
        super::differential::assert_domain_accepts(&buf[..r.len]);
    }
}

/// build-and-test.md §5 "Edge pipeline": a DO=0 query for type RRSIG or NSEC.
#[test]
fn do0_query_for_rrsig_or_nsec() {
    let mut m = Msg::response(ID, "example.com", rtype::NSEC, 0);
    m.rr(
        1,
        &ptr(12),
        rtype::NSEC,
        300,
        &nsec("a.example.com", &[rtype::A, rtype::NSEC]),
    );
    m.rr(
        1,
        &ptr(12),
        rtype::RRSIG,
        300,
        &rrsig(rtype::NSEC, 2, 300, "example.com"),
    );
    let v = value(&m, "example.com", rtype::NSEC);
    let q = client("example.com", rtype::NSEC, Some(false));
    let mut buf = [0u8; 1232];
    let r = serve_hit(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        &v,
        &params(0, WIDE),
    )
    .unwrap();
    let d = decode(&buf[..r.len]);
    assert_eq!(d.answers.len(), 1);
    assert_eq!(d.answers[0].record_type(), RecordType::NSEC);

    let mut m = Msg::response(ID, "example.com", rtype::RRSIG, 0);
    m.rr(
        1,
        &ptr(12),
        rtype::RRSIG,
        300,
        &rrsig(rtype::SOA, 2, 300, "example.com"),
    );
    m.rr(
        1,
        &ptr(12),
        rtype::RRSIG,
        300,
        &rrsig(rtype::NS, 2, 300, "example.com"),
    );
    let v = value(&m, "example.com", rtype::RRSIG);
    assert!(!v.has_stripped_copy());
    let q = client("example.com", rtype::RRSIG, None);
    let r = serve_hit(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        &v,
        &params(0, WIDE),
    )
    .unwrap();
    assert_eq!(decode(&buf[..r.len]).answers.len(), 2);
}

/// build-and-test.md §5 "Edge pipeline": a DO=0 variant where stripping removes a record ahead
/// of a kept compression target. The full copy's CNAME target compresses into the RRSIG's
/// signer name; the DO=0 copy is encoded on its own, so it never points into a removed record.
#[test]
fn do0_copy_encoded_separately() {
    let mut m = Msg::response(ID, "www.example.com", rtype::A, 0);
    m.rr(
        1,
        &ptr(12),
        rtype::RRSIG,
        300,
        &rrsig(rtype::CNAME, 3, 300, "sig.example.net"),
    );
    m.rr(1, &ptr(12), rtype::CNAME, 300, &n("sig.example.net"));
    m.rr(1, &n("sig.example.net"), rtype::A, 300, &a("192.0.2.1"));
    m.opt(1232, 0, 0, true, &[]);
    let v = value(&m, "www.example.com", rtype::A);
    let full = copy_message(&v, true);
    let stripped = copy_message(&v, false);
    // In the full copy the CNAME data is a 2-byte pointer into the RRSIG's signer name.
    let fd = decode(&full);
    assert_eq!(fd.answers.len(), 3);
    let signer_at = full
        .windows(17)
        .position(|w| w == &n("sig.example.net")[..])
        .unwrap();
    let pointer = (0xC000u16 | signer_at as u16).to_be_bytes();
    assert!(
        full.windows(2).any(|w| w == pointer),
        "the CNAME compresses into the RRSIG"
    );
    // The DO=0 copy: no RRSIG, and every name decodes.
    let sd = decode(&stripped);
    assert_eq!(sd.answers.len(), 2);
    let RData::CNAME(c) = &sd.answers[0].data else {
        panic!()
    };
    assert_eq!(c.0.to_ascii(), "sig.example.net.");
    assert_eq!(sd.answers[1].name.to_ascii(), "sig.example.net.");
    super::differential::assert_domain_accepts(&stripped);
    // Served to a DO=0 client.
    let q = client("www.example.com", rtype::A, Some(false));
    let mut buf = [0u8; 1232];
    let r = serve_hit(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        &v,
        &params(10, WIDE),
    )
    .unwrap();
    let d = decode(&buf[..r.len]);
    assert_eq!(d.answers.len(), 2);
    super::differential::assert_domain_accepts(&buf[..r.len]);
}

/// build-and-test.md §5 "Edge pipeline": an upstream answer whose pointer aims at a TTL, served
/// from cache after the TTL changes. The upstream's CNAME target and the A record's owner point
/// at the CNAME record's own TTL bytes, which spell "b" + a pointer to "example".
#[test]
fn upstream_pointer_into_ttl() {
    let mut m = Msg::response(ID, "a.example", rtype::A, 0);
    // Question at 12: \x01a (12..14) \x07example\x00 (14..23), type/class to 27.
    let rr1 = m.here();
    let ttl_at = rr1 + 2 + 4; // owner pointer (2), type (2), class (2)
    let ttl = u32::from_be_bytes([0x01, b'b', 0xC0, 14]); // "b" + pointer to "example"
    m.rr(1, &ptr(12), rtype::CNAME, ttl, &ptr(ttl_at));
    m.rr(1, &ptr(ttl_at), rtype::A, 300, &a("192.0.2.77"));
    let msg = m.build();
    let s = sent_for(ID, "a.example", rtype::A);
    let up = check_answer(&msg, &s.sent(), &AnswerLimits::default()).unwrap();
    assert_eq!(up.facts.chain[0].log_text(), "b.example");
    let v = CacheValue::new(up, SystemTime::now(), Instant::now());
    // hickory's encoding points only at names it wrote: TTLs change, names don't.
    let q = client("a.example", rtype::A, Some(false));
    let mut buf = [0u8; 1232];
    for age in [0u32, 1, 255, 70_000] {
        let r = serve_hit(
            &mut buf,
            &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
            &v,
            &params(age, WIDE),
        )
        .unwrap();
        let d = decode(&buf[..r.len]);
        let RData::CNAME(c) = &d.answers[0].data else {
            panic!()
        };
        assert_eq!(c.0.to_ascii(), "b.example.");
        assert_eq!(d.answers[1].name.to_ascii(), "b.example.");
        assert_eq!(d.answers[0].ttl, ttl - age);
        assert_eq!(d.answers[1].ttl, 300u32.saturating_sub(age));
        super::differential::assert_domain_accepts(&buf[..r.len]);
    }
}

#[test]
fn tc_when_over_limit_and_core_rebuild_agrees() {
    let mut m = Msg::response(ID, "many.example", rtype::A, 0);
    for i in 0..40u8 {
        m.rr(1, &ptr(12), rtype::A, 300, &a(&format!("192.0.2.{i}")));
    }
    let v = value(&m, "many.example", rtype::A);
    let mut edge = vec![0u8; 65_535];
    let mut core = vec![0u8; 65_535];
    for opt in [None, Some(false), Some(true)] {
        let q = client("many.example", rtype::A, opt);
        for limit in [512usize, 600, 700, 1232, 65_535] {
            let to = ReplyTo {
                limit,
                ..q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD)
            };
            let e = serve_hit(&mut edge, &to, &v, &params(7, WIDE)).unwrap();
            // Core rebuilds with the edge's limit and checks the logged `tc`.
            let c = rebuild_reply(&mut core, &to, &v, &params(7, WIDE), e.tc).unwrap();
            assert_eq!(e, c, "opt {opt:?} limit {limit}");
            assert_eq!(&edge[..e.len], &core[..c.len]);
            assert_eq!(
                rebuild_reply(&mut core, &to, &v, &params(7, WIDE), !e.tc),
                Err(WriteError::TcMismatch)
            );
            let d = decode(&edge[..e.len]);
            if e.tc {
                assert!(d.truncation);
                assert!(d.answers.is_empty());
                assert_eq!(
                    e.len,
                    12 + q.question().len() + if opt.is_some() { 11 } else { 0 }
                );
            } else {
                assert!(e.len <= limit);
                assert_eq!(d.answers.len(), 40);
            }
        }
    }
    // 40 A records (16 bytes each with a pointer) don't fit 512 but fit 700.
    let q = client("many.example", rtype::A, Some(false));
    let to = ReplyTo {
        limit: 512,
        ..q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD)
    };
    assert!(serve_hit(&mut edge, &to, &v, &params(0, WIDE)).unwrap().tc);
    let to = ReplyTo {
        limit: 700,
        ..q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD)
    };
    assert!(!serve_hit(&mut edge, &to, &v, &params(0, WIDE)).unwrap().tc);
}

#[test]
fn question_length_must_match() {
    let mut m = Msg::response(ID, "www.example.com", rtype::A, 0);
    m.rr(1, &ptr(12), rtype::A, 100, &a("192.0.2.1"));
    let v = value(&m, "www.example.com", rtype::A);
    let q = client("www.example.org.x", rtype::A, None);
    let mut buf = [0u8; 512];
    assert_eq!(
        serve_hit(
            &mut buf,
            &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
            &v,
            &params(0, WIDE)
        ),
        Err(WriteError::QuestionLength)
    );
}

#[test]
fn value_accessors() {
    let mut m = Msg::response(ID, "www.example.com", rtype::A, 0);
    m.rr(1, &ptr(12), rtype::A, 100, &a("192.0.2.1"));
    let now = Instant::now();
    let s = sent_for(ID, "www.example.com", rtype::A);
    let up = check_answer(&m.build(), &s.sent(), &AnswerLimits::default()).unwrap();
    let wire = up.wire().to_vec();
    let v = CacheValue::new(up, SystemTime::UNIX_EPOCH, now);
    assert_eq!(v.ttl(), Some(100));
    assert!(v.is_cacheable());
    assert!(!v.is_negative());
    assert_eq!(v.wire(), &wire[..]);
    assert_eq!(v.answer_id, None);
    assert_eq!(v.age_s(now + std::time::Duration::from_millis(2500)), 2);
    assert_eq!(v.received_at(), SystemTime::UNIX_EPOCH);
}

/// Core rebuilds from the logged wire: the scrub is idempotent, so the value equals the edge's.
#[test]
fn from_logged_wire_matches_edge() {
    for name in crate::testutil::RECORDED {
        let f = fixture(name);
        let sent = Sent::of(&f.query);
        let up = check_answer(&f.answer, &sent.sent(), &AnswerLimits::default()).unwrap();
        let edge = CacheValue::new(up, SystemTime::now(), Instant::now());
        let core = CacheValue::from_logged_wire(edge.wire(), SystemTime::now(), Instant::now()).unwrap();
        assert_eq!(core.wire(), edge.wire(), "{name}");
        for do_bit in [false, true] {
            assert_eq!(core.blob(do_bit), edge.blob(do_bit), "{name} DO={do_bit}");
            assert_eq!(copy_message(&core, do_bit), copy_message(&edge, do_bit), "{name}");
        }
        assert_eq!(core.facts(), edge.facts(), "{name}");
        assert_eq!(core.has_stripped_copy(), edge.has_stripped_copy(), "{name}");
        // Serving both gives the same bytes.
        let q = check_query(&f.query).unwrap();
        let mut a1 = vec![0u8; 65_535];
        let mut a2 = vec![0u8; 65_535];
        for do_bit in [Some(false), Some(true), None] {
            let to = ReplyTo {
                client_opt: do_bit,
                ..q.reply_to(Transport::Stream, crate::EDGE_UDP_PAYLOAD)
            };
            let e = serve_hit(&mut a1, &to, &edge, &params(3, WIDE)).unwrap();
            let c = rebuild_reply(&mut a2, &to, &core, &params(3, WIDE), false).unwrap();
            assert_eq!(&a1[..e.len], &a2[..c.len], "{name}");
        }
    }
}

/// RFC 6672 §3.1 (issue #192): a DNAME substitution reaches clients with and without DO with its
/// DNAME and CNAME (synthesised at the DNAME's TTL where the upstream left it out), ages alike in
/// both, and core's rebuild from the logged wire gives the same bytes.
#[test]
fn dname_substitution_served_and_rebuilt_alike() {
    let mut m = Msg::response(ID, "www.old.example", rtype::A, 0);
    m.rr(1, &n("old.example"), rtype::DNAME, 600, &n("new.example"));
    m.rr(
        1,
        &n("old.example"),
        rtype::RRSIG,
        600,
        &rrsig(rtype::DNAME, 2, 600, "old.example"),
    );
    m.rr(1, &n("www.new.example"), rtype::A, 120, &a("192.0.2.7"));
    m.opt(1232, 0, 0, true, &[]);
    let edge = value(&m, "www.old.example", rtype::A);
    let core = CacheValue::from_logged_wire(edge.wire(), SystemTime::now(), Instant::now()).unwrap();
    assert_eq!(core.wire(), edge.wire());
    let mut e = vec![0u8; 4096];
    let mut c = vec![0u8; 4096];
    for opt in [None, Some(false), Some(true)] {
        let q = client("WWW.old.example", rtype::A, opt);
        let to = q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD);
        let er = serve_hit(&mut e, &to, &edge, &params(20, WIDE)).unwrap();
        let cr = rebuild_reply(&mut c, &to, &core, &params(20, WIDE), false).unwrap();
        assert_eq!(&e[..er.len], &c[..cr.len], "opt {opt:?}");
        let d = decode(&e[..er.len]);
        let got: Vec<(RecordType, u32)> = d
            .answers
            .iter()
            .filter(|r| r.record_type() != RecordType::RRSIG)
            .map(|r| (r.record_type(), r.ttl))
            .collect();
        assert_eq!(
            got,
            vec![
                (RecordType::from(rtype::DNAME), 580),
                (RecordType::CNAME, 580),
                (RecordType::A, 100)
            ],
            "opt {opt:?}"
        );
        let sigs = d
            .answers
            .iter()
            .filter(|r| r.record_type() == RecordType::RRSIG)
            .count();
        assert_eq!(sigs, usize::from(opt == Some(true)), "opt {opt:?}");
        super::differential::assert_domain_accepts(&e[..er.len]);
    }
}

/// Issue #173: a stale NXDOMAIN is served with EDE 19 (RFC 8914 §4.20), any other stale answer
/// with EDE 3, and core's rebuild agrees.
#[test]
fn stale_nxdomain_is_served_with_ede_19() {
    let mut m = Msg::response(ID, "gone.example.com", rtype::A, 3);
    m.rr(
        2,
        &n("example.com"),
        rtype::SOA,
        300,
        &crate::testutil::soa(&n("ns.example.com"), &n("h.example.com"), 1, 60),
    );
    let v = value(&m, "gone.example.com", rtype::A);
    let q = client("gone.example.com", rtype::A, Some(false));
    let to = q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD);
    let p = ServeParams {
        age_s: 5000,
        clamp: WIDE,
        stale: Some(StaleServe {
            ttl: 30,
            cause: "timeout",
        }),
    };
    let mut e = [0u8; 1232];
    let mut c = [0u8; 1232];
    let er = serve_hit(&mut e, &to, &v, &p).unwrap();
    let cr = rebuild_reply(&mut c, &to, &v, &p, false).unwrap();
    assert_eq!(&e[..er.len], &c[..cr.len]);
    let d = decode(&e[..er.len]);
    let ede: Vec<u16> = d
        .edns
        .as_ref()
        .unwrap()
        .options()
        .options
        .iter()
        .filter(|(code, _)| u16::from(*code) == edns_code::EDE)
        .map(|(_, o)| match o {
            hickory_proto::rr::rdata::opt::EdnsOption::Unknown(_, data) => {
                u16::from_be_bytes([data[0], data[1]])
            }
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(ede, vec![19]);
    assert_eq!(d.authorities[0].ttl, 30, "stale_ttl");
}

/// Issue #173 (RFC 8484 §5.1): a reply's freshness is its smallest record TTL as served, an
/// authority SOA counting at most its MINIMUM; a reply without records has none.
#[test]
fn freshness_follows_the_served_ttls() {
    use crate::reply::freshness;
    use crate::testutil::soa;
    // A negative answer: SOA TTL 300, MINIMUM 60 → 60, aging with the entry.
    let mut m = Msg::response(ID, "gone.example.com", rtype::A, 3);
    m.rr(
        2,
        &n("example.com"),
        rtype::SOA,
        300,
        &soa(&n("ns.example.com"), &n("h.example.com"), 1, 60),
    );
    let v = value(&m, "gone.example.com", rtype::A);
    let q = client("gone.example.com", rtype::A, Some(false));
    let to = q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD);
    let mut buf = [0u8; 1232];
    for (age, want) in [(0u32, 60u32), (15, 45), (90, 0)] {
        let r = serve_hit(&mut buf, &to, &v, &params(age, WIDE)).unwrap();
        assert_eq!(freshness(&buf[..r.len]), Some(want), "age {age}");
        assert_eq!(decode(&buf[..r.len]).authorities[0].ttl, want);
    }
    // Served stale at a `stale_ttl` above MINIMUM: MINIMUM still bounds it.
    let mut m = Msg::response(ID, "gone.example.com", rtype::A, 3);
    m.rr(
        2,
        &n("example.com"),
        rtype::SOA,
        300,
        &soa(&n("ns.example.com"), &n("h.example.com"), 1, 5),
    );
    let v = value(&m, "gone.example.com", rtype::A);
    let p = ServeParams {
        age_s: 0,
        clamp: WIDE,
        stale: Some(StaleServe {
            ttl: 30,
            cause: "stale",
        }),
    };
    let r = serve_hit(&mut buf, &to, &v, &p).unwrap();
    assert_eq!(freshness(&buf[..r.len]), Some(5));
    // A positive answer with a CNAME chain: the smallest TTL, clamped as served.
    let mut m = Msg::response(ID, "www.example.com", rtype::A, 0);
    m.rr(1, &ptr(12), rtype::CNAME, 600, &n("cdn.example.net"));
    m.rr(1, &n("cdn.example.net"), rtype::A, 100, &a("192.0.2.1"));
    let v = value(&m, "www.example.com", rtype::A);
    let q = client("www.example.com", rtype::A, Some(true));
    let to = q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD);
    let r = serve_hit(&mut buf, &to, &v, &params(30, WIDE)).unwrap();
    assert_eq!(freshness(&buf[..r.len]), Some(70));
    let r = serve_hit(&mut buf, &to, &v, &params(0, TtlClamp { min: 0, max: 50 })).unwrap();
    assert_eq!(freshness(&buf[..r.len]), Some(50));
    // An SOA in the answer section (a question for SOA) is data: its MINIMUM doesn't bound it.
    let mut m = Msg::response(ID, "example.com", rtype::SOA, 0);
    m.rr(
        1,
        &ptr(12),
        rtype::SOA,
        200,
        &soa(&n("ns.example.com"), &n("h.example.com"), 1, 5),
    );
    let v = value(&m, "example.com", rtype::SOA);
    let q = client("example.com", rtype::SOA, Some(false));
    let r = serve_hit(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        &v,
        &params(0, WIDE),
    )
    .unwrap();
    assert_eq!(freshness(&buf[..r.len]), Some(200));
    // A negative reply without an SOA may not be cached at all (RFC 2308 §5), whatever other
    // records it holds: an NXDOMAIN, or a NODATA, at the end of a CNAME.
    for rc in [3u8, 0] {
        let mut m = Msg::response(ID, "www.example.com", rtype::A, rc);
        m.rr(1, &ptr(12), rtype::CNAME, 600, &n("cdn.example.net"));
        let v = value(&m, "www.example.com", rtype::A);
        let q = client("www.example.com", rtype::A, Some(false));
        let to = q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD);
        let r = serve_hit(&mut buf, &to, &v, &params(0, WIDE)).unwrap();
        assert_eq!(decode(&buf[..r.len]).answers.len(), 1, "rcode {rc}");
        assert_eq!(freshness(&buf[..r.len]), None, "rcode {rc}");
    }
    // No records (an rcode-only reply, the TC form): no freshness.
    let to = ReplyTo {
        limit: 60,
        ..q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD)
    };
    let r = serve_hit(&mut buf, &to, &v, &params(0, WIDE)).unwrap();
    assert!(r.tc);
    assert_eq!(freshness(&buf[..r.len]), None);
    let to = q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD);
    let r = crate::reply::write_rcode(&mut buf, &to, crate::types::rcode::SERVFAIL, &[]).unwrap();
    assert_eq!(freshness(&buf[..r.len]), None);
    // Bytes that don't walk.
    assert_eq!(freshness(&[0u8; 5]), None);
    assert_eq!(freshness(&buf[..r.len.min(13)]), None);
}

/// Issue #141: freshness is judged on the full response code and TC, as the cache's lifetime is.
/// An upstream error is served with the records the scrub kept, so a record-bearing error, or
/// one whose upper rcode bits ride in the OPT (BADVERS: header bits NOERROR), gets none.
#[test]
fn freshness_needs_noerror_or_nxdomain_and_no_tc() {
    use crate::reply::freshness;
    use crate::testutil::soa;
    let mut buf = [0u8; 1232];
    for rc in [2u8, 5] {
        let mut m = Msg::response(ID, "www.example.com", rtype::A, rc);
        m.rr(1, &ptr(12), rtype::CNAME, 600, &n("cdn.example.net"));
        m.rr(1, &n("cdn.example.net"), rtype::A, 100, &a("192.0.2.1"));
        let v = value(&m, "www.example.com", rtype::A);
        assert_eq!(v.ttl(), None, "rcode {rc}");
        let q = client("www.example.com", rtype::A, Some(false));
        let r = serve_hit(
            &mut buf,
            &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
            &v,
            &params(0, WIDE),
        )
        .unwrap();
        assert_eq!(decode(&buf[..r.len]).answers.len(), 2, "rcode {rc}");
        assert_eq!(freshness(&buf[..r.len]), None, "rcode {rc}");
    }
    // BADVERS (16): the header's bits say NOERROR, the OPT's upper bits make it an error.
    let mut m = Msg::response(ID, "www.example.com", rtype::A, 0);
    m.rr(1, &ptr(12), rtype::A, 100, &a("192.0.2.1"));
    m.opt(1232, 1, 0, false, &[]);
    let v = value(&m, "www.example.com", rtype::A);
    assert_eq!(v.rcode(), 16);
    assert_eq!(v.ttl(), None);
    let q = client("www.example.com", rtype::A, Some(false));
    let r = serve_hit(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        &v,
        &params(0, WIDE),
    )
    .unwrap();
    let d = decode(&buf[..r.len]);
    assert_eq!(
        (d.answers.len(), buf[3] & 0x0F),
        (1, 0),
        "records, header bits NOERROR"
    );
    assert_eq!(freshness(&buf[..r.len]), None);
    // The same records under NOERROR, NXDOMAIN with a usable SOA: fresh.
    let mut m = Msg::response(ID, "www.example.com", rtype::A, 0);
    m.rr(1, &ptr(12), rtype::A, 100, &a("192.0.2.1"));
    m.opt(1232, 0, 0, false, &[]);
    let ok = m.build();
    assert_eq!(freshness(&ok), Some(100));
    let mut m = Msg::response(ID, "gone.example.com", rtype::A, 3);
    m.rr(
        2,
        &n("example.com"),
        rtype::SOA,
        300,
        &soa(&n("ns.example.com"), &n("h.example.com"), 1, 60),
    );
    m.opt(1232, 0, 0, false, &[]);
    assert_eq!(freshness(&m.build()), Some(60));
    // TC set: whatever records the message holds may be partial.
    let mut tc = ok.clone();
    tc[2] |= 0x02;
    assert_eq!(freshness(&tc), None);
}

/// Issue #141: an ANY reply is judged at the terminal name of its CNAME chain, as the scrub
/// judges it: an alias-only answer is NODATA, cacheable only with an SOA at or above the
/// terminal name (RFC 2308 §5).
#[test]
fn freshness_of_any_is_judged_at_the_terminal_name() {
    use crate::answer::Negative;
    use crate::reply::freshness;
    use crate::testutil::soa;
    let mut buf = [0u8; 1232];
    let serve = |buf: &mut [u8], m: &Msg, name: &str| {
        let v = value(m, name, rtype::ANY);
        let q = client(name, rtype::ANY, Some(false));
        let r = serve_hit(
            buf,
            &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
            &v,
            &params(0, WIDE),
        )
        .unwrap();
        (v, r.len)
    };
    // Alias-only, no SOA: the scrub says NODATA without negative caching; so does freshness.
    let mut m = Msg::response(ID, "www.example.com", rtype::ANY, 0);
    m.rr(1, &ptr(12), rtype::CNAME, 600, &n("cdn.example.net"));
    let (v, len) = serve(&mut buf, &m, "www.example.com");
    assert_eq!(v.facts().negative, Some(Negative::Nodata));
    assert_eq!(v.ttl(), None);
    assert_eq!(decode(&buf[..len]).answers.len(), 1);
    assert_eq!(freshness(&buf[..len]), None);
    // Alias-only through a DNAME the copy completes with its synthesised CNAME.
    let mut m = Msg::response(ID, "www.old.example", rtype::ANY, 0);
    m.rr(1, &n("old.example"), rtype::DNAME, 600, &n("new.example"));
    let (v, len) = serve(&mut buf, &m, "www.old.example");
    assert_eq!(v.facts().negative, Some(Negative::Nodata));
    assert_eq!(decode(&buf[..len]).answers.len(), 2);
    assert_eq!(freshness(&buf[..len]), None);
    // With the SOA of the terminal name's zone: negative caching, bounded by MINIMUM.
    let mut m = Msg::response(ID, "www.example.com", rtype::ANY, 0);
    m.rr(1, &ptr(12), rtype::CNAME, 600, &n("cdn.example.net"));
    m.rr(
        2,
        &n("example.net"),
        rtype::SOA,
        300,
        &soa(&n("ns.example.net"), &n("h.example.net"), 1, 60),
    );
    let (v, len) = serve(&mut buf, &m, "www.example.com");
    assert_eq!(v.ttl(), Some(60));
    assert_eq!(freshness(&buf[..len]), Some(60));
    // Data at the terminal name: positive, whatever its type.
    let mut m = Msg::response(ID, "www.example.com", rtype::ANY, 0);
    m.rr(1, &ptr(12), rtype::CNAME, 600, &n("cdn.example.net"));
    m.rr(1, &n("CDN.example.net"), rtype::TXT, 120, b"\x02hi");
    let (v, len) = serve(&mut buf, &m, "www.example.com");
    assert_eq!(v.facts().negative, None);
    assert_eq!(v.ttl(), Some(120));
    assert_eq!(freshness(&buf[..len]), Some(120));
    // Data only at the question's name, which is an alias: still NODATA at the terminal name.
    let mut m = Msg::response(ID, "Www.Example.com", rtype::ANY, 0);
    m.rr(1, &ptr(12), rtype::CNAME, 600, &n("cdn.example.net"));
    m.rr(1, &ptr(12), rtype::TXT, 120, b"\x02hi");
    let alias_data = m.build();
    assert_eq!(freshness(&alias_data), None);
    // An SOA the terminal name isn't below isn't usable.
    let mut m = Msg::response(ID, "www.example.com", rtype::ANY, 0);
    m.rr(1, &ptr(12), rtype::CNAME, 600, &n("cdn.example.net"));
    m.rr(
        2,
        &n("example.com"),
        rtype::SOA,
        300,
        &soa(&n("ns.example.com"), &n("h.example.com"), 1, 60),
    );
    assert_eq!(freshness(&m.build()), None);
    // The RFC 8482 minimal answer: HINFO at the question's name.
    let q = client("Example.com", rtype::ANY, Some(false));
    let r = crate::reply::write_any_minimal(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        300,
    )
    .unwrap();
    assert_eq!(freshness(&buf[..r.len]), Some(300));
}

/// Issue #141: a typed NODATA at the end of a chain is judged against the terminal name too.
#[test]
fn freshness_of_a_negative_needs_an_soa_above_the_terminal_name() {
    use crate::reply::freshness;
    use crate::testutil::soa;
    for (zone, want) in [("example.net", Some(60)), ("example.com", None)] {
        let mut m = Msg::response(ID, "www.example.com", rtype::AAAA, 0);
        m.rr(1, &ptr(12), rtype::CNAME, 600, &n("cdn.example.net"));
        m.rr(
            2,
            &n(zone),
            rtype::SOA,
            300,
            &soa(&n("ns.example"), &n("h.example"), 1, 60),
        );
        assert_eq!(freshness(&m.build()), want, "{zone}");
    }
    // The authority SOA isn't the answer to a question for SOA, nor is another type at the name.
    for (qtype, sections) in [
        (rtype::SOA, &[2u8][..]),
        (rtype::SOA, &[1, 2]),
        (rtype::AAAA, &[1]),
    ] {
        let mut m = Msg::response(ID, "www.example.com", qtype, 0);
        for s in sections {
            if *s == 1 {
                m.rr(1, &ptr(12), rtype::A, 600, &a("192.0.2.1"));
            } else {
                let data = soa(&n("ns.example"), &n("h.example"), 1, 60);
                m.rr(2, &n("example.net"), rtype::SOA, 300, &data);
            }
        }
        assert_eq!(freshness(&m.build()), None, "{qtype} {sections:?}");
    }
    // Pointers in the reply only go backwards: a name that points at itself doesn't walk.
    for forward in [false, true] {
        let mut m = Msg::response(ID, "www.example.com", rtype::AAAA, 0);
        let owner = if forward { ptr(m.here()) } else { ptr(12) };
        m.rr(1, &owner, rtype::CNAME, 600, &n("cdn.example.net"));
        m.rr(
            2,
            &n("example.net"),
            rtype::SOA,
            300,
            &soa(&n("ns.example"), &n("h.example"), 1, 60),
        );
        let want = if forward { None } else { Some(60) };
        assert_eq!(freshness(&m.build()), want, "forward {forward}");
    }
}

#[test]
fn cname_rewrite_cycle_has_no_freshness_for_any() {
    let target = QName::from_text("b.example").unwrap();
    let mut m = Msg::response(ID, "b.example", rtype::ANY, 0);
    m.rr(1, &ptr(12), rtype::CNAME, 60, &n("a.example"));
    let target_value = value(&m, "b.example", rtype::ANY);
    let q = client("a.example", rtype::ANY, Some(false));
    let to = q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD);
    let mut buf = [0u8; 1232];
    let r = write_cname_rewrite(
        &mut buf,
        &to,
        60,
        target.as_name(),
        &target_value,
        &params(0, WIDE),
    )
    .unwrap();
    assert_eq!(decode(&buf[..r.len]).answers.len(), 2);
    assert_eq!(crate::reply::freshness(&buf[..r.len]), None);
}

#[test]
fn cname_rewrite_with_target_answer() {
    // The target's cached answer (DO=1 upstream answer, signed).
    let mut m = Msg::response(ID, "target.example.net", rtype::A, 0);
    m.rr(1, &ptr(12), rtype::A, 300, &a("198.51.100.1"));
    m.rr(1, &ptr(12), rtype::A, 300, &a("198.51.100.2"));
    m.rr(
        1,
        &ptr(12),
        rtype::RRSIG,
        300,
        &rrsig(rtype::A, 3, 300, "example.net"),
    );
    m.opt(1232, 0, 0, true, &[]);
    let target_value = value(&m, "target.example.net", rtype::A);
    let target = QName::from_text("target.example.net").unwrap();
    let q = client("Rewritten.Example.com", rtype::A, Some(false));
    let mut buf = [0u8; 1232];
    let p = params(100, TtlClamp { min: 0, max: 150 });
    let r = write_cname_rewrite(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        10,
        target.as_name(),
        &target_value,
        &p,
    )
    .unwrap();
    let d = decode(&buf[..r.len]);
    assert_eq!(&buf[12..12 + q.question().len()], q.question());
    assert_eq!(d.answers.len(), 3, "CNAME + two A, no RRSIG for a DO=0 client");
    assert_eq!(d.answers[0].name.to_ascii(), "Rewritten.Example.com.");
    let RData::CNAME(c) = &d.answers[0].data else {
        panic!()
    };
    assert_eq!(c.0.to_ascii(), "target.example.net.");
    assert_eq!(d.answers[0].ttl, 10);
    assert_eq!(d.answers[1].ttl, 150, "aged 300 - 100, clamped to 150");
    assert_eq!(d.answers[1].data, RData::A(Ipv4Addr::new(198, 51, 100, 1).into()));
    super::differential::assert_domain_accepts(&buf[..r.len]);
}

/// Issue #173: a CNAME rewrite onto a negative target serves the target's SOA aged from its
/// negative TTL, min(SOA TTL, MINIMUM) (RFC 2308 §5), exactly as a hit on the target does, so
/// the reply's freshness is bounded by MINIMUM.
#[test]
fn cname_rewrite_onto_a_negative_target_ages_its_negative_ttl() {
    use crate::reply::freshness;
    use crate::testutil::soa;
    let mut m = Msg::response(ID, "gone.example.net", rtype::A, 3);
    m.rr(
        2,
        &n("example.net"),
        rtype::SOA,
        300,
        &soa(&n("ns.example.net"), &n("h.example.net"), 1, 60),
    );
    let target_value = value(&m, "gone.example.net", rtype::A);
    let target = QName::from_text("gone.example.net").unwrap();
    let mut buf = [0u8; 1232];
    for (age, want) in [(0u32, 60u32), (20, 40)] {
        let q = client("alias.example", rtype::A, Some(false));
        let to = q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD);
        let p = params(age, WIDE);
        let r = write_cname_rewrite(&mut buf, &to, 600, target.as_name(), &target_value, &p).unwrap();
        let d = decode(&buf[..r.len]);
        assert_eq!(u16::from(d.response_code), 3);
        assert_eq!(d.answers.len(), 1);
        assert_eq!(d.answers[0].ttl, 600, "the CNAME keeps its TTL");
        assert_eq!(d.authorities.len(), 1);
        assert_eq!(d.authorities[0].ttl, want, "age {age}");
        assert_eq!(freshness(&buf[..r.len]), Some(want));
        // A hit on the target serves the same SOA TTL.
        let tq = client("gone.example.net", rtype::A, Some(false));
        let mut hit = [0u8; 1232];
        let h = serve_hit(
            &mut hit,
            &tq.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
            &target_value,
            &p,
        )
        .unwrap();
        assert_eq!(decode(&hit[..h.len]).authorities[0].ttl, want);
        super::differential::assert_domain_accepts(&buf[..r.len]);
    }
}

/// ER10 (edge.md §4 EDE table): a CNAME rewrite onto a stale target answer carries EDE 3 with its
/// cause and the target's records at `stale_ttl`, as a hit on the target would; a fresh one has no
/// EDE (rewrites carry none), nor does a client without an OPT.
#[test]
fn cname_rewrite_of_a_stale_target_carries_ede_3() {
    let mut m = Msg::response(ID, "target.example.net", rtype::A, 0);
    m.rr(1, &ptr(12), rtype::A, 300, &a("198.51.100.1"));
    let target_value = value(&m, "target.example.net", rtype::A);
    let target = QName::from_text("target.example.net").unwrap();
    let stale = ServeParams {
        age_s: 400,
        clamp: WIDE,
        stale: Some(StaleServe {
            ttl: 30,
            cause: "optimistic",
        }),
    };
    let mut buf = [0u8; 1232];
    for (opt, p, want) in [
        (Some(false), stale, vec![(3u16, b"cause=optimistic".to_vec())]),
        (Some(false), params(0, WIDE), vec![]),
        (None, stale, vec![]),
    ] {
        let q = client("alias.example", rtype::A, opt);
        let r = write_cname_rewrite(
            &mut buf,
            &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
            10,
            target.as_name(),
            &target_value,
            &p,
        )
        .unwrap();
        let d = decode(&buf[..r.len]);
        assert_eq!(d.answers.len(), 2);
        assert_eq!(d.answers[0].ttl, 10, "the CNAME keeps its TTL");
        let ede: Vec<(u16, Vec<u8>)> = d
            .edns
            .as_ref()
            .map(|e| {
                e.options()
                    .options
                    .iter()
                    .map(|(_, v)| {
                        let b: Vec<u8> = v.try_into().unwrap();
                        (u16::from_be_bytes([b[0], b[1]]), b[2..].to_vec())
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(ede, want, "{opt:?} {:?}", p.stale);
        assert_eq!(r.ede, ede.len());
        if p.stale.is_some() {
            assert_eq!(d.answers[1].ttl, 30, "the target's records at stale_ttl");
        }
        super::differential::assert_domain_accepts(&buf[..r.len]);
    }
}

/// A stale hit over the client's limit drops EDE 3's text, then the option, before TC; a client
/// without an OPT gets no EDE (edge.md §4 EDE, §8).
#[test]
fn stale_hit_drops_ede_before_tc() {
    let mut m = Msg::response(ID, "www.example.com", rtype::A, 0);
    m.rr(1, &ptr(12), rtype::A, 100, &a("192.0.2.1"));
    let v = value(&m, "www.example.com", rtype::A);
    let q = client("www.example.com", rtype::A, Some(false));
    let p = ServeParams {
        age_s: 200,
        clamp: WIDE,
        stale: Some(StaleServe {
            ttl: 30,
            cause: "timeout",
        }),
    };
    let wide = q.reply_to(Transport::Stream, crate::EDGE_UDP_PAYLOAD);
    let mut buf = [0u8; 1232];
    let full = serve_hit(&mut buf, &wide, &v, &p).unwrap().len;
    let to = ReplyTo {
        limit: full - 1,
        ..wide
    };
    let r = serve_hit(&mut buf, &to, &v, &p).unwrap();
    assert!(!r.tc);
    let d = decode(&buf[..r.len]);
    assert_eq!(d.answers[0].ttl, 30);
    let opts = &d.edns.as_ref().unwrap().options().options;
    let bytes: Vec<u8> = (&opts[0].1).try_into().unwrap();
    assert_eq!(bytes, b"\x00\x03", "EDE 3 without its text");
    let bare = full - 6 - "cause=timeout".len();
    let r = serve_hit(&mut buf, &ReplyTo { limit: bare, ..wide }, &v, &p).unwrap();
    assert_eq!((r.tc, r.ede, r.len), (false, 0, bare));
    let r = serve_hit(
        &mut buf,
        &ReplyTo {
            limit: bare - 1,
            ..wide
        },
        &v,
        &p,
    )
    .unwrap();
    assert!(r.tc);
    let q = client("www.example.com", rtype::A, None);
    let r = serve_hit(
        &mut buf,
        &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
        &v,
        &p,
    )
    .unwrap();
    assert!(decode(&buf[..r.len]).edns.is_none());
}

/// Edge and core compute one `answer` id from the logged wire (api.md §5).
#[test]
fn answer_id_matches_on_edge_and_core() {
    let f = fixture("signed-nsec3-nxdomain");
    let sent = Sent::of(&f.query);
    let a = check_answer(&f.answer, &sent.sent(), &AnswerLimits::default()).unwrap();
    let edge = CacheValue::new(a, SystemTime::now(), Instant::now());
    let core = CacheValue::from_logged_wire(edge.wire(), SystemTime::now(), Instant::now()).unwrap();
    let id = crate::log::answer_id(edge.wire());
    assert_eq!(crate::log::answer_id(core.wire()), id);
    assert_eq!(crate::log::answer_id_text(id).len(), 16);
}

/// W1: RFC 2308 §5: a negative answer's lifetime is min(SOA TTL, SOA MINIMUM), carried in the
/// SOA's header TTL, which decrements while cached. A hit must advertise what is left of that,
/// not the SOA's own TTL less its age: SOA TTL 3600 and MINIMUM 300 at age 299 is 1 s, not 300.
#[test]
fn negative_ttl_ages_from_min_of_soa_ttl_and_minimum() {
    let mut m = Msg::response(ID, "gone.example.com", rtype::A, 3);
    m.rr(
        2,
        &n("example.com"),
        rtype::SOA,
        3600,
        &crate::testutil::soa(&n("ns.example.com"), &n("h.example.com"), 1, 300),
    );
    let v = value(&m, "gone.example.com", rtype::A);
    assert_eq!(v.ttl(), Some(300));
    let q = client("gone.example.com", rtype::A, Some(false));
    let mut buf = [0u8; 1232];
    for (age, expect) in [(0u32, 300u32), (299, 1), (300, 0)] {
        let r = serve_hit(
            &mut buf,
            &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
            &v,
            &params(age, WIDE),
        )
        .unwrap();
        let d = decode(&buf[..r.len]);
        let soa = &d.authorities[0];
        let RData::SOA(data) = &soa.data else { panic!() };
        assert_eq!(data.minimum, 300, "MINIMUM is RDATA: never touched");
        assert_eq!(soa.ttl, expect, "age {age}");
    }
    // The logged wire keeps the upstream's original TTLs (api.md §5), and core's value from it
    // serves the same bytes.
    let logged = decode(v.wire());
    assert_eq!(logged.authorities[0].ttl, 3600);
    let core = CacheValue::from_logged_wire(v.wire(), SystemTime::now(), Instant::now()).unwrap();
    let mut a1 = [0u8; 1232];
    let mut a2 = [0u8; 1232];
    let to = q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD);
    let e = serve_hit(&mut a1, &to, &v, &params(299, WIDE)).unwrap();
    let c = serve_hit(&mut a2, &to, &core, &params(299, WIDE)).unwrap();
    assert_eq!(&a1[..e.len], &a2[..c.len]);
}

/// W2: an upstream answer with TC set (RFC 1035 §4.1.1) is partial. It is served in the TC form
/// (header, question, any OPT, TC set) on every transport, so the client never takes it for a
/// complete answer, and the reply is logged as `tc` (api.md §5).
#[test]
fn upstream_tc_answer_served_with_tc() {
    let mut m = Msg::with_flags(ID, 0x83, 0x80); // QR, TC, RD; RA
    m.question(&n("big.example"), rtype::TXT, 1);
    m.rr(1, &ptr(12), rtype::TXT, 300, b"\x05part1");
    let v = value(&m, "big.example", rtype::TXT);
    assert!(v.facts().tc);
    assert!(!v.is_cacheable());
    let mut buf = vec![0u8; 65_535];
    for opt in [None, Some(false), Some(true)] {
        let q = client("big.example", rtype::TXT, opt);
        for transport in [Transport::Udp, Transport::Stream] {
            let to = q.reply_to(transport, crate::EDGE_UDP_PAYLOAD);
            let r = serve_hit(&mut buf, &to, &v, &params(0, WIDE)).unwrap();
            assert!(r.tc, "{opt:?} {transport:?}");
            let d = decode(&buf[..r.len]);
            assert!(d.truncation);
            assert!(d.answers.is_empty());
            assert_eq!(d.edns.is_some(), opt.is_some());
            // Logged as `tc`; core rebuilds the same TC form.
            let proto = if transport == Transport::Udp {
                Proto::Udp
            } else {
                Proto::Tcp
            };
            let logged = ReplyTo::logged(
                v.question(),
                v.cd(),
                proto,
                q.do_bit(),
                q.edns_log().as_ref(),
                crate::EDGE_UDP_PAYLOAD,
            );
            let mut core = vec![0u8; 65_535];
            let c = rebuild_reply(&mut core, &logged, &v, &params(0, WIDE), true).unwrap();
            assert_eq!(&buf[2..r.len], &core[2..c.len]);
        }
    }
    // A CNAME rewrite onto a truncated target answer is truncated too.
    let target = QName::from_text("big.example").unwrap();
    let q = client("alias.example", rtype::TXT, Some(false));
    let r = write_cname_rewrite(
        &mut buf,
        &q.reply_to(Transport::Stream, crate::EDGE_UDP_PAYLOAD),
        10,
        target.as_name(),
        &v,
        &params(0, WIDE),
    )
    .unwrap();
    assert!(r.tc);
    let d = decode(&buf[..r.len]);
    assert!(d.truncation);
    assert!(d.answers.is_empty());
}

/// W4: a stale hit near the client's UDP size drops EDE 3's text, or the whole option, to fit.
/// Core rebuilds the reply from what the `q` record logs (`proto`, `do`, `edns`, `age_s`,
/// `upstream.cause`, `tc`) with the edge's limit, so it drops exactly what the edge dropped
/// (core.md §6: "the referenced answer as the edge served it").
#[test]
fn rebuild_reproduces_ede_dropped_near_the_udp_size() {
    // 29 A records: 12 + question + 29 × 16 + OPT 11 bytes. "many.example" leaves room for a
    // bare EDE 3 within 512 but not its text; "many12.example" leaves room for neither.
    for (name, kept_ede) in [("many.example", 1usize), ("many12.example", 0)] {
        let mut m = Msg::response(ID, name, rtype::A, 0);
        for i in 0..29u8 {
            m.rr(1, &ptr(12), rtype::A, 300, &a(&format!("192.0.2.{i}")));
        }
        let v = value(&m, name, rtype::A);
        let mut m = Msg::query(0x0B0B, name, rtype::A);
        m.opt(512, 0, 0, false, &[]);
        let q = check_query(&m.build()).unwrap();
        let p = ServeParams {
            age_s: 400,
            clamp: WIDE,
            stale: Some(StaleServe {
                ttl: 30,
                cause: "timeout",
            }),
        };
        let mut edge = vec![0u8; 65_535];
        let mut core = vec![0u8; 65_535];
        let e = serve_hit(
            &mut edge,
            &q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD),
            &v,
            &p,
        )
        .unwrap();
        assert!(!e.tc, "{name}");
        assert_eq!(e.ede, kept_ede, "{name}");
        assert!(e.len <= 512);
        let to = ReplyTo::logged(
            v.question(),
            v.cd(),
            Proto::Udp,
            q.do_bit(),
            q.edns_log().as_ref(),
            crate::EDGE_UDP_PAYLOAD,
        );
        let c = rebuild_reply(&mut core, &to, &v, &p, e.tc).unwrap();
        assert_eq!(e.len, c.len, "{name}");
        assert_eq!(&edge[2..e.len], &core[2..c.len], "{name}: all but the ID");
    }
}

/// W4, W7: across transports, OPT shapes (none, small, large, padded), DO, stale and answer
/// sizes, core's rebuild from the logged fields equals the edge's reply but for the ID and the
/// question's letter case, and agrees with the logged `tc`.
#[test]
fn rebuild_from_the_log_matches_the_edge() {
    let mut answers = Vec::new();
    for (name, n) in [("small.example", 1u8), ("mid.example", 29), ("big.example", 60)] {
        let mut m = Msg::response(ID, name, rtype::A, 0);
        for i in 0..n {
            m.rr(1, &ptr(12), rtype::A, 300, &a(&format!("192.0.2.{i}")));
        }
        m.rr(
            1,
            &ptr(12),
            rtype::RRSIG,
            300,
            &rrsig(rtype::A, 2, 300, "example"),
        );
        answers.push((name, value(&m, name, rtype::A)));
    }
    let mut edge = vec![0u8; 65_535];
    let mut core = vec![0u8; 65_535];
    let pad = [(edns_code::PADDING, &[0u8; 20][..])];
    for (name, v) in &answers {
        for opt in [
            None,
            Some((512u16, false)),
            Some((1232, true)),
            Some((4096, false)),
        ] {
            for padded in [false, true] {
                if padded && opt.is_none() {
                    continue;
                }
                let mut m = Msg::query(0x0B0B, &name.to_uppercase(), rtype::A);
                if let Some((udp, do_bit)) = opt {
                    m.opt(udp, 0, 0, do_bit, if padded { &pad } else { &[] });
                }
                let q = check_query(&m.build()).unwrap();
                for (transport, proto) in [
                    (Transport::Udp, Proto::Udp),
                    (Transport::Stream, Proto::Tcp),
                    (Transport::Encrypted, Proto::Dot),
                    (Transport::Encrypted, Proto::Doh),
                ] {
                    for stale in [None, Some("optimistic")] {
                        let p = ServeParams {
                            age_s: 12,
                            clamp: WIDE,
                            stale: stale.map(|cause| StaleServe { ttl: 30, cause }),
                        };
                        let e = serve_hit(&mut edge, &q.reply_to(transport, 1400), v, &p).unwrap();
                        let to = ReplyTo::logged(
                            v.question(),
                            v.cd(),
                            proto,
                            q.do_bit(),
                            q.edns_log().as_ref(),
                            1400,
                        );
                        let c = rebuild_reply(&mut core, &to, v, &p, e.tc).unwrap_or_else(|err| {
                            panic!("{name} {opt:?} pad {padded} {proto:?} {stale:?}: {err}")
                        });
                        let what = format!("{name} {opt:?} pad {padded} {proto:?} {stale:?}");
                        assert_eq!((e.len, e.tc, e.ede), (c.len, c.tc, c.ede), "{what}");
                        let qlen = 12 + q.question().len();
                        assert_eq!(&edge[2..12], &core[2..12], "{what}: header");
                        assert!(
                            edge[12..qlen].eq_ignore_ascii_case(&core[12..qlen]),
                            "{what}: question"
                        );
                        assert_eq!(&edge[qlen..e.len], &core[qlen..c.len], "{what}");
                        if transport == Transport::Encrypted && padded {
                            assert_eq!(e.len % crate::reply::REPLY_PAD_BLOCK, 0, "{what}");
                        }
                    }
                }
            }
        }
    }
}

/// The addresses and TTLs a served reply carries, read back with hickory: A and AAAA records,
/// then HTTPS/SVCB hints, in answer order, from the answer section past the first `skip` records.
fn reply_addrs(reply: &[u8], skip: usize) -> Vec<(std::net::IpAddr, u32)> {
    use hickory_proto::rr::rdata::svcb::{SVCB, SvcParamValue};
    use std::net::IpAddr;
    let hints = |s: &SVCB, ttl: u32, out: &mut Vec<(IpAddr, u32)>| {
        for (_, v) in &s.svc_params {
            match v {
                SvcParamValue::Ipv4Hint(h) => out.extend(h.0.iter().map(|a| (IpAddr::V4(a.0), ttl))),
                SvcParamValue::Ipv6Hint(h) => out.extend(h.0.iter().map(|a| (IpAddr::V6(a.0), ttl))),
                _ => {}
            }
        }
    };
    let mut out = Vec::new();
    for r in decode(reply).answers.iter().skip(skip) {
        match &r.data {
            RData::A(a) => out.push((IpAddr::V4(a.0), r.ttl)),
            RData::AAAA(a) => out.push((IpAddr::V6(a.0), r.ttl)),
            RData::HTTPS(h) => hints(&h.0, r.ttl, &mut out),
            RData::SVCB(s) => hints(s, r.ttl, &mut out),
            _ => {}
        }
    }
    out
}

/// Issue #156: the firewall takes each address's TTL from the answer's facts
/// ([`crate::AnswerAddr::ttl`] through [`ServeParams::served_ttl`]) instead of reading the
/// served reply back. Pinned here: for hits and CNAME rewrites, fresh, aged, clamped and stale,
/// with and without DO, per-record TTLs that differ (a chain, a top-bit TTL, hints), the facts
/// give exactly the addresses and TTLs the reply carries.
#[test]
fn served_ttls_from_the_facts_match_the_reply() {
    use crate::testutil::{aaaa, svcb};
    let mut chain = Msg::response(ID, "www.example.com", rtype::A, 0);
    chain.rr(1, &ptr(12), rtype::CNAME, 600, &n("cdn.example.net"));
    let cdn = chain.here();
    chain.rr(1, &n("cdn.example.net"), rtype::A, 100, &a("192.0.2.1"));
    chain.rr(1, &ptr(cdn), rtype::A, 100, &a("192.0.2.2"));
    chain.rr(
        1,
        &ptr(cdn),
        rtype::RRSIG,
        100,
        &rrsig(rtype::A, 3, 100, "example.net"),
    );
    let mut top_bit = Msg::response(ID, "v6.example.com", rtype::AAAA, 0);
    top_bit.rr(1, &ptr(12), rtype::AAAA, 0x8000_0010, &aaaa("2001:db8::1"));
    let mut https = Msg::response(ID, "svc.example.com", rtype::HTTPS, 0);
    let svc = vec![
        (1u16, b"\x02h2".to_vec()),
        (4, [a("192.0.2.3"), a("192.0.2.4")].concat()),
        (6, aaaa("2001:db8::3")),
    ];
    https.rr(1, &ptr(12), rtype::HTTPS, 900, &svcb(1, ".", &svc));
    https.rr(
        1,
        &ptr(12),
        rtype::HTTPS,
        40,
        &svcb(2, "alt.example.com", &svc[..2]),
    );
    let answers = [
        (
            value(&chain, "www.example.com", rtype::A),
            "www.example.com",
            rtype::A,
        ),
        (
            value(&top_bit, "v6.example.com", rtype::AAAA),
            "v6.example.com",
            rtype::AAAA,
        ),
        (
            value(&https, "svc.example.com", rtype::HTTPS),
            "svc.example.com",
            rtype::HTTPS,
        ),
    ];
    let stale = ServeParams {
        age_s: 5000,
        clamp: WIDE,
        stale: Some(StaleServe {
            ttl: 30,
            cause: "optimistic",
        }),
    };
    let all = [
        params(0, WIDE),
        params(30, WIDE),
        params(150, TtlClamp { min: 5, max: 300 }),
        stale,
    ];
    let mut buf = [0u8; 1232];
    for (v, name, qtype) in &answers {
        assert!(!v.facts().addrs.is_empty(), "{name}");
        for p in &all {
            let facts: Vec<_> = v
                .facts()
                .addrs
                .iter()
                .map(|x| (x.ip, p.served_ttl(x.ttl)))
                .collect();
            for do_bit in [false, true] {
                let q = client(name, *qtype, Some(do_bit));
                let to = q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD);
                let r = serve_hit(&mut buf, &to, v, p).unwrap();
                assert!(!r.tc);
                assert_eq!(reply_addrs(&buf[..r.len], 0), facts, "{name} {p:?} DO={do_bit}");

                let q = client("rewritten.example.org", *qtype, Some(do_bit));
                let to = q.reply_to(Transport::Udp, crate::EDGE_UDP_PAYLOAD);
                let target = QName::from_text(name).unwrap();
                let r = write_cname_rewrite(&mut buf, &to, 10, target.as_name(), v, p).unwrap();
                assert!(!r.tc);
                assert_eq!(
                    reply_addrs(&buf[..r.len], 1),
                    facts,
                    "rewrite onto {name} {p:?} DO={do_bit}"
                );
            }
        }
    }
}

#[test]
fn logged_wire_keeps_the_cd_bit() {
    for cd in [false, true] {
        let mut m = Msg::with_flags(ID, 0x81, if cd { 0x90 } else { 0x80 });
        m.question(&n("a.example"), rtype::A, 1);
        m.rr(1, &ptr(12), rtype::A, 60, &a("192.0.2.1"));
        let sent = sent_for(ID, "a.example", rtype::A);
        let s = check_answer(&m.build(), &sent.sent(), &AnswerLimits::default()).unwrap();
        let v = CacheValue::from_logged_wire(s.wire(), SystemTime::UNIX_EPOCH, Instant::now()).unwrap();
        assert_eq!(v.cd(), cd);
    }
}
