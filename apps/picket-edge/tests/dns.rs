//! The DNS data path end to end, in process (build-and-test.md §5 rows "Edge pipeline", "Edge
//! EDE", "Failure semantics", "Clients and profile choice", the edge side of "Lookup sharing",
//! and edge.md §4–§10, §16): an edge started against the mock core with a config, fake upstream
//! servers over UDP/TCP/DoT/DoH answering with crafted messages, bundles compiled in memory, and
//! scripted lookup modules.

use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use rustls_pki_types::pem::PemObject as _;
use serde_json::{Value, json};

use crate::dnsh::*;
use crate::support::{Dirs, MockCore, dirs, wait_until, write_edge_json};
use picket_api::time::Timestamp;
use picket_edge::service::{self, Options, Running, Tuning};
use picket_rules::matcher::BundlePurpose;

fn tuning(d: &Dirs) -> Tuning {
    let mut t = crate::support::fast_tuning(d);
    picket_edge::testkit::simulate(&mut t);
    t.convergence.every = Duration::from_millis(300);
    t.dns.watchdog_every = Duration::from_millis(100);
    t.dns.rebind_every = Duration::from_millis(200);
    t.dns.certs_every = Duration::from_millis(200);
    t.dns.attempt_timeout = Duration::from_millis(600);
    t.dns.resolve_budget = Duration::from_millis(1500);
    t.dns.csr_backoff = (Duration::from_millis(50), Duration::from_millis(200));
    t.dns.down_after = Duration::from_millis(300);
    t
}

/// Lets an upstream query wait for the test: these limits only end a hang. (The client gives up after
/// 5 s, and a stream that gives no answer for 3 s is opened again.)
fn patient(t: &mut Tuning) {
    t.dns.attempt_timeout = Duration::from_secs(6);
    t.dns.resolve_budget = Duration::from_secs(10);
}

struct Env {
    core: MockCore,
    _d: Dirs,
    r: Running,
}

impl Env {
    fn edge(&self) -> &Arc<picket_edge::edge::Edge> {
        &self.r.edge
    }

    fn addr(&self, listener: &str) -> std::net::SocketAddr {
        self.edge().dns.listeners.local_addrs(listener)[0]
    }

    fn dns(&self) -> std::net::SocketAddr {
        self.addr("lan-dns")
    }

    fn q_records(&self) -> Vec<Value> {
        self.core
            .with(|s| s.logs.iter().filter(|l| l["t"] == "q").cloned().collect())
    }

    async fn q_record(&self, qname: &str) -> Value {
        let mut found = None;
        wait_until(T, || {
            found = self.q_records().into_iter().rev().find(|r| r["qname"] == qname);
            found.is_some()
        })
        .await;
        found.unwrap_or_else(|| panic!("no q record for {qname}: {:?}", self.q_records()))
    }

    async fn delivery(&self, q: &Value) -> Value {
        let mut found = None;
        wait_until(T, || {
            found = self.core.with(|s| {
                s.logs
                    .iter()
                    .find(|r| r["t"] == "delivery" && r["boot"] == q["boot"] && r["query_seq"] == q["seq"])
                    .map(|r| r["delivery"].clone())
            });
            found.is_some()
        })
        .await;
        found.expect("listener delivery observation")
    }

    async fn q_record_where(&self, qname: &str, pred: impl Fn(&Value) -> bool) -> Value {
        let mut found = None;
        wait_until(T, || {
            found = self
                .q_records()
                .into_iter()
                .rev()
                .find(|r| r["qname"] == qname && pred(r));
            found.is_some()
        })
        .await;
        found.unwrap_or_else(|| panic!("no matching q record for {qname}: {:?}", self.q_records()))
    }

    async fn set_config(&self, cfg: &Value) {
        let edge = Arc::clone(self.edge());
        // Bundles these tests set by hand (`set_bundles`) aren't named in the config object, so
        // the activator unloads them after the swap: put them back once it is done. Copies: the
        // swap waits for whatever still holds a bundle it drops.
        let held: Vec<(String, Arc<picket_bundle::matcher::Bundle>)> = edge
            .active()
            .bundles
            .bundles
            .iter()
            .map(|(k, b)| (k.to_string(), Arc::new(picket_bundle::matcher::Bundle::clone(b))))
            .collect();
        let id = self.core.set_config(cfg);
        self.core.changed(&id);
        assert!(
            wait_until(T, || crate::support::live(&edge, id.as_str())
                && edge.bundles.record().object.as_deref() == Some(id.as_str()))
            .await,
            "config goes live"
        );
        if !held.is_empty() {
            set_bundles(
                &edge,
                held.iter().map(|(k, b)| (k.as_str(), Arc::clone(b))).collect(),
            );
        }
        edge.dns.listeners.wake.notify_one();
    }

    async fn shutdown(self) {
        self.r.shutdown().await;
    }
}

fn span_end(span: &Value) -> u64 {
    span["start_us"].as_u64().unwrap() + span["duration_us"].as_u64().unwrap()
}

fn waterfall(record: &Value) -> &[Value] {
    let spans = record["us"]["trace"]["spans"].as_array().unwrap();
    for (i, s) in spans.iter().enumerate() {
        assert_eq!(s["id"], i);
        assert!(span_end(s) <= record["us"]["total"].as_u64().unwrap());
        if let Some(parent) = s["parent"].as_u64() {
            let p = &spans[parent as usize];
            assert!(p["start_us"].as_u64().unwrap() <= s["start_us"].as_u64().unwrap());
            assert!(span_end(s) <= span_end(p));
        }
    }
    spans
}

fn base_config(groups: Value, upstreams: Value) -> Value {
    json!({
        "edge": {"id": "e-01", "name": "test-edge"},
        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
        "lan": "default",
        "profiles": {"default": {"upstream_group": "g"}},
        "upstreams": upstreams,
        "upstream_groups": groups,
        "logging": {"spool_after_s": 1},
    })
}

fn one_upstream(u: &FakeUpstream, proto: &str) -> Value {
    let up = if proto == "udp" || proto == "tcp" {
        plain_upstream(u, proto)
    } else {
        tls_upstream(u, proto)
    };
    base_config(
        json!({"g": {"upstreams": ["up1"], "strategy": "failover", "optimistic": true}}),
        json!({"up1": up}),
    )
}

async fn start(cfg: Value, tweak: impl FnOnce(&mut Tuning)) -> Env {
    start_with_core(MockCore::start().await, cfg, tweak).await
}

/// The start date of a certificate that isn't due for renewal: the edge goes by the real clock, and
/// one from a fixed date would be 265 days later. The tests' TLS clients go by a fixed time and
/// refuse it.
fn yesterday() -> (i32, u8, u8) {
    let now = Timestamp::now(); // flaky-ok: one to two days old at any time of day, far from due
    let day = jiff::tz::Offset::UTC.to_datetime(now).date().yesterday().unwrap();
    (i32::from(day.year()), day.month() as u8, day.day() as u8)
}

/// [`start`] with a core that signs certificates for `dns.home.arpa`: also returns its CA, once
/// `listener` serves one.
async fn start_tls(cfg: Value, listener: &str, tweak: impl FnOnce(&mut Tuning)) -> (Env, String) {
    let signer = support::CsrSigner::new(&["dns.home.arpa", "*.dns.home.arpa"], (2026, 11, 1));
    let ca = signer.ca_cert_pem.clone();
    let core = MockCore::start().await;
    core.with(|s| s.csr_signer = Some(signer));
    let env = start_with_core(core, cfg, tweak).await;
    let certs = &env.edge().dns.certs;
    assert!(wait_until(T, || certs.slot(listener).is_some_and(|s| s.has_cert())).await);
    (env, ca)
}

async fn start_with_core(core: MockCore, cfg: Value, tweak: impl FnOnce(&mut Tuning)) -> Env {
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&cfg);
    let mut t = tuning(&d);
    tweak(&mut t);
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        t,
        |_| {},
    )
    .await
    .unwrap();
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || crate::support::live(&edge, id.as_str())).await,
        "config live"
    );
    let has_dns = cfg["listeners"]
        .as_array()
        .is_some_and(|l| l.iter().any(|x| x["id"] == "lan-dns"));
    assert!(
        wait_until(T, || !has_dns
            || !edge.dns.listeners.local_addrs("lan-dns").is_empty())
        .await,
        "listener bound: {:?}",
        edge.dns.listeners.status()
    );
    Env { core, _d: d, r }
}

fn ok_upstream() -> impl Fn(&Msg, &[u8]) -> Act + Send + Sync + 'static {
    |m: &Msg, _q: &[u8]| match m.qtype {
        1 => Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 300)])),
        28 => Act::Answer(Ans::records(vec![aaaa(&m.qname, "2606:2800:220:1::1", 300)])),
        _ => Act::Answer(Ans {
            authority: vec![soa(&m.qname, 300, 60)],
            opt: true,
            ..Default::default()
        }),
    }
}

// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resolves_over_udp_and_tcp_caches_and_logs_with_answers() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["logging"]["query_waterfall"] = true.into();
    let env = start(cfg, |_| {}).await;
    let addr = env.dns();
    let q = Q::new("www.example.com", 1);
    let m = udp_q(addr, &q).await;
    assert_eq!(m.rcode, 0);
    assert_eq!(
        m.ips(),
        vec!["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]
    );
    assert!(!m.ad, "AD is always cleared (hard rule 6)");
    assert_eq!(up.count(), 1);
    // A cache hit: no new upstream query; the TTL counts down from the original.
    let m2 = udp_q(addr, &Q::new("WWW.Example.com", 1)).await;
    assert_eq!(m2.ips(), m.ips());
    assert_eq!(up.count(), 1, "served from the cache");
    assert!(m2.ttls()[0] <= 300);
    // TCP, pipelined: two queries on one connection.
    let r = tcp(
        addr,
        &[
            Q::new("a.example.com", 1).bytes(),
            Q::new("b.example.com", 28).bytes(),
        ],
    )
    .await;
    assert_eq!(r.len(), 2);
    // The upstream query was built by the edge: RD, a new ID, its own OPT, no client options.
    let s = &up.seen()[0];
    assert!(s.msg.rd);
    assert!(s.msg.opt.is_some());
    // The log: a q record referencing the answer, which travels with it.
    let rec = env.q_record("www.example.com").await;
    assert_eq!(rec["decision"], "allow");
    assert_eq!(rec["proto"], "udp");
    let tcp_record = env.q_record("a.example.com").await;
    for record in [&rec, &tcp_record] {
        let us = &record["us"];
        let delivery = env.delivery(record).await;
        assert_eq!(delivery["outcome"], "sent");
        assert!(delivery["start_us"].as_u64().unwrap() >= us["total"].as_u64().unwrap());
        assert!(delivery["end_us"].as_u64().unwrap() >= delivery["start_us"].as_u64().unwrap());
    }
    assert_eq!(rec["listener"], "lan-dns");
    assert_eq!(rec["profile"], "default");
    assert_eq!(rec["answers"], json!(["93.184.216.34"]));
    assert_eq!(rec["upstream"]["group"], "g");
    assert_eq!(rec["upstream"]["upstream"], "up1");
    assert!(rec["answer_id"].is_string());
    assert!(rec["edns"]["udp"].as_u64().is_some());
    let answer_id = rec["answer_id"].as_str().unwrap().to_owned();
    assert!(
        env.core.with(|s| s
            .logs
            .iter()
            .any(|l| l["t"] == "answer" && l["id"] == answer_id.as_str())),
        "the answer record ships with the q record"
    );
    let hit = env
        .q_record_where("www.example.com", |r| r["upstream"]["cached"] == true)
        .await;
    let spans = waterfall(&hit);
    assert!(
        spans
            .iter()
            .any(|s| s["operation"] == "answer_cache" && s["outcome"] == "fresh")
    );
    assert!(
        spans
            .iter()
            .all(|s| s["operation"] != "upstream_attempt" && s["operation"] != "resolution")
    );
    assert_eq!(hit["upstream"]["upstream"], "up1");
    let local = "local-test.home.arpa";
    udp_q(addr, &Q::new(local, 1)).await;
    let local = env.q_record(local).await;
    let ops: Vec<_> = waterfall(&local)
        .iter()
        .map(|s| s["operation"].as_str().unwrap())
        .collect();
    assert_eq!(ops, ["admission", "reply"]);
    // Metrics: decisions, cache hits and misses, per-upstream queries.
    let m = env.edge().metrics.snapshot();
    assert!(m.cache_hits >= 1 && m.cache_misses >= 1);
    assert!(m.upstream["up1"].queries >= 1);
    assert_eq!(
        m.queries,
        m.by_decision.allow
            + m.by_decision.block
            + m.by_decision.rewrite
            + m.by_decision.refused
            + m.by_decision.servfail
    );
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_queries_and_owner_decisions() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let env = start(one_upstream(&up, "udp"), |_| {}).await;
    let addr = env.dns();
    // A header claiming 65,535 questions: FORMERR, before the body is decoded.
    let mut h = vec![0x12, 0x34, 0x01, 0x00, 0xff, 0xff, 0, 0, 0, 0, 0, 0];
    h.extend_from_slice(&[0xC0, 0x0C]);
    let r = parse(&udp(addr, &h).await.unwrap());
    assert_eq!((r.id, r.rcode), (0x1234, 1));
    // QR set: no reply at all.
    let mut resp = Q::new("x.example", 1).bytes();
    resp[2] |= 0x80;
    assert!(udp(addr, &resp).await.is_none());
    // An opcode other than QUERY: NOTIMP.
    let mut notify = Q::new("x.example", 1).bytes();
    notify[2] |= 4 << 3;
    assert_eq!(parse(&udp(addr, &notify).await.unwrap()).rcode, 4);
    // EDNS version above 0: BADVERS (extended rcode 16).
    let mut v1 = Q::new("x.example", 1).bytes();
    let n = v1.len();
    v1[n - 5] = 1; // the OPT's VERSION byte
    assert_eq!(parse(&udp(addr, &v1).await.unwrap()).rcode, 16);
    // Owner decision S7: QCLASS * gets NOTIMP, never forwarded; so do meta qtypes.
    let mut any_class = Q::new("x.example", 1);
    any_class.qclass = 255;
    assert_eq!(udp_q(addr, &any_class).await.rcode, 4);
    assert_eq!(udp_q(addr, &Q::new("x.example", 252)).await.rcode, 4, "AXFR");
    // Not recursion-desired: REFUSED (edge.md §16).
    let mut nord = Q::new("x.example", 1);
    nord.rd = false;
    assert_eq!(udp_q(addr, &nord).await.rcode, 5);
    assert_eq!(up.count(), 0, "none of these reached an upstream");
    assert!(env.edge().metrics.snapshot().rejected >= 5);
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_under_each_block_response_with_ede_and_canaries() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["logging"]["query_waterfall"] = true.into();
    merge(
        &mut cfg,
        json!({"profiles": {
            "default": {"upstream_group": "g", "block": ["block-common", "canaries"]},
            "nx": {"upstream_group": "g", "block": ["block-common", "canaries"], "block_response": {"type": "nxdomain", "ttl": 20}},
            "nd": {"upstream_group": "g", "block": ["block-common", "canaries"], "block_response": {"type": "nodata"}},
            "rf": {"upstream_group": "g", "block": ["block-common", "canaries"], "block_response": {"type": "refused"}},
            "cu": {"upstream_group": "g", "block": ["block-common", "canaries"], "block_response": {"type": "custom_ip", "ipv4": "192.0.2.99", "ttl": 30}},
        }}),
    );
    merge(
        &mut cfg,
        json!({"listeners": [
            {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        ]}),
    );
    let env = start(cfg.clone(), |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            (
                "block-common",
                bundle("block-common", BundlePurpose::Block, &["||ads.example.com^"]),
            ),
            (
                "canaries",
                bundle(
                    "canaries",
                    BundlePurpose::Block,
                    &["||canary.picket.example^$dnsrewrite=NXDOMAIN;;"],
                ),
            ),
        ],
    );
    let addr = env.dns();
    // null_ip (default): 0.0.0.0 for A, :: for AAAA, NODATA (with SOA) for others; EDE 15 + 4.
    let m = udp_q(addr, &Q::new("x.ads.example.com", 1)).await;
    assert_eq!(m.rcode, 0);
    assert_eq!(m.ips(), vec!["0.0.0.0".parse::<std::net::IpAddr>().unwrap()]);
    assert_eq!(m.ttls(), vec![10]);
    assert_eq!(m.ede_codes(), vec![15, 4]);
    let text = &m.ede()[0].1;
    assert!(text.starts_with("bundle=block-common@"), "{text}");
    assert!(text.contains(" block="), "{text}");
    let m = udp_q(addr, &Q::new("x.ads.example.com", 28)).await;
    assert_eq!(m.ips(), vec!["::".parse::<std::net::IpAddr>().unwrap()]);
    let m = udp_q(addr, &Q::new("x.ads.example.com", 16)).await;
    assert_eq!(
        (m.rcode, m.answers.len(), m.authority.len()),
        (0, 0, 1),
        "NODATA with SOA"
    );
    assert_eq!(m.authority[0].1, 6);
    assert_eq!(m.ede_codes(), vec![15], "no EDE 4 without records");
    // The canary rewrite answers NXDOMAIN whatever block_response says (rules.md §4).
    let m = udp_q(addr, &Q::new("canary.picket.example", 1)).await;
    assert_eq!(m.rcode, 3);
    assert!(m.ede().is_empty(), "rewrites carry no EDE");
    assert_eq!(up.count(), 0, "blocks and rewrites never touch upstreams");
    // A query without OPT gets no EDE.
    let m = udp_q(addr, &Q::new("x.ads.example.com", 1).no_opt()).await;
    assert!(m.opt.is_none());
    let rec = env.q_record("x.ads.example.com").await;
    assert_eq!(rec["decision"], "block");
    assert_eq!(rec["reason"]["step"], 3);
    let stages = waterfall(&rec);
    assert!(
        stages
            .iter()
            .any(|s| s["operation"] == "query_filter" && s["outcome"] == "block")
    );
    assert!(stages.iter().all(|s| s["operation"] != "resolution"));
    assert_eq!(rec["reason"]["bundle"], "block-common");
    assert_eq!(rec["reason"]["kind"], "subs");
    assert!(rec["reason"]["block_id"].is_string());
    // The other block types, through profiles chosen by client ranges.
    for (profile, check) in [("nx", 0), ("nd", 1), ("rf", 2), ("cu", 3)] {
        let mut c = cfg.clone();
        c["lan"] = profile.into();
        env.set_config(&c).await;
        let a = udp_q(env.dns(), &Q::new("x.ads.example.com", 1)).await;
        let canary = udp_q(env.dns(), &Q::new("canary.picket.example", 1)).await;
        assert_eq!(canary.rcode, 3, "{profile}: canaries under every block_response");
        match check {
            0 => {
                assert_eq!(a.rcode, 3);
                assert_eq!(a.authority[0].1, 6);
                assert_eq!(a.authority[0].2, 20, "SOA TTL = block_response.ttl");
                let min =
                    u32::from_be_bytes(a.authority[0].3[a.authority[0].3.len() - 4..].try_into().unwrap());
                assert_eq!(min, 20, "SOA MINIMUM = block_response.ttl");
                assert_eq!(a.ede_codes(), vec![15]);
            }
            1 => assert_eq!((a.rcode, a.answers.len(), a.authority.len()), (0, 0, 1)),
            2 => {
                assert_eq!(a.rcode, 5);
                assert_eq!(a.ede_codes(), vec![15]);
            }
            _ => {
                assert_eq!(a.ips(), vec!["192.0.2.99".parse::<std::net::IpAddr>().unwrap()]);
                assert_eq!(a.ttls(), vec![30]);
                let aaaa = udp_q(env.dns(), &Q::new("x.ads.example.com", 28)).await;
                assert_eq!(
                    (aaaa.answers.len(), aaaa.ede_codes()),
                    (0, vec![15]),
                    "no ipv6: NODATA"
                );
            }
        }
    }
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ede_extra_text_is_capped_from_the_left() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let long = "b".repeat(100);
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!([long.clone()]);
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![(&long, bundle(&long, BundlePurpose::Block, &["||ads.example^"]))],
    );
    let m = udp_q(env.dns(), &Q::new("ads.example", 1)).await;
    let (code, text) = &m.ede()[0];
    assert_eq!(*code, 15);
    assert!(text.len() <= 128, "{}", text.len());
    assert!(text.starts_with("block="), "the bundle token went first: {text}");
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_checks_cname_ipv4_mapped_and_svcb_hints() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| match (m.qname.as_str(), m.qtype) {
        ("www.shop.example", 1) => Act::Answer(Ans::records(vec![
            cname("www.shop.example", "edge.tracker.example", 60),
            a("edge.tracker.example", "198.51.100.7", 60),
        ])),
        ("v6.example", 28) => Act::Answer(Ans::records(vec![aaaa("v6.example", "::ffff:203.0.113.5", 60)])),
        ("svc.example", 65) => Act::Answer(Ans::records(vec![https(
            "svc.example",
            1,
            ".",
            &["203.0.113.5"],
            60,
        )])),
        ("ok.example", 65) => Act::Answer(Ans::records(vec![https(
            "ok.example",
            1,
            ".",
            &["192.0.2.1"],
            60,
        )])),
        ("allowed.example", 1) => Act::Answer(Ans::records(vec![
            cname("allowed.example", "edge.tracker.example", 60),
            a("edge.tracker.example", "198.51.100.7", 60),
        ])),
        ("www.shop.example", 28) => Act::Answer(Ans::records(vec![cname(
            "www.shop.example",
            "edge.tracker.example",
            60,
        )])),
        _ => Act::Answer(Ans::records(vec![])),
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["logging"]["query_waterfall"] = true.into();
    cfg["profiles"]["default"]["block"] = json!(["block-common"]);
    cfg["profiles"]["default"]["allow"] = json!(["allow-common"]);
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            (
                "block-common",
                bundle(
                    "block-common",
                    BundlePurpose::Block,
                    &[
                        "||tracker.example^",
                        "||203.0.113.5^",
                        "||svc-rw.example^$dnsrewrite=NOERROR;HTTPS;1 . ipv4hint=203.0.113.5",
                    ],
                ),
            ),
            (
                "allow-common",
                bundle("allow-common", BundlePurpose::Allow, &["||allowed.example^"]),
            ),
        ],
    );
    let addr = env.dns();
    // A CNAME target blocked: the whole response is replaced.
    let m = udp_q(addr, &Q::new("www.shop.example", 1)).await;
    assert_eq!(m.ips(), vec!["0.0.0.0".parse::<std::net::IpAddr>().unwrap()]);
    let rec = env.q_record("www.shop.example").await;
    assert_eq!(rec["reason"]["step"], 5);
    let spans = waterfall(&rec);
    let check = spans
        .iter()
        .find(|s| s["operation"] == "response_checks")
        .unwrap();
    assert_eq!(check["outcome"], "block");
    let reply = spans.iter().find(|s| s["operation"] == "reply").unwrap();
    assert!(span_end(check) <= reply["start_us"].as_u64().unwrap());
    assert_eq!(rec["reason"]["stage"], "cname");
    assert!(rec["answer_id"].is_string(), "the checked answer is referenced");
    assert_eq!(rec["answers"], json!(["198.51.100.7"]));
    // #2502: the same chain without an address of the type asked for. The record names the
    // upstream's answer, so its `answers` never hold the edge's own block address.
    let m = udp_q(addr, &Q::new("www.shop.example", 28)).await;
    assert_eq!(m.ips(), vec!["::".parse::<std::net::IpAddr>().unwrap()]);
    let rec = env
        .q_record_where("www.shop.example", |r| r["qtype"] == "AAAA")
        .await;
    assert_eq!(rec["decision"], "block");
    assert!(rec["answer_id"].is_string(), "the checked answer is referenced");
    assert_eq!(rec["answers"], json!([]));
    // An IPv4-mapped IPv6 answer matches as its IPv4 address (rules.md §6).
    let m = udp_q(addr, &Q::new("v6.example", 28)).await;
    assert_eq!(m.ede_codes(), vec![15, 4]);
    let rec = env.q_record("v6.example").await;
    assert_eq!(rec["reason"]["stage"], "answer_ip");
    // HTTPS hints are checked (stage svcb_hint), and a clean one passes.
    let m = udp_q(addr, &Q::new("svc.example", 65)).await;
    assert_eq!(m.ede_codes(), vec![15]);
    assert_eq!(env.q_record("svc.example").await["reason"]["stage"], "svcb_hint");
    let m = udp_q(addr, &Q::new("ok.example", 65)).await;
    assert_eq!((m.rcode, m.types()), (0, vec![65]));
    // A rewritten HTTPS answer isn't checked (rules.md §6).
    let m = udp_q(addr, &Q::new("svc-rw.example", 65)).await;
    assert_eq!(m.types(), vec![65]);
    assert!(m.ede().is_empty());
    assert_eq!(env.q_record("svc-rw.example").await["decision"], "rewrite");
    // Allowed at step 2: no response checks under skip_after_allow.
    let m = udp_q(addr, &Q::new("allowed.example", 1)).await;
    assert_eq!(m.ips(), vec!["198.51.100.7".parse::<std::net::IpAddr>().unwrap()]);
    env.shutdown().await;
}

/// A star that is a whole label holds a customer's whole domain, so a site whose CNAME leads to
/// such a name is stopped too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_label_star_blocks_cname_targets_of_several_labels() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        let target = match m.qname.as_str() {
            "tags.shop.example" => "tags.shop.example.delivery.com",
            _ => "web.shop.example.delivery.com",
        };
        Act::Answer(Ans::records(vec![
            cname(&m.qname, target, 60),
            a(target, "198.51.100.7", 60),
        ]))
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["site"]);
    let env = start(cfg, |_| {}).await;
    let b = bundle_read(
        "site",
        BundlePurpose::Block,
        &["tags.*.delivery.com"],
        picket_rules::formats::Format::Plain,
        Default::default(),
    );
    set_bundles(env.edge(), vec![("site", b)]);
    for (name, blocked) in [("tags.shop.example", true), ("www.shop.example", false)] {
        let m = udp_q(env.dns(), &Q::new(name, 1)).await;
        assert_eq!(m.ede_codes().contains(&15), blocked, "{name}");
        if !blocked {
            assert_eq!(m.rcode, 0, "{name}");
            assert_eq!(m.ips(), ["198.51.100.7".parse::<std::net::IpAddr>().unwrap()]);
        }
    }
    env.shutdown().await;
}

/// `||cloudflare.net^$important,all` in a feed that blocks such rules in DNS also stops an
/// unrelated site whose CNAME leads below that name, for A and CNAME questions alike. In a feed that
/// leaves them to browsers it stops nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_converted_all_rule_blocks_cname_targets_only_on_request() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        let mut records = match m.qname.as_str() {
            "www.shop.example" => vec![cname(&m.qname, "shop.cdn.cloudflare.net", 60)],
            "other.example" => vec![cname(&m.qname, "cdn.notcloudflare.net", 60)],
            _ => vec![],
        };
        if m.qtype == 1 {
            let owner = records
                .first()
                .map_or(m.qname.as_str(), |_| match m.qname.as_str() {
                    "www.shop.example" => "shop.cdn.cloudflare.net",
                    _ => "cdn.notcloudflare.net",
                });
            records.push(a(owner, "198.51.100.7", 60));
        }
        Act::Answer(Ans::records(records))
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["site"]);
    for (important_all_as_dns, stopped) in [(false, false), (true, true)] {
        let env = start(cfg.clone(), |_| {}).await;
        let read = picket_rules::formats::ReadOptions {
            all_as_dns: true,
            important_all_as_dns,
            ..Default::default()
        };
        let rules = [
            "||cloudflare.net^$important,all",
            "||xhr.example^$xhr,important",
            "||other.test^",
        ];
        let b = bundle_read(
            "site",
            BundlePurpose::Block,
            &rules,
            picket_rules::formats::Format::Adblock,
            read,
        );
        set_bundles(env.edge(), vec![("site", b)]);
        for (name, blocked) in [
            ("cloudflare.net", stopped),
            ("cdn.cloudflare.net", stopped),
            ("www.shop.example", stopped),
            ("other.example", false),
            ("notcloudflare.net", false),
            ("xhr.example", false),
        ] {
            for qtype in [1, 5] {
                let m = udp_q(env.dns(), &Q::new(name, qtype)).await;
                assert_eq!(
                    m.ede_codes().contains(&15),
                    blocked,
                    "{name} {qtype} important_all_as_dns={important_all_as_dns}"
                );
            }
        }
        env.shutdown().await;
    }
}

/// A hint and a target name that read the same and match the same rule, with the same key and kind,
/// are logged at stages of their own, so core can tell which one decided: the hint first, or, where
/// an address rule allows it, the target, after every hint. A trial's match on a hint of a
/// rewritten answer is logged at the hint's stage too (#1671).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hint_and_a_target_with_the_same_text_log_their_own_stage() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        let mut r = https(&m.qname, 1, "1.2.3.4", &["1.2.3.4", "192.0.2.1"], 60);
        r.rtype = m.qtype;
        Act::Answer(Ans::records(vec![r]))
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["b-text"]);
    let env = start(cfg.clone(), |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            (
                "b-text",
                bundle(
                    "b-text",
                    BundlePurpose::Block,
                    &[
                        r"/^1\.2\.3\.4$/",
                        "||rw-65.example^$dnsrewrite=NOERROR;HTTPS;1 . ipv4hint=203.0.113.9",
                        "||rw-64.example^$dnsrewrite=NOERROR;SVCB;1 . ipv4hint=203.0.113.9",
                    ],
                ),
            ),
            (
                "t-hint",
                bundle(
                    "t-hint",
                    BundlePurpose::Block,
                    &["||203.0.113.9^$dnstype=HTTPS|SVCB"],
                ),
            ),
            (
                "a-addr",
                bundle_fmt(
                    "a-addr",
                    BundlePurpose::Allow,
                    &["1.2.3.0/24"],
                    picket_rules::formats::Format::Plain,
                ),
            ),
        ],
    );
    let mut keys = Vec::new();
    for (allow, stage) in [(json!([]), "svcb_hint"), (json!(["a-addr"]), "svcb")] {
        cfg["profiles"]["default"]["allow"] = allow;
        env.set_config(&cfg).await;
        for qtype in [65, 64] {
            let name = format!("{}-{qtype}.example", stage.replace('_', "-"));
            let m = udp_q(env.dns(), &Q::new(&name, qtype)).await;
            assert_eq!(m.ede_codes(), vec![15], "{name}");
            let rec = env.q_record(&name).await;
            let reason = &rec["reason"];
            assert_eq!(reason["stage"], stage, "{name}: {rec}");
            assert_eq!(reason["value"], "1.2.3.4", "{name}: {rec}");
            assert_eq!(reason["kind"], "pattern", "{name}: {rec}");
            keys.push(reason["key"].clone());
        }
    }
    assert!(keys.iter().all(|k| k.is_string() && *k == keys[0]), "{keys:?}");
    cfg["trials"] = json!({"default": ["t-hint"]});
    env.set_config(&cfg).await;
    for qtype in [65, 64] {
        let name = format!("rw-{qtype}.example");
        let m = udp_q(env.dns(), &Q::new(&name, qtype)).await;
        assert_eq!(m.types(), vec![qtype], "{name}");
        let rec = env.q_record(&name).await;
        assert_eq!(rec["decision"], "rewrite", "{name}: {rec}");
        assert_eq!(rec["trials"][0]["bundle"], "t-hint", "{name}: {rec}");
        assert_eq!(rec["trials"][0]["stage"], "svcb_hint", "{name}: {rec}");
    }
    env.shutdown().await;
}

/// A trial matches the target names of a rewritten HTTPS/SVCB answer as it does an upstream
/// answer's: after every hint, with the question's type, and only those of the records the answer
/// holds. The answer stays the rewrite's, and the record names no trial where none matched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trials_match_the_targets_of_a_rewritten_service_answer() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["rw"]);
    cfg["profiles"]["default"]["query_log"] = json!("blocked_and_problems");
    cfg["trials"] = json!({"default": ["t-target", "t-both", "t-other-type"]});
    let env = start(cfg, |_| {}).await;

    let (mut rules, mut target_rules, mut both_rules, mut other_rules) = (vec![], vec![], vec![], vec![]);
    for (qtype, name, other) in [(65, "HTTPS", "SVCB"), (64, "SVCB", "HTTPS")] {
        // Each type has a target and a hint of its own, which the trials match for that type alone.
        let (target, hint) = (
            format!("svc.target-{qtype}.example"),
            format!("203.0.113.{qtype}"),
        );
        target_rules.push(format!("||target-{qtype}.example^$dnstype={name}"));
        both_rules.push(format!("||{hint}^$dnstype={name}"));
        both_rules.push(format!("||target-{qtype}.example^"));
        other_rules.push(format!("||target-{qtype}.example^$dnstype=A|AAAA|CNAME|{other}"));
        let mut rule = |label: &str, value: &str| {
            rules.push(format!(
                "||{label}-{qtype}.rw.example^$dnsrewrite=NOERROR;{name};{value}"
            ));
        };
        rule("target", &format!("1 {target} alpn=h2"));
        // The hint is in the record after the target's.
        rule("both", &format!("1 {target}"));
        rule("both", &format!("2 . ipv4hint={hint}"));
        rule("miss", "1 other.example ipv4hint=203.0.113.10");
        rule("root", "1 . alpn=h2");
        // A value that can't be encoded is left out of the answer, and so is its target.
        rule("left-out", &format!("1 {target} port=invalid"));
        rule("left-out", "2 . alpn=h2");
        // Past 512 bytes together: cut off for a client without EDNS.
        for n in 1..=3 {
            let alpn = "x".repeat(200 + n);
            rule("long", &format!("{n} {target} alpn={alpn}"));
            rule("long-hints", &format!("{n} {target} alpn={alpn}"));
        }
        // More addresses than the record's preview holds, the trials' last.
        for n in 1..=4 {
            rule("long-hints", &format!("{} . ipv4hint=192.0.2.{n}", n + 3));
        }
        rule("long-hints", &format!("8 . ipv4hint={hint}"));
    }
    let block = |id: &'static str, rules: &[String]| {
        let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
        (id, bundle(id, BundlePurpose::Block, &rules))
    };
    set_bundles(
        env.edge(),
        vec![
            block("rw", &rules),
            block("t-target", &target_rules),
            block("t-both", &both_rules),
            block("t-other-type", &other_rules),
        ],
    );

    for (qtype, type_name) in [(65, "HTTPS"), (64, "SVCB")] {
        let target = format!("svc.target-{qtype}.example");
        for label in ["miss", "root", "left-out"] {
            let m = udp_q(env.dns(), &Q::new(&format!("{label}-{qtype}.rw.example"), qtype)).await;
            assert_eq!((m.rcode, m.types()), (0, vec![qtype]), "{label}");
            let rec = env.q_record(&format!("{label}-{qtype}.rw.example")).await;
            assert!(rec.get("trials").is_none(), "{label}: no trial matched: {rec}");
        }
        for (label, records, both) in [
            ("target", 1, "svcb"),
            ("both", 2, "svcb_hint"),
            ("long", 0, "svcb"),
            ("long-hints", 0, "svcb_hint"),
        ] {
            let name = format!("{label}-{qtype}.rw.example");
            let cut_off = records == 0;
            let q = Q::new(&name, qtype);
            let m = udp_q(env.dns(), &if cut_off { q.no_opt() } else { q }).await;
            assert_eq!((m.rcode, m.tc), (0, cut_off), "{name}");
            if !cut_off {
                assert_eq!(m.types(), vec![qtype; records], "{name}");
            }
            let rec = env.q_record(&name).await;
            assert_eq!(rec["qtype"], type_name, "{name}: {rec}");
            assert!(
                rec.get("trial_only").is_none(),
                "{name}: a rewrite is logged anyway: {rec}"
            );
            assert_eq!(rec["decision"], "rewrite", "{name}: {rec}");
            assert_eq!(rec["reason"]["bundle"], "rw", "{name}: {rec}");
            assert_eq!(rec["reason"]["stage"], "query", "{name}: {rec}");
            // A reply cut off isn't logged: the record still says what the target was, and
            // whether the preview holds every value.
            assert_eq!(rec["response"].is_string(), !cut_off, "{name}: {rec}");
            assert_eq!(rec["targets"], json!([target]), "{name}: {rec}");
            assert_eq!(rec["truncated"], label == "long-hints", "{name}: {rec}");
            let trials: Vec<_> = rec["trials"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| (t["bundle"].as_str().unwrap(), t["stage"].as_str().unwrap()))
                .collect();
            assert_eq!(
                trials,
                vec![("t-target", "svcb"), ("t-both", both)],
                "{name}: {rec}"
            );
        }
    }
    // A root target is no name to check or log.
    let rec = env.q_record("root-65.rw.example").await;
    assert_eq!(rec["targets"], json!([]), "{rec}");
    assert!(rec["trials"].as_array().is_none_or(Vec::is_empty), "{rec}");
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rewrites_host_mappings_and_cname_rewrites() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["rw", "hosts"]);
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            (
                "rw",
                bundle(
                    "rw",
                    BundlePurpose::Block,
                    &[
                        "||a.example^$dnsrewrite=NOERROR;A;192.0.2.1",
                        "||txt.example^$dnsrewrite=NOERROR;TXT;hello",
                        "||ptr.example^$dnsrewrite=NOERROR;PTR;host.test.",
                        "||mx.example^$dnsrewrite=NOERROR;MX;10 mail.test",
                        "||srv.example^$dnsrewrite=NOERROR;SRV;1 2 5060 sip.test",
                        "||c.example^$dnsrewrite=NOERROR;CNAME;target.example",
                        "||local-alias.example^$dnsrewrite=NOERROR;CNAME;app.localhost",
                        "||missing-alias.example^$dnsrewrite=NOERROR;CNAME;missing.test",
                    ],
                ),
            ),
            (
                "hosts",
                bundle_fmt(
                    "hosts",
                    BundlePurpose::Block,
                    &["192.0.2.10 mapped.example"],
                    picket_rules::formats::Format::Hosts,
                ),
            ),
        ],
    );
    let addr = env.dns();
    let m = udp_q(addr, &Q::new("a.example", 1)).await;
    assert_eq!(m.ips(), vec!["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]);
    assert_eq!(m.ttls(), vec![10], "rewrites use block_response.ttl");
    let rec = env.q_record("a.example").await;
    assert_eq!(rec["decision"], "rewrite");
    assert!(rec["response"].is_string(), "a reply the edge made is logged");
    // A rewrite of another type answers NOERROR with no records.
    let m = udp_q(addr, &Q::new("a.example", 28)).await;
    assert_eq!((m.rcode, m.answers.len()), (0, 0));
    let m = udp_q(addr, &Q::new("txt.example", 16)).await;
    assert_eq!(m.types(), vec![16]);
    for (name, qtype, fields, target) in [
        ("ptr.example", 12, vec![], "host.test"),
        ("mx.example", 15, vec![0, 10], "mail.test"),
        ("srv.example", 33, vec![0, 1, 0, 2, 0x13, 0xC4], "sip.test"),
    ] {
        let m = udp_q(addr, &Q::new(name, qtype)).await;
        let rdata = [fields, wire(target)].concat();
        assert_eq!(m.answers, [(name.to_owned(), qtype, 10, rdata)]);
    }
    // A CNAME rewrite: the CNAME plus the target's records under the original question.
    let m = udp_q(addr, &Q::new("c.example", 1)).await;
    assert_eq!(m.types(), vec![5, 1]);
    assert_eq!(m.qname, "c.example");
    assert_eq!(up.seen()[0].msg.qname, "target.example");
    let rec = env.q_record("c.example").await;
    assert_eq!(rec["decision"], "rewrite");
    assert!(rec["answer_id"].is_string(), "the target's answer is referenced");
    assert!(rec["response"].is_string());
    let before = up.count();
    let local = udp_q(addr, &Q::new("local-alias.example", 28)).await;
    assert_eq!(local.types(), vec![5, 28]);
    assert_eq!(local.ips(), vec!["::1".parse::<std::net::IpAddr>().unwrap()]);
    let missing = udp_q(addr, &Q::new("missing-alias.example", 1)).await;
    assert_eq!((missing.rcode, missing.types()), (3, vec![5]));
    // CNAME and ANY questions get the alias alone: its target isn't looked up.
    for alias in ["missing-alias.example", "c.example"] {
        for qtype in [5, 255] {
            let m = udp_q(addr, &Q::new(alias, qtype)).await;
            assert_eq!(
                (m.rcode, m.types(), m.authority.len()),
                (0, vec![5], 0),
                "{alias} {qtype}"
            );
        }
    }
    assert_eq!(up.count(), before);
    // A host-IP mapping under null_ip: A with its address (a rewrite), AAAA gets ::.
    let m = udp_q(addr, &Q::new("mapped.example", 1)).await;
    assert_eq!(m.ips(), vec!["192.0.2.10".parse::<std::net::IpAddr>().unwrap()]);
    assert!(m.ede().is_empty());
    assert_eq!(env.q_record("mapped.example").await["decision"], "rewrite");
    let m = udp_q(addr, &Q::new("mapped.example", 28)).await;
    assert_eq!(m.ips(), vec!["::".parse::<std::net::IpAddr>().unwrap()]);
    assert_eq!(m.ede_codes(), vec![15, 4]);
    env.shutdown().await;
}

/// A host-IP mapping is answered with its addresses (a rewrite) exactly where core's attribution
/// says so (`picket_rules::matcher::host_mapping_rewrites`, decision record 0025), and otherwise
/// blocked as any rule blocks: for IPv4, IPv6, both and IPv4-mapped mappings, address and other
/// question types, under the null IP block response and two others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_mappings_answer_as_core_attributes_them() {
    use picket_rules::matcher::host_mapping_rewrites;
    use std::net::IpAddr;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    merge(
        &mut cfg,
        json!({"profiles": {
            "default": {"upstream_group": "g", "block": ["hosts"]},
            "nx": {"upstream_group": "g", "block": ["hosts"], "block_response": {"type": "nxdomain"}},
            "cu": {"upstream_group": "g", "block": ["hosts"], "block_response": {"type": "custom_ip", "ipv4": "192.0.2.99"}},
        }}),
    );
    let env = start(cfg.clone(), |_| {}).await;
    let mappings: [(&str, &[&str]); 4] = [
        ("v4.example", &["192.0.2.10"]),
        ("v6.example", &["2001:db8::10"]),
        ("both.example", &["192.0.2.11", "2001:db8::11"]),
        ("mapped.example", &["::ffff:192.0.2.12"]),
    ];
    let lines: Vec<String> = mappings
        .iter()
        .flat_map(|(name, ips)| ips.iter().map(move |ip| format!("{ip} {name}")))
        .collect();
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    set_bundles(
        env.edge(),
        vec![(
            "hosts",
            bundle_fmt(
                "hosts",
                BundlePurpose::Block,
                &lines,
                picket_rules::formats::Format::Hosts,
            ),
        )],
    );
    for profile in ["default", "nx", "cu"] {
        if profile != "default" {
            let mut c = cfg.clone();
            c["lan"] = profile.into();
            env.set_config(&c).await;
        }
        for (name, ips) in mappings {
            let ips: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
            for (qtype, text) in [(1u16, "A"), (28, "AAAA"), (15, "MX"), (65, "HTTPS")] {
                let m = udp_q(env.dns(), &Q::new(name, qtype)).await;
                let rec = env
                    .q_record_where(name, |r| r["qtype"] == text && r["profile"] == profile)
                    .await;
                let what = format!("{profile} {name} {text}");
                let explained = picket_edge::dns::explain::explain(
                    Arc::clone(env.edge()),
                    json!({"name": name, "type": text}),
                )
                .await
                .unwrap();
                assert_eq!(explained["decision"], rec["decision"], "{what}: {explained}");
                assert_eq!(
                    explained["decided_by"]["outcome"]["host_mapping"],
                    json!(ips),
                    "{what}: the mapping stays visible"
                );
                if host_mapping_rewrites(qtype, &ips, profile == "default") {
                    let family: Vec<IpAddr> = ips
                        .iter()
                        .copied()
                        .filter(|ip| ip.is_ipv4() == (qtype == 1))
                        .collect();
                    assert_eq!(rec["decision"], "rewrite", "{what}");
                    assert_eq!((m.rcode, m.ips()), (0, family), "{what}");
                    assert!(m.ede().is_empty(), "{what}");
                } else {
                    assert_eq!(rec["decision"], "block", "{what}");
                    assert_eq!(rec["reason"]["step"], 3, "{what}");
                    assert!(rec["reason"]["block_id"].is_string(), "{what}");
                    assert!(m.ede_codes().contains(&15), "{what}");
                }
            }
        }
    }
    assert_eq!(up.count(), 0, "mappings never touch upstreams");
    env.shutdown().await;
}

/// The SvcParams of an HTTPS/SVCB RDATA whose target is the root: (key, value) in wire order.
fn svc_params(d: &[u8]) -> Vec<(u16, Vec<u8>)> {
    assert_eq!(d[2], 0, "target .");
    let mut at = 3;
    let mut out = vec![];
    while at < d.len() {
        let key = u16::from_be_bytes([d[at], d[at + 1]]);
        let len = usize::from(u16::from_be_bytes([d[at + 2], d[at + 3]]));
        out.push((key, d[at + 4..at + 4 + len].to_vec()));
        at += 4 + len;
    }
    out
}

/// HTTPS and SVCB rewrites whose keys, sorted by name as the rule stores them, aren't in key
/// order (`alpn ipv4hint port` is keys 1 4 3; `mandatory` is 0): each answers with its record,
/// every parameter in increasing key order on the wire (RFC 9460 §2.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn svcb_rewrites_answer_in_key_order() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["rw"]);
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![(
            "rw",
            bundle(
                "rw",
                BundlePurpose::Block,
                &[
                    "||https-rw.example^$dnsrewrite=NOERROR;HTTPS;1 . port=8443 ipv4hint=192.0.2.1 alpn=h2\\,h3",
                    "||svcb-rw.example^$dnsrewrite=NOERROR;SVCB;2 . mandatory=alpn\\,port ipv6hint=2001:db8::1 alpn=h3 port=853",
                    "||one-rw.example^$dnsrewrite=NOERROR;HTTPS;1 . ech=AQID",
                    "||none-rw.example^$dnsrewrite=NOERROR;HTTPS;1 .",
                ],
            ),
        )],
    );
    let addr = env.dns();
    let m = udp_q(addr, &Q::new("https-rw.example", 65)).await;
    assert_eq!((m.rcode, m.types()), (0, vec![65]));
    assert_eq!(
        svc_params(&m.answers[0].3),
        vec![
            (1, b"\x02h2\x02h3".to_vec()),
            (3, 8443u16.to_be_bytes().to_vec()),
            (4, vec![192, 0, 2, 1]),
        ]
    );
    assert_eq!(env.q_record("https-rw.example").await["decision"], "rewrite");
    let m = udp_q(addr, &Q::new("svcb-rw.example", 64)).await;
    assert_eq!((m.rcode, m.types()), (0, vec![64]));
    let p = svc_params(&m.answers[0].3);
    assert_eq!(p.iter().map(|(k, _)| *k).collect::<Vec<_>>(), vec![0, 1, 3, 6]);
    assert_eq!(p[0].1, vec![0, 1, 0, 3], "mandatory lists alpn and port");
    assert_eq!(p[2].1, 853u16.to_be_bytes().to_vec());
    let v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    assert_eq!(p[3].1, v6.octets().to_vec());
    let m = udp_q(addr, &Q::new("one-rw.example", 65)).await;
    assert_eq!(svc_params(&m.answers[0].3), vec![(5, vec![1, 2, 3])]);
    let m = udp_q(addr, &Q::new("none-rw.example", 65)).await;
    assert_eq!(m.types(), vec![65]);
    assert!(svc_params(&m.answers[0].3).is_empty());
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn special_names_forward_zones_and_any() {
    let local = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.168.1.50", 60)]))
    })
    .await;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = base_config(
        json!({
            "g": {"upstreams": ["up1"], "strategy": "failover", "optimistic": true},
            "local": {"upstreams": ["dnsmasq"], "strategy": "failover", "optimistic": false},
        }),
        json!({"up1": plain_upstream(&up, "udp"), "dnsmasq": plain_upstream(&local, "udp")}),
    );
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    cfg["core"] = json!({"names": ["picket.home.arpa"], "addresses": ["192.168.1.5", "fd00::5"]});
    cfg["profiles"]["default"]["forward_zones"] =
        json!(["localdomain", "lan-reverse", "lab", "private", "home", "mdns"]);
    cfg["forward_zones"] = json!({
        "localdomain": {"zone": "localdomain", "group": "local"},
        "lan-reverse": {"zone": "1.168.192.in-addr.arpa", "group": "local", "fallback": "default"},
        "home": {"zone": "lab.home.arpa", "group": "local", "fallback": "default"},
        "mdns": {"zone": "lab.local", "group": "local", "fallback": "default"},
        "lab": {"zone": "lab.test", "group": "local", "fallback": "default"},
        "private": {"zone": "something", "group": "local"},
    });
    cfg["profiles"]["default"]["block"] = json!(["aliases"]);
    let cfg2 = cfg.clone();
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![(
            "aliases",
            bundle(
                "aliases",
                BundlePurpose::Block,
                &[
                    "||alias.example^$dnsrewrite=NOERROR;CNAME;build.lab.test",
                    "||failed-alias.example^$dnsrewrite=NOERROR;CNAME;offline.lab.test",
                ],
            ),
        )],
    );
    let addr = env.dns();
    for n in [
        "onion",
        "hidden.ONION",
        "invalid",
        "app.InVaLiD",
        "test",
        "other.TeSt",
    ] {
        let m = udp_q(addr, &Q::new(n, 1)).await;
        assert_eq!(m.rcode, 3, "{n}");
    }
    for n in ["LocalHost", "app.LOCALHOST"] {
        for (qt, want) in [(1, "127.0.0.1"), (28, "::1")] {
            let m = udp_q(addr, &Q::new(n, qt)).await;
            assert_eq!(m.ips(), vec![want.parse::<std::net::IpAddr>().unwrap()]);
        }
        let m = udp_q(addr, &Q::new(n, 16)).await;
        assert_eq!(m.rcode, 0);
        assert!(m.types().is_empty());
    }
    // RFC 9462: a client asking for the resolver's own encrypted DNS learns nothing of the upstream's.
    for n in ["_dns.resolver.arpa", "resolver.arpa"] {
        for qt in [64, 1] {
            let m = udp_q(addr, &Q::new(n, qt)).await;
            assert_eq!((m.rcode, m.types()), (0, vec![]), "{n} {qt}");
        }
    }
    assert_eq!(up.count(), 0);
    assert_eq!(local.count(), 0);
    for n in ["lab.test", "build.lab.test", "printer.something"] {
        assert_eq!(
            udp_q(addr, &Q::new(n, 1)).await.ips(),
            vec!["192.168.1.50".parse::<std::net::IpAddr>().unwrap()]
        );
    }
    assert_eq!(up.count(), 0);
    let alias = udp_q(addr, &Q::new("alias.example", 1)).await;
    assert_eq!(alias.types(), vec![5, 1]);
    assert_eq!(
        alias.ips(),
        vec!["192.168.1.50".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(up.count(), 0);
    for name in ["lookaliketest", "notonion", "onion.example", "localhost.example"] {
        assert_eq!(udp_q(addr, &Q::new(name, 1)).await.rcode, 0, "{name}");
        assert_eq!(up.seen().last().unwrap().msg.qname, name);
    }
    // The edge's own name and *.name answer with its address on the client's network.
    for n in ["dns.home.arpa", "strict.dns.home.arpa"] {
        let m = udp_q(addr, &Q::new(n, 1)).await;
        assert_eq!(
            m.ips(),
            vec!["127.255.255.254".parse::<std::net::IpAddr>().unwrap()],
            "{n}"
        );
        assert!(m.aa);
    }
    // Core's name answers with core's addresses; nothing under it does.
    for (qt, want) in [(1, vec!["192.168.1.5"]), (28, vec!["fd00::5"]), (65, vec![])] {
        let m = udp_q(addr, &Q::new("Picket.home.arpa", qt)).await;
        let want: Vec<std::net::IpAddr> = want.iter().map(|a| a.parse().unwrap()).collect();
        assert_eq!((m.rcode, m.ips()), (0, want), "{qt}");
    }
    assert_eq!(udp_q(addr, &Q::new("a.picket.home.arpa", 1)).await.rcode, 3);
    // home.arpa and local names: NXDOMAIN.
    assert_eq!(udp_q(addr, &Q::new("nas.home.arpa", 1)).await.rcode, 3);
    assert_eq!(udp_q(addr, &Q::new("printer.local", 1)).await.rcode, 3);
    // Private-range PTR: NXDOMAIN unless a zone covers it.
    assert_eq!(udp_q(addr, &Q::new("5.0.0.10.in-addr.arpa", 12)).await.rcode, 3);
    let m = udp_q(addr, &Q::new("5.1.168.192.in-addr.arpa", 12)).await;
    assert_eq!(m.rcode, 0);
    // A forward zone goes to its group; the client's DO is kept.
    let m = udp_q(addr, &Q::new("nas.localdomain", 1).dnssec()).await;
    assert_eq!(m.ips(), vec!["192.168.1.50".parse::<std::net::IpAddr>().unwrap()]);
    assert!(
        local
            .seen()
            .iter()
            .any(|s| s.msg.qname == "nas.localdomain" && s.msg.opt.as_ref().unwrap().do_bit)
    );
    assert_eq!(env.q_record("nas.localdomain").await["reason"]["kind"], "forward");
    // Test an explicit .test zone while the private server is healthy.
    let mut apex = cfg2.clone();
    apex["forward_zones"]["lab"]["zone"] = "test".into();
    let apex_env = start(apex, |_| {}).await;
    let before = up.count();
    for name in ["test", "fresh.test"] {
        let reply = udp_q(apex_env.dns(), &Q::new(name, 1)).await;
        assert_eq!(
            reply.ips(),
            vec!["192.168.1.50".parse::<std::net::IpAddr>().unwrap()],
            "{name} returned RCODE {}",
            reply.rcode
        );
    }
    assert_eq!(up.count(), before);
    apex_env.shutdown().await;
    // A zone whose group is down: `fallback: none` answers SERVFAIL; `default` uses the profile's
    // group.
    local.set(|_m: &Msg, _q: &[u8]| Act::Drop);
    assert_eq!(udp_q(addr, &Q::new("x.localdomain", 1)).await.rcode, 2);
    let before = up.count();
    for n in [
        "failed.lab.test",
        "failed.something",
        "failed-alias.example",
        "failed.lab.local",
        "failed.lab.home.arpa",
        "20.1.168.192.in-addr.arpa",
    ] {
        assert_eq!(udp_q(addr, &Q::new(n, 1)).await.rcode, 2);
    }
    assert_eq!(up.count(), before);
    // A CNAME target that fails to resolve: the record keeps the cause its EDE 23 carried and
    // no answering upstream.
    let m = udp_q(addr, &Q::new("failed-alias.example", 1)).await;
    let rec = env.q_record("failed-alias.example").await;
    assert_eq!(rec["decision"], "servfail");
    assert_eq!(rec["upstream"]["upstream"], json!(null));
    let cause = rec["upstream"]["cause"].as_str().unwrap();
    assert_eq!(m.ede(), vec![(23, format!("cause={cause}"))]);
    let mut c2 = cfg2.clone();
    c2["forward_zones"]["localdomain"]["fallback"] = "default".into();
    env.set_config(&c2).await;
    let m = udp_q(env.dns(), &Q::new("y.localdomain", 1)).await;
    assert_eq!(
        m.ips(),
        vec!["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]
    );
    let addr = env.dns();
    // ANY: the RFC 8482 answer, no upstream query.
    let before = up.count();
    let m = udp_q(addr, &Q::new("example.org", 255)).await;
    assert_eq!(m.types(), vec![13]);
    assert_eq!(up.count(), before);
    // A public name goes to the default group.
    assert_eq!(udp_q(addr, &Q::new("example.net", 1)).await.rcode, 0);
    assert_eq!(up.seen().last().unwrap().msg.qname, "example.net");
    env.shutdown().await;
}

/// Issue #2529: an upstream's SERVFAIL is an answer: allowed, with the reply. Core shows the reason the
/// upstream gave in it, and `blocked_and_problems` keeps the record, as the site didn't open. Nor does one that
/// the upstream blocks, with a code or an unsigned null address, also when the answer comes from the cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstreams_servfail_is_logged_as_its_answer() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        let rcode = match m.qname.as_str() {
            "broken.example" => 2,
            "refused.example" => 5,
            "null.example" | "open.example" | "signed.example" => 0,
            _ => 3,
        };
        let ede = match m.qname.as_str() {
            "broken.example" => vec![(9, String::new())],
            "denied.example" => vec![(17, String::new())],
            _ => vec![],
        };
        let answers = match m.qname.as_str() {
            "null.example" => vec![a("null.example", "0.0.0.0", 60)],
            "signed.example" => vec![a("signed.example", "0.0.0.0", 60), rrsig("signed.example", 1, 60)],
            "open.example" => vec![
                a("open.example", "0.0.0.0", 60),
                a("open.example", "192.0.2.7", 60),
            ],
            _ => vec![],
        };
        Act::Answer(Ans {
            rcode,
            ede,
            answers,
            ..Default::default()
        })
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["query_log"] = "blocked_and_problems".into();
    let env = start(cfg, |_| {}).await;
    for (name, rcode, text) in [
        ("gone.example", 3, ""),
        ("open.example", 0, ""),
        ("signed.example", 0, ""),
        ("broken.example", 2, "SERVFAIL"),
        ("refused.example", 5, "REFUSED"),
        ("denied.example", 3, "NXDOMAIN"),
        ("null.example", 0, "NOERROR"),
    ] {
        assert_eq!(udp_q(env.dns(), &Q::new(name, 1)).await.rcode, rcode, "{name}");
        if text.is_empty() {
            continue;
        }
        let rec = env.q_record(name).await;
        assert_eq!(
            (&rec["decision"], &rec["rcode"]),
            (&json!("allow"), &json!(text)),
            "{rec}"
        );
        assert_eq!(rec["upstream"]["upstream"], "up1", "{rec}");
        assert!(rec["answer_id"].is_string(), "core gets the reply: {rec}");
    }
    assert_eq!(udp_q(env.dns(), &Q::new("null.example", 1)).await.rcode, 0);
    let cached = || {
        let records = env.q_records();
        records
            .iter()
            .any(|r| r["qname"] == "null.example" && r["upstream"]["cached"] == true)
    };
    assert!(wait_until(T, cached).await, "a cached block is kept too");
    for plain in ["gone.example", "open.example", "signed.example"] {
        assert!(!env.q_records().iter().any(|r| r["qname"] == plain), "{plain}");
    }
    env.shutdown().await;
}

/// The answers under way at a stop still go out, and their records are kept for core.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_keeps_the_records_of_the_answers_under_way() {
    let closed = Arc::new(tokio::sync::Semaphore::new(0));
    let hold = Arc::clone(&closed);
    let up =
        FakeUpstream::plain(move |m: &Msg, q: &[u8]| Act::Hold(hold.clone(), Box::new(ok_upstream()(m, q))))
            .await;
    let env = start(one_upstream(&up, "udp"), patient).await;
    let addr = env.dns();
    let clients: Vec<_> = (0..8)
        .map(|i| tokio::spawn(async move { udp_q(addr, &Q::new(&format!("n{i}.example"), 1)).await.rcode }))
        .collect();
    assert!(wait_until(T, || up.count() >= 8).await);
    let Env { core, _d: d, r } = env;
    // The upstream answers once nothing listens any more (over UDP, the answers under way hold the socket).
    let answer = async {
        assert!(wait_until(T, || std::net::TcpListener::bind(addr).is_ok()).await);
        closed.add_permits(8);
    };
    tokio::join!(r.shutdown(), answer);
    for c in clients {
        assert_eq!(c.await.unwrap(), 0);
    }
    let options = Options {
        config: Some(d.config.clone()),
        data_dir: Some(d.data.clone()),
        runtime_dir: d.run.clone(),
    };
    let r = service::start(options, tuning(&d), |_| {}).await.unwrap();
    let logged = || {
        core.with(|s| {
            let names = s
                .logs
                .iter()
                .filter(|l| l["t"] == "q")
                .map(|l| l["qname"].to_string());
            names.collect::<std::collections::BTreeSet<_>>().len()
        })
    };
    assert!(wait_until(T, || logged() == 8).await, "{} of 8 answers", logged());
    r.shutdown().await;
}

/// Issue #2589: the proof of a signed alias made from a wildcard reaches a client that validates, from
/// the upstream and from the cache alike, when the alias's target is in another zone and has no data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wildcard_aliass_proof_reaches_the_client_fresh_and_cached() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        let nsec = |owner: &str| Rr {
            owner: owner.into(),
            rtype: 47,
            ttl: 300,
            // The next name, and a type bitmap with A.
            rdata: [wire("z.example"), vec![0, 1, 0x40]].concat(),
        };
        Act::Answer(Ans {
            answers: vec![cname(&m.qname, "host.target.test", 300), rrsig(&m.qname, 5, 300)],
            authority: vec![
                nsec("a.example.com"),
                rrsig("a.example.com", 47, 300),
                soa("target.test", 300, 300),
            ],
            opt: true,
            ..Default::default()
        })
    })
    .await;
    let env = start(one_upstream(&up, "udp"), |_| {}).await;
    let q = Q::new("www.example.com", 28).dnssec();
    for from in ["the upstream", "the cache"] {
        let m = udp_q(env.dns(), &q).await;
        let types: Vec<(String, u16)> = m.authority.iter().map(|r| (r.0.clone(), r.1)).collect();
        let want = [("a.example.com", 47), ("a.example.com", 46), ("target.test", 6)];
        assert_eq!(types, want.map(|(n, t)| (n.to_owned(), t)), "from {from}");
        assert_eq!(m.types(), vec![5, 46], "from {from}");
    }
    assert_eq!(up.count(), 1);
    env.shutdown().await;
}

/// Issue #2597: a client that validates itself (CD) gets the NSEC3 of a denial whose SOA has an owner that
/// is no zone, from the upstream and from the cache alike. A recorded reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_proof_of_an_soas_signer_reaches_a_client_that_validates() {
    let recorded: Vec<u8> = include_str!("../../../fixtures/wire/parent-signed-soa.txt")
        .lines()
        .find_map(|l| l.strip_prefix("answer "))
        .unwrap()
        .as_bytes()
        .chunks(2)
        .map(|h| u8::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap())
        .collect();
    let up = FakeUpstream::plain(move |_m: &Msg, q: &[u8]| {
        let mut r = recorded.clone();
        r[..2].copy_from_slice(&q[..2]);
        Act::Raw(r)
    })
    .await;
    let env = start(one_upstream(&up, "tcp"), |_| {}).await;
    let mut q = Q::new("www.digicert.com", 65).dnssec();
    q.cd = true;
    let mut replies = vec![];
    for _ in 0..2 {
        let m = udp_q(env.dns(), &q).await;
        let types: Vec<u16> = m.authority.iter().map(|r| r.1).collect();
        assert_eq!((m.rcode, types), (0, vec![6, 46, 50, 46]));
        replies.push(
            m.authority
                .into_iter()
                .map(|r| (r.0, r.1, r.3))
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(replies[0], replies[1], "the cached proof is the fresh one");
    assert_eq!(up.count(), 1);
    env.shutdown().await;
}

/// Issue #2516: the rule `manual-allow` starts with lets the NAT64 name's answers pass a list of
/// reserved networks, as FireHOL level 1 is, for that name alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_nat64_name_passes_a_list_of_reserved_networks() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![
            a(&m.qname, "192.0.0.170", 60),
            a(&m.qname, "192.0.0.171", 60),
        ]))
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["reserved"]);
    cfg["profiles"]["default"]["allow"] = json!(["allow-common"]);
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            (
                "reserved",
                bundle("reserved", BundlePurpose::Block, &["192.0.0.0/24"]),
            ),
            (
                "allow-common",
                bundle("allow-common", BundlePurpose::Allow, &["|ipv4only.arpa^"]),
            ),
        ],
    );
    let m = udp_q(env.dns(), &Q::new("ipv4only.arpa", 1)).await;
    let want = ["192.0.0.170", "192.0.0.171"].map(|a| a.parse::<std::net::IpAddr>().unwrap());
    assert_eq!(m.ips(), want);
    // Core raises its warning for a blocked record.
    let rec = env.q_record("ipv4only.arpa").await;
    assert_eq!(
        (&rec["decision"], &rec["reason"]["step"]),
        (&json!("allow"), &json!(2))
    );
    for name in ["sub.ipv4only.arpa", "other.example"] {
        udp_q(env.dns(), &Q::new(name, 1)).await;
        assert_eq!(env.q_record(name).await["decision"], "block", "{name}");
    }
    env.shutdown().await;
}

/// Issue #2528: a forward zone's `default` fallback is for a group that is down. A server that answers
/// other names but not this one keeps the name to itself: the public upstream never hears of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_zone_falls_back_only_while_its_group_is_down() {
    let local = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        if m.qname.starts_with("dropped") {
            return Act::Drop;
        }
        let ttl = if m.qname.starts_with("old") { 1 } else { 60 };
        Act::Answer(Ans::records(vec![a(&m.qname, "192.168.1.50", ttl)]))
    })
    .await;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = base_config(
        json!({
            "g": {"upstreams": ["up1"], "strategy": "failover", "optimistic": true},
            "local": {"upstreams": ["dnsmasq"], "strategy": "failover", "optimistic": false},
        }),
        json!({"up1": plain_upstream(&up, "udp"), "dnsmasq": plain_upstream(&local, "udp")}),
    );
    cfg["profiles"]["default"]["forward_zones"] = json!(["lan"]);
    cfg["forward_zones"] = json!({"lan": {"zone": "corp.example", "group": "local", "fallback": "default"}});
    let env = start(cfg, |_| {}).await;
    let addr = env.dns();
    let private = vec!["192.168.1.50".parse::<std::net::IpAddr>().unwrap()];
    assert_eq!(udp_q(addr, &Q::new("a.corp.example", 1)).await.ips(), private);
    assert_eq!(udp_q(addr, &Q::new("dropped.corp.example", 1)).await.rcode, 2);
    assert_eq!(udp_q(addr, &Q::new("b.corp.example", 1)).await.ips(), private);
    assert_eq!(up.count(), 0, "{:?}", up.seen());
    // Names that the server leaves unanswered open its breaker too. It is still asked first, and its
    // answer closes the breaker.
    for i in 0..picket_edge::dns::upstream::BREAKER_FAILURES {
        udp_q(addr, &Q::new(&format!("dropped{i}.corp.example"), 1)).await;
    }
    assert!(env.edge().dns.pool.group_down("local"));
    assert_eq!(udp_q(addr, &Q::new("e.corp.example", 1)).await.ips(), private);
    assert!(!up.seen().iter().any(|s| s.msg.qname == "e.corp.example"));
    assert!(!env.edge().dns.pool.group_down("local"));
    assert_eq!(udp_q(addr, &Q::new("old.corp.example", 1)).await.ips(), private);
    // The server stops answering at all: once its breaker is open, the zone's names go to the
    // profile's group.
    local.set(|_m: &Msg, _q: &[u8]| Act::Drop);
    for i in 0..picket_edge::dns::upstream::BREAKER_FAILURES {
        udp_q(addr, &Q::new(&format!("down{i}.corp.example"), 1)).await;
    }
    let m = udp_q(addr, &Q::new("c.corp.example", 1)).await;
    assert_eq!(m.ips(), ["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]);
    // An expired answer of the zone's comes before the fallback, also when the server is due for a probe.
    // flaky-ok: a probe is due two seconds after the attempt for `c` failed, which takes 600 ms
    tokio::time::sleep(Duration::from_secs(3)).await;
    let asked = || {
        local
            .seen()
            .iter()
            .filter(|s| s.msg.qname == "old.corp.example")
            .count()
    };
    let before = asked();
    assert_eq!(udp_q(addr, &Q::new("old.corp.example", 1)).await.ips(), private);
    assert!(!up.seen().iter().any(|s| s.msg.qname == "old.corp.example"));
    assert!(asked() > before, "the probe asked the zone's server");
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dnssec_do_handling_per_group_kind() {
    // A signed answer: the A RRset with its RRSIG.
    let signed = |m: &Msg, _q: &[u8]| match m.qtype {
        1 => Act::Answer(Ans::records(vec![
            a(&m.qname, "192.0.2.80", 300),
            rrsig(&m.qname, 1, 300),
        ])),
        46 => Act::Answer(Ans::records(vec![rrsig(&m.qname, 1, 300)])),
        _ => Act::Answer(Ans::records(vec![])),
    };
    let dot = FakeUpstream::dot(signed).await;
    let plain = FakeUpstream::plain(signed).await;
    let mut cfg = base_config(
        json!({
            "g": {"upstreams": ["enc"], "strategy": "failover", "optimistic": true},
            "p": {"upstreams": ["pl"], "strategy": "failover", "optimistic": true},
        }),
        json!({"enc": tls_upstream(&dot, "dot"), "pl": plain_upstream(&plain, "udp")}),
    );
    cfg["profiles"]["plain"] = json!({"upstream_group": "p"});
    let env = start(cfg.clone(), |_| {}).await;
    let addr = env.dns();
    // Encrypted group: DO=1 upstream whatever the client set; DO=0 clients get no RRSIG,
    // DO=1 clients keep it; one upstream answer serves both.
    let m0 = udp_q(addr, &Q::new("signed.example", 1)).await;
    assert_eq!(
        m0.types(),
        vec![1],
        "unsolicited DNSSEC records stripped for DO=0"
    );
    let m1 = udp_q(addr, &Q::new("signed.example", 1).dnssec()).await;
    assert_eq!(m1.types(), vec![1, 46], "kept for DO=1");
    assert!(
        m1.opt.as_ref().unwrap().do_bit,
        "the reply's OPT carries the client's DO"
    );
    assert_eq!(dot.count(), 1, "one cached answer for both");
    let s = &dot.seen()[0];
    assert!(s.msg.opt.as_ref().unwrap().do_bit, "DO=1 to encrypted groups");
    assert_eq!(s.raw.len() % 128, 0, "DoT queries padded to 128 bytes");
    // A DO=0 query for type RRSIG keeps the records of the type asked for.
    let m = udp_q(addr, &Q::new("sigs.example", 46)).await;
    assert_eq!(m.types(), vec![46]);
    // A plain group keeps the client's DO.
    let mut c = cfg.clone();
    c["lan"] = "plain".into();
    env.set_config(&c).await;
    udp_q(env.dns(), &Q::new("p0.example", 1)).await;
    udp_q(env.dns(), &Q::new("p1.example", 1).dnssec()).await;
    let seen = plain.seen();
    let do_of = |n: &str| {
        seen.iter()
            .find(|s| s.msg.qname == n)
            .unwrap()
            .msg
            .opt
            .as_ref()
            .unwrap()
            .do_bit
    };
    assert!(!do_of("p0.example"));
    assert!(do_of("p1.example"));
    assert!(
        seen.iter().all(|s| s.raw.len() % 128 != 0 || s.raw.len() < 128),
        "plain queries aren't padded"
    );
    env.shutdown().await;
}

/// Core's rebuild (core.md §6) of the reply a `q` record describes, from its `answer` record as
/// the mock core received it, the way picket-core rebuilds it: the bytes the client got, with ID
/// 0 and the question lowercase (queries here use lowercase names). `stale` is the record's
/// `upstream.stale` with core's `stale_ttl` and the logged cause.
fn core_rebuild(env: &Env, rec: &Value, stale: Option<(u32, &str)>) -> Vec<u8> {
    use base64::Engine as _;
    let q: picket_api::logs::QueryRecord = serde_json::from_value(rec.clone()).unwrap();
    let id = q.answer_id.clone().expect("the record references an answer");
    let wire = env
        .core
        .with(|s| {
            s.logs
                .iter()
                .find(|l| l["t"] == "answer" && l["id"] == id.as_str())
                .map(|l| l["wire"].as_str().unwrap().to_owned())
        })
        .expect("the answer record shipped");
    let wire = base64::engine::general_purpose::STANDARD.decode(wire).unwrap();
    let value = picket_wire::CacheValue::from_logged_wire(
        &wire,
        std::time::SystemTime::now(),
        std::time::Instant::now(),
    )
    .unwrap();
    let to = picket_wire::ReplyTo::logged(
        value.question(),
        value.cd(),
        q.proto,
        q.dnssec_ok,
        q.edns.as_ref(),
        picket_wire::EDGE_UDP_PAYLOAD,
    );
    let p = picket_wire::ServeParams {
        age_s: q.age_s.unwrap_or(0),
        clamp: Default::default(),
        stale: stale.map(|(ttl, cause)| picket_wire::StaleServe { ttl, cause }),
    };
    let mut out = vec![0u8; 65_535];
    let r = picket_wire::rebuild_reply(&mut out, &to, &value, &p, q.tc).unwrap();
    out.truncate(r.len);
    out
}

/// `reply` with its ID zeroed, as core's rebuild writes it.
fn without_id(reply: &[u8]) -> Vec<u8> {
    let mut r = reply.to_vec();
    r[..2].copy_from_slice(&[0, 0]);
    r
}

/// Issue #192 (RFC 6672 §3.1): a DNAME substitution keeps its DNAME and CNAME for clients with
/// and without DO; only the unsolicited RRSIGs go for DO=0. A DNAME that came without its CNAME
/// gets one, synthesised at the DNAME's TTL. The upstream answer, the cached answer and core's
/// rebuild from the log agree.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dname_substitutions_keep_the_dname_for_every_client() {
    let up = FakeUpstream::dot(|m: &Msg, _q: &[u8]| {
        let target = m.qname.replace("old.example", "new.example");
        let mut answers = vec![
            dname("old.example", "new.example", 240),
            rrsig("old.example", 39, 240),
        ];
        if m.qname.starts_with("with-cname.") {
            answers.push(cname(&m.qname, &target, 240));
        }
        answers.push(a(&target, "192.0.2.7", 120));
        answers.push(rrsig(&target, 1, 120));
        Act::Answer(Ans::records(answers))
    })
    .await;
    let env = start(one_upstream(&up, "dot"), |_| {}).await;
    let addr = env.dns();
    for name in ["with-cname.old.example", "no-cname.old.example"] {
        let target = name.replace("old.example", "new.example");
        // The upstream answer (fresh), then the cached one, for DO=0 then DO=1: one upstream query
        // (encrypted group: DO=1 upstream) serves all three.
        for (dnssec, cached) in [(false, false), (false, true), (true, true)] {
            let q = if dnssec {
                Q::new(name, 1).dnssec()
            } else {
                Q::new(name, 1)
            };
            let reply = udp(addr, &q.bytes()).await.expect("UDP answer");
            let m = parse(&reply);
            assert_eq!(m.rcode, 0, "{name}");
            let kept: Vec<u16> = m.types().into_iter().filter(|t| *t != 46).collect();
            assert_eq!(kept, vec![39, 5, 1], "{name} DO={dnssec}: DNAME, CNAME, A");
            let sigs = m.types().iter().filter(|t| **t == 46).count();
            assert_eq!(sigs, if dnssec { 2 } else { 0 }, "{name} DO={dnssec}");
            assert_eq!(
                cnames(&reply),
                vec![(name.to_owned(), target.clone())],
                "{name}: the CNAME the DNAME synthesises"
            );
            let cn = m.answers.iter().find(|r| r.1 == 5).unwrap();
            let dn = m.answers.iter().find(|r| r.1 == 39).unwrap();
            assert_eq!(cn.2, dn.2, "{name}: the CNAME has the DNAME's TTL");
            assert!(dn.2 <= 240 && dn.2 > 230, "{name}: {}", dn.2);
            assert_eq!(m.ips(), vec!["192.0.2.7".parse::<std::net::IpAddr>().unwrap()]);
            // Core rebuilds the same reply from the log.
            let rec = env
                .q_record_where(name, |r| r["do"] == dnssec && r["upstream"]["cached"] == cached)
                .await;
            assert_eq!(
                core_rebuild(&env, &rec, None),
                without_id(&reply),
                "{name} DO={dnssec} cached={cached}"
            );
        }
    }
    assert_eq!(up.count(), 2, "one upstream query per name");
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_edns_options_are_never_forwarded() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let env = start(one_upstream(&up, "udp"), |_| {}).await;
    let mut q = Q::new("ecs.example", 1);
    // A Client Subnet option (code 8) and a cookie (code 10).
    q.options = vec![
        (8, vec![0, 1, 24, 0, 192, 0, 2]),
        (10, vec![1, 2, 3, 4, 5, 6, 7, 8]),
    ];
    udp_q(env.dns(), &q).await;
    let s = &up.seen()[0];
    assert!(s.msg.opt.as_ref().unwrap().options.is_empty(), "{:?}", s.msg.opt);
    env.shutdown().await;
}

/// What the edge logs under `filter` when clients of its DoT and DoH listeners send an invalid
/// server name (16,000 bytes, longer once escaped) and an HTTP/2 PING ack nobody asked for.
async fn logged_for_hostile_clients(filter: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tracing_subscriber::fmt::format::format;
    use tracing_subscriber::util::SubscriberInitExt as _;

    let log = tempfile::NamedTempFile::new().unwrap();
    let file = log.reopen().unwrap();
    let _log = picket_edge::diag::subscriber(
        filter.parse().unwrap(),
        format(),
        false,
        std::sync::Mutex::new(file),
    )
    .set_default();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    let signer = support::CsrSigner::new(&["dns.home.arpa"], (2026, 1, 1));
    cfg["listeners"] = json!([
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    let core = MockCore::start().await;
    core.with(|s| s.csr_signer = Some(signer.clone()));
    let env = start_with_core(core, cfg, |_| {}).await;
    let edge = Arc::clone(env.edge());
    assert!(
        wait_until(T, || ["lan-dot", "lan-doh"].iter().all(|l| edge
            .dns
            .certs
            .slot(l)
            .is_some_and(|s| s.has_cert())
            && !edge.dns.listeners.local_addrs(l).is_empty()))
        .await,
        "certificates from core, listeners bound"
    );

    // Refused, as it offers no TLS 1.3: the name has been read by then.
    let hello = tls12_client_hello(&format!("not_valid%name{}", "\u{1}".repeat(16_000)));
    refused_hello("127.0.0.1", env.addr("lan-dot"), &hello).await;

    let mut h2 = tls_handshake(
        env.addr("lan-doh"),
        "dns.home.arpa",
        &signer.ca_cert_pem,
        &[b"h2"],
        rustls::DEFAULT_VERSIONS,
    )
    .await
    .unwrap();
    let ping = |flags: u8, data: &[u8; 8]| [&[0, 0, 8, 6, flags, 0, 0, 0, 0][..], data].concat();
    let sent = [
        &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
        &[0, 0, 0, 4, 0, 0, 0, 0, 0],
        &ping(1, b"unasked!"),
        &ping(0, b"answerme"),
    ]
    .concat();
    h2.write_all(&sent).await.unwrap();
    // The reply to the second PING: the first has been read by then.
    let mut got = Vec::new();
    while !got.windows(8).any(|w| w == b"answerme") {
        let n = tokio::time::timeout(T, h2.read_buf(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0, "closed before the PING was answered");
    }
    env.shutdown().await;
    // Each line as the edge's writer sends it on.
    let raw = std::fs::read_to_string(log.path()).unwrap();
    raw.split_inclusive('\n')
        .map(|l| String::from_utf8(picket_edge::diag_log::redacted(l.as_bytes())).unwrap())
        .collect()
}

/// An unauthenticated client can't put lines in the log by default (#1871). On one thread, so
/// the log lines of the edge's tasks reach this test's subscriber.
#[tokio::test]
async fn clients_cant_write_to_the_log_by_default() {
    let log = logged_for_hostile_clients(picket_edge::diag::DEFAULT_LOG_FILTER).await;
    assert!(!log.contains("SNI") && !log.contains("not_valid"), "{log}");
    assert!(!log.contains("PING"), "{log}");
}

/// With the dependencies' warnings turned back on, what a client sends is logged, but capped.
#[tokio::test]
async fn a_line_a_client_makes_long_is_capped() {
    let log = logged_for_hostile_clients("warn").await;
    let sni = log
        .split_inclusive('\n')
        .find(|l| l.contains("Illegal SNI hostname received"))
        .expect("the SNI warning");
    assert!(sni.contains("not_valid%name"));
    assert!(sni.ends_with("…\n"));
    assert!(sni.len() <= picket_api::diag::MAX_LINE, "{}", sni.len());
    assert!(log.contains("recv PING ack that we never sent"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn profile_choice_and_refusals_over_dns_dot_and_doh() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["logging"]["query_waterfall"] = true.into();
    let signer = support::CsrSigner::new(&["dns.home.arpa", "*.dns.home.arpa"], (2026, 1, 1));
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    cfg["profiles"] = json!({
        "default": {"upstream_group": "g"},
        "strict": {"upstream_group": "g", "block": ["b"]},
        "adults": {"upstream_group": "g"},
    });
    cfg["lan"] = json!({"profile": "default", "additional": ["strict"]});
    let core = MockCore::start().await;
    core.with(|s| s.csr_signer = Some(signer.clone()));
    let env = start_with_core(core, cfg.clone(), |_| {}).await;
    set_bundles(
        env.edge(),
        vec![("b", bundle("b", BundlePurpose::Block, &["||blocked.example^"]))],
    );
    let edge = Arc::clone(env.edge());
    assert!(
        wait_until(T, || ["lan-dot", "lan-doh"].iter().all(|l| edge
            .dns
            .certs
            .slot(l)
            .is_some_and(|s| s.has_cert())))
        .await,
        "managed certificates from core"
    );
    let csr = env.core.with(|s| s.csrs[0].clone());
    assert_eq!(
        csr["listener"].as_str().map(|l| l == "lan-dot" || l == "lan-doh"),
        Some(true)
    );
    assert!(csr["csr_pem"].as_str().unwrap().contains("CERTIFICATE REQUEST"));
    let ca = signer.ca_cert_pem.clone();
    let blocked = Q::new("blocked.example", 1).bytes();
    // DoT: the SNI prefix names the profile.
    let r = dot(
        env.addr("lan-dot"),
        "strict.dns.home.arpa",
        &ca,
        std::slice::from_ref(&blocked),
    )
    .await
    .unwrap();
    assert_eq!(parse(&r[0]).ede_codes(), vec![15, 4], "strict blocks it");
    let r = dot(
        env.addr("lan-dot"),
        "dns.home.arpa",
        &ca,
        std::slice::from_ref(&blocked),
    )
    .await
    .unwrap();
    assert_eq!(parse(&r[0]).rcode, 0);
    assert!(
        parse(&r[0]).ede().is_empty(),
        "the default profile doesn't block it"
    );
    // A named profile the assignment doesn't permit the client: DoT REFUSED with EDE 18 and its text.
    let r = dot(
        env.addr("lan-dot"),
        "adults.dns.home.arpa",
        &ca,
        std::slice::from_ref(&blocked),
    )
    .await
    .unwrap();
    let m = parse(&r[0]);
    assert_eq!(m.rcode, 5);
    assert_eq!(
        m.ede(),
        vec![(18, "profile not permitted from this address".to_owned())]
    );
    // DoH: path names the profile; a refused one is HTTP 403 with the text as body.
    let (st, _, body) = doh(
        env.addr("lan-doh"),
        "dns.home.arpa",
        &ca,
        "/dns-query/adults",
        &Q::new("refused.example", 1).bytes(),
        false,
        &[],
    )
    .await;
    assert_eq!(st, 403);
    let refused = env.q_record("refused.example").await;
    assert_eq!(env.delivery(&refused).await["outcome"], "http_handoff");
    assert_eq!(
        String::from_utf8_lossy(&body),
        "profile not permitted from this address"
    );
    let (st, _, _) = doh(
        env.addr("lan-doh"),
        "dns.home.arpa",
        &ca,
        "/dns-query/nope",
        &blocked,
        true,
        &[],
    )
    .await;
    assert_eq!(st, 403, "an unknown profile id too");
    let (st, h, body) = doh(
        env.addr("lan-doh"),
        "dns.home.arpa",
        &ca,
        "/dns-query/strict",
        &blocked,
        true,
        &[],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(h["content-type"], "application/dns-message");
    assert_eq!(
        h["cache-control"], "private, max-age=10",
        "the minimum TTL (block_response.ttl)"
    );
    assert_eq!(parse(&body).ede_codes(), vec![15, 4]);
    // The extension's queries are never cached by the browser.
    let (_, h, _) = doh(
        env.addr("lan-doh"),
        "dns.home.arpa",
        &ca,
        "/dns-query",
        &Q::new("www.example.com", 1).bytes(),
        false,
        &[("x-picket-client", "extension")],
    )
    .await;
    assert_eq!(h["cache-control"], "no-store");
    let (_, h, _) = doh(
        env.addr("lan-doh"),
        "dns.home.arpa",
        &ca,
        "/dns-query",
        &Q::new("www.example.com", 1).bytes(),
        true,
        &[],
    )
    .await;
    let cc = h["cache-control"].to_str().unwrap().to_owned();
    assert!(cc.starts_with("private, max-age="), "{cc}");
    let age: u32 = cc.trim_start_matches("private, max-age=").parse().unwrap();
    assert!(age <= 300 && age > 200, "{age}");
    // The assignment gives the client no profile: REFUSED with EDE 18 (not permitted from this
    // address).
    let mut c = cfg.clone();
    c["lan"] = "unserved".into();
    env.set_config(&c).await;
    let m = udp_q(env.dns(), &Q::new("x.example", 1)).await;
    assert_eq!(m.rcode, 5);
    assert_eq!(m.ede(), vec![(18, "not permitted from this address".to_owned())]);
    assert_eq!(env.q_record("x.example").await["decision"], "refused");
    let s = env.edge().metrics.snapshot();
    assert!(s.refused >= 1 && s.by_decision.refused >= s.refused);
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn named_profile_routes_by_dns_name_not_internal_id() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    let signer = support::CsrSigner::new(&["dns.home.arpa", "*.dns.home.arpa"], (2026, 1, 1));
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    cfg["profiles"] = json!({
        "default": {"dns_name": "default", "upstream_group": "g"},
        "strict": {"dns_name": "family", "upstream_group": "g", "block": ["b"]},
    });
    cfg["lan"] = json!({"profile": "default", "additional": ["strict"]});
    let core = MockCore::start().await;
    core.with(|s| s.csr_signer = Some(signer.clone()));
    let env = start_with_core(core, cfg.clone(), |_| {}).await;
    set_bundles(
        env.edge(),
        vec![(
            "b",
            bundle(
                "b",
                BundlePurpose::Block,
                &["||blocked.example^", "||ctag.example^$ctag=picket_strict"],
            ),
        )],
    );
    let edge = Arc::clone(env.edge());
    assert!(
        wait_until(T, || ["lan-dot", "lan-doh"].iter().all(|l| edge
            .dns
            .certs
            .slot(l)
            .is_some_and(|s| s.has_cert())))
        .await,
        "managed certificates from core"
    );
    let ca = signer.ca_cert_pem.clone();
    let blocked = Q::new("blocked.example", 1).bytes();
    let ctag_q = Q::new("ctag.example", 1).bytes();

    // DoT with the custom DNS name routes to the internal profile `strict` and keeps `$ctag=picket_strict`.
    let r = dot(
        env.addr("lan-dot"),
        "family.dns.home.arpa",
        &ca,
        &[blocked.clone(), ctag_q],
    )
    .await
    .unwrap();
    assert_eq!(parse(&r[0]).ede_codes(), vec![15, 4], "family selects strict");
    assert_eq!(
        parse(&r[1]).ede_codes(),
        vec![15, 4],
        "$ctag still uses internal id strict"
    );
    assert_eq!(env.q_record("ctag.example").await["profile"], "strict");

    // DoH with the custom DNS name succeeds; the internal id is refused on both DoT and DoH.
    let (st, _, body) = doh(
        env.addr("lan-doh"),
        "dns.home.arpa",
        &ca,
        "/dns-query/family",
        &blocked,
        true,
        &[],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(parse(&body).ede_codes(), vec![15, 4]);

    let r = dot(
        env.addr("lan-dot"),
        "strict.dns.home.arpa",
        &ca,
        std::slice::from_ref(&blocked),
    )
    .await
    .unwrap();
    assert_eq!(parse(&r[0]).rcode, 5, "old id refused over DoT");
    assert_eq!(parse(&r[0]).ede_codes(), vec![18]);

    let (st, _, _) = doh(
        env.addr("lan-doh"),
        "dns.home.arpa",
        &ca,
        "/dns-query/strict",
        &blocked,
        true,
        &[],
    )
    .await;
    assert_eq!(st, 403, "old id refused over DoH");

    // `explain` resolves by DNS name and reports the internal profile id.
    let ex_ok = picket_edge::dns::explain::explain(
        Arc::clone(env.edge()),
        json!({"name": "blocked.example", "client": "127.0.0.1", "profile": "family"}),
    )
    .await
    .unwrap();
    assert_eq!(ex_ok["profile"], "strict");
    assert_eq!(ex_ok["decision"], "block");
    let ex_old = picket_edge::dns::explain::explain(
        Arc::clone(env.edge()),
        json!({"name": "blocked.example", "client": "127.0.0.1", "profile": "strict"}),
    )
    .await
    .unwrap();
    assert_eq!(ex_old["decision"], "refused");
    assert_eq!(ex_old["refusal"], "named_not_permitted");

    // Renaming dns_name again switches routing immediately once the new config activates,
    // including for an already-open DoT connection whose SNI named the old label.
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut open_dot = tls_handshake(
        env.addr("lan-dot"),
        "family.dns.home.arpa",
        &ca,
        &[],
        rustls::DEFAULT_VERSIONS,
    )
    .await
    .unwrap();
    let mut frame = (blocked.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(&blocked);
    open_dot.write_all(&frame).await.unwrap();
    let mut len = [0u8; 2];
    open_dot.read_exact(&mut len).await.unwrap();
    let mut resp = vec![0u8; usize::from(u16::from_be_bytes(len))];
    open_dot.read_exact(&mut resp).await.unwrap();
    assert_eq!(
        parse(&resp).ede_codes(),
        vec![15, 4],
        "open DoT works before rename"
    );

    let mut next = cfg.clone();
    next["profiles"]["strict"]["dns_name"] = json!("filtered");
    env.set_config(&next).await;

    open_dot.write_all(&frame).await.unwrap();
    open_dot.read_exact(&mut len).await.unwrap();
    let mut after_resp = vec![0u8; usize::from(u16::from_be_bytes(len))];
    open_dot.read_exact(&mut after_resp).await.unwrap();
    assert_eq!(parse(&after_resp).rcode, 5, "open DoT refused after rename");
    assert_eq!(parse(&after_resp).ede_codes(), vec![18]);

    let (st, _, _) = doh(
        env.addr("lan-doh"),
        "dns.home.arpa",
        &ca,
        "/dns-query/family",
        &blocked,
        true,
        &[],
    )
    .await;
    assert_eq!(st, 403, "previous DNS name refused after rename");
    let (st, _, body) = doh(
        env.addr("lan-doh"),
        "dns.home.arpa",
        &ca,
        "/dns-query/filtered",
        &blocked,
        true,
        &[],
    )
    .await;
    assert_eq!(st, 200, "new DNS name works after rename");
    assert_eq!(parse(&body).ede_codes(), vec![15, 4]);

    env.shutdown().await;
}

/// A TLS 1.2 ClientHello as OpenSSL or Go send one with TLS 1.3 off: legacy version 0x0303 and no
/// `supported_versions` extension, with an SNI (a rustls client always sends the extension).
fn tls12_client_hello(sni: &str) -> Vec<u8> {
    client_hello(0x0303, sni, true)
}

/// A ClientHello with legacy version `version`, an SNI, no `supported_versions` extension and, if
/// `sig_algs`, a `signature_algorithms` extension (RFC 5246 §7.4.1.4.1: a TLS 1.0 or 1.1 client
/// never sends one, and a TLS 1.2 client may leave it out).
fn client_hello(version: u16, sni: &str, sig_algs: bool) -> Vec<u8> {
    let be16 = |n: usize| (n as u16).to_be_bytes();
    let mut name = vec![0u8];
    name.extend(be16(sni.len()));
    name.extend(sni.as_bytes());
    let mut list = be16(name.len()).to_vec();
    list.extend(name);
    let mut ext = vec![0, 0];
    ext.extend(be16(list.len()));
    ext.extend(list);
    // supported_groups (x25519, secp256r1), ec_point_formats (uncompressed), signature_algorithms
    // (ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256).
    ext.extend([0, 0x0a, 0, 6, 0, 4, 0, 0x1d, 0, 0x17]);
    ext.extend([0, 0x0b, 0, 2, 1, 0]);
    if sig_algs {
        ext.extend([0, 0x0d, 0, 6, 0, 4, 4, 3, 8, 4]);
    }
    let mut body = version.to_be_bytes().to_vec();
    body.extend([7u8; 32]);
    body.push(0);
    // ECDHE-ECDSA-AES128-GCM-SHA256, ECDHE-RSA-AES128-GCM-SHA256, ECDHE-RSA-AES128-SHA; null
    // compression.
    body.extend([0, 6, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x13, 1, 0]);
    body.extend(be16(ext.len()));
    body.extend(ext);
    let mut hs = vec![1];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![0x16, 3, 1];
    rec.extend(be16(hs.len()));
    rec.extend(hs);
    rec
}

/// Sends `hello` to `to` from `from` and returns the fatal alert's description the edge answers
/// with.
async fn refused_hello(from: &str, to: std::net::SocketAddr, hello: &[u8]) -> u8 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    s.bind(format!("{from}:0").parse().unwrap()).unwrap();
    let mut c = s.connect(to).await.unwrap();
    c.write_all(hello).await.unwrap();
    let mut alert = [0u8; 7];
    c.read_exact(&mut alert).await.unwrap();
    assert_eq!(alert[..3], [0x15, 3, 3], "an alert record: {alert:?}");
    assert_eq!(alert[5], 2, "fatal: {alert:?}");
    alert[6]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_listeners_speak_only_tls_1_3_and_log_one_refusal_per_client_an_hour() {
    // edge.md §5 (DoT, DoH and the bypass API: TLS 1.3 only); api.md §5 `tls_version_refused`.
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    let signer = support::CsrSigner::new(&["dns.home.arpa", "*.dns.home.arpa"], (2026, 1, 1));
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    let core = MockCore::start().await;
    core.with(|s| s.csr_signer = Some(signer.clone()));
    let env = start_with_core(core, cfg, |_| {}).await;
    let edge = Arc::clone(env.edge());
    assert!(
        wait_until(T, || ["lan-dot", "lan-doh"].iter().all(|l| edge
            .dns
            .certs
            .slot(l)
            .is_some_and(|s| s.has_cert())))
        .await,
        "managed certificates from core"
    );
    let ca = signer.ca_cert_pem.clone();
    let tls12: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    // A TLS 1.2-only client is refused, every time, on DoT and on DoH (the bypass API's listener).
    for _ in 0..3 {
        let e = tls_handshake(env.addr("lan-dot"), "strict.dns.home.arpa", &ca, &[], tls12)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("ProtocolVersion"), "{e}");
    }
    for _ in 0..2 {
        let e = tls_handshake(env.addr("lan-doh"), "dns.home.arpa", &ca, &[b"h2"], tls12)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("ProtocolVersion"), "{e}");
    }
    // A TLS 1.2 client without the supported_versions extension, from another
    // device: refused with a protocol_version alert.
    for _ in 0..2 {
        let hello = tls12_client_hello("dns.home.arpa");
        assert_eq!(
            refused_hello("127.0.0.2", env.addr("lan-dot"), &hello).await,
            70,
            "protocol_version"
        );
    }
    // A TLS 1.3 client is unaffected, over both.
    let tls = tls_handshake(
        env.addr("lan-dot"),
        "dns.home.arpa",
        &ca,
        &[],
        &[&rustls::version::TLS13],
    )
    .await
    .unwrap();
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    drop(tls);
    let r = dot(
        env.addr("lan-dot"),
        "dns.home.arpa",
        &ca,
        &[Q::new("after-refusals.example", 1).bytes()],
    )
    .await
    .unwrap();
    assert_eq!(parse(&r[0]).rcode, 0);
    let (st, _, _) = doh(
        env.addr("lan-doh"),
        "dns.home.arpa",
        &ca,
        "/dns-query",
        &Q::new("after-refusals-doh.example", 1).bytes(),
        false,
        &[],
    )
    .await;
    assert_eq!(st, 200);
    // Records ship in order: once the later query's record is in, every refusal's record is.
    env.q_record("after-refusals-doh.example").await;
    let refusals: Vec<Value> = env.core.with(|s| {
        s.logs
            .iter()
            .filter(|l| l["t"] == "event" && l["kind"] == "tls_version_refused")
            .cloned()
            .collect()
    });
    assert_eq!(
        refusals.len(),
        3,
        "one per listener and client within the hour: {refusals:?}"
    );
    let find = |listener: &str, client: &str| {
        refusals
            .iter()
            .find(|e| e["listener"] == listener && e["source_addr"] == client)
            .unwrap_or_else(|| panic!("{listener} {client}: {refusals:?}"))
            .clone()
    };
    let dot_ev = find("lan-dot", "127.0.0.1");
    assert_eq!(dot_ev["transport"], "dot");
    assert_eq!(dot_ev["device"], "02:00:00:00:00:01");
    assert_eq!(dot_ev["sni"], "strict.dns.home.arpa");
    // rustls's client lists only TLS 1.2 in supported_versions: rustls's refusal says the list
    // has no TLS 1.3, and the edge reads no more of the hello (#157).
    assert_eq!(dot_ev["offered"], "no_tls13");
    assert_eq!(dot_ev["refused"], 1);
    assert!(dot_ev.get("unlogged").is_none(), "{dot_ev}");
    let doh_ev = find("lan-doh", "127.0.0.1");
    assert_eq!(doh_ev["transport"], "doh");
    assert_eq!(doh_ev["sni"], "dns.home.arpa");
    // No supported_versions and a legacy version of TLS 1.2: rustls says TLS 1.2.
    let legacy = find("lan-dot", "127.0.0.2");
    assert_eq!(legacy["offered"], "tls12");
    assert_eq!(legacy["device"], "02:00:00:00:00:02");
    assert_eq!(legacy["sni"], "dns.home.arpa");
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_hellos_are_reported_and_refusals_key_on_the_device() {
    // Review r10 T1/U1, T2/U3, U5: rustls refuses a hello without signature_algorithms before it
    // looks at versions or names, which every TLS 1.0 and 1.1 client is: reported as such, a
    // likely old client rather than a confirmed version, without an SNI (#157); one device on
    // several addresses is one device (edge.md §5), and the event names its MAC.
    use picket_edge::neighbours::Change;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    let signer = support::CsrSigner::new(&["dns.home.arpa", "*.dns.home.arpa"], (2026, 1, 1));
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    let core = MockCore::start().await;
    core.with(|s| s.csr_signer = Some(signer.clone()));
    let env = start_with_core(core, cfg, |_| {}).await;
    let edge = Arc::clone(env.edge());
    assert!(
        wait_until(T, || edge.dns.certs.slot("lan-dot").is_some_and(|s| s.has_cert())).await,
        "a managed certificate from core"
    );
    let dot_addr = env.addr("lan-dot");
    // TLS 1.0, 1.1 and 1.2 hellos without signature_algorithms: handshake_failure, and reported.
    for (from, version) in [
        ("127.0.0.10", 0x0301),
        ("127.0.0.11", 0x0302),
        ("127.0.0.12", 0x0303),
    ] {
        let hello = client_hello(version, "old.dns.home.arpa", false);
        assert_eq!(refused_hello(from, dot_addr, &hello).await, 40, "{from}");
    }
    // One device (one MAC) on two addresses, refused from both: one event, naming its MAC.
    let mac = [0x02, 0, 0, 0, 0, 0x2a];
    edge.neighbours.apply_on(&[
        (
            Change::Upsert {
                ip: "127.0.0.20".parse().unwrap(),
                mac,
            },
            picket_edge::testkit::LINK,
        ),
        (
            Change::Upsert {
                ip: "127.0.0.21".parse().unwrap(),
                mac,
            },
            picket_edge::testkit::LINK,
        ),
    ]);
    let refusals = || -> Vec<Value> {
        env.core.with(|s| {
            s.logs
                .iter()
                .filter(|l| l["t"] == "event" && l["kind"] == "tls_version_refused")
                .cloned()
                .collect()
        })
    };
    let hello = tls12_client_hello("dns.home.arpa");
    assert_eq!(refused_hello("127.0.0.20", dot_addr, &hello).await, 70);
    // A client has its alert before the edge notes the refusal, so connections made back to back
    // can be noted in either order: the device's other ones wait until its event is in.
    assert!(
        wait_until(T, || refusals().len() == 4).await,
        "one event for each of the three clients and the device: {:?}",
        refusals()
    );
    for from in ["127.0.0.21", "127.0.0.20"] {
        assert_eq!(refused_hello(from, dot_addr, &hello).await, 70, "{from}");
    }
    // Records ship in order: once a later query's record is in, every refusal's record is.
    let ca = signer.ca_cert_pem.clone();
    let r = dot(
        dot_addr,
        "dns.home.arpa",
        &ca,
        &[Q::new("after-old.example", 1).bytes()],
    )
    .await
    .unwrap();
    assert_eq!(parse(&r[0]).rcode, 0);
    env.q_record("after-old.example").await;
    let refusals = refusals();
    let by_client = |c: &str| {
        refusals
            .iter()
            .filter(|e| e["source_addr"] == c)
            .cloned()
            .collect::<Vec<_>>()
    };
    for client in ["127.0.0.10", "127.0.0.11", "127.0.0.12"] {
        let e = by_client(client);
        assert_eq!(e.len(), 1, "{client}: {refusals:?}");
        assert_eq!(e[0]["offered"], "no_signature_algorithms", "{client}");
        assert!(e[0].get("sni").is_none(), "rustls read no name: {}", e[0]);
        assert_eq!(e[0]["listener"], "lan-dot");
    }
    let device: Vec<&Value> = refusals
        .iter()
        .filter(|e| e["mac"] == "02:00:00:00:00:2a")
        .collect();
    assert_eq!(device.len(), 1, "one device, one event: {refusals:?}");
    assert_eq!(device[0]["source_addr"], "127.0.0.20");
    assert_eq!(device[0]["device"], "02:00:00:00:00:2a", "named by its MAC");
    assert_eq!(device[0]["offered"], "tls12");
    assert_eq!(device[0]["sni"], "dns.home.arpa", "read by rustls past the hello");
    assert_eq!(refusals.len(), 4, "{refusals:?}");
    env.shutdown().await;
}

/// A certificate that starts in the future plans a retry. Once no new certificate is needed, the
/// retry is dropped: left in place, it would be overdue and keep the certificate
/// task awake. Seen from outside, the next need is then served at once, not an hour later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_planned_certificate_retry_ends_when_none_is_needed() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    let core = MockCore::start().await;
    core.with(|s| {
        s.csr_signer = Some(support::CsrSigner::new(
            &["dns.home.arpa", "*.dns.home.arpa"],
            (2999, 1, 1),
        ));
    });
    let env = start_with_core(core, cfg, |t| {
        t.dns.csr_backoff = (Duration::from_secs(3600), Duration::from_secs(3600));
    })
    .await;
    let edge = Arc::clone(env.edge());
    let slot = edge.dns.certs.slot("lan-dot").unwrap();
    assert!(
        wait_until(T, || slot
            .info()
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("starts in the future")))
        .await,
        "{:?}",
        slot.info()
    );
    let asked = env.core.with(|s| s.csrs.len());
    assert_eq!(asked, 1, "the retry is an hour away");
    // Without a synchronised clock, the certificate's start says nothing: none is needed.
    edge.clock.set(false);
    edge.dns.certs.check_all(&edge, None).await;
    edge.clock.set(true);
    edge.dns.certs.wake.notify_one();
    assert!(
        wait_until(T, || env.core.with(|s| s.csrs.len()) > asked).await,
        "the dropped retry still holds the next request back"
    );
    env.shutdown().await;
}

/// A failed certificate request's error is in the status while the request is retried, also while
/// the clock isn't synchronised, and goes once no new certificate is needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_certificate_error_leaves_the_status_when_no_new_one_is_needed() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    let core = MockCore::start().await;
    core.with(|s| {
        s.csr_signer = Some(support::CsrSigner::new(
            &["dns.home.arpa", "*.dns.home.arpa"],
            yesterday(),
        ));
    });
    let env = start_with_core(core, cfg.clone(), |_| {}).await;
    let edge = Arc::clone(env.edge());
    assert!(wait_until(T, || edge.dns.certs.slot("lan-dot").is_some_and(|s| s.has_cert())).await);
    let error = || picket_edge::commands::status(&edge)["listeners"][1]["tls"]["last_error"].clone();
    assert_eq!(error(), Value::Null);
    // Another name needs another certificate, which core refuses.
    env.core.with(|s| s.csr_fail = u32::MAX);
    let mut other = cfg.clone();
    other["listeners"][1]["name"] = "other.home.arpa".into();
    env.set_config(&other).await;
    assert!(
        wait_until(T, || error().is_string()).await,
        "the failure is reported"
    );
    let asked = env.core.with(|s| s.csrs.len());
    assert!(
        wait_until(T, || env.core.with(|s| s.csrs.len()) >= asked + 2).await,
        "asked again"
    );
    assert!(error().is_string(), "reported while it is retried");
    // The old name again: the certificate served is right, but its dates can't be judged yet.
    edge.clock.set(false);
    env.set_config(&cfg).await;
    let active = edge.active();
    let root = active.config.as_ref().and_then(|c| c.lanca_root.as_deref());
    // As the listener task does soon after the config goes live.
    edge.dns.certs.sync(&active.dns.as_ref().unwrap().listeners, root);
    edge.dns.certs.check_all(&edge, None).await;
    assert!(error().is_string(), "kept without a synchronised clock");
    edge.clock.set(true);
    edge.dns.certs.wake.notify_one();
    assert!(
        wait_until(T, || error().is_null()).await,
        "still reported: {}",
        error()
    );
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_certificates_renew_when_old_or_renamed() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    // An old leaf (issued in 2020): past its 265 days, so the edge asks again at once.
    let core = MockCore::start().await;
    core.with(|s| {
        s.csr_signer = Some(support::CsrSigner::new(
            &["dns.home.arpa", "*.dns.home.arpa"],
            (2020, 1, 1),
        ));
        s.csr_fail = 1;
    });
    let env = start_with_core(core, cfg, |_| {}).await;
    let edge = Arc::clone(env.edge());
    // The first request fails (503) and is retried with backoff.
    assert!(
        wait_until(T, || env.core.with(|s| s.csrs.len()) >= 3).await,
        "renewed repeatedly while old"
    );
    assert!(
        edge.dns.certs.slot("lan-dot").unwrap().has_cert(),
        "an expired certificate is still served"
    );
    // A current leaf ends the renewals.
    let from = yesterday();
    let start = format!("{:04}-{:02}-{:02}T00:00:00+00:00", from.0, from.1, from.2);
    env.core.with(|s| {
        s.csr_signer = Some(support::CsrSigner::new(
            &["dns.home.arpa", "*.dns.home.arpa"],
            from,
        ))
    });
    assert!(
        wait_until(T, || {
            let i = edge.dns.certs.slot("lan-dot").unwrap().info();
            i.not_before.as_deref() == Some(&*start)
        })
        .await
    );
    // `status` shows the certificate served now, though no listener was bound again since.
    let status = picket_edge::commands::status(&edge);
    let tls = &status["listeners"][1]["tls"];
    assert_eq!(tls["has_cert"], true, "{tls}");
    assert_eq!(tls["not_before"], start, "{tls}");
    assert!(status["listeners"][0].get("tls").is_none(), "plain DNS has none");
    let n = env.core.with(|s| s.csrs.len());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        env.core.with(|s| s.csrs.len()),
        n,
        "no request while the leaf is current"
    );
    // On disk, key and chain in one file, 0600.
    let key = env._d.data.join("tls/lan-dot.pem");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // The listener's name changes: the SANs no longer match, so a new leaf is requested.
    let mut cfg2 = one_upstream(&up, "udp");
    cfg2["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "other.home.arpa"},
    ]);
    env.set_config(&cfg2).await;
    assert!(wait_until(T, || env.core.with(|s| s.csrs.len()) > n).await);
    env.shutdown().await;
}

/// The fingerprint `EdgeConfig.lanca_root` carries for a signer's root.
fn root_fp(signer: &support::CsrSigner) -> String {
    use rustls_pki_types::pem::PemObject;
    let der = rustls_pki_types::CertificateDer::from_pem_slice(signer.ca_cert_pem.as_bytes()).unwrap();
    picket_api::ids::cert_fingerprint(der.as_ref())
}

/// core.md §11, edge.md §5: a `lanca.zones` change makes a new LAN CA root, and the config names
/// it (`lanca_root`): the edge replaces its managed certificate at once (clock or not), and asks
/// once only when core keeps issuing from another root.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_certificates_follow_the_lanca_root() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let listeners = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    let signer = || support::CsrSigner::new(&["dns.home.arpa", "*.dns.home.arpa"], yesterday());
    let (a, b, c) = (signer(), signer(), signer());
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = listeners.clone();
    cfg["lanca_root"] = json!(root_fp(&a));
    let core = MockCore::start().await;
    core.with(|s| s.csr_signer = Some(a.clone()));
    let env = start_with_core(core, cfg, |_| {}).await;
    let edge = Arc::clone(env.edge());
    let root = || edge.dns.certs.slot("lan-dot").unwrap().info().root.clone();
    assert!(wait_until(T, || root() == Some(root_fp(&a))).await);
    let n = env.core.with(|s| s.csrs.len());
    // The rotation: core signs from root B, and the config names it.
    env.core.with(|s| s.csr_signer = Some(b.clone()));
    let mut cfg2 = one_upstream(&up, "udp");
    cfg2["listeners"] = listeners.clone();
    cfg2["lanca_root"] = json!(root_fp(&b));
    env.set_config(&cfg2).await;
    assert!(
        wait_until(T, || root() == Some(root_fp(&b))).await,
        "the certificate from the old root is replaced"
    );
    assert!(env.core.with(|s| s.csrs.len()) > n);
    let n = env.core.with(|s| s.csrs.len());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(env.core.with(|s| s.csrs.len()), n, "no request once it matches");
    // A config naming a root core doesn't sign with: one request, then no loop.
    let mut cfg3 = one_upstream(&up, "udp");
    cfg3["listeners"] = listeners;
    cfg3["lanca_root"] = json!(root_fp(&c));
    env.set_config(&cfg3).await;
    assert!(wait_until(T, || env.core.with(|s| s.csrs.len()) > n).await);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(env.core.with(|s| s.csrs.len()), n + 1, "asked once");
    assert_eq!(root(), Some(root_fp(&b)));
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coalescing_hedging_and_failover() {
    let calls = Arc::new(AtomicU32::new(0));
    let c = Arc::clone(&calls);
    let slow = FakeUpstream::plain(move |m: &Msg, _q: &[u8]| {
        c.fetch_add(1, Ordering::SeqCst);
        Act::Delay(
            Duration::from_millis(400),
            Box::new(Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 300)]))),
        )
    })
    .await;
    let fast = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.2", 300)]))
    })
    .await;
    // Bound but not listening: connections are refused at once, and no other test gets the port.
    let closed = picket_proxy::testkit::ports::closed_port();
    let closed_port = closed.local_addr().unwrap().port();
    let mut cfg = base_config(
        json!({
            "g": {"upstreams": ["slow"], "strategy": "failover", "optimistic": true},
            "h": {"upstreams": ["slow", "fast"], "strategy": "failover", "optimistic": true},
            "f": {"upstreams": ["dead", "fast2"], "strategy": "failover", "optimistic": true},
        }),
        json!({
            "slow": plain_upstream(&slow, "tcp"),
            "fast": plain_upstream(&fast, "udp"),
            "fast2": plain_upstream(&fast, "tcp"),
            "dead": {"protocol": "tcp", "ip": "127.0.0.1", "port": closed_port},
        }),
    );
    cfg["logging"]["query_waterfall"] = true.into();
    let env = start(cfg.clone(), patient).await;
    let addr = env.dns();
    // Coalescing: identical queries in flight share one upstream query.
    let qs: Vec<_> = (0..5)
        .map(|_| {
            let q = Q::new("same.example", 1);
            tokio::spawn(async move { udp_q(addr, &q).await })
        })
        .collect();
    for q in qs {
        assert_eq!(q.await.unwrap().rcode, 0);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1, "coalesced");
    let shared = env
        .q_record_where("same.example", |r| {
            waterfall(r).iter().any(|s| s["role"] == "shared_wait")
        })
        .await;
    assert!(
        waterfall(&shared)
            .iter()
            .all(|s| s["operation"] != "upstream_attempt")
    );
    // Hedging: no answer by the slow upstream's p90 (bounded to 50–250 ms) → the next one too.
    let mut c = cfg.clone();
    c["profiles"]["default"]["upstream_group"] = "h".into();
    env.set_config(&c).await;
    slow.set(|_m: &Msg, _q: &[u8]| Act::Drop);
    let m = udp_q(env.dns(), &Q::new("hedge.example", 1)).await;
    assert_eq!(
        m.ips(),
        vec!["192.0.2.2".parse::<std::net::IpAddr>().unwrap()],
        "first valid answer wins"
    );
    assert!(env.edge().metrics.snapshot().upstream["fast"].hedges >= 1);
    let hedge = env.q_record("hedge.example").await;
    let spans = waterfall(&hedge);
    let slow = spans.iter().find(|s| s["role"] == "primary").unwrap();
    let fast = spans.iter().find(|s| s["role"] == "hedge").unwrap();
    assert_eq!(slow["outcome"], "cancelled");
    assert_eq!(fast["outcome"], "answer");
    assert_eq!(fast["parent"], slow["parent"]);
    assert!(fast["start_us"].as_u64().unwrap() <= span_end(slow));
    // Failover: a dead first upstream times out and the query moves on.
    let mut c = cfg.clone();
    c["profiles"]["default"]["upstream_group"] = "f".into();
    env.set_config(&c).await;
    let m = udp_q(env.dns(), &Q::new("failover.example", 1)).await;
    assert_eq!(m.ips(), vec!["192.0.2.2".parse::<std::net::IpAddr>().unwrap()]);
    let s = env.edge().metrics.snapshot();
    assert!(s.upstream["dead"].errors >= 1);
    let retried = env.q_record("failover.example").await;
    assert!(
        waterfall(&retried)
            .iter()
            .any(|s| s["source"] == "fast2" && s["role"] == "retry")
    );
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_optimistic_and_do_clients_never_get_stale_data() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.5", 1)]))
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["logging"]["query_waterfall"] = true.into();
    let env = start(cfg, |_| {}).await;
    let addr = env.dns();
    udp_q(addr, &Q::new("opt.example", 1)).await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    // Expired, optimistic group, DO=0: answered at once from the cache with stale_ttl and EDE 3.
    let m = udp_q(addr, &Q::new("opt.example", 1)).await;
    assert_eq!(m.ttls(), vec![30]);
    assert_eq!(m.ede(), vec![(3, "cause=optimistic".to_owned())]);
    // ...and refreshed once in the background.
    assert!(wait_until(T, || up.count() >= 2).await);
    let rec = env
        .q_record_where("opt.example", |r| r["upstream"]["stale"] == true)
        .await;
    assert_eq!(rec["upstream"]["cause"], "optimistic");
    assert!(waterfall(&rec).iter().all(|s| s["operation"] != "resolution"));
    assert!(env.edge().metrics.snapshot().stale_served >= 1);
    // A DO client never gets stale data: an expired entry is a miss.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let n = up.count();
    let m = udp_q(addr, &Q::new("opt.example", 1).dnssec()).await;
    assert!(m.ede().is_empty());
    assert_eq!(up.count(), n + 1);
    // Every upstream fails: DO=0 gets the stale answer with the failure's cause; DO=1 SERVFAIL.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    up.set(|_m: &Msg, _q: &[u8]| Act::Drop);
    let mut c = one_upstream(&up, "udp");
    c["logging"]["query_waterfall"] = true.into();
    c["upstream_groups"]["g"]["optimistic"] = false.into();
    env.set_config(&c).await;
    let m = udp_q(env.dns(), &Q::new("opt.example", 1)).await;
    assert_eq!(m.ede(), vec![(3, "cause=timeout".to_owned())]);
    let stale = env
        .q_record_where("opt.example", |r| r["upstream"]["cause"] == "timeout")
        .await;
    assert!(
        waterfall(&stale)
            .iter()
            .any(|s| s["operation"] == "resolution" && s["outcome"] == "timeout")
    );
    assert_eq!(stale["upstream"]["cached"], true);
    let m = udp_q(env.dns(), &Q::new("opt.example", 1).dnssec()).await;
    assert_eq!(m.rcode, 2);
    assert_eq!(m.ede(), vec![(23, "cause=timeout".to_owned())]);
    // Nothing cached at all: SERVFAIL with EDE 23. The record keeps the cause the EDE carried
    // (a client without EDNS gets no EDE, but its record keeps the cause too), and no answering
    // upstream.
    for q in [
        Q::new("never.example", 1),
        Q::new("never-plain.example", 1).no_opt(),
    ] {
        let edns = q.opt.is_some();
        let m = udp_q(env.dns(), &q).await;
        let rec = env.q_record(&q.name).await;
        assert_eq!(
            (m.rcode, rec["decision"].as_str()),
            (2, Some("servfail")),
            "{}",
            q.name
        );
        assert_eq!(rec.get("edns").is_some(), edns, "{}", q.name);
        let cause = rec["upstream"]["cause"].as_str().unwrap().to_owned();
        assert_eq!(
            rec["upstream"],
            json!({"group": "g", "upstream": null, "ms": 0, "cached": false, "stale": false, "cause": cause}),
        );
        let ede = if edns {
            vec![(23, format!("cause={cause}"))]
        } else {
            vec![]
        };
        assert_eq!(m.ede(), ede, "{}", q.name);
    }
    env.shutdown().await;
}

/// edge.md §7 step 3, §6: coalesced work returns an upstream's stale (EDE 3) answer to every
/// waiter; a waiter that set DO retries on its own. The group is encrypted, so DO=0 and DO=1
/// clients share the upstream DO (1) and so one upstream query (D14: a plain group keeps the
/// client's DO, and the two never coalesced).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_stale_answers_are_withheld_from_do_clients_even_when_coalesced() {
    let stale = FakeUpstream::dot(|m: &Msg, _q: &[u8]| {
        Act::Delay(
            Duration::from_millis(150),
            Box::new(Act::Answer(Ans {
                answers: vec![a(&m.qname, "192.0.2.9", 60)],
                ede: vec![(3, String::new())],
                opt: true,
                ..Default::default()
            })),
        )
    })
    .await;
    let mut cfg = one_upstream(&stale, "dot");
    cfg["logging"]["query_waterfall"] = true.into();
    let env = start(cfg, patient).await;
    let addr = env.dns();
    let a0 = tokio::spawn(async move { udp_q(addr, &Q::new("st.example", 1)).await });
    let a1 = tokio::spawn(async move { udp_q(addr, &Q::new("st.example", 1).dnssec()).await });
    let (m0, m1) = (a0.await.unwrap(), a1.await.unwrap());
    assert_eq!(
        m0.ips(),
        vec!["192.0.2.9".parse::<std::net::IpAddr>().unwrap()],
        "DO=0 gets it"
    );
    assert_eq!(m1.rcode, 2, "DO=1: no other upstream, SERVFAIL");
    assert_eq!(m1.ede(), vec![(23, "cause=stale".to_owned())]);
    assert_eq!(stale.count(), 1, "one upstream query served both (coalesced)");
    let rec = env.q_record_where("st.example", |q| q["do"] == true).await;
    assert!(
        waterfall(&rec)
            .iter()
            .any(|s| s["operation"] == "resolution" && s["role"] == "stale_retry")
    );
    // Not cached: the next query goes upstream again.
    udp_q(addr, &Q::new("st.example", 1)).await;
    assert_eq!(stale.count(), 2);
    env.shutdown().await;
}

/// edge.md §6, §8 (D14): coalescing never merges queries whose CD or upstream DO differ (a plain
/// group keeps the client's DO), and merges those that differ only in the client's DO when the
/// upstream DO is the same (an encrypted group).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coalescing_keys_on_cd_and_upstream_do() {
    let slow = |m: &Msg, _q: &[u8]| {
        Act::Delay(
            Duration::from_millis(300),
            Box::new(Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.10", 300)]))),
        )
    };
    let plain = FakeUpstream::plain(slow).await;
    let dot_up = FakeUpstream::dot(slow).await;
    let mut cfg = base_config(
        json!({
            "g": {"upstreams": ["plain"], "strategy": "failover", "optimistic": true},
            "e": {"upstreams": ["enc"], "strategy": "failover", "optimistic": true},
        }),
        json!({"plain": plain_upstream(&plain, "tcp"), "enc": tls_upstream(&dot_up, "dot")}),
    );
    cfg["profiles"]["enc"] = json!({"upstream_group": "e"});
    let env = start(cfg.clone(), patient).await;
    let addr = env.dns();
    let both = |a: Q, b: Q| async move {
        let x = tokio::spawn(async move { udp_q(addr, &a).await });
        let y = tokio::spawn(async move { udp_q(addr, &b).await });
        (x.await.unwrap(), y.await.unwrap())
    };
    // Plain group: the upstream DO is the client's.
    both(Q::new("do.example", 1), Q::new("do.example", 1).dnssec()).await;
    let dos: Vec<bool> = plain
        .seen()
        .iter()
        .map(|s| s.msg.opt.as_ref().unwrap().do_bit)
        .collect();
    assert_eq!(dos.len(), 2, "different upstream DO: not coalesced");
    assert!(dos.contains(&true) && dos.contains(&false));
    // CD differs.
    let mut cd = Q::new("cd.example", 1);
    cd.cd = true;
    both(Q::new("cd.example", 1), cd).await;
    let cds: Vec<bool> = plain
        .seen()
        .iter()
        .filter(|s| s.msg.qname == "cd.example")
        .map(|s| s.msg.cd)
        .collect();
    assert_eq!(cds.len(), 2, "different CD: not coalesced");
    assert!(cds.contains(&true) && cds.contains(&false));
    // Encrypted group: both clients' queries are DO=1 upstream, so they share one.
    let mut c = cfg.clone();
    c["lan"] = "enc".into();
    env.set_config(&c).await;
    let (m0, m1) = both(Q::new("same.example", 1), Q::new("same.example", 1).dnssec()).await;
    assert_eq!((m0.rcode, m1.rcode), (0, 0));
    assert_eq!(dot_up.count(), 1, "same upstream DO and CD: coalesced");
    env.shutdown().await;
}

/// #180 (decision record 0040): the edge relies on its upstreams to validate. A client's CD
/// goes upstream with its query, and an answer got with CD set (a validating upstream returns
/// one for a bogus name, RFC 6840 §5.9) is cached apart from the others: a later client that left
/// checking on, with DO or without, is asked for upstream again and gets the upstream's
/// SERVFAIL, never that answer, fresh or stale. An upstream's AD never reaches a client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_got_with_cd_never_reach_clients_that_left_checking_on() {
    // A validating upstream: bogus.example fails validation (SERVFAIL unless CD is set); the
    // answers it gives carry AD.
    let up = FakeUpstream::dot(|m: &Msg, q: &[u8]| {
        if m.qname == "bogus.example" && !m.cd {
            return Act::Answer(Ans {
                rcode: 2,
                opt: true,
                ..Default::default()
            });
        }
        let mut b = answer(q, &Ans::records(vec![a(&m.qname, "192.0.2.7", 1)]));
        b[3] |= 0x20;
        Act::Raw(b)
    })
    .await;
    let env = start(one_upstream(&up, "dot"), |_| {}).await;
    let addr = env.dns();
    let mut cd = Q::new("bogus.example", 1).dnssec();
    cd.cd = true;
    let m = udp_q(addr, &cd).await;
    assert_eq!(
        (m.rcode, m.answers.len()),
        (0, 1),
        "CD is honoured: the client validates"
    );
    assert!(!m.ad, "AD is always cleared (hard rule 6)");
    for q in [Q::new("bogus.example", 1).dnssec(), Q::new("bogus.example", 1)] {
        let m = udp_q(addr, &q).await;
        assert_eq!(m.rcode, 2, "never the answer got with CD: {m:?}");
        assert!(m.answers.is_empty());
    }
    // Once the CD answer has expired, the cache has no stale copy for a client without CD
    // either (the group is optimistic). A real wait: the cache counts TTLs in whole seconds (1
    // here, the shortest that expires) on the process's monotonic clock, which no test controls;
    // the assertion holds for any wait past the TTL, so the margin only covers a slow runner.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let m = udp_q(addr, &Q::new("bogus.example", 1)).await;
    assert_eq!(m.rcode, 2, "{m:?}");
    let cds: Vec<bool> = up
        .seen()
        .iter()
        .filter(|s| s.msg.qname == "bogus.example")
        .map(|s| s.msg.cd)
        .collect();
    assert!(cds.len() >= 2 && cds[0] && cds[1..].iter().all(|c| !c), "{cds:?}");
    // A validated answer: AD from the upstream isn't passed on.
    let m = udp_q(addr, &Q::new("good.example", 1).dnssec()).await;
    assert_eq!((m.rcode, m.answers.len(), m.ad), (0, 1, false));
    env.shutdown().await;
}

/// #180 (decision record 0040): an upstream's SERVFAIL (a validating upstream's answer for a
/// bogus name) is its answer: the client gets it, and the query doesn't move on to another
/// upstream of the group that would answer (only a timeout, a transport error or an invalid
/// answer does). The second upstream answers late, so a hedge to it can't win either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validating_upstreams_servfail_is_not_routed_around() {
    let validating = FakeUpstream::dot(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans {
            rcode: 2,
            opt: m.opt.is_some(),
            ..Default::default()
        })
    })
    .await;
    let other = FakeUpstream::dot(|m: &Msg, _q: &[u8]| {
        Act::Delay(
            Duration::from_millis(1000),
            Box::new(Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.8", 300)]))),
        )
    })
    .await;
    let cfg = base_config(
        json!({"g": {"upstreams": ["v", "o"], "strategy": "failover", "optimistic": true}}),
        json!({"v": tls_upstream(&validating, "dot"), "o": tls_upstream(&other, "dot")}),
    );
    let env = start(cfg, |_| {}).await;
    for q in [Q::new("bogus.example", 1), Q::new("bogus2.example", 1).dnssec()] {
        let m = udp_q(env.dns(), &q).await;
        assert_eq!(m.rcode, 2, "{m:?}");
        assert!(m.answers.is_empty(), "{m:?}");
    }
    assert!(validating.count() >= 2);
    env.shutdown().await;
}

/// D11 (edge.md §4, edge-firewall.md §3): a rewritten answer (records, a host-IP mapping, a
/// CNAME rewrite's CNAME) carries `block_response.ttl` clamped to the profile's `ttl`, the same
/// `client_ttl` the firewall gets; a block keeps `block_response.ttl` as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rewritten_answers_carry_the_clamped_ttl_the_firewall_gets() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["rw", "hosts"]);
    cfg["profiles"]["default"]["ttl"] = json!({"min": 60, "max": 120});
    cfg["profiles"]["default"]["block_response"] = json!({"type": "null_ip", "ttl": 10});
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            (
                "rw",
                bundle(
                    "rw",
                    BundlePurpose::Block,
                    &[
                        "||r.example^$dnsrewrite=NOERROR;A;192.0.2.77",
                        "||c.example^$dnsrewrite=NOERROR;CNAME;target.example",
                        "||ads.example^",
                    ],
                ),
            ),
            (
                "hosts",
                bundle_fmt(
                    "hosts",
                    BundlePurpose::Block,
                    &["192.0.2.88 mapped.example"],
                    picket_rules::formats::Format::Hosts,
                ),
            ),
        ],
    );
    let rec = Arc::new(std::sync::Mutex::new(vec![]));
    env.edge()
        .dns
        .hooks
        .firewall
        .store(Arc::new(Box::new(RecFw(Arc::clone(&rec)))));
    let addr = env.dns();
    let m = udp_q(addr, &Q::new("r.example", 1)).await;
    assert_eq!(m.ttls(), vec![60]);
    assert_eq!(rec.lock().unwrap().pop().unwrap().1, 60);
    let m = udp_q(addr, &Q::new("mapped.example", 1)).await;
    assert_eq!(m.ttls(), vec![60]);
    assert_eq!(rec.lock().unwrap().pop().unwrap().1, 60);
    // The CNAME at the clamped block TTL; the target's records at their own clamped TTL (300 →
    // 120), which the firewall gets for the addresses.
    let m = udp_q(addr, &Q::new("c.example", 1)).await;
    assert_eq!(m.types(), vec![5, 1]);
    assert_eq!(m.ttls(), vec![60, 120]);
    assert_eq!(rec.lock().unwrap().pop().unwrap().1, 120);
    // A block isn't clamped and never reaches the firewall.
    let m = udp_q(addr, &Q::new("ads.example", 1)).await;
    assert_eq!(m.ttls(), vec![10]);
    assert!(rec.lock().unwrap().is_empty());
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_tc_fails_the_upstream_and_udp_tc_retries_over_tcp() {
    // Over UDP the answer is truncated; over TCP it is whole.
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.3", 60)]))
    })
    .await;
    let seen_tcp = Arc::clone(&up.seen);
    up.set(move |m: &Msg, _q: &[u8]| {
        let last = seen_tcp
            .lock()
            .unwrap()
            .last()
            .map(|s| s.transport)
            .unwrap_or("udp");
        if last == "udp" {
            Act::Answer(Ans {
                tc: true,
                opt: true,
                ..Default::default()
            })
        } else {
            Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.3", 60)]))
        }
    });
    // A DoT upstream that always sets TC (S6), then a good one.
    let bad_dot = FakeUpstream::dot(|_m: &Msg, _q: &[u8]| {
        Act::Answer(Ans {
            tc: true,
            opt: true,
            ..Default::default()
        })
    })
    .await;
    let good_dot =
        FakeUpstream::dot(|m: &Msg, _q: &[u8]| Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.4", 60)])))
            .await;
    let mut cfg = base_config(
        json!({
            "g": {"upstreams": ["up1"], "strategy": "failover", "optimistic": true},
            "d": {"upstreams": ["bad", "good"], "strategy": "failover", "optimistic": true},
        }),
        json!({"up1": plain_upstream(&up, "udp"), "bad": tls_upstream(&bad_dot, "dot"), "good": tls_upstream(&good_dot, "dot")}),
    );
    cfg["profiles"]["dot"] = json!({"upstream_group": "d"});
    let env = start(cfg.clone(), |_| {}).await;
    let m = udp_q(env.dns(), &Q::new("tc.example", 1)).await;
    assert_eq!(m.ips(), vec!["192.0.2.3".parse::<std::net::IpAddr>().unwrap()]);
    let transports: Vec<&str> = up.seen().iter().map(|s| s.transport).collect();
    assert_eq!(transports, vec!["udp", "tcp"], "UDP TC retried over TCP");
    let mut c = cfg.clone();
    c["lan"] = "dot".into();
    env.set_config(&c).await;
    let m = udp_q(env.dns(), &Q::new("tc2.example", 1)).await;
    assert_eq!(m.ips(), vec!["192.0.2.4".parse::<std::net::IpAddr>().unwrap()]);
    // The good upstream's answer can come first.
    let refused = || {
        env.edge().metrics.snapshot().upstream["bad"]
            .invalid
            .get("tc_stream")
            .is_some_and(|n| *n >= 1)
    };
    assert!(wait_until(T, refused).await);
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doh_upstream_and_invalid_answers_are_counted_per_reason() {
    let doh_up = FakeUpstream::doh(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.44", 60)]))
    })
    .await;
    // Our ID but another question: invalid (edge.md §6: matched on ID plus question).
    let bad = FakeUpstream::dot(|_m: &Msg, q: &[u8]| {
        let mut r = answer(q, &Ans::records(vec![]));
        r[13] = b'z';
        Act::Raw(r)
    })
    .await;
    // A plain upstream whose answer has trailing bytes.
    let trailing = FakeUpstream::plain(|m: &Msg, q: &[u8]| {
        let mut r = answer(q, &Ans::records(vec![a(&m.qname, "192.0.2.1", 60)]));
        r.extend_from_slice(&[0, 0]);
        Act::Raw(r)
    })
    .await;
    let mut cfg = base_config(
        json!({
            "g": {"upstreams": ["bad", "doh"], "strategy": "failover", "optimistic": true},
            "p": {"upstreams": ["trailing"], "strategy": "failover", "optimistic": true},
        }),
        json!({"bad": tls_upstream(&bad, "dot"), "doh": tls_upstream(&doh_up, "doh"), "trailing": plain_upstream(&trailing, "udp")}),
    );
    cfg["profiles"]["p"] = json!({"upstream_group": "p"});
    let env = start(cfg.clone(), |_| {}).await;
    let m = udp_q(env.dns(), &Q::new("x.example", 1)).await;
    assert_eq!(m.ips(), vec!["192.0.2.44".parse::<std::net::IpAddr>().unwrap()]);
    let s = &doh_up.seen()[0];
    assert_eq!(s.raw[..2], [0, 0], "DoH queries use ID 0 (RFC 8484)");
    assert_eq!(s.raw.len() % 128, 0, "padded");
    let mismatches = || {
        let s = env.edge().metrics.snapshot();
        s.upstream["bad"].invalid.get("question_mismatch").copied()
    };
    assert!(wait_until(T, || mismatches() == Some(1)).await);
    // A malformed answer is counted per reason and upstream; no other upstream → SERVFAIL.
    let mut c = cfg.clone();
    c["lan"] = "p".into();
    env.set_config(&c).await;
    let m = udp_q(env.dns(), &Q::new("y.example", 1)).await;
    assert_eq!(m.ede(), vec![(23, "cause=invalid".to_owned())]);
    let s = env.edge().metrics.snapshot();
    assert!(
        s.upstream["trailing"]
            .invalid
            .get("trailing_bytes")
            .copied()
            .unwrap_or(0)
            >= 1,
        "{:?}",
        s.upstream["trailing"].invalid
    );
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prefetch_refreshes_hot_entries_near_expiry() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.6", 3)]))
    })
    .await;
    let env = start(one_upstream(&up, "udp"), |_| {}).await;
    let addr = env.dns();
    udp_q(addr, &Q::new("hot.example", 1)).await;
    // The last 10 % of a 3 s TTL starts at 2.7 s.
    tokio::time::sleep(Duration::from_millis(2750)).await;
    for _ in 0..3 {
        udp_q(addr, &Q::new("hot.example", 1)).await;
    }
    assert!(
        wait_until(T, || up.count() >= 2).await,
        "prefetched in the background"
    );
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_limits_refuse_without_logging() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["limits"] = json!({"client_qps": 1, "client_inflight": 64});
    let env = start(cfg, |_| {}).await;
    let addr = env.dns();
    // Burst = max(5 × qps, 300) = 300; then REFUSED.
    let mut refused = 0;
    for i in 0..320 {
        let m = udp_q(addr, &Q::new(&format!("n{}.ads.example", i % 3), 16)).await;
        if m.rcode == 5 {
            refused += 1;
        }
    }
    assert!(refused >= 15, "{refused}");
    let rejected = env.edge().metrics.snapshot().rejected;
    assert!(rejected >= refused as u64);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let logged = env.q_records().len();
    assert!(logged <= 320 - refused, "refused queries aren't logged: {logged}");
    env.shutdown().await;
}

/// Two sources without a MAC keep their own limits: the first
/// spending its burst leaves the second's whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_without_a_mac_are_limited_apart() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["limits"] = json!({"client_qps": 1, "client_inflight": 64});
    let env = start(cfg, |_| {}).await;
    let edge = env.edge();
    let a: std::net::SocketAddr = "10.20.1.5:53000".parse().unwrap();
    let b: std::net::SocketAddr = "10.20.2.5:53000".parse().unwrap();
    // Burst = max(5 × qps, 300) = 300. Exhaust a's bucket in a bounded loop so a slow host
    // refilling a token or two mid-loop cannot spuriously fail the limiter check.
    let mut admitted = 0usize;
    while picket_edge::dns::pipeline::admit_early(edge, a).is_ok() {
        admitted += 1;
        assert!(admitted < 400, "a was never limited after {admitted} queries");
    }
    assert!(
        admitted >= 300,
        "burst must admit at least 300 queries (got {admitted})"
    );
    for i in 0..8 {
        assert!(
            picket_edge::dns::pipeline::admit_early(edge, b).is_ok(),
            "b's query {i}"
        );
    }
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn panics_in_a_query_task_answer_servfail() {
    struct Boom;
    #[async_trait::async_trait]
    impl picket_edge::dns::FirewallEnsure for Boom {
        async fn ensure(&self, _r: &picket_edge::dns::FwRequest<'_>) -> picket_edge::dns::FwOutcome {
            panic!("injected");
        }
    }
    let up = FakeUpstream::plain(ok_upstream()).await;
    let env = start(one_upstream(&up, "udp"), |_| {}).await;
    env.edge().dns.hooks.firewall.store(Arc::new(
        Box::new(Boom) as Box<dyn picket_edge::dns::FirewallEnsure>
    ));
    let m = udp_q(env.dns(), &Q::new("panic.example", 1)).await;
    assert_eq!(m.rcode, 2);
    assert_eq!(env.edge().metrics.snapshot().panics, 1);
    assert!(
        wait_until(T, || env.core.with(|s| s
            .logs
            .iter()
            .any(|l| l["t"] == "event" && l["kind"] == "panic")))
        .await
    );
    // The edge keeps serving.
    env.edge().dns.hooks.firewall.store(Arc::new(
        Box::new(picket_edge::dns::NoFirewall) as Box<dyn picket_edge::dns::FirewallEnsure>
    ));
    assert_eq!(udp_q(env.dns(), &Q::new("after.example", 1)).await.rcode, 0);
    env.shutdown().await;
}

/// #155: a query ready at once (a cache hit) is served on the UDP receive loop itself, without a
/// task of its own. A panic there (the firewall hook's, on a cached answer) is contained as a
/// task's is: one SERVFAIL, counted, and the socket's next datagram is answered. The pipeline's
/// own catch takes this one; the loop's catch, for a panic outside the pipeline's, is covered by
/// the `poll_once` unit test in `udp.rs` (decision record 0090).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_panic_on_the_udp_ready_path_is_contained() {
    struct Boom;
    #[async_trait::async_trait]
    impl picket_edge::dns::FirewallEnsure for Boom {
        async fn ensure(&self, _r: &picket_edge::dns::FwRequest<'_>) -> picket_edge::dns::FwOutcome {
            panic!("injected");
        }
    }
    let up = FakeUpstream::plain(ok_upstream()).await;
    let env = start(one_upstream(&up, "udp"), |_| {}).await;
    let hot = Q::new("hot.example", 1);
    assert_eq!(udp_q(env.dns(), &hot).await.rcode, 0);
    let asked = up.count();
    let set = |f: Box<dyn picket_edge::dns::FirewallEnsure>| {
        env.edge().dns.hooks.firewall.store(Arc::new(f));
    };
    set(Box::new(Boom));
    assert_eq!(udp_q(env.dns(), &hot).await.rcode, 2);
    assert_eq!(env.edge().metrics.snapshot().panics, 1);
    set(Box::new(picket_edge::dns::NoFirewall));
    let m = udp_q(env.dns(), &hot).await;
    assert_eq!(m.rcode, 0);
    assert_eq!(
        m.ips(),
        vec!["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(up.count(), asked, "both answered from the cache: the ready path");
    env.shutdown().await;
}

/// In an outage a device's queries wait for the upstream in at most a quarter of its places. The rest fail at
/// once, one for a name already waited for too, and names in the cache are answered as before, those past
/// their time too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_outage_delays_no_answer_from_the_cache() {
    let ok = |m: &Msg| {
        let ttl = if m.qname.starts_with("old") { 1 } else { 300 };
        Ans::records(vec![a(&m.qname, "192.0.2.80", ttl)])
    };
    let up = FakeUpstream::plain(move |m: &Msg, _q: &[u8]| Act::Answer(ok(m))).await;
    let cfg = base_config(
        json!({"g": {"upstreams": ["up1"], "strategy": "failover", "optimistic": false}}),
        json!({"up1": plain_upstream(&up, "udp")}),
    );
    let env = start(cfg, patient).await;
    let addr = env.dns();
    let ask = move |name: String| async move { udp_q(addr, &Q::new(&name, 1)).await };
    for name in ["hot.example", "old.example"] {
        assert_eq!(ask(name.into()).await.rcode, 0, "{name}");
    }
    // Broken answers open the breaker at once.
    up.set(move |m: &Msg, q: &[u8]| {
        let mut r = answer(q, &ok(m));
        r.extend_from_slice(&[0, 0]);
        Act::Raw(r)
    });
    for i in 0..picket_edge::dns::upstream::BREAKER_FAILURES {
        assert_eq!(ask(format!("d{i}.example")).await.rcode, 2);
    }
    assert!(env.edge().dns.pool.group_down("g"));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::clone(&gate);
    up.set(move |m: &Msg, _q: &[u8]| Act::Hold(Arc::clone(&held), Box::new(Act::Answer(ok(m)))));
    // flaky-ok: `old.example` expires after a second, and the first query below is the probe after two
    tokio::time::sleep(Duration::from_millis(2_300)).await;
    let down = |m: &Msg| m.rcode == 2 && m.ede() == vec![(23, "cause=down".to_owned())];
    let mut waiting = vec![];
    for i in 0..24 {
        let name = format!("wait{i}.example");
        let reply = tokio::spawn(ask(name.clone()));
        let asked = || up.seen().iter().any(|s| s.msg.qname == name);
        assert!(wait_until(T, || asked() || reply.is_finished()).await);
        if asked() {
            waiting.push(reply);
        } else {
            assert!(down(&reply.await.unwrap()), "{name}");
        }
    }
    assert_eq!(waiting.len(), 16);
    assert!(down(&ask("wait0.example".into()).await));
    let want = ["192.0.2.80".parse::<std::net::IpAddr>().unwrap()];
    assert_eq!(ask("hot.example".into()).await.ips(), want);
    let old = ask("old.example".into()).await;
    assert_eq!(old.ips(), want);
    assert_eq!(old.ede(), vec![(3, "cause=down".to_owned())]);
    // The first valid answer ends the outage.
    gate.add_permits(1);
    for reply in waiting {
        assert_eq!(reply.await.unwrap().ips(), want);
    }
    assert!(!env.edge().dns.pool.group_down("g"));
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_down_condition_and_mixed_groups_refused() {
    let dead = FakeUpstream::plain(|_m: &Msg, _q: &[u8]| Act::Drop).await;
    let dot = FakeUpstream::dot(ok_upstream()).await;
    let mut cfg = base_config(
        json!({
            "g": {"upstreams": ["dead"], "strategy": "failover", "optimistic": true},
            "mixed": {"upstreams": ["dead", "dot"], "strategy": "failover"},
        }),
        json!({"dead": plain_upstream(&dead, "udp"), "dot": tls_upstream(&dot, "dot")}),
    );
    cfg["profiles"]["mixed"] = json!({"upstream_group": "mixed"});
    let env = start(cfg, |_| {}).await;
    assert!(
        env.edge().dns.pool.group("mixed").is_none(),
        "a mixed group is refused"
    );
    // Failures open the breaker; the group is unhealthy. Another query still tries it.
    for i in 0..4 {
        let _ = udp_q(env.dns(), &Q::new(&format!("d{i}.example"), 1)).await;
    }
    assert!(env.edge().dns.pool.group_down("g"));
    let m = udp_q(env.dns(), &Q::new("down.example", 1)).await;
    assert_eq!(m.ede(), vec![(23, "cause=timeout".to_owned())]);
    assert!(
        env.edge().dns.pool.group_down("g"),
        "a query that fails changes nothing"
    );
    // All unhealthy for `down_after` (30 s in production): `upstream_down` for the group, in the
    // heartbeat, and as a condition record.
    let edge = Arc::clone(env.edge());
    let kind = picket_api::session::condition_kind::UPSTREAM_DOWN;
    assert!(wait_until(T, || edge.conditions.is_set(kind, Some("g"))).await);
    assert!(
        wait_until(T, || env
            .core
            .with(|s| s.logs.iter().any(|l| l["t"] == "condition"
                && l["kind"] == kind
                && l["key"] == "g")))
        .await
    );
    // The upstream answers again: after the breaker's open time a probe succeeds and it clears.
    dead.set(ok_upstream());
    // One socket, kept to the end: a reply to one already closed would reach the port's next owner.
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(
        wait_until(Duration::from_secs(20), || {
            probe
                .send_to(&Q::new("probe.example", 1).bytes(), env.dns())
                .unwrap();
            !edge.conditions.is_set(kind, Some("g"))
        })
        .await,
        "cleared once healthy"
    );
    env.shutdown().await;
}

/// rules.md §5, edge.md §4 and §10: a sync lookup is asked only about a query name the local lists
/// (ladder steps 1–3, on the query) left undecided. A name a block bundle blocks or an allow bundle
/// allows never reaches the provider. A block bundle's exception decides nothing, so its name
/// is still looked up. The call starts with the upstream query, not after its answer: response
/// checks (step 5) don't hold it back, and the provider sees only the query name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_lookups_ask_only_about_names_the_local_lists_left_undecided() {
    use picket_lookup::testkit::ScriptedModule;
    use picket_lookup::{Answer, Verdict};
    use std::sync::Mutex;
    use std::time::Instant;
    // When the upstream got the slow name's query, and when the provider was asked about it.
    let upstream_at: Arc<Mutex<Option<Instant>>> = Arc::default();
    let provider_at: Arc<Mutex<Option<Instant>>> = Arc::default();
    let pa = Arc::clone(&provider_at);
    let module = ScriptedModule::new("scripted", move |_cfg, name, _n| {
        if name == "slow-upstream.example" {
            pa.lock().unwrap().get_or_insert_with(Instant::now);
        }
        Box::pin(async move {
            Ok(Answer {
                verdict: if name.starts_with("bad.") || name.starts_with("except.") {
                    Verdict::Block {
                        score: None,
                        reason: "remote".into(),
                    }
                } else {
                    Verdict::Clean
                },
                detail: None,
            })
        })
    });
    let mut reg = picket_lookup::Registry::empty();
    reg.insert(module.clone());
    let ua = Arc::clone(&upstream_at);
    let ok = ok_upstream();
    let up = FakeUpstream::plain(move |m: &Msg, q: &[u8]| {
        if m.qname.trim_end_matches('.') == "slow-upstream.example" {
            ua.lock().unwrap().get_or_insert_with(Instant::now);
            return Act::Delay(Duration::from_millis(800), Box::new(ok(m, q)));
        }
        ok(m, q)
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["allow"] = json!(["allow-common"]);
    cfg["profiles"]["default"]["block"] = json!(["block-common"]);
    cfg["profiles"]["default"]["lookup_providers"] = json!([{"provider": "am", "timing": "before_answer"}]);
    cfg["profiles"]["default"]["before_answer_budget_ms"] = 3000.into();
    cfg["lookup_providers"] = json!({"am": {"module": "scripted", "config": {}, "cache_generation": "0123456789abcdef",
        "before_answer_timeout_ms": 3000, "after_answer_timeout_ms": 5000, "fail_mode": "open",
        "scope": {"exclude_bundles": [], "qtypes": ["A", "AAAA"]}}});
    let reg = Arc::new(reg);
    let env = start(cfg, |t| t.lookup_registry = Some(Arc::clone(&reg))).await;
    set_bundles(
        env.edge(),
        vec![
            (
                "allow-common",
                bundle("allow-common", BundlePurpose::Allow, &["||good.example^"]),
            ),
            (
                "block-common",
                bundle(
                    "block-common",
                    BundlePurpose::Block,
                    &["||ads.example^", "@@||except.ads.example^"],
                ),
            ),
        ],
    );
    let addr = env.dns();
    for name in ["hidden.onion", "localhost", "lab.test", "invalid"] {
        udp_q(addr, &Q::new(name, 1)).await;
    }
    assert!(module.names.lock().unwrap().is_empty());
    assert_eq!(up.count(), 0);
    // Step 3, a block bundle: blocked locally; the provider isn't asked.
    let m = udp_q(addr, &Q::new("x.ads.example", 1)).await;
    assert_eq!(m.ede_codes(), vec![15, 4]);
    assert_eq!(env.q_record("x.ads.example").await["reason"]["step"], 3);
    // Step 2, an allow bundle: allowed locally; the name never leaves the box.
    let m = udp_q(addr, &Q::new("www.good.example", 1)).await;
    assert!(m.ede().is_empty(), "{:?}", m.ede());
    assert_eq!(env.q_record("www.good.example").await["reason"]["step"], 2);
    // Undecided: the provider decides (step 4).
    let m = udp_q(addr, &Q::new("bad.example", 1)).await;
    assert_eq!(m.ede_codes(), vec![15, 4]);
    assert_eq!(env.q_record("bad.example").await["reason"]["step"], 4);
    // A block bundle's exception lets the name pass step 3 without deciding it: still asked.
    let m = udp_q(addr, &Q::new("except.ads.example", 1)).await;
    assert_eq!(m.ede_codes(), vec![15, 4]);
    assert_eq!(env.q_record("except.ads.example").await["reason"]["step"], 4);
    // Asked at the same time as the upstream, not after its (0.8 s late) answer; the reply
    // itself doesn't matter here (the edge may give up on that upstream first).
    let _ = udp_q(addr, &Q::new("slow-upstream.example", 1)).await;
    let (u, p) = (
        upstream_at.lock().unwrap().unwrap(),
        provider_at.lock().unwrap().unwrap(),
    );
    let gap = p.saturating_duration_since(u).max(u.saturating_duration_since(p));
    assert!(
        gap < Duration::from_millis(500),
        "provider asked {gap:?} from the upstream query"
    );
    let asked: Vec<String> = module.names.lock().unwrap().clone();
    assert_eq!(
        asked,
        ["bad.example", "except.ads.example", "slow-upstream.example"],
        "only names the local lists left undecided"
    );
    env.shutdown().await;
}

/// A lookup provider is only asked about the names of its scope: those in each list of included bundles,
/// its own and the profile's, and in none of the excluded ones. Any other name would leave the network
/// against the administrator's choice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_provider_only_sees_the_names_of_its_scope() {
    use picket_lookup::testkit::ScriptedModule;
    use picket_lookup::{Answer, Verdict};
    let asked = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let names = Arc::clone(&asked);
    let module = ScriptedModule::new("scripted", move |_cfg, name, _n| {
        names.lock().unwrap().push(name);
        Box::pin(async {
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let mut reg = picket_lookup::Registry::empty();
    reg.insert(module);
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["lookup_providers"] = json!([{"provider": "am", "timing": "before_answer",
        "include_bundles": ["mine", "gone"], "exclude_bundles": ["profile-out"]}]);
    cfg["profiles"]["default"]["before_answer_budget_ms"] = 3000.into();
    cfg["lookup_providers"] = json!({"am": {"module": "scripted", "config": {}, "cache_generation": "0123456789abcdef",
        "before_answer_timeout_ms": 3000, "after_answer_timeout_ms": 5000, "fail_mode": "open",
        "scope": {"include_bundles": ["all"], "exclude_bundles": ["provider-out"], "qtypes": ["A"]}}});
    let reg = Arc::new(reg);
    let env = start(cfg, |t| t.lookup_registry = Some(Arc::clone(&reg))).await;
    let list = |name: &'static str, rules: &[&str]| (name, bundle(name, BundlePurpose::LookupScope, rules));
    set_bundles(
        env.edge(),
        vec![
            list("all", &["||in.example^", "||other.example^"]),
            list("mine", &["||in.example^", "||elsewhere.example.net^"]),
            list("provider-out", &["||a.in.example^"]),
            list("profile-out", &["||b.in.example^"]),
        ],
    );
    for name in [
        "in.example",
        "x.in.example",
        // In one of the two included lists only.
        "other.example",
        "elsewhere.example.net",
        "neither.example.net",
        // Excluded by the provider, then by the profile.
        "a.in.example",
        "b.in.example",
    ] {
        let m = udp_q(env.dns(), &Q::new(name, 1)).await;
        assert_eq!(m.rcode, 0, "{name}");
    }
    assert_eq!(*asked.lock().unwrap(), ["in.example", "x.in.example"]);
    env.shutdown().await;
}

/// A provider can't be asked about the root or an odd name. With `fail_mode: closed` that blocks them
/// for the types it is asked about, and for no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_provider_leaves_the_root_alone_for_types_it_isnt_asked_about() {
    use picket_lookup::testkit::ScriptedModule;
    use picket_lookup::{Answer, Verdict};
    let module = ScriptedModule::new("scripted", |_cfg, _name, _n| {
        Box::pin(async move {
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let mut reg = picket_lookup::Registry::empty();
    reg.insert(module.clone());
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["lookup_providers"] = json!([{"provider": "am", "timing": "before_answer"}]);
    cfg["lookup_providers"] = json!({"am": {"module": "scripted", "config": {}, "cache_generation": "0123456789abcdef",
        "before_answer_timeout_ms": 3000, "after_answer_timeout_ms": 5000, "fail_mode": "closed",
        "scope": {"exclude_bundles": [], "qtypes": ["A", "AAAA"]}}});
    let env = start(cfg, |t| t.lookup_registry = Some(Arc::new(reg))).await;
    let addr = env.dns();
    for name in ["example.com", ".", "x!y.example", "x!y.listed.example"] {
        // NS, DNSKEY and, answered by the edge itself, ANY.
        for qtype in [2, 48, 255] {
            let m = udp_q(addr, &Q::new(name, qtype)).await;
            assert_eq!((m.rcode, m.ede()), (0, vec![]), "{name} type {qtype}");
            let asked = up
                .seen()
                .iter()
                .any(|q| q.msg.qname == name.trim_end_matches('.') && q.msg.qtype == qtype);
            assert_eq!(asked, qtype != 255, "{name} type {qtype}");
        }
    }
    assert_eq!(module.calls(), 0);
    for name in [".", "x!y.example", "x!y.listed.example"] {
        let m = udp_q(addr, &Q::new(name, 1)).await;
        assert!(
            m.ede().iter().any(|(_, why)| why.starts_with("lookup=am")),
            "{name} A: {:?}",
            m.ede()
        );
    }
    env.shutdown().await;
}

/// A provider can't be asked about a name with an odd label. With `fail_mode: open` it is asked about the
/// domain the name is in, or `a!.evil.example` would get past it. Not about a public suffix, and not where
/// the name or the domain is kept from it: excluded, allowed or answered by a rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_with_an_odd_label_is_looked_up_as_the_domain_it_is_in() {
    use picket_lookup::testkit::ScriptedModule;
    use picket_lookup::{Answer, Verdict};
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    let module = ScriptedModule::new("scripted", move |_cfg, name, _n| {
        log.lock().unwrap().push(name.to_owned());
        Box::pin(async move {
            Ok(Answer {
                verdict: Verdict::Block {
                    score: None,
                    reason: "listed".into(),
                },
                detail: None,
            })
        })
    });
    let mut reg = picket_lookup::Registry::empty();
    reg.insert(module);
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["allow"] = json!(["allowed"]);
    cfg["core"] = json!({"names": ["core.home.example"], "addresses": ["192.0.2.5"]});
    cfg["profiles"]["default"]["block"] = json!(["mapped"]);
    cfg["profiles"]["default"]["lookup_providers"] = json!([{"provider": "am", "timing": "before_answer"}]);
    cfg["profiles"]["default"]["before_answer_budget_ms"] = 3000.into();
    cfg["lookup_providers"] = json!({"am": {"module": "scripted", "config": {}, "cache_generation": "0123456789abcdef",
        "before_answer_timeout_ms": 3000, "after_answer_timeout_ms": 5000, "fail_mode": "open",
        "scope": {"exclude_bundles": ["out"], "qtypes": ["A"]}}});
    let env = start(cfg, |t| t.lookup_registry = Some(Arc::new(reg))).await;
    set_bundles(
        env.edge(),
        vec![
            (
                "out",
                bundle(
                    "out",
                    BundlePurpose::LookupScope,
                    &["|private.example^", "*.half.example^"],
                ),
            ),
            (
                "allowed",
                bundle("allowed", BundlePurpose::Allow, &["@@|allowed.example^"]),
            ),
            (
                "mapped",
                bundle(
                    "mapped",
                    BundlePurpose::Block,
                    &["192.0.2.10 mapped.example", "|listed.example^"],
                ),
            ),
        ],
    );
    for (name, blocked) in [
        ("a!.evil.example", true),
        ("ok.a b.www.evil.example", true),
        // Only the domain is kept from the provider, then only the name.
        ("a!.private.example", false),
        ("a!.half.example", false),
        ("a!.allowed.example", false),
        ("a!.mapped.example", false),
        ("a!.core.home.example", false),
        // The list blocks this domain, but no name below it.
        ("a!.listed.example", true),
        ("a!.co.uk", false),
        // Suffixes by `*.compute.amazonaws.com` and `*.sch.uk`.
        ("a!.eu-west-1.compute.amazonaws.com", false),
        ("a!.sch.uk", false),
        ("a!.example", false),
        ("Printer 1._ipp._tcp.local", false),
    ] {
        let m = udp_q(env.dns(), &Q::new(name, 1)).await;
        let by_provider = m.ede().iter().any(|(_, why)| why.starts_with("lookup=am"));
        assert_eq!(by_provider, blocked, "{name}: {:?}", m.ede());
    }
    assert_eq!(
        *asked.lock().unwrap(),
        ["evil.example", "www.evil.example", "listed.example"]
    );
    // Of a type the provider isn't asked about, and for ANY, only a verdict it has counts.
    for qtype in [16, 255] {
        udp_q(env.dns(), &Q::new("a!.other.example", qtype)).await;
    }
    assert_eq!(asked.lock().unwrap().len(), 3);
    // Without the odd label the two half-kept names show that the rules above hold.
    for (name, asks) in [
        ("private.example", false),
        ("x.private.example", true),
        ("half.example", true),
        ("x.half.example", false),
    ] {
        udp_q(env.dns(), &Q::new(name, 1)).await;
        assert_eq!(asked.lock().unwrap().iter().any(|n| n == name), asks, "{name}");
    }
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_lookups_block_fail_modes_and_late_answers() {
    use picket_lookup::testkit::ScriptedModule;
    use picket_lookup::{Answer, Verdict};
    // Each answer about slow.example takes a permit.
    let late = Arc::new(tokio::sync::Semaphore::new(0));
    let gate = Arc::clone(&late);
    let module = ScriptedModule::new("scripted", move |_cfg, name, _n| {
        let gate = Arc::clone(&gate);
        Box::pin(async move {
            match name.as_str() {
                "bad.example" => Ok(Answer {
                    verdict: Verdict::Block {
                        score: Some(9.0),
                        reason: "malware".into(),
                    },
                    detail: None,
                }),
                "slow.example" => {
                    gate.acquire().await.unwrap().forget();
                    Ok(Answer {
                        verdict: Verdict::Block {
                            score: None,
                            reason: "late".into(),
                        },
                        detail: None,
                    })
                }
                _ => Ok(Answer {
                    verdict: Verdict::Clean,
                    detail: None,
                }),
            }
        })
    });
    let mut reg = picket_lookup::Registry::empty();
    reg.insert(module.clone());
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["logging"]["query_waterfall"] = true.into();
    cfg["profiles"]["default"]["lookup_providers"] = json!([{"provider": "am", "timing": "before_answer"}]);
    cfg["profiles"]["default"]["before_answer_budget_ms"] = 150.into();
    cfg["lookup_providers"] = json!({"am": {"module": "scripted", "config": {}, "cache_generation": "0123456789abcdef",
        "before_answer_timeout_ms": 150, "after_answer_timeout_ms": 5000, "fail_mode": "open",
        "scope": {"exclude_bundles": [], "qtypes": ["A", "AAAA"]}}});
    let reg = Arc::new(reg);
    let env = start(cfg.clone(), |t| t.lookup_registry = Some(Arc::clone(&reg))).await;
    let addr = env.dns();
    // A Block blocks (step 4): EDE `lookup=<provider> verdict=block block=<id>`.
    let m = udp_q(addr, &Q::new("bad.example", 1)).await;
    assert_eq!(m.ede_codes(), vec![15, 4]);
    assert!(
        m.ede()[0].1.starts_with("lookup=am verdict=block block="),
        "{:?}",
        m.ede()
    );
    let rec = env.q_record("bad.example").await;
    assert_eq!(rec["reason"]["step"], 4);
    assert_eq!(rec["reason"]["provider"], "am");
    assert_eq!(rec["lookups"][0]["verdict"], "block");
    assert_eq!(rec["lookups"][0]["reason"], "malware");
    // Clean: resolved.
    assert_eq!(udp_q(addr, &Q::new("good.example", 1)).await.ede(), vec![]);
    // A slow provider under fail_mode open: the reply doesn't wait for its answer; the late
    // answer is logged as a `lookup` record and lands in the RAM tier.
    let m = udp_q(addr, &Q::new("slow.example", 1)).await;
    assert!(m.ede().is_empty(), "fail open");
    let rec = env.q_record("slow.example").await;
    assert_eq!(rec["lookups"][0]["timed_out"], true);
    let spans = waterfall(&rec);
    let lookup = spans.iter().find(|s| s["operation"] == "provider").unwrap();
    assert_eq!(lookup["outcome"], "timeout");
    assert_eq!(lookup["fail_mode"], "open");
    assert_eq!(lookup["role"], "nonblocking");
    let resolution = spans.iter().find(|s| s["operation"] == "resolution").unwrap();
    assert!(resolution["start_us"].as_u64().unwrap() <= span_end(lookup));
    assert!(lookup["start_us"].as_u64().unwrap() <= span_end(resolution));
    assert_eq!(rec["lookups"][0]["retry"], true);
    late.add_permits(1);
    assert!(
        wait_until(T, || env.core.with(|s| s
            .logs
            .iter()
            .any(|l| l["t"] == "lookup" && l["qname"] == "slow.example")))
        .await,
        "late answer logged"
    );
    // Next time the RAM tier has the late Block.
    let m = udp_q(addr, &Q::new("slow.example", 1)).await;
    assert_eq!(m.ede_codes(), vec![15, 4]);
    // fail_mode closed: a timeout blocks, with verdict=timeout.
    let mut c = cfg.clone();
    c["lookup_providers"]["am"]["fail_mode"] = "closed".into();
    c["lookup_providers"]["am"]["cache_generation"] = "fedcba9876543210".into();
    env.set_config(&c).await;
    let m = udp_q(env.dns(), &Q::new("slow.example", 1)).await;
    assert!(m.ede()[0].1.contains("verdict=timeout"), "{:?}", m.ede());
    let rec = env
        .q_record_where("slow.example", |q| {
            q["reason"]["provider"] == "am" && q["lookups"][0]["timed_out"] == true
        })
        .await;
    assert!(
        waterfall(&rec)
            .iter()
            .any(|s| s["operation"] == "provider" && s["fail_mode"] == "closed" && s["role"] == "blocking")
    );
    // Lookup metrics reach the heartbeat.
    assert!(
        wait_until(T, || env.core.with(|s| s.heartbeats.last().is_some_and(|h| h
            .metrics
            .lookups
            .get("am")
            .is_some_and(|l| l.calls >= 2))))
        .await
    );
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listeners_rebind_and_keep_unchanged_sockets() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "other", "proto": "dns", "bind": "127.0.0.1:0"},
    ]);
    let env = start(cfg.clone(), |_| {}).await;
    let edge = Arc::clone(env.edge());
    let first = env.addr("lan-dns");
    let other = env.addr("other");
    // ready_version is set once listeners are bound; the watchdog uses the test query.
    assert!(wait_until(T, || edge.state.get().ready_version.is_some()).await);
    assert!(edge.watchdog.in_pipeline_mode());
    let passes = edge.watchdog.pings.load(Ordering::Relaxed);
    let _ = passes;
    assert_eq!(picket_edge::dns::pipeline::self_test(&edge).await, Ok(()));
    // A config change that drops "other" and keeps "lan-dns": lan-dns keeps its socket.
    let mut c = cfg.clone();
    c["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
    ]);
    env.set_config(&c).await;
    assert!(wait_until(T, || edge.dns.listeners.status().len() == 1).await);
    assert_eq!(env.addr("lan-dns"), first, "unchanged sockets are kept");
    assert!(
        udp(other, &Q::new("x.example", 1).bytes()).await.is_none(),
        "dropped listener closed"
    );
    assert_eq!(udp_q(first, &Q::new("x.example", 1)).await.rcode, 0);
    // The status lists listeners; the admin `explain` works offline.
    let sock = env._d.run.join("edge.sock");
    let v = picket_edge::admin::call(&sock, "status", json!({}))
        .await
        .unwrap();
    assert_eq!(v["listeners"][0]["id"], "lan-dns");
    assert_eq!(v["listeners"][0]["state"], "bound");
    let v = picket_edge::admin::call(&sock, "explain", json!({"name": "x.example", "type": "AAAA"}))
        .await
        .unwrap();
    assert_eq!(v["decision"], "resolve");
    assert_eq!(v["profile"], "default");
    let v = picket_edge::admin::call(
        &sock,
        "explain",
        json!({"name": "_dns.resolver.arpa", "type": "SVCB"}),
    )
    .await
    .unwrap();
    assert_eq!(
        (&v["decision"], &v["rcode"]),
        (&json!("local"), &json!("NOERROR"))
    );
    assert!(v["why"].as_str().unwrap().contains("encrypted DNS"), "{v}");
    env.shutdown().await;
}

/// A port in use. A DNS listener binds UDP and TCP on its port, so it is held in both: holding only UDP let the
/// retry fail on TCP whenever another test's socket used that TCP port (seen under parallel load), and the
/// condition never cleared within T.
fn busy_port() -> ((std::net::UdpSocket, std::net::TcpListener), u16) {
    loop {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if let Ok(udp) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
            return ((udp, tcp), port);
        }
    }
}

/// A listener that can't bind is reported until it is removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_listener_is_no_longer_reported_as_failed() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let (_busy, busy_port) = busy_port();
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "busy", "proto": "dns", "bind": format!("127.0.0.1:{busy_port}")},
    ]);
    let env = start(cfg.clone(), |_| {}).await;
    let failed = || {
        let kind = picket_api::session::condition_kind::LISTENER_FAILED;
        env.edge().conditions.is_set(kind, Some("busy"))
    };
    assert!(wait_until(T, failed).await);
    cfg["listeners"].as_array_mut().unwrap().pop();
    env.set_config(&cfg).await;
    assert!(wait_until(T, || !failed()).await);
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bind_failures_hold_listener_failed() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let (busy, busy_port) = busy_port();
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "busy", "proto": "dns", "bind": format!("127.0.0.1:{busy_port}")},
    ]);
    let env = start(cfg, |_| {}).await;
    let edge = Arc::clone(env.edge());
    let kind = picket_api::session::condition_kind::LISTENER_FAILED;
    assert!(wait_until(T, || edge.conditions.is_set(kind, Some("busy"))).await);
    // The port frees up: the retry binds it and the condition clears.
    drop(busy);
    assert!(wait_until(T, || !edge.conditions.is_set(kind, Some("busy"))).await);
    assert!(wait_until(T, || edge.dns.listeners.all_bound()).await);
    env.shutdown().await;
}

/// An IPv4 datagram from `src` to `dst` carrying `payload` over UDP, header included (the kernel
/// fills in the total length and the header checksum; the UDP checksum is left 0, "none").
fn raw_udp4(src: std::net::SocketAddrV4, dst: std::net::SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
    p.extend_from_slice(&src.ip().octets());
    p.extend_from_slice(&dst.ip().octets());
    p.extend_from_slice(&src.port().to_be_bytes());
    p.extend_from_slice(&dst.port().to_be_bytes());
    p.extend_from_slice(&(udp_len as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p
}

/// Issue #193: UDP datagrams whose source can't be a unicast client (port 0, `0.0.0.0/8`,
/// multicast, the limited broadcast, the arrival interface's directed broadcast) are dropped
/// before the pipeline sees them and counted as `rejected`; loopback clients are still answered.
/// The sources are forged with a raw socket, so the test needs CAP_NET_RAW and is skipped
/// without it. The kernel delivers such datagrams on loopback without its martian checks; the
/// unspecified `0.0.0.0` itself can't be forged (the kernel fills in a zero source), and the
/// policy's unit tests cover it and IPv4-mapped sources.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_datagrams_from_invalid_sources_are_dropped_and_counted() {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let raw = match Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(255))) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("skipped: no raw socket ({e}); forging sources needs CAP_NET_RAW");
            return;
        }
    };
    let up = FakeUpstream::plain(ok_upstream()).await;
    let env = start(one_upstream(&up, "udp"), |_| {}).await;
    let edge = Arc::clone(env.edge());
    let std::net::SocketAddr::V4(dst) = env.dns() else {
        panic!("an IPv4 listener")
    };
    // A loopback client is answered.
    assert_eq!(udp_q(env.dns(), &Q::new("ok.example", 1)).await.rcode, 0);
    let queries = edge.metrics.snapshot().queries;
    let mut forged: Vec<&str> = vec![
        "127.0.0.1:0",
        "0.1.2.3:53000",
        "224.0.0.251:5353",
        "239.255.255.250:1900",
        "255.255.255.255:53000",
    ];
    // The directed broadcast of loopback's 127.0.0.0/8, once the interface table is read.
    if wait_until(T, || edge.dns.interfaces.available()).await {
        forged.push("127.255.255.255:53000");
    }
    let before = edge.metrics.snapshot().rejected;
    for (i, src) in forged.iter().enumerate() {
        let src: std::net::SocketAddrV4 = src.parse().unwrap();
        let q = Q::new(&format!("forged{i}.example"), 1).bytes();
        raw.send_to(
            &raw_udp4(src, dst, &q),
            &SockAddr::from(std::net::SocketAddr::V4(dst)),
        )
        .unwrap();
    }
    let want = before + forged.len() as u64;
    assert!(
        wait_until(T, || edge.metrics.snapshot().rejected >= want).await,
        "every forged datagram counts as rejected: {} of {want}",
        edge.metrics.snapshot().rejected
    );
    // None reached the pipeline: no decision counted, no upstream query, no log record.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(edge.metrics.snapshot().queries, queries);
    assert_eq!(up.count(), 1, "only ok.example went upstream");
    assert!(
        env.q_records()
            .iter()
            .all(|r| !r["qname"].as_str().unwrap_or("").starts_with("forged")),
        "no forged query was logged"
    );
    // A forged source from an ordinary unicast address still goes through (the policy, not the
    // raw socket, decides).
    let src: std::net::SocketAddrV4 = "127.0.0.2:53000".parse().unwrap();
    let q = Q::new("forged-unicast.example", 1).bytes();
    raw.send_to(
        &raw_udp4(src, dst, &q),
        &SockAddr::from(std::net::SocketAddr::V4(dst)),
    )
    .unwrap();
    assert!(
        wait_until(T, || edge.metrics.snapshot().queries > queries).await,
        "a unicast source reaches the pipeline"
    );
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flush_requests_empty_the_cache() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let env = start(one_upstream(&up, "udp"), |_| {}).await;
    udp_q(env.dns(), &Q::new("f.example", 1)).await;
    udp_q(env.dns(), &Q::new("f.example", 1)).await;
    assert_eq!(up.count(), 1);
    let mut c = one_upstream(&up, "udp");
    c["flush"] = json!({"dns": "1111222233334444"});
    env.set_config(&c).await;
    assert!(
        wait_until(T, || env.edge().state.get().applied.flush_dns.as_deref()
            == Some("1111222233334444"))
        .await
    );
    udp_q(env.dns(), &Q::new("f.example", 1)).await;
    assert_eq!(up.count(), 2, "flushed");
    env.shutdown().await;
}

/// An upstream with 50 KB of text for each name below big.example.
async fn big_upstream() -> FakeUpstream {
    FakeUpstream::plain(|m: &Msg, q: &[u8]| {
        if m.qname.ends_with(".big.example") {
            let text = [&[200u8][..], &[b'x'; 200]].concat();
            let rr = |i: u8| Rr {
                owner: m.qname.clone(),
                rtype: 16,
                ttl: 300,
                rdata: [&text[..], &[1, i]].concat(),
            };
            Act::Answer(Ans::records((0..250).map(rr).collect()))
        } else {
            ok_upstream()(m, q)
        }
    })
    .await
}

/// A TCP connection to `addr` that takes little from the network by itself.
async fn slow_reader(addr: std::net::SocketAddr) -> tokio::net::TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.connect(addr).await.unwrap()
}

/// The question for text below big.example number `i`, as a stream takes it.
fn big_question(i: usize) -> Vec<u8> {
    let q = Q::new(&format!("n{i}.big.example"), 16).bytes();
    [&(q.len() as u16).to_be_bytes()[..], &q].concat()
}

/// Whether the device is over its limit of queries in flight for a second. While large answers are on
/// their way here, a refusal passes at once.
async fn stays_refused(addr: std::net::SocketAddr) -> bool {
    let since = std::time::Instant::now();
    while udp_q(addr, &Q::new("small.example", 1)).await.rcode == 5 {
        if since.elapsed() > Duration::from_secs(1) {
            return true;
        }
    }
    false
}

/// Asks until the device isn't over its limit any more.
async fn answered_again(addr: std::net::SocketAddr) {
    let deadline = std::time::Instant::now() + T;
    while udp_q(addr, &Q::new("small.example", 1)).await.rcode != 0 {
        assert!(std::time::Instant::now() < deadline, "the device stays refused");
    }
}

/// Replies that wait for a client which doesn't read them count for its device's queries in flight: they
/// would fill the edge's memory, up to 64 KiB each. Once the client is gone, the device is answered again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unread_replies_count_for_the_devices_queries_in_flight() {
    use tokio::io::AsyncWriteExt as _;
    let up = big_upstream().await;
    let mut cfg = one_upstream(&up, "tcp");
    cfg["limits"] = json!({"client_qps": 100000, "client_inflight": 2});
    let env = start(cfg, |_| {}).await;
    let addr = env.dns();
    // The edge's own test query would take one of the device's places.
    let edge = Arc::clone(env.edge());
    let _no_self_test = hold_off_self_tests(&edge).await;
    let mut unread = slow_reader(addr).await;
    // The system takes some megabytes before replies wait in the edge. While the device is answered, at
    // most one of its two places is taken, so the next question reaches the upstream.
    let mut sent = 0;
    while !stays_refused(addr).await {
        assert!(sent < 300, "{sent} replies wait unread");
        unread.write_all(&big_question(sent)).await.unwrap();
        sent += 1;
        // And the small question, which is answered from the cache after the first time.
        assert!(wait_until(T, || up.count() == sent + 1).await);
    }
    drop(unread);
    answered_again(addr).await;
    env.shutdown().await;
}

/// The same over HTTP/2, for a client that takes one byte of each reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unread_doh_replies_count_for_the_devices_queries_in_flight() {
    let up = big_upstream().await;
    let mut cfg = doh_config(json!({"up1": plain_upstream(&up, "tcp")}));
    cfg["limits"] = json!({"client_qps": 100000, "client_inflight": 2});
    let (env, c) = start_tls(cfg, "lan-doh", |_| {}).await;
    // The edge's own test query would take one of the device's places.
    let edge = Arc::clone(env.edge());
    let _no_self_test = hold_off_self_tests(&edge).await;
    let mut h2 = hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
    h2.initial_stream_window_size(1);
    let mut s = doh_conn_with(&h2, env.addr("lan-doh"), &c).await;
    let mut unread = vec![];
    for i in 0..2 {
        let q = Q::new(&format!("n{i}.big.example"), 16).bytes();
        let r = s.send_request(doh_post(None, whole(&q))).await.unwrap();
        assert_eq!(r.status(), 200);
        unread.push(r);
    }
    assert!(stays_refused(env.dns()).await);
    drop((unread, s));
    answered_again(env.dns()).await;
    env.shutdown().await;
}

/// A client may send more queries at once over one connection than the 64 its device may have in flight, and read
/// the answers as slowly as it likes: the edge reads on when there is room, and refuses none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_pipeline_is_answered_in_full() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    const QUERIES: usize = 200;
    let up = big_upstream().await;
    let mut cfg = one_upstream(&up, "tcp");
    cfg["limits"] = json!({"client_qps": 100000, "client_inflight": 64});
    let env = start(cfg, |_| {}).await;
    // The edge's own test query would take one of the device's places.
    let edge = Arc::clone(env.edge());
    let _no_self_test = hold_off_self_tests(&edge).await;
    let mut client = slow_reader(env.dns()).await;
    let questions: Vec<u8> = (0..QUERIES).flat_map(big_question).collect();
    client.write_all(&questions).await.unwrap();
    for n in 0..QUERIES {
        let len = tokio::time::timeout(T, client.read_u16()).await.unwrap().unwrap();
        let mut reply = vec![0; usize::from(len)];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(parse(&reply).rcode, 0, "reply {n}");
    }
    env.shutdown().await;
}

/// Issue #174: a flush isn't undone by work already in flight. A query after the flush doesn't
/// join the upstream query started before it, and that query's answer, arriving after the flush,
/// isn't cached: later queries keep getting the answer fetched after the flush.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flush_isnt_undone_by_a_lookup_in_flight() {
    let calls = Arc::new(AtomicU32::new(0));
    let c = Arc::clone(&calls);
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::clone(&gate);
    // The first upstream query (begun before the flush) is held and says 192.0.2.1; later ones
    // are quick and say 192.0.2.2.
    let up = FakeUpstream::plain(move |m: &Msg, _q: &[u8]| {
        if c.fetch_add(1, Ordering::SeqCst) == 0 {
            Act::Hold(
                Arc::clone(&held),
                Box::new(Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 300)]))),
            )
        } else {
            Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.2", 300)]))
        }
    })
    .await;
    // Over TCP: a slow UDP answer has its query sent again.
    let cfg = one_upstream(&up, "tcp");
    let env = start(cfg.clone(), patient).await;
    let addr = env.dns();
    let ip = |s: &str| vec![s.parse::<std::net::IpAddr>().unwrap()];
    let early = tokio::spawn(async move { udp_q(addr, &Q::new("fl.example", 1)).await });
    assert!(
        wait_until(T, || calls.load(Ordering::SeqCst) == 1).await,
        "the first query is in flight"
    );
    let mut c = cfg.clone();
    c["flush"] = json!({"dns": "5555666677778888"});
    env.set_config(&c).await;
    assert!(
        wait_until(T, || env.edge().state.get().applied.flush_dns.as_deref()
            == Some("5555666677778888"))
        .await
    );
    assert_eq!(
        up.count(),
        1,
        "the flush came while the first query was in flight"
    );
    // After the flush: an upstream query of its own, not the one in flight.
    let m = udp_q(addr, &Q::new("fl.example", 1)).await;
    assert_eq!(m.ips(), ip("192.0.2.2"));
    assert_eq!(up.count(), 2);
    // The query from before the flush still gets its answer...
    gate.add_permits(1);
    assert_eq!(early.await.unwrap().ips(), ip("192.0.2.1"));
    // ...which doesn't replace the cached post-flush answer.
    let m = udp_q(addr, &Q::new("fl.example", 1)).await;
    assert_eq!(m.ips(), ip("192.0.2.2"));
    assert_eq!(up.count(), 2, "served from the cache");
    env.shutdown().await;
}

/// A self-signed certificate and key PEM for `name`.
fn self_signed(name: &str) -> (String, String) {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    (cert.pem(), kp.serialize_pem())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_json_lookups_use_the_edges_http_client_and_resolver() {
    use http_body_util::Full;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    // An HTTPS API at api.test, which the edge resolves through its own upstreams.
    let (cert, key) = self_signed("api.test");
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let certs: Vec<_> = rustls_pki_types::CertificateDer::pem_slice_iter(cert.as_bytes())
        .map(|c| c.unwrap())
        .collect();
    let mut sc =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
    let api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = api.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU32::new(0));
    let h2 = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        loop {
            let Ok((c, _)) = api.accept().await else { return };
            let acc = acceptor.clone();
            let hits = Arc::clone(&h2);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(c).await else { return };
                let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let body = match req.uri().path() {
                        "/v1/domain/bad.example" => r#"{"risk": 9}"#,
                        _ => r#"{"risk": 1}"#,
                    };
                    async move {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            bytes::Bytes::from(body),
                        )))
                    }
                });
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test mock server/client I/O where peer may disconnect"
                )]
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| match (m.qname.as_str(), m.qtype) {
        ("api.test", 1) => Act::Answer(Ans::records(vec![a("api.test", "127.0.0.1", 300)])),
        ("api.test", _) => Act::Answer(Ans::records(vec![])),
        _ => Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 300)])),
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["lookup_providers"] = json!([{"provider": "api", "timing": "before_answer"}]);
    cfg["profiles"]["default"]["before_answer_budget_ms"] = 3000.into();
    cfg["lookup_providers"] = json!({"api": {"module": "http_json", "cache_generation": "0123456789abcdef",
        "config": {"url": format!("https://api.test:{api_port}/v1/domain/{{domain}}"),
                   "verdict": {"path": "$.risk", "block_if": ">= 7", "clean_if": "< 4"}},
        "before_answer_timeout_ms": 3000, "after_answer_timeout_ms": 5000, "scope": {"exclude_bundles": []}}});
    let env = start(cfg, |t| t.dns.http_roots = Some(cert.clone())).await;
    let m = udp_q(env.dns(), &Q::new("bad.example", 1)).await;
    assert_eq!(m.ede_codes(), vec![15, 4], "{m:?}");
    let m = udp_q(env.dns(), &Q::new("good.example", 1)).await;
    assert!(m.ede().is_empty());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(
        up.seen().iter().any(|s| s.msg.qname == "api.test"),
        "resolved through the edge's upstreams"
    );
    server.abort();
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_lookups_ask_their_servers_over_the_upstream_transports() {
    // A filtering resolver over DoT: EDE 15 for blocked names.
    let filt = FakeUpstream::dot(|m: &Msg, _q: &[u8]| {
        if m.qname == "bad.example" {
            Act::Answer(Ans {
                rcode: 3,
                ede: vec![(15, "blocked".into())],
                opt: true,
                ..Default::default()
            })
        } else {
            Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 60)]))
        }
    })
    .await;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["lookup_providers"] = json!([{"provider": "q9", "timing": "before_answer"}]);
    cfg["profiles"]["default"]["before_answer_budget_ms"] = 2000.into();
    cfg["lookup_providers"] = json!({"q9": {"module": "dns", "cache_generation": "0123456789abcdef",
        "config": {"transport": "dot",
                   "servers": [{"ip": "127.0.0.1", "port": filt.addr.port(), "tls_host": UPSTREAM_TLS_NAME, "trust_store": filt.cert_pem}],
                   "rules": [{"id": "00000000000000000000000000000001", "when": {"ede": [15]}, "verdict": "block"}]},
        "before_answer_timeout_ms": 2000, "after_answer_timeout_ms": 5000, "scope": {"exclude_bundles": []}}});
    let env = start(cfg, |_| {}).await;
    let m = udp_q(env.dns(), &Q::new("bad.example", 1)).await;
    assert_eq!(m.ede_codes(), vec![15, 4]);
    assert!(
        m.ede()[0].1.starts_with("lookup=q9 verdict=block"),
        "{:?}",
        m.ede()
    );
    let rec = env.q_record("bad.example").await;
    assert_eq!(rec["lookups"][0]["detail"]["transport"], "dot");
    let s = &filt.seen()[0];
    assert_eq!(s.raw.len() % 128, 0, "lookup queries to DoT servers are padded");
    // The upstream query ran in parallel with the lookup (latency = max, edge.md §4); the lookup
    // server's answer never enters the DNS cache: a good name still goes upstream.
    assert_eq!(
        up.seen().iter().filter(|s| s.msg.qname == "bad.example").count(),
        1
    );
    let m = udp_q(env.dns(), &Q::new("good.example", 1)).await;
    assert_eq!(
        m.ips(),
        vec!["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]
    );
    env.shutdown().await;
}

/// Names whose own data makes the filtering resolver's answers unusable (nine aliases in a row, one
/// more than are followed) don't switch the lookup off for others: the next name is still blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_domains_odd_answers_leave_a_lookup_working() {
    let asked = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let names_asked = Arc::clone(&asked);
    let filt = FakeUpstream::plain(move |m: &Msg, _q: &[u8]| {
        if m.qname == "bad.example" {
            return Act::Answer(Ans {
                rcode: 3,
                ede: vec![(15, "blocked".into())],
                opt: true,
                ..Default::default()
            });
        }
        names_asked.lock().unwrap().insert(m.qname.clone());
        let mut names = vec![m.qname.clone()];
        names.extend((0..9).map(|i| format!("a{i}.example")));
        let chain = names.windows(2).map(|w| cname(&w[0], &w[1], 60)).collect();
        Act::Answer(Ans::records(chain))
    })
    .await;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["lookup_providers"] = json!([{"provider": "q9", "timing": "before_answer"}]);
    cfg["profiles"]["default"]["before_answer_budget_ms"] = 2000.into();
    cfg["lookup_providers"] = json!({"q9": {"module": "dns", "cache_generation": "0123456789abcdef",
        "config": {"transport": "udp",
                   "servers": [{"ip": "127.0.0.1", "port": filt.addr.port()}],
                   "rules": [{"id": "00000000000000000000000000000001", "when": {"ede": [15]}, "verdict": "block"}]},
        "before_answer_timeout_ms": 2000, "after_answer_timeout_ms": 5000, "scope": {"exclude_bundles": []}}});
    let env = start(cfg, |_| {}).await;
    // More than the failures in a row that pause a provider.
    for i in 0..8 {
        let m = udp_q(env.dns(), &Q::new(&format!("odd{i}.example"), 1)).await;
        assert_eq!(m.rcode, 0, "the provider's fail mode is open");
    }
    assert_eq!(asked.lock().unwrap().len(), 8, "each name was looked up");
    let m = udp_q(env.dns(), &Q::new("bad.example", 1)).await;
    assert_eq!(m.ede_codes(), vec![15, 4], "still blocked");
    env.shutdown().await;
}

/// Parallel `before_answer` providers share the profile's `before_answer_budget_ms` from query
/// receipt: a provider with `before_answer_timeout_ms` (5000 ms) larger than the profile budget
/// (150 ms) is clamped to the budget while a fast parallel provider still finishes within budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn before_answer_budget_clamps_longer_provider_timeout_in_parallel() {
    let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_port = slow_listener.local_addr().unwrap().port();
    // Accepts and holds open without replying, forcing timeout clamping.
    let _slow_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = slow_listener.accept().await {
            held.push(s);
        }
    });
    let fast = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 60)]))
    })
    .await;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["before_answer_budget_ms"] = 150.into();
    cfg["profiles"]["default"]["lookup_providers"] = json!([
        {"provider": "slow", "timing": "before_answer"},
        {"provider": "fast", "timing": "before_answer"},
    ]);
    cfg["lookup_providers"] = json!({
        "slow": {
            "module": "dns",
            "cache_generation": "0123456789abcdef",
            "config": {"transport": "tcp", "servers": [{"ip": "127.0.0.1", "port": slow_port}], "rules": []},
            "before_answer_timeout_ms": 5000,
            "after_answer_timeout_ms": 5000,
            "fail_mode": "open",
            "scope": {"exclude_bundles": []}
        },
        "fast": {
            "module": "dns",
            "cache_generation": "0123456789abcdef",
            "config": {"transport": "udp", "servers": [{"ip": "127.0.0.1", "port": fast.addr.port()}], "rules": []},
            "before_answer_timeout_ms": 5000,
            "after_answer_timeout_ms": 5000,
            "fail_mode": "open",
            "scope": {"exclude_bundles": []}
        }
    });
    let env = start(cfg, |_| {}).await;
    let t0 = std::time::Instant::now();
    let m = udp_q(env.dns(), &Q::new("clamp.example", 1)).await;
    let elapsed = t0.elapsed();
    assert_eq!(m.rcode, 0);
    assert!(
        elapsed < Duration::from_secs(2),
        "profile before_answer_budget_ms must clamp 5000ms provider timeout, elapsed={elapsed:?}"
    );
    let rec = env.q_record("clamp.example").await;
    let lookups = rec["lookups"].as_array().unwrap();
    let slow_rec = lookups.iter().find(|l| l["provider"] == "slow").unwrap();
    let fast_rec = lookups.iter().find(|l| l["provider"] == "fast").unwrap();
    assert_eq!(slow_rec["timed_out"], true, "{slow_rec}");
    assert_eq!(fast_rec["verdict"], "clean", "{fast_rec}");
    assert_eq!(fast_rec["timed_out"], false, "{fast_rec}");
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doh_and_tcp_listener_edges() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["logging"]["query_waterfall"] = true.into();
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    let (env, c) = start_tls(cfg, "lan-doh", |t| {
        t.dns.listener_limits.idle_timeout = Duration::from_millis(1000);
        t.dns.listener_limits.max_connections = 2;
    })
    .await;
    let edge = Arc::clone(env.edge());
    let doh_addr = env.addr("lan-doh");
    let q = Q::new("www.example.com", 1).bytes();
    // GET and POST.
    let (st, _, body) = doh(doh_addr, "dns.home.arpa", &c, "/dns-query", &q, true, &[]).await;
    assert_eq!(st, 200);
    assert_eq!(parse(&body).rcode, 0);
    let (st, _, _) = doh(doh_addr, "dns.home.arpa", &c, "/dns-query", &q, false, &[]).await;
    assert_eq!(st, 200);
    let rec = env.q_record("www.example.com").await;
    assert_eq!(env.delivery(&rec).await["outcome"], "http_handoff");
    // Each doh() opens a new HTTP/2 connection. Reading its response can precede
    // the server releasing its slot. Free both slots before the next pair.
    let me = loopback_source();
    let connections = || edge.dns.listeners.shares.connections(&me);
    assert!(wait_until(T, || connections() == 0).await);
    // Other paths 404; a query with QR set gets no reply (400).
    let (st, _, _) = doh(doh_addr, "dns.home.arpa", &c, "/other", &q, true, &[]).await;
    assert_eq!(st, 404);
    let mut qr = q.clone();
    qr[2] |= 0x80;
    let (st, _, _) = doh(doh_addr, "dns.home.arpa", &c, "/dns-query", &qr, false, &[]).await;
    assert_eq!(st, 400);
    // The source count covers both listeners. Drain DoH before counting TCP.
    assert!(wait_until(T, || connections() == 0).await);
    // TCP: at most max_connections; an idle connection is closed.
    let addr = env.dns();
    let c1 = tokio::net::TcpStream::connect(addr).await.unwrap();
    let c2 = tokio::net::TcpStream::connect(addr).await.unwrap();
    assert!(wait_until(T, || connections() == 2).await);
    let mut c3 = tokio::net::TcpStream::connect(addr).await.unwrap();
    use tokio::io::AsyncReadExt;
    let mut b = [0u8; 1];
    let r = tokio::time::timeout(Duration::from_secs(2), c3.read(&mut b)).await;
    assert!(
        matches!(r, Ok(Ok(0)) | Ok(Err(_))),
        "the third connection is closed at once: {r:?}"
    );
    let mut c1 = c1;
    let r = tokio::time::timeout(Duration::from_secs(5), c1.read(&mut b)).await;
    assert!(
        matches!(r, Ok(Ok(0)) | Ok(Err(_))),
        "idle connections are closed: {r:?}"
    );
    drop(c2);
    // Listener self-check passes with every listener bound.
    assert!(edge.dns.listeners.all_bound());
    env.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// Review round 1 (edge DNS data path): regressions for the validated findings.

fn stored_dns_allow(id: &str, target: &str) -> picket_edge::allows::StoredAllow {
    serde_json::from_value(json!({
        "allow_id": id, "kind": "dns", "device": "02:00:00:00:00:01", "source_addr": "127.0.0.1",
        "profile": "default", "target": target, "created_at": "2026-01-01T00:00:00.000000Z",
        "expires_at": "2099-01-01T00:00:00.000000Z",
    }))
    .unwrap()
}

/// D1 (edge.md §12, rules.md §5 step 1): ladder step 1 follows every change to `allows.json`. The
/// index was cached by the snapshot's address without keeping the snapshot alive, so a later
/// snapshot at a reused address kept a revoked allow working and hid a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn temp_allow_index_follows_every_allows_change() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["b"]);
    // The allow is one its profile permits, so no re-check ends it.
    cfg["profiles"]["default"]["temporary_allows"] = json!({"self_service": true, "max_duration": "24h"});
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![("b", bundle("b", BundlePurpose::Block, &["||ads.example^"]))],
    );
    let addr = env.dns();
    let blocked = |m: &Msg| m.ede_codes().contains(&15);
    assert!(blocked(&udp_q(addr, &Q::new("ads.example", 1)).await));
    let allows = &env.edge().allows;
    let (mut revoked_still_allowed, mut new_allow_ignored) = (0, 0);
    let rounds = 100;
    for i in 0..rounds {
        allows.upsert(stored_dns_allow("x", "ads.example")).unwrap();
        if blocked(&udp_q(addr, &Q::new("ads.example", 1)).await) {
            new_allow_ignored += 1;
        }
        allows.end(&["x".into()], picket_api::logs::AllowAction::Revoked, "test");
        allows
            .upsert(stored_dns_allow(&format!("z{i}"), "other.example"))
            .unwrap();
        if !blocked(&udp_q(addr, &Q::new("ads.example", 1)).await) {
            revoked_still_allowed += 1;
        }
        allows.end(&[format!("z{i}")], picket_api::logs::AllowAction::Revoked, "test");
    }
    assert_eq!(
        (revoked_still_allowed, new_allow_ignored),
        (0, 0),
        "revoked allows still applied / new allows ignored over {rounds} rounds"
    );
    env.shutdown().await;
}

/// D2 (edge.md §8): one optimistic refresh in flight at a time, and a failed one doesn't stop
/// later ones, so a stale answer isn't pinned until `stale_max` after one failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_optimistic_refresh_doesnt_pin_the_stale_answer() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.5", 1)]))
    })
    .await;
    // Over TCP: a UDP query without an answer is sent again.
    let env = start(one_upstream(&up, "tcp"), |_| {}).await;
    let addr = env.dns();
    udp_q(addr, &Q::new("latch.example", 1)).await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    // The upstream is unreachable when the first optimistic serve triggers its refresh.
    up.set(|_m: &Msg, _q: &[u8]| Act::Drop);
    let m = udp_q(addr, &Q::new("latch.example", 1)).await;
    assert_eq!(m.ede(), vec![(3, "cause=optimistic".to_owned())]);
    // While that refresh is in flight, more stale serves start no other one.
    let n = up.count();
    for _ in 0..5 {
        udp_q(addr, &Q::new("latch.example", 1)).await;
    }
    assert!(
        up.count() <= n + 1,
        "single-flighted: {} refreshes",
        up.count() - n
    );
    // The refresh fails (the attempt timeout); the upstream comes back with a new address.
    tokio::time::sleep(Duration::from_millis(1800)).await;
    up.set(|m: &Msg, _q: &[u8]| Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.6", 300)])));
    let n = up.count();
    let new_ip: std::net::IpAddr = "192.0.2.6".parse().unwrap();
    let mut got_new = false;
    for _ in 0..20 {
        let m = udp_q(addr, &Q::new("latch.example", 1)).await;
        if m.ips() == vec![new_ip] && m.ede().is_empty() {
            got_new = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(up.count() > n, "a later stale serve refreshes again");
    assert!(got_new, "the refreshed answer replaces the stale one");
    env.shutdown().await;
}

/// Issue #2500: once the record is gone or changed and the new answer can't be cached (NXDOMAIN
/// without an SOA, as dnsmasq gives for a local name, or TTL 0), the refresh of the expired entry
/// ends its stale answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncacheable_answer_ends_the_optimistic_ones() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.5", 1)]))
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["limits"] = json!({"client_qps": 1_000_000});
    let env = start(cfg, |_| {}).await;
    let addr = env.dns();
    let names = ["gone.example", "moved.example"];
    for n in names {
        udp_q(addr, &Q::new(n, 1)).await;
    }
    up.set(|m: &Msg, _q: &[u8]| {
        Act::Answer(match m.qname.as_str() {
            "gone.example" => Ans {
                rcode: 3,
                opt: true,
                ..Default::default()
            },
            _ => Ans::records(vec![a(&m.qname, "192.0.2.6", 0)]),
        })
    });
    let new_ip: std::net::IpAddr = "192.0.2.6".parse().unwrap();
    for n in names {
        let changed = tokio::time::timeout(T, async {
            loop {
                let m = udp_q(addr, &Q::new(n, 1)).await;
                if m.rcode == 3 || m.ips() == [new_ip] {
                    return;
                }
            }
        });
        assert!(changed.await.is_ok(), "{n}: still the old address");
    }
    env.shutdown().await;
}

/// Records every firewall ensure call (edge.md §9's seam): each call's addresses and their
/// `client_ttl` (the same for every address in these answers).
type FwCalls = Arc<std::sync::Mutex<Vec<(Vec<std::net::IpAddr>, u32)>>>;

struct RecFw(FwCalls);

#[async_trait::async_trait]
impl picket_edge::dns::FirewallEnsure for RecFw {
    async fn ensure(&self, req: &picket_edge::dns::FwRequest<'_>) -> picket_edge::dns::FwOutcome {
        let ttl = req.addrs.first().map_or(0, |a| a.client_ttl);
        assert!(req.addrs.iter().all(|a| a.client_ttl == ttl), "{req:?}");
        self.0
            .lock()
            .unwrap()
            .push((req.addrs.iter().map(|a| a.ip).collect(), ttl));
        Default::default()
    }
}

/// Core's own addresses go to the firewall too, each for the query type that asked for it: Core may be
/// outside the client's network, and would then be out of its reach.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cores_addresses_reach_the_firewall() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["core"] = json!({"names": ["picket.home.arpa"], "addresses": ["192.0.2.5", "2001:db8::5"]});
    let env = start(cfg, |_| {}).await;
    let rec = Arc::new(std::sync::Mutex::new(vec![]));
    env.edge()
        .dns
        .hooks
        .firewall
        .store(Arc::new(Box::new(RecFw(Arc::clone(&rec)))));
    for (qtype, address) in [(1, "192.0.2.5"), (28, "2001:db8::5")] {
        rec.lock().unwrap().clear();
        let want = vec![address.parse::<std::net::IpAddr>().unwrap()];
        let m = udp_q(env.dns(), &Q::new("picket.home.arpa", qtype)).await;
        assert_eq!(m.ips(), want);
        let calls = rec.lock().unwrap().clone();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].0, want);
    }
    assert_eq!(up.count(), 0);
    env.shutdown().await;
}

/// D3 (edge.md §4, §9; edge-firewall.md §1): every allowed or rewritten answer with addresses
/// goes through the firewall ensure point before it leaves: plain, allow-bundle and temporarily
/// allowed answers, rewrites (records, host-IP mappings, CNAME rewrites) and forward-zone
/// answers; never a block or a name the edge answers itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn firewall_ensure_covers_every_answer_with_addresses() {
    let corp = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "10.20.30.40", 60)]))
    })
    .await;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = base_config(
        json!({
            "g": {"upstreams": ["up1"], "strategy": "failover", "optimistic": true},
            "corp": {"upstreams": ["corpdns"], "strategy": "failover", "optimistic": false},
        }),
        json!({"up1": plain_upstream(&up, "udp"), "corpdns": plain_upstream(&corp, "udp")}),
    );
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    cfg["profiles"]["default"]["forward_zones"] = json!(["corp"]);
    cfg["profiles"]["default"]["allow"] = json!(["ok"]);
    cfg["profiles"]["default"]["block"] = json!(["rw", "hosts"]);
    // The allow is one its profile permits, so no re-check ends it.
    cfg["profiles"]["default"]["temporary_allows"] = json!({"self_service": true, "max_duration": "24h"});
    cfg["forward_zones"] = json!({"corp": {"zone": "corp.example", "group": "corp"}});
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            ("ok", bundle("ok", BundlePurpose::Allow, &["||good.example^"])),
            (
                "rw",
                bundle(
                    "rw",
                    BundlePurpose::Block,
                    &[
                        "||c.example^$dnsrewrite=NOERROR;CNAME;target.example",
                        "||r.example^$dnsrewrite=NOERROR;A;192.0.2.77",
                        "||ads.example^",
                        "||temp.example^",
                    ],
                ),
            ),
            (
                "hosts",
                bundle_fmt(
                    "hosts",
                    BundlePurpose::Block,
                    &["192.0.2.88 mapped.example"],
                    picket_rules::formats::Format::Hosts,
                ),
            ),
        ],
    );
    env.edge()
        .allows
        .upsert(stored_dns_allow("t", "temp.example"))
        .unwrap();
    let rec = Arc::new(std::sync::Mutex::new(vec![]));
    env.edge()
        .dns
        .hooks
        .firewall
        .store(Arc::new(Box::new(RecFw(Arc::clone(&rec)))));
    let addr = env.dns();
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    let check = async |name: &str, want: Option<&str>| {
        rec.lock().unwrap().clear();
        let m = udp_q(addr, &Q::new(name, 1)).await;
        let calls = rec.lock().unwrap().clone();
        match want {
            Some(w) => {
                assert_eq!(m.ips(), vec![ip(w)], "{name}");
                assert_eq!(calls.len(), 1, "{name}: one ensure call: {calls:?}");
                assert_eq!(calls[0].0, vec![ip(w)], "{name}");
                let a_ttl = m
                    .types()
                    .iter()
                    .zip(m.ttls())
                    .find(|(t, _)| **t == 1)
                    .map(|x| x.1);
                assert_eq!(
                    a_ttl,
                    Some(calls[0].1),
                    "{name}: the firewall gets the TTL the client got for the addresses"
                );
            }
            None => assert!(calls.is_empty(), "{name}: no ensure call: {calls:?}"),
        }
    };
    check("plain.example", Some("93.184.216.34")).await;
    check("good.example", Some("93.184.216.34")).await;
    check("temp.example", Some("93.184.216.34")).await;
    check("c.example", Some("93.184.216.34")).await;
    check("r.example", Some("192.0.2.77")).await;
    check("mapped.example", Some("192.0.2.88")).await;
    check("host.corp.example", Some("10.20.30.40")).await;
    check("ads.example", None).await;
    check("dns.home.arpa", None).await;
    env.shutdown().await;
}

/// D7 (owner decision S6, edge.md §6): a UDP upstream's TCP retry that also comes back with TC
/// fails the attempt like any stream TC, and the query moves to another upstream instead of
/// serving the truncated answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc_on_a_udp_upstreams_tcp_retry_fails_that_upstream() {
    let bad = FakeUpstream::plain(|_m: &Msg, _q: &[u8]| {
        Act::Answer(Ans {
            tc: true,
            opt: true,
            ..Default::default()
        })
    })
    .await;
    let good = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.31", 60)]))
    })
    .await;
    let cfg = base_config(
        json!({"g": {"upstreams": ["bad", "good"], "strategy": "failover", "optimistic": true}}),
        json!({"bad": plain_upstream(&bad, "udp"), "good": plain_upstream(&good, "udp")}),
    );
    let env = start(cfg, |_| {}).await;
    let m = udp_q(env.dns(), &Q::new("tc3.example", 1)).await;
    assert_eq!(m.ips(), vec!["192.0.2.31".parse::<std::net::IpAddr>().unwrap()]);
    assert!(!m.tc);
    let legs: Vec<&str> = bad.seen().iter().map(|s| s.transport).collect();
    assert_eq!(legs, vec!["udp", "tcp"], "UDP TC retried over TCP first");
    assert_eq!(good.count(), 1, "then the next upstream");
    let s = env.edge().metrics.snapshot();
    assert_eq!(s.upstream["bad"].invalid.get("tc_stream").copied(), Some(1));
    env.shutdown().await;
}

/// A listener on every address is no open resolver: it answers the assignment's networks and
/// refuses any other source.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wildcard_listener_answers_only_known_networks() {
    let tcp_rcode = async |at, name: &str| parse(&tcp(at, &[Q::new(name, 1).bytes()]).await[0]).rcode;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": "[::]:0"}]);
    let env = start(cfg.clone(), |_| {}).await;
    let port = env.dns().port();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    assert_eq!(udp_q(at, &Q::new("x.example", 1)).await.rcode, 0);
    assert_eq!(tcp_rcode(at, "y.example").await, 0);
    cfg["lan"] = Value::Null;
    env.set_config(&cfg).await;
    let asked = up.count();
    assert_eq!(udp_q(at, &Q::new("z.example", 1)).await.rcode, 5);
    assert_eq!(tcp_rcode(at, "z.example").await, 5);
    assert_eq!(up.count(), asked, "nothing is looked up for it");
    let q = Q::new("z.example", 1).bytes();
    let reply = udp(at, &q).await.unwrap();
    assert!(reply.len() <= q.len(), "{} bytes for {}", reply.len(), q.len());
    env.shutdown().await;
}

/// Queries from sources without a profile, whose addresses anybody in the home can forge, take no
/// place among the devices: a device that shows up during a flood of them is answered. Their log
/// records share one budget; past it a refusal is counted and the reply stays what it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_sources_leave_no_trace_on_the_devices_limits() {
    use picket_api::logs::Proto;
    use picket_edge::dns::pipeline::{self, Admitted, Inbound};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    let up = FakeUpstream::plain(ok_upstream()).await;
    let env = start(one_upstream(&up, "udp"), |_| {}).await;
    let edge = env.edge();
    let ask = async |ip: IpAddr, proto, named_profile, admitted, name: &str| {
        let msg = Q::new(name, 1).bytes();
        let inb = Inbound {
            msg: &msg,
            client: SocketAddr::new(ip, 53_000),
            ingress: None,
            local: None,
            listener: "lan-dns",
            udp_payload: 1232,
            proto,
            named_profile,
            extension: false,
            internal: false,
            admitted,
        };
        pipeline::serve(edge, inb).await
    };
    // More sources than the table and its overflow buckets take.
    const SOURCES: u32 = 30_000;
    let forged = |i: u32| IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + i));
    let before = edge.metrics.snapshot();
    for i in 0..SOURCES {
        let out = ask(forged(i), Proto::Udp, None, Admitted::Here, "flood.example").await;
        assert_eq!(parse(&out.reply.unwrap()).rcode, 5);
    }
    assert!(
        edge.dns.limiter.devices() <= 1,
        "only the edge's own test query may have a place"
    );
    let after = edge.metrics.snapshot();
    let logged = after.by_decision.refused - before.by_decision.refused;
    let counted = after.rejected - before.rejected;
    assert!(logged >= 300 && counted > 0, "{logged} logged, {counted} counted");
    assert_eq!(logged + counted, u64::from(SOURCES));
    assert_eq!(env.q_record("flood.example").await["decision"], "refused");

    // A device nobody has seen yet.
    let new = IpAddr::from([127, 0, 0, 77]);
    let out = ask(new, Proto::Udp, None, Admitted::Here, "x.example").await;
    assert_eq!(parse(&out.reply.unwrap()).rcode, 0);

    // The refusals keep their form past the budget, and count on it, whoever holds the slot.
    for admitted in [Admitted::Here, Admitted::Held] {
        let before = edge.metrics.snapshot().rejected;
        for i in 0..1000 {
            let named = ask(forged(i), Proto::Doh, Some("nope"), admitted, "named.example").await;
            assert!(named.named_refused && named.reply.is_none());
            let dot = ask(forged(i), Proto::Dot, None, admitted, "dot.example").await;
            assert!(dot.close && dot.reply.is_none());
            let known = ask(new, Proto::Dot, Some("nope"), admitted, "known.example").await;
            assert_eq!(parse(&known.reply.unwrap()).ede_codes(), [18]);
        }
        assert!(edge.metrics.snapshot().rejected > before, "{admitted:?}");
    }
    env.shutdown().await;
}

/// A DoT client without a profile gets no reply at all: Android's automatic Private DNS would take
/// even a refusal as proof that the server works. One that names a profile is told why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dot_client_without_a_profile_is_disconnected() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    let (env, ca) = start_tls(cfg.clone(), "lan-dot", |_| {}).await;
    let at = env.addr("lan-dot");
    let ask = async |sni: &str| dot(at, sni, &ca, &[Q::new("x.example", 1).bytes()]).await;
    assert_eq!(parse(&ask("dns.home.arpa").await.unwrap()[0]).rcode, 0);
    cfg["lan"] = json!({"profile": null});
    env.set_config(&cfg).await;
    let closed = tokio::time::timeout(Duration::from_secs(2), ask("dns.home.arpa"))
        .await
        .expect("closed at once");
    assert!(
        closed.as_ref().map_or(true, |r| r.concat().is_empty()),
        "{closed:?}"
    );
    let named = ask("default.dns.home.arpa").await.unwrap();
    assert_eq!(parse(&named[0]).rcode, 5);
    env.shutdown().await;
}

/// D8 (edge.md §6, §8, §13): after an upstream's endpoint or a group's membership changes,
/// neither cached answers nor in-flight work from the old servers are reused: the group's
/// generation is part of the cache and coalescing keys. An unchanged group keeps its entries.
/// A query takes its group from its snapshot (#153 §3.6), so the change is published after the
/// pool is configured, as an activation does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_changes_never_reuse_old_answers() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::clone(&gate);
    let old = FakeUpstream::plain(move |m: &Msg, _q: &[u8]| {
        let ans = Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 300)]));
        if m.qname == "slow.example" {
            Act::Hold(Arc::clone(&held), Box::new(ans))
        } else {
            ans
        }
    })
    .await;
    let new = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.2", 300)]))
    })
    .await;
    // Over TCP: a slow UDP answer has its query sent again.
    let cfg = one_upstream(&old, "tcp");
    let env = start(cfg.clone(), patient).await;
    let edge = Arc::clone(env.edge());
    let addr = env.dns();
    let ip = |s: &str| vec![s.parse::<std::net::IpAddr>().unwrap()];
    assert_eq!(udp_q(addr, &Q::new("x.example", 1)).await.ips(), ip("192.0.2.1"));
    // An unchanged config keeps the group's generation (and so its cache entries).
    let gen_before = edge.dns.pool.group("g").unwrap().generation;
    let parsed: picket_api::edge_config::EdgeConfig = serde_json::from_value(cfg.clone()).unwrap();
    edge.dns.pool.configure(&parsed);
    assert_eq!(edge.dns.pool.group("g").unwrap().generation, gen_before);
    // Work in flight at the old server...
    let slow = tokio::spawn(async move { udp_q(addr, &Q::new("slow.example", 1)).await });
    assert!(wait_until(T, || old.count() == 2).await);
    // ...when the upstream moves to another server under the same id.
    let mut moved = cfg.clone();
    moved["upstreams"]["up1"] = plain_upstream(&new, "tcp");
    let parsed: picket_api::edge_config::EdgeConfig = serde_json::from_value(moved.clone()).unwrap();
    edge.dns.pool.configure(&parsed);
    publish_services(&edge);
    assert_ne!(edge.dns.pool.group("g").unwrap().generation, gen_before);
    assert_eq!(
        udp_q(addr, &Q::new("slow.example", 1)).await.ips(),
        ip("192.0.2.2"),
        "a new query doesn't join the old server's work"
    );
    gate.add_permits(1);
    assert_eq!(
        slow.await.unwrap().ips(),
        ip("192.0.2.1"),
        "the old query ends as it began"
    );
    assert_eq!(
        udp_q(addr, &Q::new("x.example", 1)).await.ips(),
        ip("192.0.2.2"),
        "the old server's cached answer isn't served"
    );
    assert_eq!(new.count(), 2);
    // A membership change does the same.
    let mut two = moved.clone();
    two["upstreams"]["up2"] = plain_upstream(&old, "tcp");
    two["upstream_groups"]["g"]["upstreams"] = json!(["up2"]);
    env.set_config(&two).await;
    assert_eq!(udp_q(addr, &Q::new("x.example", 1)).await.ips(), ip("192.0.2.1"));
    env.shutdown().await;
}

/// D9 (README §2 Restarts, edge.md §3, §5): a renewal torn on disk (the current pair doesn't
/// load) still leaves the edge serving DoT after a restart with core down: the pair the renewal
/// replaced is kept and served. Before, the key and the certificate were replaced in two writes,
/// and a crash between them left a pair that never loaded again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_torn_certificate_store_still_serves_dot_after_a_restart_without_core() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let listeners = |name: &str| {
        json!([
            {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
            {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": name},
        ])
    };
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = listeners("dns.home.arpa");
    let core = MockCore::start().await;
    let signer = |name: &str| support::CsrSigner::new(&[name, &format!("*.{name}")], (2026, 11, 1));
    let first = signer("dns.home.arpa");
    let ca = first.ca_cert_pem.clone();
    core.with(|s| s.csr_signer = Some(first));
    // Without a synchronised clock, no leaf is due by its age: a renewal would replace the pair kept.
    let env = start_with_core(core, cfg.clone(), |t| {
        t.clock = Some(picket_edge::clock::Clock::fixed(false));
    })
    .await;
    let edge = Arc::clone(env.edge());
    assert!(wait_until(T, || edge.dns.certs.slot("lan-dot").is_some_and(|s| s.has_cert())).await);
    // The listener's name changes: a second leaf replaces the first, which is kept.
    let mut second = signer("other.home.arpa");
    second.ca_key_pem = env
        .core
        .with(|s| s.csr_signer.as_ref().unwrap().ca_key_pem.clone());
    second.ca_cert_pem = ca.clone();
    env.core.with(|s| s.csr_signer = Some(second));
    cfg["listeners"] = listeners("other.home.arpa");
    env.set_config(&cfg).await;
    assert!(
        wait_until(T, || edge
            .dns
            .certs
            .slot("lan-dot")
            .is_some_and(|s| s.info().names.contains(&"other.home.arpa".to_owned())))
        .await
    );
    drop(edge);
    let Env { core, _d: d, r } = env;
    r.shutdown().await;
    drop(core);
    // The current pair is torn. The previous pair holds the first leaf (dns.home.arpa).
    let prev_leaf = rustls_pki_types::CertificateDer::pem_file_iter(d.data.join("tls/lan-dot.prev.pem"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let cur = d.data.join("tls/lan-dot.pem");
    let bytes = std::fs::read(&cur).unwrap();
    std::fs::write(&cur, &bytes[..bytes.len() / 2]).unwrap();
    // Restart with core gone.
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        tuning(&d),
        |_| {},
    )
    .await
    .unwrap();
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.dns.certs.slot("lan-dot").is_some_and(|s| s.has_cert())).await,
        "the previous pair is served"
    );
    assert!(wait_until(T, || !edge.dns.listeners.local_addrs("lan-dot").is_empty()).await);
    // ER9: it is the previous certificate, by its SANs and by what the handshake presents.
    let info = edge.dns.certs.slot("lan-dot").unwrap().info();
    assert!(info.names.contains(&"dns.home.arpa".to_owned()), "{info:?}");
    let dot_addr = edge.dns.listeners.local_addrs("lan-dot")[0];
    let tcp = tokio::net::TcpStream::connect(dot_addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(client_tls(&ca, &[]))
        .connect(
            rustls_pki_types::ServerName::try_from("dns.home.arpa".to_owned()).unwrap(),
            tcp,
        )
        .await
        .expect("DoT handshake with the kept certificate");
    let presented = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
    assert!(presented == prev_leaf, "the handshake presents the previous leaf");
    drop(tls);
    let replies = dot(dot_addr, "dns.home.arpa", &ca, &[Q::new("x.example", 1).bytes()])
        .await
        .expect("DoT handshake with the kept certificate");
    assert_eq!(parse(&replies[0]).rcode, 0);
    drop(edge);
    r.shutdown().await;
}

fn loopback_source() -> picket_edge::dns::profiles::DeviceKey {
    picket_edge::dns::profiles::DeviceKey::Mac(picket_edge::testkit::mac([127, 0, 0, 1].into()))
}

/// True when the peer closed `s` within `within` (EOF or a reset), reading off what it sent.
async fn closed_within(s: &mut tokio::net::TcpStream, within: Duration) -> bool {
    use tokio::io::AsyncReadExt;
    let mut b = [0u8; 4096];
    let end = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(end, s.read(&mut b)).await {
            Err(_) => return false,
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => {}
        }
    }
}

/// D4 (README §2 Bounded; edge.md §5, §16): one source holds at most its share of the stream
/// listeners' connections, across TCP, DoT and DoH and counted from `accept` (a TLS handshake
/// holds one); and a connection that makes no progress (bytes trickled into a partial frame) is
/// closed after the idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_connections_are_capped_per_source_and_trickling_isnt_progress() {
    use picket_edge::dns::listeners::share::PER_SOURCE_CONNECTIONS;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-dot", "proto": "dot", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    let (env, _) = start_tls(cfg, "lan-dot", |t| {
        t.dns.listener_limits.idle_timeout = Duration::from_millis(8000);
    })
    .await;
    let edge = Arc::clone(env.edge());
    assert!(wait_until(T, || !edge.dns.listeners.local_addrs("lan-dot").is_empty()).await);
    let shares = Arc::clone(&edge.dns.listeners.shares);
    let me = loopback_source();
    // A connection still in its TLS handshake holds a share.
    let handshaking = tokio::net::TcpStream::connect(env.addr("lan-dot")).await.unwrap();
    assert!(wait_until(T, || shares.connections(&me) == 1).await);
    let mut held = vec![handshaking];
    for _ in 1..PER_SOURCE_CONNECTIONS {
        held.push(tokio::net::TcpStream::connect(env.dns()).await.unwrap());
    }
    assert!(wait_until(T, || shares.connections(&me) == PER_SOURCE_CONNECTIONS).await);
    // Over the share: closed at once, on any stream listener.
    let mut over = tokio::net::TcpStream::connect(env.dns()).await.unwrap();
    assert!(
        closed_within(&mut over, Duration::from_secs(2)).await,
        "TCP over the share"
    );
    let mut over = tokio::net::TcpStream::connect(env.addr("lan-dot")).await.unwrap();
    assert!(
        closed_within(&mut over, Duration::from_secs(2)).await,
        "DoT over the share"
    );
    assert_eq!(shares.connections(&me), PER_SOURCE_CONNECTIONS);
    // A connection given back makes room.
    held.pop();
    assert!(wait_until(T, || shares.connections(&me) < PER_SOURCE_CONNECTIONS).await);
    let ok = tcp(env.dns(), &[Q::new("x.example", 1).bytes()]).await;
    assert_eq!(parse(&ok[0]).rcode, 0);
    drop(held);
    assert!(wait_until(T, || shares.connections(&me) == 0).await);
    // Trickling bytes of a frame that never completes isn't progress: closed after the idle
    // timeout (8 s) although bytes keep arriving.
    let s = tokio::net::TcpStream::connect(env.dns()).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    let trickle = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test mock server/client I/O where peer may disconnect"
        )]
        let _ = wr.write_all(&[0x01, 0x00]).await; // a 256-byte frame...
        for _ in 0..150 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if wr.write_all(&[0]).await.is_err() {
                return;
            }
        }
    });
    use tokio::io::AsyncReadExt;
    let mut b = [0u8; 16];
    let r = tokio::time::timeout(Duration::from_secs(12), rd.read(&mut b)).await;
    assert!(
        matches!(r, Ok(Ok(0)) | Ok(Err(_))),
        "closed while trickling: {r:?}"
    );
    trickle.abort();
    env.shutdown().await;
}

/// D4: a client that stops reading its replies loses its connection within the write timeout:
/// the writer gives up, is cancelled, and the reader (waiting on the pipeline's in-flight limit)
/// stops with it, so the connection's share is given back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_never_reads_loses_its_connection() {
    use picket_edge::dns::listeners::{Live, stream, stream::WRITE_TIMEOUT};
    use tokio::io::AsyncWriteExt;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["limits"] = json!({"client_qps": 100000, "client_inflight": 4096});
    let env = start(cfg, |t| {
        t.dns.listener_limits.idle_timeout = Duration::from_millis(600000);
    })
    .await;
    let edge = env.edge();
    // Accepted sockets inherit this listener's small send buffer. Limiting only the client's
    // receive buffer can leave room for tens of thousands of replies before a write blocks.
    let listener = stream::bind_tcp((std::net::Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    socket2::SockRef::from(&listener)
        .set_send_buffer_size(2048)
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let spec = Arc::clone(&edge.active().dns.as_ref().unwrap().listeners[0]);
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let accept = stream::spawn_accept(
        Arc::clone(edge),
        listener,
        Arc::new(arc_swap::ArcSwap::new(spec)),
        shutdown,
        stream::Kind::Tcp,
        Live::new(T),
    )
    .unwrap();
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(2048).unwrap();
    let mut client = sock.connect(addr).await.unwrap();
    let me = loopback_source();
    let shares = &edge.dns.listeners.shares;
    assert!(wait_until(T, || shares.connections(&me) == 1).await);

    // Enough local replies to fill both socket buffers and the pipeline. Keep the client open
    // without reading until the server gives back its share.
    let mut frames = Vec::new();
    for _ in 0..1024 {
        let q = Q::new("x.home.arpa", 1).bytes();
        frames.extend_from_slice(&(q.len() as u16).to_be_bytes());
        frames.extend_from_slice(&q);
    }
    let start = std::time::Instant::now();
    tokio::time::timeout(WRITE_TIMEOUT, client.write_all(&frames))
        .await
        .expect("send the pipelined queries")
        .unwrap();
    assert!(
        wait_until(WRITE_TIMEOUT + T, || shares.connections(&me) == 0).await,
        "the connection is closed though the client keeps it open"
    );
    let took = start.elapsed();
    assert!(
        took >= WRITE_TIMEOUT / 2 && took < WRITE_TIMEOUT + Duration::from_secs(8),
        "closed by the write timeout: {took:?}"
    );
    drop(client);
    drop(stop);
    accept.await.unwrap();
    env.shutdown().await;
}

type DohBody = http_body_util::combinators::BoxBody<bytes::Bytes, std::convert::Infallible>;

async fn doh_conn(addr: std::net::SocketAddr, ca: &str) -> hyper::client::conn::http2::SendRequest<DohBody> {
    let h2 = hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
    doh_conn_with(&h2, addr, ca).await
}

/// [`doh_conn`] with the client's own settings.
async fn doh_conn_with(
    h2: &hyper::client::conn::http2::Builder<hyper_util::rt::TokioExecutor>,
    addr: std::net::SocketAddr,
    ca: &str,
) -> hyper::client::conn::http2::SendRequest<DohBody> {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(client_tls(ca, &[b"h2"]))
        .connect(
            rustls_pki_types::ServerName::try_from("dns.home.arpa".to_owned()).unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let (s, conn) = h2.handshake(hyper_util::rt::TokioIo::new(tls)).await.unwrap();
    tokio::spawn(conn);
    s
}

fn doh_post(len: Option<usize>, body: DohBody) -> http::Request<DohBody> {
    let mut b = http::Request::builder()
        .method("POST")
        .uri("https://dns.home.arpa/dns-query")
        .header("content-type", "application/dns-message");
    if let Some(n) = len {
        b = b.header("content-length", n.to_string());
    }
    b.body(body).unwrap()
}

/// A body that never sends a byte.
fn stalled() -> DohBody {
    use http_body_util::BodyExt as _;
    http_body_util::StreamBody::new(futures_util::stream::pending::<
        Result<hyper::body::Frame<bytes::Bytes>, std::convert::Infallible>,
    >())
    .boxed()
}

fn whole(q: &[u8]) -> DohBody {
    use http_body_util::BodyExt as _;
    http_body_util::Full::new(bytes::Bytes::from(q.to_vec())).boxed()
}

fn doh_config(upstreams: Value) -> Value {
    let mut cfg = base_config(
        json!({"g": {"upstreams": ["up1"], "strategy": "failover"}}),
        upstreams,
    );
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    cfg
}

/// The addresses `name` gets over the open DoH connection `s`.
async fn doh_ips(
    s: &mut hyper::client::conn::http2::SendRequest<DohBody>,
    name: &str,
) -> Vec<std::net::IpAddr> {
    use http_body_util::BodyExt as _;
    let r = s
        .send_request(doh_post(None, whole(&Q::new(name, 1).bytes())))
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    parse(&r.into_body().collect().await.unwrap().to_bytes()).ips()
}

/// A connection that waits for an answer isn't idle, however long that takes. Once it has its answer, or its
/// query ended without one, it is, and closes: it would hold one of the listener's places for ever otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_is_idle_from_its_last_answer_on() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let up = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = up.local_addr().unwrap().port();
    let cfg = doh_config(json!({"up1": {"protocol": "udp", "ip": "127.0.0.1", "port": port}}));
    let (env, c) = start_tls(cfg, "lan-doh", |t| {
        t.dns.listener_limits.idle_timeout = Duration::from_secs(2);
        t.dns.attempt_timeout = Duration::from_secs(300);
        t.dns.resolve_budget = Duration::from_secs(300);
    })
    .await;
    let shares = Arc::clone(&env.edge().dns.listeners.shares);
    let me = loopback_source();
    let at = env.addr("lan-doh");
    let framed = |q: &[u8]| [&u16::try_from(q.len()).unwrap().to_be_bytes(), q].concat();
    let mut tcp = tokio::net::TcpStream::connect(env.dns()).await.unwrap();
    let mut doh = doh_conn(at, &c).await;
    // A message that is a reply itself gets none.
    let mut none = Q::new("none.example", 1).bytes();
    none[2] |= 0x80;
    tcp.write_all(&framed(&none)).await.unwrap();
    tcp.write_all(&framed(&Q::new("tcp.example", 1).bytes()))
        .await
        .unwrap();
    let over_doh = async { doh_ips(&mut doh, "doh.example").await };
    let over_tcp = async {
        let mut answers = vec![];
        tcp.read_to_end(&mut answers).await.unwrap();
        answers
    };
    let upstream = async {
        let mut asked = std::collections::BTreeMap::new();
        let mut buf = [0u8; 2048];
        while asked.len() < 2 {
            let (n, peer) = tokio::time::timeout(T, up.recv_from(&mut buf))
                .await
                .expect("both queries reach the upstream")
                .unwrap();
            asked.insert(parse(&buf[..n]).qname, (buf[..n].to_vec(), peer));
        }
        // Opened later, and idle from the start: once they are closed, the time has passed for the others too.
        let _idle = (
            doh_conn(at, &c).await,
            tokio::net::TcpStream::connect(env.dns()).await,
        );
        assert!(wait_until(T, || shares.connections(&me) == 4).await);
        assert!(wait_until(T, || shares.connections(&me) <= 2).await);
        assert_eq!(shares.connections(&me), 2, "those that wait stay");
        for (name, (q, peer)) in asked {
            let ans = Ans::records(vec![a(&name, "192.0.2.7", 300)]);
            up.send_to(&answer(&q, &ans), peer).await.unwrap();
        }
    };
    let all = async { tokio::join!(over_doh, over_tcp, upstream) };
    let (ips, answers, ()) = tokio::time::timeout(T * 3, all)
        .await
        .expect("the connections close");
    let given = ["192.0.2.7".parse::<std::net::IpAddr>().unwrap()];
    assert_eq!(ips, given);
    let len = usize::from(u16::from_be_bytes([answers[0], answers[1]]));
    assert_eq!(answers.len(), len + 2, "one answer");
    assert_eq!(parse(&answers[2..]).ips(), given);
    assert!(wait_until(T, || shares.connections(&me) == 0).await, "DoH too");
    env.shutdown().await;
}

/// A DoH listener holds at most `max_connections`, counted from `accept`: one in its TLS handshake
/// takes a place, one too many is closed at once, and a closed one gives its place back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doh_connections_are_limited_from_accept() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let cfg = doh_config(json!({"up1": plain_upstream(&up, "udp")}));
    let (env, c) = start_tls(cfg, "lan-doh", |t| t.dns.listener_limits.max_connections = 2).await;
    let shares = Arc::clone(&env.edge().dns.listeners.shares);
    let me = loopback_source();
    let at = env.addr("lan-doh");
    let mut open = doh_conn(at, &c).await;
    let handshaking = tokio::net::TcpStream::connect(at).await.unwrap();
    assert!(wait_until(T, || shares.connections(&me) == 2).await);
    let mut over = tokio::net::TcpStream::connect(at).await.unwrap();
    assert!(closed_within(&mut over, Duration::from_secs(2)).await);
    assert_eq!(doh_ips(&mut open, "a.example").await.len(), 1);
    drop(handshaking);
    assert!(wait_until(T, || shares.connections(&me) == 1).await);
    let mut next = doh_conn(at, &c).await;
    assert_eq!(doh_ips(&mut next, "b.example").await.len(), 1);
    env.shutdown().await;
}

/// A DoH connection outlives a config change that keeps its listener, and its next query goes by
/// the new config.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_doh_connection_follows_a_config_change() {
    let old = FakeUpstream::plain(ok_upstream()).await;
    let new = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.7", 300)]))
    })
    .await;
    let cfg = doh_config(json!({"up1": plain_upstream(&old, "udp")}));
    let (env, c) = start_tls(cfg, "lan-doh", |t| {
        t.dns.listener_limits.idle_timeout = Duration::from_secs(300);
    })
    .await;
    let at = env.addr("lan-doh");
    let mut s = doh_conn(at, &c).await;
    let ip = |t: &str| vec![t.parse::<std::net::IpAddr>().unwrap()];
    assert_eq!(doh_ips(&mut s, "a.example").await, ip("93.184.216.34"));
    env.set_config(&doh_config(json!({"up1": plain_upstream(&new, "udp")})))
        .await;
    assert_eq!(doh_ips(&mut s, "b.example").await, ip("192.0.2.7"));
    assert_eq!(env.addr("lan-doh"), at);
    assert_eq!(
        env.edge().dns.listeners.shares.connections(&loopback_source()),
        1,
        "still the same connection"
    );
    env.shutdown().await;
}

/// Removing a DoH listener stops its accepts and ends its open connections, once the query under
/// way on one has its reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_doh_listener_answers_what_is_under_way() {
    let up = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = up.local_addr().unwrap().port();
    let mut cfg = doh_config(json!({"up1": {"protocol": "udp", "ip": "127.0.0.1", "port": port}}));
    let (env, c) = start_tls(cfg.clone(), "lan-doh", |t| {
        // Only the removal ends a connection.
        t.dns.listener_limits.idle_timeout = Duration::from_secs(300);
        t.dns.attempt_timeout = Duration::from_secs(300);
        t.dns.resolve_budget = Duration::from_secs(300);
    })
    .await;
    let shares = Arc::clone(&env.edge().dns.listeners.shares);
    let me = loopback_source();
    let at = env.addr("lan-doh");
    let _idle = doh_conn(at, &c).await;
    let mut busy = doh_conn(at, &c).await;
    let reply = async { doh_ips(&mut busy, "slow.example").await };
    let stop = async {
        let mut buf = [0u8; 2048];
        let (n, peer) = tokio::time::timeout(T, async {
            loop {
                let (n, peer) = up.recv_from(&mut buf).await.unwrap();
                if parse(&buf[..n]).qname == "slow.example" {
                    break (n, peer);
                }
            }
        })
        .await
        .expect("the query reaches the upstream");
        assert_eq!(shares.connections(&me), 2);
        cfg["listeners"].as_array_mut().unwrap().pop();
        env.set_config(&cfg).await;
        assert!(
            wait_until(T, || shares.connections(&me) == 1).await,
            "the idle one ends"
        );
        assert!(wait_until(T, || std::net::TcpStream::connect(at).is_err()).await);
        let ans = Ans::records(vec![a("slow.example", "192.0.2.7", 300)]);
        up.send_to(&answer(&buf[..n], &ans), peer).await.unwrap();
    };
    let (ips, ()) = tokio::join!(reply, stop);
    assert_eq!(ips, vec!["192.0.2.7".parse::<std::net::IpAddr>().unwrap()]);
    assert!(wait_until(T, || shares.connections(&me) == 0).await);
    env.shutdown().await;
}

/// D5 (README §2; edge.md §16, §17): a DoH POST body is read only after the device's limits
/// admitted the query (a device over them gets 429 at once, ER4), and bodies being read are
/// charged to the source's budget: one that doesn't fit is refused at once, so partial bodies
/// can't pile up memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doh_bodies_are_read_after_admission_and_within_the_source_budget() {
    use http_body_util::BodyExt as _;
    use picket_edge::dns::listeners::share::PER_SOURCE_BODY_BYTES;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    cfg["limits"] = json!({"client_qps": 100000, "client_inflight": 2});
    let (env, c) = start_tls(cfg.clone(), "lan-doh", |_| {}).await;
    let edge = Arc::clone(env.edge());
    let _no_self_test = hold_off_self_tests(&edge).await;
    let addr = env.addr("lan-doh");
    let q = Q::new("www.example.com", 1).bytes();
    // Two bodies still arriving hold the device's two in-flight slots...
    let mut s = doh_conn(addr, &c).await;
    let p1 = tokio::spawn(s.send_request(doh_post(Some(100), stalled())));
    let p2 = tokio::spawn(s.send_request(doh_post(Some(100), stalled())));
    let shares = Arc::clone(&edge.dns.listeners.shares);
    assert!(wait_until(T, || shares.body_bytes() == 200).await);
    // ...so a third query is refused (429), its body unread; a GET, whose message is in the URL,
    // gets REFUSED as on every transport.
    let r = s.send_request(doh_post(Some(q.len()), whole(&q))).await.unwrap();
    assert_eq!(r.status(), 429, "over the in-flight limit");
    let get = http::Request::builder()
        .method("GET")
        .uri(format!(
            "https://dns.home.arpa/dns-query?dns={}",
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &q)
        ))
        .body(whole(&[]))
        .unwrap();
    let r = s.send_request(get).await.unwrap();
    assert_eq!(r.status(), 200);
    let body = r.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(parse(&body).rcode, 5, "over the in-flight limit: REFUSED");
    // Abandoned bodies give their slots and bytes back.
    p1.abort();
    p2.abort();
    drop(s);
    assert!(wait_until(T, || shares.body_bytes() == 0).await);
    let mut s = doh_conn(addr, &c).await;
    let mut ok = false;
    for _ in 0..50 {
        let r = s.send_request(doh_post(Some(q.len()), whole(&q))).await.unwrap();
        let body = r.into_body().collect().await.unwrap().to_bytes();
        if parse(&body).rcode == 0 {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "answered once the slots are back");
    drop(s);
    // The source's body budget: bodies of the DNS maximum fill it; the next is refused (503).
    cfg["limits"] = json!({"client_qps": 100000, "client_inflight": 64});
    env.set_config(&cfg).await;
    let s = doh_conn(addr, &c).await;
    let fits = PER_SOURCE_BODY_BYTES / 65_535;
    let mut pending = vec![];
    for _ in 0..fits {
        pending.push(tokio::spawn({
            let mut s = s.clone();
            async move { s.send_request(doh_post(Some(65_535), stalled())).await }
        }));
    }
    assert!(wait_until(T, || shares.body_bytes() == fits * 65_535).await);
    let mut s2 = s.clone();
    let r = tokio::time::timeout(
        Duration::from_secs(2),
        s2.send_request(doh_post(Some(65_535), stalled())),
    )
    .await
    .expect("refused at once")
    .unwrap();
    assert_eq!(r.status(), 503);
    // A body over the DNS maximum: 413.
    let r = s2.send_request(doh_post(Some(70_000), stalled())).await.unwrap();
    assert_eq!(r.status(), 413);
    for p in pending {
        p.abort();
    }
    drop((s, s2));
    assert!(wait_until(T, || shares.body_bytes() == 0).await);
    env.shutdown().await;
}

/// edge.md §11 (D12's lazy `q` record): the profile's `query_log` decides which records are kept, and
/// a kept record carries every field whatever the level: `blocked_and_problems` keeps blocks (not allowed
/// answers), `all` keeps everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_levels_keep_records_as_their_profile_says() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["b"]);
    cfg["profiles"]["default"]["query_log"] = "blocked_and_problems".into();
    let env = start(cfg.clone(), |_| {}).await;
    set_bundles(
        env.edge(),
        vec![("b", bundle("b", BundlePurpose::Block, &["||ads.example^"]))],
    );
    let addr = env.dns();
    udp_q(addr, &Q::new("allowed.example", 1)).await;
    udp_q(addr, &Q::new("allowed.example", 1)).await;
    udp_q(addr, &Q::new("ads.example", 1)).await;
    let rec = env.q_record("ads.example").await;
    assert_eq!(rec["decision"], "block");
    assert_eq!(rec["rcode"], "NOERROR");
    assert_eq!(rec["qtype"], "A");
    assert_eq!(rec["source_addr"], "127.0.0.1");
    assert_eq!(rec["profile"], "default");
    assert_eq!(rec["listener"], "lan-dns");
    assert_eq!(rec["reason"]["bundle"], "b");
    assert_eq!(rec["reason"]["step"], 3);
    assert!(rec["reason"]["block_id"].is_string());
    assert_eq!(rec["answers"], json!(["0.0.0.0"]));
    assert!(rec["versions"]["bundles"]["b"].is_string(), "{}", rec["versions"]);
    assert!(
        !env.q_records().iter().any(|r| r["qname"] == "allowed.example"),
        "blocked: allowed answers aren't kept"
    );
    // Issue #2529: a name that got no answer from any upstream is a problem.
    up.set(|_m: &Msg, _q: &[u8]| Act::Drop);
    assert_eq!(udp_q(addr, &Q::new("failed.example", 1)).await.rcode, 2);
    let rec = env.q_record("failed.example").await;
    assert_eq!(rec["decision"], "servfail");
    assert_eq!(rec["upstream"]["cause"], "timeout");
    cfg["profiles"]["default"]["query_log"] = "all".into();
    env.set_config(&cfg).await;
    udp_q(addr, &Q::new("allowed.example", 1)).await;
    let rec = env.q_record("allowed.example").await;
    assert_eq!(rec["decision"], "allow");
    assert_eq!(rec["upstream"]["cached"], true);
    assert!(rec["us"].get("trace").is_none());
    assert!(rec["answer_id"].is_string());
    assert_eq!(rec["answers"], json!(["93.184.216.34"]));
    env.shutdown().await;
}

/// #186 (decision record 0042): with `query_log: blocked_and_problems`, an allowed query core's
/// checks take goes to core as a `check` record (only profile, name, type and what is asked; no
/// client, device or listener), once per name and query type within the window; `late` only for the
/// types core's lookups take, so a TXT query first holds back nothing of the A; a kept block is a
/// `q` record alone, and a profile without checks sends nothing. Records ship in order, so a later record reaching the mock core is the
/// signal that every earlier one has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checks_go_for_unlogged_queries_core_still_checks() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["b"]);
    cfg["profiles"]["default"]["query_log"] = "blocked_and_problems".into();
    cfg["checks"] = json!({"default": {"allowed_late": ["A"], "answers": true}});
    let env = start(cfg.clone(), |_| {}).await;
    set_bundles(
        env.edge(),
        vec![("b", bundle("b", BundlePurpose::Block, &["||ads.example^"]))],
    );
    let addr = env.dns();
    let checks = || -> Vec<Value> {
        env.core
            .with(|s| s.logs.iter().filter(|l| l["t"] == "check").cloned().collect())
    };
    udp_q(addr, &Q::new("allowed.example", 1)).await;
    udp_q(addr, &Q::new("Allowed.Example", 1)).await;
    udp_q(addr, &Q::new("ads.example", 1)).await;
    udp_q(addr, &Q::new("both.example", 16)).await;
    udp_q(addr, &Q::new("both.example", 1)).await;
    udp_q(addr, &Q::new("marker.example", 1)).await;
    assert!(wait_until(T, || checks().iter().any(|r| r["qname"] == "marker.example")).await);
    let c = checks();
    let of = |n: &str| c.iter().filter(|r| r["qname"] == n).cloned().collect::<Vec<_>>();
    assert_eq!(c.len(), 4, "{c:?}");
    assert_eq!(of("allowed.example").len(), 1, "one per name within the window");
    assert!(of("ads.example").is_empty(), "none for the block");
    let both = of("both.example");
    assert_eq!(both[0]["qtype"], "TXT");
    assert!(
        both[0].get("late").is_none(),
        "core's lookups don't take TXT: {}",
        both[0]
    );
    assert_eq!(both[0]["answer"], true);
    assert_eq!(both[1]["qtype"], "A");
    assert_eq!(both[1]["late"], true, "the TXT held nothing back: {}", both[1]);
    let c = of("allowed.example");
    let keys: Vec<&str> = c[0].as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "answer", "boot", "late", "profile", "qname", "qtype", "seq", "t", "ts"
        ],
        "only what core's checks use"
    );
    assert_eq!(c[0]["qname"], "allowed.example");
    assert_eq!(c[0]["late"], true);
    assert_eq!(c[0]["answer"], true);
    let kept: Vec<_> = env.q_records().iter().map(|r| r["qname"].clone()).collect();
    assert_eq!(kept, ["ads.example"], "only the block is a q record");
    // No checks: nothing at all.
    cfg["checks"] = json!({});
    env.set_config(&cfg).await;
    udp_q(addr, &Q::new("other.example", 1)).await;
    // Only answers checked.
    cfg["checks"] = json!({"default": {"answers": true}});
    env.set_config(&cfg).await;
    set_bundles(
        env.edge(),
        vec![("b", bundle("b", BundlePurpose::Block, &["||ads.example^"]))],
    );
    udp_q(addr, &Q::new("x.ads.example", 1)).await;
    udp_q(addr, &Q::new("third.example", 1)).await;
    env.q_record("x.ads.example").await;
    assert!(wait_until(T, || checks().iter().any(|r| r["qname"] == "third.example")).await);
    let c = checks();
    assert!(!c.iter().any(|r| r["qname"] == "other.example"), "{c:?}");
    assert!(!c.iter().any(|r| r["qname"] == "x.ads.example"), "{c:?}");
    let third = c.iter().find(|r| r["qname"] == "third.example").unwrap();
    assert!(
        third.get("late").is_none(),
        "only what the profile's checks take: {third}"
    );
    env.shutdown().await;
}

/// An answer of only `0.0.0.0` or `::` isn't sent as one to check, nor an HTTPS answer without an address or a
/// target; the name still goes for core's lookups. Signed, such an address is the name's own; unsigned, it is
/// the upstream's block, which the query log keeps, so core takes the name from that record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checks_leave_out_answers_that_lead_nowhere() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        let records = match (m.qtype, m.qname.starts_with("null")) {
            (1, true) => vec![a(&m.qname, "0.0.0.0", 300), rrsig(&m.qname, 1, 300)],
            (28, true) => vec![aaaa(&m.qname, "::", 300), rrsig(&m.qname, 28, 300)],
            (1, false) if m.qname == "blocked.example" => vec![a(&m.qname, "0.0.0.0", 300)],
            (1, false) => vec![a(&m.qname, "0.0.0.0", 300), a(&m.qname, "93.184.216.34", 300)],
            _ => vec![],
        };
        Act::Answer(Ans::records(records))
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["query_log"] = "blocked_and_problems".into();
    cfg["checks"] = json!({"default": {"allowed_late": ["A"], "answers": true}});
    let env = start(cfg, |_| {}).await;
    let addr = env.dns();
    for (name, qtype) in [
        ("null.example", 1),
        ("null.example", 28),
        ("null.example", 65),
        ("blocked.example", 1),
        ("real.example", 1),
    ] {
        assert_eq!(udp_q(addr, &Q::new(name, qtype)).await.rcode, 0);
    }
    let checks = || -> Vec<(Value, Value, Value, Value)> {
        let of = |r: &Value| {
            (
                r["qname"].clone(),
                r["qtype"].clone(),
                r["late"].clone(),
                r["answer"].clone(),
            )
        };
        env.core
            .with(|s| s.logs.iter().filter(|l| l["t"] == "check").map(of).collect())
    };
    assert!(wait_until(T, || checks().iter().any(|r| r.0 == "real.example")).await);
    let want = [
        (json!("null.example"), json!("A"), json!(true), Value::Null),
        (json!("real.example"), json!("A"), json!(true), json!(true)),
    ];
    assert_eq!(checks(), want);
    let kept = env.q_record("blocked.example").await;
    assert_eq!(kept["decision"], "allow", "{kept}");
    env.shutdown().await;
}

/// #32 (decision record 0043): during an activation attempt every query goes to core for its
/// transition replay, whatever the profile's `query_log` keeps. A record the log wouldn't keep goes
/// as a `transition` record (a kind of its own, so a core from before it drops it), carrying what
/// the replay reads (client address, decision, reason, answers, versions and the attempt) with its
/// answer and no waterfall; a `check` record still goes beside it for core's checks. A record the
/// log keeps goes as a `q` record, as before. Outside an attempt nothing changes: an allowed answer
/// sends no query record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attempt_queries_go_to_the_transition_replay_whatever_the_query_log() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["b"]);
    cfg["profiles"]["default"]["query_log"] = "blocked_and_problems".into();
    cfg["checks"] = json!({"default": {"answers": true}});
    cfg["logging"]["query_waterfall"] = true.into();
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![("b", bundle("b", BundlePurpose::Block, &["||ads.example^"]))],
    );
    let aid = "a1b2c3d4e5f60718";
    set_attempt(env.edge(), Some(aid));
    let addr = env.dns();
    let of_kind = |t: &str| -> Vec<Value> {
        env.core
            .with(|s| s.logs.iter().filter(|l| l["t"] == t).cloned().collect())
    };
    let transition = |name: &str| -> Option<Value> {
        of_kind("transition")
            .into_iter()
            .rev()
            .find(|r| r["qname"] == name)
    };
    udp_q(addr, &Q::new("allowed.example", 1)).await;
    udp_q(addr, &Q::new("ads.example", 1)).await;

    assert!(wait_until(T, || transition("allowed.example").is_some()).await);
    let rec = transition("allowed.example").expect("a transition record");
    assert_eq!(rec["attempt_id"], aid);
    assert_eq!(rec["decision"], "allow");
    assert_eq!(rec["source_addr"], "127.0.0.1");
    assert_eq!(rec["profile"], "default");
    assert_eq!(rec["answers"], json!(["93.184.216.34"]));
    let answer_id = rec["answer_id"].as_str().expect("its answer travels with it");
    assert!(
        of_kind("answer").iter().any(|a| a["id"] == answer_id),
        "{:?}",
        of_kind("answer")
    );
    assert!(rec["versions"]["bundles"]["b"].is_string(), "{}", rec["versions"]);
    assert!(rec["us"].get("trace").is_none(), "no waterfall: {rec}");
    assert!(
        wait_until(T, || of_kind("check")
            .iter()
            .any(|r| r["qname"] == "allowed.example"))
        .await,
        "the check record still goes beside it: {:?}",
        of_kind("check")
    );

    // The block is a kept q record.
    let rec = env.q_record("ads.example").await;
    assert_eq!(rec["attempt_id"], aid);
    assert_eq!(rec["decision"], "block");
    assert_eq!(rec["reason"]["bundle"], "b");
    assert!(
        rec["us"].get("trace").is_some(),
        "a kept record keeps its waterfall: {rec}"
    );
    assert!(transition("ads.example").is_none());
    assert!(!env.q_records().iter().any(|r| r["qname"] == "allowed.example"));

    // Outside an attempt: nothing the log doesn't keep.
    set_attempt(env.edge(), None);
    udp_q(addr, &Q::new("third.example", 1)).await;
    udp_q(addr, &Q::new("y.ads.example", 1)).await;
    env.q_record("y.ads.example").await;
    assert!(transition("third.example").is_none());
    assert!(!env.q_records().iter().any(|r| r["qname"] == "third.example"));
    env.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// Review round 2 (re-check of the edge DNS data path): regressions for the validated findings.

/// ER1 (README §2 Bounded; RFC 7766 §6.2.3; edge.md §16): idle expiry is absolute. A connection
/// with nothing outstanding that made no progress (a complete query read or a reply written) for
/// `idle_timeout` is closed even when a trickled read is ready at the same moment as the
/// deadline. The runtime's only worker is blocked across the deadline, so the timer and the read
/// are both ready when it resumes; the trickle comes from plain threads, every 100 ms.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn idle_expiry_is_absolute_when_a_read_is_ready_at_the_deadline() {
    use std::sync::atomic::AtomicBool;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
    ]);
    let env = start(cfg, |t| {
        t.dns.listener_limits.idle_timeout = Duration::from_millis(1000);
    })
    .await;
    let addr = env.dns();
    const CONNS: usize = 16;
    let stop = Arc::new(AtomicBool::new(false));
    let t0 = std::time::Instant::now();
    let mut readers = vec![];
    for _ in 0..CONNS {
        let s = std::net::TcpStream::connect(addr).unwrap();
        let mut w = s.try_clone().unwrap();
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            use std::io::Write;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test mock server/client I/O where peer may disconnect"
            )]
            let _ = w.write_all(&[0x01, 0x00]); // a 256-byte frame that never completes
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
                if w.write_all(&[0]).is_err() {
                    return;
                }
            }
        });
        readers.push(std::thread::spawn(move || {
            use std::io::Read;
            let mut s = s;
            s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            let mut b = [0u8; 64];
            loop {
                match s.read(&mut b) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        return None;
                    }
                    Ok(0) | Err(_) => return Some(t0.elapsed()),
                    Ok(_) => {}
                }
            }
        }));
    }
    // Block the only worker from 0.8 s to 1.3 s: the 1 s deadline passes meanwhile.
    tokio::time::sleep_until(tokio::time::Instant::from_std(t0 + Duration::from_millis(800))).await;
    tokio::spawn(async { std::thread::sleep(Duration::from_millis(500)) });
    let closed: Vec<Option<Duration>> =
        tokio::task::spawn_blocking(move || readers.into_iter().map(|r| r.join().unwrap()).collect())
            .await
            .unwrap();
    stop.store(true, Ordering::Relaxed);
    let open = closed
        .iter()
        .filter(|c| c.is_none_or(|t| t > Duration::from_millis(2500)))
        .count();
    assert_eq!(open, 0, "connections left open by trickled reads: {closed:?}");
    env.shutdown().await;
}

/// Records every firewall ensure call with each address's `client_ttl`.
type FwAddrCalls = Arc<std::sync::Mutex<Vec<Vec<(std::net::IpAddr, u32)>>>>;

struct RecFwAddrs(FwAddrCalls);

#[async_trait::async_trait]
impl picket_edge::dns::FirewallEnsure for RecFwAddrs {
    async fn ensure(&self, req: &picket_edge::dns::FwRequest<'_>) -> picket_edge::dns::FwOutcome {
        self.0
            .lock()
            .unwrap()
            .push(req.addrs.iter().map(|a| (a.ip, a.client_ttl)).collect());
        Default::default()
    }
}

/// ER2 (edge-firewall.md §3: `client_ttl = clamp(record_ttl)` per record, "rewritten in place in
/// the answer"): each address reaches the firewall with the TTL its own record carries in the
/// reply the client got, aged and clamped as served, never the answer-wide minimum (here the
/// CNAME's 5 s). A CNAME rewrite's target addresses likewise; a stale answer's are `stale_ttl`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_firewall_gets_each_addresses_own_ttl() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| match m.qtype {
        1 => Act::Answer(Ans::records(vec![
            cname(&m.qname, "cdn.example", 5),
            a("cdn.example", "192.0.2.10", 300),
        ])),
        65 => Act::Answer(Ans::records(vec![Rr {
            owner: m.qname.clone(),
            rtype: 65,
            ttl: 200,
            rdata: picket_edge::dns::pipeline::svcb_rdata(
                1,
                ".",
                &[("ipv4hint".into(), "192.0.2.20".into())],
            )
            .unwrap(),
        }])),
        _ => Act::Answer(Ans::records(vec![])),
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["logging"]["query_waterfall"] = true.into();
    cfg["profiles"]["default"]["block"] = json!(["rw"]);
    cfg["profiles"]["default"]["ttl"] = json!({"min": 60, "max": 3600});
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![(
            "rw",
            bundle(
                "rw",
                BundlePurpose::Block,
                &["||c.example^$dnsrewrite=NOERROR;CNAME;mixed.example"],
            ),
        )],
    );
    let rec = Arc::new(std::sync::Mutex::new(vec![]));
    env.edge()
        .dns
        .hooks
        .firewall
        .store(Arc::new(Box::new(RecFwAddrs(Arc::clone(&rec)))));
    let addr = env.dns();
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    // The A record's 300 s as served, not the CNAME's 5 s (served clamped to 60).
    let m = udp_q(addr, &Q::new("mixed.example", 1)).await;
    assert_eq!(m.ttls(), vec![60, 300]);
    let logged = env.q_record("mixed.example").await;
    assert!(
        waterfall(&logged)
            .iter()
            .any(|s| s["operation"] == "firewall" && s["outcome"] == "allowed")
    );
    assert_eq!(rec.lock().unwrap().pop().unwrap(), vec![(ip("192.0.2.10"), 300)]);
    // A hit, aged as served.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let m = udp_q(addr, &Q::new("mixed.example", 1)).await;
    let a_ttl = m.ttls()[1];
    assert!(a_ttl < 300, "aged: {:?}", m.ttls());
    assert_eq!(
        rec.lock().unwrap().pop().unwrap(),
        vec![(ip("192.0.2.10"), a_ttl)]
    );
    // HTTPS hints carry their record's TTL.
    let _ = udp_q(addr, &Q::new("svc.example", 65)).await;
    assert_eq!(rec.lock().unwrap().pop().unwrap(), vec![(ip("192.0.2.20"), 200)]);
    // A CNAME rewrite: the target's A record's TTL, not its CNAME's.
    let m = udp_q(addr, &Q::new("c.example", 1)).await;
    assert_eq!(m.types(), vec![5, 5, 1]);
    let served = m.ttls()[2];
    assert!(served > 200 && served <= 300, "{:?}", m.ttls());
    assert_eq!(
        rec.lock().unwrap().pop().unwrap(),
        vec![(ip("192.0.2.10"), served)]
    );
    env.shutdown().await;
}

/// ER4 (edge.md §16; README §2 Bounded): a POST from a device over its limits is refused at once,
/// without reading (or charging) its body: a stalled over-limit POST can't hold a stream or body
/// budget until the body timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doh_posts_over_the_device_limits_are_refused_without_reading_the_body() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    cfg["limits"] = json!({"client_qps": 100000, "client_inflight": 1});
    let (env, c) = start_tls(cfg, "lan-doh", |_| {}).await;
    let edge = Arc::clone(env.edge());
    let _no_self_test = hold_off_self_tests(&edge).await;
    let mut s = doh_conn(env.addr("lan-doh"), &c).await;
    // The first stalled POST holds the device's only in-flight slot and charges its body.
    let p1 = tokio::spawn(s.send_request(doh_post(Some(100), stalled())));
    let shares = Arc::clone(&edge.dns.listeners.shares);
    assert!(wait_until(T, || shares.body_bytes() == 100).await);
    // The second is over the limit: answered at once, its body never read or charged.
    let r = tokio::time::timeout(
        Duration::from_secs(2),
        s.send_request(doh_post(Some(100), stalled())),
    )
    .await
    .expect("refused at once")
    .unwrap();
    assert_eq!(r.status(), 429);
    assert_eq!(shares.body_bytes(), 100, "the refused body isn't charged");
    p1.abort();
    drop(s);
    assert!(wait_until(T, || shares.body_bytes() == 0).await);
    env.shutdown().await;
}

/// Issue #2505: a DoH query whose client gives up before the answer is there is logged, like one
/// over DoT, with its reply cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_abandoned_doh_query_is_logged() {
    use base64::Engine as _;
    let up = FakeUpstream::plain(|_m: &Msg, _q: &[u8]| Act::Drop).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["logging"]["query_waterfall"] = true.into();
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    let (env, c) = start_tls(cfg, "lan-doh", |_| {}).await;
    let get = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Q::new("get.example", 1).bytes());
    let get = http::Request::builder()
        .uri(format!("https://dns.home.arpa/dns-query?dns={get}"))
        .body(whole(b""))
        .unwrap();
    let post = doh_post(None, whole(&Q::new("post.example", 1).bytes()));
    for (name, req) in [("get.example", get), ("post.example", post)] {
        let mut s = doh_conn(env.addr("lan-doh"), &c).await;
        let p = tokio::spawn(s.send_request(req));
        assert!(
            wait_until(T, || up.seen.lock().unwrap().iter().any(|q| q.msg.qname == name)).await,
            "{name} reached the upstream"
        );
        p.abort();
        drop(s);
        let rec = env.q_record(name).await;
        assert_eq!(rec["decision"], "servfail", "{rec}");
        assert_eq!(env.delivery(&rec).await["outcome"], "cancelled");
    }
    env.shutdown().await;
}

/// Issue #2505: an abandoned DoH query holds its device's in-flight slot until it ends, so a
/// client can't pass the limit by giving up on its queries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_abandoned_doh_query_keeps_its_slot() {
    let up = FakeUpstream::plain(|_m: &Msg, _q: &[u8]| Act::Drop).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    cfg["limits"] = json!({"client_qps": 100000, "client_inflight": 1});
    // The first query stays in flight for the whole test.
    let (env, c) = start_tls(cfg, "lan-doh", |t| {
        t.dns.attempt_timeout = Duration::from_secs(300);
        t.dns.resolve_budget = Duration::from_secs(300);
    })
    .await;
    let edge = Arc::clone(env.edge());
    let _no_self_test = hold_off_self_tests(&edge).await;
    let mut s = doh_conn(env.addr("lan-doh"), &c).await;
    let post = |name: &str| doh_post(None, whole(&Q::new(name, 1).bytes()));
    let p = tokio::spawn(s.send_request(post("first.example")));
    assert!(
        wait_until(T, || up
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|q| q.msg.qname == "first.example"))
        .await
    );
    p.abort();
    drop(s);
    let key = picket_edge::dns::listeners::share::source_key(&edge, "127.0.0.1:1".parse().unwrap());
    let shares = Arc::clone(&edge.dns.listeners.shares);
    assert!(
        wait_until(T, || shares.connections(&key) == 0).await,
        "the abandoned connection is closed"
    );
    let mut s = doh_conn(env.addr("lan-doh"), &c).await;
    let r = tokio::time::timeout(T, s.send_request(post("second.example")))
        .await
        .expect("refused at once: the slot is still held")
        .unwrap();
    assert_eq!(r.status(), 429);
    env.shutdown().await;
}

/// ER5 (edge.md §4 EDE table, §7 step 3; core.md §6): an upstream answer carrying EDE 3 reaches a
/// client without DO as a stale answer: EDE 3 `cause=stale`, every TTL `stale_ttl` (what core
/// rebuilds for `upstream.stale`), logged with `upstream.stale` and the cause.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstreams_stale_answer_is_served_and_logged_as_stale() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans {
            answers: vec![a(&m.qname, "192.0.2.9", 60)],
            ede: vec![(3, String::new())],
            opt: true,
            ..Default::default()
        })
    })
    .await;
    let env = start(one_upstream(&up, "udp"), |_| {}).await;
    let m = udp_q(env.dns(), &Q::new("st.example", 1)).await;
    assert_eq!(m.ips(), vec!["192.0.2.9".parse::<std::net::IpAddr>().unwrap()]);
    assert_eq!(m.ede(), vec![(3, "cause=stale".to_owned())]);
    assert_eq!(m.ttls(), vec![30]);
    let rec = env.q_record("st.example").await;
    assert_eq!(rec["upstream"]["stale"], true, "{rec}");
    assert_eq!(rec["upstream"]["cause"], "stale");
    assert!(env.edge().metrics.snapshot().stale_served >= 1);
    env.shutdown().await;
}

/// Issue #173: an upstream's Stale NXDOMAIN Answer (EDE 19, RFC 8914 §4.20) is stale like EDE 3:
/// never cached however cacheable its SOA, withheld from DO clients, and passed to others as a
/// stale answer with EDE 19 `cause=stale` at `stale_ttl`. Core's rebuild from the log agrees.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstreams_stale_nxdomain_is_never_treated_as_fresh() {
    let up = FakeUpstream::plain(|_m: &Msg, _q: &[u8]| {
        Act::Answer(Ans {
            rcode: 3,
            authority: vec![soa("example", 300, 60)],
            ede: vec![(19, String::new())],
            opt: true,
            ..Default::default()
        })
    })
    .await;
    let env = start(one_upstream(&up, "udp"), |_| {}).await;
    let addr = env.dns();
    let q = Q::new("gone.example", 1);
    let reply = udp(addr, &q.bytes()).await.expect("UDP answer");
    let m = parse(&reply);
    assert_eq!(m.rcode, 3);
    assert_eq!(m.ede(), vec![(19, "cause=stale".to_owned())]);
    assert_eq!(m.authority.len(), 1);
    assert_eq!(m.authority[0].2, 30, "the SOA at stale_ttl");
    let rec = env.q_record("gone.example").await;
    assert_eq!(rec["upstream"]["stale"], true, "{rec}");
    assert_eq!(rec["upstream"]["cause"], "stale");
    assert_eq!(core_rebuild(&env, &rec, Some((30, "stale"))), without_id(&reply));
    // Not cached: the next query goes upstream again.
    udp_q(addr, &Q::new("gone.example", 1)).await;
    assert_eq!(up.count(), 2, "a stale NXDOMAIN isn't cached");
    // A DO client never gets it: with no other upstream, SERVFAIL.
    let m = udp_q(addr, &Q::new("gone.example", 1).dnssec()).await;
    assert_eq!(m.rcode, 2);
    assert_eq!(m.ede(), vec![(23, "cause=stale".to_owned())]);
    env.shutdown().await;
}

/// RFC 8767 covers negative answers, and RFC 8914 §4.20 has EDE 19 for them: an expired NXDOMAIN
/// is never served optimistically (the upstream is asked first), but when every upstream fails
/// it is served stale with EDE 19, the failure's cause and `stale_ttl`, never to a DO client.
/// The group is encrypted, so DO=0 and DO=1 clients share the upstream DO and so the entry.
/// Core's rebuild from the log agrees.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_outage_serves_an_expired_nxdomain_stale_with_ede_19() {
    let up = FakeUpstream::dot(|_m: &Msg, _q: &[u8]| {
        Act::Answer(Ans {
            rcode: 3,
            authority: vec![soa("example", 1, 1)],
            opt: true,
            ..Default::default()
        })
    })
    .await;
    let env = start(one_upstream(&up, "dot"), |_| {}).await;
    let addr = env.dns();
    let q = Q::new("gone.example", 1);
    let m = udp_q(addr, &q).await;
    assert_eq!((m.rcode, m.ede_codes()), (3, vec![]));
    assert_eq!(up.count(), 1);
    // Expired, optimistic group, upstream up: asked again, not served stale.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let m = udp_q(addr, &q).await;
    assert_eq!((m.rcode, m.ede_codes()), (3, vec![]));
    assert_eq!(up.count(), 2, "an expired NXDOMAIN isn't served optimistically");
    // Expired again, and every upstream fails.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    up.set(|_m: &Msg, _q: &[u8]| Act::Drop);
    // A DO client never gets the stale NXDOMAIN: SERVFAIL.
    let m = udp_q(addr, &Q::new("gone.example", 1).dnssec()).await;
    assert_eq!(m.rcode, 2);
    assert_eq!(m.ede_codes(), vec![23]);
    assert!(m.authority.is_empty());
    // A client without DO gets it stale: EDE 19 with the failure's cause, the SOA at stale_ttl.
    let reply = udp(addr, &q.bytes()).await.expect("UDP answer");
    let m = parse(&reply);
    assert_eq!(m.rcode, 3);
    assert_eq!(m.ede_codes(), vec![19]);
    assert_eq!(m.authority.len(), 1);
    assert_eq!(m.authority[0].2, 30, "the SOA at stale_ttl");
    let rec = env
        .q_record_where("gone.example", |r| r["upstream"]["stale"] == true)
        .await;
    assert_eq!(rec["upstream"]["cached"], true, "{rec}");
    let cause = rec["upstream"]["cause"].as_str().unwrap().to_owned();
    assert_eq!(m.ede(), vec![(19, format!("cause={cause}"))]);
    assert_eq!(
        core_rebuild(&env, &rec, Some((30, cause.as_str()))),
        without_id(&reply)
    );
    env.shutdown().await;
}

/// The cache takes the settings of a new config while it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_cache_settings_take_effect() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["cache"] = json!({"stale_max_s": 60, "size_mib": 8});
    let env = start(cfg.clone(), |_| {}).await;
    let used = || {
        let s = env.edge().dns.resolver.cache.settings();
        (s.stale_max_s, s.size_mib)
    };
    assert_eq!(used(), (60, 8));
    cfg["cache"] = json!({"stale_max_s": 5, "size_mib": 9});
    env.set_config(&cfg).await;
    assert_eq!(used(), (5, 9));
    env.shutdown().await;
}

/// An expired answer whose `stale_max_s` runs out while the upstream is asked is not served stale
/// once the upstream fails: the client gets SERVFAIL.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_passes_stale_max_while_the_upstream_is_asked_is_not_served() {
    use picket_edge::dns::cache::{Entry, KeyRef};
    use std::time::{Instant, SystemTime};
    let up = FakeUpstream::plain(|_m: &Msg, _q: &[u8]| Act::Drop).await;
    // Over TCP: a UDP query without an answer is sent again.
    let mut cfg = one_upstream(&up, "tcp");
    cfg["upstream_groups"]["g"]["optimistic"] = false.into();
    cfg["cache"] = json!({"stale_max_s": 1});
    // Longer than the 1 s the expired answer has left.
    let env = start(cfg, |t| t.dns.attempt_timeout = Duration::from_millis(1200)).await;
    let q = Q::new("lapsing.example", 1);
    let name = picket_wire::QName::from_text(&q.name).unwrap();
    let insert = |ttl: u32, received: Instant| {
        let msg = q.bytes();
        let wire = answer(&msg, &Ans::records(vec![a(&q.name, "192.0.2.5", ttl)]));
        let sent = picket_wire::SentQuery {
            id: q.id,
            qname: name.as_name(),
            qtype: 1,
            qclass: 1,
        };
        let checked = picket_wire::check_answer(&wire, &sent, &Default::default()).unwrap();
        let dns = &env.edge().dns;
        let generation = dns.pool.group("g").unwrap().generation;
        let key = KeyRef::new(name.as_name(), 1, 1, false, false, "g", generation);
        let value = picket_wire::CacheValue::new(checked, SystemTime::now(), received);
        let entry = Entry::new(value, "up1".into(), dns.resolver.cache.epoch());
        dns.resolver.cache.insert(key.to_owned(), Arc::new(entry));
    };
    // The client's query finds what is inserted here.
    insert(300, Instant::now());
    let m = udp_q(env.dns(), &q).await;
    assert_eq!((m.rcode, m.answers.len(), up.count()), (0, 1, 0));

    // Just expired: servable for one more second, less than the upstream takes to time out.
    insert(1, Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
    let m = udp_q(env.dns(), &q).await;
    assert_eq!((m.rcode, m.answers.len()), (2, 0));
    assert_eq!(m.ede(), vec![(23, "cause=timeout".to_owned())]);
    assert_eq!(up.count(), 1);
    env.shutdown().await;
}

/// The `max-age` of a DoH reply's `Cache-Control`.
fn max_age(h: &http::HeaderMap) -> u32 {
    let cc = h[http::header::CACHE_CONTROL].to_str().unwrap();
    cc.strip_prefix("private, max-age=")
        .unwrap_or_else(|| panic!("{cc}"))
        .parse()
        .unwrap()
}

/// The smallest TTL of a reply's answer and authority records.
fn min_ttl(m: &Msg) -> u32 {
    m.answers.iter().chain(&m.authority).map(|r| r.2).min().unwrap()
}

/// Issue #173 (RFC 8484 §5.1): DoH freshness never outlives the DNS reply it carries. A
/// negative answer whose SOA has TTL 300 and MINIMUM 60 lives 60 s (RFC 2308 §5), so HTTP says
/// `max-age=60`, from the upstream and from the cache, where it counts down with the TTLs, and
/// as the target of a CNAME rewrite whose own TTL is longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doh_freshness_never_outlives_the_served_ttls() {
    let up = FakeUpstream::plain(|m: &Msg, q: &[u8]| {
        if m.qname.ends_with("gone.example") {
            Act::Answer(Ans::nxdomain("gone.example"))
        } else {
            ok_upstream()(m, q)
        }
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"},
    ]);
    cfg["profiles"]["default"]["block"] = json!(["rw"]);
    cfg["profiles"]["default"]["block_response"] = json!({"ttl": 600});
    let (env, c) = start_tls(cfg, "lan-doh", |_| {}).await;
    set_bundles(
        env.edge(),
        vec![(
            "rw",
            bundle(
                "rw",
                BundlePurpose::Block,
                &["||rw.example^$dnsrewrite=NOERROR;CNAME;x.gone.example"],
            ),
        )],
    );
    let doh_addr = env.addr("lan-doh");
    let ask = |name: &str| {
        let q = Q::new(name, 1).bytes();
        let c = c.clone();
        async move {
            let (st, h, body) = doh(doh_addr, "dns.home.arpa", &c, "/dns-query", &q, true, &[]).await;
            assert_eq!(st, 200);
            (max_age(&h), parse(&body))
        }
    };
    // From the upstream: the SOA's TTL is the negative TTL, and so is max-age.
    let (age, m) = ask("y.gone.example").await;
    assert_eq!(m.rcode, 3);
    assert_eq!(m.authority[0].2, 60, "min(SOA TTL, MINIMUM)");
    assert_eq!(age, 60);
    // From the cache, a little later: counting down together.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (age, m) = ask("y.gone.example").await;
    assert_eq!(up.count(), 1, "cached");
    assert!(m.authority[0].2 < 60, "{}", m.authority[0].2);
    assert_eq!(age, m.authority[0].2);
    // A CNAME rewrite (TTL 600) to a nonexistent target: the target's negative TTL bounds it.
    let (age, m) = ask("rw.example").await;
    assert_eq!(m.rcode, 3);
    assert_eq!(m.types(), vec![5]);
    assert!(age <= 60, "max-age {age}");
    assert_eq!(age, min_ttl(&m));
    // A positive answer: its records' TTL.
    let (age, m) = ask("www.example.com").await;
    assert_eq!(m.ttls(), vec![300]);
    assert_eq!(age, 300);
    env.shutdown().await;
}

/// A block bundle whose keys are all in its cold part, which isn't loaded: every cold lookup is
/// unchecked.
fn cold_bundle(name: &str, rules: &[&str]) -> Arc<picket_bundle::matcher::Bundle> {
    cold_bundle_with(name, rules, false)
}

/// [`cold_bundle`], with its cold part `loaded` or not.
fn cold_bundle_with(name: &str, rules: &[&str], loaded: bool) -> Arc<picket_bundle::matcher::Bundle> {
    use picket_bundle::compile::{BuildOptions, CompileOptions, build, compile_rules, load_bundle};
    use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines};
    let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, Timestamp::now());
    let mut rs = vec![];
    parse_lines(rules.join("\n").as_bytes(), &cfg, |e| rs.push(e.rule)).unwrap();
    let compiled = compile_rules(&rs, &CompileOptions::new(BundlePurpose::Block, None));
    let cold = |_: &str, _: picket_rules::Flags| picket_rules::compile::Part::Cold;
    let mut o = BuildOptions::new(name, BundlePurpose::Block);
    o.part_of = Some(&cold);
    let built = build(&compiled, &o).unwrap();
    assert!(!built.cold_keys.is_empty());
    let pages = picket_bundle::page::MemPages {
        files: built
            .blobs
            .iter()
            .map(|(id, b)| (id.clone(), b.to_vec()))
            .collect(),
    };
    Arc::new(
        load_bundle(
            &built.head_blob.bytes,
            &built.blobs,
            loaded.then_some(&pages as _),
            picket_bundle::patterns::DEFAULT_BUDGET,
        )
        .unwrap(),
    )
}

/// A drive that answers only after longer than the lookups below may take, and then fails.
#[derive(Default)]
struct SlowPages(std::sync::atomic::AtomicU32);

impl picket_bundle::page::PageReader for SlowPages {
    fn read_page(
        &self,
        _: &str,
        _: u64,
        _: &mut [u8; picket_bundle::page::PAGE_SIZE],
    ) -> std::io::Result<()> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1200)); // flaky-ok: the drive's time, the test waits for its end
        Err(std::io::ErrorKind::Other.into())
    }
}

/// A cold read for the scope of one lookup doesn't use up the time of another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_scope_leaves_the_other_lookups_their_time() {
    use picket_lookup::testkit::ScriptedModule;
    use picket_lookup::{Answer, Verdict};
    let module = ScriptedModule::new("scripted", |_cfg, _name, _n| {
        Box::pin(async {
            Ok(Answer {
                verdict: Verdict::Block {
                    score: None,
                    reason: "malware".into(),
                },
                detail: None,
            })
        })
    });
    let mut reg = picket_lookup::Registry::empty();
    reg.insert(module);
    let reg = Arc::new(reg);
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["lookup_providers"] = json!([
        {"provider": "first", "timing": "before_answer"},
        {"provider": "scoped", "timing": "before_answer"}]);
    cfg["profiles"]["default"]["before_answer_budget_ms"] = 1000.into();
    let provider = |include: Value| {
        json!({"module": "scripted", "config": {}, "cache_generation": "0123456789abcdef",
            "before_answer_timeout_ms": 1000, "after_answer_timeout_ms": 5000, "fail_mode": "open",
            "scope": {"include_bundles": include, "exclude_bundles": [], "qtypes": ["A"]}})
    };
    cfg["lookup_providers"] = json!({"first": provider(json!([])), "scoped": provider(json!(["cold"]))});
    let env = start(cfg, |t| {
        t.lookup_registry = Some(Arc::clone(&reg));
        t.dns.cold_budget = T;
    })
    .await;
    let slow = Arc::new(SlowPages::default());
    let cold = cold_bundle_with("cold", &["||bad.example^"], true);
    set_bundles(env.edge(), vec![("cold", cold)]);
    let mut next = picket_edge::edge::ActiveState::clone(&env.edge().active());
    let mut bundles = picket_edge::dns::filter::ActiveBundles::clone(&next.bundles);
    bundles.pages = Some(Arc::clone(&slow) as _);
    next.bundles = Arc::new(bundles);
    env.edge().active.store(Arc::new(next));
    let m = udp_q(env.dns(), &Q::new("bad.example", 1)).await;
    assert!(
        m.ede().iter().any(|e| e.1.starts_with("lookup=first ")),
        "{:?}",
        m.ede()
    );
    assert_eq!(slow.0.load(std::sync::atomic::Ordering::SeqCst), 1, "it was read");
    env.shutdown().await;
}

/// ER7 (edge.md §11; api.md §5): with `query_log: blocked_and_problems` and `response_checks: all`, an allowed answer
/// whose response check finds an unchecked cold lookup is kept, and it carries the allow's reason
/// (step 2), built when the record is filled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_allowed_record_carries_the_allows_reason() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![
            cname(&m.qname, "cdn.example", 60),
            a("cdn.example", "192.0.2.30", 60),
        ]))
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["allow"] = json!(["ok"]);
    cfg["profiles"]["default"]["block"] = json!(["cold"]);
    cfg["profiles"]["default"]["query_log"] = "blocked_and_problems".into();
    cfg["profiles"]["default"]["response_checks"] = "all".into();
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            ("ok", bundle("ok", BundlePurpose::Allow, &["||allowed.example^"])),
            ("cold", cold_bundle("cold", &["||cdn.example^"])),
        ],
    );
    let m = udp_q(env.dns(), &Q::new("www.allowed.example", 1)).await;
    assert_eq!(m.rcode, 0);
    let rec = env.q_record("www.allowed.example").await;
    assert_eq!(rec["decision"], "allow");
    assert_eq!(rec["cold_unchecked"], json!(["cold"]), "{rec}");
    assert_eq!(rec["reason"]["step"], 2, "{rec}");
    assert_eq!(rec["reason"]["bundle"], "ok");
    env.shutdown().await;
}

/// Review fix-w5a N15 (core.md §6 "an allow by an allow bundle or exception"; api.md §5): a
/// query a block bundle's exception lets through is logged with that exception as its `reason`
/// (step 3, the bundle, the key and kind, stage `query`), the first such bundle in profile order
/// even when a later bundle has one too; a plain pass carries none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exception_pass_is_logged_with_its_reason() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.31", 60)]))
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["b1", "b2"]);
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            (
                "b1",
                bundle(
                    "b1",
                    BundlePurpose::Block,
                    &["||ads.example^", "@@||ok.ads.example^"],
                ),
            ),
            ("b2", bundle("b2", BundlePurpose::Block, &["@@||ads.example^"])),
        ],
    );
    let m = udp_q(env.dns(), &Q::new("www.ok.ads.example", 1)).await;
    assert_eq!(m.rcode, 0);
    let rec = env.q_record("www.ok.ads.example").await;
    assert_eq!(rec["decision"], "allow", "{rec}");
    assert_eq!(rec["reason"]["step"], 3, "{rec}");
    assert_eq!(rec["reason"]["bundle"], "b1", "{rec}");
    assert_eq!(rec["reason"]["key"], "ok.ads.example", "{rec}");
    assert_eq!(rec["reason"]["kind"], "subs", "{rec}");
    assert_eq!(rec["reason"]["stage"], "query", "{rec}");
    assert!(rec["reason"].get("block_id").is_none_or(Value::is_null), "{rec}");
    let m = udp_q(env.dns(), &Q::new("plain.example", 1)).await;
    assert_eq!(m.rcode, 0);
    let rec = env.q_record("plain.example").await;
    assert!(rec["reason"].is_null(), "a plain pass has no reason: {rec}");
    env.shutdown().await;
}

/// A blocklist's exception cancels only its own bundle's block of the name it covers: under either
/// response policy, what the answer points to is still checked, in order (CNAME targets, then
/// addresses and hints, then service targets), each with its own record type, for a fresh and a
/// cached answer alike and without asking upstream again. The result is the same whether the
/// exception and the blocks share a bundle, sit in two, or the exception never reaches the edge
/// (the list was compiled without the names it excepts).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_are_checked_after_a_blocklist_exception() {
    // Name under `ok.example`, type, the answer, and the stage and value that block it.
    type Case = (&'static str, u16, Vec<Rr>, Option<(&'static str, &'static str)>);
    let chain = |name: &str, hops: &[&str]| {
        let mut owner = format!("{name}.ok.example");
        let mut out = vec![];
        for hop in hops {
            out.push(cname(&owner, hop, 60));
            owner = (*hop).to_owned();
        }
        out.push(a(&owner, "192.0.2.1", 60));
        out
    };
    let six = [
        "h1.example",
        "h2.example",
        "h3.example",
        "h4.bad.example",
        "h5.bad.example",
        "h6.example",
    ];
    let svc = |name: &str, target: &str, hints: &[&str]| {
        vec![https(&format!("{name}.ok.example"), 1, target, hints, 60)]
    };
    let twice = |name: &str| {
        let alias = format!("{name}.twice.example");
        vec![
            cname(&format!("{name}.ok.example"), &alias, 60),
            https(&alias, 1, &alias, &["192.0.2.1"], 60),
        ]
    };
    let cases: Vec<Case> = vec![
        ("clean", 1, chain("clean", &["h1.example"]), None),
        (
            "alias",
            1,
            chain("alias", &["cdn.bad.example"]),
            Some(("cname", "cdn.bad.example")),
        ),
        ("exempt", 1, chain("exempt", &["skip.exc.example"]), None),
        (
            "exempt-then-bad",
            1,
            chain("exempt-then-bad", &["skip.exc.example", "cdn.bad.example"]),
            Some(("cname", "cdn.bad.example")),
        ),
        ("six", 1, chain("six", &six), Some(("cname", "h4.bad.example"))),
        (
            "addr",
            1,
            vec![
                a("addr.ok.example", "192.0.2.1", 60),
                a("addr.ok.example", "198.51.100.7", 60),
            ],
            Some(("answer_ip", "198.51.100.7")),
        ),
        (
            "addr6",
            28,
            vec![aaaa("addr6.ok.example", "2001:db8::7", 60)],
            Some(("answer_ip", "2001:db8::7")),
        ),
        (
            "hint",
            65,
            svc("hint", "svc.bad.example", &["198.51.100.7"]),
            Some(("svcb_hint", "198.51.100.7")),
        ),
        (
            "target",
            65,
            svc("target", "svc.bad.example", &["192.0.2.1"]),
            Some(("svcb", "svc.bad.example")),
        ),
        // The alias is also the service target, and the list blocks it for one type alone.
        (
            "as-target",
            65,
            twice("as-target"),
            Some(("svcb", "as-target.twice.example")),
        ),
        (
            "as-alias",
            65,
            twice("as-alias"),
            Some(("cname", "as-alias.twice.example")),
        ),
    ];
    const LISTED: [&str; 2] = ["||ok.example^", "||exc.example^"];
    const EXCEPTIONS: [&str; 2] = ["@@||ok.example^", "@@||skip.exc.example^"];
    const BLOCKS: [&str; 6] = [
        "||bad.example^",
        "||198.51.100.7^",
        "||2001:db8::7^",
        "||as-target.twice.example^$dnstype=HTTPS",
        "||as-alias.twice.example^$dnstype=CNAME",
        "||own.ok.example^",
    ];
    let blocks = |id: &str, rules: &[&[&str]]| bundle(id, BundlePurpose::Block, &rules.concat());
    let answers = cases.clone();
    let up = FakeUpstream::plain(move |m: &Msg, _q: &[u8]| {
        let case = answers
            .iter()
            .find(|(n, t, ..)| m.qname == format!("{n}.ok.example") && m.qtype == *t);
        Act::Answer(Ans::records(case.map(|c| c.2.clone()).unwrap_or_default()))
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    let env = start(cfg.clone(), |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            ("one", blocks("one", &[&LISTED, &EXCEPTIONS, &BLOCKS[..5]])),
            ("a", blocks("a", &[&LISTED, &EXCEPTIONS])),
            ("b", blocks("b", &[&BLOCKS])),
        ],
    );
    let layouts = [json!(["one"]), json!(["a", "b"]), json!(["b", "a"]), json!(["b"])];
    for layout in &layouts {
        for policy in ["skip_after_allow", "all"] {
            cfg["profiles"]["default"]["block"] = layout.clone();
            cfg["profiles"]["default"]["response_checks"] = policy.into();
            env.set_config(&cfg).await;
            for (name, qtype, _, want) in &cases {
                let host = format!("{name}.ok.example");
                let what = format!("{host} {layout} {policy}");
                let m = udp_q(env.dns(), &Q::new(&host, *qtype)).await;
                assert_eq!(m.ede_codes().contains(&15), want.is_some(), "{what}");
                if want.is_none() {
                    assert_eq!(m.rcode, 0, "{what}");
                    assert!(!m.answers.is_empty(), "{what}");
                }
            }
        }
    }
    assert_eq!(up.count(), cases.len(), "every later answer came from the cache");
    for (name, _, _, want) in &cases {
        let host = format!("{name}.ok.example");
        let mut recs = vec![];
        assert!(
            wait_until(T, || {
                recs = env.q_records();
                recs.retain(|r| r["qname"] == host.as_str());
                recs.len() == 2 * layouts.len()
            })
            .await,
            "{host}: {recs:?}"
        );
        for r in &recs {
            match want {
                Some((stage, value)) => {
                    assert_eq!(r["decision"], "block", "{r}");
                    let reason = &r["reason"];
                    assert_eq!(
                        (&reason["step"], &reason["stage"], &reason["value"]),
                        (&json!(5), &json!(stage), &json!(value)),
                        "{r}"
                    );
                }
                None => assert_eq!(r["decision"], "allow", "{r}"),
            }
        }
    }

    // Another bundle's block of the query name itself still holds, whatever the order.
    for layout in [json!(["a", "b"]), json!(["b", "a"])] {
        cfg["profiles"]["default"]["block"] = layout;
        env.set_config(&cfg).await;
        let m = udp_q(env.dns(), &Q::new("own.ok.example", 1)).await;
        assert!(m.ede_codes().contains(&15));
    }
    assert_eq!(up.count(), cases.len(), "a blocked query is never asked upstream");
    env.shutdown().await;
}

/// Explicit allows keep their own policy beside a blocklist's exception: an allow bundle on the
/// query name skips the answer checks unless the profile checks every answer, a temporary allow
/// always skips them, and an allow bundle on an alias lets that alias through alone. A trial sees
/// the answer of a query an exception let through, and so does a cold part.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_allows_trials_and_cold_parts_beside_a_blocklist_exception() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        let alias = m.qname.replace("ok.example", "alias.example");
        // One name has a listed address and nothing else, others a listed hint or service target.
        if m.qname.starts_with("addr.") {
            return Act::Answer(Ans::records(vec![a(&m.qname, "198.51.100.7", 60)]));
        }
        if m.qtype == 65 {
            let (target, hint) = if m.qname.starts_with("hint.") {
                (".", "198.51.100.7")
            } else {
                (alias.as_str(), "192.0.2.1")
            };
            return Act::Answer(Ans::records(vec![https(&m.qname, 1, target, &[hint], 60)]));
        }
        let ip = if m.qname.starts_with("both.") {
            "198.51.100.7"
        } else {
            "192.0.2.1"
        };
        Act::Answer(Ans::records(vec![cname(&m.qname, &alias, 60), a(&alias, ip, 60)]))
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["allow"] = json!(["ok"]);
    cfg["profiles"]["default"]["block"] = json!(["b", "cold"]);
    // A config change ends the allows its profiles don't permit.
    cfg["profiles"]["default"]["temporary_allows"] = json!({"self_service": true, "max_duration": "24h"});
    cfg["trials"] = json!({"default": ["t"]});
    let env = start(cfg.clone(), |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            (
                "ok",
                bundle(
                    "ok",
                    BundlePurpose::Allow,
                    &["||allowed.ok.example^", "||fine.alias.example^", "||192.0.2.1^"],
                ),
            ),
            (
                "b",
                bundle(
                    "b",
                    BundlePurpose::Block,
                    &[
                        "||ok.example^",
                        "@@||ok.example^",
                        "||alias.example^",
                        "||198.51.100.7^",
                        "@@||tried.alias.example^",
                        "@@||cold.alias.example^",
                    ],
                ),
            ),
            // Its hot exception and the allowed address leave aliases alone to reach its cold part.
            (
                "cold",
                cold_bundle(
                    "cold",
                    &[
                        "||cold.alias.example^",
                        "@@||ok.example^",
                        "@@||tried.alias.example^",
                    ],
                ),
            ),
            (
                "t",
                bundle("t", BundlePurpose::Block, &["||tried.alias.example^"]),
            ),
        ],
    );
    env.edge()
        .allows
        .upsert(stored_dns_allow("temp", "temp.ok.example"))
        .unwrap();
    for policy in ["skip_after_allow", "all"] {
        cfg["profiles"]["default"]["response_checks"] = policy.into();
        env.set_config(&cfg).await;
        for (name, qtype, blocked) in [
            ("excepted", 1, true),
            ("allowed", 1, policy == "all"),
            ("addr.allowed", 1, policy == "all"),
            ("hint.allowed", 65, policy == "all"),
            ("target.allowed", 65, policy == "all"),
            ("temp", 1, false),
            ("fine", 1, false),
            ("tried", 1, false),
            ("cold", 1, false),
            // Its alias can't be checked, and its address is listed: that block counts.
            ("both.cold", 1, true),
        ] {
            let m = udp_q(env.dns(), &Q::new(&format!("{name}.ok.example"), qtype)).await;
            assert_eq!(m.ede_codes().contains(&15), blocked, "{name} {policy}");
        }
    }
    // One record under each policy, alike.
    for name in ["tried", "cold", "fine"] {
        let host = format!("{name}.ok.example");
        let mut recs = vec![];
        assert!(
            wait_until(T, || {
                recs = env.q_records();
                recs.retain(|r| r["qname"] == host.as_str());
                recs.len() == 2
            })
            .await,
            "{host}: {recs:?}"
        );
        for r in &recs {
            let step = if name == "cold" { Value::Null } else { json!(3) };
            assert_eq!(r["reason"]["step"], step, "{r}");
            match name {
                "tried" => {
                    assert_eq!(r["trials"][0]["bundle"], "t", "{r}");
                    assert_eq!(r["trials"][0]["stage"], "cname", "{r}");
                }
                "cold" => {
                    assert_eq!(r["cold_unchecked"], json!(["cold"]), "{r}");
                    assert_eq!(
                        (&r["decision"], &r["rcode"]),
                        (&json!("servfail"), &json!("SERVFAIL")),
                        "{r}"
                    );
                }
                _ => assert!(r["cold_unchecked"].as_array().is_none_or(Vec::is_empty), "{r}"),
            }
        }
    }
    env.shutdown().await;
}

/// ER10 (edge.md §4 EDE table, D11): a CNAME rewrite built from a stale target answer carries
/// EDE 3 with its cause: an upstream's stale answer (`stale`) and an optimistic cache hit
/// (`optimistic`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cname_rewrites_of_stale_targets_carry_ede_3() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        let rr = vec![a(&m.qname, "192.0.2.40", 1)];
        if m.qname.starts_with("st.") {
            Act::Answer(Ans {
                answers: rr,
                ede: vec![(3, String::new())],
                opt: true,
                ..Default::default()
            })
        } else {
            Act::Answer(Ans::records(rr))
        }
    })
    .await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["rw"]);
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![(
            "rw",
            bundle(
                "rw",
                BundlePurpose::Block,
                &[
                    "||c1.example^$dnsrewrite=NOERROR;CNAME;st.example",
                    "||c2.example^$dnsrewrite=NOERROR;CNAME;opt.example",
                ],
            ),
        )],
    );
    let addr = env.dns();
    let m = udp_q(addr, &Q::new("c1.example", 1)).await;
    assert_eq!(m.types(), vec![5, 1]);
    assert_eq!(m.ede(), vec![(3, "cause=stale".to_owned())]);
    // The target cached, then expired: served optimistically, with EDE 3.
    let m = udp_q(addr, &Q::new("c2.example", 1)).await;
    assert!(m.ede().is_empty(), "fresh: no EDE: {:?}", m.ede());
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let m = udp_q(addr, &Q::new("c2.example", 1)).await;
    assert_eq!(m.types(), vec![5, 1]);
    assert_eq!(m.ede(), vec![(3, "cause=optimistic".to_owned())]);
    assert_eq!(m.ttls()[1], 30, "the target's records at stale_ttl");
    env.shutdown().await;
}

/// Keeps the edge's own test queries from running while the guard lives. They come from loopback, as
/// a test's clients do, so they take in-flight slots of the same device.
async fn hold_off_self_tests(edge: &picket_edge::edge::Edge) -> tokio::sync::MutexGuard<'_, ()> {
    edge.dns.listeners.self_test_lock.lock().await
}

/// Runs the watchdog's test query until it gives `want`, for at most `within`.
async fn self_test_until(edge: &Arc<picket_edge::edge::Edge>, want: bool, within: Duration) -> bool {
    let end = std::time::Instant::now() + within;
    loop {
        if picket_edge::dns::pipeline::self_test(edge).await.is_ok() == want {
            return true;
        }
        if std::time::Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// edge.md §16 "Watchdog": the internal test query passes through the primary UDP listener's
/// socket (a loopback datagram, then the limiter and the profile choice), with no log record; so a listener whose receive loop stalled with its socket
/// still open (no "connection refused" to fail fast on) leaves the query unanswered, fails the
/// test and systemd restarts the edge. Marks go stale only after a minute here, so the
/// unanswered query is what fails it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_watchdog_test_query_goes_through_the_udp_listener() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "0.0.0.0:0"},
    ]);
    let env = start(cfg, |t| t.dns.listener_stale = Duration::from_secs(60)).await;
    let edge = Arc::clone(env.edge());
    let port = env.dns().port();
    let local = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    assert!(
        self_test_until(&edge, true, T).await,
        "the test query is answered"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !env.q_records()
            .iter()
            .any(|r| r["qname"] == "picket-watchdog.home.arpa"),
        "the test query is never logged"
    );
    // Every loop of the listener stalls at its next turn; datagrams from many source ports (and
    // a connection) give each one that turn now.
    assert!(edge.dns.listeners.stall_tasks_for_test("lan-dns").await > 0);
    let mut wake = Vec::new();
    for _ in 0..64 {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.send_to(&Q::new("x.example", 1).bytes(), local).unwrap();
        wake.push(s);
    }
    let _tcp = tokio::net::TcpStream::connect(local).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // The sockets stay open: a datagram gets no "connection refused", just no answer.
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    probe.connect(local).unwrap();
    probe.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    probe.send(&Q::new("x.example", 1).bytes()).unwrap();
    let err = probe.recv(&mut [0u8; 512]).unwrap_err();
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "{err}"
    );
    assert!(
        edge.dns
            .listeners
            .stale_listener(Duration::from_secs(60))
            .is_none()
    );
    assert_eq!(
        picket_edge::dns::pipeline::self_test(&edge).await,
        Err(format!(
            "the query to listener lan-dns at {local} timed out after 5 s"
        )),
        "a stalled receive loop fails the test query"
    );
    env.shutdown().await;
}

/// A failing test query is logged as a warning that names the listener (#1976).
///
/// On one thread, so the log lines of the edge's tasks reach this test's subscriber.
#[tokio::test]
async fn a_failing_watchdog_test_is_logged_with_its_listener() {
    let lines = crate::support::Lines::default();
    let l = lines.clone();
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || l.clone())
            .finish(),
    );
    let up = FakeUpstream::plain(ok_upstream()).await;
    let env = start(one_upstream(&up, "udp"), |t| {
        t.dns.listener_stale = Duration::from_secs(2);
        t.dns.watchdog_every = Duration::from_millis(20);
    })
    .await;
    let edge = env.edge();
    assert!(self_test_until(edge, true, T).await);
    let id = edge.dns.listeners.status()[0].id.clone();
    assert!(edge.dns.listeners.end_tasks_for_test(&id).await > 0);
    let warnings = || lines.containing("the edge's own test query failed");
    assert!(wait_until(T, || !warnings().is_empty()).await);
    let first = warnings().remove(0);
    assert!(first.contains(&format!("listener {id} at ")), "{first}");
    env.shutdown().await;
}

/// edge.md §16 "Watchdog": every listener's receive and accept loops (UDP, TCP, DoT, DoH) must
/// be alive for the test to pass; one that stalled or ended stops it within `listener_stale`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_watchdog_test_needs_every_listener_loop_alive() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "other", "proto": "dns", "bind": "127.0.0.1:0"},
    ]);
    let env = start(cfg, |t| t.dns.listener_stale = Duration::from_secs(2)).await;
    let edge = Arc::clone(env.edge());
    assert!(wait_until(T, || !edge.dns.listeners.local_addrs("other").is_empty()).await);
    assert!(self_test_until(&edge, true, T).await);
    assert!(edge.dns.listeners.end_tasks_for_test("other").await > 0);
    assert!(
        self_test_until(&edge, false, T).await,
        "a stopped loop of another listener fails the test"
    );
    env.shutdown().await;
}

/// edge.md §16 "Watchdog": the test query never competes with clients for a UDP in-flight slot.
/// With every slot held by client queries waiting on a silent upstream, it still passes, and it
/// never counts as a rejected client query, so sustained saturation doesn't restart the edge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_watchdog_test_passes_while_client_queries_fill_every_udp_slot() {
    use std::sync::atomic::Ordering::Relaxed;
    let up = FakeUpstream::plain(|_m: &Msg, _q: &[u8]| Act::Drop).await;
    let env = start(one_upstream(&up, "udp"), |t| {
        t.dns.udp_inflight = 2;
        t.dns.attempt_timeout = Duration::from_secs(30);
        t.dns.resolve_budget = Duration::from_secs(40);
    })
    .await;
    let edge = Arc::clone(env.edge());
    assert!(self_test_until(&edge, true, T).await);
    // Client queries from many source ports, so SO_REUSEPORT fills every socket's slots.
    let mut clients = Vec::new();
    for i in 0..64 {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(&Q::new(&format!("q{i}.example"), 1).bytes(), env.dns())
            .await
            .unwrap();
        clients.push(s);
    }
    let rejected = || edge.metrics.rejected.load(Relaxed);
    assert!(
        wait_until(T, || rejected() >= 32).await,
        "every slot is held: {}",
        rejected()
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = rejected();
    for _ in 0..3 {
        assert!(
            picket_edge::dns::pipeline::self_test(&edge).await.is_ok(),
            "the test query found no slot"
        );
    }
    assert_eq!(rejected(), before, "the test query isn't a rejected client query");
    env.shutdown().await;
}

/// A firewall ensure point that answers what it is told to (the real one: `tests/firewall.rs`).
struct ToldFw(Arc<std::sync::Mutex<picket_edge::dns::FwOutcome>>);

#[async_trait::async_trait]
impl picket_edge::dns::FirewallEnsure for ToldFw {
    async fn ensure(&self, _req: &picket_edge::dns::FwRequest<'_>) -> picket_edge::dns::FwOutcome {
        self.0.lock().unwrap().clone()
    }
}

/// #133 (edge.md §4, §9, §11): an answer the firewall ensure point refuses becomes SERVFAIL at
/// every place an answer with addresses leaves from (an upstream answer, a cached one, a
/// rewrite's records, a host-IP mapping, a CNAME rewrite's target), with the cause in the reply's
/// EDE (14 *Not Ready* when the helper wasn't heard from in time, 0 *Other* otherwise; never 15,
/// which clients read as a block), in the `fw_servfail` counter and in the record's
/// `fw.servfail`. The record is kept at `query_log: blocked_and_problems` too, with the answer the device didn't
/// get.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_the_firewall_refuses_is_a_servfail_that_says_why() {
    use picket_edge::dns::{FwOutcome, FwRefusal};
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["rw", "hosts"]);
    cfg["profiles"]["default"]["query_log"] = json!("blocked_and_problems");
    let env = start(cfg, |_| {}).await;
    set_bundles(
        env.edge(),
        vec![
            (
                "rw",
                bundle(
                    "rw",
                    BundlePurpose::Block,
                    &[
                        "||r.example^$dnsrewrite=NOERROR;A;192.0.2.77",
                        "||c.example^$dnsrewrite=NOERROR;CNAME;target.example",
                    ],
                ),
            ),
            (
                "hosts",
                bundle_fmt(
                    "hosts",
                    BundlePurpose::Block,
                    &["192.0.2.88 mapped.example"],
                    picket_rules::formats::Format::Hosts,
                ),
            ),
        ],
    );
    let told = Arc::new(std::sync::Mutex::new(FwOutcome::default()));
    env.edge()
        .dns
        .hooks
        .firewall
        .store(Arc::new(Box::new(ToldFw(Arc::clone(&told)))));
    let addr = env.dns();
    let count = |cause: &str| env.edge().metrics.snapshot().fw_servfail[cause];
    // Nothing refused: the answer leaves, and `query_log: blocked_and_problems` keeps no record of it. The second
    // query below finds this answer in the cache.
    let m = udp_q(addr, &Q::new("cached.example", 1)).await;
    assert_eq!((m.rcode, m.ips().len()), (0, 1));
    assert!(
        FwRefusal::ALL.iter().all(|c| count(c.as_str()) == 0),
        "every cause is reported, at 0"
    );
    // The helper wasn't heard from in time: EDE 14.
    *told.lock().unwrap() = FwOutcome {
        refusal: Some(FwRefusal::AckTimeout),
        ..FwOutcome::default()
    };
    let places = [
        ("plain.example", "allow", "93.184.216.34"),
        ("cached.example", "allow", "93.184.216.34"),
        ("r.example", "rewrite", "192.0.2.77"),
        ("mapped.example", "rewrite", "192.0.2.88"),
        ("c.example", "rewrite", "93.184.216.34"),
    ];
    for (n, (name, _, answer)) in places.iter().enumerate() {
        let m = udp_q(addr, &Q::new(name, 1)).await;
        assert_eq!(m.rcode, 2, "{name}: SERVFAIL");
        assert!(m.answers.is_empty(), "{name}: no records");
        assert_eq!(m.ede(), vec![(14, "cause=fw_ack_timeout".to_string())], "{name}");
        assert_eq!(count("ack_timeout"), n as u64 + 1, "{name}");
        let r = env.q_record(name).await;
        assert_eq!(
            (&r["decision"], &r["rcode"], &r["fw"]["servfail"]),
            (&json!("servfail"), &json!("SERVFAIL"), &json!("ack_timeout")),
            "{name}: {r}"
        );
        assert_eq!(r["fw"].get("helper"), None, "{name}");
        assert_eq!(
            r["answers"],
            json!([answer]),
            "{name}: the answer the device didn't get"
        );
    }
    let r = env.q_record("cached.example").await;
    assert_eq!(r["upstream"]["cached"], true, "{r}");
    // The helper refused an entry: EDE 0, and the record has the helper's word.
    *told.lock().unwrap() = FwOutcome {
        added: 1,
        refusal: Some(FwRefusal::HelperError),
        helper: Some("no_set".into()),
        ..FwOutcome::default()
    };
    let m = udp_q(addr, &Q::new("refused.example", 1)).await;
    assert_eq!(m.rcode, 2);
    assert_eq!(m.ede(), vec![(0, "cause=fw_helper_error".to_string())]);
    let r = env.q_record("refused.example").await;
    assert_eq!(
        r["fw"],
        json!({"added": 1, "servfail": "helper_error", "helper": "no_set"})
    );
    // Each cause has its own text; only the two "not heard from in time" ones are EDE 14.
    for (why, code, text) in [
        (FwRefusal::HelperUnreachable, 14, "cause=fw_helper_unreachable"),
        (FwRefusal::SetFull, 0, "cause=fw_set_full"),
        (FwRefusal::AddressChanged, 0, "cause=fw_address_changed"),
    ] {
        *told.lock().unwrap() = FwOutcome {
            refusal: Some(why),
            ..FwOutcome::default()
        };
        let m = udp_q(addr, &Q::new("other.example", 1)).await;
        assert_eq!(m.ede(), vec![(code, text.to_string())]);
        assert_eq!(count(why.as_str()), 1);
    }
    assert_eq!(count("ack_timeout"), 5);
    assert_eq!(count("helper_error"), 1);
    // The answers that left unrefused were never logged at this level.
    assert!(
        env.q_records().iter().all(|r| r["decision"] != "allow"),
        "{:?}",
        env.q_records()
    );
    env.shutdown().await;
}

/// Moves the config's first listener to a port free for UDP and TCP on every address, and waits
/// until it is bound. Another test may take the port first: then to another one.
async fn move_to_free_port(env: &Env, cfg: &mut Value) -> u16 {
    use picket_edge::dns::listeners::ListenerState;
    loop {
        let udp = std::net::UdpSocket::bind("[::]:0").unwrap();
        let at = udp.local_addr().unwrap();
        if std::net::TcpListener::bind(at).is_err() {
            continue;
        }
        drop(udp);
        cfg["listeners"][0]["bind"] = json!(at.to_string());
        env.set_config(cfg).await;
        let state = || {
            let all = env.edge().dns.listeners.status();
            all.iter()
                .find(|l| l.bind == at.to_string())
                .map(|l| l.state.clone())
        };
        assert!(wait_until(T, || state().is_some()).await);
        if state() == Some(ListenerState::Bound) {
            return at.port();
        }
    }
}

fn set_helper_redirect(h: &crate::helperkit::Helper, iface: &str, port: u16) {
    {
        let mut st = h.b.st();
        if !st.addrs.iter().any(|a| a.ifname == iface && a.addr.is_ipv4()) {
            st.addrs.push(picket_edge_helper::iptables::nat::IfAddr {
                ifname: iface.to_owned(),
                addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                prefix: 24,
                stacked: false,
            });
        }
    }
    let nat_rules = format!(
        "-P PREROUTING ACCEPT\n\
         -P INPUT ACCEPT\n\
         -P OUTPUT ACCEPT\n\
         -P POSTROUTING ACCEPT\n\
         -N UBIOS_PREROUTING_JUMP\n\
         -N UBIOS_DNAT_USER\n\
         -A PREROUTING -j UBIOS_PREROUTING_JUMP\n\
         -A UBIOS_PREROUTING_JUMP -j UBIOS_DNAT_USER\n\
         -A UBIOS_DNAT_USER -i {iface} -p udp -m udp --dport 53 -j DNAT --to-destination 192.0.2.1:{port}\n\
         -A UBIOS_DNAT_USER -i {iface} -p tcp -m tcp --dport 53 -j DNAT --to-destination 192.0.2.1:{port}\n"
    );
    h.b.set_table(
        picket_edge_helper::iptables::Family::V4,
        picket_edge_helper::iptables::TableName::Nat,
        &nat_rules,
    );
}

fn free_dualstack_port_excluding(exclude: &[u16]) -> u16 {
    let (tcp, _udp) = reserve_dns_port(std::net::Ipv6Addr::UNSPECIFIED.into(), exclude);
    tcp.local_addr().unwrap().port()
}

pub fn free_dualstack_port() -> u16 {
    free_dualstack_port_excluding(&[])
}

async fn post_webhook_hint(addr: std::net::SocketAddr, token: &str) -> Option<u16> {
    use http_body_util::Full;
    let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
        .await
        .ok()?;
    tokio::spawn(conn);
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(picket_edge::controller::webhook::PATH)
        .header(http::header::HOST, "edge")
        .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Full::new(bytes::Bytes::from_static(b"{}")))
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(2), sender.send_request(req))
        .await
        .ok()?
        .ok()?;
    Some(resp.status().as_u16())
}

async fn assert_dns_answers_udp_and_tcp(addr: std::net::SocketAddr, name: &str) {
    assert_eq!(udp_q(addr, &Q::new(name, 1)).await.rcode, 0, "UDP on {addr}");
    let replies = tcp(addr, &[Q::new(name, 1).bytes()]).await;
    assert_eq!(replies.len(), 1, "TCP on {addr}");
    assert_eq!(parse(&replies[0]).rcode, 0, "TCP on {addr}");
}

async fn udp_probe_brief(addr: std::net::SocketAddr, q: &[u8]) -> Option<Vec<u8>> {
    udp_within(addr, q, Duration::from_millis(250)).await
}

async fn assert_port_closed(addr: std::net::SocketAddr) {
    assert!(
        wait_until(T, || {
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_err()
        })
        .await,
        "TCP on {addr} must close"
    );
    assert!(
        udp_probe_brief(addr, &Q::new("closed.example", 1).bytes())
            .await
            .is_none(),
        "UDP on {addr} must close"
    );
}

/// Takes the listeners' self-test lock for `hold` again and again, so each probe of a redirect
/// target waits for it: a probe pass then takes at least `hold`. Two tasks take turns, so one is
/// always queued for the lock when the other lets it go and a probe never finds it free.
fn slow_probes(edge: &Arc<picket_edge::edge::Edge>, hold: Duration) -> [tokio::task::JoinHandle<()>; 2] {
    std::array::from_fn(|_| {
        let edge = Arc::clone(edge);
        tokio::spawn(async move {
            loop {
                let _held = edge.dns.listeners.self_test_lock.lock().await;
                tokio::time::sleep(hold).await;
            }
        })
    })
}

/// Runs `refresh` on the edge's interface table every `every`.
fn refreshing(
    edge: &Arc<picket_edge::edge::Edge>,
    every: Duration,
    refresh: impl Fn(&picket_edge::dns::interfaces::Interfaces) + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    let edge = Arc::clone(edge);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        loop {
            tick.tick().await;
            refresh(&edge.dns.interfaces);
        }
    })
}

/// A redirect probe pass slower than the interface refresh period still proves its target when
/// every refresh reads the same table. It is thrown away when a refresh fails, even if the next
/// one restores the table before the pass ends, and when the table changes (#1516).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_probe_pass_outlasts_only_refreshes_that_confirm_the_table() {
    use picket_edge::dns::interfaces::Interfaces;
    use picket_edge::testkit::link_table;
    type Refresh = Box<dyn Fn(&Interfaces) + Send>;

    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": "[::]:0"}]);
    cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "redirect": true}]});
    let env = start(cfg, |t| {
        t.firewall.socket = h.path.clone();
        t.session.heartbeat = Duration::from_secs(60);
        t.dns.watchdog_every = Duration::from_secs(60);
    })
    .await;
    let edge = Arc::clone(env.edge());
    let proven = || edge.dns.listeners.proven_targets();
    assert!(
        wait_until(T, || !proven().is_empty()).await,
        "no redirect target proven"
    );
    let target = proven();

    // Each probe waits out a 300 ms hold while the table is read every 30 ms: a pass outlasts
    // about ten refreshes. Passes begun before a phase end within two holds.
    let hold = Duration::from_millis(300);
    let every = Duration::from_millis(30);
    let slow = slow_probes(&edge, hold);

    // The same table every time: the pass ends and proves the target again.
    let same = refreshing(&edge, every, |ifs: &Interfaces| ifs.set(link_table("lo")));
    tokio::time::sleep(2 * hold).await;
    edge.dns
        .listeners
        .set_proven_targets(std::collections::BTreeSet::new());
    assert!(
        wait_until(T, || proven() == target).await,
        "refreshes reading the same table kept the probe pass from ending"
    );
    same.abort();

    // A failed read, restored at once with the same table, and then a table that changes each
    // time: no pass ends, though one may start and end on the same table.
    let flips = std::sync::atomic::AtomicBool::new(false);
    let other = || {
        let mut t = link_table("lo");
        t.names.insert(2, "eth0".into());
        t
    };
    let phases: [(&str, Refresh); 2] = [
        (
            "a failed read",
            Box::new(|ifs: &Interfaces| {
                ifs.mark_unavailable();
                ifs.set(link_table("lo"));
            }),
        ),
        (
            "a changed table",
            Box::new(move |ifs: &Interfaces| {
                let flipped = flips.fetch_xor(true, Ordering::Relaxed);
                ifs.set(if flipped { link_table("lo") } else { other() });
            }),
        ),
    ];
    for (label, refresh) in phases {
        let refresher = refreshing(&edge, every, refresh);
        tokio::time::sleep(2 * hold).await;
        edge.dns
            .listeners
            .set_proven_targets(std::collections::BTreeSet::new());
        for _ in 0..20 {
            tokio::time::sleep(2 * every).await;
            assert!(proven().is_empty(), "a pass across {label} proved {:?}", proven());
        }
        refresher.abort();
    }
    for s in slow {
        s.abort();
    }
    env.shutdown().await;
}

/// Moving the plain DNS port keeps the previous UDP and TCP listener answering until the helper
/// confirms the managed redirect moved and flushed port-53 conntrack, while probing and reporting
/// the replacement immediately.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moved_listener_keeps_old_port_until_redirect_and_conntrack_confirm() {
    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": "[::]:0"}]);
    cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "redirect": true}]});
    let env = start(cfg.clone(), |t| {
        t.firewall.socket = h.path.clone();
        t.session.heartbeat = Duration::from_secs(60);
        t.dns.watchdog_every = Duration::from_secs(60);
    })
    .await;
    let target = |port: u16| std::net::SocketAddr::from(([127, 255, 255, 254], port));
    let core = &env.core;
    let reported = |port| {
        let at = Some(target(port));
        wait_until(T, move || {
            core.with(|s| {
                s.heartbeats
                    .iter()
                    .flat_map(|hb| hb.unifi_networks.iter().flat_map(|n| &n.families))
                    .any(|f| f.target == at)
            })
        })
    };
    let old = move_to_free_port(&env, &mut cfg).await;
    assert!(reported(old).await);
    let iface = core
        .with(|s| {
            s.heartbeats
                .iter()
                .rev()
                .find_map(|hb| hb.unifi_networks.iter().find_map(|n| n.interface.clone()))
        })
        .unwrap();
    set_helper_redirect(&h, &iface, old);
    assert!(
        wait_until(T, || {
            env.edge()
                .fw
                .state
                .load()
                .conditions
                .dns_coverage
                .iter()
                .any(|d| {
                    d.interface == iface
                        && d.coverage == "redirect"
                        && d.listener.map(|l| l.port) == Some(old)
                })
        })
        .await
    );

    // Move to a new port while the helper still sees the redirect on `old`.
    let new = move_to_free_port(&env, &mut cfg).await;
    let opened = std::time::Instant::now();
    assert!(reported(new).await);
    assert!(
        opened.elapsed() < Duration::from_secs(2),
        "{:?}",
        opened.elapsed()
    );
    // Both old and new ports answer UDP and TCP during handover.
    assert_dns_answers_udp_and_tcp(target(new), "new.example").await;
    assert_dns_answers_udp_and_tcp(target(old), "old.example").await;

    // Move helper DNAT to `new` while `conntrack -D` fails: `conntrack_pending` keeps `old` open.
    h.b.st().conntrack_fail = true;
    set_helper_redirect(&h, &iface, new);
    assert!(
        wait_until(T, || {
            env.edge()
                .fw
                .state
                .load()
                .conditions
                .dns_coverage
                .iter()
                .any(|d| {
                    d.interface == iface
                        && d.coverage == "redirect"
                        && d.listener.map(|l| l.port) == Some(new)
                        && d.conntrack_pending
                })
        })
        .await,
        "helper must report conntrack_pending while flush fails"
    );
    assert_dns_answers_udp_and_tcp(target(old), "still-pinned.example").await;

    // Allow conntrack flush to succeed: `old` closes promptly once `conntrack_pending` clears.
    h.b.st().conntrack_fail = false;
    assert_port_closed(target(old)).await;
    assert_dns_answers_udp_and_tcp(target(new), "after-close.example").await;
    env.shutdown().await;
}

/// A helper `CONDITIONS` transition that changes `Heartbeat::unifi_networks` (such as IPv4 DNS
/// coverage switching from `missing` to `redirect`) wakes an immediate heartbeat instead of
/// waiting for the next periodic tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helper_network_status_change_wakes_heartbeat_immediately() {
    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": "[::]:0"}]);
    cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "redirect": true}]});
    let env = start(cfg.clone(), |t| {
        t.firewall.socket = h.path.clone();
        // Long periodic interval so only explicit `heartbeat_now` wakeups arrive during the test.
        t.session.heartbeat = Duration::from_secs(600);
        t.dns.watchdog_every = Duration::from_secs(60);
    })
    .await;
    let port = move_to_free_port(&env, &mut cfg).await;
    let core = &env.core;
    assert!(
        wait_until(T, || {
            core.with(|s| {
                s.heartbeats.iter().any(|hb| {
                    hb.unifi_networks.iter().any(|n| {
                        n.interface.is_some()
                            && n.families.iter().any(|f| {
                                f.family == picket_api::unifi_nat::Family::Ipv4
                                    && f.target.is_some_and(|t| t.port() == port)
                                    && f.dns == picket_api::unifi_nat::DnsState::Missing
                            })
                    })
                })
            })
        })
        .await,
        "initial heartbeat should report target with missing redirect"
    );
    let iface = core
        .with(|s| {
            s.heartbeats
                .iter()
                .rev()
                .find_map(|hb| hb.unifi_networks.iter().find_map(|n| n.interface.clone()))
        })
        .unwrap();
    let before = core.with(|s| s.heartbeats.len());
    h.b.st().addrs.push(picket_edge_helper::iptables::nat::IfAddr {
        ifname: iface.clone(),
        addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        prefix: 24,
        stacked: false,
    });
    let nat_rules = format!(
        "-P PREROUTING ACCEPT\n\
         -P INPUT ACCEPT\n\
         -P OUTPUT ACCEPT\n\
         -P POSTROUTING ACCEPT\n\
         -N UBIOS_PREROUTING_JUMP\n\
         -N UBIOS_DNAT_USER\n\
         -A PREROUTING -j UBIOS_PREROUTING_JUMP\n\
         -A UBIOS_PREROUTING_JUMP -j UBIOS_DNAT_USER\n\
         -A UBIOS_DNAT_USER -i {iface} -p udp -m udp --dport 53 -j DNAT --to-destination 192.0.2.1:{port}\n\
         -A UBIOS_DNAT_USER -i {iface} -p tcp -m tcp --dport 53 -j DNAT --to-destination 192.0.2.1:{port}\n"
    );
    h.b.set_table(
        picket_edge_helper::iptables::Family::V4,
        picket_edge_helper::iptables::TableName::Nat,
        &nat_rules,
    );
    let sent = std::time::Instant::now();
    assert!(
        wait_until(T, || {
            core.with(|s| {
                s.heartbeats.iter().skip(before).any(|hb| {
                    hb.unifi_networks.iter().any(|n| {
                        n.families.iter().any(|f| {
                            f.family == picket_api::unifi_nat::Family::Ipv4
                                && f.dns == picket_api::unifi_nat::DnsState::Redirect
                        })
                    })
                })
            })
        })
        .await,
        "helper DNS coverage change must wake heartbeat immediately; helper={:?}; edge_fw={:?}; last_hb={:?}",
        h.shared.snapshot().conditions,
        env.edge().fw.state.load(),
        core.with(|s| s.heartbeats.last().map(|h| h.unifi_networks.clone())),
    );
    assert!(
        sent.elapsed() < Duration::from_secs(6),
        "wakeup took {:?}",
        sent.elapsed()
    );
    env.shutdown().await;
}

/// #1528: when the listener moves, the new port's proof and the helper's coverage of it change
/// close together, in either order. Core gets the final report (the new target, redirected)
/// promptly, with only explicit wakeups and no periodic heartbeat to fall back on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn final_dns_report_reaches_core_promptly_after_a_port_move() {
    use picket_api::unifi_nat::{DnsState, Family};
    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": "[::]:0"}]);
    cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "redirect": true}]});
    let env = start(cfg.clone(), |t| {
        t.firewall.socket = h.path.clone();
        // Long periodic interval so only explicit `heartbeat_now` wakeups arrive during the test.
        t.session.heartbeat = Duration::from_secs(600);
        t.dns.watchdog_every = Duration::from_secs(60);
    })
    .await;
    let core = &env.core;
    let reported = |port: u16, state: DnsState, after: usize| {
        core.with(|s| {
            s.heartbeats.iter().skip(after).any(|hb| {
                hb.unifi_networks.iter().any(|n| {
                    n.families.iter().any(|f| {
                        f.family == Family::Ipv4
                            && f.target.is_some_and(|t| t.port() == port)
                            && f.dns == state
                    })
                })
            })
        })
    };
    let mut port = move_to_free_port(&env, &mut cfg).await;
    assert!(
        wait_until(T, || reported(port, DnsState::Missing, 0)).await,
        "the first target is reported"
    );
    let iface = core
        .with(|s| {
            s.heartbeats
                .iter()
                .rev()
                .find_map(|hb| hb.unifi_networks.iter().find_map(|n| n.interface.clone()))
        })
        .unwrap();
    set_helper_redirect(&h, &iface, port);
    assert!(
        wait_until(T, || reported(port, DnsState::Redirect, 0)).await,
        "the first redirect is reported"
    );
    for round in 0..4 {
        let before = core.with(|s| s.heartbeats.len());
        let sent = std::time::Instant::now();
        if round % 2 == 0 {
            // The helper redirects to the next port first: its coverage changes while the edge
            // binds and proves the listener there.
            let next = free_dualstack_port_excluding(&[port]);
            set_helper_redirect(&h, &iface, next);
            cfg["listeners"][0]["bind"] = json!(format!("[::]:{next}"));
            env.set_config(&cfg).await;
            port = next;
        } else {
            // The edge proves the new port first; the helper follows.
            port = move_to_free_port(&env, &mut cfg).await;
            set_helper_redirect(&h, &iface, port);
        }
        assert!(
            wait_until(T, || reported(port, DnsState::Redirect, before)).await,
            "round {round}: the final report reaches core; helper={:?}; last_hb={:?}",
            h.shared.snapshot().conditions,
            core.with(|s| s.heartbeats.last().map(|h| h.unifi_networks.clone())),
        );
        assert!(
            sent.elapsed() < Duration::from_secs(6),
            "round {round}: took {:?}",
            sent.elapsed()
        );
    }
    env.shutdown().await;
}

/// #1921: a heartbeat can catch a passing "waiting for the firewall policy", which hides every
/// target. Once the policy is applied another follows, though the status is again what it was
/// before. So does one after a reconnect, as the last session's may have been lost. There is no
/// periodic heartbeat to fall back on, and a status core was told wakes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_target_a_heartbeat_missed_is_reported_again_promptly() {
    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": "[::]:0"}]);
    cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "redirect": true}]});
    let env = start(cfg.clone(), |t| {
        t.firewall.socket = h.path.clone();
        t.session.heartbeat = Duration::from_secs(600);
        t.dns.watchdog_every = Duration::from_secs(60);
    })
    .await;
    let port = move_to_free_port(&env, &mut cfg).await;
    let (core, edge) = (&env.core, env.edge());
    let iface = || {
        core.with(|s| {
            s.heartbeats
                .iter()
                .rev()
                .find_map(|hb| hb.unifi_networks.iter().find_map(|n| n.interface.clone()))
        })
    };
    assert!(wait_until(T, || iface().is_some()).await);
    // A redirect proven to this port shows that the port's own policy was applied: no apply still
    // to come replaces the state set below.
    set_helper_redirect(&h, &iface().unwrap(), port);
    let last_has_target = || {
        core.with(|s| {
            s.heartbeats.last().is_some_and(|hb| {
                hb.unifi_networks.iter().flat_map(|n| &n.families).any(|f| {
                    f.dns == picket_api::unifi_nat::DnsState::Redirect
                        && f.target.is_some_and(|t| t.port() == port)
                })
            })
        })
    };
    let settled = || {
        last_has_target() && *edge.reported_networks.lock().unwrap() == picket_edge::network_dns::report(edge)
    };
    assert!(wait_until(T, settled).await, "the target is reported");

    let applied = edge.fw.state.load_full();
    let mut waiting = (*applied).clone();
    waiting.apply_error = Some("waiting for the firewall policy".into());
    edge.fw.state.store(Arc::new(waiting));
    edge.heartbeat_now.notify_one();
    assert!(
        wait_until(T, || !last_has_target()).await,
        "a heartbeat without the target"
    );
    edge.fw.state.store(applied);
    edge.dns.listeners.probe.notify_one();
    assert!(wait_until(T, settled).await, "the target is reported again");

    let sessions = core.with(|s| s.hellos.len());
    core.kick();
    // By time: the old session's last heartbeat may still arrive after the kick.
    assert!(
        wait_until(T, || core.with(|s| {
            let sent = s.heartbeats.last().map(|hb| hb.ts);
            s.hellos.len() > sessions && sent >= s.hellos.last().map(|h| h.ts)
        }))
        .await,
        "a heartbeat follows the reconnect"
    );
    assert!(last_has_target());
    env.shutdown().await;
}

/// The UniFi Network application stops (#1551): the NAT pass can't read the controller while the
/// helper still proves the gateway's IPv4 DNS redirect reaches the listener. That is no redirect
/// gap: no heartbeat reports a repair, and once the controller answers again the same rule reads
/// back verified, with nothing recreated and no incident kept. A rule deleted during a later outage
/// is a gap once the controller reads, dated from that outage's first unreadable pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_controller_is_no_redirect_gap_while_the_helper_proves_it() {
    use picket_api::unifi_nat::{DnsState, Family, NatIntent, NatRule, NatState, NetworkStatus, RuleState};
    use picket_edge::testkit::GENERATION;
    // As UniFi Network 10 gave them.
    const NETWORK: &str = "0000000000000000000000a1";
    const SITE: &str = "000000000000000000000051";
    use picket_unifi::testkit as fixture;

    /// The IPv4 target the helper proves the network's redirect reaches, in a heartbeat's report.
    fn proven_v4(nets: &[NetworkStatus]) -> Option<std::net::SocketAddr> {
        nets.iter()
            .filter(|n| n.network == NETWORK)
            .flat_map(|n| &n.families)
            .find(|f| f.family == Family::Ipv4 && f.dns == DnsState::Redirect)
            .and_then(|f| f.target)
    }

    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": "[::]:0"}]);
    cfg["unifi"] = json!({"networks": [{"network": NETWORK, "redirect": true}]});
    cfg["lan"] = json!({"profile": cfg["lan"], "network": NETWORK});
    let env = start(cfg.clone(), |t| {
        t.firewall.socket = h.path.clone();
        t.controller.tick = Duration::from_millis(50);
        t.controller.coalesce = Duration::from_millis(50);
        t.controller.min_gap = Duration::from_millis(300);
        t.controller.retry = Duration::from_millis(300);
    })
    .await;
    let port = move_to_free_port(&env, &mut cfg).await;
    let core = &env.core;
    let edge = Arc::clone(env.edge());

    // The helper proves the redirect to the listener at the network's gateway address.
    let mut iface = None;
    assert!(
        wait_until(T, || {
            iface = core.with(|s| {
                s.heartbeats.iter().rev().find_map(|hb| {
                    hb.unifi_networks
                        .iter()
                        .filter(|n| n.network == NETWORK)
                        .find_map(|n| n.interface.clone())
                })
            });
            iface.is_some()
        })
        .await,
        "the network's ingress is reported"
    );
    set_helper_redirect(&h, &iface.unwrap(), port);
    let mut target = None;
    assert!(
        wait_until(T, || {
            target = core.with(|s| {
                s.heartbeats
                    .iter()
                    .rev()
                    .find_map(|hb| proven_v4(&hb.unifi_networks))
                    .filter(|t| t.port() == port)
            });
            target.is_some()
        })
        .await,
        "the helper proves the IPv4 redirect: {:?}",
        core.with(|s| s.heartbeats.last().map(|hb| hb.unifi_networks.clone()))
    );
    let target = target.unwrap();

    // The edge's own controller, whose site has a NAT endpoint, under the generation of the
    // simulated LAN's assignment, with writes granted.
    let lan = json!({"_id": NETWORK, "name": "LAN", "purpose": "corporate", "enabled": true,
        "ip_subnet": picket_edge::testkit::SUBNETS[0]});
    let f = fixture::Server::start(
        vec![fixture::Site {
            id: SITE.into(),
            name: "default".into(),
            role: "admin".into(),
            networks: vec![lan],
            devices: vec![
                json!({"mac": "f0:00:00:00:00:01", "name": "Gateway", "model": "TEST-GW",
                "type": "udm", "adopted": true, "state": 1}),
            ],
            nat: Some(vec![]),
            ..Default::default()
        }],
        Duration::ZERO,
    )
    .await;
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    let secrets = core.seal_secrets(
        &core.edge_secrets_key().unwrap(),
        &[("unifi_key", "r1", fixture::KEY)],
    );
    let mut base = cfg.clone();
    // The same lease on the same assignment, beside a controller the edge can reach.
    let (assignment, bytes) = crate::support::lan_assignment(&mut base).unwrap();
    core.with(|s| s.by_id.insert(assignment, bytes));
    base["unifi"]["controller"] = json!({
        "generation": GENERATION,
        "url": f.url(),
        "api_key": "${secret:unifi_key}",
        "api_key_revision": "r1",
        "pin_sha256": f.leaf_sha256.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "refresh_s": 300,
    });
    base["secrets"] = json!({"id": secrets});
    base["controller_authority"] = json!({"generation": GENERATION});
    env.set_config(&base).await;
    assert!(
        wait_until(T, || core.with(|s| s.inventories.iter().any(|i| i.complete))).await,
        "a complete read reaches core: {:?}",
        core.with(|s| s.inventories.last().map(|i| i.error.clone()))
    );

    // Core asks for the redirect to the target the edge reported, and records its marker.
    let key = picket_api::unifi_nat::nat_key("e-01", NETWORK, Family::Ipv4);
    let intent = NatIntent {
        key: key.clone(),
        generation: GENERATION.into(),
        edge: "e-01".into(),
        network: NETWORK.into(),
        network_name: Some("LAN".into()),
        family: Family::Ipv4,
        target: Some(target),
    };
    let serve = |known: Vec<NatRule>| {
        let mut v = base.clone();
        v["controller_nat"] = json!([intent]);
        v["controller_nat_rules"] = json!(known);
        let m = core.set_config(&v);
        core.changed(&m);
    };
    let rule_in = |state: RuleState| {
        edge.state
            .get()
            .applied
            .controller_nat_rules
            .values()
            .find(|r| r.state == state)
            .cloned()
    };
    serve(vec![]);
    assert!(
        wait_until(T, || rule_in(RuleState::Creating).is_some()).await,
        "{:?}",
        edge.state.get().applied.controller_nat
    );
    serve(vec![rule_in(RuleState::Creating).unwrap()]);

    // Verified by the controller's read-back while the helper proves the kernel redirect.
    let mut rule_id = None;
    assert!(
        wait_until(T, || {
            rule_id = core.with(|s| {
                s.heartbeats.iter().rev().find_map(|hb| {
                    hb.applied
                        .controller_nat
                        .get(&key)
                        .filter(|r| {
                            r.state == NatState::Verified && proven_v4(&hb.unifi_networks) == Some(target)
                        })
                        .and_then(|r| r.rule_id.clone())
                })
            });
            rule_id.is_some()
        })
        .await,
        "{:?}",
        edge.state.get().applied.controller_nat.get(&key)
    );
    let rule_id = rule_id.unwrap();

    // The Network application stops: the NAT rule list can't be read.
    let nat_lists = || {
        f.with(|s| {
            s.requests
                .iter()
                .filter(|(m, p)| *m == http::Method::GET && p.ends_with("/nat"))
                .count()
        })
    };
    let before = core.with(|s| s.heartbeats.len());
    f.with(|s| s.fail.insert("/nat".into(), 502));
    edge.controller.hint();
    assert!(
        wait_until(T, || core.with(|s| s.heartbeats.iter().skip(before).any(|hb| {
            hb.applied
                .controller_nat
                .get(&key)
                .is_some_and(|r| r.state == NatState::Failed)
                && proven_v4(&hb.unifi_networks) == Some(target)
        })))
        .await,
        "a pass that can't read the controller, with the helper's proof: {:?}",
        edge.state.get().applied.controller_nat.get(&key)
    );
    // Its retries fail too.
    let failed = nat_lists();
    assert!(wait_until(T, || nat_lists() >= failed + 2).await);
    {
        let state = edge.state.get();
        assert!(
            state.unifi_nat_repairs.is_empty(),
            "{:?}",
            state.unifi_nat_repairs
        );
        assert!(
            state.applied.controller_nat[&key].repaired.is_none(),
            "{:?}",
            state.applied.controller_nat[&key]
        );
    }

    // The application is back: the same rule reads back verified.
    f.with(|s| s.fail.clear());
    let before = core.with(|s| s.heartbeats.len());
    edge.controller.hint();
    assert!(
        wait_until(T, || core.with(|s| s.heartbeats.iter().skip(before).any(|hb| {
            hb.applied.controller_nat.get(&key).is_some_and(|r| {
                r.state == NatState::Verified && r.rule_id.as_deref() == Some(rule_id.as_str())
            })
        })))
        .await,
        "{:?}",
        edge.state.get().applied.controller_nat.get(&key)
    );
    // No heartbeat ever reported a gap or its repair, and none is kept to report.
    let reported: Vec<_> = core.with(|s| {
        s.heartbeats
            .iter()
            .filter_map(|hb| hb.applied.controller_nat.get(&key)?.repaired.clone())
            .collect()
    });
    assert!(reported.is_empty(), "{reported:?}");
    let state = edge.state.get();
    assert!(
        state.unifi_nat_repairs.is_empty(),
        "{:?}",
        state.unifi_nat_repairs
    );
    assert!(state.applied.controller_nat[&key].repaired.is_none());
    // Nothing was recreated.
    let posts = f.with(|s| {
        s.requests
            .iter()
            .filter(|(m, p)| *m == http::Method::POST && p.ends_with("/nat"))
            .count()
    });
    assert_eq!(posts, 1);
    assert_eq!(f.with(|s| s.sites[0].nat.as_ref().map(Vec::len)), Some(1));

    // The update to UniFi Network 11, and the way back to 10: the application is away for a while, and then the
    // same rule has another id. Nobody lost the redirect (#2847).
    for update in [fixture::Site::to_network_11, fixture::Site::to_network_10] {
        f.with(|s| s.fail.insert("/nat".into(), 502));
        edge.controller.hint();
        let failed = nat_lists();
        assert!(wait_until(T, || nat_lists() >= failed + 2).await);
        f.with(|s| {
            update(&mut s.sites[0]);
            s.fail.clear();
        });
        let now = f.with(|s| {
            s.sites[0].nat.as_ref().unwrap()[0]["_id"]
                .as_str()
                .unwrap()
                .to_owned()
        });
        edge.controller.hint();
        let result = || edge.state.get().applied.controller_nat[&key].clone();
        let same = || result().state == NatState::Verified && result().rule_id.as_ref() == Some(&now);
        assert!(wait_until(T, same).await, "{:?}", result());
        serve(vec![rule_in(RuleState::Owned).unwrap()]);
        assert!(result().repaired.is_none(), "{:?}", result());
        assert!(edge.state.get().unifi_nat_repairs.is_empty());
    }
    let changes = f.with(|s| {
        s.requests
            .iter()
            .filter(|(m, p)| *m != http::Method::GET && p.contains("/nat"))
            .count()
    });
    assert_eq!(changes, 1, "the rule was made once and never touched");

    // The application stops again, and the rule is deleted meanwhile. Once the controller reads,
    // that is a gap, dated from the first pass that couldn't read it, and nothing claims the
    // gateway's DNS firewall covered that time.
    f.with(|s| s.fail.insert("/nat".into(), 502));
    edge.controller.hint();
    let failed = nat_lists();
    assert!(wait_until(T, || nat_lists() >= failed + 2).await);
    assert!(edge.state.get().applied.controller_nat[&key].repaired.is_none());
    f.with(|s| {
        s.sites[0].nat.as_mut().unwrap().clear();
        s.fail.clear();
    });
    edge.controller.hint();
    let gap = || {
        edge.state
            .get()
            .applied
            .controller_nat
            .get(&key)
            .and_then(|r| r.repaired.clone())
    };
    assert!(
        wait_until(T, || gap().is_some()).await,
        "{:?}",
        edge.state.get().applied.controller_nat.get(&key)
    );
    let gap = gap().unwrap();
    assert!(!gap.fully_verified && !gap.uninterrupted_protection, "{gap:?}");
    assert!(
        gap.unprotected_from
            .as_deref()
            .is_some_and(|from| from < gap.detected_at.as_str()),
        "{gap:?}"
    );
    env.shutdown().await;
}

/// Configured DNS listeners always have TCP port priority over the optional UniFi webhook,
/// including across restarts, wildcard overlaps (`[::]` / `0.0.0.0`), and runtime port moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn webhook_yields_tcp_port_to_dns_on_restart_and_runtime_moves() {
    let token = "w".repeat(40);
    let up = FakeUpstream::plain(ok_upstream()).await;

    // 1. Restart with wildcard `[::]:<p>` DNS overlapping `127.0.0.1:<p>` webhook -> DNS wins.
    let port_conflict = free_dualstack_port();
    let webhook_addr: std::net::SocketAddr = format!("127.0.0.1:{port_conflict}").parse().unwrap();
    let d = dirs();
    let core = MockCore::start().await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": format!("[::]:{port_conflict}")}]);
    let id = core.set_config(&cfg);
    write_edge_json(
        &d.config,
        Some(&core),
        json!({"unifi_webhook": {"listen": webhook_addr.to_string(), "token": token}}),
    );
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        tuning(&d),
        |_| {},
    )
    .await
    .unwrap();
    assert!(
        wait_until(T, || crate::support::live(&r.edge, &id)
            && r.edge.dns.listeners.all_bound()
            && r.edge
                .state
                .get()
                .configs
                .iter()
                .any(|c| c.hash == core.config_id()))
        .await
    );
    assert_dns_answers_udp_and_tcp(webhook_addr, "first.example").await;
    r.shutdown().await;

    // Restart from disk offline with the same overlapping webhook config: DNS must still win.
    let r2 = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        tuning(&d),
        |_| {},
    )
    .await
    .unwrap();
    assert!(wait_until(T, || r2.edge.dns.listeners.all_bound()).await);
    assert_dns_answers_udp_and_tcp(webhook_addr, "after-restart.example").await;
    r2.shutdown().await;

    // 2. Non-overlapping bind (`0.0.0.0:<p>` DNS vs `[::1]:<p>` webhook): both bind and work.
    let port_split = free_dualstack_port();
    let dns4_addr: std::net::SocketAddr = format!("127.0.0.1:{port_split}").parse().unwrap();
    let hook6_addr: std::net::SocketAddr = format!("[::1]:{port_split}").parse().unwrap();
    let d_split = dirs();
    let mut cfg_split = one_upstream(&up, "udp");
    cfg_split["listeners"] =
        json!([{"id": "lan-dns", "proto": "dns", "bind": format!("0.0.0.0:{port_split}")}]);
    let id_split = core.set_config(&cfg_split);
    write_edge_json(
        &d_split.config,
        Some(&core),
        json!({"unifi_webhook": {"listen": hook6_addr.to_string(), "token": token}}),
    );
    let r_split = service::start(
        Options {
            config: Some(d_split.config.clone()),
            data_dir: Some(d_split.data.clone()),
            runtime_dir: d_split.run.clone(),
        },
        tuning(&d_split),
        |_| {},
    )
    .await
    .unwrap();
    assert!(
        wait_until(T, || crate::support::live(&r_split.edge, &id_split)
            && r_split.edge.dns.listeners.all_bound())
        .await
    );
    assert_dns_answers_udp_and_tcp(dns4_addr, "split.example").await;
    let mut split_hook_up = false;
    for _ in 0..60 {
        if post_webhook_hint(hook6_addr, &token).await == Some(202) {
            split_hook_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        split_hook_up,
        "non-overlapping IPv6 loopback webhook must bind alongside 0.0.0.0 DNS"
    );
    r_split.shutdown().await;

    // 3. Runtime move onto webhook port makes webhook yield; moving away lets webhook resume.
    let port_a = free_dualstack_port();
    let port_b = free_dualstack_port_excluding(&[port_a]);
    let hook_b: std::net::SocketAddr = format!("127.0.0.1:{port_b}").parse().unwrap();
    let d_move = dirs();
    let mut cfg_move = one_upstream(&up, "udp");
    cfg_move["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": format!("[::]:{port_a}")}]);
    let id_a = core.set_config(&cfg_move);
    write_edge_json(
        &d_move.config,
        Some(&core),
        json!({"unifi_webhook": {"listen": hook_b.to_string(), "token": token}}),
    );
    let r_move = service::start(
        Options {
            config: Some(d_move.config.clone()),
            data_dir: Some(d_move.data.clone()),
            runtime_dir: d_move.run.clone(),
        },
        tuning(&d_move),
        |_| {},
    )
    .await
    .unwrap();
    assert!(
        wait_until(T, || crate::support::live(&r_move.edge, &id_a)
            && r_move.edge.dns.listeners.all_bound())
        .await
    );
    let mut hook_up = false;
    for _ in 0..40 {
        if post_webhook_hint(hook_b, &token).await == Some(202) {
            hook_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(hook_up, "webhook should serve while DNS is on port A");

    // Move DNS onto port B: webhook yields immediately and DNS takes port B.
    cfg_move["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": format!("[::]:{port_b}")}]);
    let id_b = core.set_config(&cfg_move);
    core.changed(&id_b);
    assert!(
        wait_until(T, || crate::support::live(&r_move.edge, &id_b)
            && r_move.edge.dns.listeners.all_bound()
            && r_move
                .edge
                .dns
                .listeners
                .local_addrs("lan-dns")
                .first()
                .map(|a| a.port())
                == Some(port_b))
        .await,
        "DNS must take port B from webhook"
    );
    assert_dns_answers_udp_and_tcp(hook_b, "took-from-hook.example").await;

    // Move DNS onto port C: port B closes and webhook re-binds port B.
    let port_c = free_dualstack_port_excluding(&[port_a, port_b]);
    cfg_move["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": format!("[::]:{port_c}")}]);
    let id_c = core.set_config(&cfg_move);
    core.changed(&id_c);
    assert!(
        wait_until(T, || crate::support::live(&r_move.edge, &id_c)
            && r_move
                .edge
                .dns
                .listeners
                .local_addrs("lan-dns")
                .first()
                .map(|a| a.port())
                == Some(port_c))
        .await
    );
    let mut hook_resumed = false;
    for _ in 0..60 {
        if post_webhook_hint(hook_b, &token).await == Some(202) {
            hook_resumed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(hook_resumed, "webhook must resume on port B after DNS moves away");
    r_move.shutdown().await;
}

/// If a replacement plain DNS port fails to bind, the previous listener stays open answering UDP
/// and TCP, watchdog pipeline coverage and self-test remain active on it, and reverting promotes
/// it back hitlessly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_replacement_bind_keeps_previous_listener_and_watchdog_working() {
    use picket_api::session::condition_kind::LISTENER_FAILED;
    use picket_edge::dns::listeners::ListenerState;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": "[::]:0"}]);
    let env = start(cfg.clone(), |t| {
        t.dns.watchdog_every = Duration::from_secs(60);
        t.dns.listener_stale = Duration::from_millis(200);
    })
    .await;
    let port_a = move_to_free_port(&env, &mut cfg).await;
    let target = |port: u16| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    assert_dns_answers_udp_and_tcp(target(port_a), "initial.example").await;

    // Occupy port B externally so replacement bind fails.
    let blocker = std::net::TcpListener::bind("[::]:0").unwrap();
    let port_b = blocker.local_addr().unwrap().port();
    cfg["listeners"][0]["bind"] = json!(format!("[::]:{port_b}"));
    env.set_config(&cfg).await;
    assert!(
        wait_until(T, || {
            env.edge()
                .dns
                .listeners
                .status()
                .iter()
                .any(|s| s.bind == format!("[::]:{port_b}") && s.state == ListenerState::Failed)
                && env.edge().conditions.is_set(LISTENER_FAILED, Some("lan-dns"))
        })
        .await
    );
    assert!(!env.edge().dns.listeners.all_bound());
    // Previous listener keeps serving UDP + TCP and stays watched by the watchdog.
    assert_dns_answers_udp_and_tcp(target(port_a), "fallback.example").await;
    assert!(env.edge().watchdog.in_pipeline_mode());
    assert_eq!(
        env.edge().dns.listeners.self_test_target().map(|(_, a)| a.port()),
        Some(port_a)
    );
    assert!(
        picket_edge::dns::pipeline::self_test(env.edge()).await.is_ok(),
        "watchdog self-test must pass against fallback listener"
    );

    // Reverting to port A promotes the live fallback back into `bound` hitlessly.
    cfg["listeners"][0]["bind"] = json!(format!("[::]:{port_a}"));
    env.set_config(&cfg).await;
    assert!(
        wait_until(T, || {
            env.edge().dns.listeners.all_bound()
                && !env.edge().conditions.is_set(LISTENER_FAILED, Some("lan-dns"))
                && env.edge().dns.listeners.retained_addrs().is_empty()
        })
        .await
    );
    assert_dns_answers_udp_and_tcp(target(port_a), "reverted.example").await;

    // Fail replacement bind again, verify watchdog detects a stalled fallback listener, then
    // verify freeing port B drops the fallback once port B binds.
    cfg["listeners"][0]["bind"] = json!(format!("[::]:{port_b}"));
    env.set_config(&cfg).await;
    assert!(wait_until(T, || !env.edge().dns.listeners.retained_addrs().is_empty()).await);
    assert!(env.edge().dns.listeners.stall_tasks_for_test("lan-dns").await > 0);
    assert!(
        wait_until(T, || {
            env.edge()
                .dns
                .listeners
                .stale_listener(Duration::from_millis(200))
                .is_some()
        })
        .await,
        "stalled fallback listener must be caught by watchdog liveness"
    );
    drop(blocker);
    assert!(
        wait_until(T, || {
            env.edge().dns.listeners.all_bound() && env.edge().dns.listeners.retained_addrs().is_empty()
        })
        .await
    );
    assert_dns_answers_udp_and_tcp(target(port_b), "bound-b.example").await;
    assert_port_closed(target(port_a)).await;
    env.shutdown().await;
}

/// Issue #1976: another program holds the new DNS port over UDP with `SO_REUSEADDR`, as mDNS
/// services hold 5353. The bind fails and says which port, the previous listener keeps serving
/// and feeding the watchdog, and no redirect target on the new port is reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_port_another_program_shares_fails_the_bind_and_keeps_the_previous_listener() {
    use picket_api::session::condition_kind::LISTENER_FAILED;
    use socket2::{Domain, Protocol, Socket, Type};

    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": "[::]:0"}]);
    cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "redirect": true}]});
    let env = start(cfg.clone(), |t| {
        t.firewall.socket = h.path.clone();
        t.dns.watchdog_every = Duration::from_secs(60);
    })
    .await;
    let old = env.dns().port();
    let listeners = &env.edge().dns.listeners;
    let proven_ports = || {
        listeners
            .proven_targets()
            .iter()
            .map(|t| t.port())
            .collect::<Vec<_>>()
    };
    assert!(wait_until(T, || proven_ports() == [old]).await);

    let other = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    other.set_reuse_address(true).unwrap();
    other
        .bind(&std::net::SocketAddr::from(([0, 0, 0, 0], 0)).into())
        .unwrap();
    let shared = other.local_addr().unwrap().as_socket().unwrap().port();
    cfg["listeners"][0]["bind"] = json!(format!("[::]:{shared}"));
    env.set_config(&cfg).await;
    let failure = || {
        env.edge()
            .conditions
            .snapshot()
            .into_iter()
            .find(|c| c.kind == LISTENER_FAILED && c.key.as_deref() == Some("lan-dns"))
    };
    assert!(wait_until(T, || failure().is_some()).await);
    let detail = format!("{:?}", failure().unwrap().detail);
    assert!(detail.contains(&format!("UDP [::]:{shared}")), "{detail}");

    let target = |port: u16| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    assert_dns_answers_udp_and_tcp(target(old), "still-served.example").await;
    assert_eq!(
        listeners.self_test_target(),
        Some((Arc::from("lan-dns"), target(old)))
    );
    assert_eq!(picket_edge::dns::pipeline::self_test(env.edge()).await, Ok(()));
    // The heartbeat that carries the failure names no redirect target on the port either.
    let told = || {
        env.core.with(|s| {
            s.heartbeats
                .iter()
                .rfind(|hb| hb.conditions.iter().any(|c| c.kind == LISTENER_FAILED))
                .map(|hb| {
                    hb.unifi_networks
                        .iter()
                        .flat_map(|n| &n.families)
                        .filter_map(|f| f.target)
                        .collect::<Vec<_>>()
                })
        })
    };
    assert!(wait_until(T, || told().is_some()).await);
    assert_eq!(told(), Some(vec![]), "the redirect must not move");
    drop(other);
    env.shutdown().await;
}

/// A previous plain DNS listener that serves a held redirect target and also stands in for a
/// replacement that fails to bind is never the one evicted at the retained-listener cap, and stays
/// open once the redirect target is no longer held: closing it would leave its port without DNS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_fallback_listener_survives_eviction_and_release_while_replacement_fails() {
    use picket_edge::dns::listeners::{ListenerState, MAX_RETAINED_LISTENERS};

    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    let port_a = free_dualstack_port();
    let mut side = free_dualstack_port_excluding(&[port_a]);
    let mut used = vec![port_a, side];
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": format!("[::]:{port_a}")},
        {"id": "side-dns", "proto": "dns", "bind": format!("[::]:{side}")},
    ]);
    cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "redirect": true}]});
    let env = start(cfg.clone(), |t| {
        t.firewall.socket = h.path.clone();
        t.session.heartbeat = Duration::from_secs(60);
        t.dns.watchdog_every = Duration::from_secs(60);
    })
    .await;
    let listeners = &env.edge().dns.listeners;
    let target = |port: u16| std::net::SocketAddr::from(([127, 255, 255, 254], port));
    let hold = |port: u16| listeners.add_held_targets(&std::collections::BTreeSet::from([target(port)]));
    let retained_ports = || {
        listeners
            .retained_addrs()
            .iter()
            .map(|a| a.port())
            .collect::<Vec<_>>()
    };
    let has_state = |bind: &str, state: ListenerState| {
        listeners
            .status()
            .iter()
            .any(|s| s.bind == bind && s.state == state)
    };
    let side_bind = format!("[::]:{side}");
    assert!(wait_until(T, || has_state(&side_bind, ListenerState::Bound)).await);

    // Port A holds a redirect target, and lan-dns's replacement on port B fails to bind.
    hold(port_a);
    let port_b = free_dualstack_port_excluding(&used);
    used.push(port_b);
    let bind_b = format!("[::]:{port_b}");
    let blocker = std::net::TcpListener::bind(bind_b.as_str()).unwrap();
    cfg["listeners"][0]["bind"] = json!(bind_b);
    env.set_config(&cfg).await;
    assert!(
        wait_until(T, || has_state(&bind_b, ListenerState::Failed)
            && retained_ports() == [port_a])
        .await,
        "port A must stay open while port B fails: {:?} retained {:?}",
        listeners.status(),
        retained_ports()
    );

    // Move side-dns through held, unconfirmed ports until the retained listeners pass the cap.
    let first_side = side;
    for _ in 0..MAX_RETAINED_LISTENERS {
        hold(side);
        side = free_dualstack_port_excluding(&used);
        used.push(side);
        let bind = format!("[::]:{side}");
        cfg["listeners"][1]["bind"] = json!(bind);
        env.set_config(&cfg).await;
        assert!(
            wait_until(T, || has_state(&bind, ListenerState::Bound)).await,
            "side-dns binds {bind}: {:?}",
            listeners.status()
        );
    }
    let kept = retained_ports();
    assert_eq!(kept.len(), MAX_RETAINED_LISTENERS, "retained {kept:?}");
    assert!(
        kept.contains(&port_a),
        "the fallback must not be evicted: {kept:?}"
    );
    assert!(
        !kept.contains(&first_side),
        "the oldest unconfirmed port is evicted: {kept:?}"
    );
    assert_port_closed(target(first_side)).await;
    assert_dns_answers_udp_and_tcp(target(port_a), "fallback-at-cap.example").await;

    // No target is held any more: only the fallback stays, also across a later reconcile pass.
    listeners.clear_held_targets();
    listeners.release_unheld(env.edge()).await;
    assert!(
        wait_until(T, || retained_ports() == [port_a]).await,
        "retained {:?}",
        retained_ports()
    );
    let before = listeners.status();
    listeners.wake.notify_one();
    assert!(wait_until(T, || !Arc::ptr_eq(&before, &listeners.status())).await);
    assert_eq!(retained_ports(), [port_a]);
    assert_dns_answers_udp_and_tcp(target(port_a), "fallback-released.example").await;

    // Once port B binds, the fallback closes.
    drop(blocker);
    assert!(
        wait_until(T, || listeners.all_bound()
            && listeners.retained_addrs().is_empty())
        .await,
        "{:?} retained {:?}",
        listeners.status(),
        retained_ports()
    );
    assert_dns_answers_udp_and_tcp(target(port_b), "bound-b.example").await;
    assert_port_closed(target(port_a)).await;
    env.shutdown().await;
}

/// After a restart, the socket that stood in for a replacement that still fails to bind stays open
/// once the holds end, whichever held port sorts first. Port 1 (lower) is held only; port 2
/// (higher) was the listener's socket when its move to port 3 failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_keeps_the_socket_that_stood_in_for_the_failed_replacement() {
    use picket_edge::dns::listeners::ListenerState;

    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let d = dirs();
    let core = MockCore::start().await;
    let mut cfg = one_upstream(&up, "udp");
    let a = free_dualstack_port();
    let b = free_dualstack_port_excluding(&[a]);
    let (port_1, port_2) = (a.min(b), a.max(b));
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": format!("[::]:{port_1}")}]);
    cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "redirect": true}]});
    let id_1 = core.set_config(&cfg);
    write_edge_json(&d.config, Some(&core), json!({}));
    let make_tuning = || {
        let mut t = tuning(&d);
        t.firewall.socket = h.path.clone();
        t.session.heartbeat = Duration::from_secs(60);
        t.dns.watchdog_every = Duration::from_secs(60);
        t
    };
    let options = || Options {
        config: Some(d.config.clone()),
        data_dir: Some(d.data.clone()),
        runtime_dir: d.run.clone(),
    };
    let target = |port: u16| std::net::SocketAddr::from(([127, 255, 255, 254], port));
    let held = |edge: &Arc<picket_edge::edge::Edge>, port: u16| {
        edge.dns
            .listeners
            .add_held_targets(&std::collections::BTreeSet::from([target(port)]));
    };

    let r1 = service::start(options(), make_tuning(), |_| {}).await.unwrap();
    assert!(
        wait_until(T, || crate::support::live(&r1.edge, &id_1)
            && !r1.edge.dns.listeners.local_addrs("lan-dns").is_empty())
        .await
    );
    held(&r1.edge, port_1);
    cfg["listeners"][0]["bind"] = json!(format!("[::]:{port_2}"));
    let id_2 = core.set_config(&cfg);
    core.changed(&id_2);
    assert!(
        wait_until(T, || crate::support::live(&r1.edge, &id_2)
            && r1
                .edge
                .dns
                .listeners
                .local_addrs("lan-dns")
                .iter()
                .any(|l| l.port() == port_2))
        .await
    );
    held(&r1.edge, port_2);

    // The move to port 3 fails: port 2 stands in for it, and both ports stay held.
    let port_3 = free_dualstack_port_excluding(&[port_1, port_2]);
    let bind_3 = format!("[::]:{port_3}");
    let blocker = std::net::TcpListener::bind(bind_3.as_str()).unwrap();
    cfg["listeners"][0]["bind"] = json!(bind_3);
    let id_3 = core.set_config(&cfg);
    let cfg_3_hash = core.config_id();
    core.changed(&id_3);
    let recorded = |edge: &Arc<picket_edge::edge::Edge>| {
        let st = edge.state.get();
        let mut ports: Vec<u16> = st.dns_retained.iter().map(|r| r.local.port()).collect();
        ports.sort_unstable();
        st.configs.first().map(|c| c.hash.as_str()) == Some(cfg_3_hash.as_str()) && ports == [port_1, port_2]
    };
    // Port 3's config and both retained ports reach state.json before the restart.
    assert!(
        wait_until(T, || crate::support::live(&r1.edge, &id_3) && recorded(&r1.edge)).await,
        "state.json must record the config for port 3 and retained ports 1 and 2: {:?}",
        r1.edge.state.get().dns_retained
    );
    r1.shutdown().await;

    // Restart with port 3 still taken: both come back as fallbacks.
    let r2 = service::start(options(), make_tuning(), |_| {}).await.unwrap();
    let listeners = &r2.edge.dns.listeners;
    let retained_ports = || {
        let mut p: Vec<u16> = listeners.retained_addrs().iter().map(|a| a.port()).collect();
        p.sort_unstable();
        p
    };
    assert!(
        wait_until(T, || {
            listeners
                .status()
                .iter()
                .any(|s| s.bind == bind_3 && s.state == ListenerState::Failed)
                && retained_ports() == [port_1, port_2]
        })
        .await,
        "restart must restore ports 1 and 2 while port 3 fails: {:?} retained {:?}",
        listeners.status(),
        retained_ports()
    );
    listeners.clear_held_targets();
    listeners.release_unheld(&r2.edge).await;
    let before = listeners.status();
    listeners.wake.notify_one();
    assert!(wait_until(T, || !Arc::ptr_eq(&before, &listeners.status())).await);
    assert!(
        retained_ports().contains(&port_2),
        "the socket that stood in stays: retained {:?}",
        retained_ports()
    );
    assert_dns_answers_udp_and_tcp(target(port_2), "stood-in.example").await;

    drop(blocker);
    assert!(
        wait_until(T, || listeners.all_bound()
            && listeners.retained_addrs().is_empty())
        .await,
        "{:?} retained {:?}",
        listeners.status(),
        retained_ports()
    );
    r2.shutdown().await;
}

/// A previous plain DNS listener restored from `state.json` while its replacement still fails to
/// bind stays open as the fallback once its redirect target is no longer held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restored_retained_listener_stays_as_fallback_while_replacement_fails() {
    use picket_edge::dns::listeners::ListenerState;

    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let d = dirs();
    let core = MockCore::start().await;
    let mut cfg = one_upstream(&up, "udp");
    let port_a = free_dualstack_port();
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": format!("[::]:{port_a}")}]);
    cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "redirect": true}]});
    let id_a = core.set_config(&cfg);
    write_edge_json(&d.config, Some(&core), json!({}));
    let make_tuning = || {
        let mut t = tuning(&d);
        t.firewall.socket = h.path.clone();
        t.session.heartbeat = Duration::from_secs(60);
        t.dns.watchdog_every = Duration::from_secs(60);
        t
    };
    let options = || Options {
        config: Some(d.config.clone()),
        data_dir: Some(d.data.clone()),
        runtime_dir: d.run.clone(),
    };
    let target = |port: u16| std::net::SocketAddr::from(([127, 255, 255, 254], port));

    let r1 = service::start(options(), make_tuning(), |_| {}).await.unwrap();
    assert!(
        wait_until(T, || crate::support::live(&r1.edge, &id_a)
            && !r1.edge.dns.listeners.local_addrs("lan-dns").is_empty())
        .await
    );
    r1.edge
        .dns
        .listeners
        .add_held_targets(&std::collections::BTreeSet::from([target(port_a)]));

    // Move to port B: port A stays open for its held target and is recorded for a restart.
    let port_b = free_dualstack_port_excluding(&[port_a]);
    cfg["listeners"][0]["bind"] = json!(format!("[::]:{port_b}"));
    let id_b = core.set_config(&cfg);
    let cfg_b_hash = core.config_id();
    core.changed(&id_b);
    assert!(
        wait_until(T, || {
            crate::support::live(&r1.edge, &id_b)
                && r1.edge.state.get().configs.first().map(|c| c.hash.as_str()) == Some(cfg_b_hash.as_str())
                && r1
                    .edge
                    .state
                    .get()
                    .dns_retained
                    .iter()
                    .any(|r| r.local.port() == port_a)
        })
        .await,
        "state.json must record retained port A before restart"
    );
    r1.shutdown().await;

    // Restart with port B taken: port A comes back from state.json while port B fails.
    let bind_b = format!("[::]:{port_b}");
    let mut blocker = None;
    assert!(
        wait_until(T, || {
            blocker = std::net::TcpListener::bind(bind_b.as_str()).ok();
            blocker.is_some()
        })
        .await,
        "port B must be free after shutdown"
    );
    let r2 = service::start(options(), make_tuning(), |_| {}).await.unwrap();
    let listeners = &r2.edge.dns.listeners;
    assert!(
        wait_until(T, || {
            listeners
                .status()
                .iter()
                .any(|s| s.bind == bind_b && s.state == ListenerState::Failed)
                && listeners.retained_addrs().iter().any(|a| a.port() == port_a)
        })
        .await,
        "restart must restore port A while port B fails: {:?}",
        listeners.status()
    );
    assert_dns_answers_udp_and_tcp(target(port_a), "restored.example").await;

    // No target is held any more: port A stays as the fallback, also across a later reconcile pass.
    listeners.clear_held_targets();
    listeners.release_unheld(&r2.edge).await;
    let before = listeners.status();
    listeners.wake.notify_one();
    assert!(wait_until(T, || !Arc::ptr_eq(&before, &listeners.status())).await);
    assert!(
        listeners.retained_addrs().iter().any(|a| a.port() == port_a),
        "retained {:?}",
        listeners.retained_addrs()
    );
    assert_dns_answers_udp_and_tcp(target(port_a), "restored-fallback.example").await;

    // Once port B binds, the fallback closes.
    drop(blocker);
    assert!(
        wait_until(T, || listeners.all_bound()
            && listeners.retained_addrs().is_empty())
        .await,
        "{:?} retained {:?}",
        listeners.status(),
        listeners.retained_addrs()
    );
    assert_dns_answers_udp_and_tcp(target(port_b), "restored-bound-b.example").await;
    assert_port_closed(target(port_a)).await;
    r2.shutdown().await;
}

/// Rapid moves A -> B -> C before confirmation keep every reported target answering, and
/// exceeding the retained cap evicts only unconfirmed intermediate ports, never the confirmed
/// redirect port.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rapid_port_moves_keep_reported_targets_and_never_evict_confirmed_port() {
    use picket_edge::dns::listeners::MAX_RETAINED_LISTENERS;

    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = one_upstream(&up, "udp");
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": "[::]:0"}]);
    cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "redirect": true}]});
    let env = start(cfg.clone(), |t| {
        t.firewall.socket = h.path.clone();
        t.session.heartbeat = Duration::from_secs(60);
        t.dns.watchdog_every = Duration::from_secs(60);
    })
    .await;
    let target = |port: u16| std::net::SocketAddr::from(([127, 255, 255, 254], port));
    let core = &env.core;
    let wait_reported = |port| {
        let at = Some(target(port));
        wait_until(T, move || {
            core.with(|s| {
                s.heartbeats
                    .iter()
                    .flat_map(|hb| hb.unifi_networks.iter().flat_map(|n| &n.families))
                    .any(|f| f.target == at)
            })
        })
    };

    // Confirm redirect on port A.
    let port_a = move_to_free_port(&env, &mut cfg).await;
    assert!(wait_reported(port_a).await);
    let iface = core
        .with(|s| {
            s.heartbeats
                .iter()
                .rev()
                .find_map(|hb| hb.unifi_networks.iter().find_map(|n| n.interface.clone()))
        })
        .unwrap();
    set_helper_redirect(&h, &iface, port_a);
    assert!(
        wait_until(T, || {
            env.edge()
                .fw
                .state
                .load()
                .conditions
                .dns_coverage
                .iter()
                .any(|d| {
                    d.interface == iface
                        && d.coverage == "redirect"
                        && d.listener.map(|l| l.port) == Some(port_a)
                })
        })
        .await
    );

    // Move A -> B (reported to Core, unconfirmed), then B -> C before confirmation.
    let port_b = move_to_free_port(&env, &mut cfg).await;
    assert!(wait_reported(port_b).await);
    let port_c = move_to_free_port(&env, &mut cfg).await;
    assert!(wait_reported(port_c).await);

    // All three (A, B, C) must answer UDP and TCP.
    assert_dns_answers_udp_and_tcp(target(port_a), "a.example").await;
    assert_dns_answers_udp_and_tcp(target(port_b), "b.example").await;
    assert_dns_answers_udp_and_tcp(target(port_c), "c.example").await;

    // Push past MAX_RETAINED_LISTENERS without confirming any new port.
    let mut last_port = port_c;
    for _ in 0..(MAX_RETAINED_LISTENERS + 3) {
        last_port = move_to_free_port(&env, &mut cfg).await;
        assert!(wait_reported(last_port).await);
    }
    assert!(
        env.edge().dns.listeners.retained_addrs().len() <= MAX_RETAINED_LISTENERS,
        "retained listeners must stay bounded"
    );
    // Confirmed redirect port A must never be evicted.
    assert_dns_answers_udp_and_tcp(target(port_a), "a-still-protected.example").await;
    assert_dns_answers_udp_and_tcp(target(last_port), "latest.example").await;

    // Confirm the final port: A and all retained ports close promptly.
    set_helper_redirect(&h, &iface, last_port);
    assert!(
        wait_until(T, || env.edge().dns.listeners.retained_addrs().is_empty()).await,
        "all obsolete retained ports must close once final port confirms"
    );
    assert_port_closed(target(port_a)).await;
    assert_port_closed(target(port_b)).await;
    env.shutdown().await;
}

/// Restarting mid-handover restores the retained listener (serving UDP + TCP under configured
/// runtime limits), releases it once handover completes, and never leaves an obsolete retained
/// port open after restart or failed persistence when redirection ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_listener_survives_restart_enforces_limits_and_recovers_failed_persistence() {
    use std::os::unix::fs::PermissionsExt;

    struct RestorePerms(std::path::PathBuf, std::fs::Permissions);
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort test cleanup restoring directory permissions"
            )]
            let _ = std::fs::set_permissions(&self.0, self.1.clone());
        }
    }

    let h = crate::helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let d = dirs();
    let core = MockCore::start().await;
    let mut cfg = one_upstream(&up, "udp");
    let port_a = free_dualstack_port();
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": format!("[::]:{port_a}")}]);
    cfg["limits"] = json!({"client_qps": 1, "client_inflight": 64});
    cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "redirect": true}]});
    let id_a = core.set_config(&cfg);
    write_edge_json(&d.config, Some(&core), json!({}));

    let make_tuning = |max_conns: usize| {
        let mut t = tuning(&d);
        t.firewall.socket = h.path.clone();
        t.dns.watchdog_every = Duration::from_secs(60);
        t.dns.listener_limits.max_connections = max_conns;
        t
    };
    let r1 = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        make_tuning(64),
        |_| {},
    )
    .await
    .unwrap();
    let target = |port: u16| std::net::SocketAddr::from(([127, 255, 255, 254], port));
    assert!(
        wait_until(T, || crate::support::live(&r1.edge, &id_a)
            && core.with(|s| {
                s.heartbeats
                    .iter()
                    .flat_map(|hb| hb.unifi_networks.iter().flat_map(|n| &n.families))
                    .any(|f| f.target == Some(target(port_a)))
            }))
        .await,
        "initial DNS target not reported: live={}, bound={}, proven={}",
        crate::support::live(&r1.edge, &id_a),
        r1.edge.dns.listeners.all_bound(),
        r1.edge.dns.listeners.proven_targets().contains(&target(port_a))
    );
    let iface = core
        .with(|s| {
            s.heartbeats
                .iter()
                .rev()
                .find_map(|hb| hb.unifi_networks.iter().find_map(|n| n.interface.clone()))
        })
        .unwrap();
    set_helper_redirect(&h, &iface, port_a);
    assert!(
        wait_until(T, || {
            r1.edge.fw.state.load().conditions.dns_coverage.iter().any(|d| {
                d.interface == iface && d.coverage == "redirect" && d.listener.map(|l| l.port) == Some(port_a)
            })
        })
        .await
    );

    // Move to port B (new config saved to disk), but helper has NOT moved redirects yet.
    let port_b = free_dualstack_port_excluding(&[port_a]);
    cfg["listeners"] = json!([{"id": "lan-dns", "proto": "dns", "bind": format!("[::]:{port_b}")}]);
    let id_b = core.set_config(&cfg);
    let cfg_b_hash = core.config_id();
    core.changed(&id_b);
    assert!(
        wait_until(T, || {
            crate::support::live(&r1.edge, &id_b)
                && r1.edge.state.get().configs.first().map(|c| c.hash.as_str()) == Some(cfg_b_hash.as_str())
                && r1
                    .edge
                    .state
                    .get()
                    .dns_retained
                    .iter()
                    .any(|r| r.local.port() == port_a)
        })
        .await,
        "state.json must record retained port A before restart"
    );
    r1.shutdown().await;

    // 1. Restart mid-handover. Port A must be restored and enforce both limits.
    let r2 = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        make_tuning(2),
        |_| {},
    )
    .await
    .unwrap();
    assert!(
        wait_until(T, || {
            r2.edge.dns.listeners.all_bound()
                && r2
                    .edge
                    .dns
                    .listeners
                    .retained_addrs()
                    .iter()
                    .any(|a| a.port() == port_a)
        })
        .await,
        "restart mid-handover must restore retained port A"
    );
    // Startup can probe B again before the server releases the previous probe's TCP slot.
    // Keep new probes out and let their connections drain before using the two-slot listener.
    let shares = &r2.edge.dns.listeners.shares;
    {
        let _no_probes = hold_off_self_tests(&r2.edge).await;
        let gateway = picket_edge::dns::listeners::share::source_key(&r2.edge, target(port_b));
        assert!(wait_until(T, || shares.connections(&gateway) == 0).await);
        assert_dns_answers_udp_and_tcp(target(port_b), "restarted-b.example").await;
    }
    assert_dns_answers_udp_and_tcp(target(port_a), "restarted-a.example").await;

    // Verify restored retained listener enforces configured runtime `client_qps = 1`
    // (burst = max(5 * qps, MIN_BURST = 300)).
    let mut refused_rate = false;
    for i in 0..320 {
        let m = udp_q(target(port_a), &Q::new(&format!("rl-{}.example", i % 3), 1)).await;
        if m.rcode == 5 {
            refused_rate = true;
            break;
        }
    }
    assert!(refused_rate, "restored retained listener must enforce client_qps");

    // Verify restored retained listener enforces configured `max_connections = 2`.
    // Exchanging one query on each held stream guarantees the listener accepted and admitted it
    // before we open the third connection.
    let open_admitted_tcp = |name: &'static str| async move {
        let mut s = tokio::net::TcpStream::connect(target(port_a)).await.unwrap();
        stream_queries(&mut s, &[Q::new(name, 1).bytes()]).await.unwrap();
        s
    };
    // The earlier TCP answer on A can also precede the server releasing its slot.
    let client = loopback_source();
    assert!(wait_until(T, || shares.connections(&client) == 0).await);
    let held_1 = open_admitted_tcp("hold1.example").await;
    let held_2 = open_admitted_tcp("hold2.example").await;
    let third = tokio::net::TcpStream::connect(target(port_a)).await;
    let third_rejected = match third {
        Err(_) => true,
        Ok(mut s) => {
            use tokio::io::AsyncReadExt as _;
            let mut b = [0u8; 1];
            tokio::time::timeout(Duration::from_millis(500), s.read(&mut b))
                .await
                .is_ok_and(|r| matches!(r, Ok(0) | Err(_)))
        }
    };
    assert!(
        third_rejected,
        "restored retained listener must enforce max_connections"
    );
    drop((held_1, held_2));

    // 2. Make data dir read-only while redirection ends (failed persistence on release).
    let orig_perms = std::fs::metadata(&d.data).unwrap().permissions();
    let perm_guard = RestorePerms(d.data.clone(), orig_perms);
    std::fs::set_permissions(&d.data, std::fs::Permissions::from_mode(0o500)).unwrap();

    cfg["unifi"] = json!({"networks": []});
    let id_off = core.set_config(&cfg);
    core.changed(&id_off);
    assert!(
        wait_until(T, || {
            r2.edge.active().object_id.as_deref() == Some(id_off.as_str())
                && r2.edge.dns.listeners.retained_addrs().is_empty()
        })
        .await,
        "retained port A must close in memory even if state.json write fails; active_obj={:?} want={id_off} retained={:?}",
        r2.edge.active().object_id,
        r2.edge.dns.listeners.retained_addrs(),
    );
    assert_port_closed(target(port_a)).await;
    // Disk state.json still holds stale retained entries from before read-only failure.
    let stale_disk = picket_edge::state::StateStore::load(&d.data.join("state.json"))
        .unwrap()
        .get();
    assert!(
        !stale_disk.dns_retained.is_empty(),
        "disk state.json should still contain stale retained entries while unwritable"
    );

    // Keep disk stale across shutdown, restore permissions, and persist the redirect-off config
    // on disk (simulating a restart with stale dns_retained while active config has no redirects).
    r2.shutdown().await;
    drop(perm_guard);
    let r3 = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        make_tuning(64),
        |_| {},
    )
    .await
    .unwrap();
    assert!(
        wait_until(T, || {
            crate::support::live(&r3.edge, &id_off)
                && r3.edge.dns.listeners.retained_addrs().is_empty()
                && r3.edge.state.get().dns_held_targets.is_empty()
                && r3.edge.state.get().dns_retained.is_empty()
        })
        .await,
        "restart with stale retained entries must close/skip obsolete port and clear state.json"
    );
    assert_port_closed(target(port_a)).await;
    r3.shutdown().await;
}

/// Active trials record matching queries whatever the `query_log`, with overlapping trials, CNAME
/// aliases, answer IPs and HTTPS/SVCB targets/hints without changing ordinary blocking or logging
/// unrelated unlogged requests, and stop extra collection as soon as the trial ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_trials_record_matches_across_logging_modes_targets_and_stop() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| match (m.qname.as_str(), m.qtype) {
        ("unrelated.example", 1) | ("qhit.example", 1) | ("qhit-after-stop.example", 1) => {
            Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 60)]))
        }
        ("alias.example", 1) => Act::Answer(Ans::records(vec![
            cname("alias.example", "bad-cname.example", 60),
            a("bad-cname.example", "93.184.216.34", 60),
        ])),
        ("ip-hit.example", 1) => Act::Answer(Ans::records(vec![a("ip-hit.example", "198.51.100.7", 60)])),
        ("svc-hit.example", 65) => Act::Answer(Ans::records(vec![https(
            "svc-hit.example",
            1,
            "bad-svcb.example",
            &["203.0.113.9"],
            60,
        )])),
        ("upstream-broken.example", 1) => Act::Raw(vec![0, 1]),
        _ => Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 60)])),
    })
    .await;

    let make_bundles = || {
        vec![
            ("b", bundle("b", BundlePurpose::Block, &["||blocked.example^"])),
            (
                "t1",
                bundle(
                    "t1",
                    BundlePurpose::Block,
                    &[
                        "||qhit.example^",
                        "||qhit-after-stop.example^",
                        "||bad-cname.example^",
                        "||203.0.113.9^",
                    ],
                ),
            ),
            (
                "t2",
                bundle(
                    "t2",
                    BundlePurpose::Block,
                    &["||qhit.example^", "||198.51.100.7^", "||bad-svcb.example^"],
                ),
            ),
        ]
    };

    let mut cfg = one_upstream(&up, "udp");
    cfg["profiles"]["default"]["block"] = json!(["b"]);
    cfg["profiles"]["default"]["query_log"] = "blocked_and_problems".into();
    cfg["trials"] = json!({"default": ["t1", "t2"]});
    let env = start(cfg.clone(), |_| {}).await;
    set_bundles(env.edge(), make_bundles());
    let addr = env.dns();

    // 1. query_log = blocked_and_problems:
    //    - unrelated allowed query: answered, NOT logged.
    //    - ordinary blocked query: still blocked as usual, logged with trial_only=false (omitted).
    //    - overlapping trial match on qname: allowed, logged ONCE with trial_only=true and both trials.
    //    - CNAME alias match: allowed, logged with t1 stage=cname.
    //    - Answer IP match: allowed, logged with t2 stage=answer_ip.
    //    - HTTPS/SVCB target + IP hint match: allowed, logged ONCE with t1 stage=svcb_hint and
    //      t2 stage=svcb.
    let ans = udp_q(addr, &Q::new("unrelated.example", 1)).await;
    assert_eq!(ans.rcode, 0);
    let blk = udp_q(addr, &Q::new("blocked.example", 1)).await;
    assert_eq!(blk.answers.len(), 1);
    assert_eq!(blk.answers[0].3, [0, 0, 0, 0]);

    let qhit = udp_q(addr, &Q::new("qhit.example", 1)).await;
    assert_eq!(qhit.answers[0].3, [93, 184, 216, 34], "trial must never block");
    let alias = udp_q(addr, &Q::new("alias.example", 1)).await;
    assert_eq!(alias.rcode, 0);
    let ip_hit = udp_q(addr, &Q::new("ip-hit.example", 1)).await;
    assert_eq!(ip_hit.answers[0].3, [198, 51, 100, 7]);
    let svc_hit = udp_q(addr, &Q::new("svc-hit.example", 65)).await;
    assert_eq!(svc_hit.rcode, 0);

    // Wait for the last trial record to arrive so all earlier ones have shipped in order.
    let svc_rec = env.q_record("svc-hit.example").await;
    assert_eq!(svc_rec["decision"], "allow");
    assert_eq!(svc_rec["trial_only"], true);
    let svc_trials = svc_rec["trials"].as_array().unwrap();
    assert_eq!(svc_trials.len(), 2, "{svc_rec}");
    assert!(
        svc_trials
            .iter()
            .any(|t| t["bundle"] == "t1" && t["stage"] == "svcb_hint")
    );
    assert!(
        svc_trials
            .iter()
            .any(|t| t["bundle"] == "t2" && t["stage"] == "svcb")
    );

    let recs = env.q_records();
    assert!(
        !recs.iter().any(|r| r["qname"] == "unrelated.example"),
        "an unrelated allowed query stays unlogged: {recs:?}"
    );
    let blk_rec = env.q_record("blocked.example").await;
    assert_eq!(blk_rec["decision"], "block");
    assert!(blk_rec.get("trial_only").is_none_or(|v| v == false), "{blk_rec}");
    let qhit_recs: Vec<_> = recs.iter().filter(|r| r["qname"] == "qhit.example").collect();
    assert_eq!(
        qhit_recs.len(),
        1,
        "overlapping trials emit one record: {qhit_recs:?}"
    );
    assert_eq!(qhit_recs[0]["trial_only"], true);
    let qhit_bundles: Vec<&str> = qhit_recs[0]["trials"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["bundle"].as_str())
        .collect();
    assert_eq!(qhit_bundles, vec!["t1", "t2"]);

    let alias_rec = env.q_record("alias.example").await;
    assert_eq!(alias_rec["trial_only"], true);
    assert_eq!(alias_rec["trials"][0]["bundle"], "t1");
    assert_eq!(alias_rec["trials"][0]["stage"], "cname");

    let ip_rec = env.q_record("ip-hit.example").await;
    assert_eq!(ip_rec["trial_only"], true);
    assert_eq!(ip_rec["trials"][0]["bundle"], "t2");
    assert_eq!(ip_rec["trials"][0]["stage"], "answer_ip");

    // 2. Stop the trials: extra collection ends immediately, then verify via
    //    an ordinary logged sentinel query under query_log = all.
    cfg["trials"] = json!({});
    env.set_config(&cfg).await;
    set_bundles(env.edge(), make_bundles());

    udp_q(addr, &Q::new("qhit-after-stop.example", 1)).await;

    cfg["profiles"]["default"]["query_log"] = "all".into();
    env.set_config(&cfg).await;
    set_bundles(env.edge(), make_bundles());
    udp_q(addr, &Q::new("sentinel.example", 1)).await;
    let sentinel = env.q_record("sentinel.example").await;
    assert_eq!(sentinel["decision"], "allow");
    assert!(
        !env.q_records()
            .iter()
            .any(|r| r["qname"] == "qhit-after-stop.example"),
        "stopping a trial must stop extra collection immediately"
    );

    // 3. A `$dnsrewrite` CNAME whose target fails upstream must preserve the deciding bundle
    //    reason on the SERVFAIL query record.
    cfg["profiles"]["default"]["query_log"] = "all".into();
    cfg["profiles"]["default"]["block"] = json!(["rw-b"]);
    cfg["trials"] = json!({});
    env.set_config(&cfg).await;
    set_bundles(
        env.edge(),
        vec![(
            "rw-b",
            bundle(
                "rw-b",
                BundlePurpose::Block,
                &["||cname-fail.example^$dnsrewrite=NOERROR;CNAME;upstream-broken.example"],
            ),
        )],
    );

    let reply = udp_q(addr, &Q::new("cname-fail.example", 1)).await;
    assert_eq!(reply.rcode, 2);
    let rw_rec = env.q_record("cname-fail.example").await;
    assert_eq!(rw_rec["decision"], "servfail", "{rw_rec}");
    assert_eq!(
        rw_rec["reason"]["bundle"], "rw-b",
        "failed CNAME rewrite target must preserve the deciding bundle reason: {rw_rec}"
    );

    env.shutdown().await;
}
