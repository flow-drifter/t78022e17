//! DNSSEC validation and the upstream cross-check (core.md §8, §9, §10, §12; build-and-test.md §5
//! rows "DNSSEC" and "Upstream cross-check").
//!
//! Records go in through `POST /v1/logs` from a registered edge; the background analysis and
//! validation loops are paused, so each test runs them itself. Chains come from signed test zones
//! generated in the test (`common::zones`), trusted through the test root's key; the end-to-end
//! test fetches them over DoH from a local server whose certificate core's LAN CA signed.

use crate::common;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::bundles::{put_entity, ui};
use common::edge::FakeEdge;
use common::zones::{Key, World, Zone, ZoneResolver, name, now};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::rdata::{A, CNAME, SOA};
use hickory_proto::rr::{RData, Record, RecordType};
use jiff::Timestamp;
use picket_lookup::{DnsClientError, DnsServer, DnsServerClient};
use reqwest::Method;
use serde_json::{Value, json};

fn ts(t: Timestamp) -> String {
    picket_api::time::format_micros(&t)
}

const BOOT: &str = "b0";
const UPSTREAM: &str = r#"{"group": "cloudflare", "upstream": "cf-dot-1", "ms": 3, "cached": false, "stale": false, "ip": "1.1.1.1", "tls_host": "one.one.one.one", "operator": "cloudflare"}"#;

struct Setup {
    c: common::Core,
    edge: FakeEdge,
    world: Arc<World>,
    seq: Mutex<u64>,
}

impl Setup {
    async fn new(settings: Option<Value>) -> Setup {
        Self::with_time(settings, None).await
    }

    async fn with_time(settings: Option<Value>, time: Option<&picket_core::clock::ManualTime>) -> Setup {
        let mut patch = json!({"web": {"tls": "off"}});
        if let (Some(p), Some(extra)) = (
            patch.as_object_mut(),
            settings.as_ref().and_then(Value::as_object),
        ) {
            p.extend(extra.clone());
        }
        let opts = picket_core::run::StartOptions {
            release_dir: "/nonexistent/picket-core/edge".into(),
            time: time.cloned(),
            disk_space: common::test_disk,
            ..Default::default()
        };
        let c = common::start_core_with(Some(patch), opts).await;
        common::wait::park_analysis(&c).await;
        c.state.dnssec.set_paused(true);
        // Validation waits for a synchronised clock (README §2 Clocks).
        c.state.clock.pin(true);
        let world = World::standard();
        c.state.dnssec.set_trust_anchors(world.anchors());
        c.state.dnssec.set_resolver(Arc::new(ZoneResolver(world.clone())));
        let edge = FakeEdge::registered(&c, "e1").await;
        Setup {
            c,
            edge,
            world,
            seq: Mutex::new(1),
        }
    }

    fn next(&self) -> u64 {
        let mut g = self.seq.lock().unwrap();
        *g += 1;
        *g
    }

    /// An `answer` record and its id.
    fn answer(&self, wire: &[u8]) -> (Value, String) {
        common::edge::answer(BOOT, self.next(), &ts(Timestamp::now()), wire)
    }

    /// A `q` record.
    #[expect(
        clippy::too_many_arguments,
        reason = "a test record builder: one parameter per field the tests vary"
    )]
    fn q(
        &self,
        qname: &str,
        qtype: &str,
        rcode: &str,
        decision: &str,
        answer: Option<(&str, Timestamp)>,
        answers: &[&str],
        extra: Value,
    ) -> Value {
        let mut v = json!({"t": "q", "ts": ts(Timestamp::now() - jiff::SignedDuration::from_secs(1)), "boot": BOOT, "seq": self.next(),
            "listener": "lan-dns", "proto": "udp", "source_addr": "192.168.1.140", "device": "tablet", "profile": "default",
            "qname": qname, "qtype": qtype, "do": false, "rcode": rcode, "decision": decision,
            "answers": answers, "targets": [], "truncated": false, "cname": [], "lookups": [],
            "upstream": serde_json::from_str::<Value>(UPSTREAM).unwrap(), "fw": null, "us": {"total": 41, "filter": 6},
            "versions": {"config": "0000000000000000", "bundles": {}}});
        if let Some((id, at)) = answer {
            v["answer_id"] = json!(id);
            v["received_at"] = json!(ts(at));
            v["age_s"] = json!(0);
        }
        if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
            o.extend(e.clone());
        }
        v
    }

    /// A logged answer from the world and the `q` record that used it, received at `at`.
    fn logged(&self, qname: &str, qtype: &str, wire: Vec<u8>, at: Timestamp) -> Vec<Value> {
        let m = Message::from_vec(&wire).unwrap();
        let rcode = picket_wire::types::rcode_mnemonic(u16::from(m.metadata.response_code))
            .unwrap()
            .to_string();
        let addrs: Vec<String> = m
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(a.0.to_string()),
                _ => None,
            })
            .collect();
        let addrs: Vec<&str> = addrs.iter().map(String::as_str).collect();
        let (a, id) = self.answer(&wire);
        vec![
            a,
            self.q(qname, qtype, &rcode, "allow", Some((&id, at)), &addrs, json!({})),
        ]
    }

    /// Posts a batch. It holds each answer its records name, as the edge's batches do: core keeps
    /// an answer per hour of the log, so one from an earlier batch is missing in the next hour.
    async fn post(&self, lines: Vec<Value>) {
        for id in lines.iter().filter_map(|l| l.get("answer_id")) {
            assert!(
                lines.iter().any(|l| l["t"] == "answer" && l["id"] == *id),
                "the batch leaves out the answer {id}"
            );
        }
        let r = self.edge.post_logs(&lines).await;
        let st = r.status();
        assert_eq!(st, 200, "{}", r.text().await.unwrap());
    }

    async fn run(&self) {
        picket_core::logs::analysis::drain(&self.c.state).await.unwrap();
        picket_core::dnssec::drain(&self.c.state).await.unwrap();
    }

    async fn sql<T: rusqlite::types::FromSql + Send + 'static>(&self, sql: &str) -> T {
        let sql = sql.to_string();
        self.c
            .state
            .db
            .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&sql, [], |r| r.get::<_, T>(0))?))
            .await
            .unwrap()
    }

    /// The results for a name: (outcome, detail).
    async fn results(&self, qname: &str) -> Vec<(String, Value)> {
        let q = qname.to_string();
        self.c
            .state
            .db
            .read(move |db| {
                let mut st =
                    db.prepare("SELECT outcome, detail FROM dnssec_results WHERE qname = ?1 ORDER BY id")?;
                let rows = st.query_map([q], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        serde_json::from_str::<Value>(&r.get::<_, String>(1)?).unwrap_or(Value::Null),
                    ))
                })?;
                Ok::<_, anyhow::Error>(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
            .unwrap()
    }

    /// The outcome and detail of a logged answer's result.
    async fn result_of(&self, answer_id: &str) -> (String, String) {
        let id = answer_id.to_string();
        self.c
            .state
            .db
            .read(move |db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT outcome, detail FROM dnssec_results WHERE answer_id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap()
    }

    async fn outcome(&self, qname: &str) -> String {
        let r = self.results(qname).await;
        assert_eq!(r.len(), 1, "{qname}: {r:?}");
        r[0].0.clone()
    }

    /// The sum of a core series' increments whose labels hold every pair.
    async fn metric(&self, name: &str, labels: &[(&str, &str)]) -> f64 {
        let n = name.to_string();
        let want: Vec<(String, String)> = labels
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        self.c
            .state
            .metrics_db
            .read(move |db| {
                let mut st = db.prepare(
                    "SELECT s.labels_json, coalesce(sum(p.value), 0) FROM series s JOIN points p ON p.series_id = s.id
                     WHERE s.name = ?1 GROUP BY s.id",
                )?;
                let rows = st.query_map([n], |r| Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?)))?;
                let mut total = 0.0;
                for r in rows {
                    let (lj, v) = r?;
                    let l: BTreeMap<String, String> = serde_json::from_str(&lj).unwrap_or_default();
                    if want.iter().all(|(k, v)| l.get(k) == Some(v)) {
                        total += v;
                    }
                }
                Ok::<_, anyhow::Error>(total)
            })
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logged_answers_are_validated_as_the_edge_got_them() {
    let s = Setup::new(None).await;
    let w = s.world.clone();
    let at = Timestamp::now() - jiff::SignedDuration::from_mins(5);
    let mut lines = Vec::new();
    lines.extend(s.logged("www.test", "A", w.answer(&name("www.test."), RecordType::A), at));
    lines.extend(s.logged(
        "www.unsigned.test",
        "A",
        w.answer(&name("www.unsigned.test."), RecordType::A),
        at,
    ));
    lines.extend(s.logged("mail.test", "A", w.forged(&name("mail.test.")), at));
    lines.extend(s.logged(
        "www.expired.test",
        "A",
        w.answer(&name("www.expired.test."), RecordType::A),
        at,
    ));
    lines.extend(s.logged(
        "www.nokey.test",
        "A",
        w.answer(&name("www.nokey.test."), RecordType::A),
        at,
    ));
    // Denial: a signed NXDOMAIN and NODATA validate after scrubbing; a bogus NODATA doesn't.
    lines.extend(s.logged("nope.test", "A", w.answer(&name("nope.test."), RecordType::A), at));
    lines.extend(s.logged(
        "www.test",
        "AAAA",
        w.answer(&name("www.test."), RecordType::AAAA),
        at,
    ));
    lines.extend(s.logged(
        "www.test",
        "MX",
        w.bogus_nodata(&name("www.test."), RecordType::MX),
        at,
    ));
    let mut events = s.c.state.events.subscribe();
    s.post(lines).await;
    s.run().await;
    // C9 (api.md §7): stored results reach the UI as coalesced `dnssec` events, by outcome.
    let mut outcomes: std::collections::BTreeMap<String, u64> = Default::default();
    tokio::time::timeout(Duration::from_secs(60), async {
        while outcomes.values().sum::<u64>() < 8 {
            match events.recv().await {
                Ok(ev) if ev.kind == "dnssec" => {
                    for (k, v) in ev.data["outcomes"].as_object().unwrap() {
                        *outcomes.entry(k.clone()).or_insert(0) += v.as_u64().unwrap();
                    }
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(e) => panic!("{e}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("dnssec events: {outcomes:?}"));
    assert_eq!(outcomes.get("secure"), Some(&3), "{outcomes:?}");
    assert_eq!(outcomes.get("bogus"), Some(&4), "{outcomes:?}");

    let www = s.results("www.test").await;
    assert_eq!(www.len(), 3, "A, AAAA and MX: {www:?}");
    assert_eq!(www[0].0, "secure", "a logged signed answer: {www:?}");
    assert_eq!(s.outcome("www.unsigned.test").await, "insecure");
    assert_eq!(
        w.asked("www.unsigned.test.", "A"),
        0,
        "an unsigned-zone answer is validated itself, with no fallback query"
    );
    assert_eq!(s.metric("dnssec_fallback", &[]).await, 0.0);
    let stripped = s.results("mail.test").await;
    assert_eq!(
        stripped[0].0, "bogus",
        "a signed zone's changed answer without signatures: {stripped:?}"
    );
    assert_eq!(stripped[0].1["ede"], json!(10), "{stripped:?}");
    let expired = s.results("www.expired.test").await;
    assert_eq!(expired[0].0, "bogus");
    assert_eq!(expired[0].1["ede"], json!(7), "Signature Expired: {expired:?}");
    assert_eq!(expired[0].1["zone"], json!("expired.test"), "{expired:?}");
    let nokey = s.results("www.nokey.test").await;
    assert_eq!(nokey[0].0, "bogus");
    assert_eq!(nokey[0].1["ede"], json!(9), "DNSKEY Missing: {nokey:?}");
    let nx = s.results("nope.test").await;
    assert_eq!(nx[0].0, "secure", "a signed NXDOMAIN: {nx:?}");
    assert_eq!(www[1].0, "secure", "a signed NODATA: {www:?}");
    assert_eq!(www[2].0, "bogus", "a bogus denial: {www:?}");

    // dnssec_bogus: one per broken zone, with the code, hickory's proof error, the validator
    // group, the names, edges and clients, and the validator's DNSKEY and DS answers.
    let (st, alerts) = common::bundles::get(&s.c, "/alerts?kind=dnssec_bogus").await;
    assert_eq!(st, 200);
    let items = alerts["items"].as_array().unwrap();
    let a = items
        .iter()
        .find(|a| a["dedupe_key"] == json!("dnssec_bogus:expired.test"))
        .unwrap_or_else(|| panic!("{alerts}"));
    assert_eq!(a["type"], json!("security"));
    assert_eq!(a["details"]["ede"], json!(7));
    assert_eq!(a["details"]["validator_group"], json!("cloudflare"));
    assert!(
        a["details"]["proof"].as_str().is_some_and(|p| !p.is_empty()),
        "{a}"
    );
    let names = a["details"]["names"].as_array().unwrap();
    assert_eq!(names[0]["name"], json!("www.expired.test"));
    assert_eq!(names[0]["edges"], json!([s.edge.id]));
    assert_eq!(names[0]["clients"], json!(["tablet"]));
    assert_eq!(names[0]["groups"], json!(["cloudflare"]));
    let id = a["id"].as_i64().unwrap();
    let validator: i64 = s
        .sql(&format!(
            "SELECT count(*) FROM alert_evidence_answers WHERE alert_id = {id} AND source = 'validator'"
        ))
        .await;
    assert!(
        validator >= 1,
        "the validator's DNSKEY and DS answers are evidence"
    );
    // Evidence copies of the records under the zone.
    assert!(
        common::edge::eventually(|| async {
            s.sql::<i64>(&format!(
                "SELECT count(*) FROM alert_evidence WHERE alert_id = {id}"
            ))
            .await
                >= 1
        })
        .await
    );
    // Metrics: results by outcome and coverage, one per answer.
    assert_eq!(s.metric("dnssec_results", &[("outcome", "secure")]).await, 3.0);
    assert_eq!(s.metric("dnssec_results", &[("outcome", "bogus")]).await, 4.0);
    assert_eq!(s.metric("dnssec_answers", &[]).await, 8.0);
    assert_eq!(s.metric("dnssec_coverage", &[("class", "secure")]).await, 3.0);
    assert_eq!(s.metric("dnssec_coverage", &[("class", "bogus")]).await, 4.0);
    assert_eq!(s.metric("dnssec_coverage", &[("class", "insecure")]).await, 1.0);
    // The UI's routes.
    let (st, r) = common::bundles::get(&s.c, "/dnssec/results?outcome=bogus").await;
    assert_eq!(st, 200);
    assert_eq!(r["items"].as_array().unwrap().len(), 4, "{r}");
    assert!(
        r["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["zone"] == json!("expired.test")
                && i["ede"] == json!(7)
                && i["group"] == json!("cloudflare"))
    );
    let (st, q) = common::bundles::get(&s.c, "/dnssec/queue").await;
    assert_eq!(st, 200);
    assert_eq!(q["depth"], json!(0), "{q}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn validation_is_as_of_the_receive_time() {
    let s = Setup::new(None).await;
    let w = s.world.clone();
    // past.test's signatures expired an hour ago: valid when received two hours ago.
    let wire = w.answer(&name("www.past.test."), RecordType::A);
    let (a, id) = s.answer(&wire);
    let early = Timestamp::now() - jiff::SignedDuration::from_hours(2);
    let late = Timestamp::now() - jiff::SignedDuration::from_mins(10);
    let earlier = Timestamp::now() - jiff::SignedDuration::from_mins(170);
    s.post(vec![
        a.clone(),
        s.q(
            "www.past.test",
            "A",
            "NOERROR",
            "allow",
            Some((&id, early)),
            &["192.0.2.6"],
            json!({}),
        ),
        s.q(
            "www.past.test",
            "A",
            "NOERROR",
            "allow",
            Some((&id, late)),
            &["192.0.2.6"],
            json!({}),
        ),
    ])
    .await;
    s.run().await;
    let r = s.results("www.past.test").await;
    assert_eq!(r.len(), 2, "one verdict per (id, received_at): {r:?}");
    let outcomes: Vec<&str> = r.iter().map(|x| x.0.as_str()).collect();
    assert!(
        outcomes.contains(&"secure") && outcomes.contains(&"bogus"),
        "{r:?}"
    );
    // Another receive time in the same validity cell reuses the crypto work.
    let asked = w.total_asked();
    s.post(vec![
        a,
        s.q(
            "www.past.test",
            "A",
            "NOERROR",
            "allow",
            Some((&id, earlier)),
            &["192.0.2.6"],
            json!({}),
        ),
    ])
    .await;
    s.run().await;
    let r = s.results("www.past.test").await;
    assert_eq!(r.len(), 3);
    assert_eq!(r[2].0, "secure");
    assert_eq!(r[2].1["reused"], json!(true), "{r:?}");
    assert_eq!(w.total_asked(), asked, "no request for a reused verdict");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_core_does_not_hold_take_the_fallback_query() {
    let s = Setup::new(None).await;
    let w = s.world.clone();
    // Over 4 KiB: no answer_id, truncated. Then a record whose answer the batch lacks
    // (answer_missing), for the same name: one fallback query per dedupe window.
    post_from(
        &s.edge,
        vec![
            s.q(
                "www.test",
                "A",
                "NOERROR",
                "allow",
                None,
                &["192.0.2.1"],
                json!({"truncated": true}),
            ),
            s.q(
                "www.test",
                "A",
                "NOERROR",
                "allow",
                Some(("0123456789abcdef", Timestamp::now())),
                &["192.0.2.1"],
                json!({}),
            ),
        ],
    )
    .await;
    s.run().await;
    let r = s.results("www.test").await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].0, "secure");
    assert_eq!(r[0].1["kind"], json!("fallback"));
    assert_eq!(w.asked("www.test.", "A"), 1, "one fallback query");
    assert_eq!(s.metric("dnssec_fallback", &[]).await, 1.0);
    // A logged answer the client got that differs from a Secure fallback answer counts as
    // fallback, not Secure, with the fallback's outcome alongside.
    assert_eq!(
        s.metric("dnssec_coverage", &[("class", "fallback"), ("outcome", "secure")])
            .await,
        2.0
    );
    assert_eq!(s.metric("dnssec_coverage", &[("class", "secure")]).await, 0.0);
    // A later record for the same name inside the window takes that query's result.
    s.post(vec![s.q(
        "www.test",
        "A",
        "NOERROR",
        "allow",
        None,
        &["192.0.2.1"],
        json!({"truncated": true}),
    )])
    .await;
    s.run().await;
    assert_eq!(w.asked("www.test.", "A"), 1);
    assert_eq!(
        s.metric("dnssec_coverage", &[("class", "fallback"), ("outcome", "secure")])
            .await,
        3.0
    );
}

/// A record's preview holds four addresses. An answer with more is checked itself all the same: the forged one
/// here, not a fresh one that core asks for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_longer_than_its_preview_is_checked_itself() {
    let s = Setup::new(None).await;
    let mut m = s.world.answer_message(&name("www.test."), RecordType::A);
    m.answers = (1..=5)
        .map(|i| Record::from_rdata(name("www.test."), 300, RData::A(A(Ipv4Addr::new(203, 0, 113, i)))))
        .collect();
    let mut lines = s.logged("www.test", "A", m.to_vec().unwrap(), s.c.state.clock.now());
    lines[1]["answers"] = json!(["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"]);
    lines[1]["truncated"] = json!(true);
    s.post(lines).await;
    s.run().await;
    let r = s.results("www.test").await;
    assert_eq!(r[0].0, "bogus", "{r:?}");
    assert_eq!(r[0].1["kind"], json!("answer"), "{r:?}");
    assert_eq!(s.metric("dnssec_fallback", &[]).await, 0.0);
    assert_eq!(s.metric("dnssec_coverage", &[("class", "bogus")]).await, 1.0);
}

/// Honest answers with more addresses than the preview holds raise no alert, however they come: their addresses in
/// another order, a short TTL left, from a wildcard (proved by NSEC or NSEC3), through an alias, from an unsigned
/// zone below a signed one with the proof of that or without, and signed by a key that its zone has replaced since
/// but still publishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honest_answers_longer_than_their_preview_raise_no_alert() {
    let s = Setup::new(None).await;
    let t = now();
    let many = |owner: &str| -> Vec<Record> {
        (1..=8)
            .map(|i| Record::from_rdata(name(owner), 300, RData::A(A(Ipv4Addr::new(192, 0, 2, i)))))
            .collect()
    };
    let (old, new) = (Key::generate(), Key::generate());
    let rolled = |key: &Arc<Key>| Zone {
        apex: name("rolled.test."),
        key: Some(key.clone()),
        published: Some(vec![new.clone(), old.clone()]),
        ds_key: Some(new.clone()),
        window: (t - 86_400, t + 30 * 86_400),
        data_window: None,
        records: many("www.rolled.test."),
    };
    let mut w = Arc::into_inner(World::standard()).unwrap();
    for (apex, records) in [
        ("test.", [many("large.test."), many("*.large.test.")].concat()),
        ("unsigned.test.", many("large.unsigned.test.")),
    ] {
        let zone = w.zones.iter_mut().find(|z| z.apex == name(apex)).unwrap();
        zone.records.extend(records);
    }
    let alias = |owner: &str, to: &str| Record::from_rdata(name(owner), 300, RData::CNAME(CNAME(name(to))));
    let test = w.zones.iter_mut().find(|z| z.apex == name("test.")).unwrap();
    test.records.push(alias("to-large.test.", "x.large.test."));
    test.records.push(alias("to-large3.test.", "x.large.test."));
    test.records.push(alias("to-plain.test.", "large.unsigned.test."));
    w.zones.push(rolled(&new));
    let w = Arc::new(w);
    s.c.state.dnssec.set_trust_anchors(w.anchors());
    s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(w.clone())));
    let mut lines = vec![];
    let mut held = vec![];
    for (qname, want) in [
        ("large.test", "secure"),
        ("x.large.test", "secure"),
        ("to-large.test", "secure"),
        ("to-large3.test", "secure"),
        ("large.unsigned.test", "insecure"),
        ("to-plain.test", "insecure"),
        ("www.rolled.test", "secure"),
    ] {
        for (turn, ttl) in [(0, 300), (3, 299), (5, 1)] {
            let mut m = w.answer_message(&name(&format!("{qname}.")), RecordType::A);
            if qname == "www.rolled.test" {
                let records = many("www.rolled.test.");
                let sig = World::sign(&rolled(&old), &name("www.rolled.test."), &records).unwrap();
                m.answers = [records, vec![sig]].concat();
            }
            let first = m
                .answers
                .iter()
                .position(|r| r.record_type() == RecordType::A)
                .unwrap();
            let addresses = m
                .answers
                .iter()
                .filter(|r| r.record_type() == RecordType::A)
                .count();
            m.answers[first..first + addresses].rotate_left(turn);
            m.answers.iter_mut().for_each(|r| r.ttl = ttl);
            if qname == "to-large3.test" {
                m.authorities = w.nsec3_at(&name("test."), &name("x.large.test."), None);
            }
            if want == "insecure" && turn > 0 {
                // Some resolvers add the proof that the zone is unsigned.
                let mut proof = w
                    .answer_message(&name("unsigned.test."), RecordType::DS)
                    .authorities;
                proof.retain(|r| r.name != name("test."));
                assert!(!proof.is_empty());
                m.authorities = proof;
            }
            let mut l = s.logged(qname, "A", m.to_vec().unwrap(), s.c.state.clock.now());
            l[1]["truncated"] = json!(true);
            l[1]["answers"].as_array_mut().unwrap().truncate(4);
            held.push((qname, want, l[1]["answer_id"].as_str().unwrap().to_string()));
            lines.extend(l);
        }
    }
    s.post(lines).await;
    s.run().await;
    let left: Option<String> = s.sql("SELECT group_concat(qname) FROM dnssec_queue").await;
    assert_eq!(left, None, "not judged");
    for (qname, want, id) in held {
        let (outcome, detail) = s.result_of(&id).await;
        assert_eq!(outcome, want, "{qname}: {detail}");
        assert!(detail.contains("\"kind\":\"answer\""), "{qname}: {detail}");
    }
    let alerts: i64 = s
        .sql("SELECT count(*) FROM alerts WHERE kind = 'dnssec_bogus'")
        .await;
    assert_eq!(alerts, 0);
}

/// An alert names a zone that holds the failing record. What an unverified signature or SOA names is the
/// answer's own word: neither another domain's nor a whole public suffix is blamed on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bogus_answer_is_not_blamed_on_a_zone_it_names_itself() {
    use hickory_proto::dnssec::rdata::{DNSSECRData, RRSIG, SigInput};
    use hickory_proto::rr::SerialNumber;
    let s = Setup::new(None).await;
    let t = now();
    let mut w = Arc::into_inner(World::standard()).unwrap();
    w.zones.push(Zone {
        apex: name("com."),
        key: Some(Key::generate()),
        published: None,
        ds_key: None,
        window: (t - 86_400, t + 30 * 86_400),
        data_window: None,
        records: vec![],
    });
    let test = w.zones.iter_mut().find(|z| z.apex == name("test.")).unwrap();
    let alias = RData::CNAME(CNAME(name("com.")));
    test.records
        .push(Record::from_rdata(name("to-com.test."), 300, alias));
    let w = Arc::new(w);
    s.c.state.dnssec.set_trust_anchors(w.anchors());
    s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(w.clone())));
    let signed_by = |qname: &str, signer: &str| {
        let owner = name(qname);
        let mut m = w.answer_message(&name("www.test."), RecordType::A);
        m.queries = vec![Query::query(owner.clone(), RecordType::A)];
        let input = SigInput {
            type_covered: RecordType::A,
            algorithm: hickory_proto::dnssec::Algorithm::ED25519,
            num_labels: owner.num_labels(),
            original_ttl: 300,
            sig_expiration: SerialNumber::new(t + 86_400),
            sig_inception: SerialNumber::new(t - 86_400),
            key_tag: 1,
            signer_name: name(signer),
        };
        let sig = RRSIG::from_sig(input, vec![0; 64]);
        m.answers = vec![
            Record::from_rdata(owner.clone(), 300, RData::A(A(Ipv4Addr::new(203, 0, 113, 9)))),
            Record::from_rdata(owner, 300, RData::DNSSEC(DNSSECRData::RRSIG(sig))),
        ];
        m
    };
    let mut denied = w.answer_message(&name("www.test."), RecordType::MX);
    denied.answers.clear();
    denied.authorities.truncate(1);
    denied.authorities[0].name = name("other.test.");
    assert_eq!(denied.authorities[0].record_type(), RecordType::SOA);
    // A denial below evil.com with an SOA of com, as if signed by it.
    let mut above = signed_by("com.", "com.");
    above.queries = vec![Query::query(name("gone.evil.com."), RecordType::A)];
    above.metadata.response_code = ResponseCode::NXDomain;
    let soa = Record::from_rdata(name("com."), 300, denied.authorities[0].data.clone());
    let mut sig = above.answers.remove(1);
    if let RData::DNSSEC(DNSSECRData::RRSIG(g)) = &sig.data {
        let mut input = g.input().clone();
        input.type_covered = RecordType::SOA;
        sig.data = RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0; 64])));
    }
    above.answers.clear();
    above.authorities = vec![soa, sig];
    // An alias to com, as if signed by it.
    let mut to_com = signed_by("x.evil.com.", "com.");
    to_com.answers[0].data = RData::CNAME(CNAME(name("com.")));
    if let RData::DNSSEC(DNSSECRData::RRSIG(g)) = &to_com.answers[1].data {
        let mut input = g.input().clone();
        input.type_covered = RecordType::CNAME;
        to_com.answers[1].data = RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0; 64])));
    }
    to_com.authorities = w.answer_message(&name("com."), RecordType::A).authorities;
    // A true alias to com, whose denial has an SOA as if signed by com.
    let mut denied_com = w.answer_message(&name("to-com.test."), RecordType::A);
    assert_eq!(denied_com.answers.len(), 2, "{denied_com}");
    denied_com.authorities.clone_from(&above.authorities);
    for (qname, qtype, m, zone) in [
        (
            "www.other.test",
            "A",
            signed_by("www.other.test.", "expired.test."),
            None,
        ),
        ("www.evil.com", "A", signed_by("www.evil.com.", "com."), None),
        ("evil.com", "A", signed_by("evil.com.", "."), None),
        (
            "mail.other.test",
            "A",
            signed_by("mail.other.test.", "other.test."),
            Some("other.test"),
        ),
        ("www.test", "MX", denied, None),
        ("gone.evil.com", "A", above, None),
        ("x.evil.com", "A", to_com, None),
        ("to-com.test", "A", denied_com, None),
    ] {
        let (a, id) = s.answer(&m.to_vec().unwrap());
        let held = Some((id.as_str(), s.c.state.clock.now()));
        s.post(vec![
            a,
            s.q(qname, qtype, "NOERROR", "allow", held, &[], json!({})),
        ])
        .await;
        s.run().await;
        let (outcome, detail) = s.result_of(&id).await;
        let detail: Value = serde_json::from_str(&detail).unwrap();
        assert_eq!(outcome, "bogus", "{qname} {qtype}: {detail}");
        // Without a zone the alert is keyed on the name.
        assert_eq!(detail["zone"].as_str(), zone, "{qname} {qtype}: {detail}");
    }
    let named: String = s
        .sql("SELECT group_concat(dedupe_key, ' ') FROM (SELECT dedupe_key FROM alerts WHERE kind = 'dnssec_bogus' ORDER BY 1)")
        .await;
    for foreign in ["expired.test", ":com", ":."] {
        assert!(!named.split(' ').any(|k| k.ends_with(foreign)), "{named}");
    }
}

/// A top-level domain whose signatures over its delegations break is named itself, also below a suffix that is no
/// zone of its own (co.jp), and not each name below it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_broken_top_level_domain_is_one_alert() {
    use hickory_proto::dnssec::rdata::{DNSSECRData, RRSIG};
    let s = Setup::new(None).await;
    let t = now();
    let mut w = Arc::into_inner(World::standard()).unwrap();
    for zone in ["jp.", "one.jp.", "two.co.jp.", "three.co.jp."] {
        w.zones.push(Zone {
            apex: name(zone),
            key: Some(Key::generate()),
            published: None,
            ds_key: None,
            window: (t - 86_400, t + 30 * 86_400),
            data_window: None,
            records: vec![Record::from_rdata(
                name(&format!("www.{zone}")),
                300,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 70))),
            )],
        });
    }
    let w = Arc::new(w);
    s.c.state.dnssec.set_trust_anchors(w.anchors());
    let delegation = w.answer_message(&name("one.jp."), RecordType::DS).answers;
    let broken: Rewrite = Arc::new(move |n, t, m| {
        let signed_by_jp = ["one.jp.", "two.co.jp.", "three.co.jp."]
            .iter()
            .any(|z| *n == name(z));
        if t == RecordType::DS && signed_by_jp {
            m.metadata.response_code = ResponseCode::NoError;
            m.authorities.clear();
            m.answers.clone_from(&delegation);
            for r in &mut m.answers {
                r.name = n.clone();
                if let RData::DNSSEC(DNSSECRData::RRSIG(g)) = &r.data {
                    let mut input = g.input().clone();
                    input.num_labels = n.num_labels();
                    r.data = RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0; 64])));
                }
            }
        }
    });
    s.c.state
        .dnssec
        .set_resolver(Arc::new(Changed(ZoneResolver(w.clone()), broken)));
    let names = ["www.one.jp", "www.two.co.jp", "www.three.co.jp"];
    let lines = names.iter().flat_map(|n| {
        let wire = w.answer(&name(&format!("{n}.")), RecordType::A);
        s.logged(n, "A", wire, s.c.state.clock.now())
    });
    s.post(lines.collect()).await;
    s.run().await;
    let alerts: String = s
        .sql("SELECT group_concat(dedupe_key || '=' || count, ' ') FROM alerts WHERE kind = 'dnssec_bogus'")
        .await;
    assert_eq!(alerts, "dnssec_bogus:jp=3");
}

/// Broken zones below one domain keep alerts of their own, and share the domain's part of the kind. An alert
/// keeps a bounded number of the validator's answers, however they change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_domains_broken_zones_share_its_part_and_keep_few_answers() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let s = Setup::new(None).await;
    let r = ui(&s.c, Method::PUT, "/settings")
        .json(&json!({"dnssec": {"max_per_minute": 10_000}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let t = now();
    let mut w = Arc::into_inner(World::standard()).unwrap();
    for zone in ["z1.other.test.", "z2.other.test."] {
        w.zones.push(Zone {
            apex: name(zone),
            key: Some(Key::generate()),
            published: None,
            ds_key: None,
            window: (t - 86_400, t + 30 * 86_400),
            data_window: None,
            records: vec![],
        });
    }
    let w = Arc::new(w);
    s.c.state.dnssec.set_trust_anchors(w.anchors());
    // Every reply about the keys is a new one.
    let count = AtomicU32::new(0);
    let changing: Rewrite = Arc::new(move |_, t, m| {
        if matches!(t, RecordType::DNSKEY | RecordType::DS) {
            let id = count.fetch_add(1, Ordering::Relaxed).to_be_bytes();
            let text = Record::from_rdata(name("."), 0, RData::A(A(Ipv4Addr::from(id))));
            m.additionals.push(text);
            m.answers.iter_mut().for_each(|r| r.ttl = 0);
        }
    });
    s.c.state
        .dnssec
        .set_resolver(Arc::new(Changed(ZoneResolver(w.clone()), changing)));
    let forged = |qname: &str| {
        let mut m = w.answer_message(&name("www.test."), RecordType::A);
        m.queries = vec![Query::query(name(qname), RecordType::A)];
        let address = RData::A(A(Ipv4Addr::new(203, 0, 113, 9)));
        m.answers = w.answer_message(&name("www.test."), RecordType::A).answers;
        m.answers.retain(|r| r.record_type() == RecordType::RRSIG);
        for r in &mut m.answers {
            r.name = name(qname);
            if let RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(g)) = &r.data {
                let mut input = g.input().clone();
                input.signer_name = name(qname).base_name();
                input.num_labels = name(qname).num_labels();
                let sig = hickory_proto::dnssec::rdata::RRSIG::from_sig(input, g.sig().to_vec());
                r.data = RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(sig));
            }
        }
        m.answers.insert(0, Record::from_rdata(name(qname), 300, address));
        m
    };
    let mut names: Vec<String> = (0..14).map(|i| format!("n{i}.z1.other.test")).collect();
    names.push("n.z2.other.test".into());
    let lines = names.iter().flat_map(|n| {
        let wire = forged(&format!("{n}.")).to_vec().unwrap();
        s.logged(n, "A", wire, s.c.state.clock.now())
    });
    s.post(lines.collect()).await;
    s.run().await;
    let alerts: String = s
        .sql(
            "SELECT group_concat(dedupe_key || '=' || quota_group || '=' || count, ' ')
             FROM (SELECT * FROM alerts WHERE kind = 'dnssec_bogus' ORDER BY dedupe_key)",
        )
        .await;
    assert_eq!(
        alerts,
        "dnssec_bogus:z1.other.test=other.test=14 dnssec_bogus:z2.other.test=other.test=1"
    );
    let kept: i64 = s
        .sql(
            "SELECT count(*) FROM alert_evidence_answers e JOIN alerts a ON a.id = e.alert_id
             WHERE a.dedupe_key = 'dnssec_bogus:z1.other.test' AND source = 'validator'",
        )
        .await;
    assert_eq!(kept, 32);
}

/// An upstream's SERVFAIL isn't checked, also when the zone is broken: the client got no answer. The same
/// name in an answer it did get still raises the alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstreams_servfail_is_no_candidate() {
    let (s, f) = crosscheck_setup(true).await;
    s.post(
        [
            servfail(&s, "www.expired.test"),
            servfail(&s, "www.unsigned.test"),
        ]
        .concat(),
    )
    .await;
    run_all(&s).await;
    assert_eq!(s.world.total_asked(), 0);
    assert!(f.asked.lock().unwrap().is_empty());
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM dnssec_results").await, 0);
    assert_eq!(
        s.sql::<i64>("SELECT count(*) FROM alerts WHERE kind = 'dnssec_bogus'")
            .await,
        0
    );
    let unchecked = [("class", "upstream_servfail")];
    assert_eq!(s.metric("dnssec_coverage", &unchecked).await, 2.0);
    let wire = s.world.answer(&name("www.expired.test."), RecordType::A);
    s.post(s.logged("www.expired.test", "A", wire, s.c.state.clock.now()))
        .await;
    run_all(&s).await;
    assert_eq!(s.outcome("www.expired.test").await, "bogus");
    assert_eq!(
        s.sql::<i64>("SELECT count(*) FROM alerts WHERE kind = 'dnssec_bogus'")
            .await,
        1
    );
}

/// What an upstream that filters logs for `qname`: a reply without signatures, with `records` and an
/// Extended DNS Error `code`.
fn filtered(
    s: &Setup,
    (qname, qtype): (&str, RecordType),
    rcode: ResponseCode,
    records: &[RData],
    code: Option<u16>,
) -> Vec<Value> {
    let qn = name(&format!("{qname}."));
    let mut m = Message::new(0, MessageType::Response, OpCode::Query);
    m.add_query(Query::query(qn.clone(), qtype));
    m.metadata.response_code = rcode;
    m.answers.extend(
        records
            .iter()
            .map(|d| Record::from_rdata(qn.clone(), 60, d.clone())),
    );
    let mut edns = Edns::new();
    if let Some(code) = code {
        edns.options_mut()
            .insert(EdnsOption::Unknown(15, code.to_be_bytes().to_vec()));
    }
    m.edns = Some(edns);
    s.logged(
        qname,
        &qtype.to_string(),
        m.to_vec().unwrap(),
        s.c.state.clock.now(),
    )
}

/// An answer by which the upstream blocks a name has no signature, also in a signed zone: it isn't
/// checked, and raises no alert. Nor is a refusal, which gives the client no answer. A denial without a code may
/// be forged, so it still does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstreams_block_is_no_candidate() {
    use ResponseCode::{NXDomain, NoError, Refused};
    let s = Setup::new(None).await;
    put_entity(
        &s.c,
        "upstreams",
        "pages",
        json!({"id": "pages", "name": "Pages", "protocol": "dot", "ip": "192.0.2.53", "port": 853,
            "tls_host": "pages.example", "operator": "pages", "block_page_ips": ["203.0.113.5"]}),
    )
    .await;
    let page = [RData::A(A(Ipv4Addr::new(203, 0, 113, 5)))];
    let null = [RData::A(A(Ipv4Addr::UNSPECIFIED))];
    let a = |n| (n, RecordType::A);
    s.post(
        [
            filtered(&s, a("coded.test"), NoError, &null, Some(16)),
            filtered(&s, a("denied.test"), NXDomain, &[], Some(17)),
            filtered(&s, ("nodata.test", RecordType::HTTPS), NoError, &[], Some(15)),
            filtered(&s, a("null.test"), NoError, &null, None),
            filtered(&s, a("page.test"), NoError, &page, None),
            filtered(&s, ("www.test", RecordType::MX), Refused, &[], None),
        ]
        .concat(),
    )
    .await;
    run_twice(&s).await;
    let found: String = s
        .sql("SELECT coalesce(group_concat(qname || ' ' || qtype || ' ' || outcome, ', '), '') FROM dnssec_results")
        .await;
    assert_eq!(found, "");
    let refused = [("class", "upstream_refused")];
    assert_eq!(s.metric("dnssec_coverage", &refused).await, 1.0);
    let blocked = [("class", "upstream_blocked")];
    assert_eq!(s.metric("dnssec_coverage", &blocked).await, 5.0);
    // A signature that doesn't fit the address, and an address beside the null one, are checked too.
    let mut forged = s.world.answer_message(&name("www.test."), RecordType::A);
    for r in &mut forged.answers {
        if let RData::A(addr) = &mut r.data {
            *addr = A(Ipv4Addr::UNSPECIFIED);
        }
    }
    let two = [null[0].clone(), RData::A(A(Ipv4Addr::new(192, 0, 2, 66)))];
    s.post(
        [
            filtered(&s, a("gone.test"), NXDomain, &[], None),
            filtered(&s, a("two.test"), NoError, &two, None),
            s.logged("www.test", "A", forged.to_vec().unwrap(), s.c.state.clock.now()),
        ]
        .concat(),
    )
    .await;
    run_twice(&s).await;
    for n in ["gone.test", "two.test", "www.test"] {
        assert_eq!(s.outcome(n).await, "bogus", "{n}");
    }
    assert_eq!(s.metric("dnssec_coverage", &blocked).await, 5.0);
}

/// A denial by which the upstream says that it blocked the name isn't validated, but the cross-check still
/// asks another resolver about it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstreams_declared_block_is_cross_checked() {
    let (s, f) = crosscheck_setup(true).await;
    f.answers.lock().unwrap().insert(
        "blocked.unsigned.test".into(),
        (0, vec![Ipv4Addr::new(192, 0, 2, 77)], None, None),
    );
    s.post(filtered(
        &s,
        ("blocked.unsigned.test", RecordType::A),
        ResponseCode::NXDomain,
        &[],
        Some(17),
    ))
    .await;
    run_all(&s).await;
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM dnssec_results").await, 0);
    assert_eq!(*f.asked.lock().unwrap(), ["blocked.unsigned.test"]);
    let keys = "SELECT coalesce(group_concat(dedupe_key), '') FROM alerts";
    assert_eq!(
        s.sql::<String>(keys).await,
        "upstream_disagrees:negative:unsigned.test:cloudflare"
    );
}

/// A SERVFAIL of the edge's own (no upstream answered, or its firewall refused the answer) says nothing
/// about the name or the upstream: core asks nobody, in an outage above all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_edges_own_servfail_is_no_candidate() {
    let (s, f) = crosscheck_setup(true).await;
    let own = |extra: Value| s.q("www.unsigned.test", "A", "SERVFAIL", "servfail", None, &[], extra);
    s.post(vec![
        own(
            json!({"upstream": {"group": "cloudflare", "upstream": null, "ms": 0, "cached": false,
            "stale": false, "cause": "timeout"}}),
        ),
        own(json!({"fw": {"added": 0, "servfail": "ack_timeout"}})),
    ])
    .await;
    run_all(&s).await;
    assert_eq!(s.world.total_asked(), 0);
    assert!(f.asked.lock().unwrap().is_empty());
    assert_eq!(s.metric("dnssec_coverage", &[("class", "edge")]).await, 2.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn items_wait_while_no_edge_is_reachable() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::with_time(
        Some(json!({"alerts": {"delays": {"dnssec_unavailable": "1s"}}})),
        Some(&time),
    )
    .await;
    s.world
        .unreachable
        .store(true, std::sync::atomic::Ordering::Relaxed);
    s.post(s.logged(
        "www.test",
        "A",
        s.world.answer(&name("www.test."), RecordType::A),
        Timestamp::now(),
    ))
    .await;
    s.run().await;
    assert_eq!(
        picket_core::dnssec::queue_depth(&s.c.state).await.unwrap(),
        1,
        "nothing is dropped"
    );
    assert_eq!(
        s.sql::<i64>("SELECT attempts FROM dnssec_queue").await,
        0,
        "waiting uses no attempt"
    );
    assert!(s.results("www.test").await.is_empty());
    time.advance(Duration::from_secs(2));
    picket_core::dnssec::unavailable_check(&s.c.state).await.unwrap();
    let open = || async {
        s.sql::<i64>("SELECT count(*) FROM alerts WHERE kind = 'dnssec_unavailable' AND state = 'open'")
            .await
    };
    assert_eq!(open().await, 1, "candidates wait and none is validated");
    // The hint names the edge policies that block core's DoT/DoH and the setup guide.
    let hint = s
        .sql::<String>(
            "SELECT details_json ->> 'hint' FROM alerts WHERE kind = 'dnssec_unavailable' AND state = 'open'",
        )
        .await;
    for needle in [
        "PicketEdge:DNS-Ext:*",
        "PicketEdge:DNS-App:*",
        "docs/unifi-controller.md",
    ] {
        assert!(hint.contains(needle), "{needle} missing from {hint}");
    }
    // An edge comes back: the backlog drains.
    s.world
        .unreachable
        .store(false, std::sync::atomic::Ordering::Relaxed);
    s.c.state
        .db
        .write(|c| {
            Ok::<_, anyhow::Error>(c.execute(
                "UPDATE dnssec_queue SET next_at = '2000-01-01T00:00:00.000000Z'",
                [],
            )?)
        })
        .await
        .unwrap();
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    assert_eq!(s.outcome("www.test").await, "secure");
    picket_core::dnssec::unavailable_check(&s.c.state).await.unwrap();
    assert_eq!(open().await, 0, "resolved once the queue drains");
}

/// A plain upstream group `local` and the forward zone `home.arpa` for the default profile.
async fn forward_zone(s: &Setup) {
    put_entity(&s.c, "upstreams", "dnsmasq", json!({"id": "dnsmasq", "name": "dnsmasq", "protocol": "udp", "ip": "10.0.0.53", "port": 53, "operator": "lan"})).await;
    put_entity(
        &s.c,
        "upstream-groups",
        "local",
        json!({"id": "local", "name": "local", "upstreams": ["dnsmasq"]}),
    )
    .await;
    put_entity(
        &s.c,
        "forward-zones",
        "lan",
        json!({"id": "lan", "zone": "home.arpa", "group": "local"}),
    )
    .await;
    let (st, mut p) = common::bundles::get(&s.c, "/profiles/default").await;
    assert_eq!(st, 200, "{p}");
    p["forward_zones"] = json!(["lan"]);
    put_entity(&s.c, "profiles", "default", p).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coverage_adds_up_with_unchecked_dropped_and_queued_answers() {
    let s = Setup::new(None).await;
    // A plain upstream and a forward zone for the default profile.
    forward_zone(&s).await;
    s.c.state.dnssec.set_queue_cap(2);
    let w = s.world.clone();
    let mut lines = vec![
        // edge: the edge made the answer.
        s.q(
            "cached.example",
            "A",
            "NOERROR",
            "allow",
            None,
            &["192.0.2.9"],
            json!({"upstream": null}),
        ),
        // forward zone.
        s.q(
            "nas.home.arpa",
            "A",
            "NOERROR",
            "allow",
            None,
            &["10.0.0.9"],
            json!({"upstream": {"group": "local", "upstream": "dnsmasq"}}),
        ),
        // plain upstream.
        s.q(
            "other.example",
            "A",
            "NOERROR",
            "allow",
            None,
            &["10.0.0.8"],
            json!({"upstream": {"group": "local", "upstream": "dnsmasq"}}),
        ),
        // blocked: not an answer a client got.
        s.q(
            "ads.example",
            "A",
            "NOERROR",
            "block",
            None,
            &["0.0.0.0"],
            json!({}),
        ),
    ];
    lines.extend(s.logged(
        "www.test",
        "A",
        w.answer(&name("www.test."), RecordType::A),
        Timestamp::now(),
    ));
    lines.extend(s.logged(
        "mail.test",
        "A",
        w.answer(&name("mail.test."), RecordType::A),
        Timestamp::now(),
    ));
    // Over the cap of 2: dropped.
    lines.extend(s.logged(
        "www.unsigned.test",
        "A",
        w.answer(&name("www.unsigned.test."), RecordType::A),
        Timestamp::now(),
    ));
    s.post(lines).await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    assert_eq!(s.metric("dnssec_answers", &[]).await, 6.0);
    assert_eq!(s.metric("dnssec_coverage", &[("class", "edge")]).await, 1.0);
    assert_eq!(
        s.metric("dnssec_coverage", &[("class", "forward_zone")]).await,
        1.0
    );
    assert_eq!(
        s.metric("dnssec_coverage", &[("class", "plain_upstream")]).await,
        1.0
    );
    assert_eq!(s.metric("dnssec_coverage", &[("class", "dropped")]).await, 1.0);
    assert_eq!(s.metric("dnssec_dropped", &[("reason", "full")]).await, 1.0);
    assert_eq!(
        s.metric("queue_dropped", &[("queue", "dnssec"), ("reason", "full")])
            .await,
        1.0
    );
    // Still queued: dnssec_answers less the coverage total.
    let classified = s.metric("dnssec_coverage", &[]).await;
    let queued = picket_core::dnssec::queue_depth(&s.c.state).await.unwrap() as f64;
    assert_eq!(classified + queued, 6.0, "every answer is classified or queued");
    // Validation off: `off`.
    let r = ui(&s.c, Method::PUT, "/settings")
        .json(&json!({"dnssec": {"audit": { "enabled": false }}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    s.post(s.logged(
        "x.test",
        "A",
        w.answer(&name("x.test."), RecordType::A),
        Timestamp::now(),
    ))
    .await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    assert_eq!(s.metric("dnssec_coverage", &[("class", "off")]).await, 1.0);
    // Back on: the queued checks end, and the shares add up to every answer logged.
    let r = ui(&s.c, Method::PUT, "/settings")
        .json(&json!({"dnssec": {"audit": { "enabled": true }}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    assert_eq!(s.metric("dnssec_coverage", &[]).await, 7.0);
    assert_eq!(s.metric("dnssec_answers", &[]).await, 7.0);
}

/// A TCP port that takes connections and drops them at once (a member whose TLS handshake
/// fails), counting them.
async fn dead_member() -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = n.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(tcp);
        }
    });
    (addr, n)
}

/// #72: chain and fallback queries go from core to `dnssec.group`'s members over DoH, with DO=1
/// and CD=1; no edge, listener or LAN CA is involved (the members' certificates verify against
/// their trust store). With no member reachable the item waits, using no attempt, and nothing
/// else is connected to; a member that failed is passed over for 30 s and the next one answers;
/// the alert names the group, the member that answered and its route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chain_queries_go_from_core_to_the_groups_members() {
    let s = Setup::new(None).await;
    let state = &s.c.state;
    // The production resolver and client.
    state
        .dnssec
        .set_resolver(Arc::new(picket_core::dnssec::resolver::GroupResolver::new(
            Arc::downgrade(state),
        )));
    state
        .dnssec
        .group
        .set_client(Arc::new(picket_core::lookups::clients::CoreDns::new(
            &Default::default(),
        )));
    // A resolver run by the operator: its certificate comes from a private CA in a trust store.
    let ca = picket_core::lanca::LanCa::generate(&["home.arpa".to_string()], "Operator CA").unwrap();
    let (addr, paths) = common::zones::doh_server(s.world.clone(), &ca, "dns.home.arpa").await;
    let (dead, dead_hits) = dead_member().await;
    put_entity(
        &s.c,
        "trust-stores",
        "private",
        json!({"id": "private", "name": "Private CA", "pem": ca.trust_pem(), "mozilla_roots": false}),
    )
    .await;
    let doh = |id: &str, port: u16| {
        json!({"id": id, "name": id, "protocol": "doh", "ip": "127.0.0.1", "port": port,
               "tls_host": "dns.home.arpa", "path": "/dns-query", "trust_store": "private", "operator": "home"})
    };
    put_entity(&s.c, "upstreams", "dead", doh("dead", dead.port())).await;
    put_entity(&s.c, "upstreams", "live", doh("live", addr.port())).await;
    put_entity(
        &s.c,
        "upstream-groups",
        "audit",
        json!({"id": "audit", "name": "Audit", "upstreams": ["dead"]}),
    )
    .await;
    let r = ui(&s.c, Method::PUT, "/settings")
        .json(&json!({"dnssec": {"group": "audit"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    // No member reachable: the item waits with no attempt used, and only the member was tried.
    s.post(s.logged(
        "www.test",
        "A",
        s.world.answer(&name("www.test."), RecordType::A),
        Timestamp::now(),
    ))
    .await;
    s.run().await;
    assert_eq!(picket_core::dnssec::queue_depth(state).await.unwrap(), 1);
    assert_eq!(
        s.sql::<i64>("SELECT attempts FROM dnssec_queue").await,
        0,
        "waiting uses no attempt"
    );
    let tried = dead_hits.load(std::sync::atomic::Ordering::SeqCst);
    assert!(tried >= 1, "the dead member was tried");
    assert!(paths.lock().unwrap().is_empty());
    // A second member: the first, which failed, is passed over and the second answers.
    put_entity(
        &s.c,
        "upstream-groups",
        "audit",
        json!({"id": "audit", "name": "Audit", "upstreams": ["dead", "live"]}),
    )
    .await;
    due_now(&s, "dnssec_queue").await;
    picket_core::dnssec::drain(state).await.unwrap();
    assert_eq!(s.outcome("www.test").await, "secure");
    assert_eq!(
        dead_hits.load(std::sync::atomic::Ordering::SeqCst),
        tried,
        "passed over for 30 s"
    );
    let p = paths.lock().unwrap().clone();
    assert!(!p.is_empty());
    assert!(p.iter().all(|x| x == "/dns-query cd=true do=true"), "{p:?}");
    // A Bogus verdict's alert names the group, the member that answered and its route.
    s.post(s.logged(
        "www.expired.test",
        "A",
        s.world.answer(&name("www.expired.test."), RecordType::A),
        Timestamp::now(),
    ))
    .await;
    s.run().await;
    picket_core::dnssec::drain(state).await.unwrap();
    assert_eq!(s.outcome("www.expired.test").await, "bogus");
    let a = state
        .alerts
        .get_by_key("dnssec_bogus:expired.test")
        .await
        .unwrap()
        .expect("raised");
    assert_eq!(a.details["validator_group"], json!("audit"), "{}", a.details);
    let by = a.details["validator_answered_by"].as_array().unwrap();
    assert_eq!(by.len(), 1, "{}", a.details);
    assert_eq!(
        (
            &by[0]["group"],
            &by[0]["upstream"],
            &by[0]["ip"],
            &by[0]["port"],
            &by[0]["route"]
        ),
        (
            &json!("audit"),
            &json!("live"),
            &json!("127.0.0.1"),
            &json!(addr.port()),
            &json!("direct")
        ),
        "{}",
        a.details
    );
    // A check that may send no more asks no further member after one that failed, and says so: the group
    // isn't unreachable for that.
    use picket_core::dnssec::validator::ChainResolver as _;
    struct NoMore;
    #[async_trait::async_trait]
    impl picket_core::dnssec::validator::Charge for NoMore {
        async fn another(&self) -> bool {
            false
        }
    }
    let (dead, _) = dead_member().await;
    put_entity(&s.c, "upstreams", "dead2", doh("dead2", dead.port())).await;
    put_entity(
        &s.c,
        "upstream-groups",
        "audit",
        json!({"id": "audit", "name": "Audit", "upstreams": ["dead2", "live"]}),
    )
    .await;
    let asked = paths.lock().unwrap().len();
    let resolver = picket_core::dnssec::resolver::GroupResolver::new(Arc::downgrade(state));
    let answer = resolver.answer(&name("www.test."), RecordType::DS, &NoMore).await;
    assert!(
        matches!(&answer, Err(picket_core::dnssec::validator::ResolveError::Failed(why)) if why.contains("too many requests")),
        "{answer:?}"
    );
    assert_eq!(paths.lock().unwrap().len(), asked, "the other member isn't asked");
}

/// #72: a fallback query goes to a DoT member of `dnssec.group` too, with DO=1 and CD=1; its
/// trust store adds the operator's CA to Mozilla's roots (#73's default). A member that answers
/// SERVFAIL is passed over and the next one answers the same query.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fallback_queries_go_to_a_dot_member() {
    let s = Setup::new(None).await;
    let state = &s.c.state;
    state
        .dnssec
        .set_resolver(Arc::new(picket_core::dnssec::resolver::GroupResolver::new(
            Arc::downgrade(state),
        )));
    state
        .dnssec
        .group
        .set_client(Arc::new(picket_core::lookups::clients::CoreDns::new(
            &Default::default(),
        )));
    let ca = picket_core::lanca::LanCa::generate(&["home.arpa".to_string()], "Operator CA").unwrap();
    let (addr, seen) = common::zones::dot_server(s.world.clone(), &ca, "dot.home.arpa").await;
    let (failing, failed_seen) = common::zones::servfail_dot_server(&ca, "dot.home.arpa").await;
    put_entity(
        &s.c,
        "trust-stores",
        "private",
        json!({"id": "private", "name": "Private CA", "pem": ca.trust_pem()}),
    )
    .await;
    put_entity(
        &s.c,
        "upstreams",
        "dot",
        json!({"id": "dot", "name": "dot", "protocol": "dot", "ip": "127.0.0.1", "port": addr.port(),
               "tls_host": "dot.home.arpa", "trust_store": "private", "operator": "home"}),
    )
    .await;
    put_entity(
        &s.c,
        "upstreams",
        "failing",
        json!({"id": "failing", "name": "failing", "protocol": "dot", "ip": "127.0.0.1", "port": failing.port(),
               "tls_host": "dot.home.arpa", "trust_store": "private", "operator": "home"}),
    )
    .await;
    put_entity(
        &s.c,
        "upstream-groups",
        "audit",
        json!({"id": "audit", "name": "Audit", "upstreams": ["failing", "dot"]}),
    )
    .await;
    let r = ui(&s.c, Method::PUT, "/settings")
        .json(&json!({"dnssec": {"group": "audit"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    // A truncated answer: core's own (fallback) query.
    s.post(vec![s.q(
        "www.test",
        "A",
        "NOERROR",
        "allow",
        None,
        &["192.0.2.1"],
        json!({"truncated": true}),
    )])
    .await;
    s.run().await;
    picket_core::dnssec::drain(state).await.unwrap();
    let r = s.results("www.test").await;
    assert_eq!(
        (r[0].0.as_str(), &r[0].1["kind"]),
        ("secure", &json!("fallback")),
        "{r:?}"
    );
    assert_eq!(r[0].1["group"], json!("audit"), "{r:?}");
    assert_eq!(r[0].1["answered_by"][0]["upstream"], json!("dot"), "{r:?}");
    assert!(
        s.world.asked("www.test.", "A") >= 1,
        "the fallback query went to the member"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(!seen.is_empty());
    assert!(seen.iter().all(|x| x == "dot cd=true do=true"), "{seen:?}");
    // The SERVFAIL member was asked first, then passed over for the rest of the validation
    // (queries already in flight when it failed may have reached it too).
    let failed = failed_seen.lock().unwrap().len();
    assert!(failed >= 1 && failed < seen.len(), "{failed} of {}", seen.len());
    assert_eq!(
        r[0].1["answered_by"].as_array().unwrap().len(),
        1,
        "only dot answered: {r:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// The cross-check

/// One canned answer: (rcode, A addresses, CNAME target, EDE).
type Canned = (u16, Vec<Ipv4Addr>, Option<String>, Option<u16>);

/// A cross-check resolver answering from a table of canned answers by name.
#[derive(Default)]
struct FakeResolver {
    answers: Mutex<BTreeMap<String, Canned>>,
    asked: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl DnsServerClient for FakeResolver {
    async fn query(&self, _s: &DnsServer, query: &[u8], _t: Duration) -> Result<Vec<u8>, DnsClientError> {
        let q = Message::from_vec(query).map_err(|e| DnsClientError::Transport(e.to_string()))?;
        let question = q.queries[0].clone();
        let n = question.name().to_string().trim_end_matches('.').to_string();
        self.asked.lock().unwrap().push(n.clone());
        let (rcode, addrs, cname, ede) =
            self.answers
                .lock()
                .unwrap()
                .get(&n)
                .cloned()
                .unwrap_or((3, vec![], None, None));
        let mut m = Message::new(q.metadata.id, MessageType::Response, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.metadata.recursion_available = true;
        m.metadata.response_code = hickory_proto::op::ResponseCode::from(0, u8::try_from(rcode).unwrap());
        m.add_query(Query::query(question.name().clone(), question.query_type()));
        let mut owner = question.name().clone();
        if let Some(t) = cname {
            let target = name(&t);
            m.answers.push(Record::from_rdata(
                owner.clone(),
                60,
                RData::CNAME(CNAME(target.clone())),
            ));
            owner = target;
        }
        for a in addrs {
            m.answers
                .push(Record::from_rdata(owner.clone(), 60, RData::A(A(a))));
        }
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        if let Some(code) = ede {
            edns.options_mut()
                .insert(EdnsOption::Unknown(15, code.to_be_bytes().to_vec()));
        }
        m.edns = Some(edns);
        Ok(m.to_vec().unwrap())
    }
}

/// The cross-check's shared upstream group (#11): Quad9's 9.9.9.10 over DoT, independent of the
/// default profile's Cloudflare group.
async fn checker_group(c: &common::Core) {
    for (path, body) in [
        (
            "/upstreams",
            json!({"id": "q9-10", "name": "Quad9 10", "protocol": "dot", "ip": "9.9.9.10", "port": 853,
                   "tls_host": "dns10.quad9.net", "operator": "quad9"}),
        ),
        (
            "/upstream-groups",
            json!({"id": "checker", "name": "Checker", "upstreams": ["q9-10"], "strategy": "failover"}),
        ),
    ] {
        let r = ui(c, Method::POST, path).json(&body).send().await.unwrap();
        assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
    }
}

async fn crosscheck_setup(on: bool) -> (Setup, Arc<FakeResolver>) {
    crosscheck_setup_at(on, None).await
}

async fn crosscheck_setup_at(
    on: bool,
    time: Option<&picket_core::clock::ManualTime>,
) -> (Setup, Arc<FakeResolver>) {
    let s = Setup::with_time(None, time).await;
    checker_group(&s.c).await;
    if on {
        let r = ui(&s.c, Method::PUT, "/settings")
            .json(&json!({"crosscheck": {"enabled": true, "group": "checker"}}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    }
    let f = Arc::new(FakeResolver::default());
    s.c.state.dnssec.group.set_client(f.clone());
    (s, f)
}

/// Runs what is due, then once more what waits for a second check.
async fn run_twice(s: &Setup) {
    s.run().await;
    due_now(s, "dnssec_queue").await;
    s.run().await;
}

async fn run_all(s: &Setup) {
    s.run().await;
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_false_nxdomain_for_an_unsigned_name_raises_upstream_disagrees() {
    let (s, f) = crosscheck_setup(true).await;
    f.answers.lock().unwrap().insert(
        "blocked.unsigned.test".into(),
        (0, vec![Ipv4Addr::new(192, 0, 2, 77)], None, None),
    );
    let mut events = s.c.state.events.subscribe();
    // The upstream said NXDOMAIN for a name in an unsigned zone (Insecure from the DS chain).
    let wire = s.world.answer(&name("blocked.unsigned.test."), RecordType::A);
    s.post(s.logged("blocked.unsigned.test", "A", wire, Timestamp::now()))
        .await;
    run_all(&s).await;
    assert_eq!(s.outcome("blocked.unsigned.test").await, "insecure");
    // F9 (api.md §7): queueing sends `dnssec_queued` events (coalesced), not only storing
    // results: the answer queued for validation, then the negative cross-check it led to.
    let (mut validation, mut crosscheck) = (0, 0);
    tokio::time::timeout(Duration::from_secs(60), async {
        while validation < 1 || crosscheck < 1 {
            match events.recv().await {
                Ok(e) if e.kind == "dnssec_queued" => {
                    validation += e.data["validation"].as_u64().unwrap();
                    crosscheck += e.data["crosscheck"].as_u64().unwrap();
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(e) => panic!("events closed: {e}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("dnssec_queued: validation {validation}, crosscheck {crosscheck}"));
    assert_eq!((validation, crosscheck), (1, 1));
    assert_eq!(f.asked.lock().unwrap().as_slice(), ["blocked.unsigned.test"]);
    let key = "upstream_disagrees:negative:unsigned.test:cloudflare";
    let details: String = s
        .sql(&format!(
            "SELECT details_json FROM alerts WHERE dedupe_key = '{key}'"
        ))
        .await;
    let d: Value = serde_json::from_str(&details).unwrap();
    assert_eq!(d["check"], json!("negative"));
    assert_eq!(d["upstream"]["rcode"], json!("NXDOMAIN"));
    assert_eq!(d["resolver"]["addresses"], json!(["192.0.2.77"]));
    // The member that answered, from the group the query used (#11).
    assert_eq!(d["resolver"]["server"]["group"], "checker");
    assert_eq!(d["resolver"]["server"]["upstream"], "q9-10");
    assert_eq!(d["resolver"]["server"]["operator"], "quad9");
    assert_eq!(d["edges"], json!([s.edge.id]));
    let id: i64 = s
        .sql(&format!("SELECT id FROM alerts WHERE dedupe_key = '{key}'"))
        .await;
    assert_eq!(
        s.sql::<i64>(&format!(
            "SELECT count(*) FROM alert_evidence_answers WHERE alert_id = {id} AND source = 'crosscheck'"
        ))
        .await,
        1,
        "the resolver's answer is evidence"
    );
    assert_eq!(
        s.metric("crosscheck", &[("check", "negative"), ("result", "disagree")])
            .await,
        1.0
    );
    // Checked once per dedupe window.
    s.post(s.logged(
        "blocked.unsigned.test",
        "A",
        s.world.answer(&name("blocked.unsigned.test."), RecordType::A),
        Timestamp::now(),
    ))
    .await;
    run_all(&s).await;
    assert_eq!(f.asked.lock().unwrap().len(), 1);
}

/// #475: two upstream groups answered one name negatively, NXDOMAIN from one and without an address from
/// the other; both join one cross-check, and each group's alert names the rcode it answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_groups_alert_names_the_rcode_it_answered() {
    let (s, f) = crosscheck_setup(true).await;
    f.answers.lock().unwrap().insert(
        "blocked.unsigned.test".into(),
        (0, vec![Ipv4Addr::new(192, 0, 2, 77)], None, None),
    );
    let mut lines = s.logged(
        "blocked.unsigned.test",
        "A",
        s.world.answer(&name("blocked.unsigned.test."), RecordType::A),
        Timestamp::now(),
    );
    let google = json!({"upstream": {"group": "google", "upstream": "g-dot-1", "ms": 3, "cached": false,
        "stale": false, "ip": "8.8.8.8", "tls_host": "dns.google", "operator": "google"}});
    lines.push(s.q(
        "blocked.unsigned.test",
        "A",
        "NOERROR",
        "allow",
        None,
        &[],
        google,
    ));
    s.post(lines).await;
    run_all(&s).await;
    assert_eq!(f.asked.lock().unwrap().as_slice(), ["blocked.unsigned.test"]);
    for (group, rcode) in [("cloudflare", "NXDOMAIN"), ("google", "NOERROR")] {
        let (details, title): (String, String) = (
            s.sql(&format!(
                "SELECT details_json FROM alerts WHERE dedupe_key = 'upstream_disagrees:negative:unsigned.test:{group}'"
            ))
            .await,
            s.sql(&format!(
                "SELECT title FROM alerts WHERE dedupe_key = 'upstream_disagrees:negative:unsigned.test:{group}'"
            ))
            .await,
        );
        let d: Value = serde_json::from_str(&details).unwrap();
        assert_eq!(d["upstream"]["rcode"], json!(rcode), "{group}: {d}");
        assert!(
            title.contains(&format!("blocked.unsigned.test A {rcode} ")),
            "{group}: {title}"
        );
    }
}

/// The cross-check judges who actually answered, as the edge logged it (core.md §8): an edge
/// whose configuration lags core's can name an upstream core no longer holds as it was. A record
/// answered by the checker's own operator gets no answer; one answered by an independent
/// upstream is checked; one past the cap of who answered gets none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cross_check_stays_independent_of_the_upstream_that_answered() {
    let (s, f) = crosscheck_setup(true).await;
    // The lookup-exclude bundle's feed is ingested at start (the sinkhole check reads it).
    assert!(
        common::edge::eventually(|| async {
            s.sql::<i64>(
                "SELECT count(*) FROM feed_runs WHERE feed_id = 'lookup-exclude' AND status = 'accepted'",
            )
            .await
                > 0
        })
        .await
    );
    {
        let mut a = f.answers.lock().unwrap();
        for n in ["same.example.com", "other.example.com", "unsaid.example.com"] {
            a.insert(n.into(), (0, vec![Ipv4Addr::new(93, 184, 216, 34)], None, None));
        }
    }
    // As core holds it, `cf-dot-1` is Cloudflare's; the edge says Quad9's 9.9.9.10 answered.
    let same = json!({"upstream": {"group": "cloudflare", "upstream": "cf-dot-1", "ms": 3, "cached": false,
        "stale": false, "ip": "9.9.9.10", "tls_host": "dns10.quad9.net", "operator": "quad9"}});
    let other = json!({"upstream": {"group": "cloudflare", "upstream": "cf-dot-1", "ms": 3, "cached": true,
        "stale": false, "ip": "1.1.1.1", "tls_host": "one.one.one.one", "operator": "cloudflare"}});
    // A record that doesn't say who answered: the group's members now may not be who answered
    // then (an edit since moved the group to the checker's operator), so it gets no answer.
    let unsaid = json!({"upstream": {"group": "checker", "upstream": "cf-dot-1", "ms": 3, "cached": false, "stale": false}});
    s.post(vec![
        s.q(
            "same.example.com",
            "A",
            "NOERROR",
            "allow",
            None,
            &["0.0.0.0"],
            same,
        ),
        s.q(
            "other.example.com",
            "A",
            "NOERROR",
            "allow",
            None,
            &["0.0.0.0"],
            other,
        ),
        s.q(
            "unsaid.example.com",
            "A",
            "NOERROR",
            "allow",
            None,
            &["0.0.0.0"],
            unsaid,
        ),
    ])
    .await;
    run_all(&s).await;
    let asked = f.asked.lock().unwrap().clone();
    assert_eq!(
        asked,
        ["other.example.com"],
        "the checker's own operator answered the first; the third doesn't say who answered"
    );
    assert_eq!(
        s.metric("crosscheck", &[("check", "sinkhole"), ("result", "no_answer")])
            .await,
        2.0
    );
    // The answering upstream's identity is kept with the queued item, not only its group.
    let ctx: String = s
        .sql("SELECT coalesce(max(context_json), '') FROM crosscheck_queue")
        .await;
    assert_eq!(ctx, "", "both checks ended");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sinkhole_answers_are_checked_and_filtering_answers_never_disagree() {
    let (s, f) = crosscheck_setup(true).await;
    forward_zone(&s).await;
    // The lookup-exclude bundle's feed is ingested at start.
    assert!(
        common::edge::eventually(|| async {
            s.sql::<i64>(
                "SELECT count(*) FROM feed_runs WHERE feed_id = 'lookup-exclude' AND status = 'accepted'",
            )
            .await
                > 0
        })
        .await
    );
    {
        let mut a = f.answers.lock().unwrap();
        a.insert(
            "ads.example.com".into(),
            (0, vec![Ipv4Addr::new(93, 184, 216, 34)], None, None),
        );
        a.insert(
            "sink.example.org".into(),
            (0, vec![Ipv4Addr::new(0, 0, 0, 0)], None, None),
        );
        a.insert("filtered.example.net".into(), (3, vec![], None, Some(15)));
        a.insert(
            "alias.unsigned.test".into(),
            (0, vec![], Some("target.unsigned.test".into()), None),
        );
    }
    let up = json!({"upstream": serde_json::from_str::<Value>(UPSTREAM).unwrap()});
    s.post(vec![
        s.q(
            "ads.example.com",
            "A",
            "NOERROR",
            "allow",
            None,
            &["0.0.0.0"],
            up.clone(),
        ),
        s.q(
            "sink.example.org",
            "A",
            "NOERROR",
            "allow",
            None,
            &["127.0.0.1"],
            up.clone(),
        ),
        s.q(
            "filtered.example.net",
            "A",
            "NOERROR",
            "allow",
            None,
            &["10.1.1.1"],
            up.clone(),
        ),
        // A forward-zone name and a blocked record are skipped.
        s.q(
            "ads.home.arpa",
            "A",
            "NOERROR",
            "allow",
            None,
            &["0.0.0.0"],
            up.clone(),
        ),
        s.q(
            "blocked.example.com",
            "A",
            "NOERROR",
            "block",
            None,
            &["0.0.0.0"],
            up.clone(),
        ),
    ])
    .await;
    // A CNAME plus NODATA from both (negative check of an A query): agreement. The upstream's
    // answer is the CNAME alone (no A RRset at the end of the chain), as the edge logs it.
    let mut m = s.world.answer_message(&name("www.unsigned.test."), RecordType::A);
    m.queries = vec![Query::query(name("alias.unsigned.test."), RecordType::A)];
    m.metadata.response_code = hickory_proto::op::ResponseCode::NoError;
    m.answers = vec![Record::from_rdata(
        name("alias.unsigned.test."),
        300,
        RData::CNAME(CNAME(name("target.unsigned.test."))),
    )];
    m.authorities.clear();
    let (a, id) = s.answer(&m.to_vec().unwrap());
    s.post(vec![
        a,
        s.q(
            "alias.unsigned.test",
            "A",
            "NOERROR",
            "allow",
            Some((&id, Timestamp::now())),
            &[],
            json!({"cname": ["target.unsigned.test"]}),
        ),
    ])
    .await;
    run_all(&s).await;
    let asked = f.asked.lock().unwrap().clone();
    assert!(
        !asked
            .iter()
            .any(|n| n == "ads.home.arpa" || n == "blocked.example.com"),
        "{asked:?}"
    );
    assert_eq!(
        s.metric("crosscheck", &[("check", "sinkhole"), ("result", "disagree")])
            .await,
        1.0
    );
    assert_eq!(
        s.metric("crosscheck", &[("check", "sinkhole"), ("result", "agree")])
            .await,
        1.0
    );
    assert_eq!(
        s.metric("crosscheck", &[("check", "sinkhole"), ("result", "no_answer")])
            .await,
        1.0,
        "EDE 15 is no answer"
    );
    assert_eq!(
        s.metric("crosscheck", &[("check", "negative"), ("result", "agree")])
            .await,
        1.0,
        "{asked:?}"
    );
    let keys: Vec<String> = {
        let rows: String = s
            .sql("SELECT coalesce(group_concat(dedupe_key, ' '), '') FROM alerts WHERE kind = 'upstream_disagrees'")
            .await;
        rows.split(' ')
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect()
    };
    assert_eq!(
        keys,
        vec!["upstream_disagrees:sinkhole:example.com:cloudflare".to_string()],
        "only the contradicted sinkhole"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_sent_while_the_cross_check_is_off() {
    let (s, f) = crosscheck_setup(false).await;
    let up = json!({"upstream": serde_json::from_str::<Value>(UPSTREAM).unwrap()});
    s.post(vec![s.q(
        "ads.example.com",
        "A",
        "NOERROR",
        "allow",
        None,
        &["0.0.0.0"],
        up,
    )])
    .await;
    s.post(s.logged(
        "gone.unsigned.test",
        "A",
        s.world.answer(&name("gone.unsigned.test."), RecordType::A),
        Timestamp::now(),
    ))
    .await;
    run_all(&s).await;
    assert!(f.asked.lock().unwrap().is_empty());
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resolver_run_by_an_upstreams_operator_is_refused() {
    let s = Setup::new(None).await;
    checker_group(&s.c).await;
    // Cloudflare 1.0.0.1 over DoH against the cloudflare group's 1.1.1.1 over DoT.
    for (path, body) in [
        (
            "/upstreams",
            json!({"id": "cf-alt", "name": "Cloudflare alt", "protocol": "doh", "ip": "1.0.0.1", "port": 443,
                   "tls_host": "cloudflare-dns.com", "path": "/dns-query", "operator": "cloudflare"}),
        ),
        (
            "/upstream-groups",
            json!({"id": "cf-check", "name": "CF check", "upstreams": ["cf-alt"]}),
        ),
    ] {
        let r = ui(&s.c, Method::POST, path).json(&body).send().await.unwrap();
        assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
    }
    let r = ui(&s.c, Method::PUT, "/settings")
        .json(&json!({"crosscheck": {"enabled": true, "group": "cf-check"}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());
    let body = r.text().await.unwrap();
    assert!(body.contains("crosscheck_operator"), "{body}");
    let r = ui(&s.c, Method::PUT, "/settings")
        .json(&json!({"crosscheck": {"enabled": true, "group": "checker"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
}

// ---------------------------------------------------------------------------------------------
// Review round 1 (wave 5C)

/// A root and `test.` with `www.test.` A, the root's and the zone's signatures in their windows.
fn two_zones(root: &Arc<Key>, test: &Arc<Key>, window: (u32, u32), root_window: (u32, u32)) -> Arc<World> {
    Arc::new(World {
        zones: vec![
            Zone {
                apex: hickory_proto::rr::Name::root(),
                key: Some(root.clone()),
                published: None,
                ds_key: None,
                window: root_window,
                data_window: None,
                records: vec![],
            },
            Zone {
                apex: name("test."),
                key: Some(test.clone()),
                published: None,
                ds_key: None,
                window,
                data_window: None,
                records: vec![Record::from_rdata(
                    name("www.test."),
                    300,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                )],
            },
        ],
        root_key: root.clone(),
        asked: Mutex::new(vec![]),
        servfail: Mutex::new(Default::default()),
        unreachable: std::sync::atomic::AtomicBool::new(false),
        without_ds: Default::default(),
    })
}

/// core.md §8: a logged answer is checked as of its record's `received_at`, its chain from the
/// validator group's view as fetched now. A zone (or its parent) that re-signed after the answer
/// was received has chain signatures newer than `received_at`; the answer is still Secure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chain_resigned_since_the_answer_was_received_still_validates() {
    let s = Setup::new(None).await;
    let t = now();
    let good = (t - 2 * 86_400, t + 30 * 86_400);
    let resigned = (t - 600, t + 30 * 86_400);
    for (label, zone_window, root_window) in [("dnskey", resigned, good), ("ds", good, resigned)] {
        let (root, test) = (Key::generate(), Key::generate());
        // What the edge got an hour ago, and the chain core fetches now.
        let then = two_zones(&root, &test, good, good);
        let current = two_zones(&root, &test, zone_window, root_window);
        s.c.state.dnssec.set_trust_anchors(current.anchors());
        s.c.state
            .dnssec
            .set_resolver(Arc::new(ZoneResolver(current.clone())));
        let at = Timestamp::now() - jiff::SignedDuration::from_hours(1);
        s.post(s.logged(
            "www.test",
            "A",
            then.answer(&name("www.test."), RecordType::A),
            at,
        ))
        .await;
        s.run().await;
        let r = s.results("www.test").await;
        let last = r.last().unwrap_or_else(|| panic!("{label}: no result"));
        assert_eq!(last.0, "secure", "{label} re-signed since: {r:?}");
    }
    assert_eq!(
        s.sql::<i64>("SELECT count(*) FROM alerts WHERE kind = 'dnssec_bogus'")
            .await,
        0
    );
}

/// Issue #206: chain signatures are checked against core's clock, and a memoised verdict holds
/// only while they would still be valid by it. Once a manual clock passes the zone's signature
/// expiration, another receive time in the same cell gets a fresh verdict, its chain judged as
/// of the clock's time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chain_expired_by_cores_clock_is_judged_again() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::with_time(None, Some(&time)).await;
    let t = u32::try_from(time.now().as_second()).unwrap();
    let (root, test) = (Key::generate(), Key::generate());
    // The root's signatures (over `test.`'s DS) end in an hour; `test.`'s hold for a month.
    let w = two_zones(
        &root,
        &test,
        (t - 86_400, t + 30 * 86_400),
        (t - 86_400, t + 3600),
    );
    s.c.state.dnssec.set_trust_anchors(w.anchors());
    s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(w.clone())));
    let wire = w.answer(&name("www.test."), RecordType::A);
    let (a, id) = s.answer(&wire);
    let received = |ago: i64| time.now() - jiff::SignedDuration::from_secs(ago);
    let q = |at| {
        s.q(
            "www.test",
            "A",
            "NOERROR",
            "allow",
            Some((&id, at)),
            &["192.0.2.1"],
            json!({}),
        )
    };
    s.post(vec![a.clone(), q(received(60))]).await;
    s.run().await;
    let r = s.results("www.test").await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].0, "secure", "{r:?}");
    // 26 hours on by core's clock (the host's hasn't moved): the DS's signature ended more than a day ago, so
    // the reply counts as it is.
    time.advance(Duration::from_hours(26));
    let chain = || [("test.", "DNSKEY"), ("test.", "DS"), (".", "DNSKEY")].map(|(n, t)| w.asked(n, t));
    let asked = chain();
    s.post(vec![a.clone(), q(received(26 * 3600 + 30))]).await;
    s.run().await;
    let r = s.results("www.test").await;
    assert_eq!(r.len(), 2, "{r:?}");
    assert_ne!(r[1].1["reused"], json!(true), "not the memoised verdict: {r:?}");
    assert_eq!(r[1].0, "bogus", "the chain is judged as of core's clock: {r:?}");
    assert_eq!(r[1].1["ede"], json!(7), "Signature Expired: {r:?}");
    assert_eq!(asked, [1, 1, 1]);
    let again = chain();
    assert_eq!(again, [1, 2, 2], "what the root signed is asked for again: {r:?}");
    // It had expired as it came: until its TTL ends no check asks for it once more.
    s.c.state.dnssec.memo.clear();
    s.post(vec![a, q(received(26 * 3600 + 20))]).await;
    s.run().await;
    assert_eq!(s.results("www.test").await.len(), 3);
    assert_eq!(chain(), again);
}

/// Issue #2503: `island.test.` is signed. Where its parent has no DS for it, nothing in it can be
/// Secure or Bogus, also when the resolver answers its DNSKEY query with no record. With a DS in
/// the parent the same answers are Bogus, and so is a broken signature in a secure zone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_zone_without_a_ds_is_insecure_when_its_dnskey_is_missing() {
    let time = picket_core::clock::ManualTime::new();
    let t = u32::try_from(time.now().as_second()).unwrap();
    let good = (t - 86_400, t + 30 * 86_400);
    let (root, test, island) = (Key::generate(), Key::generate(), Key::generate());
    let rec = |owner: &str, data: RData| Record::from_rdata(name(owner), 300, data);
    // The zones as the edge's upstream sees them (`key` signs the island), or as core fetches
    // their chain: `key: None` leaves the DS out of the parent and the DNSKEY out of the island;
    // `published: Some(vec![])` leaves out only the DNSKEY.
    let world = |key: Option<&Arc<Key>>, published: Option<Vec<Arc<Key>>>| {
        let mut w = Arc::into_inner(two_zones(&root, &test, good, good)).unwrap();
        w.zones[1]
            .records
            .push(rec("alias.test.", RData::CNAME(CNAME(name("www.island.test.")))));
        w.zones.push(Zone {
            apex: name("island.test."),
            key: key.cloned(),
            published,
            ds_key: None,
            window: good,
            data_window: None,
            records: vec![
                rec("www.island.test.", RData::A(A(Ipv4Addr::new(192, 0, 2, 20)))),
                rec("*.wild.island.test.", RData::A(A(Ipv4Addr::new(192, 0, 2, 21)))),
            ],
        });
        Arc::new(w)
    };
    let signed = world(Some(&island), None);
    // An address, NODATA, NXDOMAIN, a wildcard's address, and an alias in the secure parent.
    let asked = [
        ("www.island.test", RecordType::A),
        ("www.island.test", RecordType::AAAA),
        ("gone.island.test", RecordType::A),
        ("x.wild.island.test", RecordType::A),
        ("alias.test", RecordType::A),
        ("alias.test", RecordType::AAAA),
    ];
    let bogus_alerts = async |s: &Setup| {
        s.sql::<i64>("SELECT count(*) FROM alerts WHERE kind = 'dnssec_bogus'")
            .await
    };
    for (chain, want) in [
        (world(None, None), "insecure"),
        (world(Some(&island), Some(vec![])), "bogus"),
    ] {
        let s = Setup::with_time(None, Some(&time)).await;
        s.c.state.dnssec.set_trust_anchors(chain.anchors());
        s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(chain)));
        for (qname, qtype) in asked {
            let wire = signed.answer(&name(&format!("{qname}.")), qtype);
            s.post(s.logged(qname, &qtype.to_string(), wire, time.now()))
                .await;
        }
        s.run().await;
        for (qname, _) in asked {
            for (outcome, detail) in s.results(qname).await {
                assert_eq!(outcome, want, "{qname}: {detail}");
                assert_eq!(detail["ede"].is_u64(), want == "bogus", "{qname}: {detail}");
            }
        }
        assert_eq!(
            s.sql::<i64>("SELECT count(*) FROM dnssec_results").await,
            6,
            "one result each"
        );
        assert_eq!(bogus_alerts(&s).await > 0, want == "bogus");
    }
    // An alias forged in the secure parent stays Bogus, though it leads to the island: here
    // `alias.test.`'s, with its signature, under another name.
    let s = Setup::with_time(None, Some(&time)).await;
    let chain = world(None, None);
    s.c.state.dnssec.set_trust_anchors(chain.anchors());
    s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(chain)));
    let mut m = signed.answer_message(&name("alias.test."), RecordType::A);
    for r in &mut m.answers {
        if r.name == name("alias.test.") {
            r.name = name("other.test.");
        }
    }
    m.queries = vec![Query::query(name("other.test."), RecordType::A)];
    s.post(s.logged("other.test", "A", m.to_vec().unwrap(), time.now()))
        .await;
    s.run().await;
    assert_eq!(s.outcome("other.test").await, "bogus");
    assert_eq!(bogus_alerts(&s).await, 1);
}

/// Issue #2630: a zone that signs but has no DS in its parent is insecure, and so is all below it, also a
/// zone with a signed DS there. Below a secure parent a DS that doesn't hold stays Bogus.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_zone_below_an_insecure_one_is_insecure() {
    let t = now();
    let zone = |apex: &str, signed: bool| Zone {
        apex: name(apex),
        key: signed.then(Key::generate),
        published: None,
        ds_key: None,
        window: (t - 86_400, t + 30 * 86_400),
        data_window: None,
        records: ["www", "*.wild"]
            .map(|l| {
                let a = RData::A(A(Ipv4Addr::new(192, 0, 2, 70)));
                Record::from_rdata(name(&format!("{l}.{apex}")), 300, a)
            })
            .to_vec(),
    };
    let mut w = Arc::into_inner(World::standard()).unwrap();
    w.zones.extend([
        zone("island.test.", true),
        zone("kid.island.test.", true),
        zone("deep.kid.island.test.", true),
        zone("plain.island.test.", false),
        zone("plain.kid.island.test.", false),
    ]);
    let alias = RData::CNAME(CNAME(name("www.kid.island.test.")));
    let test = w.zones.iter_mut().find(|z| z.apex == name("test.")).unwrap();
    test.records
        .push(Record::from_rdata(name("to-kid.test."), 300, alias));
    w.without_ds.insert(name("island.test."));
    let w = Arc::new(w);
    // Each answer's outcome, with its chain from the world as `chain` changes it.
    let judged = async |chain: Rewrite, answers: Vec<(&str, RecordType, Message)>| {
        let s = Setup::new(None).await;
        s.c.state.dnssec.set_trust_anchors(w.anchors());
        s.c.state
            .dnssec
            .set_resolver(Arc::new(Changed(ZoneResolver(w.clone()), chain)));
        let (mut ids, mut lines) = (vec![], vec![]);
        for (qname, qtype, m) in answers {
            let (a, id) = s.answer(&m.to_vec().unwrap());
            let held = Some((id.as_str(), s.c.state.clock.now()));
            lines.push(a);
            lines.push(s.q(
                qname,
                &qtype.to_string(),
                "NOERROR",
                "allow",
                held,
                &[],
                json!({}),
            ));
            ids.push(id);
        }
        s.post(lines).await;
        run_twice(&s).await;
        let mut got = vec![];
        for id in &ids {
            got.push(s.result_of(id).await);
        }
        got
    };
    let unchanged = || -> Rewrite { Arc::new(|_, _, _| {}) };
    let answer = |qname: &str, qtype| w.answer_message(&name(&format!("{qname}.")), qtype);
    let mut asked: Vec<_> = [
        ("www.island.test", RecordType::A),
        ("www.kid.island.test", RecordType::A),
        ("www.kid.island.test", RecordType::TXT),
        ("gone.kid.island.test", RecordType::A),
        ("x.wild.kid.island.test", RecordType::A),
        ("kid.island.test", RecordType::DNSKEY),
        ("kid.island.test", RecordType::DS),
        ("www.deep.kid.island.test", RecordType::A),
        ("gone.deep.kid.island.test", RecordType::A),
        ("deep.kid.island.test", RecordType::DS),
        ("to-kid.test", RecordType::A),
        ("www.plain.island.test", RecordType::A),
        ("www.plain.kid.island.test", RecordType::A),
    ]
    .map(|(qname, qtype)| (qname, qtype, answer(qname, qtype)))
    .to_vec();
    let mut stripped = answer("www.kid.island.test", RecordType::A);
    stripped.answers.retain(|r| r.record_type() != RecordType::RRSIG);
    asked.push(("www.kid.island.test", RecordType::A, stripped));
    for (got, (qname, qtype, _)) in judged(unchanged(), asked.clone()).await.iter().zip(&asked) {
        assert_eq!(got.0, "insecure", "{qname} {qtype}: {}", got.1);
    }
    // The zone's keys are denied, with its signed SOA.
    let denied = answer("kid.island.test", RecordType::TXT).authorities;
    let keyless: Rewrite = Arc::new(move |n, t, m| {
        if *n == name("kid.island.test.") && t == RecordType::DNSKEY {
            m.answers.clear();
            m.authorities = denied.clone();
        }
    });
    let m = answer("www.kid.island.test", RecordType::A);
    let got = judged(keyless, vec![("www.kid.island.test", RecordType::A, m)]).await;
    assert_eq!(got[0].0, "insecure", "without its keys: {}", got[0].1);
    // `other.test.` is below the secure `test.`.
    let by_itself = w.ds_signed_by_its_zone(&name("other.test."));
    let own = w.nsec3_at(
        &name("test."),
        &name("other.test."),
        Some(&[RecordType::NS, RecordType::DS]),
    );
    let changes: [(&str, Rewrite); 5] = [
        (
            "another DS beside the parent's record of the name",
            Arc::new(move |n, t, m| {
                if *n == name("other.test.") && t == RecordType::DS {
                    let other = World::standard().answer_message(n, t).answers;
                    m.answers[0].data = other[0].data.clone();
                    m.authorities = own.clone();
                }
            }),
        ),
        (
            "a DS with another digest",
            Arc::new(|n, t, m| {
                if *n == name("other.test.") && t == RecordType::DS {
                    let other = World::standard().answer_message(n, t).answers;
                    m.answers[0].data = other[0].data.clone();
                }
            }),
        ),
        (
            "a broken signature over the DS",
            Arc::new(|n, t, m| {
                if *n == name("other.test.") && t == RecordType::DS {
                    let other = World::standard().answer_message(n, t).answers;
                    m.answers[1].data = other[1].data.clone();
                }
            }),
        ),
        (
            "a DS signed by its own zone",
            Arc::new(move |n, t, m| {
                if *n == name("other.test.") && t == RecordType::DS {
                    m.answers = by_itself.clone();
                }
            }),
        ),
        (
            "no DS and no proof",
            Arc::new(|n, t, m| {
                if *n == name("other.test.") && t == RecordType::DS {
                    m.answers.clear();
                    m.authorities.clear();
                }
            }),
        ),
    ];
    for (what, chain) in changes {
        let signed = answer("www.other.test", RecordType::A);
        let mut stripped = signed.clone();
        stripped.answers.retain(|r| r.record_type() != RecordType::RRSIG);
        let asked = [signed, stripped].map(|m| ("www.other.test", RecordType::A, m));
        for (got, detail) in judged(chain, asked.to_vec()).await {
            assert_eq!(got, "bogus", "{what}: {detail}");
        }
    }
    // Its DS names a key that the zone doesn't have.
    let m = answer("www.nokey.test", RecordType::A);
    let got = judged(unchanged(), vec![("www.nokey.test", RecordType::A, m)]).await;
    assert_eq!(got[0].0, "bogus", "a DS for another key");
}

/// Issue #2632: a logged answer that came without its signature is Secure when one that comes on asking again
/// fits its records and holds now. Nothing else of the fresh reply counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_logged_answer_gets_the_signature_it_came_without() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut w = Arc::into_inner(World::standard()).unwrap();
    let a = |n: u8| RData::A(A(Ipv4Addr::new(192, 0, 2, n)));
    let test = w.zones.iter_mut().find(|z| z.apex == name("test.")).unwrap();
    test.records
        .extend([10, 20].map(|n| Record::from_rdata(name("set.test."), 300, a(n))));
    let w = Arc::new(w);
    // How many of the fresh replies come without a signature or fail, and how often Core then asks.
    let never = usize::MAX;
    for (what, qname, addresses, unsigned, failed, want, asked) in [
        ("one that comes", "set.test", vec![10, 20], 0, 0, "secure", 1),
        ("one that comes late", "set.test", vec![20, 10], 2, 0, "secure", 3),
        (
            "one that comes after a failure",
            "set.test",
            vec![10, 20],
            0,
            1,
            "secure",
            2,
        ),
        (
            "one that never comes",
            "set.test",
            vec![10, 20],
            never,
            0,
            "bogus",
            3,
        ),
        ("a changed address", "set.test", vec![10, 21], 0, 0, "bogus", 3),
        ("another set", "set.test", vec![30, 40], 0, 0, "bogus", 3),
        ("a part of the set", "set.test", vec![10], 0, 0, "bogus", 3),
        ("an expired one", "www.past.test", vec![6], 0, 0, "bogus", 3),
    ] {
        let s = Setup::new(None).await;
        s.c.state.dnssec.set_trust_anchors(w.anchors());
        let count = Arc::new(AtomicUsize::new(0));
        let sent = count.clone();
        let chain: Rewrite = Arc::new(move |_, t, m| {
            if t != RecordType::A {
                return;
            }
            let n = sent.fetch_add(1, Ordering::SeqCst);
            if n < failed {
                m.answers.clear();
                m.metadata.response_code = ResponseCode::ServFail;
            } else if n < unsigned {
                m.answers.retain(|r| r.record_type() != RecordType::RRSIG);
            }
        });
        s.c.state
            .dnssec
            .set_resolver(Arc::new(Changed(ZoneResolver(w.clone()), chain)));
        let owner = name(&format!("{qname}."));
        let mut m = w.answer_message(&owner, RecordType::A);
        m.answers = addresses
            .iter()
            .map(|n| Record::from_rdata(owner.clone(), 300, a(*n)))
            .collect();
        s.post(s.logged(qname, "A", m.to_vec().unwrap(), s.c.state.clock.now()))
            .await;
        s.run().await;
        let results = s.results(qname).await;
        assert_eq!(results[0].0, want, "{what}: {}", results[0].1);
        if want == "bogus" {
            assert_eq!(results[0].1["ede"], json!(10), "{what}: as it was logged");
        }
        assert_eq!(count.load(Ordering::SeqCst), asked, "{what}");
    }

    // Several sets, and the time a signature is judged at.
    let mut w = Arc::into_inner(World::standard()).unwrap();
    let t = now();
    w.without_ds.insert(name("island.test."));
    w.zones.push(Zone {
        apex: name("island.test."),
        key: Some(Key::generate()),
        published: None,
        ds_key: None,
        window: (t - 86_400, t + 30 * 86_400),
        data_window: None,
        records: vec![Record::from_rdata(name("www.island.test."), 300, a(8))],
    });
    let mut add = |zone: &str, owner: &str, data: RData| {
        let z = w.zones.iter_mut().find(|z| z.apex == name(zone)).unwrap();
        z.records.push(Record::from_rdata(name(owner), 300, data));
    };
    add(
        "test.",
        "to-other.test.",
        RData::CNAME(CNAME(name("other.test."))),
    );
    let to = RData::CNAME(CNAME(name("www.island.test.")));
    add("test.", "to-island.test.", to);
    // Signed since half an hour ago.
    add("late.test.", "www.late.test.", a(7));
    let to = RData::CNAME(CNAME(name("www.late.test.")));
    add("late.test.", "to-www.late.test.", to);
    let to = RData::CNAME(CNAME(name("www.unsigned.test.")));
    add("test.", "to-plain.test.", to);
    let w = Arc::new(w);
    let strip = |m: &mut Message, of: &[RecordType]| {
        m.answers.retain(|r| {
            !matches!(&r.data, RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(g))
                if of.contains(&g.input().type_covered))
        });
    };
    let answer = |qname: &str, t: RecordType, of: &[RecordType]| {
        let mut m = w.answer_message(&name(&format!("{qname}.")), t);
        strip(&mut m, of);
        m
    };
    let mut other_ds = answer("to-other.test", RecordType::DS, &[RecordType::DS]);
    let i = other_ds
        .answers
        .iter()
        .position(|r| r.record_type() == RecordType::DS)
        .unwrap();
    other_ds.answers[i].data = w.signed_ds(&name("other.test."))[0].data.clone();
    let mut changed_alias = answer("to-plain.test", RecordType::A, &[RecordType::CNAME]);
    for r in &mut changed_alias.answers {
        if let RData::CNAME(to) = &mut r.data {
            to.0 = name("mail.unsigned.test.");
        } else {
            r.name = name("mail.unsigned.test.");
        }
    }
    let (ago, both) = (
        jiff::SignedDuration::from_mins(60),
        [RecordType::CNAME, RecordType::A],
    );
    let cases = [
        (
            "the end of an alias",
            "alias-www.test",
            answer("alias-www.test", RecordType::A, &both[1..]),
            None,
            "secure",
        ),
        (
            "an alias and its end",
            "alias-www.test",
            answer("alias-www.test", RecordType::A, &both),
            None,
            "secure",
        ),
        (
            "a DS behind an alias",
            "to-other.test",
            answer("to-other.test", RecordType::DS, &[RecordType::DS]),
            None,
            "secure",
        ),
        (
            "a changed DS behind an alias",
            "to-other.test",
            other_ds,
            None,
            "bogus",
        ),
        (
            "one that holds now, not then",
            "www.late.test",
            answer("www.late.test", RecordType::A, &both),
            Some(ago),
            "secure",
        ),
        (
            "an alias into an unsigned zone",
            "to-plain.test",
            answer("to-plain.test", RecordType::A, &both[..1]),
            None,
            "insecure",
        ),
        (
            "a changed alias into an unsigned zone",
            "to-plain.test",
            changed_alias,
            None,
            "bogus",
        ),
        (
            "an alias into a zone that signs but has no DS",
            "to-island.test",
            answer("to-island.test", RecordType::A, &both[..1]),
            None,
            "insecure",
        ),
        (
            "an alias whose own signature didn't hold then",
            "to-www.late.test",
            answer("to-www.late.test", RecordType::A, &both[1..]),
            Some(ago),
            "bogus",
        ),
    ];
    let s = Setup::new(None).await;
    s.c.state.dnssec.set_trust_anchors(w.anchors());
    s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(w.clone())));
    let (mut lines, mut ids) = (vec![], vec![]);
    for (_, qname, m, at, _) in &cases {
        let (line, id) = s.answer(&m.to_vec().unwrap());
        let held = Some((id.as_str(), s.c.state.clock.now() - at.unwrap_or_default()));
        let qtype = m.queries[0].query_type().to_string();
        lines.push(line);
        lines.push(s.q(qname, &qtype, "NOERROR", "allow", held, &[], json!({})));
        ids.push(id);
    }
    s.post(lines).await;
    s.run().await;
    for ((what, _, _, _, want), id) in cases.iter().zip(&ids) {
        let (got, detail) = s.result_of(id).await;
        assert_eq!(got, *want, "{what}: {detail}");
    }
}

/// A denial has no set that could be missing its signature, so it isn't asked for again: here an NXDOMAIN
/// that came without its zone's SOA.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_denial_without_its_soa_is_not_asked_for_again() {
    use hickory_proto::dnssec::rdata::DNSSECRData;
    let s = Setup::new(None).await;
    let mut m = s.world.answer_message(&name("gone.test."), RecordType::A);
    m.authorities.retain(|r| match &r.data {
        RData::DNSSEC(DNSSECRData::RRSIG(g)) => g.input().type_covered != RecordType::SOA,
        _ => r.record_type() != RecordType::SOA,
    });
    let asked = s.world.asked("gone.test.", "A");
    s.post(s.logged("gone.test", "A", m.to_vec().unwrap(), s.c.state.clock.now()))
        .await;
    s.run().await;
    assert_eq!(s.outcome("gone.test").await, "bogus");
    assert_eq!(s.world.asked("gone.test.", "A"), asked);
}

/// Serves a world, but its first `empty` replies for one name and type are NOERROR with nothing in them.
struct EmptyAtFirst {
    world: ZoneResolver,
    question: (&'static str, RecordType),
    empty: usize,
}

#[async_trait::async_trait]
impl picket_core::dnssec::validator::ChainResolver for EmptyAtFirst {
    async fn query(
        &self,
        n: &hickory_proto::rr::Name,
        t: RecordType,
    ) -> Result<Vec<u8>, picket_core::dnssec::validator::ResolveError> {
        let wire = self.world.query(n, t).await?;
        let (name, qtype) = self.question;
        if *n != name.parse().unwrap() || t != qtype {
            return Ok(wire);
        }
        if self.world.0.asked(name, &t.to_string()) > self.empty {
            return Ok(wire);
        }
        let mut m = Message::from_vec(&wire).unwrap();
        m.answers.clear();
        m.authorities.clear();
        m.metadata.response_code = ResponseCode::NoError;
        Ok(m.to_vec().unwrap())
    }
}

/// Issue #2595: a resolver that sometimes answers a zone's DNSKEY or DS query with nothing is asked again
/// at once, so that one such reply makes no alert. A zone it never has them for stays Bogus.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_key_reply_is_asked_for_again() {
    for qtype in [RecordType::DNSKEY, RecordType::DS] {
        for (empty, want) in [(0, "secure"), (1, "secure"), (4, "secure"), (usize::MAX, "bogus")] {
            let s = Setup::new(None).await;
            s.c.state.dnssec.set_resolver(Arc::new(EmptyAtFirst {
                world: ZoneResolver(s.world.clone()),
                question: ("other.test.", qtype),
                empty,
            }));
            let wire = s.world.answer(&name("www.other.test."), RecordType::A);
            s.post(s.logged("www.other.test", "A", wire, s.c.state.clock.now()))
                .await;
            if empty == usize::MAX {
                run_twice(&s).await;
            } else {
                s.run().await;
            }
            assert_eq!(s.outcome("www.other.test").await, want, "{qtype}, {empty} empty");
            if want == "secure" {
                assert_eq!(
                    s.world.asked("other.test.", &qtype.to_string()),
                    empty + 1,
                    "{qtype}"
                );
            }
        }
    }
}

/// A resolver may answer a zone's DNSKEY or DS query with nothing five times in a row for a zone that has them.
/// So a Bogus answer that rests on such replies is checked once more, some time later, before it raises an
/// alert. What is wrong while the keys are there raises one at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_whose_keys_did_not_come_is_checked_once_more_before_the_alert() {
    let alerts = "SELECT count(*) FROM alerts WHERE kind = 'dnssec_bogus'";
    for (zone, qtype, empty, forged, want) in [
        ("other.test.", RecordType::DNSKEY, 5, false, "secure"),
        ("other.test.", RecordType::DS, 5, false, "secure"),
        ("test.", RecordType::DNSKEY, 5, false, "secure"),
        ("other.test.", RecordType::DNSKEY, 5, true, "bogus"),
        ("other.test.", RecordType::DNSKEY, usize::MAX, false, "bogus"),
        ("other.test.", RecordType::DS, usize::MAX, false, "bogus"),
        ("other.test.", RecordType::DNSKEY, 0, true, "bogus"),
    ] {
        let case = format!("{zone} {qtype}, {empty} empty, forged: {forged}");
        let s = Setup::new(None).await;
        s.c.state.dnssec.set_resolver(Arc::new(EmptyAtFirst {
            world: ZoneResolver(s.world.clone()),
            question: (zone, qtype),
            empty,
        }));
        let owner = name("www.other.test.");
        let mut m = s.world.answer_message(&owner, RecordType::A);
        if forged {
            m.answers[0].data = RData::A(A(Ipv4Addr::new(203, 0, 113, 9)));
        }
        let at = s.c.state.clock.now();
        s.post(s.logged("www.other.test", "A", m.to_vec().unwrap(), at))
            .await;
        s.run().await;
        if empty > 0 {
            let ended = s.results("www.other.test").await;
            assert!(ended.is_empty(), "{case}: it waits: {ended:?}");
            assert_eq!(s.sql::<i64>(alerts).await, 0, "{case}");
            let next: String = s.sql("SELECT next_at FROM dnssec_queue").await;
            let wait = next.parse::<Timestamp>().unwrap().duration_since(at);
            assert!((20..60).contains(&wait.as_secs()), "{case}: {wait}");
            due_now(&s, "dnssec_queue").await;
            s.run().await;
        }
        assert_eq!(s.outcome("www.other.test").await, want, "{case}");
        assert_eq!(s.sql::<i64>(alerts).await, i64::from(want == "bogus"), "{case}");
    }
    // What Core asks itself isn't checked again: the next reply may be another one.
    let s = Setup::new(None).await;
    s.c.state.dnssec.set_resolver(Arc::new(EmptyAtFirst {
        world: ZoneResolver(s.world.clone()),
        question: ("other.test.", RecordType::DNSKEY),
        empty: usize::MAX,
    }));
    s.post(vec![s.q(
        "www.other.test",
        "A",
        "NOERROR",
        "allow",
        None,
        &[],
        json!({}),
    )])
    .await;
    s.run().await;
    assert_eq!(s.outcome("www.other.test").await, "bogus");
    assert_eq!(s.sql::<i64>(alerts).await, 1);
}

/// The keys that didn't come may be those of a zone that only an alias leads to, and a signature that is wrong
/// doesn't wait for an empty reply about another name.
#[tokio::test]
async fn empty_key_replies_count_where_the_answer_needs_the_keys() {
    use picket_core::dnssec::validator::{Limits, Outcome};
    let mut w = Arc::into_inner(World::standard()).unwrap();
    let window = w.zones[0].window;
    let zone = |apex: &str, key, records| Zone {
        apex: name(apex),
        key,
        published: None,
        ds_key: None,
        window,
        data_window: None,
        records,
    };
    let record = |owner: &str, data| Record::from_rdata(name(owner), 300, data);
    let address = record("www.cdn.net.", RData::A(A(Ipv4Addr::new(192, 0, 2, 70))));
    w.zones.push(zone("net.", Some(Key::generate()), vec![]));
    w.zones.push(zone("cdn.net.", None, vec![address]));
    let test = w.zones.iter_mut().find(|z| z.apex == name("test.")).unwrap();
    let alias = RData::CNAME(CNAME(name("www.cdn.net.")));
    test.records.push(record("to-cdn.test.", alias));
    let w = Arc::new(w);
    let honest = w.answer_message(&name("to-cdn.test."), RecordType::A);
    let mut forged = w.answer_message(&name("www.other.test."), RecordType::A);
    forged.answers[0].data = RData::A(A(Ipv4Addr::new(203, 0, 113, 9)));
    for (m, zone, qtype, want, again) in [
        (&honest, "none.test.", RecordType::DS, Outcome::Insecure, false),
        (&honest, "net.", RecordType::DNSKEY, Outcome::Bogus, true),
        (&honest, "net.", RecordType::DS, Outcome::Bogus, true),
        (&forged, "www.other.test.", RecordType::DS, Outcome::Bogus, false),
    ] {
        let empty: Rewrite = Arc::new(move |n, t, m| {
            // The NS reply leaves open whether a zone starts there, so that its DS is asked for.
            if *n == name(zone) && (t == qtype || (qtype == RecordType::DS && t == RecordType::NS)) {
                m.answers.clear();
                m.authorities.clear();
                m.metadata.response_code = ResponseCode::NoError;
            }
        });
        let v = checked(&w, &m.to_vec().unwrap(), Limits::default(), empty).await;
        let got = (v.outcome, &v.failed, v.chain_unfit);
        assert_eq!(
            got,
            (Some(want), &None, again),
            "{zone} {qtype}: {:?} {:?}",
            v.zone,
            v.proof
        );
    }
}

/// The first `old` replies about `question` carry the signatures of `test.` as they were at `window`. With
/// `nsec3` they deny the DS by an NSEC3, and only its signature is that old.
fn signed_before(
    w: &Arc<World>,
    (qname, qtype): (&'static str, RecordType),
    nsec3: bool,
    window: (u32, u32),
    old: usize,
) -> Rewrite {
    use hickory_proto::dnssec::rdata::DNSSECRData;
    let world = w.clone();
    Arc::new(move |n, t, m| {
        if *n != name(qname) || t != qtype {
            return;
        }
        let test = name("test.");
        if nsec3 {
            m.authorities
                .retain(|r| r.name == test && r.record_type() != RecordType::NSEC);
            m.authorities.retain(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(g)) => g.input().type_covered == RecordType::SOA,
                _ => true,
            });
            assert_eq!(m.authorities.len(), 2, "the SOA and its signature: {m}");
            m.authorities
                .extend(world.nsec3_at(&test, n, Some(&[RecordType::NS])));
        }
        if world.asked(qname, &t.to_string()) > old {
            return;
        }
        let z = world.zones.iter().find(|z| z.apex == test).unwrap();
        let before = Zone {
            apex: z.apex.clone(),
            key: z.key.clone(),
            published: None,
            ds_key: None,
            window,
            data_window: Some(window),
            records: vec![],
        };
        for section in [&mut m.answers, &mut m.authorities] {
            let sets = section.clone();
            for r in section.iter_mut() {
                let RData::DNSSEC(DNSSECRData::RRSIG(g)) = &r.data else {
                    continue;
                };
                let of = g.input().type_covered;
                if nsec3 && of == RecordType::SOA {
                    continue;
                }
                let set: Vec<Record> = sets
                    .iter()
                    .filter(|s| s.name == r.name && s.record_type() == of)
                    .cloned()
                    .collect();
                *r = World::sign(&before, &r.name, &set).unwrap();
            }
        }
    })
}

/// A resolver may go on giving a DS or a proof whose signature ended shortly before, beside newer ones. So
/// such a reply is asked for again, and an answer that is Bogus for it is checked once more before the alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signature_that_has_just_ended_is_asked_for_again() {
    let t = now();
    let recent = (t - 20 * 86_400, t - 2 * 3600);
    let long_ago = (t - 20 * 86_400, t - 3 * 86_400);
    let denial = ("unsigned.test.", RecordType::DS);
    let signed = ("other.test.", RecordType::DS);
    // How many old replies come first, and whether the alert waits for a second check.
    for (qname, question, nsec3, window, old, waits, want) in [
        ("www.unsigned.test", denial, true, recent, 1, false, "insecure"),
        ("www.unsigned.test", denial, true, recent, 5, true, "insecure"),
        (
            "www.unsigned.test",
            denial,
            true,
            recent,
            usize::MAX,
            true,
            "bogus",
        ),
        ("www.unsigned.test", denial, false, recent, 1, false, "insecure"),
        ("www.unsigned.test", denial, false, recent, 5, true, "insecure"),
        (
            "www.unsigned.test",
            denial,
            false,
            recent,
            usize::MAX,
            true,
            "bogus",
        ),
        (
            "www.unsigned.test",
            denial,
            false,
            long_ago,
            usize::MAX,
            false,
            "bogus",
        ),
        ("www.other.test", signed, false, recent, 4, false, "secure"),
        ("www.other.test", signed, false, recent, 5, true, "secure"),
        ("www.other.test", signed, false, recent, usize::MAX, true, "bogus"),
    ] {
        let case = format!(
            "{question:?}, nsec3: {nsec3}, {old} old replies until {}",
            window.1
        );
        let s = Setup::new(None).await;
        let chain = signed_before(&s.world, question, nsec3, window, old);
        s.c.state
            .dnssec
            .set_resolver(Arc::new(Changed(ZoneResolver(s.world.clone()), chain)));
        let wire = s.world.answer(&name(&format!("{qname}.")), RecordType::A);
        s.post(s.logged(qname, "A", wire, s.c.state.clock.now())).await;
        s.run().await;
        if waits {
            let ended = s.results(qname).await;
            assert!(ended.is_empty(), "{case}: it waits: {ended:?}");
            due_now(&s, "dnssec_queue").await;
            s.run().await;
        }
        let r = s.results(qname).await;
        assert_eq!(r[0].0, want, "{case}: {r:?}");
        if want == "bogus" {
            assert_eq!(r[0].1["ede"], json!(7), "{case}: {r:?}");
        }
        let alerts: i64 = s
            .sql("SELECT count(*) FROM alerts WHERE kind = 'dnssec_bogus'")
            .await;
        assert_eq!(alerts, i64::from(want == "bogus"), "{case}");
    }
}

/// What a chain query that gets no records leads to, in one place. A failure or a refusal says nothing, so the
/// check is tried again, and ends as Indeterminate when that goes on. An empty reply to a DNSKEY or DS query is
/// asked for again at once; when all are empty the zone has none, which is Bogus. That goes for the DS that is
/// asked for where an empty NS reply leaves open whether a zone starts at the name, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_refused_and_empty_replies_lead_to_a_retry_or_a_verdict() {
    use ResponseCode::{Refused, ServFail};
    let (keys, ds, cut) = (
        ("www.other.test", "other.test.", RecordType::DNSKEY),
        ("www.other.test", "other.test.", RecordType::DS),
        ("www.unsigned.test", "unsigned.test.", RecordType::DS),
    );
    // The replies: so many empty ones, then this rcode, or the world's own reply.
    for ((qname, zone, qtype), empty, then, want) in [
        (keys, 0, Some(ServFail), "retry"),
        (keys, 0, Some(Refused), "retry"),
        (keys, 1, Some(ServFail), "retry"),
        (keys, 1, Some(Refused), "retry"),
        (keys, 1, None, "secure"),
        (keys, usize::MAX, None, "bogus"),
        (ds, 0, Some(ServFail), "retry"),
        (ds, 1, Some(ServFail), "retry"),
        (ds, 1, Some(Refused), "retry"),
        (ds, 1, None, "secure"),
        (ds, usize::MAX, None, "bogus"),
        (cut, 0, Some(ServFail), "retry"),
        (cut, 0, Some(Refused), "retry"),
        (cut, 0, None, "insecure"),
        (cut, 1, Some(ServFail), "retry"),
        (cut, 1, None, "insecure"),
        (cut, usize::MAX, None, "bogus"),
    ] {
        let case = format!("{zone} {qtype}, {empty} empty, then {then:?}");
        let s = Setup::new(None).await;
        let world = s.world.clone();
        let chain: Rewrite = Arc::new(move |n, t, m| {
            let rcode = if *n == name(zone) && t == qtype {
                match world.asked(zone, &t.to_string()) > empty {
                    true => then,
                    false => Some(ResponseCode::NoError),
                }
            } else {
                // The zone's NS reply shows no cut.
                (*n == name("unsigned.test.") && t == RecordType::NS).then_some(ResponseCode::NoError)
            };
            if let Some(rcode) = rcode {
                m.answers.clear();
                m.authorities.clear();
                m.metadata.response_code = rcode;
            }
        });
        s.c.state
            .dnssec
            .set_resolver(Arc::new(Changed(ZoneResolver(s.world.clone()), chain)));
        let wire = s.world.answer(&name(&format!("{qname}.")), RecordType::A);
        s.post(s.logged(qname, "A", wire, s.c.state.clock.now())).await;
        s.run().await;
        if want == "retry" {
            assert!(s.results(qname).await.is_empty(), "{case}: it waits for a retry");
            s.c.state
                .db
                .write(|db| Ok::<_, anyhow::Error>(db.execute("UPDATE dnssec_queue SET attempts = 9", [])?))
                .await
                .unwrap();
            due_now(&s, "dnssec_queue").await;
            s.run().await;
            assert_eq!(s.outcome(qname).await, "indeterminate", "{case}: at last");
        } else {
            if want == "bogus" {
                due_now(&s, "dnssec_queue").await;
                s.run().await;
            }
            assert_eq!(s.outcome(qname).await, want, "{case}");
        }
    }
}

/// A Bogus answer stays Bogus when its second judgement can't tell whether a zone starts at its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bogus_answer_stays_bogus_when_its_second_judgement_finds_no_cut() {
    let s = Setup::new(None).await;
    let chain: Rewrite = Arc::new(|n, t, m| {
        if *n == name("www.other.test.") && matches!(t, RecordType::NS | RecordType::DS) {
            m.answers.clear();
            m.authorities.clear();
            m.metadata.response_code = match t {
                RecordType::DS => ResponseCode::ServFail,
                _ => ResponseCode::NoError,
            };
        }
    });
    s.c.state
        .dnssec
        .set_resolver(Arc::new(Changed(ZoneResolver(s.world.clone()), chain)));
    let mut m = s.world.answer_message(&name("www.other.test."), RecordType::A);
    for r in &mut m.answers {
        if let RData::A(a) = &mut r.data {
            *a = A(Ipv4Addr::new(192, 0, 2, 66));
        }
    }
    s.post(s.logged("www.other.test", "A", m.to_vec().unwrap(), s.c.state.clock.now()))
        .await;
    s.run().await;
    assert_eq!(s.outcome("www.other.test").await, "bogus");
}

/// A DS denied from further up is judged by itself after the verdict. When that can't run, the check is tried
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ds_denial_that_could_not_be_judged_is_tried_again() {
    use hickory_proto::rr::rdata::NS;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let w = World::standard();
    let test = name("test.");
    let proof = [
        w.nsec3_at(&test, &name("ent.test."), Some(&[])),
        w.nsec3_at(&test, &name("u.ent.test."), None),
    ]
    .concat();
    // How often the zone's keys are asked for, the last time for that judgement; then that one fails.
    let mut last = usize::MAX;
    for want in ["insecure", "retry"] {
        let s = Setup::new(None).await;
        s.c.state.dnssec.set_trust_anchors(w.anchors());
        let asked = Arc::new(AtomicUsize::new(0));
        let (count, proof) = (asked.clone(), proof.clone());
        let chain: Rewrite = Arc::new(move |n, t, m| {
            if *n == name("test.") && t == RecordType::DNSKEY {
                // Not to be cached.
                m.answers.iter_mut().for_each(|r| r.ttl = 0);
                if count.fetch_add(1, Ordering::SeqCst) + 1 >= last {
                    m.answers.clear();
                    m.metadata.response_code = ResponseCode::ServFail;
                }
            } else if *n == name("u.ent.test.") && matches!(t, RecordType::NS | RecordType::DS) {
                m.metadata.response_code = ResponseCode::NoError;
                (m.answers, m.authorities) = if t == RecordType::DS {
                    (vec![], proof.clone())
                } else {
                    let ns = RData::NS(NS(name("ns.test.")));
                    (vec![Record::from_rdata(n.clone(), 300, ns)], vec![])
                };
            }
        });
        s.c.state
            .dnssec
            .set_resolver(Arc::new(Changed(ZoneResolver(w.clone()), chain)));
        let mut m = w.answer_message(&name("u.ent.test."), RecordType::A);
        m.metadata.response_code = ResponseCode::NoError;
        let a = RData::A(A(Ipv4Addr::new(192, 0, 2, 61)));
        m.answers = vec![Record::from_rdata(name("u.ent.test."), 300, a)];
        m.authorities.clear();
        s.post(s.logged("u.ent.test", "A", m.to_vec().unwrap(), s.c.state.clock.now()))
            .await;
        s.run().await;
        if want == "retry" {
            assert!(s.results("u.ent.test").await.is_empty(), "it waits for a retry");
        } else {
            assert_eq!(s.outcome("u.ent.test").await, want);
            last = asked.load(Ordering::SeqCst);
        }
    }
}

/// A client's own NS question for an unsigned zone that doesn't show its NS records: the search for the zone
/// asks for itself, so the answer is Insecure as any other of the zone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ns_question_for_a_zone_without_ns_records_is_insecure() {
    let zone = name("unsigned.test.");
    let soa = SOA::new(name("ns.test."), name("h.test."), 1, 3600, 600, 86_400, 60);
    let to = RData::CNAME(CNAME(name("elsewhere.unsigned.test.")));
    for (what, answers, authorities) in [
        (
            "its SOA",
            vec![],
            vec![Record::from_rdata(zone.clone(), 300, RData::SOA(soa))],
        ),
        ("nothing", vec![], vec![]),
        (
            "an alias",
            vec![Record::from_rdata(zone.clone(), 300, to)],
            vec![],
        ),
    ] {
        for held in [true, false] {
            let s = Setup::new(None).await;
            let (answers, authorities) = (answers.clone(), authorities.clone());
            let mut m = s.world.answer_message(&zone, RecordType::NS);
            (m.answers, m.authorities) = (answers.clone(), authorities.clone());
            let chain: Rewrite = Arc::new(move |n, t, m| {
                if *n == name("unsigned.test.") && t == RecordType::NS {
                    (m.answers, m.authorities) = (answers.clone(), authorities.clone());
                }
            });
            s.c.state
                .dnssec
                .set_resolver(Arc::new(Changed(ZoneResolver(s.world.clone()), chain)));
            // The answer from the log, or fetched by Core as the log doesn't hold it.
            let lines = if held {
                s.logged("unsigned.test", "NS", m.to_vec().unwrap(), s.c.state.clock.now())
            } else {
                vec![s.q(
                    "unsigned.test",
                    "NS",
                    "NOERROR",
                    "allow",
                    None,
                    &[],
                    json!({"truncated": true}),
                )]
            };
            s.post(lines).await;
            s.run().await;
            assert_eq!(
                s.outcome("unsigned.test").await,
                "insecure",
                "{what}, held: {held}"
            );
        }
    }
}

/// Issue #2595: a zone whose keys never come is Bogus also for an answer that needs them many times. Were
/// each of its empty replies asked for again, the check would run out of requests and end without a verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_zone_without_keys_stays_bogus_however_often_they_are_needed() {
    let s = Setup::new(None).await;
    s.c.state.dnssec.set_resolver(Arc::new(EmptyAtFirst {
        world: ZoneResolver(s.world.clone()),
        question: ("test.", RecordType::DNSKEY),
        empty: usize::MAX,
    }));
    // An alias to a denial in the same zone, its signatures twice, as in a key rollover.
    let mut m = s.world.answer_message(&name("alias-nx.test."), RecordType::A);
    for section in [&mut m.answers, &mut m.authorities] {
        let mut second = section.clone();
        second.retain(|r| r.record_type() == RecordType::RRSIG);
        for r in &mut second {
            r.ttl -= 1;
            if let RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(g)) = &r.data {
                let mut input = g.input().clone();
                input.key_tag ^= 1;
                r.data = RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(
                    hickory_proto::dnssec::rdata::RRSIG::from_sig(input, g.sig().to_vec()),
                ));
            }
        }
        section.extend(second);
    }
    s.post(s.logged("alias-nx.test", "A", m.to_vec().unwrap(), s.c.state.clock.now()))
        .await;
    run_twice(&s).await;
    assert_eq!(s.outcome("alias-nx.test").await, "bogus");
    let asked = s.world.asked("test.", "DNSKEY");
    assert_eq!(
        asked, 10,
        "the question and its four retries, once for each of the two checks"
    );
}

/// Recorded replies, a file of them. A query it doesn't hold fails.
struct Recorded(&'static str);

const UNSIGNED: &str = include_str!("dnssec_unsigned_replies.txt");
const PARENT_SOA: &str = include_str!("dnssec_parent_soa_replies.txt");
const ALIAS_APEX: &str = include_str!("dnssec_alias_apex_replies.txt");
const ALIAS_DS: &str = include_str!("dnssec_alias_ds_replies.txt");

/// When a file's replies were recorded, from its first line.
fn recorded_at(file: &str) -> Timestamp {
    let line = file.lines().next().unwrap();
    line.rsplit(' ').next().unwrap().parse().unwrap()
}

fn recorded(file: &str, n: &str, t: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    file.lines()
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .find(|f| f[0] == n && f[1] == t)
        .map(|f| base64::engine::general_purpose::STANDARD.decode(f[2]).unwrap())
}

#[async_trait::async_trait]
impl picket_core::dnssec::validator::ChainResolver for Recorded {
    async fn query(
        &self,
        n: &hickory_proto::rr::Name,
        t: RecordType,
    ) -> Result<Vec<u8>, picket_core::dnssec::validator::ResolveError> {
        let (n, t) = (n.to_lowercase().to_string(), t.to_string());
        recorded(self.0, &n, &t).ok_or_else(|| {
            picket_core::dnssec::validator::ResolveError::Failed(format!("not recorded: {n} {t}"))
        })
    }
}

/// An NXDOMAIN needs the verified SOA of its zone, also for an alias's target and in a reply that core
/// fetched itself. An empty NOERROR is proved without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_nxdomain_needs_its_zones_soa() {
    let mut w = Arc::into_inner(World::standard()).unwrap();
    let test = w.zones.iter_mut().find(|z| z.apex == name("test.")).unwrap();
    let soa = SOA::new(
        name("ns.test."),
        name("hostmaster.test."),
        1,
        3600,
        600,
        86_400,
        60,
    );
    test.records
        .push(Record::from_rdata(name("w.test."), 300, RData::SOA(soa)));
    let w = Arc::new(w);
    let covers = |r: &Record, t: RecordType| {
        matches!(&r.data, RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(g))
            if g.input().type_covered == t)
    };
    let soa = |r: &Record| r.record_type() == RecordType::SOA || covers(r, RecordType::SOA);
    let denial = |n: &str, t: RecordType| w.answer_message(&name(n), t);
    let without = |mut m: Message| {
        m.authorities.retain(|r| !soa(r));
        m
    };
    let unsigned = |mut m: Message| {
        m.authorities.retain(|r| !covers(r, RecordType::SOA));
        m
    };
    let mut other = without(denial("gone.test.", RecordType::A));
    other.authorities.extend(
        denial("gone.other.test.", RecordType::A)
            .authorities
            .into_iter()
            .filter(soa),
    );
    // `w.test.` is a name in test., with an SOA record of its own.
    let mut no_zone = without(denial("gone4.w.test.", RecordType::A));
    no_zone
        .authorities
        .extend(w.answer_message(&name("w.test."), RecordType::SOA).answers);
    // Such an SOA before the zone's own.
    let mut two_soas = no_zone.clone();
    let of_zone = denial("gone6.w.test.", RecordType::A);
    two_soas.queries = of_zone.queries.clone();
    two_soas
        .authorities
        .extend(of_zone.authorities.into_iter().filter(soa));
    let mut beside = without(denial("gone5.test.", RecordType::A));
    beside.answers = w.answer_message(&name("www.test."), RecordType::A).answers;
    let mut expanded = w.answer_message(&name("a.wdata.test."), RecordType::A);
    expanded.queries = vec![Query::query(name("bits.test."), RecordType::A)];
    let cases = [
        ("NXDOMAIN", denial("gone.test.", RecordType::A), "secure"),
        ("NODATA", denial("www.test.", RecordType::AAAA), "secure"),
        (
            "NODATA of an empty name",
            denial("ent.test.", RecordType::A),
            "secure",
        ),
        (
            "NXDOMAIN behind an alias",
            denial("alias-nx.test.", RecordType::A),
            "secure",
        ),
        (
            "NODATA, no SOA",
            without(denial("mail.test.", RecordType::AAAA)),
            "secure",
        ),
        (
            "NXDOMAIN, no SOA",
            without(denial("gone1.test.", RecordType::A)),
            "bogus",
        ),
        (
            "NXDOMAIN, an unsigned SOA",
            unsigned(denial("gone2.test.", RecordType::A)),
            "bogus",
        ),
        ("NXDOMAIN, another zone's SOA", other, "bogus"),
        ("NXDOMAIN, an SOA of no zone", no_zone, "bogus"),
        ("NXDOMAIN, an SOA of no zone and its own", two_soas, "bogus"),
        ("NXDOMAIN beside an answer, no SOA", beside, "bogus"),
        ("another name's answer", expanded, "bogus"),
        (
            "NODATA of an empty name, no SOA",
            without(denial("ent.test.", RecordType::MX)),
            "secure",
        ),
        (
            "NXDOMAIN behind an alias, no SOA",
            without(denial("alias-nx.test.", RecordType::MX)),
            "bogus",
        ),
    ];
    for (what, m, want) in cases {
        let q = m.queries[0].clone();
        let (qname, qtype) = (q.name().to_string(), q.query_type().to_string());
        let qname = qname.trim_end_matches('.');
        let s = Setup::new(None).await;
        s.c.state.dnssec.set_trust_anchors(w.anchors());
        s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(w.clone())));
        s.post(s.logged(qname, &qtype, m.to_vec().unwrap(), s.c.state.clock.now()))
            .await;
        s.run().await;
        assert_eq!(s.outcome(qname).await, want, "{what}");
    }
    // Core's own query gets such a reply.
    let s = Setup::new(None).await;
    s.c.state.dnssec.set_trust_anchors(w.anchors());
    let chain: Rewrite = Arc::new(|n, t, m| {
        if t == RecordType::A && *n == name("gone3.test.") {
            m.authorities.retain(|r| {
                r.record_type() == RecordType::NSEC
                    || matches!(&r.data, RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(g))
                        if g.input().type_covered == RecordType::NSEC)
            });
        }
    });
    s.c.state
        .dnssec
        .set_resolver(Arc::new(Changed(ZoneResolver(w.clone()), chain)));
    s.post(vec![fallback(&s, "gone3.test")]).await;
    s.run().await;
    assert_eq!(s.outcome("gone3.test").await, "bogus", "a reply core fetched");
}

/// A denial by NSEC3 is judged by what it proves, also with more iterations than are recommended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_nsec3_denial_with_many_iterations_has_to_prove_it() {
    let w = World::standard();
    let types = [
        RecordType::SOA,
        RecordType::NS,
        RecordType::DNSKEY,
        RecordType::MX,
        RecordType::RRSIG,
    ];
    let cases = [
        ("NXDOMAIN", "gone.test.", RecordType::A, 150, "secure"),
        ("NODATA", "test.", RecordType::A, 150, "secure"),
        ("NXDOMAIN for a DS", "a.gone.test.", RecordType::DS, 0, "secure"),
        ("NODATA of a type it lists", "test.", RecordType::MX, 150, "bogus"),
        ("few iterations", "test.", RecordType::MX, 5, "bogus"),
        ("too many iterations", "gone.test.", RecordType::A, 501, "bogus"),
    ];
    for (what, qname, qtype, iterations, want) in cases {
        let mut m = w.answer_message(&name(qname), qtype);
        m.authorities.retain(|r| r.name == name("test."));
        m.authorities.retain(|r| {
            r.record_type() == RecordType::SOA
                || matches!(&r.data, RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(g))
                    if g.input().type_covered == RecordType::SOA)
        });
        m.authorities
            .extend(w.nsec3_of_apex(&name("test."), iterations, &types));
        let s = Setup::new(None).await;
        s.c.state.dnssec.set_trust_anchors(w.anchors());
        s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(w.clone())));
        let qname = qname.trim_end_matches('.');
        s.post(s.logged(
            qname,
            &qtype.to_string(),
            m.to_vec().unwrap(),
            s.c.state.clock.now(),
        ))
        .await;
        s.run().await;
        assert_eq!(s.outcome(qname).await, want, "{what}");
    }
}

/// A DS reply counts for the name it was asked for, and an NSEC3 denial of a DS only from the zone right
/// above that name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ds_reply_counts_only_for_its_name_and_from_its_parent() {
    use hickory_proto::rr::rdata::NS;
    let (deleg, signed) = ([RecordType::NS], [RecordType::NS, RecordType::DS]);
    let w = World::standard();
    let test = name("test.");
    let at = |n: &str, types: Option<&[RecordType]>| w.nsec3_at(&test, &name(n), types);
    let mut other = w.signed_ds(&name("nokey.test."));
    let alias = |to: &str| Record::from_rdata(name("www.other.test."), 300, RData::CNAME(CNAME(name(to))));
    other.insert(0, alias("nokey.test."));
    let cases = [
        ("another name's DS", "www.other.test.", other, vec![], "bogus"),
        (
            "the parent's opt-out range",
            "u.test.",
            vec![],
            at("u.test.", None),
            "insecure",
        ),
        (
            "an empty name between",
            "u.ent.test.",
            vec![],
            [at("ent.test.", Some(&[])), at("u.ent.test.", None)].concat(),
            "insecure",
        ),
        (
            "an unsigned delegation of its own",
            "u.ent.test.",
            vec![],
            at("u.ent.test.", Some(&deleg)),
            "insecure",
        ),
        (
            "no proof of what is between",
            "www.other.test.",
            vec![],
            at("www.other.test.", None),
            "bogus",
        ),
        (
            "no proof of what is between, beside an answer",
            "www.other.test.",
            w.answer_message(&name("mail.test."), RecordType::A).answers,
            at("www.other.test.", None),
            "bogus",
        ),
        (
            "a signed zone between",
            "www.other.test.",
            vec![],
            [at("other.test.", Some(&signed)), at("www.other.test.", None)].concat(),
            "bogus",
        ),
    ];
    for (what, q, answers, authorities, want) in cases {
        let s = Setup::new(None).await;
        s.c.state.dnssec.set_trust_anchors(w.anchors());
        let cut = name(q);
        let chain: Rewrite = Arc::new(move |n, t, m| {
            if *n != cut || !matches!(t, RecordType::NS | RecordType::DS) {
                return;
            }
            m.metadata.response_code = ResponseCode::NoError;
            (m.answers, m.authorities) = if t == RecordType::DS {
                (answers.clone(), authorities.clone())
            } else {
                let ns = RData::NS(NS(name("ns.test.")));
                (vec![Record::from_rdata(n.clone(), 300, ns)], vec![])
            };
        });
        s.c.state
            .dnssec
            .set_resolver(Arc::new(Changed(ZoneResolver(w.clone()), chain)));
        let mut m = w.answer_message(&name(q), RecordType::A);
        m.metadata.response_code = ResponseCode::NoError;
        m.answers = vec![Record::from_rdata(
            name(q),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 60))),
        )];
        m.authorities.clear();
        let q = q.trim_end_matches('.');
        s.post(s.logged(q, "A", m.to_vec().unwrap(), s.c.state.clock.now()))
            .await;
        s.run().await;
        assert_eq!(s.outcome(q).await, want, "{what}");
    }
}

/// A wildcard's answer needs an NSEC3 that covers the next name below the wildcard's parent, whatever else
/// is in the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wildcards_answer_needs_the_next_closer_name_covered() {
    let w = World::standard();
    let q = name("x.y.wdata.test.");
    let more = w.answer_message(&name("www.other.test."), RecordType::A).answers;
    for (what, covered, before, want) in [
        ("covered", "y.wdata.test.", vec![], "secure"),
        ("not covered", "x.y.wdata.test.", vec![], "bogus"),
        (
            "not covered, and another answer",
            "x.y.wdata.test.",
            more,
            "bogus",
        ),
    ] {
        let mut m = w.answer_message(&q, RecordType::A);
        let own = std::mem::replace(&mut m.answers, before);
        m.answers.extend(own);
        m.authorities = w.nsec3_at(&name("test."), &name(covered), None);
        let s = Setup::new(None).await;
        s.c.state.dnssec.set_trust_anchors(w.anchors());
        s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(w.clone())));
        s.post(s.logged("x.y.wdata.test", "A", m.to_vec().unwrap(), s.c.state.clock.now()))
            .await;
        s.run().await;
        assert_eq!(s.outcome("x.y.wdata.test").await, want, "{what}");
    }
}

/// Issue #2590: real replies for unsigned names that raised a false alert, under the real root keys: zones
/// that answer NS with nothing at all, and an empty name in an NSEC3 opt-out range.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_unsigned_names_with_odd_replies_are_insecure() {
    let time = picket_core::clock::ManualTime::starting_at("2026-12-26T11:03:00Z".parse().unwrap());
    let s = Setup::with_time(None, Some(&time)).await;
    s.c.state
        .dnssec
        .set_trust_anchors(hickory_proto::dnssec::TrustAnchors::default());
    s.c.state.dnssec.set_resolver(Arc::new(Recorded(UNSIGNED)));
    for qname in REAL {
        let wire = recorded(UNSIGNED, &format!("{qname}."), "A").unwrap();
        s.post(s.logged(qname, "A", wire, time.now())).await;
        s.run().await;
        let r = s.results(qname).await;
        assert_eq!(r.len(), 1, "{qname}: {r:?}");
        assert_eq!(r[0].0, "insecure", "{qname}: {}", r[0].1);
    }
}

/// Issue #2598: a DS query that fails leaves open whether the zone is signed, so the check is retried and
/// raises no alert: where the zone answers NS with its own SOA, and where with an alias.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_ds_query_raises_no_alert() {
    for alias in [false, true] {
        let s = Setup::new(None).await;
        let chain: Rewrite = Arc::new(move |n, t, m| {
            if *n == name("unsigned.test.") && t == RecordType::NS {
                m.answers.clear();
                m.authorities.clear();
                if alias {
                    let to = RData::CNAME(CNAME(name("elsewhere.example.")));
                    m.answers = vec![Record::from_rdata(n.clone(), 300, to)];
                } else {
                    let soa = SOA::new(name("ns.test."), name("h.test."), 1, 3600, 600, 86_400, 60);
                    m.authorities = vec![Record::from_rdata(n.clone(), 300, RData::SOA(soa))];
                }
            }
            if *n == name("unsigned.test.") && t == RecordType::DS {
                m.authorities.clear();
                m.metadata.response_code = ResponseCode::ServFail;
            }
        });
        s.c.state
            .dnssec
            .set_resolver(Arc::new(Changed(ZoneResolver(s.world.clone()), chain)));
        let wire = s.world.answer(&name("www.unsigned.test."), RecordType::A);
        s.post(s.logged("www.unsigned.test", "A", wire, s.c.state.clock.now()))
            .await;
        s.run().await;
        let results = s.results("www.unsigned.test").await;
        assert!(results.is_empty(), "alias {alias}: it waits for a retry");
        assert_eq!(picket_core::dnssec::queue_depth(&s.c.state).await.unwrap(), 1);
    }
}

/// Issue #2598: the DS is asked for only where an NS reply leaves the cut open, once for each such name. A
/// long name in an unsigned zone whose server answers every name with nothing stays within one check's 64.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn looking_for_the_cut_costs_few_queries() {
    // 24 labels below `unsigned.test.`, as an IPv6 address has under a provider's zone.
    let long = format!("{}unsigned.test", "a.".repeat(24));
    let silent: Rewrite = Arc::new(|n, t, m| {
        let below = name("unsigned.test.").zone_of(n);
        if below && (t == RecordType::NS || *n != name("unsigned.test.")) {
            m.answers.clear();
            m.authorities.clear();
            m.metadata.response_code = ResponseCode::NoError;
        }
    });
    let denying: Rewrite = Arc::new({
        let silent = silent.clone();
        move |n, t, m| {
            silent(n, t, m);
            if name("unsigned.test.").zone_of(n) && *n != name("unsigned.test.") {
                m.metadata.response_code = ResponseCode::NXDomain;
            }
        }
    });
    let ordinary: Rewrite = Arc::new(|_, _, _| {});
    // The labels, and the cut itself where no NS record shows it, or for hickory.
    for (what, chain, ds) in [
        ("ordinary replies", ordinary, 1),
        ("empty replies", silent, 25),
        ("empty NXDOMAIN replies", denying, 25),
    ] {
        let s = Setup::new(None).await;
        s.c.state
            .dnssec
            .set_resolver(Arc::new(Changed(ZoneResolver(s.world.clone()), chain)));
        let mut m = s.world.answer_message(&name(&format!("{long}.")), RecordType::A);
        m.metadata.response_code = ResponseCode::NoError;
        m.answers = vec![Record::from_rdata(
            name(&format!("{long}.")),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 50))),
        )];
        // Its authority section has hickory walk up the name once more.
        m.authorities = s
            .world
            .answer_message(&name("unsigned.test."), RecordType::NS)
            .answers;
        s.post(s.logged(&long, "A", m.to_vec().unwrap(), s.c.state.clock.now()))
            .await;
        s.run().await;
        assert_eq!(s.outcome(&long).await, "insecure", "{what}");
        let asked = s.world.asked.lock().unwrap().clone();
        let count = asked
            .iter()
            .filter(|(n, t)| t == "DS" && n.ends_with("unsigned.test."))
            .count();
        assert_eq!(count, ds, "{what}: {asked:?}");
        assert!(asked.len() < 64, "{what}: {}", asked.len());
    }
}

/// Issue #2598: real replies for unsigned domains whose name is an alias, which they answer NS with, or that
/// answer everything with an empty NXDOMAIN. The second query of each takes the chain from the cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_unsigned_domains_with_an_alias_at_their_name_are_insecure() {
    let time = picket_core::clock::ManualTime::starting_at(recorded_at(ALIAS_APEX));
    let s = Setup::with_time(None, Some(&time)).await;
    s.c.state
        .dnssec
        .set_trust_anchors(hickory_proto::dnssec::TrustAnchors::default());
    s.c.state.dnssec.set_resolver(Arc::new(Recorded(ALIAS_APEX)));
    for qname in ["zgxzjk.com", "adult-machiko.com", "psycheditya.com"] {
        for (n, qtype) in ["A", "AAAA"].into_iter().enumerate() {
            let wire = recorded(ALIAS_APEX, &format!("{qname}."), qtype).unwrap();
            s.post(s.logged(qname, qtype, wire, time.now())).await;
            s.run().await;
            let r = s.results(qname).await;
            assert_eq!(r.len(), n + 1, "{qname} {qtype}: {r:?}");
            assert_eq!(r[n].0, "insecure", "{qname} {qtype}: {}", r[n].1);
        }
    }
}

/// What a check at the fixed time `at` needs, with an empty chain cache.
fn shared_at(
    at: Timestamp,
    resolver: Arc<dyn picket_core::dnssec::validator::ChainResolver>,
    anchors: hickory_proto::dnssec::TrustAnchors,
) -> picket_core::dnssec::validator::Shared {
    use picket_core::clock::{Clock, ManualTime};
    use picket_core::dnssec::validator::{Limiter, Limits, Shared};
    Shared {
        resolver,
        cache: Arc::default(),
        limiter: Arc::new(Limiter::new(6000)),
        anchors: Arc::new(anchors),
        clock: Arc::new(Clock::with_time(Some(ManualTime::starting_at(at)))),
        limits: Limits::default(),
    }
}

/// Issue #2961: real replies for an unsigned name that shows its own NS records and is an alias as well. Its DS
/// query is answered with the alias and the signed denial for the alias's target. Checked under the real root keys,
/// each type once with an empty chain cache and once from it. The chain is recorded as it came.
#[tokio::test]
async fn a_real_unsigned_zone_whose_ds_is_an_alias_is_insecure() {
    use picket_core::dnssec::validator::{Outcome, validate_logged};
    let at = recorded_at(ALIAS_DS);
    let as_of = u64::try_from(at.as_second()).unwrap();
    let qname = "www.tappi.org.";
    for qtype in ["A", "AAAA", "HTTPS", "CNAME", "DS"] {
        let shared = shared_at(at, Arc::new(Recorded(ALIAS_DS)), Default::default());
        let wire = recorded(ALIAS_DS, qname, qtype).unwrap();
        let query = Message::from_vec(&wire).unwrap().queries.remove(0);
        let mut requests = Vec::new();
        for _ in 0..2 {
            let v = validate_logged(&shared, query.clone(), &wire, as_of).await;
            assert_eq!(
                (v.outcome, &v.failed),
                (Some(Outcome::Insecure), &None),
                "{qtype}: {v:?}"
            );
            let ds = v.chain.iter().find(|c| c.qname == qname && c.qtype == "DS");
            assert_eq!(
                ds.map(|c| &c.wire),
                recorded(ALIAS_DS, qname, "DS").as_ref(),
                "{qtype}"
            );
            requests.push(v.requests);
        }
        assert!(requests[1] < requests[0], "{qtype}: {requests:?}");
    }
}

/// The verdict on `wire` in `w`, whose signatures all hold at the fixed time of the check, where the name asked
/// for shows NS records of its own and its DS query gets `ds`.
async fn checked_with_ds(
    w: &Arc<World>,
    wire: &[u8],
    ds: Message,
) -> picket_core::dnssec::validator::Verdict {
    use hickory_proto::rr::rdata::NS;
    let query = Message::from_vec(wire).unwrap().queries.remove(0);
    let cut = query.name().clone();
    let chain: Rewrite = Arc::new(move |n, t, m| {
        if *n == cut && t == RecordType::DS {
            m.clone_from(&ds);
        } else if *n == cut && t == RecordType::NS {
            m.metadata.response_code = ResponseCode::NoError;
            m.answers = vec![Record::from_rdata(
                n.clone(),
                300,
                RData::NS(NS(name("ns.test."))),
            )];
            m.authorities.clear();
        }
    });
    let at: Timestamp = ALIASED_AT.parse().unwrap();
    let as_of = u64::try_from(at.as_second()).unwrap();
    let resolver = Arc::new(Changed(ZoneResolver(w.clone()), chain));
    let shared = shared_at(at, resolver, w.anchors());
    picket_core::dnssec::validator::validate_logged(&shared, query, wire, as_of).await
}

const ALIASED_AT: &str = "2026-12-30T00:00:00Z";

/// The world, signed around [`ALIASED_AT`], with two more unsigned zones: `kid.unsigned.test.`, below an unsigned
/// one, and `loose.other.test.`, below a signed one. And with `island.test.`, signed but without a DS in `test.`,
/// where `alias` and `*.wild` are aliases, and `*.far` one into the signed `other.test.`.
fn aliased_world() -> Arc<World> {
    let mut w = Arc::into_inner(World::standard()).unwrap();
    let t = u32::try_from(ALIASED_AT.parse::<Timestamp>().unwrap().as_second()).unwrap();
    for apex in ["kid.unsigned.test.", "loose.other.test."] {
        w.zones.push(Zone {
            apex: name(apex),
            key: None,
            published: None,
            ds_key: None,
            window: (0, 0),
            data_window: None,
            records: vec![],
        });
    }
    let alias = |n: &str, to: &str| Record::from_rdata(name(n), 300, RData::CNAME(CNAME(name(to))));
    w.zones.push(Zone {
        apex: name("island.test."),
        key: Some(Key::generate()),
        published: None,
        ds_key: None,
        window: (0, 0),
        data_window: None,
        records: vec![
            alias("alias.island.test.", "gone.island.test."),
            alias("*.wild.island.test.", "gone.island.test."),
            alias("*.far.island.test.", "www.other.test."),
        ],
    });
    w.without_ds.insert(name("island.test."));
    for z in &mut w.zones {
        z.window = (t - 86_400, t + 86_400);
        z.data_window = None;
    }
    Arc::new(w)
}

/// An answer for `qname` with an address that no zone has, unsigned.
fn made_up(w: &World, qname: &str) -> Message {
    let mut m = w.answer_message(&name(qname), RecordType::A);
    m.metadata.response_code = ResponseCode::NoError;
    let address = RData::A(A(Ipv4Addr::new(203, 0, 113, 99)));
    m.answers = vec![Record::from_rdata(name(qname), 300, address)];
    m.authorities.clear();
    m
}

/// Issue #2961: a DS query answered with an unsigned alias says nothing about the zone, whatever comes with it for
/// the alias's target. An unsigned zone is Insecure by its parent's proof, and a name in a signed zone, which anyone
/// can make look so, stays Bogus.
#[tokio::test]
async fn an_alias_for_a_ds_leaves_the_verdict_to_the_parent() {
    use picket_core::dnssec::validator::Outcome;
    let w = aliased_world();
    let mut wrong = Vec::new();
    for (what, target) in [
        ("a name in a signed zone", "www.other.test."),
        ("no name in a signed zone", "gone.other.test."),
        ("a wildcard's alias in a signed zone", "x.wild.test."),
        ("a signed zone", "other.test."),
        ("an unsigned delegation", "loose.other.test."),
        ("a name in an unsigned zone", "www.unsigned.test."),
        ("no name in an unsigned zone", "gone.loose.other.test."),
    ] {
        for (qname, want) in [
            ("kid.unsigned.test.", Outcome::Insecure),
            // A signed zone, and a name in one that is made out to be a zone.
            ("other.test.", Outcome::Bogus),
            ("mail.test.", Outcome::Bogus),
        ] {
            let alias = |t: RecordType| {
                let mut m = w.answer_message(&name(target), t);
                m.queries = vec![Query::query(name(qname), t)];
                let to = RData::CNAME(CNAME(name(target)));
                m.answers.insert(0, Record::from_rdata(name(qname), 300, to));
                m
            };
            for (answer, m) in [
                ("an address", made_up(&w, qname)),
                ("the alias", alias(RecordType::A)),
            ] {
                let v = checked_with_ds(&w, &m.to_vec().unwrap(), alias(RecordType::DS)).await;
                if (v.outcome, &v.failed) != (Some(want), &None) {
                    let got = (v.outcome, v.failed, v.proof);
                    wrong.push(format!("{qname} with {answer}, aliased to {what}: {got:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Issue #2961: the proof beside an alias for a DS counts where it is about the name as well. Here one opt-out range
/// holds the name and the alias's target, two unsigned delegations of `test.`. So it does where the answer is judged
/// once more for another reason: the target is signed, and the reply to its DNSKEY query has none.
#[tokio::test]
async fn a_proof_beside_an_alias_for_a_ds_counts_for_the_name_it_covers() {
    use picket_core::dnssec::validator::Outcome;
    let mut w = Arc::into_inner(aliased_world()).unwrap();
    let island = |z: &&mut Zone| z.apex == name("island.test.");
    let island = w.zones.iter_mut().find(island).unwrap();
    island.published = Some(vec![]);
    let address = RData::A(A(Ipv4Addr::new(192, 0, 2, 80)));
    island
        .records
        .push(Record::from_rdata(name("island.test."), 300, address));
    let w = Arc::new(w);
    let to = RData::CNAME(CNAME(name("island.test.")));
    let alias = Record::from_rdata(name("unsigned.test."), 300, to);
    let mut keyless = w.answer_message(&name("island.test."), RecordType::A);
    assert!(
        keyless
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::RRSIG)
    );
    keyless.queries = vec![Query::query(name("unsigned.test."), RecordType::A)];
    keyless.answers.insert(0, alias.clone());
    for (what, answer) in [
        ("an address", made_up(&w, "unsigned.test.")),
        ("a target without its keys", keyless),
    ] {
        for (covered, want) in [
            ("unsigned.test.", Outcome::Insecure),
            ("island.test.", Outcome::Bogus),
        ] {
            let mut ds = w.answer_message(&name("unsigned.test."), RecordType::DS);
            ds.answers = vec![alias.clone()];
            ds.authorities = w.nsec3_at(&name("test."), &name(covered), None);
            let v = checked_with_ds(&w, &answer.to_vec().unwrap(), ds).await;
            assert_eq!(
                (v.outcome, &v.failed),
                (Some(want), &None),
                "{what}, {covered}: {v:?}"
            );
        }
    }
}

/// Issue #2961: when the parent can't be asked, an alias for a DS leaves the check open, as the name may be unsigned.
#[tokio::test]
async fn an_alias_for_a_ds_with_an_unreachable_parent_is_no_verdict() {
    let w = aliased_world();
    w.servfail.lock().unwrap().insert("unsigned.test.".into());
    let qname = name("kid.unsigned.test.");
    let mut ds = w.answer_message(&name("www.other.test."), RecordType::DS);
    let to = RData::CNAME(CNAME(name("www.other.test.")));
    ds.answers = vec![Record::from_rdata(qname, 300, to)];
    let wire = made_up(&w, "kid.unsigned.test.").to_vec().unwrap();
    let v = checked_with_ds(&w, &wire, ds).await;
    assert!(v.failed.is_some(), "{v:?}");
}

/// Issue #2961: an alias for a DS leaves the verdict to the parent also where it is a signed record of the zone
/// above, from a wildcard or not. `island.test.`
/// is signed, but its parent has no DS for it.
#[tokio::test]
async fn a_signed_alias_for_a_ds_leaves_the_verdict_to_the_parent() {
    use picket_core::dnssec::validator::Outcome;
    let w = aliased_world();
    let mut wrong = Vec::new();
    for (qname, want) in [
        ("alias-www.test.", Outcome::Bogus),
        ("alias-nx.test.", Outcome::Bogus),
        ("alias-other.test.", Outcome::Bogus),
        ("alias-unsigned.test.", Outcome::Bogus),
        ("x.wild.test.", Outcome::Bogus),
        ("alias.island.test.", Outcome::Insecure),
        ("x.wild.island.test.", Outcome::Insecure),
        ("x.far.island.test.", Outcome::Insecure),
    ] {
        let ds = w.answer_message(&name(qname), RecordType::DS);
        let signed = |r: &Record| r.name == name(qname) && r.record_type() == RecordType::RRSIG;
        assert!(ds.answers.iter().any(signed), "{qname}: {ds:?}");
        let v = checked_with_ds(&w, &made_up(&w, qname).to_vec().unwrap(), ds).await;
        if (v.outcome, &v.failed) != (Some(want), &None) {
            wrong.push(format!("{qname}: {:?}", (v.outcome, v.failed, v.proof)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Issue #2597: `x.incapdns.net` is no zone, but the SOA of a denial there has that owner, signed by
/// `incapdns.net` like the proof. Real replies, under the real root keys. The proof still has to be there and
/// deny the type, and an SOA like it, or one that isn't signed, helps no other answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_denial_with_its_parents_soa_is_judged_by_its_proof() {
    let https = RecordType::HTTPS.to_string();
    let reply = |n: &str| Message::from_vec(&recorded(PARENT_SOA, n, &https).unwrap()).unwrap();
    let (alias, host) = (reply("www.digicert.com."), reply("3ivgup7.x.incapdns.net."));
    let proof = |r: &Record| r.name.num_labels() == 3 && r.name != name("x.incapdns.net.");
    let without_proof = |m: &Message| {
        let mut m = m.clone();
        m.authorities.retain(|r| !proof(r));
        m
    };
    // The host has an A record, which its NSEC3 lists.
    let of_a = |m: &Message| {
        let mut m = m.clone();
        let n = m.queries[0].name().clone();
        m.queries = vec![Query::query(n, RecordType::A)];
        m
    };
    let mut unsigned_soa = host.clone();
    unsigned_soa
        .authorities
        .retain(|r| proof(r) || r.record_type() == RecordType::SOA);
    let mut forged_soa = host.clone();
    for r in &mut forged_soa.authorities {
        if let RData::SOA(s) = &mut r.data {
            s.minimum += 1;
        }
    }
    // A name of a signed zone without its proof, with the genuine SOA of `x.incapdns.net` beside it.
    let mut borrowed = without_proof(&host);
    borrowed.queries = vec![Query::query(name("ns1.incapdns.net."), RecordType::HTTPS)];
    let time = picket_core::clock::ManualTime::starting_at(recorded_at(PARENT_SOA));
    let s = Setup::with_time(None, Some(&time)).await;
    s.c.state
        .dnssec
        .set_trust_anchors(hickory_proto::dnssec::TrustAnchors::default());
    s.c.state.dnssec.set_resolver(Arc::new(Recorded(PARENT_SOA)));
    let cases = [
        ("an alias of an unsigned zone", alias.clone(), "insecure"),
        ("the host itself", host.clone(), "secure"),
        ("the alias without the proof", without_proof(&alias), "bogus"),
        ("the host without the proof", without_proof(&host), "bogus"),
        ("the alias, for a type that is there", of_a(&alias), "bogus"),
        ("the host, for a type that is there", of_a(&host), "bogus"),
        ("an unsigned SOA", unsigned_soa, "bogus"),
        ("a forged SOA", forged_soa, "bogus"),
        ("the SOA in another name's denial", borrowed, "bogus"),
    ];
    for (n, (what, m, want)) in cases.into_iter().enumerate() {
        let q = m.queries[0].clone();
        let qname = q.name().to_string();
        let qname = qname.trim_end_matches('.');
        s.post(s.logged(
            qname,
            &q.query_type().to_string(),
            m.to_vec().unwrap(),
            time.now(),
        ))
        .await;
        s.run().await;
        assert_eq!(
            s.sql::<i64>("SELECT count(*) FROM dnssec_results").await,
            n as i64 + 1,
            "{what}"
        );
        let r = s.results(qname).await;
        assert_eq!(r.last().map(|r| r.0.as_str()), Some(want), "{what}: {r:?}");
    }
}

/// Issue #2597: an NXDOMAIN is judged with such an SOA in it, as such a denial needs one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_nxdomain_keeps_its_parents_soa() {
    let time = picket_core::clock::ManualTime::new();
    let t = u32::try_from(time.now().as_second()).unwrap();
    let (root, key, good) = (Key::generate(), Key::generate(), (t - 86_400, t + 86_400));
    let world = |extra: Record| {
        let mut w = Arc::into_inner(two_zones(&root, &key, good, good)).unwrap();
        w.zones[1].records.extend([
            Record::from_rdata(
                name("host.w.test."),
                300,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 41))),
            ),
            Record::from_rdata(name("to-w.test."), 300, RData::CNAME(CNAME(name("gone.w.test.")))),
            extra,
        ]);
        Arc::new(w)
    };
    let w = world(Record::from_rdata(
        name("a.test."),
        300,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 42))),
    ));
    // The SOA that the zone signs for `w.test.`, which its NSEC records don't list, as at `x.incapdns.net`.
    let soa = SOA::new(name("ns.test."), name("h.test."), 1, 3600, 600, 86_400, 60);
    let with_soa = world(Record::from_rdata(name("w.test."), 300, RData::SOA(soa)));
    let mut m = w.answer_message(&name("to-w.test."), RecordType::A);
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    let of_soa = |r: &Record| {
        r.record_type() == RecordType::SOA
            || matches!(&r.data, RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(g))
                if g.input().type_covered == RecordType::SOA)
    };
    m.authorities.retain(|r| !of_soa(r));
    m.authorities
        .extend(with_soa.answer_message(&name("w.test."), RecordType::SOA).answers);
    let s = Setup::with_time(None, Some(&time)).await;
    s.c.state.dnssec.set_trust_anchors(w.anchors());
    s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(w)));
    s.post(s.logged("to-w.test", "A", m.to_vec().unwrap(), time.now()))
        .await;
    s.run().await;
    assert_eq!(s.outcome("to-w.test").await, "bogus");
}

/// Issue #2597: in a zone whose denials are right as they are, an SOA below it that its key didn't sign
/// makes the answer Bogus, whatever its signature claims.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_soa_of_no_zone_stays_bogus() {
    let s = Setup::new(None).await;
    let mut m = s.world.answer_message(&name("gone.test."), RecordType::A);
    let below = name("www.test.");
    for mut r in m.authorities.clone() {
        let soa = r.record_type() == RecordType::SOA
            || matches!(&r.data, RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(g))
                if g.input().type_covered == RecordType::SOA);
        if soa {
            r.name = below.clone();
            m.authorities.push(r);
        }
    }
    s.post(s.logged("gone.test", "A", m.to_vec().unwrap(), s.c.state.clock.now()))
        .await;
    s.run().await;
    assert_eq!(s.outcome("gone.test").await, "bogus");
}

const REAL: [&str; 3] = [
    "ripe-hackathon4.nlnetlabs.nl",
    "www.ractg.net",
    "nawij-a.v4.dfn.nl",
];

/// Issue #2503: when the second judgement's own requests fail, the first one stands: a Bogus
/// answer is neither retried nor left Indeterminate for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bogus_answer_stays_bogus_when_its_second_judgement_fails() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::with_time(None, Some(&time)).await;
    s.c.state
        .dnssec
        .set_resolver(Arc::new(NoNameServers(ZoneResolver(s.world.clone()))));
    s.post(s.logged(
        "www.expired.test",
        "A",
        s.world.answer(&name("www.expired.test."), RecordType::A),
        time.now(),
    ))
    .await;
    s.run().await;
    assert_eq!(s.outcome("www.expired.test").await, "bogus");
    assert_eq!(picket_core::dnssec::queue_depth(&s.c.state).await.unwrap(), 0);
}

/// Serves a world, but fails every NS query.
struct NoNameServers(ZoneResolver);

#[async_trait::async_trait]
impl picket_core::dnssec::validator::ChainResolver for NoNameServers {
    async fn query(
        &self,
        n: &hickory_proto::rr::Name,
        t: RecordType,
    ) -> Result<Vec<u8>, picket_core::dnssec::validator::ResolveError> {
        if t == RecordType::NS {
            return Err(picket_core::dnssec::validator::ResolveError::Failed(
                "timed out".into(),
            ));
        }
        self.0.query(n, t).await
    }
}

/// What a chain query for (name, type) gets instead of the world's answer.
type Rewrite = Arc<dyn Fn(&hickory_proto::rr::Name, RecordType, &mut Message) + Send + Sync>;

/// Serves a world, its chain answers changed.
struct Changed(ZoneResolver, Rewrite);

#[async_trait::async_trait]
impl picket_core::dnssec::validator::ChainResolver for Changed {
    async fn query(
        &self,
        n: &hickory_proto::rr::Name,
        t: RecordType,
    ) -> Result<Vec<u8>, picket_core::dnssec::validator::ResolveError> {
        let mut m = Message::from_vec(&self.0.query(n, t).await?).unwrap();
        (self.1)(n, t, &mut m);
        Ok(m.to_vec().unwrap())
    }
}

/// Issue #2513: unsigned names that hickory alone calls Bogus are Insecure, and what an attacker makes
/// look like them stays Bogus. `kid.unsigned.test.` is a signed zone whose DS is in an unsigned one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn insecure_delegations_that_hickory_misses_are_insecure() {
    let time = picket_core::clock::ManualTime::new();
    let mut w = Arc::into_inner(World::standard()).unwrap();
    let t = u32::try_from(time.now().as_second()).unwrap();
    w.zones.push(Zone {
        apex: name("kid.unsigned.test."),
        key: Some(Key::generate()),
        published: None,
        ds_key: None,
        window: (t - 86_400, t + 86_400),
        data_window: None,
        records: vec![Record::from_rdata(
            name("www.kid.unsigned.test."),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 30))),
        )],
    });
    let unsigned = w
        .zones
        .iter_mut()
        .find(|z| z.apex == name("unsigned.test."))
        .unwrap();
    unsigned.records.push(Record::from_rdata(
        name("into.unsigned.test."),
        300,
        RData::CNAME(CNAME(name("www.other.test."))),
    ));
    let w = Arc::new(w);
    // Every zone below `test.` answers NS with its SOA alone, and so does `www.test.`, which is no zone.
    let no_ns: Rewrite = Arc::new(|n, t, m| {
        if t == RecordType::NS && n.num_labels() > 1 {
            let soa = SOA::new(name("ns.test."), name("h.test."), 1, 3600, 600, 86_400, 60);
            m.answers.clear();
            m.authorities = vec![Record::from_rdata(n.clone(), 300, RData::SOA(soa))];
            m.metadata.response_code = ResponseCode::NoError;
        }
    });
    let unsigned_ds: Rewrite = Arc::new(|_, t, m| {
        if t == RecordType::DS {
            m.answers.retain(|r| r.record_type() != RecordType::RRSIG);
        }
    });
    // Every name below `test.` answers NS with nothing at all.
    let empty_ns: Rewrite = Arc::new(|n, t, m| {
        if t == RecordType::NS && n.num_labels() > 1 {
            m.answers.clear();
            m.authorities.clear();
            m.metadata.response_code = ResponseCode::NoError;
        }
    });
    let unchanged: Rewrite = Arc::new(|_, _, _| {});
    // Every name below `test.` answers NS with an alias into a signed zone, or with an empty NXDOMAIN.
    let alias = w.answer_message(&name("alias-www.test."), RecordType::NS);
    let alias_ns: Rewrite = Arc::new(move |n, t, m| {
        if t == RecordType::NS && n.num_labels() > 1 {
            m.clone_from(&alias);
            m.queries = vec![Query::query(n.clone(), t)];
            m.answers.iter_mut().for_each(|r| r.name = n.clone());
        }
    });
    let nx_ns: Rewrite = Arc::new(|n, t, m| {
        if t == RecordType::NS && n.num_labels() > 1 {
            m.answers.clear();
            m.authorities.clear();
            m.metadata.response_code = ResponseCode::NXDomain;
        }
    });
    // With it, `other.test.`'s DS is denied with a genuine record: the one that shows `unsigned.test.` is
    // an unsigned delegation, as it is, or made out to be about `other.test.`.
    let delegation = w.answer_message(&name("unsigned.test."), RecordType::DS);
    let replayed = |rename: bool| -> Rewrite {
        let (alias_ns, delegation) = (alias_ns.clone(), delegation.clone());
        Arc::new(move |n, t, m| {
            alias_ns(n, t, m);
            if t == RecordType::DS && *n == name("other.test.") {
                m.answers.clear();
                m.authorities.clone_from(&delegation.authorities);
                for r in m
                    .authorities
                    .iter_mut()
                    .filter(|r| rename && r.name != name("test."))
                {
                    r.name = n.clone();
                }
            }
        })
    };
    // With it, a DS query for a name in a signed zone gets an alias and its target's proofs.
    let alias_ds: Rewrite = {
        let (alias_ns, delegation) = (alias_ns.clone(), delegation.clone());
        Arc::new(move |n, t, m| {
            alias_ns(n, t, m);
            if t == RecordType::DS && *n == name("www.other.test.") {
                let to = RData::CNAME(CNAME(name("unsigned.test.")));
                m.answers = vec![Record::from_rdata(n.clone(), 300, to)];
                m.authorities.clone_from(&delegation.authorities);
            }
        })
    };
    let signed = |n: &str| w.answer(&name(n), RecordType::A);
    let forged = |n: &str| w.forged(&name(n));
    for (what, chain, qname, wire, want) in [
        (
            "no NS, no DS",
            no_ns.clone(),
            "www.unsigned.test",
            signed("www.unsigned.test."),
            "insecure",
        ),
        (
            "no NS, a DS",
            no_ns.clone(),
            "www.other.test",
            forged("www.other.test."),
            "bogus",
        ),
        (
            "no NS, no zone",
            no_ns.clone(),
            "www.test",
            forged("www.test."),
            "bogus",
        ),
        (
            "an empty NS reply, no DS",
            empty_ns.clone(),
            "www.unsigned.test",
            signed("www.unsigned.test."),
            "insecure",
        ),
        (
            "an empty NS reply, a DS",
            empty_ns.clone(),
            "www.other.test",
            forged("www.other.test."),
            "bogus",
        ),
        (
            "an empty NS reply, no zone",
            empty_ns.clone(),
            "www.test",
            forged("www.test."),
            "bogus",
        ),
        (
            "an alias for NS, no DS",
            alias_ns.clone(),
            "www.unsigned.test",
            signed("www.unsigned.test."),
            "insecure",
        ),
        (
            "an empty NXDOMAIN for NS, no DS",
            nx_ns.clone(),
            "www.unsigned.test",
            signed("www.unsigned.test."),
            "insecure",
        ),
        (
            "an alias for NS, a DS",
            alias_ns.clone(),
            "www.other.test",
            forged("www.other.test."),
            "bogus",
        ),
        (
            "an empty NXDOMAIN for NS, a DS",
            nx_ns,
            "www.other.test",
            forged("www.other.test."),
            "bogus",
        ),
        (
            "an alias for NS, no zone",
            alias_ns.clone(),
            "www.test",
            forged("www.test."),
            "bogus",
        ),
        (
            "another delegation's proof for the DS",
            replayed(false),
            "www.other.test",
            forged("www.other.test."),
            "bogus",
        ),
        (
            "another delegation's proof, renamed",
            replayed(true),
            "www.other.test",
            forged("www.other.test."),
            "bogus",
        ),
        (
            "an alias for the DS, with its target's proof",
            alias_ds,
            "www.other.test",
            forged("www.other.test."),
            "bogus",
        ),
        (
            "an unsigned alias into a signed zone",
            unchanged.clone(),
            "into.unsigned.test",
            signed("into.unsigned.test."),
            "insecure",
        ),
        (
            "a DS in an unsigned zone",
            unchanged.clone(),
            "www.kid.unsigned.test",
            signed("www.kid.unsigned.test."),
            "insecure",
        ),
        (
            "a DS stripped of its signature",
            unsigned_ds.clone(),
            "www.other.test",
            signed("www.other.test."),
            "bogus",
        ),
    ] {
        let s = Setup::with_time(None, Some(&time)).await;
        s.c.state.dnssec.set_trust_anchors(w.anchors());
        s.c.state
            .dnssec
            .set_resolver(Arc::new(Changed(ZoneResolver(w.clone()), chain)));
        s.post(s.logged(qname, "A", wire, time.now())).await;
        s.run().await;
        assert_eq!(s.outcome(qname).await, want, "{what}");
    }
}

/// Steps a manual wall clock when the root's DNSKEY RRset is first asked for, after the
/// validation checked the chain responses below it.
struct StepAtRoot {
    world: ZoneResolver,
    time: picket_core::clock::ManualTime,
    by: jiff::SignedDuration,
    stepped: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl picket_core::dnssec::validator::ChainResolver for StepAtRoot {
    async fn query(
        &self,
        n: &hickory_proto::rr::Name,
        t: RecordType,
    ) -> Result<Vec<u8>, picket_core::dnssec::validator::ResolveError> {
        if n.is_root()
            && t == RecordType::DNSKEY
            && !self.stepped.swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            self.time.step_wall(self.by);
        }
        self.world.query(n, t).await
    }
}

/// Issue #206: the chain's memo cell holds every chain check of a validation. A chain signature
/// that was valid when checked but ends before a later chain check of the same validation leaves
/// no such cell, so the Secure verdict isn't reused past that end (nor at all).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chain_signature_ending_during_a_validation_bounds_its_memo() {
    use picket_core::dnssec::validator::{self, ChainCache, CryptoMemo, Limiter, Shared, Subject};
    let time = picket_core::clock::ManualTime::new();
    let t = u32::try_from(time.now().as_second()).unwrap();
    let (root, test) = (Key::generate(), Key::generate());
    // The root's signatures (over `test.`'s DS) end in ten seconds; `test.`'s hold for a month.
    // The root's DNSKEY RRset matches the trust anchor, so only the DS's signature counts.
    let w = two_zones(&root, &test, (t - 86_400, t + 30 * 86_400), (t - 86_400, t + 10));
    let shared = Shared {
        resolver: Arc::new(StepAtRoot {
            world: ZoneResolver(w.clone()),
            time: time.clone(),
            by: jiff::SignedDuration::from_hours(1),
            stepped: Default::default(),
        }),
        cache: Arc::new(ChainCache::default()),
        limiter: Arc::new(Limiter::new(600)),
        anchors: Arc::new(w.anchors()),
        clock: Arc::new(picket_core::clock::Clock::with_time(Some(time.clone()))),
        limits: Default::default(),
    };
    let received = u64::from(t) - 60;
    let v = validator::validate(
        &shared,
        Subject::Logged {
            query: validator::question(&name("www.test."), RecordType::A),
            wire: &w.answer(&name("www.test."), RecordType::A),
        },
        received,
    )
    .await;
    assert_eq!(
        v.outcome,
        Some(validator::Outcome::Secure),
        "`test.`'s DS was checked before its signature expired: {v:?}"
    );
    let end = u64::from(t) + 11;
    assert!(
        v.chain_cell.1 <= end,
        "the cell ends with the DS's signature: {v:?}"
    );
    let memo = CryptoMemo::default();
    memo.put("a1", &v);
    let now = u64::try_from(time.now().as_second()).unwrap();
    assert!(now >= end, "the clock moved past the signatures' end");
    assert!(memo.get("a1", received, now).is_none(), "not reused past the end");
    assert!(
        memo.get("a1", received, end - 1).is_none(),
        "nor before it: the checks straddle a boundary"
    );
}

/// Pads each chain response with RRSIGs that cover nothing it holds, each with its own
/// validity window (most of the records a reply may have: the validation's chain makes up the rest).
struct Padding(ZoneResolver);

#[async_trait::async_trait]
impl picket_core::dnssec::validator::ChainResolver for Padding {
    async fn query(
        &self,
        n: &hickory_proto::rr::Name,
        t: RecordType,
    ) -> Result<Vec<u8>, picket_core::dnssec::validator::ResolveError> {
        use hickory_proto::dnssec::rdata::{DNSSECRData, RRSIG, SigInput};
        use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
        let wire = self.0.query(n, t).await?;
        let mut m = Message::from_bytes(&wire).unwrap();
        for i in 0..240u32 {
            let input = SigInput {
                type_covered: RecordType::from(u16::try_from(1000 + i / 16).unwrap()),
                algorithm: hickory_proto::dnssec::Algorithm::ED25519,
                num_labels: n.num_labels(),
                original_ttl: 300,
                sig_expiration: hickory_proto::rr::SerialNumber::new(2_000_000 + i),
                sig_inception: hickory_proto::rr::SerialNumber::new(1_000_000 + i),
                key_tag: 1,
                signer_name: n.clone(),
            };
            m.authorities.push(Record::from_rdata(
                n.clone(),
                300,
                RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0; 8]))),
            ));
        }
        Ok(m.to_bytes().unwrap())
    }
}

/// A validation that sees more signatures than it keeps validity boundaries for can't tell the
/// cell its chain held in (the boundaries of the signatures after the cap would narrow it), so
/// its verdict is never reused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validation_past_its_signature_boundaries_is_not_memoised() {
    use picket_core::dnssec::validator::{self, ChainCache, CryptoMemo, Limiter, Shared, Subject};
    let time = picket_core::clock::ManualTime::new();
    let t = u32::try_from(time.now().as_second()).unwrap();
    let (root, test) = (Key::generate(), Key::generate());
    let window = (t - 86_400, t + 30 * 86_400);
    let mut w = Arc::into_inner(two_zones(&root, &test, window, (t - 86_400, t + 3600))).unwrap();
    // Enough zones for the replies of the chain to hold more signatures than that.
    let mut apex = String::from("test.");
    for i in 0..4 {
        apex = format!("z{i}.{apex}");
        let a = RData::A(A(Ipv4Addr::new(192, 0, 2, 1)));
        w.zones.push(Zone {
            apex: name(&apex),
            key: Some(Key::generate()),
            published: None,
            ds_key: None,
            window,
            data_window: None,
            records: vec![Record::from_rdata(name(&format!("www.{apex}")), 300, a)],
        });
    }
    let (w, q) = (Arc::new(w), name(&format!("www.{apex}")));
    let shared = Shared {
        resolver: Arc::new(Padding(ZoneResolver(w.clone()))),
        cache: Arc::new(ChainCache::default()),
        limiter: Arc::new(Limiter::new(600)),
        anchors: Arc::new(w.anchors()),
        clock: Arc::new(picket_core::clock::Clock::with_time(Some(time.clone()))),
        limits: Default::default(),
    };
    let received = u64::from(t) - 60;
    let v = validator::validate(
        &shared,
        Subject::Logged {
            query: validator::question(&q, RecordType::A),
            wire: &w.answer(&q, RecordType::A),
        },
        received,
    )
    .await;
    assert_eq!(v.outcome, Some(validator::Outcome::Secure), "{v:?}");
    assert!(v.chain_cell.0 >= v.chain_cell.1, "no cell: {v:?}");
    let memo = CryptoMemo::default();
    memo.put("a1", &v);
    assert!(memo.get("a1", received, u64::from(t)).is_none(), "not reused");
}

/// RFC 8914 §4.12: a zone signed by a key without the Zone Key bit is EDE 11.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_without_the_zone_bit_is_ede_11() {
    let s = Setup::new(None).await;
    let w = s.world.clone();
    s.post(s.logged(
        "www.nozone.test",
        "A",
        w.answer(&name("www.nozone.test."), RecordType::A),
        Timestamp::now(),
    ))
    .await;
    s.run().await;
    let r = s.results("www.nozone.test").await;
    assert_eq!(r[0].0, "bogus", "{r:?}");
    assert_eq!(r[0].1["ede"], json!(11), "No Zone Key Bit Set: {r:?}");
    assert_eq!(r[0].1["zone"], json!("nozone.test"), "{r:?}");
}

/// Refuses every request after connecting, as a member does whose access list leaves core out.
struct Refusing;

#[async_trait::async_trait]
impl picket_core::dnssec::validator::ChainResolver for Refusing {
    async fn query(
        &self,
        _q: &hickory_proto::rr::Name,
        _t: RecordType,
    ) -> Result<Vec<u8>, picket_core::dnssec::validator::ResolveError> {
        Err(picket_core::dnssec::validator::ResolveError::Failed(
            "HTTP 403".into(),
        ))
    }
}

/// A record whose answer core doesn't hold: a candidate for the fallback query.
fn fallback(s: &Setup, qname: &str) -> Value {
    s.q(
        qname,
        "A",
        "NOERROR",
        "allow",
        None,
        &["192.0.2.1"],
        json!({"truncated": true}),
    )
}

/// Leaves the queued check of `qname` one more try.
async fn last_try(s: &Setup, qname: &'static str) {
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    let set = move |db: &mut rusqlite::Connection| {
        let sql = "UPDATE dnssec_queue SET attempts = 9 WHERE qname = ?1";
        Ok::<_, anyhow::Error>(db.execute(sql, [qname])?)
    };
    assert_eq!(s.c.state.db.write(set).await.unwrap(), 1);
}

/// Makes the queued items for names like `qname` wait since `ago` (an SQLite date modifier).
async fn waiting_since(s: &Setup, qname: &'static str, ago: &'static str) {
    s.c.state
        .db
        .write(move |db| {
            Ok::<_, anyhow::Error>(db.execute(
                "UPDATE dnssec_queue SET first_seen = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2)
                  WHERE qname LIKE ?1",
                [qname, ago],
            )?)
        })
        .await
        .unwrap();
}

/// The open `dnssec_unavailable` alerts after a check.
async fn stalled(s: &Setup) -> i64 {
    picket_core::dnssec::unavailable_check(&s.c.state).await.unwrap();
    s.sql("SELECT count(*) FROM alerts WHERE kind = 'dnssec_unavailable' AND state = 'open'")
        .await
}

/// Issue #2498: the time in which Core wasn't running doesn't count towards
/// `dnssec_unavailable`: nothing could be validated in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dnssec_unavailable_counts_from_cores_start() {
    let s = Setup::new(None).await;
    s.c.state.dnssec.set_resolver(Arc::new(Refusing));
    s.post(vec![fallback(&s, "www.test"), fallback(&s, "bits.test")])
        .await;
    s.run().await;
    waiting_since(&s, "%", "-10 hours").await;
    assert_eq!(stalled(&s).await, 0, "Core has only just started");
    s.c.state.edges.backdate_start(Duration::from_hours(2));
    assert_eq!(stalled(&s).await, 1, "none validated since Core's start");
}

/// Issue #2498: one name that keeps failing in a quiet hour isn't a stalled audit; a second one
/// that has waited as long is, and so is a group that can't be reached, whatever waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_failing_name_is_no_stalled_audit() {
    let s = Setup::new(None).await;
    s.c.state.dnssec.set_resolver(Arc::new(Refusing));
    s.c.state.edges.backdate_start(Duration::from_hours(12));
    s.post(vec![fallback(&s, "www.test"), fallback(&s, "bits.test")])
        .await;
    s.run().await;
    waiting_since(&s, "www.test", "-2 hours").await;
    assert_eq!(stalled(&s).await, 0, "the second name has only just failed");
    waiting_since(&s, "bits.test", "-90 minutes").await;
    assert_eq!(stalled(&s).await, 1, "two names");

    let s = Setup::new(None).await;
    s.c.state.edges.backdate_start(Duration::from_hours(12));
    s.world
        .unreachable
        .store(true, std::sync::atomic::Ordering::Relaxed);
    s.post(vec![fallback(&s, "www.test")]).await;
    s.run().await;
    waiting_since(&s, "www.test", "-2 hours").await;
    assert_eq!(stalled(&s).await, 1, "no member of the group is reachable");
}

/// A queue that is empty as core takes no logs doesn't show that validation runs again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_logs_end_no_stalled_audit() {
    let s = Setup::new(None).await;
    s.c.state.dnssec.set_resolver(Arc::new(Refusing));
    s.c.state.edges.backdate_start(Duration::from_hours(12));
    s.post(vec![fallback(&s, "www.test"), fallback(&s, "bits.test")])
        .await;
    s.run().await;
    waiting_since(&s, "%", "-2 hours").await;
    assert_eq!(stalled(&s).await, 1);
    common::set_free(s.c.dir.path(), 0);
    let empty =
        |db: &mut rusqlite::Connection| Ok::<_, anyhow::Error>(db.execute("DELETE FROM dnssec_queue", [])?);
    s.c.state.db.write(empty).await.unwrap();
    assert_eq!(stalled(&s).await, 1);
}

/// Core's clock ran ahead and was corrected: a validation dated in the future neither holds
/// `dnssec_unavailable` off nor hides one since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn times_of_a_clock_that_ran_ahead_do_not_silence_dnssec_unavailable() {
    let s = Setup::new(None).await;
    s.c.state.edges.backdate_start(Duration::from_hours(12));
    s.post(vec![fallback(&s, "mail.test")]).await;
    s.run().await;
    assert_eq!(s.outcome("mail.test").await, "secure");
    let validated = async |ago: &'static str| {
        let sql = "UPDATE dnssec_results SET at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)";
        let set = move |db: &mut rusqlite::Connection| Ok::<_, anyhow::Error>(db.execute(sql, [ago])?);
        assert_eq!(s.c.state.db.write(set).await.unwrap(), 1);
    };
    s.c.state.dnssec.set_resolver(Arc::new(Refusing));
    s.post(vec![fallback(&s, "www.test"), fallback(&s, "bits.test")])
        .await;
    s.run().await;
    waiting_since(&s, "%", "-2 hours").await;
    validated("+10 days").await;
    assert_eq!(stalled(&s).await, 1, "that validation wasn't just now");
    // One since the correction counts, though the other still has the latest date.
    let again = "INSERT INTO dnssec_results(qname, qtype, at, outcome)
                 SELECT qname, qtype, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 minutes'), outcome FROM dnssec_results";
    let again = move |db: &mut rusqlite::Connection| Ok::<_, anyhow::Error>(db.execute(again, [])?);
    assert_eq!(s.c.state.db.write(again).await.unwrap(), 1);
    assert_eq!(stalled(&s).await, 0, "validation runs again");
}

/// Nor do such times hold back a check: names waiting for a date ahead are due now, and a result or a
/// cross-check dated ahead isn't a recent one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checks_dated_ahead_are_due_once_the_clock_is_corrected() {
    let time = picket_core::clock::ManualTime::new();
    let (s, f) = crosscheck_setup_at(true, Some(&time)).await;
    wait_lookup_exclude(&s).await;
    f.answers.lock().unwrap().insert(
        "ads.example.com".into(),
        (0, vec![Ipv4Addr::new(1, 2, 3, 4)], None, None),
    );
    let sinkholed = || {
        s.q(
            "ads.example.com",
            "A",
            "NOERROR",
            "allow",
            None,
            &["0.0.0.0"],
            json!({}),
        )
    };
    let ahead = async |sql: &'static str| {
        let set = move |db: &mut rusqlite::Connection| {
            let sql = sql.replace("AHEAD", "strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+10 days')");
            Ok::<_, anyhow::Error>(db.execute(&sql, [])?)
        };
        assert!(s.c.state.db.write(set).await.unwrap() > 0, "{sql}");
    };
    // Checked once, on a clock that ran ahead: checked again.
    for asked in [1, 2] {
        s.post(vec![sinkholed()]).await;
        picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
        picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
        assert_eq!(f.asked.lock().unwrap().len(), asked);
        ahead("UPDATE crosscheck_seen SET at = AHEAD").await;
    }
    // Admitted, or put off, on it.
    s.c.state.clock.pin(false);
    s.post(vec![sinkholed()]).await;
    s.post(vec![fallback(&s, "www.expired.test")]).await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    ahead("UPDATE crosscheck_queue SET stamped = 1, first_seen = AHEAD, next_at = AHEAD").await;
    ahead("UPDATE dnssec_queue SET stamped = 1, next_at = AHEAD").await;
    s.c.state.clock.pin(true);
    // The clock has just been corrected: nothing changes yet.
    picket_core::dnssec::unavailable_check(&s.c.state).await.unwrap();
    let due =
        "SELECT count(*) FROM dnssec_queue WHERE next_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+9 days')";
    assert_eq!(s.sql::<i64>(due).await, 0);
    time.advance(Duration::from_secs(3600));
    picket_core::dnssec::unavailable_check(&s.c.state).await.unwrap();
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    assert_eq!(f.asked.lock().unwrap().len(), 3);
    assert_eq!(s.outcome("www.expired.test").await, "bogus");
    // Its result, dated ahead, doesn't answer for the name either.
    ahead("UPDATE dnssec_results SET at = AHEAD").await;
    s.post(vec![fallback(&s, "www.expired.test")]).await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    assert_eq!(s.results("www.expired.test").await.len(), 2);
}

/// What was queued while the clock was behind looks too old once it is right. It is checked, not dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checks_queued_by_a_clock_behind_are_made_once_it_is_corrected() {
    let time = picket_core::clock::ManualTime::new();
    let (s, f) = crosscheck_setup_at(true, Some(&time)).await;
    wait_lookup_exclude(&s).await;
    s.c.state.clock.last_step();
    s.post(vec![fallback(&s, "www.expired.test")]).await;
    s.post(vec![s.q(
        "ads.example.com",
        "A",
        "NOERROR",
        "allow",
        None,
        &["0.0.0.0"],
        json!({}),
    )])
    .await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    let set = |db: &mut rusqlite::Connection| {
        for t in ["dnssec_queue", "crosscheck_queue"] {
            let sql = format!("UPDATE {t} SET first_seen = '2000-01-01T00:00:00.000000Z', stamped = 1");
            assert!(db.execute(&sql, [])? > 0);
        }
        Ok::<_, anyhow::Error>(())
    };
    s.c.state.db.write(set).await.unwrap();
    time.step_wall(jiff::SignedDuration::from_mins(2));
    s.c.state.clock.last_step();
    // Neither right after the step, nor an hour later, when the signatures are checked.
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    time.advance(Duration::from_secs(3600));
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    assert_eq!(s.outcome("www.expired.test").await, "bogus");
    assert_eq!(f.asked.lock().unwrap().len(), 1);
}

/// While core's clock is wrong for a moment, no signature is judged by it: what comes in waits until an hour
/// after the clock is right again, and nobody is told that validation stalls.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checks_wait_while_the_clock_may_be_wrong_after_a_step() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::with_time(None, Some(&time)).await;
    s.c.state.edges.backdate_start(Duration::from_hours(12));
    s.c.state.clock.last_step();
    let post = async |n: &str| {
        let wire = s.world.answer(&name(&format!("{n}.")), RecordType::A);
        let mut lines = s.logged(n, "A", wire, time.now());
        lines[1]["ts"] = json!(ts(time.now()));
        s.post(lines).await;
        picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    };
    post("www.test").await;
    post("mail.test").await;
    let kinds = "SELECT coalesce(group_concat(DISTINCT kind), '') FROM alerts WHERE kind LIKE 'dnssec%'";
    let results = "SELECT count(*) FROM dnssec_results";
    let queued = async || picket_core::dnssec::queue_depth(&s.c.state).await.unwrap();
    // The world's signatures end in 30 days.
    time.step_wall(jiff::SignedDuration::from_hours(24 * 40));
    // An edge on the same host dates its records by the same clock.
    post("bits.test").await;
    s.run().await;
    assert_eq!((queued().await, s.sql::<i64>(results).await), (3, 0));
    time.advance(Duration::from_secs(180));
    time.step_wall(jiff::SignedDuration::from_hours(-24 * 40));
    s.c.state.clock.last_step();
    for _ in 0..59 {
        time.advance(Duration::from_secs(60));
        s.run().await;
        picket_core::dnssec::unavailable_check(&s.c.state).await.unwrap();
    }
    assert_eq!((queued().await, s.sql::<i64>(results).await), (3, 0));
    // The hour is over: the next look finds them waiting, but not for long, and then they are checked.
    time.advance(Duration::from_secs(60));
    picket_core::dnssec::unavailable_check(&s.c.state).await.unwrap();
    s.run().await;
    for n in ["www.test", "mail.test", "bits.test"] {
        assert_eq!(s.outcome(n).await, "secure", "{n}");
    }
    assert_eq!(s.sql::<String>(kinds).await, "");
}

/// A step of the clock during a check: its result doesn't count, and the check is made again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_during_which_the_clock_steps_is_made_again() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::with_time(None, Some(&time)).await;
    s.c.state.clock.last_step();
    s.c.state.dnssec.set_resolver(Arc::new(StepAtRoot {
        world: ZoneResolver(s.world.clone()),
        time: time.clone(),
        by: jiff::SignedDuration::from_hours(24 * 40),
        stepped: Default::default(),
    }));
    let wire = s.world.answer(&name("www.test."), RecordType::A);
    s.post(s.logged("www.test", "A", wire, Timestamp::now())).await;
    s.run().await;
    assert!(s.results("www.test").await.is_empty());
    time.step_wall(jiff::SignedDuration::from_hours(-24 * 40));
    s.c.state.clock.last_step();
    time.advance(Duration::from_secs(3600));
    s.run().await;
    assert_eq!(s.outcome("www.test").await, "secure");
}

/// Issue #2498: an open `dnssec_unavailable` follows what holds now, and resolves once answers are
/// validated again, though others still wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dnssec_unavailable_resolves_when_validation_runs_again() {
    let s = Setup::new(None).await;
    s.c.state.dnssec.set_resolver(Arc::new(Refusing));
    s.c.state.edges.backdate_start(Duration::from_hours(12));
    s.post(vec![fallback(&s, "www.test"), fallback(&s, "bits.test")])
        .await;
    s.run().await;
    waiting_since(&s, "%", "-2 hours").await;
    assert_eq!(stalled(&s).await, 1);
    s.post(vec![fallback(&s, "x.ent.test")]).await;
    s.run().await;
    assert_eq!(stalled(&s).await, 1);
    assert_eq!(
        s.sql::<i64>("SELECT details_json ->> 'waiting' FROM alerts WHERE kind = 'dnssec_unavailable'")
            .await,
        3,
        "the open alert's count follows"
    );
    // The group answers again: a new answer is validated while the three wait for their next try.
    s.c.state
        .dnssec
        .set_resolver(Arc::new(ZoneResolver(s.world.clone())));
    s.post(vec![fallback(&s, "mail.test")]).await;
    s.run().await;
    assert_eq!(s.outcome("mail.test").await, "secure");
    assert_eq!(picket_core::dnssec::queue_depth(&s.c.state).await.unwrap(), 3);
    assert_eq!(stalled(&s).await, 0, "validation runs again");
}

/// `dnssec_unavailable` is raised while candidates wait and none is validated. An Indeterminate result (every
/// try was refused) validated nothing, so it doesn't hold the condition off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn indeterminate_results_do_not_hold_off_dnssec_unavailable() {
    let s = Setup::new(None).await;
    s.c.state.dnssec.set_resolver(Arc::new(Refusing));
    let open = || async {
        s.sql::<i64>("SELECT count(*) FROM alerts WHERE kind = 'dnssec_unavailable' AND state = 'open'")
            .await
    };
    // Fallback candidates waiting for two hours, their requests refused and retried.
    for qname in ["www.test", "bits.test"] {
        s.post(vec![fallback(&s, qname)]).await;
    }
    s.run().await;
    waiting_since(&s, "%", "-2 hours").await;
    s.c.state.edges.backdate_start(Duration::from_hours(3));
    // One whose last try is refused too now: Indeterminate.
    s.post(vec![fallback(&s, "mail.test")]).await;
    last_try(&s, "mail.test").await;
    s.run().await;
    assert_eq!(s.outcome("mail.test").await, "indeterminate");
    picket_core::dnssec::unavailable_check(&s.c.state).await.unwrap();
    assert_eq!(
        open().await,
        1,
        "candidates waited two hours and none was validated"
    );
}

/// README §2 Clocks: validation (signatures are checked against the wall clock) and drops by
/// age wait until the clock is synchronised.
/// README §2 Clocks, core.md §8: while the wall clock isn't synchronised nothing is validated or
/// dropped by age, and admission's stamps wait for it too: items admitted meanwhile are stamped
/// when it synchronises, so they are neither dropped as old (a clock behind) nor held until a
/// date a clock ahead gave, and `dnssec_unavailable` isn't raised from those stamps. An item
/// stamped by a synchronised clock still goes once it is older than the retention window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn validation_and_admission_stamps_wait_for_a_synchronised_clock() {
    let (s, f) = crosscheck_setup(true).await;
    wait_lookup_exclude(&s).await;
    s.c.state.clock.pin(false);
    s.post(vec![fallback(&s, "www.expired.test")]).await;
    s.post(vec![s.q(
        "ads.example.com",
        "A",
        "NOERROR",
        "allow",
        None,
        &["0.0.0.0"],
        json!({}),
    )])
    .await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    // What an unsynchronised clock stamps: long ago, or far ahead.
    s.c.state
        .db
        .write(|db| {
            for t in ["dnssec_queue", "crosscheck_queue"] {
                db.execute(
                    &format!(
                        "UPDATE {t} SET first_seen = '2000-01-01T00:00:00.000000Z', next_at = '2100-01-01T00:00:00.000000Z'"
                    ),
                    [],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    f.answers.lock().unwrap().insert(
        "ads.example.com".into(),
        (0, vec![Ipv4Addr::new(0, 0, 0, 0)], None, None),
    );
    assert_eq!(
        s.sql::<i64>("SELECT count(*) FROM dnssec_results").await,
        0,
        "no validation"
    );
    // Both records' fallback queries.
    assert_eq!(
        s.sql::<i64>("SELECT count(*) FROM dnssec_queue").await,
        2,
        "nothing dropped"
    );
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    assert_eq!(s.metric("dnssec_dropped", &[]).await, 0.0);
    assert_eq!(
        s.metric("crosscheck", &[("result", "dropped")]).await,
        0.0,
        "nothing dropped"
    );
    // Synchronised: the items are stamped now; none is dropped as old, none waits until 2100,
    // and nothing waited long enough for `dnssec_unavailable`.
    s.c.state.clock.pin(true);
    picket_core::dnssec::unavailable_check(&s.c.state).await.unwrap();
    assert_eq!(
        s.sql::<i64>("SELECT count(*) FROM alerts WHERE kind = 'dnssec_unavailable' AND state = 'open'")
            .await,
        0
    );
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    assert_eq!(s.metric("dnssec_dropped", &[]).await, 0.0);
    assert_eq!(s.metric("crosscheck", &[("result", "dropped")]).await, 0.0);
    assert_eq!(
        s.results("www.expired.test").await.len(),
        1,
        "validated once the clock is synchronised"
    );
    assert_eq!(
        s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await,
        0,
        "the sinkhole check ran"
    );
    // An item a synchronised clock stamped long ago goes, counted.
    s.post(vec![fallback(&s, "www.nokey.test")]).await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    s.c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE dnssec_queue SET first_seen = '2000-01-01T00:00:00.000000Z', next_at = '2100-01-01T00:00:00.000000Z'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    assert_eq!(s.metric("dnssec_dropped", &[]).await, 1.0);
}

/// A check of the answer `wire` in `w`, with `limits` and the chain as `chain` changes it.
async fn checked(
    w: &Arc<World>,
    wire: &[u8],
    limits: picket_core::dnssec::validator::Limits,
    chain: Rewrite,
) -> picket_core::dnssec::validator::Verdict {
    checked_with(Arc::default(), w, wire, limits, chain).await
}

/// [`checked`], with what `cache` has.
async fn checked_with(
    cache: Arc<picket_core::dnssec::validator::ChainCache>,
    w: &Arc<World>,
    wire: &[u8],
    limits: picket_core::dnssec::validator::Limits,
    chain: Rewrite,
) -> picket_core::dnssec::validator::Verdict {
    use picket_core::dnssec::validator::{self, Limiter, Shared};
    let shared = Shared {
        resolver: Arc::new(Changed(ZoneResolver(w.clone()), chain)),
        cache,
        limiter: Arc::new(Limiter::new(6000)),
        anchors: Arc::new(w.anchors()),
        clock: Arc::new(picket_core::clock::Clock::new()),
        limits,
    };
    let query = Message::from_vec(wire).unwrap().queries.remove(0);
    validator::validate_logged(&shared, query, wire, u64::from(now())).await
}

/// A check over its limits ends and counts as failed.
#[tokio::test]
async fn the_work_of_a_check_is_limited() {
    let w = World::standard();
    let wire = w.answer(&name("www.test."), RecordType::A);
    use picket_core::dnssec::validator::{Limits, Outcome};
    let unchanged: Rewrite = Arc::new(|_, _, _| {});
    let usual = checked(&w, &wire, Limits::default(), unchanged.clone()).await;
    assert_eq!(usual.outcome, Some(Outcome::Secure), "{usual:?}");
    assert_eq!(usual.failed, None, "{usual:?}");
    let (lookups, work) = (usual.lookups, Duration::from_secs(60));
    for (limits, ends) in [
        (
            Limits {
                lookups,
                work,
                ..Limits::default()
            },
            false,
        ),
        (
            Limits {
                lookups: lookups - 1,
                work,
                ..Limits::default()
            },
            true,
        ),
        (
            Limits {
                lookups,
                work: Duration::ZERO,
                ..Limits::default()
            },
            true,
        ),
    ] {
        let v = checked(&w, &wire, limits, unchanged.clone()).await;
        assert_eq!(v.outcome.is_none(), ends, "{limits:?} {v:?}");
        assert_eq!(v.retry(), ends, "{limits:?} {v:?}");
    }
}

/// A check counts as failed when a reply has more records than are judged.
#[tokio::test]
async fn the_records_of_a_reply_are_limited() {
    let w = World::standard();
    let wire = w.answer(&name("www.test."), RecordType::A);
    use picket_core::dnssec::validator::{Limits, MAX_RECORDS};
    for (records, failed) in [(MAX_RECORDS, false), (MAX_RECORDS + 1, true)] {
        let chain: Rewrite = Arc::new(move |n, t, m| {
            if t == RecordType::DNSKEY {
                let r = Record::from_rdata(n.clone(), 300, RData::A(A(Ipv4Addr::new(192, 0, 2, 1))));
                // The question and the OPT count too.
                let more = records - 2 - m.answers.len() - m.authorities.len() - m.additionals.len();
                m.additionals.extend(std::iter::repeat_n(r, more));
            }
        });
        let v = checked(&w, &wire, Limits::default(), chain).await;
        assert_eq!(v.failed.is_some(), failed, "{records}: {v:?}");
    }
}

/// An answer from the log is judged however many records it has: a forged one stays Bogus.
#[tokio::test]
async fn a_logged_answer_is_judged_whatever_its_size() {
    use picket_core::dnssec::validator::{Limits, MAX_RECORDS, MAX_SIGNATURES, Outcome};
    let w = World::standard();
    let mut forged = w.answer_message(&name("www.test."), RecordType::A);
    forged.answers[0].data = RData::A(A(Ipv4Addr::new(203, 0, 113, 9)));
    let mut signatures = forged.clone();
    let signature = forged
        .answers
        .iter()
        .find(|r| r.record_type() == RecordType::RRSIG);
    signatures
        .answers
        .extend(vec![signature.unwrap().clone(); MAX_SIGNATURES]);
    let mut records = forged.clone();
    let address = Record::from_rdata(name("."), 300, RData::A(A(Ipv4Addr::LOCALHOST)));
    records.additionals = vec![address; MAX_RECORDS];
    for m in [forged, signatures, records] {
        let wire = m.to_vec().unwrap();
        assert!(wire.len() <= 4096, "{}", wire.len());
        let v = checked(&w, &wire, Limits::default(), Arc::new(|_, _, _| {})).await;
        assert_eq!((v.outcome, &v.failed), (Some(Outcome::Bogus), &None), "{v:?}");
    }
}

/// Records beside those that answer the question don't hold back a Bogus. A failed request still does.
#[tokio::test]
async fn an_answers_other_records_do_not_hold_back_its_verdict() {
    use hickory_proto::dnssec::rdata::{DNSSECRData, NSEC, RRSIG, SigInput};
    use hickory_proto::rr::SerialNumber;
    use picket_core::dnssec::validator::{Limits, Outcome};
    let w = World::standard();
    let few = Limits {
        requests: 12,
        ..Limits::default()
    };
    let address =
        |owner: &str| Record::from_rdata(name(owner), 300, RData::A(A(Ipv4Addr::new(203, 0, 113, 9))));
    let alias = |owner: &str, to: &str| Record::from_rdata(name(owner), 300, RData::CNAME(CNAME(name(to))));
    let question = name("www.test.");
    let genuine = w.answer_message(&question, RecordType::A);
    let others: Vec<Record> = (0..20)
        .map(|i| address(&format!("x{i}.unsigned.test.")))
        .collect();
    let answer = |answers: &[Record]| {
        let mut m = genuine.clone();
        m.answers = [answers, &others].concat();
        m
    };
    let mut beside = genuine.clone();
    beside.answers = vec![address("www.test.")];
    beside.authorities.clone_from(&others);
    let mut denied = answer(&[]);
    denied.metadata.response_code = ResponseCode::NXDomain;
    let hops: Vec<Record> = (0..18)
        .map(|i| {
            alias(
                &format!("h{i}.unsigned.test."),
                &format!("h{}.unsigned.test.", i + 1),
            )
        })
        .collect();
    let long = [vec![alias("www.test.", "h0.unsigned.test.")], hops].concat();
    // The genuine data beside what contradicts it.
    let elsewhere = [
        alias("www.test.", "x0.unsigned.test."),
        address("x0.unsigned.test."),
    ];
    let both = answer(&[&elsewhere[..], &genuine.answers[..]].concat());
    let mut denied_too = answer(&genuine.answers);
    denied_too.metadata.response_code = ResponseCode::NXDomain;
    // Proofs that do not verify.
    let mut proofs = genuine.clone();
    let soa = SOA::new(name("."), name("."), 1, 1, 1, 1, 1);
    proofs.answers.clear();
    proofs.authorities = vec![Record::from_rdata(name("."), 300, RData::SOA(soa))];
    // Signed by a zone that does not contain them, by themselves and by the root.
    for (i, signer) in ["z.", "", "."].into_iter().cycle().take(30).enumerate() {
        let owner = name(&format!(
            "x{i}.{}test.",
            "a.".repeat(if signer.is_empty() { 20 } else { 40 })
        ));
        let nsec = NSEC::new(name("z."), [RecordType::A]);
        let input = SigInput {
            type_covered: RecordType::NSEC,
            algorithm: hickory_proto::dnssec::Algorithm::ED25519,
            num_labels: owner.num_labels(),
            original_ttl: 300,
            sig_expiration: SerialNumber::new(now() + 86_400),
            sig_inception: SerialNumber::new(now() - 86_400),
            key_tag: 1,
            signer_name: if signer.is_empty() {
                owner.clone()
            } else {
                name(signer)
            },
        };
        let sig = RRSIG::from_sig(input, vec![0; 64]);
        proofs.authorities.extend(
            [DNSSECRData::NSEC(nsec), DNSSECRData::RRSIG(sig)]
                .map(|d| Record::from_rdata(owner.clone(), 300, RData::DNSSEC(d))),
        );
    }
    let forged = [
        both,
        denied_too,
        proofs,
        answer(&[address("www.test.")]),
        beside,
        denied,
        answer(&[alias("www.test.", "www.test.")]),
        answer(&[alias("www.test.", "x0.unsigned.test.")]),
        answer(&long),
    ];
    let unchanged: Rewrite = Arc::new(|_, _, _| {});
    let fails: Rewrite = Arc::new(|_, t, m| {
        if t == RecordType::DNSKEY {
            m.metadata.response_code = ResponseCode::ServFail;
        }
    });
    for m in &forged {
        let wire = m.to_vec().unwrap();
        let cache = Arc::default();
        for _ in 0..2 {
            let v = checked_with(Arc::clone(&cache), &w, &wire, few, unchanged.clone()).await;
            assert_eq!((v.outcome, &v.failed), (Some(Outcome::Bogus), &None), "{m} {v:?}");
            assert!(v.requests <= 2 * few.requests, "{v:?}");
        }
        let v = checked(&w, &wire, few, fails.clone()).await;
        assert!(v.failed.is_some(), "{m} {v:?}");
    }
    let v = checked(&w, &answer(&genuine.answers).to_vec().unwrap(), few, unchanged).await;
    assert!(v.outcome != Some(Outcome::Bogus) || v.failed.is_some(), "{v:?}");
}

/// A failed NS query counts too where a zone has no DS and its keys don't come.
#[tokio::test]
async fn a_failed_request_counts_where_a_zones_keys_do_not_come() {
    use picket_core::dnssec::validator::{Limits, Outcome};
    use std::sync::atomic::{AtomicU32, Ordering};
    let mut w = Arc::into_inner(World::standard()).unwrap();
    w.without_ds.insert(name("other.test."));
    let w = Arc::new(w);
    let wire = w.answer(&name("www.other.test."), RecordType::A);
    for failing in 0.. {
        let sent = Arc::new(AtomicU32::new(0));
        let count = sent.clone();
        let chain: Rewrite = Arc::new(move |n, t, m| {
            if *n == name("other.test.") && t == RecordType::DNSKEY {
                m.answers.clear();
                m.authorities.clear();
            }
            if t == RecordType::NS && count.fetch_add(1, Ordering::Relaxed) == failing {
                m.metadata.response_code = ResponseCode::ServFail;
            }
        });
        let v = checked(&w, &wire, Limits::default(), chain).await;
        if sent.load(Ordering::Relaxed) <= failing {
            assert_eq!((v.outcome, &v.failed), (Some(Outcome::Insecure), &None), "{v:?}");
            break;
        }
        assert!(v.failed.is_some(), "{failing}: {v:?}");
    }
}

/// An alias without its signature isn't Bogus while its zone's keys can't be asked for.
#[tokio::test]
async fn a_missing_signature_is_not_held_against_an_answer_without_its_zones_keys() {
    use picket_core::dnssec::validator::Limits;
    let w = World::standard();
    let alias = name("alias-www.test.");
    let mut m = w.answer_message(&alias, RecordType::A);
    m.answers
        .retain(|r| r.record_type() != RecordType::RRSIG || r.name != alias);
    let chain: Rewrite = Arc::new(|n, t, m| {
        if *n == name("test.") && t == RecordType::DNSKEY {
            m.metadata.response_code = ResponseCode::ServFail;
        }
    });
    let v = checked(&w, &m.to_vec().unwrap(), Limits::default(), chain).await;
    assert!(v.failed.is_some(), "{v:?}");
}

/// The signature of a wildcard's set comes with the proof it needs when it is asked for again, also where the
/// set is judged by itself.
#[tokio::test]
async fn a_wildcards_signature_brings_its_proof() {
    use picket_core::dnssec::validator::{Limits, Outcome};
    use std::sync::atomic::{AtomicU32, Ordering};
    // Behind an alias from a wildcard, and behind one that is not.
    for owner in ["*.ws.test.", "q.ws.test."] {
        let mut w = Arc::into_inner(World::standard()).unwrap();
        let test = w.zones.iter_mut().find(|z| z.apex == name("test.")).unwrap();
        let alias = RData::CNAME(CNAME(name("x.wdata.test.")));
        test.records.push(Record::from_rdata(name(owner), 300, alias));
        let w = Arc::new(w);
        let mut m = w.answer_message(&name("q.ws.test."), RecordType::A);
        m.answers
            .retain(|r| r.record_type() != RecordType::RRSIG || r.name != name("x.wdata.test."));
        let wire = m.to_vec().unwrap();
        for failing in 0.. {
            let sent = Arc::new(AtomicU32::new(0));
            let count = sent.clone();
            let chain: Rewrite = Arc::new(move |_, _, m| {
                if count.fetch_add(1, Ordering::Relaxed) == failing {
                    m.metadata.response_code = ResponseCode::ServFail;
                }
            });
            let v = checked(&w, &wire, Limits::default(), chain).await;
            if sent.load(Ordering::Relaxed) <= failing {
                assert_eq!((v.outcome, &v.failed), (Some(Outcome::Secure), &None), "{v:?}");
                break;
            }
            assert!(
                v.outcome != Some(Outcome::Bogus) || v.failed.is_some(),
                "{failing}: {v:?}"
            );
        }
    }
}

/// The world with the signed zone `kid.other.test.`, below one without a DS in its parent.
fn below_no_ds() -> Arc<World> {
    let mut w = Arc::into_inner(World::standard()).unwrap();
    let t = now();
    w.zones.push(Zone {
        apex: name("kid.other.test."),
        key: Some(Key::generate()),
        published: None,
        ds_key: None,
        window: (t - 86_400, t + 30 * 86_400),
        data_window: None,
        records: vec![Record::from_rdata(
            name("www.kid.other.test."),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 70))),
        )],
    });
    w.without_ds.insert(name("other.test."));
    Arc::new(w)
}

/// So is one in a zone there whose name has an underscore or a slash, as those of reverse zones may.
#[tokio::test]
async fn a_zone_with_an_unusual_name_below_one_without_a_ds_is_insecure() {
    use picket_core::dnssec::validator::{Limits, Outcome};
    for label in ["a_b", "0/25"] {
        let mut w = Arc::into_inner(below_no_ds()).unwrap();
        let below = |first: &str, n: &hickory_proto::rr::Name| n.prepend_label(first.as_bytes()).unwrap();
        let kid = w
            .zones
            .iter_mut()
            .find(|z| z.apex == name("kid.other.test."))
            .unwrap();
        kid.apex = below(label, &name("other.test."));
        let www = below("www", &kid.apex);
        kid.records[0].name = www.clone();
        let w = Arc::new(w);
        let unchanged: Rewrite = Arc::new(|_, _, _| {});
        let v = checked(&w, &w.answer(&www, RecordType::A), Limits::default(), unchanged).await;
        assert_eq!((v.outcome, &v.failed), (Some(Outcome::Insecure), &None), "{v:?}");
    }
}

/// A signature that an upstream left out is asked for again, also behind an alias from a wildcard with an
/// NSEC3 proof.
#[tokio::test]
async fn a_signature_left_out_behind_a_wildcards_alias_is_asked_for() {
    use picket_core::dnssec::validator::{Limits, Outcome};
    let mut w = Arc::into_inner(World::standard()).unwrap();
    let alias = Record::from_rdata(
        name("*.ws.test."),
        300,
        RData::CNAME(CNAME(name("www.other.test."))),
    );
    let test = w.zones.iter_mut().find(|z| z.apex == name("test.")).unwrap();
    test.records.push(alias);
    let w = Arc::new(w);
    let mut m = w.answer_message(&name("q.ws.test."), RecordType::A);
    m.authorities = w.nsec3_at(&name("test."), &name("q.ws.test."), None);
    m.answers
        .retain(|r| r.record_type() != RecordType::RRSIG || r.name != name("www.other.test."));
    assert_eq!(m.answers.len(), 3, "{m}");
    let unchanged: Rewrite = Arc::new(|_, _, _| {});
    let v = checked(&w, &m.to_vec().unwrap(), Limits::default(), unchanged).await;
    assert_eq!((v.outcome, &v.failed), (Some(Outcome::Secure), &None), "{v:?}");
}

/// The honest answers of [`honest_answers_longer_than_their_preview_raise_no_alert`], changed: a proof counts
/// only for what it covers, and a signature only for the very set it is of.
#[tokio::test]
async fn a_proof_or_a_signature_of_something_else_is_no_excuse() {
    use picket_core::dnssec::validator::{Limits, Outcome};
    let mut w = Arc::into_inner(World::standard()).unwrap();
    let address =
        |owner: &str, i: u8| Record::from_rdata(name(owner), 300, RData::A(A(Ipv4Addr::new(192, 0, 2, i))));
    let test = w.zones.iter_mut().find(|z| z.apex == name("test.")).unwrap();
    for owner in ["large.test.", "*.large.test."] {
        test.records.extend((1..=6).map(|i| address(owner, i)));
    }
    let alias = RData::CNAME(CNAME(name("x.large.test.")));
    test.records
        .push(Record::from_rdata(name("to-large3.test."), 300, alias));
    let w = Arc::new(w);
    let answer = |qname: &str| w.answer_message(&name(qname), RecordType::A);
    let mut uncovered = answer("to-large3.test.");
    uncovered.authorities = w.nsec3_at(&name("test."), &name("y.large.test."), None);
    let mut forged = answer("www.test.");
    forged.answers = vec![address("www.test.", 99)];
    forged.authorities = w
        .answer_message(&name("unsigned.test."), RecordType::DS)
        .authorities;
    let (mut added, mut removed) = (answer("large.test."), answer("large.test."));
    added.answers.insert(0, address("large.test.", 99));
    removed.answers.remove(0);
    for (what, m) in [
        ("a proof that covers another name", uncovered),
        ("a proof that another zone is unsigned", forged),
        ("an address added", added),
        ("an address removed", removed),
    ] {
        let unchanged: Rewrite = Arc::new(|_, _, _| {});
        let v = checked(&w, &m.to_vec().unwrap(), Limits::default(), unchanged).await;
        assert_eq!(
            (v.outcome, &v.failed),
            (Some(Outcome::Bogus), &None),
            "{what}: {v:?}"
        );
    }
}

/// An answer below a zone without a DS is insecure, also an empty reply, and a DS signed by a zone whose keys
/// don't come.
#[tokio::test]
async fn what_says_nothing_of_its_zone_is_judged_by_where_it_is() {
    use picket_core::dnssec::validator::{Limits, Outcome};
    let mut w = Arc::into_inner(below_no_ds()).unwrap();
    let window = w.zones[0].window;
    w.zones.push(Zone {
        apex: name("deep.kid.other.test."),
        key: Some(Key::generate()),
        published: None,
        ds_key: None,
        window,
        data_window: None,
        records: vec![],
    });
    let w = Arc::new(w);
    let keyless: Rewrite = Arc::new(|n, t, m| {
        if *n == name("other.test.") && t == RecordType::DNSKEY {
            let soa = SOA::new(name("other.test."), name("other.test."), 1, 1, 1, 1, 1);
            m.answers.clear();
            m.authorities = vec![Record::from_rdata(name("other.test."), 300, RData::SOA(soa))];
        }
    });
    let unchanged: Rewrite = Arc::new(|_, _, _| {});
    let emptied = |mut m: Message| {
        m.answers.clear();
        m.authorities.clear();
        m
    };
    let empty = |qname: &str| emptied(w.answer_message(&name(qname), RecordType::AAAA));
    let ds = |qname: &str| w.answer_message(&name(qname), RecordType::DS);
    let mut forged = ds("other.test.");
    forged.answers = ds("kid.other.test.").answers;
    forged
        .answers
        .iter_mut()
        .for_each(|r| r.name = name("other.test."));
    for (m, chain, want) in [
        (empty("www.kid.other.test."), &unchanged, Outcome::Insecure),
        (empty("www.kid.other.test."), &keyless, Outcome::Insecure),
        (ds("kid.other.test."), &keyless, Outcome::Insecure),
        (emptied(ds("deep.kid.other.test.")), &unchanged, Outcome::Insecure),
        (empty("www.test."), &unchanged, Outcome::Bogus),
        (forged, &unchanged, Outcome::Bogus),
    ] {
        let v = checked(&w, &m.to_vec().unwrap(), Limits::default(), chain.clone()).await;
        assert_eq!((v.outcome, &v.failed), (Some(want), &None), "{m} {v:?}");
    }
}

/// Takes every signature out of `m`, or all but the SOA's, or every record.
fn take_out(m: &mut Message, what: u8) {
    use hickory_proto::dnssec::rdata::DNSSECRData;
    let kept = |r: &Record| match &r.data {
        RData::DNSSEC(DNSSECRData::RRSIG(g)) => what == 1 && g.input().type_covered == RecordType::SOA,
        _ => what < 2,
    };
    m.answers.retain(kept);
    m.authorities.retain(kept);
    if what == 2 && m.metadata.response_code == ResponseCode::NXDomain {
        m.metadata.response_code = ResponseCode::NoError;
    }
}

/// A reply that comes empty or without its signatures once is asked for again, whichever it is.
#[tokio::test]
async fn one_reply_that_lacks_something_does_not_change_the_verdict() {
    use picket_core::dnssec::validator::{self, ChainCache, Limiter, Limits, Shared, Subject};
    use std::sync::atomic::{AtomicU32, Ordering};
    let w = below_no_ds();
    for (qname, qtype) in [
        ("www.test.", RecordType::A),
        ("gone.test.", RecordType::A),
        ("www.kid.other.test.", RecordType::A),
    ] {
        let wire = w.answer(&name(qname), qtype);
        for (lacks, logged) in (0..3).flat_map(|lacks| [(lacks, true), (lacks, false)]) {
            let mut usual = None;
            // The first round, with no such reply, tells what is usual.
            for lacking in std::iter::once(u32::MAX).chain(0..) {
                let sent = Arc::new(AtomicU32::new(0));
                let count = sent.clone();
                let chain: Rewrite = Arc::new(move |_, _, m| {
                    if count.fetch_add(1, Ordering::Relaxed) == lacking {
                        take_out(m, lacks);
                    }
                });
                let shared = Shared {
                    resolver: Arc::new(Changed(ZoneResolver(w.clone()), chain)),
                    cache: Arc::new(ChainCache::default()),
                    limiter: Arc::new(Limiter::new(6000)),
                    anchors: Arc::new(w.anchors()),
                    clock: Arc::new(picket_core::clock::Clock::new()),
                    limits: Limits::default(),
                };
                let query = validator::question(&name(qname), qtype);
                let subject = match logged {
                    true => Subject::Logged { query, wire: &wire },
                    false => Subject::Fallback { query },
                };
                let v = validator::validate(&shared, subject, u64::from(now())).await;
                let usual = *usual.get_or_insert(v.outcome);
                assert_eq!(
                    (v.outcome, &v.failed),
                    (usual, &None),
                    "{qname} {lacks} {logged} {lacking} {v:?}"
                );
                if lacking != u32::MAX && sent.load(Ordering::Relaxed) <= lacking {
                    break;
                }
            }
        }
    }
}

/// Replies that lack their signatures, however often they are asked for, don't stay for the next check. Within
/// one they do.
#[tokio::test]
async fn a_reply_without_its_signatures_is_not_cached() {
    use picket_core::dnssec::validator::{ChainCache, Limits, Outcome};
    let w = World::standard();
    let wire = w.answer(&name("www.test."), RecordType::A);
    let bare: Rewrite = Arc::new(|_, t, m| {
        if t == RecordType::DS {
            m.answers.retain(|r| r.record_type() != RecordType::RRSIG);
        }
    });
    let cache: Arc<ChainCache> = Arc::default();
    let v = checked_with(cache.clone(), &w, &wire, Limits::default(), bare).await;
    assert_eq!(v.outcome, Some(Outcome::Bogus), "{v:?}");
    assert!(v.requests < 20, "{v:?}");
    let v = checked_with(cache, &w, &wire, Limits::default(), Arc::new(|_, _, _| {})).await;
    assert_eq!((v.outcome, &v.failed), (Some(Outcome::Secure), &None), "{v:?}");
}

/// The world with the signed zone `kid.unsigned.test.`, below an unsigned one.
fn below_unsigned() -> Arc<World> {
    let mut w = Arc::into_inner(World::standard()).unwrap();
    let window = w.zones[0].window;
    w.zones.push(Zone {
        apex: name("kid.unsigned.test."),
        key: Some(Key::generate()),
        published: None,
        ds_key: None,
        window,
        data_window: None,
        records: vec![Record::from_rdata(
            name("www.kid.unsigned.test."),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 70))),
        )],
    });
    Arc::new(w)
}

/// A DS that came without its signature is asked for in the next check when this one had a failed request, or
/// ended Secure in spite of it.
#[tokio::test]
async fn a_ds_without_its_signature_is_kept_only_after_a_clean_insecure_check() {
    use picket_core::dnssec::validator::{ChainCache, Limits, Outcome};
    use std::sync::atomic::{AtomicU32, Ordering};
    let w = below_unsigned();
    // The number of requests for the DS of `zone` in a check of `wire`.
    let asked = async |cache: &Arc<ChainCache>, zone: &str, wire: &[u8], change: Rewrite| {
        let sent = Arc::new(AtomicU32::new(0));
        let (count, zone) = (sent.clone(), name(zone));
        let chain: Rewrite = Arc::new(move |n, t, m| {
            if *n == zone && t == RecordType::DS {
                count.fetch_add(1, Ordering::Relaxed);
            }
            change(n, t, m);
        });
        let v = checked_with(cache.clone(), &w, wire, Limits::default(), chain).await;
        (v, sent.load(Ordering::Relaxed))
    };
    let unchanged: Rewrite = Arc::new(|_, _, _| {});
    let wire = w.answer(&name("www.kid.unsigned.test."), RecordType::A);
    // Whichever request fails after the one for that DS.
    let mut failed = 0;
    for failing in 0..20 {
        let count = AtomicU32::new(0);
        let fails: Rewrite = Arc::new(move |_, _, m| {
            if count.fetch_add(1, Ordering::Relaxed) == failing {
                m.metadata.response_code = ResponseCode::ServFail;
            }
        });
        let cache: Arc<ChainCache> = Arc::default();
        let (v, sent) = asked(&cache, "kid.unsigned.test.", &wire, fails).await;
        if v.failed.is_none() || v.outcome != Some(Outcome::Insecure) || sent < 5 {
            continue;
        }
        failed += 1;
        let (v, sent) = asked(&cache, "kid.unsigned.test.", &wire, unchanged.clone()).await;
        assert_eq!((v.outcome, &v.failed), (Some(Outcome::Insecure), &None), "{v:?}");
        assert!(sent > 0, "{failing} {v:?}");
    }
    assert!(failed > 0);

    let other = w.answer_message(&name("www.other.test."), RecordType::A);
    let mut beside = w.answer_message(&name("www.test."), RecordType::A);
    beside.authorities.clone_from(&other.answers);
    let strips: Rewrite = Arc::new(|n, t, m| {
        if *n == name("other.test.") && t == RecordType::DS {
            m.answers.retain(|r| r.record_type() != RecordType::RRSIG);
        }
    });
    let cache: Arc<ChainCache> = Arc::default();
    let (v, sent) = asked(&cache, "other.test.", &beside.to_vec().unwrap(), strips).await;
    assert_eq!((v.outcome, &v.failed), (Some(Outcome::Secure), &None), "{v:?}");
    assert!(sent > 0, "{v:?}");
    let (v, _) = asked(&cache, "other.test.", &other.to_vec().unwrap(), unchanged).await;
    assert_eq!((v.outcome, &v.failed), (Some(Outcome::Secure), &None), "{v:?}");
}

/// A signed zone's DS in an unsigned parent never has a signature. It is asked for again once, not in every
/// check, and one failed request doesn't make an answer there Bogus, not even to a question for that DS.
#[tokio::test]
async fn a_ds_in_an_unsigned_zone_is_not_asked_for_in_every_check() {
    use picket_core::dnssec::validator::{ChainCache, Limits, Outcome};
    use std::sync::atomic::{AtomicU32, Ordering};
    let w = below_unsigned();
    let unchanged: Rewrite = Arc::new(|_, _, _| {});
    for (qname, qtype) in [
        ("www.kid.unsigned.test.", RecordType::A),
        ("kid.unsigned.test.", RecordType::DS),
    ] {
        let wire = w.answer(&name(qname), qtype);
        let cache: Arc<ChainCache> = Arc::default();
        for again in [false, true] {
            let v = checked_with(cache.clone(), &w, &wire, Limits::default(), unchanged.clone()).await;
            assert_eq!((v.outcome, &v.failed), (Some(Outcome::Insecure), &None), "{v:?}");
            assert!(!again || v.requests <= 2, "{v:?}");
        }
        for failing in 0.. {
            let sent = Arc::new(AtomicU32::new(0));
            let count = sent.clone();
            let chain: Rewrite = Arc::new(move |_, _, m| {
                if count.fetch_add(1, Ordering::Relaxed) == failing {
                    m.metadata.response_code = ResponseCode::ServFail;
                }
            });
            let v = checked(&w, &wire, Limits::default(), chain).await;
            if sent.load(Ordering::Relaxed) <= failing {
                break;
            }
            assert!(
                v.outcome != Some(Outcome::Bogus) || v.failed.is_some(),
                "{failing} {v:?}"
            );
        }
    }
}

/// An empty reply doesn't take the place of one that only lacks its signature: with the DS over all of a zone's
/// keys, those need none.
#[tokio::test]
async fn an_empty_reply_does_not_replace_one_with_records() {
    use picket_core::dnssec::validator::{Limits, Outcome};
    use std::sync::atomic::{AtomicU32, Ordering};
    let w = World::standard();
    let wire = w.answer(&name("www.test."), RecordType::A);
    let sent = AtomicU32::new(0);
    let chain: Rewrite = Arc::new(move |n, t, m| {
        if *n == name("test.") && t == RecordType::DNSKEY {
            let first = sent.fetch_add(1, Ordering::Relaxed) == 0;
            m.answers
                .retain(|r| first && r.record_type() == RecordType::DNSKEY);
            m.authorities.clear();
        }
    });
    let v = checked(&w, &wire, Limits::default(), chain).await;
    assert_eq!((v.outcome, &v.failed), (Some(Outcome::Secure), &None), "{v:?}");
}

/// A server that answers every NS query below `unsigned.test.` with nothing is asked again once in a check. The
/// answer is Insecure, also when the zone's own DS reply comes empty the first time.
#[tokio::test]
async fn a_silent_server_is_not_asked_everything_twice() {
    use picket_core::dnssec::validator::{Limits, Outcome};
    let w = World::standard();
    let zone = name("unsigned.test.");
    for (deep, second) in (1..5).flat_map(|n| [(n, ResponseCode::NoError), (n, ResponseCode::NXDomain)]) {
        let asked: Arc<std::sync::Mutex<Vec<(String, RecordType)>>> = Arc::default();
        let (noted, zone) = (asked.clone(), zone.clone());
        let chain: Rewrite = Arc::new(move |n, t, m| {
            if !zone.zone_of(n) || !matches!(t, RecordType::NS | RecordType::DS) {
                return;
            }
            let mut noted = noted.lock().unwrap();
            let before = noted
                .iter()
                .filter(|(q, of)| *q == n.to_string() && *of == t)
                .count();
            noted.push((n.to_string(), t));
            if t == RecordType::NS || *n != zone || before == 0 {
                m.answers.clear();
                m.authorities.clear();
                m.metadata.response_code = if t == RecordType::NS && before > 0 {
                    second
                } else {
                    ResponseCode::NoError
                };
            }
        });
        let owner = name(&format!("{}unsigned.test.", "a.".repeat(deep)));
        let mut m = w.answer_message(&name("www.test."), RecordType::A);
        m.queries = vec![Query::query(owner.clone(), RecordType::A)];
        m.answers = vec![Record::from_rdata(
            owner,
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 7))),
        )];
        let v = checked(&w, &m.to_vec().unwrap(), Limits::default(), chain).await;
        assert_eq!(
            (v.outcome, &v.failed),
            (Some(Outcome::Insecure), &None),
            "{deep} {v:?}"
        );
        let asked = asked.lock().unwrap();
        let ns: Vec<_> = asked.iter().filter(|(_, t)| *t == RecordType::NS).collect();
        let names: std::collections::HashSet<_> = ns.iter().collect();
        assert_eq!(ns.len(), names.len() + 1, "{ns:?}");
    }
}

/// Whichever request of a check fails, a signed answer below a zone without a DS isn't Bogus.
#[tokio::test]
async fn a_failed_request_does_not_make_an_insecure_answer_bogus() {
    use picket_core::dnssec::validator::{Limits, Outcome};
    use std::sync::atomic::{AtomicU32, Ordering};
    let w = below_no_ds();
    let wire = w.answer(&name("www.kid.other.test."), RecordType::A);
    for failing in 0.. {
        let sent = Arc::new(AtomicU32::new(0));
        let count = sent.clone();
        let chain: Rewrite = Arc::new(move |_, _, m| {
            if count.fetch_add(1, Ordering::Relaxed) == failing {
                m.metadata.response_code = ResponseCode::ServFail;
            }
        });
        let v = checked(&w, &wire, Limits::default(), chain).await;
        if sent.load(Ordering::Relaxed) <= failing {
            assert_eq!((v.outcome, &v.failed), (Some(Outcome::Insecure), &None), "{v:?}");
            break;
        }
        assert!(v.failed.is_some(), "{failing}: {v:?}");
    }
}

/// A check of a name many zones down takes less than half the stack of Core's threads.
#[test]
fn a_check_fits_the_stack_of_cores_threads() {
    use picket_core::dnssec::validator::{self, ChainCache, Limiter, STACK, Shared, Subject};
    let t = now();
    let mut w = Arc::into_inner(World::standard()).unwrap();
    let mut apex = String::from("test.");
    for i in 0..25 {
        apex = format!("z{i}.{apex}");
        let a = RData::A(A(Ipv4Addr::new(192, 0, 2, 70)));
        w.zones.push(Zone {
            apex: name(&apex),
            key: Some(Key::generate()),
            published: None,
            ds_key: None,
            window: (t - 86_400, t + 30 * 86_400),
            data_window: None,
            records: vec![Record::from_rdata(name(&format!("www.{apex}")), 300, a)],
        });
    }
    let (w, q) = (Arc::new(w), name(&format!("www.{apex}")));
    let shared = Shared {
        resolver: Arc::new(ZoneResolver(w.clone())),
        cache: Arc::new(ChainCache::default()),
        limiter: Arc::new(Limiter::new(6000)),
        anchors: Arc::new(w.anchors()),
        clock: Arc::new(picket_core::clock::Clock::new()),
        limits: Default::default(),
    };
    let check = async move {
        let query = validator::question(&q, RecordType::A);
        let wire = w.answer(&q, RecordType::A);
        validator::validate(&shared, Subject::Logged { query, wire: &wire }, u64::from(t)).await
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_stack_size(STACK / 2)
        .enable_all()
        .build()
        .unwrap();
    let v = rt.block_on(async { tokio::spawn(check).await.unwrap() });
    assert!(v.requests > 25, "{v:?}");
}

/// core.md §8: work beyond `dnssec.max_per_minute` waits; the wait doesn't count against the
/// validation's timeout (a validation needing several requests at one a minute still ends
/// Secure, not timed out).
#[tokio::test(start_paused = true)]
async fn rate_waits_do_not_use_up_the_validation_timeout() {
    use picket_core::dnssec::validator::{self, ChainCache, Limiter, Shared, Subject};
    let w = World::standard();
    let shared = Shared {
        resolver: Arc::new(ZoneResolver(w.clone())),
        cache: Arc::new(ChainCache::default()),
        limiter: Arc::new(Limiter::new(1)),
        anchors: Arc::new(w.anchors()),
        clock: Arc::new(picket_core::clock::Clock::new()),
        limits: Default::default(),
    };
    // Five chain requests (past.test's DNSKEY and DS, test.'s, the root's DNSKEY): four waits of
    // a minute. The answer was received two hours ago, inside its signatures' window.
    let q = validator::question(&name("www.past.test."), RecordType::A);
    let wire = w.answer(&name("www.past.test."), RecordType::A);
    let started = tokio::time::Instant::now();
    let v = validator::validate(
        &shared,
        Subject::Logged {
            query: q,
            wire: &wire,
        },
        u64::from(now()) - 7200,
    )
    .await;
    assert!(
        started.elapsed() > validator::VALIDATION_TIMEOUT,
        "the requests took longer than the timeout at one a minute: {:?}",
        started.elapsed()
    );
    assert_eq!(v.failed, None, "{v:?}");
    assert_eq!(v.outcome, Some(validator::Outcome::Secure), "{v:?}");

    // Nor the time for asking once more, for an answer that came without its signature.
    let shared = Shared {
        cache: Arc::new(ChainCache::default()),
        limiter: Arc::new(Limiter::new(1)),
        ..shared
    };
    let q = validator::question(&name("www.test."), RecordType::A);
    let wire = w.stripped(&name("www.test."), RecordType::A);
    let logged = Subject::Logged {
        query: q,
        wire: &wire,
    };
    let v = validator::validate(&shared, logged, u64::from(now())).await;
    assert_eq!(v.outcome, Some(validator::Outcome::Secure), "{v:?}");
}

/// The world as core's chain resolver, with EDE `code` added to the answer for `question`.
struct EdeOnAnswer {
    world: ZoneResolver,
    question: (hickory_proto::rr::Name, RecordType),
    code: u16,
}

#[async_trait::async_trait]
impl picket_core::dnssec::validator::ChainResolver for EdeOnAnswer {
    async fn query(
        &self,
        qname: &hickory_proto::rr::Name,
        qtype: RecordType,
    ) -> Result<Vec<u8>, picket_core::dnssec::validator::ResolveError> {
        let wire = self.world.query(qname, qtype).await?;
        if (qname, qtype) != (&self.question.0, self.question.1) {
            return Ok(wire);
        }
        let mut m = Message::from_vec(&wire).unwrap();
        let mut edns = m.edns.take().unwrap_or_default();
        edns.options_mut()
            .insert(EdnsOption::Unknown(15, self.code.to_be_bytes().to_vec()));
        m.edns = Some(edns);
        Ok(m.to_vec().unwrap())
    }
}

/// core.md §8, issue #173: a fallback answer the edge marks stale, with EDE 3 (Stale Answer) or
/// EDE 19 (Stale NXDOMAIN Answer, RFC 8914 §4.20), gives no verdict: the item is tried again.
/// Any other EDE leaves the fallback's verdict standing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_fallback_answer_is_retried_for_ede_3_and_19() {
    use picket_core::dnssec::validator::{self, ChainCache, Limiter, Shared, Subject};
    let w = World::standard();
    for (qname, code, stale) in [
        ("nope.test.", 19u16, true),
        ("nope.test.", 3, true),
        ("www.test.", 3, true),
        ("nope.test.", 22, false),
        ("www.test.", 0, false),
    ] {
        let shared = Shared {
            resolver: Arc::new(EdeOnAnswer {
                world: ZoneResolver(w.clone()),
                question: (name(qname), RecordType::A),
                code,
            }),
            cache: Arc::new(ChainCache::default()),
            limiter: Arc::new(Limiter::new(600)),
            anchors: Arc::new(w.anchors()),
            clock: Arc::new(picket_core::clock::Clock::new()),
            limits: Default::default(),
        };
        let v = validator::validate(
            &shared,
            Subject::Fallback {
                query: validator::question(&name(qname), RecordType::A),
            },
            u64::from(now()),
        )
        .await;
        assert_eq!(v.failed, None, "{qname} EDE {code}: {v:?}");
        assert_eq!(v.stale, stale, "{qname} EDE {code}: {v:?}");
        assert_eq!(v.retry(), stale, "{qname} EDE {code}: {v:?}");
        if !stale {
            assert_eq!(
                v.outcome,
                Some(validator::Outcome::Secure),
                "{qname} EDE {code}: {v:?}"
            );
        }
    }
}

/// core.md §8 Outcomes: a record that takes a known Bogus result joins its alert's names, edges,
/// clients and groups.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_client_joins_a_known_bogus_alert() {
    let s = Setup::new(None).await;
    let wire = s.world.answer(&name("www.expired.test."), RecordType::A);
    let (a, id) = s.answer(&wire);
    let at = Timestamp::now();
    s.post(vec![
        a.clone(),
        s.q(
            "www.expired.test",
            "A",
            "NOERROR",
            "allow",
            Some((&id, at)),
            &["192.0.2.4"],
            json!({}),
        ),
    ])
    .await;
    s.run().await;
    s.post(vec![
        a,
        s.q(
            "www.expired.test",
            "A",
            "NOERROR",
            "allow",
            Some((&id, at)),
            &["192.0.2.4"],
            json!({"device": "second-client", "source_addr": "192.168.1.141"}),
        ),
    ])
    .await;
    s.run().await;
    assert_eq!(
        s.results("www.expired.test").await.len(),
        1,
        "the result is reused"
    );
    let d: Value = serde_json::from_str(
        &s.sql::<String>("SELECT details_json FROM alerts WHERE kind = 'dnssec_bogus'")
            .await,
    )
    .unwrap();
    let name0 = &d["names"][0];
    assert_eq!(name0["clients"], json!(["tablet", "second-client"]), "{d}");
    assert!(
        name0["resolved_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["client"] == json!("second-client")),
        "{d}"
    );
    assert_eq!(
        s.sql::<i64>("SELECT count FROM alerts WHERE kind = 'dnssec_bogus'")
            .await,
        1,
        "not raised again: the verdict isn't new"
    );
}

/// Each record is admitted once, with the analysis progress past it: a batch stopped before that
/// commit, or whose effects fail in the middle, admits nothing, and one stopped after it isn't
/// admitted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_analysed_again_is_admitted_once() {
    use picket_core::logs::analysis::{self, FailPoint, MAX_ATTEMPTS};
    let s = Setup::new(None).await;
    // One time, so the records share a partition.
    let at = ts(Timestamp::now());
    let rec = |qname: &str| {
        let extra = json!({"truncated": true, "ts": at});
        s.q(qname, "A", "NOERROR", "allow", None, &["192.0.2.1"], extra)
    };
    s.post(vec![
        rec("www.test"),
        rec("www.test"),
        rec("www.test"),
        rec("mail.test"),
    ])
    .await;
    let an = &s.c.state.analysis;
    let nothing = async |when: &str| {
        for t in ["dnssec_queue", "metric_outbox", "log_progress"] {
            let n = s.sql::<i64>(&format!("SELECT count(*) FROM {t}")).await;
            assert_eq!(n, 0, "{t} {when}");
        }
    };
    an.fail_at(FailPoint::AnalysisBeforeEffects);
    assert!(analysis::drain(&s.c.state).await.is_err());
    nothing("before the effects").await;
    // The last record's effects fail until their attempts are used; then it is skipped alone.
    an.poison_in("effects", Some("mail.test"));
    for _ in 1..MAX_ATTEMPTS {
        assert!(analysis::drain(&s.c.state).await.is_err());
        nothing("while a record's effects fail").await;
    }
    an.fail_at(FailPoint::AnalysisAfterEffects);
    assert!(analysis::drain(&s.c.state).await.is_err());
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM metric_outbox").await, 1);
    assert_eq!(analysis::drain(&s.c.state).await.unwrap(), 0);
    assert_eq!(s.metric("dnssec_answers", &[]).await, 4.0);
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM dnssec_queue").await, 2);
    let ctx = s
        .sql::<String>("SELECT context_json FROM dnssec_queue WHERE qname = 'www.test'")
        .await;
    let ctx: Value = serde_json::from_str(&ctx).unwrap();
    assert_eq!(ctx["n"], json!(3), "{ctx}");
}

/// A record that takes a known Bogus result raises its alert in its batch's own commit, and the
/// alert's evidence then holds the batch's records under the zone, the earlier ones too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_known_bogus_result_takes_evidence_from_its_own_batch() {
    use picket_core::logs::analysis::{self, FailPoint};
    let s = Setup::new(None).await;
    let wire = s.world.answer(&name("www.expired.test."), RecordType::A);
    let (a, id) = s.answer(&wire);
    let at = Timestamp::now();
    let known = |answer: Option<(&str, Timestamp)>| {
        let ips = &["192.0.2.4"];
        s.q(
            "www.expired.test",
            "A",
            "NOERROR",
            "allow",
            answer,
            ips,
            json!({"ts": ts(at)}),
        )
    };
    s.post(vec![a.clone(), known(Some((&id, at)))]).await;
    s.run().await;
    let alert: i64 = s.sql("SELECT id FROM alerts WHERE kind = 'dnssec_bogus'").await;
    s.c.state.alerts.delete(vec![alert]).await.unwrap();

    let blocked = json!({"ts": ts(at), "decision": "block", "reason": {"step": 3, "bundle": "b1", "key": "expired.test", "kind": "subs", "stage": "query"}});
    let earlier = s.q("mail.expired.test", "A", "NOERROR", "block", None, &[], blocked);
    let taking = known(Some((&id, at)));
    let seqs = format!("{}, {}", earlier["seq"], taking["seq"]);
    s.post(vec![earlier, a, taking]).await;
    let an = &s.c.state.analysis;
    let alerts = "SELECT count(*) FROM alerts WHERE kind = 'dnssec_bogus'";
    an.fail_at(FailPoint::AnalysisBeforeEffects);
    assert!(analysis::drain(&s.c.state).await.is_err());
    assert_eq!(s.sql::<i64>(alerts).await, 0);
    an.fail_at(FailPoint::AnalysisAfterEffects);
    assert!(analysis::drain(&s.c.state).await.is_err());
    assert_eq!(s.sql::<i64>(alerts).await, 1);
    let copied = format!(
        "SELECT count(*) FROM alert_evidence e JOIN alerts a ON a.id = e.alert_id
         WHERE a.kind = 'dnssec_bogus' AND e.seq IN ({seqs})"
    );
    assert_eq!(s.sql::<i64>(&copied).await, 2);
    assert_eq!(analysis::drain(&s.c.state).await.unwrap(), 0);
    assert_eq!(
        s.sql::<i64>("SELECT count FROM alerts WHERE kind = 'dnssec_bogus'")
            .await,
        1
    );
}

/// The `lookup-exclude` bundle's feed is ingested at start; the sinkhole check needs it.
async fn wait_lookup_exclude(s: &Setup) {
    assert!(
        common::edge::eventually(|| async {
            s.sql::<i64>(
                "SELECT count(*) FROM feed_runs WHERE feed_id = 'lookup-exclude' AND status = 'accepted'",
            )
            .await
                > 0
        })
        .await
    );
}

/// core.md §9: the validator's DNSKEY and DS answers are charged to the shared evidence budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn validator_evidence_is_charged_to_the_shared_budget() {
    let s = Setup::new(None).await;
    s.post(s.logged(
        "www.expired.test",
        "A",
        s.world.answer(&name("www.expired.test."), RecordType::A),
        Timestamp::now(),
    ))
    .await;
    s.run().await;
    assert!(
        s.sql::<i64>("SELECT count(*) FROM alert_evidence_answers WHERE source = 'validator'")
            .await
            > 0
    );
    let stored = || async {
        s.sql::<i64>(
            "SELECT coalesce((SELECT sum(octet_length(record_json)) FROM alert_evidence), 0)
                  + coalesce((SELECT sum(octet_length(wire)) FROM alert_evidence_answers), 0)
                  + coalesce((SELECT sum(octet_length(record_json) + coalesce(octet_length(wire), 0)
                                        + coalesce(octet_length(decoded_json), 0)) FROM wire_examples), 0)
                  + (SELECT count(*) * 64 FROM alert_evidence_counts WHERE kind IN ('client', 'name'))",
        )
        .await as u64
    };
    // Once the evidence backfill is done, what is stored is what the budget holds.
    assert!(
        common::edge::eventually(|| async { s.c.state.analysis.capture.used() == stored().await }).await,
        "used {} stored {}",
        s.c.state.analysis.capture.used(),
        stored().await
    );
}

// ---------------------------------------------------------------------------------------------
// Review round 2

/// Admission's and validation's counts go through the metric outbox in the transactions that admit
/// and store, so a failed metrics write (or a stop between the two databases) loses none, and the
/// next analysis adds none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dnssec_counts_survive_a_failed_metrics_write() {
    let s = Setup::new(None).await;
    let extra = json!({"truncated": true});
    s.post(vec![s.q(
        "www.test",
        "A",
        "NOERROR",
        "allow",
        None,
        &["192.0.2.1"],
        extra,
    )])
    .await;
    s.c.state
        .metrics_db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER test_fail_points BEFORE INSERT ON points BEGIN SELECT RAISE(FAIL, 'test: metrics.db failing'); END;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert!(
        picket_core::logs::analysis::drain(&s.c.state).await.is_err(),
        "its metrics can't move"
    );
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    assert_eq!(s.outcome("www.test").await, "secure");
    s.c.state
        .metrics_db
        .write(|db| {
            db.execute_batch("DROP TRIGGER test_fail_points;")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert_eq!(picket_core::logs::analysis::drain(&s.c.state).await.unwrap(), 0);
    assert_eq!(
        s.metric("dnssec_answers", &[]).await,
        1.0,
        "admission counted once"
    );
    assert_eq!(
        s.metric("dnssec_results", &[("outcome", "secure")]).await,
        1.0,
        "the result counted"
    );
    assert_eq!(
        s.metric("dnssec_coverage", &[("class", "fallback")]).await,
        1.0,
        "its coverage counted"
    );
}

/// core.md §9 Dedupe: a record that takes a known Bogus result after its `dnssec_bogus` alert
/// was resolved raises it again (reopened, counted, the new client listed), as when the alert
/// was deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_known_bogus_result_reopens_a_resolved_alert() {
    let s = Setup::new(None).await;
    let wire = s.world.answer(&name("www.expired.test."), RecordType::A);
    let (a, id) = s.answer(&wire);
    let at = Timestamp::now();
    s.post(vec![
        a.clone(),
        s.q(
            "www.expired.test",
            "A",
            "NOERROR",
            "allow",
            Some((&id, at)),
            &["192.0.2.4"],
            json!({}),
        ),
    ])
    .await;
    s.run().await;
    let key: String = s
        .sql("SELECT dedupe_key FROM alerts WHERE kind = 'dnssec_bogus'")
        .await;
    s.c.state.alerts.resolve(&key, None).await.unwrap();
    s.post(vec![
        a.clone(),
        s.q(
            "www.expired.test",
            "A",
            "NOERROR",
            "allow",
            Some((&id, at)),
            &["192.0.2.4"],
            json!({"device": "second-client", "source_addr": "192.168.1.141"}),
        ),
    ])
    .await;
    s.run().await;
    assert_eq!(
        s.results("www.expired.test").await.len(),
        1,
        "the result is reused"
    );
    assert_eq!(
        s.sql::<String>("SELECT state FROM alerts WHERE kind = 'dnssec_bogus'")
            .await,
        "open"
    );
    assert_eq!(
        s.sql::<i64>("SELECT count FROM alerts WHERE kind = 'dnssec_bogus'")
            .await,
        2
    );
    let d = s
        .sql::<String>("SELECT details_json FROM alerts WHERE kind = 'dnssec_bogus'")
        .await;
    assert!(d.contains("second-client"), "{d}");
    // Deleted by hand: the next record raises it anew.
    s.c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM alerts WHERE kind = 'dnssec_bogus'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    s.post(vec![
        a,
        s.q(
            "www.expired.test",
            "A",
            "NOERROR",
            "allow",
            Some((&id, at)),
            &["192.0.2.4"],
            json!({"device": "third-client", "source_addr": "192.168.1.142"}),
        ),
    ])
    .await;
    s.run().await;
    let d = s
        .sql::<String>("SELECT details_json FROM alerts WHERE kind = 'dnssec_bogus' AND state = 'open'")
        .await;
    assert!(d.contains("third-client") && d.contains("\"ede\":7"), "{d}");
}

/// Holds every chain query for one zone apex until released.
struct HoldZone {
    world: Arc<World>,
    apex: String,
    entered: tokio::sync::Notify,
    /// No permits until released.
    release: tokio::sync::Semaphore,
}

#[async_trait::async_trait]
impl picket_core::dnssec::validator::ChainResolver for HoldZone {
    async fn query(
        &self,
        n: &hickory_proto::rr::Name,
        t: RecordType,
    ) -> Result<Vec<u8>, picket_core::dnssec::validator::ResolveError> {
        if n.to_string().eq_ignore_ascii_case(&self.apex) {
            self.entered.notify_one();
            let _held = self.release.acquire().await;
        }
        Ok(self.world.answer(n, t))
    }
}

/// core.md §8 Queue: a turn's results are stored as its validations end, not when its slowest
/// one does (one stuck on its requests holds back nobody else's result).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn results_are_stored_as_validations_end() {
    let s = Setup::new(None).await;
    let hold = Arc::new(HoldZone {
        world: s.world.clone(),
        apex: "expired.test.".into(),
        entered: Default::default(),
        release: tokio::sync::Semaphore::new(0),
    });
    s.c.state.dnssec.set_resolver(hold.clone());
    let at = Timestamp::now();
    let mut lines = s.logged(
        "www.expired.test",
        "A",
        s.world.answer(&name("www.expired.test."), RecordType::A),
        at,
    );
    lines.extend(s.logged(
        "www.test",
        "A",
        s.world.answer(&name("www.test."), RecordType::A),
        at,
    ));
    s.post(lines).await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    let st = s.c.state.clone();
    let task = tokio::spawn(async move { picket_core::dnssec::turn(&st).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(20), hold.entered.notified())
        .await
        .unwrap();
    let stored = common::edge::eventually(|| async { s.results("www.test").await.len() == 1 }).await;
    hold.release.add_permits(1 << 20);
    task.await.unwrap();
    assert!(
        stored,
        "www.test's result waited for www.expired.test's validation"
    );
    assert_eq!(s.outcome("www.test").await, "secure");
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    assert_eq!(s.outcome("www.expired.test").await, "bogus");
}

// ---------------------------------------------------------------------------------------------
// Final check (wave 5 part C, round 3)

/// README §2 Clocks, core.md §8 cross-check "each (qname, qtype) is checked once per
/// `crosscheck.dedupe_window`": an item admitted before the wall clock is synchronised isn't
/// checked until it is stamped (with its dedupe marker), so the check runs once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unstamped_cross_check_waits_for_the_clock() {
    let (s, f) = crosscheck_setup(true).await;
    wait_lookup_exclude(&s).await;
    s.c.state.clock.pin(false);
    f.answers.lock().unwrap().insert(
        "ads.example.com".into(),
        (0, vec![Ipv4Addr::new(1, 2, 3, 4)], None, None),
    );
    let sinkholed = || {
        s.q(
            "ads.example.com",
            "A",
            "NOERROR",
            "allow",
            None,
            &["0.0.0.0"],
            json!({}),
        )
    };
    s.post(vec![sinkholed()]).await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    assert_eq!(
        s.sql::<i64>("SELECT count(*) FROM crosscheck_queue WHERE stamped = 0")
            .await,
        1
    );
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    assert!(
        f.asked.lock().unwrap().is_empty(),
        "nothing asked before the clock is synchronised"
    );
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 1);
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_seen").await, 0);
    s.c.state.clock.pin(true);
    s.post(vec![sinkholed()]).await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    assert_eq!(
        f.asked.lock().unwrap().len(),
        1,
        "checked once, after the clock is synchronised"
    );
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_seen").await, 1);
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 0);
}

/// Holds the query for one name until released; answers like [`FakeResolver`].
struct HoldResolver {
    inner: FakeResolver,
    held: String,
    entered: tokio::sync::Notify,
    release: tokio::sync::Semaphore,
}

#[async_trait::async_trait]
impl DnsServerClient for HoldResolver {
    async fn query(&self, s: &DnsServer, query: &[u8], t: Duration) -> Result<Vec<u8>, DnsClientError> {
        let q = Message::from_vec(query).map_err(|e| DnsClientError::Transport(e.to_string()))?;
        if q.queries[0].name().to_string().trim_end_matches('.') == self.held {
            self.entered.notify_one();
            let _held = self.release.acquire().await;
        }
        self.inner.query(s, query, t).await
    }
}

/// core.md §8 Queue, README §2 Restarts: a cross-check turn stores each result as its check
/// ends (a slow query holds back no other result, and a restart loses only the check in
/// flight), and takes about a minute of `crosscheck.max_per_minute` queries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_check_results_are_stored_as_checks_end_in_turns_sized_to_the_rate() {
    let (s, _f) = crosscheck_setup(true).await;
    wait_lookup_exclude(&s).await;
    let hold = Arc::new(HoldResolver {
        inner: FakeResolver::default(),
        held: "slow.example.com".into(),
        entered: Default::default(),
        release: tokio::sync::Semaphore::new(0),
    });
    s.c.state.dnssec.group.set_client(hold.clone());
    let sinkholed = |n: &str| s.q(n, "A", "NOERROR", "allow", None, &["0.0.0.0"], json!({}));
    for n in ["fast.example.com", "slow.example.com"] {
        s.post(vec![sinkholed(n)]).await;
        picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
        // The next item is queued later, so the turn takes them in this order (`next_at`).
        let at: jiff::Timestamp = s
            .sql::<String>(&format!(
                "SELECT next_at FROM crosscheck_queue WHERE qname = '{n}'"
            ))
            .await
            .parse()
            .unwrap();
        common::wait::poll("the clock to pass the queued item's time", || async {
            s.c.state.clock.now() > at
        })
        .await;
    }
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 2);
    let st = s.c.state.clone();
    let task = tokio::spawn(async move { picket_core::dnssec::crosscheck::turn(&st).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(20), hold.entered.notified())
        .await
        .unwrap();
    let stored = common::edge::eventually(|| async {
        s.sql::<i64>("SELECT count(*) FROM crosscheck_queue WHERE qname = 'fast.example.com'")
            .await
            == 0
    })
    .await;
    hold.release.add_permits(1 << 20);
    assert_eq!(task.await.unwrap(), 2);
    assert!(
        stored,
        "fast.example.com's result waited for slow.example.com's query"
    );
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 0);
    // At one query a minute, a turn takes one item.
    let r = ui(&s.c, Method::PUT, "/settings")
        .json(&json!({"crosscheck": {"enabled": true, "group": "checker", "max_per_minute": 1}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    for n in ["one.example.com", "two.example.com", "three.example.com"] {
        s.post(vec![sinkholed(n)]).await;
    }
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 3);
    assert_eq!(
        picket_core::dnssec::crosscheck::turn(&s.c.state).await.unwrap(),
        1
    );
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 2);
}

/// A cross-check resolver that can't be reached: every query fails in transport, so the check is
/// retried with backoff (core.md §8 Cross-check: 3 attempts).
struct FailingResolver;

#[async_trait::async_trait]
impl DnsServerClient for FailingResolver {
    async fn query(&self, _s: &DnsServer, _q: &[u8], _t: Duration) -> Result<Vec<u8>, DnsClientError> {
        Err(DnsClientError::Transport("connection refused".into()))
    }
}

/// Adds up the `dnssec_queued` events' counts into `sums` until `done` holds for them.
async fn queued_until(
    events: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>,
    sums: &mut BTreeMap<String, u64>,
    done: impl Fn(&BTreeMap<String, u64>) -> bool,
) {
    tokio::time::timeout(Duration::from_secs(60), async {
        while !done(sums) {
            match events.recv().await {
                Ok(e) if e.kind == "dnssec_queued" => {
                    for (k, v) in e.data.as_object().expect("an object") {
                        *sums.entry(k.clone()).or_default() += v.as_u64().expect("a count");
                    }
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(e) => panic!("events closed: {e}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("dnssec_queued counts so far: {sums:?}"));
}

/// Counts the refused deletes from `table`: what ends a check there can't be stored.
async fn refuse_ends(s: &Setup, trigger: &'static str) -> Arc<std::sync::atomic::AtomicUsize> {
    let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = tries.clone();
    common::on_write(&s.c.state.db, trigger, move || {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    })
    .await;
    tries
}

/// Neither queue tries again at once when a result can't be stored, though the claim it drops wakes
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_whose_result_cannot_be_stored_waits_before_the_next_try() {
    for crosscheck in [false, true] {
        let time = picket_core::clock::ManualTime::new();
        let (s, f) = crosscheck_setup_at(crosscheck, Some(&time)).await;
        let wire = s.world.answer(&name("blocked.unsigned.test."), RecordType::A);
        s.post(s.logged("blocked.unsigned.test", "A", wire, time.now()))
            .await;
        if crosscheck {
            s.run().await;
            assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 1);
        } else {
            picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
            assert_eq!(s.sql::<i64>("SELECT count(*) FROM dnssec_queue").await, 1);
        }
        let tries = refuse_ends(
            &s,
            if crosscheck {
                "CREATE TEMP TRIGGER full BEFORE DELETE ON crosscheck_queue
                 BEGIN SELECT happened(); SELECT RAISE(FAIL, 'database or disk is full'); END"
            } else {
                "CREATE TEMP TRIGGER full BEFORE DELETE ON dnssec_queue
                 BEGIN SELECT happened(); SELECT RAISE(FAIL, 'database or disk is full'); END"
            },
        )
        .await;
        s.c.state.dnssec.set_paused(false);
        s.c.state.dnssec.crosscheck.wake();
        common::one_try_per_wait(&time, &tries).await;
        let tries = tries.load(std::sync::atomic::Ordering::SeqCst);
        assert!(f.asked.lock().unwrap().len() <= tries + 1, "one query per try");
    }
}

/// Makes every item of `table` due now.
async fn due_now(s: &Setup, table: &'static str) {
    s.c.state
        .db
        .write(move |c| {
            Ok::<_, anyhow::Error>(c.execute(
                &format!("UPDATE {table} SET next_at = '2000-01-01T00:00:00.000000Z'"),
                [],
            )?)
        })
        .await
        .unwrap();
}

/// What the Queues page says of `queue`: how many items are ready and delayed, why it waits and since when the
/// oldest has been ready.
async fn queue_counts(
    s: &Setup,
    queue: &str,
) -> (
    u64,
    u64,
    Option<picket_core::queues::WaitingReason>,
    Option<Timestamp>,
) {
    use picket_core::queues::{registry, report::QueueReport};
    let queue = registry::ALL.iter().find(|q| q.id() == queue).unwrap();
    let counts = queue.counts(&s.c.state).await.unwrap();
    (counts.ready, counts.delayed, counts.waiting, counts.oldest_ready)
}

/// A cross-check that waits for a route is delayed for that, due or not. The others stay ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_queues_page_says_which_crosschecks_wait_for_a_route() {
    let (s, f) = crosscheck_setup_at(true, None).await;
    queue_both_checks(&s, &f, &["blocked.unsigned.test"]).await;
    due_now(&s, "crosscheck_queue").await;
    let ready_since = Some("2000-01-01T00:00:00Z".parse().unwrap());
    assert_eq!(queue_counts(&s, "crosscheck").await, (2, 0, None, ready_since));
    let route = Some(picket_core::queues::WaitingReason::WaitingForRoute);
    for next_at in ["1999-01-01T00:00:00.000000Z", "2100-01-01T00:00:00.000000Z"] {
        let set = move |c: &mut rusqlite::Connection| {
            let sql =
                "UPDATE crosscheck_queue SET waiting_route = 1, next_at = ?1 WHERE \"check\" = 'negative'";
            Ok::<_, anyhow::Error>(c.execute(sql, [next_at])?)
        };
        assert_eq!(s.c.state.db.write(set).await.unwrap(), 1);
        assert_eq!(
            queue_counts(&s, "crosscheck").await,
            (1, 1, route, ready_since),
            "{next_at}"
        );
    }
}

/// api.md §7, core.md §8: every change to the queues `GET dnssec/queue` shows sends a coalesced
/// `dnssec_queued` event, so the UI's queue view needn't poll while its socket is open: besides
/// checks queued, a validation retried after a failed request, a record joining a queued
/// validation, a validation waiting for a reachable member, a cross-check retried after a failed
/// query, and a cross-check that ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_queue_change_sends_dnssec_queued() {
    let (s, f) = crosscheck_setup(true).await;
    let mut events = s.c.state.events.subscribe();
    let mut sums = BTreeMap::new();
    let n = |m: &BTreeMap<String, u64>, k: &str| m.get(k).copied().unwrap_or(0);
    let attempts = || async { s.sql::<i64>("SELECT attempts FROM dnssec_queue").await };
    // A fallback candidate whose requests the edge refuses: retried with backoff.
    s.c.state.dnssec.set_resolver(Arc::new(Refusing));
    let fallback = || {
        s.q(
            "www.test",
            "A",
            "NOERROR",
            "allow",
            None,
            &["192.0.2.1"],
            json!({"truncated": true}),
        )
    };
    s.post(vec![fallback()]).await;
    s.run().await;
    assert_eq!(attempts().await, 1, "one failed request");
    queued_until(&mut events, &mut sums, |m| {
        n(m, "validation") >= 1 && n(m, "retried") >= 1
    })
    .await;
    // A later record of the same query joins the queued item (its records, edges and clients).
    s.post(vec![fallback()]).await;
    s.run().await;
    queued_until(&mut events, &mut sums, |m| n(m, "joined") >= 1).await;
    // No member of the audit's group reachable: the due item waits without using an attempt.
    s.c.state
        .dnssec
        .set_resolver(Arc::new(ZoneResolver(s.world.clone())));
    s.world
        .unreachable
        .store(true, std::sync::atomic::Ordering::Relaxed);
    due_now(&s, "dnssec_queue").await;
    s.run().await;
    queued_until(&mut events, &mut sums, |m| n(m, "waiting") >= 1).await;
    assert_eq!(attempts().await, 1, "waiting uses no attempt");
    s.world
        .unreachable
        .store(false, std::sync::atomic::Ordering::Relaxed);
    // An Insecure NXDOMAIN is cross-checked; the resolver can't be reached, so it is retried,
    // and once it answers the check ends and leaves the queue.
    s.c.state.dnssec.group.set_client(Arc::new(FailingResolver));
    let wire = s.world.answer(&name("blocked.unsigned.test."), RecordType::A);
    s.post(s.logged("blocked.unsigned.test", "A", wire, Timestamp::now()))
        .await;
    run_all(&s).await;
    assert_eq!(s.outcome("blocked.unsigned.test").await, "insecure");
    queued_until(&mut events, &mut sums, |m| {
        n(m, "crosscheck") >= 1 && n(m, "crosscheck_retried") >= 1
    })
    .await;
    assert_eq!(s.sql::<i64>("SELECT attempts FROM crosscheck_queue").await, 1);
    s.c.state.dnssec.group.set_client(f.clone());
    due_now(&s, "crosscheck_queue").await;
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    queued_until(&mut events, &mut sums, |m| n(m, "crosscheck_ended") >= 1).await;
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 0);
    assert_eq!(f.asked.lock().unwrap().as_slice(), ["blocked.unsigned.test"]);
}

/// K3 (build-and-test.md §5; api.md §7, core.md §8, README §2 Clocks): the queue changes no check
/// makes send `dnssec_queued` too, so the queue view needn't poll: items of both queues stamped
/// once the wall clock is synchronised, a cross-check dropped past the retention window, and a
/// validation dropped past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stamps_and_drops_send_dnssec_queued() {
    let (s, _f) = crosscheck_setup(true).await;
    wait_lookup_exclude(&s).await;
    let mut events = s.c.state.events.subscribe();
    let mut sums = BTreeMap::new();
    let n = |m: &BTreeMap<String, u64>, k: &str| m.get(k).copied().unwrap_or(0);
    // Admitted while the wall clock isn't synchronised: unstamped, in both queues.
    s.c.state.clock.pin(false);
    s.post(vec![fallback(&s, "www.expired.test")]).await;
    s.post(vec![s.q(
        "ads.example.com",
        "A",
        "NOERROR",
        "allow",
        None,
        &["0.0.0.0"],
        json!({}),
    )])
    .await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    let unstamped = s
        .sql::<i64>("SELECT count(*) FROM dnssec_queue WHERE stamped = 0")
        .await
        + s.sql::<i64>("SELECT count(*) FROM crosscheck_queue WHERE stamped = 0")
            .await;
    assert_eq!(
        unstamped, 3,
        "two fallback queries and the sinkhole's cross-check"
    );
    queued_until(&mut events, &mut sums, |m| n(m, "validation") >= 2).await;
    assert_eq!(n(&sums, "stamped"), 0);
    // Synchronised: the next turn stamps all three.
    s.c.state.clock.pin(true);
    picket_core::dnssec::turn(&s.c.state).await.unwrap();
    queued_until(&mut events, &mut sums, |m| n(m, "stamped") >= 3).await;
    // The cross-check, once older than the retention window, is dropped by its turn.
    s.c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE crosscheck_queue SET first_seen = '2000-01-01T00:00:00.000000Z'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::dnssec::crosscheck::turn(&s.c.state).await.unwrap();
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 0);
    queued_until(&mut events, &mut sums, |m| n(m, "dropped") >= 1).await;
    // A validation older than the window is dropped by the next validation turn.
    s.post(vec![fallback(&s, "www.nokey.test")]).await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    s.c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE dnssec_queue SET first_seen = '2000-01-01T00:00:00.000000Z', next_at = '2100-01-01T00:00:00.000000Z'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let before = n(&sums, "dropped");
    picket_core::dnssec::turn(&s.c.state).await.unwrap();
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM dnssec_queue").await, 0);
    queued_until(&mut events, &mut sums, |m| n(m, "dropped") > before).await;
}

/// K5 (api.md §7, core.md §8 "items that need a request wait"): while no member of the audit's
/// group is reachable, an item is put off once, which `GET dnssec/queue` shows (and orders by), so it sends
/// `dnssec_queued` (`waiting`). Then it stays as it is, due or not, and the Queues page counts it as waiting for
/// an upstream. It is checked once one is reachable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_item_that_waits_for_an_upstream_is_written_once() {
    let s = Setup::new(None).await;
    let mut events = s.c.state.events.subscribe();
    let mut sums = BTreeMap::new();
    let n = |m: &BTreeMap<String, u64>, k: &str| m.get(k).copied().unwrap_or(0);
    s.world
        .unreachable
        .store(true, std::sync::atomic::Ordering::Relaxed);
    s.post(vec![s.q(
        "www.test",
        "A",
        "NOERROR",
        "allow",
        None,
        &["192.0.2.1"],
        json!({"truncated": true}),
    )])
    .await;
    s.run().await;
    queued_until(&mut events, &mut sums, |m| n(m, "waiting") >= 1).await;
    let next_at = || async {
        let (st, q) = common::bundles::get(&s.c, "/dnssec/queue").await;
        assert_eq!(st, 200, "{q}");
        assert_eq!(q["items"].as_array().unwrap().len(), 1, "{q}");
        assert_eq!(q["items"][0]["attempts"], 0, "waiting uses no attempt: {q}");
        q["items"][0]["next_at"].as_str().unwrap().to_string()
    };
    let first = next_at().await;
    // Not due yet: a turn moves nothing.
    picket_core::dnssec::turn(&s.c.state).await.unwrap();
    assert_eq!(next_at().await, first);
    // Due again and still unreachable: nothing is written.
    due_now(&s, "dnssec_queue").await;
    let due = next_at().await;
    picket_core::dnssec::turn(&s.c.state).await.unwrap();
    assert_eq!(next_at().await, due);
    let upstream = Some(picket_core::queues::WaitingReason::UpstreamUnreachable);
    assert_eq!(queue_counts(&s, "dnssec").await, (0, 1, upstream, None));
    s.world
        .unreachable
        .store(false, std::sync::atomic::Ordering::Relaxed);
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    assert_eq!(s.outcome("www.test").await, "secure");
}

/// While no member of the audit's group is reachable, a logged answer that core has judged before still gets its
/// verdict. Only the item beside it that needs a query waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_logged_answer_is_checked_while_another_item_waits_for_an_upstream() {
    let s = Setup::new(None).await;
    let logged = || {
        let answer = s.world.answer(&name("www.test."), RecordType::A);
        s.logged("www.test", "A", answer, Timestamp::now())
    };
    s.post(logged()).await;
    s.run().await;
    assert_eq!(s.outcome("www.test").await, "secure");

    s.world
        .unreachable
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let mut lines = logged();
    lines.push(s.q(
        "other.test",
        "A",
        "NOERROR",
        "allow",
        None,
        &["192.0.2.1"],
        json!({"truncated": true}),
    ));
    s.post(lines).await;
    s.run().await;
    assert_eq!(s.metric("dnssec_coverage", &[("class", "secure")]).await, 2.0);
    let waiting: String = s
        .sql("SELECT group_concat(qname || ' ' || waiting_upstream || ' ' || attempts) FROM dnssec_queue")
        .await;
    assert_eq!(waiting, "other.test 1 0");
}

// ---------------------------------------------------------------------------------------------
// Issue #138: CNAME chains, follow-up on reused results, the root

/// Issue #138 item 76 (core.md §8): ordinary signed answers through CNAMEs, validated through
/// the audit. Each CNAME is judged at its own owner, the target's data or denial with its own
/// zone's records: single and multi-hop chains, chains that leave their zone (the target zone's
/// SOA beside the CNAME), wildcard-expanded CNAMEs, an empty non-terminal, and NSEC type bitmaps
/// spanning windows 0, 4 and 255. Every signature is valid: the verdicts are the bitmaps' and
/// proofs'.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_answers_through_aliases_are_judged_part_by_part() {
    let s = Setup::new(None).await;
    let w = s.world.clone();
    let at = Timestamp::now() - jiff::SignedDuration::from_mins(5);
    // (what, qname, qtype, the answer's shape: NXDOMAIN, NODATA or data at the chain's end,
    // CNAMEs followed, the chain's end, the verdict)
    let cases: &[(&str, &str, &str, &str, usize, &str, &str)] = &[
        (
            "a wildcard CNAME from a parent zone into its child's denial",
            "a.d.pz.test",
            "A",
            "NXDOMAIN",
            1,
            "gone.cz.pz.test",
            "secure",
        ),
        (
            "an NXDOMAIN behind a CNAME",
            "alias-nx.test",
            "A",
            "NXDOMAIN",
            1,
            "gone.test",
            "secure",
        ),
        (
            "a NODATA behind a CNAME",
            "alias-www.test",
            "AAAA",
            "NODATA",
            1,
            "www.test",
            "secure",
        ),
        (
            "data behind a CNAME",
            "alias-www.test",
            "A",
            "data",
            1,
            "www.test",
            "secure",
        ),
        (
            "a denial in an unsigned zone behind a signed CNAME",
            "alias-unsigned.test",
            "A",
            "NXDOMAIN",
            1,
            "gone.unsigned.test",
            "insecure",
        ),
        (
            "a denial in another signed zone (its SOA)",
            "alias-other.test",
            "A",
            "NXDOMAIN",
            1,
            "gone.other.test",
            "secure",
        ),
        (
            "a denial in the CNAME's parent zone",
            "alias.other.test",
            "A",
            "NXDOMAIN",
            1,
            "gone.test",
            "secure",
        ),
        (
            "three CNAMEs across two zones",
            "hop1.test",
            "A",
            "NXDOMAIN",
            3,
            "gone.test",
            "secure",
        ),
        (
            "a wildcard-expanded CNAME to an NXDOMAIN",
            "a.b.wild.test",
            "A",
            "NXDOMAIN",
            1,
            "gone.test",
            "secure",
        ),
        // Issue #205: proved by its closest encloser where hickory 0.26.4 can't.
        (
            "a wildcard expanded one label down",
            "x.wild.test",
            "A",
            "NXDOMAIN",
            1,
            "gone.test",
            "secure",
        ),
        (
            "a CNAME question a wildcard one label up answers",
            "x.wild.test",
            "CNAME",
            "data",
            0,
            "x.wild.test",
            "secure",
        ),
        (
            "a CNAME question",
            "alias-nx.test",
            "CNAME",
            "data",
            0,
            "alias-nx.test",
            "secure",
        ),
        (
            "a CNAME question a wildcard answers",
            "a.b.wild.test",
            "CNAME",
            "data",
            0,
            "a.b.wild.test",
            "secure",
        ),
        (
            "an empty non-terminal's NODATA",
            "ent.test",
            "A",
            "NODATA",
            0,
            "ent.test",
            "secure",
        ),
        (
            "an empty non-terminal's NODATA behind a CNAME",
            "alias-ent.test",
            "A",
            "NODATA",
            1,
            "ent.test",
            "secure",
        ),
        (
            "a NODATA whose bitmap spans windows 0, 4 and 255",
            "bits.test",
            "AAAA",
            "NODATA",
            0,
            "bits.test",
            "secure",
        ),
        (
            "a NODATA for a type in no window",
            "alias-bits.test",
            "TYPE999",
            "NODATA",
            1,
            "bits.test",
            "secure",
        ),
        (
            "data of a window 4 type behind a CNAME",
            "alias-bits.test",
            "TYPE1234",
            "data",
            1,
            "bits.test",
            "secure",
        ),
        (
            "data of a window 255 type",
            "bits.test",
            "TYPE65280",
            "data",
            0,
            "bits.test",
            "secure",
        ),
        // Issue #270: a DNAME's synthesised CNAME is unsigned and stands on the DNAME.
        (
            "a DNAME to an NXDOMAIN in another zone",
            "gone.dn.test",
            "A",
            "NXDOMAIN",
            1,
            "gone.other.test",
            "secure",
        ),
        (
            "a DNAME to data in another zone",
            "www.dn.test",
            "A",
            "data",
            1,
            "www.other.test",
            "secure",
        ),
        (
            "a DNAME to a CNAME",
            "alias.dn.test",
            "A",
            "NXDOMAIN",
            2,
            "gone.test",
            "secure",
        ),
        (
            "a CNAME question a DNAME answers (its CNAME synthesised)",
            "x.dn.test",
            "CNAME",
            "data",
            0,
            "x.dn.test",
            "secure",
        ),
        (
            "a signed DNAME to data in an unsigned zone",
            "www.dn-unsigned.test",
            "A",
            "data",
            1,
            "www.unsigned.test",
            "insecure",
        ),
        (
            "a signed DNAME to a denial in an unsigned zone",
            "gone.dn-unsigned.test",
            "A",
            "NXDOMAIN",
            1,
            "gone.unsigned.test",
            "insecure",
        ),
        (
            "a DNAME to a wildcard-expanded CNAME",
            "x.dn-wild.test",
            "A",
            "NXDOMAIN",
            2,
            "gone.test",
            "secure",
        ),
        (
            "a DNAME to wildcard-expanded data",
            "x.dn-data.test",
            "A",
            "data",
            1,
            "x.wdata.test",
            "secure",
        ),
    ];
    let mut lines = Vec::new();
    let mut ids = Vec::new();
    for (what, qname, qtype, shape, hops, end, _) in cases {
        let rtype = picket_core::dnssec::validator::parse_qtype(qtype).unwrap();
        let wire = w.answer(&name(&format!("{qname}.")), rtype);
        let m = Message::from_vec(&wire).unwrap();
        let rcode = picket_wire::types::rcode_mnemonic(u16::from(m.metadata.response_code))
            .unwrap()
            .to_string();
        // The fixture answers as the case says, so each verdict is about that shape: the CNAMEs
        // (a CNAME question's own CNAME is its answer, not followed), the end's name, and data of
        // the question's type there or not.
        let mut owner = name(&format!("{qname}."));
        let mut followed = 0;
        while rtype != RecordType::CNAME
            && let Some(next) = m.answers.iter().find_map(|r| match &r.data {
                RData::CNAME(c) if r.name == owner => Some(c.0.clone()),
                _ => None,
            })
        {
            owner = next;
            followed += 1;
        }
        assert_eq!(
            (followed, owner.clone()),
            (*hops, name(&format!("{end}."))),
            "{what}: {m:?}"
        );
        let data = m
            .answers
            .iter()
            .any(|r| r.record_type() == rtype && r.name == owner);
        let got = match (rcode.as_str(), data) {
            ("NXDOMAIN", false) => "NXDOMAIN",
            ("NOERROR", false) => "NODATA",
            ("NOERROR", true) => "data",
            _ => "unexpected",
        };
        assert_eq!(got, *shape, "{what}: {m:?}");
        let (a, id) = s.answer(&wire);
        assert!(!ids.contains(&id), "{what}: each case is its own answer");
        lines.push(a);
        lines.push(s.q(qname, qtype, &rcode, "allow", Some((&id, at)), &[], json!({})));
        ids.push(id);
    }
    s.post(lines).await;
    s.run().await;
    let mut seen = Vec::new();
    let mut wrong = 0;
    for ((what, _, _, _, _, _, want), id) in cases.iter().zip(&ids) {
        let (got, detail) = s.result_of(id).await;
        if got != *want {
            wrong += 1;
        }
        seen.push(format!("{what}: {got} (want {want}) {detail}"));
    }
    assert_eq!(wrong, 0, "verdicts:\n{}", seen.join("\n"));
}

/// Issue #138 item 76: a denial behind a signed CNAME is judged by its own proof. With its
/// NSEC records taken out, their signatures taken out, the whole authority section taken out,
/// or an NSEC that claims the type exists, it is never Secure (each was Secure before: hickory
/// checked the target's NSEC records against the question's name, and the verdict ignored the
/// authority section beside answers). Nor is a wildcard expansion without its NSEC (issue #205).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_denials_behind_a_cname_are_never_secure() {
    use hickory_proto::dnssec::rdata::{DNSSECRData, NSEC};
    let s = Setup::new(None).await;
    let w = s.world.clone();
    let at = Timestamp::now() - jiff::SignedDuration::from_mins(5);
    let nx = || w.answer_message(&name("alias-nx.test."), RecordType::A);
    let is_nsec = |r: &Record| match &r.data {
        RData::DNSSEC(DNSSECRData::RRSIG(g)) => g.input().type_covered == RecordType::NSEC,
        _ => r.record_type() == RecordType::NSEC,
    };
    let mut no_nsec = nx();
    no_nsec.authorities.retain(|r| !is_nsec(r));
    let mut unsigned_nsec = nx();
    unsigned_nsec
        .authorities
        .retain(|r| r.record_type() != RecordType::RRSIG || !is_nsec(r));
    let mut no_authority = nx();
    no_authority.authorities.clear();
    let mut claims_type = w.answer_message(&name("alias-www.test."), RecordType::AAAA);
    for r in claims_type.authorities.iter_mut() {
        if let RData::DNSSEC(DNSSECRData::NSEC(n)) = &r.data {
            let mut types: Vec<RecordType> = n.type_bit_maps().collect();
            types.push(RecordType::AAAA);
            r.data = RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(n.next_domain_name().clone(), types)));
        }
    }
    // Issue #205: a wildcard expansion one label down without its NSEC proof.
    let mut no_wildcard_proof = w.answer_message(&name("x.wild.test."), RecordType::CNAME);
    no_wildcard_proof.authorities.retain(|r| !is_nsec(r));
    let cases = [
        ("NSEC records taken out", "alias-nx.test", "A", no_nsec),
        ("NSEC signatures taken out", "alias-nx.test", "A", unsigned_nsec),
        (
            "the authority section taken out",
            "alias-nx.test",
            "A",
            no_authority,
        ),
        (
            "an NSEC that claims the type",
            "alias-www.test",
            "AAAA",
            claims_type,
        ),
        (
            "a wildcard expansion's NSEC taken out",
            "x.wild.test",
            "CNAME",
            no_wildcard_proof,
        ),
    ];
    let mut lines = Vec::new();
    let mut ids = Vec::new();
    for (_, qname, qtype, m) in &cases {
        let rcode = picket_wire::types::rcode_mnemonic(u16::from(m.metadata.response_code)).unwrap();
        let (a, id) = s.answer(&m.to_vec().unwrap());
        lines.push(a);
        lines.push(s.q(qname, qtype, rcode, "allow", Some((&id, at)), &[], json!({})));
        ids.push(id);
    }
    s.post(lines).await;
    s.run().await;
    for ((what, ..), id) in cases.iter().zip(&ids) {
        let (got, detail) = s.result_of(id).await;
        assert_eq!(got, "bogus", "{what}: {detail}");
    }
}

/// The signature covers the names in the data in lowercase (RFC 4034 §6.2), however they came.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_in_capitals_keep_their_signature() {
    let s = Setup::new(None).await;
    // flaky-ok: the zones' signatures hold for days around the real time.
    let at = Timestamp::now() - jiff::SignedDuration::from_mins(5);
    let cases: [(&str, u16, &[u8], &str); 4] = [
        ("RP", 17, b"\x05Admin\x04TEST\0\0", "secure"),
        ("RP", 17, b"\x05Other\x04test\0\0", "bogus"),
        ("AFSDB", 18, b"\0A\x02DB\x04Test\0", "secure"),
        // The subtype isn't text: 97 is not 65.
        ("AFSDB", 18, b"\0a\x02db\x04test\0", "bogus"),
    ];
    let mut lines = Vec::new();
    let mut ids = Vec::new();
    for (qtype, code, data, _) in cases {
        let rtype = RecordType::from(code);
        let mut m = s.world.answer_message(&name("names.test."), rtype);
        let r = m.answers.iter_mut().find(|r| r.record_type() == rtype).unwrap();
        r.data = common::zones::raw(code, data);
        let (a, id) = s.answer(&m.to_vec().unwrap());
        lines.push(a);
        lines.push(s.q(
            "names.test",
            qtype,
            "NOERROR",
            "allow",
            Some((&id, at)),
            &[],
            json!({}),
        ));
        ids.push(id);
    }
    s.post(lines).await;
    s.run().await;
    for ((qtype, _, data, want), id) in cases.iter().zip(&ids) {
        let (got, detail) = s.result_of(id).await;
        assert_eq!(got, *want, "{qtype} {}: {detail}", data.escape_ascii());
    }
}

/// Issue #2624: a signature covers the content of a set in its canonical order. The TTLs the records came with,
/// a record that came twice and the capitals of a name in the data are no part of that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_set_is_judged_by_its_content() {
    use hickory_proto::rr::rdata::{MX, TXT};
    let rec = |owner: &str, data: RData| Record::from_rdata(name(owner), 300, data);
    let a = |n: u8| RData::A(A(Ipv4Addr::new(192, 0, 2, n)));
    let mx = |to: &str| RData::MX(MX::new(10, name(to)));
    let txt = |t: &str| RData::TXT(TXT::try_new([t.as_bytes()].into_iter()).unwrap());
    let mut w = Arc::into_inner(World::standard()).unwrap();
    for z in &mut w.zones {
        // Each set in the order of its content.
        if z.apex == name("test.") {
            z.records.extend([10, 20].map(|n| rec("set.test.", a(n))));
            z.records
                .extend(["beta", "alpha", "gamma"].map(|t| rec("set.test.", txt(t))));
            z.records
                .extend(["beta.test.", "zeta.test."].map(|t| rec("set.test.", mx(t))));
        } else if z.apex == name("past.test.") {
            z.records.extend([10, 20].map(|n| rec("set.past.test.", a(n))));
        } else if z.apex == name("other.test.") {
            let mut keys = vec![z.key.clone().unwrap(), Key::generate()];
            keys.sort_by_key(|k| {
                RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::DNSKEY(
                    k.dnskey.clone(),
                ))
            });
            z.published = Some(keys);
        }
    }
    let w = Arc::new(w);
    // The later a record comes in that order, the lower its TTL.
    fn uneven(m: &mut Message) {
        let mut ttl = 300;
        for r in &mut m.answers {
            if r.record_type() != RecordType::RRSIG {
                r.ttl = ttl;
                ttl -= 60;
            }
        }
    }
    type Change = fn(&mut Message);
    let cases: [(&str, &str, RecordType, Change, &str); 10] = [
        ("two addresses", "set.test", RecordType::A, uneven, "secure"),
        ("three texts", "set.test", RecordType::TXT, uneven, "secure"),
        (
            "a changed address",
            "set.test",
            RecordType::A,
            |m| {
                uneven(m);
                m.answers[1].data = RData::A(A(Ipv4Addr::new(192, 0, 2, 21)));
            },
            "bogus",
        ),
        (
            "a missing text",
            "set.test",
            RecordType::TXT,
            |m| {
                uneven(m);
                m.answers.remove(1);
            },
            "bogus",
        ),
        (
            "an expired signature",
            "set.past.test",
            RecordType::A,
            uneven,
            "bogus",
        ),
        (
            "a record twice",
            "set.test",
            RecordType::A,
            |m| {
                let mut again = m.answers[0].clone();
                again.ttl = 60;
                m.answers.push(again);
            },
            "secure",
        ),
        (
            "capitals",
            "set.test",
            RecordType::MX,
            |m| {
                m.answers[1].data = RData::MX(MX::new(
                    10,
                    hickory_proto::rr::Name::from_ascii("ZETA.Test.").unwrap(),
                ));
            },
            "secure",
        ),
        (
            "an alias twice, once in capitals",
            "alias-www.test",
            RecordType::CNAME,
            |m| {
                let to = hickory_proto::rr::Name::from_ascii("WWW.Test.").unwrap();
                m.answers.push(Record::from_rdata(
                    name("alias-www.test."),
                    60,
                    RData::CNAME(CNAME(to)),
                ));
            },
            "secure",
        ),
        (
            "another exchange",
            "set.test",
            RecordType::MX,
            |m| m.answers[1].data = RData::MX(MX::new(10, name("ZETB.Test."))),
            "bogus",
        ),
        (
            "the zone's keys",
            "www.other.test",
            RecordType::A,
            |_| (),
            "secure",
        ),
    ];
    for (what, qname, qtype, change, want) in cases {
        let s = Setup::new(None).await;
        s.c.state.dnssec.set_trust_anchors(w.anchors());
        let chain: Rewrite = Arc::new(|n, t, m| {
            if *n == name("other.test.") && t == RecordType::DNSKEY {
                uneven(m);
            }
        });
        s.c.state
            .dnssec
            .set_resolver(Arc::new(Changed(ZoneResolver(w.clone()), chain)));
        let mut m = w.answer_message(&name(&format!("{qname}.")), qtype);
        change(&mut m);
        s.post(s.logged(
            qname,
            &qtype.to_string(),
            m.to_vec().unwrap(),
            s.c.state.clock.now(),
        ))
        .await;
        s.run().await;
        assert_eq!(s.outcome(qname).await, want, "{what}");
    }
}

/// Issue #270: an answer through a DNAME stands on the DNAME's signature and on its end's own
/// proof, and every answer RRset off an alias chain counts in the verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dnames_and_rrsets_off_the_chain_are_judged() {
    use hickory_proto::dnssec::rdata::DNSSECRData;
    let s = Setup::new(None).await;
    let w = s.world.clone();
    let at = Timestamp::now() - jiff::SignedDuration::from_mins(5);
    let covers = |r: &Record, t: RecordType| matches!(&r.data, RData::DNSSEC(DNSSECRData::RRSIG(g)) if g.input().type_covered == t);
    let data = || w.answer_message(&name("www.dn.test."), RecordType::A);
    let nx = || w.answer_message(&name("alias-nx.test."), RecordType::A);
    let www = || w.answer_message(&name("www.test."), RecordType::A).answers;
    let with = |mut m: Message, extra: Vec<Record>| {
        m.answers.extend(extra);
        m
    };
    let set = |mut m: Message, t: RecordType, data: RData| {
        let r = m.answers.iter_mut().find(|r| r.record_type() == t).unwrap();
        assert_ne!(r.data, data);
        r.data = data;
        m
    };
    let mut unsigned_dname = data();
    unsigned_dname.answers.retain(|r| !covers(r, RecordType::DNAME));
    let mut unsigned_end = data();
    unsigned_end.answers.retain(|r| !covers(r, RecordType::A));
    let mut no_wildcard_proof = w.answer_message(&name("x.dn-data.test."), RecordType::A);
    no_wildcard_proof.authorities.clear();
    let wildcard = w.answer_message(&name("x.wdata.test."), RecordType::A);
    let mut stray_wildcard = with(nx(), wildcard.answers.clone());
    stray_wildcard.authorities.extend(wildcard.authorities);
    let cases: Vec<(&str, &str, Message, &str)> = vec![
        // The signature covers the target in lowercase (RFC 4034 §6.2).
        (
            "the DNAME's target in capitals",
            "www.dn.test",
            set(
                data(),
                RecordType::DNAME,
                common::zones::dname(&name("OTHER.Test.")),
            ),
            "secure",
        ),
        (
            "the DNAME's signature taken out",
            "www.dn.test",
            unsigned_dname,
            "bogus",
        ),
        (
            "the DNAME's target changed",
            "www.dn.test",
            set(data(), RecordType::DNAME, common::zones::dname(&name("test."))),
            "bogus",
        ),
        (
            "a CNAME the DNAME doesn't synthesise",
            "www.dn.test",
            with(
                set(
                    data(),
                    RecordType::CNAME,
                    RData::CNAME(hickory_proto::rr::rdata::CNAME(name("www.test."))),
                ),
                www(),
            ),
            "bogus",
        ),
        (
            "the data's signature behind the DNAME taken out",
            "www.dn.test",
            unsigned_end,
            "bogus",
        ),
        (
            "the NSEC of wildcard data behind the DNAME taken out",
            "x.dn-data.test",
            no_wildcard_proof,
            "bogus",
        ),
        (
            "a signed RRset off the chain",
            "alias-nx.test",
            with(nx(), www()),
            "secure",
        ),
        (
            "an RRset off the chain without its signature",
            "alias-nx.test",
            with(nx(), www()[..1].to_vec()),
            "bogus",
        ),
        (
            "an unsigned zone's RRset off the chain",
            "alias-nx.test",
            with(
                nx(),
                w.answer_message(&name("www.unsigned.test."), RecordType::A)
                    .answers,
            ),
            "insecure",
        ),
        (
            "a wildcard-expanded RRset off the chain",
            "alias-nx.test",
            stray_wildcard,
            "secure",
        ),
        (
            "a wildcard-expanded RRset off the chain without its proof",
            "alias-nx.test",
            with(nx(), wildcard.answers),
            "bogus",
        ),
    ];
    let mut lines = Vec::new();
    let mut ids = Vec::new();
    for (_, qname, m, _) in &cases {
        let rcode = picket_wire::types::rcode_mnemonic(u16::from(m.metadata.response_code)).unwrap();
        let (a, id) = s.answer(&m.to_vec().unwrap());
        lines.push(a);
        lines.push(s.q(qname, "A", rcode, "allow", Some((&id, at)), &[], json!({})));
        ids.push(id);
    }
    s.post(lines).await;
    s.run().await;
    let mut wrong = Vec::new();
    for ((what, _, _, want), id) in cases.iter().zip(&ids) {
        let (got, detail) = s.result_of(id).await;
        if got != *want {
            wrong.push(format!("{what}: {got} (want {want}) {detail}"));
        }
    }
    assert!(wrong.is_empty(), "verdicts:\n{}", wrong.join("\n"));
}

/// Issue #270: a part judged as of the response's time never takes a proof judged as of now.
/// Through `dn-late.test.` (a DNAME to `late.test.`) the answer holds `kid.late.test.`'s DS
/// RRset, which `late.test.` signed half an hour ago; beside it, a record `kid.late.test.`
/// signed, whose validation checks that DS RRset as of now. Received two hours ago, the DS
/// RRset's signature wasn't valid yet (EDE 8); received ten minutes ago, it is Secure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parts_never_take_proofs_judged_at_another_time() {
    let s = Setup::new(None).await;
    let mut m = s.world.answer_message(&name("kid.dn-late.test."), RecordType::DS);
    // The stray comes first, so its DS lookup's proof is there to be taken.
    let www = s.world.answer_message(&name("www.kid.late.test."), RecordType::A);
    m.answers.splice(0..0, www.answers);
    let (a, id) = s.answer(&m.to_vec().unwrap());
    let ago = |mins: i64| Timestamp::now() - jiff::SignedDuration::from_mins(mins);
    let q = |at: Timestamp| {
        s.q(
            "kid.dn-late.test",
            "DS",
            "NOERROR",
            "allow",
            Some((&id, at)),
            &[],
            json!({}),
        )
    };
    s.post(vec![a, q(ago(120)), q(ago(10))]).await;
    s.run().await;
    let r = s.results("kid.dn-late.test").await;
    assert_eq!(r.len(), 2, "{r:?}");
    let by = |o: &str| r.iter().find(|(x, _)| x == o).unwrap_or_else(|| panic!("{r:?}"));
    assert_eq!(by("bogus").1["ede"], json!(8), "Signature Not Yet Valid: {r:?}");
    assert_eq!(by("secure").1["ede"], json!(null), "{r:?}");
}

/// Issue #138 item 76: core's own query takes the same path, every part checked as of when the
/// answer came.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fallback_answers_through_aliases_are_judged_part_by_part() {
    let s = Setup::new(None).await;
    let mut lines = Vec::new();
    for qname in [
        "alias-nx.test",
        "alias-unsigned.test",
        "a.b.wild.test",
        "x.wild.test",
        "gone.dn.test",
    ] {
        lines.push(s.q(
            qname,
            "A",
            "NXDOMAIN",
            "allow",
            None,
            &[],
            json!({"truncated": true}),
        ));
    }
    s.post(lines).await;
    s.run().await;
    for (qname, want) in [
        ("alias-nx.test", "secure"),
        ("alias-unsigned.test", "insecure"),
        ("a.b.wild.test", "secure"),
        ("x.wild.test", "secure"),
        ("gone.dn.test", "secure"),
    ] {
        let r = s.results(qname).await;
        assert_eq!(r.len(), 1, "{qname}: {r:?}");
        assert_eq!(r[0].0, want, "{qname}: {r:?}");
        assert_eq!(r[0].1["kind"], json!("fallback"), "{qname}: {r:?}");
        assert_eq!(s.world.asked(&format!("{qname}."), "A"), 1, "{qname}: one query");
    }
}

/// Issue #138 item 76: an aliased denial is judged as of its receive time, like any logged
/// answer: `alias.past.test.`'s data signatures (its CNAME and its target's NSEC) expired an
/// hour ago. Received before that it is Secure, and another receive time inside the same
/// signature window reuses the verdict; received after, its signatures had expired (EDE 7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aliased_denials_are_judged_as_of_their_receive_time() {
    let s = Setup::new(None).await;
    let wire = s.world.answer(&name("alias.past.test."), RecordType::A);
    let (a, id) = s.answer(&wire);
    let ago = |mins: i64| Timestamp::now() - jiff::SignedDuration::from_mins(mins);
    let q = |at: Timestamp| {
        s.q(
            "alias.past.test",
            "A",
            "NXDOMAIN",
            "allow",
            Some((&id, at)),
            &[],
            json!({}),
        )
    };
    s.post(vec![a.clone(), q(ago(120))]).await;
    s.run().await;
    s.post(vec![a.clone(), q(ago(118))]).await;
    s.run().await;
    s.post(vec![a, q(ago(1))]).await;
    s.run().await;
    let r = s.results("alias.past.test").await;
    assert_eq!(r.len(), 3, "{r:?}");
    assert_eq!(r[0].0, "secure", "{r:?}");
    assert_eq!(r[1].0, "secure", "{r:?}");
    assert_eq!(r[1].1["reused"], json!(true), "the same signature window: {r:?}");
    assert_eq!(r[2].0, "bogus", "{r:?}");
    assert_eq!(r[2].1["ede"], json!(7), "Signature Expired: {r:?}");
}

/// Issue #138 item 76: the verdict's details are those of the part that decided it.
/// `alias-past.test.` (in `test.`, signed throughout) CNAMEs to `gone.past.test.`, whose data
/// signatures expired an hour ago: received after that it is Bogus for the target's expired
/// denial (EDE 7, `past.test`), not for the CNAME. The same through `dn-past.test.`, a DNAME
/// (issue #270), not for its unsigned synthesised CNAME, which the whole response's judgement
/// also flags.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_deciding_part_names_the_failure() {
    let s = Setup::new(None).await;
    let ago = |mins: i64| Timestamp::now() - jiff::SignedDuration::from_mins(mins);
    let names = ["alias-past.test", "gone.dn-past.test"];
    for qname in names {
        let wire = s.world.answer(&name(&format!("{qname}.")), RecordType::A);
        let (a, id) = s.answer(&wire);
        let q = |at: Timestamp| s.q(qname, "A", "NXDOMAIN", "allow", Some((&id, at)), &[], json!({}));
        s.post(vec![a, q(ago(120)), q(ago(1))]).await;
    }
    s.run().await;
    for qname in names {
        let r = s.results(qname).await;
        assert_eq!(r.len(), 2, "{r:?}");
        let by = |o: &str| r.iter().find(|(x, _)| x == o).unwrap_or_else(|| panic!("{r:?}"));
        assert_eq!(by("secure").1["ede"], json!(null), "before the expiry: {r:?}");
        let bogus = &by("bogus").1;
        assert_eq!(
            bogus["ede"],
            json!(7),
            "Signature Expired, from the target's denial: {r:?}"
        );
        assert_eq!(bogus["zone"], json!("past.test"), "{r:?}");
    }
}

/// Issue #138 item 76: an EDE's timing comes from the deciding part's signatures only.
/// `x.wp.test.` is a wildcard expanded one label below its parent (Secure since issue #205) to
/// `gone.past.test.`, whose data signatures expired an hour ago. With the wildcard's NSEC taken
/// out, the wildcard decides either way (NSEC Missing, 12); the target's expired signatures
/// never turn its EDE into 7.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ede_is_timed_by_the_deciding_parts_signatures() {
    use hickory_proto::dnssec::rdata::DNSSECRData;
    let s = Setup::new(None).await;
    let mut m = s.world.answer_message(&name("x.wp.test."), RecordType::A);
    let past = name("past.test.");
    let before = m.authorities.len();
    m.authorities.retain(|r| {
        let nsec = match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(g)) => g.input().type_covered == RecordType::NSEC,
            _ => r.record_type() == RecordType::NSEC,
        };
        !nsec || past.zone_of(&r.name)
    });
    assert!(m.authorities.len() < before, "the wildcard's NSEC: {m:?}");
    let (a, id) = s.answer(&m.to_vec().unwrap());
    let ago = |mins: i64| Timestamp::now() - jiff::SignedDuration::from_mins(mins);
    let q = |at: Timestamp| {
        s.q(
            "x.wp.test",
            "A",
            "NXDOMAIN",
            "allow",
            Some((&id, at)),
            &[],
            json!({}),
        )
    };
    s.post(vec![a, q(ago(120)), q(ago(1))]).await;
    s.run().await;
    let r = s.results("x.wp.test").await;
    assert_eq!(r.len(), 2, "{r:?}");
    for (outcome, detail) in &r {
        assert_eq!(outcome, "bogus", "{r:?}");
        assert_eq!(detail["ede"], json!(12), "the wildcard's own EDE: {r:?}");
        assert_ne!(detail["zone"], json!("past.test"), "{r:?}");
    }
}

/// Issue #138 item 76: through a wildcard CNAME from `pz.test.` into a denial in its signed
/// child `cz.pz.test.`, the parent's NSEC at the delegation point (the wildcard's proof) and the
/// child's apex NSEC (the denial's) share owner and type; each part keeps its own zone's, in
/// either order of the authority section: Secure both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nsec_records_at_a_delegation_stay_with_their_zones() {
    let s = Setup::new(None).await;
    let at = Timestamp::now() - jiff::SignedDuration::from_mins(5);
    let m = s.world.answer_message(&name("a.d.pz.test."), RecordType::A);
    let parent_first = m.authorities.first().map(|r| match &r.data {
        RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::NSEC(_)) => r.name == name("cz.pz.test."),
        _ => false,
    });
    assert_eq!(parent_first, Some(true), "the parent's NSEC comes first: {m:?}");
    let mut reversed = m.clone();
    reversed.authorities.reverse();
    let mut lines = Vec::new();
    let mut ids = Vec::new();
    for m in [&m, &reversed] {
        let (a, id) = s.answer(&m.to_vec().unwrap());
        lines.push(a);
        lines.push(s.q(
            "a.d.pz.test",
            "A",
            "NXDOMAIN",
            "allow",
            Some((&id, at)),
            &[],
            json!({}),
        ));
        ids.push(id);
    }
    s.post(lines).await;
    s.run().await;
    for id in &ids {
        assert_eq!(s.result_of(id).await.0, "secure");
    }
}

/// What the edge logs for an upstream's SERVFAIL for `qname`: an answer like any other, allowed, with
/// the reply (`apps/picket-edge/tests/dns.rs`, `an_upstreams_servfail_is_logged_as_its_answer`).
fn servfail(s: &Setup, qname: &str) -> Vec<Value> {
    let mut m = Message::new(0, MessageType::Response, OpCode::Query);
    m.add_query(Query::query(name(&format!("{qname}.")), RecordType::A));
    m.metadata.response_code = ResponseCode::ServFail;
    s.logged(qname, "A", m.to_vec().unwrap(), s.c.state.clock.now())
}

/// Issue #138 item 95: a record that takes a known Insecure result is still offered to the
/// negative cross-check. An NXDOMAIN record that takes the Insecure result of a NOERROR answer's
/// fallback query is cross-checked; the cross-check's own window still checks the name once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_negative_record_taking_an_insecure_result_is_cross_checked() {
    let (s, f) = crosscheck_setup(true).await;
    f.answers.lock().unwrap().insert(
        "www.unsigned.test".into(),
        (0, vec![Ipv4Addr::new(192, 0, 2, 77)], None, None),
    );
    let noerror = s.q(
        "www.unsigned.test",
        "A",
        "NOERROR",
        "allow",
        None,
        &["192.0.2.2"],
        json!({"truncated": true}),
    );
    let nxdomain = || {
        s.q(
            "www.unsigned.test",
            "A",
            "NXDOMAIN",
            "allow",
            None,
            &[],
            json!({}),
        )
    };
    s.post(vec![noerror]).await;
    run_all(&s).await;
    assert_eq!(s.outcome("www.unsigned.test").await, "insecure");
    assert!(
        f.asked.lock().unwrap().is_empty(),
        "NOERROR with data isn't a negative candidate"
    );
    s.post(vec![nxdomain()]).await;
    run_all(&s).await;
    assert_eq!(
        s.results("www.unsigned.test").await.len(),
        1,
        "the result is reused"
    );
    assert_eq!(f.asked.lock().unwrap().as_slice(), ["www.unsigned.test"]);
    assert_eq!(
        s.metric("crosscheck", &[("check", "negative"), ("result", "disagree")])
            .await,
        1.0
    );
    // Once per cross-check window.
    s.post(vec![nxdomain()]).await;
    run_all(&s).await;
    assert_eq!(f.asked.lock().unwrap().len(), 1);
}

/// Issue #271: records of one name share a queued check whatever their rcodes. Found Insecure, its
/// cross-check is about the negative records alone (their rcode, client, group and who answered
/// them), whichever came first: here the checker's own operator answered the other record, with
/// data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cross_check_takes_only_the_negative_records_of_a_shared_item() {
    let (s, f) = crosscheck_setup(true).await;
    for (qname, rcode, negative_first) in [
        ("www.unsigned.test", "NXDOMAIN", false),
        ("www.unsigned.test", "NXDOMAIN", true),
        ("blocked.unsigned.test", "NXDOMAIN", false),
        ("blocked.unsigned.test", "NXDOMAIN", true),
    ] {
        let case = format!("{qname} {rcode}, negative first: {negative_first}");
        s.c.state
            .db
            .write(|c| {
                c.execute_batch(
                    "DELETE FROM dnssec_results; DELETE FROM crosscheck_seen; DELETE FROM alerts",
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        f.asked.lock().unwrap().clear();
        f.answers
            .lock()
            .unwrap()
            .insert(qname.into(), (0, vec![Ipv4Addr::new(192, 0, 2, 77)], None, None));
        let data = s.q(
            qname,
            "A",
            "NOERROR",
            "allow",
            None,
            &["192.0.2.2"],
            json!({"truncated": true, "device": "phone", "upstream": {"group": "quad9", "upstream": "q9-dot-1", "ms": 3,
                "cached": false, "stale": false, "ip": "9.9.9.9", "tls_host": "dns.quad9.net", "operator": "quad9"}}),
        );
        let negative = s.q(qname, "A", rcode, "allow", None, &[], json!({}));
        let mut records = vec![data, negative];
        if negative_first {
            records.reverse();
        }
        s.post(records).await;
        run_all(&s).await;
        assert_eq!(s.outcome(qname).await, "insecure", "{case}");
        assert_eq!(f.asked.lock().unwrap().as_slice(), [qname], "{case}");
        assert_eq!(
            s.sql::<i64>("SELECT count(*) FROM alerts WHERE kind = 'upstream_disagrees'")
                .await,
            1,
            "{case}: none for the group that answered with data"
        );
        let d: Value = serde_json::from_str(
            &s.sql::<String>("SELECT details_json FROM alerts WHERE kind = 'upstream_disagrees'")
                .await,
        )
        .unwrap();
        assert_eq!(d["upstream_group"], json!("cloudflare"), "{case}: {d}");
        assert_eq!(d["upstream"]["rcode"], json!(rcode), "{case}: {d}");
        assert_eq!(d["clients"], json!(["tablet"]), "{case}: {d}");
    }
}

/// The world as core's chain resolver, which signals when `name` is asked and waits for the
/// test before it answers (a record can join the item while its check runs).
struct Pausing {
    world: ZoneResolver,
    name: hickory_proto::rr::Name,
    asked: tokio::sync::mpsc::UnboundedSender<tokio::sync::oneshot::Sender<()>>,
}

#[async_trait::async_trait]
impl picket_core::dnssec::validator::ChainResolver for Pausing {
    async fn query(
        &self,
        qname: &hickory_proto::rr::Name,
        qtype: RecordType,
    ) -> Result<Vec<u8>, picket_core::dnssec::validator::ResolveError> {
        if *qname == self.name {
            let (tx, rx) = tokio::sync::oneshot::channel();
            if self.asked.send(tx).is_ok() {
                rx.await.ok();
            }
        }
        self.world.query(qname, qtype).await
    }
}

/// Posts `first` from the test's edge and starts its item's check; while the check is asking for
/// `paused`, runs `meanwhile` (records join the item, or it goes), then lets the check end.
async fn while_checking<F, Fut>(s: &Setup, paused: &str, first: Vec<Value>, meanwhile: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    s.c.state.dnssec.set_resolver(Arc::new(Pausing {
        world: ZoneResolver(s.world.clone()),
        name: name(paused),
        asked: tx,
    }));
    s.post(first).await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    let st = s.c.state.clone();
    let checking = tokio::spawn(async move { picket_core::dnssec::drain(&st).await.unwrap() });
    let resume = tokio::time::timeout(Duration::from_secs(60), rx.recv())
        .await
        .unwrap()
        .unwrap();
    meanwhile().await;
    // Later queries for the name go on at once.
    drop(rx);
    resume.send(()).unwrap();
    checking.await.unwrap();
}

/// A record for `qname` from another edge, client and upstream group.
fn from_elsewhere(
    s: &Setup,
    qname: &str,
    rcode: &str,
    decision: &str,
    answer: Option<(&str, Timestamp)>,
) -> Value {
    s.q(
        qname,
        "A",
        rcode,
        decision,
        answer,
        &[],
        json!({"device": "second-client", "source_addr": "192.168.1.141",
               "upstream": {"group": "quad9", "upstream": "q9-dot"}}),
    )
}

async fn post_from(edge: &FakeEdge, lines: Vec<Value>) {
    let r = edge.post_logs(&lines).await;
    let st = r.status();
    assert_eq!(st, 200, "{}", r.text().await.unwrap());
}

/// Checks that a Bogus result for `qname` lists both edges, clients and groups, as its
/// `dnssec_bogus` alert does, with the validator group as selected.
async fn assert_lists_both(s: &Setup, qname: &str, other: &FakeEdge) {
    let r = s.results(qname).await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].0, "bogus", "{r:?}");
    let d = &r[0].1;
    assert_eq!(d["edges"], json!([s.edge.id, other.id]), "{d}");
    assert_eq!(d["clients"], json!(["tablet", "second-client"]), "{d}");
    assert_eq!(d["groups"], json!(["cloudflare", "quad9"]), "{d}");
    assert_eq!(d["group"], json!("cloudflare"), "the validator group: {d}");
    let a: Value = serde_json::from_str(
        &s.sql::<String>("SELECT details_json FROM alerts WHERE kind = 'dnssec_bogus'")
            .await,
    )
    .unwrap();
    let name0 = &a["names"][0];
    for field in ["edges", "clients", "groups"] {
        assert_eq!(name0[field], d[field], "{field}: {a}");
    }
}

/// Issue #1498: edges, clients and groups whose records join a logged answer's item while it is
/// checked are listed in its stored result, as in its alert and coverage counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_joining_an_answer_during_its_check_are_listed_in_its_result() {
    let s = Setup::new(None).await;
    let e2 = FakeEdge::registered(&s.c, "e2").await;
    let wire = s.world.answer(&name("www.expired.test."), RecordType::A);
    let at = Timestamp::now();
    let first = s.logged("www.expired.test", "A", wire.clone(), at);
    let id = first[1]["answer_id"].as_str().unwrap().to_string();
    while_checking(&s, "expired.test.", first, || async {
        let (a, _) = common::edge::answer(BOOT, s.next(), &ts(Timestamp::now()), &wire);
        let q = from_elsewhere(&s, "www.expired.test", "NOERROR", "allow", Some((&id, at)));
        post_from(&e2, vec![a, q]).await;
        picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    })
    .await;
    assert_lists_both(&s, "www.expired.test", &e2).await;
    assert_eq!(s.result_of(&id).await.0, "bogus");
    let (st, page) = common::bundles::get(&s.c, "/dnssec/results").await;
    assert_eq!(st, 200);
    assert_eq!(page["items"][0]["edges"], json!([s.edge.id, e2.id]), "{page}");
    assert_eq!(s.metric("dnssec_results", &[]).await, 1.0);
    assert_eq!(s.metric("dnssec_coverage", &[("class", "bogus")]).await, 2.0);
    for edge in [s.edge.id.as_str(), e2.id.as_str()] {
        assert_eq!(
            s.metric("dnssec_coverage", &[("class", "bogus"), ("edge", edge)])
                .await,
            1.0,
            "{edge}"
        );
    }
}

/// Issue #1498: as for a logged answer, for core's own query (an item keyed by name and type).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_joining_a_fallback_check_are_listed_in_its_result() {
    let s = Setup::new(None).await;
    let e2 = FakeEdge::registered(&s.c, "e2").await;
    let first = vec![fallback(&s, "www.expired.test")];
    while_checking(&s, "www.expired.test.", first, || async {
        let q = from_elsewhere(&s, "www.expired.test", "NOERROR", "allow", None);
        post_from(&e2, vec![q]).await;
        picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    })
    .await;
    assert_lists_both(&s, "www.expired.test", &e2).await;
    assert_eq!(
        s.results("www.expired.test").await[0].1["kind"],
        json!("fallback")
    );
    assert_eq!(s.metric("dnssec_results", &[]).await, 1.0);
    assert_eq!(
        s.metric("dnssec_coverage", &[("class", "fallback"), ("outcome", "bogus")])
            .await,
        2.0
    );
    for edge in [s.edge.id.as_str(), e2.id.as_str()] {
        assert_eq!(
            s.metric(
                "dnssec_coverage",
                &[("class", "fallback"), ("outcome", "bogus"), ("edge", edge)]
            )
            .await,
            1.0,
            "{edge}"
        );
    }
}

/// Issue #1498: an item that is no longer queued when its check ends (taken from the queue while
/// it was checked) stores no result and raises no alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_item_gone_from_the_queue_during_its_check_stores_no_result() {
    let s = Setup::new(None).await;
    let wire = s.world.answer(&name("www.expired.test."), RecordType::A);
    let first = s.logged("www.expired.test", "A", wire, Timestamp::now());
    while_checking(&s, "expired.test.", first, || async {
        s.c.state
            .db
            .write(|db| {
                db.execute("DELETE FROM dnssec_queue", [])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    })
    .await;
    assert!(s.results("www.expired.test").await.is_empty());
    assert_eq!(s.metric("dnssec_results", &[]).await, 0.0);
    assert_eq!(
        s.sql::<i64>("SELECT count(*) FROM alerts WHERE kind = 'dnssec_bogus'")
            .await,
        0
    );
}

/// Issue #138 item 96: the root, as log text spells it (`""`), is validated like any name, not
/// left Indeterminate as a name that can't be queried; a record that spells it `.` shares its
/// check and result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn root_queries_are_validated() {
    let s = Setup::new(None).await;
    let wire = s.world.answer(&hickory_proto::rr::Name::root(), RecordType::NS);
    let at = Timestamp::now();
    s.post(s.logged("", "NS", wire, at)).await;
    let fallback = |qname: &str| {
        s.q(
            qname,
            "SOA",
            "NOERROR",
            "allow",
            None,
            &[],
            json!({"truncated": true}),
        )
    };
    s.post(vec![fallback(""), fallback(".")]).await;
    s.run().await;
    let r = s.results("").await;
    assert_eq!(r.len(), 2, "{r:?}");
    for (outcome, detail) in &r {
        assert_eq!(outcome, "secure", "{r:?}");
        assert_eq!(detail["attempts"], json!(0), "{r:?}");
    }
    assert!(s.results(".").await.is_empty());
    assert_eq!(
        s.world.asked(".", "SOA"),
        1,
        "one fallback query for both spellings"
    );
    // The result is reused for either spelling.
    s.post(vec![fallback(".")]).await;
    s.run().await;
    assert_eq!(s.results("").await.len(), 2);
    assert_eq!(s.world.asked(".", "SOA"), 1);
}

/// A type whose signatures can't be checked is stored Indeterminate at once: more tries would only
/// keep it in the queue, where it would look like validation had stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_type_that_cannot_be_queried_is_never_retried() {
    let s = Setup::new(None).await;
    s.post(vec![s.q(
        "www.test",
        "MINFO",
        "NOERROR",
        "allow",
        None,
        &[],
        json!({"truncated": true}),
    )])
    .await;
    s.run().await;
    let r = s.results("www.test").await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].0, "indeterminate", "{r:?}");
    assert_eq!(r[0].1["attempts"], json!(0), "{r:?}");
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM dnssec_queue").await, 0);
}

/// Issue #271: a Bogus verdict for the root raises `dnssec_bogus:.`, for its own name and for a
/// name whose chain breaks there; its evidence is the root's own records, however spelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bogus_root_raises_an_alert_with_its_own_records() {
    let s = Setup::new(None).await;
    let t = now();
    let good = (t - 2 * 86_400, t + 30 * 86_400);
    // One that has just ended would be asked for once more first.
    let ended = (t - 3 * 86_400, t - 2 * 86_400);
    let w = two_zones(&Key::generate(), &Key::generate(), good, ended);
    s.c.state.dnssec.set_trust_anchors(w.anchors());
    s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(w.clone())));
    let root = |qname: &str| {
        s.q(
            qname,
            "NS",
            "NOERROR",
            "allow",
            None,
            &[],
            json!({"truncated": true}),
        )
    };
    let www = || {
        s.logged(
            "www.test",
            "A",
            w.answer(&name("www.test."), RecordType::A),
            Timestamp::now(),
        )
    };
    // Copied by the backfill when the alert is raised, then as later records are analysed.
    s.post(vec![root(""), root(".")]).await;
    s.post(www()).await;
    s.run().await;
    s.post(vec![root("."), root("")]).await;
    s.post(www()).await;
    s.run().await;
    for qname in ["", "www.test"] {
        for (outcome, detail) in s.results(qname).await {
            assert_eq!(
                (outcome.as_str(), &detail["zone"]),
                ("bogus", &json!(".")),
                "{qname}: {detail}"
            );
        }
    }
    let (st, alerts) = common::bundles::get(&s.c, "/alerts?kind=dnssec_bogus").await;
    assert_eq!(st, 200);
    let items = alerts["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{alerts}");
    let a = &items[0];
    assert_eq!(a["dedupe_key"], json!("dnssec_bogus:."));
    let mut names: Vec<&str> = a["details"]["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["", "www.test"], "{a}");
    let id = a["id"].as_i64().unwrap();
    picket_core::logs::evidence::run_backfill(&s.c.state, id)
        .await
        .unwrap();
    assert_eq!(
        s.sql::<String>(&format!(
            "SELECT group_concat(q || ':' || n, ' ') FROM (SELECT json_extract(record_json, '$.qname') AS q, count(*) AS n
             FROM alert_evidence WHERE alert_id = {id} GROUP BY q ORDER BY q)"
        ))
        .await,
        ":2 .:2"
    );
}

/// Issue #138 item 96: the cross-check asks about the root like any name and judges the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_root_is_cross_checked() {
    use picket_core::dnssec::crosscheck;
    let (s, f) = crosscheck_setup(true).await;
    f.answers
        .lock()
        .unwrap()
        .insert(String::new(), (0, vec![Ipv4Addr::new(192, 0, 2, 77)], None, None));
    let edge = s.edge.id.clone();
    s.c.state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut sizes = crosscheck::Sizes::load(&tx)?;
            let now = picket_api::time::format_micros(&Timestamp::now());
            let rec = picket_core::dnssec::queue::RecRef {
                edge,
                boot: BOOT.into(),
                seq: 1,
                client: "tablet".into(),
                group: Some("cloudflare".into()),
                answered: Some(picket_core::config::shared::Identity::logged(
                    "cf-dot-1",
                    "1.1.1.1".parse().unwrap(),
                    Some("one.one.one.one"),
                    Some("cloudflare"),
                )),
                ..Default::default()
            };
            let flag = crosscheck::Flag {
                check: crosscheck::Check::Negative,
                qname: "",
                qtype: "A",
                rcode: "NXDOMAIN",
                addrs: vec![],
                rec,
                carried: None,
            };
            crosscheck::admit_in(&tx, &flag, &now, Some(""), &mut sizes)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    crosscheck::drain(&s.c.state).await.unwrap();
    assert_eq!(f.asked.lock().unwrap().as_slice(), [""]);
    assert_eq!(
        s.metric("crosscheck", &[("check", "negative"), ("result", "disagree")])
            .await,
        1.0
    );
}

/// Admits one flagged record for `check` straight into the cross-check queue, with the dedupe
/// window starting an hour ago.
async fn flag(
    s: &Setup,
    qname: &str,
    check: picket_core::dnssec::crosscheck::Check,
    seq: i64,
) -> picket_core::dnssec::crosscheck::Admitted {
    use picket_core::dnssec::crosscheck::{self, Check};
    let (edge, qname) = (s.edge.id.clone(), qname.to_string());
    s.c.state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut sizes = crosscheck::Sizes::load(&tx)?;
            let now = Timestamp::now();
            let seen_from = picket_api::time::format_micros(&(now - jiff::SignedDuration::from_hours(1)));
            let rec = picket_core::dnssec::queue::RecRef {
                edge,
                boot: BOOT.into(),
                seq,
                client: "tablet".into(),
                group: Some("cloudflare".into()),
                answered: Some(picket_core::config::shared::Identity::logged(
                    "cf-dot-1",
                    "1.1.1.1".parse().unwrap(),
                    Some("one.one.one.one"),
                    Some("cloudflare"),
                )),
                ..Default::default()
            };
            let (rcode, addrs) = match check {
                Check::Negative => ("NXDOMAIN", vec![]),
                Check::Sinkhole => ("NOERROR", vec!["0.0.0.0".parse().unwrap()]),
            };
            let f = crosscheck::Flag {
                check,
                qname: &qname,
                qtype: "A",
                rcode,
                addrs,
                rec,
                carried: None,
            };
            let r = crosscheck::admit_in(
                &tx,
                &f,
                &picket_api::time::format_micros(&now),
                Some(&seen_from),
                &mut sizes,
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(r)
        })
        .await
        .unwrap()
}

/// #273: the negative and sinkhole checks of one name each run, in either order, and each
/// disagreement raises its own alert; a recent check of one kind doesn't hold back the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_check_of_a_name_runs_and_raises_its_own_alert() {
    use picket_core::dnssec::crosscheck::{Admitted, Check};
    let (s, f) = crosscheck_setup(true).await;
    let names = ["www.example.org", "www.example.net", "www.example.com"];
    for n in names {
        f.answers
            .lock()
            .unwrap()
            .insert(n.into(), (0, vec![Ipv4Addr::new(192, 0, 2, 77)], None, None));
    }
    // A sinkhole flag then a negative one, and the reverse: neither joins the other's item.
    let mut seq = 0;
    for (n, order) in [
        (names[0], [Check::Sinkhole, Check::Negative]),
        (names[1], [Check::Negative, Check::Sinkhole]),
    ] {
        for c in order {
            seq += 1;
            assert_eq!(flag(&s, n, c, seq).await, Admitted::Queued, "{n} {c:?}");
        }
    }
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 4);
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    let mut asked = f.asked.lock().unwrap().clone();
    asked.sort();
    assert_eq!(asked, [names[1], names[1], names[0], names[0]]);
    for c in ["negative", "sinkhole"] {
        assert_eq!(
            s.metric("crosscheck", &[("check", c), ("result", "disagree")])
                .await,
            2.0,
            "{c}"
        );
    }
    // Two alerts per group and domain, one per check, each with its own details.
    for domain in ["example.org", "example.net"] {
        for c in ["negative", "sinkhole"] {
            let key = format!("upstream_disagrees:{c}:{domain}:cloudflare");
            let details: String = s
                .sql(&format!(
                    "SELECT details_json FROM alerts WHERE dedupe_key = '{key}'"
                ))
                .await;
            let d: Value = serde_json::from_str(&details).unwrap();
            assert_eq!(d["check"], json!(c), "{key}");
            let rcode = if c == "negative" { "NXDOMAIN" } else { "NOERROR" };
            assert_eq!(d["upstream"]["rcode"], json!(rcode), "{key}");
        }
    }
    // Resolving one leaves the other open.
    let id: i64 = s
        .sql("SELECT id FROM alerts WHERE dedupe_key = 'upstream_disagrees:negative:example.org:cloudflare'")
        .await;
    let r = ui(&s.c, Method::POST, &format!("/alerts/{id}/resolve"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let states: String = s
        .sql(
            "SELECT group_concat(state, ' ') FROM (SELECT state FROM alerts
             WHERE dedupe_key LIKE 'upstream_disagrees:%:example.org:cloudflare' ORDER BY dedupe_key)",
        )
        .await;
    assert_eq!(states, "resolved open");
    // Each check is seen once per dedupe window, apart: a recent sinkhole check doesn't hold back
    // the negative one.
    for c in [Check::Negative, Check::Sinkhole] {
        seq += 1;
        assert_eq!(flag(&s, names[0], c, seq).await, Admitted::Seen, "{c:?}");
    }
    seq += 1;
    assert_eq!(flag(&s, names[2], Check::Sinkhole, seq).await, Admitted::Queued);
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    seq += 1;
    assert_eq!(flag(&s, names[2], Check::Negative, seq).await, Admitted::Queued);
    seq += 1;
    assert_eq!(flag(&s, names[2], Check::Sinkhole, seq).await, Admitted::Seen);
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    assert_eq!(
        f.asked.lock().unwrap().iter().filter(|n| *n == names[2]).count(),
        2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_is_normalised_on_every_core_write() {
    let s = Setup::new(None).await;
    // Direct API create with mixed case and whitespace normalises both stored intent and effective definition.
    let r = ui(&s.c, Method::POST, "/upstreams")
        .json(&json!({
            "id": "custom-1",
            "name": "Custom 1",
            "protocol": "dot",
            "ip": "9.9.9.10",
            "port": 853,
            "tls_host": "dns10.quad9.net",
            "operator": "  My_ISP-1 "
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
    let u: Value = ui(&s.c, Method::GET, "/upstreams/custom-1")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(u["operator"], json!("my_isp-1"));
    let resolved: Value = ui(&s.c, Method::GET, "/upstreams/custom-1/resolved")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resolved["stored"]["operator"], json!("my_isp-1"));
    assert_eq!(resolved["effective"]["operator"], json!("my_isp-1"));

    // Direct API edit also normalises operator, and another address for the same provider shares identity.
    let r = ui(&s.c, Method::PUT, "/upstreams/custom-1")
        .json(&json!({
            "name": "Custom 1",
            "protocol": "dot",
            "ip": "9.9.9.10",
            "port": 853,
            "tls_host": "dns10.quad9.net",
            "operator": "CloudFlare"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let u: Value = ui(&s.c, Method::GET, "/upstreams/custom-1")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(u["operator"], json!("cloudflare"));

    // Draft resolution normalises operator as well.
    let draft: Value = ui(&s.c, Method::POST, "/upstream-drafts/resolve")
        .json(&json!({
            "name": "Draft",
            "protocol": "dot",
            "ip": "149.112.112.112",
            "port": 853,
            "tls_host": "dns.quad9.net",
            "operator": "  QUAD9  "
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(draft["stored"]["operator"], json!("quad9"));
    assert_eq!(draft["effective"]["operator"], json!("quad9"));

    // Preset upstream fills lowercase operator automatically.
    let r = ui(&s.c, Method::POST, "/upstreams")
        .json(&json!({
            "id": "q9-b",
            "name": "Quad9 B",
            "preset": {"id": "quad9", "params": {"transport": "dot", "address": "v4b"}}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
    let preset_u: Value = ui(&s.c, Method::GET, "/upstreams/q9-b")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(preset_u["operator"], json!("quad9"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_provider_swap_pauses_crosscheck_preserves_queue_and_resumes() {
    let (s, f) = crosscheck_setup(true).await;
    assert!(
        common::edge::eventually(|| async {
            s.sql::<i64>(
                "SELECT count(*) FROM feed_runs WHERE feed_id = 'lookup-exclude' AND status = 'accepted'",
            )
            .await
                > 0
        })
        .await
    );
    f.answers.lock().unwrap().insert(
        "swap-q9.example.com".into(),
        (0, vec![Ipv4Addr::new(93, 184, 216, 34)], None, None),
    );
    f.answers.lock().unwrap().insert(
        "swap-cf.example.com".into(),
        (0, vec![Ipv4Addr::new(93, 184, 216, 34)], None, None),
    );

    // Queue two sinkhole checks BEFORE the swap starts (one answered by Quad9, one by Cloudflare).
    let q9_answer = json!({"upstream": {"group": "checker", "upstream": "q9-10", "ms": 3, "cached": false,
        "stale": false, "ip": "9.9.9.10", "tls_host": "dns10.quad9.net", "operator": "quad9"}});
    let cf_answer = json!({"upstream": {"group": "cloudflare", "upstream": "cloudflare--dot-v4a", "ms": 3, "cached": false,
        "stale": false, "ip": "1.1.1.1", "tls_host": "one.one.one.one", "operator": "cloudflare"}});
    s.post(vec![
        s.q(
            "swap-q9.example.com",
            "A",
            "NOERROR",
            "allow",
            None,
            &["0.0.0.0"],
            q9_answer,
        ),
        s.q(
            "swap-cf.example.com",
            "A",
            "NOERROR",
            "allow",
            None,
            &["0.0.0.0"],
            cf_answer,
        ),
    ])
    .await;
    // Admit them into crosscheck_queue without draining crosscheck yet.
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 2);

    // Step 1 of two-provider swap: move default profile forwarding from cloudflare -> checker (Quad9).
    // Save must succeed, keep crosscheck.group = "checker", pause only crosscheck, and raise ONE alert.
    let def_prof: Value = ui(&s.c, Method::GET, "/profiles/default/resolved")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut prof_body = def_prof["stored"].clone();
    prof_body["upstream_group"] = json!("checker");
    let r = ui(&s.c, Method::PUT, "/profiles/default")
        .json(&prof_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());

    // Single crosscheck_paused alert open, settings preserved and marked paused.
    let settings: Value = ui(&s.c, Method::GET, "/settings")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(settings["settings"]["crosscheck"]["enabled"], json!(true));
    assert_eq!(settings["settings"]["crosscheck"]["group"], json!("checker"));
    assert_eq!(settings["crosscheck_paused"], json!(true));
    assert!(!settings["crosscheck_conflicts"].as_array().unwrap().is_empty());

    let alert_count: i64 = s
        .sql("SELECT count(*) FROM alerts WHERE kind = 'crosscheck_paused' AND state = 'open'")
        .await;
    assert_eq!(alert_count, 1);

    // Running crosscheck while paused must NOT ask upstream and must preserve queued items.
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    assert!(f.asked.lock().unwrap().is_empty());
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 2);

    // Ordinary DNSSEC validation continues running while crosscheck is paused.
    s.post(s.logged(
        "www.signed.test",
        "A",
        s.world.answer(&name("www.signed.test."), RecordType::A),
        Timestamp::now(),
    ))
    .await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    picket_core::dnssec::drain(&s.c.state).await.unwrap();
    let results: Value = ui(&s.c, Method::GET, "/dnssec/results?name=www.signed.test.&qtype=a")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = results["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["name"], json!("www.signed.test"));
    assert_eq!(items[0]["qtype"], json!("A"));
    assert_eq!(items[0]["outcome"], json!("secure"));

    // Unrelated settings edits while paused succeed and keep a single alert (count stays 1).
    let r = ui(&s.c, Method::PUT, "/settings")
        .json(&json!({"dnssec": {"max_per_minute": 180}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let (open_n, seen_count): (i64, i64) = (
        s.sql("SELECT count(*) FROM alerts WHERE kind = 'crosscheck_paused' AND state = 'open'")
            .await,
        s.sql("SELECT count FROM alerts WHERE dedupe_key = 'crosscheck_paused'")
            .await,
    );
    assert_eq!((open_n, seen_count), (1, 1));

    // Step 2 of two-provider swap: move crosscheck.group from checker -> cloudflare.
    // Overlap ends -> alert auto-resolves, crosscheck resumes, queued items are rechecked!
    let r = ui(&s.c, Method::PUT, "/settings")
        .json(&json!({"crosscheck": {"group": "cloudflare"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let settings: Value = r.json().await.unwrap();
    assert_eq!(settings["crosscheck_paused"], json!(false));
    assert_eq!(
        s.sql::<String>("SELECT state FROM alerts WHERE dedupe_key = 'crosscheck_paused'")
            .await,
        "resolved"
    );

    // Recheck queued items: swap-q9 (answered by Quad9) is checked by Cloudflare;
    // swap-cf (answered by Cloudflare) is still refused per-item independence as no_answer.
    picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM crosscheck_queue").await, 0);
    assert_eq!(f.asked.lock().unwrap().as_slice(), ["swap-q9.example.com"]);

    // Overlap via a forward zone pauses again, and disabling crosscheck resolves the warning while preserving group.
    let r = ui(&s.c, Method::POST, "/forward-zones")
        .json(&json!({"id": "fz-cf", "zone": "corp.example", "group": "cloudflare"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
    prof_body["forward_zones"] = json!(["fz-cf"]);
    let r = ui(&s.c, Method::PUT, "/profiles/default")
        .json(&prof_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    assert_eq!(
        s.sql::<String>("SELECT state FROM alerts WHERE dedupe_key = 'crosscheck_paused'")
            .await,
        "open"
    );
    let r = ui(&s.c, Method::PUT, "/settings")
        .json(&json!({"crosscheck": {"enabled": false}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let settings: Value = r.json().await.unwrap();
    assert_eq!(settings["settings"]["crosscheck"]["enabled"], json!(false));
    assert_eq!(settings["settings"]["crosscheck"]["group"], json!("cloudflare"));
    assert_eq!(settings["crosscheck_paused"], json!(false));
    assert_eq!(
        s.sql::<String>("SELECT state FROM alerts WHERE dedupe_key = 'crosscheck_paused'")
            .await,
        "resolved"
    );
}

/// Queues a negative check of each of `negative` and a sinkhole check of `sunk.example.com`. The
/// resolver disagrees with every upstream.
async fn queue_both_checks(s: &Setup, f: &FakeResolver, negative: &[&str]) {
    wait_lookup_exclude(s).await;
    for n in negative.iter().chain(&["sunk.example.com"]) {
        let answer = (0, vec![Ipv4Addr::new(93, 184, 216, 34)], None, None);
        f.answers.lock().unwrap().insert((*n).into(), answer);
    }
    for n in negative {
        let wire = s.world.answer(&name(&format!("{n}.")), RecordType::A);
        s.post(s.logged(n, "A", wire, s.c.state.clock.now())).await;
    }
    let up = json!({"upstream": serde_json::from_str::<Value>(UPSTREAM).unwrap()});
    let sunk = s.q(
        "sunk.example.com",
        "A",
        "NOERROR",
        "allow",
        None,
        &["0.0.0.0"],
        up,
    );
    s.post(vec![sunk]).await;
    s.run().await;
    assert_eq!(
        queued_checks(s, "negative").await,
        i64::try_from(negative.len()).unwrap()
    );
    assert_eq!(queued_checks(s, "sinkhole").await, 1);
}

async fn queued_checks(s: &Setup, check: &str) -> i64 {
    s.sql(&format!(
        "SELECT count(*) FROM crosscheck_queue WHERE \"check\" = '{check}'"
    ))
    .await
}

/// The kinds of the `upstream_disagrees` alerts.
async fn disagreements(s: &Setup) -> String {
    s.sql("SELECT coalesce(group_concat(details_json ->> 'check'), '') FROM alerts WHERE kind = 'upstream_disagrees'")
        .await
}

async fn put_settings(s: &Setup, v: &Value) {
    let r = ui(&s.c, Method::PUT, "/settings").json(v).send().await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
}

/// A check that is switched off sends nothing any more: what is queued for it is dropped, whether or
/// not the clock is synchronised, and the other check goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switching_a_crosscheck_off_drops_what_is_queued_for_it() {
    for (off, left) in [
        (json!({"crosscheck": {"negative": false}}), "sinkhole"),
        (json!({"dnssec": {"audit": {"enabled": false}}}), "sinkhole"),
        (json!({"crosscheck": {"sinkhole": false}}), "negative"),
        (json!({"crosscheck": {"enabled": false}}), ""),
    ] {
        let time = picket_core::clock::ManualTime::new();
        let (s, f) = crosscheck_setup_at(true, Some(&time)).await;
        queue_both_checks(&s, &f, &["blocked.unsigned.test"]).await;
        put_settings(&s, &off).await;
        s.c.state.clock.pin(false);
        picket_core::dnssec::crosscheck::turn(&s.c.state).await.unwrap();
        for check in ["negative", "sinkhole"] {
            let kept = i64::from(check == left);
            assert_eq!(queued_checks(&s, check).await, kept, "{off}: {check}");
            // One that was dropped is new again once the check is switched on.
            let seen = format!("SELECT count(*) FROM crosscheck_seen WHERE \"check\" = '{check}'");
            assert_eq!(s.sql::<i64>(&seen).await, kept, "{off}: {check}");
            let dropped = [("check", check), ("result", "dropped")];
            let want = f64::from(u8::from(check != left));
            assert!(
                (s.metric("crosscheck", &dropped).await - want).abs() < 0.1,
                "{off}: {check}"
            );
        }
        assert!(f.asked.lock().unwrap().is_empty(), "{off}: not synchronised");
        s.c.state.clock.pin(true);
        picket_core::dnssec::crosscheck::drain(&s.c.state).await.unwrap();
        let asked = f.asked.lock().unwrap().clone();
        let want: &[&str] = match left {
            "negative" => &["blocked.unsigned.test"],
            "sinkhole" => &["sunk.example.com"],
            _ => &[],
        };
        assert_eq!(asked, want, "{off}");
        assert_eq!(disagreements(&s).await, left, "{off}");
    }
}

/// More items of a check that is off than one turn drops don't hold up the other check's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backlog_of_a_crosscheck_that_is_off_holds_up_nothing() {
    let time = picket_core::clock::ManualTime::new();
    let (s, f) = crosscheck_setup_at(true, Some(&time)).await;
    queue_both_checks(&s, &f, &["blocked.unsigned.test"]).await;
    // Each due before the sinkhole check.
    let more = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1499)
                INSERT INTO crosscheck_queue(qname, qtype, \"check\", first_seen, next_at)
                SELECT 'n' || i || '.unsigned.test', 'A', 'negative', first_seen, '2000-01-01T00:00:00.000Z'
                FROM n, crosscheck_queue WHERE \"check\" = 'negative'";
    let more = move |db: &mut rusqlite::Connection| Ok::<_, anyhow::Error>(db.execute(more, [])?);
    assert_eq!(s.c.state.db.write(more).await.unwrap(), 1499);
    put_settings(&s, &json!({"crosscheck": {"negative": false}})).await;
    for left in [500, 0] {
        picket_core::dnssec::crosscheck::turn(&s.c.state).await.unwrap();
        assert_eq!(queued_checks(&s, "negative").await, left);
        assert_eq!(f.asked.lock().unwrap().as_slice(), ["sunk.example.com"]);
    }
    let dropped = [("queue", "crosscheck"), ("reason", "no_longer_applies")];
    assert!((s.metric("queue_dropped", &dropped).await - 1500.0).abs() < 0.1);
    assert_eq!(disagreements(&s).await, "sinkhole");
}

/// A resolver that says when it was asked, and answers (or fails) once it may.
struct SlowResolver {
    answers: Arc<FakeResolver>,
    fails: bool,
    asked: tokio::sync::Notify,
    go: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl DnsServerClient for SlowResolver {
    async fn query(&self, s: &DnsServer, query: &[u8], t: Duration) -> Result<Vec<u8>, DnsClientError> {
        let answer = self.answers.query(s, query, t).await;
        self.asked.notify_one();
        self.go.notified().await;
        if self.fails {
            return Err(DnsClientError::Transport("no answer".into()));
        }
        answer
    }
}

/// Switched off during a turn: the answer still awaited raises no alert, its failure earns no retry,
/// and the turn's next item isn't asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crosscheck_switched_off_during_its_turn_ends_there() {
    for fails in [false, true] {
        let time = picket_core::clock::ManualTime::new();
        let (s, f) = crosscheck_setup_at(true, Some(&time)).await;
        queue_both_checks(&s, &f, &["blocked.unsigned.test", "gone.unsigned.test"]).await;
        let slow = Arc::new(SlowResolver {
            answers: f.clone(),
            fails,
            asked: Default::default(),
            go: Default::default(),
        });
        s.c.state.dnssec.group.set_client(slow.clone());
        put_settings(&s, &json!({"crosscheck": {"sinkhole": false}})).await;
        let state = s.c.state.clone();
        let turn = tokio::spawn(async move { picket_core::dnssec::crosscheck::turn(&state).await });
        let asked = tokio::time::timeout(Duration::from_secs(60), slow.asked.notified()).await;
        asked.expect("the first item is asked");
        put_settings(&s, &json!({"crosscheck": {"negative": false}})).await;
        slow.go.notify_one();
        let ended = tokio::time::timeout(Duration::from_secs(60), turn).await;
        ended.expect("the turn asks nothing more").unwrap().unwrap();
        assert_eq!(f.asked.lock().unwrap().len(), 1);
        assert_eq!(disagreements(&s).await, "");
        let tried = "SELECT coalesce(max(attempts), 0) FROM crosscheck_queue";
        assert_eq!(s.sql::<i64>(tried).await, 0);
        picket_core::dnssec::crosscheck::turn(&s.c.state).await.unwrap();
        assert_eq!(queued_checks(&s, "negative").await, 0);
        assert_eq!(f.asked.lock().unwrap().len(), 1);
    }
}

/// Issue #1524: a Bogus proof beside a request that failed after a member was reached is
/// retried, and once its retries run out it is stored Indeterminate: counted as Indeterminate,
/// no `dnssec_bogus`, its detail naming the failed request without a Bogus EDE. hickory proves a
/// component whose DS or DNSKEY lookup failed Bogus, so the outcome alone can't tell a failure
/// from a broken proof. The broken part comes first (a CNAME without its signature, then a
/// denial in `other.test.`) or second (a CNAME in `other.test.`, then a denial in `test.` without
/// its NSEC signatures), and every lookup of `other.test.` fails. When the failure clears, the
/// next attempt stores Bogus with its alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bogus_part_beside_a_failed_request_ends_indeterminate() {
    use hickory_proto::dnssec::rdata::DNSSECRData;
    let covers = |r: &Record, t: RecordType| matches!(&r.data, RData::DNSSEC(DNSSECRData::RRSIG(g)) if g.input().type_covered == t);
    let at = Timestamp::now() - jiff::SignedDuration::from_mins(5);
    for (what, qname) in [
        ("the broken part first", "alias-other.test"),
        ("the broken part second", "alias.other.test"),
    ] {
        for exhausted in [true, false] {
            let case = format!("{what}, retries exhausted: {exhausted}");
            let s = Setup::new(None).await;
            let mut m = s.world.answer_message(&name(&format!("{qname}.")), RecordType::A);
            if qname == "alias-other.test" {
                m.answers.retain(|r| !covers(r, RecordType::CNAME));
            } else {
                m.authorities.retain(|r| !covers(r, RecordType::NSEC));
            }
            s.world.servfail.lock().unwrap().insert("other.test.".into());
            let (a, id) = s.answer(&m.to_vec().unwrap());
            s.post(vec![
                a,
                s.q(qname, "A", "NXDOMAIN", "allow", Some((&id, at)), &[], json!({})),
            ])
            .await;
            s.run().await;
            let bogus_alerts = || async {
                s.sql::<i64>("SELECT count(*) FROM alerts WHERE kind = 'dnssec_bogus'")
                    .await
            };
            assert!(s.results(qname).await.is_empty(), "{case}: retried");
            assert_eq!(
                s.sql::<i64>("SELECT attempts FROM dnssec_queue").await,
                1,
                "{case}"
            );
            assert_eq!(bogus_alerts().await, 0, "{case}");
            if exhausted {
                s.c.state
                    .db
                    .write(|db| {
                        Ok::<_, anyhow::Error>(db.execute("UPDATE dnssec_queue SET attempts = 9", [])?)
                    })
                    .await
                    .unwrap();
            } else {
                s.world.servfail.lock().unwrap().clear();
            }
            due_now(&s, "dnssec_queue").await;
            s.run().await;
            let r = s.results(qname).await;
            assert_eq!(r.len(), 1, "{case}: {r:?}");
            let (outcome, detail) = &r[0];
            if exhausted {
                assert_eq!(outcome, "indeterminate", "{case}: {r:?}");
                assert_eq!(detail["ede"], json!(null), "{case}: {r:?}");
                assert!(
                    detail["proof"]
                        .as_str()
                        .is_some_and(|p| p.starts_with("other.test. ")),
                    "{case}: the failed request: {r:?}"
                );
                assert_eq!(detail["zone"], json!(null), "{case}: {r:?}");
                assert_eq!(detail["attempts"], json!(10), "{case}: {r:?}");
                assert_eq!(bogus_alerts().await, 0, "{case}");
            } else {
                assert_eq!(outcome, "bogus", "{case}: {r:?}");
                assert!(detail["ede"].is_u64(), "{case}: {r:?}");
                assert_eq!(detail["attempts"], json!(1), "{case}: {r:?}");
                assert_eq!(bogus_alerts().await, 1, "{case}");
            }
            for (o, n) in [
                ("indeterminate", f64::from(u8::from(exhausted))),
                ("bogus", f64::from(u8::from(!exhausted))),
            ] {
                assert_eq!(
                    s.metric("dnssec_results", &[("outcome", o)]).await,
                    n,
                    "{case}: {o}"
                );
                assert_eq!(
                    s.metric("dnssec_coverage", &[("class", o)]).await,
                    n,
                    "{case}: {o}"
                );
            }
        }
    }
}

/// Issue #1524: a stale answer stays apart from a failed request: a fallback query whose answer is stale at
/// its last try is stored Indeterminate, its detail naming the stale answer, with no EDE, zone or
/// `dnssec_bogus`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_answer_is_stored_indeterminate_as_stale() {
    let s = Setup::new(None).await;
    s.c.state.dnssec.set_resolver(Arc::new(EdeOnAnswer {
        world: ZoneResolver(s.world.clone()),
        question: (name("www.test."), RecordType::A),
        code: 3,
    }));
    s.post(vec![fallback(&s, "www.test")]).await;
    last_try(&s, "www.test").await;
    s.run().await;
    let r = s.results("www.test").await;
    assert_eq!(r.len(), 1, "{r:?}");
    let (outcome, detail) = &r[0];
    assert_eq!(outcome, "indeterminate", "{r:?}");
    assert_eq!(detail["proof"], json!("a stale answer (EDE 3 or 19)"), "{r:?}");
    assert_eq!(detail["ede"], json!(null), "{r:?}");
    assert_eq!(detail["zone"], json!(null), "{r:?}");
    assert_eq!(
        s.sql::<i64>("SELECT count(*) FROM alerts WHERE kind = 'dnssec_bogus'")
            .await,
        0
    );
    assert_eq!(
        s.metric("dnssec_results", &[("outcome", "indeterminate")]).await,
        1.0
    );
    // The next record for the name isn't given that result: it is checked again.
    s.c.state
        .dnssec
        .set_resolver(Arc::new(ZoneResolver(s.world.clone())));
    s.post(vec![fallback(&s, "www.test")]).await;
    s.run().await;
    let r = s.results("www.test").await;
    assert_eq!((r.len(), r[1].0.as_str()), (2, "secure"), "{r:?}");
}

/// `crosscheck_paused` resolved by hand can be reopened while the checks stay paused. Once the
/// pause ends, by checks resuming or being disabled, nothing would resolve it again, so reopening
/// it is refused; a new pause raises it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crosscheck_pause_resolved_by_hand_is_not_reopened_once_it_ends() {
    use picket_core::alerts::AlertState;
    use reqwest::StatusCode;
    let (s, _f) = crosscheck_setup(true).await;
    let put = async |path: &str, body: Value| {
        let r = ui(&s.c, Method::PUT, path).json(&body).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    };
    let post = async |id: i64, action: &str| {
        ui(&s.c, Method::POST, &format!("/alerts/{id}/{action}"))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status()
    };
    let paused = async || {
        s.c.state
            .alerts
            .get_by_key("crosscheck_paused")
            .await
            .unwrap()
            .unwrap()
    };

    // The default profile forwards to the check group: checks pause.
    let def_prof: Value = ui(&s.c, Method::GET, "/profiles/default/resolved")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut prof_body = def_prof["stored"].clone();
    prof_body["upstream_group"] = json!("checker");
    put("/profiles/default", prof_body.clone()).await;
    let a = paused().await;
    assert_eq!(a.state, AlertState::Open, "{a:?}");
    let id = a.id;

    // Still paused, also after an unrelated settings edit: reopening stays possible.
    assert!(post(id, "resolve").await.is_success());
    put("/settings", json!({"dnssec": {"max_per_minute": 180}})).await;
    let alert = s.c.state.alerts.get(id).await.unwrap().0;
    assert!(
        alert.state == AlertState::Open || alert.resolved_by_hand,
        "not settled while its cause holds: {alert:?}"
    );
    assert_eq!(post(id, "reopen").await, StatusCode::OK);

    // Resolved by hand, then checks resume on another group: the pause ended.
    assert!(post(id, "resolve").await.is_success());
    put("/settings", json!({"crosscheck": {"group": "cloudflare"}})).await;
    let a = paused().await;
    assert_eq!(a.state, AlertState::Resolved, "{a:?}");
    assert!(!a.resolved_by_hand, "{a:?}");
    assert_eq!(post(id, "reopen").await, StatusCode::CONFLICT);

    // A forward zone to the check group pauses them again: raised anew.
    let r = ui(&s.c, Method::POST, "/forward-zones")
        .json(&json!({"id": "fz-cf", "zone": "corp.example", "group": "cloudflare"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
    prof_body["forward_zones"] = json!(["fz-cf"]);
    put("/profiles/default", prof_body).await;
    let a = paused().await;
    assert_eq!((a.id, a.state), (id, AlertState::Open), "{a:?}");
    assert!(!a.resolved_by_hand, "{a:?}");

    // Resolved by hand, then checks are disabled: the pause ended too.
    assert!(post(id, "resolve").await.is_success());
    put("/settings", json!({"crosscheck": {"enabled": false}})).await;
    let a = paused().await;
    assert_eq!(a.state, AlertState::Resolved, "{a:?}");
    assert!(!a.resolved_by_hand, "{a:?}");
    assert_eq!(post(id, "reopen").await, StatusCode::CONFLICT);
}

/// A cached chain answer isn't used past its signature's end (RFC 4035 §5.3.3): the zone has
/// signed again by then, and a new query would validate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cached_chain_answer_is_not_used_past_its_signature() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::with_time(None, Some(&time)).await;
    let t = u32::try_from(time.now().as_second()).unwrap();
    let (root, test) = (Key::generate(), Key::generate());
    // The root's signatures (over `test.`'s DS) end in two minutes; the records' TTL is 300 s.
    const { assert!(common::zones::TTL >= 300) };
    let w = two_zones(&root, &test, (t - 86_400, t + 30 * 86_400), (t - 86_400, t + 120));
    s.c.state.dnssec.set_trust_anchors(w.anchors());
    s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(w.clone())));
    let wire = w.answer(&name("www.test."), RecordType::A);
    let (a, id) = s.answer(&wire);
    let received = |ago: i64| time.now() - jiff::SignedDuration::from_secs(ago);
    let q = |at| {
        s.q(
            "www.test",
            "A",
            "NOERROR",
            "allow",
            Some((&id, at)),
            &["192.0.2.1"],
            json!({}),
        )
    };
    s.post(vec![a.clone(), q(received(10))]).await;
    s.run().await;
    let r = s.results("www.test").await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].0, "secure", "{r:?}");
    // Three minutes on, within the TTL: the root has signed again, and the resolver has it.
    time.advance(Duration::from_secs(180));
    let w2 = two_zones(&root, &test, (t - 86_400, t + 30 * 86_400), (t, t + 30 * 86_400));
    s.c.state.dnssec.set_resolver(Arc::new(ZoneResolver(w2.clone())));
    s.post(vec![a, q(received(5))]).await;
    s.run().await;
    let r = s.results("www.test").await;
    assert_eq!(r.len(), 2, "{r:?}");
    assert_eq!(r[1].0, "secure", "{r:?}");
}
