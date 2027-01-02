//! Attribution replay, its bounds and the check of unchecked cold lookups (core.md §6, §9;
//! bundles.md §2, §6; build-and-test.md §5 rows "Attribution" and "Hot and cold parts"); review
//! fix-w5a items N12 (one compiled-pattern budget), N15 (allows by an exception), N19 (capped
//! replays skip the self-check) and N20 (cold checks only for names that reached the cold stage),
//! and a bundle version an edge keeps running past retention.
//!
//! Each test uses the logs fixture ([`common::logs::Setup`]): records go in through
//! `POST /v1/logs` and the test runs the analysis itself.

use crate::common;

use common::bundles::{build, manual_feed, put_entity, save, wait};
use common::logs::{Setup, service_response, short};
use jiff::Timestamp;
use serde_json::{Value, json};

/// Re-renders the edge's config after a profile change and returns the new config id, once the
/// published config holds `profile`.
async fn publish(s: &Setup, profile: &str) -> String {
    s.c.state.edges.publisher.render(&s.c.state, None).await.unwrap();
    let mut id = String::new();
    wait(&format!("a config with profile {profile}"), || {
        let cur = s.c.state.edges.publisher.current(&s.edge.id);
        let ok = cur
            .as_ref()
            .is_some_and(|p| p.config.profiles.contains_key(profile));
        if let Some(p) = &cur {
            id = p.config_id.clone();
        }
        async move { ok }
    })
    .await;
    id
}

/// One record's stored attribution: (status, matches_json).
fn attribution(s: &Setup, at: Timestamp, seq: u64) -> (String, Value) {
    let status: String = s.part(at, &format!("SELECT status FROM attribution WHERE seq = {seq}"));
    let m: String = s.part(
        at,
        &format!("SELECT matches_json FROM attribution WHERE seq = {seq}"),
    );
    (status, serde_json::from_str(&m).unwrap())
}

/// A record of profile `profile` under `versions` (`pv`).
fn rec(
    s: &Setup,
    seq: u64,
    at: Timestamp,
    qname: &str,
    decision: &str,
    reason: Value,
    pv: (&str, &Value),
) -> Value {
    let (profile, versions) = pv;
    let mut r = s.q("b-a", seq, at, qname, decision, reason);
    r["profile"] = json!(profile);
    r["versions"] = versions.clone();
    r["device_key"] = json!("addr:192.0.2.10");
    r
}

/// An allow by a block bundle's exception is attributed with the exception decisive and passes the
/// self-check. A cold check covers only the names whose cold stage the edge reached: every CNAME
/// target after an exception pass, under either response policy; none after an allow bundle's allow
/// under `skip_after_allow`; no target an allow bundle allows, and none an exception in the same
/// bundle lets through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exception_passes_are_attributed_and_cold_checks_follow_the_ladder() {
    let s = Setup::new(None).await;
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n@@||ok.ads.example^\n",
    )
    .await;
    // Another feed's block of the name would stand.
    save(&s.c, "f-priv", "|tracker.example^\n").await;
    let b1 = build(&s.c, "b1").await.expect("b1 head");
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    save(&s.c, "f-allow", "||allowed-target.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    let allow_head = build(&s.c, "allow-b").await.expect("allow head");
    manual_feed(&s.c, "f-cold", json!({"category": "security"})).await;
    save(
        &s.c,
        "f-cold",
        "||coldhit.example^\n||allowed-target.example^\n||guard.example^\n@@||safe.guard.example^\n",
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "b-cold",
        json!({"id": "b-cold", "name": "b-cold", "feeds": [{"feed": "f-cold", "tier": "cold"}]}),
    )
    .await;
    let cold_head = build(&s.c, "b-cold").await.expect("cold head");
    put_entity(
        &s.c,
        "profiles",
        "p3",
        json!({"id": "p3", "name": "p3", "allow": ["allow-b"], "block": ["b1", "b-cold"]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p4",
        json!({"id": "p4", "name": "p4", "allow": ["allow-b"], "block": ["b1", "b-cold"],
               "response_checks": "all"}),
    )
    .await;
    publish(&s, "p3").await;
    let config = publish(&s, "p4").await;
    let versions = json!({"config": short(&config), "bundles": {
        "b1": short(&b1), "allow-b": short(&allow_head), "b-cold": short(&cold_head)}});
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let exc = json!({"step": 3, "bundle": "b1", "key": "ok.ads.example", "kind": "subs", "stage": "query"});
    let with_cname = |mut r: Value, target: &str| {
        r["cname"] = json!([target]);
        r["answers"] = json!(["192.0.2.5"]);
        r["cold_unchecked"] = json!(["b-cold"]);
        r
    };
    let lines = vec![
        // 1: an exception pass, attributed.
        rec(
            &s,
            1,
            now,
            "www.ok.ads.example",
            "allow",
            exc.clone(),
            ("p3", &versions),
        ),
        // 2: an exception pass under skip_after_allow: its CNAME target was checked all the same.
        with_cname(
            rec(
                &s,
                2,
                now,
                "www.ok.ads.example",
                "allow",
                exc.clone(),
                ("p3", &versions),
            ),
            "coldhit.example",
        ),
        // 3: an allow bundle's allow under skip_after_allow: its CNAME target wasn't checked.
        with_cname(
            rec(
                &s,
                3,
                now,
                "www.allowed-target.example",
                "allow",
                json!({"step": 2, "bundle": "allow-b", "key": "allowed-target.example", "kind": "subs", "stage": "query"}),
                ("p3", &versions),
            ),
            "coldhit.example",
        ),
        // 4: under `all` the target was checked: a missed block.
        with_cname(
            rec(
                &s,
                4,
                now,
                "www.ok.ads.example",
                "allow",
                exc.clone(),
                ("p4", &versions),
            ),
            "www.coldhit.example",
        ),
        // 5: a target the allow bundle allows never reached the cold stage.
        with_cname(
            rec(
                &s,
                5,
                now,
                "plain.example",
                "allow",
                Value::Null,
                ("p3", &versions),
            ),
            "allowed-target.example",
        ),
        // 6: a target the cold bundle's own exception lets through neither.
        with_cname(
            rec(
                &s,
                6,
                now,
                "plain2.example",
                "allow",
                Value::Null,
                ("p3", &versions),
            ),
            "safe.guard.example",
        ),
    ];
    s.post(lines).await;
    s.drain().await;
    let (status, m) = attribution(&s, now, 1);
    assert_eq!(status, "complete", "{m}");
    assert_eq!(m["self_check"], "ok", "{m}");
    assert_eq!(m["decisive"], json!([3, "b1"]), "{m}");
    let decisive: Vec<&Value> = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["role"] == "decisive")
        .collect();
    assert_eq!(decisive.len(), 1, "{m}");
    assert_eq!(decisive[0]["text"], "@@||ok.ads.example^", "{m}");
    assert_eq!(decisive[0]["feed"], "f-sec");
    assert!(
        m["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["text"] == "||ads.example^" && x["role"] == "overridden" && x["by"] == "exception"),
        "{m}"
    );
    let mismatch: i64 = s
        .scalar_core("SELECT count(*) FROM alerts WHERE kind = 'attribution_mismatch'")
        .await;
    assert_eq!(mismatch, 0, "an exception pass passes the self-check");
    let cold = |seq: u64| s.part::<String>(now, &format!("SELECT cold_check FROM events WHERE seq = {seq}"));
    assert_eq!(cold(2), "missed", "the target is checked after an exception");
    assert_eq!(cold(3), "ok", "skip_after_allow: the target wasn't checked");
    assert_eq!(cold(4), "missed", "`all` checks the target after an exception");
    assert_eq!(cold(5), "ok", "an allow bundle allowed the target");
    assert_eq!(cold(6), "ok", "the bundle's exception let the target through");
    assert_eq!(
        s.metric_total("cold_missed_blocks", "\"bundle\":\"b-cold\"")
            .await,
        2.0
    );
    let hits: i64 = s
        .scalar_core("SELECT count(*) FROM bundle_key_hits WHERE bundle_id = 'b-cold'")
        .await;
    assert_eq!(hits, 1, "both misses are of one key, and only it is promoted");
}

/// An address in an answer reaches the cold stage as its text, read as a name (IPv4: four octet
/// labels), so a cold key from the hosts line `0.0.0.0 198.51.100.7` blocks it. Core checks an
/// unchecked cold lookup of an `A` answer and of an HTTPS `ipv4hint` against that key: a hit is a
/// missed block, recorded under the key's reversed form; another address is not (#1490).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unchecked_cold_lookups_check_answer_and_hint_addresses() {
    use base64::Engine as _;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::NULL;
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-cold", json!({"category": "security"})).await;
    save(&s.c, "f-cold", "0.0.0.0 198.51.100.7\n0.0.0.0 203.0.113.9\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-cold",
        json!({"id": "b-cold", "name": "b-cold", "feeds": [{"feed": "f-cold", "tier": "cold"}]}),
    )
    .await;
    let cold_head = build(&s.c, "b-cold").await.expect("cold head");
    put_entity(
        &s.c,
        "profiles",
        "pc",
        json!({"id": "pc", "name": "pc", "block": ["b-cold"]}),
    )
    .await;
    // b1 blocks 198.51.100.9 hot, ahead of b-cold, whose cold part also holds 203.0.113.9.
    save(&s.c, "f-sec", "||198.51.100.9^\n").await;
    let b1 = build(&s.c, "b1").await.expect("b1 head");
    put_entity(
        &s.c,
        "profiles",
        "pd",
        json!({"id": "pd", "name": "pd", "block": ["b1", "b-cold"]}),
    )
    .await;
    publish(&s, "pc").await;
    let config = publish(&s, "pd").await;
    let versions = json!({"config": short(&config), "bundles": {"b-cold": short(&cold_head)}});
    let both = json!({"config": short(&config), "bundles": {
        "b1": short(&b1), "b-cold": short(&cold_head)}});
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    // An HTTPS answer for `svc.example` whose only address is an `ipv4hint`.
    let https = {
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        let qn = Name::from_ascii("svc.example.").unwrap();
        msg.add_query(Query::query(qn.clone(), RecordType::HTTPS));
        let params = [("ipv4hint".to_string(), "198.51.100.7".to_string())];
        let raw = picket_wire::svcb::rewrite_rdata(1, ".", &params).unwrap();
        msg.add_answer(Record::from_rdata(
            qn,
            60,
            RData::Unknown {
                code: RecordType::HTTPS,
                rdata: NULL::with(raw),
            },
        ));
        base64::engine::general_purpose::STANDARD.encode(msg.to_vec().unwrap())
    };
    let unchecked = |seq: u64, qname: &str| {
        let mut r = rec(&s, seq, now, qname, "allow", Value::Null, ("pc", &versions));
        r["cold_unchecked"] = json!(["b-cold"]);
        r
    };
    let mut answer = unchecked(1, "cdn.example");
    answer["answers"] = json!(["198.51.100.7"]);
    let mut other = unchecked(2, "cdn2.example");
    other["answers"] = json!(["198.51.100.8"]);
    let mut hint = unchecked(3, "svc.example");
    hint["qtype"] = json!("HTTPS");
    hint["response"] = json!(https);
    // A step-5 block at an IPv4-mapped answer, logged as IPv4, stopped there. The preview puts it
    // first whatever its place, so it doesn't tell whether the other address was checked before it.
    let mut mapped = rec(
        &s,
        4,
        now,
        "mapped.example",
        "block",
        json!({"step": 5, "bundle": "b1", "key": "198.51.100.9", "kind": "ip", "stage": "answer_ip",
               "value": "198.51.100.9"}),
        ("pd", &both),
    );
    mapped["cold_unchecked"] = json!(["b-cold"]);
    mapped["qtype"] = json!("AAAA");
    mapped["answers"] = json!(["::ffff:198.51.100.9", "203.0.113.9"]);
    s.post(vec![answer, other, hint, mapped]).await;
    s.drain().await;
    let cold = |seq: u64| s.part::<String>(now, &format!("SELECT cold_check FROM events WHERE seq = {seq}"));
    assert_eq!(cold(1), "missed", "the A answer hits the cold key");
    assert_eq!(cold(2), "ok", "another address is no cold key");
    assert_eq!(cold(3), "missed", "the HTTPS ipv4hint hits the cold key");
    assert_eq!(
        cold(4),
        "unavailable",
        "the other address may not have been checked"
    );
    assert_eq!(
        s.metric_total("cold_missed_blocks", "\"bundle\":\"b-cold\"")
            .await,
        2.0
    );
    let key: String = s
        .scalar_core("SELECT key FROM bundle_key_hits WHERE bundle_id = 'b-cold'")
        .await;
    assert_eq!(key, "7.100.51.198", "recorded under the reversed key");
}

/// The cold check of a step-5 block counts a cold hit the edge passed before it decided, never one
/// after. The logged wire tells which it was. A preview moves the deciding value to the front of its
/// list and caps the list, so two answers can leave the same preview: a cold hit in that list, or a
/// value left out of it, makes the check `unavailable`, with no miss counted. A hit at an earlier
/// stage, or a first one on the same key as the deciding value, is a miss in a preview too (#1671).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_checks_claim_a_miss_only_before_the_decision() {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::{A, CNAME, NULL};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    // `b-hot` decides at 192.0.2.1, stop.example and stop.shared.example; `b-cold` holds the keys
    // the edge couldn't read, the deciding address among them.
    manual_feed(&s.c, "f-hot", json!({"category": "security"})).await;
    save(
        &s.c,
        "f-hot",
        "||192.0.2.1^\n||stop.example^\n||stop.shared.example^\n",
    )
    .await;
    manual_feed(&s.c, "f-cold", json!({"category": "security"})).await;
    save(
        &s.c,
        "f-cold",
        "0.0.0.0 198.51.100.7\n0.0.0.0 192.0.2.1\n0.0.0.0 cold.example\n0.0.0.0 chain.example\n\
         ||shared.example^\n",
    )
    .await;
    for (id, member) in [
        ("b-hot", json!({"feed": "f-hot"})),
        ("b-cold", json!({"feed": "f-cold", "tier": "cold"})),
    ] {
        let def = json!({"id": id, "name": id, "feeds": [member]});
        put_entity(&s.c, "bundles", id, def).await;
    }
    let hot = build(&s.c, "b-hot").await.expect("hot head");
    let cold = build(&s.c, "b-cold").await.expect("cold head");
    let mut config = String::new();
    // In `p-last` the deciding value never reaches `b-cold`; in `p-first` it does.
    for (id, block) in [
        ("p-last", json!(["b-hot", "b-cold"])),
        ("p-first", json!(["b-cold", "b-hot"])),
    ] {
        put_entity(
            &s.c,
            "profiles",
            id,
            json!({"id": id, "name": id, "block": block}),
        )
        .await;
        config = publish(&s, id).await;
    }
    let versions = json!({"config": short(&config), "bundles": {
        "b-hot": short(&hot), "b-cold": short(&cold)}});

    let name = |n: &str| Name::from_ascii(format!("{n}.")).unwrap();
    // An answer to `qname`, through a CNAME to `chain` if there is one: an `A` record for each
    // address, or with `targets` an HTTPS record for each target, the first with the addresses as
    // its `ipv4hint`.
    let wire = |qname: &str, chain: Option<&str>, addrs: &[&str], targets: &[&str]| {
        let qtype = if targets.is_empty() {
            RecordType::A
        } else {
            RecordType::HTTPS
        };
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.add_query(Query::query(name(qname), qtype));
        if let Some(c) = chain {
            msg.add_answer(Record::from_rdata(name(qname), 60, RData::CNAME(CNAME(name(c)))));
        }
        let owner = name(chain.unwrap_or(qname));
        if targets.is_empty() {
            for a in addrs {
                msg.add_answer(Record::from_rdata(
                    owner.clone(),
                    60,
                    RData::A(A(a.parse().unwrap())),
                ));
            }
        }
        for (i, t) in targets.iter().enumerate() {
            let hints = [("ipv4hint".to_string(), addrs.join(","))];
            let params = if i == 0 && !addrs.is_empty() {
                &hints[..]
            } else {
                &[]
            };
            let raw = picket_wire::svcb::rewrite_rdata(1, &format!("{t}."), params).unwrap();
            msg.add_answer(Record::from_rdata(
                owner.clone(),
                60,
                RData::Unknown {
                    code: qtype,
                    rdata: NULL::with(raw),
                },
            ));
        }
        msg.to_vec().unwrap()
    };

    // Each record at its own time, so `last_hit_at` tells which one set it.
    let start = time.now();
    let at = |seq: u64| start + jiff::SignedDuration::from_millis(i64::try_from(seq).unwrap());
    let (ip, stop) = ("192.0.2.1", "stop.example");
    let hit = "198.51.100.7";
    let [o1, o2, o3, o4] = ["192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14"];
    let mut lines = Vec::new();
    // Logs the answer as the wire the record references or, as the edge writes it, its preview:
    // decided at `value`, or allowed without one.
    let mut add = |seq: u64,
                   profile: &str,
                   value: Option<&str>,
                   (chain, addrs, targets): (Option<&str>, &[&str], &[&str]),
                   preview: bool| {
        let qname = format!("q{seq}.example");
        let raw = wire(&qname, chain, addrs, targets);
        let addr = value.and_then(|v| v.parse::<std::net::IpAddr>().ok());
        let (stage, kind) = match addr {
            Some(_) => ("answer_ip", "ip"),
            None => ("svcb", "exact"),
        };
        let (decision, reason) = match value {
            Some(v) => (
                "block",
                json!({"step": 5, "bundle": "b-hot", "key": v, "kind": kind, "stage": stage, "value": v}),
            ),
            None => ("allow", Value::Null),
        };
        let mut r = rec(&s, seq, at(seq), &qname, decision, reason, (profile, &versions));
        r["qtype"] = json!(if targets.is_empty() { "A" } else { "HTTPS" });
        r["cold_unchecked"] = json!(["b-cold"]);
        if preview {
            let answer = picket_wire::cache::CacheValue::from_logged_wire(
                &raw,
                std::time::SystemTime::UNIX_EPOCH,
                std::time::Instant::now(),
            )
            .unwrap();
            let facts = answer.facts();
            let target = facts
                .targets
                .iter()
                .find(|t| Some(t.log_text().as_str()) == value);
            let p = picket_wire::log::Preview::of(facts, addr, target);
            r["answers"] = p.answers.iter().map(|a| json!(a.to_string())).collect();
            r["targets"] = p.targets.iter().map(|t| json!(t.log_text())).collect();
            r["cname"] = facts.chain.iter().map(|c| json!(c.log_text())).collect();
            r["truncated"] = json!(p.cut);
        } else {
            let (id, answer) = common::logs::answer_record("b-a", 1000 + seq, at(seq), &raw);
            r["answer_id"] = json!(id);
            lines.push(answer);
        }
        lines.push(r);
    };
    let last = "p-last";
    let first = "p-first";
    // The wire: a hit before the deciding address or target, and one only after it.
    add(1, last, Some(ip), (None, &[hit, ip], &[]), false);
    add(2, last, Some(ip), (None, &[ip, hit], &[]), false);
    add(3, last, Some(stop), (None, &[], &["cold.example", stop]), false);
    add(4, last, Some(stop), (None, &[], &[stop, "cold.example"]), false);
    // A hit before the deciding value counts alone, though that value is a hit too.
    add(5, first, Some(ip), (None, &[hit, ip], &[]), false);
    // The previews of the same answers.
    add(11, last, Some(ip), (None, &[hit, ip], &[]), true);
    add(12, last, Some(ip), (None, &[ip, hit], &[]), true);
    add(13, last, Some(stop), (None, &[], &["cold.example", stop]), true);
    add(14, last, Some(stop), (None, &[], &[stop, "cold.example"]), true);
    add(15, first, Some(ip), (None, &[hit, ip], &[]), true);
    // Two names under one cold key: missed by it whichever came first, if the edge got as far as
    // the cold key for the deciding one.
    let shared = "stop.shared.example";
    let targets = &["other.shared.example", shared];
    add(16, first, Some(shared), (None, &[], targets), true);
    add(17, last, Some(shared), (None, &[], targets), true);
    // Another key's hit after the first of them changes nothing, nor does a value left out; before
    // it, it may be the one missed.
    let targets = &[
        "other.shared.example",
        "cold.example",
        "a.example",
        "b.example",
        shared,
    ];
    add(18, first, Some(shared), (None, &[], targets), true);
    let targets = &["cold.example", "other.shared.example", shared];
    add(19, first, Some(shared), (None, &[], targets), true);
    // No hit in the whole preview: none before the decision, whatever the order was. The deciding
    // value itself was checked for certain.
    add(21, last, Some(ip), (None, &[o1, ip], &[]), true);
    add(22, first, Some(ip), (None, &[o1, ip], &[]), true);
    // Nor by a value `b-hot` blocks too: it can only have come after the decision.
    let targets = &[stop, "stop.shared.example"];
    add(23, last, Some(stop), (None, &[], targets), true);
    // The capped preview left out a hit before the decision, or one after it.
    add(31, last, Some(ip), (None, &[o1, o2, o3, hit, ip], &[]), true);
    add(32, last, Some(ip), (None, &[o1, o2, o3, ip, hit], &[]), true);
    add(33, first, Some(ip), (None, &[o1, o2, o3, o4, ip], &[]), true);
    // So may the capped preview of an allowed answer, or the hints before a target.
    add(34, last, None, (None, &[o1, o2, o3, o4, hit], &[]), true);
    let hints = &[o1, o2, o3, o4, hit];
    add(
        35,
        last,
        Some(stop),
        (None, hints, &["other.example", stop]),
        true,
    );
    // Stages before the deciding one keep their order: a chain name, and a hint before a target.
    add(41, last, Some(ip), (Some("chain.example"), &[ip, hit], &[]), true);
    add(
        42,
        last,
        Some(stop),
        (None, &[hit, o1], &[stop, "cold.example"]),
        true,
    );
    // A time ahead of core's clock would be stored as the clock's.
    time.advance(std::time::Duration::from_secs(1));
    s.post(lines).await;
    s.drain().await;

    let got = |seq: u64| -> String {
        s.part(
            at(seq),
            &format!("SELECT cold_check FROM events WHERE seq = {seq}"),
        )
    };
    let mut results = Vec::new();
    for (want, seqs) in [
        ("missed", &[1, 3, 5, 16, 18, 22, 41, 42][..]),
        ("ok", &[2, 4, 21, 23][..]),
        (
            "unavailable",
            &[11, 12, 13, 14, 15, 17, 19, 31, 32, 33, 34, 35][..],
        ),
    ] {
        results.extend(seqs.iter().map(|&seq| (seq, got(seq), want)));
    }
    let wrong: Vec<_> = results.iter().filter(|(_, got, want)| got != want).collect();
    assert!(wrong.is_empty(), "(record, result, expected): {wrong:?}");
    assert_eq!(
        s.metric_total("cold_missed_blocks", "\"bundle\":\"b-cold\"")
            .await,
        8.0,
        "one for each proven miss"
    );
    // Each key's last hit is its last proven miss.
    let hits: String = s
        .scalar_core(
            "SELECT group_concat(key || ' ' || last_hit_at, ', ' ORDER BY key)
             FROM bundle_key_hits WHERE bundle_id = 'b-cold'",
        )
        .await;
    let want = [
        ("1.2.0.192", 22),
        ("7.100.51.198", 42),
        ("example.chain", 41),
        ("example.cold", 3),
        ("example.shared", 18),
    ]
    .map(|(key, seq)| format!("{key} {}", common::logs::ts(at(seq))))
    .join(", ");
    assert_eq!(hits, want);
}

/// The checks of a record stop at the first shard core can't read: that shard may hold the block the
/// edge would have made, so a later bundle's hit, or a later value's, is no proven miss. The check is
/// then `unavailable`: no miss is counted and no `last_hit_at` set. A hit before that shard, or after
/// a definite miss, still counts, and a storage error leaves the record for a later pass (#1688).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_checks_claim_no_miss_after_an_unreadable_shard() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let mut heads = Vec::new();
    for (id, feed, rules) in [
        ("b-gone", "f-gone", "||gone.example^\n"),
        ("b-other", "f-other", "||other.example^\n"),
        ("b-hit", "f-hit", "||hit.example^\n||chain.example^\n"),
    ] {
        manual_feed(&s.c, feed, json!({"category": "security"})).await;
        save(&s.c, feed, rules).await;
        let def = json!({"id": id, "name": id, "feeds": [{"feed": feed, "tier": "cold"}]});
        put_entity(&s.c, "bundles", id, def).await;
        heads.push(build(&s.c, id).await.expect("a cold head"));
    }
    let mut config = String::new();
    for (id, block) in [
        ("p-gone", json!(["b-gone", "b-hit"])),
        ("p-hit", json!(["b-hit", "b-gone"])),
        ("p-other", json!(["b-other", "b-hit"])),
    ] {
        let def = json!({"id": id, "name": id, "block": block});
        put_entity(&s.c, "profiles", id, def).await;
        config = publish(&s, id).await;
    }
    let versions = json!({"config": short(&config), "bundles": {
        "b-gone": short(&heads[0]), "b-other": short(&heads[1]), "b-hit": short(&heads[2])}});
    let unchecked = |seq: u64, at: Timestamp, profile: &str, qname: &str| {
        let mut r = rec(&s, seq, at, qname, "allow", Value::Null, (profile, &versions));
        let first = if profile == "p-other" { "b-other" } else { "b-gone" };
        r["cold_unchecked"] = json!([first, "b-hit"]);
        r
    };
    // The later a record's number, the earlier it is, so `last_hit_at` tells an unproven hit.
    let start = time.now();
    let at = |seq: u64| start + jiff::SignedDuration::from_millis(i64::try_from(10 - seq).unwrap());
    time.advance(std::time::Duration::from_secs(1));
    // 1: `b-gone` may hold the name.
    let bundle = unchecked(1, at(1), "p-gone", "www.hit.example");
    // 2: `b-gone` would have blocked the query name, before the answer was checked.
    let mut value = unchecked(2, at(2), "p-gone", "www.gone.example");
    value["cname"] = json!(["chain.example"]);
    // 3: the hit comes before `b-gone`; 4: after a bundle that doesn't hold the name.
    let before = unchecked(3, at(3), "p-hit", "a.hit.example");
    let after_miss = unchecked(4, at(4), "p-other", "b.hit.example");

    // 5: the edge refused a listed name: nothing was missed. 6: what it couldn't check may have been
    // in the answer, which the record doesn't have.
    let mut listed = unchecked(5, at(5), "p-hit", "c.hit.example");
    let mut unknown = unchecked(6, at(6), "p-hit", "www.fine.example");
    for r in [&mut listed, &mut unknown] {
        r["decision"] = "servfail".into();
        r["rcode"] = "SERVFAIL".into();
    }

    // A storage error: nothing is settled, though `b-hit` holds the name.
    let (_, _, gone) = common::bundles::load(&s.c, &heads[0]);
    let manifest = picket_core::blobs::path(s.c.dir.path(), &gone.cold_shards[0].base).unwrap();
    tokio::fs::remove_file(&manifest).await.unwrap();
    tokio::fs::create_dir(&manifest).await.unwrap();
    s.post(vec![bundle, value, before, after_miss, listed, unknown])
        .await;
    let hour = picket_core::logs::partition::hour_start(&at(1));
    assert!(
        picket_core::logs::analysis::run_batch(&s.c.state, hour)
            .await
            .is_err()
    );
    assert_eq!(s.part::<i64>(at(1), "SELECT count(cold_check) FROM events"), 0);
    // The shard is gone for good.
    tokio::fs::remove_dir(&manifest).await.unwrap();
    s.drain().await;
    let checks: Vec<String> = (1..=6)
        .map(|seq| {
            s.part(
                at(seq),
                &format!("SELECT cold_check FROM events WHERE seq = {seq}"),
            )
        })
        .collect();
    let refused = ["refused_listed", "unavailable"];
    assert_eq!(checks[..4], ["unavailable", "unavailable", "missed", "missed"]);
    assert_eq!(checks[4..], refused);
    assert_eq!(s.metric_total("cold_missed_blocks", "").await, 2.0);
    let keys: String = s
        .scalar_core(
            "SELECT group_concat(bundle_id || ' ' || key || ' ' || last_hit_at) FROM bundle_key_hits",
        )
        .await;
    assert_eq!(keys, format!("b-hit example.hit {}", common::logs::ts(at(3))));
}

/// The cold check looks a name up as the edge's cold stage does, whatever shards the keys are in:
/// the most specific key first, and mid-move each key in the new head, then the previous one, whose
/// shard for it has another number after a split. A key core can't read there hides whether it, or a
/// less specific one, was the first, unless the new head holds it. A rule the new head takes back
/// doesn't end the ladder: the next bundle's key is the one missed. A hot rule does, mid-move too.
/// Attribution finds a key after a split in the same shards (#1688).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_checks_look_keys_up_in_the_edges_order() {
    use common::bundles::load;
    use picket_bundle::matcher::{Cold, ColdPart, ReasonKey};
    use picket_bundle::{Bundle, Head, KeyHash};

    // `example.fam` is in the shard before `example.fam.kid`'s; three keys fill two shards.
    let seed = picket_bundle::hash::bundle_hash_seed("b-move");
    let hash = |top: u128, low: u128| KeyHash((top << 120) | low);
    let _hashes = [
        ("example.fam", hash(0x00, 1)),
        ("example.flag", hash(0x01, 2)),
        ("example.keep", hash(0x80, 3)),
        ("example.fam.kid", hash(0xc0, 4)),
        ("example.more", hash(0xc1, 5)),
        ("example.most", hash(0xc2, 6)),
    ]
    .map(|(key, h)| picket_bundle::hash::testkit::force(seed, &[key.as_bytes()], h));

    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    manual_feed(&s.c, "f-move", json!({"category": "security"})).await;
    manual_feed(&s.c, "f-stay", json!({"category": "security"})).await;
    save(&s.c, "f-stay", "||hot.example^\n192.0.2.10 late.flag.example\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-move",
        json!({"id": "b-move", "name": "b-move", "max_shard_keys": 2,
               "feeds": [{"feed": "f-move", "tier": "cold"}, {"feed": "f-stay", "tier": "hot"}]}),
    )
    .await;
    // The second version swaps the specific key for its parent and takes `flag.example`'s
    // subdomains out; the third also splits the second shard.
    let second = "0.0.0.0 flag.example\n||fam.example^\n||keep.example^\n";
    let mut heads = Vec::new();
    for rules in [
        "||flag.example^\n||kid.fam.example^\n||keep.example^\n",
        second,
        &format!("{second}||more.example^\n||most.example^\n"),
    ] {
        save(&s.c, "f-move", rules).await;
        let id = build(&s.c, "b-move").await.expect("a cold head");
        heads.push(load(&s.c, &id));
    }
    let shard = |head: &Head, hash: KeyHash| head.cold_dir().unwrap().unwrap().shard_of(hash);
    let (fam, keep, kid) = (hash(0x00, 1), hash(0x80, 3), hash(0xc0, 4));
    let [h1, h2, h3] = [&heads[0].2, &heads[1].2, &heads[2].2];
    assert!(shard(h1, fam) < shard(h1, kid));
    assert_eq!(shard(h1, kid), shard(h1, keep));
    assert_eq!(
        shard(h1, kid),
        shard(h2, kid),
        "the second version keeps the shards"
    );
    assert!(
        shard(h3, kid) != shard(h1, kid) && shard(h3, kid) != shard(h3, keep),
        "the third splits one"
    );

    manual_feed(&s.c, "f-next", json!({"category": "security"})).await;
    save(&s.c, "f-next", "||flag.example^\n||hot.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-next",
        json!({"id": "b-next", "name": "b-next", "feeds": [{"feed": "f-next", "tier": "cold"}]}),
    )
    .await;
    let next = build(&s.c, "b-next").await.expect("a cold head");
    put_entity(
        &s.c,
        "profiles",
        "pm",
        json!({"id": "pm", "name": "pm", "block": ["b-move", "b-next"]}),
    )
    .await;
    let config = publish(&s, "pm").await;
    // The bundle as the edge has it while its cold part moves from the first version to `to`.
    let moving = |to: usize| -> Bundle {
        let (Cold::Loaded(old), Cold::Loaded(new)) = (heads[0].0.cold(), heads[to].0.cold()) else {
            panic!("cold parts");
        };
        let part = ColdPart::new(new.dir().entries(), new.shards().to_vec(), Some(old.clone())).unwrap();
        heads[to].0.with_cold(Cold::Loaded(part.into()))
    };
    let moving = [moving(1), moving(2)];
    let mut pages = heads[0].1.clone();
    for (_, p, _) in &heads[1..] {
        pages.files.extend(p.files.clone());
    }
    // The key the edge's cold stage blocks `name` by, reversed.
    let edge = |b: &Bundle, name: &str| -> Option<String> {
        let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
        let ReasonKey::Suffix { labels } = b.lookup_cold_labels(&labels, &pages).matched?.key else {
            panic!("a key");
        };
        let key: Vec<&str> = name.rsplit('.').take(usize::from(labels)).collect();
        Some(key.join("."))
    };
    let mut seq = 0;
    // Core's check of `name` under the versions `b` logs: its result, and the bundle and key claimed.
    let mut check = async |b: &Bundle, name: &str| -> (String, Option<String>) {
        seq += 1;
        time.advance(std::time::Duration::from_secs(1));
        let at = time.now();
        let versions = json!({"config": short(&config), "bundles": {
            "b-move": b.versions(), "b-next": short(&next)}});
        let mut r = rec(&s, seq, at, name, "allow", Value::Null, ("pm", &versions));
        r["cold_unchecked"] = json!(["b-move", "b-next"]);
        s.post(vec![r]).await;
        s.drain().await;
        let result = s.part(at, &format!("SELECT cold_check FROM events WHERE seq = {seq}"));
        let key = s
            .scalar_core(&format!(
                "SELECT (SELECT bundle_id || ' ' || key FROM bundle_key_hits WHERE last_hit_at = '{}')",
                common::logs::ts(at)
            ))
            .await;
        (result, key)
    };
    let missed = |key: &str| ("missed".to_string(), Some(format!("b-move {key}")));
    let nothing = |result: &str| (result.to_string(), None);
    let kid_name = "www.kid.fam.example";
    for (to, b) in moving.iter().enumerate() {
        for (name, key) in [
            (kid_name, Some("example.fam.kid")),
            ("www.fam.example", Some("example.fam")),
            ("www.keep.example", Some("example.keep")),
            ("flag.example", Some("example.flag")),
            // The new head's value covers no subdomains, though the previous one's did.
            ("www.flag.example", None),
        ] {
            assert_eq!(edge(b, name).as_deref(), key, "{name}, moving to {to}: the edge");
            let next = ("missed".to_string(), Some("b-next example.flag".to_string()));
            let want = key.map_or(next, missed);
            assert_eq!(check(b, name).await, want, "{name}, moving to {to}");
        }
    }

    // A value `b-move` blocks or maps hot never reached `b-next`: here names allowed for a while.
    for (seq, value) in [(2000, "www.hot.example"), (2001, "late.flag.example")] {
        time.advance(std::time::Duration::from_secs(1));
        let at = time.now();
        let versions = json!({"config": short(&config), "bundles": {
            "b-move": moving[0].versions(), "b-next": short(&next)}});
        let mut r = rec(
            &s,
            seq,
            at,
            "plain.example",
            "allow",
            Value::Null,
            ("pm", &versions),
        );
        r["cname"] = json!([value]);
        r["cold_unchecked"] = json!(["b-move", "b-next"]);
        s.post(vec![r]).await;
        s.drain().await;
        let hot: String = s.part(at, &format!("SELECT cold_check FROM events WHERE seq = {seq}"));
        assert_eq!(hot, "ok", "{value}");
    }

    // The page file of `head`'s cold shard holding `hash`, away and back.
    let page_file = |head: &Head, hash: KeyHash| {
        let base = &head.cold_shard(shard(head, hash)).unwrap().base;
        let path = |id: &str| picket_core::blobs::path(s.c.dir.path(), id).unwrap();
        let manifest = picket_bundle::Manifest::from_bytes(&std::fs::read(path(base)).unwrap()).unwrap();
        path(&manifest.file(picket_bundle::head::COLD_PAGES).unwrap().blake3)
    };
    let away = s.c.dir.path().join("cold-pages-away");
    let [to_second, to_third] = &moving;
    // The first version's shard with the specific key and `keep.example`.
    let old = page_file(h1, kid);
    tokio::fs::rename(&old, &away).await.unwrap();
    for b in [to_second, to_third] {
        assert_eq!(
            check(b, kid_name).await,
            nothing("unavailable"),
            "the parent isn't proven first"
        );
        assert_eq!(check(b, "www.fam.example").await, missed("example.fam"));
    }
    assert_eq!(
        check(to_third, "www.keep.example").await,
        missed("example.keep"),
        "the new head holds the key"
    );
    tokio::fs::rename(&away, &old).await.unwrap();
    // The third version's own shard with `keep.example`.
    let new = page_file(h3, keep);
    assert_ne!(new, old);
    tokio::fs::rename(&new, &away).await.unwrap();
    assert_eq!(
        check(to_third, "www.keep.example").await,
        nothing("unavailable"),
        "the new head may have another value for the key"
    );
    assert_eq!(check(to_third, kid_name).await, missed("example.fam.kid"));

    // A block by the specific key read from the previous head's cold shard, the hot shards not
    // swapped yet: attribution finds the key there too.
    let early = heads[0]
        .0
        .with_head(h3, to_third.head().into())
        .unwrap()
        .with_cold(to_third.cold().clone());
    time.advance(std::time::Duration::from_secs(1));
    let at = time.now();
    let versions = json!({"config": short(&config), "bundles": {
        "b-move": early.versions(), "b-next": short(&next)}});
    let reason = json!({"step": 3, "bundle": "b-move", "key": "kid.fam.example", "kind": "subs",
                        "stage": "query", "cold": true});
    s.post(vec![rec(
        &s,
        1000,
        at,
        kid_name,
        "block",
        reason,
        ("pm", &versions),
    )])
    .await;
    s.drain().await;
    let (status, m) = attribution(&s, at, 1000);
    assert_eq!(status, "complete", "{m}");
    assert_eq!(m["self_check"], "ok", "{m}");
}

/// Replay checks each answer value with the type of the record that carried it, as the edge's
/// response checks do: an AAAA record holding the IPv4-mapped `::ffff:198.51.100.7` is checked as
/// `AAAA` (the edge logs it as `198.51.100.7`), an A record as `A`, and an HTTPS hint with the
/// query's type, whether the answer comes from the logged wire or the preview. Attribution, trial
/// results and the cold check all agree with the edge (#1594).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answer_values_take_the_type_of_their_record() {
    use base64::Engine as _;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::{A, AAAA, NULL};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::net::{Ipv4Addr, Ipv6Addr};

    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    manual_feed(&s.c, "f-type", json!({"category": "security"})).await;
    save(
        &s.c,
        "f-type",
        "||198.51.100.7^$dnstype=AAAA\n||198.51.100.8^$dnstype=A\n||198.51.100.9^$dnstype=HTTPS\n\
         ||2001:db8::5^$dnstype=AAAA\n",
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "b-type",
        json!({"id": "b-type", "name": "b-type", "feeds": [{"feed": "f-type"}]}),
    )
    .await;
    let type_head = build(&s.c, "b-type").await.expect("b-type head");
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    save(&s.c, "f-allow", "||198.51.100.7^$dnstype=AAAA\n").await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    let allow_head = build(&s.c, "allow-b").await.expect("allow head");
    manual_feed(&s.c, "f-cold", json!({"category": "security"})).await;
    save(&s.c, "f-cold", "0.0.0.0 198.51.100.7\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-cold",
        json!({"id": "b-cold", "name": "b-cold", "feeds": [{"feed": "f-cold", "tier": "cold"}]}),
    )
    .await;
    let cold_head = build(&s.c, "b-cold").await.expect("cold head");
    put_entity(
        &s.c,
        "profiles",
        "p-type",
        json!({"id": "p-type", "name": "p-type", "block": ["b-type"]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-trial",
        json!({"id": "p-trial", "name": "p-trial", "block": [], "trial_bundles": ["b-type"]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-cold",
        json!({"id": "p-cold", "name": "p-cold", "allow": ["allow-b"], "block": ["b-cold"]}),
    )
    .await;
    publish(&s, "p-type").await;
    publish(&s, "p-trial").await;
    let config = publish(&s, "p-cold").await;
    let versions = json!({"config": short(&config), "bundles": {
        "b-type": short(&type_head), "allow-b": short(&allow_head), "b-cold": short(&cold_head)}});
    // After the trial started: a record from before it is never checked.
    time.advance(std::time::Duration::from_secs(1));
    let now = time.now();

    // A logged answer for `qname` of type `qtype`, holding `rdata`.
    let wire = |qname: &str, qtype: RecordType, rdata: RData| {
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        let qn = Name::from_ascii(format!("{qname}.")).unwrap();
        msg.add_query(Query::query(qn.clone(), qtype));
        msg.add_answer(Record::from_rdata(qn, 60, rdata));
        base64::engine::general_purpose::STANDARD.encode(msg.to_vec().unwrap())
    };
    let mapped = |last: u8| RData::AAAA(AAAA(Ipv4Addr::new(198, 51, 100, last).to_ipv6_mapped()));
    let a = |last: u8| RData::A(A(Ipv4Addr::new(198, 51, 100, last)));
    let hint = |last: u8| {
        let params = [("ipv4hint".to_string(), format!("198.51.100.{last}"))];
        RData::Unknown {
            code: RecordType::HTTPS,
            rdata: NULL::with(picket_wire::svcb::rewrite_rdata(1, ".", &params).unwrap()),
        }
    };
    let step5 = |value: &str| {
        json!({"step": 5, "bundle": "b-type", "key": value, "kind": "ip", "stage": "answer_ip",
               "value": value})
    };

    // Attribution: step-5 blocks by `b-type`.
    // 1. A mapped AAAA answer from the logged wire.
    let mut r1 = rec(
        &s,
        1,
        now,
        "m1.example",
        "block",
        step5("198.51.100.7"),
        ("p-type", &versions),
    );
    r1["qtype"] = json!("AAAA");
    r1["response"] = json!(wire("m1.example", RecordType::AAAA, mapped(7)));
    // 2. The same answer from the preview only: the edge logs the mapped address as IPv4.
    let mut r2 = rec(
        &s,
        2,
        now,
        "m2.example",
        "block",
        step5("198.51.100.7"),
        ("p-type", &versions),
    );
    r2["qtype"] = json!("AAAA");
    r2["answers"] = json!(["198.51.100.7"]);
    // 3. Control: an ordinary A answer against `$dnstype=A`.
    let mut r3 = rec(
        &s,
        3,
        now,
        "a3.example",
        "block",
        step5("198.51.100.8"),
        ("p-type", &versions),
    );
    r3["response"] = json!(wire("a3.example", RecordType::A, a(8)));

    // Trial results: allowed answers checked against trial bundle `b-type`.
    let trial = |seq: u64, qname: &str, qtype: &str| {
        let mut r = rec(&s, seq, now, qname, "allow", Value::Null, ("p-trial", &versions));
        r["qtype"] = json!(qtype);
        r
    };
    // 11. Mapped AAAA against `$dnstype=AAAA`: would block.
    let mut r11 = trial(11, "t11.example", "AAAA");
    r11["response"] = json!(wire("t11.example", RecordType::AAAA, mapped(7)));
    // 12. Mapped AAAA against `$dnstype=A`: no.
    let mut r12 = trial(12, "t12.example", "AAAA");
    r12["response"] = json!(wire("t12.example", RecordType::AAAA, mapped(8)));
    // 13. Mapped AAAA from the preview against `$dnstype=AAAA`: would block.
    let mut r13 = trial(13, "t13.example", "AAAA");
    r13["answers"] = json!(["198.51.100.7"]);
    // 14. Control: an A answer against `$dnstype=A` would block; 15. against `$dnstype=AAAA`, no.
    let mut r14 = trial(14, "t14.example", "A");
    r14["response"] = json!(wire("t14.example", RecordType::A, a(8)));
    let mut r15 = trial(15, "t15.example", "A");
    r15["response"] = json!(wire("t15.example", RecordType::A, a(7)));
    // 16. Control: an ordinary AAAA answer against `$dnstype=AAAA`: would block.
    let mut r16 = trial(16, "t16.example", "AAAA");
    r16["response"] = json!(wire(
        "t16.example",
        RecordType::AAAA,
        RData::AAAA(AAAA("2001:db8::5".parse::<Ipv6Addr>().unwrap()))
    ));
    // 17. An HTTPS `ipv4hint` against `$dnstype=HTTPS`, from the wire and (18) from the preview:
    //     would block, at the svcb_hint stage.
    let mut r17 = trial(17, "t17.example", "HTTPS");
    r17["response"] = json!(wire("t17.example", RecordType::HTTPS, hint(9)));
    let mut r18 = trial(18, "t18.example", "HTTPS");
    r18["answers"] = json!(["198.51.100.9"]);

    // Cold check: `allow-b` allows 198.51.100.7 only as AAAA; `b-cold` holds it as a cold key.
    let cold = |seq: u64, qname: &str, qtype: &str| {
        let mut r = rec(&s, seq, now, qname, "allow", Value::Null, ("p-cold", &versions));
        r["qtype"] = json!(qtype);
        r["cold_unchecked"] = json!(["b-cold"]);
        r
    };
    // 21. A mapped AAAA answer: allowed, so the edge never reached the cold stage for it.
    let mut r21 = cold(21, "c21.example", "AAAA");
    r21["response"] = json!(wire("c21.example", RecordType::AAAA, mapped(7)));
    // 22. Control: an A answer reaches `b-cold`, whose cold key blocks it.
    let mut r22 = cold(22, "c22.example", "A");
    r22["response"] = json!(wire("c22.example", RecordType::A, a(7)));

    s.post(vec![r1, r2, r3, r11, r12, r13, r14, r15, r16, r17, r18, r21, r22])
        .await;
    s.drain().await;

    for seq in [1, 2, 3] {
        let (status, m) = attribution(&s, now, seq);
        assert_eq!(status, "complete", "record {seq}: {m}");
        assert_eq!(m["self_check"], "ok", "record {seq}: {m}");
        assert_eq!(m["decisive"], json!([5, "b-type"]), "record {seq}: {m}");
    }
    let would_block = |seq: u64| -> Option<String> {
        let n: i64 = s.part(
            now,
            &format!("SELECT count(*) FROM would_blocks WHERE seq = {seq}"),
        );
        (n > 0).then(|| s.part(now, &format!("SELECT stage FROM would_blocks WHERE seq = {seq}")))
    };
    assert_eq!(
        would_block(11).as_deref(),
        Some("answer_ip"),
        "mapped AAAA is AAAA"
    );
    assert_eq!(would_block(12), None, "mapped AAAA is not A");
    assert_eq!(
        would_block(13).as_deref(),
        Some("answer_ip"),
        "a preview's mapped AAAA is AAAA"
    );
    assert_eq!(would_block(14).as_deref(), Some("answer_ip"), "A is A");
    assert_eq!(would_block(15), None, "A is not AAAA");
    assert_eq!(would_block(16).as_deref(), Some("answer_ip"), "AAAA is AAAA");
    assert_eq!(
        would_block(17).as_deref(),
        Some("svcb_hint"),
        "a hint takes the query's type"
    );
    assert_eq!(
        would_block(18).as_deref(),
        Some("svcb_hint"),
        "a preview's hint takes the query's type"
    );
    let cold_check =
        |seq: u64| s.part::<String>(now, &format!("SELECT cold_check FROM events WHERE seq = {seq}"));
    assert_eq!(cold_check(21), "ok", "the allow bundle allows the mapped AAAA");
    assert_eq!(cold_check(22), "missed", "the A answer reaches the cold key");
}

/// A name that is both a CNAME chain name and an HTTPS/SVCB target is replayed at both stages, with
/// each stage's record type, as the edge checks it: a rule for one type alone is found by
/// attribution and trial results at the stage it blocked, a rule that matches at both stages is
/// stored once, and the cold check goes as far as the logged stage, not the value's first one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_checked_at_two_stages_are_replayed_at_both() {
    use base64::Engine as _;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::{CNAME, NULL};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    manual_feed(&s.c, "f-stage", json!({"category": "security"})).await;
    let rules: String = [("https", "HTTPS"), ("svcb", "SVCB")]
        .iter()
        .map(|(n, t)| {
            format!(
                "||svc.{n}.example^$dnstype={t}\n||chain.{n}.example^$dnstype=CNAME\n||any.{n}.example^\n\
                 ||rw.{n}.example^\n||rw.{n}.example^$dnstype=CNAME,dnsrewrite=NXDOMAIN;;\n\
                 ||tie.{n}.example^\n||tie.{n}.example^$dnstype=CNAME,dnsrewrite=NXDOMAIN;;\n\
                 ||tie.{n}.example^$dnstype={t},important\n"
            )
        })
        .chain(["||3.4^\n".to_string()])
        .collect();
    save(&s.c, "f-stage", &rules).await;
    put_entity(
        &s.c,
        "bundles",
        "b-stage",
        json!({"id": "b-stage", "name": "b-stage", "feeds": [{"feed": "f-stage"}]}),
    )
    .await;
    let stage_head = build(&s.c, "b-stage").await.expect("b-stage head");
    manual_feed(&s.c, "f-cold", json!({"category": "security"})).await;
    save(&s.c, "f-cold", "0.0.0.0 198.51.100.7\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-cold",
        json!({"id": "b-cold", "name": "b-cold", "feeds": [{"feed": "f-cold", "tier": "cold"}]}),
    )
    .await;
    let cold_head = build(&s.c, "b-cold").await.expect("cold head");
    let mut config = String::new();
    for (id, block, trial) in [
        ("p-stage", json!(["b-stage"]), json!([])),
        ("p-trial", json!([]), json!(["b-stage"])),
        ("p-cold", json!(["b-stage", "b-cold"]), json!([])),
    ] {
        put_entity(
            &s.c,
            "profiles",
            id,
            json!({"id": id, "name": id, "block": block, "trial_bundles": trial}),
        )
        .await;
        config = publish(&s, id).await;
    }
    let versions = json!({"config": short(&config), "bundles": {
        "b-stage": short(&stage_head), "b-cold": short(&cold_head)}});
    // After the trial started: a record from before it is never checked.
    time.advance(std::time::Duration::from_secs(1));
    let now = time.now();

    // The answer `qname CNAME chain`, `chain <qtype> 1 target ipv4hint=198.51.100.7`.
    let wire = |qname: &str, qtype: RecordType, chain: &str, target: &str| {
        let name = |n: &str| Name::from_ascii(format!("{n}.")).unwrap();
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.add_query(Query::query(name(qname), qtype));
        msg.add_answer(Record::from_rdata(
            name(qname),
            60,
            RData::CNAME(CNAME(name(chain))),
        ));
        let params = [("ipv4hint".to_string(), "198.51.100.7".to_string())];
        let raw = picket_wire::svcb::rewrite_rdata(1, &format!("{target}."), &params).unwrap();
        msg.add_answer(Record::from_rdata(
            name(chain),
            60,
            RData::Unknown {
                code: qtype,
                rdata: NULL::with(raw),
            },
        ));
        base64::engine::general_purpose::STANDARD.encode(msg.to_vec().unwrap())
    };

    let mut lines = Vec::new();
    for (base, label, qtype) in [(0, "https", RecordType::HTTPS), (100, "svcb", RecordType::SVCB)] {
        let mut add = |seq: u64, profile: &str, reason: Value, chain: &str, target: &str| {
            let qname = format!("q{seq}.{label}.example");
            let decision = if reason.is_null() { "allow" } else { "block" };
            let mut r = rec(
                &s,
                base + seq,
                now,
                &qname,
                decision,
                reason,
                (profile, &versions),
            );
            r["qtype"] = json!(qtype.to_string());
            r["response"] = json!(wire(&qname, qtype, chain, target));
            if profile == "p-cold" {
                r["cold_unchecked"] = json!(["b-cold"]);
            }
            lines.push(r);
        };
        let step5 = |stage: &str, value: &str, kind: &str| {
            json!({"step": 5, "bundle": "b-stage", "key": value, "kind": kind, "stage": stage,
                   "value": value})
        };
        let [svc, chain, any] = ["svc", "chain", "any"].map(|n| format!("{n}.{label}.example"));
        // Attribution: 1. a rule for the query's type blocks the target, after the same name passed
        // in the chain; 2. a CNAME rule blocks the chain name; 3. a rule for any type blocks at the
        // chain, though it matches the target too.
        add(1, "p-stage", step5("svcb", &svc, "rich"), &svc, &svc);
        add(2, "p-stage", step5("cname", &chain, "rich"), &chain, &chain);
        add(3, "p-stage", step5("cname", &any, "exact"), &any, &any);
        // 5. Logged at the stage where the rule can't match: not explained by the target's match.
        add(5, "p-stage", step5("cname", &svc, "rich"), &svc, &svc);
        // 6. A chain name that reads as an address is still a name.
        let mut numeric = step5("cname", "1.2.3.4", "subs");
        numeric["key"] = json!("3.4");
        add(6, "p-stage", numeric.clone(), "1.2.3.4", "1.2.3.4");
        // Trial results of the same answers, allowed.
        add(11, "p-trial", Value::Null, &svc, &svc);
        add(12, "p-trial", Value::Null, &chain, &chain);
        add(13, "p-trial", Value::Null, &any, &any);
        // 15. Two names under one rule, each its own match.
        add(
            15,
            "p-trial",
            Value::Null,
            &format!("one.{any}"),
            &format!("two.{any}"),
        );
        // 16. A rewrite of the chain name is ignored there, so the plain rule blocks at the target.
        let rw = format!("rw.{label}.example");
        add(16, "p-trial", Value::Null, &rw, &rw);
        // 17. There a stronger rule blocks at the target, and the plain rule decides at neither
        // stage: it is shown at the one that blocks.
        let tie = format!("tie.{label}.example");
        add(17, "p-trial", Value::Null, &tie, &tie);
        // Cold check: `b-cold` holds the address between the two stages. 21. a block at the target
        // came after it; 22. a block at the chain name, before it, and 23. at a numeric one.
        add(21, "p-cold", step5("svcb", &svc, "rich"), &svc, &svc);
        add(22, "p-cold", step5("cname", &chain, "rich"), &chain, &chain);
        add(23, "p-cold", numeric, "1.2.3.4", "1.2.3.4");
    }
    s.post(lines).await;
    s.drain().await;

    // (text, role, stage, value) of each stored match.
    type Match = (String, String, String, String);
    let shown = |m: &Value| -> Vec<Match> {
        let field = |x: &Value, k: &str| x[k].as_str().unwrap().to_string();
        m.as_array()
            .unwrap()
            .iter()
            .map(|x| {
                (
                    field(x, "text"),
                    field(x, "role"),
                    field(x, "stage"),
                    field(x, "value"),
                )
            })
            .collect()
    };
    for (base, label, qtype) in [(0, "https", "HTTPS"), (100, "svcb", "SVCB")] {
        let [svc, chain, any] = ["svc", "chain", "any"].map(|n| format!("{n}.{label}.example"));
        let cases = [
            (1, "svcb", &svc, format!("||{svc}^$dnstype={qtype}")),
            (2, "cname", &chain, format!("||{chain}^$dnstype=CNAME")),
            (3, "cname", &any, format!("||{any}^")),
        ];
        for (seq, stage, value, text) in &cases {
            let (status, m) = attribution(&s, now, base + seq);
            assert_eq!(status, "complete", "{qtype} {seq}: {m}");
            assert_eq!(m["self_check"], "ok", "{qtype} {seq}: {m}");
            assert_eq!(m["decisive"], json!([5, "b-stage"]), "{qtype} {seq}: {m}");
            let of_rule: Vec<Match> = shown(&m["matches"])
                .into_iter()
                .filter(|x| x.0 == *text)
                .collect();
            let want: Match = (text.clone(), "decisive".into(), (*stage).into(), (*value).clone());
            assert_eq!(
                of_rule,
                [want],
                "{qtype} {seq}: one match, at the deciding stage: {m}"
            );
        }
        let (_, m) = attribution(&s, now, base + 5);
        assert_eq!(m["self_check"], "mismatch", "{qtype}: {m}");
        let (_, m) = attribution(&s, now, base + 6);
        assert_eq!(m["self_check"], "ok", "{qtype}: {m}");

        let rw = format!("rw.{label}.example");
        let rw_case = (6, "svcb", &rw, format!("||{rw}^"));
        let tie = format!("tie.{label}.example");
        let tie_case = (7, "svcb", &tie, format!("||{tie}^"));
        for (seq, stage, value, text) in cases.iter().chain([&rw_case, &tie_case]) {
            let seq = base + 10 + seq;
            let row = |col: &str| {
                s.part::<String>(now, &format!("SELECT {col} FROM would_blocks WHERE seq = {seq}"))
            };
            assert_eq!(row("stage"), *stage, "{qtype} {seq}");
            assert_eq!(row("key"), **value, "{qtype} {seq}");
            let m: Value = serde_json::from_str(&row("matches_json")).unwrap();
            let of_rule: Vec<Match> = shown(&m).into_iter().filter(|x| x.0 == *text).collect();
            let want: Match = (
                text.clone(),
                "would_block".into(),
                (*stage).into(),
                (*value).clone(),
            );
            assert_eq!(of_rule, [want], "{qtype} {seq}: {m}");
        }
        let m: String = s.part(
            now,
            &format!("SELECT matches_json FROM would_blocks WHERE seq = {}", base + 15),
        );
        let values: Vec<(String, String)> = shown(&serde_json::from_str(&m).unwrap())
            .into_iter()
            .map(|(_, _, stage, value)| (stage, value))
            .collect();
        assert_eq!(
            values,
            [
                ("cname".to_string(), format!("one.{any}")),
                ("svcb".to_string(), format!("two.{any}"))
            ],
            "{qtype}: one match for each name"
        );

        let cold = |seq: u64| {
            s.part::<String>(
                now,
                &format!("SELECT cold_check FROM events WHERE seq = {}", base + seq),
            )
        };
        assert_eq!(
            cold(21),
            "missed",
            "{qtype}: the address was checked before the target"
        );
        for seq in [22, 23] {
            assert_eq!(
                cold(seq),
                "ok",
                "{qtype} {seq}: nothing after the chain name was checked"
            );
        }
    }
    assert_eq!(
        s.metric_total("trial_would_block", "\"bundle\":\"b-stage\"")
            .await,
        12.0,
        "one for each record"
    );
}

/// An HTTPS/SVCB hint and a target name can read the same (`1.2.3.4`) and match the same rule, so
/// the logged value, key and match kind can't tell which one decided: the stage does. Attribution
/// and the cold check follow the one the edge logged, past a hint an address rule allowed, and a
/// hint given as an IPv4-mapped address is still the logged IPv4 address (#1671).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hint_and_a_target_with_the_same_text_are_told_apart() {
    use hickory_proto::rr::RecordType;

    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    // `b-text` matches the name and the address, `b-addr` and `a-addr` the address alone; `b-cold`
    // holds the hint between the two.
    for (feed, def, text) in [
        ("f-text", json!({"category": "security"}), "||3.4^\n"),
        (
            "f-addr",
            json!({"category": "security", "format": "plain"}),
            "1.2.3.0/24\n",
        ),
        (
            "f-cold",
            json!({"category": "security"}),
            "0.0.0.0 198.51.100.7\n",
        ),
    ] {
        manual_feed(&s.c, feed, def).await;
        save(&s.c, feed, text).await;
    }
    let mut heads = serde_json::Map::new();
    for (id, purpose, member) in [
        ("b-text", "block", json!({"feed": "f-text"})),
        ("b-addr", "block", json!({"feed": "f-addr"})),
        ("a-addr", "allow", json!({"feed": "f-addr"})),
        ("b-cold", "block", json!({"feed": "f-cold", "tier": "cold"})),
    ] {
        let def = json!({"id": id, "name": id, "purpose": purpose, "feeds": [member]});
        put_entity(&s.c, "bundles", id, def).await;
        let head = build(&s.c, id).await.expect("head");
        heads.insert(id.into(), json!(short(&head)));
    }
    let mut config = String::new();
    for (id, allow, block) in [
        ("p-text", json!([]), json!(["b-text", "b-cold"])),
        ("p-allow", json!(["a-addr"]), json!(["b-text", "b-cold"])),
        ("p-addr", json!([]), json!(["b-addr", "b-cold"])),
    ] {
        let def = json!({"id": id, "name": id, "allow": allow, "block": block});
        put_entity(&s.c, "profiles", id, def).await;
        config = publish(&s, id).await;
    }
    let versions = json!({"config": short(&config), "bundles": heads});
    let now = time.now();

    let mut lines = Vec::new();
    for (base, qtype) in [(0, RecordType::HTTPS), (100, RecordType::SVCB)] {
        // One record, target `1.2.3.4`, decided at `stage`; its answer as the wire with `hints`, or
        // (without them) as the preview.
        let mut add =
            |seq: u64, profile: &str, bundle: &str, stage: &str, key: &str, hints: Option<(&str, &str)>| {
                let qname = format!("q{}.example", base + seq);
                let reason = json!({"step": 5, "bundle": bundle, "key": key,
                                "kind": if bundle == "b-addr" { "ip" } else { "subs" },
                                "stage": stage, "value": "1.2.3.4"});
                let mut r = rec(&s, base + seq, now, &qname, "block", reason, (profile, &versions));
                r["qtype"] = json!(qtype.to_string());
                r["cold_unchecked"] = json!(["b-cold"]);
                if let Some((param, value)) = hints {
                    let params = [(param.to_string(), value.to_string())];
                    r["response"] = service_response(&qname, qtype, "1.2.3.4.", &params);
                } else {
                    r["answers"] = json!(["1.2.3.4", "198.51.100.7"]);
                    r["targets"] = json!(["1.2.3.4"]);
                }
                lines.push(r);
            };
        let v4 = Some(("ipv4hint", "1.2.3.4,198.51.100.7"));
        let mapped = Some(("ipv6hint", "::ffff:1.2.3.4,::ffff:198.51.100.7"));
        // The hint decided: nothing after it was checked.
        add(1, "p-text", "b-text", "svcb_hint", "1.2.3.4", v4);
        add(2, "p-text", "b-text", "svcb_hint", "1.2.3.4", mapped);
        add(3, "p-addr", "b-addr", "svcb_hint", "1.2.3.4", v4);
        // The target decided, after the allowed hint and the one `b-cold` holds.
        add(11, "p-allow", "b-text", "svcb", "3.4", v4);
        add(12, "p-allow", "b-text", "svcb", "3.4", mapped);
        add(13, "p-allow", "b-text", "svcb", "3.4", None);
        // No address rule explains a block at the target.
        add(21, "p-addr", "b-addr", "svcb", "1.2.3.4", v4);
    }
    s.post(lines).await;
    s.drain().await;

    for (base, qtype) in [(0, "HTTPS"), (100, "SVCB")] {
        for (seq, bundle, stage, cold) in [
            (1, "b-text", "svcb_hint", "ok"),
            (2, "b-text", "svcb_hint", "ok"),
            (3, "b-addr", "svcb_hint", "ok"),
            (11, "b-text", "svcb", "missed"),
            (12, "b-text", "svcb", "missed"),
            (13, "b-text", "svcb", "missed"),
        ] {
            let what = format!("{qtype} {seq}");
            let (_, m) = attribution(&s, now, base + seq);
            assert_eq!(m["self_check"], "ok", "{what}: {m}");
            assert_eq!(m["decisive"], json!([5, bundle]), "{what}: {m}");
            let decisive: Vec<&Value> = m["matches"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|x| x["role"] == "decisive")
                .collect();
            assert_eq!(decisive.len(), 1, "{what}: {m}");
            assert_eq!(decisive[0]["stage"], stage, "{what}: {m}");
            let got: String = s.part(
                now,
                &format!("SELECT cold_check FROM events WHERE seq = {}", base + seq),
            );
            assert_eq!(got, cold, "{what}");
        }
        let (_, m) = attribution(&s, now, base + 21);
        assert_eq!(m["self_check"], "mismatch", "{qtype}: {m}");
    }
}

/// N19 (core.md §6 step 4; README §2 Bounded): a value with more candidate rules than replay
/// reads ([`picket_core::logs::replay::MAX_CANDIDATES`]) is replayed partially: its attribution
/// is `incomplete` and skips the self-check, so no `attribution_mismatch` only a person could
/// clear.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn capped_replays_are_incomplete_and_skip_the_self_check() {
    let s = Setup::new(None).await;
    let n = picket_core::logs::replay::MAX_CANDIDATES + 1;
    let mut text = String::from("||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n");
    // At the name and the names above it: a feed may have 1,000 rules at one.
    let mut name = "capped.example".to_string();
    for i in 0..n {
        if i > 0 && i % 1_000 == 0 {
            name = format!("n.{name}");
        }
        text.push_str(&format!(
            "||{name}^$client=10.{}.{}.{}\n",
            i / 65536,
            (i / 256) % 256,
            i % 256
        ));
    }
    save(&s.c, "f-sec", &text).await;
    let head = build(&s.c, "b1").await.expect("b1 head");
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let mut r = s.q(
        "b-p",
        1,
        now,
        &name,
        "block",
        json!({"step": 3, "bundle": "b1", "key": "capped.example", "kind": "rich", "stage": "query"}),
    );
    r["versions"] = json!({"config": short(&s.config), "bundles": {"b1": short(&head)}});
    s.post(vec![r]).await;
    s.drain().await;
    let (status, m) = attribution(&s, now, 1);
    assert_eq!(status, "incomplete", "{m}");
    assert_eq!(m["self_check"], "skipped", "{m}");
    let mismatch: i64 = s
        .scalar_core("SELECT count(*) FROM alerts WHERE kind = 'attribution_mismatch'")
        .await;
    assert_eq!(mismatch, 0);
}

/// N12 (core.md §6: patterns "compiled lazily, LRU-cached …, 32 MB cap"): the compiled regexes a
/// replay uses are charged to the one budget, and clearing the caches gives the charge back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compiled_patterns_share_one_budget_given_back_on_clear() {
    let s = Setup::new(None).await;
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n/^ad[0-9]+\\.example$/\n",
    )
    .await;
    let head = build(&s.c, "b1").await.expect("b1 head");
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let mut r = s.q(
        "b-1",
        1,
        now,
        "ad1.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "/^ad[0-9]+\\.example$/", "kind": "pattern", "stage": "query"}),
    );
    r["versions"] = json!({"config": short(&s.config), "bundles": {"b1": short(&head)}});
    s.post(vec![r]).await;
    s.drain().await;
    let (status, m) = attribution(&s, now, 1);
    assert_eq!(status, "complete", "{m}");
    assert_eq!(m["self_check"], "ok", "{m}");
    let budget = &s.c.state.analysis.caches.budget;
    assert!(budget.used() > 0 && budget.used() <= budget.max());
    assert_eq!(
        budget.len(),
        1,
        "one regex, shared by the feed run's patterns and the matcher"
    );
    assert_eq!(
        budget.builds(),
        1,
        "the candidate matcher compiled no copy of its own"
    );
    s.c.state.analysis.caches.clear();
    assert_eq!(budget.used(), 0, "clear gives the compiled bytes back");
}

/// build-and-test.md §5 "Attribution": an edge kept on one head past retention keeps complete
/// attribution (core.md §6 step 1; storage.md §4: a version an edge reports active stays, with
/// the feed runs and closed entries it needs), on real history: the rule the head was built from
/// is gone from the feed's newer runs. Once the edge runs a newer head and retention collects
/// the old one, a record on it is `unavailable` and raises `attribution_unavailable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_an_edge_keeps_running_past_retention_attributes_completely() {
    use picket_core::retention::RetentionHook;
    let s = Setup::new(None).await;
    let old = s.b1.clone();
    // The edge reports the head active.
    let (mut ws, _) = s.edge.session(common::edge::hello("b-r")).await;
    let mut hb = common::edge::heartbeat("b-r", Timestamp::now(), 1000, 1);
    hb["versions"] = json!({"config": short(&s.config), "bundles": {"b1": short(&old)}});
    common::edge::send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let want = short(&old);
    let sr = &s;
    wait("the edge's reported versions", || {
        let want = want.clone();
        async move {
            sr.scalar_core::<Option<String>>("SELECT versions_json FROM edge_status")
                .await
                .is_some_and(|v| v.contains(&want))
        }
    })
    .await;
    // The feeds move on: `||ads.example^` leaves f-sec (and f-priv), so b1 gets newer heads.
    save(
        &s.c,
        "f-sec",
        "||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n||new.example^\n",
    )
    .await;
    save(&s.c, "f-priv", "|tracker.example^\n").await;
    let newer = build(&s.c, "b1").await.expect("newer head");
    assert_ne!(newer, old);
    // Everything is old enough to go, unless in use.
    let backdate = || async {
        s.c.state
            .db
            .write(|db| {
                db.execute_batch(
                    "UPDATE feed_runs SET downloaded_at = '2020-01-01T00:00:00.000000Z',
                        confirmed_at = '2020-01-01T00:00:00.000000Z', updated_at = '2020-01-01T00:00:00.000000Z';
                     UPDATE bundle_versions SET published_at = '2020-01-01T00:00:00.000000Z',
                        last_used_at = '2020-01-01T00:00:00.000000Z'
                        WHERE head_id NOT IN (SELECT head_id FROM bundle_builds WHERE head_id IS NOT NULL);",
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    };
    let sweep = || async {
        let b = picket_core::compiler::retention::BundleRetention::of(&s.c.state);
        while b
            .step(&picket_core::retention::RetentionCx::of(&s.c.state))
            .await
            .unwrap()
            == picket_core::scheduler::Step::More
        {}
        let f = picket_core::feeds::retention::FeedRetention::of(&s.c.state);
        while f
            .step(&picket_core::retention::RetentionCx::of(&s.c.state))
            .await
            .unwrap()
            == picket_core::scheduler::Step::More
        {}
    };
    backdate().await;
    sweep().await;
    let kept: i64 = s
        .scalar_core(&format!(
            "SELECT count(*) FROM bundle_versions WHERE bundle_id = 'b1' AND head_id = '{old}'"
        ))
        .await;
    assert_eq!(kept, 1, "a head the edge runs stays past the window");
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let mut r = s.block("b-r", 1, now, "www.ads.example", "ads.example");
    r["versions"] = json!({"config": short(&s.config), "bundles": {"b1": short(&old)}});
    s.post(vec![r]).await;
    s.drain().await;
    let (status, m) = attribution(&s, now, 1);
    assert_eq!(status, "complete", "{m}");
    assert_eq!(m["self_check"], "ok", "{m}");
    let decisive: Vec<&Value> = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["role"] == "decisive")
        .collect();
    assert_eq!(decisive.len(), 1, "{m}");
    assert_eq!(decisive[0]["feed"], "f-sec", "{m}");
    assert_eq!(decisive[0]["text"], "||ads.example^", "{m}");
    // The edge moves to the newer head and forgets the old one: its status as a later heartbeat
    // leaves it, written once the session is over (heartbeats are stored at the hub's interval);
    // retention collects the old one.
    drop(ws);
    wait("the session's end", || {
        let gone = s.c.state.edges.hub.session(&s.edge.id).is_none();
        async move { gone }
    })
    .await;
    // The config core serves names the newer head (rendered after the build).
    wait("a config naming the newer head", || {
        let ok =
            s.c.state
                .edges
                .publisher
                .current(&s.edge.id)
                .is_some_and(|p| p.manifest.bundles.get("b1").is_some_and(|h| *h == newer));
        async move { ok }
    })
    .await;
    let now_v = json!({"config": short(&s.config), "bundles": {"b1": short(&newer)}}).to_string();
    s.c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE edge_status SET versions_json = ?1, previous_versions_json = NULL",
                [now_v],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    backdate().await;
    sweep().await;
    let kept: i64 = s
        .scalar_core(&format!(
            "SELECT count(*) FROM bundle_versions WHERE bundle_id = 'b1' AND head_id = '{old}'"
        ))
        .await;
    assert_eq!(kept, 0, "out of use past the window: collected");
    s.c.state.analysis.caches.clear();
    let mut r = s.block("b-r", 2, now, "x.ads.example", "ads.example");
    r["versions"] = json!({"config": short(&s.config), "bundles": {"b1": short(&old)}});
    s.post(vec![r]).await;
    s.drain().await;
    let (status, m) = attribution(&s, now, 2);
    assert_eq!(status, "unavailable", "{m}");
    let key = format!("attribution_unavailable:{}:b1:{}", s.edge.id, short(&old));
    assert!(s.alert(&key).await.is_some(), "attribution_unavailable raised");
}

/// A cold feed's block that loses its only exclusion goes from the hot part to the cold one. With the
/// cold shards at the new version and the hot ones at the old, the edge blocks the name from the
/// cold part: a cold read passes, and a hot block is a mismatch. The key the edge logs is judged at
/// its own version: a hot parent stays hot beside the child it makes redundant, which replay reads
/// at the cold shard's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_that_lost_its_exclusion_is_read_from_the_cold_part() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-lx", json!({"category": "security"})).await;
    let blocks = "||p.example^\n||anchor.example^\n||k.parent.example^\n";
    save(&s.c, "f-lx", &format!("{blocks}@@||x.p.example^\n")).await;
    // A hot block of a parent makes the cold one of its child redundant.
    manual_feed(&s.c, "f-lh", json!({"category": "security"})).await;
    save(&s.c, "f-lh", "||parent.example^\n").await;
    let feeds = json!([{"feed": "f-lh"}, {"feed": "f-lx", "tier": "cold"}]);
    put_entity(
        &s.c,
        "bundles",
        "b-lx",
        json!({"id": "b-lx", "name": "b-lx", "feeds": feeds}),
    )
    .await;
    let first = build(&s.c, "b-lx").await.expect("first head");
    put_entity(
        &s.c,
        "profiles",
        "plx",
        json!({"id": "plx", "name": "plx", "block": ["b-lx"]}),
    )
    .await;
    save(&s.c, "f-lx", blocks).await;
    let second = build(&s.c, "b-lx").await.expect("second head");
    let config = publish(&s, "plx").await;
    let (_, _, h1) = common::bundles::load(&s.c, &first);
    let (_, _, h2) = common::bundles::load(&s.c, &second);
    let at = |dir: &[picket_bundle::shard_dir::ShardEntry], head: &str| -> Value {
        dir.iter()
            .map(|e| (e.shard.to_string(), json!(short(head))))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    let versions = json!({"config": short(&config), "bundles": {"b-lx": {
        "head": short(&second), "shards": at(&h1.shard_dir, &first),
        "cold_shards": at(&h2.cold_shard_dir, &second), "ip_shards": {}, "segments": {}}}});
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let hot = json!({"step": 3, "bundle": "b-lx", "key": "p.example", "kind": "subs", "stage": "query"});
    let mut cold = hot.clone();
    cold["cold"] = json!(true);
    let parent =
        json!({"step": 3, "bundle": "b-lx", "key": "parent.example", "kind": "subs", "stage": "query"});
    let line = |seq, name: &str, reason| rec(&s, seq, now, name, "block", reason, ("plx", &versions));
    s.post(vec![
        line(1, "x.p.example", cold),
        line(2, "x.p.example", hot),
        line(3, "k.parent.example", parent),
    ])
    .await;
    s.drain().await;
    for (seq, want) in [
        (1, ("ok", None)),
        (2, ("mismatch", Some("cold"))),
        (3, ("ok", None)),
    ] {
        let (status, m) = attribution(&s, now, seq);
        assert_eq!(status, "complete", "record {seq}: {m}");
        let got = (m["self_check"].as_str().unwrap(), m["self_check_reason"].as_str());
        assert_eq!(got, want, "record {seq}: {m}");
    }
}

/// A rebuild of a member's damaged store ends what its older runs held, though their `feed_runs`
/// rows and the version stay: a record on that version is `unavailable`, not replayed from what the
/// feed holds now, also when replay had read the version before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_whose_members_store_was_rebuilt_is_unavailable() {
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![s.block("b-h", 1, now, "www.ads.example", "ads.example")])
        .await;
    s.drain().await;
    let (status, m) = attribution(&s, now, 1);
    assert_eq!(status, "complete", "{m}");

    let reg = s.c.state.entries.registry().clone();
    let view = picket_core::feeds::testkit::view(&s.c.state, "f-sec").unwrap();
    common::feeds::damage_file(view.segs[0].path());
    let dir = view.dir;
    drop(view);
    reg.mark_damaged(dir, "a test");
    wait("the rebuild", || async { !reg.is_damaged(dir) }).await;

    s.post(vec![s.block("b-h", 2, now, "x.ads.example", "ads.example")])
        .await;
    s.drain().await;
    let (status, m) = attribution(&s, now, 2);
    assert_eq!(status, "unavailable", "{m}");
    let why = m["unavailable"][0]["reason"].as_str().unwrap_or_default();
    assert!(why.contains("feed f-sec can no longer be read at run"), "{m}");
}

/// A block keeps its explanation when a damaged store lost the text of one of its rules, and is not
/// called complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_line_leaves_the_attribution_incomplete() {
    use picket_core::store::record::Sect;
    use picket_core::store::segment::Segment;
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let view = picket_core::feeds::testkit::view(&s.c.state, "f-sec").unwrap();
    let fs = s.c.state.entries.registry().fs().clone();
    let path = view.segs[0].path();
    let good = std::fs::read(path).unwrap();
    let copy = s.c.dir.path().join("copy.seg");
    // The index of ids, which only the read of a line uses: every rule is still found by its key.
    let bad = (0..good.len()).map(|at| {
        let mut bytes = good.clone();
        bytes[at] ^= 0xff;
        bytes
    });
    let only_ids = |bytes: &Vec<u8>| {
        std::fs::write(&copy, bytes).unwrap();
        let Ok(seg) = Segment::open(&fs, &copy, None) else {
            return false;
        };
        let keys = [Sect::Plain, Sect::Other].into_iter().all(|sect| {
            let mut rules = seg.cursor(sect);
            loop {
                match rules.advance() {
                    Ok(true) => {}
                    end => break end.is_ok(),
                }
            }
        });
        keys && seg.filter().is_ok() && seg.by_id(seg.meta().min_id).is_err()
    };
    let bad = bad
        .into_iter()
        .find(only_ids)
        .expect("a byte of the index of ids");
    std::fs::write(path, bad).unwrap();
    drop(view);

    let now = time.now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![s.block("b-l", 1, now, "www.ads.example", "ads.example")])
        .await;
    s.drain().await;
    let (status, m) = attribution(&s, now, 1);
    assert_eq!(status, "incomplete", "{m}");
    let of = |feed: &str| {
        let all = m["matches"].as_array().unwrap();
        let found = all.iter().find(|x| x["feed"] == feed).unwrap();
        (found["text"].clone(), found["role"].clone())
    };
    assert_eq!(of("f-sec"), (json!(""), json!("decisive")), "{m}");
    assert_eq!(of("f-priv").0, "||ads.example^", "{m}");
}

/// #187: the self-check compares replay with what the edge could evaluate, and more than the
/// step and bundle. `b-cold` holds `cold`-tier keys (`ok.ads.example`, subsumed under
/// `ads.example`; `coldhit.example`) and a key merged from a plain block and a rich rule
/// (`mixed.example`, hot); records list it in `cold_unchecked`.
///
/// - The issue's scenario: an exception pass in `b1` ahead of `b-cold`, whose cold rules would
///   block the name, passes (it was a mismatch).
/// - An edge without `b-cold`'s cold part loaded blocks with the next bundle: passes; one that
///   skipped `b-cold`'s hot merged key is a mismatch.
/// - A step-5 cold read in the listed bundle passes (the logged bundle keeps its cold part for
///   the deciding value), and so does a hot merged key there; the same read logged without
///   `cold` is a mismatch.
/// - The responsible rule: a parent the compile kept for a subsumed child passes, a key replay
///   doesn't find decisive is a mismatch, and so is another decision.
/// - A listed bundle without a cold member is `unverified`; every result is counted. A listed
///   bundle after the decisive one never hides a mismatch: the ladder stopped before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_self_check_compares_what_the_edge_could_evaluate() {
    let s = Setup::new(None).await;
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n@@||ok.ads.example^\n||sub.ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n",
    )
    .await;
    // Another feed's block of the name would stand.
    save(&s.c, "f-priv", "|tracker.example^\n").await;
    let b1 = build(&s.c, "b1").await.expect("b1 head");
    manual_feed(&s.c, "f-cold", json!({"category": "security"})).await;
    save(
        &s.c,
        "f-cold",
        "||ads.example^\n||ok.ads.example^\n||coldhit.example^\n||mixed.example^\n||mixed.example^$dnstype=AAAA\n",
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "b-cold",
        json!({"id": "b-cold", "name": "b-cold", "feeds": [{"feed": "f-cold", "tier": "cold"}]}),
    )
    .await;
    let cold_head = build(&s.c, "b-cold").await.expect("cold head");
    manual_feed(&s.c, "f-two", json!({"category": "security"})).await;
    save(&s.c, "f-two", "||ads.example^\n||mixed.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b2",
        json!({"id": "b2", "name": "b2", "feeds": [{"feed": "f-two"}]}),
    )
    .await;
    let b2 = build(&s.c, "b2").await.expect("b2 head");
    for (id, block) in [
        ("pe", json!(["b1", "b-cold"])),
        ("pn", json!(["b-cold", "b2"])),
        ("p5", json!(["b-cold"])),
        ("pl", json!(["b1", "b2"])),
    ] {
        put_entity(
            &s.c,
            "profiles",
            id,
            json!({"id": id, "name": id, "block": block}),
        )
        .await;
    }
    publish(&s, "pe").await;
    publish(&s, "pn").await;
    publish(&s, "p5").await;
    let config = publish(&s, "pl").await;
    let versions = json!({"config": short(&config), "bundles": {
        "b1": short(&b1), "b-cold": short(&cold_head), "b2": short(&b2)}});
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let listed = |mut r: Value, bundles: &[&str]| {
        r["cold_unchecked"] = json!(bundles);
        r
    };
    let reason = |step: u8, bundle: &str, key: &str, kind: &str| json!({"step": step, "bundle": bundle, "key": key, "kind": kind, "stage": "query"});
    let step5 = |key: &str, cold: bool| {
        let mut r = json!({"step": 5, "bundle": "b-cold", "key": key, "kind": "exact",
                           "stage": "cname", "value": key});
        if cold {
            r["cold"] = json!(true);
        }
        r
    };
    let cname = |mut r: Value, target: &str| {
        r["cname"] = json!([target]);
        r["answers"] = json!(["192.0.2.5"]);
        r
    };
    let pv = |p| (p, &versions);
    let lines = vec![
        // 1: the issue's scenario.
        listed(
            rec(
                &s,
                1,
                now,
                "www.ok.ads.example",
                "allow",
                reason(3, "b1", "ok.ads.example", "subs"),
                pv("pe"),
            ),
            &["b-cold"],
        ),
        // 2: b-cold's cold part not loaded: b2 blocked.
        listed(
            rec(
                &s,
                2,
                now,
                "www.ads.example",
                "block",
                reason(3, "b2", "ads.example", "subs"),
                pv("pn"),
            ),
            &["b-cold"],
        ),
        // 3: b-cold's merged key is hot: the edge had it.
        listed(
            rec(
                &s,
                3,
                now,
                "mixed.example",
                "block",
                reason(3, "b2", "mixed.example", "exact"),
                pv("pn"),
            ),
            &["b-cold"],
        ),
        // 4: a step-5 cold read in the listed bundle (the query name's cold check failed).
        listed(
            cname(
                rec(
                    &s,
                    4,
                    now,
                    "www.cdn.example",
                    "block",
                    step5("coldhit.example", true),
                    pv("p5"),
                ),
                "coldhit.example",
            ),
            &["b-cold"],
        ),
        // 5: a step-5 block by the hot merged key there.
        listed(
            cname(
                rec(
                    &s,
                    5,
                    now,
                    "www.cdn2.example",
                    "block",
                    step5("mixed.example", false),
                    pv("p5"),
                ),
                "mixed.example",
            ),
            &["b-cold"],
        ),
        // 6: the cold read of 4, logged as hot.
        listed(
            cname(
                rec(
                    &s,
                    6,
                    now,
                    "www.cdn3.example",
                    "block",
                    step5("coldhit.example", false),
                    pv("p5"),
                ),
                "coldhit.example",
            ),
            &["b-cold"],
        ),
        // 7: the compile subsumed `sub.ads.example` under `ads.example`: the edge logs the parent.
        rec(
            &s,
            7,
            now,
            "x.sub.ads.example",
            "block",
            reason(3, "b1", "ads.example", "subs"),
            pv("pe"),
        ),
        // 8: a key replay doesn't find decisive.
        rec(
            &s,
            8,
            now,
            "www.ads.example",
            "block",
            reason(3, "b1", "www.ads.example", "exact"),
            pv("pe"),
        ),
        // 9: another decision.
        rec(
            &s,
            9,
            now,
            "ads.example",
            "rewrite",
            reason(3, "b1", "ads.example", "exact"),
            pv("pe"),
        ),
        // 10: b1 has no cold member, yet is listed.
        listed(
            rec(
                &s,
                10,
                now,
                "www.ads.example",
                "block",
                reason(3, "b1", "ads.example", "subs"),
                pv("pe"),
            ),
            &["b1"],
        ),
        // 11: the wrong key of 8, with b2 (no cold member) listed after the decisive b1.
        listed(
            rec(
                &s,
                11,
                now,
                "www.ads.example",
                "block",
                reason(3, "b1", "www.ads.example", "exact"),
                pv("pl"),
            ),
            &["b2"],
        ),
    ];
    s.post(lines).await;
    s.drain().await;
    let check = |seq: u64| {
        let (status, m) = attribution(&s, now, seq);
        let why = m["self_check_reason"].as_str().map(str::to_string);
        (
            status,
            m["self_check"].as_str().unwrap_or_default().to_string(),
            why,
            m,
        )
    };
    for (seq, want, why) in [
        (1, "ok", None),
        (2, "ok", None),
        (3, "mismatch", Some("ladder")),
        (4, "ok", None),
        (5, "ok", None),
        (6, "mismatch", Some("ladder")),
        (7, "ok", None),
        (8, "mismatch", Some("key")),
        (9, "mismatch", Some("decision")),
        (10, "unverified", Some("cold_listing")),
        (11, "mismatch", Some("key")),
    ] {
        let (status, got, got_why, m) = check(seq);
        assert_eq!(status, "complete", "record {seq}: {m}");
        assert_eq!(
            (got.as_str(), got_why.as_deref()),
            (want, why),
            "record {seq}: {m}"
        );
    }
    // The issue's scenario: the exception decides, b-cold's cold rule still shows.
    let (_, _, _, m) = check(1);
    assert_eq!(m["decisive"], json!([3, "b1"]), "{m}");
    assert!(
        m["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["bundle"] == "b-cold" && x["role"] == "also_matched"),
        "{m}"
    );
    // The edge view never changes the cold check: record 2's cold lookup was a missed block.
    let cold2: String = s.part(now, "SELECT cold_check FROM events WHERE seq = 2");
    assert_eq!(cold2, "missed");
    for (result, reason, n) in [
        ("ok", "", 5.0),
        ("mismatch", "ladder", 2.0),
        ("mismatch", "key", 2.0),
        ("mismatch", "decision", 1.0),
        ("unverified", "cold_listing", 1.0),
    ] {
        let label = format!("\"reason\":\"{reason}\",\"result\":\"{result}\"");
        assert_eq!(
            s.metric_total("attribution_self_checks", &label).await,
            n,
            "{result} {reason}"
        );
    }
    let mismatch: i64 = s
        .scalar_core("SELECT count(*) FROM alerts WHERE kind = 'attribution_mismatch'")
        .await;
    assert!(mismatch >= 1, "mismatches raise attribution_mismatch");
}

/// #187: mid-activation a key's hot shard and cold shard can come from different heads. `b-mv`'s
/// first head has its member `hot`, the second `cold` (the key is demoted). With the hot shards
/// still on the first head and the cold shards on the second, the edge's hot part has the key:
/// a hot block passes and a cold read is a mismatch (judging by the second head's tiers and cold
/// part alone said the opposite). With the hot shards on the second head and its cold shards
/// moving (`[first, second]`), the key is cold: a cold read passes and a hot block is a mismatch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_moved_mid_activation_is_judged_at_its_hot_shards_head() {
    use common::bundles::load;
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-mv", json!({"category": "security"})).await;
    save(&s.c, "f-mv", "||moved.example^\n").await;
    let def = |tier: &str| json!({"id": "b-mv", "name": "b-mv", "feeds": [{"feed": "f-mv", "tier": tier}]});
    put_entity(&s.c, "bundles", "b-mv", def("hot")).await;
    let first = build(&s.c, "b-mv").await.expect("first head");
    put_entity(
        &s.c,
        "profiles",
        "pm",
        json!({"id": "pm", "name": "pm", "block": ["b-mv"]}),
    )
    .await;
    put_entity(&s.c, "bundles", "b-mv", def("cold")).await;
    let second = build(&s.c, "b-mv").await.expect("second head");
    let config = publish(&s, "pm").await;
    let (_, _, h1) = load(&s.c, &first);
    let (_, _, h2) = load(&s.c, &second);
    assert!(h1.cold_shard_dir.is_empty() && !h2.cold_shard_dir.is_empty());
    let shards = |h: &picket_bundle::Head, v: Value| -> Value {
        h.shard_dir
            .iter()
            .map(|e| (e.shard.to_string(), v.clone()))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    let cold_shards = |v: Value| -> Value {
        h2.cold_shard_dir
            .iter()
            .map(|e| (e.shard.to_string(), v.clone()))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    let (s1, s2) = (json!(short(&first)), json!(short(&second)));
    let versions = |hot: Value, cold: Value| {
        json!({"config": short(&config), "bundles": {"b-mv": {
            "head": short(&second), "shards": hot, "cold_shards": cold, "ip_shards": {}, "segments": {}}}})
    };
    // The hot shards on the first head, the cold shards on the second.
    let demoting = versions(shards(&h1, s1.clone()), cold_shards(s2.clone()));
    // The hot shards on the second head, its cold shards moving.
    let moving = versions(shards(&h2, s2.clone()), cold_shards(json!([s1, s2])));
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let reason = |cold: bool| {
        let mut r =
            json!({"step": 3, "bundle": "b-mv", "key": "moved.example", "kind": "exact", "stage": "query"});
        if cold {
            r["cold"] = json!(true);
        }
        r
    };
    let lines = vec![
        rec(
            &s,
            1,
            now,
            "moved.example",
            "block",
            reason(false),
            ("pm", &demoting),
        ),
        rec(
            &s,
            2,
            now,
            "moved.example",
            "block",
            reason(true),
            ("pm", &demoting),
        ),
        rec(
            &s,
            3,
            now,
            "moved.example",
            "block",
            reason(true),
            ("pm", &moving),
        ),
        rec(
            &s,
            4,
            now,
            "moved.example",
            "block",
            reason(false),
            ("pm", &moving),
        ),
    ];
    s.post(lines).await;
    s.drain().await;
    for (seq, want, why) in [
        (1, "ok", None),
        (2, "mismatch", Some("cold")),
        (3, "ok", None),
        (4, "mismatch", Some("cold")),
    ] {
        let (status, m) = attribution(&s, now, seq);
        assert_eq!(status, "complete", "record {seq}: {m}");
        let got = (m["self_check"].as_str(), m["self_check_reason"].as_str());
        assert_eq!(got, (Some(want), why), "record {seq}: {m}");
    }
}

/// Union mode (#153 §3.5, §6.8): while an allow bundle's parts swap, the version it ran before
/// still allows, and the record names it under `previous`. `b-un`'s first head allows
/// `old.example`, its second only `new.example`; the edge, asked about `old.example` between the
/// two, allows by the retained first head. Replay asks the retained version after the bundle's
/// own parts (cached apart from them: one record, one bundle, one value), so the allow is
/// attributed and passes the self-check. Without `previous`, the same record is a mismatch: the
/// parts alone don't allow, and `b-ub` blocks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_union_modes_allow_is_replayed_from_the_retained_version() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-un", json!({"category": "security"})).await;
    save(&s.c, "f-un", "||old.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-un",
        json!({"id": "b-un", "name": "b-un", "purpose": "allow", "feeds": [{"feed": "f-un"}]}),
    )
    .await;
    let first = build(&s.c, "b-un").await.expect("first head");
    save(&s.c, "f-un", "||new.example^\n").await;
    let second = build(&s.c, "b-un").await.expect("second head");
    manual_feed(&s.c, "f-ub", json!({"category": "security"})).await;
    save(&s.c, "f-ub", "||old.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-ub",
        json!({"id": "b-ub", "name": "b-ub", "feeds": [{"feed": "f-ub"}]}),
    )
    .await;
    let block = build(&s.c, "b-ub").await.expect("block head");
    put_entity(
        &s.c,
        "profiles",
        "pun",
        json!({"id": "pun", "name": "pun", "allow": ["b-un"], "block": ["b-ub"]}),
    )
    .await;
    let config = publish(&s, "pun").await;
    let (_, _, h2) = common::bundles::load(&s.c, &second);
    let shards: Value = h2
        .shard_dir
        .iter()
        .map(|e| (e.shard.to_string(), json!(short(&second))))
        .collect::<serde_json::Map<_, _>>()
        .into();
    let versions = |previous: Option<Value>| {
        let mut b =
            json!({"head": short(&second), "shards": shards.clone(), "ip_shards": {}, "segments": {}});
        if let Some(p) = previous {
            b["previous"] = p;
        }
        json!({"config": short(&config), "bundles": {"b-un": b, "b-ub": short(&block)}})
    };
    let union = versions(Some(json!(short(&first))));
    let bare = versions(None);
    let (outcome, mut reason) =
        edge_decides(&s.c, &first, "old.example", None, 1).expect("the first head decides");
    assert_eq!(outcome, picket_rules::matcher::Outcome::Allow);
    reason["step"] = json!(2);
    reason["bundle"] = json!("b-un");
    reason["stage"] = json!("query");
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let lines = vec![
        rec(
            &s,
            1,
            now,
            "old.example",
            "allow",
            reason.clone(),
            ("pun", &union),
        ),
        rec(&s, 2, now, "old.example", "allow", reason, ("pun", &bare)),
    ];
    s.post(lines).await;
    s.drain().await;
    let (status, m) = attribution(&s, now, 1);
    assert_eq!(status, "complete", "{m}");
    assert_eq!(
        (m["self_check"].as_str(), m["self_check_reason"].as_str()),
        (Some("ok"), None),
        "{m}"
    );
    assert_eq!(m["decisive"], json!([2, "b-un"]), "{m}");
    let (_, m) = attribution(&s, now, 2);
    assert_eq!(m["self_check"].as_str(), Some("mismatch"), "{m}");
}

/// While a list moves, its version in memory can still have an exception at the name that the new version on the
/// SSD blocks. The exception is no reason to expect the block in memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exception_of_the_version_before_does_not_make_a_cold_block_hot() {
    use common::bundles::load;
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    manual_feed(&s.c, "f-ex", json!({"category": "security"})).await;
    save(&s.c, "f-ex", "||moved.example^\n@@||sub.moved.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-ex",
        json!({"id": "b-ex", "name": "b-ex", "feeds": [{"feed": "f-ex", "tier": "cold"}]}),
    )
    .await;
    let first = build(&s.c, "b-ex").await.expect("first head");
    put_entity(
        &s.c,
        "profiles",
        "pe",
        json!({"id": "pe", "name": "pe", "block": ["b-ex"]}),
    )
    .await;
    save(&s.c, "f-ex", "|sub.moved.example^\n").await;
    let second = build(&s.c, "b-ex").await.expect("second head");
    let config = publish(&s, "pe").await;
    let (_, _, h1) = load(&s.c, &first);
    let (_, _, h2) = load(&s.c, &second);
    let (s1, s2) = (short(&first), short(&second));
    let hot: serde_json::Map<_, _> = h1
        .shard_dir
        .iter()
        .map(|e| (e.shard.to_string(), json!(s1)))
        .collect();
    let cold: serde_json::Map<_, _> = h1
        .cold_shard_dir
        .iter()
        .chain(&h2.cold_shard_dir)
        .map(|e| (e.shard.to_string(), json!([s1, s2])))
        .collect();
    assert!(!hot.is_empty() && !cold.is_empty());
    let versions = json!({"config": short(&config), "bundles": {"b-ex": {
        "head": s2, "shards": hot, "cold_shards": cold, "ip_shards": {}, "segments": {}}}});
    let now = time.now() - jiff::SignedDuration::from_secs(30);
    let reason = json!({"step": 3, "bundle": "b-ex", "key": "sub.moved.example", "kind": "exact",
        "stage": "query", "cold": true});
    s.post(vec![rec(
        &s,
        1,
        now,
        "sub.moved.example",
        "block",
        reason,
        ("pe", &versions),
    )])
    .await;
    s.drain().await;
    let (status, m) = attribution(&s, now, 1);
    assert_eq!(status, "complete", "{m}");
    assert_eq!(m["decisive"], json!([3, "b-ex"]), "{m}");
    assert_eq!(
        (&m["self_check"], &m["self_check_reason"]),
        (&json!("ok"), &Value::Null),
        "{m}"
    );
}

/// While a block bundle's parts swap over several publications, the version it ran before still blocks, and
/// the record says so (`previous_blocks`). `b-kv`'s first head blocks `old.example`, its second only
/// `new.example`: the edge's block between the two is replayed with the kept head and passes the
/// self-check. Without the flag the kept head isn't asked. A name both
/// heads block passes whichever of them the edge asked, and a block of the kept head is credited above a
/// mapping both have.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_versions_block_is_replayed_from_it() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    manual_feed(&s.c, "f-kv", json!({"category": "security"})).await;
    save(
        &s.c,
        "f-kv",
        "||old.example^\n||a.both.example^\n||map.example^\n",
    )
    .await;
    // A mapping in both versions, beside a block that goes.
    manual_feed(&s.c, "f-kh", json!({"category": "security"})).await;
    save(&s.c, "f-kh", "192.0.2.1 map.example\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-kv",
        json!({"id": "b-kv", "name": "b-kv", "feeds": [{"feed": "f-kv"}, {"feed": "f-kh"}]}),
    )
    .await;
    let first = build(&s.c, "b-kv").await.expect("first head");
    save(&s.c, "f-kv", "||new.example^\n||both.example^\n").await;
    let second = build(&s.c, "b-kv").await.expect("second head");
    put_entity(
        &s.c,
        "profiles",
        "pkv",
        json!({"id": "pkv", "name": "pkv", "block": ["b-kv"]}),
    )
    .await;
    let config = publish(&s, "pkv").await;
    let (_, _, h2) = common::bundles::load(&s.c, &second);
    let shards: serde_json::Map<String, Value> = h2
        .shard_dir
        .iter()
        .map(|e| (e.shard.to_string(), json!(short(&second))))
        .collect();
    let versions = |blocks: bool| {
        let mut b = json!({"head": short(&second), "shards": shards, "ip_shards": {}, "segments": {},
            "previous": short(&first)});
        if blocks {
            b["previous_blocks"] = json!(true);
        }
        json!({"config": short(&config), "bundles": {"b-kv": b}})
    };
    let reason = |head: &str, name: &str| {
        let (outcome, mut reason) = edge_decides(&s.c, head, name, None, 16).expect("the head decides");
        assert_eq!(outcome, picket_rules::matcher::Outcome::Block);
        reason["step"] = json!(3);
        reason["bundle"] = json!("b-kv");
        reason["stage"] = json!("query");
        reason
    };
    let (kept, old_edge) = (versions(true), versions(false));
    let now = time.now() - jiff::SignedDuration::from_secs(30);
    let lines = [
        ("old.example", &first, &kept),
        ("old.example", &first, &old_edge),
        ("a.both.example", &first, &kept),
        ("a.both.example", &second, &kept),
        ("map.example", &first, &kept),
    ];
    // Every query for a TXT record: a mapping answers it with a block too.
    let records = (1..).zip(lines).map(|(seq, (name, head, versions))| {
        let mut r = rec(&s, seq, now, name, "block", reason(head, name), ("pkv", versions));
        r["qtype"] = json!("TXT");
        r
    });
    let records: Vec<_> = records.collect();
    s.post(records).await;
    s.drain().await;
    for (seq, want, rule) in [
        (1, "ok", Some("||old.example^")),
        (2, "mismatch", None),
        (3, "ok", Some("||a.both.example^")),
        (4, "ok", Some("||both.example^")),
        (5, "ok", Some("||map.example^")),
    ] {
        let (status, m) = attribution(&s, now, seq);
        assert_eq!(status, "complete", "record {seq}: {m}");
        assert_eq!(m["self_check"], want, "record {seq}: {m}");
        let matches = m["matches"].as_array().unwrap();
        let decided = matches.iter().find(|x| x["role"] == "decisive");
        assert_eq!(
            decided.map(|x| x["text"].as_str().unwrap()),
            rule,
            "record {seq}: {m}"
        );
    }
}

/// The version that a block list keeps can have keys on a drive that the edge couldn't read. A name that only
/// this version blocks was then let through by mistake, and the cold check says so. An edge that asks the
/// version before for exceptions only (`previous` without `previous_blocks`) missed nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_check_covers_the_kept_version() {
    use common::bundles::load;
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    manual_feed(&s.c, "f-kc", json!({"category": "security"})).await;
    put_entity(
        &s.c,
        "bundles",
        "b-kc",
        json!({"id": "b-kc", "name": "b-kc", "feeds": [{"feed": "f-kc", "tier": "cold"}]}),
    )
    .await;
    let mut heads = Vec::new();
    for rules in ["||old.example^\n", "||new.example^\n"] {
        save(&s.c, "f-kc", rules).await;
        let id = build(&s.c, "b-kc").await.expect("a cold head");
        heads.push(load(&s.c, &id).0);
    }
    put_entity(
        &s.c,
        "profiles",
        "pkc",
        json!({"id": "pkc", "name": "pkc", "block": ["b-kc"]}),
    )
    .await;
    let config = publish(&s, "pkc").await;
    let kept = json!(heads[1].keeping(std::sync::Arc::new(heads[0].clone())).versions());
    assert_eq!(kept["previous_blocks"], true, "{kept}");
    let mut not_asked = kept.clone();
    not_asked.as_object_mut().unwrap().remove("previous_blocks");
    let now = time.now() - jiff::SignedDuration::from_secs(30);
    let mut records = Vec::new();
    for (seq, name, versions) in [
        (1, "old.example", &kept),
        (2, "old.example", &not_asked),
        (3, "new.example", &kept),
        (4, "other.example", &kept),
    ] {
        let versions = json!({"config": short(&config), "bundles": {"b-kc": versions}});
        let mut r = rec(&s, seq, now, name, "allow", Value::Null, ("pkc", &versions));
        r["cold_unchecked"] = json!(["b-kc"]);
        records.push(r);
    }
    s.post(records).await;
    s.drain().await;
    for (seq, want) in [(1, "missed"), (2, "ok"), (3, "missed"), (4, "ok")] {
        let got: String = s.part(now, &format!("SELECT cold_check FROM events WHERE seq = {seq}"));
        assert_eq!(got, want, "record {seq}");
    }
}

/// The transitional runtime (#153 §3.9, §6.8): in a degraded transition each profile allows by
/// the running config's list followed by the target's new bundles, and the record says so under
/// `versions.transitional`. The published config's profile allows with nothing; the record's
/// transitional list names `b-ta`, which allows `t.example`, so the edge's allow is replayed with
/// it and passes the self-check. Without `transitional`, the same record is a mismatch: `b-tb`
/// blocks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transitional_allow_list_is_replayed_from_the_records_versions() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-ta", json!({"category": "security"})).await;
    save(&s.c, "f-ta", "||t.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-ta",
        json!({"id": "b-ta", "name": "b-ta", "purpose": "allow", "feeds": [{"feed": "f-ta"}]}),
    )
    .await;
    let allow = build(&s.c, "b-ta").await.expect("allow head");
    manual_feed(&s.c, "f-tb", json!({"category": "security"})).await;
    save(&s.c, "f-tb", "||t.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-tb",
        json!({"id": "b-tb", "name": "b-tb", "feeds": [{"feed": "f-tb"}]}),
    )
    .await;
    let block = build(&s.c, "b-tb").await.expect("block head");
    put_entity(
        &s.c,
        "profiles",
        "pta",
        json!({"id": "pta", "name": "pta", "block": ["b-tb"]}),
    )
    .await;
    let config = publish(&s, "pta").await;
    let bundles = json!({"b-ta": short(&allow), "b-tb": short(&block)});
    let transitional =
        json!({"config": short(&config), "bundles": bundles, "transitional": {"pta": ["b-ta"]}});
    let bare = json!({"config": short(&config), "bundles": bundles});
    let (outcome, mut reason) = edge_decides(&s.c, &allow, "t.example", None, 1).expect("b-ta decides");
    assert_eq!(outcome, picket_rules::matcher::Outcome::Allow);
    reason["step"] = json!(2);
    reason["bundle"] = json!("b-ta");
    reason["stage"] = json!("query");
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let lines = vec![
        rec(
            &s,
            1,
            now,
            "t.example",
            "allow",
            reason.clone(),
            ("pta", &transitional),
        ),
        rec(&s, 2, now, "t.example", "allow", reason, ("pta", &bare)),
    ];
    s.post(lines).await;
    s.drain().await;
    let (status, m) = attribution(&s, now, 1);
    assert_eq!(status, "complete", "{m}");
    assert_eq!(
        (m["self_check"].as_str(), m["self_check_reason"].as_str()),
        (Some("ok"), None),
        "{m}"
    );
    assert_eq!(m["decisive"], json!([2, "b-ta"]), "{m}");
    let (_, m) = attribution(&s, now, 2);
    assert_eq!(m["self_check"].as_str(), Some("mismatch"), "{m}");
}

/// The edge's own decision for a query in a published head: picket-bundle's matcher (the
/// edge's), cold stage included, with its reason as the edge logs it (`key`, `kind`, `cold`).
/// `ip` asks about an answer address instead of the name.
fn edge_decides(
    c: &common::Core,
    head: &str,
    name: &str,
    ip: Option<&str>,
    qtype: u16,
) -> Option<(picket_rules::matcher::Outcome, Value)> {
    use common::bundles::load;
    let (b, pages, _) = load(c, head);
    let ctx = picket_rules::modifiers::QueryCtx {
        qtype,
        client_ip: Some("192.0.2.10".parse().unwrap()),
        client_names: &[],
        client_tags: &[],
    };
    let (d, labels): (_, Vec<&[u8]>) = match ip {
        Some(ip) => {
            let addr: std::net::IpAddr = ip.parse().unwrap();
            let d = b.lookup_ip(addr, &ctx);
            let d = if d.cold == picket_bundle::ColdCheck::Needed {
                d.with_cold(b.lookup_ip_cold(addr, &pages))
            } else {
                d
            };
            (d, ip.split('.').map(str::as_bytes).collect())
        }
        None => {
            let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
            (b.lookup_labels_full(&labels, &ctx, &pages), labels)
        }
    };
    let r = d.reason?;
    let mut reason = json!({"key": r.key_text(&b, &labels), "kind": r.kind});
    if r.cold {
        reason["cold"] = json!(true);
    }
    Some((d.outcome, reason))
}

/// #187 (differential): the self-check agrees with the edge's own matcher. Each query goes
/// through the published heads with picket-bundle's matcher, its reason (decision, key text,
/// kind, cold) is logged as the edge logs it, and replay's self-check is `ok`: a wildcard
/// pattern, a regex, `$dnsrewrite`, a hosts mapping answered with addresses and one blocked,
/// a step-2 allow, and at step 5 an address and an address range. Where two rules of the bundle
/// match, both sides name the same one, whichever is listed first: two patterns, a pattern and a
/// name (in the hot or the cold part), and a pattern and an address range.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_self_check_agrees_with_the_edges_matcher() {
    use picket_rules::matcher::Outcome;
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-diff", json!({"category": "security"})).await;
    save(
        &s.c,
        "f-diff",
        "||ad*.example^\n/^track[0-9]+\\.example$/\n||rw.example^$dnsrewrite=NOERROR;A;192.0.2.9\n||192.0.2.77^\n\
         ||tie1.*.example.com^\n||tie1.*.deep.example.com^\n\
         ||tie2.*.deep.example.com^\n||tie2.*.example.com^\n\
         ||host1.*.example.com^\n||host2.*.example.com^\n||host3.*.example.com^\n||198.51.*.21^\n\
         ||198.51.*.22^$important\n||198.51.*.23^$dnstype=A\n",
    )
    .await;
    // Names listed before the patterns, after them, and in the cold part.
    for (feed, names) in [
        ("f-before", "host1.deep.example.com\n198.51.101.0/24\n"),
        ("f-after", "host2.deep.example.com\n"),
        ("f-cold", "host3.deep.example.com\n"),
    ] {
        manual_feed(&s.c, feed, json!({"category": "security", "format": "plain"})).await;
        save(&s.c, feed, names).await;
    }
    manual_feed(
        &s.c,
        "f-hosts",
        json!({"category": "security", "format": "hosts"}),
    )
    .await;
    save(&s.c, "f-hosts", "192.0.2.44 hm.example\n").await;
    manual_feed(
        &s.c,
        "f-plain",
        json!({"category": "security", "format": "plain"}),
    )
    .await;
    save(&s.c, "f-plain", "198.51.100.0/24\n").await;
    manual_feed(&s.c, "f-allow", json!({"category": "security"})).await;
    save(&s.c, "f-allow", "||allowed.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-diff",
        json!({"id": "b-diff", "name": "b-diff",
               "feeds": [{"feed": "f-before"}, {"feed": "f-diff"}, {"feed": "f-hosts"}, {"feed": "f-plain"},
                         {"feed": "f-after"}, {"feed": "f-cold", "tier": "cold"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "b-allow",
        json!({"id": "b-allow", "name": "b-allow", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    let diff = build(&s.c, "b-diff").await.expect("b-diff head");
    let allow = build(&s.c, "b-allow").await.expect("b-allow head");
    put_entity(
        &s.c,
        "profiles",
        "pd",
        json!({"id": "pd", "name": "pd", "allow": ["b-allow"], "block": ["b-diff"]}),
    )
    .await;
    let config = publish(&s, "pd").await;
    let null_ip =
        s.c.state
            .edges
            .publisher
            .current(&s.edge.id)
            .and_then(|p| p.config.profiles.get("pd").map(|p| p.block_response.kind))
            == Some(picket_api::edge_config::BlockResponseType::NullIp);
    let versions = json!({"config": short(&config), "bundles": {
        "b-diff": short(&diff), "b-allow": short(&allow)}});
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    // (qname, qtype, answer address, the bundle and head that decide, what it must be)
    type Case<'a> = (&'a str, u16, Option<&'a str>, &'a str, &'a str, &'a str);
    let cases: Vec<Case<'_>> = vec![
        ("ads7.example", 1, None, "b-diff", &diff, "pattern"),
        ("track12.example", 1, None, "b-diff", &diff, "regex"),
        ("rw.example", 1, None, "b-diff", &diff, "dnsrewrite"),
        ("hm.example", 1, None, "b-diff", &diff, "hosts, A"),
        ("hm.example", 28, None, "b-diff", &diff, "hosts, AAAA"),
        ("allowed.example", 1, None, "b-allow", &allow, "allow bundle"),
        ("cdn.example", 1, Some("192.0.2.77"), "b-diff", &diff, "address"),
        (
            "cdn.example",
            1,
            Some("198.51.100.20"),
            "b-diff",
            &diff,
            "address range",
        ),
        (
            "tie1.a.deep.example.com",
            1,
            None,
            "b-diff",
            &diff,
            "two patterns",
        ),
        (
            "tie2.a.deep.example.com",
            1,
            None,
            "b-diff",
            &diff,
            "two patterns, the other way",
        ),
        (
            "host1.deep.example.com",
            1,
            None,
            "b-diff",
            &diff,
            "a name, then a pattern",
        ),
        (
            "host2.deep.example.com",
            1,
            None,
            "b-diff",
            &diff,
            "a pattern, then a name",
        ),
        (
            "host3.deep.example.com",
            1,
            None,
            "b-diff",
            &diff,
            "a pattern and a cold name",
        ),
        (
            "cdn.example",
            1,
            Some("198.51.101.21"),
            "b-diff",
            &diff,
            "a range, then a pattern",
        ),
        (
            "cdn.example",
            1,
            Some("198.51.100.21"),
            "b-diff",
            &diff,
            "a pattern, then a range",
        ),
        (
            "cdn.example",
            1,
            Some("198.51.100.22"),
            "b-diff",
            &diff,
            "a range and an important pattern",
        ),
        (
            "cdn.example",
            1,
            Some("198.51.100.23"),
            "b-diff",
            &diff,
            "a range and a pattern with a condition",
        ),
    ];
    let mut lines = Vec::new();
    for (i, (qname, qtype, ip, bundle, head, what)) in cases.iter().enumerate() {
        let (outcome, mut reason) = edge_decides(&s.c, head, qname, *ip, *qtype)
            .unwrap_or_else(|| panic!("{what}: the edge's matcher decides"));
        let (step, decision) = match (&outcome, ip) {
            (Outcome::Allow, _) => (2, "allow"),
            (_, Some(_)) => (5, "block"),
            (Outcome::Block, None) => (3, "block"),
            (Outcome::Rewrite(_), None) => (3, "rewrite"),
            (Outcome::HostMapping(ips), None) => (
                3,
                if picket_rules::matcher::host_mapping_rewrites(*qtype, ips, null_ip) {
                    "rewrite"
                } else {
                    "block"
                },
            ),
            (o, _) => panic!("{what}: {o:?}"),
        };
        reason["step"] = json!(step);
        reason["bundle"] = json!(bundle);
        reason["stage"] = json!(if ip.is_some() { "answer_ip" } else { "query" });
        let seq = u64::try_from(i).unwrap() + 1;
        let mut r = rec(&s, seq, now, qname, decision, reason, ("pd", &versions));
        if *qtype == 28 {
            r["qtype"] = json!("AAAA");
        }
        if let Some(ip) = ip {
            r["reason"]["value"] = json!(ip);
            r["answers"] = json!([ip]);
        }
        lines.push(r);
    }
    s.post(lines.clone()).await;
    s.drain().await;
    for (i, (_, _, _, _, _, what)) in cases.iter().enumerate() {
        let seq = u64::try_from(i).unwrap() + 1;
        let (status, m) = attribution(&s, now, seq);
        let logged = &lines[i];
        assert_eq!(status, "complete", "{what}: {logged} → {m}");
        assert_eq!(
            (m["self_check"].as_str(), m["self_check_reason"].as_str()),
            (Some("ok"), None),
            "{what}: {logged} → {m}"
        );
    }
}

/// #238: replay's candidate cache never shares entries between a name and an IP address with the
/// same text (e.g. query name `1.2.3.4` and answer IP `1.2.3.4`) in either order:
/// 1. Name first, then address (within one response-phase block and one trial check): the answer
///    IP still hits its IP range rule (`1.2.3.0/24`).
/// 2. Address first, then name (split-head `versions` where the IP shard carries `1.2.3.4` while
///    the domain shard does not): the later name query does not inherit the IP shard's rule and
///    still attributes to the downstream domain bundle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_candidate_cache_separates_same_text_name_and_address() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;

    // Bundle with an IP range covering 1.2.3.4 (used both as an enforcing bundle and trial bundle).
    manual_feed(&s.c, "f-cidr", json!({"category": "security", "format": "plain"})).await;
    save(&s.c, "f-cidr", "1.2.3.0/24\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-cidr",
        json!({"id": "b-cidr", "name": "b-cidr", "feeds": [{"feed": "f-cidr"}]}),
    )
    .await;
    let b_cidr = build(&s.c, "b-cidr").await.expect("b-cidr head");

    // Split-head bundle: head v1 has no rule for 1.2.3.4; head v2 adds IP literal `1.2.3.4`.
    manual_feed(&s.c, "f-split", json!({"category": "security"})).await;
    save(&s.c, "f-split", "||placeholder.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-split",
        json!({"id": "b-split", "name": "b-split", "feeds": [{"feed": "f-split"}]}),
    )
    .await;
    let split_v1 = build(&s.c, "b-split").await.expect("b-split v1 head");
    save(&s.c, "f-split", "||placeholder.example^\n||1.2.3.4^\n").await;
    let split_v2 = build(&s.c, "b-split").await.expect("b-split v2 head");

    // Downstream bundle that blocks the name `1.2.3.4` via parent suffix `3.4`.
    manual_feed(&s.c, "f-name", json!({"category": "security"})).await;
    save(&s.c, "f-name", "||3.4^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-name",
        json!({"id": "b-name", "name": "b-name", "feeds": [{"feed": "f-name"}]}),
    )
    .await;
    let b_name = build(&s.c, "b-name").await.expect("b-name head");

    put_entity(
        &s.c,
        "profiles",
        "p-cidr",
        json!({"id": "p-cidr", "name": "p-cidr", "block": ["b-cidr"]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-trial-cidr",
        json!({"id": "p-trial-cidr", "name": "p-trial-cidr", "trial_bundles": ["b-cidr"]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-split",
        json!({"id": "p-split", "name": "p-split", "block": ["b-split", "b-name"]}),
    )
    .await;
    publish(&s, "p-cidr").await;
    publish(&s, "p-trial-cidr").await;
    let config = publish(&s, "p-split").await;

    let now = time.now();
    let cidr_versions = json!({"config": short(&config), "bundles": {"b-cidr": short(&b_cidr)}});
    let split_versions = json!({
        "config": short(&config),
        "bundles": {
            "b-split": {
                "head": short(&split_v1),
                "shards": {},
                "ip_shards": {"v4/1": short(&split_v2)},
                "segments": {}
            },
            "b-name": short(&b_name)
        }
    });

    // 1. Name first, then address (within one record): query name is `1.2.3.4`, answer IP is
    //    `1.2.3.4`, blocked by IP range `1.2.3.0/24` at step 5.
    let mut name_then_ip = rec(
        &s,
        1,
        now,
        "1.2.3.4",
        "block",
        json!({"step": 5, "bundle": "b-cidr", "key": "1.2.3.4", "kind": "ip",
               "stage": "answer_ip", "value": "1.2.3.4"}),
        ("p-cidr", &cidr_versions),
    );
    name_then_ip["answers"] = json!(["1.2.3.4"]);

    // 2. Trial check with the same shape: allowed record whose query name and answer IP are both
    //    `1.2.3.4`, checked against trial bundle `b-cidr` (`1.2.3.0/24`).
    let mut trial_rec = rec(
        &s,
        2,
        now,
        "1.2.3.4",
        "allow",
        Value::Null,
        ("p-trial-cidr", &cidr_versions),
    );
    trial_rec["answers"] = json!(["1.2.3.4"]);

    // 3 & 4. Address first, then name (across records sharing the same versions and cache):
    //    Record 3 looks up IP `1.2.3.4` in `b-split` (hits `1.2.3.4` from `ip_shards["v4/1"]`
    //    at v2). Record 4 then looks up query name `1.2.3.4` in `b-split` (domain shard is at v1,
    //    no match) and must fall through to `b-name`.
    let mut ip_first = rec(
        &s,
        3,
        now,
        "other.example",
        "block",
        json!({"step": 5, "bundle": "b-split", "key": "1.2.3.4", "kind": "ip",
               "stage": "answer_ip", "value": "1.2.3.4"}),
        ("p-split", &split_versions),
    );
    ip_first["answers"] = json!(["1.2.3.4"]);
    let name_second = rec(
        &s,
        4,
        now,
        "1.2.3.4",
        "block",
        json!({"step": 3, "bundle": "b-name", "key": "3.4", "kind": "subs", "stage": "query"}),
        ("p-split", &split_versions),
    );

    s.post(vec![name_then_ip, trial_rec, ip_first, name_second]).await;
    assert_eq!(s.drain().await, 4);

    // Order 1 (attribution): IP range rule matched at answer_ip and passed self-check.
    let (status, m) = attribution(&s, now, 1);
    assert_eq!(status, "complete", "{m}");
    assert_eq!(m["self_check"], "ok", "{m}");
    assert_eq!(m["decisive"], json!([5, "b-cidr"]), "{m}");
    assert!(
        m["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["role"] == "decisive" && x["stage"] == "answer_ip" && x["text"] == "1.2.3.0/24"),
        "{m}"
    );

    // Order 1 (trial): would-block recorded for answer_ip `1.2.3.0/24`.
    let wb_count: i64 = s.part(now, "SELECT count(*) FROM would_blocks WHERE seq = 2");
    assert_eq!(
        wb_count, 1,
        "trial check must record would-block for answer IP 1.2.3.4"
    );
    let wb_bundle: String = s.part(now, "SELECT bundle_id FROM would_blocks WHERE seq = 2");
    let wb_stage: String = s.part(now, "SELECT stage FROM would_blocks WHERE seq = 2");
    let wb_key: String = s.part(now, "SELECT key FROM would_blocks WHERE seq = 2");
    assert_eq!(
        (wb_bundle.as_str(), wb_stage.as_str(), wb_key.as_str()),
        ("b-cidr", "answer_ip", "1.2.3.0/24")
    );

    // Order 2 (attribution): IP-first succeeded on b-split, and name-second attributed to b-name.
    let (status3, m3) = attribution(&s, now, 3);
    assert_eq!(status3, "complete", "{m3}");
    assert_eq!(m3["self_check"], "ok", "{m3}");
    assert_eq!(m3["decisive"], json!([5, "b-split"]), "{m3}");

    let (status4, m4) = attribution(&s, now, 4);
    assert_eq!(status4, "complete", "{m4}");
    assert_eq!(m4["self_check"], "ok", "{m4}");
    assert_eq!(m4["decisive"], json!([3, "b-name"]), "{m4}");
}

/// An ignored address takes the rule that a list writes as a pattern, and edges let it through: replay leaves that
/// rule out, for a block and for a trial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ignored_address_pattern_decides_nothing() {
    let lists = common::bundles::Lists::start().await;
    let s = Setup::start(None, lists.options()).await;
    let (ignored, blocked) = ("2001:db8::9", "2001:db8::a");
    lists
        .set(&s.c, "listed", &format!("||{ignored}^\n||{blocked}^\n"))
        .await;
    save(&s.c, "manual-ignore", &format!("{ignored}\n")).await;
    for id in ["b-listed", "t-listed"] {
        let bundle = json!({"id": id, "name": id, "feeds": [{"feed": "listed"}]});
        put_entity(&s.c, "bundles", id, bundle).await;
    }
    let head = build(&s.c, "b-listed").await.expect("the block bundle's head");
    build(&s.c, "t-listed").await.expect("the trial's head");
    let profile =
        json!({"id": "p-listed", "name": "p", "block": ["b-listed"], "trial_bundles": ["t-listed"]});
    put_entity(&s.c, "profiles", "p-listed", profile).await;
    let config = publish(&s, "p-listed").await;
    let versions = json!({"config": short(&config), "bundles": {"b-listed": short(&head)}});
    let now = s.c.state.clock.now();
    let answered = |seq: u64, decision: &str, reason: Value, answers: Value| {
        let pv = ("p-listed", &versions);
        let mut r = rec(&s, seq, now, "site.example", decision, reason, pv);
        r["qtype"] = json!("AAAA");
        r["answers"] = answers;
        r
    };
    let by = format!("||{blocked}^");
    let reason = json!({"step": 5, "bundle": "b-listed", "key": by, "kind": "pattern", "stage": "answer_ip", "value": blocked});
    s.post(vec![
        answered(1, "allow", Value::Null, json!([ignored])),
        answered(2, "block", reason, json!([ignored, blocked])),
    ])
    .await;
    assert_eq!(s.drain().await, 2);

    let count = "SELECT count(*) FROM would_blocks WHERE seq = 1";
    assert_eq!(
        s.part::<i64>(now, count),
        0,
        "the trial would have let it through too"
    );
    let (status, m) = attribution(&s, now, 2);
    assert_eq!(
        (status.as_str(), &m["self_check"]),
        ("complete", &json!("ok")),
        "{m}"
    );
    let decisive: Vec<&Value> = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["role"] == "decisive")
        .map(|x| &x["text"])
        .collect();
    assert_eq!(decisive, [&json!(by)], "{m}");
}
