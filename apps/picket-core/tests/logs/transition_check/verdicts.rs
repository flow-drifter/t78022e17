//! How a replayed query is judged: each client's profile, MAC-based admission, rewrite contents
//! against the answer's wire, response-stage rewrites, verdict sets and their live lookups, and
//! bundles without a head.

use super::*;

/// 12. When a client's profile assignment changes between `O` and `T`, each endpoint replays the
/// query under the profile `O` or `T` actually selects for that client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_profile_change_replays_each_endpoint_under_its_own_profile() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    save(&s.c, "f-allow", "||ok.ads.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    build(&s.c, "allow-b").await.unwrap();
    put_entity(
        &s.c,
        "profiles",
        "p-strict",
        json!({"id": "p-strict", "name": "p-strict", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-open",
        json!({"id": "p-open", "name": "p-open", "allow": ["allow-b"]}),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({"id": "tablet", "name": "tablet", "source_ips": ["192.0.2.10/32"], "profile": "p-strict"}),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    // Move client `tablet` from `p-strict` to `p-open` in T.
    put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({"id": "tablet", "name": "tablet", "source_ips": ["192.0.2.10/32"], "profile": "p-open"}),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "cccccccccccccccc";
    let mut r_ok_allow = s.q("boot-1", 11, t0, "ads.example", "allow", Value::Null);
    r_ok_allow["profile"] = json!("p-open");
    r_ok_allow["selected"] = json!("client_range");
    r_ok_allow["attempt_id"] = json!(aid);

    let mut r_ok_block = s.q(
        "boot-1",
        12,
        t0,
        "ads.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"}),
    );
    r_ok_block["profile"] = json!("p-strict");
    r_ok_block["selected"] = json!("client_range");
    r_ok_block["attempt_id"] = json!(aid);

    let mut r_false_block = s.q(
        "boot-1",
        13,
        t0,
        "ok.ads.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"}),
    );
    r_false_block["profile"] = json!("p-strict");
    r_false_block["selected"] = json!("client_range");
    r_false_block["attempt_id"] = json!(aid);

    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        r_ok_allow,
        r_ok_block,
        r_false_block,
        ev("boot-1", 14, t0, "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 14})),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 3, "{w}");
    assert_eq!(w["determined_count"], 3, "{w}");
    assert_eq!(w["false_blocks"], 1, "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");
    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
}

/// 16. When profile selection or `admitted_sources` depends on a device MAC that was hidden by a
/// logged client name, replay returns indeterminate rather than selecting the wrong profile and
/// raising false alerts; when the raw MAC IS logged, replay decides deterministically (Codex
/// review finding 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mac_based_admission_and_mac_reassignment_return_indeterminate_not_false_alerts() {
    let s = Setup::new(None).await;
    put_entity(
        &s.c,
        "profiles",
        "p-mac-strict",
        json!({
            "id": "p-mac-strict",
            "name": "p-mac-strict",
            "block": ["b1"],
            "admitted_sources": network(&s.c, "mac-01", &["aa:bb:cc:dd:ee:01"]).await
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-mac-open",
        json!({
            "id": "p-mac-open",
            "name": "p-mac-open"
        }),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({
            "id": "tablet",
            "name": "tablet",
            "macs": ["aa:bb:cc:dd:ee:01"],
            "profile": "p-mac-strict"
        }),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "range-dev",
        json!({
            "id": "range-dev",
            "name": "range-dev",
            "source_ips": ["192.0.2.55/32"],
            "profile": "p-mac-strict"
        }),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    // T: move MAC aa:bb:cc:dd:ee:01 from tablet to kids (p-mac-open).
    put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({"id": "tablet", "name": "tablet", "macs": ["aa:bb:cc:dd:ee:99"], "profile": "p-mac-strict"}),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "kids",
        json!({"id": "kids", "name": "kids", "macs": ["aa:bb:cc:dd:ee:01"], "profile": "p-mac-open"}),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "f222222222222222";
    let b_reason = json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"});

    // (a) Named client matched by MAC with raw-MAC admitted_sources: no raw MAC in record -> Indeterminate.
    let mut r_named_mac = s.q("boot-1", 11, t0, "ads.example", "block", b_reason.clone());
    r_named_mac["profile"] = json!("p-mac-strict");
    r_named_mac["selected"] = json!("client_mac");
    r_named_mac["device"] = json!("tablet");
    r_named_mac["attempt_id"] = json!(aid);

    // (b) Range-matched client whose profile admits only a raw MAC: no raw MAC in record -> Indeterminate.
    let mut r_range_mac_admit = s.q("boot-1", 12, t0, "ads.example", "block", b_reason.clone());
    r_range_mac_admit["source_addr"] = json!("192.0.2.55");
    r_range_mac_admit["profile"] = json!("p-mac-strict");
    r_range_mac_admit["selected"] = json!("client_range");
    r_range_mac_admit["device"] = json!("range-dev");
    r_range_mac_admit["attempt_id"] = json!(aid);

    // (c) Raw MAC present in record: O selects p-mac-strict (Block), T selects p-mac-open (Allow) -> Equal!
    let mut r_raw_mac = s.q("boot-1", 13, t0, "ads.example", "block", b_reason);
    r_raw_mac["profile"] = json!("p-mac-strict");
    r_raw_mac["selected"] = json!("client_mac");
    r_raw_mac["device"] = json!("aa:bb:cc:dd:ee:01");
    r_raw_mac["attempt_id"] = json!(aid);

    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        r_named_mac,
        r_range_mac_admit,
        r_raw_mac,
        ev("boot-1", 14, t0, "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 14})),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 3, "{w}");
    assert_eq!(w["determined_count"], 1, "raw-MAC record is determined: {w}");
    assert_eq!(
        w["indeterminate_count"], 2,
        "named-MAC records are indeterminate: {w}"
    );
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}

/// 17. Non-IP DNS rewrites (TXT) and SVCB/HTTPS parameter rewrites are compared byte-for-byte
/// canonically against complete wire responses (`response`), catching unexpected rewrite contents
/// as `transition_false_allow`, and returning `Indeterminate` when wire evidence is absent (Codex
/// review finding 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_ip_and_svcb_rewrite_contents_compared_against_wire_and_indeterminate_without_wire() {
    use base64::Engine as _;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::{NULL, TXT};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    let build_txt_wire = |name: &str, text: &str| -> String {
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        let qn = Name::from_ascii(name).unwrap();
        msg.add_query(Query::query(qn.clone(), RecordType::TXT));
        msg.add_answer(Record::from_rdata(
            qn,
            60,
            RData::TXT(TXT::try_new(std::iter::once(text.as_bytes())).unwrap()),
        ));
        base64::engine::general_purpose::STANDARD.encode(msg.to_vec().unwrap())
    };
    let build_https_wire = |name: &str, prio: u16, target: &str, params: &[(&str, &str)]| -> String {
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        let qn = Name::from_ascii(name).unwrap();
        msg.add_query(Query::query(qn.clone(), RecordType::HTTPS));
        let owned: Vec<(String, String)> = params
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let raw = picket_wire::svcb::rewrite_rdata(prio, target, &owned).unwrap();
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

    let s = Setup::new(None).await;
    save(
        &s.c,
        "f-sec",
        "||txt.example^$dnsrewrite=NOERROR;TXT;old\n||svc.example^$dnsrewrite=NOERROR;HTTPS;1 . alpn=h2\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    save(
        &s.c,
        "f-sec",
        "||txt.example^$dnsrewrite=NOERROR;TXT;new\n||svc.example^$dnsrewrite=NOERROR;HTTPS;1 . alpn=h3\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "f333333333333333";
    let rw_reason = |k: &str| json!({"step": 3, "bundle": "b1", "key": k, "kind": "subs", "stage": "query"});

    let mut txt_bad = q_with(
        &s,
        "boot-1",
        11,
        t0,
        "p1",
        "txt.example",
        "rewrite",
        rw_reason("txt.example"),
        Some(aid),
    );
    txt_bad["qtype"] = json!("TXT");
    txt_bad["response"] = json!(build_txt_wire("txt.example.", "unexpected"));

    let mut txt_ok = q_with(
        &s,
        "boot-1",
        12,
        t0,
        "p1",
        "txt.example",
        "rewrite",
        rw_reason("txt.example"),
        Some(aid),
    );
    txt_ok["qtype"] = json!("TXT");
    txt_ok["response"] = json!(build_txt_wire("txt.example.", "new"));

    let mut txt_nowire = q_with(
        &s,
        "boot-1",
        13,
        t0,
        "p1",
        "txt.example",
        "rewrite",
        rw_reason("txt.example"),
        Some(aid),
    );
    txt_nowire["qtype"] = json!("TXT");

    let mut svc_bad = q_with(
        &s,
        "boot-1",
        14,
        t0,
        "p1",
        "svc.example",
        "rewrite",
        rw_reason("svc.example"),
        Some(aid),
    );
    svc_bad["qtype"] = json!("HTTPS");
    svc_bad["response"] = json!(build_https_wire("svc.example.", 1, ".", &[("alpn", "h2,h3")]));

    let mut svc_ok = q_with(
        &s,
        "boot-1",
        15,
        t0,
        "p1",
        "svc.example",
        "rewrite",
        rw_reason("svc.example"),
        Some(aid),
    );
    svc_ok["qtype"] = json!("HTTPS");
    svc_ok["response"] = json!(build_https_wire("svc.example.", 1, ".", &[("alpn", "h3")]));

    let mut svc_nowire = q_with(
        &s,
        "boot-1",
        16,
        t0,
        "p1",
        "svc.example",
        "rewrite",
        rw_reason("svc.example"),
        Some(aid),
    );
    svc_nowire["qtype"] = json!("HTTPS");

    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        txt_bad,
        txt_ok,
        txt_nowire,
        svc_bad,
        svc_ok,
        svc_nowire,
        ev("boot-1", 17, t0, "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 17})),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 6, "{w}");
    assert_eq!(w["determined_count"], 4, "{w}");
    assert_eq!(
        w["indeterminate_count"], 2,
        "wire-less non-IP rewrites are indeterminate: {w}"
    );
    assert_eq!(w["false_allows"], 2, "bad TXT and bad HTTPS params caught: {w}");

    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let ev_view = evidence_of(&s, fa[0].0).await;
    let items = ev_view["items"].as_array().unwrap();
    let mut bad_names: Vec<&str> = items.iter().map(|i| i["qname"].as_str().unwrap()).collect();
    bad_names.sort_unstable();
    assert_eq!(bad_names, vec!["svc.example", "txt.example"]);
    let mut bad_seqs: Vec<i64> = items.iter().map(|i| i["seq"].as_i64().unwrap()).collect();
    bad_seqs.sort_unstable();
    assert_eq!(bad_seqs, vec![11, 14], "{ev_view}");
}

/// 22. A truncated CNAME rewrite (`tc = true`, `response = None`, `answer_id` pointing to the
/// target's upstream A response) must NOT fall back to `answer_wire` and raise a false
/// `transition_false_allow`; it falls back to `r.cname.first()`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn truncated_cname_rewrite_ignores_upstream_answer_wire_and_matches_cname_preview() {
    let s = Setup::new(None).await;
    save(
        &s.c,
        "f-sec",
        "||alias.example^$dnsrewrite=NOERROR;CNAME;target.example\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    save(
        &s.c,
        "f-sec",
        "||alias.example^$dnsrewrite=NOERROR;CNAME;target.example\n||other-cn.example^\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    // Upstream answer for `target.example` (contains only an A record, no CNAME RR).
    let up_wire = common::logs::answer_wire("target.example", &[], &[[198, 51, 100, 42]]);
    let (ans_id, ans_rec) = common::logs::answer_record("boot-1", 9, t0, &up_wire);

    let aid = "f888888888888888";
    let rw_reason =
        json!({"step": 3, "bundle": "b1", "key": "alias.example", "kind": "subs", "stage": "query"});

    let mut q = q_with(
        &s,
        "boot-1",
        11,
        t0,
        "p1",
        "alias.example",
        "rewrite",
        rw_reason,
        Some(aid),
    );
    q["tc"] = json!(true);
    q["answer_id"] = json!(ans_id);
    q["cname"] = json!(["target.example"]);
    q["answers"] = json!(["198.51.100.42"]);

    s.post(vec![
        ans_rec,
        ev("boot-1", 10, t0, "activation_started", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10
        })),
        q,
        ev("boot-1", 12, t0 + jiff::SignedDuration::from_millis(10), "activation_completed", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 12
        })),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 1, "{w}");
    assert_eq!(w["determined_count"], 1, "{w}");
    assert_eq!(
        w["false_allows"], 0,
        "truncated CNAME rewrite must match via r.cname: {w}"
    );
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}

/// 23. Removing/moving a client between O and T must not leak `r.device` into `$client` rules
/// under T, and a MAC-configured client without a `profile` must still produce `Indeterminate`
/// on `listener_endpoint` queries when `r.device` hides the raw MAC.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_client_does_not_leak_device_name_and_mac_only_client_without_profile_is_indeterminate() {
    use base64::Engine as _;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    let s = Setup::new(None).await;
    put_entity(
        &s.c,
        "clients",
        "kids-tablet",
        json!({
            "id": "kids-tablet",
            "name": "kids-tablet",
            "source_ips": ["192.0.2.88/32"],
            "profile": "p1"
        }),
    )
    .await;
    save(&s.c, "f-sec", "||scoped.example^$client=kids-tablet\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    // T: move kids-tablet off 192.0.2.88 so 192.0.2.88 no longer matches client `kids-tablet`.
    put_entity(
        &s.c,
        "clients",
        "kids-tablet",
        json!({
            "id": "kids-tablet",
            "name": "kids-tablet",
            "source_ips": ["192.0.2.99/32"],
            "profile": "p1"
        }),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let mut ans_msg = Message::new(1, MessageType::Response, OpCode::Query);
    let qn = Name::from_ascii("scoped.example.").unwrap();
    ans_msg.add_query(Query::query(qn.clone(), RecordType::A));
    ans_msg.add_answer(Record::from_rdata(qn, 60, RData::A(A::new(198, 51, 100, 1))));
    let ans_wire = base64::engine::general_purpose::STANDARD.encode(ans_msg.to_vec().unwrap());

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid_a = "f999999999999991";
    let mut q_removed = q_with(
        &s,
        "boot-1",
        11,
        t0,
        "p1",
        "scoped.example",
        "allow",
        Value::Null,
        Some(aid_a),
    );
    q_removed["source_addr"] = json!("192.0.2.88");
    q_removed["device"] = json!("kids-tablet");
    q_removed["answers"] = json!(["198.51.100.1"]);
    q_removed["response"] = json!(ans_wire);

    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({
            "attempt_id": aid_a, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10
        })),
        q_removed,
        ev("boot-1", 12, t0 + jiff::SignedDuration::from_millis(5), "activation_completed", json!({
            "attempt_id": aid_a, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 12
        })),
    ])
    .await;
    s.drain().await;

    let wa = window_row(&s, aid_a).await;
    assert_eq!(wa["status"], "checked", "{wa}");
    assert_eq!(wa["determined_count"], 1, "{wa}");
    assert_eq!(
        wa["false_allows"], 0,
        "T must not leak r.device into $client rules: {wa}"
    );
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());

    // Part B: MAC-configured client with NO `profile` on `listener_endpoint` with a named device
    // (hiding raw MAC) must return Indeterminate rather than raising a false alert.
    put_entity(
        &s.c,
        "clients",
        "mac-tag-only",
        json!({
            "id": "mac-tag-only",
            "name": "mac-tag-only",
            "macs": ["aa:bb:cc:dd:ee:44"]
        }),
    )
    .await;
    save(&s.c, "f-sec", "||mac-scoped.example^$client=mac-tag-only\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_m1, _) = publish_next(&s, &obj_t).await;
    save(
        &s.c,
        "f-sec",
        "||mac-scoped.example^$client=mac-tag-only\n||mac-extra.example^\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let (obj_m2, _) = publish_next(&s, &obj_m1).await;

    let aid_b = "f999999999999992";
    let b_reason =
        json!({"step": 3, "bundle": "b1", "key": "mac-scoped.example", "kind": "subs", "stage": "query"});
    let mut q_mac_ep = q_with(
        &s,
        "boot-1",
        21,
        t0 + jiff::SignedDuration::from_millis(10),
        "p1",
        "mac-scoped.example",
        "block",
        b_reason,
        Some(aid_b),
    );
    q_mac_ep["selected"] = json!("listener_endpoint");
    q_mac_ep["device"] = json!("mac-tag-only");

    s.post(vec![
        ev("boot-1", 20, t0 + jiff::SignedDuration::from_millis(10), "activation_started", json!({
            "attempt_id": aid_b, "previous_object": obj_m1, "target_object": obj_m2, "seq_start": 20
        })),
        q_mac_ep,
        ev("boot-1", 22, t0 + jiff::SignedDuration::from_millis(15), "activation_completed", json!({
            "attempt_id": aid_b, "previous_object": obj_m1, "target_object": obj_m2, "seq_start": 20, "seq_end": 22
        })),
    ])
    .await;
    s.drain().await;

    let wb = window_row(&s, aid_b).await;
    assert_eq!(wb["status"], "checked", "{wb}");
    assert_eq!(
        wb["indeterminate_count"], 1,
        "MAC-only client without profile must be indeterminate: {wb}"
    );
    assert_eq!(wb["false_blocks"], 0, "{wb}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
}

/// 25. Step-4 lookup replay matches `LookupClient::sync_attempt` + `SyncOutcome::blocks`:
/// - `Unknown` verdicts (both live/logged and from a verdict set) block under `fail_mode = closed`
///   when `calls_live` is true, and do NOT block on cache-only qtypes (`!calls_live`).
/// - A cached logged verdict strictly newer than the endpoint's verdict-set entry (preserved in
///   RAM by `activate_set_base`) conflicting with the set is classified `Indeterminate` instead of
///   raising a false alert, while an older/equal cached verdict yields to the verdict set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fail_closed_unknown_and_newer_ram_verdict_vs_verdict_set() {
    let s = Setup::new(None).await;
    // Its synchronous lookup provider renders once the edge has reported the module.
    s.edge.report_modules(&s.c).await;
    s.c.state.clock.pin(true);
    put_entity(
        &s.c,
        "lookup-providers",
        "q9",
        json!({
            "id": "q9",
            "name": "Q9",
            "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
            "fail_mode": "closed",
            "scope": {"exclude_bundles": [], "qtypes": ["A"]},
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400, "unknown_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-fc",
        json!({
            "id": "p-fc",
            "name": "p-fc",
            "block": [],
            "block_response": {"type": "nxdomain", "ttl": 10},
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;

    publish_verdict_set(
        &s,
        "q9",
        &[
            ("vs-unknown.example", Some("unknown")),
            ("vs-ram-clean.example", Some("block")),
            ("vs-ram-block.example", Some("clean")),
            ("vs-set-blocks.example", Some("block")),
        ],
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    // Publish T with an unrelated TTL change so O != T while both share the same q9 verdict set.
    put_entity(
        &s.c,
        "profiles",
        "p-fc",
        json!({
            "id": "p-fc",
            "name": "p-fc",
            "block": [],
            "block_response": {"type": "nxdomain", "ttl": 20},
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let cache_gen: String = s
        .scalar_core("SELECT cache_generation FROM lookup_providers WHERE id = 'q9'")
        .await;
    let set_obtained_s: String = s
        .scalar_core(
            "SELECT obtained_at FROM lookup_verdicts WHERE provider_id = 'q9' AND name = 'vs-ram-clean.example'",
        )
        .await;
    let set_obtained = picket_core::util::parse_ts(&set_obtained_s).unwrap();
    let newer_at = set_obtained + jiff::SignedDuration::from_secs(60);
    let older_at = set_obtained - jiff::SignedDuration::from_secs(60);
    let q_at = newer_at + jiff::SignedDuration::from_secs(10);

    let aid = "fb00000000000001";
    let vs_reason = json!({"step": 4, "provider": "q9", "kind": "lookup", "stage": "query"});
    let lookup_item = |verdict: &str, cached: bool, at: Timestamp| {
        json!([{
            "provider": "q9",
            "verdict": verdict,
            "cached": cached,
            "obtained_at": ts(at),
            "gen": cache_gen,
            "ms": 1,
            "timed_out": false,
            "retry": false
        }])
    };

    // 1. Live Unknown on A (set miss) under fail_mode = closed -> legitimate block (Equal).
    let mut q_live_unk = q_with(
        &s,
        "boot-1",
        101,
        q_at,
        "p-fc",
        "live-unknown.example",
        "block",
        vs_reason.clone(),
        Some(aid),
    );
    q_live_unk["lookups"] = lookup_item("unknown", false, q_at);

    // 2. Verdict-set Unknown on A (`calls_live == true`) under fail_mode = closed -> legitimate block (Equal).
    let mut q_vs_unk_a = q_with(
        &s,
        "boot-1",
        102,
        q_at,
        "p-fc",
        "vs-unknown.example",
        "block",
        vs_reason.clone(),
        Some(aid),
    );
    q_vs_unk_a["lookups"] = lookup_item("unknown", true, set_obtained);

    // 3. Verdict-set Unknown on TXT (`calls_live == false`) -> cache_only turns Unknown into Miss
    //    (nonblocking even under closed), so blocking it IS a real transition_false_block.
    let mut q_vs_unk_txt = q_with(
        &s,
        "boot-1",
        103,
        q_at,
        "p-fc",
        "vs-unknown.example",
        "block",
        vs_reason.clone(),
        Some(aid),
    );
    q_vs_unk_txt["qtype"] = json!("TXT");

    // 4. Newer cached RAM Clean overriding older verdict-set Block -> Indeterminate (no false allow).
    let mut q_ram_clean = q_with(
        &s,
        "boot-1",
        104,
        q_at,
        "p-fc",
        "vs-ram-clean.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    q_ram_clean["lookups"] = lookup_item("clean", true, newer_at);

    // 5. Newer cached RAM Block overriding older verdict-set Clean -> Indeterminate (no false block).
    let mut q_ram_block = q_with(
        &s,
        "boot-1",
        105,
        q_at,
        "p-fc",
        "vs-ram-block.example",
        "block",
        vs_reason,
        Some(aid),
    );
    q_ram_block["lookups"] = lookup_item("block", true, newer_at);

    // 6. Older cached Clean does NOT survive `activate_set_base` against newer verdict-set Block,
    //    so allowing it IS caught as a real transition_false_allow.
    let mut q_stale_clean = q_with(
        &s,
        "boot-1",
        106,
        q_at,
        "p-fc",
        "vs-set-blocks.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    q_stale_clean["lookups"] = lookup_item("clean", true, older_at);

    // 7. Step-3 query-stage block on a cache-only qtype (TXT) with a verdict-set miss never ran
    //    step 4, so RAM could hold a live Block -> Indeterminate (isolated in its own attempt so
    //    counts cannot cancel with RAM conflict cases).
    let aid_step3_txt = "fb00000000000002";
    let step3_reason =
        json!({"step": 3, "bundle": "b1", "key": "ram-only-txt.example", "kind": "subs", "stage": "query"});
    let mut q_step3_txt_miss = q_with(
        &s,
        "boot-1",
        201,
        q_at,
        "p-fc",
        "ram-only-txt.example",
        "block",
        step3_reason,
        Some(aid_step3_txt),
    );
    q_step3_txt_miss["qtype"] = json!("TXT");

    // 8. Allowed query on a cache-only qtype (TXT) with a verdict-set miss DID execute step 4,
    //    confirming a RAM+set miss -> Equal (isolated in its own attempt).
    let aid_allow_txt = "fb00000000000003";
    let mut q_allow_txt_miss = q_with(
        &s,
        "boot-1",
        301,
        q_at,
        "p-fc",
        "clean-txt-miss.example",
        "allow",
        Value::Null,
        Some(aid_allow_txt),
    );
    q_allow_txt_miss["qtype"] = json!("TXT");

    // 9. Step-3 query-stage block on a live Clean verdict-set hit never ran step 4, so an
    //    unobserved newer RAM Block could override the set -> Indeterminate (no false block).
    let aid_step3_set_clean = "fb00000000000004";
    let step3_clean_reason =
        json!({"step": 3, "bundle": "b1", "key": "vs-ram-block.example", "kind": "subs", "stage": "query"});
    let q_step3_set_clean = q_with(
        &s,
        "boot-1",
        401,
        q_at,
        "p-fc",
        "vs-ram-block.example",
        "block",
        step3_clean_reason,
        Some(aid_step3_set_clean),
    );

    // 10. Executed cache-only TXT query allowed with `lookups: []` while the verdict set is loaded
    //     and holds `Block`: a strictly newer RAM Clean/Unknown overriding the set turns into an
    //     unlogged `SyncResult::Miss` -> Indeterminate (must NOT raise false allow).
    let aid_txt_ram_clean = "fb00000000000005";
    let mut q_txt_ram_clean = q_with(
        &s,
        "boot-1",
        501,
        q_at,
        "p-fc",
        "vs-set-blocks.example",
        "allow",
        Value::Null,
        Some(aid_txt_ram_clean),
    );
    q_txt_ram_clean["qtype"] = json!("TXT");

    // 11. Same TXT allow against a verdict-set `Block` while `q9` is listed in
    //     `versions.not_loaded.verdict_sets`: replay skips the unloaded verdict set, so a
    //     confirmed step-4 TXT RAM miss determines cleanly as Allow (no false allow).
    let aid_txt_detached = "fb00000000000006";
    let mut q_txt_detached = q_with(
        &s,
        "boot-1",
        601,
        q_at,
        "p-fc",
        "vs-set-blocks.example",
        "allow",
        Value::Null,
        Some(aid_txt_detached),
    );
    q_txt_detached["qtype"] = json!("TXT");
    q_txt_detached["versions"]["not_loaded"] = json!({"verdict_sets": ["q9"]});

    s.post(vec![
        ev("boot-1", 100, q_at, "activation_started", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100
        })),
        q_live_unk,
        q_vs_unk_a,
        q_vs_unk_txt,
        q_ram_clean,
        q_ram_block,
        q_stale_clean,
        ev("boot-1", 107, q_at, "activation_completed", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100, "seq_end": 107
        })),
        ev("boot-1", 200, q_at, "activation_started", json!({
            "attempt_id": aid_step3_txt, "previous_object": obj_o, "target_object": obj_t, "seq_start": 200
        })),
        q_step3_txt_miss,
        ev("boot-1", 202, q_at, "activation_completed", json!({
            "attempt_id": aid_step3_txt, "previous_object": obj_o, "target_object": obj_t, "seq_start": 200, "seq_end": 202
        })),
        ev("boot-1", 300, q_at, "activation_started", json!({
            "attempt_id": aid_allow_txt, "previous_object": obj_o, "target_object": obj_t, "seq_start": 300
        })),
        q_allow_txt_miss,
        ev("boot-1", 302, q_at, "activation_completed", json!({
            "attempt_id": aid_allow_txt, "previous_object": obj_o, "target_object": obj_t, "seq_start": 300, "seq_end": 302
        })),
        ev("boot-1", 400, q_at, "activation_started", json!({
            "attempt_id": aid_step3_set_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 400
        })),
        q_step3_set_clean,
        ev("boot-1", 402, q_at, "activation_completed", json!({
            "attempt_id": aid_step3_set_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 400, "seq_end": 402
        })),
        ev("boot-1", 500, q_at, "activation_started", json!({
            "attempt_id": aid_txt_ram_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 500
        })),
        q_txt_ram_clean,
        ev("boot-1", 502, q_at, "activation_completed", json!({
            "attempt_id": aid_txt_ram_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 500, "seq_end": 502
        })),
        ev("boot-1", 600, q_at, "activation_started", json!({
            "attempt_id": aid_txt_detached, "previous_object": obj_o, "target_object": obj_t, "seq_start": 600
        })),
        q_txt_detached,
        ev("boot-1", 602, q_at, "activation_completed", json!({
            "attempt_id": aid_txt_detached, "previous_object": obj_o, "target_object": obj_t, "seq_start": 600, "seq_end": 602
        })),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 6, "{w}");
    assert_eq!(
        w["determined_count"], 4,
        "live/set Unknown A + TXT false block + stale Clean false allow: {w}"
    );
    assert_eq!(
        w["indeterminate_count"], 2,
        "newer RAM Clean and newer RAM Block conflicts: {w}"
    );
    assert_eq!(
        w["false_blocks"], 1,
        "only TXT block on Unknown set entry is a false block: {w}"
    );
    assert_eq!(
        w["false_allows"], 1,
        "only older cached Clean vs newer set Block is a false allow: {w}"
    );

    let w_step3 = window_row(&s, aid_step3_txt).await;
    assert_eq!(w_step3["status"], "checked", "{w_step3}");
    assert_eq!(w_step3["checked_count"], 1, "{w_step3}");
    assert_eq!(
        w_step3["determined_count"], 0,
        "unexecuted step-3 TXT miss must be indeterminate: {w_step3}"
    );
    assert_eq!(w_step3["indeterminate_count"], 1, "{w_step3}");
    assert_eq!(w_step3["false_blocks"], 0, "{w_step3}");

    let w_allow = window_row(&s, aid_allow_txt).await;
    assert_eq!(w_allow["status"], "checked", "{w_allow}");
    assert_eq!(w_allow["checked_count"], 1, "{w_allow}");
    assert_eq!(
        w_allow["determined_count"], 1,
        "confirmed step-4 TXT miss must determine cleanly: {w_allow}"
    );
    assert_eq!(w_allow["indeterminate_count"], 0, "{w_allow}");
    assert_eq!(w_allow["false_blocks"], 0, "{w_allow}");
    assert_eq!(w_allow["false_allows"], 0, "{w_allow}");

    let w_step3_clean = window_row(&s, aid_step3_set_clean).await;
    assert_eq!(w_step3_clean["status"], "checked", "{w_step3_clean}");
    assert_eq!(w_step3_clean["checked_count"], 1, "{w_step3_clean}");
    assert_eq!(
        w_step3_clean["determined_count"], 0,
        "unexecuted step-3 lookup on Clean set hit must be indeterminate: {w_step3_clean}"
    );
    assert_eq!(w_step3_clean["indeterminate_count"], 1, "{w_step3_clean}");
    assert_eq!(w_step3_clean["false_blocks"], 0, "{w_step3_clean}");

    let w_txt_ram = window_row(&s, aid_txt_ram_clean).await;
    assert_eq!(w_txt_ram["status"], "checked", "{w_txt_ram}");
    assert_eq!(w_txt_ram["checked_count"], 1, "{w_txt_ram}");
    assert_eq!(
        w_txt_ram["determined_count"], 0,
        "executed TXT allow with loaded Block set may reflect newer RAM Clean/Unknown -> indeterminate: {w_txt_ram}"
    );
    assert_eq!(w_txt_ram["indeterminate_count"], 1, "{w_txt_ram}");
    assert_eq!(w_txt_ram["false_allows"], 0, "{w_txt_ram}");

    let w_txt_det = window_row(&s, aid_txt_detached).await;
    assert_eq!(w_txt_det["status"], "checked", "{w_txt_det}");
    assert_eq!(w_txt_det["checked_count"], 1, "{w_txt_det}");
    assert_eq!(
        w_txt_det["determined_count"], 1,
        "not_loaded verdict set is skipped so executed TXT allow determines cleanly: {w_txt_det}"
    );
    assert_eq!(w_txt_det["indeterminate_count"], 0, "{w_txt_det}");
    assert_eq!(w_txt_det["false_allows"], 0, "{w_txt_det}");

    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    let fb_ev = evidence_of(&s, fb[0].0).await;
    let fb_items = fb_ev["items"].as_array().unwrap();
    assert_eq!(fb_items.len(), 1, "{fb_ev}");
    assert_eq!(fb_items[0]["qname"], "vs-unknown.example", "{fb_ev}");
    assert_eq!(fb_items[0]["qtype"], "TXT", "{fb_ev}");

    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let fa_ev = evidence_of(&s, fa[0].0).await;
    let fa_items = fa_ev["items"].as_array().unwrap();
    assert_eq!(fa_items.len(), 1, "{fa_ev}");
    assert_eq!(fa_items[0]["qname"], "vs-set-blocks.example", "{fa_ev}");
}

/// 26. Duplicate client source prefixes match `Clients::build` on the edge (first client listing
/// a CIDR owns it): when client 1 lists `10.10.0.0/24` with no profile, client 2 lists the same
/// CIDR with a blocking profile, and the default profile allows the query, an ordinary allowed
/// query is judged clean (not `transition_false_allow`), while a distinct broader CIDR on client 3
/// still falls through normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_client_prefix_keeps_first_client_matching_edge_profiles() {
    let s = Setup::new(None).await;
    save(&s.c, "f-sec", "||blocked-only-in-strict.example^\n").await;
    build(&s.c, "b1").await.unwrap();

    // Default profile allows everything; `p-strict` blocks `blocked-only-in-strict.example`.
    put_entity(
        &s.c,
        "profiles",
        "default",
        json!({"id": "default", "name": "default", "block": []}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-strict",
        json!({"id": "p-strict", "name": "p-strict", "block": ["b1"]}),
    )
    .await;

    // Client 1 owns `10.10.0.0/24` with no profile; client 2 repeats the exact same CIDR (using
    // an unmasked host bit `10.10.0.9/24` that normalizes to `10.10.0.0/24`) with `p-strict`.
    put_entity(
        &s.c,
        "clients",
        "c-first",
        json!({"name": "c-first", "position": 1, "source_ips": ["10.10.0.0/24"], "profile": null}),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "c-second",
        json!({"name": "c-second", "position": 2, "source_ips": ["10.10.0.9/24"], "profile": "p-strict"}),
    )
    .await;
    // Client 3 owns a broader distinct CIDR `10.20.0.0/16` with `p-strict`; client 4 owns a more
    // specific `/24` inside it with `profile: null`, which DOES fall through to client 3.
    put_entity(
        &s.c,
        "clients",
        "c-narrow",
        json!({"name": "c-narrow", "position": 3, "source_ips": ["10.20.1.0/24"], "profile": null}),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "c-broad",
        json!({"name": "c-broad", "position": 4, "source_ips": ["10.20.0.0/16"], "profile": "p-strict"}),
    )
    .await;

    let (obj_o, _) = publish_now(&s).await;
    put_entity(
        &s.c,
        "profiles",
        "default",
        json!({"id": "default", "name": "default", "block": [], "block_response": {"type": "nxdomain", "ttl": 20}}),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "fc00000000000001";

    // From 10.10.0.5: edge's `Clients::build` maps `10.10.0.0/24` only to `c-first` (no profile),
    // so edge falls back to `default` and allows `blocked-only-in-strict.example`.
    let mut q_dup = s.q(
        "boot-1",
        101,
        t0,
        "blocked-only-in-strict.example",
        "allow",
        Value::Null,
    );
    q_dup["source_addr"] = json!("10.10.0.5");
    q_dup["profile"] = json!("default");
    q_dup["selected"] = json!("default");
    q_dup["device"] = json!("c-first");
    q_dup["attempt_id"] = json!(aid);
    q_dup["publication_id"] = json!(101);

    // From 10.20.1.5: `c-narrow` (/24, profile: null) falls through to distinct broader prefix
    // `c-broad` (/16, profile: p-strict), which blocks `blocked-only-in-strict.example` in both O
    // and T, so allowing it IS caught as `transition_false_allow`.
    let mut q_broad = s.q(
        "boot-1",
        102,
        t0,
        "blocked-only-in-strict.example",
        "allow",
        Value::Null,
    );
    q_broad["source_addr"] = json!("10.20.1.5");
    q_broad["profile"] = json!("default");
    q_broad["selected"] = json!("default");
    q_broad["device"] = json!("c-narrow");
    q_broad["attempt_id"] = json!(aid);
    q_broad["publication_id"] = json!(102);

    s.post(vec![
        ev("boot-1", 100, t0, "activation_started", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100
        })),
        q_dup,
        q_broad,
        ev("boot-1", 103, t0, "activation_completed", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100, "seq_end": 103
        })),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 2, "{w}");
    assert_eq!(w["determined_count"], 2, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(
        w["false_allows"], 1,
        "duplicate CIDR must keep first client (no false allow), while distinct broader CIDR still blocks: {w}"
    );
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let fa_ev = evidence_of(&s, fa[0].0).await;
    let fa_items = fa_ev["items"].as_array().unwrap();
    assert_eq!(fa_items.len(), 1, "{fa_ev}");
    assert_eq!(fa_items[0]["device"], "c-narrow", "{fa_ev}");
    assert_eq!(fa_items[0]["seq"], 102, "{fa_ev}");
}

/// 27. Step-5 response-stage rewrite stops scanning later block bundles for that value (matching
/// `filter::ladder` + `Ctx::response_checks`), while still checking subsequent response values.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_stage_rewrite_stops_later_block_bundle_for_that_value_only() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-rew-resp", json!({"category": "privacy"})).await;
    save(
        &s.c,
        "f-rew-resp",
        "||alias.example^$dnsrewrite=NOERROR;A;10.0.0.99\n",
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "b-rew",
        json!({"id": "b-rew", "name": "b-rew", "purpose": "block", "feeds": [{"feed": "f-rew-resp"}]}),
    )
    .await;
    build(&s.c, "b-rew").await.unwrap();

    save(&s.c, "f-sec", "||alias.example^\n||still-bad.example^\n").await;
    build(&s.c, "b1").await.unwrap();

    // `b-rew` precedes `b1`: for `alias.example`, `b-rew` returns `Outcome::Rewrite`, so `b1`'s
    // block on `alias.example` is never reached; `still-bad.example` still hits `b1`.
    put_entity(
        &s.c,
        "profiles",
        "p-resp-rew",
        json!({
            "id": "p-resp-rew",
            "name": "p-resp-rew",
            "block": ["b-rew", "b1"],
            "block_response": {"type": "nxdomain", "ttl": 10}
        }),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    put_entity(
        &s.c,
        "profiles",
        "p-resp-rew",
        json!({
            "id": "p-resp-rew",
            "name": "p-resp-rew",
            "block": ["b-rew", "b1"],
            "block_response": {"type": "nxdomain", "ttl": 20}
        }),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "fd00000000000001";

    // Query 1: response CNAME is `alias.example` only -> winning rewrite in `b-rew` stops `b1`,
    // so both O and T allow -> Equal (no false allow).
    let mut q_rew_stops = q_with(
        &s,
        "boot-1",
        101,
        t0,
        "p-resp-rew",
        "www.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    q_rew_stops["cname"] = json!(["alias.example"]);
    q_rew_stops["answers"] = json!(["198.51.100.10"]);

    // Query 2: response CNAME chain has `alias.example` AND `still-bad.example` -> after
    // `alias.example` stops on rewrite, `still-bad.example` is still checked and blocked by `b1`
    // in both O and T -> allowing it IS caught as `transition_false_allow`.
    let mut q_later_val = q_with(
        &s,
        "boot-1",
        102,
        t0,
        "p-resp-rew",
        "www2.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    q_later_val["cname"] = json!(["alias.example", "still-bad.example"]);
    q_later_val["answers"] = json!(["198.51.100.11"]);

    s.post(vec![
        ev("boot-1", 100, t0, "activation_started", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100
        })),
        q_rew_stops,
        q_later_val,
        ev("boot-1", 103, t0, "activation_completed", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100, "seq_end": 103
        })),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 2, "{w}");
    assert_eq!(w["determined_count"], 2, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(
        w["false_allows"], 1,
        "only www2.example (still-bad.example) should be a false allow: {w}"
    );
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let fa_ev = evidence_of(&s, fa[0].0).await;
    let fa_items = fa_ev["items"].as_array().unwrap();
    assert_eq!(fa_items.len(), 1, "{fa_ev}");
    assert_eq!(fa_items[0]["qname"], "www2.example", "{fa_ev}");
}

/// 28. An `AAAA` answer containing an IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) preserves its
/// original `AAAA` RR type during step-5 replay instead of deriving `A` from the canonicalized
/// IPv4 address (matching `Ctx::response_checks` on `AddrSource::Aaaa`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aaaa_ipv4_mapped_response_preserves_aaaa_rrtype_for_dnstype_rules() {
    fn aaaa_answer_wire(qname: &str, addrs: &[[u8; 16]]) -> Vec<u8> {
        fn name(n: &str) -> Vec<u8> {
            let mut v = Vec::new();
            for l in n.split('.').filter(|l| !l.is_empty()) {
                v.push(l.len() as u8);
                v.extend_from_slice(l.as_bytes());
            }
            v.push(0);
            v
        }
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, addrs.len() as u8, 0, 0, 0, 0];
        m.extend(name(qname));
        m.extend_from_slice(&[0, 28, 0, 1]);
        for a in addrs {
            m.extend(name(qname));
            m.extend_from_slice(&[0, 28, 0, 1, 0, 0, 1, 0, 0, 16]);
            m.extend_from_slice(a);
        }
        m
    }

    let s = Setup::new(None).await;
    // Rule 1 blocks 192.0.2.1 only for AAAA records; Rule 2 blocks 192.0.2.2 only for A records.
    save(&s.c, "f-sec", "192.0.2.1$dnstype=AAAA\n192.0.2.2$dnstype=A\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({
            "id": "p1",
            "name": "p1",
            "block": ["b1"],
            "trial_bundles": ["trial-b"],
            "ttl": {"min": 30, "max": 120},
            "block_response": {"type": "nxdomain", "ttl": 20}
        }),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "fe00000000000001";

    // Wire 1: AAAA answer with IPv4-mapped ::ffff:192.0.2.1.
    let wire_mapped_aaaa = aaaa_answer_wire(
        "mapped-aaaa.example",
        &[[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1]],
    );
    let (ans_id_1, ans_rec_1) = common::logs::answer_record("boot-1", 90, t0, &wire_mapped_aaaa);

    // Wire 2: AAAA answer with IPv4-mapped ::ffff:192.0.2.2 (must NOT match $dnstype=A).
    let wire_mapped_a_only = aaaa_answer_wire(
        "mapped-wrong-type.example",
        &[[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 2]],
    );
    let (ans_id_2, ans_rec_2) = common::logs::answer_record("boot-1", 91, t0, &wire_mapped_a_only);

    // Wire 3: A answer with 192.0.2.2 (DOES match $dnstype=A).
    let wire_v4 = common::logs::answer_wire("plain-v4.example", &[], &[[192, 0, 2, 2]]);
    let (ans_id_3, ans_rec_3) = common::logs::answer_record("boot-1", 92, t0, &wire_v4);

    // Q1: Legitimate step-5 block on AAAA ::ffff:192.0.2.1 by `192.0.2.1$dnstype=AAAA` -> Equal
    // (must NOT raise `transition_false_block`).
    let mut q1 = q_with(
        &s,
        "boot-1",
        101,
        t0,
        "p1",
        "mapped-aaaa.example",
        "block",
        json!({"step": 5, "stage": "answer_ip", "bundle": "b1", "key": "192.0.2.1", "kind": "ip", "value": "192.0.2.1"}),
        Some(aid),
    );
    q1["qtype"] = json!("AAAA");
    q1["answer_id"] = json!(ans_id_1);
    q1["answers"] = json!(["192.0.2.1"]);

    // Q2: Erroneous step-5 block on AAAA ::ffff:192.0.2.2; rule `192.0.2.2$dnstype=A` does NOT
    // match an AAAA record -> caught as `transition_false_block`.
    let mut q2 = q_with(
        &s,
        "boot-1",
        102,
        t0,
        "p1",
        "mapped-wrong-type.example",
        "block",
        json!({"step": 5, "stage": "answer_ip", "bundle": "b1", "key": "192.0.2.2", "kind": "ip", "value": "192.0.2.2"}),
        Some(aid),
    );
    q2["qtype"] = json!("AAAA");
    q2["answer_id"] = json!(ans_id_2);
    q2["answers"] = json!(["192.0.2.2"]);

    // Q3: Legitimate step-5 block on A 192.0.2.2 by `192.0.2.2$dnstype=A` -> Equal.
    let mut q3 = q_with(
        &s,
        "boot-1",
        103,
        t0,
        "p1",
        "plain-v4.example",
        "block",
        json!({"step": 5, "stage": "answer_ip", "bundle": "b1", "key": "192.0.2.2", "kind": "ip", "value": "192.0.2.2"}),
        Some(aid),
    );
    q3["qtype"] = json!("A");
    q3["answer_id"] = json!(ans_id_3);
    q3["answers"] = json!(["192.0.2.2"]);

    // Q4: Preview-only fallback with IPv6 text `::ffff:192.0.2.1` preserves `AAAA` too -> Equal.
    let mut q4 = q_with(
        &s,
        "boot-1",
        104,
        t0,
        "p1",
        "preview-mapped.example",
        "block",
        json!({"step": 5, "stage": "answer_ip", "bundle": "b1", "key": "192.0.2.1", "kind": "ip", "value": "192.0.2.1"}),
        Some(aid),
    );
    q4["qtype"] = json!("AAAA");
    q4["upstream"] = json!({"server": "1.1.1.1:53", "ms": 5});
    q4["answers"] = json!(["::ffff:192.0.2.1"]);

    s.post(vec![
        ans_rec_1,
        ans_rec_2,
        ans_rec_3,
        ev("boot-1", 100, t0, "activation_started", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100
        })),
        q1,
        q2,
        q3,
        q4,
        ev("boot-1", 105, t0, "activation_completed", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100, "seq_end": 105
        })),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 4, "{w}");
    assert_eq!(w["determined_count"], 4, "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");
    assert_eq!(
        w["false_blocks"], 1,
        "only mapped-wrong-type.example (AAAA ::ffff:192.0.2.2 vs $dnstype=A) should be a false block: {w}"
    );
    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    let fb_ev = evidence_of(&s, fb[0].0).await;
    let fb_items = fb_ev["items"].as_array().unwrap();
    assert_eq!(fb_items.len(), 1, "{fb_ev}");
    assert_eq!(fb_items[0]["qname"], "mapped-wrong-type.example", "{fb_ev}");
}

/// 32. Bundles named by a profile or provider scope that have no head in `manifest.bundles`
/// (`missing_heads` in `edges/render.rs`) are skipped as no match rather than turning the whole
/// window `unavailable`; a head that IS named in `manifest.bundles` but missing from storage
/// still marks the window `unavailable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headless_bundle_in_profile_and_scope_skips_as_no_match() {
    let s = Setup::new(None).await;
    // Its synchronous lookup provider renders once the edge has reported the module.
    s.edge.report_modules(&s.c).await;
    s.c.state.clock.pin(true);

    // Create head-less bundles (never built, so `edges/render.rs` omits them from `manifest.bundles`)
    // alongside one compiled block bundle `b1`.
    put_entity(
        &s.c,
        "bundles",
        "allow-empty",
        json!({"id": "allow-empty", "name": "Allow Empty", "purpose": "allow", "feeds": []}),
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "block-empty",
        json!({"id": "block-empty", "name": "Block Empty", "purpose": "block", "feeds": []}),
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "scope-empty",
        json!({"id": "scope-empty", "name": "Scope Empty", "purpose": "block", "feeds": []}),
    )
    .await;
    put_entity(
        &s.c,
        "lookup-providers",
        "q9",
        json!({
            "id": "q9",
            "name": "Quad9",
            "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
            "fail_mode": "open",
            "scope": {
                "qtypes": ["A"],
                "exclude_bundles": ["scope-empty"]
            },
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400, "unknown_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-headless",
        json!({
            "id": "p-headless",
            "name": "Headless",
            "allow": ["allow-empty"],
            "block": ["b1", "block-empty"],
            "block_response": {"type": "nxdomain", "ttl": 10},
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-headless-nolookup",
        json!({
            "id": "p-headless-nolookup",
            "name": "HeadlessNoLookup",
            "allow": ["allow-empty"],
            "block": ["b1", "block-empty"],
            "block_response": {"type": "nxdomain", "ttl": 10}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "c-hl",
        json!({"id": "c-hl", "name": "c-hl", "profile": "p-headless", "source_ips": ["10.90.0.1/32"]}),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "c-hl2",
        json!({"id": "c-hl2", "name": "c-hl2", "profile": "p-headless-nolookup", "source_ips": ["10.90.0.2/32"]}),
    )
    .await;

    save(&s.c, "f-sec", "||bad.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    save(&s.c, "f-sec", "||bad.example^\n||other.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let cache_gen: String = s
        .scalar_core("SELECT cache_generation FROM lookup_providers WHERE id = 'q9'")
        .await;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid_ok = "cc00000000000001";
    let mut q_allow = q_with(
        &s,
        "boot-hl",
        2,
        t0,
        "p-headless",
        "ok.example",
        "allow",
        Value::Null,
        Some(aid_ok),
    );
    q_allow["client_ip"] = json!("10.90.0.1");
    q_allow["lookups"] = json!([{
        "provider": "q9",
        "verdict": "clean",
        "cached": false,
        "obtained_at": ts(t0),
        "gen": cache_gen,
        "ms": 1,
        "timed_out": false,
        "retry": false
    }]);
    let mut q_fb = q_with(
        &s,
        "boot-hl",
        3,
        t0,
        "p-headless-nolookup",
        "false-blocked.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "false-blocked.example", "kind": "subs", "stage": "query"}),
        Some(aid_ok),
    );
    q_fb["client_ip"] = json!("10.90.0.2");
    q_fb["upstream"] = json!({"server": "1.1.1.1:53", "ms": 2});
    q_fb["answers"] = json!(["198.51.100.1"]);

    s.post(vec![
        ev(
            "boot-hl",
            1,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_ok,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 1
            }),
        ),
        q_allow,
        q_fb,
        ev(
            "boot-hl",
            4,
            t0,
            "activation_completed",
            json!({
                "attempt_id": aid_ok,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 1,
                "seq_end": 4
            }),
        ),
    ])
    .await;
    s.drain().await;

    let w_ok = window_row(&s, aid_ok).await;
    assert_eq!(
        w_ok["status"], "checked",
        "head-less bundles must skip, not mark unavailable: {w_ok}"
    );
    assert_eq!(w_ok["checked_count"], 2, "{w_ok}");
    assert_eq!(w_ok["determined_count"], 2, "{w_ok}");
    assert_eq!(w_ok["false_blocks"], 1, "{w_ok}");

    // A head that IS named in `manifest.bundles` (`b1_t2`, uncached in `ReplayCaches`) whose
    // version row is missing from storage must still mark the window `unavailable`.
    save(
        &s.c,
        "f-sec",
        "||bad.example^\n||other.example^\n||third.example^\n",
    )
    .await;
    let b1_t2 = build(&s.c, "b1").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t).await;
    let b1_t2_del = b1_t2.clone();
    s.c.state
        .db
        .write(move |c| {
            c.execute("DELETE FROM bundle_versions WHERE head_id = ?1", [b1_t2_del])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let aid_missing = "cc00000000000002";
    let mut q_m = q_with(
        &s,
        "boot-hl",
        12,
        t0,
        "p-headless",
        "ok.example",
        "allow",
        Value::Null,
        Some(aid_missing),
    );
    q_m["client_ip"] = json!("10.90.0.1");
    s.post(vec![
        ev(
            "boot-hl",
            11,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_missing,
                "previous_object": obj_t,
                "target_object": obj_t2,
                "seq_start": 11
            }),
        ),
        q_m,
        ev(
            "boot-hl",
            13,
            t0,
            "activation_completed",
            json!({
                "attempt_id": aid_missing,
                "previous_object": obj_t,
                "target_object": obj_t2,
                "seq_start": 11,
                "seq_end": 13
            }),
        ),
    ])
    .await;
    s.drain().await;

    let w_m = window_row(&s, aid_missing).await;
    assert_eq!(
        w_m["status"], "unavailable",
        "named bundle head missing from storage must remain unavailable: {w_m}"
    );
}

/// 33. SSD-less edges and edges with `versions.not_loaded.verdict_sets` do not consult the
/// verdict set: uncached live lookups and `not_loaded` verdict sets decide from the logged lookup
/// rather than raising false `transition_false_allow` or `transition_false_block` alerts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssd_less_and_not_loaded_verdict_sets_decide_from_live_lookup() {
    let s = Setup::new(None).await;
    // Its synchronous lookup provider renders once the edge has reported the module.
    s.edge.report_modules(&s.c).await;
    s.c.state.clock.pin(true);
    put_entity(
        &s.c,
        "lookup-providers",
        "q9",
        json!({
            "id": "q9",
            "name": "Quad9",
            "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
            "fail_mode": "open",
            "scope": {"exclude_bundles": [], "qtypes": ["A"]},
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400, "unknown_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-nl",
        json!({
            "id": "p-nl",
            "name": "NoSet",
            "allow": [],
            "block": ["b1"],
            "block_response": {"type": "nxdomain", "ttl": 10},
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "c-nl",
        json!({"id": "c-nl", "name": "c-nl", "profile": "p-nl", "source_ips": ["10.0.0.2/32"]}),
    )
    .await;

    save(&s.c, "f-sec", "||unrelated.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    publish_verdict_set(
        &s,
        "q9",
        &[
            ("set-blocks.example", Some("block")),
            ("set-cleans.example", Some("clean")),
        ],
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    save(&s.c, "f-sec", "||unrelated2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let cache_gen: String = s
        .scalar_core("SELECT cache_generation FROM lookup_providers WHERE id = 'q9'")
        .await;
    let set_obtained_str: String = s
        .scalar_core("SELECT obtained_at FROM lookup_verdicts WHERE provider_id = 'q9' AND name = 'set-blocks.example'")
        .await;
    let set_obtained: Timestamp = set_obtained_str.parse().unwrap();
    let older_at = set_obtained - jiff::SignedDuration::from_secs(60);
    let q_at = set_obtained + jiff::SignedDuration::from_secs(10);

    let aid = "dd00000000000001";
    let lookup_item = |verdict: &str, cached: bool, at: Timestamp| {
        json!([{
            "provider": "q9",
            "verdict": verdict,
            "cached": cached,
            "obtained_at": ts(at),
            "gen": cache_gen,
            "ms": 1,
            "timed_out": false,
            "retry": false
        }])
    };
    // (a) SSD-less edge WITHOUT `not_loaded`: set holds Block, live uncached lookup says Clean -> Equal.
    let mut q_live_clean = q_with(
        &s,
        "boot-nl",
        2,
        q_at,
        "p-nl",
        "set-blocks.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    q_live_clean["lookups"] = lookup_item("clean", false, q_at);
    // (b) SSD-less edge WITHOUT `not_loaded`: set holds Clean, live uncached lookup says Block -> Equal.
    let mut q_live_block = q_with(
        &s,
        "boot-nl",
        3,
        q_at,
        "p-nl",
        "set-cleans.example",
        "block",
        json!({"step": 4, "provider": "q9", "kind": "lookup", "stage": "query"}),
        Some(aid),
    );
    q_live_block["lookups"] = lookup_item("block", false, q_at);
    // (c) `versions.not_loaded.verdict_sets = ["q9"]` with older cached RAM Clean vs newer unloaded
    //     Block set -> set skipped, decided from logged RAM Clean -> Equal (no false allow).
    let mut q_not_loaded_ram = q_with(
        &s,
        "boot-nl",
        4,
        q_at,
        "p-nl",
        "set-blocks.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    q_not_loaded_ram["versions"]["not_loaded"] = json!({"verdict_sets": ["q9"]});
    q_not_loaded_ram["lookups"] = lookup_item("clean", true, older_at);
    // (d) `versions.not_loaded.verdict_sets = ["q9"]` with live uncached Block vs Clean set -> Equal.
    let mut q_not_loaded_live = q_with(
        &s,
        "boot-nl",
        5,
        q_at,
        "p-nl",
        "set-cleans.example",
        "block",
        json!({"step": 4, "provider": "q9", "kind": "lookup", "stage": "query"}),
        Some(aid),
    );
    q_not_loaded_live["versions"]["not_loaded"] = json!({"verdict_sets": ["q9"]});
    q_not_loaded_live["lookups"] = lookup_item("block", false, q_at);

    s.post(vec![
        ev(
            "boot-nl",
            1,
            q_at,
            "activation_started",
            json!({
                "attempt_id": aid,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 1
            }),
        ),
        q_live_clean,
        q_live_block,
        q_not_loaded_ram,
        q_not_loaded_live,
        ev(
            "boot-nl",
            6,
            q_at,
            "activation_completed",
            json!({
                "attempt_id": aid,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 1,
                "seq_end": 6
            }),
        ),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 4, "{w}");
    assert_eq!(w["determined_count"], 4, "{w}");
    assert_eq!(w["indeterminate_count"], 0, "{w}");
    assert_eq!(
        w["false_blocks"], 0,
        "set-less live blocks must not raise false blocks: {w}"
    );
    assert_eq!(
        w["false_allows"], 0,
        "set-less live/RAM allows must not raise false allows: {w}"
    );
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}
