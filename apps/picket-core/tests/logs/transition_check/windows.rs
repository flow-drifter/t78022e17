//! A window's verdict: false blocks and false allows raised with one-shot evidence, clean and
//! indeterminate-only windows, held queries judged by their attempt, reverted and failed reverts,
//! retries, `resume`, new boots, `start_from_disk`, late and spooled logs, and missing revisions.

use super::*;

/// 1. Degraded window raises `transition_false_block` for the ladder-stop case (step 2 allow in
/// both `O` and `T` with `skip_after_allow`, edge blocked at step 3 query stage), captures a
/// one-shot evidence snapshot in `alert_evidence` with zero rows in `alert_evidence_rules`, and
/// reports checked/determined/indeterminate counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn degraded_window_raises_false_block_with_oneshot_evidence() {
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
    build(&s.c, "allow-b").await.expect("allow head");
    put_entity(
        &s.c,
        "profiles",
        "p-tr",
        json!({"id": "p-tr", "name": "p-tr", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    // Publish T: adds another blocked domain while keeping allow-b allowing ok.ads.example.
    save(&s.c, "f-sec", "||ads.example^\n||extra.example^\n").await;
    build(&s.c, "b1").await.expect("b1 head T");
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "1111111111111111";
    let lines = vec![
        ev(
            "boot-1",
            10,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 10,
            }),
        ),
        q_with(
            &s,
            "boot-1",
            11,
            t0 + jiff::SignedDuration::from_millis(5),
            "p-tr",
            "ok.ads.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"}),
            Some(aid),
        ),
        ev(
            "boot-1",
            12,
            t0 + jiff::SignedDuration::from_millis(10),
            "activation_completed",
            json!({
                "attempt_id": aid,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 10,
                "seq_end": 12,
            }),
        ),
    ];
    s.post(lines).await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["close_reason"], "completed", "{w}");
    assert_eq!(w["checked_count"], 1, "{w}");
    assert_eq!(w["determined_count"], 1, "{w}");
    assert_eq!(w["indeterminate_count"], 0, "{w}");
    assert_eq!(w["false_blocks"], 1, "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");

    let fb = alerts_of_kind(&s, "transition_false_block").await;
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    assert!(fa.is_empty(), "{fa:?}");
    let (alert_id, _, details) = &fb[0];
    assert_eq!(details["attempt_id"], aid);
    assert_eq!(details["checked"], 1);
    assert_eq!(details["determined"], 1);
    assert_eq!(details["indeterminate"], 0);
    assert_eq!(details["false_blocks"], 1);
    assert_eq!(details["mixed_state"], false);

    // One-shot snapshot only: alert_evidence holds the record, alert_evidence_rules has 0 rows.
    assert_eq!(evidence_rules_count(&s).await, 0);
    let ev_view = evidence_of(&s, *alert_id).await;
    let items = ev_view["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{ev_view}");
    assert_eq!(items[0]["qname"], "ok.ads.example");
    assert_eq!(items[0]["attempt_id"], aid);
}

/// 2. False allow (both `O` and `T` block) and bad rewrite (rewrite neither `O` nor `T` produces)
/// both raise `transition_false_allow` with one-shot evidence and zero `alert_evidence_rules` rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn false_allow_and_bad_rewrite_raise_transition_false_allow() {
    let s = Setup::new(None).await;
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||rew.example^$dnsrewrite=192.0.2.1\n",
    )
    .await;
    build(&s.c, "b1").await.expect("b1 O");
    let (obj_o, _) = publish_now(&s).await;

    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||rew.example^$dnsrewrite=192.0.2.2\n",
    )
    .await;
    build(&s.c, "b1").await.expect("b1 T");
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "2222222222222222";
    let mut bad_rew = q_with(
        &s,
        "boot-1",
        22,
        t0 + jiff::SignedDuration::from_millis(6),
        "p1",
        "rew.example",
        "rewrite",
        json!({"step": 3, "bundle": "b1", "key": "rew.example", "kind": "subs", "stage": "query"}),
        Some(aid),
    );
    bad_rew["answers"] = json!(["192.0.2.99"]);

    let mut good_rew = q_with(
        &s,
        "boot-1",
        23,
        t0 + jiff::SignedDuration::from_millis(8),
        "p1",
        "rew.example",
        "rewrite",
        json!({"step": 3, "bundle": "b1", "key": "rew.example", "kind": "subs", "stage": "query"}),
        Some(aid),
    );
    good_rew["answers"] = json!(["192.0.2.2"]);

    let lines = vec![
        ev(
            "boot-1",
            20,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 20,
            }),
        ),
        q_with(
            &s,
            "boot-1",
            21,
            t0 + jiff::SignedDuration::from_millis(4),
            "p1",
            "ads.example",
            "allow",
            Value::Null,
            Some(aid),
        ),
        bad_rew,
        good_rew,
        ev(
            "boot-1",
            24,
            t0 + jiff::SignedDuration::from_millis(12),
            "activation_completed",
            json!({
                "attempt_id": aid,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 20,
                "seq_end": 24,
            }),
        ),
    ];
    s.post(lines).await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 3, "{w}");
    assert_eq!(w["determined_count"], 3, "{w}");
    assert_eq!(w["indeterminate_count"], 0, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(w["false_allows"], 2, "{w}");

    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let (alert_id, _, details) = &fa[0];
    assert_eq!(details["false_allows"], 2);
    assert_eq!(evidence_rules_count(&s).await, 0);
    let ev_view = evidence_of(&s, *alert_id).await;
    let items = ev_view["items"].as_array().unwrap();
    let mut names: Vec<&str> = items.iter().map(|i| i["qname"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["ads.example", "rew.example"]);
    let mut seqs: Vec<i64> = items.iter().map(|i| i["seq"].as_i64().unwrap()).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, vec![21, 22], "{ev_view}");
}

/// 3. Clean window (blocks and allows matching `O` or `T`, including per-endpoint verdict-set
/// heads) raises nothing; a verdict-set false allow where both `O` and `T` block raises
/// `transition_false_allow`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clean_window_including_verdict_set_heads_raises_nothing() {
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
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-vs",
        json!({
            "id": "p-vs",
            "name": "p-vs",
            "block": ["b1"],
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;

    // Revision O: b1 blocks old.example + shared.example; q9 verdict set blocks vs-old.example + vs-both.example.
    save(&s.c, "f-sec", "||old.example^\n||shared.example^\n").await;
    build(&s.c, "b1").await.expect("b1 O");
    publish_verdict_set(
        &s,
        "q9",
        &[
            ("vs-old.example", Some("block")),
            ("vs-new.example", Some("clean")),
            ("vs-both.example", Some("block")),
            ("ok.example", Some("clean")),
            ("old.example", Some("clean")),
            ("new.example", Some("clean")),
        ],
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    // Revision T: b1 blocks new.example + shared.example; q9 verdict set blocks vs-new.example + vs-both.example.
    save(&s.c, "f-sec", "||new.example^\n||shared.example^\n").await;
    build(&s.c, "b1").await.expect("b1 T");
    publish_verdict_set(
        &s,
        "q9",
        &[
            ("vs-old.example", Some("clean")),
            ("vs-new.example", Some("block")),
            ("vs-both.example", Some("block")),
        ],
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid_clean = "3333333333333331";
    let vs_reason = json!({"step": 4, "provider": "q9", "kind": "lookup", "stage": "query"});
    let b_reason = |k: &str| json!({"step": 3, "bundle": "b1", "key": k, "kind": "subs", "stage": "query"});

    let lines = vec![
        ev(
            "boot-1",
            100,
            t0,
            "activation_started",
            json!({"attempt_id": aid_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100}),
        ),
        q_with(
            &s,
            "boot-1",
            101,
            t0,
            "p-vs",
            "old.example",
            "block",
            b_reason("old.example"),
            Some(aid_clean),
        ),
        q_with(
            &s,
            "boot-1",
            102,
            t0,
            "p-vs",
            "old.example",
            "allow",
            Value::Null,
            Some(aid_clean),
        ),
        q_with(
            &s,
            "boot-1",
            103,
            t0,
            "p-vs",
            "new.example",
            "block",
            b_reason("new.example"),
            Some(aid_clean),
        ),
        q_with(
            &s,
            "boot-1",
            104,
            t0,
            "p-vs",
            "new.example",
            "allow",
            Value::Null,
            Some(aid_clean),
        ),
        q_with(
            &s,
            "boot-1",
            105,
            t0,
            "p-vs",
            "shared.example",
            "block",
            b_reason("shared.example"),
            Some(aid_clean),
        ),
        q_with(
            &s,
            "boot-1",
            106,
            t0,
            "p-vs",
            "ok.example",
            "allow",
            Value::Null,
            Some(aid_clean),
        ),
        q_with(
            &s,
            "boot-1",
            107,
            t0,
            "p-vs",
            "vs-old.example",
            "block",
            vs_reason.clone(),
            Some(aid_clean),
        ),
        q_with(
            &s,
            "boot-1",
            108,
            t0,
            "p-vs",
            "vs-old.example",
            "allow",
            Value::Null,
            Some(aid_clean),
        ),
        q_with(
            &s,
            "boot-1",
            109,
            t0,
            "p-vs",
            "vs-new.example",
            "block",
            vs_reason,
            Some(aid_clean),
        ),
        ev(
            "boot-1",
            110,
            t0,
            "activation_completed",
            json!({"attempt_id": aid_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100, "seq_end": 110}),
        ),
        // Second window: vs-both.example is blocked in BOTH verdict sets, yet allowed.
        ev(
            "boot-1",
            120,
            t0,
            "activation_started",
            json!({"attempt_id": "3333333333333332", "previous_object": obj_o, "target_object": obj_t, "seq_start": 120}),
        ),
        q_with(
            &s,
            "boot-1",
            121,
            t0,
            "p-vs",
            "vs-both.example",
            "allow",
            Value::Null,
            Some("3333333333333332"),
        ),
        ev(
            "boot-1",
            122,
            t0,
            "activation_completed",
            json!({"attempt_id": "3333333333333332", "previous_object": obj_o, "target_object": obj_t, "seq_start": 120, "seq_end": 122}),
        ),
    ];
    s.post(lines).await;
    s.drain().await;

    let wc = window_row(&s, aid_clean).await;
    assert_eq!(wc["status"], "checked", "{wc}");
    assert_eq!(wc["checked_count"], 9, "{wc}");
    assert_eq!(wc["determined_count"], 9, "{wc}");
    assert_eq!(wc["indeterminate_count"], 0, "{wc}");
    assert_eq!(wc["false_blocks"], 0, "{wc}");
    assert_eq!(wc["false_allows"], 0, "{wc}");

    let wm = window_row(&s, "3333333333333332").await;
    assert_eq!(wm["false_allows"], 1, "{wm}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    assert_eq!(fa[0].2["attempt_id"], "3333333333333332");
}

/// A name under one of the profile's forward zones goes to that zone's servers whatever the lists hold: its
/// answer is no false allow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_under_a_forward_zone_raises_nothing() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    s.c.state.clock.pin(true);
    let up = json!({"id": "up", "name": "up", "protocol": "udp", "ip": "127.0.0.1", "port": 53, "operator": "local"});
    put_entity(&s.c, "upstreams", "up", up).await;
    let group = json!({"id": "inside", "name": "inside", "upstreams": ["up"]});
    put_entity(&s.c, "upstream-groups", "inside", group).await;
    let zone = json!({"id": "home", "zone": "home.example", "group": "inside"});
    put_entity(&s.c, "forward-zones", "home", zone).await;
    let profile = json!({"id": "p-z", "name": "p-z", "block": ["b1"], "forward_zones": ["home"]});
    put_entity(&s.c, "profiles", "p-z", profile).await;
    save(&s.c, "f-sec", "||home.example^\n||athome.example^\n").await;
    build(&s.c, "b1").await.expect("b1 O");
    let (obj_o, _) = publish_now(&s).await;
    save(
        &s.c,
        "f-sec",
        "||home.example^\n||athome.example^\n||extra.example^\n",
    )
    .await;
    build(&s.c, "b1").await.expect("b1 T");
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = s.c.state.clock.now() - jiff::SignedDuration::from_secs(30);
    let mut seen = vec![];
    for (seq, aid, name) in [
        (10, "4444444444444441", "home.example"),
        (20, "4444444444444442", "nas.home.example"),
        (30, "4444444444444443", "athome.example"),
    ] {
        let about = |end: Option<u64>| json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": seq, "seq_end": end});
        let answered = q_with(
            &s,
            "boot-1",
            seq + 1,
            t0,
            "p-z",
            name,
            "allow",
            Value::Null,
            Some(aid),
        );
        s.post(vec![
            ev("boot-1", seq, t0, "activation_started", about(None)),
            answered,
            ev(
                "boot-1",
                seq + 2,
                t0,
                "activation_completed",
                about(Some(seq + 2)),
            ),
        ])
        .await;
        s.drain().await;
        let w = window_row(&s, aid).await;
        assert_eq!(
            (&w["status"], &w["checked_count"]),
            (&json!("checked"), &json!(1)),
            "{w}"
        );
        seen.push((w["indeterminate_count"].clone(), w["false_allows"].clone()));
    }
    let forwarded = (json!(1), json!(0));
    assert_eq!(seen, [forwarded.clone(), forwarded, (json!(0), json!(1))]);
}

/// 4. Window containing only indeterminate records (covering all 6 categories) raises no alerts
/// and counts every record under `indeterminate_count`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn indeterminate_only_window_raises_nothing_and_counts_separately() {
    let s = Setup::new(None).await;
    // Its synchronous lookup provider renders once the edge has reported the module.
    s.edge.report_modules(&s.c).await;
    s.c.state.clock.pin(true);
    manual_feed(&s.c, "f-cold", json!({"category": "security"})).await;
    save(&s.c, "f-cold", "||coldblock.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-cold",
        json!({"id": "b-cold", "name": "b-cold", "feeds": [{"feed": "f-cold", "tier": "cold"}]}),
    )
    .await;
    build(&s.c, "b-cold").await.expect("b-cold head");
    put_entity(
        &s.c,
        "lookup-providers",
        "q9",
        json!({
            "id": "q9",
            "name": "Q9",
            "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-ind",
        json!({
            "id": "p-ind",
            "name": "p-ind",
            "block": ["b1", "b-cold"],
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;
    publish_verdict_set(&s, "q9", &[("known.example", Some("clean"))]).await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||extra.example^\n").await;
    build(&s.c, "b1").await.expect("b1 T");
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "4444444444444444";

    // (1) Query-stage block where neither O nor T stops the ladder at step 2 (no upstream answer).
    let r_qblock = q_with(
        &s,
        "boot-1",
        201,
        t0,
        "p1",
        "unlisted.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "unlisted.example", "kind": "subs", "stage": "query"}),
        Some(aid),
    );
    // (2) Unlogged live before_answer provider verdict (name not in verdict set and not in lookups).
    let r_live_lookup = q_with(
        &s,
        "boot-1",
        202,
        t0,
        "p-ind",
        "uncached-live.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    // (3) temp_allowed: true on an allow for a name blocked in both O and T.
    let mut r_temp_allowed = q_with(
        &s,
        "boot-1",
        203,
        t0,
        "p1",
        "ads.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    r_temp_allowed["temp_allowed"] = json!(true);
    // (4) cold_unchecked hitting a cold key in b-cold.
    let mut r_cold = q_with(
        &s,
        "boot-1",
        204,
        t0,
        "p-ind",
        "coldblock.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    r_cold["cold_unchecked"] = json!(["b-cold"]);
    // The same for a value of the answer: its alias is the cold key.
    let mut r_cold_alias = q_with(
        &s,
        "boot-1",
        213,
        t0,
        "p-ind",
        "known.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    r_cold_alias["cold_unchecked"] = json!(["b-cold"]);
    r_cold_alias["cname"] = json!(["coldblock.example"]);
    // (5) Non-bundle outcomes: forward, local, temp_allow, servfail, refused, ANY.
    let r_fwd = q_with(
        &s,
        "boot-1",
        205,
        t0,
        "p1",
        "ads.example",
        "allow",
        json!({"step": 0, "kind": "forward"}),
        Some(aid),
    );
    let r_local = q_with(
        &s,
        "boot-1",
        206,
        t0,
        "p1",
        "ads.example",
        "allow",
        json!({"step": 0, "kind": "local"}),
        Some(aid),
    );
    let r_ta = q_with(
        &s,
        "boot-1",
        207,
        t0,
        "p1",
        "ads.example",
        "allow",
        json!({"step": 1, "kind": "temp_allow"}),
        Some(aid),
    );
    let r_sf = q_with(
        &s,
        "boot-1",
        208,
        t0,
        "p1",
        "ads.example",
        "servfail",
        Value::Null,
        Some(aid),
    );
    let r_ref = q_with(
        &s,
        "boot-1",
        209,
        t0,
        "p1",
        "ads.example",
        "refused",
        Value::Null,
        Some(aid),
    );
    let mut r_any = q_with(
        &s,
        "boot-1",
        210,
        t0,
        "p1",
        "ads.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    r_any["qtype"] = json!("ANY");
    // (6) truncated: true and answer_missing (via missing `answer` record reference).
    let mut r_trunc = q_with(
        &s,
        "boot-1",
        211,
        t0,
        "p1",
        "ads.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    r_trunc["truncated"] = json!(true);
    let mut r_ans_miss = q_with(
        &s,
        "boot-1",
        212,
        t0,
        "p1",
        "ads.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    r_ans_miss["answer_id"] = json!("aaaaaaaaaaaaaaaa");

    let lines = vec![
        ev(
            "boot-1",
            200,
            t0,
            "activation_started",
            json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 200}),
        ),
        r_qblock,
        r_live_lookup,
        r_temp_allowed,
        r_cold,
        r_fwd,
        r_local,
        r_ta,
        r_sf,
        r_ref,
        r_any,
        r_trunc,
        r_ans_miss,
        r_cold_alias,
        ev(
            "boot-1",
            214,
            t0,
            "activation_completed",
            json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 200, "seq_end": 214}),
        ),
    ];
    s.post(lines).await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 13, "{w}");
    assert_eq!(w["determined_count"], 0, "{w}");
    assert_eq!(w["indeterminate_count"], 13, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}

/// 5. A held query carrying attempt 1's snapshot `attempt_id` that is logged inside attempt 2's
/// sequence range is judged against attempt 1's `(O1, T1)`, not attempt 2's `(T1, T2)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_query_is_judged_by_its_snapshot_attempt_id_not_seq_range() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-h",
        json!({"id": "p-h", "name": "p-h", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;

    // O1: only-o1.example blocked; ok-t2.example allowed at step 2.
    save(&s.c, "f-allow", "||ok-t2.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-o1.example^\n||ok-t2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o1, _) = publish_now(&s).await;

    // T1: both only-o1.example and ok-t2.example allowed at step 2.
    save(&s.c, "f-allow", "||only-o1.example^\n||ok-t2.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t1, _) = publish_next(&s, &obj_o1).await;

    // T2: only-o1.example still allowed at step 2; ok-t2.example now blocked (allow removed).
    save(&s.c, "f-allow", "||only-o1.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid1 = "5555555555555551";
    let aid2 = "5555555555555552";
    let lines = vec![
        ev(
            "boot-1",
            10,
            t0,
            "activation_started",
            json!({"attempt_id": aid1, "previous_object": obj_o1, "target_object": obj_t1, "seq_start": 10}),
        ),
        ev(
            "boot-1",
            20,
            t0,
            "activation_completed",
            json!({"attempt_id": aid1, "previous_object": obj_o1, "target_object": obj_t1, "seq_start": 10, "seq_end": 20}),
        ),
        ev(
            "boot-1",
            21,
            t0,
            "activation_started",
            json!({"attempt_id": aid2, "previous_object": obj_t1, "target_object": obj_t2, "seq_start": 21}),
        ),
        // Logged at seq 25 (inside aid2's seq range!) with attempt_id = aid1:
        // only-o1.example blocked -> valid under O1 (so clean under aid1; would be false block under aid2!).
        q_with(
            &s,
            "boot-1",
            25,
            t0,
            "p-h",
            "only-o1.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "only-o1.example", "kind": "subs", "stage": "query"}),
            Some(aid1),
        ),
        // Logged at seq 26 (inside aid2's seq range!) with attempt_id = aid1:
        // ok-t2.example blocked -> false block under aid1 (allowed in both O1 and T1; would be valid under aid2!).
        q_with(
            &s,
            "boot-1",
            26,
            t0,
            "p-h",
            "ok-t2.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "ok-t2.example", "kind": "subs", "stage": "query"}),
            Some(aid1),
        ),
        ev(
            "boot-1",
            30,
            t0,
            "activation_completed",
            json!({"attempt_id": aid2, "previous_object": obj_t1, "target_object": obj_t2, "seq_start": 21, "seq_end": 30}),
        ),
    ];
    s.post(lines).await;
    s.drain().await;

    let w1 = window_row(&s, aid1).await;
    let w2 = window_row(&s, aid2).await;
    assert_eq!(w2["checked_count"], 0, "aid2 should see neither held query: {w2}");
    assert_eq!(
        w1["checked_count"], 2,
        "aid1 should judge both held queries: {w1}"
    );
    assert_eq!(w1["determined_count"], 2, "{w1}");
    assert_eq!(w1["false_blocks"], 1, "{w1}");

    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    assert_eq!(fb[0].2["attempt_id"], aid1);
    let ev_view = evidence_of(&s, fb[0].0).await;
    assert_eq!(ev_view["items"].as_array().unwrap().len(), 1);
    assert_eq!(ev_view["items"][0]["qname"], "ok-t2.example");
}

/// 6. Reverted attempt (`activation_reverted`) judges queries under `attempt_id` against `(O, T)`
/// so a block only `T` gives raises nothing; queries after `activation_reverted` without
/// `attempt_id` belong to no window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverted_attempt_judges_against_o_and_t_and_post_revert_belongs_to_no_window() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-rev",
        json!({"id": "p-rev", "name": "p-rev", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;

    save(&s.c, "f-allow", "||only-t.example^\n||always-ok.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t.example^\n||always-ok.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    // T blocks only-t.example (removes it from allow-b).
    save(&s.c, "f-allow", "||always-ok.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "6666666666666666";
    let lines = vec![
        ev(
            "boot-1",
            10,
            t0,
            "activation_started",
            json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10}),
        ),
        // Logged during revert with attempt_id: only T blocks it -> clean.
        q_with(
            &s,
            "boot-1",
            11,
            t0,
            "p-rev",
            "only-t.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "only-t.example", "kind": "subs", "stage": "query"}),
            Some(aid),
        ),
        ev(
            "boot-1",
            12,
            t0,
            "activation_reverted",
            json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 12}),
        ),
        // After revert, no attempt_id -> belongs to no window.
        q_with(
            &s,
            "boot-1",
            13,
            t0,
            "p-rev",
            "always-ok.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "always-ok.example", "kind": "subs", "stage": "query"}),
            None,
        ),
    ];
    s.post(lines).await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["close_reason"], "reverted", "{w}");
    assert_eq!(w["checked_count"], 1, "{w}");
    assert_eq!(w["determined_count"], 1, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}

/// 7. Failed revert (`activation_failed` with `published: true`) keeps the window open until the
/// next `activation_started`; `T1`'s manifest, config, bundle head, and verdict-set head stay
/// pinned through `EdgesRetention`, `BundleRetention`, and `SetRetention`; an `after_degraded`
/// attempt `(O, T2)` classifies a block only `T1` gives as `mixed_state: true` naming `T1`; once
/// checked, the pin is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_revert_keeps_open_after_degraded_classifies_mixed_state_and_pins_t1_through_retention() {
    let s = Setup::new(None).await;
    // Its synchronous lookup provider renders once the edge has reported the module.
    s.edge.report_modules(&s.c).await;
    s.c.state.clock.pin(true);
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "lookup-providers",
        "q9",
        json!({
            "id": "q9",
            "name": "Q9",
            "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-mix",
        json!({
            "id": "p-mix",
            "name": "p-mix",
            "allow": ["allow-b"],
            "block": ["b1"],
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;

    // O: only-t1.example allowed at step 2.
    save(&s.c, "f-allow", "||only-t1.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t1.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    publish_verdict_set(&s, "q9", &[("v0.example", Some("clean"))]).await;
    let (obj_o, _) = publish_now(&s).await;

    // T1: only-t1.example NOT in allow-b (so T1 blocks it!), unique b1 head & unique q9 head.
    save(&s.c, "f-allow", "||unrelated-t1.example^\n").await;
    let allow_t1 = build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t1.example^\n||marker-t1.example^\n").await;
    let b1_t1 = build(&s.c, "b1").await.unwrap();
    let vs_t1 = publish_verdict_set(&s, "q9", &[("vt1.example", Some("block"))]).await;
    let (obj_t1, cfg_t1) = publish_next(&s, &obj_o).await;

    // T2: only-t1.example allowed again at step 2 (so neither O nor T2 blocks it!), new heads.
    save(&s.c, "f-allow", "||only-t1.example^\n||unrelated-t2.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t1.example^\n||marker-t2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    publish_verdict_set(&s, "q9", &[("vt2.example", Some("block"))]).await;
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid1 = "7777777777777771";
    s.post(vec![
        ev(
            "boot-1",
            10,
            t0,
            "activation_started",
            json!({"attempt_id": aid1, "previous_object": obj_o, "target_object": obj_t1, "seq_start": 10}),
        ),
        ev(
            "boot-1",
            11,
            t0,
            "activation_failed",
            json!({
                "attempt_id": aid1,
                "previous_object": obj_o,
                "target_object": obj_t1,
                "seq_start": 10,
                "seq_end": 11,
                "published": true,
                "bundle": "b1",
                "head": short(&b1_t1),
                "stage": "fetch",
                "reason": "simulated revert failure",
            }),
        ),
    ])
    .await;
    s.drain().await;

    // Failed revert with published == true keeps aid1 open!
    let w1 = window_row(&s, aid1).await;
    assert_eq!(w1["status"], "open", "{w1}");

    // Age T1's manifest, config, bundle versions, and verdict sets well past every retention window.
    let ancient = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 30)));
    let a2 = ancient.clone();
    s.c.state
        .db
        .write(move |c| {
            c.execute("UPDATE edge_manifests SET published_at = ?1", [&a2])?;
            c.execute(
                "UPDATE edge_configs SET published_at = ?1, last_used_at = ?1",
                [&a2],
            )?;
            c.execute(
                "UPDATE bundle_versions SET published_at = ?1, last_used_at = NULL",
                [&a2],
            )?;
            c.execute(
                "UPDATE verdict_sets SET published_at = ?1, superseded_at = ?1, last_used_at = NULL",
                [&a2],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // Run all three retention hooks while aid1 is still open (pinning T1).
    run_hook(&s, &EdgesRetention::of(&s.c.state)).await;
    run_hook(&s, &BundleRetention::of(&s.c.state)).await;
    run_hook(&s, &verdict_sets::SetRetention::of(&s.c.state)).await;

    let t1_present: (i64, i64, i64, i64, i64) = {
        let (mo, co, bh, ah, vh) = (
            obj_t1.clone(),
            cfg_t1.clone(),
            b1_t1.clone(),
            allow_t1.clone(),
            vs_t1.clone(),
        );
        s.c.state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>((
                    c.query_row(
                        "SELECT count(*) FROM edge_manifests WHERE manifest_id = ?1",
                        [mo],
                        |r| r.get(0),
                    )?,
                    c.query_row(
                        "SELECT count(*) FROM edge_configs WHERE config_id = ?1",
                        [co],
                        |r| r.get(0),
                    )?,
                    c.query_row(
                        "SELECT count(*) FROM bundle_versions WHERE head_id = ?1",
                        [bh],
                        |r| r.get(0),
                    )?,
                    c.query_row(
                        "SELECT count(*) FROM bundle_versions WHERE head_id = ?1",
                        [ah],
                        |r| r.get(0),
                    )?,
                    c.query_row(
                        "SELECT count(*) FROM verdict_sets WHERE head_id = ?1",
                        [vh],
                        |r| r.get(0),
                    )?,
                ))
            })
            .await
            .unwrap()
    };
    assert_eq!(
        t1_present,
        (1, 1, 1, 1, 1),
        "T1's manifest, config, bundle heads, and verdict-set head must stay pinned through retention"
    );

    // Now start an after_degraded attempt (O -> T2): it closes aid1 and carries T1 as leftover!
    let aid2 = "7777777777777772";
    s.post(vec![
        ev(
            "boot-1",
            20,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid2,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "seq_start": 20,
                "mode": "after_degraded",
            }),
        ),
        q_with(
            &s,
            "boot-1",
            21,
            t0,
            "p-mix",
            "only-t1.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "only-t1.example", "kind": "subs", "stage": "query"}),
            Some(aid2),
        ),
        ev(
            "boot-1",
            22,
            t0,
            "activation_completed",
            json!({
                "attempt_id": aid2,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "seq_start": 20,
                "seq_end": 22,
            }),
        ),
    ])
    .await;
    s.drain().await;

    let w1 = window_row(&s, aid1).await;
    let w2 = window_row(&s, aid2).await;
    assert_eq!(w1["status"], "checked", "{w1}");
    assert_eq!(w1["close_reason"], "superseded_start", "{w1}");
    assert_eq!(w2["status"], "checked", "{w2}");
    assert_eq!(w2["kind"], "after_degraded", "{w2}");
    assert_eq!(w2["false_blocks"], 1, "{w2}");

    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    let (_, title, details) = &fb[0];
    assert!(title.contains("mixed-state"), "{title}");
    assert_eq!(details["mixed_state"], true, "{details}");
    let leftovers: Vec<&str> = details["leftover_revisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(leftovers, vec![obj_t1.as_str()], "{details}");

    // Once checked, T1 is no longer pinned by any open/pending activation window.
    let cutoff = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 90)));
    let pinned =
        s.c.state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(picket_core::logs::transition_check::pinned_revisions(c, &cutoff)?)
            })
            .await
            .unwrap();
    assert!(!pinned.manifests.contains(&obj_t1), "pin released after check");
    assert!(!pinned.bundles.contains(&("b1".into(), b1_t1)));
    assert!(!pinned.verdict_sets.contains(&("q9".into(), vs_t1)));
}

/// 8. Retries open their own window (`failed_before_publish` closes unpublished failures), `resume`
/// is judged against `(O, T)` without mixed-state classification, a new `boot` (both via `hello`
/// and via a newer-boot log batch) closes earlier boots' open windows (`new_boot`), and
/// `start_from_disk` (`activation_unstaged`) is judged against `O` alone with mixed-state
/// classification for leftover revisions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_resume_new_boot_and_start_from_disk() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-rr",
        json!({"id": "p-rr", "name": "p-rr", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;

    // O: only-t.example allowed at step 2.
    save(&s.c, "f-allow", "||only-t.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    // T: only-t.example blocked (removed from allow-b).
    save(&s.c, "f-allow", "||other.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(60);

    // (a) Retry after failed_before_publish + resume mode.
    let aid_fail = "8888888888888881";
    let aid_resume = "8888888888888882";
    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid_fail, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        ev("boot-1", 11, t0, "activation_failed", json!({"attempt_id": aid_fail, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 11, "published": false, "stage": "fetch", "reason": "503"})),
        ev("boot-1", 12, t0, "activation_started", json!({"attempt_id": aid_resume, "previous_object": obj_o, "target_object": obj_t, "seq_start": 12, "mode": "resume"})),
        q_with(&s, "boot-1", 13, t0, "p-rr", "only-t.example", "block", json!({"step": 3, "bundle": "b1", "key": "only-t.example", "kind": "subs", "stage": "query"}), Some(aid_resume)),
        ev("boot-1", 14, t0, "activation_completed", json!({"attempt_id": aid_resume, "previous_object": obj_o, "target_object": obj_t, "seq_start": 12, "seq_end": 14})),
    ])
    .await;
    s.drain().await;

    let wf = window_row(&s, aid_fail).await;
    assert_eq!(wf["status"], "checked", "{wf}");
    assert_eq!(wf["close_reason"], "failed_before_publish", "{wf}");
    let wr = window_row(&s, aid_resume).await;
    assert_eq!(wr["status"], "checked", "{wr}");
    assert_eq!(wr["kind"], "resume", "{wr}");
    assert_eq!(wr["false_blocks"], 0, "{wr}");

    // (b) Open window on boot-1 closed by a newer boot arriving via a log batch.
    let aid_b1_open = "8888888888888883";
    s.post(vec![ev(
        "boot-1",
        20,
        t0,
        "activation_started",
        json!({"attempt_id": aid_b1_open, "previous_object": obj_o, "target_object": obj_t, "seq_start": 20}),
    )])
    .await;
    s.drain().await;
    assert_eq!(window_row(&s, aid_b1_open).await["status"], "open");

    let t1 = t0 + jiff::SignedDuration::from_secs(10);
    s.post(vec![q_with(
        &s,
        "boot-2",
        1,
        t1,
        "p-rr",
        "only-t.example",
        "allow",
        Value::Null,
        None,
    )])
    .await;
    s.drain().await;
    let wb1 = window_row(&s, aid_b1_open).await;
    assert_eq!(wb1["status"], "checked", "{wb1}");
    assert_eq!(wb1["close_reason"], "new_boot", "{wb1}");

    // (c) Open window on boot-2 closed by a new boot arriving via WebSocket `hello`.
    let aid_b2_open = "8888888888888884";
    s.post(vec![ev(
        "boot-2",
        10,
        t1,
        "activation_started",
        json!({"attempt_id": aid_b2_open, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10}),
    )])
    .await;
    s.drain().await;
    assert_eq!(window_row(&s, aid_b2_open).await["status"], "open");

    let (_ws, _welcome) = s.edge.session(hello("boot-3")).await;
    s.drain().await;
    let wb2 = window_row(&s, aid_b2_open).await;
    assert_eq!(wb2["status"], "checked", "{wb2}");
    assert_eq!(wb2["close_reason"], "new_boot", "{wb2}");

    // (d) start_from_disk (`activation_unstaged`) judged against O alone with leftover T.
    let t2 = t1 + jiff::SignedDuration::from_secs(10);
    let aid_disk = "8888888888888885";
    s.post(vec![
        ev(
            "boot-3",
            5,
            t2,
            "activation_unstaged",
            json!({
                "reason": "start_from_disk",
                "attempt_id": aid_disk,
                "previous_object": obj_o,
                "leftover_objects": [obj_t],
                "seq_start": 5,
            }),
        ),
        // Blocked by leftover T, while O allows it at step 2 -> transition_false_block with mixed_state.
        q_with(
            &s,
            "boot-3",
            6,
            t2,
            "p-rr",
            "only-t.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "only-t.example", "kind": "subs", "stage": "query"}),
            Some(aid_disk),
        ),
        ev(
            "boot-3",
            7,
            t2,
            "activation_completed",
            json!({"attempt_id": aid_disk, "previous_object": obj_o, "seq_start": 5, "seq_end": 7}),
        ),
    ])
    .await;
    s.drain().await;

    let wd = window_row(&s, aid_disk).await;
    assert_eq!(wd["status"], "checked", "{wd}");
    assert_eq!(wd["kind"], "start_from_disk", "{wd}");
    assert_eq!(wd["false_blocks"], 1, "{wd}");
    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    assert_eq!(fb[0].2["window_kind"], "start_from_disk");
    assert_eq!(fb[0].2["mixed_state"], true);
    assert_eq!(fb[0].2["leftover_revisions"], json!([obj_t]));
}

/// 9. Spooled and late logs arriving after a window was already checked (and persisted across a
/// simulated restart) re-mark the persisted window dirty and trigger a fresh check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_and_spooled_logs_after_restart_match_persisted_window() {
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
        "p-late",
        json!({"id": "p-late", "name": "p-late", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||late2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "9999999999999999";

    // First batch: only boundary events (the query log is still spooled on the edge).
    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        ev("boot-1", 20, t0, "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 20})),
    ])
    .await;
    s.drain().await;

    let w_before = window_row(&s, aid).await;
    assert_eq!(w_before["status"], "checked", "{w_before}");
    assert_eq!(w_before["checked_count"], 0, "{w_before}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());

    // Simulate a core restart by clearing in-memory replay caches before the spooled batch arrives.
    s.c.state.analysis.caches.clear();

    // Second batch: spooled query arrives late carrying `attempt_id`.
    s.post(vec![q_with(
        &s,
        "boot-1",
        15,
        t0,
        "p-late",
        "ok.ads.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"}),
        Some(aid),
    )])
    .await;
    s.drain().await;

    let w_after = window_row(&s, aid).await;
    assert_eq!(w_after["status"], "checked", "{w_after}");
    assert_eq!(w_after["checked_count"], 1, "{w_after}");
    assert_eq!(w_after["false_blocks"], 1, "{w_after}");
    assert_eq!(alerts_of_kind(&s, "transition_false_block").await.len(), 1);
}

/// 10. A missing revision (manifest or bundle head absent from storage) marks the window
/// `unavailable` and raises no false transition alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_revision_marks_window_unavailable_without_false_alert() {
    let s = Setup::new(None).await;
    let (obj_o, _) = publish_now(&s).await;
    let missing_t = "a".repeat(64);
    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "aaaaaaaaaaaaaaaa";

    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": missing_t, "seq_start": 10})),
        q_with(&s, "boot-1", 11, t0, "p1", "ads.example", "allow", Value::Null, Some(aid)),
        ev("boot-1", 12, t0, "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": missing_t, "seq_start": 10, "seq_end": 12})),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "unavailable", "{w}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}
