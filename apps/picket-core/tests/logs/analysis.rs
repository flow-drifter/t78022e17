//! Logs, attribution and the checks that read logged queries (core.md §6, §9, §10, §12;
//! build-and-test.md §5 rows "Attribution", "Wire check", "Trial bundles", the retro-match parts
//! of "Re-checks and retro-match" and the feed parts of "Block alerts").
//!
//! Each test starts a core with manual feeds in a block bundle and a trial bundle, profiles that
//! enforce or trial them, and a registered edge whose published config the records name; records
//! go in through `POST /v1/logs`. The background analysis is paused, so each test runs the
//! analysis itself ([`picket_core::logs::analysis::drain`]) and sees every result.

use crate::common;

use base64::Engine;
use common::bundles::{build, get, manual_feed, put_entity, save, ui, wait};
use common::logs::{Setup, answer_record, answer_wire, run_retention, service_response, short, ts};
use common::unifi::list_clients;
use jiff::Timestamp;
use reqwest::Method;
use serde_json::{Value, json};

/// Attribution (core.md §6 steps 1–4): each role, the self-check, an unavailable version, a
/// response-phase block, per-feed hit counters, `last_hit_at`, and `category_blocked` with its
/// evidence; the query-log API shows it all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attribution_roles_self_check_and_block_alerts() {
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let mut gone = s.block("b-1", 5, now, "gone.example", "gone.example");
    gone["versions"]["bundles"]["b1"] = json!("deadbeefdeadbeef");
    let mut foreign = s.block("b-1", 8, now, "foreign.example", "foreign.example");
    foreign["versions"]["config"] = json!("feedfacefeedface");
    let mut resp = s.q(
        "b-1",
        4,
        now,
        "cdn.example",
        "block",
        json!({"step": 5, "bundle": "b1", "key": "198.51.100.7", "kind": "ip", "stage": "answer_ip",
               "value": "198.51.100.7"}),
    );
    resp["answers"] = json!(["198.51.100.7", "192.0.2.80"]);
    let mut blocked = s.block("b-1", 1, now, "ads.example", "ads.example");
    let trace = json!({"spans":[{"id":0,"operation":"query_filter","outcome":"block","start_us":1,"duration_us":5}],"truncated":false});
    blocked["us"]["trace"] = trace.clone();
    s.post(vec![
        blocked,
        s.q(
            "b-1",
            2,
            now,
            "tracker.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "tracker.example", "kind": "exact", "stage": "query"}),
        ),
        // Logged as decided by b1, but nothing in b1 matches: a self-check mismatch.
        s.block("b-1", 3, now, "clean.example", "clean.example"),
        resp,
        gone,
        // Not decided by a rule: no attribution.
        s.q("b-1", 6, now, "plain.example", "allow", Value::Null),
        foreign,
    ])
    .await;
    assert_eq!(s.drain().await, 7);

    // Roles: decisive, also matched, overridden by $badfilter.
    let (st, page) = get(&s.c, "/logs?qname=ads.example&match=exact").await;
    assert_eq!(st, 200, "{page}");
    let id = page["items"][0]["id"].as_str().unwrap().to_string();
    // Bounds past the end of the timestamp range (a date picker's 9999-12-31) are its end; a
    // form chrono refused stays refused.
    let (st, far) = get(
        &s.c,
        "/logs?qname=ads.example&match=exact&to=9999-12-31T23:59:00.000Z",
    )
    .await;
    assert_eq!(st, 200, "{far}");
    assert_eq!(far["items"][0]["id"].as_str(), Some(id.as_str()), "{far}");
    // As a start it is read, and is after now: a reversed range.
    let (st, none) = get(
        &s.c,
        "/logs?qname=ads.example&match=exact&from=9999-12-31T23:59:00.000Z",
    )
    .await;
    assert_eq!(st, 400, "{none}");
    assert_eq!(none["error"]["message"], "from must be before to", "{none}");
    let (st, bad) = get(&s.c, "/logs?qname=ads.example&match=exact&to=2026-11-13T10:22Z").await;
    assert_eq!(st, 400, "{bad}");
    let (st, d) = get(&s.c, &format!("/logs/{id}")).await;
    assert_eq!(st, 200, "{d}");
    assert_eq!(d["trace"], trace);
    assert_eq!(d["attribution"]["state"], "complete", "{d}");
    assert_eq!(d["attribution"]["self_check"], "ok", "{d}");
    let roles: Vec<(String, String)> = d["attribution"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["feed"].as_str().unwrap().into(),
                m["role"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert!(
        roles.contains(&("f-sec".into(), "decisive".into()))
            || roles.contains(&("f-priv".into(), "decisive".into())),
        "{roles:?}"
    );
    assert_eq!(roles.len(), 2, "both feeds' rules are found: {roles:?}");
    assert!(roles.iter().any(|(_, r)| r == "also_matched"), "{roles:?}");
    let m0 = &d["attribution"]["matches"][0];
    assert_eq!(m0["text"], "||ads.example^");
    assert_eq!(m0["format"], "adblock");
    assert!(m0["line"].as_i64().is_some());

    let (_, page) = get(&s.c, "/logs?qname=tracker.example&match=exact").await;
    let id = page["items"][0]["id"].as_str().unwrap().to_string();
    let (_, d) = get(&s.c, &format!("/logs/{id}")).await;
    let ms = d["attribution"]["matches"].as_array().unwrap();
    let decisive: Vec<&Value> = ms.iter().filter(|m| m["role"] == "decisive").collect();
    assert_eq!(decisive.len(), 1, "{d}");
    assert_eq!(decisive[0]["text"], "|tracker.example^");
    let over: Vec<&Value> = ms.iter().filter(|m| m["role"] == "overridden").collect();
    assert_eq!(over.len(), 1, "{d}");
    assert_eq!(over[0]["text"], "||tracker.example^");
    assert_eq!(over[0]["by"], "badfilter");

    // The response-phase block: the address rule decides at stage answer_ip.
    let (_, page) = get(&s.c, "/logs?qname=cdn.example&match=exact").await;
    let id = page["items"][0]["id"].as_str().unwrap().to_string();
    let (_, d) = get(&s.c, &format!("/logs/{id}")).await;
    let ms = d["attribution"]["matches"].as_array().unwrap();
    assert!(
        ms.iter()
            .any(|m| m["role"] == "decisive" && m["stage"] == "answer_ip" && m["text"] == "||198.51.100.7^"),
        "{d}"
    );
    assert_eq!(d["attribution"]["self_check"], "ok", "{d}");

    // Self-check (step 4).
    let a = s
        .alert(&format!("attribution_mismatch:{}:b1", s.edge.id))
        .await
        .expect("mismatch alert");
    assert_eq!(a["details"]["qname"], "clean.example");
    // A version that is gone: unavailable, an alert once per edge and version, no self-check.
    let (_, page) = get(&s.c, "/logs?qname=gone.example&match=exact").await;
    let id = page["items"][0]["id"].as_str().unwrap().to_string();
    let (_, d) = get(&s.c, &format!("/logs/{id}")).await;
    assert_eq!(d["attribution"]["state"], "unavailable", "{d}");
    assert_eq!(d["attribution"]["self_check"], "skipped");
    assert!(d["attribution"]["matches"].as_array().unwrap().is_empty());
    let key = format!("attribution_unavailable:{}:b1:deadbeefdeadbeef", s.edge.id);
    assert_eq!(s.alert(&key).await.expect("unavailable alert")["count"], 1);
    // A config this core never had, as from a gateway that belonged to another core before.
    let key = format!("attribution_unavailable:{}:config:feedfacefeedface", s.edge.id);
    let title = s.alert(&key).await.expect("unavailable alert")["title"].clone();
    assert!(
        title.as_str().unwrap().ends_with(
            "can be from before this gateway was added to this core, or from before core got a new or \
             restored data directory"
        ),
        "{title}"
    );
    // Not rule-decided: no attribution row.
    let (_, page) = get(&s.c, "/logs?qname=plain.example&match=exact").await;
    let id = page["items"][0]["id"].as_str().unwrap().to_string();
    let (_, d) = get(&s.c, &format!("/logs/{id}")).await;
    assert!(d["attribution"].is_null(), "{d}");
    assert_eq!(d["response"]["source"], "preview");

    // Per-feed hit counters at the record's event time (core.md §10 feed_hits{feed, role}).
    assert!(s.metric_total("feed_hits", "\"feed\":\"f-sec\"").await >= 2.0);
    assert!(s.metric_total("feed_hits", "\"role\":\"decisive\"").await >= 3.0);

    // category_blocked (core.md §9): f-sec is a security feed, p1 alerts on security; keyed on
    // (device, registrable domain); evidence copies the record.
    let a = s
        .alert(&picket_core::alerts::category_blocked_key(
            "tablet",
            "ads.example",
        ))
        .await
        .expect("category_blocked");
    assert_eq!(a["severity"], "warning");
    // C3 (core.md §9 record `edge?`): the edge whose record raised it, not only in the details.
    assert_eq!(a["edge"], json!(s.edge.id), "{a}");
    let id = a["id"].as_i64().unwrap();
    // Capture starts after the batch; its backfill copies the record.
    wait("the alert's evidence", || async {
        let (_, ev) = get(&s.c, &format!("/alerts/{id}/evidence")).await;
        ev["items"].as_array().is_some_and(|i| !i.is_empty())
    })
    .await;
    let (st, ev) = get(&s.c, &format!("/alerts/{id}/evidence")).await;
    assert_eq!(st, 200);
    assert_eq!(ev["items"][0]["qname"], "ads.example");
    assert_eq!(ev["items"][0]["us"], json!({"total":41,"filter":6}));
    assert!(ev["items"][0].get("trace").is_none());
    assert_eq!(ev["counts"]["name"]["ads.example"], 1, "{ev}");
    assert_eq!(ev["rule"]["device"], "tablet");
    // A privacy-only match (f-priv's `|tracker.example^` decides) raises nothing: p1 alerts on
    // security only, but f-sec's overridden rule doesn't count either.
    assert!(
        s.alert(&picket_core::alerts::category_blocked_key(
            "tablet",
            "tracker.example"
        ))
        .await
        .is_none()
    );
    // Later records of the alert's subject are copied as they are analysed.
    s.post(vec![s.block(
        "b-1",
        7,
        Timestamp::now(),
        "www.ads.example",
        "ads.example",
    )])
    .await;
    s.drain().await;
    let (_, ev) = get(&s.c, &format!("/alerts/{id}/evidence")).await;
    assert_eq!(ev["items"].as_array().unwrap().len(), 2, "{ev}");
    assert_eq!(ev["counts"]["name"]["www.ads.example"], 1, "{ev}");
    let (_, missing) = get(&s.c, "/alerts/999999/evidence").await;
    assert_eq!(missing["error"]["code"], "not_found");
}

/// The wire check (core.md §6): agreeing answers, each mismatch kind counted, alerted under the
/// release of the boot that logged them (`unknown` without a hello), kept as examples with their
/// wire; a cut preview is checked against its whole answer, and an answer_missing record skipped; the ack
/// never waits for the check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_check_mismatches_examples_and_releases() {
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let wire = answer_wire("www.example.com", &["cdn.example.net"], &[[192, 0, 2, 1]]);
    let (aid, ans) = answer_record("b-x", 1, now, &wire);
    let mut ok = s.q("b-x", 2, now, "www.example.com", "allow", Value::Null);
    ok["answer_id"] = json!(aid);
    ok["cname"] = json!(["cdn.example.net"]);
    ok["answers"] = json!(["192.0.2.1"]);
    let mut bad = s.q("b-x", 3, now, "www.example.com", "allow", Value::Null);
    bad["answer_id"] = json!(aid);
    bad["cname"] = json!(["other.example"]);
    bad["answers"] = json!(["192.0.2.99"]);
    bad["targets"] = json!(["svc.example"]);
    let mut trunc = s.q("b-x", 4, now, "www.example.com", "allow", Value::Null);
    trunc["answer_id"] = json!(aid);
    trunc["truncated"] = json!(true);
    trunc["cname"] = json!(["cdn.example.net"]);
    trunc["answers"] = json!(["192.0.2.1"]);
    let mut missing = s.q("b-x", 5, now, "www.example.com", "allow", Value::Null);
    missing["answer_id"] = json!("00000000000000aa");
    missing["answers"] = json!(["192.0.2.77"]);
    // The ack comes before any check runs (analysis is paused).
    s.post(vec![ans, ok, bad, trunc, missing]).await;
    assert_eq!(
        s.part::<i64>(
            now,
            "SELECT count(*) FROM events WHERE wire_check IS NULL AND answer_id IS NOT NULL"
        ),
        4
    );
    s.drain().await;
    let checks: Vec<(i64, Option<String>)> = {
        let p =
            s.c.dir
                .path()
                .join("logs")
                .join(picket_core::logs::partition::partition_file_name(&now));
        let conn = rusqlite::Connection::open(p).unwrap();
        let mut st = conn
            .prepare("SELECT seq, wire_check FROM events ORDER BY seq")
            .unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(
        checks,
        vec![
            (2, Some("ok".into())),
            (3, Some("mismatch".into())),
            (4, Some("ok".into())),
            (5, Some("skipped".into()))
        ]
    );
    // Counted per kind at the record's event time.
    for kind in ["cname", "answers", "targets"] {
        assert_eq!(
            s.metric_total("wire_mismatch", &format!("\"kind\":\"{kind}\""))
                .await,
            1.0,
            "{kind}"
        );
    }
    // No hello from boot b-x: release `unknown`.
    let a = s
        .alert(&format!("wire_mismatch:{}:unknown", s.edge.id))
        .await
        .expect("wire_mismatch");
    let id = a["id"].as_i64().unwrap();
    let (_, ev) = get(&s.c, &format!("/alerts/{id}/evidence")).await;
    let ex = &ev["examples"][0];
    assert_eq!(ex["kind"], "cname");
    let w = base64::engine::general_purpose::STANDARD
        .decode(ex["wire"].as_str().unwrap())
        .unwrap();
    assert_eq!(w, wire, "the example's wire is the fuzz case");
    assert_eq!(ex["decoded"]["decoded"]["chain"], json!(["cdn.example.net"]));
    assert_eq!(ex["record"]["seq"], 3);

    // A boot the edge reported in hello: its records keep that release, also when they arrive
    // after a newer boot's hello (delayed records across an update).
    let (mut ws, _) = s.edge.session(common::edge::hello("b-old")).await;
    let _ = &mut ws;
    drop(ws);
    let mut later = s.q("b-old", 2, now, "www.example.com", "allow", Value::Null);
    later["answer_id"] = json!(aid);
    later["answers"] = json!(["198.51.100.200"]);
    let (_, ans2) = answer_record("b-old", 1, now, &wire);
    let mut h2 = common::edge::hello("b-new");
    h2["edge_version"] = json!("0.0.1-newer");
    let (ws2, _) = s.edge.session(h2).await;
    drop(ws2);
    // A retention sweep between the new boot's hello and the old boot's spooled batch keeps the
    // old boot's release (storage.md §4: for the log window after it was superseded).
    run_retention(&s.c).await;
    s.post(vec![ans2, later]).await;
    s.drain().await;
    let key = format!("wire_mismatch:{}:{}", s.edge.id, picket_api::VERSION);
    assert!(s.alert(&key).await.is_some(), "the old boot's own release");
    assert!(
        s.alert(&format!("wire_mismatch:{}:0.0.1-newer", s.edge.id))
            .await
            .is_none()
    );
}

/// A trial check stores what each rule did on its value: an exception that let one value through
/// isn't a rule that would have blocked, and an overridden rule keeps its reason. Neither changes
/// whether the record is a would-block, or how many are counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trial_matches_say_what_each_rule_did() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let now = time.now();
    // `@@||ok.trial.example^` lets the query name through; `||trial.example^` blocks its target.
    let mut chain = s.q("b-t", 1, now, "ok.trial.example", "allow", Value::Null);
    chain["cname"] = json!(["x.trial.example"]);
    // Let through altogether.
    let passed = s.q("b-t", 2, now, "ok.trial.example", "allow", Value::Null);
    s.post(vec![chain, passed]).await;
    s.drain().await;

    let (stage, key): (String, String) = (
        s.part(now, "SELECT stage FROM would_blocks WHERE seq = 1"),
        s.part(now, "SELECT key FROM would_blocks WHERE seq = 1"),
    );
    assert_eq!((stage.as_str(), key.as_str()), ("cname", "trial.example"));
    let stored: String = s.part(now, "SELECT matches_json FROM would_blocks WHERE seq = 1");
    let matches: Vec<Value> = serde_json::from_str(&stored).unwrap();
    let said: Vec<Value> = matches
        .iter()
        .map(|m| json!([m["text"], m["value"], m["role"], m["by"]]))
        .collect();
    assert_eq!(
        said,
        [
            json!(["||trial.example^", "x.trial.example", "would_block", null]),
            json!(["@@||ok.trial.example^", "ok.trial.example", "let_through", null]),
            json!(["||trial.example^", "ok.trial.example", "overridden", "exception"]),
        ]
    );

    assert_eq!(
        s.part::<i64>(
            now,
            "SELECT count(*) FROM would_blocks WHERE bundle_id = 'trial-b'"
        ),
        1,
        "the record that was let through is no would-block"
    );
    assert_eq!(
        s.metric_total("trial_would_block", "\"bundle\":\"trial-b\"")
            .await,
        1.0
    );
}

/// Trial bundles: would-blocks on the query name, a CNAME target and an answer address; an
/// exception inside the trial bundle; no alert; queries from before a trial starts are never
/// matched retroactively; stopping and restarting a trial constrains results to the new
/// observation period.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trial_bundles_would_block() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let now = time.now();
    let mut cname = s.q("b-t", 2, now, "chain.example", "allow", Value::Null);
    cname["cname"] = json!(["x.trial.example"]);
    let mut addr = s.q("b-t", 3, now, "addr.example", "allow", Value::Null);
    addr["answers"] = json!(["203.0.113.9"]);
    // Allowed by an allow bundle (step 2): never checked.
    let step2 = s.q(
        "b-t",
        5,
        now,
        "w.trial.example",
        "allow",
        json!({"step": 2, "bundle": "allow-common", "key": "w.trial.example", "kind": "exact", "stage": "query"}),
    );
    const PHONE: &str = "02:00:00:00:00:20";
    let mut first = s.q("b-t", 1, now, "trial.example", "allow", Value::Null);
    first["device"] = json!(PHONE);
    let config_before = s.config.clone();
    s.post(vec![
        first,
        cname,
        addr,
        s.q("b-t", 4, now, "ok.trial.example", "allow", Value::Null),
        step2,
    ])
    .await;
    s.drain().await;
    time.advance(std::time::Duration::from_secs(1));
    let rows: Vec<(i64, String, String)> = {
        let p =
            s.c.dir
                .path()
                .join("logs")
                .join(picket_core::logs::partition::partition_file_name(&now));
        let conn = rusqlite::Connection::open(p).unwrap();
        let mut st = conn
            .prepare("SELECT seq, stage, key FROM would_blocks WHERE bundle_id = 'trial-b' ORDER BY seq")
            .unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!((rows[0].0, rows[0].1.as_str()), (1, "query"));
    assert_eq!(rows[0].2, "trial.example");
    assert_eq!((rows[1].0, rows[1].1.as_str()), (2, "cname"));
    assert_eq!((rows[2].0, rows[2].1.as_str()), (3, "answer_ip"));
    assert_eq!(
        s.part::<Option<String>>(now, "SELECT trial_check FROM events WHERE seq = 5"),
        None,
        "an allow bundle's allow isn't checked"
    );
    assert!(
        s.part::<Option<String>>(now, "SELECT trial_check FROM events WHERE seq = 4")
            .is_some()
    );
    // Attribution of a would-block: role would_block.
    let mj: String = s.part(now, "SELECT matches_json FROM would_blocks WHERE seq = 1");
    let ms: Value = serde_json::from_str(&mj).unwrap();
    assert_eq!(ms[0]["role"], "would_block");
    assert_eq!(ms[0]["text"], "||trial.example^");
    assert_eq!(
        s.metric_total("trial_would_block", "\"bundle\":\"trial-b\"")
            .await,
        3.0
    );
    // C5 (core.md §10, §12 trial view per edge): recorded per edge, so one edge's chart has
    // them and the all-edges sum still does.
    assert_eq!(
        s.metric_total("trial_would_block", &format!("\"edge\":\"{}\"", s.edge.id))
            .await,
        3.0
    );
    let chart_total = |edge: String| {
        let c = &s.c;
        async move {
            let (st, v) = get(
                c,
                &format!("/metrics?series=trial_would_block&window=1h&edge={edge}"),
            )
            .await;
            assert_eq!(st, 200, "{v}");
            v["series"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|l| l["labels"]["bundle"] == "trial-b")
                .flat_map(|l| l["points"].as_array().unwrap().clone())
                .filter_map(|p| p[1].as_f64())
                .sum::<f64>()
        }
    };
    assert_eq!(chart_total(s.edge.id.clone()).await, 3.0, "one edge's chart");
    assert_eq!(chart_total("all".into()).await, 3.0, "the all-edges sum");
    // No alert, no config change.
    let n: i64 = s
        .scalar_core("SELECT count(*) FROM alerts WHERE kind = 'category_blocked'")
        .await;
    assert_eq!(n, 0);
    assert_eq!(
        s.c.state.edges.publisher.current(&s.edge.id).unwrap().config_id,
        config_before
    );
    // The trial view.
    list_clients(&s.c, &[(&s.edge, &[("c-phone", PHONE)])]).await;
    let (st, v) = get(&s.c, "/trial-results?profile=p1&bundle=trial-b&window=1h").await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["total"], 3);
    assert!(
        v["names"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["name"] == "chain.example" && n["stage"] == "cname")
    );
    assert_eq!(
        v["devices"],
        json!([{"key": "tablet", "count": 2}, {"key": PHONE, "id": "c-phone", "count": 1}])
    );
    let (_, one) = get(
        &s.c,
        "/trial-results?profile=p1&bundle=trial-b&window=1h&device=c-phone",
    )
    .await;
    assert_eq!(
        (&one["total"], &one["names"][0]["name"]),
        (&json!(1), &json!("trial.example"))
    );
    assert_eq!(v["limits"].as_array().unwrap().len(), 3);
    // #128: every count is whole here, and the coverage is the profile's query log.
    assert_eq!(v["complete"], true, "{v}");
    assert_eq!(v["partial"], json!([]));
    assert_eq!(
        (v["names_total"].as_i64(), v["devices_total"].as_i64()),
        (Some(3), Some(2))
    );
    assert_eq!(v["unattributed"], 0);
    assert_eq!(v["coverage"]["query_log"], "all");

    // A query logged before a trial starts must NOT be matched retroactively when the trial begins.
    let before_b1 = now;
    s.post(vec![s.q(
        "b-t",
        9,
        before_b1,
        "ads.example",
        "allow",
        Value::Null,
    )])
    .await;
    time.advance(std::time::Duration::from_secs(1));
    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": [], "trial_bundles": ["trial-b", "b1"]}),
    )
    .await;
    s.drain().await;
    assert_eq!(
        s.part::<i64>(
            before_b1,
            "SELECT count(*) FROM would_blocks WHERE seq = 9 AND bundle_id = 'b1'"
        ),
        0,
        "queries before trial start must not match retroactively"
    );

    // Queries after the trial started DO match and appear in /trial-results.
    let after_b1 = time.now();
    s.post(vec![s.q(
        "b-t",
        10,
        after_b1,
        "ads.example",
        "allow",
        Value::Null,
    )])
    .await;
    s.drain().await;
    time.advance(std::time::Duration::from_secs(1));
    assert_eq!(
        s.part::<i64>(
            after_b1,
            "SELECT count(*) FROM would_blocks WHERE seq = 10 AND bundle_id = 'b1'"
        ),
        1
    );
    let (st, res1) = get(&s.c, "/trial-results?profile=p1&bundle=b1&window=1h").await;
    assert_eq!(st, 200, "{res1}");
    assert_eq!(res1["total"], 1, "{res1}");

    // Stopping and restarting a trial constrains /trial-results to the restarted observation window.
    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": [], "trial_bundles": ["trial-b"]}),
    )
    .await;
    time.advance(std::time::Duration::from_secs(1));
    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": [], "trial_bundles": ["trial-b", "b1"]}),
    )
    .await;
    let (st, res_restarted) = get(&s.c, "/trial-results?profile=p1&bundle=b1&window=1h").await;
    assert_eq!(st, 200, "{res_restarted}");
    assert_eq!(
        res_restarted["total"], 0,
        "pre-restart matches must not leak into restarted trial observation period: {res_restarted}"
    );
    let after_restart = time.now();
    s.post(vec![s.q(
        "b-t",
        11,
        after_restart,
        "ads.example",
        "allow",
        Value::Null,
    )])
    .await;
    s.drain().await;
    time.advance(std::time::Duration::from_secs(1));
    let (st, res_after) = get(&s.c, "/trial-results?profile=p1&bundle=b1&window=1h").await;
    assert_eq!(st, 200, "{res_after}");
    assert_eq!(res_after["total"], 1, "{res_after}");

    // A window past the query-log retention is refused.
    let (st, _) = get(&s.c, "/trial-results?profile=p1&bundle=trial-b&window=96h").await;
    assert_eq!(st, 400);
}

/// Retro-match (core.md §6, §7): a feed run's new `dns` entry against the closed hour's
/// answered queries, counted in `retro_hits{feed}` and raising `category_answered` only for the
/// profile that enforces the bundle (not the one that trials it); a late record matched against
/// additions already applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_match_raises_category_answered_for_the_enforcing_profile() {
    let s = Setup::new(None).await;
    let then = Timestamp::now() - jiff::SignedDuration::from_mins(150);
    let mut trialled = s.q("b-r", 2, then, "later.example", "allow", Value::Null);
    trialled["profile"] = json!("p2");
    trialled["device"] = json!("laptop");
    let mut via_target = s.q("b-r", 3, then, "front.example", "allow", Value::Null);
    via_target["cname"] = json!(["edge.later.example"]);
    // Picket never filters these, so no entry would have blocked them.
    let unfiltered = |seq: u64, step: u8, kind: &str| {
        let reason = json!({"step": step, "kind": kind, "stage": "query"});
        s.q("b-r", seq, then, "later.example", "allow", reason)
    };
    s.post(vec![
        unfiltered(11, 0, "forward"),
        unfiltered(12, 0, "local"),
        unfiltered(13, 1, "temp_allow"),
        unfiltered(14, 2, "exact"),
        s.q("b-r", 1, then, "later.example", "allow", Value::Null),
        trialled,
        via_target,
    ])
    .await;
    s.drain().await;
    // The hour closes: its answered names are stored.
    picket_core::logs::analysis::drain_retro(&s.c.state)
        .await
        .unwrap();
    assert!(
        s.part::<i64>(
            then,
            "SELECT count(*) FROM answered_names WHERE qname = 'later.example'"
        ) >= 1
    );
    assert_eq!(
        s.part::<i64>(
            then,
            "SELECT count(*) FROM answered_names WHERE qname = 'edge.later.example'"
        ),
        1
    );
    // f-sec adds the name.
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n||later.example^\n",
    )
    .await;
    let hits = picket_core::logs::analysis::drain_retro(&s.c.state)
        .await
        .unwrap();
    assert_eq!(
        hits, 2,
        "the enforcing profile's two records, not the trialling one's"
    );
    assert_eq!(s.metric_total("retro_hits", "\"feed\":\"f-sec\"").await, 2.0);
    let key = picket_core::alerts::category_answered_key(
        picket_core::alerts::AnsweredBy::Feed("f-sec"),
        Some((&s.edge.id, "tablet")),
        "later.example",
    );
    let a = s.alert(&key).await.expect("category_answered");
    assert_eq!(a["details"]["profile"], "p1");
    assert_eq!(a["count"], 2);
    // Matching again finds nothing new.
    assert_eq!(
        picket_core::logs::analysis::drain_retro(&s.c.state)
            .await
            .unwrap(),
        0
    );
    // A late record in the closed hour, answered before the addition: matched on arrival.
    s.post(vec![s.q(
        "b-r",
        4,
        then,
        "www.later.example",
        "allow",
        Value::Null,
    )])
    .await;
    s.drain().await;
    let hits = picket_core::logs::analysis::drain_retro(&s.c.state)
        .await
        .unwrap();
    assert_eq!(hits, 1);
    // The hour's retro progress (core.db) covers the late record.
    let seen: i64 = s
        .scalar_core(&format!(
            "SELECT seen FROM retro_progress WHERE hour = '{}'",
            picket_core::logs::partition::hour_key(&then)
        ))
        .await;
    assert_eq!(
        seen,
        s.part::<i64>(then, "SELECT rowid FROM events WHERE seq = 4")
    );
    assert_eq!(
        s.part::<i64>(
            then,
            "SELECT count(*) FROM answered_names WHERE qname = 'www.later.example'"
        ),
        1
    );
    assert_eq!(s.alert(&key).await.unwrap()["count"], 3);
}

/// A run is matched however late it is applied: a large download takes its id when it starts, and a
/// small save of another feed can take a higher one, be applied and be matched before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_match_takes_a_run_that_a_newer_one_overtook() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let then = time.now() - jiff::SignedDuration::from_mins(150);
    s.post(vec![s.q("b-o", 1, then, "later.example", "allow", Value::Null)])
        .await;
    s.drain().await;
    let state = &s.c.state;
    // The next run ids, moved while no run is open.
    let move_ids = |by: i64| {
        state.db.write(move |c| {
            c.execute(
                "UPDATE sqlite_sequence SET seq = seq + ?1 WHERE name = 'feed_run_ids'",
                [by],
            )?;
            Ok::<_, anyhow::Error>(())
        })
    };
    move_ids(1000).await.unwrap();
    save(
        &s.c,
        "f-priv",
        "||ads.example^\n|tracker.example^\n||other.example^\n",
    )
    .await;
    assert_eq!(picket_core::logs::analysis::drain_retro(state).await.unwrap(), 0);
    move_ids(-500).await.unwrap();
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n||later.example^\n",
    )
    .await;
    assert!(
        s.scalar_core::<bool>(
            "SELECT (SELECT max(id) FROM feed_runs WHERE feed_id = 'f-sec')
                  < (SELECT max(id) FROM feed_runs WHERE feed_id = 'f-priv')"
        )
        .await,
        "f-sec's run has the lower id"
    );
    assert_eq!(picket_core::logs::analysis::drain_retro(state).await.unwrap(), 1);
    assert_eq!(s.metric_total("retro_hits", "\"feed\":\"f-sec\"").await, 1.0);
    assert_eq!(
        picket_core::logs::analysis::drain_retro(state).await.unwrap(),
        0,
        "matched once"
    );
}

/// An added rule doesn't count where its own feed lifts it: a name under an exception, exact or with
/// a wildcard, an address, and a rule the feed cancels. A `$badfilter` on another rule changes
/// nothing, whoever the client was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_match_skips_what_the_feed_itself_lifts() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let then = time.now() - jiff::SignedDuration::from_mins(150);
    let answered = |seq, ip: &str| {
        let mut r = s.q("b-l", seq, then, "host.example", "allow", Value::Null);
        r["answers"] = json!([ip]);
        r
    };
    let names = [
        "ok.x.example",
        "api-v2.x.example",
        "gone.example",
        "ads.x.example",
    ];
    let mut recs: Vec<Value> = (1..)
        .zip(names)
        .map(|(seq, n)| s.q("b-l", seq, then, n, "allow", Value::Null))
        .collect();
    recs.extend([answered(5, "203.0.113.9"), answered(6, "203.0.113.10")]);
    s.post(recs).await;
    s.drain().await;
    let state = &s.c.state;
    picket_core::logs::analysis::drain_retro(state).await.unwrap();
    save(
        &s.c,
        "f-sec",
        "||x.example^\n@@||ok.x.example^\n@@||api-v*.x.example^|\n||gone.example^\n||gone.example^$badfilter\n\
         203.0.113.0/24\n@@||203.0.113.9^\n||x.example^$client=kid,badfilter\n||ads*.other.example^$client=kid,badfilter\n",
    )
    .await;
    // `ads.x.example` and 203.0.113.10.
    assert_eq!(picket_core::logs::analysis::drain_retro(state).await.unwrap(), 2);
    assert_eq!(s.metric_total("retro_hits", "\"feed\":\"f-sec\"").await, 2.0);
    // A late record is matched the same way.
    s.post(vec![
        s.q("b-l", 7, then, "www.ok.x.example", "allow", Value::Null),
        s.q("b-l", 8, then, "www.x.example", "allow", Value::Null),
    ])
    .await;
    s.drain().await;
    assert_eq!(picket_core::logs::analysis::drain_retro(state).await.unwrap(), 1);
}

/// The query-log API (core.md §12, api.md §7): filters and cursor paging, the top panels,
/// devices, the device and profile views; results kept across a restart, and a restart
/// mid-analysis loses nothing and stores nothing twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn query_log_api_and_restart() {
    const TABLET: &str = "02:00:00:00:00:10";
    const PHONE: &str = "02:00:00:00:00:20";
    let s = Setup::new(None).await;
    list_clients(&s.c, &[(&s.edge, &[("c-tablet", TABLET), ("c-phone", PHONE)])]).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(60);
    let mut lines = Vec::new();
    for i in 0..7u64 {
        lines.push(s.block(
            "b-q",
            i + 1,
            now + jiff::SignedDuration::from_millis(i as i64),
            "ads.example",
            "ads.example",
        ));
        lines[i as usize]["device"] = json!(TABLET);
    }
    let mut other = s.q("b-q", 20, now, "news.example", "allow", Value::Null);
    let trace = json!({"truncated": false, "spans": [
        {"id":0,"operation":"resolution","start_us":2,"duration_us":10,"outcome":"answer","source":"g"},
        {"id":1,"parent":0,"operation":"upstream_attempt","start_us":3,"duration_us":8,"outcome":"answer","role":"primary","source":"ns"}
    ]});
    other["us"] = json!({"total":15,"filter":1,"trace":trace});
    // An invalid optional trace must leave its query usable.
    lines[0]["us"] = json!({"total":4,"trace":trace});
    other["device"] = json!(PHONE);
    other["source_addr"] = json!("192.0.2.20");
    lines.push(other);
    s.post(lines).await;
    // Search with paging.
    let (st, p1) = get(&s.c, "/logs?decision=block&limit=3").await;
    assert_eq!(st, 200, "{p1}");
    assert_eq!(p1["items"].as_array().unwrap().len(), 3);
    let cur = p1["next_cursor"].as_str().unwrap().to_string();
    let (_, p2) = get(&s.c, &format!("/logs?decision=block&limit=3&cursor={cur}")).await;
    let (_, p3) = get(
        &s.c,
        &format!(
            "/logs?decision=block&limit=3&cursor={}",
            p2["next_cursor"].as_str().unwrap()
        ),
    )
    .await;
    assert_eq!(p3["items"].as_array().unwrap().len(), 1);
    assert!(p3["next_cursor"].is_null());
    let seqs: Vec<i64> = [&p1, &p2, &p3]
        .iter()
        .flat_map(|p| {
            p["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["seq"].as_i64().unwrap())
        })
        .collect();
    assert_eq!(seqs, vec![7, 6, 5, 4, 3, 2, 1], "newest first, each once");
    let (_, v) = get(&s.c, "/logs?qname=example&match=substring&device=c-phone").await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    let row = &v["items"][0];
    assert_eq!(row["us"], json!({"total":15,"filter":1}));
    assert!(row.get("trace").is_none());
    let (_, detail) = get(&s.c, &format!("/logs/{}", row["id"].as_str().unwrap())).await;
    assert_eq!(detail["trace"], trace);
    assert_eq!(detail["us"], row["us"]);
    // A rolled-back core copies this entire column into list results and alert evidence.
    let timings: String = s.part(now, "SELECT timings_json FROM events WHERE seq = 20");
    assert_eq!(serde_json::from_str::<Value>(&timings).unwrap(), row["us"]);
    // Older or damaged partition data bypasses ingestion; a malformed tree still leaves the
    // retained query and its aggregate timings available.
    let file =
        s.c.dir
            .path()
            .join("logs")
            .join(picket_core::logs::partition::partition_file_name(&now));
    rusqlite::Connection::open(file)
        .unwrap()
        .execute(
            "UPDATE events SET trace_json = json_set(trace_json, '$.spans[0].parent', 0) WHERE seq = 20",
            [],
        )
        .unwrap();
    let (_, damaged) = get(&s.c, &format!("/logs/{}", row["id"].as_str().unwrap())).await;
    assert!(damaged.get("trace").is_none());
    assert_eq!(damaged["us"], row["us"]);
    for page in [&p2, &p3] {
        let (_, detail) = get(
            &s.c,
            &format!("/logs/{}", page["items"][0]["id"].as_str().unwrap()),
        )
        .await;
        assert!(detail.get("trace").is_none());
    }
    let (_, v) = get(&s.c, "/logs?qname=example&match=suffix").await;
    assert_eq!(v["items"].as_array().unwrap().len(), 8);
    let (_, v) = get(&s.c, "/logs?bundle=b1&profile=p1&source_addr=192.0.2.10").await;
    assert_eq!(v["items"].as_array().unwrap().len(), 7);
    let (st, v) = get(&s.c, "/logs?decision=maybe").await;
    assert_eq!(st, 400, "{v}");
    let (st, v) = get(&s.c, "/logs?decision=block,maybe").await;
    assert_eq!(st, 400, "{v}");
    let (st, v) = get(&s.c, "/logs?decision=block,").await;
    assert_eq!(st, 400, "{v}");
    // Multi-decision filtering pages cleanly across matching decisions.
    let (st, m1) = get(&s.c, "/logs?decision=block,allow&limit=5").await;
    assert_eq!(st, 200, "{m1}");
    assert_eq!(m1["items"].as_array().unwrap().len(), 5);
    let m_cur = m1["next_cursor"].as_str().unwrap();
    let (st, m2) = get(
        &s.c,
        &format!("/logs?decision=block,allow&limit=5&cursor={m_cur}"),
    )
    .await;
    assert_eq!(st, 200, "{m2}");
    assert_eq!(m2["items"].as_array().unwrap().len(), 3);
    assert!(m2["next_cursor"].is_null());
    let (st, mt) = get(&s.c, "/logs/totals?decision=block,allow").await;
    assert_eq!(st, 200, "{mt}");
    assert_eq!(mt["total"], 8, "{mt}");
    assert_eq!(mt["by_decision"]["block"], 7);
    assert_eq!(mt["by_decision"]["allow"], 1);
    let (st, _) = get(&s.c, "/logs/not-an-id").await;
    assert_eq!(st, 400);
    // Top panels.
    let (st, t) = get(&s.c, "/top?kind=blocked&window=1h").await;
    assert_eq!(st, 200, "{t}");
    assert_eq!(t["items"][0], json!({"key": "ads.example", "count": 7}));
    let (_, t) = get(&s.c, "/top?kind=clients&window=1h&limit=1").await;
    assert_eq!(t["items"], json!([{"key": TABLET, "id": "c-tablet", "count": 7}]));
    let (_, t) = get(&s.c, "/top?kind=allowed&window=1h").await;
    assert_eq!(t["items"][0]["key"], "news.example");
    let (st, _) = get(&s.c, "/top?kind=blocked&window=72h").await;
    assert_eq!(st, 200);
    let (st, _) = get(&s.c, "/top?kind=nope&window=1h").await;
    assert_eq!(st, 400);
    // Devices and views.
    let (_, d) = get(&s.c, "/devices").await;
    let keys: Vec<&str> = d["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["key"].as_str().unwrap())
        .collect();
    assert!(keys.contains(&TABLET) && keys.contains(&PHONE), "{d}");
    let (st, sum) = get(&s.c, "/query-summary?device=c-tablet&window=1h").await;
    assert_eq!(st, 200, "{sum}");
    assert_eq!(sum["queries"], 7);
    assert_eq!(sum["blocked"], 7);
    assert_eq!(sum["top_blocked"][0]["bundle"], "b1");
    assert_eq!(sum["decisions"][0]["labels"]["decision"], "block");
    let (_, sum) = get(&s.c, "/query-summary?profile=p1&window=6h").await;
    assert_eq!(sum["queries"], 8);
    assert_eq!(sum["devices"].as_array().unwrap().len(), 2);
    let (st, _) = get(&s.c, "/query-summary?window=1h").await;
    assert_eq!(st, 400);

    // A stop cuts a pass off after its partition results, before its core.db effects: nothing
    // of it counted yet. The restarted core repeats the batch, storing each result and raising
    // each alert once (README §2 Restarts; build-and-test.md §5).
    s.c.state
        .analysis
        .fail_at(picket_core::logs::analysis::FailPoint::AnalysisBeforeEffects);
    assert!(
        picket_core::logs::analysis::run_batch(&s.c.state, picket_core::logs::partition::hour_start(&now))
            .await
            .is_err()
    );
    let key = picket_core::alerts::category_blocked_key(TABLET, "ads.example");
    assert!(s.alert(&key).await.is_none(), "no effect before the commit");
    // The stopped core may keep its directory's lock while this process runs (see
    // `common::snapshot_dir`), so the restart runs on a snapshot taken after the stop.
    s.c.stop.cancel();
    let copy = tempfile::tempdir().unwrap();
    common::snapshot_dir(s.c.dir.path(), copy.path());
    let dir = copy.path().to_path_buf();
    let stop = tokio_util::sync::CancellationToken::new();
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    let (state, _info) = picket_core::run::start_with(&dir, stop.clone(), opts)
        .await
        .unwrap();
    // The background loop finds the pending records at start: its progress reaches the last.
    let part = dir
        .join("logs")
        .join(picket_core::logs::partition::partition_file_name(&now));
    let last: i64 = rusqlite::Connection::open(&part)
        .unwrap()
        .query_row("SELECT max(rowid) FROM events", [], |r| r.get(0))
        .unwrap();
    let hk = picket_core::logs::partition::hour_key(&now);
    wait("the restarted core's analysis", || {
        let st = state.clone();
        let hk = hk.clone();
        async move {
            st.db
                .read(move |c| {
                    Ok::<_, anyhow::Error>(picket_core::logs::analysis::progress_get(
                        c,
                        &hk,
                        picket_core::logs::analysis::PROGRESS,
                    )?)
                })
                .await
                .unwrap()
                == last
        }
    })
    .await;
    let a = state
        .alerts
        .get_by_key(&key)
        .await
        .unwrap()
        .expect("raised after the restart");
    assert_eq!(a.count, 7, "once per blocked record, none twice");
    let conn = rusqlite::Connection::open(&part).unwrap();
    let rows: i64 = conn
        .query_row("SELECT count(*) FROM attribution", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 7, "one attribution row per blocked record");
    let would: i64 = conn
        .query_row("SELECT count(*) FROM would_blocks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(would, 0);
    drop(state);
    stop.cancel();
}

/// Unchecked cold lookups (core.md §6; bundles.md §6): core checks the name against the cold
/// shards of the head the record's versions name; a hit is a missed block, counted, with the
/// key's `last_hit_at` set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unchecked_cold_lookups_find_missed_blocks() {
    let _collision = picket_bundle::hash::testkit::force(
        picket_bundle::hash::bundle_hash_seed("b-cold"),
        &[b"example.coldhit", b"example.fine", b"example.other-cold"],
        picket_bundle::KeyHash(7),
    );
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-cold", json!({"category": "security"})).await;
    save(&s.c, "f-cold", "||coldhit.example^\n||other-cold.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-cold",
        json!({"id": "b-cold", "name": "b-cold", "feeds": [{"feed": "f-cold", "tier": "cold"}]}),
    )
    .await;
    let head = build(&s.c, "b-cold").await.expect("cold head");
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let mut r = s.q("b-c", 1, now, "www.coldhit.example", "allow", Value::Null);
    r["cold_unchecked"] = json!(["b-cold"]);
    r["versions"]["bundles"]["b-cold"] = json!(short(&head));
    let mut miss = s.q("b-c", 2, now, "fine.example", "allow", Value::Null);
    miss["cold_unchecked"] = json!(["b-cold"]);
    miss["versions"]["bundles"]["b-cold"] = json!(short(&head));
    for q in [&mut r, &mut miss] {
        q["device_key"] = json!("addr:192.0.2.10");
    }
    s.post(vec![r, miss]).await;
    // A temporarily unreadable shard must leave the records pending for the next analysis pass.
    let (_, _, published) = common::bundles::load(&s.c, &head);
    let shard_number = published
        .cold_dir()
        .unwrap()
        .unwrap()
        .shard_of(picket_bundle::KeyHash(7));
    let base = &published.cold_shard(shard_number).unwrap().base;
    let path = picket_core::blobs::path(s.c.dir.path(), base).unwrap();
    let backup = s.c.dir.path().join("saved-cold-manifest");
    tokio::fs::rename(&path, &backup).await.unwrap();
    tokio::fs::create_dir(&path).await.unwrap();
    let hour = picket_core::logs::partition::hour_start(&now);
    assert!(
        picket_core::logs::analysis::run_batch(&s.c.state, hour)
            .await
            .is_err()
    );
    assert_eq!(s.part::<i64>(now, "SELECT count(cold_check) FROM events"), 0);
    tokio::fs::remove_dir(&path).await.unwrap();
    tokio::fs::rename(&backup, &path).await.unwrap();
    assert_eq!(s.drain().await, 2);
    assert_eq!(
        s.part::<String>(now, "SELECT cold_check FROM events WHERE seq = 1"),
        "missed"
    );
    assert_eq!(
        s.part::<String>(now, "SELECT cold_check FROM events WHERE seq = 2"),
        "ok"
    );
    assert_eq!(
        s.metric_total("cold_missed_blocks", "\"bundle\":\"b-cold\"")
            .await,
        1.0
    );
    let n: i64 = s
        .scalar_core("SELECT count(*) FROM bundle_key_hits WHERE bundle_id = 'b-cold'")
        .await;
    assert_eq!(n, 1);
}

/// The UI's paths are registered, described in the OpenAPI document, and behind a session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endpoints_are_described_and_protected() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let (_, doc) = get(&c, "/openapi.json").await;
    for p in [
        "/api/ui/v1/logs",
        "/api/ui/v1/logs/{id}",
        "/api/ui/v1/top",
        "/api/ui/v1/devices",
        "/api/ui/v1/query-summary",
        "/api/ui/v1/trial-results",
        "/api/ui/v1/alerts/{id}/evidence",
    ] {
        assert!(
            doc["paths"].get(p).is_some(),
            "{p} missing from the OpenAPI document"
        );
    }
    for s in [
        "LogPage",
        "LogDetail",
        "TopList",
        "DeviceList",
        "Summary",
        "TrialResults",
        "EvidenceView",
    ] {
        assert!(doc["components"]["schemas"].get(s).is_some(), "schema {s}");
    }
    let r = common::client()
        .get(format!("{}/api/ui/v1/logs", c.base("http")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = ui(&c, Method::GET, "/devices").send().await.unwrap();
    assert_eq!(r.status(), 200);
}

/// The reply a client got (core.md §6; build-and-test.md §5 Attribution): TTLs rebuilt under the
/// profile clamp and for a stale reply, a TC reply, a CNAME rewrite's reply, and one whose final
/// reply was too large for `response` (shown from its preview, incomplete, with its upstream
/// answer as separate evidence).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replies_are_rebuilt_as_the_client_got_them() {
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    // TTL 256 in the logged answer.
    let wire = answer_wire("www.example.com", &[], &[[192, 0, 2, 1]]);
    let (aid, ans) = answer_record("b-p", 1, now, &wire);
    let with = |seq: u64, f: &dyn Fn(&mut Value)| {
        let mut r = s.q("b-p", seq, now, "www.example.com", "allow", Value::Null);
        r["answer_id"] = json!(aid);
        r["answers"] = json!(["192.0.2.1"]);
        r["age_s"] = json!(10);
        r["upstream"] =
            json!({"group": "cloudflare", "upstream": "cf-dot", "ms": 3, "cached": true, "stale": false});
        f(&mut r);
        r
    };
    let fresh = with(2, &|_| {});
    let stale = with(3, &|r| {
        r["upstream"]["stale"] = json!(true);
        r["upstream"]["cause"] = json!("timeout");
    });
    let tc = with(4, &|r| r["tc"] = json!(true));
    // A CNAME rewrite whose reply the edge logged (`response`), and one too large to log.
    let reply = answer_wire("www.example.com", &["mine.example"], &[[192, 0, 2, 9]]);
    let rewrite = with(5, &|r| {
        r["decision"] = json!("rewrite");
        r["reason"] =
            json!({"step": 3, "bundle": "b1", "key": "www.example.com", "kind": "rich", "stage": "query"});
        r["response"] = json!(base64::engine::general_purpose::STANDARD.encode(&reply));
        r["cname"] = json!(["mine.example"]);
    });
    let big = with(6, &|r| {
        r["decision"] = json!("rewrite");
        r["reason"] =
            json!({"step": 3, "bundle": "b1", "key": "www.example.com", "kind": "rich", "stage": "query"});
        r["truncated"] = json!(true);
    });
    s.post(vec![ans, fresh, stale, tc, rewrite, big]).await;
    let c = &s.c;
    let edge = s.edge.id.clone();
    let detail = |seq: i64| {
        let id = picket_core::logs::record::record_id(&ts(now), &edge, "b-p", seq);
        async move { get(c, &format!("/logs/{id}")).await.1 }
    };
    let d = detail(2).await;
    assert_eq!(d["response"]["source"], "answer", "{d}");
    let recs = d["response"]["records"].as_array().unwrap();
    // 256 − 10 s cached, clamped to the profile's max of 120.
    assert!(
        recs.iter()
            .any(|r| r.as_str().unwrap().contains(" 120 IN A 192.0.2.1")),
        "{recs:?}"
    );
    assert_eq!(d["answer"]["id"], aid);
    // The rebuild applies this core's rules: exact only for a record from an edge boot of this
    // release. Boot b-p never said hello, so its release is unknown.
    assert_eq!(d["response"]["approximate"], true, "{d}");
    let set_release = |release: &'static str| {
        let edge = edge.clone();
        async move {
            c.state
                .db
                .write(move |db| {
                    db.execute(
                        "INSERT INTO edge_boots(edge_id, boot, edge_version, first_seen)
                         VALUES (?1, 'b-p', ?2, '2000-01-01T00:00:00Z')
                         ON CONFLICT(edge_id, boot) DO UPDATE SET edge_version = excluded.edge_version",
                        rusqlite::params![edge, release],
                    )?;
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .unwrap();
        }
    };
    set_release(picket_api::VERSION).await;
    assert_eq!(detail(2).await["response"]["approximate"], false);
    set_release("0.0.1").await;
    assert_eq!(detail(2).await["response"]["approximate"], true);
    let d = detail(3).await;
    let recs = d["response"]["records"].as_array().unwrap();
    assert!(
        recs.iter()
            .any(|r| r.as_str().unwrap().contains(" 30 IN A 192.0.2.1")),
        "stale_ttl: {recs:?}"
    );
    let d = detail(4).await;
    assert_eq!(d["response"]["source"], "tc", "{d}");
    assert_eq!(d["response"]["tc"], true);
    assert!(
        d["response"]["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r.as_str().unwrap().starts_with(';')),
        "a TC reply holds the question only: {d}"
    );
    let d = detail(5).await;
    assert_eq!(d["response"]["source"], "response", "{d}");
    assert_eq!(d["response"]["incomplete"], false);
    assert!(
        d["response"]["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap().contains("CNAME"))
    );
    let d = detail(6).await;
    assert_eq!(d["response"]["source"], "preview", "{d}");
    assert_eq!(d["response"]["incomplete"], true);
    assert_eq!(
        d["answer"]["id"], aid,
        "the upstream answer stays separate evidence"
    );
}

/// The tiering dry run: a tier change replays the window's blocks against the proposed split and
/// reports how many would have come from cold. A hot feed's `$badfilter` of a rule only a cold
/// feed has doesn't list the key: the dry run, the build and attribution all place it cold. Nor does
/// a rule there that the build leaves out for its `$denyallow` entity, the ninth, keep the key hot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tiering_dry_run_counts_blocks_from_cold() {
    let s = Setup::new(None).await;
    // This test runs the dry run itself.
    s.c.state.compiler.set_dry_runs_paused(true);
    let entities: String = (1..=8)
        .map(|i| format!("||e{i}.entity.example^$denyallow=x{i}.*\n"))
        .collect();
    let rules = "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n||sec-only.example^\n";
    let past = "||sec-only.example^$denyallow=ninth.*\n";
    save(&s.c, "f-sec", &format!("{rules}{entities}{past}")).await;
    save(
        &s.c,
        "f-priv",
        "||ads.example^\n|tracker.example^\n||sec-only.example^$badfilter\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let mut lines = Vec::new();
    for i in 0..3u64 {
        lines.push(s.block("b-d", i + 1, now, "ads.example", "ads.example"));
    }
    for i in 0..2u64 {
        lines.push(s.block("b-d", i + 10, now, "x.sec-only.example", "sec-only.example"));
    }
    s.post(lines).await;
    let due = picket_core::compiler::tier::dry_runs_due(&picket_core::compiler::BuildCx::of(&s.c.state))
        .await
        .unwrap();
    assert!(due.is_empty(), "no cold-capable bundle yet: {due:?}");
    put_entity(
        &s.c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f-sec", "tier": "cold"}, {"feed": "f-priv"}]}),
    )
    .await;
    let due = picket_core::compiler::tier::dry_runs_due(&picket_core::compiler::BuildCx::of(&s.c.state))
        .await
        .unwrap();
    assert_eq!(due.len(), 1);
    let r = picket_core::compiler::tier::dry_run(
        &picket_core::compiler::BuildCx::of(&s.c.state),
        &due[0],
        Timestamp::now(),
    )
    .await
    .unwrap();
    assert_eq!(r.status, "done", "{r:?}");
    assert_eq!(r.blocks, Some(5));
    // ads.example is also listed by f-priv (hot): only sec-only.example's two blocks go cold.
    assert_eq!(r.cold_blocks, Some(2), "{r:?}");
    assert!(
        picket_core::compiler::tier::dry_runs_due(&picket_core::compiler::BuildCx::of(&s.c.state))
            .await
            .unwrap()
            .is_empty()
    );
    let (_, st) = get(&s.c, "/bundles/b1/status").await;
    assert_eq!(st["dry_run"]["cold_blocks"], 2, "{st}");
    // The split built: a block the edge read from the cold part checks out.
    let head = build(&s.c, "b1").await.unwrap();
    let mut cold = s.block("b-d", 20, now, "x.sec-only.example", "sec-only.example");
    cold["versions"]["bundles"]["b1"] = json!(short(&head));
    cold["reason"]["cold"] = json!(true);
    s.post(vec![cold]).await;
    s.drain().await;
    let id = picket_core::logs::record::record_id(&ts(now), &s.edge.id, "b-d", 20);
    let (_, d) = get(&s.c, &format!("/logs/{id}")).await;
    assert_eq!(d["attribution"]["self_check"], "ok", "{d}");
}

/// The dry run counts keys by the proposed tiers, not by those the version has: before a first split
/// no key has one, and a hot feed's keys are all hot until it becomes `auto`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dry_run_ranks_keys_by_the_proposed_tiers() {
    use picket_core::compiler::{BuildCx, tier};
    const NAMES: usize = 75_000;
    const LOGGED: usize = 60;
    let s = Setup::new(None).await;
    s.c.state.compiler.set_dry_runs_paused(true);
    save(&s.c, "f-sec", &common::bundles::block_rules("n", NAMES)).await;
    let head = build(&s.c, "b1").await.unwrap();
    // The names are in the shards' bases, as after a while, so the bundle tells what one takes.
    let shards = common::bundles::load(&s.c, &head).2.shards;
    s.c.state.compiler.request(
        &BuildCx::of(&s.c.state),
        "b1",
        picket_core::compiler::Request {
            compact: shards.iter().map(|r| format!("hot/{}", r.shard)).collect(),
            ..Default::default()
        },
        picket_core::scheduler::Priority::P0,
    );
    common::idle(&s.c).await;
    let now = s.c.state.clock.now() - jiff::SignedDuration::from_secs(30);
    let logged = (0..LOGGED).map(|i| {
        let name = common::bundles::random_name("n", i);
        s.block("b-d", i as u64 + 1, now, &name, &name)
    });
    s.post(logged.collect()).await;

    // Listed at one time, the names rank by hash.
    let seed = picket_bundle::hash::bundle_hash_seed("b1");
    let hash_of = |key: &str| picket_bundle::hash::KeyHash::of(seed, key.as_bytes()).0;
    let hash = |i: usize| {
        hash_of(&picket_rules::name::reverse_dotted(
            &common::bundles::random_name("n", i),
        ))
    };
    let mut ranked: Vec<u128> = (0..NAMES).map(hash).collect();
    ranked.sort_unstable();

    let cx = BuildCx::of(&s.c.state);
    let def = |tier: &str| {
        json!({"id": "b1", "name": "b1", "hot_max_mib": 1,
               "feeds": [{"feed": "f-sec", "tier": tier}, {"feed": "f-priv", "tier": "auto"}]})
    };
    // A first split; then a hot feed that becomes an `auto` one.
    for tier in ["auto", "hot", "auto"] {
        put_entity(&s.c, "bundles", "b1", def(tier)).await;
        let due = tier::dry_runs_due(&cx).await.unwrap();
        let r = tier::dry_run(&cx, &due[0], s.c.state.clock.now()).await.unwrap();
        build(&s.c, "b1").await.unwrap();
        common::idle(&s.c).await;
        // The builds make that split. The logged names were hit, so they can be hot in it, and as many
        // others cold in their place.
        let rows = s.c.state.keys.head_rows("b1").unwrap();
        let cold: Vec<&str> = rows
            .iter()
            .filter(|r| r.1 == picket_rules::compile::Part::Cold)
            .map(|r| r.0.as_str())
            .collect();
        let hot = rows.len() - cold.len();
        let mut want = 0;
        if tier == "auto" {
            want = (0..LOGGED).filter(|i| hash(*i) > ranked[hot - 1]).count() as i64;
            assert!(want > 0);
            // The other feed's names are older, so cold whatever their hash.
            let mut named = cold.iter().filter(|k| k.starts_with("example.n"));
            assert!(named.all(|k| hash_of(k) > ranked[hot - 1 - LOGGED]));
        }
        assert_eq!(
            (r.blocks, r.cold_blocks),
            (Some(LOGGED as i64), Some(want)),
            "{tier}"
        );
    }
}

/// A cold name hit while its bundle builds turns hot in the next build, though the query is older than
/// the version that build made; a hit that build has seen asks for none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_name_hit_during_a_build_is_hot_after_the_next_one() {
    use picket_core::compiler::{BuildEvent, tier};
    use picket_rules::compile::Part;
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let state = &s.c.state;
    state.compiler.set_dry_runs_paused(true);
    save(&s.c, "f-sec", &common::bundles::block_rules("n", 75_000)).await;
    let def = json!({"id": "b1", "name": "b1", "hot_max_mib": 1,
                     "feeds": [{"feed": "f-sec", "tier": "auto"}, {"feed": "f-priv"}]});
    put_entity(&s.c, "bundles", "b1", def).await;
    let cx = picket_core::compiler::BuildCx::of(state);
    let due = tier::dry_runs_due(&cx).await.unwrap();
    tier::dry_run(&cx, &due[0], state.clock.now()).await.unwrap();
    build(&s.c, "b1").await.unwrap();
    common::settled(&s.c).await;
    let part = |key: &str| {
        let rows = state.keys.head_rows("b1").unwrap();
        rows.iter().find(|r| r.0 == key).unwrap().1
    };
    let rows = state.keys.head_rows("b1").unwrap();
    let key = rows.iter().find(|r| r.1 == Part::Cold).unwrap().0.clone();
    let name = picket_rules::name::reverse_dotted(&key);

    // The query comes after the names were listed and before the build that is held at its commit.
    time.advance(std::time::Duration::from_secs(60));
    let asked = state.clock.now();
    time.advance(std::time::Duration::from_secs(60));
    let (reached, at_commit) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    state.compiler.pause_next_commit(Box::pin(async move {
        reached.send(()).unwrap();
        released.await.unwrap();
    }));
    let request = || {
        state.compiler.request(
            &cx,
            "b1",
            picket_core::compiler::Request::default(),
            picket_core::scheduler::Priority::P0,
        );
    };
    let mut events = state.compiler.events();
    state.compiler.request(
        &cx,
        "b1",
        picket_core::compiler::Request {
            force: true,
            ..Default::default()
        },
        picket_core::scheduler::Priority::P0,
    );
    tokio::time::timeout(common::wait::LIMIT, at_commit)
        .await
        .expect("the build reaches its commit")
        .unwrap();
    s.post(vec![s.block("b-p", 1, asked, &name, &name)]).await;
    s.drain().await;
    let hits: i64 = s.scalar_core("SELECT count(*) FROM bundle_key_hits").await;
    assert_eq!(hits, 1);
    release.send(()).unwrap();
    common::wait::next_build(&s.c, &mut events, "b1").await;
    assert_eq!(part(&key), Part::Cold, "that build read the hits before");

    request();
    let e = common::wait::next_build(&s.c, &mut events, "b1").await;
    assert!(matches!(e, BuildEvent::Built { .. }), "{e:?}");
    assert_eq!(part(&key), Part::Hot);
    request();
    let e = common::wait::next_build(&s.c, &mut events, "b1").await;
    assert!(matches!(e, BuildEvent::UpToDate { .. }), "{e:?}");
}

/// Evidence at its caps (core.md §9): half the first and half the latest copies, exact counts,
/// and `alert_evidence_full` when the budget fills.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_keeps_first_and_latest_within_its_caps() {
    let s = Setup::new(Some(
        json!({"alerts": {"evidence_per_alert": 10, "evidence_total_mib": 1}}),
    ))
    .await;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(120);
    s.post(vec![s.block("b-e", 1, t0, "ads.example", "ads.example")])
        .await;
    s.drain().await;
    let a = s
        .alert(&picket_core::alerts::category_blocked_key(
            "tablet",
            "ads.example",
        ))
        .await
        .unwrap();
    let id = a["id"].as_i64().unwrap();
    wait("capture to start", || async {
        let (_, ev) = get(&s.c, &format!("/alerts/{id}/evidence")).await;
        ev["rule"].is_object()
    })
    .await;
    let mut lines = Vec::new();
    for i in 0..20u64 {
        lines.push(s.block(
            "b-e",
            i + 2,
            t0 + jiff::SignedDuration::from_secs(i as i64 + 1),
            &format!("h{i}.ads.example"),
            "ads.example",
        ));
    }
    s.post(lines).await;
    s.drain().await;
    let (_, ev) = get(&s.c, &format!("/alerts/{id}/evidence")).await;
    // In event-time order (the view pages newest stored first).
    let mut items: Vec<(&str, &str)> = ev["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["ts"].as_str().unwrap(), r["qname"].as_str().unwrap()))
        .collect();
    items.sort();
    let names: Vec<&str> = items.into_iter().map(|(_, n)| n).collect();
    assert_eq!(names.len(), 10, "{names:?}");
    // The first five and the latest five.
    assert_eq!(names[0], "ads.example");
    assert_eq!(names[4], "h3.ads.example");
    assert_eq!(names[5], "h15.ads.example");
    assert_eq!(names[9], "h19.ads.example");
    assert_eq!(ev["counts"]["client"]["tablet"], 21, "{ev}");
    assert_eq!(ev["counts"]["name"].as_object().unwrap().len(), 21);
    // Fill the budget: alert_evidence_full.
    let filler = "x".repeat(1024 * 1024);
    let id2 = id;
    s.c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, 'e', 'b', 999999, '2000-01-01T00:00:00.000000Z', ?2)",
                rusqlite::params![id2, filler],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::logs::evidence::check_budget(&s.c.state, &s.c.state.alerts)
        .await
        .unwrap();
    let full = s.alert("alert_evidence_full").await.expect("alert_evidence_full");
    assert_eq!(full["severity"], "critical");
    // Full: counts go on, nothing more is copied.
    s.post(vec![s.block(
        "b-e",
        100,
        Timestamp::now(),
        "late.ads.example",
        "ads.example",
    )])
    .await;
    s.drain().await;
    let (_, ev) = get(&s.c, &format!("/alerts/{id}/evidence")).await;
    assert!(
        ev["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["qname"] != "late.ads.example")
    );
    assert_eq!(ev["counts"]["client"]["tablet"], 22);
}

/// Attribution against parts from different heads (core.md §6 step 1; api.md §5 `versions`): a
/// key is replayed against its own shard's head, so a rule a newer head removed still decides
/// while that shard is on the previous head.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parts_replay_against_their_own_heads() {
    let s = Setup::new(None).await;
    let head1 = s.b1.clone();
    // Head 2: f-sec drops tracker.example's rule and adds another.
    save(&s.c, "f-sec", "||ads.example^\n||198.51.100.7^\n||new.example^\n").await;
    save(&s.c, "f-priv", "||ads.example^\n").await;
    let head2 = build(&s.c, "b1").await.unwrap();
    assert_ne!(head1, head2);
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let mut parts = s.block("b-v", 1, now, "tracker.example", "tracker.example");
    parts["versions"]["bundles"]["b1"] = json!({
        "head": short(&head2),
        "shards": {"0": short(&head1)},
        "ip_shards": {},
        "segments": {"patterns.bin": short(&head2), "rich.json": short(&head1)},
    });
    let mut plain = s.block("b-v", 2, now, "tracker.example", "tracker.example");
    plain["versions"]["bundles"]["b1"] = json!(short(&head2));
    s.post(vec![parts, plain]).await;
    s.drain().await;
    let id = picket_core::logs::record::record_id(&ts(now), &s.edge.id, "b-v", 1);
    let (_, d) = get(&s.c, &format!("/logs/{id}")).await;
    assert_eq!(d["attribution"]["self_check"], "ok", "shard 0 is on head 1: {d}");
    assert!(
        d["attribution"]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["role"] == "decisive" && m["feed"] == "f-priv")
    );
    let id = picket_core::logs::record::record_id(&ts(now), &s.edge.id, "b-v", 2);
    let (_, d) = get(&s.c, &format!("/logs/{id}")).await;
    assert_eq!(
        d["attribution"]["self_check"], "mismatch",
        "head 2 has no such rule: {d}"
    );
    assert!(d["attribution"]["matches"].as_array().unwrap().is_empty());
}

/// Blocks of one device under one domain share an alert. While it is open, a later block for a
/// lesser reason takes away neither its warning nor what explains it, but counts and is in the
/// history; once resolved, the next block sets it afresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_privacy_block_keeps_an_open_security_warning() {
    let s = Setup::new(None).await;
    for (id, category) in [("q-sec", "security"), ("q-priv", "privacy")] {
        let body = json!({"id": id, "name": id, "module": "http_json", "category": category,
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
            "recheck": {"enabled": false}});
        put_entity(&s.c, "lookup-providers", id, body).await;
    }
    let profile = json!({"id": "p-both", "name": "p-both",
        "lookup_providers": [{"provider": "q-sec", "timing": "before_answer"}, {"provider": "q-priv", "timing": "before_answer"}],
        "traffic_alerts": {"lookup_providers": ["q-sec", "q-priv"]}});
    put_entity(&s.c, "profiles", "p-both", profile).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30); // flaky-ok: only within the log retention
    let block = async |seq: u64, provider: &str| {
        let reason = json!({"step": 4, "kind": "lookup", "stage": "query", "provider": provider});
        let mut r = s.q("b-sev", seq, now, "bad.example", "block", reason);
        r["profile"] = json!("p-both");
        r["lookups"] = json!([{"provider": provider, "verdict": "block", "cached": false, "obtained_at": ts(now),
            "gen": "0000000000000000", "ms": 12, "timed_out": false, "retry": false}]);
        s.post(vec![r]).await;
        assert_eq!(s.drain().await, 1);
        let key = picket_core::alerts::category_blocked_key("tablet", "bad.example");
        s.alert(&key).await.expect("category_blocked")
    };
    assert_eq!(block(1, "q-priv").await["severity"], "info");
    let warned = block(2, "q-sec").await;
    assert_eq!(warned["severity"], "warning");
    assert_eq!(warned["details"]["providers"][0]["provider"], "q-sec");
    let a = block(3, "q-priv").await;
    assert_eq!(
        (&a["title"], &a["details"]),
        (&warned["title"], &warned["details"]),
        "the warning still says what caused it"
    );
    let (_, history, _) = s.c.state.alerts.get(a["id"].as_i64().unwrap()).await.unwrap();
    let by: Vec<Value> = history
        .iter()
        .map(|h| h.detail.as_ref().unwrap()["providers"][0]["provider"].clone())
        .collect();
    assert_eq!(by, ["q-priv", "q-sec", "q-priv"]);
    assert_eq!(
        (&a["severity"], &a["count"]),
        (&json!("warning"), &json!(3)),
        "{a}"
    );
    s.c.state
        .alerts
        .resolve_id(a["id"].as_i64().unwrap())
        .await
        .unwrap();
    let a = block(4, "q-priv").await;
    assert_eq!(
        (&a["severity"], &a["state"]),
        (&json!("info"), &json!("open")),
        "{a}"
    );
    assert_eq!(a["details"]["providers"][0]["provider"], "q-priv", "{a}");
}

/// `category_blocked` for a block by a sync lookup (core.md §9 "Block alerts per profile";
/// build-and-test.md §5 "Block alerts", each `traffic_alerts.lookup_providers` setting): unset alerts on every
/// `security` provider, a list on the providers it names (a non-security one raises `info`), `[]`
/// on none. The alert keys on (device, domain) with the feed blocks' evidence rule and edge, and
/// names the provider's reason and detail; analysing again or a resent record adds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_lookup_blocks_raise_category_blocked_per_traffic_alerts_lookup_providers() {
    let s = Setup::new(None).await;
    for (id, category) in [("q-sec", "security"), ("q-priv", "privacy")] {
        put_entity(
            &s.c,
            "lookup-providers",
            id,
            json!({"id": id, "name": id, "module": "http_json", "category": category,
                   "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
                   "recheck": {"enabled": false}}),
        )
        .await;
    }
    for (id, alerting) in [
        ("p-unset", None),
        ("p-list", Some(json!(["q-priv"]))),
        ("p-none", Some(json!([]))),
    ] {
        let mut body = json!({"id": id, "name": id,
            "lookup_providers": [{"provider": "q-sec", "timing": "before_answer"}, {"provider": "q-priv", "timing": "before_answer"}]});
        if let Some(a) = alerting {
            body["traffic_alerts"]["lookup_providers"] = a;
        }
        put_entity(&s.c, "profiles", id, body).await;
    }
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let item = |provider: &str| {
        json!({"provider": provider, "verdict": "block", "score": 0.97, "reason": format!("{provider}: risk >= 7"),
               "cached": false, "obtained_at": ts(now), "gen": "0000000000000000", "ms": 12,
               "timed_out": false, "retry": false, "detail": {"risk": 9, "list": "malware"}})
    };
    let clean = json!({"provider": "q-priv", "verdict": "clean", "cached": true, "gen": "0000000000000000",
                       "ms": 0, "timed_out": false, "retry": false});
    let rec = |seq: u64, profile: &str, device: &str, qname: &str, lookups: Value| {
        let mut r = s.q(
            "b-lk",
            seq,
            now,
            qname,
            "block",
            json!({"step": 4, "kind": "lookup", "stage": "query", "provider": lookups[0]["provider"]}),
        );
        r["profile"] = json!(profile);
        r["device"] = json!(device);
        r["answers"] = json!(["0.0.0.0"]);
        r["lookups"] = lookups;
        r
    };
    const LISTED: &str = "02:00:00:00:00:01";
    list_clients(&s.c, &[(&s.edge, &[("c-listed", LISTED)])]).await;
    let records = vec![
        // Unset: every security provider alerts (warning), a privacy one doesn't.
        rec(
            1,
            "p-unset",
            LISTED,
            "www.bad.example",
            json!([item("q-sec"), clean.clone()]),
        ),
        rec(2, "p-unset", "dev-2", "priv.example", json!([item("q-priv")])),
        // A list: only the providers it names, a non-security one at `info`.
        rec(3, "p-list", "dev-3", "listed.example", json!([item("q-priv")])),
        rec(4, "p-list", "dev-4", "unlisted.example", json!([item("q-sec")])),
        // []: none.
        rec(
            5,
            "p-none",
            "dev-5",
            "none.example",
            json!([item("q-sec"), item("q-priv")]),
        ),
    ];
    s.post(records.clone()).await;
    assert_eq!(s.drain().await, 5);

    let key = |d: &str, n: &str| picket_core::alerts::category_blocked_key(d, n);
    let a = s
        .alert(&key(LISTED, "www.bad.example"))
        .await
        .expect("unset traffic_alerts.lookup_providers: a security provider's Block alerts");
    assert_eq!(a["severity"], "warning", "{a}");
    assert_eq!(a["edge"], json!(s.edge.id), "{a}");
    assert_eq!(a["details"]["domain"], "bad.example", "{a}");
    let providers = a["details"]["providers"].as_array().expect("providers");
    assert_eq!(providers.len(), 1, "only Blocks from alerting providers: {a}");
    assert_eq!(providers[0]["provider"], "q-sec");
    assert_eq!(providers[0]["category"], "security");
    assert_eq!(providers[0]["reason"], "q-sec: risk >= 7");
    assert_eq!(providers[0]["detail"]["list"], "malware");
    // F3 (providers.md §4 `score: Option<f32>`): the provider's 0.97 stays 0.97, not the f32's
    // widened 0.9700000286102296, in the alert and in the record's view.
    assert_eq!(providers[0]["score"], json!(0.97), "{a}");
    let (_, page) = get(&s.c, "/logs?qname=www.bad.example&match=exact").await;
    let rid = page["items"][0]["id"]
        .as_str()
        .expect("the record's id")
        .to_string();
    let (_, rec) = get(&s.c, &format!("/logs/{rid}")).await;
    assert_eq!(rec["lookups"][0]["score"], json!(0.97), "{rec}");
    // providers.md §4, api.md §5: the record's view holds the module's detail as the object the
    // alert's `details.providers[]` holds, not as JSON text.
    assert_eq!(rec["lookups"][0]["detail"], providers[0]["detail"], "{rec}");
    assert_eq!(rec["lookups"][0]["detail"]["list"], "malware", "{rec}");
    let id = a["id"].as_i64().unwrap();
    wait("the lookup alert's evidence", || async {
        let (_, ev) = get(&s.c, &format!("/alerts/{id}/evidence")).await;
        ev["items"].as_array().is_some_and(|i| !i.is_empty())
    })
    .await;
    let (_, ev) = get(&s.c, &format!("/alerts/{id}/evidence")).await;
    assert_eq!(ev["items"][0]["qname"], "www.bad.example", "{ev}");
    assert_eq!(ev["rule"]["device"], LISTED, "{ev}");
    // The alert and its copies keep the MAC; what is read names the device's ID beside it.
    assert_eq!(ev["items"][0]["device"], LISTED, "{ev}");
    assert_eq!(ev["items"][0]["device_id"], "c-listed", "{ev}");
    let (_, copy) = get(&s.c, &format!("/alerts/{id}/evidence/{rid}")).await;
    assert_eq!(copy["item"]["device_id"], "c-listed", "{copy}");
    let (_, detail) = get(&s.c, &format!("/alerts/{id}")).await;
    assert_eq!(detail["device_id"], "c-listed", "{detail}");
    assert_eq!(ev["rule"]["domain"], "bad.example", "{ev}");

    assert!(
        s.alert(&key("dev-2", "priv.example")).await.is_none(),
        "unset traffic_alerts.lookup_providers: a privacy provider doesn't alert"
    );
    let a = s
        .alert(&key("dev-3", "listed.example"))
        .await
        .expect("a listed provider alerts");
    assert_eq!(a["severity"], "info", "a non-security provider: {a}");
    assert_eq!(a["details"]["providers"][0]["provider"], "q-priv", "{a}");
    assert!(
        s.alert(&key("dev-4", "unlisted.example")).await.is_none(),
        "a provider the list doesn't name doesn't alert"
    );
    assert!(
        s.alert(&key("dev-5", "none.example")).await.is_none(),
        "traffic_alerts.lookup_providers [] turns them off"
    );
    let n: i64 = s
        .scalar_core("SELECT count(*) FROM alerts WHERE kind = 'category_blocked'")
        .await;
    assert_eq!(n, 2);

    // Exactly once: nothing left to analyse, and a resent batch is deduplicated.
    assert_eq!(s.drain().await, 0);
    s.post(records).await;
    s.drain().await;
    let (count, history): (i64, i64) = (
        s.scalar_core("SELECT sum(count) FROM alerts WHERE kind = 'category_blocked'")
            .await,
        s.scalar_core(
            "SELECT count(*) FROM alert_history WHERE alert_id IN
               (SELECT id FROM alerts WHERE kind = 'category_blocked')",
        )
        .await,
    );
    assert_eq!((count, history), (2, 2));
}

/// #188: a record analysed after its feeds changed shows each rule's format as the version it
/// names read the feed: one feed's format edited since, another removed, deleted and created again
/// in another format; neither shows today's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_attribution_keeps_each_rules_format() {
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![s.block("b-f", 1, now, "ads.example", "ads.example")])
        .await;
    // f-sec read as hosts from now on; f-priv out of the bundle, deleted and created again as
    // plain, its purge done.
    put_entity(
        &s.c,
        "feeds",
        "f-sec",
        json!({"id": "f-sec", "name": "f-sec", "format": "hosts", "category": "security"}),
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f-sec"}]}),
    )
    .await;
    let r = ui(&s.c, Method::DELETE, "/feeds/f-priv")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    manual_feed(&s.c, "f-priv", json!({"format": "plain", "category": "privacy"})).await;
    wait("the purge and the re-read", || async {
        s.scalar_core::<i64>("SELECT count(*) FROM feed_purges").await == 0
            && s.scalar_core::<i64>(
                "SELECT count(*) FROM feed_runs WHERE feed_id = 'f-sec' AND params_json LIKE '%\"hosts\"%'",
            )
            .await
                > 0
    })
    .await;
    save(&s.c, "f-priv", "ads.example\n").await;
    assert_eq!(s.drain().await, 1);
    let id = picket_core::logs::record::record_id(&ts(now), &s.edge.id, "b-f", 1);
    let (_, d) = get(&s.c, &format!("/logs/{id}")).await;
    assert_eq!(d["attribution"]["state"], "complete", "{d}");
    let formats: Vec<(String, Value)> = d["attribution"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["feed"].as_str().unwrap().to_string(), m["format"].clone()))
        .collect();
    assert_eq!(formats.len(), 2, "{d}");
    for (feed, format) in &formats {
        assert_eq!(format, "adblock", "{feed}: the format its run was read in: {d}");
    }
}

/// #188: a version that records an expiry sweep takes the format from the applied run the sweep
/// followed, which read the rows: the sweep's own parameters are the definition at the sweep (here
/// a `format` edit waiting for its re-ingest).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_recording_a_sweep_takes_the_format_its_rows_were_read_in() {
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![s.block("b-f", 1, now, "ads.example", "ads.example")])
        .await;
    // A sweep of f-sec after its last applied run, run under a `hosts` definition, and b1's
    // versions recording it.
    s.c.state
        .db
        .write(|db| {
            let tx = db.transaction()?;
            tx.execute(
                "INSERT INTO feed_runs(id, feed_id, status, kind, params_json)
                 SELECT max(id) + 1, 'f-sec', 'expired', 'expire', '{\"format\":\"hosts\"}' FROM feed_runs",
                [],
            )?;
            let sweep = tx.last_insert_rowid();
            tx.execute(
                "UPDATE bundle_versions SET feed_runs_json = json_set(feed_runs_json, '$.\"f-sec\"', ?1)
                 WHERE bundle_id = 'b1'",
                [sweep],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert_eq!(s.drain().await, 1);
    let id = picket_core::logs::record::record_id(&ts(now), &s.edge.id, "b-f", 1);
    let (_, d) = get(&s.c, &format!("/logs/{id}")).await;
    assert_eq!(d["attribution"]["state"], "complete", "{d}");
    let sec: Vec<&Value> = d["attribution"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["feed"] == "f-sec")
        .map(|m| &m["format"])
        .collect();
    assert_eq!(sec, vec![&json!("adblock")], "{d}");
}

/// Compare the same batch through core's gzip ingestion and SQLite partition writer. Vary
/// offsets and source names across rows so compression sees more than one repeated trace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "waterfall batch size and storage measurement"]
async fn waterfall_batch_cost() {
    use std::io::Write;
    for capture in [false, true] {
        let s = Setup::new(None).await;
        let at = Timestamp::now() - jiff::SignedDuration::from_secs(60);
        let mut body = Vec::new();
        let start = std::time::Instant::now();
        for i in 0..1000 {
            let mut q = s.q(
                "cost",
                i + 1,
                at + jiff::SignedDuration::from_micros(i as i64),
                "www.example",
                "allow",
                Value::Null,
            );
            let d = (i * 71) % 911;
            q["us"] = json!({"total": d + 20, "filter": 2});
            if capture {
                q["us"]["trace"] = json!({"truncated":false,"spans":[
                    {"id":0,"operation":"admission","start_us":0,"duration_us":1,"outcome":"admitted"},
                    {"id":1,"operation":"query_filter","start_us":1,"duration_us":2,"outcome":"pass"},
                    {"id":2,"operation":"answer_cache","start_us":4,"duration_us":1,"outcome":"miss","source":"g"},
                    {"id":3,"operation":"resolution","start_us":6,"duration_us":d+3,"outcome":"answer","source":"g"},
                    {"id":4,"parent":3,"operation":"upstream_attempt","start_us":7,"duration_us":d,"outcome":"answer","source":format!("u{}",i%4),"role":"primary"},
                    {"id":5,"operation":"response_checks","start_us":d+9,"duration_us":2,"outcome":"pass"},
                    {"id":6,"operation":"reply","start_us":d+12,"duration_us":1,"outcome":"ready"}
                ]});
            }
            serde_json::to_writer(&mut body, &q).unwrap();
            body.push(b'\n');
        }
        let preparation = start.elapsed();
        let start = std::time::Instant::now();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&body).unwrap();
        let gz = gz.finish().unwrap();
        let compressed = gz.len();
        let compress = start.elapsed();
        let start = std::time::Instant::now();
        assert_eq!(s.edge.post_raw_logs(gz).await.status(), 200);
        let post = start.elapsed();
        assert_eq!(s.part::<u64>(at, "SELECT count(*) FROM events"), 1000);
        let size: u64 = s.part(
            at,
            "SELECT page_count*page_size FROM pragma_page_count, pragma_page_size",
        );
        println!(
            "capture={capture} raw={} gzip={compressed} partition={size} prepare={preparation:?} compress={compress:?} post={post:?}",
            body.len()
        );
        if capture {
            let mut lines = Vec::new();
            for i in 0..1000u64 {
                let stamp = ts(at + jiff::SignedDuration::from_micros(i as i64));
                let end = (i * 71) % 911 + 21;
                serde_json::to_writer(&mut lines, &json!({"t":"delivery","ts":stamp,"boot":"cost",
                    "seq":1001+i,"query_seq":1+i,"delivery":{"outcome":"sent","start_us":end,"end_us":end+3}})).unwrap();
                lines.push(b'\n');
            }
            let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gzip.write_all(&lines).unwrap();
            let bytes = gzip.finish().unwrap();
            let zipped = bytes.len();
            let start = std::time::Instant::now();
            assert_eq!(s.edge.post_raw_logs(bytes).await.status(), 200);
            let elapsed = start.elapsed();
            common::wait::poll("every delivery stored", || async {
                s.part::<u64>(
                    at,
                    "SELECT count(*) FROM events WHERE json_extract(trace_json,'$.delivery.outcome')='sent'",
                ) == 1000
            })
            .await;
            let stored = start.elapsed();
            let size: u64 = s.part(
                at,
                "SELECT page_count*page_size FROM pragma_page_count, pragma_page_size",
            );
            println!(
                "delivery raw={} gzip={zipped} partition={size} ack={elapsed:?} stored={stored:?}",
                lines.len()
            );
        }
    }
}

/// #729: a block an edge logged raises `category_blocked` keyed on the device's
/// edge-scoped key, so two devices behind one name stay apart; the alert carries the record's
/// time (`answered_at`) and UniFi evidence for the original query link, and keeps the device's
/// context at the record's time (its port and switch) after the topology history is purged. The
/// query log shows the same evidence and context.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn integrated_blocks_keep_event_time_device_context() {
    use picket_api::unifi::{Topology, TopologyEvent, TopologyKind, TopologySource, Uplink};
    const MAC1: &str = "aa:00:00:00:00:01";
    const MAC2: &str = "aa:00:00:00:00:02";
    const SW: &str = "dd:00:00:00:00:01";
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let at_ms = now.as_millisecond();
    let assignment = "ab".repeat(32);
    let edge = s.edge.id.clone();
    // The edge served site s1 under that assignment; the laptop has been on port 3 for an hour.
    {
        let (edge, a) = (edge.clone(), assignment.clone());
        s.c.state
            .db
            .write(move |c| {
                c.execute(
                    "INSERT INTO unifi_assignments(edge_id, assignment_id, generation, site_id, created_at, body_json)
                     VALUES (?1, ?2, 'g1', 's1', '2026-01-01T00:00:00Z', '{}')",
                    rusqlite::params![edge, a],
                )?;
                let t = Topology {
                    batch_id: "b1".into(),
                    generation: "g1".into(),
                    site: "s1".into(),
                    history_from_ms: Some(at_ms - 3_600_000),
                    history_to_ms: Some(at_ms + 60_000),
                    events: vec![TopologyEvent {
                        key: "h:1".into(),
                        at_ms: at_ms - 3_600_000,
                        mac: MAC1.into(),
                        kind: TopologyKind::Connected,
                        source: TopologySource::History,
                        wired: Some(true),
                        uplink: Uplink {
                            switch_mac: Some(SW.into()),
                            port: Some(3),
                            ..Default::default()
                        },
                        ..Default::default()
                    }],
                    ..Default::default()
                };
                picket_core::unifi::topology::store_batch(c, &t, at_ms + 60_000)?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }
    let integrated = |seq: u64, mac: &str| {
        let mut r = s.block("b-u", seq, now, "ads.example", "ads.example");
        r["mac"] = json!(mac);
        r["network"] = json!("n1");
        r["assignment"] = json!(assignment);
        r["selected"] = json!("group_profile");
        r["device_key"] = json!(format!("mac:{mac}"));
        r
    };
    s.post(vec![integrated(1, MAC1), integrated(2, MAC2)]).await;
    assert_eq!(s.drain().await, 2);

    let key =
        |mac: &str| picket_core::alerts::category_blocked_key(&format!("{edge}/mac:{mac}"), "ads.example");
    let a = s.alert(&key(MAC1)).await.expect("the laptop's alert");
    assert!(
        s.alert(&key(MAC2)).await.is_some(),
        "another device behind the same name keeps its own alert"
    );
    let d = &a["details"];
    assert_eq!(d["answered_at"], json!(ts(now)), "{d}");
    assert_eq!(d["edge"], json!(edge));
    assert_eq!(d["assignment"], json!(assignment));
    assert_eq!(d["mac"], MAC1);
    assert_eq!(d["network"], "n1");
    assert_eq!(d["selected"], "group_profile");
    assert_eq!(d["device"], "tablet", "the name stays the display");
    let id = a["id"].as_i64().unwrap();
    let (st, detail) = get(&s.c, &format!("/alerts/{id}")).await;
    assert_eq!(st, 200, "{detail}");
    let share: String = s
        .scalar_core(&format!("SELECT quota_group FROM alerts WHERE id = {id}"))
        .await;
    assert_eq!(
        share,
        format!("{edge}/mac:{MAC1}"),
        "whose share of the kind it takes"
    );
    let ctx = detail["device_context"].clone();
    assert_eq!(ctx["mac"], MAC1, "{ctx}");
    assert_eq!(ctx["switch_mac"], SW);
    assert_eq!(ctx["port"], 3);
    assert_eq!(ctx["location"], "observed");
    assert_eq!(ctx["identity"], "observed");
    assert_eq!(ctx["confidence"], "observed");
    assert_eq!(ctx["site"], "s1");
    assert_eq!(ctx["record"], d["record"]);

    // The query log keeps the evidence, and joins the topology at the record's time.
    let record = d["record"].as_str().unwrap();
    let (st, q) = get(&s.c, &format!("/logs/{record}")).await;
    assert_eq!(st, 200, "{q}");
    assert_eq!(q["mac"], MAC1);
    assert_eq!(q["assignment"], json!(assignment));
    assert_eq!(q["device_key"], json!(format!("mac:{MAC1}")));
    let tag = format!("picket_{}", q["profile"].as_str().unwrap().replace('-', "_"));
    assert_eq!(q["ctag"], json!(tag));
    assert_eq!(q["device_context"]["port"], 3, "{q}");

    // Purged history: the alert keeps what it saw.
    s.c.state
        .db
        .write(|c| {
            c.execute_batch(
                "DELETE FROM unifi_topology; DELETE FROM unifi_topology_ips; DELETE FROM unifi_topology_spans;
                 DELETE FROM unifi_assignments;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (_, after) = get(&s.c, &format!("/alerts/{id}")).await;
    assert_eq!(after["device_context"], ctx);
    let (_, q) = get(&s.c, &format!("/logs/{record}")).await;
    assert_eq!(
        q["device_context"]["location"], "unknown",
        "the log's join has nothing left"
    );
    assert_eq!(
        q["device_context"]["gap"], "assignment_unknown",
        "the assignment the record names is gone with the history: an explicit gap"
    );
}

/// #729 delayed feed alerts: two devices on the first edge, sharing one display name, and the
/// first device also on a second edge, ask for one name; a device-free record (no key, no name)
/// asks too. A later feed entry raises one `category_answered` per (edge, device), each counting
/// its own answer, naming its own record (`answered_at`, edge, device key) and keeping that
/// record's device context and only that device's evidence on that edge, after the logs are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_match_alerts_each_device_on_its_edge() {
    let s = Setup::new(None).await;
    let e2 = common::edge::FakeEdge::registered(&s.c, "e2").await;
    s.c.state.edges.publisher.render(&s.c.state, None).await.unwrap();
    let mut config2 = String::new();
    wait("the second edge's config", || {
        let cur = s.c.state.edges.publisher.current(&e2.id);
        if let Some(p) = &cur {
            config2 = p.config_id.clone();
        }
        let ok = cur.is_some();
        async move { ok }
    })
    .await;
    let then =
        picket_core::logs::partition::hour_start(&(Timestamp::now() - jiff::SignedDuration::from_mins(150)));
    // An edge's record of `mac` from `addr`, its device named `tablet` on both.
    let integrated = |seq: u64, offset_s: i64, mac: &str, addr: &str| {
        let mut r = s.q(
            "b-d",
            seq,
            then + jiff::SignedDuration::from_secs(offset_s),
            "late.example",
            "allow",
            Value::Null,
        );
        r["source_addr"] = json!(addr);
        r["mac"] = json!(mac);
        r["network"] = json!("lan");
        r["selected"] = json!("network_profile");
        r["device_key"] = json!(format!("mac:{mac}"));
        r
    };
    let first = integrated(1, 10, "aa:00:00:00:00:01", "192.0.2.10");
    let second = integrated(2, 2, "aa:00:00:00:00:02", "192.0.2.11");
    let mut anonymous = s.q(
        "b-d",
        3,
        then + jiff::SignedDuration::from_secs(3),
        "late.example",
        "allow",
        Value::Null,
    );
    anonymous["source_addr"] = json!("192.0.2.99");
    anonymous.as_object_mut().unwrap().remove("device");
    let mut elsewhere = integrated(4, 4, "aa:00:00:00:00:01", "192.0.2.10");
    elsewhere["versions"]["config"] = json!(short(&config2));
    s.post(vec![first, second, anonymous]).await;
    let r = e2.post_logs(&[elsewhere]).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    s.drain().await;
    picket_core::logs::analysis::drain_retro(&s.c.state)
        .await
        .unwrap();
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n||late.example^\n",
    )
    .await;
    let hits = picket_core::logs::analysis::drain_retro(&s.c.state)
        .await
        .unwrap();
    assert_eq!(hits, 4);
    let e1 = s.edge.id.clone();
    let expected = [
        (e1.clone(), format!("{e1}/mac:aa:00:00:00:00:01"), 1i64, 10i64),
        (e1.clone(), format!("{e1}/mac:aa:00:00:00:00:02"), 2, 2),
        (e1.clone(), "192.0.2.99".to_string(), 3, 3),
        (e2.id.clone(), format!("{}/mac:aa:00:00:00:00:01", e2.id), 4, 4),
    ];
    let n: i64 = s
        .scalar_core("SELECT count(*) FROM alerts WHERE kind = 'category_answered'")
        .await;
    assert_eq!(n, 4, "one alert per edge and device");
    let mut ids = Vec::new();
    for (edge, device, seq, offset_s) in &expected {
        let key = picket_core::alerts::category_answered_key(
            picket_core::alerts::AnsweredBy::Feed("f-sec"),
            Some((edge, device)),
            "late.example",
        );
        let a = s.alert(&key).await.unwrap_or_else(|| panic!("{key}"));
        assert_eq!(a["count"], 1, "{key}");
        assert_eq!(a["edge"], json!(edge));
        assert_eq!(a["details"]["edge"], json!(edge));
        let at = ts(then + jiff::SignedDuration::from_secs(*offset_s));
        assert_eq!(a["details"]["answered_at"], json!(at), "{key}");
        let id = a["id"].as_i64().unwrap();
        picket_core::logs::evidence::run_backfill(&s.c.state, id)
            .await
            .unwrap();
        let share: String = s
            .scalar_core(&format!("SELECT quota_group FROM alerts WHERE id = {id}"))
            .await;
        assert_eq!(share, *device, "whose share of the kind it takes");
        ids.push((id, *seq, *offset_s, edge.clone(), device.clone()));
    }
    // Each alert's evidence is its own device's record on its edge, nothing else.
    for (id, seq, _, edge, _) in &ids {
        let copies: String = s
            .scalar_core(&format!(
                "SELECT group_concat(json_extract(record_json, '$.edge') || '#' || json_extract(record_json, '$.seq'))
                 FROM alert_evidence WHERE alert_id = {id}"
            ))
            .await;
        assert_eq!(copies, format!("{edge}#{seq}"), "alert {id}");
    }
    // A late-arriving earlier query for e1/mac1 matched on a subsequent delayed-feed pass
    // replaces that alert's original context (at, source_addr, answered_at) with the earlier one.
    let earlier_first = integrated(5, 1, "aa:00:00:00:00:01", "192.0.2.12");
    s.post(vec![earlier_first]).await;
    s.drain().await;
    let late_hits = picket_core::logs::analysis::drain_retro(&s.c.state)
        .await
        .unwrap();
    assert_eq!(late_hits, 1);
    let first_key = picket_core::alerts::category_answered_key(
        picket_core::alerts::AnsweredBy::Feed("f-sec"),
        Some((&e1, &format!("{e1}/mac:aa:00:00:00:00:01"))),
        "late.example",
    );
    let updated = s.alert(&first_key).await.unwrap();
    assert_eq!(updated["count"], 2, "{updated}");
    assert_eq!(
        updated["details"]["answered_at"],
        json!(ts(then + jiff::SignedDuration::from_secs(1))),
        "{updated}"
    );
    ids[0].2 = 1;
    // The logs go: each alert keeps its earliest matched record's context; the device-free one has none.
    for (hour, path) in picket_core::logs::LogStore::new(&s.c.state.data_dir)
        .list()
        .unwrap()
    {
        let _ = hour;
        std::fs::remove_file(path).unwrap();
    }
    for (id, seq, offset_s, edge, device) in &ids {
        let (st, v) = get(&s.c, &format!("/alerts/{id}")).await;
        assert_eq!(st, 200, "{v}");
        let ctx = &v["device_context"];
        if *seq == 3 {
            assert!(ctx.is_null(), "{v}");
            continue;
        }
        assert_eq!(ctx["edge"], json!(edge));
        assert_eq!(
            ctx["at"],
            json!(ts(then + jiff::SignedDuration::from_secs(*offset_s)))
        );
        assert_eq!(format!("{edge}/{}", ctx["device_key"].as_str().unwrap()), *device);
        if *seq == 1 {
            assert_eq!(ctx["source_addr"], json!("192.0.2.12"), "{v}");
        }
    }
}

/// A trial's match on a hint or the target of a rewritten HTTPS/SVCB answer is replayed at the
/// stage the edge matched: the hint before the target, and the target too
/// when the reply was cut off and the record holds only its preview. A hint left out of a cut
/// preview stays the match, not the target after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trials_match_the_hints_and_targets_of_a_rewritten_service_answer() {
    use hickory_proto::rr::RecordType;

    let s = Setup::new(None).await;
    let (_, status) = get(&s.c, "/bundles/trial-b/status").await;
    let head = status["head"].as_str().unwrap();

    let now = Timestamp::now();
    let target = "x.trial.example";
    let hint = [("ipv4hint".to_string(), "203.0.113.9".to_string())];
    let mut lines = Vec::new();
    let cut = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"];
    for (base, qtype) in [(0, RecordType::HTTPS), (10, RecordType::SVCB)] {
        for (seq, stage, key, params) in [
            (1, "svcb", "trial.example", Some(&[][..])),
            (2, "svcb_hint", "203.0.113.9", Some(&hint[..])),
            (3, "svcb", "trial.example", None),
            (4, "svcb_hint", "203.0.113.9", None),
        ] {
            let qname = format!("rw{seq}.example");
            let reason = json!({"step": 3, "bundle": "b1", "key": qname, "kind": "subs", "stage": "query"});
            let mut r = s.q("b-svc", base + seq, now, &qname, "rewrite", reason);
            r["qtype"] = json!(qtype.to_string());
            r["targets"] = json!([target]);
            r["trials"] = json!([{"bundle": "trial-b", "head": head, "stage": stage, "key": key}]);
            if let Some(params) = params {
                r["response"] = service_response(&qname, qtype, target, params);
                r["answers"] = params.iter().map(|(_, ip)| json!(ip)).collect();
            } else {
                r["tc"] = json!(true);
                if seq == 4 {
                    r["answers"] = json!(cut);
                    r["truncated"] = json!(true);
                }
            }
            lines.push(r);
        }
    }
    s.post(lines).await;
    s.drain().await;

    for base in [0, 10] {
        for (seq, stage, status) in [
            (1, "svcb", "complete"),
            (2, "svcb_hint", "complete"),
            (3, "svcb", "complete"),
            (4, "svcb_hint", "incomplete"),
        ] {
            let seq = base + seq;
            let column = |c: &str| {
                let sql = format!("SELECT {c} FROM would_blocks WHERE bundle_id = 'trial-b' AND seq = {seq}");
                s.part::<String>(now, &sql)
            };
            assert_eq!(column("stage"), stage, "{seq}");
            // The edge's match alone, without core's own, would be `incomplete`.
            assert_eq!(column("status"), status, "{seq}");
            let key = if stage == "svcb" {
                "trial.example"
            } else {
                "203.0.113.9"
            };
            assert_eq!(column("key"), key, "{seq}");
            let decision: String = s.part(now, &format!("SELECT decision FROM events WHERE seq = {seq}"));
            assert_eq!(decision, "rewrite", "{seq}");
        }
    }
    assert_eq!(
        s.metric_total("trial_would_block", "\"bundle\":\"trial-b\"")
            .await,
        8.0
    );
}

/// Trial-only records sent by an edge under restricted logging carry their overlapping trial IDs
/// on one record, are counted once per trial in `/trial-results`, never enter ordinary lookup/retro
/// pipelines, and `observing_since` stays durable in `profile_trials` even after `config_changes`
/// retention deletes history.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trial_only_records_stay_out_of_ordinary_pipeline_and_profile_trials_is_durable() {
    let s = Setup::new(None).await;
    // Add a second trial bundle t2 overlapping with trial-b on `trial.example`.
    manual_feed(&s.c, "ft2", json!({})).await;
    save(&s.c, "ft2", "||trial.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "t2",
        json!({"id": "t2", "name": "t2", "feeds": [{"feed": "ft2"}]}),
    )
    .await;
    let t2_head = build(&s.c, "t2").await.unwrap();
    let (_, tb_st) = get(&s.c, "/bundles/trial-b/status").await;
    let tb_head = tb_st["head"].as_str().unwrap().to_string();
    let (_, mut p1) = get(&s.c, "/profiles/p1").await;
    p1["query_log"] = json!("blocked_and_problems");
    p1["trial_bundles"] = json!(["trial-b", "t2"]);
    put_entity(&s.c, "profiles", "p1", p1).await;

    // Delete config_changes to prove `profile_trials` provides durable `observing_since`.
    s.c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM config_changes", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let now = Timestamp::now();
    let mut rec = s.q("b-to", 1, now, "trial.example", "allow", Value::Null);
    rec["trial_only"] = json!(true);
    rec["trials"] = json!([
        {"bundle": "trial-b", "head": tb_head, "stage": "query", "key": "trial.example"},
        {"bundle": "t2", "head": t2_head, "stage": "query", "key": "trial.example"}
    ]);
    s.post(vec![rec]).await;
    s.drain().await;

    // 1. Ordinary GET /logs, GET /logs/totals, GET /top, and GET /devices exclude trial_only rows.
    let (st, ordinary_page) = get(&s.c, "/logs?qname=trial.example&match=exact").await;
    assert_eq!(st, 200, "{ordinary_page}");
    assert_eq!(
        ordinary_page["items"].as_array().unwrap().len(),
        0,
        "trial_only record must not leak into ordinary GET /logs: {ordinary_page}"
    );
    let (st, totals) = get(&s.c, "/logs/totals?profile=p1").await;
    assert_eq!(st, 200, "{totals}");
    assert_eq!(
        totals["total"], 0,
        "trial_only must not inflate ordinary totals: {totals}"
    );
    let (st, top_allowed) = get(&s.c, "/top?kind=allowed&window=1h").await;
    assert_eq!(st, 200, "{top_allowed}");
    assert!(
        !top_allowed["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["key"] == "trial.example"),
        "trial_only must not leak into top allowed: {top_allowed}"
    );

    // 2. Querying explicitly with `would_block=trial-b` returns the trial_only record with both trial_bundles.
    let (st, page) = get(&s.c, "/logs?qname=trial.example&match=exact&would_block=trial-b").await;
    assert_eq!(st, 200, "{page}");
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{page}");
    assert_eq!(items[0]["trial_only"], true);
    let mut tbs: Vec<&str> = items[0]["trial_bundles"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    tbs.sort();
    assert_eq!(tbs, vec!["t2", "trial-b"]);

    // 3. Counted once per trial in GET /trial-results, with durable observing_since.
    for bid in ["trial-b", "t2"] {
        let (st, tr) = get(&s.c, &format!("/trial-results?profile=p1&bundle={bid}&window=1h")).await;
        assert_eq!(st, 200, "{tr}");
        assert_eq!(tr["total"], 1, "{bid}: {tr}");
        assert!(
            tr["observing_since"].is_string(),
            "observing_since must survive config_changes deletion for {bid}: {tr}"
        );
    }

    // 4. An edge record referencing a pruned/unknown head preserves the original edge head with
    //    incomplete attribution instead of substituting the current head.
    let missing_head = "f".repeat(64);
    let mut rec_old = s.q(
        "b-to",
        2,
        now + jiff::SignedDuration::from_millis(1),
        "other-missing.example",
        "allow",
        Value::Null,
    );
    rec_old["trial_only"] = json!(true);
    rec_old["trials"] = json!([
        {"bundle": "trial-b", "head": missing_head, "stage": "cname", "key": "old.alias.example"}
    ]);
    s.post(vec![rec_old]).await;
    s.drain().await;
    let wb_row: (String, String, String, String) = s
        .c
        .state
        .logs
        .writer()
        .store()
        .open(&now, false)
        .unwrap()
        .unwrap()
        .conn
        .query_row(
            "SELECT head_id, key, stage, status FROM would_blocks WHERE boot = 'b-to' AND seq = 2 AND bundle_id = 'trial-b'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        wb_row,
        (
            missing_head,
            "old.alias.example".into(),
            "cname".into(),
            "incomplete".into()
        )
    );

    // 5. Stopping `t2` rejects late/post-stop edge trial matches with `ts` after the stop.
    let (_, mut p1_stop) = get(&s.c, "/profiles/p1").await;
    p1_stop["trial_bundles"] = json!(["trial-b"]);
    put_entity(&s.c, "profiles", "p1", p1_stop).await;
    let after_stop = Timestamp::now() + jiff::SignedDuration::from_millis(10);
    let mut rec_late = s.q("b-to", 3, after_stop, "post-stop.example", "allow", Value::Null);
    rec_late["trial_only"] = json!(true);
    rec_late["trials"] = json!([
        {"bundle": "t2", "head": t2_head, "stage": "query", "key": "post-stop.example"}
    ]);
    s.post(vec![rec_late]).await;
    s.drain().await;
    let late_count: i64 =
        s.c.state
            .logs
            .writer()
            .store()
            .open(&after_stop, false)
            .unwrap()
            .unwrap()
            .conn
            .query_row(
                "SELECT count(*) FROM would_blocks WHERE boot = 'b-to' AND seq = 3 AND bundle_id = 't2'",
                [],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(late_count, 0, "post-stop r.trials entry must not be counted");

    // 6. Trial-only records must NOT populate ordinary lookup_q / q_meta tables.
    let ordinary_tbls: i64 = s.part(
        now,
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('lookup_q', 'q_meta')",
    );
    assert_eq!(
        ordinary_tbls, 0,
        "trial_only record must not populate lookup_q or q_meta"
    );

    // 7. Retro-match and evidence leave them out, a late one too, beside ordinary records of the
    //    same names, whose matches alert.
    let then = now - jiff::SignedDuration::from_mins(150);
    let kept_for_trial = |seq: u64, qname: &str| {
        let mut r = s.q("b-rt", seq, then, qname, "allow", Value::Null);
        r["answers"] = json!(["203.0.113.77"]);
        r["trial_only"] = json!(true);
        r["trials"] = json!([{"bundle": "trial-b", "head": tb_head, "stage": "query", "key": qname}]);
        r
    };
    let retro = || async {
        s.drain().await;
        picket_core::logs::analysis::drain_retro(&s.c.state)
            .await
            .unwrap()
    };
    s.post(vec![
        kept_for_trial(1, "retro.example"),
        s.q("b-rt", 2, then, "retro.example", "allow", Value::Null),
        kept_for_trial(3, "only-trial.example"),
    ])
    .await;
    assert_eq!(retro().await, 0);
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||retro.example^\n||only-trial.example^\n||203.0.113.77^\n",
    )
    .await;
    assert_eq!(retro().await, 1, "the ordinary record alone");
    s.post(vec![
        kept_for_trial(4, "retro.example"),
        kept_for_trial(5, "only-trial.example"),
    ])
    .await;
    assert_eq!(retro().await, 0, "late records kept for a trial");
    s.post(vec![s.q("b-rt", 6, then, "retro.example", "allow", Value::Null)])
        .await;
    assert_eq!(retro().await, 1, "the late ordinary record");
    let key = |domain: &str| {
        picket_core::alerts::category_answered_key(
            picket_core::alerts::AnsweredBy::Feed("f-sec"),
            Some((&s.edge.id, "tablet")),
            domain,
        )
    };
    let a = s.alert(&key("retro.example")).await.expect("category_answered");
    assert_eq!(a["count"], 2);
    assert!(s.alert(&key("only-trial.example")).await.is_none());
    // Backfills by name and by answer copy the ordinary records alone.
    let id = a["id"].as_i64().unwrap();
    let copied = || async {
        s.scalar_core::<String>(&format!(
            "SELECT coalesce(group_concat(seq), '') FROM
             (SELECT seq FROM alert_evidence WHERE alert_id = {id} ORDER BY seq)"
        ))
        .await
    };
    for ips in [vec![], vec!["203.0.113.77".to_string()]] {
        let rule = picket_core::logs::evidence::EvidenceRule {
            domain: "retro.example".into(),
            answers: !ips.is_empty(),
            ips,
            ..Default::default()
        };
        s.c.state
            .db
            .write(move |db| {
                db.execute("DELETE FROM alert_evidence WHERE alert_id = ?1", [id])?;
                db.execute("DELETE FROM alert_evidence_rules WHERE alert_id = ?1", [id])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        picket_core::logs::evidence::start(&s.c.state, id, rule)
            .await
            .unwrap();
        wait("the backfill", || async {
            s.scalar_core::<i64>("SELECT count(*) FROM alert_evidence_rules WHERE backfill_json IS NOT NULL")
                .await
                == 0
        })
        .await;
        assert_eq!(copied().await, "2,6");
    }
}

/// Real trial lifecycle writes (start, stop, keep, promote, restart, and profile creation/deletion)
/// journal update diffs under `changes.trial_bundles`; delayed gateway `trial_only` matches recover
/// the latest ended `[start, stop)` window, retain each in-window match once, reject records before
/// `start` or at/after `stop`, and stay isolated from ordinary queries and counts when
/// allowed queries aren't logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ended_trial_windows_recover_delayed_gateway_matches_and_isolate_trial_only() {
    // Anchor safely inside the current UTC hour so records at `start` and `start + 500ms` stay in
    // one hourly partition regardless of when the test runs.
    let hour = picket_core::logs::partition::hour_start(&Timestamp::now());
    let time = picket_core::clock::ManualTime::starting_at(hour + jiff::SignedDuration::from_mins(10));
    let s = Setup::new_at(None, &time).await;
    let d1s = std::time::Duration::from_secs(1);
    let d2s = std::time::Duration::from_secs(2);
    let ms = jiff::SignedDuration::from_millis;

    // Turn off the log of allowed queries on `p1` and clear its initial trial list so every trial
    // below starts
    // through real API writes.
    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": [], "query_log": "blocked_and_problems"}),
    )
    .await;
    time.advance(d2s);

    let send_ui = |method: Method, path: String, body: Option<Value>| {
        let c = &s.c;
        async move {
            let mut req = ui(c, method, &path);
            if let Some(b) = body {
                req = req.json(&b);
            }
            let r = req.send().await.unwrap();
            let st = r.status();
            let v: Value = r.json().await.unwrap_or(Value::Null);
            (st, v)
        }
    };

    let trial_only_rec = |profile: &str, boot: &str, seq: u64, at: Timestamp, bundle: &str, head: &str| {
        let mut r = s.q(boot, seq, at, "trial.example", "allow", Value::Null);
        r["profile"] = json!(profile);
        r["trial_only"] = json!(true);
        r["trials"] = json!([
            {"bundle": bundle, "head": head, "stage": "query", "key": "trial.example"}
        ]);
        r
    };

    // 1. Real start -> stop (generated trial bundle is deleted on stop, yet delayed matches in
    //    [start, stop) still recover full attribution and bounded results).
    let t_stop_start = time.now();
    let (st, started) = send_ui(
        Method::POST,
        "/profiles/p1/trials".into(),
        Some(json!({"feed": "f-trial"})),
    )
    .await;
    assert_eq!(st, 200, "{started}");
    let stop_bid = started["bundle"].as_str().unwrap().to_owned();
    let stop_head = build(&s.c, &stop_bid).await.expect("stop_bid head");

    time.advance(d2s);
    let t_stop_end = time.now();
    let (st, stopped) = send_ui(Method::DELETE, format!("/profiles/p1/trials/{stop_bid}"), None).await;
    assert_eq!(st, 200, "{stopped}");
    assert_eq!(stopped["deleted"], true, "{stopped}");

    time.advance(d1s);
    let rec_at_start = trial_only_rec("p1", "b-end", 2, t_stop_start, &stop_bid, &stop_head);
    let rec_in_win = trial_only_rec("p1", "b-end", 3, t_stop_start + ms(500), &stop_bid, &stop_head);
    s.post(vec![
        trial_only_rec("p1", "b-end", 1, t_stop_start - ms(1), &stop_bid, &stop_head),
        rec_at_start,
        rec_in_win.clone(),
        trial_only_rec("p1", "b-end", 4, t_stop_end, &stop_bid, &stop_head),
        trial_only_rec("p1", "b-end", 5, t_stop_end + ms(500), &stop_bid, &stop_head),
    ])
    .await;
    // Duplicate delivery of an in-window match must be retained only once.
    s.post(vec![rec_in_win]).await;
    s.drain().await;

    let stored_seqs: Vec<(i64, String)> = {
        let p =
            s.c.dir
                .path()
                .join("logs")
                .join(picket_core::logs::partition::partition_file_name(&t_stop_start));
        let conn = rusqlite::Connection::open(p).unwrap();
        let mut st = conn
            .prepare("SELECT seq, status FROM would_blocks WHERE bundle_id = ?1 ORDER BY seq")
            .unwrap();
        st.query_map([&stop_bid], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(
        stored_seqs,
        vec![(2, "complete".into()), (3, "complete".into())],
        "only [start, stop) matches accepted, each once"
    );
    assert_eq!(
        s.metric_total("trial_would_block", &format!("\"bundle\":\"{stop_bid}\""))
            .await,
        2.0
    );

    let (st, tr) = get(
        &s.c,
        &format!("/trial-results?profile=p1&bundle={stop_bid}&window=1h"),
    )
    .await;
    assert_eq!(st, 200, "{tr}");
    assert_eq!(tr["total"], 2, "{tr}");
    assert_eq!(tr["observing_since"], json!(ts(t_stop_start)), "{tr}");

    // Querying strictly at/after stop must return 0 because results are bounded to [start, stop).
    let after_end = time.now();
    let (st, tr_after) = get(
        &s.c,
        &format!(
            "/trial-results?profile=p1&bundle={stop_bid}&from={}&to={}",
            ts(t_stop_end),
            ts(after_end)
        ),
    )
    .await;
    assert_eq!(st, 200, "{tr_after}");
    assert_eq!(tr_after["total"], 0, "{tr_after}");

    // Explicit would_block query returns the 2 retained trial_only matches; all ordinary endpoints
    // exclude them.
    let (st, wb_logs) = get(&s.c, &format!("/logs?would_block={stop_bid}")).await;
    assert_eq!(st, 200, "{wb_logs}");
    assert_eq!(wb_logs["items"].as_array().unwrap().len(), 2, "{wb_logs}");

    let (st, ord_logs) = get(&s.c, "/logs").await;
    assert_eq!(st, 200, "{ord_logs}");
    assert_eq!(ord_logs["items"].as_array().unwrap().len(), 0, "{ord_logs}");
    let (st, ord_totals) = get(&s.c, "/logs/totals?profile=p1").await;
    assert_eq!(st, 200, "{ord_totals}");
    assert_eq!(ord_totals["total"], 0, "{ord_totals}");
    let (st, ord_top) = get(&s.c, "/top?kind=allowed&window=1h").await;
    assert_eq!(st, 200, "{ord_top}");
    assert_eq!(ord_top["items"].as_array().unwrap().len(), 0, "{ord_top}");
    let (st, ord_devs) = get(&s.c, "/devices").await;
    assert_eq!(st, 200, "{ord_devs}");
    assert_eq!(ord_devs["items"].as_array().unwrap().len(), 0, "{ord_devs}");
    let (st, ord_sum) = get(&s.c, "/query-summary?profile=p1&window=1h").await;
    assert_eq!(st, 200, "{ord_sum}");
    assert_eq!(ord_sum["queries"], 0, "{ord_sum}");

    // 2. Real start -> keep.
    time.advance(d2s);
    let t_keep_start = time.now();
    let (st, started) = send_ui(
        Method::POST,
        "/profiles/p1/trials".into(),
        Some(json!({"feed": "f-trial"})),
    )
    .await;
    assert_eq!(st, 200, "{started}");
    let keep_bid = started["bundle"].as_str().unwrap().to_owned();
    let keep_head = build(&s.c, &keep_bid).await.expect("keep_bid head");

    time.advance(d2s);
    let t_keep_end = time.now();
    let (st, kept) = send_ui(Method::POST, format!("/profiles/p1/trials/{keep_bid}/keep"), None).await;
    assert_eq!(st, 200, "{kept}");
    assert_eq!(kept["deleted"], false, "{kept}");

    time.advance(d1s);
    s.post(vec![
        trial_only_rec("p1", "b-keep", 1, t_keep_start - ms(1), &keep_bid, &keep_head),
        trial_only_rec("p1", "b-keep", 2, t_keep_start + ms(500), &keep_bid, &keep_head),
        trial_only_rec("p1", "b-keep", 3, t_keep_end, &keep_bid, &keep_head),
    ])
    .await;
    s.drain().await;
    let (st, tr_keep) = get(
        &s.c,
        &format!("/trial-results?profile=p1&bundle={keep_bid}&window=1h"),
    )
    .await;
    assert_eq!(st, 200, "{tr_keep}");
    assert_eq!(tr_keep["total"], 1, "{tr_keep}");
    assert_eq!(tr_keep["observing_since"], json!(ts(t_keep_start)), "{tr_keep}");

    // 3. Real start -> promote.
    time.advance(d2s);
    let t_promo_start = time.now();
    let (st, started) = send_ui(
        Method::POST,
        "/profiles/p1/trials".into(),
        Some(json!({"feed": "f-trial"})),
    )
    .await;
    assert_eq!(st, 200, "{started}");
    let promo_bid = started["bundle"].as_str().unwrap().to_owned();
    let promo_head = build(&s.c, &promo_bid).await.expect("promo_bid head");

    time.advance(d2s);
    let t_promo_end = time.now();
    let (st, promoted) = send_ui(
        Method::POST,
        format!("/profiles/p1/trials/{promo_bid}/promote"),
        Some(json!({"into": "b1"})),
    )
    .await;
    assert_eq!(st, 200, "{promoted}");
    assert_eq!(promoted["deleted"], true, "{promoted}");

    time.advance(d1s);
    s.post(vec![
        trial_only_rec("p1", "b-promo", 1, t_promo_start - ms(1), &promo_bid, &promo_head),
        trial_only_rec(
            "p1",
            "b-promo",
            2,
            t_promo_start + ms(500),
            &promo_bid,
            &promo_head,
        ),
        trial_only_rec("p1", "b-promo", 3, t_promo_end, &promo_bid, &promo_head),
    ])
    .await;
    s.drain().await;
    let (st, tr_promo) = get(
        &s.c,
        &format!("/trial-results?profile=p1&bundle={promo_bid}&window=1h"),
    )
    .await;
    assert_eq!(st, 200, "{tr_promo}");
    assert_eq!(tr_promo["total"], 1, "{tr_promo}");
    assert_eq!(
        tr_promo["observing_since"],
        json!(ts(t_promo_start)),
        "{tr_promo}"
    );

    // 4. Real restart (window 1 -> stop 1 -> window 2 -> stop 2) on a reusable bundle:
    //    delayed matches from [start1, stop1) are rejected both while window 2 is active and
    //    after window 2 ends, while delayed matches in [start2, stop2) are accepted after stop2.
    put_entity(
        &s.c,
        "bundles",
        "b-restart",
        json!({"id": "b-restart", "name": "Restart", "purpose": "block", "feeds": [{"feed": "f-trial"}]}),
    )
    .await;
    let re_head = build(&s.c, "b-restart").await.expect("b-restart head");

    time.advance(d2s);
    let t_r1_start = time.now();
    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["b-restart"], "query_log": "blocked_and_problems"}),
    )
    .await;
    time.advance(d2s);
    let t_r1_end = time.now();
    let (st, v) = send_ui(Method::DELETE, "/profiles/p1/trials/b-restart".into(), None).await;
    assert_eq!(st, 200, "{v}");

    // Delayed match in window 1 is accepted after stop 1.
    time.advance(d1s);
    s.post(vec![trial_only_rec(
        "p1",
        "b-re",
        1,
        t_r1_start + ms(500),
        "b-restart",
        &re_head,
    )])
    .await;
    s.drain().await;
    let (st, tr_r1) = get(&s.c, "/trial-results?profile=p1&bundle=b-restart&window=1h").await;
    assert_eq!(st, 200, "{tr_r1}");
    assert_eq!(tr_r1["total"], 1, "{tr_r1}");
    assert_eq!(tr_r1["observing_since"], json!(ts(t_r1_start)), "{tr_r1}");

    // Restart window 2: while active, window 1 matches are hidden and delayed window 1 matches are rejected.
    time.advance(d2s);
    let t_r2_start = time.now();
    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["b-restart"], "query_log": "blocked_and_problems"}),
    )
    .await;
    time.advance(d1s);
    s.post(vec![trial_only_rec(
        "p1",
        "b-re",
        2,
        t_r1_start + ms(700),
        "b-restart",
        &re_head,
    )])
    .await;
    s.drain().await;
    let (st, tr_r2_active) = get(&s.c, "/trial-results?profile=p1&bundle=b-restart&window=1h").await;
    assert_eq!(st, 200, "{tr_r2_active}");
    assert_eq!(tr_r2_active["total"], 0, "{tr_r2_active}");
    assert_eq!(
        tr_r2_active["observing_since"],
        json!(ts(t_r2_start)),
        "{tr_r2_active}"
    );

    // End window 2: delayed window 1 match stays rejected; delayed window 2 matches in [start2, stop2)
    // are accepted; record at stop2 is rejected.
    time.advance(d2s);
    let t_r2_end = time.now();
    let (st, v) = send_ui(Method::DELETE, "/profiles/p1/trials/b-restart".into(), None).await;
    assert_eq!(st, 200, "{v}");
    time.advance(d1s);
    s.post(vec![
        trial_only_rec("p1", "b-re", 3, t_r1_start + ms(800), "b-restart", &re_head),
        trial_only_rec("p1", "b-re", 4, t_r1_end - ms(1), "b-restart", &re_head),
        trial_only_rec("p1", "b-re", 5, t_r2_start, "b-restart", &re_head),
        trial_only_rec("p1", "b-re", 6, t_r2_start + ms(500), "b-restart", &re_head),
        trial_only_rec("p1", "b-re", 7, t_r2_end, "b-restart", &re_head),
    ])
    .await;
    s.drain().await;
    let (st, tr_r2_ended) = get(&s.c, "/trial-results?profile=p1&bundle=b-restart&window=1h").await;
    assert_eq!(st, 200, "{tr_r2_ended}");
    assert_eq!(tr_r2_ended["total"], 2, "{tr_r2_ended}");
    assert_eq!(
        tr_r2_ended["observing_since"],
        json!(ts(t_r2_start)),
        "{tr_r2_ended}"
    );

    // 5. Profile created with a trial bundle and later deleted preserves create/delete semantics.
    time.advance(d2s);
    let t_ephem_start = time.now();
    let (st, v) = send_ui(
        Method::POST,
        "/profiles".into(),
        Some(json!({
            "id": "p-ephem",
            "name": "Ephemeral",
            "trial_bundles": ["b-restart"],
            "query_log": "blocked_and_problems",
        })),
    )
    .await;
    assert_eq!(st, 201, "{v}");
    time.advance(d2s);
    let t_ephem_end = time.now();
    let (st, v) = send_ui(Method::DELETE, "/profiles/p-ephem".into(), None).await;
    assert_eq!(st, 200, "{v}");

    time.advance(d1s);
    s.post(vec![
        trial_only_rec(
            "p-ephem",
            "b-eph",
            1,
            t_ephem_start - ms(1),
            "b-restart",
            &re_head,
        ),
        trial_only_rec(
            "p-ephem",
            "b-eph",
            2,
            t_ephem_start + ms(500),
            "b-restart",
            &re_head,
        ),
        trial_only_rec("p-ephem", "b-eph", 3, t_ephem_end, "b-restart", &re_head),
    ])
    .await;
    s.drain().await;
    let (st, tr_eph) = get(&s.c, "/trial-results?profile=p-ephem&bundle=b-restart&window=1h").await;
    assert_eq!(st, 200, "{tr_eph}");
    assert_eq!(tr_eph["total"], 1, "{tr_eph}");
    assert_eq!(tr_eph["observing_since"], json!(ts(t_ephem_start)), "{tr_eph}");

    // Confirm ordinary endpoints remain completely clean after all delayed trial_only records.
    let (st, ord_logs) = get(&s.c, "/logs").await;
    assert_eq!(st, 200, "{ord_logs}");
    assert_eq!(ord_logs["items"].as_array().unwrap().len(), 0, "{ord_logs}");
    let (st, ord_totals) = get(&s.c, "/logs/totals").await;
    assert_eq!(st, 200, "{ord_totals}");
    assert_eq!(ord_totals["total"], 0, "{ord_totals}");
    let (st, ord_top) = get(&s.c, "/top?kind=allowed&window=1h").await;
    assert_eq!(st, 200, "{ord_top}");
    assert_eq!(ord_top["items"].as_array().unwrap().len(), 0, "{ord_top}");
    let (st, ord_devs) = get(&s.c, "/devices").await;
    assert_eq!(st, 200, "{ord_devs}");
    assert_eq!(ord_devs["items"].as_array().unwrap().len(), 0, "{ord_devs}");
    let (st, ord_sum) = get(&s.c, "/query-summary?profile=p1&window=1h").await;
    assert_eq!(st, 200, "{ord_sum}");
    assert_eq!(ord_sum["queries"], 0, "{ord_sum}");
}
