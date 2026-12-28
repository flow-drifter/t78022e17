//! Alerts as the UI shows them (core.md §9; api.md §7): evidence paging, coalesced and bounded
//! `alert` events, the kinds' delays and how each resolves, filtering by area, and alerts of a
//! deleted edge resolved.

use crate::common;
use common::bundles::{get, ui};
use common::edge::FakeEdge;
use common::views::{core, next_event};
use picket_core::config::{Actor, EntityKind, Op};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// C7 and review Q4 (api.md §7 cursor pagination; core.md §9 Evidence): `GET
/// alerts/{id}/evidence` pages its copies newest stored first, whatever their event times (a
/// backfill or an edge's late spool stores older records later); each page carries the answers
/// its copies reference; the first page also the answers no copy references, the counts and the
/// rule; `total` counts every copy as the page was read. A copy stored while paging comes first
/// on a fresh first page, never behind the cursor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alert_evidence_pages_its_copies() {
    let c = core().await;
    let a = c
        .state
        .alerts
        .raise(picket_core::alerts::RaiseSpec::new(
            "dnssec_bogus",
            picket_core::alerts::Severity::Critical,
            "dnssec_bogus:paged.example",
            "paged",
            json!({}),
        ))
        .await
        .unwrap();
    let id = a.id;
    c.state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            // Stored in seq order; event times in another order.
            for (i, sec) in [(0i64, 2), (1, 0), (2, 4), (3, 1), (4, 3)] {
                tx.execute(
                    "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, 'e', 'b', ?2, ?3, ?4)",
                    rusqlite::params![
                        id,
                        i,
                        format!("2026-11-24T10:00:0{sec}.000000Z"),
                        json!({"seq": i, "answer_id": format!("ans{i}")}).to_string()
                    ],
                )?;
                tx.execute(
                    "INSERT INTO alert_evidence_answers(alert_id, answer_id, source, wire) VALUES (?1, ?2, 'log', x'00')",
                    rusqlite::params![id, format!("ans{i}")],
                )?;
            }
            tx.execute(
                "INSERT INTO alert_evidence_answers(alert_id, answer_id, source, wire) VALUES (?1, 'dnskey:x', 'validator', x'00')",
                [id],
            )?;
            tx.execute(
                "INSERT INTO alert_evidence_counts(alert_id, kind, key, count) VALUES (?1, 'name', 'paged.example', 5)",
                [id],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (st, p1) = get(&c, &format!("/alerts/{id}/evidence?limit=2")).await;
    assert_eq!(st, StatusCode::OK, "{p1}");
    let seqs = |p: &Value| -> Vec<i64> {
        p["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["seq"].as_i64().unwrap())
            .collect()
    };
    let answers = |p: &Value| -> Vec<String> {
        let mut v: Vec<String> = p["answers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["answer_id"].as_str().unwrap().to_string())
            .collect();
        v.sort();
        v
    };
    assert_eq!(seqs(&p1), [4, 3]);
    assert_eq!(p1["total"], 5);
    assert_eq!(answers(&p1), ["ans3", "ans4", "dnskey:x"]);
    assert_eq!(p1["counts"]["name"]["paged.example"], 5);
    let cur = p1["next_cursor"].as_str().expect("more pages").to_string();
    let (_, p2) = get(&c, &format!("/alerts/{id}/evidence?limit=2&cursor={cur}")).await;
    assert_eq!(seqs(&p2), [2, 1]);
    assert_eq!(answers(&p2), ["ans1", "ans2"], "only this page's answers");
    assert_eq!(p2["counts"], json!({}), "the counts come with the first page");
    // A copy stored now with the oldest event time (a late spool) doesn't land behind the cursor.
    c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json)
                 VALUES (?1, 'e', 'b', 5, '2026-11-24T09:00:00.000000Z', ?2)",
                rusqlite::params![id, json!({"seq": 5}).to_string()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let cur = p2["next_cursor"].as_str().unwrap().to_string();
    let (_, p3) = get(&c, &format!("/alerts/{id}/evidence?limit=2&cursor={cur}")).await;
    assert_eq!(seqs(&p3), [0]);
    assert!(p3["next_cursor"].is_null());
    assert_eq!(p3["total"], 6, "exact as the page was read");
    let (_, fresh) = get(&c, &format!("/alerts/{id}/evidence?limit=2")).await;
    assert_eq!(seqs(&fresh), [5, 4], "the newest copy first");
    let (st, _) = get(&c, &format!("/alerts/{id}/evidence?cursor=!!")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = get(&c, &format!("/alerts/{id}/evidence?limit=0")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // The default page holds every copy of a small alert.
    let (_, all) = get(&c, &format!("/alerts/{id}/evidence")).await;
    assert_eq!(seqs(&all), [5, 4, 3, 2, 1, 0]);
    assert!(all["next_cursor"].is_null());
}

/// api.md §7, README §2 Bounded: a burst of alert changes (many raises, then a bulk delete of
/// them all) reaches the UI as coalesced `alert` events: at most one per second (plus the first,
/// sent at once), each listing at most 64 alerts once with their latest state, counting every
/// change; the delete's events name the deleted alerts with their kind. Before, each change was
/// its own event, and a bulk delete of thousands lagged every open socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_alert_changes_reaches_the_ui_coalesced_and_bounded() {
    use picket_core::alerts::{RaiseSpec, Severity};
    let c = core().await;
    let mut rx = c.state.events.subscribe();
    let started = tokio::time::Instant::now();
    const N: usize = 150;
    let mut ids = Vec::new();
    for i in 0..N {
        let spec = RaiseSpec::new(
            "feed_held",
            Severity::Warning,
            format!("feed_held:burst{i}"),
            "held",
            json!({}),
        )
        .feed(format!("burst{i}"));
        ids.push(c.state.alerts.raise(spec).await.unwrap().id);
    }
    assert_eq!(c.state.alerts.delete(ids.clone()).await.unwrap(), N);
    // Every change (N raises, N deletes) is counted by one event (another alert core raised
    // meanwhile would be counted too, so at least 2N), up to those naming the deleted alerts.
    let (mut events, mut changes, mut deleted) = (0u64, 0u64, std::collections::BTreeSet::new());
    let mut truncated = false;
    while changes < 2 * N as u64 || deleted.is_empty() {
        let ev = next_event(&mut rx, "alert").await;
        events += 1;
        changes += ev["changes"].as_u64().expect("changes");
        let listed = ev["alerts"].as_array().expect("alerts");
        assert!(listed.len() <= 64, "{ev}");
        truncated |= ev["alerts_truncated"] == json!(true);
        let mut seen = std::collections::BTreeSet::new();
        for a in listed {
            let id = a["id"].as_i64().unwrap();
            assert!(seen.insert(id), "each alert once: {ev}");
            if !ids.contains(&id) {
                continue;
            }
            assert_eq!(a["kind"], "feed_held", "{a}");
            if a["deleted"] == json!(true) {
                assert_eq!(a["state"], Value::Null, "{a}");
                deleted.insert(id);
            }
        }
    }
    assert!(truncated, "more than 64 changed alerts in one second");
    // One event per COALESCE_GAP (1 s) at most, plus the first: a rate bound, not a timing guess.
    let secs = started.elapsed().as_secs_f64();
    assert!(
        events as f64 <= secs + 2.0,
        "{events} alert events in {secs:.1} s for {} changes",
        2 * N
    );
}

/// #127 (ui/API-NEEDS A-9): `GET alert-kinds` lists every kind with whether a delay applies,
/// its default and effective value, and the level it fires at where it has one; `PUT settings`
/// refuses a delay for a kind whose raise never reads one, naming the kind.
#[tokio::test(flavor = "multi_thread")]
async fn alert_kinds_say_which_delays_apply_and_settings_refuse_the_rest() {
    let c = core().await;
    let (st, kinds) = get(&c, "/alert-kinds").await;
    assert_eq!(st, StatusCode::OK);
    let kinds = kinds.as_array().unwrap().clone();
    let by = |k: &str| kinds.iter().find(|v| v["kind"] == k).cloned().unwrap();
    assert_eq!(kinds.len(), picket_core::alerts::KINDS.len());
    let applicable: Vec<&str> = kinds
        .iter()
        .filter(|v| v["delay"]["applicable"] == true)
        .map(|v| v["kind"].as_str().unwrap())
        .collect();
    // #122 added `edge_secrets_unavailable`, #56 `edge_oom_killed` (raised at once by default)
    // #248 `edge_diag_off_ssd` and `edge_spool_off_ssd`, #66 `edge_proxy_unreachable`, and
    // #729 `edge_unifi_assignment` (a minute since #1410), `edge_unifi_controller`,
    // `edge_unifi_assignment_conflict` and `edge_unifi_nat`, #735 `edge_external_health_failed` and
    // `edge_external_health_repaired`, #991 `edge_ap_guard_deploy_failed` and
    // #1895 `edge_ap_guard_left_behind` (raised at once), #2304 `edge_start_fallback` (at once),
    // #2337 `edge_bundles_off_ssd`, #2465 `edge_name_reader_down`, #2587 `edge_state_not_saved` and
    // `edge_update_result_unread`, #2870 `edge_activation_failed`.
    assert_eq!(applicable.len(), 45, "{applicable:?}");
    let off = by("edge_offline");
    assert_eq!(off["area"], "health");
    assert_eq!(off["type"], "operational");
    assert_eq!(off["delay"]["default_s"], 300);
    assert_eq!(off["delay"]["effective_s"], 300);
    assert_eq!(off["delay"]["overridden"], false);
    assert_eq!(off["delay"]["max_s"], 604_800);
    // A kind that defaults to "at once" still takes a delay.
    assert_eq!(by("edge_memory_low")["delay"]["applicable"], true);
    assert_eq!(by("edge_memory_low")["delay"]["default_s"], 0);
    let fw = by("edge_firmware_unsupported");
    assert_eq!(fw["delay"]["applicable"], false);
    assert!(fw["delay"]["default_s"].is_null());
    assert!(fw["delay"]["reason"].as_str().unwrap().contains("firmware"));
    // Boundaries: a fixed level with hysteresis, one from the disk's size, one from settings.
    let mem = &by("edge_memory_low")["boundary"];
    assert_eq!(mem["series"], "mem_available");
    assert_eq!(mem["direction"], "below");
    assert_eq!(mem["value"], 512.0 * 1024.0 * 1024.0);
    assert_eq!(mem["recovers_at"], 544.0 * 1024.0 * 1024.0);
    let disk = &by("core_disk_low")["boundary"];
    assert_eq!(disk["source"], "disk_size");
    assert!(disk["value"].as_f64().unwrap() >= 2.0 * 1024.0 * 1024.0 * 1024.0);
    assert_eq!(
        by("alert_evidence_full")["boundary"]["value"],
        (128.0 * 1024.0 * 1024.0 * 0.8_f64).ceil(),
        "where the alert is raised, 80 % of the limit"
    );
    assert!(by("feed_down")["boundary"].is_null());

    // An override shows as the effective value.
    let r = ui(&c, Method::PUT, "/settings")
        .json(&json!({"alerts": {"delays": {"edge_offline": "10m", "edge_memory_low": "5m"}}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (_, kinds) = get(&c, "/alert-kinds").await;
    let off = kinds
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["kind"] == "edge_offline")
        .cloned()
        .unwrap();
    assert_eq!(off["delay"]["effective_s"], 600);
    assert_eq!(off["delay"]["overridden"], true);

    // A delay the kind's raise never reads is refused, naming the kind; nothing changes.
    for kind in ["edge_fw_repairs", "edge_firmware_unsupported", "release_invalid"] {
        let r = ui(&c, Method::PUT, "/settings")
            .json(&json!({"alerts": {"delays": {kind: "1h"}}}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "{kind}");
        let body: Value = r.json().await.unwrap();
        assert!(body.to_string().contains(kind), "{kind}: {body}");
    }
    assert_eq!(
        c.state.settings().alerts.delays.len(),
        2,
        "the refused saves changed nothing"
    );
}

/// UI Investigate review (ui/API-NEEDS A-9): each kind says how its alerts resolve (an edge
/// condition by name, a condition core watches, a later event, or only by hand), whether it is
/// raised from query records and whether it keeps them as evidence; an alert carries its kind's
/// area, and `GET alerts?area=` lists the alerts of one area.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alert_kinds_say_how_they_resolve_and_alerts_filter_by_area() {
    use picket_core::alerts::{RaiseSpec, Severity};
    let c = core().await;
    let (_, kinds) = get(&c, "/alert-kinds").await;
    let kinds = kinds.as_array().unwrap().clone();
    let by = |k: &str| kinds.iter().find(|v| v["kind"] == k).cloned().unwrap();
    let up = by("edge_upstream_down");
    assert_eq!(up["resolves"]["how"], "condition");
    assert_eq!(up["resolves"]["condition"], "upstream_down");
    assert_eq!(up["from_query_records"], false);
    let off = by("edge_offline");
    assert_eq!(off["resolves"]["how"], "condition");
    assert!(off["resolves"]["condition"].is_null(), "core watches it: {off}");
    let build = by("bundle_build_failed");
    assert_eq!(build["resolves"]["how"], "event");
    assert!(build["resolves"]["when"].as_str().unwrap().contains("build"));
    let blocked = by("category_blocked");
    assert_eq!(blocked["resolves"]["how"], "by_hand");
    assert!(blocked["resolves"]["when"].is_null());
    assert_eq!(blocked["from_query_records"], true);
    assert_eq!(blocked["keeps_evidence"], true);
    let cold = by("bundle_cold_share");
    assert_eq!(cold["from_query_records"], true);
    assert_eq!(cold["keeps_evidence"], false);
    assert_eq!(by("wire_mismatch")["keeps_evidence"], true);
    let evidence: Vec<&str> = kinds
        .iter()
        .filter(|k| k["keeps_evidence"] == true)
        .map(|k| k["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        evidence,
        [
            "dnssec_bogus",
            "upstream_disagrees",
            "category_answered",
            "category_blocked",
            "wire_mismatch",
            "transition_false_block",
            "transition_false_allow",
        ]
    );
    for k in &kinds {
        assert!(
            ["traffic", "lists", "health"].contains(&k["area"].as_str().unwrap()),
            "{k}"
        );
        assert!(
            ["condition", "event", "by_hand"].contains(&k["resolves"]["how"].as_str().unwrap()),
            "{k}"
        );
    }

    for (kind, key) in [
        ("category_blocked", "category_blocked:tv:ads.example"),
        ("broad_allow", "broad_allow:b1:example"),
        ("edge_offline", "edge_offline:e9"),
        // A kind no longer in the catalogue (stored by an older release): a health alert.
        ("retired_kind", "retired_kind:x"),
    ] {
        c.state
            .alerts
            .raise(RaiseSpec::new(kind, Severity::Warning, key, kind, json!({})))
            .await
            .unwrap();
    }
    let kinds_of = |v: &Value| -> Vec<String> {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["kind"].as_str().unwrap().to_string())
            .collect()
    };
    let (st, all) = get(&c, "/alerts").await;
    assert_eq!(st, StatusCode::OK, "{all}");
    for a in all["items"].as_array().unwrap() {
        let area = match a["kind"].as_str().unwrap() {
            "retired_kind" => json!("health"),
            kind => by(kind)["area"].clone(),
        };
        assert_eq!(a["area"], area, "{a}");
    }
    let (_, v) = get(&c, "/alerts?area=traffic").await;
    assert_eq!(kinds_of(&v), ["category_blocked"], "{v}");
    let (_, v) = get(&c, "/alerts?area=lists").await;
    assert_eq!(kinds_of(&v), ["broad_allow"], "{v}");
    let (_, v) = get(&c, "/alerts?area=health&state=open").await;
    let mut health = kinds_of(&v);
    health.sort();
    assert_eq!(health, ["edge_offline", "retired_kind"], "{v}");
    assert!(
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["area"] == "health"),
        "{v}"
    );
    let (st, _) = get(&c, "/alerts?area=system").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// Once an edge is deleted, its open alerts that core resolves itself (`edge_offline`,
/// `edge_upstream_down`) are resolved at once: no check of the edge runs again, and one created
/// with its id right after must not take them over. One raised from its query records (about a name,
/// naming the edge it came from) and one only an admin resolves stay open, and so do another edge's.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_edges_alerts_that_core_resolves_are_resolved() {
    use picket_core::alerts::kinds::{Records, Resolves};
    use picket_core::alerts::{AlertState, RaiseSpec, Severity};
    let c = core().await;
    let g = FakeEdge::registered(&c, "gone").await.id;
    let k = FakeEdge::registered(&c, "kept").await.id;
    let by_hand = picket_core::alerts::KINDS
        .iter()
        .find(|d| d.resolves == Resolves::ByHand && d.records == Records::NotRaised)
        .unwrap()
        .kind;
    let resolved = [
        ("edge_offline", format!("edge_offline:{g}"), &g),
        // Not one the watcher evaluates for an edge reporting no conditions.
        ("edge_upstream_down", format!("edge_upstream_down:{g}"), &g),
    ];
    let open = [
        (
            "category_blocked",
            "category_blocked:tv:ads.example".to_string(),
            &g,
        ),
        (by_hand, format!("{by_hand}:{g}"), &g),
        ("edge_upstream_down", format!("edge_upstream_down:{k}"), &k),
    ];
    for (kind, key, edge) in resolved.iter().chain(&open) {
        let spec = RaiseSpec::new(kind, Severity::Warning, key.clone(), *kind, json!({})).edge(edge.as_str());
        c.state.alerts.raise(spec).await.unwrap();
    }
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(g.clone()), Actor::cli(), None)
        .await
        .unwrap();
    for (_, key, _) in &resolved {
        let a = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
        assert_eq!(a.state, AlertState::Resolved, "{key}");
        let (_, history, _) = c.state.alerts.get(a.id).await.unwrap();
        assert_eq!(
            history.last().unwrap().detail,
            Some(json!({"edge_deleted": true})),
            "{key}"
        );
    }
    for (_, key, _) in &open {
        let a = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
        assert_eq!(a.state, AlertState::Open, "{key}");
    }

    // One that a check raised just after the change goes in the watcher's round.
    let (kind, key, edge) = &resolved[0];
    let spec = RaiseSpec::new(kind, Severity::Warning, key.clone(), *kind, json!({})).edge(edge.as_str());
    c.state.alerts.raise(spec).await.unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let a = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!(a.state, AlertState::Resolved);
}

/// An alert resolved by mistake can be reopened, until core sees its cause clear.
#[tokio::test]
async fn an_alert_resolved_by_hand_is_reopened_over_the_api() {
    use picket_core::alerts::{RaiseSpec, Severity};
    let c = core().await;
    let spec = RaiseSpec::new(
        "feed_held",
        Severity::Warning,
        "feed_held:x",
        "Feed x held",
        json!({}),
    );
    let id = c.state.alerts.raise(spec).await.unwrap().id;
    let post = async |action: &str| {
        let r = ui(&c, Method::POST, &format!("/alerts/{id}/{action}"))
            .send()
            .await
            .unwrap();
        (r.status(), r.json::<Value>().await.unwrap())
    };
    let resolved = post("resolve").await.1;
    assert_eq!(
        (&resolved["state"], &resolved["resolved_by_hand"]),
        (&json!("resolved"), &json!(true))
    );
    let (st, reopened) = post("reopen").await;
    assert_eq!((st, &reopened["state"]), (StatusCode::OK, &json!("open")));
    c.state.alerts.resolve("feed_held:x", None).await.unwrap();
    assert_eq!(post("reopen").await.0, StatusCode::CONFLICT);
}

/// `GET alerts/{id}/evidence/export` returns an atomic point-in-time snapshot of all retained
/// pages with UTC `exported_at`, keeps total occurrences separate from retained copies, preserves
/// exact optional per-copy base64 `response` bytes even after query log expiry (never
/// reconstructing bytes), stays consistent under concurrent inserts and evictions, and returns
/// 404 after deletion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_export_returns_atomic_snapshot_across_pages_expiry_concurrency_and_deletion() {
    use base64::Engine as _;
    use jiff::Timestamp;
    use picket_core::alerts::{RaiseSpec, Severity};
    use picket_core::clock::ManualTime;
    use std::collections::HashSet;

    let start: Timestamp = "2026-12-10T10:00:00Z".parse().unwrap();
    let rec_at = start - jiff::SignedDuration::from_secs(10);
    let time = ManualTime::starting_at(start);
    let s = common::logs::Setup::new_at(None, &time).await;

    // Build a real DNS wire reply so `response_decoded` also exercises decoding, and keep a
    // second record without `response` (only an upstream `answer` record) to prove bytes are
    // never rebuilt.
    let wire_reply = common::logs::answer_wire("ads.example", &[], &[[198, 51, 100, 9]]);
    let wire_reply_b64 = base64::engine::general_purpose::STANDARD.encode(&wire_reply);
    let wire_answer = common::logs::answer_wire("ads.example", &[], &[[198, 51, 100, 10]]);
    let wire_answer_b64 = base64::engine::general_purpose::STANDARD.encode(&wire_answer);
    let (ans_id, ans_rec) = common::logs::answer_record("b1", 10, rec_at, &wire_answer);

    // Post two real query records through the edge ingest path, then delete the query log
    // partition on disk to prove evidence export survives log expiry.
    let mut r_with_resp = s.block("b1", 1, rec_at, "ads.example", "ads.example");
    r_with_resp["response"] = json!(wire_reply_b64);
    let mut r_without_resp = s.q("b1", 2, rec_at, "ads.example", "allow", json!({"step": 6}));
    r_without_resp["answer_id"] = json!(ans_id);
    s.post(vec![ans_rec, r_with_resp, r_without_resp]).await;

    let (_, logs) = get(&s.c, "/logs?qname=ads.example&limit=10").await;
    let rec_ids: Vec<String> = logs["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(rec_ids.len(), 2, "{logs}");

    // Raise a security alert twice so `count` (600) is clearly distinct from retained copies (520),
    // spanning more than one 500-item `GET alerts/{id}/evidence` page.
    let alert =
        s.c.state
            .alerts
            .raise(
                RaiseSpec::new(
                    "category_blocked",
                    Severity::Warning,
                    "category_blocked:tablet:ads.example",
                    "Blocked ads.example",
                    json!({"edge": s.edge.id, "device": "tablet", "domain": "ads.example"}),
                )
                .edge(&s.edge.id),
            )
            .await
            .unwrap();
    let alert_id = alert.id;
    let store = s.c.state.logs.writer().store().clone();
    let recs = tokio::task::spawn_blocking(move || {
        let p = store.open(&rec_at, false).unwrap().unwrap();
        picket_core::logs::record::load(&p, "ORDER BY e.seq", &[]).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(recs.len(), 2);

    // Seed 520 evidence copies (> EVIDENCE_PAGE_MAX = 500), including the two ingested records
    // copied via `record_json`, plus distinct occurrence count = 600.
    let rec0_json = picket_core::logs::evidence::record_json(&recs[0]);
    let rec1_json = picket_core::logs::evidence::record_json(&recs[1]);
    let rec0_id =
        picket_core::logs::record::record_id(&recs[0].ts, &recs[0].edge, &recs[0].boot, recs[0].seq);
    let rec1_id =
        picket_core::logs::record::record_id(&recs[1].ts, &recs[1].edge, &recs[1].boot, recs[1].seq);
    let ans_wire = wire_answer.clone();
    let ans_id_db = ans_id.clone();
    let rec_template = recs[0].clone();
    s.c.state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            tx.execute("UPDATE alerts SET count = 600 WHERE id = ?1", [alert_id])?;
            tx.execute(
                "INSERT INTO alert_evidence_rules(alert_id, rule_json, created_at, domain, answers, has_ips)
                 VALUES (?1, ?2, ?3, 'ads.example', 0, 0)",
                rusqlite::params![
                    alert_id,
                    json!({"domain": "ads.example"}).to_string(),
                    "2026-12-10T10:00:00.000000Z"
                ],
            )?;
            tx.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![alert_id, recs[0].edge, recs[0].boot, recs[0].seq, recs[0].ts, rec0_json],
            )?;
            tx.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![alert_id, recs[1].edge, recs[1].boot, recs[1].seq, recs[1].ts, rec1_json],
            )?;
            tx.execute(
                "INSERT INTO alert_evidence_answers(alert_id, answer_id, source, wire) VALUES (?1, ?2, 'log', ?3)",
                rusqlite::params![alert_id, ans_id_db, ans_wire],
            )?;
            for seq in 3i64..=520 {
                let ts = format!("2026-12-10T10:{:02}:{:02}.000000Z", seq / 60, seq % 60);
                let rec = json!({
                    "id": format!("2026121010/e1/b1/{seq}"),
                    "ts": ts,
                    "edge": "e1",
                    "qname": "ads.example",
                    "qtype": "A",
                    "decision": "block",
                    "source_addr": "192.0.2.10",
                    "device": "tablet",
                });
                tx.execute(
                    "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, 'e1', 'b1', ?2, ?3, ?4)",
                    rusqlite::params![alert_id, seq, ts, rec.to_string()],
                )?;
            }
            tx.execute(
                "INSERT INTO alert_evidence_counts(alert_id, kind, key, count) VALUES (?1, 'name', 'ads.example', 600)",
                [alert_id],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // Expire the hourly query log partitions on disk so `GET /logs/{id}` returns 404.
    let logs_dir = s.c.state.data_dir.join("logs");
    for entry in std::fs::read_dir(&logs_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            std::fs::remove_file(p).unwrap();
        }
    }
    let (st, _) = get(&s.c, &format!("/logs/{rec0_id}")).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "query log record expired");

    // Advance manual clock and export the atomic snapshot.
    // Also register a second gateway whose controller lists a MAC (`02:00:00:00:00:20`) that the
    // alert's gateway does not, plus a MAC (`02:00:00:00:00:21`) listed on the alert's own gateway.
    let other_edge = common::edge::FakeEdge::registered(&s.c, "e-other").await;
    const MAC_OTHER_ONLY: &str = "02:00:00:00:00:20";
    const MAC_OWN: &str = "02:00:00:00:00:21";
    common::unifi::list_clients(
        &s.c,
        &[
            (&s.edge, &[("c-own-old", MAC_OWN)]),
            (
                &other_edge,
                &[("c-foreign", MAC_OTHER_ONLY), ("c-foreign-2", MAC_OWN)],
            ),
        ],
    )
    .await;
    let mac_alert =
        s.c.state
            .alerts
            .raise(
                RaiseSpec::new(
                    "category_blocked",
                    Severity::Warning,
                    "category_blocked:mac-check:ads.example",
                    "Blocked mac check",
                    json!({"edge": s.edge.id, "device": MAC_OTHER_ONLY, "domain": "ads.example"}),
                )
                .edge(&s.edge.id),
            )
            .await
            .unwrap()
            .id;
    let own_alert =
        s.c.state
            .alerts
            .raise(
                RaiseSpec::new(
                    "category_blocked",
                    Severity::Warning,
                    "category_blocked:mac-own:ads.example",
                    "Blocked own mac",
                    json!({"edge": s.edge.id, "device": MAC_OWN, "domain": "ads.example"}),
                )
                .edge(&s.edge.id),
            )
            .await
            .unwrap()
            .id;
    let own_edge_id = s.edge.id.clone();
    s.c.state
        .db
        .write(move |db| {
            let mk = |seq: i64, dev: &str| {
                json!({
                    "id": format!("2026121010/{own_edge_id}/b1/{seq}"),
                    "ts": "2026-12-10T10:00:01.000000Z",
                    "edge": own_edge_id,
                    "qname": "ads.example",
                    "qtype": "A",
                    "decision": "block",
                    "source_addr": "192.0.2.10",
                    "device": dev,
                })
                .to_string()
            };
            db.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, ?2, 'b1', 901, '2026-12-10T10:00:01.000000Z', ?3)",
                rusqlite::params![mac_alert, own_edge_id, mk(901, MAC_OTHER_ONLY)],
            )?;
            db.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, ?2, 'b1', 902, '2026-12-10T10:00:01.000000Z', ?3)",
                rusqlite::params![own_alert, own_edge_id, mk(902, MAC_OWN)],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // Exact gateway+MAC match: a MAC listed only on another gateway never leaks onto this alert.
    let (st, foreign_snap) = get(&s.c, &format!("/alerts/{mac_alert}/evidence/export")).await;
    assert_eq!(st, StatusCode::OK, "{foreign_snap}");
    assert!(foreign_snap["alert"]["device_id"].is_null(), "{foreign_snap}");
    assert!(
        foreign_snap["evidence"]["items"][0]["device_id"].is_null(),
        "{foreign_snap}"
    );
    // Snapshot consistency: when a reader holds the WAL transaction and a newer controller
    // snapshot commits before streaming finishes, the export keeps the snapshot's device ID.
    let reader = rusqlite::Connection::open(s.c.state.db.path()).unwrap();
    let mut streamed = Vec::new();
    let st_ref = s.c.state.clone();
    let edge_for_update = s.edge.id.clone();
    let now_for_update = picket_api::time::format_micros(&(time.now() + std::time::Duration::from_secs(10)));
    let handle = tokio::runtime::Handle::current();
    // Warm the live cache with the old snapshot first so we also prove cache-mismatch fallback.
    let _ = picket_core::unifi::known_devices(&s.c.state).await.unwrap();
    tokio::task::spawn_blocking(move || {
        picket_core::logs::query::write_evidence_export(
            &reader,
            own_alert,
            || st_ref.clock.now_ts(),
            |c| {
                // Commit a newer controller snapshot on the writer BEFORE `known_devices_in` runs:
                // because `reader` already started its WAL transaction in `Alerts::get_in`,
                // `known_devices_in(&st_ref, c)` must still see `"c-own-old"`, not `"c-own-new"`.
                let body = json!({
                    "id": "s1", "name": "default", "desc": "Home", "networks": [],
                    "clients": [{"id": "c-own-new", "mac": MAC_OWN, "name": "new"}],
                    "devices": [], "groups": [], "tags": []
                })
                .to_string();
                let eid = edge_for_update.clone();
                let ts_u = now_for_update.clone();
                handle
                    .block_on(st_ref.db.write(move |w| {
                        w.execute(
                            "UPDATE unifi_sites SET read_id = 'listed-newer', observed_at = ?1, body_json = ?2 WHERE edge_id = ?3",
                            rusqlite::params![ts_u, body, eid],
                        )?;
                        Ok::<_, anyhow::Error>(())
                    }))
                    .unwrap();
                // Refresh live cache to `"c-own-new"` while the export's WAL snapshot still holds `"c-own-old"`.
                let live = handle
                    .block_on(picket_core::unifi::known_devices(&st_ref))
                    .unwrap();
                assert_eq!(live.id(Some(&edge_for_update), Some(MAC_OWN)).as_deref(), Some("c-own-new"));
                picket_core::unifi::known_devices_in(&st_ref, c).map_err(anyhow::Error::from)
            },
            || {},
            &mut streamed,
        )
        .unwrap()
        .unwrap();
        streamed
    })
    .await
    .map(|bytes| {
        let snap: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(snap["alert"]["device_id"], json!("c-own-old"), "{snap}");
        assert_eq!(
            snap["evidence"]["items"][0]["device_id"],
            json!("c-own-old"),
            "{snap}"
        );
    })
    .unwrap();

    time.advance(std::time::Duration::from_secs(42));
    let expected_ts = picket_api::time::format_micros(&time.now());
    let resp = ui(&s.c, Method::GET, &format!("/alerts/{alert_id}/evidence/export"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "application/json");
    assert_eq!(resp.headers()["cache-control"], "no-store");
    assert_eq!(
        resp.headers()["content-disposition"],
        format!("attachment; filename=\"picket-alert-{alert_id}.json\"")
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["exported_at"], json!(expected_ts));
    assert!(body["exported_at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(body["alert"]["alert"]["id"], json!(alert_id));
    assert_eq!(body["alert"]["alert"]["count"], json!(600));
    assert_eq!(body["evidence"]["total"], json!(520));
    let items = body["evidence"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 520, "all retained pages exported in one snapshot");
    assert_eq!(body["evidence"]["rule"]["domain"], json!("ads.example"));
    assert_eq!(body["evidence"]["counts"]["name"]["ads.example"], json!(600));

    // Exact optional `response` base64 preserved after log expiry; never reconstructed when absent.
    let with_resp = items.iter().find(|v| v["id"] == rec0_id).unwrap();
    assert_eq!(with_resp["response"], json!(wire_reply_b64));
    assert!(with_resp["response_decoded"].is_object());
    let without_resp = items.iter().find(|v| v["id"] == rec1_id).unwrap();
    assert!(
        without_resp.get("response").is_none_or(Value::is_null),
        "must not reconstruct missing response bytes: {without_resp}"
    );
    assert!(without_resp["response_decoded"].is_null());
    let answers = body["evidence"]["answers"].as_array().unwrap();
    assert!(
        answers
            .iter()
            .any(|a| a["answer_id"] == ans_id && a["wire"] == wire_answer_b64),
        "{answers:?}"
    );

    // Concurrent arrivals and cap evictions: every export sees a self-consistent snapshot.
    let cap_alert =
        s.c.state
            .alerts
            .raise(RaiseSpec::new(
                "category_blocked",
                Severity::Warning,
                "category_blocked:tablet:concurrent.example",
                "Concurrent",
                json!({"domain": "concurrent.example"}),
            ))
            .await
            .unwrap()
            .id;
    let state_writer = s.c.state.clone();
    let writer = tokio::spawn(async move {
        for seq in 1i64..=60 {
            let mut rec = rec_template.clone();
            rec.boot = "conc".into();
            rec.seq = seq;
            rec.ts = format!("2026-12-10T11:00:{:02}.000000Z", seq % 60);
            rec.qname = "concurrent.example".into();
            rec.answer_id = Some(format!("ans-{seq}"));
            rec.answer_wire = Some(wire_answer.clone());
            let st = state_writer.clone();
            state_writer
                .db
                .write(move |db| {
                    let tx = db.transaction()?;
                    let copied =
                        st.analysis
                            .capture
                            .copy_in(&tx, cap_alert, &rec, 10, 64 * 1024 * 1024, &mut 0)?;
                    tx.commit()?;
                    st.analysis.capture.release(copied.freed);
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .unwrap();
        }
    });
    for _ in 0..12 {
        let (st, snap) = get(&s.c, &format!("/alerts/{cap_alert}/evidence/export")).await;
        assert_eq!(st, StatusCode::OK, "{snap}");
        let items = snap["evidence"]["items"].as_array().unwrap();
        assert_eq!(snap["evidence"]["total"].as_u64().unwrap() as usize, items.len());
        assert!(items.len() <= 10, "cap enforced: {}", items.len());
        let seen_ids: HashSet<&str> = items.iter().map(|i| i["id"].as_str().unwrap()).collect();
        assert_eq!(seen_ids.len(), items.len(), "no duplicate copies in snapshot");
        let answer_ids: HashSet<&str> = snap["evidence"]["answers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["answer_id"].as_str().unwrap())
            .collect();
        for item in items {
            if let Some(aid) = item["answer_id"].as_str() {
                assert!(
                    answer_ids.contains(aid),
                    "snapshot missing referenced answer {aid}"
                );
            }
        }
    }
    writer.await.unwrap();

    // Malformed retained evidence copy must propagate an export error instead of silently skipping.
    let corrupt_alert =
        s.c.state
            .alerts
            .raise(RaiseSpec::new(
                "category_blocked",
                Severity::Warning,
                "category_blocked:corrupt:bad.example",
                "Corrupt",
                json!({"domain": "bad.example"}),
            ))
            .await
            .unwrap()
            .id;
    s.c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, 'e1', 'b1', 1, '2026-12-10T10:00:00.000000Z', '{not-json')",
                [corrupt_alert],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let st_err = s.c.state.clone();
    let err_res =
        s.c.state
            .db
            .read(move |reader| {
                let mut out = Vec::new();
                picket_core::logs::query::write_evidence_export(
                    reader,
                    corrupt_alert,
                    || st_err.clock.now_ts(),
                    |c| picket_core::unifi::known_devices_in(&st_err, c).map_err(anyhow::Error::from),
                    || {},
                    &mut out,
                )
            })
            .await;
    assert!(
        err_res.is_err(),
        "malformed copy must abort export, got {err_res:?}"
    );

    // Deleted alert returns 404.
    let r = ui(&s.c, Method::DELETE, &format!("/alerts/{alert_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let (st, _) = get(&s.c, &format!("/alerts/{alert_id}/evidence/export")).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

/// An edge's alerts resolved by hand can't be reopened once the edge is deleted: no check of it
/// runs again, so nothing would resolve them. Another edge's alert resolved by hand can still be
/// reopened.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_edges_alerts_resolved_by_hand_are_not_reopened() {
    use picket_core::alerts::{AlertState, RaiseSpec, Severity};
    let c = core().await;
    let g = FakeEdge::registered(&c, "gone").await.id;
    let k = FakeEdge::registered(&c, "kept").await.id;
    let post = async |id: i64, action: &str| {
        ui(&c, Method::POST, &format!("/alerts/{id}/{action}"))
            .send()
            .await
            .unwrap()
            .status()
    };
    let mut ids = Vec::new();
    for (kind, edge) in [
        ("edge_memory_low", &g),
        ("edge_offline", &g),
        ("edge_upstream_down", &k),
    ] {
        let key = format!("{kind}:{edge}");
        let spec = RaiseSpec::new(kind, Severity::Warning, key, kind, json!({})).edge(edge.as_str());
        let id = c.state.alerts.raise(spec).await.unwrap().id;
        assert!(post(id, "resolve").await.is_success());
        ids.push(id);
    }
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(g.clone()), Actor::cli(), None)
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    for id in &ids[..2] {
        let (a, history, _) = c.state.alerts.get(*id).await.unwrap();
        assert_eq!(a.state, AlertState::Resolved, "{a:?}");
        assert!(!a.resolved_by_hand, "{a:?}");
        // Its history says the gateway's deletion settled it, not a confirmation.
        assert_eq!(
            history.last().unwrap().detail,
            Some(json!({"edge_deleted": true})),
            "{a:?}"
        );
        assert_eq!(post(*id, "reopen").await, StatusCode::CONFLICT, "{a:?}");
    }
    assert!(c.state.alerts.get(ids[2]).await.unwrap().0.resolved_by_hand);
    assert_eq!(post(ids[2], "reopen").await, StatusCode::OK);
}
