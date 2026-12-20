//! Temporary allows as the UI shows them: a profile view's devices' allows, a summary keeping each
//! allow's edge, the `revoked` state and the coalesced `temp_allow` events.

use crate::common;
use common::bundles::get;
use common::edge::{FakeEdge, heartbeat, hello, send};
use common::logs::ts;
use common::unifi::list_clients;
use common::views::{core, next_event, post, q_rec};
use jiff::Timestamp;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::Duration;

const DAD_PC: &str = "02:00:00:00:01:50";
const EMMA_TABLET: &str = "02:00:00:00:01:40";

/// Polls `f` until it holds, generously (CI is slow and the host can stall for seconds).
async fn until<F, Fut>(what: &str, f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    assert!(
        common::wait::poll_within(Duration::from_secs(60), f).await,
        "timed out waiting for {what}"
    );
}

fn allow_rec(seq: u64, id: &str, device: &str, client: &str, action: &str, expires: Timestamp) -> Value {
    json!({"t": "allow", "ts": ts(Timestamp::now()), "boot": "b1", "seq": seq, "action": action, "allow_id": id,
           "source_addr": client, "device": device, "kind": "dns", "target": format!("{id}.example"),
           "expires_at": ts(expires), "via": "extension"})
}

/// C6 (core.md §12: a view per device, "and per profile for its devices", with temporary
/// allows): the profile view lists the allows of the devices its records in the window name;
/// another profile's device's allow isn't listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_profile_view_lists_its_devices_temporary_allows() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "e1").await;
    list_clients(&c, &[(&edge, &[("c-dad", DAD_PC)])]).await;
    let later = Timestamp::now() + jiff::SignedDuration::from_hours(1);
    post(
        &edge,
        &[
            q_rec(1, "a.example", "192.168.1.140", Some(EMMA_TABLET), "kids"),
            q_rec(2, "b.example", "192.168.1.141", None, "kids"),
            q_rec(3, "c.example", "192.168.1.150", Some(DAD_PC), "adults"),
            allow_rec(4, "a-1", EMMA_TABLET, "192.168.1.140", "created", later),
            allow_rec(5, "a-2", DAD_PC, "192.168.1.150", "created", later),
        ],
    )
    .await;
    // An address-keyed device's allow (no device name in the allow record).
    let mut by_ip = allow_rec(6, "a-3", "", "192.168.1.141", "created", later);
    by_ip["device"] = Value::Null;
    post(&edge, &[by_ip]).await;
    let (st, v) = get(&c, "/query-summary?profile=kids&window=1h").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let mut ids: Vec<String> = v["temporary_allows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["allow_id"].as_str().unwrap().to_string())
        .collect();
    ids.sort();
    assert_eq!(ids, ["a-1", "a-3"], "{v}");
    assert!(
        v["temporary_allows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["state"] == "active"),
        "{v}"
    );
    let (_, v) = get(&c, "/query-summary?device=c-dad&window=1h").await;
    assert_eq!(v["temporary_allows"][0]["allow_id"], "a-2", "{v}");
    // The list itself names each allow's device by its ID, where a controller lists it.
    let (_, v) = get(&c, "/temp-allows").await;
    let mut ids: Vec<(&str, Option<&str>)> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["allow_id"].as_str().unwrap(), a["device_id"].as_str()))
        .collect();
    ids.sort();
    assert_eq!(ids, [("a-1", None), ("a-2", Some("c-dad")), ("a-3", None)], "{v}");
}

/// `GET temp-allows?device=` lists one device's allows, and each name's allow says the profile it
/// holds under: kept when it is re-timed, and known for one whose end is the first record stored.
/// An address's allow has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_devices_allows_say_the_profile_they_hold_under() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "e1").await;
    list_clients(&c, &[(&edge, &[("c-dad", DAD_PC), ("c-emma", EMMA_TABLET)])]).await;
    let later = Timestamp::now() + jiff::SignedDuration::from_hours(1);
    let under = |seq: u64, id: &str, device: &str, action: &str, profile: &str| {
        let mut a = allow_rec(seq, id, device, "192.168.1.150", action, later);
        a["profile"] = json!(profile);
        a
    };
    let mut ip = allow_rec(4, "a-ip", DAD_PC, "192.168.1.150", "created", later);
    ip["kind"] = json!("ip");
    ip["target"] = json!("203.0.113.77");
    post(
        &edge,
        &[
            under(1, "a-dad", DAD_PC, "created", "adults"),
            under(2, "a-emma", EMMA_TABLET, "created", "kids"),
            under(3, "a-ended", DAD_PC, "revoked", "guests"),
            ip,
            under(5, "a-dad", DAD_PC, "changed", "adults"),
        ],
    )
    .await;
    let (st, v) = get(&c, "/temp-allows?device=c-dad").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let mut seen: Vec<(&str, Option<&str>)> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["allow_id"].as_str().unwrap(), a["profile"].as_str()))
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        [
            ("a-dad", Some("adults")),
            ("a-ended", Some("guests")),
            ("a-ip", None)
        ],
        "{v}"
    );
    // An ID no controller lists is refused, as the other device filters refuse it.
    let (st, _) = get(&c, "/temp-allows?device=c-nobody").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// Review Q3 (core.md §12 views per device and per profile; temporary allows are per edge,
/// api.md §5 `allow`): a profile's view lists the allows of its devices on the edges they were
/// seen on; the same address on another edge (another network) is another device, so its allow
/// isn't listed, with `edge` or without; a device view with `edge` lists that edge's allows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn summary_allows_keep_the_edge_of_their_device() {
    let c = core().await;
    let e1 = FakeEdge::registered(&c, "e1").await;
    let e2 = FakeEdge::registered(&c, "e2").await;
    list_clients(&c, &[(&e1, &[("c-dad", DAD_PC)])]).await;
    let later = Timestamp::now() + jiff::SignedDuration::from_hours(1);
    let by_ip = |seq: u64, id: &str| {
        let mut a = allow_rec(seq, id, "", "192.168.1.141", "created", later);
        a["device"] = Value::Null;
        a
    };
    post(
        &e1,
        &[
            q_rec(1, "a.example", "192.168.1.141", None, "kids"),
            by_ip(2, "on-e1"),
            allow_rec(3, "dad-e1", DAD_PC, "192.168.1.150", "created", later),
        ],
    )
    .await;
    post(
        &e2,
        &[
            q_rec(1, "b.example", "192.168.1.141", None, "adults"),
            by_ip(2, "on-e2"),
            allow_rec(3, "dad-e2", DAD_PC, "192.168.1.150", "created", later),
        ],
    )
    .await;
    let ids = |v: &Value| -> Vec<String> {
        let mut ids: Vec<String> = v["temporary_allows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["allow_id"].as_str().unwrap().to_string())
            .collect();
        ids.sort();
        ids
    };
    let (st, v) = get(&c, "/query-summary?profile=kids&window=1h").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(ids(&v), ["on-e1"], "{v}");
    let (_, v) = get(
        &c,
        &format!("/query-summary?profile=kids&window=1h&edge={}", e1.id),
    )
    .await;
    assert_eq!(ids(&v), ["on-e1"], "{v}");
    let (_, v) = get(
        &c,
        &format!("/query-summary?profile=kids&window=1h&edge={}", e2.id),
    )
    .await;
    assert_eq!(ids(&v), Vec::<String>::new(), "kids has no device on e2: {v}");
    let (_, v) = get(
        &c,
        &format!("/query-summary?device=c-dad&window=1h&edge={}", e2.id),
    )
    .await;
    assert_eq!(ids(&v), ["dad-e2"], "{v}");
    let (_, v) = get(&c, "/query-summary?device=c-dad&window=1h").await;
    assert_eq!(
        ids(&v),
        ["dad-e1", "dad-e2"],
        "the device view over every edge: {v}"
    );
}

/// C8 and C9 (core.md §12 Temporary allows; api.md §4 `revoked_allows`, §7 events): an allow
/// whose revoke the edge acknowledged is `revoked` (no longer `active`, listed as recent) while
/// its log hasn't reported the end; then `ended`. Allow records, revoke requests, acknowledgements
/// and passing expiries each send a coalesced `temp_allow` event naming the edge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_allows_and_temp_allow_events() {
    let c = core().await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    list_clients(&c, &[(&a, &[("c-emma", EMMA_TABLET)])]).await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let mut events = c.state.events.subscribe();
    let later = Timestamp::now() + jiff::SignedDuration::from_hours(1);
    post(
        &a,
        &[allow_rec(
            1,
            "a-19",
            EMMA_TABLET,
            "192.168.1.140",
            "created",
            later,
        )],
    )
    .await;
    let ev = next_event(&mut events, "temp_allow").await;
    assert_eq!(ev["edges"], json!([a.id]), "{ev}");
    assert!(ev["ingested"].as_u64().unwrap() >= 1, "{ev}");
    let list = |state: &'static str| {
        let c = &c;
        async move {
            let (st, v) = get(c, &format!("/temp-allows?state={state}")).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v["items"].as_array().unwrap().clone()
        }
    };
    assert_eq!(list("active").await[0]["state"], "active");
    let rid = picket_core::edges::requests::revoke_allow(&c.state, &a.id, "a-19")
        .await
        .unwrap();
    let ev = next_event(&mut events, "temp_allow").await;
    assert!(ev["revoke_requested"].as_u64().unwrap() >= 1, "{ev}");
    let mut hb = heartbeat("b1", Timestamp::now(), 3000, 0);
    hb["applied"] = json!({"revoked_allows": rid});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let ev = next_event(&mut events, "temp_allow").await;
    assert_eq!(ev["revoke_acked"], 1, "{ev}");
    let recent = list("recent").await;
    assert_eq!(recent.len(), 1, "{recent:?}");
    assert_eq!(recent[0]["state"], "revoked");
    assert!(recent[0]["revoke_acked_at"].is_string());
    assert!(recent[0]["ended_at"].is_null());
    assert_eq!(recent[0]["revoke_pending"], false);
    assert!(list("active").await.is_empty(), "a revoked allow isn't active");
    // F11: the device's summary gives the allow the same state as GET temp-allows.
    let (st, sum) = get(&c, "/query-summary?device=c-emma").await;
    assert_eq!(st, StatusCode::OK, "{sum}");
    assert_eq!(sum["temporary_allows"][0]["allow_id"], "a-19", "{sum}");
    assert_eq!(sum["temporary_allows"][0]["state"], "revoked", "{sum}");
    // The edge's log reports the end: `ended`.
    post(
        &a,
        &[allow_rec(
            2,
            "a-19",
            EMMA_TABLET,
            "192.168.1.140",
            "revoked",
            later,
        )],
    )
    .await;
    until("the end recorded", || async {
        list("recent").await[0]["state"] == "ended"
    })
    .await;
    // A reported expiry passing sends an event too (no record arrives for it).
    let soon = Timestamp::now() + jiff::SignedDuration::from_millis(1500);
    post(
        &a,
        &[allow_rec(
            3,
            "a-20",
            EMMA_TABLET,
            "192.168.1.140",
            "created",
            soon,
        )],
    )
    .await;
    let ev = tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let ev = next_event(&mut events, "temp_allow").await;
            if ev["expired"].as_u64().unwrap_or(0) >= 1 {
                return ev;
            }
        }
    })
    .await
    .expect("an expired event");
    assert_eq!(ev["edges"], json!([a.id]), "{ev}");
    until("the allow expired", || async {
        list("recent")
            .await
            .iter()
            .any(|x| x["allow_id"] == "a-20" && x["state"] == "expired")
    })
    .await;
}

/// Cancelling a pending grant before the gateway receives it preserves revoke delivery on
/// `revoked_allows` while keeping the revoke-only placeholder row out of `GET /temp-allows` and
/// `/query-summary`; a late gateway end record populates full metadata in `recent` (never
/// `active`), separate from a known active allow awaiting revocation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_delivery_grant_cancel_stays_out_of_active_allows_and_late_end_preserves_metadata() {
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    s.c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let c = &s.c;
    let edge = s.edge.id.clone();

    common::bundles::put_entity(
        c,
        "profiles",
        "p1",
        json!({
            "id": "p1", "name": "Home", "block": ["b1"],
            "ttl": {"min": 30, "max": 120},
            "temporary_allows": {"self_service": true, "ips": true, "max_duration": "2h"}
        }),
    )
    .await;
    common::unifi::assign(c, &s.edge, "p1", &[]).await;

    let at = time.now() - jiff::SignedDuration::from_secs(1);
    let mut blocks = Vec::new();
    for (seq, name) in [(1, "cancel.example"), (2, "late.example")] {
        let mut b = s.block("b1", seq, at, name, name);
        b["mac"] = json!(common::unifi::CLIENT);
        b["device"] = json!(common::unifi::CLIENT);
        b["network"] = json!("lan");
        b["reason"]["block_id"] = json!(format!("blk-{seq}"));
        blocks.push(b);
    }
    s.post(blocks).await;
    let (_, logs) = get(c, "/logs?limit=10").await;
    let id_of = |qname: &str| {
        logs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["qname"] == qname)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let list_allows = |state: &'static str| async move {
        let (st, v) = get(c, &format!("/temp-allows?state={state}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v["items"].as_array().unwrap().clone()
    };
    let manifest = || async {
        let cur = c.state.edges.publisher.current(&edge).unwrap().id.clone();
        let body: String = s
            .scalar_core(&format!(
                "SELECT body_json FROM edge_manifests WHERE manifest_id = '{cur}'"
            ))
            .await;
        serde_json::from_str::<Value>(&body).unwrap()
    };

    // 1. Pre-delivery cancellation: revoke delivery preserved, absent from active/recent/all.
    let (st, v) = common::unifi::send_ui(
        c,
        reqwest::Method::POST,
        &format!("/edges/{edge}/allows"),
        Some(json!({"record": id_of("cancel.example"), "duration_s": 600})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let g_cancel = v["grant"]["id"].as_str().unwrap().to_string();

    let (st, rev) = common::unifi::send_ui(
        c,
        reqwest::Method::POST,
        &format!("/edges/{edge}/allows/{g_cancel}/revoke"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev}");
    let rid = rev["request_id"].as_str().unwrap().to_string();

    until("revoke listed and grant withdrawn", || async {
        let m = manifest().await;
        m["requests"]["granted_allows"]
            .as_array()
            .is_none_or(Vec::is_empty)
            && m["requests"]["revoked_allows"]["allows"] == json!([g_cancel.clone()])
    })
    .await;

    for state in ["active", "recent", "all"] {
        assert!(
            list_allows(state).await.is_empty(),
            "revoke-only placeholder row must stay out of /temp-allows?state={state}"
        );
    }
    let (st, sum) = get(c, "/query-summary?profile=p1&window=1h").await;
    assert_eq!(st, StatusCode::OK, "{sum}");
    assert!(
        sum["temporary_allows"].as_array().unwrap().is_empty(),
        "revoke-only row must not appear in query-summary: {sum}"
    );

    // Gateway connects and acknowledges the revoke list (it never created the allow).
    let (mut ws, _) = s.edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", time.now(), 3000, 0);
    hb["applied"] = json!({"revoked_allows": rid});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("revoked_allows cleared after ack", || async {
        let m = manifest().await;
        m["requests"]["revoked_allows"]["allows"]
            .as_array()
            .is_none_or(Vec::is_empty)
    })
    .await;
    for state in ["active", "recent", "all"] {
        assert!(
            list_allows(state).await.is_empty(),
            "acked revoke-only placeholder must stay out of /temp-allows?state={state}"
        );
    }

    // 2. Late end record after pre-delivery cancellation populates full metadata in `recent`,
    //    never appears in `active`, and clears `revoked_allows`.
    let (st, v) = common::unifi::send_ui(
        c,
        reqwest::Method::POST,
        &format!("/edges/{edge}/allows"),
        Some(json!({"record": id_of("late.example"), "duration_s": 600})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let g_late = v["grant"]["id"].as_str().unwrap().to_string();
    let (st, rev2) = common::unifi::send_ui(
        c,
        reqwest::Method::POST,
        &format!("/edges/{edge}/allows/{g_late}/revoke"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev2}");
    assert!(list_allows("active").await.is_empty());
    assert!(list_allows("all").await.is_empty());

    time.advance(Duration::from_secs(5));
    let late_exp = time.now() + jiff::SignedDuration::from_mins(10);
    s.post(vec![json!({
        "t": "allow", "ts": ts(time.now()), "boot": "b1", "seq": 10,
        "action": "revoked", "allow_id": g_late,
        "source_addr": "192.0.2.20", "device": common::unifi::CLIENT,
        "kind": "dns", "target": "late.example", "profile": "p1",
        "expires_at": ts(late_exp), "via": "core"
    })])
    .await;

    assert!(
        list_allows("active").await.is_empty(),
        "late end record must never enter active list"
    );
    let recent = list_allows("recent").await;
    assert_eq!(recent.len(), 1, "{recent:?}");
    assert_eq!(recent[0]["allow_id"], g_late);
    assert_eq!(recent[0]["state"], "ended");
    assert_eq!(recent[0]["revoke_pending"], false);
    assert_eq!(recent[0]["source_addr"], "192.0.2.20");
    assert_eq!(recent[0]["device"], common::unifi::CLIENT);
    assert_eq!(recent[0]["kind"], "dns");
    assert_eq!(recent[0]["target"], "late.example");
    assert_eq!(recent[0]["profile"], "p1");
    assert_eq!(recent[0]["expires_at"], ts(late_exp));
    assert!(recent[0]["ended_at"].is_string());

    // Range-bounded query (`from`/`to`) also finds the late end record.
    let range_from = ts(time.now() - jiff::SignedDuration::from_mins(5));
    let range_to = ts(time.now() + jiff::SignedDuration::from_secs(5));
    let (st, ranged) = get(
        c,
        &format!("/temp-allows?state=recent&from={range_from}&to={range_to}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ranged}");
    assert_eq!(ranged["items"].as_array().unwrap().len(), 1, "{ranged}");
    assert_eq!(ranged["items"][0]["allow_id"], g_late);

    // Paginating past an end-only row (where `created_at` is null and the sort key uses
    // `ended_at`) must preserve that `ended_at` cursor key so older dated rows are not skipped.
    let older_created = time.now() - jiff::SignedDuration::from_secs(30);
    let older_exp = time.now() - jiff::SignedDuration::from_secs(10);
    s.post(vec![json!({
        "t": "allow", "ts": ts(older_created), "boot": "b1", "seq": 12,
        "action": "created", "allow_id": "a-older-created",
        "source_addr": "192.0.2.20", "device": common::unifi::CLIENT,
        "kind": "dns", "target": "older.example", "profile": "p1",
        "expires_at": ts(older_exp), "via": "extension"
    })])
    .await;
    let (st, page1) = get(c, &format!("/temp-allows?state=all&edge={edge}&limit=1")).await;
    assert_eq!(st, StatusCode::OK, "{page1}");
    assert_eq!(page1["items"].as_array().unwrap().len(), 1, "{page1}");
    assert_eq!(page1["items"][0]["allow_id"], g_late, "{page1}");
    let cursor = page1["next_cursor"]
        .as_str()
        .expect("next_cursor after end-only row");
    let (st, page2) = get(
        c,
        &format!("/temp-allows?state=all&edge={edge}&limit=1&cursor={cursor}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{page2}");
    assert_eq!(page2["items"].as_array().unwrap().len(), 1, "{page2}");
    assert_eq!(page2["items"][0]["allow_id"], "a-older-created", "{page2}");

    // 3. Separately: a known active allow awaiting revocation stays in `active` (`revoke_pending:
    //    true`) until acknowledged, then transitions to `recent` (`revoked`).
    time.advance(Duration::from_secs(5));
    let known_exp = time.now() + jiff::SignedDuration::from_mins(10);
    s.post(vec![json!({
        "t": "allow", "ts": ts(time.now()), "boot": "b1", "seq": 11,
        "action": "created", "allow_id": "a-known",
        "source_addr": "192.0.2.20", "device": common::unifi::CLIENT,
        "kind": "dns", "target": "known.example", "profile": "p1",
        "expires_at": ts(known_exp), "via": "extension"
    })])
    .await;
    let (st, rev_known) = common::unifi::send_ui(
        c,
        reqwest::Method::POST,
        &format!("/edges/{edge}/allows/a-known/revoke"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_known}");
    let rid_known = rev_known["request_id"].as_str().unwrap().to_string();

    let active = list_allows("active").await;
    assert_eq!(active.len(), 1, "{active:?}");
    assert_eq!(active[0]["allow_id"], "a-known");
    assert_eq!(active[0]["state"], "active");
    assert_eq!(active[0]["revoke_pending"], true);
    assert_eq!(active[0]["target"], "known.example");

    let mut hb2 = heartbeat("b1", time.now(), 6000, 0);
    hb2["applied"] = json!({"revoked_allows": rid_known});
    send(&mut ws, json!({"type": "heartbeat", "data": hb2})).await;
    until("known active allow moves out of active on revoke ack", || async {
        list_allows("active").await.is_empty()
    })
    .await;
    let recent_after = list_allows("recent").await;
    assert!(
        recent_after
            .iter()
            .any(|a| a["allow_id"] == "a-known" && a["state"] == "revoked" && a["revoke_pending"] == false),
        "{recent_after:?}"
    );
    drop(ws);
}

/// Live UI events (`web::events`) notify open inspectors on:
/// 1. offline pending `edge_grants` expiry,
/// 2. `made` grant expiry when no `temp_allows` row arrived,
/// 3. extended `made` grant expiry (no false event at stale `edge_grants.expires_at`; fires at
///    `temp_allows.expires_at`),
/// 4. pending grant refusal after a policy change (`temp_allow` + `alert`), and
/// 5. linked alert deletion (`alert` with `deleted: true`, clearing `alert_id` in both record and
///    edge grant views).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_notify_offline_grant_expiry_extended_expiry_policy_refusal_and_alert_delete() {
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    s.c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let c = &s.c;
    let edge = s.edge.id.clone();

    let set_p1 = |self_service: bool| async move {
        common::bundles::put_entity(
            c,
            "profiles",
            "p1",
            json!({
                "id": "p1", "name": "Home", "block": ["b1"],
                "ttl": {"min": 30, "max": 120},
                "temporary_allows": {"self_service": self_service, "ips": true, "max_duration": "2h"}
            }),
        )
        .await;
    };
    set_p1(true).await;
    common::unifi::assign(c, &s.edge, "p1", &[]).await;

    let at = time.now() - jiff::SignedDuration::from_secs(1);
    let mut blocks = Vec::new();
    for (seq, name) in [
        (1, "offline.example"),
        (2, "unlogged.example"),
        (3, "ext.example"),
        (4, "probe.example"),
        (5, "refuse.example"),
    ] {
        let mut b = s.block("b1", seq, at, name, name);
        b["mac"] = json!(common::unifi::CLIENT);
        b["device"] = json!(common::unifi::CLIENT);
        b["network"] = json!("lan");
        b["reason"]["block_id"] = json!(format!("blk-{seq}"));
        blocks.push(b);
    }
    s.post(blocks).await;
    let (_, logs) = get(c, "/logs?limit=10").await;
    let id_of = |qname: &str| {
        logs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["qname"] == qname)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };

    let post_grant = |record: &str, duration_s: u64| {
        let edge_id = edge.clone();
        let record = record.to_owned();
        async move {
            let (st, v) = common::unifi::send_ui(
                c,
                reqwest::Method::POST,
                &format!("/edges/{edge_id}/allows"),
                Some(json!({"record": record, "duration_s": duration_s})),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v["grant"]["id"].as_str().unwrap().to_string()
        }
    };
    let grant_row = |gid: &str| {
        let gid = gid.to_owned();
        let edge_id = edge.clone();
        async move {
            let (_, list) = get(c, &format!("/allow-grants?edge={edge_id}")).await;
            list["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|g| g["id"] == gid.as_str())
                .cloned()
                .unwrap()
        }
    };

    let mut events = c.state.events.subscribe();
    async fn wait_expired(
        events: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>,
    ) -> Value {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let ev = next_event(events, "temp_allow").await;
                if ev["expired"].as_u64().unwrap_or(0) >= 1 {
                    return ev;
                }
            }
        })
        .await
        .expect("expected temp_allow expired event")
    }
    async fn wait_granted(
        events: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>,
    ) -> Value {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let ev = next_event(events, "temp_allow").await;
                if ev["grants"].as_u64().unwrap_or(0) >= 1 {
                    return ev;
                }
            }
        })
        .await
        .expect("expected temp_allow grants event")
    }

    // 1. Offline pending grant expiry emits `temp_allow` (`expired >= 1`).
    let g_off = post_grant(&id_of("offline.example"), 60).await;
    let _ = wait_granted(&mut events).await;
    time.advance(Duration::from_secs(61));
    let ev = wait_expired(&mut events).await;
    assert_eq!(ev["edges"], json!([edge]), "{ev}");
    assert_eq!(ev["expired"], 1, "{ev}");
    assert_eq!(grant_row(&g_off).await["state"], "expired");

    // 2. `made` grant with no `temp_allows` row expires via `edge_grants` watcher.
    let g_unlogged = post_grant(&id_of("unlogged.example"), 60).await;
    let _ = wait_granted(&mut events).await;
    let (mut ws, _) = s.edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", time.now(), 3000, 0);
    hb["applied"] = json!({"grants": {g_unlogged.clone(): "made"}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let _ = wait_granted(&mut events).await;
    drop(ws);
    time.advance(Duration::from_secs(61));
    let ev = wait_expired(&mut events).await;
    assert_eq!(ev["edges"], json!([edge]), "{ev}");
    assert_eq!(ev["expired"], 1, "{ev}");
    let row_unlogged = grant_row(&g_unlogged).await;
    assert_eq!(row_unlogged["state"], "made", "{row_unlogged}");
    assert_eq!(row_unlogged["allow_state"], "expired", "{row_unlogged}");

    // 3. Extended `made` grant (5m -> 15m): does NOT fire at stale `g.expires_at` (+5m) and DOES
    //    fire at `t.expires_at` (+15m).
    let t_ext = time.now();
    let g_ext = post_grant(&id_of("ext.example"), 300).await;
    let _ = wait_granted(&mut events).await;
    let exp_5m = t_ext + jiff::SignedDuration::from_mins(5);
    let exp_15m = t_ext + jiff::SignedDuration::from_mins(15);
    s.post(vec![json!({
        "t": "allow", "ts": ts(time.now()), "boot": "b1", "seq": 20,
        "action": "created", "allow_id": g_ext,
        "source_addr": "192.0.2.20", "device": common::unifi::CLIENT,
        "kind": "dns", "target": "ext.example", "profile": "p1",
        "expires_at": ts(exp_5m), "via": "core"
    })])
    .await;
    time.advance(Duration::from_secs(1));
    s.post(vec![json!({
        "t": "allow", "ts": ts(time.now()), "boot": "b1", "seq": 21,
        "action": "changed", "allow_id": g_ext,
        "source_addr": "192.0.2.20", "device": common::unifi::CLIENT,
        "kind": "dns", "target": "ext.example", "profile": "p1",
        "expires_at": ts(exp_15m), "via": "core"
    })])
    .await;
    // Wait until the changed expiry is persisted before advancing past minute 5.
    until("extended expiry stored", || async {
        grant_row(&g_ext).await["allow_expires_at"] == json!(ts(exp_15m))
    })
    .await;

    // Advance past stale 5m grant expiry to minute 6, then create a 60s probe grant and advance 61s
    // (minute 7+1s): reject any early `expired > 0` event before the probe grant event arrives,
    // and assert the minute-7 expiry event counts ONLY the probe (`expired == 1`).
    time.advance(Duration::from_secs(360));
    let g_probe = post_grant(&id_of("probe.example"), 60).await;
    let ev_probe_grant = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let ev = next_event(&mut events, "temp_allow").await;
            assert_eq!(
                ev["expired"].as_u64().unwrap_or(0),
                0,
                "extended 15m grant must not expire early at minute 6: {ev}"
            );
            if ev["grants"].as_u64().unwrap_or(0) >= 1 {
                return ev;
            }
        }
    })
    .await
    .expect("expected temp_allow grants event for probe");
    assert_eq!(
        ev_probe_grant["grants"].as_u64().unwrap_or(0),
        1,
        "{ev_probe_grant}"
    );
    time.advance(Duration::from_secs(61));
    let ev_probe = wait_expired(&mut events).await;
    assert_eq!(
        ev_probe["expired"], 1,
        "only the 60s probe may expire at minute 7, not the extended 15m grant: {ev_probe}"
    );
    assert_eq!(grant_row(&g_probe).await["state"], "expired");
    assert_eq!(grant_row(&g_ext).await["allow_state"], "active");

    // Advance past minute 15 (`+540s` -> minute 16+1s): now `g_ext` expires and emits `expired == 1`.
    time.advance(Duration::from_secs(540));
    let ev_ext = wait_expired(&mut events).await;
    assert_eq!(ev_ext["edges"], json!([edge]), "{ev_ext}");
    assert_eq!(ev_ext["expired"], 1, "{ev_ext}");
    assert_eq!(grant_row(&g_ext).await["allow_state"], "expired");

    // 4. Policy-change refusal of pending grant emits BOTH `temp_allow` (`grants >= 1`) AND `alert`
    //    (`temporary_allow_refused`).
    let rec_ref = id_of("refuse.example");
    let g_ref = post_grant(&rec_ref, 300).await;
    let _ = wait_granted(&mut events).await;

    set_p1(false).await;
    let mut saw_grant = false;
    let mut alert_id: Option<i64> = None;
    tokio::time::timeout(Duration::from_secs(30), async {
        while !saw_grant || alert_id.is_none() {
            let ev = events.recv().await.expect("event");
            let v = &ev.data;
            if ev.kind == "temp_allow" && v["grants"].as_u64().unwrap_or(0) >= 1 {
                saw_grant = true;
            } else if ev.kind == "alert"
                && let Some(items) = v["alerts"].as_array()
                && let Some(a) = items.iter().find(|a| a["kind"] == "temporary_allow_refused")
            {
                alert_id = a["id"].as_i64();
            }
        }
    })
    .await
    .expect("expected both temp_allow and temporary_allow_refused alert events");
    let aid = alert_id.expect("alert id");

    let enc_rec = rec_ref.replace(':', "%3A");
    let (_, by_rec) = get(c, &format!("/allow-grants?record={enc_rec}")).await;
    assert_eq!(by_rec["items"][0]["id"], g_ref, "{by_rec}");
    assert_eq!(by_rec["items"][0]["state"], "refused", "{by_rec}");
    assert_eq!(by_rec["items"][0]["refusal"], "bypass_off", "{by_rec}");
    assert_eq!(by_rec["items"][0]["alert_id"], json!(aid), "{by_rec}");
    assert_eq!(grant_row(&g_ref).await["alert_id"], json!(aid));

    // 5. Deleting the linked alert emits an `alert` event with `deleted: true` and clears
    //    `alert_id` in both record-filtered and edge-filtered grant views.
    let del = common::bundles::ui(c, reqwest::Method::DELETE, &format!("/alerts/{aid}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::NO_CONTENT);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let ev = next_event(&mut events, "alert").await;
            if ev["alerts"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|x| x["id"] == json!(aid) && x["deleted"] == json!(true))
            }) {
                return;
            }
        }
    })
    .await
    .expect("expected deleted alert event");

    let (_, by_rec_after) = get(c, &format!("/allow-grants?record={enc_rec}")).await;
    assert!(
        by_rec_after["items"][0]["alert_id"].is_null(),
        "record view must clear alert_id after alert deletion: {by_rec_after}"
    );
    assert!(
        grant_row(&g_ref).await["alert_id"].is_null(),
        "edge view must clear alert_id after alert deletion"
    );
}
