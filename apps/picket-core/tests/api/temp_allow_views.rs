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

/// `GET temp-allows` gives a DNS allow's scope as the gateway's records state it, with no grant
/// behind it (an allow the extension made): a later change of scope replaces it, a record that
/// doesn't state one or arrives late keeps it, and an end that is the first record stored brings
/// it. An IP allow has no scope, and a DNS allow whose records never stated one says so (null).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dns_allows_scope_is_the_one_its_gateway_reported() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "e1").await;
    let later = Timestamp::now() + jiff::SignedDuration::from_hours(1);
    let base = Timestamp::now() - jiff::SignedDuration::from_mins(10);
    let at = |mins: i64| ts(base + jiff::SignedDuration::from_mins(mins));
    let rec = |seq: u64, mins: i64, id: &str, action: &str, subdomains: Option<bool>| {
        let mut a = allow_rec(seq, id, DAD_PC, "192.168.1.150", action, later);
        a["ts"] = json!(at(mins));
        if let Some(s) = subdomains {
            a["subdomains"] = json!(s);
        }
        a
    };
    let mut ip = rec(1, 0, "a-ip", "created", None);
    ip["kind"] = json!("ip");
    ip["target"] = json!("203.0.113.77");
    post(
        &edge,
        &[
            rec(2, 0, "a-exact", "created", Some(false)),
            rec(3, 0, "a-wide", "created", Some(true)),
            rec(4, 0, "a-widened", "created", Some(false)),
            rec(5, 2, "a-widened", "changed", Some(true)),
            // Late: older than the change already applied.
            rec(6, 1, "a-widened", "changed", Some(false)),
            // States no scope: keeps the one reported.
            rec(7, 3, "a-wide", "changed", None),
            rec(8, 0, "a-ended", "revoked", Some(true)),
            rec(11, 0, "a-narrowed", "created", Some(true)),
            rec(12, 2, "a-narrowed", "changed", Some(false)),
            rec(9, 0, "a-unstated", "created", None),
            ip,
        ],
    )
    .await;
    let (st, v) = get(&c, "/temp-allows").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let mut seen: Vec<(&str, &Value)> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["allow_id"].as_str().unwrap(), &a["subdomains"]))
        .collect();
    seen.sort_by_key(|a| a.0);
    assert_eq!(
        seen,
        [
            ("a-ended", &json!(true)),
            ("a-exact", &json!(false)),
            ("a-ip", &Value::Null),
            ("a-narrowed", &json!(false)),
            ("a-unstated", &Value::Null),
            ("a-wide", &json!(true)),
            ("a-widened", &json!(true)),
        ],
        "{v}"
    );
    // The end of an allow keeps its scope, whether or not its record states one.
    post(&edge, &[rec(10, 4, "a-wide", "expired", None)]).await;
    let (_, v) = get(&c, "/temp-allows?state=recent").await;
    let wide = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["allow_id"] == "a-wide")
        .unwrap_or_else(|| panic!("{v}"));
    assert_eq!(
        (&wide["state"], &wide["subdomains"]),
        (&json!("ended"), &json!(true)),
        "{v}"
    );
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
    let mut named = common::unifi::assigned_read(c, "p1");
    named["read_id"] = json!("named");
    named["site"]["clients"][0]["name"] = json!("Kids tablet");
    let (st, v) = common::unifi::post_read(c, &s.edge, &named).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");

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
    let (_, refused) = get(c, &format!("/alerts/{aid}")).await;
    let title = refused["alert"]["title"].as_str().unwrap_or_default();
    assert!(
        title.starts_with("Temporary allow refused for Kids tablet on "),
        "{refused}"
    );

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

/// Issue #1422 (case 1): when a gateway reports `expired`, `revoked`, or `changed` for a
/// `requested` grant without a prior `created` record or `applied.grants` heartbeat, Core
/// reconciles the grant out of `requested`, removes it from `manifest.requests.granted_allows`,
/// allows a clean single replacement grant after an end, stays idempotent across duplicate/delayed
/// reports and heartbeats, and preserves policy refusals for still-pending grants.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlogged_grant_end_or_change_reconciles_manifest_state_and_replacement() {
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
                "temporary_allows": {"self_service": self_service, "ips": true, "max_duration": "3d"}
            }),
        )
        .await;
    };
    set_p1(true).await;
    common::unifi::assign(c, &s.edge, "p1", &[]).await;

    let at = time.now() - jiff::SignedDuration::from_secs(1);
    let mut blocks = Vec::new();
    for (seq, name) in [
        (1, "unlogged-exp.example"),
        (2, "unlogged-rev.example"),
        (3, "unlogged-chg.example"),
        (4, "still-pending.example"),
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
            v
        }
    };
    let manifest_grant_ids = || async {
        let cur = c.state.edges.publisher.current(&edge).unwrap().id.clone();
        let body: String = s
            .scalar_core(&format!(
                "SELECT body_json FROM edge_manifests WHERE manifest_id = '{cur}'"
            ))
            .await;
        let m: Value = serde_json::from_str(&body).unwrap();
        m["requests"]["granted_allows"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|g| g["id"].as_str().unwrap().to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    let record_grants = |rec: &str| {
        let enc = rec.replace(':', "%3A");
        let edge_id = edge.clone();
        async move {
            let (st, v) = get(c, &format!("/allow-grants?edge={edge_id}&record={enc}")).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v["items"].as_array().unwrap().clone()
        }
    };
    let allow_log = |seq: u64, at_ts: Timestamp, action: &str, id: &str, target: &str, expires: Timestamp| {
        json!({
            "t": "allow", "ts": ts(at_ts), "boot": "b1", "seq": seq,
            "action": action, "allow_id": id,
            "source_addr": "192.0.2.20", "device": common::unifi::CLIENT,
            "kind": "dns", "target": target, "profile": "p1",
            "expires_at": ts(expires), "via": "expiry"
        })
    };

    // 1a. Early `expired` record without prior `created` or `applied.grants`.
    let rec_exp = id_of("unlogged-exp.example");
    let v1 = post_grant(&rec_exp, 600).await;
    assert_eq!(v1["created"], true, "{v1}");
    let g_exp = v1["grant"]["id"].as_str().unwrap().to_string();
    until("g_exp listed in manifest", || async {
        manifest_grant_ids().await.contains(&g_exp)
    })
    .await;

    let t_short_exp = time.now() + jiff::SignedDuration::from_secs(60);
    time.advance(Duration::from_secs(60));
    s.post(vec![allow_log(
        10,
        time.now(),
        "expired",
        &g_exp,
        "unlogged-exp.example",
        t_short_exp,
    )])
    .await;

    until("g_exp removed from manifest granted_allows", || async {
        !manifest_grant_ids().await.contains(&g_exp)
    })
    .await;
    let rows = record_grants(&rec_exp).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["id"], g_exp);
    assert_eq!(rows[0]["state"], "made", "{rows:?}");
    assert_eq!(rows[0]["allow_state"], "expired", "{rows:?}");
    assert_eq!(rows[0]["allow_expires_at"], json!(ts(t_short_exp)));
    assert!(rows[0]["reported_at"].is_string(), "{rows:?}");

    let (_, active) = get(c, "/temp-allows?state=active").await;
    assert!(
        active["items"].as_array().unwrap().is_empty(),
        "expired grant must not be active: {active}"
    );
    let (_, recent) = get(c, "/temp-allows?state=recent").await;
    assert!(
        recent["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["allow_id"] == g_exp && a["state"] == "ended"),
        "{recent}"
    );

    // Revoking an already-ended grant is rejected with 409 Conflict.
    let (st, _) = common::unifi::send_ui(
        c,
        reqwest::Method::POST,
        &format!("/edges/{edge}/allows/{g_exp}/revoke"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Duplicate `expired`, delayed older `created`, same-ts `created`, and delayed heartbeats
    // (both `made` and a conflicting refusal) are idempotent and never revive or refuse `g_exp`.
    let created_ts = time.now() - jiff::SignedDuration::from_secs(55);
    s.post(vec![
        allow_log(
            11,
            time.now(),
            "expired",
            &g_exp,
            "unlogged-exp.example",
            t_short_exp,
        ),
        allow_log(
            12,
            created_ts,
            "created",
            &g_exp,
            "unlogged-exp.example",
            time.now() + jiff::SignedDuration::from_secs(540),
        ),
        allow_log(
            13,
            time.now(),
            "created",
            &g_exp,
            "unlogged-exp.example",
            time.now() + jiff::SignedDuration::from_secs(540),
        ),
    ])
    .await;
    let (mut ws, _) = s.edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", time.now(), 3000, 0);
    hb["applied"] = json!({"grants": {g_exp.clone(): "made"}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("hb processed into edge_status", || async {
        let applied: String = s
            .scalar_core(&format!(
                "SELECT coalesce(applied_json, '') FROM edge_status WHERE edge_id = '{edge}'"
            ))
            .await;
        applied.contains(&format!("\"{g_exp}\":\"made\""))
    })
    .await;
    let mut hb2 = heartbeat("b1", time.now(), 6000, 0);
    hb2["applied"] = json!({"grants": {g_exp.clone(): "limit"}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb2})).await;
    until("hb2 processed into edge_status", || async {
        let applied: String = s
            .scalar_core(&format!(
                "SELECT coalesce(applied_json, '') FROM edge_status WHERE edge_id = '{edge}'"
            ))
            .await;
        applied.contains(&format!("\"{g_exp}\":\"limit\""))
    })
    .await;

    let rows_after = record_grants(&rec_exp).await;
    assert_eq!(rows_after[0]["state"], "made", "{rows_after:?}");
    assert_eq!(rows_after[0]["allow_state"], "expired", "{rows_after:?}");
    assert_eq!(rows_after[0]["allow_expires_at"], json!(ts(t_short_exp)));
    assert!(rows_after[0]["refusal"].is_null(), "{rows_after:?}");
    assert!(rows_after[0]["alert_id"].is_null(), "{rows_after:?}");
    let (_, active_after) = get(c, "/temp-allows?state=active").await;
    assert!(
        active_after["items"].as_array().unwrap().is_empty(),
        "delayed created must never revive ended allow: {active_after}"
    );

    // Repeating POST creates a single clean replacement grant; manifest lists ONLY the new one.
    let v_rep = post_grant(&rec_exp, 600).await;
    assert_eq!(v_rep["created"], true, "{v_rep}");
    let g_exp_rep = v_rep["grant"]["id"].as_str().unwrap().to_string();
    assert_ne!(g_exp_rep, g_exp);
    until("only replacement grant listed", || async {
        manifest_grant_ids().await == vec![g_exp_rep.clone()]
    })
    .await;
    let (_, req_only) = get(c, &format!("/allow-grants?edge={edge}&state=requested")).await;
    let req_ids: Vec<&str> = req_only["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["id"].as_str().unwrap())
        .collect();
    assert_eq!(req_ids, vec![g_exp_rep.as_str()], "{req_only}");

    // 1b. Early `revoked` record (gateway config/CLI revoke without operator revoke) without
    //     prior `created` transitions `requested` -> `made` (`allow_state: ended`), drops from
    //     manifest, and lets a clean replacement grant list alone.
    let rec_rev = id_of("unlogged-rev.example");
    let g_rev = post_grant(&rec_rev, 600).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    until("g_rev listed in manifest", || async {
        manifest_grant_ids().await.contains(&g_rev)
    })
    .await;
    let t_rev_exp = time.now() + jiff::SignedDuration::from_secs(600);
    time.advance(Duration::from_secs(10));
    let mut rev_log = allow_log(
        20,
        time.now(),
        "revoked",
        &g_rev,
        "unlogged-rev.example",
        t_rev_exp,
    );
    rev_log["via"] = json!("config");
    s.post(vec![rev_log]).await;

    until("g_rev removed from manifest granted_allows", || async {
        !manifest_grant_ids().await.contains(&g_rev)
    })
    .await;
    let rev_rows = record_grants(&rec_rev).await;
    assert_eq!(rev_rows.len(), 1, "{rev_rows:?}");
    assert_eq!(rev_rows[0]["state"], "made", "{rev_rows:?}");
    assert_eq!(rev_rows[0]["allow_state"], "ended", "{rev_rows:?}");

    let g_rev_rep = post_grant(&rec_rev, 600).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(g_rev_rep, g_rev);
    until("replacement for g_rev listed without g_rev", || async {
        let ids = manifest_grant_ids().await;
        ids.contains(&g_rev_rep) && !ids.contains(&g_rev) && !ids.contains(&g_exp)
    })
    .await;

    // 1c. `changed` record without prior `created` transitions `requested` -> `made` (`active`),
    //     drops from manifest, and dedupes repeat POST requests; a subsequent terminal `revoked`
    //     record with a slightly earlier timestamp (backward wall-clock step) still ends it.
    let rec_chg = id_of("unlogged-chg.example");
    let g_chg = post_grant(&rec_chg, 300).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    until("g_chg listed in manifest", || async {
        manifest_grant_ids().await.contains(&g_chg)
    })
    .await;
    let t_chg_exp = time.now() + jiff::SignedDuration::from_mins(15);
    time.advance(Duration::from_secs(5));
    let chg_ts = time.now();
    s.post(vec![allow_log(
        30,
        chg_ts,
        "changed",
        &g_chg,
        "unlogged-chg.example",
        t_chg_exp,
    )])
    .await;

    until("g_chg removed from manifest granted_allows", || async {
        !manifest_grant_ids().await.contains(&g_chg)
    })
    .await;
    let chg_rows = record_grants(&rec_chg).await;
    assert_eq!(chg_rows[0]["state"], "made", "{chg_rows:?}");
    assert_eq!(chg_rows[0]["allow_state"], "active", "{chg_rows:?}");
    assert_eq!(chg_rows[0]["allow_expires_at"], json!(ts(t_chg_exp)));
    let chg_repeat = post_grant(&rec_chg, 300).await;
    assert_eq!(chg_repeat["created"], false, "{chg_repeat}");
    assert_eq!(chg_repeat["grant"]["id"], g_chg);

    let mut skewed_end = allow_log(
        31,
        chg_ts - jiff::SignedDuration::from_secs(2),
        "revoked",
        &g_chg,
        "unlogged-chg.example",
        t_chg_exp,
    );
    skewed_end["via"] = json!("config");
    s.post(vec![skewed_end]).await;
    let chg_ended = record_grants(&rec_chg).await;
    assert_eq!(chg_ended[0]["state"], "made", "{chg_ended:?}");
    assert_eq!(chg_ended[0]["allow_state"], "ended", "{chg_ended:?}");

    // 1d. Policy change (`self_service: false`) still refuses genuinely pending grants
    //     (`still-pending`, `g_exp_rep`, `g_rev_rep`) while leaving already-reconciled `made`
    //     grants (`g_exp`, `g_rev`, `g_chg`) untouched.
    let rec_pend = id_of("still-pending.example");
    let g_pend = post_grant(&rec_pend, 600).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    set_p1(false).await;
    let pend_rows = record_grants(&rec_pend).await;
    assert_eq!(pend_rows[0]["id"], g_pend, "{pend_rows:?}");
    assert_eq!(pend_rows[0]["state"], "refused", "{pend_rows:?}");
    assert_eq!(pend_rows[0]["refusal"], "bypass_off", "{pend_rows:?}");
    assert!(pend_rows[0]["alert_id"].is_i64(), "{pend_rows:?}");
    assert_eq!(
        record_grants(&rec_exp)
            .await
            .iter()
            .find(|g| g["id"] == g_exp)
            .unwrap()["state"],
        "made"
    );
    assert_eq!(
        record_grants(&rec_rev)
            .await
            .iter()
            .find(|g| g["id"] == g_rev)
            .unwrap()["state"],
        "made"
    );
    assert_eq!(record_grants(&rec_chg).await[0]["state"], "made");
    drop(ws);
}

/// Issue #1422 (case 2): cancelling a pending grant before delivery does not treat cancellation
/// alone as proof of activation, but when the gateway reports activation in flight (`created`,
/// `changed`, `revoked`, or `applied.grants: made`), `GET /allow-grants` and `GET /temp-allows`
/// agree on `revoke_pending` (or `revoked` once acknowledged/ended) while preserving revoke
/// delivery, never reissuing the cancelled grant, and keeping terminal state intact past
/// `temp_allows` retention.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_before_delivery_race_reconciles_views_preserves_revoke_and_survives_retention() {
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    s.c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let c = &s.c;
    let edge = s.edge.id.clone();

    let r = common::bundles::ui(c, reqwest::Method::PUT, "/settings")
        .json(&json!({"retention": {"short_term": "1d"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    common::bundles::put_entity(
        c,
        "profiles",
        "p1",
        json!({
            "id": "p1", "name": "Home", "block": ["b1"],
            "ttl": {"min": 30, "max": 120},
            "temporary_allows": {"self_service": true, "ips": true, "max_duration": "3d"}
        }),
    )
    .await;
    common::unifi::assign(c, &s.edge, "p1", &[]).await;

    let at = time.now() - jiff::SignedDuration::from_secs(1);
    let mut blocks = Vec::new();
    for (seq, name) in [
        (1, "cancel-race-log.example"),
        (2, "cancel-race-hb.example"),
        (3, "cancel-ack-then-created.example"),
        (4, "cancel-never-activated.example"),
        (5, "early-end-retention.example"),
        (6, "early-exp-retention.example"),
        (7, "cancel-end-only.example"),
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
            v
        }
    };
    let revoke_grant = |gid: &str| {
        let edge_id = edge.clone();
        let gid = gid.to_owned();
        async move {
            let (st, v) = common::unifi::send_ui(
                c,
                reqwest::Method::POST,
                &format!("/edges/{edge_id}/allows/{gid}/revoke"),
                Some(json!({})),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v["request_id"].as_str().unwrap().to_string()
        }
    };
    let grant_of = |gid: &str| {
        let edge_id = edge.clone();
        let gid = gid.to_owned();
        async move {
            let (st, v) = get(c, &format!("/allow-grants?edge={edge_id}")).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|g| g["id"] == gid.as_str())
                .cloned()
                .unwrap()
        }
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
    let allow_log = |seq: u64, at_ts: Timestamp, action: &str, id: &str, target: &str, expires: Timestamp| {
        json!({
            "t": "allow", "ts": ts(at_ts), "boot": "b1", "seq": seq,
            "action": action, "allow_id": id,
            "source_addr": "192.0.2.20", "device": common::unifi::CLIENT,
            "kind": "dns", "target": target, "profile": "p1",
            "expires_at": ts(expires), "via": "core"
        })
    };

    // 2a. Cancel-before-delivery raced with late `AllowAction::Created`.
    let rec_log = id_of("cancel-race-log.example");
    let g_log = post_grant(&rec_log, 3 * 24 * 3600).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let _rid_log = revoke_grant(&g_log).await;

    // Before any gateway report, cancellation alone is NOT proof of activation.
    let before_race = grant_of(&g_log).await;
    assert_eq!(before_race["state"], "revoked", "{before_race}");
    assert!(before_race["allow_state"].is_null(), "{before_race}");
    let (_, ta_before) = get(c, "/temp-allows?state=all").await;
    assert!(ta_before["items"].as_array().unwrap().is_empty(), "{ta_before}");

    // Late `Created` arrives from a gateway that activated `g_log` before receiving the revoke list.
    let exp_log = time.now() + jiff::SignedDuration::from_hours(72);
    s.post(vec![allow_log(
        10,
        time.now(),
        "created",
        &g_log,
        "cancel-race-log.example",
        exp_log,
    )])
    .await;

    let (_, ta_active) = get(c, &format!("/temp-allows?state=active&edge={edge}")).await;
    let active_item = ta_active["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["allow_id"] == g_log)
        .expect("late created allow is active with revoke_pending");
    assert_eq!(active_item["state"], "active", "{active_item}");
    assert_eq!(active_item["revoke_pending"], true, "{active_item}");

    let after_race = grant_of(&g_log).await;
    assert_eq!(after_race["state"], "made", "{after_race}");
    assert_eq!(after_race["allow_state"], "revoke_pending", "{after_race}");
    assert_eq!(after_race["allow_expires_at"], json!(ts(exp_log)));
    assert!(after_race["reported_at"].is_string(), "{after_race}");

    // Manifest keeps `g_log` off `granted_allows` and STILL on `revoked_allows`.
    until("g_log on revoked_allows and off granted_allows", || async {
        let m = manifest().await;
        let granted = m["requests"]["granted_allows"].as_array();
        let revoked = m["requests"]["revoked_allows"]["allows"].as_array();
        granted.is_none_or(|a| !a.iter().any(|g| g["id"] == g_log))
            && revoked.is_some_and(|a| a.iter().any(|id| id == &json!(g_log)))
    })
    .await;

    // A clean replacement grant for the same record succeeds while `g_log` awaits revoke.
    let rep_ans = post_grant(&rec_log, 600).await;
    assert_eq!(rep_ans["created"], true, "{rep_ans}");
    let g_log_rep = rep_ans["grant"]["id"].as_str().unwrap().to_string();
    assert_ne!(g_log_rep, g_log);
    until("replacement listed alongside revoke of g_log", || async {
        let m = manifest().await;
        let granted: Vec<&str> = m["requests"]["granted_allows"]
            .as_array()
            .map(|a| a.iter().filter_map(|g| g["id"].as_str()).collect())
            .unwrap_or_default();
        let revoked = m["requests"]["revoked_allows"]["allows"].as_array();
        granted == vec![g_log_rep.as_str()] && revoked.is_some_and(|a| a.iter().any(|id| id == &json!(g_log)))
    })
    .await;

    // Gateway then logs `AllowAction::Revoked` for `g_log` -> settled as `made` + `revoked`,
    // removed from `active` and `revoked_allows`.
    time.advance(Duration::from_secs(5));
    s.post(vec![allow_log(
        11,
        time.now(),
        "revoked",
        &g_log,
        "cancel-race-log.example",
        exp_log,
    )])
    .await;
    until("g_log removed from revoked_allows after end log", || async {
        let m = manifest().await;
        m["requests"]["revoked_allows"]["allows"]
            .as_array()
            .is_none_or(|a| !a.iter().any(|id| id == &json!(g_log)))
    })
    .await;
    let settled_log = grant_of(&g_log).await;
    assert_eq!(settled_log["state"], "made", "{settled_log}");
    assert_eq!(settled_log["allow_state"], "revoked", "{settled_log}");
    let (_, ta_active_after) = get(c, &format!("/temp-allows?state=active&edge={edge}")).await;
    assert!(
        !ta_active_after["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["allow_id"] == g_log),
        "{ta_active_after}"
    );

    // 2b. Cancel-before-delivery raced with heartbeat `applied.grants: { id: "made" }` (no log
    //     yet), plus a separate cancelled grant that receives a heartbeat refusal (must stay
    //     `revoked` with no refusal alert).
    let rec_hb = id_of("cancel-race-hb.example");
    let g_hb = post_grant(&rec_hb, 3 * 24 * 3600).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let rid_hb = revoke_grant(&g_hb).await;

    let rec_never = id_of("cancel-never-activated.example");
    let g_never = post_grant(&rec_never, 600).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let rid_both = revoke_grant(&g_never).await;
    assert_ne!(rid_hb, rid_both);

    let (mut ws, _) = s.edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", time.now(), 3000, 0);
    hb["applied"] = json!({"grants": {g_hb.clone(): "made", g_never.clone(): "limit"}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;

    until("g_hb reconciled via heartbeat applied.grants", || async {
        grant_of(&g_hb).await["state"] == "made"
    })
    .await;
    let hb_row = grant_of(&g_hb).await;
    assert_eq!(hb_row["allow_state"], "revoke_pending", "{hb_row}");
    let never_row = grant_of(&g_never).await;
    assert_eq!(never_row["state"], "revoked", "{never_row}");
    assert!(never_row["allow_state"].is_null(), "{never_row}");
    assert!(never_row["alert_id"].is_null(), "{never_row}");

    // Acknowledge the revoke list containing both `g_hb` and `g_never`:
    // `g_hb` settles to `made` + `revoked`; `g_never` stays `revoked` + `null`.
    let mut hb_ack = heartbeat("b1", time.now(), 6000, 0);
    hb_ack["applied"] = json!({"revoked_allows": rid_both});
    send(&mut ws, json!({"type": "heartbeat", "data": hb_ack})).await;
    until("g_hb revoke acknowledged", || async {
        grant_of(&g_hb).await["allow_state"] == "revoked"
    })
    .await;
    let never_acked = grant_of(&g_never).await;
    assert_eq!(never_acked["state"], "revoked", "{never_acked}");
    assert!(never_acked["allow_state"].is_null(), "{never_acked}");

    // 2c. Cancel-before-delivery where `applied.revoked_allows` ack arrives BEFORE a delayed
    //     `AllowAction::Created` log: stays out of `active`, settles to `made` + `revoked`.
    let rec_ack_first = id_of("cancel-ack-then-created.example");
    let g_ack_first = post_grant(&rec_ack_first, 3 * 24 * 3600).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let rid_ack_first = revoke_grant(&g_ack_first).await;
    // Publication is asynchronous. An older manifest also lacks this grant, so observe
    // the revoke request before acknowledging it and waiting for its removal.
    until("rid_ack_first published with the cancelled grant", || async {
        let m = manifest().await;
        let revokes = &m["requests"]["revoked_allows"];
        revokes["id"] == rid_ack_first.as_str() && revokes["allows"] == json!([g_ack_first])
    })
    .await;
    let mut hb_ack2 = heartbeat("b1", time.now(), 9000, 0);
    hb_ack2["applied"] = json!({"revoked_allows": rid_ack_first});
    send(&mut ws, json!({"type": "heartbeat", "data": hb_ack2})).await;
    until("rid_ack_first cleared from manifest", || async {
        let m = manifest().await;
        m["requests"]["revoked_allows"]["allows"]
            .as_array()
            .is_none_or(|a| !a.iter().any(|id| id == &json!(g_ack_first)))
    })
    .await;

    let exp_ack_first = time.now() + jiff::SignedDuration::from_hours(72);
    s.post(vec![allow_log(
        20,
        time.now(),
        "created",
        &g_ack_first,
        "cancel-ack-then-created.example",
        exp_ack_first,
    )])
    .await;
    let ack_first_row = grant_of(&g_ack_first).await;
    assert_eq!(ack_first_row["state"], "made", "{ack_first_row}");
    assert_eq!(ack_first_row["allow_state"], "revoked", "{ack_first_row}");
    let (_, ta_active_ack_first) = get(c, &format!("/temp-allows?state=active&edge={edge}")).await;
    assert!(
        !ta_active_ack_first["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["allow_id"] == g_ack_first),
        "{ta_active_ack_first}"
    );
    let (_, ta_recent_ack_first) = get(c, &format!("/temp-allows?state=recent&edge={edge}")).await;
    assert!(
        ta_recent_ack_first["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["allow_id"] == g_ack_first && a["state"] == "revoked" && a["revoke_pending"] == false),
        "{ta_recent_ack_first}"
    );

    // 2c-ii. Cancel-before-delivery where `created` was lost and only `AllowAction::Revoked`
    //        arrives: reconciles grant to `made` + `revoked` and clears `revoked_allows`.
    let rec_end_only = id_of("cancel-end-only.example");
    let g_end_only = post_grant(&rec_end_only, 600).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let _rid_end_only = revoke_grant(&g_end_only).await;
    assert_eq!(grant_of(&g_end_only).await["state"], "revoked");
    let exp_end_only = time.now() + jiff::SignedDuration::from_mins(10);
    s.post(vec![allow_log(
        25,
        time.now(),
        "revoked",
        &g_end_only,
        "cancel-end-only.example",
        exp_end_only,
    )])
    .await;
    until("g_end_only cleared from revoked_allows", || async {
        let m = manifest().await;
        m["requests"]["revoked_allows"]["allows"]
            .as_array()
            .is_none_or(|a| !a.iter().any(|id| id == &json!(g_end_only)))
    })
    .await;
    let end_only_row = grant_of(&g_end_only).await;
    assert_eq!(end_only_row["state"], "made", "{end_only_row}");
    assert_eq!(end_only_row["allow_state"], "revoked", "{end_only_row}");

    // 2d. Early-ended (`revoked` via config, no operator revoke) and shortened-then-`expired`
    //     3-day grants + cancelled-then-revoked 3-day grants survive `temp_allows` retention (1d)
    //     without resurrecting as `active` or re-entering `granted_allows`, reject `revoke` with
    //     409, and reject super-late duplicate `created` records.
    let rec_ret = id_of("early-end-retention.example");
    let g_ret = post_grant(&rec_ret, 3 * 24 * 3600).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let exp_ret = time.now() + jiff::SignedDuration::from_hours(72);
    time.advance(Duration::from_secs(10));
    let mut ret_end = allow_log(
        30,
        time.now(),
        "revoked",
        &g_ret,
        "early-end-retention.example",
        exp_ret,
    );
    ret_end["via"] = json!("config");
    s.post(vec![ret_end]).await;
    assert_eq!(grant_of(&g_ret).await["allow_state"], "ended");

    let rec_ret_exp = id_of("early-exp-retention.example");
    let g_ret_exp = post_grant(&rec_ret_exp, 3 * 24 * 3600).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let short_exp_ret = time.now() + jiff::SignedDuration::from_secs(60);
    time.advance(Duration::from_secs(60));
    let mut ret_exp_log = allow_log(
        31,
        time.now(),
        "expired",
        &g_ret_exp,
        "early-exp-retention.example",
        short_exp_ret,
    );
    ret_exp_log["via"] = json!("expiry");
    s.post(vec![ret_exp_log]).await;
    assert_eq!(grant_of(&g_ret_exp).await["allow_state"], "expired");

    drop(ws);
    time.step_wall(jiff::SignedDuration::from_hours(25));
    // Nothing goes for its age until the clock has been steady for an hour.
    c.state.clock.last_step();
    time.advance(std::time::Duration::from_secs(3600));
    common::logs::run_retention(c).await;
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM temp_allows").await,
        0,
        "all ended/acked temp_allows rows must expire past 1d retention"
    );

    // None of the ended/revoked 3-day grants resurrects as `active` or returns to `granted_allows`.
    assert_eq!(grant_of(&g_ret).await["state"], "made");
    assert_eq!(grant_of(&g_ret).await["allow_state"], "ended");
    assert_eq!(grant_of(&g_ret_exp).await["state"], "made");
    assert_eq!(grant_of(&g_ret_exp).await["allow_state"], "expired");
    assert_eq!(grant_of(&g_log).await["state"], "made");
    assert_eq!(grant_of(&g_log).await["allow_state"], "revoked");
    assert_eq!(grant_of(&g_hb).await["state"], "made");
    assert_eq!(grant_of(&g_hb).await["allow_state"], "revoked");
    assert_eq!(grant_of(&g_ack_first).await["state"], "made");
    assert_eq!(grant_of(&g_ack_first).await["allow_state"], "revoked");

    // Trigger a manifest re-render past `temp_allows` retention: none of the ended/revoked grants
    // re-enters `granted_allows` or `revoked_allows`.
    let before_manifest_id = c.state.edges.publisher.current(&edge).unwrap().id.clone();
    common::bundles::put_entity(
        c,
        "profiles",
        "p1",
        json!({
            "id": "p1", "name": "Home", "block": ["b1"],
            "ttl": {"min": 30, "max": 120},
            "temporary_allows": {"self_service": true, "ips": true, "max_duration": "2d"}
        }),
    )
    .await;
    until("manifest re-rendered past retention", || async {
        c.state.edges.publisher.current(&edge).unwrap().id != before_manifest_id
    })
    .await;
    let m_after = manifest().await;
    assert!(
        m_after["requests"]["granted_allows"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "ended/revoked grants must never re-enter granted_allows after retention: {m_after}"
    );
    assert!(
        m_after["requests"]["revoked_allows"]["allows"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "acked/ended grants must stay off revoked_allows after retention: {m_after}"
    );

    // Revoking `g_ret` or `g_ret_exp` after `temp_allows` retention still refuses with 409.
    for ended_id in [&g_ret, &g_ret_exp] {
        let (st, _) = common::unifi::send_ui(
            c,
            reqwest::Method::POST,
            &format!("/edges/{edge}/allows/{ended_id}/revoke"),
            Some(json!({})),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{ended_id}");
    }

    // Super-late duplicate `created` after retention must not revive `g_ret`, `g_ret_exp`, or
    // `g_log` in `active`.
    s.post(vec![
        allow_log(
            32,
            time.now(),
            "created",
            &g_ret,
            "early-end-retention.example",
            exp_ret,
        ),
        allow_log(
            33,
            time.now(),
            "created",
            &g_ret_exp,
            "early-exp-retention.example",
            short_exp_ret,
        ),
        allow_log(
            34,
            time.now(),
            "created",
            &g_log,
            "cancel-race-log.example",
            exp_log,
        ),
    ])
    .await;
    let (_, ta_post_ret) = get(c, &format!("/temp-allows?state=active&edge={edge}")).await;
    assert!(
        ta_post_ret["items"].as_array().unwrap().is_empty(),
        "super-late created after retention must never revive ended/revoked grants: {ta_post_ret}"
    );
}

/// Issue #1433: core refuses a waiting grant on a policy change (`self_service: false`) after the
/// gateway made it from an earlier object. Once the gateway reports so (an allow record or
/// `applied.grants: made`), `GET allow-grants` (the Query Inspector's view) agrees with
/// `GET temp-allows`: the grant is `made`, its refusal and `temporary_allow_refused` alert are
/// withdrawn, an operator's cancel stays pending, an end-only report ends it, and the gateway's
/// own config re-check then ends the allows. A grant the gateway itself refused stays refused,
/// nothing re-enters `granted_allows`, and duplicate reports and retention change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_refusal_of_a_grant_the_gateway_made_in_flight_reconciles_every_view() {
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    s.c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let c = &s.c;
    let edge = s.edge.id.clone();

    let r = common::bundles::ui(c, reqwest::Method::PUT, "/settings")
        .json(&json!({"retention": {"short_term": "1d"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    let set_p1 = |self_service: bool| async move {
        common::bundles::put_entity(
            c,
            "profiles",
            "p1",
            json!({
                "id": "p1", "name": "Home", "block": ["b1"],
                "ttl": {"min": 30, "max": 120},
                "temporary_allows": {"self_service": self_service, "ips": true, "max_duration": "3d"}
            }),
        )
        .await;
    };
    set_p1(true).await;
    common::unifi::assign(c, &s.edge, "p1", &[]).await;

    let names = [
        "flight-created.example",
        "flight-heartbeat.example",
        "flight-end-only.example",
        "flight-cancelled.example",
        "gateway-refused.example",
    ];
    let at = time.now() - jiff::SignedDuration::from_secs(1);
    let mut blocks = Vec::new();
    for (seq, name) in (1u64..).zip(names) {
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
    let grant_for = |record: String| {
        let edge_id = edge.clone();
        async move {
            let (st, v) = common::unifi::send_ui(
                c,
                reqwest::Method::POST,
                &format!("/edges/{edge_id}/allows"),
                Some(json!({"record": record, "duration_s": 3 * 24 * 3600})),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v["grant"]["id"].as_str().unwrap().to_string()
        }
    };
    // The Query Inspector reads a record's grants.
    let inspected = |gid: &str, name: &str| {
        let enc = id_of(name).replace(':', "%3A");
        let gid = gid.to_owned();
        async move {
            let (st, v) = get(c, &format!("/allow-grants?record={enc}")).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|g| g["id"] == gid.as_str())
                .cloned()
                .unwrap()
        }
    };
    let temp_allow = |gid: &str, state: &str| {
        let q = format!("/temp-allows?state={state}&edge={edge}");
        let gid = gid.to_owned();
        async move {
            let (st, v) = get(c, &q).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|a| a["allow_id"] == gid.as_str())
                .cloned()
        }
    };
    let refusal_alerts = || async {
        let (st, v) = get(c, "/alerts?kind=temporary_allow_refused").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["dedupe_key"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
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
    let listed = |m: &Value, list: &str, gid: &str| {
        let arr = if list == "granted_allows" {
            &m["requests"]["granted_allows"]
        } else {
            &m["requests"]["revoked_allows"]["allows"]
        };
        arr.as_array()
            .is_some_and(|a| a.iter().any(|g| g == gid || g["id"] == gid))
    };
    let allow_log = |seq: u64, action: &str, via: &str, id: &str, target: &str, expires: Timestamp| {
        json!({
            "t": "allow", "ts": ts(time.now()), "boot": "b1", "seq": seq,
            "action": action, "allow_id": id,
            "source_addr": "192.0.2.20", "device": common::unifi::CLIENT,
            "kind": "dns", "target": target, "profile": "p1",
            "expires_at": ts(expires), "via": via
        })
    };

    let [n_a, n_b, n_c, n_d, n_e] = names;
    let g_a = grant_for(id_of(n_a)).await;
    let g_b = grant_for(id_of(n_b)).await;
    let g_c = grant_for(id_of(n_c)).await;
    let g_d = grant_for(id_of(n_d)).await;
    let g_e = grant_for(id_of(n_e)).await;
    until("every grant listed in the manifest (M1)", || async {
        let m = manifest().await;
        [&g_a, &g_b, &g_c, &g_d, &g_e]
            .iter()
            .all(|g| listed(&m, "granted_allows", g))
    })
    .await;
    let expires = time.now() + jiff::SignedDuration::from_hours(72);

    // Negative: the gateway refuses `g_e` itself (`limit`).
    let (mut ws, _) = s.edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", time.now(), 3000, 0);
    hb["applied"] = json!({"grants": {g_e.clone(): "limit"}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("the gateway's refusal of g_e", || async {
        inspected(&g_e, n_e).await["state"] == "refused"
    })
    .await;

    // Core refuses the other four on a policy change and publishes M2 without them.
    set_p1(false).await;
    for (g, n) in [(&g_a, n_a), (&g_b, n_b), (&g_c, n_c), (&g_d, n_d)] {
        let row = inspected(g, n).await;
        assert_eq!(row["state"], "refused", "{row}");
        assert_eq!(row["refusal"], "bypass_off", "{row}");
        assert!(row["alert_id"].is_i64(), "{row}");
    }
    let key = |g: &str| format!("temporary_allow_refused:{edge}:{g}");
    let alerts = refusal_alerts().await;
    for g in [&g_a, &g_b, &g_c, &g_d, &g_e] {
        assert!(alerts.contains(&key(g)), "{g}: {alerts:?}");
    }
    // An operator cancels `g_d` after the refusal.
    let (st, v) = common::unifi::send_ui(
        c,
        reqwest::Method::POST,
        &format!("/edges/{edge}/allows/{g_d}/revoke"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");

    // The gateway's reports from M1 arrive late: `created` for `g_a` and `g_d`, only the config
    // re-check's end for `g_c`, and `applied.grants: made` for `g_b` (and, out of turn, `g_e`).
    s.post(vec![
        allow_log(20, "created", "core", &g_a, n_a, expires),
        allow_log(21, "created", "core", &g_d, n_d, expires),
        allow_log(22, "revoked", "config", &g_c, n_c, expires),
    ])
    .await;
    let mut hb = heartbeat("b1", time.now(), 6000, 0);
    hb["applied"] = json!({"grants": {g_b.clone(): "made", g_e.clone(): "made"}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("g_b reconciled from applied.grants", || async {
        inspected(&g_b, n_b).await["state"] == "made"
    })
    .await;

    for (g, n, allow_state) in [
        (&g_a, n_a, "active"),
        (&g_b, n_b, "active"),
        (&g_c, n_c, "ended"),
        (&g_d, n_d, "revoke_pending"),
    ] {
        let row = inspected(g, n).await;
        assert_eq!(row["state"], "made", "{row}");
        assert_eq!(row["allow_state"], allow_state, "{row}");
        assert!(row["refusal"].is_null(), "{row}");
        assert!(row["alert_id"].is_null(), "{row}");
    }
    let a_live = temp_allow(&g_a, "active")
        .await
        .expect("g_a is active on the gateway");
    assert_eq!(a_live["state"], "active", "{a_live}");
    let d_live = temp_allow(&g_d, "active")
        .await
        .expect("g_d is active until the revoke lands");
    assert_eq!(d_live["revoke_pending"], true, "{d_live}");
    assert!(temp_allow(&g_c, "active").await.is_none());
    assert!(temp_allow(&g_c, "recent").await.is_some());

    // The gateway's own refusal is final.
    let e_row = inspected(&g_e, n_e).await;
    assert_eq!(e_row["state"], "refused", "{e_row}");
    assert_eq!(e_row["refusal"], "limit", "{e_row}");
    assert!(e_row["alert_id"].is_i64(), "{e_row}");
    let alerts = refusal_alerts().await;
    assert_eq!(
        alerts,
        vec![key(&g_e)],
        "only the gateway's refusal keeps its alert"
    );

    // No new access: none re-enters `granted_allows`; the cancel stays on the revoke list.
    until("M3 carries g_d's revoke", || async {
        listed(&manifest().await, "revoked_allows", &g_d)
    })
    .await;
    let m = manifest().await;
    for g in [&g_a, &g_b, &g_c, &g_d, &g_e] {
        assert!(!listed(&m, "granted_allows", g), "{g}: {m}");
    }
    for g in [&g_a, &g_b, &g_c] {
        assert!(!listed(&m, "revoked_allows", g), "{g}: {m}");
    }

    // The gateway activates M2: its re-check ends `g_a` and `g_b`, and core's revoke ends `g_d`.
    time.advance(Duration::from_secs(5));
    s.post(vec![
        allow_log(23, "revoked", "config", &g_a, n_a, expires),
        allow_log(24, "revoked", "config", &g_b, n_b, expires),
        allow_log(25, "revoked", "core", &g_d, n_d, expires),
        // Duplicates and a late `created` change nothing.
        allow_log(26, "created", "core", &g_a, n_a, expires),
        allow_log(27, "revoked", "config", &g_c, n_c, expires),
    ])
    .await;
    for (g, n, allow_state) in [
        (&g_a, n_a, "ended"),
        (&g_b, n_b, "ended"),
        (&g_c, n_c, "ended"),
        (&g_d, n_d, "revoked"),
    ] {
        let row = inspected(g, n).await;
        assert_eq!(row["state"], "made", "{row}");
        assert_eq!(row["allow_state"], allow_state, "{row}");
        assert!(temp_allow(g, "active").await.is_none(), "{g}");
    }
    let mut hb = heartbeat("b1", time.now(), 9000, 0);
    hb["applied"] = json!({"grants": {g_a.clone(): "made", g_e.clone(): "made"}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("the duplicate heartbeat applied", || async {
        let applied: String = s
            .scalar_core(&format!(
                "SELECT coalesce(applied_json, '') FROM edge_status WHERE edge_id = '{edge}'"
            ))
            .await;
        applied.contains(&format!("\"{g_a}\":\"made\""))
    })
    .await;

    // Past `temp_allows` retention, the grants keep their ends, never come back active, and no
    // refusal alert returns for them.
    drop(ws);
    time.step_wall(jiff::SignedDuration::from_hours(25));
    // Nothing goes for its age until the clock has been steady for an hour.
    c.state.clock.last_step();
    time.advance(std::time::Duration::from_secs(3600));
    common::logs::run_retention(c).await;
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM temp_allows").await,
        0,
        "every ended temp_allows row goes with 1d retention"
    );
    // A late `created` for an ended grant, and an end record for the grant the gateway refused.
    s.post(vec![
        allow_log(28, "created", "core", &g_b, n_b, expires),
        allow_log(29, "revoked", "config", &g_e, n_e, expires),
    ])
    .await;
    for (g, n, allow_state) in [
        (&g_a, n_a, "ended"),
        (&g_b, n_b, "ended"),
        (&g_c, n_c, "ended"),
        (&g_d, n_d, "revoked"),
    ] {
        let row = inspected(g, n).await;
        assert_eq!(row["state"], "made", "{row}");
        assert_eq!(row["allow_state"], allow_state, "{row}");
        assert!(row["alert_id"].is_null(), "{row}");
        assert!(temp_allow(g, "active").await.is_none(), "{g}");
    }
    let e_row = inspected(&g_e, n_e).await;
    assert_eq!(e_row["state"], "refused", "{e_row}");
    assert_eq!(e_row["refusal"], "limit", "{e_row}");
    assert!(e_row["alert_id"].is_i64(), "{e_row}");
    assert_eq!(refusal_alerts().await, vec![key(&g_e)]);
}
