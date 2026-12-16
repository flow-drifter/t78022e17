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
