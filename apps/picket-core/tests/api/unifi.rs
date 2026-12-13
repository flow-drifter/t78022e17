//! The UniFi integration on core (#729): the controller and its designated edge, complete
//! snapshots and their leases, bindings, previews, and controller writes, through the UI API and
//! the edge API as a fake designated edge sends reads.

use crate::common;

use std::time::Duration;

use common::bundles::{get, put_entity, ui};
use common::edge::{FakeEdge, gzip, heartbeat, hello, send};
use jiff::Timestamp;
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const MAC1: &str = "aa:00:00:00:00:01";
const MAC2: &str = "aa:00:00:00:00:02";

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

async fn send_ui(c: &common::Core, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut r = ui(c, method, path);
    if let Some(b) = body {
        r = r.json(&b);
    }
    let r = r.send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

/// Puts `edge` on UniFi site `site`.
async fn integrate(c: &common::Core, edge: &FakeEdge, site: &str) {
    let mut def = c.state.config.model().await.unwrap().edges[&edge.id].clone();
    def.settings.unifi.site = Some(site.into());
    c.state
        .config
        .apply(
            EntityKind::Edge,
            Op::Update(edge.id.clone(), serde_json::to_value(&def).unwrap()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
}

/// A read of site `s1` with `read_id`, completed `at`, client 1's alias `alias`.
fn read(read_id: &str, at: Timestamp, complete: bool, writes: bool, alias: &str) -> Value {
    let t = picket_api::time::format_micros(&at);
    json!({
        "read_id": read_id, "started_at": t, "observed_at": t, "complete": complete,
        "capabilities": {"groups": true, "tags": true, "adoption": true, "role": if writes {"admin"} else {"readonly"},
                         "writes": writes},
        "error": if complete { Value::Null } else { json!({"code": "truncated", "detail": "clients over the bound"}) },
        "sites": [{
            "id": "s1", "name": "default", "desc": "Home",
            "networks": [
                {"id": "lan", "name": "LAN", "purpose": "corporate", "subnets": ["192.168.1.1/24"], "enabled": true},
                {"id": "iot", "name": "IoT", "purpose": "corporate", "subnets": ["192.168.20.1/24"], "enabled": true}
            ],
            "clients": [
                {"mac": MAC1, "name": alias, "network_id": "lan", "groups": ["g-kids"], "active": true},
                {"mac": MAC2, "network_id": "lan", "active": true}
            ],
            "devices": [{"mac": "dd:00:00:00:00:01", "name": "Gateway", "type": "udm", "adoption": "adopted",
                         "is_gateway": true, "connected": true}],
            "groups": [{"id": "g-kids", "name": "Kids", "members": [MAC1]}],
            "tags": [{"id": "t-infra", "name": "Infra", "members": ["dd:00:00:00:00:01"]}]
        }]
    })
}

async fn post_read(edge: &FakeEdge, body: &Value) -> (StatusCode, Value) {
    let r = edge
        .http
        .post(edge.url(picket_api::edge_api::paths::UNIFI_INVENTORY))
        .header("Content-Encoding", "gzip")
        .header("Content-Type", "application/json")
        .body(gzip(body.to_string().as_bytes()))
        .send()
        .await
        .unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

/// A core with profiles `home` and `kids`, the API key secret, edges `e1` (designated) and `e2`
/// on site `s1`, and the controller set.
async fn setup(controller: Value) -> (common::Core, FakeEdge, FakeEdge) {
    let c = common::views::core().await;
    for p in ["home", "kids"] {
        put_entity(&c, "profiles", p, json!({"id": p, "name": p})).await;
    }
    let (st, _) = send_ui(
        &c,
        Method::PUT,
        "/secrets/unifi_key",
        Some(json!({"value": "k-123"})),
    )
    .await;
    assert!(st.is_success(), "{st}");
    let e1 = FakeEdge::registered(&c, "e1").await;
    let e2 = FakeEdge::registered(&c, "e2").await;
    integrate(&c, &e1, "s1").await;
    integrate(&c, &e2, "s1").await;
    let mut body = json!({"edge": e1.id, "url": "https://192.168.1.1", "api_key_secret": "unifi_key"});
    body.as_object_mut()
        .unwrap()
        .extend(controller.as_object().unwrap().clone());
    let (st, v) = send_ui(&c, Method::PUT, "/unifi/controller", Some(body)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    (c, e1, e2)
}

/// The lease in `edge`'s manifest, once it names one other than `not`.
async fn lease(edge: &FakeEdge, not: Option<&str>) -> Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let (_, _, m) = edge.manifest(None).await;
        let id = m["assignment"]["id"].as_str();
        if id.is_some() && id != not {
            return m["assignment"].clone();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no new lease in the manifest: {m}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn assignment(edge: &FakeEdge, id: &str) -> Value {
    let r = edge
        .get(&format!("/objects/assignments/{}/{id}.json", edge.fp_path))
        .await;
    assert_eq!(r.status(), 200);
    let bytes = r.bytes().await.unwrap();
    assert_eq!(picket_api::ids::object_id(&bytes), id, "its id is its BLAKE3");
    serde_json::from_slice(&bytes).unwrap()
}

async fn bind(c: &common::Core, body: Value) -> Value {
    let (st, v) = send_ui(c, Method::POST, "/unifi/bindings", Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    v
}

/// Acceptance (#729): only the designated edge reads and gets the controller; a complete read
/// leases each integrated edge its own assignment; changing one edge's bindings changes only that
/// edge's; failed, repeated and older reads never replace the snapshot or renew a lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn complete_reads_lease_each_edge_its_own_assignment() {
    let (c, e1, e2) = setup(json!({})).await;
    // Only the designated edge's config carries the controller, its key by reference.
    until("the controller in e1's config", || async {
        let (_, _, cfg) = e1.config(None).await;
        cfg["unifi"]["controller"]["api_key"] == "${secret:unifi_key}"
    })
    .await;
    let (_, _, cfg1) = e1.config(None).await;
    assert!(!cfg1.to_string().contains("k-123"), "no secret value in a config");
    assert_eq!(cfg1["unifi"]["controller"]["sites"], json!(["s1"]));
    let wanted = c
        .state
        .edges
        .publisher
        .current(&e1.id)
        .unwrap()
        .wanted_secrets
        .clone();
    assert!(
        wanted.contains_key("unifi_key"),
        "the key goes in e1's envelope: {wanted:?}"
    );
    let wanted = c
        .state
        .edges
        .publisher
        .current(&e2.id)
        .unwrap()
        .wanted_secrets
        .clone();
    assert!(wanted.is_empty(), "and only e1's: {wanted:?}");
    let (_, _, cfg2) = e2.config(None).await;
    assert!(cfg2["unifi"]["controller"].is_null(), "{cfg2}");
    // No read yet: no lease.
    assert!(e1.manifest(None).await.2["assignment"].is_null());

    let now = Timestamp::now();
    let (st, v) = post_read(&e2, &read("r1", now, true, false, "Emma")).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::FORBIDDEN, &json!("not_designated"))
    );
    let (st, v) = post_read(&e1, &read("r1", now, true, false, "Emma")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["stored"], json!(["s1"]));

    // Bindings: by id, on each edge.
    let (_, nets) = get(&c, &format!("/unifi/networks?edge={}", e1.id)).await;
    assert_eq!(nets.as_array().unwrap().len(), 2, "{nets}");
    bind(
        &c,
        json!({"edge": e1.id, "kind": "network", "object": "lan", "profile": "home"}),
    )
    .await;
    let group = bind(
        &c,
        json!({"edge": e1.id, "kind": "client_group", "object": "g-kids", "profile": "kids", "ctag": "school"}),
    )
    .await;
    assert_eq!(group["state"], "active", "{group}");
    assert_eq!(group["name_at_bind"], "Kids");
    bind(
        &c,
        json!({"edge": e2.id, "kind": "network", "object": "lan", "profile": "home"}),
    )
    .await;
    let (st, v) = send_ui(
        &c,
        Method::POST,
        "/unifi/bindings",
        Some(json!({"edge": e1.id, "kind": "client_group", "object": "g-missing", "profile": "kids"})),
    )
    .await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("object_missing"))
    );

    let l1 = lease(&e1, None).await;
    let l2 = lease(&e2, None).await;
    let max_age = 86_400;
    assert_eq!(
        l1["expires_at"].as_i64().unwrap() - l1["observed_at"].as_i64().unwrap(),
        max_age
    );
    assert!(l1["observed_at"].as_i64().unwrap() <= Timestamp::now().as_second());
    let a1 = assignment(&e1, l1["id"].as_str().unwrap()).await;
    assert_eq!(a1["networks"][0]["profile"], "home", "{a1}");
    assert_eq!(
        a1["clients"],
        json!([{"mac": MAC1, "profiles": ["kids"], "ctags": ["school"]}])
    );
    let a2 = assignment(&e2, l2["id"].as_str().unwrap()).await;
    assert_eq!(a2["clients"], json!([]), "e2 maps no group: {a2}");
    // Another edge's assignment is its own.
    let r = e2
        .get(&format!(
            "/objects/assignments/{}/{}.json",
            e1.fp_path,
            l1["id"].as_str().unwrap()
        ))
        .await;
    assert_eq!(r.status(), 403);

    // What each client gets, and why.
    let (_, clients) = get(&c, &format!("/unifi/clients?edge={}", e1.id)).await;
    let eff = |mac: &str| {
        clients
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["mac"] == mac)
            .unwrap()["effective"][0]
            .clone()
    };
    assert_eq!(
        eff(MAC1)["ordinary"],
        json!({"profile": "kids", "selected": "group_profile", "refusal": null})
    );
    assert_eq!(eff(MAC1)["ctags"], json!(["school"]));
    assert_eq!(eff(MAC2)["ordinary"]["selected"], "network_profile");
    let (_, devices) = get(&c, "/unifi/devices").await;
    assert_eq!(
        devices[0]["effective"][0]["ordinary"]["refusal"], "device_untagged",
        "{devices}"
    );

    // A preview changes nothing, and names what would change.
    let (st, p) = send_ui(
        &c,
        Method::POST,
        "/unifi/preview",
        Some(json!({"delete": [group["id"]]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p}");
    assert_eq!(p["edges"].as_array().unwrap().len(), 1);
    assert_eq!(p["edges"][0]["changes"][0]["id"], MAC1, "{p}");
    assert_eq!(
        p["edges"][0]["changes"][0]["after"]["ordinary"]["profile"],
        "home"
    );
    let (_, usage) = get(&c, "/unifi/profile-usage?profile=home").await;
    assert_eq!(usage[0]["edges"].as_array().unwrap().len(), 2, "{usage}");

    // A profile a binding maps to isn't deleted; nor is the API key's secret.
    let (st, _) = send_ui(&c, Method::DELETE, "/profiles/kids", None).await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = send_ui(&c, Method::DELETE, "/secrets/unifi_key", None).await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Changing e1's membership mapping changes only e1's assignment.
    let (st, _) = send_ui(
        &c,
        Method::DELETE,
        &format!("/unifi/bindings/{}", group["id"].as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let l1b = lease(&e1, l1["id"].as_str()).await;
    assert_ne!(l1b["id"], l1["id"]);
    assert_eq!(e2.manifest(None).await.2["assignment"]["id"], l2["id"]);

    // An incomplete read keeps the snapshot and raises an alert; the next complete read
    // resolves it. A read core has, or one older than the snapshot, renews nothing.
    let (st, v) = post_read(&e1, &read("r2", Timestamp::now(), false, false, "Changed")).await;
    assert_eq!((st, v["stored"].clone()), (StatusCode::OK, json!([])), "{v}");
    let (_, status) = get(&c, "/unifi/status").await;
    assert_eq!(status["last_read"]["complete"], false, "{status}");
    assert_eq!(status["last_complete_read"]["read_id"], "r1");
    assert_eq!(status["sites"][0]["read_id"], "r1");
    let (_, alerts) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
    assert_eq!(alerts["items"].as_array().map(Vec::len), Some(1), "{alerts}");
    let (_, v) = post_read(&e1, &read("r1", Timestamp::now(), true, false, "Emma")).await;
    assert_eq!(v["stored"], json!([]), "a read core has is stored once");
    let older = now - jiff::SignedDuration::from_secs(60);
    let (_, v) = post_read(&e1, &read("r0", older, true, false, "Emma")).await;
    assert_eq!(
        v["stored"],
        json!([]),
        "an older read never replaces the snapshot"
    );
    // A clock ahead is dated when core received the read.
    let ahead = Timestamp::now() + jiff::SignedDuration::from_hours(48);
    let (_, v) = post_read(&e1, &read("r3", ahead, true, false, "Emma")).await;
    assert_eq!(v["stored"], json!(["s1"]));
    let (_, status) = get(&c, "/unifi/status").await;
    let observed: Timestamp = status["sites"][0]["observed_at"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(observed <= Timestamp::now(), "{status}");
    let e1_status = status["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["edge"] == e1.id.as_str())
        .unwrap()
        .clone();
    assert_eq!(e1_status["designated"], true);
    assert_eq!(
        e1_status["state"], "pending",
        "the fake edge reports applying nothing: {status}"
    );
    let (_, alerts) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
    assert_eq!(alerts["items"], json!([]), "{alerts}");
}

/// A snapshot past the maximum age leaves its edges' leases expired, says so, and alerts; a
/// complete read clears it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_snapshot_expires() {
    let (c, e1, _e2) = setup(json!({"refresh_s": 60, "max_age_s": 900})).await;
    let old = Timestamp::now() - jiff::SignedDuration::from_secs(1000);
    let (st, v) = post_read(&e1, &read("r1", old, true, false, "Emma")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let l = lease(&e1, None).await;
    assert!(
        l["expires_at"].as_i64().unwrap() < Timestamp::now().as_second(),
        "{l}"
    );
    let (_, status) = get(&c, "/unifi/status").await;
    assert_eq!(status["sites"][0]["freshness"], "expired", "{status}");
    assert!(
        status["edges"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["state"] == "expired"),
        "{status}"
    );
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let (_, alerts) = get(&c, "/alerts?kind=unifi_snapshot_expired&state=open").await;
    assert_eq!(
        alerts["items"][0]["dedupe_key"], "unifi_snapshot_expired:s1",
        "{alerts}"
    );

    post_read(&e1, &read("r2", Timestamp::now(), true, false, "Emma")).await;
    let (_, status) = get(&c, "/unifi/status").await;
    assert_eq!(status["sites"][0]["freshness"], "fresh", "{status}");
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let (_, alerts) = get(&c, "/alerts?kind=unifi_snapshot_expired&state=open").await;
    assert_eq!(alerts["items"], json!([]), "{alerts}");
}

/// Writes need writes turned on and a key that may write; they go to the designated edge alone,
/// leave its manifest once it reports them, and are verified by a read that shows them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_are_accepted_by_the_controller_then_verified_by_a_read() {
    let (c, e1, e2) = setup(json!({})).await;
    post_read(&e1, &read("r1", Timestamp::now(), true, true, "Emma")).await;
    let rename = json!({"site": "s1", "op": {"rename_client": {"mac": MAC2, "name": "Printer"}}});
    let (st, v) = send_ui(&c, Method::POST, "/unifi/writes", Some(rename.clone())).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("writes_disabled"))
    );
    let (st, v) = send_ui(
        &c,
        Method::PUT,
        "/unifi/controller",
        Some(json!({"edge": e1.id, "url": "https://192.168.1.1", "api_key_secret": "unifi_key", "writes": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    post_read(&e1, &read("r2", Timestamp::now(), true, false, "Emma")).await;
    let (st, v) = send_ui(&c, Method::POST, "/unifi/writes", Some(rename.clone())).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("read_only")),
        "{v}"
    );
    post_read(&e1, &read("r3", Timestamp::now(), true, true, "Emma")).await;
    let (st, v) = send_ui(
        &c,
        Method::POST,
        "/unifi/writes",
        Some(json!({"site": "s1", "op": {"create_group": {"kind": "client_group", "name": "Picket:Profile:nope"}}})),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (st, w) = send_ui(&c, Method::POST, "/unifi/writes", Some(rename)).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{w}");
    assert_eq!(w["state"], "requested");
    let id = w["id"].as_str().unwrap().to_owned();
    until("the write in e1's manifest", || async {
        e1.manifest(None).await.2["requests"]["controller_writes"][0]["id"] == id.as_str()
    })
    .await;
    assert!(e2.manifest(None).await.2["requests"]["controller_writes"].is_null());

    // The edge reports the controller accepted it: it leaves the manifest.
    let (mut ws, _) = e1.session(hello("b1")).await;
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["applied"] =
        json!({"controller_writes": {id.clone(): {"state": "accepted", "at": Timestamp::now().as_second()}}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("the write accepted", || async {
        let (_, l) = get(&c, "/unifi/writes").await;
        l[0]["state"] == "accepted"
    })
    .await;
    until("the write gone from the manifest", || async {
        e1.manifest(None).await.2["requests"]["controller_writes"].is_null()
    })
    .await;

    // The next complete read shows the rename: verified.
    let mut r = read("r4", Timestamp::now(), true, true, "Emma");
    r["sites"][0]["clients"][1]["name"] = json!("Printer");
    post_read(&e1, &r).await;
    let (_, l) = get(&c, "/unifi/writes").await;
    assert_eq!(l[0]["state"], "verified", "{l}");
    assert_eq!(l[0]["verified_read"], "r4");
    assert_eq!(l[0]["activation"].as_array().unwrap().len(), 2, "{l}");
}
