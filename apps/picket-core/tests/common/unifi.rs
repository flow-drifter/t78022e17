//! An edge's UniFi controller as core sees it: its settings, the reads a fake edge posts, and the
//! bindings that give its networks their profiles.

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::Core;
use super::bundles::{get, ui};
use super::edge::{FakeEdge, gzip};

pub async fn send_ui(c: &Core, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut r = ui(c, method, path);
    if let Some(b) = body {
        r = r.json(&b);
    }
    let r = r.send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

/// Gives `edge` its own UniFi controller; returns its generation.
pub async fn connect(c: &Core, edge: &str) -> String {
    let body = json!({"url": "https://192.0.2.1", "api_key_secret": "unifi_test_key"});
    put_controller(c, edge, "k-test", body).await
}

pub async fn put_controller(c: &Core, edge: &str, key: &str, body: Value) -> String {
    let secret = Some(json!({"value": key}));
    let (st, v) = send_ui(c, Method::PUT, "/secrets/unifi_test_key", secret).await;
    assert!(st.is_success(), "{st} {v}");
    let path = format!("/unifi/controllers/{edge}");
    let (st, v) = send_ui(c, Method::PUT, &path, Some(body)).await;
    assert!(st.is_success(), "{st} {v}");
    v["generation"].as_str().unwrap().to_owned()
}

/// The address `edge`'s controller has now.
pub async fn address(c: &Core, edge: &FakeEdge) -> String {
    let (_, v) = get(c, &format!("/unifi/controllers/{}", edge.id)).await;
    v["url"].as_str().unwrap_or_default().to_owned()
}

/// `edge`'s controller generation now.
pub async fn generation(c: &Core, edge: &FakeEdge) -> String {
    let (_, v) = get(c, &format!("/unifi/controllers/{}", edge.id)).await;
    v["generation"].as_str().unwrap_or_default().to_owned()
}

/// Posts `body` as `edge`'s read, under its controller's generation and address now unless it names
/// others.
pub async fn post_read(c: &Core, edge: &FakeEdge, body: &Value) -> (StatusCode, Value) {
    let mut body = body.clone();
    if body.get("generation").is_none() {
        body["generation"] = json!(generation(c, edge).await);
    }
    if body.get("url").is_none() {
        body["url"] = json!(address(c, edge).await);
    }
    post_read_as(edge, &body).await
}

pub async fn post_read_as(edge: &FakeEdge, body: &Value) -> (StatusCode, Value) {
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

/// `body`, a set of binding changes, with the `base` a page that shows the network's bindings now sends.
pub async fn with_base(c: &Core, mut body: Value) -> Value {
    let (_, stored) = get(c, "/unifi/bindings").await;
    let stored = stored.as_array().unwrap();
    let first = body["upsert"][0].clone();
    let of = if first.is_null() {
        stored.iter().find(|b| b["id"] == body["delete"][0]).cloned()
    } else {
        Some(first)
    };
    let base: serde_json::Map<String, Value> = stored
        .iter()
        .filter(|b| {
            of.as_ref()
                .is_some_and(|of| b["edge"] == of["edge"] && b["object"] == of["object"])
        })
        .map(|b| (b["id"].as_str().unwrap().to_owned(), b["profile"].clone()))
        .collect();
    body["base"] = json!(base);
    body
}

/// Saves binding changes made from what is stored now.
pub async fn save_bindings(c: &Core, body: Value) -> (StatusCode, Value) {
    let body = with_base(c, body).await;
    send_ui(c, Method::POST, "/unifi/bindings", Some(body)).await
}

/// Binds `body`'s object on `edge`.
pub async fn bind(c: &Core, edge: &FakeEdge, mut body: Value) -> Value {
    body["edge"] = json!(edge.id);
    body["generation"] = json!(generation(c, edge).await);
    let (st, v) = save_bindings(c, json!({"upsert":[body]})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    v[0].clone()
}

/// Connects each edge to its own controller, whose complete read lists the clients given as
/// (ID, MAC), without a profile: logged records of those MACs then have an ID.
pub async fn list_clients(c: &Core, edges: &[(&FakeEdge, &[(&str, &str)])]) {
    // All first: setting the key again starts every controller that uses it anew.
    for (edge, _) in edges {
        connect(c, &edge.id).await;
    }
    let at = picket_api::time::format_micros(&c.state.clock.now());
    for (edge, clients) in edges {
        let clients: Vec<Value> = clients
            .iter()
            .map(|(id, mac)| json!({"id": id, "mac": mac, "name": format!("name of {id}")}))
            .collect();
        let read = json!({
            "read_id": format!("listed-{}", edge.id), "started_at": at, "observed_at": at, "clock_synced": true, "complete": true,
            "capabilities": {"groups": true, "tags": true, "adoption": true},
            "site": {"id": "s1", "name": "default", "desc": "Home", "networks": [], "clients": clients,
                     "devices": [], "groups": [], "tags": []}
        });
        let (st, v) = post_read(c, edge, &read).await;
        assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    }
}

/// The MAC of the client [`assign`] lists at 192.0.2.20.
pub const CLIENT: &str = "02:00:00:00:00:20";
/// Another at 192.0.2.21, in the profile's own group.
pub const CHILD: &str = "02:00:00:00:00:21";

/// Connects `edge` and gives its clients `profile`: the networks `lan` (192.0.2.0/24, with
/// [`CLIENT`] and [`CHILD`]), `iot` (198.51.100.0/24), the routed `vpn` (203.0.113.0/24), and
/// `guest` (10.9.0.0/24), which has none. `lan`'s clients may also name the `additional` ones.
pub async fn assign(c: &Core, edge: &FakeEdge, profile: &str, additional: &[&str]) {
    connect(c, &edge.id).await;
    let read = assigned_read(c, profile);
    let (st, v) = post_read(c, edge, &read).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    let network = |object: &str, profile: &str, additional: bool| json!({"object": object, "profile": profile, "additional": additional});
    for object in ["lan", "iot", "vpn"] {
        bind(c, edge, network(object, profile, false)).await;
    }
    for p in additional {
        bind(c, edge, network("lan", p, true)).await;
    }
}

/// The read that [`assign`] posts.
pub fn assigned_read(c: &Core, profile: &str) -> Value {
    let net = |id: &str, purpose: &str, subnet: &str| json!({"id": id, "name": id, "purpose": purpose, "subnets": [subnet], "enabled": true});
    let at = picket_api::time::format_micros(&c.state.clock.now());
    json!({
        "read_id": "assigned", "started_at": at, "observed_at": at, "clock_synced": true, "complete": true,
        "capabilities": {"groups": true, "tags": true, "adoption": true},
        "site": {
            "id": "s1", "name": "default", "desc": "Home",
            "networks": [
                net("lan", "corporate", "192.0.2.1/24"),
                net("iot", "corporate", "198.51.100.1/24"),
                net("vpn", "site-vpn", "203.0.113.1/24"),
                net("guest", "corporate", "10.9.0.1/24")
            ],
            "clients": [
                {"mac": CLIENT, "network_id": "lan", "ips": ["192.0.2.20"], "active": true},
                {"mac": CHILD, "network_id": "lan", "ips": ["192.0.2.21"], "groups": ["g-child"], "active": true}
            ],
            "devices": [],
            "groups": [{"id": "g-child", "name": format!("Picket:Default:{profile}"), "members": [CHILD]}],
            "tags": []
        }
    })
}
