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

async fn put_controller(c: &Core, edge: &str, key: &str, body: Value) -> String {
    let secret = Some(json!({"value": key}));
    let (st, v) = send_ui(c, Method::PUT, "/secrets/unifi_test_key", secret).await;
    assert!(st.is_success(), "{st} {v}");
    let path = format!("/unifi/controllers/{edge}");
    let (st, v) = send_ui(c, Method::PUT, &path, Some(body)).await;
    assert!(st.is_success(), "{st} {v}");
    v["generation"].as_str().unwrap().to_owned()
}

/// Connects the real edge `running`, whose id is `edge` and which runs on the simulated LAN, to a
/// controller that lists it, and gives its clients `profile`; returns once the edge holds that
/// assignment. The controller serves until dropped.
pub async fn assign_simulated(
    c: &Core,
    running: &picket_edge::edge::Edge,
    edge: &str,
    profile: &str,
) -> picket_unifi::testkit::Server {
    let server = picket_edge::testkit::controller(&picket_edge::testkit::SUBNETS).await;
    let conn = picket_edge::testkit::connection(&server);
    let body =
        json!({"url": conn["url"], "pin_sha256": conn["pin_sha256"], "api_key_secret": "unifi_test_key"});
    let generation = put_controller(c, edge, conn["api_key"].as_str().unwrap(), body).await;
    let read = || async {
        let (_, v) = get(c, "/unifi/status").await;
        let status = v["edges"].as_array()?.iter().find(|e| e["edge"] == edge)?;
        status["site"]["read_id"].as_str().map(str::to_owned)
    };
    assert!(
        super::edge::eventually(|| async { read().await.is_some() }).await,
        "the edge reads its controller: {}",
        get(c, "/unifi/status").await.1
    );
    let binding =
        json!({"edge": edge, "generation": generation, "object": conn["network"], "profile": profile});
    let change = json!({"upsert":[binding]});
    let (st, preview) = send_ui(c, Method::POST, "/unifi/preview", Some(change.clone())).await;
    assert_eq!(st, StatusCode::OK, "{preview}");
    let path = format!(
        "/unifi/bindings?token={}",
        preview["edges"][0]["token"].as_str().unwrap()
    );
    let (st, v) = send_ui(c, Method::POST, &path, Some(change)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // The assignment of the first read has no profile yet: the edge refuses DNS under that one.
    let gives = || {
        let held = running.assignment.held()?;
        held.assignment.networks.first()?.profile.clone()
    };
    assert!(
        super::edge::eventually(|| async { gives().as_deref() == Some(profile) }).await,
        "the edge holds the assignment that gives {profile}"
    );
    server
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

/// Binds `body`'s object on `edge`, through its preview.
pub async fn bind(c: &Core, edge: &FakeEdge, mut body: Value) -> Value {
    body["edge"] = json!(edge.id);
    body["generation"] = json!(generation(c, edge).await);
    let (st, preview) = send_ui(c, Method::POST, "/unifi/preview", Some(json!({"upsert":[body]}))).await;
    assert_eq!(st, StatusCode::OK, "{preview}");
    let token = preview["edges"][0]["token"].as_str().unwrap();
    let (st, v) = send_ui(
        c,
        Method::POST,
        &format!("/unifi/bindings?token={token}"),
        Some(json!({"upsert":[body]})),
    )
    .await;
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
    let net = |id: &str, purpose: &str, subnet: &str| json!({"id": id, "name": id, "purpose": purpose, "subnets": [subnet], "enabled": true});
    let at = picket_api::time::format_micros(&c.state.clock.now());
    let read = json!({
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
    });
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
