//! Networks (decision record 0220, "Networks"): named sets of address ranges and MAC addresses
//! that profiles, edges and settings refer to.
//!
//! - CRUD at `/networks`, with the built-in networks listed read-only beside the admin's.
//! - A network still named can't be deleted; "Used by" names who names it.
//! - An edge's config gets a profile's admitted sources and its firewall lists expanded: the
//!   networks' entries and the client entries' names, as the edge always read them.
//! - The web port's allow lists follow the networks they name, an edit included.
//! - An expansion past what its consumer takes is refused against the consumer.

use crate::common;

use common::bundles::{get, put_entity, ui};
use common::edge::FakeEdge;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn core() -> common::Core {
    common::start_core(Some(json!({"web": {"tls": "off"}}))).await
}

async fn send(c: &common::Core, m: Method, path: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, m, path).json(&body).send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

async fn delete(c: &common::Core, path: &str) -> (StatusCode, Value) {
    let r = ui(c, Method::DELETE, path).send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

/// The codes of a refusal's issues.
fn codes(v: &Value) -> Vec<String> {
    v["error"]["issues"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i["code"].as_str().map(str::to_string))
        .collect()
}

fn net(id: &str, entries: &[String]) -> Value {
    json!({"id": id, "name": id, "entries": entries})
}

/// `n` host routes from `10.<a>.0.0` on, one per address.
fn hosts(a: u32, n: usize) -> Vec<String> {
    (0..n)
        .map(|i| format!("10.{a}.{}.{}/32", i / 256, i % 256))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn networks_are_listed_created_edited_and_deleted() {
    let c = core().await;
    let (st, page) = get(&c, "/networks").await;
    assert_eq!(st, StatusCode::OK, "{page}");
    let items = page["items"].as_array().unwrap();
    for (id, entry) in [
        ("everyone", "::/0"),
        ("private", "192.168.0.0/16"),
        ("this-machine", "127.0.0.0/8"),
    ] {
        let n = items
            .iter()
            .find(|n| n["id"] == id)
            .unwrap_or_else(|| panic!("{id} in {page}"));
        assert_eq!(n["system"], true, "{n}");
        assert!(n["entries"].as_array().unwrap().iter().any(|e| e == entry), "{n}");
    }
    let (_, private) = get(&c, "/networks/private").await;
    for e in [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    ] {
        assert!(
            private["entries"].as_array().unwrap().iter().any(|x| x == e),
            "{e}: {private}"
        );
    }

    let (st, out) = send(
        &c,
        Method::POST,
        "/networks",
        json!({"id": "home", "name": "Home LAN", "entries": ["192.168.1.0/24", " fd00:1::/64", "AA-BB-CC-DD-EE-01"]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let (_, home) = get(&c, "/networks/home").await;
    assert_eq!(
        home["entries"],
        json!(["192.168.1.0/24", "fd00:1::/64", "aa:bb:cc:dd:ee:01"]),
        "MACs in canonical form: {home}"
    );
    assert_eq!(home["system"], false);
    let (st, out) = send(
        &c,
        Method::PUT,
        "/networks/home",
        json!({"id": "home", "name": "Home", "entries": ["192.168.1.0/24"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(get(&c, "/networks/home").await.1["name"], "Home");

    // What a network must be.
    for (body, code) in [
        (json!({"id": "x", "name": "X", "entries": []}), "no_entries"),
        (
            json!({"id": "x", "name": "X", "entries": ["emma-tablet"]}),
            "bad_entry",
        ),
        (
            json!({"id": "x", "name": "X", "entries": ["10.0.0.1", "10.0.0.1/32"]}),
            "duplicate_entry",
        ),
        (net("x", &hosts(1, 257)), "too_many"),
        (
            json!({"id": "Bad Id", "name": "X", "entries": ["10.0.0.1"]}),
            "bad_id",
        ),
    ] {
        let (st, out) = send(&c, Method::POST, "/networks", body).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{code}: {out}");
        assert!(codes(&out).contains(&code.to_string()), "{code}: {out}");
    }
    let (st, out) = send(
        &c,
        Method::POST,
        "/networks",
        json!({"id": "x", "name": "X", "entries": ["10.0.0.1"], "extra": 1}),
    )
    .await;
    assert!(st.is_client_error(), "unknown fields are refused: {out}");

    // The built-in networks are read-only and their ids are taken.
    let (st, out) = send(
        &c,
        Method::POST,
        "/networks",
        json!({"id": "everyone", "name": "Mine", "entries": ["10.0.0.0/8"]}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{out}");
    let (st, out) = send(
        &c,
        Method::PUT,
        "/networks/everyone",
        json!({"id": "everyone", "name": "Mine", "entries": ["10.0.0.0/8"]}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{out}");
    let (st, out) = delete(&c, "/networks/private").await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{out}");
    assert_eq!(
        get(&c, "/networks/everyone").await.1["entries"],
        json!(["0.0.0.0/0", "::/0"])
    );

    // A network still named can't be deleted.
    let (st, out) = send(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "kids", "name": "Kids", "admitted_sources": [{"network": "home"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let (st, out) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"lists": {"allow_networks": [{"network": "home"}, {"network": "this-machine"}]}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    let (_, refs) = get(&c, "/references?kind=network&id=home").await;
    let used: Vec<(String, String, String)> = refs["used_by"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| {
            (
                u["kind"].as_str().unwrap().into(),
                u["field"].as_str().unwrap().into(),
                u["role"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert!(
        used.contains(&("profile".into(), "admitted_sources".into(), "admits".into())),
        "{refs}"
    );
    assert!(
        used.contains(&(
            "settings".into(),
            "lists.allow_networks".into(),
            "allow_list".into()
        )),
        "{refs}"
    );
    let (st, out) = delete(&c, "/networks/home").await;
    assert_eq!(st, StatusCode::CONFLICT, "{out}");
    let msg = out["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("\"kids\"") && msg.contains("lists.allow_networks"),
        "{msg}"
    );
    let (st, out) = send(
        &c,
        Method::PUT,
        "/profiles/kids",
        json!({"id": "kids", "name": "Kids"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    let (_, kids) = get(&c, "/profiles/kids").await;
    assert_eq!(
        kids["admitted_sources"],
        json!([{"network": "everyone"}]),
        "the default: {kids}"
    );
    let (st, _) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"lists": {"allow_networks": null}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, out) = delete(&c, "/networks/home").await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(get(&c, "/networks/home").await.0, StatusCode::NOT_FOUND);

    // A reference names something that exists.
    for (sources, code) in [
        (json!([{"network": "nowhere"}]), "unknown_network"),
        (json!([{"client": "nobody"}]), "unknown_client"),
        (
            json!([{"network": "private"}, {"network": "private"}]),
            "duplicate",
        ),
    ] {
        let (st, out) = send(
            &c,
            Method::POST,
            "/profiles",
            json!({"id": "x", "name": "X", "admitted_sources": sources}),
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{code}: {out}");
        assert!(codes(&out).contains(&code.to_string()), "{code}: {out}");
    }
    let (st, out) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"web": {"allow_networks": [{"network": "nowhere"}]}}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{out}");
    assert!(codes(&out).contains(&"unknown_network".to_string()), "{out}");
    c.stop.cancel();
}

/// The config core serves `edge` now.
async fn served(c: &common::Core, edge: &FakeEdge) -> Value {
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (st, view) = get(c, &format!("/edges/{}/config", edge.id)).await;
    assert_eq!(st, StatusCode::OK, "{view}");
    view["config"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edge_gets_networks_and_clients_expanded() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "garage").await;
    put_entity(
        &c,
        "networks",
        "home",
        json!({"id": "home", "name": "Home", "entries": ["192.168.1.0/24", "fd00:1::/64"]}),
    )
    .await;
    put_entity(
        &c,
        "networks",
        "iot",
        json!({"id": "iot", "name": "IoT", "entries": ["192.168.40.0/24", "aa:bb:cc:dd:ee:40"]}),
    )
    .await;
    put_entity(
        &c,
        "networks",
        "nas",
        json!({"id": "nas", "name": "NAS", "entries": ["192.168.1.5", "192.168.1.0/24"]}),
    )
    .await;
    put_entity(
        &c,
        "clients",
        "tablet",
        json!({"name": "tablet", "macs": ["02:00:00:00:00:01"]}),
    )
    .await;
    put_entity(
        &c,
        "profiles",
        "kids",
        json!({"id": "kids", "name": "Kids",
               "admitted_sources": [{"network": "home"}, {"client": "tablet"}, {"network": "iot"}, {"network": "nas"}]}),
    )
    .await;

    let mut def = c.state.config.model().await.unwrap().edges[&edge.id].clone();
    def.settings.firewall.interfaces =
        vec![serde_json::from_value(json!({"name": "br0", "mode": "enforce"})).unwrap()];
    def.settings.firewall.always_reachable = vec![picket_core::config::model::NetworkRef::new("nas")];
    def.settings.firewall.exempt_sources = vec![
        picket_core::config::model::NetworkRef::new("iot"),
        picket_core::config::model::NetworkRef::new("this-machine"),
    ];
    let (st, out) = send(
        &c,
        Method::PUT,
        &format!("/edges/{}", edge.id),
        serde_json::to_value(&def).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    let (_, issues) = get(&c, "/config/issues").await;
    assert!(
        issues.to_string().contains("macs_ignored"),
        "the IoT network's MAC doesn't apply to the firewall: {issues}"
    );

    let cfg = served(&c, &edge).await;
    assert_eq!(
        cfg["profiles"]["kids"]["admitted_sources"],
        json!([
            "192.168.1.0/24",
            "fd00:1::/64",
            "tablet",
            "192.168.40.0/24",
            "aa:bb:cc:dd:ee:40",
            "192.168.1.5"
        ]),
        "{cfg}"
    );
    assert_eq!(
        cfg["profiles"]["default"]["admitted_sources"],
        json!(["0.0.0.0/0", "::/0"]),
        "everyone, as before"
    );
    assert_eq!(
        cfg["firewall"]["always_reachable"],
        json!(["192.168.1.5", "192.168.1.0/24"]),
        "{cfg}"
    );
    assert_eq!(
        cfg["firewall"]["exempt_sources"],
        json!(["192.168.40.0/24", "127.0.0.0/8", "::1/128"]),
        "address ranges only: {cfg}"
    );

    // An edit to a network is an edit to every edge config that expands it.
    put_entity(
        &c,
        "networks",
        "nas",
        json!({"id": "nas", "name": "NAS", "entries": ["192.168.1.6"]}),
    )
    .await;
    let cfg = served(&c, &edge).await;
    assert_eq!(
        cfg["firewall"]["always_reachable"],
        json!(["192.168.1.6"]),
        "{cfg}"
    );
    assert_eq!(
        cfg["profiles"]["kids"]["admitted_sources"]
            .as_array()
            .unwrap()
            .last()
            .unwrap(),
        "192.168.1.6",
        "{cfg}"
    );
    // A network an edge's firewall names can't be deleted.
    let (st, out) = delete(&c, "/networks/iot").await;
    assert_eq!(st, StatusCode::CONFLICT, "{out}");
    assert!(
        out["error"]["message"]
            .as_str()
            .unwrap()
            .contains("firewall.exempt_sources"),
        "{out}"
    );
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_list_follows_its_network() {
    let c = core().await;
    let metrics = || async {
        reqwest::get(format!("{}/metrics", c.base("http")))
            .await
            .unwrap()
            .status()
    };
    assert_eq!(metrics().await, StatusCode::NOT_FOUND, "off by default");
    put_entity(
        &c,
        "networks",
        "monitoring",
        json!({"id": "monitoring", "name": "Monitoring", "entries": ["192.0.2.20"]}),
    )
    .await;
    let (st, out) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"metrics": {"allow_networks": [{"network": "monitoring"}]}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(
        metrics().await,
        StatusCode::FORBIDDEN,
        "127.0.0.1 isn't in the network"
    );
    // Editing the network changes who may read, with no settings change.
    put_entity(
        &c,
        "networks",
        "monitoring",
        json!({"id": "monitoring", "name": "Monitoring", "entries": ["192.0.2.20", "127.0.0.1", "::1"]}),
    )
    .await;
    assert_eq!(metrics().await, StatusCode::OK);
    put_entity(
        &c,
        "networks",
        "monitoring",
        json!({"id": "monitoring", "name": "Monitoring", "entries": ["192.0.2.20"]}),
    )
    .await;
    assert_eq!(metrics().await, StatusCode::FORBIDDEN);
    // A network of MACs only gives the web port no address: the export is off again.
    put_entity(
        &c,
        "networks",
        "monitoring",
        json!({"id": "monitoring", "name": "Monitoring", "entries": ["aa:bb:cc:dd:ee:ff"]}),
    )
    .await;
    assert_eq!(metrics().await, StatusCode::NOT_FOUND);
    let (_, issues) = get(&c, "/config/issues").await;
    assert!(issues.to_string().contains("macs_ignored"), "{issues}");
    // The built-in network for this machine.
    let (st, _) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"metrics": {"allow_networks": [{"network": "this-machine"}]}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(metrics().await, StatusCode::OK);
    // The page itself: everyone by default, and only the networks named once set.
    let (_, s) = get(&c, "/settings").await;
    assert_eq!(
        s["settings"]["web"]["allow_networks"],
        json!([{"network": "everyone"}]),
        "{s}"
    );
    let (st, out) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"lists": {"allow_networks": [{"network": "private"}]}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    let r = reqwest::get(format!("{}/lanca/root.crt", c.base("http")))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN, "127.0.0.1 isn't private");
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expansion_past_its_consumers_limit_is_refused_against_the_consumer() {
    use picket_api::edge_limits::PROFILE_SOURCES;
    let c = core().await;
    let per = picket_core::config::networks::MAX_ENTRIES;
    let full = PROFILE_SOURCES / per;
    // Networks that fill a profile's admitted sources but for one entry, and a client.
    for n in 0..full {
        let entries = hosts(100 + n as u32, if n + 1 == full { per - 1 } else { per });
        put_entity(
            &c,
            "networks",
            &format!("n{n:02}"),
            net(&format!("n{n:02}"), &entries),
        )
        .await;
    }
    put_entity(
        &c,
        "clients",
        "tablet",
        json!({"name": "tablet", "macs": ["02:00:00:00:00:01"]}),
    )
    .await;
    let mut sources: Vec<Value> = (0..full)
        .map(|n| json!({"network": format!("n{n:02}")}))
        .collect();
    sources.push(json!({"client": "tablet"}));
    let (st, out) = send(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "kids", "name": "Kids", "admitted_sources": sources}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "exactly {PROFILE_SOURCES}: {out}");

    // One entry more through the profile...
    put_entity(&c, "networks", "extra", net("extra", &["192.0.2.1".to_string()])).await;
    let mut more = sources.clone();
    more.push(json!({"network": "extra"}));
    let (st, out) = send(
        &c,
        Method::PUT,
        "/profiles/kids",
        json!({"id": "kids", "name": "Kids", "admitted_sources": more}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{out}");
    let issue = &out["error"]["issues"][0];
    assert_eq!(
        (issue["entity"].as_str(), issue["code"].as_str()),
        (Some("profile"), Some("too_many")),
        "{out}"
    );
    assert!(
        issue["message"].as_str().unwrap().contains("\"n00\": 256"),
        "names the networks: {out}"
    );

    // ... or through an edit to a network it names: refused against the profile.
    let last = format!("n{:02}", full - 1);
    let (st, out) = send(
        &c,
        Method::PUT,
        &format!("/networks/{last}"),
        net(&last, &hosts(100 + full as u32 - 1, per)),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{out}");
    let issue = &out["error"]["issues"][0];
    assert_eq!(
        (
            issue["entity"].as_str(),
            issue["id"].as_str(),
            issue["field"].as_str(),
            issue["code"].as_str()
        ),
        (
            Some("profile"),
            Some("kids"),
            Some("admitted_sources"),
            Some("too_many")
        ),
        "{out}"
    );
    c.stop.cancel();
}
