//! The UniFi integration on core (#729, #741): each edge's own controller, complete
//! snapshots and their leases, bindings, previews, and controller writes, through the UI API and
//! the edge API as fake edges send reads of their controllers.

use crate::common;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use common::bundles::{get, put_entity};
use common::edge::{FakeEdge, heartbeat, hello, send};
use common::unifi::{bind, generation, post_read, post_read_as, save_bindings, send_ui, with_base};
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

/// Sets secret `name` to `value`.
async fn put_secret(c: &common::Core, name: &str, value: &str) {
    let (st, v) = send_ui(
        c,
        Method::PUT,
        &format!("/secrets/{name}"),
        Some(json!({"value": value})),
    )
    .await;
    assert!(st.is_success(), "{st} {v}");
}

/// Asserts that a UI/edge API response returned `status` and error code `code`.
#[track_caller]
fn assert_error((st, v): (StatusCode, Value), status: StatusCode, code: &str) {
    assert_eq!((st, v["error"]["code"].as_str()), (status, Some(code)), "{v}");
}

/// Sends `POST /unifi/writes` for `edge` under `generation`.
async fn post_write(c: &common::Core, edge: &FakeEdge, generation: &str, op: Value) -> (StatusCode, Value) {
    send_ui(
        c,
        Method::POST,
        "/unifi/writes",
        Some(json!({"generation": generation, "edge": edge.id, "op": op})),
    )
    .await
}

/// Requests `op` on `edge` under its current generation, asserting `202 Accepted`.
async fn request_write(c: &common::Core, edge: &FakeEdge, op: Value) -> Value {
    let g = generation(c, edge).await;
    let (st, w) = post_write(c, edge, &g, op).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{w}");
    w
}

/// The certificate of another console: with another pin, an address is another controller's.
const OTHER_PIN: &str = "abababababababababababababababababababababababababababababababab";

/// Sets `edge`'s own controller: the default settings with `extra` over them.
async fn connect(c: &common::Core, edge: &FakeEdge, extra: Value) -> Value {
    let mut body = json!({"url": "https://192.168.1.1", "api_key_secret": "unifi_key"});
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let (st, v) = send_ui(
        c,
        Method::PUT,
        &format!("/unifi/controllers/{}", edge.id),
        Some(body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    v
}

/// A read of site `s1` with `read_id`, completed `at`, client 1's alias `alias`.
fn read(read_id: &str, at: Timestamp, complete: bool, alias: &str) -> Value {
    let t = picket_api::time::format_micros(&at);
    json!({
        "read_id": read_id, "started_at": t, "observed_at": t, "clock_synced": true, "complete": complete,
        "capabilities": {"groups": true, "tags": true, "adoption": true},
        "error": if complete { Value::Null } else { json!({"code": "truncated", "detail": "clients over the bound"}) },
        "site": {
            "id": "s1", "name": "default", "desc": "Home",
            "networks": [
                {"id": "lan", "name": "LAN", "purpose": "corporate", "subnets": ["192.168.1.1/24"], "enabled": true},
                {"id": "iot", "name": "IoT", "purpose": "corporate", "subnets": ["192.168.20.1/24"], "enabled": true}
            ],
            "clients": [
                {"id": "c-1", "mac": MAC1, "name": alias, "network_id": "lan", "groups": ["g-kids"], "active": true},
                {"mac": MAC2, "network_id": "lan", "active": true}
            ],
            "devices": [{"id": "d-1", "mac": "dd:00:00:00:00:01", "name": "Gateway", "type": "udm", "adoption": "adopted",
                         "is_gateway": true, "connected": true}],
            "groups": [{"id": "g-kids", "name": "Picket:Default:kids", "members": [MAC1]}],
            "tags": [{"id": "t-infra", "name": "Infra", "members": ["dd:00:00:00:00:01"]}]
        }
    })
}

/// `edge`'s entry of `GET unifi/status`.
async fn edge_status(c: &common::Core, edge: &FakeEdge) -> Value {
    let (_, status) = get(c, "/unifi/status").await;
    status["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["edge"] == edge.id.as_str())
        .cloned()
        .unwrap_or_else(|| panic!("no status of {}: {status}", edge.id))
}

/// A core with profiles `home` and `kids`, the API key secret, edges `e1` and `e2`, and `e1`'s
/// own controller set with `controller` (`e2` has none until a test connects it).
async fn setup(controller: Value) -> (common::Core, FakeEdge, FakeEdge) {
    setup_with(common::views::core().await, controller).await
}

async fn setup_at(
    controller: Value,
    time: &picket_core::clock::ManualTime,
) -> (common::Core, FakeEdge, FakeEdge) {
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), time).await;
    c.state.clock.pin(true);
    setup_with(c, controller).await
}

async fn setup_with(c: common::Core, controller: Value) -> (common::Core, FakeEdge, FakeEdge) {
    for p in ["home", "kids"] {
        put_entity(&c, "profiles", p, json!({"id": p, "name": p})).await;
    }
    put_secret(&c, "unifi_key", "k-123").await;
    let e1 = FakeEdge::registered(&c, "e1").await;
    let e2 = FakeEdge::registered(&c, "e2").await;
    connect(&c, &e1, controller).await;
    (c, e1, e2)
}

/// The stored heartbeat event follows the status transaction. Wait for the matching
/// edge before asserting that the report did not change its manifest.
async fn stored_heartbeat(c: &common::Core, edge: &FakeEdge, ws: &mut common::edge::Ws, message: Value) {
    let mut events = c.state.events.subscribe();
    send(ws, message).await;
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let ev = events.recv().await.unwrap();
            if ev.kind == "edge_status" && ev.data["event"] == "heartbeat" && ev.data["edge"] == edge.id {
                break;
            }
        }
    })
    .await
    .expect("the heartbeat was processed");
    common::wait::settled(c).await;
}

/// The lease in `edge`'s manifest, once it names one other than `not`.
async fn lease(edge: &FakeEdge, not: Option<&str>) -> Value {
    let mut retry = common::wait::Retry::new(
        Duration::from_secs(60),
        Duration::from_millis(10),
        Duration::from_millis(100),
    );
    loop {
        let (_, _, m) = edge.manifest(None).await;
        let id = m["assignment"]["id"].as_str();
        if id.is_some() && id != not {
            return m["assignment"].clone();
        }
        assert!(retry.again().await, "no new lease in the manifest: {m}");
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

/// A network's additional profiles are saved together, and a set with one refused change saves
/// none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binding_changes_save_together_or_not_at_all() {
    let (c, e1, e2) = setup(json!({})).await;
    connect(&c, &e2, json!({"url": "https://192.168.2.1"})).await;
    for (edge, id) in [(&e1, "r1"), (&e2, "r1b")] {
        let (_, v) = post_read(&c, edge, &read(id, Timestamp::now(), true, "Test")).await;
        assert_eq!(v["stored"], true, "{v}");
    }
    put_entity(
        &c,
        "profiles",
        "guests",
        json!({"id": "guests", "name": "guests"}),
    )
    .await;
    let lan = bind(&c, &e1, json!({"object":"lan", "profile":"home"})).await;
    let current = generation(&c, &e1).await;
    let extra = |profile: &str| {
        json!({"generation":current, "edge":e1.id, "object":"lan",
            "profile":profile, "additional":true})
    };
    let profiles = || async {
        let (_, v) = get(&c, &format!("/unifi/bindings?edge={}", e1.id)).await;
        let mut p: Vec<String> = v
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["profile"].as_str().unwrap().to_owned())
            .collect();
        p.sort();
        p
    };

    let (st, v) = save_bindings(&c, json!({"upsert":[extra("kids"), extra("nope")]})).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(profiles().await, ["home"]);

    let (st, saved) = save_bindings(&c, json!({"upsert":[extra("kids"), extra("guests")]})).await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    assert_eq!(saved.as_array().unwrap().len(), 2, "{saved}");
    assert_eq!(profiles().await, ["guests", "home", "kids"]);

    // The network's own profile can't go before the additional ones; the rest of the set stays too.
    let of = |profile: &str| {
        saved
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["profile"] == profile)
            .unwrap()["id"]
            .clone()
    };
    let res = save_bindings(&c, json!({"delete":[lan["id"], of("kids")]})).await;
    assert_error(res, StatusCode::CONFLICT, "has_additional");
    let res = save_bindings(&c, json!({"delete":[lan["id"]]})).await;
    assert_error(res, StatusCode::CONFLICT, "has_additional");
    assert_eq!(profiles().await, ["guests", "home", "kids"]);

    // An addition and a removal in one save: the network's own profile becomes one it frees.
    let mut own = extra("kids");
    own["id"] = lan["id"].clone();
    own["additional"] = json!(false);
    let change = json!({"delete":[of("kids")], "upsert":[own, extra("home")]});
    let (st, v) = save_bindings(&c, change).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(profiles().await, ["guests", "home", "kids"]);
    let (_, now) = get(&c, &format!("/unifi/bindings?edge={}", e1.id)).await;
    let own = now
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["id"] == lan["id"])
        .unwrap();
    assert_eq!(own["profile"], "kids");
    assert_eq!(own["created_at"], lan["created_at"]);

    // One read is reviewed, so one edge is changed; and a binding keeps its object.
    let mut other = json!({"generation":generation(&c, &e2).await, "edge":e2.id,
        "object":"lan", "profile":"home"});
    let set = json!({"delete":[of("guests")], "upsert":[other]});
    let (st, v) = save_bindings(&c, set).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (_, v) = get(&c, &format!("/unifi/bindings?edge={}", e2.id)).await;
    assert_eq!(v, json!([]));
    assert_eq!(
        save_bindings(&c, json!({})).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // A binding is changed once in a set, so it is stored in the order it was checked.
    let twice = |profile: &str| {
        let mut b = extra(profile);
        b["id"] = of("guests");
        b
    };
    let (st, v) = save_bindings(&c, json!({"upsert":[twice("guests"), twice("guests")]})).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    other = extra("home");
    other["additional"] = json!(false);
    other["object"] = json!("iot");
    other["id"] = lan["id"].clone();
    assert_eq!(
        save_bindings(&c, json!({"upsert":[other]})).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(profiles().await, ["guests", "home", "kids"]);
}

/// A save is checked against the read the edge has by then, and doesn't need the one its page
/// showed. An inactive binding is removable once another controller replaced its own, with no
/// snapshot of the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binding_saves_outlive_a_controller_read() {
    let (c, edge, _) = setup(json!({})).await;
    post_read(&c, &edge, &read("r1", Timestamp::now(), true, "Test")).await;
    let create = json!({"generation":generation(&c, &edge).await, "edge":edge.id,
        "object":"lan", "profile":"home"});
    let binding = bind(&c, &edge, create.clone()).await;
    let mut update = create;
    update["id"] = binding["id"].clone();
    update["profile"] = json!("kids");
    let update = with_base(&c, json!({"upsert":[update]})).await;
    let (_, next) = post_read(&c, &edge, &read("r2", Timestamp::now(), true, "Next")).await;
    assert_eq!(next["stored"], true);
    // What the changes started from is never left out.
    let mut without = update.clone();
    without.as_object_mut().unwrap().remove("base");
    let (st, _) = send_ui(&c, Method::POST, "/unifi/bindings", Some(without)).await;
    assert!(st.is_client_error(), "{st}");
    let (st, v) = send_ui(&c, Method::POST, "/unifi/bindings", Some(update)).await;
    assert_eq!((st, &v[0]["profile"]), (StatusCode::OK, &json!("kids")), "{v}");
    connect(
        &c,
        &edge,
        json!({"url": "https://192.168.9.1", "pin_sha256": OTHER_PIN}),
    )
    .await;
    let (st, v) = save_bindings(&c, json!({"delete":[binding["id"]]})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(get(&c, "/unifi/bindings").await.1, json!([]));
}

/// A save applies only to the bindings its page showed (#807): when the network's bindings were
/// changed, removed or added to since, it is refused whole (`409 intent_changed`). A change of
/// another network, on this edge or another, doesn't matter to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binding_saves_refuse_what_changed_since_they_were_read() {
    let (c, e1, e2) = setup(json!({})).await;
    connect(&c, &e2, json!({"url": "https://192.168.2.1"})).await;
    for (edge, id) in [(&e1, "r1"), (&e2, "r1b")] {
        let (_, v) = post_read(&c, edge, &read(id, Timestamp::now(), true, "Test")).await;
        assert_eq!(v["stored"], true, "{v}");
    }
    put_entity(
        &c,
        "profiles",
        "guests",
        json!({"id": "guests", "name": "guests"}),
    )
    .await;
    let lan = bind(&c, &e1, json!({"object":"lan", "profile":"home"})).await;
    let g1 = generation(&c, &e1).await;
    let upsert = |object: &str, profile: &str, id: Option<&Value>| {
        let mut b = json!({"generation": g1, "edge": e1.id, "object": object, "profile": profile});
        if let Some(id) = id {
            b["id"] = id.clone();
        }
        json!({"upsert": [b]})
    };
    let send = |body: Value| send_ui(&c, Method::POST, "/unifi/bindings", Some(body));
    let stale = async |body: Value| {
        assert_error(send(body).await, StatusCode::CONFLICT, "intent_changed");
    };
    let saved = async |body: Value| {
        let (st, v) = save_bindings(&c, body).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v
    };
    let profiles = || async {
        let (_, v) = get(&c, &format!("/unifi/bindings?edge={}", e1.id)).await;
        v.as_array()
            .unwrap()
            .iter()
            .map(|b| {
                (
                    b["object"].as_str().unwrap().to_owned(),
                    b["profile"].as_str().unwrap().to_owned(),
                )
            })
            .collect::<Vec<_>>()
    };
    let pair = |o: &str, p: &str| (o.to_owned(), p.to_owned());

    // Changes of two networks at once, or of none.
    let mut two = with_base(&c, upsert("lan", "kids", Some(&lan["id"]))).await;
    two["upsert"]
        .as_array_mut()
        .unwrap()
        .push(upsert("iot", "home", None)["upsert"][0].clone());
    for body in [two, json!({"base": {}})] {
        let (st, v) = send(body).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    }

    // The same binding, changed by another operator since.
    let to_kids = with_base(&c, upsert("lan", "kids", Some(&lan["id"]))).await;
    saved(upsert("lan", "guests", Some(&lan["id"]))).await;
    stale(to_kids.clone()).await;
    assert_eq!(profiles().await, [pair("lan", "guests")]);
    saved(to_kids).await;
    assert_eq!(profiles().await, [pair("lan", "kids")]);

    // An additional profile someone gave the network meanwhile, which the page didn't show.
    let to_home = with_base(&c, upsert("lan", "home", Some(&lan["id"]))).await;
    let iot = with_base(&c, upsert("iot", "home", None)).await;
    let extra = saved(
        json!({"upsert": [{"generation": g1, "edge": e1.id, "object": "lan",
        "profile": "guests", "additional": true}]}),
    )
    .await;
    stale(to_home).await;
    // Another network's changes go through.
    let (st, v) = send(iot).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let remove_extra = with_base(&c, json!({"delete": [extra[0]["id"]]})).await;
    bind(&c, &e2, json!({"object":"lan", "profile":"home"})).await;
    let (st, v) = send(remove_extra).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let mut left = profiles().await;
    left.sort();
    assert_eq!(left, [pair("iot", "home"), pair("lan", "kids")]);

    // A network that had no profile, given one meanwhile.
    let iot_id = v_id(&get(&c, "/unifi/bindings").await.1, "iot");
    saved(json!({"delete": [iot_id]})).await;
    let first = with_base(&c, upsert("iot", "kids", None)).await;
    saved(upsert("iot", "home", None)).await;
    stale(first).await;

    // A removal after another operator changed the binding, or removed it.
    let remove = with_base(&c, json!({"delete": [lan["id"]]})).await;
    saved(upsert("lan", "home", Some(&lan["id"]))).await;
    stale(remove).await;
    let remove = with_base(&c, json!({"delete": [lan["id"]]})).await;
    saved(json!({"delete": [lan["id"]]})).await;
    stale(remove).await;
    assert_eq!(profiles().await, [pair("iot", "home")]);
}

/// The id of the first binding of `object`.
fn v_id(bindings: &Value, object: &str) -> Value {
    let all = bindings.as_array().unwrap();
    all.iter().find(|b| b["object"] == object).unwrap()["id"].clone()
}

/// Acceptance (#729, #741): each edge reads and gets its own controller, and an edge
/// without one can't send a read; a complete read leases that edge its own assignment; changing
/// one edge's bindings changes only that edge's; failed, repeated and older reads never replace
/// the snapshot or renew a lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn complete_reads_lease_each_edge_its_own_assignment() {
    let (c, e1, e2) = setup(json!({})).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(10);
    // e2 has no controller yet: its read is refused.
    assert_error(
        post_read_as(&e2, &read("r0", now, true, "Emma")).await,
        StatusCode::FORBIDDEN,
        "no_controller",
    );
    connect(&c, &e2, json!({"url": "https://192.168.2.1"})).await;
    assert_ne!(generation(&c, &e1).await, generation(&c, &e2).await);
    let (_, all) = get(&c, "/unifi/controllers").await;
    assert_eq!(all.as_array().map(Vec::len), Some(2), "{all}");
    // Each edge's config carries its own controller, its key by reference.
    until("each edge's own controller in its config", || async {
        let (_, _, cfg1) = e1.config(None).await;
        let (_, _, cfg2) = e2.config(None).await;
        cfg1["unifi"]["controller"]["url"] == "https://192.168.1.1"
            && cfg2["unifi"]["controller"]["url"] == "https://192.168.2.1"
            && c.state.edges.publisher.current(&e2.id).is_some()
    })
    .await;
    let (_, _, cfg1) = e1.config(None).await;
    assert!(!cfg1.to_string().contains("k-123"), "no secret value in a config");
    assert_eq!(cfg1["unifi"]["controller"]["api_key"], "${secret:unifi_key}");
    assert!(
        cfg1["unifi"]["controller"]["sites"].is_null(),
        "no site to choose"
    );
    for e in [&e1, &e2] {
        let wanted = c
            .state
            .edges
            .publisher
            .current(&e.id)
            .unwrap()
            .wanted_secrets
            .clone();
        assert!(
            wanted.contains_key("unifi_key"),
            "the key goes in {}'s envelope: {wanted:?}",
            e.id
        );
        // The config is bound to the key's revision it was made for, and writes follow core's
        // grant in the requests, apart from the config.
        let (_, _, cfg) = e.config(None).await;
        assert_eq!(
            cfg["unifi"]["controller"]["api_key_revision"].as_str(),
            Some(wanted["unifi_key"].as_str())
        );
        assert_eq!(
            e.manifest(None).await.2["requests"]["controller_authority"],
            json!({"generation": generation(&c, e).await, "url": cfg["unifi"]["controller"]["url"]})
        );
    }
    // No read yet: no lease.
    assert!(e1.manifest(None).await.2["assignment"].is_null());

    // A read made under another edge's controller is refused.
    let mut foreign = read("r1", now, true, "Emma");
    foreign["generation"] = json!(generation(&c, &e2).await);
    assert_error(
        post_read_as(&e1, &foreign).await,
        StatusCode::CONFLICT,
        "stale_generation",
    );
    let mut first = read("r1", now, true, "Emma");
    first["version"] = json!("11.1.61");
    let (st, v) = post_read(&c, &e1, &first).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["stored"], true);
    let mut second = read("r1b", now, true, "Emma");
    second["site"]["groups"][0]["name"] = json!("Children");
    let (st, v) = post_read(&c, &e2, &second).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    let s1 = edge_status(&c, &e1).await;
    assert_eq!(s1["site"]["name"], "default");

    // Bindings: by id, on each edge.
    let (_, nets) = get(&c, &format!("/unifi/networks?edge={}", e1.id)).await;
    assert_eq!(nets.as_array().unwrap().len(), 2, "{nets}");
    let lan = bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    assert_eq!(lan["state"], "active", "{lan}");
    assert_eq!(lan["name_at_bind"], "LAN");
    bind(&c, &e2, json!({"object": "lan", "profile": "home"})).await;
    assert_error(
        save_bindings(
            &c,
            json!({"upsert": [{"generation": generation(&c, &e1).await, "edge": e1.id, "object": "g-kids", "profile": "kids"}]}),
        )
        .await,
        StatusCode::CONFLICT,
        "object_missing",
    );

    // Each edge's lease once its assignment holds its bindings (a lease issued before them may
    // still be in its manifest), and what its own controller's group names give.
    let (l1, _) = assigned(&e1, |a| {
        a["networks"][0]["profile"] == "home" && a["clients"][0]["profiles"] == json!(["kids"])
    })
    .await;
    let (l2, _) = assigned(&e2, |a| {
        a["networks"]
            .as_array()
            .is_some_and(|n| n.iter().any(|n| n["id"] == "lan" && n["profile"] == "home"))
    })
    .await;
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
        json!([{"mac": MAC1, "profiles": ["kids"], "allowed": []}])
    );
    let a2 = assignment(&e2, l2["id"].as_str().unwrap()).await;
    assert_eq!(
        a2["clients"],
        json!([]),
        "no group there has a profile's name: {a2}"
    );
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
    assert_eq!(eff(MAC2)["ordinary"]["selected"], "network_profile");
    let (_, devices) = get(&c, &format!("/unifi/devices?edge={}", e1.id)).await;
    assert_eq!(devices[0]["edge"], e1.id.as_str());
    // The controller's own ids, as the read gave them.
    let id = |mac: &str| {
        let all = clients.as_array().unwrap();
        all.iter().find(|x| x["mac"] == mac).unwrap()["id"].clone()
    };
    assert_eq!((id(MAC1), id(MAC2)), (json!("c-1"), Value::Null), "{clients}");
    assert_eq!(devices[0]["id"], "d-1", "{devices}");
    assert_eq!(
        devices[0]["effective"][0]["ordinary"]["refusal"], "device_untagged",
        "{devices}"
    );

    let (_, usage) = get(&c, "/unifi/profile-usage?profile=home").await;
    assert_eq!(usage[0]["edges"].as_array().unwrap().len(), 2, "{usage}");

    // A profile a network uses isn't deleted; nor is the API key's secret.
    let (st, _) = send_ui(&c, Method::DELETE, "/profiles/home", None).await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = send_ui(&c, Method::DELETE, "/secrets/unifi_key", None).await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Changing e1's network changes only e1's assignment.
    let (st, _) = save_bindings(&c, json!({"delete": [lan["id"]]})).await;
    assert_eq!(st, StatusCode::OK);
    let l1b = lease(&e1, l1["id"].as_str()).await;
    assert_ne!(l1b["id"], l1["id"]);
    assert_eq!(e2.manifest(None).await.2["assignment"]["id"], l2["id"]);

    // An incomplete read keeps the snapshot. One failed with a controller error raises nothing
    // here: the edge holds that error as `unifi_controller`, whose delay lets a controller
    // still starting up retry (#1410).
    let (st, v) = post_read(&c, &e1, &read("r2", Timestamp::now(), false, "Changed")).await;
    assert_eq!((st, v["stored"].clone()), (StatusCode::OK, json!(false)), "{v}");
    let status = edge_status(&c, &e1).await;
    assert_eq!(status["last_read"]["complete"], false, "{status}");
    assert_eq!(status["last_complete_read"]["read_id"], "r1");
    assert_eq!(status["site"]["read_id"], "r1");
    assert_eq!(edge_status(&c, &e2).await["last_read"]["read_id"], "r1b");
    let (_, alerts) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
    assert_eq!(alerts["items"], json!([]), "a controller error alone: {alerts}");
    // A complete read core refuses (no networks, where the snapshot has some) raises it at
    // once; a later read failing with a controller error leaves it open, and only the next
    // complete read core stores (`r4` below) resolves it. A read core has, or one older than the
    // snapshot, renews and resolves nothing.
    let mut empty = read("r2b", Timestamp::now(), true, "Changed");
    empty["site"]["networks"] = json!([]);
    let (st, v) = post_read(&c, &e1, &empty).await;
    assert_eq!((st, v["stored"].clone()), (StatusCode::OK, json!(false)), "{v}");
    let (st, _) = post_read(&c, &e1, &read("r2c", Timestamp::now(), false, "Changed")).await;
    assert_eq!(st, StatusCode::OK);
    let (_, alerts) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
    assert_eq!(alerts["items"].as_array().map(Vec::len), Some(1), "{alerts}");
    assert_eq!(
        alerts["items"][0]["details"]["code"], "empty_networks",
        "{alerts}"
    );
    assert_eq!(
        alerts["items"][0]["count"], 1,
        "the error read counted nothing: {alerts}"
    );
    assert_eq!(
        alerts["items"][0]["dedupe_key"],
        format!("unifi_read_failed:{}", e1.id)
    );
    assert!(
        alerts["items"][0]["title"]
            .as_str()
            .is_some_and(|t| t.starts_with("Edge e1:") && !t.contains(&e1.id)),
        "unifi_read_failed title must use edge display name: {alerts}"
    );
    let (_, v) = post_read(&c, &e1, &read("r1", Timestamp::now(), true, "Emma")).await;
    assert_eq!(v["stored"], false, "a read core has is stored once");
    let older = now - jiff::SignedDuration::from_secs(60);
    let (_, alerts) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
    assert_eq!(alerts["items"].as_array().map(Vec::len), Some(1), "{alerts}");
    let (_, v) = post_read(&c, &e1, &read("r0", older, true, "Emma")).await;
    assert_eq!(v["stored"], false, "an older read never replaces the snapshot");
    let (_, alerts) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
    assert_eq!(alerts["items"].as_array().map(Vec::len), Some(1), "{alerts}");
    // A read dated ahead of core is refused: it could never be aged.
    let ahead = Timestamp::now() + jiff::SignedDuration::from_hours(48);
    assert_error(
        post_read(&c, &e1, &read("r3", ahead, true, "Emma")).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "future",
    );
    // None of the rejected reads (incomplete, duplicate, older, future) renew the unchanged
    // assignment's lease expiry.
    common::wait::settled(&c).await;
    let after_rejected = e1.manifest(None).await.2["assignment"].clone();
    assert_eq!(
        after_rejected, l1b,
        "rejected reads must leave assignment id, observed_at and expires_at intact"
    );
    let (_, v) = post_read(&c, &e1, &read("r4", Timestamp::now(), true, "Emma")).await;
    assert_eq!(v["stored"], true);
    let prev_exp = l1b["expires_at"].as_i64().unwrap();
    until("r4 renews the unchanged assignment's lease expiry", || async {
        let a = e1.manifest(None).await.2["assignment"].clone();
        a["id"] == l1b["id"] && a["expires_at"].as_i64().is_some_and(|e| e > prev_exp)
    })
    .await;
    let e1_status = edge_status(&c, &e1).await;
    let observed: Timestamp = e1_status["site"]["observed_at"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(observed <= Timestamp::now(), "{e1_status}");
    assert_eq!(e1_status["controller"]["url"], "https://192.168.1.1");
    assert_eq!(
        e1_status["state"], "pending",
        "the fake edge reports applying nothing: {e1_status}"
    );
    let (_, alerts) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
    assert_eq!(alerts["items"], json!([]), "{alerts}");
}

/// A snapshot past the maximum age leaves its edge's lease expired, says so, and alerts; a
/// complete read clears it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_snapshot_expires() {
    let (c, e1, _e2) = setup(json!({"refresh_s": 60, "max_age_s": 86400})).await;
    let old = Timestamp::now() - jiff::SignedDuration::from_secs(1000);
    let (st, v) = post_read(&c, &e1, &read("r1", old, true, "Emma")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let initial = lease(&e1, None).await;
    assert!(initial["expires_at"].as_i64().unwrap() > Timestamp::now().as_second());
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let (_, stale_alerts) = get(&c, "/alerts?kind=unifi_snapshot_stale&state=open").await;
    assert_eq!(
        stale_alerts["items"][0]["dedupe_key"],
        format!("unifi_snapshot_stale:{}", e1.id),
        "{stale_alerts}"
    );
    assert!(
        stale_alerts["items"][0]["title"]
            .as_str()
            .is_some_and(|t| t.starts_with("Edge e1:") && !t.contains(&e1.id)),
        "unifi_snapshot_stale title must use edge display name: {stale_alerts}"
    );
    for age in [900, 86400] {
        connect(&c, &e1, json!({"refresh_s": 60, "max_age_s": age})).await;
        let status = edge_status(&c, &e1).await;
        assert_eq!(status["site"]["freshness"], "expired", "{status}");
    }
    let mut retry = common::wait::Retry::new(
        Duration::from_secs(60),
        Duration::from_millis(10),
        Duration::from_millis(100),
    );
    loop {
        let l = lease(&e1, None).await;
        assert_eq!(l["id"], initial["id"]);
        if l["expires_at"].as_i64().unwrap() < Timestamp::now().as_second() {
            break;
        }
        assert!(retry.again().await, "lease not shortened: {l}");
    }
    let status = edge_status(&c, &e1).await;
    assert_eq!(status["site"]["freshness"], "expired", "{status}");
    assert_eq!(status["state"], "expired", "{status}");
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let (_, alerts) = get(&c, "/alerts?kind=unifi_snapshot_expired&state=open").await;
    assert_eq!(
        alerts["items"][0]["dedupe_key"],
        format!("unifi_snapshot_expired:{}", e1.id),
        "{alerts}"
    );
    assert!(
        alerts["items"][0]["title"]
            .as_str()
            .is_some_and(|t| t.starts_with("Edge e1:") && !t.contains(&e1.id)),
        "unifi_snapshot_expired title must use edge display name: {alerts}"
    );

    post_read(&c, &e1, &read("r2", Timestamp::now(), true, "Emma")).await;
    let status = edge_status(&c, &e1).await;
    assert_eq!(status["site"]["freshness"], "fresh", "{status}");
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let (_, alerts) = get(&c, "/alerts?kind=unifi_snapshot_expired&state=open").await;
    assert_eq!(alerts["items"], json!([]), "{alerts}");
}

/// An open alert about an old snapshot names its edge as it is called now, without being raised
/// again, and a round that changes nothing about it writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_snapshot_alert_follows_its_edges_name() {
    let time = picket_core::clock::ManualTime::new();
    let (c, e1, _e2) = setup_at(json!({"refresh_s": 60, "max_age_s": 900}), &time).await;
    let (st, v) = post_read(&c, &e1, &read("r1", time.now(), true, "Emma")).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    for (kind, name) in [
        ("unifi_snapshot_stale", "Attic"),
        ("unifi_snapshot_expired", "Cellar"),
    ] {
        let open = async || {
            check(&c).await;
            let (_, v) = get(&c, &format!("/alerts?kind={kind}&state=open")).await;
            let items = v["items"].as_array().unwrap().clone();
            assert_eq!(items.len(), 1, "{kind}: {v}");
            items[0].clone()
        };
        // Stale at 180 s and expired at 900 s.
        time.advance(Duration::from_secs(500));
        let raised = open().await;
        let mut def = c.state.config.model().await.unwrap().edges[&e1.id].clone();
        def.name = name.into();
        update_edge(&c, &e1.id, &def).await;
        let renamed = open().await;
        assert!(
            renamed["title"]
                .as_str()
                .unwrap()
                .starts_with(&format!("Edge {name}: ")),
            "{renamed}"
        );
        for field in ["id", "count", "last_seen", "details"] {
            assert_eq!(renamed[field], raised[field], "{kind}: {field}");
        }
        let sql = |sql: &'static str| {
            c.state.db.write(move |db| {
                db.execute_batch(sql)?;
                Ok::<_, picket_core::error::CoreError>(())
            })
        };
        sql("CREATE TRIGGER no_update BEFORE UPDATE ON alerts
             BEGIN SELECT RAISE(FAIL, 'an alert was written'); END")
        .await
        .unwrap();
        time.advance(Duration::from_secs(1));
        assert_eq!(open().await, renamed, "{kind}");
        sql("DROP TRIGGER no_update").await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_controller_edit_is_refused() {
    let (c, edge, _) = setup(json!({"url":"https://console.example"})).await;
    let controller = format!("/unifi/controllers/{}", edge.id);
    let (_, old) = get(&c, &controller).await;
    let settings = |refresh_s: u32| json!({"url":"https://console.example", "api_key_secret":"unifi_key","refresh_s":refresh_s});
    let mut path = reqwest::Url::parse(&format!("https://example.org{controller}")).unwrap();
    let revision = format!(
        "{}@{}",
        old["generation"].as_str().unwrap(),
        old["updated_at"].as_str().unwrap()
    );
    path.query_pairs_mut().append_pair("revision", &revision);
    let checked = &format!("{controller}?{}", path.query().unwrap());
    let (st, saved) = send_ui(&c, Method::PUT, checked, Some(settings(120))).await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    assert_eq!(saved["generation"], old["generation"]);
    let (st, _) = send_ui(&c, Method::PUT, checked, Some(settings(600))).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(get(&c, &controller).await.1["refresh_s"], 120);
}

/// #2587: an edge that can't store its state makes no write. An alert says so and what to do, a waiting
/// write says why it waits, and both end once the edge can store it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_waits_for_an_edge_that_cannot_store_its_state() {
    let time = picket_core::clock::ManualTime::new();
    let (c, edge, _) = setup_at(json!({"url":"https://console.example"}), &time).await;
    let now = c.state.clock.now();
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    post_read(&c, &edge, &read("r1", now, true, "Before")).await;
    let w = request_write(&c, &edge, json!({"rename_client":{"mac":MAC1,"name":"After"}})).await;
    assert_eq!(w["waits_for"], Value::Null);
    let (mut ws, _) = edge.session(hello("b1")).await;
    let since = common::logs::ts(now - jiff::SignedDuration::from_mins(2));
    let mut hb = heartbeat("b1", now, 1000, 0);
    hb["conditions"] = json!([{"kind":"state_not_saved","since":since,"detail":{"reason":"no_room"}}]);
    stored_heartbeat(&c, &edge, &mut ws, json!({"type":"heartbeat","data":hb})).await;
    let write = &get(&c, "/unifi/writes").await.1[0];
    assert_eq!(
        (&write["state"], &write["waits_for"]),
        (&json!("requested"), &json!("state_not_saved"))
    );
    let key = format!("edge_state_not_saved:{}", edge.id);
    let alert = || async { c.state.alerts.get_by_key(&key).await.unwrap() };
    until("the alert", || async { alert().await.is_some() }).await;
    let a = alert().await.unwrap();
    assert!(a.title.contains("no space is free"), "{}", a.title);

    let hb = heartbeat("b1", now, 1000, 0);
    stored_heartbeat(&c, &edge, &mut ws, json!({"type":"heartbeat","data":hb})).await;
    assert_eq!(get(&c, "/unifi/writes").await.1[0]["waits_for"], Value::Null);
    until("the alert's end", || async {
        alert()
            .await
            .is_some_and(|a| a.state == picket_core::alerts::AlertState::Resolved)
    })
    .await;
}

/// Deleting an edge deletes its controller with it: there is no other way to remove one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_an_edge_deletes_its_controller() {
    let (c, edge, _) = setup(json!({"url":"https://console.example"})).await;
    post_read(&c, &edge, &read("r1", Timestamp::now(), true, "Emma")).await;
    let (st, v) = send_ui(&c, Method::DELETE, &format!("/edges/{}", edge.id), None).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(get(&c, "/unifi/controllers").await.1, json!([]));
    assert_eq!(get(&c, "/unifi/status").await.1["edges"], json!([]));
    // Nothing else holds the key now.
    let (st, v) = send_ui(&c, Method::DELETE, "/secrets/unifi_key", None).await;
    assert!(st.is_success(), "{st} {v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_controller_result_is_kept_without_reissuing_the_write() {
    let (c, edge, _) = setup(json!({"url":"https://console.example"})).await;
    post_read(&c, &edge, &read("r1", Timestamp::now(), true, "Before")).await;
    let w = request_write(&c, &edge, json!({"rename_client":{"mac":MAC1,"name":"After"}})).await;
    let id = w["id"].as_str().unwrap();
    until("the write offered to the edge", || async {
        edge.manifest(None).await.2["requests"]["controller_writes"][0]["id"] == id
    })
    .await;
    // The edge didn't take it in time.
    c.state
        .db
        .write(|db| {
            db.execute("UPDATE unifi_writes SET state = 'expired'", [])
                .map_err(anyhow::Error::from)
        })
        .await
        .unwrap();
    assert_eq!(get(&c, "/unifi/writes").await.1[0]["state"], "expired");
    let (mut ws, _) = edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["applied"] =
        json!({"controller_writes":{(id):{"state":"accepted","at":Timestamp::now().as_second()-2}}});
    stored_heartbeat(&c, &edge, &mut ws, json!({"type":"heartbeat","data":hb})).await;
    assert_eq!(get(&c, "/unifi/writes").await.1[0]["state"], "accepted");
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert!(edge.manifest(None).await.2["requests"]["controller_writes"].is_null());
    post_read(&c, &edge, &read("r2", Timestamp::now(), true, "After")).await;
    let (_, result) = get(&c, "/unifi/writes").await;
    assert_eq!(result[0]["state"], "verified");
    assert_eq!(result[0]["verified_read"], "r2");
}

/// Changing write authority must reach the edge even if its new configuration cannot be sealed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_config_still_revokes_controller_writes() {
    use picket_api::envelope::{self, KeyPair};
    use picket_core::edges::publish::HeldReason;

    let (c, edge, _) = setup(json!({"url":"https://console.example"})).await;
    let publisher = &c.state.edges.publisher;
    let mut h = hello("initial");
    h["have"]["secrets_key"] = json!(KeyPair::generate().unwrap().report());
    let (ws, _) = edge.session(h).await;
    common::settled(&c).await;
    publisher.render(&c.state, None).await.unwrap();
    let initial = edge.manifest(None).await.2;
    let old = generation(&c, &edge).await;
    assert_eq!(initial["requests"]["controller_authority"]["generation"], old);
    assert!(initial["secrets"]["id"].is_string());
    drop(ws);

    let mut h = hello("unsealable");
    let unsealable = envelope::PublicKey::new(
        [0; envelope::X25519_PUBLIC_LEN],
        [0; envelope::ML_KEM_768_PUBLIC_LEN],
    );
    h["have"]["secrets_key"] = json!(unsealable.to_report());
    let (_ws, _) = edge.session(h).await;
    connect(&c, &edge, json!({"url": "https://another.example"})).await;
    publisher.render(&c.state, None).await.unwrap();
    assert_eq!(
        publisher.served(&edge.id).1.held.unwrap().reason,
        HeldReason::CannotSeal
    );
    let held = edge.manifest(None).await.2;
    let new = generation(&c, &edge).await;
    assert_eq!(held["requests"]["controller_authority"]["generation"], new);
    // Replacing the controller while the config is held removes the replaced controller and its
    // sealed key so the edge stops polling the old console.
    assert!(held["secrets"].is_null(), "{held}");
    assert!(
        edge.config(None).await.2["unifi"]["controller"].is_null(),
        "replaced controller should be removed from held config"
    );
}

/// While Core holds an edge's config back, whatever the reason, a network that takes no entries from
/// DNS answers stays so. A tightening applies at once, a relaxation once the new config can run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restricted_network_stays_restricted_while_a_config_is_held() {
    use common::bundles::{build, manual_feed, resize_bundle, save};
    use picket_api::envelope::{self, KeyPair};
    use picket_core::edges::publish::HeldReason;

    let (c, edge, _) = setup(json!({})).await;
    let publisher = &c.state.edges.publisher;
    let session = async |boot: &str, key: Value| {
        let mut h = hello(boot);
        h["have"]["secrets_key"] = key;
        edge.session(h).await.0
    };
    let key = json!(KeyPair::generate().unwrap().report());
    let ws = session("initial", key.clone()).await;
    post_read(&c, &edge, &read("r1", Timestamp::now(), true, "Emma")).await;
    let g = generation(&c, &edge).await;
    let restricted = json!({"network": "lan", "redirect": false, "destination": "enforce", "add_entries": false,
        "granularity": "per_device", "on_full": "servfail", "confirm_before_answer": false});
    let open = json!({"network": "lan", "redirect": false, "destination": "enforce", "add_entries": true,
        "granularity": "global", "on_full": "reply_anyway", "confirm_before_answer": false});
    let set = async |applied: &Value| {
        let mut policy = applied.clone();
        policy.as_object_mut().unwrap().remove("redirect");
        put_policy(&c, &edge.id, &g, policy).await;
        publisher.render(&c.state, None).await.unwrap();
    };
    let networks = async || edge.config(None).await.2["unifi"]["networks"].clone();
    let why = || publisher.served(&edge.id).1.held.map(|h| h.reason);
    common::settled(&c).await;
    set(&restricted).await;
    assert_eq!((why(), networks().await), (None, json!([restricted])));

    // A bundle that doesn't fit the edge.
    manual_feed(&c, "large", json!({})).await;
    save(&c, "large", "||late.example^\n").await;
    let bundle = json!({"id": "large", "name": "large", "feeds": [{"feed": "large"}]});
    put_entity(&c, "bundles", "large", bundle).await;
    let head = build(&c, "large").await.unwrap();
    resize_bundle(&c, &head, 1 << 40).await;
    let late = json!({"id": "late", "name": "late", "block": ["large"]});
    put_entity(&c, "profiles", "late", late).await;
    publisher.render(&c.state, None).await.unwrap();
    let over = Some(HeldReason::OverBudget);
    assert_eq!((why(), networks().await), (over, json!([restricted])));
    set(&open).await;
    assert_eq!((why(), networks().await), (over, json!([restricted])));
    resize_bundle(&c, &head, 1).await;
    publisher.render(&c.state, None).await.unwrap();
    assert_eq!((why(), networks().await), (None, json!([open])));

    // Secrets that can't be sealed for the edge.
    drop(ws);
    let unsealable = envelope::PublicKey::new(
        [0; envelope::X25519_PUBLIC_LEN],
        [0; envelope::ML_KEM_768_PUBLIC_LEN],
    );
    let ws = session("unsealable", json!(unsealable.to_report())).await;
    let unsealed = Some(HeldReason::CannotSeal);
    for policy in [&restricted, &open] {
        set(policy).await;
        assert_eq!((why(), networks().await), (unsealed, json!([restricted])));
    }
    drop(ws);
    let _ws = session("sealable", key).await;
    publisher.render(&c.state, None).await.unwrap();
    assert_eq!((why(), networks().await), (None, json!([open])));
}

/// A network's DNS profile taken off and set again while Core holds the edge's config back: it is
/// redirected again, if the edge can serve it. Otherwise its clients would lose DNS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_profile_set_again_during_a_hold_redirects_its_network_again() {
    use common::bundles::{build, manual_feed, resize_bundle, save};
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
    let (c, edge, _) = setup_at(json!({"refresh_s": 60, "max_age_s": 86400}), &time).await;
    let publisher = &c.state.edges.publisher;
    let observed = time.now() - jiff::SignedDuration::from_secs(850);
    post_read(&c, &edge, &read("r1", observed, true, "Emma")).await;
    let network = |object: &str, profile: &str| json!({"object": object, "profile": profile});
    let mut lan = bind(&c, &edge, network("lan", "home")).await;
    let iot = bind(&c, &edge, network("iot", "kids")).await;
    let remove = async |binding: &Value| {
        let gone = json!({"delete": [binding["id"]]});
        let (st, v) = save_bindings(&c, gone).await;
        assert_eq!(st, StatusCode::OK, "{v}");
    };
    // The LAN's redirect, and its profile in the assignment the edge is sent.
    let lan_now = async || {
        publisher.render(&c.state, None).await.unwrap();
        let config = edge.config(None).await.2;
        let networks = config["unifi"]["networks"].as_array().unwrap();
        let redirect = networks.iter().find(|n| n["network"] == "lan").unwrap()["redirect"].clone();
        let lease = lease_now(&edge).await;
        let sent = assignment(&edge, lease["id"].as_str().unwrap()).await;
        let of = |id: &str| {
            sent["networks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|n| n["id"] == id)
                .cloned()
        };
        let profile = of("lan").map_or(Value::Null, |n| n["profile"].clone());
        (redirect, profile)
    };
    let (on, off) = (json!(true), json!(false));
    assert_eq!(lan_now().await, (on.clone(), json!("home")));

    manual_feed(&c, "large", json!({})).await;
    save(&c, "large", "||late.example^\n").await;
    let bundle = json!({"id": "large", "name": "large", "feeds": [{"feed": "large"}]});
    put_entity(&c, "bundles", "large", bundle).await;
    let head = build(&c, "large").await.unwrap();
    resize_bundle(&c, &head, 1 << 40).await;
    let late = json!({"id": "late", "name": "late", "block": ["large"]});
    put_entity(&c, "profiles", "late", late).await;
    assert_eq!(lan_now().await, (on.clone(), json!("home")));
    assert!(publisher.served(&edge.id).1.held.is_some());

    remove(&lan).await;
    assert_eq!(lan_now().await, (off.clone(), Value::Null));
    lan = bind(&c, &edge, network("lan", "home")).await;
    assert_eq!(lan_now().await, (on.clone(), json!("home")), "set again");

    // The held config lacks this one.
    remove(&lan).await;
    assert_eq!(lan_now().await, (off.clone(), Value::Null));
    lan = bind(&c, &edge, network("lan", "late")).await;
    assert_eq!(lan_now().await, (off.clone(), Value::Null));

    // It has the LAN's, but the assignment waits for another network's.
    remove(&lan).await;
    assert_eq!(lan_now().await, (off.clone(), Value::Null));
    let mut moved = network("iot", "late");
    moved["id"] = iot["id"].clone();
    bind(&c, &edge, moved).await;
    lan = bind(&c, &edge, network("lan", "home")).await;
    assert_eq!(lan_now().await, (off.clone(), Value::Null));

    // The current one goes out near the end of the older one's lease.
    connect(&c, &edge, json!({"refresh_s": 60, "max_age_s": 900})).await;
    assert_eq!(lan_now().await, (on.clone(), json!("home")));
    for (profile, redirect) in [("late", &off), ("none", &on)] {
        remove(&lan).await;
        assert_eq!(lan_now().await, (off.clone(), Value::Null));
        lan = bind(&c, &edge, network("lan", profile)).await;
        assert_eq!(lan_now().await, (redirect.clone(), json!(profile)));
    }
    // A client gets the profile the edge lacks by a group.
    remove(&lan).await;
    assert_eq!(lan_now().await, (off.clone(), Value::Null));
    let mut grouped = read("r2", time.now(), true, "Emma");
    grouped["site"]["groups"][0]["name"] = json!("Picket:Default:late");
    post_read(&c, &edge, &grouped).await;
    bind(&c, &edge, network("lan", "home")).await;
    assert_eq!(lan_now().await, (off, json!("home")));

    resize_bundle(&c, &head, 1).await;
    assert_eq!(lan_now().await, (on, json!("home")), "the hold's end");
    assert!(publisher.served(&edge.id).1.held.is_none());
}

/// While core holds an edge's config, an assignment naming a profile that config lacks waits: the
/// previous one stays, unrenewed, and the status says why. Near the end of its lease the current
/// one goes out, so the edge's other networks keep their DNS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_assignment_waits_for_a_held_configs_missing_profile() {
    use common::bundles::{build, manual_feed, resize_bundle, save};
    let (c, edge, _) = setup(json!({"refresh_s": 60, "max_age_s": 86400})).await;
    let publisher = &c.state.edges.publisher;
    let observed = Timestamp::now() - jiff::SignedDuration::from_secs(850);
    post_read(&c, &edge, &read("r1", observed, true, "Emma")).await;
    let network = |object: &str, profile: &str| json!({"object": object, "profile": profile});
    bind(&c, &edge, network("iot", "kids")).await;
    let lan = bind(&c, &edge, network("lan", "home")).await;
    let home = |a: &Value| a["networks"][0]["profile"] == "home" && a["networks"][1]["profile"] == "kids";
    let (before, _) = assigned(&edge, home).await;
    assert_eq!(edge_status(&c, &edge).await["waiting"], Value::Null);

    manual_feed(&c, "large", json!({})).await;
    save(&c, "large", "||late.example^\n").await;
    let bundle = json!({"id": "large", "name": "large", "feeds": [{"feed": "large"}]});
    put_entity(&c, "bundles", "large", bundle).await;
    let head = build(&c, "large").await.unwrap();
    resize_bundle(&c, &head, 1 << 40).await;
    let late = json!({"id": "late", "name": "late", "block": ["large"]});
    put_entity(&c, "profiles", "late", late).await;
    let mut moved = network("lan", "late");
    moved["id"] = lan["id"].clone();
    bind(&c, &edge, moved).await;
    // A newer read renews the lease of the current assignment only.
    post_read(&c, &edge, &read("r2", Timestamp::now(), true, "Emma")).await;
    publisher.render(&c.state, None).await.unwrap();
    assert_eq!(lease_now(&edge).await, before);
    let status = edge_status(&c, &edge).await;
    let held = publisher.served(&edge.id).1.held.unwrap();
    assert_eq!(status["waiting"]["profiles"], json!(["late"]), "{status}");
    assert_eq!(status["waiting"]["reason"], held.message.to_string());
    common::bundles::rename(&c, "bundles", "large", "All of it").await;
    let status = edge_status(&c, &edge).await;
    let reason = status["waiting"]["reason"].as_str().unwrap();
    assert!(reason.starts_with("Bundle All of it doesn't fit"), "{reason}");
    let before_lease: picket_api::unifi::AssignmentLease = serde_json::from_value(before.clone()).unwrap();
    let handover = picket_core::unifi::handover_at(&before_lease, 86400);
    let until = Timestamp::from_second(handover).unwrap();
    assert_eq!(status["waiting"]["previous_until"], picket_core::util::ts(&until));

    // The shorter lifetime ends the previous lease within a minute.
    connect(&c, &edge, json!({"refresh_s": 60, "max_age_s": 900})).await;
    publisher.render(&c.state, None).await.unwrap();
    let (_, sent) = assigned(&edge, |a| a["networks"][0]["profile"] == "late").await;
    assert_eq!(sent["networks"][1]["profile"], "kids");
    let status = edge_status(&c, &edge).await;
    assert_eq!(status["waiting"]["previous_until"], Value::Null, "{status}");
    assert_eq!(status["waiting"]["profiles"], json!(["late"]));

    resize_bundle(&c, &head, 1).await;
    publisher.render(&c.state, None).await.unwrap();
    assert!(edge.config(None).await.2["profiles"]["late"].is_object());
    assert_eq!(edge_status(&c, &edge).await["waiting"], Value::Null);
}

/// Writes need a complete read; they go to their edge alone, leave its
/// manifest once it reports them, and are verified by a read that shows them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_are_accepted_by_the_controller_then_verified_by_a_read() {
    let (c, e1, e2) = setup(json!({})).await;
    connect(&c, &e2, json!({})).await;
    let g1 = generation(&c, &e1).await;
    let rename = json!({"rename_client": {"mac": MAC2, "name": "Printer"}});
    assert_error(
        post_write(&c, &e1, &g1, rename.clone()).await,
        StatusCode::CONFLICT,
        "stale_read",
    );
    post_read(&c, &e1, &read("r3", Timestamp::now(), true, "Emma")).await;
    let (st, v) = post_write(
        &c,
        &e1,
        &g1,
        json!({"create_group": {"kind": "client_group", "name": "Picket:Default:kids"}}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (st, w) = post_write(&c, &e1, &g1, rename).await;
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
    // Made two seconds ago by the edge's clock: the read below started after it.
    hb["applied"] = json!({"controller_writes": {id.clone(): {"state": "accepted", "at": Timestamp::now().as_second() - 2}}});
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
    let mut r = read("r4", Timestamp::now(), true, "Emma");
    r["site"]["clients"][1]["name"] = json!("Printer");
    post_read(&c, &e1, &r).await;
    let (_, l) = get(&c, "/unifi/writes").await;
    assert_eq!(l[0]["state"], "verified", "{l}");
    assert_eq!(l[0]["verified_read"], "r4");
    assert_eq!(l[0]["edge"], e1.id.as_str());
    assert_eq!(
        l[0]["activation"].as_array().unwrap().len(),
        1,
        "the edge it was written for: {l}"
    );
    let (_, l2) = get(&c, &format!("/unifi/writes?edge={}", e2.id)).await;
    assert_eq!(l2, json!([]), "another edge's writes are its own");
}

/// The lease in `edge`'s manifest now, if any.
async fn lease_now(edge: &FakeEdge) -> Value {
    edge.manifest(None).await.2["assignment"].clone()
}

/// The lease in `edge`'s manifest and its assignment, once that assignment satisfies `f`.
async fn assigned(edge: &FakeEdge, f: impl Fn(&Value) -> bool) -> (Value, Value) {
    let mut retry = common::wait::Retry::new(
        Duration::from_secs(60),
        Duration::from_millis(10),
        Duration::from_millis(100),
    );
    loop {
        let l = lease_now(edge).await;
        if let Some(id) = l["id"].as_str() {
            let a = assignment(edge, id).await;
            if f(&a) {
                return (l, a);
            }
        }
        assert!(retry.again().await, "no such assignment: {l}");
    }
}

/// Acceptance (#729): putting another console in the controller's place, with
/// the same site and object ids, never reissues the old assignment or its permissions: the
/// snapshots go with the old controller, a read made under it is refused, and a binding made
/// under it grants nothing until an operator confirms it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_controller_inherits_nothing() {
    let (c, e1, _e2) = setup(json!({})).await;
    let old = generation(&c, &e1).await;
    post_read(&c, &e1, &read("r1", Timestamp::now(), true, "Emma")).await;
    let lan = bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    let (l1, _) = assigned(&e1, |a| {
        a["networks"][0]["profile"] == "home" && a["clients"].as_array().is_some_and(|c| !c.is_empty())
    })
    .await;
    assert!(!l1.is_null());
    // A write asked under the old controller.
    request_write(
        &c,
        &e1,
        json!({"rename_client": {"mac": MAC2, "name": "Printer"}}),
    )
    .await;

    // Another console, the same site and object ids.
    connect(
        &c,
        &e1,
        json!({"url": "https://192.168.1.2", "pin_sha256": OTHER_PIN}),
    )
    .await;
    let new = generation(&c, &e1).await;
    assert_ne!(new, old);
    // Check after the new console configuration has reached the edge.
    until("the new controller generation", || async {
        e1.config(None).await.2["unifi"]["controller"]["generation"] == new
    })
    .await;
    assert!(lease_now(&e1).await.is_null());
    let status = edge_status(&c, &e1).await;
    assert_eq!(status["site"]["freshness"], "missing", "{status}");
    assert!(status["last_read"].is_null(), "{status}");
    // The old write isn't sent to the new console.
    assert!(e1.manifest(None).await.2["requests"]["controller_writes"].is_null());
    // A read made under the old controller, arriving late, is refused.
    let mut late = read("r2", Timestamp::now(), true, "Emma");
    late["generation"] = json!(old);
    assert_error(
        post_read_as(&e1, &late).await,
        StatusCode::CONFLICT,
        "stale_generation",
    );
    // The new console's read: the old bindings grant nothing, and its own group names apply.
    let (st, v) = post_read(&c, &e1, &read("r3", Timestamp::now(), true, "Emma")).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    let l2 = lease(&e1, None).await;
    let a2 = assignment(&e1, l2["id"].as_str().unwrap()).await;
    assert!(a2["networks"][0]["profile"].is_null(), "{a2}");
    assert_eq!(a2["clients"][0]["profiles"], json!(["kids"]), "{a2}");
    let (_, bindings) = get(&c, &format!("/unifi/bindings?edge={}", e1.id)).await;
    assert!(
        bindings
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["state"] == "controller_changed"),
        "{bindings}"
    );
    // A form opened on the previous console cannot authorise the replacement.
    let confirm = |generation: &str| {
        json!({"upsert": [{"id": lan["id"], "generation": generation, "edge": e1.id,
            "object": "lan", "profile": "home"}]})
    };
    for res in [
        save_bindings(&c, confirm(&old)).await,
        post_write(
            &c,
            &e1,
            &old,
            json!({"rename_client": {"mac": MAC2, "name": "Printer"}}),
        )
        .await,
    ] {
        assert_error(res, StatusCode::CONFLICT, "controller_changed");
    }
    // An operator confirms the network's binding: it applies again.
    let (st, v) = save_bindings(&c, confirm(&generation(&c, &e1).await)).await;
    assert_eq!((st, &v[0]["state"]), (StatusCode::OK, &json!("active")), "{v}");
    let (l3, _) = assigned(&e1, |a| a["networks"][0]["profile"] == "home").await;
    // Changing only the refresh period keeps the controller and what it said.
    connect(
        &c,
        &e1,
        json!({"url": "https://192.168.1.2", "pin_sha256": OTHER_PIN, "refresh_s": 120}),
    )
    .await;
    assert_eq!(generation(&c, &e1).await, new);
    assert_eq!(lease_now(&e1).await["id"], l3["id"]);
}

/// A read that reaches core before the edge reports its write still verifies it once the report
/// comes (no wait for the next periodic read), and a write shows active on an edge only while it
/// applies an unexpired assignment from a read that still shows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_before_the_report_verifies_the_write_and_activation_is_proven() {
    let (c, e1, _e2) = setup(json!({})).await;
    // Every heartbeat stored: this test sends two on one session.
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let earlier = Timestamp::from_second(Timestamp::now().as_second() - 30).unwrap();
    post_read(&c, &e1, &read("r1", earlier, true, "Emma")).await;
    let rename = |mac: &str, name: &str| json!({"rename_client": {"mac": mac, "name": name}});
    let w = request_write(&c, &e1, rename(MAC2, "Printer")).await;
    let id = w["id"].as_str().unwrap().to_owned();
    let w = request_write(&c, &e1, rename(MAC1, "Ella")).await;
    let id2 = w["id"].as_str().unwrap().to_owned();
    // The edge made the first write two seconds ago and read straight after: the read reaches
    // core before the report. The second it reports made after that read started: the read
    // shows the name, but can't prove the write.
    let now = Timestamp::now().as_second();
    let observed = Timestamp::now();
    let mut r = read("r2", observed, true, "Ella");
    r["site"]["clients"][1]["name"] = json!("Printer");
    post_read(&c, &e1, &r).await;
    let (_, l) = get(&c, "/unifi/writes").await;
    assert!(
        l.as_array().unwrap().iter().all(|w| w["state"] == "requested"),
        "not reported yet: {l}"
    );
    let (mut ws, _) = e1.session(hello("b1")).await;
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["applied"] = json!({"controller_writes": {
        id.clone(): {"state": "accepted", "at": now - 2},
        id2.clone(): {"state": "accepted", "at": now + 5}
    }});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let write = |l: &Value, id: &str| {
        l.as_array()
            .unwrap()
            .iter()
            .find(|w| w["id"] == id)
            .cloned()
            .unwrap_or_default()
    };
    until("the write verified by the read that came first", || async {
        let (_, l) = get(&c, "/unifi/writes").await;
        write(&l, &id)["state"] == "verified" && write(&l, &id)["verified_read"] == "r2"
    })
    .await;
    let (_, l) = get(&c, "/unifi/writes").await;
    assert_eq!(write(&l, &id2)["state"], "accepted", "{l}");
    assert!(
        write(&l, &id)["activation"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["active"] == false),
        "no edge applies it yet: {l}"
    );
    // Core asks the edge for a read to prove the second.
    until("a refresh request for the second write", || async {
        e1.manifest(None).await.2["requests"]["controller_refresh"] == id2.as_str()
    })
    .await;
    // The edge applies the assignment issued now, from the read that verified the first: active.
    until("e1 receives the lease from r2", || async {
        lease_now(&e1).await["observed_at"] == observed.as_second()
    })
    .await;
    let l1 = lease_now(&e1).await;
    let mut hb1 = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb1["have"] = json!({"assignment": l1});
    send(&mut ws, json!({"type": "heartbeat", "data": hb1})).await;
    let active = |l: &Value, edge: &str| {
        write(l, &id)["activation"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["edge"] == edge && a["active"] == true)
    };
    until("active on e1", || async {
        let (_, l) = get(&c, "/unifi/writes").await;
        active(&l, &e1.id)
    })
    .await;
    // A later read that no longer shows it (renamed back in UniFi): not active, though still
    // verified by the read that did.
    let mut back = read("r3", Timestamp::now(), true, "Ella");
    back["site"]["clients"][1]["name"] = json!("Old");
    post_read(&c, &e1, &back).await;
    let (_, l) = get(&c, "/unifi/writes").await;
    assert_eq!(write(&l, &id)["state"], "verified");
    assert!(!active(&l, &e1.id), "{l}");
}

/// One check of the integration, as the edge watcher makes it.
async fn check(c: &common::Core) {
    let model = c.state.config.model().await.unwrap();
    picket_core::unifi::watch(&c.state, &model).await.unwrap();
}

/// The writes `edge` is asked to make now: their ids by what they do.
async fn asked(c: &common::Core, edge: &FakeEdge) -> Vec<(String, Value)> {
    let e = edge.id.clone();
    let l = c
        .state
        .db
        .read(move |t| {
            Ok::<_, picket_core::CoreError>(picket_core::unifi::listed_writes(t, &e, Timestamp::now())?)
        })
        .await
        .unwrap();
    l.into_iter()
        .map(|w| (w.id, serde_json::to_value(w.op).unwrap()))
        .collect()
}

/// A `unifi_read_failed` raised by a rejected complete read (`capability_lost` or
/// `empty_networks`) stays open for complete reads that don't show the controller works again:
/// one older than or equal to the snapshot, one Core already has, and one Core stores but that is
/// no newer than the rejection. Only a stored read newer than the rejection resolves it (#1431).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_newer_stored_read_resolves_a_rejected_read() {
    for code in ["capability_lost", "empty_networks"] {
        let (c, e1, _e2) = setup(json!({})).await;
        let now = Timestamp::now();
        let at = |s: i64| now - jiff::SignedDuration::from_secs(s);
        let good = |id: &str, t: Timestamp| read(id, t, true, "Emma");
        let open = async || {
            let (_, a) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
            a["items"].as_array().cloned().unwrap_or_default()
        };
        let still_open = async |what: &str| {
            let items = open().await;
            assert_eq!(
                items.len(),
                1,
                "{code}: {what} must leave the alert open: {items:?}"
            );
            assert_eq!(items[0]["details"]["code"], code, "{code}: {what}: {items:?}");
            assert_eq!(items[0]["count"], 1, "{code}: {what} raised it again: {items:?}");
        };
        let post = async |r: &Value, stored: bool, what: &str| {
            let (st, v) = post_read(&c, &e1, r).await;
            assert_eq!(
                (st, &v["stored"]),
                (StatusCode::OK, &json!(stored)),
                "{code}: {what}: {v}"
            );
        };

        post(&good("r1", at(600)), true, "the first snapshot").await;
        let mut rejected = good("r-rej", at(300));
        if code == "capability_lost" {
            rejected["capabilities"]["groups"] = json!(false);
            rejected["site"]["groups"] = json!([]);
            rejected["site"]["clients"][0]["groups"] = json!([]);
        } else {
            rejected["site"]["networks"] = json!([]);
        }
        post(&rejected, false, "the rejection").await;
        still_open("the rejection").await;

        post(&good("r-old", at(700)), false, "a read older than the snapshot").await;
        still_open("a read older than the snapshot").await;
        post(&good("r-same", at(600)), false, "a read as old as the snapshot").await;
        still_open("a read as old as the snapshot").await;
        post(&good("r1", at(600)), false, "the snapshot's read again").await;
        still_open("the snapshot's read again").await;
        post(&rejected, false, "the rejection again").await;
        still_open("the rejection again").await;
        // Newer than the snapshot, so stored, but older than the rejection.
        post(
            &good("r-between", at(400)),
            true,
            "a read between snapshot and rejection",
        )
        .await;
        still_open("a read between snapshot and rejection").await;
        // Newer than the snapshot it now holds, so stored, but as old as the rejection.
        post(&good("r-tie", at(300)), true, "a read as old as the rejection").await;
        still_open("a read as old as the rejection").await;

        post(&good("r-new", at(100)), true, "a read newer than the rejection").await;
        assert_eq!(
            open().await,
            Vec::<Value>::new(),
            "{code}: a newer stored read resolves it"
        );
    }
}

/// A client's or device's profiles are set through Picket's own groups, on a recent read's role
/// and capabilities, and only for an existing client, device and profile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn profiles_are_set_through_pickets_groups() {
    let (c, e1, _e2) = setup(json!({})).await;
    post_read(&c, &e1, &read("r1", Timestamp::now(), true, "Emma")).await;
    let write = async |op: Value| {
        let g = generation(&c, &e1).await;
        post_write(&c, &e1, &g, op).await
    };
    let set = |mac: &str, profile: &str| json!({"set_profiles": {"mac": mac, "profile": profile}});
    assert_error(write(set(MAC2, "home")).await, StatusCode::CONFLICT, "not_ready");
    for op in [set("aa:00:00:00:00:77", "kids"), set(MAC2, "nope")] {
        let (st, v) = write(op).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    }
    let v = request_write(&c, &e1, set(MAC2, "kids")).await;
    assert_eq!(
        v["op"],
        json!({"set_profiles": {"kind": "client_group", "mac": MAC2, "profile": "kids", "allowed": []}})
    );
    let (_, clients) = get(&c, &format!("/unifi/clients?edge={}", e1.id)).await;
    assert_eq!(clients[0]["profiles"], json!(["kids"]), "{clients}");
    assert_eq!(clients[0]["allowed"], json!([]));
    // A read without client groups: the snapshot that had them stays, and group writes wait.
    let mut no_groups = read("r2", Timestamp::now(), true, "Emma");
    no_groups["capabilities"]["groups"] = json!(false);
    no_groups["site"]["groups"] = json!([]);
    no_groups["site"]["clients"][0]["groups"] = json!([]);
    let (st, v) = post_read(&c, &e1, &no_groups).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(false)), "{v}");
    let (_, alerts) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
    assert_eq!(
        alerts["items"][0]["details"]["code"], "capability_lost",
        "{alerts}"
    );
    // A read that then fails on the controller (still starting after a reboot) neither raises
    // nor resolves it (#1410): the refusal stays until a complete read arrives.
    let mut refused = read("r3", Timestamp::now(), false, "Emma");
    refused["error"] = json!({"code": "unreachable", "detail": "connection refused"});
    let (st, _) = post_read(&c, &e1, &refused).await;
    assert_eq!(st, StatusCode::OK);
    let (_, alerts) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
    assert_eq!(alerts["items"].as_array().map(Vec::len), Some(1), "{alerts}");
    assert_eq!(
        alerts["items"][0]["details"]["code"], "capability_lost",
        "{alerts}"
    );
    assert_eq!(alerts["items"][0]["count"], 1, "{alerts}");
    assert_error(
        write(set(MAC2, "kids")).await,
        StatusCode::CONFLICT,
        "unsupported",
    );
}

/// A profile deleted while the edge makes its groups: the ids come after the delete, and they go.
#[tokio::test]
async fn groups_made_as_their_profile_is_deleted_are_deleted() {
    let (c, e1, _e2) = setup(json!({})).await;
    post_read(&c, &e1, &read("r1", Timestamp::now(), true, "Emma")).await;
    check(&c).await;
    let making: Vec<(String, Value)> = asked(&c, &e1)
        .await
        .into_iter()
        .filter(|(_, o)| o["create_group"]["name"].as_str().unwrap().ends_with(":kids"))
        .collect();
    assert_eq!(making.len(), 3, "{making:?}");
    request_write(&c, &e1, json!({"set_profiles": {"mac": MAC2, "profile": "kids"}})).await;
    let setting = async || {
        asked(&c, &e1)
            .await
            .iter()
            .any(|(_, o)| o.get("set_profiles").is_some())
    };
    assert!(setting().await);
    let (st, v) = send_ui(&c, Method::DELETE, "/profiles/kids", None).await;
    assert!(st.is_success(), "{v}");
    assert!(!setting().await, "no one is given it any more");

    let at = Timestamp::now().as_second() - 2;
    let mut done = serde_json::Map::new();
    let mut shown = read("r2", Timestamp::now(), true, "Emma");
    for (n, (id, o)) in making.iter().enumerate() {
        let (object, made) = (format!("new-{n}"), &o["create_group"]);
        done.insert(
            id.clone(),
            json!({"state": "verified", "at": at, "created": object}),
        );
        let list = if made["kind"] == "device_tag" {
            "tags"
        } else {
            "groups"
        };
        let l = shown["site"][list].as_array_mut().unwrap();
        l.push(json!({"id": object, "name": made["name"], "members": []}));
    }
    let mut hi = hello("b1");
    hi["applied"] = json!({"controller_writes": done});
    let (_ws, _) = e1.session(hi).await;
    let (st, v) = post_read(&c, &e1, &shown).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    check(&c).await;
    let mut gone: Vec<String> = asked(&c, &e1)
        .await
        .iter()
        .filter_map(|(_, o)| o["delete_group"]["id"].as_str().map(str::to_owned))
        .collect();
    gone.sort();
    assert_eq!(gone, ["g-kids", "new-0", "new-1", "new-2"]);

    // One renamed to no profile's name is no longer deleted, so it is reported.
    let mut renamed = read("r3", Timestamp::now(), true, "Emma");
    renamed["site"] = shown["site"].take();
    renamed["site"]["groups"][0]["name"] = json!("Picket:Default:kidz");
    post_read(&c, &e1, &renamed).await;
    check(&c).await;
    let (_, alerts) = get(&c, "/alerts?kind=unifi_profile_object&state=open").await;
    let names: Vec<&Value> = alerts["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| &a["details"]["name"])
        .collect();
    assert_eq!(names, [&json!("Picket:Default:kidz")], "{alerts}");
    assert!(
        alerts["items"][0]["title"]
            .as_str()
            .is_some_and(|t| t.starts_with("Edge e1:") && !t.contains(&e1.id)),
        "unifi_profile_object title must use edge display name: {alerts}"
    );
}

/// UniFi keeps the client record of a device adopted later: its row shows what its tags give it,
/// since those are what DNS goes by and a change replaces.
#[tokio::test]
async fn the_client_record_of_a_unifi_device_shows_its_tags() {
    let (c, e1, _e2) = setup(json!({})).await;
    let mac = "dd:00:00:00:00:01";
    let mut r = read("r1", Timestamp::now(), true, "Emma");
    let site = &mut r["site"];
    site["clients"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "c-9", "mac": mac, "name": "Old name"}));
    site["tags"] = json!([{"id": "t-9", "name": "Picket:Allow:kids", "members": [mac]}]);
    let (st, v) = post_read(&c, &e1, &r).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    for list in ["clients", "devices"] {
        let (_, rows) = get(&c, &format!("/unifi/{list}")).await;
        let row = rows.as_array().unwrap().iter().find(|x| x["mac"] == mac).unwrap();
        assert_eq!(
            (&row["profiles"], &row["allowed"]),
            (&json!([]), &json!(["kids"])),
            "{list}"
        );
    }
    let (_, usage) = get(&c, "/unifi/profile-usage?profile=kids").await;
    let tagged = usage[0]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["mac"] == mac)
        .unwrap();
    assert_eq!(tagged["name"], "Gateway");
}

/// A group Picket made for one profile and someone renamed for another goes with the second.
#[tokio::test]
async fn a_renamed_group_is_deleted_with_the_profile_it_names() {
    let (c, e1, _e2) = setup(json!({})).await;
    post_read(&c, &e1, &read("r1", Timestamp::now(), true, "Emma")).await;
    check(&c).await;
    let kids = json!({"create_group": {"kind": "client_group", "name": "Picket:Allow:kids"}});
    let (id, _) = asked(&c, &e1)
        .await
        .into_iter()
        .find(|(_, o)| *o == kids)
        .unwrap();
    let mut hi = hello("b1");
    let at = Timestamp::now().as_second() - 2;
    hi["applied"] = json!({"controller_writes": {id: {"state": "verified", "at": at, "created": "x"}}});
    let (_ws, _) = e1.session(hi).await;
    let mut r = read("r2", Timestamp::now(), true, "Emma");
    let groups = r["site"]["groups"].as_array_mut().unwrap();
    groups.push(json!({"id": "x", "name": "Picket:Allow:home", "members": []}));
    post_read(&c, &e1, &r).await;
    for p in ["home", "kids"] {
        let (st, v) = send_ui(&c, Method::DELETE, &format!("/profiles/{p}"), None).await;
        assert!(st.is_success(), "{v}");
    }
    check(&c).await;
    let delete = json!({"delete_group": {"kind": "client_group", "id": "x", "name": "Picket:Allow:home"}});
    let all = asked(&c, &e1).await;
    assert!(all.iter().any(|(_, o)| *o == delete), "{all:?}");
}

/// Every profile gets its groups and tags without being asked for, each once; a deleted profile's
/// are deleted by their ids, and one made again keeps them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_profile_gets_its_groups_and_tags_and_a_deleted_one_loses_them() {
    let (c, e1, _e2) = setup(json!({})).await;
    // Nothing is asked before a read.
    check(&c).await;
    assert_eq!(asked(&c, &e1).await, []);

    post_read(&c, &e1, &read("r1", Timestamp::now(), true, "Emma")).await;
    check(&c).await;
    let first = asked(&c, &e1).await;
    let names = |l: &[(String, Value)], op: &str| {
        let mut v: Vec<String> = l
            .iter()
            .filter_map(|(_, o)| o.get(op))
            .map(|o| format!("{} {}", o["kind"].as_str().unwrap(), o["name"].as_str().unwrap()))
            .collect();
        v.sort();
        v
    };
    let mut all: Vec<String> = Vec::new();
    for p in ["default", "home", "kids"] {
        for role in ["Default", "Allow"] {
            for kind in ["client_group", "device_tag"] {
                all.push(format!("{kind} Picket:{role}:{p}"));
            }
        }
    }
    for kind in ["client_group", "device_tag"] {
        all.push(format!("{kind} Picket:Default:none"));
    }
    all.retain(|n| n != "client_group Picket:Default:kids");
    all.sort();
    assert_eq!(names(&first, "create_group"), all, "all but the one it has");
    // Asked once, while they wait.
    check(&c).await;
    assert_eq!(asked(&c, &e1).await, first);

    // The edge made them, and a read shows them all: nothing left to do.
    let complete = |id: &str| {
        let mut r = read(id, Timestamp::now(), true, "Emma");
        let mut lists = [vec![], vec![]];
        for p in ["default", "home", "kids"] {
            for role in ["Default", "Allow"] {
                let name = format!("Picket:{role}:{p}");
                for (list, prefix) in lists.iter_mut().zip(["g", "t"]) {
                    let held = prefix == "g" && name == "Picket:Default:kids";
                    let (id, members) = if held {
                        ("g-kids".to_owned(), vec![MAC1])
                    } else {
                        (format!("{prefix}-{role}-{p}"), vec![])
                    };
                    list.push(json!({"id": id, "name": name, "members": members}));
                }
            }
        }
        for (list, prefix) in lists.iter_mut().zip(["g", "t"]) {
            list.push(
                json!({"id": format!("{prefix}-Default-none"), "name": "Picket:Default:none", "members": []}),
            );
        }
        let [groups, tags] = lists;
        r["site"]["groups"] = json!(groups);
        r["site"]["tags"] = json!(tags);
        r
    };
    let (mut ws, _) = e1.session(hello("b1")).await;
    let ack = |l: &[(String, Value)], result: Value| {
        let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
        let done: serde_json::Map<String, Value> =
            l.iter().map(|(id, _)| (id.clone(), result.clone())).collect();
        hb["applied"] = json!({"controller_writes": done});
        json!({"type": "heartbeat", "data": hb})
    };
    let before = Timestamp::now().as_second() - 2;
    send(&mut ws, ack(&first, json!({"state": "verified", "at": before}))).await;
    until("the creations acknowledged", || async {
        asked(&c, &e1).await.is_empty()
    })
    .await;
    let (st, v) = post_read(&c, &e1, &complete("r2")).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    check(&c).await;
    assert_eq!(asked(&c, &e1).await, []);
    let (_, usage) = get(&c, "/unifi/profile-usage?profile=kids").await;
    let objects = usage[0]["objects"].as_array().unwrap();
    assert_eq!(objects.len(), 4, "{usage}");
    assert!(objects.iter().all(|o| o["state"] == "ready"), "{usage}");
    assert_eq!(
        usage[0]["members"],
        json!([{"edge": e1.id, "kind": "client_group", "role": "profile", "mac": MAC1, "id": "c-1", "name": "Emma"}])
    );

    // Editing a profile's DNS name keeps its UniFi objects and members on its internal id and
    // schedules no controller writes.
    put_entity(
        &c,
        "profiles",
        "kids",
        json!({"id": "kids", "dns_name": "children", "name": "kids"}),
    )
    .await;
    check(&c).await;
    assert_eq!(asked(&c, &e1).await, []);
    let (_, usage_after) = get(&c, "/unifi/profile-usage?profile=kids").await;
    assert_eq!(usage_after, usage);

    // Deleted with a member: its four objects go, by id.
    let (st, v) = send_ui(&c, Method::DELETE, "/profiles/kids", None).await;
    assert!(st.is_success(), "{v}");
    check(&c).await;
    let gone = asked(&c, &e1).await;
    let mut ids: Vec<&str> = gone
        .iter()
        .map(|(_, o)| o["delete_group"]["id"].as_str().unwrap())
        .collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        ["g-Allow-kids", "g-kids", "t-Allow-kids", "t-Default-kids"],
        "{gone:?}"
    );
    let (_, alerts) = get(&c, "/alerts?kind=unifi_profile_object&state=open").await;
    assert_eq!(alerts["items"], json!([]), "going isn't untracked: {alerts}");
    // Made again before they went: they are its again, and the edge is no longer asked.
    put_entity(&c, "profiles", "kids", json!({"id": "kids", "name": "kids"})).await;
    assert_eq!(asked(&c, &e1).await, []);
    check(&c).await;
    assert_eq!(asked(&c, &e1).await, []);
    let (st, v) = send_ui(&c, Method::DELETE, "/profiles/kids", None).await;
    assert!(st.is_success(), "{v}");
    // A read without them ends it; the record goes, so one of that name made by hand later is
    // only reported.
    let mut back = hello("b2");
    back["applied"] = ack(&gone, json!({"state": "verified", "at": before}))["data"]["applied"].clone();
    let (_ws, _) = e1.session(back).await;
    let mut without = complete("r3");
    for list in ["groups", "tags"] {
        let l = without["site"][list].as_array_mut().unwrap();
        l.retain(|g| !g["name"].as_str().unwrap().ends_with(":kids"));
    }
    without["site"]["clients"][0]["groups"] = json!([]);
    post_read(&c, &e1, &without).await;
    check(&c).await;
    until("no deletion left", || async { asked(&c, &e1).await.is_empty() }).await;
    let mut typed = without.clone();
    typed["read_id"] = json!("r4");
    let t = picket_api::time::format_micros(&Timestamp::now());
    (typed["started_at"], typed["observed_at"]) = (json!(t), json!(t));
    let groups = typed["site"]["groups"].as_array_mut().unwrap();
    groups.push(json!({"id": "g-typed", "name": "Picket:Default:kids", "members": []}));
    post_read(&c, &e1, &typed).await;
    check(&c).await;
    assert_eq!(asked(&c, &e1).await, []);
    let (_, alerts) = get(&c, "/alerts?kind=unifi_profile_object&state=open").await;
    assert_eq!(alerts["items"][0]["details"]["id"], "g-typed", "{alerts}");
}

/// A group with a name like Picket's that is no profile's is only reported, until it is renamed
/// or gone; and so is a change of Picket's own that failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_untracked_group_and_a_failed_change_are_reported() {
    let (c, e1, _e2) = setup(json!({})).await;
    let with = |id: &str, name: &str| {
        let mut r = read(id, Timestamp::now(), true, "Emma");
        let groups = r["site"]["groups"].as_array_mut().unwrap();
        groups.push(json!({"id": "g-typo", "name": name, "members": [MAC2]}));
        r["site"]["clients"][1]["groups"] = json!(["g-typo"]);
        r
    };
    let open = || async {
        let (_, v) = get(&c, "/alerts?kind=unifi_profile_object&state=open").await;
        v["items"].as_array().unwrap().clone()
    };
    post_read(&c, &e1, &with("r1", "picket:default:Kids")).await;
    check(&c).await;
    let alerts = open().await;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let d = &alerts[0]["details"];
    assert_eq!(
        (&d["edge"], &d["kind"], &d["id"], &d["name"], &d["reason"]),
        (
            &json!(e1.id),
            &json!("client_group"),
            &json!("g-typo"),
            &json!("picket:default:Kids"),
            &json!("untracked")
        )
    );
    // Renamed to another name of no profile: the same alert names it as it is now.
    post_read(&c, &e1, &with("r1b", "Picket:Default:Kidz")).await;
    check(&c).await;
    let renamed = open().await;
    assert_eq!(renamed.len(), 1, "{renamed:?}");
    assert_eq!(renamed[0]["details"]["name"], "Picket:Default:Kidz");
    assert_eq!(
        (&renamed[0]["id"], &renamed[0]["count"]),
        (&alerts[0]["id"], &json!(1))
    );
    let (_, clients) = get(&c, &format!("/unifi/clients?edge={}", e1.id)).await;
    assert_eq!(clients[1]["profiles"], json!([]), "{clients}");
    assert!(
        asked(&c, &e1)
            .await
            .iter()
            .all(|(_, o)| o.get("create_group").is_some()),
        "it is neither merged nor deleted"
    );
    post_read(&c, &e1, &with("r2", "Children")).await;
    check(&c).await;
    assert_eq!(open().await, Vec::<Value>::new());

    // The controller refuses one creation: reported, and not asked again at once.
    let (id, op) = asked(&c, &e1).await.remove(0);
    let (mut ws, _) = e1.session(hello("b1")).await;
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["applied"] = json!({"controller_writes": {id: {"state": "failed", "at": 1, "error": {"code": "http_500", "detail": "no"}}}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("the failure", || async {
        !asked(&c, &e1).await.iter().any(|(_, o)| *o == op)
    })
    .await;
    check(&c).await;
    let alerts = open().await;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0]["details"]["name"], op["create_group"]["name"]);
    assert_eq!(alerts[0]["details"]["error"]["code"], "http_500");
    assert!(!asked(&c, &e1).await.iter().any(|(_, o)| *o == op));
}

/// An edge opens at most 20 alerts about its groups. Those open stay while their group does, whatever
/// new problem comes before them; one whose group is gone closes and leaves its room to another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_untracked_groups_than_alerts_close_none_that_still_holds() {
    let time = picket_core::clock::ManualTime::new();
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let shown = |n: std::ops::Range<u32>| n.map(|i| format!("g-{i:02}")).collect::<Vec<_>>();
    let open_with = async |read_id: &str, ids: Vec<String>| {
        time.advance(Duration::from_secs(1));
        let mut r = read(read_id, time.now(), true, "Emma");
        let groups = r["site"]["groups"].as_array_mut().unwrap();
        groups.extend(
            ids.iter()
                .map(|id| json!({"id": id, "name": format!("Picket:Default:x{id}"), "members": []})),
        );
        let (st, v) = post_read(&c, &e1, &r).await;
        assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
        check(&c).await;
        let (_, v) = get(&c, "/alerts?kind=unifi_profile_object&state=open&limit=100").await;
        let mut open: Vec<String> = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["details"]["id"].as_str().unwrap().to_owned())
            .collect();
        open.sort();
        open
    };
    let first = shown(5..25);
    assert_eq!(open_with("r1", first.clone()).await, first);
    assert_eq!(
        open_with("r2", shown(0..25)).await,
        first,
        "five more, all listed before"
    );
    let mut left = vec!["g-01".to_owned()];
    left.extend(shown(5..24));
    assert_eq!(
        open_with("r3", shown(1..24)).await,
        left,
        "the last one is gone, so one that waited has its alert"
    );
}

/// Alerts about groups that are no profile's leave room for a change of Picket's own that fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_change_is_reported_beside_many_untracked_groups() {
    let time = picket_core::clock::ManualTime::new();
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    time.advance(Duration::from_secs(1));
    let mut r = read("r1", time.now(), true, "Emma");
    let groups = r["site"]["groups"].as_array_mut().unwrap();
    groups.extend(
        (0..25).map(
            |i| json!({"id": format!("g-{i:02}"), "name": format!("Picket:Default:x{i}"), "members": []}),
        ),
    );
    let (st, v) = post_read(&c, &e1, &r).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    let open = async || {
        check(&c).await;
        let (_, v) = get(&c, "/alerts?kind=unifi_profile_object&state=open&limit=100").await;
        let details = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["details"].clone());
        details.partition::<Vec<Value>, _>(|d| d["reason"] == "untracked")
    };
    let (untracked, failed) = open().await;
    assert_eq!((untracked.len(), failed.len()), (20, 0));

    let (id, op) = asked(&c, &e1).await.remove(0);
    let (mut ws, _) = e1.session(hello("b1")).await;
    let mut hb = heartbeat("b1", time.now(), 1000, 0);
    hb["applied"] = json!({"controller_writes": {id: {"state": "failed", "at": 1, "error": {"code": "http_500", "detail": "no"}}}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("the failure", || async {
        !asked(&c, &e1).await.iter().any(|(_, o)| *o == op)
    })
    .await;
    let (still, failed) = open().await;
    assert_eq!(still, untracked, "those open stay, and no more open");
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0]["name"], op["create_group"]["name"]);
}

const GONE: &str = "aa:00:00:00:00:09";
const OPEN: &str = "&state=open";

/// [`read`] by an admin's key now, whose `groups` (of `g-kids` and `g-tv`) also list [`GONE`],
/// which has no client record. Client 1 is offline, and client 2 (in `g-tv`) has no id.
fn read_with_gone(read_id: &str, groups: &[&str]) -> Value {
    let mut r = read(read_id, Timestamp::now(), true, "Emma");
    let site = &mut r["site"];
    site["clients"][0]["active"] = json!(false);
    site["clients"][1]["groups"] = json!(["g-tv"]);
    if !groups.is_empty() {
        let gone = json!({"mac": GONE, "groups": groups, "group_only": true});
        site["clients"].as_array_mut().unwrap().push(gone);
    }
    let members = |id: &str, known: &str| match groups.contains(&id) {
        true => json!([known, GONE]),
        false => json!([known]),
    };
    site["groups"] = json!([
        {"id": "g-kids", "name": "Picket:Default:kids", "members": members("g-kids", MAC1)},
        {"id": "g-tv", "name": "TV", "members": members("g-tv", MAC2)}
    ]);
    r
}

/// The alerts about group members without a client record, `filter`ed (`&state=open`).
async fn without_client(c: &common::Core, filter: &str) -> Vec<Value> {
    let q = format!("/alerts?kind=unifi_member_without_client{filter}");
    get(c, &q).await.1["items"].as_array().unwrap().clone()
}

/// A group member without a saved or active record is an alert once two complete reads in a row
/// find none, not a listed client. Failed reads change nothing; the alert follows the memberships
/// and ends with the last one, or with a record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_member_without_a_record_is_an_alert_not_a_client() {
    let (c, e1, _) = setup(json!({})).await;
    let post = async |r: Value| {
        let (st, v) = post_read(&c, &e1, &r).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v["stored"].as_bool().unwrap()
    };
    let failed = |id: &str, groups: &[&str]| {
        let mut r = read_with_gone(id, groups);
        r["complete"] = json!(false);
        r["error"] = json!({"code": "timeout", "detail": ""});
        r
    };
    let both = ["g-kids", "g-tv"];

    // Gone in one read and back in the next: never raised, however the reads between them fail.
    assert!(post(read_with_gone("r1", &both)).await);
    assert!(!post(failed("r2", &both)).await);
    assert!(without_client(&c, OPEN).await.is_empty());
    assert!(post(read_with_gone("r3", &[])).await);
    assert!(post(read_with_gone("r4", &both)).await);
    assert!(without_client(&c, "").await.is_empty());

    assert!(post(read_with_gone("r5", &both)).await);
    assert!(post(read_with_gone("r6", &both)).await);
    let open = without_client(&c, OPEN).await;
    assert_eq!(open.len(), 1, "only the member without a record, once: {open:?}");
    let a = &open[0];
    assert_eq!(
        (&a["title"], &a["severity"], &a["area"], &a["edge"], &a["count"]),
        (
            &json!("UniFi group member has no client record"),
            &json!("warning"),
            &json!("health"),
            &json!(e1.id),
            &json!(1)
        ),
        "{a}"
    );
    let kids = json!({"id": "g-kids", "name": "Picket:Default:kids", "profile": "kids"});
    assert_eq!(a["details"]["mac"], GONE);
    assert_eq!(
        a["details"]["groups"],
        json!([kids, {"id": "g-tv", "name": "TV", "profile": null}])
    );

    // Not a client, though the group still gives it its profile; the offline one and the one
    // without an id are.
    let (_, clients) = get(&c, "/unifi/clients").await;
    let macs: Vec<_> = clients.as_array().unwrap().iter().map(|c| &c["mac"]).collect();
    assert_eq!(macs, [MAC1, MAC2]);
    assigned(&e1, |a| {
        let mut clients = a["clients"].as_array().into_iter().flatten();
        clients.any(|c| c["mac"] == GONE && c["profiles"] == json!(["kids"]))
    })
    .await;

    // A failed read that no longer lists it ends nothing; a complete one takes a group off.
    assert!(!post(failed("r7", &[])).await);
    assert_eq!(without_client(&c, OPEN).await, open);
    assert!(post(read_with_gone("r8", &["g-kids"])).await);
    let now = without_client(&c, OPEN).await;
    assert_eq!(
        (&now[0]["id"], &now[0]["details"]["groups"]),
        (&a["id"], &json!([kids]))
    );

    // Resolved by hand while it lasts, it is raised again, as the same alert.
    let (st, _) = send_ui(&c, Method::POST, &format!("/alerts/{}/resolve", a["id"]), None).await;
    assert_eq!(st, StatusCode::OK);
    let (_, writes) = get(&c, "/unifi/writes").await;
    assert_eq!(writes, json!([]), "resolving changes nothing in UniFi");
    assert!(post(read_with_gone("r9", &["g-kids"])).await);
    assert_eq!(without_client(&c, OPEN).await[0]["id"], a["id"]);

    // The record returns, and the client is listed; then it goes again, and so does its last group.
    let mut back = read_with_gone("r10", &["g-kids"]);
    back["site"]["clients"][2]["group_only"] = json!(false);
    assert!(post(back).await);
    assert!(without_client(&c, OPEN).await.is_empty());
    assert_eq!(get(&c, "/unifi/clients").await.1.as_array().unwrap().len(), 3);
    for id in ["r11", "r12"] {
        assert!(without_client(&c, OPEN).await.is_empty());
        assert!(post(read_with_gone(id, &["g-kids"])).await);
    }
    assert_eq!(without_client(&c, OPEN).await.len(), 1);
    // Under a new key, a read without client groups doesn't show the membership gone.
    put_secret(&c, "unifi_key", "k-456").await;
    let mut no_groups = read("no-groups", Timestamp::now(), true, "Emma");
    no_groups["capabilities"]["groups"] = json!(false);
    no_groups["site"]["groups"] = json!([]);
    no_groups["site"]["clients"][0]["groups"] = json!([]);
    assert!(post(no_groups).await);
    assert_eq!(without_client(&c, OPEN).await.len(), 1);
    assert!(post(read_with_gone("r13", &[])).await);
    assert!(without_client(&c, OPEN).await.is_empty());
    assert_eq!(without_client(&c, "").await.len(), 1);
}

/// A membership left behind is removed by `remove_member`, from a group without a profile too, and only while the last complete read shows it. A failed removal leaves
/// its alert as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_membership_left_behind_is_removed_by_an_ordinary_write() {
    let (c, e1, _) = setup(json!({})).await;
    let both = ["g-kids", "g-tv"];
    let current = generation(&c, &e1).await;
    let write = async |op: Value| post_write(&c, &e1, &current, json!({"remove_member": op})).await;
    let remove = |mac: &str, group: &str| json!({"mac": mac, "group": group});
    assert_error(
        write(remove(GONE, "g-tv")).await,
        StatusCode::CONFLICT,
        "stale_read",
    );

    post_read(&c, &e1, &read_with_gone("r1", &both)).await;
    post_read(&c, &e1, &read_with_gone("r2", &both)).await;
    let before = without_client(&c, OPEN).await;
    assert_eq!(before.len(), 1);
    // A client with a record, and a group that doesn't list the member.
    for op in [remove(MAC2, "g-tv"), remove(GONE, "g-none")] {
        assert_error(write(op).await, StatusCode::CONFLICT, "membership_changed");
    }
    let (st, w) = write(remove(GONE, "g-tv")).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{w}");
    until("the removal in the manifest", || async {
        !e1.manifest(None).await.2["requests"]["controller_writes"].is_null()
    })
    .await;
    assert_eq!(
        e1.manifest(None).await.2["requests"]["controller_writes"][0]["op"]["remove_member"],
        json!({"mac": GONE, "group": "g-tv"})
    );

    let (mut ws, _) = e1.session(hello("b1")).await;
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    let error = json!({"code": "client_known", "detail": ""});
    hb["applied"] = json!({"controller_writes": {w["id"].as_str().unwrap(): {"state": "failed", "error": error,
        "at": Timestamp::now().as_second()}}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("the removal failed", || async {
        get(&c, "/unifi/writes").await.1[0]["state"] == "failed"
    })
    .await;
    assert_eq!(without_client(&c, OPEN).await, before);
    assert_eq!(write(remove(GONE, "g-tv")).await.0, StatusCode::ACCEPTED);
}

/// A controller that reports another site under the same settings is another controller: its
/// generation starts anew, the old site's snapshot goes, and its bindings wait for confirmation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_site_under_the_same_settings_starts_a_new_generation() {
    let (c, e1, _e2) = setup(json!({})).await;
    post_read(&c, &e1, &read("r1", Timestamp::now(), true, "Emma")).await;
    bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    let old = generation(&c, &e1).await;
    let mut other = read("r2", Timestamp::now(), true, "Emma");
    other["site"]["id"] = json!("s2");
    assert_error(
        post_read(&c, &e1, &other).await,
        StatusCode::CONFLICT,
        "stale_generation",
    );
    let new = generation(&c, &e1).await;
    assert_ne!(new, old);
    assert_eq!(edge_status(&c, &e1).await["site"]["freshness"], "missing");
    // Read again under the new generation: stored, and the old binding grants nothing.
    let (st, v) = post_read(&c, &e1, &other).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    assert_eq!(edge_status(&c, &e1).await["site"]["id"], "s2");
    let (_, bindings) = get(&c, "/unifi/bindings").await;
    assert_eq!(bindings[0]["state"], "controller_changed", "{bindings}");
}

/// Reads whose two sides of a membership disagree, that list an object twice, or that give an
/// object an id the controller couldn't have issued, are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inconsistent_reads_are_refused() {
    let (c, e1, _e2) = setup(json!({})).await;
    let mut stale = read("r1", Timestamp::now(), true, "Emma");
    stale["site"]["groups"][0]["members"] = json!([]);
    assert_error(
        post_read(&c, &e1, &stale).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid",
    );
    let mut twice = read("r2", Timestamp::now(), true, "Emma");
    let n = twice["site"]["networks"][0].clone();
    twice["site"]["networks"].as_array_mut().unwrap().push(n);
    let (st, _) = post_read(&c, &e1, &twice).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    for list in ["clients", "devices"] {
        let mut bad = read("r5", Timestamp::now(), true, "Emma");
        bad["site"][list][0]["id"] = json!("not/an id");
        let (st, _) = post_read(&c, &e1, &bad).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{list}");
    }
    // A complete read without its site isn't one either.
    let mut siteless = read("r3", Timestamp::now(), true, "Emma");
    siteless.as_object_mut().unwrap().remove("site");
    let (st, _) = post_read(&c, &e1, &siteless).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let status = edge_status(&c, &e1).await;
    assert_eq!(status["site"]["freshness"], "missing", "{status}");
    // A controller with more than one site: the edge says so, and nothing is stored.
    let mut multi = read("r4", Timestamp::now(), false, "Emma");
    multi.as_object_mut().unwrap().remove("site");
    multi["error"] =
        json!({"code": "multi_site_unsupported", "detail": "the controller lists more than one site"});
    let (st, v) = post_read(&c, &e1, &multi).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(false)), "{v}");
    let status = edge_status(&c, &e1).await;
    assert_eq!(
        status["last_read"]["error"]["code"], "multi_site_unsupported",
        "{status}"
    );
    // It raises `edge_unifi_controller` on the edge's condition, not `unifi_read_failed`
    // too (#1410): one alert per cause.
    let (_, alerts) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
    assert_eq!(alerts["items"], json!([]), "{alerts}");
}

/// After a read reports more than one site, nothing new is written until a supported read
/// completes, even when later reads fail for another reason; the snapshot keeps its lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_wait_for_a_supported_read_after_a_multi_site_one() {
    let (c, e1, _e2) = setup(json!({})).await;
    post_read(&c, &e1, &read("r1", Timestamp::now(), true, "Emma")).await;
    let write = async |name: &str| {
        let g = generation(&c, &e1).await;
        post_write(&c, &e1, &g, json!({"rename_client": {"mac": MAC2, "name": name}})).await
    };
    assert_eq!(write("A").await.0, StatusCode::ACCEPTED);
    assert_eq!(edge_status(&c, &e1).await["ready"], true);
    let failed = |id: &str, code: &str| {
        let mut r = read(id, Timestamp::now(), false, "Emma");
        r.as_object_mut().unwrap().remove("site");
        r["error"] = json!({"code": code, "detail": "read failed"});
        r
    };
    for (id, code) in [("r2", "multi_site_unsupported"), ("r3", "timeout")] {
        post_read(&c, &e1, &failed(id, code)).await;
        let (st, v) = write("B").await;
        assert_eq!(
            (st, v["error"]["code"].as_str()),
            (StatusCode::CONFLICT, Some("multi_site_unsupported")),
            "after {code}: {v}"
        );
        assert_eq!(edge_status(&c, &e1).await["ready"], false);
        assert_eq!(
            edge_status(&c, &e1).await["site"]["read_id"],
            "r1",
            "the snapshot stays"
        );
    }
    post_read(&c, &e1, &read("r4", Timestamp::now(), true, "Emma")).await;
    assert_eq!(edge_status(&c, &e1).await["ready"], true);
    assert_eq!(write("C").await.0, StatusCode::ACCEPTED);
}

/// An edge that reports an assignment conflict makes core ask it for a read of its own
/// controller (`requests.controller_refresh`), so a membership change that resolves it is seen
/// soon; another conflict moments later shares that request, and another edge's controller is
/// asked apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_assignment_conflict_asks_the_edge_for_one_refresh() {
    let time = picket_core::clock::ManualTime::new();
    let (c, e1, e2) = setup_at(json!({}), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    connect(&c, &e2, json!({})).await;
    post_read(&c, &e1, &read("r1", c.state.clock.now(), true, "Emma")).await;
    post_read(&c, &e2, &read("r2", c.state.clock.now(), true, "Emma")).await;
    assert!(e1.manifest(None).await.2["requests"]["controller_refresh"].is_null());
    let conflict = |mac: &str, at: Timestamp| {
        json!([{"kind": "unifi_assignment_conflict", "key": format!("group:{mac}"),
                "since": common::logs::ts(at)}])
    };
    let (mut ws1, _) = e1.session(hello("b1")).await;
    let t0 = c.state.clock.now();
    let mut hb = heartbeat("b1", t0, 1000, 0);
    hb["conditions"] = conflict(MAC1, t0);
    send(&mut ws1, json!({"type": "heartbeat", "data": hb})).await;
    until("a refresh request on the edge", || async {
        e1.manifest(None).await.2["requests"]["controller_refresh"].is_string()
    })
    .await;
    let asked = e1.manifest(None).await.2["requests"]["controller_refresh"].clone();
    // Another conflict on the edge within the retry window shares it.
    time.advance(Duration::from_secs(5));
    let t1 = c.state.clock.now();
    let mut hb = heartbeat("b1", t1, 1000, 0);
    hb["conditions"] = conflict(MAC2, t1);
    stored_heartbeat(&c, &e1, &mut ws1, json!({"type": "heartbeat", "data": hb})).await;
    assert_eq!(e1.manifest(None).await.2["requests"]["controller_refresh"], asked);
    assert!(
        e2.manifest(None).await.2["requests"]["controller_refresh"].is_null(),
        "another edge's controller isn't read for it"
    );
    // e2's own conflict, within e1's pause, asks e2's controller; e1's request stays.
    let (mut ws2, _) = e2.session(hello("b2")).await;
    let mut hb = heartbeat("b2", t1, 1000, 0);
    hb["conditions"] = conflict(MAC1, t1);
    send(&mut ws2, json!({"type": "heartbeat", "data": hb})).await;
    until("a refresh request on e2", || async {
        e2.manifest(None).await.2["requests"]["controller_refresh"].is_string()
    })
    .await;
    assert_eq!(e1.manifest(None).await.2["requests"]["controller_refresh"], asked);
    // Advancing past the standing-conflict interval asks e1 for a fresh read.
    time.advance(Duration::from_secs(60));
    let t2 = c.state.clock.now();
    let mut hb = heartbeat("b1", t2, 1000, 0);
    hb["conditions"] = conflict(MAC2, t1);
    stored_heartbeat(&c, &e1, &mut ws1, json!({"type": "heartbeat", "data": hb})).await;
    until("a new refresh request after the interval", || async {
        let cur = e1.manifest(None).await.2["requests"]["controller_refresh"].clone();
        cur.is_string() && cur != asked
    })
    .await;
}

/// A PNG of `side` pixels as its header says, which is all that core looks at.
fn png(side: u8) -> Vec<u8> {
    let mut png = hex::decode(concat!(
        "89504e470d0a1a0a0000000d4948445200000001000000010804000000b51c0c02",
        "0000000b4944415478da6364f80f00010501012718e3660000000049454e44ae426082"
    ))
    .unwrap();
    png[19] = side;
    png
}

fn digest(png: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(png))
}

fn picture(key: &str, png: &[u8]) -> Value {
    use base64::Engine as _;
    let data = base64::engine::general_purpose::STANDARD.encode(png);
    let version = json!({"file": format!("{key}.png"), "etag": "v1"});
    json!({"model": key, "found": {"png": {"version": version, "data": data}}})
}

async fn post_pictures(c: &common::Core, edge: &FakeEdge, pictures: Value) {
    post_pictures_of(edge, &generation(c, edge).await, pictures).await;
}

async fn post_pictures_of(edge: &FakeEdge, generation: &str, pictures: Value) {
    let r = edge
        .http
        .post(edge.url(picket_api::edge_api::paths::UNIFI_PICTURES))
        .body(json!({"generation": generation, "pictures": pictures}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

/// Sends a read of a console with a device of each of `models`, and returns what core asks for.
async fn read_models(c: &common::Core, e: &FakeEdge, id: &str, network: &str, models: &[&str]) -> Vec<Value> {
    let mut body = read(id, c.state.clock.now(), true, "Guest");
    if !network.is_empty() {
        body["version"] = json!(network);
    }
    let gateway = body["site"]["devices"][0].clone();
    let devices = models.iter().enumerate().map(|(i, model)| {
        let mut d = gateway.clone();
        d["model"] = json!(model);
        if i > 0 {
            d["id"] = json!(format!("d-{i}x"));
            d["mac"] = json!(format!("dd:00:00:00:01:{i:02x}"));
            d["is_gateway"] = json!(false);
        }
        // What an edge says of an icon counts for nothing.
        d["icon"] = json!("f".repeat(64));
        d
    });
    body["site"]["devices"] = devices.collect();
    let (st, ack) = post_read(c, e, &body).await;
    assert_eq!((st, &ack["stored"]), (StatusCode::OK, &json!(true)), "{ack}");
    ack["pictures"].as_array().cloned().unwrap_or_default()
}

fn models(wanted: &[Value]) -> Vec<&str> {
    wanted.iter().map(|w| w["model"].as_str().unwrap()).collect()
}

/// The icons of `e`'s devices, by model.
async fn icons(c: &common::Core, e: &FakeEdge) -> BTreeMap<String, Value> {
    let (_, v) = get(c, "/unifi/devices").await;
    let of_edge = v
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["edge"] == e.id.as_str());
    of_edge
        .map(|d| (d["model"].as_str().unwrap().to_owned(), d["icon"].clone()))
        .collect()
}

/// Core asks an edge for its devices' pictures, keeps only those, and shows them from its own copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_pictures_come_from_the_console_through_its_edge() {
    let time = picket_core::clock::ManualTime::new();
    let (c, e, other) = setup_at(json!({}), &time).await;
    let dir = c.state.data_dir.join("unifi-icons");
    let wanted = read_models(&c, &e, "r1", "10.6", &["A", "B", "C"]).await;
    assert_eq!(models(&wanted), ["A", "B", "C"]);
    assert!(wanted[0].get("held").is_none());

    // Of another controller, not asked for, too large, no PNG; and from an edge that wasn't asked.
    let (a, big) = (png(64), png(130));
    connect(&c, &other, json!({"url": "https://other.example"})).await;
    post_pictures(&c, &other, json!([picture("A", &png(1))])).await;
    post_pictures_of(&e, "old", json!([picture("A", &png(1))])).await;
    let sent = json!([
        picture("A", &a),
        picture("B", &big),
        picture("C", b"<svg/>"),
        picture("D", &a)
    ]);
    post_pictures(&c, &e, sent).await;
    // Once each.
    post_pictures(&c, &e, json!([picture("A", &png(2))])).await;
    let files = || {
        let names = std::fs::read_dir(&dir).unwrap().map(|f| f.unwrap().file_name());
        names.map(|n| n.into_string().unwrap()).collect::<BTreeSet<_>>()
    };
    let hash = digest(&a);
    let one = BTreeSet::from(["index.json".to_owned(), format!("{hash}.png")]);
    assert_eq!(files(), one);

    // The next read shows it, and a device that is new is asked for at once.
    time.advance(Duration::from_secs(60));
    let wanted = read_models(&c, &e, "r2", "10.6", &["A", "B", "C", "D"]).await;
    assert_eq!(models(&wanted), ["D"]);
    let shown = icons(&c, &e).await;
    assert_eq!((&shown["A"], &shown["B"]), (&json!(hash), &Value::Null));

    let path = format!("/unifi/icons/{hash}");
    let image = || common::client().get(format!("{}/api/ui/v1{path}", c.base("http")));
    assert_eq!(image().send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
    // A browser image request has the session cookie but no custom UI header.
    let r = image().header("cookie", c.cookie()).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["content-type"], "image/png");
    assert_eq!(r.bytes().await.unwrap(), a);
    std::fs::write(dir.join(format!("{}.png", digest(&big))), &big).unwrap();
    let served = async |hash: &str| get(&c, &format!("/unifi/icons/{hash}")).await.0;
    assert_eq!(served(&digest(&big)).await, StatusCode::NOT_FOUND);
    std::fs::write(dir.join(format!("{hash}.png")), b"<svg/>").unwrap();
    assert_eq!(served(&hash).await, StatusCode::NOT_FOUND);
    assert_eq!(served("bad").await, StatusCode::NOT_FOUND);
}

/// Pictures that the edge never sends don't keep others from their turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_pictures_take_turns() {
    let time = picket_core::clock::ManualTime::new();
    let (c, e, _) = setup_at(json!({}), &time).await;
    let names: Vec<String> = (0..22).map(|i| format!("M{i:02}")).collect();
    let all: Vec<&str> = names.iter().map(String::as_str).collect();
    let wanted = read_models(&c, &e, "r1", "10.6", &all).await;
    assert_eq!(models(&wanted), all[..20]);
    time.advance(Duration::from_secs(3600));
    let wanted = read_models(&c, &e, "r2", "10.6", &all).await;
    assert_eq!(models(&wanted)[..2], ["M20", "M21"]);
}

/// A known picture is checked daily, one the console hasn't got only under another Network version,
/// and each console for itself. Pictures nothing names any more go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_pictures_are_checked_daily_and_dropped_when_unused() {
    let time = picket_core::clock::ManualTime::new();
    let (mut c, e, other) = setup_at(json!({}), &time).await;
    connect(&c, &other, json!({"url": "https://other.example"})).await;
    let hour = Duration::from_secs(3600);
    assert_eq!(read_models(&c, &e, "r1", "10.6", &["A", "B", "C"]).await.len(), 3);
    let none = |key: &str| json!({"model": key, "found": "none"});
    let (a1, a2) = (png(1), png(2));
    // C isn't answered: asked for again, but not at each read.
    post_pictures(&c, &e, json!([picture("A", &a1), none("B")])).await;
    time.advance(hour / 2);
    assert!(read_models(&c, &e, "r2", "", &["A", "B", "C"]).await.is_empty());
    time.advance(hour);
    assert_eq!(
        models(&read_models(&c, &e, "r3", "10.6", &["A", "B", "C"]).await),
        ["C"]
    );
    post_pictures(&c, &e, json!([none("C")])).await;
    // What one console hasn't got, another may have.
    assert_eq!(read_models(&c, &other, "o1", "11.0", &["A", "B"]).await.len(), 2);
    post_pictures(&c, &other, json!([none("A"), picture("B", &a1)])).await;
    time.advance(hour);
    read_models(&c, &other, "o2", "11.0", &["A", "B"]).await;
    assert_eq!(icons(&c, &e).await["A"], digest(&a1));
    assert_eq!(icons(&c, &other).await["A"], Value::Null);

    time.advance(hour * 24);
    c.session = common::new_session(&c.state);
    let wanted = read_models(&c, &e, "r4", "10.6", &["A", "B", "C"]).await;
    let held = json!([{"model": "A", "held": {"file": "A.png", "etag": "v1"}}]);
    assert_eq!(json!(wanted), held);
    // An answer that is no picture leaves the one there is, and core asks again later.
    post_pictures(&c, &e, json!([picture("A", b"<html>")])).await;
    time.advance(hour);
    let wanted = read_models(&c, &e, "r4b", "10.6", &["A", "B", "C"]).await;
    assert_eq!(json!(wanted), held);
    post_pictures(&c, &e, json!([{"model": "A", "found": "unchanged"}])).await;
    time.advance(hour * 2);
    c.session = common::new_session(&c.state);
    let wanted = read_models(&c, &e, "r5", "10.7", &["A", "B", "C"]).await;
    assert_eq!(models(&wanted), ["B", "C"], "another Network version");
    assert_eq!(icons(&c, &e).await["A"], digest(&a1));

    // A changed picture takes the old one's place; the old one stays while something names it.
    time.advance(hour * 24);
    c.session = common::new_session(&c.state);
    read_models(&c, &e, "r6", "10.7", &["A"]).await;
    post_pictures(&c, &e, json!([picture("A", &a2)])).await;
    time.advance(hour);
    read_models(&c, &e, "r7", "10.7", &["A"]).await;
    assert_eq!(icons(&c, &e).await["A"], digest(&a2));
    let held = |png: &[u8]| {
        c.state
            .data_dir
            .join(format!("unifi-icons/{}.png", digest(png)))
            .exists()
    };
    common::logs::run_retention(&c).await;
    assert!(held(&a1) && held(&a2), "the other console has the first");
    read_models(&c, &other, "o3", "11.0", &["A"]).await;
    let name = digest(&a1);
    c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO unifi_membership(generation, site_id, mac, at_ms, at, read_id, objects, icon, listed)
                 VALUES ('old', 's1', 'dd:00:00:00:00:09', ?1, ?2, 'r1', '', ?3, 1)",
                rusqlite::params![i64::MAX, "9999-01-01T00:00:00.000000Z", name],
            )
            .map_err(anyhow::Error::from)
        })
        .await
        .unwrap();
    common::logs::run_retention(&c).await;
    assert!(held(&a1), "the history shows it");
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM unifi_membership", [])
                .map_err(anyhow::Error::from)
        })
        .await
        .unwrap();
    common::logs::run_retention(&c).await;
    assert!(!held(&a1) && held(&a2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacing_credentials_in_place_suspends_controller_approvals() {
    let (c, e, _) = setup(json!({})).await;
    let store = |name: &str, pem: &str| json!({"id":"private", "name":name, "pem":pem, "mozilla_roots":true});
    put_entity(&c, "trust-stores", "private", store("A", "")).await;
    connect(
        &c,
        &e,
        json!({"url": "https://console.example", "trust_store":"private"}),
    )
    .await;
    let old = generation(&c, &e).await;
    post_read(&c, &e, &read("r1", Timestamp::now(), true, "Emma")).await;
    bind(&c, &e, json!({"object":"lan","profile":"home"})).await;
    put_entity(&c, "trust-stores", "private", store("B", "")).await;
    assert_eq!(old, generation(&c, &e).await);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["console.example".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    put_entity(&c, "trust-stores", "private", store("B", &cert.pem())).await;
    let new = generation(&c, &e).await;
    assert_ne!(old, new);
    assert!(get(&c, "/unifi/networks").await.1.as_array().unwrap().is_empty());
    post_read(&c, &e, &read("r2", Timestamp::now(), true, "Emma")).await;
    assert_eq!(
        get(&c, "/unifi/bindings").await.1[0]["state"],
        "controller_changed"
    );
    put_secret(&c, "unifi_key", "replacement").await;
    assert_ne!(new, generation(&c, &e).await);
    assert!(get(&c, "/unifi/networks").await.1.as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Network policies: DNS redirection and destination access per network

async fn policies(c: &common::Core, q: &str) -> Vec<Value> {
    let (st, v) = get(c, &format!("/unifi/network-policies{q}")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    v.as_array().unwrap().clone()
}

fn row<'a>(rows: &'a [Value], edge: &str, network: &str) -> &'a Value {
    rows.iter()
        .find(|r| r["edge"] == edge && r["network"] == network)
        .unwrap_or_else(|| panic!("no row {edge}/{network}: {rows:?}"))
}

/// `PUT unifi/network-policies` of a change that started from the policy stored now.
async fn send_policy_put(
    c: &common::Core,
    edge: &str,
    generation: &str,
    policy: Value,
) -> (StatusCode, Value) {
    let base = policies(c, &format!("?edge={edge}"))
        .await
        .into_iter()
        .find(|r| r["network"] == policy["network"])
        .map_or_else(|| json!({"network": policy["network"]}), |r| r["policy"].clone());
    send_policy_from(c, edge, generation, base, policy).await
}

/// `PUT unifi/network-policies` of a change that started from `base`.
async fn send_policy_from(
    c: &common::Core,
    edge: &str,
    generation: &str,
    base: Value,
    policy: Value,
) -> (StatusCode, Value) {
    send_ui(
        c,
        Method::PUT,
        "/unifi/network-policies",
        Some(json!({"edge": edge, "generation": generation, "base": base, "policy": policy})),
    )
    .await
}

async fn put_policy(c: &common::Core, edge: &str, generation: &str, policy: Value) -> Value {
    let (st, v) = send_policy_put(c, edge, generation, policy).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    v
}

async fn update_edge(c: &common::Core, id: &str, def: &picket_core::config::model::EdgeDef) {
    c.state
        .config
        .apply(
            EntityKind::Edge,
            Op::Update(id.to_owned(), serde_json::to_value(def).unwrap()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
}

/// The edge's NAT requests for its controller now.
async fn nat_requests(e: &FakeEdge) -> (Vec<Value>, Vec<Value>) {
    let m = e.manifest(None).await.2;
    let list = |k: &str| m["requests"][k].as_array().cloned().unwrap_or_default();
    (list("controller_nat"), list("controller_nat_rules"))
}

/// The network-policies API end to end: every network listed with what it can take;
/// one policy changed on one edge through the edge's config checks, leaving the other edge's
/// alone; a network redirected while it has a DNS profile; the edge's own intents following only reports of its controller generation in force
/// that name the network's gateway address; NAT results and outstanding cleanup shown and
/// dismissed as allowed; stale or wrong requests refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_policies_are_listed_changed_and_followed() {
    let (c, e1, e2) = setup(json!({})).await;
    let (id1, id2) = (e1.id.clone(), e2.id.clone());
    // Every heartbeat stored: this test sends several in a row.
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    // An edge without a controller has no rows; nor does one before any read of its controller.
    assert!(policies(&c, &format!("?edge={id2}")).await.is_empty());
    connect(&c, &e2, json!({})).await;
    let rows = policies(&c, &format!("?edge={id2}")).await;
    assert!(rows.is_empty(), "no snapshot, no networks: {rows:?}");
    let mut r = read("r1", Timestamp::now(), true, "Emma");
    r["capabilities"]["nat"] = json!(true);
    post_read(&c, &e1, &r).await;
    r["read_id"] = json!("r1b");
    post_read(&c, &e2, &r).await;
    let g = generation(&c, &e2).await;
    let g1 = generation(&c, &e1).await;

    let rows = policies(&c, "").await;
    assert_eq!(rows.len(), 4, "lan and iot on both edges: {rows:?}");
    let lan2 = row(&rows, &id2, "lan");
    assert_eq!(lan2["name"], "LAN");
    assert_eq!(lan2["generation"], g.as_str());
    assert_eq!(
        (&lan2["editable"], &lan2["redirect"]),
        (&json!(true), &json!(false))
    );
    assert!(lan2["reason"].is_null(), "{lan2}");
    assert!(lan2["status"].is_null() && lan2["nat"].as_array().unwrap().is_empty());
    assert_eq!(policies(&c, &format!("?edge={id1}")).await.len(), 2);
    let (st, _) = get(&c, "/unifi/network-policies?edge=nope").await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Stale or wrong requests change nothing.
    let monitor = json!({"network": "lan", "destination": "monitor"});
    for (generation, policy, code) in [
        ("0000000000000000", monitor.clone(), "controller_changed"),
        (g1.as_str(), monitor.clone(), "controller_changed"),
        (
            g.as_str(),
            json!({"network": "gone", "destination": "monitor"}),
            "object_missing",
        ),
    ] {
        assert_error(
            send_policy_put(&c, &id2, generation, policy).await,
            StatusCode::CONFLICT,
            code,
        );
    }

    // Nor does one for an edge whose stored settings can't be read: it would drop what they set.
    let intent = async |raw: Option<String>| {
        let id = id2.clone();
        c.state
            .db
            .write(move |db| {
                let was: String =
                    db.query_row("SELECT intent_json FROM edges WHERE id = ?1", [&id], |r| r.get(0))?;
                if let Some(raw) = raw {
                    db.execute("UPDATE edges SET intent_json = ?2 WHERE id = ?1", [&id, &raw])?;
                }
                Ok::<_, anyhow::Error>(was)
            })
            .await
            .unwrap()
    };
    let readable = intent(Some("{broken".into())).await;
    assert_error(
        send_policy_put(&c, &id2, &g, monitor.clone()).await,
        StatusCode::CONFLICT,
        "intent_unreadable",
    );
    assert_eq!(intent(Some(readable)).await, "{broken", "never rewritten");

    // e2's LAN gets a policy, which redirects nothing: only e2's config changes.
    let v = put_policy(&c, &id2, &g, monitor).await;
    assert_eq!(
        (&v["policy"]["destination"], &v["redirect"]),
        (&json!("monitor"), &json!(false))
    );
    let m = c.state.config.model().await.unwrap();
    assert_eq!(m.edges[&id2].settings.unifi.networks.len(), 1);
    assert!(
        m.edges[&id1].settings.unifi.networks.is_empty(),
        "the other edge is untouched"
    );
    common::wait::settled(&c).await;
    assert!(nat_requests(&e2).await.0.is_empty());

    // A policy that is back at the defaults isn't kept.
    let kept = async || {
        let model = c.state.config.model().await.unwrap();
        let networks = &model.edges[&id2].settings.unifi.networks;
        networks.iter().map(|p| p.network.clone()).collect::<Vec<_>>()
    };
    put_policy(&c, &id2, &g, json!({"network": "iot", "destination": "monitor"})).await;
    assert_eq!(kept().await, ["lan", "iot"]);
    put_policy(&c, &id2, &g, json!({"network": "iot"})).await;
    assert_eq!(kept().await, ["lan"]);

    // With a DNS profile, e2 gets the intent for its own controller.
    let lan = bind(&c, &e2, json!({"object": "lan", "profile": "home"})).await;
    until("the intent in e2's manifest", || async {
        nat_requests(&e2).await.0.len() == 1
    })
    .await;
    let (intents, rules) = nat_requests(&e2).await;
    let key = picket_api::unifi_nat::nat_key(&id2, "lan", picket_api::unifi_nat::Family::Ipv4);
    assert_eq!(intents[0]["key"], key.as_str());
    assert_eq!(intents[0]["generation"], g.as_str());
    assert_eq!(intents[0]["edge"], id2.as_str());
    assert!(intents[0]["site"].is_null(), "no site to name");
    assert!(intents[0]["target"].is_null(), "no proven listener yet");
    assert!(rules.is_empty());
    assert!(
        nat_requests(&e1).await.0.is_empty(),
        "only the edge whose network it is"
    );

    // e2 reports its LAN: a target of another generation, then one that isn't the gateway
    // address, are never used; the proven gateway listener is.
    let (mut ws2, _) = e2.session(hello("b2")).await;
    let report = |generation: &str, target: &str, dns: &str| {
        let mut hb = heartbeat("b2", Timestamp::now(), 1000, 0);
        hb["unifi_networks"] = json!([{"network": "lan", "generation": generation, "redirect": true, "destination": "monitor",
            "interface": "br0", "families": [{"family": "ipv4", "dns": dns, "target": target,
            "destination": "off"}]}]);
        json!({"type": "heartbeat", "data": hb})
    };
    stored_heartbeat(
        &c,
        &e2,
        &mut ws2,
        report("0000000000000000", "192.168.1.1:53", "redirect"),
    )
    .await;
    assert!(
        nat_requests(&e2).await.0[0]["target"].is_null(),
        "wrong-generation target must be rejected before the next report"
    );
    stored_heartbeat(&c, &e2, &mut ws2, report(&g, "192.168.1.9:53", "redirect")).await;
    assert!(nat_requests(&e2).await.0[0]["target"].is_null());
    // A new target doesn't wait for the interval between stored heartbeats: the redirect has to
    // follow it, and DNS fails until then.
    let hub = &c.state.edges.hub;
    hub.set_heartbeat_interval(Duration::from_secs(600));
    send(&mut ws2, report(&g, "192.168.1.1:5353", "redirect")).await;
    until("the proven target", || async {
        nat_requests(&e2).await.0[0]["target"] == "192.168.1.1:5353"
    })
    .await;
    hub.set_heartbeat_interval(Duration::ZERO);
    let rows = policies(&c, &format!("?edge={id2}")).await;
    let lan2 = row(&rows, &id2, "lan");
    assert_eq!(lan2["status"]["families"][0]["dns"], "redirect", "{lan2}");
    assert_eq!(lan2["status"]["interface"], "br0");

    // The helper goes away: e2 says so, and the target stays (the redirect fails closed).
    let mut hb = heartbeat("b2", Timestamp::now(), 1000, 0);
    let away = json!([{"network": "lan", "generation": g, "redirect": true, "destination": "monitor",
        "families": [{"family": "ipv4", "dns": "unavailable",
        "dns_reason": "the firewall helper is unreachable", "destination": "off"}]}]);
    hb["unifi_networks"] = away.clone();
    stored_heartbeat(&c, &e2, &mut ws2, json!({"type": "heartbeat", "data": hb})).await;
    until("the helper's absence shown", || async {
        row(&policies(&c, &format!("?edge={id2}")).await, &id2, "lan")["status"]["families"][0]["dns"]
            == "unavailable"
    })
    .await;
    assert_eq!(nat_requests(&e2).await.0[0]["target"], "192.168.1.1:5353");

    // The edge reports the rule it made, and an older one of another network's it can't prove
    // gone, with its networks as every heartbeat carries them.
    let now = Timestamp::now().as_second();
    let mut hb = heartbeat("b2", Timestamp::now(), 1000, 0);
    hb["unifi_networks"] = away;
    hb["applied"] = json!({
        "controller_nat": {key.clone(): {"state": "verified", "key": key, "generation": g, "family": "ipv4",
            "target": nat_requests(&e2).await.0[0]["target"], "rule_id": "aaaaaaaaaaaaaaaaaaaaaaaa", "marker": "0123456789abcdef", "at": now}},
        "controller_nat_rules": {
            "0123456789abcdef": {"marker": "0123456789abcdef", "key": key, "generation": g, "edge": id2,
                "network": "lan", "family": "ipv4", "rule_id": "aaaaaaaaaaaaaaaaaaaaaaaa",
                "state": "owned", "at": now},
            "fedcba9876543210": {"marker": "fedcba9876543210", "key": "k-old", "generation": "g-old", "edge": id2,
                "network": "old", "family": "ipv4", "rule_id": "bbbbbbbbbbbbbbbbbbbbbbbb",
                "state": "unproven", "error": {"code": "unproven", "detail": "not on this controller"}, "at": now}
        }
    });
    stored_heartbeat(&c, &e2, &mut ws2, json!({"type": "heartbeat", "data": hb})).await;
    until("both rules listed to the edge", || async {
        nat_requests(&e2).await.1.len() == 2
    })
    .await;
    assert!(nat_requests(&e1).await.1.is_empty(), "not to another edge");
    let (_, rules) = nat_requests(&e2).await;
    let flag = |m: &str| {
        rules.iter().find(|r| r["marker"] == m).unwrap()["remove"]
            .as_bool()
            .unwrap_or(false)
    };
    assert!(!flag("0123456789abcdef"), "its intent wants it");
    assert!(flag("fedcba9876543210"), "no intent wants it");
    let rows = policies(&c, "").await;
    let lan2 = row(&rows, &id2, "lan");
    let nat = lan2["nat"].as_array().unwrap();
    assert_eq!(nat.len(), 1, "{lan2}");
    assert_eq!(nat[0]["state"], "verified");
    let left = row(&rows, &id2, "old");
    assert_eq!(left["editable"], false);
    assert_eq!(left["nat"][0]["state"], "cleanup_pending");
    assert_eq!(left["nat"][0]["marker"], "fedcba9876543210");

    // Verification of the same rule key at a different port says nothing about this listener.
    let moved = nat[0]["target"].as_str().unwrap().replace(":5353", ":5354");
    stored_heartbeat(&c, &e2, &mut ws2, report(&g, &moved, "missing")).await;
    let changed = policies(&c, "").await;
    assert_eq!(row(&changed, &id2, "lan")["nat"], json!([]));

    // Dismissing: Picket's own rule is refused, the unproven one goes.
    assert_error(
        send_ui(
            &c,
            Method::DELETE,
            "/unifi/network-policies/cleanup/0123456789abcdef",
            None,
        )
        .await,
        StatusCode::CONFLICT,
        "still_owned",
    );
    let (st, _) = send_ui(
        &c,
        Method::DELETE,
        "/unifi/network-policies/cleanup/fedcba9876543210",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    until("the dismissed rule gone", || async {
        nat_requests(&e2).await.1.len() == 1
    })
    .await;
    assert!(!policies(&c, "").await.iter().any(|r| r["network"] == "old"));

    // No DNS profile: the intent goes and the rule is marked for removal, shown as cleanup until
    // the edge reads it back as gone.
    let (st, v) = save_bindings(&c, json!({"delete": [lan["id"]]})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    until("the removal asked for", || async {
        let (i, r) = nat_requests(&e2).await;
        i.is_empty() && r.len() == 1 && r[0]["remove"] == true
    })
    .await;
    let lan2 = row(&policies(&c, &format!("?edge={id2}")).await, &id2, "lan").clone();
    assert_eq!(lan2["nat"].as_array().unwrap().len(), 1, "{lan2}");
    assert_eq!(lan2["nat"][0]["state"], "cleanup_pending");
    let mut hb = heartbeat("b2", Timestamp::now(), 1000, 0);
    hb["applied"] = json!({"controller_nat_rules": {"0123456789abcdef": {"marker": "0123456789abcdef", "key": key,
        "generation": g, "edge": id2, "network": "lan", "family": "ipv4",
        "rule_id": "aaaaaaaaaaaaaaaaaaaaaaaa", "state": "removed", "at": now}}});
    stored_heartbeat(&c, &e2, &mut ws2, json!({"type": "heartbeat", "data": hb})).await;
    until("the rule forgotten", || async {
        nat_requests(&e2).await.1.is_empty()
    })
    .await;
    assert!(
        row(&policies(&c, &format!("?edge={id2}")).await, &id2, "lan")["nat"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // Another edge's report of the rule never brings it back.
    let (mut ws1, _) = e1.session(hello("b1")).await;
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["applied"] = json!({"controller_nat_rules": {"0123456789abcdef": {"marker": "0123456789abcdef", "key": key,
        "generation": g, "edge": id2, "network": "lan", "family": "ipv4",
        "rule_id": "aaaaaaaaaaaaaaaaaaaaaaaa", "state": "owned", "at": now}}});
    stored_heartbeat(&c, &e1, &mut ws1, json!({"type": "heartbeat", "data": hb})).await;
    assert!(nat_requests(&e2).await.1.is_empty());
}

/// A new controller generation (here the API key's secret reference changing) suspends every
/// network policy and DNS profile until an operator confirms each again: the edge gets them off,
/// no NAT intent is sent (even once a fresh read
/// shows the same networks and the edge proves a target), and Picket's rule stays listed, not
/// removed. Neither an unrelated save of the edge nor its settings saved directly confirm
/// anything; a `PUT` of the policy under the new generation does, for that network alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_controller_suspends_network_policies_until_confirmed() {
    let (c, _e1, e2) = setup(json!({})).await;
    let id2 = e2.id.clone();
    connect(&c, &e2, json!({})).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let mut r = read("r1", Timestamp::now(), true, "Emma");
    r["capabilities"]["nat"] = json!(true);
    post_read(&c, &e2, &r).await;
    let g = generation(&c, &e2).await;
    let lan = json!({"network": "lan", "destination": "enforce"});
    let iot = json!({"network": "iot", "destination": "monitor"});
    let binding = bind(&c, &e2, json!({"object": "lan", "profile": "home"})).await;
    let v = put_policy(&c, &id2, &g, lan.clone()).await;
    assert!(v["suspended"].is_null(), "{v}");
    put_policy(&c, &id2, &g, iot.clone()).await;
    until("the LAN's intent", || async {
        nat_requests(&e2).await.0.len() == 1
    })
    .await;
    // The edge reports the rule it made for the LAN.
    let key = picket_api::unifi_nat::nat_key(&id2, "lan", picket_api::unifi_nat::Family::Ipv4);
    let (mut ws2, _) = e2.session(hello("b2")).await;
    let mut hb = heartbeat("b2", Timestamp::now(), 1000, 0);
    hb["applied"] = json!({"controller_nat_rules": {"0123456789abcdef": {"marker": "0123456789abcdef",
        "key": key, "generation": g, "edge": id2, "network": "lan", "family": "ipv4",
        "rule_id": "aaaaaaaaaaaaaaaaaaaaaaaa", "state": "owned", "at": Timestamp::now().as_second()}}});
    stored_heartbeat(&c, &e2, &mut ws2, json!({"type": "heartbeat", "data": hb})).await;
    until("the rule listed", || async {
        nat_requests(&e2).await.1.len() == 1
    })
    .await;

    // The key's secret reference changes: a new generation, and a fresh read of the same ids.
    put_secret(&c, "unifi_key2", "k-456").await;
    connect(&c, &e2, json!({"api_key_secret": "unifi_key2"})).await;
    let g2 = generation(&c, &e2).await;
    assert_ne!(g2, g);
    let mut r = read("r2", Timestamp::now(), true, "Emma");
    r["capabilities"]["nat"] = json!(true);
    post_read(&c, &e2, &r).await;
    let suspended = |rows: &[Value], n: &str| row(rows, &id2, n)["suspended"].as_str().map(str::to_owned);
    until("both policies suspended", || async {
        let rows = policies(&c, &format!("?edge={id2}")).await;
        ["lan", "iot"]
            .iter()
            .all(|n| suspended(&rows, n).is_some_and(|s| s.contains("another controller")))
            && rows.iter().all(|r| r["generation"] == g2.as_str())
    })
    .await;
    let rows = policies(&c, &format!("?edge={id2}")).await;
    assert_eq!(
        row(&rows, &id2, "lan")["policy"]["destination"],
        "enforce",
        "kept as set"
    );
    let all_off = |cfg: &Value| {
        let n = cfg["unifi"]["networks"].as_array().cloned().unwrap_or_default();
        n.len() == 2
            && n.iter()
                .all(|p| p["redirect"] == false && p["destination"] == "off")
    };
    until("the edge gets them off", || async {
        all_off(&e2.config(None).await.2)
    })
    .await;
    let unchanged = || async {
        let (intents, rules) = nat_requests(&e2).await;
        intents.is_empty() && rules.len() == 1 && rules[0]["remove"] != true
    };
    until("no intent, the rule kept", unchanged).await;
    // The edge proves a target under the new generation: still nothing is sent.
    let mut hb = heartbeat("b2", Timestamp::now(), 1000, 0);
    hb["unifi_networks"] = json!([{"network": "lan", "generation": g2, "redirect": true,
        "destination": "enforce", "interface": "br0", "families": [{"family": "ipv4", "dns": "redirect",
        "target": "192.168.1.1:53", "destination": "off"}]}]);
    stored_heartbeat(&c, &e2, &mut ws2, json!({"type": "heartbeat", "data": hb})).await;
    // An unrelated save of the edge, then its settings saved directly with a policy changed.
    let mut def = c.state.config.model().await.unwrap().edges[&id2].clone();
    for d in [def.clone(), {
        def.settings.unifi.networks[0].on_full = picket_api::edge_config::OnFull::Servfail;
        def.clone()
    }] {
        update_edge(&c, &id2, &d).await;
    }
    common::wait::settled(&c).await;
    assert!(unchanged().await, "{:?}", nat_requests(&e2).await);
    assert!(all_off(&e2.config(None).await.2));
    let rows = policies(&c, &format!("?edge={id2}")).await;
    assert!(suspended(&rows, "lan").is_some() && suspended(&rows, "iot").is_some());

    // Confirmed again through the API, under the new generation: the LAN's alone applies, and
    // redirects nothing before its profile is confirmed too.
    let networks = || async {
        let cfg = e2.config(None).await.2;
        let n = cfg["unifi"]["networks"].as_array().cloned().unwrap_or_default();
        let of = |id: &str| {
            let n = n.iter().find(|p| p["network"] == id).unwrap();
            (n["redirect"].clone(), n["destination"].clone())
        };
        (of("lan"), of("iot"))
    };
    let v = put_policy(&c, &id2, &g2, lan).await;
    assert!(v["suspended"].is_null(), "{v}");
    let off = (json!(false), json!("off"));
    let destination_only = (json!(false), json!("enforce"));
    until("the edge gets the LAN's policy", || async {
        networks().await == (destination_only.clone(), off.clone())
    })
    .await;
    assert!(unchanged().await, "{:?}", nat_requests(&e2).await);
    let confirm =
        json!({"id": binding["id"], "generation": g2, "edge": id2, "object": "lan", "profile": "home"});
    let (st, v) = save_bindings(&c, json!({"upsert": [confirm]})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    until("the LAN's intent under the new generation", || async {
        let (i, r) = nat_requests(&e2).await;
        i.len() == 1
            && i[0]["key"] == key.as_str()
            && i[0]["generation"] == g2.as_str()
            && r[0]["remove"] != true
    })
    .await;
    let both = (json!(true), json!("enforce"));
    until("the edge redirects the LAN", || async {
        networks().await == (both.clone(), off.clone())
    })
    .await;
    let rows = policies(&c, &format!("?edge={id2}")).await;
    assert!(suspended(&rows, "lan").is_none());
    assert!(suspended(&rows, "iot").is_some());
    // Sending a policy unchanged confirms it all the same.
    let v = put_policy(&c, &id2, &g2, iot).await;
    assert!(v["suspended"].is_null(), "{v}");
    let monitored = (json!(false), json!("monitor"));
    until("the edge gets IoT's policy", || async {
        networks().await == (both.clone(), monitored.clone())
    })
    .await;

    // Restoring a previous edge settings document must not re-authorise a removed policy.
    let original = c.state.config.model().await.unwrap().edges[&id2].clone();
    let mut changed = original.clone();
    changed.settings.unifi.networks.retain(|p| p.network != "lan");
    for def in [changed, original] {
        update_edge(&c, &id2, &def).await;
    }
    let rows = policies(&c, &format!("?edge={id2}")).await;
    assert!(suspended(&rows, "lan").is_some());
    assert!(suspended(&rows, "iot").is_none());

    // Saving the edge without IoT's policy says that its configuration changes.
    let (_, mut def) = get(&c, &format!("/edges/{id2}")).await;
    for view in ["status", "gateway_id"] {
        def.as_object_mut().unwrap().remove(view);
    }
    def["unifi"]["networks"] = json!([]);
    let (st, v) = send_ui(&c, Method::PUT, &format!("/edges/{id2}"), Some(def)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["effects"]["edges"], json!([id2]), "{v}");
    assert!(v["effects"]["edge_configs"][&id2].is_string(), "{v}");
}

/// A policy can always be turned off: of a network gone from the read (success, not 404), one
/// disabled in UniFi, or one now routed. A report the edge made under an earlier policy is never
/// shown as the status of the current one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_is_turned_off_whatever_became_of_its_network() {
    let (c, _e1, e2) = setup(json!({})).await;
    let id2 = e2.id.clone();
    connect(&c, &e2, json!({})).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let vpn = json!({"id": "vpn", "name": "VPN", "purpose": "corporate", "subnets": ["192.168.30.1/24"], "enabled": true});
    let mut r = read("r1", Timestamp::now(), true, "Emma");
    r["capabilities"]["nat"] = json!(true);
    r["site"]["networks"].as_array_mut().unwrap().push(vpn.clone());
    post_read(&c, &e2, &r).await;
    let g = generation(&c, &e2).await;
    for n in ["lan", "iot", "vpn"] {
        put_policy(&c, &id2, &g, json!({"network": n, "destination": "enforce"})).await;
    }
    bind(&c, &e2, json!({"object": "lan", "profile": "home"})).await;
    // The edge reports the LAN enforced; once the policy changes, that report is no status.
    let (mut ws2, _) = e2.session(hello("b2")).await;
    let mut hb = heartbeat("b2", Timestamp::now(), 1000, 0);
    hb["unifi_networks"] = json!([{"network": "lan", "generation": g, "redirect": true,
        "destination": "enforce", "interface": "br0", "families": [{"family": "ipv4", "dns": "redirect", "destination": "off"}]}]);
    send(&mut ws2, json!({"type": "heartbeat", "data": hb})).await;
    until("the LAN's status", || async {
        row(&policies(&c, &format!("?edge={id2}")).await, &id2, "lan")["status"]["families"][0]["dns"]
            == "redirect"
    })
    .await;
    let v = put_policy(&c, &id2, &g, json!({"network": "lan", "destination": "monitor"})).await;
    assert!(
        v["status"].is_null() && v["status_at"].is_null(),
        "an older policy's report: {v}"
    );

    // The next read: the LAN disabled, IoT gone, the VPN routed.
    let mut r = read("r2", Timestamp::now(), true, "Emma");
    r["capabilities"]["nat"] = json!(true);
    let nets = r["site"]["networks"].as_array_mut().unwrap();
    nets[0]["enabled"] = json!(false);
    nets.remove(1);
    let mut vpn = vpn;
    vpn["purpose"] = json!("site-vpn");
    nets.push(vpn);
    post_read(&c, &e2, &r).await;
    // Whatever became of them, the policies stay: UniFi may list IoT again.
    until("the new read's rows", || async {
        let rows = policies(&c, &format!("?edge={id2}")).await;
        row(&rows, &id2, "lan")["off_only"] == true
    })
    .await;
    let rows = policies(&c, &format!("?edge={id2}")).await;
    for n in ["lan", "iot", "vpn"] {
        let r = row(&rows, &id2, n);
        assert_eq!(r["editable"], true, "{r}");
        assert_eq!(r["off_only"], true, "{r}");
        assert!(r["reason"].as_str().unwrap().contains("turned off"), "{r}");
    }
    // Nothing but the default policy is taken for disabled/routed networks.
    assert_error(
        send_policy_put(&c, &id2, &g, json!({"network": "lan", "destination": "monitor"})).await,
        StatusCode::CONFLICT,
        "network_disabled",
    );
    for n in ["lan", "iot", "vpn"] {
        let v = put_policy(&c, &id2, &g, json!({"network": n})).await;
        assert_eq!(
            (v["network"].as_str(), v["policy"]["destination"].as_str()),
            (Some(n), Some("off")),
            "{v}"
        );
    }
    assert!(
        c.state.config.model().await.unwrap().edges[&id2]
            .settings
            .unifi
            .networks
            .is_empty()
    );
}

/// An edge names its gateway from the first complete read that lists one, and keeps it while a
/// changed controller has not been read. Of two gateways it names a connected one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edge_keeps_its_gateway_while_its_controller_is_replaced() {
    let (c, e1, e2) = setup(json!({})).await;
    let gateway =
        async |edge: &FakeEdge| get(&c, &format!("/edges/{}", edge.id)).await.1["gateway_id"].clone();
    assert_eq!(gateway(&e1).await, Value::Null, "no read yet");
    let at = c.state.clock.now() - jiff::SignedDuration::from_secs(60);
    let after = |s| at + jiff::SignedDuration::from_secs(s);
    post_read(&c, &e1, &read("gw-1", at, false, "Tablet")).await;
    assert_eq!(gateway(&e1).await, Value::Null, "an incomplete read");
    post_read(&c, &e1, &read("gw-2", after(10), true, "Tablet")).await;
    assert_eq!(gateway(&e1).await, "d-1");
    assert_eq!(gateway(&e2).await, Value::Null, "another edge's read");

    connect(
        &c,
        &e1,
        json!({"url": "https://192.168.1.2", "pin_sha256": OTHER_PIN}),
    )
    .await;
    let (_, devices) = get(&c, &format!("/unifi/devices?edge={}", e1.id)).await;
    assert_eq!(devices, json!([]), "the old controller's inventory is gone");
    assert_eq!(gateway(&e1).await, "d-1", "its gateway is not");

    // A standby gateway does not take over from the one that is known, until that one is gone.
    let mut pair = read("gw-3", after(20), true, "Tablet");
    let mut standby = pair["site"]["devices"][0].clone();
    standby["id"] = json!("d-0");
    standby["mac"] = json!("dd:00:00:00:00:00");
    pair["site"]["devices"].as_array_mut().unwrap().push(standby);
    post_read(&c, &e1, &pair).await;
    assert_eq!(gateway(&e1).await, "d-1");
    pair["read_id"] = json!("gw-4");
    pair["started_at"] = json!(picket_api::time::format_micros(&after(30)));
    pair["observed_at"] = pair["started_at"].clone();
    pair["site"]["devices"][0]["connected"] = json!(false);
    post_read(&c, &e1, &pair).await;
    assert_eq!(gateway(&e1).await, "d-0");
}

/// A MAC the controller lists both as a client and as a UniFi device is found by either ID, and the
/// next complete read's IDs replace the last one's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn known_devices_follow_the_snapshot_in_force() {
    const GATEWAY: &str = "dd:00:00:00:00:01";
    let (c, e1, _e2) = setup(json!({})).await;
    let mac_of = async |id: &str| {
        let (st, v) = get(&c, &format!("/devices/{id}")).await;
        (st == StatusCode::OK).then(|| v["mac"].as_str().unwrap().to_owned())
    };
    assert_eq!(mac_of("c-1").await, None, "no read yet");
    let at = c.state.clock.now() - jiff::SignedDuration::from_secs(30);
    let mut first = read("known-1", at, true, "Tablet");
    let client = json!({"id": "c-gateway", "mac": GATEWAY, "active": true});
    first["site"]["clients"].as_array_mut().unwrap().push(client);
    let (st, v) = post_read(&c, &e1, &first).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(mac_of("c-1").await.as_deref(), Some(MAC1));
    for id in ["c-gateway", "d-1"] {
        assert_eq!(mac_of(id).await.as_deref(), Some(GATEWAY), "{id}");
    }
    let (_, v) = get(&c, "/unifi/known-devices").await;
    let is_device =
        |id: &str| v.as_array().unwrap().iter().find(|d| d["id"] == id).unwrap()["unifi_device"].clone();
    assert_eq!(
        (is_device("c-gateway"), is_device("d-1")),
        (json!(false), json!(true))
    );
    let later = at + jiff::SignedDuration::from_secs(10);
    let mut second = read("known-2", later, true, "Tablet");
    second["site"]["clients"][0]["id"] = json!("c-again");
    let (st, v) = post_read(&c, &e1, &second).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(mac_of("c-again").await.as_deref(), Some(MAC1));
    assert_eq!((mac_of("c-1").await, mac_of("c-gateway").await), (None, None));
}

/// Consecutive redirect-target, NAT-reservation, and NAT-verification heartbeats all persist
/// within one heartbeat storage interval, while a repeated equivalent heartbeat that bumps only
/// `at` updates live state without forcing another database write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nat_target_reservation_and_verification_persist_within_one_heartbeat_interval() {
    let (c, e1, _e2) = setup(json!({})).await;
    let id1 = e1.id.clone();
    let mut r = read("nat-r1", Timestamp::now(), true, "Emma");
    r["capabilities"]["nat"] = json!(true);
    post_read(&c, &e1, &r).await;
    let g = generation(&c, &e1).await;
    let _lan = bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;

    let nat_requests = async || {
        let (_, _, m) = e1.manifest(None).await;
        (
            m["requests"]["controller_nat"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
            m["requests"]["controller_nat_rules"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        )
    };
    until("the intent in e1's manifest", || async {
        nat_requests().await.0.len() == 1
    })
    .await;
    let key = picket_api::unifi_nat::nat_key(&id1, "lan", picket_api::unifi_nat::Family::Ipv4);

    let (mut ws1, _) = e1.session(hello("b1")).await;
    // Baseline stored heartbeat opens the storage interval.
    stored_heartbeat(
        &c,
        &e1,
        &mut ws1,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 1000, 0)}),
    )
    .await;

    let hub = &c.state.edges.hub;
    hub.set_heartbeat_interval(Duration::from_secs(600));

    let nets = json!([{
        "network": "lan", "generation": g, "redirect": true, "destination": "off",
        "interface": "br0",
        "families": [{"family": "ipv4", "dns": "redirect", "target": "192.168.1.1:5353", "destination": "off"}]
    }]);

    // 1) New redirect target persists immediately.
    let mut hb1 = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb1["unifi_networks"] = nets.clone();
    send(&mut ws1, json!({"type": "heartbeat", "data": hb1})).await;
    until("target persisted immediately", || async {
        nat_requests().await.0[0]["target"] == "192.168.1.1:5353"
    })
    .await;

    // 2) NAT marker reservation persists immediately within the same interval.
    let now = Timestamp::now().as_second();
    let marker = "0123456789abcdef";
    let mut hb2 = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb2["unifi_networks"] = nets.clone();
    hb2["applied"] = json!({
        "controller_nat": {
            key.clone(): {
                "state": "missing", "key": key, "generation": g, "family": "ipv4",
                "target": "192.168.1.1:5353", "marker": marker, "at": now
            }
        },
        "controller_nat_rules": {
            marker: {
                "marker": marker, "key": key, "generation": g, "edge": id1,
                "network": "lan", "family": "ipv4", "state": "creating", "at": now
            }
        }
    });
    send(&mut ws1, json!({"type": "heartbeat", "data": hb2})).await;
    until("reservation persisted immediately", || async {
        nat_requests().await.1.iter().any(|rule| rule["marker"] == marker)
    })
    .await;

    // 3) Verification persists immediately within the same interval.
    let mut hb3 = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb3["unifi_networks"] = nets.clone();
    hb3["applied"] = json!({
        "controller_nat": {
            key.clone(): {
                "state": "verified", "key": key, "generation": g, "family": "ipv4",
                "target": "192.168.1.1:5353", "rule_id": "aaaaaaaaaaaaaaaaaaaaaaaa",
                "marker": marker, "at": now
            }
        },
        "controller_nat_rules": {
            marker: {
                "marker": marker, "key": key, "generation": g, "edge": id1,
                "network": "lan", "family": "ipv4", "rule_id": "aaaaaaaaaaaaaaaaaaaaaaaa",
                "state": "owned", "at": now
            }
        }
    });
    send(&mut ws1, json!({"type": "heartbeat", "data": hb3})).await;
    let policies = async || {
        let (st, v) = get(&c, &format!("/unifi/network-policies?edge={id1}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v.as_array().unwrap().clone()
    };
    until("verification persisted immediately", || async {
        policies()
            .await
            .iter()
            .find(|r| r["network"] == "lan")
            .and_then(|r| r["nat"].as_array())
            .is_some_and(|n| n.len() == 1 && n[0]["state"] == "verified")
    })
    .await;

    // 4) Equivalent heartbeat bumping only `at` updates live state without forcing DB storage.
    let mut hb4 = hb3.clone();
    hb4["applied"]["controller_nat"][&key]["at"] = json!(now + 5);
    hb4["applied"]["controller_nat_rules"][marker]["at"] = json!(now + 5);
    send(&mut ws1, json!({"type": "heartbeat", "data": hb4})).await;
    until("timestamp-only heartbeat reached live state", || async {
        hub.live(&id1)
            .heartbeat
            .as_ref()
            .and_then(|h| h.applied.controller_nat.get(&key))
            .is_some_and(|res| res.at == now + 5)
    })
    .await;
    common::wait::settled(&c).await;
    let rows = policies().await;
    let lan = rows.iter().find(|r| r["network"] == "lan").unwrap();
    assert_eq!(
        lan["nat"][0]["at"],
        json!(now),
        "timestamp-only update must not bypass heartbeat storage interval"
    );
}

/// An unstored early heartbeat carrying updated helper network status immediately updates
/// `GET /unifi/network-policies` without writing an extra row to SQLite.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_network_status_updates_policy_ui_without_extra_db_write() {
    let (c, e1, _e2) = setup(json!({})).await;
    let id1 = e1.id.clone();
    let mut r = read("live-r1", Timestamp::now(), true, "Emma");
    r["capabilities"]["nat"] = json!(true);
    post_read(&c, &e1, &r).await;
    let g = generation(&c, &e1).await;
    let _lan = bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;

    let (mut ws1, _) = e1.session(hello("b1")).await;
    let initial_nets = json!([{
        "network": "lan", "generation": g, "redirect": true, "destination": "off",
        "interface": "br0",
        "families": [{"family": "ipv4", "dns": "missing", "target": "192.168.1.1:5353", "destination": "off"}]
    }]);
    let mut hb0 = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb0["unifi_networks"] = initial_nets;
    stored_heartbeat(&c, &e1, &mut ws1, json!({"type": "heartbeat", "data": hb0})).await;

    let hub = &c.state.edges.hub;
    hub.set_heartbeat_interval(Duration::from_secs(600));

    let policies = async || {
        let (st, v) = get(&c, &format!("/unifi/network-policies?edge={id1}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v.as_array().unwrap().clone()
    };
    let lan_row = policies()
        .await
        .into_iter()
        .find(|r| r["network"] == "lan")
        .unwrap();
    assert_eq!(lan_row["status"]["families"][0]["dns"], json!("missing"));

    // Send an early heartbeat (within the 600 s interval, no new target and no NAT/write change)
    // reporting that DNAT is now active (`dns: "redirect"`).
    let mut hb1 = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb1["unifi_networks"] = json!([{
        "network": "lan", "generation": g, "redirect": true, "destination": "off",
        "interface": "br0",
        "families": [{"family": "ipv4", "dns": "redirect", "target": "192.168.1.1:5353", "destination": "off"}]
    }]);
    send(&mut ws1, json!({"type": "heartbeat", "data": hb1})).await;

    until(
        "live network status visible in network-policies immediately",
        || async {
            policies()
                .await
                .iter()
                .find(|r| r["network"] == "lan")
                .is_some_and(|r| r["status"]["families"][0]["dns"] == json!("redirect"))
        },
    )
    .await;

    // Confirm SQLite was NOT written by the early heartbeat.
    let stored_hb: String = c
        .state
        .db
        .read(move |conn| {
            conn.query_row(
                "SELECT heartbeat_json FROM edge_status WHERE edge_id = ?1",
                [id1],
                |row| row.get(0),
            )
            .map_err(picket_core::error::CoreError::from)
        })
        .await
        .unwrap();
    let stored_hb: Value = serde_json::from_str(&stored_hb).unwrap();
    assert_eq!(
        stored_hb["unifi_networks"][0]["families"][0]["dns"],
        json!("missing"),
        "live status read must not trigger an extra database write"
    );
}

/// Core restarts reload `edge_status` into `EdgeHub`: `status_at` must stay core's receipt time
/// (not the edge's skewed `hb.ts`), and a reconnecting `hello` that clears or changes
/// `controller_nat` must not revert to an older stored heartbeat after restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nat_results_and_status_at_survive_core_restart() {
    let (c, e1, _e2) = setup(json!({})).await;
    let id1 = e1.id.clone();
    let mut r = read("restart-r1", Timestamp::now(), true, "Emma");
    r["capabilities"]["nat"] = json!(true);
    post_read(&c, &e1, &r).await;
    let g = generation(&c, &e1).await;
    let _lan = bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;

    let (mut ws1, _) = e1.session(hello("b1")).await;
    let key = picket_api::unifi_nat::nat_key(&id1, "lan", picket_api::unifi_nat::Family::Ipv4);
    let marker = "1122334455667788";
    let now = Timestamp::now().as_second();
    // Deliberately skewed edge clock (1 hour behind core).
    let skewed_ts = Timestamp::from_second(now - 3600).unwrap();
    let mut hb = heartbeat("b1", skewed_ts, 1000, 0);
    hb["unifi_networks"] = json!([{
        "network": "lan", "generation": g, "redirect": true, "destination": "off",
        "interface": "br0",
        "families": [{"family": "ipv4", "dns": "redirect", "target": "192.168.1.1:5353", "destination": "off"}]
    }]);
    hb["applied"] = json!({
        "controller_nat": {
            key.clone(): {
                "state": "verified", "key": key, "generation": g, "family": "ipv4",
                "target": "192.168.1.1:5353", "rule_id": "aaaaaaaaaaaaaaaaaaaaaaaa",
                "marker": marker, "at": now
            }
        },
        "controller_nat_rules": {
            marker: {
                "marker": marker, "key": key, "generation": g, "edge": id1,
                "network": "lan", "family": "ipv4", "rule_id": "aaaaaaaaaaaaaaaaaaaaaaaa",
                "state": "owned", "at": now
            }
        }
    });
    stored_heartbeat(&c, &e1, &mut ws1, json!({"type": "heartbeat", "data": hb})).await;

    let policies = async || {
        let (st, v) = get(&c, &format!("/unifi/network-policies?edge={id1}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v.as_array().unwrap().clone()
    };
    let before = policies()
        .await
        .into_iter()
        .find(|r| r["network"] == "lan")
        .unwrap();
    let receipt_at = before["status_at"].as_str().unwrap().to_owned();
    assert_ne!(
        receipt_at,
        skewed_ts.to_string(),
        "status_at must be core's receipt time, not the edge's skewed clock"
    );
    assert_eq!(before["nat"][0]["state"], json!("verified"));

    // Edge reconnects with a hello reporting failed NAT (no heartbeat yet).
    drop(ws1);
    let mut h2 = hello("b2");
    h2["applied"] = json!({
        "controller_nat": {
            key.clone(): {
                "state": "failed", "key": key, "generation": g, "family": "ipv4",
                "target": "192.168.1.1:5353", "marker": marker, "at": now + 10,
                "error": {"code": "rejected", "detail": "controller refused"}
            }
        },
        "controller_nat_rules": {
            marker: {
                "marker": marker, "key": key, "generation": g, "edge": id1,
                "network": "lan", "family": "ipv4", "rule_id": "aaaaaaaaaaaaaaaaaaaaaaaa",
                "state": "owned", "at": now + 10
            }
        }
    });
    let (_ws2, _) = e1.session(h2).await;

    // Simulate a core restart by reloading EdgeHub's live state from SQLite.
    let hub = c.state.edges.hub.clone();
    c.state
        .db
        .read(move |conn| {
            hub.load_live(conn)?;
            Ok::<_, picket_core::error::CoreError>(())
        })
        .await
        .unwrap();

    let after = policies()
        .await
        .into_iter()
        .find(|r| r["network"] == "lan")
        .unwrap();
    assert_eq!(
        after["status_at"],
        json!(receipt_at),
        "status_at after restart must remain core's receipt time"
    );
    assert_eq!(
        after["nat"][0]["state"],
        json!("failed"),
        "hello's NAT result must survive restart without reverting to older heartbeat"
    );

    // A hello that clears controller_nat also survives restart without resurrecting older results.
    drop(_ws2);
    let mut h3 = hello("b3");
    h3["applied"] = json!({
        "controller_nat": {},
        "controller_nat_rules": {
            marker: {
                "marker": marker, "key": key, "generation": g, "edge": id1,
                "network": "lan", "family": "ipv4", "rule_id": "aaaaaaaaaaaaaaaaaaaaaaaa",
                "state": "owned", "at": now + 20
            }
        }
    });
    let (_ws3, _) = e1.session(h3).await;
    let hub = c.state.edges.hub.clone();
    c.state
        .db
        .read(move |conn| {
            hub.load_live(conn)?;
            Ok::<_, picket_core::error::CoreError>(())
        })
        .await
        .unwrap();
    let cleared = policies()
        .await
        .into_iter()
        .find(|r| r["network"] == "lan")
        .unwrap();
    assert_eq!(
        cleared["nat"],
        json!([]),
        "hello clearing NAT results must survive restart without resurrecting older heartbeat"
    );
}

/// A newly reported controller write result persists immediately within one heartbeat interval,
/// while pruning that write ID or bumping only `at` does not force another database write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_write_result_persists_within_one_heartbeat_interval() {
    let (c, e1, _e2) = setup(json!({})).await;
    let id1 = e1.id.clone();
    post_read(&c, &e1, &read("w-r1", Timestamp::now(), true, "Emma")).await;

    let w = request_write(
        &c,
        &e1,
        json!({"rename_client": {"mac": MAC1, "name": "Emma-Fast"}}),
    )
    .await;
    let wid = w["id"].as_str().unwrap().to_owned();

    let (mut ws1, _) = e1.session(hello("b1")).await;
    stored_heartbeat(
        &c,
        &e1,
        &mut ws1,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 1000, 0)}),
    )
    .await;

    let hub = &c.state.edges.hub;
    hub.set_heartbeat_interval(Duration::from_secs(600));

    let now = Timestamp::now().as_second();
    let mut hb1 = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb1["applied"] = json!({
        "controller_writes": {
            wid.clone(): {"state": "verified", "at": now}
        }
    });
    send(&mut ws1, json!({"type": "heartbeat", "data": hb1})).await;

    let write_row = async || {
        let (st, v) = get(&c, &format!("/unifi/writes?edge={id1}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v.as_array().unwrap().iter().find(|r| r["id"] == wid).cloned()
    };
    until(
        "controller write acknowledgement persisted immediately",
        || async {
            write_row()
                .await
                .is_some_and(|r| r["reported_at"].is_string() && r["state"] != "requested")
        },
    )
    .await;

    // A follow-up heartbeat that only prunes the completed write updates live state without
    // consuming an early DB store.
    let stored_before: String = c
        .state
        .db
        .read({
            let id1 = id1.clone();
            move |conn| {
                conn.query_row(
                    "SELECT last_seen FROM edge_status WHERE edge_id = ?1",
                    [id1],
                    |row| row.get(0),
                )
                .map_err(picket_core::error::CoreError::from)
            }
        })
        .await
        .unwrap();
    let hb2 = heartbeat("b1", Timestamp::now(), 1000, 0);
    send(&mut ws1, json!({"type": "heartbeat", "data": hb2})).await;
    until("pruned write heartbeat reached live state", || async {
        hub.live(&id1)
            .heartbeat
            .as_ref()
            .is_some_and(|h| h.applied.controller_writes.is_empty())
    })
    .await;
    common::wait::settled(&c).await;
    let stored_after: String = c
        .state
        .db
        .read({
            let id1 = id1.clone();
            move |conn| {
                conn.query_row(
                    "SELECT last_seen FROM edge_status WHERE edge_id = ?1",
                    [id1],
                    |row| row.get(0),
                )
                .map_err(picket_core::error::CoreError::from)
            }
        })
        .await
        .unwrap();
    assert_eq!(
        stored_after, stored_before,
        "pruning finished controller writes must not bypass heartbeat storage interval"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_controller_has_initial_grace_before_snapshot_expired() {
    let (c, e1, _e2) = setup(json!({"refresh_s": 60, "max_age_s": 900})).await;
    // Immediately after connecting a brand-new controller (no snapshot yet), the initial grace
    // window prevents a spurious Critical unifi_snapshot_expired alert.
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let (_, alerts) = get(&c, "/alerts?kind=unifi_snapshot_expired&state=open").await;
    assert_eq!(alerts["items"], json!([]), "grace window active: {alerts}");

    // Once the controller has been waiting past the 60s initial grace without a snapshot,
    // unifi_snapshot_expired opens.
    let past = picket_api::time::format_micros(&(Timestamp::now() - jiff::SignedDuration::from_secs(120)));
    c.state
        .db
        .write({
            let edge = e1.id.clone();
            move |conn| {
                conn.execute(
                    "UPDATE unifi_controllers SET updated_at = ?1 WHERE edge_id = ?2",
                    rusqlite::params![past, edge],
                )?;
                Ok::<(), picket_core::error::CoreError>(())
            }
        })
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let (_, alerts) = get(&c, "/alerts?kind=unifi_snapshot_expired&state=open").await;
    assert_eq!(
        alerts["items"][0]["dedupe_key"],
        format!("unifi_snapshot_expired:{}", e1.id),
        "{alerts}"
    );

    // Editing the failing controller bumps `updated_at` into a fresh grace window, which must
    // NOT auto-resolve the already-open alert before a complete read actually succeeds.
    connect(&c, &e1, json!({"refresh_s": 120, "max_age_s": 900})).await;
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let (_, alerts) = get(&c, "/alerts?kind=unifi_snapshot_expired&state=open").await;
    assert_eq!(
        alerts["items"][0]["dedupe_key"],
        format!("unifi_snapshot_expired:{}", e1.id),
        "editing a failing controller must not clear an already-open expired alert: {alerts}"
    );
}

/// A new API key, changed trust-store certificates and another site each drop the snapshot of a
/// controller set up long ago. The edge has the same time to read again as after a replaced
/// controller before `unifi_snapshot_expired` opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewed_controller_has_initial_grace_before_snapshot_expired() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({"refresh_s": 60, "max_age_s": 900}), &time).await;
    let store = |pem: &str| json!({"id": "private", "name": "A", "pem": pem, "mozilla_roots": true});
    put_entity(&c, "trust-stores", "private", store("")).await;
    connect(
        &c,
        &e1,
        json!({"refresh_s": 60, "max_age_s": 900, "trust_store": "private"}),
    )
    .await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["console.example".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let expired = || async {
        picket_core::edges::status::watch_once(&c.state).await.unwrap();
        let (_, alerts) = get(&c, "/alerts?kind=unifi_snapshot_expired&state=open").await;
        alerts["items"].as_array().unwrap().clone()
    };

    for change in ["key", "trust", "site"] {
        let (st, v) = post_read(&c, &e1, &read(change, time.now(), true, "Emma")).await;
        assert_eq!(
            (st, &v["stored"]),
            (StatusCode::OK, &json!(true)),
            "{change}: {v}"
        );
        // Longer than the grace, and short of a stale snapshot.
        time.advance(Duration::from_secs(120));
        let old = generation(&c, &e1).await;
        match change {
            "key" => put_secret(&c, "unifi_key", "replacement").await,
            "trust" => put_entity(&c, "trust-stores", "private", store(&cert.pem())).await,
            _ => {
                let mut other = read("r-other", time.now(), true, "Emma");
                other["site"]["id"] = json!("s2");
                assert_error(
                    post_read(&c, &e1, &other).await,
                    StatusCode::CONFLICT,
                    "stale_generation",
                );
            }
        }
        assert_ne!(generation(&c, &e1).await, old, "{change}");
        assert_eq!(
            edge_status(&c, &e1).await["site"]["freshness"],
            "missing",
            "{change}"
        );
        assert_eq!(expired().await, Vec::<Value>::new(), "{change}");
    }

    // Without a read by the end of the grace, it opens.
    time.advance(Duration::from_secs(120));
    let open = expired().await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0]["dedupe_key"], format!("unifi_snapshot_expired:{}", e1.id));
}

/// Core and the edge don't wait for each other after a long outage (#1870): core starts again on
/// an unsynchronised clock, the assignment has expired, and the edge refuses the DNS core needs to
/// find its time servers. A read whose synchronised clock agrees with core's renews the assignment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_core_started_on_an_unsynced_clock_renews_an_expired_assignment() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let (c, mut e1, _e2) = setup_at(json!({"refresh_s": 60, "max_age_s": 900}), &time).await;
    post_read(&c, &e1, &read("r-before", time.now(), true, "Emma")).await;
    bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    let before = lease(&e1, None).await;

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    time.advance(Duration::from_hours(46));
    let opts = picket_core::run::StartOptions {
        clock_synced: Some(false),
        time: Some(time.clone()),
        ..Default::default()
    };
    let c = common::start_core_in(dir, c.init.clone(), opts).await;
    e1.port = c.info.edge.port();
    let expired = lease(&e1, None).await;
    assert_eq!(expired["expires_at"], before["expires_at"], "nothing renews it");
    assert!(expired["expires_at"].as_i64().unwrap() < time.now().as_second());

    let (_ws, _) = e1.session(hello("b1")).await;
    let observed = time.now() - jiff::SignedDuration::from_secs(1);
    let (st, v) = post_read(&c, &e1, &read("r-after", observed, true, "Emma")).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    until("the renewed lease", || async {
        lease(&e1, None).await["read_id"] == "r-after"
    })
    .await;
    let renewed = lease(&e1, None).await;
    assert_eq!(renewed["observed_at"], observed.as_second());
    assert_eq!(renewed["expires_at"], observed.as_second() + 900);
    let a = assignment(&e1, renewed["id"].as_str().unwrap()).await;
    assert!(
        a["networks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["id"] == "lan" && n["profile"] == "home"),
        "{a}"
    );
    assert!(!c.state.clock.synced());
}

/// Core dates nothing on an unsynchronised clock that may be wrong: `503 clock_unsynced` with a
/// retry hint, nothing stored. Within the skew it takes a read, dated by the edge's clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsynced_core_refuses_reads_its_clock_disagrees_with() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({"refresh_s": 60, "max_age_s": 900}), &time).await;
    c.state.clock.pin(false);
    let at = |s: i64| time.now() + jiff::SignedDuration::from_secs(s);
    let refused = async |path: &str, body: Value| {
        let r = e1.http.post(e1.url(path)).json(&body).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.headers()["retry-after"], "10");
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["error"]["code"], picket_api::unifi::CLOCK_UNSYNCED, "{v}");
    };
    let g = generation(&c, &e1).await;
    let of = |id: &str, at: Timestamp| {
        let mut r = read(id, at, true, "Emma");
        r["generation"] = json!(g);
        r["url"] = json!("https://192.168.1.1");
        r
    };
    let inventory = picket_api::edge_api::paths::UNIFI_INVENTORY;
    refused(inventory, of("r-ahead", at(61))).await;
    refused(inventory, of("r-behind", at(-61))).await;
    // The edge doesn't vouch for its own clock either.
    let mut both = of("r-both", at(0));
    both["clock_synced"] = json!(false);
    refused(inventory, both).await;
    refused(picket_api::edge_api::paths::UNIFI_TOPOLOGY, json!({})).await;
    let status = edge_status(&c, &e1).await;
    assert_eq!(status["last_read"], Value::Null, "{status}");
    assert!(e1.manifest(None).await.2["assignment"].is_null());

    let observed = async |body: Value| {
        let id = body["read_id"].clone();
        let (st, v) = post_read_as(&e1, &body).await;
        assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
        until("the read's lease", || async {
            lease(&e1, None).await["read_id"] == id
        })
        .await;
        lease(&e1, None).await["observed_at"].as_i64().unwrap()
    };
    assert_eq!(observed(of("r-60-behind", at(-60))).await, at(-60).as_second());
    assert_eq!(observed(of("r-60-ahead", at(60))).await, at(60).as_second());

    // Core's clock is corrected: an older read that arrives late doesn't replace the one taken
    // before, and core takes what it refused.
    c.state.clock.pin(true);
    time.step_wall(jiff::SignedDuration::from_secs(61));
    let (st, v) = post_read_as(&e1, &of("r-late", at(-31))).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(false)), "{v}");
    assert_eq!(observed(of("r-ahead", at(0))).await, at(0).as_second());
}

/// A stored read dated ahead of an unsynchronised core may be the newer one, so it isn't replaced
/// as it is once core knows its clock was set back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsynced_core_never_replaces_a_read_dated_ahead_of_its_clock() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let (st, v) = post_read(&c, &e1, &read("r-newer", time.now(), true, "Emma")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    c.state.clock.pin(false);
    time.step_wall(jiff::SignedDuration::from_secs(-61));
    let late = read("r-older", time.now(), true, "Before");
    // Nor by one of another site, which would start a new controller generation.
    let mut other_site = read("r-site", time.now(), true, "Before");
    other_site["site"]["id"] = json!("s2");
    for body in [&late, &other_site] {
        let (st, v) = post_read(&c, &e1, body).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{v}");
        assert_eq!(v["error"]["code"], picket_api::unifi::CLOCK_UNSYNCED, "{v}");
    }
    assert_eq!(edge_status(&c, &e1).await["site"]["read_id"], "r-newer");

    c.state.clock.pin(true);
    let (st, v) = post_read(&c, &e1, &late).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
}

/// The alert that an edge refuses DNS names core's clock while that is why core takes no reads,
/// and stops once core takes one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_assignment_alert_names_cores_unsynced_clock() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    c.state.clock.pin(false);
    let mut h = hello("b1");
    h["ts"] = json!(common::logs::ts(time.now()));
    h["conditions"] = json!([{"kind": "unifi_assignment", "key": "expired",
        "since": common::logs::ts(time.now() - jiff::SignedDuration::from_mins(5))}]);
    let (_ws, _) = e1.session(h).await;
    let key = format!("edge_unifi_assignment:{}:expired", e1.id);
    let alert = async || c.state.alerts.get_by_key(&key).await.unwrap();
    until("the alert", async || alert().await.is_some()).await;
    let plain = alert().await.unwrap();
    assert!(!plain.title.contains("core's own clock"), "{}", plain.title);

    let far = time.now() + jiff::SignedDuration::from_hours(1);
    let (st, _) = post_read(&c, &e1, &read("r-far", far, true, "Emma")).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let named = alert().await.unwrap();
    assert!(
        named.title.contains("core's own clock isn't synchronised"),
        "{}",
        named.title
    );
    assert!(
        named.details["steps"].as_str().unwrap().contains("NTP server"),
        "{}",
        named.details
    );

    let (st, v) = post_read(&c, &e1, &read("r-near", time.now(), true, "Emma")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert_eq!(alert().await.unwrap().title, plain.title);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsynced_inventory_is_stamped_with_core_clock_and_lease_carries_read_id() {
    let (c, e1, _e2) = setup(json!({"refresh_s": 60, "max_age_s": 900})).await;
    // Establish an initial complete read so a controller write can be queued.
    let initial_at = Timestamp::now() - jiff::SignedDuration::from_secs(5);
    let (st, v) = post_read(&c, &e1, &read("r-initial", initial_at, true, "Before")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let w = request_write(&c, &e1, json!({"rename_client": {"mac": MAC1, "name": "Emma"}})).await;
    let wid = w["id"].as_str().unwrap().to_owned();

    // Simulate an edge reporting a write accepted with an unsynced RTC clock far in the past,
    // followed by an unsynced controller read that carries a wildly skewed wall clock.
    let (mut ws1, _) = e1.session(hello("b1")).await;
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["applied"] = json!({
        "controller_writes": {
            wid.clone(): {"state": "accepted", "at": 100}
        }
    });
    send(&mut ws1, json!({"type": "heartbeat", "data": hb})).await;
    until("write accepted recorded", || async {
        let (_, v) = get(&c, &format!("/unifi/writes?edge={}", e1.id)).await;
        v.as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == wid && r["state"] == "accepted")
    })
    .await;

    let skewed = Timestamp::now() + jiff::SignedDuration::from_secs(86_400);
    let mut inv = read("r-unsynced", skewed, true, "Emma");
    inv["clock_synced"] = json!(false);
    let before = Timestamp::now().as_second();
    let (st, v) = post_read(&c, &e1, &inv).await;
    let after = Timestamp::now().as_second();
    assert_eq!(st, StatusCode::OK, "{v}");

    until("lease updated to unsynced read", || async {
        lease(&e1, None).await["read_id"] == "r-unsynced"
    })
    .await;
    let l = lease(&e1, None).await;
    assert_eq!(l["read_id"], "r-unsynced", "{l}");
    let observed = l["observed_at"].as_i64().unwrap();
    assert!(
        (before - 1..=after + 1).contains(&observed),
        "unsynced read must be stamped with Core's clock ({before}..={after}), got {observed}"
    );
    let expires = l["expires_at"].as_i64().unwrap();
    assert_eq!(expires - observed, 900, "lease length matches max_age_s: {l}");

    // Neither ingest-time nor heartbeat-time verification may verify a write from an unsynced
    // read across mismatched clock domains.
    let (_, writes) = get(&c, &format!("/unifi/writes?edge={}", e1.id)).await;
    let row = writes
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == wid)
        .unwrap();
    assert_eq!(
        row["state"], "accepted",
        "unsynced read must not mark controller write verified: {row}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn assignment_change_heartbeat_persists_immediately_within_storage_interval() {
    let (c, e1, _e2) = setup(json!({"refresh_s": 60, "max_age_s": 900})).await;
    let (st, v) = post_read(&c, &e1, &read("r-asgn", Timestamp::now(), true, "Emma")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let l = lease(&e1, None).await;
    let asgn_id = l["id"].as_str().unwrap().to_owned();

    let (mut ws1, _) = e1.session(hello("b1")).await;
    stored_heartbeat(
        &c,
        &e1,
        &mut ws1,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 1000, 0)}),
    )
    .await;
    assert_eq!(edge_status(&c, &e1).await["state"], "pending");

    let hub = &c.state.edges.hub;
    hub.set_heartbeat_interval(Duration::from_secs(600));

    let mut hb1 = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb1["have"]["assignment"] = l.clone();
    send(&mut ws1, json!({"type": "heartbeat", "data": hb1})).await;

    until("unifi status transitions to active immediately", || async {
        let s = edge_status(&c, &e1).await;
        s["state"] == "active" && s["applied"] == asgn_id
    })
    .await;

    // A follow-up heartbeat carrying the same assignment lease must not bypass the storage interval.
    let stored_before: String = c
        .state
        .db
        .read({
            let id1 = e1.id.clone();
            move |conn| {
                conn.query_row(
                    "SELECT last_seen FROM edge_status WHERE edge_id = ?1",
                    [id1],
                    |row| row.get(0),
                )
                .map_err(picket_core::error::CoreError::from)
            }
        })
        .await
        .unwrap();
    let mut hb2 = heartbeat("b1", Timestamp::now(), 1001, 1);
    hb2["have"]["assignment"] = l.clone();
    send(&mut ws1, json!({"type": "heartbeat", "data": hb2})).await;
    until("unchanged assignment heartbeat reached live state", || async {
        hub.live(&e1.id)
            .heartbeat
            .as_ref()
            .is_some_and(|h| h.metrics.queries == 1)
    })
    .await;
    common::wait::settled(&c).await;
    let stored_after: String = c
        .state
        .db
        .read({
            let id1 = e1.id.clone();
            move |conn| {
                conn.query_row(
                    "SELECT last_seen FROM edge_status WHERE edge_id = ?1",
                    [id1],
                    |row| row.get(0),
                )
                .map_err(picket_core::error::CoreError::from)
            }
        })
        .await
        .unwrap();
    assert_eq!(
        stored_after, stored_before,
        "unchanged have.assignment must not bypass heartbeat storage interval"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn superseded_session_heartbeat_does_not_request_conflict_refresh() {
    let (c, e1, _e2) = setup(json!({})).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    post_read(&c, &e1, &read("r1", Timestamp::now(), true, "Emma")).await;
    let now = c.state.clock.now();
    let addr: std::net::SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let h1 = c
        .state
        .edges
        .hub
        .register(&e1.id, &e1.fingerprint, None, addr, "b1", now)
        .unwrap();
    let _h2 = c
        .state
        .edges
        .hub
        .register(&e1.id, &e1.fingerprint, None, addr, "b2", now)
        .unwrap();
    let reg = picket_core::edges::hub::Registered {
        id: e1.id.clone(),
        name: e1.name.clone(),
        fingerprint: e1.fingerprint.clone(),
    };
    let mut hb_val = heartbeat("b1", now, 1000, 0);
    hb_val["conditions"] = json!([{
        "kind": "unifi_assignment_conflict",
        "key": format!("group:{MAC1}"),
        "since": common::logs::ts(now),
    }]);
    let hb: picket_api::session::Heartbeat = serde_json::from_value(hb_val).unwrap();
    // Both stored and unstored paths must reject the superseded session without asking for a read.
    for interval in [Duration::ZERO, Duration::from_secs(600)] {
        c.state.edges.hub.set_heartbeat_interval(interval);
        let outcome = picket_core::edges::status::on_heartbeat(&c.state, &reg, h1.id, "b1", hb.clone())
            .await
            .unwrap();
        assert!(!outcome.accepted, "superseded session must be rejected");
    }
    common::wait::settled(&c).await;
    assert!(
        e1.manifest(None).await.2["requests"]["controller_refresh"].is_null(),
        "superseded session must not request a controller refresh"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn saved_network_policy_can_be_turned_off_before_replacement_controller_reads() {
    let (c, e1, _e2) = setup(json!({})).await;
    let mut r = read("r1", Timestamp::now(), true, "Emma");
    r["capabilities"]["nat"] = json!(true);
    post_read(&c, &e1, &r).await;
    let g1 = generation(&c, &e1).await;
    let saved = put_policy(
        &c,
        &e1.id,
        &g1,
        json!({"network": "lan", "destination": "enforce"}),
    )
    .await;
    assert_eq!(saved["policy"]["destination"], "enforce", "{saved}");

    // Replacing the controller drops the snapshot and starts a new generation.
    connect(
        &c,
        &e1,
        json!({"url": "https://192.168.1.2", "pin_sha256": OTHER_PIN}),
    )
    .await;
    let g2 = generation(&c, &e1).await;
    assert_ne!(g2, g1);

    // Before the replacement controller completes a read, the saved policy is still visible as
    // off_only + editable so it can be turned off, while non-default changes return 409 no_snapshot.
    let rows = policies(&c, &format!("?edge={}", e1.id)).await;
    let lan = row(&rows, &e1.id, "lan");
    assert_eq!(lan["editable"], true, "{lan}");
    assert_eq!(lan["off_only"], true, "{lan}");

    assert_error(
        send_policy_put(
            &c,
            &e1.id,
            &g2,
            json!({"network": "lan", "destination": "monitor"}),
        )
        .await,
        StatusCode::CONFLICT,
        "no_snapshot",
    );

    let turned_off = put_policy(&c, &e1.id, &g2, json!({"network": "lan"})).await;
    assert_eq!(turned_off["network"], "lan", "{turned_off}");
    assert_eq!(turned_off["policy"]["destination"], "off", "{turned_off}");
    assert_eq!(turned_off["editable"], false, "{turned_off}");
    assert!(
        policies(&c, &format!("?edge={}", e1.id)).await.is_empty(),
        "saved policy was removed from edge config"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decompressed_upload_over_limit_returns_too_large() {
    let (_c, e1, _e2) = setup(json!({})).await;
    let big = vec![b' '; picket_api::unifi::MAX_INVENTORY_BYTES + 1];
    let gz = common::edge::gzip(&big);
    assert!(gz.len() < picket_api::unifi::MAX_INVENTORY_BYTES);
    for path in [
        picket_api::edge_api::paths::UNIFI_INVENTORY,
        picket_api::edge_api::paths::UNIFI_TOPOLOGY,
    ] {
        let r = e1
            .http
            .post(e1.url(path))
            .header("Content-Encoding", "gzip")
            .header("Content-Type", "application/json")
            .body(gz.clone())
            .send()
            .await
            .unwrap();
        let st = r.status();
        let body: Value = r.json().await.unwrap();
        assert_eq!(
            (st, &body["error"]["code"]),
            (StatusCode::PAYLOAD_TOO_LARGE, &json!("too_large")),
            "{path}: {body}"
        );
    }
    // Corrupt gzip still returns 400 bad_body.
    let r = e1
        .http
        .post(e1.url(picket_api::edge_api::paths::UNIFI_INVENTORY))
        .header("Content-Encoding", "gzip")
        .header("Content-Type", "application/json")
        .body(b"not-gzip".to_vec())
        .send()
        .await
        .unwrap();
    let st = r.status();
    let body: Value = r.json().await.unwrap();
    assert_eq!(
        (st, &body["error"]["code"]),
        (StatusCode::BAD_REQUEST, &json!("bad_body")),
        "{body}"
    );
}

/// A topology batch with any time more than a minute ahead of core's clock is refused as a whole and
/// leaves nothing: its rows would outlive every retention window. The same history is taken once
/// core's clock agrees with its times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn topology_dated_ahead_of_cores_clock_is_refused_until_the_clocks_agree() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    post_read(&c, &e1, &read("r1", time.now(), true, "Emma")).await;
    let g = generation(&c, &e1).await;
    let now = time.now().as_millisecond();
    let (last, over) = (now + 60_999, now + 61_000);
    let batch = |id: &str, more: Value| {
        let mut b = json!({"batch_id": id, "generation": g, "site": "s1"});
        b.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        b
    };
    let event = |at: i64| {
        json!({"events": [{"key": format!("h:{at}"), "at_ms": at, "mac": MAC1, "kind": "connected",
            "source": "history", "wired": false, "uplink": {"essid": format!("at {at}")}}]})
    };
    let kinds = |at: i64| {
        [
            event(at),
            json!({"snapshot_read": "r1", "snapshot_ms": at}),
            json!({"history_from_ms": now, "history_to_ms": at}),
            json!({"gaps": [{"from_ms": now, "to_ms": at, "reason": "failed"}]}),
        ]
    };
    let post = async |body: Value| {
        let r = e1
            .http
            .post(e1.url(picket_api::edge_api::paths::UNIFI_TOPOLOGY))
            .header("Content-Encoding", "gzip")
            .header("Content-Type", "application/json")
            .body(common::edge::gzip(body.to_string().as_bytes()))
            .send()
            .await
            .unwrap();
        (r.status(), r.json::<Value>().await.unwrap())
    };
    let rows = async || -> i64 {
        c.state
            .db
            .read(|c| {
                Ok::<_, picket_core::error::CoreError>(c.query_row(
                    "SELECT (SELECT count(*) FROM unifi_topology) + (SELECT count(*) FROM unifi_topology_spans)
                       + (SELECT count(*) FROM unifi_topology_gaps)",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap()
    };
    let before = rows().await;
    for body in kinds(over).into_iter().chain([event(253_000_000_000_000)]) {
        let (st, v) = post(batch("aaaaaaaaaaaaaaaa", body.clone())).await;
        assert_eq!(
            (st, &v["error"]["code"]),
            (StatusCode::UNPROCESSABLE_ENTITY, &json!("future")),
            "{body}: {v}"
        );
    }
    let mut replaced = batch("aaaaaaaaaaaaaaaa", event(now));
    replaced["generation"] = json!("g-old");
    let (st, v) = post(replaced).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("stale_generation")),
        "read under a controller since replaced: {v}"
    );
    assert_eq!(rows().await, before);
    for body in kinds(last) {
        let (st, v) = post(batch("aaaaaaaaaaaaaaaa", body.clone())).await;
        assert_eq!(st, StatusCode::OK, "{body}: {v}");
    }
    assert_eq!(rows().await, before + 4);
    // The edge sends it again; meanwhile core's time has come to it.
    time.advance(Duration::from_secs(1));
    let (st, v) = post(batch("bbbbbbbbbbbbbbbb", event(over))).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(1)), "{v}");
}

/// An edge whose earlier controllers left as many redirect rules as core keeps for it: a further one
/// waits, the network says why, and it is taken by itself once one is dismissed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirect_rule_waits_for_room_and_the_network_says_so() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let mut r = read("r1", time.now(), true, "Emma");
    r["capabilities"]["nat"] = json!(true);
    post_read(&c, &e1, &r).await;
    let g = generation(&c, &e1).await;
    bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    let key = picket_api::unifi_nat::nat_key(&e1.id, "lan", picket_api::unifi_nat::Family::Ipv4);
    let (id, own, rev) = (e1.id.clone(), key.clone(), g.clone());
    c.state
        .db
        .write(move |c| {
            c.execute(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 511)
                 INSERT INTO unifi_nat_rules(marker, intent_key, owner_edge, network_id, family, generation,
                     state, reported_by, first_at, updated_at)
                 SELECT format('%016x', i), 'old', ?1, 'gone', 'ipv4', 'g-old', 'unproven', ?1, 't', 't' FROM n",
                [&id],
            )?;
            // Its own earlier rule, which somebody changed in UniFi, is no reason to say nothing.
            c.execute(
                "UPDATE unifi_nat_rules SET intent_key = ?1, generation = ?2, network_id = 'lan', state = 'released'
                 WHERE marker = '0000000000000001'",
                [&own, &rev],
            )?;
            Ok::<_, picket_core::error::CoreError>(())
        })
        .await
        .unwrap();
    let marker = "aaaaaaaaaaaaaaaa";
    let (mut ws, _) = e1.session(hello("b1")).await;
    let mut report = async || {
        let mut hb = heartbeat("b1", time.now(), 1000, 0);
        hb["applied"]["controller_nat_rules"] = json!({marker: {"marker": marker, "key": key, "generation": g,
            "edge": e1.id, "network": "lan", "family": "ipv4", "state": "creating", "at": 1}});
        stored_heartbeat(&c, &e1, &mut ws, json!({"type": "heartbeat", "data": hb})).await;
        let rows = policies(&c, "").await;
        row(&rows, &e1.id, "lan")["reason"].clone()
    };
    let listed = async || nat_requests(&e1).await.1.iter().any(|r| r["marker"] == marker);
    let reason = report().await;
    assert!(!listed().await, "no room");
    assert!(reason.as_str().is_some_and(|r| r.contains("dismiss")), "{reason}");
    // Also on a VPN network, which always has something it can't do.
    let networks = r["site"]["networks"].clone();
    for (id, vpn) in [("r2", true), ("r3", false)] {
        time.advance(Duration::from_secs(1));
        let mut again = read(id, time.now(), true, "Emma");
        again["capabilities"]["nat"] = json!(true);
        again["site"]["networks"] = networks.clone();
        if vpn {
            let mut all = again["site"]["networks"].as_array_mut().unwrap().iter_mut();
            let lan = all.find(|n| n["id"] == "lan").unwrap();
            lan["purpose"] = json!("remote-user-vpn");
            lan["vpn"] = json!("wireguard_server");
        }
        post_read(&c, &e1, &again).await;
        let reason = report().await;
        assert!(
            reason.as_str().is_some_and(|r| r.contains("dismiss")),
            "{id}: {reason}"
        );
    }
    let path = "/unifi/network-policies/cleanup/0000000000000000";
    let (st, v) = send_ui(&c, Method::DELETE, path, None).await;
    assert!(st.is_success(), "{st} {v}");
    assert_eq!(report().await, Value::Null);
    until("the rule in e1's manifest", || async { listed().await }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn later_verification_clears_earlier_read_back_error() {
    let (c, e1, _e2) = setup(json!({})).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let earlier = Timestamp::from_second(Timestamp::now().as_second() - 30).unwrap();
    post_read(&c, &e1, &read("r1", earlier, true, "Emma")).await;
    let rename = |mac: &str, name: &str| json!({"rename_client": {"mac": mac, "name": name}});
    let w1 = request_write(&c, &e1, rename(MAC2, "Printer")).await;
    let id1 = w1["id"].as_str().unwrap().to_owned();
    let w2 = request_write(&c, &e1, rename(MAC1, "Ella")).await;
    let id2 = w2["id"].as_str().unwrap().to_owned();

    // Order 1 (verify_by_snapshot): read arrives before heartbeat carrying accepted + mismatch error.
    let now = Timestamp::now().as_second();
    let mut r2 = read("r2", Timestamp::now(), true, "Emma");
    r2["site"]["clients"][1]["name"] = json!("Printer");
    post_read(&c, &e1, &r2).await;

    let err = json!({"code": "mismatch", "detail": "the read-back doesn't show it yet"});
    let (mut ws, _) = e1.session(hello("b1")).await;
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["applied"] = json!({"controller_writes": {
        id1.clone(): {"state": "accepted", "at": now - 2, "error": err},
        id2.clone(): {"state": "accepted", "at": now - 2, "error": err},
    }});
    stored_heartbeat(&c, &e1, &mut ws, json!({"type": "heartbeat", "data": hb})).await;

    // Order 2 (verify_writes): subsequent read arrives after heartbeat carrying accepted + mismatch error.
    let r3_at = Timestamp::from_second(now + 2).unwrap();
    let mut r3 = read("r3", r3_at, true, "Ella");
    r3["site"]["clients"][1]["name"] = json!("Printer");
    post_read(&c, &e1, &r3).await;

    let (_, writes) = get(&c, &format!("/unifi/writes?edge={}", e1.id)).await;
    for id in [&id1, &id2] {
        let row = writes
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["id"] == id.as_str())
            .unwrap();
        assert_eq!(row["state"], "verified", "{row}");
        assert!(
            row["error"].is_null(),
            "verification must clear earlier read-back error: {row}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multiple_gateways_refuse_gateway_effective_profiles() {
    let (c, e1, _e2) = setup(json!({})).await;
    let mut r = read("r1", Timestamp::now(), true, "Emma");
    r["site"]["devices"] = json!([
        {"id": "d-1", "mac": "dd:00:00:00:00:01", "name": "GW-1", "type": "udm", "adoption": "adopted", "is_gateway": true, "connected": true},
        {"id": "d-2", "mac": "dd:00:00:00:00:02", "name": "GW-2", "type": "udm", "adoption": "adopted", "is_gateway": true, "connected": true},
        {"id": "d-3", "mac": "dd:00:00:00:00:03", "name": "Switch", "type": "usw", "adoption": "adopted", "is_gateway": false, "connected": true}
    ]);
    r["site"]["tags"] = json!([
        {"id": "t-home", "name": "Picket:Default:home", "members": ["dd:00:00:00:00:01", "dd:00:00:00:00:02", "dd:00:00:00:00:03"]}
    ]);
    let (st, v) = post_read(&c, &e1, &r).await;
    assert_eq!(st, StatusCode::OK, "{v}");

    let (st, devices) = get(&c, &format!("/unifi/devices?edge={}", e1.id)).await;
    assert_eq!(st, StatusCode::OK, "{devices}");
    let find = |mac: &str| {
        devices
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["mac"] == mac)
            .unwrap()
    };
    for gw in ["dd:00:00:00:00:01", "dd:00:00:00:00:02"] {
        let eff = &find(gw)["effective"][0];
        assert_eq!(eff["ordinary"]["refusal"], "gateway_unverified", "{eff}");
        assert_eq!(eff["named"]["refusal"], "gateway_unverified", "{eff}");
    }
    let sw = &find("dd:00:00:00:00:03")["effective"][0];
    assert_eq!(sw["ordinary"]["profile"], "home", "{sw}");
    assert_eq!(sw["named"]["profiles"], json!(["home"]), "{sw}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn assignment_pruning_uses_unifi_window_at_both_retention_boundaries() {
    use picket_core::scheduler::HeavyJob;

    for (query_logs, keep_age_mins, prune_age_mins) in [
        // query_logs + 1h boundary (72h + 1h = 73h)
        ("72h", 72 * 60 + 30, 73 * 60 + 10),
        // 6h alert-enrichment floor when query_logs is short (1h -> 6h)
        ("1h", 5 * 60 + 30, 6 * 60 + 10),
    ] {
        let now = Timestamp::from_second(1_796_500_000).unwrap();
        let time = picket_core::clock::ManualTime::starting_at(now);
        let c = common::start_core_at(
            Some(json!({"web": {"tls": "off"}, "retention": {"short_term": query_logs}})),
            &time,
        )
        .await;
        let edge = FakeEdge::registered(&c, "edge-ret").await;
        let keep_at =
            picket_api::time::format_micros(&(now - jiff::SignedDuration::from_mins(keep_age_mins)));
        let prune_at =
            picket_api::time::format_micros(&(now - jiff::SignedDuration::from_mins(prune_age_mins)));
        let edge_id = edge.id.clone();
        c.state
            .db
            .write(move |db| {
                db.execute(
                    "INSERT INTO unifi_assignments(edge_id, assignment_id, generation, site_id, created_at, body_json)
                     VALUES (?1, 'keep-me', 'g1', 's1', ?2, '{}'),
                            (?1, 'prune-me', 'g1', 's1', ?3, '{}')",
                    rusqlite::params![edge_id, keep_at, prune_at],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();

        let mut job = picket_core::retention::RetentionJob::of(&c.state, false);
        while matches!(job.step().await.unwrap(), picket_core::scheduler::Step::More) {}

        let ids: Vec<String> = c
            .state
            .db
            .read(|db| {
                let mut st =
                    db.prepare("SELECT assignment_id FROM unifi_assignments ORDER BY assignment_id")?;
                let rows = st
                    .query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()?;
                Ok::<_, anyhow::Error>(rows)
            })
            .await
            .unwrap();
        assert_eq!(
            ids,
            vec!["keep-me".to_string()],
            "query_logs={query_logs} must keep assignment at {keep_age_mins}m and prune at {prune_age_mins}m"
        );
    }
}

/// Reads dated while Core's clock ran ahead don't keep `unifi_read_failed` open once the clock
/// steps back: a newer stored read still resolves it, both the recovery read that replaces the
/// future-dated snapshot and a later one after a fresh rejection (#1431).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_failed_resolves_after_core_clock_steps_back() {
    let base = Timestamp::from_second(1_796_500_000).unwrap();
    let time = picket_core::clock::ManualTime::starting_at(base + jiff::SignedDuration::from_hours(2));
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let no_groups = |id: &str| {
        let mut r = read(id, time.now(), true, "Emma");
        r["capabilities"]["groups"] = json!(false);
        r["site"]["groups"] = json!([]);
        r["site"]["clients"][0]["groups"] = json!([]);
        r
    };
    let post = async |r: &Value, stored: bool| {
        let (st, v) = post_read(&c, &e1, r).await;
        assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(stored)), "{v}");
    };
    let open = async || {
        let (_, a) = get(&c, "/alerts?kind=unifi_read_failed&state=open").await;
        a["items"].as_array().map_or(0, Vec::len)
    };

    post(&read("r-future", time.now(), true, "Emma"), true).await;
    time.advance(Duration::from_secs(10));
    post(&no_groups("r-rej-future"), false).await;
    assert_eq!(open().await, 1);

    time.step_wall(jiff::SignedDuration::from_hours(-2));
    post(&read("r-rec", time.now(), true, "Emma"), true).await;
    assert_eq!(open().await, 0, "the recovery read resolves it");

    time.advance(Duration::from_secs(60));
    post(&no_groups("r-rej"), false).await;
    assert_eq!(open().await, 1);
    time.advance(Duration::from_secs(60));
    post(&read("r-ok", time.now(), true, "Emma"), true).await;
    assert_eq!(
        open().await,
        0,
        "the future-dated reads still held don't block it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clock_set_back_recovery_removes_future_dated_membership_rows() {
    let base = Timestamp::from_second(1_796_500_000).unwrap();
    let time = picket_core::clock::ManualTime::starting_at(base + jiff::SignedDuration::from_hours(2));
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    put_entity(&c, "profiles", "kids", json!({"id": "kids", "name": "kids"})).await;
    let e1 = FakeEdge::registered(&c, "e1").await;
    let generation = common::unifi::connect(&c, &e1.id).await;

    // Initial read recorded while Core's clock was 2 hours ahead.
    let future_read = read("r-future", time.now(), true, "FutureName");
    let (st, v) = post_read(&c, &e1, &future_read).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");

    // Core's clock steps back by 2 hours; a recovery read arrives with updated membership (no groups).
    time.step_wall(jiff::SignedDuration::from_hours(-2));
    let mut recovery = read("r-recovery", time.now(), true, "RecoveredName");
    recovery["site"]["clients"][0]["groups"] = json!([]);
    recovery["site"]["groups"] = json!([]);
    let (st, v) = post_read(&c, &e1, &recovery).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");

    // Advance past the old future timestamp: the superseded future-dated membership must not reappear.
    time.advance(Duration::from_secs(3 * 3600));
    let after_ms = time.now().as_millisecond();
    let (future_rows, membership): (i64, Vec<String>) = c
        .state
        .db
        .read(move |db| {
            let future_rows: i64 = db.query_row(
                "SELECT count(*) FROM unifi_membership WHERE read_id = 'r-future'",
                [],
                |r| r.get(0),
            )?;
            // Query active membership at after_ms under (generation, s1).
            let membership: Vec<String> = db
                .prepare(
                    "SELECT objects FROM unifi_membership WHERE generation = ?1 AND site_id = 's1'
                       AND mac = ?2 AND at_ms <= ?3 ORDER BY at_ms DESC, id DESC LIMIT 1",
                )?
                .query_map(rusqlite::params![generation, MAC1, after_ms], |r| {
                    r.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>((future_rows, membership))
        })
        .await
        .unwrap();
    assert_eq!(
        future_rows, 0,
        "future-dated membership row must be pruned on recovery"
    );
    assert_eq!(
        membership,
        vec![String::new()],
        "recovered empty membership stays active"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_enrichment_notifies_open_consumers_and_alert_detail_reads_coherently() {
    let (c, e1, _) = setup(json!({})).await;
    let generation = generation(&c, &e1).await;
    let now = c.state.clock.now();
    let (st, v) = post_read(
        &c,
        &e1,
        &read("r1", now - jiff::SignedDuration::from_mins(5), true, "KidTablet"),
    )
    .await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");

    let alert = c
        .state
        .alerts
        .raise(
            picket_core::alerts::RaiseSpec::new(
                "category_blocked",
                picket_core::alerts::Severity::Warning,
                format!("category_blocked:{}:enrich-notify", e1.id),
                "Blocked notify",
                json!({"edge": e1.id, "device": MAC1}),
            )
            .edge(&e1.id),
        )
        .await
        .unwrap();
    let edge_id = e1.id.clone();
    let gen2 = generation.clone();
    let at = now - jiff::SignedDuration::from_mins(2);
    let at_ms = at.as_millisecond();
    let at_s = picket_api::time::format_micros(&at);
    let now_s = picket_api::time::format_micros(&now);
    c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO unifi_assignments(edge_id, assignment_id, generation, site_id, created_at, body_json)
                 VALUES (?1, 'asgn-notify', ?2, 's1', ?3, '{}')",
                rusqlite::params![edge_id, gen2, now_s],
            )?;
            let rec = picket_core::logs::record::Rec {
                edge: edge_id,
                boot: "b1".into(),
                seq: 1,
                ts: at_s,
                client_ip: "192.0.2.10".into(),
                mac: Some(MAC1.into()),
                assignment: Some("asgn-notify".into()),
                network: Some("lan".into()),
                profile: Some("kids".into()),
                ..Default::default()
            };
            picket_core::unifi::topology::capture_in(db, alert.id, &rec, &now_s)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // Subscribe to UI events before posting the topology batch that enriches the alert's location.
    let mut rx = c.state.events.subscribe();
    let topo = json!({
        "batch_id": "b-enrich-notify",
        "generation": generation,
        "site": "s1",
        "events": [{
            "key": "s:enrich:mac1",
            "at_ms": at_ms - 10_000,
            "mac": MAC1,
            "kind": "observed",
            "source": "snapshot",
            "device": false,
            "name": "KidTablet",
            "network": "lan",
            "wired": true,
            "uplink": {"switch_mac": "dd:00:00:00:00:01", "port": 4, "port_name": "Playroom"},
            "ips": ["192.0.2.10"]
        }],
        "history_from_ms": at_ms - 20_000,
        "history_to_ms": at_ms + 20_000
    });
    let r = e1
        .http
        .post(e1.url(picket_api::edge_api::paths::UNIFI_TOPOLOGY))
        .header("Content-Encoding", "gzip")
        .header("Content-Type", "application/json")
        .body(common::edge::gzip(topo.to_string().as_bytes()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Core's coalesced alert notification path must announce the enriched alert ID.
    let notified = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rx.recv().await {
                Ok(ev) if ev.kind == "alert" => {
                    if ev.data["alerts"]
                        .as_array()
                        .is_some_and(|arr| arr.iter().any(|item| item["id"] == alert.id))
                    {
                        break true;
                    }
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(_) => break false,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(notified, "late enrichment must notify open alert consumers");

    // GET /alerts/{id} returns coherent alert, history, and enriched device_context in one snapshot.
    let (st, detail) = get(&c, &format!("/alerts/{}", alert.id)).await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert_eq!(detail["alert"]["count"], 1);
    assert_eq!(detail["device_context"]["location"], "observed");
    assert_eq!(detail["device_context"]["port"], 4);
    assert_eq!(detail["device_context"]["port_name"], "Playroom");
}

/// #845: Deleting profiles with queued writes while the edge is offline immediately frees queue
/// capacity for automatic and operator writes; recreating a deleted profile expires its queued
/// `DeleteGroup`; legitimate `DeleteGroup` writes stay deliverable and late results are recorded
/// without reissuing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_and_recreating_profiles_frees_queued_unifi_writes() {
    let (c, e1, _e2) = setup(json!({})).await;
    // Initial snapshot already holds groups/tags for `default`, `home`, `kids` and `gone` so only
    // the temporary profiles below queue CreateGroup writes, and deleting `gone` queues DeleteGroup.
    let mut r1 = read("r-845-1", Timestamp::now(), true, "Emma");
    for (p, idx) in [("default", 0), ("home", 1), ("kids", 2), ("gone", 3)] {
        for (role, prefix) in [("prof", "Picket:Default"), ("allow", "Picket:Allow")] {
            let name = format!("{prefix}:{p}");
            let groups = r1["site"]["groups"].as_array_mut().unwrap();
            if !groups.iter().any(|g| g["name"] == name) {
                groups.push(json!({"id": format!("g-{role}-{idx}"), "name": name, "members": []}));
            }
            let tags = r1["site"]["tags"].as_array_mut().unwrap();
            if !tags.iter().any(|t| t["name"] == name) {
                tags.push(json!({"id": format!("t-{role}-{idx}"), "name": name, "members": []}));
            }
        }
    }
    r1["site"]["groups"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "g-prof-none", "name": "Picket:Default:none", "members": []}));
    r1["site"]["tags"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "t-prof-none", "name": "Picket:Default:none", "members": []}));
    put_entity(&c, "profiles", "gone", json!({"id": "gone", "name": "gone"})).await;
    post_read(&c, &e1, &r1).await;

    // Create 5 temporary profiles while the edge is offline: each asks for 4 CreateGroup writes
    // (exceeding MAX_WAITING = 16 if deleted profiles didn't free their slots).
    for i in 0..5 {
        let pid = format!("temp-{i}");
        put_entity(&c, "profiles", &pid, json!({"id": pid, "name": pid})).await;
    }
    check(&c).await;
    let waiting_before = c
        .state
        .db
        .read({
            let edge = e1.id.clone();
            move |db| {
                Ok::<_, picket_core::CoreError>(picket_core::unifi::store::waiting_writes(
                    db,
                    &edge,
                    Timestamp::now(),
                )?)
            }
        })
        .await
        .unwrap();
    assert_eq!(waiting_before, 16, "automatic writes hit MAX_WAITING=16");

    // Delete all 5 temp profiles (edge still offline) -> obsolete CreateGroup writes immediately
    // expire and release the queue.
    for i in 0..5 {
        let pid = format!("temp-{i}");
        let (st, v) = send_ui(&c, Method::DELETE, &format!("/profiles/{pid}"), None).await;
        assert!(st.is_success(), "delete {pid}: {st} {v}");
    }
    let waiting_after_delete = c
        .state
        .db
        .read({
            let edge = e1.id.clone();
            move |db| {
                Ok::<_, picket_core::CoreError>(picket_core::unifi::store::waiting_writes(
                    db,
                    &edge,
                    Timestamp::now(),
                )?)
            }
        })
        .await
        .unwrap();
    assert_eq!(
        waiting_after_delete, 0,
        "obsolete writes must be freed immediately"
    );

    // Record one expired CreateGroup id so we can test late edge acknowledgement below.
    let (_, all_writes) = get(&c, "/unifi/writes").await;
    let expired_create_id = all_writes
        .as_array()
        .unwrap()
        .iter()
        .find(|w| {
            w["state"] == "expired"
                && w["op"]["create_group"]["name"]
                    .as_str()
                    .is_some_and(|n| n.contains("temp-"))
        })
        .expect("deleted profile's CreateGroup should be marked expired")["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Automatic writes can now use the released capacity immediately (e.g. DeleteGroup for `gone`
    // and CreateGroup for a fresh profile `fresh`).
    let (st, v) = send_ui(&c, Method::DELETE, "/profiles/gone", None).await;
    assert!(st.is_success(), "{st} {v}");
    put_entity(&c, "profiles", "fresh", json!({"id": "fresh", "name": "fresh"})).await;
    check(&c).await;
    let queued = asked(&c, &e1).await;
    assert!(
        queued
            .iter()
            .any(|(_, op)| op["delete_group"]["name"] == "Picket:Default:gone"),
        "valid DeleteGroup must remain deliverable: {queued:?}"
    );
    assert!(
        queued
            .iter()
            .any(|(_, op)| op["create_group"]["name"] == "Picket:Default:fresh"),
        "automatic writes must immediately reuse released capacity: {queued:?}"
    );

    // Operator write also succeeds immediately without waiting for WRITE_TTL_S.
    request_write(&c, &e1, json!({"rename_client": {"mac": MAC2, "name": "Freed"}})).await;

    // Recreating `gone` while its DeleteGroup is queued expires that DeleteGroup and frees its slot.
    put_entity(&c, "profiles", "gone", json!({"id": "gone", "name": "gone"})).await;
    let queued_after_recreate = asked(&c, &e1).await;
    assert!(
        !queued_after_recreate
            .iter()
            .any(|(_, op)| op["delete_group"]["name"] == "Picket:Default:gone"),
        "recreating profile must expire its queued DeleteGroup: {queued_after_recreate:?}"
    );

    // A late edge result for the expired CreateGroup is recorded without reissuing it.
    let (mut ws, _) = e1.session(hello("b-845")).await;
    let mut hb = heartbeat("b-845", Timestamp::now(), 1000, 0);
    hb["applied"] = json!({
        "controller_writes": {
            (expired_create_id.as_str()): {
                "state": "accepted",
                "created": "g-late-created",
                "at": Timestamp::now().as_second() - 1
            }
        }
    });
    stored_heartbeat(&c, &e1, &mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let (_, writes_after_late) = get(&c, "/unifi/writes").await;
    let late = writes_after_late
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["id"] == expired_create_id)
        .unwrap();
    assert_eq!(late["state"], "accepted", "late result must be recorded: {late}");
    assert!(
        !asked(&c, &e1)
            .await
            .iter()
            .any(|(id, _)| id == &expired_create_id),
        "expired write must not be reissued"
    );
}

/// The controller in force of `edge`'s manifest: its generation, and the address the edge may write at.
async fn writable_at(edge: &FakeEdge) -> Option<(String, String)> {
    let a = edge.manifest(None).await.2["requests"]["controller_authority"].clone();
    Some((
        a["generation"].as_str()?.to_owned(),
        a["url"].as_str()?.to_owned(),
    ))
}

/// Only the console's address changes: bindings, the assignment's lease and the redirects go on. The
/// edge may write again once a read at the new address has shown the same site and gateway, and at
/// once when the old address comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_address_of_the_same_console_keeps_everything_in_force() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let render = || async { c.state.edges.publisher.render(&c.state, None).await.unwrap() };
    let (old, new) = ("https://192.168.1.1", "https://console.example");
    let ago = |s| time.now() - jiff::SignedDuration::from_secs(s);
    let with_nat = |id: &str, at| {
        let mut r = read(id, at, true, "Emma");
        r["capabilities"]["nat"] = json!(true);
        r
    };
    post_read(&c, &e1, &with_nat("r1", ago(50))).await;
    bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    let g = generation(&c, &e1).await;
    put_policy(
        &c,
        &e1.id,
        &g,
        json!({"network": "lan", "destination": "monitor"}),
    )
    .await;
    render().await;
    let before = e1.manifest(None).await.2;
    assert!(before["assignment"]["id"].is_string(), "{before}");
    assert!(before["requests"]["controller_nat"][0].is_object(), "{before}");
    assert_eq!(writable_at(&e1).await, Some((g.clone(), old.to_owned())));
    let in_force = |m: &Value| {
        assert_eq!(m["assignment"]["id"], before["assignment"]["id"], "{m}");
        assert_eq!(
            m["requests"]["controller_nat"], before["requests"]["controller_nat"],
            "{m}"
        );
    };
    let bound = || async {
        let state = get(&c, "/unifi/bindings").await.1[0]["state"].clone();
        let rows = policies(&c, &format!("?edge={}", e1.id)).await;
        let lan = row(&rows, &e1.id, "lan");
        assert_eq!(
            (state, &lan["suspended"]),
            (json!("active"), &Value::Null),
            "{lan}"
        );
    };

    // The new address, before any read there: nothing changes, and the edge may write nothing.
    connect(&c, &e1, json!({"url": new})).await;
    assert_eq!(generation(&c, &e1).await, g);
    render().await;
    let m = e1.manifest(None).await.2;
    in_force(&m);
    assert_eq!(
        m["assignment"], before["assignment"],
        "the lease isn't renewed either"
    );
    assert_eq!(writable_at(&e1).await, None);
    assert_eq!(e1.config(None).await.2["unifi"]["controller"]["url"], new);
    bound().await;

    // What was read at the old address says nothing of the new one, and what may be another console's
    // refuses nothing.
    let mut late = with_nat("r2", ago(40));
    late["url"] = json!(old);
    assert_error(
        post_read(&c, &e1, &late).await,
        StatusCode::CONFLICT,
        "stale_generation",
    );
    let mut several = read("r3", ago(35), false, "Emma");
    several.as_object_mut().unwrap().remove("site");
    several["error"] = json!({"code": "multi_site_unsupported", "detail": "two sites"});
    assert_eq!(post_read(&c, &e1, &several).await.0, StatusCode::OK);
    // Nor does a read tell the console without a connected gateway.
    let mut unclear = with_nat("r4", ago(30));
    unclear["site"]["devices"][0]["connected"] = json!(false);
    unclear["site"]["networks"] = json!([]);
    let (st, v) = post_read(&c, &e1, &unclear).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(false)), "{v}");
    let last = edge_status(&c, &e1).await["last_read"].clone();
    assert_eq!(last["error"]["code"], "console_unproven", "{last}");
    render().await;
    let m = e1.manifest(None).await.2;
    in_force(&m);
    assert_eq!(m["assignment"], before["assignment"]);
    assert_eq!(writable_at(&e1).await, None);

    // The way back needs no read: that address is proven.
    connect(&c, &e1, json!({})).await;
    render().await;
    in_force(&e1.manifest(None).await.2);
    assert_eq!(writable_at(&e1).await, Some((g.clone(), old.to_owned())));

    // The same site and gateway at the new address prove it.
    connect(&c, &e1, json!({"url": new})).await;
    let (st, v) = post_read(&c, &e1, &with_nat("r5", ago(20))).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    until("the edge may write at the new address", || async {
        writable_at(&e1).await == Some((g.clone(), new.to_owned()))
    })
    .await;
    in_force(&e1.manifest(None).await.2);
    bound().await;

    // Now the old one is the new one.
    connect(&c, &e1, json!({})).await;
    render().await;
    assert_eq!(writable_at(&e1).await, None);
    post_read(&c, &e1, &with_nat("r6", ago(10))).await;
    until("and at the old one again", || async {
        writable_at(&e1).await == Some((g.clone(), old.to_owned()))
    })
    .await;
    in_force(&e1.manifest(None).await.2);
    bound().await;
}

/// A config Core holds back follows the console's address too: without its controller, the edge would
/// refuse DNS and read nothing that could prove the new address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_config_follows_the_consoles_address() {
    use picket_api::envelope::{self, KeyPair};
    use picket_core::edges::publish::HeldReason;

    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let publisher = &c.state.edges.publisher;
    let mut h = hello("initial");
    h["have"]["secrets_key"] = json!(KeyPair::generate().unwrap().report());
    let (ws, _) = e1.session(h).await;
    let ago = |s| time.now() - jiff::SignedDuration::from_secs(s);
    post_read(&c, &e1, &read("r1", ago(20), true, "Emma")).await;
    bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    common::settled(&c).await;
    publisher.render(&c.state, None).await.unwrap();
    let before = e1.config(None).await.2["unifi"]["controller"].clone();
    let lease = e1.manifest(None).await.2["assignment"].clone();
    assert!(!before["api_key_revision"].as_str().unwrap().is_empty());
    drop(ws);

    let mut h = hello("unsealable");
    let unsealable = envelope::PublicKey::new(
        [0; envelope::X25519_PUBLIC_LEN],
        [0; envelope::ML_KEM_768_PUBLIC_LEN],
    );
    h["have"]["secrets_key"] = json!(unsealable.to_report());
    let (_ws, _) = e1.session(h).await;
    for url in ["https://console.example", "https://192.168.1.1"] {
        connect(&c, &e1, json!({"url": url})).await;
        publisher.render(&c.state, None).await.unwrap();
        assert_eq!(
            publisher.served(&e1.id).1.held.unwrap().reason,
            HeldReason::CannotSeal
        );
        let mut want = before.clone();
        want["url"] = json!(url);
        assert_eq!(e1.config(None).await.2["unifi"]["controller"], want);
        assert_eq!(e1.manifest(None).await.2["assignment"], lease);
    }
}

/// The first answers after an update may name no old id and no connected gateway: they tell nothing of the console,
/// and the edge is told why. Without a recorded gateway, nothing else could tell it later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_site_without_a_connected_gateway_tells_nothing() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
    let (c, e1, e2) = setup_at(json!({}), &time).await;
    connect(&c, &e2, json!({})).await;
    let read_of = |id: &str, ago: i64, site: &str, gateway: Option<&str>| {
        let at = time.now() - jiff::SignedDuration::from_secs(ago);
        let mut r = read(id, at, true, "Emma");
        r["site"]["id"] = json!(site);
        r["site"]["current_id"] = json!(site);
        r["site"]["networks"][0]["id"] = json!(format!("lan-{site}"));
        let device = &mut r["site"]["devices"][0];
        device["connected"] = json!(gateway.is_some());
        device["mac"] = json!(gateway.unwrap_or("dd:00:00:00:00:01"));
        r
    };
    let own = Some("dd:00:00:00:00:01");
    post_read(&c, &e1, &read_of("r1", 50, "s1", own)).await;
    bind(&c, &e1, json!({"object": "lan-s1", "profile": "home"})).await;
    let g = generation(&c, &e1).await;
    let state = async || get(&c, "/unifi/bindings").await.1[0]["state"].clone();
    for (id, ago) in [("r2", 40), ("r3", 30)] {
        let (st, v) = post_read(&c, &e1, &read_of(id, ago, "s2", None)).await;
        assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(false)), "{v}");
        assert_eq!(v["unclear"]["code"], "console_unproven", "{v}");
        let last = edge_status(&c, &e1).await["last_read"].clone();
        assert_eq!(last["error"]["code"], "console_unproven", "{last}");
        assert_eq!(
            (generation(&c, &e1).await, state().await),
            (g.clone(), json!("active"))
        );
    }
    let (_, v) = post_read(&c, &e1, &read_of("r4", 20, "s1", own)).await;
    assert_eq!((&v["stored"], &v["unclear"]), (&json!(true), &Value::Null), "{v}");
    // Another gateway is connected: a really different console.
    let other = read_of("r5", 10, "s2", Some("dd:00:00:00:00:09"));
    assert_error(
        post_read(&c, &e1, &other).await,
        StatusCode::CONFLICT,
        "stale_generation",
    );
    assert_ne!(generation(&c, &e1).await, g);
    assert_eq!(state().await, "controller_changed");

    // An edge whose reads never showed a gateway.
    let g = generation(&c, &e2).await;
    let with = |mut r: Value| {
        r["generation"] = json!(g);
        r
    };
    let (st, v) = post_read(&c, &e2, &with(read_of("f1", 40, "s1", None))).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    assert_error(
        post_read(&c, &e2, &with(read_of("f2", 30, "s2", None))).await,
        StatusCode::CONFLICT,
        "stale_generation",
    );
    assert_ne!(generation(&c, &e2).await, g);
}

/// Anything but the address of the same console is another controller: its networks wait to be confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_console_or_other_trust_needs_the_networks_confirmed() {
    let new = "https://console.example";
    let another_site = |r: &mut Value| r["site"]["id"] = json!("s2");
    let another_gateway = |r: &mut Value| r["site"]["devices"][0]["mac"] = json!("dd:00:00:00:00:09");
    // The old site under a new id, as after the update to UniFi Network 11, but on another gateway.
    let a_copy = |r: &mut Value| {
        r["site"]["current_id"] = json!("s1-new");
        r["site"]["devices"][0]["mac"] = json!("dd:00:00:00:00:09");
    };
    type Change = fn(&mut Value);
    let read_there: [(&str, &str, Change); 3] = [
        ("site", new, another_site),
        ("gateway", new, another_gateway),
        ("gateway with a copy", "https://192.168.1.1", a_copy),
    ];
    for (what, url, change) in read_there {
        let time =
            picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
        let (c, e1, _e2) = setup_at(json!({}), &time).await;
        let ago = |s| time.now() - jiff::SignedDuration::from_secs(s);
        post_read(&c, &e1, &read("r1", ago(20), true, "Emma")).await;
        bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
        let g = generation(&c, &e1).await;
        bind(
            &c,
            &e1,
            json!({"object": "lan", "profile": "kids", "additional": true}),
        )
        .await;
        let enforce = || json!({"network": "lan", "destination": "enforce"});
        put_policy(&c, &e1.id, &g, enforce()).await;
        connect(&c, &e1, json!({"url": url})).await;
        assert_eq!(generation(&c, &e1).await, g);
        let lost = async || {
            let (_, a) = get(&c, "/alerts?kind=unifi_profiles_lost&state=open").await;
            a["items"].as_array().cloned().unwrap()
        };
        assert_eq!(lost().await.len(), 0);
        let mut r = read("r2", ago(10), true, "Emma");
        change(&mut r);
        assert_error(
            post_read(&c, &e1, &r).await,
            StatusCode::CONFLICT,
            "stale_generation",
        );
        assert_ne!(generation(&c, &e1).await, g, "another {what}");
        let state = get(&c, "/unifi/bindings").await.1[0]["state"].clone();
        assert_eq!(state, "controller_changed", "another {what}");
        let alerts = lost().await;
        assert_eq!(alerts.len(), 1, "another {what}: {alerts:?}");
        let title = |a: &[Value]| a[0]["title"].as_str().unwrap().to_owned();
        assert!(
            title(&alerts).contains("LAN has no profile, so DNS is refused there; LAN has no"),
            "{alerts:?}"
        );
        // It is the console of the new generation, whose networks can be confirmed.
        r["read_id"] = json!("r3");
        let (st, v) = post_read(&c, &e1, &r).await;
        assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
        check(&c).await;
        assert_eq!(lost().await.len(), 1, "another {what}: not confirmed yet");
        let (_, bindings) = get(&c, "/unifi/bindings").await;
        let binding = |additional: bool| {
            let all = bindings.as_array().unwrap();
            all.iter().find(|b| b["additional"] == additional).unwrap()["id"].clone()
        };
        let id = binding(false);
        bind(&c, &e1, json!({"id": id, "object": "lan", "profile": "home"})).await;
        check(&c).await;
        let alerts = lost().await;
        assert!(!title(&alerts).contains("DNS is refused"), "{alerts:?}");
        assert!(
            title(&alerts).contains("LAN has no destination access"),
            "{alerts:?}"
        );
        assert!(
            title(&alerts).contains("LAN may no longer name additional profiles"),
            "{alerts:?}"
        );
        put_policy(&c, &e1.id, &generation(&c, &e1).await, enforce()).await;
        let more = json!({"id": binding(true), "object": "lan", "profile": "kids", "additional": true});
        bind(&c, &e1, more).await;
        check(&c).await;
        assert_eq!(lost().await.len(), 0, "another {what}");
    }

    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    put_secret(&c, "other_key", "k-456").await;
    put_entity(
        &c,
        "trust-stores",
        "private",
        json!({"id": "private", "name": "private", "mozilla_roots": true}),
    )
    .await;
    let mut g = generation(&c, &e1).await;
    // Each also together with a new address; the last has no gateway recorded to know the console by.
    for (i, extra) in [
        json!({"pin_sha256": OTHER_PIN}),
        json!({"url": new, "api_key_secret": "other_key"}),
        json!({"url": new, "trust_store": "private"}),
        json!({"url": new, "pin_sha256": OTHER_PIN}),
        json!({"url": "https://192.168.1.9", "pin_sha256": OTHER_PIN}),
    ]
    .into_iter()
    .enumerate()
    {
        let mut r = read(&format!("t{i}"), time.now(), true, "Emma");
        if i == 4 {
            r["site"]["devices"] = json!([]);
        }
        post_read(&c, &e1, &r).await;
        connect(&c, &e1, extra.clone()).await;
        let now = generation(&c, &e1).await;
        assert_ne!(now, g, "{extra}");
        g = now;
    }
}

/// An older Network application than supported is warned about, until a read shows a newer one. A version that
/// can't be read says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_network_application_is_warned_about() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let min = picket_core::settings::min_network_version().unwrap();
    for (i, (version, open)) in [
        (json!("10.6.109"), 1),
        (json!(min), 0),
        (json!("9.5.21"), 1),
        (json!("999.0.0"), 0),
        (Value::Null, 0),
        (json!("beta"), 0),
    ]
    .into_iter()
    .enumerate()
    {
        time.advance(Duration::from_secs(60));
        let mut r = read(&format!("v{i}"), time.now(), true, "Emma");
        r["version"] = version.clone();
        let (st, v) = post_read(&c, &e1, &r).await;
        assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
        check(&c).await;
        let (_, a) = get(&c, "/alerts?kind=unifi_version_unsupported&state=open").await;
        assert_eq!(a["items"].as_array().unwrap().len(), open, "{version}: {a}");
    }
}

/// Reads after UniFi gave everything new ids lack a network's old one: its settings are kept for a day, and apply
/// again as soon as a read has it. A network that is still gone then was deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_network_is_deleted_for_a_day_after_new_ids() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let (generation, url) = (generation(&c, &e1).await, "https://192.168.1.1");
    let next = async |after_s: u64, lan: &str, site: &str| {
        time.advance(Duration::from_secs(after_s));
        let mut r = read(
            &format!("at-{}", time.now().as_second()),
            time.now(),
            true,
            "Emma",
        );
        (r["generation"], r["url"]) = (json!(generation), json!(url));
        r["site"]["current_id"] = json!(site);
        r["site"]["networks"][0]["id"] = json!(lan);
        let (st, v) = post_read(&c, &e1, &r).await;
        assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    };
    let state = async || get(&c, "/unifi/bindings").await.1[0]["state"].clone();
    next(60, "lan", "s1").await;
    bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    let enforce = json!({"network": "lan", "destination": "enforce"});
    put_policy(&c, &e1.id, &generation, enforce).await;
    for _ in 0..2 {
        next(60, "lan-new", "s1-new").await;
        assert_eq!(state().await, "object_missing");
    }
    next(60, "lan", "s1-new").await;
    assert_eq!(state().await, "active");
    let rows = policies(&c, &format!("?edge={}", e1.id)).await;
    let lan = row(&rows, &e1.id, "lan");
    assert_eq!(lan["policy"]["destination"], "enforce");
    assert_eq!(lan["suspended"], json!(null), "{lan}");

    // The way back to the old ids starts the day again.
    const DAY: u64 = 86_400;
    // A console session doesn't last that long.
    let kept = async || {
        let bound = c.state.db.read(|t| {
            let n = t.query_row("SELECT count(*) FROM unifi_bindings", [], |r| r.get::<_, i64>(0))?;
            Ok::<_, picket_core::CoreError>(n)
        });
        let model = c.state.config.model().await.unwrap();
        (
            bound.await.unwrap(),
            model.edges[&e1.id].settings.unifi.networks.len(),
        )
    };
    next(DAY, "lan", "s1").await;
    next(DAY - 7200, "lan-new", "s1").await;
    next(7140, "lan-new", "s1").await;
    assert_eq!(
        kept().await,
        (1, 1),
        "missing for over an hour, but within the day"
    );
    next(60, "lan-new", "s1").await;
    assert_eq!(kept().await, (0, 0));
}

/// One read that lacks a network says nothing yet: its settings are kept, and apply again with the next read that
/// has it. It was deleted once complete reads some minutes apart all lack it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_incomplete_answer_deletes_no_network() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let (generation, url) = (generation(&c, &e1).await, "https://192.168.1.1");
    let next = async |after_s: u64, listed: bool| {
        time.advance(Duration::from_secs(after_s));
        let id = format!("at-{}", time.now().as_second());
        let mut r = read(&id, time.now(), true, "Emma");
        (r["generation"], r["url"]) = (json!(generation), json!(url));
        if !listed {
            let networks = r["site"]["networks"].as_array_mut().unwrap();
            networks.retain(|n| n["id"] != "lan");
            assert!(!networks.is_empty());
        }
        let (st, v) = post_read(&c, &e1, &r).await;
        assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    };
    next(60, true).await;
    bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    let enforce = json!({"network": "lan", "destination": "enforce"});
    put_policy(&c, &e1.id, &generation, enforce).await;

    next(60, false).await;
    next(60, true).await;
    let (_, bindings) = get(&c, "/unifi/bindings").await;
    assert_eq!(bindings[0]["state"], "active", "{bindings}");
    let rows = policies(&c, &format!("?edge={}", e1.id)).await;
    assert_eq!(row(&rows, &e1.id, "lan")["policy"]["destination"], "enforce");

    // Still gone an hour later: deleted.
    next(60, false).await;
    next(1800, false).await;
    let (_, bindings) = get(&c, "/unifi/bindings").await;
    assert_eq!(bindings[0]["state"], "object_missing", "{bindings}");
    next(1800, false).await;
    let (_, bindings) = get(&c, "/unifi/bindings").await;
    assert_eq!(bindings, json!([]));
}

/// Half of the networks are missing from several reads and come back: the redirect is never given up. It goes once
/// a person takes the profile away, also while the network is missing, or with the settings after an hour.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_networks_redirect_goes_with_its_profile() {
    for by_hand in [true, false] {
        let time =
            picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
        let (c, e1, _e2) = setup_at(json!({}), &time).await;
        c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
        let (g, url) = (generation(&c, &e1).await, "https://192.168.1.1");
        let next = async |after_s: u64, all: bool| {
            time.advance(Duration::from_secs(after_s));
            let id = format!("at-{}", time.now().as_second());
            let mut r = read(&id, time.now(), true, "Emma");
            (r["generation"], r["url"]) = (json!(g), json!(url));
            r["capabilities"]["nat"] = json!(true);
            let networks = r["site"]["networks"].as_array_mut().unwrap();
            for (id, subnet) in [("office", "192.168.40.1/24"), ("lab", "192.168.50.1/24")] {
                networks.push(
                    json!({"id": id, "name": id, "purpose": "corporate", "subnets": [subnet],
                    "enabled": true}),
                );
            }
            networks.retain(|n| all || !["lan", "office"].contains(&n["id"].as_str().unwrap()));
            let (st, v) = post_read(&c, &e1, &r).await;
            assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
        };
        next(60, true).await;
        let lan = bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
        bind(&c, &e1, json!({"object": "office", "profile": "kids"})).await;
        let (mut ws, _) = e1.session(hello("b1")).await;
        let mut hb = heartbeat("b1", time.now(), 1000, 0);
        let rules = ["lan", "office"].map(|n| {
            let marker = format!("{n:0>16}").replace(|c: char| !c.is_ascii_hexdigit(), "0");
            let key = picket_api::unifi_nat::nat_key(&e1.id, n, picket_api::unifi_nat::Family::Ipv4);
            let rule_id = format!("bbbbbbbb{marker}");
            let rule = json!({"marker": marker, "key": key, "generation": g, "edge": e1.id, "network": n,
                "family": "ipv4", "rule_id": rule_id, "state": "owned", "at": time.now().as_second()});
            (marker, rule)
        });
        hb["applied"]["controller_nat_rules"] = json!(std::collections::BTreeMap::from(rules));
        stored_heartbeat(&c, &e1, &mut ws, json!({"type": "heartbeat", "data": hb})).await;
        // The networks with an intent, and those whose rule is to be removed, of two rules.
        let asked = async || {
            let (intents, rules) = nat_requests(&e1).await;
            assert_eq!(rules.len(), 2, "{rules:?}");
            let networks = |of: Vec<Value>| -> Vec<String> {
                of.iter()
                    .map(|r| r["network"].as_str().unwrap().to_owned())
                    .collect()
            };
            let removed = rules.into_iter().filter(|r| r["remove"] == true).collect();
            (networks(intents).len(), networks(removed))
        };
        until("both redirects", async || asked().await == (2, vec![])).await;
        for _ in 0..3 {
            next(60, false).await;
            until("no intent, the rules kept", async || asked().await == (0, vec![])).await;
        }
        next(60, true).await;
        until("both redirects again", async || asked().await == (2, vec![])).await;

        next(60, false).await;
        if by_hand {
            let (st, v) = save_bindings(&c, json!({"delete": [lan["id"]]})).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            let gone = (0, vec!["lan".to_owned()]);
            until("the LAN's removal asked for", async || asked().await == gone).await;
        } else {
            next(1800, false).await;
            until("the rules kept for half an hour", async || {
                asked().await == (0, vec![])
            })
            .await;
            // It also keeps the console's session, which ends after an hour without a request.
            let (_, bindings) = get(&c, "/unifi/bindings").await;
            assert_eq!(bindings.as_array().unwrap().len(), 2, "{bindings}");
            next(1800, false).await;
            until("both removals asked for", async || asked().await.1.len() == 2).await;
            let (_, bindings) = get(&c, "/unifi/bindings").await;
            assert_eq!(bindings, json!([]));
        }
    }
}

/// A read that is older than its maximum age when it arrives is no proof that a network is missing, however many of
/// them come. The hour begins with the first one that is still fresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_read_deletes_no_network() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
    let (c, e1, _e2) = setup_at(json!({"refresh_s": 60, "max_age_s": 900}), &time).await;
    let (generation, url) = (generation(&c, &e1).await, "https://192.168.1.1");
    let next = async |after_s: u64, age_s: i64, listed: bool| {
        time.advance(Duration::from_secs(after_s));
        let id = format!("at-{}", time.now().as_second());
        let at = Timestamp::from_second(time.now().as_second() - age_s).unwrap();
        let mut r = read(&id, at, true, "Emma");
        (r["generation"], r["url"]) = (json!(generation), json!(url));
        if !listed {
            let networks = r["site"]["networks"].as_array_mut().unwrap();
            networks.retain(|n| n["id"] != "lan");
        }
        let (st, v) = post_read(&c, &e1, &r).await;
        assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
        let bound = c.state.db.read(|t| {
            let n = t.query_row("SELECT count(*) FROM unifi_bindings", [], |r| r.get::<_, i64>(0))?;
            Ok::<_, picket_core::CoreError>(n)
        });
        bound.await.unwrap()
    };
    next(60, 0, true).await;
    bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    for _ in 0..3 {
        assert_eq!(next(3700, 1000, false).await, 1);
    }
    assert_eq!(next(60, 0, false).await, 1);
    assert_eq!(next(3600, 0, false).await, 0);
}

/// The hour is Core's own: a read dated by a clock that is ahead or was set back changes nothing in it. A restart
/// of Core starts it anew, and keeps the settings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_networks_hour_is_cores_own() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_800_000_000).unwrap());
    let (c, mut e1, _e2) = setup_at(json!({}), &time).await;
    let (generation, url) = (generation(&c, &e1).await, "https://192.168.1.1");
    let next = async |c: &common::Core, edge: &FakeEdge, after_s: u64, dated_s: i64, listed: bool| {
        time.advance(Duration::from_secs(after_s));
        let id = format!("at-{}", time.now().as_second());
        let at = Timestamp::from_second(time.now().as_second() + dated_s).unwrap();
        let mut r = read(&id, at, true, "Emma");
        (r["generation"], r["url"]) = (json!(generation), json!(url));
        if !listed {
            let networks = r["site"]["networks"].as_array_mut().unwrap();
            networks.retain(|n| n["id"] != "lan");
        }
        let (st, v) = post_read(c, edge, &r).await;
        assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
        let bound = c.state.db.read(|t| {
            let n = t.query_row("SELECT count(*) FROM unifi_bindings", [], |r| r.get::<_, i64>(0))?;
            Ok::<_, picket_core::CoreError>(n)
        });
        bound.await.unwrap()
    };
    next(&c, &e1, 60, -240, true).await;
    bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    // An hour and more by the reads' own times, 50 minutes by Core's.
    assert_eq!(next(&c, &e1, 1800, -1500, false).await, 1);
    assert_eq!(next(&c, &e1, 3000, 50, false).await, 1);

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let opts = picket_core::run::StartOptions {
        time: Some(time.clone()),
        ..Default::default()
    };
    let c = common::start_core_in(dir, c.init.clone(), opts).await;
    c.state.clock.pin(true);
    e1.port = c.info.edge.port();
    assert_eq!(next(&c, &e1, 900, 0, false).await, 1);
    assert_eq!(next(&c, &e1, 3000, 0, false).await, 1);
    // Over an hour since the first read after the restart by Core's clock, less by the reads' own times.
    assert_eq!(next(&c, &e1, 700, -600, false).await, 0);
}

/// #768: A `multi_site_unsupported` read immediately republishes a manifest withholding
/// `controller_authority`, queued writes and NAT requests while keeping the existing DNS lease;
/// the refusal survives >20 subsequent failures (pruning) and rejected complete reads, and clears
/// only after an accepted complete read of a supported controller.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_site_read_withholds_authority_writes_and_nat_until_accepted_recovery() {
    let (c, e1, _e2) = setup(json!({"refresh_s": 60, "max_age_s": 3600})).await;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let mut r1 = read("r-ms-1", t0, true, "Emma");
    r1["capabilities"]["nat"] = json!(true);
    let (st, v) = post_read(&c, &e1, &r1).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;

    // Queue an operator write so we can verify previously queued writes are also withheld.
    let gen1 = generation(&c, &e1).await;
    request_write(&c, &e1, json!({"rename_client": {"mac": MAC2, "name": "Queued"}})).await;

    // Manifest initially has authority, queued write, NAT intent, and DNS lease.
    until(
        "initial manifest carries authority, write, NAT and lease",
        || async {
            let m = e1.manifest(None).await.2;
            m["requests"]["controller_authority"]["generation"] == gen1
                && m["requests"]["controller_writes"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty())
                && m["requests"]["controller_nat"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty())
                && m["assignment"]["id"].is_string()
        },
    )
    .await;
    let initial_lease = e1.manifest(None).await.2["assignment"].clone();

    // Post multi_site_unsupported read: refusal must publish promptly without manual render,
    // withholding authority/writes/NAT while preserving the existing DNS lease.
    let failed = |id: &str, code: &str| {
        let mut r = read(id, Timestamp::now(), false, "Emma");
        r.as_object_mut().unwrap().remove("site");
        r["error"] = json!({"code": code, "detail": "controller error"});
        r
    };
    let (st, v) = post_read(&c, &e1, &failed("r-ms-multi", "multi_site_unsupported")).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(false)), "{v}");

    until("multi-site refusal publishes promptly", || async {
        let m = e1.manifest(None).await.2;
        m["requests"]["controller_authority"].is_null()
            && m["requests"]["controller_writes"].is_null()
            && m["requests"]["controller_nat"].is_null()
            && m["requests"]["controller_nat_rules"].is_null()
    })
    .await;
    assert_eq!(
        e1.manifest(None).await.2["assignment"],
        initial_lease,
        "existing DNS assignment lease must stay usable until its normal expiry"
    );

    // 25 subsequent failed reads prune old unifi_reads rows past LIMIT 20; refusal must persist.
    for i in 0..25 {
        let (st, _) = post_read(&c, &e1, &failed(&format!("r-ms-fail-{i}"), "timeout")).await;
        assert_eq!(st, StatusCode::OK);
    }
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let m = e1.manifest(None).await.2;
    assert!(m["requests"]["controller_authority"].is_null(), "{m}");
    assert!(m["requests"]["controller_writes"].is_null(), "{m}");
    assert!(m["requests"]["controller_nat"].is_null(), "{m}");
    assert_eq!(m["assignment"], initial_lease);

    // A rejected complete read (older timestamp -> !newer) must NOT clear the refusal.
    let older = read("r-ms-old", t0 - jiff::SignedDuration::from_secs(10), true, "Emma");
    let (st, v) = post_read(&c, &e1, &older).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(false)), "{v}");
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert!(
        e1.manifest(None).await.2["requests"]["controller_authority"].is_null(),
        "rejected older complete read must not restore authority"
    );

    // A rejected complete read that lost a capability (capability_lost) must NOT clear the refusal.
    let mut cap_lost = read("r-ms-caplost", Timestamp::now(), true, "Emma");
    cap_lost["capabilities"]["groups"] = json!(false);
    cap_lost["site"]["groups"] = json!([]);
    cap_lost["site"]["clients"][0]["groups"] = json!([]);
    let (st, v) = post_read(&c, &e1, &cap_lost).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(false)), "{v}");
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert!(
        e1.manifest(None).await.2["requests"]["controller_authority"].is_null(),
        "rejected capability_lost read must not restore authority"
    );

    // An accepted complete read of a supported single-site controller restores authority,
    // queued writes and NAT requests.
    let mut recovered = read("r-ms-ok", Timestamp::now(), true, "Emma");
    recovered["capabilities"]["nat"] = json!(true);
    let (st, v) = post_read(&c, &e1, &recovered).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    until(
        "authority, writes and NAT restored after accepted complete read",
        || async {
            let m = e1.manifest(None).await.2;
            m["requests"]["controller_authority"]["generation"] == gen1
                && m["requests"]["controller_writes"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty())
                && m["requests"]["controller_nat"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty())
        },
    )
    .await;
}

/// #748 item 2: A storage error while saving a renewed lease skips publication for that edge
/// rather than publishing a withdrawal; a controller-generation conflict still withdraws the lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_lease_save_preserves_valid_lease_while_generation_conflict_withdraws() {
    let (c, e1, _e2) = setup(json!({"refresh_s": 60, "max_age_s": 3600})).await;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(60);
    post_read(&c, &e1, &read("r-save-1", t0, true, "Emma")).await;
    let initial_lease = lease(&e1, None).await;

    // Trigger a DB storage error when keep_issued updates unifi_edge_state.read_id (without
    // blocking put_site's gateway_id update).
    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_keep_issued BEFORE UPDATE ON unifi_edge_state
                 WHEN NEW.read_id IS NOT OLD.read_id
                 BEGIN SELECT RAISE(ABORT, 'simulated storage failure'); END;",
            )
            .map_err(picket_core::CoreError::from)
        })
        .await
        .unwrap();
    // Post a newer read so keep_issued must write to unifi_edge_state.
    let (st, v) = post_read(&c, &e1, &read("r-save-2", Timestamp::now(), true, "Emma")).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    let err = c.state.edges.publisher.render(&c.state, None).await;
    assert!(err.is_err(), "render must fail on storage error");
    assert_eq!(
        e1.manifest(None).await.2["assignment"],
        initial_lease,
        "storage error must skip publication and preserve the valid served lease"
    );

    // Drop the failing trigger and verify renewal now publishes.
    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_keep_issued;")
                .map_err(picket_core::CoreError::from)
        })
        .await
        .unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(e1.manifest(None).await.2["assignment"]["read_id"], "r-save-2");

    // Replacing the controller (new generation) withdraws the old lease cleanly.
    connect(
        &c,
        &e1,
        json!({"url": "https://192.0.2.99", "pin_sha256": OTHER_PIN}),
    )
    .await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert!(
        e1.manifest(None).await.2["assignment"].is_null(),
        "replacing controller must withdraw the previous controller's lease"
    );
}

/// #748 items 3, 4, 9, 16: Rotating the controller API key while another secret is unavailable
/// never publishes a mismatched `(api_key_revision, envelope)` pair; changing `refresh_s` during
/// a config hold does not block a later key rotation; replacing a controller while held replaces
/// or removes the old controller rather than keeping it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_key_rotation_unavailable_secrets_and_held_config_replacement() {
    use common::bundles::{build, manual_feed, resize_bundle, save};
    use picket_api::envelope::KeyPair;

    let (c, edge, _) = setup(json!({"url": "https://console.example", "refresh_s": 300})).await;
    let publisher = &c.state.edges.publisher;
    let kp = KeyPair::generate().unwrap();
    let mut h = hello("b-rot");
    h["have"]["secrets_key"] = json!(kp.report());
    let (_ws, _) = edge.session(h).await;
    common::settled(&c).await;
    publisher.render(&c.state, None).await.unwrap();

    let cfg0 = edge.config(None).await.2;
    let rev0 = cfg0["unifi"]["controller"]["api_key_revision"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!rev0.is_empty());

    // Put the edge into an OverBudget config hold.
    manual_feed(&c, "big-rot", json!({})).await;
    save(&c, "big-rot", "||big.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "big-rot",
        json!({"id": "big-rot", "name": "big-rot", "feeds": [{"feed": "big-rot"}]}),
    )
    .await;
    let head = build(&c, "big-rot").await.unwrap();
    resize_bundle(&c, &head, 1 << 40).await;
    put_entity(
        &c,
        "profiles",
        "big-prof",
        json!({"id": "big-prof", "name": "big-prof", "block": ["big-rot"]}),
    )
    .await;
    publisher.render(&c.state, None).await.unwrap();
    assert!(publisher.served(&edge.id).1.held.is_some());

    // Item 16: Change `refresh_s` while held, then rotate the API key -> new generation and key
    // revision must reach the edge with a freshly sealed envelope.
    connect(
        &c,
        &edge,
        json!({"url": "https://console.example", "refresh_s": 120}),
    )
    .await;
    publisher.render(&c.state, None).await.unwrap();
    let env_before_rot = edge.manifest(None).await.2["secrets"]["id"].clone();
    put_secret(&c, "unifi_key", "k-rotated").await;
    publisher.render(&c.state, None).await.unwrap();
    let cfg_rot = edge.config(None).await.2;
    let rev_rot = cfg_rot["unifi"]["controller"]["api_key_revision"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rev_rot, rev0, "rotated key revision must reach held edge");
    assert_eq!(
        cfg_rot["unifi"]["controller"]["generation"],
        generation(&c, &edge).await
    );
    assert_ne!(
        edge.manifest(None).await.2["secrets"]["id"],
        env_before_rot,
        "envelope must be resealed with rotated key"
    );

    // Item 4: Replace controller URL while still held (OverBudget) -> held config updates to the
    // replacement controller instead of keeping the old URL/generation.
    connect(
        &c,
        &edge,
        json!({"url": "https://replacement.example", "refresh_s": 120}),
    )
    .await;
    publisher.render(&c.state, None).await.unwrap();
    let cfg_rep = edge.config(None).await.2;
    assert_eq!(
        cfg_rep["unifi"]["controller"]["url"],
        "https://replacement.example"
    );
    assert_eq!(
        cfg_rep["unifi"]["controller"]["generation"],
        generation(&c, &edge).await
    );
}

/// #748 item 5: `unifi::watch` waits for clock synchronisation before raising
/// `unifi_snapshot_expired`, and raises it once the clock is synced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watch_waits_for_clock_sync_before_raising_snapshot_expired() {
    let time = picket_core::clock::ManualTime::new();
    let (c, _e1, _e2) = setup_at(json!({"refresh_s": 60, "max_age_s": 900}), &time).await;

    // Advance well past the initial grace window, then mark clock unsynced.
    time.advance(Duration::from_secs(300));
    c.state.clock.pin(false);
    check(&c).await;
    let (_, open) = get(&c, "/alerts?kind=unifi_snapshot_expired&state=open").await;
    assert!(
        open["items"].as_array().unwrap().is_empty(),
        "unsynced clock must not raise unifi_snapshot_expired: {open}"
    );

    // Once clock is synced, watch raises the critical alert.
    c.state.clock.pin(true);
    check(&c).await;
    let (_, open) = get(&c, "/alerts?kind=unifi_snapshot_expired&state=open").await;
    assert_eq!(open["items"].as_array().unwrap().len(), 1, "{open}");
    c.stop.cancel();
}

/// #748 item 10: A renewed lease keeping the same assignment ID must not show `active` in
/// `GET /unifi/status` while the edge still reports the previous lease (which may have expired).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewed_lease_with_same_assignment_id_requires_matching_lease_for_active() {
    let time = picket_core::clock::ManualTime::new();
    let (c, e1, _e2) = setup_at(json!({"refresh_s": 60, "max_age_s": 900}), &time).await;

    let t1 = c.state.clock.now();
    post_read(&c, &e1, &read("r-id-1", t1, true, "Emma")).await;
    let l1 = lease(&e1, None).await;

    let (mut ws, _) = e1.session(hello("b-id")).await;
    let mut hb1 = heartbeat("b-id", c.state.clock.now(), 1000, 0);
    hb1["have"]["assignment"] = l1.clone();
    stored_heartbeat(&c, &e1, &mut ws, json!({"type": "heartbeat", "data": hb1})).await;
    assert_eq!(edge_status(&c, &e1).await["state"], "active");

    // Advance past l1's expiry, then renew the assignment with identical content (same assignment
    // id, newer lease). The edge still only reported l1 -> status must report `pending`, not `active`.
    time.advance(Duration::from_secs(1000));
    let t2 = c.state.clock.now();
    post_read(&c, &e1, &read("r-id-2", t2, true, "Emma")).await;
    until("manifest carries renewed lease", || async {
        e1.manifest(None).await.2["assignment"]["read_id"] == "r-id-2"
    })
    .await;
    let l2 = e1.manifest(None).await.2["assignment"].clone();
    assert_eq!(l2["id"], l1["id"], "renewal kept the same assignment ID");
    assert_ne!(l2["expires_at"], l1["expires_at"]);
    assert_eq!(
        edge_status(&c, &e1).await["state"],
        "pending",
        "edge holding expired l1 must not be shown as active for renewed l2"
    );

    // Once the edge reports l2, status becomes `active`.
    let mut hb2 = heartbeat("b-id", c.state.clock.now(), 2000, 1);
    hb2["have"]["assignment"] = l2;
    stored_heartbeat(&c, &e1, &mut ws, json!({"type": "heartbeat", "data": hb2})).await;
    assert_eq!(edge_status(&c, &e1).await["state"], "active");
    c.stop.cancel();
}

/// #748 item 12: After Core's clock steps backward, arrival-sequence ordering keeps newer reads
/// as the latest and prevents `prune_reads` from evicting them behind older future-dated rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backward_clock_step_recovers_latest_read_and_pruning_by_arrival_sequence() {
    let time = picket_core::clock::ManualTime::new();
    let (c, e1, _e2) = setup_at(json!({"refresh_s": 60, "max_age_s": 900}), &time).await;

    // Step Core's wall clock 2 hours ahead and post >20 reads so prune_reads runs with future timestamps.
    time.step_wall(jiff::SignedDuration::from_secs(7200));
    let ahead = c.state.clock.now();
    for i in 0..22 {
        let t = ahead + jiff::SignedDuration::from_secs(i);
        let (st, v) = post_read(&c, &e1, &read(&format!("r-ahead-{i}"), t, true, "Emma")).await;
        assert_eq!(st, StatusCode::OK, "{i}: {v}");
    }

    // Step Core's wall clock back by 2 hours to the corrected time.
    time.step_wall(jiff::SignedDuration::from_secs(-7200));
    let corrected = c.state.clock.now();
    let (st, v) = post_read(&c, &e1, &read("r-recovered", corrected, true, "Emma")).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");

    let status = edge_status(&c, &e1).await;
    assert_eq!(status["last_read"]["read_id"], "r-recovered", "{status}");
    assert_eq!(status["last_complete_read"]["read_id"], "r-recovered", "{status}");
    assert_eq!(
        status["ready"], true,
        "controller must recover after backward clock step: {status}"
    );
    let sql = "SELECT count(*) FROM unifi_reads WHERE read_id LIKE 'r-%'";
    let kept = c
        .state
        .db
        .read(move |db| Ok::<i64, anyhow::Error>(db.query_row(sql, [], |r| r.get(0))?));
    assert_eq!(kept.await.unwrap(), 20, "the oldest three are gone");
    c.stop.cancel();
}

/// #748 item 15: A trust store referenced only by a UniFi controller raises the normal
/// `trust_store_certificate_expiring` warning alert and resolves when detached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_only_trust_store_raises_expiry_warning_alert() {
    let (c, e1, _e2) = setup(json!({})).await;
    // Generate a self-signed certificate expiring in 15 days (within the 30-day warning period).
    let mut params = rcgen::CertificateParams::new(vec!["unifi-ca.example".into()]).unwrap();
    let now = std::time::SystemTime::now();
    params.not_before = (now - Duration::from_secs(86_400)).into();
    params.not_after = (now + Duration::from_secs(15 * 86_400)).into();
    let key = rcgen::KeyPair::generate().unwrap();
    let pem = params.self_signed(&key).unwrap().pem();
    put_entity(
        &c,
        "trust-stores",
        "unifi-only-ca",
        json!({"id": "unifi-only-ca", "name": "UniFi CA", "pem": pem}),
    )
    .await;

    // Unused store raises no expiry alert.
    picket_core::config::trust::check_expiry(&c.state).await.unwrap();
    let (_, open) = get(&c, "/alerts?kind=trust_store_certificate_expiring&state=open").await;
    assert!(open["items"].as_array().unwrap().is_empty(), "{open}");

    // Attach store only to the UniFi controller -> alert is raised immediately.
    connect(&c, &e1, json!({"trust_store": "unifi-only-ca"})).await;
    let (_, open) = get(&c, "/alerts?kind=trust_store_certificate_expiring&state=open").await;
    let items = open["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{open}");
    assert_eq!(items[0]["details"]["trust_store"], "unifi-only-ca");
    assert_eq!(items[0]["details"]["used_by"][0]["kind"], "unifi_controller");
    assert_eq!(items[0]["details"]["used_by"][0]["id"], e1.id);

    // Detach store -> alert resolves immediately.
    connect(&c, &e1, json!({"trust_store": null})).await;
    let (_, open) = get(&c, "/alerts?kind=trust_store_certificate_expiring&state=open").await;
    assert!(open["items"].as_array().unwrap().is_empty(), "{open}");
}

/// #842: While a config is held, handover uses a proportional margin clamped to [2m, 20m]:
/// default 24h switches 20 minutes before expiry (surviving the edge's 15m15s reboot allowance),
/// while shortest 15m switches 3 minutes before expiry (keeping the previous assignment for 12m).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_config_handover_margin_scales_with_lease_lifetime() {
    use common::bundles::{build, manual_feed, resize_bundle, save};

    let time = picket_core::clock::ManualTime::new();
    let (c, edge, _e2) = setup_at(json!({"refresh_s": 60, "max_age_s": 86_400}), &time).await;

    let t0 = c.state.clock.now();
    post_read(&c, &edge, &read("r-ho-1", t0, true, "Emma")).await;
    bind(&c, &edge, json!({"object": "iot", "profile": "kids"})).await;
    let lan = bind(&c, &edge, json!({"object": "lan", "profile": "home"})).await;
    let (before, _) = assigned(&edge, |a| a["networks"][0]["profile"] == "home").await;
    let before_expires = before["expires_at"].as_i64().unwrap();

    // Hold new config with an over-budget bundle for profile `late`.
    manual_feed(&c, "big-ho", json!({})).await;
    save(&c, "big-ho", "||late.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "big-ho",
        json!({"id": "big-ho", "name": "big-ho", "feeds": [{"feed": "big-ho"}]}),
    )
    .await;
    let head = build(&c, "big-ho").await.unwrap();
    resize_bundle(&c, &head, 1 << 40).await;
    put_entity(
        &c,
        "profiles",
        "late",
        json!({"id": "late", "name": "late", "block": ["big-ho"]}),
    )
    .await;
    let mut moved = json!({"object": "lan", "profile": "late"});
    moved["id"] = lan["id"].clone();
    bind(&c, &edge, moved).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();

    // Default 24h lifetime: previous_until is 20 minutes (1200s) before expiry, exceeding the
    // 15m15s reboot penalty so a reboot shortly before switch does not lose DNS.
    let status = edge_status(&c, &edge).await;
    let expected_until = Timestamp::from_second(before_expires - 20 * 60).unwrap();
    assert_eq!(
        status["waiting"]["previous_until"],
        picket_core::util::ts(&expected_until)
    );
    assert_eq!(lease_now(&edge).await["id"], before["id"]);

    // Shortest lifetime (900s): 1/5 margin is 180s (3m), so the previous assignment is still kept
    // at 5 minutes elapsed (10m remaining > 3m) and switches at 12 minutes elapsed (3m remaining).
    time.advance(Duration::from_secs(300));
    connect(&c, &edge, json!({"refresh_s": 60, "max_age_s": 900})).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(
        lease_now(&edge).await["id"],
        before["id"],
        "with shortest 900s lifetime, previous assignment must still be kept 5m after read"
    );
    let short_until = Timestamp::from_second(t0.as_second() + 900 - 180).unwrap();
    assert_eq!(
        edge_status(&c, &edge).await["waiting"]["previous_until"],
        picket_core::util::ts(&short_until)
    );

    // At 12 minutes (720s elapsed -> 180s remaining == margin), Core switches to the current assignment.
    time.advance(Duration::from_secs(420));
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (_, sent) = assigned(&edge, |a| a["networks"][0]["profile"] == "late").await;
    assert_eq!(sent["networks"][1]["profile"], "kids");
    assert_eq!(
        edge_status(&c, &edge).await["waiting"]["previous_until"],
        Value::Null
    );
    c.stop.cancel();
}

/// #809 UniFi API: `WriteView` includes `generation` so clients can distinguish current-generation
/// failures from prior-generation ones, and `GET /unifi/network-policies` exposes pending redirect
/// cleanup before and after deleting an edge whose saved policy is Off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_view_exposes_generation_and_edge_deletion_exposes_pending_cleanup() {
    let (c, e1, _e2) = setup(json!({"url": "https://old-console.example"})).await;
    let gen1 = generation(&c, &e1).await;
    let mut r1 = read("r-809-1", Timestamp::now(), true, "Emma");
    r1["capabilities"]["nat"] = json!(true);
    post_read(&c, &e1, &r1).await;

    // Request a write under gen1 and record a failure for it.
    let w1 = request_write(
        &c,
        &e1,
        json!({"rename_client": {"mac": MAC2, "name": "OldFail"}}),
    )
    .await;
    assert_eq!(w1["generation"], gen1, "POST WriteView must include generation");
    let w1_id = w1["id"].as_str().unwrap().to_owned();

    // Replace the controller (gen2), post a read, and create a write under gen2.
    connect(
        &c,
        &e1,
        json!({"url": "https://new-console.example", "pin_sha256": OTHER_PIN}),
    )
    .await;
    let gen2 = generation(&c, &e1).await;
    assert_ne!(gen1, gen2);
    let mut r2 = read("r-809-2", Timestamp::now(), true, "Emma");
    r2["capabilities"]["nat"] = json!(true);
    post_read(&c, &e1, &r2).await;
    let w2 = request_write(
        &c,
        &e1,
        json!({"rename_client": {"mac": MAC2, "name": "NewWrite"}}),
    )
    .await;
    let w2_id = w2["id"].as_str().unwrap().to_owned();

    let (_, writes) = get(&c, &format!("/unifi/writes?edge={}", e1.id)).await;
    let by_id = |id: &str| {
        writes
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(by_id(&w1_id)["generation"], gen1);
    assert_eq!(by_id(&w2_id)["generation"], gen2);

    // Seed an owned NAT redirect rule on `lan` while saved policy is Off (no network policy saved
    // and no binding on `lan`), simulating pending redirect cleanup before edge deletion.
    let marker = "0123456789abcdef";
    let key = picket_api::unifi_nat::nat_key(&e1.id, "lan", picket_api::unifi_nat::Family::Ipv4);
    let (mut ws, _) = e1.session(hello("b-809")).await;
    let mut hb = heartbeat("b-809", Timestamp::now(), 1000, 0);
    hb["applied"]["controller_nat_rules"] = json!({
        (marker): {
            "marker": marker,
            "key": key,
            "generation": gen2,
            "edge": e1.id,
            "network": "lan",
            "family": "ipv4",
            "rule_id": "rule-pending-cleanup",
            "state": "owned",
            "at": Timestamp::now().as_second()
        }
    });
    stored_heartbeat(&c, &e1, &mut ws, json!({"type": "heartbeat", "data": hb})).await;

    // Before edge deletion: `GET /unifi/network-policies?edge={id}` exposes `cleanup_pending`
    // even though the saved policy for `lan` is Off (default).
    let (st, rows_before) = get(&c, &format!("/unifi/network-policies?edge={}", e1.id)).await;
    assert_eq!(st, StatusCode::OK, "{rows_before}");
    let lan_row = rows_before
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["edge"] == e1.id && r["network"] == "lan")
        .expect("lan policy row should exist");
    assert_eq!(lan_row["policy"]["destination"], "off");
    assert!(
        lan_row["nat"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["state"] == "cleanup_pending" && n["marker"] == marker),
        "pending redirect cleanup must be exposed before edge deletion: {lan_row}"
    );

    // Delete the edge -> leftover cleanup row remains exposed in `GET /unifi/network-policies`.
    drop(ws);
    let (st, v) = send_ui(&c, Method::DELETE, &format!("/edges/{}", e1.id), None).await;
    assert!(st.is_success(), "{st} {v}");
    let (st, rows_after) = get(&c, "/unifi/network-policies").await;
    assert_eq!(st, StatusCode::OK, "{rows_after}");
    assert!(
        rows_after.as_array().unwrap().iter().any(|r| {
            r["edge"] == e1.id
                && r["network"] == "lan"
                && r["nat"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|n| n["state"] == "cleanup_pending" && n["marker"] == marker)
        }),
        "leftover redirect cleanup must remain exposed after edge deletion: {rows_after}"
    );
}

#[tokio::test]
async fn profile_usage_members_include_controller_ids_across_gateways_with_overlapping_addresses() {
    let (c, e1, e2) = setup(json!({})).await;
    connect(&c, &e2, json!({})).await;

    let mut r1 = read("r1", Timestamp::now(), true, "Office Tablet");
    r1["site"]["clients"] = json!([
        {"id": "cli-e1", "mac": MAC1, "name": "Office Tablet", "ips": ["192.168.10.20"], "network_id": "lan", "groups": ["g-kids"], "active": true},
        {"mac": MAC2, "name": "Legacy Printer", "ips": ["192.168.10.30"], "network_id": "lan", "groups": ["g-kids"], "active": true},
        {"mac": "aa:00:00:00:00:03", "groups": ["g-kids"], "group_only": true}
    ]);
    r1["site"]["devices"] = json!([
        {"id": "gw-e1", "mac": "dd:00:00:00:00:01", "name": "Office Gateway", "type": "udm", "adoption": "adopted", "is_gateway": true, "connected": true, "ips": ["192.168.10.1"]},
        {"id": "ap-shared", "mac": "dd:00:00:00:00:02", "name": "Office AP", "type": "uap", "adoption": "adopted", "is_gateway": false, "connected": true, "ips": ["192.168.10.2"]}
    ]);
    r1["site"]["groups"] = json!([
        {"id": "g-kids", "name": "Picket:Default:kids", "members": [MAC1, MAC2, "aa:00:00:00:00:03"]}
    ]);
    r1["site"]["tags"] = json!([
        {"id": "t-kids", "name": "Picket:Default:kids", "members": ["dd:00:00:00:00:02"]},
        {"id": "t-kids-allow", "name": "Picket:Allow:kids", "members": ["dd:00:00:00:00:01"]}
    ]);
    let (st, v) = post_read(&c, &e1, &r1).await;
    assert_eq!(st, StatusCode::OK, "{v}");

    let mut r2 = read("r2", Timestamp::now(), true, "Cabin Tablet");
    r2["site"]["clients"] = json!([
        {"id": "cli-e2", "mac": "bb:00:00:00:00:01", "name": "Cabin Tablet", "ips": ["192.168.10.20"], "network_id": "lan", "groups": ["g-kids-2"], "active": true}
    ]);
    r2["site"]["devices"] = json!([
        {"id": "ap-shared", "mac": "ee:00:00:00:00:02", "name": "Cabin AP", "type": "uap", "adoption": "adopted", "is_gateway": false, "connected": true, "ips": ["192.168.10.2"]}
    ]);
    r2["site"]["groups"] = json!([
        {"id": "g-kids-2", "name": "Picket:Default:kids", "members": ["bb:00:00:00:00:01"]}
    ]);
    r2["site"]["tags"] = json!([
        {"id": "t-kids-2", "name": "Picket:Default:kids", "members": ["ee:00:00:00:00:02"]}
    ]);
    let (st, v) = post_read(&c, &e2, &r2).await;
    assert_eq!(st, StatusCode::OK, "{v}");

    let (st, usage) = get(&c, "/unifi/profile-usage?profile=kids").await;
    assert_eq!(st, StatusCode::OK, "{usage}");
    let members = usage[0]["members"].as_array().unwrap();
    let find = |edge: &str, kind: &str, mac: &str| {
        members
            .iter()
            .find(|m| m["edge"] == edge && m["kind"] == kind && m["mac"] == mac)
            .unwrap_or_else(|| panic!("missing member ({edge}, {kind}, {mac}) in {members:?}"))
    };
    assert_eq!(find(&e1.id, "client_group", MAC1)["id"], json!("cli-e1"));
    assert_eq!(find(&e1.id, "client_group", MAC2)["id"], Value::Null);
    assert_eq!(
        find(&e1.id, "client_group", "aa:00:00:00:00:03")["id"],
        Value::Null
    );
    assert_eq!(
        find(&e1.id, "device_tag", "dd:00:00:00:00:01")["id"],
        json!("gw-e1")
    );
    assert_eq!(
        find(&e1.id, "device_tag", "dd:00:00:00:00:02")["id"],
        json!("ap-shared")
    );
    assert_eq!(
        find(&e2.id, "client_group", "bb:00:00:00:00:01")["id"],
        json!("cli-e2")
    );
    assert_eq!(
        find(&e2.id, "device_tag", "ee:00:00:00:00:02")["id"],
        json!("ap-shared")
    );
}

/// A policy save names the policy it started from: one that started from a policy stored no more
/// is refused and changes nothing, whether another save set, changed or removed it. What the edge
/// reports of the network, and a policy of another network, are no conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_network_policy_save_from_an_outdated_base_is_refused() {
    let time = picket_core::clock::ManualTime::new();
    let (c, e1, _) = setup_at(json!({}), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    post_read(&c, &e1, &read("r1", time.now(), true, "Home")).await;
    let (id, g) = (e1.id.clone(), generation(&c, &e1).await);
    let stored = async |network: &str| {
        row(&policies(&c, &format!("?edge={id}")).await, &id, network)["policy"].clone()
    };
    let refused = async |base: &Value, policy: Value| {
        let before = stored("lan").await;
        assert_error(
            send_policy_from(&c, &id, &g, base.clone(), policy).await,
            StatusCode::CONFLICT,
            "intent_changed",
        );
        assert_eq!(stored("lan").await, before);
    };

    // Both tabs start without a policy; the second one enforces and saves first.
    let unset = stored("lan").await;
    let enforce = json!({"network": "lan", "destination": "enforce"});
    let (st, v) = send_policy_from(&c, &id, &g, unset.clone(), enforce).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    refused(&unset, json!({"network": "lan", "on_full": "servfail"})).await;
    refused(&unset, json!({"network": "lan"})).await;

    // Another network's policy and the edge's report leave the row's policy as a valid base.
    let enforced = stored("lan").await;
    put_policy(&c, &id, &g, json!({"network": "iot", "destination": "monitor"})).await;
    let (mut ws, _) = e1.session(hello("b1")).await;
    let mut hb = heartbeat("b1", time.now(), 1000, 0);
    hb["unifi_networks"] = json!([{"network": "lan", "generation": g, "redirect": false,
        "destination": "enforce", "interface": "br0",
        "families": [{"family": "ipv4", "dns": "off", "destination": "off"}]}]);
    stored_heartbeat(&c, &e1, &mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let rows = policies(&c, &format!("?edge={id}")).await;
    assert!(row(&rows, &id, "lan")["status"].is_object(), "{rows:?}");
    let both = json!({"network": "lan", "on_full": "servfail", "destination": "enforce"});
    let (st, v) = send_policy_from(&c, &id, &g, enforced.clone(), both).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    refused(&enforced, json!({"network": "lan", "destination": "monitor"})).await;

    // Turned off meanwhile.
    let set = stored("lan").await;
    put_policy(&c, &id, &g, json!({"network": "lan"})).await;
    refused(&set, json!({"network": "lan", "destination": "monitor"})).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_policy_firewall_scopes_and_modes_round_trip() {
    let (c, e1, _) = setup(json!({})).await;
    let r = read("r1", Timestamp::now(), true, "Home");
    post_read(&c, &e1, &r).await;
    let g = generation(&c, &e1).await;

    // Invalid wire value `whole_network` is rejected.
    let (st, _) = send_policy_put(
        &c,
        &e1.id,
        &g,
        json!({
            "network": "lan",
            "destination": "enforce",
            "add_entries": true,
            "granularity": "whole_network",
            "on_full": "reply_anyway",
            "confirm_before_answer": false
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // Gateway-wide `global` scope round-trips under both enforce and monitor.
    for (dest, gran, add_entries, confirm, on_full) in [
        ("enforce", "global", true, false, "servfail"),
        ("enforce", "global", true, true, "reply_anyway"),
        ("monitor", "global", true, false, "reply_anyway"),
        ("enforce", "per_device", true, false, "reply_anyway"),
        ("enforce", "per_device", false, false, "reply_anyway"),
    ] {
        let saved = put_policy(
            &c,
            &e1.id,
            &g,
            json!({
                "network": "lan",
                    "destination": dest,
                "add_entries": add_entries,
                "granularity": gran,
                "on_full": on_full,
                "confirm_before_answer": confirm,
            }),
        )
        .await;
        assert_eq!(saved["policy"]["destination"], dest);
        assert_eq!(saved["policy"]["granularity"], gran);
        assert_eq!(saved["policy"]["add_entries"], add_entries);
        assert_eq!(saved["policy"]["confirm_before_answer"], confirm);
        assert_eq!(saved["policy"]["on_full"], on_full);

        let rows = policies(&c, &format!("?edge={}", e1.id)).await;
        let lan = row(&rows, &e1.id, "lan");
        assert_eq!(lan["policy"]["destination"], dest);
        assert_eq!(lan["policy"]["granularity"], gran);
        assert_eq!(lan["policy"]["add_entries"], add_entries);
        assert_eq!(lan["policy"]["confirm_before_answer"], confirm);
        assert_eq!(lan["policy"]["on_full"], on_full);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inactive_primary_and_additional_bindings_remove_before_read_and_unblock_profile_delete() {
    let (c, e1, _) = setup(json!({})).await;
    post_read(&c, &e1, &read("r1", Timestamp::now(), true, "Home")).await;
    put_entity(
        &c,
        "profiles",
        "temp-extra",
        json!({"id": "temp-extra", "name": "Temporary Extra"}),
    )
    .await;

    let primary = bind(&c, &e1, json!({"object": "lan", "profile": "home"})).await;
    let g1 = generation(&c, &e1).await;
    let (st, extra_saved) = save_bindings(
        &c,
        json!({
            "upsert": [{
                "generation": g1,
                "edge": e1.id,
                "object": "lan",
                "profile": "temp-extra",
                "additional": true
            }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{extra_saved}");
    let extra_id = extra_saved[0]["id"].as_str().unwrap().to_owned();
    let primary_id = primary["id"].as_str().unwrap().to_owned();

    let remove_body = json!({"delete": [extra_id, primary_id]});
    // Replace controller without a complete inventory read yet: no network, policy, or NAT row.
    connect(
        &c,
        &e1,
        json!({"url": "https://192.168.9.1", "pin_sha256": OTHER_PIN}),
    )
    .await;
    assert_eq!(get(&c, "/unifi/networks").await.1, json!([]));
    assert_eq!(get(&c, "/unifi/network-policies").await.1, json!([]));
    let (_, bindings) = get(&c, "/unifi/bindings").await;
    assert_eq!(bindings.as_array().unwrap().len(), 2, "{bindings}");
    assert!(
        bindings
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["state"] == "controller_changed" && b["name"].is_null()),
        "{bindings}"
    );

    // Inactive bindings still block deleting their profiles.
    assert_eq!(
        send_ui(&c, Method::DELETE, "/profiles/temp-extra", None).await.0,
        StatusCode::CONFLICT
    );

    // Core removes inactive primary + additional bindings together before any complete read.
    let (st, v) = save_bindings(&c, remove_body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(get(&c, "/unifi/bindings").await.1, json!([]));

    // Subsequent profile deletion succeeds.
    let (st, v) = send_ui(&c, Method::DELETE, "/profiles/temp-extra", None).await;
    assert!(st.is_success(), "delete temp-extra after cleanup: {st} {v}");
}

/// `unifi_snapshot_stale` resolved by hand can be reopened while the snapshot stays stale; once a
/// fresh read clears it, reopening is refused, as nothing would resolve it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_snapshot_alert_resolved_by_hand_is_not_reopened_after_a_fresh_read() {
    let (c, e1, _e2) = setup(json!({"refresh_s": 60, "max_age_s": 86400})).await;
    let old = Timestamp::now() - jiff::SignedDuration::from_secs(1000);
    let (st, v) = post_read(&c, &e1, &read("r1", old, true, "Emma")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let key = format!("unifi_snapshot_stale:{}", e1.id);
    let id = c.state.alerts.get_by_key(&key).await.unwrap().unwrap().id;
    let post = async |action: &str| {
        send_ui(&c, Method::POST, &format!("/alerts/{id}/{action}"), None)
            .await
            .0
    };

    // Still stale: reopening stays possible.
    assert!(post("resolve").await.is_success());
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let alert = c.state.alerts.get(id).await.unwrap().0;
    assert!(
        alert.state == picket_core::alerts::AlertState::Open || alert.resolved_by_hand,
        "not settled while its cause holds: {alert:?}"
    );
    assert_eq!(post("reopen").await, StatusCode::OK);

    // A fresh read: the cause cleared.
    assert!(post("resolve").await.is_success());
    let (st, v) = post_read(&c, &e1, &read("r2", Timestamp::now(), true, "Emma")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let a = c.state.alerts.get(id).await.unwrap().0;
    assert_eq!(a.state, picket_core::alerts::AlertState::Resolved, "{a:?}");
    assert!(!a.resolved_by_hand, "{a:?}");
    assert_eq!(post("reopen").await, StatusCode::CONFLICT);
}

/// `cleanup-unifi` on a stopped edge says which NAT rules it proved gone: core forgets those, with
/// the alert about them, so that deleting the edge leaves only what may still be on the controller.
/// Another edge's word, a proof under another controller generation or of another site, and a rule
/// not reported as removed change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rules_an_uninstall_proved_gone_are_forgotten() {
    const GONE: &str = "0123456789abcdef";
    const LEFT: &str = "fedcba9876543210";
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let (c, e1, e2) = setup_at(json!({}), &time).await;
    connect(&c, &e2, json!({})).await;
    for (e, id) in [(&e1, "r1"), (&e2, "r2")] {
        post_read(&c, e, &read(id, time.now(), true, "Emma")).await;
    }
    let g = generation(&c, &e1).await;
    let rule = |marker: &str, generation: &str, state: &str| {
        json!({"marker": marker, "key": format!("k-{marker}"), "generation": generation, "edge": e1.id,
            "network": "lan", "family": "ipv4", "rule_id": format!("id-{marker}"), "state": state, "at": 1})
    };
    let mut failing = rule(GONE, &g, "owned");
    failing["remove"] = json!(true);
    failing["error"] = json!({"code": "forbidden", "detail": "read only"});
    let (mut ws, _) = e1.session(hello("b1")).await;
    let mut hb = heartbeat("b1", time.now(), 1000, 0);
    hb["applied"]["controller_nat_rules"] = json!({(GONE): failing, (LEFT): rule(LEFT, "g-old", "unproven")});
    stored_heartbeat(&c, &e1, &mut ws, json!({"type": "heartbeat", "data": hb})).await;
    drop(ws);
    let alert = async || -> String {
        let key = format!("network_cleanup_failed:{}:lan:ipv4", e1.id);
        c.state
            .db
            .read(move |c| {
                Ok::<_, picket_core::error::CoreError>(c.query_row(
                    "SELECT state FROM alerts WHERE dedupe_key = ?1",
                    [key],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap()
    };
    let before = alert().await;
    assert_ne!(before, "resolved");
    let (_, open) = get(&c, "/alerts?kind=network_cleanup_failed").await;
    let steps = open["items"][0]["details"]["steps"][1].as_str().unwrap();
    assert!(steps.contains("on network LAN in UniFi"), "{open}");

    let tell_of = async |edge: &FakeEdge, site: &str, rules: Value| {
        let r = edge
            .http
            .post(edge.url(picket_api::edge_api::paths::UNIFI_NAT_GONE))
            .header("Content-Encoding", "gzip")
            .header("Content-Type", "application/json")
            .body(common::edge::gzip(
                json!({"site": site, "rules": rules}).to_string().as_bytes(),
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        r.json::<Value>().await.unwrap()["left"].clone()
    };
    let tell = async |edge: &FakeEdge, rules: Value| tell_of(edge, "s1", rules).await;
    assert_eq!(tell(&e2, json!({(GONE): rule(GONE, &g, "removed")})).await, 0);
    assert_eq!(
        tell(&e1, json!({(GONE): rule(GONE, "g-old", "removed")})).await,
        2
    );
    assert_eq!(tell(&e1, json!({(GONE): rule(GONE, &g, "released")})).await, 2);
    assert_eq!(
        tell(&e1, json!({(LEFT): rule(LEFT, "g-old", "removed")})).await,
        2
    );
    let gone = json!({(GONE): rule(GONE, &g, "removed")});
    assert_eq!(tell_of(&e1, "s2", gone.clone()).await, 2);
    // What a report may not carry in a heartbeat it may not here either.
    let mut long = rule(GONE, &g, "removed");
    long["rule_id"] = json!("x".repeat(100_000));
    assert_eq!(tell(&e1, json!({(GONE): long})).await, 2);
    assert_eq!(alert().await, before);
    assert_eq!(tell(&e1, gone.clone()).await, 1);
    assert_eq!(alert().await, "resolved");
    assert_eq!(tell(&e1, gone).await, 1, "told twice");

    let (st, v) = send_ui(&c, Method::DELETE, &format!("/edges/{}", e1.id), None).await;
    assert!(st.is_success(), "{st} {v}");
    let markers: Vec<Value> = policies(&c, "")
        .await
        .iter()
        .flat_map(|r| r["nat"].as_array().unwrap().clone())
        .map(|n| n["marker"].clone())
        .collect();
    assert_eq!(markers, [LEFT]);
}

/// Posts `body` to the edge API as one gzipped upload; the status and the error's code and message.
async fn upload(edge: &FakeEdge, path: &str, body: &[u8]) -> (StatusCode, Value) {
    let r = edge
        .http
        .post(edge.url(path))
        .header("Content-Encoding", "gzip")
        .header("Content-Type", "application/json")
        .body(common::edge::gzip(body))
        .send()
        .await
        .unwrap();
    (r.status(), r.json().await.unwrap())
}

/// An upload of a few kilobytes that would take core gigabytes to read is refused before core parses it,
/// and the edge's next one is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_is_refused_by_its_number_of_values() {
    use picket_api::edge_api::paths::{UNIFI_INVENTORY, UNIFI_NAT_GONE, UNIFI_TOPOLOGY};
    let time = picket_core::clock::ManualTime::new();
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let many = |of: &str, n: usize| vec![of; n].join(",");
    let over = |body: &str, n| (body.replace("..", &many("{}", n)), "objects");
    let objects = picket_api::unifi::INVENTORY_SHAPE.objects;
    let macs = many("\"\"", picket_api::unifi::INVENTORY_SHAPE.values);
    for (path, (body, what)) in [
        (UNIFI_INVENTORY, over(r#"{"site":{"clients":[..]}}"#, objects)),
        (
            UNIFI_INVENTORY,
            (
                format!(r#"{{"site":{{"tags":[{{"members":[{macs}]}}]}}}}"#),
                "values",
            ),
        ),
        (UNIFI_TOPOLOGY, over(r#"{"events":[..]}"#, objects)),
        (
            UNIFI_TOPOLOGY,
            (format!(r#"{{"snapshot_macs":[{macs}]}}"#), "values"),
        ),
        (UNIFI_NAT_GONE, over(r#"{"rules":[..]}"#, objects)),
    ] {
        let (st, v) = upload(&e1, path, body.as_bytes()).await;
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE, "{path}: {v}");
        assert_eq!(v["error"]["code"], "too_large", "{path}: {v}");
        let message = v["error"]["message"].as_str().unwrap();
        assert!(message.ends_with(what), "{path}: {message}");
    }
    let (_, v) = post_read(&c, &e1, &read("r1", time.now(), true, "Test")).await;
    assert_eq!(v["stored"], true, "{v}");
}

/// The largest site the edge's own code sends: a list of clients and devices at its bound with
/// everything UniFi says of them, and each client in 29 groups. Core takes it whole. One group more
/// would only make the lists larger, never the read partial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_largest_site_an_edge_reads_is_taken() {
    use picket_api::unifi as u;
    use picket_edge::controller::{encode, read};
    fn of<T: serde::de::DeserializeOwned>(v: Value) -> T {
        serde_json::from_value(v).unwrap()
    }
    let time = picket_core::clock::ManualTime::new();
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let mac = |kind: &str, i: usize| format!("{kind}:00:00:00:{:02x}:{:02x}", i >> 8, i & 0xff);
    let id = |kind: &str, i: usize| format!("{kind}{i:022x}");
    let clients: Vec<String> = (0..u::MAX_SITE_CLIENTS).map(|i| mac("aa", i)).collect();
    let client = |i: usize| {
        of(json!({
            "_id": id("c1", i), "mac": clients[i], "name": format!("Client {i}"), "hostname": format!("host-{i}"),
            "oui": "Example", "ip": format!("10.0.{}.{}", i >> 8, i & 0xff),
            "last_ipv6": (0..3).map(|n| format!("2001:db8::{n:x}:{i:x}")).collect::<Vec<_>>(),
            "network_id": id("ab", i % 8), "is_wired": true, "last_seen": 1_790_000_000,
            "sw_mac": mac("dd", i % u::MAX_SITE_DEVICES), "sw_port": 8, "ap_mac": mac("dd", 1), "essid": "Home",
            "dev_id": i, "dev_id_override": i,
        }))
    };
    let (site, adoption) = read::assemble(read::SiteLists {
        site: of(json!({"_id": "s1", "name": "default", "desc": "Home"})),
        networks: (0..u::MAX_SITE_NETWORKS)
            .map(|i| of(json!({"_id": id("ab", i), "name": format!("Net {i}"), "purpose": "corporate"})))
            .collect(),
        known: Vec::new(),
        active: (0..clients.len()).map(client).collect(),
        devices: (0..u::MAX_SITE_DEVICES)
            .map(|i| {
                of(json!({"_id": id("de", i), "mac": mac("dd", i), "name": format!("Switch {i}"), "model": "USW",
                    "type": "usw", "adopted": true, "state": 1, "last_seen": 1_790_000_000, "ip": "10.1.0.1",
                    "uplink": {"uplink_mac": mac("dd", 0), "uplink_remote_port": 1}}))
            })
            .collect(),
        groups: Some(
            (0..29)
                .map(|i| {
                    of(json!({"id": id("c0", i), "name": format!("Group {i}"), "type": "CLIENTS",
                        "members": clients}))
                })
                .collect(),
        ),
        tags: Some(
            (0..u::MAX_SITE_GROUPS)
                .map(|i| of(json!({"_id": id("a0", i), "name": format!("Tag {i}"), "member_device_macs": []})))
                .collect(),
        ),
    }, &Default::default())
    .unwrap();
    let now = time.now();
    let mut inv = read::checked(u::Inventory {
        read_id: "largest".into(),
        generation: generation(&c, &e1).await,
        url: "https://192.168.1.1".into(),
        started_at: now,
        observed_at: now,
        clock_synced: true,
        complete: true,
        capabilities: u::Capabilities {
            groups: true,
            tags: true,
            adoption,
            ..Default::default()
        },
        site: Some(site),
        ..Default::default()
    });
    let body = encode(&mut inv).unwrap();
    assert!(inv.complete, "{:?}", inv.error);
    let json = serde_json::to_vec(&inv).unwrap();
    let values = u::INVENTORY_SHAPE.check(&json).unwrap().values;
    assert!(values > 600_000, "{values}");
    let r = e1
        .http
        .post(e1.url(picket_api::edge_api::paths::UNIFI_INVENTORY))
        .header("Content-Encoding", "gzip")
        .header("Content-Type", "application/json")
        .body(body.to_vec())
        .send()
        .await
        .unwrap();
    let (st, v): (_, Value) = (r.status(), r.json().await.unwrap());
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
}

/// An edge that hangs up during an upload doesn't get another turn while core still holds that one's
/// data; it gets one once it is stored. Its log batches don't wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_keeps_its_turn_until_it_is_stored() {
    use axum::extract::State;
    let time = picket_core::clock::ManualTime::new();
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let body = {
        let mut r = read("r1", time.now(), true, "Test");
        r["generation"] = json!(generation(&c, &e1).await);
        r["url"] = json!("https://192.168.1.1");
        serde_json::to_vec(&r).unwrap()
    };
    let peer = picket_core::edge_api::EdgePeer {
        edge_id: e1.id.clone(),
        edge_name: "e1".into(),
        fingerprint: e1.fingerprint.clone(),
        addr: ([127, 0, 0, 1], 1).into(),
    };
    let turn = format!("unifi/{}", e1.id);
    let (go, held) = common::hold_writer(&c).await;
    let state = c.state.clone();
    let request = tokio::spawn(async move {
        let headers = axum::http::HeaderMap::new();
        picket_core::unifi::ingest::inventory(State(state), axum::Extension(peer), headers, body.into()).await
    });
    common::edge::turn_taken(&c, &turn).await;
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());

    c.state.logs.set_admit_wait(Duration::from_millis(1));
    let r2 = post_read(&c, &e1, &read("r2", time.now(), true, "Test")).await;
    assert_error(r2, StatusCode::SERVICE_UNAVAILABLE, "busy");
    assert!(
        c.state.logs.admit(&e1.id).await.is_ok(),
        "the log batches' turn is free"
    );
    go.send(()).unwrap();
    held.await;
    until("the next turn", async || c.state.logs.admit(&turn).await.is_ok()).await;
    assert_eq!(edge_status(&c, &e1).await["last_read"]["read_id"], "r1");
}

/// A read that leaves clients out renews the lease as any other complete read does, and the console is
/// told how many. A client that isn't listed is unknown, not gone: a change of it says so, and its past
/// membership ends as "not listed".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_site_with_clients_left_out_keeps_its_lease() {
    let time = picket_core::clock::ManualTime::new();
    let (c, e1, _e2) = setup_at(json!({}), &time).await;
    let (_, v) = post_read(&c, &e1, &read("r1", time.now(), true, "Test")).await;
    assert_eq!(v["stored"], true, "{v}");
    let before = edge_status(&c, &e1).await;
    assert_eq!(before["site"]["clients_left_out"], 0);

    time.advance(Duration::from_secs(300));
    let mut r = read("r2", time.now(), true, "Test");
    // The second client is offline and in no group.
    r["site"]["clients"].as_array_mut().unwrap().truncate(1);
    r["site"]["clients_left_out"] = json!(1118);
    let (_, v) = post_read(&c, &e1, &r).await;
    assert_eq!(v["stored"], true, "{v}");
    let after = edge_status(&c, &e1).await;
    assert_eq!(after["site"]["clients_left_out"], 1118);
    assert_eq!(after["last_complete_read"]["read_id"], "r2");
    assert_eq!(after["assignment"], before["assignment"]);
    let ends = |s: &Value| {
        s["lease_expires_at"]
            .as_str()
            .unwrap()
            .parse::<Timestamp>()
            .unwrap()
    };
    assert_eq!(ends(&after).duration_since(ends(&before)).as_secs(), 300);

    let g = generation(&c, &e1).await;
    let rename = json!({"rename_client": {"mac": MAC2, "name": "Phone"}});
    let (st, v) = post_write(&c, &e1, &g, rename).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let message = v["error"]["message"].as_str().unwrap();
    assert!(message.contains("more clients than Picket lists"), "{message}");
    let rows: Vec<bool> = c
        .state
        .db
        .read(|c| {
            let listed = c
                .prepare("SELECT listed FROM unifi_membership WHERE mac = ?1 ORDER BY id")?
                .query_map([MAC2], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok::<_, anyhow::Error>(listed)
        })
        .await
        .unwrap();
    assert_eq!(rows, [true, false]);
}
