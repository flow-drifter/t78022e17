//! The edge interface report and the listener check built on it (#125): what an edge reports in
//! `hello` and heartbeats shows in its status with how current it is, a heartbeat without a
//! report keeps the last one, and `POST listener-checks` says how a draft fits each edge.

use crate::common;

use common::edge::{FakeEdge, eventually, heartbeat, hello, send};
use common::{Core, client};
use jiff::Timestamp;
use serde_json::{Value, json};

fn plain() -> Option<Value> {
    Some(json!({"web": {"tls": "off"}}))
}

fn iface(name: &str, index: u32, addresses: &[&str]) -> Value {
    json!({"name": name, "index": index, "up": true, "carrier": true, "kind": "bridge",
           "mac": format!("02:00:00:00:00:{index:02x}"), "addresses": addresses})
}

fn report(items: Vec<Value>) -> Value {
    json!({"since": picket_api::time::format_micros(&Timestamp::now()), "available": true, "items": items})
}

/// `GET edges/{id}/status`, as the UI reads it.
async fn status(c: &Core, edge: &str) -> Value {
    let r = client()
        .get(format!("{}/api/ui/v1/edges/{edge}/status", c.base("http")))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    r.json().await.unwrap()
}

/// `POST listener-checks` with `draft`.
async fn validate(c: &Core, draft: Value) -> Value {
    let r = client()
        .post(format!("{}/api/ui/v1/listener-checks", c.base("http")))
        .header("cookie", c.cookie())
        .header("X-Picket-UI", "1")
        .json(&draft)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    r.json().await.unwrap()
}

/// Check names from the firewall and redirect settings without saving a configuration.
async fn post_names(c: &Core, edge: &str, names: &[&str]) -> reqwest::Response {
    client()
        .post(format!(
            "{}/api/ui/v1/edges/{edge}/interface-checks",
            c.base("http")
        ))
        .header("cookie", c.cookie())
        .header("X-Picket-UI", "1")
        .json(&json!({"names": names}))
        .send()
        .await
        .unwrap()
}

async fn check_names(c: &Core, edge: &str, names: &[&str]) -> Value {
    let r = post_names(c, edge, names).await;
    assert_eq!(r.status(), 200);
    r.json().await.unwrap()
}

fn names(v: &Value) -> Vec<String> {
    v["interfaces"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap().to_owned())
        .collect()
}

async fn stored(c: &Core, edge: &str, column: &'static str) -> Option<Value> {
    let edge = edge.to_owned();
    c.state
        .db
        .read(move |c| {
            use rusqlite::OptionalExtension as _;
            Ok::<_, anyhow::Error>(
                c.query_row(
                    &format!("SELECT {column} FROM edge_status WHERE edge_id = ?1"),
                    [&edge],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()?,
            )
        })
        .await
        .unwrap()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edges_interfaces_show_in_its_status_with_their_freshness() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    assert_eq!(post_names(&c, "absent", &["br0"]).await.status(), 404);
    let too_many = vec!["br0"; 2 * picket_api::edge_limits::FIREWALL_INTERFACES + 1];
    assert_eq!(post_names(&c, &a.id, &too_many).await.status(), 400);
    // Nothing reported yet.
    let v = status(&c, &a.id).await;
    assert_eq!(v["interfaces"]["state"], "never");
    assert_eq!(v["interfaces"]["items"], json!([]));

    assert_eq!(
        check_names(&c, &a.id, &["br0"]).await,
        json!({"inventory": "never", "names": {"br0": "unknown"}})
    );

    // The hello's report shows, by name, with everything a picker needs.
    let mut h = hello("b1");
    h["interfaces"] = report(vec![
        iface("lo", 1, &["127.0.0.1/8"]),
        iface("br0", 3, &["192.168.1.1/24", "fd00::1/64"]),
    ]);
    let (mut ws, _) = a.session(h).await;
    assert!(eventually(|| async { status(&c, &a.id).await["interfaces"]["state"] == "ok" }).await);
    let v = status(&c, &a.id).await;
    assert_eq!(names(&v), ["br0", "lo"]);
    assert_eq!(
        v["interfaces"]["items"][0],
        json!({"name": "br0", "index": 3, "up": true, "carrier": true, "kind": "bridge",
               "mac": "02:00:00:00:00:03", "addresses": ["192.168.1.1/24", "fd00::1/64"]})
    );
    assert!(v["interfaces"]["reported_at"].is_string());
    assert_eq!(v["interfaces"]["truncated"], false);
    assert_eq!(
        check_names(&c, &a.id, &["br0", "br40", "br0"]).await,
        json!({"inventory": "ok", "names": {"br0": "ok", "br40": "problem"}})
    );

    // A heartbeat without a report keeps the last one: it says nothing changed.
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 1000, 1)}),
    )
    .await;
    assert!(eventually(|| async { status(&c, &a.id).await["heartbeat"].is_object() }).await);
    let v = status(&c, &a.id).await;
    assert_eq!(
        (v["interfaces"]["state"].as_str(), names(&v).len()),
        (Some("ok"), 2)
    );

    // A heartbeat that arrives before the next one is due to be stored still brings its report
    // (the edge sends a change once); the report never becomes part of the heartbeat core shows
    // or stores.
    let mut hb = heartbeat("b1", Timestamp::now(), 2000, 2);
    hb["interfaces"] = report(vec![iface("eth1", 4, &["10.0.0.2/30"]), iface("lo", 1, &[])]);
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { names(&status(&c, &a.id).await) == ["eth1", "lo"] }).await);
    let v = status(&c, &a.id).await;
    assert!(v["heartbeat"].get("interfaces").is_none(), "{}", v["heartbeat"]);
    assert_eq!(
        stored(&c, &a.id, "interfaces_json").await.unwrap()["items"][0]["name"],
        "br0",
        "not stored yet: that heartbeat wasn't"
    );
    // The next stored heartbeat saves it, though it carries none itself.
    c.state
        .edges
        .hub
        .set_heartbeat_interval(std::time::Duration::ZERO);
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 3000, 3)}),
    )
    .await;
    assert!(
        eventually(|| async {
            stored(&c, &a.id, "interfaces_json")
                .await
                .is_some_and(|r| r["items"][0]["name"] == "eth1")
        })
        .await
    );
    assert!(
        stored(&c, &a.id, "heartbeat_json")
            .await
            .unwrap()
            .get("interfaces")
            .is_none()
    );
    assert_eq!(names(&status(&c, &a.id).await), ["eth1", "lo"]);

    // The edge can't read its tables: its last read stays, marked.
    let mut hb = heartbeat("b1", Timestamp::now(), 4000, 4);
    hb["interfaces"] = json!({"since": picket_api::time::format_micros(&Timestamp::now()), "available": false,
        "items": [iface("eth1", 4, &["10.0.0.2/30"])]});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { status(&c, &a.id).await["interfaces"]["state"] == "unavailable" }).await);
    assert_eq!(names(&status(&c, &a.id).await), ["eth1"]);

    assert_eq!(
        check_names(&c, &a.id, &["eth1"]).await,
        json!({"inventory": "unavailable", "names": {"eth1": "unknown"}})
    );

    // Core hasn't heard from the edge itself (a restart, or the edge went away): what it holds
    // is the last report, not the edge's present.
    c.state.edges.hub.update_live(&a.id, |l| l.last_seen_mono = None);
    let v = status(&c, &a.id).await;
    assert_eq!(v["interfaces"]["state"], "stale");
    assert_eq!(
        check_names(&c, &a.id, &["eth1", "br40"]).await,
        json!({"inventory": "stale", "names": {"eth1": "unknown", "br40": "unknown"}})
    );
    assert_eq!(names(&v), ["eth1"]);

    // A new boot's hello without a report (tables not read yet) clears the old one.
    drop(ws);
    let (_ws, _) = a.session(hello("b2")).await;
    assert!(eventually(|| async { status(&c, &a.id).await["interfaces"]["state"] == "never" }).await);
    assert!(stored(&c, &a.id, "interfaces_json").await.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_report_is_bounded_and_never_ends_the_session() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut h = hello("b1");
    let addrs: Vec<String> = (0..40).map(|i| format!("10.1.{i}.1/24")).collect();
    let addrs: Vec<&str> = addrs.iter().map(String::as_str).collect();
    let mut items: Vec<Value> = (0..300u32)
        .map(|i| iface(&format!("v{i:03}"), i, &addrs))
        .collect();
    items.push(json!({"name": "bad name\n", "index": 1, "kind": "x", "addresses": ["not an address"]}));
    h["interfaces"] = report(items);
    let (_ws, _) = a.session(h).await;
    assert!(eventually(|| async { status(&c, &a.id).await["interfaces"]["state"] == "ok" }).await);
    let v = status(&c, &a.id).await;
    let items = v["interfaces"]["items"].as_array().unwrap();
    assert_eq!(items.len(), picket_api::session::MAX_INTERFACES);
    assert_eq!(
        check_names(&c, &a.id, &["v000", "v299"]).await,
        json!({"inventory": "ok", "names": {"v000": "ok", "v299": "unknown"}})
    );
    assert!(
        items
            .iter()
            .all(|i| i["addresses"].as_array().unwrap().len() <= picket_api::session::MAX_INTERFACE_ADDRESSES)
    );
    assert_eq!(
        items
            .iter()
            .map(|i| i["addresses"].as_array().unwrap().len())
            .sum::<usize>(),
        picket_api::session::MAX_REPORT_ADDRESSES
    );
    assert_eq!(v["interfaces"]["truncated"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listener_draft_is_checked_against_each_edge() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    let mut h = hello("b1");
    h["allowed_binds"] = json!(["192.168.1.1:53", "[::]:53", "10.9.9.9:53"]);
    h["interfaces"] = report(vec![
        iface("lo", 1, &["127.0.0.1/8"]),
        iface("br0", 3, &["192.168.1.1/24"]),
    ]);
    let (_ws, _) = a.session(h).await;
    assert!(eventually(|| async { status(&c, &a.id).await["interfaces"]["state"] == "ok" }).await);

    let fit = |v: &Value, edge: &str| -> Value {
        v["edges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["edge"] == edge)
            .cloned()
            .unwrap()
    };
    // Fits edge-a; edge-b never connected, so nothing is known there.
    let v = validate(
        &c,
        json!({"id": "lan", "name": "lan", "proto": "dns", "bind": "192.168.1.1:53",
               "interfaces": ["br0"], "edges": [a.id, b.id]}),
    )
    .await;
    assert_eq!(
        fit(&v, &a.id),
        json!({"edge": a.id, "name": "edge-a", "state": "ok", "inventory": "ok", "problems": []})
    );
    assert_eq!(
        fit(&v, &b.id),
        json!({"edge": b.id, "name": "edge-b", "state": "unknown", "inventory": "never", "problems": []})
    );
    // Each problem is named with what it concerns.
    let v = validate(
        &c,
        json!({"id": "lan", "proto": "dns", "bind": "[::]:53", "interfaces": ["br0", "br7"], "edges": [a.id]}),
    )
    .await;
    assert_eq!(fit(&v, &a.id)["state"], "problem");
    assert_eq!(
        fit(&v, &a.id)["problems"],
        json!([{"code": "interface_missing", "detail": "br7"}])
    );
    let v = validate(
        &c,
        json!({"id": "lan", "proto": "dns", "bind": "10.9.9.9:53", "edges": [a.id]}),
    )
    .await;
    assert_eq!(
        fit(&v, &a.id)["problems"],
        json!([{"code": "address_missing", "detail": "10.9.9.9"}])
    );
    let v = validate(
        &c,
        json!({"id": "lan", "proto": "dns", "bind": "192.168.1.1:853", "edges": [a.id]}),
    )
    .await;
    assert_eq!(
        fit(&v, &a.id)["problems"],
        json!([{"code": "bind_not_permitted", "detail": "192.168.1.1:853"}])
    );
    // A draft assigned to no edge yet is checked against every edge (a picker's preview).
    let v = validate(
        &c,
        json!({"id": "lan", "proto": "dns", "bind": "[::]:53", "interfaces": ["br0"]}),
    )
    .await;
    assert_eq!(v["edges"].as_array().unwrap().len(), 2);
    // A repeated edge counts once, so it pushes no other edge out (#343).
    let v = validate(
        &c,
        json!({"id": "lan", "proto": "dns", "bind": "[::]:53", "edges": [a.id, a.id, b.id]}),
    )
    .await;
    assert_eq!(v["edges"].as_array().unwrap().len(), 2);
    assert_eq!(fit(&v, &b.id)["name"], "edge-b");
    // More distinct edges than are configured is refused, not cut short.
    let r = client()
        .post(format!("{}/api/ui/v1/listener-checks", c.base("http")))
        .header("cookie", c.cookie())
        .header("X-Picket-UI", "1")
        .json(&json!({"id": "lan", "proto": "dns", "bind": "[::]:53",
                      "edges": [a.id, "gone", b.id]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    // The check saved nothing, and a saved listener carries the same check in the edge's status.
    assert!(c.state.config.model().await.unwrap().listeners.is_empty());
    c.state
        .config
        .apply(
            picket_core::config::model::EntityKind::Listener,
            picket_core::config::Op::Create(json!({"id": "lan", "name": "lan", "proto": "dns",
                "bind": "[::]:53", "interfaces": ["br7"], "edges": [a.id]})),
            picket_core::config::Actor::cli(),
            None,
        )
        .await
        .unwrap();
    let s = status(&c, &a.id).await;
    assert_eq!(s["listeners"][0]["allowed"], true);
    assert_eq!(s["listeners"][0]["fit"]["state"], "problem");
    assert_eq!(
        s["listeners"][0]["fit"]["problems"],
        json!([{"code": "interface_missing", "detail": "br7"}])
    );
}

/// The check names the listener that already binds the draft's address on an edge, as a save of
/// the draft is refused for, however either is spelled; never the draft's own saved listener.
#[tokio::test(flavor = "multi_thread")]
async fn a_listener_draft_is_checked_against_the_other_listeners_of_each_edge() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    let saved = [
        ("any", "[::]:53", "[0:0:0:0:0:0:0:0]:53"),
        ("any4", "0.0.0.0:54", "[::ffff:0.0.0.0]:54"),
        ("ula", "[fd00::1]:55", "[fd00:0::1]:55"),
    ];
    for (id, bind, _) in saved {
        c.state
            .config
            .apply(
                picket_core::config::model::EntityKind::Listener,
                picket_core::config::Op::Create(json!({"id": id, "name": id, "proto": "dns",
                    "bind": bind, "interfaces": ["br0"], "edges": [a.id]})),
                picket_core::config::Actor::cli(),
                None,
            )
            .await
            .unwrap();
    }
    for (id, bind, other) in saved {
        for spelling in [bind, other] {
            // A new listener (no id yet), on the edge that has one there and on one that doesn't.
            let v = validate(&c, json!({"bind": spelling, "edges": [a.id, b.id]})).await;
            for e in v["edges"].as_array().unwrap() {
                let taken = e["edge"] == a.id.as_str();
                let problems = if taken {
                    json!([{"code": "bind_conflict", "detail": id}])
                } else {
                    json!([])
                };
                assert_eq!(e["problems"], problems, "{spelling}: {e}");
                assert_eq!(e["state"], if taken { "problem" } else { "unknown" });
            }
            // An edit of the listener that has the address.
            let v = validate(&c, json!({"id": id, "bind": spelling, "edges": [a.id]})).await;
            assert_eq!(v["edges"][0]["problems"], json!([]), "{spelling}");
        }
    }
    // Text that is no address clashes with nothing.
    let v = validate(&c, json!({"bind": "nope", "edges": [a.id]})).await;
    assert_eq!(v["edges"][0]["problems"], json!([]));
}

/// The check names a listener whose wildcard covers the draft's address, or whose address the
/// draft's wildcard covers, as a save of the draft is refused for.
#[tokio::test(flavor = "multi_thread")]
async fn a_listener_draft_is_checked_against_overlapping_wildcards() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    for (n, (x, y, clash)) in common::BIND_PAIRS.into_iter().enumerate() {
        for (order, (saved, draft)) in [(x, y), (y, x)].into_iter().enumerate() {
            let port = 1000 + n * 10 + order;
            let (id, saved, draft) = (
                format!("l{port}"),
                format!("{saved}:{port}"),
                format!("{draft}:{port}"),
            );
            c.state
                .config
                .apply(
                    picket_core::config::model::EntityKind::Listener,
                    picket_core::config::Op::Create(json!({"id": id, "name": id, "proto": "dns",
                        "bind": saved, "interfaces": ["br0"], "edges": [a.id]})),
                    picket_core::config::Actor::cli(),
                    None,
                )
                .await
                .unwrap();
            let v = validate(&c, json!({"bind": draft, "interfaces": ["br0"], "edges": [a.id]})).await;
            let problems = if clash {
                json!([{"code": "bind_conflict", "detail": id}])
            } else {
                json!([])
            };
            assert_eq!(v["edges"][0]["problems"], problems, "{draft} beside {saved}");
        }
    }
}
