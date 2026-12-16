//! The edge interface report (#125): what an edge reports in `hello` and heartbeats shows in its
//! status with how current it is, and a heartbeat without a report keeps the last one.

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
    // Nothing reported yet.
    let v = status(&c, &a.id).await;
    assert_eq!(v["interfaces"]["state"], "never");
    assert_eq!(v["interfaces"]["items"], json!([]));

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

    // Core hasn't heard from the edge itself (a restart, or the edge went away): what it holds
    // is the last report, not the edge's present.
    c.state.edges.hub.update_live(&a.id, |l| l.last_seen_mono = None);
    let v = status(&c, &a.id).await;
    assert_eq!(v["interfaces"]["state"], "stale");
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
