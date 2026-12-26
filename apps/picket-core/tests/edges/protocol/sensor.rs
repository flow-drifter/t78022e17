//! A network sensor's token, and the alert for a blocked name it saw a device reach
//! (`docs/decisions/0330-names-seen-by-a-sensor.md`).

use super::*;
use picket_core::alerts::{AlertState, AlertType, Severity};
use reqwest::{Method, StatusCode};

const MAC: &str = "02:00:00:00:00:01";

/// Any time within the log retention will do.
fn now() -> Timestamp {
    Timestamp::now() // flaky-ok: no step compares two of them
}

fn reached(seq: u64, fields: Value) -> Value {
    let mut e = json!({"t": "event", "ts": ts(now()), "boot": "b1", "seq": seq,
        "kind": "blocked_name_reached", "source": "sensor", "source_addr": "192.168.1.50",
        "device": MAC, "mac": MAC, "name": "ads.example", "server": "93.184.216.34", "port": 443,
        "seen_in": "tls", "last": "2026-12-01T00:00:00Z", "profile": "default", "bundle": "b",
        "head": "0123456789ab", "key": "ads.example", "connections": 1});
    e.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    e
}

/// One alert for a device and name, counting connections; a resent event counts no more, another
/// connection opens it again, and an event without a device or name raises nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_name_a_device_reached_raises_one_alert_that_counts_its_connections() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let batch = [
        reached(1, json!({})),
        reached(
            2,
            json!({"connections": 7, "server": "93.184.216.35", "seen_in": "quic", "bundle": "c"}),
        ),
        reached(3, json!({"name": "other.example"})),
        reached(4, json!({"mac": "02:00:00:00:00:02"})),
        reached(5, json!({"mac": "not a mac", "name": "unknown.example"})),
        reached(6, json!({"name": ""})),
    ];
    assert_eq!(a.post_logs(&batch).await.status(), 200);
    assert_eq!(a.post_logs(&batch[..2]).await.status(), 200);
    let key = format!("blocked_name_reached:{}:{MAC}:ads.example", a.id);
    let get = || async { c.state.alerts.get_by_key(&key).await.unwrap().unwrap() };
    let alert = get().await;
    assert_eq!(
        (alert.alert_type, alert.severity, alert.state, alert.count),
        (AlertType::Security, Severity::Warning, AlertState::Open, 8)
    );
    assert_eq!(alert.edge.as_deref(), Some(a.id.as_str()));
    assert_eq!(
        alert.title,
        format!("A sensor saw {MAC} reach ads.example, which Picket blocks for it")
    );
    for (k, v) in [
        ("name", json!("ads.example")),
        ("domain", json!("ads.example")),
        ("server", json!("93.184.216.35")),
        ("port", json!(443)),
        ("seen_in", json!("quic")),
        ("bundle", json!("c")),
        ("source", json!("sensor")),
        ("profile", json!("default")),
        ("key", json!("ads.example")),
    ] {
        assert_eq!(alert.details[k], v, "{k}: {}", alert.details);
    }
    let alerts: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM alerts WHERE kind = 'blocked_name_reached' AND edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(alerts, Some(3), "one for each device and name");

    c.state.alerts.resolve_id(alert.id).await.unwrap();
    assert_eq!(get().await.state, AlertState::Resolved);
    assert_eq!(a.post_logs(&[reached(7, json!({}))]).await.status(), 200);
    let again = get().await;
    assert_eq!((again.state, again.count), (AlertState::Open, 9));
}

/// A sensor's token is shown once, the edge gets its hash, and a new one or none replaces it. The
/// edge's page shows the sensor and its totals, and not the events the alerts tell.
#[tokio::test(flavor = "multi_thread")]
async fn a_sensors_token_reaches_the_edge_as_a_hash_until_it_is_taken_away() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let status = || async {
        let (st, v) = common::bundles::get(&c, &format!("/edges/{}/status", a.id)).await;
        assert_eq!(st, StatusCode::OK);
        v
    };
    let path = format!("/edges/{}/sensor-token", a.id);
    let make = || async {
        let r = common::feeds::ui(&c, Method::POST, &path)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let token = r.json::<Value>().await.unwrap()["token"].clone();
        token.as_str().unwrap().to_owned()
    };
    let served = |hash: Option<String>| {
        let a = &a;
        async move {
            let is = || async {
                let (status, _, config) = a.config(None).await;
                status == 200
                    && config["config_id"].is_string()
                    && config["sensor"]["token_blake3"].as_str() == hash.as_deref()
            };
            assert!(eventually(is).await, "the edge's config has {hash:?}");
        }
    };
    let hash = |t: &str| Some(blake3::hash(t.as_bytes()).to_hex().to_string());
    assert_eq!(status().await["sensor"], Value::Null);
    served(None).await;

    let first = make().await;
    assert!(first.starts_with("pks_") && first.len() == 47, "{first}");
    served(hash(&first)).await;
    let second = make().await;
    assert_ne!(first, second);
    served(hash(&second)).await;
    let page = status().await;
    assert!(page["sensor"]["since"].is_string(), "{page}");
    assert_eq!(page["sensor"]["names"], Value::Null, "no heartbeat yet");
    assert!(!page.to_string().contains(&second));

    let (mut ws, _) = a.session(hello("b1")).await;
    let mut hb = heartbeat("b1", now(), 1000, 0);
    hb["sensor"] = json!({"received": 9, "blocked": 2, "uncertain": {"client": 3}, "settling_s": 5});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { !status().await["sensor"]["names"].is_null() }).await);
    assert_eq!(a.post_logs(&[reached(1, json!({}))]).await.status(), 200);
    let page = status().await;
    let names = &page["sensor"]["names"];
    assert_eq!(
        (
            &names["received"],
            &names["uncertain"]["client"],
            &names["settling_s"]
        ),
        (&json!(9), &json!(3), &json!(5))
    );
    assert_eq!(page["sensor"]["alerts"], 1);
    let events = page["events"].as_array().unwrap();
    assert!(
        events.iter().all(|e| e["kind"] != "blocked_name_reached"),
        "{page}"
    );

    let r = common::feeds::ui(&c, Method::DELETE, &path).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    served(None).await;
    assert_eq!(status().await["sensor"], Value::Null);
    let r = common::feeds::ui(&c, Method::DELETE, "/edges/none/sensor-token");
    assert_eq!(r.send().await.unwrap().status(), StatusCode::NOT_FOUND);
}

/// The reader on the gateway: the edge's setting switches it on in its config, its state and totals
/// are on the edge's page, a reader that doesn't work raises an alert that says why, and an alert
/// for a name it saw names no sensor.
#[tokio::test(flavor = "multi_thread")]
async fn the_gateways_reader_is_switched_on_for_an_edge_and_shows_whether_it_works() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let path = format!("/edges/{}", a.id);
    let status = || async {
        let (st, v) = common::bundles::get(&c, &format!("{path}/status")).await;
        assert_eq!(st, StatusCode::OK);
        v
    };
    let set = |on: bool| {
        let (c, path) = (&c, &path);
        async move {
            let (_, now) = common::bundles::get(c, &format!("{path}/resolved")).await;
            let mut body = now["stored"].clone();
            body["name_reader"] = on.into();
            let r = common::feeds::ui(c, Method::PUT, path)
                .header("if-match", now["revision"].as_str().unwrap())
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = r.status();
            assert!(status.is_success(), "{status}: {}", r.text().await.unwrap());
        }
    };
    let served = |on: Value| {
        let a = &a;
        async move {
            let is = || async {
                let (status, _, config) = a.config(None).await;
                status == 200 && config["config_id"].is_string() && config["name_reader"] == on
            };
            assert!(eventually(is).await, "the edge's config has {on}");
        }
    };
    served(Value::Null).await;
    assert_eq!(status().await["name_reader"], Value::Null, "off by default");
    set(true).await;
    served(json!(true)).await;
    let page = status().await;
    assert_eq!(page["name_reader"]["status"], Value::Null, "no heartbeat yet");
    assert_eq!(page["sensor"], Value::Null);

    let (mut ws, _) = a.session(hello("b1")).await;
    let mut hb = heartbeat("b1", now(), 1000, 0);
    let since = ts(now() - jiff::SignedDuration::from_mins(10));
    hb["sensor"] = json!({"received": 9, "blocked": 2});
    hb["name_reader"] = json!({"reason": "accounting_off", "names": 9, "dropped": 1});
    hb["conditions"] =
        json!([{"kind": "name_reader_down", "since": since, "detail": {"reason": "accounting_off"}}]);
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { !status().await["name_reader"]["status"].is_null() }).await);
    let reader = status().await["name_reader"].clone();
    assert_eq!(
        (
            &reader["status"]["reason"],
            &reader["status"]["dropped"],
            &reader["names"]["blocked"]
        ),
        (&json!("accounting_off"), &json!(1), &json!(2)),
        "{reader}"
    );
    let down = || async {
        let key = format!("edge_name_reader_down:{}", a.id);
        c.state.alerts.get_by_key(&key).await.unwrap()
    };
    assert!(eventually(|| async { down().await.is_some() }).await);
    let alert = down().await.unwrap();
    assert_eq!(
        (alert.state, alert.severity),
        (AlertState::Open, Severity::Warning)
    );
    assert!(alert.title.contains("Traffic Identification"), "{}", alert.title);

    let seen = reached(1, json!({"source": "gateway"}));
    assert_eq!(a.post_logs(&[seen]).await.status(), 200);
    let key = format!("blocked_name_reached:{}:{MAC}:ads.example", a.id);
    let alert = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(
        alert.title,
        format!("{MAC} reached ads.example, which Picket blocks for it")
    );
    assert_eq!(status().await["name_reader"]["alerts"], 1);

    set(false).await;
    served(Value::Null).await;
    assert_eq!(status().await["name_reader"], Value::Null);
}

/// Names the gateway's reader skips, as too many came at once, open one alert that only an admin
/// resolves. It says how many were skipped since it opened. What it told once opens it no more.
#[tokio::test(flavor = "multi_thread")]
async fn skipped_names_open_one_alert_until_it_is_resolved_by_hand() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut up = 0;
    let mut beat = async |ws: &mut common::edge::Ws, boot: &str, reader: Value| {
        up += 1000;
        let mut hb = heartbeat(boot, now(), up, 0);
        hb["name_reader"] = reader;
        send(ws, json!({"type": "heartbeat", "data": hb})).await;
        let stored = || async {
            let live = c.state.edges.hub.live(&a.id);
            live.heartbeat.as_ref().is_some_and(|h| h.up_ms == up)
        };
        assert!(eventually(stored).await);
        let key = format!("edge_names_skipped:{}", a.id);
        c.state.alerts.get_by_key(&key).await.unwrap()
    };
    let dropped = |n: u64| json!({"names": 100, "dropped": n});
    let (mut ws, _) = a.session(hello("b1")).await;
    assert!(
        beat(&mut ws, "b1", dropped(5)).await.is_none(),
        "from before the first report"
    );
    assert!(beat(&mut ws, "b1", dropped(5)).await.is_none());

    let first = beat(&mut ws, "b1", dropped(12)).await.expect("7 were skipped");
    assert_eq!((first.state, first.count), (AlertState::Open, 1));
    assert_eq!(
        (first.alert_type, first.severity),
        (AlertType::Operational, Severity::Warning)
    );
    assert_eq!(first.details["skipped"], 7);
    assert_eq!(
        first.title,
        "Edge edge-a: too many new connections at once to check every name"
    );
    assert!(first.details["since"].is_string());
    let same = beat(&mut ws, "b1", dropped(12)).await.unwrap();
    assert_eq!(same, first, "nothing new");
    let more = beat(&mut ws, "b1", dropped(20)).await.unwrap();
    assert_eq!((more.id, more.count), (first.id, 2));
    assert_eq!(more.details["skipped"], 15);
    assert_eq!(more.details["since"], first.details["since"]);

    c.state.alerts.resolve_id(first.id).await.unwrap();
    let told = beat(&mut ws, "b1", dropped(20)).await.unwrap();
    assert_eq!(told.state, AlertState::Resolved);
    let again = beat(&mut ws, "b1", dropped(23)).await.unwrap();
    assert_eq!((again.id, again.state), (first.id, AlertState::Open));
    assert_eq!(again.details["skipped"], 3, "since it opened again");

    // The count begins anew with the edge, and when the reader was off.
    let (mut ws, _) = a.session(hello("b2")).await;
    assert_eq!(
        beat(&mut ws, "b2", dropped(4)).await.unwrap().details["skipped"],
        7
    );
    beat(&mut ws, "b2", Value::Null).await;
    assert_eq!(
        beat(&mut ws, "b2", dropped(2)).await.unwrap().details["skipped"],
        9
    );
}
