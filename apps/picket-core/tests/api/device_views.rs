//! Devices as the UI shows them: their MACs, the MAC hint of an address-keyed one, and the logs'
//! device filter taking the device key.

use crate::common;
use common::bundles::get;
use common::edge::FakeEdge;
use common::logs::ts;
use common::views::{core, post, q_rec};
use jiff::Timestamp;
use reqwest::StatusCode;
use serde_json::{Value, json};

/// A device the edge saw a MAC for has it as its key and `mac`. An address-keyed one lists the MAC
/// logged at its address by the same edge as a hint, never as its `mac`; another edge's records at
/// that address (another network) give none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_macs_are_their_keys_or_a_hint() {
    let c = core().await;
    let e1 = FakeEdge::registered(&c, "e1").await;
    let e2 = FakeEdge::registered(&c, "e2").await;
    post(
        &e1,
        &[
            q_rec(1, "a.example", "192.168.1.50", Some("02:11:22:33:44:55"), "kids"),
            q_rec(2, "b.example", "192.168.1.70", Some("02:66:77:88:99:aa"), "kids"),
            q_rec(3, "c.example", "192.168.1.70", None, "kids"),
            q_rec(4, "d.example", "192.168.1.90", None, "kids"),
        ],
    )
    .await;
    post(
        &e2,
        &[
            q_rec(1, "a.example", "192.168.1.70", Some("02:00:00:00:e2:70"), "kids"),
            q_rec(2, "a.example", "192.168.1.90", Some("02:00:00:00:e2:90"), "kids"),
        ],
    )
    .await;
    let (st, v) = get(&c, "/devices").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    for (key, mac, macs) in [
        (
            "02:11:22:33:44:55",
            json!("02:11:22:33:44:55"),
            json!(["02:11:22:33:44:55"]),
        ),
        ("192.168.1.70", Value::Null, json!(["02:66:77:88:99:aa"])),
        ("192.168.1.90", Value::Null, json!([])),
    ] {
        let d = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["key"] == key)
            .unwrap_or_else(|| panic!("no device {key}: {v}"));
        assert_eq!((&d["mac"], &d["macs"]), (&mac, &macs), "{d}");
    }
}

/// `GET devices/{key}` gives a device as the whole list does (its last seen, counts, addresses and
/// MACs, an address-keyed device's hinted MAC included), though it isn't on the list's first page
/// and was last seen more than a day ago; `404` for one no retained record names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_is_read_by_its_key_whatever_its_age() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "e1").await;
    let old = Timestamp::now() - jiff::SignedDuration::from_hours(30);
    let at = |seq: u64, t: Timestamp, client: &str, device: Option<&str>| {
        let mut v = q_rec(seq, "x.example", client, device, "kids");
        v["ts"] = json!(ts(t));
        v
    };
    let before = old - jiff::SignedDuration::from_hours(2);
    let mut blocked = at(2, old, "192.168.1.51", Some("02:00:00:00:00:50"));
    blocked["decision"] = json!("block");
    post(
        &edge,
        &[
            at(1, before, "192.168.1.50", Some("02:00:00:00:00:50")),
            blocked,
            at(3, before, "192.168.1.70", Some("02:66:77:88:99:aa")),
            at(4, old, "192.168.1.70", None),
            at(5, Timestamp::now(), "192.168.1.80", Some("02:00:00:00:00:80")),
        ],
    )
    .await;
    let (_, first) = get(&c, "/devices?limit=1").await;
    assert_eq!(first["items"][0]["key"], "02:00:00:00:00:80", "{first}");
    let (_, all) = get(&c, "/devices").await;
    let items = all["items"].as_array().unwrap();
    assert_eq!(items.len(), 4, "{all}");
    for d in items {
        let key = d["key"].as_str().unwrap();
        let (st, one) = get(&c, &format!("/devices/{key}")).await;
        assert_eq!(st, StatusCode::OK, "{one}");
        assert_eq!(&one, d);
    }
    let (_, d) = get(&c, "/devices/02:00:00:00:00:50").await;
    assert_eq!(d["addresses"], json!(["192.168.1.51", "192.168.1.50"]), "{d}");
    assert_eq!((d["queries"].as_i64(), d["blocked"].as_i64()), (Some(2), Some(1)));
    assert_eq!(d["last_seen"], json!(ts(old)));
    let (_, d) = get(&c, "/devices/192.168.1.70").await;
    assert_eq!(d["macs"], json!(["02:66:77:88:99:aa"]), "{d}");
    // An address other devices were logged at is no device of its own.
    for key in ["192.168.1.50", "nope"] {
        let (st, v) = get(&c, &format!("/devices/{key}")).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{key}: {v}");
    }
}

/// UI Investigate review: `GET logs?device=` takes the device list's key, `coalesce(device,
/// client_ip)`: an address-keyed device (no MAC from the edge) finds its queries by its address,
/// and only those without a MAC; any other device by its MAC, not its address.
/// Every key `GET devices` lists finds as many records as the device view counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_logs_device_filter_takes_the_device_key() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "e1").await;
    post(
        &edge,
        &[
            q_rec(1, "a.example", "192.168.1.141", None, "kids"),
            q_rec(2, "b.example", "192.168.1.141", None, "kids"),
            q_rec(3, "c.example", "192.168.1.141", Some("02:00:00:00:00:03"), "kids"),
            q_rec(
                4,
                "d.example",
                "192.168.1.20",
                Some("02:00:00:00:00:04"),
                "adults",
            ),
        ],
    )
    .await;
    let names = |v: &Value| -> Vec<String> {
        let mut n: Vec<String> = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["qname"].as_str().unwrap().to_string())
            .collect();
        n.sort();
        n
    };
    let (st, v) = get(&c, "/logs?device=192.168.1.141").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(names(&v), ["a.example", "b.example"], "{v}");
    let (_, v) = get(&c, "/logs?device=02:00:00:00:00:03").await;
    assert_eq!(names(&v), ["c.example"], "{v}");
    let (_, v) = get(&c, "/logs?device=192.168.1.20").await;
    assert_eq!(
        names(&v),
        Vec::<String>::new(),
        "a device with a MAC isn't keyed by its address: {v}"
    );
    let (_, v) = get(&c, "/logs?source_addr=192.168.1.141").await;
    assert_eq!(
        names(&v).len(),
        3,
        "client finds every record of the address: {v}"
    );
    let (_, d) = get(&c, "/devices").await;
    let keys: Vec<String> = d["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["key"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(keys.len(), 3, "{d}");
    for key in keys {
        let (_, v) = get(&c, &format!("/logs?device={key}")).await;
        let (_, sum) = get(&c, &format!("/query-summary?device={key}&window=1h")).await;
        assert_eq!(
            v["items"].as_array().unwrap().len() as i64,
            sum["queries"].as_i64().unwrap(),
            "{key}: {v} {sum}"
        );
    }
}
