//! Devices as the UI shows them: their MACs, the MAC hint of an address-keyed one, and the
//! controller's ID that addresses a device's page and filters the logs.

use crate::common;
use common::bundles::{get, put_entity};
use common::edge::FakeEdge;
use common::logs::ts;
use common::unifi::list_clients;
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

/// `GET devices/{id}` gives a device as the whole list does (its last seen, counts, addresses and
/// MACs), though it isn't on the list's first page and was last seen more than a day ago. One no
/// retained record names is there without counts; `404` for an ID no controller lists, and for a
/// MAC or an address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_is_read_by_its_controllers_id_whatever_its_age() {
    const OLD: &str = "02:00:00:00:00:50";
    const QUIET: &str = "02:00:00:00:00:99";
    let c = core().await;
    let edge = FakeEdge::registered(&c, "e1").await;
    list_clients(&c, &[(&edge, &[("c-old", OLD), ("c-quiet", QUIET)])]).await;
    let old = Timestamp::now() - jiff::SignedDuration::from_hours(30);
    let at = |seq: u64, t: Timestamp, client: &str, device: Option<&str>| {
        let mut v = q_rec(seq, "x.example", client, device, "kids");
        v["ts"] = json!(ts(t));
        v
    };
    let before = old - jiff::SignedDuration::from_hours(2);
    let mut blocked = at(2, old, "192.168.1.51", Some(OLD));
    blocked["decision"] = json!("block");
    post(
        &edge,
        &[
            at(1, before, "192.168.1.50", Some(OLD)),
            blocked,
            at(3, old, "192.168.1.70", None),
            at(4, Timestamp::now(), "192.168.1.80", Some("02:00:00:00:00:80")),
        ],
    )
    .await;
    let (_, first) = get(&c, "/devices?limit=1").await;
    assert_eq!(first["items"][0]["key"], "02:00:00:00:00:80", "{first}");
    let (_, all) = get(&c, "/devices").await;
    let of = |key: &str| {
        let items = all["items"].as_array().unwrap();
        items.iter().find(|d| d["key"] == key).unwrap().clone()
    };
    assert_eq!(of(OLD)["id"], "c-old", "{all}");
    assert_eq!(of("192.168.1.70")["id"], Value::Null, "an address: {all}");
    assert_eq!(of("02:00:00:00:00:80")["id"], Value::Null, "not listed: {all}");
    let (st, d) = get(&c, "/devices/c-old").await;
    assert_eq!(st, StatusCode::OK, "{d}");
    assert_eq!(d, of(OLD));
    assert_eq!(d["addresses"], json!(["192.168.1.51", "192.168.1.50"]), "{d}");
    assert_eq!((d["queries"].as_i64(), d["blocked"].as_i64()), (Some(2), Some(1)));
    assert_eq!(d["last_seen"], json!(ts(old)));
    let seen_by = d["edge"].as_str().unwrap().to_owned();
    let (_, there) = get(&c, &format!("/devices/c-old?edge={seen_by}")).await;
    assert_eq!(there, d, "its edge's records");
    let (_, elsewhere) = get(&c, "/devices/c-old?edge=e-other").await;
    assert_eq!(
        (&elsewhere["queries"], &elsewhere["addresses"]),
        (&json!(0), &json!([])),
        "{elsewhere}"
    );
    let (st, d) = get(&c, "/devices/c-quiet").await;
    assert_eq!(st, StatusCode::OK, "{d}");
    assert_eq!((&d["mac"], &d["queries"]), (&json!(QUIET), &json!(0)), "{d}");
    assert_eq!((&d["last_seen"], &d["edge"]), (&Value::Null, &Value::Null), "{d}");
    for id in ["nope", OLD, "192.168.1.70"] {
        for path in [format!("/devices/{id}"), format!("/devices/{id}/protection")] {
            let (st, v) = get(&c, &path).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{path}: {v}");
        }
    }
}

/// Every `device=` filter takes the controller's ID and reads the records that name its MAC, on
/// every edge; an address-keyed device's records stay with `source_addr`. A MAC two controllers
/// list is the same device by either ID, and shows each record under its own edge's. An ID no
/// controller lists is refused rather than answered with an empty list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_device_filters_take_the_controllers_id() {
    const ROAMING: &str = "02:00:00:00:00:03";
    const OTHER: &str = "02:00:00:00:00:04";
    let c = core().await;
    put_entity(&c, "profiles", "kids", json!({"id": "kids", "name": "kids"})).await;
    let e1 = FakeEdge::registered(&c, "e1").await;
    let e2 = FakeEdge::registered(&c, "e2").await;
    list_clients(
        &c,
        &[
            (&e1, &[("c-roaming-1", ROAMING), ("c-other", OTHER)]),
            (&e2, &[("c-roaming-2", ROAMING)]),
        ],
    )
    .await;
    post(
        &e1,
        &[
            q_rec(1, "a.example", "192.168.1.141", None, "kids"),
            q_rec(2, "b.example", "192.168.1.141", Some(ROAMING), "kids"),
            q_rec(3, "c.example", "192.168.1.20", Some(OTHER), "adults"),
        ],
    )
    .await;
    post(
        &e2,
        &[q_rec(1, "d.example", "192.168.7.9", Some(ROAMING), "kids")],
    )
    .await;
    let names = |v: &Value| -> Vec<String> {
        let mut n: Vec<String> = v["items"]
            .as_array()
            .unwrap_or_else(|| panic!("{v}"))
            .iter()
            .map(|r| r["qname"].as_str().unwrap().to_string())
            .collect();
        n.sort();
        n
    };
    for id in ["c-roaming-1", "c-roaming-2"] {
        let (_, v) = get(&c, &format!("/logs?device={id}")).await;
        assert_eq!(names(&v), ["b.example", "d.example"], "{id}");
        let (_, v) = get(&c, &format!("/logs/totals?device={id}")).await;
        assert_eq!(v["total"], 2, "{id}: {v}");
        let (_, v) = get(&c, &format!("/query-summary?device={id}&window=1h")).await;
        assert_eq!(v["queries"], 2, "{id}: {v}");
    }
    let (_, v) = get(&c, &format!("/logs?device=c-roaming-1&edge={}", e2.id)).await;
    assert_eq!(names(&v), ["d.example"]);
    let (st, v) = get(&c, &format!("/logs?exclude_device=c-roaming-1&edge={}", e1.id)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(names(&v), ["a.example", "c.example"]);
    let (st, v) = get(
        &c,
        &format!("/logs/totals?exclude_device=c-roaming-1&edge={}&most=true", e1.id),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["total"], 2, "{v}");
    let profiles: Vec<&str> = v["most"]["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["key"].as_str().unwrap())
        .collect();
    assert_eq!(profiles, ["adults", "kids"], "{v}");
    for path in [
        format!(
            "/logs?device=c-roaming-1&exclude_device=c-roaming-1&edge={}",
            e1.id
        ),
        format!(
            "/logs/totals?device=c-roaming-1&exclude_device=c-roaming-1&edge={}",
            e1.id
        ),
        "/logs?exclude_device=nope".to_string(),
        "/logs/totals?exclude_device=nope".to_string(),
    ] {
        let (st, v) = get(&c, &path).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{path}: {v}");
    }
    let (_, v) = get(&c, "/logs?source_addr=192.168.1.141").await;
    assert_eq!(names(&v), ["a.example", "b.example"]);
    for id in ["nope", ROAMING, "192.168.1.141"] {
        for path in [
            format!("/logs?device={id}"),
            format!("/logs/totals?device={id}"),
            format!("/query-summary?device={id}&window=1h"),
            format!("/trial-results?profile=kids&bundle=b&window=1h&device={id}"),
        ] {
            let (st, v) = get(&c, &path).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{path}: {v}");
        }
    }
    // Each record's own edge gives the ID; a list over every edge gives either.
    for (qname, id) in [("b.example", "c-roaming-1"), ("d.example", "c-roaming-2")] {
        let (_, v) = get(&c, &format!("/logs?qname={qname}")).await;
        let record = v["items"][0]["id"].as_str().unwrap();
        let (_, v) = get(&c, &format!("/logs/{record}")).await;
        assert_eq!(v["device_id"], id, "{v}");
    }
    let (_, v) = get(&c, &format!("/top?kind=clients&window=1h&edge={}", e2.id)).await;
    assert_eq!(
        v["items"],
        json!([{"key": ROAMING, "id": "c-roaming-2", "count": 1}])
    );
    let (_, v) = get(&c, "/query-summary?profile=kids&window=1h").await;
    assert_eq!(
        v["devices"],
        json!([
            {"key": ROAMING, "id": v["devices"][0]["id"], "queries": 2, "blocked": 0},
            {"key": "192.168.1.141", "id": null, "queries": 1, "blocked": 0}
        ])
    );
    assert!(v["devices"][0]["id"].as_str().unwrap().starts_with("c-roaming-"));
    let (_, v) = get(&c, "/unifi/known-devices").await;
    let known: Vec<(&str, &str, &str)> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            let text = |k: &str| d[k].as_str().unwrap();
            (text("id"), text("mac"), text("name"))
        })
        .collect();
    assert_eq!(known.len(), 3, "{v}");
    assert!(known.contains(&("c-other", OTHER, "name of c-other")), "{v}");
}

/// `GET /logs/totals?most=true` returns more than the default 10-item cap for `most.profiles`
/// (up to 100) so the Profiles view gets per-profile totals without truncating at 10.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_totals_most_profiles_exceeds_default_ten_cap() {
    let c = core().await;
    let e = FakeEdge::registered(&c, "e1").await;
    let records: Vec<Value> = (1..=15)
        .map(|i| {
            let profile = format!("prof-{i:02}");
            q_rec(i, "a.example", "192.168.1.50", None, &profile)
        })
        .collect();
    post(&e, &records).await;

    let (st, v) = get(&c, "/logs/totals?window=1h&most=true").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let profiles = v["most"]["profiles"].as_array().expect("most.profiles array");
    assert_eq!(profiles.len(), 15, "{v}");
}

/// `GET /devices?per_edge=true` splits a roaming MAC's counts, addresses and controller ID by
/// gateway while keeping default `GET /devices` aggregate behaviour unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_per_edge_splits_roaming_mac_counts_by_gateway() {
    const ROAMING: &str = "02:aa:bb:cc:dd:ee";
    let c = core().await;
    let e1 = FakeEdge::registered(&c, "e1").await;
    let e2 = FakeEdge::registered(&c, "e2").await;
    list_clients(
        &c,
        &[(&e1, &[("c-e1-roam", ROAMING)]), (&e2, &[("c-e2-roam", ROAMING)])],
    )
    .await;

    let now = Timestamp::now();
    let older = now - jiff::SignedDuration::from_mins(5);
    let at = |seq: u64, t: Timestamp, ip: &str, mac: Option<&str>, profile: &str, blocked: bool| {
        let mut r = q_rec(seq, "roam.example", ip, mac, profile);
        r["ts"] = json!(ts(t));
        if blocked {
            r["decision"] = json!("block");
        }
        r
    };

    // Two queries on e1 (1 blocked, profile kids), three on e2 (0 blocked, profile work) plus an
    // overlapping private IP without MAC on both gateways.
    post(
        &e1,
        &[
            at(1, older, "192.0.2.10", Some(ROAMING), "kids", false),
            at(2, older, "192.0.2.11", Some(ROAMING), "kids", true),
            at(3, older, "192.0.2.50", None, "kids", false),
        ],
    )
    .await;
    post(
        &e2,
        &[
            at(1, now, "198.51.100.20", Some(ROAMING), "work", false),
            at(2, now, "198.51.100.20", Some(ROAMING), "work", false),
            at(3, now, "198.51.100.21", Some(ROAMING), "work", false),
            at(4, now, "192.0.2.50", None, "work", true),
        ],
    )
    .await;

    // Default (per_edge omitted / false) preserves aggregate behaviour across gateways.
    let (st, agg) = get(&c, "/devices").await;
    assert_eq!(st, StatusCode::OK, "{agg}");
    let agg_roam: Vec<&Value> = agg["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["key"] == ROAMING)
        .collect();
    assert_eq!(agg_roam.len(), 1, "{agg}");
    assert_eq!(agg_roam[0]["queries"], 5, "{agg}");
    assert_eq!(agg_roam[0]["blocked"], 1, "{agg}");

    // per_edge=true returns one row per gateway with faithful per-gateway counts, addresses and IDs.
    let (st, split) = get(&c, "/devices?per_edge=true").await;
    assert_eq!(st, StatusCode::OK, "{split}");
    let items = split["items"].as_array().unwrap();
    let e1_roam = items
        .iter()
        .find(|d| d["key"] == ROAMING && d["edge"] == e1.id)
        .expect("e1 roaming row");
    let e2_roam = items
        .iter()
        .find(|d| d["key"] == ROAMING && d["edge"] == e2.id)
        .expect("e2 roaming row");
    assert_eq!(
        (e1_roam["queries"].as_i64(), e1_roam["blocked"].as_i64()),
        (Some(2), Some(1))
    );
    assert_eq!(e1_roam["id"], "c-e1-roam");
    let mut e1_addrs: Vec<&str> = e1_roam["addresses"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    e1_addrs.sort_unstable();
    assert_eq!(e1_addrs, vec!["192.0.2.10", "192.0.2.11"]);
    assert_eq!(
        (e2_roam["queries"].as_i64(), e2_roam["blocked"].as_i64()),
        (Some(3), Some(0))
    );
    assert_eq!(e2_roam["id"], "c-e2-roam");
    let mut e2_addrs: Vec<&str> = e2_roam["addresses"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    e2_addrs.sort_unstable();
    assert_eq!(e2_addrs, vec!["198.51.100.20", "198.51.100.21"]);

    // Overlapping private IP rows remain distinct per gateway as well.
    let ip_rows: Vec<&Value> = items.iter().filter(|d| d["key"] == "192.0.2.50").collect();
    assert_eq!(ip_rows.len(), 2, "{split}");

    // Profile filtering under per_edge=true only keeps the gateway where that profile was used.
    let (st, kids_only) = get(&c, "/devices?per_edge=true&profile=kids").await;
    assert_eq!(st, StatusCode::OK, "{kids_only}");
    let kids_roam: Vec<&Value> = kids_only["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["key"] == ROAMING)
        .collect();
    assert_eq!(kids_roam.len(), 1, "{kids_only}");
    assert_eq!(kids_roam[0]["edge"], e1.id, "{kids_only}");
    assert_eq!(kids_roam[0]["queries"], 2, "{kids_only}");
}
