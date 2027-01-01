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
    // Several IDs: the records of any of these devices, each found as it is alone.
    for (query, expected) in [
        (
            "device=c-roaming-1,c-other".to_string(),
            vec!["b.example", "c.example", "d.example"],
        ),
        (
            "device=c-roaming-1,c-roaming-2".to_string(),
            vec!["b.example", "d.example"],
        ),
        (
            format!("device=c-roaming-2,c-other&edge={}", e1.id),
            vec!["b.example", "c.example"],
        ),
        (
            "device=c-roaming-1,c-other&profile=kids".to_string(),
            vec!["b.example", "d.example"],
        ),
        (
            "profile=kids,adults&edge=all".to_string(),
            vec!["a.example", "b.example", "c.example", "d.example"],
        ),
    ] {
        let (st, v) = get(&c, &format!("/logs?{query}")).await;
        assert_eq!(st, StatusCode::OK, "{query}: {v}");
        assert_eq!(names(&v), expected, "{query}");
        let (_, v) = get(&c, &format!("/logs/totals?{query}")).await;
        assert_eq!(v["total"], expected.len(), "{query}: {v}");
    }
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
        "/logs?device=c-other,c-roaming-1&exclude_device=c-roaming-1".to_string(),
        "/logs?exclude_device=c-other,c-roaming-1".to_string(),
        "/logs?exclude_device=nope".to_string(),
        "/logs/totals?exclude_device=nope".to_string(),
    ] {
        let (st, v) = get(&c, &path).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{path}: {v}");
    }
    let (_, v) = get(&c, "/logs?source_addr=192.168.1.141").await;
    assert_eq!(names(&v), ["a.example", "b.example"]);
    let too_many = vec!["c-other"; 33].join(",");
    for id in [
        "nope",
        ROAMING,
        "192.168.1.141",
        "c-other,nope",
        "c-other,",
        "%20",
        &too_many,
    ] {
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

    // Each row's queries over time are its own. Without a range there are no steps to count in.
    assert!(
        split["activity"].is_null() && e1_roam["activity"].is_null(),
        "{split}"
    );
    let (st, refused) = get(&c, "/devices?per_edge=true&activity=true").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{refused}");
    let from = ts(now - jiff::SignedDuration::from_mins(30));
    let (st, over_time) = get(&c, &format!("/devices?per_edge=true&activity=true&from={from}")).await;
    assert_eq!(st, StatusCode::OK, "{over_time}");
    assert_eq!(over_time["activity"]["step_s"], 300, "{over_time}");
    let counts = |edge: &str, what: &str| -> i64 {
        let items = over_time["items"].as_array().unwrap();
        let row = items
            .iter()
            .find(|d| d["key"] == ROAMING && d["edge"] == edge)
            .unwrap();
        row["activity"][what]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_i64)
            .sum()
    };
    assert_eq!((counts(&e1.id, "queries"), counts(&e1.id, "blocked")), (2, 1));
    assert_eq!((counts(&e2.id, "queries"), counts(&e2.id, "blocked")), (3, 0));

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

/// Posts `edge`'s complete read listing these clients and UniFi devices, each as (ID, MAC); a
/// device with an empty ID has none.
async fn list_inventory(
    c: &common::Core,
    edge: &FakeEdge,
    clients: &[(&str, &str)],
    devices: &[(&str, &str)],
) {
    let at = picket_api::time::format_micros(&c.state.clock.now());
    let clients: Vec<Value> = clients
        .iter()
        .map(|(id, mac)| json!({"id": id, "mac": mac, "name": format!("name of {id}")}))
        .collect();
    let devices: Vec<Value> = devices
        .iter()
        .map(|(id, mac)| {
            let mut d = json!({"mac": mac, "name": format!("device {mac}"), "type": "uap",
                               "adoption": "adopted", "connected": true});
            if !id.is_empty() {
                d["id"] = json!(id);
            }
            d
        })
        .collect();
    let read = json!({
        "read_id": format!("inventory-{}", edge.id), "started_at": at, "observed_at": at, "clock_synced": true,
        "complete": true, "capabilities": {"groups": true, "tags": true, "adoption": true},
        "site": {"id": "s1", "name": "default", "desc": "Home", "networks": [], "clients": clients,
                 "devices": devices, "groups": [], "tags": []}
    });
    let (st, v) = common::unifi::post_read(c, edge, &read).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
}

/// Every page of `path` (which has a query string), following `next_cursor`: the items as
/// (edge, key, queries), and each page's `total` and `inventory_complete`.
async fn all_pages(c: &common::Core, path: &str) -> (Vec<(String, String, i64)>, Vec<(u64, Value)>) {
    let (mut items, mut pages) = (Vec::new(), Vec::new());
    let mut cursor: Option<String> = None;
    loop {
        let url = match &cursor {
            Some(k) => format!("{path}&cursor={k}"),
            None => path.to_owned(),
        };
        let (st, v) = get(c, &url).await;
        assert_eq!(st, StatusCode::OK, "{url}: {v}");
        let page = v["items"].as_array().unwrap();
        for d in page {
            let edge = d["edge"].as_str().unwrap_or_default().to_owned();
            items.push((
                edge,
                d["key"].as_str().unwrap().to_owned(),
                d["queries"].as_i64().unwrap(),
            ));
        }
        pages.push((v["total"].as_u64().unwrap(), v["inventory_complete"].clone()));
        match v["next_cursor"].as_str() {
            Some(k) => {
                assert!(!page.is_empty(), "{url}: an empty page before the end: {v}");
                cursor = Some(k.to_owned());
            }
            None => return (items, pages),
        }
    }
}

/// `GET devices?clients_only=true` leaves out the records of the UniFi equipment each edge's
/// controller lists, on that edge only, before it counts, pages and combines across gateways:
/// pages are full while clients remain, traversal is stable with no client missing or repeated,
/// and `total` counts clients alone. An address-only device is kept, even at equipment's
/// address. An edge whose controller hasn't been read makes the inventory incomplete. Without
/// the filter the list is as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_only_leaves_out_equipment_before_counting_and_paging() {
    const AP: &str = "02:00:00:00:0a:01";
    const SWITCH: &str = "02:00:00:00:0a:02";
    const LAPTOP: &str = "02:00:00:00:0c:01";
    const PHONE: &str = "02:00:00:00:0c:02";
    const TABLET: &str = "02:00:00:00:0c:03";
    let c = core().await;
    let e1 = FakeEdge::registered(&c, "e1").await;
    let e2 = FakeEdge::registered(&c, "e2").await;
    let e3 = FakeEdge::registered(&c, "e3").await;
    for e in [&e1, &e2, &e3] {
        common::unifi::connect(&c, &e.id).await;
    }
    // e1 lists the AP (with an ID) and the switch (without one); e2 lists the AP's MAC as a
    // client of its own network; e3's controller isn't read.
    list_inventory(&c, &e1, &[("c-laptop", LAPTOP)], &[("ap-1", AP), ("", SWITCH)]).await;
    list_inventory(&c, &e2, &[("c-ap-mac", AP)], &[]).await;

    let base = Timestamp::now() - jiff::SignedDuration::from_mins(30);
    let rec = |seq: u64, min: i64, ip: &str, mac: Option<&str>, profile: &str| {
        let mut r = q_rec(seq, "x.example", ip, mac, profile);
        r["ts"] = json!(ts(base + jiff::SignedDuration::from_mins(min)));
        r
    };
    // Newest first, equipment and clients interleave: equipment first, so an unfiltered first
    // page of one would hold only equipment.
    post(
        &e1,
        &[
            rec(1, 1, "192.0.2.10", Some(LAPTOP), "kids"),
            rec(2, 2, "192.0.2.3", Some(SWITCH), "kids"),
            rec(3, 3, "192.0.2.2", None, "kids"),
            rec(4, 4, "192.0.2.11", Some(PHONE), "adults"),
            rec(5, 5, "192.0.2.3", Some(SWITCH), "kids"),
            rec(6, 6, "192.0.2.2", Some(AP), "kids"),
            rec(7, 7, "192.0.2.2", Some(AP), "kids"),
            // The only record naming `guests`: equipment's.
            rec(8, 7, "192.0.2.2", Some(AP), "guests"),
        ],
    )
    .await;
    post(
        &e2,
        &[
            rec(1, 8, "198.51.100.5", Some(AP), "kids"),
            rec(2, 9, "198.51.100.6", Some(TABLET), "kids"),
        ],
    )
    .await;
    post(&e3, &[rec(1, 0, "203.0.113.9", Some(TABLET), "adults")]).await;

    let key = |e: &FakeEdge, k: &str, n: i64| (e.id.clone(), k.to_owned(), n);
    // Unfiltered: as before, equipment included and no inventory_complete.
    let (all, pages) = all_pages(&c, "/devices?per_edge=true&limit=2").await;
    assert_eq!(all.len(), 8, "{all:?}");
    assert!(pages.iter().all(|p| p == &(8, Value::Null)), "{pages:?}");

    // Client devices, one page of one at a time: every client once, in the order of the
    // unpaged list, each page full and the total exact on every page.
    let clients = [
        key(&e2, TABLET, 1),
        key(&e2, AP, 1),
        key(&e1, PHONE, 1),
        key(&e1, "192.0.2.2", 1),
        key(&e1, LAPTOP, 1),
        key(&e3, TABLET, 1),
    ];
    let (one_by_one, pages) = all_pages(&c, "/devices?per_edge=true&clients_only=true&limit=1").await;
    assert_eq!(one_by_one, clients, "{pages:?}");
    // e3 has records by MAC and its controller hasn't been read.
    assert!(pages.iter().all(|p| p == &(6, json!(false))), "{pages:?}");
    let (unpaged, _) = all_pages(&c, "/devices?per_edge=true&clients_only=true").await;
    assert_eq!(unpaged, one_by_one);
    let (by_two, _) = all_pages(&c, "/devices?per_edge=true&clients_only=true&limit=4").await;
    assert_eq!(by_two, one_by_one);

    // One edge whose inventory is read: complete.
    let path = format!("/devices?per_edge=true&clients_only=true&edge={}", e1.id);
    let (e1_only, pages) = all_pages(&c, &path).await;
    assert_eq!(
        e1_only,
        [key(&e1, PHONE, 1), key(&e1, "192.0.2.2", 1), key(&e1, LAPTOP, 1)]
    );
    assert_eq!(pages, [(3, json!(true))]);

    // Combined across gateways, equipment's records are left out by the edge that lists it: the
    // AP's MAC keeps e2's one record, the tablet both edges'.
    let (_, v) = get(&c, "/devices?clients_only=true").await;
    let combined: Vec<(&str, i64)> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["key"].as_str().unwrap(), d["queries"].as_i64().unwrap()))
        .collect();
    assert_eq!(
        combined,
        [(TABLET, 2), (AP, 1), (PHONE, 1), ("192.0.2.2", 1), (LAPTOP, 1)],
        "{v}"
    );
    assert_eq!(
        (&v["total"], &v["inventory_complete"]),
        (&json!(5), &json!(false)),
        "{v}"
    );

    // Equipment's records give no hint either: the address-only device at the AP's address has
    // none, and a search for the AP's MAC finds e2's client alone.
    let (_, v) = get(&c, &format!("/devices?per_edge=true&clients_only=true&q={AP}")).await;
    let found: Vec<(&str, &str)> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["edge"].as_str().unwrap(), d["key"].as_str().unwrap()))
        .collect();
    assert_eq!(found, [(e2.id.as_str(), AP)], "{v}");
    // Nor do they put a device under a profile: only equipment's records name `guests`.
    let (_, v) = get(&c, "/devices?clients_only=true&profile=guests").await;
    assert_eq!((&v["items"], &v["total"]), (&json!([]), &json!(0)), "{v}");
    let (_, v) = get(&c, "/devices?profile=guests").await;
    assert_eq!(v["items"][0]["key"], AP, "{v}");

    // With the profile, search and time filters: kids, on a MAC with "0c:0" (the AP's MAC on
    // e2 and the address-only device don't match), between minutes 1 and 10.
    let from = ts(base + jiff::SignedDuration::from_mins(1));
    let to = ts(base + jiff::SignedDuration::from_mins(10));
    let (filtered, pages) = all_pages(
        &c,
        &format!("/devices?per_edge=true&clients_only=true&profile=kids&q=0c:0&from={from}&to={to}&limit=1"),
    )
    .await;
    assert_eq!(filtered, [key(&e2, TABLET, 1), key(&e1, LAPTOP, 1)]);
    // e3's tablet is outside the range: nothing listed is unread.
    assert!(pages.iter().all(|p| p == &(2, json!(true))), "{pages:?}");

    // Once e3's controller is read, the inventory is complete.
    list_inventory(&c, &e3, &[], &[]).await;
    let (_, v) = get(&c, "/devices?per_edge=true&clients_only=true").await;
    assert_eq!(
        (&v["total"], &v["inventory_complete"]),
        (&json!(6), &json!(true)),
        "{v}"
    );
}

/// `network=` finds the records of any of the networks named, as the edge recorded them: also one no
/// controller lists, and on every gateway that uses the ID, unless `edge` names one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queries_are_filtered_by_their_networks() {
    let c = core().await;
    let e1 = FakeEdge::registered(&c, "e1").await;
    let e2 = FakeEdge::registered(&c, "e2").await;
    let on = |seq: u64, name: &str, network: Option<&str>, profile: &str| {
        let mut r = q_rec(seq, name, "192.0.2.10", None, profile);
        r["network"] = json!(network);
        r
    };
    post(
        &e1,
        &[
            on(1, "lan.example", Some("net-lan"), "kids"),
            on(2, "vpn.example", Some("net-vpn"), "adults"),
            on(3, "gone.example", Some("net-deleted"), "kids"),
            on(4, "none.example", None, "kids"),
        ],
    )
    .await;
    post(&e2, &[on(1, "other.example", Some("net-lan"), "adults")]).await;
    let at_e1 = format!("network=net-lan&edge={}", e1.id);
    for (query, expected) in [
        ("network=net-vpn", vec!["vpn.example"]),
        ("network=net-deleted", vec!["gone.example"]),
        ("network=net-unknown", vec![]),
        ("network=net-lan", vec!["lan.example", "other.example"]),
        (at_e1.as_str(), vec!["lan.example"]),
        ("network=net-vpn,net-deleted", vec!["gone.example", "vpn.example"]),
        (
            "network=net-lan,net-vpn&profile=adults",
            vec!["other.example", "vpn.example"],
        ),
        (
            "network=",
            vec![
                "gone.example",
                "lan.example",
                "none.example",
                "other.example",
                "vpn.example",
            ],
        ),
    ] {
        let (st, v) = get(&c, &format!("/logs?{query}")).await;
        assert_eq!(st, StatusCode::OK, "{query}: {v}");
        let mut names: Vec<&str> = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["qname"].as_str().unwrap())
            .collect();
        names.sort_unstable();
        assert_eq!(names, expected, "{query}");
        let (_, v) = get(&c, &format!("/logs/totals?{query}")).await;
        assert_eq!(v["total"], expected.len(), "{query}: {v}");
    }
    let too_many = vec!["net-lan"; 33].join(",");
    for bad in ["net-lan,", &too_many, &"x".repeat(129)] {
        for path in ["/logs", "/logs/totals"] {
            let (st, v) = get(&c, &format!("{path}?network={bad}")).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{path}?network={bad}: {v}");
        }
    }
}
