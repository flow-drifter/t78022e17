//! Replay of records with their own identity (#729): `$client` is the MAC the edge verified and
//! `$ctag` the profile that answered, both from the record itself.

use crate::common;

use common::bundles::{build, manual_feed, put_entity, save, wait};
use common::logs::{Setup, short};
use jiff::Timestamp;
use serde_json::{Value, json};

const MAC1: &str = "aa:00:00:00:00:01";
const MAC2: &str = "aa:00:00:00:00:02";
const GW_MAC: &str = "dd:00:00:00:00:01";

/// Makes `r` a record from `mac`. Its `device` stays `tablet`.
fn integrated(r: &mut Value, mac: &str) {
    r["mac"] = json!(mac);
    r["network"] = json!("lan");
    r["assignment"] = json!("f".repeat(64));
    r["selected"] = json!("group_profile");
    r["device_key"] = json!(format!("mac:{mac}"));
}

fn would_blocks(s: &Setup, at: Timestamp) -> Vec<(i64, String)> {
    let p =
        s.c.dir
            .path()
            .join("logs")
            .join(picket_core::logs::partition::partition_file_name(&at));
    let conn = rusqlite::Connection::open(p).unwrap();
    let mut st = conn
        .prepare("SELECT seq, key FROM would_blocks WHERE bundle_id = 'trial-b' ORDER BY seq")
        .unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A trial bundle's `$ctag` and `$client` rules are replayed with the profile and MAC each record
/// was served with, across profiles and verified local gateway records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trial_replays_each_record_with_its_own_client_and_profile() {
    let s = Setup::new(None).await;
    // Attach `trial-b` to `p2` as well so `$ctag=picket_p1` and `$ctag=picket_p2` are both
    // exercised against records served under each profile.
    put_entity(
        &s.c,
        "profiles",
        "p2",
        json!({"id": "p2", "name": "p2", "trial_bundles": ["b1", "trial-b"]}),
    )
    .await;
    save(
        &s.c,
        "f-trial",
        &format!(
            "||tagged.example^$ctag=picket_p1\n||other.example^$ctag=picket_p2\n||mac.example^$client='{MAC1}'\n||gw.example^$client='{GW_MAC}'\n"
        ),
    )
    .await;
    build(&s.c, "trial-b").await.expect("trial head");
    let versions = json!({"config": short(&s.config), "bundles": {"b1": short(&s.b1)}});
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let rec = |seq: u64, profile: &str, qname: &str, mac: &str| {
        let mut r = s.q("b-i", seq, now, qname, "allow", Value::Null);
        r["profile"] = json!(profile);
        r["versions"] = versions.clone();
        integrated(&mut r, mac);
        r
    };
    // A verified local gateway carries its own MAC identity (`mac:<gw_mac>`) without a network.
    let gw_rec = |seq: u64, profile: &str, qname: &str| {
        let mut gateway = s.q("b-i", seq, now, qname, "allow", Value::Null);
        gateway["profile"] = json!(profile);
        gateway["versions"] = versions.clone();
        gateway["selected"] = json!("device_tag");
        gateway["assignment"] = json!("f".repeat(64));
        gateway["mac"] = json!(GW_MAC);
        gateway["device"] = json!(GW_MAC);
        gateway["device_key"] = json!(format!("mac:{GW_MAC}"));
        gateway["source_addr"] = json!("127.0.0.1");
        gateway
    };
    s.post(vec![
        rec(1, "p1", "tagged.example", MAC1),
        rec(2, "p1", "tagged.example", MAC2),
        rec(3, "p1", "other.example", MAC1),
        rec(4, "p1", "mac.example", MAC1),
        rec(5, "p1", "mac.example", MAC2),
        gw_rec(6, "p1", "tagged.example"),
        gw_rec(7, "p1", "gw.example"),
        rec(8, "p2", "other.example", MAC2),
        rec(9, "p2", "tagged.example", MAC1),
        rec(10, "p1", "gw.example", MAC1),
    ])
    .await;
    s.drain().await;
    assert_eq!(
        would_blocks(&s, now),
        vec![
            (1, "tagged.example".to_string()),
            (2, "tagged.example".to_string()),
            (4, "mac.example".to_string()),
            (6, "tagged.example".to_string()),
            (7, "gw.example".to_string()),
            (8, "other.example".to_string()),
        ],
        "only the records the edge itself would have matched"
    );
}

/// Attribution of a block replays its `$ctag` rule with the record's profile and passes the
/// self-check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attribution_of_a_block_uses_the_records_profile() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-tag", json!({"category": "security"})).await;
    save(&s.c, "f-tag", "||kids.example^$ctag=picket_p_kids\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-tag",
        json!({"id": "b-tag", "name": "b-tag", "feeds": [{"feed": "f-tag"}]}),
    )
    .await;
    let tag_head = build(&s.c, "b-tag").await.expect("b-tag head");
    put_entity(
        &s.c,
        "profiles",
        "p-kids",
        json!({"id": "p-kids", "name": "p-kids", "block": ["b-tag"]}),
    )
    .await;
    s.c.state.edges.publisher.render(&s.c.state, None).await.unwrap();
    let mut config = String::new();
    wait("a config with p-kids", || {
        let cur = s.c.state.edges.publisher.current(&s.edge.id);
        let ok = cur
            .as_ref()
            .is_some_and(|p| p.config.profiles.contains_key("p-kids"));
        if let Some(p) = &cur {
            config = p.config_id.clone();
        }
        async move { ok }
    })
    .await;
    let versions = json!({"config": short(&config), "bundles": {"b-tag": short(&tag_head)}});
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let mut r = s.q(
        "b-a",
        1,
        now,
        "kids.example",
        "block",
        json!({"step": 3, "bundle": "b-tag", "key": "kids.example", "kind": "subs", "stage": "query"}),
    );
    r["profile"] = json!("p-kids");
    r["versions"] = versions.clone();
    integrated(&mut r, MAC1);
    s.post(vec![r]).await;
    s.drain().await;
    let status: String = s.part(now, "SELECT status FROM attribution WHERE seq = 1");
    let m: String = s.part(now, "SELECT matches_json FROM attribution WHERE seq = 1");
    let m: Value = serde_json::from_str(&m).unwrap();
    assert_eq!(status, "complete", "{m}");
    assert_eq!(m["self_check"], "ok", "{m}");
    assert_eq!(m["decisive"], json!([3, "b-tag"]), "{m}");
}
