//! Replay of an integrated edge's records (#729): `$client` is the MAC the edge verified and
//! `$ctag` the tags the assignment the record names gave it, from the record itself or that exact
//! assignment; never a standalone client entry's, and unknown where the record keeps neither.

use crate::common;

use common::bundles::{build, manual_feed, put_entity, save, wait};
use common::logs::{Setup, short};
use jiff::Timestamp;
use picket_api::unifi::{Adoption, Assignment, ClientAssignment, DeviceAssignment};
use serde_json::{Value, json};

const MAC1: &str = "aa:00:00:00:00:01";
const MAC2: &str = "aa:00:00:00:00:02";

/// Sixteen tags, as many as a record keeps, all sorting before `kids`.
fn sixteen() -> Vec<String> {
    (0..16).map(|i| format!("a{i:02}")).collect()
}

/// Keeps `a` as `edge`'s issued assignment; returns its id.
async fn keep_assignment(s: &Setup, a: &Assignment) -> String {
    let body = a.canonical_bytes();
    let id = picket_api::ids::object_id(&body);
    let (edge, id2) = (s.edge.id.clone(), id.clone());
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "INSERT INTO unifi_assignments(edge_id, assignment_id, generation, site_id, created_at, body_json)
                 VALUES (?1, ?2, 'g1', 's1', '2026-01-01T00:00:00Z', ?3)",
                rusqlite::params![edge, id2, String::from_utf8(body).unwrap()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    id
}

/// Re-renders and returns the config id once it holds client `name`.
async fn publish_with_client(s: &Setup, name: &str) -> String {
    s.c.state.edges.publisher.render(&s.c.state, None).await.unwrap();
    let mut id = String::new();
    wait(&format!("a config with client {name}"), || {
        let cur = s.c.state.edges.publisher.current(&s.edge.id);
        let ok = cur
            .as_ref()
            .is_some_and(|p| p.config.clients.iter().any(|c| c.name == name));
        if let Some(p) = &cur {
            id = p.config_id.clone();
        }
        async move { ok }
    })
    .await;
    id
}

/// Makes `r` an integrated edge's record from `mac` under `assignment`, its `$ctag` values
/// `ctags`. Its `device` stays `tablet`, a standalone client entry's name.
fn integrated(r: &mut Value, mac: &str, assignment: &str, ctags: &[String]) {
    r["mac"] = json!(mac);
    r["network"] = json!("lan");
    r["assignment"] = json!(assignment);
    r["selected"] = json!("group_profile");
    r["device_key"] = json!(format!("mac:{mac}"));
    r["ctags"] = json!(ctags);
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

/// A trial bundle's `$ctag` and `$client` rules are replayed for an integrated edge's records
/// with the tags and MAC each record was served with, a later rename or a standalone client entry
/// of the same name changing nothing; tags a record may have cut come from the exact assignment
/// it names, and without it the rule is left unchecked rather than guessed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trial_replays_each_integrated_record_with_its_own_client_and_tags() {
    let s = Setup::new(None).await;
    save(
        &s.c,
        "f-trial",
        &format!("||kids.example^$ctag=kids\n||mac.example^$client='{MAC1}'\n"),
    )
    .await;
    build(&s.c, "trial-b").await.expect("trial head");
    // A standalone client entry named as the records' device (`tablet`), tagged `kids`: an
    // integrated record never takes its tags.
    put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({"name": "tablet", "source_ips": ["192.0.2.10/32"], "tags": ["kids"]}),
    )
    .await;
    let config = publish_with_client(&s, "tablet").await;
    let versions = json!({"config": short(&config), "bundles": {"b1": short(&s.b1)}});

    // The assignment the records name: MAC1 has the sixteen tags and `kids`, so a record keeping
    // sixteen of them cut `kids`.
    let mut all = sixteen();
    all.push("kids".into());
    let kept = keep_assignment(
        &s,
        &Assignment {
            site: "s1".into(),
            generation: "g1".into(),
            devices: vec![DeviceAssignment {
                mac: "02:00:00:00:00:03".into(),
                is_gateway: true,
                adoption: Adoption::Adopted,
                profiles: vec!["p1".into()],
                ctags: vec!["kids".into()],
            }],
            clients: vec![ClientAssignment {
                mac: MAC1.into(),
                profiles: vec!["p1".into()],
                ctags: all,
            }],
            ..Default::default()
        },
    )
    .await;
    let gone = "f".repeat(64);

    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let rec = |seq: u64, qname: &str, mac: &str, assignment: &str, ctags: &[String]| {
        let mut r = s.q("b-i", seq, now, qname, "allow", Value::Null);
        r["versions"] = versions.clone();
        integrated(&mut r, mac, assignment, ctags);
        r
    };
    let kids = vec!["kids".to_string()];
    let mut standalone = s.q("b-i", 7, now, "kids.example", "allow", Value::Null);
    standalone["versions"] = versions.clone();
    // A proven local gateway has an address key and mapped tags, but no ingress MAC.
    let mut gateway = s.q("b-i", 8, now, "kids.example", "allow", Value::Null);
    gateway["versions"] = versions.clone();
    gateway["assignment"] = json!(kept);
    gateway["selected"] = json!("device_tag");
    gateway["device_key"] = json!("addr:127.0.0.1");
    gateway["source_addr"] = json!("127.0.0.1");
    gateway["device"] = json!("127.0.0.1");
    gateway["ctags"] = json!(kids);
    s.post(vec![
        // 1: tagged `kids` when it was served.
        rec(1, "kids.example", MAC1, &kept, &kids),
        // 2: no tags, though a standalone client entry of its device's name has `kids`.
        rec(2, "kids.example", MAC2, &kept, &[]),
        // 3, 4: `$client` is the verified MAC.
        rec(3, "mac.example", MAC1, &kept, &[]),
        rec(4, "mac.example", MAC2, &kept, &kids),
        // 5: sixteen tags kept; `kids` from the exact assignment.
        rec(5, "kids.example", MAC1, &kept, &sixteen()),
        // 6: the same where core no longer has the assignment: unknown, unchecked.
        rec(6, "kids.example", MAC1, &gone, &sixteen()),
        // 7: a standalone edge's record still takes its client entry's tags.
        standalone,
        gateway,
        rec(9, "mac.example", MAC1, &gone, &sixteen()),
    ])
    .await;
    s.drain().await;
    let got = would_blocks(&s, now);
    assert_eq!(
        got,
        vec![
            (1, "kids.example".to_string()),
            (3, "mac.example".to_string()),
            (5, "kids.example".to_string()),
            (7, "kids.example".to_string()),
            (8, "kids.example".to_string()),
            (9, "mac.example".to_string()),
        ],
        "only the records the edge itself would have matched"
    );
}

/// Attribution of an integrated edge's block replays its `$ctag` rule with the record's tags and
/// passes the self-check; where the record cut its tags and core no longer has the assignment it
/// names, the attribution is unavailable instead of a mismatch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attribution_of_an_integrated_block_uses_the_records_tags() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-tag", json!({"category": "security"})).await;
    save(&s.c, "f-tag", "||kids.example^$ctag=kids\n").await;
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
    let block = |seq: u64, ctags: &[String]| {
        let mut r = s.q(
            "b-a",
            seq,
            now,
            "kids.example",
            "block",
            json!({"step": 3, "bundle": "b-tag", "key": "kids.example", "kind": "subs", "stage": "query"}),
        );
        r["profile"] = json!("p-kids");
        r["versions"] = versions.clone();
        integrated(&mut r, MAC1, &"e".repeat(64), ctags);
        r
    };
    s.post(vec![block(1, &["kids".to_string()]), block(2, &sixteen())])
        .await;
    s.drain().await;
    let row = |seq: u64| -> (String, Value) {
        let status: String = s.part(now, &format!("SELECT status FROM attribution WHERE seq = {seq}"));
        let m: String = s.part(
            now,
            &format!("SELECT matches_json FROM attribution WHERE seq = {seq}"),
        );
        (status, serde_json::from_str(&m).unwrap())
    };
    let (status, m) = row(1);
    assert_eq!(status, "complete", "{m}");
    assert_eq!(m["self_check"], "ok", "{m}");
    assert_eq!(m["decisive"], json!([3, "b-tag"]), "{m}");
    let (status, m) = row(2);
    assert_eq!(status, "unavailable", "{m}");
    let mismatch: i64 = s
        .scalar_core("SELECT count(*) FROM alerts WHERE kind = 'attribution_mismatch'")
        .await;
    assert_eq!(mismatch, 0, "{m}");
}
