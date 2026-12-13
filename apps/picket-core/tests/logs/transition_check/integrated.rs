//! An integrated edge's window (#729): each record is replayed under the profile its own
//! assignment chose, never the standalone choice of client entries or the default profile, with
//! the `$client` and `$ctag` it was served with. When a check has no verified identity, a
//! rule that turns on it leaves that record indeterminate; others are still judged.

use super::*;
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};

const MAC1: &str = "aa:00:00:00:00:01";
const MAC2: &str = "aa:00:00:00:00:02";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn integrated_window_replays_each_records_own_choice_and_tags() {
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
    build(&s.c, "b-tag").await.expect("b-tag head");
    put_entity(
        &s.c,
        "profiles",
        "p-int",
        json!({"id": "p-int", "name": "p-int", "block": ["b1", "b-tag"]}),
    )
    .await;
    // A standalone default and a client entry for the source: an integrated edge uses neither.
    put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({"name": "tablet", "source_ips": ["192.0.2.10/32"], "profile": "p1", "tags": ["kids"]}),
    )
    .await;
    let mut def = s.c.state.config.model().await.unwrap().edges[&s.edge.id].clone();
    def.settings.unifi.site = Some("s1".into());
    s.c.state
        .config
        .apply(
            EntityKind::Edge,
            Op::Update(s.edge.id.clone(), serde_json::to_value(&def).unwrap()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    let (obj_o, cfg_o) = publish_now(&s).await;
    let body: Value = s
        .scalar_core::<String>(&format!(
            "SELECT body_json FROM edge_configs WHERE config_id = '{cfg_o}'"
        ))
        .await
        .parse()
        .unwrap();
    assert_eq!(body["unifi"]["site"], "s1", "O is integrated");
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||extra.example^\n",
    )
    .await;
    build(&s.c, "b1").await.expect("b1 T");
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "4444444444444444";
    let versions = json!({"config": short(&cfg_o), "bundles": {}});
    let assignment = "c".repeat(64);
    let rec = |seq: u64, qname: &str, decision: &str, reason: Value, mac: Option<&str>, ctags: &[&str]| {
        let mut r = q_with(&s, "boot-1", seq, t0, "p-int", qname, decision, reason, Some(aid));
        r["versions"] = versions.clone();
        r["selected"] = json!("group_profile");
        r["assignment"] = json!(assignment);
        match mac {
            Some(m) => {
                r["mac"] = json!(m);
                r["network"] = json!("lan");
                r["device_key"] = json!(format!("mac:{m}"));
                r["ctags"] = json!(ctags);
            }
            // A transition record with no verified identity.
            None => r["t"] = json!("transition"),
        }
        r
    };
    let tag_block =
        json!({"step": 3, "bundle": "b-tag", "key": "kids.example", "kind": "subs", "stage": "query"});
    let mut check = rec(25, "kids.example", "block", tag_block.clone(), None, &[]);
    check["device_key"] = json!(format!("mac:{MAC1}"));
    check["ctags"] = json!(["kids"]);
    s.post(vec![
        ev("boot-1", 20, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 20})),
        // Blocked for its `kids` tag: both revisions block it too.
        rec(21, "kids.example", "block", tag_block, Some(MAC1), &["kids"]),
        // Untagged: both revisions allow it, whatever the client entry's tags.
        rec(22, "kids.example", "allow", Value::Null, Some(MAC2), &[]),
        // Transition-only: who asked decides, and the record doesn't say.
        rec(23, "kids.example", "allow", Value::Null, None, &[]),
        // Transition-only, no rule on who asked: a false allow.
        rec(24, "ads.example", "allow", Value::Null, None, &[]),
        // The temporary check carries exactly the key and tags the edge applied.
        check,
        ev("boot-1", 26, t0, "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 20, "seq_end": 26})),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 5, "{w}");
    assert_eq!(w["determined_count"], 4, "{w}");
    assert_eq!(w["indeterminate_count"], 1, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(w["false_allows"], 1, "{w}");
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let items = evidence_of(&s, fa[0].0).await["items"].clone();
    assert_eq!(items.as_array().map(Vec::len), Some(1), "{items}");
    assert_eq!(items[0]["qname"], "ads.example", "{items}");
}
