//! Query preview parity, bounded input, retained policy and observable read-only guarantees.
//! Responses and core completion signals are the barriers; no elapsed-time windows or sleeps.
mod pipeline;

use crate::common;
use common::bundles::{get, load, manual_feed, put_entity, ui};
use common::edge::FakeEdge;
use common::unifi::{CHILD, CLIENT, assign, bind, generation, send_ui};
use common::{Core, FileSave};
use picket_core::clock::ManualTime;
use picket_lookup::testkit::ScriptedModule;
use picket_lookup::{Answer, Verdict};
use picket_rules::QueryCtx;
use picket_rules::matcher::{Outcome, host_mapping_rewrites};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const RULES: &str = "|exact.preview.demo|\n||tree.preview.demo^\n@@||safe.tree.preview.demo^\n||cancelled.preview.demo^\n||cancelled.preview.demo^$badfilter\n192.0.2.9 mapped.preview.demo\n||typed.preview.demo^$dnstype=AAAA\n||tagged.preview.demo^$ctag=picket_preview_profile\n||alias-target.preview.demo^\n||allowed.preview.demo^\n";

async fn save(c: &Core, text: &str) {
    save_feed(c, "preview-feed", text).await;
}

async fn save_feed(c: &Core, feed: &str, text: &str) {
    let (_, file) = get(c, &format!("/feeds/{feed}/file")).await;
    let before = common::bundles::runs(c, feed).await;
    let mut signals = common::wait::Signals::of(&c.state);
    let mut request = ui(c, Method::PUT, &format!("/feeds/{feed}/file")).header("content-type", "text/plain");
    if let Some(v) = file["version"].as_str() {
        request = request.base_version(v);
    }
    let r = request.body(text.to_string()).send().await.unwrap();
    let status = r.status();
    let answer: Value = r.json().await.unwrap();
    assert!(status.is_success(), "{answer}");
    if answer["changed"] == true {
        // A manual upload first marks the feed busy, then queues its heavy job from another
        // task. Core-wide idle alone can precede that queue. Wait for this save's completion.
        signals
            .until("the uploaded feed run to complete", || async {
                common::bundles::runs(c, feed).await > before && !c.state.feeds.is_busy(feed)
            })
            .await;
    }
    common::settled(c).await;
}

async fn setup() -> (Core, FakeEdge) {
    setup_at(&ManualTime::new()).await
}

async fn setup_at(time: &ManualTime) -> (Core, FakeEdge) {
    let c = common::start_core_at(Some(json!({"web":{"tls":"off"}})), time).await;
    c.state.clock.pin(true);
    let edge = FakeEdge::registered(&c, "preview-edge").await;
    edge.report_modules(&c).await;
    manual_feed(&c, "preview-feed", json!({})).await;
    manual_feed(&c, "preview-allow-feed", json!({})).await;
    put_entity(&c,"bundles","preview-block",json!({"id":"preview-block","name":"Preview block","purpose":"block","feeds":[{"feed":"preview-feed"}]})).await;
    put_entity(&c,"bundles","preview-allow",json!({"id":"preview-allow","name":"Preview allow","purpose":"allow","feeds":[{"feed":"preview-allow-feed"}]})).await;
    put_entity(&c, "profiles", "preview-profile", profile()).await;
    assign(&c, &edge, "preview-profile", &[]).await;
    save(&c, RULES).await;
    save_feed(&c, "preview-allow-feed", "||allowed.preview.demo^\n").await;
    (c, edge)
}

fn profile() -> Value {
    json!({"id":"preview-profile","name":"Preview","block":["preview-block"],"allow":["preview-allow"]})
}
fn body(edge: &FakeEdge, name: &str) -> Value {
    json!({"edge":edge.id,"device":"192.0.2.20","name":name,"qtype":"A","policy":"serving"})
}

/// Turns destination Enforce on for `edge`'s `lan` network (with optional `confirm_before_answer`)
/// and waits for it to publish.
async fn enforce_lan_with(c: &Core, edge: &FakeEdge, confirm_before_answer: bool) {
    let g = generation(c, edge).await;
    let (st, v) = send_ui(
        c,
        Method::PUT,
        "/unifi/network-policies",
        Some(json!({
            "edge": edge.id,
            "generation": g,
            "base": {"network": "lan"},
            "policy": {
                "network": "lan",
                "destination": "enforce",
                "add_entries": true,
                "confirm_before_answer": confirm_before_answer
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    common::settled(c).await;
}

async fn enforce_lan(c: &Core, edge: &FakeEdge) {
    enforce_lan_with(c, edge, false).await;
}
/// Writes straight to the store, around validation, then waits for the publisher's render: data
/// past what an edge runs, which saves refuse (decision record 0130) but an edge may still be
/// sent (an older release's save), so the preview must match what the edge cuts of it.
async fn store_around_validation<F>(c: &Core, write: F)
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> anyhow::Result<()> + Send + 'static,
{
    c.state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            write(&tx)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    c.state.edges.publisher.trigger(None);
    common::settled(c).await;
}

async fn request(c: &Core, b: &Value) -> (StatusCode, Value) {
    let r = ui(c, Method::POST, "/preview").json(b).send().await.unwrap();
    let status = r.status();
    let text = r.text().await.unwrap();
    let v = serde_json::from_str(&text).unwrap_or_else(|e| panic!("preview {status}: {text}: {e}"));
    (status, v)
}
async fn preview(c: &Core, b: Value) -> Value {
    let (s, v) = request(c, &b).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_matcher_and_compiled_edge_policy_agree() {
    let (c, edge) = setup().await;
    let served = c.state.edges.publisher.current(&edge.id).unwrap();
    let (block, pages, _) = load(&c, &served.manifest.bundles["preview-block"]);
    let (allow, allow_pages, _) = load(&c, &served.manifest.bundles["preview-allow"]);
    for (n, qt) in [
        ("exact.preview.demo", 1),
        ("sub.exact.preview.demo", 1),
        ("sub.tree.preview.demo", 1),
        ("safe.tree.preview.demo", 1),
        ("cancelled.preview.demo", 1),
        ("mapped.preview.demo", 1),
        ("mapped.preview.demo", 28),
        ("typed.preview.demo", 1),
        ("typed.preview.demo", 28),
        ("allowed.preview.demo", 1),
    ] {
        let qn = picket_wire::QName::from_text(n).unwrap();
        let labels: Vec<_> = qn.labels().collect();
        let ctx = QueryCtx {
            qtype: qt,
            client_ip: Some("192.0.2.20".parse().unwrap()),
            ..QueryCtx::default()
        };
        let allowed = allow.lookup_labels_full(&labels, &ctx, &allow_pages).outcome == Outcome::Allow;
        if n == "allowed.preview.demo" {
            assert!(allowed, "the allow bundle must be populated");
        }
        let d = block.lookup_labels_full(&labels, &ctx, &pages);
        let expected = if allowed {
            "answer"
        } else {
            match &d.outcome {
                Outcome::Block => "block_response",
                Outcome::HostMapping(ips) if !host_mapping_rewrites(qt, ips, true) => "block_response",
                _ => "answer",
            }
        };
        let mut b = body(&edge, n);
        b["qtype"] = json!(picket_wire::types::TypeText(qt).to_string());
        let r = preview(&c, b).await;
        assert_eq!(r["before"]["outcome"], expected, "{n} {qt}: {r}");
        assert_eq!(r["before"]["selection"]["profile"], "preview-profile");
        assert_eq!(
            r["before"]["policy"]["serving_heads"]["preview-block"],
            served.manifest.bundles["preview-block"]
        );
        assert_eq!(r["before"]["policy"]["confirmation"], "unconfirmed");
        if n == "cancelled.preview.demo" {
            assert!(r["before"]["stages"].to_string().contains("badfilter"), "{r}");
        }
    }
    let session = c
        .state
        .edges
        .hub
        .register(
            &edge.id,
            &edge.fingerprint,
            None,
            "127.0.0.1:12345".parse().unwrap(),
            "preview-test",
            c.state.clock.now(),
        )
        .unwrap();
    c.state.edges.hub.update_live(&edge.id, |live| {
        live.last_seen = Some(c.state.clock.now());
        live.have.assignment = served.manifest.assignment.clone();
        live.versions = Some(picket_api::logs::Versions {
            config: served.config_id.clone(),
            bundles: served
                .manifest
                .bundles
                .iter()
                .map(|(b, h)| (b.clone(), picket_api::logs::BundleVersion::Plain(h.clone())))
                .collect(),
            ..Default::default()
        });
    });
    assert_eq!(
        preview(&c, body(&edge, "exact.preview.demo")).await["before"]["policy"]["confirmation"],
        "confirmed"
    );
    let applied = |lease: Option<picket_api::unifi::AssignmentLease>| {
        c.state
            .edges
            .hub
            .update_live(&edge.id, |live| live.have.assignment = lease.clone());
    };
    applied(Some(picket_api::unifi::AssignmentLease {
        id: "0".repeat(64),
        observed_at: 1,
        expires_at: 1000,
        read_id: Some("other".into()),
    }));
    let r = preview(&c, body(&edge, "exact.preview.demo")).await;
    assert_eq!(
        r["before"]["policy"]["confirmation"], "unconfirmed",
        "the edge still applies another assignment"
    );
    let assignment = served.manifest.assignment.as_ref().map(|a| a.id.clone());
    assert_eq!(r["before"]["policy"]["assignment"], json!(assignment));
    // Same assignment ID with an older lease must remain unconfirmed.
    if let Some(mut stale) = served.manifest.assignment.clone() {
        stale.expires_at -= 60;
        applied(Some(stale));
        assert_eq!(
            preview(&c, body(&edge, "exact.preview.demo")).await["before"]["policy"]["confirmation"],
            "unconfirmed",
            "an earlier lease for the same assignment ID must not confirm the renewed lease"
        );
    }
    applied(served.manifest.assignment.clone());
    c.state.edges.hub.update_live(&edge.id, |live| {
        live.versions.as_mut().unwrap().config = "0000000000000000".into()
    });
    assert_eq!(
        preview(&c, body(&edge, "exact.preview.demo")).await["before"]["policy"]["confirmation"],
        "unconfirmed"
    );
    c.state.edges.hub.unregister(&edge.id, session.id);
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sample_checks_cname_chain_mappings_allow_and_profile_bypass() {
    let (c, edge) = setup().await;
    let mut b = body(&edge, "clean.preview.demo");
    b["sample_answer"] = json!([
        {"name":"clean.preview.demo","type":"CNAME","data":"alias-target.preview.demo","ttl":90},
        {"name":"alias-target.preview.demo","type":"A","data":"192.0.2.44","ttl":60}
    ]);
    let r = preview(&c, b.clone()).await;
    assert_eq!(r["before"]["outcome"], "block_response", "{r}");
    assert_eq!(r["before"]["winning_rule"]["stage"], "cname");
    assert_eq!(r["before"]["sample_returned"], false);
    // An unrelated answer owner is scrubbed before policy evaluation, as at the edge.
    b["sample_answer"] =
        json!([{"name":"alias-target.preview.demo","type":"A","data":"192.0.2.44","ttl":60}]);
    assert_eq!(preview(&c, b.clone()).await["before"]["outcome"], "answer");
    // Allow bundles skip response checks by default.
    b["name"] = json!("allowed.preview.demo");
    b["sample_answer"] =
        json!([{"name":"allowed.preview.demo","type":"CNAME","data":"alias-target.preview.demo","ttl":60}]);
    assert_eq!(preview(&c, b.clone()).await["before"]["outcome"], "answer");
    b["name"] = json!("clean.preview.demo");
    b["sample_answer"] = json!([
        {"name":"clean.preview.demo","type":"CNAME","data":"cycle.preview.demo","ttl":60},
        {"name":"cycle.preview.demo","type":"CNAME","data":"clean.preview.demo","ttl":60}
    ]);
    assert_eq!(preview(&c, b.clone()).await["before"]["outcome"], "servfail");
    let mut all = profile();
    all["response_checks"] = json!("all");
    put_entity(&c, "profiles", "preview-profile", all).await;
    common::settled(&c).await;
    b["name"] = json!("allowed.preview.demo");
    b["sample_answer"] =
        json!([{"name":"allowed.preview.demo","type":"CNAME","data":"alias-target.preview.demo","ttl":60}]);
    assert_eq!(
        preview(&c, b.clone()).await["before"]["outcome"],
        "block_response"
    );
    put_entity(
        &c,
        "profiles",
        "preview-bypass",
        json!({"id":"preview-bypass","name":"No filtering"}),
    )
    .await;
    common::settled(&c).await;
    let extra = json!({"object": "lan", "profile": "preview-bypass", "additional": true});
    bind(&c, &edge, extra).await;
    common::settled(&c).await;
    b["profile"] = json!("preview-bypass");
    b["name"] = json!("exact.preview.demo");
    assert_eq!(preview(&c, b).await["before"]["outcome"], "answer");
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serving_proposed_historical_and_source_selection_are_explicit() {
    let (c, edge) = setup().await;
    let old = c
        .state
        .edges
        .publisher
        .current(&edge.id)
        .unwrap()
        .manifest
        .bundles["preview-block"]
        .clone();
    let mut b = body(&edge, "exact.preview.demo");
    b["after"] = json!("proposed");
    let mut changed = profile();
    changed["block"] = json!([]);
    b["proposed_change"] = json!({"kind":"profile","id":"preview-profile","op":"put","body":changed});
    let r = preview(&c, b.clone()).await;
    assert_eq!(r["before"]["outcome"], "block_response");
    assert_eq!(r["after"]["outcome"], "answer");
    assert_eq!(r["after"]["policy"]["kind"], "proposed");
    assert_eq!(
        c.state.config.model().await.unwrap().profiles["preview-profile"]
            .edge
            .block,
        vec!["preview-block"]
    );
    // Core's own name: a proposal answers it with the addresses the edge gives.
    let ips = ["127.0.0.1", "10.99.0.5"].map(|ip| ip.parse().unwrap());
    c.state.core_ips.store(std::sync::Arc::new(ips.to_vec()));
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let mut core_name = b.clone();
    core_name["name"] = json!("picket.home.arpa");
    let r = preview(&c, core_name).await;
    assert_eq!(r["before"]["response"], r["after"]["response"]);
    assert!(r["before"]["response"].to_string().contains("10.99.0.5"), "{r}");
    let mut bundle_change = body(&edge, "exact.preview.demo");
    bundle_change["after"] = json!("proposed");
    bundle_change["proposed_change"] = json!({"kind":"bundle","id":"preview-block","op":"put","body":{"id":"preview-block","name":"Empty proposal","purpose":"block","feeds":[]}});
    let proposal = preview(&c, bundle_change).await;
    assert_eq!(proposal["before"]["outcome"], "block_response");
    assert_eq!(proposal["after"]["outcome"], "answer");
    // It has no feed, but those of its ignore bundle.
    let runs = &proposal["after"]["policy"]["proposed_feed_runs"]["preview-block"];
    let runs = runs.as_object().unwrap().keys().collect::<Vec<_>>();
    assert_eq!(runs, ["manual-ignore"]);
    assert!(
        proposal["after"]["policy"]["evaluated_heads"]
            .get("preview-block")
            .is_none()
    );
    save(&c, "||new.preview.demo^\n").await;
    b["after"] = json!({"head":old});
    b.as_object_mut().unwrap().remove("proposed_change");
    let r = preview(&c, b.clone()).await;
    assert_eq!(r["before"]["outcome"], "answer");
    assert_eq!(r["after"]["outcome"], "block_response");
    assert_eq!(r["after"]["policy"]["kind"], "historical_bundle");
    b["after"] = json!({"head":"0000000000000000"});
    let (status, r) = request(&c, &b).await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(r["error"]["code"], "version_not_retained");
    let mut b = body(&edge, "tagged.preview.demo");
    b["device"] = json!("192.0.2.21");
    let r = preview(&c, b.clone()).await;
    assert_eq!(
        r["before"]["outcome"], "answer",
        "no rule here names the tag: {r}"
    );
    save(&c, RULES).await;
    let r = preview(&c, b).await;
    assert_eq!(
        r["source"],
        json!({"address":"192.0.2.21","address_from":"device_key","last_seen_at":null,"mac":CHILD,"mac_from":"controller"})
    );
    assert_eq!(
        r["before"]["selection"],
        json!({"profile":"preview-profile","reason":"group_profile"})
    );
    assert_eq!(r["before"]["outcome"], "block_response", "its profile's tag: {r}");
    // The tag is the profile's, however it was chosen.
    let r = preview(&c, body(&edge, "tagged.preview.demo")).await;
    assert_eq!(r["before"]["selection"]["reason"], "network_profile", "{r}");
    assert_eq!(r["before"]["outcome"], "block_response", "{r}");
    c.stop.cancel();
}

/// An edge whose config is held can still run a deleted bundle whose id another has now. What a
/// proposed change would do is judged by the bundle there is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposal_is_not_judged_by_a_deleted_bundle_that_a_held_config_names() {
    let (c, edge) = setup().await;
    common::bundles::created_again_too_large(&c, "preview-block").await;
    save(&c, "||new.preview.demo^\n").await;
    let mut b = body(&edge, "exact.preview.demo");
    b["after"] = json!("proposed");
    let mut changed = profile();
    changed["name"] = json!("Renamed");
    b["proposed_change"] = json!({"kind":"profile","id":"preview-profile","op":"put","body":changed});
    let r = preview(&c, b.clone()).await;
    assert_eq!(r["before"]["outcome"], "block_response", "the held config: {r}");
    assert_eq!(r["after"]["outcome"], "answer", "{r}");
    b["name"] = json!("new.preview.demo");
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["outcome"], "answer", "{r}");
    assert_eq!(r["after"]["outcome"], "block_response", "{r}");
    c.stop.cancel();
}

/// A `$badfilter` cancels only its own feed's rules, keyed or patterns, in every preview of a
/// block bundle: the serving version (replayed from its published inputs), a proposed change of a
/// member's rule types (evaluated from the feeds), and an older version whose member took other
/// types.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn badfilters_stay_in_their_feed_across_serving_proposed_and_historical_previews() {
    let (c, edge) = setup().await;
    manual_feed(&c, "preview-other", json!({})).await;
    let bundle = |other: Value| {
        json!({"id":"preview-block","name":"Preview block","purpose":"block","feeds":[
            {"feed":"preview-feed"},{"feed":"preview-other","rule_types":other}]})
    };
    put_entity(&c, "bundles", "preview-block", bundle(json!(["dns", "ip"]))).await;
    let pattern = "||cancel*.pattern.demo^";
    save(&c, &format!("{RULES}{pattern}\n{pattern}$badfilter\n")).await;
    save_feed(
        &c,
        "preview-other",
        &format!("||cancelled.preview.demo^\n{pattern}\n"),
    )
    .await;
    let served = |c: &Core| {
        c.state
            .edges
            .publisher
            .current(&edge.id)
            .unwrap()
            .manifest
            .bundles["preview-block"]
            .clone()
    };
    let old = served(&c);
    // Each match of the deciding stage: its feed and role.
    let roles = |r: &Value| -> Vec<(String, String)> {
        let stages = r["stages"].as_array().unwrap();
        let stage = stages.iter().find(|s| s["bundle"] == "preview-block").unwrap();
        let mut v: Vec<(String, String)> = stage["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| (m["feed"].as_str().unwrap().into(), m["role"].to_string()))
            .collect();
        v.sort();
        v
    };
    let cancelled = (
        "preview-feed".to_string(),
        json!({"overridden": "badfilter"}).to_string(),
    );
    let decisive = ("preview-other".to_string(), json!("decisive").to_string());

    let names = ["cancelled.preview.demo", "cancel1.pattern.demo"];
    for name in names {
        let mut b = body(&edge, name);
        b["after"] = json!("proposed");
        b["proposed_change"] =
            json!({"kind":"bundle","id":"preview-block","op":"put","body":bundle(json!(["ip"]))});
        let r = preview(&c, b).await;
        assert_eq!(r["before"]["outcome"], "block_response", "{r}");
        assert_eq!(roles(&r["before"]), [cancelled.clone(), decisive.clone()], "{r}");
        assert_eq!(r["after"]["outcome"], "answer", "{r}");
        assert_eq!(roles(&r["after"]), std::slice::from_ref(&cancelled), "{r}");
    }

    // The change saved: the older version still decides by the types it was built with, and
    // proposing them again decides as it did.
    put_entity(&c, "bundles", "preview-block", bundle(json!(["ip"]))).await;
    common::settled(&c).await;
    assert_ne!(served(&c), old);
    for name in names {
        let mut b = body(&edge, name);
        b["after"] = json!("proposed");
        b["proposed_change"] = json!({"kind":"bundle","id":"preview-block","op":"put",
            "body":bundle(json!(["dns", "ip"]))});
        let r = preview(&c, b.clone()).await;
        assert_eq!(r["before"]["outcome"], "answer", "{r}");
        assert_eq!(roles(&r["before"]), std::slice::from_ref(&cancelled), "{r}");
        assert_eq!(r["after"]["outcome"], "block_response", "{r}");
        assert_eq!(roles(&r["after"]), [cancelled.clone(), decisive.clone()], "{r}");
        b.as_object_mut().unwrap().remove("proposed_change");
        b["after"] = json!({"head": old});
        let r = preview(&c, b).await;
        assert_eq!(r["after"]["outcome"], "block_response", "{r}");
        assert_eq!(roles(&r["after"]), [cancelled.clone(), decisive.clone()], "{r}");
    }
    c.stop.cancel();
}

/// Which of two rewrites answers depends on the bundle's rules before them, whose order only a build
/// stores: a preview of a changed definition says that it can't tell, where that makes a difference.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_bundles_rewrites_are_undecided_where_their_order_counts() {
    let (c, edge) = setup().await;
    let rules = "||abc.co.uk^\n||abc.com^$dnsrewrite=NXDOMAIN\n||abc.com^$dnsrewrite=REFUSED\n\
                 ||one.preview.demo^$dnsrewrite=REFUSED\n\
                 ||merged.preview.demo^$dnsrewrite=192.0.2.70\n||merged.preview.demo^$dnsrewrite=192.0.2.71\n\
                 ||refused.preview.demo^$dnsrewrite=192.0.2.70\n||refused.preview.demo^$dnsrewrite=REFUSED\n\
                 ||lifted.preview.demo^$dnsrewrite=REFUSED\n@@||lifted.preview.demo^$dnsrewrite=REFUSED\n\
                 ||same.preview.demo^$dnsrewrite=REFUSED\n|same.preview.demo^$dnsrewrite=REFUSED,important\n\
                 ||left.preview.demo^$dnsrewrite=NXDOMAIN\n||left.preview.demo^$dnsrewrite=REFUSED\n\
                 @@||left.preview.demo^$dnsrewrite=NXDOMAIN\n\
                 ||either.preview.demo^$dnsrewrite=NXDOMAIN\n@@||either.preview.demo^$dnsrewrite\n\
                 @@||either.preview.demo^$dnsrewrite=NXDOMAIN\n";
    save(&c, rules).await;
    let changed = async |name: &str, sample: Value| {
        let mut b = body(&edge, name);
        b["after"] = json!("proposed");
        b["proposed_change"] = json!({"kind":"bundle","id":"preview-block","op":"put","body":{
            "id":"preview-block","name":"Changed","purpose":"block",
            "feeds":[{"feed":"preview-feed","rule_types":["dns"]}]}});
        if !sample.is_null() {
            b["sample_answer"] = sample;
        }
        preview(&c, b).await
    };
    let r = changed("abc.com", Value::Null).await;
    assert_eq!(r["before"]["response"]["rcode"], 5, "{r}");
    assert_eq!(r["after"]["outcome"], "unknown", "{r}");
    assert!(
        r["after"]["unknowns"].to_string().contains("rewrite rules"),
        "{r}"
    );
    // Two exceptions, of which one can cancel the other.
    let r = changed("either.preview.demo", Value::Null).await;
    assert_eq!(r["after"]["outcome"], "unknown", "{r}");
    let names = ["one", "merged", "refused", "lifted", "same", "left"].map(|n| format!("{n}.preview.demo"));
    for name in names {
        let r = changed(&name, Value::Null).await;
        assert_ne!(r["before"]["outcome"], "unknown", "{r}");
        assert_eq!(r["after"]["outcome"], r["before"]["outcome"], "{r}");
        assert_eq!(r["after"]["response"], r["before"]["response"], "{r}");
    }
    // Any rewrite of a name in the answer lets the answer through.
    let sample = json!([
        {"name":"clean.preview.demo","type":"CNAME","data":"abc.com","ttl":60},
        {"name":"abc.com","type":"A","data":"192.0.2.44","ttl":60}
    ]);
    let r = changed("clean.preview.demo", sample).await;
    assert_eq!(r["after"]["outcome"], "answer", "{r}");
    c.stop.cancel();
}

/// The rules a build leaves out for the cap on `$denyallow` entities decide nothing in a preview of the
/// published version, nor in one of a changed definition.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rules_past_the_entity_cap_block_nothing_in_previews() {
    let (c, edge) = setup().await;
    let mut text: String = (0..8)
        .map(|i| format!("||e{i}.preview.demo^$denyallow=x{i}.*\n"))
        .collect();
    text.push_str("||key.preview.demo^$denyallow=ninth.*\n||pat*.preview.demo^$denyallow=ninth.*\n");
    save(&c, &text).await;
    for (name, outcome) in [
        ("e7.preview.demo", "block_response"),
        ("key.preview.demo", "answer"),
        ("pat1.preview.demo", "answer"),
    ] {
        let mut b = body(&edge, name);
        b["after"] = json!("proposed");
        b["proposed_change"] = json!({"kind":"bundle","id":"preview-block","op":"put","body":{
            "id":"preview-block","name":"Preview block","purpose":"block",
            "feeds":[{"feed":"preview-feed","rule_types":["dns"]}]}});
        let r = preview(&c, b).await;
        assert_eq!(r["before"]["outcome"], outcome, "{r}");
        assert_eq!(r["after"]["outcome"], outcome, "{r}");
    }
    // Finding which entities fit spends the same work as reading the rules.
    manual_feed(&c, "preview-entity-feed", json!({})).await;
    let text: String = (0..4200)
        .map(|i| format!("||u{i}.other.demo^$denyallow=x{i}.*\n"))
        .collect();
    let text = format!("{text}||key.preview.demo^$denyallow=ninth.*\n||plain.preview.demo^\n");
    save_feed(&c, "preview-entity-feed", &text).await;
    for (name, outcome) in [
        ("key.preview.demo", "unknown"),
        ("plain.preview.demo", "block_response"),
    ] {
        let mut b = body(&edge, name);
        b["policy"] = json!("proposed");
        b["proposed_change"] = json!({"kind":"bundle","id":"preview-block","op":"put","body":{
            "id":"preview-block","name":"Many entities","purpose":"block","feeds":[{"feed":"preview-entity-feed"}]}});
        let r = preview(&c, b).await;
        assert_eq!(r["before"]["outcome"], outcome, "{r}");
    }
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preview_has_no_provider_upstream_grant_log_metrics_or_config_side_effects() {
    let (c, edge) = setup().await;
    let module = ScriptedModule::new("http_json", |_, _, _| {
        Box::pin(async {
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let mut registry = picket_core::modules::lookup::builtin();
    registry.insert(module.clone());
    c.state.lookups.set_registry(&c.state, registry).await;
    put_entity(&c,"lookup-providers","preview-provider",json!({"id":"preview-provider","name":"Preview provider","module":"http_json","config":{"url":"https://lookup.example/{domain}","verdict":{"path":"$.risk","block_if":">= 7"}},"recheck":{"enabled":false}})).await;
    let mut p = profile();
    p["lookup_providers"] = json!([{"provider":"preview-provider","timing":"before_answer"}]);
    put_entity(&c, "profiles", "preview-profile", p).await;
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    put_entity(&c,"upstreams","preview-upstream",json!({"id":"preview-upstream","name":"Counting upstream","protocol":"udp","ip":"127.0.0.1","operator":"lan","port":udp.local_addr().unwrap().port()})).await;
    put_entity(
        &c,
        "upstream-groups",
        "preview-upstream-group",
        json!({"id":"preview-upstream-group","name":"Counting group","upstreams":["preview-upstream"]}),
    )
    .await;
    let mut p =
        serde_json::to_value(&c.state.config.model().await.unwrap().profiles["preview-profile"]).unwrap();
    p["upstream_group"] = json!("preview-upstream-group");
    put_entity(&c, "profiles", "preview-profile", p).await;
    enforce_lan_with(&c, &edge, true).await;
    let snapshot = |c: &Core| {
        let state = c.state.clone();
        async move {
            state
                .db
                .read(|db| {
                    let mut v = vec![];
                    for table in [
                        "config_changes",
                        "edge_grants",
                        "temp_allows",
                        "lookup_queue",
                        "lookup_verdicts",
                        "edge_configs",
                    ] {
                        v.push(db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                            r.get::<_, i64>(0)
                        })?);
                    }
                    Ok::<_, anyhow::Error>(v)
                })
                .await
                .unwrap()
        }
    };
    let before = snapshot(&c).await;
    let metrics = c.state.metrics.counters.totals();
    let generation = *c.state.config.subscribe().borrow();
    let mut b = body(&edge, "clean.preview.demo");
    b["sample_answer"] = json!([{"name":"clean.preview.demo","type":"A","data":"192.0.2.70","ttl":60}]);
    b["after"] = json!("proposed");
    b["proposed_change"] = json!({"kind":"profile","id":"preview-profile","op":"put","body":profile()});
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["outcome"], "unknown", "{r}");
    assert_eq!(r["before"]["providers"][0]["provider"], "preview-provider");
    assert_eq!(r["before"]["providers"][0]["called"], false);
    assert_eq!(r["before"]["grants"][0]["client_ttl"], 60, "{r}");
    assert_eq!(r["before"]["grants"][0]["timeout_s"], 181);
    for qt in ["TXT", "ANY"] {
        let mut other = body(&edge, "clean.preview.demo");
        other["qtype"] = json!(qt);
        let r = preview(&c, other).await;
        assert_eq!(r["before"]["outcome"], "unknown");
        assert_eq!(r["before"]["providers"][0]["would_consult"], false);
        assert_eq!(r["before"]["providers"][0]["cached_verdict_unknown"], true);
    }
    assert_eq!(module.calls(), 0, "provider counting mock");
    let mut buf = [0; 512];
    let mut upstream_calls = 0;
    while udp.recv_from(&mut buf).is_ok() {
        upstream_calls += 1;
    }
    assert_eq!(
        upstream_calls, 0,
        "upstream counting mock, after response completion"
    );
    assert_eq!(
        snapshot(&c).await,
        before,
        "no grant, verdict, config or journal writes"
    );
    assert_eq!(c.state.metrics.counters.totals(), metrics);
    assert_eq!(*c.state.config.subscribe().borrow(), generation);
    let (_, logs) = get(&c, "/logs").await;
    assert!(logs["items"].as_array().unwrap().is_empty(), "{logs}");
    assert!(
        !c.state.edges.hub.connected(&edge.id),
        "preview completes without an edge round trip"
    );
    // Mappings grant only the addresses the edge would synthesize, with clamped TTLs.
    let r = preview(&c, body(&edge, "mapped.preview.demo")).await;
    assert_eq!(r["before"]["host_mapping_rewrites"], true);
    assert_eq!(r["before"]["grants"][0]["address"], "192.0.2.9");
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preview_uses_ui_auth_csrf_and_rejects_unbounded_or_invalid_inputs() {
    let (c, edge) = setup().await;
    let b = body(&edge, "clean.preview.demo");
    let url = format!("{}/api/ui/v1/preview", c.base("http"));
    let http = common::client();
    assert_eq!(
        http.post(&url)
            .header("cookie", c.cookie())
            .json(&b)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.post(&url)
            .header("X-Picket-UI", "1")
            .json(&b)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    for (field, value) in [
        ("name", json!("x".repeat(254))),
        ("qtype", json!("not-a-type")),
        (
            "proposed_change",
            json!({"kind":"bundle","id":"unused","op":"delete"}),
        ),
        (
            "sample_answer",
            json!(vec![
                json!({"name":"clean.preview.demo","type":"A","data":"192.0.2.1","ttl":60});
                65
            ]),
        ),
        (
            "sample_answer",
            json!([{"name":"clean.preview.demo","type":"HTTPS","data":"1 .","ttl":60}]),
        ),
    ] {
        let mut invalid = b.clone();
        invalid[field] = value;
        assert_eq!(request(&c, &invalid).await.0, StatusCode::BAD_REQUEST);
    }
    let mut invalid_head = b.clone();
    for invalid in [json!({"head":"a".repeat(64), "extra":true}), json!("historical")] {
        invalid_head["policy"] = invalid;
        let (status, error) = request(&c, &invalid_head).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
        assert_eq!(error["error"]["code"], "invalid");
        assert!(
            error["error"]["message"]
                .as_str()
                .unwrap()
                .contains("hexadecimal head")
        );
    }
    let mut absolute = b.clone();
    absolute["name"] = json!(format!(
        "{}.{}.{}.{}.",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    ));
    assert_eq!(request(&c, &absolute).await.0, StatusCode::OK);
    let long_name = format!("{}.{}.{}.demo", "a".repeat(60), "b".repeat(60), "c".repeat(60));
    let mut oversized = b.clone();
    oversized["sample_answer"] = json!(vec![
        json!({"name":long_name,"type":"CNAME","data":long_name,"ttl":60});
        50
    ]);
    let (status, r) = request(&c, &oversized).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(r["error"]["message"].as_str().unwrap().contains("16384"));
    c.stop.cancel();
}

/// Review regressions: local-name parity and uncertainty survive the local-response exits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_children_and_any_follow_the_edges_early_paths() {
    let (c, edge) = setup().await;
    common::settled(&c).await;
    let serving = c.state.edges.publisher.current(&edge.id).unwrap();
    let runtime = picket_edge::dns::runtime::DnsRuntime::build(serving.config.clone()).unwrap();
    for (name, qt, rc, ip) in [
        ("a.LoCaLhOsT", "AAAA", "NOERROR", Some("::1")),
        ("LOCALHOST", "A", "NOERROR", Some("127.0.0.1")),
        ("localhost", "TXT", "NOERROR", None),
        ("localhost", "WALLET", "NOERROR", None),
        ("localhost", "TYPE1234", "NOERROR", None),
        ("test", "A", "NXDOMAIN", None),
        ("unit.onion", "A", "NXDOMAIN", None),
        ("invalid", "A", "NXDOMAIN", None),
    ] {
        let mut b = body(&edge, name);
        b["qtype"] = json!(qt);
        let r = preview(&c, b).await;
        let answer = &r["before"]["response"];
        assert_eq!(answer["source"], "local", "{name}");
        assert_eq!(answer["rcode"], rc);
        assert_eq!(answer["addresses"], json!(ip.into_iter().collect::<Vec<_>>()));
    }
    for n in ["dns.home.arpa", "strict.dns.home.arpa", "STRICT.DNS.HOME.ARPA."] {
        let r = preview(&c, body(&edge, n)).await;
        let qname = picket_wire::QName::from_text(n).unwrap();
        assert!(runtime.is_own_name(qname.as_name()));
        assert_eq!(r["before"]["response"]["source"], "edge_name", "{r}");
    }
    for n in ["a.strict.dns.home.arpa", "unmanaged.home.arpa"] {
        let r = preview(&c, body(&edge, n)).await;
        assert!(!runtime.is_own_name(picket_wire::QName::from_text(n).unwrap().as_name()));
        assert_eq!(r["before"]["response"]["rcode"], "NXDOMAIN");
        assert!(!r["before"]["unknowns"].as_array().unwrap().is_empty());
    }
    let mut b = body(&edge, "clean.preview.demo");
    b["qtype"] = json!("ANY");
    for sample in [
        Value::Null,
        json!([{"name":"clean.preview.demo","type":"CNAME","data":"alias-target.preview.demo","ttl":60}]),
    ] {
        if sample.is_null() {
            b.as_object_mut().unwrap().remove("sample_answer");
        } else {
            b["sample_answer"] = sample;
        }
        let r = preview(&c, b.clone()).await;
        assert_eq!(r["before"]["response"]["source"], "minimal_any");
        assert!(r["before"]["winning_rule"].is_null());
        assert!(
            r["before"]["stages"]
                .as_array()
                .unwrap()
                .iter()
                .all(|s| s["stage"] == "query")
        );
        assert!(
            r["before"]["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| !v.as_str().unwrap().contains("Upstream answer"))
        );
    }
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn samples_use_each_edges_rrset_limit_and_rewrites_grant_only_served_types() {
    let (c, edge) = setup().await;
    enforce_lan(&c, &edge).await;
    let mut ed = serde_json::to_value(&c.state.config.model().await.unwrap().edges[&edge.id]).unwrap();
    ed["limits"] = json!({"max_rrset_records":1});
    put_entity(&c, "edges", &edge.id, ed.clone()).await;
    common::settled(&c).await;
    let mut b = body(&edge, "clean.preview.demo");
    b["sample_answer"] = json!([
        {"name":"clean.preview.demo","type":"A","data":"192.0.2.1","ttl":60},
        {"name":"clean.preview.demo","type":"A","data":"192.0.2.2","ttl":60}
    ]);
    let r = preview(&c, b.clone()).await;
    assert_eq!(r["before"]["outcome"], "servfail", "{r}");
    assert_eq!(r["before"]["sample_returned"], false);
    assert!(r["before"]["grants"].as_array().unwrap().is_empty());
    ed["limits"]["max_rrset_records"] = json!(2);
    put_entity(&c, "edges", &edge.id, ed).await;
    common::settled(&c).await;
    assert_eq!(preview(&c, b).await["before"]["outcome"], "answer");
    save(&c,"||rewrite.preview.demo^$dnsrewrite=192.0.2.70\n||rewrite.preview.demo^$dnsrewrite=2001:db8::70\n||v6.preview.demo^$dnsrewrite=2001:db8::70\n||refused.preview.demo^$dnsrewrite=REFUSED\n").await;
    for (qt, expected) in [
        ("A", vec!["192.0.2.70"]),
        ("AAAA", vec!["2001:db8::70"]),
        ("TXT", vec![]),
        ("ANY", vec![]),
    ] {
        let mut b = body(&edge, "rewrite.preview.demo");
        b["qtype"] = json!(qt);
        let r = preview(&c, b).await;
        let actual: Vec<_> = r["before"]["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["address"].as_str().unwrap())
            .collect();
        assert_eq!(actual, expected, "{qt}: {r}");
    }
    let r = preview(&c, body(&edge, "v6.preview.demo")).await;
    assert!(r["before"]["grants"].as_array().unwrap().is_empty());
    assert_eq!(r["before"]["response"]["records"], json!([]));
    assert_eq!(
        preview(&c, body(&edge, "refused.preview.demo")).await["before"]["outcome"],
        "refused"
    );
    c.stop.cancel();
}

/// The preview places a source as the edge's UniFi assignment would, refuses as the edge does, and
/// says it can't tell where the controller's inventory doesn't place it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_is_placed_refused_or_unknown() {
    let time = ManualTime::new();
    let (c, edge) = setup_at(&time).await;
    let unknown = "02:00:00:00:00:99";
    let ask = async |device: &str, address: Option<&str>, profile: Option<&str>| {
        let mut b = body(&edge, "clean.preview.demo");
        b["device"] = json!(device);
        if let Some(a) = address {
            b["address"] = json!(a);
        }
        if let Some(p) = profile {
            b["profile"] = json!(p);
        }
        b["sample_answer"] = json!([{"name":"clean.preview.demo","type":"A","data":"192.0.2.1","ttl":60}]);
        preview(&c, b).await
    };
    for (device, address, profile, reason, outcome) in [
        (CLIENT, None, None, "network_profile", "answer"),
        (unknown, Some("192.0.2.99"), None, "network_profile", "answer"),
        ("203.0.113.9", None, None, "routed_network", "answer"),
        // Its group gives it a profile, but not over the VPN.
        (CHILD, Some("203.0.113.9"), None, "routed_network", "answer"),
        (CLIENT, None, Some("preview-profile"), "named_network", "answer"),
        (CHILD, None, Some("preview-profile"), "named_group", "answer"),
        (CLIENT, None, Some("default"), "named_not_permitted", "refused"),
        (unknown, Some("10.9.0.9"), None, "network_unassigned", "refused"),
        (unknown, None, None, "unknown_source", "unknown"),
        // No MAC is known for either address.
        ("192.0.2.99", None, None, "unknown_source", "unknown"),
        ("2001:db8::ab:cd:e", None, None, "unknown_source", "unknown"),
    ] {
        let r = ask(device, address, profile).await;
        let before = &r["before"];
        assert_eq!(before["selection"]["reason"], reason, "{device} {profile:?}: {r}");
        assert_eq!(before["outcome"], outcome, "{device} {profile:?}: {r}");
        assert_eq!(
            before["selection"]["profile"].is_null(),
            outcome != "answer",
            "{r}"
        );
        assert_eq!(before["sample_returned"].is_null(), outcome == "unknown", "{r}");
    }
    // A 17-character IPv6 device key with six colon-separated parts is an address, not a MAC.
    let r = ask("2001:db8::ab:cd:e", None, None).await;
    assert_eq!(
        r["source"],
        json!({"address":"2001:db8::ab:cd:e","address_from":"device_key","last_seen_at":null,"mac":null,"mac_from":"unknown"})
    );
    // The controller was last read longer ago than its reads count for.
    let settings = json!({"url": "https://192.0.2.1", "api_key_secret": "unifi_test_key", "refresh_s": 60, "max_age_s": 900});
    let path = format!("/unifi/controllers/{}", edge.id);
    let (st, v) = common::unifi::send_ui(&c, Method::PUT, &path, Some(settings)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    common::settled(&c).await;
    time.advance(std::time::Duration::from_secs(1000));
    let r = ask(CLIENT, None, None).await;
    assert_eq!(
        r["before"]["selection"],
        json!({"profile":null,"reason":"assignment_expired"}),
        "{r}"
    );
    c.stop.cancel();
}

/// An edge whose controller isn't connected refuses DNS, and the preview says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edge_without_a_controller_refuses() {
    let c = common::views::core().await;
    let edge = FakeEdge::registered(&c, "e").await;
    common::settled(&c).await;
    let r = preview(&c, body(&edge, "example.com")).await;
    assert_eq!(
        r["before"]["selection"],
        json!({"profile":null,"reason":"assignment_missing"})
    );
    assert_eq!(r["before"]["outcome"], "refused", "{r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposed_labels_scope_heads() {
    let (c, edge) = setup().await;
    let mut b = body(&edge, "clean.preview.demo");
    b["profile"] = json!("preview-profile");
    b["after"] = json!("proposed");
    b["proposed_change"] = json!({"kind":"profile","id":"preview-profile","op":"put","body":profile()});
    let r = preview(&c, b.clone()).await;
    assert_eq!(r["before"]["selection"]["profile"], "preview-profile", "{r}");
    assert_eq!(r["after"]["selection"]["profile"], "preview-profile", "{r}");
    let mut p = profile();
    p["block"] = json!([]);
    b["proposed_change"]["body"] = p;
    let r = preview(&c, b).await;
    assert!(
        r["before"]["policy"]["evaluated_heads"]
            .get("preview-block")
            .is_some()
    );
    assert!(
        r["after"]["policy"]["evaluated_heads"]
            .get("preview-block")
            .is_none()
    );
    let m = c.state.config.model().await.unwrap();
    let desired: std::collections::BTreeSet<_> = picket_core::edges::render::edge_bundles(&m)
        .into_iter()
        .filter(|id| id != "preview-block")
        .collect();
    assert!(
        r["after"]["policy"]["evaluated_heads"]
            .as_object()
            .unwrap()
            .keys()
            .all(|id| desired.contains(id))
    );
    c.stop.cancel();
}

/// `each` rules for `name` and for each of the names above it, `names` in all: a feed may have 1,000 at
/// one name.
fn rules_down_to(name: &str, names: usize, each: usize) -> String {
    let above = std::iter::successors(Some(name), |n| n.split_once('.').map(|(_, up)| up));
    above
        .take(names)
        .flat_map(|name| (0..each).map(move |i| format!("||{name}^$ctag=absent{i}\n")))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explanation_caps_preserve_decisions_and_proposed_reads_stop_at_the_work_budget() {
    use picket_core::compiler::{
        source::View,
        spec::{self, Spec},
    };
    let (c, edge) = setup().await;
    let child = |name: &str| {
        let mut b = body(&edge, name);
        b["device"] = json!(CHILD);
        b
    };
    let rules = (0..140)
        .map(|i| format!("||cap.preview.demo^$ctag=picket_preview_profile|tag{i}\n"))
        .collect::<String>();
    save(&c, &rules).await;
    let r = preview(&c, child("cap.preview.demo")).await;
    assert_eq!(r["before"]["outcome"], "block_response", "{r}");
    assert_eq!(
        r["before"]["winning_rule"]["matches"].as_array().unwrap().len(),
        128
    );
    assert!(!r["before"]["notes"].as_array().unwrap().is_empty());
    // Both bundles except the query. The edge attributes the pass to the first one.
    let exceptions = "||pass.preview.demo^\n@@||pass.preview.demo^\n";
    save(&c, &format!("{rules}{exceptions}")).await;
    put_entity(&c, "bundles", "second-exception", json!({"id":"second-exception","name":"Second exception","purpose":"block","feeds":[{"feed":"preview-feed"}]})).await;
    common::bundles::build(&c, "second-exception").await.unwrap();
    let mut p = profile();
    p["block"] = json!(["preview-block", "second-exception"]);
    p["response_checks"] = json!("all");
    put_entity(&c, "profiles", "preview-profile", p).await;
    common::settled(&c).await;
    let mut b = child("pass.preview.demo");
    let r = preview(&c, b.clone()).await;
    assert_eq!(r["before"]["winning_rule"]["bundle"], "preview-block");
    b["sample_answer"] =
        json!([{"name":"pass.preview.demo","type":"CNAME","data":"cap.preview.demo","ttl":60}]);
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["winning_rule"]["stage"], "cname");
    assert_eq!(r["before"]["notes"].as_array().unwrap().len(), 1);
    let model = c.state.config.model().await.unwrap();
    let entries = c.state.entries.clone();
    c.state
        .db
        .read(move |db| {
            let spec = Spec::of(&model.bundles["preview-block"], &model);
            let snapshot = spec::snapshot(&entries, &spec);
            let view = View::new(&entries, &spec, &snapshot.runs)?;
            let mut work = 3;
            let mut bad = 0;
            assert!(
                view.preview_rules(
                    db,
                    &["demo.preview.cap".into()],
                    false,
                    &mut Default::default(),
                    &mut work,
                    &mut bad
                )?
                .is_none()
            );
            assert_eq!(work, 0, "visits stop before accumulating the whole matching key");
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // The work bound is shared across the values of a proposed result, and is distinct from
    // the display-only match bound above.
    manual_feed(&c, "preview-budget-feed", json!({})).await;
    let rules = rules_down_to("a.b.c.d.budget.preview.demo", 5, 840);
    save_feed(&c, "preview-budget-feed", &rules).await;
    let mut b = body(&edge, "a.b.c.d.budget.preview.demo");
    b["policy"] = json!("proposed");
    b["proposed_change"] = json!({"kind":"bundle","id":"preview-block","op":"put","body":{"id":"preview-block","name":"Bounded proposal","purpose":"block","feeds":[{"feed":"preview-budget-feed"}]}});
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["outcome"], "unknown");
    assert!(
        r["before"]["unknowns"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap().contains("4096-entry work bound"))
    );
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rewrite_hints_grant_only_records_of_the_query_type() {
    let (c, edge) = setup().await;
    enforce_lan(&c, &edge).await;
    save(&c, "||hints.preview.demo^$dnsrewrite=NOERROR;HTTPS;1 . alpn=h2 ipv4hint=192.0.2.71 ipv6hint=2001:db8::71\n||hints.preview.demo^$dnsrewrite=NOERROR;SVCB;1 . ipv4hint=192.0.2.73\n||alias-hints.preview.demo^$dnsrewrite=NOERROR;HTTPS;0 alias.example ipv4hint=192.0.2.75\n").await;
    for (name, qt, expected, records) in [
        (
            "hints.preview.demo",
            "HTTPS",
            vec!["192.0.2.71", "2001:db8::71"],
            1,
        ),
        ("hints.preview.demo", "SVCB", vec!["192.0.2.73"], 1),
        ("hints.preview.demo", "A", vec![], 0),
        ("hints.preview.demo", "AAAA", vec![], 0),
        ("hints.preview.demo", "TXT", vec![], 0),
        ("alias-hints.preview.demo", "HTTPS", vec![], 1),
    ] {
        let mut b = body(&edge, name);
        b["qtype"] = json!(qt);
        let r = preview(&c, b).await;
        let actual: Vec<_> = r["before"]["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["address"].as_str().unwrap())
            .collect();
        assert_eq!(actual, expected, "{name} {qt}: {r}");
        assert_eq!(
            r["before"]["response"]["records"].as_array().unwrap().len(),
            records,
            "{name} {qt}: {r}"
        );
    }
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_test_zone_and_rewrite_targets_use_the_same_preview_route() {
    let (c, edge) = setup().await;
    let group = c
        .state
        .config
        .model()
        .await
        .unwrap()
        .upstream_groups
        .keys()
        .next()
        .unwrap()
        .clone();
    put_entity(
        &c,
        "forward-zones",
        "lab",
        json!({
            "id":"lab", "zone":"lab.test", "group":group, "fallback":"default"
        }),
    )
    .await;
    let mut p = profile();
    p["forward_zones"] = json!(["lab"]);
    put_entity(&c, "profiles", "preview-profile", p.clone()).await;
    save(&c, "||alias.example.com^$dnsrewrite=NOERROR;CNAME;app.lab.test\n").await;
    let zone = json!({"source":"forward_zone","zone":"lab","group":group,"fallback":"none"});
    let direct = preview(&c, body(&edge, "app.lab.test")).await;
    assert_eq!(direct["before"]["response"], zone);
    let mut alias = body(&edge, "alias.example.com");
    let answer = preview(&c, alias.clone()).await;
    assert_eq!(answer["before"]["response"]["target"], zone);
    for qtype in ["CNAME", "ANY"] {
        alias["qtype"] = json!(qtype);
        let answer = preview(&c, alias.clone()).await;
        assert_eq!(answer["before"]["outcome"], "answer", "{qtype}: {answer}");
        assert_eq!(answer["before"]["response"]["source"], "rewrite", "{qtype}");
        assert!(answer["before"]["response"].get("target").is_none(), "{qtype}");
    }

    // A root forward in an already stored configuration cannot capture private names.
    p["forward_zones"] = json!(["root", "lab"]);
    let profile = serde_json::from_value(p).unwrap();
    store_around_validation(&c, move |tx| {
        picket_core::config::store::write_zone(
            tx,
            &picket_core::config::model::ForwardZoneDef {
                id: "root".into(),
                zone: ".".into(),
                group,
                ..Default::default()
            },
        )?;
        picket_core::config::store::write_profile(tx, &profile)?;
        Ok(())
    })
    .await;
    let other = preview(&c, body(&edge, "outside.test")).await;
    assert_eq!(
        other["before"]["response"],
        json!({"source":"local","rcode":"NXDOMAIN","addresses":[]})
    );
    let public = preview(&c, body(&edge, "ordinary.example.com")).await;
    assert_eq!(public["before"]["response"]["zone"], "root");
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn meta_queries_are_rejected_before_policy_evaluation() {
    let (c, edge) = setup().await;
    let mut b = body(&edge, "exact.preview.demo");
    for qt in ["OPT", "AXFR", "IXFR", "TSIG", "TKEY", "NXNAME", "MAILA", "MAILB"] {
        b["qtype"] = json!(qt);
        let (status, r) = request(&c, &b).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{qt}: {r}");
        assert!(
            r["error"]["message"].as_str().unwrap().contains("NOTIMP"),
            "{qt}: {r}"
        );
    }
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sample_grants_use_the_first_scrubbed_duplicate_ttl() {
    let (c, edge) = setup().await;
    let mut p = profile();
    p["ttl"] = json!({"min":0,"max":3600});
    put_entity(&c, "profiles", "preview-profile", p.clone()).await;
    let (st, v) = send_ui(
        &c,
        Method::PUT,
        "/settings",
        Some(json!({"firewall": {"grace_s": 7}})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    enforce_lan(&c, &edge).await;
    for (qt, ip) in [("A", "192.0.2.90"), ("AAAA", "2001:db8::90")] {
        for (first, duplicate) in [(60, 600), (600, 60)] {
            let mut b = body(&edge, "clean.preview.demo");
            b["qtype"] = json!(qt);
            b["sample_answer"] = json!([
                {"name":"clean.preview.demo","type":qt,"data":ip,"ttl":first},
                {"name":"clean.preview.demo","type":qt,"data":ip,"ttl":duplicate}
            ]);
            b["after"] = json!("proposed");
            b["proposed_change"] = json!({"kind":"profile","id":"preview-profile","op":"put","body":p});
            let r = preview(&c, b).await;
            assert_eq!(r["before"]["outcome"], "answer", "{r}");
            assert_eq!(r["after"]["grants"], r["before"]["grants"], "{r}");
            let grants = r["before"]["grants"].as_array().unwrap();
            assert_eq!(grants.len(), 1, "{r}");
            assert_eq!(grants[0]["client_ttl"], first, "{r}");
            assert_eq!(grants[0]["timeout_s"], first + 7, "{r}");
        }
    }
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inferred_source_belongs_to_the_newest_observed_event() {
    let (c, edge) = setup().await;
    let now = c.state.clock.now();
    let key = "02:00:00:00:00:9a";
    let lines: Vec<_> = [(1, "10.9.0.200", 2), (2, "192.0.2.10", 1)].into_iter().map(|(seq, ip, age)| {
        json!({"t":"q","ts":picket_core::util::ts(&(now - jiff::SignedDuration::from_secs(age))),"boot":"preview-ip","seq":seq,"listener":"lan-dns","proto":"udp","source_addr":ip,"device":key,"profile":"preview-profile","qname":"clean.preview.demo","qtype":"A","do":false,"rcode":"NOERROR","decision":"allow","reason":null,"answers":[],"targets":[],"truncated":false,"cname":[],"lookups":[],"upstream":null,"fw":null,"us":{"total":1,"filter":1}})
    }).collect();
    let response = edge.post_logs(&lines).await;
    assert!(
        response.status().is_success(),
        "{}",
        response.text().await.unwrap()
    );
    let mut b = body(&edge, "clean.preview.demo");
    b["device"] = json!(key);
    b["qtype"] = json!("ANY");
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["selection"]["profile"], "preview-profile", "{r}");
    assert_eq!(r["before"]["response"]["source"], "minimal_any", "{r}");
    assert_eq!(
        r["source"],
        json!({"address":"192.0.2.10","address_from":"last_seen","last_seen_at":lines[1]["ts"],"mac":key,"mac_from":"device_key"})
    );
    // Equal timestamps use boot and sequence, including across different listener groups.
    for (boot, seq, listener, ip, expected) in [
        ("preview-ip", 3, "lan-dns", "10.9.0.200", "refused"),
        ("preview-ip", 4, "lan-dns", "192.0.2.10", "minimal_any"),
        ("preview-ip", 5, "other-lan", "10.9.0.200", "refused"),
        ("zzz-preview", 1, "lan-dns", "192.0.2.10", "minimal_any"),
    ] {
        let mut event = lines[1].clone();
        event["boot"] = json!(boot);
        event["seq"] = json!(seq);
        event["listener"] = json!(listener);
        event["source_addr"] = json!(ip);
        let response = edge.post_logs(&[event]).await;
        assert!(
            response.status().is_success(),
            "{}",
            response.text().await.unwrap()
        );
        let mut b = body(&edge, "clean.preview.demo");
        b["device"] = json!(key);
        b["qtype"] = json!("ANY");
        let r = preview(&c, b).await;
        assert_eq!(r["source"]["address"], ip);
        if expected == "refused" {
            assert_eq!(r["before"]["outcome"], expected, "{boot} {seq}: {r}");
        } else {
            assert_eq!(r["before"]["response"]["source"], expected, "{boot} {seq}: {r}");
        }
    }
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_address_leaves_client_range_rules_undecided() {
    let (c, edge) = setup().await;
    let client_rules =
        "||client.preview.demo^$client=192.0.2.0/24\n||notclient.preview.demo^$client=~192.0.2.0/24\n";
    save(&c, &format!("{RULES}{client_rules}")).await;
    common::settled(&c).await;
    // A changed definition (dns rules only) takes the proposed matcher path over the same feed.
    let proposed = json!({"kind":"bundle","id":"preview-block","op":"put","body":{"id":"preview-block","name":"Preview block","purpose":"block","feeds":[{"feed":"preview-feed","rule_types":["dns"]}]}});
    for (name, rule, inside, outside) in [
        (
            "client.preview.demo",
            "||client.preview.demo^$client=192.0.2.0/24",
            "block_response",
            "answer",
        ),
        (
            "notclient.preview.demo",
            "||notclient.preview.demo^$client=~192.0.2.0/24",
            "answer",
            "block_response",
        ),
    ] {
        let mut b = body(&edge, name);
        b["device"] = json!(CLIENT);
        b["sample_answer"] = json!([{"name":name,"type":"A","data":"198.51.100.1","ttl":60}]);
        b["after"] = json!("proposed");
        b["proposed_change"] = proposed.clone();
        let r = preview(&c, b.clone()).await;
        assert_eq!(r["source"]["address_from"], "unknown", "{r}");
        for side in ["before", "after"] {
            let result = &r[side];
            assert_eq!(result["selection"]["profile"], "preview-profile", "{side}: {r}");
            assert_eq!(result["outcome"], "unknown", "{side}: {r}");
            assert!(result["sample_returned"].is_null(), "{side}: {r}");
            assert!(
                result["unknowns"].as_array().unwrap().iter().any(|u| {
                    let u = u.as_str().unwrap();
                    u.contains(rule) && u.contains("$client address condition")
                }),
                "{side}: {r}"
            );
        }
        // With an address the result is definite, as the edge decides it there.
        for (address, expected) in [("192.0.2.10", inside), ("198.51.100.20", outside)] {
            b["address"] = json!(address);
            let r = preview(&c, b.clone()).await;
            for side in ["before", "after"] {
                assert_eq!(r[side]["outcome"], expected, "{side} at {address}: {r}");
                assert_eq!(r[side]["sample_returned"], expected == "answer", "{side}: {r}");
            }
        }
    }
    // A name no address-conditioned rule covers stays definite without an address.
    let mut b = body(&edge, "exact.preview.demo");
    b["device"] = json!(CLIENT);
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["outcome"], "block_response", "{r}");
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_scopes_short_circuit_and_provider_verdicts_precede_sample_failure() {
    let (c, edge) = setup().await;
    put_entity(
        &c,
        "bundles",
        "unbuilt-preview-scope",
        json!({"id":"unbuilt-preview-scope","name":"Unbuilt scope","purpose":"lookup_scope","feeds":[]}),
    )
    .await;
    put_entity(&c,"lookup-providers","preview-scope-provider",json!({"id":"preview-scope-provider","name":"Scope provider","module":"http_json","config":{"url":"https://lookup.example/{domain}","verdict":{"path":"$.risk","block_if":">= 7"}},"scope":{"include_bundles":["unbuilt-preview-scope"]},"recheck":{"enabled":false}})).await;
    let mut p = profile();
    p["lookup_providers"] = json!([{"provider":"preview-scope-provider","timing":"before_answer"}]);
    put_entity(&c, "profiles", "preview-profile", p.clone()).await;
    common::settled(&c).await;
    let mut b = body(&edge, "allowed.preview.demo");
    b["sample_answer"] = json!([{"name":"allowed.preview.demo","type":"A","data":"192.0.2.70","ttl":60}]);
    let r = preview(&c, b.clone()).await;
    assert_eq!(r["before"]["outcome"], "answer", "{r}");
    assert_eq!(r["before"]["sample_returned"], true);
    assert!(
        !r["before"]["stages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["stage"] == "provider_scope")
    );
    // A matching exclusion makes the provider's unavailable include inputs irrelevant.
    let mut lp = serde_json::to_value(
        &c.state.config.model().await.unwrap().lookup_providers["preview-scope-provider"],
    )
    .unwrap();
    lp["scope"]["exclude_bundles"] = json!(["preview-block"]);
    put_entity(&c, "lookup-providers", "preview-scope-provider", lp.clone()).await;
    let mut exclusion = profile();
    exclusion["block"] = json!([]);
    exclusion["lookup_providers"] = p["lookup_providers"].clone();
    put_entity(&c, "profiles", "preview-profile", exclusion.clone()).await;
    common::settled(&c).await;
    b["name"] = json!("exact.preview.demo");
    b["sample_answer"] = json!([{"name":"exact.preview.demo","type":"A","data":"192.0.2.70","ttl":60}]);
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["outcome"], "answer", "{r}");
    assert!(
        !r["before"]["stages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["bundle"] == "unbuilt-preview-scope")
    );
    // The profile's own scope for the provider counts as well: a name outside it isn't looked up.
    lp["scope"] = json!({});
    put_entity(&c, "lookup-providers", "preview-scope-provider", lp).await;
    let mut limited = exclusion.clone();
    limited["lookup_providers"][0]["include_bundles"] = json!(["preview-block"]);
    put_entity(&c, "profiles", "preview-profile", limited).await;
    common::settled(&c).await;
    for (name, outcome) in [
        ("clean.preview.demo", "answer"),
        ("exact.preview.demo", "unknown"),
    ] {
        let mut b = body(&edge, name);
        b["sample_answer"] = json!([{"name":name,"type":"A","data":"192.0.2.70","ttl":60}]);
        let r = preview(&c, b).await;
        assert_eq!(r["before"]["outcome"], outcome, "{name}: {r}");
    }
    // With no scope exclusions/includes, a sync provider can block before a bad sample.
    put_entity(&c, "profiles", "preview-profile", exclusion).await;
    common::settled(&c).await;
    let mut cyclic = body(&edge, "clean.preview.demo");
    cyclic["sample_answer"] = json!([
        {"name":"clean.preview.demo","type":"CNAME","data":"cycle.preview.demo","ttl":60},
        {"name":"cycle.preview.demo","type":"CNAME","data":"clean.preview.demo","ttl":60}
    ]);
    let r = preview(&c, cyclic).await;
    assert_eq!(r["before"]["outcome"], "unknown", "{r}");
    assert!(r["before"]["sample_returned"].is_null());
    assert!(r["before"]["response"].get("invalid_sample").is_some());
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposed_work_budget_is_cumulative_across_query_and_cname_calls() {
    let (c, edge) = setup().await;
    manual_feed(&c, "preview-cumulative-feed", json!({})).await;
    let (first_name, second_name) = ("a.b.first.budget.demo", "a.b.second.budget.demo");
    let rules = [first_name, second_name]
        .map(|name| rules_down_to(name, 3, 840))
        .concat();
    save_feed(&c, "preview-cumulative-feed", &rules).await;
    let mut b = body(&edge, first_name);
    b["policy"] = json!("proposed");
    b["proposed_change"] = json!({"kind":"bundle","id":"preview-block","op":"put","body":{"id":"preview-block","name":"Cumulative proposal","purpose":"block","feeds":[{"feed":"preview-cumulative-feed"}]}});
    let first = preview(&c, b.clone()).await;
    assert_eq!(first["before"]["outcome"], "answer", "{first}");
    b["sample_answer"] = json!([
        {"name":first_name,"type":"CNAME","data":second_name,"ttl":60},
        {"name":second_name,"type":"A","data":"192.0.2.80","ttl":60}
    ]);
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["outcome"], "unknown", "{r}");
    assert!(
        r["before"]["unknowns"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap().contains("4096-entry work bound")),
        "{r}"
    );
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposed_bundle_reuses_pattern_rows_for_sample_addresses() {
    let (c, edge) = setup().await;
    manual_feed(&c, "patterns", json!({})).await;
    let rules = (0..1500)
        .map(|i| format!("||p{i}x*.pattern.demo^\n"))
        .collect::<String>();
    save_feed(&c, "patterns", &rules).await;
    let mut b = body(&edge, "clean.preview.demo");
    b["policy"] = json!("proposed");
    b["proposed_change"] = json!({"kind":"bundle","id":"preview-block","op":"put","body":{"id":"preview-block","name":"Patterns","purpose":"block","feeds":[{"feed":"patterns"}]}});
    b["sample_answer"] = json!([
        {"name":"clean.preview.demo","type":"A","data":"192.0.2.1","ttl":60},
        {"name":"clean.preview.demo","type":"A","data":"192.0.2.2","ttl":60}
    ]);
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["outcome"], "answer", "{r}");
    assert_eq!(r["before"]["sample_returned"], true);
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_sample_is_decided_even_after_the_displayed_trace_ends() {
    let (c, edge) = setup().await;
    for id in ["extra-one", "extra-two"] {
        put_entity(
            &c,
            "bundles",
            id,
            json!({"id":id,"name":id,"purpose":"block","feeds":[{"feed":"preview-allow-feed"}]}),
        )
        .await;
        common::bundles::build(&c, id).await.unwrap();
    }
    let mut p = profile();
    p["block"] = json!(["extra-one", "extra-two", "preview-block"]);
    put_entity(&c, "profiles", "preview-profile", p).await;
    let mut ed = serde_json::to_value(&c.state.config.model().await.unwrap().edges[&edge.id]).unwrap();
    ed["limits"] = json!({"max_rrset_records":64});
    put_entity(&c, "edges", &edge.id, ed).await;
    common::settled(&c).await;
    let mut b = body(&edge, "clean.preview.demo");
    b["sample_answer"] = (1..=64)
        .map(|i| json!({"name":"clean.preview.demo","type":"A","data":format!("192.0.2.{i}"),"ttl":60}))
        .collect();
    let first = preview(&c, b.clone()).await;
    assert_eq!(first["before"]["outcome"], "answer", "{first}");
    assert_eq!(first["before"]["sample_returned"], true);
    assert_eq!(first["before"]["stages"].as_array().unwrap().len(), 256);
    save(&c, "||192.0.2.64^\n").await;
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["outcome"], "block_response", "{r}");
    assert_eq!(r["before"]["winning_rule"]["value"], "192.0.2.64");
    assert_eq!(r["before"]["winning_rule"]["bundle"], "preview-block");
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_zone_limits_match_the_serving_edge() {
    let (c, edge) = setup().await;
    let limit = picket_edge::dns::runtime::bounds::MAX_ZONES_PER_PROFILE;
    let group = c
        .state
        .config
        .model()
        .await
        .unwrap()
        .upstream_groups
        .keys()
        .next()
        .unwrap()
        .clone();
    // Seed the definitions in one fixture transaction, then attach the zones around validation too:
    // a save refuses more than an edge runs.
    let ids = c
        .state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            let mut ids = Vec::new();
            for i in 0..=limit {
                let id = format!("preview-zone-{i}");
                picket_core::config::store::write_zone(
                    &tx,
                    &picket_core::config::model::ForwardZoneDef {
                        id: id.clone(),
                        zone: if i == limit {
                            "exact.preview.demo".into()
                        } else {
                            format!("z{i}.forward.preview.demo")
                        },
                        group: group.clone(),
                        ..Default::default()
                    },
                )?;
                ids.push(id);
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(ids)
        })
        .await
        .unwrap();
    let mut p = profile();
    p["forward_zones"] = json!(ids);
    let def: picket_core::config::model::ProfileDef = serde_json::from_value(p).unwrap();
    store_around_validation(&c, move |tx| picket_core::config::store::write_profile(tx, &def)).await;
    let serving = c.state.edges.publisher.current(&edge.id).unwrap();
    assert_eq!(
        serving.config.profiles["preview-profile"].forward_zones.len(),
        limit + 1
    );
    let runtime = picket_edge::dns::runtime::DnsRuntime::build(serving.config.clone()).unwrap();
    let actual = runtime.profile("preview-profile").unwrap();
    for n in [
        "child.z0.forward.preview.demo".to_owned(),
        format!("child.z{}.forward.preview.demo", limit - 1),
    ] {
        let qn = picket_wire::QName::from_text(&n).unwrap();
        let zone = actual.zones.longest_match(qn.as_name()).unwrap();
        let r = preview(&c, body(&edge, &n)).await;
        assert_eq!(r["before"]["response"]["source"], "forward_zone", "{r}");
        assert_eq!(r["before"]["response"]["zone"], zone.id.as_ref(), "{r}");
    }
    let qn = picket_wire::QName::from_text("exact.preview.demo").unwrap();
    assert!(actual.zones.longest_match(qn.as_name()).is_none());
    let r = preview(&c, body(&edge, "exact.preview.demo")).await;
    assert_eq!(r["before"]["outcome"], "block_response", "{r}");
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposed_previews_honor_key_bound_edge_lookup_capabilities() {
    let (c, edge) = setup().await;
    put_entity(&c,"lookup-providers","preview-provider",json!({"id":"preview-provider","name":"Preview provider","module":"http_json","config":{"url":"https://lookup.example/{domain}","verdict":{"path":"$.risk","block_if":">= 7"}},"recheck":{"enabled":false}})).await;
    common::settled(&c).await;
    let mut p = profile();
    p["lookup_providers"] = json!([{"provider":"preview-provider","timing":"before_answer"}]);
    let mut b = body(&edge, "clean.preview.demo");
    b["after"] = json!("proposed");
    b["proposed_change"] = json!({"kind":"profile","id":"preview-profile","op":"put","body":p});
    let key = c.state.config.model().await.unwrap().edges[&edge.id].key.clone();
    // Only the current key's report authorizes a module: a superseded key's report counts as no
    // report, which authorizes none.
    for (reported, current_key, accepted) in [
        (vec![], true, false),
        (vec!["http_json".to_owned()], true, true),
        (vec!["http_json".to_owned()], false, false),
        (vec![], false, false),
    ] {
        c.state.edges.hub.update_live(&edge.id, |live| {
            live.hello = Some(picket_core::edges::hub::HelloInfo {
                edge_version: picket_api::VERSION.into(),
                lookup_modules: reported,
                ..Default::default()
            });
            live.hello_key = Some(if current_key {
                key.clone()
            } else {
                "superseded-key".into()
            });
        });
        let (status, r) = request(&c, &b).await;
        assert_eq!(status.is_success(), accepted, "{status}: {r}");
        if !accepted {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{r}");
        }
    }
    c.stop.cancel();
}

/// #238: query preview evaluates the query name (`1.2.3.4`) and then the sample answer address
/// (`1.2.3.4`) against the same served bundle and shared `ReplayCaches`; the address stage must
/// still hit an IP range rule covering `1.2.3.4` rather than reusing the query name's candidates.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preview_separates_same_text_query_name_and_answer_address() {
    let (c, edge) = setup().await;
    manual_feed(&c, "preview-cidr-feed", json!({"format": "plain"})).await;
    save_feed(&c, "preview-cidr-feed", "1.2.3.0/24\n").await;
    put_entity(
        &c,
        "bundles",
        "preview-block",
        json!({"id":"preview-block","name":"Preview block","purpose":"block","feeds":[{"feed":"preview-feed"},{"feed":"preview-cidr-feed"}]}),
    )
    .await;
    common::settled(&c).await;

    let mut b = body(&edge, "1.2.3.4");
    b["sample_answer"] = json!([
        {"name": "1.2.3.4", "type": "A", "ttl": 60, "data": "1.2.3.4"}
    ]);
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["outcome"], "block_response", "{r}");
    assert_eq!(r["before"]["winning_rule"]["stage"], "answer_ip", "{r}");
    assert_eq!(r["before"]["winning_rule"]["bundle"], "preview-block", "{r}");
    assert_eq!(
        r["before"]["winning_rule"]["matches"][0]["rule"], "1.2.3.0/24",
        "{r}"
    );
    c.stop.cancel();
}

/// A feed's exception for an address of its range lets an answer with that address through, in the
/// served bundle and in a proposed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preview_applies_an_address_exception_beside_a_range() {
    let (c, edge) = setup().await;
    save(&c, &format!("{RULES}198.51.100.0/24\n@@||198.51.100.7^|\n")).await;
    for (address, want) in [("198.51.100.7", "answer"), ("198.51.100.8", "block_response")] {
        let mut b = body(&edge, "clean.preview.demo");
        b["sample_answer"] = json!([{"name": "clean.preview.demo", "type": "A", "ttl": 60, "data": address}]);
        b["after"] = json!("proposed");
        b["proposed_change"] = json!({"kind":"bundle","id":"preview-block","op":"put","body":
            {"id":"preview-block","name":"Renamed","purpose":"block","feeds":[{"feed":"preview-feed"}]}});
        let r = preview(&c, b).await;
        assert_eq!(r["before"]["outcome"], want, "{address}: {r}");
        assert_eq!(r["after"]["outcome"], want, "{address}: {r}");
    }
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preview_resolves_named_profile_by_dns_name_across_proposed_rename() {
    let (c, edge) = setup().await;
    let mut renamed = profile();
    renamed["dns_name"] = json!("renamed-preview");
    let proposed = json!({
        "kind": "profile",
        "id": "preview-profile",
        "op": "put",
        "body": renamed,
    });

    // Old DNS name works under serving and is refused once the proposed rename takes effect.
    let mut b = body(&edge, "exact.preview.demo");
    b["profile"] = json!("preview-profile");
    b["after"] = json!("proposed");
    b["proposed_change"] = proposed.clone();
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["selection"]["profile"], "preview-profile", "{r}");
    assert_eq!(r["before"]["outcome"], "block_response", "{r}");
    assert_eq!(r["after"]["selection"]["profile"], Value::Null, "{r}");
    assert_eq!(r["after"]["selection"]["reason"], "named_not_permitted", "{r}");
    assert_eq!(r["after"]["outcome"], "refused", "{r}");

    // New DNS name is refused under serving and selects the profile under the proposed rename.
    let mut b = body(&edge, "exact.preview.demo");
    b["profile"] = json!("renamed-preview");
    b["after"] = json!("proposed");
    b["proposed_change"] = proposed;
    let r = preview(&c, b).await;
    assert_eq!(r["before"]["selection"]["profile"], Value::Null, "{r}");
    assert_eq!(r["before"]["selection"]["reason"], "named_not_permitted", "{r}");
    assert_eq!(r["before"]["outcome"], "refused", "{r}");
    assert_eq!(r["after"]["selection"]["profile"], "preview-profile", "{r}");
    assert_eq!(r["after"]["outcome"], "block_response", "{r}");
    c.stop.cancel();
}

/// #809 Query preview:
/// - Overlapping routed networks match the edge's `unknown_network` refusal instead of falling back
///   to the client's LAN network.
/// - Routed sources explain that only the VPN's own interface proves them.
/// - Routed selection drops the LAN client's MAC (`$client`) and receives only the routed
///   network's selected profile `$ctag`.
/// - When the newest inventory places the client differently from the assignment being served, the
///   difference is exposed in `unknowns`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routed_preview_matches_edge_ambiguity_drops_mac_explains_proof_and_exposes_inventory_drift() {
    let time = ManualTime::new();
    let (c, edge) = setup_at(&time).await;

    // Create a distinct `vpn-profile` with rules matching:
    // - `$client=<CHILD MAC>` (must NOT match on routed source!)
    // - `$ctag=picket_preview_profile` (must NOT match on routed source!)
    // - `$ctag=picket_vpn_profile` (MUST match on routed source!)
    // - `$client=203.0.113.9` (MUST match on routed source!)
    manual_feed(&c, "vpn-feed", json!({})).await;
    save_feed(
        &c,
        "vpn-feed",
        &format!(
            "||mac-only.preview.demo^$client={CHILD}\n\
             ||lan-tag.preview.demo^$ctag=picket_preview_profile\n\
             ||vpn-tag.preview.demo^$ctag=picket_vpn_profile\n\
             ||vpn-ip.preview.demo^$client=203.0.113.9\n"
        ),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "vpn-block",
        json!({"id":"vpn-block","name":"VPN block","purpose":"block","feeds":[{"feed":"vpn-feed"}]}),
    )
    .await;
    put_entity(
        &c,
        "profiles",
        "vpn-profile",
        json!({"id":"vpn-profile","name":"VPN","block":["vpn-block"]}),
    )
    .await;

    // Post an inventory with two routed networks (advance clock so it is newer than setup's read):
    // - `vpn-a`: 203.0.113.0/24 (bound to vpn-profile)
    // - `vpn-b`: 203.0.113.128/25 (bound to vpn-profile -> overlaps 203.0.113.200!)
    time.advance(std::time::Duration::from_secs(10));
    let at = picket_api::time::format_micros(&c.state.clock.now());
    let net = |id: &str, purpose: &str, subnet: &str| json!({"id": id, "name": id, "purpose": purpose, "subnets": [subnet], "enabled": true});
    let read1 = json!({
        "read_id": "routed-r1", "started_at": at, "observed_at": at, "clock_synced": true, "complete": true,
        "capabilities": {"groups": true, "tags": true, "adoption": true},
        "site": {
            "id": "s1", "name": "default", "desc": "Home",
            "networks": [
                net("lan", "corporate", "192.0.2.1/24"),
                net("iot", "corporate", "198.51.100.1/24"),
                net("dup-a", "corporate", "198.51.100.129/25"),
                net("dup-b", "corporate", "198.51.100.130/25"),
                net("vpn-a", "remote-user-vpn", "203.0.113.1/24"),
                net("vpn-b", "site-vpn", "203.0.113.129/25")
            ],
            "clients": [
                {"mac": CLIENT, "network_id": "lan", "ips": ["192.0.2.20"], "active": true},
                {"mac": CHILD, "network_id": "lan", "ips": ["192.0.2.21"], "groups": ["g-child"], "active": true}
            ],
            "devices": [],
            "groups": [{"id": "g-child", "name": "Picket:Default:preview-profile", "members": [CHILD]}],
            "tags": []
        }
    });
    let (st, v) = common::unifi::post_read(&c, &edge, &read1).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    for (obj, prof) in [("vpn-a", "vpn-profile"), ("vpn-b", "vpn-profile")] {
        bind(
            &c,
            &edge,
            json!({"object": obj, "profile": prof, "additional": false}),
        )
        .await;
    }
    common::settled(&c).await;

    let ask = async |device: &str, address: Option<&str>, name: &str| {
        let mut b = body(&edge, name);
        b["device"] = json!(device);
        if let Some(a) = address {
            b["address"] = json!(a);
        }
        preview(&c, b).await
    };

    // 1. Overlapping routed networks (203.0.113.200 in both vpn-a and vpn-b): must refuse
    //    `unknown_network` even when the LAN client's MAC is provided, never falling back to LAN.
    let ambig = ask(CHILD, Some("203.0.113.200"), "vpn-tag.preview.demo").await;
    assert_eq!(ambig["before"]["outcome"], "refused", "{ambig}");
    assert_eq!(
        ambig["before"]["selection"]["reason"], "unknown_network",
        "{ambig}"
    );
    assert_eq!(ambig["before"]["selection"]["profile"], Value::Null, "{ambig}");

    // 1b. Equally specific overlapping local networks (198.51.100.200 in both dup-a and dup-b):
    //     must refuse `unknown_network` without falling back to the client's inventory LAN or
    //     emitting the routed source's warning.
    let local_ambig = ask(CHILD, Some("198.51.100.200"), "vpn-tag.preview.demo").await;
    assert_eq!(local_ambig["before"]["outcome"], "refused", "{local_ambig}");
    assert_eq!(
        local_ambig["before"]["selection"]["reason"], "unknown_network",
        "{local_ambig}"
    );
    assert!(
        !local_ambig["before"]["unknowns"]
            .to_string()
            .to_ascii_lowercase()
            .contains("own interface"),
        "local ambiguity must not emit routed proof warning: {local_ambig}"
    );

    // 2. Non-overlapping routed address (203.0.113.9 in vpn-a only) with CHILD's LAN MAC:
    //    - selects vpn-profile (`routed_network`)
    //    - says in `unknowns` that the VPN's own interface decides
    //    - drops CHILD's MAC (`$client=<MAC>` does NOT match)
    //    - gets ONLY vpn-profile's `$ctag` (`picket_vpn_profile`), not `picket_preview_profile`
    let routed_mac = ask(CHILD, Some("203.0.113.9"), "mac-only.preview.demo").await;
    assert_eq!(
        routed_mac["before"]["selection"]["profile"], "vpn-profile",
        "{routed_mac}"
    );
    assert_eq!(
        routed_mac["before"]["selection"]["reason"], "routed_network",
        "{routed_mac}"
    );
    assert_eq!(
        routed_mac["before"]["outcome"], "answer",
        "routed source must drop the LAN client's MAC ($client): {routed_mac}"
    );
    let unknowns_text = routed_mac["before"]["unknowns"].to_string().to_ascii_lowercase();
    assert!(
        unknowns_text.contains("own interface"),
        "routed preview must say what it can't tell: {routed_mac}"
    );

    let routed_lan_tag = ask(CHILD, Some("203.0.113.9"), "lan-tag.preview.demo").await;
    assert_eq!(
        routed_lan_tag["before"]["outcome"], "answer",
        "routed source must not receive LAN profile's $ctag: {routed_lan_tag}"
    );

    let routed_vpn_tag = ask(CHILD, Some("203.0.113.9"), "vpn-tag.preview.demo").await;
    assert_eq!(
        routed_vpn_tag["before"]["outcome"], "block_response",
        "routed source must receive selected routed profile's $ctag: {routed_vpn_tag}"
    );

    let routed_ip = ask(CHILD, Some("203.0.113.9"), "vpn-ip.preview.demo").await;
    assert_eq!(
        routed_ip["before"]["outcome"], "block_response",
        "routed source IP must still match $client=<ip>: {routed_ip}"
    );

    // 3. Newest inventory places client differently from served assignment:
    //    Hold the edge's config with an over-budget profile `late`, move CLIENT onto `iot` (bound
    //    to `late`) in a newer read while the served assignment remains `routed-r1` (`lan` ->
    //    `preview-profile`), and verify preview exposes the difference in `unknowns`.
    manual_feed(&c, "big-prev", json!({})).await;
    save_feed(&c, "big-prev", "||big-prev.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "big-prev",
        json!({"id":"big-prev","name":"Big","purpose":"block","feeds":[{"feed":"big-prev"}]}),
    )
    .await;
    let head = common::bundles::build(&c, "big-prev").await.unwrap();
    common::bundles::resize_bundle(&c, &head, 1 << 40).await;
    put_entity(
        &c,
        "profiles",
        "late-prev",
        json!({"id":"late-prev","name":"Late","block":["big-prev"]}),
    )
    .await;
    // Rebind iot to late-prev so the newer assignment waits while the config is held.
    let (_, existing_bindings) = get(&c, &format!("/unifi/bindings?edge={}", edge.id)).await;
    let iot_binding_id = existing_bindings
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["object"] == "iot")
        .unwrap()["id"]
        .clone();
    bind(
        &c,
        &edge,
        json!({"id": iot_binding_id, "object": "iot", "profile": "late-prev", "additional": false}),
    )
    .await;

    time.advance(std::time::Duration::from_secs(30));
    let at2 = picket_api::time::format_micros(&c.state.clock.now());
    let mut read2 = read1.clone();
    read2["read_id"] = json!("routed-r2");
    read2["started_at"] = json!(at2);
    read2["observed_at"] = json!(at2);
    // In newest inventory, CLIENT moved to `iot` with IP 198.51.100.20, while the query previews
    // CLIENT at its served LAN IP 192.0.2.20.
    read2["site"]["clients"][0] =
        json!({"mac": CLIENT, "network_id": "iot", "ips": ["198.51.100.20"], "active": true});
    let (st, v) = common::unifi::post_read(&c, &edge, &read2).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    c.state.edges.publisher.render(&c.state, None).await.unwrap();

    let drift = ask(CLIENT, Some("192.0.2.20"), "exact.preview.demo").await;
    let drift_unknowns = drift["before"]["unknowns"].to_string().to_ascii_lowercase();
    assert!(
        drift_unknowns.contains("newest controller inventory") && drift_unknowns.contains("iot"),
        "preview must expose when newest inventory places the client differently: {drift}"
    );

    c.stop.cancel();
}
