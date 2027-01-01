//! What uses a feed, by effect (`GET feeds/{id}/uses`).

use serde_json::{Value, json};

use crate::common::bundles::{get, manual_feed, put_entity};
use crate::common::start_core;

/// Only what takes effect counts: the rule types a bundle takes and the feed keeps, trials apart
/// from blocks, and lookup scopes where a profile attaches the provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feeds_uses_are_listed_by_effect() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "f", json!({"enabled": false})).await;
    manual_feed(&c, "idle", json!({})).await;
    let no_ip = json!({"format": "hosts"});
    manual_feed(&c, "names", no_ip).await;

    let bundle = |id: &str, purpose: &str, feeds: Value| json!({"id": id, "name": id, "purpose": purpose, "feeds": feeds});
    let f = || json!([{"feed": "f"}]);
    for b in [
        bundle(
            "blocks",
            "block",
            json!([{"feed": "f"}, {"feed": "names", "rule_types": ["ip"]}]),
        ),
        bundle("tried", "block", f()),
        // A trial counts queries, which no browser rule matches.
        bundle(
            "browsers",
            "block",
            json!([{"feed": "f", "rule_types": ["browser"]}]),
        ),
        bundle("passes", "allow", f()),
        bundle("scope", "lookup_scope", f()),
        bundle("skips", "lookup_scope", f()),
        // A lookup scope reads names only.
        bundle(
            "no-names",
            "lookup_scope",
            json!([{"feed": "f", "rule_types": ["browser"]}]),
        ),
        bundle("unused", "block", f()),
        // Its address rules are no names either: leaving it out keeps none from the provider.
        bundle("addresses", "block", json!([{"feed": "f", "rule_types": ["ip"]}])),
    ] {
        let id = b["id"].as_str().unwrap().to_string();
        put_entity(&c, "bundles", &id, b).await;
    }
    let lookup = |id: &str, scope: Value| {
        json!({"id": id, "name": id, "module": "http_json", "scope": scope,
            "config": {"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}}})
    };
    for p in [
        lookup("only", json!({"include_bundles": ["scope"]})),
        lookup("open", json!({})),
        lookup("never", json!({"include_bundles": ["no-names"]})),
        lookup("unattached", json!({"exclude_bundles": ["unused"]})),
    ] {
        let id = p["id"].as_str().unwrap().to_string();
        put_entity(&c, "lookup-providers", &id, p).await;
    }
    for p in [
        json!({"id": "adults", "name": "adults", "block": ["blocks"], "trial_bundles": ["tried", "browsers"],
            "lookup_providers": [{"provider": "only"}, {"provider": "never"}]}),
        json!({"id": "kids", "name": "kids", "block": ["blocks"], "allow": ["passes"],
            "lookup_providers": [
                {"provider": "only", "exclude_bundles": ["skips"]},
                {"provider": "open", "timing": "after_answer", "include_bundles": ["scope"], "exclude_bundles": ["addresses"]}]}),
    ] {
        let id = p["id"].as_str().unwrap().to_string();
        put_entity(&c, "profiles", &id, p).await;
    }

    let (st, uses) = get(&c, "/feeds/f/uses").await;
    assert!(st.is_success(), "{uses}");
    assert_eq!(
        uses,
        json!({
            "blocks": [{"profile": "adults", "bundles": ["blocks"]}, {"profile": "kids", "bundles": ["blocks"]}],
            "trials": [{"profile": "adults", "bundles": ["tried"]}],
            "allows": [{"profile": "kids", "bundles": ["passes"]}],
            "sent_to": [
                {"provider": "only", "profiles": ["adults", "kids"], "bundles": ["scope"]},
                {"provider": "open", "profiles": ["kids"], "bundles": ["scope"]}],
            "kept_from": [{"provider": "only", "profiles": ["kids"], "bundles": ["skips"]}],
            "ignored_in": [],
            "other_bundles": ["addresses", "browsers", "no-names", "unused"],
        })
    );

    let none = json!({"blocks": [], "trials": [], "allows": [], "sent_to": [], "kept_from": [], "ignored_in": [], "other_bundles": []});
    assert_eq!(get(&c, "/feeds/idle/uses").await.1, none);
    // A hosts list has no address rules, which is all this bundle takes of it.
    let mut held = none;
    held["other_bundles"] = json!(["blocks"]);
    assert_eq!(get(&c, "/feeds/names/uses").await.1, held);
    assert_eq!(get(&c, "/feeds/nope/uses").await.0.as_u16(), 404);
}
