//! The alerts of a feed, provider, bundle, proxy or edge end with it: nothing checks a deleted one
//! again, so an alert left open would stay so for good, and one created later with the id would take
//! it over. [`owned`] lists the keys, and [`every_kind_core_resolves_has_its_owner_deleted_here`]
//! fails for a kind that is in no list, so a new kind says who owns it.
//!
//! The alerts are raised as the product does, with its keys; what is under test is what a deletion
//! does to them.

use std::collections::BTreeSet;

use picket_core::alerts::kinds::{Records, Resolves};
use picket_core::alerts::{AlertState, KINDS, RaiseSpec, Severity};
use picket_core::compiler::commit::{hot_over_budget_key, large_overrides_key};
use picket_core::compiler::guard::{
    OTHER_AGGREGATES, PATTERN_AGGREGATES, aggregate_key, cancel_key, incomplete_key, psl_key,
    psl_private_key, unsupported_key,
};
use reqwest::Method;
use serde_json::{Value, json};

use crate::common::bundles::ui;
use crate::common::edge::FakeEdge;
use crate::common::{Core, idle, start_core};

const FEED: &str = "gone-feed";
const PROVIDER: &str = "gone-provider";
const BUNDLE: &str = "gone-bundle";
const LOOKUP: &str = "gone-lookup";
const PROXY: &str = "gone-proxy";

/// Kinds with no owner that can be deleted (core itself, or a queue that no provider may still name),
/// or whose alerts follow rows of their own that only a real build or read writes. Each says where
/// that is tested.
const ELSEWHERE: &[&str] = &[
    // Core's own state: nothing to delete.
    "release_invalid",
    "dnssec_unavailable",
    "crosscheck_paused",
    "core_disk_low",
    "alert_evidence_full",
    // About one of Picket's own lists, which nobody deletes.
    "picket_rules_off",
    // tests/feeds/sqs
    "sqs_queue_down",
    // tests/feeds/plugins.rs: a plugin's, which ends with the last provider that waits.
    "plugin_missing",
    // crates/picket-plugin-tests/tests/uploads/lookups.rs: a lookup plugin's, which ends with its last provider.
    "plugin_crashing",
    // tests/compiler/warnings.rs
    "allow_override",
    "safety_finding",
    // tests/resolver/trust_stores.rs
    "trust_store_certificate_expiring",
    "trust_store_certificate_expired",
];

/// The kinds about an edge: its deletion ends whichever core resolves, so they are found, not listed.
fn edge_kinds() -> impl Iterator<Item = &'static str> {
    KINDS
        .iter()
        .filter(|d| d.records == Records::NotRaised && d.resolves != Resolves::ByHand)
        .map(|d| d.kind)
        .filter(|k| {
            let named = [
                "guard_missing",
                "network_cleanup_failed",
                "dns_redirect_repaired",
                "recovery_unavailable",
                "lanca_listener_other_root",
                "upstream_invalid_spike",
            ];
            k.starts_with("edge_") || k.starts_with("unifi_") || named.contains(k)
        })
}

/// Every alert the owners of this test can have, but for the edge's.
fn owned() -> Vec<RaiseSpec> {
    let raise = |kind: &str, key: String| RaiseSpec::new(kind, Severity::Warning, key, kind, json!({}));
    let mut out = Vec::new();
    for kind in [
        "feed_down",
        "feed_stale",
        "feed_held",
        "feed_parser_replay",
        "feed_added",
    ] {
        out.push(raise(kind, format!("{kind}:{FEED}")).feed(FEED));
    }
    for kind in [
        "feed_provider_down",
        "feed_files_failing",
        "feed_provider_listing_incomplete",
        "feed_provider_other_account",
        "feed_provider_on_backup",
        "feed_limit_reached",
    ] {
        out.push(raise(kind, format!("{kind}:{PROVIDER}")).feed_provider(PROVIDER));
    }
    let skipped = format!("feed_added:provider:{PROVIDER}");
    out.push(raise("feed_added", skipped).feed_provider(PROVIDER));
    for kind in ["broad_block", "broad_allow"] {
        out.push(raise(kind, format!("{kind}:{BUNDLE}:x")).bundle(BUNDLE));
    }
    for kind in [
        "bundle_build_failed",
        "bundle_cold_share",
        "safety_check_incomplete",
    ] {
        out.push(raise(kind, format!("{kind}:{BUNDLE}")).bundle(BUNDLE));
    }
    out.push(raise("bundle_over_budget", hot_over_budget_key(BUNDLE)).bundle(BUNDLE));
    let of_a_build = OTHER_AGGREGATES.into_iter().chain(PATTERN_AGGREGATES);
    let mut guardrails: Vec<String> = of_a_build.map(|what| aggregate_key(BUNDLE, what)).collect();
    guardrails.extend([incomplete_key(BUNDLE), large_overrides_key(BUNDLE)]);
    let guardrail = |key: String| raise("bundle_guardrail", key).bundle(BUNDLE);
    out.extend(guardrails.into_iter().map(guardrail));
    let major_site = |bundle: &str, feed: &str| aggregate_key(bundle, &format!("major_site:{feed}"));
    for of_a_feed in [psl_key, psl_private_key, cancel_key, unsupported_key, major_site] {
        out.push(guardrail(of_a_feed(BUNDLE, FEED)).feed(FEED));
    }
    for kind in [
        "lookup_provider_down",
        "lookup_provider_auth_failed",
        "lookup_self_test_failed",
    ] {
        out.push(raise(kind, format!("{kind}:{LOOKUP}")));
    }
    out.push(raise("proxy_unreachable", format!("proxy_unreachable:{PROXY}")));
    out
}

/// The owners, in the order they can be deleted.
fn owners() -> [(&'static str, &'static str, Value); 5] {
    [
        (
            "bundles",
            BUNDLE,
            json!({"id": BUNDLE, "name": "Bundle", "feeds": [{"feed": "stays"}]}),
        ),
        (
            "feeds",
            FEED,
            json!({"id": FEED, "name": "Feed", "format": "plain"}),
        ),
        (
            "feed-providers",
            PROVIDER,
            json!({"id": PROVIDER, "name": "Provider", "module": "http", "enabled": false,
                   "config": {"url": "https://lists.example/a.txt"}}),
        ),
        (
            "lookup-providers",
            LOOKUP,
            json!({"id": LOOKUP, "name": "Lookup", "module": "http_json", "recheck": {"enabled": false},
                   "config": {"url": "https://lookup.example/{domain}",
                              "verdict": {"path": "$.risk", "block_if": ">= 7"}}}),
        ),
        (
            "proxies",
            PROXY,
            json!({"id": PROXY, "name": "Proxy", "protocol": "http", "address": "192.0.2.10:3128"}),
        ),
    ]
}

async fn send(c: &Core, method: Method, path: &str, body: &Value) {
    let r = ui(c, method.clone(), path).json(body).send().await.unwrap();
    let st = r.status();
    assert!(
        st.is_success(),
        "{method} {path}: {st} {}",
        r.text().await.unwrap()
    );
}

/// The keys of `specs` whose alerts are open, or were resolved by hand and could be opened again.
async fn unsettled(c: &Core, specs: &[RaiseSpec]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for s in specs {
        let a = c.state.alerts.get_by_key(&s.dedupe_key).await.unwrap().unwrap();
        if a.state == AlertState::Open || a.resolved_by_hand {
            out.insert(s.dedupe_key.clone());
        }
    }
    out
}

/// The checks that run now and then, which end what no deletion does itself.
async fn periodic_checks(c: &Core) {
    picket_core::lookups::sample_once(&c.state).await.unwrap();
    c.state.scheduler.heavy.submit(
        picket_core::scheduler::Priority::P3,
        Box::new(picket_core::logs::cold_share::ColdShareJob::new(c.state.clone())),
    );
    idle(c).await;
}

/// Twice, as the second time the ids are taken again: first the alerts are open as their owners go,
/// then they have been resolved by hand, and may not be opened again either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_owner_leaves_no_alert_behind() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let stays = json!({"id": "stays", "name": "Stays", "format": "plain"});
    send(&c, Method::POST, "/feeds", &stays).await;
    for by_hand in [false, true] {
        for (kind, _, body) in owners() {
            send(&c, Method::POST, &format!("/{kind}"), &body).await;
        }
        let edge = FakeEdge::registered(&c, "gone-edge").await;
        idle(&c).await;
        let mut specs = owned();
        specs.extend(edge_kinds().map(|kind| {
            let key = format!("{kind}:{}", edge.id);
            RaiseSpec::new(kind, Severity::Warning, key, kind, json!({})).edge(&edge.id)
        }));
        for s in &specs {
            c.state.alerts.raise(s.clone()).await.unwrap();
            if by_hand {
                let a = c.state.alerts.get_by_key(&s.dedupe_key).await.unwrap().unwrap();
                c.state.alerts.resolve_id(a.id).await.unwrap();
            }
        }
        // Core looks at edges and lookup providers every few seconds, and may have ended theirs.
        let lasting = specs.iter().filter(|s| {
            s.bundle_id
                .as_ref()
                .or(s.feed_id.as_ref())
                .or(s.feed_provider_id.as_ref())
                .is_some()
        });
        let lasting: BTreeSet<String> = lasting.map(|s| s.dedupe_key.clone()).collect();
        let before = unsettled(&c, &specs).await;
        assert!(
            before.is_superset(&lasting),
            "their owners are there (by hand: {by_hand}): {before:#?}"
        );
        for (kind, id, _) in owners() {
            send(&c, Method::DELETE, &format!("/{kind}/{id}"), &json!({})).await;
        }
        send(&c, Method::DELETE, &format!("/edges/{}", edge.id), &json!({})).await;
        idle(&c).await;
        periodic_checks(&c).await;
        // The clean-ups follow a commit on tasks of their own.
        let ended = crate::common::wait::poll_within(std::time::Duration::from_secs(20), || async {
            unsettled(&c, &specs).await.is_empty()
        })
        .await;
        assert!(
            ended,
            "left behind (by hand: {by_hand}): {:#?}",
            unsettled(&c, &specs).await
        );
    }
}

#[test]
fn every_kind_core_resolves_has_its_owner_deleted_here() {
    let mut listed: BTreeSet<String> = owned().into_iter().map(|s| s.kind).collect();
    listed.extend(edge_kinds().chain(ELSEWHERE.iter().copied()).map(str::to_owned));
    let resolved: BTreeSet<String> = KINDS
        .iter()
        .filter(|d| d.resolves != Resolves::ByHand)
        .map(|d| d.kind.to_owned())
        .collect();
    assert_eq!(listed, resolved);
}
