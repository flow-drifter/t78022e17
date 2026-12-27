//! Alerts a bundle's builds raised resolve once the bundle no longer produces them (#1487): its
//! deletion, a failed first build of a bundle created again with its id, an edit after which it
//! no longer compiles or assembles anything, and a definition under which a broad rule no longer
//! raises its kind.

use crate::common;

use std::collections::BTreeMap;

use common::bundles::*;
use common::wait::next_build;
use common::{Core, start_core};
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::shard_dir::{ShardDir, ShardEntry};
use picket_core::alerts::{Alert, AlertFilter, AlertState, RaiseSpec, Severity};
use picket_core::compiler::BuildEvent;
use picket_core::compiler::commit::{hot_over_budget_key, large_overrides_key};
use picket_core::compiler::guard::{OTHER_AGGREGATES, PATTERN_AGGREGATES, aggregate_key, incomplete_key};
use picket_provider_sdk::testkit::{Reply, Seen, TestServer};
use reqwest::Method;
use serde_json::{Value, json};

const HOST: &str = "lists.example";

async fn core() -> Core {
    start_core(Some(json!({"web": {"tls": "off"}}))).await
}

/// The alert under `key`.
async fn alert_of(c: &Core, key: &str) -> Alert {
    c.state
        .alerts
        .get_by_key(key)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("no alert {key}"))
}

/// Asserts the alert under `key` is resolved, and not by hand (so it can't be reopened).
async fn assert_cleared(c: &Core, key: &str) {
    let a = alert_of(c, key).await;
    assert!(
        a.state == AlertState::Resolved && !a.resolved_by_hand,
        "{key}: {a:?}"
    );
}

/// The dedupe keys of `bundle`'s open alerts of `kind`, sorted.
async fn open_keys(c: &Core, kind: &str, bundle: &str) -> Vec<String> {
    let mut keys: Vec<String> = c
        .state
        .alerts
        .list(
            AlertFilter {
                kind: Some(kind.into()),
                bundle: Some(bundle.into()),
                state: Some(AlertState::Open),
                ..Default::default()
            },
            None,
            100,
        )
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.dedupe_key)
        .collect();
    keys.sort();
    keys
}

/// Resolves the alert under `key` by hand, through the UI API.
async fn resolve_by_hand(c: &Core, key: &str) {
    let id = alert_of(c, key).await.id;
    let r = ui(c, Method::POST, &format!("/alerts/{id}/resolve"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
}

/// Raises the warning `kind` under `key` for `bundle`, as one of its builds would.
async fn raise(c: &Core, kind: &str, key: &str, bundle: &str) {
    let detail = json!({"bundle": bundle});
    let spec = RaiseSpec::new(kind, Severity::Warning, key, key, detail).bundle(bundle);
    c.state.alerts.raise(spec).await.unwrap();
}

/// Every aggregate `bundle_guardrail` warning of `bundle`, and its hot-tier over-budget warning:
/// (kind, key).
fn build_warnings(bundle: &str) -> Vec<(&'static str, String)> {
    let mut v: Vec<(&'static str, String)> = OTHER_AGGREGATES
        .into_iter()
        .chain(PATTERN_AGGREGATES)
        .map(|what| ("bundle_guardrail", aggregate_key(bundle, what)))
        .collect();
    v.push(("bundle_guardrail", incomplete_key(bundle)));
    v.push(("bundle_guardrail", large_overrides_key(bundle)));
    v.push(("bundle_over_budget", hot_over_budget_key(bundle)));
    v
}

/// Deleting a bundle resolves its broad blocks (one resolved by hand included, which can then no
/// longer be reopened), its aggregate warnings and its hot-tier over-budget warning.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_bundles_build_and_broad_alerts_resolve() {
    // Downloaded: a manual list with such an exception is refused, while a build of a downloaded one
    // leaves the exception out and warns.
    let lists = Lists::start().await;
    let c = lists.core().await;
    let text =
        "||com^\n||net^\n||ads.example^\n@@||ok.ads.example^\n@@||ok.ads.example^$dnstype=A,badfilter\n";
    lists.set(&c, "df", text).await;
    put_entity(
        &c,
        "bundles",
        "db1",
        json!({"id": "db1", "name": "db1", "feeds": [{"feed": "df"}]}),
    )
    .await;
    build(&c, "db1").await.unwrap();
    let broad = open_keys(&c, "broad_block", "db1").await;
    assert_eq!(broad.len(), 2, "{broad:?}");
    let left_out = aggregate_key("db1", "too_many_exceptions");
    assert_eq!(alert_of(&c, &left_out).await.state, AlertState::Open);
    resolve_by_hand(&c, &broad[0]).await;
    let warnings = build_warnings("db1");
    for (kind, key) in &warnings {
        raise(&c, kind, key, "db1").await;
    }
    // Idle first: a build the definition's config change asked for may still be on its way.
    common::wait::idle(&c).await;
    let mut events = c.state.compiler.events();
    let r = ui(&c, Method::DELETE, "/bundles/db1")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(
        next_build(&c, &mut events, "db1").await,
        BuildEvent::Retired { bundle: "db1".into() }
    );
    for key in broad
        .iter()
        .chain([&left_out])
        .chain(warnings.iter().map(|(_, k)| k))
    {
        assert_cleared(&c, key).await;
    }
}

/// A bundle deleted and created again with its id in one change, whose first build fails: the
/// deleted bundle's broad blocks and build warnings resolve, while the failure stays open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_first_build_after_id_reuse_resolves_the_old_bundles_alerts() {
    use picket_core::config::model::EntityKind;
    use picket_core::config::store::{self as cfg_store, Actor, Op, SaveOpts};

    let c = core().await;
    manual_feed(&c, "rf", json!({})).await;
    save(&c, "rf", "||com^\n||ads.example^\n").await;
    let body = json!({"id": "rb1", "name": "rb1", "feeds": [{"feed": "rf"}]});
    put_entity(&c, "bundles", "rb1", body.clone()).await;
    build(&c, "rb1").await.unwrap();
    let broad = open_keys(&c, "broad_block", "rb1").await;
    assert_eq!(broad.len(), 1, "{broad:?}");
    let warnings = build_warnings("rb1");
    for (kind, key) in &warnings {
        raise(&c, kind, key, "rb1").await;
    }
    // Idle first: a build the first definition's config change asked for would take the injected
    // failure.
    common::wait::idle(&c).await;
    let mut events = c.state.compiler.events();
    c.state.compiler.fail_next_build("rb1", "first failure");
    let modules = c.state.config.modules.clone();
    let clock = c.state.clock.clone();
    c.state
        .config
        .change(move |tx| {
            let now = clock.now();
            for op in [Op::Delete("rb1".into()), Op::Create(body)] {
                cfg_store::apply_selected(
                    tx,
                    now,
                    EntityKind::Bundle,
                    op,
                    &Actor::cli(),
                    SaveOpts::default(),
                    &modules,
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();
    assert!(matches!(
        next_build(&c, &mut events, "rb1").await,
        BuildEvent::Failed { .. }
    ));
    for key in broad.iter().chain(warnings.iter().map(|(_, k)| k)) {
        assert_cleared(&c, key).await;
    }
    assert_eq!(
        alert_of(&c, "bundle_build_failed:rb1").await.state,
        AlertState::Open
    );
}

/// The pattern and entity warnings and `cant_split` resolve when an edit leaves the bundle
/// compiling nothing (only `browser` rules, for which edges get an empty version), and when it leaves it with nothing to assemble (a
/// `reference` bundle).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aggregates_resolve_when_a_bundle_stops_compiling_or_assembling() {
    let c = core().await;
    manual_feed(&c, "cf", json!({})).await;
    save(&c, "cf", "||ads.example^\n").await;
    for (id, edit) in [
        (
            "nc1",
            json!({"id": "nc1", "name": "nc1", "feeds": [{"feed": "cf", "rule_types": ["browser"]}]}),
        ),
        (
            "rf1",
            json!({"id": "rf1", "name": "rf1", "purpose": "reference", "feeds": [{"feed": "cf"}]}),
        ),
    ] {
        put_entity(
            &c,
            "bundles",
            id,
            json!({"id": id, "name": id, "feeds": [{"feed": "cf"}]}),
        )
        .await;
        build(&c, id).await.unwrap();
        let keys: Vec<String> = PATTERN_AGGREGATES
            .into_iter()
            .chain(["cant_split"])
            .map(|what| aggregate_key(id, what))
            .collect();
        for key in &keys {
            raise(&c, "bundle_guardrail", key, id).await;
        }
        put_entity(&c, "bundles", id, edit).await;
        let head = build(&c, id).await;
        assert_eq!(
            head.is_some(),
            id == "nc1",
            "{id}: no edge bundle for a reference"
        );
        for key in &keys {
            assert_cleared(&c, key).await;
        }
    }
}

/// Two names `{prefix}{i}.example` that share a directory slot in `bundle`: at one key per shard,
/// their shard can't split them.
fn crowd(bundle: &str, prefix: &str) -> [String; 2] {
    let seed = bundle_hash_seed(bundle);
    let mut first = BTreeMap::new();
    for i in 0.. {
        let name = format!("{prefix}{i}.example");
        let key = picket_rules::name::reverse_dotted(&name);
        let slot = KeyHash::of(seed, key.as_bytes()).dir_index();
        if let Some(other) = first.insert(slot, name.clone()) {
            return [other, name];
        }
    }
    unreachable!()
}

/// `cant_split` names the shards of both parts, and an open one follows the build: a part that
/// fits again leaves its details, without a new occurrence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cant_split_names_the_crowded_shards_of_both_parts() {
    let c = core().await;
    manual_feed(&c, "sh", json!({})).await;
    manual_feed(&c, "sc", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "cs1",
        json!({"id": "cs1", "name": "cs1", "max_shard_keys": 1,
               "feeds": [{"feed": "sh"}, {"feed": "sc", "tier": "cold"}]}),
    )
    .await;
    let (hot, cold) = (crowd("cs1", "h"), crowd("cs1", "c"));
    let lines = |names: &[String]| -> String { names.iter().map(|n| format!("||{n}^\n")).collect() };
    let key = aggregate_key("cs1", "cant_split");
    let shard = |dir: &[ShardEntry], name: &str| {
        let key = picket_rules::name::reverse_dotted(name);
        ShardDir::new(dir.to_vec())
            .unwrap()
            .shard_of(KeyHash::of(bundle_hash_seed("cs1"), key.as_bytes()))
    };
    let mut raised = None;
    for (h, k) in [(2, 2), (1, 2), (2, 1), (2, 2)] {
        save(&c, "sh", &lines(&hot[..h])).await;
        save(&c, "sc", &lines(&cold[..k])).await;
        let id = build(&c, "cs1").await.unwrap();
        let head = load(&c, &id).2;
        let over = |n: usize, dir: &[ShardEntry], name: &str| -> Vec<u32> {
            (n > 1).then(|| shard(dir, name)).into_iter().collect()
        };
        let a = alert_of(&c, &key).await;
        assert_eq!(a.state, AlertState::Open);
        assert_eq!(
            (&a.details["hot_shards"], &a.details["cold_shards"]),
            (
                &json!(over(h, &head.shard_dir, &hot[0])),
                &json!(over(k, &head.cold_shard_dir, &cold[0]))
            ),
            "{h} hot, {k} cold: {:?}",
            a.details
        );
        assert_eq!(*raised.get_or_insert((a.id, a.count)), (a.id, a.count));
    }
    save(&c, "sh", &lines(&hot[..1])).await;
    save(&c, "sc", &lines(&cold[..1])).await;
    build(&c, "cs1").await.unwrap();
    assert_cleared(&c, &key).await;
}

/// A core whose download providers reach a test server serving `body`, with a downloaded
/// (`http`) adblock feed `dl` from it, its first run stored. The server serves while it is held.
async fn with_downloaded_feed(body: &'static str) -> (TestServer, Core) {
    let srv = TestServer::start(&[HOST], move |_s: &Seen| Reply::ok(body)).await;
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(&srv),
            ..Default::default()
        },
    )
    .await;
    common::feeds::create_feed(
        &c,
        json!({"id": "dl", "name": "dl", "provider": "http", "format": "adblock",
               "provider_config": {"url": format!("https://{HOST}/dl.txt")}}),
    )
    .await;
    wait("the downloaded feed's first run", || async {
        runs(&c, "dl").await >= 1 && !c.state.feeds.is_busy("dl")
    })
    .await;
    (srv, c)
}

/// A broad block resolves when the bundle stops taking its rule type from the feed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn narrowed_rule_types_resolve_a_broad_block() {
    let c = core().await;
    manual_feed(&c, "nf", json!({})).await;
    save(&c, "nf", "||com^\n||ads.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "nr1",
        json!({"id": "nr1", "name": "nr1", "feeds": [{"feed": "nf"}]}),
    )
    .await;
    build(&c, "nr1").await.unwrap();
    let broad = open_keys(&c, "broad_block", "nr1").await;
    assert_eq!(broad.len(), 1, "{broad:?}");
    put_entity(
        &c,
        "bundles",
        "nr1",
        json!({"id": "nr1", "name": "nr1", "feeds": [{"feed": "nf", "rule_types": ["ip"]}]}),
    )
    .await;
    build(&c, "nr1").await.unwrap();
    assert!(open_keys(&c, "broad_block", "nr1").await.is_empty());
    assert_cleared(&c, &broad[0]).await;
}

/// A broad block with conditions that are too long for its alert's details keeps the details, and the
/// alert ends when the rule leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_broad_block_with_long_conditions_ends() {
    let c = core().await;
    manual_feed(&c, "lf", json!({})).await;
    let clients: Vec<String> = (0..9_000).map(|i| format!("c{i:04}")).collect();
    let long = |last: &str| format!("||com^$client={}|{last}\n", clients.join("|"));
    save(&c, "lf", &format!("{}||ads.example^\n", long("one"))).await;
    let def = json!({"id": "lc1", "name": "lc1", "feeds": [{"feed": "lf"}]});
    put_entity(&c, "bundles", "lc1", def).await;
    build(&c, "lc1").await.unwrap();
    let broad = open_keys(&c, "broad_block", "lc1").await;
    assert_eq!(broad.len(), 1, "{broad:?}");
    let details = alert_of(&c, &broad[0]).await.details;
    assert_eq!(details["feed"], "lf", "{details}");
    // Only the end of its conditions tells this rule from the one before.
    save(&c, "lf", &format!("{}||ads.example^\n", long("two"))).await;
    build(&c, "lc1").await.unwrap();
    assert_cleared(&c, &broad[0]).await;
    let now = open_keys(&c, "broad_block", "lc1").await;
    assert_eq!(now.len(), 1, "{now:?}");
    save(&c, "lf", "||ads.example^\n").await;
    build(&c, "lc1").await.unwrap();
    assert_cleared(&c, &now[0]).await;
}

/// A downloaded feed's broad block and broad exception in a block bundle raise `broad_block` and
/// `broad_allow`; the exception's stays open through a build that doesn't read it again. Switched
/// to an allow bundle, the broad block's `broad_block` resolves and both rules are broad allows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_purpose_switch_leaves_only_the_broad_kind_the_bundle_raises() {
    let (_srv, c) = with_downloaded_feed("||com^\n@@||net^\n||ads.example^\n").await;
    manual_feed(&c, "mf", json!({})).await;
    save(&c, "mf", "||one.example^\n").await;
    let def = |purpose: &str| -> Value {
        json!({"id": "pb1", "name": "pb1", "purpose": purpose, "feeds": [{"feed": "dl"}, {"feed": "mf"}]})
    };
    put_entity(&c, "bundles", "pb1", def("block")).await;
    build(&c, "pb1").await.unwrap();
    let blocks = open_keys(&c, "broad_block", "pb1").await;
    let allows = open_keys(&c, "broad_allow", "pb1").await;
    assert_eq!((blocks.len(), allows.len()), (1, 1), "{blocks:?} {allows:?}");
    // An incremental build reads only the manual feed's change: both stay open.
    save(&c, "mf", "||two.example^\n").await;
    build(&c, "pb1").await.unwrap();
    assert_eq!(open_keys(&c, "broad_block", "pb1").await, blocks);
    assert_eq!(open_keys(&c, "broad_allow", "pb1").await, allows);
    put_entity(&c, "bundles", "pb1", def("allow")).await;
    build(&c, "pb1").await.unwrap();
    assert!(open_keys(&c, "broad_block", "pb1").await.is_empty());
    assert_cleared(&c, &blocks[0]).await;
    let now = open_keys(&c, "broad_allow", "pb1").await;
    assert_eq!(now.len(), 2, "{now:?}");
    assert!(now.contains(&allows[0]), "{now:?}");
    // An allow bundle's feeds are one list: the manual feed cancels the downloaded one's allow, and
    // gives it back.
    save(&c, "mf", "||two.example^\n||com^$badfilter\n").await;
    build(&c, "pb1").await.unwrap();
    assert_eq!(open_keys(&c, "broad_allow", "pb1").await, allows);
    save(&c, "mf", "||two.example^\n").await;
    build(&c, "pb1").await.unwrap();
    assert_eq!(open_keys(&c, "broad_allow", "pb1").await, now);
}

/// #1488: a broad block resolved by hand settles when the bundle stops taking its rule type, so
/// it can't be reopened with nothing left to resolve it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_broad_block_resolved_by_hand_settles_when_its_rule_type_is_dropped() {
    let c = core().await;
    manual_feed(&c, "hf", json!({})).await;
    save(&c, "hf", "||com^\n||ads.example^\n").await;
    let def = |feed: Value| json!({"id": "hr1", "name": "hr1", "feeds": [feed]});
    put_entity(&c, "bundles", "hr1", def(json!({"feed": "hf"}))).await;
    build(&c, "hr1").await.unwrap();
    let broad = open_keys(&c, "broad_block", "hr1").await;
    assert_eq!(broad.len(), 1, "{broad:?}");
    resolve_by_hand(&c, &broad[0]).await;
    assert!(alert_of(&c, &broad[0]).await.resolved_by_hand);
    let ip_only = def(json!({"feed": "hf", "rule_types": ["ip"]}));
    put_entity(&c, "bundles", "hr1", ip_only).await;
    build(&c, "hr1").await.unwrap();
    assert_cleared(&c, &broad[0]).await;
    let id = alert_of(&c, &broad[0]).await.id;
    let r = ui(&c, Method::POST, &format!("/alerts/{id}/reopen"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::CONFLICT);
}

/// A broad block resolved by hand stays so when a changed definition has the bundle built in full:
/// the rule was in force all along. It opens again when the rule leaves and comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_broad_block_resolved_by_hand_stays_so_after_a_full_build() {
    let c = core().await;
    manual_feed(&c, "sf", json!({})).await;
    manual_feed(&c, "sg", json!({})).await;
    save(&c, "sf", "||com^\n||ads.example^\n").await;
    save(&c, "sg", "||net^\n").await;
    let def = |feeds: Value| json!({"id": "sr1", "name": "sr1", "feeds": feeds});
    put_entity(&c, "bundles", "sr1", def(json!([{"feed": "sf"}]))).await;
    build(&c, "sr1").await.unwrap();
    let broad = open_keys(&c, "broad_block", "sr1").await;
    assert_eq!(broad.len(), 1, "{broad:?}");
    resolve_by_hand(&c, &broad[0]).await;
    let both = json!([{"feed": "sf"}, {"feed": "sg"}]);
    put_entity(&c, "bundles", "sr1", def(both)).await;
    build(&c, "sr1").await.unwrap();
    let a = alert_of(&c, &broad[0]).await;
    assert!(a.state == AlertState::Resolved && a.resolved_by_hand, "{a:?}");
    // Only the new feed's block is a new finding.
    let added = open_keys(&c, "broad_block", "sr1").await;
    assert_eq!(added.len(), 1, "{added:?}");
    save(&c, "sf", "||ads.example^\n").await;
    build(&c, "sr1").await.unwrap();
    assert_cleared(&c, &broad[0]).await;
    save(&c, "sf", "||com^\n||ads.example^\n").await;
    build(&c, "sr1").await.unwrap();
    assert_eq!(alert_of(&c, &broad[0]).await.state, AlertState::Open);
}
