//! Compiler budgets and warnings, and browser lists, end to end (bundles.md §2, §3, §5, §8;
//! core.md §3–§4; storage.md §4; README §2 Bounded, Restarts): both budgets at every publish,
//! warnings that follow their block bundles, IP warnings, the warn matcher's rule types, rechecks
//! across a restart, warnings per block bundle, and blobs collected only when unreferenced.

use crate::common;

use common::bundles::*;
use common::{Core, start_core};
use reqwest::Method;
use serde_json::{Value, json};

async fn core() -> Core {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state
        .compiler
        .set_fixed_time(Some("2026-11-21T00:00:00.000000Z".into()));
    c
}

async fn q<T: rusqlite::types::FromSql + Send + 'static>(c: &Core, sql: &str) -> T {
    let s = sql.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&s, [], |r| r.get(0))?))
        .await
        .unwrap()
}

/// Waits until no build, warning re-check or other heavy job runs or waits.
async fn idle(c: &Core) {
    common::idle(c).await;
}

/// Open warnings as (by bundle, value, feed, block bundle).
async fn open_findings(c: &Core) -> Vec<(String, String, String, String)> {
    c.state
        .db
        .read(|db| {
            let mut st = db.prepare(
                "SELECT by_bundle_id, value, feed_id, coalesce(bundle_id, '') FROM warnings
                 WHERE status = 'open' ORDER BY by_bundle_id, value, feed_id, bundle_id",
            )?;
            let v = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
        .unwrap()
}

async fn alert_state(c: &Core, key: &str) -> Option<String> {
    let k = key.to_string();
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(
                db.query_row("SELECT state FROM alerts WHERE dedupe_key = ?1", [k], |r| {
                    r.get(0)
                })
                .ok(),
            )
        })
        .await
        .unwrap()
}

async fn delete_entity(c: &Core, kind: &str, id: &str) {
    let r = ui(c, Method::DELETE, &format!("/{kind}/{id}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
}

/// CR1 (bundles.md §2 Budget, §5; edge.md §17): an edge added after a build that left a large
/// overlay isn't named a head past its `overlay_budget_mib`: it keeps out of the config, the
/// alert says so, and the compaction build it asks for brings a head that fits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_overlay_budget_holds_for_an_edge_added_later() {
    let c = core().await;
    save(&c, "manual-block", "||first.example^\n").await;
    build(&c, "block-common").await.unwrap();
    let mut text = "||first.example^\n".to_string();
    for i in 0..40_000 {
        text.push_str(&format!("||q{i:05}.example^\n"));
    }
    save(&c, "manual-block", &text).await;
    let big = build(&c, "block-common").await.unwrap();
    let over: i64 = q(
        &c,
        &format!(
            "SELECT json_extract(stats_json, '$.overlay_bytes') FROM bundle_versions WHERE head_id = '{big}'"
        ),
    )
    .await;
    assert!(
        over > 1024 * 1024,
        "the fixture needs an overlay past 1 MiB: {over}"
    );
    let mut e = common::edge::FakeEdge::new(&c, "e1");
    e.id = picket_core::edges::add(
        &c.state.config,
        picket_core::config::model::EdgeDef {
            name: "e1".into(),
            key: e.fingerprint.clone(),
            settings: picket_core::config::model::EdgeSettings {
                overlay_budget_mib: 1,
                ..Default::default()
            },
            ..Default::default()
        },
        picket_core::config::Actor::cli(),
    )
    .await
    .unwrap()
    .id;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let p = c.state.edges.publisher.current(&e.id).unwrap();
    assert_ne!(
        p.manifest.bundles.get("block-common"),
        Some(&big),
        "never a head past the edge's overlay budget"
    );
    assert_eq!(
        alert_state(&c, &format!("bundle_over_budget:{}:block-common", e.id))
            .await
            .as_deref(),
        Some("open")
    );
    // The compaction build it asked for rebuilds the bases: the new head fits and is named.
    idle(&c).await;
    let compacted = settle(&c, "block-common").await.unwrap();
    assert_ne!(compacted, big, "a compaction build ran");
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let p = c.state.edges.publisher.current(&e.id).unwrap();
    assert_eq!(p.manifest.bundles.get("block-common"), Some(&compacted));
    assert_eq!(
        alert_state(&c, &format!("bundle_over_budget:{}:block-common", e.id))
            .await
            .as_deref(),
        Some("resolved")
    );
}

/// The UI's view of the config core serves `edge` (#177), checked against what it serves: its id
/// is the BLAKE3 of the config bytes served and its body is those bytes, as stored, which hold no
/// secret value (decision record 0131); the manifest that names it is shown as served too, by its
/// own id.
async fn served_view(c: &Core, edge: &str) -> Value {
    let (st, view) = get(c, &format!("/edges/{edge}/config")).await;
    assert_eq!(st, reqwest::StatusCode::OK, "{view}");
    let served = c.state.edges.publisher.current(edge).unwrap();
    assert_eq!(
        view["id"],
        picket_api::ids::object_id(&served.config_bytes).as_str()
    );
    assert_eq!(view["id"], served.config_id.as_str());
    assert_eq!(view["published_at"], served.config_published_at.as_str());
    assert_eq!(
        view["config"],
        serde_json::from_slice::<Value>(&served.config_bytes).unwrap()
    );
    assert_eq!(
        view["manifest_id"],
        picket_api::ids::object_id(&served.bytes).as_str()
    );
    assert_eq!(
        view["manifest"],
        serde_json::from_slice::<Value>(&served.bytes).unwrap()
    );
    let id = served.config_id.clone();
    let stored: String = c
        .state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT body_json FROM edge_configs WHERE config_id = ?1",
                [id],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        view["config"],
        serde_json::from_str::<Value>(&stored).unwrap(),
        "as stored"
    );
    view
}

/// CR1 (bundles.md §2 Budget): lowering an edge's `bundle_budget_mib` below what it runs keeps
/// the edge on its current config and keeps the alert open; raising it again releases the change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lowered_budget_keeps_the_current_config() {
    let c = core().await;
    let e = common::edge::FakeEdge::registered(&c, "e1").await;
    // Core's startup work ends first. A system feed's first run landing after the build below
    // (`picket--block` is also in `block-common`) would replace `h`, and a system bundle's first build
    // would publish a manifest that replaces `before`.
    common::settled(&c).await;
    save(&c, "manual-block", "||blocked.example^\n").await;
    let h = build(&c, "block-common").await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let before = c.state.edges.publisher.current(&e.id).unwrap();
    assert_eq!(before.manifest.bundles.get("block-common"), Some(&h));
    let hb = h.clone();
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.edge_mem_bytes', 20971520) WHERE head_id = ?1",
                [hb],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let set_budget = |mib: u32| {
        let st = c.state.clone();
        let id = e.id.clone();
        async move {
            let m = st.config.model().await.unwrap();
            let mut def = m.edges.get(&id).unwrap().clone();
            def.settings.bundle_budget_mib = mib;
            let body = serde_json::to_value(&def).unwrap();
            st.config
                .apply(
                    picket_core::config::EntityKind::Edge,
                    picket_core::config::store::Op::Update(id.clone(), body),
                    picket_core::config::Actor::cli(),
                    None,
                )
                .await
                .unwrap();
        }
    };
    set_budget(16).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let now = c.state.edges.publisher.current(&e.id).unwrap();
    assert_eq!(now.id, before.id, "the edge keeps its current config");
    // #177: the configuration view shows the object core serves, not the one it holds back,
    // and says why.
    let view = served_view(&c, &e.id).await;
    assert_eq!(view["id"], before.config_id.as_str());
    assert_eq!(view["held"]["reason"], "over_budget", "{view}");
    let why = view["held"]["message"].as_str().unwrap();
    assert!(why.starts_with("Bundle Common blocks doesn't fit"), "{why}");
    assert_eq!(view["kept_bundles"][0]["bundle"], "block-common");
    assert_eq!(view["kept_bundles"][0]["kept"], h.as_str());
    assert_eq!(
        view["config"]["memory"]["bundle_budget_mib"], 512,
        "the served object's budget"
    );
    assert_eq!(
        alert_state(&c, &format!("bundle_over_budget:{}:block-common", e.id))
            .await
            .as_deref(),
        Some("open")
    );
    // Rendering again keeps the alert open (it isn't resolved while the edge can't move), and it
    // names the budget of now without counting again.
    let alert = async || {
        let key = format!("bundle_over_budget:{}:block-common", e.id);
        c.state.alerts.get_by_key(&key).await.unwrap().unwrap()
    };
    let first = alert().await;
    assert_eq!(first.details["budget_bytes"], json!(16u64 << 20));
    set_budget(17).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let after = alert().await;
    assert_eq!(after.details["budget_bytes"], json!(17u64 << 20));
    assert_eq!((after.id, after.count), (first.id, first.count));
    assert_eq!(
        alert_state(&c, &format!("bundle_over_budget:{}:block-common", e.id))
            .await
            .as_deref(),
        Some("open")
    );
    set_budget(64).await;
    // A configuration commit rebuilds the system bundles that are behind their feeds' first runs.
    // With the hold lifted, such a build publishes a new manifest, which could land between the
    // view and the publisher's copy that `served_view` compares it with.
    common::settled(&c).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let after = c.state.edges.publisher.current(&e.id).unwrap();
    assert_ne!(after.id, before.id);
    assert_eq!(after.config.memory.bundle_budget_mib, 64);
    let view = served_view(&c, &e.id).await;
    assert_eq!(view["id"], after.config_id.as_str());
    assert!(view["held"].is_null(), "{view}");
    assert_eq!(view["kept_bundles"], json!([]));
    assert_eq!(
        alert_state(&c, &format!("bundle_over_budget:{}:block-common", e.id))
            .await
            .as_deref(),
        Some("resolved")
    );
}

/// An edge whose budget has no room for a bundle's new head stays on the one it runs. That is no way
/// out when the one it runs is a deleted bundle's with the same id: the new configuration waits then,
/// and never names the deleted bundle's rules for the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edge_over_budget_never_gets_a_deleted_bundles_head_for_the_next_one() {
    let c = core().await;
    let e = common::edge::FakeEdge::registered(&c, "e1").await;
    common::settled(&c).await;
    save(&c, "manual-block", "||blocked.example^\n").await;
    let old = build(&c, "block-common").await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let before = c.state.edges.publisher.current(&e.id).unwrap();
    assert_eq!(before.manifest.bundles.get("block-common"), Some(&old));
    // The bundle is deleted, created again and built before the edge gets a configuration without it.
    created_again_too_large(&c, "block-common").await;
    save(&c, "manual-block", "||other.example^\n").await;
    let new = build(&c, "block-common").await.unwrap();
    assert_ne!(old, new);
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let view = served_view(&c, &e.id).await;
    assert_eq!(view["held"]["reason"], "over_budget", "{view}");
    let kept = &view["kept_bundles"][0];
    assert_eq!(
        (&kept["bundle"], &kept["wanted"]),
        (&json!("block-common"), &json!(new))
    );
    assert!(kept["kept"].is_null(), "{view}");
    let now = c.state.edges.publisher.current(&e.id).unwrap();
    assert_eq!(now.id, before.id, "the edge's whole configuration stays");
}

/// Lookup verdict sets alone can pass an edge's overlay budget. The configuration waits then, also
/// when it names no bundle, and the alert and the edge's page say that it is the verdict sets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdict_sets_over_the_overlay_budget_hold_a_config_without_bundles() {
    let c = core().await;
    let e = common::edge::FakeEdge::registered(&c, "e1").await;
    common::settled(&c).await;
    for (id, def) in c.state.config.model().await.unwrap().profiles.clone() {
        let mut body = serde_json::to_value(&def).unwrap();
        body["block"] = json!([]);
        body["allow"] = json!([]);
        put_entity(&c, "profiles", &id, body).await;
    }
    put_entity(
        &c,
        "lookup-providers",
        "lp",
        json!({"id": "lp", "name": "lp", "module": "http_json", "recheck": {"enabled": false},
               "scope": {"exclude_bundles": []},
               "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}}}),
    )
    .await;
    put_entity(
        &c,
        "profiles",
        "with-lookup",
        json!({"id": "with-lookup", "name": "With lookup", "lookup_providers": [{"provider": "lp", "timing": "before_answer"}]}),
    )
    .await;
    let sql = |sql: &'static str| {
        c.state.db.write(move |db| {
            db.execute_batch(sql)?;
            Ok::<_, anyhow::Error>(())
        })
    };
    let sets = async || {
        let count = |db: &rusqlite::Connection| {
            let sql = "SELECT count(*) FROM verdict_set_state WHERE provider_id = 'lp'";
            Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get::<_, i64>(0))?)
        };
        c.state.db.read(count).await.unwrap() == 1
    };
    wait("the verdict set", sets).await;
    // The rebuilt sets that core asks for stay as large.
    sql("CREATE TRIGGER stays_large AFTER UPDATE ON verdict_set_state WHEN NEW.overlay_bytes < 1073741824
         BEGIN UPDATE verdict_set_state SET overlay_bytes = 1073741824 WHERE provider_id = NEW.provider_id; END;
         UPDATE verdict_set_state SET overlay_bytes = 1073741824;")
    .await
    .unwrap();
    let key = format!("bundle_over_budget:{}:verdict:overlays", e.id);
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let view = served_view(&c, &e.id).await;
    assert_eq!(view["held"]["reason"], "over_budget", "{view}");
    let message = view["held"]["message"].as_str().unwrap();
    assert!(
        message.contains("verdict sets") && message.contains("overlay budget"),
        "{message}"
    );
    assert_eq!(view["kept_bundles"], json!([]));
    let alert = c.state.alerts.get_by_key(&key).await.unwrap().expect("an alert");
    assert!(
        alert.title.contains("verdict sets") && alert.bundle.is_none(),
        "{}",
        alert.title
    );
    assert_eq!(alert.details["overlay_bytes"], 1 << 30);
    // The overlays fit, and now the sets' directories alone pass the bundle budget.
    sql("DROP TRIGGER stays_large;
         CREATE TRIGGER stays_large AFTER UPDATE ON verdict_set_state WHEN NEW.index_bytes < 1073741824
         BEGIN UPDATE verdict_set_state SET index_bytes = 1073741824 WHERE provider_id = NEW.provider_id; END;
         UPDATE verdict_set_state SET overlay_bytes = 0, index_bytes = 1073741824;")
    .await
    .unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let directories = format!("bundle_over_budget:{}:verdict:directories", e.id);
    assert_eq!(alert_state(&c, &directories).await.as_deref(), Some("open"));
    assert_eq!(alert_state(&c, &key).await.as_deref(), Some("resolved"));
    sql("DROP TRIGGER stays_large; UPDATE verdict_set_state SET index_bytes = 0;")
        .await
        .unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(alert_state(&c, &directories).await.as_deref(), Some("resolved"));
    // The edge reports no lookup module, which is the next thing to wait for.
    assert_eq!(served_view(&c, &e.id).await["held"]["reason"], "missing_module");
}

/// #177: the publisher's decision changes together with the object it explains. A render that
/// ends a budget hold decides before it can publish; while its publication waits for the
/// database writer, the view still pairs the held object with the hold, and once it commits, the
/// new object with no hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_changes_with_the_object_it_explains() {
    use picket_core::edges::publish::HeldReason;
    let c = core().await;
    let e = common::edge::FakeEdge::registered(&c, "e1").await;
    save(&c, "manual-block", "||blocked.example^\n").await;
    let h = build(&c, "block-common").await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let before = c.state.edges.publisher.current(&e.id).unwrap();
    let head_size = |bytes: u64| {
        let (st, h) = (c.state.clone(), h.clone());
        async move {
            st.db
                .write(move |db| {
                    db.execute(
                        "UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.edge_mem_bytes', ?1) WHERE head_id = ?2",
                        rusqlite::params![bytes, h],
                    )?;
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .unwrap();
        }
    };
    head_size(20 << 20).await;
    let st = c.state.clone();
    let m = st.config.model().await.unwrap();
    let mut def = m.edges.get(&e.id).unwrap().clone();
    def.settings.bundle_budget_mib = 16;
    st.config
        .apply(
            picket_core::config::EntityKind::Edge,
            picket_core::config::store::Op::Update(e.id.clone(), serde_json::to_value(&def).unwrap()),
            picket_core::config::Actor::cli(),
            None,
        )
        .await
        .unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    common::settled(&c).await;
    let (served, decision) = c.state.edges.publisher.served(&e.id);
    assert_eq!(served.unwrap().id, before.id, "held");
    assert_eq!(decision.held.map(|h| h.reason), Some(HeldReason::OverBudget));

    // The head fits again: a change no trigger renders, so only the render below sees it.
    head_size(1 << 20).await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let db = c.state.db.clone();
    let blocker = tokio::spawn(async move {
        db.write(move |_| {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = entered_tx.send(());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = release_rx.recv();
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    });
    entered_rx.await.unwrap();
    let queued = c.state.db.pending_writes();
    let st = c.state.clone();
    let render = tokio::spawn(async move { st.edges.publisher.render(&st, None).await });
    // Its first write (the alert it resolves) is queued once it has decided for every edge.
    assert!(
        common::edge::eventually(|| async { c.state.db.pending_writes() > queued || render.is_finished() })
            .await,
        "the render reaches the writer"
    );
    let (served, decision) = c.state.edges.publisher.served(&e.id);
    let served = served.unwrap();
    if served.id == before.id {
        assert_eq!(
            decision.held.map(|h| h.reason),
            Some(HeldReason::OverBudget),
            "the object still served goes with its hold"
        );
    } else {
        // Only if a periodic render published first, before the writer was taken.
        assert_eq!(decision.held, None);
    }
    release_tx.send(()).unwrap();
    blocker.await.unwrap();
    render.await.unwrap().unwrap();
    let view = served_view(&c, &e.id).await;
    assert_ne!(view["id"], before.config_id.as_str());
    assert!(view["held"].is_null(), "{view}");
    assert_eq!(view["kept_bundles"], json!([]));
}

/// #177: an edge that doesn't report a lookup module a new configuration needs keeps the object
/// it has, and the configuration view shows that object and why the new one waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_configuration_view_says_why_a_new_object_waits() {
    let c = core().await;
    let e = common::edge::FakeEdge::registered(&c, "e1").await;
    // Added before `before` is read: every configuration commit rebuilds the system bundles that
    // are behind their feeds' first runs, and a manifest naming a new build would replace `before`.
    // No edge needs the provider until the profile uses it.
    put_entity(
        &c,
        "lookup-providers",
        "lp",
        json!({"id": "lp", "name": "lp", "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
            "recheck": {"enabled": false}}),
    )
    .await;
    common::settled(&c).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let before = c.state.edges.publisher.current(&e.id).unwrap();
    let key = c.state.config.model().await.unwrap().edges[&e.id].key.clone();
    c.state.edges.hub.update_live(&e.id, |live| {
        live.hello = Some(picket_core::edges::hub::HelloInfo {
            edge_version: picket_api::VERSION.into(),
            lookup_modules: vec![],
            ..Default::default()
        });
        live.hello_key = Some(key);
    });
    put_entity(
        &c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "lookup_providers": [{"provider": "lp", "timing": "before_answer"}]}),
    )
    .await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(c.state.edges.publisher.current(&e.id).unwrap().id, before.id);
    let view = served_view(&c, &e.id).await;
    assert_eq!(view["id"], before.config_id.as_str());
    assert_eq!(view["manifest_id"], before.id.as_str());
    assert_eq!(view["held"]["reason"], "missing_module", "{view}");
    assert!(view["held"]["message"].as_str().unwrap().contains("http_json"));
    assert!(
        view["config"]["profiles"].get("p1").is_none(),
        "the served object, not the held one"
    );
}

/// CR7 (bundles.md §1 rule_types, §3): a warn bundle that takes only a feed's IP rules doesn't
/// match its DNS rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_warn_matcher_respects_rule_types() {
    let c = core().await;
    manual_feed(&c, "iponly", json!({})).await;
    save(&c, "iponly", "||ads.example^\n").await;
    manual_feed(&c, "ipf", json!({"format": "plain"})).await;
    save(&c, "ipf", "10.1.2.3\n").await;
    put_entity(
        &c,
        "bundles",
        "warnip",
        json!({"id": "warnip", "name": "warnip", "purpose": "reference",
               "feeds": [{"feed": "iponly", "rule_types": ["ip"]}, {"feed": "ipf", "rule_types": ["ip"]}]}),
    )
    .await;
    build(&c, "warnip").await;
    let model = c.state.config.model().await.unwrap();
    let entries = c.state.entries.clone();
    let (dns, ip) = c
        .state
        .db
        .read(move |db| {
            let spec = picket_core::compiler::spec::Spec::of(&model.bundles["warnip"], &model);
            let m = picket_core::compiler::warn::Matcher::load(&entries, db, &spec)?;
            let ip = m.matches_ip(&picket_rules::ip::IpRange::from_text("10.1.2.3").unwrap());
            Ok::<_, anyhow::Error>((m.matches_key("example.ads")?, ip))
        })
        .await
        .unwrap();
    assert_eq!(dns, None, "an IP-only warn bundle never matches a DNS name");
    assert_eq!(ip.as_deref(), Some("ipf"), "its IP rules still match");
}

/// The check of an allow bundle takes for allowed only what the bundle holds: a manual feed's pattern
/// before it can leave a downloaded one no room.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_allow_check_leaves_out_what_a_manual_feed_leaves_no_room_for() {
    use picket_core::compiler::{spec::Spec, warn::Matcher};
    use picket_rules::classify::{Item, Line};
    use picket_rules::matcher::pattern_cost;
    let c = core().await;
    let lines = ["/^one[0-9]+\\.example$/", "/^two[0-9]+\\.example$/"];
    for (feed, line) in ["man", "dl"].iter().zip(lines) {
        manual_feed(&c, feed, json!({})).await;
        save(&c, feed, &format!("{line}\n")).await;
    }
    let def =
        json!({"id": "al", "name": "al", "purpose": "allow", "feeds": [{"feed": "man"}, {"feed": "dl"}]});
    put_entity(&c, "bundles", "al", def).await;
    let model = c.state.config.model().await.unwrap();
    let entries = c.state.entries.clone();
    c.state
        .db
        .read(move |db| {
            let mut spec = Spec::of(&model.bundles["al"], &model);
            // As if it were downloaded.
            spec.members[1].downloaded = true;
            let cost = |line: &str| match picket_rules::classify::classify_adblock_line(line, false) {
                Line::Items(items) => match items.as_slice() {
                    [Item::Rule(r)] => pattern_cost(&r.pattern_spec().unwrap()).unwrap(),
                    other => panic!("{line}: {other:?}"),
                },
                Line::Skipped => panic!("{line}"),
            };
            let one = cost(lines[0]).max(cost(lines[1]));
            for (budget, allowed) in [(one * 3, Some("dl")), (one * 3 / 2, None)] {
                spec.pattern_budget = budget;
                let m = Matcher::load(&entries, db, &spec)?;
                let of = |key: &str| m.matches_key(key);
                assert_eq!(of("example.two1")?.as_deref(), allowed, "{budget}");
                assert_eq!(of("example.one1")?, None, "a manual feed's own isn't checked");
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Each name's flags and first feed.
type HeldNames = std::collections::BTreeMap<String, (picket_rules::Flags, String)>;

/// The feed named for `key` by the names in memory: its own exact rule, else the nearest parent's
/// rule for subdomains, unless an exception wins in a bundle that isn't an allow bundle.
fn feed_of_match(held: &HeldNames, key: &str, allow: bool) -> Option<String> {
    use picket_rules::Flags;
    let own = held.get(key);
    let mut applying = own.map_or(Flags::NONE, |h| h.0.exact());
    let mut feed = own.filter(|h| !h.0.exact().is_empty()).map(|h| &h.1);
    for (i, _) in key.rmatch_indices('.') {
        if let Some((flags, f)) = held.get(&key[..i]) {
            applying = applying.union(flags.subs_as_exact());
            feed = feed.or((!flags.subs().is_empty()).then_some(f));
        }
    }
    let matches = applying.top_level().is_some_and(|l| allow || !l.is_allow());
    feed.filter(|_| matches).cloned()
}

/// A reference bundle's names are looked up in its feeds. The answer for any key, the walk over the
/// names and their number are what the rules read into memory give.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_looked_up_match_as_the_rules_in_memory_do() {
    use picket_core::compiler::spec::{Spec, snapshot};
    use picket_core::compiler::{source::View, warn::Matcher, warn_names::Names};
    use picket_rules::{Flags, Kind};
    let c = core().await;
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % n as u64).unwrap()
    };
    let labels = ["a", "b", "a-b", "ab", "c"];
    let mut name = |parts: usize| -> String {
        let n = 1 + below(parts);
        let v: Vec<&str> = (0..n).map(|_| labels[below(labels.len())]).collect();
        format!("{}.test", v.join("."))
    };
    let probes: Vec<String> = (0..200).map(|_| name(5)).collect();
    let mut seed = 7usize;
    for feed in ["m0", "m1", "m2"] {
        manual_feed(&c, feed, json!({})).await;
        let mut text = String::new();
        for _ in 0..40 {
            seed = (seed * 1_103 + 377) % 65_521;
            let n = name(4);
            text.push_str(&match seed % 9 {
                0 => format!("|{n}^\n"),
                1 => format!("@@||{n}^\n"),
                2 => format!("||{n}^$important\n"),
                3 => format!("@@|{n}^\n"),
                4 => format!("||{n}^\n||{n}^$badfilter\n"),
                5 => format!("10.0.0.1 {n}\n"),
                6 => format!("||{n}^$denyallow=e{}.*\n", seed % 12),
                7 => format!("/^x{seed}[0-9]\\./\n"),
                _ => format!("||{n}^\n"),
            });
        }
        // More than the walk reads ahead.
        for i in 0..1_500 {
            text.push_str(&format!("||n{}.fill.test^\n", i * (seed % 3 + 1)));
        }
        save(&c, feed, &text).await;
    }
    let feeds = json!([{"feed": "m0"}, {"feed": "m1"}, {"feed": "m2"}]);
    for (id, purpose) in [("ref", "reference"), ("alw", "allow")] {
        let def = json!({"id": id, "name": id, "purpose": purpose, "feeds": feeds});
        put_entity(&c, "bundles", id, def).await;
    }
    let model = c.state.config.model().await.unwrap();
    let entries = c.state.entries.clone();
    c.state
        .db
        .read(move |db| {
            for id in ["ref", "alw"] {
                let mut spec = Spec::of(&model.bundles[id], &model);
                // An allow bundle's manual feeds aren't read.
                spec.members.iter_mut().for_each(|m| m.downloaded = true);
                let matcher = Matcher::load(&entries, db, &spec)?;
                let snap = snapshot(&entries, &spec);
                let view = View::new(&entries, &spec, &snap.runs)?;
                let past = picket_core::compiler::compile::LeftOutRules::of(&view, db, None)?;
                let mut held = HeldNames::new();
                for r in &rows_in_order(&view, db)? {
                    if matches!(r.rule.kind, Kind::Name | Kind::HostMapping)
                        && past.left_out(spec.purpose, std::slice::from_ref(r)).is_empty()
                    {
                        let none = (Flags::NONE, r.feed.clone());
                        let at = held.entry(r.rule.key.clone()).or_insert(none);
                        at.0 = at.0.union(r.rule.flags.and(Flags::ALL_LEVELS));
                    }
                }
                assert_eq!(matcher.count(), held.len() as u64, "{id}");
                assert!(held.len() > 2_100, "{}", held.len());
                let feeds: Vec<(String, i64)> = view.feeds().map(|(f, run)| (f.to_string(), run)).collect();
                let mut names = Names::open(&entries, &spec, &snap.runs, &feeds, past)?;
                let (mut walked, mut last) = (Vec::new(), String::new());
                while let Some((key, flags)) = names.after(&last)? {
                    assert!(key > last, "{id}: {key}");
                    assert_eq!(flags, held.get(&key).map(|h| h.0), "{id}: {key}");
                    if flags.is_some() {
                        walked.push(key.clone());
                    }
                    last = key;
                }
                assert!(walked.iter().eq(held.keys()), "{id}");
                // As a build asks: every key of a range, most of them not held.
                let sorted: std::collections::BTreeSet<String> = (0..3_000)
                    .map(|i| format!("test.fill.n{i}"))
                    .chain((0..500).map(|i| format!("test.fill.n{i}.www")))
                    .collect();
                let keys = probes
                    .iter()
                    .map(|n| n.split('.').rev().collect::<Vec<_>>().join("."));
                for key in keys.chain(held.keys().cloned()).chain(sorted.clone()) {
                    let want = feed_of_match(&held, &key, id == "alw");
                    assert_eq!(matcher.matches_key(&key)?, want, "{id}: {key}");
                }
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// CR6 (bundles.md §3): removing an IP rule from its block feed resolves its warning.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_ip_rule_resolves_its_warning() {
    let c = core().await;
    manual_feed(&c, "manual-warn", json!({"format": "plain"})).await;
    save(&c, "manual-warn", "1.2.3.0/24\n").await;
    build(&c, "warn-common").await;
    manual_feed(&c, "wf", json!({"category": "security", "format": "plain"})).await;
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "wf"}]}),
    )
    .await;
    save(&c, "wf", "1.2.3.4/32\n9.9.9.9\n").await;
    build(&c, "wb").await;
    idle(&c).await;
    let w = open_findings(&c).await;
    assert_eq!(w.len(), 1, "{w:?}");
    assert_eq!(
        alert_state(&c, "safety_finding:warn-common:wf").await.as_deref(),
        Some("open")
    );
    save(&c, "wf", "9.9.9.9\n").await;
    build(&c, "wb").await;
    idle(&c).await;
    assert!(open_findings(&c).await.is_empty(), "the warning resolves");
    assert_eq!(
        alert_state(&c, "safety_finding:warn-common:wf").await.as_deref(),
        Some("resolved")
    );
}

/// An allow bundle too large to check against is one occurrence, however many builds find it so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_that_still_cannot_run_is_not_a_new_occurrence() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let most = picket_core::compiler::build::MAX_PATTERN_RULES;
    let patterns: String = (0..=most).map(|i| format!("||ads*.n{i}.test^\n")).collect();
    lists.set(&c, "many", &patterns).await;
    let feeds = json!([{"feed": "many"}]);
    let allow = json!({"id": "al", "name": "al", "purpose": "allow", "feeds": feeds});
    put_entity(&c, "bundles", "al", allow).await;
    manual_feed(&c, "wf", json!({"category": "security"})).await;
    save(&c, "wf", "||a.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "wf"}]}),
    )
    .await;
    let profile = json!({"id": "pr", "name": "pr", "allow": ["al"], "block": ["wb"]});
    put_entity(&c, "profiles", "pr", profile).await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    let key = "safety_check_incomplete:al";
    let first = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!(first.details["reason"], "reference_too_large");
    save(&c, "wf", "||a.example^\n||b.example^\n").await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    let again = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!((again.id, again.count), (first.id, first.count));
}

/// When some of an alert's findings end and none is new, the open alert says what is left: no new
/// occurrence, and one resolved by hand stays so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_safety_alert_follows_the_findings_that_are_left() {
    let c = core().await;
    save(&c, "manual-warn", "||mycompany.example^\n").await;
    build(&c, "warn-common").await;
    manual_feed(&c, "wf", json!({"category": "security"})).await;
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "wf"}]}),
    )
    .await;
    let built_with = async |names: &[&str]| {
        let rules: String = names
            .iter()
            .map(|n| format!("||{n}.mycompany.example^\n"))
            .collect();
        save(&c, "wf", &format!("{rules}||ads.example^\n")).await;
        build(&c, "wb").await;
        idle(&c).await;
        let alert = c.state.alerts.get_by_key("safety_finding:warn-common:wf").await;
        alert.unwrap().unwrap()
    };
    let first = built_with(&["a", "b", "c", "d"]).await;
    assert_eq!(
        (&first.details["open_findings"], &first.details["new"]),
        (&json!(4), &json!(4))
    );
    let left = built_with(&["c", "d"]).await;
    assert_eq!(
        left.details,
        json!({"by_bundle": "warn-common", "pair": "wf", "open_findings": 2,
               "sample": ["d.mycompany.example", "c.mycompany.example"]})
    );
    assert_eq!(
        (left.id, left.count, &left.last_seen),
        (first.id, 1, &first.last_seen)
    );

    c.state.alerts.resolve_id(first.id).await.unwrap();
    let by_hand = built_with(&["d"]).await;
    assert!(by_hand.resolved_by_hand, "{by_hand:?}");
    assert_eq!(open_findings(&c).await.len(), 1);
}

/// A feed of several block bundles has a finding in each for one name. The alert about the feed names each
/// name once, the newest first, when it is raised and when it follows what is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_safety_alert_names_a_name_of_several_bundles_once() {
    let c = core().await;
    save(&c, "manual-warn", "||mycompany.example^\n").await;
    build(&c, "warn-common").await;
    manual_feed(&c, "wf", json!({"category": "security"})).await;
    for id in ["w1", "w2"] {
        let def = json!({"id": id, "name": id, "feeds": [{"feed": "wf"}]});
        put_entity(&c, "bundles", id, def).await;
    }
    let sample_with = async |names: &[&str]| {
        let rules: String = names
            .iter()
            .map(|n| format!("||{n}.mycompany.example^\n"))
            .collect();
        save(&c, "wf", &format!("{rules}||ads.example^\n")).await;
        for id in ["w1", "w2"] {
            build(&c, id).await;
        }
        idle(&c).await;
        let alert = c.state.alerts.get_by_key("safety_finding:warn-common:wf").await;
        let details = alert.unwrap().unwrap().details;
        assert_eq!(details["open_findings"], 2 * names.len(), "{details}");
        let sample: Vec<String> = serde_json::from_value(details["sample"].clone()).unwrap();
        let unique: std::collections::BTreeSet<&String> = sample.iter().collect();
        assert_eq!(unique.len(), sample.len(), "{details}");
        sample.len()
    };
    sample_with(&["a", "b", "c", "d"]).await;
    assert_eq!(sample_with(&["a", "b", "d"]).await, 3);
}

/// A reference bundle's exception for an address makes no warning, as one for a name makes none, in the
/// block bundle's build and in a re-check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reference_exception_for_an_address_makes_no_warning() {
    let c = core().await;
    let reference = "@@||192.0.2.7^\n@@||ok.example^\n||192.0.2.8^\n";
    save(&c, "manual-warn", reference).await;
    build(&c, "warn-common").await;
    manual_feed(&c, "wf", json!({"category": "security"})).await;
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "wf"}]}),
    )
    .await;
    save(
        &c,
        "wf",
        "||192.0.2.7^\n||ok.example^\n||192.0.2.8^\n||192.0.2.9^\n",
    )
    .await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    let values = async || -> Vec<String> {
        let found = open_findings(&c).await;
        found.into_iter().map(|(_, value, ..)| value).collect()
    };
    assert_eq!(values().await, ["192.0.2.8"]);
    save(&c, "manual-warn", &format!("{reference}||192.0.2.9^\n")).await;
    build(&c, "warn-common").await;
    idle(&c).await;
    assert_eq!(values().await, ["192.0.2.8", "192.0.2.9"]);
}

/// A warning follows its feed from a block bundle to unassigned (`#unassigned`), and resolves
/// when the feed is assigned only to a non-block bundle or deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warnings_follow_their_feed_out_of_the_block_bundle() {
    let c = core().await;
    save(&c, "manual-warn", "||mycompany.example^\n").await;
    build(&c, "warn-common").await;
    manual_feed(&c, "wf", json!({"category": "security"})).await;
    manual_feed(&c, "wf2", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "wf"}, {"feed": "wf2"}]}),
    )
    .await;
    save(&c, "wf", "||ads.mycompany.example^\n").await;
    save(&c, "wf2", "||other.example^\n").await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    assert_eq!(
        open_findings(&c).await,
        vec![(
            "warn-common".to_string(),
            "ads.mycompany.example".to_string(),
            "wf".to_string(),
            "wb".to_string()
        )]
    );
    // wf leaves wb and becomes unassigned: wb's finding resolves, while wf is checked unassigned.
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "wf2"}]}),
    )
    .await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    wait("wb finding replaced by unassigned finding", || async {
        open_findings(&c).await
            == vec![(
                "warn-common".to_string(),
                "ads.mycompany.example".to_string(),
                "wf".to_string(),
                "#unassigned".to_string(),
            )]
    })
    .await;
    assert_eq!(
        alert_state(&c, "safety_finding:warn-common:wf").await.as_deref(),
        Some("open")
    );
    // Assign wf only to a non-block (allow) bundle: skipped by reference checks, so findings resolve.
    put_entity(
        &c,
        "bundles",
        "al-only",
        json!({"id": "al-only", "name": "al-only", "purpose": "allow", "feeds": [{"feed": "wf"}]}),
    )
    .await;
    idle(&c).await;
    wait("non-block assigned feed resolves finding", || async {
        open_findings(&c).await.is_empty()
    })
    .await;
    assert_eq!(
        alert_state(&c, "safety_finding:warn-common:wf").await.as_deref(),
        Some("resolved")
    );
    delete_entity(&c, "bundles", "al-only").await;
    // Back in wb, then the block bundle (in no profile) is deleted and wf is deleted.
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "wf"}, {"feed": "wf2"}]}),
    )
    .await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    assert!(
        open_findings(&c)
            .await
            .iter()
            .any(|(_, _, f, b)| f == "wf" && b == "wb")
    );
    delete_entity(&c, "bundles", "wb").await;
    delete_entity(&c, "feeds", "wf").await;
    idle(&c).await;
    wait("the warning to resolve", || async {
        open_findings(&c).await.is_empty()
    })
    .await;
}

/// CR9 (bundles.md §3): a feed in two block bundles with different rule types: one bundle's build
/// never clears or relabels the warning the other raised (warnings are per block bundle).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warnings_are_per_block_bundle() {
    let c = core().await;
    save(&c, "manual-warn", "||mycompany.example^\n").await;
    build(&c, "warn-common").await;
    manual_feed(&c, "wf", json!({"category": "security"})).await;
    manual_feed(&c, "g", json!({})).await;
    save(&c, "wf", "||ads.mycompany.example^\n").await;
    save(&c, "g", "||ads.mycompany.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "b2",
        json!({"id": "b2", "name": "b2", "feeds": [{"feed": "wf"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "wf", "rule_types": ["ip"]}, {"feed": "g"}]}),
    )
    .await;
    build(&c, "b2").await.unwrap();
    idle(&c).await;
    build(&c, "b1").await.unwrap();
    idle(&c).await;
    assert_eq!(
        open_findings(&c).await,
        vec![(
            "warn-common".to_string(),
            "ads.mycompany.example".to_string(),
            "wf".to_string(),
            "b2".to_string()
        )],
        "b1 takes no DNS rules from wf: it neither clears nor takes b2's warning"
    );
    assert_eq!(
        alert_state(&c, "safety_finding:warn-common:wf").await.as_deref(),
        Some("open")
    );
}

/// CR5 (bundles.md §3): an allow override resolves when its allow bundle has no downloaded feed
/// left to match it (the allow bundle's build re-checks its own warnings).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_override_resolves_without_a_downloaded_allow_feed() {
    let c = core().await;
    save(&c, "manual-block", "||ads.example^\n").await;
    build(&c, "block-common").await.unwrap();
    // As if a downloaded feed of allow-common had matched ads.example (no downloaded feeds in
    // tests): its warning on block-common, with the default profile pairing the two.
    c.state
        .db
        .write(|db| {
            db.execute(
                "INSERT INTO warnings(kind, by_bundle_id, by_feed_id, value, feed_id, raw, bundle_id, first_seen,
                    last_seen, status) VALUES ('allow', 'allow-common', 'gone-download', 'ads.example', 'manual-block',
                    '||ads.example^', 'block-common', '2026-11-21T00:00:00Z', '2026-11-21T00:00:00Z', 'open')",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    save(&c, "manual-allow", "||unrelated.example^\n").await;
    build(&c, "allow-common").await;
    idle(&c).await;
    assert!(
        open_findings(&c).await.is_empty(),
        "{:?}",
        open_findings(&c).await
    );
}

/// CR8 (README §2 Restarts; bundles.md §3 When): a re-check a stop interrupted runs again at
/// start, and a pairing change made while core was down re-checks everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_rechecks_run_again_at_start() {
    let c = core().await;
    manual_feed(&c, "wf", json!({"category": "security"})).await;
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "wf"}]}),
    )
    .await;
    save(&c, "wf", "||ads.mycompany.example^\n").await;
    build(&c, "wb").await.unwrap();
    save(&c, "manual-warn", "||mycompany.example^\n").await;
    build(&c, "warn-common").await;
    idle(&c).await;
    assert_eq!(open_findings(&c).await.len(), 1);
    let pending: i64 = q(&c, "SELECT count(*) FROM warning_rechecks").await;
    assert_eq!(pending, 0, "a finished re-check leaves no record");
    // A stop interrupted warn-common's re-check: its record stands, its warnings aren't there.
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM warnings", [])?;
            db.execute(
                "INSERT INTO warning_rechecks(target, seq) VALUES ('by:warn-common', 3)",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let model = c.state.config.model().await.unwrap();
    picket_core::compiler::warn::resume(&picket_core::compiler::BuildCx::of(&c.state), &model)
        .await
        .unwrap();
    idle(&c).await;
    assert_eq!(open_findings(&c).await.len(), 1, "the re-check ran again");
    let pending: i64 = q(&c, "SELECT count(*) FROM warning_rechecks").await;
    assert_eq!(pending, 0);
    // A pairing digest other than the stored one: everything is re-checked.
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM warnings", [])?;
            db.execute("UPDATE warning_pairing SET digest = 'older'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::compiler::warn::resume(&picket_core::compiler::BuildCx::of(&c.state), &model)
        .await
        .unwrap();
    idle(&c).await;
    assert_eq!(open_findings(&c).await.len(), 1, "the full re-check ran");
    let pending: i64 = q(&c, "SELECT count(*) FROM warning_rechecks").await;
    assert_eq!(pending, 0);
}

/// Feeds and a bundle that exercise every bounded phase: IP rules in many IPv4 shards (one range
/// crossing a /8), IPv6, entity rules on keys and patterns, rewrites, patterns, and an
/// auto feed under `hot_max_mib`.
async fn every_phase_bundle(c: &Core) {
    manual_feed(c, "ipf", json!({"format": "plain"})).await;
    let mut ips = String::from("10.0.0.0/7\n2001:db8::/32\n2001:db8:1::5\n192.168.0.0/16\n");
    for i in 0..60 {
        ips.push_str(&format!("{}.{}.0.0/24\n{}.{}.7.9\n", 20 + i, i, 20 + i, i));
    }
    save(c, "ipf", &ips).await;
    manual_feed(c, "nf", json!({})).await;
    let mut names = String::from(
        "||ads*.example^\n/track[0-9]+/\n||rw.example^$dnsrewrite=1.2.3.4\n||rw.example^$dnsrewrite=NXDOMAIN;;\n\
         ||denyent.example^$denyallow=tracker.*\n*$denyallow=tracker.*|example.*,dnstype=AAAA\n",
    );
    for i in 0..40 {
        names.push_str(&format!(
            "||e{i}.example^$denyallow=site{i}.*\n||p{i}x*.example^\n||k{i}.example^\n"
        ));
    }
    save(c, "nf", &names).await;
    manual_feed(c, "itf", json!({})).await;
    let mut it = String::from("||a.example^\n@@||ok.a.example^\n");
    for i in 0..200 {
        it.push_str(&format!("||it{i}.example^\n"));
    }
    save(c, "itf", &it).await;
    put_entity(
        c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "hot_max_mib": 1, "feeds": [{"feed": "ipf"}, {"feed": "nf"},
               {"feed": "itf", "tier": "auto"}]}),
    )
    .await;
}

/// CR2 (core.md §3; README §2 Bounded): the IP pass, the pattern admission, the bundle-wide
/// inputs and the re-rank run a bounded amount per step, and tiny steps give the same,
/// byte-identical head as the defaults.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tiny_steps_give_the_same_head() {
    use picket_core::scheduler::HeavyJob;
    let a = core().await;
    let b = core().await;
    b.state.compiler.set_step_rows(Some(2));
    b.state.compiler.set_order_rows(Some(2));
    every_phase_bundle(&a).await;
    every_phase_bundle(&b).await;
    let ha = build(&a, "sb").await.unwrap();
    let hb = build(&b, "sb").await.unwrap();
    assert_eq!(ha, hb, "a fresh build: the same head, byte for byte");
    // An incremental build with new IP rules and a new pattern, step by step on b.
    for c in [&a, &b] {
        let mut ips = String::from("10.0.0.0/7\n2001:db8::/32\n2001:db8:1::5\n192.168.0.0/16\n");
        for i in 0..70 {
            ips.push_str(&format!("{}.{}.0.0/24\n{}.{}.7.9\n", 20 + i, i, 20 + i, i));
        }
        save_only(c, "ipf", &ips, &["sb"]).await;
        let (_, f) = get(c, "/feeds/nf/file").await;
        let text = format!("{}||newpat*.example^\n", f["content"].as_str().unwrap());
        save_only(c, "nf", &text, &["sb"]).await;
    }
    let ha = build(&a, "sb").await.unwrap();
    let mut job =
        picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&b.state), "sb");
    let mut phases: std::collections::BTreeMap<&'static str, usize> = Default::default();
    loop {
        let phase = job.phase_name();
        if phase == "done" {
            break;
        }
        *phases.entry(phase).or_default() += 1;
        job.step().await.unwrap();
    }
    // The job's "building" mark goes with it (the heavy lane drops a finished job).
    drop(job);
    let hb = settle(&b, "sb").await.unwrap();
    assert_eq!(ha, hb, "an incremental build: the same head ({phases:?})");
    for p in ["ips", "ipfold", "wide", "patterns", "ipshard"] {
        assert!(phases.get(p).copied().unwrap_or(0) >= 10, "{p}: {phases:?}");
    }
    // A re-rank (the daily one, or past hot_max_mib).
    let rerank = || picket_core::compiler::Request {
        reasons: ["rerank".to_string()].into(),
        rerank: true,
        ..Default::default()
    };
    for c in [&a, &b] {
        c.state.compiler.request(
            &picket_core::compiler::BuildCx::of(&c.state),
            "sb",
            rerank(),
            picket_core::scheduler::Priority::P0,
        );
        idle(c).await;
    }
    let ha = settle(&a, "sb").await.unwrap();
    let hb = settle(&b, "sb").await.unwrap();
    assert_eq!(ha, hb, "the same head after a re-rank");
    let ta: String = q(&a, "SELECT state_json FROM bundle_builds WHERE bundle_id = 'sb'").await;
    let tb: String = q(&b, "SELECT state_json FROM bundle_builds WHERE bundle_id = 'sb'").await;
    // The same cutoff keys (the rank times are each core's ingest times).
    let tier = |s: &str| {
        let t = serde_json::from_str::<Value>(s).unwrap()["tier"].clone();
        (t["last_hot"]["hash"].clone(), t["all_fit"].clone())
    };
    assert_eq!(tier(&ta), tier(&tb), "the same cutoffs");
    assert!(tier(&ta).0.is_string(), "{ta}");
}

/// UI needs A-40 and A-42: a bundle's findings by feed and by kind, with counts by kind; and per
/// pair of block bundle and reference bundle whether its safety check ran: checked with the names
/// the reference held (by a build and by a re-check), pending while a re-check waits (keeping the
/// last outcome), skipped when the reference was too large to load.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn findings_by_feed_and_kind_and_whether_checks_ran() {
    let c = core().await;
    save(&c, "manual-warn", "||mycompany.example^\n||other.example^\n").await;
    build(&c, "warn-common").await;
    manual_feed(&c, "wf", json!({"category": "security"})).await;
    manual_feed(&c, "wg", json!({"category": "security"})).await;
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "wf"}, {"feed": "wg"}]}),
    )
    .await;
    save(&c, "wf", "||ads.mycompany.example^\n").await;
    save(&c, "wg", "||x.other.example^\n||y.other.example^\n").await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    // An allow finding on wb (and its allow_override alert), as a downloaded allow feed would make
    // one (none in tests).
    c.state
        .db
        .write(|db| {
            db.execute(
                "INSERT INTO warnings(kind, by_bundle_id, by_feed_id, value, feed_id, raw, bundle_id, first_seen,
                    last_seen, status) VALUES ('allow', 'allow-common', 'a-download', 'ads.mycompany.example', 'wf',
                    '||ads.mycompany.example^', 'wb', '2026-11-21T00:00:00Z', '2026-11-21T00:00:00Z', 'open')",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    c.state
        .alerts
        .raise(
            picket_core::alerts::RaiseSpec::new(
                "allow_override",
                picket_core::alerts::Severity::Info,
                "allow_override:allow-common:wb",
                "Allow bundle Common overrides blocks of bundle wb",
                json!({
                    "by_bundle": "allow-common",
                    "pair": "wb",
                    "new": 1,
                    "sample": ["ads.mycompany.example"],
                    "open_findings": 1,
                }),
            )
            .bundle("wb"),
        )
        .await
        .unwrap();

    // A-40: counts by kind for the feed filter; kind= narrows the items only.
    let items = |v: &Value| v["findings"]["items"].as_array().unwrap().clone();
    let alert_keys = |v: &Value| -> Vec<String> {
        let mut keys: Vec<String> = v["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|a| a["dedupe_key"].as_str().map(str::to_string))
            .collect();
        keys.sort();
        keys
    };
    let (st, w) = get(&c, "/bundles/wb/safety-findings").await;
    assert_eq!(st, 200, "{w}");
    assert_eq!(w["counts"], json!({"warn": 3, "allow": 1, "complete": true}));
    assert_eq!(items(&w).len(), 4);
    // Block bundle includes both its allow_override alert and feed-scoped safety_finding alerts
    // without duplicating allow_override.
    assert_eq!(
        alert_keys(&w),
        vec![
            "allow_override:allow-common:wb",
            "safety_finding:warn-common:wf",
            "safety_finding:warn-common:wg",
        ],
        "block bundle safety-findings must include feed-scoped and allow alerts once: {w}"
    );
    let (_, w) = get(&c, "/bundles/wb/safety-findings?feed=wg").await;
    assert_eq!(w["counts"], json!({"warn": 2, "allow": 0, "complete": true}));
    assert!(
        items(&w).iter().all(|i| i["feed"] == "wg") && items(&w).len() == 2,
        "{w}"
    );
    let (_, w) = get(&c, "/bundles/wb/safety-findings?kind=allow").await;
    assert_eq!(w["counts"], json!({"warn": 3, "allow": 1, "complete": true}));
    assert_eq!(items(&w).len(), 1);
    assert_eq!(items(&w)[0]["by_bundle"], "allow-common");
    let (_, w) = get(&c, "/bundles/wb/safety-findings?feed=wf&kind=warn&limit=1").await;
    assert_eq!(items(&w).len(), 1);
    assert_eq!(items(&w)[0]["value"], "ads.mycompany.example");
    assert!(w["findings"]["next_cursor"].is_null(), "{w}");
    let (st, _) = get(&c, "/bundles/wb/safety-findings?kind=block").await;
    assert_eq!(st, 400);
    // A reference bundle's findings and alerts include its feed-scoped safety_finding alerts.
    let (_, w) = get(&c, "/bundles/warn-common/safety-findings?feed=wf").await;
    assert_eq!(w["counts"]["warn"], 1, "{w}");
    assert_eq!(
        alert_keys(&w),
        vec!["safety_finding:warn-common:wf", "safety_finding:warn-common:wg",],
        "reference bundle safety-findings must include its safety_finding alerts: {w}"
    );
    let (_, w) = get(&c, "/bundles/warn-common/safety-findings?feed=manual-warn").await;
    assert_eq!(w["counts"]["warn"], 3, "{w}");
    // The allow bundle sees its allow_override alert via details.by_bundle / warnings.
    let (_, w_allow) = get(&c, "/bundles/allow-common/safety-findings").await;
    assert_eq!(
        alert_keys(&w_allow),
        vec!["allow_override:allow-common:wb"],
        "allow bundle safety-findings must include its allow_override alert: {w_allow}"
    );
    // An unrelated block bundle must never receive wb's feed-scoped safety_finding alerts.
    manual_feed(&c, "clean-f", json!({"category": "security"})).await;
    save(&c, "clean-f", "||unrelated.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "wb-unrelated",
        json!({"id": "wb-unrelated", "name": "Unrelated", "feeds": [{"feed": "clean-f"}]}),
    )
    .await;
    build(&c, "wb-unrelated").await.unwrap();
    idle(&c).await;
    let (_, w_unrel) = get(&c, "/bundles/wb-unrelated/safety-findings").await;
    assert!(
        alert_keys(&w_unrel).is_empty(),
        "unrelated bundle must not receive safety alerts: {w_unrel}"
    );

    // A-42: the build checked wb against warn-common.
    let check = |v: &Value, bundle: &str, reference: &str| {
        v["safety_checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["bundle"] == bundle && x["reference"] == reference)
            .cloned()
            .unwrap_or_else(|| panic!("no check of {bundle} against {reference}: {}", v["safety_checks"]))
    };
    let (_, st) = get(&c, "/bundles/wb/status").await;
    let k = check(&st, "wb", "warn-common");
    assert_eq!(k["kind"], "warn");
    assert_eq!(k["state"], "checked", "{k}");
    assert_eq!(k["names"], 2);
    assert!(k["limit"].is_null(), "{k}");
    assert_eq!(k["feeds"], json!(["wf", "wg"]));
    assert!(
        k["pending"].is_null() && k["reason"].is_null() && k["checked_at"].is_string(),
        "{k}"
    );
    // The reference bundle lists the same pair.
    let (_, st) = get(&c, "/bundles/warn-common/status").await;
    assert_eq!(check(&st, "wb", "warn-common")["state"], "checked");
    // A re-check of warn-common waits: pending, with the last outcome kept.
    c.state
        .db
        .write(|db| {
            db.execute(
                "INSERT INTO warning_rechecks(target, seq) VALUES ('by:warn-common', 7)",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (_, st) = get(&c, "/bundles/wb/status").await;
    let k = check(&st, "wb", "warn-common");
    assert_eq!(
        (k["state"].clone(), k["pending"].clone()),
        (json!("pending"), json!("recheck_waiting"))
    );
    assert_eq!(k["names"], 2);
    // The reference was too large to load: skipped, with what passed which limit.
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM warning_rechecks", [])?;
            db.execute(
                "UPDATE safety_checks SET state = 'skipped', over = 'ip_rules', count = 2000001, max = 2000000",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (_, st) = get(&c, "/bundles/wb/status").await;
    let k = check(&st, "wb", "warn-common");
    assert_eq!(k["state"], "skipped", "{k}");
    assert_eq!(k["reason"], "reference_too_large");
    assert_eq!(k["over"], "ip_rules");
    assert_eq!(
        (k["names"].clone(), k["limit"].clone()),
        (Value::Null, json!(2_000_000))
    );
    // Never checked: pending; a re-check of warn-common records the pair checked again.
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM safety_checks", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (_, st) = get(&c, "/bundles/wb/status").await;
    let k = check(&st, "wb", "warn-common");
    assert_eq!(
        (k["state"].clone(), k["pending"].clone()),
        (json!("pending"), json!("not_checked_yet"))
    );
    assert!(k["checked_at"].is_null() && k["names"].is_null(), "{k}");
    picket_core::compiler::warn::recheck(&picket_core::compiler::BuildCx::of(&c.state), Some("warn-common"))
        .await
        .unwrap();
    let (_, st) = get(&c, "/bundles/wb/status").await;
    let k = check(&st, "wb", "warn-common");
    assert_eq!(
        (k["state"].clone(), k["names"].clone()),
        (json!("checked"), json!(2)),
        "{k}"
    );
    // A bundle in no pair has none.
    let (_, st) = get(&c, "/bundles/allow-common/status").await;
    assert!(
        st["safety_checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["reference"] == "allow-common"),
        "{st}"
    );
}

/// IPv4 literal (`Kind::IpLiteral`) and plain IP range (`Kind::IpRange`) warnings stay consistent
/// across `check_key_ordered`, `check_ip_rows`, `RecheckJob`, and `holds`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipv4_literal_and_range_warnings_stay_consistent_across_builds_and_rechecks() {
    let c = core().await;
    manual_feed(&c, "ref_ip", json!({"format": "plain"})).await;
    manual_feed(&c, "ref_dns", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "ref-mix",
        json!({
            "id": "ref-mix",
            "name": "ref-mix",
            "purpose": "reference",
            "feeds": [{"feed": "ref_ip"}, {"feed": "ref_dns"}]
        }),
    )
    .await;

    let r = ui(&c, Method::PUT, "/settings")
        .json(&json!({"safety_checks": {"security": ["ref-mix"]}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());

    manual_feed(&c, "f_dns", json!({"category": "security"})).await;
    manual_feed(&c, "f_ip", json!({"category": "security"})).await;
    manual_feed(
        &c,
        "f_plain_ip",
        json!({"format": "plain", "category": "security"}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({
            "id": "wb",
            "name": "wb",
            "feeds": [{"feed": "f_dns"}, {"feed": "f_ip"}, {"feed": "f_plain_ip"}]
        }),
    )
    .await;

    // 1. Reference has IP CIDR `1.2.3.0/24`; block has `||1.2.3.4^` (IpLiteral) and `1.2.3.4` (IpRange).
    save(&c, "ref_ip", "1.2.3.0/24\n").await;
    save(&c, "ref_dns", "").await;
    build(&c, "ref-mix").await;
    save(&c, "f_dns", "||unrelated.example^\n").await;
    save(&c, "f_ip", "||1.2.3.4^\n").await;
    save(&c, "f_plain_ip", "1.2.3.4\n").await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;

    let open = open_findings(&c).await;
    assert!(
        open.iter()
            .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4" && f == "f_ip")
            && open
                .iter()
                .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4" && f == "f_plain_ip"),
        "both IPv4 literal and IPv4 range warnings must open: {open:?}"
    );

    // 2. DNS-only numeric wildcard change in `f_dns` (`||3.4^`) triggers descendant expansion on
    // `"4.3.2.1"` with `ip_too == false`: neither live IP warning may be cleared by `check_key_ordered`.
    save(&c, "f_dns", "||unrelated.example^\n||3.4^\n").await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    let open = open_findings(&c).await;
    assert!(
        open.iter()
            .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4" && f == "f_ip")
            && open
                .iter()
                .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4" && f == "f_plain_ip"),
        "DNS numeric wildcard change must preserve live IP warnings: {open:?}"
    );

    // 3. Reference switches to DNS rule `||3.4^` plus unrelated IP `9.9.9.9`:
    // recheck must keep `f_ip` (`IpLiteral`) open and resolve `f_plain_ip` (`IpRange`).
    save(&c, "ref_ip", "9.9.9.9\n").await;
    save(&c, "ref_dns", "||3.4^\n").await;
    build(&c, "ref-mix").await;
    idle(&c).await;
    let open = open_findings(&c).await;
    assert!(
        open.iter()
            .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4" && f == "f_ip"),
        "IpLiteral warning must stay open under keyed match: {open:?}"
    );
    assert!(
        !open
            .iter()
            .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4" && f == "f_plain_ip"),
        "plain IpRange warning must resolve when only a DNS rule remains: {open:?}"
    );

    // 4. Subsequent build with IP changes (`ip_too == true`) must NOT clear `f_ip`'s keyed warning
    // inside `check_ip_rows` even though `ref-mix` holds an unrelated IP rule `9.9.9.9`.
    save(&c, "f_ip", "||1.2.3.4^\n||5.6.7.8^\n").await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    let open = open_findings(&c).await;
    assert!(
        open.iter()
            .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4" && f == "f_ip"),
        "check_ip_rows must preserve IpLiteral warning matched by keyed rule: {open:?}"
    );
    assert!(
        !open
            .iter()
            .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4" && f == "f_plain_ip"),
        "plain IpRange must remain resolved after IP rebuild: {open:?}"
    );

    // 5. Keyed recheck from an empty warnings table must discover `f_ip` (`IpLiteral`) fresh
    // without opening a warning for `f_plain_ip` (`IpRange`).
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM warnings", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert!(open_findings(&c).await.is_empty());
    picket_core::compiler::warn::recheck(&picket_core::compiler::BuildCx::of(&c.state), Some("ref-mix"))
        .await
        .unwrap();
    let open = open_findings(&c).await;
    assert!(
        open.iter()
            .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4" && f == "f_ip"),
        "targeted recheck from empty state must discover IpLiteral warning: {open:?}"
    );
    assert!(
        !open
            .iter()
            .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4" && f == "f_plain_ip"),
        "targeted recheck must not open warning for plain IpRange under DNS rule: {open:?}"
    );

    // 6. Newer `Kind::IpRange` (`|https://[::ffff:1.2.3.4]^`) added in a later segment of the
    // same feed alongside an existing `Kind::IpLiteral` (`||1.2.3.4^`) must NOT cause `listed_modes`
    // to break early and drop the valid keyed warning during build or recheck.
    save(&c, "f_ip", "||1.2.3.4^\n||5.6.7.8^\n|https://[::ffff:1.2.3.4]^\n").await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    picket_core::compiler::warn::recheck(&picket_core::compiler::BuildCx::of(&c.state), Some("ref-mix"))
        .await
        .unwrap();
    let open = open_findings(&c).await;
    assert!(
        open.iter()
            .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4" && f == "f_ip"),
        "co-located newer IpRange must not mask IpLiteral keyed warning: {open:?}"
    );

    // 7. A valid DNS hostname that also parses as an IP range (`||1.2.3.4-1.2.3.6^`) must retain
    // its keyed warning across builds and rechecks (`listed_modes` + `holds`).
    save(&c, "f_dns", "||unrelated.example^\n||1.2.3.4-1.2.3.6^\n").await;
    save(&c, "ref_dns", "||3.4^\n||1.2.3.4-1.2.3.6^\n").await;
    build(&c, "ref-mix").await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    picket_core::compiler::warn::recheck(&picket_core::compiler::BuildCx::of(&c.state), Some("ref-mix"))
        .await
        .unwrap();
    let open = open_findings(&c).await;
    assert!(
        open.iter()
            .any(|(by, val, f, _)| by == "ref-mix" && val == "1.2.3.4-1.2.3.6" && f == "f_dns"),
        "range-like DNS hostname warning must stay open across recheck: {open:?}"
    );

    // 8. A pattern-only reference bundle (zero IP rules) must discover `IpLiteral` rules on a
    // fresh recheck from an empty warnings table without matching plain `IpRange` entries.
    manual_feed(&c, "ref_pat_feed", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "ref-pat",
        json!({
            "id": "ref-pat",
            "name": "ref-pat",
            "purpose": "reference",
            "feeds": [{"feed": "ref_pat_feed"}]
        }),
    )
    .await;
    save(&c, "ref_pat_feed", "/1[.]2[.]3[.]4/\n").await;
    build(&c, "ref-pat").await;
    let r = ui(&c, Method::PUT, "/settings")
        .json(&json!({"safety_checks": {"security": ["ref-mix", "ref-pat"]}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    idle(&c).await;
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM warnings", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::compiler::warn::recheck(&picket_core::compiler::BuildCx::of(&c.state), Some("ref-pat"))
        .await
        .unwrap();
    let open = open_findings(&c).await;
    assert!(
        open.iter()
            .any(|(by, val, f, _)| by == "ref-pat" && val == "1.2.3.4" && f == "f_ip"),
        "pattern-only reference recheck must discover IpLiteral warning: {open:?}"
    );
    assert!(
        !open
            .iter()
            .any(|(by, val, f, _)| by == "ref-pat" && val == "1.2.3.4" && f == "f_plain_ip"),
        "pattern-only reference recheck must not match plain IpRange: {open:?}"
    );
}

/// The `by_feed_id` of the open warning of block feed `feed` on `value`.
async fn by_feed(c: &Core, value: &str, feed: &str) -> Option<String> {
    let (value, feed) = (value.to_string(), feed.to_string());
    c.state
        .db
        .read(move |db| {
            let mut st = db.prepare(
                "SELECT by_feed_id FROM warnings WHERE status = 'open' AND value = ?1 AND feed_id = ?2",
            )?;
            let v = st
                .query_map([value, feed], |r| r.get::<_, Option<String>>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert!(v.len() <= 1, "one open warning per value and feed: {v:?}");
            Ok::<_, anyhow::Error>(v.into_iter().next().flatten())
        })
        .await
        .unwrap()
}

/// #64: an IPv4 literal (`||1.2.3.4^`) that a reference bundle matches both by name (`||3.4^`
/// in one feed) and by address (`1.2.3.0/24` in another) names the same matching feed whichever
/// path saw it last: a fresh build (keys, then IP rules), an incremental build touching only DNS
/// rules or only IP rules, and a recheck from scratch. The keyed match comes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dual_matched_ipv4_literal_names_one_matching_feed_on_every_path() {
    let c = core().await;
    manual_feed(&c, "ref_ip", json!({"format": "plain"})).await;
    manual_feed(&c, "ref_dns", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "ref-mix",
        json!({
            "id": "ref-mix",
            "name": "ref-mix",
            "purpose": "reference",
            "feeds": [{"feed": "ref_ip"}, {"feed": "ref_dns"}]
        }),
    )
    .await;
    save(&c, "ref_ip", "1.2.3.0/24\n").await;
    save(&c, "ref_dns", "||3.4^\n").await;
    build(&c, "ref-mix").await;

    let r = ui(&c, Method::PUT, "/settings")
        .json(&json!({"safety_checks": {"security": ["ref-mix"]}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());

    manual_feed(&c, "f_dns", json!({"category": "security"})).await;
    manual_feed(&c, "f_ip", json!({"category": "security"})).await;
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "f_dns"}, {"feed": "f_ip"}]}),
    )
    .await;
    save(&c, "f_dns", "||unrelated.example^\n").await;
    save(&c, "f_ip", "||1.2.3.4^\n").await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    let want = Some("ref_dns".to_string());
    assert_eq!(by_feed(&c, "1.2.3.4", "f_ip").await, want, "the first build");

    // DNS rules only: the literal is revisited by key (`||3.4^` puts it in a changed subtree).
    save(&c, "f_dns", "||unrelated.example^\n||3.4^\n").await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    assert_eq!(by_feed(&c, "1.2.3.4", "f_ip").await, want, "a DNS-only build");

    // IP rules: the literal's own feed changes, so its IP rows are checked again.
    save(&c, "f_ip", "||1.2.3.4^\n||5.6.7.8^\n").await;
    build(&c, "wb").await.unwrap();
    idle(&c).await;
    assert_eq!(by_feed(&c, "1.2.3.4", "f_ip").await, want, "an IP build");

    // A recheck from an empty table: keys, then IP rules.
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM warnings", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::compiler::warn::recheck(&picket_core::compiler::BuildCx::of(&c.state), Some("ref-mix"))
        .await
        .unwrap();
    assert_eq!(by_feed(&c, "1.2.3.4", "f_ip").await, want, "a fresh recheck");
}

/// Deduplicated `compiled_totals` (including multi-feed Suricata `(gid, sid)` deduplication) and
/// global category safety checks (default `security -> warn-common`, unassigned feeds checked with
/// `bundle: null`, self-comparisons skipped, non-block assigned feeds skipped, category changes
/// recomputing immediately, and `safety_check_incomplete` alert raised on `TooLarge` & cleared on
/// recovery).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compiled_totals_deduplicated_and_global_category_safety_checks() {
    let c = core().await;

    // 1. Deduplicated compiled_totals across overlapping feeds + Suricata (gid, sid) dedupe.
    manual_feed(
        &c,
        "f1",
        json!({
            "format": "adblock",
            "modes": {"dns": {"mode": "replace"}, "ip": {"mode": "replace"}, "browser": {"mode": "replace"}}
        }),
    )
    .await;
    manual_feed(
        &c,
        "f2",
        json!({
            "format": "adblock",
            "modes": {"dns": {"mode": "replace"}, "ip": {"mode": "replace"}, "browser": {"mode": "replace"}}
        }),
    )
    .await;
    manual_feed(&c, "s1", json!({"format": "suricata", "category": "privacy"})).await;
    manual_feed(&c, "s2", json!({"format": "suricata", "category": "privacy"})).await;
    save(
        &c,
        "f1",
        "||dup.example^\n||only1.example^\n||*wild*.example^\n/rx[0-9]+\\.example/\n||198.51.100.1^\nexample.com##.ad\n",
    )
    .await;
    save(&c, "f2", "||dup.example^\n||198.51.100.1^\nexample.com##.ad\n").await;
    save(
        &c,
        "s1",
        "alert dns any any -> any any (msg:\"s1\"; dns.query; content:\"s1.example\"; bsize:10; sid:500; rev:1;)\n\
         alert dns any any -> any any (msg:\"s2\"; dns.query; content:\"s2.example\"; bsize:10; sid:501; rev:1;)\n",
    )
    .await;
    save(
        &c,
        "s2",
        "alert dns any any -> any any (msg:\"s1 dup\"; dns.query; content:\"s1.example\"; bsize:10; sid:500; rev:2;)\n",
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "dedup-b",
        json!({
            "id": "dedup-b",
            "name": "Dedup",
            "feeds": [{"feed": "f1"}, {"feed": "f2"}, {"feed": "s1"}, {"feed": "s2"}]
        }),
    )
    .await;
    build(&c, "dedup-b").await.unwrap();
    picket_core::lists::build_bundle_list(&c.state, "dedup-b")
        .await
        .unwrap();
    let (_, st) = get(&c, "/bundles/dedup-b/status").await;
    let ct = &st["compiled_totals"];
    assert_eq!(
        ct["dns_keys"], 5,
        "dup.example, only1.example, 198.51.100.1, s1.example, s2.example (deduplicated): {ct}"
    );
    assert_eq!(ct["wildcard_patterns"], 1, "{ct}");
    assert_eq!(ct["regex_patterns"], 1, "{ct}");
    assert_eq!(ct["ip_runs"], 1, "{ct}");
    assert_eq!(ct["browser_rules"], 1, "{ct}");
    assert_eq!(
        ct["suricata_signatures"], 2,
        "distinct (gid, sid) 500 & 501 deduplicated across s1 and s2: {ct}"
    );

    // 2. Global category safety checks: unassigned security feed checked against warn-common with
    //    bundle = null; privacy feed ignored; self-comparison (manual-warn in warn-common) skipped.
    save(&c, "manual-warn", "||corp.example^\n").await;
    build(&c, "warn-common").await;
    manual_feed(&c, "unassigned-sec", json!({"category": "security"})).await;
    manual_feed(&c, "unassigned-priv", json!({"category": "privacy"})).await;
    save(&c, "unassigned-sec", "||app.corp.example^\n").await;
    save(&c, "unassigned-priv", "||app.corp.example^\n").await;
    idle(&c).await;

    wait("unassigned security feed finding", || async {
        open_findings(&c).await.iter().any(|(by, val, f, b)| {
            by == "warn-common" && val == "app.corp.example" && f == "unassigned-sec" && b == "#unassigned"
        })
    })
    .await;
    let (_, sf) = get(&c, "/bundles/warn-common/safety-findings?feed=unassigned-sec").await;
    let items = sf["findings"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{sf}");
    assert!(
        items[0]["bundle"].is_null(),
        "unassigned finding has bundle=null: {sf}"
    );

    let (_, summary) = get(&c, "/safety-findings").await;
    let wc = summary
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["bundle"] == "warn-common")
        .unwrap();
    assert!(
        wc["unassigned_feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "unassigned-sec"),
        "{wc}"
    );
    assert!(
        !wc["checked_feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "unassigned-priv" || f == "manual-warn"),
        "privacy and self-feeds must be excluded: {wc}"
    );

    // Unassigned safety_check uses bundle: null consistently with SafetyFinding.bundle.
    let (_, warn_st) = get(&c, "/bundles/warn-common/status").await;
    let unassigned_chk = warn_st["safety_checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|sc| sc["unassigned"] == true)
        .unwrap_or_else(|| panic!("missing unassigned safety check: {warn_st}"));
    assert!(
        unassigned_chk["bundle"].is_null(),
        "unassigned safety check must return bundle: null: {unassigned_chk}"
    );

    // Moving an unassigned feed into a block bundle after a skipped check must not leave
    // `incomplete: true` behind once the reference bundle recovers.
    c.state
        .db
        .write(|db| {
            db.execute(
                "INSERT INTO safety_checks(bundle_id, reference_id, state, over, count, max, checked_at)
                 VALUES ('#unassigned', 'warn-common', 'skipped', 'ip_rules', 2000001, 2000000, '2026-01-01T00:00:00Z')
                 ON CONFLICT(bundle_id, reference_id) DO UPDATE SET state = 'skipped', over = 'ip_rules', count = 2000001",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (_, inc_before) = get(&c, "/safety-findings").await;
    let wc_inc = inc_before
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["bundle"] == "warn-common")
        .unwrap();
    assert_eq!(wc_inc["incomplete"], true, "{wc_inc}");

    // Reassign `unassigned-sec` into a block bundle so `#unassigned` is no longer a current pair.
    put_entity(
        &c,
        "bundles",
        "reassigned-blk",
        json!({"id": "reassigned-blk", "name": "Reassigned", "feeds": [{"feed": "unassigned-sec"}]}),
    )
    .await;
    build(&c, "reassigned-blk").await.unwrap();
    idle(&c).await;
    let (_, inc_after) = get(&c, "/safety-findings").await;
    let wc_after = inc_after
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["bundle"] == "warn-common")
        .unwrap();
    assert!(
        wc_after["incomplete"].is_null() || wc_after["incomplete"] == false,
        "obsolete skipped #unassigned row must not keep incomplete=true: {wc_after}"
    );

    // Changing category security -> privacy clears the finding.
    put_entity(
        &c,
        "feeds",
        "unassigned-sec",
        json!({"id": "unassigned-sec", "name": "unassigned-sec", "category": "privacy"}),
    )
    .await;
    idle(&c).await;
    wait("category change resolves finding", || async {
        !open_findings(&c)
            .await
            .iter()
            .any(|(_, _, f, _)| f == "unassigned-sec")
    })
    .await;
}

/// The warning check of a fresh, a full and an incremental build ends each open warning of its
/// bundle that no longer holds, of a name or an address rule, keeps and refreshes those that do,
/// and leaves another bundle's alone. Read before the build commits, so the re-check that follows
/// some builds can't be what ended them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_kind_of_build_ends_the_warnings_that_no_longer_hold() {
    use picket_core::scheduler::{HeavyJob, Priority};

    let c = core().await;
    manual_feed(&c, "rf", json!({"format": "plain"})).await;
    save(&c, "rf", "hit.example\n10.0.0.0/8\n").await;
    put_entity(
        &c,
        "bundles",
        "rb",
        json!({"id": "rb", "name": "rb", "purpose": "reference", "feeds": [{"feed": "rf"}]}),
    )
    .await;
    let r = ui(&c, Method::PUT, "/settings")
        .json(&json!({"safety_checks": {"security": ["rb"]}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    manual_feed(&c, "f", json!({"format": "plain", "category": "security"})).await;
    save(&c, "f", "hit.example\nmiss.example\n10.1.0.0/16\n192.0.2.0/24\n").await;
    let bundle = |max_shard_keys: u64| json!({"id": "b", "name": "b", "max_shard_keys": max_shard_keys, "feeds": [{"feed": "f"}]});

    for mode in ["fresh", "full", "incremental"] {
        idle(&c).await;
        if mode == "incremental" {
            // A name and an address rule leave the feed.
            save(&c, "f", "hit.example\n10.1.0.0/16\n").await;
        }
        // Only this test steps a build of the bundle: the heavy lane is held.
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        let (on, held) = tokio::sync::oneshot::channel::<()>();
        c.state
            .scheduler
            .heavy
            .submit_fn("test_hold", "lane", Priority::P0, move || async move {
                on.send(()).ok();
                wait.await.ok();
                Ok(())
            });
        held.await.unwrap();
        match mode {
            "fresh" => put_entity(&c, "bundles", "b", bundle(1_000)).await,
            "full" => put_entity(&c, "bundles", "b", bundle(2_000)).await,
            _ => {}
        }
        // Every warning is open from before, more of them than one step reads.
        c.state
            .db
            .write(|db| {
                let tx = db.transaction()?;
                tx.execute("DELETE FROM warnings", [])?;
                let mut st = tx.prepare(
                    "INSERT INTO warnings(kind, by_bundle_id, by_feed_id, value, feed_id, raw, bundle_id,
                        first_seen, last_seen, status)
                     VALUES ('warn', 'rb', 'rf', ?1, 'f', ?1, ?2, 'before', 'before', 'open')",
                )?;
                for i in 0..picket_core::compiler::warn::OPEN_PER_STEP {
                    st.execute([format!("n{i}.other.example"), "b".to_string()])?;
                }
                for value in ["hit.example", "miss.example", "10.1.0.0/16", "192.0.2.0/24"] {
                    for bundle in ["b", "elsewhere"] {
                        st.execute([value, bundle])?;
                    }
                }
                drop(st);
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        let mut job =
            picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&c.state), "b");
        let mut checked = false;
        loop {
            let phase = job.phase_name();
            if checked && phase != "warnings" {
                break;
            }
            checked |= phase == "warnings";
            assert_ne!(phase, "done", "{mode}: the build has a warning check");
            job.step().await.unwrap();
        }
        assert_eq!(job.mode_name(), Some(mode));
        let rows: Vec<(String, String, bool)> = c
            .state
            .db
            .read(|db| {
                let mut st = db.prepare(
                    "SELECT value, status, last_seen <> 'before' FROM warnings
                     WHERE bundle_id = 'b' AND value NOT LIKE '%.other.example' ORDER BY value",
                )?;
                let rows = st
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                Ok::<_, anyhow::Error>(rows)
            })
            .await
            .unwrap();
        // An address rule that left its feed is the re-check's to end, after the commit.
        let address = if mode == "incremental" {
            ("open", false)
        } else {
            ("resolved", true)
        };
        // An incremental build looks at the changed names only.
        let name_seen = mode != "incremental";
        let want = [
            ("10.1.0.0/16", "open", true),
            ("192.0.2.0/24", address.0, address.1),
            ("hit.example", "open", name_seen),
            ("miss.example", "resolved", true),
        ];
        let want: Vec<(String, String, bool)> = want
            .iter()
            .map(|(v, s, seen)| ((*v).into(), (*s).into(), *seen))
            .collect();
        assert_eq!(rows, want, "{mode}");
        let elsewhere: i64 = q(
            &c,
            "SELECT count(*) FROM warnings WHERE bundle_id = 'elsewhere' AND last_seen = 'before' AND status = 'open'",
        )
        .await;
        assert_eq!(elsewhere, 4, "{mode}: another bundle's warnings are left alone");

        // The build ends as usual, and what follows it resolves the address rule too.
        while job.phase_name() != "done" {
            job.step().await.unwrap();
        }
        drop(job);
        go.send(()).unwrap();
        idle(&c).await;
        let open = open_findings(&c)
            .await
            .into_iter()
            .filter(|w| w.3 == "b")
            .map(|w| w.1);
        assert_eq!(open.collect::<Vec<_>>(), ["10.1.0.0/16", "hit.example"], "{mode}");
    }
}

/// The open warnings as (value, the reference bundle's feed that lists it), in order.
async fn named(c: &Core) -> Vec<(String, String)> {
    c.state
        .db
        .read(|db| {
            let mut st =
                db.prepare("SELECT value, by_feed_id FROM warnings WHERE status = 'open' ORDER BY value")?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok::<_, anyhow::Error>(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await
        .unwrap()
}

/// What `rf` lists after a change, and from the start.
const RF: [&str; 2] = ["z.example\nw.example\n", "x.example\ny.example\n"];

/// The open warnings while `rf` lists `RF[n]`.
fn listed(n: usize) -> Vec<(String, String)> {
    let of: &[(&str, &str)] = match n {
        0 => &[("y.example", "rg")],
        _ => &[("x.example", "rf"), ("y.example", "rf")],
    };
    of.iter().map(|(v, f)| (v.to_string(), f.to_string())).collect()
}

/// Block bundle `bb`, whose feed `bf` lists x and y, checked against reference bundle `rb` of `rf`,
/// which lists both, and `rg`, which lists y.
async fn checked_against_a_reference(c: &Core) {
    for id in ["rf", "rg"] {
        manual_feed(c, id, json!({"format": "plain"})).await;
    }
    manual_feed(c, "bf", json!({"category": "security"})).await;
    let feeds = json!([{"feed": "rf"}, {"feed": "rg"}]);
    let reference = json!({"id": "rb", "name": "rb", "purpose": "reference", "feeds": feeds});
    put_entity(c, "bundles", "rb", reference).await;
    let block = json!({"id": "bb", "name": "bb", "feeds": [{"feed": "bf"}]});
    put_entity(c, "bundles", "bb", block).await;
    let r = ui(c, Method::PUT, "/settings")
        .json(&json!({"safety_checks": {"security": ["rb"]}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    save(c, "rf", RF[1]).await;
    save(c, "rg", "y.example\n").await;
    save(c, "bf", "||x.example^\n||y.example^\n").await;
    build(c, "bb").await.unwrap();
    idle(c).await;
    assert_eq!(named(c).await, listed(1));
}

/// A re-check of everything, held at any of its steps while a reference bundle changes and the
/// re-check that change asks for runs to its end, leaves the warnings as that one did: it neither
/// opens again what the bundle no longer lists nor ends what it lists now, nor names another feed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recheck_held_across_a_reference_change_leaves_its_warnings_right() {
    use picket_core::compiler::warn::RecheckJob;
    use picket_core::scheduler::{HeavyJob, Step};
    let c = core().await;
    checked_against_a_reference(&c).await;
    let cx = picket_core::compiler::BuildCx::of(&c.state);
    for (n, names) in [(0, 3), (1, 2)] {
        // One job held after each number of steps.
        let mut held = Vec::new();
        'steps: for steps in 1.. {
            let mut job = RecheckJob::new(cx.clone(), None);
            for _ in 0..steps {
                if job.step().await.unwrap() == Step::Done {
                    break 'steps;
                }
            }
            held.push(job);
        }
        assert!(held.len() > 4, "{}", held.len());
        save(&c, "rf", RF[n]).await;
        build(&c, "rb").await;
        idle(&c).await;
        assert_eq!(named(&c).await, listed(n), "after the change's own re-check");
        for (i, mut job) in held.into_iter().enumerate() {
            while job.step().await.unwrap() == Step::More {}
            assert_eq!(named(&c).await, listed(n), "held after step {}", i + 1);
            let (_, st) = get(&c, "/bundles/bb/status").await;
            assert_eq!(st["safety_checks"][0]["names"], names, "{st}");
        }
    }
}

/// The same for a build of a block bundle, held once it has loaded the reference bundle: it asks for
/// another re-check of a bundle that changed since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_held_across_a_reference_change_leaves_its_warnings_right() {
    use picket_core::scheduler::HeavyJob;
    let c = core().await;
    checked_against_a_reference(&c).await;
    let cx = picket_core::compiler::BuildCx::of(&c.state);
    // The steps of a check, once counted.
    let mut steps = None;
    for (rule, change) in [("|", None), ("||", Some(0)), ("|", Some(1))] {
        // Both names change, so the build checks them. No other build takes them first.
        let quiet = c.state.feeds.dirty().suppress_dispatch();
        save(&c, "bf", &format!("{rule}x.example^\n{rule}y.example^\n")).await;
        let mut job = picket_core::compiler::build::BuildJob::new(cx.clone(), "bb");
        while job.phase_name() != "warnings" {
            assert_ne!(job.phase_name(), "done");
            job.step().await.unwrap();
        }
        drop(quiet);
        let mut done = 0;
        while job.phase_name() == "warnings" {
            // Loaded, with the open warnings and the names still to read.
            if let Some(n) = change.filter(|_| steps == Some(done + 2)) {
                save(&c, "rf", RF[n]).await;
                build(&c, "rb").await;
                wait("the change's own re-check", || async {
                    named(&c).await == listed(n)
                })
                .await;
            }
            job.step().await.unwrap();
            done += 1;
        }
        assert!(done > 2 && steps.is_none_or(|s| s == done), "{done} {steps:?}");
        steps = Some(done);
        while job.phase_name() != "done" {
            job.step().await.unwrap();
        }
        drop(job);
        idle(&c).await;
        assert_eq!(named(&c).await, listed(change.unwrap_or(1)), "{rule} {change:?}");
    }
}

/// A feed whose own rules keep its block of a name or address out of the bundle blocks nothing
/// there: a `$badfilter` rule, an exception, or a `$denyallow` entity past the cap of eight. It gets
/// no warning from the bundle's build nor from a re-check, whether the reference bundle lists names
/// or a pattern, beside another feed that does block the name; its open warnings end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warnings_name_only_feeds_whose_rule_the_bundle_holds() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    manual_feed(&c, "rf", json!({})).await;
    lists
        .set_as(&c, "wa", "||other.test^\n", json!({"category": "security"}))
        .await;
    manual_feed(&c, "wb", json!({"category": "security"})).await;
    let reference = json!({"id": "rb", "name": "rb", "purpose": "reference", "feeds": [{"feed": "rf"}]});
    put_entity(&c, "bundles", "rb", reference).await;
    let block = json!({"id": "bb", "name": "bb", "feeds": [{"feed": "wa"}, {"feed": "wb"}]});
    put_entity(&c, "bundles", "bb", block).await;
    let r = ui(&c, Method::PUT, "/settings")
        .json(&json!({"safety_checks": {"security": ["rb"]}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let entities = |n: usize| -> String {
        (1..=n)
            .map(|i| format!("||e{i}.other.test^$denyallow=x{i}.*\n"))
            .collect()
    };
    let blocks = "||both.example^\n||cap.example^$denyallow=ninth.*\n||exc.example^\n||one.example^\n\
                  ||192.0.2.7^\n||192.0.2.8^\n192.0.2.9\n||192.0.2.10^\n://192.0.2.10^\n";
    // `@@||2.8^` exempts only the address's text, and a `$badfilter` rule cancels one of the two
    // rules for 192.0.2.10.
    let lifts = "||both.example^$badfilter\n@@||exc.example^\n||one.example^$badfilter\n\
                 ||192.0.2.7^$badfilter\n@@||2.8^\n@@||192.0.2.9^\n||192.0.2.10^$badfilter\n";
    let held = format!("{}{blocks}", entities(7));
    let lifted = format!("{}{blocks}{lifts}", entities(8));
    save(&c, "wb", "||both.example^\n").await;
    let open = async || -> Vec<(String, String)> {
        let found = open_findings(&c).await;
        found
            .into_iter()
            .map(|(_, value, feed, _)| (value, feed))
            .collect()
    };
    let pair = |(v, f): (&str, &str)| (v.to_string(), f.to_string());
    let all: Vec<_> = [
        ("192.0.2.10", "wa"),
        ("192.0.2.7", "wa"),
        ("192.0.2.8", "wa"),
        ("192.0.2.9", "wa"),
        ("both.example", "wa"),
        ("both.example", "wb"),
        ("cap.example", "wa"),
        ("exc.example", "wa"),
        ("one.example", "wa"),
    ]
    .map(pair)
    .into();
    let other = [("192.0.2.10", "wa"), ("192.0.2.8", "wa"), ("both.example", "wb")].map(pair);
    for reference in [
        "||both.example^\n||cap.example^\n||exc.example^\n||one.example^\n192.0.2.0/24\n://192.0.2.10^\n",
        "/^[a-z]+\\.example$/\n192.0.2.0/24\n://192.0.2.10^\n",
    ] {
        for (rules, want) in [(&lifted, &other[..]), (&held, &all[..]), (&lifted, &other[..])] {
            lists.set(&c, "wa", rules).await;
            build(&c, "bb").await.unwrap();
            idle(&c).await;
            // The reference bundle's own change checks the block bundle again.
            save(&c, "rf", "||unrelated.test^\n").await;
            build(&c, "rb").await;
            idle(&c).await;
            assert_eq!(open().await, [], "nothing listed");
            save(&c, "rf", reference).await;
            build(&c, "rb").await;
            idle(&c).await;
            assert_eq!(open().await, want, "re-check: {reference}");
        }
        lists.set(&c, "wa", &held).await;
        build(&c, "bb").await.unwrap();
        idle(&c).await;
        assert_eq!(open().await, all, "build: {reference}");
        lists.set(&c, "wa", &lifted).await;
        build(&c, "bb").await.unwrap();
        idle(&c).await;
        assert_eq!(open().await, other, "build that ends them: {reference}");
    }
}

/// A warning about a name that only `literal_punycode` keeps, for an `xn--` label that IDNA rejects,
/// stays open through builds and re-checks like any other, and ends when the feed drops the name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warning_about_a_literal_punycode_name_stays_open() {
    let c = core().await;
    let name = "xn--2022kirazhesapavantajlari-1p5o.example.com";
    manual_feed(&c, "rf", json!({})).await;
    let literal = json!({"category": "security", "format_options": {"literal_punycode": true}});
    manual_feed(&c, "bf", literal).await;
    let reference = json!({"id": "rb", "name": "rb", "purpose": "reference", "feeds": [{"feed": "rf"}]});
    put_entity(&c, "bundles", "rb", reference).await;
    let block = |shard_keys: u64| json!({"id": "bb", "name": "bb", "max_shard_keys": shard_keys, "feeds": [{"feed": "bf"}]});
    put_entity(&c, "bundles", "bb", block(1_000)).await;
    let r = ui(&c, Method::PUT, "/settings")
        .json(&json!({"safety_checks": {"security": ["rb"]}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    save(&c, "bf", &format!("||{name}^\n||kept.test^\n")).await;
    build(&c, "bb").await.unwrap();
    let open = async || -> Vec<String> {
        idle(&c).await;
        let found = open_findings(&c).await;
        found.into_iter().map(|(_, value, ..)| value).collect()
    };
    assert!(open().await.is_empty());
    // The reference bundle's own change checks the block bundle again.
    save(&c, "rf", "||example.com^\n").await;
    build(&c, "rb").await;
    assert_eq!(open().await, [name], "a re-check");
    // A full build, and the check of the open warnings after it.
    put_entity(&c, "bundles", "bb", block(2_000)).await;
    build(&c, "bb").await.unwrap();
    assert_eq!(open().await, [name], "a full build");
    save(&c, "bf", "||kept.test^\n").await;
    build(&c, "bb").await.unwrap();
    assert!(open().await.is_empty(), "the feed dropped it");
}
