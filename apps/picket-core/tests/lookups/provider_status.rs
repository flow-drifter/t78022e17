//! A lookup provider's status follows core.db at once, Test now tests the committed config, and a
//! provider's save clears its cached verdicts only when asked (core.md §7).

use crate::common;
use common::Core;
use common::bundles::{get, ui};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn core() -> Core {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    c
}

/// Waits until the lookups runtime has loaded what was committed (`loaded` holds of its model):
/// a reload still pending would otherwise read a later direct write to core.db.
async fn runtime_loaded(c: &Core, loaded: impl Fn(&picket_core::config::Model) -> bool) {
    common::wait::poll("the lookups runtime to load the commit", || async {
        loaded(&c.state.lookups.model())
    })
    .await;
}

fn http_json(id: &str) -> Value {
    json!({"id": id, "name": id, "module": "http_json",
        "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
        "recheck": {"enabled": false}})
}

/// C1 (api.md §7 `lookup-providers/{id}/status`): the status reports what core.db holds, not the
/// runtime's model, which follows a commit only after its reload: a provider just created shows
/// at once, and so does the generation a flush just moved on. A provider written to core.db that
/// the runtime never reloaded (no publish) still shows, deterministically.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_provider_status_follows_core_db_at_once() {
    let c = core().await;
    let r = ui(&c, Method::POST, "/lookup-providers")
        .json(&http_json("p1"))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let (st, s) = get(&c, "/lookup-providers/p1/status").await;
    assert_eq!(st, StatusCode::OK, "right after the create: {s}");
    assert_eq!(s["provider"], "p1");
    let db_gen = |c: &Core| {
        let db = c.state.db.clone();
        async move {
            db.read(|c| {
                Ok::<String, anyhow::Error>(c.query_row(
                    "SELECT cache_generation FROM lookup_providers WHERE id = 'p1'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap()
        }
    };
    assert_eq!(s["cache_generation"], json!(db_gen(&c).await));
    let r = ui(&c, Method::POST, "/lookup-providers/p1/flush")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let flushed: Value = r.json().await.unwrap();
    let (_, s) = get(&c, "/lookup-providers/p1/status").await;
    assert_eq!(
        s["cache_generation"], flushed["cache_generation"],
        "right after the flush"
    );
    // Written to core.db without a publish: the runtime never sees it, the status does.
    let want = flushed["cache_generation"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    runtime_loaded(&c, |m| {
        m.lookup_providers
            .get("p1")
            .is_some_and(|p| p.cache_generation == want)
    })
    .await;
    // No reload runs until the checks below are done: one still pending would read the write.
    let held = c.state.lookups.hold_reloads().await;
    c.state
        .db
        .write(|db| {
            let tx = db.transaction()?;
            let mut def: picket_core::config::model::LookupProviderDef =
                serde_json::from_value(http_json("p2"))?;
            def.cache_generation = "00000000000000aa".into();
            picket_core::config::store::write_provider(&tx, &def)?;
            tx.execute(
                "UPDATE lookup_providers SET cache_generation = '00000000000000bb' WHERE id = 'p1'",
                [],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert!(!c.state.lookups.model().lookup_providers.contains_key("p2"));
    let (st, s) = get(&c, "/lookup-providers/p2/status").await;
    assert_eq!(st, StatusCode::OK, "{s}");
    assert_eq!(s["cache_generation"], "00000000000000aa");
    assert_eq!(s["calls"], 0, "no client yet: its counters read 0");
    let (_, s) = get(&c, "/lookup-providers/p1/status").await;
    assert_eq!(s["cache_generation"], "00000000000000bb");
    let (st, _) = get(&c, "/lookup-providers/nope/status").await;
    drop(held);
    assert_eq!(st, StatusCode::NOT_FOUND);
}

/// Review Q5 (api.md §7 `lookup-providers/{id}/test`; providers.md §4 Self-tests): Test now
/// tests the committed config, as the status reads it: right after a create it waits for the
/// runtime's reload rather than answering 404, and a provider the runtime can't reach (here
/// written to core.db with no reload) is `409` "provider is being reloaded" after a bounded
/// wait, never a test of another config.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_now_tests_the_committed_config() {
    let c = core().await;
    // A module whose self-test always passes (no network).
    let module = picket_lookup::testkit::ScriptedModule::with_self_test(
        "http_json",
        picket_lookup::SelfTest {
            name: "malware.testcategory.example".into(),
            expect: picket_lookup::Expect::Block,
            cron: "0 0 1 1 *".into(),
        },
        |_cfg, _name, _n| {
            Box::pin(async {
                Ok(picket_lookup::Answer {
                    verdict: picket_lookup::Verdict::Block {
                        score: None,
                        reason: "malware".into(),
                    },
                    detail: None,
                })
            })
        },
    );
    let mut r = picket_core::modules::lookup::builtin();
    r.insert(module);
    c.state.lookups.set_registry(&c.state, r).await;
    for i in 0..5 {
        let id = format!("t{i}");
        let r = ui(&c, Method::POST, "/lookup-providers")
            .json(&http_json(&id))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
        let r = ui(&c, Method::POST, &format!("/lookup-providers/{id}/test"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        let st = r.status();
        let body: Value = r.json().await.unwrap();
        assert_eq!(st, StatusCode::OK, "right after the create: {body}");
        assert_eq!(body["trigger"], "manual", "{body}");
        assert_eq!(body["result"], "pass", "{body}");
    }
    runtime_loaded(&c, |m| m.lookup_providers.contains_key("t4")).await;
    let held = c.state.lookups.hold_reloads().await;
    c.state
        .db
        .write(|db| {
            let tx = db.transaction()?;
            let def: picket_core::config::model::LookupProviderDef =
                serde_json::from_value(http_json("unseen"))?;
            picket_core::config::store::write_provider(&tx, &def)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let r = ui(&c, Method::POST, "/lookup-providers/unseen/test")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    let body: Value = r.json().await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["message"], "provider is being reloaded", "{body}");
    drop(held);
    let r = ui(&c, Method::POST, "/lookup-providers/nope/test")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

/// #189: a lookup provider's save clears its cached verdicts only when it asks
/// (`clear_cached_verdicts=true`); left out (the form's unticked box) or `false`, a change to the
/// module config keeps them, so what the form shows is what the save does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_save_clears_cached_verdicts_only_when_asked() {
    let c = core().await;
    let r = ui(&c, Method::POST, "/lookup-providers")
        .json(&http_json("p1"))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let generation = || async {
        let (st, s) = get(&c, "/lookup-providers/p1/status").await;
        assert_eq!(st, StatusCode::OK, "{s}");
        let g = s["cache_generation"].clone();
        assert!(g.is_string(), "{s}");
        g
    };
    let mut threshold = 6;
    let mut save = |query: &'static str| {
        let mut body = http_json("p1");
        body["config"]["verdict"]["block_if"] = json!(format!(">= {threshold}"));
        threshold -= 1;
        let req = ui(&c, Method::PUT, &format!("/lookup-providers/p1{query}")).json(&body);
        async move {
            let r = req.send().await.unwrap();
            assert!(r.status().is_success(), "{query}: {}", r.text().await.unwrap());
        }
    };
    let g0 = generation().await;
    assert!(g0.is_string(), "{g0}");
    save("").await;
    assert_eq!(
        generation().await,
        g0,
        "left out: the config change keeps the verdicts"
    );
    save("?clear_cached_verdicts=false").await;
    assert_eq!(generation().await, g0, "false keeps them");
    save("?clear_cached_verdicts=true").await;
    assert_ne!(generation().await, g0, "true clears them");
}

/// Requested vs confirmed cache flushes (both full provider flush and single-edge RAM flush),
/// shared lookup scopes view, invalid-credentials alert vs throttling, HTTP score preservation in
/// `category_answered`, and `GET /logs?lookup_provider=` filtering.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flush_confirmation_auth_alerts_scopes_scores_and_log_filter() {
    use common::edge::FakeEdge;
    use jiff::Timestamp;
    use picket_lookup::{Answer, LookupError, Verdict};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let c = core().await;
    let edge = FakeEdge::registered(&c, "edge-1").await;
    // Core holds back a config whose synchronous provider needs a module the edge hasn't
    // reported, so edge-1 would keep whatever was rendered before sync1 was attached.
    edge.report_modules(&c).await;

    // Scripted http_json module: starts answering Block with numeric score 8.5, then switches to
    // InvalidCredentials (HTTP 401) on demand.
    let fail_auth = Arc::new(AtomicBool::new(false));
    let fa = fail_auth.clone();
    let module = picket_lookup::testkit::ScriptedModule::new("http_json", move |_cfg, _name, _n| {
        let broken = fa.load(Ordering::SeqCst);
        Box::pin(async move {
            if broken {
                Err(LookupError::InvalidCredentials(anyhow::anyhow!(
                    "HTTP 401 Unauthorized"
                )))
            } else {
                Ok(Answer {
                    verdict: Verdict::Block {
                        score: Some(8.5),
                        reason: "$.risk >= 7".into(),
                    },
                    detail: None,
                })
            }
        })
    });
    let mut reg = picket_core::modules::lookup::builtin();
    reg.insert(module);
    c.state.lookups.set_registry(&c.state, reg).await;

    // Create scope bundle, sync provider `sync1`, and async-only provider `async1`.
    let r = ui(&c, Method::POST, "/feeds")
        .json(&json!({"id": "f-scope", "name": "Scope feed"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let r = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-scope", "name": "Scope bundle", "purpose": "lookup_scope", "feeds": [{"feed": "f-scope"}]}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let r = ui(&c, Method::PUT, "/secrets/api_tok")
        .json(&json!({"value": "tok-1"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    for id in ["sync1", "async1"] {
        let mut body = http_json(id);
        body["config"]["headers"] = json!({"Authorization": "Bearer ${secret:api_tok}"});
        let r = ui(&c, Method::POST, "/lookup-providers")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    }

    // Attach sync1 to default + kids (shared) with per-profile restrictions, async1 to default only.
    let r = ui(&c, Method::PUT, "/profiles/default")
        .json(&json!({
            "id": "default",
            "name": "Default",
            "lookup_providers": [
                {"provider": "sync1", "timing": "before_answer", "exclude_bundles": ["b-scope"]},
                {"provider": "async1", "timing": "after_answer"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let r = ui(&c, Method::POST, "/profiles")
        .json(&json!({
            "id": "kids",
            "name": "Kids",
            "lookup_providers": [
                {"provider": "sync1", "timing": "before_answer", "include_bundles": ["b-scope"]}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());

    // 1. GET /profiles/default/lookup-scopes exposes shared_profiles and attachment bundle lists.
    let (st, scopes) = get(&c, "/profiles/default/lookup-scopes").await;
    assert_eq!(st, StatusCode::OK, "{scopes}");
    let items = scopes["items"].as_array().unwrap();
    let sync_scope = items.iter().find(|i| i["provider"] == "sync1").unwrap();
    assert_eq!(sync_scope["shared_profiles"], json!(["kids"]));
    assert_eq!(sync_scope["attachment_exclude_bundles"], json!(["b-scope"]));
    assert_eq!(sync_scope["attachment_include_bundles"], json!([]));

    // 2. Async-only provider flush confirms immediately (no edge caches it).
    let r = ui(&c, Method::POST, "/lookup-providers/async1/flush")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let fl_async: Value = r.json().await.unwrap();
    let async_gen_after_flush = fl_async["cache_generation"].as_str().unwrap().to_string();
    assert_eq!(fl_async["confirmed"], json!(true), "{fl_async}");
    assert_eq!(fl_async["pending_edges"], json!([]), "{fl_async}");

    // 3. Sync provider flush starts pending until edge-1 reports the new cache_generation.
    let r = ui(&c, Method::POST, "/lookup-providers/sync1/flush")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let fl_sync: Value = r.json().await.unwrap();
    let new_gen = fl_sync["cache_generation"].as_str().unwrap().to_string();
    assert_eq!(fl_sync["confirmed"], json!(false), "{fl_sync}");
    assert_eq!(fl_sync["pending_edges"], json!([edge.id]), "{fl_sync}");
    // The status counts core's own instance too, which has the new generation once the runtime has
    // reloaded: from here only the edge can hold the flush back.
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await,
        "the lookups runtime loaded the flush"
    );

    let (_, st_pending) = get(&c, "/lookup-providers/sync1/status").await;
    assert_eq!(st_pending["flush_state"], "pending", "{st_pending}");
    assert_eq!(st_pending["flush_history"][0]["confirmed"], json!(false));

    // An edge heartbeat still reporting an older generation (or an extreme retry_after_s) must
    // neither falsely confirm the pending flush nor overflow/panic timestamp calculation.
    let now = Timestamp::now();
    c.state.edges.hub.update_live(&edge.id, |live| {
        live.heartbeat_at = Some(now);
        live.heartbeat = Some(Arc::new(picket_api::session::Heartbeat {
            boot: "b1".into(),
            ts: now,
            metrics: picket_api::session::Metrics {
                lookups: [(
                    "sync1".to_owned(),
                    picket_api::session::LookupMetrics {
                        cache_generation: Some("0000000000000001".into()),
                        state: picket_api::session::LookupClientState::RateLimited,
                        retry_after_s: Some(u64::MAX / 2),
                        ..Default::default()
                    },
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            },
            ..Default::default()
        }));
    });
    let (st_still_pending_code, st_still_pending) = get(&c, "/lookup-providers/sync1/status").await;
    assert_eq!(st_still_pending_code, StatusCode::OK, "{st_still_pending}");
    assert_eq!(st_still_pending["flush_state"], "pending", "{st_still_pending}");
    assert_eq!(st_still_pending["flush_history"][0]["confirmed"], json!(false));

    // Edge heartbeat reporting the new cache_generation confirms the flush on demand.
    c.state.edges.hub.update_live(&edge.id, |live| {
        live.heartbeat_at = Some(now);
        live.heartbeat = Some(Arc::new(picket_api::session::Heartbeat {
            boot: "b1".into(),
            ts: now,
            metrics: picket_api::session::Metrics {
                lookups: [(
                    "sync1".to_owned(),
                    picket_api::session::LookupMetrics {
                        cache_generation: Some(new_gen.clone()),
                        cache_hits: 3,
                        cache_misses: 1,
                        state: picket_api::session::LookupClientState::Active,
                        ..Default::default()
                    },
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            },
            ..Default::default()
        }));
    });
    let (_, st_confirmed) = get(&c, "/lookup-providers/sync1/status").await;
    assert_eq!(st_confirmed["flush_state"], "confirmed", "{st_confirmed}");
    assert_eq!(st_confirmed["flush_history"][0]["confirmed"], json!(true));
    assert!(st_confirmed["flush_history"][0]["confirmed_at"].is_string());

    // 4. Per-edge flush records scope="edge" pending row, confirmed once applied.flush_lookups acks it.
    // The edge flush refuses a provider missing from the config core serves edge-1 now, and the
    // render that attaches sync1 runs debounced after the profile saves: wait for it, so a
    // render from before them is not the one served.
    common::wait::Signals::of(&c.state)
        .until("edge-1 to be served sync1", || async {
            c.state
                .edges
                .publisher
                .current(&edge.id)
                .is_some_and(|p| p.config.lookup_providers.contains_key("sync1"))
        })
        .await;
    let r = ui(&c, Method::POST, &format!("/edges/{}/flush", edge.id))
        .json(&json!({"provider": "sync1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    let edge_fl: Value = r.json().await.unwrap();
    let req_id = edge_fl["request_id"].as_str().unwrap().to_string();
    let (_, st_edge_pending) = get(&c, "/lookup-providers/sync1/status").await;
    assert_eq!(st_edge_pending["flush_state"], "pending", "{st_edge_pending}");
    assert_eq!(st_edge_pending["flush_history"][0]["scope"], "edge");
    assert_eq!(st_edge_pending["flush_history"][0]["edge"], edge.id);
    assert_eq!(st_edge_pending["flush_history"][0]["request_id"], req_id);
    assert_eq!(st_edge_pending["flush_history"][0]["confirmed"], json!(false));

    c.state.edges.hub.update_live(&edge.id, |live| {
        live.heartbeat_at = Some(now);
        live.applied
            .flush_lookups
            .insert("sync1".to_owned(), req_id.clone());
        live.heartbeat = Some(Arc::new(picket_api::session::Heartbeat {
            boot: "b1".into(),
            ts: now,
            applied: picket_api::session::Applied {
                flush_lookups: [("sync1".to_owned(), req_id)].into_iter().collect(),
                ..Default::default()
            },
            metrics: picket_api::session::Metrics {
                lookups: [(
                    "sync1".to_owned(),
                    picket_api::session::LookupMetrics {
                        cache_generation: Some(new_gen.clone()),
                        ..Default::default()
                    },
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            },
            ..Default::default()
        }));
    });
    let (_, st_edge_confirmed) = get(&c, "/lookup-providers/sync1/status").await;
    assert_eq!(
        st_edge_confirmed["flush_state"], "confirmed",
        "{st_edge_confirmed}"
    );
    assert_eq!(st_edge_confirmed["flush_history"][0]["confirmed"], json!(true));

    // 5. InvalidCredentials raises lookup_provider_auth_failed immediately without
    // lookup_provider_down, keeps cached verdicts usable, and auto-resolves on secret rotation.
    // Wait until the flush reload has installed the client for `async_gen_after_flush` so a
    // trailing reload cannot replace the client mid-check.
    common::wait::poll("async1 client matches post-flush generation", || async {
        c.state
            .lookups
            .client("async1")
            .is_some_and(|cl| cl.generation().as_ref() == async_gen_after_flush.as_str())
    })
    .await;
    let client = c.state.lookups.client("async1").unwrap();
    fail_auth.store(true, Ordering::SeqCst);
    let res = client
        .lookup_async("auth-fail.example", picket_lookup::AsyncOptions::default())
        .await;
    assert!(
        matches!(
            res.result,
            picket_lookup::AsyncResult::Error {
                kind: picket_lookup::ErrorKind::InvalidCredentials,
                ..
            }
        ),
        "{res:?}"
    );
    picket_core::lookups::sample_once(&c.state).await.unwrap();
    let (_, st_auth) = get(&c, "/lookup-providers/async1/status").await;
    assert_eq!(st_auth["state"], "invalid_credentials", "{st_auth}");
    assert_eq!(st_auth["auth_errors"], 1);
    assert!(
        st_auth["open_alerts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["kind"] == "lookup_provider_auth_failed"),
        "{st_auth}"
    );
    assert!(
        !st_auth["open_alerts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["kind"] == "lookup_provider_down"),
        "invalid credentials must not raise lookup_provider_down: {st_auth}"
    );
    // Rotate secret -> clears auth gate immediately and sample_once resolves the alert.
    fail_auth.store(false, Ordering::SeqCst);
    let r = ui(&c, Method::PUT, "/secrets/api_tok")
        .json(&json!({"value": "tok-2"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    common::wait::poll("async1 auth state clears after secret rotation", || async {
        c.state
            .lookups
            .client("async1")
            .is_some_and(|cl| cl.state().0 == picket_api::session::LookupClientState::Active)
    })
    .await;
    picket_core::lookups::sample_once(&c.state).await.unwrap();
    let (_, st_rec) = get(&c, "/lookup-providers/async1/status").await;
    assert_eq!(st_rec["state"], "active", "{st_rec}");
    assert!(st_rec["open_alerts"].as_array().unwrap().is_empty(), "{st_rec}");

    // 6. HTTP score preserved in lookup_blocks and category_answered alert details,
    // and GET /logs?lookup_provider= + GET /logs/totals?lookup_provider= filter correctly.
    let now_s = picket_api::time::format_micros(&now);
    let mut q_sync = common::edge::query("b1", 1, &now_s, "blocked-by-sync.example", None);
    q_sync["profile"] = json!("default");
    q_sync["rcode"] = json!("NXDOMAIN");
    q_sync["decision"] = json!("block");
    q_sync["answers"] = json!([]);
    q_sync["reason"] = json!({"step": 4, "kind": "lookup", "provider": "sync1", "stage": "query"});
    q_sync["lookups"] = json!([{"provider": "sync1", "verdict": "block", "score": 8.5, "reason": "$.risk >= 7", "cached": false, "gen": new_gen, "ms": 12, "timed_out": false, "retry": false}]);

    let mut q_checked = common::edge::query("b1", 2, &now_s, "checked-by-sync.example", None);
    q_checked["profile"] = json!("default");
    q_checked["lookups"] = json!([{"provider": "sync1", "verdict": "clean", "cached": true, "gen": new_gen, "ms": 0, "timed_out": false, "retry": false}]);

    let mut q_other = common::edge::query("b1", 3, &now_s, "scored-answer.example", None);
    q_other["profile"] = json!("default");
    let resp = edge.post_logs(&[q_sync, q_checked, q_other]).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", resp.text().await.unwrap());

    let (st, logs_sync) = get(&c, "/logs?lookup_provider=sync1").await;
    assert_eq!(st, StatusCode::OK, "{logs_sync}");
    let matched_names: Vec<&str> = logs_sync["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["qname"].as_str().unwrap())
        .collect();
    assert_eq!(matched_names.len(), 2, "{logs_sync}");
    assert!(matched_names.contains(&"blocked-by-sync.example"));
    assert!(matched_names.contains(&"checked-by-sync.example"));

    let (st, totals_sync) = get(&c, "/logs/totals?lookup_provider=sync1").await;
    assert_eq!(st, StatusCode::OK, "{totals_sync}");
    assert_eq!(totals_sync["total"], 2, "{totals_sync}");

    // Async lookup on scored-answer.example stores Block with score=8.5 and raises category_answered with score.
    let async_gen = c.state.lookups.client("async1").unwrap().generation().to_string();
    let late = json!({
        "t": "lookup", "ts": now_s, "boot": "b1", "seq": 4, "profile": "default",
        "qname": "scored-answer.example", "provider": "async1", "verdict": "block",
        "score": 8.5, "reason": "$.risk >= 7", "obtained_at": now_s, "gen": async_gen, "ms": 20
    });
    let resp = edge.post_logs(&[late]).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", resp.text().await.unwrap());
    common::wait::poll("category_answered alert with preserved score", || async {
        let (_, alerts) = get(&c, "/alerts?state=open").await;
        alerts["items"]
            .as_array()
            .is_some_and(|items| items.iter().any(|a| a["kind"] == "category_answered"))
    })
    .await;
    let (_, alerts) = get(&c, "/alerts?state=open").await;
    let ans_alert = alerts["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["kind"] == "category_answered")
        .unwrap();
    assert_eq!(ans_alert["details"]["score"], json!(8.5), "{ans_alert}");
}

/// `GET /logs?lookup_provider=` returns each matched record's recorded lookup entries for that
/// provider only (preserving score, reason, cached source and detail), omits `provider_lookups`
/// when a record matched only via `reason.provider` without lookup details, and keeps unfiltered
/// `GET /logs` and `GET /logs/{id}` free of `provider_lookups`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_provider_log_filter_returns_per_provider_verdicts() {
    use common::edge::FakeEdge;
    use jiff::Timestamp;

    let c = core().await;
    let edge = FakeEdge::registered(&c, "edge-1").await;
    let now = Timestamp::now();
    let now_s = picket_api::time::format_micros(&now);
    let gen_a = "00000000000000a1";
    let gen_b = "00000000000000b1";

    // 1. Multiple providers on one query with different outcomes: prov_a reports cached clean,
    //    prov_b blocks with score, reason and detail and decides the query.
    let mut q_multi = common::edge::query("b1", 1, &now_s, "multi-outcome.example", None);
    q_multi["profile"] = json!("default");
    q_multi["rcode"] = json!("NXDOMAIN");
    q_multi["decision"] = json!("block");
    q_multi["answers"] = json!([]);
    q_multi["reason"] = json!({"step": 4, "kind": "lookup", "provider": "prov_b", "stage": "query"});
    q_multi["lookups"] = json!([
        {"provider": "prov_a", "verdict": "clean", "cached": true, "gen": gen_a, "ms": 0, "timed_out": false, "retry": false},
        {"provider": "prov_b", "verdict": "block", "score": 8.5, "reason": "$.risk >= 7", "detail": {"category": "phishing"}, "cached": false, "gen": gen_b, "ms": 12, "timed_out": false, "retry": false}
    ]);

    // 2. Cached clean check on an allowed query (no score or reason).
    let mut q_cached = common::edge::query("b1", 2, &now_s, "cached-clean.example", None);
    q_cached["profile"] = json!("default");
    q_cached["lookups"] = json!([
        {"provider": "prov_a", "verdict": "clean", "cached": true, "gen": gen_a, "ms": 0, "timed_out": false, "retry": false}
    ]);

    // 3. Missing lookup details: reason names prov_a, while lookups is empty.
    let mut q_missing = common::edge::query("b1", 3, &now_s, "missing-details.example", None);
    q_missing["profile"] = json!("default");
    q_missing["rcode"] = json!("NXDOMAIN");
    q_missing["decision"] = json!("block");
    q_missing["answers"] = json!([]);
    q_missing["reason"] = json!({"step": 4, "kind": "lookup", "provider": "prov_a", "stage": "query"});
    q_missing["lookups"] = json!([]);

    // 4. Multiple entries for the same provider on one query are all preserved in order.
    let mut q_repeat = common::edge::query("b1", 4, &now_s, "multi-entry.example", None);
    q_repeat["profile"] = json!("default");
    q_repeat["lookups"] = json!([
        {"provider": "prov_a", "verdict": "timeout", "cached": false, "gen": gen_a, "ms": 150, "timed_out": true, "retry": true},
        {"provider": "prov_a", "verdict": "clean", "cached": false, "gen": gen_a, "ms": 8, "timed_out": false, "retry": false}
    ]);

    let resp = edge.post_logs(&[q_multi, q_cached, q_missing, q_repeat]).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", resp.text().await.unwrap());

    // Filtering by prov_a returns prov_a's cached clean verdict on multi-outcome.example, not prov_b's block.
    let (st, logs_a) = get(&c, "/logs?lookup_provider=prov_a").await;
    assert_eq!(st, StatusCode::OK, "{logs_a}");
    let items_a = logs_a["items"].as_array().unwrap();
    assert_eq!(items_a.len(), 4, "{logs_a}");

    let by_name = |items: &[Value], name: &str| -> Value {
        items
            .iter()
            .find(|i| i["qname"] == name)
            .unwrap_or_else(|| panic!("missing {name} in {items:?}"))
            .clone()
    };

    let multi_a = by_name(items_a, "multi-outcome.example");
    assert_eq!(multi_a["decision"], "block");
    assert_eq!(multi_a["reason"]["provider"], "prov_b");
    let lookups_a = multi_a["provider_lookups"].as_array().unwrap();
    assert_eq!(lookups_a.len(), 1, "{multi_a}");
    assert_eq!(lookups_a[0]["provider"], "prov_a");
    assert_eq!(lookups_a[0]["verdict"], "clean");
    assert_eq!(lookups_a[0]["source"], "cache");
    assert_eq!(lookups_a[0]["ms"], 0);
    assert!(lookups_a[0]["score"].is_null());
    assert!(lookups_a[0]["reason"].is_null());

    let cached_a = by_name(items_a, "cached-clean.example");
    assert_eq!(cached_a["decision"], "allow");
    let cached_lookups = cached_a["provider_lookups"].as_array().unwrap();
    assert_eq!(cached_lookups.len(), 1, "{cached_a}");
    assert_eq!(cached_lookups[0]["verdict"], "clean");
    assert_eq!(cached_lookups[0]["source"], "cache");

    let missing_a = by_name(items_a, "missing-details.example");
    assert_eq!(missing_a["decision"], "block");
    assert_eq!(missing_a["reason"]["provider"], "prov_a");
    assert!(
        missing_a.get("provider_lookups").is_none(),
        "missing lookup entry must omit provider_lookups: {missing_a}"
    );

    let repeat_a = by_name(items_a, "multi-entry.example");
    let repeat_lookups = repeat_a["provider_lookups"].as_array().unwrap();
    assert_eq!(repeat_lookups.len(), 2, "{repeat_a}");
    assert_eq!(repeat_lookups[0]["verdict"], "timeout");
    assert_eq!(repeat_lookups[0]["timed_out"], json!(true));
    assert_eq!(repeat_lookups[0]["retry"], json!(true));
    assert_eq!(repeat_lookups[1]["verdict"], "clean");
    assert_eq!(repeat_lookups[1]["ms"], 8);

    // Filtering by prov_b returns only prov_b's block verdict with score, reason and detail.
    let (st, logs_b) = get(&c, "/logs?lookup_provider=prov_b").await;
    assert_eq!(st, StatusCode::OK, "{logs_b}");
    let items_b = logs_b["items"].as_array().unwrap();
    assert_eq!(items_b.len(), 1, "{logs_b}");
    let multi_b = &items_b[0];
    assert_eq!(multi_b["qname"], "multi-outcome.example");
    let lookups_b = multi_b["provider_lookups"].as_array().unwrap();
    assert_eq!(lookups_b.len(), 1, "{multi_b}");
    assert_eq!(lookups_b[0]["provider"], "prov_b");
    assert_eq!(lookups_b[0]["verdict"], "block");
    assert_eq!(lookups_b[0]["source"], "provider");
    assert_eq!(lookups_b[0]["ms"], 12);
    assert_eq!(lookups_b[0]["score"], json!(8.5));
    assert_eq!(lookups_b[0]["reason"], "$.risk >= 7");
    assert_eq!(lookups_b[0]["detail"], json!({"category": "phishing"}));

    // Unfiltered GET /logs omits provider_lookups.
    let (st, all_logs) = get(&c, "/logs").await;
    assert_eq!(st, StatusCode::OK, "{all_logs}");
    for item in all_logs["items"].as_array().unwrap() {
        assert!(
            item.get("provider_lookups").is_none(),
            "unfiltered /logs must omit provider_lookups: {item}"
        );
    }

    // GET /logs/{id} returns full lookups and omits provider_lookups.
    let multi_id = multi_a["id"].as_str().unwrap();
    let (st, detail) = get(&c, &format!("/logs/{multi_id}")).await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert!(detail.get("provider_lookups").is_none(), "{detail}");
    assert_eq!(detail["lookups"].as_array().unwrap().len(), 2, "{detail}");
}

/// `GET /lookup-provider-status` summarizes provider health, self-test, alerts, queue, edge
/// sender counts/offline distinction, and flush state in one batched paginated call without
/// per-provider status requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_provider_status_batch_endpoint_and_flush_request_id() {
    use common::edge::FakeEdge;
    use jiff::SignedDuration;
    use std::sync::Arc;

    let c = core().await;
    let r = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-allow", "name": "Allow bundle", "purpose": "allow", "feeds": []}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let mut alpha_def = http_json("p_alpha");
    alpha_def["scope"] = json!({"exclude_bundles": ["b-allow"]});
    for (id, body) in [("p_alpha", alpha_def), ("p_beta", http_json("p_beta"))] {
        let r = ui(&c, Method::POST, "/lookup-providers")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
        let _ = id;
    }
    let r = ui(&c, Method::POST, "/lookup-providers")
        .json(&json!({
            "id": "p_quad9",
            "name": "Quad9 preset",
            "module": "dns",
            "preset": {"id": "quad9", "params": {}},
            "config": {"servers": {"group": "cloudflare"}}
        }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let (st, lp_list) = get(&c, "/lookup-providers").await;
    assert_eq!(st, StatusCode::OK, "{lp_list}");
    let q9_item = lp_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "p_quad9")
        .expect("preset provider in GET /lookup-providers");
    let q9_rule_ids: Vec<&str> = q9_item["config"]["rules"]
        .as_array()
        .expect("effective preset rules in GET /lookup-providers")
        .iter()
        .filter_map(|r| r["id"].as_str())
        .collect();
    assert!(
        q9_rule_ids.contains(&"d0a90000000040008000000000000001"),
        "GET /lookup-providers must include effective preset rule IDs: {q9_rule_ids:?}"
    );
    let r = ui(&c, Method::DELETE, "/lookup-providers/p_quad9")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());

    let r = ui(&c, Method::PUT, "/profiles/default")
        .json(&json!({
            "id": "default",
            "name": "Default",
            "lookup_providers": [
                {"provider": "p_alpha", "timing": "before_answer", "exclude_bundles": ["b-allow"]},
                {"provider": "p_beta", "timing": "after_answer"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());

    let (st, scopes) = get(&c, "/profiles/default/lookup-scopes").await;
    assert_eq!(st, StatusCode::OK, "{scopes}");
    assert_eq!(
        scopes["items"][0]["provider_exclude_bundles"],
        json!(["b-allow"]),
        "{scopes}"
    );
    assert_eq!(
        scopes["items"][0]["attachment_exclude_bundles"],
        json!(["b-allow"]),
        "{scopes}"
    );

    runtime_loaded(&c, |m| {
        m.lookup_providers.contains_key("p_alpha") && m.lookup_providers.contains_key("p_beta")
    })
    .await;

    let edge = FakeEdge::registered(&c, "edge-batch").await;
    let now = c.state.clock.now();
    let now_s = picket_api::time::format_micros(&now);
    let alpha_gen = c.state.config.model().await.unwrap().lookup_providers["p_alpha"]
        .cache_generation
        .clone();

    c.state.edges.hub.update_live(&edge.id, |live| {
        live.last_seen = Some(now);
        live.last_seen_mono = Some(tokio::time::Instant::now());
        live.heartbeat_at = Some(now);
        live.heartbeat = Some(Arc::new(picket_api::session::Heartbeat {
            boot: "b1".into(),
            ts: now,
            metrics: picket_api::session::Metrics {
                lookups: [(
                    "p_alpha".to_owned(),
                    picket_api::session::LookupMetrics {
                        calls: 42,
                        errors: 3,
                        state: picket_api::session::LookupClientState::RateLimited,
                        retry_after_s: Some(45),
                        cache_generation: Some(alpha_gen.clone()),
                        ..Default::default()
                    },
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            },
            ..Default::default()
        }));
    });

    // Seed self-test, queue, verdict, and open alert rows in core.db.
    let self_test_json = json!({
        "at": now_s,
        "trigger": "manual",
        "name": "check.example",
        "expect": "block",
        "result": "pass",
        "verdict": "block"
    })
    .to_string();
    let ts_db = now_s.clone();
    let ts_future = picket_api::time::format_micros(&(now + SignedDuration::from_secs(3600)));
    let gen_db = alpha_gen.clone();
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE lookup_providers SET last_self_test_json = ?1 WHERE id = 'p_alpha'",
                [&self_test_json],
            )?;
            db.execute(
                "INSERT INTO lookup_queue(provider_id, name, reason, first_seen, next_at, context_json)
                 VALUES ('p_alpha', 'q.example', 'after_answer', ?1, ?2, '{}')",
                rusqlite::params![&ts_db, &ts_future],
            )?;
            db.execute(
                "INSERT INTO lookup_verdicts(provider_id, name, verdict, obtained_at, generation, source)
                 VALUES ('p_alpha', 'v.example', 'clean', ?1, ?2, 'core')",
                rusqlite::params![&ts_db, &gen_db],
            )?;
            db.execute(
                "INSERT INTO alerts(type, severity, kind, dedupe_key, title, details_json, first_seen, last_seen, count, state)
                 VALUES ('operational', 'warning', 'lookup_self_test_failed', 'lookup_self_test_failed:p_alpha',
                         'Self-test failed', '{}', ?1, ?1, 1, 'open'),
                        ('operational', 'warning', 'lookup_provider_down', 'lookup_provider_down:p_alpha',
                         'Provider down', '{}', ?1, ?1, 1, 'open'),
                        ('operational', 'warning', 'lookup_provider_auth_failed', 'lookup_provider_auth_failed:p_alpha',
                         'Auth failed', '{}', ?1, ?1, 1, 'open'),
                        ('operational', 'warning', 'lookup_provider_down', 'lookup_provider_down:p_other',
                         'Other provider down', '{}', ?1, ?1, 1, 'open')",
                [&ts_db],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // First page (limit=1) returns p_alpha with next_cursor.
    let (st, page1) = get(&c, "/lookup-provider-status?limit=1").await;
    assert_eq!(st, StatusCode::OK, "{page1}");
    let items1 = page1["items"].as_array().unwrap();
    assert_eq!(items1.len(), 1, "{page1}");
    let alpha = &items1[0];
    assert_eq!(alpha["provider"], "p_alpha");
    assert_eq!(alpha["state"], "rate_limited");
    let expected_retry = picket_api::time::format_micros(&(now + SignedDuration::from_secs(45)));
    assert_eq!(alpha["retry_at"], json!(expected_retry), "{alpha}");
    assert_eq!(alpha["edge_calls"], 42);
    assert_eq!(alpha["edge_errors"], 3);
    assert_eq!(alpha["queue"], 1);
    assert_eq!(alpha["verdicts"], 1);
    assert_eq!(alpha["open_alert_count"], 3, "{alpha}");
    assert!(alpha["open_alert_id"].is_i64(), "{alpha}");
    assert_eq!(alpha["last_self_test"]["result"], "pass");
    assert_eq!(alpha["online_edges"], 1);
    assert_eq!(alpha["offline_edges"], 0);
    assert_eq!(alpha["sync_attached"], json!(true));
    assert_eq!(alpha["flush_state"], "confirmed");
    let cursor = page1["next_cursor"].as_str().expect("next_cursor expected");

    // Second page returns p_beta with null next_cursor and no leaked alerts from p_alpha / p_other.
    let (st, page2) = get(&c, &format!("/lookup-provider-status?limit=1&cursor={cursor}")).await;
    assert_eq!(st, StatusCode::OK, "{page2}");
    let items2 = page2["items"].as_array().unwrap();
    assert_eq!(items2.len(), 1, "{page2}");
    assert_eq!(items2[0]["provider"], "p_beta");
    assert_eq!(items2[0]["state"], "active");
    assert_eq!(items2[0]["open_alert_count"], 0, "{page2}");
    assert!(items2[0]["open_alert_id"].is_null(), "{page2}");
    assert!(items2[0]["retry_at"].is_null(), "{page2}");
    assert!(items2[0]["paused_until"].is_null(), "{page2}");
    assert_eq!(items2[0]["sync_attached"], json!(false));
    assert_eq!(items2[0]["online_edges"], 0);
    assert_eq!(items2[0]["offline_edges"], 0);
    assert!(page2["next_cursor"].is_null(), "{page2}");

    // Bad cursor returns 400.
    let (st, _) = get(&c, "/lookup-provider-status?cursor=%%%").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Individual edge flush marks both detailed status and batch summary pending with request_id.
    let r = ui(&c, Method::POST, &format!("/edges/{}/flush", edge.id))
        .json(&json!({"provider": "p_alpha"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    let flush_resp: Value = r.json().await.unwrap();
    let req_id = flush_resp["request_id"].as_str().unwrap().to_string();

    let (_, detail_pending) = get(&c, "/lookup-providers/p_alpha/status").await;
    assert_eq!(detail_pending["flush_state"], "pending", "{detail_pending}");
    assert_eq!(detail_pending["flush_history"][0]["request_id"], req_id);
    assert_eq!(detail_pending["flush_history"][0]["confirmed"], json!(false));

    let (_, batch_pending) = get(&c, "/lookup-provider-status").await;
    let alpha_pending = batch_pending["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["provider"] == "p_alpha")
        .unwrap();
    assert_eq!(alpha_pending["flush_state"], "pending", "{alpha_pending}");

    // Edge acknowledges flush -> both status endpoints report confirmed.
    c.state.edges.hub.update_live(&edge.id, |live| {
        live.applied
            .flush_lookups
            .insert("p_alpha".to_owned(), req_id.clone());
    });
    let (_, detail_done) = get(&c, "/lookup-providers/p_alpha/status").await;
    assert_eq!(detail_done["flush_state"], "confirmed", "{detail_done}");
    assert_eq!(detail_done["flush_history"][0]["request_id"], req_id);
    assert_eq!(detail_done["flush_history"][0]["confirmed"], json!(true));

    // Age the edge's heartbeat past the 90s offline threshold -> online_edges=0, offline_edges=1.
    let stale_ts = now - SignedDuration::from_secs(120);
    c.state.edges.hub.update_live(&edge.id, |live| {
        live.last_seen = Some(stale_ts);
        live.last_seen_mono = None;
        live.heartbeat_at = Some(stale_ts);
        if let Some(hb) = &live.heartbeat {
            let mut aged = (**hb).clone();
            aged.ts = stale_ts;
            live.heartbeat = Some(Arc::new(aged));
        }
    });
    let (_, batch_offline) = get(&c, "/lookup-provider-status").await;
    let alpha_offline = batch_offline["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["provider"] == "p_alpha")
        .unwrap();
    assert_eq!(alpha_offline["online_edges"], 0, "{alpha_offline}");
    assert_eq!(alpha_offline["offline_edges"], 1, "{alpha_offline}");
    assert_eq!(alpha_offline["sync_attached"], json!(true), "{alpha_offline}");
    assert_eq!(alpha_offline["flush_state"], "confirmed", "{alpha_offline}");
}

/// `GET /logs` and `GET /logs/totals` distinguish inline, recorded background, and no-lookup
/// queries across providers (including deleted providers, late trace results, missing traces,
/// pagination, and post-expiry behavior without fabricating verdicts from `lookup_verdicts`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_timing_and_background_trace_filtering_in_logs_and_totals() {
    use common::edge::FakeEdge;
    use jiff::SignedDuration;

    let c = core().await;
    for id in ["prov_inline", "prov_bg", "prov_deleted"] {
        let r = ui(&c, Method::POST, "/lookup-providers")
            .json(&http_json(id))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    }
    runtime_loaded(&c, |m| m.lookup_providers.contains_key("prov_deleted")).await;

    let edge = FakeEdge::registered(&c, "edge-trace").await;
    let base = c.state.clock.now();
    let ts_at =
        |offset_s: i64| picket_api::time::format_micros(&(base - SignedDuration::from_secs(offset_s)));

    let bg_gen = c.state.config.model().await.unwrap().lookup_providers["prov_bg"]
        .cache_generation
        .clone();
    let del_gen = c.state.config.model().await.unwrap().lookup_providers["prov_deleted"]
        .cache_generation
        .clone();
    let inline_gen = "00000000000000i1";

    let trace_blob = json!({
        "truncated": false,
        "spans": [
            {"id": 0, "operation": "provider", "source": "prov_inline", "outcome": "clean", "start_us": 100, "duration_us": 300}
        ]
    });

    let make_traced = |seq: u64, offset_s: i64, name: &str| {
        let mut q = common::edge::query("b1", seq, &ts_at(offset_s), name, None);
        q["profile"] = json!("default");
        q["us"] = json!({"total": 1200, "trace": trace_blob});
        q
    };

    // 1. Inline-only (traced).
    let mut q1 = make_traced(1, 60, "inline-only.example");
    q1["lookups"] = json!([
        {"provider": "prov_inline", "verdict": "clean", "cached": false, "gen": inline_gen, "ms": 5, "timed_out": false, "retry": false}
    ]);

    // 2. Background-only (traced), checked by prov_bg (initially pending, then block) and prov_deleted.
    let q2 = make_traced(2, 50, "bg-only.example");

    // 3. Mixed inline + background (traced): prov_inline inline, prov_bg cached_clean background.
    let mut q3 = make_traced(3, 40, "mixed.example");
    q3["lookups"] = json!([
        {"provider": "prov_inline", "verdict": "clean", "cached": true, "gen": inline_gen, "ms": 1, "timed_out": false, "retry": false}
    ]);

    // 4. Traced with zero lookups.
    let q4 = make_traced(4, 30, "traced-none.example");

    // 5. Untraced (no trace captured) with zero inline lookups.
    let mut q5 = common::edge::query("b1", 5, &ts_at(20), "untraced-none.example", None);
    q5["profile"] = json!("default");

    // 6. Traced query whose background trace later expires (cache still holds a verdict, must NOT fabricate).
    let q6 = make_traced(6, 10, "bg-expired.example");

    // 7. Untraced query that nevertheless has a stale lookup_trace_queries row: trace gating must exclude it.
    let mut q7 = common::edge::query("b1", 7, &ts_at(5), "untraced-with-row.example", None);
    q7["profile"] = json!("default");

    // 8. Background-traced query in the previous hour partition to exercise hour bucketing.
    let q8 = make_traced(8, 3700, "prev-hour-bg.example");

    let resp = edge.post_logs(&[q1, q2, q3, q4, q5, q6, q7, q8]).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", resp.text().await.unwrap());

    // Seed background waterfall rows in core.db.
    let ts2 = ts_at(50);
    let ts2_future = picket_api::time::format_micros(&(base + SignedDuration::from_secs(3600)));
    let ts3 = ts_at(40);
    let ts6 = ts_at(10);
    let ts7 = ts_at(5);
    let ts8 = ts_at(3700);
    let bg_gen_db = bg_gen.clone();
    let del_gen_db = del_gen.clone();
    let edge_id_db = edge.id.clone();
    let q2_ctx = json!({
        "need": {"kind": "after_answer", "due_at": ts2_future},
        "version": 1,
        "trace_through": 0
    })
    .to_string();
    c.state
        .db
        .write(move |db| {
            // q2: prov_bg queued (pending, scheduled in the future so the worker doesn't race to pop it),
            // prov_deleted immediate cached_clean.
            db.execute(
                "INSERT INTO lookup_queue(provider_id, name, reason, first_seen, next_at, context_json, trace_key)
                 VALUES ('prov_bg', 'bg-only.example', 'after_answer', ?1, ?2, ?3, 'work-q2')",
                rusqlite::params![&ts2, &ts2_future, &q2_ctx],
            )?;
            db.execute(
                "INSERT INTO lookup_trace_queries(edge, boot, seq, provider, query_ts, clock_id, queued_us, work, generation, version, shared, immediate)
                 VALUES (?1, 'b1', 2, 'prov_bg', ?2, 'ep1', 100, 'work-q2', ?3, 1, 0, NULL)",
                rusqlite::params![&edge_id_db, &ts2, &bg_gen_db],
            )?;
            db.execute(
                "INSERT INTO lookup_trace_queries(edge, boot, seq, provider, query_ts, clock_id, queued_us, work, generation, version, shared, immediate)
                 VALUES (?1, 'b1', 2, 'prov_deleted', ?2, 'ep1', 110, NULL, ?3, 0, 0, 'cached_clean')",
                rusqlite::params![&edge_id_db, &ts2, &del_gen_db],
            )?;
            // q3: prov_bg immediate cached_clean.
            db.execute(
                "INSERT INTO lookup_trace_queries(edge, boot, seq, provider, query_ts, clock_id, queued_us, work, generation, version, shared, immediate)
                 VALUES (?1, 'b1', 3, 'prov_bg', ?2, 'ep1', 200, NULL, ?3, 0, 0, 'cached_clean')",
                rusqlite::params![&edge_id_db, &ts3, &bg_gen_db],
            )?;
            // q6: recorded verdict in lookup_verdicts cache, but NO lookup_trace_queries (simulating post-expiry).
            db.execute(
                "INSERT INTO lookup_verdicts(provider_id, name, verdict, obtained_at, generation, source)
                 VALUES ('prov_bg', 'bg-expired.example', 'block', ?1, ?2, 'core')",
                rusqlite::params![&ts6, &bg_gen_db],
            )?;
            // q7: untraced query with a lookup_trace_queries row — trace gating must keep it out of background matches.
            db.execute(
                "INSERT INTO lookup_trace_queries(edge, boot, seq, provider, query_ts, clock_id, queued_us, work, generation, version, shared, immediate)
                 VALUES (?1, 'b1', 7, 'prov_bg', ?2, 'ep1', 250, NULL, ?3, 0, 0, 'cached_clean')",
                rusqlite::params![&edge_id_db, &ts7, &bg_gen_db],
            )?;
            // q8: background trace in the previous hour partition.
            db.execute(
                "INSERT INTO lookup_trace_queries(edge, boot, seq, provider, query_ts, clock_id, queued_us, work, generation, version, shared, immediate)
                 VALUES (?1, 'b1', 8, 'prov_bg', ?2, 'ep1', 300, NULL, ?3, 0, 0, 'cached_clean')",
                rusqlite::params![&edge_id_db, &ts8, &bg_gen_db],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // Delete prov_deleted; historical background trace must remain queryable by its ID.
    let r = ui(&c, Method::DELETE, "/lookup-providers/prov_deleted")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());

    let names_of = |page: &Value| -> Vec<String> {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["qname"].as_str().unwrap().to_owned())
            .collect()
    };

    // 1. Background-only provider filter returns q3, q2, and previous-hour q8 (excluding untraced q7).
    let (st, bg_logs) = get(&c, "/logs?lookup_provider=prov_bg").await;
    assert_eq!(st, StatusCode::OK, "{bg_logs}");
    assert_eq!(
        names_of(&bg_logs),
        vec!["mixed.example", "bg-only.example", "prev-hour-bg.example"]
    );
    let q2_row = &bg_logs["items"][1];
    assert_eq!(q2_row["has_trace"], json!(true));
    assert_eq!(q2_row["has_background_lookups"], json!(true));
    assert!(q2_row.get("has_inline_lookups").is_none());
    assert_eq!(q2_row["provider_async_lookups"][0]["outcome"], "pending");
    let q3_row = &bg_logs["items"][0];
    assert_eq!(q3_row["has_inline_lookups"], json!(true));
    assert_eq!(q3_row["has_background_lookups"], json!(true));
    assert_eq!(q3_row["provider_async_lookups"][0]["outcome"], "cached_clean");
    let q8_row = &bg_logs["items"][2];
    assert_eq!(q8_row["has_trace"], json!(true));
    assert_eq!(q8_row["has_background_lookups"], json!(true));

    let (st, bg_totals) = get(&c, "/logs/totals?lookup_provider=prov_bg").await;
    assert_eq!(st, StatusCode::OK, "{bg_totals}");
    assert_eq!(bg_totals["total"], 3);
    assert_eq!(bg_totals["traced"], 3);

    // Unfiltered /logs populates has_background_lookups on traced background rows and leaves untraced q7 unset.
    let (st, all_logs) = get(&c, "/logs").await;
    assert_eq!(st, StatusCode::OK, "{all_logs}");
    let row_by_qname = |name: &str| {
        all_logs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["qname"] == name)
            .unwrap_or_else(|| panic!("missing row {name}: {all_logs}"))
    };
    assert_eq!(
        row_by_qname("bg-only.example")["has_background_lookups"],
        json!(true)
    );
    assert_eq!(
        row_by_qname("prev-hour-bg.example")["has_background_lookups"],
        json!(true)
    );
    assert!(
        row_by_qname("untraced-with-row.example")
            .get("has_background_lookups")
            .is_none()
    );
    assert!(
        row_by_qname("inline-only.example")
            .get("has_background_lookups")
            .is_none()
    );

    // Detail endpoint agrees with list on has_trace and has_background_lookups.
    let q2_id = q2_row["id"].as_str().unwrap();
    let (st, q2_detail) = get(&c, &format!("/logs/{q2_id}")).await;
    assert_eq!(st, StatusCode::OK, "{q2_detail}");
    assert_eq!(q2_detail["has_trace"], json!(true), "{q2_detail}");
    assert_eq!(q2_detail["has_background_lookups"], json!(true), "{q2_detail}");

    // 2. Late trace completion updates q2 from pending -> block without changing query decision.
    let ts2_done = ts_at(45);
    let bg_gen_done = bg_gen.clone();
    c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO lookup_trace_results(work, generation, after_version, through_version, clock_id, start_us, end_us, settled_us, attempts, outcome, joined, recorded_at)
                 VALUES ('work-q2', ?1, 0, 1, 'ep1', 150, 900, 920, 1, 'block', 0, ?2)",
                rusqlite::params![&bg_gen_done, &ts2_done],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let (st, bg_logs_after) = get(&c, "/logs?lookup_provider=prov_bg&lookup_timing=background").await;
    assert_eq!(st, StatusCode::OK, "{bg_logs_after}");
    assert_eq!(
        names_of(&bg_logs_after),
        vec!["mixed.example", "bg-only.example", "prev-hour-bg.example"]
    );
    assert_eq!(bg_logs_after["items"][1]["decision"], "allow");
    assert_eq!(
        bg_logs_after["items"][1]["provider_async_lookups"][0]["outcome"],
        "block"
    );
    assert_eq!(
        bg_logs_after["items"][1]["provider_async_lookups"][0]["prior_failures"],
        1
    );

    // Provider + lookup_timing=none matches queries that had neither inline nor background lookup for that provider,
    // and list + totals agree.
    let (st, bg_none) = get(&c, "/logs?lookup_provider=prov_bg&lookup_timing=none").await;
    assert_eq!(st, StatusCode::OK, "{bg_none}");
    assert_eq!(
        names_of(&bg_none),
        vec![
            "untraced-with-row.example",
            "bg-expired.example",
            "untraced-none.example",
            "traced-none.example",
            "inline-only.example"
        ]
    );
    let (st, bg_none_tot) = get(&c, "/logs/totals?lookup_provider=prov_bg&lookup_timing=none").await;
    assert_eq!(st, StatusCode::OK, "{bg_none_tot}");
    assert_eq!(bg_none_tot["total"], 5, "{bg_none_tot}");
    assert_eq!(bg_none_tot["traced"], 3, "{bg_none_tot}");

    // Several providers: the records any of them checked, each with the background spans of those named.
    let (st, both) = get(&c, "/logs?lookup_provider=prov_deleted,prov_inline").await;
    assert_eq!(st, StatusCode::OK, "{both}");
    assert_eq!(
        names_of(&both),
        ["mixed.example", "bg-only.example", "inline-only.example"].map(String::from)
    );
    for (query, total) in [
        ("lookup_provider=prov_bg,prov_deleted", 3),
        ("lookup_provider=prov_deleted,prov_inline", 3),
        (
            "lookup_provider=prov_deleted,prov_inline&lookup_timing=background",
            1,
        ),
        ("lookup_provider=prov_deleted,prov_inline&lookup_timing=inline", 2),
        ("lookup_provider=prov_deleted,prov_inline&lookup_timing=none", 5),
        (
            "lookup_provider=prov_bg,prov_deleted,prov_inline&lookup_timing=none",
            4,
        ),
    ] {
        let (st, page) = get(&c, &format!("/logs?{query}")).await;
        assert_eq!(st, StatusCode::OK, "{query}: {page}");
        assert_eq!(names_of(&page).len(), total, "{query}: {page}");
        let (_, t) = get(&c, &format!("/logs/totals?{query}")).await;
        assert_eq!(t["total"], total, "{query}: {t}");
    }
    let (_, two) = get(
        &c,
        "/logs?lookup_provider=prov_bg,prov_deleted&qname=bg-only.example",
    )
    .await;
    let mut spans: Vec<&str> = two["items"][0]["provider_async_lookups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["provider"].as_str().unwrap())
        .collect();
    spans.sort_unstable();
    assert_eq!(spans, ["prov_bg", "prov_deleted"]);

    // 3. Provider + inline returns 0 for prov_bg, and q3 + q1 for prov_inline.
    let (st, bg_inline) = get(&c, "/logs?lookup_provider=prov_bg&lookup_timing=inline").await;
    assert_eq!(st, StatusCode::OK, "{bg_inline}");
    assert!(names_of(&bg_inline).is_empty());
    let (_, bg_inline_tot) = get(&c, "/logs/totals?lookup_provider=prov_bg&lookup_timing=inline").await;
    assert_eq!(bg_inline_tot["total"], 0);

    let (st, in_logs) = get(&c, "/logs?lookup_timing=inline").await;
    assert_eq!(st, StatusCode::OK, "{in_logs}");
    assert_eq!(names_of(&in_logs), vec!["mixed.example", "inline-only.example"]);
    let (_, in_tot) = get(&c, "/logs/totals?lookup_timing=inline").await;
    assert_eq!(in_tot["total"], 2);
    assert_eq!(in_tot["traced"], 2);

    // 4. Deleted provider remains searchable via its recorded background trace.
    let (st, del_logs) = get(&c, "/logs?lookup_provider=prov_deleted").await;
    assert_eq!(st, StatusCode::OK, "{del_logs}");
    assert_eq!(names_of(&del_logs), vec!["bg-only.example"]);
    assert_eq!(
        del_logs["items"][0]["provider_async_lookups"][0]["outcome"],
        "cached_clean"
    );

    // 5. lookup_timing=none returns q7 (untraced with stale row), q6 (expired trace), q5 (untraced), and q4 (traced-none);
    //    totals.traced=2 distinguishes traced absence (q4, q6) from missing traces (q5, q7).
    let (st, none_logs) = get(&c, "/logs?lookup_timing=none").await;
    assert_eq!(st, StatusCode::OK, "{none_logs}");
    assert_eq!(
        names_of(&none_logs),
        vec![
            "untraced-with-row.example",
            "bg-expired.example",
            "untraced-none.example",
            "traced-none.example"
        ]
    );
    assert!(none_logs["items"][0].get("has_trace").is_none());
    assert_eq!(none_logs["items"][1]["has_trace"], json!(true));
    assert!(none_logs["items"][2].get("has_trace").is_none());
    assert_eq!(none_logs["items"][3]["has_trace"], json!(true));
    let (_, none_tot) = get(&c, "/logs/totals?lookup_timing=none").await;
    assert_eq!(none_tot["total"], 4, "{none_tot}");
    assert_eq!(none_tot["traced"], 2, "{none_tot}");

    // 6. Cursor pagination under lookup_timing=background returns every page across hours without drops.
    let (st, p1) = get(&c, "/logs?lookup_timing=background&limit=1").await;
    assert_eq!(st, StatusCode::OK, "{p1}");
    assert_eq!(names_of(&p1), vec!["mixed.example"]);
    let cur = p1["next_cursor"].as_str().expect("cursor expected");
    let (st, p2) = get(
        &c,
        &format!("/logs?lookup_timing=background&limit=1&cursor={cur}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p2}");
    assert_eq!(names_of(&p2), vec!["bg-only.example"]);
    let cur2 = p2["next_cursor"].as_str().expect("second cursor expected");
    let (st, p3) = get(
        &c,
        &format!("/logs?lookup_timing=background&limit=1&cursor={cur2}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p3}");
    assert_eq!(names_of(&p3), vec!["prev-hour-bg.example"]);
    assert!(p3["next_cursor"].is_null(), "{p3}");

    // 7. Invalid or empty lookup_timing returns 400 on both /logs and /logs/totals.
    for bad in ["invalid", ""] {
        let (st, _) = get(&c, &format!("/logs?lookup_timing={bad}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "lookup_timing={bad:?}");
        let (st, _) = get(&c, &format!("/logs/totals?lookup_timing={bad}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "totals lookup_timing={bad:?}");
    }
}
