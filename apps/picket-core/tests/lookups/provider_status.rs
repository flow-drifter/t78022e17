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
        .json(&json!({"kind": "lookups", "provider": "sync1"}))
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
