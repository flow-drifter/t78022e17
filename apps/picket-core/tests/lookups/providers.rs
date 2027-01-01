//! Lookup providers as the UI and alerts show them: self-tests, status and errors,
//! `lookup_provider_down`, call durations, the UI endpoints and a new resolver.

use super::*;

use picket_core::clock::far_away_schedule;

/// Self-tests (providers.md §4; build-and-test.md §5 "Lookup self-tests"): a wrong verdict is
/// tested again; a second wrong verdict raises `lookup_self_test_failed` with the answer's detail
/// and the flush action; an error while it is raised keeps it raised; the next pass resolves it.
/// Test now runs through the API; the last result is kept on the provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn self_tests_raise_on_two_wrong_verdicts_and_resolve() {
    let mode = Arc::new(AtomicU8::new(0));
    let m2 = mode.clone();
    let module = ScriptedModule::with_self_test(
        "http_json",
        SelfTest {
            name: "malware.testcategory.example".into(),
            expect: Expect::Block,
            cron: far_away_schedule(),
        },
        move |_cfg, _name, _n| {
            let m = m2.load(Ordering::SeqCst);
            Box::pin(async move {
                match m {
                    0 => Ok(Answer {
                        verdict: Verdict::Clean,
                        detail: Some(json!({"rule": "none"})),
                    }),
                    1 => Err(LookupError::Failed(anyhow::anyhow!("connection reset"))),
                    _ => Ok(Answer {
                        verdict: Verdict::Block {
                            score: None,
                            reason: "malware".into(),
                        },
                        detail: None,
                    }),
                }
            })
        },
    );
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        module,
    )
    .await;
    let test = || async {
        let r = common::bundles::ui(&s.c, Method::POST, "/lookup-providers/q9/test")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        r.json::<Value>().await.unwrap()
    };
    let key = "lookup_self_test_failed:q9";
    let open = || async {
        s.c.state
            .alerts
            .get_by_key(key)
            .await
            .unwrap()
            .is_some_and(|a| a.state == picket_core::alerts::AlertState::Open)
    };
    // The save-time run may come first; start from a known state with two manual runs.
    let v = test().await;
    assert_eq!(v["result"], "wrong");
    let v = test().await;
    assert_eq!(v["result"], "wrong");
    assert_eq!(v["state"], "failing");
    assert!(open().await, "two wrong verdicts raise the alert");
    let a = s.c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!(a.details["detail"]["rule"], "none");
    assert_eq!(a.details["flush"]["action"], "lookup-providers/q9/flush");
    // An error isn't a pass: the alert stays.
    mode.store(1, Ordering::SeqCst);
    let v = test().await;
    assert_eq!(v["result"], "error");
    assert_eq!(v["state"], "failing");
    assert!(open().await);
    // A pass resolves it.
    mode.store(2, Ordering::SeqCst);
    let v = test().await;
    assert_eq!(v["result"], "pass");
    assert!(!open().await);
    let st: Value = common::bundles::get(&s.c, "/lookup-providers/q9/status").await.1;
    assert_eq!(st["last_self_test"]["result"], "pass");
    assert_eq!(st["self_test"]["name"], "malware.testcategory.example");
    // A self-test's result is never cached or stored as a verdict.
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await, 0);
}

/// #148: a self-test whose call fails shows `error` with the failure's reason at once and is
/// tested again 5 min later; Test now confirms sooner, and a second failure raises
/// `lookup_self_test_failed` with the reason (no flush action: an error cached no verdicts); the
/// next pass resolves it. A wrong verdict confirmed by a failed call offers the flush: the wrong
/// verdict may be cached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn self_test_errors_show_their_reason_and_alert_when_confirmed() {
    let fail = Arc::new(AtomicU8::new(0));
    let f2 = fail.clone();
    let module = ScriptedModule::with_self_test(
        "http_json",
        SelfTest {
            name: "malware.testcategory.example".into(),
            expect: Expect::Block,
            cron: far_away_schedule(),
        },
        move |_cfg, _name, _n| {
            // 0: the expected Block; 1: the call fails; 2: a wrong verdict (Clean).
            let mode = f2.load(Ordering::SeqCst);
            Box::pin(async move {
                match mode {
                    1 => Err(LookupError::Failed(anyhow::anyhow!("Network is unreachable"))),
                    2 => Ok(Answer {
                        verdict: Verdict::Clean,
                        detail: None,
                    }),
                    _ => Ok(Answer {
                        verdict: Verdict::Block {
                            score: None,
                            reason: "malware".into(),
                        },
                        detail: None,
                    }),
                }
            })
        },
    );
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        module,
    )
    .await;
    // The save-time run passes before the provider starts failing.
    wait_for("the save-time self-test", 10, || async {
        let st: Value = common::bundles::get(&s.c, "/lookup-providers/q9/status").await.1;
        st["last_self_test"]["trigger"] == "save"
    })
    .await;
    fail.store(1, Ordering::SeqCst);
    let test = || async {
        let r = common::bundles::ui(&s.c, Method::POST, "/lookup-providers/q9/test")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        r.json::<Value>().await.unwrap()
    };
    let key = "lookup_self_test_failed:q9";
    let alert = || async { s.c.state.alerts.get_by_key(key).await.unwrap() };

    let before = jiff::Timestamp::now();
    let v = test().await;
    assert_eq!(v["result"], "error", "{v}");
    assert!(
        v["why"].as_str().unwrap().contains("Network is unreachable"),
        "{v}"
    );
    assert_eq!(v["state"], "suspect");
    let next: jiff::Timestamp = v["next_at"].as_str().unwrap().parse().unwrap();
    let wait = next.duration_since(before);
    assert!(
        wait >= jiff::SignedDuration::from_secs(290) && wait <= jiff::SignedDuration::from_secs(310),
        "the confirmation runs 5 min later: {wait:?}"
    );
    assert!(alert().await.is_none(), "one error raises nothing");
    let st: Value = common::bundles::get(&s.c, "/lookup-providers/q9/status").await.1;
    assert_eq!(st["last_self_test"]["result"], "error");
    assert!(
        st["last_self_test"]["why"]
            .as_str()
            .unwrap()
            .contains("Network is unreachable")
    );

    // Test now confirms it: the alert, with the reason.
    let v = test().await;
    assert_eq!(
        (v["result"].as_str(), v["state"].as_str()),
        (Some("error"), Some("failing"))
    );
    let a = alert().await.expect("raised");
    assert_eq!(a.state, picket_core::alerts::AlertState::Open);
    assert!(a.title.contains("Network is unreachable"), "{}", a.title);
    assert_eq!(a.details["result"], "error");
    assert!(
        a.details["why"]
            .as_str()
            .unwrap()
            .contains("Network is unreachable")
    );
    assert!(a.details.get("flush").is_none(), "{}", a.details);

    // A wrong verdict later in the same incident adds the action without raising the alert again.
    fail.store(2, Ordering::SeqCst);
    assert_eq!(test().await["result"], "wrong");
    let updated = alert().await.unwrap();
    assert_eq!(updated.id, a.id);
    assert_eq!(updated.count, a.count);
    assert_eq!(updated.title, a.title);
    assert_eq!(updated.details["why"], a.details["why"]);
    assert_eq!(updated.details["flush"]["action"], "lookup-providers/q9/flush");

    // The next pass resolves it.
    fail.store(0, Ordering::SeqCst);
    let v = test().await;
    assert_eq!(
        (v["result"].as_str(), v["state"].as_str()),
        (Some("pass"), Some("ok"))
    );
    let recovered = alert().await.unwrap();
    assert_eq!(recovered.state, picket_core::alerts::AlertState::Resolved);
    assert_eq!(recovered.details["flush"], updated.details["flush"]);

    // A new error-only incident starts without a flush action. A manual resolution keeps the
    // action for a wrong verdict in this incident, even after the provider passes again.
    fail.store(1, Ordering::SeqCst);
    test().await;
    test().await;
    let reopened = alert().await.unwrap();
    assert_eq!(reopened.state, picket_core::alerts::AlertState::Open);
    assert!(reopened.details.get("flush").is_none());
    fail.store(2, Ordering::SeqCst);
    test().await;
    let resolved = s.c.state.alerts.resolve_id(reopened.id).await.unwrap();
    assert_eq!(resolved.details["flush"]["action"], "lookup-providers/q9/flush");
    fail.store(0, Ordering::SeqCst);
    test().await;
    assert_eq!(alert().await.unwrap().details["flush"], resolved.details["flush"]);

    // A wrong verdict, then a failed call: confirmed, with the flush (the wrong verdict may be
    // cached) and a title that says both.
    fail.store(2, Ordering::SeqCst);
    let v = test().await;
    assert_eq!(
        (v["result"].as_str(), v["state"].as_str()),
        (Some("wrong"), Some("suspect"))
    );
    fail.store(1, Ordering::SeqCst);
    let v = test().await;
    assert_eq!(
        (v["result"].as_str(), v["state"].as_str()),
        (Some("error"), Some("failing"))
    );
    let a = alert().await.unwrap();
    assert_eq!(a.state, picket_core::alerts::AlertState::Open);
    assert_eq!(
        a.details["flush"]["action"], "lookup-providers/q9/flush",
        "{}",
        a.details
    );
    assert!(
        a.title.contains("a wrong verdict, then a failed call"),
        "{}",
        a.title
    );
    fail.store(0, Ordering::SeqCst);
    let v = test().await;
    assert_eq!(v["result"], "pass");
    assert_eq!(v["wrong_since_pass"], false, "a pass clears it");
}

/// The UI endpoints (api.md §7, core.md §12): modules with schemas and presets, what a
/// draft inherits from a preset (nothing changes), status, temporary allows with their revoke state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ui_endpoints() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    let (st, mods) = common::bundles::get(&s.c, "/lookup-modules").await;
    assert_eq!(st, 200);
    let dns = mods
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "dns")
        .unwrap();
    let presets: Vec<&str> = dns["presets"]
        .as_array()
        .unwrap()
        .iter()
        .inspect(|p| assert!(!p["description"].as_str().unwrap().is_empty(), "{p}"))
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(presets, ["quad9", "cloudflare-security", "nextdns"]);
    assert!(dns["config_schema"].is_object());
    let changes_before: i64 = q(&s.c, "SELECT count(*) FROM config_changes").await;
    let resolve = |preset: &str| {
        common::bundles::ui(&s.c, Method::POST, "/lookup-modules/dns/resolve")
            .json(&json!({"preset": {"id": preset, "params": {}}}))
            .send()
    };
    let r = resolve("quad9").await.unwrap();
    assert_eq!(r.status(), 200);
    let view: Value = r.json().await.unwrap();
    assert_eq!(view["provenance"]["config.rules"]["source"], "preset", "{view}");
    let r = resolve("nope").await.unwrap();
    assert_eq!(r.status(), 200);
    let view: Value = r.json().await.unwrap();
    assert!(view["preset_problem"].is_string(), "{view}");
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM config_changes").await,
        changes_before,
        "changes nothing"
    );
    // Status.
    s.post(vec![s.query("bad.status.example")]).await;
    // L16: the call count moves before the item's row goes; wait for both.
    wait_for("the lookup to settle", 20, || async {
        s.module.calls() == 1 && q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    let (st, v) = common::bundles::get(&s.c, "/lookup-providers/q9/status").await;
    assert_eq!(st, 200);
    assert_eq!(v["breaker"], "closed");
    assert_eq!(v["calls"], 1);
    assert_eq!(v["queue"], 0);
    assert_eq!(
        common::bundles::get(&s.c, "/lookup-providers/nope/status")
            .await
            .0,
        404
    );
    // Temporary allows from the edge's log, with a revoke pending.
    s.post(vec![json!({"t": "allow", "ts": now_ts(), "boot": "b1", "seq": s.next(), "action": "created",
        "allow_id": "a-1", "source_addr": "192.168.1.140", "device": "emma-tablet", "kind": "dns",
        "target": "ads.example.com", "expires_at": ts_at(Timestamp::now() + jiff::SignedDuration::from_hours(1)), "via": "extension"})])
        .await;
    let r = common::bundles::ui(
        &s.c,
        Method::POST,
        &format!("/edges/{}/allows/a-1/revoke", s.edge.id),
    )
    .json(&json!({}))
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), 200);
    let (st, v) = common::bundles::get(&s.c, "/temp-allows").await;
    assert_eq!(st, 200);
    let a = &v["items"][0];
    assert_eq!(a["allow_id"], "a-1");
    assert_eq!(a["state"], "active");
    assert_eq!(a["revoke_pending"], true);
    assert_eq!(a["target"], "ads.example.com");
    let (_, v) = common::bundles::get(&s.c, "/temp-allows?state=recent").await;
    assert!(v["items"].as_array().unwrap().is_empty());
}

/// L9 — README §2 "Settings reach their user"; core.md §11: a new `resolver` reaches the
/// existing lookup clients' connection options. #11: it names a shared upstream group, and an
/// edit to one of the group's upstreams reaches them too, with no change to the setting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_resolver_reaches_existing_lookup_clients() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    assert!(s.c.state.lookups.http_options().resolver.is_none());
    let send = |method: Method, path: &str, body: Value| {
        let req = common::bundles::ui(&s.c, method, path).json(&body);
        async move {
            let r = req.send().await.unwrap();
            assert!(r.status().is_success(), "{:?}", r.text().await);
        }
    };
    let up = |ip: &str| json!({"id": "r1", "name": "r1", "protocol": "dot", "ip": ip, "port": 853, "tls_host": "dns.example", "operator": "example"});
    send(Method::POST, "/upstreams", up("192.0.2.53")).await;
    send(
        Method::POST,
        "/upstream-groups",
        json!({"id": "core", "name": "Core", "upstreams": ["r1"]}),
    )
    .await;
    send(Method::PUT, "/settings", json!({"resolver": {"group": "core"}})).await;
    let member_ip = |ip: &'static str| {
        let st = s.c.state.clone();
        move || {
            let st = st.clone();
            async move {
                st.lookups.http_options().resolver.as_ref().is_some_and(|g| {
                    g.id == "core" && g.members.len() == 1 && g.members[0].ip.to_string() == ip
                })
            }
        }
    };
    wait_for(
        "the new resolver in the lookup clients' options",
        10,
        member_ip("192.0.2.53"),
    )
    .await;
    send(Method::PUT, "/upstreams/r1", up("192.0.2.54")).await;
    wait_for(
        "the edited upstream in the lookup clients' options",
        10,
        member_ip("192.0.2.54"),
    )
    .await;
}

/// L11 — api.md §7 paging: a state filter fills each page and keeps a cursor while matching rows
/// remain, however many rows of another state come first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn temp_allows_pages_with_a_state_filter() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    let now = Timestamp::now();
    let allow = |id: String, created: Timestamp, expires: Timestamp, seq: u64| {
        json!({"t": "allow", "ts": ts_at(created), "boot": "b1", "seq": seq, "action": "created",
            "allow_id": id, "source_addr": "192.168.1.140", "kind": "dns", "target": "x.example.org",
            "expires_at": ts_at(expires), "via": "extension"})
    };
    let mut rows = vec![allow(
        "old-active".into(),
        now - jiff::SignedDuration::from_mins(20),
        now + jiff::SignedDuration::from_hours(1),
        s.next(),
    )];
    for i in 0..9 {
        rows.push(allow(
            format!("expired-{i}"),
            now - jiff::SignedDuration::from_mins(10) + jiff::SignedDuration::from_secs(i),
            now - jiff::SignedDuration::from_mins(5),
            s.next(),
        ));
    }
    s.post(rows).await;
    let (st, body) = common::bundles::get(&s.c, "/temp-allows?state=active&limit=1").await;
    assert_eq!(st, 200);
    assert_eq!(body["items"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["items"][0]["allow_id"], "old-active");
    // Every ended one, two per page.
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let path = match &cursor {
            Some(c) => format!("/temp-allows?state=recent&limit=2&cursor={c}"),
            None => "/temp-allows?state=recent&limit=2".into(),
        };
        let (st, body) = common::bundles::get(&s.c, &path).await;
        assert_eq!(st, 200);
        for i in body["items"].as_array().unwrap() {
            seen.push(i["allow_id"].as_str().unwrap().to_string());
        }
        cursor = body["next_cursor"].as_str().map(str::to_string);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen.len(), 9, "{seen:?}");
}

/// L12 — core.md §12 status: a timed-out call is one error, never two (the client's `errors`
/// already counts calls that ran out of `after_answer_timeout_ms`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_counts_a_timeout_once() {
    // The answer comes only when the test releases it, long after the 5 ms timeout.
    let release = Arc::new(tokio::sync::Notify::new());
    let held = release.clone();
    let module = ScriptedModule::new("http_json", move |_, _, _| {
        let held = held.clone();
        Box::pin(async move {
            held.notified().await;
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let s = Setup::new(
        http_json(json!({"after_answer_timeout_ms": 5, "after_answer_max_attempts": 1})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        module,
    )
    .await;
    s.post(vec![s.query("timeout.example.org")]).await;
    wait_for("the failed call to settle", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    let (_, body) = common::bundles::get(&s.c, "/lookup-providers/q9/status").await;
    assert_eq!(body["error_rate"].as_f64(), Some(1.0), "{body}");
    release.notify_waiters();
}

/// One heartbeat reporting provider q9's `paused` and `rejected` totals.
async fn lookup_beat(ws: &mut common::edge::Ws, paused: u64, rejected: u64, up: u64) {
    let mut hb = common::edge::heartbeat("b1", Timestamp::now(), up, 0);
    hb["metrics"]["lookups"] = json!({"q9": {"paused": paused, "rejected": rejected}});
    common::edge::send(ws, json!({"type": "heartbeat", "data": hb})).await;
}

/// L13 — core.md §9 `lookup_provider_down` ("paused by rejections, for 15 min"): an edge
/// reporting the provider paused counts while its pause is fresh; a sample between two pauses
/// (the edge's pause no longer fresh, but the provider down less than `UP_GRACE` ago) doesn't
/// restart the 15 minutes; one after `UP_GRACE` without a pause does (U6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_down_counts_edge_pauses_and_keeps_its_timer_across_gaps() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    let (mut ws, _) = s.edge.session(common::edge::hello("b1")).await;
    let edge_id = s.edge.id.clone();
    let seen = |n: u64| {
        let st = s.c.state.clone();
        let e = edge_id.clone();
        async move {
            st.edges
                .hub
                .live(&e)
                .heartbeat
                .as_ref()
                .and_then(|h| h.metrics.lookups.get("q9").map(|m| m.paused))
                == Some(n)
        }
    };
    lookup_beat(&mut ws, 0, 0, 1000).await;
    wait_for("the first heartbeat", 10, || seen(0)).await;
    picket_core::lookups::sample_once(&s.c.state).await.unwrap();
    assert!(s.c.state.lookups.runtime("q9").down_since.is_none());
    // The edge answered lookups as paused since its last heartbeat.
    lookup_beat(&mut ws, 7, 1, 31_000).await;
    wait_for("the paused heartbeat", 10, || seen(7)).await;
    picket_core::lookups::sample_once(&s.c.state).await.unwrap();
    let since = s.c.state.lookups.runtime("q9").down_since;
    assert!(since.is_some(), "an edge's pause counts");
    let paused_at = tokio::time::Instant::now();
    // A heartbeat whose totals didn't move.
    lookup_beat(&mut ws, 7, 1, 61_000).await;
    wait_for("the quiet heartbeat", 10, || async {
        s.c.state
            .edges
            .hub
            .live(&edge_id)
            .heartbeat
            .as_ref()
            .is_some_and(|h| h.up_ms == 61_000)
    })
    .await;
    // Sampled past EDGE_PAUSE_FRESH (the edge no longer counts as paused) but within UP_GRACE of
    // the last sample that found the provider down: the timer goes on.
    let gap = picket_core::lookups::EDGE_PAUSE_FRESH + Duration::from_secs(5);
    assert!(gap < picket_core::lookups::UP_GRACE);
    picket_core::lookups::sample_at(&s.c.state, paused_at + gap)
        .await
        .unwrap();
    let rt = s.c.state.lookups.runtime("q9");
    assert_eq!(rt.down_since, since, "a gap between pauses keeps the timer");
    // Up for UP_GRACE: the 15 minutes start again at the next pause.
    picket_core::lookups::sample_at(
        &s.c.state,
        paused_at + gap + picket_core::lookups::UP_GRACE + Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert!(
        s.c.state.lookups.runtime("q9").down_since.is_none(),
        "up for UP_GRACE ends the timer"
    );
}

/// A core with `q9` attached before the answer and `lookup_provider_down` raised without delay.
async fn setup_down_at_once(module: Arc<ScriptedModule>) -> Setup {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        module,
    )
    .await;
    let r = common::bundles::ui(&s.c, reqwest::Method::PUT, "/settings")
        .json(&json!({"alerts": {"delays": {"lookup_provider_down": "0s"}}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    s
}

/// Sends a heartbeat with `q9`'s metrics, waits until core holds it and takes a sample.
async fn beat_and_sample(s: &Setup, ws: &mut common::edge::Ws, up: u64, q9: serde_json::Value) {
    let mut hb = common::edge::heartbeat("b1", s.c.state.clock.now(), up, 0);
    hb["metrics"]["lookups"] = json!({"q9": q9});
    common::edge::send(ws, json!({"type": "heartbeat", "data": hb})).await;
    wait_for("the heartbeat", 10, || async {
        let live = s.c.state.edges.hub.live(&s.edge.id);
        live.heartbeat.as_ref().is_some_and(|h| h.up_ms == up)
    })
    .await;
    picket_core::lookups::sample_once(&s.c.state).await.unwrap();
}

/// An edge whose credentials failed raises `lookup_provider_down` too once its breaker is open or
/// its lookups are refused as paused, though it reports only `invalid_credentials`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edges_failed_credentials_hide_neither_its_open_breaker_nor_its_pause() {
    let s = setup_down_at_once(by_name()).await;
    let (mut ws, _) = s.edge.session(common::edge::hello("b1")).await;
    let auth_only = json!({"state": "invalid_credentials", "retry_after_s": 60, "auth_errors": 1});
    beat_and_sample(&s, &mut ws, 1_000, auth_only).await;
    let alert = |kind: &str| {
        let key = format!("{kind}:q9");
        let alerts = s.c.state.alerts.clone();
        async move { alerts.get_by_key(&key).await.unwrap() }
    };
    let auth = alert("lookup_provider_auth_failed").await.unwrap();
    assert_eq!(auth.details["failed_on_edges"], json!([s.edge.id]));
    assert!(auth.details["retry_at"].is_string(), "{}", auth.details);
    assert!(alert("lookup_provider_down").await.is_none(), "credentials alone");

    let and_breaker = json!({"state": "invalid_credentials", "auth_errors": 1, "breaker_open": 1});
    beat_and_sample(&s, &mut ws, 31_000, and_breaker).await;
    let down = alert("lookup_provider_down").await.unwrap();
    assert_eq!(down.details["breaker_open_on_edges"], json!([s.edge.id]));
    assert_eq!(down.details["paused_on_edges"], json!([]));

    let and_paused = json!({"state": "invalid_credentials", "auth_errors": 1, "rejected": 1, "paused": 3});
    beat_and_sample(&s, &mut ws, 61_000, and_paused).await;
    let down = alert("lookup_provider_down").await.unwrap();
    assert_eq!(down.details["breaker_open_on_edges"], json!([]));
    assert_eq!(down.details["paused_on_edges"], json!([s.edge.id]));

    // The credentials' alert follows too: this report gives no retry time.
    let after = alert("lookup_provider_auth_failed").await.unwrap();
    assert_eq!(after.details["retry_at"], json!(null), "{}", after.details);
    assert_eq!((after.id, after.count), (auth.id, auth.count));
}

/// A rate-limited edge counts as paused while its pause runs. Its state stays `rate_limited` until
/// its next call gets an answer, which a quiet edge may not make for hours: a pause that ended
/// doesn't hold the provider down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ended_pause_on_a_quiet_edge_does_not_hold_the_provider_down() {
    let s = setup_down_at_once(by_name()).await;
    let (mut ws, _) = s.edge.session(common::edge::hello("b1")).await;
    // The first heartbeat of a boot is the baseline of its totals: only the state tells here.
    let running = json!({"state": "rate_limited", "retry_after_s": 60, "rejected": 1});
    beat_and_sample(&s, &mut ws, 1_000, running).await;
    let ended = json!({"state": "rate_limited", "rejected": 1});
    beat_and_sample(&s, &mut ws, 61_000, ended).await;
    let alert = || async {
        let a = s.c.state.alerts.get_by_key("lookup_provider_down:q9").await;
        a.unwrap().expect("raised while the pause ran")
    };
    let raised = alert().await;
    assert_eq!(raised.state, picket_core::alerts::AlertState::Open);
    assert_eq!(raised.details["paused_on_edges"], json!([s.edge.id]));
    let later = tokio::time::Instant::now() + picket_core::lookups::UP_GRACE;
    picket_core::lookups::sample_at(&s.c.state, later).await.unwrap();
    assert_eq!(
        alert().await.state,
        picket_core::alerts::AlertState::Resolved,
        "the pause ended"
    );
}

/// The same on core, whose client stays `rate_limited` until its next answered call: with the
/// provider attached before the answer, that may be the next self-test.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ended_pause_on_a_quiet_core_does_not_hold_the_provider_down() {
    let module = ScriptedModule::new("http_json", |_, _, _| {
        Box::pin(async {
            Err(LookupError::Rejected {
                retry_after: Some(Duration::from_secs(1)),
            })
        })
    });
    let s = setup_down_at_once(module).await;
    let client = s.c.state.lookups.client("q9").unwrap();
    client
        .lookup_async("paused.example", picket_lookup::AsyncOptions::default())
        .await;
    assert_eq!(s.module.calls(), 1);
    wait_for("the pause to end", 20, || async {
        client.paused_until().is_none()
    })
    .await;
    assert_eq!(
        client.state().0,
        picket_api::session::LookupClientState::RateLimited,
        "no answer since"
    );
    let later = tokio::time::Instant::now() + picket_core::lookups::UP_GRACE;
    picket_core::lookups::sample_at(&s.c.state, later).await.unwrap();
    assert!(s.c.state.lookups.runtime("q9").down_since.is_none());
    let open = "SELECT count(*) FROM alerts WHERE dedupe_key = 'lookup_provider_down:q9' AND state = 'open'";
    assert_eq!(q::<i64>(&s.c, open).await, 0);
}

/// No check of a deleted provider runs again: its alerts resolve all the same, from what the
/// database holds, and one resolved by hand is settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_providers_alerts_resolve() {
    use picket_core::alerts::{RaiseSpec, Severity};
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    s.c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Delete("q9".into()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    for kind in [
        "lookup_provider_down",
        "lookup_provider_auth_failed",
        "lookup_self_test_failed",
    ] {
        let spec = RaiseSpec::new(
            kind,
            Severity::Warning,
            format!("{kind}:q9"),
            "Lookup provider q9".to_string(),
            json!({"provider": "q9"}),
        );
        s.c.state.alerts.raise(spec).await.unwrap();
    }
    let down = s.c.state.alerts.get_by_key("lookup_provider_down:q9").await;
    s.c.state
        .alerts
        .resolve_id(down.unwrap().unwrap().id)
        .await
        .unwrap();
    picket_core::lookups::sample_once(&s.c.state).await.unwrap();
    let unsettled = "SELECT count(*) FROM alerts WHERE dedupe_key LIKE 'lookup_%:q9'
         AND (state = 'open' OR resolved_by_hand = 1)";
    assert_eq!(q::<i64>(&s.c, unsettled).await, 0);
    let noted =
        "SELECT count(*) FROM alert_history WHERE json_extract(detail_json, '$.provider_deleted') = 1";
    assert_eq!(q::<i64>(&s.c, noted).await, 3);
}

/// A failed self-test's alert resolves once the provider names no test, and the last result goes
/// with it: a test added later starts afresh, so its second failure raises the alert again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_a_failed_self_test_resolves_its_alert() {
    // Answers Clean where Block is expected.
    let module = ScriptedModule::with_self_test(
        "http_json",
        SelfTest {
            name: "malware.testcategory.example".into(),
            expect: Expect::Block,
            cron: far_away_schedule(),
        },
        |_cfg, _name, _n| {
            Box::pin(async {
                Ok(Answer {
                    verdict: Verdict::Clean,
                    detail: None,
                })
            })
        },
    );
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        module,
    )
    .await;
    self_test_recorded(&s.c, "q9").await;
    for _ in 0..2 {
        picket_core::lookups::selftest::run_now(&s.c.state, "q9")
            .await
            .unwrap();
    }
    let alert = || async {
        let a = s.c.state.alerts.get_by_key("lookup_self_test_failed:q9").await;
        a.unwrap().expect("raised by the second failure").state
    };
    picket_core::lookups::sample_once(&s.c.state).await.unwrap();
    assert_eq!(
        alert().await,
        picket_core::alerts::AlertState::Open,
        "the test is still there"
    );
    let mut without_test = picket_core::modules::lookup::builtin();
    without_test.insert(by_name());
    s.c.state.lookups.set_registry(&s.c.state, without_test).await;
    picket_core::lookups::sample_once(&s.c.state).await.unwrap();
    assert_eq!(alert().await, picket_core::alerts::AlertState::Resolved);
    let results = "SELECT count(*) FROM lookup_providers WHERE last_self_test_json IS NOT NULL";
    assert_eq!(q::<i64>(&s.c, results).await, 0);
}

/// L14 — providers.md §4 Self-tests ("when the provider is saved"): a save that changes only
/// settings runs the self-test too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settings_only_save_runs_the_self_test() {
    let module = ScriptedModule::with_self_test(
        "http_json",
        SelfTest {
            name: "malware.testcategory.example".into(),
            expect: Expect::Block,
            cron: far_away_schedule(),
        },
        |_cfg, _name, _n| {
            Box::pin(async move {
                Ok(Answer {
                    verdict: Verdict::Block {
                        score: None,
                        reason: "malware".into(),
                    },
                    detail: None,
                })
            })
        },
    );
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        module.clone(),
    )
    .await;
    wait_for("the save-time self-test", 20, || async { module.calls() >= 1 }).await;
    self_test_recorded(&s.c, "q9").await;
    let before = module.calls();
    let mut p = http_json(json!({"after_answer_timeout_ms": 9000}));
    p["id"] = json!("q9");
    s.c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Update("q9".into(), p),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    wait_for("the self-test after the settings save", 20, || async {
        module.calls() > before
    })
    .await;
}

/// L15 — core.md §10, §12; api.md §7: core's own call durations are kept as a histogram per
/// provider, charted by percentile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_call_durations_are_charted() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    s.post(vec![s.query("timed.example.org")]).await;
    wait_for("the call", 20, || async {
        s.module.calls() == 1 && q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    picket_core::lookups::sample_once(&s.c.state).await.unwrap();
    let (st, body) = common::bundles::get(&s.c, "/metrics?series=lookup_call_ms.p50&window=1h").await;
    assert_eq!(st, 200, "{body}");
    let line = body["series"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["labels"]["provider"] == "q9")
        .cloned()
        .unwrap_or_else(|| panic!("no q9 line: {body}"));
    assert!(
        line["points"].as_array().unwrap().iter().any(|p| !p[1].is_null()),
        "{line}"
    );
    let (st, body) = common::bundles::get(&s.c, "/metrics?series=lookup_call_ms.count&window=1h").await;
    assert_eq!(st, 200, "{body}");
    let points = body["series"][0]["points"].as_array().unwrap().clone();
    assert_eq!(
        points.iter().filter_map(|p| p[1].as_f64()).sum::<f64>(),
        1.0,
        "{body}"
    );
}

/// `lookup_provider_down` refreshes retry times and per-sender pause state in place while open
/// without incrementing `count`, filters expired Core `paused_until`, and exposes per-sender pause
/// and open `alert_id` via `GET lookup-providers/{id}/status`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_provider_down_refreshes_retry_time_and_per_sender_status_in_place() {
    let module = ScriptedModule::new("http_json", |_, _, n| {
        Box::pin(async move {
            match n {
                0 => Err(LookupError::Rejected {
                    retry_after: Some(Duration::from_secs(2)),
                }),
                1 => Err(LookupError::Rejected {
                    retry_after: Some(Duration::from_secs(3)),
                }),
                _ => Ok(Answer {
                    verdict: Verdict::Clean,
                    detail: None,
                }),
            }
        })
    });
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        module,
    )
    .await;
    // Set lookup_provider_down delay to 0s so the alert opens immediately when paused.
    let r = common::bundles::ui(&s.c, reqwest::Method::PUT, "/settings")
        .json(&json!({"alerts": {"delays": {"lookup_provider_down": "0s"}}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);

    let (mut ws, _) = s.edge.session(common::edge::hello("b1")).await;
    let edge_id = s.edge.id.clone();
    let seen = |up: u64| {
        let st = s.c.state.clone();
        let e = edge_id.clone();
        async move {
            st.edges
                .hub
                .live(&e)
                .heartbeat
                .as_ref()
                .is_some_and(|h| h.up_ms == up)
        }
    };
    lookup_beat(&mut ws, 0, 0, 1_000).await;
    wait_for("baseline heartbeat", 10, || seen(1_000)).await;

    // Trigger first rejection (retry_after ~1s) -> opens one alert with Core retry time.
    s.post(vec![s.query("pause-one.example.org")]).await;
    wait_for("first rejection pause", 10, || async {
        s.module.calls() >= 1
            && s.c
                .state
                .lookups
                .client("q9")
                .and_then(|c| c.paused_until())
                .is_some()
    })
    .await;
    picket_core::lookups::sample_once(&s.c.state).await.unwrap();
    let alert1 =
        s.c.state
            .alerts
            .get_by_key("lookup_provider_down:q9")
            .await
            .unwrap()
            .expect("lookup_provider_down raised");
    assert_eq!(alert1.state, picket_core::alerts::AlertState::Open);
    assert_eq!(alert1.count, 1);
    assert_eq!(alert1.details["paused_on_core"], json!(true));
    assert_eq!(alert1.details["paused_on_edges"], json!([]));
    let retry1 = alert1.details["paused_until"]
        .as_str()
        .expect("paused_until recorded")
        .to_owned();

    // Sampling again while the same pause holds keeps the exact cached retry timestamp.
    picket_core::lookups::sample_once(&s.c.state).await.unwrap();
    let alert1_stable =
        s.c.state
            .alerts
            .get_by_key("lookup_provider_down:q9")
            .await
            .unwrap()
            .unwrap();
    assert_eq!(alert1_stable.details["paused_until"], json!(retry1));

    let (st, status1) = common::bundles::get(&s.c, "/lookup-providers/q9/status").await;
    assert_eq!(st, 200, "{status1}");
    assert_eq!(status1["open_alert_id"], json!(alert1.id));
    let core_inst = status1["instances"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["where"] == "core")
        .unwrap();
    assert_eq!(core_inst["state"], json!("rate_limited"));
    assert!(core_inst["retry_at"].is_string(), "{core_inst}");

    // Wait for probe -> second rejection (~3s) AND edge reports rate_limited -> refreshes alert in place.
    wait_for("second rejection pause", 10, || async {
        s.module.calls() >= 2
            && s.c
                .state
                .lookups
                .client("q9")
                .and_then(|c| c.paused_until())
                .is_some()
    })
    .await;
    {
        let mut hb = common::edge::heartbeat("b1", Timestamp::now(), 31_000, 0);
        hb["metrics"]["lookups"] = json!({
            "q9": {"state": "rate_limited", "retry_after_s": 600, "paused": 5, "rejected": 2}
        });
        common::edge::send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    }
    wait_for("edge paused heartbeat", 10, || seen(31_000)).await;
    picket_core::lookups::sample_once(&s.c.state).await.unwrap();

    let alert2 =
        s.c.state
            .alerts
            .get_by_key("lookup_provider_down:q9")
            .await
            .unwrap()
            .unwrap();
    assert_eq!(alert2.id, alert1.id);
    assert_eq!(alert2.count, 1, "refreshed in place without counting a repeat");
    assert_eq!(alert2.details["paused_on_core"], json!(true));
    assert_eq!(alert2.details["paused_on_edges"], json!([edge_id]));
    let retry2 = alert2.details["paused_until"]
        .as_str()
        .expect("updated paused_until")
        .to_owned();
    assert_ne!(retry2, retry1, "retry time refreshed on second pause");

    let (_, status2) = common::bundles::get(&s.c, "/lookup-providers/q9/status").await;
    let edge_inst = status2["instances"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["where"] == edge_id)
        .unwrap();
    assert_eq!(edge_inst["state"], json!("rate_limited"));
    assert!(edge_inst["retry_at"].is_string(), "{edge_inst}");

    // Wait for third probe to succeed (clears Core pause) while edge pause stays fresh ->
    // alert clears Core pause & stale Core paused_until, and carries the edge retry_at.
    wait_for("Core pause clears after successful probe", 10, || async {
        s.module.calls() >= 3
            && s.c
                .state
                .lookups
                .client("q9")
                .and_then(|c| c.paused_until())
                .is_none()
    })
    .await;
    picket_core::lookups::sample_once(&s.c.state).await.unwrap();
    let alert3 =
        s.c.state
            .alerts
            .get_by_key("lookup_provider_down:q9")
            .await
            .unwrap()
            .unwrap();
    assert_eq!(alert3.count, 1);
    assert_eq!(alert3.details["paused_on_core"], json!(false));
    assert_eq!(alert3.details["paused_on_edges"], json!([edge_id]));
    assert!(
        alert3.details["paused_until"].is_null(),
        "cleared Core paused_until must not remain in alert details: {}",
        alert3.details
    );
    assert!(
        alert3.details["retry_at"].is_string(),
        "edge retry_after_s must populate retry_at while edge is rate-limited: {}",
        alert3.details
    );

    // If the edge restarts under a new boot (`b2`) with fresh active state, status immediately
    // reports active even before the next sampler run.
    drop(ws);
    let (mut ws2, _) = s.edge.session(common::edge::hello("b2")).await;
    let mut fresh_hb = common::edge::heartbeat("b2", Timestamp::now(), 500, 0);
    fresh_hb["metrics"]["lookups"] = json!({"q9": {"state": "active", "paused": 0, "rejected": 0}});
    common::edge::send(&mut ws2, json!({"type": "heartbeat", "data": fresh_hb})).await;
    wait_for("new boot heartbeat", 10, || {
        let st = s.c.state.clone();
        let e = edge_id.clone();
        async move {
            st.edges
                .hub
                .live(&e)
                .heartbeat
                .as_ref()
                .is_some_and(|h| h.boot == "b2" && h.up_ms == 500)
        }
    })
    .await;
    let (_, status_restarted) = common::bundles::get(&s.c, "/lookup-providers/q9/status").await;
    let edge_restarted = status_restarted["instances"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["where"] == edge_id)
        .unwrap();
    assert_eq!(
        edge_restarted["state"],
        json!("active"),
        "new boot must not inherit previous boot's pause: {edge_restarted}"
    );

    // Sampling during UP_GRACE (after the restarted edge cleared `down`, while `down_since` is
    // still held) must preserve the failing-sender details rather than wiping them.
    let during_grace = tokio::time::Instant::now() + Duration::from_secs(30);
    picket_core::lookups::sample_at(&s.c.state, during_grace)
        .await
        .unwrap();
    let alert_grace =
        s.c.state
            .alerts
            .get_by_key("lookup_provider_down:q9")
            .await
            .unwrap()
            .unwrap();
    assert_eq!(alert_grace.state, picket_core::alerts::AlertState::Open);
    assert_eq!(
        alert_grace.details["paused_on_edges"],
        json!([edge_id]),
        "UP_GRACE tick must not wipe failing-sender details: {}",
        alert_grace.details
    );

    // After edge pause clears past UP_GRACE, alert resolves while keeping its failing-sender
    // details and status.open_alert_id becomes null.
    let after_grace = during_grace + picket_core::lookups::UP_GRACE + Duration::from_secs(5);
    picket_core::lookups::sample_at(&s.c.state, after_grace)
        .await
        .unwrap();
    let alert4 =
        s.c.state
            .alerts
            .get_by_key("lookup_provider_down:q9")
            .await
            .unwrap()
            .unwrap();
    assert_eq!(alert4.state, picket_core::alerts::AlertState::Resolved);
    assert_eq!(
        alert4.details["paused_on_edges"],
        json!([edge_id]),
        "resolved alert must keep failing-sender details: {}",
        alert4.details
    );
    let (_, status3) = common::bundles::get(&s.c, "/lookup-providers/q9/status").await;
    assert!(status3["open_alert_id"].is_null());
}

/// A provider saved while its self-test runs is tested again with the new settings: the end of the
/// first test doesn't replace the second save's request (the next scheduled test is months away).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_save_during_a_self_test_is_tested_too() {
    let release = Arc::new(tokio::sync::Notify::new());
    let gate = release.clone();
    let module = ScriptedModule::with_self_test(
        "http_json",
        SelfTest {
            name: "malware.testcategory.example".into(),
            expect: Expect::Block,
            cron: far_away_schedule(),
        },
        move |_cfg, _name, n| {
            let gate = gate.clone();
            Box::pin(async move {
                if n == 0 {
                    gate.notified().await;
                }
                Ok(Answer {
                    verdict: Verdict::Block {
                        score: None,
                        reason: "malware".into(),
                    },
                    detail: None,
                })
            })
        },
    );
    let s = Setup::new(
        http_json(json!({"after_answer_timeout_ms": 60000})),
        json!({"id": "kids", "name": "Kids"}),
        module.clone(),
    )
    .await;
    wait_for("the first save's test", 20, || async { module.calls() == 1 }).await;
    s.c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Update("q9".into(), http_json(json!({"after_answer_timeout_ms": 59000}))),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assert!(
        s.c.state
            .lookups
            .reloaded(&s.c.state, Duration::from_secs(10))
            .await,
        "the lookups runtime loaded the second save"
    );
    assert_eq!(module.calls(), 1, "the first test still runs");
    release.notify_one();
    wait_for("the second save's test", 20, || async { module.calls() == 2 }).await;
}

/// A save whose test the provider refused (nothing to judge) is tested again 5 min later, not at
/// the next scheduled time (months away).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saves_refused_self_test_runs_again() {
    let time = picket_core::clock::ManualTime::starting_at("2026-06-05T06:07:08Z".parse().unwrap());
    let module = ScriptedModule::with_self_test(
        "http_json",
        SelfTest {
            name: "malware.testcategory.example".into(),
            expect: Expect::Block,
            cron: far_away_schedule(),
        },
        |_cfg, _name, n| {
            Box::pin(async move {
                if n == 0 {
                    return Err(LookupError::Rejected {
                        // Over by the next test (zero would pause as if no wait was named).
                        retry_after: Some(Duration::from_nanos(1)),
                    });
                }
                Ok(Answer {
                    verdict: Verdict::Block {
                        score: None,
                        reason: "malware".into(),
                    },
                    detail: None,
                })
            })
        },
    );
    let s = Setup::with_time(
        vec![http_json(json!({}))],
        json!({"id": "kids", "name": "Kids"}),
        module.clone(),
        Some(&time),
        true,
    )
    .await;
    self_test_recorded(&s.c, "q9").await;
    let last = || async {
        let j: String = q(
            &s.c,
            "SELECT last_self_test_json FROM lookup_providers WHERE id = 'q9'",
        )
        .await;
        serde_json::from_str::<Value>(&j).unwrap()
    };
    let first = last().await;
    assert_eq!(first["result"], "inconclusive", "{first}");
    assert_eq!(
        first["next_at"],
        ts_at(time.now() + jiff::SignedDuration::from_mins(5))
    );
    time.advance(Duration::from_secs(300));
    wait_for("the save's test to pass", 20, || async {
        last().await["result"] == "pass"
    })
    .await;
    assert_eq!(last().await["trigger"], "save");
    assert_eq!(module.calls(), 2);
}
