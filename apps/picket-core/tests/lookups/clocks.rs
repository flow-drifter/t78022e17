//! Lookups and the wall clock (README §2 Clocks): no call, discard or self-test before the clock
//! is synchronised, and nothing left behind when it is lost.

use super::*;

use picket_core::clock::far_away_schedule;

/// L8 — README §2 Clocks: with the clock not yet synchronised, an item due long ago is neither
/// dropped as too old nor called (U1: core's calls stamp core's clock), no verdict set is
/// published, and a verdict that looks expired, or a Block that looks older than the window, is
/// kept rather than discarded. Once the clock is synchronised the item is judged by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookups_wait_for_a_synchronised_clock_before_discarding() {
    let s = Setup::with_time(
        vec![http_json(json!({}))],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
        None,
        false,
    )
    .await;
    // Start unsynchronised before registering the provider: no earlier synced base job can race this assertion.
    s.c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM verdict_set_state", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let due = ts_at(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 4));
    // A retry of a sync lookup, due 4 days ago by this clock.
    let ctx = json!({"need": {"kind": "retry", "due_at": due}, "profiles": ["kids"]});
    let (d2, c2) = (due.clone(), ctx.to_string());
    s.c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO lookup_queue(provider_id, name, reason, first_seen, attempts, next_at, context_json, class)
                 VALUES ('q9', 'long.ago.example', 'retry', ?1, 0, ?1, ?2, 0)",
                rusqlite::params![d2, c2],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::lookups::queue::turn(&s.c.state).await.unwrap();
    assert_eq!(s.module.calls(), 0, "no call on an unsynchronised clock");
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await,
        1,
        "kept"
    );
    assert_eq!(
        counter(
            &s.c,
            "lookup_dropped",
            &[("provider", "q9"), ("reason", "too_old")]
        ),
        0.0
    );
    // A Block obtained 4 days ago by this clock: kept for alerts, and kept as a verdict.
    s.post(vec![s.late("q9", "bad.old.example", "block", &due)]).await;
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE name = 'bad.old.example'"
        )
        .await,
        1
    );
    assert_eq!(
        q::<Option<String>>(
            &s.c,
            "SELECT verdict FROM lookup_verdicts WHERE name = 'bad.old.example'"
        )
        .await,
        Some("block".into())
    );
    // No verdict set while unsynchronised; one as soon as the clock is.
    picket_core::lookups::verdict_sets::plan(&s.c.state)
        .await
        .unwrap();
    // A base the plan (or the publisher's own loop) submitted would run in the heavy lane.
    common::wait::idle(&s.c).await;
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM verdict_set_state").await, 0);
    s.c.state.clock.pin(true);
    picket_core::lookups::verdict_sets::plan(&s.c.state)
        .await
        .unwrap();
    wait_for("the base", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM verdict_set_state").await == 1
    })
    .await;
    // Synchronised, the clock says the retry is 4 days old: dropped and counted, never called.
    wait_for("the old item judged", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    assert_eq!(s.module.calls(), 0);
    assert_eq!(
        counter(
            &s.c,
            "lookup_dropped",
            &[("provider", "q9"), ("reason", "too_old")]
        ),
        1.0
    );
}

/// U1 — README §2 Clocks; core.md §7: core makes no call before its wall clock is synchronised
/// (its calls stamp `obtained_at` with it). With a boot clock four days ahead an async lookup
/// waits, due from its record's time; once NTP corrects the clock the call stamps the right time,
/// so an edge's accurately dated later Block replaces its Clean at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_boot_clock_ahead_leaves_no_verdict_after_the_correction() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    // Core runs four days ahead, not yet synchronised.
    s.c.state.clock.pin(false);
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_hours(24 * 4));
    // The edge's record carries the edge's time, an hour behind core's clock here.
    let edge_ts = Timestamp::now() - jiff::SignedDuration::from_hours(1);
    let mut a = s.query("clock.example.org");
    a["ts"] = json!(ts_at(edge_ts));
    s.post(vec![a]).await;
    assert_eq!(
        q::<String>(
            &s.c,
            "SELECT next_at FROM lookup_queue WHERE name = 'clock.example.org'"
        )
        .await,
        ts_at(edge_ts),
        "due from its record's time"
    );
    picket_core::lookups::queue::turn(&s.c.state).await.unwrap();
    assert_eq!(s.module.calls(), 0, "no call on an unsynchronised clock");
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await, 0);
    // NTP corrects the clock.
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::ZERO);
    s.c.state.clock.pin(true);
    wait_for("core's verdict", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts WHERE source = 'core'").await == 1
    })
    .await;
    assert_eq!(s.module.calls(), 1);
    let at = q::<String>(
        &s.c,
        "SELECT obtained_at FROM lookup_verdicts WHERE name = 'clock.example.org'",
    )
    .await;
    assert!(at <= now_ts(), "stamped by the corrected clock: {at}");
    // An edge's Block obtained after it wins (later obtained_at).
    s.post(vec![s.late("q9", "clock.example.org", "block", &now_ts())])
        .await;
    assert_eq!(
        q::<Option<String>>(
            &s.c,
            "SELECT verdict FROM lookup_verdicts WHERE name = 'clock.example.org'"
        )
        .await,
        Some("block".into())
    );
}

/// The next self-test was worked out while the clock was a year ahead. Once it is right, the test runs by its
/// schedule again, not a year later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_self_test_planned_by_a_clock_ahead_runs_on_schedule() {
    let test = SelfTest {
        name: "malware.testcategory.example".into(),
        expect: Expect::Block,
        cron: "0 * * * *".into(),
    };
    let module = ScriptedModule::with_self_test("http_json", test, |_cfg, _name, _n| {
        Box::pin(async move {
            Ok(Answer {
                verdict: Verdict::Block {
                    score: None,
                    reason: "malware".into(),
                },
                detail: None,
            })
        })
    });
    let time = picket_core::clock::ManualTime::new();
    let year = jiff::SignedDuration::from_hours(24 * 365);
    time.step_wall(year);
    let s = Setup::with_time(
        vec![http_json(json!({}))],
        json!({"id": "kids", "name": "Kids"}),
        module.clone(),
        Some(&time),
        true,
    )
    .await;
    wait_for("the save-time self-test", 20, || async { module.calls() >= 1 }).await;
    self_test_recorded(&s.c, "q9").await;
    let before = module.calls();
    time.step_wall(-year);
    // The scheduler looks every 10 seconds: once to plan it anew, once to run it.
    let mut ran = false;
    for _ in 0..4 {
        time.advance(Duration::from_secs(3601));
        ran = common::wait::poll_within(Duration::from_secs(12), || async { module.calls() > before }).await;
        if ran {
            break;
        }
    }
    assert!(ran, "no test within some hours");
}

/// U1 — README §2 Clocks; providers.md §4 Self-tests: the self-test schedule is wall-clock time,
/// so a save's test waits while the clock isn't synchronised and runs once it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn self_tests_wait_for_a_synchronised_clock() {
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
    s.c.state.clock.pin(false);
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
    // The runtime has loaded the save and made its test due (the scheduler wakes for it).
    assert!(
        s.c.state
            .lookups
            .reloaded(&s.c.state, Duration::from_secs(10))
            .await,
        "the lookups runtime loaded the save"
    );
    assert_eq!(module.calls(), before, "no test on an unsynchronised clock");
    let synced_at = Timestamp::now();
    s.c.state.clock.pin(true);
    wait_for("the save's test once synchronised", 30, || async {
        module.calls() > before
    })
    .await;
    // The save's test ran once, after the clock was synchronised. One run while it wasn't would
    // have taken the save's turn: the next scheduled one is months away.
    let last = || async {
        q::<Option<String>>(
            &s.c,
            "SELECT last_self_test_json FROM lookup_providers WHERE id = 'q9'",
        )
        .await
        .and_then(|j| serde_json::from_str::<Value>(&j).ok())
        .unwrap_or_default()
    };
    wait_for("the save's test recorded", 30, || async {
        last().await["at"]
            .as_str()
            .and_then(|t| t.parse::<Timestamp>().ok())
            .is_some_and(|at| at >= synced_at)
    })
    .await;
    assert_eq!(last().await["trigger"], "save", "{}", last().await);
    assert_eq!(module.calls(), before + 1, "one test, once synchronised");
}

/// W2 — README §2 Clocks; core.md §7 Execution: a call that fails after the clock lost its
/// synchronisation (and jumped four days ahead) writes no retry time from that clock; once the
/// clock is corrected the item is due again at once, not parked for four days.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_after_sync_is_lost_parks_nothing_on_the_wrong_clock() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    let module = ScriptedModule::new("http_json", move |_, _, _| {
        let g = g.clone();
        Box::pin(async move {
            g.notified().await;
            Err(LookupError::Failed(anyhow::anyhow!("transport failed")))
        })
    });
    let s = Setup::new(
        http_json(json!({"after_answer_max_attempts": 3, "after_answer_timeout_ms": 20000})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        module.clone(),
    )
    .await;
    s.post(vec![s.query("lost-sync.example")]).await;
    wait_for("the call", 10, || async { module.calls() == 1 }).await;
    // During the call the clock loses its synchronisation and jumps four days ahead.
    s.c.state.clock.pin(false);
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_hours(24 * 4));
    gate.notify_one();
    wait_for("the failure recorded", 10, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue WHERE attempts = 1").await == 1
    })
    .await;
    let next = q::<String>(&s.c, "SELECT next_at FROM lookup_queue").await;
    // NTP corrects the clock.
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::ZERO);
    s.c.state.clock.pin(true);
    assert!(
        next < ts_at(Timestamp::now() + jiff::SignedDuration::from_mins(1)),
        "parked past the correction: {next}"
    );
    wait_for("the retry once synchronised", 20, || async {
        module.calls() == 2
    })
    .await;
    gate.notify_one();
}

/// Token refusal defers the row. Once the token refills, only a synchronised clock permits a call.
#[tokio::test]
async fn a_lookup_waiting_for_a_token_makes_no_call_once_sync_is_lost() {
    let s = Setup::new(
        http_json(json!({"limits": {"max_inflight": 4, "rps": 1, "burst": 1}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    // No background worker from here on: the test works the item itself.
    s.c.stop.cancel();
    let query: picket_api::logs::QueryRecord = serde_json::from_value(s.query("waiting.example")).unwrap();
    picket_core::lookups::ingest::apply(
        &s.c.state,
        &s.edge.id,
        &s.edge.fingerprint,
        vec![picket_core::lookups::ingest::QueryInfo::of(&query, false)],
        vec![],
    )
    .await
    .unwrap()
    .expect("the edge key holds");
    let client = s.c.state.lookups.client("q9").unwrap();
    // Another lookup takes the bucket's one token.
    client
        .lookup_async("token.example", picket_lookup::AsyncOptions::default())
        .await;
    assert_eq!(s.module.calls(), 1);
    let process = || picket_core::lookups::queue::process(&s.c.state, "q9", "waiting.example");
    process().await.unwrap();
    let pending = "SELECT count(*) FROM lookup_queue WHERE name = 'waiting.example' AND attempts = 0
                   AND json_extract(context_json, '$.retry_at') IS NOT NULL";
    assert_eq!(q::<i64>(&s.c, pending).await, 1, "token refusal deferred the row");
    assert_eq!(s.module.calls(), 1);
    s.c.state.clock.pin(false);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_secs(2));
    process().await.unwrap();
    assert_eq!(
        s.module.calls(),
        1,
        "a refilled token still requires a synchronised clock"
    );
    assert_eq!(q::<i64>(&s.c, pending).await, 1);
    s.c.state.clock.pin(true);
    process().await.unwrap();
    assert_eq!(s.module.calls(), 2);
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
}
