//! Re-checks (core.md §7 Re-checks): due re-checks, their deadlines, `max_per_day` and the calls
//! reserved, refunded or retried against it.

use super::*;

/// Re-checks (core.md §7): a due re-check calls although the name has a live entry (skipping the
/// cache) and its result replaces the entry; a later answer adds no deadline while one is
/// pending; a name in an allow bundle, in `lookup-exclude` (out of scope) or blocked since is
/// skipped; past `max_per_day` dropped; a provider only in `traffic_alerts.lookup_providers` is never re-checked.
/// Counted in `rechecks{provider, result}` and `recheck_blocks`.
///
/// A deadline is met by any provider call made at or after it, so a re-check that runs late (a
/// stalled host holding the dispatcher past the next deadline) meets both of a name's deadlines
/// with one call. Every assertion here holds whether a name's two deadlines get one call or two;
/// [`a_call_between_two_deadlines_meets_only_the_first`] checks that each delay calls again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rechecks_run_skip_and_drop() {
    // Block for `turns…` names (whose sync lookup on the edge answered Clean), Clean otherwise.
    let module = ScriptedModule::new("http_json", |_cfg, name, _n| {
        let block = name.starts_with("turns");
        Box::pin(async move {
            Ok(Answer {
                verdict: if block {
                    Verdict::Block {
                        score: None,
                        reason: "now bad".into(),
                    }
                } else {
                    Verdict::Clean
                },
                detail: None,
            })
        })
    });
    // q2 is only in traffic_alerts.lookup_providers: never re-checked.
    let s = Setup::with(
        vec![
            http_json(json!({"recheck": {"enabled": true, "after": ["1s", "2s"], "jitter": "0s", "max_per_day": 3}})),
            http_json(json!({"id": "q2", "name": "Q2", "recheck": {"enabled": true, "after": ["1s"], "jitter": "0s"}})),
        ],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}],
               "traffic_alerts": { "lookup_providers": ["q9", "q2"] }}),
        module.clone(),
    )
    .await;
    let rechecks = |result: &str| counter(&s.c, "rechecks", &[("provider", "q9"), ("result", result)]);
    let at = |v: &Value| picket_api::time::parse(v.as_str().unwrap()).unwrap();
    common::bundles::save(&s.c, "manual-allow", "||allowed.example^\n").await;
    // Two answers of turns.example in one batch, each with the edge's sync answer (Clean: a live
    // entry); the second, a millisecond later, comes while the first's deadlines are pending.
    let g = s.generation("q9");
    let mut first = s.query("turns.example");
    let answered = at(&first["ts"]);
    let mut second = s.query("turns.example");
    second["ts"] = json!(ts_at(answered + jiff::SignedDuration::from_millis(1)));
    for r in [&mut first, &mut second] {
        let obtained = r["ts"].clone();
        r["lookups"] = json!([{"provider": "q9", "verdict": "clean", "cached": false,
            "obtained_at": obtained, "gen": g, "ms": 12, "timed_out": false, "retry": false}]);
    }
    s.post(vec![first, second]).await;
    // What is left of the row (a re-check may have met a deadline already) is the first answer's.
    let ctx: Option<String> = q(
        &s.c,
        "SELECT max(context_json) FROM lookup_queue WHERE name = 'turns.example'",
    )
    .await;
    if let Some(ctx) = ctx {
        let ctx: Value = serde_json::from_str(&ctx).unwrap();
        let firsts = [1, 2].map(|d| json!(ts_at(answered + jiff::SignedDuration::from_secs(d))));
        let pending = ctx["rechecks"].as_array().unwrap();
        assert!(
            !pending.is_empty() && pending.iter().all(|d| firsts.contains(d)),
            "the second answer adds none: {ctx}"
        );
        assert_eq!(ctx["answered_at"], json!(ts_at(answered)), "{ctx}");
    }
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue WHERE provider_id = 'q2'").await,
        0,
        "traffic_alerts.lookup_providers never adds a provider to a re-check"
    );
    // The first re-check calls despite the live entry and finds a Block, which replaces the
    // entry; a deadline left after it is skipped: the name has been blocked since.
    wait_for("the re-checks of turns.example", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_queue WHERE name = 'turns.example'",
        )
        .await
            == 0
    })
    .await;
    s.c.state.lookups.wait_released("q9", "turns.example").await;
    assert_eq!(rechecks("run"), 1.0, "one re-check call");
    assert!(rechecks("skipped") <= 1.0);
    assert_eq!(counter(&s.c, "recheck_blocks", &[("provider", "q9")]), 1.0);
    assert_eq!(
        module.calls(),
        1,
        "the sync answer came from the edge; one re-check call"
    );
    assert_eq!(
        q::<String>(
            &s.c,
            "SELECT verdict FROM lookup_verdicts WHERE name = 'turns.example'"
        )
        .await,
        "block",
        "a re-check's result replaces the entry"
    );
    // Skips: an allow bundle, lookup-exclude (out of scope), blocked since (the provider's late
    // Block, in the same batch, after the answer). Each name's deadlines are skipped one by one,
    // or both at once.
    let before = rechecks("skipped");
    s.post(vec![
        s.query("allowed.example"),
        s.query("printer.lan"),
        s.query("gone.example"),
        s.late("q9", "gone.example", "block", &now_ts()),
    ])
    .await;
    wait_for("the skips", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    let skips = rechecks("skipped") - before;
    assert!((3.0..=6.0).contains(&skips), "{skips} skips");
    assert_eq!(rechecks("run"), 1.0);
    assert_eq!(module.calls(), 1, "skipped re-checks make no call");
    // max_per_day 3, one used: a Clean name's re-checks run (its last deadline met by a call at or
    // after it) ...
    let answer = s.query("other.example");
    let last = at(&answer["ts"]) + jiff::SignedDuration::from_secs(2);
    s.post(vec![answer]).await;
    wait_for("the re-checks of other.example", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_queue WHERE name = 'other.example'",
        )
        .await
            == 0
    })
    .await;
    s.c.state.lookups.wait_released("q9", "other.example").await;
    let obtained: String = q(
        &s.c,
        "SELECT obtained_at FROM lookup_verdicts WHERE name = 'other.example'",
    )
    .await;
    assert!(at(&json!(obtained)) >= last, "{obtained} before {last}");
    if rechecks("run") < 3.0 {
        // ... one late call met both: another name's first re-check uses the last of the day.
        s.post(vec![s.query("more.example")]).await;
        wait_for("the re-checks of more.example", 20, || async {
            q::<i64>(
                &s.c,
                "SELECT count(*) FROM lookup_queue WHERE name = 'more.example'",
            )
            .await
                == 0
        })
        .await;
        s.c.state.lookups.wait_released("q9", "more.example").await;
    }
    assert_eq!(rechecks("run"), 3.0);
    // ... and the next name's are dropped.
    s.post(vec![s.query("third.example")]).await;
    wait_for("max_per_day", 20, || async {
        rechecks("dropped") >= 1.0 && q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    assert_eq!(rechecks("run"), 3.0);
    assert_eq!(module.calls(), 3);
}

/// Re-checks (core.md §7): a deadline is met only by a provider call made at or after it, so a
/// call between a name's two deadlines meets the first only; the row keeps the second, from the
/// same answer, and it calls again once due. The `after` delays are an hour apart and core's
/// lookup clock is moved on to the second, so no stall merges the two calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_between_two_deadlines_meets_only_the_first() {
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1s", "1h"], "jitter": "0s"}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    let run = || counter(&s.c, "rechecks", &[("provider", "q9"), ("result", "run")]);
    let answer = s.query("twice.example");
    let answered = picket_api::time::parse(answer["ts"].as_str().unwrap()).unwrap();
    s.post(vec![answer]).await;
    let second = json!([ts_at(answered + jiff::SignedDuration::from_hours(1))]);
    wait_for("the first deadline met", 20, || async {
        q::<Option<String>>(
            &s.c,
            "SELECT max(context_json) FROM lookup_queue WHERE name = 'twice.example'",
        )
        .await
        .is_some_and(|c| serde_json::from_str::<Value>(&c).unwrap()["rechecks"] == second)
    })
    .await;
    let ctx: Value = serde_json::from_str(
        &q::<String>(
            &s.c,
            "SELECT context_json FROM lookup_queue WHERE name = 'twice.example'",
        )
        .await,
    )
    .unwrap();
    assert_eq!(ctx["answered_at"], json!(ts_at(answered)), "{ctx}");
    s.c.state.lookups.wait_released("q9", "twice.example").await;
    assert_eq!(run(), 1.0);
    assert_eq!(s.module.calls(), 1);
    // An hour on, the second deadline calls again.
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_hours(1));
    wait_for("the second re-check", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    s.c.state.lookups.wait_released("q9", "twice.example").await;
    assert_eq!(run(), 2.0, "each delay calls again");
    assert_eq!(s.module.calls(), 2);
}

/// A re-check queued before the provider's re-checks were turned off makes no call: it is skipped
/// and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turning_rechecks_off_skips_the_queued_ones() {
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1h"], "jitter": "0s"}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    s.post(vec![s.query("queued.example")]).await;
    assert_eq!(
        q::<String>(&s.c, "SELECT reason FROM lookup_queue").await,
        "recheck"
    );
    s.update_q9(|p| p.settings.recheck.enabled = false).await;
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_hours(1));
    wait_for("the re-check to be skipped", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    assert_eq!(s.module.calls(), 0);
    assert_eq!(
        counter(&s.c, "rechecks", &[("provider", "q9"), ("result", "skipped")]),
        1.0
    );
}

/// A name that an allow bundle lets through for some clients only isn't re-checked, as Core doesn't know which
/// client's answer it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_allowed_for_some_clients_isnt_rechecked() {
    let (module, log) = recording();
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1h"], "jitter": "0s"}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        module,
    )
    .await;
    common::bundles::manual_feed(&s.c, "af", json!({})).await;
    common::bundles::save(&s.c, "af", "||some.example^$client=192.0.2.7\n").await;
    let allow = json!({"id": "ab", "name": "ab", "purpose": "allow", "feeds": [{"feed": "af"}]});
    common::bundles::put_entity(&s.c, "bundles", "ab", allow).await;
    let kids = json!({"id": "kids", "name": "Kids", "allow": ["ab"],
        "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]});
    common::bundles::put_entity(&s.c, "profiles", "kids", kids).await;
    wait_for("the runtime to see the allow bundle", 10, || async {
        s.c.state.lookups.model().profiles["kids"].edge.allow == ["ab"]
    })
    .await;
    s.post(vec![s.query("some.example"), s.query("other.example")])
        .await;
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_hours(1));
    wait_for("the re-checks", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    let called: Vec<String> = log.lock().unwrap().iter().map(|(_, n)| n.clone()).collect();
    assert_eq!(called, ["other.example"]);
}

/// A name that came under one of the profile's forward zones since it was answered isn't re-checked: it is an
/// internal name now, and no provider gets to see it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_in_a_forward_zone_since_isnt_rechecked() {
    let (module, log) = recording();
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1h"], "jitter": "0s"}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        module,
    )
    .await;
    let names = ["home.example", "nas.home.example", "athome.example"];
    s.post(names.iter().map(|n| s.query(n)).collect()).await;
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 3);
    let up = json!({"id": "up", "name": "up", "protocol": "udp", "ip": "127.0.0.1", "port": 53, "operator": "local"});
    common::bundles::put_entity(&s.c, "upstreams", "up", up).await;
    let group = json!({"id": "inside", "name": "inside", "upstreams": ["up"]});
    common::bundles::put_entity(&s.c, "upstream-groups", "inside", group).await;
    let zone = json!({"id": "home", "zone": "home.example", "group": "inside"});
    common::bundles::put_entity(&s.c, "forward-zones", "home", zone).await;
    let kids = json!({"id": "kids", "name": "Kids", "forward_zones": ["home"],
        "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]});
    common::bundles::put_entity(&s.c, "profiles", "kids", kids).await;
    wait_for("the runtime to see the forward zone", 10, || async {
        s.c.state.lookups.model().profiles["kids"].edge.forward_zones == ["home"]
    })
    .await;
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_hours(1));
    wait_for("the re-checks", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    let called: Vec<String> = log.lock().unwrap().iter().map(|(_, n)| n.clone()).collect();
    assert_eq!(called, ["athome.example"]);
}

/// Taking a query type out of the provider's scope drops its queued lookups, as a row doesn't say which types
/// asked. Another edit leaves them, and a type that stays queues new ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_a_query_type_drops_the_queued_lookups() {
    let (module, log) = recording();
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1h"], "jitter": "0s"},
            "scope": {"qtypes": ["A", "TXT"]}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        module,
    )
    .await;
    let queued = || q::<Option<String>>(&s.c, "SELECT group_concat(name) FROM lookup_queue");
    let mut text = s.query("text.example");
    text["qtype"] = json!("TXT");
    s.post(vec![text]).await;
    s.update_q9(|p| p.settings.retries = false).await;
    s.update_q9(|p| p.settings.scope.qtypes.push("MX".into())).await;
    assert_eq!(queued().await.as_deref(), Some("text.example"));
    s.update_q9(|p| p.settings.scope.qtypes.retain(|t| t != "TXT"))
        .await;
    assert_eq!(queued().await, None);
    let mut text = s.query("later.example");
    text["qtype"] = json!("TXT");
    s.post(vec![text, s.query("address.example")]).await;
    assert_eq!(queued().await.as_deref(), Some("address.example"));
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_hours(1));
    wait_for("the re-check", 20, || async { queued().await.is_none() }).await;
    let called: Vec<String> = log.lock().unwrap().iter().map(|(_, n)| n.clone()).collect();
    assert_eq!(called, ["address.example"]);
}

/// L6 — core.md §7 Re-checks ("re-checks over max_per_day are dropped and counted"): the day's
/// allowance is reserved before the call, so concurrent re-checks can't pass it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn max_per_day_holds_for_concurrent_rechecks() {
    let release = Arc::new(tokio::sync::Notify::new());
    let hold = release.clone();
    let module = ScriptedModule::new("http_json", move |_, _, _| {
        let hold = hold.clone();
        Box::pin(async move {
            hold.notified().await;
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1s"], "jitter": "0s", "max_per_day": 1}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        module.clone(),
    )
    .await;
    let old = ts_at(Timestamp::now() - jiff::SignedDuration::from_secs(3));
    let mut a = s.query("one.example.org");
    let mut b = s.query("two.example.org");
    a["ts"] = json!(old);
    b["ts"] = json!(old);
    let first = s.observe(a).await.pop().unwrap();
    let second = s.observe(b).await.pop().unwrap();
    let (discarded, pending) =
        match futures_util::future::select(Box::pin(first.wait()), Box::pin(second.wait())).await {
            futures_util::future::Either::Left(pair) | futures_util::future::Either::Right(pair) => pair,
        };
    assert_eq!(
        discarded.unwrap(),
        picket_core::queues::Completion::Dropped(picket_core::queues::DropReason::DailyLimit)
    );
    release.notify_one();
    assert_eq!(pending.await.unwrap(), picket_core::queues::Completion::Done);
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    assert_eq!(module.calls(), 1, "max_per_day 1");
    assert_eq!(
        counter(&s.c, "rechecks", &[("provider", "q9"), ("result", "dropped")]),
        1.0
    );
    picket_core::metrics::outbox::flush(&s.c.state).await.unwrap();
    assert_eq!(
        counter(
            &s.c,
            "queue_dropped",
            &[("queue", "lookup"), ("reason", "daily_limit")]
        ),
        1.0
    );
    assert_eq!(
        counter(
            &s.c,
            "queue_dropped",
            &[("queue", "lookup"), ("reason", "no_longer_applies")]
        ),
        0.0
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count FROM lookup_recheck_days WHERE provider_id = 'q9'"
        )
        .await,
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rolled_back_recheck_retries_the_answer_with_its_original_reservation() {
    retry_answer_after_rollback(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retry_discards_and_refunds_an_answer_if_the_clock_loses_sync_before_commit() {
    retry_answer_after_rollback(true).await;
}

async fn retry_answer_after_rollback(lose_sync: bool) {
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1s"], "jitter": "0s", "max_per_day": 1}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    ).await;
    let refused = tokio_util::sync::CancellationToken::new();
    let signal = refused.clone();
    common::on_write(
        &s.c.state.db,
        "CREATE TEMP TRIGGER refuse_reconciliation BEFORE DELETE ON lookup_queue
         BEGIN SELECT happened(); SELECT RAISE(ABORT, 'transient write failure'); END",
        move || signal.cancel(),
    )
    .await;
    let mut query = s.query("once.example.org");
    query["ts"] = json!(ts_at(Timestamp::now() - jiff::SignedDuration::from_secs(3)));
    let mut receipt = Box::pin(s.observe(query).await.pop().unwrap().wait());
    tokio::time::timeout(Duration::from_secs(10), refused.cancelled())
        .await
        .expect("the answer's first commit was refused");
    assert!(futures_util::poll!(&mut receipt).is_pending());
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await, 0);
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 1);
    if lose_sync {
        s.c.state.clock.pin(false);
    }
    s.c.state
        .db
        .write(|c| {
            c.execute_batch("DROP TRIGGER refuse_reconciliation")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    if lose_sync {
        common::wait::poll(
            "the retry discards its answer and gives its call back",
            || async {
                q::<i64>(
                    &s.c,
                    "SELECT count FROM lookup_recheck_days WHERE provider_id = 'q9'",
                )
                .await
                    == 0
            },
        )
        .await;
        assert!(futures_util::poll!(&mut receipt).is_pending());
        assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await, 0);
        s.c.state.clock.pin(true);
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), receipt)
            .await
            .expect("the committed retry published its receipt")
            .unwrap(),
        picket_core::queues::Completion::Done
    );
    assert_eq!(s.module.calls(), 1 + u64::from(lose_sync));
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count FROM lookup_recheck_days WHERE provider_id = 'q9'"
        )
        .await,
        1
    );
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rolled_back_refund_releases_quota_before_the_next_call() {
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1s"], "jitter": "0s", "max_per_day": 1}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    ).await;
    // The clock loses its synchronisation as the call's share of the day is reserved, and the
    // share can't be given back at first.
    let refused = tokio_util::sync::CancellationToken::new();
    let (signal, clock) = (refused.clone(), s.c.state.clock.clone());
    common::on_write(
        &s.c.state.db,
        "CREATE TEMP TRIGGER reserved AFTER INSERT ON lookup_recheck_days BEGIN SELECT happened(); END;
         CREATE TEMP TRIGGER refuse_refund BEFORE UPDATE ON lookup_recheck_days
         WHEN NEW.count < OLD.count
         BEGIN SELECT happened(); SELECT RAISE(ABORT, 'transient refund failure'); END",
        move || {
            if clock.synced() {
                clock.pin(false);
            } else {
                signal.cancel();
            }
        },
    )
    .await;
    let mut query = s.query("refunded.example.org");
    query["ts"] = json!(ts_at(Timestamp::now() - jiff::SignedDuration::from_secs(3)));
    let receipt = s.observe(query).await.pop().unwrap();
    let timeout = Duration::from_secs(10);
    tokio::time::timeout(timeout, refused.cancelled())
        .await
        .expect("the refund was refused");
    assert_eq!(s.module.calls(), 0);
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count FROM lookup_recheck_days WHERE provider_id = 'q9'"
        )
        .await,
        1
    );
    s.c.state
        .db
        .write(|c| {
            c.execute_batch("DROP TRIGGER refuse_refund; DROP TRIGGER reserved")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    s.c.state.clock.pin(true);
    assert_eq!(
        tokio::time::timeout(timeout, receipt.wait())
            .await
            .expect("refunded capacity admitted the recheck")
            .unwrap(),
        picket_core::queues::Completion::Done
    );
    assert_eq!(s.module.calls(), 1);
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count FROM lookup_recheck_days WHERE provider_id = 'q9'"
        )
        .await,
        1
    );
}

/// U5 — core.md §7 Re-checks ("re-checks over max_per_day are dropped and counted"): the day's
/// allowance counts calls the provider answered; a rejected call gives its share back, so the
/// re-check still runs after the pause.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn max_per_day_gives_back_a_rejected_call() {
    let module = ScriptedModule::new("http_json", |_, _, n| {
        Box::pin(async move {
            if n == 0 {
                return Err(LookupError::Rejected {
                    retry_after: Some(Duration::from_secs(1)),
                });
            }
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1s"], "jitter": "0s", "max_per_day": 1}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        module.clone(),
    )
    .await;
    let mut a = s.query("rejected.example.org");
    a["ts"] = json!(ts_at(Timestamp::now() - jiff::SignedDuration::from_secs(3)));
    s.post(vec![a]).await;
    wait_for("the re-check to settle", 30, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    // The queue row is committed before the worker records its counters and releases the claim.
    s.c.state
        .lookups
        .wait_released("q9", "rejected.example.org")
        .await;
    assert_eq!(module.calls(), 2, "the re-check ran after the rejection");
    assert_eq!(
        counter(&s.c, "rechecks", &[("provider", "q9"), ("result", "run")]),
        1.0
    );
    assert_eq!(
        counter(&s.c, "rechecks", &[("provider", "q9"), ("result", "dropped")]),
        0.0
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count FROM lookup_recheck_days WHERE provider_id = 'q9'"
        )
        .await,
        1,
        "only the answered call counts"
    );
}

/// U5 — core.md §7; providers.md §4 Cache generation: a re-check's call whose result a flush
/// discards gives its share back, and the call under the new generation is a call of its own:
/// reserved before it is made and counted (`lookup_calls`), never a hidden restart of the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_recheck_call_is_reserved_and_counted() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    let module = ScriptedModule::new("http_json", move |_, _, n| {
        let g = g.clone();
        Box::pin(async move {
            if n == 0 {
                g.notified().await;
            }
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1s"], "jitter": "0s", "max_per_day": 1}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        module.clone(),
    )
    .await;
    let mut a = s.query("flushed.example.org");
    a["ts"] = json!(ts_at(Timestamp::now() - jiff::SignedDuration::from_secs(3)));
    s.post(vec![a]).await;
    wait_for("the first call", 20, || async { module.calls() == 1 }).await;
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count FROM lookup_recheck_days WHERE provider_id = 'q9'"
        )
        .await,
        1,
        "reserved before the call"
    );
    let generation = picket_core::lookups::flush(&s.c.state, "q9", Actor::cli())
        .await
        .unwrap()
        .cache_generation;
    wait_for("the new generation", 10, || async {
        s.generation("q9") == generation
    })
    .await;
    wait_for("the re-check to settle", 30, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    gate.notify_one();
    assert_eq!(module.calls(), 2);
    // The worker adds a call's counts after it commits the call's outcome, which empties the
    // queue above.
    wait_for("the second call's counts", 10, || async {
        counter(&s.c, "lookup_calls", &[("provider", "q9")]) >= 2.0
            && counter(&s.c, "rechecks", &[("provider", "q9"), ("result", "run")]) >= 1.0
    })
    .await;
    assert_eq!(
        counter(&s.c, "lookup_calls", &[("provider", "q9")]),
        2.0,
        "each call core made, counted"
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count FROM lookup_recheck_days WHERE provider_id = 'q9'"
        )
        .await,
        1,
        "the discarded call's share went back; the second call's is kept"
    );
    assert_eq!(
        counter(&s.c, "rechecks", &[("provider", "q9"), ("result", "run")]),
        1.0
    );
    let g2 = generation.clone();
    let stored: i64 =
        s.c.state
            .db
            .read(move |db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT count(*) FROM lookup_verdicts WHERE generation = ?1",
                    [&g2],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
    assert_eq!(stored, 1, "the second call's result, under the new generation");
}
