//! The lookup queue (core.md §7): async attachments within their scope, retried late answers,
//! waterfalls, a provider's in-flight slots, work persisted across restarts and failures, and the
//! queue's share and caps.

use super::*;
use picket_lookup::plugin::{ConfigDescription, Declined, ModuleDescription, Plugin, Runner};
use picket_lookup::{BatchSettings, LookupCtx, LookupModule};

/// Source (b): an allowed query in a profile with an `after_answer` attachment queues a lookup; core
/// stores the result (source `core`); a later query for a name with a live entry is settled
/// at admission without a call; queries forwarded, let through by an allow bundle or of a type
/// outside `scope.qtypes` queue nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn async_attachments_queue_and_live_entries_settle() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    s.post(vec![s.query("bad.example.org"), s.query("good.example.org")])
        .await;
    wait_for("both verdicts stored by core", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE provider_id = 'q9' AND source = 'core'",
        )
        .await
            == 2
            && q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    assert_eq!(s.module.calls(), 2);
    assert_eq!(
        q::<String>(
            &s.c,
            "SELECT verdict FROM lookup_verdicts WHERE name = 'bad.example.org'"
        )
        .await,
        "block"
    );
    // A live entry settles the next one at admission.
    s.post(vec![s.query("good.example.org")]).await;
    picket_core::lookups::queue::turn(&s.c.state).await.unwrap();
    assert_eq!(s.module.calls(), 2, "no call for a name with a live entry");
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    // Not at ladder step 3 or later, or a type the provider isn't called for: nothing queued.
    let mut fwd = s.query("printer.corp");
    fwd["reason"] = json!({"step": 0, "kind": "forward", "stage": "query"});
    let mut allowed = s.query("allowed.example");
    allowed["reason"] = json!({"step": 2, "bundle": "allow-common", "kind": "exact", "stage": "query"});
    let mut txt = s.query("text.example");
    txt["qtype"] = json!("TXT");
    s.post(vec![fwd, allowed, txt]).await;
    picket_core::lookups::queue::turn(&s.c.state).await.unwrap();
    assert_eq!(s.module.calls(), 2);
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    // The Block was kept apart for alerts, with a counted verdict.
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_blocks").await, 1);
    assert_eq!(
        counter(
            &s.c,
            "lookup_verdicts",
            &[("provider", "q9"), ("result", "block")]
        ),
        1.0
    );
}

/// Two retained queries in one batch join the same queue row. The detail route keeps
/// each admission's origin and shares the terminal work; a replay writes neither again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_async_waterfall_follows_the_admitted_work() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id":"kids","name":"Kids","lookup_providers":[{"provider":"q9","timing":"after_answer"}]}),
        by_name(),
    )
    .await;
    let traced = || {
        let mut v = s.query("good.example.org");
        v["us"]["trace"] = json!({"spans":[], "truncated":false});
        v
    };
    let detail = |v: &Value| {
        let id = picket_core::logs::record::record_id(
            v["ts"].as_str().unwrap(),
            &s.edge.id,
            "b1",
            v["seq"].as_i64().unwrap(),
        );
        let c = &s.c;
        async move {
            let (status, body) = common::bundles::get(c, &format!("/logs/{id}")).await;
            assert_eq!(status, 200, "{body}");
            body
        }
    };
    let first = traced();
    let second = traced();
    let batch = vec![first.clone(), second.clone(), s.query("bad.untimed.example.org")];
    tokio::time::timeout(Duration::from_secs(10), s.post(batch.clone()))
        .await
        .expect("the mixed batch was acknowledged");
    wait_for("both lookup outcomes", 10, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await == 2
            && q::<i64>(&s.c, "SELECT count(*) FROM lookup_blocks").await == 1
    })
    .await;
    wait_for("shared terminal observation", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_trace_results").await == 1
    })
    .await;
    let record = detail(&first).await;
    assert!(
        record["trace"]["delivery"].is_null(),
        "after-answer work finished before delivery was reported"
    );
    let span = &record["async_waterfall"]["spans"][0];
    assert_eq!(span["outcome"], "clean");
    assert_eq!(span["queued_us"], 0);
    assert!(span["end_us"].as_i64().unwrap() >= span["start_us"].as_i64().unwrap());
    assert_eq!(
        detail(&second).await["async_waterfall"]["spans"][0]["shared"],
        true
    );
    let observation = json!({"t":"delivery","ts":first["ts"],"boot":"b1","seq":9000,
        "query_seq":first["seq"],"delivery":{"outcome":"sent","start_us":42,"end_us":45}});
    // Core drops a delivery timing rather than wait for a busy core.db: sent until it is kept.
    wait_for("the delivery timing", 10, || async {
        s.post(vec![observation.clone()]).await;
        detail(&first).await["trace"]["delivery"]["end_us"] == 45
    })
    .await;
    s.post(vec![observation]).await;
    assert!(detail(&second).await["trace"]["delivery"].is_null());
    s.post(batch).await;
    let mut events = s.c.state.events.subscribe();
    let cached = traced();
    s.post(vec![cached.clone(), s.query("untraced.example.org")])
        .await;
    wait_for("cached admission timing", 10, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_trace_queries").await == 3
    })
    .await;
    let record = detail(&cached).await;
    // A cache hit has no later terminal write to refresh an inspector opened before the link.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let event = events.recv().await.unwrap();
            if event.kind == "lookup_trace"
                && event.data["records"].as_array().unwrap().contains(&record["id"])
            {
                break;
            }
        }
    })
    .await
    .expect("committed admission names its log detail");
    let span = &record["async_waterfall"]["spans"][0];
    assert_eq!(span["outcome"], "cached_clean");
    assert!(span["start_us"].is_null());
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_trace_queries").await,
        3
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_waterfall_writes_preserve_shared_lookup_verdicts_and_blocks() {
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1d"], "jitter": "0s"}})),
        json!({"id":"kids","name":"Kids","lookup_providers":[{"provider":"q9","timing":"after_answer"}]}),
        by_name(),
    )
    .await;
    for (i, table) in ["lookup_trace_queries", "lookup_trace_results"]
        .into_iter()
        .enumerate()
    {
        s.c.state
            .db
            .write(move |db| {
                db.execute_batch(&format!(
                    "DROP TRIGGER IF EXISTS fail_timing;
                 CREATE TRIGGER fail_timing BEFORE INSERT ON {table}
                 BEGIN SELECT RAISE(ROLLBACK, 'timing storage unavailable'); END;"
                ))?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        let name = format!("bad{i}.example.org");
        let mut traced = s.query(&name);
        traced["us"]["trace"] = json!({"spans": [], "truncated": false});
        let id = picket_core::logs::record::record_id(
            traced["ts"].as_str().unwrap(),
            &s.edge.id,
            "b1",
            traced["seq"].as_i64().unwrap(),
        );
        s.post(vec![traced, s.query(&name)]).await;
        tokio::time::timeout(
            Duration::from_secs(10),
            s.c.state.lookups.wait_released("q9", &name),
        )
        .await
        .unwrap();
        wait_for("provider verdict and Block", 10, || async {
            q::<i64>(&s.c, "SELECT count(*) FROM lookup_blocks").await == (i + 1) as i64
                && q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue WHERE reason='recheck' AND json_type(context_json, '$.need')='null'").await == (i + 1) as i64
        }).await;
        assert_eq!(s.module.calls(), (i + 1) as u64);
        if i == 1 {
            wait_for("the admission's timing", 10, || async {
                q::<i64>(&s.c, "SELECT count(*) FROM lookup_trace_queries").await == 1
            })
            .await;
        }
        let (status, record) = common::bundles::get(&s.c, &format!("/logs/{id}")).await;
        assert_eq!(status, 200);
        assert!(record["trace"].is_object());
        if i == 0 {
            assert!(record["async_waterfall"].is_null());
        } else {
            assert_eq!(record["async_waterfall"]["spans"][0]["outcome"], "unavailable");
        }
    }
}

/// Source (a): a failed sync lookup is retried after `after_answer_timeout_ms` + 5 s, so the edge's
/// late answer arrives first and settles it without a call; another retry with no late answer
/// calls. `retries` off queues nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retries_wait_for_late_answers() {
    let s = Setup::new(
        http_json(json!({"after_answer_timeout_ms": 100})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    let g = s.generation("q9");
    let item = |verdict: &str| {
        json!([{"provider": "q9", "verdict": verdict, "cached": false, "gen": g, "ms": 150,
                "timed_out": true, "retry": true}])
    };
    let mut a = s.query("bad.late.example");
    a["lookups"] = item("timeout");
    let mut b = s.query("bad.nolate.example");
    b["lookups"] = item("error");
    s.post(vec![a, b]).await;
    assert_eq!(
        q::<String>(
            &s.c,
            "SELECT reason FROM lookup_queue WHERE name = 'bad.late.example'"
        )
        .await,
        "retry"
    );
    // The late answer for the first.
    s.post(vec![s.late("q9", "bad.late.example", "block", &now_ts())])
        .await;
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_secs(2));
    picket_core::lookups::queue::turn(&s.c.state).await.unwrap();
    assert_eq!(
        s.module.calls(),
        0,
        "no attempt before after_answer_timeout_ms + 5 s"
    );
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_secs(30));
    wait_for("the retries to be done", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    assert_eq!(s.module.calls(), 1, "only the retry without a late answer called");
    assert_eq!(
        q::<String>(
            &s.c,
            "SELECT source FROM lookup_verdicts WHERE name = 'bad.late.example'"
        )
        .await,
        s.edge.id
    );
    assert_eq!(
        q::<String>(
            &s.c,
            "SELECT source FROM lookup_verdicts WHERE name = 'bad.nolate.example'"
        )
        .await,
        "core"
    );
    // retries off: nothing queued.
    let mut p = s.c.state.config.model().await.unwrap().lookup_providers["q9"].clone();
    p.settings.retries = false;
    s.c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Update("q9".into(), serde_json::to_value(&p).unwrap()),
            Actor::cli(),
            Some(false),
        )
        .await
        .unwrap();
    wait_for("retries off", 10, || async {
        !s.c.state.lookups.model().lookup_providers["q9"].settings.retries
    })
    .await;
    let mut c2 = s.query("bad.off.example");
    c2["lookups"] = item("rejected");
    s.post(vec![c2]).await;
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
}

/// A provider that has a route while `routed`, except for names that begin with `away`.
fn routed_module(routed: &Arc<std::sync::atomic::AtomicBool>) -> Arc<ScriptedModule> {
    let routed = routed.clone();
    ScriptedModule::new("http_json", move |_cfg, name, _n| {
        let routed = routed.load(Ordering::SeqCst) && !name.starts_with("away");
        Box::pin(async move {
            if !routed {
                return Err(LookupError::RouteUnavailable("no route".into()));
            }
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    })
}

/// What the queue holds, without the note of what was asked since the last claim: the first claim takes it.
async fn queued(c: &Core) -> Vec<(String, i64, String, String)> {
    c.state
        .db
        .read(|c| {
            let mut st = c.prepare(
                "SELECT name, attempts, next_at, json_remove(context_json, '$.async_merge') FROM lookup_queue ORDER BY name",
            )?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            Ok::<_, anyhow::Error>(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
        .unwrap()
}

async fn waiting_reason(c: &Core) -> Option<picket_core::queues::WaitingReason> {
    use picket_core::queues::{registry, report::QueueReport};
    let queue = registry::ALL.iter().find(|q| q.id() == "lookup").unwrap();
    queue.counts(&c.state).await.unwrap().waiting
}

/// While there is no route to a provider, its names stay as they are: one of them is tried every 30 s, no
/// row changes and no attempt is used, however long it takes. All are asked at once when the routes change,
/// or when the one that is tried gets through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_without_a_route_stay_as_they_are() {
    for routes_change in [true, false] {
        let routed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let time = picket_core::clock::ManualTime::new();
        let s = Setup::with_time(
            vec![http_json(json!({}))],
            json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
            routed_module(&routed),
            Some(&time),
            true,
        )
        .await;
        let state = &s.c.state;
        let names = ["a.example", "b.example", "c.example"];
        let released = async || {
            for name in names {
                state.lookups.wait_released("q9", name).await;
            }
        };
        s.post(names.iter().map(|n| s.query(n)).collect()).await;
        wait_for("the provider to be held", 10, || async {
            waiting_reason(&s.c).await == Some(picket_core::queues::WaitingReason::WaitingForRoute)
        })
        .await;
        released().await;
        let before = queued(&s.c).await;
        assert_eq!(before.len(), 3);
        for _ in 0..10 {
            let calls = s.module.calls();
            time.advance(picket_core::lookups::ROUTE_PROBE);
            // The dispatcher can have been about to sleep: its deadline is then counted from the new time.
            picket_core::lookups::queue::turn(state).await.unwrap();
            wait_for("one name to be tried", 10, || async { s.module.calls() > calls }).await;
            released().await;
            picket_core::lookups::queue::turn(state).await.unwrap();
            assert_eq!(s.module.calls(), calls + 1);
        }
        assert_eq!(queued(&s.c).await, before);
        assert!(before.iter().all(|row| row.1 == 0), "{before:?}");
        assert_eq!(state.lookups.core_cache_counts("q9"), (0, 0));

        let calls = s.module.calls();
        routed.store(true, Ordering::SeqCst);
        if routes_change {
            state.routes.invalidate();
        } else {
            // An edge has answered two of them meanwhile. Trying these makes no call, so another follows at once.
            let answered = ["a.example", "b.example"];
            s.post(
                answered
                    .iter()
                    .map(|n| s.late("q9", n, "clean", &now_ts()))
                    .collect(),
            )
            .await;
            time.advance(picket_core::lookups::ROUTE_PROBE);
            // The dispatcher can have been about to sleep: its deadline is then counted from the new time.
            picket_core::lookups::queue::turn(state).await.unwrap();
        }
        wait_for("all answers", 10, || async {
            q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await == 3 && queued(&s.c).await.is_empty()
        })
        .await;
        assert_eq!(waiting_reason(&s.c).await, None);
        assert_eq!(s.module.calls() - calls, if routes_change { 3 } else { 1 });
    }
}

/// If only some names of a provider have no route, as a plugin can ask another host for each, these are put
/// off and the others go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_without_a_route_of_its_own_doesnt_hold_the_others() {
    let routed = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::with_time(
        vec![http_json(json!({}))],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        routed_module(&routed),
        Some(&time),
        true,
    )
    .await;
    s.post(vec![s.query("first.example")]).await;
    wait_for("the first answer", 10, || async { queued(&s.c).await.is_empty() }).await;
    let asked = s.c.state.clock.now();
    s.post(vec![s.query("away.example")]).await;
    let later = ts_at(asked + jiff::SignedDuration::try_from(picket_core::lookups::ROUTE_PROBE).unwrap());
    wait_for("the name to be put off", 10, || async {
        matches!(queued(&s.c).await.as_slice(), [(_, 0, next, _)] if *next == later)
    })
    .await;
    s.post(vec![s.query("other.example")]).await;
    wait_for("the other's answer", 10, || async {
        queued(&s.c).await.len() == 1
    })
    .await;
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await, 2);
}

/// A re-check that finds no route gives its share of `max_per_day` back, and stays due.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recheck_without_a_route_costs_none_of_the_days_share() {
    let routed = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::with_time(
        vec![http_json(
            json!({"recheck": {"enabled": true, "after": ["24h"], "jitter": "0s", "max_per_day": 1}}),
        )],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        routed_module(&routed),
        Some(&time),
        true,
    )
    .await;
    s.post(vec![s.query("a.example")]).await;
    wait_for("the first answer", 10, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await == 1
    })
    .await;
    s.c.state.lookups.wait_released("q9", "a.example").await;
    let before = queued(&s.c).await;
    assert_eq!(before.len(), 1);
    routed.store(false, Ordering::SeqCst);
    // Past the time that was asked, which is the host's own clock.
    time.advance(Duration::from_secs(25 * 3600));
    picket_core::lookups::queue::turn(&s.c.state).await.unwrap();
    wait_for("the re-check to find no route", 10, || async {
        s.module.calls() == 2
    })
    .await;
    s.c.state.lookups.wait_released("q9", "a.example").await;
    assert_eq!(queued(&s.c).await, before);
    assert_eq!(
        q::<i64>(&s.c, "SELECT coalesce(sum(count), 0) FROM lookup_recheck_days").await,
        0
    );
}

/// A plugin that runs `module` in this process, unless it is in a pause.
struct Pausing {
    module: Arc<ScriptedModule>,
    until: std::sync::Mutex<Option<tokio::time::Instant>>,
}

#[async_trait::async_trait]
impl Runner for Pausing {
    async fn describe(&self, config: &Value) -> Result<ConfigDescription, Declined> {
        ConfigDescription::of(&*self.module, config).map_err(Declined::Refused)
    }
    async fn lookup(
        &self,
        ctx: &LookupCtx,
        config: &Value,
        names: &[&str],
        _: bool,
    ) -> Result<BTreeMap<String, Answer>, LookupError> {
        if self.paused_until().is_some() {
            return Err(LookupError::RouteUnavailable("in the pause".into()));
        }
        let answer = self.module.lookup(ctx, config, names[0]).await?;
        Ok(BTreeMap::from([(names[0].to_owned(), answer)]))
    }
    fn paused_until(&self) -> Option<tokio::time::Instant> {
        self.until
            .lock()
            .unwrap()
            .filter(|t| *t > tokio::time::Instant::now())
    }
}

/// While the plugin of a provider is missing, or in its pause after a crash, the names that wait for it cost
/// nothing: no row is written and no call counted, however long that takes. Another provider goes on, and
/// they are asked once the plugin can be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_that_wait_for_a_plugin_stay_as_they_are() {
    use picket_core::queues::{WaitingReason, registry, report::QueueReport};
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::with_time(
        vec![
            named_provider("q9", json!({})),
            json!({"id": "dns", "name": "DNS", "module": "dns", "recheck": {"enabled": false},
                "config": {"servers": {"group": "cloudflare"}}}),
        ],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [
            {"provider": "q9", "timing": "after_answer"}, {"provider": "dns", "timing": "after_answer"}]}),
        by_name(),
        Some(&time),
        true,
    )
    .await;
    let state = &s.c.state;
    let runs = Arc::new(Pausing {
        module: s.module.clone(),
        until: Default::default(),
    });
    let other = ScriptedModule::new("dns", |_, _, _| {
        Box::pin(async {
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let put = async |runner: Result<Arc<dyn Runner>, String>| {
        let mut registry = picket_lookup::Registry::empty();
        registry.insert(other.clone());
        let plugin = Plugin::new("build".into(), ModuleDescription::of(&*s.module), [], runner);
        registry.set_plugin(Arc::new(plugin)).unwrap();
        state.lookups.set_registry(state, registry).await;
    };
    let rows = async || {
        let read = |c: &rusqlite::Connection| {
            let mut st = c.prepare("SELECT * FROM lookup_queue WHERE provider_id = 'q9' ORDER BY name")?;
            let columns = st.column_count();
            let rows = st.query_map([], |r| {
                (0..columns)
                    .map(|i| r.get::<_, rusqlite::types::Value>(i))
                    .collect()
            })?;
            Ok::<_, anyhow::Error>(rows.collect::<rusqlite::Result<Vec<Vec<_>>>>()?)
        };
        state.db.read(read).await.unwrap()
    };
    let calls = || state.lookups.client("q9").unwrap().metrics().calls;

    put(Err("the plugin was removed".into())).await;
    let names = ["a.example", "b.example", "c.example"];
    s.post(names.iter().map(|n| s.query(n)).collect()).await;
    wait_for("the other provider's answers", 10, || async {
        other.calls() == 3 && q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 3
    })
    .await;
    let before = rows().await;
    assert_eq!(before.len(), 3);
    let waits = async || {
        for _ in 0..10 {
            time.advance(Duration::from_secs(60));
            picket_core::lookups::queue::turn(state).await.unwrap();
        }
        assert_eq!(rows().await, before);
        assert_eq!((calls(), s.module.calls()), (0, 0));
        let queue = registry::ALL.iter().find(|q| q.id() == "lookup").unwrap();
        let counts = queue.counts(state).await.unwrap();
        assert_eq!(counts.waiting, Some(WaitingReason::WaitingForPlugin));
    };
    waits().await;
    let end = tokio::time::Instant::now() + Duration::from_secs(3600);
    *runs.until.lock().unwrap() = Some(end);
    put(Ok(runs.clone())).await;
    waits().await;

    *runs.until.lock().unwrap() = None;
    picket_core::lookups::queue::turn(state).await.unwrap();
    wait_for("their answers", 10, || async { rows().await.is_empty() }).await;
    assert_eq!((calls(), s.module.calls()), (3, 3));
}

/// A retry queued before `retries` was turned off makes no call: it is dropped and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turning_retries_off_drops_the_queued_ones() {
    let s = Setup::new(
        http_json(json!({"after_answer_timeout_ms": 120_000})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    let mut failed = s.query("bad.queued.example");
    failed["lookups"] = json!([{"provider": "q9", "verdict": "error", "cached": false,
        "gen": s.generation("q9"), "ms": 150, "timed_out": false, "retry": true}]);
    s.post(vec![failed]).await;
    assert_eq!(
        q::<String>(&s.c, "SELECT reason FROM lookup_queue").await,
        "retry"
    );
    s.update_q9(|p| p.settings.retries = false).await;
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_mins(3));
    wait_for("the retry to be dropped", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    assert_eq!(s.module.calls(), 0);
    assert_eq!(
        counter(
            &s.c,
            "lookup_dropped",
            &[("provider", "q9"), ("reason", "retries_off")]
        ),
        1.0
    );
}

/// For a name with an odd label the edge asks about the domain it is in: the verdict and the retry are
/// that domain's. An item for a name the provider wasn't asked about gives neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_with_an_odd_label_files_its_lookup_under_the_domain_asked_about() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    let g = s.generation("q9");
    let ask = |name: &str, item: Value| {
        let mut r = s.query(name);
        r["lookups"] = json!([{"provider": "q9", "gen": g, "ms": 1}]);
        r["lookups"][0]
            .as_object_mut()
            .unwrap()
            .extend(item.as_object().unwrap().clone());
        r
    };
    let records = vec![
        ask(
            "a!.bad.one.example",
            json!({"verdict": "block", "cached": false, "timed_out": false, "retry": false, "obtained_at": now_ts()}),
        ),
        ask(
            "a!.bad.two.example",
            json!({"verdict": "timeout", "cached": false, "timed_out": true, "retry": true}),
        ),
        ask(
            "a!.bad.three.example",
            json!({"verdict": "unknown", "cached": false, "timed_out": false, "retry": false}),
        ),
    ];
    s.post(records).await;
    assert_eq!(
        q::<String>(&s.c, "SELECT group_concat(name) FROM lookup_verdicts").await,
        "bad.one.example"
    );
    assert_eq!(
        q::<String>(
            &s.c,
            "SELECT group_concat(name) FROM lookup_queue WHERE reason = 'retry'"
        )
        .await,
        "bad.two.example"
    );
}

/// Restarts (README §2 Restarts): a queue item persisted by an earlier run is worked after the
/// start, and a Block whose answer check an earlier run claimed but didn't finish is checked
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persisted_work_resumes_after_a_restart() {
    let (dir, _init, _w, _e) = common::init_dir();
    common::set_settings(dir.path(), json!({"web": {"tls": "off"}}));
    let due = Timestamp::now() + jiff::SignedDuration::from_secs(3);
    {
        // What a core that stopped left behind.
        let opts = picket_core::db::DbOptions::core(dir.path());
        let mut db = picket_core::db::open_connection(&opts, 1024).unwrap();
        let tx = db.transaction().unwrap();
        picket_core::config::store::apply(
            &tx,
            jiff::Timestamp::now(),
            EntityKind::LookupProvider,
            Op::Create(http_json(json!({}))),
            &Actor::cli(),
            None,
        )
        .unwrap();
        picket_core::config::store::apply(
            &tx, jiff::Timestamp::now(),
            EntityKind::Profile,
            Op::Create(
                json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
            ),
            &Actor::cli(),
            None,
        )
        .unwrap();
        let ctx = json!({"need": {"kind": "after_answer", "due_at": ts_at(due)}, "profiles": ["kids"]});
        tx.execute(
            "INSERT INTO lookup_queue(provider_id, name, reason, first_seen, attempts, next_at, context_json, class)
             VALUES ('q9', 'bad.queued.example', 'after_answer', ?1, 0, ?2, ?3, 1)",
            rusqlite::params![now_ts(), ts_at(due), ctx.to_string()],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO lookup_blocks(provider_id, name, obtained_at, source, answers_checked, generation)
             SELECT 'q9', 'evil.claimed.example', ?1, 'core', 1, cache_generation FROM lookup_providers WHERE id = 'q9'",
            [now_ts()],
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let stop = tokio_util::sync::CancellationToken::new();
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    // Another test's child process can briefly hold the directory lock (`common::start_core_in`).
    let mut retry = common::wait::Retry::new(
        Duration::from_secs(2),
        Duration::from_millis(20),
        Duration::from_millis(20),
    );
    let (state, _info) = loop {
        match picket_core::run::start_with(dir.path(), stop.clone(), opts.clone()).await {
            Err(e) if e.code == picket_core::error::EXIT_IN_USE && retry.again().await => {}
            r => break r.unwrap(),
        }
    };
    let module = by_name();
    let mut r = picket_core::modules::lookup::builtin();
    r.insert(module.clone());
    state.lookups.set_registry(&state, r).await;
    let one = |sql: &'static str| {
        let st = state.clone();
        async move {
            st.db
                .read(move |db| Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get::<_, i64>(0))?))
                .await
                .unwrap()
        }
    };
    wait_for("the persisted lookup worked", 20, || async {
        one("SELECT count(*) FROM lookup_verdicts WHERE name = 'bad.queued.example' AND source = 'core'")
            .await
            == 1
    })
    .await;
    assert_eq!(module.calls(), 1);
    wait_for("the claimed Block checked again", 20, || async {
        one("SELECT answers_checked FROM lookup_blocks WHERE name = 'evil.claimed.example'").await == 2
    })
    .await;
    stop.cancel();
}

/// Two lookup providers from one module (build-and-test.md §5 "Lookup providers", "Verdict
/// caches"): each has its own client, queue items, verdicts, generation and verdict set; a flush
/// or a save with **Clear cached verdicts on save** ticked moves only its own generation on (its
/// verdicts go, its set starts from a new base), unticked keeps them; the other's stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_providers_from_one_module_keep_their_own_caches() {
    let s = Setup::with(
        vec![
            http_json(json!({})),
            http_json(json!({"id": "am", "name": "AM",
                "config": {"url": "https://other.example/v1/{domain}", "verdict": {"path": "$.score", "block_if": ">= 9"}}})),
        ],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [
            {"provider": "q9", "timing": "after_answer"}, {"provider": "am", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    s.post(vec![s.query("bad.both.example")]).await;
    wait_for("both providers' verdicts", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE name = 'bad.both.example'",
        )
        .await
            == 2
    })
    .await;
    assert_eq!(s.module.calls(), 2, "one call per provider");
    assert_ne!(s.generation("q9"), s.generation("am"));
    // Unticked: the save keeps the verdicts and the generation.
    let g_am = s.generation("am");
    let mut p = s.c.state.config.model().await.unwrap().lookup_providers["am"].clone();
    p.config["verdict"]["block_if"] = json!(">= 8");
    s.c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Update("am".into(), serde_json::to_value(&p).unwrap()),
            Actor::cli(),
            Some(false),
        )
        .await
        .unwrap();
    assert_eq!(
        s.c.state.config.model().await.unwrap().lookup_providers["am"].cache_generation,
        g_am
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE provider_id = 'am'"
        )
        .await,
        1
    );
    // Ticked: a new generation; only am's verdicts go.
    p.config["verdict"]["block_if"] = json!(">= 7");
    s.c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Update("am".into(), serde_json::to_value(&p).unwrap()),
            Actor::cli(),
            Some(true),
        )
        .await
        .unwrap();
    assert_ne!(
        s.c.state.config.model().await.unwrap().lookup_providers["am"].cache_generation,
        g_am
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE provider_id = 'am'"
        )
        .await,
        0
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE provider_id = 'q9'"
        )
        .await,
        1
    );
    // A flush of q9 leaves am alone.
    s.post(vec![s.query("bad.again.example")]).await;
    wait_for("am's new verdict", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE provider_id = 'am'",
        )
        .await
            == 1
    })
    .await;
    let r = common::bundles::ui(&s.c, Method::POST, "/lookup-providers/q9/flush")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE provider_id = 'q9'"
        )
        .await,
        0
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE provider_id = 'am'"
        )
        .await,
        1
    );
    // An unknown provider: 404.
    let r = common::bundles::ui(&s.c, Method::POST, "/lookup-providers/nope/flush")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
}

/// L2 — core.md §7 Sources (b) ("within the attachment's and the provider's scope"); providers.md
/// §4 Scope; edge.md §10 Scope: an async attachment calls only for names in scope. The provider's
/// default `lookup-exclude` keeps `printer.lan` out; an attachment's `include_bundles` keeps every
/// other name out and its `exclude_bundles` applies like the provider's; a profile that no longer
/// attaches the provider asks for no call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn async_attachments_call_only_within_their_scope() {
    let (module, log) = recording();
    let s = Setup::with(
        vec![
            http_json(json!({})),
            named_provider("q2", json!({"scope": {"exclude_bundles": []}})),
            named_provider("q3", json!({"scope": {"exclude_bundles": []}})),
        ],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [
            {"provider": "q9", "timing": "after_answer"},
            {"provider": "q2", "timing": "after_answer", "include_bundles": ["lookup-exclude"]},
            {"provider": "q3", "timing": "after_answer", "exclude_bundles": ["lookup-exclude"]}]}),
        module,
    )
    .await;
    // `lookup-exclude` with its rules applied (`||lan^` and one more).
    common::bundles::save(
        &s.c,
        "lookup-exclude",
        "||local^\n||lan^\n||arpa^\n||home.arpa^\n||excluded.example^\n",
    )
    .await;
    s.post(vec![s.query("printer.lan"), s.query("www.example.org")])
        .await;
    wait_for("the queue to settle", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    let mut calls = log.lock().unwrap().clone();
    calls.sort();
    let pair = |u: &str, n: &str| (u.to_string(), n.to_string());
    assert_eq!(
        calls,
        vec![
            pair("https://lookup.example/{domain}", "www.example.org"),
            pair("https://q2.example/{domain}", "printer.lan"),
            pair("https://q3.example/{domain}", "www.example.org"),
        ]
    );
    // The profile no longer attaches q3: a queued item for it makes no call.
    s.c.state
        .config
        .apply(
            EntityKind::Profile,
            Op::Update(
                "kids".into(),
                json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
            ),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    wait_for("the runtime to see the change", 10, || async {
        s.c.state.lookups.model().profiles["kids"]
            .edge
            .lookup_providers
            .len()
            == 1
    })
    .await;
    let ctx = json!({"need": {"kind": "after_answer", "due_at": now_ts()}, "profiles": ["kids"]});
    let c2 = ctx.to_string();
    s.c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO lookup_queue(provider_id, name, reason, first_seen, attempts, next_at, context_json, class)
                 VALUES ('q3', 'detached.example.org', 'after_answer', ?1, 0, ?1, ?2, 1)",
                rusqlite::params![now_ts(), c2],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    wait_for("the detached item to go", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    assert_eq!(log.lock().unwrap().len(), 3, "no call for a detached provider");
}

/// #170: scope follows a bundle edit that leaves its feeds' runs as they were. An attachment's
/// `exclude_bundles` names a bundle whose feed holds a wildcard rule. While the member takes only
/// `ip` rules, the rule doesn't apply and the name is called; once the member takes `dns` rules
/// too, a name the rule matches is out of scope at once (the patterns used to stay cached under
/// the bundle's unchanged runs).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scope_follows_a_bundle_edit_that_leaves_the_runs_alone() {
    let (module, log) = recording();
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        module,
    )
    .await;
    common::bundles::manual_feed(&s.c, "px", json!({})).await;
    common::bundles::save(&s.c, "px", "||pat*.example.org^\n").await;
    let bundle = |types: Value| json!({"id": "pxb", "name": "pxb", "purpose": "lookup_scope", "feeds": [{"feed": "px", "rule_types": types}]});
    common::bundles::put_entity(&s.c, "bundles", "pxb", bundle(json!(["ip"]))).await;
    common::bundles::put_entity(
        &s.c,
        "profiles",
        "kids",
        json!({"id": "kids", "name": "Kids", "lookup_providers": [
            {"provider": "q9", "timing": "after_answer", "exclude_bundles": ["pxb"]}]}),
    )
    .await;
    wait_for("the runtime to see the attachment", 10, || async {
        s.c.state.lookups.model().profiles["kids"].edge.lookup_providers[0]
            .exclude_bundles
            .len()
            == 1
    })
    .await;
    let called = |n: &'static str| {
        let log = log.clone();
        move || {
            let log = log.clone();
            async move { log.lock().unwrap().iter().any(|(_, name)| name == n) }
        }
    };
    let settled = || async { q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0 };
    s.post(vec![s.query("pat1.example.org"), s.query("ctrl1.example.org")])
        .await;
    wait_for("the calls", 20, called("ctrl1.example.org")).await;
    wait_for("the queue to settle", 20, settled).await;
    assert!(
        called("pat1.example.org")().await,
        "the member takes no dns rules: in scope"
    );
    // The member takes dns rules too: same runs, new definition.
    common::bundles::put_entity(&s.c, "bundles", "pxb", bundle(json!(["dns", "ip"]))).await;
    wait_for("the runtime to see the edit", 10, || async {
        s.c.state.lookups.model().bundles["pxb"].feeds[0]
            .rule_types
            .as_ref()
            .is_some_and(|t| t.len() == 2)
    })
    .await;
    s.post(vec![s.query("pat2.example.org"), s.query("ctrl2.example.org")])
        .await;
    wait_for("the calls", 20, called("ctrl2.example.org")).await;
    wait_for("the queue to settle", 20, settled).await;
    assert!(
        !called("pat2.example.org")().await,
        "the edit excludes it at once: {:?}",
        log.lock().unwrap()
    );
}

/// A failed lookup of the edge is tried again only for a query type that the provider is asked about by now, also
/// when that changed after the lookups' runtime last read the configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_is_queued_only_for_the_types_in_scope() {
    let (module, log) = recording();
    let s = Setup::new(
        http_json(json!({"scope": {"qtypes": ["A"]}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        module,
    )
    .await;
    let g = s.generation("q9");
    let ask = |name: &str, qtype: &str, retry: bool| {
        let mut r = s.query(name);
        r["qtype"] = json!(qtype);
        if retry {
            r["lookups"] = json!([{"provider": "q9", "verdict": "timeout", "cached": false, "gen": g, "ms": 150,
                "timed_out": true, "retry": true}]);
        }
        r
    };
    let called = || {
        let calls = log.lock().unwrap();
        calls.iter().map(|(_, n)| n.clone()).collect::<Vec<_>>()
    };
    s.post(vec![
        ask("retry.text.example", "TXT", true),
        ask("text.example", "TXT", false),
        ask("address.example", "A", false),
    ])
    .await;
    wait_for("the lookup", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    assert_eq!(called(), ["address.example"]);
    // The type goes behind the runtime's back, as just before it reads a saved change.
    s.c.state
        .db
        .write(|db| {
            let sql = "UPDATE lookup_providers SET scope_json = json_set(scope_json, '$.qtypes', json('[]'))";
            Ok::<_, anyhow::Error>(db.execute(sql, [])?)
        })
        .await
        .unwrap();
    s.post(vec![
        ask("two.example", "A", false),
        ask("retry.two.example", "A", true),
    ])
    .await;
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    assert_eq!(called(), ["address.example"]);
}

/// A lookup that is claimed but waits for its turn while it is dropped makes no call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_lookup_that_waits_for_its_turn_makes_no_call() {
    let s = Setup::new(
        http_json(json!({"scope": {"qtypes": ["A", "TXT"]}, "limits": {"max_inflight": 1}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    // Another job has the provider's turn.
    let light = &s.c.state.scheduler.light;
    let (done, wait) = tokio::sync::oneshot::channel::<()>();
    let lane = picket_core::lookups::lane_key("q9");
    let other = light.spawn(Some(&lane), wait).unwrap();
    s.post(vec![s.query("one.example"), s.query("two.example")]).await;
    wait_for("both lookups to wait for their turn", 20, || async {
        light.depth() == 3
    })
    .await;
    s.update_q9(|p| p.settings.scope.qtypes.retain(|t| t != "TXT"))
        .await;
    done.send(()).unwrap();
    other.await.unwrap().unwrap();
    for name in ["one.example", "two.example"] {
        s.c.state.lookups.wait_released("q9", name).await;
    }
    assert_eq!(s.module.calls(), 0);
}

/// A call that runs while its queued lookup is dropped ends as ever, and doesn't bring it back: neither its
/// answer nor its failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_call_doesnt_bring_back_a_dropped_lookup() {
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let gate = release.clone();
    let module = ScriptedModule::new("http_json", move |_cfg, name, _n| {
        let (gate, fails) = (gate.clone(), name.starts_with("fails"));
        Box::pin(async move {
            gate.acquire().await.unwrap().forget();
            if fails {
                return Err(LookupError::Failed(anyhow::anyhow!("down")));
            }
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let s = Setup::new(
        http_json(json!({"scope": {"qtypes": ["A", "TXT"]}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        module.clone(),
    )
    .await;
    s.post(vec![s.query("fails.example"), s.query("answers.example")])
        .await;
    wait_for("both calls to run", 20, || async { module.calls() == 2 }).await;
    s.update_q9(|p| p.settings.scope.qtypes.retain(|t| t != "TXT"))
        .await;
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    release.add_permits(2);
    for name in ["fails.example", "answers.example"] {
        s.c.state.lookups.wait_released("q9", name).await;
    }
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    assert_eq!(
        q::<String>(&s.c, "SELECT group_concat(name) FROM lookup_verdicts").await,
        "answers.example"
    );
    assert_eq!(module.calls(), 2);
}

/// Core doesn't know which client or query type a name's lookup is for. Where a rule or an exception of a scope
/// bundle depends on that for the name, it makes no call. Other names are looked up as ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_that_a_scope_holds_for_some_queries_only_isnt_looked_up() {
    let (module, log) = recording();
    let profile = |provider: Value| json!({"id": "kids", "name": "Kids", "lookup_providers": [provider]});
    let s = Setup::new(
        http_json(json!({"scope": {"exclude_bundles": []}})),
        profile(json!({"provider": "q9", "timing": "after_answer"})),
        module,
    )
    .await;
    common::bundles::manual_feed(&s.c, "cf", json!({})).await;
    common::bundles::save(
        &s.c,
        "cf",
        "||plain.example^\n||typed.example^$dnstype=AAAA\n||kid.example^$client=192.0.2.7\n\
         ||lifted.example^\n@@||lifted.example^$client=192.0.2.7\n\
         ||sure.example^\n||sure.example^$dnstype=AAAA\n||pat*.example^$dnstype=AAAA\n\
         ||itself.example^$dnstype=AAAA,dnsrewrite=ex.itself.example\n||itself.example^$dnstype=A,dnsrewrite=192.0.2.1\n",
    )
    .await;
    let bundle = json!({"id": "cb", "name": "cb", "purpose": "lookup_scope", "feeds": [{"feed": "cf"}]});
    common::bundles::put_entity(&s.c, "bundles", "cb", bundle).await;
    let mut wanted = 0;
    for (list, called) in [
        ("exclude_bundles", &["other.example"][..]),
        ("include_bundles", &["plain.example", "sure.example"]),
    ] {
        let att = json!({"provider": "q9", "timing": "after_answer", list: ["cb"]});
        common::bundles::put_entity(&s.c, "profiles", "kids", profile(att)).await;
        wait_for("the runtime to see the attachment", 10, || async {
            let model = s.c.state.lookups.model();
            let att = &model.profiles["kids"].edge.lookup_providers[0];
            let lists = (att.exclude_bundles.len(), att.include_bundles.len());
            lists == if list == "exclude_bundles" { (1, 0) } else { (0, 1) }
        })
        .await;
        let names = [
            "plain", "typed", "kid", "lifted", "sure", "pat1", "itself", "other",
        ];
        // Each list with names of its own, so that no verdict of the first round counts.
        let prefix = &list[..2];
        let queries = names.map(|n| s.query(&format!("{prefix}.{n}.example")));
        s.post(queries.to_vec()).await;
        wait_for("the queue to settle", 20, || async {
            q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
        })
        .await;
        let mut got: Vec<String> = log.lock().unwrap()[wanted..]
            .iter()
            .map(|(_, n)| n.clone())
            .collect();
        got.sort();
        let want: Vec<String> = called.iter().map(|n| format!("{prefix}.{n}")).collect();
        assert_eq!(got, want, "{list}");
        wanted += want.len();
    }
}

/// A scope bundle with more pattern rules than core reads can't decide a name: the check gives
/// the caller's no-call answer, rather than reading an empty bundle that excludes nothing, or an
/// error, which left the queue row due and retried on every pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scope_bundle_past_the_pattern_cap_answers_toward_no_call() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    // It takes three feeds.
    let mut feeds = Vec::new();
    for feed in ["many", "more", "most"] {
        common::bundles::manual_feed(&s.c, feed, json!({})).await;
        let rules: String = (0..67_000)
            .map(|i| format!("||p{i}*.{feed}.example.org^\n"))
            .collect();
        common::bundles::save(&s.c, feed, &rules).await;
        feeds.push(json!({"feed": feed}));
    }
    common::bundles::put_entity(
        &s.c,
        "bundles",
        "manyb",
        json!({"id": "manyb", "name": "manyb", "purpose": "lookup_scope", "feeds": feeds}),
    )
    .await;
    wait_for("the runtime to see the bundle", 10, || async {
        s.c.state.lookups.model().bundles.contains_key("manyb")
    })
    .await;
    let entries = s.c.state.entries.clone();
    let model = s.c.state.lookups.model();
    // A name none of its patterns holds, and one they do: the answer is the caller's either way.
    for (past_cap, name) in [(true, "nothing.example.net"), (false, "p7x.many.example.org")] {
        let (entries, model) = (entries.clone(), model.clone());
        let r =
            s.c.state
                .db
                .read(move |c| {
                    Ok::<_, anyhow::Error>(picket_core::lookups::scope::in_bundle(
                        c, &entries, &model, "manyb", name, past_cap,
                    )?)
                })
                .await
                .unwrap();
        assert_eq!(r, past_cap, "{name}");
    }
}

/// A scope keeps every name its bundle lists, however alike they are written: none goes to a provider that excludes
/// them, and all go to one that takes only them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scope_leaves_out_none_of_its_names() {
    use picket_api::edge_config::LookupAttachment;
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    common::bundles::manual_feed(&s.c, "alike", json!({})).await;
    // Without `^` at the end these are patterns.
    let list: String = (0..1_500).map(|i| format!("||www.a{i:05}.example\n")).collect();
    common::bundles::save(&s.c, "alike", &list).await;
    let def =
        json!({"id": "alike", "name": "alike", "purpose": "lookup_scope", "feeds": [{"feed": "alike"}]});
    common::bundles::put_entity(&s.c, "bundles", "alike", def).await;
    wait_for("the runtime to see the bundle", 10, || async {
        s.c.state.lookups.model().bundles.contains_key("alike")
    })
    .await;
    for (list, listed) in [("include_bundles", true), ("exclude_bundles", false)] {
        for (name, in_list) in [
            ("www.a00000.example", true),
            ("www.a01499.example", true),
            ("www.a01500.example", false),
        ] {
            let (entries, model) = (s.c.state.entries.clone(), s.c.state.lookups.model());
            let attachment = json!({"provider": "q9", "timing": "after_answer", (list): ["alike"]});
            let attachment: LookupAttachment = serde_json::from_value(attachment).unwrap();
            let called =
                s.c.state
                    .db
                    .read(move |c| {
                        let provider = &model.lookup_providers["q9"];
                        Ok::<_, anyhow::Error>(picket_core::lookups::scope::in_scope(
                            c,
                            &entries,
                            &model,
                            provider,
                            &attachment,
                            name,
                        )?)
                    })
                    .await
                    .unwrap();
            assert_eq!(called, in_list == listed, "{list}: {name}");
        }
    }
}

/// A scope with one pattern more than a bundle holds leaves out none: without the last exception its name would be
/// sent to a provider that asks for the names in the scope, and without the last block to one that asks for the
/// names outside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scope_bundle_leaves_out_no_pattern() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    let most = picket_core::compiler::build::MAX_PATTERN_RULES;
    let lines = |n: usize, of: fn(usize) -> String| -> String { (0..n).map(of).collect() };
    let except = |i: usize| format!("@@www.a{i}.shop.example\n");
    let block = |i: usize| format!("||www.b{i}.example\n");
    for (id, list) in [
        ("fits", lines(most, block)),
        ("in", format!("||shop.example^\n{}", lines(most + 1, except))),
        ("out", lines(most + 1, block)),
    ] {
        common::bundles::manual_feed(&s.c, id, json!({})).await;
        common::bundles::save(&s.c, id, &list).await;
        let def = json!({"id": id, "name": id, "purpose": "lookup_scope", "feeds": [{"feed": id}]});
        common::bundles::put_entity(&s.c, "bundles", id, def).await;
    }
    wait_for("the runtime to see the bundles", 10, || async {
        let model = s.c.state.lookups.model();
        ["fits", "in", "out"]
            .iter()
            .all(|id| model.bundles.contains_key(*id))
    })
    .await;
    let last = |text: &str, n: usize| format!("www.{text}{n}");
    for (bundle, name, holds) in [
        ("fits", last("b", most - 1) + ".example", Some(true)),
        ("fits", last("b", most) + ".example", Some(false)),
        ("in", last("a", most) + ".shop.example", None),
        ("out", last("b", most) + ".example", None),
    ] {
        for undecided in [true, false] {
            let (entries, model) = (s.c.state.entries.clone(), s.c.state.lookups.model());
            let asked = name.clone();
            let r =
                s.c.state
                    .db
                    .read(move |c| {
                        Ok::<_, anyhow::Error>(picket_core::lookups::scope::in_bundle(
                            c, &entries, &model, bundle, &asked, undecided,
                        )?)
                    })
                    .await
                    .unwrap();
            assert_eq!(r, holds.unwrap_or(undecided), "{bundle}: {name}");
        }
    }
}

/// L3 — core.md §7 category_answered ("checked when either arrives"); README §2 Bounded: answers
/// in one batch are grouped by name, so many answers for one known-bad name don't hide another's;
/// the alert says how many answers the batch held, and (U9, core.md §9) its count goes up by
/// that many occurrences.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_busy_name_hides_no_other_answer() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    s.post(vec![
        s.late("q9", "bad.one.test", "block", &now_ts()),
        s.late("q9", "evil.two.test", "block", &now_ts()),
    ])
    .await;
    wait_for("both Blocks checked", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE answers_checked = 2",
        )
        .await
            == 2
    })
    .await;
    let mut lines: Vec<Value> = (0..70).map(|_| s.query("bad.one.test")).collect();
    lines.push(s.query("evil.two.test"));
    s.post(lines).await;
    let alerts =
        s.c.state
            .db
            .read(|db| {
                let mut st = db.prepare(
                    "SELECT details_json FROM alerts WHERE kind = 'category_answered' ORDER BY dedupe_key",
                )?;
                let v = st
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()?;
                Ok::<_, anyhow::Error>(v)
            })
            .await
            .unwrap();
    let details: Vec<Value> = alerts.iter().map(|d| serde_json::from_str(d).unwrap()).collect();
    let by_name = |n: &str| details.iter().find(|d| d["name"] == n).cloned();
    assert_eq!(
        by_name("bad.one.test").map(|d| d["answers"].clone()),
        Some(json!(70)),
        "{details:?}"
    );
    assert!(by_name("evil.two.test").is_some(), "{details:?}");
    let count = |key: String| {
        let st = s.c.state.clone();
        async move {
            st.alerts
                .get_by_key(&key)
                .await
                .unwrap()
                .map(|a| a.count)
                .unwrap_or(0)
        }
    };
    assert_eq!(
        count(s.ans_key("one.test")).await,
        70,
        "one occurrence per answer"
    );
    assert_eq!(count(s.ans_key("two.test")).await, 1);
}

/// A provider at its in-flight limit holds its rows back without polling: the dispatcher looks
/// again only after `CAPACITY_RECHECK`, and the queue's own call wakes it sooner by releasing its
/// claim. On the manual clock that timer never fires, so the second call can only follow the
/// release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_slot_wait_excludes_the_running_row_from_delayed_depth() {
    use picket_core::lookups::queue::CAPACITY_RECHECK;
    use picket_core::queues::{Completion, WaitingReason, registry, report::QueueReport};
    let time = picket_core::clock::ManualTime::new();
    let (s, entered, release) = held_lookup_at(false, Some(&time)).await;
    let first = s.observe(s.query("running.example")).await.pop().unwrap();
    entered.notified().await;
    let next = s.observe(s.query("waiting.example")).await.pop().unwrap();
    let queue = registry::ALL.iter().find(|q| q.id() == "lookup").unwrap();
    let counts = queue.counts(&s.c.state).await.unwrap();
    assert_eq!((counts.ready, counts.delayed, counts.in_flight), (0, 1, 1));
    assert_eq!(counts.waiting, Some(WaitingReason::ProviderBusy));
    let wait = picket_core::lookups::queue::turn(&s.c.state).await.unwrap();
    assert_eq!(
        wait, CAPACITY_RECHECK,
        "a full provider waits for a released claim"
    );
    assert_eq!(s.module.calls(), 1);
    release.notify_one();
    assert_eq!(first.wait().await.unwrap(), Completion::Done);
    assert_eq!(next.wait().await.unwrap(), Completion::Done);
    assert_eq!(s.module.calls(), 2);
}

/// A lookup put off, or wanted, while the clock ran ahead runs once it is corrected; a re-check that is due
/// in some days still waits, and one planned for a day none can be at is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookups_dated_ahead_run_once_the_clock_is_corrected() {
    let time = picket_core::clock::ManualTime::new();
    let (module, asked) = recording();
    let s = Setup::with_time(
        vec![http_json(json!({}))],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        module,
        Some(&time),
        true,
    )
    .await;
    let at = |days: i64| common::logs::ts(time.now() + jiff::SignedDuration::from_hours(24 * days));
    let need = |due: String| json!({"kind": "retry", "due_at": due});
    let rows = [
        (
            "failed.example",
            json!({"need": need(at(0)), "retry_at": at(9), "profiles": ["kids"]}),
            at(9),
        ),
        (
            "wanted.example",
            json!({"need": need(at(9)), "profiles": ["kids"]}),
            at(9),
        ),
        (
            "later.example",
            json!({"rechecks": [at(3), at(300)], "need": need(at(9)), "profiles": ["kids"]}),
            at(3),
        ),
    ];
    let put = move |db: &mut rusqlite::Connection| {
        for (name, ctx, next) in rows {
            db.execute(
                "INSERT INTO lookup_queue(provider_id, name, reason, first_seen, attempts, next_at, context_json, class)
                 VALUES ('q9', ?1, 'retry', ?2, 0, ?2, ?3, 0)",
                rusqlite::params![name, next, ctx.to_string()],
            )?;
        }
        Ok::<_, anyhow::Error>(())
    };
    s.c.state.db.write(put).await.unwrap();
    steady(&s.c, &time);
    common::logs::run_retention(&s.c).await;
    // The third's row stays, for its re-check: that one is left says nothing of its lookup.
    wait_for("the three lookups", 20, || async {
        picket_core::lookups::queue::turn(&s.c.state).await.unwrap();
        asked.lock().unwrap().len() >= 3 && q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 1
    })
    .await;
    let mut names: Vec<String> = asked.lock().unwrap().iter().map(|(_, n)| n.clone()).collect();
    names.sort();
    assert_eq!(names, ["failed.example", "later.example", "wanted.example"]);
    let left = "SELECT json_array_length(context_json, '$.rechecks') FROM lookup_queue";
    assert_eq!(q::<i64>(&s.c, left).await, 1);
}

/// A re-check whose start can't be stored is tried again once per wait, with no call, and holds up no
/// other provider's lookups meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_whose_start_cannot_be_stored_waits_before_the_next_try() {
    use std::sync::atomic::AtomicUsize;
    let time = picket_core::clock::ManualTime::new();
    let (module, asked) = recording();
    let s = Setup::with_time(
        vec![
            named_provider(
                "q9",
                json!({"recheck": {"enabled": true, "after": ["1h"], "jitter": "0s"}}),
            ),
            named_provider("q2", json!({})),
        ],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [
            {"provider": "q9", "timing": "before_answer"}, {"provider": "q2", "timing": "after_answer"}]}),
        module,
        Some(&time),
        true,
    )
    .await;
    let tries = Arc::new(AtomicUsize::new(0));
    let count = tries.clone();
    common::on_write(
        &s.c.state.db,
        "CREATE TEMP TRIGGER full BEFORE INSERT ON lookup_recheck_days
         BEGIN SELECT happened(); SELECT RAISE(FAIL, 'database or disk is full'); END",
        move || {
            count.fetch_add(1, Ordering::SeqCst);
        },
    )
    .await;
    s.observe(s.query("first.example")).await;
    // The query is stamped with the real clock, a little ahead of this one.
    time.advance(Duration::from_secs(2 * 3_600));
    common::one_try_per_wait(&time, &tries).await;
    // The clock stands still, so the re-check's claim is held, but no slot of the shared lane, and the
    // other provider is asked all the same.
    wait_for("the lane's slots to be free", 10, || async {
        s.c.state.scheduler.light.running() == 0
    })
    .await;
    s.observe(s.query("second.example")).await;
    wait_for("the other provider's answer", 10, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE name = 'second.example' AND provider_id = 'q2'",
        )
        .await
            == 1
    })
    .await;
    let asked = asked.lock().unwrap().clone();
    assert!(!asked.iter().any(|(url, _)| url.contains("q9")), "{asked:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_in_flight_answer_completes_both_same_kind_admissions() {
    let (s, entered, release) = held_lookup(false).await;
    let first = s.observe(s.query("merge.example")).await.pop().unwrap();
    entered.notified().await;
    let merged = s.observe(s.query("merge.example")).await.pop().unwrap();
    assert_ne!(first.admission_id(), merged.admission_id());
    release.notify_one();
    for r in [first, merged] {
        assert_eq!(r.wait().await.unwrap(), picket_core::queues::Completion::Done);
    }
    assert_eq!(s.module.calls(), 1);
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recheck_added_during_a_call_keeps_its_own_receipt_and_deadline() {
    let (s, entered, release) = held_lookup(true).await;
    let mut earlier = s.query("recheck.example");
    earlier["ts"] = json!(ts_at(Timestamp::now() - jiff::SignedDuration::from_hours(2)));
    let first = s.observe(earlier).await.pop().unwrap();
    entered.notified().await;
    let later = s.observe(s.query("recheck.example")).await.pop().unwrap();
    release.notify_one();
    assert_eq!(first.wait().await.unwrap(), picket_core::queues::Completion::Done);
    let mut waiting = Box::pin(later.wait());
    assert!(futures_util::poll!(&mut waiting).is_pending());
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 1);
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_hours(2));
    assert_eq!(waiting.await.unwrap(), picket_core::queues::Completion::Done);
    assert_eq!(s.module.calls(), 2);
}

/// L5 — README §2 Restarts; core.md §7: when the lookup step fails after the batch's records are
/// in their partitions, the edge's resend (all duplicates now) still adds the re-check deadlines
/// and checks the answers against Blocks; a later resend adds nothing twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_effects_survive_a_failure_after_the_partitions_commit() {
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1h"], "jitter": "0s"}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    s.post(vec![s.late("q9", "bad.resent.example", "block", &now_ts())])
        .await;
    wait_for("the Block checked", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE answers_checked = 2",
        )
        .await
            == 1
    })
    .await;
    // Inject a failure into the lookup step's transaction (its queue writes).
    s.c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_lookup_step BEFORE INSERT ON lookup_queue
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let batch = vec![s.query("bad.resent.example"), s.query("fine.resent.example")];
    let r = s.edge.post_logs_once(&batch).await;
    assert_eq!(r.status(), 503, "the lookup step failed");
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    s.c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_lookup_step")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let count = || async {
        s.c.state
            .alerts
            .get_by_key(&s.ans_key("resent.example"))
            .await
            .unwrap()
            .map(|a| a.count)
            .unwrap_or(0)
    };
    // The resend: every record is a duplicate in its partition.
    s.post(batch.clone()).await;
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await,
        2,
        "both answers' re-check deadlines"
    );
    assert_eq!(count().await, 1, "the answer checked against the Block");
    // Another resend changes nothing.
    s.post(batch).await;
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 2);
    assert_eq!(count().await, 1, "checked once");
}

async fn seed_lookup_share(s: &Setup) {
    use picket_core::lookups::queue::MAX_PER_PROVIDER;
    // The provider's share one row short of full, with work that isn't due for years.
    let seeded = now_ts();
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                 INSERT INTO lookup_queue(provider_id, name, reason, first_seen, attempts, next_at, context_json, class)
                 SELECT 'q9', 'seed' || i || '.example', 'recheck', ?2, 0, '2099-01-01T00:00:00.000000Z',
                        '{\"rechecks\":[\"2099-01-01T00:00:00.000000Z\"]}', 2 FROM n",
                rusqlite::params![MAX_PER_PROVIDER - 1, seeded],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::lookups::queue::recover(&s.c.state).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_outbox_flush_preserves_the_admission_receipts() {
    use picket_core::lookups::ingest::{QueryInfo, apply_observed};
    use picket_core::queues::{Completion, DropReason};
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    ).await;
    seed_lookup_share(&s).await;
    s.c.state
        .metrics_db
        .write(|c| {
            c.execute_batch(
                "CREATE TEMP TRIGGER keep_outbox BEFORE INSERT ON outbox_applied
            BEGIN SELECT RAISE(ABORT, 'delay outbox delivery'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let queries = ["first.example", "second.example"]
        .map(|name| QueryInfo::of(&serde_json::from_value(s.query(name)).unwrap(), false));
    let (applied, receipts) = apply_observed(
        &s.c.state,
        &s.edge.id,
        &s.edge.fingerprint,
        queries.into(),
        vec![],
    )
    .await
    .unwrap()
    .expect("the edge key holds");
    assert_eq!((applied.queued, applied.dropped), (1, 1));
    let mut done = 0;
    let mut dropped = 0;
    for receipt in receipts {
        match receipt.wait().await.unwrap() {
            Completion::Done => done += 1,
            Completion::Dropped(DropReason::Full) => dropped += 1,
            other => panic!("unexpected completion {other:?}"),
        }
    }
    assert_eq!((done, dropped, s.module.calls()), (1, 1, 1));
    assert!(q::<i64>(&s.c, "SELECT count(*) FROM metric_outbox").await > 0);
    s.c.state
        .metrics_db
        .write(|c| {
            c.execute_batch("DROP TRIGGER keep_outbox")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::metrics::outbox::flush(&s.c.state).await.unwrap();
    assert_eq!(
        counter(&s.c, "queue_dropped", &[("queue", "lookup"), ("reason", "full")]),
        1.0
    );
}

/// #178: a batch counts the rows it adds against the provider's share of the queue as it writes
/// them. With one row left, a batch of three new names queues one and drops two (counted
/// `lookup_dropped{reason=full}`); the provider is called for one name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_never_fills_the_queue_past_its_cap() {
    use picket_core::lookups::queue::MAX_PER_PROVIDER;
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    seed_lookup_share(&s).await;
    s.post(vec![
        s.query("one.example"),
        s.query("two.example"),
        s.query("three.example"),
    ])
    .await;
    wait_for("the one admitted name looked up", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE provider_id = 'q9'",
        )
        .await
            == 1
    })
    .await;
    assert_eq!(
        counter(&s.c, "lookup_dropped", &[("provider", "q9"), ("reason", "full")]),
        2.0
    );
    picket_core::metrics::outbox::flush(&s.c.state).await.unwrap();
    assert_eq!(
        counter(&s.c, "queue_dropped", &[("queue", "lookup"), ("reason", "full")]),
        2.0
    );
    assert_eq!(s.module.calls(), 1);
    assert!(
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue WHERE provider_id = 'q9'").await
            <= MAX_PER_PROVIDER,
        "the share never went past its cap"
    );
}

/// A provider's deletion empties its queue rows without a commit that moves the approximate
/// depths: the reload that follows counts them again, so the provider's share of the queue isn't
/// held by rows that are gone (`lookups::queue` module docs: the depths).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_providers_rows_leave_the_queue_depths() {
    let s = Setup::new(
        http_json(json!({"after_answer_timeout_ms": 60000})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    let g = s.generation("q9");
    let mut a = s.query("bad.example");
    a["lookups"] = json!([{"provider": "q9", "verdict": "timeout", "cached": false, "gen": g, "ms": 150,
                           "timed_out": true, "retry": true}]);
    s.post(vec![a]).await;
    // The retry waits a minute for the edge's late answer; the ack came after its row's commit.
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 1);
    assert_eq!(s.c.state.lookups.queue_depth("q9"), 1);
    let config = &s.c.state.config;
    config
        .apply(
            EntityKind::Profile,
            Op::Update("kids".into(), json!({"id": "kids", "name": "Kids"})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    config
        .apply(
            EntityKind::LookupProvider,
            Op::Delete("q9".into()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    assert!(
        s.c.state
            .lookups
            .reloaded(&s.c.state, Duration::from_secs(10))
            .await
    );
    assert_eq!(
        s.c.state.lookups.queue_depth("q9"),
        0,
        "counted again after the reload"
    );
}

/// A-27: a profile's attachment says the scope core and the edge combine (exclusions of both,
/// each non-empty include list, the provider's query types), and the provider's status lists
/// each running instance (core, each edge reporting it) with the limits each enforces alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scopes_are_combined_and_instances_listed() {
    let s = Setup::new(
        http_json(
            json!({"scope": {"exclude_bundles": ["lookup-exclude", "allow-common"],
                                   "include_bundles": ["lookup-exclude"], "qtypes": ["A"]}}),
        ),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [
            {"provider": "q9", "timing": "before_answer", "exclude_bundles": ["allow-common"]}]}),
        by_name(),
    )
    .await;
    let (st, v) = common::bundles::get(&s.c, "/profiles/kids/lookup-scopes").await;
    assert_eq!(st, 200, "{v}");
    let scope = &v["items"][0]["effective_scope"];
    assert_eq!(v["items"][0]["timing"], "before_answer");
    assert_eq!(
        scope["exclude_bundles"],
        json!(["lookup-exclude", "allow-common"]),
        "each once: {v}"
    );
    assert_eq!(
        scope["include_all_of"],
        json!([{"from": "provider", "bundles": ["lookup-exclude"]}]),
        "the attachment's empty list adds nothing: {v}"
    );
    assert_eq!(scope["qtypes"], json!(["A"]));
    let (st, _) = common::bundles::get(&s.c, "/profiles/nope/lookup-scopes").await;
    assert_eq!(st, 404);

    let (mut ws, _) = s.edge.session(common::edge::hello("b1")).await;
    let mut hb = common::edge::heartbeat("b1", Timestamp::now(), 1000, 1);
    hb["metrics"]["lookups"] = json!({"q9": {"calls": 7, "errors": 1, "inflight": 2}});
    common::edge::send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let at = s.edge.id.clone();
    wait_for("the heartbeat", 10, || async {
        let v = common::bundles::get(&s.c, "/lookup-providers/q9/status").await.1;
        v["instances"]
            .as_array()
            .is_some_and(|i| i.iter().any(|x| x["where"] == at.as_str()))
    })
    .await;
    let v = common::bundles::get(&s.c, "/lookup-providers/q9/status").await.1;
    let edge = v["instances"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["where"] == at.as_str())
        .unwrap();
    assert_eq!(
        (edge["calls"].as_u64(), edge["in_flight"].as_u64()),
        (Some(7), Some(2)),
        "{v}"
    );
    assert_eq!(edge["online"], true);
    assert_eq!(v["limits"]["max_inflight"], 64, "{v}");
}

struct Bulk;

#[async_trait::async_trait]
impl LookupModule for Bulk {
    fn id(&self) -> &'static str {
        "http_json"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::json_schema!({"type":"object"})
    }
    fn validate(&self, _cfg: &serde_json::Value) -> Result<(), String> {
        Ok(())
    }
    fn batch_settings(&self, _: &Value) -> Option<BatchSettings> {
        Some(BatchSettings {
            max_size: 20,
            max_wait_ms: 0,
        })
    }
    async fn lookup(&self, _: &LookupCtx, _: &Value, _: &str) -> Result<Answer, LookupError> {
        Err(LookupError::Other(anyhow::anyhow!("expected grouped claims")))
    }
    async fn lookup_batch(
        &self,
        _: &LookupCtx,
        _: &Value,
        names: &[&str],
    ) -> Result<BTreeMap<String, Answer>, LookupError> {
        if names.iter().any(|name| name.starts_with("reject")) {
            return Err(LookupError::Rejected { retry_after: None });
        }
        Ok(names
            .iter()
            .filter(|&&name| name != "missing.example")
            .map(|&name| {
                let verdict = if name == "unknown.example" {
                    Verdict::Unknown
                } else {
                    Verdict::Clean
                };
                (
                    name.to_owned(),
                    Answer {
                        verdict,
                        detail: None,
                    },
                )
            })
            .collect())
    }
}

/// Distinct due rows share one provider request even when there is only one slot, but each
/// verdict still settles its own queue row and is cached separately.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_provider_batches_due_queue_rows() {
    let s = Setup::new(
        http_json(json!({"limits":{"max_inflight":1}})),
        json!({"id":"kids","name":"Kids","lookup_providers":[{"provider":"q9","timing":"after_answer"}]}),
        by_name(),
    )
    .await;
    let mut registry = picket_core::modules::lookup::builtin();
    registry.insert(Arc::new(Bulk));
    let state = &s.c.state;
    state.lookups.set_registry(state, registry).await;
    // One verdict rolls back until its sibling commits. Retrying storage must not
    // reissue the shared request or block the other verdict.
    let failed = tokio_util::sync::CancellationToken::new();
    let signal = failed.clone();
    common::on_write(
        &state.db,
        "CREATE TEMP TRIGGER fail_one BEFORE INSERT ON lookup_verdicts
         WHEN NEW.name = 'good.example'
         BEGIN SELECT happened(); SELECT RAISE(ABORT, 'transient verdict failure'); END",
        move || signal.cancel(),
    )
    .await;
    s.post(vec![
        s.query("good.example"),
        s.query("unknown.example"),
        s.query("good.example"),
        s.query("missing.example"),
    ])
    .await;
    wait_for("a sibling committed during storage retries", 10, || async {
        failed.is_cancelled()
            && q::<i64>(
                &s.c,
                "SELECT count(*) FROM lookup_verdicts WHERE name='unknown.example'",
            )
            .await
                == 1
    })
    .await;
    state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_one")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    wait_for("both names settled", 10, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE provider_id='q9'",
        )
        .await
            == 2
    })
    .await;
    state.lookups.wait_released("q9", "good.example").await;
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 1);
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT attempts FROM lookup_queue WHERE name='missing.example'"
        )
        .await,
        1
    );
    assert_eq!(counter(&s.c, "lookup_errors", &[("provider", "q9")]), 1.0);
    assert_eq!(
        q::<String>(
            &s.c,
            "SELECT verdict FROM lookup_verdicts WHERE name='unknown.example'"
        )
        .await,
        "unknown"
    );
    assert_eq!(
        q::<String>(
            &s.c,
            "SELECT verdict FROM lookup_verdicts WHERE name='good.example'"
        )
        .await,
        "clean"
    );
    assert_eq!(counter(&s.c, "lookup_calls", &[("provider", "q9")]), 1.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_provider_batches_rechecks_and_refunds_rejections() {
    let s = Setup::new(
        http_json(json!({"recheck": {"enabled": true, "after": ["1s"], "jitter":"0s", "max_per_day":4}})),
        json!({"id":"kids","name":"Kids","lookup_providers":[{"provider":"q9","timing":"before_answer"}]}),
        by_name(),
    )
    .await;
    let mut registry = picket_core::modules::lookup::builtin();
    registry.insert(Arc::new(Bulk));
    let state = &s.c.state;
    state.lookups.set_registry(state, registry).await;
    let due = |name| {
        let mut query = s.query(name);
        query["ts"] = json!(ts_at(Timestamp::now() - jiff::SignedDuration::from_secs(3)));
        query
    };
    let total = "SELECT coalesce(sum(count),0) FROM lookup_recheck_days WHERE provider_id='q9'";
    s.post(vec![due("good.example"), due("missing.example")]).await;
    wait_for("the partial batch to charge both rechecks", 10, || async {
        counter(&s.c, "lookup_errors", &[("provider", "q9")]) == 1.0
    })
    .await;
    state.lookups.wait_released("q9", "good.example").await;
    assert_eq!(q::<i64>(&s.c, total).await, 2);
    // Only two reservations remain. The third deadline must survive a refund of both.
    s.post(vec![
        due("reject1.example"),
        due("reject2.example"),
        due("reject3.example"),
    ])
    .await;
    wait_for("the rejected batch to return its reservations", 10, || async {
        counter(&s.c, "lookup_rejected", &[("provider", "q9")]) == 1.0 && q::<i64>(&s.c, total).await == 2
    })
    .await;
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_queue WHERE name LIKE 'reject%'"
        )
        .await,
        3
    );
    assert_eq!(counter(&s.c, "lookup_calls", &[("provider", "q9")]), 2.0);
}
