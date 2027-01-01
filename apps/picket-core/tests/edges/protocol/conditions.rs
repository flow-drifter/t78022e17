//! What heartbeats and hellos report (core.md §9, §10): metric deltas, conditions raised and
//! resolved, update outcomes, activation failures, `recovery_unavailable`, crash loops and listener
//! flags, and alert effects in commit order.

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn heartbeat_metrics_take_deltas_within_a_boot_and_restart_from_zero() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}, "metrics": {"enabled": true}}))).await;
    // Several heartbeats in a row: store each (core stores one per 20 s otherwise).
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_mins(20);
    let (mut ws, _) = a.session(hello("b1")).await;
    let hb = |boot: &str, dt: i64, up: u64, q: u64, lat: &[u64]| {
        let mut v = heartbeat(boot, t0 + jiff::SignedDuration::from_secs(dt), up, q);
        let mut h = picket_api::Histogram::default();
        for us in lat {
            h.record(*us, *us);
        }
        v["metrics"]["latency_us"] = serde_json::to_value(&h).unwrap();
        v["metrics"]["upstream"] = json!({"cf-dot": {"queries": q, "invalid": {"bad_id": 0}}});
        json!({"type": "heartbeat", "data": v})
    };
    send(&mut ws, hb("b1", 0, 60_000, 10, &[100; 10])).await;
    send(&mut ws, hb("b1", 30, 90_000, 30, &[100; 30])).await;
    // A lost heartbeat changes nothing: the next one's totals cover its time.
    send(&mut ws, hb("b1", 90, 150_000, 70, &[100; 70])).await;
    let mdb = c.state.metrics_db.clone();
    let edge = a.id.clone();
    let samples = |n: i64| {
        let (mdb, edge) = (mdb.clone(), edge.clone());
        async move {
            mdb.read(move |conn| {
                conn.query_row("SELECT count(*) FROM samples WHERE edge_id = ?1", [edge], |r| {
                    r.get::<_, i64>(0)
                })
                .map_err(anyhow::Error::from)
            })
            .await
            .unwrap()
                == n
        }
    };
    // A replaced session's messages change nothing, so let these land first.
    assert!(eventually(|| samples(3)).await);
    drop(ws);
    // A restart: a new boot whose totals start from 0.
    let (mut ws, _) = a.session(hello("b2")).await;
    send(&mut ws, hb("b2", 150, 30_000, 5, &[5000; 5])).await;
    assert!(eventually(|| samples(4)).await);
    let chart = |series: Vec<String>, edges: picket_core::metrics::query::EdgeSel| {
        let mdb = mdb.clone();
        async move {
            mdb.read(move |conn| {
                picket_core::metrics::query::chart(
                    conn,
                    &series,
                    picket_core::metrics::query::Window::parse("1h").unwrap(),
                    &edges,
                    Timestamp::now().as_millisecond(),
                    72 * 3600,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))
            })
            .await
            .unwrap()
        }
    };
    let ch = chart(vec!["queries".into()], picket_core::metrics::query::EdgeSel::All).await;
    assert_eq!(ch.step_s, 30);
    let line = &ch.series[0];
    assert!(line.edge.is_none(), "summed across edges");
    let total: f64 = line.points.iter().filter_map(|(_, v)| *v).sum();
    assert!((total - 75.0).abs() < 1e-6, "10 + 20 + 40 + 5 = 75, got {total}");
    assert!(
        line.points.iter().filter_map(|(_, v)| *v).all(|v| v >= 0.0),
        "no negative counts"
    );
    // Before the first boot started there is no data: a gap, never a zero.
    assert!(line.points[0].1.is_none());
    // Per upstream, and per edge.
    let ch = chart(
        vec!["upstream.cf-dot.queries".into()],
        picket_core::metrics::query::EdgeSel::Each,
    )
    .await;
    assert_eq!(ch.series[0].edge.as_deref(), Some(a.id.as_str()));
    let up: f64 = ch.series[0].points.iter().filter_map(|(_, v)| *v).sum();
    assert!((up - 75.0).abs() < 1e-6, "{up}");
    // p99 from the summed buckets: the restart's slow queries show in their step.
    let ch = chart(
        vec!["latency_us.p99".into()],
        picket_core::metrics::query::EdgeSel::All,
    )
    .await;
    let max = ch.series[0]
        .points
        .iter()
        .filter_map(|(_, v)| *v)
        .fold(0.0, f64::max);
    assert!(max > 3000.0 && max <= 5657.0, "{max}");
    // A window longer than the metrics retention is refused.
    let mdb2 = mdb.clone();
    let r = mdb2
        .read(|conn| {
            Ok::<_, anyhow::Error>(picket_core::metrics::query::chart(
                conn,
                &["queries".into()],
                picket_core::metrics::query::Window::parse("72h").unwrap(),
                &picket_core::metrics::query::EdgeSel::All,
                Timestamp::now().as_millisecond(),
                24 * 3600,
            ))
        })
        .await
        .unwrap();
    assert!(r.is_err());

    // The Prometheus export carries the last heartbeat, labelled `edge`.
    let text = common::client()
        .get(c.metrics_url("http").unwrap())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let scrape = common::prom::parse(&text);
    assert_eq!(
        scrape.value("picket_queries_total", &[("edge", &a.id)]),
        Some(5.0)
    );
    assert_eq!(
        scrape.kind("picket_latency_us"),
        Some(common::prom::MetricType::Histogram)
    );
    assert_eq!(
        scrape.value(
            "picket_upstream_queries_total",
            &[("edge", &a.id), ("upstream", "cf-dot")]
        ),
        Some(5.0)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn conditions_raise_after_their_threshold_and_resolve_when_cleared() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let now = Timestamp::now();
    let mut h = hello("b1");
    h["conditions"] = json!([
        {"kind": "memory_low", "since": ts(now - jiff::SignedDuration::from_hours(1))},
        {"kind": "upstream_down", "key": "cloudflare", "since": ts(now)},
        {"kind": "redirect_missing", "key": "ipv4", "since": ts(now - jiff::SignedDuration::from_mins(5))},
    ]);
    let (mut ws, _) = a.session(h).await;
    let mem = format!("edge_memory_low:{}", a.id);
    let up = format!("edge_upstream_down:{}:cloudflare", a.id);
    let redirect = format!("edge_redirect_missing:{}:ipv4", a.id);
    assert!(
        eventually(|| alert_open(&c, &mem)).await,
        "memory_low fires at once"
    );
    assert!(
        eventually(|| alert_open(&c, &redirect)).await,
        "held 5 min ≥ 2 min"
    );
    let ra = c.state.alerts.get_by_key(&redirect).await.unwrap().unwrap();
    assert!(ra.details["steps"].as_str().unwrap().contains("Policy Table"));
    assert!(!alert_open(&c, &up).await, "upstream_down waits for its 2 min");

    // A heartbeat carries none: memory_low resolves. Then upstream_down is back, having held
    // 10 min by this report (core dates a condition anew when the last report lacked it).
    let hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { c.state.edges.hub.live(&a.id).conditions.is_empty() }).await);
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["conditions"] = json!([{"kind": "upstream_down", "key": "cloudflare", "since": ts(now - jiff::SignedDuration::from_mins(10))}]);
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { !alert_open(&c, &mem).await }).await);
    assert!(eventually(|| alert_open(&c, &up)).await);
    assert!(!alert_open(&c, &redirect).await);

    // A condition change from the log goes into the alert's history only.
    let r = a
        .post_logs(&[json!({"t": "condition", "ts": ts(Timestamp::now()), "boot": "b1", "seq": 1, "kind": "upstream_down",
                           "key": "cloudflare", "change": "appeared", "time": ts(now - jiff::SignedDuration::from_mins(10))})])
        .await;
    assert_eq!(r.status(), 200);
    let alert = c.state.alerts.get_by_key(&up).await.unwrap().unwrap();
    let (_, history, _) = c.state.alerts.get(alert.id).await.unwrap();
    assert!(history.iter().any(|h| h.change == "condition_appeared"));

    // A lost session clears nothing.
    drop(ws);
    assert!(eventually(|| async { c.state.edges.hub.session(&a.id).is_none() }).await);
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(alert_open(&c, &up).await);

    // After a restart core knows only the stored last-seen time: a core that started a moment
    // ago doesn't count its own outage as the edge's (review A14) …
    c.state.edges.hub.update_live(&a.id, |l| {
        l.last_seen = Some(Timestamp::now() - jiff::SignedDuration::from_mins(10));
        l.last_seen_mono = None;
    });
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let offline = format!("edge_offline:{}", a.id);
    assert!(!alert_open(&c, &offline).await, "core started under 5 min ago");
    // … while a core running for an hour does: edge_offline after 5 min without a heartbeat; a
    // new session resolves it.
    c.state.edges.backdate_start(Duration::from_secs(3600));
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(alert_open(&c, &offline).await);
    assert!(!picket_core::edges::all_healthy(&c.state).await.unwrap());
    let (_ws, _) = a.session(hello("b1")).await;
    assert!(eventually(|| async { !alert_open(&c, &offline).await }).await);
}

/// Core's clock steps back by an hour after an edge left. The list, `/healthz` and the edge's page
/// agree, also after a restart, when only a stored time ahead of the clock is left; that one doesn't
/// hold the alert up, which counts from core's start then.
#[tokio::test(flavor = "multi_thread")]
async fn an_edge_that_left_before_the_clock_stepped_back_is_offline() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let c = common::start_core_at(plain(), &time).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (ws, _) = a.session(hello("b1")).await;
    let listed = || async { picket_core::edges::statuses(&c.state).await.unwrap()[0].online };
    let paged = || {
        let started = c.state.edges.core_started_at(&c.state.clock);
        picket_core::edges::status::online(&c.state.edges.hub.live(&a.id), started, c.state.clock.now())
    };
    assert!(eventually(listed).await);
    time.step_wall(-jiff::SignedDuration::from_hours(1));
    assert!(
        listed().await && paged(),
        "still there: the step alone changes nothing"
    );
    drop(ws);
    assert!(eventually(|| async { c.state.edges.hub.session(&a.id).is_none() }).await);
    c.state.edges.hub.update_live(&a.id, |l| {
        l.last_seen_mono = tokio::time::Instant::now().checked_sub(Duration::from_secs(120));
    });
    assert!(!listed().await && !paged(), "it left 2 min ago");

    // After a restart: the stored time alone, 58 min ahead of the clock.
    c.state.edges.hub.update_live(&a.id, |l| {
        l.last_seen = Some(time.now() + jiff::SignedDuration::from_mins(58));
        l.last_seen_mono = None;
    });
    assert!(!listed().await && !paged(), "a time to come is no sign of it");
    let offline = format!("edge_offline:{}", a.id);
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &offline).await, "it may still reconnect");
    time.advance(Duration::from_secs(301));
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(alert_open(&c, &offline).await, "5 min after core's start");
    // Core's clock reaches the stored time: the edge is no less gone.
    time.advance(Duration::from_secs(53 * 60));
    assert!(!listed().await && !paged(), "the clock caught up");
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let alert = c.state.alerts.get_by_key(&offline).await.unwrap().unwrap();
    assert_eq!(
        (alert.state, alert.count),
        (picket_core::alerts::AlertState::Open, 1)
    );
}

/// An edge added after core's start that hasn't connected yet has its delay from then, also when the
/// clock steps meanwhile: the whole delay, and no more, though the time it was added is to come, or
/// comes within the delay, or is long gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_edge_has_its_whole_delay_after_a_clock_step() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let c = common::start_core_at(plain(), &time).await;
    time.advance(Duration::from_secs(3 * 86_400));
    for (name, step) in [("edge-a", -180), ("edge-b", -4), ("edge-c", 180)] {
        let a = FakeEdge::registered(&c, name).await;
        // The watcher looks once before the step, and often after it.
        picket_core::edges::status::watch_once(&c.state).await.unwrap();
        time.step_wall(jiff::SignedDuration::from_mins(step));
        let offline = format!("edge_offline:{}", a.id);
        for (after, open) in [(0, false), (299, false), (2, true)] {
            time.advance(Duration::from_secs(after));
            picket_core::edges::status::watch_once(&c.state).await.unwrap();
            assert_eq!(alert_open(&c, &offline).await, open, "{name}, {after} s later");
        }
    }
}

/// The watcher can wait for the database after it read the edges. One deleted meanwhile and created again
/// with its id has its own whole delay.
#[tokio::test(flavor = "multi_thread")]
async fn an_edge_created_again_has_its_own_delay() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let c = common::start_core_at(plain(), &time).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    time.advance(Duration::from_secs(301));

    let (writing, started) = tokio::sync::oneshot::channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let (id, created, db) = (a.id.clone(), time.now().to_string(), c.state.db.clone());
    let again = tokio::spawn(async move {
        db.write(move |c| {
            writing.send(()).unwrap();
            wait.recv()?;
            c.execute("UPDATE edges SET created_at = ?2 WHERE id = ?1", [id, created])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
    });
    started.await.unwrap();
    let (state, queued) = (c.state.clone(), c.state.db.pending_writes());
    let round = tokio::spawn(async move { picket_core::edges::status::watch_once(&state).await });
    // It has read the edges and waits for the writer.
    let waits = || async { c.state.db.pending_writes() > queued };
    common::wait::poll("the watcher's write", waits).await;
    go.send(()).unwrap();
    again.await.unwrap().unwrap();
    round.await.unwrap().unwrap();
    let offline = format!("edge_offline:{}", a.id);
    assert!(!alert_open(&c, &offline).await, "that was the edge before it");

    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    time.advance(Duration::from_secs(301));
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(alert_open(&c, &offline).await, "its own delay is over");
}

/// A session outlives a rename: an alert its next heartbeat raises has the edge's new name.
#[tokio::test(flavor = "multi_thread")]
async fn alerts_of_an_open_session_use_the_edges_new_name() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let c = common::start_core_at(plain(), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let mut def = c.state.config.model().await.unwrap().edges[&a.id].clone();
    def.name = "edge-renamed".into();
    c.state
        .config
        .apply(
            EntityKind::Edge,
            Op::Update(a.id.clone(), serde_json::to_value(&def).unwrap()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assert!(
        eventually(|| async { c.state.edges.hub.name_of(&a.id).as_deref() == Some("edge-renamed") }).await
    );

    let mut hb = heartbeat("b1", time.now(), 1000, 0);
    hb["guard"] = json!({"state": "not_installed", "installed": false});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let key = format!("guard_missing:{}", a.id);
    assert!(eventually(|| alert_open(&c, &key)).await);
    let alert = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(alert.title, "Picket Guard is not installed on edge-renamed");

    // Not knowing doesn't end it; a guard that is there does.
    for (seq, guard, open) in [
        (1, json!({"state": "unknown"}), true),
        (2, json!({"state": "ok", "installed": true}), false),
    ] {
        let mut hb = heartbeat("b1", time.now(), 1000 + seq, 0);
        hb["guard"] = guard.clone();
        send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
        assert!(
            eventually(|| async {
                let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
                serde_json::to_value(&v).unwrap()["guard"]["state"] == guard["state"]
            })
            .await
        );
        assert_eq!(alert_open(&c, &key).await, open, "{guard}");
    }
}

/// An edge is renamed, and gets another version of UniFi OS, while alerts about it are open: they say what
/// holds now, as the same alerts, and count nothing twice.
#[tokio::test(flavor = "multi_thread")]
async fn open_alerts_follow_the_edges_name_and_version() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let c = common::start_core_at(plain(), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let report = async |boot: &str, firmware: &str| {
        let mut h = hello(boot);
        h["firmware"] = json!(firmware);
        let (mut ws, _) = a.session(h).await;
        let mut hb = heartbeat(boot, time.now(), 1000, 0);
        hb["guard"] = json!({"state": "not_installed", "installed": false});
        send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
        ws
    };
    let titled = async |kind: &str, title: &str| {
        let key = format!("{kind}:{}", a.id);
        let now = || async { c.state.alerts.get_by_key(&key).await.unwrap() };
        common::wait::poll(title, || async { now().await.is_some_and(|a| a.title == title) }).await;
        let alert = now().await.unwrap();
        assert_eq!(alert.state, picket_core::alerts::AlertState::Open, "{kind}");
        (alert.id, alert.count, alert.last_seen)
    };
    let ws = report("b1", "TEST.soc.v3.1.2.abc").await;
    let guard = titled("guard_missing", "Picket Guard is not installed on edge-a").await;
    let firmware = "edge_firmware_unsupported";
    let version = titled(
        firmware,
        "Edge edge-a: UniFi OS TEST.soc.v3.1.2.abc is not supported",
    )
    .await;
    assert_eq!(a.post_logs(&repaired(time.now(), 1..12)).await.status(), 200);
    drop(ws);
    assert!(eventually(|| async { c.state.edges.hub.session(&a.id).is_none() }).await);
    // As after a restart: core itself hasn't seen the edge.
    c.state.edges.hub.update_live(&a.id, |l| l.last_seen_mono = None);
    time.advance(Duration::from_secs(301));
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let offline = titled("edge_offline", "Edge edge-a is offline").await;
    let kept = "Picket's firewall rules keep being repaired";
    let repairs = titled("edge_fw_repairs", &format!("Edge edge-a: {kept}")).await;

    let mut def = c.state.config.model().await.unwrap().edges[&a.id].clone();
    def.name = "edge-b".into();
    let op = Op::Update(a.id.clone(), serde_json::to_value(&def).unwrap());
    c.state
        .config
        .apply(EntityKind::Edge, op, Actor::cli(), None)
        .await
        .unwrap();
    time.advance(Duration::from_secs(60));
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert_eq!(titled("edge_offline", "Edge edge-b is offline").await, offline);
    assert_eq!(
        titled("edge_fw_repairs", &format!("Edge edge-b: {kept}")).await,
        repairs
    );
    let _ws = report("b2", "TEST.soc.v3.2.0.abc").await;
    let now = titled("guard_missing", "Picket Guard is not installed on edge-b").await;
    assert_eq!(now, guard);
    let now = titled(
        firmware,
        "Edge edge-b: UniFi OS TEST.soc.v3.2.0.abc is not supported",
    )
    .await;
    assert_eq!(now, version);
}

#[tokio::test(flavor = "multi_thread")]
async fn update_outcomes_raise_once_and_only_a_later_success_resolves() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let now = Timestamp::now();
    let mut h = hello("b1");
    h["update"] = json!({"result_id": "r1", "outcome": "failed", "version": "9.9.9", "at": ts(now - jiff::SignedDuration::from_hours(1))});
    let (mut ws, _) = a.session(h).await;
    let key = format!("edge_update_failed:{}", a.id);
    assert!(eventually(|| alert_open(&c, &key)).await);
    // The same result arriving as a spooled event later: no second raise.
    let ev = |seq: u64, kind: &str, id: &str, at: Timestamp| json!({"t": "event", "ts": ts(at), "boot": "b1", "seq": seq, "kind": kind, "result_id": id, "version": "9.9.9", "stage": "verify"});
    assert_eq!(
        a.post_logs(&[ev(
            1,
            "update_failed",
            "r1",
            now - jiff::SignedDuration::from_hours(1)
        )])
        .await
        .status(),
        200
    );
    // An older success delivered last never clears the newer failure.
    assert_eq!(
        a.post_logs(&[ev(
            2,
            "update_ok",
            "r0",
            now - jiff::SignedDuration::from_hours(2)
        )])
        .await
        .status(),
        200
    );
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(al.count, 1);
    assert!(alert_open(&c, &key).await);
    // A later success resolves.
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["update"] = json!({"result_id": "r2", "outcome": "ok", "version": "9.9.9", "at": ts(now - jiff::SignedDuration::from_mins(30))});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { !alert_open(&c, &key).await }).await);
}

/// A heartbeat alone names the stage, so a release blocked after two interruptions says why and
/// how to install it, whether or not the event arrives.
#[tokio::test(flavor = "multi_thread")]
async fn a_release_blocked_after_interruptions_says_how_to_install_it() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut h = hello("b1");
    h["update"] = json!({"result_id": "r1", "outcome": "failed", "version": "9.9.9", "stage": "interrupted", "at": "2026-12-01T10:00:00.000000Z"});
    let _session = a.session(h).await;
    let key = format!("edge_update_failed:{}", a.id);
    assert!(eventually(|| alert_open(&c, &key)).await);
    let alert = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert!(alert.title.contains("interrupted twice"), "{}", alert.title);
    assert!(
        alert.title.contains("install it directly on the device"),
        "{}",
        alert.title
    );
}

/// Records a bundle head and a published config of `edge`, as core's compiler and publisher
/// would (activation targets core offered).
async fn offered(c: &common::Core, edge: &str, bundle: &str, head: &str, config: &str) {
    let (edge, bundle, head, config) = (
        edge.to_string(),
        bundle.to_string(),
        head.to_string(),
        config.to_string(),
    );
    c.state
        .db
        .write(move |conn| {
            let now = picket_core::clock::host_now_ts();
            conn.execute(
                "INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash, definition_json, published_at, compiler, incarnation)
                 VALUES (?1, ?2, '{}', '{}', 'x', '', ?3, 1, 0)",
                rusqlite::params![bundle, head, now],
            )?;
            conn.execute(
                "INSERT INTO edge_configs(config_id, edge_id, published_at, body_json) VALUES (?1, ?2, ?3, '{}')",
                rusqlite::params![config, edge, now],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn activation_failures_resolve_on_completion_or_plain_versions_only() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let head = picket_api::ids::object_id(b"head");
    let short = picket_api::ids::short_id(&head).to_string();
    let cfg = picket_api::ids::object_id(b"config c1");
    let cfg_short = picket_api::ids::short_id(&cfg).to_string();
    offered(&c, &a.id, "block-common", &head, &cfg).await;
    let failed = |component: &str, id: Value, head: &str, n: u64| {
        let at = Timestamp::now();
        let mut hb = heartbeat("b1", at, 100 * n, 0);
        let since = ts(at - jiff::SignedDuration::from_mins(2));
        hb["have"] = json!({"activation": {"state": "retrying", "since": since, "failure": {
            "component": component, "id": id, "head": head, "part": "shards/1", "stage": "verify",
            "reason": "blake3 mismatch", "attempts": 3, "since": since, "at": ts(at)}}});
        json!({"type": "heartbeat", "data": hb})
    };
    send(&mut ws, failed("bundle", json!("block-common"), &head, 1)).await;
    send(&mut ws, failed("config", json!(null), &cfg, 2)).await;
    // The log's events raise nothing of their own.
    let t = ts(Timestamp::now());
    let r = a
        .post_logs(&[
            json!({"t": "event", "ts": t, "boot": "b1", "seq": 1, "kind": "activation_failed", "bundle": "other",
                   "head": short, "part": "shards/1", "stage": "verify", "reason": "blake3 mismatch"}),
            json!({"t": "event", "ts": t, "boot": "b1", "seq": 3, "kind": "panic", "task": "x"}),
        ])
        .await;
    assert_eq!(r.status(), 200);
    // Keyed by the full id of what core offered.
    let bkey = format!("edge_activation_failed:{}:bundle:block-common:{head}", a.id);
    let ckey = format!("edge_activation_failed:{}:config:{cfg}", a.id);
    assert!(eventually(|| alert_open(&c, &ckey)).await);
    assert!(alert_open(&c, &bkey).await);
    assert!(!alert_open(&c, &format!("edge_activation_failed:{}:other", a.id)).await);
    assert!(alert_open(&c, &format!("edge_panic:{}", a.id)).await);
    // A matching head inside the object form resolves nothing (a partial retry). The heartbeat's
    // alert effects commit with it, so once it is stored the answer is in.
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["versions"] = json!({"config": cfg_short, "bundles": {"block-common": {"head": short, "shards": {"0": short}, "ip_shards": {}, "segments": {}}}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async {
            q1::<Option<String>>(
                &c,
                "SELECT versions_json FROM edge_status WHERE edge_id = ?1",
                vec![a.id.clone()],
            )
            .await
            .flatten()
            .is_some()
        })
        .await
    );
    assert!(alert_open(&c, &bkey).await);
    // So does the event of one part.
    let r = a
        .post_logs(&[
            json!({"t": "event", "ts": t, "boot": "b1", "seq": 4, "kind": "activated",
                            "bundle": "block-common", "head": short, "part": "shards/0"}),
        ])
        .await;
    assert_eq!(r.status(), 200);
    assert!(alert_open(&c, &bkey).await);
    // The plain form (every part active) resolves it.
    let mut hb = heartbeat("b1", Timestamp::now(), 2000, 0);
    hb["versions"] = json!({"config": cfg_short, "bundles": {"block-common": short}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { !alert_open(&c, &bkey).await }).await);
    // The completion event resolves the config's. That heartbeat did so already, so it fails anew first.
    send(&mut ws, failed("config", json!(null), &cfg, 30)).await;
    assert!(eventually(|| alert_open(&c, &ckey)).await);
    let r = a
        .post_logs(&[
            json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": 5, "kind": "activated", "config": cfg_short}),
        ])
        .await;
    assert_eq!(r.status(), 200);
    assert!(!alert_open(&c, &ckey).await);
}

/// Gives bundle `id` the name `name` in core's database; `None` deletes the bundle.
async fn name_bundle(c: &common::Core, id: &str, name: Option<&str>) {
    let (id, name) = (id.to_owned(), name.map(str::to_owned));
    let write = c.state.db.write(move |conn| {
        conn.execute("DELETE FROM bundles WHERE id = ?1", [&id])?;
        if let Some(name) = name {
            conn.execute(
                "INSERT INTO bundles(id, name, purpose, max_shard_keys) VALUES (?1, ?2, 'block', 1000)",
                [&id, &name],
            )?;
        }
        Ok::<_, anyhow::Error>(())
    });
    write.await.unwrap();
}

/// The edge knows only IDs, so core writes the names into its reasons as they come in. Another name,
/// or none any more, isn't another failure.
#[tokio::test(flavor = "multi_thread")]
async fn an_edges_reason_names_its_resources_and_a_rename_is_no_new_failure() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let c = common::start_core_at(plain(), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let bundle = "7b0c3a52-6f0e-4d0b-9a55-1f2e3d4c5b6a";
    let reason = json!(["the running config keeps using ", {"kind": "bundle", "id": bundle}, " (9 MiB)"]);
    let said = |name: &str| format!("the running config keeps using {name} (9 MiB)");
    let since = ts(time.now() - jiff::SignedDuration::from_mins(10));
    let head = picket_api::ids::object_id(b"head");
    let config = picket_api::ids::object_id(b"config c1");
    offered(&c, &a.id, bundle, &head, &config).await;
    let report = |n: u64| {
        let mut hb = heartbeat("b1", time.now(), 1000 * n, 0);
        hb["have"] = json!({"activation": {"state": "blocked", "since": since,
            "failure": {"component": "config", "head": config, "stage": "budget", "reason": reason,
                        "attempts": n, "since": since, "at": since},
            "not_loaded": [{"component": "bundle", "id": bundle, "reason": reason}]}});
        hb["conditions"] = json!([{"kind": "start_fallback", "since": since,
                                   "detail": {"reason": reason, "config": "x"}}]);
        json!({"type": "heartbeat", "data": hb})
    };
    let failed = format!("edge_activation_failed:{}:config:{config}", a.id);
    let start = format!("edge_start_fallback:{}", a.id);
    let resources = json!([{"kind": "bundle", "id": bundle}]);
    let mut first = None;
    for (n, name) in [(1, Some("Ads & trackers")), (2, Some("Advertising")), (3, None)] {
        name_bundle(&c, bundle, name).await;
        send(&mut ws, report(n)).await;
        let text = said(name.unwrap_or(bundle));
        for key in [&failed, &start] {
            assert!(
                eventually(|| async {
                    let al = c.state.alerts.get_by_key(key).await.unwrap();
                    al.is_some_and(|al| al.details.to_string().contains(&text))
                })
                .await,
                "{key}: {text}"
            );
        }
        let al = c.state.alerts.get_by_key(&failed).await.unwrap().unwrap();
        assert_eq!(
            (&al.details["reason"], &al.details["resources"]),
            (&json!(text), &resources)
        );
        let begun = c.state.alerts.get_by_key(&start).await.unwrap().unwrap();
        assert!(begun.title.contains(&text), "{}", begun.title);
        assert_eq!(begun.details["detail"]["resources"], resources);
        let ids = (al.id, al.count, begun.id, begun.count);
        assert_eq!(*first.get_or_insert(ids), ids, "the same alerts, raised once");
        // The live status follows the heartbeat's transaction.
        let shown = || async {
            let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
            let v = serde_json::to_value(&v).unwrap();
            let act = &v["activation"];
            // The page prints a condition's detail, so the IDs are in the alert's only.
            act["failure"]["reason"] == text
                && act["not_loaded"][0]["reason"] == text
                && v["conditions"][0]["detail"] == json!({"reason": text, "config": "x"})
        };
        assert!(eventually(shown).await, "{text}");
        let history = c.state.alerts.get(al.id).await.unwrap().1;
        assert_eq!(history.len(), 1, "raised once");
    }

    // The events in the log have the name of the time, for good.
    name_bundle(&c, bundle, Some("Ads & trackers")).await;
    let t = ts(time.now());
    let r = a
        .post_logs(&[
            json!({"t": "event", "ts": t, "boot": "b1", "seq": 1, "kind": "activation_failed", "config": "x",
                   "stage": "budget", "reason": reason}),
            json!({"t": "event", "ts": t, "boot": "b1", "seq": 2, "kind": "recovery_unavailable", "tries": 3,
                   "reason": reason}),
        ])
        .await;
    assert_eq!(r.status(), 200);
    name_bundle(&c, bundle, None).await;
    for seq in [1, 2] {
        let sql =
            "SELECT json_extract(detail_json, '$.reason') FROM edge_events WHERE seq = CAST(?1 AS INTEGER)";
        let kept: Option<String> = q1(&c, sql, vec![seq.to_string()]).await;
        assert_eq!(kept, Some(said("Ads & trackers")), "{seq}");
    }
    let key = format!("recovery_unavailable:{}", a.id);
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(al.details["reason"], said("Ads & trackers"));
    assert_eq!(al.details["resources"], resources);
}

/// Names that can't be read are no reason to refuse a report: the IDs stand in for them.
#[tokio::test(flavor = "multi_thread")]
async fn a_report_is_taken_while_the_names_in_it_cant_be_read() {
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::from_second(1_796_500_000).unwrap());
    let c = common::start_core_at(plain(), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    // Every read of an upstream's name fails from now on.
    c.state
        .db
        .write(|conn| {
            Ok::<_, anyhow::Error>(conn.execute_batch("ALTER TABLE upstreams RENAME TO upstreams_gone")?)
        })
        .await
        .unwrap();
    let since = ts(time.now() - jiff::SignedDuration::from_mins(10));
    let config = picket_api::ids::object_id(b"config c1");
    offered(
        &c,
        &a.id,
        "block-common",
        &picket_api::ids::object_id(b"head"),
        &config,
    )
    .await;
    let mut hb = heartbeat("b1", time.now(), 1000, 0);
    let reason = json!(["upstream ", {"kind": "upstream", "id": "up-1"}, " is this gateway"]);
    hb["have"] = json!({"activation": {"state": "blocked", "since": since,
        "failure": {"component": "config", "head": config, "stage": "build", "reason": reason,
                    "attempts": 1, "since": since, "at": since}}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let key = format!("edge_activation_failed:{}:config:{config}", a.id);
    assert!(eventually(|| alert_open(&c, &key)).await);
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(al.details["reason"], "upstream up-1 is this gateway");
}

/// Records a manifest core published for `edge` (an activation's object), older than any the
/// publisher writes.
async fn published_manifest(c: &common::Core, edge: &str, id: &str) {
    let (edge, id) = (edge.to_string(), id.to_string());
    c.state
        .db
        .write(move |conn| {
            conn.execute(
                "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
                 VALUES (?1, ?2, -1, ?3, '{}')",
                rusqlite::params![id, edge, picket_core::clock::host_now_ts()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// #153 §3.7: a revert that can't run raises `recovery_unavailable`, one alert per edge that
/// each leftover raises once: a duplicate record changes nothing, and neither does a later event
/// that leaves the leftover. Its leftover ends, and the alert resolves, with that boot's next
/// `activation_completed` or `activation_reverted`, or a hello from another boot (the pending
/// revert lives in the edge's memory); a late record of the replaced boot raises nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_revert_that_cant_run_raises_recovery_unavailable_until_its_leftover_ends() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (ws, _) = a.session(hello("b1")).await;
    let target = picket_api::ids::object_id(b"manifest t");
    let short = picket_api::ids::short_id(&target).to_string();
    published_manifest(&c, &a.id, &target).await;
    let key = format!("recovery_unavailable:{}", a.id);
    let event = |boot: &str, seq: u64, kind: &str, fields: Value| {
        let mut e = json!({"t": "event", "ts": ts(Timestamp::now()), "boot": boot, "seq": seq, "kind": kind});
        for (k, v) in fields.as_object().unwrap() {
            e[k] = v.clone();
        }
        e
    };
    let leftover = |boot: &str, seq: u64| {
        event(
            boot,
            seq,
            "recovery_unavailable",
            json!({"target": short, "reason": "bundle b: the budget refuses 3 MiB", "tries": 3}),
        )
    };
    let post = |lines: Vec<Value>| {
        let a = &a;
        async move { assert_eq!(a.post_logs(&lines).await.status(), 200) }
    };
    let history = |id: i64| {
        let c = &c;
        async move { c.state.alerts.get(id).await.unwrap().1 }
    };

    // Raised from the edge's event, naming the manifest core published by its full id.
    post(vec![leftover("b1", 10)]).await;
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(al.kind, "recovery_unavailable");
    assert_eq!(al.severity, picket_core::alerts::Severity::Warning);
    assert_eq!(al.alert_type, picket_core::alerts::AlertType::Operational);
    assert_eq!(al.area, picket_core::alerts::Area::Health);
    assert_eq!(al.edge.as_deref(), Some(a.id.as_str()));
    assert_eq!(
        al.title,
        format!("Edge edge-a: a failed activation can't be undone (manifest {short})")
    );
    assert_eq!(
        al.details,
        json!({"edge": a.id, "target": target, "claimed_target": null,
               "reason": "bundle b: the budget refuses 3 MiB", "tries": 3, "boot": "b1"})
    );
    assert_eq!((al.count, al.state), (1, picket_core::alerts::AlertState::Open));

    // The same record again (at-least-once delivery) changes nothing; events that leave the
    // leftover (a new attempt from it, its failure, another boot's completion) resolve nothing.
    post(vec![
        leftover("b1", 10),
        event(
            "b1",
            11,
            "activation_started",
            json!({"attempt_id": "a1b2c3d4e5f60708", "target_object": short, "seq_start": 11}),
        ),
        event(
            "b1",
            12,
            "activation_failed",
            json!({"config": "x", "stage": "budget", "reason": "r"}),
        ),
        event(
            "b0",
            99,
            "activation_completed",
            json!({"attempt_id": "0000000000000001", "target_object": short, "seq_start": 98, "seq_end": 99}),
        ),
    ])
    .await;
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!((al.count, al.state), (1, picket_core::alerts::AlertState::Open));
    assert_eq!(history(al.id).await.len(), 1, "raised once");

    // The attempt's config swap ends the leftover.
    post(vec![event(
        "b1",
        13,
        "activation_completed",
        json!({"attempt_id": "a1b2c3d4e5f60708", "target_object": short, "seq_start": 11, "seq_end": 13}),
    )])
    .await;
    assert!(!alert_open(&c, &key).await);
    let h = history(al.id).await;
    assert_eq!(
        h.last().map(|e| (e.change.as_str(), e.detail.clone())),
        Some(("resolved", Some(json!({"by": "activation_completed"}))))
    );

    // The next leftover reopens it; the revert getting back where it started ends that one.
    post(vec![leftover("b1", 20)]).await;
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!((al.count, al.state), (2, picket_core::alerts::AlertState::Open));
    post(vec![event(
        "b1",
        21,
        "activation_reverted",
        json!({"object": "1111111111111111", "target": short}),
    )])
    .await;
    assert!(!alert_open(&c, &key).await);

    // A hello of the same boot (a new session) keeps it; one from a new boot resolves it.
    post(vec![leftover("b1", 30)]).await;
    assert!(alert_open(&c, &key).await);
    drop(ws);
    let (ws, _) = a.session(hello("b1")).await;
    assert!(alert_open(&c, &key).await);
    drop(ws);
    let (_ws, _) = a.session(hello("b2")).await;
    assert!(!alert_open(&c, &key).await);
    let h = history(al.id).await;
    assert_eq!(
        h.last().and_then(|e| e.detail.clone()),
        Some(json!({"by": "new_boot", "boot": "b2"}))
    );

    // A late record of the replaced boot raises nothing: its revert is gone.
    post(vec![leftover("b1", 40)]).await;
    assert!(!alert_open(&c, &key).await);

    // A target core never published for the edge is named as the edge claims it, if it is an id
    // at all.
    let other = picket_api::ids::object_id(b"never published");
    post(vec![event(
        "b2",
        1,
        "recovery_unavailable",
        json!({"target": other, "reason": "r", "tries": 1}),
    )])
    .await;
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(al.state, picket_core::alerts::AlertState::Open);
    assert_eq!(
        al.title,
        format!(
            "Edge edge-a: a failed activation can't be undone (manifest {})",
            picket_api::ids::short_id(&other)
        )
    );
    assert_eq!(
        (&al.details["target"], &al.details["claimed_target"]),
        (&Value::Null, &json!(other))
    );
    post(vec![event(
        "b2",
        2,
        "activation_reverted",
        json!({"object": "1111111111111111", "target": other}),
    )])
    .await;
    post(vec![event(
        "b2",
        3,
        "recovery_unavailable",
        json!({"target": "not an id\n", "tries": 3}),
    )])
    .await;
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(
        al.title,
        "Edge edge-a: a failed activation can't be undone (an unknown manifest)"
    );
    assert_eq!(
        (
            &al.details["target"],
            &al.details["claimed_target"],
            &al.details["reason"]
        ),
        (&Value::Null, &Value::Null, &Value::Null)
    );
}

/// #261 item 16: a `recovery_unavailable` of a boot whose hello core never heard, shipped after
/// another boot's hello, raises nothing when its record is older than that hello: the boot ran
/// before it, and its revert is gone. One newer than the hello (records may run ahead of their
/// boot's hello) raises it. (Without its own hello the boot was never known to be replaced, and
/// the alert stayed open until another hello.)
#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_unavailable_of_an_unheard_boot_older_than_the_hello_raises_nothing() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let earlier = Timestamp::now() - jiff::SignedDuration::from_secs(60);
    let (_ws, _) = a.session(hello("b2")).await;
    let target = picket_api::ids::object_id(b"manifest t");
    let short = picket_api::ids::short_id(&target).to_string();
    published_manifest(&c, &a.id, &target).await;
    let key = format!("recovery_unavailable:{}", a.id);
    let leftover = |boot: &str, at: Timestamp| {
        json!({"t": "event", "ts": ts(at), "boot": boot, "seq": 10, "kind": "recovery_unavailable",
               "target": short, "reason": "r", "tries": 3})
    };
    assert_eq!(a.post_logs(&[leftover("b1", earlier)]).await.status(), 200);
    assert!(
        c.state.alerts.get_by_key(&key).await.unwrap().is_none(),
        "b1 ran before b2's hello"
    );
    assert_eq!(
        a.post_logs(&[leftover("b3", Timestamp::now())]).await.status(),
        200
    );
    assert!(alert_open(&c, &key).await, "b3's record is newer than b2's hello");
}

#[tokio::test(flavor = "multi_thread")]
async fn crash_loops_from_hello() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut h = hello("b1");
    h["starts"] = json!(4);
    let (_ws, _) = a.session(h).await;
    let crash = format!("edge_crash_loop:{}", a.id);
    assert!(eventually(|| alert_open(&c, &crash)).await);
}

/// Three starts in ten minutes are a restart or two for an update. Only new boots count, not a session
/// that comes back, and boots from before those ten minutes don't.
#[tokio::test(flavor = "multi_thread")]
async fn a_few_starts_are_no_crash_loop() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(plain(), &time).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let crash = format!("edge_crash_loop:{}", a.id);
    // The hello is stored, and the alert with it, before its `welcome`.
    let raised = async |boot: &str, starts: u64| {
        let mut h = hello(boot);
        h["starts"] = json!(starts);
        let (_ws, _) = a.session(h).await;
        alert_open(&c, &crash).await
    };
    for boot in ["b1", "b2", "b3", "b3"] {
        assert!(!raised(boot, 3).await, "{boot}");
    }
    time.advance(Duration::from_secs(601));
    for boot in ["b4", "b5", "b6", "b6"] {
        assert!(!raised(boot, 1).await, "{boot}");
    }
    assert!(raised("b7", 1).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn alert_effects_follow_their_reports_in_commit_order() {
    // core.md §9 (A6): an older success held up after its commit, then a newer failure from a
    // replacement session, then the success's effects: the stored outcome is the failure, and so
    // must be the alert. The metrics writer is held to delay the first report past its commit,
    // and only until the replacement's hello has committed (the hello itself writes metrics
    // before its `welcome`, so the test never waits for that while holding the writer).
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    // The hold: it begins before the heartbeat is sent, and ends when `hold_tx` sends or is
    // dropped (a failing assertion releases the writer at once).
    let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let mdb = c.state.metrics_db.clone();
    let held = tokio::spawn(async move {
        mdb.write(move |_| {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = started_tx.send(());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test wait bounded by timeout; timeout expiry is expected"
            )]
            let _ = hold_rx.recv_timeout(Duration::from_secs(120));
            Ok::<_, anyhow::Error>(())
        })
        .await
    });
    started_rx.await.unwrap();
    let now = Timestamp::now();
    let mut hb = heartbeat("b1", now, 1000, 0);
    hb["update"] = json!({"result_id": "r2", "outcome": "ok", "version": "9.9.9", "at": ts(now - jiff::SignedDuration::from_mins(30))});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let record = || async {
        q1::<Option<String>>(
            &c,
            "SELECT update_result_json FROM edge_status WHERE edge_id = ?1",
            vec![a.id.clone()],
        )
        .await
        .flatten()
        .unwrap_or_default()
    };
    let key = format!("edge_update_failed:{}", a.id);
    assert!(
        common::wait::poll_within(Duration::from_secs(60), || async {
            record().await.contains("\"r2\"")
        })
        .await
    );
    // A replacement session reports a newer failure; its hello commits (the record and the
    // alert) before anything of it needs the held writer.
    let mut h = hello("b2");
    h["update"] = json!({"result_id": "r3", "outcome": "failed", "version": "9.9.9", "at": ts(now - jiff::SignedDuration::from_mins(10))});
    let mut ws2 = a.connect().await;
    send(&mut ws2, json!({"type": "hello", "data": h})).await;
    assert!(
        common::wait::poll_within(Duration::from_secs(60), || async {
            record().await.contains("\"r3\"") && alert_open(&c, &key).await
        })
        .await,
        "the replacement's hello committed"
    );
    // The first report resumes; its processing ends with an `edge_status` heartbeat event.
    let mut events = c.state.events.subscribe();
    hold_tx.send(()).unwrap();
    held.await.unwrap().unwrap();
    let done = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match events.recv().await {
                Ok(ev) if ev.kind == "edge_status" && ev.data["event"] == "heartbeat" => return,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(_) => panic!("events closed"),
            }
        }
    })
    .await;
    assert!(done.is_ok(), "the held heartbeat finished");
    assert!(record().await.contains("\"r3\""));
    assert!(
        alert_open(&c, &key).await,
        "the stored failure's alert stays open"
    );
    // The replacement session comes up once the writer is free (six waits of 10 s).
    let mut welcome = recv_type(&mut ws2, "welcome").await;
    for _ in 1..6 {
        if !matches!(welcome, Err(common::edge::NoMessage::TimedOut)) {
            break;
        }
        welcome = recv_type(&mut ws2, "welcome").await;
    }
    welcome.expect("the replacement session's welcome");
}

#[tokio::test(flavor = "multi_thread")]
async fn activation_failures_of_unoffered_targets_share_one_alert() {
    // Targets come from the edge: one core never offered can't make its own alert key.
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let other = format!("edge_activation_failed:{}:other", a.id);
    let details = async || {
        let al = c.state.alerts.get_by_key(&other).await.unwrap();
        al.map(|al| al.details["target"]["claimed"].clone())
    };
    for i in 1..=3u64 {
        let at = Timestamp::now();
        let since = ts(at - jiff::SignedDuration::from_mins(2));
        let head = picket_api::ids::object_id(&i.to_be_bytes());
        let mut hb = heartbeat("b1", at, 1000 * i, 0);
        hb["have"] = json!({"activation": {"state": "blocked", "since": since, "failure": {
            "component": "bundle", "id": format!("made-up-{i}"), "head": head, "stage": "verify",
            "reason": "x", "attempts": 1, "since": since, "at": ts(at)}}});
        send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
        let named = async || {
            details()
                .await
                .is_some_and(|d| d["bundle"] == format!("made-up-{i}"))
        };
        assert!(eventually(named).await);
    }
    let n: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM alerts WHERE kind = 'edge_activation_failed' AND edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(n, Some(1));
    // A completion for an unknown target resolves nothing.
    let r = a
        .post_logs(&[
            json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": 21, "kind": "activated",
                            "bundle": "made-up-1", "head": picket_api::ids::object_id(&1u64.to_be_bytes())}),
        ])
        .await;
    assert_eq!(r.status(), 200);
    assert!(alert_open(&c, &other).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_condition_alert_raised_late_resolves_on_the_next_report() {
    // core.md §9 (A8): every report resolves the open condition alerts it doesn't carry, so one
    // the watcher raised just after a heartbeat cleared it doesn't stay open; and the watcher
    // raises only conditions the stored report still carries.
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 1000, 0)}),
    )
    .await;
    assert!(eventually(|| async { c.state.edges.hub.live(&a.id).heartbeat.is_some() }).await);
    let key = format!("edge_memory_low:{}", a.id);
    c.state
        .alerts
        .raise(
            picket_core::alerts::RaiseSpec::new(
                "edge_memory_low",
                picket_core::alerts::Severity::Warning,
                key.clone(),
                "late",
                Value::Null,
            )
            .edge(&a.id),
        )
        .await
        .unwrap();
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 2000, 0)}),
    )
    .await;
    assert!(eventually(|| async { !alert_open(&c, &key).await }).await);
    // The live copy says memory_low (a moment before the stored report), the stored report
    // doesn't: the watcher raises nothing.
    c.state.edges.hub.update_live(&a.id, |l| {
        l.conditions = vec![picket_api::session::Condition {
            kind: "memory_low".into(),
            key: None,
            since: Timestamp::now() - jiff::SignedDuration::from_hours(1),
            detail: None,
        }];
    });
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &key).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn fw_drift_is_charted() {
    // core.md §10 (A12): fw_drift{edge, kind} is stored like the other core gauges.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["conditions"] = json!([{"kind": "fw_drift", "since": ts(Timestamp::now()), "detail": {"missing": 3, "unknown": 1, "longer": 0}}]);
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let mdb = c.state.metrics_db.clone();
    let missing = || {
        let mdb = mdb.clone();
        async move {
            mdb.read(|conn| {
                picket_core::metrics::query::chart(
                    conn,
                    &["fw_drift".to_string()],
                    picket_core::metrics::query::Window::parse("1h").unwrap(),
                    &picket_core::metrics::query::EdgeSel::All,
                    Timestamp::now().as_millisecond(),
                    72 * 3600,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))
            })
            .await
            .unwrap()
            .series
            .iter()
            .filter(|l| l.labels.get("kind").map(String::as_str) == Some("missing"))
            .flat_map(|l| l.points.iter().filter_map(|p| p.1))
            .collect::<Vec<f64>>()
        }
    };
    assert!(eventually(|| async { missing().await.contains(&3.0) }).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_logged_update_result_reaches_the_live_status() {
    // core.md §4–§5, §9 (A13): the status the UI reads follows the stored update record, also
    // when an update event from the log replaced it.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let now = Timestamp::now();
    let mut h = hello("b1");
    h["update"] = json!({"result_id": "r1", "outcome": "failed", "version": "9.9.9", "at": ts(now - jiff::SignedDuration::from_hours(1))});
    let (_ws, _) = a.session(h).await;
    let r = a
        .post_logs(&[
            json!({"t": "event", "ts": ts(now - jiff::SignedDuration::from_mins(5)), "boot": "b1", "seq": 1,
                            "kind": "update_ok", "result_id": "r2", "version": "9.9.9"}),
        ])
        .await;
    assert_eq!(r.status(), 200);
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert_eq!(v.update.map(|u| u.result_id).as_deref(), Some("r2"));
}

/// Waits until `n` heartbeats have finished processing (their `edge_status` event, the last
/// step of a stored heartbeat, after its metrics).
async fn heartbeats_done(rx: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>, n: usize) {
    let mut seen = 0;
    let done = tokio::time::timeout(Duration::from_secs(15), async {
        while seen < n {
            match rx.recv().await {
                Ok(ev) if ev.kind == "edge_status" && ev.data["event"] == "heartbeat" => seen += 1,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(_) => panic!("events closed"),
            }
        }
    })
    .await;
    assert!(done.is_ok(), "{n} heartbeats processed");
}

async fn metrics_q1(c: &common::Core, sql: &'static str, edge: &str) -> i64 {
    let edge = edge.to_string();
    c.state
        .metrics_db
        .read(move |conn| {
            Ok::<_, anyhow::Error>(
                conn.query_row(sql, rusqlite::params_from_iter([edge].iter()), |r| r.get(0))?,
            )
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn series_ids_of_a_failed_heartbeat_are_never_reused() {
    // core.md §10, README §2 Restarts (CC1): a heartbeat whose metrics transaction rolls back
    // leaves no series ids behind; the next heartbeat creates its series again and charts them.
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let mut events = c.state.events.subscribe();
    // Histogram rows fail on the metrics writer: the first heartbeat's transaction rolls back
    // after its series and points went in.
    c.state
        .metrics_db
        .write(|conn| {
            conn.execute_batch(
                "CREATE TEMP TRIGGER fail_hist BEFORE INSERT ON histograms BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(40);
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", t0, 60_000, 10)}),
    )
    .await;
    heartbeats_done(&mut events, 1).await;
    c.state
        .metrics_db
        .write(|conn| {
            conn.execute_batch("DROP TRIGGER temp.fail_hist;")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert_eq!(
        metrics_q1(&c, "SELECT count(*) FROM samples WHERE edge_id = ?1", &a.id).await,
        0,
        "the first heartbeat rolled back"
    );
    let t1 = t0 + jiff::SignedDuration::from_secs(30);
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", t1, 90_000, 30)}),
    )
    .await;
    heartbeats_done(&mut events, 1).await;
    let orphans = metrics_q1(
        &c,
        "SELECT count(*) FROM points p WHERE NOT EXISTS (SELECT 1 FROM series s WHERE s.id = p.series_id) AND ?1 <> ''",
        &a.id,
    )
    .await;
    assert_eq!(orphans, 0, "every point belongs to a series");
    let queries = metrics_q1(
        &c,
        "SELECT count(*) FROM points p JOIN series s ON s.id = p.series_id
         WHERE s.name = 'queries' AND json_extract(s.labels_json, '$.edge') = ?1",
        &a.id,
    )
    .await;
    assert_eq!(
        queries, 1,
        "the second heartbeat's queries point is under the queries series"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_watcher_never_resolves_a_crash_loop_raised_after_its_read() {
    // core.md §9 (CC2): edge_crash_loop resolves only after 10 min without a new boot, decided
    // when the resolve commits: a hello that registers a new boot and raises the alert while the
    // watcher waits for the writer must leave it open. Writer barriers order the steps: the
    // watcher's boot read, then the hello's commit, then the watcher's resolve.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (ws0, _) = a.session(hello("b0")).await;
    drop(ws0);
    // An earlier crash loop's alert, still open: its boots and its raise are 20 min old.
    let key = format!("edge_crash_loop:{}", a.id);
    c.state
        .alerts
        .raise(
            picket_core::alerts::RaiseSpec::new(
                "edge_crash_loop",
                picket_core::alerts::Severity::Critical,
                key.clone(),
                "earlier",
                Value::Null,
            )
            .edge(&a.id),
        )
        .await
        .unwrap();
    let (edge, k) = (a.id.clone(), key.clone());
    c.state
        .db
        .write(move |conn| {
            let old = ts(Timestamp::now() - jiff::SignedDuration::from_mins(20));
            conn.execute(
                "UPDATE edge_boots SET first_seen = ?2 WHERE edge_id = ?1",
                rusqlite::params![edge, old],
            )?;
            conn.execute(
                "UPDATE alerts SET last_seen = ?2 WHERE dedupe_key = ?1",
                rusqlite::params![k, old],
            )?;
            // Enough firewall repairs that the watcher raises edge_fw_repairs (a write) between
            // its boot read and its crash-loop resolve.
            for seq in 0..=picket_core::edges::status::FW_REPAIRS_PER_HOUR {
                conn.execute(
                    "INSERT INTO edge_events(edge_id, boot, seq, at, kind) VALUES (?1, 'b0', ?2, ?3, 'rules_repaired')",
                    rusqlite::params![edge, 100 + seq, ts(Timestamp::now())],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // A barrier on the writer, and a signal once it holds the writer.
    let hold = |db: picket_core::db::Db| {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let (entered_tx, entered) = tokio::sync::oneshot::channel::<()>();
        let h = tokio::spawn(async move {
            db.write(move |_| {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = entered_tx.send(());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test wait bounded by timeout; timeout expiry is expected"
                )]
                let _ = rx.recv_timeout(Duration::from_secs(30));
                Ok::<_, anyhow::Error>(())
            })
            .await
        });
        (tx, entered, h)
    };
    // Waits until more than `n` writes wait for the writer. While a barrier holds it, the queue
    // only grows, so a write the test expects to queue makes it more than `n` (other core
    // work may queue writes too).
    let queued = |n: usize, what: &'static str| {
        let db = c.state.db.clone();
        async move { common::wait::poll(what, || async { db.pending_writes() > n }).await }
    };
    let pending = || c.state.db.pending_writes();
    // Core's startup work first.
    common::wait::settled(&c).await;
    // The watcher queues behind a first barrier; a second barrier queues behind the watcher's
    // first write, so after that write the watcher reads the boots and waits behind it.
    let (release1, entered1, h1) = hold(c.state.db.clone());
    entered1.await.expect("the first barrier holds the writer");
    let before = pending();
    let st = c.state.clone();
    let watcher = tokio::spawn(async move { picket_core::edges::status::watch_once(&st).await });
    queued(before, "the watcher's first write waits behind the first barrier").await;
    let before = pending();
    let (release2, entered2, h2) = hold(c.state.db.clone());
    queued(
        before,
        "the second barrier waits behind the watcher's first write",
    )
    .await;
    release1.send(()).unwrap();
    h1.await.unwrap().unwrap();
    entered2.await.expect("the second barrier holds the writer");
    queued(0, "the watcher's next write waits behind the second barrier").await;
    // A hello counting 4 starts, from a new boot, queues behind the second barrier, ahead of
    // the watcher's resolve.
    let before = pending();
    let mut ws = a.connect().await;
    let mut h = hello("b1");
    h["starts"] = json!(4);
    send(&mut ws, json!({"type": "hello", "data": h})).await;
    queued(before, "the hello's write waits behind the second barrier").await;
    release2.send(()).unwrap();
    h2.await.unwrap().unwrap();
    recv_type(&mut ws, "welcome").await.expect("welcome");
    watcher.await.unwrap().unwrap();
    assert!(alert_open(&c, &key).await, "the new boot's alert stays open");
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(alert_open(&c, &key).await);
    // Ten minutes on, with no new boot since: resolved.
    let (edge, k) = (a.id.clone(), key.clone());
    c.state
        .db
        .write(move |conn| {
            let old = ts(Timestamp::now() - jiff::SignedDuration::from_mins(11));
            conn.execute(
                "UPDATE edge_boots SET first_seen = ?2 WHERE edge_id = ?1",
                rusqlite::params![edge, old],
            )?;
            conn.execute(
                "UPDATE alerts SET last_seen = ?2 WHERE dedupe_key = ?1",
                rusqlite::params![k, old],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &key).await);
}

/// #66: an edge heartbeat carrying `proxy_unreachable` for proxy `relay` raises
/// `edge_proxy_unreachable` once held past its 60 s delay, naming that proxy and that edge only;
/// a heartbeat without it resolves the alert.
#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeats_proxy_unreachable_raises_edge_proxy_unreachable_for_its_proxy_and_edge() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let (_wb, _) = b.session(hello("b1")).await;
    let report = |since: Timestamp| {
        let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
        hb["conditions"] = json!([{"kind": "proxy_unreachable", "key": "relay", "since": ts(since)}]);
        json!({"type": "heartbeat", "data": hb})
    };
    let key = format!("edge_proxy_unreachable:{}:relay", a.id);
    // Held for less than its delay: nothing yet.
    send(&mut ws, report(Timestamp::now())).await;
    assert!(eventually(|| async { c.state.edges.hub.live(&a.id).heartbeat.is_some() }).await);
    assert!(
        !alert_open(&c, &key).await,
        "edge_proxy_unreachable waits for its 60 s"
    );

    // It clears, and comes back having held 2 min by the time the next report goes: core
    // dates it anew (one it still holds keeps the `since` core gave it).
    let mut clear = heartbeat("b1", Timestamp::now(), 1000, 0);
    clear["conditions"] = json!([]);
    send(&mut ws, json!({"type": "heartbeat", "data": clear})).await;
    assert!(eventually(|| async { c.state.edges.hub.live(&a.id).conditions.is_empty() }).await);
    send(
        &mut ws,
        report(Timestamp::now() - jiff::SignedDuration::from_mins(2)),
    )
    .await;
    assert!(eventually(|| alert_open(&c, &key)).await);
    let alert = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(alert.kind, "edge_proxy_unreachable");
    assert_eq!(alert.edge.as_deref(), Some(a.id.as_str()), "{alert:?}");
    assert!(
        alert.title.contains("edge-a") && alert.title.contains("proxy relay"),
        "{}",
        alert.title
    );
    assert_eq!(alert.details["key"], "relay");
    assert_eq!(alert.details["edge"], json!(a.id));
    assert!(
        !alert_open(&c, &format!("edge_proxy_unreachable:{}:relay", b.id)).await,
        "only the reporting edge's"
    );

    // Reached again: the next heartbeat without the condition resolves it.
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 2000, 0)}),
    )
    .await;
    assert!(eventually(|| async { !alert_open(&c, &key).await }).await);
}

/// #394: a held condition whose detail changes while its alert is open refreshes the alert's
/// title and details without counting another occurrence.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_condition_alert_follows_a_changed_reason_without_counting_again() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let since = Timestamp::now() - jiff::SignedDuration::from_hours(1);
    let report = |up: u64, reason: &str| {
        let mut hb = heartbeat("b1", Timestamp::now(), up, 0);
        hb["conditions"] = json!([{"kind": "spool_off_ssd", "key": "security", "since": ts(since),
                                   "detail": {"reason": reason}}]);
        json!({"type": "heartbeat", "data": hb})
    };
    let key = format!("edge_spool_off_ssd:{}:security", a.id);
    send(&mut ws, report(1000, "no_room")).await;
    assert!(eventually(|| alert_open(&c, &key)).await);
    let first = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert!(first.title.contains("no room"), "{}", first.title);

    send(&mut ws, report(2000, "write_error")).await;
    assert!(
        eventually(|| async {
            let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
            al.details["detail"]["reason"] == "write_error"
        })
        .await
    );
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert!(al.title.contains("writes to the SSD fail"), "{}", al.title);
    assert_eq!(al.count, first.count, "not another occurrence");
    assert_eq!(al.id, first.id);
}

/// More conditions than core keeps: one crowded kind neither hides another nor ends the alerts of
/// what was cut. Those end once a report that fits doesn't carry them.
#[tokio::test(flavor = "multi_thread")]
async fn a_crowded_condition_kind_neither_hides_nor_ends_what_still_holds() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let now = Timestamp::now(); // flaky-ok: every condition began an hour before
    let holds = |kind: &str, key: &str| json!({"kind": kind, "key": key, "since": ts(now - jiff::SignedDuration::from_hours(1))});
    let conflicts = |from: usize, to: usize| -> Vec<Value> {
        let mac = |i: usize| format!("group:02:00:00:00:{:02x}:{:02x}", i / 256, i % 256);
        (from..to)
            .map(|i| holds("unifi_assignment_conflict", &mac(i)))
            .collect()
    };
    let mut beats = 0;
    let mut report = async |list: Vec<Value>| {
        beats += 1;
        let mut hb = heartbeat("b1", now, beats * 1000, 0);
        hb["conditions"] = json!(list);
        send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
        let stored = || async {
            let live = c.state.edges.hub.live(&a.id);
            live.heartbeat.as_ref().is_some_and(|h| h.up_ms == beats * 1000)
        };
        assert!(eventually(stored).await);
    };
    let last = format!("edge_unifi_assignment_conflict:{}:group:02:00:00:00:01:8f", a.id);
    let down = format!("edge_upstream_down:{}:one", a.id);
    let new = format!("edge_upstream_down:{}:two", a.id);
    let mut few = conflicts(399, 400);
    few.push(holds("upstream_down", "one"));
    report(few).await;
    assert!(alert_open(&c, &last).await && alert_open(&c, &down).await);

    // In the order an edge sends them.
    let mut many = conflicts(0, 400);
    many.push(holds("upstream_down", "one"));
    many.push(holds("upstream_down", "two"));
    report(many).await;
    assert!(alert_open(&c, &down).await, "it still holds");
    assert!(alert_open(&c, &new).await, "a new failure is seen");
    assert!(alert_open(&c, &last).await, "it was cut, not cleared");
    assert!(c.state.edges.hub.live(&a.id).conditions.len() <= picket_api::session::MAX_CONDITIONS);

    // What wasn't cut ends as before.
    let mut many = conflicts(0, 400);
    many.push(holds("upstream_down", "two"));
    report(many).await;
    assert!(!alert_open(&c, &down).await);
    assert!(alert_open(&c, &new).await && alert_open(&c, &last).await);

    report(conflicts(0, 1)).await;
    assert!(!alert_open(&c, &new).await && !alert_open(&c, &last).await);
}

/// #394: the watcher builds a condition's alert from the stored condition that authorizes the
/// raise, so a heartbeat that changed the reason after the watcher's snapshot opens the alert
/// with the new reason.
#[tokio::test(flavor = "multi_thread")]
async fn the_watcher_raises_a_condition_alert_with_the_stored_reason() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let set_delay = |d: &'static str| {
        let c = &c;
        async move {
            let r = common::feeds::ui(c, reqwest::Method::PUT, "/settings")
                .json(&json!({"alerts": {"delays": {"edge_spool_off_ssd": d}}}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::OK);
        }
    };
    set_delay("2h").await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let since = Timestamp::now() - jiff::SignedDuration::from_hours(1);
    let cond = |reason: &str| json!({"kind": "spool_off_ssd", "key": "security", "since": ts(since), "detail": {"reason": reason}});
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["conditions"] = json!([cond("write_error")]);
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { !c.state.edges.hub.live(&a.id).conditions.is_empty() }).await);
    let key = format!("edge_spool_off_ssd:{}:security", a.id);
    assert!(!alert_open(&c, &key).await, "held under its delay");
    // The watcher's snapshot still says no_room (taken before that heartbeat was stored); the
    // delay then ends.
    c.state.edges.hub.update_live(&a.id, |l| {
        l.conditions = vec![serde_json::from_value(cond("no_room")).unwrap()];
    });
    set_delay("10m").await;
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let al = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(al.state, picket_core::alerts::AlertState::Open);
    assert_eq!(al.details["detail"]["reason"], "write_error");
    assert!(al.title.contains("writes to the SSD fail"), "{}", al.title);
}

/// The status the UI reads says where the edge's diagnostics go, why not its SSD and how many
/// lines were lost, from the last heartbeat (#248); a reason that isn't a short code isn't kept.
#[tokio::test(flavor = "multi_thread")]
async fn the_status_shows_where_an_edges_diagnostics_go() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let status = || async {
        let r = common::feeds::ui(&c, reqwest::Method::GET, &format!("/edges/{}/status", a.id))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        r.json::<Value>().await.unwrap()
    };
    assert_eq!(status().await["diag_log"], Value::Null, "no heartbeat yet");
    let (mut ws, _) = a.session(hello("b1")).await;
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["diag_log"] = json!({"destination": "journal", "reason": "dir_refused", "lost": 3});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { !status().await["diag_log"].is_null() }).await);
    assert_eq!(
        status().await["diag_log"],
        json!({"destination": "journal", "reason": "dir_refused", "lost": 3})
    );
    let mut hb = heartbeat("b1", Timestamp::now(), 2000, 0);
    hb["diag_log"] = json!({"destination": "journal", "reason": "not \"a\" code", "lost": 4});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { status().await["diag_log"]["lost"] == 4 }).await);
    assert_eq!(status().await["diag_log"]["reason"], Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sustained_fw_ack_late_raises_dedupes_recovers_and_tracks_edges_independently() {
    let start = Timestamp::now();
    let time = picket_core::clock::ManualTime::starting_at(start);
    let c = common::start_core_at(plain(), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    let (mut ws_a, _) = a.session(hello("b1")).await;
    let (mut ws_b, _) = b.session(hello("b1")).await;
    let mut events = c.state.events.subscribe();

    async fn send_hb(ws: &mut common::edge::Ws, boot: &str, late: u64, now: Timestamp) {
        let mut hb = heartbeat(boot, now, 1000, 0);
        hb["metrics"]["fw_ack_late"] = json!(late);
        send(ws, json!({"type": "heartbeat", "data": hb})).await;
    }

    let key_a = picket_core::edges::status::fw_ack_late_key(&a.id);
    let key_b = picket_core::edges::status::fw_ack_late_key(&b.id);
    let helper_key_a = format!("edge_helper_unreachable:{}", a.id);

    // Baseline samples (non-zero starting value must not raise).
    send_hb(&mut ws_a, "b1", 10, time.now()).await;
    send_hb(&mut ws_b, "b1", 0, time.now()).await;
    heartbeats_done(&mut events, 2).await;
    assert!(!alert_open(&c, &key_a).await);
    assert!(!alert_open(&c, &key_b).await);

    // Edge A: isolated single delay; Edge B: single large burst. Neither raises.
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a, "b1", 11, time.now()).await;
    send_hb(&mut ws_b, "b1", 100, time.now()).await;
    heartbeats_done(&mut events, 2).await;
    assert!(!alert_open(&c, &key_a).await);
    assert!(!alert_open(&c, &key_b).await);

    // Edge A: second late interval still below sustained report threshold (3).
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a, "b1", 14, time.now()).await;
    send_hb(&mut ws_b, "b1", 100, time.now()).await;
    heartbeats_done(&mut events, 2).await;
    assert!(!alert_open(&c, &key_a).await);
    assert!(!alert_open(&c, &key_b).await);

    // Edge A: third late interval brings observed total to 6 across 3 reports -> raises while
    // helper remains reachable (no helper_unreachable condition/alert).
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a, "b1", 16, time.now()).await;
    send_hb(&mut ws_b, "b1", 100, time.now()).await;
    heartbeats_done(&mut events, 2).await;
    let al = c
        .state
        .alerts
        .get_by_key(&key_a)
        .await
        .unwrap()
        .expect("alert raised for edge A");
    assert_eq!(al.state, picket_core::alerts::AlertState::Open);
    assert_eq!(al.alert_type, picket_core::alerts::AlertType::Operational);
    assert_eq!(al.count, 1);
    assert_eq!(al.details["observed"], 6);
    assert_eq!(al.details["reports"], 3);
    assert_eq!(
        al.details["window_s"],
        picket_core::edges::status::FW_ACK_LATE_WINDOW.as_secs()
    );
    assert!(al.title.contains("6 late firewall confirmations"), "{}", al.title);
    assert!(al.title.contains("5 min"), "{}", al.title);
    assert!(!alert_open(&c, &helper_key_a).await, "helper remains reachable");
    assert!(!alert_open(&c, &key_b).await, "edge B stays clear");

    // Further sustained delays deduplicate into the same open alert and refresh details.
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a, "b1", 20, time.now()).await;
    heartbeats_done(&mut events, 1).await;
    let al2 = c.state.alerts.get_by_key(&key_a).await.unwrap().unwrap();
    assert_eq!(al2.id, al.id);
    assert_eq!(al2.count, 1);
    assert_eq!(al2.details["observed"], 10);
    assert_eq!(al2.details["reports"], 4);

    // A reporting gap must NOT count towards recovery.
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a, "b1", 20, time.now()).await;
    heartbeats_done(&mut events, 1).await;
    time.advance(Duration::from_secs(400));
    send_hb(&mut ws_a, "b1", 20, time.now()).await;
    heartbeats_done(&mut events, 1).await;
    assert!(
        alert_open(&c, &key_a).await,
        "missing reports must not count towards recovery"
    );

    // Continuous healthy reporting across the recovery window resolves the alert.
    for _ in 0..10 {
        time.advance(Duration::from_secs(30));
        send_hb(&mut ws_a, "b1", 20, time.now()).await;
        heartbeats_done(&mut events, 1).await;
        assert!(alert_open(&c, &key_a).await, "not recovered yet");
    }
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a, "b1", 20, time.now()).await;
    heartbeats_done(&mut events, 1).await;
    let resolved = c.state.alerts.get_by_key(&key_a).await.unwrap().unwrap();
    assert_eq!(resolved.state, picket_core::alerts::AlertState::Resolved);

    // Boot change resets baseline (does not raise even when new boot starts with a higher count).
    let (mut ws_a2, _) = a.session(hello("b2")).await;
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a2, "b2", 50, time.now()).await;
    heartbeats_done(&mut events, 1).await;
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a2, "b2", 54, time.now()).await;
    heartbeats_done(&mut events, 1).await;
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a2, "b2", 58, time.now()).await;
    heartbeats_done(&mut events, 1).await;
    assert!(!alert_open(&c, &key_a).await, "only 2 intervals on new boot");

    // Counter regression resets baseline (does not carry the previous 2 intervals forward).
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a2, "b2", 1, time.now()).await;
    heartbeats_done(&mut events, 1).await;
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a2, "b2", 10, time.now()).await;
    heartbeats_done(&mut events, 1).await;
    assert!(!alert_open(&c, &key_a).await, "regression reset the baseline");

    // A reporting gap with a large jump does not raise.
    time.advance(Duration::from_secs(30));
    send_hb(&mut ws_a2, "b2", 15, time.now()).await;
    heartbeats_done(&mut events, 1).await;
    time.advance(Duration::from_secs(120));
    send_hb(&mut ws_a2, "b2", 99, time.now()).await;
    heartbeats_done(&mut events, 1).await;
    assert!(!alert_open(&c, &key_a).await, "gap jump must not raise");
}

/// #1410: an edge that reconnects after a gateway reboot reports `unifi_assignment`
/// (`unverifiable`) and `unifi_controller` before its clock synchronises, its wall clock far
/// behind core's. Core counts each delay from how long the edge says the condition has held, not
/// from the edge's clock, so neither alert fires before its minute. A refusal that lasts is
/// raised; the controller's alert also waits out the edge's start (#1552, below).
#[tokio::test(flavor = "multi_thread")]
async fn a_skewed_edge_clock_never_skips_a_condition_delay() {
    let start = Timestamp::now();
    let time = picket_core::clock::ManualTime::starting_at(start);
    let c = common::start_core_at(plain(), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let behind = jiff::SignedDuration::from_mins(10);
    let held = jiff::SignedDuration::from_secs(5);
    let conds = |edge_now: Timestamp, held: jiff::SignedDuration| {
        json!([
            {"kind": "unifi_assignment", "key": "unverifiable", "since": ts(edge_now - held)},
            {"kind": "unifi_controller", "key": "unreachable", "since": ts(edge_now - held),
             "detail": {"detail": "connection refused"}},
        ])
    };
    // The hello, by an edge clock ten minutes behind: each has held five seconds.
    let mut h = hello("b1");
    h["ts"] = json!(ts(start - behind));
    h["conditions"] = conds(start - behind, held);
    let (mut ws, _) = a.session(h).await;
    assert!(eventually(|| async { c.state.edges.hub.live(&a.id).conditions.len() == 2 }).await);
    let assignment = format!("edge_unifi_assignment:{}:unverifiable", a.id);
    let controller = format!("edge_unifi_controller:{}:unreachable", a.id);
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &assignment).await, "held 5 s of its 60");
    assert!(!alert_open(&c, &controller).await, "held 5 s of its 60");
    // The edge's clock has synchronised: its `since` is dated from how long each has held
    // (25 s), on the corrected clock.
    time.advance(Duration::from_secs(20));
    let edge_now = time.now();
    let mut hb = heartbeat("b1", edge_now, 25_000, 0);
    hb["conditions"] = conds(edge_now, jiff::SignedDuration::from_secs(25));
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async {
            c.state
                .edges
                .hub
                .live(&a.id)
                .heartbeat
                .as_ref()
                .is_some_and(|h| h.up_ms == 25_000)
        })
        .await
    );
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &assignment).await, "held 25 s of its 60");
    assert!(!alert_open(&c, &controller).await, "held 25 s of its 60");
    // Past its minute, a refusal that lasts is raised, as critical.
    time.advance(Duration::from_secs(40));
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(alert_open(&c, &assignment).await, "held 65 s");
    assert!(
        !alert_open(&c, &controller).await,
        "held 65 s, but the edge started 60 s ago"
    );
    let al = c.state.alerts.get_by_key(&assignment).await.unwrap().unwrap();
    assert_eq!(al.severity, picket_core::alerts::Severity::Critical);
    // A later heartbeat from a clock now ten minutes ahead, its `since` a moment off by
    // transit: the open alerts keep theirs, and a new condition is dated by how long it has
    // held, not by that clock.
    time.advance(Duration::from_secs(1));
    let edge_now = time.now() + behind;
    let mut hb = heartbeat("b1", edge_now, 90_000, 0);
    let mut list = conds(edge_now, jiff::SignedDuration::from_millis(66_300));
    list.as_array_mut()
        .unwrap()
        .push(json!({"kind": "upstream_down", "key": "cloudflare", "since": ts(edge_now - held)}));
    hb["conditions"] = list;
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async {
            c.state
                .edges
                .hub
                .live(&a.id)
                .heartbeat
                .as_ref()
                .is_some_and(|h| h.up_ms == 90_000)
        })
        .await
    );
    let live = c.state.edges.hub.live(&a.id).conditions;
    let up = live.iter().find(|x| x.kind == "upstream_down").unwrap();
    assert_eq!(up.since, time.now() - held);
    let again = c.state.alerts.get_by_key(&assignment).await.unwrap().unwrap();
    assert_eq!(again.details["since"], al.details["since"]);
    assert_eq!(again.details, al.details, "nothing to refresh");
}

/// #1410: `edge_unifi_assignment` waits a minute by default, and a delay set in
/// `alerts.delays` replaces it: 0 raises a refusal at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_unifi_assignment_delay_set_to_zero_raises_at_once() {
    let c = common::start_core(plain()).await;
    let r = common::feeds::ui(&c, reqwest::Method::PUT, "/settings")
        .json(&json!({"alerts": {"delays": {"edge_unifi_assignment": "0s"}}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut h = hello("b1");
    h["conditions"] = json!([{"kind": "unifi_assignment", "key": "missing", "since": ts(Timestamp::now())}]);
    let (_ws, _) = a.session(h).await;
    let key = format!("edge_unifi_assignment:{}:missing", a.id);
    assert!(eventually(|| alert_open(&c, &key)).await);
}

/// Sends a heartbeat of boot `boot`, `up_s` into the edge's start at core's time, reporting
/// `unifi_controller` (`unreachable`) held `held_s` (none with `None`), and waits until core has
/// processed it (its alert effects commit before the live copy changes).
async fn beat(
    c: &common::Core,
    ws: &mut common::edge::Ws,
    edge: &str,
    boot: &str,
    up_s: u64,
    held_s: Option<i64>,
) {
    let now = c.state.clock.now();
    let up_ms = up_s * 1000;
    let mut hb = heartbeat(boot, now, up_ms, 0);
    hb["conditions"] = held_s.map_or_else(|| json!([]), |h| unreachable_since(now, h));
    send(ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async {
            c.state
                .edges
                .hub
                .live(edge)
                .heartbeat
                .as_ref()
                .is_some_and(|x| x.boot == boot && x.up_ms == up_ms)
        })
        .await
    );
}

/// When `GET /attention` says the condition alert `key` will be raised, while it is watched.
async fn alert_at(c: &common::Core, key: &str) -> Option<String> {
    let a: Value = common::feeds::ui(c, reqwest::Method::GET, "/attention")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let w = a["watched"].as_array()?.iter().find(|w| w["key"] == key)?;
    w["alert_at"].as_str().map(str::to_owned)
}

/// An edge's `unifi_controller` condition (`unreachable`), held `held_s` at `now`.
fn unreachable_since(now: Timestamp, held_s: i64) -> Value {
    json!([{"kind": "unifi_controller", "key": "unreachable",
            "since": ts(now - jiff::SignedDuration::from_secs(held_s)),
            "detail": {"detail": "connection refused"}}])
}

/// #1552: after a gateway reboot the edge is up before the UniFi Network application, and its
/// controller reads fail (`unreachable`) until the application answers: in the field, once for
/// about 70 s. At the default delay `edge_unifi_controller` counts from no earlier than two
/// minutes after core first heard from the edge's new start, so that start raises nothing. A
/// failure later in the same start waits only its minute, and one that lasts past a start is
/// raised three minutes after it, reopening the same alert. Each clears when the condition does,
/// and `GET /attention` says when each will be raised: before the first heartbeat, while the
/// edge is offline and after it reconnects. A reconnect in the same start, as after a restart
/// of core, gets no new allowance.
#[tokio::test(flavor = "multi_thread")]
async fn a_controller_still_starting_after_a_reboot_raises_nothing() {
    let t0 = Timestamp::now();
    let time = picket_core::clock::ManualTime::starting_at(t0);
    let c = common::start_core_at(plain(), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let key = format!("edge_unifi_controller:{}:unreachable", a.id);
    let secs = Duration::from_secs;
    let watch = || picket_core::edges::status::watch_once(&c.state);
    // A new start: the application isn't answering yet.
    let mut h = hello("b1");
    h["ts"] = json!(ts(t0));
    h["conditions"] = unreachable_since(t0, 5);
    let (mut ws, _) = a.session(h).await;
    assert!(eventually(|| async { c.state.edges.hub.live(&a.id).conditions.len() == 1 }).await);
    let at = |t: Timestamp, s: i64| Some(ts(t + jiff::SignedDuration::from_secs(s)));
    assert_eq!(
        alert_at(&c, &key).await,
        at(t0, 180),
        "before the first heartbeat"
    );
    time.advance(secs(30));
    beat(&c, &mut ws, &a.id, "b1", 35, Some(35)).await;
    watch().await.unwrap();
    assert!(!alert_open(&c, &key).await, "held 35 s");
    assert_eq!(alert_at(&c, &key).await, at(t0, 180));
    time.advance(secs(40));
    beat(&c, &mut ws, &a.id, "b1", 75, Some(75)).await;
    watch().await.unwrap();
    assert!(!alert_open(&c, &key).await, "70 s into the start");
    // The application answers: the start raised nothing.
    time.advance(secs(5));
    beat(&c, &mut ws, &a.id, "b1", 80, None).await;
    watch().await.unwrap();
    assert!(c.state.alerts.get_by_key(&key).await.unwrap().is_none());

    // Later in the same start (135 s into it), on a new session, the controller stops
    // answering: the delay counts from when that began.
    drop(ws);
    time.advance(secs(60));
    let t = time.now();
    let mut h = hello("b1");
    h["ts"] = json!(ts(t));
    h["conditions"] = unreachable_since(t, 5);
    let (mut ws, _) = a.session(h).await;
    beat(&c, &mut ws, &a.id, "b1", 140, Some(5)).await;
    watch().await.unwrap();
    assert!(!alert_open(&c, &key).await, "held 5 s");
    assert_eq!(alert_at(&c, &key).await, at(t, 55));
    time.advance(secs(54));
    watch().await.unwrap();
    assert!(!alert_open(&c, &key).await, "held 59 s");
    time.advance(secs(1));
    watch().await.unwrap();
    assert!(alert_open(&c, &key).await, "held 60 s");
    let first = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    beat(&c, &mut ws, &a.id, "b1", 200, None).await;
    assert!(!alert_open(&c, &key).await, "cleared");

    // The gateway reboots and the application stays down: the new start waits three minutes.
    drop(ws);
    time.advance(secs(60));
    let t1 = time.now();
    let mut h = hello("b2");
    h["ts"] = json!(ts(t1));
    h["conditions"] = unreachable_since(t1, 5);
    let (mut ws, _) = a.session(h).await;
    assert!(
        eventually(|| async {
            c.state
                .edges
                .hub
                .live(&a.id)
                .hello
                .as_ref()
                .is_some_and(|x| x.boot == "b2")
        })
        .await
    );
    assert_eq!(
        alert_at(&c, &key).await,
        at(t1, 180),
        "before the first heartbeat"
    );
    time.advance(secs(70));
    beat(&c, &mut ws, &a.id, "b2", 75, Some(75)).await;
    watch().await.unwrap();
    assert!(!alert_open(&c, &key).await, "70 s into the start");
    assert_eq!(alert_at(&c, &key).await, at(t1, 180));
    // The edge goes offline: its held condition keeps counting.
    drop(ws);
    let hub = &c.state.edges.hub;
    assert!(eventually(|| async { hub.session(&a.id).is_none() }).await);
    hub.update_live(&a.id, |l| {
        l.last_seen = Some(time.now() - jiff::SignedDuration::from_mins(2));
        l.last_seen_mono = None;
    });
    assert_eq!(alert_at(&c, &key).await, at(t1, 180), "while offline");
    // It reconnects in the same start, the controller still down.
    time.advance(secs(109));
    let t2 = time.now();
    let mut h = hello("b2");
    h["ts"] = json!(ts(t2));
    h["conditions"] = unreachable_since(t2, 184);
    let (mut ws, _) = a.session(h).await;
    assert_eq!(alert_at(&c, &key).await, at(t1, 180), "after the reconnect");
    beat(&c, &mut ws, &a.id, "b2", 184, Some(184)).await;
    watch().await.unwrap();
    assert!(!alert_open(&c, &key).await, "179 s into the start");
    time.advance(secs(1));
    watch().await.unwrap();
    assert!(alert_open(&c, &key).await, "180 s into the start");
    let again = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(again.id, first.id, "the same alert reopens");
    assert_eq!(again.count, 2);
    beat(&c, &mut ws, &a.id, "b2", 200, None).await;
    assert!(!alert_open(&c, &key).await, "cleared");
}

/// #1552: a delay set in `alerts.delays` for `edge_unifi_controller`, even the default's minute,
/// counts from when the condition began, at the edge's start too.
#[tokio::test(flavor = "multi_thread")]
async fn a_set_controller_delay_counts_from_the_condition_at_a_start_too() {
    let t0 = Timestamp::now();
    let time = picket_core::clock::ManualTime::starting_at(t0);
    let c = common::start_core_at(plain(), &time).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let r = common::feeds::ui(&c, reqwest::Method::PUT, "/settings")
        .json(&json!({"alerts": {"delays": {"edge_unifi_controller": "60s"}}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let key = format!("edge_unifi_controller:{}:unreachable", a.id);
    let mut h = hello("b1");
    h["ts"] = json!(ts(t0));
    h["conditions"] = unreachable_since(t0, 5);
    let (mut ws, _) = a.session(h).await;
    assert!(eventually(|| async { c.state.edges.hub.live(&a.id).conditions.len() == 1 }).await);
    time.advance(Duration::from_secs(54));
    beat(&c, &mut ws, &a.id, "b1", 59, Some(59)).await;
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &key).await, "held 59 s");
    time.advance(Duration::from_secs(1));
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(alert_open(&c, &key).await, "held 60 s");
}

/// Posts `/alerts/{id}/{action}` (`resolve` or `reopen`) through the UI API; returns its status.
async fn alert_action(c: &common::Core, id: i64, action: &str) -> reqwest::StatusCode {
    common::feeds::ui(c, reqwest::Method::POST, &format!("/alerts/{id}/{action}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .status()
}

/// An edge condition's alert resolved by hand can be reopened while the edge still reports the
/// condition. Once a heartbeat no longer carries it, nothing would resolve the alert again, so
/// reopening it is refused, also after a healthy heartbeat that reports nothing new; the
/// condition coming back raises it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_condition_alert_resolved_by_hand_is_not_reopened_once_a_heartbeat_clears_it() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let since = Timestamp::now() - jiff::SignedDuration::from_hours(1);
    let low = json!([{"kind": "memory_low", "since": ts(since)}]);
    let mut h = hello("b1");
    h["conditions"] = low.clone();
    let (mut ws, _) = a.session(h).await;
    let key = format!("edge_memory_low:{}", a.id);
    assert!(eventually(|| alert_open(&c, &key)).await);
    let id = c.state.alerts.get_by_key(&key).await.unwrap().unwrap().id;
    let mut rx = c.state.events.subscribe();
    let report = |conditions: Value| {
        let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
        hb["conditions"] = conditions;
        json!({"type": "heartbeat", "data": hb})
    };

    // The condition still holds: an alert resolved by mistake can be reopened.
    assert!(alert_action(&c, id, "resolve").await.is_success());
    send(&mut ws, report(low.clone())).await;
    heartbeats_done(&mut rx, 1).await;
    let alert = c.state.alerts.get(id).await.unwrap().0;
    assert!(
        alert.state == picket_core::alerts::AlertState::Open || alert.resolved_by_hand,
        "not settled while its cause holds: {alert:?}"
    );
    assert_eq!(alert_action(&c, id, "reopen").await, reqwest::StatusCode::OK);
    assert!(alert_open(&c, &key).await);

    // Resolved by hand, then a heartbeat without the condition: its cause cleared.
    assert!(alert_action(&c, id, "resolve").await.is_success());
    send(&mut ws, report(json!([]))).await;
    heartbeats_done(&mut rx, 1).await;
    let cleared = c.state.alerts.get(id).await.unwrap().0;
    assert_eq!(cleared.state, picket_core::alerts::AlertState::Resolved);
    assert!(!cleared.resolved_by_hand, "{cleared:?}");
    assert_eq!(
        alert_action(&c, id, "reopen").await,
        reqwest::StatusCode::CONFLICT
    );

    // A healthy heartbeat reporting nothing new changes nothing.
    send(&mut ws, report(json!([]))).await;
    heartbeats_done(&mut rx, 1).await;
    assert_eq!(c.state.alerts.get(id).await.unwrap().0, cleared);
    assert_eq!(
        alert_action(&c, id, "reopen").await,
        reqwest::StatusCode::CONFLICT
    );

    // The condition comes back: the alert is raised again.
    send(
        &mut ws,
        report(json!([{"kind": "memory_low", "since": ts(Timestamp::now())}])),
    )
    .await;
    assert!(eventually(|| alert_open(&c, &key)).await);
    let again = c.state.alerts.get(id).await.unwrap().0;
    assert!(!again.resolved_by_hand, "{again:?}");
}

/// Boots and refusals dated while core's clock ran ahead don't keep their alerts open until then, and an
/// update result dated so gives way to the next one.
#[tokio::test(flavor = "multi_thread")]
async fn times_dated_ahead_keep_no_alert_and_no_update_result() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(plain(), &time).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let result =
        |id: &str| json!({"result_id": id, "outcome": "failed", "version": "9.9.9", "at": ts(time.now())});
    let mut h = hello("b1");
    h["starts"] = json!(4);
    h["update"] = result("r1");
    let (mut ws, _) = a.session(h).await;
    let crash = format!("edge_crash_loop:{}", a.id);
    assert!(eventually(|| alert_open(&c, &crash)).await);
    let refused = json!({"t": "event", "ts": ts(time.now()), "boot": "b1", "seq": 1,
        "kind": "tls_version_refused", "listener": "lan-dot", "transport": "dot", "source_addr": "192.0.2.50",
        "device": "tv", "sni": "dns.home.arpa", "offered": "tls12", "refused": 1});
    assert_eq!(a.post_logs(&[refused]).await.status(), 200);
    let tls = format!("edge_tls_version_refused:{}:tv", a.id);
    assert!(alert_open(&c, &tls).await);

    let ahead = ts(time.now() + jiff::SignedDuration::from_hours(240));
    let set = move |db: &mut rusqlite::Connection| {
        db.execute("UPDATE edge_boots SET first_seen = ?1", [&ahead])?;
        db.execute("UPDATE alerts SET last_seen = ?1", [&ahead])?;
        let sql = "UPDATE edge_status SET update_result_json = json_set(update_result_json, '$.at', ?1)";
        Ok::<_, anyhow::Error>(db.execute(sql, [&ahead])?)
    };
    c.state.db.write(set).await.unwrap();
    // The clock has just stepped, and may be the one that is wrong.
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(alert_open(&c, &crash).await && alert_open(&c, &tls).await);
    time.advance(Duration::from_secs(3600));
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &crash).await);
    assert!(!alert_open(&c, &tls).await);
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let mut hb = heartbeat("b1", time.now(), 1000, 0);
    hb["update"] = result("r2");
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let newer = || async {
        let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
        v.update.is_some_and(|u| u.result_id == "r2")
    };
    assert!(eventually(newer).await);
}

/// A condition that began while core's clock ran ahead is held since the correction: its alert has its
/// delay from then, also when its edge reports no more.
#[tokio::test(flavor = "multi_thread")]
async fn a_condition_dated_ahead_has_its_delay_from_the_correction() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(plain(), &time).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let day = jiff::SignedDuration::from_hours(24);
    time.step_wall(day);
    let mut h = hello("b1");
    h["ts"] = json!(ts(time.now()));
    h["conditions"] = json!([{"kind": "helper_unreachable", "since": ts(time.now())}]);
    drop(a.session(h).await);
    time.step_wall(-day);
    let key = format!("edge_helper_unreachable:{}", a.id);
    let delay = c
        .state
        .settings()
        .alerts
        .threshold(picket_core::alerts::delayed::EDGE_HELPER_UNREACHABLE);
    for (after, open) in [
        (Duration::ZERO, false),
        (delay - Duration::from_secs(1), false),
        (Duration::from_secs(2), true),
    ] {
        time.advance(after);
        picket_core::edges::status::watch_once(&c.state).await.unwrap();
        assert_eq!(alert_open(&c, &key).await, open, "{after:?}");
    }
}

/// UniFi writes and temporary allows that were asked for while core's clock ran ahead wait for their edge
/// no longer than others: a write 15 minutes, an allow its duration, from the correction. With a clock that
/// is behind for a moment, what was asked for before is lost no sooner.
#[tokio::test(flavor = "multi_thread")]
async fn requests_dated_ahead_end_on_time() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(plain(), &time).await;
    let _a = FakeEdge::registered(&c, "edge-a").await;
    let day = jiff::SignedDuration::from_hours(24);
    let waiting = async || {
        picket_core::edges::status::watch_once(&c.state).await.unwrap();
        let now = ts(time.now());
        let count = move |db: &mut rusqlite::Connection| {
            let sql =
                "SELECT (SELECT count(*) FROM edge_grants WHERE state = 'requested' AND expires_at > ?1),
                              (SELECT count(*) FROM unifi_writes WHERE state = 'requested')";
            Ok::<(i64, i64), anyhow::Error>(db.query_row(sql, [&now], |r| Ok((r.get(0)?, r.get(1)?)))?)
        };
        c.state.db.write(count).await.unwrap()
    };
    for (asked, corrected) in [(day, -day), (jiff::SignedDuration::ZERO, -day)] {
        time.step_wall(asked);
        let (from, to) = (time.now(), time.now() + jiff::SignedDuration::from_mins(5));
        let ask = move |db: &mut rusqlite::Connection| {
            db.execute("DELETE FROM edge_grants", [])?;
            db.execute("DELETE FROM unifi_writes", [])?;
            db.execute(
                "INSERT INTO edge_grants(edge_id, grant_id, record_id, client, target, subdomains, requested_at,
                     expires_at, state)
                 SELECT id, 'g-1', 'r', '192.0.2.9', 'a.example', 0, ?1, ?2, 'requested' FROM edges",
                [ts(from), ts(to)],
            )?;
            let sql = "INSERT INTO unifi_writes(write_id, generation, site_id, edge_id, op_kind, target, op_json,
                           requested_at, state)
                       SELECT 'w1', 'g', 'default', id, 'rename_client', 't', '{}', ?1, 'requested' FROM edges";
            Ok::<_, anyhow::Error>(db.execute(sql, [ts(from)])?)
        };
        assert_eq!(c.state.db.write(ask).await.unwrap(), 1);
        time.step_wall(corrected);
        assert_eq!(waiting().await, (1, 1));
        for (after, left) in [(299, (1, 1)), (2, (0, 1)), (598, (0, 1)), (2, (0, 0))] {
            time.advance(Duration::from_secs(after));
            assert_eq!(waiting().await, left, "{asked:?} {after}");
        }
    }
}

/// A trial that started while core's clock ran ahead counts from the correction, not from its date. With a
/// clock that is behind for a moment, one keeps its start.
#[tokio::test(flavor = "multi_thread")]
async fn a_trial_dated_ahead_starts_with_the_correction() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(plain(), &time).await;
    let year = jiff::SignedDuration::from_hours(24 * 365);
    c.state.clock.last_step();
    let started = ts(time.now() + year);
    let at = started.clone();
    let put = move |db: &mut rusqlite::Connection| {
        let sql = "INSERT INTO profile_trials(profile_id, bundle_id, started_at) VALUES ('p', 'b', ?1)";
        Ok::<_, anyhow::Error>(db.execute(sql, [at])?)
    };
    c.state.db.write(put).await.unwrap();
    let start = async || {
        picket_core::edges::status::watch_once(&c.state).await.unwrap();
        q1::<String>(&c, "SELECT started_at FROM profile_trials", vec![])
            .await
            .unwrap()
    };
    time.step_wall(jiff::SignedDuration::from_mins(-5));
    assert_eq!(start().await, started, "the clock may be behind");
    time.advance(Duration::from_secs(3600));
    assert_eq!(start().await, ts(time.now()));
}

/// `edge_crash_loop` resolved by hand can be reopened while the edge's boots are recent; once it
/// has gone ten minutes without a new boot, the watcher clears it and reopening is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_crash_loop_resolved_by_hand_is_not_reopened_once_the_edge_stays_up() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut h = hello("b1");
    h["starts"] = json!(4);
    let (_ws, _) = a.session(h).await;
    let key = format!("edge_crash_loop:{}", a.id);
    assert!(eventually(|| alert_open(&c, &key)).await);
    let id = c.state.alerts.get_by_key(&key).await.unwrap().unwrap().id;

    // Its boots are recent: the loop may go on.
    assert!(alert_action(&c, id, "resolve").await.is_success());
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(c.state.alerts.get(id).await.unwrap().0.resolved_by_hand);

    // Ten minutes on, with no new boot since.
    let (edge, k) = (a.id.clone(), key.clone());
    c.state
        .db
        .write(move |conn| {
            let old = ts(Timestamp::now() - jiff::SignedDuration::from_mins(11));
            conn.execute(
                "UPDATE edge_boots SET first_seen = ?2 WHERE edge_id = ?1",
                rusqlite::params![edge, old],
            )?;
            conn.execute(
                "UPDATE alerts SET last_seen = ?2 WHERE dedupe_key = ?1",
                rusqlite::params![k, old],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let cleared = c.state.alerts.get(id).await.unwrap().0;
    assert_eq!(cleared.state, picket_core::alerts::AlertState::Resolved);
    assert!(!cleared.resolved_by_hand, "{cleared:?}");
    assert_eq!(
        alert_action(&c, id, "reopen").await,
        reqwest::StatusCode::CONFLICT
    );
}

fn repaired(at: Timestamp, seqs: std::ops::Range<u64>) -> Vec<Value> {
    seqs.map(|seq| json!({"t": "event", "ts": ts(at), "boot": "b1", "seq": seq, "kind": "rules_repaired"}))
        .collect()
}

/// While core takes no logs, and until the time an alert is judged by holds none of that pause, having no
/// events ends neither `edge_fw_repairs` nor `edge_tls_version_refused`; nor does a late batch.
#[tokio::test(flavor = "multi_thread")]
async fn missing_logs_end_no_alert_of_an_edge() {
    const HOUR: Duration = Duration::from_secs(3600);
    let time = picket_core::clock::ManualTime::new();
    let opts = picket_core::run::StartOptions {
        time: Some(time.clone()),
        disk_space: common::test_disk,
        release_dir: "/nonexistent/picket-core/edge".into(),
        ..Default::default()
    };
    let c = common::start_core_with(plain(), opts).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut events = repaired(time.now(), 1..12);
    events.push(
        json!({"t": "event", "ts": ts(time.now()), "boot": "b1", "seq": 12,
        "kind": "tls_version_refused", "listener": "lan-dot", "transport": "dot", "source_addr": "192.0.2.50",
        "device": "tv", "sni": "dns.home.arpa", "offered": "tls12", "refused": 1}),
    );
    assert_eq!(a.post_logs(&events).await.status(), 200);
    let repairs = format!("edge_fw_repairs:{}", a.id);
    let tls = format!("edge_tls_version_refused:{}:tv", a.id);
    let open = async || {
        picket_core::edges::status::watch_once(&c.state).await.unwrap();
        (alert_open(&c, &repairs).await, alert_open(&c, &tls).await)
    };
    assert_eq!(open().await, (true, true));

    common::set_free(c.dir.path(), 0);
    time.advance(30 * HOUR);
    assert_eq!(open().await, (true, true), "core takes no logs");
    common::set_free(c.dir.path(), picket_core::logs::room::RESERVE);
    let late = repaired(time.now() - jiff::SignedDuration::from_hours(2), 13..14);
    assert_eq!(a.post_logs(&late).await.status(), 200);
    assert_eq!(open().await, (true, true), "the last hour was in the pause");
    time.advance(HOUR);
    assert_eq!(open().await, (false, true), "an hour without repairs");
    time.advance(23 * HOUR);
    assert_eq!(open().await, (false, false), "a day without refusals");
}

/// A pause counts from the batch that met it, however short it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_batch_ends_no_alert_of_an_edge() {
    let time = picket_core::clock::ManualTime::new();
    let opts = picket_core::run::StartOptions {
        time: Some(time.clone()),
        disk_space: common::test_disk,
        release_dir: "/nonexistent/picket-core/edge".into(),
        ..Default::default()
    };
    let c = common::start_core_with(plain(), opts).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let first = time.now();
    assert_eq!(a.post_logs(&repaired(first, 1..12)).await.status(), 200);
    let key = format!("edge_fw_repairs:{}", a.id);
    time.advance(Duration::from_secs(40 * 60));
    common::set_free(c.dir.path(), 0);
    let refused = a.post_logs_once(&repaired(time.now(), 12..13)).await;
    assert_eq!(refused.status(), 503);
    common::set_free(c.dir.path(), picket_core::logs::room::RESERVE);
    for (minutes, open) in [(40, true), (30, false)] {
        time.advance(Duration::from_secs(minutes * 60));
        picket_core::edges::status::watch_once(&c.state).await.unwrap();
        assert_eq!(alert_open(&c, &key).await, open, "{minutes}");
    }
}

/// Repairs dated while core's clock ran ahead neither raise `edge_fw_repairs` with the next one nor keep it
/// open until then.
#[tokio::test(flavor = "multi_thread")]
async fn repairs_dated_ahead_count_for_no_alert() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(plain(), &time).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let key = format!("edge_fw_repairs:{}", a.id);
    let date = async |at: Timestamp| {
        let set = move |db: &mut rusqlite::Connection| {
            Ok::<_, anyhow::Error>(db.execute("UPDATE edge_events SET at = ?1", [ts(at)])?)
        };
        c.state.db.write(set).await.unwrap();
    };
    let ahead = time.now() + jiff::SignedDuration::from_hours(240);
    assert_eq!(a.post_logs(&repaired(time.now(), 1..11)).await.status(), 200);
    date(ahead).await;
    assert_eq!(a.post_logs(&repaired(time.now(), 11..12)).await.status(), 200);
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &key).await);

    date(time.now()).await;
    assert_eq!(a.post_logs(&repaired(time.now(), 12..13)).await.status(), 200);
    assert!(alert_open(&c, &key).await);
    date(ahead).await;
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(
        alert_open(&c, &key).await,
        "the clock may be the one that is wrong"
    );
    time.advance(Duration::from_secs(3600));
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &key).await);
}

/// More than 1 % invalid answers among an edge's upstream answers, for as long as `alerts.delays` says, is
/// an alert, and a share below that for as long resolves it. Totals of another start don't count.
#[tokio::test(flavor = "multi_thread")]
async fn many_invalid_upstream_answers_are_an_alert() {
    let c = common::start_core(plain()).await;
    c.state
        .edges
        .hub
        .set_heartbeat_interval(std::time::Duration::ZERO);
    let r = common::feeds::ui(&c, reqwest::Method::PUT, "/settings")
        .json(&json!({"alerts": {"delays": {"upstream_invalid_spike": "0s"}}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let key = format!("upstream_invalid_spike:{}", a.id);
    // Totals since the edge's start: cache misses, invalid answers, and whether the alert is open.
    let beats = [
        ("b1", 1_000, 500, false),
        ("b1", 2_000, 510, false),
        ("b1", 3_000, 521, true),
        ("b1", 4_000, 521, false),
        ("b2", 100, 600, false),
        ("b2", 100, 601, true),
    ];
    for (n, (boot, misses, invalid, open)) in beats.into_iter().enumerate() {
        if n == 4 {
            (ws, _) = a.session(hello(boot)).await;
        }
        let up_ms = 1_000 * (n as u64 + 1);
        let mut hb = heartbeat(boot, "2026-11-13T10:00:00Z".parse().unwrap(), up_ms, 0);
        hb["metrics"]["cache_misses"] = misses.into();
        hb["metrics"]["upstream"] =
            json!({"u1": {"invalid": {"question": invalid - 1}}, "u2": {"invalid": {"id": 1}}});
        send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
        // Its alerts are written before the live copy changes.
        let taken = || async {
            c.state
                .edges
                .hub
                .live(&a.id)
                .heartbeat
                .as_ref()
                .is_some_and(|h| h.up_ms == up_ms)
        };
        assert!(eventually(taken).await);
        assert_eq!(alert_open(&c, &key).await, open, "beat {n}");
    }
}
