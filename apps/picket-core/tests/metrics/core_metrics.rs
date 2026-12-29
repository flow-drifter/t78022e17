//! Core's own metrics (core.md §10 Core): its resource gauges and job durations, the Prometheus
//! export of job times by kind, the queue registry's gates and windowed drops, and a scan's
//! unavailability.

use crate::common;
use common::bundles::get;
use reqwest::StatusCode;
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn core_samples_its_resources_and_job_durations() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let base = picket_core::metrics::resources::CpuBase::default();
    c.state.metrics.jobs.record("resource_test", 1200);
    c.state.metrics.jobs.record("resource_test", 40);
    picket_core::metrics::resources::write(&c.state, &base).await;
    picket_core::metrics::resources::write(&c.state, &base).await;
    let points = |n: &'static str| {
        let st = c.state.clone();
        async move {
            st.metrics_db
                .read(move |db| {
                    Ok::<_, anyhow::Error>(db.query_row(
                        "SELECT count(*) FROM points p JOIN series s ON s.id = p.series_id WHERE s.name = ?1",
                        [n],
                        |r| r.get::<_, i64>(0),
                    )?)
                })
                .await
                .unwrap()
        }
    };
    for n in [
        "core_rss",
        "core_disk_used",
        "core_disk_free",
        "db_bytes",
        "core_cpu_ms",
        "queue_depth",
    ] {
        assert!(points(n).await >= 1, "{n}");
    }
    // Startup jobs and the live sampler run concurrently. Count only this test's
    // jobs across all samples: a background drain may split the two observations.
    let stored = || async {
        c.state
            .metrics_db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT coalesce(sum(h.count), 0), coalesce(sum(h.sum), 0)
                     FROM histograms h JOIN series s ON s.id = h.series_id
                     WHERE s.name = 'job_ms' AND json_extract(s.labels_json, '$.kind') = 'resource_test'",
                    [],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, f64>(1)?)),
                )?)
            })
            .await
            .unwrap()
    };
    let done = common::wait::poll_within(std::time::Duration::from_secs(10), || async {
        stored().await == (2, 1240.0)
    })
    .await;
    let (count, sum): (i64, f64) = stored().await;
    assert!(
        done,
        "two jobs must be stored exactly once, totaling 1240 ms: count={count}, sum={sum}"
    );
    // The UI charts them.
    let (st, v) = get(
        &c,
        "/metrics?series=job_ms.p50,job_ms.p99,core_rss,db_bytes&window=1h",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let series = v["series"].as_array().unwrap();
    let p99 = series
        .iter()
        .find(|l| l["name"] == json!("job_ms.p99") && l["labels"]["kind"] == json!("resource_test"))
        .unwrap_or_else(|| panic!("{v}"));
    let max = p99["points"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p[1].as_f64())
        .fold(0.0, f64::max);
    assert!(max > 500.0 && max < 2000.0, "p99 of 40 and 1200 ms: {max}");
    assert!(
        series
            .iter()
            .any(|l| l["name"] == json!("db_bytes") && l["labels"]["db"] == json!("core"))
    );
}

/// api.md §7: the Prometheus export holds `job_ms` as totals since core started, one histogram
/// per job kind (core.md §10), never one per provider.
#[tokio::test(flavor = "multi_thread")]
async fn prometheus_exports_job_ms_by_kind() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    // Core's startup jobs (feed ingests, bundle builds, ...) record their kinds too. Waiting
    // for them makes every run scrape the same family instead of racing them.
    common::settled(&c).await;
    c.state.metrics.jobs.record("compile", 1500);
    c.state
        .metrics
        .jobs
        .record(&picket_core::scheduler::job_kind("lookup:quad9"), 20);
    c.state
        .metrics
        .jobs
        .record(&picket_core::scheduler::job_kind("lookup:spamhaus"), 30);
    // A sample takes the per-sample histograms; the export's totals stay.
    c.state.metrics.jobs.take();
    let scrape = common::prom::parse(&picket_core::metrics::export::body(&c.state).await);
    assert_eq!(
        scrape.kind("picket_job_ms"),
        Some(common::prom::MetricType::Histogram)
    );
    let compile = scrape.histogram("picket_job_ms", &[("kind", "compile")]).unwrap();
    assert_eq!((compile.count, compile.sum), (1, 1500.0));
    let lookup = scrape.histogram("picket_job_ms", &[("kind", "lookup")]).unwrap();
    assert_eq!((lookup.count, lookup.sum), (2, 50.0));
    // The startup jobs' kinds are in the family as well, so it holds more than these two:
    // what must hold is one series per kind, labelled by kind alone, and no provider in it.
    let labels: Vec<_> = scrape
        .family("picket_job_ms")
        .metric
        .iter()
        .map(common::prom::labels)
        .collect();
    let kinds: Vec<&str> = labels
        .iter()
        .map(|l| {
            assert_eq!(l.len(), 1, "labelled by kind alone: {labels:?}");
            l["kind"].as_str()
        })
        .collect();
    assert!(
        kinds
            .iter()
            .all(|k| !k.contains(':') && !k.contains("quad9") && !k.contains("spamhaus")),
        "a kind, not a provider: {kinds:?}"
    );
    assert_eq!(
        kinds.iter().filter(|k| **k == "lookup").count(),
        1,
        "both providers in one kind: {kinds:?}"
    );
    let unique: std::collections::BTreeSet<_> = kinds.iter().collect();
    assert_eq!(unique.len(), kinds.len(), "one series per kind: {kinds:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn queue_registry_reports_live_gates_and_windowed_drops() {
    let c = common::start_core(Some(json!({"web": {"tls":"off"}}))).await;
    c.state.clock.pin(false);
    let now = c.state.clock.now();
    let reason = picket_core::queues::DropReason::Full;
    c.state
        .metrics
        .count(
            &c.state.metrics_db,
            vec![
                reason.metric("crosscheck", now - jiff::SignedDuration::from_mins(2), 2.0),
                reason.metric("crosscheck", now - jiff::SignedDuration::from_hours(2), 3.0),
            ],
        )
        .await;
    let clock = c.state.clock.clone();
    c.state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            picket_core::metrics::outbox::queue_in(
                &tx,
                &[reason.metric("lookup", now, 4.0)],
                &clock,
                &Default::default(),
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::metrics::outbox::flush(&c.state).await.unwrap();
    assert!(
        c.state
            .metrics
            .counters
            .totals()
            .iter()
            .any(|((name, labels), count)| name == "queue_dropped"
                && labels.get("queue").is_some_and(|q| q == "lookup")
                && *count == 4.0)
    );
    let (st, list) = get(&c, "/queues?window=1h").await;
    assert_eq!(st, StatusCode::OK, "{list}");
    let rows = list.as_array().unwrap();
    for id in [
        "light",
        "heavy",
        "lookup",
        "dnssec",
        "feed_check",
        "attribution",
        "retro_match",
        "feed_store_maintenance",
        "feed_rebuild",
    ] {
        assert!(rows.iter().any(|r| r["id"] == id), "{id}");
    }
    let lookup = rows.iter().find(|r| r["id"] == "lookup").unwrap();
    assert_eq!(
        lookup["dropped"]["by_reason"],
        json!({}),
        "untimed drops have no window"
    );
    let audit = rows.iter().find(|r| r["id"] == "crosscheck").unwrap();
    assert_eq!(audit["status"]["waiting_reason"], "clock_unsynchronised");
    assert_eq!(audit["dropped"], json!({"window_s":3600,"by_reason":{"full":2}}));
    let (st, detail) = get(&c, "/queues/crosscheck?window=6h").await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert_eq!(detail["dropped"]["by_reason"]["full"], 5);
    assert!(detail.get("next_retry").is_some());
    // Explicit historical [from, to) range picks only the 2h-old drop and rejects conflicting params.
    let hist_from = picket_core::util::ts(&(now - jiff::SignedDuration::from_hours(3)));
    let hist_to = picket_core::util::ts(&(now - jiff::SignedDuration::from_hours(1)));
    let (st, ranged) = get(&c, &format!("/queues/crosscheck?from={hist_from}&to={hist_to}")).await;
    assert_eq!(st, StatusCode::OK, "{ranged}");
    assert_eq!(
        ranged["dropped"],
        json!({"window_s": 7200, "by_reason": {"full": 3}})
    );
    let (st, ranged_list) = get(&c, &format!("/queues?from={hist_from}&to={hist_to}")).await;
    assert_eq!(st, StatusCode::OK, "{ranged_list}");
    let ranged_audit = ranged_list
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "crosscheck")
        .unwrap();
    assert_eq!(
        ranged_audit["dropped"],
        json!({"window_s": 7200, "by_reason": {"full": 3}})
    );
    assert_eq!(
        get(&c, &format!("/queues?window=1h&from={hist_from}&to={hist_to}"))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let expired_from = picket_core::util::ts(&(now - jiff::SignedDuration::from_hours(200)));
    let expired_to = picket_core::util::ts(&(now - jiff::SignedDuration::from_hours(199)));
    assert_eq!(
        get(&c, &format!("/queues?from={expired_from}&to={expired_to}"))
            .await
            .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // Exact half-open [from, to) boundaries and 30s-binned unaligned range check on the 2h-old drop.
    let drop_bin_ms = ((now - jiff::SignedDuration::from_hours(2)).as_millisecond() / 30_000) * 30_000;
    let drop_bin = jiff::Timestamp::from_millisecond(drop_bin_ms).unwrap();
    let bin_from = picket_core::util::ts(&drop_bin);
    let bin_end = picket_core::util::ts(&(drop_bin + jiff::SignedDuration::from_secs(30)));
    let bin_prev = picket_core::util::ts(&(drop_bin - jiff::SignedDuration::from_secs(30)));
    let (st, at_from) = get(&c, &format!("/queues/crosscheck?from={bin_from}&to={bin_end}")).await;
    assert_eq!(st, StatusCode::OK, "{at_from}");
    assert_eq!(
        at_from["dropped"]["by_reason"],
        json!({"full": 3}),
        "drop at exact from is included"
    );
    let (st, at_to) = get(&c, &format!("/queues/crosscheck?from={bin_prev}&to={bin_from}")).await;
    assert_eq!(st, StatusCode::OK, "{at_to}");
    assert_eq!(
        at_to["dropped"]["by_reason"],
        json!({}),
        "drop at exact to is excluded"
    );
    let unaligned_from = picket_core::util::ts(&(drop_bin + jiff::SignedDuration::from_secs(15)));
    let unaligned_to = picket_core::util::ts(&(drop_bin + jiff::SignedDuration::from_secs(45)));
    let (st, unaligned) = get(
        &c,
        &format!("/queues/crosscheck?from={unaligned_from}&to={unaligned_to}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{unaligned}");
    assert_eq!(
        unaligned["dropped"]["by_reason"],
        json!({}),
        "floored 30s bin before from is excluded"
    );
    let (st, lane) = get(&c, "/queues/heavy").await;
    assert_eq!(st, StatusCode::OK);
    let waiting = lane["heavy"]["waiting"].as_array().unwrap();
    assert!(waiting.len() <= picket_core::queues::registry::HEAVY_LISTED);
    assert!(lane["heavy"]["waiting_total"].as_u64().unwrap() >= waiting.len() as u64);
    assert_eq!(get(&c, "/queues?window=invalid").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(get(&c, "/queues/absent").await.0, StatusCode::NOT_FOUND);

    // Make one durable depth unreadable and sample the other owners in the same pass.
    c.state
        .db
        .write(|db| {
            db.execute_batch("ALTER TABLE dnssec_queue RENAME TO unavailable_dnssec_queue")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let depths = picket_core::queues::registry::gauges(&c.state).await;
    let sampled = |id: &str| {
        depths
            .iter()
            .any(|(_, labels, _)| labels.get("queue").is_some_and(|name| name == id))
    };
    assert!(!sampled("dnssec"));
    let (status, list) = get(&c, "/queues").await;
    assert_eq!(status, StatusCode::OK);
    let row = |id: &str| list.as_array().unwrap().iter().find(|r| r["id"] == id).unwrap();
    assert_eq!(row("dnssec")["status"]["state"], "unavailable");
    assert_ne!(row("light")["status"]["state"], "unavailable");
    c.state
        .metrics_db
        .write(|db| {
            db.execute_batch("ALTER TABLE points RENAME TO unavailable_points")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (status, lane) = get(&c, "/queues/light").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(lane["dropped"]["unavailable"], true);
    assert_ne!(lane["status"]["state"], "unavailable");
    for id in ["light", "heavy", "lookup", "crosscheck"] {
        assert!(sampled(id), "{id}");
    }
    assert!(
        !sampled("bundle_build"),
        "a heavy kind counts in the heavy lane's depth only"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn scan_reports_unavailability_and_recovers_at_the_next_sample() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    let analysis = &c.state.analysis;
    let sample = async || {
        time.advance(std::time::Duration::from_secs(60));
        analysis.set_paused(false);
        // Two turns counted from here on: the first sees both, and is over once the second starts.
        for _ in 0..2 {
            let before = analysis.turns();
            analysis.wake([]);
            common::wait::poll("a turn of the analysis loop", || async {
                analysis.turns() > before
            })
            .await;
        }
        common::wait::park_analysis(&c).await;
    };

    sample().await;
    let (_, initial) = get(&c, "/queues/attribution").await;
    let last_success = initial["sampled_at"].as_str().expect("first scan sample");

    c.state
        .db
        .write(|db| {
            db.execute_batch("ALTER TABLE log_progress RENAME TO unavailable_log_progress")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    sample().await;
    let gauges = picket_core::queues::registry::gauges(&c.state).await;
    for id in ["attribution", "retro_match"] {
        let (status, report) = get(&c, &format!("/queues/{id}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(report["status"]["state"], "unavailable");
        assert_eq!(report["sampled_at"], last_success);
        assert!(
            !gauges
                .iter()
                .any(|(_, labels, _)| labels.get("queue").is_some_and(|v| v == id))
        );
    }

    c.state
        .db
        .write(|db| {
            db.execute_batch("ALTER TABLE unavailable_log_progress RENAME TO log_progress")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    sample().await;
    for id in ["attribution", "retro_match"] {
        let (_, report) = get(&c, &format!("/queues/{id}")).await;
        assert_ne!(report["status"]["state"], "unavailable");
        assert!(report["sampled_at"].as_str().unwrap() > last_success);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lane_queue_depth_gauges_count_active_jobs_consistently_across_both_lanes() {
    use std::sync::Arc;
    use tokio::sync::Notify;

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    common::wait::poll("heavy lane idle before test", || async {
        c.state.scheduler.heavy.idle()
    })
    .await;

    let heavy_started = Arc::new(Notify::new());
    let heavy_release = Arc::new(Notify::new());
    let hs = heavy_started.clone();
    let hr = heavy_release.clone();
    c.state.scheduler.heavy.submit_fn(
        "test_heavy",
        "running",
        picket_core::scheduler::Priority::P0,
        move || async move {
            hs.notify_one();
            hr.notified().await;
            Ok(())
        },
    );
    heavy_started.notified().await;
    // Queue a second heavy job behind the running one: 1 running + 1 waiting = 2 active.
    c.state.scheduler.heavy.submit_fn(
        "test_heavy",
        "queued",
        picket_core::scheduler::Priority::P1,
        || async { Ok(()) },
    );

    let light_started = Arc::new(Notify::new());
    let light_release = Arc::new(Notify::new());
    let ls = light_started.clone();
    let lr = light_release.clone();
    let light_handle = c
        .state
        .scheduler
        .light
        .spawn(Some("test_light"), async move {
            ls.notify_one();
            lr.notified().await;
        })
        .expect("light slot available");
    light_started.notified().await;

    let depths = std::collections::HashMap::from(picket_core::queues::registry::lane_depths(&c.state));
    assert!(
        depths["heavy"] >= 2,
        "heavy lane gauge should count both running and queued jobs: {depths:?}"
    );
    assert!(
        depths["light"] >= 1,
        "light lane gauge should count running jobs: {depths:?}"
    );

    let gauges = picket_core::queues::registry::gauges(&c.state).await;
    let gauge_of = |name: &str| {
        gauges
            .iter()
            .find(|(series, labels, _)| {
                series == "queue_depth" && labels.get("queue").map(String::as_str) == Some(name)
            })
            .map(|(_, _, v)| *v)
    };
    assert!(gauge_of("heavy").unwrap_or(0.0) >= 2.0, "{gauges:?}");
    assert!(gauge_of("light").unwrap_or(0.0) >= 1.0, "{gauges:?}");

    light_release.notify_one();
    light_handle.await.unwrap();
    heavy_release.notify_one();
    common::wait::poll("heavy lane idle after test", || async {
        c.state.scheduler.heavy.idle()
    })
    .await;
}

/// An upstream's health counts what is stored of the last 24 hours and what isn't stored yet: Core's own
/// queries, and a gateway's, whose heartbeats give totals since its start.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstreams_health_adds_up_what_is_stored() {
    use common::edge::{FakeEdge, eventually, heartbeat, hello, send};
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    c.state.clock.pin(true);
    let up = json!({"id": "up", "name": "up", "protocol": "udp", "ip": "127.0.0.1", "port": 53, "operator": "local"});
    common::bundles::put_entity(&c, "upstreams", "up", up).await;
    let health = async |sender: &str| {
        let (st, v) = get(&c, &format!("/upstreams/up/health?sender={sender}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let p = &v["paths"][0];
        (
            p["state"].clone(),
            p["queries_24h"].clone(),
            p["errors_24h"].clone(),
        )
    };
    let ms = std::time::Duration::from_millis;
    let base = picket_core::metrics::resources::CpuBase::default();
    for failed in [2, 1] {
        for i in 0..5 {
            c.state.metrics.upstreams.record("up", None, i >= failed, ms(20));
        }
        picket_core::metrics::resources::write(&c.state, &base).await;
        time.advance(std::time::Duration::from_secs(60));
    }
    c.state.metrics.upstreams.record("up", None, true, ms(20));
    assert_eq!(health("core").await, (json!("errors"), json!(11), json!(3)));

    c.state
        .edges
        .hub
        .set_heartbeat_interval(std::time::Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    // Its second start begins at zero again.
    for (n, (boot, queries, errors)) in [("b1", 5, 1), ("b1", 8, 1), ("b2", 2, 1)].into_iter().enumerate() {
        time.advance(std::time::Duration::from_secs(60));
        let (mut ws, _) = a.session(hello(boot)).await;
        let mut hb = heartbeat(boot, c.state.clock.now(), 1000 * (n as u64 + 1), queries);
        hb["metrics"]["upstream"] = json!({"up": {"queries": queries, "errors": errors}});
        send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
        let stored = || async {
            let sql = "SELECT count(*) FROM samples WHERE edge_id <> ''";
            let rows = c
                .state
                .metrics_db
                .read(move |db| Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get::<_, i64>(0))?));
            rows.await.unwrap() == n as i64 + 1
        };
        assert!(eventually(stored).await);
    }
    let (_, queries, errors) = health(&a.id).await;
    assert_eq!((queries, errors), (json!(10), json!(2)));
}
