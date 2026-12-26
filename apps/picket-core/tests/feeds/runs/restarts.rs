//! What a stop or a wrong clock must not lose: a download or an accept whose run isn't stored yet, and
//! the checks after a clock that was ahead.

use super::*;

use jiff::SignedDuration;
use picket_core::clock::ManualTime;
use picket_core::scheduler::Priority;

fn at(t: &str) -> ManualTime {
    ManualTime::starting_at(t.parse().unwrap())
}

/// Stops `c` and starts a core on a copy of its data directory.
async fn restarted(c: Core, srv: &TestServer, time: &ManualTime) -> Core {
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            feed_http: picket_download::testkit::http_options(srv),
            ..Default::default()
        },
    )
    .await
}

/// Keeps the heavy lane busy until `c` stops.
async fn block_runs(c: &Core) {
    let stop = c.stop.clone();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "block", Priority::P0, move || async move {
            stop.cancelled().await;
            Ok(())
        });
    wait_until("the blocking job", || async {
        c.state.scheduler.heavy.stats().running.as_deref() == Some("test:block")
    })
    .await;
}

/// A feed checked once a day, at 03:00.
fn daily(id: &str) -> Value {
    let mut def = feed_def(id, "exact");
    def["schedule"] = json!({"kind": "cron", "cron": "0 3 * * *", "jitter": "0s"});
    def
}

#[tokio::test(flavor = "multi_thread")]
async fn a_download_whose_run_a_stop_dropped_is_fetched_again_at_the_start() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = names("a", 3);
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    block_runs(&c).await;
    create_feed(&c, daily("f")).await;
    wait_until("the check", || async {
        checks(&c, "f").await == 1 && !c.state.feeds.is_checking("f")
    })
    .await;
    assert_eq!(runs(&c, "f").await, 0);
    // Past `min_interval`, long before the next cron time.
    time.advance(Duration::from_secs(3600));
    let c = restarted(c, &srv, &time).await;
    first_run(&c, "f").await;
    assert_eq!(open_keys(&c, "f").len(), 3);
    wait_until("the provider to be free", || async {
        !c.state.feeds.is_checking("f")
    })
    .await;
    let checked = checks(&c, "f").await;

    // Its run is stored: the next start has nothing to fetch.
    time.advance(Duration::from_secs(3600));
    let c = restarted(c, &srv, &time).await;
    assert_eq!(
        c.state.feeds.next_due("f"),
        Some("2026-11-22T03:00:00Z".parse().unwrap())
    );
    assert_eq!(checks(&c, "f").await, checked);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_accept_whose_run_a_stop_dropped_is_applied_after_the_start() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = names("a", 50);
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    create_feed(&c, daily("f")).await;
    first_run(&c, "f").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "f").await;
    let held = newest_run(&c, "f").await;
    assert_eq!(held["status"], "held");
    block_runs(&c).await;
    let r = ui(&c, Method::POST, &format!("/feeds/f/runs/{}/accept", held["id"]))
        .json(&json!({"blob": held["blob"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let c = restarted(c, &srv, &time).await;
    wait_until("the accept", || async {
        newest_run(&c, "f").await["status"] == "accepted" && !c.state.feeds.is_busy("f")
    })
    .await;
    assert!(open_keys(&c, "f").iter().all(|k| k.contains("example.b")));
    let owed =
        "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND (run_owed > 0 OR accept_run IS NOT NULL)";
    assert_eq!(q_i64(&c, owed, "f").await, 0);
}
