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

async fn check_request(c: &Core, provider: &str) -> Value {
    let r = ui(c, Method::POST, &format!("/feed-providers/{provider}/check"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    r.json().await.unwrap()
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

/// Whether the clock is corrected while core runs or before it starts again.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_dated_ahead_holds_no_later_check_back() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = format!("! Expires: 14 days\n{}", names("a", 3));
    let right: Timestamp = "2026-11-21T10:00:00Z".parse().unwrap();
    for restart in [false, true] {
        let mut time = at("2028-11-21T10:00:00Z");
        let mut c = core_with_time(Some(&srv), None, Some(time.clone())).await;
        let mut def = daily("f");
        def["format"] = json!("adblock");
        def["format_options"] = json!({});
        create_feed(&c, def).await;
        first_run(&c, "f").await;
        wait_until("the provider to be free", || async {
            !c.state.feeds.is_checking("f")
        })
        .await;
        if restart {
            time = ManualTime::starting_at(right);
            c = restarted(c, &srv, &time).await;
        } else {
            time.step_wall(right.duration_since(time.now()));
        }
        let _ = picket_core::feeds::check_turn(&c.state);
        let next = c.state.feeds.next_due("f").unwrap();
        assert!(
            next > right && next <= right + SignedDuration::from_hours(14 * 24 + 1),
            "restart {restart}: {next}"
        );
        let before = checks(&c, "f").await;
        let v = check_request(&c, "f").await;
        let starts: Timestamp = v["at"].as_str().map_or(right, |t| t.parse().unwrap());
        assert!(starts <= right + SignedDuration::from_hours(1), "{v}");
        time.advance(Duration::from_secs(3600));
        let _ = picket_core::feeds::check_turn(&c.state);
        wait_until("the check", || async { checks(&c, "f").await > before }).await;
        if restart {
            wait_until("the provider to be free", || async {
                !c.state.feeds.is_checking("f") && !c.state.feeds.is_busy("f")
            })
            .await;
            // As a check answered with 304 leaves it: only the download is still dated ahead.
            exec(
                &c,
                "UPDATE feed_state SET last_download_at = '2028-11-21T10:00:00.000000Z' WHERE feed_id = 'f'",
            )
            .await;
            c = restarted(c, &srv, &time).await;
            let next = c.state.feeds.next_due("f").unwrap();
            assert!(next < right + SignedDuration::from_hours(48), "{next}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_feed_enabled_again_is_checked_before_the_next_cron_time() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = names("a", 3);
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    create_feed(&c, daily("f")).await;
    first_run(&c, "f").await;
    let mut feed = get_json(&c, "/feeds/f").await;
    for enabled in [false, true] {
        feed["enabled"] = json!(enabled);
        let seen = c.state.config.subscribe();
        let r = ui(&c, Method::PUT, "/feeds/f").json(&feed).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        feed = get_json(&c, "/feeds/f").await;
        wait_until("the edit", || async {
            c.state.feeds.config_seen().get() >= *seen.borrow()
        })
        .await;
    }
    let before = checks(&c, "f").await;
    time.advance(Duration::from_secs(3600));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("the check", || async { checks(&c, "f").await > before }).await;
}
