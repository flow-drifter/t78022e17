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

/// How long the source is left alone after each run in a row that isn't stored.
const BACKOFF_MIN: [i64; 8] = [1, 2, 4, 8, 16, 32, 60, 60];

/// Waits for the `n`th check of "f", whose run isn't stored, and for the feed to be free again.
async fn lost_run(c: &Core, n: i64) {
    wait_until("the lost run", || async {
        checks(c, "f").await == n && !c.state.feeds.is_checking("f") && !c.state.feeds.is_busy("f")
    })
    .await;
}

/// "f" is due `minutes` from now: nothing is fetched until then, and one check starts at that time.
fn fetched_again_after(c: &Core, srv: &TestServer, time: &ManualTime, minutes: i64) {
    let fetched = srv.seen().len();
    let due = time.now() + SignedDuration::from_mins(minutes);
    assert_eq!(c.state.feeds.next_due("f"), Some(due));
    time.advance(Duration::from_secs(minutes.unsigned_abs() * 60 - 1));
    let _ = picket_core::feeds::check_turn(&c.state);
    assert!(!c.state.feeds.is_checking("f"));
    assert_eq!(srv.seen().len(), fetched);
    time.advance(Duration::from_secs(1));
    let _ = picket_core::feeds::check_turn(&c.state);
}

/// [`daily`], with no `min_interval` above the first backoff.
fn daily_soon(id: &str) -> Value {
    let mut def = daily(id);
    def["schedule"]["min_interval"] = json!("1m");
    def
}

const REFUSE_RUNS: &str = "CREATE TRIGGER refuse_run BEFORE INSERT ON feed_runs
     BEGIN SELECT RAISE(ABORT, 'refused'); END";

#[tokio::test(flavor = "multi_thread")]
async fn a_download_whose_run_fails_is_fetched_again_after_the_backoff() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = names("a", 3);
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    exec(&c, REFUSE_RUNS).await;
    create_feed(&c, daily_soon("f")).await;
    for (n, minutes) in (1..).zip(BACKOFF_MIN) {
        lost_run(&c, n).await;
        fetched_again_after(&c, &srv, &time, minutes);
    }
    let n = i64::try_from(BACKOFF_MIN.len()).unwrap() + 1;
    lost_run(&c, n).await;
    assert_eq!(runs(&c, "f").await, 0);
    exec(&c, "DROP TRIGGER refuse_run").await;
    fetched_again_after(&c, &srv, &time, 60);
    first_run(&c, "f").await;
    wait_until("the provider to be free", || async {
        !c.state.feeds.is_checking("f")
    })
    .await;
    assert_eq!(open_keys(&c, "f").len(), 3);
    assert_eq!(
        c.state.feeds.next_due("f"),
        Some("2026-11-22T03:00:00Z".parse().unwrap())
    );

    // A later file: the backoff starts again, and fetching that file again is no further change.
    exec(&c, REFUSE_RUNS).await;
    *body.lock().unwrap() = names("b", 3);
    let wait = c.state.feeds.next_due("f").unwrap().duration_since(time.now());
    fetched_again_after(&c, &srv, &time, wait.as_mins());
    for (n, minutes) in (n + 2..n + 5).zip(BACKOFF_MIN) {
        lost_run(&c, n).await;
        fetched_again_after(&c, &srv, &time, minutes);
    }
    lost_run(&c, n + 5).await;
    let changes = "SELECT count(*) FROM feed_changes WHERE feed_id = ?1";
    assert_eq!(q_i64(&c, changes, "f").await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_run_keeps_its_retry_through_a_trigger_edit_and_a_restart() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = names("a", 3);
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    exec(&c, REFUSE_RUNS).await;
    create_feed(&c, daily_soon("f")).await;
    for (n, minutes) in (1..5).zip(BACKOFF_MIN) {
        lost_run(&c, n).await;
        fetched_again_after(&c, &srv, &time, minutes);
    }
    lost_run(&c, 5).await;
    let due = Some(time.now() + SignedDuration::from_mins(16));
    assert_eq!(c.state.feeds.next_due("f"), due);
    let mut provider = get_json(&c, "/feed-providers/f").await;
    provider["trigger"]["cron"] = json!("0 4 * * *");
    let seen = c.state.config.subscribe();
    let r = ui(&c, Method::PUT, "/feed-providers/f")
        .json(&provider)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    wait_until("the edit", || async {
        c.state.feeds.config_seen().get() >= *seen.borrow()
    })
    .await;
    assert_eq!(c.state.feeds.next_due("f"), due);
    // A start takes up only the first few by itself; the later ones keep their time.
    let c = restarted(c, &srv, &time).await;
    assert_eq!(c.state.feeds.next_due("f"), due);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_download_the_full_lane_refuses_is_fetched_again_after_the_backoff() {
    use picket_core::scheduler::{HeavyLane, Submitted};
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = names("a", 3);
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    let lane = &c.state.scheduler.heavy;
    let room = tokio_util::sync::CancellationToken::new();
    let wait = room.clone();
    lane.submit_fn("test", "block", Priority::P0, move || async move {
        wait.cancelled().await;
        Ok(())
    });
    wait_until("the blocking job", || async {
        lane.stats().running.as_deref() == Some("test:block")
    })
    .await;
    for n in 0..HeavyLane::CAP {
        if lane.submit_fn("fill", &format!("t{n}"), Priority::P3, || async { Ok(()) }) == Submitted::Dropped {
            break;
        }
    }
    create_feed(&c, daily_soon("f")).await;
    for (n, minutes) in (1..4).zip(BACKOFF_MIN) {
        lost_run(&c, n).await;
        fetched_again_after(&c, &srv, &time, minutes);
    }
    lost_run(&c, 4).await;
    assert_eq!(runs(&c, "f").await, 0);
    room.cancel();
    wait_until("the queue to drain", || async { lane.depth() == 0 }).await;
    fetched_again_after(&c, &srv, &time, 8);
    first_run(&c, "f").await;
    assert_eq!(open_keys(&c, "f").len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_run_is_not_fetched_before_its_list_expires() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = format!("! Expires: 3 days\n{}", names("a", 3));
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    let mut def = daily_soon("f");
    def["format"] = json!("adblock");
    def["format_options"] = json!({});
    create_feed(&c, def).await;
    first_run(&c, "f").await;
    time.advance(Duration::from_secs(3600));
    exec(&c, REFUSE_RUNS).await;
    *body.lock().unwrap() = names("b", 3);
    let _ = check_request(&c, "f").await;
    lost_run(&c, 2).await;
    // Only "Check now" may ask earlier.
    let floor: Timestamp = "2026-11-24T10:00:00Z".parse().unwrap();
    let next = c.state.feeds.next_due("f").unwrap();
    assert!(next >= floor, "{next}");
}

/// A trigger edit while a run waits sets its retry. Once the run is stored, a list that may not be
/// fetched before it expires doesn't make its provider due until then.
#[tokio::test(flavor = "multi_thread")]
async fn a_retry_of_a_run_stored_after_all_waits_for_its_list_to_expire() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = format!("! Expires: 3 days\n{}", names("a", 3));
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    let lane = &c.state.scheduler.heavy;
    let room = tokio_util::sync::CancellationToken::new();
    let wait = room.clone();
    lane.submit_fn("test", "block", Priority::P0, move || async move {
        wait.cancelled().await;
        Ok(())
    });
    let mut def = daily_soon("f");
    def["format"] = json!("adblock");
    def["format_options"] = json!({});
    create_feed(&c, def).await;
    wait_until("the check to end with its run waiting", || async {
        checks(&c, "f").await == 1 && !c.state.feeds.is_checking("f")
    })
    .await;
    let mut provider = get_json(&c, "/feed-providers/f").await;
    provider["trigger"]["cron"] = json!("0 4 * * *");
    let r = ui(&c, Method::PUT, "/feed-providers/f")
        .json(&provider)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    let retry = Some(time.now() + SignedDuration::from_mins(1));
    wait_until("the edit", || async { c.state.feeds.next_due("f") == retry }).await;
    room.cancel();
    first_run(&c, "f").await;
    let floor: Timestamp = "2026-11-24T10:00:00Z".parse().unwrap();
    wait_until("the list's end", || async {
        c.state.feeds.next_due("f").is_some_and(|t| t >= floor)
    })
    .await;
}

/// A feed with 50 entries and a held update of 50 others, and the update's run and content.
async fn held_update(c: &Core, body: &Mutex<String>) -> Value {
    *body.lock().unwrap() = names("a", 50);
    create_feed(c, daily("f")).await;
    first_run(c, "f").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(c, "f").await;
    let held = newest_run(c, "f").await;
    assert_eq!(held["status"], "held");
    held
}

/// Accepts held update `held` of feed `f`; the state core answers.
async fn accept(c: &Core, held: &Value) -> Value {
    let r = ui(c, Method::POST, &format!("/feeds/f/runs/{}/accept", held["id"]))
        .json(&json!({"blob": held["blob"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    r.json::<Value>().await.unwrap()["state"].clone()
}

async fn applied(c: &Core) {
    wait_until("the accept", || async {
        newest_run(c, "f").await["status"] == "accepted" && !c.state.feeds.is_busy("f")
    })
    .await;
    assert!(open_keys(c, "f").iter().all(|k| k.contains("example.b")));
    let owed = "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND accept_run IS NOT NULL";
    assert_eq!(q_i64(c, owed, "f").await, 0);
}

/// Core starts although it can't write about an accept a stop dropped, as on a full disk. The accept
/// waits, and is applied once writes work.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_that_cannot_write_keeps_an_owed_accept() {
    let (srv, body) = list_server().await;
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    let held = held_update(&c, &body).await;
    block_runs(&c).await;
    accept(&c, &held).await;
    exec(
        &c,
        "CREATE TRIGGER refuse BEFORE UPDATE OF accept_starts ON feed_state
           BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END",
    )
    .await;
    let c = restarted(c, &srv, &time).await;
    for minutes in [1, 2] {
        wait_until("the accept to wait", || async {
            !c.state.feeds.is_busy("f") && c.state.feeds.accept_pending("f").is_some_and(|a| !a.running)
        })
        .await;
        if minutes == 1 {
            // Nothing runs before the clock moves.
            let status = get_json(&c, "/feeds/f/status").await;
            assert_eq!(status["pending_update"]["accept"], "queued", "{status}");
        }
        time.advance(Duration::from_secs(60 * minutes));
    }
    exec(&c, "DROP TRIGGER refuse").await;
    wait_until("the accept", || async {
        // A try that has just failed may set its next one after any advance.
        time.advance(Duration::from_secs(60));
        newest_run(&c, "f").await["status"] == "accepted"
    })
    .await;
    applied(&c).await;
}

/// Queues a job that keeps the heavy lane, once it is its turn, until the token is cancelled.
fn block(c: &Core, name: &str) -> tokio_util::sync::CancellationToken {
    let gate = tokio_util::sync::CancellationToken::new();
    let wait = gate.clone();
    let lane = &c.state.scheduler.heavy;
    lane.submit_fn("test", name, Priority::P1, move || async move {
        wait.cancelled().await;
        Ok(())
    });
    gate
}

/// Waits until the job `name` of [`block`] keeps the lane.
async fn blocked(c: &Core, name: &str) {
    let job = format!("test:{name}");
    wait_until("the blocking job", || async {
        c.state.scheduler.heavy.stats().running.as_deref() == Some(job.as_str())
    })
    .await;
}

/// The end of an accept whose update was replaced leaves the accept of the newer update alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_superseded_accept_does_not_end_the_next_ones() {
    let (srv, body) = list_server().await;
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    let old = held_update(&c, &body).await;
    let first = block(&c, "first");
    blocked(&c, "first").await;
    // A newer download waits for the lane, the accept of the old one for the feed.
    *body.lock().unwrap() = names("c", 50);
    time.advance(Duration::from_secs(3600));
    let _ = check_request(&c, "f").await;
    wait_until("the download's run to wait", || async {
        c.state.feeds.is_busy("f") && !c.state.feeds.is_checking("f")
    })
    .await;
    assert_eq!(accept(&c, &old).await, "queued");
    let second = block(&c, "second");
    first.cancel();
    blocked(&c, "second").await;
    wait_until("the old accept's run to wait", || async {
        c.state.feeds.accept_pending("f").is_some_and(|a| a.running)
    })
    .await;
    let new = newest_run(&c, "f").await;
    assert_eq!(new["status"], "held");
    assert_ne!(new["id"], old["id"]);
    accept(&c, &new).await;
    second.cancel();
    wait_until("the new accept", || async {
        newest_run(&c, "f").await["status"] == "accepted" && !c.state.feeds.is_busy("f")
    })
    .await;
    assert!(open_keys(&c, "f").iter().all(|k| k.contains("example.c")));
}

/// A check that the start wants for an owed run, and that can't even be recorded, is tried again after
/// its backoff, not at the next cron time.
#[tokio::test(flavor = "multi_thread")]
async fn an_owed_check_that_cannot_be_recorded_is_tried_again() {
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
    exec(
        &c,
        "CREATE TRIGGER refuse BEFORE UPDATE OF check_started_at ON feed_provider_state
           BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END",
    )
    .await;
    time.advance(Duration::from_secs(3600));
    let c = restarted(c, &srv, &time).await;
    wait_until("the refused check", || async {
        c.state.feeds.retry_pending("f").is_some() && !c.state.feeds.is_checking("f")
    })
    .await;
    exec(&c, "DROP TRIGGER refuse").await;
    time.advance(Duration::from_secs(600));
    let _ = picket_core::feeds::check_turn(&c.state);
    first_run(&c, "f").await;
}

/// An accept the full heavy lane refuses waits for room, and says so.
#[tokio::test(flavor = "multi_thread")]
async fn an_accept_the_full_lane_refuses_is_tried_again() {
    accept_with_a_full_lane(false).await;
}

/// Unless the update is discarded meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_discard_ends_an_accept_that_waits() {
    accept_with_a_full_lane(true).await;
}

async fn accept_with_a_full_lane(discarded: bool) {
    use picket_core::scheduler::{HeavyLane, Submitted};
    let (srv, body) = list_server().await;
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    let held = held_update(&c, &body).await;
    let lane = &c.state.scheduler.heavy;
    let room = tokio_util::sync::CancellationToken::new();
    let wait = room.clone();
    lane.submit_fn("test", "block", Priority::P0, move || async move {
        wait.cancelled().await;
        Ok(())
    });
    wait_until("the blocking job", || async {
        lane.stats().running.as_deref() == Some("test:block")
    })
    .await;
    for n in 0..HeavyLane::CAP {
        if lane.submit_fn("fill", &format!("t{n}"), Priority::P3, || async { Ok(()) }) == Submitted::Dropped {
            break;
        }
    }
    assert_eq!(accept(&c, &held).await, "queued");
    wait_until("the feed to be free", || async { !c.state.feeds.is_busy("f") }).await;
    assert!(c.state.feeds.accept_pending("f").is_some_and(|a| !a.running));
    room.cancel();
    wait_until("the queue to drain", || async { lane.depth() == 0 }).await;
    if discarded {
        let r = ui(&c, Method::POST, &format!("/feeds/f/runs/{}/discard", held["id"]))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(c.state.feeds.accept_pending("f"), None);
        let owed = "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND accept_run IS NOT NULL";
        assert_eq!(q_i64(&c, owed, "f").await, 0);
        return;
    }
    time.advance(Duration::from_secs(60));
    applied(&c).await;
}

/// An edit of the trigger reads the stored times of a check that a clock dated ahead.
#[tokio::test(flavor = "multi_thread")]
async fn a_trigger_edit_after_the_clock_is_corrected_schedules_from_now() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = names("a", 3);
    let right: Timestamp = "2026-11-21T10:00:00Z".parse().unwrap();
    let time = at("2028-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    create_feed(&c, daily("f")).await;
    first_run(&c, "f").await;
    wait_until("the provider to be free", || async {
        !c.state.feeds.is_checking("f")
    })
    .await;
    time.step_wall(right.duration_since(time.now()));
    let _ = picket_core::feeds::check_turn(&c.state);
    let mut provider = get_json(&c, "/feed-providers/f").await;
    provider["trigger"] = json!({"kind": "dynamic"});
    let seen = c.state.config.subscribe();
    let r = ui(&c, Method::PUT, "/feed-providers/f")
        .json(&provider)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    wait_until("the edit", || async {
        c.state.feeds.config_seen().get() >= *seen.borrow()
    })
    .await;
    let latest = right + SignedDuration::from_hours(48);
    let next = c.state.feeds.next_due("f").unwrap();
    assert!(next < latest, "{next}");
    // What the edit stored counts from times that are right, so the next start keeps it.
    for table in ["feed_state", "feed_provider_state"] {
        let ahead = format!("SELECT count(*) FROM {table} WHERE last_check_at > '2027' AND ?1 = 'f'");
        assert_eq!(q_i64(&c, &ahead, "f").await, 0, "{table}");
    }
    let ask = c.state.feeds.ask("f");
    assert!(ask.is_some_and(|t| t > right), "{ask:?}");
    let c = restarted(c, &srv, &time).await;
    assert_eq!(c.state.feeds.ask("f"), ask);
}

/// A clock that is behind, before it is synchronised, says nothing about when a hold began: counted
/// from then, `confirm_after` would seem over once the clock is right.
#[tokio::test(flavor = "multi_thread")]
async fn a_clock_not_synchronised_yet_keeps_the_start_of_a_hold() {
    let (srv, body) = list_server().await;
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    held_update(&c, &body).await;
    let since = checks::held_since(&c, "f").await;
    assert!(since.is_some());
    c.state.clock.pin(false);
    time.step_wall(SignedDuration::from_hours(-72));
    let checked = async || {
        let before = checks(&c, "f").await;
        let _ = check_request(&c, "f").await;
        time.advance(Duration::from_secs(600));
        let _ = picket_core::feeds::check_turn(&c.state);
        wait_until("the check", || async {
            checks(&c, "f").await > before && !c.state.feeds.is_checking("f")
        })
        .await;
    };
    checked().await;
    assert_eq!(checks::held_since(&c, "f").await, since);
    // The same time from a synchronised clock: the hold was dated ahead, once that is sure.
    c.state.clock.pin(true);
    c.state.clock.last_step();
    for _ in 0..7 {
        checked().await;
    }
    assert!(checks::held_since(&c, "f").await < since);
}

/// An accept whose run meets a damaged store no longer runs while the store is rebuilt, and is applied
/// afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn an_accept_that_meets_a_damaged_store_waits_for_the_rebuild() {
    let (srv, body) = list_server().await;
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    let held = held_update(&c, &body).await;
    let view = picket_core::feeds::testkit::view(&c.state, "f").unwrap();
    common::feeds::damage_file(view.segs[0].path());
    drop(view);
    let first = block(&c, "first");
    blocked(&c, "first").await;
    assert_eq!(accept(&c, &held).await, "running");
    let second = block(&c, "second");
    first.cancel();
    blocked(&c, "second").await;
    wait_until("the accept's end", || async {
        c.state.feeds.accept_pending("f").is_none_or(|a| !a.running)
    })
    .await;
    wait_until("the rebuild to wait for the lane", || async {
        c.state.feeds.is_busy("f")
    })
    .await;
    let status = get_json(&c, "/feeds/f/status").await;
    assert_eq!(status["pending_update"]["accept"], "queued", "{status}");
    second.cancel();
    wait_until("the accept", || async {
        time.advance(Duration::from_secs(60));
        newest_run(&c, "f").await["status"] == "accepted"
    })
    .await;
    applied(&c).await;
}

/// An accept none of whose runs can be stored is given up after three, and the update waits for the
/// admin again.
#[tokio::test(flavor = "multi_thread")]
async fn an_accept_whose_runs_all_fail_is_given_up() {
    let (srv, body) = list_server().await;
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    let held = held_update(&c, &body).await;
    exec(
        &c,
        "CREATE TRIGGER refuse BEFORE UPDATE OF status ON feed_runs
           BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END",
    )
    .await;
    accept(&c, &held).await;
    let started = "SELECT accept_starts FROM feed_state WHERE feed_id = ?1";
    for n in 1..=3 {
        wait_until("a failed run", || async {
            q_i64(&c, started, "f").await == n && !c.state.feeds.is_busy("f")
        })
        .await;
        assert!(
            c.state.feeds.accept_pending("f").is_some_and(|a| !a.running),
            "{n}"
        );
        time.advance(Duration::from_secs(240));
    }
    let owed = "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND accept_run IS NOT NULL";
    wait_until("the accept's end", || async {
        q_i64(&c, owed, "f").await == 0 && c.state.feeds.accept_pending("f").is_none()
    })
    .await;
    assert_eq!(newest_run(&c, "f").await["status"], "held");
}

/// An accept whose feed changed right before its run was stored is tried again, not only at the next
/// start.
#[tokio::test(flavor = "multi_thread")]
async fn an_accept_whose_feed_changes_during_its_run_is_tried_again() {
    use picket_core::feeds::ingest::{IngestJob, Work};
    let (srv, body) = list_server().await;
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    let held = held_update(&c, &body).await;
    let (run, blob) = (held["id"].as_i64().unwrap(), held["blob"].as_str().unwrap());
    // The runs of the edit wait: this test takes the accept's steps itself.
    let _blocked = block(&c, "first");
    blocked(&c, "first").await;
    let mut def = daily("f");
    def["format_options"] = json!({"domains_as": "exact", "strict_hostnames": true});
    update_feed(&c, "f", def).await;
    exec(
        &c,
        &format!("UPDATE feed_state SET accept_run = {run} WHERE feed_id = 'f'"),
    )
    .await;
    let guard = picket_core::feeds::JobGuard::new(c.state.clone(), "f");
    let work = Work::Accept {
        run_id: run,
        blob: blob.into(),
    };
    let mut job = IngestJob::new(c.state.clone(), "f", work, guard);
    step_to_final(&mut job).await;
    // What the edit lets through has to be reviewed for this bundle.
    replays::put_bundle(&c, "passes", "allow", &["f"]).await;
    assert_eq!(job.step().await.unwrap(), Step::Done);
    assert_eq!(newest_run(&c, "f").await["status"], "held");
    let pending = c.state.feeds.accept_pending("f");
    assert!(pending.is_some_and(|a| a.run == run && !a.running));
}

/// A server that asked for a pause isn't asked again before it is over, also when Core starts meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_servers_pause_outlasts_a_restart() {
    let limited = Arc::new(Mutex::new(false));
    let l = limited.clone();
    let srv = TestServer::start(&[HOST], move |_: &Seen| match *l.lock().unwrap() {
        true => Reply::status(429).header("retry-after", "7200"),
        false => Reply::ok(names("a", 50)),
    })
    .await;
    let time = at("2026-11-21T10:00:00Z");
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    create_feed(&c, daily("f")).await;
    first_run(&c, "f").await;
    *limited.lock().unwrap() = true;
    check_now(&c, "f").await;
    let pause = |c: &Core| {
        let def = c.state.feeds.provider_def("f").unwrap();
        c.state.feeds.provider_paused_until(&def)
    };
    let until = pause(&c);
    assert_eq!(until, Some("2026-11-21T12:00:00Z".parse().unwrap()));
    let c = restarted(c, &srv, &time).await;
    assert_eq!(pause(&c), until);
}
