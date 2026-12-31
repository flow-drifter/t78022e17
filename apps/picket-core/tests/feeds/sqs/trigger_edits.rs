//! Trigger and source edits (feed-scheduling.md §5, §7): taking effect at once or when a check ends,
//! the asks they derive, and one poll task per queue across reloads.

use super::*;

/// feed-scheduling.md §5: an edit of a provider's source while a check of the old source finishes
/// resets its last check (`invalidate_provider_source`), so the edited source's own check runs at
/// once rather than after `min_interval`; the old check, ending, doesn't record its time over that
/// reset. On ManualTime, where a check held back for `min_interval` would never run.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_edited_while_a_check_runs_is_checked_at_once() {
    let (srv, q, slow) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(picket_core::clock::ManualTime::new())).await;
    let release = CancellationToken::new();
    *slow.lock().unwrap() = Some(release.clone());
    let requests = srv.seen().len();
    check_provider(&c, "q").await;
    wait_until("the check's download", || async {
        srv.seen()[requests..].iter().any(|r| r.host == LISTS)
    })
    .await;
    let mut def = provider("1m", "1h");
    def["config"]["url"] = json!(format!("https://{LISTS}/b.txt"));
    save_config(&c, Method::PUT, "/feed-providers/q", &def).await;
    reloaded(&c).await;
    assert_eq!(
        c.state.feeds.last_check("q"),
        None,
        "the edit reset the last check"
    );
    slow.lock().unwrap().take();
    release.cancel();
    wait_until("the edited source's check", || async {
        srv.seen().iter().any(|r| r.host == LISTS && r.path == "/b.txt")
    })
    .await;
}

/// feed-scheduling.md §5: a trigger edit takes effect at once: `sqs` to a minutely `cron` with a
/// 1-minute floor is due within minutes, not at the old trigger's or a default hour.
#[tokio::test(flavor = "multi_thread")]
async fn a_trigger_edit_takes_effect_at_once() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    edit_provider(
        &c,
        |p| p["trigger"] = json!({"kind": "cron", "cron": "* * * * *", "jitter": "0s", "min_interval": "1m"}),
    )
    .await;
    wait_until("the cron edit", || async {
        c.state
            .feeds
            .provider_def("q")
            .is_some_and(|d| matches!(d.trigger, picket_core::config::model::Trigger::Cron { .. }))
    })
    .await;
    // The definition lands first and the next check is recomputed right after it (same reload),
    // so wait for that rather than reading once; a regression to the old trigger's time (an hour
    // away) still fails here.
    wait_until("a minutely cron's next check within minutes", || async {
        c.state
            .feeds
            .next_due("q")
            .is_some_and(|due| due < Timestamp::now() + jiff::SignedDuration::from_mins(3))
    })
    .await;
}

/// Q3 (feed-scheduling.md §5): a trigger edit during a check takes effect when the check ends:
/// the check stores no schedule of the trigger it started under (`sqs`, backstop 1 h); the
/// minutely `cron` with a 1-minute floor is due within minutes.
#[tokio::test(flavor = "multi_thread")]
async fn a_trigger_edit_during_a_check_takes_effect_when_it_ends() {
    let (srv, q, slow) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    let release = CancellationToken::new();
    *slow.lock().unwrap() = Some(release.clone());
    check_provider(&c, "q").await;
    wait_until("the check", || async { c.state.feeds.is_checking("q") }).await;
    edit_provider(
        &c,
        |p| p["trigger"] = json!({"kind": "cron", "cron": "* * * * *", "jitter": "0s", "min_interval": "1m"}),
    )
    .await;
    wait_until("the cron edit", || async {
        c.state
            .feeds
            .provider_def("q")
            .is_some_and(|d| matches!(d.trigger, picket_core::config::model::Trigger::Cron { .. }))
    })
    .await;
    assert!(c.state.feeds.is_checking("q"), "the edit landed during the check");
    slow.lock().unwrap().take();
    release.cancel();
    wait_until("the check to end", || async {
        !c.state.feeds.is_checking("q") && !c.state.feeds.is_busy("q")
    })
    .await;
    let due = c.state.feeds.next_due("q").unwrap();
    let now = Timestamp::now();
    assert!(
        due < now + jiff::SignedDuration::from_mins(3),
        "a minutely cron edited during a check is next due at {due} (now {now})"
    );
    let stored: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT next_check_at FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let stored = stored.and_then(|s| picket_core::util::parse_ts(&s)).unwrap();
    assert!(
        stored < now + jiff::SignedDuration::from_mins(3),
        "the stored next check is the cron's: {stored}"
    );
}

/// Q8 (feed-scheduling.md: `min_interval` is a hard floor "whatever starts them"): the check an
/// edit of `config` makes is a first check; a busy feed it leaves out owes its provider an edit's
/// check, which waits for `min_interval` after that check, not a first check due at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_left_out_of_an_edits_check_waits_for_min_interval() {
    use picket_core::scheduler::Priority;
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    let gate = Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "block", Priority::P0, move || async move {
            g.notified().await;
            Ok(())
        });
    wait_until("the blocking job", || async {
        c.state.scheduler.heavy.stats().running.as_deref() == Some("test:block")
    })
    .await;
    // the feed's re-ingest waits behind it: the feed is busy.
    let r = client()
        .get(common::feeds::url(&c, "/feeds/q"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    let mut f: Value = r.json().await.unwrap();
    f["modes"]["dns"] = json!({"mode": "aggregate"});
    let r = ui(&c, Method::PUT, "/feeds/q").json(&f).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the feed busy", || async { c.state.feeds.is_busy("q") }).await;
    let checks = || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'q'",
        )
        .await
    };
    let before = checks().await;
    // A config edit: its check, due at once, is a first check; the feed is left out.
    edit_provider(&c, |p| {
        p["config"]["headers"] = json!({"user-agent": "picket-test"})
    })
    .await;
    wait_until("the edit's check", || async {
        checks().await > before && !c.state.feeds.is_checking("q")
    })
    .await;
    assert!(c.state.feeds.owed("q").is_some(), "the feed was left out");
    let edit_check = checks().await;
    gate.notify_one();
    wait_until("the feed's run stored", || async { !c.state.feeds.is_busy("q") }).await;
    common::wait::settled(&c).await;
    assert_eq!(
        checks().await,
        edit_check,
        "no check sooner than min_interval after the edit's check"
    );
    let due = c.state.feeds.next_due("q").unwrap();
    assert!(
        due > Timestamp::now() + jiff::SignedDuration::from_secs(30),
        "the owed check waits for min_interval (1 min): due {due}"
    );
}

/// Q3 (feed-scheduling.md §5): the feeds' asks a check stores follow its provider's current
/// trigger: a check that started under `dynamic` (its feed asking by the model) and ended after
/// an edit to a yearly `cron` leaves no model ask holding the provider, which waits for the cron.
#[tokio::test(flavor = "multi_thread")]
async fn a_trigger_edit_during_a_check_rederives_the_feeds_asks() {
    let (srv, q, slow) = servers().await;
    // Not the real date: on the last day of a year, the yearly cron would be due within a day.
    let time = picket_core::clock::ManualTime::starting_at("2026-11-21T10:00:00Z".parse().unwrap());
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "dynamic", "min_interval": "1m"})
    })
    .await;
    wait_until("the dynamic edit", || async {
        c.state
            .feeds
            .provider_def("q")
            .is_some_and(|d| matches!(d.trigger, picket_core::config::model::Trigger::Dynamic { .. }))
    })
    .await;
    let release = CancellationToken::new();
    *slow.lock().unwrap() = Some(release.clone());
    check_provider(&c, "q").await;
    wait_until("the check", || async { c.state.feeds.is_checking("q") }).await;
    edit_provider(
        &c,
        |p| p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"}),
    )
    .await;
    wait_until("the cron edit", || async {
        c.state
            .feeds
            .provider_def("q")
            .is_some_and(|d| matches!(d.trigger, picket_core::config::model::Trigger::Cron { .. }))
    })
    .await;
    assert!(c.state.feeds.is_checking("q"), "the edit landed during the check");
    slow.lock().unwrap().take();
    release.cancel();
    wait_until("the check to end", || async {
        !c.state.feeds.is_checking("q") && !c.state.feeds.is_busy("q")
    })
    .await;
    // The edit's own check waits for `min_interval`.
    time.advance(Duration::from_secs(61));
    wait_until("the asks re-derived", || async {
        c.state.feeds.ask("q").is_none()
    })
    .await;
    let due = c.state.feeds.next_due("q").unwrap();
    assert_eq!(
        due,
        "2027-01-01T00:00:00Z".parse().unwrap(),
        "the yearly cron decides"
    );
    let stored: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT next_ask_at FROM feed_state WHERE feed_id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(stored, None, "no stored ask of the old trigger");
}

/// Z3 (feed-scheduling.md §7; README §2 Restarts): a poll task that ends by itself (the stored
/// queue names another URL for a while, as when edits A→B→A are coalesced into one reload)
/// leaves no entry behind, so the next reload starts a new task and the queue is read again.
#[tokio::test(flavor = "multi_thread")]
async fn a_poll_task_that_ends_by_itself_is_started_again() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    wait_receives(&q, 2).await;
    let orig = stored_trigger(&c).await;
    assert!(orig.contains(QUEUE), "{orig}");
    set_stored_trigger(&c, orig.replace("/lists", "/other")).await;
    wait_until("the task to end", || async {
        !polls_on(&q, 0, Duration::from_secs(1)).await
    })
    .await;

    // Restore the original queue and let an ordinary edit's reload replace the task.
    set_stored_trigger(&c, orig).await;
    let r0 = *q.lock().unwrap().receives.borrow();
    edit_provider(&c, |p| p["name"] = json!("Q renamed")).await;
    reloaded(&c).await;
    wait_receives(&q, r0 + 1).await;
    q.lock().unwrap().push("m9");
    wait_until("the message's nudge", || async { nudged(&c).await }).await;
}

/// Queue `q`'s stored URL, written behind the runtime's back (no new generation, no reload).
async fn stored_trigger(c: &Core) -> String {
    c.state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT queue_url FROM sqs_queues WHERE id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

async fn set_stored_trigger(c: &Core, url: String) {
    c.state
        .db
        .write(move |db| {
            db.execute("UPDATE sqs_queues SET queue_url = ?1 WHERE id = 'q'", [&url])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Verify continued receives after the edited generation has actually been applied.
async fn other_queue_keeps_its_poller(c: &Core, q: &Arc<Mutex<Queue>>) {
    reloaded(c).await;
    let mut receives = q.lock().unwrap().other.receives.subscribe();
    let target = *receives.borrow() + 3;
    wait_signal(
        format!("{target} receives on the edited queue"),
        receives.wait_for(|n| *n >= target),
    )
    .await;
}

/// One long-poll task per queue with an enabled subscriber, following its definition: whatever
/// other reloads and syncs run when a queue is edited, the last edit's definitions are the ones
/// applied last. An older one put back after them would leave no poller (a task for the old queue
/// ends at once).
#[tokio::test(flavor = "multi_thread")]
async fn a_queue_edited_among_other_reloads_and_syncs_keeps_its_poller() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    wait_receives(&q, 2).await;
    let stop = CancellationToken::new();
    let others: Vec<_> = (0..4)
        .map(|i| {
            let (s, stop) = (c.state.clone(), stop.clone());
            tokio::spawn(async move {
                while !stop.is_cancelled() {
                    if i % 2 == 0 {
                        picket_core::feeds::sqs::sync(&s).await;
                    } else {
                        assert!(s.feeds.def_or_reload(&s, "missing-probe-feed").await.is_none());
                    }
                }
            })
        })
        .collect();
    for url in [OTHER, QUEUE, OTHER, QUEUE, OTHER] {
        edit_queue(&c, |q| q["queue_url"] = json!(url)).await;
    }
    stop.cancel();
    for o in others {
        o.await.unwrap();
    }
    other_queue_keeps_its_poller(&c, &q).await;
}
