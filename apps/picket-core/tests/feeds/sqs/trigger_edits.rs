//! Trigger and source edits (feed-scheduling.md §5, §7): taking effect at once or when a check ends,
//! the asks they derive, and one poll task per provider across reloads.

use super::*;

/// feed-scheduling.md §5: an edit of a provider's source while a check of the old source finishes
/// resets its last check (`invalidate_provider_source`), so the edited source's own check runs at
/// once rather than after `min_interval`; the old check, ending, doesn't record its time over that
/// reset. On ManualTime, where a check held back for `min_interval` would never run.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_edited_while_a_check_finishes_is_checked_at_once() {
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(picket_core::clock::ManualTime::new())).await;
    let (committed, resume) = pause_once(&c, PausePoint::AfterProviderCommit);
    check_provider(&c, "q").await;
    committed.await;
    let mut def = provider("1m", "1h");
    def["config"]["url"] = json!(format!("https://{LISTS}/b.txt"));
    save_config(&c, Method::PUT, "/feed-providers/q", &def).await;
    reloaded(&c).await;
    assert_eq!(
        c.state.feeds.last_check("q"),
        None,
        "the edit reset the last check"
    );
    resume.send(()).unwrap();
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
    let c = start(&srv, &q, json!({})).await;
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
    wait_until("the asks re-derived", || async {
        c.state.feeds.ask("q").is_none()
    })
    .await;
    let due = c.state.feeds.next_due("q").unwrap();
    assert!(
        due > Timestamp::now() + jiff::SignedDuration::from_hours(24),
        "the yearly cron decides: due {due}"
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
/// trigger names another queue for a while, as when edits A→B→A are coalesced into one reload)
/// leaves no entry behind, so the next reload starts a new task and the queue is read again.
#[tokio::test(flavor = "multi_thread")]
async fn a_poll_task_that_ends_by_itself_is_started_again() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    wait_receives(&q, 2).await;
    let orig = stored_trigger(&c).await;
    assert!(orig.contains(QUEUE), "{orig}");
    let (exited, resume) = pause_once(&c, PausePoint::TaskExited);
    set_stored_trigger(&c, orig.replace("/lists", "/other")).await;
    exited.await;
    assert!(!c.state.feeds.sqs_running("q").await);
    resume.send(()).unwrap();

    // Restore the original trigger and let an ordinary edit's reload replace the task.
    set_stored_trigger(&c, orig).await;
    let r0 = *q.lock().unwrap().receives.borrow();
    edit_provider(&c, |p| p["name"] = json!("Q renamed")).await;
    reloaded(&c).await;
    assert!(c.state.feeds.sqs_running("q").await);
    wait_receives(&q, r0 + 1).await;
    q.lock().unwrap().push("m9");
    wait_until("the message's nudge", || async { nudged(&c).await }).await;
}

/// The stored trigger, as `trigger_json`.
async fn stored_trigger(c: &Core) -> String {
    c.state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT trigger_json FROM feed_providers WHERE id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

async fn set_stored_trigger(c: &Core, json: String) {
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE feed_providers SET trigger_json = ?1 WHERE id = 'q'",
                [&json],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Verify continued receives after the edited generation has actually been applied.
async fn other_queue_keeps_its_poller(c: &Core, q: &Arc<Mutex<Queue>>) {
    reloaded(c).await;
    let mut receives = q.lock().unwrap().other_receives.subscribe();
    let target = *receives.borrow() + 3;
    wait_signal(
        format!("{target} receives on the edited queue"),
        receives.wait_for(|n| *n >= target),
    )
    .await;
    assert!(c.state.feeds.sqs_running("q").await);
}

/// X4, R2 (feed-scheduling.md §7: one long-poll task per enabled `sqs` provider, following its
/// trigger): syncs of the task map don't overlap. A sync that has read the definitions before a
/// trigger edit (held here once it has read them) makes the edit's own sync wait until it is
/// done, so that one reads the edited definitions after it, and the older sync never puts back a
/// task for the old queue in place of the edited queue's (which would end at once, leaving no
/// poller). A sync reading the definitions outside the task map's lock would let the edit's sync
/// run first.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_sync_never_replaces_a_newer_syncs_poller() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    wait_receives(&q, 2).await;
    let (read, go) = pause_once(&c, PausePoint::SyncRead);
    let s = c.state.clone();
    let older = tokio::spawn(async move { picket_core::feeds::sqs::sync(&s).await });
    read.await;
    let (waiting, proceed) = pause_once(&c, PausePoint::SyncWaiting);
    edit_provider(&c, |p| p["trigger"]["queue_url"] = json!(OTHER)).await;
    waiting.await;
    assert_eq!(*q.lock().unwrap().other_receives.borrow(), 0);
    proceed.send(()).unwrap();
    go.send(()).unwrap();
    older.await.unwrap();
    other_queue_keeps_its_poller(&c, &q).await;
}

/// X4 (feed-scheduling.md §7; Z3): a task that ended by itself because the stored trigger named
/// another queue, while the edit back to its own queue was reloaded before it removed its entry
/// (that reload's sync saw it still registered and kept it), starts its successor at once
/// (`restart_if_back`), so the queue is read again without another reload.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_ending_after_its_trigger_came_back_starts_its_successor() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    wait_receives(&q, 2).await;
    let orig = stored_trigger(&c).await;
    assert!(orig.contains(QUEUE), "{orig}");
    let (reached, go) = pause_once(&c, PausePoint::TaskEnding);
    // An edit to another queue, committed and not reloaded yet: the task sees it and ends.
    set_stored_trigger(&c, orig.replace("/lists", "/other")).await;
    reached.await;
    let r0 = *q.lock().unwrap().receives.borrow();
    // The edit undone, and a reload while the ending task is still registered: its sync keeps
    // the entry. (The reload follows the edit asynchronously: wait for its sync to finish.)
    set_stored_trigger(&c, orig).await;
    edit_provider(&c, |p| p["name"] = json!("Q renamed")).await;
    reloaded(&c).await;
    assert!(
        c.state.feeds.sqs_running("q").await,
        "the ending task is still registered"
    );
    go.send(()).unwrap();
    wait_receives(&q, r0 + 2).await;
    assert!(c.state.feeds.sqs_running("q").await);
    q.lock().unwrap().push("m9");
    wait_until("the message's nudge", || async { nudged(&c).await }).await;
}

/// R1 (feed-scheduling.md §7: one long-poll task per enabled `sqs` provider; core.md §2 edits):
/// reloads don't overlap. A one-off reload (a request for a feed not loaded yet) that has begun
/// before a trigger edit, held here after its first read, makes the config watcher's reload of
/// the edit wait until it is done, so it never applies its older definitions after the edit's
/// (which would put back a task for the old queue that ends at once, leaving no poller, and keep
/// the old definitions until the next edit).
#[tokio::test(flavor = "multi_thread")]
async fn an_older_reload_never_applies_its_definitions_after_a_newer_one() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    wait_receives(&q, 2).await;
    let (read, go) = pause_once(&c, PausePoint::ReloadRead);
    let state = c.state.clone();
    let old = tokio::spawn(async move { state.feeds.def_or_reload(&state, "missing-probe-feed").await });
    read.await;
    let (waiting, proceed) = pause_once(&c, PausePoint::ReloadWaiting);
    edit_provider(&c, |p| p["trigger"]["queue_url"] = json!(OTHER)).await;
    waiting.await;
    assert_eq!(*q.lock().unwrap().other_receives.borrow(), 0);
    proceed.send(()).unwrap();
    go.send(()).unwrap();
    assert!(old.await.unwrap().is_none());
    other_queue_keeps_its_poller(&c, &q).await;
    let t = serde_json::to_value(c.state.feeds.provider_def("q").unwrap().trigger).unwrap();
    assert_eq!(t["queue_url"], OTHER, "the runtime holds the edited definitions");
}

/// A request that publishes a disabled provider must finish stopping its poller and clearing
/// the old failure streak even if the request disappears while synchronizing the task map.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_request_finishes_the_sqs_reload_it_started() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().receive_fails = true;
    let c = start(
        &srv,
        &q,
        json!({"alerts": {"delays": {"feed_provider_trigger_down": "0s"}}}),
    )
    .await;
    let key = "feed_provider_trigger_down:q";
    wait_until("the receive failure alert", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;

    // Queue the request behind a watcher that already read the enabled provider. The disable
    // arrives before the request gets the lock, so the request owns that transition.
    let (watch_read, release_watch) = pause_once(&c, PausePoint::ReloadRead);
    edit_provider(&c, |p| p["name"] = json!("renamed")).await;
    watch_read.await;
    let (queued, proceed) = pause_once(&c, PausePoint::ReloadWaiting);
    let state = c.state.clone();
    let request = tokio::spawn(async move { state.feeds.def_or_reload(&state, "missing-probe-feed").await });
    queued.await;
    proceed.send(()).unwrap();
    edit_provider(&c, |p| p["enabled"] = json!(false)).await;
    let (request_read, publish) = pause_once(&c, PausePoint::ReloadRead);
    release_watch.send(()).unwrap();
    request_read.await;

    let (syncing, finish_sync) = pause_once(&c, PausePoint::SyncRead);
    publish.send(()).unwrap();
    syncing.await;
    assert!(!c.state.feeds.provider_def("q").unwrap().enabled);
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    finish_sync.send(()).unwrap();

    reloaded(&c).await;
    assert!(!c.state.feeds.sqs_running("q").await);
    assert_eq!(alert_state(&c, key).await.as_deref(), Some("resolved"));
    assert!(trigger_state(&c).await["receive_failing_since"].is_null());
}
