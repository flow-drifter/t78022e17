//! Failed schedule writes (feed-scheduling.md §5): retried in the background, superseded by later
//! edits and source changes, and recovered after a restart.

use super::*;

/// A failed schedule write during `trigger_edited` does not silently advance in-memory asks ahead
/// of SQLite: it retries persistence once writes succeed again, and a restart picks up the new
/// trigger's persisted schedule rather than the old one.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_trigger_edit_schedule_write_retries_and_survives_restart() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let expected_yearly_due: Timestamp = "2027-01-01T00:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "dynamic", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    check_provider(&c, "q").await;
    wait_until("initial dynamic check", || async {
        !c.state.feeds.is_checking("q") && !c.state.feeds.is_busy("q") && c.state.feeds.ask("q").is_some()
    })
    .await;
    let old_ask = c.state.feeds.ask("q").unwrap();

    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;

    assert!(
        c.state.feeds.schedule_retry_pending("q"),
        "failed trigger_edited persistence must arm a retry"
    );
    assert_eq!(
        c.state.feeds.ask("q"),
        Some(old_ask),
        "live ask must stay aligned with SQLite while the write is failing"
    );

    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    time.advance(Duration::from_secs(2));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("trigger_edited retry persisted", || async {
        !c.state.feeds.schedule_retry_pending("q") && c.state.feeds.next_due("q") == Some(expected_yearly_due)
    })
    .await;
    assert_eq!(c.state.feeds.ask("q"), None);
    assert_eq!(
        c.state.feeds.next_due("q"),
        Some(expected_yearly_due),
        "live schedule uses the yearly cron after retry"
    );

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: picket_download::testkit::http_options(&srv),
            release_dir: "/nonexistent/picket-core/edge".into(),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(restarted.state.feeds.ask("q"), None);
    assert_eq!(
        restarted.state.feeds.next_due("q"),
        Some(expected_yearly_due),
        "scheduler after restart must use the persisted yearly cron schedule"
    );
}

/// A failed `set_provider_next` write at the end of `finish_feeds` arms a background persistence
/// retry without imposing setup backoff on the live scheduler, and once persisted survives a
/// restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_check_completion_schedule_write_retries_and_survives_restart() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let expected_yearly_due: Timestamp = "2027-01-01T00:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    let stale_ts = picket_core::util::ts(&(fixed_now - jiff::SignedDuration::from_hours(1)));
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE feed_provider_state SET next_check_at = ?1 WHERE provider_id = 'q'",
                [stale_ts],
            )?;
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    c.state.feeds.clear_last_check("q");
    check_provider(&c, "q").await;
    wait_until("failed finish_feeds write surfaced", || async {
        !c.state.feeds.is_checking("q") && c.state.feeds.schedule_retry_pending("q")
    })
    .await;
    assert_eq!(
        c.state.feeds.retry_pending("q"),
        None,
        "a failed post-check schedule write must rely on ScheduleRetry without imposing setup backoff"
    );
    assert_eq!(
        c.state.feeds.next_due("q"),
        Some(expected_yearly_due),
        "live schedule keeps the completed check's deadline while persistence retries"
    );

    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    time.advance(Duration::from_secs(2));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("finish_feeds schedule retry persisted", || async {
        !c.state.feeds.schedule_retry_pending("q")
    })
    .await;

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: picket_download::testkit::http_options(&srv),
            release_dir: "/nonexistent/picket-core/edge".into(),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        restarted.state.feeds.next_due("q"),
        Some(expected_yearly_due),
        "scheduler after restart must use the persisted next_check_at rather than the stale timestamp"
    );
}

/// A trigger edit that commits a replacement schedule supersedes any pending `provider_next`
/// retry from an earlier failed check-completion write, so the stale timestamp cannot later
/// overwrite SQLite and postpone checks after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_trigger_edit_invalidates_stale_failed_check_schedule_retry() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;

    // Fail `finish_feeds` so `schedule_retry` captures the yearly cron's `provider_next`.
    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    c.state.feeds.clear_last_check("q");
    check_provider(&c, "q").await;
    wait_until("failed finish_feeds retry armed", || async {
        !c.state.feeds.is_checking("q") && c.state.feeds.schedule_retry_pending("q")
    })
    .await;

    // Restore writes and edit the trigger to an hourly cron before the retry runs; the edit's
    // successful persistence must clear the stale yearly `provider_next` retry.
    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 * * * *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    assert!(
        !c.state.feeds.schedule_retry_pending("q"),
        "successful trigger edit must supersede stale pending provider_next retry"
    );

    let now = Timestamp::now();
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
        stored < now + jiff::SignedDuration::from_hours(2),
        "persisted schedule must reflect the new hourly cron, not the stale yearly deadline: {stored}"
    );

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: picket_download::testkit::http_options(&srv),
            release_dir: "/nonexistent/picket-core/edge".into(),
            ..Default::default()
        },
    )
    .await;
    let restarted_due = restarted.state.feeds.next_due("q").unwrap();
    assert!(
        restarted_due < now + jiff::SignedDuration::from_hours(2),
        "scheduler after restart must use the hourly cron: {restarted_due}"
    );
}

/// If a trigger edit commits in SQLite (marking `schedule_dirty = 1`) and `trigger_edited` fails
/// before core restarts, startup recovers the pending trigger edit instead of keeping the old
/// trigger's deadline.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_trigger_edit_recovers_after_restart() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let expected_hourly_due: Timestamp = "2026-06-15T13:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;

    // Simulate storage failure while editing yearly cron -> hourly cron so `schedule_dirty = 1`
    // is committed atomically with the trigger edit while `next_check_at` still holds January 2027.
    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 * * * *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    assert!(c.state.feeds.schedule_retry_pending("q"));

    // Core restarts before the in-memory retry ever runs; drop the simulated fault on the snapshot
    // database before startup so startup recovery can persist the hourly schedule.
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    {
        let conn = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
        conn.execute_batch("DROP TRIGGER fail_next_check").unwrap();
    }
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: picket_download::testkit::http_options(&srv),
            release_dir: "/nonexistent/picket-core/edge".into(),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        restarted.state.feeds.next_due("q"),
        Some(expected_hourly_due),
        "startup must recover the pending hourly trigger edit rather than restoring the yearly deadline"
    );
    let dirty: i64 = restarted
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT schedule_dirty FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(dirty, 0, "startup recovery must clear schedule_dirty");
}

/// If a provider's source changes in SQLite after a check's `set_provider_next` failed, the
/// pending retry must observe the newer `source_gen` in SQLite and must not overwrite
/// `next_check_at = NULL, due_cause = 'edit'` with the superseded yearly deadline.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_change_rejects_stale_failed_check_schedule_retry() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;

    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    c.state.feeds.clear_last_check("q");
    check_provider(&c, "q").await;
    wait_until("failed finish_feeds retry armed", || async {
        !c.state.feeds.is_checking("q") && c.state.feeds.schedule_retry_pending("q")
    })
    .await;

    // Simulate a source edit committing in SQLite before `apply_reload` runs in memory: bump
    // `source_gen` and reset `next_check_at = NULL, due_cause = 'edit'`.
    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            db.execute(
                "UPDATE feed_provider_state
                 SET source_gen = coalesce(source_gen, 0) + 1, next_check_at = NULL, due_cause = 'edit'
                 WHERE provider_id = 'q'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    time.advance(Duration::from_secs(2));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("stale source retry dropped", || async {
        !c.state.feeds.schedule_retry_pending("q")
    })
    .await;

    let (next_check_at, due_cause): (Option<String>, Option<String>) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT next_check_at, due_cause FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        next_check_at, None,
        "stale retry must not restore the old yearly next_check_at after a source edit"
    );
    assert_eq!(
        due_cause.as_deref(),
        Some("edit"),
        "stale retry must not erase the source edit's due_cause"
    );
}

/// A newly selected feed whose `feed_state` row was created before its first check (null
/// `last_check_at` and `next_ask_at`) must not be suppressed as `restored` across a restart; the
/// initial reload must still queue `Cause::Edit` so it does not wait behind a yearly cron.
#[tokio::test(flavor = "multi_thread")]
async fn an_unchecked_feed_added_before_restart_still_schedules_its_first_check() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let expected_yearly_due: Timestamp = "2027-01-01T00:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    assert_eq!(c.state.feeds.next_due("q"), Some(expected_yearly_due));

    // Seed an unchecked feed row (with an empty `feed_state` row, as feed selection writes before
    // the feed's first check) and restart core immediately.
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    {
        let conn = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
        conn.execute(
            "INSERT INTO feeds(id, name, category, enabled, provider_id, file, format,
                               format_options_json, modes_json, rule_policy_json,
                               update_gates_json, safety_check_against_json)
             SELECT 'q-new', 'Q new', category, 1, provider_id, 'b.txt', format,
                    format_options_json, modes_json, rule_policy_json,
                    update_gates_json, safety_check_against_json
             FROM feeds WHERE id = 'q'",
            [],
        )
        .unwrap();
        let future_ask = picket_core::util::ts(&(fixed_now + jiff::SignedDuration::from_hours(6)));
        conn.execute(
            "INSERT INTO feed_state(feed_id, next_ask_at) VALUES ('q-new', ?1)",
            [future_ask],
        )
        .unwrap();
    }
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: picket_download::testkit::http_options(&srv),
            release_dir: "/nonexistent/picket-core/edge".into(),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    let restarted_due = restarted.state.feeds.next_due("q").unwrap();
    assert!(
        restarted_due <= fixed_now + jiff::SignedDuration::from_mins(2),
        "unchecked feed added before restart must schedule an immediate edit check instead of waiting until {expected_yearly_due}: got {restarted_due}"
    );
}

/// If a feed is enabled in SQLite while a trigger-edit persistence retry is pending and before
/// reload applies it to runtime state, the trigger-edit writer must derive and persist that
/// feed's ask from SQLite before clearing `schedule_dirty`.
#[tokio::test(flavor = "multi_thread")]
async fn a_trigger_edit_retry_derives_asks_for_feeds_enabled_in_sqlite_before_reload() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;

    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    assert_eq!(c.state.feeds.ask("q"), None);

    // Disable feed `q` through the API so runtime state knows it as disabled with no ask.
    let r = client()
        .get(common::feeds::url(&c, "/feeds/q"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    let mut f: Value = r.json().await.unwrap();
    f["enabled"] = json!(false);
    let r = ui(&c, Method::PUT, "/feeds/q").json(&f).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    reloaded(&c).await;

    // Block `next_check_at` updates and edit the provider to a dynamic trigger so `schedule_dirty`
    // is set and the trigger-edit retry stays pending.
    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "dynamic", "min_interval": "5m"});
    })
    .await;
    reloaded(&c).await;
    assert!(c.state.feeds.schedule_retry_pending("q"));

    // Restore writes and enable `q` directly in SQLite before reload updates runtime state.
    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            db.execute("UPDATE feeds SET enabled = 1 WHERE id = 'q'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    time.advance(Duration::from_secs(2));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("trigger_edited retry completed", || async {
        !c.state.feeds.schedule_retry_pending("q")
    })
    .await;

    let (stored_ask, dirty): (Option<String>, i64) = c
        .state
        .db
        .read(|db| {
            let ask: Option<String> = db.query_row(
                "SELECT next_ask_at FROM feed_state WHERE feed_id = 'q'",
                [],
                |r| r.get(0),
            )?;
            let dirty: i64 = db.query_row(
                "SELECT schedule_dirty FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?;
            Ok::<_, anyhow::Error>((ask, dirty))
        })
        .await
        .unwrap();
    assert_eq!(dirty, 0, "schedule_dirty clears once the retry commits");
    assert!(
        stored_ask.is_some(),
        "feed enabled in SQLite before reload must receive a derived next_ask_at before schedule_dirty clears"
    );
    assert!(
        c.state.feeds.ask("q").is_some(),
        "live ask for q must match the derived ask"
    );
}

/// If SQLite deletes a provider before reload clears its runtime definition, a pending
/// trigger-edit persistence retry retires cleanly instead of spinning on `TxOutcome::Gone`.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_provider_retires_its_pending_trigger_edit_retry() {
    let fixed_now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let time = picket_core::clock::ManualTime::starting_at(fixed_now);
    let (srv, q, _) = servers().await;
    let c = start_with_time(&srv, &q, json!({}), Some(time.clone())).await;

    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_next_check BEFORE UPDATE OF next_check_at ON feed_provider_state
                 BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"});
    })
    .await;
    reloaded(&c).await;
    assert!(c.state.feeds.schedule_retry_pending("q"));

    // Delete the provider row directly in SQLite before reload removes its runtime definition.
    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_next_check")?;
            db.execute("DELETE FROM feeds WHERE provider_id = 'q'", [])?;
            db.execute("DELETE FROM feed_providers WHERE id = 'q'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    time.advance(Duration::from_secs(2));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("deleted provider retry retired", || async {
        !c.state.feeds.schedule_retry_pending("q")
    })
    .await;
}
