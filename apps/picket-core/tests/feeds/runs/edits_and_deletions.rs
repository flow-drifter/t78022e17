//! Runs around a feed's edits and deletion (feeds.md §3, §5; storage.md §4): checks and runs in
//! flight when the source changes or the feed goes, and a feed created again starting clean.

use super::*;

/// F15: a deleted feed's data is retired, so a feed created again with the same id starts
/// clean: its first run skips the change-ratio gate and inherits no aggregate entries; the old
/// runs move to a tombstone id and the old entries stay closed for replay.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_created_again_starts_clean() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    let mut def = feed_def("re", "exact");
    def["modes"] = json!({"dns": {"mode": "aggregate"}});
    create_feed(&c, def.clone()).await;
    first_run(&c, "re").await;
    let old_runs = run_list(&c, "re").await;
    delete_feed(&c, "re").await;
    *body.lock().unwrap() = names("b", 50);
    create_feed(&c, def).await;
    wait_until("the new feed's first run", || async {
        run_list(&c, "re")
            .await
            .iter()
            .any(|r| !old_runs.iter().any(|o| o.0 == r.0))
            && !c.state.feeds.is_busy("re")
    })
    .await;
    let r = newest_run(&c, "re").await;
    assert_eq!(r["status"], "accepted", "a first run: no change-ratio gate ({r})");
    let keys = open_keys(&c, "re");
    assert_eq!(keys.len(), 50);
    assert!(
        keys.iter().all(|k| k.contains("example.b")),
        "nothing inherited: {:?}",
        &keys[..3]
    );
    let list = run_list(&c, "re").await;
    assert!(
        !list.iter().any(|r| old_runs.iter().any(|o| o.0 == r.0)),
        "{list:?}"
    );
    let tomb = q_i64(
        &c,
        "SELECT count(*) FROM feed_runs WHERE feed_id LIKE ?1 || '#%'",
        "re",
    )
    .await;
    assert_eq!(
        tomb,
        old_runs.len() as i64,
        "the old runs moved to a tombstone id"
    );
    let old_closed = common::feeds::stored(&c, "re")
        .iter()
        .filter(|r| r.key.starts_with("example.a") && !r.is_open())
        .count();
    assert_eq!(
        old_closed, 50,
        "the old entries are closed, kept for replay until retention"
    );
    assert_eq!(
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "re").await,
        0
    );
    assert_replayable(&c, "re");
    // Retention: no version records the old runs, so they and the old feed's store go.
    retention_pass(&c).await;
    assert_eq!(
        q_i64(
            &c,
            "SELECT count(*) FROM feed_runs WHERE feed_id LIKE ?1 || '#%'",
            "re"
        )
        .await,
        0
    );
    assert_eq!(
        common::feeds::stored(&c, "re")
            .iter()
            .filter(|r| r.key.starts_with("example.a"))
            .count(),
        0
    );
    assert_eq!(open_keys(&c, "re").len(), 50);
}

/// FR1 (feeds.md §5 "skipped on a feed's first run"; storage.md §4): a check in flight when its
/// feed is deleted and created again stores nothing: no run, no `last`, no check state for the
/// new feed, whose first download is its own source's.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_feeds_inflight_check_never_reaches_the_feed_created_again() {
    let (srv, slow) = race_server(Duration::from_secs(8)).await;
    let c = core_with(Some(&srv), None).await;
    let mut def = feed_def("race", "exact");
    def["modes"] = json!({"dns": {"mode": "aggregate"}});
    create_feed(&c, def.clone()).await;
    first_run(&c, "race").await;
    start_slow_check(&c, &srv, &slow, "race").await;
    delete_feed(&c, "race").await;
    def["provider_config"]["url"] = json!(format!("https://{HOST}/new.txt"));
    create_feed(&c, def).await;
    wait_until("the new feed's first run", || async {
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "race").await == 0
            && !open_keys(&c, "race").is_empty()
            && !c.state.feeds.is_busy("race")
    })
    .await;
    let keys = open_keys(&c, "race");
    let list = run_list(&c, "race").await;
    assert_eq!(
        keys,
        names("c", 50)
            .lines()
            .map(|n| {
                let mut l: Vec<&str> = n.split('.').collect();
                l.reverse();
                format!("dns:{}", l.join("."))
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>(),
        "the new feed holds only its own source's names: {list:?}"
    );
    assert_eq!(list.len(), 1, "one run, the new source's first: {list:?}");
    let last = q_i64(
        &c,
        "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND last_json LIKE '%v3%'",
        "race",
    )
    .await;
    assert_eq!(last, 1, "`last` is the new source's");
}

/// FR1: a run whose job was set up for the deleted feed (queued before the deletion, stepped
/// after the purge) ends with nothing in the feed created again.
#[tokio::test(flavor = "multi_thread")]
async fn a_job_from_before_a_deletion_changes_nothing_in_the_feed_created_again() {
    let c = core_with(None, None).await;
    let def = json!({"id": "x", "name": "X", "provider": "manual", "format": "plain", "modes": {"dns": {"mode": "aggregate"}}});
    create_feed(&c, def.clone()).await;
    let r = ui(&c, Method::PUT, "/feeds/x/file")
        .header("content-type", "text/plain")
        .body("a.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "x").await == 1 && !c.state.feeds.is_busy("x")
    })
    .await;
    // The old feed's download, queued before the deletion.
    let blob = store_blob(&c, "x", b"old-source.example\n").await;
    let mut job = download_job(&c, "x", blob).await;
    delete_feed(&c, "x").await;
    create_feed(&c, def).await;
    wait_until("the purge", || async {
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "x").await == 0
            && !c.state.feeds.is_busy("x")
    })
    .await;
    for _ in 0..20 {
        if job.step().await.unwrap() == Step::Done {
            break;
        }
    }
    // Only the job's own steps, awaited above, store a run or entries. Its guard, dropped,
    // forgets a run it opened and didn't finish (in a task of its own): wait for that.
    drop(job);
    wait_until("the job's run, if left open, to be forgotten", || async {
        q_i64(&c, "SELECT count(*) FROM feed_runs_open WHERE feed_id = ?1", "x").await == 0
    })
    .await;
    let keys = open_keys(&c, "x");
    let list = run_list(&c, "x").await;
    assert!(
        !keys.iter().any(|k| k.contains("old-source")),
        "the new feed inherited the deleted feed's download: {keys:?} {list:?}"
    );
    assert!(list.is_empty(), "no run for the new feed: {list:?}");
}

/// FR2 (feeds.md §3 "Editing a feed"): a check in flight when `provider_config` changes stores
/// nothing, so the cleared `last` stays cleared and the new source's check is a first check.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_edit_during_a_check_keeps_last_cleared() {
    let (srv, slow) = race_server(Duration::from_secs(6)).await;
    let c = core_with(Some(&srv), None).await;
    let mut def = feed_def("edit", "exact");
    create_feed(&c, def.clone()).await;
    first_run(&c, "edit").await;
    start_slow_check(&c, &srv, &slow, "edit").await;
    def["provider_config"]["url"] = json!(format!("https://{HOST}/new.txt"));
    update_feed(&c, "edit", def).await;
    wait_until("the new source's first check", || async {
        srv.seen()
            .iter()
            .any(|x| x.path.trim_end_matches('/') == "/new.txt")
            && !c.state.feeds.is_busy("edit")
    })
    .await;
    let seen = srv.seen();
    let first = seen
        .iter()
        .find(|x| x.path.trim_end_matches('/') == "/new.txt")
        .unwrap();
    assert!(
        first.header("if-none-match").is_none(),
        "the old source's validators reached the new one: {:?}",
        first.headers
    );
    // The old source's slow download never became a run.
    assert!(
        !open_keys(&c, "edit").iter().any(|k| k.contains("example.b0")),
        "{:?}",
        run_list(&c, "edit").await
    );
}

/// FR1, FR2: a run set up before a change of its feed: after a source edit the run is stored
/// (the file was the feed's when fetched) but the edit's cleared `last` stays cleared; after a
/// deletion the run fails and nothing of it stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_edit_or_a_deletion_during_a_run() {
    use picket_core::scheduler::{Priority, Submitted};
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    for id in ["ed", "del"] {
        create_feed(&c, feed_def(id, "exact")).await;
        first_run(&c, id).await;
        // Disabled: no check of the runtime's own races the job driven here.
        let mut d = feed_def(id, "exact");
        d["enabled"] = json!(false);
        update_feed(&c, id, d).await;
    }
    // The source edit, between the run's setup and its other steps.
    let blob = store_blob(&c, "ed", format!("{}x.example\n", names("a", 50)).as_bytes()).await;
    let mut job = download_job(&c, "ed", blob).await;
    assert_eq!(job.step().await.unwrap(), Step::More);
    let mut d = feed_def("ed", "exact");
    d["enabled"] = json!(false);
    d["provider_config"]["url"] = json!(format!("https://{HOST}/other.txt"));
    update_feed(&c, "ed", d).await;
    while job.step().await.unwrap() == Step::More {}
    drop(job);
    let list = run_list(&c, "ed").await;
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(list[1].1, "accepted");
    assert!(open_keys(&c, "ed").contains(&"dns:example.x".to_string()));
    let last = q_i64(
        &c,
        "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND last_json IS NULL",
        "ed",
    )
    .await;
    assert_eq!(last, 1, "the edit's cleared `last` stays cleared");
    // The deletion: the purge waits behind a blocked heavy lane, as it waits for a busy feed.
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    assert_eq!(
        c.state
            .scheduler
            .heavy
            .submit_fn("block", "test", Priority::P0, move || async move {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = release_rx.await;
                Ok(())
            }),
        Submitted::Queued
    );
    let blob = store_blob(&c, "del", format!("{}y.example\n", names("a", 50)).as_bytes()).await;
    let mut job = download_job(&c, "del", blob).await;
    assert_eq!(job.step().await.unwrap(), Step::More);
    let run = q_i64(&c, "SELECT run_id FROM feed_runs_open WHERE feed_id = ?1", "del").await;
    delete_feed(&c, "del").await;
    let mut failed = false;
    for _ in 0..20 {
        match job.step().await {
            Ok(Step::More) => {}
            Ok(Step::Done) => break,
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    drop(job);
    assert!(failed, "the run of a deleted feed isn't stored");
    let rows = common::feeds::stored(&c, "del")
        .iter()
        .filter(|r| r.first_run as i64 == run)
        .count();
    let stored = q_i64(
        &c,
        &format!("SELECT count(*) FROM feed_runs WHERE id = {run} AND ?1 = ?1"),
        "del",
    )
    .await;
    let open = q_i64(
        &c,
        "SELECT count(*) FROM feed_runs_open WHERE feed_id = ?1",
        "del",
    )
    .await;
    assert_eq!((rows, stored, open), (0, 0, 0), "the run left nothing");
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test synchronization channel where peer may already have exited"
    )]
    let _ = release_tx.send(());
}
