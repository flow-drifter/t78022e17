//! What browsing and export show while a run is unfinished (#185): the accepted version, an
//! aggregate feed's dates, nothing of a failed run when a feed is created again, and the format an
//! export declares.

use super::*;

/// #185: while a run is unfinished (stopped before its final transaction, its additions,
/// closures and date changes written to its own segment), the stored entries, browsing and both
/// exports show the feed's accepted version; the same after a crash and after a cancelled run;
/// the run's own version once it finishes; and the next run's after that.
#[tokio::test(flavor = "multi_thread")]
async fn browsing_and_export_show_the_accepted_version_during_a_run() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "v", "name": "V", "provider": "manual", "format": "plain"}),
    )
    .await;
    let r = ui(&c, Method::PUT, "/feeds/v/file")
        .header("content-type", "text/plain")
        .body("a.example\nb.example\nc.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "v").await == 1 && !c.state.feeds.is_busy("v")
    })
    .await;
    let accepted = visible(&c, "v").await;
    assert_eq!(raws(&accepted.0), ["a.example", "b.example", "c.example"]);
    assert_eq!(accepted.3["entries"], 3);
    // a.example goes, b.example is dated earlier, d.example is new.
    let text =
        b"! picket-first-seen: 2019-01-01\nb.example\n! picket-first-seen: none\nc.example\nd.example\n";
    for round in 0..3 {
        let blob = store_blob(&c, "v", text).await;
        let mut job = download_job(&c, "v", blob).await;
        step_to_final(&mut job).await;
        let stored = common::feeds::stored(&c, "v");
        let open: Vec<&str> = stored
            .iter()
            .filter(|r| r.is_open())
            .map(|r| r.raw.as_str())
            .collect();
        let redated = stored
            .iter()
            .filter(|r| r.first_seen_at.starts_with("2019-"))
            .count();
        assert_eq!(
            (open, redated),
            (vec!["a.example", "b.example", "c.example"], 0),
            "round {round}: the unfinished run published nothing"
        );
        assert_eq!(
            visible(&c, "v").await,
            accepted,
            "round {round}: the accepted version during the run"
        );
        match round {
            0 => {
                // A crash: the next start forgets the open run.
                std::mem::forget(job);
                picket_core::feeds::store::forget_open_runs(&c.state.db)
                    .await
                    .unwrap();
            }
            1 => {
                // A cancelled job: its guard forgets the run.
                drop(job);
                wait_until("the run to be forgotten", || async {
                    q_i64(&c, "SELECT count(*) FROM feed_runs_open WHERE feed_id = ?1", "v").await == 0
                })
                .await;
            }
            _ => {
                assert_eq!(job.step().await.unwrap(), Step::Done);
                drop(job);
            }
        }
        if round < 2 {
            assert_eq!(
                visible(&c, "v").await,
                accepted,
                "round {round}: after the run is forgotten"
            );
        }
    }
    let (items, export, file, size) = visible(&c, "v").await;
    assert_eq!(raws(&items), ["b.example", "c.example", "d.example"]);
    assert!(
        items[0]["first_seen_at"]
            .as_str()
            .unwrap()
            .starts_with("2019-01-01")
    );
    assert_eq!(raws(&export["entries"])[0], "b.example", "the earliest first");
    assert!(file.contains("picket-first-seen: 2019-01-01"), "{file}");
    assert!(!file.contains("a.example"), "{file}");
    assert_eq!(size["entries"], 3);
    // The next run starts from the finished one.
    let blob = store_blob(&c, "v", b"c.example\nd.example\ne.example\n").await;
    let mut job = download_job(&c, "v", blob).await;
    step_to_final(&mut job).await;
    assert_eq!(
        raws(&visible(&c, "v").await.0),
        ["b.example", "c.example", "d.example"]
    );
    assert_eq!(job.step().await.unwrap(), Step::Done);
    drop(job);
    assert_eq!(
        raws(&visible(&c, "v").await.0),
        ["c.example", "d.example", "e.example"]
    );
}

/// #185: an `aggregate` feed's run refreshes last-seen and first-seen times and sets dropped
/// marks; unfinished, it shows none of them: the stored entries, browsing and both exports
/// keep the accepted dates until it finishes, also after a cancelled run.
#[tokio::test(flavor = "multi_thread")]
async fn an_aggregate_feeds_unfinished_run_shows_no_new_dates() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "g", "name": "G", "provider": "manual", "format": "plain",
               "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    let r = ui(&c, Method::PUT, "/feeds/g/file")
        .header("content-type", "text/plain")
        .body("a.example\nb.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "g").await == 1 && !c.state.feeds.is_busy("g")
    })
    .await;
    // Dates well before the next run's, so a refresh shows.
    common::feeds::age_entries(&c, "g", "2020-01-01T00:00:00.000000Z").await;
    let accepted = visible(&c, "g").await;
    assert_eq!(raws(&accepted.0), ["a.example", "b.example"]);
    assert!(accepted.0[0]["dropped_at"].is_null());
    let text = b"! picket-first-seen: 2019-01-01\nb.example\n! picket-first-seen: none\nc.example\n";
    for round in 0..2 {
        let blob = store_blob(&c, "g", text).await;
        let mut job = download_job(&c, "g", blob).await;
        step_to_final(&mut job).await;
        let changed = common::feeds::stored(&c, "g")
            .iter()
            .filter(|r| r.dropped_at.is_some() || r.first_seen_at.starts_with("2019-"))
            .count();
        assert_eq!(changed, 0, "round {round}: the unfinished run published no date");
        assert_eq!(
            visible(&c, "g").await,
            accepted,
            "round {round}: the accepted dates during the run"
        );
        if round == 0 {
            drop(job);
            wait_until("the run to be forgotten", || async {
                q_i64(&c, "SELECT count(*) FROM feed_runs_open WHERE feed_id = ?1", "g").await == 0
            })
            .await;
            assert_eq!(visible(&c, "g").await, accepted, "after the run is forgotten");
        } else {
            assert_eq!(job.step().await.unwrap(), Step::Done);
            drop(job);
        }
    }
    let (items, export, _, size) = visible(&c, "g").await;
    assert_eq!(raws(&items), ["a.example", "b.example", "c.example"]);
    assert!(!items[0]["dropped_at"].is_null(), "a.example is dropped");
    assert!(
        items[1]["first_seen_at"]
            .as_str()
            .unwrap()
            .starts_with("2019-01-01")
    );
    assert!(items[1]["last_seen_at"].as_str().unwrap() > "2020-01-02");
    let b = export["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["raw"] == "b.example")
        .unwrap();
    assert_eq!(b["last_seen_at"], items[1]["last_seen_at"]);
    assert_eq!(size["entries"], 3);
}

/// #185: a run that fails because its feed was deleted publishes nothing; the feed created
/// again with the id shows none of the deleted feed's entries while its purge waits, nor the
/// failed run's, and then its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_created_again_shows_nothing_of_a_failed_run_or_a_waiting_purge() {
    use picket_core::scheduler::{Priority, Submitted};
    let c = core_with(None, None).await;
    let def = json!({"id": "w", "name": "W", "provider": "manual", "format": "plain"});
    create_feed(&c, def.clone()).await;
    let r = ui(&c, Method::PUT, "/feeds/w/file")
        .header("content-type", "text/plain")
        .body("a.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "w").await == 1 && !c.state.feeds.is_busy("w")
    })
    .await;
    let blob = store_blob(&c, "w", b"a.example\nb.example\n").await;
    let mut job = download_job(&c, "w", blob).await;
    step_to_final(&mut job).await;
    // The purge waits behind a blocked heavy lane.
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
    delete_feed(&c, "w").await;
    create_feed(&c, def).await;
    assert_eq!(
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "w").await,
        1
    );
    let empty = |v: &(Value, Value, String, Value)| {
        raws(&v.0).is_empty()
            && raws(&v.1["entries"]).is_empty()
            && !v.2.contains(".example")
            && v.3["entries"] == 0
    };
    let during = visible(&c, "w").await;
    assert!(empty(&during), "while the purge waits: {during:?}");
    let mut failed = false;
    for _ in 0..5 {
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
    assert!(failed, "the run of a deleted feed fails");
    let after = visible(&c, "w").await;
    assert!(empty(&after), "after the failed run: {after:?}");
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test synchronization channel where peer may already have exited"
    )]
    let _ = release_tx.send(());
    wait_until("the purge", || async {
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "w").await == 0
            && !c.state.feeds.is_busy("w")
    })
    .await;
    let purged = visible(&c, "w").await;
    assert!(empty(&purged), "after the purge: {purged:?}");
    let r = ui(&c, Method::PUT, "/feeds/w/file")
        .header("content-type", "text/plain")
        .body("z.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the new feed's run", || async {
        runs(&c, "w").await == 1 && !c.state.feeds.is_busy("w")
    })
    .await;
    assert_eq!(raws(&visible(&c, "w").await.0), ["z.example"]);
}

/// #185: between a `format` edit and the run that reads the feed in the new format, an export
/// declares the format its entries were read in, so it imports as the same rules; after the run,
/// the new one.
#[tokio::test(flavor = "multi_thread")]
async fn an_export_before_a_format_edits_run_declares_the_format_read() {
    use picket_core::scheduler::{Priority, Submitted};
    let c = core_with(None, None).await;
    let def = json!({"id": "fx", "name": "FX", "provider": "manual", "format": "plain"});
    create_feed(&c, def.clone()).await;
    let r = ui(&c, Method::PUT, "/feeds/fx/file")
        .header("content-type", "text/plain")
        .body("a.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "fx").await == 1 && !c.state.feeds.is_busy("fx")
    })
    .await;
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
    let mut d = def.clone();
    d["format"] = json!("adblock");
    update_feed(&c, "fx", d).await;
    let (_, export, file, _) = visible(&c, "fx").await;
    assert_eq!(export["feed"]["format"], "plain", "{export}");
    assert!(file.contains("format: plain"), "{file}");
    assert_eq!(raws(&export["entries"]), ["a.example"]);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test synchronization channel where peer may already have exited"
    )]
    let _ = release_tx.send(());
    wait_until("the re-ingest", || async {
        runs(&c, "fx").await == 2 && !c.state.feeds.is_busy("fx")
    })
    .await;
    let (_, export, file, _) = visible(&c, "fx").await;
    assert_eq!(export["feed"]["format"], "adblock", "{export}");
    assert!(file.contains("format: adblock"), "{file}");
}
