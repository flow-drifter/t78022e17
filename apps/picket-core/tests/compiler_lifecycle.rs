//! A bundle build's lifecycle, observed through the compiler's own signals rather than polling
//! or sleeping (#158; bundles.md §2, §7; core.md §9). Each test waits on build events
//! (`compiler.events()`) and idleness (`common::idle`). Time-dependent steps run on a manual
//! clock, so a retry due in five minutes is tested without waiting for it.
//!
//! - publication: a build reports its head, a forced build that changes nothing reports the same
//!   head unpublished, an unforced one reports it was up to date, and a deleted bundle is
//!   retired;
//! - failure and retry: a failed build keeps the previous version and is retried exactly
//!   `RETRY_AFTER` later on the monotonic clock, even across a wall-clock step;
//! - superseded work: requests made while a build runs merge into exactly one more build.

use crate::common;

use common::bundles::*;
use common::wait::next_build;
use common::{Core, idle, settled};
use picket_core::clock::ManualTime;
use picket_core::compiler::{BuildEvent, RETRY_AFTER, Request};
use picket_core::scheduler::Priority;
use reqwest::Method;
use serde_json::json;

/// A settled core with a manual feed `f` and a block bundle `b` over it, built once; returns the
/// head.
async fn with_bundle(c: &Core) -> String {
    settled(c).await;
    manual_feed(c, "f", json!({})).await;
    put_entity(
        c,
        "bundles",
        "b",
        json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}]}),
    )
    .await;
    save_quietly(c, "||a.example^\n").await;
    build(c, "b").await.expect("a head")
}

/// Saves `f` and takes away the build its run asks for (debounced 10 s, real time), so builds in
/// these tests run only when the test asks for one. The run marks the bundle within its heavy
/// job, so the mark is there once the lane is idle.
async fn save_quietly(c: &Core, content: &str) {
    save(c, "f", content).await;
    idle(c).await;
    c.state.feeds.dirty().take("b");
}

fn request(c: &Core, reason: &str, force: bool) {
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "b",
        Request {
            reasons: [reason.to_string()].into(),
            force,
            ..Request::default()
        },
        Priority::P0,
    );
}

async fn column(c: &Core, col: &str) -> Option<String> {
    let sql = format!("SELECT {col} FROM bundle_builds WHERE bundle_id = 'b'");
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&sql, [], |r| r.get(0))?))
        .await
        .unwrap()
}

async fn alert_state(c: &Core, key: &str) -> Option<String> {
    c.state
        .alerts
        .get_by_key(key)
        .await
        .unwrap()
        .map(|a| serde_json::to_value(a.state).unwrap().as_str().unwrap().to_string())
}

/// A build reports the head it committed; the status API and the build row agree with it. A
/// forced build that changes nothing reports the same head and no new version; an unforced one
/// reports that the bundle was up to date. A deleted bundle's compiled state is retired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_reports_its_head_and_a_deleted_bundle_retires() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let h1 = with_bundle(&c).await;

    save_quietly(&c, "||a.example^\n||b.example^\n").await;
    let mut events = c.state.compiler.events();
    request(&c, "test", false);
    let h2 = match next_build(&c, &mut events, "b").await {
        BuildEvent::Built {
            head: Some(h),
            published: true,
            ..
        } => h,
        e => panic!("expected a published version: {e:?}"),
    };
    assert_ne!(h2, h1);
    // Committed before the event.
    assert_eq!(build_row(&c, "b").await.unwrap().1.as_deref(), Some(h2.as_str()));
    idle(&c).await;
    let (_, st) = get(&c, "/bundles/b/status").await;
    assert_eq!(st["status"], "ok", "{st}");
    assert_eq!(st["head"], h2.as_str(), "{st}");
    assert_eq!(st["building"], false, "{st}");

    request(&c, "forced", true);
    assert_eq!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built {
            bundle: "b".into(),
            head: Some(h2.clone()),
            published: false,
        },
        "nothing changed: the same head, not published again"
    );
    // Not forced and nothing changed: the build ends without a version, and says so.
    request(&c, "unforced", false);
    assert_eq!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::UpToDate { bundle: "b".into() }
    );

    let r = ui(&c, Method::DELETE, "/bundles/b")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Retired { bundle: "b".into() }
    );
    assert!(build_row(&c, "b").await.is_none(), "its build row is gone");
}

/// A failed build keeps the previous version, raises `bundle_build_failed` and is retried
/// `RETRY_AFTER` later by the monotonic clock: a wall-clock step back an hour moves neither the
/// retry nor anything but the times recorded. The retry's good build resolves the alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_build_is_retried_after_the_retry_delay() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    let h1 = with_bundle(&c).await;
    save_quietly(&c, "||a.example^\n||b.example^\n").await;
    let mut events = c.state.compiler.events();
    c.state.compiler.fail_next_build("b", "injected failure");
    request(&c, "test", false);
    match next_build(&c, &mut events, "b").await {
        BuildEvent::Failed { error, .. } => assert_eq!(error, "injected failure"),
        e => panic!("expected the injected failure: {e:?}"),
    }
    let failed_at = time.instant();
    assert_eq!(
        build_row(&c, "b").await.unwrap().1.as_deref(),
        Some(h1.as_str()),
        "the previous version stays"
    );
    assert_eq!(column(&c, "status").await.as_deref(), Some("failed"));
    assert_eq!(
        column(&c, "failed_at").await,
        Some(picket_core::util::ts(&time.now())),
        "recorded at the core's clock"
    );
    assert_eq!(alert_state(&c, "bundle_build_failed:b").await.as_deref(), Some("open"));
    assert_eq!(
        c.state.compiler.pending().retrying,
        vec![("b".to_string(), failed_at + RETRY_AFTER)],
        "retried RETRY_AFTER after the failure"
    );

    // The wall clock steps back an hour; the retry stays where the monotonic clock puts it.
    time.step_wall(jiff::SignedDuration::from_hours(-1));
    assert_eq!(
        c.state.compiler.pending().retrying,
        vec![("b".to_string(), failed_at + RETRY_AFTER)]
    );
    time.advance(RETRY_AFTER);
    let h2 = match next_build(&c, &mut events, "b").await {
        BuildEvent::Built {
            head: Some(h),
            published: true,
            ..
        } => h,
        e => panic!("expected the retry to publish: {e:?}"),
    };
    assert_ne!(h2, h1);
    assert_eq!(
        column(&c, "built_at").await,
        Some(picket_core::util::ts(&time.now())),
        "stamped at the core's clock, the step included"
    );
    assert_eq!(
        alert_state(&c, "bundle_build_failed:b").await.as_deref(),
        Some("resolved")
    );
    idle(&c).await;
    assert!(c.state.compiler.pending().retrying.is_empty());
    assert_eq!(time.elapsed(), RETRY_AFTER, "no real time stood in for the delay");
}

/// Requests that arrive while a build runs don't start a second build beside it, and none is
/// lost: they merge and run as exactly one more build once the first ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_during_a_build_merge_into_one_more_build() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let h1 = with_bundle(&c).await;
    save_quietly(&c, "||a.example^\n||b.example^\n").await;

    // Hold the next build at its commit.
    let (at_commit_tx, at_commit) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_commit(Box::pin(async move {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
        let _ = at_commit_tx.send(());
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
        let _ = released.await;
    }));
    let mut events = c.state.compiler.events();
    request(&c, "first", false);
    tokio::time::timeout(common::wait::LIMIT, at_commit)
        .await
        .expect("the build reaches its commit")
        .unwrap();

    // Two more requests while it is held (the heavy lane is held too, so no feed run can come
    // in): neither starts a build.
    request(&c, "second", false);
    request(&c, "third", true);
    let p = c.state.compiler.pending();
    assert_eq!(p.running, vec!["b".to_string()], "{p:?}");
    assert_eq!(p.requested, vec!["b".to_string()], "merged into one request: {p:?}");
    assert!(p.queued.is_empty(), "nothing queued beside the running build: {p:?}");

    release.send(()).unwrap();
    let ha = match next_build(&c, &mut events, "b").await {
        BuildEvent::Built {
            head: Some(h),
            published: true,
            ..
        } => h,
        e => panic!("expected the held build to publish: {e:?}"),
    };
    assert_ne!(ha, h1);
    // The merged request ran (forced, by the third request) and found nothing new.
    assert_eq!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built {
            bundle: "b".into(),
            head: Some(ha.clone()),
            published: false,
        }
    );
    idle(&c).await;
    // Idle means no request is left, so no third build can follow.
    assert!(
        matches!(
            events.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ),
        "exactly one more build"
    );
    assert_eq!(settle(&c, "b").await.as_deref(), Some(ha.as_str()));
}

/// Holds the next build at its commit: resolves once it is there, and lets it go when the
/// returned sender is used (or dropped).
fn hold_next_commit(c: &Core) -> (tokio::sync::oneshot::Receiver<()>, tokio::sync::oneshot::Sender<()>) {
    let (at_commit_tx, at_commit) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_commit(Box::pin(async move {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
        let _ = at_commit_tx.send(());
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
        let _ = released.await;
    }));
    (at_commit, release)
}

async fn reached(at_commit: tokio::sync::oneshot::Receiver<()>) {
    tokio::time::timeout(common::wait::LIMIT, at_commit)
        .await
        .expect("the build reaches its commit")
        .unwrap();
}

/// #168: the definition saved while a build runs is the one the bundle ends at. A feed removed
/// from the bundle and restored while the removal's build waits at its commit: the config watch
/// compares the restored definition with the version before the removal and asks for nothing,
/// so the end of the removal's build asks for one more, and the feed's rules are published
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_reverted_during_a_build_is_built_after_it() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    with_bundle(&c).await;
    manual_feed(&c, "g", json!({})).await;
    save(&c, "g", "||g.example^\n").await;
    let both = json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}, {"feed": "g"}]});
    put_entity(&c, "bundles", "b", both.clone()).await;
    let h1 = settle(&c, "b").await.expect("a head");
    let blocks_g = |head: &str| {
        let (b, pages, _) = load(&c, head);
        decide(&b, &pages, &Q::name("g.example"))
    };
    assert_eq!(blocks_g(&h1), "block");

    let (at_commit, release) = hold_next_commit(&c);
    let mut events = c.state.compiler.events();
    put_entity(
        &c,
        "bundles",
        "b",
        json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}]}),
    )
    .await;
    reached(at_commit).await;
    // Restored while the removal's build waits; the compiler has acted on it.
    put_entity(&c, "bundles", "b", both).await;
    let generation = *c.state.config.subscribe().borrow();
    common::wait::Signals::of(&c.state)
        .until("the compiler to see the restore", || async {
            c.state.compiler.config_seen() >= generation
        })
        .await;
    release.send(()).unwrap();
    let removed = match next_build(&c, &mut events, "b").await {
        BuildEvent::Built {
            head: Some(h),
            published: true,
            ..
        } => h,
        e => panic!("expected the removal to publish: {e:?}"),
    };
    assert_eq!(blocks_g(&removed), "none", "the held build had g removed");
    let restored = match next_build(&c, &mut events, "b").await {
        BuildEvent::Built {
            head: Some(h),
            published: true,
            ..
        } => h,
        e => panic!("expected the restored definition to publish: {e:?}"),
    };
    assert_eq!(blocks_g(&restored), "block");
    assert_eq!(settle(&c, "b").await.as_deref(), Some(restored.as_str()));
}

/// #168: a bundle deleted while its build waits at its commit: the deletion retires it, and the
/// build commits nothing (no build row, keys or alert come back) and retires it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_deleted_during_its_build_leaves_nothing_behind() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    with_bundle(&c).await;
    let (at_commit, release) = hold_next_commit(&c);
    let mut events = c.state.compiler.events();
    request(&c, "forced", true);
    reached(at_commit).await;
    let r = ui(&c, Method::DELETE, "/bundles/b")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Retired { bundle: "b".into() },
        "the deletion retires it"
    );
    release.send(()).unwrap();
    assert_eq!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Retired { bundle: "b".into() },
        "the held build commits nothing"
    );
    idle(&c).await;
    assert!(build_row(&c, "b").await.is_none(), "no build row");
    let keys: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT (SELECT count(*) FROM bundle_store WHERE bundle_id = 'b')
                      + (SELECT count(*) FROM bundle_shards WHERE bundle_id = 'b')",
                [],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .await
        .unwrap()
        + c.state.keys.head_rows("b").unwrap().len() as i64;
    assert_eq!(keys, 0, "no keys or shards");
    assert_eq!(alert_state(&c, "bundle_build_failed:b").await, None);
}

/// #168: a bundle deleted and created again with its id while its build waits at its commit is
/// another bundle (another incarnation): the held build commits nothing over it and retires it,
/// and the new bundle then builds afresh from its own definition, with nothing of the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_created_again_during_a_build_builds_afresh() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    with_bundle(&c).await;
    manual_feed(&c, "g", json!({})).await;
    save(&c, "g", "||g.example^\n").await;
    idle(&c).await;
    let (at_commit, release) = hold_next_commit(&c);
    let mut events = c.state.compiler.events();
    request(&c, "forced", true);
    reached(at_commit).await;
    let r = ui(&c, Method::DELETE, "/bundles/b")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Retired { bundle: "b".into() },
        "the deletion retires it"
    );
    put_entity(
        &c,
        "bundles",
        "b",
        json!({"id": "b", "name": "b", "feeds": [{"feed": "g"}]}),
    )
    .await;
    let generation = *c.state.config.subscribe().borrow();
    common::wait::Signals::of(&c.state)
        .until("the compiler to see the new bundle", || async {
            c.state.compiler.config_seen() >= generation
        })
        .await;
    release.send(()).unwrap();
    assert_eq!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Retired { bundle: "b".into() },
        "the held build commits nothing over the new bundle"
    );
    let head = match next_build(&c, &mut events, "b").await {
        BuildEvent::Built {
            head: Some(h),
            published: true,
            ..
        } => h,
        e => panic!("expected the new bundle to publish: {e:?}"),
    };
    let (b, pages, _) = load(&c, &head);
    assert_eq!(decide(&b, &pages, &Q::name("g.example")), "block");
    assert_eq!(
        decide(&b, &pages, &Q::name("a.example")),
        "none",
        "nothing of the old bundle"
    );
    assert_eq!(settle(&c, "b").await.as_deref(), Some(head.as_str()));
    assert_eq!(alert_state(&c, "bundle_build_failed:b").await, None);
}

/// #168: a build's follow-up that the full heavy queue refuses is left for the sweep, not
/// marked queued: the sweep resubmits it once the queue has room.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follow_up_the_full_queue_refused_is_resubmitted() {
    use picket_core::scheduler::HeavyLane;
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    with_bundle(&c).await;
    let (at_commit, release) = hold_next_commit(&c);
    let mut events = c.state.compiler.events();
    request(&c, "first", true);
    reached(at_commit).await;
    // A request while it runs (its end submits it), and a full queue behind it.
    request(&c, "second", true);
    for i in 0..HeavyLane::CAP {
        c.state
            .scheduler
            .heavy
            .submit_fn("test", &format!("{i}"), Priority::P3, || async { Ok(()) });
    }
    let dropped = c.state.scheduler.heavy.stats().dropped;
    release.send(()).unwrap();
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    let s = c.state.clone();
    // The build's end clears its mark, marks the follow-up queued, submits it and, refused,
    // unmarks it: wait for the end of that, not only the mark.
    common::wait::Signals::of(&s)
        .until("the follow-up to be refused and unmarked", || async {
            let p = s.compiler.pending();
            s.scheduler.heavy.stats().dropped > dropped && p.running.is_empty() && p.queued.is_empty()
        })
        .await;
    let p = c.state.compiler.pending();
    assert!(p.queued.is_empty(), "not marked queued: {p:?}");
    assert_eq!(p.requested, vec!["b".to_string()], "{p:?}");
    // Once the queue drains, the sweep resubmits it.
    common::wait::Signals::of(&s)
        .until("the queue to drain", || async { s.scheduler.heavy.depth() == 0 })
        .await;
    time.advance(std::time::Duration::from_secs(30));
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
}

/// #144 item 17: `is_idle`, `idle`, and `settled` wait across the interval between a config
/// subscriber receiving a change and queuing its work, and `settled` flushes dirty bundles even
/// when a feed ingest marks them right as the heavy lane goes idle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiters_cover_subscriber_reaction_interval_and_dirty_handoff() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    common::wait::park_analysis(&c).await;
    let h1 = with_bundle(&c).await;
    settled(&c).await;

    // Hold the compiler config subscriber after it receives the config change and before it
    // registers the dry run or queues work on the heavy lane.
    let (at_sub_tx, at_sub) = tokio::sync::oneshot::channel::<()>();
    let (release_sub, sub_released) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_dry_run_register(Box::pin(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = at_sub_tx.send(());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = sub_released.await;
    }));

    put_entity(
        &c,
        "bundles",
        "b",
        json!({"id": "b", "name": "b", "feeds": [{"feed": "f", "tier": "cold"}]}),
    )
    .await;
    tokio::time::timeout(common::wait::LIMIT, at_sub)
        .await
        .expect("compiler subscriber reaches dry-run registration pause")
        .unwrap();

    // At this exact point the queues themselves are empty, yet the subscriber has received the
    // generation and has not queued its work or acknowledged it yet.
    assert!(c.state.compiler.idle(), "compiler queue is still empty");
    assert!(c.state.scheduler.heavy.idle(), "heavy lane is still idle");
    assert!(
        !common::wait::is_idle(&c.state),
        "is_idle must stay false while a subscriber is mid-reaction"
    );
    assert!(
        !common::wait::is_settled(&c.state),
        "is_settled must stay false while a subscriber is mid-reaction"
    );

    // Pin the real `settled(&c)` waiter before releasing the subscriber; it must stay pending
    // while the subscriber is held and only resolve after the queued dry run, split build and
    // edge render all finish.
    let mut settled_fut = std::pin::pin!(settled(&c));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut settled_fut)
            .await
            .is_err(),
        "settled() must not return while a subscriber is between receiving a change and queuing work"
    );

    // Also hold the resulting split build at commit so the heavy lane stays busy after the dry
    // run requests the split; concurrently sampling `is_idle` across the subscriber enqueue and
    // acknowledgment must never see `true` before the split build commits.
    let (at_commit, release_commit) = hold_next_commit(&c);
    let stop_sampling = Arc::new(AtomicBool::new(false));
    let saw_false_idle = Arc::new(AtomicBool::new(false));
    let sampler = {
        let st = c.state.clone();
        let stop = Arc::clone(&stop_sampling);
        let bad = Arc::clone(&saw_false_idle);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                if common::wait::is_idle(&st) {
                    bad.store(true, Ordering::Release);
                    break;
                }
            }
        })
    };

    release_sub.send(()).unwrap();
    reached(at_commit).await;
    stop_sampling.store(true, Ordering::Release);
    sampler.join().unwrap();
    assert!(
        !saw_false_idle.load(Ordering::Acquire),
        "is_idle must never return true between subscriber enqueue, acknowledgment, dry run and split build"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut settled_fut)
            .await
            .is_err(),
        "settled() must still wait while the split build is held at commit"
    );

    release_commit.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), settled_fut)
        .await
        .expect("settled() finishes after split build commits");
    assert!(common::wait::is_settled(&c.state));
    let model = c.state.config.model().await.unwrap();
    let spec = picket_core::compiler::spec::Spec::of(model.bundles.get("b").unwrap(), &model);
    let row = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(picket_core::compiler::store::build_row(db, "b")?))
        .await
        .unwrap()
        .expect("bundle built");
    assert_eq!(
        row.definition_hash, spec.def_hash,
        "split build completed before settled() returned"
    );
    assert_ne!(row.head_id.as_deref(), Some(h1.as_str()));

    // Dirty-set hand-off: hold the heavy lane, queue a manual feed save (without waiting for
    // ingest yet, so the ingest job waits behind the barrier and marks `b` dirty right before
    // heavy goes idle), then start `settled(&c)` before releasing the barrier. `settled(&c)` must
    // flush the dirty bundle, build it and wait for edge publish.
    let (_, file) = get(&c, "/feeds/f/file").await;
    let base = file["version"].as_str().map(str::to_string);
    let (h_in_tx, h_in) = tokio::sync::oneshot::channel::<()>();
    let (h_out, h_wait) = tokio::sync::oneshot::channel::<()>();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "hold-before-dirty", Priority::P0, move || async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = h_in_tx.send(());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = h_wait.await;
            Ok(())
        });
    tokio::time::timeout(Duration::from_secs(30), h_in)
        .await
        .expect("heavy barrier running")
        .unwrap();

    use common::FileSave;
    let r = ui(&c, Method::PUT, "/feeds/f/file")
        .base_version(&base)
        .header("content-type", "text/plain")
        .body("||a.example^\n||dirty-settled.example^\n")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    // Wait deterministically for the manual save's ingest job to be admitted behind our barrier
    // before checking `settled()` and releasing the barrier.
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("manual ingest job queued behind barrier", || async {
            c.state
                .scheduler
                .heavy
                .queue_view(Some("feed_ingest"))
                .waiting
                .iter()
                .any(|j| j.target == "f")
        }),
    )
    .await
    .expect("manual feed ingest queued");
    assert!(!common::wait::is_settled(&c.state));
    let mut dirty_settled = std::pin::pin!(settled(&c));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut dirty_settled)
            .await
            .is_err(),
        "settled() must wait while ingest is held behind the heavy-lane barrier"
    );
    h_out.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), dirty_settled)
        .await
        .expect("settled() finishes after dirty flush, build and publish");

    let head = build_row(&c, "b").await.unwrap().1.expect("new head");
    let (bundle, pages, _) = load(&c, &head);
    assert_eq!(
        decide(&bundle, &pages, &Q::name("dirty-settled.example")),
        "block",
        "settled() waited for dirty flush and bundle build"
    );
    assert!(c.state.feeds.dirty().idle());
    assert!(c.state.edges.publisher.idle());
}

/// #144 item 17: `PurgeJob` completes its successful hand-off (`purge_done`, `config.model()`,
/// and `dirty().mark(...)`) while the heavy job is still running, so holding the gap right before
/// `config.model()` / `dirty().mark()` keeps `is_idle`, `is_settled`, and `settled()` waiting
/// continuously through the resulting dirty flush, rebuild, and edge render.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settled_waits_across_purge_handoff_before_dirty_mark() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    common::wait::park_analysis(&c).await;
    let h1 = with_bundle(&c).await;
    settled(&c).await;
    {
        let (bundle, pages, _) = load(&c, &h1);
        assert_eq!(decide(&bundle, &pages, &Q::name("a.example")), "block");
    }

    // Hold `PurgeJob` after `finish()` and `purge_done()` and before `config.model()` /
    // `dirty().mark(...)`.
    let (at_handoff_tx, at_handoff) = tokio::sync::oneshot::channel::<()>();
    let (release_handoff, handoff_released) = tokio::sync::oneshot::channel::<()>();
    c.state.feeds.pause_next_purge_handoff(Box::pin(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = at_handoff_tx.send(());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = handoff_released.await;
    }));

    // Schedule a purge for `f` (as deleting and recreating the feed id with an empty file does).
    let run: i64 = c
        .state
        .db
        .write(|db| {
            let tx = db.transaction()?;
            tx.execute("DELETE FROM manual_files WHERE feed_id = 'f'", [])?;
            picket_core::feeds::purge::schedule_in(&tx, "f")?;
            let run: i64 = tx.query_row("SELECT run_id FROM feed_purges WHERE feed_id = 'f'", [], |r| {
                r.get(0)
            })?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(run)
        })
        .await
        .unwrap();
    c.state.scheduler.heavy.submit(
        Priority::P1,
        Box::new(picket_core::feeds::purge::PurgeJob::new(
            c.state.clone(),
            "f",
            run,
        )),
    );

    tokio::time::timeout(Duration::from_secs(30), at_handoff)
        .await
        .expect("PurgeJob reaches hand-off pause before dirty.mark")
        .unwrap();

    // At this exact point the purge transaction committed and `purge_done` ran, while
    // `dirty.mark` has not run yet and the compiler has no build queued. The heavy lane must
    // still report busy so waiters cannot return early.
    let purges_left: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM feed_purges WHERE feed_id = 'f'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(purges_left, 0, "purge transaction already committed");
    assert!(
        c.state.feeds.dirty().pending().is_empty(),
        "dirty.mark not run yet"
    );
    assert!(c.state.compiler.idle(), "compiler has no build yet");
    assert!(
        !c.state.scheduler.heavy.idle(),
        "heavy lane stays busy across PurgeJob hand-off"
    );
    assert!(!common::wait::is_idle(&c.state));
    assert!(!common::wait::is_settled(&c.state));

    let mut purge_settled = std::pin::pin!(settled(&c));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut purge_settled)
            .await
            .is_err(),
        "settled() must wait across the PurgeJob hand-off before dirty.mark"
    );

    // Hold the rebuild triggered by the purge's dirty mark at commit and continuously sample
    // `is_settled` across releasing the purge hand-off: it must never read true in between.
    let (at_commit, release_commit) = hold_next_commit(&c);
    let stop_sampling = Arc::new(AtomicBool::new(false));
    let saw_false_settled = Arc::new(AtomicBool::new(false));
    let sampler = {
        let st = c.state.clone();
        let stop = Arc::clone(&stop_sampling);
        let bad = Arc::clone(&saw_false_settled);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                if common::wait::is_settled(&st) {
                    bad.store(true, Ordering::Release);
                    break;
                }
            }
        })
    };

    release_handoff.send(()).unwrap();
    // Drive `purge_settled` while waiting for the rebuild to reach commit (since `settled()`
    // flushes the dirty set to start the build immediately instead of waiting 10 s).
    let (commit_reached, settled_early) = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(30), at_commit) => {
            res.expect("rebuild reaches commit").unwrap();
            (true, false)
        }
        () = &mut purge_settled => (false, true),
    };
    stop_sampling.store(true, Ordering::Release);
    sampler.join().unwrap();
    assert!(
        !settled_early && commit_reached,
        "settled() must not return before the purge-triggered rebuild commits"
    );
    assert!(
        !saw_false_settled.load(Ordering::Acquire),
        "is_settled must never read true across PurgeJob -> dirty.mark -> flush -> build hand-off"
    );

    release_commit.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), purge_settled)
        .await
        .expect("settled() finishes after purge rebuild and edge publish");

    let h2 = build_row(&c, "b").await.unwrap().1.expect("rebuilt head");
    assert_ne!(h2, h1, "bundle rebuilt after purge");
    let (bundle, pages, _) = load(&c, &h2);
    assert_eq!(
        decide(&bundle, &pages, &Q::name("a.example")),
        "none",
        "purged feed rules cleared before settled() returned"
    );
    assert!(c.state.feeds.dirty().idle());
    assert!(c.state.edges.publisher.idle());
}
