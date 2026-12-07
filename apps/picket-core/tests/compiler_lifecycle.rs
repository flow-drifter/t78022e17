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

    // Manual-save pre-submission gap + dirty-set hand-off: pause `manual::run` BEFORE
    // `PUT /feeds/f/file` so `manual::run` pauses after `tokio::spawn` and before DB read /
    // `feed_ingest` submission. Start `settled(&c)` during that pre-submission gap while the
    // heavy lane, compiler, dirty set, and edge publisher are all idle; it must wait through
    // ingest admission, ingest completion, dirty flush, bundle build, and edge publish.
    let (_, file) = get(&c, "/feeds/f/file").await;
    let base = file["version"].as_str().map(str::to_string);
    let (at_manual_tx, at_manual) = tokio::sync::oneshot::channel::<()>();
    let (release_manual, manual_released) = tokio::sync::oneshot::channel::<()>();
    c.state.feeds.pause_next_manual_run(Box::pin(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = at_manual_tx.send(());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = manual_released.await;
    }));

    use common::FileSave;
    let r = ui(&c, Method::PUT, "/feeds/f/file")
        .base_version(&base)
        .header("content-type", "text/plain")
        .body("||a.example^\n||dirty-settled.example^\n")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    tokio::time::timeout(Duration::from_secs(30), at_manual)
        .await
        .expect("manual::run paused before DB read and feed_ingest admission")
        .unwrap();

    // At this exact point `manual::run` has not submitted `feed_ingest` yet, so every queue is
    // idle while the spawned submission is in flight. Both `is_idle` and `is_settled` must report
    // false and `settled()` started here must stay pending.
    assert!(c.state.scheduler.heavy.idle(), "heavy lane has no job yet");
    assert!(c.state.compiler.idle(), "compiler has no build yet");
    assert!(c.state.feeds.dirty().idle(), "dirty set is still empty");
    assert!(c.state.edges.publisher.idle(), "publisher is still idle");
    assert!(
        !c.state.feeds.submissions_idle(),
        "in-flight manual::run must be tracked before admission"
    );
    assert!(!common::wait::is_idle(&c.state));
    assert!(!common::wait::is_settled(&c.state));
    let mut dirty_settled = std::pin::pin!(settled(&c));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut dirty_settled)
            .await
            .is_err(),
        "settled() must wait while manual::run is paused before feed_ingest admission"
    );
    release_manual.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), dirty_settled)
        .await
        .expect("settled() finishes after ingest admission, dirty flush, build and publish");

    let head = build_row(&c, "b").await.unwrap().1.expect("new head");
    let (bundle, pages, _) = load(&c, &head);
    assert_eq!(
        decide(&bundle, &pages, &Q::name("dirty-settled.example")),
        "block",
        "settled() waited for manual::run admission, dirty flush and bundle build"
    );
    assert!(c.state.feeds.submissions_idle());
    assert!(c.state.feeds.dirty().idle());
    assert!(c.state.edges.publisher.idle());
}

/// #144 item 17: `PurgeJob` completes its successful hand-off (`purge_done` and
/// `dirty().mark(...)`) while the heavy job is still running, so holding the gap right before
/// `dirty().mark()` keeps `is_idle`, `is_settled`, and `settled()` waiting continuously through
/// the resulting dirty flush, rebuild, and edge render.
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

    // Hold `PurgeJob` after `finish()` and `purge_done()` and before `dirty().mark(...)`.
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

/// #144 item 17: re-enabling a manual feed spawns `manual::run` and acknowledges
/// `feeds.config_seen` before `manual::run` finishes DB reads or submits `feed_ingest`. Both
/// `idle` and `settled` must stay pending across that pre-submission interval (when work is
/// submitted, when there is no saved file, and when `manual::run` errors) and only resolve after
/// the resulting ingest / rebuild / publish completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiters_wait_when_reenabling_manual_feed_before_ingest_admission() {
    use common::FileSave;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    common::wait::park_analysis(&c).await;
    settled(&c).await;

    // 1. Saved-file path: save to a disabled manual feed, then re-enable it while pausing
    // `manual::run` before its DB read / `feed_ingest` submission.
    manual_feed(&c, "f-dis", json!({"enabled": false})).await;
    put_entity(
        &c,
        "bundles",
        "b-dis",
        json!({"id": "b-dis", "name": "b-dis", "feeds": [{"feed": "f-dis"}]}),
    )
    .await;
    settled(&c).await;

    let (_, file) = get(&c, "/feeds/f-dis/file").await;
    let base = file["version"].as_str().map(str::to_string);
    let r = ui(&c, Method::PUT, "/feeds/f-dis/file")
        .base_version(&base)
        .header("content-type", "text/plain")
        .body("||reenabled.example^\n")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    settled(&c).await;
    assert_eq!(
        runs(&c, "f-dis").await,
        0,
        "disabled manual feed does not ingest on save"
    );

    let (at_manual_tx, at_manual) = tokio::sync::oneshot::channel::<()>();
    let (release_manual, manual_released) = tokio::sync::oneshot::channel::<()>();
    c.state.feeds.pause_next_manual_run(Box::pin(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = at_manual_tx.send(());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = manual_released.await;
    }));

    manual_feed(&c, "f-dis", json!({"enabled": true})).await;
    let generation = *c.state.config.subscribe().borrow();

    tokio::time::timeout(Duration::from_secs(30), at_manual)
        .await
        .expect("re-enabled manual::run paused before DB read and admission")
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("all subscribers saw re-enable generation", || async {
            c.state.compiler.config_seen() >= generation
                && c.state.feeds.config_seen().get() >= generation
                && c.state.edges.config_seen.get() >= generation
                && c.state.compiler.idle()
                && c.state.scheduler.heavy.idle()
                && c.state.feeds.dirty().idle()
                && c.state.edges.publisher.idle()
        }),
    )
    .await
    .expect("subscribers acknowledged re-enable while manual::run is still paused");

    // Exact gap: all three config_seen counters have caught up and every queue is idle, while
    // `manual::run` has not admitted `feed_ingest` yet.
    assert!(c.state.feeds.config_seen().get() >= generation);
    assert!(c.state.compiler.idle());
    assert!(c.state.scheduler.heavy.idle());
    assert!(c.state.feeds.dirty().idle());
    assert!(c.state.edges.publisher.idle());
    assert!(!c.state.feeds.submissions_idle());
    assert!(!common::wait::is_idle(&c.state));
    assert!(!common::wait::is_settled(&c.state));

    let mut idle_fut = std::pin::pin!(idle(&c));
    let mut settled_fut = std::pin::pin!(settled(&c));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut idle_fut)
            .await
            .is_err(),
        "idle() must stay pending during the manual re-enable pre-submission gap"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut settled_fut)
            .await
            .is_err(),
        "settled() must stay pending during the manual re-enable pre-submission gap"
    );

    // Pause dirty-set auto-debounce so `b-dis` stays in `Dirty::pending` while `idle_fut`
    // resolves instead of auto-dispatching to the commit barrier behind `idle_fut`'s back;
    // `settled_fut` explicitly flushes the dirty bundle right afterward.
    c.state.feeds.dirty().set_debounce_paused(true);

    // Hold the rebuild triggered by the ingested file at commit and continuously sample
    // `is_settled` across releasing `manual::run`: it must never read true before commit.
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

    release_manual.send(()).unwrap();
    // `idle()` started during the gap must wait until `feed_ingest` is admitted and completes.
    tokio::time::timeout(Duration::from_secs(30), &mut idle_fut)
        .await
        .expect("idle() finishes after re-enabled manual ingest completes");
    assert_eq!(
        runs(&c, "f-dis").await,
        1,
        "idle() waited for the re-enabled manual feed's ingest run"
    );
    assert!(
        !c.state.feeds.dirty().idle(),
        "ingested manual feed marked dependent bundle dirty"
    );
    assert!(!common::wait::is_settled(&c.state));

    // Drive `settled()` (also started during the gap) so it flushes the dirty bundle and waits
    // until the rebuild commits and publishes.
    let (commit_reached, settled_early) = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(30), at_commit) => {
            res.expect("re-enabled bundle rebuild reaches commit").unwrap();
            (true, false)
        }
        () = &mut settled_fut => (false, true),
    };
    stop_sampling.store(true, Ordering::Release);
    sampler.join().unwrap();
    assert!(
        !settled_early && commit_reached,
        "settled() must not return before the re-enabled feed's rebuild commits"
    );
    assert!(
        !saw_false_settled.load(Ordering::Acquire),
        "is_settled must never read true across manual::run -> ingest -> dirty -> build hand-off"
    );

    c.state.feeds.dirty().set_debounce_paused(false);
    release_commit.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), settled_fut)
        .await
        .expect("settled() finishes after rebuild commits and edge publishes");

    let head = build_row(&c, "b-dis").await.unwrap().1.expect("rebuilt head");
    let (bundle, pages, _) = load(&c, &head);
    assert_eq!(
        decide(&bundle, &pages, &Q::name("reenabled.example")),
        "block",
        "re-enabled manual feed rules compiled before settled() returned"
    );
    assert!(c.state.feeds.submissions_idle());
    assert!(c.state.feeds.dirty().idle());
    assert!(c.state.edges.publisher.idle());

    // 2. No-work path: re-enabling a manual feed with no saved file holds waiters until
    // `manual::run` finishes and then releases cleanly without leaking the submission counter.
    manual_feed(&c, "f-empty", json!({"enabled": false})).await;
    settled(&c).await;
    let (at_empty_tx, at_empty) = tokio::sync::oneshot::channel::<()>();
    let (release_empty, empty_released) = tokio::sync::oneshot::channel::<()>();
    c.state.feeds.pause_next_manual_run(Box::pin(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = at_empty_tx.send(());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = empty_released.await;
    }));
    manual_feed(&c, "f-empty", json!({"enabled": true})).await;
    let gen_empty = *c.state.config.subscribe().borrow();
    tokio::time::timeout(Duration::from_secs(30), at_empty)
        .await
        .expect("no-work manual::run paused")
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("subscribers saw empty re-enable", || async {
            c.state.compiler.config_seen() >= gen_empty
                && c.state.feeds.config_seen().get() >= gen_empty
                && c.state.edges.config_seen.get() >= gen_empty
                && c.state.compiler.idle()
                && c.state.scheduler.heavy.idle()
                && c.state.feeds.dirty().idle()
                && c.state.edges.publisher.idle()
        }),
    )
    .await
    .expect("subscribers acknowledged empty re-enable");
    assert!(!c.state.feeds.submissions_idle());
    assert!(!common::wait::is_idle(&c.state));
    let mut empty_idle = std::pin::pin!(idle(&c));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut empty_idle)
            .await
            .is_err(),
        "idle() waits during no-work manual::run"
    );
    release_empty.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), empty_idle)
        .await
        .expect("idle() completes after no-work manual::run returns");
    tokio::time::timeout(Duration::from_secs(30), settled(&c))
        .await
        .expect("settled() completes after no-work manual::run returns");
    assert!(c.state.feeds.submissions_idle());
    assert!(!c.state.feeds.is_busy("f-empty"));
    assert_eq!(runs(&c, "f-empty").await, 0);

    // 3. Error path: if `manual::run` fails its DB read, the guard still drops and frees waiters.
    manual_feed(&c, "f-err", json!({"enabled": false})).await;
    settled(&c).await;
    let (at_err_tx, at_err) = tokio::sync::oneshot::channel::<()>();
    let (release_err, err_released) = tokio::sync::oneshot::channel::<()>();
    c.state.feeds.pause_next_manual_run(Box::pin(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = at_err_tx.send(());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = err_released.await;
    }));
    manual_feed(&c, "f-err", json!({"enabled": true})).await;
    let gen_err = *c.state.config.subscribe().borrow();
    tokio::time::timeout(Duration::from_secs(30), at_err)
        .await
        .expect("error-path manual::run paused")
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("subscribers saw error-path re-enable", || async {
            c.state.compiler.config_seen() >= gen_err
                && c.state.feeds.config_seen().get() >= gen_err
                && c.state.edges.config_seen.get() >= gen_err
                && c.state.compiler.idle()
                && c.state.scheduler.heavy.idle()
                && c.state.feeds.dirty().idle()
                && c.state.edges.publisher.idle()
        }),
    )
    .await
    .expect("subscribers acknowledged error-path re-enable");
    c.state
        .db
        .write(|db| {
            db.execute_batch("ALTER TABLE manual_files RENAME TO manual_files_hidden")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let mut err_idle = std::pin::pin!(idle(&c));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut err_idle)
            .await
            .is_err(),
        "idle() waits while error-path manual::run is paused"
    );
    release_err.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), err_idle)
        .await
        .expect("idle() completes after manual::run errors");
    tokio::time::timeout(Duration::from_secs(30), settled(&c))
        .await
        .expect("settled() completes after manual::run errors");
    c.state
        .db
        .write(|db| {
            db.execute_batch("ALTER TABLE manual_files_hidden RENAME TO manual_files")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert!(c.state.feeds.submissions_idle());
    assert!(!c.state.feeds.is_busy("f-err"));
}

/// #144 item 17: `PurgeJob` looks up dependent bundles inside the purge transaction before
/// committing, so a lookup error rolls back the purge, keeps `feed_purges`, `feed_runs`, and
/// `feed_run_ids` intact, leaves the feed id busy for retry, and never drops dependent rebuilds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_purge_bundle_lookup_preserves_retry_state_and_feed_busy() {
    use std::time::Duration;

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    common::wait::park_analysis(&c).await;
    let h1 = with_bundle(&c).await;
    settled(&c).await;
    {
        let (bundle, pages, _) = load(&c, &h1);
        assert_eq!(decide(&bundle, &pages, &Q::name("a.example")), "block");
    }

    // Schedule a purge for `f` while the core is completely idle, break `store::bundles_of`
    // inside `PurgeJob::finish` by hiding `bundle_feeds`, and queue the purge directly without
    // triggering a config notification or holding a competing P0 barrier on the heavy lane.
    // Gate the scheduled retry task deterministically so the sleeping-state assertions run before
    // `bundle_feeds` is restored and the exact original retry is released.
    let (at_retry_tx, at_retry_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_retry_tx, release_retry_rx) = tokio::sync::oneshot::channel::<()>();
    c.state.feeds.pause_next_purge_retry(Box::pin(async move {
        at_retry_tx.send(()).ok();
        release_retry_rx.await.ok();
    }));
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
            db.execute_batch("ALTER TABLE bundle_feeds RENAME TO bundle_feeds_hidden")?;
            Ok::<_, anyhow::Error>(run)
        })
        .await
        .unwrap();

    let failed_before = c.state.scheduler.heavy.stats().failed;
    c.state.feeds.queue_pending_purge(&c.state, "f", run);
    assert!(c.state.feeds.is_busy("f"), "feed id held busy by pending purge");

    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("failed purge completes and lane goes idle", || async {
            c.state.scheduler.heavy.stats().failed > failed_before && c.state.scheduler.heavy.idle()
        }),
    )
    .await
    .expect("PurgeJob failed on bundle_feeds lookup");
    tokio::time::timeout(Duration::from_secs(15), at_retry_rx)
        .await
        .expect("purge retry task entered wait")
        .expect("retry gate sender alive");

    // Failed lookup must have rolled back the transaction, preserved the durable retry record,
    // kept `f` busy, and emitted no premature dirty mark.
    let (purges_left, runs_left, run_id_left): (i64, i64, i64) = c
        .state
        .db
        .read(move |db| {
            let p: i64 = db.query_row(
                "SELECT count(*) FROM feed_purges WHERE feed_id = 'f' AND run_id = ?1",
                [run],
                |r| r.get(0),
            )?;
            let r: i64 = db.query_row(
                "SELECT count(*) FROM feed_runs WHERE feed_id = 'f' AND id < ?1",
                [run],
                |r| r.get(0),
            )?;
            let id: i64 = db.query_row("SELECT count(*) FROM feed_run_ids WHERE id = ?1", [run], |r| {
                r.get(0)
            })?;
            Ok::<_, anyhow::Error>((p, r, id))
        })
        .await
        .unwrap();
    assert_eq!(
        purges_left, 1,
        "durable feed_purges retry record preserved on lookup error"
    );
    assert!(runs_left >= 1, "feed_runs rolled back rather than tombstoned");
    assert_eq!(run_id_left, 1, "feed_run_ids row preserved for retry");
    assert!(
        c.state.feeds.is_busy("f"),
        "feed id stays busy while failed purge awaits retry"
    );
    assert!(
        !c.state.feeds.submissions_idle(),
        "failed purge retry wait must keep feed submissions non-idle"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(120), common::wait::idle(&c))
            .await
            .is_err(),
        "wait::idle must not return idle while a failed purge awaits its retry"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(120), settled(&c))
            .await
            .is_err(),
        "wait::settled must not return idle while a failed purge awaits its retry"
    );
    assert!(
        c.state.feeds.dirty().pending().is_empty(),
        "failed purge must not mark bundles dirty before committing"
    );
    assert_eq!(
        build_row(&c, "b").await.unwrap().1.as_deref(),
        Some(h1.as_str()),
        "bundle head unchanged while purge has not succeeded"
    );

    // Restore `bundle_feeds` and release the original scheduled retry task so it requeues
    // `PurgeJob` automatically, verifying the purge commits, frees `f`, and rebuilds `b` without
    // `a.example`.
    c.state
        .db
        .write(|db| {
            db.execute_batch("ALTER TABLE bundle_feeds_hidden RENAME TO bundle_feeds")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    release_retry_tx.send(()).expect("retry task still waiting on gate");
    tokio::time::timeout(Duration::from_secs(15), settled(&c))
        .await
        .expect("settled() finishes after scheduled purge retry succeeds and rebuilds dependent bundle");

    let purges_after: i64 = c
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
    assert_eq!(purges_after, 0, "retry committed and cleared feed_purges");
    assert!(
        !c.state.feeds.is_busy("f"),
        "feed id released after retry succeeds"
    );
    let h2 = build_row(&c, "b")
        .await
        .unwrap()
        .1
        .expect("rebuilt head after retry");
    assert_ne!(h2, h1, "dependent bundle rebuilt after purge retry");
    {
        let (bundle, pages, _) = load(&c, &h2);
        assert_eq!(decide(&bundle, &pages, &Q::name("a.example")), "none");
    }

    // Feed id reuse works cleanly after the recovered purge.
    save(&c, "f", "||reused.example^\n").await;
    tokio::time::timeout(Duration::from_secs(30), settled(&c))
        .await
        .expect("settled() finishes after feed id reuse");
    let h3 = build_row(&c, "b").await.unwrap().1.expect("head after reuse");
    assert_ne!(h3, h2);
    let (bundle, pages, _) = load(&c, &h3);
    assert_eq!(decide(&bundle, &pages, &Q::name("reused.example")), "block");
    assert_eq!(decide(&bundle, &pages, &Q::name("a.example")), "none");

    // Also verify shutdown clears an armed 60s purge retry promptly without stranding waiters.
    c.state
        .feeds
        .set_purge_retry_delay(Duration::from_secs(60));
    let run2: i64 = c
        .state
        .db
        .write(|db| {
            let tx = db.transaction()?;
            picket_core::feeds::purge::schedule_in(&tx, "f")?;
            let r: i64 = tx.query_row("SELECT run_id FROM feed_purges WHERE feed_id = 'f'", [], |row| {
                row.get(0)
            })?;
            tx.commit()?;
            db.execute_batch("ALTER TABLE bundle_feeds RENAME TO bundle_feeds_hidden")?;
            Ok::<_, anyhow::Error>(r)
        })
        .await
        .unwrap();
    let failed_before_shutdown = c.state.scheduler.heavy.stats().failed;
    c.state.feeds.queue_pending_purge(&c.state, "f", run2);
    tokio::time::timeout(
        Duration::from_secs(10),
        common::wait::Signals::of(&c.state).until("second failed purge enters retry wait", || async {
            c.state.scheduler.heavy.stats().failed > failed_before_shutdown && c.state.scheduler.heavy.idle()
        }),
    )
    .await
    .expect("second PurgeJob fails into 60s retry");
    assert!(!c.state.feeds.submissions_idle());
    c.state.shutdown.cancel();
    tokio::time::timeout(
        Duration::from_secs(5),
        common::wait::Signals::of(&c.state).until("shutdown clears purge retry wait", || async {
            c.state.feeds.submissions_idle() && !c.state.feeds.is_busy("f")
        }),
    )
    .await
    .expect("shutdown cancels armed 60s purge retry promptly");
}

/// #144 item 17: a config edit that records `pending_reingest` while a provider check holds the
/// feed must keep `is_idle`, `is_settled`, `idle()`, and `settled()` waiting while the check
/// runs, across hand-off into the re-ingest and bundle rebuild, and release cleanly on no-work
/// and shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiters_wait_for_pending_reingest_while_provider_check_holds_feed() {
    use picket_core::modules::download::testkit::{Reply, ReplyBody, Seen, TestServer};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;

    const HOST: &str = "lists.example";

    type CheckGate = Arc<Mutex<Option<(Arc<Notify>, CancellationToken)>>>;
    let gate: CheckGate = Arc::default();
    let gate_srv = Arc::clone(&gate);
    let srv = TestServer::start(&[HOST], move |_seen: &Seen| {
        if let Some((hit, release)) = gate_srv.lock().unwrap().take() {
            hit.notify_one();
            return Reply {
                status: 200,
                headers: vec![("content-type".into(), "text/plain".into())],
                body: ReplyBody::Gated {
                    chunk: bytes::Bytes::from_static(b"a.example\n"),
                    release,
                },
            };
        }
        Reply::ok("a.example\n")
    })
    .await;

    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: srv.http_options(),
            ..Default::default()
        },
    )
    .await;
    common::wait::park_analysis(&c).await;
    settled(&c).await;

    let feed_def = |domains_as: &str| {
        json!({
            "id": "f-prov",
            "name": "Provider Feed",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/list.txt")},
            "format": "plain",
            "format_options": {"domains_as": domains_as},
            "update_gates": {"max_change_ratio": 0.5, "min_change_allowance": 5, "confirm_after": "1h"}
        })
    };
    common::feeds::create_feed(&c, feed_def("exact")).await;
    put_entity(
        &c,
        "bundles",
        "b-prov",
        json!({"id": "b-prov", "name": "b-prov", "feeds": [{"feed": "f-prov"}]}),
    )
    .await;
    common::feeds::wait_until("initial provider run stored", || async {
        runs(&c, "f-prov").await >= 1
            && !c.state.feeds.is_busy("f-prov")
            && !c.state.feeds.is_checking("f-prov")
    })
    .await;
    settled(&c).await;
    {
        let h = build_row(&c, "b-prov").await.unwrap().1.expect("initial head");
        let (bundle, pages, _) = load(&c, &h);
        assert_eq!(decide(&bundle, &pages, &Q::name("a.example")), "block");
        assert_eq!(decide(&bundle, &pages, &Q::name("sub.a.example")), "none");
    }

    let start_gated_check = || {
        let c = &c;
        let gate = Arc::clone(&gate);
        async move {
            let hit = Arc::new(Notify::new());
            let release = CancellationToken::new();
            *gate.lock().unwrap() = Some((Arc::clone(&hit), release.clone()));
            let body = common::feeds::check_provider(c, "f-prov").await;
            assert_eq!(body["result"], "started", "{body}");
            tokio::time::timeout(Duration::from_secs(30), hit.notified())
                .await
                .expect("provider check reached gated HTTP response");
            assert!(c.state.feeds.is_busy("f-prov"), "provider check holds feed busy");
            assert!(
                c.state.scheduler.heavy.idle(),
                "provider check is not on heavy lane"
            );
            release
        }
    };

    // 1. Admitted re-ingest path: edit `domains_as` while provider check holds `f-prov`.
    let release_check = start_gated_check().await;
    common::feeds::update_feed(&c, "f-prov", feed_def("subdomains")).await;
    let generation = *c.state.config.subscribe().borrow();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("subscribers saw reingest edit", || async {
            c.state.compiler.config_seen() >= generation
                && c.state.feeds.config_seen().get() >= generation
                && c.state.edges.config_seen.get() >= generation
                && c.state.compiler.idle()
                && c.state.scheduler.heavy.idle()
                && c.state.feeds.dirty().idle()
                && c.state.edges.publisher.idle()
        }),
    )
    .await
    .expect("subscribers acknowledged config edit while provider check holds feed");

    // Exact obligation gap: config_seen caught up and every queue is idle, yet `pending_reingest`
    // waits on the held feed. Both `idle` and `settled` must stay pending.
    assert!(c.state.feeds.is_busy("f-prov"));
    assert!(!c.state.feeds.submissions_idle());
    assert!(!common::wait::is_idle(&c.state));
    assert!(!common::wait::is_settled(&c.state));

    let mut idle_fut = std::pin::pin!(idle(&c));
    let mut settled_fut = std::pin::pin!(settled(&c));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut idle_fut)
            .await
            .is_err(),
        "idle() must wait while pending_reingest waits for provider check to release feed"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut settled_fut)
            .await
            .is_err(),
        "settled() must wait while pending_reingest waits for provider check to release feed"
    );

    // Pause dirty debounce so `b-prov` waits for `settled_fut` to flush rather than racing into
    // the commit barrier while `idle_fut` is completing.
    c.state.feeds.dirty().set_debounce_paused(true);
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

    release_check.cancel();
    tokio::time::timeout(Duration::from_secs(30), &mut idle_fut)
        .await
        .expect("idle() completes after provider check releases and re-ingest finishes");
    let reingest_runs: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM feed_runs WHERE feed_id = 'f-prov' AND kind = 'reingest' AND status = 'accepted'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(reingest_runs, 1, "idle() waited until pending_reingest completed");
    assert!(!c.state.feeds.dirty().idle());
    assert!(!common::wait::is_settled(&c.state));

    let (commit_reached, settled_early) = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(30), at_commit) => {
            res.expect("reingest-triggered bundle rebuild reaches commit").unwrap();
            (true, false)
        }
        () = &mut settled_fut => (false, true),
    };
    stop_sampling.store(true, Ordering::Release);
    sampler.join().unwrap();
    assert!(
        !settled_early && commit_reached,
        "settled() must wait across pending_reingest -> rebuild commit"
    );
    assert!(
        !saw_false_settled.load(Ordering::Acquire),
        "is_settled must never read true across provider check -> release -> reingest -> build"
    );

    c.state.feeds.dirty().set_debounce_paused(false);
    release_commit.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), settled_fut)
        .await
        .expect("settled() completes after rebuild commits and publishes");
    {
        let h = build_row(&c, "b-prov").await.unwrap().1.expect("rebuilt head");
        let (bundle, pages, _) = load(&c, &h);
        assert_eq!(decide(&bundle, &pages, &Q::name("sub.a.example")), "block");
    }
    assert!(c.state.feeds.submissions_idle());
    common::feeds::wait_until("provider check task finished", || async {
        !c.state.feeds.is_checking("f-prov")
    })
    .await;

    // 2. No-work path: edit `domains_as` to `"exact"` (recording `pending_reingest`) and revert to
    // `"subdomains"` while the provider check still holds the feed, so release finds no reingest
    // needed and drops the obligation cleanly.
    let release_noop = start_gated_check().await;
    common::feeds::update_feed(&c, "f-prov", feed_def("exact")).await;
    let gen_edit = *c.state.config.subscribe().borrow();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("feed saw the edit before its revert", || async {
            c.state.feeds.config_seen().get() >= gen_edit && !c.state.feeds.submissions_idle()
        }),
    )
    .await
    .expect("feed recorded the reingest obligation while the provider check is held");
    common::feeds::update_feed(&c, "f-prov", feed_def("subdomains")).await;
    let gen_noop = *c.state.config.subscribe().borrow();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("subscribers saw reverted edit", || async {
            c.state.compiler.config_seen() >= gen_noop
                && c.state.feeds.config_seen().get() >= gen_noop
                && c.state.edges.config_seen.get() >= gen_noop
                && c.state.compiler.idle()
                && c.state.scheduler.heavy.idle()
        }),
    )
    .await
    .expect("subscribers saw reverted edit while held");
    assert!(!c.state.feeds.submissions_idle());
    let mut noop_idle = std::pin::pin!(idle(&c));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut noop_idle)
            .await
            .is_err(),
        "idle() waits while no-work pending_reingest awaits check release"
    );
    release_noop.cancel();
    tokio::time::timeout(Duration::from_secs(30), noop_idle)
        .await
        .expect("idle() resolves after no-work pending_reingest finishes");
    tokio::time::timeout(Duration::from_secs(30), settled(&c))
        .await
        .expect("settled() resolves after no-work pending_reingest finishes");
    assert!(c.state.feeds.submissions_idle());
    common::feeds::wait_until("no-work provider check finished", || async {
        !c.state.feeds.is_checking("f-prov")
    })
    .await;

    // 3. Shutdown path: record `pending_reingest` while provider check holds `f-prov`, then cancel
    // shutdown and close the heavy lane without releasing the HTTP gate; `check::run` cancels via
    // `state.shutdown`, `Held` releases `f-prov`, and the pending obligation drains cleanly.
    let held_until_shutdown = start_gated_check().await;
    common::feeds::update_feed(&c, "f-prov", feed_def("exact")).await;
    let gen_stop = *c.state.config.subscribe().borrow();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("subscribers saw pre-shutdown edit", || async {
            c.state.feeds.config_seen().get() >= gen_stop
        }),
    )
    .await
    .expect("feeds subscriber recorded pending_reingest before shutdown");
    assert!(!c.state.feeds.submissions_idle());

    c.state.shutdown.cancel();
    c.state.scheduler.heavy.close();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("pending_reingest drains on shutdown", || async {
            c.state.feeds.submissions_idle() && c.state.scheduler.heavy.idle()
        }),
    )
    .await
    .expect("pending_reingest obligation cleared cleanly on shutdown");
    held_until_shutdown.cancel();
}

/// #144 item 17: the compiler's `on_damage` callback spawns a task to call `damaged_key_set`.
/// `Compiler::idle`, `is_idle`, `is_settled`, `idle()`, and `settled()` must stay non-idle from
/// spawn until the rebuild request is admitted and completes, and clear cleanly on shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiters_wait_for_compiler_key_damage_callback_until_rebuild_admission() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    common::wait::park_analysis(&c).await;
    let _h1 = with_bundle(&c).await;
    settled(&c).await;

    let (at_damage_tx, at_damage) = tokio::sync::oneshot::channel::<()>();
    let (release_damage, damage_released) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_damage_callback(Box::pin(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = at_damage_tx.send(());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = damage_released.await;
    }));

    assert!(c.state.keys.registry().mark_damaged("b", "test damage"));
    tokio::time::timeout(Duration::from_secs(30), at_damage)
        .await
        .expect("on_damage callback paused before rebuild request")
        .unwrap();

    // Heavy lane and compiler request maps are still empty, yet the spawned callback is in flight.
    let pending = c.state.compiler.pending();
    assert!(pending.running.is_empty() && pending.queued.is_empty() && pending.requested.is_empty());
    assert!(c.state.scheduler.heavy.idle());
    assert!(!c.state.compiler.idle());
    assert!(!common::wait::is_idle(&c.state));
    assert!(!common::wait::is_settled(&c.state));

    let mut idle_fut = std::pin::pin!(idle(&c));
    let mut settled_fut = std::pin::pin!(settled(&c));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut idle_fut)
            .await
            .is_err(),
        "idle() must stay pending while on_damage callback awaits rebuild admission"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut settled_fut)
            .await
            .is_err(),
        "settled() must stay pending while on_damage callback awaits rebuild admission"
    );

    let (at_commit, release_commit) = hold_next_commit(&c);
    let stop_sampling = Arc::new(AtomicBool::new(false));
    let saw_false_idle = Arc::new(AtomicBool::new(false));
    let sampler = {
        let st = c.state.clone();
        let stop = Arc::clone(&stop_sampling);
        let bad = Arc::clone(&saw_false_idle);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                if common::wait::is_idle(&st) || common::wait::is_settled(&st) {
                    bad.store(true, Ordering::Release);
                    break;
                }
            }
        })
    };

    release_damage.send(()).unwrap();
    let (commit_reached, returned_early) = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(30), at_commit) => {
            res.expect("damage-triggered full rebuild reaches commit").unwrap();
            (true, false)
        }
        () = &mut idle_fut => (false, true),
        () = &mut settled_fut => (false, true),
    };
    stop_sampling.store(true, Ordering::Release);
    sampler.join().unwrap();
    assert!(
        !returned_early && commit_reached,
        "neither idle() nor settled() may return before the damage-triggered rebuild commits"
    );
    assert!(
        !saw_false_idle.load(Ordering::Acquire),
        "is_idle/is_settled must never read true across on_damage -> request -> build commit"
    );

    release_commit.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), idle_fut)
        .await
        .expect("idle() completes after damage rebuild commits");
    tokio::time::timeout(Duration::from_secs(30), settled_fut)
        .await
        .expect("settled() completes after damage rebuild commits and publishes");
    assert!(
        !c.state.keys.registry().is_damaged("b"),
        "full rebuild cleared damage"
    );
    assert!(c.state.compiler.idle());

    // Shutdown path: if the heavy lane closes while an `on_damage` callback is in flight,
    // releasing it must neither leak `pending_damage` nor wedge `Compiler::idle` with an
    // undrainable request.
    let (at_stop_tx, at_stop) = tokio::sync::oneshot::channel::<()>();
    let (release_stop, stop_released) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_damage_callback(Box::pin(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = at_stop_tx.send(());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = stop_released.await;
    }));
    assert!(c.state.keys.registry().mark_damaged("b", "shutdown test damage"));
    tokio::time::timeout(Duration::from_secs(30), at_stop)
        .await
        .expect("shutdown on_damage callback paused")
        .unwrap();
    assert!(!c.state.compiler.idle());

    c.state.shutdown.cancel();
    c.state.scheduler.heavy.close();
    release_stop.send(()).unwrap();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("compiler damage callback drains on shutdown", || async {
            c.state.compiler.idle() && c.state.scheduler.heavy.idle()
        }),
    )
    .await
    .expect("Compiler::idle clears cleanly when on_damage finishes during shutdown");
}

/// #144 item 17: `Feeds::release` chooses the next deferred obligation and updates `busy` and
/// queued admin accepts (`running: false -> true`) atomically under one lock, so no observer can
/// see `busy == false`, `accept_pending == None`, `is_idle`, or `is_settled` across hand-off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_hands_off_pending_accept_atomically_without_free_gap() {
    use picket_core::modules::download::testkit::{Reply, ReplyBody, Seen, TestServer};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;

    const HOST: &str = "lists.example";
    let names =
        |prefix: &str, n: usize| -> String { (0..n).map(|i| format!("{prefix}{i}.example\n")).collect() };

    type CheckGate = Arc<Mutex<Option<(Arc<Notify>, CancellationToken)>>>;
    let body = Arc::new(Mutex::new(names("a", 50)));
    let gate: CheckGate = Arc::default();
    let body_srv = Arc::clone(&body);
    let gate_srv = Arc::clone(&gate);
    let srv = TestServer::start(&[HOST], move |_seen: &Seen| {
        let text = body_srv.lock().unwrap().clone();
        if let Some((hit, release)) = gate_srv.lock().unwrap().take() {
            hit.notify_one();
            return Reply {
                status: 200,
                headers: vec![("content-type".into(), "text/plain".into())],
                body: ReplyBody::Gated {
                    chunk: bytes::Bytes::from(text),
                    release,
                },
            };
        }
        Reply::ok(text)
    })
    .await;

    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: srv.http_options(),
            ..Default::default()
        },
    )
    .await;
    common::wait::park_analysis(&c).await;
    settled(&c).await;

    common::feeds::create_feed(
        &c,
        json!({
            "id": "f-acc",
            "name": "Accept Feed",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/acc.txt")},
            "format": "plain",
            "update_gates": {"max_change_ratio": 0.1, "min_change_allowance": 2, "confirm_after": "1h"}
        }),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "b-acc",
        json!({"id": "b-acc", "name": "b-acc", "feeds": [{"feed": "f-acc"}]}),
    )
    .await;
    common::feeds::wait_until("initial provider run stored", || async {
        runs(&c, "f-acc").await >= 1 && !c.state.feeds.is_busy("f-acc") && !c.state.feeds.is_checking("f-acc")
    })
    .await;
    settled(&c).await;

    // Trigger a large change so run #2 ends `held`.
    *body.lock().unwrap() = names("b", 50);
    common::feeds::check_now(&c, "f-acc").await;
    settled(&c).await;
    let (_, runs_json) = get(&c, "/feeds/f-acc/runs?limit=1").await;
    let held = runs_json["items"][0].clone();
    assert_eq!(held["status"], "held", "{held}");
    let held_id = held["id"].as_i64().unwrap();
    let held_blob = held["blob"].as_str().unwrap().to_string();

    // Hold `f-acc` busy with a gated provider check returning the same held body (within
    // `confirm_after`, so releasing the gate submits no ingest job and drops `Held` -> `release`).
    let hit = Arc::new(Notify::new());
    let release_check = CancellationToken::new();
    *gate.lock().unwrap() = Some((Arc::clone(&hit), release_check.clone()));
    let chk = common::feeds::check_provider(&c, "f-acc").await;
    assert_eq!(chk["result"], "started", "{chk}");
    tokio::time::timeout(Duration::from_secs(30), hit.notified())
        .await
        .expect("provider check reached gated HTTP response");
    assert!(c.state.feeds.is_busy("f-acc"));
    assert!(c.state.scheduler.heavy.idle());

    // Queue an admin accept while the provider check holds `f-acc`.
    let accept_resp = ui(&c, Method::POST, &format!("/feeds/f-acc/runs/{held_id}/accept"))
        .json(&json!({"blob": held_blob}))
        .send()
        .await
        .unwrap();
    assert_eq!(accept_resp.status(), reqwest::StatusCode::OK);
    let accept_out: serde_json::Value = accept_resp.json().await.unwrap();
    assert_eq!(accept_out["state"], "queued", "{accept_out}");
    let queued = c
        .state
        .feeds
        .accept_pending("f-acc")
        .expect("queued accept recorded");
    assert_eq!(queued.run, held_id);
    assert!(!queued.running);
    assert!(!c.state.feeds.submissions_idle());
    assert!(!common::wait::is_idle(&c.state));
    assert!(!common::wait::is_settled(&c.state));

    // Hold the heavy lane behind a P0 barrier so the handed-off `feed_accept` stays queued and we
    // can inspect its running state before it completes.
    let (at_barrier_tx, at_barrier) = tokio::sync::oneshot::channel::<()>();
    let (release_barrier, barrier_released) = tokio::sync::oneshot::channel::<()>();
    c.state
        .scheduler
        .heavy
        .submit_fn("test_barrier", "accept", Priority::P0, move || async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = at_barrier_tx.send(());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = barrier_released.await;
            Ok(())
        });
    tokio::time::timeout(Duration::from_secs(30), at_barrier)
        .await
        .expect("P0 barrier started on heavy lane")
        .unwrap();

    let stop_obs = Arc::new(AtomicBool::new(false));
    let saw_free_gap = Arc::new(AtomicBool::new(false));
    let saw_missing_accept = Arc::new(AtomicBool::new(false));
    let saw_idle_gap = Arc::new(AtomicBool::new(false));
    let observer = {
        let st = c.state.clone();
        let stop = Arc::clone(&stop_obs);
        let free_gap = Arc::clone(&saw_free_gap);
        let missing_accept = Arc::clone(&saw_missing_accept);
        let idle_gap = Arc::clone(&saw_idle_gap);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                if !st.feeds.is_busy("f-acc") {
                    free_gap.store(true, Ordering::Release);
                }
                if st.feeds.accept_pending("f-acc").is_none() {
                    missing_accept.store(true, Ordering::Release);
                }
                if st.feeds.submissions_idle() {
                    let qv = st.scheduler.heavy.queue_view(Some("feed_accept"));
                    let in_heavy = qv.running.as_ref().is_some_and(|j| j.target == "f-acc")
                        || qv.waiting.iter().any(|j| j.target == "f-acc");
                    if !in_heavy {
                        idle_gap.store(true, Ordering::Release);
                    }
                }
                if common::wait::is_idle(&st) || common::wait::is_settled(&st) {
                    idle_gap.store(true, Ordering::Release);
                }
            }
        })
    };

    release_check.cancel();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("feed_accept queued behind barrier", || async {
            c.state
                .scheduler
                .heavy
                .queue_view(Some("feed_accept"))
                .waiting
                .iter()
                .any(|j| j.target == "f-acc")
        }),
    )
    .await
    .expect("release handed pending accept off to heavy lane");
    stop_obs.store(true, Ordering::Release);
    observer.join().unwrap();

    assert!(
        !saw_free_gap.load(Ordering::Acquire),
        "Feeds::release must never drop busy to false before handing off pending accept"
    );
    assert!(
        !saw_missing_accept.load(Ordering::Acquire),
        "Feeds::release must flip queued accept to running in place without an accept_pending == None gap"
    );
    assert!(
        !saw_idle_gap.load(Ordering::Acquire),
        "waiters must never observe is_idle or is_settled across pending accept hand-off"
    );
    let running = c
        .state
        .feeds
        .accept_pending("f-acc")
        .expect("accept still visible while queued behind barrier");
    assert_eq!(running.run, held_id);
    assert!(running.running, "accept transitioned in place to running == true");
    assert!(c.state.feeds.is_busy("f-acc"));

    release_barrier.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), settled(&c))
        .await
        .expect("settled() completes after admin accept and bundle rebuild");
    assert!(c.state.feeds.accept_pending("f-acc").is_none());
    assert!(!c.state.feeds.is_busy("f-acc"));
    assert!(c.state.feeds.submissions_idle());
    let (_, run_after) = get(&c, &format!("/feeds/f-acc/runs/{held_id}")).await;
    assert_eq!(run_after["run"]["status"], "accepted", "{run_after}");
    let head = build_row(&c, "b-acc").await.unwrap().1.expect("rebuilt head");
    let (bundle, pages, _) = load(&c, &head);
    assert_eq!(decide(&bundle, &pages, &Q::name("b0.example")), "block");
}

/// #144 item 17: `resume_imports` called while a provider check holds the feed must retain the
/// resumed-import obligation and submission accounting until actual admission, no-work release, or
/// shutdown cancellation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiters_wait_for_resumed_import_while_provider_check_holds_feed() {
    use picket_core::modules::download::testkit::{Reply, ReplyBody, Seen, TestServer};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;

    const HOST: &str = "lists.example";

    type CheckGate = Arc<Mutex<Option<(Arc<Notify>, CancellationToken)>>>;
    let gate: CheckGate = Arc::default();
    let gate_srv = Arc::clone(&gate);
    let srv = TestServer::start(&[HOST], move |_seen: &Seen| {
        if let Some((hit, release)) = gate_srv.lock().unwrap().take() {
            hit.notify_one();
            return Reply {
                status: 200,
                headers: vec![("content-type".into(), "text/plain".into())],
                body: ReplyBody::Gated {
                    chunk: bytes::Bytes::from_static(b"live.example\n"),
                    release,
                },
            };
        }
        Reply::ok("live.example\n")
    })
    .await;

    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: srv.http_options(),
            ..Default::default()
        },
    )
    .await;
    common::wait::park_analysis(&c).await;
    settled(&c).await;

    common::feeds::create_feed(
        &c,
        json!({
            "id": "f-imp",
            "name": "Import Feed",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/imp.txt")},
            "format": "plain",
            "modes": {"dns": {"mode": "aggregate"}}
        }),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "b-imp",
        json!({"id": "b-imp", "name": "b-imp", "feeds": [{"feed": "f-imp"}]}),
    )
    .await;
    common::feeds::wait_until("initial provider run stored", || async {
        runs(&c, "f-imp").await >= 1 && !c.state.feeds.is_busy("f-imp") && !c.state.feeds.is_checking("f-imp")
    })
    .await;
    settled(&c).await;

    let start_gated_check = || {
        let c = &c;
        let gate = Arc::clone(&gate);
        async move {
            let hit = Arc::new(Notify::new());
            let release = CancellationToken::new();
            *gate.lock().unwrap() = Some((Arc::clone(&hit), release.clone()));
            let body = common::feeds::check_provider(c, "f-imp").await;
            assert_eq!(body["result"], "started", "{body}");
            tokio::time::timeout(Duration::from_secs(30), hit.notified())
                .await
                .expect("provider check reached gated HTTP response");
            assert!(c.state.feeds.is_busy("f-imp"));
            assert!(c.state.scheduler.heavy.idle());
            release
        }
    };
    let seed_pending_import = |content: &'static [u8]| {
        let st = c.state.clone();
        async move {
            let dir = st.data_dir.clone();
            let now = st.clock.now_ts();
            st.db
                .write(move |conn| {
                    use rusqlite::OptionalExtension;
                    let tx = conn.transaction()?;
                    let blob =
                        picket_core::blobs::put(&tx, &dir, picket_core::blobs::kind::DOWNLOAD, content)?;
                    let source_gen: Option<i64> = tx
                        .query_row(
                            "SELECT source_gen FROM feed_state WHERE feed_id = 'f-imp'",
                            [],
                            |r| r.get(0),
                        )
                        .optional()?
                        .flatten();
                    tx.execute(
                        "INSERT INTO feed_imports(feed_id, blob, source_gen, params_json, at)
                         VALUES ('f-imp', ?1, ?2, ?3, ?4)",
                        rusqlite::params![
                            blob,
                            source_gen,
                            r#"{"format":"plain","format_options":{},"misp_type":null}"#,
                            now
                        ],
                    )?;
                    tx.commit()?;
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .unwrap();
        }
    };

    // 1. Admitted path: resume_imports_now while provider check holds `f-imp`.
    let release_check = start_gated_check().await;
    seed_pending_import(b"imported.example\n").await;
    picket_core::feeds::resume_imports_now(&c.state).await;

    assert!(c.state.scheduler.heavy.idle());
    assert!(c.state.compiler.idle());
    assert!(c.state.feeds.dirty().idle());
    assert!(c.state.edges.publisher.idle());
    assert!(c.state.feeds.is_busy("f-imp"));
    assert!(
        !c.state.feeds.submissions_idle(),
        "resumed import obligation must remain tracked while provider check holds feed"
    );
    assert!(!common::wait::is_idle(&c.state));
    assert!(!common::wait::is_settled(&c.state));

    let mut idle_fut = std::pin::pin!(idle(&c));
    let mut settled_fut = std::pin::pin!(settled(&c));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut idle_fut)
            .await
            .is_err(),
        "idle() must wait while resumed import waits for provider check release"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut settled_fut)
            .await
            .is_err(),
        "settled() must wait while resumed import waits for provider check release"
    );

    c.state.feeds.dirty().set_debounce_paused(true);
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

    release_check.cancel();
    tokio::time::timeout(Duration::from_secs(30), &mut idle_fut)
        .await
        .expect("idle() completes after provider check releases and resumed import finishes");
    let (left, import_runs): (i64, i64) = c
        .state
        .db
        .read(|db| {
            let left: i64 = db.query_row("SELECT count(*) FROM feed_imports WHERE feed_id = 'f-imp'", [], |r| {
                r.get(0)
            })?;
            let runs: i64 = db.query_row(
                "SELECT count(*) FROM feed_runs WHERE feed_id = 'f-imp' AND kind = 'import' AND status = 'accepted'",
                [],
                |r| r.get(0),
            )?;
            Ok::<_, anyhow::Error>((left, runs))
        })
        .await
        .unwrap();
    assert_eq!(left, 0, "resumed import row consumed before idle() resolved");
    assert_eq!(
        import_runs, 1,
        "resumed import run accepted before idle() resolved"
    );
    assert!(!c.state.feeds.dirty().idle());
    assert!(!common::wait::is_settled(&c.state));

    let (commit_reached, settled_early) = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(30), at_commit) => {
            res.expect("import-triggered rebuild reaches commit").unwrap();
            (true, false)
        }
        () = &mut settled_fut => (false, true),
    };
    stop_sampling.store(true, Ordering::Release);
    sampler.join().unwrap();
    assert!(
        !settled_early && commit_reached,
        "settled() must wait across resumed import -> dirty flush -> bundle rebuild commit"
    );
    assert!(
        !saw_false_settled.load(Ordering::Acquire),
        "is_settled must never read true across provider check -> release -> resumed import -> build"
    );

    c.state.feeds.dirty().set_debounce_paused(false);
    release_commit.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), settled_fut)
        .await
        .expect("settled() completes after rebuild commits and publishes");
    {
        let head = build_row(&c, "b-imp").await.unwrap().1.expect("rebuilt head");
        let (bundle, pages, _) = load(&c, &head);
        assert_eq!(decide(&bundle, &pages, &Q::name("imported.example")), "block");
    }
    assert!(c.state.feeds.submissions_idle());
    assert!(!c.state.feeds.is_busy("f-imp"));
    common::feeds::wait_until("provider check task finished", || async {
        !c.state.feeds.is_checking("f-imp")
    })
    .await;

    // 2. No-work path: if the durable import disappears before release runs it, the obligation
    // drops cleanly without stranding waiters.
    let release_empty = start_gated_check().await;
    seed_pending_import(b"removed.example\n").await;
    picket_core::feeds::resume_imports_now(&c.state).await;
    assert!(!c.state.feeds.submissions_idle());
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM feed_imports WHERE feed_id = 'f-imp'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    release_empty.cancel();
    tokio::time::timeout(Duration::from_secs(30), idle(&c))
        .await
        .expect("idle() resolves after no-work resumed import releases");
    tokio::time::timeout(Duration::from_secs(30), settled(&c))
        .await
        .expect("settled() resolves after no-work resumed import releases");
    assert!(c.state.feeds.submissions_idle());
    assert!(!c.state.feeds.is_busy("f-imp"));
    common::feeds::wait_until("no-work provider check finished", || async {
        !c.state.feeds.is_checking("f-imp")
    })
    .await;

    // 3. Shutdown path: cancelling shutdown while `pending_import` waits on a held provider check
    // releases both the busy flag and submission accounting cleanly.
    let held_until_shutdown = start_gated_check().await;
    seed_pending_import(b"shutdown.example\n").await;
    picket_core::feeds::resume_imports_now(&c.state).await;
    assert!(!c.state.feeds.submissions_idle());

    c.state.shutdown.cancel();
    c.state.scheduler.heavy.close();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c.state).until("pending_import drains on shutdown", || async {
            c.state.feeds.submissions_idle()
                && !c.state.feeds.is_busy("f-imp")
                && c.state.scheduler.heavy.idle()
        }),
    )
    .await
    .expect("pending_import obligation cleared cleanly on shutdown");
    held_until_shutdown.cancel();
}

/// #144 item 17: shutting down while a queued ingest (with a `queued_save` waiting behind it) or
/// a queued key-damage `BuildJob` sits in the heavy lane before its first step must clear both
/// `Feeds` deferred submission accounting and `Compiler` queued/requested state without stranding
/// waiters.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_discards_queued_ingest_and_damage_rebuild_without_stranding_waiters() {
    use common::FileSave;
    use std::time::Duration;

    // Part A: queued `IngestJob` with a second manual save recorded in `f.queued_save` discarded
    // when `heavy.close()` empties the queue before the ingest starts.
    let c1 = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    common::wait::park_analysis(&c1).await;
    let _h1 = with_bundle(&c1).await;
    settled(&c1).await;

    let (at_b1_tx, at_b1) = tokio::sync::oneshot::channel::<()>();
    let (release_b1, b1_released) = tokio::sync::oneshot::channel::<()>();
    c1.state.scheduler.heavy.submit_fn(
        "test_barrier",
        "save-shutdown",
        Priority::P0,
        move || async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = at_b1_tx.send(());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = b1_released.await;
            Ok(())
        },
    );
    tokio::time::timeout(Duration::from_secs(30), at_b1)
        .await
        .expect("barrier 1 started")
        .unwrap();

    let (_, f1) = get(&c1, "/feeds/f/file").await;
    let base1 = f1["version"].as_str().map(str::to_string);
    let r1 = ui(&c1, Method::PUT, "/feeds/f/file")
        .base_version(&base1)
        .header("content-type", "text/plain")
        .body("||a.example^\n||queued-one.example^\n")
        .send()
        .await
        .unwrap();
    assert!(r1.status().is_success(), "{}", r1.text().await.unwrap());
    let save1: serde_json::Value = r1.json().await.unwrap();
    let base2 = save1["version"].as_str().map(str::to_string);

    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c1.state).until("save 1 ingest queued behind barrier", || async {
            c1.state
                .scheduler
                .heavy
                .queue_view(Some("feed_ingest"))
                .waiting
                .iter()
                .any(|j| j.target == "f")
                && c1.state.feeds.submissions_idle()
        }),
    )
    .await
    .expect("save 1 admitted to heavy queue while barrier holds lane");
    assert!(c1.state.feeds.is_busy("f"));

    // Save 2 arrives while `f` is busy and records `f.queued_save`.
    let r2 = ui(&c1, Method::PUT, "/feeds/f/file")
        .base_version(&base2)
        .header("content-type", "text/plain")
        .body("||a.example^\n||queued-two.example^\n")
        .send()
        .await
        .unwrap();
    assert!(r2.status().is_success(), "{}", r2.text().await.unwrap());
    assert!(
        !c1.state.feeds.submissions_idle(),
        "save 2 recorded queued_save guard while save 1 waits in heavy queue"
    );

    // Close the heavy lane while barrier 1 still runs, discarding save 1's queued `IngestJob`.
    c1.state.scheduler.heavy.close();
    release_b1.send(()).unwrap();
    c1.state.shutdown.cancel();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c1.state).until(
            "queued ingest and queued_save clear on shutdown",
            || async {
                c1.state.feeds.submissions_idle()
                    && !c1.state.feeds.is_busy("f")
                    && c1.state.scheduler.heavy.idle()
            },
        ),
    )
    .await
    .expect("discarded queued ingest clears queued_save and busy state on shutdown");

    // Part B: queued key-damage `BuildJob` discarded before its first step when `heavy.close()`
    // empties the queue during shutdown must clear `Compiler` queued and requested state.
    let c2 = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    common::wait::park_analysis(&c2).await;
    let _h2 = with_bundle(&c2).await;
    settled(&c2).await;

    let (at_b2_tx, at_b2) = tokio::sync::oneshot::channel::<()>();
    let (release_b2, b2_released) = tokio::sync::oneshot::channel::<()>();
    c2.state.scheduler.heavy.submit_fn(
        "test_barrier",
        "damage-shutdown",
        Priority::P0,
        move || async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = at_b2_tx.send(());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = b2_released.await;
            Ok(())
        },
    );
    tokio::time::timeout(Duration::from_secs(30), at_b2)
        .await
        .expect("barrier 2 started")
        .unwrap();

    assert!(c2.state.keys.registry().mark_damaged("b", "pre-shutdown damage"));
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c2.state).until("damage BuildJob queued before first step", || async {
            let p = c2.state.compiler.pending();
            c2.state
                .scheduler
                .heavy
                .queue_view(Some("bundle_build"))
                .waiting
                .iter()
                .any(|j| j.target == "b")
                && p.queued.iter().any(|b| b == "b")
                && p.running.is_empty()
                && !c2.state.compiler.idle()
        }),
    )
    .await
    .expect("damage rebuild BuildJob queued behind barrier before its first step");

    c2.state.scheduler.heavy.close();
    release_b2.send(()).unwrap();
    c2.state.shutdown.cancel();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c2.state)
            .until("discarded damage BuildJob clears compiler state", || async {
                c2.state.compiler.idle() && c2.state.scheduler.heavy.idle()
            }),
    )
    .await
    .expect("discarded pre-first-step BuildJob clears Compiler::idle on shutdown");
    let pending = c2.state.compiler.pending();
    assert!(
        pending.running.is_empty(),
        "running empty after shutdown: {pending:?}"
    );
    assert!(
        pending.queued.is_empty(),
        "queued empty after shutdown: {pending:?}"
    );
    assert!(
        pending.requested.is_empty(),
        "requested empty after shutdown: {pending:?}"
    );
}

/// #144 item 17: a compiler build request refused by a full heavy lane stays in `requests`
/// without a `BuildJob` in the queue, awaiting the periodic sweep. Shutting down before the sweep
/// runs (whether `heavy.close()` runs first or `shutdown.cancel()` preempts the sweep first) must
/// deterministically clear that unqueued request so `Compiler::idle` does not remain wedged, and
/// late requests after shutdown must not re-strand it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_discards_full_queue_compiler_requests_without_dropping_live_work() {
    use picket_core::scheduler::HeavyLane;
    use std::time::Duration;

    // Ordering A: `heavy.close()` runs before `shutdown.cancel()` while a P0 barrier holds the
    // lane and a refused request sits unqueued waiting for sweep (manual clock never advances).
    let t1 = ManualTime::new();
    let c1 = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &t1).await;
    common::wait::park_analysis(&c1).await;
    let _h1 = with_bundle(&c1).await;
    settled(&c1).await;

    let (at_b1_tx, at_b1) = tokio::sync::oneshot::channel::<()>();
    let (release_b1, b1_released) = tokio::sync::oneshot::channel::<()>();
    c1.state.scheduler.heavy.submit_fn(
        "test_barrier",
        "full-queue-close-first",
        Priority::P0,
        move || async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = at_b1_tx.send(());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = b1_released.await;
            Ok(())
        },
    );
    tokio::time::timeout(Duration::from_secs(30), at_b1)
        .await
        .expect("barrier 1 started")
        .unwrap();

    for i in 0..HeavyLane::CAP {
        c1.state
            .scheduler
            .heavy
            .submit_fn("test_fill", &format!("a-{i}"), Priority::P3, || async { Ok(()) });
    }
    let dropped_before = c1.state.scheduler.heavy.stats().dropped;
    request(&c1, "refused-full-queue-a", true);
    assert!(
        c1.state.scheduler.heavy.stats().dropped > dropped_before,
        "full heavy lane refused bundle build submission"
    );
    let p1 = c1.state.compiler.pending();
    assert!(p1.running.is_empty() && p1.queued.is_empty(), "{p1:?}");
    assert_eq!(p1.requested, vec!["b".to_string()], "{p1:?}");
    assert!(!c1.state.compiler.idle());

    // Closing the lane synchronously clears unqueued requests even before `shutdown.cancel()`.
    c1.state.scheduler.heavy.close();
    assert!(
        c1.state.compiler.idle(),
        "heavy.close() must clear unqueued full-queue compiler requests deterministically"
    );
    assert!(c1.state.compiler.pending().requested.is_empty());
    release_b1.send(()).unwrap();
    c1.state.shutdown.cancel();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c1.state).until("ordering A fully idle", || async {
            c1.state.compiler.idle() && c1.state.scheduler.heavy.idle()
        }),
    )
    .await
    .expect("ordering A drains cleanly");

    // Ordering B: `shutdown.cancel()` preempts the sweep while a P0 barrier still holds the full
    // heavy lane (before `heavy.close()` runs), then barrier releases and closes the lane.
    let t2 = ManualTime::new();
    let c2 = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &t2).await;
    common::wait::park_analysis(&c2).await;
    let _h2 = with_bundle(&c2).await;
    settled(&c2).await;

    let (at_b2_tx, at_b2) = tokio::sync::oneshot::channel::<()>();
    let (release_b2, b2_released) = tokio::sync::oneshot::channel::<()>();
    c2.state.scheduler.heavy.submit_fn(
        "test_barrier",
        "full-queue-cancel-first",
        Priority::P0,
        move || async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = at_b2_tx.send(());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = b2_released.await;
            Ok(())
        },
    );
    tokio::time::timeout(Duration::from_secs(30), at_b2)
        .await
        .expect("barrier 2 started")
        .unwrap();

    for i in 0..HeavyLane::CAP {
        c2.state
            .scheduler
            .heavy
            .submit_fn("test_fill", &format!("b-{i}"), Priority::P3, || async { Ok(()) });
    }
    let dropped_before2 = c2.state.scheduler.heavy.stats().dropped;
    request(&c2, "refused-full-queue-b", true);
    assert!(
        c2.state.scheduler.heavy.stats().dropped > dropped_before2,
        "full heavy lane refused bundle build submission"
    );
    assert!(!c2.state.compiler.idle());
    assert_eq!(c2.state.compiler.pending().requested, vec!["b".to_string()]);

    // Cancel shutdown first (preempting `spawn_sweep`), then release barrier so worker closes lane.
    c2.state.shutdown.cancel();
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c2.state).until("sweep shutdown clears unqueued request", || async {
            c2.state.compiler.idle() && c2.state.compiler.pending().requested.is_empty()
        }),
    )
    .await
    .expect("shutdown preempting sweep clears unqueued full-queue compiler request");
    // A late request arriving after shutdown must not re-strand `Compiler::idle`.
    request(&c2, "late-after-shutdown", true);
    assert!(c2.state.compiler.idle());
    assert!(c2.state.compiler.pending().requested.is_empty());

    #[expect(
        clippy::let_underscore_must_use,
        reason = "shutdown cancellation may already have dropped the running barrier receiver"
    )]
    let _ = release_b2.send(());
    tokio::time::timeout(
        Duration::from_secs(30),
        common::wait::Signals::of(&c2.state).until("ordering B fully idle", || async {
            c2.state.compiler.idle() && c2.state.scheduler.heavy.idle()
        }),
    )
    .await
    .expect("ordering B drains cleanly");
}
