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
    c.state.alerts.get_by_key(key).await.unwrap().map(|a| {
        serde_json::to_value(a.state)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    })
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
    assert_eq!(
        alert_state(&c, "bundle_build_failed:b").await.as_deref(),
        Some("open")
    );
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
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = at_commit_tx.send(());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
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
    assert_eq!(
        p.requested,
        vec!["b".to_string()],
        "merged into one request: {p:?}"
    );
    assert!(
        p.queued.is_empty(),
        "nothing queued beside the running build: {p:?}"
    );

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
fn hold_next_commit(
    c: &Core,
) -> (
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
) {
    let (at_commit_tx, at_commit) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_commit(Box::pin(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = at_commit_tx.send(());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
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

/// Bundle status and write outcomes expose durable monotonic attempt counts, `failed_at`,
/// per-write `build_definitions`, and restart-safe `Build now` request outcomes (`last_request`),
/// scoped to live bundle incarnations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bundle_status_distinguishes_identical_refailures_and_overlapping_definitions() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    let h1_head = with_bundle(&c).await;
    manual_feed(&c, "g", json!({})).await;
    save(&c, "g", "||g.example^\n").await;
    idle(&c).await;

    let (_, st0) = get(&c, "/bundles/b/status").await;
    assert_eq!(st0["status"], "ok", "{st0}");
    assert_eq!(st0["failed_at"], serde_json::Value::Null, "{st0}");
    let a0 = st0["attempt"].as_u64().expect("attempt count");
    assert!(a0 >= 1, "{st0}");
    let def1 = st0["built_definition_hash"]
        .as_str()
        .expect("built definition hash")
        .to_string();
    assert_eq!(
        st0["attempt_definition_hash"].as_str(),
        Some(def1.as_str()),
        "{st0}"
    );

    // First failure at frozen clock `time.now()`.
    let mut events = c.state.compiler.events();
    c.state.compiler.fail_next_build("b", "same error");
    request(&c, "fail-1", true);
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;
    let (_, st1) = get(&c, "/bundles/b/status").await;
    let expected_failed_at = picket_core::util::ts(&time.now());
    assert_eq!(st1["status"], "failed", "{st1}");
    assert_eq!(st1["error"], "same error", "{st1}");
    assert_eq!(
        st1["failed_at"].as_str(),
        Some(expected_failed_at.as_str()),
        "{st1}"
    );
    assert_eq!(st1["head"].as_str(), Some(h1_head.as_str()), "{st1}");
    let a1 = st1["attempt"].as_u64().expect("attempt count");
    assert_eq!(a1, a0 + 1, "{st1}");
    assert_eq!(
        st1["attempt_definition_hash"].as_str(),
        Some(def1.as_str()),
        "{st1}"
    );

    // Second failure with the exact same error and the exact same frozen timestamp:
    // durable `attempt` strictly increases even though `error` and `failed_at` are unchanged.
    c.state.compiler.fail_next_build("b", "same error");
    request(&c, "fail-2", true);
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;
    let (_, st2) = get(&c, "/bundles/b/status").await;
    assert_eq!(st2["status"], "failed", "{st2}");
    assert_eq!(st2["error"], "same error", "{st2}");
    assert_eq!(
        st2["failed_at"].as_str(),
        Some(expected_failed_at.as_str()),
        "{st2}"
    );
    let a2 = st2["attempt"].as_u64().expect("attempt count");
    assert_eq!(a2, a1 + 1, "{st2}");
    assert_eq!(
        st2["attempt_definition_hash"].as_str(),
        Some(def1.as_str()),
        "{st2}"
    );

    // Explicit `Build now` while an older build is held at commit:
    // - two `Build now` requests arriving while the older run is held coalesce into ONE follow-up
    //   attempt (seqs [1, 2]), which fails;
    // - an automatic retry succeeding later preserves that failed outcome;
    // - a third separate `Build now` request (seq [3]) succeeding in a separate attempt adds its
    //   own `"ok"` outcome without overwriting the earlier `[1, 2]` `"failed"` outcome.
    let (at_commit, release) = hold_next_commit(&c);
    request(&c, "older-run", true);
    reached(at_commit).await;
    let req1_resp = ui(&c, Method::POST, "/bundles/b/build").send().await.unwrap();
    assert_eq!(req1_resp.status(), reqwest::StatusCode::ACCEPTED);
    let q1: serde_json::Value = req1_resp.json().await.unwrap();
    let req1_id = q1["request_id"].as_str().expect("request_id 1").to_string();

    let req2_resp = ui(&c, Method::POST, "/bundles/b/build").send().await.unwrap();
    assert_eq!(req2_resp.status(), reqwest::StatusCode::ACCEPTED);
    let q2: serde_json::Value = req2_resp.json().await.unwrap();
    let req2_id = q2["request_id"].as_str().expect("request_id 2").to_string();
    let inc1 = req1_id.split(':').next().expect("inc1").to_string();
    assert_eq!(req1_id, format!("{inc1}:1"));
    assert_eq!(req2_id, format!("{inc1}:2"));

    // Inject failure for the coalesced follow-up `Build now` attempt behind the held older run.
    c.state.compiler.fail_next_build("b", "build now failed");
    release.send(()).unwrap();
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;
    let (_, st_req_fail) = get(&c, "/bundles/b/status").await;
    assert_eq!(st_req_fail["status"], "failed", "{st_req_fail}");
    assert_eq!(
        st_req_fail["incarnation"].as_str(),
        Some(inc1.as_str()),
        "{st_req_fail}"
    );
    let a_req_fail = st_req_fail["attempt"].as_u64().expect("attempt");
    assert_eq!(
        a_req_fail,
        a2 + 2,
        "older-run commit + coalesced build-now failure: {st_req_fail}"
    );
    let assert_outcome =
        |v: &serde_json::Value, inc: &str, from_seq: u64, to_seq: u64, attempt: u64, outcome: &str| {
            assert_eq!(v["incarnation"].as_str(), Some(inc), "{v}");
            assert_eq!(v["from_seq"].as_u64(), Some(from_seq), "{v}");
            assert_eq!(v["to_seq"].as_u64(), Some(to_seq), "{v}");
            assert_eq!(v["attempt"].as_u64(), Some(attempt), "{v}");
            assert_eq!(v["outcome"].as_str(), Some(outcome), "{v}");
            assert!(v["duration_ms"].as_u64().is_some(), "duration_ms present: {v}");
        };
    let outcomes = st_req_fail["request_outcomes"]
        .as_array()
        .expect("outcomes array");
    assert_eq!(outcomes.len(), 1, "{st_req_fail}");
    assert_outcome(&outcomes[0], &inc1, 1, 2, a_req_fail, "failed");

    // Automatic retry succeeds after RETRY_AFTER: bundle recovers to `ok`, while
    // `request_outcomes` retains the earlier coalesced failure unchanged.
    time.advance(RETRY_AFTER);
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let (_, st_retried) = get(&c, "/bundles/b/status").await;
    assert_eq!(st_retried["status"], "ok", "{st_retried}");
    let a_retried = st_retried["attempt"].as_u64().expect("attempt");
    assert_eq!(a_retried, a_req_fail + 1, "{st_retried}");
    let outcomes = st_retried["request_outcomes"].as_array().expect("outcomes array");
    assert_eq!(outcomes.len(), 1, "{st_retried}");
    assert_outcome(&outcomes[0], &inc1, 1, 2, a_req_fail, "failed");

    // A separate third `Build now` request runs in its own attempt and succeeds: both the earlier
    // `[1..=2]` failure and the separate `[3..=3]` success stay distinct in `request_outcomes`.
    let req3_resp = ui(&c, Method::POST, "/bundles/b/build").send().await.unwrap();
    assert_eq!(req3_resp.status(), reqwest::StatusCode::ACCEPTED);
    let q3: serde_json::Value = req3_resp.json().await.unwrap();
    assert_eq!(q3["request_id"].as_str(), Some(format!("{inc1}:3").as_str()));
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let (_, st_req3) = get(&c, "/bundles/b/status").await;
    let a_req3 = st_req3["attempt"].as_u64().expect("attempt");
    assert_eq!(a_req3, a_retried + 1, "{st_req3}");
    let outcomes = st_req3["request_outcomes"].as_array().expect("outcomes array");
    assert_eq!(outcomes.len(), 2, "{st_req3}");
    assert_outcome(&outcomes[0], &inc1, 1, 2, a_req_fail, "failed");
    assert_outcome(&outcomes[1], &inc1, 3, 3, a_req3, "ok");

    // Transient failure-persistence error: if `fail_attempt` cannot write to SQLite, `served_request_id`
    // stays unadvanced so the automatic `RETRY_AFTER` retry picks up and completes the pending
    // `Build now` request (`seq 4`) without requiring a core restart.
    c.state.compiler.fail_next_build("b", "transient fail");
    c.state.compiler.fail_next_failure_persist("b", "disk busy");
    let req4_resp = ui(&c, Method::POST, "/bundles/b/build").send().await.unwrap();
    assert_eq!(req4_resp.status(), reqwest::StatusCode::ACCEPTED);
    let q4: serde_json::Value = req4_resp.json().await.unwrap();
    assert_eq!(q4["request_id"].as_str(), Some(format!("{inc1}:4").as_str()));
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;
    let (_, st_req4_unpersisted) = get(&c, "/bundles/b/status").await;
    assert_eq!(
        st_req4_unpersisted["request_outcomes"].as_array().map(Vec::len),
        Some(2),
        "failed persistence must not record or drop seq 4: {st_req4_unpersisted}"
    );
    time.advance(RETRY_AFTER);
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let (_, st_req4_done) = get(&c, "/bundles/b/status").await;
    let a_req4 = st_req4_done["attempt"].as_u64().expect("attempt");
    assert_eq!(a_req4, a_req3 + 1, "{st_req4_done}");
    let expected_outcomes = st_req4_done["request_outcomes"].clone();
    let outcomes = expected_outcomes.as_array().expect("outcomes array");
    assert_eq!(outcomes.len(), 3, "{st_req4_done}");
    assert_outcome(&outcomes[0], &inc1, 1, 2, a_req_fail, "failed");
    assert_outcome(&outcomes[1], &inc1, 3, 3, a_req3, "ok");
    assert_outcome(&outcomes[2], &inc1, 4, 4, a_req4, "ok");

    // Restart core: durable `attempt` and all three `request_outcomes` entries survive restart.
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let c = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    idle(&c).await;
    let (_, st_restarted) = get(&c, "/bundles/b/status").await;
    assert_eq!(st_restarted["attempt"].as_u64(), Some(a_req4), "{st_restarted}");
    assert_eq!(
        st_restarted["request_outcomes"], expected_outcomes,
        "{st_restarted}"
    );

    // Overlapping definition change while a build of `def1` is held at commit:
    // PUT returns `effects.build_definitions["b"] = def2` bound to this write.
    let mut events = c.state.compiler.events();
    let (at_commit, release) = hold_next_commit(&c);
    request(&c, "build-def1", true);
    reached(at_commit).await;
    let put_resp = ui(&c, Method::PUT, "/bundles/b")
        .json(&json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}, {"feed": "g"}]}))
        .send()
        .await
        .unwrap();
    assert!(put_resp.status().is_success());
    let put_body: serde_json::Value = put_resp.json().await.unwrap();
    let def2 = put_body["effects"]["build_definitions"]["b"]
        .as_str()
        .expect("effects.build_definitions.b")
        .to_string();
    assert_ne!(def2, def1, "adding feed g changes saved definition hash");

    let generation = *c.state.config.subscribe().borrow();
    common::wait::Signals::of(&c.state)
        .until("compiler to observe def2", || async {
            c.state.compiler.config_seen() >= generation
        })
        .await;
    let (at_commit_2, release_2) = hold_next_commit(&c);
    release.send(()).unwrap();
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    reached(at_commit_2).await;
    let (_, st_between) = get(&c, "/bundles/b/status").await;
    assert_eq!(st_between["building"], true, "{st_between}");
    assert_eq!(
        st_between["built_definition_hash"].as_str(),
        Some(def1.as_str()),
        "{st_between}"
    );
    assert_eq!(
        st_between["attempt_definition_hash"].as_str(),
        Some(def1.as_str()),
        "{st_between}"
    );
    assert_eq!(st_between["attempt"].as_u64(), Some(a_req4 + 1), "{st_between}");

    release_2.send(()).unwrap();
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let (_, st_done) = get(&c, "/bundles/b/status").await;
    assert_eq!(st_done["status"], "ok", "{st_done}");
    assert_eq!(st_done["building"], false, "{st_done}");
    assert_eq!(st_done["failed_at"], serde_json::Value::Null, "{st_done}");
    assert_eq!(
        st_done["built_definition_hash"].as_str(),
        Some(def2.as_str()),
        "{st_done}"
    );
    assert_eq!(
        st_done["attempt_definition_hash"].as_str(),
        Some(def2.as_str()),
        "{st_done}"
    );
    assert_eq!(st_done["attempt"].as_u64(), Some(a_req4 + 2), "{st_done}");
    assert!(
        !st_done["shards"].as_array().expect("inc1 shards").is_empty(),
        "inc1 has committed shards before delete+recreate: {st_done}"
    );

    // Delete+recreate while old incarnation (`inc1`) is held at commit, and accept a `Build now`
    // request on the replacement incarnation (`inc2`) BEFORE `inc1` retires:
    // - `accept_build_request` atomically clears stale shard bookkeeping so `GET /bundles/b/status`
    //   never exposes `inc1`'s shards under never-built `inc2`;
    // - retiring `inc1` preserves `inc2`'s `bundle_builds` row and unserved watermark across a
    //   core restart, and `inc2`'s recovered build fulfills `inc2:1`.
    let (at_old_commit, release_old) = hold_next_commit(&c);
    request(&c, "old-inc-held", true);
    reached(at_old_commit).await;
    let del = ui(&c, Method::DELETE, "/bundles/b")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del.status().is_success());
    put_entity(
        &c,
        "bundles",
        "b",
        json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}]}),
    )
    .await;
    let generation = *c.state.config.subscribe().borrow();
    common::wait::Signals::of(&c.state)
        .until("compiler to observe recreated bundle", || async {
            c.state.compiler.config_seen() >= generation
        })
        .await;
    let new_req_resp = ui(&c, Method::POST, "/bundles/b/build").send().await.unwrap();
    assert_eq!(new_req_resp.status(), reqwest::StatusCode::ACCEPTED);
    let new_queued: serde_json::Value = new_req_resp.json().await.unwrap();
    let new_req_id = new_queued["request_id"]
        .as_str()
        .expect("new incarnation request_id")
        .to_string();
    let inc2 = new_req_id.split(':').next().expect("inc2").to_string();
    assert_ne!(inc2, inc1, "recreated bundle gets a new incarnation prefix");
    assert_eq!(new_req_id, format!("{inc2}:1"));

    // Before `inc1` retires, `inc2` has never built: neither SQLite nor status API may expose `inc1`'s shards.
    let (_, st_before_retire) = get(&c, "/bundles/b/status").await;
    assert_eq!(
        st_before_retire["incarnation"].as_str(),
        Some(inc2.as_str()),
        "{st_before_retire}"
    );
    assert_eq!(st_before_retire["status"], "never", "{st_before_retire}");
    assert_eq!(
        st_before_retire["head"],
        serde_json::Value::Null,
        "{st_before_retire}"
    );
    assert_eq!(
        st_before_retire["shards"],
        json!([]),
        "never-built replacement hides old shards: {st_before_retire}"
    );
    assert_eq!(
        st_before_retire["ip_shards"],
        json!([]),
        "never-built replacement hides old ip_shards: {st_before_retire}"
    );
    let stale_shard_count: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT (SELECT count(*) FROM bundle_shards WHERE bundle_id = 'b')
                      + (SELECT count(*) FROM bundle_ip_shards WHERE bundle_id = 'b')",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        stale_shard_count, 0,
        "accept_build_request atomically cleared stale shard rows"
    );

    // Hold the replacement build at commit right after `inc1` retires so we can restart core
    // before `inc2` commits and prove `inc1`'s retirement preserved `inc2`'s pending request.
    let (at_new_commit, _release_new) = hold_next_commit(&c);
    release_old.send(()).unwrap();
    assert_eq!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Retired { bundle: "b".into() }
    );
    reached(at_new_commit).await;

    // Restart core BEFORE `inc2` commits: startup recovery must still find `inc2`'s pending
    // `Build now` request and complete it.
    c.stop.cancel();
    let dir2 = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir2.path());
    let init2 = c.init.clone();
    drop(c);
    let c = common::start_core_in(
        dir2,
        init2,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    idle(&c).await;
    let (_, st_new_inc) = get(&c, "/bundles/b/status").await;
    assert_eq!(st_new_inc["status"], "ok", "{st_new_inc}");
    assert_eq!(
        st_new_inc["incarnation"].as_str(),
        Some(inc2.as_str()),
        "{st_new_inc}"
    );
    assert_eq!(
        st_new_inc["attempt"].as_u64(),
        Some(1),
        "new incarnation starts fresh: {st_new_inc}"
    );
    let new_outcomes = st_new_inc["request_outcomes"].as_array().expect("inc2 outcomes");
    assert_eq!(new_outcomes.len(), 1, "{st_new_inc}");
    assert_outcome(&new_outcomes[0], &inc2, 1, 1, 1, "ok");

    // Tiering dry-run hold: a failed effective-tier attempt records BOTH the held effective hash
    // (`attempt_definition_hash`) and the saved originating hash (`attempt_saved_definition_hash`)
    // so first-build failures stay visible, while a succeeded held build keeps
    // `built_definition_hash` distinct from the proposed saved definition hash.
    c.state.compiler.set_dry_runs_paused(true);
    let mut events = c.state.compiler.events();
    c.state.compiler.fail_next_build("b-tier", "tier held fail");
    let tier_post = ui(&c, Method::POST, "/bundles")
        .json(&json!({
            "id": "b-tier",
            "name": "Tiered",
            "feeds": [{"feed": "f", "tier": "cold"}]
        }))
        .send()
        .await
        .unwrap();
    let tier_status = tier_post.status();
    let tier_body: serde_json::Value = tier_post.json().await.unwrap();
    assert!(tier_status.is_success(), "{tier_status} {tier_body}");
    let saved_tier_hash = tier_body["effects"]["build_definitions"]["b-tier"]
        .as_str()
        .expect("saved tier definition hash")
        .to_string();
    assert!(matches!(
        next_build(&c, &mut events, "b-tier").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;
    let (_, st_tier_fail) = get(&c, "/bundles/b-tier/status").await;
    assert_eq!(st_tier_fail["status"], "failed", "{st_tier_fail}");
    let eff_tier_hash = st_tier_fail["attempt_definition_hash"]
        .as_str()
        .expect("held effective hash")
        .to_string();
    assert_ne!(
        eff_tier_hash, saved_tier_hash,
        "dry-run hold compiles hot split first"
    );
    assert_eq!(
        st_tier_fail["attempt_saved_definition_hash"].as_str(),
        Some(saved_tier_hash.as_str()),
        "failed held build associates with originating saved definition: {st_tier_fail}"
    );

    // Letting the held build succeed compiles `eff_tier_hash` while keeping proposal delivery
    // (`saved_tier_hash`) distinct until the dry run releases it.
    time.advance(RETRY_AFTER);
    assert!(matches!(
        next_build(&c, &mut events, "b-tier").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let (_, st_tier_ok) = get(&c, "/bundles/b-tier/status").await;
    assert_eq!(st_tier_ok["status"], "ok", "{st_tier_ok}");
    assert_eq!(
        st_tier_ok["built_definition_hash"].as_str(),
        Some(eff_tier_hash.as_str()),
        "{st_tier_ok}"
    );
    assert_ne!(
        st_tier_ok["built_definition_hash"].as_str(),
        Some(saved_tier_hash.as_str()),
        "held ok build must not claim proposed split is delivered: {st_tier_ok}"
    );
    assert_eq!(
        st_tier_ok["attempt_saved_definition_hash"].as_str(),
        Some(saved_tier_hash.as_str()),
        "{st_tier_ok}"
    );
}

/// Covers end-to-end hardening from normal durable/route entry points:
/// - pre-upgrade base-version `bundle_builds` rows (missing `incarnation`) keep valid heads and
///   domain/IP shards on startup, while a replacement request never stamps the new incarnation on
///   an unowned or deleted old bundle's head/shards;
/// - coalesced delete+recreate where the replacement builds automatically as a headless
///   `reference` bundle clears old `bundle_shards` / `bundle_ip_shards` on commit;
/// - a panicked `BuildJob` durably records its failed `Build now` outcome and retries cleanly;
/// - recorded `duration_ms` excludes heavy-lane queue wait and includes key-set prep/commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hardened_incarnation_legacy_headless_panic_and_duration_bounds() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    settled(&c).await;
    manual_feed(&c, "f", json!({})).await;
    manual_feed(&c, "g", json!({})).await;
    save_quietly(&c, "||a.example^\n||198.51.100.1^\n").await;
    save(&c, "g", "||g.example^\n||198.51.100.2^\n").await;
    idle(&c).await;

    // 1. Build block bundle `b` with BOTH domain and IP shards, then simulate a base-version
    //    `core.db` by stripping `$.incarnation` from `bundle_builds.state_json` across a restart.
    put_entity(
        &c,
        "bundles",
        "b",
        json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}]}),
    )
    .await;
    // Advance ManualTime past the real-clock `config_changes` creation timestamp so `built_at >= create_at`.
    time.advance(std::time::Duration::from_secs(5));
    let h1 = settle(&c, "b").await.expect("initial head");
    let (_, st_initial) = get(&c, "/bundles/b/status").await;
    let inc1 = st_initial["incarnation"].as_str().expect("inc1").to_string();
    assert!(
        !st_initial["shards"].as_array().expect("shards").is_empty(),
        "initial domain shards present: {st_initial}"
    );
    assert!(
        !st_initial["ip_shards"].as_array().expect("ip_shards").is_empty(),
        "initial ip shards present: {st_initial}"
    );

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    {
        let db_path = dir.path().join("core.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE bundle_builds SET state_json = json_remove(state_json, '$.incarnation') WHERE bundle_id = 'b'",
            [],
        )
        .unwrap();
    }
    let c = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    idle(&c).await;

    // Startup recovery backfilled `inc1` on the valid base row without discarding head or shards.
    let (_, st_base) = get(&c, "/bundles/b/status").await;
    assert_eq!(st_base["status"], "ok", "{st_base}");
    assert_eq!(st_base["incarnation"].as_str(), Some(inc1.as_str()), "{st_base}");
    assert_eq!(st_base["head"].as_str(), Some(h1.as_str()), "{st_base}");
    assert!(!st_base["shards"].as_array().expect("base shards").is_empty());
    assert!(
        !st_base["ip_shards"]
            .as_array()
            .expect("base ip_shards")
            .is_empty()
    );

    // Simulate a legacy base row whose `state.incarnation` is still missing right before a
    // coalesced delete+recreate while an old build is held at commit (so `retire` cannot run
    // before `POST /bundles/b/build`): deleting seals `inc1`, recreating creates `inc2`, and
    // accepting `POST /bundles/b/build` for `inc2` resets state & shards instead of stamping `inc2`
    // onto `inc1`'s head and shards.
    let (at_old_commit, release_old) = hold_next_commit(&c);
    request(&c, "old-held", true);
    reached(at_old_commit).await;
    let (p1_tx, p1_rx) = tokio::sync::oneshot::channel::<()>();
    let (r1_tx, r1_rx) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_dry_run_register(Box::pin(async move {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = p1_tx.send(());
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = r1_rx.await;
    }));
    let pause1 = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-watch-pause-1", "name": "Pause1", "feeds": [{"feed": "f", "tier": "cold"}]}))
        .send()
        .await
        .unwrap();
    assert!(pause1.status().is_success());
    tokio::time::timeout(common::wait::LIMIT, p1_rx)
        .await
        .expect("config watch paused for legacy delete+recreate")
        .unwrap();

    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE bundle_builds SET state_json = json_remove(state_json, '$.incarnation') WHERE bundle_id = 'b'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let del = ui(&c, Method::DELETE, "/bundles/b")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del.status().is_success());
    let create = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b", "name": "b2", "feeds": [{"feed": "g"}]}))
        .send()
        .await
        .unwrap();
    assert!(create.status().is_success(), "{}", create.text().await.unwrap());

    // Confirm `retire` has NOT run yet (inc1's shards are still in SQLite), yet `GET /status`
    // hides them and `POST /bundles/b/build` atomically resets them instead of stamping `inc2` on them.
    let shards_before_accept: (i64, i64) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>((
                db.query_row(
                    "SELECT count(*) FROM bundle_shards WHERE bundle_id = 'b'",
                    [],
                    |r| r.get(0),
                )?,
                db.query_row(
                    "SELECT count(*) FROM bundle_ip_shards WHERE bundle_id = 'b'",
                    [],
                    |r| r.get(0),
                )?,
            ))
        })
        .await
        .unwrap();
    assert!(
        shards_before_accept.0 > 0 && shards_before_accept.1 > 0,
        "old shards still present before replacement Build now: {shards_before_accept:?}"
    );
    let req_resp = ui(&c, Method::POST, "/bundles/b/build").send().await.unwrap();
    assert_eq!(req_resp.status(), reqwest::StatusCode::ACCEPTED);
    let q: serde_json::Value = req_resp.json().await.unwrap();
    let req_id = q["request_id"].as_str().expect("inc2 request_id").to_string();
    let inc2 = req_id.split(':').next().expect("inc2").to_string();
    assert_ne!(inc2, inc1);

    let (_, st_replacement_before_retire) = get(&c, "/bundles/b/status").await;
    assert_eq!(
        st_replacement_before_retire["incarnation"].as_str(),
        Some(inc2.as_str()),
        "{st_replacement_before_retire}"
    );
    assert_eq!(
        st_replacement_before_retire["status"], "never",
        "{st_replacement_before_retire}"
    );
    assert_eq!(
        st_replacement_before_retire["head"],
        serde_json::Value::Null,
        "must not stamp inc2 onto old head: {st_replacement_before_retire}"
    );
    assert_eq!(
        st_replacement_before_retire["shards"],
        json!([]),
        "must not expose old domain shards: {st_replacement_before_retire}"
    );
    assert_eq!(
        st_replacement_before_retire["ip_shards"],
        json!([]),
        "must not expose old ip shards: {st_replacement_before_retire}"
    );
    let shards_after_accept: (i64, i64) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>((
                db.query_row(
                    "SELECT count(*) FROM bundle_shards WHERE bundle_id = 'b'",
                    [],
                    |r| r.get(0),
                )?,
                db.query_row(
                    "SELECT count(*) FROM bundle_ip_shards WHERE bundle_id = 'b'",
                    [],
                    |r| r.get(0),
                )?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(
        shards_after_accept,
        (0, 0),
        "accept_build_request cleared legacy shards"
    );

    let mut events = c.state.compiler.events();
    r1_tx.send(()).unwrap();
    release_old.send(()).unwrap();
    assert_eq!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Retired { bundle: "b".into() }
    );
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built {
            head: Some(_),
            published: true,
            ..
        }
    ));
    idle(&c).await;

    // 2. Coalesced delete+recreate where replacement builds automatically as a headless `reference`
    //    bundle: pause config watch inside `derive_pending`, run DELETE + POST (purpose: reference),
    //    verify old shards are still present before commit (retire never ran), then let the headless
    //    build commit automatically and verify BOTH SQLite shard tables and status API are empty.
    let (watch_paused_tx, watch_paused) = tokio::sync::oneshot::channel::<()>();
    let (resume_watch, watch_resumed) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_dry_run_register(Box::pin(async move {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = watch_paused_tx.send(());
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = watch_resumed.await;
    }));
    let pause_trigger = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-watch-pause", "name": "Pause", "feeds": [{"feed": "f", "tier": "cold"}]}))
        .send()
        .await
        .unwrap();
    assert!(pause_trigger.status().is_success());
    tokio::time::timeout(common::wait::LIMIT, watch_paused)
        .await
        .expect("config watch paused in derive_pending")
        .unwrap();

    // Perform DELETE + POST (headless reference) while config watch is paused so they coalesce.
    let del2 = ui(&c, Method::DELETE, "/bundles/b")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del2.status().is_success());
    let create_ref = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b", "name": "b-ref", "purpose": "reference", "feeds": [{"feed": "f"}]}))
        .send()
        .await
        .unwrap();
    assert!(
        create_ref.status().is_success(),
        "{}",
        create_ref.text().await.unwrap()
    );

    let shards_before_headless_commit: (i64, i64) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>((
                db.query_row(
                    "SELECT count(*) FROM bundle_shards WHERE bundle_id = 'b'",
                    [],
                    |r| r.get(0),
                )?,
                db.query_row(
                    "SELECT count(*) FROM bundle_ip_shards WHERE bundle_id = 'b'",
                    [],
                    |r| r.get(0),
                )?,
            ))
        })
        .await
        .unwrap();
    assert!(
        shards_before_headless_commit.0 > 0 && shards_before_headless_commit.1 > 0,
        "coalesced delete+recreate skipped retire, leaving old shards before headless commit: {shards_before_headless_commit:?}"
    );

    resume_watch.send(()).unwrap();
    assert_eq!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built {
            bundle: "b".into(),
            head: None,
            published: false,
        },
        "headless reference replacement builds automatically"
    );
    idle(&c).await;
    let shards_after_headless_commit: (i64, i64) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>((
                db.query_row(
                    "SELECT count(*) FROM bundle_shards WHERE bundle_id = 'b'",
                    [],
                    |r| r.get(0),
                )?,
                db.query_row(
                    "SELECT count(*) FROM bundle_ip_shards WHERE bundle_id = 'b'",
                    [],
                    |r| r.get(0),
                )?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(
        shards_after_headless_commit,
        (0, 0),
        "headless commit must delete old domain and IP shard rows atomically"
    );
    let (_, st_ref) = get(&c, "/bundles/b/status").await;
    assert_eq!(st_ref["purpose"], "reference", "{st_ref}");
    assert_eq!(st_ref["status"], "ok", "{st_ref}");
    assert_eq!(st_ref["head"], serde_json::Value::Null, "{st_ref}");
    assert_eq!(st_ref["shards"], json!([]), "{st_ref}");
    assert_eq!(st_ref["ip_shards"], json!([]), "{st_ref}");

    // 3. Panicked BuildJob: durably records its failed `Build now` outcome and retries cleanly.
    let create_pan = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-pan", "name": "Panic test", "feeds": [{"feed": "f"}]}))
        .send()
        .await
        .unwrap();
    assert!(create_pan.status().is_success());
    settle(&c, "b-pan").await.expect("b-pan built");

    let mut events = c.state.compiler.events();
    c.state.compiler.panic_next_build("b-pan", "simulated panic");
    let pan_resp = ui(&c, Method::POST, "/bundles/b-pan/build").send().await.unwrap();
    assert_eq!(pan_resp.status(), reqwest::StatusCode::ACCEPTED);
    let pan_q: serde_json::Value = pan_resp.json().await.unwrap();
    let pan_req_id = pan_q["request_id"].as_str().expect("pan request_id").to_string();
    let inc_pan = pan_req_id.split(':').next().expect("inc_pan").to_string();
    assert_eq!(pan_req_id, format!("{inc_pan}:1"));
    match next_build(&c, &mut events, "b-pan").await {
        BuildEvent::Failed { error, .. } => assert!(error.contains("simulated panic"), "{error}"),
        other => panic!("expected panicked build to report BuildEvent::Failed: {other:?}"),
    }
    idle(&c).await;
    let (_, st_pan) = get(&c, "/bundles/b-pan/status").await;
    assert_eq!(st_pan["status"], "failed", "{st_pan}");
    let pan_outcomes = st_pan["request_outcomes"].as_array().expect("pan outcomes");
    assert_eq!(pan_outcomes.len(), 1, "{st_pan}");
    assert_eq!(pan_outcomes[0]["incarnation"].as_str(), Some(inc_pan.as_str()));
    assert_eq!(pan_outcomes[0]["from_seq"].as_u64(), Some(1));
    assert_eq!(pan_outcomes[0]["to_seq"].as_u64(), Some(1));
    assert_eq!(pan_outcomes[0]["outcome"].as_str(), Some("failed"));
    assert!(pan_outcomes[0]["duration_ms"].as_u64().is_some(), "{st_pan}");

    // Automatic retry succeeds after RETRY_AFTER and preserves the panicked request's failed outcome.
    time.advance(RETRY_AFTER);
    assert!(matches!(
        next_build(&c, &mut events, "b-pan").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let (_, st_pan_ok) = get(&c, "/bundles/b-pan/status").await;
    assert_eq!(st_pan_ok["status"], "ok", "{st_pan_ok}");
    assert_eq!(st_pan_ok["request_outcomes"].as_array().map(Vec::len), Some(1));

    // 4. Recorded `duration_ms` excludes heavy-lane queue wait and includes key-set prep/commit.
    let (blocker_started_tx, blocker_started) = tokio::sync::oneshot::channel::<()>();
    let (unblock_tx, unblock_rx) = tokio::sync::oneshot::channel::<()>();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "queue-wait-blocker", Priority::P0, move || async move {
            #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
            let _ = blocker_started_tx.send(());
            #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
            let _ = unblock_rx.await;
            Ok(())
        });
    tokio::time::timeout(common::wait::LIMIT, blocker_started)
        .await
        .expect("queue blocker started")
        .unwrap();

    let enqueued_at = std::time::Instant::now();
    let q_wait_resp = ui(&c, Method::POST, "/bundles/b-pan/build").send().await.unwrap();
    assert_eq!(q_wait_resp.status(), reqwest::StatusCode::ACCEPTED);
    tokio::time::sleep(std::time::Duration::from_millis(220)).await;
    let exec_earliest = std::time::Instant::now();
    unblock_tx.send(()).unwrap();
    assert!(matches!(
        next_build(&c, &mut events, "b-pan").await,
        BuildEvent::Built { .. }
    ));
    let finished_at = std::time::Instant::now();
    idle(&c).await;

    let (_, st_queued_run) = get(&c, "/bundles/b-pan/status").await;
    let outcomes = st_queued_run["request_outcomes"].as_array().expect("outcomes");
    let seq2 = outcomes
        .iter()
        .find(|o| o["from_seq"].as_u64() == Some(2))
        .expect("seq 2 outcome");
    let seq2_ms = seq2["duration_ms"].as_u64().expect("seq 2 duration_ms");
    let max_exec_ms = finished_at.saturating_duration_since(exec_earliest).as_millis() as u64;
    let total_with_queue_ms = finished_at.saturating_duration_since(enqueued_at).as_millis() as u64;
    assert!(
        total_with_queue_ms >= 200,
        "queued wait actually happened: {total_with_queue_ms}ms"
    );
    assert!(
        seq2_ms <= max_exec_ms + 25,
        "duration_ms ({seq2_ms}ms) must exclude heavy-lane queue wait (exec bound {max_exec_ms}ms, total {total_with_queue_ms}ms)"
    );
    assert_eq!(
        st_queued_run["stats"]["duration_ms"].as_u64(),
        Some(seq2_ms),
        "stats.duration_ms and request_outcomes[].duration_ms agree: {st_queued_run}"
    );

    // Pause commit right before `keys.prepare` + DB write for 120ms: recorded duration must include it.
    c.state.compiler.pause_next_commit(Box::pin(async {
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    }));
    let prep_resp = ui(&c, Method::POST, "/bundles/b-pan/build").send().await.unwrap();
    assert_eq!(prep_resp.status(), reqwest::StatusCode::ACCEPTED);
    assert!(matches!(
        next_build(&c, &mut events, "b-pan").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let (_, st_prep_run) = get(&c, "/bundles/b-pan/status").await;
    let seq3 = st_prep_run["request_outcomes"]
        .as_array()
        .expect("outcomes")
        .iter()
        .find(|o| o["from_seq"].as_u64() == Some(3))
        .expect("seq 3 outcome");
    let seq3_ms = seq3["duration_ms"].as_u64().expect("seq 3 duration_ms");
    assert!(
        seq3_ms >= 100,
        "duration_ms ({seq3_ms}ms) must include commit/key-set preparation phase"
    );
    assert_eq!(
        st_prep_run["stats"]["duration_ms"].as_u64(),
        Some(seq3_ms),
        "{st_prep_run}"
    );
}

/// Tests pre-upgrade (`c3df720`) base-DB migration, incarnation-scoped edge publication & head
/// lookups, surviving DNS `lookup_scope`, orphan shard cleanup on headless builds, and
/// unidentified setup-read retry without attributing a terminal failure to a freshly recreated bundle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_upgrade_base_db_migration_publication_and_setup_read_retry() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    settled(&c).await;
    let edge = common::edge::FakeEdge::registered(&c, "e1").await;
    manual_feed(&c, "f", json!({})).await;
    manual_feed(&c, "g", json!({})).await;
    save(&c, "f", "||a.example^\n||198.51.100.1^\n").await;
    save(&c, "g", "||g.example^\n||198.51.100.2^\n").await;
    idle(&c).await;

    // Create base bundles covering every shape:
    // - retained block, DNS lookup_scope (legitimately has an edge head!), and headless reference;
    // - pre-upgrade recreated block, allow, reference, and browser-only (identical definitions);
    // - pruned/ambiguous block (no retained lifecycle evidence).
    let defs: &[(&str, serde_json::Value)] = &[
        (
            "b-ret-block",
            json!({"id": "b-ret-block", "name": "RetBlock", "feeds": [{"feed": "f"}]}),
        ),
        (
            "b-ret-scope",
            json!({"id": "b-ret-scope", "name": "RetScope", "purpose": "lookup_scope", "feeds": [{"feed": "f", "rule_types": ["dns"]}]}),
        ),
        (
            "b-ret-ref",
            json!({"id": "b-ret-ref", "name": "RetRef", "purpose": "reference", "feeds": [{"feed": "f"}]}),
        ),
        (
            "b-rec-block",
            json!({"id": "b-rec-block", "name": "RecBlock", "feeds": [{"feed": "f"}]}),
        ),
        (
            "b-rec-allow",
            json!({"id": "b-rec-allow", "name": "RecAllow", "purpose": "allow", "feeds": [{"feed": "f"}]}),
        ),
        (
            "b-rec-ref",
            json!({"id": "b-rec-ref", "name": "RecRef", "purpose": "reference", "feeds": [{"feed": "f"}]}),
        ),
        (
            "b-rec-browser",
            json!({"id": "b-rec-browser", "name": "RecBrowser", "feeds": [{"feed": "f", "rule_types": ["browser"]}]}),
        ),
        (
            "b-pruned",
            json!({"id": "b-pruned", "name": "Pruned", "feeds": [{"feed": "f"}]}),
        ),
    ];
    // Move ManualTime ahead of the real-clock `config_changes` creation stamps BEFORE creating
    // the base bundles so their initial builds (which may start immediately on POST/PUT) stamp
    // `built_at >= config_changes.at` just as production clocks do.
    time.advance(std::time::Duration::from_secs(60));
    for (id, body) in defs {
        put_entity(&c, "bundles", id, body.clone()).await;
    }
    for (id, _) in defs {
        let _ = settle(&c, id).await;
    }
    idle(&c).await;

    let (_, st_ret_block_0) = get(&c, "/bundles/b-ret-block/status").await;
    let (_, st_ret_scope_0) = get(&c, "/bundles/b-ret-scope/status").await;
    let (_, st_ret_ref_0) = get(&c, "/bundles/b-ret-ref/status").await;
    let h_ret_block_0 = st_ret_block_0["head"]
        .as_str()
        .expect("ret-block head")
        .to_string();
    let t_ret_block_0 = st_ret_block_0["built_at"]
        .as_str()
        .expect("ret-block built_at")
        .to_string();
    let h_ret_scope_0 = st_ret_scope_0["head"]
        .as_str()
        .expect("DNS lookup_scope head")
        .to_string();
    let t_ret_scope_0 = st_ret_scope_0["built_at"]
        .as_str()
        .expect("ret-scope built_at")
        .to_string();
    let t_ret_ref_0 = st_ret_ref_0["built_at"]
        .as_str()
        .expect("ret-ref built_at")
        .to_string();
    assert_eq!(st_ret_ref_0["head"], serde_json::Value::Null);

    let mut before_built_at = std::collections::BTreeMap::new();
    for id in [
        "b-rec-block",
        "b-rec-allow",
        "b-rec-ref",
        "b-rec-browser",
        "b-pruned",
    ] {
        let (_, st) = get(&c, &format!("/bundles/{id}/status")).await;
        before_built_at.insert(
            id.to_string(),
            st["built_at"].as_str().expect("built_at").to_string(),
        );
    }

    // Snapshot DB and mutate it offline to simulate an actual `c3df720` database at upgrade time:
    // - strip `$.incarnation` from every `bundle_builds.state_json` (and reset attempt=0 as on c3df720);
    // - seed orphan domain/IP shard rows on headless `b-ret-ref`;
    // - simulate pre-upgrade delete+recreate with IDENTICAL definitions for all four `b-rec-*`
    //   bundles (recording delete + create strictly after `built_at` and assigning new incarnations);
    // - prune `config_changes` rows for `b-pruned` (ambiguous lifecycle evidence).
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    {
        let db_path = dir.path().join("core.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE bundle_builds SET state_json = json_remove(state_json, '$.incarnation', '$.attempt')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_shards(bundle_id, part, shard, prefix, prefix_bits, base_blake3, base_seq, seq,
                overlay_bytes, created_at, keys, mem_bytes, disk_bytes, overlay_entries, deltas, overlay_key_bytes)
             VALUES ('b-ret-ref', 'hot', 0, 0, 0, 'deadbeef', 1, 1, 0, '2026-12-01T00:00:00Z', 1, 1, 0, 0, 0, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_ip_shards(bundle_id, ip_shard, base_blake3, base_seq, seq, overlay_bytes,
                created_at, runs, mem_bytes, overlay_entries, deltas)
             VALUES ('b-ret-ref', 'v4/10', 'deadbeef', 1, 1, 0, '2026-12-01T00:00:00Z', 1, 1, 0, 0)",
            [],
        )
        .unwrap();
        // Advance simulated clock past the initial builds so the pre-upgrade delete/recreate
        // journal timestamps are strictly newer than the prior builds' `built_at`.
        time.advance(std::time::Duration::from_secs(5));
        let after_build_ts = picket_core::util::ts(&time.now());
        for (i, id) in ["b-rec-block", "b-rec-allow", "b-rec-ref", "b-rec-browser"]
            .into_iter()
            .enumerate()
        {
            let new_inc = 777_000_i64 + i as i64;
            conn.execute(
                "UPDATE bundles SET incarnation = ?2 WHERE id = ?1",
                rusqlite::params![id, new_inc],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO config_changes(at, entity, entity_id, diff_json) VALUES (?1, 'bundle', ?2, '{\"op\":\"delete\"}')",
                rusqlite::params![after_build_ts, id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO config_changes(at, entity, entity_id, diff_json) VALUES (?1, 'bundle', ?2, '{\"op\":\"create\"}')",
                rusqlite::params![after_build_ts, id],
            )
            .unwrap();
        }
        conn.execute(
            "DELETE FROM config_changes WHERE entity = 'bundle' AND entity_id = 'b-pruned'",
            [],
        )
        .unwrap();
    }

    // Advance clock before restart so rebuilt `built_at` timestamps are strictly newer than prior builds.
    time.advance(std::time::Duration::from_secs(30));
    let c = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    idle(&c).await;

    // Retained valid bundles kept their heads/timestamps without needless rebuilds, including
    // DNS `lookup_scope`, while headless `b-ret-ref`'s orphan shards were cleared atomically.
    let (_, st_ret_block_1) = get(&c, "/bundles/b-ret-block/status").await;
    assert_eq!(st_ret_block_1["head"].as_str(), Some(h_ret_block_0.as_str()));
    assert_eq!(st_ret_block_1["built_at"].as_str(), Some(t_ret_block_0.as_str()));
    assert_eq!(
        st_ret_block_1["attempt"].as_u64(),
        Some(0),
        "valid retained block did not needlessly rebuild"
    );

    let (_, st_ret_scope_1) = get(&c, "/bundles/b-ret-scope/status").await;
    assert_eq!(
        st_ret_scope_1["head"].as_str(),
        Some(h_ret_scope_0.as_str()),
        "DNS lookup_scope head survived"
    );
    assert_eq!(st_ret_scope_1["built_at"].as_str(), Some(t_ret_scope_0.as_str()));
    assert_eq!(st_ret_scope_1["attempt"].as_u64(), Some(0));

    let (_, st_ret_ref_1) = get(&c, "/bundles/b-ret-ref/status").await;
    assert_eq!(st_ret_ref_1["built_at"].as_str(), Some(t_ret_ref_0.as_str()));
    assert_eq!(st_ret_ref_1["attempt"].as_u64(), Some(0));
    let ref_orphan_shards: (i64, i64) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>((
                db.query_row(
                    "SELECT count(*) FROM bundle_shards WHERE bundle_id = 'b-ret-ref'",
                    [],
                    |r| r.get(0),
                )?,
                db.query_row(
                    "SELECT count(*) FROM bundle_ip_shards WHERE bundle_id = 'b-ret-ref'",
                    [],
                    |r| r.get(0),
                )?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(
        ref_orphan_shards,
        (0, 0),
        "orphan shards on retained headless reference were cleared"
    );

    // Pre-upgrade recreated bundles (across block, allow, reference, browser-only) with IDENTICAL
    // definitions AND ambiguous/pruned `b-pruned` were all rebuilt fresh on startup.
    for id in [
        "b-rec-block",
        "b-rec-allow",
        "b-rec-ref",
        "b-rec-browser",
        "b-pruned",
    ] {
        let (_, st) = get(&c, &format!("/bundles/{id}/status")).await;
        assert_eq!(st["status"], "ok", "{id}: {st}");
        assert_eq!(st["attempt"].as_u64(), Some(1), "{id} rebuilt cleanly: {st}");
        assert_ne!(
            st["built_at"].as_str(),
            Some(before_built_at[id].as_str()),
            "{id} must have a fresh post-upgrade build timestamp: {st}"
        );
    }

    // 2. Incarnation-scoped edge publication, budget resolution, versions, metrics & trial lookups:
    //    attach `b-pub` to a profile so `edge` serves it, publish `h_pub_old`, then perform a
    //    validated delete+recreate (while old build is held and config watch is paused) and prove
    //    NO publication/budget/head reader selects `h_pub_old` for the new incarnation.
    put_entity(
        &c,
        "bundles",
        "b-pub",
        json!({"id": "b-pub", "name": "Pub", "feeds": [{"feed": "f"}]}),
    )
    .await;
    let h_pub_old = settle(&c, "b-pub").await.expect("b-pub head");
    put_entity(
        &c,
        "profiles",
        "p-pub",
        json!({"id": "p-pub", "name": "PubProfile", "block": ["b-pub"]}),
    )
    .await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(
        c.state
            .edges
            .publisher
            .current(&edge.id)
            .unwrap()
            .manifest
            .bundles
            .get("b-pub"),
        Some(&h_pub_old),
        "edge initially receives b-pub's old head"
    );

    let (at_pub_old_commit, release_pub_old) = hold_next_commit(&c);
    request_bundle(&c, "b-pub", "hold-pub-old", true);
    reached(at_pub_old_commit).await;

    let (p_tx, p_rx) = tokio::sync::oneshot::channel::<()>();
    let (r_tx, r_rx) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_dry_run_register(Box::pin(async move {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = p_tx.send(());
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = r_rx.await;
    }));
    let pause_b = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-pub-pause", "name": "PubPause", "feeds": [{"feed": "f", "tier": "cold"}]}))
        .send()
        .await
        .unwrap();
    assert!(pause_b.status().is_success());
    tokio::time::timeout(common::wait::LIMIT, p_rx)
        .await
        .expect("config watch paused for b-pub recreate")
        .unwrap();

    // Validated delete + recreate of `b-pub` while `inc_old` is still held and unretired.
    put_entity(
        &c,
        "profiles",
        "p-pub",
        json!({"id": "p-pub", "name": "PubProfile", "block": []}),
    )
    .await;
    let del_pub = ui(&c, Method::DELETE, "/bundles/b-pub")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del_pub.status().is_success());
    let create_pub = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-pub", "name": "Pub2", "feeds": [{"feed": "g"}]}))
        .send()
        .await
        .unwrap();
    assert!(
        create_pub.status().is_success(),
        "{}",
        create_pub.text().await.unwrap()
    );
    put_entity(
        &c,
        "profiles",
        "p-pub",
        json!({"id": "p-pub", "name": "PubProfile", "block": ["b-pub"]}),
    )
    .await;

    // Render edge publication right now (before `inc_old` retires and before `inc_new` builds):
    // edge manifest, current_heads, versions API, trial current_head, and metrics export must all
    // exclude `h_pub_old`.
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(
        c.state
            .edges
            .publisher
            .current(&edge.id)
            .unwrap()
            .manifest
            .bundles
            .get("b-pub"),
        None,
        "edge publication must NOT select old incarnation's head for recreated b-pub"
    );
    let (heads_now, trial_head_now) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>((
                picket_core::compiler::store::current_heads(db)?,
                picket_core::logs::trial::current_head(db, "b-pub")?,
            ))
        })
        .await
        .unwrap();
    assert!(
        !heads_now.contains_key("b-pub"),
        "current_heads excludes stale b-pub: {heads_now:?}"
    );
    assert_eq!(trial_head_now, None, "trial::current_head excludes stale b-pub");

    let (_, versions) = get(&c, "/bundles/b-pub/versions").await;
    assert!(
        versions["items"]
            .as_array()
            .expect("versions items")
            .iter()
            .all(|v| v["current"] == false),
        "versions API must not mark old head current for never-built replacement: {versions}"
    );
    let metric_rows = picket_core::metrics::export::bundle_rows(&c.state).await.unwrap();
    assert!(
        metric_rows.iter().all(|r| r.bundle != "b-pub"),
        "metrics export must not attribute old head to never-built replacement"
    );

    // Let old build retire and new incarnation build; publication now delivers `h_pub_new`.
    let mut events = c.state.compiler.events();
    r_tx.send(()).unwrap();
    release_pub_old.send(()).unwrap();
    assert_eq!(
        next_build(&c, &mut events, "b-pub").await,
        BuildEvent::Retired {
            bundle: "b-pub".into()
        }
    );
    let h_pub_new = match next_build(&c, &mut events, "b-pub").await {
        BuildEvent::Built { head: Some(h), .. } => h,
        other => panic!("expected recreated b-pub to build: {other:?}"),
    };
    assert_ne!(h_pub_new, h_pub_old);
    idle(&c).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(
        c.state
            .edges
            .publisher
            .current(&edge.id)
            .unwrap()
            .manifest
            .bundles
            .get("b-pub"),
        Some(&h_pub_new),
        "edge publication delivers new incarnation's head once built"
    );

    // 3. Unidentified setup read failure: fail the initial DB read BEFORE `bundles.incarnation` is
    //    read on a freshly recreated bundle. Must NOT persist a terminal failure or alert against
    //    the replacement owner, and must recover on RETRY_AFTER retry.
    let del_setup = ui(&c, Method::DELETE, "/bundles/b-ret-block")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del_setup.status().is_success());
    assert_eq!(
        next_build(&c, &mut events, "b-ret-block").await,
        BuildEvent::Retired {
            bundle: "b-ret-block".into()
        }
    );
    idle(&c).await;

    c.state
        .compiler
        .fail_next_setup_read("b-ret-block", "transient setup read error");
    let recreate_setup = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-ret-block", "name": "SetupRetry", "feeds": [{"feed": "f"}]}))
        .send()
        .await
        .unwrap();
    assert!(recreate_setup.status().is_success());
    match next_build(&c, &mut events, "b-ret-block").await {
        BuildEvent::Failed { error, .. } => assert!(error.contains("transient setup read error"), "{error}"),
        other => panic!("expected setup read failure event: {other:?}"),
    }
    idle(&c).await;

    let (_, st_unidentified) = get(&c, "/bundles/b-ret-block/status").await;
    assert_eq!(
        st_unidentified["status"], "never",
        "unidentified setup read error must not persist failed status against fresh owner: {st_unidentified}"
    );
    assert_eq!(st_unidentified["attempt"].as_u64(), Some(0), "{st_unidentified}");
    assert_eq!(
        st_unidentified["error"],
        serde_json::Value::Null,
        "{st_unidentified}"
    );
    assert_eq!(
        alert_state(&c, "bundle_build_failed:b-ret-block").await,
        None,
        "must not raise bundle_build_failed alert against unknown owner"
    );
    assert!(
        c.state
            .compiler
            .pending()
            .retrying
            .iter()
            .any(|(b, _)| b == "b-ret-block"),
        "unidentified setup read failure schedules RETRY_AFTER retry"
    );

    time.advance(RETRY_AFTER);
    assert!(matches!(
        next_build(&c, &mut events, "b-ret-block").await,
        BuildEvent::Built { head: Some(_), .. }
    ));
    idle(&c).await;
    let (_, st_setup_recovered) = get(&c, "/bundles/b-ret-block/status").await;
    assert_eq!(st_setup_recovered["status"], "ok", "{st_setup_recovered}");
    assert_eq!(
        st_setup_recovered["attempt"].as_u64(),
        Some(1),
        "{st_setup_recovered}"
    );
}

fn request_bundle(c: &Core, bundle: &str, reason: &str, force: bool) {
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        bundle,
        Request {
            reasons: [reason.to_string()].into(),
            force,
            ..Request::default()
        },
        Priority::P0,
    );
}
