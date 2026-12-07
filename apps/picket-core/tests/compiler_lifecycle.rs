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
/// - pre-upgrade base-version `bundle_builds` rows (missing `incarnation`) have no durable owner
///   proof and conservatively rebuild on startup, while a replacement request never stamps the new
///   incarnation on an unowned or deleted old bundle's head/shards;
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

    // Startup recovery leaves unowned legacy rows unowned (no synthetic owner) and conservatively
    // rebuilds `b` cleanly under its live incarnation `inc1` with fresh head and shards.
    let (_, st_base) = get(&c, "/bundles/b/status").await;
    assert_eq!(st_base["status"], "ok", "{st_base}");
    assert_eq!(st_base["incarnation"].as_str(), Some(inc1.as_str()), "{st_base}");
    assert_eq!(st_base["attempt"].as_u64(), Some(1), "{st_base}");
    assert!(
        st_base["head"].as_str().is_some(),
        "rebuilt head present (was {h1}): {st_base}"
    );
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

    // Confirm `POST /bundles` (recreate) atomically resets stale `inc1` shards and state to
    // `inc2` before `retire` runs, and `POST /bundles/b/build` preserves that clean `never` state
    // instead of stamping `inc2` onto `inc1`'s head or shards.
    let shards_after_create: (i64, i64) = c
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
        shards_after_create,
        (0, 0),
        "recreating bundle must atomically clear old incarnation shards: {shards_after_create:?}"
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

    let shards_after_headless_recreate: (i64, i64) = c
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
        shards_after_headless_recreate,
        (0, 0),
        "recreating as headless reference must already clear old shards atomically"
    );
    // Also seed leftover domain/IP shard rows before headless commit (e.g. purpose change or
    // legacy state) to prove headless commit itself still deletes both tables atomically.
    c.state
        .db
        .write(|db| {
            db.execute(
                "INSERT INTO bundle_shards(bundle_id, part, shard, prefix, prefix_bits, base_blake3, base_seq, seq,
                    overlay_bytes, created_at, keys, mem_bytes, disk_bytes, overlay_entries, deltas, overlay_key_bytes)
                 VALUES ('b', 'hot', 0, 0, 0, 'deadbeef', 1, 1, 0, '2026-12-01T00:00:00Z', 1, 1, 0, 0, 0, 0)",
                [],
            )?;
            db.execute(
                "INSERT INTO bundle_ip_shards(bundle_id, ip_shard, base_blake3, base_seq, seq, overlay_bytes,
                    created_at, runs, mem_bytes, overlay_entries, deltas)
                 VALUES ('b', 'v4/10', 'deadbeef', 1, 1, 0, '2026-12-01T00:00:00Z', 1, 1, 0, 0)",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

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

/// Tests pre-upgrade (`c3df720`) base-DB upgrade under clock rollback & pruned journal prefixes,
/// incarnation-scoped edge publication/budget/trial-coverage/retention/status-deletion gating,
/// surviving DNS `lookup_scope` semantics, headless orphan shard retirement, and early setup-read
/// retry preserving compaction work without contaminating a new bundle owner.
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

    // 1. Build base bundles on a simulated `c3df720` clock (+1h ahead of wall clock so later
    //    real-clock delete+recreate simulates a clock rollback where `built_at > create_at`).
    time.advance(std::time::Duration::from_secs(3600));
    let defs: &[(&str, serde_json::Value)] = &[
        (
            "b-rollback",
            json!({"id": "b-rollback", "name": "Rollback", "feeds": [{"feed": "f"}]}),
        ),
        (
            "b-pruned",
            json!({"id": "b-pruned", "name": "Pruned", "feeds": [{"feed": "f"}]}),
        ),
        (
            "b-missing",
            json!({"id": "b-missing", "name": "Missing", "feeds": [{"feed": "f"}]}),
        ),
        (
            "b-scope",
            json!({"id": "b-scope", "name": "Scope", "purpose": "lookup_scope", "feeds": [{"feed": "f", "rule_types": ["dns"]}]}),
        ),
        (
            "b-headless",
            json!({"id": "b-headless", "name": "Headless", "purpose": "reference", "feeds": [{"feed": "f"}]}),
        ),
        (
            "b-rec-allow",
            json!({"id": "b-rec-allow", "name": "RecAllow", "purpose": "allow", "feeds": [{"feed": "f"}]}),
        ),
        (
            "b-rec-browser",
            json!({"id": "b-rec-browser", "name": "RecBrowser", "feeds": [{"feed": "f", "rule_types": ["browser"]}]}),
        ),
    ];
    for (id, body) in defs {
        put_entity(&c, "bundles", id, body.clone()).await;
    }
    for (id, _) in defs {
        let _ = settle(&c, id).await;
    }
    idle(&c).await;

    let mut before_built_at = std::collections::BTreeMap::new();
    let mut before_heads = std::collections::BTreeMap::new();
    for (id, _) in defs {
        let (_, st) = get(&c, &format!("/bundles/{id}/status")).await;
        before_built_at.insert(
            (*id).to_string(),
            st["built_at"].as_str().expect("built_at").to_string(),
        );
        if let Some(h) = st["head"].as_str() {
            before_heads.insert((*id).to_string(), h.to_string());
        }
    }
    assert!(
        before_heads.contains_key("b-scope"),
        "DNS lookup_scope builds an edge head"
    );
    assert!(!before_heads.contains_key("b-headless"), "reference is headless");

    // Snapshot DB and mutate it offline to reproduce an actual `c3df720` database at upgrade time:
    // - strip `$.incarnation` and `$.attempt` from every `bundle_builds.state_json`;
    // - perform pre-upgrade delete+recreate with IDENTICAL definitions on `b-rollback`, `b-pruned`,
    //   `b-missing`, `b-rec-allow`, and `b-rec-browser` via `config::change::apply` (real wall
    //   clock is ~1h earlier than `built_at`, reproducing clock rollback);
    // - prune `config_changes` on `b-pruned` to retain ONLY the last `"create"` row (single create,
    //   zero deletes), and delete all `config_changes` on `b-missing`;
    // - seed orphan domain/IP shard rows on headless `b-headless`.
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    {
        let db_path = dir.path().join("core.db");
        let mut conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE bundle_builds SET state_json = json_remove(state_json, '$.incarnation', '$.attempt')",
            [],
        )
        .unwrap();
        for &(id, ref body) in defs {
            if matches!(
                id,
                "b-rollback" | "b-pruned" | "b-missing" | "b-rec-allow" | "b-rec-browser"
            ) {
                let old_inc = picket_core::compiler::store::incarnation(&conn, id).unwrap();
                // Snapshot pre-delete `bundle_builds` row so we can restore the exact `c3df720`
                // offline state (in `c3df720`, `Op::Delete` / `Op::Create` did not touch `bundle_builds`).
                struct PreBuildRow {
                    feed_runs_json: String,
                    definition_hash: String,
                    head_id: Option<String>,
                    built_at: Option<String>,
                    status: String,
                    error: Option<String>,
                    failed_at: Option<String>,
                    stats_json: Option<String>,
                    state_json: Option<String>,
                }
                let pre_row = conn
                    .query_row(
                        "SELECT feed_runs_json, definition_hash, head_id, built_at, status, error, failed_at, stats_json, state_json
                         FROM bundle_builds WHERE bundle_id = ?1",
                        [id],
                        |r| {
                            Ok(PreBuildRow {
                                feed_runs_json: r.get(0)?,
                                definition_hash: r.get(1)?,
                                head_id: r.get(2)?,
                                built_at: r.get(3)?,
                                status: r.get(4)?,
                                error: r.get(5)?,
                                failed_at: r.get(6)?,
                                stats_json: r.get(7)?,
                                state_json: r.get(8)?,
                            })
                        },
                    )
                    .unwrap();
                let tx = conn.transaction().unwrap();
                picket_core::config::change::apply(
                    &tx,
                    picket_core::config::model::EntityKind::Bundle,
                    picket_core::config::change::Op::Delete(id.into()),
                    &picket_core::config::change::Actor::cli(),
                    None,
                )
                .unwrap();
                tx.commit().unwrap();
                let tx = conn.transaction().unwrap();
                picket_core::config::change::apply(
                    &tx,
                    picket_core::config::model::EntityKind::Bundle,
                    picket_core::config::change::Op::Create(body.clone()),
                    &picket_core::config::change::Actor::cli(),
                    None,
                )
                .unwrap();
                tx.commit().unwrap();
                assert_ne!(
                    old_inc,
                    picket_core::compiler::store::incarnation(&conn, id).unwrap()
                );
                // Restore the exact unowned `c3df720` `bundle_builds` row (no `incarnation` or `config_seq`).
                conn.execute(
                    "UPDATE bundle_builds
                     SET feed_runs_json = ?2, definition_hash = ?3, head_id = ?4, built_at = ?5,
                         status = ?6, error = ?7, failed_at = ?8, stats_json = ?9,
                         state_json = json_remove(?10, '$.incarnation', '$.config_seq', '$.attempt_config_seq', '$.built_config_seq')
                     WHERE bundle_id = ?1",
                    rusqlite::params![
                        id,
                        pre_row.feed_runs_json,
                        pre_row.definition_hash,
                        pre_row.head_id,
                        pre_row.built_at,
                        pre_row.status,
                        pre_row.error,
                        pre_row.failed_at,
                        pre_row.stats_json,
                        pre_row.state_json,
                    ],
                )
                .unwrap();
            }
        }
        // Retention pruned the old lifecycle prefix on `b-pruned`, leaving only its last `create`.
        let last_pruned_id: i64 = conn
            .query_row(
                "SELECT max(id) FROM config_changes WHERE entity = 'bundle' AND entity_id = 'b-pruned'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "DELETE FROM config_changes WHERE entity = 'bundle' AND entity_id = 'b-pruned' AND id < ?1",
            [last_pruned_id],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM config_changes WHERE entity = 'bundle' AND entity_id = 'b-missing'",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_shards(bundle_id, part, shard, prefix, prefix_bits, base_blake3, base_seq, seq,
                overlay_bytes, created_at, keys, mem_bytes, disk_bytes, overlay_entries, deltas, overlay_key_bytes)
             VALUES ('b-headless', 'hot', 0, 0, 0, 'deadbeef', 1, 1, 0, '2026-12-01T00:00:00Z', 1, 1, 0, 0, 0, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO bundle_ip_shards(bundle_id, ip_shard, base_blake3, base_seq, seq, overlay_bytes,
                created_at, runs, mem_bytes, overlay_entries, deltas)
             VALUES ('b-headless', 'v4/10', 'deadbeef', 1, 1, 0, '2026-12-01T00:00:00Z', 1, 1, 0, 0)",
            [],
        )
        .unwrap();

        // Offline pre-startup checks on the actual `c3df720` DB:
        // - no unowned legacy row is exposed as a current head, published head, overlay part, or
        //   live trial build (even though historical `bundle_versions` rows exist for replay!);
        // - a deletion race between model read and incarnation read (`inc == None`) never passes
        //   `row_matches_incarnation`.
        let published = picket_core::edges::publish::current_bundle_heads(&conn).unwrap();
        assert!(
            published.is_empty(),
            "unowned c3df720 rows must not publish before conservative rebuild: {published:?}"
        );
        let now_real = jiff::Timestamp::now();
        let from = now_real - jiff::SignedDuration::from_hours(24);
        let to = now_real + jiff::SignedDuration::from_hours(24);
        for &(id, _) in defs {
            assert_eq!(
                picket_core::compiler::store::current_head(&conn, id).unwrap(),
                None,
                "{id} must not expose unowned legacy head"
            );
            let cov = picket_core::logs::trial::coverage_rows(&conn, "p", id, from, to).unwrap();
            assert!(
                !cov.has_build,
                "historical bundle_versions must not make trial coverage complete for unowned {id}"
            );
        }
        {
            let tx = conn.transaction().unwrap();
            tx.execute("DELETE FROM bundles WHERE id = 'b-missing'", [])
                .unwrap();
            let inc = picket_core::compiler::store::incarnation(&tx, "b-missing").unwrap();
            assert_eq!(inc, None);
            let leftover = picket_core::compiler::store::build_row(&tx, "b-missing")
                .unwrap()
                .unwrap();
            assert!(
                !picket_core::compiler::store::row_matches_incarnation(&leftover.state, inc),
                "deletion between model and incarnation read must reject leftover bundle_builds row"
            );
            tx.rollback().unwrap();
        }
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

    // Every unowned legacy bundle (including clock-rollback `b-rollback`, pruned single-create
    // `b-pruned`, missing journal `b-missing`, DNS `lookup_scope`, headless `reference`, allow,
    // and browser-only) conservatively rebuilt fresh under its live incarnation.
    for (id, _) in defs {
        let (_, st) = get(&c, &format!("/bundles/{id}/status")).await;
        assert_eq!(st["status"], "ok", "{id}: {st}");
        assert_eq!(
            st["attempt"].as_u64(),
            Some(1),
            "{id} rebuilt conservatively: {st}"
        );
        assert_ne!(
            st["built_at"].as_str(),
            Some(before_built_at[*id].as_str()),
            "{id} must have a fresh post-upgrade build timestamp: {st}"
        );
    }
    let (_, st_scope_1) = get(&c, "/bundles/b-scope/status").await;
    assert!(
        st_scope_1["head"].as_str().is_some(),
        "DNS lookup_scope preserves edge-bundle head semantics after rebuild: {st_scope_1}"
    );
    let (_, st_headless_1) = get(&c, "/bundles/b-headless/status").await;
    assert_eq!(st_headless_1["head"], serde_json::Value::Null);
    let headless_orphans: (i64, i64) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>((
                db.query_row(
                    "SELECT count(*) FROM bundle_shards WHERE bundle_id = 'b-headless'",
                    [],
                    |r| r.get(0),
                )?,
                db.query_row(
                    "SELECT count(*) FROM bundle_ip_shards WHERE bundle_id = 'b-headless'",
                    [],
                    |r| r.get(0),
                )?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(
        headless_orphans,
        (0, 0),
        "headless reference orphan shards were retired"
    );
    let metric_rows_after = picket_core::metrics::export::bundle_rows(&c.state).await.unwrap();
    assert!(metric_rows_after.iter().any(|r| r.bundle == "b-scope"));
    assert!(metric_rows_after.iter().all(|r| r.bundle != "b-headless"));

    // 2. Incarnation-scoped edge publication, trial coverage, versions, metrics, status deletion,
    //    and retention: attach `b-pub` to a profile, publish `h_pub_old`, then perform a validated
    //    delete+recreate while `inc_old` is held and config watch is paused.
    put_entity(
        &c,
        "bundles",
        "b-pub",
        json!({"id": "b-pub", "name": "Pub", "feeds": [{"feed": "f"}]}),
    )
    .await;
    let h_pub_old = settle(&c, "b-pub").await.expect("b-pub head");
    let old_pub_inc: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(
                picket_core::compiler::store::incarnation(db, "b-pub")?.expect("old b-pub inc"),
            )
        })
        .await
        .unwrap();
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
    // While deleted (before recreate), live status route returns 404 (never leaks leftover row).
    let (del_status_code, _) = get(&c, "/bundles/b-pub/status").await;
    assert_eq!(del_status_code, reqwest::StatusCode::NOT_FOUND);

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

    // Headless control (before seeding the stale row and WITHOUT calling `publisher.render`, so
    // `edge`'s manifest still names `h_pub_old`): direct `current_heads` and trial reads must not
    // treat `h_pub_old` as current while `inc_old` is unretired and `inc_new` has not built.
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
        "edge manifest must still name h_pub_old before publication-fallback test"
    );
    let now_real = jiff::Timestamp::now();
    let from = now_real - jiff::SignedDuration::from_hours(24);
    let to = now_real + jiff::SignedDuration::from_hours(24);
    let (heads_now, trial_head_now, cov_now) = c
        .state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>((
                picket_core::compiler::store::current_heads(db)?,
                picket_core::logs::trial::current_head(db, "b-pub")?,
                picket_core::logs::trial::coverage_rows(db, "p-pub", "b-pub", from, to)?,
            ))
        })
        .await
        .unwrap();
    assert!(
        !heads_now.contains_key("b-pub"),
        "current_heads excludes stale b-pub: {heads_now:?}"
    );
    assert_eq!(trial_head_now, None, "trial::current_head excludes stale b-pub");
    assert!(
        !cov_now.has_build,
        "trial coverage must not mark replacement complete from historical bundle_versions"
    );

    // Backdate `last_used_at` on `h_pub_old` AND explicitly seed a stale `bundle_builds` row still
    // pointing to `h_pub_old` under `old_pub_inc` WHILE `edge`'s current manifest still names
    // `h_pub_old`, so `effective_edge_heads`'s legacy-continuity fallback, `current_heads`, trial
    // reads, retention, versions, and metrics must all enforce incarnation ownership directly.
    let stale_used = picket_core::util::ts(&(jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1)));
    let h_pub_old_ret = h_pub_old.clone();
    let stale_used_w = stale_used.clone();
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE bundle_versions SET last_used_at = ?3 WHERE bundle_id = ?1 AND head_id = ?2",
                rusqlite::params!["b-pub", h_pub_old_ret, stale_used_w],
            )?;
            let stale_state = serde_json::json!({ "incarnation": old_pub_inc, "attempt": 1 }).to_string();
            db.execute(
                "UPDATE bundle_builds SET status = 'ok', head_id = ?1, state_json = ?2 WHERE bundle_id = 'b-pub'",
                rusqlite::params![h_pub_old_ret, stale_state],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (seeded_head, seeded_inc): (Option<String>, Option<i64>) = c
        .state
        .db
        .read(|db| {
            let row = picket_core::compiler::store::build_row(db, "b-pub")?.expect("seeded b-pub row");
            Ok::<_, anyhow::Error>((row.head_id, row.state.incarnation))
        })
        .await
        .unwrap();
    assert_eq!(seeded_head.as_deref(), Some(h_pub_old.as_str()));
    assert_eq!(seeded_inc, Some(old_pub_inc));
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
        "edge manifest must still name h_pub_old immediately prior to seeded stale-row render"
    );

    // Render edge publication, `current_heads`, and trial reads WITH both `edge`'s current manifest
    // and the stale old-owned `bundle_builds` row still pointing to `h_pub_old` (while retirement
    // and the replacement build stay paused).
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
        "edge publication must drop stale old-owned head_id even when current manifest still named it"
    );
    let (heads_seeded, trial_head_seeded, cov_seeded) = c
        .state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>((
                picket_core::compiler::store::current_heads(db)?,
                picket_core::logs::trial::current_head(db, "b-pub")?,
                picket_core::logs::trial::coverage_rows(db, "p-pub", "b-pub", from, to)?,
            ))
        })
        .await
        .unwrap();
    assert!(
        !heads_seeded.contains_key("b-pub"),
        "current_heads must ignore stale old-owned head_id: {heads_seeded:?}"
    );
    assert_eq!(
        trial_head_seeded, None,
        "trial::current_head must ignore stale old-owned head_id"
    );
    assert!(
        !cov_seeded.has_build,
        "trial coverage must ignore stale old-owned head_id"
    );
    let ret_job = picket_core::compiler::retention::BundleRetention::of(&c.state);
    while picket_core::retention::RetentionHook::step(
        &ret_job,
        &picket_core::retention::RetentionCx::of(&c.state),
    )
    .await
    .unwrap()
        == picket_core::scheduler::Step::More
    {}
    let h_pub_old_check = h_pub_old.clone();
    let last_used_after: Option<String> = c
        .state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT last_used_at FROM bundle_versions WHERE bundle_id = 'b-pub' AND head_id = ?1",
                [h_pub_old_check],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        last_used_after.as_deref(),
        Some(stale_used.as_str()),
        "retention must not refresh stale/superseded bundle_builds head_id as current"
    );

    let (_, versions) = get(&c, "/bundles/b-pub/versions").await;
    let version_items = versions["items"].as_array().expect("versions items");
    assert!(
        version_items
            .iter()
            .any(|v| v["head"].as_str() == Some(h_pub_old.as_str())),
        "historical version stays available for history/replay: {versions}"
    );
    assert!(
        version_items.iter().all(|v| v["current"] == false),
        "versions API must not mark old head current for never-built replacement: {versions}"
    );
    let metric_rows = picket_core::metrics::export::bundle_rows(&c.state).await.unwrap();
    assert!(
        metric_rows.iter().all(|r| r.bundle != "b-pub"),
        "metrics export must not attribute old head to never-built replacement"
    );

    // Let old build retire and new incarnation build; publication & trial coverage now see `h_pub_new`.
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
    let cov_after = c
        .state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(picket_core::logs::trial::coverage_rows(
                db, "p-pub", "b-pub", from, to,
            )?)
        })
        .await
        .unwrap();
    assert!(
        cov_after.has_build,
        "trial coverage sees new live head once built"
    );

    // 3. Early setup read failure on explicit maintenance work (compaction):
    //    (a) on the SAME live bundle, retry after RETRY_AFTER preserves `compact` and executes
    //        `BuildEvent::Built` instead of returning `BuildEvent::UpToDate`;
    //    (b) on a freshly recreated bundle, unidentified setup read failure does not persist a
    //        terminal failure/alert or contaminate the new owner with old maintenance flags.
    c.state
        .compiler
        .fail_next_setup_read("b-rollback", "transient compaction setup read error");
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "b-rollback",
        Request {
            reasons: ["explicit shard compaction".into()].into(),
            compact: ["hot/0".to_string()].into(),
            ..Request::default()
        },
        Priority::P0,
    );
    match next_build(&c, &mut events, "b-rollback").await {
        BuildEvent::Failed { error, .. } => {
            assert!(error.contains("transient compaction setup read error"), "{error}")
        }
        other => panic!("expected early setup read failure: {other:?}"),
    }
    idle(&c).await;
    let p_compact = c.state.compiler.pending();
    assert!(
        p_compact.requested.is_empty() && p_compact.queued.is_empty() && p_compact.running.is_empty(),
        "retry waits cleanly for RETRY_AFTER: {p_compact:?}"
    );
    assert!(p_compact.retrying.iter().any(|(b, _)| b == "b-rollback"));
    assert_eq!(
        alert_state(&c, "bundle_build_failed:b-rollback").await,
        None,
        "early setup read failure must not raise alert"
    );
    time.advance(RETRY_AFTER + std::time::Duration::from_secs(65));
    let retry_outcome = next_build(&c, &mut events, "b-rollback").await;
    assert!(
        matches!(retry_outcome, BuildEvent::Built { head: Some(_), .. }),
        "requested compaction must run on retry rather than UpToDate: {retry_outcome:?}"
    );
    idle(&c).await;

    // 3(b): Fail early setup read on a maintenance request for old `b-rollback`, then delete &
    // recreate `b-rollback`, fail initial setup read on the replacement too, and verify clean
    // recovery without persisting a failure/alert or leaking old ownership.
    c.state
        .compiler
        .fail_next_setup_read("b-rollback", "old incarnation compaction read err");
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "b-rollback",
        Request {
            reasons: ["old compaction".into()].into(),
            compact: ["hot/0".to_string()].into(),
            rerank: true,
            force: true,
        },
        Priority::P0,
    );
    assert!(matches!(
        next_build(&c, &mut events, "b-rollback").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;

    let del_setup = ui(&c, Method::DELETE, "/bundles/b-rollback")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del_setup.status().is_success());
    assert_eq!(
        next_build(&c, &mut events, "b-rollback").await,
        BuildEvent::Retired {
            bundle: "b-rollback".into()
        }
    );
    idle(&c).await;

    c.state
        .compiler
        .fail_next_setup_read("b-rollback", "transient setup read error");
    let recreate_setup = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-rollback", "name": "SetupRetry", "feeds": [{"feed": "f"}]}))
        .send()
        .await
        .unwrap();
    assert!(recreate_setup.status().is_success());
    match next_build(&c, &mut events, "b-rollback").await {
        BuildEvent::Failed { error, .. } => assert!(error.contains("transient setup read error"), "{error}"),
        other => panic!("expected setup read failure event: {other:?}"),
    }
    idle(&c).await;

    let (_, st_unidentified) = get(&c, "/bundles/b-rollback/status").await;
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
        alert_state(&c, "bundle_build_failed:b-rollback").await,
        None,
        "must not raise bundle_build_failed alert against unknown owner"
    );
    assert!(
        c.state
            .compiler
            .pending()
            .retrying
            .iter()
            .any(|(b, _)| b == "b-rollback"),
        "unidentified setup read failure schedules RETRY_AFTER retry"
    );

    time.advance(RETRY_AFTER + std::time::Duration::from_secs(65));
    assert!(matches!(
        next_build(&c, &mut events, "b-rollback").await,
        BuildEvent::Built { head: Some(_), .. }
    ));
    idle(&c).await;
    let (_, st_setup_recovered) = get(&c, "/bundles/b-rollback/status").await;
    assert_eq!(st_setup_recovered["status"], "ok", "{st_setup_recovered}");
    assert_eq!(
        st_setup_recovered["attempt"].as_u64(),
        Some(1),
        "{st_setup_recovered}"
    );
}

/// Regression for Finding (1): `GET /bundles/{id}/status` and `GET /bundles/status` hold one
/// consistent SQLite read snapshot across `bundles` (definition + incarnation), `bundle_builds`,
/// `bundle_shards`, and `bundle_ip_shards` so a concurrent `DELETE` that seals an unowned row
/// before removing `bundles` can never tear across reads and expose the sealed pre-delete build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_detail_and_list_hold_consistent_snapshot_across_delete_seal() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    settled(&c).await;
    manual_feed(&c, "f", json!({})).await;
    save(&c, "f", "||a.example^\n||198.51.100.1^\n").await;
    idle(&c).await;

    // Part A: `GET /bundles/b-snap/status` paused between `incarnation` and `build_row`.
    put_entity(
        &c,
        "bundles",
        "b-snap",
        json!({"id": "b-snap", "name": "Snap", "feeds": [{"feed": "f"}]}),
    )
    .await;
    let h1 = settle(&c, "b-snap").await.expect("initial head");
    idle(&c).await;
    let inc1: i64 = c
        .state
        .db
        .write(|db| {
            db.execute(
                "UPDATE bundle_builds SET state_json = json_remove(state_json, '$.incarnation') WHERE bundle_id = 'b-snap'",
                [],
            )?;
            Ok::<_, anyhow::Error>(
                picket_core::compiler::store::incarnation(db, "b-snap")?.expect("inc1"),
            )
        })
        .await
        .unwrap();

    let (at_read_tx, at_read_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    c.state.compiler.pause_next_status_read(move || {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = at_read_tx.send(());
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = release_rx.recv();
    });

    let detail_req = ui(&c, Method::GET, "/bundles/b-snap/status");
    let detail_fut = tokio::spawn(async move {
        let r = detail_req.send().await.unwrap();
        let status = r.status();
        let body: serde_json::Value = r.json().await.unwrap();
        (status, body)
    });
    tokio::time::timeout(std::time::Duration::from_secs(15), at_read_rx)
        .await
        .expect("detail read paused after incarnation")
        .unwrap();

    // Hold retirement until the paused status read resumes so DELETE leaves the sealed row in
    // `bundle_builds` throughout the torn-read window (proving the read transaction snapshot).
    let (retire_rel_a_tx, retire_rel_a_rx) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_retire(Box::pin(async move {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = retire_rel_a_rx.await;
    }));

    // Commit a real HTTP DELETE while `detail_fut` is paused inside its SQLite read transaction:
    // this runs `seal_incarnation_before_delete` (stamping `inc1` onto `bundle_builds`) and removes `bundles`.
    let del = ui(&c, Method::DELETE, "/bundles/b-snap")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del.status().is_success());
    let (live_after_del, sealed_inc) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>((
                picket_core::compiler::store::incarnation(db, "b-snap")?,
                picket_core::compiler::store::build_state(db, "b-snap")?.and_then(|s| s.incarnation),
            ))
        })
        .await
        .unwrap();
    assert_eq!(live_after_del, None);
    assert_eq!(
        sealed_inc,
        Some(inc1),
        "sealed build row must remain present while paused detail read resumes"
    );

    release_tx.send(()).unwrap();
    let (detail_code, detail_body) = detail_fut.await.unwrap();
    assert_eq!(detail_code, reqwest::StatusCode::OK);
    assert_eq!(
        detail_body["status"], "never",
        "consistent pre-delete snapshot must not match post-delete sealed row (old head {h1}): {detail_body}"
    );
    assert_eq!(detail_body["head"], serde_json::Value::Null);
    assert!(detail_body["shards"].as_array().unwrap().is_empty());
    assert!(detail_body["ip_shards"].as_array().unwrap().is_empty());

    retire_rel_a_tx.send(()).ok();
    let (after_code, _) = get(&c, "/bundles/b-snap/status").await;
    assert_eq!(after_code, reqwest::StatusCode::NOT_FOUND);
    idle(&c).await;

    // Part B: `GET /bundles/status` list paused between `incarnations` and `build_rows`.
    put_entity(
        &c,
        "bundles",
        "b-snap",
        json!({"id": "b-snap", "name": "Snap2", "feeds": [{"feed": "f"}]}),
    )
    .await;
    let h2 = settle(&c, "b-snap").await.expect("second head");
    idle(&c).await;
    let inc2: i64 = c
        .state
        .db
        .write(|db| {
            db.execute(
                "UPDATE bundle_builds SET state_json = json_remove(state_json, '$.incarnation') WHERE bundle_id = 'b-snap'",
                [],
            )?;
            Ok::<_, anyhow::Error>(
                picket_core::compiler::store::incarnation(db, "b-snap")?.expect("inc2"),
            )
        })
        .await
        .unwrap();

    let (at_list_tx, at_list_rx) = tokio::sync::oneshot::channel::<()>();
    let (rel_list_tx, rel_list_rx) = std::sync::mpsc::channel::<()>();
    c.state.compiler.pause_next_status_read(move || {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = at_list_tx.send(());
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = rel_list_rx.recv();
    });

    let list_req = ui(&c, Method::GET, "/bundle-status");
    let list_fut = tokio::spawn(async move {
        let r = list_req.send().await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        r.json::<serde_json::Value>().await.unwrap()
    });
    tokio::time::timeout(std::time::Duration::from_secs(15), at_list_rx)
        .await
        .expect("status list paused after incarnations")
        .unwrap();

    let (retire_rel_b_tx, retire_rel_b_rx) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_retire(Box::pin(async move {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = retire_rel_b_rx.await;
    }));

    let del2 = ui(&c, Method::DELETE, "/bundles/b-snap")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del2.status().is_success());
    let (live_after_del2, sealed_inc2) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>((
                picket_core::compiler::store::incarnation(db, "b-snap")?,
                picket_core::compiler::store::build_state(db, "b-snap")?.and_then(|s| s.incarnation),
            ))
        })
        .await
        .unwrap();
    assert_eq!(live_after_del2, None);
    assert_eq!(
        sealed_inc2,
        Some(inc2),
        "sealed build row must remain present while paused list read resumes"
    );
    rel_list_tx.send(()).unwrap();

    let list_body = list_fut.await.unwrap();
    retire_rel_b_tx.send(()).ok();
    idle(&c).await;
    let item = list_body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["bundle"] == "b-snap")
        .expect("pre-delete snapshot includes b-snap");
    assert_eq!(
        item["status"], "never",
        "status list must not tear with post-delete sealed row (old head {h2}): {item}"
    );
    assert_eq!(item["head"], serde_json::Value::Null);

    let (_, list_after) = get(&c, "/bundle-status").await;
    assert!(
        list_after
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["bundle"] != "b-snap"),
        "post-delete status list omits deleted bundle: {list_after}"
    );
}

/// Regression for Finding (2): an incarnation-owned compaction retry is NOT lost when a `rerank`
/// request queues and hits an early setup read failure before identifying the incarnation; both
/// execute on retry for the same incarnation, and neither contaminates a replacement incarnation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_retains_owned_compaction_across_queued_rerank_setup_failure_and_recreate() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    settled(&c).await;
    manual_feed(&c, "f", json!({})).await;
    save(&c, "f", "||a.example^\n||b.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "b-comp",
        json!({
            "id": "b-comp",
            "name": "Comp",
            "hot_max_mib": 1,
            "feeds": [{"feed": "f", "tier": "auto"}]
        }),
    )
    .await;
    // Complete and release the initial auto-tier dry run so the cold-capable auto split is active
    // and rerank (`Phase::Rank`) actually runs on retry.
    let cx = picket_core::compiler::BuildCx::of(&c.state);
    picket_core::compiler::tier::submit_dry_runs(&cx).await;
    let _ = settle(&c, "b-comp").await;
    idle(&c).await;

    // Seed a delta on `hot/0` so we can verify compaction actually rebases it (`base_seq` advances),
    // and seed a sentinel `state.tier` (`hot_tier_over: true`) so we can prove rerank (`Phase::Rank`)
    // also executed on retry separately from compaction.
    save(&c, "f", "||a.example^\n||b.example^\n||c.example^\n").await;
    let _ = settle(&c, "b-comp").await;
    idle(&c).await;
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE bundle_builds SET state_json = json_set(state_json, '$.tier', json('{\"enter\":null,\"stay\":null,\"hot_tier_over\":true}')) WHERE bundle_id = 'b-comp'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let tier_before = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(
                picket_core::compiler::store::build_state(db, "b-comp")?.and_then(|s| s.tier),
            )
        })
        .await
        .unwrap();
    assert!(
        tier_before.as_ref().is_some_and(|t| t.hot_tier_over),
        "sentinel tier cutoffs seeded before rerank retry: {tier_before:?}"
    );
    let base_seq_before: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT base_seq FROM bundle_shards WHERE bundle_id = 'b-comp' AND part = 'hot' AND shard = 0",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();

    // 1. Fail a compaction attempt AFTER identifying `inc1` -> `RetryWork.owned` stores `(inc1, compact: ["hot/0"])`.
    let mut events = c.state.compiler.events();
    c.state
        .compiler
        .fail_next_build("b-comp", "transient compaction failure");
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "b-comp",
        Request {
            reasons: ["compact hot/0".into()].into(),
            compact: ["hot/0".to_string()].into(),
            ..Request::default()
        },
        Priority::P0,
    );
    assert!(matches!(
        next_build(&c, &mut events, "b-comp").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;

    // 2. While `owned` compaction waits for retry, a `rerank` request queues and hits an EARLY
    //    setup read failure BEFORE identifying the incarnation. Neither the owned compaction nor
    //    the queued rerank may be lost.
    c.state
        .compiler
        .fail_next_setup_read("b-comp", "early setup read error on rerank");
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "b-comp",
        Request {
            reasons: ["queued rerank".into()].into(),
            rerank: true,
            ..Request::default()
        },
        Priority::P0,
    );
    assert!(matches!(
        next_build(&c, &mut events, "b-comp").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;

    // 3. Advance past RETRY_AFTER: the retry runs for `inc1` and executes the preserved compaction
    //    (`base_seq` on `hot/0` advances and `deltas == 0`).
    time.advance(RETRY_AFTER + std::time::Duration::from_secs(65));
    let built = next_build(&c, &mut events, "b-comp").await;
    assert!(
        matches!(built, BuildEvent::Built { head: Some(_), .. }),
        "expected preserved compaction retry to build: {built:?}"
    );
    idle(&c).await;
    let (base_seq_after, deltas_after): (i64, i64) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT base_seq, deltas FROM bundle_shards WHERE bundle_id = 'b-comp' AND part = 'hot' AND shard = 0",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert!(
        base_seq_after > base_seq_before && deltas_after == 0,
        "preserved compaction must rebase hot/0 (before={base_seq_before}, after={base_seq_after}, deltas={deltas_after})"
    );
    let tier_after = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(
                picket_core::compiler::store::build_state(db, "b-comp")?.and_then(|s| s.tier),
            )
        })
        .await
        .unwrap();
    assert_ne!(
        tier_after, tier_before,
        "preserved rerank flag must execute Phase::Rank and recompute tier cutoffs (before={tier_before:?}, after={tier_after:?})"
    );
    assert!(
        tier_after.as_ref().is_some_and(|t| !t.hot_tier_over),
        "recomputed cutoffs must clear sentinel hot_tier_over: {tier_after:?}"
    );

    // 4. Repeat owned compaction failure + queued rerank setup failure, then delete & recreate as a
    //    new incarnation while config watch is paused: the new incarnation must build fresh without
    //    inheriting the old incarnation's retry work.
    c.state
        .compiler
        .fail_next_build("b-comp", "old inc compaction failure");
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "b-comp",
        Request {
            reasons: ["old compact".into()].into(),
            compact: ["hot/0".to_string()].into(),
            ..Request::default()
        },
        Priority::P0,
    );
    assert!(matches!(
        next_build(&c, &mut events, "b-comp").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;

    c.state
        .compiler
        .fail_next_setup_read("b-comp", "old inc rerank setup err");
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "b-comp",
        Request {
            reasons: ["old rerank".into()].into(),
            rerank: true,
            ..Request::default()
        },
        Priority::P0,
    );
    assert!(matches!(
        next_build(&c, &mut events, "b-comp").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;

    let del = ui(&c, Method::DELETE, "/bundles/b-comp")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del.status().is_success());
    assert_eq!(
        next_build(&c, &mut events, "b-comp").await,
        BuildEvent::Retired {
            bundle: "b-comp".into()
        }
    );
    idle(&c).await;
    assert!(
        c.state
            .compiler
            .pending()
            .retrying
            .iter()
            .all(|(b, _)| b != "b-comp"),
        "retiring old incarnation clears its retry timer and carried work"
    );

    let recreate = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-comp", "name": "Comp2", "feeds": [{"feed": "f"}]}))
        .send()
        .await
        .unwrap();
    assert!(recreate.status().is_success());
    assert!(matches!(
        next_build(&c, &mut events, "b-comp").await,
        BuildEvent::Built { head: Some(_), .. }
    ));
    idle(&c).await;
    let (_, st_new) = get(&c, "/bundles/b-comp/status").await;
    assert_eq!(st_new["status"], "ok");
    assert_eq!(st_new["attempt"].as_u64(), Some(1));
}

/// Verifies durable per-incarnation causal `build_revisions` (`<incarnation>:<config_seq>`) and
/// status watermarks (`attempt_config_seq`, `built_config_seq`) across:
/// - resaving a previously failed or succeeded cold-tier definition (reusable definition hash);
/// - tiering dry-run hold (held attempts advance `attempt_config_seq` without advancing
///   `built_config_seq` until the proposed split actually releases and commits);
/// - mid-flight `A -> B -> A` bounce while an older build of `A` is paused before commit;
/// - core restart recovering an unseen `config_seq` even when `definition_hash` already matched;
/// - `POST /config/impact` previews rolling back without bumping `config_seq`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn causal_build_revisions_survive_repeated_cold_definitions_inflight_and_restart() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    settled(&c).await;
    manual_feed(&c, "f", json!({})).await;
    save(&c, "f", "||ads.example^\n||tracker.example^\n").await;
    idle(&c).await;

    let mut events = c.state.compiler.events();

    // 1. Create hot bundle (`config_seq = 1`) and verify initial build satisfies seq 1.
    let create = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-causal", "name": "Causal", "feeds": [{"feed": "f"}]}))
        .send()
        .await
        .unwrap();
    assert!(create.status().is_success());
    let create_body: serde_json::Value = create.json().await.unwrap();
    let hash_hot = create_body["effects"]["build_definitions"]["b-causal"]
        .as_str()
        .expect("hot def hash")
        .to_string();
    let rev1 = create_body["effects"]["build_revisions"]["b-causal"]
        .as_str()
        .expect("rev1")
        .to_string();
    let (inc, seq1) = rev1.split_once(':').expect("inc:seq");
    let inc = inc.to_string();
    assert_eq!(seq1, "1", "{create_body}");

    assert!(matches!(
        next_build(&c, &mut events, "b-causal").await,
        BuildEvent::Built { head: Some(_), .. }
    ));
    idle(&c).await;
    let (_, st1) = get(&c, "/bundles/b-causal/status").await;
    assert_eq!(st1["status"], "ok", "{st1}");
    assert_eq!(st1["incarnation"].as_str(), Some(inc.as_str()), "{st1}");
    assert_eq!(st1["attempt"].as_u64(), Some(1), "{st1}");
    assert_eq!(st1["attempt_config_seq"].as_u64(), Some(1), "{st1}");
    assert_eq!(st1["built_config_seq"].as_u64(), Some(1), "{st1}");
    assert_eq!(st1["built_definition_hash"].as_str(), Some(hash_hot.as_str()));

    // Preview (`POST /config/impact`) must roll back without bumping `config_seq` or returning `build_revisions`.
    let preview = ui(&c, Method::POST, "/config/impact")
        .json(&json!({
            "kind": "bundle",
            "op": "put",
            "id": "b-causal",
            "body": {"id": "b-causal", "name": "Causal", "feeds": [{"feed": "f", "tier": "cold"}]}
        }))
        .send()
        .await
        .unwrap();
    assert!(preview.status().is_success());
    let preview_body: serde_json::Value = preview.json().await.unwrap();
    assert_eq!(
        preview_body["accepted"], true,
        "impact preview must accept the cold-tier edit: {preview_body}"
    );
    assert!(
        preview_body["affected"]["builds"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("b-causal"))),
        "impact preview must exercise the cold-tier build delta for b-causal: {preview_body}"
    );
    assert!(
        preview_body["affected"].get("build_revisions").is_none(),
        "preview must not mint build_revisions: {preview_body}"
    );

    // 2. Save cold-tier definition (`config_seq = 2`) with dry-runs paused and injected failure:
    //    records failed attempt with `attempt_config_seq = 2` while `built_config_seq` stays `1`.
    c.state.compiler.set_dry_runs_paused(true);
    c.state.compiler.fail_next_build("b-causal", "cold tier fail");
    let cold_body = json!({"id": "b-causal", "name": "Causal", "feeds": [{"feed": "f", "tier": "cold"}]});
    let put_cold1 = ui(&c, Method::PUT, "/bundles/b-causal")
        .json(&cold_body)
        .send()
        .await
        .unwrap();
    assert!(put_cold1.status().is_success());
    let cold1_out: serde_json::Value = put_cold1.json().await.unwrap();
    let hash_cold = cold1_out["effects"]["build_definitions"]["b-causal"]
        .as_str()
        .expect("cold def hash")
        .to_string();
    assert_ne!(hash_cold, hash_hot);
    assert_eq!(
        cold1_out["effects"]["build_revisions"]["b-causal"].as_str(),
        Some(format!("{inc}:2").as_str()),
        "{cold1_out}"
    );
    assert!(matches!(
        next_build(&c, &mut events, "b-causal").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;
    let (_, st2) = get(&c, "/bundles/b-causal/status").await;
    assert_eq!(st2["status"], "failed", "{st2}");
    assert_eq!(st2["attempt"].as_u64(), Some(2), "{st2}");
    assert_eq!(
        st2["attempt_saved_definition_hash"].as_str(),
        Some(hash_cold.as_str()),
        "{st2}"
    );
    assert_eq!(st2["attempt_config_seq"].as_u64(), Some(2), "{st2}");
    assert_eq!(st2["built_config_seq"].as_u64(), Some(1), "{st2}");

    // 3. Edit back to hot (`config_seq = 3`): builds ok (`built_config_seq = 3`).
    let hot_body = json!({"id": "b-causal", "name": "Causal", "feeds": [{"feed": "f"}]});
    let put_hot = ui(&c, Method::PUT, "/bundles/b-causal")
        .json(&hot_body)
        .send()
        .await
        .unwrap();
    assert!(put_hot.status().is_success());
    let hot_out: serde_json::Value = put_hot.json().await.unwrap();
    assert_eq!(
        hot_out["effects"]["build_revisions"]["b-causal"].as_str(),
        Some(format!("{inc}:3").as_str()),
        "{hot_out}"
    );
    assert!(matches!(
        next_build(&c, &mut events, "b-causal").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let (_, st3) = get(&c, "/bundles/b-causal/status").await;
    assert_eq!(st3["status"], "ok", "{st3}");
    assert_eq!(st3["attempt_config_seq"].as_u64(), Some(3), "{st3}");
    assert_eq!(st3["built_config_seq"].as_u64(), Some(3), "{st3}");

    // 4. Resave the SAME reusable cold-tier definition (`config_seq = 4`) while dry-runs are paused:
    //    held check advances `attempt_config_seq = 4`, but `built_config_seq` MUST stay `3` until
    //    the dry run releases and the actual cold split commits!
    let put_cold2 = ui(&c, Method::PUT, "/bundles/b-causal")
        .json(&cold_body)
        .send()
        .await
        .unwrap();
    assert!(put_cold2.status().is_success());
    let cold2_out: serde_json::Value = put_cold2.json().await.unwrap();
    assert_eq!(
        cold2_out["effects"]["build_definitions"]["b-causal"].as_str(),
        Some(hash_cold.as_str()),
        "reusable cold hash matches previous save: {cold2_out}"
    );
    assert_eq!(
        cold2_out["effects"]["build_revisions"]["b-causal"].as_str(),
        Some(format!("{inc}:4").as_str()),
        "{cold2_out}"
    );
    assert!(matches!(
        next_build(&c, &mut events, "b-causal").await,
        BuildEvent::UpToDate { .. }
    ));
    idle(&c).await;
    let (_, st4_held) = get(&c, "/bundles/b-causal/status").await;
    assert_eq!(st4_held["status"], "ok", "{st4_held}");
    assert_eq!(st4_held["attempt_config_seq"].as_u64(), Some(4), "{st4_held}");
    assert_eq!(
        st4_held["built_config_seq"].as_u64(),
        Some(3),
        "held split must not advance built_config_seq to 4: {st4_held}"
    );
    assert_eq!(
        st4_held["built_definition_hash"].as_str(),
        Some(hash_hot.as_str()),
        "{st4_held}"
    );

    // Unpause dry runs: the dry run releases cold split and commits `built_config_seq = 4`.
    c.state.compiler.set_dry_runs_paused(false);
    picket_core::compiler::tier::submit_dry_runs(&picket_core::compiler::BuildCx::of(&c.state)).await;
    assert!(matches!(
        next_build(&c, &mut events, "b-causal").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let (_, st4_done) = get(&c, "/bundles/b-causal/status").await;
    assert_eq!(st4_done["status"], "ok", "{st4_done}");
    assert_eq!(
        st4_done["built_definition_hash"].as_str(),
        Some(hash_cold.as_str()),
        "{st4_done}"
    );
    assert_eq!(st4_done["attempt_config_seq"].as_u64(), Some(4), "{st4_done}");
    assert_eq!(st4_done["built_config_seq"].as_u64(), Some(4), "{st4_done}");

    // 5. Mid-flight `A -> B -> A` bounce while an older build of `A` (`observed_config_seq = 4`)
    //    is paused right before commit: committing the older build must keep `built_config_seq = 4`
    //    and immediately schedule a follow-up build that advances `built_config_seq` to `6`.
    //    Pause dry runs across the bounce so no background DryRunJob races the deterministic
    //    `fail_next_up_to_date_write` check below (`cold` is already the released split).
    c.state.compiler.set_dry_runs_paused(true);
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    c.state.compiler.pause_next_commit(Box::pin(async move {
        entered_tx.send(()).ok();
        release_rx.await.ok();
    }));
    request_bundle(&c, "b-causal", "inflight check", true);
    tokio::time::timeout(common::wait::LIMIT, entered_rx)
        .await
        .expect("build entered commit pause")
        .unwrap();

    let put_b = ui(&c, Method::PUT, "/bundles/b-causal")
        .json(&hot_body)
        .send()
        .await
        .unwrap();
    assert!(put_b.status().is_success());
    let b_out: serde_json::Value = put_b.json().await.unwrap();
    assert_eq!(
        b_out["effects"]["build_revisions"]["b-causal"].as_str(),
        Some(format!("{inc}:5").as_str())
    );
    let put_a_again = ui(&c, Method::PUT, "/bundles/b-causal")
        .json(&cold_body)
        .send()
        .await
        .unwrap();
    assert!(put_a_again.status().is_success());
    let a_again_out: serde_json::Value = put_a_again.json().await.unwrap();
    assert_eq!(
        a_again_out["effects"]["build_revisions"]["b-causal"].as_str(),
        Some(format!("{inc}:6").as_str()),
        "{a_again_out}"
    );

    // Inject a transient `record_up_to_date` write error on the follow-up check so we verify BOTH:
    // (a) the older commit strictly kept `built_config_seq == 4` (never claiming seq 6);
    // (b) a failed `record_up_to_date` schedules a retry instead of falsely announcing `UpToDate`.
    c.state
        .compiler
        .fail_next_up_to_date_write("b-causal", "transient up-to-date write error");
    release_tx.send(()).unwrap();
    assert!(matches!(
        next_build(&c, &mut events, "b-causal").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let (_, st4_mid) = get(&c, "/bundles/b-causal/status").await;
    assert_eq!(st4_mid["status"], "ok", "{st4_mid}");
    assert_eq!(
        st4_mid["built_config_seq"].as_u64(),
        Some(4),
        "older commit must stay at built_config_seq=4 while failed up-to-date waits for retry: {st4_mid}"
    );
    assert!(
        c.state
            .compiler
            .pending()
            .retrying
            .iter()
            .any(|(b, _)| b == "b-causal"),
        "failed record_up_to_date must schedule automatic retry: {:?}",
        c.state.compiler.pending()
    );
    assert!(
        events.try_recv().is_err(),
        "failed record_up_to_date must not announce BuildEvent::UpToDate"
    );

    // Advance past RETRY_AFTER: automatic retry records up-to-date for seq 6 and announces UpToDate.
    time.advance(RETRY_AFTER + std::time::Duration::from_secs(65));
    assert!(matches!(
        next_build(&c, &mut events, "b-causal").await,
        BuildEvent::UpToDate { .. } | BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let (_, st6) = get(&c, "/bundles/b-causal/status").await;
    assert_eq!(st6["status"], "ok", "{st6}");
    assert_eq!(st6["built_definition_hash"].as_str(), Some(hash_cold.as_str()));
    assert_eq!(st6["attempt_config_seq"].as_u64(), Some(6), "{st6}");
    assert_eq!(st6["built_config_seq"].as_u64(), Some(6), "{st6}");

    // 6. Restart durability: an unseen `config_seq = 8` (from `cold -> hot -> cold` saved right
    //    before shutdown / offline) is recovered by `derive_pending_inner` on startup even though
    //    `definition_hash` already equals `hash_cold` and `status == "ok"`.
    let attempt_before_restart = st6["attempt"].as_u64().unwrap();
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    {
        let mut conn = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
        let tx = conn.transaction().unwrap();
        let out_hot = picket_core::config::change::apply(
            &tx,
            picket_core::config::model::EntityKind::Bundle,
            picket_core::config::change::Op::Update("b-causal".into(), hot_body),
            &picket_core::config::change::Actor::cli(),
            None,
        )
        .unwrap();
        assert_eq!(
            out_hot.build_revisions.get("b-causal").map(String::as_str),
            Some(format!("{inc}:7").as_str())
        );
        tx.commit().unwrap();
        let tx = conn.transaction().unwrap();
        let out_cold = picket_core::config::change::apply(
            &tx,
            picket_core::config::model::EntityKind::Bundle,
            picket_core::config::change::Op::Update("b-causal".into(), cold_body),
            &picket_core::config::change::Actor::cli(),
            None,
        )
        .unwrap();
        assert_eq!(
            out_cold.build_revisions.get("b-causal").map(String::as_str),
            Some(format!("{inc}:8").as_str())
        );
        tx.commit().unwrap();
        // Verify pre-restart state still sits at seq 6 while durable config_seq is 8.
        let pre = picket_core::compiler::store::build_state(&conn, "b-causal")
            .unwrap()
            .unwrap();
        assert_eq!(pre.config_seq, 8);
        assert_eq!(pre.attempt_config_seq, 6);
        assert_eq!(pre.built_config_seq, 6);
    }

    let c2 = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    settled(&c2).await;
    idle(&c2).await;
    let (_, st8) = get(&c2, "/bundles/b-causal/status").await;
    assert_eq!(st8["status"], "ok", "{st8}");
    assert_eq!(st8["built_definition_hash"].as_str(), Some(hash_cold.as_str()));
    assert!(
        st8["attempt"].as_u64().unwrap_or(0) > attempt_before_restart,
        "restart must run verification attempt for unseen config_seq=8: {st8}"
    );
    assert_eq!(st8["attempt_config_seq"].as_u64(), Some(8), "{st8}");
    assert_eq!(st8["built_config_seq"].as_u64(), Some(8), "{st8}");
}

/// Regression for Finding (1): deleting and recreating a bundle with the same ID creates a new
/// incarnation whose `tier_dry_runs` state (reads, writes, release, restart, and any late
/// completion from an earlier incarnation's in-flight `DryRunJob`) is strictly scoped to the live
/// incarnation and never inherits a deleted incarnation's start/finish or released split.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recreated_bundle_dry_run_is_incarnation_scoped_across_recreate_restart_and_late_write() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    settled(&c).await;
    manual_feed(&c, "f", json!({})).await;
    save(&c, "f", "||a.example^\n||b.example^\n").await;
    idle(&c).await;

    let cold_body = json!({
        "id": "b-tier",
        "name": "Tiered",
        "purpose": "block",
        "feeds": [{"feed": "f", "tier": "cold"}],
    });

    // 1. First incarnation (`inc1`): create cold block bundle, wait for dry run and cold build.
    let create1 = ui(&c, Method::POST, "/bundles")
        .json(&cold_body)
        .send()
        .await
        .unwrap();
    assert!(create1.status().is_success());
    let out1: serde_json::Value = create1.json().await.unwrap();
    let hash_cold = out1["effects"]["build_definitions"]["b-tier"]
        .as_str()
        .expect("cold def_hash")
        .to_string();

    // Wait until inc1 finishes its dry run and releases its cold split.
    common::wait::Signals::of(&c.state)
        .until("inc1 cold build and dry run complete", || async {
            let (code, st) = get(&c, "/bundles/b-tier/status").await;
            code == reqwest::StatusCode::OK
                && st["status"] == "ok"
                && st["built_definition_hash"].as_str() == Some(hash_cold.as_str())
                && st["dry_run"]["status"] == "done"
        })
        .await;
    idle(&c).await;

    let (_, st1) = get(&c, "/bundles/b-tier/status").await;
    let inc1 = st1["incarnation"].as_str().expect("inc1").to_string();
    let inc1_started = st1["dry_run"]["started_at"]
        .as_str()
        .expect("inc1 started_at")
        .to_string();
    let inc1_finished = st1["dry_run"]["finished_at"]
        .as_str()
        .expect("inc1 finished_at")
        .to_string();

    // 2. Advance clock, pause dry runs, delete and recreate `b-tier` (`inc2`) with the exact same
    //    cold proposal: `inc2` must NOT inherit `inc1`'s `dry_run` start/finish or `released_json`,
    //    and its initial build must stay held hot until `inc2` completes its own dry run.
    time.advance(std::time::Duration::from_secs(90));
    c.state.compiler.set_dry_runs_paused(true);

    let del1 = ui(&c, Method::DELETE, "/bundles/b-tier")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del1.status().is_success());
    let dry_rows_after_delete: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT COUNT(*) FROM tier_dry_runs WHERE bundle_id = 'b-tier'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        dry_rows_after_delete, 0,
        "DELETE /bundles/b-tier must remove prior incarnation's tier_dry_runs row"
    );

    idle(&c).await;
    let create2 = ui(&c, Method::POST, "/bundles")
        .json(&cold_body)
        .send()
        .await
        .unwrap();
    assert!(create2.status().is_success());
    common::wait::Signals::of(&c.state)
        .until("inc2 initial held build completes", || async {
            let (code, st) = get(&c, "/bundles/b-tier/status").await;
            code == reqwest::StatusCode::OK
                && st["incarnation"].as_str() != Some(inc1.as_str())
                && st["status"] == "ok"
                && !st["building"].as_bool().unwrap_or(true)
        })
        .await;
    idle(&c).await;

    let (_, st2_held) = get(&c, "/bundles/b-tier/status").await;
    let inc2 = st2_held["incarnation"].as_str().expect("inc2").to_string();
    assert_ne!(inc2, inc1);
    assert!(
        st2_held["dry_run"].is_null(),
        "recreated inc2 must not inherit inc1's dry_run before running its own: {st2_held}"
    );
    assert_ne!(
        st2_held["built_definition_hash"].as_str(),
        Some(hash_cold.as_str()),
        "recreated inc2 must hold cold split instead of inheriting inc1's release: {st2_held}"
    );

    // 3. Restart core while `inc2` still has no dry run: after restart, `inc2` runs its own fresh
    //    dry run with new timestamps strictly newer than `inc1` and releases the cold split.
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);

    let c2 = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    settled(&c2).await;

    common::wait::Signals::of(&c2.state)
        .until("inc2 dry run and cold release complete after restart", || async {
            let (code, st) = get(&c2, "/bundles/b-tier/status").await;
            code == reqwest::StatusCode::OK
                && st["status"] == "ok"
                && st["built_definition_hash"].as_str() == Some(hash_cold.as_str())
                && st["dry_run"]["status"] == "done"
        })
        .await;
    idle(&c2).await;

    let (_, st2_done) = get(&c2, "/bundles/b-tier/status").await;
    let inc2_started = st2_done["dry_run"]["started_at"]
        .as_str()
        .expect("inc2 started_at")
        .to_string();
    let inc2_finished = st2_done["dry_run"]["finished_at"]
        .as_str()
        .expect("inc2 finished_at")
        .to_string();
    assert_ne!(inc2_started, inc1_started, "inc2 must record fresh started_at");
    assert_ne!(inc2_finished, inc1_finished, "inc2 must record fresh finished_at");
    assert!(
        inc2_started > inc1_finished,
        "inc2 started_at ({inc2_started}) must be strictly after inc1 finished_at ({inc1_finished})"
    );

    // 4. Late completion race: pause `inc3`'s `DryRunJob` right before storing completion, then
    //    delete + recreate `b-tier` as `inc4` (with new dry runs paused), release `inc3`'s stale
    //    write, and verify `inc3` writes nothing into `inc4`'s `tier_dry_runs` and does not
    //    release `inc4`'s cold split.
    time.advance(std::time::Duration::from_secs(90));
    let (at_store_tx, at_store_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_store_tx, release_store_rx) = tokio::sync::oneshot::channel::<()>();
    c2.state.compiler.pause_next_dry_run_store(Box::pin(async move {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = at_store_tx.send(());
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = release_store_rx.await;
    }));

    let del2 = ui(&c2, Method::DELETE, "/bundles/b-tier")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del2.status().is_success());
    let create3 = ui(&c2, Method::POST, "/bundles")
        .json(&cold_body)
        .send()
        .await
        .unwrap();
    assert!(create3.status().is_success());

    tokio::time::timeout(common::wait::LIMIT, at_store_rx)
        .await
        .expect("inc3 dry run paused before storing completion")
        .unwrap();

    // Freeze new dry runs and replace `inc3` with `inc4` via API while `inc3` is poised to store.
    c2.state.compiler.set_dry_runs_paused(true);
    let del3 = ui(&c2, Method::DELETE, "/bundles/b-tier")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del3.status().is_success());
    let create4 = ui(&c2, Method::POST, "/bundles")
        .json(&cold_body)
        .send()
        .await
        .unwrap();
    assert!(create4.status().is_success());

    // Release `inc3`'s late completion write and let the heavy lane drain.
    release_store_tx.send(()).unwrap();
    common::wait::Signals::of(&c2.state)
        .until("inc4 held build settled", || async {
            let (code, st) = get(&c2, "/bundles/b-tier/status").await;
            code == reqwest::StatusCode::OK
                && st["status"] == "ok"
                && !st["building"].as_bool().unwrap_or(true)
        })
        .await;
    idle(&c2).await;

    let (_, st4_held) = get(&c2, "/bundles/b-tier/status").await;
    let inc4 = st4_held["incarnation"].as_str().expect("inc4").to_string();
    assert_ne!(inc4, inc2);
    assert!(
        st4_held["dry_run"].is_null(),
        "stale late dry run from inc3 must not populate inc4 dry_run: {st4_held}"
    );
    assert_ne!(
        st4_held["built_definition_hash"].as_str(),
        Some(hash_cold.as_str()),
        "stale late dry run from inc3 must not release inc4 cold split: {st4_held}"
    );
    let dry_rows_inc4: i64 = c2
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT COUNT(*) FROM tier_dry_runs WHERE bundle_id = 'b-tier'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(dry_rows_inc4, 0, "inc3 late completion must write zero rows");

    // Unpause dry runs: `inc4` runs its own dry run and releases cleanly.
    c2.state.compiler.set_dry_runs_paused(false);
    picket_core::compiler::tier::submit_dry_runs(&picket_core::compiler::BuildCx::of(&c2.state)).await;
    common::wait::Signals::of(&c2.state)
        .until("inc4 own dry run and cold release complete", || async {
            let (code, st) = get(&c2, "/bundles/b-tier/status").await;
            code == reqwest::StatusCode::OK
                && st["status"] == "ok"
                && st["built_definition_hash"].as_str() == Some(hash_cold.as_str())
                && st["dry_run"]["status"] == "done"
        })
        .await;
    idle(&c2).await;
}

/// Regression for Finding (4): first-build failures with `head: null` and `built_at: null` raise
/// `bundle_build_failed` stating there is no built version yet (never claiming edges keep a
/// previous version), while failures after a headless or published build report exact previous-
/// version semantics and keep `details.has_previous_version` / `has_published_version` accurate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_build_failure_alert_and_subsequent_failure_distinguish_previous_version() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    settled(&c).await;
    manual_feed(&c, "f", json!({})).await;
    save(&c, "f", "||a.example^\n").await;
    idle(&c).await;

    let mut events = c.state.compiler.events();

    // 1. Block bundle first-build failure (`head == null && built_at == null`).
    c.state.compiler.fail_next_build("b-fail-copy", "disk full");
    let create = ui(&c, Method::POST, "/bundles")
        .json(
            &json!({"id": "b-fail-copy", "name": "Fail Copy", "purpose": "block", "feeds": [{"feed": "f"}]}),
        )
        .send()
        .await
        .unwrap();
    assert!(create.status().is_success());
    assert!(matches!(
        next_build(&c, &mut events, "b-fail-copy").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;

    let (_, st_first) = get(&c, "/bundles/b-fail-copy/status").await;
    assert_eq!(st_first["status"], "failed", "{st_first}");
    assert!(st_first["head"].is_null(), "{st_first}");
    assert!(st_first["built_at"].is_null(), "{st_first}");

    let (_, alerts_first) = get(&c, "/alerts?kind=bundle_build_failed").await;
    let first_alert = alerts_first["items"]
        .as_array()
        .expect("alerts items")
        .iter()
        .find(|a| a["bundle"].as_str() == Some("b-fail-copy"))
        .expect("bundle_build_failed alert for b-fail-copy");
    let first_title = first_alert["title"].as_str().expect("title");
    assert_eq!(
        first_title,
        "Bundle b-fail-copy failed to build; there is no built version yet"
    );
    assert!(
        !first_title.to_lowercase().contains("previous version"),
        "first build failure must not claim a previous version: {first_title}"
    );
    assert_eq!(first_alert["details"]["has_previous_version"], json!(false));
    assert_eq!(first_alert["details"]["has_published_version"], json!(false));
    assert_eq!(first_alert["details"]["purpose"], json!("block"));

    // 2. Build succeeds -> alert resolves -> subsequent build fails with published `head != null`.
    let build_ok = ui(&c, Method::POST, "/bundles/b-fail-copy/build")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(build_ok.status().is_success());
    assert!(matches!(
        next_build(&c, &mut events, "b-fail-copy").await,
        BuildEvent::Built { head: Some(_), .. }
    ));
    idle(&c).await;

    c.state.compiler.fail_next_build("b-fail-copy", "second boom");
    let build_fail2 = ui(&c, Method::POST, "/bundles/b-fail-copy/build")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(build_fail2.status().is_success());
    assert!(matches!(
        next_build(&c, &mut events, "b-fail-copy").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;

    let (_, st_second) = get(&c, "/bundles/b-fail-copy/status").await;
    assert_eq!(st_second["status"], "failed", "{st_second}");
    assert!(st_second["head"].is_string(), "{st_second}");
    assert!(st_second["built_at"].is_string(), "{st_second}");

    let (_, alerts_second) = get(&c, "/alerts?kind=bundle_build_failed").await;
    let second_alert = alerts_second["items"]
        .as_array()
        .expect("alerts items")
        .iter()
        .find(|a| a["bundle"].as_str() == Some("b-fail-copy"))
        .expect("updated bundle_build_failed alert for b-fail-copy");
    assert_eq!(
        second_alert["title"].as_str(),
        Some("Bundle b-fail-copy failed to build; edges keep its previous version")
    );
    assert_eq!(second_alert["details"]["has_previous_version"], json!(true));
    assert_eq!(second_alert["details"]["has_published_version"], json!(true));

    // 3. Headless (`reference`) bundle: first failure has no built version; failure after a
    //    headless build (`head == null && built_at != null`) says the previous version stays
    //    without claiming edges keep a published version.
    c.state.compiler.fail_next_build("b-ref-copy", "ref first err");
    let create_ref = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-ref-copy", "name": "Ref Copy", "purpose": "reference", "feeds": [{"feed": "f"}]}))
        .send()
        .await
        .unwrap();
    assert!(create_ref.status().is_success());
    assert!(matches!(
        next_build(&c, &mut events, "b-ref-copy").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;

    let (_, alerts_ref1) = get(&c, "/alerts?kind=bundle_build_failed").await;
    let ref1 = alerts_ref1["items"]
        .as_array()
        .expect("alerts items")
        .iter()
        .find(|a| a["bundle"].as_str() == Some("b-ref-copy"))
        .expect("first ref failure alert");
    assert_eq!(
        ref1["title"].as_str(),
        Some("Bundle b-ref-copy failed to build; there is no built version yet")
    );
    assert_eq!(ref1["details"]["has_previous_version"], json!(false));
    assert_eq!(ref1["details"]["has_published_version"], json!(false));
    assert_eq!(ref1["details"]["purpose"], json!("reference"));

    let ref_ok = ui(&c, Method::POST, "/bundles/b-ref-copy/build")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(ref_ok.status().is_success());
    assert!(matches!(
        next_build(&c, &mut events, "b-ref-copy").await,
        BuildEvent::Built { head: None, .. }
    ));
    idle(&c).await;

    c.state.compiler.fail_next_build("b-ref-copy", "ref second err");
    let ref_fail2 = ui(&c, Method::POST, "/bundles/b-ref-copy/build")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(ref_fail2.status().is_success());
    assert!(matches!(
        next_build(&c, &mut events, "b-ref-copy").await,
        BuildEvent::Failed { .. }
    ));
    idle(&c).await;

    let (_, alerts_ref2) = get(&c, "/alerts?kind=bundle_build_failed").await;
    let ref2 = alerts_ref2["items"]
        .as_array()
        .expect("alerts items")
        .iter()
        .find(|a| a["bundle"].as_str() == Some("b-ref-copy"))
        .expect("second ref failure alert");
    assert_eq!(
        ref2["title"].as_str(),
        Some("Bundle b-ref-copy failed to build; the previous version stays")
    );
    assert_eq!(ref2["details"]["has_previous_version"], json!(true));
    assert_eq!(ref2["details"]["has_published_version"], json!(false));
    assert_eq!(ref2["details"]["purpose"], json!("reference"));
}

/// Regression for Blocker (2): holding completion of a `1 MiB` tier proposal while saving `2 MiB`
/// then `1 MiB` three minutes later (and also repeating `2 MiB -> 1 MiB` at equal frozen timestamps
/// across a restart) must never apply the older report or replay window to the newer registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_tier_proposal_owns_start_completion_and_release_across_equal_timestamps_and_restart() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    settled(&c).await;
    manual_feed(&c, "f", json!({})).await;
    save(&c, "f", "||a.example^\n||b.example^\n").await;
    idle(&c).await;

    let body_mib = |mib: u32| {
        json!({
            "id": "b-prop",
            "name": "Prop",
            "purpose": "block",
            "hot_max_mib": mib,
            "feeds": [{"feed": "f", "tier": "auto"}],
        })
    };

    // 1. Pause completion of the first `1 MiB` dry run at T0.
    let (at_store_tx, at_store_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_store_tx, release_store_rx) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_dry_run_store(Box::pin(async move {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = at_store_tx.send(());
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = release_store_rx.await;
    }));

    let create1 = ui(&c, Method::POST, "/bundles")
        .json(&body_mib(1))
        .send()
        .await
        .unwrap();
    assert!(create1.status().is_success());
    let out1: serde_json::Value = create1.json().await.unwrap();
    let hash_1mib = out1["effects"]["build_definitions"]["b-prop"]
        .as_str()
        .expect("1mib hash")
        .to_string();

    tokio::time::timeout(common::wait::LIMIT, at_store_rx)
        .await
        .expect("first 1 MiB dry run paused before storing completion")
        .unwrap();
    let (_, st_t0) = get(&c, "/bundles/b-prop/status").await;
    let t0_started = st_t0["dry_run"]["started_at"]
        .as_str()
        .expect("T0 started_at")
        .to_string();
    let t0_window_to = st_t0["dry_run"]["window_to"]
        .as_str()
        .expect("T0 window_to")
        .to_string();

    // 2. Save 2 MiB at +1 min, then save 1 MiB again at +3 min while DryRunJob #1 is still held.
    time.advance(std::time::Duration::from_secs(60));
    let put_2 = ui(&c, Method::PUT, "/bundles/b-prop")
        .json(&body_mib(2))
        .send()
        .await
        .unwrap();
    assert!(put_2.status().is_success());
    common::wait::Signals::of(&c.state)
        .until("2 MiB proposal registered", || async {
            let (code, st) = get(&c, "/bundles/b-prop/status").await;
            code == reqwest::StatusCode::OK && st["dry_run"]["proposed"]["hot_max_mib"] == json!(2)
        })
        .await;

    time.advance(std::time::Duration::from_secs(120));
    let put_1_again = ui(&c, Method::PUT, "/bundles/b-prop")
        .json(&body_mib(1))
        .send()
        .await
        .unwrap();
    assert!(put_1_again.status().is_success());
    common::wait::Signals::of(&c.state)
        .until("newer 1 MiB registration recorded at T+3m", || async {
            let (code, st) = get(&c, "/bundles/b-prop/status").await;
            code == reqwest::StatusCode::OK
                && st["dry_run"]["status"] == "running"
                && st["dry_run"]["proposed"]["hot_max_mib"] == json!(1)
                && st["dry_run"]["started_at"].as_str() != Some(t0_started.as_str())
        })
        .await;
    let (_, st_t3_reg) = get(&c, "/bundles/b-prop/status").await;
    let t3_started = st_t3_reg["dry_run"]["started_at"]
        .as_str()
        .expect("T3 started_at")
        .to_string();
    assert!(
        t3_started > t0_started,
        "newer registration ({t3_started}) must be strictly after T0 ({t0_started})"
    );

    // 3. Release old DryRunJob #1 (from T0): its stale completion must be rejected while the
    //    newer T+3m registration runs its own replay window and releases 1 MiB.
    release_store_tx.send(()).unwrap();
    common::wait::Signals::of(&c.state)
        .until("newer 1 MiB dry run and build complete", || async {
            let (code, st) = get(&c, "/bundles/b-prop/status").await;
            code == reqwest::StatusCode::OK
                && st["status"] == "ok"
                && st["built_definition_hash"].as_str() == Some(hash_1mib.as_str())
                && st["dry_run"]["status"] == "done"
        })
        .await;
    idle(&c).await;

    let (_, st_done) = get(&c, "/bundles/b-prop/status").await;
    assert_eq!(
        st_done["dry_run"]["started_at"].as_str(),
        Some(t3_started.as_str()),
        "old T0 report must not overwrite newer T3 started_at: {st_done}"
    );
    assert_ne!(
        st_done["dry_run"]["window_to"].as_str(),
        Some(t0_window_to.as_str()),
        "old T0 replay window must not be applied to newer T3 registration: {st_done}"
    );
    assert!(
        st_done["dry_run"]["window_to"].as_str().expect("window_to") >= t3_started.as_str(),
        "newer replay window must reflect T3, not T0: {st_done}"
    );
    assert!(
        st_done["dry_run"]["detail"].get("_picket_owner").is_none(),
        "internal ownership metadata must never leak into API response: {st_done}"
    );

    // 4. Equal timestamps (clock frozen!) + restart: saving `2 MiB -> 1 MiB` while dry runs are
    //    paused invalidates the previous equal-timestamp report durably across restart and mints a
    //    distinct durable ownership token on recomputation.
    let old_detail_raw: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT detail_json FROM tier_dry_runs WHERE bundle_id = 'b-prop'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    c.state.compiler.set_dry_runs_paused(true);
    assert!(
        ui(&c, Method::PUT, "/bundles/b-prop")
            .json(&body_mib(2))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert!(
        ui(&c, Method::PUT, "/bundles/b-prop")
            .json(&body_mib(1))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    idle(&c).await;
    let (_, st_invalidated) = get(&c, "/bundles/b-prop/status").await;
    assert!(
        st_invalidated["dry_run"].is_null(),
        "equal-timestamp 2 MiB -> 1 MiB must invalidate older 1 MiB dry_run: {st_invalidated}"
    );
    let due_before_restart =
        picket_core::compiler::tier::dry_runs_due(&picket_core::compiler::BuildCx::of(&c.state))
            .await
            .unwrap();
    assert!(
        due_before_restart.iter().any(|s| s.id == "b-prop"),
        "repeated equal-timestamp proposal must be due"
    );

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);

    // Restart at the EXACT same frozen clock timestamp: recomputes with a new ownership token.
    let c2 = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    settled(&c2).await;
    common::wait::Signals::of(&c2.state)
        .until("restarted equal-timestamp 1 MiB dry run completes", || async {
            let (code, st) = get(&c2, "/bundles/b-prop/status").await;
            code == reqwest::StatusCode::OK && st["dry_run"]["status"] == "done"
        })
        .await;
    idle(&c2).await;
    let new_detail_raw: String = c2
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT detail_json FROM tier_dry_runs WHERE bundle_id = 'b-prop'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_ne!(
        new_detail_raw, old_detail_raw,
        "newer registration at equal timestamp across restart must persist distinct durable ownership"
    );
}

/// Regression for Blocker (3): predecessor-compatible recovery with a recreated bundle, a
/// completed previous `tier_dry_runs` row lacking ownership proof, and no `bundle_builds` row
/// must NOT inherit the old start/release, must recompute a fresh dry run, and must persist
/// durable ownership that survives subsequent restarts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn predecessor_recovery_without_build_row_recomputes_dry_run_instead_of_inheriting_old_start() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    settled(&c).await;
    manual_feed(&c, "f", json!({})).await;
    save(&c, "f", "||a.example^\n||b.example^\n").await;
    idle(&c).await;

    let cold_body = json!({
        "id": "b-rec",
        "name": "Recover",
        "purpose": "block",
        "feeds": [{"feed": "f", "tier": "cold"}],
    });
    let create = ui(&c, Method::POST, "/bundles")
        .json(&cold_body)
        .send()
        .await
        .unwrap();
    assert!(create.status().is_success());
    let out: serde_json::Value = create.json().await.unwrap();
    let hash_cold = out["effects"]["build_definitions"]["b-rec"]
        .as_str()
        .expect("cold hash")
        .to_string();
    common::wait::Signals::of(&c.state)
        .until("initial b-rec cold build and dry run done", || async {
            let (code, st) = get(&c, "/bundles/b-rec/status").await;
            code == reqwest::StatusCode::OK
                && st["built_definition_hash"].as_str() == Some(hash_cold.as_str())
                && st["dry_run"]["status"] == "done"
        })
        .await;
    idle(&c).await;

    // Snapshot and mutate SQLite into the exact Blocker (3) predecessor recovery state:
    // recreated bundle incarnation, NO `bundle_builds` row, and an old completed `tier_dry_runs`
    // row carrying predecessor detail JSON (no `_picket_owner`).
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);

    let old_ts = "2026-11-10T00:00:00Z";
    {
        let conn = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
        conn.execute("DELETE FROM bundle_builds WHERE bundle_id = 'b-rec'", [])
            .unwrap();
        conn.execute(
            "UPDATE bundles SET incarnation = incarnation + 777 WHERE id = 'b-rec'",
            [],
        )
        .unwrap();
        let prop: String = conn
            .query_row(
                "SELECT proposed_json FROM tier_dry_runs WHERE bundle_id = 'b-rec'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE tier_dry_runs
             SET status = 'done', started_at = ?1, finished_at = ?1,
                 detail_json = '{\"by_tier\":{},\"top_cold_keys\":[]}',
                 released_json = ?2
             WHERE bundle_id = 'b-rec'",
            rusqlite::params![old_ts, prop],
        )
        .unwrap();
        // Verify direct read/release paths reject the ambiguous predecessor row before startup too.
        let inc2 = picket_core::compiler::store::incarnation(&conn, "b-rec")
            .unwrap()
            .expect("inc2");
        assert!(
            picket_core::compiler::tier::last_dry_run_for(&conn, "b-rec", inc2)
                .unwrap()
                .is_none()
        );
        let model = picket_core::config::store::load_model(&conn).unwrap();
        let spec = picket_core::compiler::spec::Spec::of(&model.bundles["b-rec"], &model);
        let (eff, rel) =
            picket_core::compiler::tier::effective_in_for(&conn, &spec, time.now(), Some(inc2)).unwrap();
        assert_ne!(
            eff.def_hash, spec.def_hash,
            "must hold hot on ambiguous predecessor row"
        );
        assert!(!rel);
    }

    time.advance(std::time::Duration::from_secs(300));
    let c2 = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    settled(&c2).await;
    common::wait::Signals::of(&c2.state)
        .until("recomputed b-rec dry run and cold release complete", || async {
            let (code, st) = get(&c2, "/bundles/b-rec/status").await;
            code == reqwest::StatusCode::OK
                && st["status"] == "ok"
                && st["built_definition_hash"].as_str() == Some(hash_cold.as_str())
                && st["dry_run"]["status"] == "done"
        })
        .await;
    idle(&c2).await;

    let (_, st_rec) = get(&c2, "/bundles/b-rec/status").await;
    let rec_started = st_rec["dry_run"]["started_at"]
        .as_str()
        .expect("recomputed started_at");
    let rec_finished = st_rec["dry_run"]["finished_at"]
        .as_str()
        .expect("recomputed finished_at");
    assert_ne!(
        rec_started, old_ts,
        "recovered bundle must NOT inherit predecessor started_at: {st_rec}"
    );
    assert_ne!(
        rec_finished, old_ts,
        "recovered bundle must NOT inherit predecessor finished_at: {st_rec}"
    );
    assert!(
        rec_started > old_ts,
        "recomputed started_at ({rec_started}) must be strictly newer than predecessor ({old_ts})"
    );
}

/// Verifies review regressions end-to-end:
/// 1. Pre-upgrade restored edge manifests preserve unstamped (`state.incarnation IS NULL`) blocking
///    heads on startup before rebuild completes, while newly added edges stay isolated until owned.
/// 2. Dropping a `POST /bundles/{id}/build` HTTP request during DB acceptance still dispatches the
///    build to the compiler on a non-edge bundle, and never forces a replacement incarnation to
///    rebuild for an old request.
/// 3. An old incarnation's skipped retirement neither emits `BuildEvent::Retired` nor cancels a
///    live replacement incarnation's retry deadline.
/// 4. `tier::dry_run` rejects a stale proposal whose tier settings no longer match the saved bundle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_regressions_upgrade_continuity_dropped_build_now_and_retry_ownership() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    settled(&c).await;
    let edge = common::edge::FakeEdge::registered(&c, "e1").await;
    manual_feed(&c, "f", json!({})).await;
    save(&c, "f", "||ads.example^\n").await;
    idle(&c).await;

    // 1. Pre-upgrade edge manifest continuity: publish `b-cont` to `e1`, build a second version so
    //    `bundle_versions` holds both `h_cont_v1` and `h_cont_v2`, then simulate an upgrade from a
    //    pre-incarnation DB (`$.incarnation` stripped) and verify:
    //    - an edge holding the current pre-upgrade head AND an edge budget-held on older `h_cont_v1`
    //      both keep their restored head across renders,
    //    - `Build now`, a build-relevant config save, and a failed startup rebuild do NOT drop the
    //      restored head before an owned head commits,
    //    - newly added edges stay isolated until an owned head commits, and
    //    - post-upgrade delete/recreate invalidates legacy continuity immediately.
    put_entity(
        &c,
        "bundles",
        "b-cont",
        json!({"id": "b-cont", "name": "Continuity", "feeds": [{"feed": "f"}]}),
    )
    .await;
    let h_cont_v1 = settle(&c, "b-cont").await.expect("b-cont v1 head");
    put_entity(
        &c,
        "profiles",
        "p-cont",
        json!({"id": "p-cont", "name": "ContProfile", "block": ["b-cont"]}),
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
            .get("b-cont"),
        Some(&h_cont_v1)
    );
    // Produce a newer version `h_cont_v2` whose stats exceed the edge's budget (inflated
    // atomically inside its commit tx via trigger, matching the repo's budget-hold tests) so `e1`
    // stays genuinely budget-held on its valid content-addressed manifest naming `h_cont_v1` while
    // `bundle_builds.head_id` advances to `h_cont_v2`.
    let inflate_sql = format!(
        "CREATE TRIGGER inflate_cont_v2 AFTER INSERT ON bundle_versions
         WHEN NEW.bundle_id = 'b-cont' AND NEW.head_id != '{h_cont_v1}'
         BEGIN UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.edge_mem_bytes', 1073741824)
           WHERE bundle_id = NEW.bundle_id AND head_id = NEW.head_id; END"
    );
    c.state
        .db
        .write(move |db| {
            db.execute(&inflate_sql, [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    save(&c, "f", "||ads.example^\n||trackers.example^\n").await;
    idle(&c).await;
    let h_cont_v2 = build(&c, "b-cont").await.expect("b-cont v2 head");
    assert_ne!(h_cont_v1, h_cont_v2);
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    // Before stripping `$.incarnation`, verify `e1` is genuinely budget-held on `h_cont_v1` while
    // `bundle_builds.head_id` already names the newer `h_cont_v2`.
    assert_eq!(
        c.state
            .edges
            .publisher
            .current(&edge.id)
            .unwrap()
            .manifest
            .bundles
            .get("b-cont"),
        Some(&h_cont_v1),
        "e1 must stay budget-held on h_cont_v1 before simulating upgrade"
    );
    let pre_upgrade_head: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT head_id FROM bundle_builds WHERE bundle_id = 'b-cont'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(pre_upgrade_head.as_deref(), Some(h_cont_v2.as_str()));

    // Strip `$.incarnation` to simulate a pre-upgrade DB: rendering must keep `e1` on its
    // budget-held `h_cont_v1` while keeping newly added `e2` isolated.
    c.state
        .db
        .write(|db| {
            db.execute("DROP TRIGGER inflate_cont_v2", [])?;
            db.execute(
                "UPDATE bundle_builds SET state_json = json_remove(state_json, '$.incarnation') WHERE bundle_id = 'b-cont'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let edge2 = common::edge::FakeEdge::registered(&c, "e2").await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(
        c.state
            .edges
            .publisher
            .current(&edge.id)
            .unwrap()
            .manifest
            .bundles
            .get("b-cont"),
        Some(&h_cont_v1),
        "existing edge keeps budget-held pre-upgrade blocking head until rebuild commits an owned head"
    );
    assert_eq!(
        c.state
            .edges
            .publisher
            .current(&edge2.id)
            .unwrap()
            .manifest
            .bundles
            .get("b-cont"),
        None,
        "newly added edge must not receive an unstamped pre-upgrade head"
    );

    // Budget-held older head (`h_cont_v1` != `bundle_builds.head_id = h_cont_v2`): `e1`'s latest
    // persisted manifest already validly names `h_cont_v1` with matching `manifest_id`. Simulate
    // Build now + config save + failed startup rebuild taking over the unstamped row (`head_id`
    // cleared to NULL while `legacy_continuity` stays true), then restart and verify `e1` NEVER
    // drops `h_cont_v1` across renders until an owned head commits.
    let e1_id = edge.id.clone();
    c.state
        .db
        .write({
            let v2 = h_cont_v2.clone();
            move |db| {
                // Verify `bundle_builds.head_id` is still the newer `h_cont_v2` (unstamped).
                let cur_head: Option<String> = db.query_row(
                    "SELECT head_id FROM bundle_builds WHERE bundle_id = 'b-cont'",
                    [],
                    |r| r.get(0),
                )?;
                assert_eq!(cur_head.as_deref(), Some(v2.as_str()));
                // Simulate Build now + config save + failed startup rebuild taking over the unstamped
                // row before the restart's renders run: `head_id` is cleared to NULL while
                // `legacy_continuity` stays true so `e1` still keeps budget-held `h_cont_v1`.
                let tx = db.transaction()?;
                assert!(picket_core::compiler::store::accept_build_request(&tx, "b-cont")?.is_some());
                assert!(picket_core::compiler::store::record_config_change(&tx, "b-cont")?.is_some());
                let live_inc = picket_core::compiler::store::incarnation(&tx, "b-cont")?.unwrap();
                assert!(
                    picket_core::compiler::store::record_failure_attempt(
                        &tx,
                        "b-cont",
                        "simulated startup fail",
                        "2026-12-06T00:00:00Z",
                        Some(live_inc),
                        Some("d".into()),
                        Some("d".into()),
                        Some(1),
                        Some(1),
                        Some(50),
                    )?
                    .is_some()
                );
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            }
        })
        .await
        .unwrap();

    // Before restarting (and BEFORE any owned startup build commits while `bundle_builds.head_id`
    // is NULL and `legacy_continuity == true`), run a fresh `Publisher::restore` + `render` and
    // verify `e1` still names the exact restored budget-held head `h_cont_v1` while `e2` stays isolated.
    let pre_commit_pub = picket_core::edges::publish::Publisher::new(picket_core::edges::publish::DEBOUNCE);
    pre_commit_pub.restore(&c.state).await.unwrap();
    pre_commit_pub.render(&c.state, None).await.unwrap();
    assert_eq!(
        pre_commit_pub
            .current(&e1_id)
            .unwrap()
            .manifest
            .bundles
            .get("b-cont"),
        Some(&h_cont_v1),
        "startup restore+render before owned commit must keep exact restored head h_cont_v1"
    );
    assert_eq!(
        pre_commit_pub
            .current(&edge2.id)
            .unwrap()
            .manifest
            .bundles
            .get("b-cont"),
        None,
        "newly added edge must remain isolated before owned commit"
    );

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);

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
    settled(&c).await;
    idle(&c).await;

    // Once startup's owned build commits, `legacy_continuity` is cleared and both edges converge.
    let st_after_cont = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(picket_core::compiler::store::build_state(db, "b-cont")?))
        .await
        .unwrap()
        .expect("b-cont state");
    assert!(
        !st_after_cont.legacy_continuity,
        "owned commit must clear legacy_continuity"
    );

    let h_cont_owned: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT head_id FROM bundle_builds WHERE bundle_id = 'b-cont'",
                [],
                |r| r.get::<_, String>(0),
            )?)
        })
        .await
        .unwrap();
    let e1_manifests: Vec<String> = c
        .state
        .db
        .read({
            let e1_id = e1_id.clone();
            move |db| {
                let mut st = db.prepare(
                    "SELECT body_json FROM edge_manifests WHERE edge_id = ?1 ORDER BY pub_seq ASC",
                )?;
                Ok::<_, anyhow::Error>(
                    st.query_map([e1_id], |r| r.get::<_, String>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                )
            }
        })
        .await
        .unwrap();
    assert!(!e1_manifests.is_empty());
    let seen_with_b_cont = e1_manifests.iter().position(|body| {
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        v["bundles"].get("b-cont").is_some()
    });
    let first_idx = seen_with_b_cont.expect("e1 published b-cont before restart");
    let mut switched_to_owned = false;
    for (idx, body) in e1_manifests.iter().enumerate().skip(first_idx) {
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        let head = v["bundles"].get("b-cont").and_then(|x| x.as_str());
        if !switched_to_owned && head == Some(h_cont_owned.as_str()) {
            switched_to_owned = true;
        }
        let expected = if switched_to_owned {
            h_cont_owned.as_str()
        } else {
            h_cont_v1.as_str()
        };
        assert_eq!(
            head,
            Some(expected),
            "post-upgrade manifest #{idx} must keep exact budget-held head h_cont_v1 until owned build h_cont_owned commits: {v}"
        );
    }
    assert!(
        switched_to_owned,
        "e1 must converge to owned head {h_cont_owned} after startup rebuild"
    );

    // Verify `Effects::edge_configs` distinguishes bundle-only saves from edge-config changes:
    // - A bundle-only save (`max_shard_keys`) lists consuming edges in `effects.edges` (bundle head
    //   rollout) while omitting `effects.edge_configs` because `config_id` is unchanged.
    // - An edge-config save (`PUT /profiles/p-cont`) populates `effects.edge_configs[e1]` with the
    //   exact newly rendered `config_id`.
    let bundle_only_res = ui(&c, Method::PUT, "/bundles/b-cont")
        .json(&json!({
            "id": "b-cont",
            "name": "Continuity",
            "max_shard_keys": 500_000,
            "feeds": [{"feed": "f"}]
        }))
        .send()
        .await
        .unwrap();
    assert!(bundle_only_res.status().is_success());
    let bundle_only_body: serde_json::Value = bundle_only_res.json().await.unwrap();
    assert!(
        bundle_only_body["effects"]["builds"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("b-cont"))),
        "bundle-only save must include b-cont in builds: {bundle_only_body}"
    );
    assert!(
        bundle_only_body["effects"]["edges"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(e1_id.as_str()))),
        "bundle-only save must list consuming edge in effects.edges: {bundle_only_body}"
    );
    assert!(
        bundle_only_body["effects"].get("edge_configs").is_none(),
        "bundle-only save must omit edge_configs when config_id does not change: {bundle_only_body}"
    );
    idle(&c).await;

    // Held-render check: create an over-budget bundle (`b-huge`), snapshot `e1`'s served config
    // and generation, then attach `b-huge` to `p-cont` so Core holds `e1` on its prior config and
    // verify `config` and `config_generation` stay UNCHANGED while `config_held` and
    // `config_held_generation` advance to the held render's generation.
    c.state
        .db
        .write(|db| {
            db.execute(
                "CREATE TRIGGER inflate_b_huge AFTER INSERT ON bundle_versions
                 WHEN NEW.bundle_id = 'b-huge'
                 BEGIN UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.edge_mem_bytes', 1073741824)
                   WHERE bundle_id = NEW.bundle_id AND head_id = NEW.head_id; END",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    put_entity(
        &c,
        "bundles",
        "b-huge",
        json!({"id": "b-huge", "name": "Huge", "feeds": [{"feed": "f"}]}),
    )
    .await;
    let _ = settle(&c, "b-huge").await;
    idle(&c).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (st_before_hold_code, st_before_hold) = get(&c, &format!("/edges/{e1_id}/status")).await;
    assert_eq!(st_before_hold_code, reqwest::StatusCode::OK, "{st_before_hold}");
    let cfg_before_hold = st_before_hold["config"]
        .as_str()
        .expect("e1 config before hold")
        .to_string();
    let gen_before_hold = st_before_hold["config_generation"]
        .as_u64()
        .expect("e1 config_generation before hold");
    let held_save_res = ui(&c, Method::PUT, "/profiles/p-cont")
        .json(&json!({"id": "p-cont", "name": "ContProfile", "block": ["b-cont", "b-huge"]}))
        .send()
        .await
        .unwrap();
    assert!(held_save_res.status().is_success());
    let held_save_body: serde_json::Value = held_save_res.json().await.unwrap();
    let held_save_gen = held_save_body["effects"]["config_generation"]
        .as_u64()
        .expect("held save config_generation");
    assert!(held_save_gen > gen_before_hold);
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (st_held_code, st_held) = get(&c, &format!("/edges/{e1_id}/status")).await;
    assert_eq!(st_held_code, reqwest::StatusCode::OK, "{st_held}");
    assert_eq!(
        st_held["config"].as_str(),
        Some(cfg_before_hold.as_str()),
        "held render must keep previous config id: {st_held}"
    );
    assert_eq!(
        st_held["config_generation"].as_u64(),
        Some(gen_before_hold),
        "held render must NOT advance served config_generation to live model generation: {st_held}"
    );
    assert_eq!(st_held["config_held"]["reason"], "over_budget", "{st_held}");
    assert!(
        st_held["config_held_generation"]
            .as_u64()
            .is_some_and(|g| g >= held_save_gen),
        "held render must advance config_held_generation >= {held_save_gen}: {st_held}"
    );

    // Release the hold (`block: []`) and verify `config_held` clears while `config` & `config_generation` advance.
    let edge_cfg_res = ui(&c, Method::PUT, "/profiles/p-cont")
        .json(&json!({"id": "p-cont", "name": "ContProfile", "block": []}))
        .send()
        .await
        .unwrap();
    assert!(edge_cfg_res.status().is_success());
    let edge_cfg_body: serde_json::Value = edge_cfg_res.json().await.unwrap();
    let target_cfg_id = edge_cfg_body["effects"]["edge_configs"][&e1_id]
        .as_str()
        .expect("edge-config save must report exact target config_id for e1");
    let target_cfg_gen = edge_cfg_body["effects"]["config_generation"]
        .as_u64()
        .expect("edge-config save must report monotonic config_generation");
    let target_cfg_epoch = edge_cfg_body["effects"]["config_epoch"]
        .as_str()
        .expect("edge-config save must report process config_epoch");
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(
        c.state
            .edges
            .publisher
            .current(&e1_id)
            .unwrap()
            .manifest
            .config
            .as_str(),
        target_cfg_id,
        "effects.edge_configs[e1] must match the exact rendered config_id"
    );
    let (edge_st_code, edge_st_body) = get(&c, &format!("/edges/{e1_id}/status")).await;
    assert_eq!(edge_st_code, reqwest::StatusCode::OK, "{edge_st_body}");
    assert_eq!(edge_st_body["config_epoch"].as_str(), Some(target_cfg_epoch));
    assert!(edge_st_body.get("config_held").is_none(), "{edge_st_body}");
    assert!(
        edge_st_body["config_generation"]
            .as_u64()
            .is_some_and(|g| g >= target_cfg_gen),
        "edge status must expose published config_generation >= {target_cfg_gen}: {edge_st_body}"
    );

    // 2. Dropped HTTP `POST /bundles/b-ref/build` on a non-edge bundle still dispatches once its
    //    queued SQLite acceptance commits.
    put_entity(
        &c,
        "bundles",
        "b-ref",
        json!({"id": "b-ref", "name": "Ref", "purpose": "reference", "feeds": [{"feed": "f"}]}),
    )
    .await;
    let _ = settle(&c, "b-ref").await;
    idle(&c).await;

    let (write_entered_tx, write_entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (write_release_tx, write_release_rx) = std::sync::mpsc::channel::<()>();
    let db_hold = c.state.db.clone();
    let hold_task = tokio::spawn(async move {
        db_hold
            .write(move |_| {
                write_entered_tx.send(()).ok();
                write_release_rx.recv().ok();
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    });
    tokio::time::timeout(common::wait::LIMIT, write_entered_rx)
        .await
        .expect("blocking DB write entered")
        .unwrap();

    let mut events = c.state.compiler.events();
    let (accept_queued_tx, accept_queued_rx) = tokio::sync::oneshot::channel();
    c.state.compiler.notify_next_build_accept_queued(accept_queued_tx);
    let mut handler_fut = Box::pin(picket_core::compiler::api::test_build_now(
        c.state.clone(),
        "b-ref".into(),
    ));
    // Poll the server handler future in-process until the detached acceptance task enters and
    // queues its SQLite write, then explicitly drop the handler future BEFORE releasing SQLite.
    let queued = tokio::select! {
        _ = &mut handler_fut => panic!("build_now handler completed while SQLite writer was held"),
        res = tokio::time::timeout(common::wait::LIMIT, accept_queued_rx) => res,
    };
    queued.expect("build acceptance queued").unwrap();
    drop(handler_fut);
    tokio::task::yield_now().await;
    write_release_tx.send(()).unwrap();
    hold_task.await.unwrap();
    assert!(matches!(
        next_build(&c, &mut events, "b-ref").await,
        BuildEvent::Built { head: None, .. }
    ));
    idle(&c).await;
    let (_, st_ref) = get(&c, "/bundles/b-ref/status").await;
    assert_eq!(st_ref["status"], "ok", "{st_ref}");
    assert_eq!(
        st_ref["request_outcomes"].as_array().map(Vec::len),
        Some(1),
        "dropped Build now still executed and recorded its outcome: {st_ref}"
    );

    // 3. Old incarnation retirement must preserve a live replacement incarnation's retry deadline
    //    (observed strictly via manual-clock expiry, with config-watch build dispatch held) in
    //    BOTH races:
    //    (a) skipped retirement (paused before DB write while replacement is recreated & fails):
    //        emits NO `BuildEvent::Retired` and keeps the replacement's retry timer;
    //    (b) committed-while-absent retirement (commits while absent, pauses before `clear_retired`,
    //        resumes after replacement is recreated & schedules retry): emits `BuildEvent::Retired`
    //        for the old incarnation yet keeps the replacement's retry timer intact.
    put_entity(
        &c,
        "bundles",
        "b-own",
        json!({"id": "b-own", "name": "Own1", "feeds": [{"feed": "f"}]}),
    )
    .await;
    let _ = settle(&c, "b-own").await;
    idle(&c).await;

    c.state.compiler.set_config_watch_builds_paused(true);

    // 3a. Skipped retirement before DB write.
    let (retire_entered_tx, retire_entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (retire_release_tx, retire_release_rx) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_retire(Box::pin(async move {
        retire_entered_tx.send(()).ok();
        retire_release_rx.await.ok();
    }));

    let del_own = ui(&c, Method::DELETE, "/bundles/b-own")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del_own.status().is_success());
    tokio::time::timeout(common::wait::LIMIT, retire_entered_rx)
        .await
        .expect("old retirement paused")
        .unwrap();

    while events.try_recv().is_ok() {}
    c.state
        .compiler
        .fail_next_build("b-own", "inc2 transient failure");
    let create_own2 = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-own", "name": "Own2", "feeds": [{"feed": "f"}]}))
        .send()
        .await
        .unwrap();
    assert!(create_own2.status().is_success());
    let build_own2 = ui(&c, Method::POST, "/bundles/b-own/build").send().await.unwrap();
    assert_eq!(build_own2.status(), reqwest::StatusCode::ACCEPTED);
    assert!(matches!(
        next_build(&c, &mut events, "b-own").await,
        BuildEvent::Failed { .. }
    ));
    common::wait::Signals::of(&c.state)
        .until("b-own inc2 failed build idle", || async {
            c.state.compiler.idle()
        })
        .await;
    assert!(
        c.state
            .compiler
            .pending()
            .retrying
            .iter()
            .any(|(b, _)| b == "b-own"),
        "inc2 retry timer scheduled before retirement resumes"
    );

    // Release the paused deletion retirement and wait for config_watch to finish its pass while
    // config-watch build dispatch stays paused: NO `BuildEvent::Retired` is emitted and inc2's
    // retry deadline MUST remain present until the manual clock advances past RETRY_AFTER.
    while events.try_recv().is_ok() {}
    retire_release_tx.send(()).unwrap();
    settled(&c).await;
    while let Ok(ev) = events.try_recv() {
        assert!(
            !matches!(&ev, BuildEvent::Retired { bundle } if bundle == "b-own"),
            "skipped old retirement must not emit BuildEvent::Retired: {ev:?}"
        );
    }
    assert!(
        c.state
            .compiler
            .pending()
            .retrying
            .iter()
            .any(|(b, _)| b == "b-own"),
        "skipped old retirement must preserve inc2 retry deadline"
    );
    time.advance(RETRY_AFTER + std::time::Duration::from_secs(1));
    assert!(
        matches!(
            next_build(&c, &mut events, "b-own").await,
            BuildEvent::Built { head: Some(_), .. }
        ),
        "manual clock expiry must trigger inc2 retry"
    );
    idle(&c).await;
    let (_, st_own2) = get(&c, "/bundles/b-own/status").await;
    assert_eq!(st_own2["status"], "ok", "{st_own2}");

    // 3b. Retirement commits while `b-own` is absent and pauses right before `clear_retired`,
    //     resuming only after replacement `inc3` has failed and scheduled its own retry deadline.
    let (post_entered_tx, post_entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (post_release_tx, post_release_rx) = tokio::sync::oneshot::channel::<()>();
    c.state
        .compiler
        .pause_next_retire_after_commit(Box::pin(async move {
            post_entered_tx.send(()).ok();
            post_release_rx.await.ok();
        }));
    let del_own2 = ui(&c, Method::DELETE, "/bundles/b-own")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del_own2.status().is_success());
    tokio::time::timeout(common::wait::LIMIT, post_entered_rx)
        .await
        .expect("committed retirement paused before clear_retired")
        .unwrap();

    while events.try_recv().is_ok() {}
    c.state
        .compiler
        .fail_next_build("b-own", "inc3 transient failure");
    let create_own3 = ui(&c, Method::POST, "/bundles")
        .json(&json!({"id": "b-own", "name": "Own3", "feeds": [{"feed": "f"}]}))
        .send()
        .await
        .unwrap();
    assert!(create_own3.status().is_success());
    let build_own3 = ui(&c, Method::POST, "/bundles/b-own/build").send().await.unwrap();
    assert_eq!(build_own3.status(), reqwest::StatusCode::ACCEPTED);
    assert!(matches!(
        next_build(&c, &mut events, "b-own").await,
        BuildEvent::Failed { .. }
    ));
    common::wait::Signals::of(&c.state)
        .until("b-own inc3 failed build idle", || async {
            c.state.compiler.idle()
        })
        .await;
    assert!(
        c.state
            .compiler
            .pending()
            .retrying
            .iter()
            .any(|(b, _)| b == "b-own"),
        "inc3 retry timer scheduled before post-commit retirement resumes"
    );

    while events.try_recv().is_ok() {}
    post_release_tx.send(()).unwrap();
    assert!(
        matches!(
            next_build(&c, &mut events, "b-own").await,
            BuildEvent::Retired { .. }
        ),
        "committed-while-absent retirement finishes and announces Retired"
    );
    settled(&c).await;
    assert!(
        c.state
            .compiler
            .pending()
            .retrying
            .iter()
            .any(|(b, _)| b == "b-own"),
        "post-commit clear_retired of old incarnation must preserve inc3 retry deadline"
    );
    time.advance(RETRY_AFTER + std::time::Duration::from_secs(1));
    assert!(
        matches!(
            next_build(&c, &mut events, "b-own").await,
            BuildEvent::Built { head: Some(_), .. }
        ),
        "manual clock expiry must trigger inc3 retry after old retirement completed"
    );
    idle(&c).await;
    let (_, st_own3) = get(&c, "/bundles/b-own/status").await;
    assert_eq!(st_own3["status"], "ok", "{st_own3}");

    c.state.compiler.set_config_watch_builds_paused(false);

    // 4. `tier::dry_run` rejects a stale proposal spec whose tier settings differ from the saved bundle.
    c.state.compiler.set_dry_runs_paused(true);
    put_entity(
        &c,
        "bundles",
        "b-prop",
        json!({"id": "b-prop", "name": "Prop", "feeds": [{"feed": "f", "tier": "cold"}]}),
    )
    .await;
    let model_a = c.state.config.model().await.unwrap();
    let spec_a = picket_core::compiler::spec::Spec::of(&model_a.bundles["b-prop"], &model_a);
    // Save spec B (`hot_max_mib: 2`, changing the proposal) before invoking `tier::dry_run` with stale spec A.
    put_entity(
        &c,
        "bundles",
        "b-prop",
        json!({"id": "b-prop", "name": "Prop", "hot_max_mib": 2, "feeds": [{"feed": "f", "tier": "auto"}]}),
    )
    .await;
    let stale_res = picket_core::compiler::tier::dry_run(
        &picket_core::compiler::BuildCx::of(&c.state),
        &spec_a,
        jiff::Timestamp::now(),
    )
    .await
    .unwrap();
    assert!(
        stale_res.status.is_empty(),
        "stale proposal must be rejected as no-op DryRun: {stale_res:?}"
    );
    let stored_run = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(picket_core::compiler::tier::last_dry_run(db, "b-prop")?))
        .await
        .unwrap();
    assert!(
        stored_run.is_none(),
        "stale dry_run must not persist a row against newer saved proposal B: {stored_run:?}"
    );
}

/// Verifies:
/// 1. Switching a pending cold proposal to all-hot (before any cold split is released) keeps the
///    all-hot proposal eligible for a dry run so it replaces the stale older report, while an
///    always-hot bundle with no dry-run row stays skipped.
/// 2. A provider save whose pending preset attaches an EXISTING feed to a target bundle includes
///    that bundle in `effects.builds` / `build_definitions` / `build_revisions` AND advances
///    `tier_proposal_seq` atomically in the same transaction.
/// 3. Pre-existing stored `bundle_build_failed` alerts lacking `details.purpose` are enriched from
///    the live bundle's purpose on `GET /alerts` and `GET /alerts/{id}`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_regressions_all_hot_dry_run_preset_attach_and_legacy_alert_purpose() {
    let time = ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    settled(&c).await;
    manual_feed(&c, "f", json!({})).await;
    save(&c, "f", "||a.example^\n").await;
    idle(&c).await;

    // 1. Pending cold proposal switched to all-hot before release stays due for a dry run.
    let cx = picket_core::compiler::BuildCx::of(&c.state);
    c.state.compiler.set_dry_runs_paused(true);
    put_entity(
        &c,
        "bundles",
        "b-always-hot",
        json!({"id": "b-always-hot", "name": "AlwaysHot", "feeds": [{"feed": "f"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "b-pending-cold",
        json!({"id": "b-pending-cold", "name": "PendingCold", "feeds": [{"feed": "f", "tier": "cold"}]}),
    )
    .await;
    settled(&c).await;
    let model_cold = c.state.config.model().await.unwrap();
    let spec_cold = picket_core::compiler::spec::Spec::of(&model_cold.bundles["b-pending-cold"], &model_cold);
    let cold_run = picket_core::compiler::tier::dry_run(&cx, &spec_cold, jiff::Timestamp::now())
        .await
        .unwrap();
    assert_eq!(cold_run.status, "done", "cold dry run registered & finished");
    // Switch to all-hot before the cold split is applied (`released_json` is still NULL).
    put_entity(
        &c,
        "bundles",
        "b-pending-cold",
        json!({"id": "b-pending-cold", "name": "PendingCold", "feeds": [{"feed": "f", "tier": "hot"}]}),
    )
    .await;
    settled(&c).await;
    let due_ids: Vec<String> = picket_core::compiler::tier::dry_runs_due(&cx)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert!(
        due_ids.iter().any(|id| id == "b-pending-cold"),
        "all-hot replacing an older owned cold dry-run row must stay due: {due_ids:?}"
    );
    assert!(
        !due_ids.iter().any(|id| id == "b-always-hot"),
        "always-hot bundle with no dry-run row must stay skipped: {due_ids:?}"
    );
    // And the all-hot build itself stays unblocked without an applied cold split.
    let model_hot = c.state.config.model().await.unwrap();
    let spec_hot = picket_core::compiler::spec::Spec::of(&model_hot.bundles["b-pending-cold"], &model_hot);
    let eff_hot = picket_core::compiler::tier::effective_spec(&cx, spec_hot.clone())
        .await
        .unwrap();
    assert_eq!(eff_hot.def_hash, spec_hot.def_hash);

    // Complete the all-hot dry run (`proposed = all-hot`, `released = NULL`), then bounce
    // A (all-hot) -> B (cold) -> A (all-hot) before B registers: the older-sequence row has the
    // same `proposed_json` as A, yet `dry_runs_due` must still schedule a fresh dry run so bundle
    // detail does not stay stuck hiding the stale report.
    let hot_run = picket_core::compiler::tier::dry_run(&cx, &spec_hot, jiff::Timestamp::now())
        .await
        .unwrap();
    assert_eq!(hot_run.status, "done", "all-hot dry run finished");
    put_entity(
        &c,
        "bundles",
        "b-pending-cold",
        json!({"id": "b-pending-cold", "name": "PendingCold", "feeds": [{"feed": "f", "tier": "cold"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "b-pending-cold",
        json!({"id": "b-pending-cold", "name": "PendingCold", "feeds": [{"feed": "f", "tier": "hot"}]}),
    )
    .await;
    settled(&c).await;
    let due_after_bounce: Vec<String> = picket_core::compiler::tier::dry_runs_due(&cx)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert!(
        due_after_bounce.iter().any(|id| id == "b-pending-cold"),
        "A (all-hot) -> B (cold) -> A (all-hot) bounce must stay due for a fresh dry run: {due_after_bounce:?}"
    );
    assert!(
        !due_after_bounce.iter().any(|id| id == "b-always-hot"),
        "always-hot bundle with no dry-run row must stay skipped: {due_after_bounce:?}"
    );
    let (st_hidden_code, st_hidden) = get(&c, "/bundles/b-pending-cold/status").await;
    assert_eq!(st_hidden_code, reqwest::StatusCode::OK, "{st_hidden}");
    assert!(
        st_hidden["dry_run"].is_null(),
        "stale older-sequence dry run stays hidden until replaced: {st_hidden}"
    );
    let refreshed_run = picket_core::compiler::tier::dry_run(&cx, &spec_hot, jiff::Timestamp::now())
        .await
        .unwrap();
    assert_eq!(refreshed_run.status, "done");
    let (st_refreshed_code, st_refreshed) = get(&c, "/bundles/b-pending-cold/status").await;
    assert_eq!(st_refreshed_code, reqwest::StatusCode::OK, "{st_refreshed}");
    assert_eq!(
        st_refreshed["dry_run"]["status"], "done",
        "fresh dry run restores visible report after A -> B -> A bounce: {st_refreshed}"
    );

    // 2. Preset save attaching an EXISTING feed to `b-preset` computes build delta/revision AND
    //    advances `tier_proposal_seq` in the same transaction.
    put_entity(
        &c,
        "bundles",
        "b-preset",
        json!({"id": "b-preset", "name": "PresetTarget", "feeds": [{"feed": "f"}]}),
    )
    .await;
    let _ = settle(&c, "b-preset").await;
    idle(&c).await;
    let seq_before = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(
                picket_core::compiler::store::build_state(db, "b-preset")?.map_or(0, |s| s.tier_proposal_seq),
            )
        })
        .await
        .unwrap();
    // Create an HTTP provider (`prov-p`) whose single fixed file (`response`) creates its feed,
    // then seed a waiting `preset_pending` intent attaching that existing feed to `b-preset`.
    let prov_resp = ui(&c, Method::POST, "/feed-providers")
        .json(&json!({
            "id": "prov-p",
            "name": "Preset Provider",
            "module": "http",
            "enabled": false,
            "config": {"url": "https://example.invalid/list.txt"},
            "files": [{"match": "response", "feed": {"format": "adblock"}}],
            "exclude": []
        }))
        .send()
        .await
        .unwrap();
    let prov_status = prov_resp.status();
    let prov_text = prov_resp.text().await.unwrap();
    assert!(
        prov_status.is_success(),
        "create provider: {prov_status} {prov_text}"
    );
    let prov_body: serde_json::Value = serde_json::from_str(&prov_text).unwrap();
    let created_feeds = prov_body["feeds_added"].as_array().cloned().unwrap_or_default();
    assert!(
        !created_feeds.is_empty(),
        "initial http provider save created its feed: {prov_body}"
    );
    let existing_feed_id = created_feeds[0].as_str().unwrap().to_string();
    // Seed a waiting preset_pending row for `prov-p` targeting `b-preset` for the already-existing file.
    c.state
        .db
        .write(|db| {
            db.execute(
                "INSERT INTO preset_pending(provider_id, preset_id, bundle_id, source, files_json, state, detail, created_at)
                 VALUES ('prov-p', 'test-preset', 'b-preset', 'http\nhttps://example.invalid/list.txt', '[\"response\"]', 'waiting', NULL, '2026-12-06T00:00:00Z')",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // Re-save `prov-p` (creates NO new feed; `after_journal` -> `complete_in` attaches the existing
    // feed to `b-preset`): `effects` MUST include `b-preset` with definition hash & revision, and
    // `tier_proposal_seq` MUST advance atomically.
    let resave = ui(&c, Method::PUT, "/feed-providers/prov-p")
        .json(&json!({
            "id": "prov-p",
            "name": "Preset Provider Updated",
            "module": "http",
            "enabled": false,
            "config": {"url": "https://example.invalid/list.txt"},
            "files": [{"match": "response", "feed": {"format": "adblock"}}],
            "exclude": []
        }))
        .send()
        .await
        .unwrap();
    let resave_status = resave.status();
    let resave_text = resave.text().await.unwrap();
    assert!(
        resave_status.is_success(),
        "resave provider: {resave_status} {resave_text}"
    );
    let resave_body: serde_json::Value = serde_json::from_str(&resave_text).unwrap();
    assert!(
        resave_body["feeds_added"].as_array().is_none_or(Vec::is_empty),
        "no new feed created on resave: {resave_body}"
    );
    let eff_builds = resave_body["effects"]["builds"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        eff_builds.iter().any(|b| b.as_str() == Some("b-preset")),
        "preset attaching existing feed must include b-preset in effects.builds: {resave_body}"
    );
    assert!(
        resave_body["effects"]["build_definitions"]["b-preset"].is_string(),
        "effects.build_definitions must include b-preset: {resave_body}"
    );
    assert!(
        resave_body["effects"]["build_revisions"]["b-preset"].is_string(),
        "effects.build_revisions must include b-preset: {resave_body}"
    );
    let model_after = c.state.config.model().await.unwrap();
    assert!(
        model_after.bundles["b-preset"]
            .feeds
            .iter()
            .any(|bf| bf.feed == existing_feed_id),
        "existing feed attached to b-preset"
    );
    let seq_after = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(
                picket_core::compiler::store::build_state(db, "b-preset")?.map_or(0, |s| s.tier_proposal_seq),
            )
        })
        .await
        .unwrap();
    assert!(
        seq_after > seq_before,
        "complete_in must advance tier_proposal_seq ({seq_before} -> {seq_after})"
    );

    // 3. Stored legacy `bundle_build_failed` alerts lacking `details.purpose` are backfilled from
    //    the live bundle's purpose ONLY while core can prove the live bundle owns that open failure;
    //    deleting and recreating the ID with a different purpose must NEVER backfill the replacement's
    //    purpose onto the retained alert.
    put_entity(
        &c,
        "bundles",
        "b-legacy-ref",
        json!({"id": "b-legacy-ref", "name": "LegacyRef", "purpose": "reference", "feeds": [{"feed": "f"}]}),
    )
    .await;
    settled(&c).await;
    idle(&c).await;
    let alert_id: i64 = c
        .state
        .db
        .write(|db| {
            db.execute(
                "UPDATE bundle_builds SET status = 'failed', error = 'boom', failed_at = '2026-12-06T00:00:00Z'
                 WHERE bundle_id = 'b-legacy-ref'",
                [],
            )?;
            db.execute(
                "INSERT INTO alerts(type, kind, severity, state, dedupe_key, title, count, first_seen, last_seen, details_json, bundle_id)
                 VALUES ('operational', 'bundle_build_failed', 'warning', 'open', 'bundle_build_failed:b-legacy-ref',
                         'Bundle b-legacy-ref failed to build; there is no built version yet', 1,
                         '2026-12-06T00:00:00Z', '2026-12-06T00:00:00Z',
                         '{\"bundle\":\"b-legacy-ref\",\"error\":\"boom\",\"has_previous_version\":false,\"has_published_version\":false}',
                         'b-legacy-ref')",
                [],
            )?;
            Ok::<_, anyhow::Error>(db.last_insert_rowid())
        })
        .await
        .unwrap();
    let (list_code, list_body) = get(&c, "/alerts?state=open").await;
    assert_eq!(list_code, reqwest::StatusCode::OK, "{list_body}");
    let listed = list_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"].as_i64() == Some(alert_id))
        .expect("legacy alert listed");
    assert_eq!(listed["details"]["purpose"], "reference", "{listed}");
    let (detail_code, detail_body) = get(&c, &format!("/alerts/{alert_id}")).await;
    assert_eq!(detail_code, reqwest::StatusCode::OK, "{detail_body}");
    assert_eq!(
        detail_body["alert"]["details"]["purpose"], "reference",
        "{detail_body}"
    );

    // Delete `b-legacy-ref` while retirement is paused and immediately recreate the ID as a
    // `block` bundle before retirement can run: the deletion transaction itself must resolve the
    // predecessor's build-failure alert immediately, and the retained alert must NEVER be open on
    // the replacement or backfilled with `"purpose": "block"`.
    let (ret_pause_tx, ret_pause_rx) = tokio::sync::oneshot::channel::<()>();
    c.state.compiler.pause_next_retire(Box::pin(async move {
        #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
        let _ = ret_pause_rx.await;
    }));
    let del_legacy = ui(&c, Method::DELETE, "/bundles/b-legacy-ref")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(del_legacy.status().is_success());
    // Immediately after DELETE returns (before retirement runs!), the alert is already resolved.
    let (imm_detail_code, imm_detail_body) = get(&c, &format!("/alerts/{alert_id}")).await;
    assert_eq!(imm_detail_code, reqwest::StatusCode::OK, "{imm_detail_body}");
    assert_eq!(
        imm_detail_body["alert"]["state"], "resolved",
        "DELETE /bundles must resolve bundle_build_failed inside the deletion transaction: {imm_detail_body}"
    );
    put_entity(
        &c,
        "bundles",
        "b-legacy-ref",
        json!({"id": "b-legacy-ref", "name": "LegacyBlockReplacement", "purpose": "block", "feeds": [{"feed": "f"}]}),
    )
    .await;
    #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel")]
    let _ = ret_pause_tx.send(());
    settled(&c).await;
    idle(&c).await;
    let (after_detail_code, after_detail_body) = get(&c, &format!("/alerts/{alert_id}")).await;
    assert_eq!(after_detail_code, reqwest::StatusCode::OK, "{after_detail_body}");
    assert!(
        after_detail_body["alert"]["details"].get("purpose").is_none(),
        "replacement block bundle must never backfill purpose onto retained predecessor alert: {after_detail_body}"
    );
    let (after_open_code, after_open_body) = get(&c, "/alerts?state=open").await;
    assert_eq!(after_open_code, reqwest::StatusCode::OK, "{after_open_body}");
    assert!(
        after_open_body["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["id"].as_i64() != Some(alert_id)),
        "deleted bundle's build-failure alert must stay resolved across immediate recreate: {after_open_body}"
    );
    let (after_list_code, after_list_body) = get(&c, "/alerts?state=resolved").await;
    assert_eq!(after_list_code, reqwest::StatusCode::OK, "{after_list_body}");
    let listed_after = after_list_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"].as_i64() == Some(alert_id))
        .expect("retained alert listed under state=resolved");
    assert!(
        listed_after["details"].get("purpose").is_none(),
        "list endpoint must also keep historical predecessor alert purpose unknown: {listed_after}"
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
