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

/// Saves `f` without the build of `b` its run asks for, so builds in these tests run only when the
/// test asks for one.
async fn save_quietly(c: &Core, content: &str) {
    save_only(c, "f", content, &["b"]).await;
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

/// #2127: a build that finds that it is a large one gives back what it had read and waits as a
/// full rebuild does, still counting as the bundle's build. When it goes on, it reads its feeds as
/// they are then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_build_waits_with_nothing_read() {
    use picket_core::scheduler::{HeavyJob, Step};
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    with_bundle(&c).await;
    let text: String = (0..50).map(|i| format!("||n{i}.example^\n")).collect();
    save_quietly(&c, &text).await;
    // A bundle of 50 entries is a large one here.
    c.state.compiler.set_step_rows(Some(20));
    let mut job =
        picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&c.state), "b");
    let mut phases = Vec::new();
    while job.large().is_none() {
        phases.push(job.phase_name());
        assert_eq!(job.step().await.unwrap(), Step::More, "{phases:?}");
    }
    assert_eq!(phases.last(), Some(&"collect"), "{phases:?}");
    assert_eq!(job.large(), Some(Priority::P2));
    assert_eq!(
        (job.phase_name(), job.mode_name()),
        ("setup", None),
        "nothing is kept"
    );
    assert_eq!(c.state.keys.work_files(), 0, "nor its changed keys");
    assert!(!job.lets_small_jobs_in(), "its inputs are not pinned yet");
    assert_eq!(c.state.compiler.pending().running, vec!["b".to_string()]);
    {
        // Not `save_quietly`: it waits until no build runs, and this one does.
        let _suppress = c.state.feeds.dirty().suppress_dispatch();
        save(&c, "f", &format!("{text}||late.example^\n")).await;
        c.state.feeds.dirty().take("b");
    }
    job.step().await.unwrap();
    assert_eq!(job.mode_name(), Some("incremental"));
    assert!(job.lets_small_jobs_in());
    while job.phase_name() != "done" {
        job.step().await.unwrap();
    }
    drop(job);
    let rows = |c: &Core| c.state.keys.head_rows("b").unwrap();
    let built = rows(&c);
    assert_eq!(built.len(), 51, "the later save is in");

    // A changed definition: a full build in the lane, large from its setup on.
    put_entity(
        &c,
        "bundles",
        "b",
        json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}], "max_shard_keys": 2_000}),
    )
    .await;
    settle(&c, "b").await.expect("a head");
    idle(&c).await;
    assert_eq!(rows(&c), built);
}

/// #2127: a rule saved to a manual list is published while a large build is still inside one long
/// step, with the priorities core itself gives the save's run and the builds. The held build
/// publishes what it had read when it started, and a change saved meanwhile follows in the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saved_rule_is_published_during_a_long_step_of_another_build() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    with_bundle(&c).await;
    save_quietly(&c, "||a.example^\n||b.example^\n").await;
    let (at_commit, release) = hold_next_commit(&c);
    let mut events = c.state.compiler.events();
    request(&c, "large", false);
    reached(at_commit).await;

    for (feed, bundle) in [("manual-block", "block-common"), ("manual-allow", "allow-common")] {
        save(&c, feed, "||now.example^\n").await;
        // The quiet time after a feed's run is not what this test is about.
        c.state.feeds.dirty().flush();
        let built = next_build(&c, &mut events, bundle).await;
        assert!(
            matches!(built, BuildEvent::Built { published: true, .. }),
            "{built:?}"
        );
        let rows = c.state.keys.head_rows(bundle).unwrap();
        assert!(
            rows.iter().any(|(k, ..)| k == "example.now"),
            "{bundle}: {rows:?}"
        );
    }
    save(&c, "f", "||a.example^\n||b.example^\n||c.example^\n").await;
    c.state.feeds.dirty().flush();
    assert_eq!(c.state.compiler.pending().running, vec!["b".to_string()]);

    let keys = |c: &Core| -> Vec<String> {
        let rows = c.state.keys.head_rows("b").unwrap();
        rows.into_iter().map(|(k, ..)| k).collect()
    };
    assert_eq!(keys(&c), ["example.a"], "nothing of the held build shows");
    // The build that follows it is held too, so the first one's keys can be looked at.
    let (second, release_second) = hold_next_commit(&c);
    release.send(()).unwrap();
    let built = next_build(&c, &mut events, "b").await;
    assert!(
        matches!(built, BuildEvent::Built { published: true, .. }),
        "{built:?}"
    );
    reached(second).await;
    assert_eq!(
        keys(&c),
        ["example.a", "example.b"],
        "only what it had read at its start"
    );
    release_second.send(()).unwrap();
    settle(&c, "b").await;
    assert_eq!(keys(&c), ["example.a", "example.b", "example.c"]);
    idle(&c).await;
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

/// Makes the bundle's build row one that an earlier incarnation left: the bundle was deleted and
/// created again with its id before that one retired. Returns that incarnation.
async fn row_of_an_earlier_incarnation(c: &Core) -> i64 {
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE bundle_builds SET incarnation = ~incarnation WHERE bundle_id = 'b'",
                [],
            )?;
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT incarnation FROM bundle_builds WHERE bundle_id = 'b'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

async fn scalar(c: &Core, sql: &'static str) -> i64 {
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

/// #1486: the sweep retires a deleted bundle's build row on a configuration read that may be
/// stale: the bundle may have been created again with its id since. Retiring the earlier
/// incarnation while the new bundle's build waits at its commit takes none of that build's work
/// or pending blobs, so it commits its complete head; retiring the row the new bundle has
/// committed since takes nothing either. (The read the sweep acts on can't be held from outside,
/// so the test hands the sweep's retirement the stale pairs itself.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_retirement_spares_the_bundle_created_again() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    with_bundle(&c).await;
    idle(&c).await;
    let keys = c.state.keys.head_rows("b").unwrap();
    assert!(!keys.is_empty());
    let cx = picket_core::compiler::BuildCx::of(&c.state);
    let earlier = row_of_an_earlier_incarnation(&c).await;

    // The bundle defined now builds afresh; the earlier incarnation's retirement comes while its
    // build waits at its commit, with its blobs registered as pending.
    let (at_commit, release) = hold_next_commit(&c);
    let mut events = c.state.compiler.events();
    request(&c, "created again", true);
    reached(at_commit).await;
    let pending = "SELECT count(*) FROM bundle_build_blobs WHERE bundle_id = 'b'";
    assert!(scalar(&c, pending).await > 0, "the build's blobs are pending");
    picket_core::compiler::retire_deleted(&cx, "b", earlier)
        .await
        .unwrap();
    assert!(scalar(&c, pending).await > 0, "the build's blobs stay protected");
    release.send(()).unwrap();
    let head = match next_build(&c, &mut events, "b").await {
        BuildEvent::Built { head: Some(h), .. } => h,
        e => panic!("expected the bundle defined now to build: {e:?}"),
    };
    idle(&c).await;
    assert_eq!(c.state.keys.head_rows("b").unwrap(), keys, "the whole key set");
    let (b, pages, _) = load(&c, &head);
    assert_eq!(decide(&b, &pages, &Q::name("a.example")), "block");
    let row = build_row(&c, "b").await.expect("a build row");
    assert_eq!((row.0.as_str(), row.1), ("ok", Some(head.clone())));
    let shards = "SELECT count(*) FROM bundle_shards WHERE bundle_id = 'b'";
    let shards_before = scalar(&c, shards).await;
    assert!(shards_before > 0);

    // A stale read that missed the bundle, paired with the row it has committed since.
    let live = scalar(&c, "SELECT incarnation FROM bundles WHERE id = 'b'").await;
    picket_core::compiler::retire_deleted(&cx, "b", live)
        .await
        .unwrap();
    assert!(
        matches!(
            events.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ),
        "no retirement"
    );
    assert_eq!(build_row(&c, "b").await.unwrap().1, Some(head.clone()));
    assert_eq!(c.state.keys.head_rows("b").unwrap(), keys);
    assert_eq!(scalar(&c, shards).await, shards_before);
    let missing = "SELECT count(*) FROM bundle_shards s WHERE bundle_id = 'b'
                     AND NOT EXISTS (SELECT 1 FROM blobs WHERE blake3 = s.base_blake3)";
    assert_eq!(scalar(&c, missing).await, 0, "the shards' blobs stay");
    let (b, pages, _) = load(&c, &head);
    assert_eq!(decide(&b, &pages, &Q::name("a.example")), "block");
}

/// #1486: the first build of a bundle created again with a deleted bundle's id fails while the
/// deleted one's build row is still there: the failure claims the row and takes the deleted
/// bundle's domain and IP shards and key set with it, so none of them reads as the new bundle's,
/// and it says that no build of the new bundle has succeeded. A later failure of the new bundle
/// keeps its last good build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_build_failing_after_the_id_is_reused_keeps_nothing_of_the_earlier_bundle() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    settled(&c).await;
    manual_feed(
        &c,
        "f",
        json!({"modes": {"dns": {"mode": "replace"}, "ip": {"mode": "replace"}}}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "b",
        json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}]}),
    )
    .await;
    save_quietly(&c, "||a.example^\n||10.255.255.255^\n").await;
    build(&c, "b").await.expect("a head");
    idle(&c).await;
    let shards = "SELECT count(*) FROM bundle_shards WHERE bundle_id = 'b'";
    let ip_shards = "SELECT count(*) FROM bundle_ip_shards WHERE bundle_id = 'b'";
    let stored = "SELECT count(*) FROM bundle_store WHERE bundle_id = 'b'";
    assert!(scalar(&c, shards).await > 0, "domain shards");
    assert!(scalar(&c, ip_shards).await > 0, "IP shards");
    assert!(!c.state.keys.head_rows("b").unwrap().is_empty(), "a key set");
    row_of_an_earlier_incarnation(&c).await;

    let mut events = c.state.compiler.events();
    c.state.compiler.fail_next_build("b", "first failure");
    request(&c, "created again", true);
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Failed { .. }
    ));
    assert_eq!(scalar(&c, shards).await, 0, "no domain shards left");
    assert_eq!(scalar(&c, ip_shards).await, 0, "no IP shards left");
    assert_eq!(scalar(&c, stored).await, 0, "no key set row left");
    assert!(c.state.keys.head_rows("b").unwrap().is_empty(), "no key set");
    let (status, head, _) = build_row(&c, "b").await.expect("the failure's row");
    assert_eq!((status.as_str(), head), ("failed", None));
    assert_eq!(
        alert_title(&c, "bundle_build_failed:b").await.as_deref(),
        Some("Bundle b failed to build; no build has succeeded yet")
    );
    assert_eq!(alert_previous(&c, "bundle_build_failed:b").await, "none");
    let st = status_of(&c, "b").await;
    assert_eq!(
        (&st["status"], &st["previous"]),
        (&json!("failed"), &json!("none")),
        "{st}"
    );

    // The new bundle builds, then fails: its own build stays.
    request(&c, "retry", true);
    let head = match next_build(&c, &mut events, "b").await {
        BuildEvent::Built { head: Some(h), .. } => h,
        e => panic!("expected the new bundle to build: {e:?}"),
    };
    let kept = (
        scalar(&c, shards).await,
        scalar(&c, ip_shards).await,
        scalar(&c, stored).await,
    );
    assert!(kept.0 > 0 && kept.1 > 0 && kept.2 > 0, "{kept:?}");
    let keys = c.state.keys.head_rows("b").unwrap();
    assert!(!keys.is_empty());
    c.state.compiler.fail_next_build("b", "second failure");
    request(&c, "again", true);
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Failed { .. }
    ));
    let now = (
        scalar(&c, shards).await,
        scalar(&c, ip_shards).await,
        scalar(&c, stored).await,
    );
    assert_eq!(now, kept, "the last good build's shards and key set row stay");
    assert_eq!(c.state.keys.head_rows("b").unwrap(), keys);
    assert_eq!(build_row(&c, "b").await.unwrap().1, Some(head));
    assert_eq!(alert_previous(&c, "bundle_build_failed:b").await, "version");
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

async fn alert_title(c: &Core, key: &str) -> Option<String> {
    c.state.alerts.get_by_key(key).await.unwrap().map(|a| a.title)
}

async fn alert_previous(c: &Core, key: &str) -> serde_json::Value {
    let a = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    a.details["previous"].clone()
}

async fn build_now(c: &Core, bundle: &str) -> serde_json::Value {
    let r = ui(c, Method::POST, &format!("/bundles/{bundle}/build"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::ACCEPTED);
    r.json().await.unwrap()
}

async fn status_of(c: &Core, bundle: &str) -> serde_json::Value {
    let (code, st) = get(c, &format!("/bundles/{bundle}/status")).await;
    assert!(code.is_success(), "{st}");
    st
}

/// #148: Build now answers the bundle's `attempt` when it took the request; the build that takes
/// it ends with a later attempt, and the bundle reads as building until it does, even when a
/// build that started before the request ends first. A failure is an attempt too, with when it
/// failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn build_now_answers_the_attempt_its_build_ends_after() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    with_bundle(&c).await;
    idle(&c).await;
    let st = status_of(&c, "b").await;
    let a = st["attempt"].as_i64().unwrap();
    assert!(a >= 1, "{st}");
    assert_eq!(st["building"], false, "{st}");
    assert_eq!(st["failed_at"], serde_json::Value::Null, "{st}");

    let mut events = c.state.compiler.events();
    let asked = build_now(&c, "b").await;
    assert_eq!(asked["attempt"], a, "{asked}");
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let st = status_of(&c, "b").await;
    assert_eq!(
        (st["attempt"].as_i64(), st["status"].as_str()),
        (Some(a + 1), Some("ok")),
        "{st}"
    );

    c.state.compiler.fail_next_build("b", "injected failure");
    let asked = build_now(&c, "b").await;
    assert_eq!(asked["attempt"], a + 1, "{asked}");
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Failed { .. }
    ));
    let st = status_of(&c, "b").await;
    assert_eq!(
        (st["attempt"].as_i64(), st["status"].as_str()),
        (Some(a + 2), Some("failed")),
        "{st}"
    );
    assert!(st["failed_at"].is_string(), "{st}");

    // A build already running when Build now is asked for: its end is not the one asked for.
    let (at_commit, release) = hold_next_commit(&c);
    request(&c, "running before", true);
    reached(at_commit).await;
    let asked = build_now(&c, "b").await;
    assert_eq!(asked["attempt"], a + 2, "{asked}");
    release.send(()).unwrap();
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    let st = status_of(&c, "b").await;
    if st["attempt"] == a + 3 {
        assert_eq!(st["building"], true, "the build asked for still waits: {st}");
    }
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let st = status_of(&c, "b").await;
    assert_eq!(
        (st["attempt"].as_i64(), st["building"].as_bool()),
        (Some(a + 4), Some(false)),
        "{st}"
    );
    assert_eq!(st["failed_at"], serde_json::Value::Null, "{st}");
}

/// #148, #261: a bundle's first build that fails says no build has succeeded yet; once one has,
/// a failure says the previous build is retained (`previous` in the alert's details and the
/// status). Retiring the bundle resolves its failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_failure_says_what_stays_and_retiring_resolves_it() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    settled(&c).await;
    manual_feed(&c, "f", json!({})).await;
    save_quietly(&c, "||a.example^\n").await;
    let mut events = c.state.compiler.events();
    c.state.compiler.fail_next_build("b", "first failure");
    put_entity(
        &c,
        "bundles",
        "b",
        json!({"id": "b", "name": "b", "feeds": [{"feed": "f"}]}),
    )
    .await;
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Failed { .. }
    ));
    assert_eq!(
        alert_title(&c, "bundle_build_failed:b").await.as_deref(),
        Some("Bundle b failed to build; no build has succeeded yet")
    );
    assert_eq!(alert_previous(&c, "bundle_build_failed:b").await, "none");
    let st = status_of(&c, "b").await;
    assert_eq!(
        (&st["status"], &st["previous"]),
        (&json!("failed"), &json!("none")),
        "{st}"
    );

    // The retry (asked for here) builds it; a later failure keeps that version.
    request(&c, "retry", true);
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    c.state.compiler.fail_next_build("b", "second failure");
    request(&c, "again", true);
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Failed { .. }
    ));
    assert_eq!(
        alert_title(&c, "bundle_build_failed:b").await.as_deref(),
        Some("Bundle b failed to build; the previous build is retained")
    );
    assert_eq!(alert_previous(&c, "bundle_build_failed:b").await, "version");
    let st = status_of(&c, "b").await;
    assert_eq!(
        (&st["status"], &st["previous"]),
        (&json!("failed"), &json!("version")),
        "{st}"
    );
    assert_eq!(
        alert_state(&c, "bundle_build_failed:b").await.as_deref(),
        Some("open")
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
    assert_eq!(
        alert_state(&c, "bundle_build_failed:b").await.as_deref(),
        Some("resolved"),
        "a deleted bundle's failure is over"
    );
}

/// #148: a build row of another incarnation is not the bundle's: `derive_pending` builds the
/// bundle as one never built, and its status reads `never` meanwhile. Retiring an incarnation
/// leaves the row of another one alone (a bundle created again that has built since).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_row_of_another_incarnation_counts_as_none() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let h1 = with_bundle(&c).await;
    idle(&c).await;
    let cx = picket_core::compiler::BuildCx::of(&c.state);
    // Retiring an earlier incarnation of the bundle: the row of the one defined now stays.
    let live: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT incarnation FROM bundles WHERE id = 'b'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let mut events = c.state.compiler.events();
    picket_core::compiler::retire(&cx, "b", Some(live.wrapping_add(1)))
        .await
        .unwrap();
    assert_eq!(build_row(&c, "b").await.unwrap().1.as_deref(), Some(h1.as_str()));
    assert!(
        matches!(
            events.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ),
        "no retirement"
    );

    // The row as another incarnation left it.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE bundle_builds SET incarnation = incarnation + 1 WHERE bundle_id = 'b'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let st = status_of(&c, "b").await;
    assert_eq!(
        (st["status"].as_str(), st["attempt"].as_i64()),
        (Some("never"), Some(0)),
        "{st}"
    );
    // What edges are told to run, and what every other reader takes as the bundle's head.
    let heads = async || {
        let read = |db: &rusqlite::Connection| {
            let all = picket_core::compiler::store::current_heads(db)?;
            let one = picket_core::compiler::store::published_head(db, "b")?;
            Ok::<_, anyhow::Error>((all.get("b").cloned(), one))
        };
        c.state.db.read(read).await.unwrap()
    };
    assert_eq!(
        heads().await,
        (None, None),
        "the head was the other incarnation's"
    );
    picket_core::compiler::derive_pending(&cx, "test").await.unwrap();
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::Built { .. }
    ));
    idle(&c).await;
    let st = status_of(&c, "b").await;
    assert_eq!(
        (st["status"].as_str(), st["attempt"].as_i64()),
        (Some("ok"), Some(1)),
        "{st}"
    );
    let built = build_row(&c, "b").await.unwrap().1;
    assert!(built.is_some());
    assert_eq!(heads().await, (built.clone(), built), "its own first head");
}

/// #148: a build of a bundle that publishes no edge version leaves no shard rows of the edge
/// version it published before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_without_an_edge_bundle_clears_the_shard_rows() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    with_bundle(&c).await;
    idle(&c).await;
    let shards = || async {
        c.state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT (SELECT count(*) FROM bundle_shards WHERE bundle_id = 'b')
                          + (SELECT count(*) FROM bundle_ip_shards WHERE bundle_id = 'b')",
                    [],
                    |r| r.get::<_, i64>(0),
                )?)
            })
            .await
            .unwrap()
    };
    assert!(shards().await > 0, "the block bundle's head has shards");
    let mut events = c.state.compiler.events();
    put_entity(
        &c,
        "bundles",
        "b",
        json!({"id": "b", "name": "b", "purpose": "reference", "feeds": [{"feed": "f"}]}),
    )
    .await;
    match next_build(&c, &mut events, "b").await {
        BuildEvent::Built { head: None, .. } => {}
        e => panic!("expected a build without an edge bundle: {e:?}"),
    }
    assert_eq!(shards().await, 0, "no shard rows of the old head");
}

/// #920 / #955: `common::settled` leaves system bundles semantically fresh so unrelated config
/// commits do not rebuild them or change edge manifests, while deliberately failing bundles settle
/// without an unbounded rebuild loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settled_catches_up_system_bundles_and_bounds_failing_builds() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let edge = common::edge::FakeEdge::registered(&c, "settled-check").await;
    settled(&c).await;

    let system = ["allow-common", "block-common", "warn-common"];
    let model = c.state.config.model().await.unwrap();
    let rows = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(picket_core::compiler::store::build_rows(db)?))
        .await
        .unwrap();
    let mut before = std::collections::BTreeMap::new();
    for id in system {
        let row = rows
            .get(id)
            .unwrap_or_else(|| panic!("missing build row for {id}"));
        assert_eq!(row.status, "ok", "{id}");
        let spec = picket_core::compiler::spec::Spec::of(&model.bundles[id], &model);
        let snap = picket_core::compiler::spec::snapshot(&c.state.entries, &spec);
        assert!(!snap.runs.is_empty(), "{id} should have member feeds");
        for (feed, run) in &snap.runs {
            assert!(
                *run >= 1,
                "{id}: feed {feed} should have completed its startup run"
            );
            let changed = snap.changed_runs.get(feed).copied().unwrap_or(0);
            assert!(
                row.feed_runs.get(feed).copied().unwrap_or(0) >= changed,
                "{id} recorded run for {feed} should cover last_changed_run {changed} after settled"
            );
        }
        before.insert(id, (row.head_id.clone(), row.attempt));
    }

    let (code, etag_before, manifest_before) = edge.manifest(None).await;
    assert_eq!(code, 200);

    // An unrelated configuration commit must leave the system bundle heads and edge manifest intact.
    put_entity(
        &c,
        "lookup-providers",
        "unrelated",
        json!({
            "id": "unrelated",
            "name": "Unrelated",
            "module": "http_json",
            "config": {
                "url": "https://lookup.example/{domain}",
                "verdict": {"path": "$.risk", "block_if": ">= 7"}
            }
        }),
    )
    .await;
    settled(&c).await;

    let rows_after = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(picket_core::compiler::store::build_rows(db)?))
        .await
        .unwrap();
    for id in system {
        let row = &rows_after[id];
        assert_eq!(
            (row.head_id.clone(), row.attempt),
            before[id],
            "unrelated commit must not rebuild {id}"
        );
    }
    let (code, etag_after, manifest_after) = edge.manifest(None).await;
    assert_eq!(code, 200);
    assert_eq!(etag_after, etag_before);
    assert_eq!(manifest_after, manifest_before);

    // A bundle whose initial build deliberately fails stays failed and settles without retry loops.
    manual_feed(&c, "f-fail", json!({})).await;
    c.state
        .compiler
        .fail_next_build("b-fail", "deliberate first failure");
    put_entity(
        &c,
        "bundles",
        "b-fail",
        json!({"id": "b-fail", "name": "b-fail", "feeds": [{"feed": "f-fail"}]}),
    )
    .await;
    settled(&c).await;
    let st = status_of(&c, "b-fail").await;
    assert_eq!(
        (st["status"].as_str(), st["attempt"].as_i64()),
        (Some("failed"), Some(1)),
        "{st}"
    );

    // A previously ok bundle that falls behind a content change and then fails on catch-up is
    // requested at most once by `settled`.
    manual_feed(&c, "f-behind", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "b-behind",
        json!({"id": "b-behind", "name": "b-behind", "feeds": [{"feed": "f-behind"}]}),
    )
    .await;
    settled(&c).await;
    let ok_attempt = status_of(&c, "b-behind").await["attempt"].as_i64().unwrap();
    c.state
        .compiler
        .fail_next_build("b-behind", "deliberate catch-up failure");
    save(&c, "f-behind", "||behind.example^\n").await;
    settled(&c).await;
    let st = status_of(&c, "b-behind").await;
    assert_eq!(
        (st["status"].as_str(), st["attempt"].as_i64()),
        (Some("failed"), Some(ok_attempt + 1)),
        "{st}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_op_feed_runs_keep_bundle_fresh_across_commits_and_restart() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    // System bundles start settled and fresh; an unrelated config commit does not rebuild them.
    let before_allow = status_of(&c, "allow-common").await;
    let before_block = status_of(&c, "block-common").await;
    assert_eq!(before_allow["behind_feeds"], json!([]));
    assert_eq!(before_block["behind_feeds"], json!([]));
    let _edge = common::edge::FakeEdge::registered(&c, "edge-fresh").await;
    settled(&c).await;
    assert_eq!(status_of(&c, "allow-common").await["head"], before_allow["head"]);
    assert_eq!(status_of(&c, "block-common").await["head"], before_block["head"]);

    let head1 = with_bundle(&c).await;
    let attempt1 = status_of(&c, "b").await["attempt"].as_i64().unwrap();
    let (head_before, changed_before): (i64, i64) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT head_run, last_changed_run FROM feed_store WHERE feed_id = 'f' AND closed_run IS NULL",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(head_before, changed_before);

    // A comment-only save runs ingest (new blob) and advances head_run with zero entry changes.
    save(&c, "f", "# comment\n||a.example^\n").await;
    settled(&c).await;

    let (head_after, changed_after): (i64, i64) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT head_run, last_changed_run FROM feed_store WHERE feed_id = 'f' AND closed_run IS NULL",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert!(
        head_after > head_before,
        "head_run advanced: {head_before} -> {head_after}"
    );
    assert_eq!(changed_after, changed_before, "last_changed_run stayed put");

    let st = status_of(&c, "b").await;
    assert_eq!(st["head"].as_str(), Some(head1.as_str()));
    assert_eq!(st["attempt"].as_i64(), Some(attempt1));
    assert_eq!(st["behind_feeds"], json!([]));

    let explain: serde_json::Value = common::client()
        .get(format!(
            "{}/api/ui/v1/bundles/b/explain?name=a.example",
            c.base("http")
        ))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(explain["built"], json!("same"), "{explain}");

    // An unforced build request reports UpToDate and an unrelated config commit does not rebuild.
    let mut events = c.state.compiler.events();
    request(&c, "unforced-noop", false);
    assert!(matches!(
        next_build(&c, &mut events, "b").await,
        BuildEvent::UpToDate { .. }
    ));
    let _edge2 = common::edge::FakeEdge::registered(&c, "edge-after-noop").await;
    settled(&c).await;
    assert_eq!(status_of(&c, "b").await["head"].as_str(), Some(head1.as_str()));
    assert_eq!(status_of(&c, "b").await["attempt"].as_i64(), Some(attempt1));

    // A restart after the no-op run also keeps the existing head without rebuilding.
    let snap = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), snap.path());
    let init = c.init.clone();
    drop(c);
    let restarted = common::start_core_in(
        snap,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        status_of(&restarted, "b").await["head"].as_str(),
        Some(head1.as_str())
    );
    assert_eq!(
        status_of(&restarted, "b").await["attempt"].as_i64(),
        Some(attempt1)
    );
    assert_eq!(status_of(&restarted, "b").await["behind_feeds"], json!([]));

    // A failed forced rebuild retains the previous valid head and feed_runs, so Explain still
    // agrees with BundleStatus that the built version matches current feed content.
    restarted
        .state
        .compiler
        .fail_next_build("b", "forced rebuild failure");
    let mut events = restarted.state.compiler.events();
    request(&restarted, "forced-fail", true);
    assert!(matches!(
        next_build(&restarted, &mut events, "b").await,
        BuildEvent::Failed { .. }
    ));
    assert_eq!(status_of(&restarted, "b").await["behind_feeds"], json!([]));
    let explain_after_fail: serde_json::Value = common::client()
        .get(format!(
            "{}/api/ui/v1/bundles/b/explain?name=a.example",
            restarted.base("http")
        ))
        .header("cookie", restarted.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(explain_after_fail["built"], json!("same"), "{explain_after_fail}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_change_then_noop_and_fold_still_builds_incrementally() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let head1 = with_bundle(&c).await;

    // A real change followed by a no-op before any build still leaves the bundle behind.
    save_quietly(&c, "||a.example^\n||b.example^\n").await;
    save_quietly(&c, "# noop after real change\n||a.example^\n||b.example^\n").await;

    assert_eq!(status_of(&c, "b").await["behind_feeds"], json!(["f"]));
    let explain: serde_json::Value = common::client()
        .get(format!(
            "{}/api/ui/v1/bundles/b/explain?name=b.example",
            c.base("http")
        ))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(explain["built"], json!("differs"), "{explain}");

    let mut events = c.state.compiler.events();
    let cx = picket_core::compiler::BuildCx::of(&c.state);
    assert_eq!(
        picket_core::compiler::derive_pending(&cx, "test").await.unwrap(),
        1
    );
    let head2 = match next_build(&c, &mut events, "b").await {
        BuildEvent::Built {
            head: Some(h),
            published: true,
            ..
        } => h,
        e => panic!("expected rebuild after real change + noop: {e:?}"),
    };
    assert_ne!(head2, head1);
    assert_eq!(status_of(&c, "b").await["behind_feeds"], json!([]));

    // Several no-ops followed by store maintenance/folding, then a real change, still stays replayable.
    for i in 0..3 {
        save(&c, "f", &format!("# noop {i}\n||a.example^\n||b.example^\n")).await;
        settled(&c).await;
    }
    while picket_core::feeds::maintain::step(&picket_core::feeds::maintain::MaintainCx::of(&c.state))
        .await
        .unwrap()
    {}
    let built_run = status_of(&c, "b").await["feed_runs"]["f"].as_i64().unwrap();
    assert!(
        c.state.entries.replayable("f", built_run),
        "folding must keep the bundle's recorded run {built_run} replayable"
    );
    save(&c, "f", "||a.example^\n||b.example^\n||c.example^\n").await;
    settled(&c).await;
    let head3 = status_of(&c, "b").await["head"].as_str().unwrap().to_string();
    assert_ne!(head3, head2);
    assert_eq!(status_of(&c, "b").await["behind_feeds"], json!([]));
    let load_head = |id: &str| {
        let path = picket_core::blobs::path(c.dir.path(), id).unwrap();
        picket_bundle::Head::from_bytes(&std::fs::read(path).unwrap()).unwrap()
    };
    let h2 = load_head(&head2);
    let h3 = load_head(&head3);
    assert_eq!(
        h3.shards[0].base, h2.shards[0].base,
        "post-fold build must stay incremental and keep the previous shard base"
    );
    assert_eq!(
        h3.shards[0].deltas.len(),
        h2.shards[0].deltas.len() + 1,
        "post-fold incremental build must append one delta"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aggregate_dropped_metadata_delta_does_not_mark_bundle_behind() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(
        &c,
        "agg",
        json!({
            "modes": {"dns": {"mode": "aggregate", "expire_after": "30d"}}
        }),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "b-agg",
        json!({"id": "b-agg", "name": "b-agg", "feeds": [{"feed": "agg"}]}),
    )
    .await;
    save(&c, "agg", "||one.example^\n||two.example^\n").await;
    settled(&c).await;
    let head1 = status_of(&c, "b-agg").await["head"].as_str().unwrap().to_string();
    let attempt1 = status_of(&c, "b-agg").await["attempt"].as_i64().unwrap();

    // Removing `two.example` in Aggregate mode writes a delta segment marking it dropped,
    // while keeping both entries open until expiry.
    save(&c, "agg", "||one.example^\n").await;
    settled(&c).await;

    let (head_run, last_changed_run): (i64, i64) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT head_run, last_changed_run FROM feed_store WHERE feed_id = 'agg' AND closed_run IS NULL",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert!(
        head_run > last_changed_run,
        "aggregate drop-only delta advances head_run ({head_run}) without last_changed_run ({last_changed_run})"
    );
    let cx = picket_core::compiler::BuildCx::of(&c.state);
    assert_eq!(
        picket_core::compiler::derive_pending(&cx, "test").await.unwrap(),
        0
    );
    assert_eq!(
        status_of(&c, "b-agg").await["head"].as_str(),
        Some(head1.as_str())
    );
    assert_eq!(status_of(&c, "b-agg").await["attempt"].as_i64(), Some(attempt1));
    assert_eq!(status_of(&c, "b-agg").await["behind_feeds"], json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsettled_startup_overlaps_and_settles_manual_feeds() {
    // Deliberately keeps startup concurrency coverage via `start_core_unsettled`.
    let c = common::start_core_unsettled(Some(json!({"web": {"tls": "off"}}))).await;
    let _edge = common::edge::FakeEdge::registered(&c, "edge-overlap").await;
    settled(&c).await;
    assert!(!c.state.feeds.manual_busy());
    assert_eq!(status_of(&c, "block-common").await["behind_feeds"], json!([]));
    let explain: serde_json::Value = common::client()
        .get(format!(
            "{}/api/ui/v1/bundles/block-common/explain?name=use-application-dns.net",
            c.base("http")
        ))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(explain["built"], json!("same"), "{explain}");
    assert_ne!(
        explain["outcome"],
        json!("none"),
        "canaries rule must be built: {explain}"
    );
}
