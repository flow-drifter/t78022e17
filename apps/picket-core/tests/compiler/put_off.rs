//! An update goes ahead of a re-rank of its bundle: one that runs gives up for it, one that waits lets
//! it go first, at most [`MAX_PUT_OFF`] times. Versions are compared by head id with a core that does the
//! same builds one after the other.

use std::time::Duration;

use crate::common;

use common::bundles::*;
use common::wait::next_build;
use common::{Core, idle};
use picket_bundle::hash::KeyHash;
use picket_core::clock::ManualTime;
use picket_core::compiler::build::{BuildJob, MAX_PUT_OFF};
use picket_core::compiler::{BuildCx, BuildEvent, RETRY_AFTER, Request, store};
use picket_core::run::StartOptions;
use picket_core::scheduler::{HeavyJob, Priority, Step};
use picket_rules::compile::Part;
use serde_json::{Value, json};
use tokio::sync::oneshot;

pub(super) const B: &str = "po";
/// The names of the feed that is always hot, and of the two `auto` ones. They are so long that they
/// pass the limit of 1 MiB.
pub(super) const HOT: usize = 6_000;
pub(super) const AUTO: usize = 3_000;

/// The `i`th name of `feed`.
pub(super) fn name(feed: &str, i: usize) -> String {
    let labels: Vec<String> = (0..6)
        .map(|l| random_name(&format!("{feed}{l}"), i).replace(".example", ""))
        .collect();
    format!("{}.example", labels.join("."))
}

/// Blocks of the first `n` names of `feed`.
fn rules(feed: &str, n: usize) -> String {
    (0..n).map(|i| format!("||{}^\n", name(feed, i))).collect()
}

fn definition(max_shard_keys: u32) -> Value {
    json!({"id": B, "name": B, "hot_max_mib": 1, "max_shard_keys": max_shard_keys, "feeds": [
        {"feed": "h", "tier": "hot"}, {"feed": "old", "tier": "auto"},
        {"feed": "later", "tier": "auto"}, {"feed": "u", "tier": "auto"}]})
}

pub(super) fn start_time() -> ManualTime {
    ManualTime::starting_at("2030-06-01T12:00:00Z".parse().unwrap())
}

/// A core with a ranked bundle [`B`]: the oldest of its `auto` names are cold.
async fn ranked(time: &ManualTime) -> Core {
    let c = bundle(time, HOT, AUTO, definition(2_000)).await;
    assert_eq!(part(&c, &name("old", 0)), Some(Part::Cold));
    c
}

/// The same with a few names, which all fit.
async fn small(time: &ManualTime) -> Core {
    let c = bundle(time, 10, 10, definition(2_000)).await;
    alone(&c, true).await;
    assert!(row(&c).await.state.tier.is_some());
    c
}

pub(super) async fn bundle(time: &ManualTime, hot: usize, auto: usize, definition: Value) -> Core {
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), time).await;
    common::wait::park_analysis(&c).await;
    c.state
        .compiler
        .set_fixed_time(Some("2030-06-01T00:00:00.000000Z".into()));
    for (feed, n) in [("h", hot), ("old", auto), ("later", auto), ("u", 1)] {
        manual_feed(&c, feed, json!({})).await;
        save_only(&c, feed, &rules(feed, n), &[]).await;
        time.advance(Duration::from_secs(1));
    }
    put_entity(&c, "bundles", B, definition).await;
    settle(&c, B).await;
    idle(&c).await;
    assert_eq!(part(&c, &name("u", 0)), Some(Part::Hot));
    c
}

/// The part that holds `name` in the published version.
pub(super) fn part(c: &Core, name: &str) -> Option<Part> {
    let key = picket_rules::name::reverse_dotted(name);
    let rows = c.state.keys.head_rows(B).unwrap();
    rows.into_iter().find(|r| r.0 == key).map(|r| r.1)
}

pub(super) async fn row(c: &Core) -> store::BuildRow {
    let read = |db: &rusqlite::Connection| Ok::<_, anyhow::Error>(store::build_row(db, B)?);
    c.state.db.read(read).await.unwrap().unwrap()
}

/// The published head and how often the re-rank was put off.
async fn head(c: &Core) -> (String, u32) {
    let row = row(c).await;
    (row.head_id.unwrap(), row.reranks_put_off)
}

/// Saves `text` as `feed` with the dirty set's own request held back, also while a build runs.
async fn save_quietly(c: &Core, feed: &str, text: &str) {
    let _suppress = c.state.feeds.dirty().suppress_dispatch();
    save(c, feed, text).await;
    c.state.feeds.dirty().take(B);
}

/// Stores a hit of the name, as the log analysis does.
pub(super) async fn hit_at(c: &Core, name: &str, at: &'static str) {
    let key = picket_rules::name::reverse_dotted(name);
    let hash = KeyHash::of(picket_bundle::hash::bundle_hash_seed(B), key.as_bytes());
    let write = move |db: &mut rusqlite::Connection| {
        let seq = picket_core::store::control::next_hit(db)?;
        db.execute(
            "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key, stored_seq)
             VALUES (?1, ?2, ?5, ?3, ?4)",
            rusqlite::params![B, &hash.0.to_be_bytes()[..], key, seq, at],
        )?;
        Ok::<_, anyhow::Error>(())
    };
    c.state.db.write(write).await.unwrap();
}

/// A hit later than every name was first seen.
async fn hit(c: &Core, name: &str) {
    hit_at(c, name, "2030-07-01T00:00:00.000000Z").await;
}

pub(super) fn request(c: &Core, rerank: bool, priority: Priority) {
    let reason = if rerank { "rerank" } else { "update" };
    c.state.compiler.request(
        &BuildCx::of(&c.state),
        B,
        Request {
            reasons: [reason.to_string()].into(),
            rerank,
            ..Request::default()
        },
        priority,
    );
}

/// The heads of the builds of [`B`] so far.
fn heads(events: &mut tokio::sync::broadcast::Receiver<BuildEvent>) -> Vec<String> {
    std::iter::from_fn(|| events.try_recv().ok())
        .filter(|e| e.bundle() == B)
        .map(|e| match e {
            BuildEvent::Built { head: Some(h), .. } => h,
            e => panic!("not a build: {e:?}"),
        })
        .collect()
}

/// Builds what is asked for alone, and returns the head.
pub(super) async fn alone(c: &Core, rerank: bool) -> String {
    request(c, rerank, Priority::P0);
    idle(c).await;
    head(c).await.0
}

/// Keeps the heavy lane to itself until the returned sender is used.
pub(super) async fn hold_lane(c: &Core) -> oneshot::Sender<()> {
    let (entered, held) = queue_hold(c);
    entered.await.unwrap();
    held
}

/// Queues a job at P0 that keeps the heavy lane to itself: the receiver resolves once it does.
fn queue_hold(c: &Core) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (entered_tx, entered) = oneshot::channel::<()>();
    let (release_tx, release) = oneshot::channel::<()>();
    let hold = move || async move {
        entered_tx.send(()).ok();
        release.await.ok();
        Ok(())
    };
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "hold", Priority::P0, hold);
    (entered, release_tx)
}

/// Takes the re-rank that waits as a job this test steps, past its setup. The one in the lane, which
/// `lane` holds, then has nothing to do.
async fn step_rerank(c: &Core, lane: oneshot::Sender<()>) -> BuildJob {
    let mut job = BuildJob::new(BuildCx::of(&c.state), B);
    assert_eq!(job.step().await.unwrap(), Step::More);
    assert_eq!(job.phase_name(), "rank");
    lane.send(()).unwrap();
    job
}

/// A re-rank this test steps, past its setup.
async fn rerank_job(c: &Core) -> BuildJob {
    idle(c).await;
    let lane = hold_lane(c).await;
    request(c, true, Priority::P2);
    step_rerank(c, lane).await
}

/// Steps `job` until `phase` is next.
async fn step_to(job: &mut BuildJob, phase: &str) {
    while job.phase_name() != phase {
        assert_eq!(job.step().await.unwrap(), Step::More, "before {phase}");
    }
}

/// Lets the re-rank `job` give up, which leaves the version `before`, no work and the re-rank waiting.
async fn gives_up(c: &Core, mut job: BuildJob, before: &str) {
    let phase = job.phase_name();
    let (_, put_off) = head(c).await;
    assert_eq!(job.step().await.unwrap(), Step::Done, "{phase}");
    assert_eq!(head(c).await, (before.to_string(), put_off + 1), "{phase}");
    assert_eq!(c.state.keys.work_files(), 0, "{phase}");
    assert_eq!(c.state.compiler.pending().requested, [B], "{phase}");
}

/// An update, with a hit of a cold name, that arrives in any phase of a re-rank up to the key pass is
/// built before it, as if it had arrived first. Later ones wait for the little that is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_in_any_phase_of_a_re_rank_is_built_first() {
    let (time, reference_time) = (start_time(), start_time());
    let (c, reference) = tokio::join!(ranked(&time), ranked(&reference_time));
    let mut before = head(&c).await.0;
    assert_eq!(before, head(&reference).await.0);
    let mut events = c.state.compiler.events();
    let phases = [
        "queued", "rank", "wide", "collect", "above", "expand", "keys", "ips", "commit",
    ];
    for (i, phase) in phases.into_iter().enumerate() {
        let (update, cold) = (rules("u", i + 2), name("old", i));
        for c in [&c, &reference] {
            assert_eq!(part(c, &cold), Some(Part::Cold), "{phase}");
        }
        let job = match phase {
            "queued" => None,
            _ => Some(rerank_job(&c).await),
        };
        let late = ["ips", "commit"].contains(&phase);
        if let Some(mut job) = job {
            step_to(&mut job, phase).await;
            save_quietly(&c, "u", &update).await;
            hit(&c, &cold).await;
            request(&c, false, Priority::P0);
            if late {
                while job.step().await.unwrap() == Step::More {}
                drop(job);
            } else {
                gives_up(&c, job, &before).await;
            }
        } else {
            save_quietly(&c, "u", &update).await;
            hit(&c, &cold).await;
            let lane = hold_lane(&c).await;
            request(&c, true, Priority::P2);
            request(&c, false, Priority::P0);
            lane.send(()).unwrap();
        }
        idle(&c).await;

        let mut want = Vec::new();
        if late {
            want.push(alone(&reference, true).await);
        }
        save_quietly(&reference, "u", &update).await;
        hit(&reference, &cold).await;
        want.push(alone(&reference, false).await);
        if !late {
            want.push(alone(&reference, true).await);
        }
        assert_eq!(heads(&mut events), want, "{phase}");
        assert_eq!(part(&c, &cold), Some(Part::Hot), "{phase}");
        assert_eq!(head(&c).await, (want.pop().unwrap(), 0), "{phase}");
        before = head(&c).await.0;
        for time in [&time, &reference_time] {
            time.advance(Duration::from_secs(1));
        }
    }
}

/// The published version decides every sampled name as its feeds' rules do.
pub(super) async fn decides_right(c: &Core, at: &str) {
    let (b, pages, _) = load(c, &head(c).await.0);
    let rules = reference(c, B).await;
    for feed in ["h", "old", "later", "u"] {
        for i in (0..20).chain([AUTO - 1, HOT - 1]) {
            for q in [
                Q::name(&name(feed, i)),
                Q::name(&format!("sub.{}", name(feed, i))),
            ] {
                assert_eq!(decide(&b, &pages, &q), decide_ref(&rules, &q), "{at}: {q:?}");
            }
        }
    }
}

/// Updates that keep coming put a re-rank off [`MAX_PUT_OFF`] times, then it runs to its end. All the
/// while each version decides as the rules do, also for a name whose promotion waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_rank_put_off_often_enough_runs_to_its_end() {
    let time = start_time();
    let c = ranked(&time).await;
    let mut job = rerank_job(&c).await;
    for n in 1..=MAX_PUT_OFF {
        let i = n as usize;
        let before = head(&c).await.0;
        // Its promotion waits for the build of the update.
        let cold = name("old", i);
        hit(&c, &cold).await;
        assert_eq!(part(&c, &cold), Some(Part::Cold), "{n}");
        decides_right(&c, "a promotion waits").await;
        save_quietly(&c, "u", &rules("u", i + 1)).await;
        request(&c, false, Priority::P0);
        let mut events = c.state.compiler.events();
        // The re-rank that follows the update finds the lane held, so this test can step it.
        let (entered_tx, at_commit) = oneshot::channel::<()>();
        let (release, released) = oneshot::channel::<()>();
        c.state.compiler.pause_next_commit(Box::pin(async move {
            entered_tx.send(()).ok();
            released.await.ok();
        }));
        gives_up(&c, job, &before).await;
        at_commit.await.unwrap();
        let (held, lane) = queue_hold(&c);
        release.send(()).unwrap();
        next_build(&c, &mut events, B).await;
        held.await.unwrap();
        assert_eq!(head(&c).await.1, n);
        assert_eq!(part(&c, &cold), Some(Part::Hot), "{n}");
        job = step_rerank(&c, lane).await;
        decides_right(&c, "the re-rank is due").await;
    }

    // One more update waits for it.
    let last = MAX_PUT_OFF as usize + 2;
    save_quietly(&c, "u", &rules("u", last)).await;
    request(&c, false, Priority::P0);
    while job.step().await.unwrap() == Step::More {}
    assert_eq!(head(&c).await.1, 0);
    assert_eq!(part(&c, &name("u", last - 1)), None);
    drop(job);
    idle(&c).await;
    assert_eq!(part(&c, &name("u", last - 1)), Some(Part::Hot));
    decides_right(&c, "the end").await;
}

/// A re-rank that brings the hot part back within its limit is neither stopped nor put off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_rank_for_a_hot_part_over_its_limit_goes_first() {
    let c = ranked(&start_time()).await;
    let over = |head: &str| hot_bytes(&c, head) > 1 << 20;
    assert!(!over(&head(&c).await.0));
    save_quietly(&c, "u", &rules("u", 1_500)).await;
    let (entered_tx, at_commit) = oneshot::channel::<()>();
    let (release, released) = oneshot::channel::<()>();
    c.state.compiler.pause_next_commit(Box::pin(async move {
        entered_tx.send(()).ok();
        released.await.ok();
    }));
    let mut events = c.state.compiler.events();
    request(&c, false, Priority::P0);
    at_commit.await.unwrap();
    // The re-rank its commit asks for finds the lane held, so this test can step it.
    let (held, lane) = queue_hold(&c);
    release.send(()).unwrap();
    next_build(&c, &mut events, B).await;
    held.await.unwrap();
    let before = head(&c).await.0;
    assert!(over(&before));

    // An update arrives while it runs.
    let mut job = step_rerank(&c, lane).await;
    save_quietly(&c, "u", &rules("u", 1_501)).await;
    request(&c, false, Priority::P0);
    while job.step().await.unwrap() == Step::More {}
    let (after, put_off) = head(&c).await;
    assert_ne!(after, before);
    assert!(!over(&after));
    assert_eq!(put_off, 0);
    drop(job);
    idle(&c).await;
    assert_eq!(part(&c, &name("u", 1_500)), Some(Part::Hot));
}

/// No step of a re-rank leaves a read transaction open, which would keep a checkpoint from finishing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_finishes_between_the_steps_of_a_re_rank() {
    let c = small(&start_time()).await;
    c.state.compiler.set_step_rows(Some(5));
    let mut job = rerank_job(&c).await;
    for i in 0.. {
        if job.phase_name() == "ips" {
            break;
        }
        assert_eq!(job.step().await.unwrap(), Step::More);
        // Something to write back. Another reader of core's may be in the way for a moment.
        hit(&c, &name("elsewhere", i)).await;
        let finished = || async { !c.state.db.checkpoint().await.unwrap().busy };
        common::wait::poll("a checkpoint to finish", finished).await;
    }
}

/// What brings a re-rank nothing new doesn't stop it: "Build now", a saved setting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_with_nothing_new_does_not_stop_a_re_rank() {
    let c = small(&start_time()).await;
    let mut job = rerank_job(&c).await;
    c.state.compiler.request(
        &BuildCx::of(&c.state),
        B,
        Request {
            force: true,
            ..Request::default()
        },
        Priority::P0,
    );
    step_to(&mut job, "commit").await;
    assert_eq!(job.step().await.unwrap(), Step::Done);
    assert_eq!(c.state.compiler.pending().requested, [B]);
    drop(job);
    idle(&c).await;
}

/// A changed definition stops a re-rank. The full build for it ranks too, as one asked for both does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_definition_is_built_with_the_re_rank_it_stops() {
    let (time, reference_time) = (start_time(), start_time());
    let (c, reference) = tokio::join!(ranked(&time), ranked(&reference_time));
    let before = head(&c).await.0;
    let mut job = rerank_job(&c).await;
    step_to(&mut job, "keys").await;
    let mut events = c.state.compiler.events();
    put_entity(&c, "bundles", B, definition(1_000)).await;
    let asked = || async { c.state.compiler.pending().requested == [B] };
    common::wait::Signals::of(&c.state)
        .until("the build for the definition", asked)
        .await;
    gives_up(&c, job, &before).await;
    idle(&c).await;

    let mut reference_events = reference.state.compiler.events();
    let lane = hold_lane(&reference).await;
    request(&reference, true, Priority::P2);
    put_entity(&reference, "bundles", B, definition(1_000)).await;
    let asked = || async { reference.state.compiler.pending().requested == [B] };
    let seen =
        || async { reference.state.compiler.config_seen() >= *reference.state.config.subscribe().borrow() };
    common::wait::Signals::of(&reference.state)
        .until("the request for the definition", || async {
            asked().await && seen().await
        })
        .await;
    lane.send(()).unwrap();
    idle(&reference).await;
    assert_ne!(head(&c).await.0, before);
    assert_eq!(heads(&mut events), heads(&mut reference_events));
    assert_eq!(head(&c).await, head(&reference).await);
}

/// A failed update doesn't lose the re-rank it went ahead of: the retry builds the update alone, and the
/// re-rank follows. So it does for a second update that arrives while the first is built.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_rank_follows_failed_and_repeated_updates() {
    let time = start_time();
    let c = small(&time).await;
    let old = head(&c).await.0;
    let job = rerank_job(&c).await;
    save_quietly(&c, "u", &rules("u", 2)).await;
    request(&c, false, Priority::P0);
    let mut events = c.state.compiler.events();
    c.state
        .compiler
        .pause_next_commit(Box::pin(async { panic!("a test stops the update") }));
    gives_up(&c, job, &old).await;
    let failed = next_build(&c, &mut events, B).await;
    assert!(matches!(failed, BuildEvent::Failed { .. }), "{failed:?}");
    idle(&c).await;
    assert_eq!(head(&c).await, (old, 1));

    let (entered_tx, at_commit) = oneshot::channel::<()>();
    let (release, released) = oneshot::channel::<()>();
    c.state.compiler.pause_next_commit(Box::pin(async move {
        entered_tx.send(()).ok();
        released.await.ok();
    }));
    time.advance(RETRY_AFTER);
    at_commit.await.unwrap();
    assert_eq!(head(&c).await.1, 1, "the retry isn't counted again");
    save_quietly(&c, "u", &rules("u", 3)).await;
    request(&c, false, Priority::P0);
    release.send(()).unwrap();
    idle(&c).await;
    assert_eq!(heads(&mut events).len(), 3, "two updates and the re-rank");
    assert_eq!(head(&c).await.1, 0);
    assert_eq!(part(&c, &name("u", 2)), Some(Part::Hot));
}

/// An update that turns out to be a large build sets up again, and is counted once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_update_counts_once() {
    let c = small(&start_time()).await;
    save_quietly(&c, "u", &rules("u", 100)).await;
    // An update of 100 entries is a large one here.
    c.state.compiler.set_step_rows(Some(50));
    let lane = hold_lane(&c).await;
    request(&c, true, Priority::P2);
    let mut job = BuildJob::new(BuildCx::of(&c.state), B);
    while job.large().is_none() {
        assert_eq!(job.step().await.unwrap(), Step::More);
    }
    assert_eq!((job.phase_name(), head(&c).await.1), ("setup", 1));
    assert_eq!(job.step().await.unwrap(), Step::More);
    assert_eq!((job.phase_name(), head(&c).await.1), ("wide", 1));
    c.state.compiler.set_step_rows(None);
    while job.step().await.unwrap() == Step::More {}
    drop(job);
    lane.send(()).unwrap();
    idle(&c).await;
    assert_eq!(head(&c).await.1, 0);
}

/// A re-rank that is due and fails waits for the next one asked for. An update that fails again and again
/// is counted once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failures_neither_repeat_a_re_rank_nor_use_up_its_bound() {
    let time = start_time();
    let c = small(&time).await;
    let fail = || {
        c.state
            .compiler
            .pause_next_commit(Box::pin(async { panic!("a test stops the build") }));
    };
    save_quietly(&c, "u", &rules("u", 2)).await;
    for _ in 0..3 {
        fail();
        request(&c, true, Priority::P0);
        idle(&c).await;
        assert_eq!((row(&c).await.status.as_str(), head(&c).await.1), ("failed", 1));
    }

    let mut events = c.state.compiler.events();
    let (entered_tx, at_commit) = oneshot::channel::<()>();
    let (release, released) = oneshot::channel::<()>();
    c.state.compiler.pause_next_commit(Box::pin(async move {
        entered_tx.send(()).ok();
        released.await.ok();
    }));
    request(&c, true, Priority::P0);
    at_commit.await.unwrap();
    // The next commit is the re-rank's.
    fail();
    release.send(()).unwrap();
    let update = next_build(&c, &mut events, B).await;
    assert!(matches!(update, BuildEvent::Built { .. }), "{update:?}");
    let rerank = next_build(&c, &mut events, B).await;
    assert!(matches!(rerank, BuildEvent::Failed { .. }), "{rerank:?}");
    idle(&c).await;
    assert_eq!(head(&c).await.1, 0);
    time.advance(RETRY_AFTER);
    let retry = next_build(&c, &mut events, B).await;
    assert!(matches!(retry, BuildEvent::Built { .. }), "{retry:?}");
    idle(&c).await;
    assert_eq!(heads(&mut events), [""; 0], "no other re-rank");
}

/// Core stops right after a re-rank gave up. The next start knows of the update and the re-rank, and how
/// often it was put off: at the bound it isn't again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_keeps_a_re_rank_that_is_due() {
    for (put_off, builds) in [(1, 2), (MAX_PUT_OFF, 1)] {
        let time = start_time();
        let c = small(&time).await;
        let mut job = rerank_job(&c).await;
        save_quietly(&c, "u", &rules("u", 2)).await;
        request(&c, false, Priority::P0);
        assert_eq!(job.step().await.unwrap(), Step::Done);
        // The update isn't built while this test keeps the job.
        let before = row(&c).await;
        assert_eq!(before.reranks_put_off, 1);
        let snap = tempfile::tempdir().unwrap();
        common::snapshot_dir(c.dir.path(), snap.path());
        let init = c.init.clone();
        drop(job);
        drop(c);

        let db = rusqlite::Connection::open(snap.path().join("core.db")).unwrap();
        let set = "UPDATE bundle_builds SET reranks_put_off = ?1 WHERE bundle_id = ?2";
        db.execute(set, (put_off, B)).unwrap();
        drop(db);
        let opts = StartOptions {
            release_dir: "/nonexistent/picket-core/edge".into(),
            time: Some(time.clone()),
            ..Default::default()
        };
        let c = common::start_core_in(snap, init, opts).await;
        let after = row(&c).await;
        assert_eq!(
            (after.attempt - before.attempt, after.reranks_put_off),
            (builds, 0)
        );
        assert_eq!(part(&c, &name("u", 1)), Some(Part::Hot));
    }
}

/// A saved setting leaves a re-rank that is due behind feed runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_rank_that_is_due_stays_background_work() {
    let c = small(&start_time()).await;
    let set = |db: &mut rusqlite::Connection| {
        let inc = store::incarnation(db, B)?.unwrap();
        Ok::<_, anyhow::Error>(store::put_rerank_off(db, B, inc, 1)?)
    };
    c.state.db.write(set).await.unwrap();
    let lane = hold_lane(&c).await;
    let due = picket_core::compiler::derive_pending(&BuildCx::of(&c.state), "test").await;
    assert_eq!(due.unwrap(), 1);
    let queue = c.state.scheduler.heavy.queue_view(None).waiting;
    let priorities: Vec<u8> = queue
        .iter()
        .filter(|j| j.target == B)
        .map(|j| j.base_priority)
        .collect();
    assert_eq!(priorities, [Priority::P2 as u8]);
    lane.send(()).unwrap();
    idle(&c).await;
    assert_eq!(head(&c).await.1, 0);
}
