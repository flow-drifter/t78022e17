//! Trial records waiting for a head: the retry isolates failures per hour and per record (a bad
//! item never stalls the receiver), and the trial view counts them, with the records not yet
//! analysed, as pending on their own gateway.

use crate::common;
use common::logs::Setup;
use jiff::Timestamp;
use serde_json::Value;

/// A setup whose profile p1 trials `trial-new` (feed f-new), which has no head yet
/// ([`Setup::without_head`]).
async fn trial_new_setup(time: &picket_core::clock::ManualTime) -> Setup {
    use common::bundles::{manual_feed, put_entity};
    use serde_json::json;
    let s = Setup::new_at(None, time).await;
    manual_feed(&s.c, "f-new", json!({"category": "security"})).await;
    put_entity(
        &s.c,
        "bundles",
        "trial-new",
        json!({"id": "trial-new", "name": "trial-new", "feeds": [{"feed": "f-new"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-new"]}),
    )
    .await;
    s.without_head("trial-new").await;
    s
}

/// Gives `trial-new` its first head, blocking new.example. No other build follows the save.
async fn give_trial_new_a_head(s: &Setup) {
    common::bundles::save_only(&s.c, "f-new", "||new.example^\n", &["trial-new"]).await;
    common::bundles::build(&s.c, "trial-new")
        .await
        .expect("trial-new head");
}

/// Records that find no room to wait for a head are counted once per batch: a row of the metric
/// outbox for each could push other counts out of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_past_the_waiting_room_take_one_outbox_row() {
    let time = picket_core::clock::ManualTime::new();
    let s = trial_new_setup(&time).await;
    let full = picket_core::logs::trial::MAX_PENDING;
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "INSERT INTO trial_pending(hour, rowid_, bundle, incarnation)
                 WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                 SELECT '2000-01-01T00', i, 'x', 0 FROM n",
                [full],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let now = time.now();
    let batch = (1..=3).map(|seq| s.q("b-full", seq, now, "new.example", "allow", Value::Null));
    s.post(batch.collect()).await;
    s.drain().await;
    // The batch's row, moved to metrics.db and not deleted yet.
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM metric_outbox").await,
        1
    );
    let skipped = s
        .metric_total("analysis_skipped", "\"work\":\"trial_pending\"")
        .await;
    assert_eq!(skipped, 3.0);
    assert_eq!(s.metric_total("log_records", "").await, 3.0);
}

/// A partition that can't be opened fails only its own hour of the trial retry (README §2: a bad
/// item never stalls the receiver): the records waiting in later hours are checked and counted
/// (core.md §6 Trial would-block) in the same round, and the failing hour, backing off, keeps its
/// waiting rows for a later round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trial_retry_isolates_an_hour_that_cannot_be_opened() {
    // Anchor 10 minutes before the current hour boundary so `early` and `late` sit in two
    // distinct hour partitions while keeping wall-clock advance well within the UI session TTL.
    let hour = picket_core::logs::partition::hour_start(&Timestamp::now());
    let base = hour - jiff::SignedDuration::from_mins(10);
    let time = picket_core::clock::ManualTime::starting_at(base);
    let s = trial_new_setup(&time).await;
    let early = base + jiff::SignedDuration::from_mins(2);
    let late = hour + jiff::SignedDuration::from_mins(2);
    time.advance(std::time::Duration::from_secs(15 * 60));
    s.post(vec![
        s.q("b-v4h", 1, early, "new.example", "allow", Value::Null),
        s.q("b-v4h", 2, late, "new.example", "allow", Value::Null),
    ])
    .await;
    s.drain().await;
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await,
        2
    );
    give_trial_new_a_head(&s).await;
    // The early hour's partition can't be opened any more (a directory where its file was).
    let file =
        s.c.dir
            .path()
            .join("logs")
            .join(picket_core::logs::partition::partition_file_name(&early));
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let round = picket_core::logs::trial::retry_pending(&s.c.state).await;
    assert!(round.is_err(), "the failing hour is reported");
    assert_eq!(
        s.part::<i64>(
            late,
            "SELECT count(*) FROM would_blocks WHERE bundle_id = 'trial-new'"
        ),
        1,
        "the later hour's record is checked in the same round"
    );
    picket_core::metrics::outbox::flush(&s.c.state).await.unwrap();
    assert_eq!(
        s.metric_total("trial_would_block", "\"bundle\":\"trial-new\"")
            .await,
        1.0
    );
    assert_eq!(
        s.scalar_core::<String>("SELECT group_concat(hour) FROM trial_pending")
            .await,
        picket_core::logs::partition::hour_key(&picket_core::logs::partition::hour_start(&early)),
        "the failing hour's record still waits"
    );
    // While it backs off, the next round leaves it out and succeeds.
    assert_eq!(
        picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap(),
        0
    );
}

/// A record whose trial check keeps failing holds up neither its hour's other records nor later
/// rounds: it is retried, then after its attempts its waiting rows go, counted
/// (`analysis_skipped{work="trial_pending"}`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trial_retry_isolates_a_record_whose_check_keeps_failing() {
    use picket_core::logs::analysis::MAX_ATTEMPTS;
    let base = Timestamp::now() - jiff::SignedDuration::from_hours(1);
    let time = picket_core::clock::ManualTime::starting_at(base);
    let s = trial_new_setup(&time).await;
    let at = base + jiff::SignedDuration::from_mins(30);
    time.advance(std::time::Duration::from_secs(3600));
    s.post(vec![
        s.q("b-v4r", 1, at, "bad.new.example", "allow", Value::Null),
        s.q("b-v4r", 2, at, "new.example", "allow", Value::Null),
    ])
    .await;
    s.drain().await;
    give_trial_new_a_head(&s).await;
    s.c.state.analysis.poison_in("trial", Some("bad.new.example"));
    let first = picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    assert_eq!(first, 1, "the other record is checked");
    assert_eq!(
        s.part::<i64>(
            at,
            "SELECT count(*) FROM would_blocks WHERE seq = 2 AND bundle_id = 'trial-new'"
        ),
        1
    );
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await,
        1,
        "the failing record waits for its next attempt"
    );
    for _ in 1..MAX_ATTEMPTS {
        picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    }
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await,
        0,
        "given up after its attempts"
    );
    picket_core::metrics::outbox::flush(&s.c.state).await.unwrap();
    assert_eq!(
        s.metric_total("analysis_skipped", "\"work\":\"trial_pending\"")
            .await,
        1.0
    );
    assert_eq!(
        s.metric_total("trial_would_block", "\"bundle\":\"trial-new\"")
            .await,
        1.0
    );
}

/// Leaves `bundle`'s build row as a deleted bundle's whose id was used again: the row is of another
/// incarnation until the new bundle's first build. A second call gives it back.
async fn swap_incarnation(s: &Setup, bundle: &'static str) {
    // The compiler may still be about to build after the last configuration change.
    common::idle(&s.c).await;
    let swap = move |c: &mut rusqlite::Connection| {
        let n = c.execute(
            "UPDATE bundle_builds SET incarnation = ~incarnation WHERE bundle_id = ?1",
            [bundle],
        )?;
        assert_eq!(n, 1);
        Ok::<_, anyhow::Error>(())
    };
    s.c.state.db.write(swap).await.unwrap();
}

/// A trial whose bundle took a deleted one's id waits for its own first head: neither a new record
/// nor one that waits already is checked against the deleted bundle's rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trial_never_takes_the_head_of_a_deleted_bundle_with_its_id() {
    let time = picket_core::clock::ManualTime::new();
    let s = trial_new_setup(&time).await;
    give_trial_new_a_head(&s).await;
    swap_incarnation(&s, "trial-new").await;
    s.post(vec![s.q(
        "b-inc",
        1,
        time.now(),
        "new.example",
        "allow",
        Value::Null,
    )])
    .await;
    s.drain().await;
    let waiting = async || s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await;
    assert_eq!(waiting().await, 1, "it waits");
    let retry = async || picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    assert_eq!(retry().await, 0);
    assert_eq!(waiting().await, 1, "it still waits");
    swap_incarnation(&s, "trial-new").await;
    assert_eq!(retry().await, 1, "checked once the head is the bundle's");
    assert_eq!(waiting().await, 0);
}

/// Makes `bundle` one created again under a deleted one's id: what is stored of it so far is the
/// deleted one's.
async fn create_again(s: &Setup, bundle: &'static str) {
    // A build after the last configuration change that came only now would store the same list as a
    // version of the new bundle.
    common::idle(&s.c).await;
    let again = move |c: &mut rusqlite::Connection| {
        let n = c.execute(
            "UPDATE bundles SET incarnation = ~incarnation WHERE id = ?1",
            [bundle],
        )?;
        assert_eq!(n, 1);
        Ok::<_, anyhow::Error>(())
    };
    s.c.state.db.write(again).await.unwrap();
}

/// A record that waits for a trial bundle's first head is that bundle's: a later one with its id
/// checks nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_record_is_not_checked_against_a_later_bundle_with_the_id() {
    let time = picket_core::clock::ManualTime::new();
    let s = trial_new_setup(&time).await;
    let at = time.now();
    s.post(vec![s.q("b-later", 1, at, "new.example", "allow", Value::Null)])
        .await;
    s.drain().await;
    let waiting = async || s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await;
    assert_eq!(waiting().await, 1);
    create_again(&s, "trial-new").await;
    give_trial_new_a_head(&s).await;
    picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    let found = "SELECT count(*) FROM would_blocks WHERE boot = 'b-later'";
    assert_eq!((waiting().await, s.part::<i64>(at, found)), (0, 0));
}

/// Nor is one from before the trial that runs now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_record_is_not_checked_for_a_trial_that_started_after_it() {
    let time = picket_core::clock::ManualTime::new();
    let s = trial_new_setup(&time).await;
    let at = time.now();
    s.post(vec![s.q("b-before", 1, at, "new.example", "allow", Value::Null)])
        .await;
    s.drain().await;
    let waiting = async || s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await;
    assert_eq!(waiting().await, 1);
    let restarted = common::logs::ts(at + jiff::SignedDuration::from_secs(1));
    let restart = move |c: &mut rusqlite::Connection| {
        let n = c.execute(
            "UPDATE profile_trials SET started_at = ?1 WHERE bundle_id = 'trial-new'",
            [restarted],
        )?;
        assert_eq!(n, 1);
        Ok::<_, anyhow::Error>(())
    };
    s.c.state.db.write(restart).await.unwrap();
    give_trial_new_a_head(&s).await;
    picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    let found = "SELECT count(*) FROM would_blocks WHERE boot = 'b-before'";
    assert_eq!((waiting().await, s.part::<i64>(at, found)), (0, 0));
}

/// A trial can run for longer than the configuration's history is kept. When it isn't known any more
/// when it began, its waiting records are still checked once it has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_record_of_a_long_trial_is_checked_after_the_trial_ended() {
    let time = picket_core::clock::ManualTime::new();
    let s = trial_new_setup(&time).await;
    let at = time.now();
    s.post(vec![s.q("b-long", 1, at, "new.example", "allow", Value::Null)])
        .await;
    s.drain().await;
    time.advance(std::time::Duration::from_secs(1));
    let ended = serde_json::json!({"id": "p1", "name": "p1", "block": ["b1"]});
    common::bundles::put_entity(&s.c, "profiles", "p1", ended).await;
    let forget = |c: &mut rusqlite::Connection| {
        let of_profile = "entity = 'profile' AND entity_id = 'p1'";
        c.execute_batch(&format!(
            "DELETE FROM config_changes WHERE {of_profile}
               AND id < (SELECT max(id) FROM config_changes WHERE {of_profile})"
        ))?;
        Ok::<_, anyhow::Error>(())
    };
    s.c.state.db.write(forget).await.unwrap();
    give_trial_new_a_head(&s).await;
    picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    let found = "SELECT count(*) FROM would_blocks WHERE boot = 'b-long'";
    let waiting: i64 = s.scalar_core("SELECT count(*) FROM trial_pending").await;
    assert_eq!((waiting, s.part::<i64>(at, found)), (0, 1));
}

/// A waiting record from before a trial's last run isn't checked for it, however often its profile was
/// changed during the run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_record_from_before_a_trials_last_run_is_not_checked() {
    let time = picket_core::clock::ManualTime::new();
    let s = trial_new_setup(&time).await;
    let at = time.now();
    s.post(vec![s.q(
        "b-before-run",
        1,
        at,
        "new.example",
        "allow",
        Value::Null,
    )])
    .await;
    s.drain().await;
    let waiting = async || s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await;
    assert_eq!(waiting().await, 1);
    let ts = |secs| common::logs::ts(at + jiff::SignedDuration::from_secs(secs));
    let (joined, changed, left) = (ts(1), ts(2), ts(3));
    let history = move |c: &mut rusqlite::Connection| {
        c.execute("DELETE FROM profile_trials WHERE bundle_id = 'trial-new'", [])?;
        let add = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?3)
             INSERT INTO config_changes(at, entity, entity_id, diff_json) SELECT ?1, 'profile', 'p1', ?2 FROM n";
        let trials = |before: &str, after: &str| {
            format!(
                r#"{{"op":"update","changes":{{"trial_bundles":{{"before":[{before}],"after":[{after}]}}}}}}"#
            )
        };
        let new = r#""trial-new""#;
        let other = r#"{"op":"update","changes":{"name":{"before":"a","after":"b"}}}"#;
        c.execute(add, rusqlite::params![joined, trials("", new), 1])?;
        c.execute(add, rusqlite::params![changed, other, 1_001])?;
        c.execute(add, rusqlite::params![left, trials(new, ""), 1])?;
        Ok::<_, anyhow::Error>(())
    };
    s.c.state.db.write(history).await.unwrap();
    give_trial_new_a_head(&s).await;
    picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    let found = "SELECT count(*) FROM would_blocks WHERE boot = 'b-before-run'";
    assert_eq!((waiting().await, s.part::<i64>(at, found)), (0, 0));
}

/// A record that waits for the bundle's own head, as the edge matched it with a deleted one's, is checked
/// against that head once there is one, also when the trial has ended by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_record_with_a_deleted_bundles_match_is_checked_after_the_trial_ended() {
    use serde_json::json;
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let old = common::bundles::settle(&s.c, "trial-b").await.expect("a head");
    create_again(&s, "trial-b").await;
    let at = time.now();
    let mut r = s.q("b-both", 1, at, "trial.example", "allow", Value::Null);
    r["trials"] = json!([{"bundle": "trial-b", "head": old, "stage": "query", "key": "trial.example"}]);
    s.post(vec![r]).await;
    s.drain().await;
    let waiting = async || s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await;
    assert_eq!(waiting().await, 1, "the bundle has no head of its own yet");
    // The list first: the compiler builds after a configuration change by itself.
    common::bundles::save(&s.c, "f-trial", "||trial.example^\n||more.example^\n").await;
    time.advance(std::time::Duration::from_secs(1));
    let ended = json!({"id": "p1", "name": "p1", "block": ["b1"]});
    common::bundles::put_entity(&s.c, "profiles", "p1", ended).await;
    common::bundles::build(&s.c, "trial-b")
        .await
        .expect("its own head");
    picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    let found = format!("SELECT count(*) FROM would_blocks WHERE boot = 'b-both' AND head_id <> '{old}'");
    assert_eq!((waiting().await, s.part::<i64>(at, &found)), (0, 1));
}

/// An edge whose config is held runs a trial's deleted bundle on, and reports what it matched. For the
/// trial of a bundle created since with the id, core goes by that bundle's own head.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_bundles_match_is_not_a_result_of_the_next_ones_trial() {
    use serde_json::json;
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let old = common::bundles::settle(&s.c, "trial-b").await.expect("a head");
    create_again(&s, "trial-b").await;
    common::bundles::save(&s.c, "f-trial", "||other.example^\n").await;
    let new = common::bundles::build(&s.c, "trial-b")
        .await
        .expect("its own head");
    assert_ne!(old, new);
    let at = time.now();
    let matched = |seq: u64, name: &str| {
        let mut r = s.q("b-held", seq, at, name, "allow", Value::Null);
        r["trials"] = json!([{"bundle": "trial-b", "head": old, "stage": "query", "key": name}]);
        r
    };
    s.post(vec![matched(1, "trial.example"), matched(2, "other.example")])
        .await;
    s.drain().await;
    let found = || {
        let sql = "SELECT coalesce(group_concat(seq || ' ' || head_id), '') FROM would_blocks WHERE boot = 'b-held'";
        s.part::<String>(at, sql)
    };
    assert_eq!(found(), format!("2 {new}"));
    // Nor once that trial has ended, for a record that arrives late.
    time.advance(std::time::Duration::from_secs(1));
    let ended = json!({"id": "p1", "name": "p1", "block": ["b1"]});
    common::bundles::put_entity(&s.c, "profiles", "p1", ended).await;
    s.post(vec![matched(3, "trial.example")]).await;
    s.drain().await;
    assert_eq!(found(), format!("2 {new}"));
}

/// A head that can't be read (here: another compiler version built it) checks nothing: the records wait
/// for the next build, and the trial view doesn't call them complete meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_wait_for_the_next_build_while_the_trials_head_cannot_be_read() {
    let time = picket_core::clock::ManualTime::new();
    let s = trial_new_setup(&time).await;
    give_trial_new_a_head(&s).await;
    s.c.state
        .db
        .write(|c| {
            Ok::<_, anyhow::Error>(c.execute(
                "UPDATE bundle_versions SET compiler = compiler + 1 WHERE bundle_id = 'trial-new'",
                [],
            )?)
        })
        .await
        .unwrap();
    let at = time.now();
    s.post(vec![s.q("b-old", 1, at, "new.example", "allow", Value::Null)])
        .await;
    s.drain().await;
    let retry = async || picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    assert_eq!(retry().await, 0, "left out of the round");
    let checked = "SELECT count(*) FROM events WHERE boot = 'b-old' AND trial_check IS NOT NULL";
    assert_eq!(s.part::<i64>(at, checked), 0);
    // The view's range ends before the current moment.
    time.advance(std::time::Duration::from_secs(1));
    let (st, v) = common::bundles::get(&s.c, "/trial-results?profile=p1&bundle=trial-new&window=1h").await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["coverage"]["records_pending"], 1, "{v}");
    assert_eq!(v["coverage"]["state"], "pending", "{v}");

    common::bundles::save(&s.c, "f-new", "||new.example^\n||more.example^\n").await;
    common::bundles::build(&s.c, "trial-new")
        .await
        .expect("the next head");
    assert_eq!(retry().await, 1);
    assert_eq!(s.part::<i64>(at, checked), 1);
    assert_eq!(
        s.part::<i64>(at, "SELECT count(*) FROM would_blocks WHERE boot = 'b-old'"),
        1
    );
}

/// An active trial's coverage goes by the head it runs, not by the version with the latest time: core's
/// clock may have stepped back since. Without a head of its own it waits for its first build, whatever
/// versions are kept. An ended trial goes by the versions kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trials_coverage_goes_by_the_head_it_runs() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    common::bundles::settle(&s.c, "trial-b").await;
    let write = |c: &mut rusqlite::Connection| {
        c.execute(
            "INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash,
                published_at, stats_json, definition_json, compiler, incarnation)
             SELECT bundle_id, 'hot-only', heads_json, feed_runs_json, definition_hash,
                '2999-01-01T00:00:00.000000Z', '{\"cold_keys\": 0}', definition_json, compiler, incarnation
             FROM bundle_versions WHERE bundle_id = 'trial-b' LIMIT 1",
            [],
        )?;
        c.execute(
            "UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.cold_keys', 5)
              WHERE bundle_id = 'trial-b' AND head_id <> 'hot-only'",
            [],
        )?;
        Ok::<_, anyhow::Error>(())
    };
    s.c.state.db.write(write).await.unwrap();
    let now = time.now();
    let coverage = async || {
        let from = now - jiff::SignedDuration::from_hours(1);
        let to = now + jiff::SignedDuration::from_hours(1);
        let read = move |c: &rusqlite::Connection| {
            let rows = picket_core::logs::trial::coverage_rows(c, "p1", "trial-b", from, to)?;
            Ok::<_, anyhow::Error>((rows.has_build, rows.has_cold_keys))
        };
        s.c.state.db.read(read).await.unwrap()
    };
    assert_eq!(coverage().await, (true, true), "its head has cold keys");
    swap_incarnation(&s, "trial-b").await;
    assert_eq!(coverage().await, (false, false), "no build of its own yet");
    time.advance(std::time::Duration::from_secs(1));
    let ended = serde_json::json!({"id": "p1", "name": "p1", "block": ["b1"]});
    common::bundles::put_entity(&s.c, "profiles", "p1", ended).await;
    assert_eq!(coverage().await, (true, false), "ended: the newest version kept");
}

/// The trial view's pending counts (records the analysis hasn't reached, and records waiting for
/// the bundle's first build) take the selected gateway, as its matches do: another gateway's
/// backlog never changes this gateway's `records_pending` or `coverage.state`. Without a gateway
/// (omitted or `all`) they are combined, within the same trial and time bounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trial_pending_counts_follow_the_selected_gateway() {
    use common::bundles::{get, wait};
    use common::logs::{short, ts};
    use serde_json::json;
    // Anchor inside the current UTC hour so every record shares one hourly partition.
    let hour = picket_core::logs::partition::hour_start(&Timestamp::now());
    let time = picket_core::clock::ManualTime::starting_at(hour + jiff::SignedDuration::from_mins(10));
    let s = trial_new_setup(&time).await;
    // No build at all, not even of the empty feed: the trial has nothing to check against yet.
    s.c.state
        .db
        .write(|c| {
            c.execute("DELETE FROM bundle_versions WHERE bundle_id = 'trial-new'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let e2 = common::edge::FakeEdge::registered(&s.c, "e2").await;
    s.c.state.edges.publisher.render(&s.c.state, None).await.unwrap();
    let mut config2 = String::new();
    wait("the second edge's config", || {
        let cur = s.c.state.edges.publisher.current(&e2.id);
        if let Some(p) = &cur {
            config2 = p.config_id.clone();
        }
        let ok = cur.is_some();
        async move { ok }
    })
    .await;
    let t0 = time.now();
    let at = |secs: i64| t0 + jiff::SignedDuration::from_secs(secs);
    let on_e2 = |seq: u64, secs: i64| {
        let mut r = s.q("b-e2", seq, at(secs), "e2.new.example", "allow", Value::Null);
        r["versions"]["config"] = json!(short(&config2));
        r
    };
    let on_e1 = |seq: u64, secs: i64| s.q("b-e1", seq, at(secs), "e1.new.example", "allow", Value::Null);
    time.advance(std::time::Duration::from_secs(60));
    // Checked while the bundle has no head: one record of each gateway waits for its first build.
    s.post(vec![on_e1(1, 10)]).await;
    let r = e2.post_logs(&[on_e2(1, 20)]).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    s.drain().await;
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await,
        2
    );
    // Not analysed yet: one more record of e1 (before 15 s), two more of e2 (after it), and one
    // of e1 from before the trial started, which no count includes.
    s.post(vec![on_e1(2, 11), on_e1(3, -5)]).await;
    let r = e2.post_logs(&[on_e2(2, 21), on_e2(3, 22)]).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());

    let (e1_id, e2_id) = (s.edge.id.clone(), e2.id.clone());
    let view = |query: String| {
        let c = &s.c;
        async move {
            let (st, v) = get(c, &format!("/trial-results?profile=p1&bundle=trial-new&{query}")).await;
            assert_eq!(st, 200, "{query}: {v}");
            (
                v["coverage"]["records_pending"].clone(),
                v["coverage"]["state"].clone(),
            )
        }
    };
    // No build: the active trial is pending on both gateways, each counting only its own records.
    for (query, pending) in [
        (format!("window=1h&edge={e1_id}"), 2),
        (format!("window=1h&edge={e2_id}"), 3),
        ("window=1h".to_string(), 5),
        ("window=1h&edge=all".to_string(), 5),
    ] {
        assert_eq!(
            view(query.clone()).await,
            (json!(pending), json!("pending")),
            "no build, {query}"
        );
    }

    // A built trial: from 15 s on only e2 has records pending (both kinds), and they no longer
    // make e1's coverage pending.
    give_trial_new_a_head(&s).await;
    let range = format!("from={}&to={}", ts(at(15)), ts(time.now()));
    for (query, pending, state) in [
        (format!("{range}&edge={e1_id}"), 0, "complete"),
        (format!("{range}&edge={e2_id}"), 3, "pending"),
        (range.clone(), 3, "pending"),
        (format!("{range}&edge=all"), 3, "pending"),
        // The whole window still counts e1's own records.
        (format!("window=1h&edge={e1_id}"), 2, "pending"),
    ] {
        assert_eq!(
            view(query.clone()).await,
            (json!(pending), json!(state)),
            "built, {query}"
        );
    }
}
