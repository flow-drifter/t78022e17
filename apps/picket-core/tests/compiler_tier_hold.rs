//! The tiering hold (bundles.md §2 Tiering): returning every feed to hot still waits for its tier
//! change's dry run, and a dry-run pause set mid-submission holds.

use crate::common;
use common::logs::Setup;
use jiff::Timestamp;
use serde_json::json;

fn core_db() -> rusqlite::Connection {
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    picket_core::db::schema::create(&mut db, &picket_core::db::schema::CORE).unwrap();
    db
}

/// Moving the last cold feed back to hot is a tier change too: it waits for its dry run (or the
/// hold's end) like any other (bundles.md §2 Tiering).
#[test]
fn returning_all_feeds_to_hot_still_waits_for_its_tier_change_dry_run() {
    use picket_core::compiler::{
        spec::{Member, Spec},
        tier,
    };
    use picket_core::config::model::{BundlePurpose, Tier};
    let db = core_db();
    let now = Timestamp::now();
    let spec = Spec {
        id: "b".into(),
        purpose: BundlePurpose::Block,
        members: vec![Member {
            feed: "f".into(),
            position: 0,
            types: vec![picket_rules::RuleType::Dns],
            tier: Tier::Hot,
            downloaded: false,
            safety_check_against: vec![],
        }],
        max_shard_keys: 100_000,
        hot_max_mib: None,
        def_hash: "new-hot".into(),
    };
    let proposal = tier::proposed(&spec).to_string();
    let released = json!({"hot_max_mib": null, "tiers": {"f": "cold"}}).to_string();
    db.execute(
        "INSERT INTO tier_dry_runs(bundle_id, definition_hash, proposed_json, status, started_at, released_json)
         VALUES ('b', 'new-hot', ?1, 'running', ?2, ?3)",
        rusqlite::params![proposal, picket_core::util::ts(&now), released],
    )
    .unwrap();
    let (effective, release) = tier::effective_in(&db, &spec, now).unwrap();
    assert_eq!(
        effective.members[0].tier,
        Tier::Cold,
        "the old cold tier holds until the new hot proposal reports"
    );
    assert!(!release);
    // Once it reports, the all-hot split applies.
    db.execute("UPDATE tier_dry_runs SET status = 'done'", [])
        .unwrap();
    let (effective, release) = tier::effective_in(&db, &spec, now).unwrap();
    assert_eq!(effective.members[0].tier, Tier::Hot);
    assert!(release);
}

/// A tiering dry-run pause holds even when it is set while submit_dry_runs is suspended right
/// before registering a due proposal: nothing is registered, run or released after it (the
/// pause used to be checked only before that await).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dry_run_pause_set_mid_submission_holds() {
    let s = Setup::new(None).await;
    common::bundles::settle(&s.c, "b1").await;
    // Core's own reaction to the setup's configuration changes has to be over before the row
    // below exists: a `derive_pending` still in flight submits the dry runs the row makes due
    // and can register one before the pause below is set, and that dry run then reports into
    // the row (seen once in CI). Nothing changes the configuration after this, so no later turn
    // of the watch starts.
    common::idle(&s.c).await;
    // b1's last dry run proposed another split than its definition: a dry run is due.
    let proposed = json!({"hot_max_mib": null, "tiers": {"f-sec": "cold", "f-priv": "hot"}}).to_string();
    let p2 = proposed.clone();
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "INSERT INTO tier_dry_runs(bundle_id, definition_hash, proposed_json, status, started_at, released_json)
                 VALUES ('b1', 'h', ?1, 'done', '2026-11-24T00:00:00Z', ?1)",
                rusqlite::params![p2],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let st = s.c.state.clone();
    s.c.state
        .compiler
        .pause_next_dry_run_register(Box::pin(async move { st.compiler.set_dry_runs_paused(true) }));
    picket_core::compiler::tier::submit_dry_runs(&picket_core::compiler::BuildCx::of(&s.c.state)).await;
    assert!(s.c.state.compiler.dry_runs_paused(), "the hook ran");
    // The point to read the row at: a dry run the pause had let through would be queued on the
    // heavy lane, and a build it released on the compiler, so both being idle says the pause
    // held — where a second's sleep only said nothing had happened yet.
    common::idle(&s.c).await;
    let row =
        s.c.state
            .db
            .read(|c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT proposed_json, status, released_json FROM tier_dry_runs WHERE bundle_id = 'b1'",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    },
                )?)
            })
            .await
            .unwrap();
    assert_eq!(
        row,
        (proposed.clone(), "done".to_string(), proposed),
        "nothing registered, run or released"
    );
}

/// #144 item 15: proposal registration, dry-run start fallback and completion/failure timestamps
/// all use core's clock, so controlled-clock runs hold for exactly `DRY_RUN_HOLD` whether the
/// manual clock is ahead of or behind host time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controlled_clock_places_tier_hold_release_and_dry_run_timestamps() {
    use std::time::Duration;

    use common::bundles::{build, manual_feed, put_entity, save};
    use picket_core::clock::ManualTime;
    use picket_core::compiler::BuildCx;
    use picket_core::compiler::spec::Spec;
    use picket_core::compiler::tier::{self, DRY_RUN_HOLD, DryRunJob};
    use picket_core::scheduler::{HeavyJob, Priority, Step};

    let future: Timestamp = "2030-06-01T12:00:00Z".parse().unwrap();
    let time = ManualTime::starting_at(future);
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    common::wait::park_analysis(&c).await;
    common::settled(&c).await;

    manual_feed(&c, "f-cold", json!({})).await;
    save(&c, "f-cold", "||a.example^\n||b.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f-cold"}]}),
    )
    .await;
    build(&c, "b1").await.expect("initial hot head");
    common::settled(&c).await;

    let spec_of = |c: &common::Core| {
        let st = c.state.clone();
        async move {
            let model = st.config.model().await.unwrap();
            Spec::of(model.bundles.get("b1").unwrap(), &model)
        }
    };
    let dry_run_row = |c: &common::Core| {
        let st = c.state.clone();
        async move {
            st.db
                .read(|db| Ok::<_, anyhow::Error>(tier::last_dry_run(db, "b1")?))
                .await
                .unwrap()
        }
    };

    // Hold the heavy lane so `submit_dry_runs` registers the proposal via `register()` while the
    // queued `DryRunJob` waits behind our blocker.
    let (entered_tx, entered) = tokio::sync::oneshot::channel::<()>();
    let (unblock_tx, unblock) = tokio::sync::oneshot::channel::<()>();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "hold-dry-run", Priority::P0, move || async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = entered_tx.send(());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = unblock.await;
            Ok(())
        });
    tokio::time::timeout(common::wait::LIMIT, entered)
        .await
        .expect("blocker starts on heavy lane")
        .unwrap();

    // Case 1: manual clock ahead of host time. Under host time `register()` would have stamped
    // the past, releasing the hold immediately instead of waiting DRY_RUN_HOLD.
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f-cold", "tier": "cold"}]}),
    )
    .await;
    let generation = *c.state.config.subscribe().borrow();
    common::wait::Signals::of(&c.state)
        .until("compiler to register the cold proposal", || async {
            c.state.compiler.config_seen() >= generation
        })
        .await;

    let row = dry_run_row(&c).await.expect("proposal registered");
    assert_eq!(row.status, "running");
    assert_eq!(row.started_at, c.state.clock.now_ts());

    let spec = spec_of(&c).await;
    let cx = BuildCx::of(&c.state);
    time.advance(DRY_RUN_HOLD - Duration::from_secs(1));
    let eff = tier::effective_spec(&cx, spec.clone()).await.unwrap();
    assert_ne!(eff.def_hash, spec.def_hash, "still held 1 s before DRY_RUN_HOLD");

    time.advance(Duration::from_secs(1));
    let eff = tier::effective_spec(&cx, spec.clone()).await.unwrap();
    assert_eq!(eff.def_hash, spec.def_hash, "released at DRY_RUN_HOLD");

    // Case 2: manual clock behind host time. Under host time `register()` would have stamped
    // the future, so advancing DRY_RUN_HOLD would never release the hold.
    let past: Timestamp = "2025-01-15T12:00:00Z".parse().unwrap();
    time.step_wall(past - time.now());
    assert_eq!(time.now(), past);

    // Moving all feeds back to hot is a tier change after the cold split was released.
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f-cold", "tier": "hot"}]}),
    )
    .await;
    let generation = *c.state.config.subscribe().borrow();
    common::wait::Signals::of(&c.state)
        .until("compiler to register the hot proposal", || async {
            c.state.compiler.config_seen() >= generation
        })
        .await;

    let row = dry_run_row(&c).await.expect("hot proposal registered");
    assert_eq!(row.status, "running");
    assert_eq!(row.started_at, c.state.clock.now_ts());

    let hot_spec = spec_of(&c).await;
    time.advance(DRY_RUN_HOLD - Duration::from_secs(1));
    let eff = tier::effective_spec(&cx, hot_spec.clone()).await.unwrap();
    assert_ne!(eff.def_hash, hot_spec.def_hash, "still held on past clock");

    time.advance(Duration::from_secs(1));
    let eff = tier::effective_spec(&cx, hot_spec.clone()).await.unwrap();
    assert_eq!(
        eff.def_hash, hot_spec.def_hash,
        "released on past clock at DRY_RUN_HOLD"
    );

    // Release the blocker and settle before exercising `start_run` and `dry_run_step` directly.
    unblock_tx.send(()).unwrap();
    common::settled(&c).await;

    // Case 3: `DryRunJob::step` starting without a prior `register()` row uses core's clock for
    // both `started_at` (fallback in `start_run`) and `finished_at` (done and failed paths).
    c.state.compiler.set_dry_runs_paused(true);
    c.state.compiler.set_step_rows(Some(1));

    // Seed two logged block keys in the manual clock's current hour so the dry run takes >1 step.
    let at = time.now();
    let hour = picket_core::logs::partition::hour_start(&at);
    let store = c.state.logs.writer().store().clone();
    {
        let p = store.open(&hour, true).unwrap().unwrap();
        let ts_s = picket_core::util::ts(&at);
        for (seq, key) in [(1i64, "a.example"), (2, "b.example")] {
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, bundle, decision, rule_key, match_kind)
                     VALUES ('e1', 'boot1', ?1, ?2, 'b1', 'block', ?3, 'exact')",
                    rusqlite::params![seq, ts_s, key],
                )
                .unwrap();
        }
    }

    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM tier_dry_runs WHERE bundle_id = 'b1'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let start_ts = c.state.clock.now_ts();
    let mut job = DryRunJob::new(cx.clone(), hot_spec.clone());
    assert_eq!(job.step().await.unwrap(), Step::More);
    let mid = dry_run_row(&c).await.expect("running dry run row");
    assert_eq!(mid.status, "running");
    assert_eq!(mid.started_at, start_ts, "start_run fallback uses core's clock");
    assert_eq!(mid.finished_at, None);

    time.advance(Duration::from_secs(120));
    let finish_ts = c.state.clock.now_ts();
    while job.step().await.unwrap() == Step::More {}
    let done = dry_run_row(&c).await.expect("finished dry run row");
    assert_eq!(done.status, "done");
    assert_eq!(done.started_at, start_ts);
    assert_eq!(
        done.finished_at.as_deref(),
        Some(finish_ts.as_str()),
        "done finished_at uses core's clock"
    );

    // Failed dry-run step also stamps `finished_at` from core's clock.
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM tier_dry_runs WHERE bundle_id = 'b1'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let part_path = store
        .list()
        .unwrap()
        .into_iter()
        .find(|(h, _)| *h == hour)
        .expect("seeded partition path")
        .1;
    std::fs::write(&part_path, b"not a sqlite database").unwrap();

    time.advance(Duration::from_secs(60));
    let fail_ts = c.state.clock.now_ts();
    let mut failing = DryRunJob::new(cx, hot_spec);
    assert_eq!(failing.step().await.unwrap(), Step::Done);
    let failed = dry_run_row(&c).await.expect("failed dry run row");
    assert_eq!(failed.status, "failed");
    assert_eq!(failed.started_at, fail_ts);
    assert_eq!(
        failed.finished_at.as_deref(),
        Some(fail_ts.as_str()),
        "failed finished_at uses core's clock"
    );
}

/// #130/#144: tier proposal hold/expiry (`HoldRow::releases`) and multi-step dry-run replay
/// (`step_run` / `replay_chunk` partition filtering, `done_through` progress, and per-partition
/// SQL window predicates) must work temporally across negative years (`-6 -> -5`) and across the
/// negative-to-year-zero boundary (`-1 -> 0000`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn negative_year_tier_hold_and_replay_cross_signed_years_and_year_zero() {
    use std::time::Duration;

    use common::bundles::{build, manual_feed, put_entity, save};
    use picket_core::clock::ManualTime;
    use picket_core::compiler::BuildCx;
    use picket_core::compiler::spec::Spec;
    use picket_core::compiler::tier::{self, DRY_RUN_HOLD, DryRunJob};
    use picket_core::scheduler::{HeavyJob, Priority, Step};

    let origin: Timestamp = "-000005-01-01T12:30:00Z".parse().unwrap();
    let time = ManualTime::starting_at(origin);
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    common::wait::park_analysis(&c).await;
    common::settled(&c).await;

    manual_feed(&c, "f-cold", json!({})).await;
    save(&c, "f-cold", "||a.example^\n||b.example^\n||c.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f-cold"}]}),
    )
    .await;
    build(&c, "b1").await.expect("initial hot head");
    common::settled(&c).await;

    let spec_of = |c: &common::Core| {
        let st = c.state.clone();
        async move {
            let model = st.config.model().await.unwrap();
            Spec::of(model.bundles.get("b1").unwrap(), &model)
        }
    };
    let dry_run_row = |c: &common::Core| {
        let st = c.state.clone();
        async move {
            st.db
                .read(|db| Ok::<_, anyhow::Error>(tier::last_dry_run(db, "b1")?))
                .await
                .unwrap()
        }
    };

    // 1. Hold/expiry in negative year -5: a fresh proposal registered at -000005-01-01T12:30:00Z
    // must NOT release immediately (previously `parse_ts` returned None and released at once).
    let (entered_tx, entered) = tokio::sync::oneshot::channel::<()>();
    let (unblock_tx, unblock) = tokio::sync::oneshot::channel::<()>();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "hold-neg5-dry-run", Priority::P0, move || async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = entered_tx.send(());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = unblock.await;
            Ok(())
        });
    tokio::time::timeout(common::wait::LIMIT, entered)
        .await
        .expect("blocker started")
        .unwrap();

    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f-cold", "tier": "cold"}]}),
    )
    .await;
    let generation = *c.state.config.subscribe().borrow();
    common::wait::Signals::of(&c.state)
        .until("compiler registers negative-year cold proposal", || async {
            c.state.compiler.config_seen() >= generation
        })
        .await;

    let row = dry_run_row(&c).await.expect("proposal registered in year -5");
    assert_eq!(row.status, "running");
    assert_eq!(row.started_at, picket_core::util::ts(&origin));

    let cold_spec = spec_of(&c).await;
    let cx = BuildCx::of(&c.state);
    let eff = tier::effective_spec(&cx, cold_spec.clone()).await.unwrap();
    assert_ne!(
        eff.def_hash, cold_spec.def_hash,
        "fresh negative-year tier proposal must hold instead of releasing immediately"
    );

    time.advance(DRY_RUN_HOLD - Duration::from_secs(1));
    let eff = tier::effective_spec(&cx, cold_spec.clone()).await.unwrap();
    assert_ne!(
        eff.def_hash, cold_spec.def_hash,
        "negative-year tier proposal stays held 1 s before DRY_RUN_HOLD"
    );

    time.advance(Duration::from_secs(1));
    let eff = tier::effective_spec(&cx, cold_spec.clone()).await.unwrap();
    assert_eq!(
        eff.def_hash, cold_spec.def_hash,
        "negative-year tier proposal releases at DRY_RUN_HOLD"
    );

    c.state.compiler.set_dry_runs_paused(true);
    unblock_tx.send(()).unwrap();
    common::settled(&c).await;

    // 2. Multi-step replay with `done_through` progress across `-6 -> -5`:
    // Window is 72 h ending at `-000005-01-01T12:30:00Z` -> `from = -000006-12-29T12:30:00Z`.
    time.step_wall(origin - time.now());
    c.state.compiler.set_step_rows(Some(1));
    let store = c.state.logs.writer().store().clone();
    let seed_event = |at_str: &str, seq: i64, key: &str| {
        let at: Timestamp = at_str.parse().unwrap();
        let hour = picket_core::logs::partition::hour_start(&at);
        let p = store.open(&hour, true).unwrap().unwrap();
        p.conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts, bundle, decision, rule_key, match_kind)
                 VALUES ('e1', 'boot1', ?1, ?2, 'b1', 'block', ?3, 'exact')",
                rusqlite::params![seq, picket_core::util::ts(&at), key],
            )
            .unwrap();
    };
    // Outside window (before `from`, in an earlier partition and in `from`'s boundary hour).
    seed_event("-000006-12-28T00:00:00Z", 1, "c.example");
    seed_event("-000006-12-29T12:29:59Z", 2, "c.example");
    // Qualifying rows across -6 boundary hour, -6 late hour, and -5 hour.
    seed_event("-000006-12-29T12:30:00Z", 3, "a.example");
    seed_event("-000006-12-31T23:15:00Z", 4, "b.example");
    seed_event("-000005-01-01T12:30:00Z", 5, "a.example");
    // Outside window (after `to`, in `to`'s boundary hour and in a later partition).
    seed_event("-000005-01-01T12:30:01Z", 6, "c.example");
    seed_event("-000005-01-01T13:00:00Z", 7, "c.example");

    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM tier_dry_runs WHERE bundle_id = 'b1'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let mut job = DryRunJob::new(cx.clone(), cold_spec.clone());
    let mut steps = 0usize;
    let mut saw_progress = false;
    while job.step().await.unwrap() == Step::More {
        steps += 1;
        let prog: Option<String> = c
            .state
            .db
            .read(|db| {
                use rusqlite::OptionalExtension;
                Ok::<_, anyhow::Error>(
                    db.query_row(
                        "SELECT progress_json FROM tier_dry_runs WHERE bundle_id = 'b1'",
                        [],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten(),
                )
            })
            .await
            .unwrap();
        if prog
            .as_deref()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .is_some_and(|v| v["done_through"].is_string())
        {
            saw_progress = true;
        }
    }
    assert!(
        steps >= 3,
        "expected multi-partition replay across -6 and -5, got {steps} steps"
    );
    assert!(
        saw_progress,
        "expected intermediate done_through progress across negative-year partitions"
    );
    let done = dry_run_row(&c).await.expect("completed -6..-5 dry run");
    assert_eq!(done.status, "done", "{done:?}");
    assert_eq!(
        done.blocks,
        Some(3),
        "only qualifying rows in [-6-12-29T12:30, -5-01-01T12:30] count"
    );
    assert_eq!(done.cold_blocks, Some(3));
    assert_eq!(
        done.window_from.as_deref(),
        Some("-000006-12-29T12:30:00.000000Z")
    );
    assert_eq!(done.window_to.as_deref(), Some("-000005-01-01T12:30:00.000000Z"));
    let detail = done.detail.expect("dry run detail");
    assert_eq!(detail["by_tier"]["cold"], 3, "{detail}");

    // 3. Multi-step replay crossing `-000001` into year `0000`:
    // Window is 72 h ending at `0000-01-01T06:30:00Z` -> `from = -000001-12-29T06:30:00Z`.
    let y0_now: Timestamp = "0000-01-01T06:30:00Z".parse().unwrap();
    time.step_wall(y0_now - time.now());
    seed_event("-000001-12-29T06:29:59Z", 10, "c.example");
    seed_event("-000001-12-29T06:30:00Z", 11, "a.example");
    seed_event("-000001-12-31T23:45:00Z", 12, "b.example");
    seed_event("0000-01-01T06:30:00Z", 13, "a.example");
    seed_event("0000-01-01T06:30:01Z", 14, "c.example");

    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM tier_dry_runs WHERE bundle_id = 'b1'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let mut y0_job = DryRunJob::new(cx, cold_spec);
    let mut y0_steps = 0usize;
    while y0_job.step().await.unwrap() == Step::More {
        y0_steps += 1;
    }
    assert!(
        y0_steps >= 3,
        "expected multi-partition replay across -1 and year 0"
    );
    let done_y0 = dry_run_row(&c).await.expect("completed -1..0000 dry run");
    assert_eq!(done_y0.status, "done", "{done_y0:?}");
    assert_eq!(
        done_y0.blocks,
        Some(3),
        "only qualifying rows across -1..0000 count"
    );
    assert_eq!(done_y0.cold_blocks, Some(3));
    assert_eq!(
        done_y0.window_from.as_deref(),
        Some("-000001-12-29T06:30:00.000000Z")
    );
    assert_eq!(done_y0.window_to.as_deref(), Some("0000-01-01T06:30:00.000000Z"));
}

/// #130/#144: a previously persisted pre-upgrade `tier_dry_runs` row across year zero (missing
/// `Progress::version`) may have skipped negative-year partitions and would yield 3/4 blocks if
/// resumed naively. Reset cursor and counters together once, stamp `version`, resume cleanly
/// across a subsequent restart without resetting again, and never reset ordinary post-epoch work.
#[tokio::test(flavor = "multi_thread")]
async fn pre_upgrade_persisted_tier_dry_run_across_year_zero_resets_once_without_resetting_ordinary_runs() {
    use common::bundles::{build, manual_feed, put_entity, save};
    use jiff::Timestamp;
    use picket_core::clock::ManualTime;
    use picket_core::compiler::BuildCx;
    use picket_core::compiler::spec::Spec;
    use picket_core::compiler::tier::{self, DryRunJob};
    use picket_core::scheduler::{HeavyJob, Step};

    let y0_now: Timestamp = "0000-01-01T01:30:00Z".parse().unwrap();
    let time = ManualTime::starting_at(y0_now);
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    common::wait::park_analysis(&c).await;
    c.state.compiler.set_dry_runs_paused(true);

    manual_feed(&c, "f1", json!({})).await;
    save(
        &c,
        "f1",
        "||a.example^\n||b.example^\n||c.example^\n||d.example^\n",
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f1"}]}),
    )
    .await;
    build(&c, "b1").await.expect("initial hot head");
    common::settled(&c).await;

    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f1", "tier": "cold"}]}),
    )
    .await;
    common::settled(&c).await;

    let dry_run_row = |c: &common::Core| {
        let st = c.state.clone();
        async move {
            st.db
                .read(|db| Ok::<_, anyhow::Error>(tier::last_dry_run(db, "b1")?))
                .await
                .unwrap()
        }
    };

    let model = c.state.config.model().await.unwrap();
    let cold_spec = Spec::of(&model.bundles["b1"], &model);
    let proposed_s = tier::proposed(&cold_spec).to_string();
    let cx = BuildCx::of(&c.state);

    let store = c.state.logs.writer().store().clone();
    let seed_event = |ts_str: &str, seq: i64, key: &str| {
        let t: Timestamp = ts_str.parse().unwrap();
        let hour = picket_core::logs::partition::hour_start(&t);
        let p = store.open(&hour, true).unwrap().unwrap();
        let ts_s = picket_core::util::ts(&t);
        p.conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, bundle, rule_key, match_kind)
                 VALUES ('e1', 'boot-y0', ?1, ?2, ?3, 'block', 'b1', ?3, 'exact')",
                rusqlite::params![seq, ts_s, key],
            )
            .unwrap();
    };

    // 1. Four partitions across year zero (4/4 blocks total).
    seed_event("-000001-12-31T22:15:00Z", 1, "a.example");
    seed_event("-000001-12-31T23:15:00Z", 2, "b.example");
    seed_event("0000-01-01T00:15:00Z", 3, "c.example");
    seed_event("0000-01-01T01:15:00Z", 4, "d.example");

    // Seed a pre-upgrade `running` dry run (no `version` field in `progress_json`) whose cursor
    // skipped `-0001-12-31T22` and `-0001-12-31T23` and stopped after `0000-01-01T00` with
    // bogus partial counts (3 blocks instead of 4 if resumed naively!).
    let legacy_prog = json!({
        "done_through": "0000-01-01T00",
        "hour": null,
        "key_after": null,
        "blocks": 2,
        "cold": 2,
        "by_tier": {"cold": 2},
        "top_cold": {"c.example": 2},
        "cutoff": "all_hot"
    })
    .to_string();
    let def_hash = cold_spec.def_hash.clone();
    let prop_db = proposed_s.clone();
    let started_s = picket_core::util::ts(&y0_now);
    c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT OR REPLACE INTO tier_dry_runs(
                     bundle_id, definition_hash, proposed_json, status, started_at, finished_at,
                     window_from, window_to, blocks, cold_blocks, detail_json, error, progress_json
                 ) VALUES (
                     'b1', ?1, ?2, 'running', ?3, NULL,
                     '-000001-12-31T22:00:00.000000Z', '0000-01-01T01:30:00.000000Z',
                     NULL, NULL, NULL, NULL, ?4
                 )",
                rusqlite::params![def_hash, prop_db, started_s, legacy_prog],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let read_progress = || {
        let st = c.state.clone();
        async move {
            let raw: Option<String> = st
                .db
                .read(|db| {
                    Ok::<_, anyhow::Error>(
                        db.query_row(
                            "SELECT progress_json FROM tier_dry_runs WHERE bundle_id = 'b1'",
                            [],
                            |r| r.get(0),
                        )
                        .unwrap(),
                    )
                })
                .await
                .unwrap();
            raw.map(|s| serde_json::from_str::<serde_json::Value>(&s).unwrap())
        }
    };

    // First step resets legacy cursor + counters together once and replays `-000001-12-31T22`.
    let key_22 = picket_core::logs::partition::hour_key(&"-000001-12-31T22:00:00Z".parse().unwrap());
    let key_23 = picket_core::logs::partition::hour_key(&"-000001-12-31T23:00:00Z".parse().unwrap());
    let mut job1 = DryRunJob::new(cx.clone(), cold_spec.clone());
    assert_eq!(job1.step().await.unwrap(), Step::More);
    let p1 = read_progress().await.expect("progress after step 1");
    assert_eq!(p1["version"], 2, "{p1}");
    assert_eq!(p1["done_through"], key_22, "{p1}");
    assert_eq!(p1["blocks"], 1, "{p1}");
    assert_eq!(p1["cold"], 1, "{p1}");

    // Simulate a restart (brand-new `DryRunJob`): version is now 2, so it MUST resume at
    // `-000001-12-31T23` without resetting cursor or counters again!
    let mut job2 = DryRunJob::new(cx.clone(), cold_spec.clone());
    assert_eq!(job2.step().await.unwrap(), Step::More);
    let p2 = read_progress().await.expect("progress after restart step");
    assert_eq!(p2["done_through"], key_23, "{p2}");
    assert_eq!(p2["blocks"], 2, "{p2}");
    assert_eq!(p2["cold"], 2, "{p2}");

    while job2.step().await.unwrap() == Step::More {}
    let done = dry_run_row(&c).await.expect("completed year-zero dry run");
    assert_eq!(done.status, "done", "{done:?}");
    assert_eq!(
        done.blocks,
        Some(4),
        "all 4/4 partitions across year zero counted"
    );
    assert_eq!(done.cold_blocks, Some(4));
    assert_eq!(
        done.started_at,
        picket_core::util::ts(&y0_now),
        "original started_at preserved"
    );

    // 2. Ordinary post-epoch (2026) pre-upgrade persisted dry run (missing `version`) MUST resume
    // without resetting its already-counted progress!
    let modern_now: Timestamp = "2026-06-01T12:30:00Z".parse().unwrap();
    time.step_wall(modern_now - time.now());
    seed_event("2026-06-01T10:15:00Z", 10, "a.example");
    seed_event("2026-06-01T11:15:00Z", 11, "b.example");
    seed_event("2026-06-01T12:15:00Z", 12, "c.example");

    let modern_prog = json!({
        "done_through": "2026-06-01T10",
        "hour": null,
        "key_after": null,
        "blocks": 7,
        "cold": 5,
        "by_tier": {"cold": 5, "hot": 2},
        "top_cold": {"a.example": 5},
        "cutoff": "all_hot"
    })
    .to_string();
    let def_hash2 = cold_spec.def_hash.clone();
    let prop_db2 = proposed_s;
    let started_mod = picket_core::util::ts(&modern_now);
    c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT OR REPLACE INTO tier_dry_runs(
                     bundle_id, definition_hash, proposed_json, status, started_at, finished_at,
                     window_from, window_to, blocks, cold_blocks, detail_json, error, progress_json
                 ) VALUES (
                     'b1', ?1, ?2, 'running', ?3, NULL,
                     '2026-06-01T10:00:00.000000Z', '2026-06-01T12:30:00.000000Z',
                     NULL, NULL, NULL, NULL, ?4
                 )",
                rusqlite::params![def_hash2, prop_db2, started_mod, modern_prog],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let mut job_mod = DryRunJob::new(cx, cold_spec);
    while job_mod.step().await.unwrap() == Step::More {}
    let done_mod = dry_run_row(&c).await.expect("completed 2026 resumed dry run");
    assert_eq!(done_mod.status, "done", "{done_mod:?}");
    assert_eq!(
        done_mod.blocks,
        Some(9),
        "ordinary 2026 dry run must resume from 2026-06-01T10 (7 + 2 = 9), not reset to 3"
    );
    assert_eq!(done_mod.cold_blocks, Some(7));
}

/// #130/#144: pre-fix `hour_start` truncated pre-epoch fractional timestamps in the final second
/// (`XX:59:59.000001Z..=XX:59:59.999999Z`) into the next hourly partition (`hour_end(hour)`).
/// After upgrade:
/// - unpinned retries of a real legacy stored last-half-second row deduplicate against the legacy
///   neighbour without creating a duplicate row or empty partition file;
/// - tier dry-run replay and log query include the legacy neighbour for pre-epoch windows, filter
///   strictly to `[from, to]`, and count the legacy row exactly once (never 0 and never 2).
#[tokio::test(flavor = "multi_thread")]
async fn legacy_pre_epoch_last_half_second_row_replays_and_deduplicates_without_double_count() {
    use common::bundles::{build, manual_feed, put_entity, save};
    use jiff::Timestamp;
    use picket_core::clock::ManualTime;
    use picket_core::compiler::BuildCx;
    use picket_core::compiler::spec::Spec;
    use picket_core::compiler::tier::{self, DryRunJob};
    use picket_core::scheduler::{HeavyJob, Step};

    let epoch_to: Timestamp = "1969-12-31T23:59:59.750000Z".parse().unwrap();
    let time = ManualTime::starting_at(epoch_to);
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    common::wait::park_analysis(&c).await;
    c.state.compiler.set_dry_runs_paused(true);

    manual_feed(&c, "f1", json!({})).await;
    save(&c, "f1", "||a.example^\n||b.example^\n||c.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f1"}]}),
    )
    .await;
    build(&c, "b1").await.expect("initial hot head");
    common::settled(&c).await;

    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f1", "tier": "cold"}]}),
    )
    .await;
    common::settled(&c).await;

    let dry_run_row = |c: &common::Core| {
        let st = c.state.clone();
        async move {
            st.db
                .read(|db| Ok::<_, anyhow::Error>(tier::last_dry_run(db, "b1")?))
                .await
                .unwrap()
        }
    };

    let edge = common::edge::FakeEdge::registered(&c, "edge-legacy-subsec").await;
    let boot = "b000000000000050";
    let model = c.state.config.model().await.unwrap();
    let cold_spec = Spec::of(&model.bundles["b1"], &model);
    let cx = BuildCx::of(&c.state);
    let store = c.state.logs.writer().store().clone();
    let log_window = c.state.settings().retention.query_logs.as_duration();

    // Helper inserting directly into an explicit partition hour (simulating pre-fix misfiling).
    let seed_into = |part_hour: &str, seq: i64, ts_str: &str, key: &str| {
        let ph: Timestamp = part_hour.parse().unwrap();
        let t: Timestamp = ts_str.parse().unwrap();
        let p = store.open(&ph, true).unwrap().unwrap();
        p.conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, bundle, rule_key, match_kind)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'block', 'b1', ?5, 'exact')",
                rusqlite::params![edge.id, boot, seq, picket_core::util::ts(&t), key],
            )
            .unwrap();
    };

    // Case 1 (1969 -> 1970 Unix epoch boundary):
    // Pre-fix code filed `1969-12-31T23:59:59.500000Z` (seq 10) into `1970-01-01T00.db` (legacy
    // neighbour), with NO `log_clamped` row and NO `1969-12-31T23.db` file yet on disk!
    seed_into(
        "1970-01-01T00:00:00Z",
        10,
        "1969-12-31T23:59:59.500000Z",
        "a.example",
    );
    // Out-of-window block in `1970-01-01T00.db` must NOT be counted in `[..1969-12-31T23:59:59.75]`.
    seed_into(
        "1970-01-01T00:00:00Z",
        11,
        "1970-01-01T00:05:00.000000Z",
        "c.example",
    );

    // Unpinned retry of seq 10 (`1969-12-31T23:59:59.500000Z`, not clamped!) after upgrade:
    // must deduplicate against `1970-01-01T00.db` and NOT even create `1969-12-31T23.db`.
    let q_1969 = common::edge::query(boot, 10, "1969-12-31T23:59:59.500000Z", "a.example", None).to_string();
    let ctx_1969 = picket_core::logs::decode::Context {
        now: epoch_to,
        oldest: picket_core::util::window_start(epoch_to, log_window),
    };
    let batch_1969 = picket_core::logs::decode::decode_lines(
        q_1969.as_bytes(),
        &ctx_1969,
        &picket_core::logs::decode::LIMITS,
    )
    .unwrap();
    assert!(batch_1969.dropped.is_empty(), "{:?}", batch_1969.dropped);
    let r_1969 = c
        .state
        .logs
        .store_batch(&c.state, &edge.id, &edge.fingerprint, batch_1969)
        .await
        .unwrap();
    assert_eq!(
        (r_1969.stored, r_1969.duplicates),
        (0, 1),
        "unpinned retry of legacy 1969 last-half-second row must deduplicate against 1970-01-01T00.db"
    );
    let h_1969_23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
    assert!(
        store.open(&h_1969_23, false).unwrap().is_none(),
        "deduplicated retry must not create an empty 1969-12-31T23.db partition"
    );

    // Add a normal in-window row in `1969-12-31T23.db` and run tier dry run ending at `.750000Z`:
    // counts normal row + legacy row in `1970-01-01T00.db` = 2 (never 1, never 3, excludes `00:05`).
    seed_into(
        "1969-12-31T23:00:00Z",
        12,
        "1969-12-31T23:30:00.000000Z",
        "b.example",
    );
    let mut job_1969 = DryRunJob::new(cx.clone(), cold_spec.clone());
    while job_1969.step().await.unwrap() == Step::More {}
    let done_1969 = dry_run_row(&c).await.expect("1969 dry run");
    assert_eq!(done_1969.status, "done", "{done_1969:?}");
    assert_eq!(
        done_1969.blocks,
        Some(2),
        "tier replay must include legacy 1969-12-31T23:59:59.5 row from 1970-01-01T00.db once and exclude 1970-01-01T00:05"
    );
    assert_eq!(done_1969.cold_blocks, Some(2));

    // Verify `logs::query::search` includes the legacy row from `1970-01-01T00.db` BEFORE any
    // canonical copy of `seq=10` exists in `1969-12-31T23.db`.
    let lq = picket_core::logs::query::LogQuery {
        from: Some("1969-12-31T23:00:00Z".into()),
        to: Some("1969-12-31T23:59:59.750000Z".into()),
        ..Default::default()
    };
    let page_before = picket_core::logs::query::search(&store, &lq, log_window, epoch_to).unwrap();
    let seqs_before: Vec<i64> = page_before.items.iter().map(|i| i.seq).collect();
    assert_eq!(
        seqs_before,
        vec![10, 12],
        "log search surfaces legacy row (10) from 1970-01-01T00.db alongside normal row (12)"
    );

    // Seed a duplicate copy of key `seq=10` into canonical `1969-12-31T23.db` alongside the
    // existing copy in legacy `1970-01-01T00.db`: tier replay must still report 2 blocks and 2 cold
    // blocks (never 3).
    seed_into(
        "1969-12-31T23:00:00Z",
        10,
        "1969-12-31T23:59:59.500000Z",
        "a.example",
    );
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM tier_dry_runs WHERE bundle_id = 'b1'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let mut job_dup = DryRunJob::new(cx.clone(), cold_spec.clone());
    while job_dup.step().await.unwrap() == Step::More {}
    let done_dup = dry_run_row(&c).await.expect("1969 duplicate-key dry run");
    assert_eq!(done_dup.status, "done", "{done_dup:?}");
    assert_eq!(
        done_dup.blocks,
        Some(2),
        "tier replay must deduplicate identical (edge, boot, seq) across canonical and legacy partitions"
    );
    assert_eq!(done_dup.cold_blocks, Some(2));

    // Also verify `logs::query::search` still returns `[10, 12]` once each after canonical duplicate exists.
    let page = picket_core::logs::query::search(&store, &lq, log_window, epoch_to).unwrap();
    let seqs: Vec<i64> = page.items.iter().map(|i| i.seq).collect();
    assert_eq!(
        seqs,
        vec![10, 12],
        "log search deduplicates legacy + canonical row (10) and keeps normal row (12)"
    );

    // The wire timestamp kept nanoseconds, but the legacy row stores only microseconds.
    let wire_time = "1969-12-31T23:59:59.000000100Z";
    seed_into("1970-01-01T00:00:00Z", 13, wire_time, "a.example");
    let retry = common::edge::query(boot, 13, wire_time, "a.example", None).to_string();
    let batch = picket_core::logs::decode::decode_lines(
        retry.as_bytes(),
        &ctx_1969,
        &picket_core::logs::decode::LIMITS,
    )
    .unwrap();
    let result = c
        .state
        .logs
        .store_batch(&c.state, &edge.id, &edge.fingerprint, batch)
        .await
        .unwrap();
    assert_eq!((result.stored, result.duplicates), (0, 1));

    // Case 2 (-1 -> 0000 year-zero boundary):
    // Pre-fix code filed `-000001-12-31T23:59:59.500000Z` (seq 20) into `0000-01-01T00.db`.
    let neg1_to: Timestamp = "-000001-12-31T23:59:59.750000Z".parse().unwrap();
    time.step_wall(neg1_to - time.now());
    seed_into(
        "0000-01-01T00:00:00Z",
        20,
        "-000001-12-31T23:59:59.500000Z",
        "a.example",
    );
    seed_into(
        "0000-01-01T00:00:00Z",
        21,
        "0000-01-01T00:05:00.000000Z",
        "c.example",
    );
    seed_into(
        "-000001-12-31T23:00:00Z",
        22,
        "-000001-12-31T23:30:00.000000Z",
        "b.example",
    );

    // Unpinned retry of seq 20 (using `store_batch` with `ts = -000001-12-31T23:59:59.500000Z`
    // decoded at `now = -000001-12-31T23:59:59.500000Z` where clamping does NOT flag `from_later_hour`):
    let neg1_half: Timestamp = "-000001-12-31T23:59:59.500000Z".parse().unwrap();
    let q_neg1 = common::edge::query(boot, 20, "2026-01-01T00:00:00.000000Z", "a.example", None).to_string();
    let ctx_neg1 = picket_core::logs::decode::Context {
        now: neg1_half,
        oldest: picket_core::util::window_start(neg1_half, log_window),
    };
    let mut batch_neg1 = picket_core::logs::decode::decode_lines(
        q_neg1.as_bytes(),
        &ctx_neg1,
        &picket_core::logs::decode::LIMITS,
    )
    .unwrap();
    // Simulate an unpinned record (`from_later_hour = false`, no `log_clamped` pin).
    if let Some(picket_core::logs::decode::Record::Query(q)) = batch_neg1.records.first_mut() {
        q.from_later_hour = false;
    }
    let r_neg1 = c
        .state
        .logs
        .store_batch(&c.state, &edge.id, &edge.fingerprint, batch_neg1)
        .await
        .unwrap();
    assert_eq!(
        (r_neg1.stored, r_neg1.duplicates),
        (0, 1),
        "unpinned retry of legacy -1 last-half-second row must deduplicate against 0000-01-01T00.db"
    );

    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM tier_dry_runs WHERE bundle_id = 'b1'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let mut job_neg1 = DryRunJob::new(cx, cold_spec);
    while job_neg1.step().await.unwrap() == Step::More {}
    let done_neg1 = dry_run_row(&c).await.expect("-1 dry run");
    assert_eq!(done_neg1.status, "done", "{done_neg1:?}");
    assert_eq!(
        done_neg1.blocks,
        Some(2),
        "tier replay across -1 includes legacy last-half-second row from 0000-01-01T00.db once and excludes 0000-01-01T00:05"
    );
    assert_eq!(done_neg1.cold_blocks, Some(2));
}
