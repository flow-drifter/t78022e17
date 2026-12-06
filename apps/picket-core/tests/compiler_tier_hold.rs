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
