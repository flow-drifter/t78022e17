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
        }],
        ignores: Vec::new(),
        max_shard_keys: 100_000,
        hot_max_mib: None,
        pattern_budget: picket_bundle::patterns::DEFAULT_BUDGET,
        def_hash: "new-hot".into(),
    };
    let proposal = tier::proposed(&spec).to_string();
    let released = json!({"hot_max_mib": null, "tiers": {"f": "cold"}}).to_string();
    db.execute(
        "INSERT INTO tier_dry_runs(bundle_id, incarnation, definition_hash, proposed_json, status, started_at,
            released_json)
         VALUES ('b', 0, 'new-hot', ?1, 'running', ?2, ?3)",
        rusqlite::params![proposal, picket_core::util::ts(&now), released],
    )
    .unwrap();
    let (effective, release) = tier::effective_in(&db, &spec, now).unwrap();
    assert_eq!(
        effective.members[0].tier,
        Tier::Cold,
        "the old cold tier holds until the new hot proposal reports"
    );
    assert!(release.is_none());
    // Once it reports, the all-hot split applies.
    db.execute("UPDATE tier_dry_runs SET status = 'done'", [])
        .unwrap();
    let (effective, release) = tier::effective_in(&db, &spec, now).unwrap();
    assert_eq!(effective.members[0].tier, Tier::Hot);
    assert!(release.is_some());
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
                "INSERT INTO tier_dry_runs(bundle_id, incarnation, definition_hash, proposed_json, status, started_at,
                    released_json)
                 VALUES ('b1', (SELECT incarnation FROM bundles WHERE id = 'b1'), 'h', ?1, 'done',
                    '2026-11-24T00:00:00Z', ?1)",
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

/// #144 item 15: a tier proposal's dry run is stamped on core's clock, so on a manual clock (here
/// ahead of the host's) the hold lasts exactly [`DRY_RUN_HOLD`] of that clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_tier_hold_follows_core_clock() {
    use std::time::Duration;

    use common::bundles::{build, manual_feed, put_entity, save};
    use picket_core::clock::ManualTime;
    use picket_core::compiler::BuildCx;
    use picket_core::compiler::spec::Spec;
    use picket_core::compiler::tier::{self, DRY_RUN_HOLD};
    use picket_core::scheduler::Priority;

    let time = ManualTime::starting_at("2030-06-01T12:00:00Z".parse().unwrap());
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    common::wait::park_analysis(&c).await;
    common::settled(&c).await;
    manual_feed(&c, "f", json!({})).await;
    save(&c, "f", "||a.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f"}]}),
    )
    .await;
    build(&c, "b1").await.expect("b1 built");
    common::settled(&c).await;

    // A job holding the heavy lane keeps the proposal's dry run queued, so only the hold can
    // release it.
    let (entered_tx, entered) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release) = tokio::sync::oneshot::channel::<()>();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "hold", Priority::P0, move || async move {
            entered_tx.send(()).ok();
            release.await.ok();
            Ok(())
        });
    entered.await.unwrap();
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f", "tier": "cold"}]}),
    )
    .await;
    let generation = *c.state.config.subscribe().borrow();
    common::wait::Signals::of(&c.state)
        .until("the compiler to register the proposal", || async {
            c.state.compiler.config_seen() >= generation
        })
        .await;
    let row = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(tier::last_dry_run(db, "b1")?))
        .await
        .unwrap()
        .expect("the proposal is registered");
    assert_eq!(
        (row.status.as_str(), row.started_at),
        ("running", c.state.clock.now_ts())
    );

    let model = c.state.config.model().await.unwrap();
    let spec = Spec::of(model.bundles.get("b1").unwrap(), &model);
    let cx = BuildCx::of(&c.state);
    time.advance(DRY_RUN_HOLD - Duration::from_secs(1));
    let held = tier::effective_spec(&cx, spec.clone()).await.unwrap();
    assert_ne!(held.def_hash, spec.def_hash, "held a second before DRY_RUN_HOLD");
    time.advance(Duration::from_secs(1));
    let released = tier::effective_spec(&cx, spec.clone()).await.unwrap();
    assert_eq!(released.def_hash, spec.def_hash, "released at DRY_RUN_HOLD");

    release_tx.send(()).unwrap();
    common::settled(&c).await;
}
