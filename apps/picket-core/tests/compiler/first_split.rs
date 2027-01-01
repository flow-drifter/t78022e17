//! The first split of a bundle goes by the cutoff of its dry run: the build that gives the names their
//! tiers moves them too.

use std::collections::BTreeSet;
use std::time::Duration;

use crate::common;

use super::put_off::{
    AUTO, B, HOT, alone, bundle, decides_right, hit_at, hold_lane, name, part, request, row, start_time,
};
use common::bundles::*;
use common::{Core, idle};
use picket_core::clock::ManualTime;
use picket_core::compiler::spec::Spec;
use picket_core::compiler::store::{Rank, TierCutoffs};
use picket_core::compiler::tier::{self, HotCost};
use picket_core::compiler::{BuildEvent, spec};
use picket_core::scheduler::Priority;
use picket_rules::compile::Part;
use serde_json::{Value, json};

fn definition(hot_max_mib: Option<u32>, tier: &str) -> Value {
    json!({"id": B, "name": B, "hot_max_mib": hot_max_mib, "feeds": [
        {"feed": "h", "tier": "hot"}, {"feed": "old", "tier": tier},
        {"feed": "later", "tier": tier}, {"feed": "u", "tier": tier}]})
}

/// A bundle that was never split, days after its names came, some of which were hit since.
async fn unsplit(time: &ManualTime) -> Core {
    let mut c = bundle(time, HOT, AUTO, definition(None, "hot")).await;
    for i in 0..5 {
        hit_at(&c, &name("old", i), "2030-06-02T00:00:00.000000Z").await;
    }
    time.advance(Duration::from_secs(5 * 86_400));
    idle(&c).await;
    // The first one ended meanwhile.
    c.session = common::new_session(&c.state);
    c
}

/// Sets the limit and the tiers, and returns the heads of the builds that follow.
async fn split(c: &Core) -> Vec<String> {
    let mut events = c.state.compiler.events();
    put_entity(c, "bundles", B, definition(Some(1), "auto")).await;
    settle(c, B).await;
    idle(c).await;
    std::iter::from_fn(|| events.try_recv().ok())
        .filter_map(|e| match e {
            BuildEvent::Built { bundle, head, .. } if bundle == B => head,
            _ => None,
        })
        .collect()
}

fn hot_names(c: &Core) -> BTreeSet<String> {
    let rows = c.state.keys.head_rows(B).unwrap();
    rows.into_iter()
        .filter(|r| r.1 == Part::Hot)
        .map(|r| r.0)
        .collect()
}

/// The dry run's cutoff splits the names in one build, with the parts that the re-rank after it gave
/// them before. The next re-rank changes nothing in either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_split_is_one_build() {
    let (time, two_time) = (start_time(), start_time());
    let (c, two) = tokio::join!(unsplit(&time), unsplit(&two_time));
    // Without its dry run's cutoff, a split takes two builds.
    let forget = |db: &mut rusqlite::Connection| {
        let set = "UPDATE tier_dry_runs SET cutoff_at = NULL";
        db.execute_batch(&format!(
            "CREATE TRIGGER forget_new AFTER INSERT ON tier_dry_runs BEGIN {set}; END;
             CREATE TRIGGER forget AFTER UPDATE ON tier_dry_runs BEGIN {set}; END;"
        ))?;
        Ok::<_, anyhow::Error>(())
    };
    two.state.db.write(forget).await.unwrap();

    assert_eq!((split(&c).await.len(), split(&two).await.len()), (1, 2));
    for at in ["after the split", "after the next re-rank"] {
        assert_eq!(hot_names(&c), hot_names(&two), "{at}");
        for i in 0..5 {
            assert_eq!(part(&c, &name("old", i)), Some(Part::Hot), "{at}: hit since");
        }
        assert_eq!(part(&c, &name("old", 5)), Some(Part::Cold), "{at}");
        let head = row(&c).await.head_id.unwrap();
        assert!(hot_bytes(&c, &head) <= 1 << 20, "{at}");
        for c in [&c, &two] {
            decides_right(c, at).await;
            alone(c, true).await;
        }
    }
}

/// The dry run leaves out hits in its window; the build doesn't.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_hit_lately_stays_hot_in_the_first_split() {
    let c = unsplit(&start_time()).await;
    hit_at(&c, &name("old", 9), "2030-06-06T00:00:00.000000Z").await;
    assert_eq!(split(&c).await.len(), 1);
    assert_eq!(part(&c, &name("old", 9)), Some(Part::Hot));
    let head = row(&c).await.head_id.unwrap();
    assert!(hot_bytes(&c, &head) <= 1 << 20);
}

/// Sets `definition` with a daily re-rank waiting behind its dry run, so that it joins the split, and
/// returns how many versions the builds publish.
async fn split_joined(c: &Core, definition: Value) -> usize {
    let lane = hold_lane(c).await;
    put_entity(c, "bundles", B, definition).await;
    let queued = || async {
        let waiting = c.state.scheduler.heavy.queue_view(None).waiting;
        waiting
            .iter()
            .any(|j| j.kind == tier::DRY_RUN_JOB && j.target == B)
    };
    common::wait::Signals::of(&c.state)
        .until("the dry run to be queued", queued)
        .await;
    let mut events = c.state.compiler.events();
    request(c, true, Priority::P2);
    lane.send(()).unwrap();
    settle(c, B).await;
    idle(c).await;
    std::iter::from_fn(|| events.try_recv().ok())
        .filter(|e| e.bundle() == B && matches!(e, BuildEvent::Built { published: true, .. }))
        .count()
}

/// A daily re-rank that joins the first split has nothing to rank there: no name has a tier yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_rank_that_joins_the_first_split_leaves_it_alone() {
    let c = unsplit(&start_time()).await;
    assert_eq!(split_joined(&c, definition(Some(1), "auto")).await, 1);
    assert_eq!(part(&c, &name("u", 0)), Some(Part::Hot));
    assert_eq!(part(&c, &name("old", 5)), Some(Part::Cold));
}

/// Nor does it send every `auto` name cold when a split takes no cutoff, as with a cold feed. All other
/// names fit here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_rank_that_joins_a_split_without_a_cutoff_sends_no_name_cold() {
    let c = unsplit(&start_time()).await;
    let mut cold = definition(Some(1), "auto");
    cold["feeds"][1]["tier"] = json!("cold");
    assert_eq!(split_joined(&c, cold).await, 1);
    assert_eq!(part(&c, &name("later", 0)), Some(Part::Hot));
    assert_eq!(part(&c, &name("old", 5)), Some(Part::Cold));
}

/// A version that has names in cold storage doesn't tell what all of them take: two builds, as without a
/// cutoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_feed_that_becomes_auto_takes_two_builds() {
    let mut before = definition(None, "hot");
    before["feeds"][1]["tier"] = json!("cold");
    let c = bundle(&start_time(), HOT, AUTO, before).await;
    assert_eq!(part(&c, &name("old", 0)), Some(Part::Cold));
    assert_eq!(split(&c).await.len(), 2);
    let head = row(&c).await.head_id.unwrap();
    assert!(hot_bytes(&c, &head) <= 1 << 20);
}

/// Only a recent cutoff of the same proposal, for the same bundle, is taken.
#[test]
fn a_cutoff_that_no_longer_holds_is_not_taken() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(picket_core::db::schema::CORE.sql).unwrap();
    let of = |mib: Option<u32>| {
        let member = spec::Member {
            feed: "f".into(),
            position: 0,
            types: vec![picket_rules::RuleType::Dns],
            tier: picket_core::config::model::Tier::Auto,
            downloaded: true,
        };
        Spec {
            id: B.into(),
            purpose: picket_core::config::model::BundlePurpose::Block,
            members: vec![member],
            ignores: Vec::new(),
            max_shard_keys: 0,
            hot_max_mib: mib,
            pattern_budget: 0,
            def_hash: String::new(),
        }
    };
    let last_hot = Rank {
        at: "2030-06-01T00:00:00.000000Z".into(),
        hash: "AB".into(),
    };
    let proposal = tier::proposed(&of(Some(1))).to_string();
    db.execute(
        "INSERT INTO tier_dry_runs(bundle_id, incarnation, definition_hash, proposed_json, status, started_at,
            window_to, cutoff_at, cutoff_hash)
         VALUES (?1, 7, '', ?2, 'done', '', '2030-06-05T12:00:00.000000Z', ?3, ?4)",
        (B, proposal, &last_hot.at, &last_hot.hash),
    )
    .unwrap();
    let cost = HotCost::new(200_000, 20_000);
    let take = |mib, incarnation, cost, now: &str| {
        tier::first_cutoffs(&db, &of(mib), incarnation, cost, now.parse().unwrap()).unwrap()
    };
    let (soon, late) = ("2030-06-06T12:00:00Z", "2030-06-06T12:00:01Z");
    let want = TierCutoffs {
        hot_max_mib: 1,
        tiers: of(Some(1)).tiers(),
        last_hot: Some(last_hot),
        all_fit: false,
        cost,
        fill: cost.budget(1).fill,
        left: None,
    };
    assert_eq!(take(Some(1), 7, cost, soon), Some(want));
    assert_eq!(take(Some(1), 7, cost, late), None, "too old");
    assert_eq!(take(Some(2), 7, cost, soon), None, "another limit");
    assert_eq!(take(None, 7, cost, soon), None, "no limit");
    assert_eq!(take(Some(1), 8, cost, soon), None, "a bundle created again");
    assert_eq!(take(Some(1), 7, HotCost::new(0, 0), soon), None, "too few names");
    // A feed that goes cold takes its names along, and what they take on an edge.
    let mut colder = of(Some(1));
    colder.members.push(spec::Member {
        feed: "g".into(),
        tier: picket_core::config::model::Tier::Cold,
        ..colder.members[0].clone()
    });
    let set = "UPDATE tier_dry_runs SET proposed_json = ?1";
    db.execute(set, [tier::proposed(&colder).to_string()]).unwrap();
    let now = soon.parse().unwrap();
    assert_eq!(tier::first_cutoffs(&db, &colder, 7, cost, now).unwrap(), None);
    db.execute(set, [tier::proposed(&of(Some(1))).to_string()])
        .unwrap();
    assert!(take(Some(1), 7, cost, soon).is_some());
    db.execute("UPDATE tier_dry_runs SET cutoff_at = NULL", [])
        .unwrap();
    assert_eq!(take(Some(1), 7, cost, soon), None, "all hot, or all cold");
}
