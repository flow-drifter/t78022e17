//! The re-rank's order: ranks sorted in files give the cutoffs that a table sorted by rank gives.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::common;
use common::Core;
use common::bundles::{block_rules, build, manual_feed, put_entity, save, settle};
use picket_core::clock::ManualTime;
use picket_core::compiler::BuildCx;
use picket_core::compiler::keyset::SpillLimits;
use picket_core::compiler::keyset::{KeySet, Scanned};
use picket_core::compiler::spec::Spec;
use picket_core::compiler::store::{Rank, TierCutoffs};
use picket_core::compiler::tier::{HotCost, Rerank, rerank_step};
use picket_core::config::model::Tier;
use picket_rules::compile::Part;
use serde_json::json;

const BUNDLE: &str = "ro";
const MIB: u32 = 1;
/// Names of the older `auto` feed, all of one date, and of the newer one. Together they make more
/// files than one merge reads (64), at the 64 KiB a sorter holds at least.
const OLD: usize = 40_000;
const NEW: usize = 33_000;

/// A bundle with names of every kind: two `auto` feeds of one date each, some of their names hit
/// since, a hot feed, a cold one and an exception (always hot, without a tier).
async fn bundle() -> Core {
    let time = ManualTime::starting_at("2030-06-01T12:00:00Z".parse().unwrap());
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    for (feed, text) in [
        ("old", block_rules("o", OLD)),
        ("later", block_rules("n", NEW)),
        ("hot", block_rules("h", 300)),
        ("cold", block_rules("c", 200)),
        ("allow", "@@||allowed.example^\n".to_string()),
    ] {
        manual_feed(&c, feed, json!({})).await;
        save(&c, feed, &text).await;
        time.advance(Duration::from_secs(3600));
    }
    let feeds = json!([{"feed": "old", "tier": "auto"}, {"feed": "later", "tier": "auto"},
        {"feed": "hot", "tier": "hot"}, {"feed": "cold", "tier": "cold"}, {"feed": "allow", "tier": "hot"}]);
    put_entity(
        &c,
        "bundles",
        BUNDLE,
        json!({"id": BUNDLE, "name": BUNDLE, "hot_max_mib": MIB, "feeds": feeds}),
    )
    .await;
    build(&c, BUNDLE).await.unwrap();
    settle(&c, BUNDLE).await;
    common::idle(&c).await;
    let hit: Vec<Scanned> = scan(&c)
        .await
        .into_iter()
        .filter(|s| s.tier.as_deref() == Some("auto"))
        .step_by(500)
        .collect();
    c.state
        .db
        .write(move |db| {
            for (i, s) in hit.iter().enumerate() {
                // Every other one at the same time.
                let at = format!("2030-07-01T00:00:00.{:06}Z", if i % 2 == 0 { 0 } else { i });
                db.execute(
                    "INSERT INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key, stored_seq)
                     VALUES (?1, ?2, ?3, ?4, 1)",
                    rusqlite::params![BUNDLE, s.hash128, at, s.key],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    c
}

async fn scan(c: &Core) -> Vec<Scanned> {
    let keys = c.state.keys.clone();
    c.state
        .db
        .read(move |db| keys.head(db, BUNDLE).scan("", usize::MAX))
        .await
        .unwrap()
}

/// What a name takes when `all` of them fit within the limit.
fn cost(all: u64) -> HotCost {
    let limit = u64::from(MIB) << 20;
    HotCost::new((limit - limit / 100) * HotCost::TELLING / all, HotCost::TELLING)
}

/// The cutoffs by a table whose primary key is the rank and then the hash.
fn by_table(rows: &[Scanned], tiers: &BTreeMap<String, Tier>, cost: HotCost) -> TierCutoffs {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE ranks (rkey BLOB, hash128 BLOB, r TEXT, PRIMARY KEY (rkey, hash128)) WITHOUT ROWID; BEGIN;",
    )
    .unwrap();
    let (mut base, mut hot) = (0, 0);
    for s in rows {
        hot += u64::from(s.part == Part::Hot);
        if s.tier.as_deref() == Some("auto") {
            let rkey: Vec<u8> = s.rank.bytes().map(|b| !b).chain([0xFF]).collect();
            db.prepare_cached("INSERT OR REPLACE INTO ranks VALUES (?1, ?2, ?3)")
                .unwrap()
                .execute(rusqlite::params![rkey, s.hash128, s.rank])
                .unwrap();
        } else if s.part == Part::Hot {
            base += 1;
        }
    }
    let mut budget = cost.budget(MIB);
    if (budget.fill..=u64::midpoint(budget.fill, budget.all)).contains(&hot) {
        budget.fill = hot;
    }
    let ranks: Vec<Rank> = db
        .prepare("SELECT r, hex(hash128) FROM ranks ORDER BY rkey, hash128")
        .unwrap()
        .query_map([], |r| {
            Ok(Rank {
                at: r.get(0)?,
                hash: r.get(1)?,
            })
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let all_fit = base < budget.all && base + ranks.len() as u64 <= budget.all;
    let kept = if all_fit {
        ranks.len()
    } else if base >= budget.all {
        0
    } else {
        usize::try_from(budget.fill.saturating_sub(base)).unwrap()
    };
    TierCutoffs {
        hot_max_mib: MIB,
        tiers: tiers.clone(),
        last_hot: kept.checked_sub(1).map(|i| ranks[i].clone()),
        all_fit,
        cost,
        fill: budget.fill,
        left: None,
    }
}

fn rank_files(c: &Core) -> usize {
    std::fs::read_dir(c.dir.path().join("staging"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("keyset-scratch-rank"))
        .count()
}

/// Ranks in memory, in files, and in more files than one merge reads give the cutoffs of the table,
/// wherever the limit falls. A re-rank stopped after any step leaves no file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sorted_ranks_cut_where_a_table_by_rank_does() {
    let c = bundle().await;
    let cx = BuildCx::of(&c.state);
    let model = c.state.config.model().await.unwrap();
    let spec = Spec::of(model.bundles.get(BUNDLE).unwrap(), &model);
    let rows = scan(&c).await;
    let hot = rows.iter().filter(|s| s.part == Part::Hot).count() as u64;
    let base = rows
        .iter()
        .filter(|s| s.part == Part::Hot && s.tier.as_deref() != Some("auto"))
        .count() as u64;
    let total = base + (OLD + NEW) as u64;
    assert!((base, hot) > (300, base) && hot < total, "{base} {hot}");
    let rerank = |all| Rerank::new(&spec, spec.tiers(), cost(all)).unwrap();

    let mut ats = Vec::new();
    for (all, sort_bytes) in [
        (total + 1_000, 8 << 20),
        (total + 1_000, 1),
        (total, 1),
        (total - 100, 1),
        // The hot part is near the share already: it stays as large as it is.
        (hot + hot / 25, 1),
        (60_000, 8 << 20),
        (60_000, 1 << 20),
        (60_000, 1),
        (20_000, 1),
        // Among the names hit since, half of them at one time.
        (base + 60, 1),
        (base + 1, 1),
        (base - 1, 1),
    ] {
        c.state.keys.set_spill_limits(SpillLimits {
            sort_bytes,
            ..SpillLimits::default()
        });
        let want = by_table(&rows, &spec.tiers(), cost(all));
        let mut rr = rerank(all);
        let got = loop {
            if let Some(cut) = rerank_step(&cx, BUNDLE, &mut rr).await.unwrap() {
                break cut.unwrap();
            }
        };
        assert_eq!(got, want, "{all} names fit, {sort_bytes} bytes in memory");
        ats.push((want.all_fit, want.last_hot.map(|r| r.at[..13].to_string())));
        drop(rr);
        assert_eq!(rank_files(&c), 0);
    }
    // The limits above fall in each group of equal dates, among the hits, and on either side of all.
    let at = |fit: bool, s: &str| (fit, (!s.is_empty()).then(|| s.to_string()));
    for want in [
        at(true, "2030-06-01T12"),
        at(false, "2030-06-01T12"),
        at(false, "2030-06-01T13"),
        at(false, "2030-07-01T00"),
        at(false, ""),
    ] {
        assert!(ats.contains(&want), "{want:?} not in {ats:?}");
    }

    c.state.compiler.set_step_rows(Some(20_000));
    let (mut stopped_with_files, mut steps) = (0, 1);
    loop {
        let mut rr = rerank(total + 1_000);
        let mut done = false;
        for _ in 0..steps {
            done = rerank_step(&cx, BUNDLE, &mut rr).await.unwrap().is_some();
        }
        stopped_with_files += usize::from(rank_files(&c) > 0);
        drop(rr);
        assert_eq!(rank_files(&c), 0, "stopped after {steps} steps");
        if done {
            break;
        }
        steps += 1;
    }
    assert!(stopped_with_files > 5, "{stopped_with_files} of {steps}");
}
